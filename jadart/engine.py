"""Which Flutter release an app was built with, read from the engine it ships.

The snapshot's version hash names the Dart release, and several Flutter releases ship
one Dart release: 3.44.2 to 3.44.9 all carry Dart 3.12.2. The framework source differs
between them, so a reference build for `--sigs` has to be of the same Flutter release
and not only the same Dart.

The engine library beside the snapshot says which. It holds the commit it was built
from as a string of 40 hex digits, and every Flutter tag pins that commit in
`bin/internal/engine.version`. `enginetable.py` lists the commit of each stable release.
The engine holds other commits too (Skia's, Dart's), so a string counts only where the
table has it.

Checked on the Android arm64 engines of Flutter 3.7.12, 3.19.6, 3.27.4, 3.44.4 and
3.50.4 and on the iOS arm64 engine of 3.27.4: each holds its own tag's commit.

Nothing is guessed. A snapshot with no engine beside it, an engine whose commit is not
in the table and an engine of another Dart release than the snapshot's are each
reported as unknown, with the reason.
"""
from __future__ import annotations

import contextlib
import os
import re
import zipfile
import zlib

from .enginetable import RELEASES
from .errors import InputError
from .source import Room, Source, open_inner, shown

_COMMIT = re.compile(rb"(?<![0-9a-f])[0-9a-f]{40}(?![0-9a-f])")
_CHUNK = 1 << 20
#: How many bytes before a chunk are scanned again with it, so that a commit lying
#: across two chunks is found: one less than a commit and the byte after it.
_OVERLAP = 40
#: The most of an engine that is read. A stripped engine is about 11 MB and one with its
#: symbols about 170 MB.
MAX_ENGINE_BYTES = 600_000_000

#: The engine beside each snapshot member: the name the snapshot ends in, and the name
#: the engine has in its place.
_SIBLINGS = (("libapp.so", "libflutter.so"),
             ("App.framework/App", "Flutter.framework/Flutter"))

try:
    from lzma import LZMAError as _LZMAError
except ImportError:                                # a Python built without lzma
    _LZMAError = zlib.error
#: What zipfile raises on a broken or hostile member. The two inflate errors derive
#: from Exception alone.
_UNREADABLE = (zipfile.BadZipFile, OSError, EOFError, NotImplementedError, RuntimeError,
               zlib.error, _LZMAError)

KNOWN, UNKNOWN = "known", "unknown"


def _by_commit() -> dict:
    out = {}
    for release, (commit, dart) in RELEASES.items():
        out.setdefault(commit, []).append((release, dart))
    return out


def _version_key(v: str) -> tuple:
    return tuple(int(x) for x in v.split("."))


def engine_name(member: str):
    """The engine's member or file name for a snapshot's, or None."""
    for snap, engine in _SIBLINGS:
        if member.endswith(snap):
            return member[:len(member) - len(snap)] + engine
    return None


def commits_in(chunks) -> list:
    """Every string of exactly 40 hex digits in a stream of byte chunks, sorted."""
    found, tail = set(), b""
    for chunk in chunks:
        buf = tail + chunk
        for m in _COMMIT.finditer(buf):
            # A match touching the end may go on in the next chunk: it is read again
            # there with the bytes that follow it.
            if m.end() < len(buf):
                found.add(m.group().decode("ascii"))
        tail = buf[-_OVERLAP - 1:]
    found.update(m.group().decode("ascii") for m in _COMMIT.finditer(tail + b"\0"))
    return sorted(found)


def _file_chunks(fh, limit: int):
    left = limit
    while left > 0:
        chunk = fh.read(min(_CHUNK, left))
        if not chunk:
            return
        left -= len(chunk)
        yield chunk


def _engine_commits(src: Source):
    """(where the engine was read from, its 40 digit strings), or (None, the reason
    there is none)."""
    if src.path is None:                           # a member of an APK or IPA
        name = engine_name(src.member or "")
        if name is None:
            return None, "no engine library is known for this snapshot's name"
        try:
            with contextlib.ExitStack() as opened:
                z = opened.enter_context(zipfile.ZipFile(src.origin))
                where = src.origin
                if src.inner:
                    # A split bundle: the engine is in the APK the snapshot is in.
                    where = f"{src.origin}!{shown(src.inner)}"
                    z = opened.enter_context(open_inner(
                        src.origin, z, z.getinfo(src.inner), Room(src.origin)))
                try:
                    info = z.getinfo(name)
                except KeyError:
                    # The words a bare library gets too: one snapshot prints one
                    # `info` whether it was read from an archive or from a file.
                    return None, f"no {shown(name.rsplit('/', 1)[-1])} beside it"
                if info.file_size > MAX_ENGINE_BYTES:
                    return None, f"{shown(name)} is too large to read"
                with z.open(info) as fh:
                    got = commits_in(_file_chunks(fh, info.file_size))
        except (*_UNREADABLE, InputError, KeyError) as exc:
            return None, f"cannot read {shown(name)}: {exc}"
        return f"{where}!{shown(name)}", got
    name = engine_name(src.path.replace(os.sep, "/"))
    if name is None:
        return None, "no engine library is known for a file of this name"
    path = name.replace("/", os.sep)
    if not os.path.isfile(path):
        return None, f"no {os.path.basename(path)} beside it"
    try:
        with open(path, "rb") as fh:
            got = commits_in(_file_chunks(fh, MAX_ENGINE_BYTES))
    except OSError as exc:
        return None, f"cannot read {path}: {exc.strerror}"
    return path, got


def _dart_agrees(dart: str, epoch) -> bool:
    """Whether a Flutter release's Dart is one that writes the snapshot's hash. True
    where the registry does not say which releases write it."""
    stated = getattr(epoch, "releases", "") or getattr(epoch, "dart", "") or ""
    ends = re.findall(r"\d+\.\d+\.\d+", stated)
    if not ends or not re.fullmatch(r"\d+\.\d+\.\d+", dart):
        return True
    return _version_key(ends[0]) <= _version_key(dart) <= _version_key(ends[-1])


def flutter_release(src: Source, epoch=None) -> dict:
    """What the engine beside `src` says of the Flutter release.

    `status` is "known" with `releases` (more than one where two tags share an engine)
    and `dart`, or "unknown" with `reason`. `engine` is the commit, `engine_file` where
    it was read."""
    out = {"status": UNKNOWN, "releases": [], "dart": None, "engine": None,
           "engine_file": None, "reason": None, "table": len(RELEASES),
           "table_newest": max(RELEASES, key=_version_key)}
    where, got = _engine_commits(src)
    if where is None:
        out["reason"] = got
        return out
    out["engine_file"] = where
    table = _by_commit()
    hits = [c for c in got if c in table]
    if len(hits) != 1:
        out["reason"] = (
            f"the engine holds no commit of the {len(RELEASES)} stable releases in the "
            f"table (3.7.0 to {out['table_newest']}): a newer release, a beta or an "
            f"engine built elsewhere" if not hits else
            "the engine holds the commits of more than one release")
        return out
    rows = sorted(table[hits[0]], key=lambda r: _version_key(r[0]))
    out["engine"] = hits[0]
    darts = sorted({d for _r, d in rows})
    if epoch is not None and not all(_dart_agrees(d, epoch) for d in darts):
        out["reason"] = (
            f"the engine is Flutter {' or '.join(r for r, _d in rows)} "
            f"(Dart {', '.join(darts)}) and the snapshot is Dart "
            f"{getattr(epoch, 'releases', '') or epoch.dart}: not the engine this "
            f"snapshot was built for")
        return out
    out.update(status=KNOWN, releases=[r for r, _d in rows],
               dart=darts[0] if len(darts) == 1 else None)
    return out
