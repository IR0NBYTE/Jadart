"""Whole-binary export: writes everything recovered from an app as a source tree.

The input is an APK, an IPA, a libapp.so or an iOS App binary. Decompiled code goes under
sources/, in directories that mirror the program's own packages, and the supporting dumps
go beside it:

    out/
      sources/                    one file per library, mirroring its url
        myapp/main.dart           package:myapp/main.dart
        flutter/src/widgets/...   package:flutter/src/widgets/...
        dart/core.dart            dart:core
        _ranges/0x1eebac.dart     code no library is known for, by address
        _ranges/stubs.dart        the VM stubs the snapshot names
      assets/                     the Flutter asset bundle, unwrapped and decoded
      assets.txt                  what each asset is, and which are worth opening
      container.txt               what else is in the container, and what reads it
      strings.txt                 the recovered identifier and literal pool
      pool.txt                    ObjectPool entries that resolve to a name
      constants.txt               the elements behind each const[N] label
      selectors.txt               virtual-dispatch selector offsets -> names
      index.txt                   a line for each function, with --index (treeindex.py)
      reader_notes.txt            the names and comments a reader gave, if any
      summary.txt                 what was recovered, and what was not

Of the container's other files only the Flutter asset bundle is written out, because its
gzipped NOTICES and binary AssetManifest are decoded on the way. The rest is listed in
container.txt with the tool that reads it.

A library url becomes a path by these rules: `package:` is stripped, `dart:core` goes to
`dart/core.dart`, a generated file is named from its `.dart_tool` directory on, and an
obfuscated library has its token as a filename.
"""
from __future__ import annotations

from .errors import InputError, JadartError
from .fill import visible
from .fillwalk import own_strings

import contextlib
import os
import re
import sys
import unicodedata
from typing import NamedTuple

#: Every text file jadart writes is UTF-8 with LF endings, on every platform, so the same
#: input exports to the same bytes wherever it runs. The locale's encoding may be unable
#: to represent a recovered string, which is arbitrary bytes out of the binary, so the
#: encoding is fixed and what it cannot hold is escaped.
TEXT_OUT = {"encoding": "utf-8", "errors": "backslashreplace", "newline": "\n"}


def is_framework(url: str) -> bool:
    """True for a library that ships with Dart or Flutter rather than with the app.

    Both spellings have to be matched: "dart:core" for a library the snapshot names by
    url, and the dotted name ("dart.core", "dart._internal") for the internal patch
    libraries, which carry no url."""
    return (url.startswith("dart:") or url.startswith("dart.")
            or url.startswith("package:flutter"))


def library_path(url: str) -> str:
    """Library url -> relative file path; the rule is in the module docstring."""
    if url.startswith("package:"):
        rel = url[len("package:"):]
    elif url.startswith("dart:"):
        rel = "dart/" + url[len("dart:"):] + ".dart"
    elif url.startswith("file:///"):
        i = url.find("/.dart_tool/")
        rel = url[i + 1:] if i >= 0 else url.rsplit("/", 1)[-1]
    elif re.fullmatch(r"dart\.[\w.]+", url):
        # Internal patch libraries carry a dotted name and no url: dart.core,
        # dart._internal. They own the private VM classes (_RegExp, _SendPort), so they
        # are placed beside their dart: siblings.
        rel = "dart/" + url[len("dart."):].replace(".", "/") + ".dart"
    else:
        # obfuscated builds reduce the url to a token with no path in it
        rel = re.sub(r"[^\w.\-]", "_", url) + ".dart"
    if not rel.endswith(".dart"):
        rel += ".dart"
    return _safe_relpath(rel)


#: Windows treats these as devices whatever the extension, so a library called `con` would
#: give a file that cannot be created or opened. COM0, LPT0 and the superscript digits are
#: among them too.
_WIN_RESERVED = frozenset(
    ["con", "prn", "aux", "nul"]
    + [f"{d}{i}" for d in ("com", "lpt") for i in "0123456789\u00b9\u00b2\u00b3"])
#: Illegal in a Windows filename. A lone surrogate is no character, so no filesystem can
#: name a file with it.
_BAD_CHARS = re.compile(r'[<>:"|?*\x00-\x1f\ud800-\udfff]')
#: The longest path component, in UTF-8 bytes, which is what ext4 counts towards its limit
#: of 255. The library url is untrusted text out of the snapshot.
_MAX_COMPONENT = 120
#: The longest relative path a library is written to, in UTF-8 bytes. A url can nest to
#: any depth, and macOS takes 1024 bytes in one path, the output directory included (#96).
#: `_safe_relpath` says what gives way.
_MAX_PATH = 400
#: The most directories a library path goes down. Each one has to be made on disk and
#: remembered while paths are checked.
_MAX_DEPTH = 16


def _safe_relpath(rel: str, fallback: str = "unnamed.dart") -> str:
    """A library url turned into a relative path that cannot leave the output directory.
    Also used for an asset's name (#104). `fallback` is the filename for a name that comes
    to nothing.

    The name comes out of an untrusted binary. It is split on the backslash as well as
    "/", since Windows takes both as separators and a `..` between backslashes would
    otherwise escape there.
    """
    parts = []
    raws = re.split(r"[/\\]", rel)
    for i, raw in enumerate(raws):
        if raw in ("", ".", ".."):
            continue
        p = _BAD_CHARS.sub("_", raw)
        # a drive letter or a trailing dot/space, both of which Windows strips silently
        p = p.rstrip(". ")
        if len(p.encode("utf-8")) > _MAX_COMPONENT - 1:
            # Cut on a character, one byte short of the bound to leave room for the `_`
            # below. The cut can leave a dot or a space at the end.
            p = p.encode("utf-8")[:_MAX_COMPONENT - 1].decode("utf-8", "ignore")
            p = p.rstrip(". ")
        if not p:
            continue
        # After the cut, which can leave a bare `nul` where there was more.
        stem = p.split(".", 1)[0].lower()
        if stem in _WIN_RESERVED:
            p = "_" + p
        parts.append(p)
        last = i == len(raws) - 1
    if not parts:
        return fallback
    if not last:
        # The file's own name came to nothing, and the directory above it is not a file.
        parts.append(fallback)
    # Too deep or too long: the deepest directories give way and the file keeps its name,
    # so the path still starts with its package. The length is counted as it goes, since
    # joining a url's many components again for each one dropped is quadratic.
    room = _MAX_PATH - len(parts[-1].encode("utf-8"))
    keep = []
    for p in parts[:-1][:_MAX_DEPTH]:
        room -= len(p.encode("utf-8")) + 1
        if room < 0:
            break
        keep.append(p)
    return os.path.join(*keep, parts[-1])


def _fold(rel: str) -> str:
    """The form under which two paths are the same file on some platform: macOS and
    Windows ignore case, and macOS also ignores how an accented character is composed.
    This is Unicode's canonical caseless match. It has to decompose, since composed
    forms of one APFS name can fold apart."""
    return unicodedata.normalize("NFD", unicodedata.normalize("NFD", rel).casefold())


def unique_paths(rels, reserved=()) -> dict:
    """Each path, mapped to the path it is written to. `reserved` are paths jadart writes
    itself beside them, and a path that lands on one gives way to it (#104).

    Two libraries can need one file: obfuscated names such as `Ahd` and `ahd` are one file
    on macOS and Windows. And one library can need as a file what another needs as a
    directory: `package:a/b` writes `a/b.dart`, and `package:a/b.dart/c` needs `a/b.dart`
    as a directory (#96).

    So every path is made unique under `_fold`. The first in sorted order keeps its
    own, and a path some library needs as a directory keeps it for that. The file that
    gives way takes `~N` before `.dart` (or its last extension), never a name another
    has. The rule ignores the platform, so the output is the same on all of them.
    Assets take the same rule."""
    rels = sorted(set(rels))
    return dict(zip(rels, unique_each(rels, reserved)))


def needed_dirs(rels) -> set:
    """Every directory the paths need, folded (see _fold)."""
    dirs = set()
    for r in rels:
        d = os.path.dirname(r)
        while d and _fold(d) not in dirs:
            dirs.add(_fold(d))
            d = os.path.dirname(d)
    return dirs


def unique_each(rels, reserved=()) -> list:
    """unique_paths for a list that can hold one path more than once, as an archive's
    members can. The result is in the list's order, and each copy after the first is a
    file of its own."""
    names = {_fold(r) for r in rels} | {_fold(r) for r in reserved}
    dirs = needed_dirs(set(rels))
    taken, nxt = {_fold(r) for r in reserved}, {}
    out = [None] * len(rels)
    for i in sorted(range(len(rels)), key=lambda i: rels[i]):    # stable: the first keeps
        r = rels[i]
        k = _fold(r)
        new = r
        if k in taken or k in dirs:
            head, name = os.path.split(r)
            stem, ext = ((name[:-5], ".dart") if name.endswith(".dart")
                         else os.path.splitext(name))
            # Each base counts on from where it got to. Starting again at 2 would be
            # quadratic for many copies of one name.
            base = _fold(os.path.join(head, stem))
            n = nxt.get(base, 2)
            while True:
                new = os.path.join(head, f"{stem}~{n}{ext}")
                k = _fold(new)
                n += 1
                if k not in taken and k not in names and k not in dirs:
                    break
            nxt[base] = n
        taken.add(k)
        out[i] = new
    return out


#: Every name an export writes at the top of its directory (the layout above, and
#: container.py's assets). The writers only add files, so an earlier export has to be
#: removed first or the two trees would mix (#595).
EXPORT_NAMES = ("sources", "assets", "assets.txt", "container.txt", "strings.txt",
                "pool.txt", "constants.txt", "selectors.txt", "index.txt",
                "reader_notes.txt", "summary.txt")


#: The third line of the summary.txt of an export that has not finished, or never did.
UNFINISHED = ("unfinished  this export was stopped before it was whole; run it again "
              "with --replace")


def _previous_export(outdir: str) -> list:
    """The names of EXPORT_NAMES that `outdir` already holds, in that order. Of an
    index.txt only one that `--index` wrote counts, since an earlier release wrote none
    and a user's own would be removed for it."""
    if not os.path.isdir(outdir):
        return []
    from .treeindex import is_index
    return [n for n in EXPORT_NAMES if os.path.lexists(os.path.join(outdir, n))
            and (n != "index.txt" or is_index(os.path.join(outdir, n)))]


def _shown(path) -> str:
    """The user's path as a file of the export shows it: a character that would break
    the line, or hide or reorder text, is written as \\uXXXX (fill.visible). A name
    on disk can hold a newline, and summary.txt is read line by line. A backslash
    stays one, so that a Windows path reads as it was typed."""
    from .fill import visible
    return visible(str(path), backslash=False)


def _refusal(outdir, why: str) -> InputError:
    """The InputError for an export into `outdir` that cannot be made."""
    return InputError(f"{_shown(outdir)}: {why}")


def _os_refusal(outdir, verb: str, exc: OSError, path) -> InputError:
    """The same for a file or directory the system would not let it make or remove."""
    return _refusal(outdir, f"cannot {verb} the export there: {exc.strerror or exc}: "
                            f"{_shown(exc.filename or path)}")


def _wrote_summary(outdir: str) -> bool:
    """Whether `outdir` holds the summary.txt an export writes: its first line names
    the source and its second the epoch. Only that proves the names beside it are an
    export's. An `assets/` or `sources/` without one may be the user's own, in a
    Flutter project say, and `--replace` must not remove it."""
    try:
        with open(os.path.join(outdir, "summary.txt"), encoding="utf-8",
                  errors="replace") as fh:
            head = [fh.readline() for _ in range(2)]
    except OSError:
        return False
    return head[0].startswith("source ") and head[1].startswith("epoch ")


def _unfinished(outdir: str) -> bool:
    """Whether the summary.txt in `outdir` is the one an export starts with."""
    try:
        with open(os.path.join(outdir, "summary.txt"), encoding="utf-8",
                  errors="replace") as fh:
            return [fh.readline() for _ in range(3)][2].rstrip("\n") == UNFINISHED
    except OSError:
        return False


def _remove_previous(outdir: str, names: list) -> None:
    """Remove what an earlier export wrote, and only that. Anything else in the
    directory is the user's and stays."""
    import shutil
    for n in names:
        p = os.path.join(outdir, n)
        try:
            if os.path.isdir(p) and not os.path.islink(p):
                shutil.rmtree(p)
            else:
                os.remove(p)
        except OSError as exc:
            raise _os_refusal(outdir, "replace", exc, p) from exc


def _check_outdir(outdir: str, replace: bool = False) -> list:
    """Refuse an output directory that cannot be one, before anything is recovered.
    Returns the names an earlier export left there, for the caller to remove just before
    it writes the first file, so a bad input never costs the old tree.

    It raises InputError where the path, or one above it, is a file (#96), and where
    the directory already holds an export, unless `replace` is given (#595). `replace`
    counts only when the summary.txt says an export wrote it, since the names alone may
    be the user's (`_wrote_summary`). What cannot be seen here, such as a missing write
    permission, is the same InputError where the files are written."""
    if os.path.lexists(outdir) and not os.path.isdir(outdir):
        raise _refusal(outdir, "is not a directory, so jadart cannot export into it")
    old = _previous_export(outdir)
    if old and not _wrote_summary(outdir):
        raise _refusal(outdir, f"holds {', '.join(old)} but no summary.txt of an "
                       "export, so jadart cannot tell they are its own; give another "
                       "directory with -o")
    if old and not replace:
        what = "an unfinished export" if _unfinished(outdir) else "an export"
        raise _refusal(outdir, f"already holds {what} ({', '.join(old)}); give "
                       "--replace to write over it, or another directory with -o")
    up = os.path.dirname(os.path.abspath(outdir))
    while not os.path.lexists(up):
        parent = os.path.dirname(up)
        if parent == up:
            # The root itself is missing: a drive or a share that is not there.
            raise _refusal(outdir, f"cannot export there: {_shown(up)} does not exist")
        up = parent
    if not os.path.isdir(up):
        raise _refusal(outdir, f"cannot export there: {_shown(up)} is not a directory")
    return old


@contextlib.contextmanager
def _writing(outdir: str, path: str):
    """open(path, "w") for a file of the export. A failure to write it (permission, a
    full disk) is an InputError naming the output directory."""
    try:
        with open(path, "w", **TEXT_OUT) as fh:
            yield fh
    except OSError as exc:
        raise _os_refusal(outdir, "write", exc, path) from exc


def _makedirs(outdir: str, path: str) -> None:
    try:
        os.makedirs(path, exist_ok=True)
    except OSError as exc:
        raise _os_refusal(outdir, "write", exc, path) from exc


#: The least code, in bytes, that makes a worker process worth starting: half a second
#: of lifting. With less for each, an export gets no shorter: four small exports took
#: as long with 8 to 16 KB for each worker as with 17, and two of them a tenth longer
#: with 23. A worker costs little to start, a fork of 1 to 5 ms and 10 to 40 ms of
#: pages copied, and more to run: 0.1 to 0.7 s of work that another worker does too
#: (docs/performance.md).
_JOB_CODE = 16 << 10


#: The most code, in bytes, of a class that goes to one worker whole. A class with more
#: goes out as runs of its methods with at most this much each, a method not cut, and
#: the first process puts their text together in order (`_Part`). A class was one piece
#: of work whatever its size, and an export ended no sooner than the worker that had
#: its longest class: 1.55 s after the first fork for an app's own 958 KB of code, a
#: quarter of them in one class, with 16 workers and with 32. In runs of 8 KB they end
#: after 1.32 and 0.78 s. With runs of 16 KB four such exports end 0.1 to 0.3 s later
#: with 32 workers, by the time each method took, and with 4 KB no sooner than with
#: 8: the longest method decides (docs/performance.md).
_CLASS_CODE = 8 << 10


#: How many code ranges a file of sources/_ranges/ holds.
_FILE_RANGES = 300


class _Code(NamedTuple):
    """A function printed outside its class, or a code range no function is known for."""
    name: str
    ref: int            # the owner of its Code, -1 where there is none
    cr: object          # its CodeRange, None for a function without code
    note: str           # what the snapshot says it belongs to


class _Part(NamedTuple):
    """Rows `lo` to `hi` of a class too long for one worker (`_CLASS_CODE`), as one item
    of an export's work. The text of the class is the text of its parts in order, each
    on the line after the one before."""
    k: object
    lo: int
    hi: int


def _function_notes(fr):
    """A function (owner ref, function ref) -> the comment over a function printed outside
    its class: the class, and for a closure the functions it is written in, outermost
    last.

    A ClosureData names the function its closure was made in (raw_object.h,
    parent_function). An obfuscated build keeps null there for most."""
    from .callgraph import owner_class
    from .program import _KIND_INDEX
    S = fr.names
    classes = {ref: S.get(nr, "") for ref, nr, _cid, _s in fr.classes}
    funcs = {ref: (S.get(nr, ""), kt & 0x1F) for ref, nr, _ow, kt in fr.functions}
    tear_off = _KIND_INDEX["ImplicitClosureFunction"]

    def note(owner, ref) -> str:
        out = []
        cls = classes.get(owner_class(fr, owner))
        if cls and cls != "::":                 # the class of a library's top level
            out.append(f"class {cls}")
        seen = {ref}
        while True:
            kind = funcs.get(ref, ("", -1))[1]
            ref = fr.closure_parent.get(fr.func_data.get(ref))
            if ref not in funcs or ref in seen or not funcs[ref][0]:
                return ", ".join(out)
            seen.add(ref)
            out.append(("tear-off of " if kind == tear_off else "in ") + funcs[ref][0])
    return note


def _stub_notes(fr):
    """A function from an owner ref to what the Code is when no Function owns it: the
    VM gives an allocation stub its Class for owner and a type testing stub its type."""
    S = fr.names
    classes = {ref: S.get(nr, "") for ref, nr, _cid, _s in fr.classes}
    kinds = ("TypeCid", "FunctionTypeCid", "RecordTypeCid", "TypeParameterCid")
    types = [(a, b) for a, b, _cid, name in fr.spans if name in kinds]

    def note(ref) -> str:
        if ref in classes:
            return "allocation stub" + (f" of {classes[ref]}" if classes[ref] else "")
        return ("type testing stub" if any(a <= ref < b for a, b in types) else "")
    return note


def _kept(lines, spans) -> dict:
    """{helper: {"lines", "bodies"}} for each of dartspell.KEPT: how many lines of the
    bodies at `spans` (start, end) of `lines` call it, and how many bodies hold any.
    Counted per piece and added up in order, so the counts do not depend on `jobs`."""
    from .dartspell import KEPT, kept
    out = {w: {"lines": 0, "bodies": 0} for w in KEPT}
    for a, b in spans:
        seen = set()
        for ln in lines[a:b]:
            w = kept(ln)
            if w:
                out[w]["lines"] += 1
                seen.add(w)
        for w in seen:
            out[w]["bodies"] += 1
    return out


class _NoEngine:
    """What `export` asks of the native engine, where there is none: no body."""

    refused = None

    def body(self, cr, ref, lone, most, depth):
        return None

    def close(self):
        pass


def _apart(lines, spans, pad) -> bool:
    """Whether dartspell.spell reads `lines`, some rows of a class with their bodies at
    `spans`, as export printed them: a body from its header to the brace `pad` deep
    under it, and no body anywhere else. Then it spells the lines of a part of a class
    as it spells them in the whole class. A name out of the snapshot could look like a
    header, or a line of a body like its end, and the speller would then be in another
    place at the end of the part than this part's printer."""
    from .dartspell import _HEADER
    end, at = pad + "}", 0
    for a, b in spans:                  # the header is the line before, the brace `b`
        m = _HEADER.match(lines[a - 1])
        if (m is None or m.group(1) != pad or end in lines[a:b]
                or any(_HEADER.match(ln) for ln in lines[at:a - 1])):
            return False
        at = b + 1
    return not any(_HEADER.match(ln) for ln in lines[at:])


def _joined(parts: list) -> tuple:
    """What `render` gives for a class, from what it gave for its parts, in order."""
    held = parts[0][3]
    if held is not None:
        held = {w: {what: sum(p[3][w][what] for p in parts) for what in n}
                for w, n in held.items()}
    places, at = [], 0                  # the lines of a part are after those before it
    for p in parts:
        places += [(at + line, *rest) for line, *rest in p[5]]
        at += p[0].count("\n") + 1 if p[5] else 0
    return ("\n".join(p[0] for p in parts), sum(p[1] for p in parts),
            sum(p[2] for p in parts), held, sum(p[4] for p in parts), places)


def _pieces(ks: list, sizes: list, most: int, jobs: int) -> tuple:
    """(`ks` cut into up to `most` runs, the order to hand them out in): the work of an
    export as its `jobs` workers take it. `sizes` is how much code each item holds.

    The runs get shorter: each takes 1 - ((m - 1) / m) ** 1.5 of the code that is left
    when it starts, m being the runs still to cut. Of 256 the first so holds one and a
    half times the mean and the last a sixteenth of it.

    The export ends when the last worker is done with the last run it took, and the
    others wait for it. With runs of one length taken in the order of the files that
    wait was 0.4 to 0.7 s of an export on 16 CPUs: an item is not cut, so a function
    with the code of four runs could be among the last taken (docs/performance.md).

    So the runs go out in the order of `ks`, which is the order the files are written
    in, but for those that are long for their place: such a run is taken as much
    earlier as it has to be (`_order`)."""
    left = whole = sum(sizes)
    pieces, held = [[]], [0]
    for k, n in zip(ks, sizes):
        m = most - len(pieces) + 1
        # In whole numbers, so that every machine cuts at the same items.
        if m > 1 and left and left * left * m ** 3 <= whole * whole * (m - 1) ** 3:
            pieces.append([])
            held.append(0)
            whole = left
        pieces[-1].append(k)
        held[-1] += n
        left -= n
    return pieces, _order(held, jobs)


def _order(held: list, jobs: int) -> list:
    """The order `jobs` workers take runs with `held` code each in: their own, a run
    moved up only where it would be the last one done.

    A run does not end the export late where the code behind it in the order keeps
    the other workers busy as long as it takes: jobs - 1 times its own code, and
    twice that here, since a run took 0.6 to 1.7 times the mean time for its code in
    three exports. The order is made from its end: each place is for the last run
    that may stand there, and for the shortest one left where none may. Where the
    workers are many for the code, that is longest first.

    Longest first for all, the first file was written late: the runs that end with a
    long class are longer than the first one, with 4 workers a third of the work of a
    6 MB library, and the first process held their answers until then. By the times
    of 43 exports replayed, this order ends within 0.03 s of longest first, and is
    done with the first run when the order of the files is."""
    left, back, behind = set(range(len(held))), [], 0
    while left:
        j = max((j for j in left if 2 * (jobs - 1) * held[j] <= behind),
                default=None)
        if j is None:
            j = min(left, key=lambda r: (held[r], -r))
        back.append(j)
        left.discard(j)
        behind += held[j]
    return back[::-1]


def _rendered(render_piece, ks: list, size, jobs, before=None):
    """Yield for each item of `ks`, a class or a _Code, in order, what a worker process
    rendered of it, or None where the caller has to render it. Every item is None where a
    single process is asked for or is all there can be.

    The items go out in up to workers.MAX_PIECES runs (`_pieces`). `before` is called
    before the first worker starts, and not at all where none does."""
    from .workers import MAX_PIECES, automatic, can_fork, spread
    if jobs is None:
        jobs = automatic()
    if jobs > 1 and can_fork():
        sizes = [size(k) for k in ks]
        jobs = min(jobs, sum(sizes) // _JOB_CODE)
        if jobs > 1:
            pieces, order = _pieces(ks, sizes, MAX_PIECES, jobs)
            if before is not None:
                before()
            yield from spread(render_piece, pieces, jobs, order)
            return
    for _k in ks:
        yield None


def export(path, outdir: str, tier: int = 3, app_only: bool = False,
           max_methods: int = None, progress=None, label: str = None,
           container: str = None, sigs: str = None, jobs: int = 1,
           dart: bool = False, replace: bool = False,
           sigs_any_release: bool = False, index: bool = False,
           notes=None) -> dict:
    """Recover everything and write it to `outdir`. Returns a stats dict.

    Every code range of the binary is printed once. A function its class does not list,
    because the snapshot gives it a PatchClass for owner, comes after the classes of its
    library, and code no library is known for goes to sources/_ranges/ by address.
    `max_methods` cuts each class there, which the class and summary.txt then say.

    `jobs` is the most processes that render, None for as many as suit the machine
    (workers.automatic); little code starts fewer (`_JOB_CODE`). The tree is the same
    whatever it is: this process does all the writing, in order, and renders itself what
    a worker could not.

    `dart` prints tier 3 in the spelling the Dart parser takes (dartspell): the same text,
    token for token, and `dartspell.unspell` gives the default tree back.

    `index` writes index.txt beside the tree, which is the same with it and without it
    (treeindex.py).

    `notes` is what a reader gave the binary (notes.Notes): the names and comments go
    on over the finished text of a body, so all else of the tree is as without them.

    `container` is the apk/ipa the snapshot came out of, when there was one. Its Flutter
    assets are unpacked and the rest is inventoried (container.py).

    An `outdir` that already holds an export is refused, unless `replace` is given:
    then what the earlier export wrote (EXPORT_NAMES) is removed just before the first
    file is written (#595)."""
    from .branches import exits, row_kinds
    from .vmstubs import thread_jumps
    from .disasm import shared_bodies, shared_label, shared_note
    from .disasm import (load_instructions, disassemble_range, build_pool_map,
                         render_body, annotate, truncated_by, addr_label, rebaser,
                         cut_end, monomorphic_entry, MAX_INSNS, sub_label,
                         va_of)
    from .signatures import names_with_signatures
    from .cfg import render_function
    from .expr import (image_target, lift_function, make_arity_resolver,
                       make_return_resolver)
    from .dispatch import origin_element, recover_selectors
    from .fields import (recover_accessors, recover_allocations, recover_casts,
                         recover_fields)
    from .program import build_program
    from .serve import headroom

    if dart:
        from .dartspell import KEPT, PREAMBLE, spell
    if index:
        from . import treeindex
    old = _check_outdir(outdir, replace)
    image, fr, hdr = load_instructions(path)
    from .disasm import require_tier
    require_tier(image, tier)
    if sigs:
        from .signatures import with_identifiers
        fr = with_identifiers(path, image, fr, hdr, sigs, sigs_any_release)
    given = notes.on(image, fr, hdr) if notes else None
    prog = build_program(fr, hdr)
    S = fr.names                         # names, as printed (#74)

    # Loaded once for every class: program.decompile_class reads the whole snapshot again
    # on each call.
    pc_to_name, signote = names_with_signatures(image, fr, sigs)
    # Tiers 1 and 2 only print a name, so a given one can stand in the table.
    named_so = given.listed(pc_to_name) if given else pc_to_name
    pool_map = build_pool_map(fr, getattr(image, "arch", None), image)
    arity = make_arity_resolver(image) if tier >= 3 else None
    returns = make_return_resolver(image, fr) if tier >= 3 else None
    selectors = recover_selectors(image, fr, hdr) if tier >= 3 else None
    from .program import EntryNames, _elsewhere
    entry = EntryNames(image, fr, hdr.epoch, arity) if tier >= 3 else None
    layout = recover_fields(fr, getattr(image, "arch", None)).unshare(image, fr)
    layout.add_accessor_names(recover_accessors(image, fr, layout))
    allocs = recover_allocations(image, fr, layout) if tier >= 3 else None
    casts = recover_casts(image, fr, layout) if tier >= 3 else None
    thread = thread_jumps(image)

    def printer():
        """How a body writes a code address. The names of callees behind it are read at
        the first question, which is a body's: what stops that is said where the body
        stands, after the files before it. With given names a call to a function that has
        one is marked, here and in the engine (notes.Given.printer)."""
        show = rebaser(image, fr if tier >= 3 else None)
        return given.printer(show, pc_to_name) if given and tier >= 3 else show

    # The native engine, where one is built for this machine, lifts the bodies of tier 3
    # from these same tables. What it does not answer, Python lifts (native/lifts.py),
    # and all of them where the engine is not to be had, whatever the reason.
    native = _NoEngine()
    if tier >= 3:
        try:
            from .native import lifts as _lifts
            native = _lifts.start(image, fr, pc_to_name, pool_map, arity, entry, returns,
                                  selectors, layout, allocs, casts, thread, printer(),
                                  jobs)
        except Exception:
            pass
        if progress is not None and native.refused and sys.stderr is not None:
            # An engine was built here and is not used: whoever built it is told why,
            # once. Not a word under -q or where there is no engine, and the tree is
            # the same either way.
            from .console import paint
            try:
                print(paint("// native engine not used: " + native.refused, "dim",
                            stream_err=True), file=sys.stderr, flush=True)
            except (OSError, ValueError):
                pass                    # nobody reads it: the export goes on

    # By the class, also for a function whose owner is a PatchClass of it: it is a
    # method of that class, as `classes` and `decompile` list it (callgraph.owner_class).
    from .callgraph import owner_class as _class_of
    methods: dict = {}
    for ref, nr, ow, kt in fr.functions:
        nm = S.get(nr, "")
        if nm:
            methods.setdefault(_class_of(fr, ow), []).append((nm, ref, kt))

    shared = shared_bodies(image, fr)

    def render(k, lo=0, hi=None) -> tuple:
        """(text, bodies in it, bytes of code they print, what of it is kept as text,
        bodies cut at MAX_INSNS, where its rows are) for a class or a _Code. The fourth
        is _kept's count with `dart`, else None. The last has (line in the text, lines,
        strings, more strings) for each row with `index`, else nothing.

        `lo` and `hi` are the rows of a class to print, for one that goes out in parts
        (`_Part`). The first part begins with the head of the class and the last ends
        with its foot. No row's text hangs on another row, so the text of the class is
        that of its parts in order. With `dart` that takes a speller that is between
        two bodies where a part ends (`_apart`): where it is not, the answer is None,
        and the class is printed whole."""
        lone = isinstance(k, _Code)
        whole = True
        if lone:
            out, rows = [f"// {k.note}"] if k.note else [], [k]
            # Nothing else prints this code, so it is not cut at MAX_INSNS.
            pad, depth, most = "", 1, (k.cr.size or 512) + 1 if k.cr else 0
        else:
            rows = class_rows(k)
            listed, last = len(rows), hi is None or hi >= len(rows)
            whole = last and not lo
            out, rows = ([] if lo else class_head(k)), rows[lo:hi]
            pad, depth, most = "  ", 2, MAX_INSNS
        bodies = printed = cuts = 0
        spans = []                       # where each body's lines are in `out`
        places = []
        for disp, ref, cr, _note in rows:
            # The engine reads the code and lifts it in one go (native/glue.py: body).
            # Where it does not answer, Python does both as it always did.
            got = native.body(cr, ref, lone, most, depth) if cr is not None else None
            if got is None:
                dis = disassemble_range(image, cr, most) if cr is not None else None
                if not dis:
                    out.append(f"{pad}{disp}();  // " + (_elsewhere(image, fr, ref) or
                               "no code (inlined, abstract, or no range)"))
                    if index:
                        places.append((len(out), 1, [], 0))
                    continue
                seen, cut = len(dis), truncated_by(cr, dis, most)
                end = getattr(dis, "end", None)     # the rows of x86_64 are of any length
            else:
                seen, cut, end, params, body = got
            bodies += 1
            cuts += bool(cut)
            printed += min(cr.size, 4 * seen if end is None else end - cr.pc_offset)
            note = f", TRUNCATED: {seen} of {seen + cut} instructions" if cut else ""
            if not lone and cr.pc_offset in shared:
                note += f", the code of {len(shared[cr.pc_offset])} functions"
            if got is None:
                body = None
                if tier >= 3:
                    ann = annotate(dis, pc_to_name, pool_map, kinds=row_kinds(image, dis))
                    body = lift_function(ann, pool_map,
                                         receiver=entry.names(cr),
                                         arity=arity, indent="  ", depth=depth,
                                         selectors=selectors,
                                         arch=getattr(image, "arch", None),
                                         fields=(layout.for_function(ref) if lone
                                                 else layout.for_member(ref)),
                                         allocs=allocs, casts=casts,
                                         show=printer(),
                                         cut_end=cut_end(cr, dis, most),
                                         returns=returns,
                                         mono=monomorphic_entry(image, cr),
                                         stack=entry.stack(cr), thread=thread)
                # As program.decompile_class: the tier 3 body's own names, else empty.
                params = entry.params(cr, body) if entry is not None else ""
            if tier == 2:
                ann = annotate(dis, named_so, pool_map, kinds=row_kinds(image, dis))
                body = render_function(ann, exits=exits(image, dis),
                                       cut_end=cut_end(cr, dis, most), indent="  ",
                                       depth=depth, show=printer())
            elif body is None:
                body = render_body(dis, named_so, pool_map, indent=pad + "    ",
                                   kinds=row_kinds(image, dis), show=printer())
            if given:
                body = (given.under(cr.pc_offset, disp, pad + "  ")
                        + given.lines(body, given.receiver(layout, ref, not lone)))
                disp = given.head(cr.pc_offset, disp)
            out.append(f"{pad}{disp}({params}) {{  // {addr_label(image, cr.pc_offset)}, "
                       f"{cr.size} bytes{note}")
            at = len(out)
            out.extend(body)
            spans.append((at, len(out)))
            out.append(pad + "}")
            if index:                   # `at` is also the number of the header's line
                places.append((at, len(out) - at + 1, *treeindex.strings_in(out[at:])))
        if not lone and last:
            left = len(methods.get(k.ref, [])) - listed
            if left:
                out.append(f"  // {left} more methods left out: max_methods is "
                           f"{max_methods}")
            out.append("}")
        held = None
        if dart:
            if not whole and not _apart(out, spans, pad):
                return None
            if lo:
                # Spelled as the lines of a class: under the line that begins it.
                out = spell(class_head(k)[:1] + out)[1:]
            else:
                out = spell(out)        # line for line, so `spans` still holds
            held = _kept(out, spans)
        return "\n".join(out), bodies, printed, held, cuts, places

    def class_rows(k) -> list:
        out = []
        for nm, ref, _kt in sorted(methods.get(k.ref, []))[:max_methods]:
            disp = (nm.split(":", 1)[1] if nm.startswith(("get:", "set:"))
                    else nm.rstrip("."))
            out.append(_Code(disp, ref, image.code_ranges.get(ref), ""))
        return out

    def class_head(k) -> list:
        head = f"class {k.name}"
        if k.super_name and k.super_name != "Object":
            head += f" extends {k.super_name}"
        out = [head + " {", *(given.members(k.ref) if given else ())]
        # By offset, not by name: a reader coming from `x2.field_0x18` in a body scans the
        # column of offsets, and it is also the order the fields were declared in.
        seen_f = {}
        for m in k.members:
            if m.kind == "field":
                seen_f.setdefault(m.name, m)
        fields = sorted(seen_f.values(), key=lambda m: (m.offset < 0, m.offset, m.name))
        for m in fields:
            out.append(f"  {m.name};{m.where()}")
        if fields:
            out.append("")
        return out

    libs = prog.libraries()
    named = [k for k in prog.classes if k.name and not k.name.startswith("<")]
    attributed = {id(k) for ks in libs.values() for k in ks}
    orphans = [k for k in named if id(k) not in attributed]
    anonymous = len(prog.classes) - len(named)
    unattributed = None
    if orphans and not app_only:
        # A class with no library is written too, in a file of its own, so that no class
        # goes missing without a word. The name must not be one a library's url already
        # has (#96).
        libs = dict(libs)
        unattributed, n = "_unattributed", 2
        while unattributed in libs:
            unattributed, n = f"_unattributed~{n}", n + 1
        libs[unattributed] = orphans
    if app_only:
        libs = {u: ks for u, ks in libs.items() if not is_framework(u)}

    # What the classes above do not list. Function.owner can be a PatchClass, and a
    # function behind one goes after the classes of its library: its class's or, for what
    # the kernel moved, its script's (callgraph). It is not put in the class, because what
    # is printed there is the class's own list in the snapshot.
    from .callgraph import (MIXIN_DEDUP, function_script, owner_class, range_names,
                            script_libraries)
    everywhere, by_script = prog.libraries(), script_libraries(fr)
    library_of = {k.ref: url for url, ks in everywhere.items() for k in ks}
    listed = {k.ref for k in named}
    # The classes that get printed. `-a` leaves out dart:mixin_deduplication, whose
    # classes can hold functions of the app's own scripts, and no printed class lists
    # those.
    shown = {k.ref for ks in libs.values() for k in ks} & listed
    note = _function_notes(fr)
    beside: dict = {}                           # library url -> its _Codes
    homeless = []                               # functions no library is known for
    home = {}                                   # owner of a Code -> its library
    placed = set()                              # the ranges a library's file has or cut
    placed_by = {}                              # function -> where it sorts in a file

    def outside(nm, ref, cr, ow) -> _Code:
        """The function `ref` as a _Code. Where its body is other functions' too, the
        comment over it says whose, and the name is its own only if it is theirs
        (disasm.shared_bodies)."""
        placed_by[ref] = (note(ow, ref).split(", ")[0], nm)
        if cr is None or cr.pc_offset not in shared:
            return _Code(nm, ref, cr, note(ow, ref))
        if cr.pc_offset not in shared.named:
            nm = shared_label(image, cr.pc_offset)
        return _Code(nm, ref, cr, shared_note(image, fr, cr.pc_offset))

    for ref, nr, ow, _kt in fr.functions:
        cls = owner_class(fr, ow)
        url = library_of.get(cls)
        if url == MIXIN_DEDUP:
            by = by_script.get(function_script(fr, ow))
            url = by if by in everywhere else url
        if cls != ow and S.get(nr, "") and (
                (url != MIXIN_DEDUP and library_of.get(cls) == MIXIN_DEDUP)
                or note(ow, ref).rsplit(", ", 1)[-1].startswith(("in ", "tear-off of "))):
            # Behind a PatchClass, and a method of its class all the same, but printed
            # beside it as before. One of a deduplicated mixin application stays in
            # the file of the script it was written in. A closure and a tear-off keep
            # the comment that says which function they were made in, and a row
            # inside a class has no such comment.
            methods[cls].remove((S.get(nr, ""), ref, _kt))
            cls = None
        cr = image.code_ranges.get(ref)
        if url:
            home[ref] = url
        elif cls in listed and unattributed:
            url = unattributed
        nm = S.get(nr, "")
        if url not in libs:
            if not url and not app_only:
                homeless.append(outside(nm, ref, cr, ow))
            continue
        if cr is not None:
            placed.add(cr.pc_offset)
        if cls not in shown or not nm:
            nm = nm or (sub_label(image, cr.pc_offset) if cr else "")
            if nm:
                beside.setdefault(url, []).append(outside(nm, ref, cr, ow))
    for codes in beside.values():
        # By what the snapshot says of the function, the note of a shared body aside,
        # so that a body stays where its function is looked for.
        codes.sort(key=lambda c: (*placed_by[c.ref], c.ref))

    # The rest has an address and perhaps a name, the one `lift` gives it. Under `-a` only
    # what belongs to a library of the app is kept, such as its allocation stubs.
    names = range_names(image, fr)
    lost = {c.ref: c.note for c in homeless}
    stub_note = _stub_notes(fr)
    stubs, rest = [], []
    unknown = [0, 0]                            # ranges and bytes `-a` leaves out
    for cr in image.all_ranges:
        if cr.pc_offset in placed:
            continue
        url = home.get(cr.owner_ref) or library_of.get(cr.owner_ref)
        if app_only and url not in libs:
            if not url:
                unknown[0] += 1
                unknown[1] += cr.size
            continue
        nm, origin = names.get(cr.pc_offset, ("", ""))
        (stubs if origin == "roots" else rest).append(_Code(
            nm or sub_label(image, cr.pc_offset), cr.owner_ref, cr,
            lost.get(cr.owner_ref) or stub_note(cr.owner_ref)
            or shared_note(image, fr, cr.pc_offset)))
    nowhere = sum(c.cr is None for c in homeless)

    # The earlier export is removed only here, once every input (`--sigs` too) has been
    # read and the program recovered, so neither a bad input nor a failure on the way
    # costs the old tree (#595).
    _remove_previous(outdir, old)
    src = os.path.join(outdir, "sources")
    _makedirs(outdir, src)
    # The summary is the last file written and the one that says the tree is an
    # export's (`_wrote_summary`). An export that is stopped half way would leave a
    # tree no later run may replace, so its first two lines are written now, with a
    # third that says what the tree is until the real summary takes its place.
    with _writing(outdir, os.path.join(outdir, "summary.txt")) as fh:
        fh.write(f"source      {_shown(label or path)}\n")
        fh.write(f"epoch       {prog.epoch_name} (dart {prog.dart})\n")
        fh.write(f"{UNFINISHED}\n")

    # Group by output path before writing. An internal patch library (name "dart.core")
    # and its public side (url "dart:core") are one logical library and map to one path,
    # so they share a file.
    #
    # A cut url is named after what is left of it: the mark of the cut ends in a backslash
    # and a count, and `_safe_relpath` splits on the backslash, which would make a
    # directory of it (#94).
    from .fill import uncut
    by_path: dict = {}
    for url, ks in sorted(libs.items()):
        by_path.setdefault(library_path(uncut(url)), []).append((url, ks))
    written = unique_paths(by_path)

    # (file, its libraries, how it begins, what it prints)
    todo = []
    for want, entries in sorted(by_path.items()):
        ks = [k for _url, ks in entries for k in sorted(ks, key=lambda x: x.name)
              if k.name and not k.name.startswith("<")]
        todo.append((written[want], len(entries),
                     [f"// lib: {url}" for url, _ks in entries],
                     ks + [c for url, _ks in entries for c in beside.get(url, ())]))
    # A library's file keeps its name, so the directory gives way where one wants it.
    ranges, n = "_ranges", 2
    taken = needed_dirs(written.values()) | {_fold(r) for r in written.values()}
    while _fold(ranges) in taken:
        ranges, n = f"_ranges~{n}", n + 1
    if stubs:
        todo.append((os.path.join(ranges, "stubs.dart"), 0,
                     ["// VM stubs the snapshot names, by address"], stubs))
    wide = len(f"{va_of(image, rest[-1].cr.pc_offset) or rest[-1].cr.pc_offset:x}"
               ) if rest else 0
    for i in range(0, len(rest), _FILE_RANGES):
        run = rest[i:i + _FILE_RANGES]
        first, last = (c.cr.pc_offset for c in (run[0], run[-1]))
        at = first if image.anchor_va is None else va_of(image, first)
        todo.append((os.path.join(ranges, f"0x{at:0{wide}x}.dart"), 0,
                     [f"// code ranges {addr_label(image, first)} to "
                      f"{addr_label(image, last)}, by address"], run))

    def size(k) -> int:
        """How much code `render(k)` reads, for sharing the work out."""
        if isinstance(k, _Part):
            rows = class_rows(k.k)[k.lo:k.hi]
        else:
            rows = [k] if isinstance(k, _Code) else class_rows(k)
        return sum(c.cr.size or 0 for c in rows if c.cr is not None)

    apart: dict = {}                    # id of a class that goes out in parts -> them

    def items(k) -> tuple:
        """`k` as the items of work it goes out as: a class with more code than
        _CLASS_CODE as runs of its rows with that much, anything else as it is. A row
        is a method and is not cut."""
        if jobs == 1 or isinstance(k, _Code):
            return (k,)
        sizes = [c.cr.size or 0 if c.cr is not None else 0 for c in class_rows(k)]
        if sum(sizes) <= _CLASS_CODE:
            return (k,)
        out, lo, held = [], 0, 0
        for i, n in enumerate(sizes):
            if held and held + n > _CLASS_CODE:
                out.append(_Part(k, lo, i))
                lo, held = i, 0
            held += n
        if not out:
            return (k,)
        out.append(_Part(k, lo, len(sizes)))
        apart[id(k)] = out
        return out

    room = headroom() if jobs != 1 else 0

    def first_use() -> None:
        # What the first body lifted builds and every later one finds: the names of
        # callees, the index of call sites (expr.make_return_resolver builds it on the
        # first question), the tables of the pool's objects and of the functions at
        # each entry. Built before the workers start, they are every worker's. Left to
        # the workers, each built its own: a second of its time on an 18 MB library,
        # and its own copy of each table and of the pages read to build it.
        if tier < 3:
            return
        try:
            rebaser(image, fr)
            cr = next((cr for cr in image.all_ranges if cr.size), None)
            if cr is not None:
                returns(cr.pc_offset)
            held = getattr(pool_map, "held", None)
            if held is not None:
                held.ready()
            entry.ready()
        except Exception:
            # The body that needs the table builds it again and says what stops it,
            # after the files written before it, as it does with one process.
            pass

    def lifting():
        # The lifter's tables for this image, bound over a run of bodies. Each lift binds
        # them for itself, and where they are not the ones the lifter starts with
        # (x86_64, the arm64 of 2.18) it then forgets at its end what its operands read
        # as: 4 to 8% of the time of such an export. Not over anything a caller of
        # export runs: its code would read another image under this one's tables.
        return image_target(image) if tier >= 3 else contextlib.nullcontext()

    def render_piece(ks) -> list:
        # In a worker. Tier 3 prints a body flat when its recursion runs out, so the limit
        # moves by the difference in call depth between here and where `render` is called
        # below, and a body gets the same depth in both (cli._answer).
        sys.setrecursionlimit(sys.getrecursionlimit() + room - headroom())
        out = []
        with lifting():
            for k in ks:
                # No call between here and `render` that the caller below does not
                # make too: a body is printed at one depth, here and there.
                out.append(render(*k) if isinstance(k, _Part) else render(k))
        return out

    ready = _rendered(render_piece,
                      [p for _f, _n, _h, ks in todo for k in ks for p in items(k)],
                      size, jobs, first_use)
    stats = {"libraries": 0, "classes": 0, "methods": 0, "no_code": 0, "cut_methods": 0,
             "ranges": 0, "bodies": 0, "cut_bodies": 0, "bytes_printed": 0,
             "bytes_total": sum(cr.size for cr in image.all_ranges), "files": [],
             "renamed": {r: w for r, w in written.items() if r != w}}
    if dart:
        stats["kept"] = {w: {"lines": 0, "bodies": 0} for w in KEPT}
    placed_at = []                              # what treeindex.gather takes
    with contextlib.closing(ready), contextlib.closing(native):
        for i, (rel, entries, heads, ks) in enumerate(todo):
            dest = os.path.join(src, rel)
            _makedirs(outdir, os.path.dirname(dest) or src)
            body = [f"// jadart tier {tier}, epoch {prog.epoch_name}, dart {prog.dart}",
                    *heads, *(PREAMBLE if dart else ()), ""]
            above = counted = 0                 # lines in the first `counted` of `body`
            with lifting():             # a file at a time: `progress` is the caller's
                for k in ks:
                    parts = apart.get(id(k))
                    if parts is None:
                        got = next(ready) or render(k)
                    else:
                        got = [next(ready) for _p in parts]
                        if any(got):
                            # What no worker printed of it is printed here, part by
                            # part, and the class whole where a part says it cannot be.
                            for j, p in enumerate(parts):
                                if got[j] is None:
                                    got[j] = render(*p)
                        got = _joined(got) if all(got) else render(k)
                    text, bodies, printed, held, cuts, places = got
                    stats["cut_bodies"] += cuts
                    if index:
                        above = sum(t.count("\n") + 1 for t in body[counted:]) + above
                        counted = len(body)
                        file = "sources/" + rel.replace(os.sep, "/")
                        placed_at += [
                            (file, above + line, lines, c.ref, c.name, c.cr, c.note, *s)
                            for c, (line, lines, *s) in zip(
                                [k] if isinstance(k, _Code) else class_rows(k), places)]
                    body += (text, "")
                    for w, n in (held or {}).items():
                        for what in ("lines", "bodies"):
                            stats["kept"][w][what] += n[what]
                    stats["bodies"] += bodies
                    stats["bytes_printed"] += printed
                    rows = 1
                    if not isinstance(k, _Code):
                        rows = len(class_rows(k))
                        stats["classes"] += 1
                        stats["cut_methods"] += len(methods.get(k.ref, [])) - rows
                    stats["methods" if entries else "ranges"] += rows
                    stats["no_code"] += rows - bodies
            stats["libraries"] += entries
            with _writing(outdir, dest) as fh:
                fh.write("\n".join(body))
            stats["files"].append(rel)
            if progress:
                progress(i + 1, len(todo), rel)

    from .fill import printable
    with _writing(outdir, os.path.join(outdir, "strings.txt")) as fh:
        # Escaped, so that one recovered string is one line: literals contain newlines and
        # NULs. These are the literals as read, not the names view `S`, because
        # printable() escapes them.
        for s in sorted(set(own_strings(fr))):
            fh.write(printable(s) + "\n")
    with _writing(outdir, os.path.join(outdir, "pool.txt")) as fh:
        for off, entry in sorted(pool_map.items()):
            fh.write(f"0x{off:x}\t{entry}\n")
    # The elements behind every `const[N] @0xOFF{...}` label in pool.txt and the lifted
    # bodies, where the list is cut short.
    from .disasm import const_lists, const_listing
    consts = const_lists(fr, getattr(image, "arch", None))
    if consts:
        with _writing(outdir, os.path.join(outdir, "constants.txt")) as fh:
            for off, n, body in const_listing(consts):
                fh.write(f"0x{off:x}\t[{n}]\t{body}\n")
    if selectors:
        with _writing(outdir, os.path.join(outdir, "selectors.txt")) as fh:
            for imm, name in sorted(selectors.items(), key=lambda kv: kv[1]):
                fh.write(f"{name}\tselector_offset={imm + origin_element(image)}\t"
                         f"call_site_imm={imm}\n")
    if given:
        # All of them, with what each is about: a comment on a selector, a pool entry or
        # a class with no function stands in no body.
        from .notes import listing, row_lines
        with _writing(outdir, os.path.join(outdir, "reader_notes.txt")) as fh:
            for row in listing(given):
                fh.write("\n".join(row_lines(row)) + "\n")

    if index:
        lines = treeindex.text(
            treeindex.gather(image, fr, hdr, placed_at, sigs, given))
        with _writing(outdir, os.path.join(outdir, "index.txt")) as fh:
            fh.write("\n".join(lines) + "\n")
        stats["indexed"] = len(lines) - 1

    stats["ranges_left_out"], stats["bytes_left_out"] = unknown
    # Rounded down, so that 100.0 is all of it.
    stats["percent"] = (1000 * stats["bytes_printed"]
                        // (stats["bytes_total"] or 1)) / 10
    stats["classes_named"] = len(named)
    stats["classes_anonymous"] = anonymous
    stats["classes_total"] = len(prog.classes)
    stats["orphans"] = len(orphans)
    stats["strings"] = len(set(own_strings(fr)))
    stats["selectors"] = len(selectors or {})

    from .container import unpack
    # A directory resolves to a "container" that holds nothing to unpack, and reporting
    # zero files for it would read as a failure. `members` is also what container.py tests
    # before it writes container.txt, so the summary points at that file exactly when it
    # exists.
    c = unpack(container, outdir) if container else None
    stats["container"] = c if c and c["members"] else None

    with _writing(outdir, os.path.join(outdir, "summary.txt")) as fh:
        fh.write(f"source      {_shown(label or path)}\n")
        fh.write(f"epoch       {prog.epoch_name} (dart {prog.dart})\n")
        fh.write(f"target      {hdr.arch}\n")
        fh.write(f"tier        {tier}\n")
        if dart:
            fh.write("spelling    --dart: spelled to parse as Dart; it is not a "
                     "program, and dartspell.unspell gives the default text back\n")
            # What of it a Dart tool cannot read, so that a printer change that sends more
            # lines through the fallback shows here (#602).
            what = {"asm": "instructions the lifter does not model",
                    "verbatim": "lines with no spelling, kept as printed"}
            for w in KEPT:                  # a helper with no line here is a KeyError
                n, b = stats["kept"][w]["lines"], stats["kept"][w]["bodies"]
                where = f" in {b} bod{'y' if b == 1 else 'ies'}" if n else ""
                fh.write(f"            {w}(...) {n} line{'' if n == 1 else 's'}{where}: "
                         f"{what[w]}\n")
        fh.write(f"libraries   {stats['libraries']}\n")
        fh.write(f"classes     {stats['classes']} written\n")
        fh.write(f"            {stats['classes_total']} in the snapshot: "
                 f"{stats['classes_named']} named, {stats['classes_anonymous']} anonymous\n")
        if stats["orphans"] and unattributed:
            went = written[library_path(unattributed)].replace(os.sep, "/")
            fh.write(f"            {stats['orphans']} had no library and went to "
                     f"sources/{went}\n")
        elif stats["orphans"]:
            # `-a` keeps only the app's own libraries, so these are not written anywhere.
            fh.write(f"            {stats['orphans']} had no library and are left out "
                     f"with the framework (-a)\n")
        if stats["renamed"]:
            fh.write(f"renamed     {len(stats['renamed'])} library files, so that no "
                     f"two are one file on a disk that ignores case and none is where "
                     f"another needs a directory; the `// lib:` line in each names its "
                     f"library\n")
            for want, rel in sorted(stats["renamed"].items()):
                want, rel = want.replace(os.sep, "/"), rel.replace(os.sep, "/")
                fh.write(f"              {visible(want)} -> {visible(rel)}\n")
        fh.write(f"methods     {stats['methods']} in the files of their libraries\n")
        if stats["cut_methods"]:
            fh.write(f"            {stats['cut_methods']} more left out: max_methods is "
                     f"{max_methods} a class\n")
        if nowhere:
            fh.write(f"            {nowhere} more have no code and no known library, and "
                     f"are not listed\n")
        if stats["ranges"]:
            fh.write(f"ranges      {stats['ranges']} more pieces of code, in "
                     f"sources/{ranges}/\n")
        if unknown[0]:
            fh.write(f"            {unknown[0]} more left out, {unknown[1]} bytes: no "
                     f"library is known for them (-a)\n")
        fh.write(f"bodies      {stats['bodies']} printed; the other {stats['no_code']} "
                 f"are marked `no code`\n")
        if stats["cut_bodies"]:
            # Where the bytes that the next line says were not printed are.
            n = stats["cut_bodies"]
            fh.write(f"            {n} of them cut at {MAX_INSNS} instructions and "
                     f"marked `TRUNCATED`\n")
        fh.write(f"code        {stats['bytes_printed']} of {stats['bytes_total']} bytes "
                 f"in the instruction table printed ({stats['percent']}%)\n")
        fh.write(f"strings     {stats['strings']}\n")
        fh.write(f"selectors   {stats['selectors']}\n")
        if index:
            fh.write(f"index       {stats['indexed']} functions, a line for each, in "
                     f"index.txt\n")
        if signote:
            fh.write(f"signatures  {signote}\n")
        if given:
            fh.write(f"notes       {len(notes)} entries a reader gave: a name of theirs "
                     f"ends in {'$given$' if dart else '^'} and a line of theirs begins "
                     f"//^; {notes.unused} not used; reader_notes.txt lists them\n")

        c = stats.get("container")
        if c:
            fh.write(f"\nContainer:  {c['members']} "
                     f"member{'' if c['members'] == 1 else 's'}, "
                     f"{c['bytes'] / 1e6:.1f} MB uncompressed\n")
            # assets/ is created only when something is written into it, so it is named
            # only then.
            if c["assets"]:
                fh.write(f"  assets      {c['assets']} files "
                         f"({c['assets_bytes'] / 1e6:.1f} MB) -> assets/\n")
                if c["renamed"]:
                    fh.write(f"              {len(c['renamed'])} written under another "
                             f"name; assets.txt lists them\n")
                if c["declared_assets"]:
                    fh.write(f"              {c['declared_assets']} declared in "
                             f"AssetManifest\n")
                if c["packages"]:
                    fh.write(f"  packages    {c['packages']} third-party packages named in "
                             f"NOTICES -> assets/dependencies.txt\n")
            if c["notable"]:
                notable = ", ".join(visible(n) for n in c["notable"][:6])   # (#78)
                fh.write(f"  worth a look: {notable}"
                         f"{' ...' if len(c['notable']) > 6 else ''}\n")
            fh.write(f"  the rest    left in the container and attributed to the tool "
                     f"that reads it -> container.txt\n")

        fh.write("\nNot recovered, and why:\n")
        fh.write(f"  anonymous     {stats['classes_anonymous']} classes have no name in the "
                 f"snapshot at all (mixin applications and similar); there is nothing to "
                 f"call them\n")
        fh.write("  field names   AOT tree-shakes most of them; a field prints its name "
                 "where one survived and its byte offset otherwise\n")
        unread = "unknownArgs" if dart else "..."
        fh.write("  arguments     shown where they could be read; the others render as "
                 f"({unread})\n")
        fh.write("  unmodelled    any instruction the lifter does not model is emitted as "
                 "its own machine line rather than guessed\n")
    return stats
