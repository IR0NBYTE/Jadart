"""What a command was pointed at, read once and never unpacked to disk.

The input is a snapshot binary, a directory holding one, or an APK or IPA with the
snapshot as a member. The output is a Source: the bytes, and where they came from. Since
Android Gradle Plugin 3.6 a release APK stores native libraries uncompressed so the loader
can map them in place, so `libapp.so` is read with no inflate. A container that deflates
its libraries is inflated in memory.

No temporary copy is written, for three reasons:

- A killed process leaves nothing behind. An `atexit` hook that removes a copy
  does not run on SIGKILL, on `os._exit`, or when the machine loses power.
- jadart runs where it cannot write: a read only container, a sandbox with no
  writable temp, a CI step with a read only workspace.
- An error names what the user typed. `app.apk!lib/arm64-v8a/libapp.so` gives the
  container and the member picked out of several ABIs.

The readers take `str | Source`, so `jadart.parse_libapp(path)` accepts a plain path.
"""
from __future__ import annotations

from dataclasses import dataclass

import os
import zipfile

from .errors import InputError

# Preferred first: arm64 is what jadart lifts, and what nearly every shipped app carries.
ABI_ORDER = ("arm64-v8a", "armeabi-v7a", "x86_64", "x86")

#: Ceiling on a member read out of an untrusted container. A declared size costs the
#: writer of a zip nothing, so it is checked before the read. It bounds the memory the
#: read can take.
MAX_SNAPSHOT_BYTES = 1_500_000_000

#: An IPA keeps the snapshot here instead.
_IOS_MEMBER_SUFFIX = "App.framework/App"

#: How much of a container member is inflated before the running total is consulted.
_CHUNK = 1 << 20


def _decoder_errors() -> tuple:
    """What the decoders behind zipfile raise on damaged data. None of them derives
    from an error zipfile raises itself, and each module is there only if Python was
    built with it (zipfile.py imports them the same way)."""
    found = []
    for module, name in (("zlib", "error"), ("lzma", "LZMAError"),
                         ("compression.zstd", "ZstdError")):
        try:
            found.append(getattr(__import__(module, fromlist=[name]), name))
        except (ImportError, AttributeError):
            pass
    return tuple(found)


_DECODER_ERRORS = _decoder_errors()


# eq=False keeps identity comparison: the payload is the whole snapshot, and `==` between
# two of these would compare all of it.
@dataclass(frozen=True, eq=False)
class Source:
    """A snapshot binary in memory, and where it came from.

    `origin` is what the user typed. `path` is the file on disk when one exists, which is
    every case except a member read out of a container. `member` names the member, or the
    file found inside a directory, and is what the `// x from y` line reports.

    `label` is the only one of the four a caller should print: the real path when there
    is one, and `container!member` when the bytes have no file of their own."""

    data: bytes
    origin: str
    path: str | None = None
    member: str | None = None

    @property
    def label(self) -> str:
        # The member's name is text out of the archive, so it is escaped as every name
        # from the binary is: raw, an escape code in it would reach the terminal.
        return self.path if self.path else f"{self.origin}!{shown(self.member)}"

    def __str__(self) -> str:
        return self.label


def shown(member) -> str:
    """The name of an archive's member as it is printed: with what would not show, or
    would drive a terminal, written as an escape (fill.visible)."""
    from .fill import visible
    return visible(member or "")


def read_binary(target) -> Source:
    """`str | Source` -> Source. A Source is already read; a path is read now.

    Every reader starts with this line, so a caller may hand any of them a path, a
    Source, or the container the Source came out of."""
    if isinstance(target, Source):
        return target
    return open_source(target)


def binary_path(path):
    """The file open_source reads `path` from, without reading it: the path itself, or
    for a directory the libapp.so or App under it that open_source picks, or None when a
    directory holds neither. `signatures` needs it to know whether `-o` names a file it
    is about to read (#97)."""
    if os.path.isdir(path):
        for abi in ABI_ORDER:
            cand = os.path.join(path, "lib", abi, "libapp.so")
            if os.path.exists(cand):
                return cand
        for name in ("libapp.so", "App"):
            cand = os.path.join(path, name)
            if os.path.exists(cand):
                return cand
        return None
    return path


def open_source(path) -> Source:
    """Read the snapshot bytes from a binary, a directory holding one, or an APK or IPA. A
    Source is returned as it is.

    An APK or IPA is a zip, so the snapshot member is found and read in place. Raises
    InputError where the path does not exist, cannot be read or holds no snapshot."""
    if isinstance(path, Source):
        return path

    if os.path.isdir(path):                        # an extracted lib/ tree or .framework
        cand = binary_path(path)
        if cand is None:
            raise InputError(f"{path}: no libapp.so or App binary under this directory")
        return _read_file(cand, origin=path)

    if not os.path.exists(path):
        # An InputError, so that a typo in a path is caught by the `except
        # jadart.JadartError` the package docstring tells callers to write.
        raise InputError(f"{path}: no such file or directory")
    if not zipfile.is_zipfile(path):
        return _read_file(path, origin=path)       # a .so / .dylib / App binary
    return _read_member(path)


def _read_file(path: str, origin: str) -> Source:
    """A binary the user named, or one found inside a directory they named.

    Either way the bytes have a file behind them, so `path` is set and `label` is that
    file. For a directory `member` records which file was found, so the output can say
    which ABI was read."""
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError as exc:
        raise InputError(f"{path}: cannot read this file: {exc.strerror}") from exc
    member = os.path.relpath(path, origin) if origin != path else None
    return Source(data=data, origin=origin, path=path, member=member)


def _read_member(path: str) -> Source:
    """The snapshot member of a zip, read in place."""
    try:
        with zipfile.ZipFile(path) as z:
            pick = _pick_member(path, z.namelist())
            info = z.getinfo(pick)
            if info.file_size > MAX_SNAPSHOT_BYTES:
                raise InputError(
                    f"{path}: {shown(pick)} claims to be {info.file_size / 1e6:.0f} MB, "
                    f"over the {MAX_SNAPSHOT_BYTES / 1e6:.0f} MB limit for a snapshot. "
                    f"Unpack it yourself and point jadart at the file if that is "
                    f"genuinely its size.")
            with z.open(info) as fh:
                data = _read_member_bytes(fh, info.file_size)
    except InputError:
        raise
    except (zipfile.BadZipFile, OSError, EOFError, NotImplementedError, RuntimeError,
            *_DECODER_ERRORS) as exc:
        # Everything zipfile raises on a malformed or hostile archive, turned into the one
        # error the package documents: BadZipFile for a broken central directory or a
        # failed CRC, NotImplementedError for a compression method it does not have,
        # RuntimeError for an encrypted member, and a decoder's own error for a member
        # whose compressed bytes are damaged (zlib.error) or are not what the method
        # says (lzma.LZMAError).
        raise InputError(f"{path}: cannot read this archive: {exc}") from exc
    return Source(data=data, origin=path, member=pick)


def _read_member_bytes(fh, declared: int) -> bytes:
    """Inflate a member a megabyte at a time, never further than its declared size.

    `ZipExtFile.read()` with no argument asks zlib for up to a gigabyte in one call and
    only then truncates the result to the declared size, so a small archive that
    understates its member could still take that memory. Read in bounded pieces, it fails
    on the member's own CRC.

    The loop stops at the declared size, which the caller has already held to
    MAX_SNAPSHOT_BYTES."""
    out = bytearray()
    while len(out) < declared:
        chunk = fh.read(min(_CHUNK, declared - len(out)))
        if not chunk:
            break              # short member: the CRC check on close is what rejects it
        out += chunk
    return bytes(out)


def _pick_member(path: str, names: list) -> str:
    """Which member of a container holds the snapshot, or why none of them does."""
    cands = [n for n in names if n.endswith("libapp.so")]
    cands.sort(key=lambda n: next((i for i, a in enumerate(ABI_ORDER) if a in n), 99))
    if not cands:
        cands = [n for n in names if n.endswith(_IOS_MEMBER_SUFFIX)]
    if cands:
        return cands[0]

    # A debug build has no AOT snapshot: the Dart code ships as kernel bytecode that the
    # JIT loads at runtime. The error says so, because "no snapshot found" would read as a
    # limit of jadart.
    if any(n.endswith("flutter_assets/kernel_blob.bin") for n in names):
        raise InputError(
            f"{path}: a debug/JIT build. Its Dart code is kernel bytecode in "
            f"assets/flutter_assets/kernel_blob.bin, not an AOT snapshot, so there "
            f"is nothing here for jadart to parse.\n"
            f"  You are better off than with a release build, though: a debug "
            f"kernel embeds the ORIGINAL SOURCE for hot reload and stack traces, "
            f"so `strings` on that blob gives back the app's own .dart files "
            f"verbatim, names, comments and literals included.")
    if any("libflutter.so" in n for n in names):
        raise InputError(
            f"{path}: carries libflutter.so but no libapp.so. That is a Flutter "
            f"app whose Dart code is not AOT-compiled into the APK, a debug "
            f"build, or one that loads its code some other way.")
    raise InputError(
        f"{path}: a zip with no Flutter snapshot in it (looked for libapp.so and "
        f"App.framework/App). Not a Flutter app?")
