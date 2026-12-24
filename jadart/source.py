"""What a command was pointed at, read once and never unpacked to disk.

The input is a snapshot binary, a directory holding one, or an APK or IPA with the
snapshot as a member. The output is a Source: the bytes, and where they came from. Since
Android Gradle Plugin 3.6 a release APK stores native libraries uncompressed so the loader
can map them in place, so `libapp.so` is read with no inflate. A container that deflates
its libraries is inflated in memory.

A split bundle (XAPK, APKM, APKS) is a zip of APKs. The snapshot is then a member of a
member, and it is read through the inner APK in place where that one is stored, and
out of an in-memory copy where it is compressed. The search goes one level deep and no
further.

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

import io
import os
import zipfile

from .errors import InputError
from .fill import shown_path

# Preferred first: arm64 is what jadart lifts, and what nearly every shipped app carries.
ABI_ORDER = ("arm64-v8a", "armeabi-v7a", "x86_64", "x86")

#: Ceiling on a member read out of an untrusted container. A declared size costs the
#: writer of a zip nothing, so it is checked before the read. It bounds the memory the
#: read can take.
MAX_SNAPSHOT_BYTES = 1_500_000_000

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
    is one, and `container!member` when the bytes have no file of their own. A split
    bundle (an XAPK, APKM or APKS file) keeps the library in an APK of its own, and
    there the label is `bundle!inner.apk!member`."""

    data: bytes
    origin: str
    path: str | None = None
    member: str | None = None
    #: The APK inside a split bundle that `member` was read out of, or None.
    inner: str | None = None

    @property
    def label(self) -> str:
        # The member's name is text out of the archive, so it is escaped as every name
        # from the binary is: raw, an escape code in it would reach the terminal.
        if self.path:
            return self.path
        if self.inner:
            return f"{self.origin}!{shown(self.inner)}!{shown(self.member)}"
        return f"{self.origin}!{shown(self.member)}"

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
    said = shown_path(path)

    if os.path.isdir(path):                        # an extracted lib/ tree or .framework
        cand = binary_path(path)
        if cand is None:
            raise InputError(f"{said}: no libapp.so or App binary under this directory")
        return _read_file(cand, origin=path)

    if not os.path.exists(path):
        # An InputError, so that a typo in a path is caught by the `except
        # jadart.JadartError` the package docstring tells callers to write.
        raise InputError(f"{said}: no such file or directory")
    if _starts_as_binary(path) or not zipfile.is_zipfile(path):
        return _read_file(path, origin=path)       # a .so / .dylib / App binary
    return _read_member(path)


#: The first four bytes of an ELF file and of a Mach-O one, thin or universal, in either
#: byte order.
_BINARY_MAGICS = frozenset((b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf",
                            b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca"))


def _starts_as_binary(path: str) -> bool:
    """Whether the file opens with the magic of a library. Asked before is_zipfile,
    which looks only for a zip's end record in the last bytes of the file: a library
    with an archive appended to it is still the library its loader maps, and was
    refused as "a zip with no Flutter snapshot in it"."""
    try:
        with open(path, "rb") as fh:
            return fh.read(4) in _BINARY_MAGICS
    except OSError:
        return False               # _read_file says why it cannot be read


def _read_file(path: str, origin: str) -> Source:
    """A binary the user named, or one found inside a directory they named.

    Either way the bytes have a file behind them, so `path` is set and `label` is that
    file. For a directory `member` records which file was found, so the output can say
    which ABI was read."""
    said = shown_path(path)
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError as exc:
        raise InputError(f"{said}: cannot read this file: {exc.strerror}") from exc
    member = os.path.relpath(path, origin) if origin != path else None
    return Source(data=data, origin=origin, path=path, member=member)


def _read_member(path: str) -> Source:
    """The snapshot member of a zip, read in place. Where the zip has none and holds
    APKs, it is a split bundle and the member is read out of one of those."""
    said = shown_path(path)
    inner = None
    try:
        with zipfile.ZipFile(path) as z:
            infos = z.infolist()
            room = Room(path)
            info = _pick_member(path, infos)
            if info is not None:
                data = _read_whole(path, z, info, room)
            else:
                found = _pick_in_splits(path, z, split_bundle(path, infos), room)
                if found is None:
                    _no_snapshot(path, [i.filename for i in infos])
                inner, apk, info = found
                with apk:
                    data = _read_whole(f"{said}!{shown(inner)}", apk, info, room)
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
        raise InputError(f"{said}: cannot read this archive: {exc}") from exc
    return Source(data=data, origin=path, member=info.filename, inner=inner)


class Room:
    """What is left of MAX_SNAPSHOT_BYTES for one container. The limit is on the sum
    of what is unpacked into memory: the library, and in a split bundle every inner
    APK that had to be inflated to be looked into."""

    def __init__(self, path: str):
        self.path, self.left = path, MAX_SNAPSHOT_BYTES

    def take(self, where: str, name: str, size: int) -> None:
        if size > self.left:
            raise InputError(
                f"{shown_path(where)}: {shown(name)} claims to be {size / 1e6:.0f} MB, "
                f"over the {MAX_SNAPSHOT_BYTES / 1e6:.0f} MB limit for a snapshot"
                + ("" if self.left == MAX_SNAPSHOT_BYTES else
                   f" with the {(MAX_SNAPSHOT_BYTES - self.left) / 1e6:.0f} MB "
                   f"already unpacked from {shown_path(self.path)}")
                + ". Unpack it yourself and point jadart at the file if that is "
                  "genuinely its size.")
        self.left -= size


def _read_whole(where: str, z, info, room: Room) -> bytes:
    """One member's bytes, with its declared size taken out of `room` first. A declared
    size costs the writer of a zip nothing, so it is checked before the read."""
    room.take(where, info.filename, info.file_size)
    with z.open(info) as fh:
        return _read_member_bytes(fh, info.file_size)


def split_bundle(path: str, infos: list) -> list:
    """The inner APKs of a split bundle, as ZipInfos, or [] for an archive that is not
    one: it has a snapshot member of its own, or no member that is an APK. An XAPK or
    APKM keeps its APKs at the root (`base.apk`, `config.arm64_v8a.apk`), and
    bundletool's APKS under `splits/` and `standalones/`."""
    if _pick_member(path, infos) is not None:
        return []
    return [i for i in infos
            if i.filename.lower().endswith(".apk") and not _is_link(i)]


def open_inner(where: str, z, info, room: Room):
    """A ZipFile over the APK that member `info` of `z` is, with nothing written to
    disk. Raises what zipfile raises for a member that is no archive.

    A stored member is read where it lies. A compressed one has to be inflated to be
    seekable, and that is taken out of `room`."""
    if info.compress_type == zipfile.ZIP_STORED and not info.flag_bits & 1:
        return zipfile.ZipFile(z.open(info))
    return zipfile.ZipFile(io.BytesIO(_read_whole(where, z, info, room)))


def _pick_in_splits(path: str, z, splits: list, room: Room):
    """(inner APK's name, its open ZipFile, the snapshot member's ZipInfo) for a split
    bundle, or None where no inner APK holds a snapshot. Raises InputError where two
    of them hold one of equal standing.

    Only the outer archive's own members are opened: an APK inside an inner APK is
    not looked into, so a crafted file cannot make the search deeper than one level."""
    said = shown_path(path)
    found = []
    for info in splits:
        try:
            apk = open_inner(path, z, info, room)
        except zipfile.BadZipFile as exc:
            raise InputError(f"{said}: cannot read {shown(info.filename)}, an APK "
                             f"inside this bundle: {exc}") from exc
        pick = _pick_member(f"{said}!{shown(info.filename)}", apk.infolist())
        if pick is None:
            apk.close()
            continue
        found.append((_rank(pick.filename), len(found), info.filename, apk, pick))
    if not found:
        return None
    found.sort(key=lambda f: f[:2])
    best = [f for f in found if f[0] == found[0][0]]
    for f in found[1:]:
        f[3].close()
    if len(best) > 1:
        found[0][3].close()
        raise InputError(
            f"{said}: {len(best)} of the APKs in this bundle hold a snapshot of equal "
            f"standing, {', '.join(shown(f[2]) for f in best[:4])}"
            f"{' and more' if len(best) > 4 else ''}. Unpack the one you mean and "
            f"point jadart at it.")
    return found[0][2], found[0][3], found[0][4]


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


def _rank(name: str):
    """Where `name` stands as the snapshot member, lowest first, or None if it is not
    one. A tuple of (how sure the place is, ABI by preference).

    The place decides before the ABI does. Android loads `lib/<abi>/libapp.so` from
    the root of the APK and nothing else, so a file of that name under `assets/` or a
    second copy one directory down is not the program, whatever its ABI. An app bundle
    keeps the same path under its module directory."""
    parts = name.split("/")
    if parts[-1] == "libapp.so":
        abi = next((i for i, a in enumerate(ABI_ORDER) if a in parts[:-1]),
                   len(ABI_ORDER))
        if parts[-3:-2] == ["lib"] and parts[-2] in ABI_ORDER:
            if len(parts) == 3:
                return (0, abi)
            if len(parts) == 4:
                return (1, abi)                 # an .aab: base/lib/<abi>/libapp.so
        return (2, abi)                         # a zip someone made of a lib/ folder
    if parts[-2:] == ["App.framework", "App"]:
        return (3, 0)                           # iOS
    if parts[-4:-2] == ["App.framework", "Versions"] and parts[-1] == "App":
        return (4, 0)                           # macOS keeps the binary one level down
    return None


def _is_link(info) -> bool:
    """A symbolic link stored in the archive: its content is a path, not a binary. A
    zipped macOS bundle has `App.framework/App` as a link to `Versions/Current/App`."""
    return (info.external_attr >> 16) & 0o170000 == 0o120000


def _pick_member(path: str, infos: list):
    """Which member of a container holds the snapshot: its ZipInfo, or None where no
    member is one. Raises InputError where the archive does not settle which.

    Two members that stand equally are refused, and so is a member name that is in the
    archive twice. Which one is the program is not in the archive: zipfile reads the
    last entry of a name, most unpackers keep the first, and Android refuses the file
    (kDuplicateEntry, system/libziparchive/zip_archive.cc)."""
    said = shown_path(path)
    ranked = sorted((r, n, i) for n, i in enumerate(infos)
                    for r in [_rank(i.filename)] if r is not None and not _is_link(i))
    if ranked:
        best = [i for r, _n, i in ranked if r == ranked[0][0]]
        if len(best) > 1 and len({i.filename for i in best}) == 1:
            raise InputError(
                f"{said}: {shown(best[0].filename)} is in this archive {len(best)} "
                f"times. Which copy is read depends on the tool that reads it, so "
                f"jadart will not pick one. Unpack the copy you mean and point jadart "
                f"at the file.")
        if len(best) > 1:
            raise InputError(
                f"{said}: {len(best)} members could each be the snapshot, "
                f"{', '.join(shown(i.filename) for i in best[:4])}"
                f"{' and more' if len(best) > 4 else ''}. Unpack the one you mean "
                f"and point jadart at the file.")
        return best[0]
    return None


def _no_snapshot(path: str, names: list):
    """Raise the InputError for an archive none of whose members is a snapshot, with
    the reason where the names give one. For a split bundle `names` are those of the
    bundle and of every APK in it."""
    said = shown_path(path)
    # A debug build has no AOT snapshot: the Dart code ships as kernel bytecode that the
    # JIT loads at runtime. The error says so, because "no snapshot found" would read as a
    # limit of jadart.
    if any(n.endswith("flutter_assets/kernel_blob.bin") for n in names):
        raise InputError(
            f"{said}: a debug/JIT build. Its Dart code is kernel bytecode in "
            f"assets/flutter_assets/kernel_blob.bin, not an AOT snapshot, so there "
            f"is nothing here for jadart to parse.\n"
            f"  You are better off than with a release build, though: a debug "
            f"kernel embeds the ORIGINAL SOURCE for hot reload and stack traces, "
            f"so `strings` on that blob gives back the app's own .dart files "
            f"verbatim, names, comments and literals included.")
    if any("libflutter.so" in n for n in names):
        raise InputError(
            f"{said}: carries libflutter.so but no libapp.so. That is a Flutter "
            f"app whose Dart code is not AOT-compiled into the APK, a debug "
            f"build, or one that loads its code some other way.")
    if any(n.lower().endswith(".apk") for n in names):
        raise InputError(
            f"{said}: a bundle of APKs, and none of them holds a Flutter snapshot "
            f"(looked for lib/<abi>/libapp.so in each). Not a Flutter app?")
    raise InputError(
        f"{said}: a zip with no Flutter snapshot in it (looked for libapp.so and "
        f"App.framework/App). Not a Flutter app?")
