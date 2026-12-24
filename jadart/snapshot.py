"""Snapshot headers, and where a library keeps its snapshot images.

`parse_blob` reads magic, length, kind, version hash, features and the five counts,
resolves the version epoch and target, and decodes the first cluster's cid. `parse_libapp`
does that for every snapshot of a library, found by symbol or, in a stripped one, by the
magic. An unknown version hash raises UnknownEpoch unless the caller asks for a lenient
parse.

The layout is from dart-lang/sdk runtime/vm/{snapshot.h, app_snapshot.cc, datastream.h};
docs/snapshot-format.md has it annotated. The cluster bodies depend on the version and are
read elsewhere: ReadAlloc in clusters.py, ReadFill in fillwalk.py. `walk_isolate` runs the
alloc walk and recovers the strings.
"""
from __future__ import annotations

from .errors import ContainerError, InputError, JadartError, MissingSymbol, NotReadYet

import struct
from dataclasses import dataclass

from . import versions
from .fill import shown_path
from .keep import kept
from .macho import open_container, raise_arm64e

#: The symbols a library names its snapshot images with. Through Dart 3.12 a library holds
#: two snapshots, the vm one and the isolate one, each a data image and an instructions
#: image: four symbols. Dart 3.13 writes one snapshot and so one pair
#: (`kSnapshotDataAsmSymbol` and `kSnapshotTextAsmSymbol`, runtime/include/dart_api.h at
#: 3.13.0). The Asm spellings are what ImageWriter's SectionSymbol returns for every
#: container (image_snapshot.cc), so a Mach-O carries the same names as an ELF.
VM_DATA = "_kDartVmSnapshotData"
ISOLATE_DATA = "_kDartIsolateSnapshotData"
#: Where the isolate instructions image starts, through 3.12. Every address jadart prints
#: is the instructions symbol plus a pc_offset. Take that symbol from `images` below, not
#: from this constant.
ISOLATE_INSTRUCTIONS = "_kDartIsolateSnapshotInstructions"
MERGED_DATA = "_kDartSnapshotData"
MERGED_INSTRUCTIONS = "_kDartSnapshotText"
from .stream import ReadStream

DART_MAGIC = 0xDCDCF5F5
#: Snapshot::Kind, snapshot.h, through Dart 3.12. 0..3 are identical in every one of those
#: releases. Index 4 is not (kModule was inserted there in 3.11), so anything past
#: kFullAOT reports its number.
KIND = {0: "kFull", 1: "kFullCore", 2: "kFullJIT", 3: "kFullAOT"}
#: The same enum from 3.13, which dropped kFullCore with the vm snapshot it described.
#: Every later kind is one lower, so an AOT snapshot is kind 2, which meant kFullJIT
#: before.
KIND_MERGED = {0: "kFull", 1: "kFullJIT", 2: "kFullAOT", 3: "kModule"}
#: kFullAOT by its number in each enum, the one kind jadart reads. Any other kind is
#: another stream (app_snapshot.cc names kFullAOT on many lines at 3.12.2), and a kind
#: without code has no RO data image (Snapshot::DataImage, snapshot.h:82 at 3.12.2).
#: kFullAOT is the fourth entry, snapshot.h:28, at every registered release from
#: 2.19.0-444.2.beta to 3.12.2, and the third, snapshot.h:27, at 3.13.0.
_AOT = 3
_AOT_MERGED = 2
_MAX_KIND = max(KIND)


class UnknownEpoch(JadartError):
    """Raised when the snapshot's (hash, features) is not a known format epoch."""


@dataclass
class SnapshotHeader:
    which: str            # "vm" or "isolate"
    length: int
    kind: int
    version_hash: str
    features: str
    num_base_objects: int
    num_objects: int
    num_clusters: int
    instr_table_len: int
    instr_table_rodata_offset: int
    first_cluster_cid: int | None
    epoch: versions.Epoch | None
    arch: versions.Arch | None = None   # the target half of the profile (see versions.py)

    @property
    def kind_name(self) -> str:
        """The kind by name, or `?N` where the number does not settle one.

        Which enum numbers the kind depends on the release, so a header whose epoch is
        unknown (`info --lenient`) names it only where both enums agree."""
        if self.epoch is None:
            name = KIND.get(self.kind)
            agreed = name is not None and name == KIND_MERGED.get(self.kind)
            return name if agreed else f"?{self.kind}"
        names = KIND_MERGED if self.epoch.merged else KIND
        return names.get(self.kind, f"?{self.kind}")


#: magic(4) + length(8) + kind(8) + the 32-char version hash. Anything shorter is not a
#: header, and struct.unpack_from would raise struct.error from inside the parse.
_MIN_HEADER = 52

#: The longest features string read, in bytes. It names the build's VM flags and target,
#: and real ones are 118 to 211 bytes. Without a limit, a crafted string as long as the
#: file is read and printed whole (#101).
_MAX_FEATURES = 4096

#: How many snapshots a library holds at most: the vm one and the isolate one, each
#: starting with the magic (a deferred loading unit has only an isolate one). The scan for
#: a stripped binary refuses a third hit, because parsing each one copies the rest of the
#: file (#99).
_SNAPSHOTS = 2


@dataclass(frozen=True)
class Images:
    """The two symbols that locate a program's snapshot in one container.

    They say only where the images are. The grammar comes from the version hash in the
    header, so a renamed symbol can never select a parse."""
    data: str            # the clustered stream, then the RO data image
    instructions: str    # the machine code; every pc_offset is relative to it
    merged: bool         # one snapshot (3.13 and later), not a vm and an isolate one


_SEPARATE = Images(ISOLATE_DATA, ISOLATE_INSTRUCTIONS, merged=False)
_MERGED = Images(MERGED_DATA, MERGED_INSTRUCTIONS, merged=True)


def _layout(container, label: str):
    """Which of the two symbol layouts `container` carries, or None for neither. Raises
    ContainerError for both.

    No toolchain writes both. The engine that loads the file looks up one family or the
    other, so which snapshot is the program would be a guess."""
    said = shown_path(label)
    syms = container.symbols
    separate = [n for n in (VM_DATA, ISOLATE_DATA, ISOLATE_INSTRUCTIONS) if n in syms]
    merged = [n for n in (MERGED_DATA, MERGED_INSTRUCTIONS) if n in syms]
    if separate and merged:
        raise ContainerError(
            f"{said}: exports both snapshot layouts, {separate[0]} (Dart through 3.12) "
            f"and {merged[0]} (3.13 and later). A library carries one of them, so "
            f"jadart will not guess which snapshot is the program.")
    return _SEPARATE if separate else _MERGED if merged else None


def images(container, label: str = "this file") -> Images:
    """The symbols holding the program's snapshot. Raises MissingSymbol, with the reason,
    where there are none.

    Every command that reads past the header starts here and not from the isolate
    symbol by name: a Dart 3.13 library exports the merged pair instead (#253)."""
    said = shown_path(label)
    found = _layout(container, label)
    if found is not None:
        return found
    wanted = f"{ISOLATE_DATA} (Dart through 3.12) or {MERGED_DATA} (3.13 and later)"
    at = container.find_snapshot_magic(limit=1)
    if at:
        raise MissingSymbol(
            f"{said}: a Dart snapshot starts at file offset 0x{at[0]:x}, but the "
            f"file exports neither {wanted}, so nothing says where its data and "
            f"instructions images are. `jadart info` reads the header from the magic "
            f"alone; every other command needs the symbols.")
    raise MissingSymbol(
        f"{said}: no Dart snapshot here. The file exports neither {wanted} and the "
        f"snapshot magic is nowhere in it. In a Flutter app the snapshot is in "
        f"libapp.so (Android) or the App binary (iOS), not in the engine or a plugin "
        f"library.")


#: The architecture words a module header can carry as its features string: the ones
#: dart.cc names (versions._ARCH_WORDS) and arm64e.
_MODULE_CPUS = frozenset((*versions._ARCH_WORDS, "arm64e"))


def _is_module_header(blob: bytes) -> bool:
    """Whether the header past magic, length and kind is a module snapshot's: the varint
    0x81, format version 1, at offset 20, then a CPU name alone and a NUL
    (runtime/vm/module_snapshot.cc:2162-2190 at the commit docs/whats-coming.md pins).

    An AOT snapshot has its version hash there, 32 ASCII hex digits, so its byte 20 is
    never 0x81. Kind 3 alone does not say module: it is kFullAOT through Dart 3.12."""
    if blob[20:21] != b"\x81":
        return False
    end = blob.find(b"\x00", 21, 21 + 16)
    return end > 21 and blob[21:end].decode("ascii", "replace") in _MODULE_CPUS


def parse_blob(blob: bytes, which: str, *, strict: bool = True) -> SnapshotHeader:
    if len(blob) < _MIN_HEADER:
        raise InputError(
            f"{which}: {len(blob)} bytes is too short to be a snapshot header "
            f"(needs {_MIN_HEADER})")
    magic, = struct.unpack_from("<I", blob, 0)
    if magic != DART_MAGIC:
        # InputError, not ValueError: a caller following the documented API catches
        # JadartError, and a bare ValueError from here escaped every such clause.
        raise InputError(
            f"{which}: bad snapshot magic 0x{magic:08x} (expected 0x{DART_MAGIC:08x}). "
            f"This is not a Dart AOT snapshot.")
    length, = struct.unpack_from("<q", blob, 4)
    kind, = struct.unpack_from("<q", blob, 12)
    if kind == _AOT and _is_module_header(blob):
        # Before anything reads offset 20 as a version hash: a lenient parse would
        # otherwise take the module's format version and CPU name as a hash and carry on.
        raise NotReadYet("module snapshot", "a Dart module snapshot, written by the "
                         "experimental modular AOT compiler", "module snapshots")
    # Both come straight off disk and are trusted downstream: `length` locates the RO data
    # image on uncompressed targets, so a corrupt one silently mislocates every string.
    if not 0 < length <= len(blob):
        raise InputError(
            f"{which}: header declares length {length}, outside the blob "
            f"(0 < length <= {len(blob)})")
    if not 0 <= kind <= _MAX_KIND:
        raise InputError(
            f"{which}: header declares snapshot kind {kind}, which is not one of "
            f"{sorted(KIND)}")
    version_hash = blob[20:52].decode("ascii", "replace")
    if (blob.find(b"\x00", 52, 52 + _MAX_FEATURES + 1) < 0
            and len(blob) > 52 + _MAX_FEATURES):
        raise InputError(
            f"{which}: the features string is longer than {_MAX_FEATURES} bytes. A "
            f"real one from an AOT build is under 160, so this is not a snapshot header "
            f"jadart will read.")

    st = ReadStream(blob, 52)
    features = st.read_cstring()
    if "arm64e" in features.split():
        raise_arm64e("features token arm64e")
    num_base_objects = st.read_unsigned()
    num_objects = st.read_unsigned()
    num_clusters = st.read_unsigned()

    # UnsupportedTarget propagates even when strict=False: --lenient means "this version is
    # unknown, try anyway", but a known version on an unimplemented pointer model is a
    # grammar we know is wrong, not one we're just unsure of.
    profile = versions.resolve(version_hash, features)
    epoch = profile.epoch if profile else None
    arch = profile.arch if profile else None
    # The counts a release adds sit between the three above and the two below
    # (Epoch.header_counts).
    inline = epoch is not None and epoch.code_text_inline
    apart = epoch is not None and epoch.canonical_clusters_first
    if apart:
        # Canonical clusters, then the others, then the field table's length, and no
        # instructions table (Epoch.canonical_clusters_first).
        num_canonical, num_clusters = num_clusters, num_clusters + st.read_unsigned()
    for _ in range(epoch.header_counts - (4 if inline else 5)
                   if epoch is not None else 0):
        st.read_unsigned()
    instr_table_len = 0 if apart else st.read_unsigned()
    # No table in the data image, so no offset of one (Epoch.code_text_inline).
    instr_table_rodata_offset = 0 if inline else st.read_unsigned()
    if epoch is None and strict:
        # Name the release where the hash is a known one, and say what to do next.
        f = versions.parse_features(features)
        target = f["arch"] or "unknown arch"
        if f["compressed"] is not None:
            target += "/compressed-pointers" if f["compressed"] else "/uncompressed-pointers"
        raise UnknownEpoch("\n  ".join(
            [f"unknown format epoch: version_hash={version_hash!r} ({target}).",
             "Refusing to guess, because the wrong grammar mis-parses rather than "
             "failing."] + versions.place_unknown(version_hash)))

    if epoch is not None:
        _check_header(which, kind, num_base_objects, epoch,
                      (num_objects, num_clusters))

    first_cid = None
    if num_clusters > 0 and epoch is not None:
        if apart:
            first_cid = st.read_int()
        else:
            tag = st.read_uint32_tag()
            first_cid, _canon, _imm = epoch.tag.decode(tag)

    return SnapshotHeader(
        which=which, length=length, kind=kind, version_hash=version_hash,
        features=features, num_base_objects=num_base_objects,
        num_objects=num_objects, num_clusters=num_clusters,
        instr_table_len=instr_table_len,
        instr_table_rodata_offset=instr_table_rodata_offset,
        first_cluster_cid=first_cid, epoch=epoch, arch=arch)


def _check_header(which: str, kind: int, base_objects: int, epoch, after=(0, 0)):
    """Refuse a header the VM would not load as an app's AOT snapshot. Raises InputError.

    The checks are on the header alone, so `info` refuses as well, lenient or not. The
    range check in parse_blob is all that a header from an unknown release gets, since
    which enum numbers its kind is not known. It is not enough for a known one: it
    passes kFull, kFullCore and kFullJIT through 3.12, and kModule, which is 3, at 3.13
    (#260). Both the vm and the isolate header are checked, because an app's AOT build
    writes kFullAOT into each."""
    names, aot = (KIND_MERGED, _AOT_MERGED) if epoch.merged else (KIND, _AOT)
    if kind != aot:
        raise InputError(
            f"{which}: header declares snapshot kind {kind} "
            f"({names.get(kind, 'unnamed')}), and a Dart {epoch.dart} app's AOT "
            f"snapshot is kind {aot} ({names[aot]}). jadart reads only that kind, so it "
            f"will not read this one with that grammar.")
    if not epoch.merged:
        return
    # Deserializer::Deserialize FATALs when the count differs from what AddBaseObjects
    # provided (app_snapshot.cc:9983 at 3.13.0). Every ref would be off by the difference.
    if base_objects != epoch.base_objects:
        # A deferred loading unit writes the hash of its program ahead of the counts
        # (FullSnapshotWriter::WriteUnitSnapshot, app_snapshot.cc:10199-10215 at
        # 3.14.5), so its counts are read one place late: `after` holds its base
        # objects, which are all the objects of the root unit, and its own total.
        if epoch.base_objects < after[0] <= after[1]:
            raise InputError(
                f"{which}: this reads as a deferred loading unit of an app, a "
                f"libapp.so-N.part.so of a deferred component. Where a program "
                f"snapshot counts its {epoch.base_objects} base objects it has its "
                f"program's hash, and then {after[0]} base objects, which are the "
                f"root unit's. jadart reads the app's libapp.so, which holds the "
                f"classes and function names of every unit. A unit's own code and "
                f"constants are not read.")
        raise InputError(
            f"{which}: header declares {base_objects} base objects, and a Dart "
            f"{epoch.dart} program snapshot has exactly {epoch.base_objects} (null, "
            f"false, true and four sentinels). The VM refuses any other count, and "
            f"every ref would be off by the difference.")


@kept
def walk_isolate(path, *, full: bool = False) -> dict:
    """Parse the isolate snapshot's header, walk its alloc pass and recover its strings.
    Returns {header, clusters, cid_histogram, strings}. Raises on an unknown epoch or an
    alloc desync.

    `strings` is the text of the canonical String cluster, the interned identifier pool
    (class, method, field and type names). `full=True` runs the complete fill walk and
    returns the strings of every String cluster, which is what the library API and
    `export` report."""
    from collections import Counter
    from .clusters import walk_alloc
    from .fill import recover_canonical_strings

    from .source import read_binary
    src = read_binary(path)
    said = shown_path(src.label)
    elf = open_container(src.data)
    blob = elf.symbol_bytes(images(elf, src.label).data)
    hdr = parse_blob(blob, "isolate", strict=True)
    if hdr.epoch is None:
        raise UnknownEpoch(f"unknown epoch for {said}")

    st = ReadStream.at_clusters(hdr.epoch, blob)
    clusters = walk_alloc(st, hdr.num_base_objects, hdr.num_objects,
                          hdr.num_clusters, epoch=hdr.epoch, is_root_unit=True, arch=hdr.arch)
    if full:
        from .fillwalk import walk_fill
        strings = sorted(set(walk_fill(st, clusters, hdr.epoch, arch=hdr.arch)
                             .strings.values()))
    elif not hdr.epoch.merged or (clusters and clusters[0].name == "StringCid"):
        # Through 3.12 the canonical String cluster is always first. A snapshot where it
        # is not gets an empty list.
        strings = recover_canonical_strings(st, clusters, hdr.epoch, hdr.arch)
    else:
        # From 3.13 the canonical String cluster is not first: the serializer puts the
        # roots' own small clusters ahead of everything (CreateEarlyClusters). Reaching
        # its text means reading what is in front of it in the fill.
        from .fillwalk import walk_fill
        canon = next((cl for cl in clusters
                      if cl.name == "StringCid" and cl.canonical), None)
        strings = []
        if canon is not None:
            read = walk_fill(st, clusters, hdr.epoch, arch=hdr.arch).strings
            strings = [read[r] for r in range(canon.start_ref, canon.stop_ref)
                       if r in read]
    hist = Counter()
    for cl in clusters:
        hist[cl.name] += cl.count      # objects per cid, summed across clusters
    return {"header": hdr, "clusters": clusters, "strings": strings,
            "cid_histogram": dict(hist.most_common())}


def parse_libapp(path, *, strict: bool = True) -> dict[str, SnapshotHeader]:
    """Parse every snapshot header in a libapp.so, keyed "vm" and "isolate".

    A Dart 3.13 library holds one snapshot, which is the program's, so it is keyed
    "isolate" and there is no "vm" entry: `header(path)["isolate"]` means the same
    thing on every release.

    `path` is a libapp.so, a directory, an APK or IPA, or a Source already read out of
    one. A container is read in place, never unpacked; see source.py."""
    return parse_libapp_with_anchor(path, strict=strict)[0]


def parse_libapp_with_anchor(path, *, strict: bool = True):
    """`(headers, anchor)` from a single read of the container.

    `anchor` describes where the isolate instructions image sits, or is None when the
    binary has no such export. It is returned from here because a second open would
    hold the file in memory twice."""
    from .source import read_binary
    src = read_binary(path)
    said = shown_path(src.label)
    data = src.data
    elf = open_container(data)
    layout = _layout(elf, src.label)
    anchor = _anchor_from(elf, layout)
    out: dict[str, SnapshotHeader] = {}
    named = () if layout is None else (
        (("isolate", layout.data),) if layout.merged
        else (("vm", VM_DATA), ("isolate", layout.data)))
    for which, sym in named:
        try:
            blob = elf.symbol_bytes(sym)
        except MissingSymbol:
            # A stripped build has neither symbol and falls through to the magic scan
            # below. Any other error (a symbol pointing outside the file) is corruption
            # and propagates.
            continue
        out[which] = parse_blob(blob, which, strict=strict)
    if not out:
        # Stripped: fall back to the magic scan. One hit past what a library holds is
        # enough to refuse, so the scan stops there.
        found = elf.find_snapshot_magic(limit=_SNAPSHOTS + 1)
        if len(found) > _SNAPSHOTS:
            raise InputError(
                f"{said}: no _kDart*SnapshotData symbols, and the snapshot magic is "
                f"at {len(found)} or more file offsets "
                f"({', '.join(hex(o) for o in found)}). A Flutter library holds at most "
                f"{_SNAPSHOTS} snapshots, the vm and the isolate one, so jadart will not "
                f"guess which of these they are.")
        for i, off in enumerate(found):
            out[f"blob{i}"] = parse_blob(data[off:], f"blob{i}", strict=strict)
    if not out:
        raise InputError(
            f"{said}: no Dart snapshot found (missing _kDart*SnapshotData symbols and "
            f"no snapshot magic). Not a Flutter/Dart AOT library?")
    return out, anchor


def _anchor_from(elf, layout):
    """Where the program's instructions image sits, read off the container it came from,
    or None where the container does not say.

    The symbol names live in this module because disasm.py imports capstone, which
    costs memory, and `info` does not disassemble anything. disasm.py re-exports the
    pre-3.13 name, so there is one definition of it."""
    name = layout.instructions if layout is not None else None
    sym = elf.symbols.get(name) if name else None
    if sym is None:
        return None
    try:
        # ELF records the size. Mach-O leaves it 0, and there it is derived by copying the
        # image.
        size = sym.size or len(elf.symbol_bytes(name))
        out = {"symbol": name, "va": sym.value,
               "file_offset": elf.va_to_offset(sym.value), "size": size,
               "container": "macho" if type(elf).__name__ == "MachO64" else "elf"}
        # Of a universal Mach-O one slice is read, and the reader is told which.
        if getattr(elf, "slice", None):
            out["slice"] = elf.slice
        return out
    except JadartError:
        return None
