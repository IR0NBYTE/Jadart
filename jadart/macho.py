"""Minimal dependency-free Mach-O 64 reader (iOS / macOS Dart AOT snapshots).

Same job as elf.py for another container: locate the `_kDart*` blobs, resolve a symbol to
a virtual address, map a VA to a file offset. It presents the same surface as elf.py, so
the rest of jadart does not depend on which container it was handed.

Since Flutter 3.44.4 the iOS `App.framework/App` is produced by gen_snapshot's own Mach-O
writer (`--snapshot_kind=app-aot-macho-dylib`), without assembling and linking through
Xcode, so the cached `ios-release/gen_snapshot_arm64` is enough to build a
production-identical artifact. The blobs live in `__TEXT,__const` (snapshot data) and
`__TEXT,__text` (instructions), under the same symbol names ELF uses.

An address is mapped the way dyld maps it, through the segments: a segment's file
bytes are copied to its address (dyld-1042.1, common/MachOAnalyzer.cpp:428), and the
`offset` field of a section header takes no part in that. A snapshot symbol is looked
up the way `dlsym` does: in the export trie where the file has one, and in the
external symbols of LC_SYMTAB only where it has none (common/MachOLoaded.cpp:263-371).
So a section header or a symbol table entry that points somewhere else is not
followed.

Mach-O symbols carry no size: `nlist_64` has no equivalent of `st_size`, so a symbol's
extent has to be derived. It cannot end at the next symbol, because thousands of function
symbols sit inside the instructions blob and the image would stop at its first function.
An extent runs to the end of its section, tightened only by the next `_kDart*` boundary
symbol in that section. That gives exact extents for the data blobs (VmSnapshotData ends
where IsolateSnapshotData begins) and the full image for the instructions.

Dart 3.13 writes one snapshot under `_kDartSnapshotData` and `_kDartSnapshotText` in both
containers (snapshot.py). The boundary rule covers those names, since it keys on the
`kDart` prefix, but this is read from the SDK and not measured: no 3.13 Mach-O has been
through this reader.
"""
from __future__ import annotations

import re
import struct

# errors.py imports nothing from the package, so this makes no cycle, and macho.py needs
# no import of container.py to raise these.
from .errors import ContainerError, MissingSymbol, NotReadYet
from dataclasses import dataclass

from .elf import ReadBudget, Symbol, find_magic

MH_MAGIC_64 = 0xFEEDFACF
MH_CIGAM_64 = 0xCFFAEDFE          # big-endian 64 (not supported; arm64/x64 are LE)
FAT_MAGIC = 0xCAFEBABE
FAT_CIGAM = 0xBEBAFECA
#: The first bytes of a universal file, with 32 bit and with 64 bit slice offsets. Its
#: header is big endian whatever the slices are.
_FAT, _FAT_64 = b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"
CPU_TYPE_ARM64 = 0x0100000C
CPU_TYPE_X86_64 = 0x01000007
_SLICE_NAMES = {CPU_TYPE_ARM64: "arm64", CPU_TYPE_X86_64: "x86_64"}
#: The most load commands read. A linked binary has a few dozen, and a few hundred with
#: many libraries.
MAX_LOAD_COMMANDS = 1 << 16
#: arm64e with the pointer authentication ABI bit (runtime/platform/mach_o.h:49 at the
#: SDK commit docs/whats-coming.md pins).
CPU_SUBTYPE_ARM64E = 0x80000002
#: The first four bytes of a Dart bytecode file, 0x44424333 little endian
#: (runtime/vm/constants_kbc.h:274-277).
BYTECODE_MAGIC = b"3CBD"
LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x02
LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64 = 0x21, 0x2C
LC_DYLD_INFO, LC_DYLD_INFO_ONLY = 0x22, 0x80000022
LC_DYLD_EXPORTS_TRIE = 0x80000033
N_EXT = 0x01
N_STAB = 0xE0
#: Export trie flags (mach-o/loader.h): the kind in the low two bits, then re-export
#: and stub-and-resolver, neither of which is an address in this file.
_EXPORT_KIND_MASK, _EXPORT_REEXPORT, _EXPORT_STUB = 0x03, 0x08, 0x10
#: The symbols that say where a snapshot's images are (snapshot.py has the names).
_IMAGE_SYMBOL = re.compile(r"_kDart(Vm|Isolate)?Snapshot(Data|Instructions|Text)\Z")
_IMAGE_NAMES = tuple(f"_kDart{who}Snapshot{what}" for who in ("Vm", "Isolate", "")
                     for what in ("Data", "Instructions", "Text"))
N_TYPE = 0x0E
N_SECT = 0x0E                      # n_type & N_TYPE == N_SECT -> defined in a section


@dataclass
class MachSection:
    sectname: str
    segname: str
    addr: int
    size: int
    offset: int

    @property
    def name(self) -> str:
        return f"{self.segname},{self.sectname}"

    @property
    def is_zerofill(self) -> bool:
        # __bss and friends occupy no file bytes; offset is meaningless for them
        return self.offset == 0 and self.size > 0 and self.sectname.startswith("__bss")


def _thin_slice(data) -> tuple:
    """(file offset, size, what it is) of the slice of a universal file that is read.

    The slices are found as dyld finds them (FatFile::forEachSlice, common/
    MachOFile.cpp:146-215 at dyld-1042.1): the header is big endian, a slice that runs
    past the file or whose own header names another CPU is passed over (:116-131),
    and one entry past the count is a slice too where it says arm64 (:181-190), which
    is how a slice is kept from tools that only read the count. arm64 is preferred to
    x86_64, as it is among the ABIs of an APK. Two slices for the CPU chosen are not
    picked between."""
    wide = data[:4] == _FAT_64
    entry, form = (32, ">IIQQ") if wide else (20, ">IIII")
    count, = struct.unpack_from(">I", data, 4)
    limit = (4096 - 8) // entry
    if count > limit:
        raise ContainerError(
            f"a universal Mach-O header that names {count} slices, more than the "
            f"{limit} the loader allows. (A Java class file starts with the same "
            f"four bytes.)")
    hidden = 0 if wide or count == limit else 1
    if 8 + (count + hidden) * entry > len(data):
        raise ContainerError("a universal Mach-O header that runs past the end of the "
                             "file")
    found: dict = {}
    seen = []
    for i in range(count + hidden):
        cpu, sub, at, size = struct.unpack_from(form, data, 8 + i * entry)
        if i == count and (cpu != CPU_TYPE_ARM64 or sub & 0x00FFFFFF > 1):
            continue
        seen.append(f"cputype 0x{cpu:x}")
        if at + size > len(data) or size < 32:
            continue
        magic, own, own_sub = struct.unpack_from("<III", data, at)
        if magic != MH_MAGIC_64 or own != cpu:
            continue
        if cpu == CPU_TYPE_ARM64 and own_sub & 0x00FFFFFF == 2:
            found.setdefault("arm64e", []).append((at, size))
        elif cpu in _SLICE_NAMES:
            found.setdefault(_SLICE_NAMES[cpu], []).append((at, size))
    for name in ("arm64", "x86_64"):
        slices = found.get(name, [])
        if len(slices) > 1:
            raise ContainerError(
                f"this universal Mach-O has {len(slices)} {name} slices, at file "
                f"offsets {' and '.join(f'0x{at:x}' for at, _n in slices)}. Which one "
                f"runs is the loader's choice, so jadart will not pick one. `lipo` "
                f"can write the one you mean to a file of its own.")
        if slices:
            at, size = slices[0]
            return at, size, (f"{name}, the slice at file offset 0x{at:x} of a "
                              f"universal Mach-O")
    if "arm64e" in found:
        raise_arm64e("the arm64 slice of this universal Mach-O has cpusubtype "
                     "0x80000002")
    raise ContainerError(
        f"a universal Mach-O with no arm64 or x86_64 slice that can be read (it "
        f"names {', '.join(seen) or 'no slices'})")


class MachO64:
    def __init__(self, data: bytes):
        if len(data) < 32:
            raise ValueError("not a Mach-O file (too short)")
        self.data = data
        #: Where the Mach-O that is read starts in the file, and what it is: 0 and
        #: None, but for a universal file, where it is one slice.
        self._base, self.slice = 0, None
        image = data
        if data[:4] in (_FAT, _FAT_64):
            self._base, size, self.slice = _thin_slice(data)
            image = data[self._base:self._base + size]
        (magic,) = struct.unpack_from("<I", image, 0)
        if magic == MH_CIGAM_64:
            raise ValueError("big-endian Mach-O is not supported")
        if magic != MH_MAGIC_64:
            raise ValueError("not a Mach-O 64 file")
        self._image = image
        self._parse()

    def _parse(self):
        d = self._image
        _magic, self.cputype, _sub, self.filetype, ncmds, sizeofcmds, _flags, _res = \
            struct.unpack_from("<IiiIIIII", d, 0)
        self.sections: list[MachSection] = []
        self.symbols: dict[str, Symbol] = {}
        #: (name, vmaddr, vmsize, fileoff, filesize) of each LC_SEGMENT_64
        self._segments: list = []
        tries: list = []          # (command, file offset, size) of each export trie
        tables: list = []         # (symoff, nsyms, stroff, strsize) of each LC_SYMTAB
        external: dict = {}       # image symbol -> the values LC_SYMTAB exports it at
        # The loader's own checks on the load commands (MachOFile::forEachLoadCommand,
        # common/MachOFile.cpp:1015-1058 at dyld-1042.1): they lie inside sizeofcmds,
        # and each is at least its eight byte head. The count is jadart's own bound: a
        # file can spend all its bytes on empty commands, and walking a gigabyte of
        # them in Python is a hang.
        ends = 32 + sizeofcmds
        if ends > len(d):
            raise ContainerError(f"the load commands end at offset {ends}, past the "
                                 f"end of the file (len {len(d)})")
        if ncmds > MAX_LOAD_COMMANDS:
            raise ContainerError(f"{ncmds} load commands, where jadart reads at most "
                                 f"{MAX_LOAD_COMMANDS}")
        # Nothing ties a segment's section count to its load command, a symbol table to
        # one load command or a name offset to one name, so all three are charged
        # against the file's size (#95).
        budget = self._budget = ReadBudget(len(d))
        off = 32
        for _ in range(ncmds):
            if off + 8 > ends:
                raise ContainerError(f"load command at 0x{off:x} runs past the end of "
                                     f"the load commands (0x{ends:x})")
            cmd, cmdsize = struct.unpack_from("<II", d, off)
            if cmdsize < 8 or off + cmdsize > ends:
                raise ContainerError(f"bad load command size {cmdsize} at 0x{off:x}")
            if cmd == LC_SEGMENT_64:
                segname = d[off + 8:off + 24].split(b"\x00")[0].decode("utf-8", "replace")
                self._segments.append(
                    (segname, *struct.unpack_from("<QQQQ", d, off + 24)))
                nsects, = struct.unpack_from("<I", d, off + 64)
                so = off + 72
                # Each header is read up to its file offset, 52 of its 80 bytes. Said
                # here rather than left to the budget, which would call it an overlap.
                if nsects and so + (nsects - 1) * 80 + 52 > len(d):
                    raise ContainerError(
                        f"segment {segname!r} runs past the end of the file: its section "
                        f"headers from offset {so} end at {so + nsects * 80} (len "
                        f"{len(d)})")
                budget.charge("section headers", nsects * 80)
                for _i in range(nsects):
                    sect = d[so:so + 16].split(b"\x00")[0].decode("utf-8", "replace")
                    addr, size = struct.unpack_from("<QQ", d, so + 32)
                    foff, = struct.unpack_from("<I", d, so + 48)
                    self.sections.append(MachSection(sect, segname, addr, size, foff))
                    so += 80
            elif cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64):
                cryptoff, cryptsize, cryptid = struct.unpack_from("<III", d, off + 8)
                if cryptid:
                    raise ContainerError(
                        f"this binary is encrypted with FairPlay, as the App Store "
                        f"delivers it (LC_ENCRYPTION_INFO cryptid {cryptid}): bytes "
                        f"0x{cryptoff:x} to 0x{cryptoff + cryptsize:x} of the file are "
                        f"ciphertext. Only a device the app is installed on can "
                        f"decrypt it. Dump the decrypted binary from such a device "
                        f"(frida-ios-dump and bagbak do this) and give jadart that "
                        f"file. A dump that still says this had its cryptid left at "
                        f"{cryptid}: set it to 0.")
            elif cmd == LC_DYLD_EXPORTS_TRIE:
                tries.append(("LC_DYLD_EXPORTS_TRIE",
                              *struct.unpack_from("<II", d, off + 8)))
            elif cmd in (LC_DYLD_INFO, LC_DYLD_INFO_ONLY):
                tries.append(("LC_DYLD_INFO", *struct.unpack_from("<II", d, off + 40)))
            elif cmd == LC_SYMTAB:
                symoff, nsyms, stroff, strsize = struct.unpack_from("<IIII", d, off + 8)
                tables.append((symoff, nsyms, stroff, strsize))
                # Only the entries that fit in the file are read.
                nsyms = min(nsyms, max(0, (len(d) - symoff) // 16))
                budget.charge("symbol tables", nsyms * 16)
                stop = min(len(d), stroff + strsize)
                # The name offsets read so far in this table. The first symbol of a name
                # is the one kept, so another symbol at the same offset is skipped:
                # reading the name again, or only making its alias and looking both up,
                # costs its length for every symbol on it.
                named = set()
                image_at: dict = {}   # name offset -> image symbol, in this table
                for i in range(nsyms):
                    base = symoff + i * 16
                    n_strx, n_type, _n_sect, _n_desc, n_value = struct.unpack_from(
                        "<IBBHQ", d, base)
                    if not n_strx or (n_type & N_TYPE) != N_SECT:
                        continue
                    # What dlsym can find: external, and not a debugger's entry
                    # (MachOLoaded.cpp:438).
                    exported = n_type & N_EXT and not n_type & N_STAB
                    if n_strx in named:
                        if n_strx in image_at and exported:
                            external[image_at[n_strx]].add(n_value)
                        continue
                    named.add(n_strx)
                    # Bounded by the declared string-table size. Unbounded, a table with
                    # no NUL scans the whole file, and find returning -1 would slice a
                    # name out of whatever follows the real one. A scan that finds no NUL
                    # costs as much as one that does, so both are charged. The charge is
                    # never negative, for a start past the table.
                    start = stroff + n_strx
                    end = d.find(b"\x00", start, stop)
                    budget.charge("names in the string tables",
                                  max(0, (stop if end < 0 else end + 1) - start))
                    if end < 0:
                        continue
                    nm = d[start:end].decode("utf-8", "replace")
                    if not nm:
                        continue
                    if _IMAGE_SYMBOL.match(nm):
                        image_at[n_strx] = nm
                        external.setdefault(nm, set())
                        if not exported:
                            continue        # it locates no image
                        external[nm].add(n_value)
                    # Keep the name exactly as written: the snapshot blobs are spelled
                    # `_kDartIsolateSnapshotData` in both containers, so stripping
                    # Mach-O's C underscore here would break every lookup.
                    if nm not in self.symbols:
                        self.symbols[nm] = Symbol(nm, n_value, 0)   # size derived on demand
                    # Also accept the spelling without the underscore, for --disasm by
                    # name, where a user may type the Dart symbol without the prefix.
                    alias = nm[1:] if nm.startswith("_") else None
                    if alias and alias not in self.symbols:
                        self.symbols[alias] = Symbol(alias, n_value, 0)
            off += cmdsize
        self._exported(tries, tables, external)

    def _exported(self, tries: list, tables: list, external: dict) -> None:
        """Settle where each image symbol is, as `dlsym` would find it, and refuse a
        file that leaves it open.

        dyld looks a name up in the export trie (Loader::hasExportedSymbol,
        dyld/Loader.cpp:2396-2451 at dyld-1042.1). Its older lookup scans the external
        symbols of LC_SYMTAB in a file with no trie (common/MachOLoaded.cpp:362-372),
        and that is how the images of such a file are found here. An address in the
        trie is an offset from the Mach-O header, which is where __TEXT is mapped."""
        linkedit = next((s for s in self._segments if s[0] == "__LINKEDIT"), None)
        if linkedit is not None:
            # dyld reaches these tables through the mapping of __LINKEDIT
            # (MachOLoaded.cpp:184-198), so one outside that segment's file bytes is
            # not the table a loaded image would use.
            lo, hi = linkedit[3], linkedit[3] + linkedit[4]
            spans = [("an export trie", o, n) for _c, o, n in tries if n] + [
                (what, o, n) for symoff, nsyms, stroff, strsize in tables
                for what, o, n in (("a symbol table", symoff, nsyms * 16),
                                   ("a string table", stroff, strsize)) if n]
            for what, o, n in spans:
                if not lo <= o <= o + n <= hi:
                    raise ContainerError(
                        f"{what} at file offset 0x{o:x} is outside the __LINKEDIT "
                        f"segment (0x{lo:x} to 0x{hi:x}), where the loader reads it")
        for cmd in {c for c, _o, n in tries if n}:
            if len({(o, n) for c, o, n in tries if c == cmd and n}) > 1:
                raise ContainerError(
                    f"two {cmd} load commands name different export tries, and a "
                    f"file has one. jadart will not pick one.")
        # LC_DYLD_EXPORTS_TRIE first, as getExportsTrie does (MachOLoaded.cpp:184).
        trie = next(((o, n) for want in ("LC_DYLD_EXPORTS_TRIE", "LC_DYLD_INFO")
                     for c, o, n in tries if c == want and n), None)
        text = next((s[1] for s in self._segments if s[0] == "__TEXT"), 0)
        names = _IMAGE_NAMES if trie is not None else tuple(external)
        for name in names:
            if trie is not None:
                found = self._trie_lookup(trie[0], trie[1], name)
                values = set() if found is None else {text + found}
            else:
                values = external[name]
            if len(values) > 1:
                raise ContainerError(
                    f"the symbol table exports {name} twice, at "
                    f"{' and '.join(f'0x{v:x}' for v in sorted(values))}. Which one a "
                    f"lookup finds is the loader's choice, so jadart will not pick "
                    f"one.")
            # The spelling without the underscore goes with it (see _parse).
            for spelt in (name, name[1:]):
                self.symbols.pop(spelt, None)
                for value in values:
                    self.symbols[spelt] = Symbol(spelt, value, 0)

    def _trie_lookup(self, start: int, size: int, name: str):
        """The offset from the Mach-O header that the export trie at file offset
        `start` gives `name`, or None where the trie does not export it. Raises
        ContainerError for an export that is not an address in this file.

        The walk is MachOFile::trieWalk (common/MachOFile.cpp:2670-2755 at
        dyld-1042.1): at each node the first edge that is a prefix of what is left of
        the name is taken, an empty one included, and a node reached twice ends the
        lookup with nothing found."""
        d, end = self._image, min(len(self._image), start + size)
        left = name.encode("utf-8")

        def uleb(p):
            value = shift = 0
            while True:
                if p >= end or shift > 63:
                    raise ContainerError("a number in the export trie does not end")
                b = d[p]
                p += 1
                value |= (b & 0x7F) << shift
                shift += 7
                if not b & 0x80:
                    return value, p

        p, visited = start, {0}
        while p < end:
            terminal, p = uleb(p)
            if not left and terminal:
                flags, q = uleb(p)
                if flags & (_EXPORT_KIND_MASK | _EXPORT_REEXPORT | _EXPORT_STUB):
                    raise ContainerError(
                        f"the export trie gives {name} flags 0x{flags:x}: not a "
                        f"plain address in this file")
                return uleb(q)[0]
            p += terminal
            if p >= end:
                return None
            children, p = d[p], p + 1
            self._budget.charge("export trie nodes", 1 + terminal)
            for _child in range(children):
                stop = d.find(b"\x00", p, end)
                if stop < 0:
                    return None
                edge = d[p:stop]
                self._budget.charge("export trie nodes", len(edge) + 1)
                node, p = uleb(stop + 1)
                if left.startswith(edge):
                    if node in visited or node > end - start:
                        return None
                    visited.add(node)
                    left = left[len(edge):]
                    p = start + node
                    break
            else:
                return None
        return None

    # the surface jadart consumes
    def _section_of(self, va: int):
        for s in self.sections:
            if not s.is_zerofill and s.addr <= va < s.addr + s.size:
                return s
        return None

    def _segment_offset(self, va: int) -> tuple:
        """(offset in the image, bytes of the file its segment holds from there) for an
        address a segment maps from the file. Raises ContainerError for an address in
        none, or in two that put it at different offsets (dyld refuses overlapping
        segments, common/MachOFile.cpp:3864-3885)."""
        found = None
        for _name, vmaddr, vmsize, fileoff, filesize in self._segments:
            if vmaddr <= va < vmaddr + min(vmsize, filesize):
                at = fileoff + va - vmaddr
                if found is not None and found[0] != at:
                    raise ContainerError(
                        f"VA 0x{va:x} is in two segments, at file offsets "
                        f"0x{found[0]:x} and 0x{at:x}, so jadart will not pick one")
                found = (at, filesize - (va - vmaddr))
        if found is None:
            raise ContainerError(f"VA 0x{va:x} is not in a segment the file backs")
        return found

    def va_to_offset(self, va: int) -> int:
        # The segments decide: they are what dyld maps (MachOAnalyzer.cpp:428). A
        # section header's own file offset is not followed. The offset is one in the
        # file that was given, so for a universal file the slice's start is added.
        return self._base + self._segment_offset(va)[0]

    def symbol_bytes(self, name: str) -> bytes:
        sym = self.symbols.get(name)
        if sym is None:
            raise MissingSymbol(f"no symbol {name!r} in this Mach-O")
        sec = self._section_of(sym.value)
        if sec is None:
            raise ContainerError(
                f"symbol {name} at 0x{sym.value:x} is not in a mapped section")
        end = sec.addr + sec.size
        # Tighten to the next snapshot boundary symbol in the same section, never to the
        # next symbol of any kind, which would cut the instructions image at its first
        # function. An address between `sym` and the end of its section is inside the
        # section already. Looking the section up for each boundary symbol would scan
        # every section per symbol, which a crafted file can make cost their product
        # (#95).
        for other in self.symbols.values():
            if (other.value > sym.value and other.value < end
                    and other.name.lstrip("_").startswith("kDart")):
                end = other.value
        off, room = self._segment_offset(sym.value)
        size = end - sym.value
        if size > room or off + size > len(self._image):
            raise ContainerError(
                f"symbol {name} spans 0x{size:x} bytes from file offset "
                f"0x{self._base + off:x}, past what its segment or the file holds")
        return self._image[off:off + size]

    def function_symbols(self, lo_va: int, hi_va: int) -> list[Symbol]:
        """Symbols inside [lo_va, hi_va), sorted by VA, with sizes synthesised from the gap
        to the next symbol (Mach-O doesn't record them)."""
        inside = sorted((s for s in self.symbols.values() if lo_va <= s.value < hi_va),
                        key=lambda s: s.value)
        out = []
        for i, s in enumerate(inside):
            nxt = inside[i + 1].value if i + 1 < len(inside) else hi_va
            out.append(Symbol(s.name, s.value, max(0, nxt - s.value)))
        return out

    def find_snapshot_magic(self, limit: int | None = None) -> list[int]:
        return [self._base + at for at in find_magic(self._image, limit)]


def _refuse_by_name(data: bytes) -> None:
    """Raise NotReadYet for the three kinds of file the leading bytes name and jadart
    does not read: a Windows PE file, a Dart bytecode file and an arm64e Mach-O.

    Each test is the one docs/whats-coming.md gives, and reads at most twelve bytes. None
    of them can hold for a file jadart reads: an ELF starts 7f 45 4c 46, and only an
    arm64e build carries cpusubtype 0x80000002."""
    if data[:2] == b"MZ":
        raise NotReadYet("windows", "a Windows PE file (MZ), the format of the app.so in "
                         "a Flutter Windows build", "Windows builds")
    if data[:4] == BYTECODE_MAGIC and len(data) >= 8:
        version, = struct.unpack_from("<I", data, 4)
        raise NotReadYet("bytecode", f"a Dart bytecode file (dynamic modules, format "
                         f"version {version}), code loaded at run time from outside "
                         f"libapp", "bytecode")
    if len(data) >= 12 and data[:4] == MH_MAGIC_64.to_bytes(4, "little"):
        cputype, subtype = struct.unpack_from("<II", data, 4)
        if cputype == CPU_TYPE_ARM64 and subtype == CPU_SUBTYPE_ARM64E:
            raise_arm64e("Mach-O cpusubtype 0x80000002")


def raise_arm64e(seen: str):
    """The one arm64e refusal, from the Mach-O header or from the features string."""
    raise NotReadYet("arm64e", f"an arm64e build, Apple arm64 with pointer "
                     f"authentication ({seen})", "arm64e builds")


def open_container(data: bytes):
    """Return an ELF (32- or 64-bit) or MachO64 reader for `data`, whichever it is.

    Raises ContainerError for every failure, including the ones the header parsers
    raise as ValueError and the ones a short file raises as struct.error, so that a
    caller can catch it by type as the package docstring promises. An unrecognised
    container is reported with its magic. Of a universal (fat) Mach-O one slice is
    read (_thin_slice)."""
    from .elf import Elf
    _refuse_by_name(data)
    try:
        if data[:4] == b"\x7fELF":
            return Elf(data)
        if len(data) >= 4:
            (magic,) = struct.unpack_from("<I", data, 0)
            if magic in (MH_MAGIC_64, MH_CIGAM_64) or data[:4] in (_FAT, _FAT_64):
                return MachO64(data)
    except ContainerError:
        raise
    except (ValueError, struct.error, IndexError, KeyError, OverflowError,
            UnicodeDecodeError, MemoryError) as exc:
        head = data[:8].hex() if data else "<empty>"
        raise ContainerError(
            f"malformed container (leading bytes {head}): {exc}") from exc
    head = data[:4].hex() if data else "<empty>"
    raise ContainerError(f"unrecognised container (leading bytes {head}); expected ELF or "
                         f"Mach-O 64")
