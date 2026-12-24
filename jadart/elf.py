"""Minimal dependency-free ELF reader, 32- and 64-bit.

It locates the Dart snapshot blobs in a libapp.so: it resolves a symbol by name to its
virtual address, and maps a virtual address to a file offset.

Both are answered from what the loader uses once the file is mapped. An address is
mapped through the PT_LOAD segments, and a snapshot symbol is looked up in the table
PT_DYNAMIC names, which is what `dlsym` reads (bionic at android-14.0.0_r1:
linker/linker_phdr.cpp:1141 takes the dynamic table from PT_DYNAMIC's address, and
linker/linker.cpp:2865 takes DT_SYMTAB, DT_STRTAB and the hash table from it). Section
headers do not decide either answer. bionic does open them, to check that there are
some and that the SHT_DYNAMIC one agrees with PT_DYNAMIC (linker_phdr.cpp:365 and
:392), and then maps and resolves without them, so a section header that points at
other bytes is not followed here. A file with none is still read: a dump of a loaded
library has none, and other loaders do not ask for them. Section headers are used for
an address only in a file with no segment, and their symbol tables only add names
the dynamic table does not have.

Where the file leaves the loader's answer open, the reader refuses: two PT_DYNAMIC
entries, a PT_DYNAMIC whose file offset is not where its address maps, a tag given
twice with two values, and a snapshot symbol defined twice with two values.

The two classes differ in field widths and, for symbols, in field order: ELF64 writes
st_name, st_info, st_other, st_shndx, st_value, st_size while ELF32 writes st_name,
st_value, st_size, st_info, st_other, st_shndx. Reading one with the other's layout gives
wrong values and no error, so the layout is selected from e_ident[EI_CLASS] and never
guessed.
"""
from __future__ import annotations

import re
import struct
from dataclasses import dataclass

from .errors import ContainerError, MissingSymbol


@dataclass
class Section:
    name: str
    sh_type: int
    addr: int
    offset: int
    size: int


@dataclass
class Symbol:
    name: str
    value: int
    size: int


SHT_NOBITS = 8
_DT_NULL, _DT_HASH, _DT_STRTAB, _DT_SYMTAB, _DT_STRSZ, _DT_SYMENT = 0, 4, 5, 6, 10, 11
_DT_GNU_HASH = 0x6FFFFEF5
#: The dynamic tags this reader acts on, by name.
_DT_READ = {_DT_HASH: "DT_HASH", _DT_STRTAB: "DT_STRTAB", _DT_SYMTAB: "DT_SYMTAB",
            _DT_STRSZ: "DT_STRSZ", _DT_SYMENT: "DT_SYMENT", _DT_GNU_HASH: "DT_GNU_HASH"}
#: The symbols that say where a snapshot's images are (snapshot.py has the names).
_IMAGE_SYMBOL = re.compile(r"_kDart(Vm|Isolate)?Snapshot(Data|Instructions|Text)\Z")
DART_MAGIC = 0xDCDCF5F5


def find_magic(data: bytes, limit: int | None = None) -> list[int]:
    """File offsets where the Dart snapshot magic sits, at most `limit` of them.

    Pass a limit for anything read from a file: a file of nothing but the magic has one
    every four bytes, and listing them all takes many times the file's size in memory
    (#99)."""
    needle = struct.pack("<I", DART_MAGIC)
    out, start = [], 0
    while limit is None or len(out) < limit:
        i = data.find(needle, start)
        if i < 0:
            break
        out.append(i)
        start = i + 4
    return out


class ReadBudget:
    """What reading a container's tables has cost so far, in bytes of the file, by kind.
    charge() raises ContainerError once a kind passes the size of the file.

    A table entry or a name is found by an offset the file gives, and nothing stops two
    of them from overlapping. A crafted string table can start a name at every byte of
    one long string, and many section headers can point at one symbol table (#95).
    Tables that do not overlap cannot cost more than the file has bytes. Linkers
    overlap names only where one is the tail of another, and real files stay well under
    the limit."""

    def __init__(self, size: int):
        self.size = size
        self.spent: dict[str, int] = {}

    def charge(self, what: str, n: int) -> None:
        total = self.spent[what] = self.spent.get(what, 0) + n
        if total > self.size:
            raise ContainerError(
                f"{what} overlap: reading them came to {total} bytes in a {self.size} "
                f"byte file")


class Elf:
    def __init__(self, data: bytes):
        if data[:4] != b"\x7fELF":
            raise ValueError("not an ELF file")
        if data[4] not in (1, 2):
            raise ValueError(f"bad ELF class {data[4]}")
        if data[5] != 1:
            raise ValueError("only little-endian ELF supported")
        self.data = data
        self.bits = 64 if data[4] == 2 else 32
        self._parse()

    def _parse(self):
        d = self.data
        if self.bits == 64:
            (e_shoff,) = struct.unpack_from("<Q", d, 0x28)
            e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", d, 0x3A)
            shdr, sym_fmt, sym_size = "<IIQQQQIIQQ", "<IBBHQQ", 24
        else:
            (e_shoff,) = struct.unpack_from("<I", d, 0x20)
            e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", d, 0x2E)
            shdr, sym_fmt, sym_size = "<IIIIIIIIII", "<IIIBBH", 16
        self._sym_fmt, self._sym_size = sym_fmt, sym_size
        self._segments, self._dynamic = self._program_headers()
        budget = self._budget = ReadBudget(len(d))
        self.sections: list[Section] = []
        self._symtabs = []  # (offset, size, entsize, strtab_offset)
        self.symbols: dict[str, Symbol] = {}
        # What dlsym would find, or None in a file with no dynamic table. Read first, so
        # that these are the symbols kept: the first symbol of a name wins below.
        # Name offsets already read, as file offsets, and where the dynamic table is:
        # (offset, entry size, string table offset, entries).
        self._named: set = set()
        self._loaded_table = (None, 0, None, 0)
        loaded = self._dynamic_symbols()
        if loaded is not None:
            self.symbols.update(loaded)
        # A file can carry no section headers at all (a dump of a loaded library, or
        # one stripped of them, which bionic does not load: linker_phdr.cpp:365). There
        # is no shstrtab to index then. The dynamic table has its symbols, and
        # va_to_offset uses the program headers.
        if e_shnum == 0 or e_shstrndx >= e_shnum:
            return
        # raw section headers first (names resolved after we have the shstrtab)
        raw = []
        for i in range(e_shnum):
            off = e_shoff + i * e_shentsize
            (sh_name, sh_type, _flags, sh_addr, sh_offset, sh_size,
             sh_link, _info, _align, _entsize) = struct.unpack_from(shdr, d, off)
            raw.append((sh_name, sh_type, sh_addr, sh_offset, sh_size, sh_link, _entsize))
        shstr_off = raw[e_shstrndx][3]
        cstr = self._cstr

        section_names: dict[int, str] = {}      # by file offset
        for (sh_name, sh_type, sh_addr, sh_offset, sh_size, sh_link, entsize) in raw:
            at = shstr_off + sh_name
            if at not in section_names:
                section_names[at] = cstr(shstr_off, sh_name)
            name = section_names[at]
            self.sections.append(Section(name, sh_type, sh_addr, sh_offset, sh_size))
            if sh_type in (2, 11):  # SYMTAB, DYNSYM
                if sh_link >= len(raw):
                    raise ContainerError(
                        f"section {name!r} links to string table {sh_link}, which does "
                        f"not exist ({len(raw)} sections)")
                strtab_off = raw[sh_link][3]
                # entsize comes from the file. Below one entry it is not a stride, and
                # ssize // 1 would run one iteration per byte of the table.
                ent = entsize or self._sym_size
                if ent < self._sym_size:
                    raise ContainerError(
                        f"section {name!r} declares a {ent}-byte symbol entry, smaller "
                        f"than the {self._sym_size}-byte ELF{self.bits} symbol")
                # Said here rather than left to the budget, which would call it an
                # overlap.
                n = sh_size // ent
                if n and sh_offset + (n - 1) * ent + self._sym_size > len(d):
                    raise ContainerError(
                        f"section {name!r} runs past the end of the file: its symbols "
                        f"from offset {sh_offset} end at {sh_offset + n * ent} (len "
                        f"{len(d)})")
                self._symtabs.append((sh_offset, sh_size, ent, strtab_off))

        # The file offsets of the names read so far. Another symbol naming one adds
        # nothing, since the first symbol of a name is the one kept, so it is skipped:
        # reading the name again, or only looking it up, costs its length for every
        # symbol on it.
        named = self._named
        for (soff, ssize, sent, str_off) in self._symtabs:
            n = ssize // sent
            # A section header on the dynamic table itself, which every linker writes:
            # the entries read through PT_DYNAMIC are not read and charged again.
            first = 0
            if (soff, sent, str_off) == self._loaded_table[:3]:
                first = min(n, self._loaded_table[3])
            budget.charge("symbol tables", (n - first) * self._sym_size)
            for i in range(first, n):
                st_name, st_value, st_size, _shndx, _bind = self._sym(soff + i * sent)
                if st_name == 0 or str_off + st_name in named:
                    continue
                named.add(str_off + st_name)
                nm = cstr(str_off, st_name)
                # An image symbol only a section header's table has is not one the
                # engine can look up, so it does not say where the program is.
                if loaded is not None and _IMAGE_SYMBOL.match(nm):
                    continue
                if nm and nm not in self.symbols:
                    self.symbols[nm] = Symbol(nm, st_value, st_size)

    def _cstr(self, base: int, idx: int, stop: int | None = None) -> str:
        """The NUL-terminated name at `base + idx`, which must end before `stop`.

        The search has to end in the file: an unterminated string table would otherwise
        raise ValueError from d.index, or have d.find return -1 and slice a name out of
        whatever follows. Every read is charged to the budget (#95), so the callers read
        each offset once."""
        d = self.data
        stop = len(d) if stop is None else min(stop, len(d))
        start = base + idx
        if start < 0 or start >= stop:
            where = "the file" if stop == len(d) else "its string table"
            raise ContainerError(
                f"string table offset {start} is outside {where} (len {len(d)})")
        end = d.find(b"\x00", start, stop)
        if end < 0:
            raise ContainerError(
                f"unterminated string at offset {start} in the string table")
        self._budget.charge("names in the string tables", end + 1 - start)
        return d[start:end].decode("utf-8", "replace")

    def _sym(self, base: int) -> tuple:
        """(st_name, st_value, st_size, st_shndx, binding) of the symbol entry at
        `base`."""
        if self.bits == 64:
            st_name, info, _other, shndx, st_value, st_size = struct.unpack_from(
                self._sym_fmt, self.data, base)
        else:
            st_name, st_value, st_size, info, _other, shndx = struct.unpack_from(
                self._sym_fmt, self.data, base)
        return st_name, st_value, st_size, shndx, info >> 4

    def _dynamic_symbols(self):
        """name -> Symbol for the symbols `dlsym` can find, or None for a file with no
        PT_DYNAMIC. Raises ContainerError for a table the loader could not use, and
        for one that leaves open which symbol it would find.

        bionic's soinfo::prelink_image walks the dynamic table once and keeps, for
        each tag, the value it saw last (linker/linker.cpp:2865-2916 at
        android-14.0.0_r1). The symbol table has no length of its own: DT_HASH states
        it as nchain, and DT_GNU_HASH implies it. A lookup walks one hash chain and
        takes the first entry of that name that is defined and global or weak
        (linker_soinfo.cpp:327-407). This reader walks no chain. It reads every entry
        the hash tables cover, and refuses an image symbol that two of them define
        differently, which is the one case where the order of a chain would decide."""
        if self._dynamic is None:
            return None
        d, wide = self.data, self.bits == 64
        vaddr, p_offset, size = self._dynamic
        # The table is read where its address is mapped (linker_phdr.cpp:1141-1151:
        # `load_bias + phdr.p_vaddr`). p_offset is what bionic reads DT_NEEDED from
        # before it maps anything (linker_phdr.cpp:385-475), so a file whose two
        # places differ shows the loader two tables.
        off = self._segment_offset(vaddr)[0]
        if off != p_offset:
            raise ContainerError(
                f"PT_DYNAMIC is at file offset 0x{p_offset:x}, and its address "
                f"0x{vaddr:x} is mapped from 0x{off:x}. The loader reads the mapped "
                f"one for symbols, so the file names two dynamic tables and jadart "
                f"will not pick one.")
        ent, fmt = (16, "<qQ") if wide else (8, "<iI")
        tags: dict[int, int] = {}
        for at in range(off, min(off + size, len(d)) - ent + 1, ent):
            tag, val = struct.unpack_from(fmt, d, at)
            if tag == _DT_NULL:
                break
            if tag in _DT_READ and tags.setdefault(tag, val) != val:
                raise ContainerError(
                    f"the dynamic table gives {_DT_READ[tag]} twice, as "
                    f"0x{tags[tag]:x} and 0x{val:x}. Loaders differ on which one "
                    f"counts, so jadart will not pick one.")
        if _DT_SYMTAB not in tags or _DT_STRTAB not in tags:
            raise ContainerError(
                "the dynamic table names no symbol table (DT_SYMTAB and DT_STRTAB), so "
                "the loader could look up no symbol in this file")
        step = self._sym_size
        if tags.get(_DT_SYMENT, step) != step:
            # linker.cpp:2914: bionic refuses any other entry size
            raise ContainerError(
                f"the dynamic table declares a {tags[_DT_SYMENT]}-byte symbol entry "
                f"(DT_SYMENT), and an ELF{self.bits} symbol is {step} bytes")
        symtab = self._segment_offset(tags[_DT_SYMTAB])[0]
        strtab, str_room = self._segment_offset(tags[_DT_STRTAB])
        str_stop = strtab + min(str_room, tags.get(_DT_STRSZ, str_room))
        counts = []
        if _DT_HASH in tags:
            at = self._segment_offset(tags[_DT_HASH])[0]
            counts.append(struct.unpack_from("<II", d, at)[1])          # nchain
        if _DT_GNU_HASH in tags:
            counts.append(
                self._gnu_hash_count(self._segment_offset(tags[_DT_GNU_HASH])[0]))
        if not counts:
            # linker.cpp:3238
            raise ContainerError(
                "the dynamic table has neither DT_HASH nor DT_GNU_HASH, so the loader "
                "could look up no symbol in this file")
        # With both tables bionic looks up through DT_GNU_HASH (linker_soinfo.cpp:327)
        # and other loaders through DT_HASH. Every entry either one covers is read.
        count = max(counts)
        if symtab + count * step > len(d):
            raise ContainerError(
                f"the dynamic symbol table runs past the end of the file: {count} "
                f"symbols from offset {symtab} (len {len(d)})")
        self._budget.charge("symbol tables", count * step)
        self._loaded_table = (symtab, step, strtab, count)
        out: dict[str, Symbol] = {}
        named = self._named
        at_offset: dict[int, tuple] = {}     # name offset -> (name, value, size)
        for i in range(count):
            st_name, st_value, st_size, shndx, bind = self._sym(symtab + i * step)
            # dlsym finds a symbol that is defined and global or weak
            # (is_symbol_global_and_defined, which elf_lookup calls at
            # linker_soinfo.cpp:397). SHN_UNDEF is an import, and a local symbol is
            # nobody's answer.
            if st_name == 0 or shndx == 0 or bind not in (1, 2):
                continue
            seen = at_offset.get(st_name)
            if seen is None:
                named.add(strtab + st_name)
                nm = self._cstr(strtab, st_name, str_stop)
                at_offset[st_name] = (nm, st_value, st_size)
                seen = out.get(nm)
                if seen is None:
                    if nm:
                        out[nm] = Symbol(nm, st_value, st_size)
                    continue
                seen = (nm, seen.value, seen.size)
            if _IMAGE_SYMBOL.match(seen[0]) and seen[1:] != (st_value, st_size):
                raise ContainerError(
                    f"the dynamic symbol table defines {seen[0]} twice, at "
                    f"0x{seen[1]:x} and 0x{st_value:x}. Which one a lookup finds "
                    f"depends on the order of its hash chain, so jadart will not "
                    f"pick one.")
        return out

    def _gnu_hash_count(self, at: int) -> int:
        """How many symbols a DT_GNU_HASH table at file offset `at` covers: one past
        the last symbol of the last chain. A chain ends at the entry with bit 0 set."""
        d = self.data
        nbuckets, symoffset, bloom_size, _shift = struct.unpack_from("<IIII", d, at)
        buckets = at + 16 + bloom_size * (8 if self.bits == 64 else 4)
        if buckets + nbuckets * 4 > len(d):
            raise ContainerError("the DT_GNU_HASH table runs past the end of the file")
        self._budget.charge("hash tables", nbuckets * 4)
        last = max(struct.unpack_from(f"<{nbuckets}I", d, buckets), default=0)
        if last < symoffset:
            return symoffset
        chain = buckets + nbuckets * 4 + (last - symoffset) * 4
        while True:
            if chain + 4 > len(d):
                raise ContainerError("a DT_GNU_HASH chain runs past the end of the file")
            self._budget.charge("hash tables", 4)
            word, = struct.unpack_from("<I", d, chain)
            last += 1
            if word & 1:
                return last
            chain += 4

    def _program_headers(self) -> tuple:
        """(vaddr, memsz, offset, filesz) for every PT_LOAD segment, and the (vaddr,
        offset, filesz) of PT_DYNAMIC or None. Raises ContainerError for two
        PT_DYNAMIC entries that differ.

        The program headers are what the loader maps the file by, so they are the way
        to map a virtual address back to a file offset.
        """
        d = self.data
        try:
            if self.bits == 64:
                (e_phoff,) = struct.unpack_from("<Q", d, 0x20)
                e_phentsize, e_phnum = struct.unpack_from("<HH", d, 0x36)
                fmt, va_i, off_i, fsz_i, msz_i = "<IIQQQQQQ", 3, 2, 5, 6
            else:
                (e_phoff,) = struct.unpack_from("<I", d, 0x1C)
                e_phentsize, e_phnum = struct.unpack_from("<HH", d, 0x2A)
                fmt, va_i, off_i, fsz_i, msz_i = "<IIIIIIII", 2, 1, 4, 5
            out, dynamic, two = [], None, None
            for i in range(e_phnum):
                f = struct.unpack_from(fmt, d, e_phoff + i * e_phentsize)
                if f[0] == 1:                       # PT_LOAD
                    out.append((f[va_i], f[msz_i], f[off_i], f[fsz_i]))
                elif f[0] == 2:                     # PT_DYNAMIC
                    found = (f[va_i], f[off_i], f[fsz_i])
                    if dynamic is not None and dynamic != found:
                        two = (dynamic, found)
                    dynamic = dynamic or found
        except (struct.error, IndexError, OverflowError, ValueError):
            return [], None
        if two:
            # bionic takes the first for symbols (linker_phdr.cpp:1141-1151) and the
            # last for the check against the section header (:406-412).
            raise ContainerError(
                f"two PT_DYNAMIC program headers, at 0x{two[0][0]:x} and "
                f"0x{two[1][0]:x}. Loaders differ on which one counts, so jadart will "
                f"not pick one.")
        return out, dynamic

    def _segment_offset(self, va: int) -> tuple:
        """(file offset, bytes of the file the segment holds from there) for an address
        in a PT_LOAD segment. Raises ContainerError for an address in none, in the part
        of one the file does not back, or in two that put it at different offsets."""
        found = None
        for vaddr, memsz, off, filesz in self._segments:
            if vaddr <= va < vaddr + memsz:
                delta = va - vaddr
                if delta >= filesz:
                    continue
                at = off + delta
                if found is not None and found[0] != at:
                    raise ContainerError(
                        f"VA 0x{va:x} is in two loadable segments, at file offsets "
                        f"0x{found[0]:x} and 0x{at:x}. Which bytes are there after "
                        f"loading depends on the loader, so jadart will not pick one.")
                found = (at, filesz - delta)
        if found is None:
            raise ContainerError(f"VA 0x{va:x} not in any loadable section or segment")
        return found

    def va_to_offset(self, va: int) -> int:
        # The segments decide wherever the file has any: they are what gets mapped. A
        # section header that puts the address elsewhere is not followed.
        if self._segments:
            return self._segment_offset(va)[0]
        for s in self.sections:
            if s.sh_type != SHT_NOBITS and s.addr <= va < s.addr + s.size:
                return va - s.addr + s.offset
        raise ContainerError(f"VA 0x{va:x} not in any loadable section or segment")

    def symbol_bytes(self, name: str) -> bytes:
        # MissingSymbol and not KeyError, because callers reach this outside
        # open_container's own try, and pointing the tool at libflutter.so is a common
        # mistake. The message says only that the symbol is missing. Which file a snapshot
        # is in is for snapshot.images to say, which knows both symbol layouts (#253).
        sym = self.symbols.get(name)
        if sym is None:
            raise MissingSymbol(f"no symbol {name!r} in this ELF")
        off = self.va_to_offset(sym.value)
        end = off + sym.size
        if off < 0 or end > len(self.data):
            raise ContainerError(
                f"symbol {name!r} spans {off}..{end}, past the end of the file "
                f"(len {len(self.data)})")
        if self._segments and sym.size > self._segment_offset(sym.value)[1]:
            raise ContainerError(
                f"symbol {name!r} is {sym.size} bytes at VA 0x{sym.value:x}, and the "
                f"segment that holds its start has "
                f"{self._segment_offset(sym.value)[1]} bytes of the file from there")
        return self.data[off:end]

    def function_symbols(self, lo_va: int, hi_va: int) -> list[Symbol]:
        """Symbols with a nonzero size whose VA falls in [lo_va, hi_va), sorted by VA.
        On dwarf_stack_traces_mode builds these carry the qualified Dart names
        (`Class.method`) that the snapshot itself no longer holds."""
        out = [s for s in self.symbols.values()
               if s.size > 0 and lo_va <= s.value < hi_va]
        out.sort(key=lambda s: s.value)
        return out

    def find_snapshot_magic(self, limit: int | None = None) -> list[int]:
        """Fallback for stripped binaries: file offsets where the Dart magic sits."""
        return find_magic(self.data, limit)


# The older name, used across the codebase and in tests. It covers both widths.
Elf64 = Elf
