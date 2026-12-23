"""Tier 1 foundation: Instructions image + per-function ARM64 disassembly (jadart).

Maps a recovered Function to its Code object's byte range in the instructions image
(via the InstructionsTable rodata) and disassembles it with capstone, annotating
ObjectPool loads (PP/X27-relative) and direct BL call targets with recovered names.
This is the first Tier 1 step. The result is annotated disassembly.

InstructionsTable layout (runtime/vm/{app_snapshot.cc,image_snapshot.cc,raw_object.h}):
the table is a OneByteString object in the isolate DATA image at
roundUp(header.length, 64) + instr_table_rodata_offset; skip its 16-byte header to
reach {canon u32, length u32, first_entry_with_code u32, pad u32} then `length`
DataEntry {pc_offset u32, stackmap_offset u32}. Code cluster-index i maps to entry
first_entry_with_code + i; pc_offset is the byte offset into the instructions image.
"""
from __future__ import annotations

from .errors import InputError, JadartError
from .keep import in_session, kept

import bisect
import re
import struct
import sys
from array import array
from dataclasses import dataclass

try:
    from capstone import (Cs, CS_ARCH_ARM, CS_ARCH_ARM64, CS_ARCH_X86, CS_MODE_64,
                          CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN)
    _HAVE_CAPSTONE = True
    _CAPSTONE_IMPORT_ERROR = None
except Exception as exc:                       # noqa: BLE001 - reported, not swallowed
    # Kept, and reported by MissingDisassembler. Discarding it told a user who HAD
    # installed capstone to install capstone, when the real cause was an ABI mismatch in
    # the bundled libcapstone, ten minutes to find something the exception already said.
    _HAVE_CAPSTONE = False
    # Its text and not the exception: that holds the frame that raised it and every
    # frame under it, so whoever imported this module first, a lift where held.py reads
    # a pool slot, stayed in memory with all it held for as long as the process ran.
    _CAPSTONE_IMPORT_ERROR = repr(exc)

from .macho import open_container
from .branches import B54, CALL, CJUMP, CLASS, JUMP, NONE
from .branches import code_target, printed_number, word_target
from .branches import UNDECODABLE_BYTE as _UNDECODABLE_BYTE
from .objstore import stub_names
from .vmstubs import thread_slots, vm_stub_names
from .fill import quoted
from .stream import ReadStream, TruncatedSnapshot
from . import versions


SNAPSHOT_MAGIC_SIZE = 4      # Snapshot::kMagicSize; excluded from the stored length

#: One decoder for the process. Opening a capstone handle is a cs_open/cs_close pair and
#: `export` disassembles 8,194 ranges, so it was paying for 8,194 of them. The handle is
#: stateless for our purposes: every decode call allocates its own instruction array, and
#: nothing here is threaded.
_MD: dict = {}
#: Whether this capstone build exposes disasm_lite. A diet build does not (it has no
#: mnemonic or operand strings to hand back), and there the object-building path is the
#: only one, so the fast path is probed once rather than assumed.
_HAVE_LITE = False

#: Instruction sets this file can decode, by the architecture name in the features string.
#: `arm` is ARM mode, not Thumb: Dart's arm32 AOT backend emits A32 throughout
#: (assembler_arm.cc), and asking capstone for Thumb turns that into plausible nonsense
#: rather than failing, 13 decoded instructions where 18 exist, none of them the code
#: that is there. Probe rather than assume was cheap: the same 72 bytes decode as coherent
#: Dart in ARM mode and as unrelated branches in Thumb.
_DECODERS = {
    "arm64": (lambda: CS_ARCH_ARM64, lambda: CS_MODE_LITTLE_ENDIAN,
              b"\x00\x00\x80\xd2"),                            # mov x0, #0
    "arm":   (lambda: CS_ARCH_ARM, lambda: CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN,
              b"\x00\x00\xa0\xe3"),                            # mov r0, #0
    # x86_64 in Intel syntax, capstone's default and the SDK's own disassembler's.
    # Variable width: see _VARIABLE (#448).
    "x64":   (lambda: CS_ARCH_X86, lambda: CS_MODE_64,
              b"\x31\xc0"),                                    # xor eax, eax
}

#: The instruction sets whose instructions are not one word each. A row's end is not its
#: address plus 4 there, and an undecodable byte loses the sweep its place (#448).
_VARIABLE = frozenset({"x64"})


def _decoder(arch_name: str = "arm64"):
    """The decoder for one instruction set, opened on first use.

    One handle per architecture rather than per call: opening a capstone handle is a
    cs_open/cs_close pair and `export` disassembles thousands of ranges.
    """
    global _HAVE_LITE
    md = _MD.get(arch_name)
    if md is None:
        arch, mode, probe = _DECODERS[arch_name]
        md = _MD[arch_name] = Cs(arch(), mode())
        try:
            next(md.disasm_lite(probe, 0), None)
            _HAVE_LITE = True
        except Exception:
            _HAVE_LITE = False
    return md


def _round_up(v: int, a: int) -> int:
    return (v + a - 1) & ~(a - 1)


@dataclass
class CodeRange:
    pc_offset: int
    size: int
    owner_ref: int


def _string_header_size(word: int, slot: int) -> int:
    """Bytes from a heap String's start to its character data, for one target.

    tags_ is one machine word. The hash is a field of its own only when
    HASH_IN_OBJECT_HEADER is undefined, which globals.h ties to 32-bit; on 64-bit it lives
    in the spare upper half of the tags word. Then a Smi length, one pointer slot wide.
    The whole thing is rounded up to a word because that is where the object's data starts,
    and it is that rounding (not the field widths) that makes a 64-bit compressed
    header 16 bytes rather than the 12 its fields occupy."""
    fields = word + (0 if word == 8 else slot) + slot
    return (fields + word - 1) & ~(word - 1)


def parse_instructions_table(data: bytes, header_length: int, itro: int,
                            arch=None, symbol: str = "the data symbol"
                            ) -> tuple[list[int], int]:
    """Return (pc_offsets, first_entry_with_code). pc_offsets[i] is the instruction
    offset for instructions-table entry i (image-base relative).

    The table rides inside a OneByteString in the data image, so the offset to its payload
    is that object's header, which is target-shaped: `[tags+hash 8][length 8]` on 64-bit,
    where HASH_IN_OBJECT_HEADER puts the hash in the spare half of the tags word, against
    `[tags 4][hash 4][length 4]` on 32-bit. Everything after the header is identical,
    the same four-word preamble and the same eight-byte entries, so only this offset
    varies, and getting it wrong reads a length of zero rather than failing.

    `data` is `symbol`'s bytes, sized by the container, and the offsets come from the
    snapshot header, so nothing makes the one hold the other. Both the preamble and the
    `length` entries are bounded against it before they are read (#256): the clean
    fixture with the symbol cut to 938,140 bytes, its header's own length, exited 3 with
    a struct.error. On the two fixtures and the seven app-sweep libraries the table ends
    138,752 to 949,280 bytes before the symbol does."""
    word = arch.word_size if arch else 8
    slot = arch.compressed_word_size if arch else 8
    str_header = _string_header_size(word, slot)
    di_start = _round_up(header_length, 64)          # data image alignment (>= 2.19)
    at = di_start + itro
    payload = at + str_header
    if payload + 16 > len(data):
        raise TruncatedSnapshot(
            f"{symbol}: the symbol is {len(data)} bytes, and its snapshot header puts "
            f"the InstructionsTable at {at}..{payload + 16}, past the symbol's end.")
    _canon, length, first_code, _pad = struct.unpack_from("<IIII", data, payload)
    off = payload + 16
    end = off + length * 8
    if end > len(data):
        raise TruncatedSnapshot(
            f"{symbol}: the symbol is {len(data)} bytes, and the InstructionsTable at "
            f"{at} declares {length} entries, which end at {end}, past the symbol's end.")
    pcs = [struct.unpack_from("<I", data, off + i * 8)[0] for i in range(length)]
    return pcs, first_code


class MissingDisassembler(JadartError):
    """capstone is not installed. It is an optional extra because the snapshot layer does
    not need it, so this is a normal thing for a user to hit rather than a broken install."""


class UnsupportedArch(JadartError):
    """The snapshot parsed, but its instructions are for an architecture the decoder does
    not model. Separate from a parse failure: everything that does not come from machine
    code is still available."""


#: Re-exported so `from .disasm import ISOLATE_INSTRUCTIONS` keeps working. It is defined
#: in snapshot.py because `info` reads it and must not import capstone to do so.
from .snapshot import ISOLATE_INSTRUCTIONS  # noqa: E402,F401

#: Instructions::kPolymorphicEntryOffsetAOT (object.h), identical in 2.19.6, 3.12.2 and
#: 3.13.0: how
#: far into the payload a Code object with a monomorphic entry has its normal entry point.
#: Such a payload opens on the switchable-call miss handler, then the monomorphic entry,
#: then the entry every static and dispatch-table call targets. ia32 has none in AOT, and
#: is absent here, so a lookup on it returns None and the entry reads as unknown.
#:
#: arm64 and arm are measured: every range the snapshot flags carries the miss handler's
#: `ldr x16, [x26, #off]; br x16` at +0 on arm64 across 2.19.6, 3.0.6, 3.2.6 and 3.12.2,
#: and the prologue sits at +0x10 on arm32-3.4.4. x64 and riscv are read from the SDK and
#: not measured: no corpus binary targets them, so `entry_va` on those is the SDK's number
#: rather than something this code has seen.
AOT_ENTRY_OFFSET = {"arm64": 24, "arm": 16, "x64": 22, "riscv32": 18, "riscv64": 18}

#: Instructions::kMonomorphicEntryOffsetAOT (object.h:5922 at 3.12.2, and 8 on arm64 in
#: 2.19.6 and 3.13.0 too): how far into the payload the entry a monomorphic call takes
#: sits, after the miss handler's two instructions (MonomorphicCheckedEntryAOT,
#: assembler_arm64.cc:1941-1962). The deserializer sets it from the same payload_info bit
#: as the entry above (app_snapshot.cc:9625-9644). The two targets tier 3 lifts, which is
#: what reads it: x86_64 has it at 8 as well, after the handler's jump and a nop
#: (assembler_x64.cc:2395 at 3.12.2, #589).
AOT_MONOMORPHIC_OFFSET = {"arm64": 8, "x64": 8}


def monomorphic_entry(image, cr):
    """The address of `cr`'s monomorphic entry, where the snapshot says its code has one
    (InstrImage.entry_offsets), else None."""
    if cr.pc_offset not in (getattr(image, "entry_offsets", None) or {}):
        return None
    off = AOT_MONOMORPHIC_OFFSET.get(getattr(getattr(image, "arch", None), "name", None))
    return None if off is None else cr.pc_offset + off



@dataclass
class InstrImage:
    text: bytes             # the instructions image bytes
    pcs: list               # pc_offsets by table index
    first_code: int
    code_ranges: dict       # owner_ref -> CodeRange (named function -> its code)
    all_ranges: list        # CodeRange per table entry, pc-sorted (full-image coverage,
                            # incl. --obfuscate-discarded codes with no recovered owner)
    symbol_names: dict = None  # pc_offset -> qualified name from the ELF .symtab, when the
                               # .so still carries one (dwarf_stack_traces_mode builds)
    data: bytes = b""          # the isolate snapshot DATA blob (the serialized stream),
                               # kept so later passes (dispatch.py) need not re-read the ELF
    data_length: int = 0       # header.length: where the serialized stream ends
    arch: object = None        # the resolved target; the decoder below is arm64-only and
                               # has to know when it is not looking at arm64
    epoch: object = None       # the resolved format epoch, carried for the same reason as
                               # `arch`: function_name_by_pc needs it to read the
                               # snapshot's object-store roots, which is where a runtime
                               # stub's name comes from (objstore.py)
    # Where the image sits in the binary. pc_offset is relative to the exported symbol
    # below, not to .text: .text also holds the VM instructions image in front of it, so a
    # `.text+pc_offset` label names code that far into the WRONG image. `anchor_va +
    # pc_offset` is the virtual address a disassembler shows. Checked on 58 ELF builds and
    # an iOS dylib, 546,037 ranges, against the container's own section headers.
    # The symbol is the one this container exports (snapshot.images): a Dart 3.13
    # library has a single instructions image under _kDartSnapshotText, and a script
    # that resolves the pre-3.13 name at run time finds nothing there.
    anchor_symbol: str = ISOLATE_INSTRUCTIONS
    anchor_va: int = None
    anchor_file_offset: int = None
    container: str = ""        # "elf" or "macho"
    # pc_offset -> bytes from the range start to the entry calls actually land on, for the
    # Code objects with a monomorphic entry only. See AOT_ENTRY_OFFSET.
    entry_offsets: dict = None
    #: The instructions of each stub of the vm snapshot beside this one, in the order
    #: of the release's VM_STUB_CODE_LIST, or () (baseobjects.BaseObjects.stub_code).
    #: What names the stubs the isolate roots stop short of (vmstubs.py).
    vm_stubs: tuple = ()
    #: The ref each of those is in the vm snapshot, in the same order: what a Type
    #: of this snapshot holds as the stub that tests it (#445).
    vm_stub_refs: tuple = ()


def check_image_size(text: bytes, pcs: list, arch, symbol: str) -> None:
    """Refuse an instructions symbol that ends before the image it holds (#267).

    The image states its own length in its first word, header and payload together
    (Image::HeaderField::ImageSize, image_snapshot.h:113 at 3.12.2), and the container
    sizes the symbol, so nothing makes the one hold the other. A short symbol was read
    as far as it went: the slice clamps where a struct read would have failed, so every
    range past its end got a size and no bytes, `lift` printed nothing and `verify`
    still said the grammar was consistent. The word equals the symbol's size on both
    fixtures and the seven app-sweep libraries, 2.19.6 to 3.13.0. A Mach-O symbol runs
    to its section's end and may hold more than the image, so only a shorter one is
    refused. The table's offsets must then fall inside the image: a range starting at
    or past its end has no instructions to start with."""
    word = arch.word_size if arch is not None else 8
    if len(text) < word:
        raise TruncatedSnapshot(
            f"{symbol}: the symbol is {len(text)} bytes, too short to hold the "
            f"instructions image's own header.")
    size = int.from_bytes(text[:word], "little")
    if size > len(text):
        raise TruncatedSnapshot(
            f"{symbol}: the symbol is {len(text)} bytes, and the instructions image it "
            f"holds says it is {size}.")
    top = max(pcs, default=-1)
    if top >= size:
        raise TruncatedSnapshot(
            f"{symbol}: the InstructionsTable places code at offset {top}, and the "
            f"instructions image ends at {size}.")


@kept
def load_instructions(path):
    """Parse the isolate instructions image + table and build owner_ref -> CodeRange.
    Returns (image, fr, hdr): the InstrImage, the FillResult from walk_fill, and the
    parsed snapshot header.

    `path` is anything source.open_source accepts: a binary, a directory, an APK or IPA,
    or a Source already read out of one."""
    from .snapshot import images, parse_blob
    from .clusters import walk_alloc
    from .fillwalk import walk_fill
    from .baseobjects import base_objects
    from .source import read_binary

    src = read_binary(path)
    raw = src.data
    elf = open_container(raw)
    names = images(elf, src.label)
    data = elf.symbol_bytes(names.data)
    # The header before the instructions image: an unknown epoch is the reason this
    # file cannot be read, and it is the one `info` gives, whatever else is missing.
    hdr = parse_blob(data, "isolate", strict=True)
    text = elf.symbol_bytes(names.instructions)
    # Snapshot::length() is the STORED int64 plus kMagicSize: the magic is excluded from the
    # written size (snapshot.h "Excluding the magic value from the size written in the buffer").
    # Rounding the raw stored value instead lands the data image 64 bytes early whenever
    # stored % 64 is 0 or 61..63, which is ~6.25% of builds, including the x86_64 corpus.
    header_length = struct.unpack_from("<q", data, 4)[0] + SNAPSHOT_MAGIC_SIZE

    st = ReadStream(data, 52)
    st.read_cstring()
    for _ in range(5):
        st.read_unsigned()
    clusters = walk_alloc(st, hdr.num_base_objects, hdr.num_objects, hdr.num_clusters,
                          epoch=hdr.epoch, is_root_unit=True, arch=hdr.arch)
    base = base_objects(elf, hdr, raw)
    fr = walk_fill(st, clusters, hdr.epoch, arch=hdr.arch, base=base)

    pcs, first_code = parse_instructions_table(data, header_length,
                                               hdr.instr_table_rodata_offset, hdr.arch,
                                               symbol=names.data)
    check_image_size(text, pcs, hdr.arch, names.instructions)

    # Function sizes are the gap to the NEXT table entry, across ALL entries, not just
    # the ones whose Code object we recovered. Using only retained entries made each
    # size overrun through the intervening (e.g. --obfuscate-discarded) functions.
    img_end = len(text)
    boundaries = sorted(set(pcs))

    def next_boundary(pc: int) -> int:
        i = bisect.bisect_right(boundaries, pc)
        return boundaries[i] if i < len(boundaries) else img_end

    # named ranges: owner_ref -> CodeRange (for disassemble-by-function)
    owner_by_slot = {}
    ranges = {}
    for ref, owner_ref, ci in fr.codes:
        slot = first_code + ci
        if 0 <= slot < len(pcs):
            owner_by_slot[slot] = owner_ref
            pc = pcs[slot]
            ranges[owner_ref] = CodeRange(pc_offset=pc, size=next_boundary(pc) - pc,
                                          owner_ref=owner_ref)

    # full-image coverage: one range per table entry across the WHOLE table, not just
    # the [first_code, length) slots that still own a Code object. On obfuscated builds
    # the leading entries [0, first_code) are the discarded functions. Their names are
    # gone but their instructions remain, and they hold the bulk of the image. Skipping
    # them (as disassembling only recovered owners does) collapsed coverage to ~4%.
    all_ranges = []
    for slot in range(len(pcs)):
        pc = pcs[slot]
        size = next_boundary(pc) - pc
        if size > 0:
            all_ranges.append(CodeRange(pc_offset=pc, size=size,
                                        owner_ref=owner_by_slot.get(slot, -1)))
    all_ranges.sort(key=lambda cr: cr.pc_offset)

    # backfill real names from the ELF symbol table, if present (dwarf_stack_traces_mode)
    from .symbols import pc_name_map
    symbol_names = pc_name_map(elf, len(text), names.instructions)

    anchor = elf.symbols.get(names.instructions)
    anchor_va = anchor.value if anchor is not None else None
    anchor_off = elf.va_to_offset(anchor_va) if anchor_va is not None else None

    # A Code object's payload_info says whether it has a monomorphic entry; if so, calls
    # land AOT_ENTRY_OFFSET bytes in. An arch missing from the table records None, which
    # the consumers must treat as "entry unknown" rather than as the range start.
    # A range with no Code object (discarded under --dwarf-stack-traces, before
    # first_entry_with_code) has no payload_info, and its entry is the range start: every
    # function that needs a monomorphic entry is put in functions_called_dynamically_,
    # whose Code DiscardCodeObjects keeps (precompiler.cc, 2.19.6 and 3.12.2). The obf
    # fixture agrees: none of its 6421 such ranges has the miss handler's br x16 at +4.
    entry_offsets = {}
    step = AOT_ENTRY_OFFSET.get(hdr.arch.name) if hdr.arch is not None else None
    for ci, info in fr.code_payload_info.items():
        slot = first_code + ci
        if info & 1 and 0 <= slot < len(pcs):
            entry_offsets[pcs[slot]] = step

    return InstrImage(text=text, pcs=pcs, first_code=first_code, code_ranges=ranges,
                      all_ranges=all_ranges, symbol_names=symbol_names,
                      data=data, data_length=header_length, arch=hdr.arch,
                      epoch=hdr.epoch, anchor_symbol=names.instructions,
                      anchor_va=anchor_va, anchor_file_offset=anchor_off,
                      container="macho" if type(elf).__name__ == "MachO64" else "elf",
                      entry_offsets=entry_offsets,
                      vm_stubs=getattr(base, "stub_code", ()),
                      vm_stub_refs=tuple((getattr(base, "stub_source", ()) or
                                          ((),) * 6)[5])), fr, hdr


# One cap for every path into the disassembler. `decompile` and `export` used to pass a
# separate, much smaller one, so the same function came back whole from `lift` and cut off
# at 200 instructions from the other two, with nothing in the output saying so.
MAX_INSNS = 4000


def truncated_by(cr: CodeRange, dis, max_insns: int = MAX_INSNS) -> int:
    """How many instructions of `cr` the cap left out, or 0 when nothing was cut.

    Only reports a cut when the cap was actually reached: a range can also come back short
    because capstone stopped on bytes it could not decode, which is a different thing and
    not something to announce as truncation.
    """
    if len(dis) < max_insns:
        return 0
    if getattr(dis, "end", None) is not None:
        # Variable width (#448): what is left is only countable by decoding it.
        return dis.left()
    return max(0, (cr.size or 0) // 4 - len(dis))


def cut_end(cr: CodeRange, dis, max_insns: int = MAX_INSNS):
    """Where `cr` ends when the cap stopped `dis` short of it, else None: what build_cfg
    and lift_function take, to tell a branch into the part left out from one to another
    function (#70)."""
    return cr.pc_offset + cr.size if truncated_by(cr, dis, max_insns) else None


def require_decoder(image: InstrImage) -> str:
    """The architecture name, or the error that says why this image cannot be decoded.

    Split out of disassemble_range so a caller that decodes only some ranges still fails
    the way it did when it decoded all of them: up front, with the same message, rather
    than succeeding on an image where it happened not to need the decoder this time."""
    if not _HAVE_CAPSTONE:
        # The import error, when there was one. "install capstone" is the wrong advice for
        # a user who installed it and hit an ABI mismatch, and the exception already knew.
        why = (f"\n  the import failed with: {_CAPSTONE_IMPORT_ERROR}"
               if _CAPSTONE_IMPORT_ERROR is not None else "")
        raise MissingDisassembler(
            "reading instructions needs capstone, which is an optional extra because "
            "the snapshot layer does not use it.\n"
            "  install it with:  pip install 'capstone>=5.0,<6'\n"
            "  without it:       info, classes, libraries, strings and verify all work"
            + why)
    arch = getattr(image, "arch", None)
    arch_name = arch.name if arch is not None else "arm64"
    if arch_name not in _DECODERS:
        # Decoding one instruction set as another does not fail, it produces confident
        # nonsense, and expressions lifted from it. The snapshot layer is
        # target-independent and works here; the machine-code layer is not.
        raise UnsupportedArch(
            f"instruction decoding is implemented for "
            f"{', '.join(sorted(_DECODERS))}, and this snapshot is "
            f"{arch_name}. Its structure still reads: classes, libraries, strings and "
            f"selectors come from the snapshot rather than from the code.")
    return arch_name


#: The highest tier an instruction set is read at, where that is below 3. None is there
#: now: x86_64 was at 2 until its lifter was built (x64lift.py, #589), and arm32 is
#: refused by the lifter itself (expr.require_liftable).
TOP_TIER: dict = {}


def require_tier(image, tier: int) -> None:
    """Refuse a tier this image's instruction set is not read at (TOP_TIER), by name.
    Called before the tier's tables are built, so a refusal costs nothing and nothing
    arm64-shaped is read off another machine's code first."""
    arch = getattr(image, "arch", None)
    name = arch.name if arch is not None else "arm64"
    top = TOP_TIER.get(name)
    if top is not None and tier > top:
        what = {2: "tier 2 (blocks and conditions)", 3: "tier 3 (pseudo code)"}
        raise UnsupportedArch(
            f"{what.get(tier, f'tier {tier}')} is not built for {name}; {name} is read "
            f"at tier {top}: `disasm`, `functions`, `xrefs` and `decompile -t {top}` "
            f"read it, and the snapshot layer is unaffected.")


#: arm and arm64 are fixed width, so a word capstone rejects can be stepped over and
#: decoding picked up at the next one. x86_64 is not; see _decode_variable.
_WORD = 4

#: What an undecodable word is rendered as, the spelling objdump uses. It is a mnemonic no
#: instruction set has, so nothing downstream mistakes it for one it should model.
UNDECODABLE = ".word"


#: What capstone prints for each arm64 word seen, (mnemonic, operands), where the word
#: names no address of its own. Tier 3 decodes a range when it lifts it, again for what a
#: call to it reads, and again after each call in it for where its result is read: 1.46
#: million rows on the clean fixture for 457,622 instructions, which are 22,369 distinct
#: words but for the branches (#596). The text of a word is its own but for the classes
#: `branches.CLASS` names, checked there over all 2^32 words of one capstone build, and
#: here for each word kept, which is decoded at a second address and has to print alike.
_A64_TEXT: dict = {}
#: The same for a branch, by its word less the offset: (mnemonic, operands up to the
#: target). `branches.word_target` says where the target is.
_A64_BRANCH: dict = {}
#: How many words `_A64_TEXT` holds before it is emptied, about 6 MB of them.
_A64_TEXT_MAX = 32768
_A64_CLASS = CLASS["arm64"]
_A64_JUMPS = frozenset({JUMP, CALL, CJUMP, B54})
_U64 = 0xFFFFFFFFFFFFFFFF


def _branch_key(w: int, cls: int) -> int:
    """The arm64 branch `w` of class `cls` with its offset field cleared."""
    if cls == JUMP or cls == CALL:
        return w & 0xFC000000
    if cls == CJUMP and w & 0x02000000:                    # TBZ / TBNZ
        return w & 0xFFF8001F
    return w & 0xFF00001F                                  # B.cond, CBZ / CBNZ


def _printed_target(t: int) -> str:
    """A branch target as capstone prints it: decimal below 10 (branches._NUMBER)."""
    t &= _U64
    return str(t) if t < 10 else hex(t)


def _known_rows(code: bytes, addr: int, limit: int):
    """The rows of the arm64 words in `code`, `limit` at most, put together from what
    capstone printed for each before, or None where it has not seen one of them."""
    n = min(len(code) // _WORD, limit)
    words = struct.unpack_from(f"<{n}I", code)
    rows = [*map(_A64_TEXT.get, words)]
    for i, got in enumerate(rows):
        if got is None:
            w = words[i]
            cls = _A64_CLASS[w >> 24]
            if cls not in _A64_JUMPS:
                return None
            got = _A64_BRANCH.get(_branch_key(w, cls))
            if got is None:
                return None
            t = word_target("arm64", w, addr + i * _WORD, cls)
            rows[i] = got[0], got[1] + _printed_target(t)
    return [(a, mn, op) for a, (mn, op)
            in zip(range(addr, addr + n * _WORD, _WORD), rows)]


def _keep_words(md, code: bytes, rows: list) -> None:
    """Keep what capstone printed for each arm64 word of `code`, `rows` its answer, for
    `_known_rows`. A row that would not come back as it was printed is not kept."""
    new = {}
    for (a, mn, op), w in zip(rows, struct.unpack_from(f"<{len(rows)}I", code)):
        cls = _A64_CLASS[w >> 24]
        if cls == NONE:
            if w not in _A64_TEXT and len(new) < _A64_TEXT_MAX:
                new[w] = mn, op
        elif cls in _A64_JUMPS and _branch_key(w, cls) not in _A64_BRANCH:
            t = _printed_target(word_target("arm64", w, a, cls))
            if op.endswith("#" + t):
                _A64_BRANCH[_branch_key(w, cls)] = mn, op[:-len(t)]
    if len(_A64_TEXT) + len(new) > _A64_TEXT_MAX:
        _A64_TEXT.clear()
    away = (rows[0][0] if rows else 0) + 0x5A5A5A54      # another page and offset
    twice = md.disasm_lite(struct.pack(f"<{len(new)}I", *new), away) if new else ()
    for (w, text), (_a, _sz, mn, op) in zip(new.items(), twice):
        if text == (mn, op):
            _A64_TEXT[w] = text


def disassemble_range(image: InstrImage, cr: CodeRange, max_insns: int = MAX_INSNS):
    """Disassemble one CodeRange (used for full-image coverage, incl. anonymous
    obfuscation-discarded functions where owner_ref is -1).

    A word capstone cannot decode is emitted as `.word 0x...` and decoding continues after
    it. capstone stops at such a word, so this used to return the instructions before it
    and nothing else: every command dropped the rest of the function silently, and a range
    whose second word was junk read as a complete one-instruction function. No compiler
    output does that (capstone decodes every word of every range on all sixteen arm64
    corpus binaries), which is exactly why a crafted one must not be able to hide code
    behind it."""
    arch_name = require_decoder(image)
    size = cr.size or 512
    code = image.text[cr.pc_offset:cr.pc_offset + size]
    md = _decoder(arch_name)
    if arch_name in _VARIABLE:
        return _decode_variable(md, code, cr.pc_offset, max_insns)

    def decode(buf, addr, limit):
        """(instructions, bytes consumed) from one capstone pass."""
        if _HAVE_LITE:
            # disasm_lite yields (address, size, mnemonic, op_str) straight out of the C
            # array. `disasm` builds a full CsInsn per instruction instead, and this walks
            # the whole image: 457,622 instructions on the clean corpus binary, of which
            # the lifter reads exactly the three fields below and never the operand
            # detail. Same tuples, measured identical over all 457,622; 1.93x faster.
            # Only for the whole range: past a word capstone rejects, `buf` is all that
            # is left of it, and reading that at each of many such words is quadratic.
            whole = arch_name == "arm64" and addr == cr.pc_offset and limit > 0
            got = _known_rows(buf, addr, limit) if whole else None
            if got is None:
                got = [(a, mn, op) for (a, _sz, mn, op)
                       in md.disasm_lite(buf, addr, limit)]
                if whole:
                    _keep_words(md, buf, got)
        else:
            got = [(i.address, i.mnemonic, i.op_str) for i in md.disasm(buf, addr)][:limit]
        return got, len(got) * _WORD

    out, used = decode(code, cr.pc_offset, max_insns)
    # The common case decodes the whole range in that one pass and never enters the loop.
    while used < len(code) and len(out) < max_insns:
        left = len(code) - used
        if left < _WORD:
            break                      # a tail shorter than one word is not an instruction
        word = int.from_bytes(code[used:used + _WORD], "little")
        out.append((cr.pc_offset + used, UNDECODABLE, f"0x{word:08x}"))
        used += _WORD
        if len(out) >= max_insns:
            break
        more, consumed = decode(code[used:], cr.pc_offset + used, max_insns - len(out))
        out.extend(more)
        used += consumed
    return out


#: What the bytes after an undecodable one on x86_64 print as, one row each (#448).
#: Defined beside the branch readers, which must not read a branch off one.
UNDECODABLE_BYTE = _UNDECODABLE_BYTE


class Rows(list):
    """The rows of one variable-width range, and `end`, the pc_offset just past the last
    byte they cover. A fixed-width row ends 4 bytes on; one of these ends where the next
    begins, and the last one where `end` says (#448).

    `ecx` holds the addresses of the `loop` and `jrcxz` rows that count in ecx and not in
    rcx. A `67` prefix says so, and capstone prints `loop` either way, and `jrcxz` with a
    `66` beside the `67`, so the text does not tell them apart (#589)."""

    def __init__(self, rows, end: int, rest=None, ecx=frozenset()):
        super().__init__(rows)
        self.end = end
        self.ecx = ecx
        self._rest = rest

    def left(self) -> int:
        """How many instructions past `end` the cap left out, counted by decoding them."""
        return self._rest() if self._rest is not None else 0


#: How the x86_64 jumps that test the count register end, behind a `bnd ` or not.
_COUNTED = ("jrcxz", "jecxz", "loop", "loope", "loopne")


def _decode_variable(md, code: bytes, base: int, max_insns: int) -> Rows:
    """Decode an x86_64 range from its first byte (#448).

    A linear sweep is sound here because the snapshot gives each range's start and the
    SDK writes no data among its instructions (docs/x86_64-design.md, "The decoder").
    But x86 decodes a wrong start into code that looks right, so a byte capstone rejects
    is not stepped over as an arm word is: the sweep has lost its place, and every byte
    from there to the end is printed as `.byte`, which no reader takes for code."""
    out, used, ecx = [], 0, set()
    for a, sz, mn, op in md.disasm_lite(code, base):
        if len(out) >= max_insns:
            break
        out.append((a, mn, op))
        # `loop` and `jrcxz` are an opcode byte and a rel8 behind their prefixes
        if sz > 2 and 0xE0 <= code[used + sz - 2] <= 0xE3 and mn.endswith(_COUNTED) \
                and 0x67 in code[used:used + sz - 2]:
            ecx.add(a)
        used += sz
    if len(out) >= max_insns:
        def rest(md=md, code=code, used=used, base=base):
            return sum(1 for _ in md.disasm_lite(code[used:], base + used))
        return Rows(out, base + used, rest, ecx)
    while used < len(code) and len(out) < max_insns:
        out.append((base + used, UNDECODABLE_BYTE, f"0x{code[used]:02x}"))
        used += 1
    return Rows(out, base + used, ecx=ecx)


def disassemble_function(image: InstrImage, func_ref: int, max_insns: int = MAX_INSNS):
    """Disassemble the code owned by func_ref. Returns a list of (addr, mnemonic, op_str).

    The cap matters more than it looks: the CFG is built from whatever comes back, so a
    truncated list does not merely lose the tail, branches into the missing part fall out
    of range and the recovered structure is different too. Callers that render should ask
    `truncated_by` and say so.
    """
    cr = image.code_ranges.get(func_ref)
    if cr is None:
        return None
    return disassemble_range(image, cr, max_insns=max_insns)


def named_ranges(image: InstrImage, fr, name: str) -> list:
    """Resolve a function name, or an address, to its (name, CodeRange) pairs.

    Three things a user actually types, in order of how exactly they mean it:

    An address (`0x1eebac`, the virtual address Jadart prints, or the older
    `.text+0xb812c` spelling) names a range that has no symbol at all, and one that has,
    by the name `functions` lists for it.
    AOT emits closures anonymously, so the lambda passed to `map` cannot be reached by name
    from anywhere, and it is regularly the function that holds the answer.

    An exact name.

    Otherwise, a bare name against private ones. Dart mangles library-private identifiers
    with a per-library suffix, so the button handler is `_onButtonPressed@19445826` and
    nobody can guess that number. Matching `_onButtonPressed` on the stem is what a person
    means, and the printed name still shows the full mangling.

    Returns [] if unresolved."""
    out = []
    seen_pc = set()
    by_pc = {cr.pc_offset: cr for cr in image.all_ranges}

    addr = _parse_addr(name, image)
    if addr is not None:
        cr = by_pc.get(addr)
        if cr is None:                     # inside a range rather than at its start
            cr = next((c for c in image.all_ranges
                       if c.pc_offset <= addr < c.pc_offset + (c.size or 1)), None)
        if cr is None:
            return []
        # The name `functions` and `xrefs` print for the range (callgraph.range_names),
        # so asked for by its address a function is called what it is asked for by name
        # (#406), and `sub_0x...`, the spelling every surface uses, where it has none.
        from .callgraph import range_names
        nm = range_names(image, fr).get(cr.pc_offset, ("",))[0]
        return [(nm or sub_label(image, cr.pc_offset), cr)]

    # Matched as printed: a name holding a control character is escaped everywhere it
    # appears (#74), and a long one is cut (#94), so that spelling is the one that reads
    # back.
    from .fill import NAME_CUT, visible
    # The names `functions` prints for ranges neither source above names: the VM stubs
    # (`_iso_stub_InitAsyncStub`), named from the object store and the stub table. Read
    # from callgraph.range_names, the same table the address path uses, so every name
    # `functions` lists reads back here as its address already does (#585).
    from .callgraph import range_names
    listed = range_names(image, fr)

    def collect(pred):
        for ref, nr, ow, kt in fr.functions:
            nm = fr.names.get(nr)
            if nm and pred(nm):
                cr = image.code_ranges.get(ref)
                if cr and cr.pc_offset not in seen_pc:
                    seen_pc.add(cr.pc_offset)
                    out.append((nm, cr))
        for pc, nm in (image.symbol_names or {}).items():
            nm = visible(nm, limit=NAME_CUT)
            if pred(nm) and pc not in seen_pc and pc in by_pc:
                seen_pc.add(pc)
                out.append((nm, by_pc[pc]))
        for pc, (nm, _origin) in sorted(listed.items()):
            if nm and pred(nm) and pc not in seen_pc and pc in by_pc:
                seen_pc.add(pc)
                out.append((nm, by_pc[pc]))

    collect(lambda nm: nm == name)
    if not out:
        # `foo` should find `foo@12345`, but must not find `foobar`: only the mangling
        # suffix may follow, never more identifier.
        collect(lambda nm: nm.startswith(name + "@"))
    return out


def va_of(image: InstrImage, pc_offset: int):
    """The virtual address of a pc_offset, or None when the anchor symbol is absent."""
    return None if image.anchor_va is None else image.anchor_va + pc_offset


def body_reads(body, image: InstrImage, starts) -> dict:
    """`calls` and `strings` for one function's record in `lift -j` (#444), from what
    `expr.lift_function` kept beside the lines it printed (`expr.Body`). A callee gets
    its `va`, the address every command takes back, where the call goes to the start of
    a range of this binary (`starts`), and its `pc_offset` only where the binary gives
    no virtual address; `count` only where the body calls it more than once. An agent
    pays for each byte, and these are in every record. A String gets its pool offset as
    `xrefs pool` takes it back. A body without them, a caller's own list, has none."""
    calls = []
    for name, kind, tgt, n in getattr(body, "calls", ()):
        c = {"name": name, "kind": kind}
        if n > 1:
            c["count"] = n
        if tgt is not None and tgt in starts:
            va = va_of(image, tgt)
            if va is not None:
                c["va"] = va
            else:
                c["pc_offset"] = tgt
        calls.append(c)
    return {"calls": calls,
            "strings": [{"text": t, "pool": f"0x{o:x}"}
                        for o, t in getattr(body, "strings", ())]}


def addr_label(image: InstrImage, pc_offset: int) -> str:
    """The address to print for a code range.

    The virtual address, which is what a disassembler or a debugger shows and what can be
    pasted into one. Jadart used to print `.text+<pc_offset>`, never an offset into
    `.text`: that section also holds the VM instructions image in front of the isolate one,
    so the label named code that far into the wrong image, out by 0x16a80 on the clean
    fixture and by a different amount per build. Without the anchor symbol there is no
    virtual address to give, and the offset is named for what it actually is."""
    va = va_of(image, pc_offset)
    return f"0x{va:x}" if va is not None else f"isolate+0x{pc_offset:x}"


def target_va(image: InstrImage, pc_offset: int, op: str):
    """The virtual address the operand of the instruction at `pc_offset` names as code, or
    None when it names none.

    Decided from the instruction word, not the mnemonic (see branches.py): a text rule
    named arm64's `b.eq` and missed arm32's `beq` and `blls`. The text listing shows this
    in place of the operand; `-j` keeps `operands` exactly as capstone rendered it and
    carries this beside it, so a consumer that already parsed that string is not silently
    handed a different one."""
    if image.anchor_va is None:
        return None
    t = code_target(image, pc_offset, op)
    return None if t is None else image.anchor_va + t


def rebase_operand(image: InstrImage, pc_offset: int, op: str) -> str:
    """The operand of the instruction at `pc_offset`, with a code address it names written
    as a virtual address.

    capstone is handed the range at its pc_offset, so it renders `bl #0xb8334`, a number
    that is an offset into the instructions image. Printed next to virtual addresses that
    would read as one, and pasting it into another tool lands in the wrong place. Only the
    print layer rewrites it: every address inside the pipeline stays a pc_offset, which is
    what the pool, the call graph and the lifter are keyed on."""
    if image.anchor_va is None:
        return op
    t = code_target(image, pc_offset, op)
    if t is None:
        return op
    # the text before capstone's number, which is decimal below 10 (`w0, #0, #4`). An
    # x86_64 branch prints its target bare, with nothing before it (#448).
    pn = printed_number(op)
    return f"{pn[0] if pn is not None else ''}0x{image.anchor_va + t:x}"


def sub_label(image: InstrImage, pc_offset: int) -> str:
    """The name of a range that has none: `sub_` and the address the rest of the output
    prints for it, the virtual address when there is an anchor and the pc_offset when
    there is not. It used to carry the pc_offset either way, and 799 of the clean
    fixture's 2,254 such labels named a number inside the image window, which, pasted
    back, reached a different function (#40). _parse_addr reads the label back."""
    va = va_of(image, pc_offset)
    return f"sub_0x{pc_offset if va is None else va:x}"


class Printer:
    """How the decompiler writes a code address. Called as (pc_offset, operand), it gives
    the operand as `disasm` prints it, a code address it names written as a virtual
    address (#43); `.label(pc_offset)` names a range with no name (sub_label). Every tier
    prints through one, so no surface keeps capstone's pc_offset."""

    def __init__(self, image: InstrImage):
        self.image = image

    def __call__(self, pc_offset: int, op: str) -> str:
        return rebase_operand(self.image, pc_offset, op)

    def label(self, pc_offset: int) -> str:
        return sub_label(self.image, pc_offset)

    def address(self, pc_offset: int) -> str:
        """A code address inside a range: the virtual address, or the pc_offset when
        there is no anchor, as sub_label spells it, so it reads back the same way."""
        va = va_of(self.image, pc_offset)
        return f"0x{pc_offset if va is None else va:x}"


def rebaser(image: InstrImage) -> Printer:
    """The Printer for this image; see Printer."""
    return Printer(image)


def _parse_addr(text: str, image: "InstrImage | None" = None):
    """An address a person typed -> a pc_offset into the instructions image, else None.

    Accepted forms, and why:
    - `.text+0x1234`, the label Jadart used to print. It was never a `.text` offset; the
      number after it is a pc_offset, so it is still read as one and old scripts keep
      working.
    - `isolate+0x1234`, the same number said correctly, and `va+0x1234` for the other
      reading, so both are always expressible.
    - `0x1234` or `1234`. Read as a virtual address when it lands inside the image, which
      is the form every command prints now, so anything Jadart printed can be pasted back
      and reach what it named. Outside that window it can only be a pc_offset, and is read
      as one.
    - `sub_0x1234`, the name of a range with no name (sub_label), read as its number. It
      carries the virtual address, or the pc_offset when there is no anchor, so it reaches
      the range it names.

    The two readings overlap, because the image is longer than the address it starts at.
    Preferring the pc_offset there meant an address Jadart had just printed came back as a
    different function: `disasm` prints `0x13ef44` inside `FormatException.`, and pasting
    it returned `sub_0x13ee74`. 2506 of the clean fixture's addresses sit in that window.
    Refusing them was not an option either, since they are the output's own spelling. So
    the address reading wins, and `isolate+`/`.text+`/`+` keep meaning the pc_offset for
    anything written against the older output.
    """
    t = text.strip()
    if t[:6].lower() == "sub_0x":
        t = t[len("sub_"):]
    forced_va = False
    for prefix in ("va+", "va:"):
        if t.startswith(prefix):
            t, forced_va = t[len(prefix):], True
            break
    else:
        for prefix in (".text+", "isolate+", "+"):
            if t.startswith(prefix):
                t = t[len(prefix):]
                image = None      # an explicit prefix means a pc_offset, not an address
                break
    try:
        if t.lower().startswith("0x"):
            n = int(t, 16)
        elif t.isdigit():
            n = int(t)
        else:
            return None
    except ValueError:
        return None
    if image is None or image.anchor_va is None:
        if forced_va:
            raise InputError(
                "this binary has no anchor symbol, so there is no virtual address to "
                "resolve `va+` against; give the pc_offset instead")
        return n
    as_va = n - image.anchor_va
    if 0 <= as_va < len(image.text):
        return as_va
    if forced_va:
        raise InputError(
            f"0x{n:x} is not inside the instructions image, which runs from "
            f"0x{image.anchor_va:x} to 0x{image.anchor_va + len(image.text):x}")
    return n


@kept
class Names(dict):
    """What `function_name_by_pc` returns: the name at each pc, and `wrappers` beside
    them, where the write barrier wrappers stub starts and ends, (0, 0) where nothing
    names it.
    The stub has an entry for each register and a name at the first alone, so a
    barrier's `bl` lands inside it at an address with no name (#509).
    `codes` is each Code object's ref -> its pc: a call through the Code a pool slot
    holds names no address in its rows, and this is where its callee is read (#509).
    `thread_slots` is the snapshot's vmstubs.ThreadSlots, the Thread offsets its
    release puts the stack overflow entries and the top of new space at, None where
    the release or the target has none: a call through the thread or a Mint bumped
    off it is cut only at those (#509)."""

    wrappers = (0, 0)
    wrapper_entry = 0x20
    codes: dict = {}
    thread_slots = None


#: The stub of `Names.wrappers`, as the VM's own symbols spell it.
_WRAPPERS = "_iso_stub_WriteBarrierWrappersStub"
#: The bytes of each of its entries: push LR and the object register, move the
#: register in, load and call the barrier's entry, pop both, return. 20 entries of 8
#: rows in each of the nine binaries, and every one of their 51,176 calls into the stub
#: lands on an entry's start. A call to any other address in it is no barrier (#509).
_WRAPPER_ENTRY = 0x20
#: The same entry on x86_64: push the object register, move the register in, call the
#: barrier through the thread, pop, return, 13 bytes. The stub is 11 of them and an
#: `int3`, and the flubench x64 build's 1843 calls past the first entry all land on
#: one's start (#448).
_WRAPPER_ENTRY_BY_ARCH = {"x64": 13}


def function_name_by_pc(image: InstrImage, fr, raw: bool = False) -> dict:
    """Map each code's start pc_offset -> owning function name, for call-target naming.
    Snapshot names win; ELF .symtab names (image.symbol_names) backfill the gaps. That
    backfill is what recovers real names on dwarf_stack_traces_mode builds, where the
    snapshot itself no longer carries them.

    A runtime stub has neither: no Function object owns it, and a release build keeps no
    symbol for one. Its name comes from the snapshot's object-store roots instead
    (objstore.py, #234), which is what makes the lifter's stub taxonomy work on the build
    a user actually has.

    Both come from the binary, so they are escaped and cut as names (fill.visible, #74,
    #94) unless `raw` asks for them as written, which only interop does: its JSON keeps
    them as written, and it escapes and cuts each one where it prints it."""
    from .fill import NAME_CUT, visible
    S = fr.strings if raw else fr.names
    fname = {}
    for ref, name_ref, owner_ref, kind_tag in fr.functions:
        fname[ref] = S.get(name_ref, "")
    pc_to_name = {pc: (nm if raw else visible(nm, limit=NAME_CUT))
                  for pc, nm in (image.symbol_names or {}).items()}
    # Fixed ASCII out of a generated table, not a string out of the binary, so `raw` makes
    # no difference to these and they need no escaping. A symbol table that does name a
    # stub wins, because it is the same name written by the same compiler.
    # Through 3.12, that is. On 3.13 the two are compared instead (merged_stub_names).
    epoch = getattr(image, "epoch", None)
    roots = stub_names(image, fr, epoch)
    if getattr(epoch, "merged", False):
        pc_to_name.update(merged_stub_names(image.symbol_names or {}, roots))
    else:
        for pc, nm in roots.items():
            pc_to_name.setdefault(pc, nm)
        # The stubs the roots stop short of, the async and sync* ones among them,
        # named after the vm snapshot's copy of the same code (vmstubs.py, #462).
        for pc, nm in vm_stub_names(image, roots).items():
            pc_to_name.setdefault(pc, nm)
    for owner_ref, cr in image.code_ranges.items():
        nm = fname.get(owner_ref)
        if nm:
            pc_to_name[cr.pc_offset] = nm      # snapshot name wins over ELF backfill
    names = Names(pc_to_name)
    pcs, first = getattr(image, "pcs", None) or (), getattr(image, "first_code", 0)
    names.codes = {ref: pcs[first + ci] for ref, _owner, ci in getattr(fr, "codes", ())
                   if 0 <= first + ci < len(pcs)}
    for cr in getattr(image, "all_ranges", None) or ():
        if pc_to_name.get(cr.pc_offset) == _WRAPPERS:
            names.wrappers = (cr.pc_offset, cr.pc_offset + cr.size)
    arch = getattr(getattr(image, "arch", None), "name", None)
    names.wrapper_entry = _WRAPPER_ENTRY_BY_ARCH.get(arch, _WRAPPER_ENTRY)
    names.thread_slots = thread_slots(image)
    return names


#: How a Dart 3.13 symbol table names a stub: `stub <Name>`, with ` (#N)` appended
#: when the namer has seen the name before (ImageWriter::SnapshotTextObjectNamer,
#: image_snapshot.cc:1269 and EnsureUniqueName at 3.13.0). Through 3.12 the same namer
#: wrote `stub _iso_stub_<Name>Stub` for the stubs a program's code calls, because
#: StubCode::ForEachStub supplied that spelling for the object-store ones
#: (stub_code.cc:355 at 3.12.2). 3.13 moved every stub into Roots and that branch went
#: with it, so the namer gets the bare list name.
_SYMBOL_STUB = re.compile(r"stub ([A-Za-z0-9_]+)(?: \(#\d+\))?")


def merged_stub_names(symbols: dict, roots: dict) -> dict:
    """pc_offset -> `_iso_stub_<Name>Stub` on a Dart 3.13 build, from the symbol table
    and the roots together.

    A symbol `stub X` is the compiler's own statement that the code there is stub X, so
    it is spelled the way the lifter's stub rules read it, which they could not do with
    the bare name: a stub that throws would print as an ordinary call again (#234).
    The roots name the same stubs from the stub list a layout was generated from, and
    the two have to agree: every pc the roots name and the symbol table names at all
    must be that stub there, and every stub the symbol table names must be one the
    roots name. One disagreement means the layout does not describe this binary, and
    then the symbol table's names stand alone, since the compiler wrote them for it.
    A build with no symbol table (every release build seen so far) gets the roots'.
    Read from the source: no 3.13 binary with a symbol table has been through this."""
    said = {}
    for pc, nm in symbols.items():
        m = _SYMBOL_STUB.fullmatch(nm)
        if m:
            said[pc] = f"_iso_stub_{m.group(1)}Stub"
    if not roots:
        return said
    if any(pc in symbols and said.get(pc) != nm for pc, nm in roots.items()):
        return said
    if any(pc not in roots for pc in said):
        return said
    return dict(roots)


# ObjectPool object layout (runtime_offsets_extracted.h, PRODUCT+ARM64+COMPRESSED):
# elements_start_offset = 0x10, element_size = 0x8. PP (X27) is UNTAGGED on arm64
# (assembler_arm64.cc LoadWordFromPoolIndex), so a load `[x27, #off]` reads pool entry
# index (off - 0x10) / 8, i.e. entry idx sits at byte offset 0x10 + idx*8.
POOL_ELEMENTS_START = 0x10
POOL_ELEMENT_SIZE = 8

#: The same three facts for arm32 (PRODUCT+ARM, uncompressed). Derived from the binary
#: rather than read off a header, and uniquely: of the twelve plausible combinations of
#: (start, element size, tag bias), exactly one makes the offset that benchCheckSecret
#: loads name the literal its source compares against. PP is TAGGED here, unlike arm64,
#: so a `[PP, #off]` load reads entry (off + 1 - 8) / 4.
POOL32_ELEMENTS_START = 8
POOL32_ELEMENT_SIZE = 4
POOL32_TAG = 1


#: x86_64 keeps arm64's layout and arm32's tag: PP (r15) is tagged, and a pool load is
#: `mov r, [r15 + 0x10 + idx*8 - 1]` (assembler_x64.cc LoadWordFromPoolIndex, with
#: FieldAddress). benchCheckSecret pins it as it pinned arm32's (#448).
POOL64_TAG = 1


def _pool_shape(arch):
    if arch is not None and getattr(arch, "word_size", 8) == 4:
        return POOL32_ELEMENTS_START, POOL32_ELEMENT_SIZE, POOL32_TAG
    if arch is not None and getattr(arch, "name", None) == "x64":
        return POOL_ELEMENTS_START, POOL_ELEMENT_SIZE, POOL64_TAG
    return POOL_ELEMENTS_START, POOL_ELEMENT_SIZE, 0


def pool_byte_offset(idx: int, arch=None) -> int:
    """The offset a `[PP, #off]` load uses to reach pool entry `idx`."""
    start, size, tag = _pool_shape(arch)
    return start + idx * size - tag


@kept
def build_pool_map(fr, arch=None) -> dict:
    """ObjectPool byte-offset -> annotation string. The pool is loaded into PP (X27,
    untagged); a `ldr xN, [x27, #off]` reads pool entry (off - 0x10)//8. Entries keyed
    here by their true byte offset 0x10 + idx*8. Refs to a String or Function get a
    readable label; other object kinds are left unlabelled.

    Each object is labelled once, however many slots name it. A compiled pool names some
    objects from several slots (on clean, 180 of them, `oldWidget` from 89), and nothing
    bounds how many: a crafted pool naming one long list or one long string from every
    slot cost slots times its length, in time and in the labels, in every command that
    names pool entries (#91)."""
    fname = {ref: fr.names.get(nr, "") for ref, nr, ow, kt in fr.functions}
    m, done, quotes = PoolMap(), {}, {}
    m.x64 = getattr(arch, "name", None) == "x64"
    m.descs = descs = {}
    m.strs = strs = set()
    from .held import Holdings
    m.held = Holdings(fr, arch)
    smis, seen, at = None, {}, []
    # Where the vm snapshot was read, its own objects are stated and are not the VM's
    # cached descriptors: only the refs below them are objects no file holds.
    first = getattr(fr, "base_first_ref", 0) or getattr(fr, "first_ref", 0)
    for idx, (kind, val) in enumerate(fr.pool):
        if kind != "ref":
            continue
        if val not in done:
            done[val] = _pool_label(fr, val, fname, quotes)
            if done[val] is None:
                if smis is None:
                    smis = frozenset((getattr(fr, "smi_values", None) or {}).values())
                seen[val] = _args_desc(fr, val, smis)
        if done[val] is not None:
            off = pool_byte_offset(idx, arch)
            m[off] = _at(done[val], off)
            if val in fr.strings:
                strs.add(off)
        elif seen[val] is not None:
            at.append((pool_byte_offset(idx, arch), val))
        elif 1 < val < first:
            descs[pool_byte_offset(idx, arch)] = CACHED_DESC
    # A base ref is one object, so the value one descriptor leaves for it is its value
    # in every other; where two disagree it has none, and neither is read.
    base = {}
    for _d, (ref, v) in filter(None, seen.values()):
        if v is not None:
            base.setdefault(ref, set()).add(v)
    for val, got in seen.items():
        if got is not None and got[1][0] in base:
            vs = base[got[1][0]]
            one = len(vs) == 1
            seen[val] = _args_desc(fr, val, smis, next(iter(vs))) if one else None
    for off, val in at:
        if seen[val] is not None:
            descs[off] = seen[val][0]
    return m


class PoolMap(dict):
    """What `build_pool_map` returns: the labels, and beside them `descs`, pool byte
    offset -> the arguments descriptor in that slot as `_args_desc` reads it, or
    CACHED_DESC for a slot naming a base object no file states. A slot has a label or
    a descriptor, never both, and most have neither. `strs` holds the offsets whose
    label is a String's, the slots `lift -j` lists under `strings`. `held` says what
    any slot holds (held.py), asked only where a slot has no label."""

    descs: dict = {}
    strs: set = frozenset()
    held = None
    #: Whether the code that reads this pool is x86_64, whose pool operand is
    #: `[r15 + disp]` in any instruction rather than arm64's `ldr` off x27 (#448).
    x64 = False


#: What `PoolMap.descs` holds for a slot naming a base object that is in no snapshot:
#: any base object where the vm snapshot was not read, and where it was, one the VM
#: made before it (baseobjects). One loaded as a call's arguments descriptor is one of
#: the VM's cached ones (expr.Lifter._plan_desc), and what else it can be is not asked.
CACHED_DESC = (None, None, None, ())


#: A named argument's name as a call prints it. A Dart identifier, and no longer than
#: any written by hand: the name comes out of the binary and is printed at every call
#: that passes it, so what a crafted one may cost is bounded here (#83, #91).
_ARG_NAME = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]{0,63}\Z")

#: The most arguments a descriptor may count and still be read. One of its numbers can
#: be a base object, and which is found by trying each value up to the count.
_ARGS_MAX = 255


def _args_desc(fr, ref: int, smis, known=None):
    """((type_args_len, count, size, names), (base ref, its value)) for the
    ArgumentsDescriptor Array `ref`, or None where the Array is not one this can read
    in full. The second pair is the base object it names, or (None, None).

    The layout is `dart_entry.h`'s, the same in every release from 2.19.6 to 3.13.0:
    [type_args_len, count, size, positional_count, (name, position)..., null], the pairs
    sorted by name, and count and size leaving the type-argument vector out. `count` is
    the arguments passed and `size` the words of them on the stack, so count - size are
    in registers; `names[i]` is argument i's name, None for a positional one.

    A number here is a Smi, and a Smi the VM snapshot already holds is not written
    again: the slot names it by a base ref (below `fr.first_ref`), whose value nothing
    in this snapshot states. The serializer keeps one ref per Smi value, so a base Smi
    is one no Smi of this snapshot equals, and where the rest of the descriptor leaves
    one value for it that is the value: positional_count is count less the names, the
    positions are positional_count to count - 1, each once, and a size is the one
    number from 0 to count this snapshot has no Smi for. On every corpus binary that
    is 0. More than one base ref, or a count that is one, is not read. A
    type_args_len that is the only base ref stays None, not known, unless `known`
    gives the value another descriptor left for the same ref.

    That is for a snapshot read without its vm snapshot. Where the vm snapshot was read
    (`fr.base_first_ref`) its Smis are in `fr.smi_values` with every other, a descriptor
    it holds is in `fr.arrays`, and nothing is worked out: a number that is still not a
    Smi is no Smi at all, and the Array is not read.

    `smis` is every Smi and Mint value the snapshot holds."""
    elems = (getattr(fr, "arrays", None) or {}).get(ref)
    if not elems or not 5 <= len(elems) <= 5 + 2 * _ARGS_MAX or not len(elems) % 2:
        return None
    if elems[-1] != 1:
        return None
    vals, first = fr.smi_values, getattr(fr, "first_ref", 0)
    stated = getattr(fr, "base_first_ref", 0)
    nums, base = [], None
    for e in elems[:4] + elems[5:-1:2]:
        v = vals.get(e)
        if v is None:
            if stated or not 1 < e < first or base not in (None, e):
                return None
            base = e
        nums.append(v)
    names = [fr.strings.get(e) for e in elems[4:-1:2]]
    if not all(n is not None and _ARG_NAME.match(n) for n in names):
        return None
    (tlen, count, size, pos), at = nums[:4], nums[4:]
    if count is None or not len(names) <= count <= _ARGS_MAX:
        return None
    want = count - len(names)
    v = None
    if base is not None:
        v = known
        if v is not None:
            pass
        elif pos is None:
            v = want
        elif None in at:
            left = set(range(want, count)).difference(at)
            if at.count(None) != 1 or len(left) != 1:
                return None
            v = left.pop()
        elif size is None:
            free = [x for x in range(count + 1) if x not in smis]
            if len(free) != 1:
                return None
            v = free[0]
        if v is not None:
            if v in smis:
                return None
            tlen, size = (v if x is None else x for x in (tlen, size))
            pos, at = v if pos is None else pos, [v if x is None else x for x in at]
    if pos != want or sorted(at) != list(range(want, count)):
        return None
    if not 0 <= size <= count or count - size > want or (tlen is not None and tlen < 0):
        return None
    order = [None] * count
    for n, p in zip(names, at):
        order[p] = n
    return (tlen, count, size, tuple(order)), (base, v)


def _pool_label(fr, val: int, fname: dict, quotes: dict):
    """The label for pool object `val`: a string, a long list's (length, head) that
    `_at` puts the slot's offset into, or None."""
    s = fr.strings.get(val)
    if s is not None:
        # Escaped, for the same reason strings.txt is: a literal holding a newline
        # would otherwise split one lifted line into several, and one holding a quote
        # would end early (#83). And kept long, because a decompiler exists to show
        # you the literal, truncating at forty characters hid the second half of an
        # asset path that was the answer to a challenge.
        return _fmt_elem(s, quotes)
    if val in fname and fname[val]:
        return f"&{fname[val]}"
    return _list_label(fr, val, quotes)


def _at(label, off: int) -> str:
    if isinstance(label, str):
        return label
    n, head = label
    return f"const[{n}] @0x{off:x}{{{head}, ...}}"


#: How many elements to spell inline before the label becomes a reference. A short list is
#: the whole answer and belongs in the line; a long one is a data table, and inlining it at
#: every use site buried the loop that read it under three copies of a 47-byte keystream.
#: Past this, the label carries the length and the pool offset, and `jadart.constants()`
#: hands back the elements.
_LIST_INLINE = 6


def const_lists(fr, arch=None) -> dict:
    """pool byte offset -> the const list's elements, fully.

    The decompiled body names a long table rather than spelling it, so this is where the
    bytes come back. Keyed the same way the body labels them, so `const[47] @0xb9b0` in a
    lifted line and `0xb9b0` here are the same slot.

    Each Array is resolved once, and every slot reaching it gets that same list, so a
    crafted pool naming one Array from every slot costs slots plus elements, not their
    product (#91). `const_listing` relies on it to list such a slot as `same as`.
    """
    out, done = {}, {}
    for idx, (kind, val) in enumerate(fr.pool):
        if kind != "ref":
            continue
        if val not in done:
            done[val] = _const_elems(fr, val)
        if done[val] is not None:
            out[pool_byte_offset(idx, arch)] = done[val]
    return out


def _const_elems(fr, ref: int):
    """A const list's elements as ints and strings, or None.

    The fill pass reads every element of every Array to stay in step with the stream, and
    used to drop them on the floor. That left a decompiled table lookup showing the
    arithmetic over `pool_0xb970[i]` with nothing anywhere saying what was in it, which for
    const DATA (a keystream, an S-box, a table of magic constants) is the half that
    matters. Dart puts all of it in Arrays, so this covers the general case.

    Ints and strings only, and all-or-nothing per list. An element that resolves to neither
    is an object this cannot name, and a list printed with holes invites the reader to
    assume the holes are zeroes.
    """
    elems = fr.arrays.get(ref)
    if not elems:
        return None
    out = []
    for e in elems:
        v = fr.smi_values.get(e)
        if v is not None:
            out.append(v)
            continue
        t = fr.strings.get(e)
        if t is None:
            return None
        out.append(t)
    return out


#: Past this many characters, quoted, a literal is cut to `..."` in a label, and in
#: `constants` it is printed whole once and named by where, wherever it comes back.
_LITERAL_CUT = 200


def _fmt_elem(v, quotes: dict):
    """An element as a label spells it. A string is cut at _LITERAL_CUT like any literal
    in a label (#92), once per string: `quotes` holds what each one came to."""
    if isinstance(v, int):
        return hex(v) if abs(v) > 9 else str(v)
    if id(v) not in quotes:
        quotes[id(v)] = quoted(v, _LITERAL_CUT)
    return quotes[id(v)]


def _list_label(fr, ref: int, quotes: dict):
    vals = _const_elems(fr, ref)
    if vals is None:
        return None
    if len(vals) <= _LIST_INLINE:
        return ("const[" + str(len(vals)) + "]{"
                + ", ".join(_fmt_elem(v, quotes) for v in vals) + "}")
    return len(vals), ", ".join(_fmt_elem(v, quotes) for v in vals[:3])


def _const_list(fr, ref: int, off: int):
    label = _list_label(fr, ref, {})
    return None if label is None else _at(label, off)


def _listed(lists: dict):
    """Each const list in offset order, with what the listing printed before it:
    (offset, elements, same_as, repeats).

    `same_as` is the offset that listed the same list, or None; `const_lists` hands
    every slot reaching one Array the same list. `repeats` maps the index of a string
    longer than _LITERAL_CUT, quoted, to the (offset, index) where it was listed whole.
    """
    first, whole, long_ = {}, {}, {}
    for off, vals in sorted(lists.items()):
        if id(vals) in first:
            yield off, vals, first[id(vals)], {}
            continue
        first[id(vals)] = off
        repeats = {}
        for i, v in enumerate(vals):
            if not isinstance(v, str):
                continue
            if id(v) not in long_:
                long_[id(v)] = (len(v) > _LITERAL_CUT
                                or len(quoted(v)) - 2 > _LITERAL_CUT)
            if not long_[id(v)]:
                continue
            if id(v) in whole:
                repeats[i] = whole[id(v)]
            else:
                whole[id(v)] = (off, i)
        yield off, vals, None, repeats


def const_listing(lists: dict):
    """(offset, length, text) for each const list, as `constants` and constants.txt print
    them, in offset order.

    Strings are quoted, as the `const[N]{...}` label quotes them. Printed bare, an element
    holding `, ` read as two elements, one spelling `0x10` read as that int, and an empty
    one left a gap that looked like a missing element.

    And each thing is printed once. A slot reaching a list already listed says `same as`
    and the offset that listed it, and a string longer than _LITERAL_CUT is whole where
    the listing first meets it and `same as 0xOFF[i]`, the list and the element that
    hold it whole, where it comes back. A crafted pool naming one list from every slot,
    or one long string from every element, printed slots times elements times its
    length (#91). A cut, as a label has, would not do here: two strings that differ
    past the cut would read the same.
    """
    quotes = {}

    def spell(i, v, repeats) -> str:
        if isinstance(v, int):
            return hex(v)
        if i in repeats:
            return "same as 0x%x[%d]" % repeats[i]
        if id(v) not in quotes:
            quotes[id(v)] = quoted(v)
        return quotes[id(v)]

    for off, vals, same_as, repeats in _listed(lists):
        if same_as is not None:
            yield off, len(vals), f"same as 0x{same_as:x}"
        else:
            yield off, len(vals), ", ".join(spell(i, v, repeats)
                                            for i, v in enumerate(vals))


def const_entries(lists: dict) -> list:
    """The `-j` form of `const_listing`: {"offset", "length", "elements"} per list. A
    slot reaching a list already listed has {"same_as": offset} in place of "elements",
    and a long string listed before is {"same_as": offset, "index": i} in its list."""
    out = []
    for off, vals, same_as, repeats in _listed(lists):
        entry = {"offset": off, "length": len(vals)}
        if same_as is not None:
            entry["same_as"] = same_as
        elif repeats:
            entry["elements"] = [{"same_as": repeats[i][0], "index": repeats[i][1]}
                                 if i in repeats else v for i, v in enumerate(vals)]
        else:
            entry["elements"] = vals
        out.append(entry)
    return out



#: Branch kinds whose target is a place in the same function, so it gets a block label.
_LABELLED = ("jump", "cjump")

#: Branch kinds whose target is named after the function it lands on. A conditional jump
#: is left out: it stays inside its function, where it gets a block label instead.
_NAMED = ("jump", "call", "ccall")


def _block_target(kind_row, lo: int, hi: int):
    """A (kind, target) row's target when it is a branch into [lo, hi), else None."""
    kind, t = kind_row
    return t if kind in _LABELLED and t is not None and lo <= t < hi else None


def label_blocks(dis, kinds) -> dict:
    """Assign L0, L1, ... labels to intra-function branch targets, in address order.

    `kinds` is branches.row_kinds for the same rows, which reads each branch off its word.
    It is required: the mnemonic test it replaces knew arm64's `b.eq` but not arm32's
    `beq`, and over every range of arm32-2.19.6 labelled 7,583 targets where the word
    gives 35,458."""
    if not dis:
        return {}
    lo = dis[0][0]
    hi = _rows_end(dis)
    targets = set()
    for row in kinds:
        t = _block_target(row, lo, hi)
        if t is not None:
            targets.add(t)
    return {addr: f"L{i}" for i, addr in enumerate(sorted(targets))}


def _rows_end(dis) -> int:
    """The pc_offset past the last of `dis`: Rows.end on x86_64, else 4 past its start."""
    end = getattr(dis, "end", None)
    return end if end is not None else dis[-1][0] + 4


#: The pool operand of an x86_64 instruction: r15 as the base, no index (#448).
_X64_POOL = re.compile(r"\[r15(?: ([+-]) (0x[0-9a-f]+|\d+))?\]")


def x64_pool_offset(mn: str, op: str):
    """The pool offset an x86_64 row reads through r15, or None. Any instruction can:
    `mov`, and `cmp` and `push` with the same operand (assembler_x64.cc:1609-1612).
    `lea` takes the address and reads nothing, so it names no entry (#448)."""
    if mn == "lea" or "r15" not in op:
        return None
    m = _X64_POOL.search(op)
    if m is None:
        return None
    if m.group(2) is None:
        return 0
    v = int(m.group(2), 16) if m.group(2).startswith("0x") else int(m.group(2))
    return -v if m.group(1) == "-" else v


def _add_imm_from_pp(op: str):
    """For `add xD, x27, #imm (, lsl #sh)` return (dst_reg, byte_offset), else None.
    This is the base-computing half of a far pool load (offset >= ~0x8000)."""
    parts = [p.strip() for p in op.split(",")]
    if len(parts) < 3 or parts[1] != "x27" or not parts[2].startswith("#"):
        return None
    hi = _parse_imm(parts[2].lstrip("#"))
    if hi is None:
        return None
    if len(parts) >= 4 and "lsl" in parts[3]:
        sh = _parse_imm(parts[3].split("lsl")[-1])
        if sh is not None:
            hi <<= sh
    return parts[0], hi


def _parse_imm(tok):
    if tok is None:
        return None
    tok = tok.strip().rstrip("]!").lstrip("#").split(",")[0].strip()
    try:
        return int(tok, 16) if tok.startswith(("0x", "-0x")) else int(tok)
    except ValueError:
        return None


def _mem_base_disp(op: str):
    """For a `[reg, #disp]` / `[reg]` operand return (base_reg, disp), else None.
    A bare `[reg]` (no displacement) has disp 0."""
    m = re.search(r"\[(\w+)(?:,\s*#(-?0x[0-9a-fA-F]+|-?\d+))?\]", op)
    if not m:
        return None
    return m.group(1), (_parse_imm(m.group(2)) or 0)


def pool_load_offset(op: str, far_base: dict):
    """The pool offset a `ldr`/`ldur` operand reads, or None: `[x27, #off]`, or
    `[xD, #lo]` where `add xD, x27, #hi` set xD (`far_base`, reg -> hi). The base
    register is matched whole. A test for the text `x27` anywhere in the operand took
    `ldr x4, [x26, #0x270]` for a pool load, the `x27` being in `#0x270`, and
    `ldr x27, [x26, #0x60]` too, x27 being what it writes, and named the pool entry
    at that offset, a string on xeonjia, on a load of a Thread slot."""
    md = _mem_base_disp(op)
    if md is None:
        return None
    if md[0] == "x27":
        return md[1]
    hi = far_base.get(md[0])
    return None if hi is None else hi + md[1]


class Annotated(list):
    """What `annotate` returns: the rows, and `pool_at` beside them, and `barrier`,
    the rows whose call lands on the start of an entry of the write barrier wrappers
    stub past its first (`Names.wrappers`, `_WRAPPER_ENTRY`). The note of such a row
    is empty as it was: the callee has no name of its own, and
    expr.strip_boilerplate asks here what it is (#509).
    `code_at` is row address -> the name of the Code the pool slot it loads holds
    (`Names.codes`), which no note says either: a pool slot holding a Code gets no
    label, and a call through it was taken for a stub's whatever the slot held (#509).
    `thread_slots` is the names' (`Names.thread_slots`), for the strip to read.
    `end` is the rows' own (Rows.end) on x86_64, where a row's length is not 4, so that
    tier 2 knows where the last one ends (#448); None elsewhere. `ecx` is the rows' own
    too (Rows.ecx, #589)."""

    end = None
    ecx = frozenset()

    def __init__(self, *a):
        super().__init__(*a)
        self.pool_at = {}
        self.barrier = set()
        self.code_at = {}
        self.thread_slots = None


def annotate(dis, pc_to_name: dict, pool_map: dict | None = None, *, kinds) -> list:
    """Annotate direct BL/B call targets with the callee name, and PP-relative pool
    loads with the referenced string/function. Handles both direct loads
    (`ldr xN, [x27, #off]`) and far loads (`add xD, x27, #hi; ldr xN, [xD, #lo]`,
    used when the pool offset exceeds the 12-bit scaled ldr range ~0x7ff8).

    `kinds` is branches.row_kinds for the same rows, and is required. A callee is found
    from the word, so arm32's conditional calls are named too: `blls` to the
    stack-overflow stub and `bleq` to the null-error stubs, 9,554 of them over every range
    of arm32-2.19.6 that the mnemonic test it replaced (`bl` and `b` only) passed over.
    That test stayed as a fallback for a caller that left `kinds` out, and tier 2 did, so
    `export -t 2` named none of them (#42).

    The list carries `pool_at`, row address -> the pool offset of the String its note
    names, which is where `lift -j` takes a string's offset from: the note says the text
    and not the slot, and several slots can name one object."""
    ann = Annotated()
    strs = getattr(pool_map, "strs", None) or ()
    lo, hi = getattr(pc_to_name, "wrappers", (0, 0))
    step = getattr(pc_to_name, "wrapper_entry", _WRAPPER_ENTRY)
    codes, held = getattr(pc_to_name, "codes", None), getattr(pool_map, "held", None)
    ann.thread_slots = getattr(pc_to_name, "thread_slots", None)
    ann.end = getattr(dis, "end", None)
    ann.ecx = getattr(dis, "ecx", frozenset())
    far_base = {}   # reg -> pp-relative byte offset established by `add reg, x27, #hi`
    for i, (addr, mn, op) in enumerate(dis):
        note = ""
        kind, target = kinds[i]
        if kind in _NAMED and target is not None:
            nm = pc_to_name.get(target)
            if nm:
                note = f"  ; -> {nm}"
            elif lo < target < hi and (target - lo) % step == 0:
                ann.barrier.add(addr)
        # A branch is never a load, so this and the callee name above cannot both apply.
        x64 = getattr(pool_map, "x64", False)
        if pool_map and (mn in ("ldr", "ldur") if not x64 else kind is None):
            off = (pool_load_offset(op, far_base) if not x64
                   else x64_pool_offset(mn, op))
            if off is not None and off in pool_map:
                note = f"  ; = {pool_map[off]}"
                if off in strs:
                    ann.pool_at[addr] = off
            ref = held.ref(off) if off is not None and codes and held else None
            nm = pc_to_name.get(codes.get(ref)) if ref is not None else None
            if nm:
                ann.code_at[addr] = nm

        # maintain far-load base registers: `add xD, x27, #hi` establishes xD; any
        # later instruction that overwrites a tracked reg invalidates it (the far load
        # above is resolved before this, so a `ldr xD, [xD, #lo]` still works).
        fb = _add_imm_from_pp(op) if mn == "add" and not x64 else None
        if fb is not None:
            far_base[fb[0]] = fb[1]
        elif far_base:
            dst = op.split(",", 1)[0].strip()
            far_base.pop(dst, None)

        ann.append((addr, mn, op, note))
    return ann


def render_body(dis, pc_to_name: dict, pool_map: dict | None = None, indent: str = "    ",
                *, kinds, show) -> list:
    """Render a function body as annotated, block-labelled lines. Branch operands to
    intra-function targets are rewritten to the block label; calls and pool loads are
    named. `kinds` is branches.row_kinds for the same rows, and is required; see
    label_blocks. `show` prints any other operand, rebaser(image) so that a code address
    reads as a virtual address, as in `disasm`; it is required too, and None prints the
    operand as capstone did."""
    if not dis:
        return []
    labels = label_blocks(dis, kinds)
    lo, hi = dis[0][0], _rows_end(dis)
    lines = []
    ann = annotate(dis, pc_to_name, pool_map, kinds=kinds)
    for i, (addr, mn, op, note) in enumerate(ann):
        if addr in labels:
            lines.append(f"  {labels[addr]}:")
        # rewrite an intra-function branch operand to its label
        t = _block_target(kinds[i], lo, hi)
        if t is not None and t in labels:
            # x86_64 prints the target bare, with no `#` before it (#448)
            shown = op.rsplit("#", 1)[0] + labels[t] if "#" in op else labels[t]
        else:
            shown = show(addr, op) if show is not None else op
        lines.append(f"{indent}{mn:<7} {shown}{note}")
    return lines


_PP = 27

_PP_WORD = re.compile(
    b"(?=[\x60-\x7f]["
    + b"".join(re.escape(bytes([b])) for b in range(256) if b & 3 == 3)
    + b"].["
    + b"".join(re.escape(bytes([b])) for b in
               (0x38, 0x39, 0x3c, 0x3d, 0x78, 0x79, 0x7c, 0x7d,
                0xb8, 0xb9, 0xbc, 0xbd, 0xf8, 0xf9, 0xfc, 0xfd, 0x91))
    + b"])", re.S)


def _word_load(w: int):
    size, v, opc = w >> 30, (w >> 26) & 1, (w >> 22) & 3
    if not v:
        if opc != 1 or size < 2:
            return None
        scale = size
    elif opc == 1:
        scale = size
    elif opc == 3 and size == 0:
        scale = 4
    else:
        return None
    rn = (w >> 5) & 31
    if (w & 0x3B000000) == 0x39000000:
        return rn, ((w >> 10) & 0xFFF) << scale
    if (w & 0x3B200000) == 0x38000000:
        mode = (w >> 10) & 3
        if mode == 2:
            return None
        if mode == 1:
            return rn, 0
        imm9 = (w >> 12) & 0x1FF
        return rn, imm9 - 0x200 if imm9 & 0x100 else imm9
    return None


def _word_add_pp(w: int):
    if (w & 0xFF8003E0) != 0x91000000 | _PP << 5:
        return None
    imm = (w >> 10) & 0xFFF
    return w & 31, imm << 12 if w & (1 << 22) else imm


def _word_dest(w: int):
    if (w >> 25) & 7 in (4, 5) or (w >> 26) & 7 == 4:
        return w & 31
    return None


# ---------------------------------------------------------------------------
# Reading arm64 without a decoder
# ---------------------------------------------------------------------------

#: Byte tables for the candidate filter in A64Words. An arm64 word is little endian, so its
#: top byte (the opcode class) is every fourth byte from offset 3, and Rn (bits 5-9) is
#: split across bytes 0 and 1: its low three bits are byte 0's top three, its high two are
#: byte 1's bottom two.
_TOP_CALL = bytes(1 if (0x94 <= b <= 0x97 or b == 0xD6) else 0 for b in range(256))


def _rn_tables(reg: int):
    lo, hi = (reg & 7) << 5, reg >> 3
    return (bytes(1 if (b & 0xE0) == lo else 0 for b in range(256)),
            bytes(1 if (b & 0x03) == hi else 0 for b in range(256)))


A64_DISPATCH = 21                      # the dispatch table; the object pool is _PP
_RN_TABLES = (_rn_tables(_PP), _rn_tables(A64_DISPATCH))

A64_BL = 0x94000000            # bl #imm26                  (w & 0xFC000000)
A64_BLR = 0xD63F0000           # blr xN                      (w & 0xFFFFFC1F)


def _word_loadstore(w: int) -> bool:
    """Whether `w` sits in the arm64 load/store encoding group (op0 = x1x0)."""
    return (w & 0x0A000000) == 0x08000000


def _word_loads_x(w: int) -> bool:
    """Whether `w` is a load _word_load reads that writes a 64-bit general register, the
    only kind whose first operand capstone spells `xN`."""
    return _word_load(w) is not None and not (w >> 26) & 1 and w >> 30 == 3


class A64Words:
    """The instruction image as 32-bit words, with the few that name a call or the object
    pool found without decoding any of them.

    Capstone turns every word into text so that a caller can parse the text back into
    numbers. For a question like "which `bl`s are in this range" that is the whole cost and
    none of the value: a `bl` is one fixed opcode with its target in the low 26 bits. So
    the candidates are found with byte slicing and a regex, which run in C, and only those
    words are looked at in Python, about one word in six on a real image.

    A candidate is a `bl`, a `blr`, or any word whose Rn field is x27, the object pool
    register, or x21, the dispatch table. That is deliberately broad: it catches every
    load and add off either, plus words where those five bits mean something else. Callers
    classify pool words with _word_load and _word_add_pp, the decoders pool_xrefs uses.
    Those two agree with capstone's own text, in both directions, on every one of the
    7,755,621 instructions in the sixteen arm64 binaries of the corpus.
    """

    def __init__(self, text: bytes):
        n = len(text) // 4
        body = memoryview(text)[:n * 4]
        if sys.byteorder == "little":
            # A view, not a copy: the image is already in memory once.
            self.words = body.cast("I")
        else:
            self.words = array("I", body.tobytes())
            self.words.byteswap()
        b0, b1 = bytes(body[0::4]), bytes(body[1::4])
        marks = int.from_bytes(bytes(body[3::4]).translate(_TOP_CALL), "little")
        for lo, hi in _RN_TABLES:
            marks |= (int.from_bytes(b0.translate(lo), "little")
                      & int.from_bytes(b1.translate(hi), "little"))
        marks = marks.to_bytes(n, "little") if n else b""
        # An array rather than a list: 70,000 indexes as Python ints are 2.5 MB of peak
        # memory that `jadart functions` never used to pay; as 32-bit slots, 0.3 MB.
        self.candidates = array("I", (m.start() for m in re.finditer(b"\x01", marks)))

    def window(self, pc_offset: int, nwords: int):
        """(word index, word) for every candidate in `nwords` words from `pc_offset`."""
        first = pc_offset // 4
        lo = bisect.bisect_left(self.candidates, first)
        hi = bisect.bisect_left(self.candidates, first + nwords)
        words = self.words
        return [(i, words[i]) for i in self.candidates[lo:hi]]


def pool_xrefs(image: InstrImage, offsets) -> dict:
    """Which functions load these ObjectPool entries: `{pool offset: [CodeRange, ...]}`.

    The question "what uses this string?" is the first one anyone asks of a binary, and on
    an obfuscated build it is often the only one that still has an answer, names are gone,
    but a literal is a literal and whatever loads it is the code that cares about it.
    r2 spells this `axt`.

    Two addressing forms reach the pool. A near entry is `ldr xN, [x27, #off]`; a far one is
    `add xM, x27, #hi, lsl #12` followed by `ldr xN, [xM, #lo]`, and missing the second form
    would silently lose every reference past ~0x7ff8, which is most of them in a real app.

    A far base is only a pool base until something overwrites that register. Tracking the
    `add` without tracking the clobber attributes the string to whatever function happens to
    reload that register later, a spill restore ~250 bytes on, and the answer to "what uses
    this string" comes back three-quarters wrong.
    """
    want = set(offsets)
    out = {off: [] for off in want}
    arch = getattr(image, "arch", None)
    arch_name = arch.name if arch is not None else "arm64"
    if arch_name not in ("arm64", "x64"):
        raise UnsupportedArch(
            f"finding pool loads is implemented for arm64 and x64, and this snapshot is "
            f"{arch_name}. Its strings still read: `jadart strings` comes from the "
            f"snapshot rather than from the code.")
    ranges = image.all_ranges
    if not want or not ranges:
        return out
    # One command scans for the offsets it was asked about. A session is asked again, so
    # it scans once for every offset and each later question is a lookup (#352).
    if arch_name == "x64":
        hits = _pool_loads_x64(image, want)
    else:
        hits = _all_pool_loads(image) if in_session() else _pool_loads(image, want)
    for off in out:
        idx = hits.get(off)
        if idx:
            out[off] = [ranges[i] for i in sorted(idx)]
    return out


class _Every:
    """The set of wanted offsets when every offset is wanted."""

    def __contains__(self, off) -> bool:
        return True


@kept
def _all_pool_loads(image: InstrImage) -> dict:
    """`_pool_loads` for every offset there is, as `{pool offset: (range index, ...)}`."""
    return {off: tuple(sorted(idx))
            for off, idx in _pool_loads(image, _Every()).items()}


def _pool_loads_x64(image: InstrImage, want) -> dict:
    """`_pool_loads` on x86_64, off the decoded rows: a pool operand is one instruction
    at any length, so there is no word to find it by (#448)."""
    hits = {}
    for i, cr in enumerate(image.all_ranges):
        for _a, mn, op in disassemble_range(image, cr):
            off = x64_pool_offset(mn, op)
            if off is not None and off in want:
                hits.setdefault(off, set()).add(i)
    return hits


def _pool_loads(image: InstrImage, want) -> dict:
    """The scan behind `pool_xrefs`: `{pool offset: {index into image.all_ranges}}` for
    the offsets in `want` that some function loads."""
    ranges = image.all_ranges
    text = image.text
    starts = [cr.pc_offset for cr in ranges]
    word = struct.Struct("<I").unpack_from
    hits = {}

    for m in _PP_WORD.finditer(text):
        pos = m.start()
        if pos & 3:
            continue
        i = bisect.bisect_right(starts, pos) - 1
        if i < 0 or pos >= starts[i] + ranges[i].size:
            continue
        w = word(text, pos)[0]
        ld = _word_load(w)
        if ld is not None:
            if ld[0] == _PP and ld[1] in want:
                hits.setdefault(ld[1], set()).add(i)
            continue
        fb = _word_add_pp(w)
        if fb is None or fb[0] == _PP:
            continue
        reg, hi = fb
        end = min(starts[i] + ranges[i].size, len(text) - 3)
        q = pos + 4
        while q < end:
            v = word(text, q)[0]
            ld = _word_load(v)
            if ld is not None and ld[0] == reg and hi + ld[1] in want:
                hits.setdefault(hi + ld[1], set()).add(i)
            fb = _word_add_pp(v)
            if fb is not None:
                if fb[0] == reg:
                    break
            elif _word_dest(v) == reg:
                break
            q += 4
    return hits
