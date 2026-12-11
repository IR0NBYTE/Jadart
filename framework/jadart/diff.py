"""What changed between two builds of one app: `jadart diff OLD NEW`.

Two versions of one app are the common case: what did the update change, where is the
patched check, which functions did a repack add. Exporting both and diffing the text
does not answer it, because every address, every pool offset and every `sub_0x...`
name moves when one function grows by an instruction.

So this compares the code with what moves taken out, on the raw instruction words,
and lifts nothing unless a body is asked for. DESIGN.md states the rules; in short:

  a pair          two functions are paired by a qualified name each build has once,
                  by code that one function on each side has and no other function
                  of either build has, or by where they sit: the same call site of a
                  pair whose code is the same, the same owner, the same dispatch
                  table entries. The first two pin a function. The third says where
                  it sits and no more. Functions with the same code that nothing
                  pairs are a look-alike group, counted and never paired.

  unchanged       a proof, not a guess. The words of the two are the same with every
                  operand that moves taken out, each at the same place, and every
                  operand taken out is shown equal: a call lands in the partner of
                  what the other side's call lands in, a pool slot holds the same
                  thing (a string by its text, a number by its bits, a class, field
                  or function by its partner, a const object by its class and
                  everything it holds, in depth, a slot the VM patches by the
                  sites that load it), a static field is the partner of the other
                  side's field and starts with the same value. A partner that is
                  only where it sits counts where that pair is itself unchanged, so
                  the set is the largest that holds together.

  unchanged by    the same, where that proof goes through a class or a field
  position        nothing names and no pinned function identifies: one taken by its
                  class id, as the superclass of a pair, or by its offset or order
                  in a class. A place two builds of one source share and two
                  versions of an app need not, so it is said with the result and
                  never counted as unchanged.

  changed         a difference that was read, in a pair that is pinned: other
                  words (`code`), or the same words and a call into a function
                  pinned to another (`call`), a slot holding another value (`pool`),
                  a static field of another name (`static`).

  undecided       the same words and neither of the above: something in them is not
                  shown the same and not shown another. Said as that, with the
                  reason, and counted as neither.

What is compared by value and not proven: an immediate, which can be a class id or a
dispatch table offset that a rebuild renumbers, and a thread offset. So a call through
the dispatch table is the offset it carries: which function the table holds there for
a class is not the caller's to change, and the two tables are compared entry by entry
and reported beside the pairs (`Diff.table_diff`). The review of the
first cut of this found a caller reported unchanged whose call had moved to a
look-alike of its callee, proven by the pair the call site itself had made (#445).

The other two tools in this field match on names alone. flutterdec's `diff` takes the
set difference of `library::class::name` descriptors and reports no changed function
(crates/flutterdec-core/src/pipeline/runners_diff.rs). AOTopsy's `funcdiff` keys on
`class::name`, keeps the first function of a name, and hashes the raw bytes, so on two
builds of one app it reports 5051 of 6430 common functions as changed and says in its
own source that the hash moves with the pool (internal/funcdiff/funcdiff.go). Neither
says anything about a function with no name, which on an obfuscated build is nearly all
of them. The library url rewrite in `_library` is flutterdec's (MIT), runners_diff.rs:18.
"""
from __future__ import annotations

import bisect
import hashlib
import re
import sys
import time
from array import array

from .disasm import (UnsupportedArch, _PP, _pool_shape, _rn_tables, _word_add_pp,
                     addr_label, function_name_by_pc, va_of)
from .errors import JadartError
from .fill import NAME_CUT, visible
from .objstore import stub_names
from .signatures import base_name
from .stream import ReadStream

#: How far into a const object a pool slot is read for matching (`Side._object`). The
#: proof of a pair reads as deep as the object goes, bounded by _PROOF_NODES.
DEPTH = 4
#: How many looks at an object one pool slot's proof may take, and how deep it may go.
#: Past either the slot is not proven equal and the pair is reported with reason
#: `pool`. A look at an object an earlier proof settled is a look like any other
#: (#445), so the bound is four times what it was when those were free: at 4096 a
#: const map of two thousand entries, each settled before, was no longer proven.
_PROOF_NODES, _PROOF_DEPTH = 16384, 64
#: How many loads of a static Field object have to agree on where the static field
#: table is before it is believed, and how many are looked at.
_STATIC_PROOF, _STATIC_VOTES = 8, 64
#: How many looks at an object all the proofs of one comparison may take between
#: them. A fixture against itself takes 37 thousand and a 26 MB app 325 thousand;
#: past the bound a slot is not proven and its function is undecided, with a note
#: saying why.
_PROOF_TOTAL = 4_000_000
#: The most stubs with one code that are told apart by what they were made for
#: (`Diff._by_owner`); a larger group is left as the look-alikes it is.
_OWNER_GROUP = 64
#: How many levels of callees "identical code" covers (`Side.deepen`).
ROUNDS = 6
#: How many times the call site rule is run over what is left.
MATCH_ROUNDS = 8
#: The fewest instructions a function is paired by its code alone at. A shorter one
#: (a forwarder, a getter, an allocation stub) is paired by name or from a call site:
#: three instructions that happen to be alike are not a function. An allocation stub
#: is `mov`, `movk`, `b` and differs from the next class's in a class id alone, which
#: is renumbered between two releases: paired by code, 57 of them on the 3.12.0 and
#: 3.12.2 corpus builds were paired with another class's, each contradicted by every
#: caller.
MIN_WORDS = 8
#: Lines of one body diff printed.
BODY_LINES = 200
#: How many changed functions `--body` shows, and the longest body it compares: the
#: comparison is quadratic in the worst case, so it is given a bounded input.
BODIES = 5
_BODY_MAX = 2000
#: The longest string, library url or class name listed in the summary.
TEXT_CUT = 60

NAME, SHAPE, SITE, OWNER, SLOT, BYTES = 1, 2, 3, 4, 5, 6
BY = {NAME: "name", SHAPE: "shape", SITE: "callsite", OWNER: "owner", SLOT: "dispatch",
      BYTES: "identical"}
#: The ways a pair is made that say which function it is: a name, or code no other
#: function has. The other three say where it sits, which a proof cannot lean on.
_PINNED = (NAME, SHAPE, BYTES)
#: Why a pair is reported changed or undecided, in the order a row names them.
REASONS = ("code", "call", "pool", "static")
#: What a class or a field that nothing names and no pinned function identifies was
#: taken by: where it sits in a numbering. Each goes through a proof beside the pairs
#: the proof depends on, as a number below -1, so a result that rests on one says so
#: and is `unchanged by position`, never plain `unchanged` (#445).
_BY_CID, _BY_SUPER, _BY_OFFSET, _BY_ORDER = -2, -3, -4, -5
PLACES = {_BY_CID: "class id", _BY_SUPER: "superclass", _BY_OFFSET: "field offset",
          _BY_ORDER: "field order"}
_NONE = frozenset()


def _resting(place: int, more: tuple = ()) -> tuple:
    """`more` and `place`, each place once. A class taken as the superclass of one
    taken as a superclass rests on one thing, not two: a place a level made a chain of
    N classes hold N * N / 2 of them, 256 MB at 8000 deep (#445)."""
    return more if place in more else (place,) + more
#: What a comparison of two operands answers: shown the same, shown to differ, or
#: neither. Only the first is a proof of `unchanged` and only the second of `changed`.
_SAME, _DIFF, _UNKNOWN = 1, 0, 2

#: What an operand taken out of the words is: a branch or `adr` out of the function,
#: a pool slot, a static field's index in the table.
_CALL, _SLOT, _STATIC = 1, 2, 3
#: Words that use what moves in a way not read here, so nothing can be proven of them:
#: an access off the pool register that names no slot, a branch that lands in no
#: function, a read of the static table that is not the two instructions it is read as.
_ODD_POOL, _ODD_CALL, _ODD_STATIC = 1, 2, 4

_TOP = bytes(1 if (b & 0x7C) == 0x14                 # b, bl
             or b == 0x54                            # b.cond
             or (b & 0x7C) == 0x34                   # cbz, cbnz, tbz, tbnz
             or (b & 0x9F) == 0x10                   # adr
             else 0 for b in range(256))
_FAR_MASK = 0x007FFC00       # the immediate and shift of `add xD, x27, #imm`

#: The refs of an object kind that hold what the VM derives from the rest: a type
#: test stub, a cached hash, an instantiations cache, a const map's hash mask. They are
#: no part of what the object is, so pairing skips them, and only where both sides
#: hold a Smi, null, a Code or a base object there, so an older layout with something
#: else at that index is compared like any other ref. They are part of what a function
#: that loads the object gets: a Type with another stub answers `is` another way. So
#: a proof compares each (`Diff._derived_eq`), and nothing of an object is left out of
#: one (#445).
_DERIVED = {"TypeCid": (0, 1), "FunctionTypeCid": (0, 1), "TypeParameterCid": (0, 1),
            "RecordTypeCid": (0, 1), "TypeArgumentsCid": (0,), "ConstMapCid": (1,),
            "ConstSetCid": (1,)}
#: A TypeArguments' cached hash, the second value it states: derived like the refs
#: above, skipped by pairing and compared by a proof.
_SKIP_SCALAR = {"TypeArgumentsCid": (1,)}
#: Objects a pool slot can hold that the code writes to or the VM patches: two of them
#: with the same content are still two objects, so one is the other only where the
#: sites that load them are the same sites of paired functions (`Diff._same_sites`).
_MUTABLE = frozenset(("ArrayCid", "GrowableObjectArrayCid", "SubtypeTestCacheCid",
                      "UnlinkedCallCid", "ICDataCid", "MegamorphicCacheCid",
                      "MonomorphicSmiableCallCid", "SingleTargetCacheCid"))


#: The bytes of a digest. Pairing reads digests and nothing else, so two that collide
#: have to cost more than anyone can pay: 8 bytes were 2^32 tries. `unchanged` does not
#: rest on one at all, the words being compared again (`Side.same_code`, #445).
_DIGEST = 16


def _digest(*parts) -> bytes:
    h = hashlib.blake2b(digest_size=_DIGEST)
    for p in parts:
        h.update(p)
    return h.digest()


def _mem(w: int):
    """A load or store with an immediate offset, as (offset, the bits that hold it,
    bytes to a second slot it reads or 0), or None for any other word."""
    if (w & 0x3B000000) == 0x39000000:                # unsigned, scaled
        size = w >> 30
        wide = size == 0 and (w & 0x04800000) == 0x04800000
        return ((w >> 10) & 0xFFF) << (4 if wide else size), 0x003FFC00, 8 if wide else 0
    if (w & 0x3B200C00) == 0x38000000:                # unscaled
        imm = (w >> 12) & 0x1FF
        return (imm - 0x200 if imm & 0x100 else imm), 0x001FF000, 0
    if (w & 0x3B800000) == 0x29000000:                # a pair, signed offset
        opc = w >> 30
        scale = 2 + (opc if (w >> 26) & 1 else opc >> 1)
        imm = (w >> 15) & 0x7F
        return (imm - 0x80 if imm & 0x40 else imm) << scale, 0x003F8000, 1 << scale
    return None


def _candidates(text, n4: int) -> array:
    """The word indexes that can hold something position dependent: a pc-relative
    branch or `adr`, and any word whose Rn field is the pool register. Found with byte
    tables, as disasm.A64Words finds calls, so Python looks at about one word in five."""
    body = memoryview(text)[:n4 * 4]
    marks = int.from_bytes(bytes(body[3::4]).translate(_TOP), "little")
    lo, hi = _rn_tables(_PP)
    marks |= (int.from_bytes(bytes(body[0::4]).translate(lo), "little")
              & int.from_bytes(bytes(body[1::4]).translate(hi), "little"))
    marks = marks.to_bytes(n4, "little") if n4 else b""
    return array("I", (m.start() for m in re.finditer(b"\x01", marks)))


#: `ldr x27, [x26, #imm]` with the offset cleared, and `sub x27, x27, #1`: the pool
#: pointer loaded from the thread and untagged (LoadPoolPointer).
_RELOAD, _UNTAG = 0xF940035B, 0xD100077B


def _table(test) -> bytes:
    return bytes(1 if test(b) else 0 for b in range(256))


# By a word's top byte, the encoding groups in which bits 0 to 4, 16 to 20 and 10 to
# 14 can name a general register: (b >> 1) & 15 is op0 of the A64 encoding table.
_STRAY = (
    (0, _table(lambda b: (b & 0x1F) == _PP),
     _table(lambda b: (b >> 1) & 14 == 8 or (b >> 1) & 5 == 4 or (b >> 1) & 7 == 5
            or (b >> 1) & 7 == 7 or b == 0xD5)),
    (2, _table(lambda b: (b & 0x1F) == _PP),
     _table(lambda b: (b >> 1) & 7 == 5 or (b >> 1) & 5 == 4 or (b & 0x7F) == 0x13)),
    (1, _table(lambda b: (b & 0x7C) == _PP << 2),
     _table(lambda b: (b >> 1) & 5 == 4 or (b & 0x1F) == 0x1B)))


def _alone(code: bytes) -> bool:
    """Whether `code` does the same wherever it sits and whatever pool the build that
    runs it has: no word names x27, as far as a word is read here, and none branches
    to or takes the address of anything outside `code`. A word that is not read
    counts as naming the pool."""
    end = len(code)
    for at in range(0, end - 3, 4):
        w = int.from_bytes(code[at:at + 4], "little")
        b3 = w >> 24
        if _stray(w):
            return False
        to = at
        if (b3 & 0x7C) == 0x14:                           # b, bl
            to += ((w & 0x3FFFFFF) ^ 0x2000000) - 0x2000000 << 2
        elif b3 == 0x54 or (b3 & 0x7E) == 0x34:           # b.cond, cbz, cbnz
            to += (((w >> 5) & 0x7FFFF) ^ 0x40000) - 0x40000 << 2
        elif (b3 & 0x7E) == 0x36:                         # tbz, tbnz
            to += (((w >> 5) & 0x3FFF) ^ 0x2000) - 0x2000 << 2
        elif (b3 & 0x9F) == 0x10:                         # adr
            to += ((((w >> 5) & 0x7FFFF) << 2 | (w >> 29) & 3) ^ 0x100000) - 0x100000
        elif (b3 & 0x9F) == 0x90 or (b3 & 0x3B) == 0x18:  # adrp, a literal load
            return False
        elif (w & 0x1F800000) != 0x12800000 and ((w >> 5) & 31) == _PP:
            return False            # bits 5 to 9 are a register in all but the above
        if not 0 <= to < end:
            return False
    return end % 4 == 0


def _strays(text, n4: int) -> array:
    """The word indexes that can use x27 in a field other than Rn, which `_candidates`
    finds: as the register written, a second or third source, the register stored.
    `_stray` says which of them do. Byte tables again, so Python sees the few."""
    body = memoryview(text)[:n4 * 4]
    top = bytes(body[3::4])
    marks = 0
    for byte, field, group in _STRAY:
        marks |= (int.from_bytes(bytes(body[byte::4]).translate(field), "little")
                  & int.from_bytes(top.translate(group), "little"))
    marks = marks.to_bytes(n4, "little") if n4 else b""
    return array("I", (m.start() for m in re.finditer(b"\x01", marks)))


def _stray(w: int) -> bool:
    """Whether `w` writes x27 or reads it anywhere but as a base register: the pool
    pointer copied to another register or to memory, or replaced. A base other than
    x27 is not followed, so after either nothing says which words read the pool, and
    the function is not proven (#445: `mov x16, x27` and a load off x16 read a slot
    nothing compared). Where a field may or may not be a register it is taken as one."""
    op0 = (w >> 25) & 15
    rd, ra, rm = w & 31, (w >> 10) & 31, (w >> 16) & 31
    if op0 & 14 == 8:                                 # data processing, immediate
        return rd == _PP or (rm == _PP and (w & 0x1F800000) == 0x13800000)   # extr
    if op0 & 14 == 10:                                # system: msr, mrs
        return rd == _PP and (w & 0xFFC00000) == 0xD5000000
    if op0 & 5 == 4:                                  # loads and stores
        general = not (w >> 26) & 1                   # else Rt is a vector register
        pair = (w & 0x3A000000) == 0x28000000
        alone = (w & 0x3F000000) == 0x08000000        # exclusive: Rs, Rt2, Rt
        if general and (rd == _PP or ((pair or alone) and ra == _PP)):
            return True
        if alone and rm == _PP:
            return True
        # A register offset or an atomic: Rm or Rs.
        return rm == _PP and (w & 0x3B200400) == 0x38200000
    if op0 & 7 == 5:                                  # data processing, register
        return (rd == _PP or rm == _PP
                or (ra == _PP and (w & 0x1F000000) == 0x1B000000))    # madd, msub
    if op0 & 7 == 7:                                  # vector and floating point
        if rd != _PP:
            return False
        if (w & 0x5F20FC00) == 0x1E200000 or (w & 0x5F200000) == 0x1E000000:
            # A conversion to a general register: every one but scvtf, ucvtf and
            # the fmov that writes the vector side.
            return (w >> 16) & 7 not in (2, 3, 7)
        return (w & 0xBFE08400) == 0x0E000400 and (w >> 10) & 0x3B == 0x0B  # umov, smov
    return False


def _not_a_base(w: int) -> bool:
    """Whether bits 5 to 9 of `w` are an immediate and not a register: a move wide,
    `adrp`, a literal load. Every other word that reads 27 there uses x27."""
    return ((w & 0x1F800000) == 0x12800000            # movn, movz, movk
            or (w & 0x9F000000) == 0x90000000         # adrp
            or (w & 0x3B000000) == 0x18000000)        # ldr (literal)


def _library(url: str) -> str:
    """A library url as two builds agree on it: a generated file under a build
    directory is named from that directory on, whatever checkout it was built in."""
    at = url.find("/.dart_tool/flutter_build/")
    return url if at < 0 else "file:///" + url[at + 1:]


class Side:
    """One build, read once: its ranges, their names, and after `shapes` their code."""

    def __init__(self, src):
        from .disasm import load_instructions
        from .source import open_source
        self.src = open_source(src)
        self.image, self.fr, self.hdr = load_instructions(self.src)
        from .baseobjects import refusal
        #: Why the vm snapshot was not read, or "". Asked now: the next file read
        #: replaces the answer.
        self.vm_refused = refusal(self.src.data)
        arch = getattr(self.image, "arch", None)
        name = arch.name if arch is not None else "arm64"
        if name != "arm64":
            raise UnsupportedArch(
                f"{self.src.label}: comparing code is implemented for arm64, and this "
                f"snapshot is {name}.")
        fr, image = self.fr, self.image
        text = image.text
        self.starts = [cr.pc_offset for cr in image.all_ranges]
        self.ends = [min(len(text), cr.pc_offset + cr.size) for cr in image.all_ranges]
        self.n = len(self.starts)
        self.index = {pc: i for i, pc in enumerate(self.starts)}
        urls = [u for u in fr.library_urls.values() if u]
        #: Dart's obfuscator renames libraries too, to words that are not urls. Where it
        #: ran, a name is a label of this one build and says nothing across two.
        self.obfuscated = any(":" not in u for u in urls)
        epoch = getattr(self.hdr, "epoch", None)
        self.dart = getattr(epoch, "dart", None) or "?"
        self.version = getattr(self.hdr, "version_hash", None)
        #: Class ids below this one are the VM's own and mean one class in every
        #: program of one Dart release.
        self.predefined = (getattr(epoch, "num_predefined_cids", 0)
                           or getattr(getattr(epoch, "cid_table", None),
                                      "num_predefined", 0) or 0)
        self.type_shift = getattr(epoch, "type_class_id_shift", 3)
        self.vm_id = self._vm_id()
        self._class = {ref: (_library(fr.library_urls.get(fr.class_library.get(ref), "")
                                      or ""),
                             base_name(fr.strings.get(nr, "")))
                       for ref, nr, _cid, _sup in fr.classes}
        self._cid = {}
        for ref, _nr, cid, _sup in fr.classes:
            self._cid.setdefault(cid & 0xFFFFFFFF, ref)
        self._super = {ref: sup for ref, _nr, _cid, sup in fr.classes}
        self._keys()
        self._field_keys()
        self._functions()
        self._tokens = [None] * len(fr.pool)
        self._memo = {}
        self._fn = {ref for ref, _nr, _ow, _kt in fr.functions}
        self._fields = {ref for ref, _nr, _ow in fr.fields}
        self._spans = getattr(fr, "spans", None) or []
        self._span_starts = [s[0] for s in self._spans]
        self._vm_made = getattr(fr, "base_first_ref", 0) or getattr(fr, "first_ref", 0)
        self.first_ref = getattr(fr, "first_ref", 0) or 0
        self.objects = getattr(fr, "objects", None) or {}
        self._natives = {}
        self._code_ranges = None
        self.initial, self.dispatch = self._roots_tail(epoch)
        self.static_offset = None         # where the thread keeps the static table
        self.classes = frozenset()        # the class keys both builds have once
        self.fields = frozenset()         # and the field keys

    def _roots_tail(self, epoch):
        """(initial static values, dispatch table) from the end of the program's roots,
        each None where it cannot be read. The roots end on the initial field table
        (its length, then a ref per field), from 3.6 or so a second one for shared
        fields, and then the dispatch table, whose length is followed by the Code
        cluster's first ref (ProgramDeserializationRoots::ReadRoots,
        Serializer::WriteDispatchTable). The table is read both ways, with and without
        the shared fields, and believed where exactly one way lands on that ref. Each
        ref takes a byte at least, so no length is believed past what is left."""
        layout = getattr(epoch, "roots", None)
        data = getattr(self.image, "data", None)
        end = getattr(self.fr, "end_pos", 0) or 0
        if layout is None or not data or end <= 0:
            return None, None

        def refs(st):
            n = st.read_unsigned()
            if not 0 <= n <= len(data) - st.pos:
                raise JadartError("diff: a root table longer than the file")
            return tuple(st.read_ref_id() for _ in range(n))
        try:
            st = ReadStream(data, end)
            for _ in range(layout.count):
                st.read_ref_id()
            initial = refs(st)
        except JadartError:
            return None, None
        at = st.pos
        tables = []
        for shared in (False, True):
            st = ReadStream(data, at)
            try:
                if shared:
                    refs(st)
                got = self._dispatch_at(st)
            except (JadartError, ValueError, IndexError):
                got = None
            if got is not None:
                tables.append(got)
        return initial, tables[0] if len(tables) == 1 else None

    def _dispatch_at(self, st):
        from .dispatch import _decode_entries
        length = st.read_unsigned()
        first = getattr(self.fr, "code_first_ref", -1)
        # One byte says up to 63 entries again, so a length past that is no table.
        if (not 0 < length <= min(64 * (len(st.data) - st.pos), 1 << 22)
                or first is None or first < 0):
            return None
        if st.read_unsigned() != first:
            return None
        return _decode_entries(st, length, len(self.image.pcs) + 1)

    def _vm_id(self):
        """What the base objects are: the vm snapshot's bytes, or None where they are
        not known. Two builds with one vm snapshot number their base objects alike, so
        a base ref names one object in both."""
        from .disasm import open_container
        from .snapshot import VM_DATA
        from .vmstubs import VM_INSTRUCTIONS
        if self.version is None:
            return None
        try:
            box = open_container(self.src.data)
            return _digest(self.version.encode("ascii", "replace"),
                           box.symbol_bytes(VM_DATA), box.symbol_bytes(VM_INSTRUCTIONS))
        except Exception:                 # no vm snapshot, or one not exported
            return None

    # -- names ------------------------------------------------------------------------

    def _keys(self) -> None:
        """`keys[i]`: (library, class, name) for the ranges a name identifies, as
        written and without the per-build key of a private name, else None. A closure
        has a name every closure has, so it has no key."""
        fr, image = self.fr, self.image
        raw = function_name_by_pc(image, fr, raw=True)
        owner = {}
        for ref, _nr, ow, _kt in fr.functions:
            cr = image.code_ranges.get(ref)
            if cr is not None:
                at = self._class.get(fr.patch_class.get(ow, ow))
                if at is not None:
                    owner[cr.pc_offset] = at
        self.owner = owner
        self.keys = keys = [None] * self.n
        for i, pc in enumerate(self.starts):
            nm = raw.get(pc)
            if nm and not nm.startswith("<anonymous closure"):
                keys[i] = owner.get(pc, ("", "")) + (base_name(nm),)
        self.raw = raw

    def _field_keys(self) -> None:
        """`field_key`: Field ref -> (library, class, name), `static_id`: Field ref ->
        its index in the static field table, for the fields that have one, and
        `static_field` the other way, where one field has the index. A Field writes a
        Smi after its kind bits, the table index where the StaticBit is set (fields.py,
        FieldSerializationCluster::WriteFill)."""
        fr = self.fr
        self.field_key, self.static_id = {}, {}
        for ref, nr, ow in fr.fields:
            at = self._class.get(fr.patch_class.get(ow, ow))
            nm = fr.strings.get(nr)
            if at is not None and nm:
                self.field_key[ref] = at + (base_name(nm),)
        for ref, (bits, value) in fr.field_meta.items():
            if (bits >> 1) & 1:
                idx = fr.smi_values.get(value)
                if idx is not None and 0 <= idx < 4096:
                    self.static_id[ref] = idx
        out = {}
        for ref, idx in self.static_id.items():
            out[idx] = ref if idx not in out else None
        self.static_field = out

    def placed(self) -> dict:
        """range -> the dispatch table entries that hold it, as a tuple."""
        out = {}
        pcs = self.image.pcs
        for k, ci in enumerate(self.dispatch or ()):
            if ci and 0 < ci <= len(pcs):
                i = self.index.get(pcs[ci - 1])
                if i is not None:
                    out.setdefault(i, []).append(k)
        return {i: tuple(ks) for i, ks in out.items()}

    def owners(self) -> dict:
        """range -> the object its Code was made for, for the ranges no function is
        and one Code is: a type testing stub's Type, an allocation stub's Class."""
        fr, image = self.fr, self.image
        out, seen = {}, set()
        for ref, owner, ci in fr.codes:
            slot = image.first_code + ci
            if not 0 <= slot < len(image.pcs):
                continue
            i = self.index.get(image.pcs[slot])
            if i is None or i in self.dart_ranges:
                continue
            if i in seen:
                out.pop(i, None)
                continue
            seen.add(i)
            if owner is not None and owner != 1 and owner not in self._fn:
                out[i] = owner
        return out

    def _functions(self) -> None:
        """`func_range`: Function ref -> the range of its code, for the functions whose
        range no other function has; `fkey`: Function ref -> (library, class, name)."""
        fr, image = self.fr, self.image
        by_range = {}
        self.fkey = {}
        for ref, nr, ow, _kt in fr.functions:
            # By the function's code index, which holds where an obfuscated build
            # dropped the Code objects; by its Code where it has no index.
            i = self.code_of(ref)
            if i < 0:
                cr = image.code_ranges.get(ref)
                i = self.index.get(cr.pc_offset, -1) if cr is not None else -1
            if i >= 0:
                by_range.setdefault(i, []).append(ref)
            at = self._class.get(fr.patch_class.get(ow, ow))
            nm = fr.strings.get(nr)
            if at is not None and nm and not nm.startswith("<anonymous closure"):
                self.fkey[ref] = at + (base_name(nm),)
        self.func_range = {fs[0]: i for i, fs in by_range.items() if len(fs) == 1}
        self.range_func = {i: fs[0] for i, fs in by_range.items() if len(fs) == 1}
        #: The ranges some Dart function is. The rest are the VM's stubs, which reach a
        #: static by an index they are handed, from the Field it is.
        self.dart_ranges = frozenset(by_range)
        # A range is named by the one function it is; code several functions share
        # is named by none of them.
        self.keys = keys = [None] * self.n
        for i, fs in by_range.items():
            named = sorted({self.fkey[f] for f in fs if f in self.fkey})
            if named:
                keys[i] = named[0] if len(named) == 1 else tuple(named)
        # A stub the VM made is named by the root that holds it.
        epoch = getattr(self.hdr, "epoch", None)
        try:
            stubs = stub_names(image, fr, epoch) if epoch is not None else {}
        except JadartError:
            stubs = {}
        for pc, name in stubs.items():
            i = self.index.get(pc)
            if i is not None and keys[i] is None and i not in by_range:
                keys[i] = ("", "<stub>", name)

    def field_keys(self) -> dict:
        """field key -> how many fields have it."""
        out = {}
        for key in self.field_key.values():
            out[key] = out.get(key, 0) + 1
        return out

    def class_keys(self) -> dict:
        """class key -> how many classes have it."""
        out = {}
        for key in self._class.values():
            if key[1]:
                out[key] = out.get(key, 0) + 1
        return out

    def class_of_cid(self, cid):
        return self._cid.get(cid & 0xFFFFFFFF) if cid is not None else None

    def class_of_type(self, ref):
        """The class a Type ref names, or None."""
        return self.class_of_cid(self.fr.types.get(ref))

    def native_name(self, i: int):
        """The native name of range i's function, or None: a function that calls into
        the VM states it, and its pool slot states nothing."""
        got = self._natives.get(i, False)
        if got is False:
            got = None
            f = self.range_func.get(i)
            data = self.fr.func_data.get(f) if f is not None else None
            elems = (self.fr.arrays or {}).get(data) if data is not None else None
            if elems:
                got = self.fr.strings.get(elems[0])
            self._natives[i] = got
        return got

    def label(self, i: int) -> str:
        """Range `i` as a listing names it: `Class.name`, `name`, or `sub_0x...`. Both
        parts are out of the binary, so each is escaped and cut as a name."""
        pc = self.starts[i]
        nm = self.raw.get(pc)
        if not nm:
            va = va_of(self.image, pc)
            return f"sub_0x{pc if va is None else va:x}"
        cls = self.owner.get(pc, ("", ""))[1]
        # A constructor is named with its class already, and `::` is the class of
        # what has none.
        if not cls or cls == "::" or nm.startswith(cls + "."):
            return visible(nm, limit=NAME_CUT)
        return f"{visible(cls, limit=NAME_CUT)}.{visible(nm, limit=NAME_CUT)}"

    def row(self, i: int) -> dict:
        pc = self.starts[i]
        return {"pc_offset": pc, "va": va_of(self.image, pc),
                "size": self.ends[i] - pc}

    # -- what a pool slot holds -------------------------------------------------------

    def slot(self, off: int):
        """The pool index a load of `off` reads, or None where `off` is not a slot."""
        start, size, tag = _pool_shape(self.image.arch)
        idx, rem = divmod(off + tag - start, size)
        if rem or not 0 <= idx < len(self._tokens):
            return None
        return idx

    def token(self, idx: int):
        """(token, range index or -1) for pool slot `idx`: what it holds in words both
        builds share, which pairs functions and proves nothing. A slot naming a
        function is that function's range, paired later, and its token only says so."""
        got = self._tokens[idx]
        if got is None:
            kind, val = self.fr.pool[idx]
            fn = -1
            if kind == "imm":
                tok = _digest(b"I", (val & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little"))
            elif kind != "ref":
                tok = _digest(b"K", str(kind).encode())
            elif val in self._fn:
                fn = self.code_of(val)
                tok = _digest(b"F", b"code" if fn >= 0 else b"")
            else:
                tok = self._object(val, 0)
            got = self._tokens[idx] = (tok, fn)
        return got

    def code_of(self, fref: int) -> int:
        """The range a Function ref's code is, or -1. Deserializer::GetCodeByIndex:
        instructions table slot = code_index - 1, whether or not the Code object was
        kept (fields.recover_accessors)."""
        ci = self.fr.func_code_index.get(fref, 0)
        pcs = self.image.pcs
        return self.index.get(pcs[ci - 1], -1) if 0 < ci <= len(pcs) else -1

    def vm_stub(self, ref: int):
        """(its place in the release's stub list, its instructions, whether they
        stand alone: `_alone`) for a stub of the vm snapshot, or None where `ref` is
        not one that was read (vmstubs.read_stub_code)."""
        got = getattr(self, "_vm_stubs", None)
        if got is None:
            refs = getattr(self.image, "vm_stub_refs", None) or ()
            code = getattr(self.image, "vm_stubs", None) or ()
            got = self._vm_stubs = ({r: (k, code[k], _alone(code[k]))
                                     for k, r in enumerate(refs)}
                                    if refs and len(refs) == len(code) else {})
        return got.get(ref)

    def code_range(self, ref: int) -> int:
        """The range a Code ref is the code of, or -1 where `ref` is no Code."""
        got = self._code_ranges
        if got is None:
            got = self._code_ranges = {}
            pcs, first = self.image.pcs, self.image.first_code
            for cref, _owner, ci in self.fr.codes:
                if 0 <= first + ci < len(pcs):
                    i = self.index.get(pcs[first + ci])
                    if i is not None:
                        got[cref] = i
        return got.get(ref, -1)

    def slot_token(self, off: int):
        idx = self.slot(off)
        return None if idx is None else self.token(idx)

    def _class_token(self, cid) -> bytes:
        if cid is None:
            return b"?"
        key = self._class.get(self._cid.get(cid & 0xFFFFFFFF))
        if key is None or key not in self.classes:
            return b"?"
        return "\0".join(key).encode("utf-8", "surrogatepass")

    def _object(self, ref: int, depth: int) -> bytes:
        got = self._memo.get((ref, depth))
        if got is None:
            got = self._memo[(ref, depth)] = self._describe(ref, depth)
        return got

    def _describe(self, ref: int, depth: int) -> bytes:
        """One object as a token, for pairing. Read in the order held.Holdings reads
        it, so the two agree on what a ref is."""
        fr = self.fr
        if ref == 1:
            return _digest(b"null")
        if 0 < ref < self._vm_made:
            return _digest(b"V", str(ref).encode())
        s = fr.strings.get(ref)
        if s is not None:
            return _digest(b"S", s.encode("utf-8", "surrogatepass"))
        if ref in self._fn:
            return _digest(b"F")
        v = fr.smi_values.get(ref)
        if v is not None:
            return _digest(b"i", str(v).encode())
        b = getattr(fr, "doubles", {}).get(ref)
        if b is not None:
            return _digest(b"d", str(b).encode())
        inst = (getattr(fr, "instances", None) or {}).get(ref)
        if inst is not None:
            cid, bitmap, fields = inst
            head = _digest(b"O", self._class_token(cid), b"\0", str(len(fields)).encode())
            if depth >= DEPTH:
                return head
            arch = self.image.arch
            hw = arch.instance_header_words if arch is not None else 2
            parts = [head]
            for j, f in enumerate(fields):
                if (bitmap >> (hw + j)) & 1:
                    parts.append(_digest(b"w", str(f).encode()))
                else:
                    parts.append(self._object(f, depth + 1))
            return _digest(*parts)
        elems = (getattr(fr, "arrays", None) or {}).get(ref)
        if elems is not None:
            head = _digest(b"L", str(len(elems)).encode())
            if depth >= DEPTH:
                return head
            return _digest(head, *[self._object(e, depth + 1) for e in elems])
        cid = fr.types.get(ref)
        if cid is not None:
            return _digest(b"T", self._class_token(cid))
        key = self.field_key.get(ref)
        if key is not None and key in self.fields:
            return _digest(b"f", "\0".join(key).encode("utf-8", "surrogatepass"))
        i = bisect.bisect_right(self._span_starts, ref) - 1
        if i >= 0 and self._spans[i][0] <= ref < self._spans[i][1]:
            return _digest(b"C", str(self._spans[i][3]).encode())
        return _digest(b"U")

    def span_name(self, ref: int):
        i = bisect.bisect_right(self._span_starts, ref) - 1
        if i >= 0 and self._spans[i][0] <= ref < self._spans[i][1]:
            return self._spans[i][3]
        return None

    # -- the static field table -------------------------------------------------------

    def find_static_table(self, words, cands) -> None:
        """Set `static_offset`, where the thread keeps the static field table, or
        leave it None where it is not found.

        A static field lives in a table the thread points at, and code reaches it as
        `ldr xA, [x26, #T]` and then `ldr` or `str xB, [xA, #index * 8]`
        (LoadStaticField, StoreStaticField). T moves with the release (0x88 at 2.19.6,
        0x68 at 3.5.4, 0x78 at 3.12.2), so it is read off this binary: where a function
        loads a static Field object out of the pool, to hand to the stub that
        initialises it, the two instructions that read that field sit just above, and
        the index they carry is the one the Field object states. T is the one offset
        at which that holds, wanted `_STATIC_PROOF` times with no second offset; 409
        loads of the clean fixture agree on 0x78 and none on anything else."""
        slots = {}
        start, size, tag = _pool_shape(self.image.arch)
        for idx, (kind, val) in enumerate(self.fr.pool):
            if kind == "ref" and val in self.static_id:
                slots[start + idx * size - tag] = self.static_id[val]
        if not slots:
            return
        votes = {}
        seen = 0
        for i in cands:
            w = words[i]
            if (w & 0xFFC003E0) != 0xF9400360:              # ldr xN, [x27, #off]
                continue
            index = slots.get(((w >> 10) & 0xFFF) << 3)
            if index is None:
                continue
            for back in range(1, 8):
                if i - back < 1:
                    break
                a, c = words[i - back - 1], words[i - back]
                if ((a & 0xFFC003E0) == 0xF9400340 and (c & 0xFFC00000) == 0xF9400000
                        and ((c >> 5) & 31) == (a & 31)):
                    if ((c >> 10) & 0xFFF) == index:
                        t = (a >> 10) & 0xFFF
                        votes[t] = votes.get(t, 0) + 1
                        seen += 1
                    break
            if seen >= _STATIC_VOTES:
                break
        if len(votes) == 1 and seen >= _STATIC_PROOF:
            self.static_offset = next(iter(votes)) << 3

    def _static_sites(self, words, n4: int, offset):
        """((word index, table index) for every read or write of a static field, word
        indexes that read the table and are not read here). With no table offset known,
        every `ldr xA, [x26, #imm]` that a load or store off xA follows is one of the
        second kind: it may be the table, and nothing says which field it reads."""
        sites, odd = [], []
        text = memoryview(self.image.text)[:n4 * 4]
        for m in re.finditer(b"\xf9", bytes(text[3::4])):
            i = m.start()
            w = words[i]
            if (w & 0xFFC003E0) != 0xF9400340:              # ldr xA, [x26, #imm]
                continue
            nxt = words[i + 1] if i + 1 < n4 else 0
            base = (nxt >> 5) & 31 == (w & 31)
            if offset is None:
                if base and _mem(nxt) is not None:
                    odd.append(i)
                continue
            if ((w >> 10) & 0xFFF) << 3 != offset:
                continue
            if (nxt & 0xFF800000) == 0xF9000000 and base:   # ldr or str x, [xA, #imm]
                sites.append((i + 1, (nxt >> 10) & 0xFFF))
            else:
                odd.append(i)
        return sites, odd

    # -- the code ---------------------------------------------------------------------

    def words(self):
        text = self.image.text
        n4 = len(text) // 4
        words = array("I")
        words.frombytes(bytes(memoryview(text)[:n4 * 4]))
        if sys.byteorder != "little":
            words.byteswap()
        return words, n4, _candidates(text, n4)

    def shapes(self, words, n4, cands, table) -> None:
        """Read every range off its raw words into `code`, `loose` and its operands.

        `code[i]` is a digest of range i with what moves taken out: the words, with the
        displacement of every branch that leaves the range, the offset of every pool
        access and the index of every static field cleared, where each of those sits,
        and for each branch out the offset into the function it lands in. Where it
        sits is in the digest because a cleared word can read as a whole one: `b .`
        is the word a branch out of the function clears to (#445). `ops(i)` is what
        was taken out, in
        order, as (kind, value, word): the range a branch lands in, the pool index, the
        static table index. `loose[i]` is `code[i]` with a token of what each pool slot
        and named static field holds, which pairs functions and proves nothing.
        `odd[i]` says which operands range i uses in a way not read here. `refs(i)` is
        the range each leaving branch lands in and each function a slot names."""
        text = self.image.text
        static, odd_static = self._static_sites(words, n4, table)
        named = {}
        for ref, idx in self.static_id.items():
            key = self.field_key.get(ref)
            if key is not None and key in self.fields:
                named[idx] = None if idx in named else _digest(
                    b"f", "\0".join(key).encode("utf-8", "surrogatepass"))
        sp, ns = 0, len(static)
        op_, oq = 0, len(odd_static)
        starts, ends = self.starts, self.ends
        find = bisect.bisect_right
        slot, token, pool = self.slot, self.token, self.fr.pool
        code, loose = [], []
        odd = bytearray(self.n)
        at, xr = array("I", [0]), array("i")
        oat, ok, ov, ow = array("I", [0]), bytearray(), array("i"), array("I")
        xb, xat = bytearray(), array("I", [0])
        stray = _strays(text, n4)
        sk, nk = 0, len(stray)
        reloads, reloaders = set(), []
        k, nc = 0, len(cands)
        blake = hashlib.blake2b
        view = memoryview(words).cast("B")
        try:
            for ri in range(self.n):
                pc, end = starts[ri], ends[ri]
                if pc & 3 or end - pc < 4:
                    # Not a run of words: compared byte for byte, references and all,
                    # and nothing of it can be proven.
                    raw = _digest(b"raw", text[pc:end])
                    code.append(raw)
                    loose.append(raw)
                    odd[ri] = _ODD_POOL | _ODD_CALL | _ODD_STATIC
                    at.append(len(xr))
                    oat.append(len(ok))
                    xat.append(len(xb))
                    continue
                lo, hi = pc >> 2, end >> 2
                while k < nc and cands[k] < lo:
                    k += 1
                extra, toks = bytearray(), bytearray()
                while sk < nk and stray[sk] < lo:
                    sk += 1
                while sk < nk and stray[sk] < hi:
                    i = stray[sk]
                    sk += 1
                    w = words[i]
                    # The pool pointer loaded again and untagged, the two words the
                    # assembler writes after a call out (LoadPoolPointer), is x27
                    # still. Any other word that writes x27 or copies it is not.
                    if (w & 0xFFC003FF) == _RELOAD:
                        if i + 1 < hi and words[i + 1] == _UNTAG:
                            reloads.add((w >> 10) & 0xFFF)
                            if not reloaders or reloaders[-1] != ri:
                                reloaders.append(ri)
                            continue
                    elif (w == _UNTAG and i > lo
                          and (words[i - 1] & 0xFFC003FF) == _RELOAD):
                        continue
                    if _stray(w):
                        odd[ri] |= _ODD_POOL
                while op_ < oq and odd_static[op_] < lo:
                    op_ += 1
                if op_ < oq and odd_static[op_] < hi:
                    odd[ri] |= _ODD_STATIC
                while sp < ns and static[sp][0] < lo:
                    sp += 1
                while sp < ns and static[sp][0] < hi:
                    i, idx = static[sp]
                    sp += 1
                    if i - 1 < lo:
                        odd[ri] |= _ODD_STATIC   # the pair straddles two ranges
                        continue
                    words[i] &= 0xFFC003FF
                    extra += b"\x03" + (i - lo).to_bytes(4, "little")
                    toks += named.get(idx) or b"\x03"
                    ok.append(_STATIC)
                    ov.append(idx)
                    ow.append(i - lo)
                while k < nc:
                    i = cands[k]
                    if i >= hi:
                        break
                    k += 1
                    w = words[i]
                    if (w & 0x7C000000) == 0x14000000:              # b, bl
                        d = w & 0x03FFFFFF
                        tb = (i + (d - 0x04000000 if d & 0x02000000 else d)) << 2
                        keep = 0xFC000000
                    elif ((w & 0xFF000010) == 0x54000000            # b.cond
                          or (w & 0x7E000000) == 0x34000000):       # cbz, cbnz
                        d = (w >> 5) & 0x7FFFF
                        tb = (i + (d - 0x80000 if d & 0x40000 else d)) << 2
                        keep = 0xFF00001F
                    elif (w & 0x7E000000) == 0x36000000:            # tbz, tbnz
                        d = (w >> 5) & 0x3FFF
                        tb = (i + (d - 0x4000 if d & 0x2000 else d)) << 2
                        keep = 0xFFF8001F
                    elif (w & 0x9F000000) == 0x10000000:            # adr
                        d = ((w >> 5) & 0x7FFFF) << 2 | (w >> 29) & 3
                        tb = (i << 2) + (d - 0x200000 if d & 0x100000 else d)
                        keep = 0x9F00001F
                    elif ((w >> 5) & 31) == _PP:
                        if (w & 0xFFC00000) == 0xF9400000:
                            # ldr xN, [x27, #off], two in three of them: _pool_site's
                            # answer for it, without the call.
                            idx = slot(((w >> 10) & 0xFFF) << 3)
                            if idx is None:
                                odd[ri] |= _ODD_POOL
                                continue
                            words[i] = w & 0xFFC003FF
                            got = (idx,)
                        else:
                            got = self._pool_site(words, i, hi, w, slot)
                            if got is None:
                                odd[ri] |= _ODD_POOL
                                continue
                            if not got:
                                continue          # not an access: Rn is not a base
                        for idx in got:
                            extra += b"\x02" + (i - lo).to_bytes(4, "little")
                            tok, fn = token(idx)
                            toks += tok
                            if fn >= 0:
                                xr.append(fn)
                            ok.append(_SLOT)
                            ov.append(idx)
                            ow.append(i - lo)
                        continue
                    else:
                        continue
                    if pc <= tb < end:
                        continue                  # inside the function: relative
                    j = find(starts, tb) - 1
                    if j < 0 or tb >= ends[j]:
                        odd[ri] |= _ODD_CALL      # lands in no function: left as it is
                        continue
                    words[i] = w & keep
                    xr.append(j)
                    extra += (b"\x01" + (i - lo).to_bytes(4, "little")
                              + (tb - starts[j]).to_bytes(4, "little"))
                    ok.append(_CALL)
                    ov.append(j)
                    ow.append(i - lo)
                h = blake(view[lo << 2:hi << 2], digest_size=_DIGEST)
                h.update(extra)
                if end & 3:
                    h.update(text[hi << 2:end])
                c = h.digest()
                code.append(c)
                loose.append(_digest(c, toks) if toks else c)
                at.append(len(xr))
                oat.append(len(ok))
                xb += extra
                xat.append(len(xb))
        finally:
            view.release()
        if len(reloads) > 1:
            # One thread slot holds the pool. Two offsets it is loaded from, and at
            # most one of them is that slot: which is not read here.
            for ri in reloaders:
                odd[ri] |= _ODD_POOL
        self.code, self.loose, self.odd = code, loose, odd
        self._norm, self._xb, self._xat = words, xb, xat
        self._at, self._xr = at, xr
        self._oat, self._ok, self._ov, self._ow = oat, ok, ov, ow
        del pool

    @staticmethod
    def _pool_site(words, i, hi, w, slot):
        """The pool indexes the access at word `i` reads, its offsets cleared: `ldr`,
        `str` or `ldp` off x27, or `add xD, x27, #imm`, one more `add xD, xD, #imm` or
        none, and then a load, store or pair off xD, the three shapes the Dart
        assembler writes for a slot (LoadWordFromPoolIndex,
        LoadDoubleWordFromPoolIndex). () where the word does not use x27 as a base,
        None where it does and names no slot: nothing is cleared then, and nothing of
        it can be proven."""
        first = second = None
        m = _mem(w)
        if m is not None:
            off, at = m[0], i
        else:
            fb = _word_add_pp(w)
            if fb is None:
                # Rn is x27 in a word with no base register: an immediate or a
                # register field that happens to read 27. `sub x27, x27, #1` is the
                # pool pointer untagged again after a call out (LoadPoolPointer),
                # which `shapes` reads with the load above it.
                return () if _not_a_base(w) or w == _UNTAG else None
            if fb[0] == _PP:
                return None
            rd, total = fb
            at = i + 1
            if at < hi:
                v = words[at]
                if (v & 0xFF8003FF) == (0x91000000 | rd << 5 | rd):
                    imm = (v >> 10) & 0xFFF
                    total += imm << 12 if v & 0x00400000 else imm
                    second, at = at, at + 1
            if at >= hi or ((words[at] >> 5) & 31) != rd:
                return None
            m = _mem(words[at])
            if m is None:
                return None
            first, off = i, total + m[0]
        got = slot(off)
        other = slot(off + m[2]) if m[2] and got is not None else None
        if got is None or (m[2] and other is None):
            return None
        if first is not None:
            words[first] &= ~_FAR_MASK & 0xFFFFFFFF
            if second is not None:
                words[second] &= ~_FAR_MASK & 0xFFFFFFFF
        words[at] &= ~m[1] & 0xFFFFFFFF
        return (got, other) if other is not None else (got,)

    def same_code(self, i: int, other, j: int) -> bool:
        """Whether range i is range j of `other` word for word, with what moves taken
        out and where each was taken out: what two equal `code` digests say, read off
        the words themselves, so that `unchanged` rests on no digest (#445)."""
        a, b, c, d = self.starts[i], self.ends[i], other.starts[j], other.ends[j]
        raw = bool(a & 3 or b - a < 4)
        if b - a != d - c or raw != bool(c & 3 or d - c < 4):
            return False
        text, theirs = self.image.text, other.image.text
        if raw:
            return bytes(text[a:b]) == bytes(theirs[c:d])
        if self._norm[a >> 2:b >> 2] != other._norm[c >> 2:d >> 2]:
            return False
        if b & 3 and bytes(text[b & ~3:b]) != bytes(theirs[d & ~3:d]):
            return False
        return (self._xb[self._xat[i]:self._xat[i + 1]]
                == other._xb[other._xat[j]:other._xat[j + 1]])

    def table_ranges(self) -> list:
        """The range each dispatch table entry holds: None for an empty entry, -1
        for one that names no range."""
        pcs, index = self.image.pcs, self.index
        return [None if not ci else index.get(pcs[ci - 1], -1) if 0 < ci <= len(pcs)
                else -1 for ci in self.dispatch or ()]

    def users(self) -> dict:
        """pool index -> [(range, k)]: each site that loads the slot, as the range and
        which of its pool operands it is."""
        got = getattr(self, "_users", None)
        if got is None:
            got = self._users = {}
            for i in range(self.n):
                k = 0
                for kind, val, _w in self.ops(i):
                    if kind == _SLOT:
                        got.setdefault(val, []).append((i, k))
                        k += 1
        return got

    def refs(self, i: int):
        return self._xr[self._at[i]:self._at[i + 1]]

    def ops(self, i: int):
        a, b = self._oat[i], self._oat[i + 1]
        return zip(self._ok[a:b], self._ov[a:b], self._ow[a:b])

    def deepen(self) -> None:
        """`deep[i]`: `loose[i]` and, ROUNDS levels down, the same of everything it
        refers to. Two ranges with one `deep` are the same code calling the same code:
        nothing tells them apart but where they sit."""
        deep = self.loose
        at, xr = self._at, self._xr
        for _ in range(ROUNDS):
            nxt = []
            for i in range(self.n):
                a, b = at[i], at[i + 1]
                nxt.append(deep[i] if a == b else
                           _digest(self.loose[i], *[deep[x] for x in xr[a:b]]))
            deep = nxt
        self.deep = deep


# ---------------------------------------------------------------------------
# Matching
# ---------------------------------------------------------------------------

def _once(keys) -> dict:
    """key -> index, for the keys exactly one index has."""
    out = {}
    for i, key in enumerate(keys):
        if key is not None:
            out[key] = i if key not in out else -1
    return {k: i for k, i in out.items() if i >= 0}


def _counted(hashes) -> dict:
    out = {}
    for h in hashes:
        out[h] = out.get(h, 0) + 1
    return out


class _Unproven(Exception):
    """A proof ran past its bound."""


class Diff:
    """Two builds matched and compared. Everything is by range index: `pair_old[i]` is
    the index in NEW of OLD's range i, or -1, and `by[i]` how the pair was made."""

    def __init__(self, old: Side, new: Side, identical: bool = False):
        self.old, self.new = old, new
        self.named = not (old.obfuscated or new.obfuscated)
        self._total, self.proof_spent = _PROOF_TOTAL, False
        self.identical = identical
        self._proving = False             # pairing first: see _DERIVED
        if identical:
            # The same bytes: every function is itself, which needs no matching and
            # is the one comparison where nothing at all is left to show.
            self.names = self.named
            self.pair_old = array("i", range(old.n))
            self.pair_new = array("i", range(new.n))
            self.by = bytearray([BYTES]) * old.n
            self.unchanged = list(range(old.n))
            self.changed, self.undecided, self.by_position = [], [], []
            self.groups, self.removed, self.added = [], [], []
            self.table = None
            self.seconds = {"shape": 0.0, "match": 0.0, "prove": 0.0}
            return
        ca, cb = old.class_keys(), new.class_keys()
        if self.named:
            both = frozenset(k for k, n in ca.items() if n == 1 and cb.get(k) == 1)
            old.classes = new.classes = both
            fa, fb = old.field_keys(), new.field_keys()
            old.fields = new.fields = frozenset(
                k for k, n in fa.items() if n == 1 and fb.get(k) == 1)
        clock = time.perf_counter
        t0 = clock()
        got = []
        for side in (old, new):
            words, n4, cands = side.words()
            side.find_static_table(words, cands)
            got.append((words, n4, cands))
        # One release keeps the table at one offset: where one side's was not found,
        # the other's is used.
        if old.dart == new.dart and old.dart != "?":
            table = old.static_offset or new.static_offset
        else:
            table = None
        for side, (words, n4, cands) in zip((old, new), got):
            side.shapes(words, n4, cands, side.static_offset or table)
        del got
        self.table = table
        t1 = clock()
        for side in (old, new):
            side.deepen()
        self.pair_old = array("i", [-1]) * old.n
        self.pair_new = array("i", [-1]) * new.n
        self.by = bytearray(old.n)
        self._match()
        self._classes()
        self._fields()
        self._forget()
        self._by_owner()
        self._by_dispatch()
        # What the stubs and the table pinned pins what they call.
        for _ in range(MATCH_ROUNDS):
            if not self._by_site():
                break
        self._forget()
        self._lookalikes()
        t2 = clock()
        self._statics()
        self._verdicts()
        #: Seconds spent reading the code, pairing it and proving the pairs, for
        #: whoever measures.
        self.seconds = {"shape": t1 - t0, "match": t2 - t1, "prove": clock() - t2}

    def _pair(self, i: int, j: int, how: int) -> None:
        self.pair_old[i], self.pair_new[j], self.by[i] = j, i, how

    def _contradicts(self, i: int, j: int) -> bool:
        """Whether the names of the two say they are two functions."""
        a, b = self.old.keys[i], self.new.keys[j]
        return self.names and a is not None and b is not None and a != b

    def _match(self) -> None:
        old, new = self.old, self.new
        # Code that one function of each build has and no other: certain, whatever
        # the names say, so it says whether the names can be trusted.
        uniq = self._unique(old.deep, new.deep)
        if self.named:
            self.names = True
        elif old.obfuscated and new.obfuscated:
            # Two obfuscated builds name alike only where they were renamed alike,
            # which is so when every function their code pins has one name in both.
            agree = differ = 0
            for i, j in uniq:
                a, b = old.keys[i], new.keys[j]
                if a is not None and b is not None:
                    agree += a == b
                    differ += a != b
            self.names = differ == 0 and agree > 0
        else:
            self.names = False
        # 1. By name: a qualified name each build has once. Where one build kept its
        # names and the other did not, a name the two share is believed where the code
        # is the same as well.
        theirs = _once(new.keys)
        for key, i in _once(old.keys).items():
            j = theirs.get(key)
            if j is not None and (self.names or old.code[i] == new.code[j]):
                self._pair(i, j, NAME)
        # A name more than one function has, with code no other function of that
        # name has: the name says which few, the code which one of them.
        if self.names:
            mine = _once_map({i: (k, old.code[i]) for i, k in enumerate(old.keys)
                          if k is not None and self.pair_old[i] < 0})
            theirs = _once_map({j: (k, new.code[j]) for j, k in enumerate(new.keys)
                            if k is not None and self.pair_new[j] < 0})
            for key, i in mine.items():
                j = theirs.get(key)
                if j is not None:
                    self._pair(i, j, NAME)
        # 2. By code that no other function of either build has.
        for hashes in ((old.deep, new.deep), (old.loose, new.loose)):
            for i, j in (uniq if hashes[0] is old.deep else self._unique(*hashes)):
                if (self.pair_old[i] < 0 and self.pair_new[j] < 0
                        and old.ends[i] - old.starts[i] >= MIN_WORDS * 4
                        and not self._contradicts(i, j)
                        and old.same_code(i, new, j)):
                    self._pair(i, j, SHAPE)
        # 3. By call site, until it finds no more.
        for _ in range(MATCH_ROUNDS):
            if not self._by_site():
                break

    @staticmethod
    def _unique(ha, hb) -> list:
        """(i, j) for each hash exactly one range of each build has."""
        mine, yours = _once(ha), _once(hb)
        return [(i, yours[h]) for h, i in mine.items() if h in yours]

    def _sites(self, i: int, j: int):
        """(x, y) for each operand of the pair (i, j) that names a range: a branch out,
        a pool slot holding a function or a closure of one. The two have the same code,
        so their operands line up."""
        old, new = self.old, self.new
        for (ka, va, _wa), (kb, vb, _wb) in zip(old.ops(i), new.ops(j)):
            if ka == _CALL:
                yield va, vb
            elif ka == _SLOT:
                x, y = old.token(va)[1], new.token(vb)[1]
                if x < 0 or y < 0:
                    x, y = self._closure_range(old, va), self._closure_range(new, vb)
                if x >= 0 and y >= 0:
                    yield x, y

    @staticmethod
    def _closure_range(side, idx: int) -> int:
        kind, val = side.fr.pool[idx]
        if kind != "ref":
            return -1
        got = side.objects.get(val) if val >= side.first_ref else None
        if got is None or got[0] != "ClosureCid" or len(got[2]) < 4:
            return -1
        return side.code_of(got[2][3]) if got[2][3] in side._fn else -1

    def _by_site(self) -> int:
        """Pair what two paired ranges with the same code refer to at the same site,
        where the two have the same code too.

        The site is evidence only where every site that mentions either range agrees,
        so a range proposed with two partners gets none. A callee whose code differs
        from its partner's is not paired from a site: the call may as well have been
        moved to another function, and the caller is then what changed."""
        old, new = self.old, self.new
        po, pn = self.pair_old, self.pair_new
        fwd, back = {}, {}
        for i in range(old.n):
            j = po[i]
            if j < 0 or old.code[i] != new.code[j]:
                continue
            for x, y in self._sites(i, j):
                if po[x] < 0 or pn[y] < 0:
                    was = fwd.get(x)
                    fwd[x] = y if was is None or was == y else -1
                    was = back.get(y)
                    back[y] = x if was is None or was == x else -1
        made = 0
        for x, y in fwd.items():
            if y < 0 or back.get(y) != x or po[x] >= 0 or pn[y] >= 0:
                continue
            if old.code[x] != new.code[y] or self._contradicts(x, y):
                continue
            self._pair(x, y, SITE)
            made += 1
        return made

    def _forget(self) -> None:
        """Drop what the proofs remembered: a pair made since may prove more."""
        self._slots, self._objs, self._odeps, self._open = {}, {}, {}, set()
        self._fkeys = self._libs = None
        # What the proofs leaned on goes with them: see _lean.
        self._nodes, self._node_of, self._nplaces, self._npairs = [], {}, [], []
        self._site_nodes = set()
        self._site_ids, self._site_deps, self._firsts = ({}, {}, {}), {}, {}

    def _by_owner(self) -> None:
        """Pair code no function is, a stub the VM made for one type or class, by
        what it was made for: two ranges with the same code whose owners are proven
        the same object, where no other range left of either build has an owner
        proven the same. A function's own code is paired by the function."""
        old, new = self.old, self.new
        mine, yours = old.owners(), new.owners()
        left = {}
        for j, ow in yours.items():
            if self.pair_new[j] < 0:
                left.setdefault(new.code[j], []).append((j, ow))
        hits = {}
        for i, ow in mine.items():
            if self.pair_old[i] >= 0:
                continue
            group = left.get(old.code[i], ())
            if len(group) > _OWNER_GROUP:
                continue                    # each stub against each: bounded (#445)
            found = [j for j, ob in group if self.obj_eq(ow, ob)[0] == _SAME]
            hits[i] = found[0] if len(found) == 1 else -1
        taken = {}
        for i, j in hits.items():
            if j >= 0:
                taken[j] = taken.get(j, 0) + 1
        for i, j in hits.items():
            if j >= 0 and taken[j] == 1:
                self._pair(i, j, OWNER)

    def _by_dispatch(self) -> None:
        """Pair code only the dispatch table reaches by where the table holds it.

        A table entry is a class and a selector, and the table is laid out by both
        builds' own numbering, so a place in one is a place in the other only where
        the two tables agree with every pair already made: every paired range the
        table holds sits at exactly the same entries in both. Then two unpaired ranges
        with the same code at the same entries are paired; a single pair that sits
        elsewhere and the table says nothing."""
        old, new = self.old, self.new
        ta, tb = old.dispatch, new.dispatch
        if ta is None or tb is None or len(ta) != len(tb):
            return
        pa, pb = old.placed(), new.placed()
        agree = 0
        for i, at in pa.items():
            j = self.pair_old[i]
            if j >= 0:
                if pb.get(j) != at:
                    return
                agree += 1
        for j in pb:
            if self.pair_new[j] >= 0 and self.pair_new[j] not in pa:
                return
        if not agree:
            return
        theirs = {at: j for j, at in pb.items() if self.pair_new[j] < 0}
        for i, at in pa.items():
            j = theirs.get(at)
            if (j is not None and self.pair_old[i] < 0 and self.pair_new[j] < 0
                    and old.code[i] == new.code[j] and not self._contradicts(i, j)):
                self._pair(i, j, SLOT)

    def _lookalikes(self) -> None:
        """What is left unpaired, by its code: a code both builds have left is a
        look-alike group, the same code on both sides with nothing to say which is
        which; the rest is removed and added."""
        old, new = self.old, self.new
        left_a, left_b = {}, {}
        for i in range(old.n):
            if self.pair_old[i] < 0:
                left_a.setdefault(old.code[i], []).append(i)
        for j in range(new.n):
            if self.pair_new[j] < 0:
                left_b.setdefault(new.code[j], []).append(j)
        self.groups = [(mine, left_b[h]) for h, mine in left_a.items() if h in left_b]
        self.removed = [i for h, mine in left_a.items() if h not in left_b for i in mine]
        self.added = [j for h, yours in left_b.items() if h not in left_a
                      for j in yours]
        self.removed.sort()
        self.added.sort()

    # -- what a pair has to agree on --------------------------------------------------

    def _classes(self) -> None:
        """`cmap`: OLD's class ref -> NEW's. By a name each build has once where names
        are comparable; by class id where both are one Dart release and the id is the
        VM's own; by the owners of paired functions, where every pair agrees; and from
        each pair, its superclasses."""
        old, new = self.old, self.new
        cmap, back, cplace = {}, {}, {}

        def put(a, b, place=()):
            if a is None or b is None or a in cmap or b in back:
                return False
            # Where names are comparable no rule below pairs two classes whose names
            # differ: a rule that reads where a class sits is not heard over its name.
            if self.names and old._class.get(a) != new._class.get(b):
                return False
            cmap[a], back[b] = b, a
            if place:
                cplace[a] = place       # a place, not a proof: said with the result
            return True
        if self.names:
            theirs = _once_map({r: k for r, k in new._class.items() if k[1]})
            mine = _once_map({r: k for r, k in old._class.items() if k[1]})
            for key, a in mine.items():
                put(a, theirs.get(key))
        if old.version and old.version == new.version:
            for cid, a in old._cid.items():
                if cid < old.predefined:
                    put(a, new._cid.get(cid))
        owner_a = {f: old.fr.patch_class.get(ow, ow)
                   for f, _n, ow, _k in old.fr.functions}
        owner_b = {f: new.fr.patch_class.get(ow, ow)
                   for f, _n, ow, _k in new.fr.functions}
        fwd, rev = {}, {}
        for i in range(old.n):
            j = self.pair_old[i]
            if j < 0 or self.by[i] not in _PINNED:
                continue                    # a pair made by where it sits pins no class
            fa, fb = old.range_func.get(i), new.range_func.get(j)
            if fa is None or fb is None:
                continue
            a, b = owner_a.get(fa), owner_b.get(fb)
            if a not in old._class or b not in new._class:
                continue
            fwd.setdefault(a, set()).add(b)
            rev.setdefault(b, set()).add(a)
        for a, bs in fwd.items():
            if len(bs) == 1:
                b = next(iter(bs))
                if rev[b] == {a}:
                    put(a, b)
        todo = list(cmap.items())
        while todo:
            a, b = todo.pop()
            sa = old.class_of_type(old._super.get(a))
            sb = new.class_of_type(new._super.get(b))
            if put(sa, sb, _resting(_BY_SUPER, cplace.get(a, ()))):
                todo.append((sa, sb))
        # Two builds of one program number their classes alike: a class that went
        # leaves a hole and one that came takes a new id, and one added in front of
        # others moves them all. Where every class pinned above has one id in both,
        # the ids are believed for the rest; one class pinned to another id and they
        # are not.
        ca = {cid: r for cid, r in old._cid.items()}
        cb = {cid: r for cid, r in new._cid.items()}
        cid_a = {r: c for c, r in ca.items()}
        cid_b = {r: c for c, r in cb.items()}
        same = bool(old.version) and old.version == new.version
        agree = 0
        for a, b in cmap.items():
            if a in cid_a and b in cid_b:
                if cid_a[a] != cid_b[b]:
                    same = False
                    break
                agree += cid_a[a] >= old.predefined
        self.cids_agree = bool(same and agree)
        if self.cids_agree:
            for cid, a in ca.items():
                put(a, cb.get(cid), (_BY_CID,))
        self.cmap, self.cplace = cmap, cplace

    def _fields(self) -> None:
        """`fmap`: OLD's Field ref -> NEW's. By a name each build has once where names
        are comparable; by the paired functions that access it (an implicit getter,
        setter or initializer names its field); by its place in a paired class's
        fields where the two classes have as many and the two fields the same kind."""
        old, new = self.old, self.new
        fmap, back, fplace = {}, {}, {}
        cplace = self.cplace

        def put(a, b, place=()):
            if a is None or b is None or a in fmap or b in back:
                return
            # As for a class: where names are comparable, two names are two fields.
            if self.names and old.field_key.get(a) != new.field_key.get(b):
                return
            fmap[a], back[b] = b, a
            if place:
                fplace[a] = place
        if self.names:
            theirs = _once_map(new.field_key)
            for key, a in _once_map(old.field_key).items():
                put(a, theirs.get(key))
        fwd, rev = {}, {}
        for i in range(old.n):
            j = self.pair_old[i]
            if j < 0 or self.by[i] not in _PINNED:
                continue
            fa, fb = old.range_func.get(i), new.range_func.get(j)
            if fa is None or fb is None:
                continue
            a, b = old.fr.func_data.get(fa), new.fr.func_data.get(fb)
            if a in old._fields and b in new._fields:
                fwd.setdefault(a, set()).add(b)
                rev.setdefault(b, set()).add(a)
        for a, bs in fwd.items():
            if len(bs) == 1:
                b = next(iter(bs))
                if rev[b] == {a}:
                    put(a, b)
        ma, mb = old.fr.field_meta, new.fr.field_meta
        # A field is named once in its class: where the two classes are paired and
        # the name is the same text, of one field of each, so is the field. An
        # obfuscated build renames its fields, and then only the ones it kept.
        def in_class(side):
            out = {}
            for ref, nr, ow in side.fr.fields:
                key = (side.fr.patch_class.get(ow, ow), side.fr.strings.get(nr))
                out[key] = ref if key not in out else None
            return out
        here, there = in_class(old), in_class(new)
        # An instance field is a slot of its class's objects: the field a paired
        # class keeps at the same offset, of the same kind, is the same field. A
        # Field writes the offset where its StaticBit is clear.
        def by_slot(side):
            out = {}
            for ref, _nr, ow in side.fr.fields:
                bits, value = side.fr.field_meta.get(ref, (None, None))
                at = side.fr.smi_values.get(value)
                if bits is None or (bits >> 1) & 1 or at is None:
                    continue
                key = (side.fr.patch_class.get(ow, ow), at, bits)
                out[key] = ref if key not in out else None
            return out
        slots_b = by_slot(new)
        for (cls, at, bits), a in by_slot(old).items():
            other = self.cmap.get(cls)
            b = slots_b.get((other, at, bits)) if other is not None else None
            if a is not None and b is not None:
                put(a, b, _resting(_BY_OFFSET, cplace.get(cls, ())))
        for (cls, nm), a in here.items():
            other = self.cmap.get(cls)
            b = there.get((other, nm)) if other is not None and nm else None
            if (a is not None and b is not None
                    and ma.get(a, (None,))[0] == mb.get(b, (0,))[0]):
                put(a, b, cplace.get(cls, ()))
        arrays_a, arrays_b = old.fr.arrays or {}, new.fr.arrays or {}
        for ca, cb in self.cmap.items():
            xs = arrays_a.get(old.fr.class_fields.get(ca))
            ys = arrays_b.get(new.fr.class_fields.get(cb))
            if not xs or not ys or len(xs) != len(ys):
                continue
            for x, y in zip(xs, ys):
                if (x in old._fields and y in new._fields and x not in fmap
                        and y not in back
                        and ma.get(x, (None,))[0] == mb.get(y, (0,))[0]):
                    put(x, y, _resting(_BY_ORDER, cplace.get(ca, ())))
        self.fmap, self.fplace = fmap, fplace

    def _statics(self) -> None:
        """`smap`: OLD's static field index -> NEW's, for the indexes shown to be one
        field. Where both builds kept the Field, it is the Field's match. Where neither
        did (an AOT build keeps a static's Field only where something else needs it), a
        static is storage only the code that reads it can see: it is one field where
        every read of it in either build sits at the same place of two paired
        functions with the same code, reading the other, and the two start with the
        same value. A read in code that is unpaired, or paired with other code, or a
        read the scan could not place, and nothing is shown."""
        old, new = self.old, self.new
        smap, splace = {}, {}
        for a, fa in old.static_field.items():
            fb = self.fmap.get(fa) if fa is not None else None
            b = new.static_id.get(fb) if fb is not None else None
            if b is not None:
                smap[a] = b
                if fa in self.fplace:
                    splace[a] = self.fplace[fa]
        self.smap, self.splace = smap, splace
        if (old.initial is None or new.initial is None
                or any(old.odd[i] & _ODD_STATIC for i in old.dart_ranges)
                or any(new.odd[i] & _ODD_STATIC for i in new.dart_ranges)):
            return
        kept_a = set(old.static_id.values())
        kept_b = set(new.static_id.values())
        fwd, back = {}, {}

        def vote(votes, x, y):
            was = votes.get(x)
            votes[x] = y if was is None or was == y else -1
        for side, other, pairs, votes in ((old, new, self.pair_old, fwd),
                                          (new, old, self.pair_new, back)):
            for i in range(side.n):
                ops = [(k, v) for k, v, _w in side.ops(i) if k == _STATIC]
                if not ops:
                    continue
                j = pairs[i]
                same = j >= 0 and side.code[i] == other.code[j]
                theirs = ([v for k, v, _w in other.ops(j) if k == _STATIC]
                          if same else None)
                for n, (_k, v) in enumerate(ops):
                    vote(votes, v, theirs[n] if theirs is not None else -1)
        taken = set(smap.values())
        owner_a = {ref: old.fr.patch_class.get(ow, ow) for ref, _nr, ow in old.fr.fields}
        owner_b = {ref: new.fr.patch_class.get(ow, ow) for ref, _nr, ow in new.fr.fields}
        backf = {b: a for a, b in self.fmap.items()}
        made = []
        for a, b in fwd.items():
            if (b < 0 or back.get(b) != a or a in smap or b in taken
                    or not a < len(old.initial) or not b < len(new.initial)):
                continue
            if (a in kept_a) != (b in kept_b):
                continue
            place = ()
            if a in kept_a:
                # Both kept the Field, and nothing above paired them: the same field
                # where it belongs to paired classes, is of one kind, and neither
                # Field is paired with another.
                fa, fb = old.static_field.get(a), new.static_field.get(b)
                if (fa is None or fb is None or fa in self.fmap or fb in backf
                        or self.cmap.get(owner_a.get(fa)) != owner_b.get(fb)
                        or old.fr.field_meta.get(fa, (None,))[0]
                        != new.fr.field_meta.get(fb, (0,))[0]):
                    continue
                place = self.cplace.get(owner_a.get(fa), ())
            got, deps = self.obj_eq(old.initial[a], new.initial[b])
            if got == _SAME and not self._leans_on_pairs(deps):
                made.append((a, b, tuple(sorted(set(place) | self._places_of(deps)))))
        for a, b, place in made:
            smap[a] = b
            if place:
                splace[a] = place
            fa, fb = old.static_field.get(a), new.static_field.get(b)
            if fa is not None and fb is not None:
                self.fmap[fa] = fb
                if place:
                    self.fplace[fa] = place
        self._forget()

    # -- the proof --------------------------------------------------------------------

    def _range_eq(self, x: int, y: int):
        """(whether OLD's range x is NEW's range y, the pair that has to hold or -1).

        The same where the two are a pair. A pair a name or its own code pins is the
        same function whatever else is so. One made from a call site, an owner or a
        table entry says only where the two sit, so it stands for nothing until the
        pair itself is shown unchanged: it is handed back as what the answer depends
        on (`_verdicts`). Different where either is pinned to another function, and
        not known where nothing pins either."""
        po, pn, by = self.pair_old, self.pair_new, self.by
        if po[x] == y:
            return _SAME, (-1 if by[x] in _PINNED else x)
        if (po[x] >= 0 and by[x] in _PINNED) or (pn[y] >= 0 and by[pn[y]] in _PINNED):
            return _DIFF, -1
        return _UNKNOWN, -1

    def _fkey_once(self, key) -> bool:
        if self._fkeys is None:
            self._fkeys = (_counted(self.old.fkey.values()),
                           _counted(self.new.fkey.values()))
        return self._fkeys[0].get(key) == 1 and self._fkeys[1].get(key) == 1

    def _class_eq(self, a, b) -> int:
        old, new = self.old, self.new
        if a not in old._class or b not in new._class:
            return _UNKNOWN
        if self.cmap.get(a) == b:
            self._deps.update(self.cplace.get(a, ()))
            return _SAME
        # Two names are two classes where names are comparable. One name on several
        # classes says nothing.
        return _DIFF if self.names and old._class[a] != new._class[b] else _UNKNOWN

    def _field_eq(self, a, b) -> int:
        old, new = self.old, self.new
        if self.fmap.get(a) == b:
            self._deps.update(self.fplace.get(a, ()))
            return _SAME
        ka, kb = old.field_key.get(a), new.field_key.get(b)
        if self.names and ka is not None and kb is not None and ka != kb:
            return _DIFF
        return _UNKNOWN

    def _cid_eq(self, a, b) -> int:
        old, new = self.old, self.new
        if a is None or b is None:
            return _UNKNOWN
        a, b = a & 0xFFFFFFFF, b & 0xFFFFFFFF
        if (old.version and old.version == new.version
                and (a < old.predefined or b < old.predefined)):
            return _SAME if a == b else _DIFF
        ra, rb = old.class_of_cid(a), new.class_of_cid(b)
        if ra is None or rb is None:
            return _UNKNOWN
        return self._class_eq(ra, rb)

    def slot_eq(self, i: int, j: int, a: int, b: int):
        """(whether OLD's pool slot `a`, read by range i, holds what NEW's slot `b`,
        read by its partner j, holds; the pairs that has to hold for)."""
        old, new = self.old, self.new
        (ka, va), (kb, vb) = old.fr.pool[a], new.fr.pool[b]
        if ka == "native" == kb:
            # The native a function names is the function's own: another name is a
            # difference of this loader, and not remembered for the next one.
            na, nb = old.native_name(i), new.native_name(j)
            if na is not None and nb is not None and na != nb:
                return _DIFF, ()
        key = (a, b)
        got = self._slots.get(key)
        if got is not None:
            return got
        deps = ()
        if ka != kb:
            got = _DIFF
        elif ka == "imm":
            got = _SAME if va == vb else _DIFF
        elif ka == "native":
            got, deps = self._patched(a, b)
        elif ka == "empty":
            ba, bb = old.fr.pool_behavior.get(a), new.fr.pool_behavior.get(b)
            if ba is None or bb is None:
                got = _UNKNOWN
            elif ba != bb:
                got = _DIFF
            else:
                got, deps = self._patched(a, b)
        elif ka == "ref":
            got, deps = self.obj_eq(va, vb)
            if got == _SAME and self._mutable(old, va) and not self._only_one(va, vb):
                sites = self._same_sites(a, b)
                got, deps = ((_UNKNOWN, ()) if sites is None
                             else (_SAME, self._lean(tuple(deps) + sites)))
        else:
            got = _UNKNOWN
        got = self._slots[key] = (got, deps)
        return got

    def _patched(self, a: int, b: int):
        """(whether OLD's slot `a` and NEW's slot `b`, two the VM fills in and patches
        while the program runs, are one slot; the pairs that holds for).

        Such a slot states nothing but its kind. What it comes to hold is decided by
        the code that goes through it: the address a native resolves to, the target a
        call site was patched to, a value looked up once and kept. So it is the sites
        that load it and nothing else, and two functions that share one are not two
        that each have their own: `_width` loading the slot `_height` keeps its
        native's address in calls `_height`'s native (#445). A native slot is bound
        to the native the first function through it names, so it is one thing only
        where every function that loads it names what its partner names."""
        deps = self._same_sites(a, b)
        if deps is None:
            return _UNKNOWN, ()
        old, new = self.old, self.new
        if old.fr.pool[a][0] == "native":
            po = self.pair_old
            for i in {i for i, _k in old.users().get(a, ())}:
                name = old.native_name(i)
                if name is None or name != new.native_name(po[i]):
                    return _UNKNOWN, ()
        return _SAME, deps

    @staticmethod
    def _mutable(side, ref) -> bool:
        o = side.objects.get(ref)
        name = o[0] if o else ""
        return name in _MUTABLE or (name.startswith("TypedData") and "View" not in name)

    def _only_one(self, a: int, b: int) -> bool:
        """Whether OLD's mutable object `a` and NEW's `b` are each the one mutable
        object of the pool with what they hold, as their side reads it: then neither
        build has another it could be."""
        def count(side):
            got = getattr(side, "_mutables", None)
            if got is None:
                got = {}
                for kind, val in side.fr.pool:
                    if kind == "ref" and self._mutable(side, val):
                        tok = side._object(val, 0)
                        got[tok] = got.get(tok, 0) + 1
                side._mutables = got
            return got
        return (count(self.old).get(self.old._object(a, 0)) == 1
                and count(self.new).get(self.new._object(b, 0)) == 1)

    def _same_sites(self, a: int, b: int):
        """What has to hold for OLD's slot `a` to be NEW's slot `b` by who loads them,
        or None where it is not: every site that loads `a` is the same site, in the
        partner function, as one that loads `b`, and no other site loads either.

        A partner that is only where it sits makes the sites the same only where
        that pair is itself unchanged, so the answer leans on it. One slot can have
        as many loaders as the image has loads and each of them is handed the
        answer, so the pairs it leans on are held once, as one more thing to hold
        (`_nodes`, numbered after the ranges), and not once a loader. Each slot's
        sites are sorted once and compared as one number, for the same reason."""
        memo_a, memo_b, ids = self._site_ids
        po = self.pair_old
        sa = memo_a.get(a)
        if sa is None:
            us = self.old.users().get(a, ())
            sa = memo_a[a] = ids.setdefault(tuple(sorted((po[i], k) for i, k in us)),
                                            len(ids))
        sb = memo_b.get(b)
        if sb is None:
            sb = memo_b[b] = ids.setdefault(tuple(sorted(self.new.users().get(b, ()))),
                                            len(ids))
        if sa != sb:
            return None
        got = self._site_deps.get(a)
        if got is None:
            by = self.by
            sit = frozenset(i for i, _k in self.old.users().get(a, ())
                            if by[i] not in _PINNED)
            got = self._site_deps[a] = self._lean(sit, site=True) if sit else ()
        return got

    def _lean(self, deps, site: bool = False) -> tuple:
        """What a proof leans on, as at most one number.

        A proof of one object can lean on thousands of pairs, and every function
        that loads the object leans on all of them. Copied to each, k loaders of an
        object that holds m functions were k * m entries, 1 GB for 16000 and 2000 of
        a crafted pair (#445). So more than one dependency is held once, as one more
        thing to hold (`_nodes`, numbered after the ranges), and whoever leans on
        the proof leans on that number: `_verdicts` holds it while everything it
        names holds, and what it rests on passes through it. A set made before is
        found again, and what one holds was made before it."""
        deps = frozenset(deps)
        if not deps or (len(deps) == 1 and not site):
            return tuple(deps)
        k = self._node_of.get(deps)
        if k is None:
            n = self.old.n
            k = self._node_of[deps] = len(self._nodes)
            self._nodes.append(deps)
            places = {x for x in deps if x < -1}
            pairs = False
            for x in deps:
                if x >= n:
                    places |= self._nplaces[x - n]
                    pairs = pairs or self._npairs[x - n]
                elif x >= 0:
                    pairs = True
            self._nplaces.append(frozenset(places))
            self._npairs.append(pairs)
        if site:
            self._site_nodes.add(self.old.n + k)
        return (self.old.n + k,)

    def _places_of(self, deps) -> set:
        """The places among what a proof leans on, through the sets held once."""
        n, out = self.old.n, set()
        for x in deps:
            if x < -1:
                out.add(x)
            elif x >= n:
                out |= self._nplaces[x - n]
        return out

    def _leans_on_pairs(self, deps) -> bool:
        n = self.old.n
        return any(0 <= x < n or (x >= n and self._npairs[x - n]) for x in deps)

    def obj_eq(self, a: int, b: int):
        """(whether OLD's object `a` is NEW's object `b`, the pairs that holds for).

        _SAME is a proof to the bottom, in at most _PROOF_NODES objects: a cycle is
        assumed equal while it is being shown so, and a proof that holds holds for
        every pair it went through. _DIFF is a difference that was read: another
        string, another number, another shape, a class or function pinned to another.
        _UNKNOWN is everything else, a proof past its bound and an object of a kind
        not read among it. All the proofs of one comparison share _PROOF_TOTAL
        objects, so a crafted pool cannot buy more work than that (#445)."""
        key = (a, b)
        got = self._objs.get(key)
        if got is not None:
            return got, (self._odeps.get(key, ()) if got == _SAME else ())
        self._seen, self._deps = [], set()
        had = self._budget = min(_PROOF_NODES, self._total)
        try:
            got = self._eq(a, b, 0)
        except _Unproven:
            got = _UNKNOWN
        self._total -= had - max(self._budget, 0)
        if self._total <= 0:
            self.proof_spent = True
        deps = ()
        if got == _SAME:
            deps = self._lean(self._deps)
            self._seen.append(key)
            # What the whole proof leans on is not what each part of it leans on:
            # the parts are remembered with it only where it leaned on nothing,
            # or a function that loads one part would be said to rest on a class
            # id another part held (#445).
            for k in (self._seen if not deps else (key,)):
                self._objs[k] = _SAME
                if deps:
                    self._odeps[k] = deps
        else:
            self._objs[key] = got
        return got, deps

    def _pay(self, n: int = 1) -> None:
        self._budget -= n
        if self._budget < 0:
            raise _Unproven()

    def _eq(self, a: int, b: int, depth: int) -> int:
        # Every look is paid for, a remembered answer too. Free, k arrays a side of
        # the same M refs were k * k * M looks for k * k of the bound (#445).
        self._pay()
        key = (a, b)
        got = self._objs.get(key)
        if got is not None:
            if got == _SAME:
                self._deps.update(self._odeps.get(key, ()))
            return got
        if key in self._open:
            return _SAME
        if depth > _PROOF_DEPTH:
            raise _Unproven()
        self._open.add(key)
        try:
            got = self._eq1(a, b, depth)
        finally:
            self._open.discard(key)
        if got == _SAME:
            self._seen.append(key)
        else:
            # Neither answer leans on the cycle assumed above, which only ever says
            # the same.
            self._objs[key] = got
        return got

    def _all(self, got: int, pairs, depth: int) -> int:
        """`got` and every pair of `pairs`: different where one is, else not known
        where one is not, else the same. It reads on past what is not known, since a
        difference further on is still a difference."""
        for x, y in pairs:
            r = self._eq(x, y, depth + 1)
            if r == _DIFF:
                return _DIFF
            if r == _UNKNOWN:
                got = _UNKNOWN
        return got

    def _eq1(self, a: int, b: int, depth: int) -> int:
        old, new = self.old, self.new
        fa, fb = old.fr, new.fr
        if a == 1 or b == 1:
            return _SAME if a == b else _DIFF
        # One of a kind the other is not: a difference, unless the other is a base
        # object, whose kind is not always read.
        miss = _UNKNOWN if a < old.first_ref or b < new.first_ref else _DIFF
        for ta, tb in ((fa.strings, fb.strings), (fa.smi_values, fb.smi_values),
                       (fa.doubles, fb.doubles)):
            va, vb = ta.get(a), tb.get(b)
            if va is not None or vb is not None:
                if va is None or vb is None:
                    return miss
                return _SAME if va == vb else _DIFF
        if a < old.first_ref or b < new.first_ref:
            # A base object: one object in both where the vm snapshots are the same,
            # or where it is one the VM adds before its snapshot's own (null, true,
            # the empty array, a predefined class), which one release fixes.
            same_vm = old.vm_id is not None and old.vm_id == new.vm_id
            if not same_vm and old.version and old.version == new.version:
                # Two vm snapshots number their objects each their own way, and a
                # stub of theirs is still the same stub where it is the same entry
                # of the one release's list with the same instructions, none of
                # which reads the pool or leaves the stub but through the thread.
                # That is what most Types hold to test a value.
                sa, sb = old.vm_stub(a), new.vm_stub(b)
                if sa is not None and sb is not None:
                    if sa[0] != sb[0]:
                        return _DIFF
                    return _SAME if sa[1] == sb[1] and sa[2] else _UNKNOWN
            if a != b:
                both = a < old.first_ref and b < new.first_ref
                return _DIFF if same_vm and both else _UNKNOWN
            if same_vm:
                return _SAME
            return (_SAME if (0 < a < old._vm_made and old._vm_made == new._vm_made
                              and bool(old.version) and old.version == new.version)
                    else _UNKNOWN)
        if a in old._fn or b in new._fn:
            if a not in old._fn or b not in new._fn:
                return _DIFF
            if a in old.func_range and b in new.func_range:
                got, dep = self._range_eq(old.func_range[a], new.func_range[b])
                if dep >= 0:
                    self._deps.add(dep)
                return got
            return self._fn_same(a, b, depth)
        pa, pb = fa.patch_class.get(a), fb.patch_class.get(b)
        if pa is not None or pb is not None:
            return miss if pa is None or pb is None else self._class_eq(pa, pb)
        if a in old._class or b in new._class:
            if a not in old._class or b not in new._class:
                return miss
            return self._class_eq(a, b)
        if a in old._fields or b in new._fields:
            if a not in old._fields or b not in new._fields:
                return miss
            return self._field_eq(a, b)
        ua, ub = fa.library_urls.get(a), fb.library_urls.get(b)
        if ua is not None or ub is not None:
            # A library is its url where names are comparable (a deferred import's
            # prefix holds one).
            if ua is None or ub is None:
                return miss
            if not self.named:
                return _UNKNOWN
            if _library(ua) != _library(ub):
                return _DIFF
            return _SAME if self._lib_once(_library(ua)) else _UNKNOWN
        ia, ib = fa.instances.get(a), fb.instances.get(b)
        if ia is not None or ib is not None:
            if ia is None or ib is None:
                return miss
            (ca, ba, xs), (cb, bb, ys) = ia, ib
            if ba != bb or len(xs) != len(ys):
                return _DIFF
            got = self._cid_eq(ca, cb)
            if got == _DIFF:
                return _DIFF
            hw = old.image.arch.instance_header_words if old.image.arch else 2
            refs = []
            for k, (x, y) in enumerate(zip(xs, ys)):
                if (ba >> (hw + k)) & 1:
                    if x != y:
                        return _DIFF
                else:
                    refs.append((x, y))
            # A field that holds a number was read here and is handed to no _eq.
            self._pay(len(xs) - len(refs))
            return self._all(got, refs, depth)
        oa, ob = old.objects.get(a), new.objects.get(b)
        if oa is None or ob is None:
            # A Code is the range it is the code of: a stub a pool slot names.
            x, y = old.code_range(a), new.code_range(b)
            if x >= 0 and y >= 0:
                got, dep = self._range_eq(x, y)
                if dep >= 0:
                    self._deps.add(dep)
                return got
            return _UNKNOWN               # a kind that is not read back
        if oa[0] != ob[0]:
            return _DIFF
        name, xa, ra = oa
        _name, xb, rb = ob
        if name in ("LibraryCid", "ScriptCid", "PatchClassCid", "CodeCid"):
            return _UNKNOWN               # not what a pool slot of Dart code holds
        if len(xa) != len(xb) or len(ra) != len(rb):
            return _DIFF
        got = _SAME
        skip = _SKIP_SCALAR.get(name, ())
        self._pay(len(xa))
        for k, (x, y) in enumerate(zip(xa, xb)):
            if k in skip:
                # A hash the VM made: no part of what the object is, and to a proof
                # another value is not known to be another thing (_derived_eq).
                if self._proving and x != y:
                    got = _UNKNOWN
                continue
            if name == "TypeCid" and k == 0:
                shift = old.type_shift
                if (x & ~(0xFFFFF << shift)) != (y & ~(0xFFFFF << new.type_shift)):
                    return _DIFF
                r = self._cid_eq((x >> shift) & 0xFFFFF, (y >> new.type_shift) & 0xFFFFF)
                if r == _DIFF:
                    return _DIFF
                if r == _UNKNOWN:
                    got = _UNKNOWN
            elif x != y:
                return _DIFF
        derived = _DERIVED.get(name, ())
        for k, (x, y) in enumerate(zip(ra, rb)):
            if k in derived and self._derived(old, x) and self._derived(new, y):
                if not self._proving:
                    continue
                r = self._derived_eq(x, y, depth)
            elif name == "TypeParameterCid" and k == 2 and (
                    x in fa.smi_values or y in fb.smi_values):
                # The owner of a class's type parameter is the class, by id.
                r = self._cid_eq(fa.smi_values.get(x), fb.smi_values.get(y))
            else:
                r = self._eq(x, y, depth + 1)
            if r == _DIFF:
                return _DIFF
            if r == _UNKNOWN:
                got = _UNKNOWN
        return got

    def _lib_once(self, url: str) -> bool:
        if self._libs is None:
            self._libs = tuple(_counted(_library(u) for u in side.fr.library_urls.values()
                                        if u) for side in (self.old, self.new))
        return self._libs[0].get(url) == 1 and self._libs[1].get(url) == 1

    def _fn_same(self, a: int, b: int, depth: int) -> int:
        """Two functions at least one of which shares its code with another function,
        or has none: the same where their code is one pair (or both have none), and
        their name, owner, signature and data are the same to the bottom. A closure's
        data names the function it is in, so two closures that share code are told
        apart by where they were written. Nothing pins such a function, so what
        differs between two of them is never said to be a difference of one."""
        old, new = self.old, self.new
        x, y = old.code_of(a), new.code_of(b)
        if (x < 0) != (y < 0):
            return _UNKNOWN
        got = _SAME
        if x >= 0:
            got, dep = self._range_eq(x, y)
            if got != _SAME:
                return _UNKNOWN
            if dep >= 0:
                self._deps.add(dep)
        oa, ob = old.objects.get(a), new.objects.get(b)
        if (oa is None or ob is None or oa[0] != ob[0] or len(oa[1]) != len(ob[1])
                or len(oa[2]) != len(ob[2])):
            return _UNKNOWN
        ca, cb = old.fr.func_code_index.get(a), new.fr.func_code_index.get(b)
        for k, (u, v) in enumerate(zip(oa[1], ob[1])):
            if k == 0 and u == ca and v == cb:
                continue                    # where the code is: compared above
            if u != v:
                return _UNKNOWN
        return _SAME if self._all(got, zip(oa[2], ob[2]), depth) == _SAME else _UNKNOWN

    def _derived_eq(self, x: int, y: int, depth: int) -> int:
        """Whether what the VM derived for OLD's object and keeps at `x` is what
        NEW's keeps at `y`: the stub that tests a Type, by the range it is or by
        its place among the vm snapshot's; an instantiations cache, which is one
        object the VM made; a cached hash or a const map's hash mask, by its value.
        Another one is not a difference that was read. A hash is made from class ids
        and names, and a stub made for one Type from the class ids under it: two
        builds of one source need not share those, and a clean and an obfuscated
        build of one program pair two such stubs crosswise by their code where two
        classes swapped ids. Neither is made again here, so it is not known."""
        va, vb = self.old.fr.smi_values.get(x), self.new.fr.smi_values.get(y)
        if va is not None and vb is not None:
            self._pay()
            return _SAME if va == vb else _UNKNOWN
        return _SAME if self._eq(x, y, depth + 1) == _SAME else _UNKNOWN

    @staticmethod
    def _derived(side, ref) -> bool:
        return (ref == 1 or ref in side.fr.smi_values or ref < side.first_ref
                or side.span_name(ref) == "CodeCid")

    def _verdicts(self) -> None:
        """Sort every pair into `unchanged`, `changed` and `undecided`.

        `changed` is (old index, new index, reasons, first word) for each pair a
        name or its code pins that has a difference that was read: its words, or an
        operand shown to be another thing. `undecided` is the same for each pair
        whose words are the same and some operand is neither shown the same nor
        shown another, and for a pair made by where it sits that differs. `unchanged` is
        what is left, and it is the largest set that holds together: a pair that
        calls a pair made by where it sits (a call site, an owner, a table entry) is
        unchanged only where that pair is, so a call moved to a look-alike is never
        proven by the pair the move itself made (#445).

        `by_position` is the same four for each pair of that set whose proof went
        through a class or a field taken by where it sits (PLACES), itself or by a
        pair it depends on, with the places as its reasons. It is taken out of
        `unchanged`: a class id is a number two builds of one source share and two
        versions of an app need not."""
        old = self.old
        po = self.pair_old
        n = old.n
        # What pairing remembered left out what a proof does not: see _DERIVED.
        self._forget()
        self._proving = True
        changed, undecided, held = [], [], {}
        for i in range(n):
            j = po[i]
            if j < 0:
                continue
            got, why, first, deps = self.prove(i, j)
            if got == _DIFF and self.by[i] in _PINNED:
                changed.append((i, j, why, first))
            elif got != _SAME:
                # A pair made by where it sits has the same words, and an operand
                # that differs says one of two things: the function changed, or what
                # sits there now is another function. Which is not known.
                undecided.append((i, j, why, first))
            else:
                held[i] = deps
        # What more than one proof leans on, each held like a pair: numbers from n
        # on (_lean).
        for k, deps in enumerate(self._nodes):
            held[n + k] = deps
        users = {}
        for i, deps in held.items():
            for x in deps:
                if x >= 0:
                    users.setdefault(x, []).append(i)
        todo = [x for x in users if x not in held]
        fell = []
        while todo:
            x = todo.pop()
            for i in users.get(x, ()):
                if held.pop(i, None) is not None:
                    if i < n:
                        # Through a slot's loaders it is the slot that is not shown.
                        fell.append((i, po[i], (
                            "pool" if x in self._site_nodes else "call",), -1))
                    todo.append(i)
        undecided.extend(fell)
        undecided.sort()
        self.changed, self.undecided = changed, undecided
        # What each pair left rests on beside a proof. A stub paired by its owner
        # rests on what the owner was taken by, read now that every pair is made.
        # The owner is asked the way the pair was made, without what the VM derived
        # for it: a Type holds the very stub it owns, and one whose hash is another
        # is still what its stub was paired by.
        mine, yours = old.owners(), self.new.owners()
        rests = {}
        proofs = self._objs, self._odeps
        self._objs, self._odeps, self._proving = {}, {}, False
        for i, deps in held.items():
            place = {x for x in deps if x < -1}
            if i < n and self.by[i] == OWNER and i in mine and po[i] in yours:
                place |= self._places_of(self.obj_eq(mine[i], yours[po[i]])[1])
            if place:
                rests[i] = place
        (self._objs, self._odeps), self._proving = proofs, True
        todo = list(rests)
        while todo:
            x = todo.pop()
            for i in users.get(x, ()):
                if i in held and not rests[x] <= rests.get(i, _NONE):
                    rests[i] = rests.get(i, _NONE) | rests[x]
                    todo.append(i)
        self.unchanged = sorted(i for i in held if i not in rests and i < n)
        self.by_position = [
            (i, po[i], tuple(PLACES[x] for x in sorted(rests[i], reverse=True)), -1)
            for i in sorted(rests) if i < n]
        self._stand = frozenset(i for i in held if i < n)

    def prove(self, i: int, j: int):
        """(_SAME, _DIFF or _UNKNOWN, reasons, first word they apply to or -1, the
        pairs _SAME holds for) for the pair (i, j). The reasons are the operands
        shown to differ where there is one, else the ones not shown the same."""
        old, new = self.old, self.new
        if old.code[i] != new.code[j] or not old.same_code(i, new, j):
            return _DIFF, ("code",), -1, ()
        differ, open_, deps = {}, {}, set()
        odd = old.odd[i] | new.odd[j]
        if odd & _ODD_CALL:
            open_["call"] = -1
        if odd & _ODD_POOL:
            open_["pool"] = -1
        if odd & _ODD_STATIC and i in old.dart_ranges:
            # A stub reads a static by the index it is handed, from a Field.
            open_["static"] = -1
        for (ka, va, wa), (_kb, vb, _wb) in zip(old.ops(i), new.ops(j)):
            if ka == _CALL:
                got, dep = self._range_eq(va, vb)
                if dep >= 0:
                    deps.add(dep)
                what = "call"
            elif ka == _SLOT:
                got, more = self.slot_eq(i, j, va, vb)
                deps.update(more)
                if got == _DIFF and odd & _ODD_POOL:
                    # Where x27 is not shown to be the pool all the way, a slot
                    # that differs is not shown to be what was read either.
                    got = _UNKNOWN
                what = "pool"
            else:
                got, more = self._static_eq(va, vb)
                deps.update(more)
                what = "static"
            if got != _SAME:
                (differ if got == _DIFF else open_).setdefault(what, wa)
        for got, which in ((_DIFF, differ), (_UNKNOWN, open_)):
            if which:
                first = min((w for w in which.values() if w >= 0), default=-1)
                return got, tuple(r for r in REASONS if r in which), first, ()
        return _SAME, (), -1, deps

    def _static_eq(self, a: int, b: int):
        """(whether OLD's static field index `a` is NEW's `b` to the code that reads
        it, what that leans on): the same where they were shown one field and the
        two start with the same value, another where they start with another, or
        where both are fields with a name and the names are comparable and differ.
        A field the two builds name alike was taken as the same whatever it started
        with, and its readers with it (#445)."""
        old, new = self.old, self.new
        if self.smap.get(a, -1) == b:
            key = (a, b)
            got = self._firsts.get(key)
            if got is None:
                ia, ib = old.initial, new.initial
                if ia is None or ib is None or not a < len(ia) or not b < len(ib):
                    got = _UNKNOWN, ()
                else:
                    r, deps = self.obj_eq(ia[a], ib[b])
                    got = r, (self._lean(tuple(deps) + tuple(self.splace.get(a, ())))
                              if r == _SAME else ())
                self._firsts[key] = got
            return got
        fa, fb = old.static_field.get(a), new.static_field.get(b)
        ka = old.field_key.get(fa) if fa is not None else None
        kb = new.field_key.get(fb) if fb is not None else None
        if self.names and ka is not None and kb is not None and ka != kb:
            return _DIFF, ()
        return _UNKNOWN, ()

    def table_diff(self) -> dict:
        """The two dispatch tables, entry by entry: how many entries each has, and
        of the entries compared how many hold the same function (or nothing, in
        both), how many another, and how many are not shown either way, with the
        first that holds another as (entry, OLD's range or None, NEW's or None).

        A call through the table carries an offset into it and is compared as that
        number: which function the table holds there for a class is the table's,
        not the caller's, and is said here and nowhere else. An entry is compared
        as a call is: the partner, and a partner that only sits there where that
        pair is itself unchanged. Tables of two lengths are not compared (#445)."""
        ta, tb = self.old.dispatch, self.new.dispatch
        out = {"old_entries": None if ta is None else len(ta),
               "new_entries": None if tb is None else len(tb),
               "compared": 0, "same": 0, "differ": 0, "undecided": 0, "first": None}
        if ta is None or tb is None or len(ta) != len(tb):
            return out
        out["compared"] = len(ta)
        if self.identical:
            out["same"] = len(ta)
            return out
        same = differ = 0
        stand = self._stand
        for k, (x, y) in enumerate(zip(self.old.table_ranges(),
                                       self.new.table_ranges())):
            if x is None or y is None:
                got = _SAME if x is y else _DIFF
            elif x < 0 or y < 0:
                continue
            else:
                got, dep = self._range_eq(x, y)
                if got == _SAME and dep >= 0 and dep not in stand:
                    continue
            if got == _SAME:
                same += 1
            elif got == _DIFF:
                differ += 1
                if out["first"] is None:
                    out["first"] = (k, x, y)
        out.update(same=same, differ=differ, undecided=len(ta) - same - differ)
        return out

    # -- what is reported ---------------------------------------------------------------

    def counts(self) -> dict:
        """The summary. Every function of OLD is matched, removed or in a look-alike
        group, and every matched one is unchanged, unchanged by position, changed or
        undecided, so the numbers add up; `changed_by` and `undecided_by` count each
        pair once, by the first reason it has, and `unchanged_by_position_on` counts
        a pair under every place it rests on."""
        by = {name: 0 for name in BY.values()}
        for how in self.by:
            if how:
                by[BY[how]] += 1
        matched = sum(by.values())
        what, open_ = {r: 0 for r in REASONS}, {r: 0 for r in REASONS[1:]}
        for _i, _j, why, _w in self.changed:
            what[why[0]] += 1
        for _i, _j, why, _w in self.undecided:
            open_[why[0]] += 1
        on = {name: 0 for name in PLACES.values()}
        for _i, _j, why, _w in self.by_position:
            for place in why:
                on[place] += 1
        return {"matched": matched, "matched_by": by,
                "unchanged": len(self.unchanged),
                "unchanged_by_position": len(self.by_position),
                "unchanged_by_position_on": on,
                "changed": len(self.changed), "changed_by": what,
                "undecided": len(self.undecided), "undecided_by": open_,
                "removed": len(self.removed), "added": len(self.added),
                "lookalike": {"groups": len(self.groups),
                              "old": sum(len(a) for a, _b in self.groups),
                              "new": sum(len(b) for _a, b in self.groups)}}

    def sets(self) -> dict:
        """Libraries, classes and strings one build has and the other does not, each as
        (removed, added), sorted. Libraries and classes only where both builds kept
        their names: an obfuscated one has other words for the same things."""
        old, new = self.old, self.new
        out = {}
        if self.named:
            la = {_library(u) for u in old.fr.library_urls.values() if u}
            lb = {_library(u) for u in new.fr.library_urls.values() if u}
            out["libraries"] = (sorted(la - lb), sorted(lb - la))
            # `::` is what a library's top-level functions belong to, not a class.
            ca = {k for k in old.class_keys() if k[1] != "::"}
            cb = {k for k in new.class_keys() if k[1] != "::"}

            def said(keys):
                return sorted(f"{k[1]} ({k[0]})" if k[0] else k[1] for k in keys)
            out["classes"] = (said(ca - cb), said(cb - ca))
        sa, sb = set(old.fr.strings.values()), set(new.fr.strings.values())
        out["strings"] = (sorted(sa - sb), sorted(sb - sa))
        return out


def _once_map(keys: dict) -> dict:
    """key -> ref, for the keys exactly one ref of `keys` (ref -> key) has."""
    out = {}
    for ref, key in keys.items():
        out[key] = ref if key not in out else None
    return {k: r for k, r in out.items() if r is not None}


def _same_bytes(a: Side, b: Side) -> bool:
    """Whether the two builds are one snapshot, byte for byte: one file twice, or
    the same code and the same data over the same vm snapshot. A build whose vm
    snapshot could not be read is only ever the same as its own file."""
    if a.src.data == b.src.data:
        return True
    return (a.vm_id is not None and a.vm_id == b.vm_id
            and bytes(a.image.text) == bytes(b.image.text)
            and bytes(a.image.data) == bytes(b.image.data))


def compare(old, new, shortcut: bool = True) -> Diff:
    """Read two builds and match them. `old` and `new` are whatever source.open_source
    takes. Nothing is lifted and nothing is written. Two builds that are the same
    bytes are not matched at all, every function being itself; `shortcut=False` runs
    the matching on them anyway, which is how it is measured."""
    t0 = time.perf_counter()
    a, b = Side(old), Side(new)
    t1 = time.perf_counter()
    d = Diff(a, b, identical=shortcut and _same_bytes(a, b))
    d.seconds["read"] = t1 - t0
    return d


# ---------------------------------------------------------------------------
# Showing a difference
# ---------------------------------------------------------------------------


class Bodies:
    """Tier 3 of one side's ranges, as `lift` prints it. Set up on the first body asked
    for, since nothing else in a comparison needs the lifter."""

    def __init__(self, side: Side):
        self.side = side
        self._ready = None

    def _setup(self):
        from .disasm import build_pool_map, rebaser
        from .dispatch import recover_selectors
        from .expr import make_arity_resolver, make_return_resolver
        from .fields import lift_tables
        from .program import entry_names
        from .signatures import names_with_signatures
        image, fr, hdr = self.side.image, self.side.fr, self.side.hdr
        names, _note = names_with_signatures(image, fr, None)
        arity = make_arity_resolver(image)
        self._ready = (names, build_pool_map(fr, getattr(image, "arch", None)), arity,
                       entry_names(image, fr, hdr, arity), make_return_resolver(image),
                       recover_selectors(image, fr, hdr), lift_tables(image, fr, True),
                       rebaser(image))

    def lines(self, i: int) -> list:
        from .branches import row_kinds
        from .disasm import annotate, cut_end, disassemble_range, monomorphic_entry
        from .expr import lift_function
        if self._ready is None:
            self._setup()
        names, pool_map, arity, entry, returns, selectors, tables, show = self._ready
        layout, allocs, casts = tables
        image = self.side.image
        cr = image.all_ranges[i]
        dis = disassemble_range(image, cr)
        if not dis:
            return []
        body = lift_function(annotate(dis, names, pool_map, kinds=row_kinds(image, dis)),
                             pool_map, receiver=entry.names(cr), arity=arity,
                             selectors=selectors, arch=getattr(image, "arch", None),
                             fields=layout.for_function(cr.owner_ref),
                             allocs=allocs, casts=casts, show=show,
                             cut_end=cut_end(cr, dis), returns=returns,
                             mono=monomorphic_entry(image, cr))
        return [ln.rstrip() for ln in body]


_SUB = re.compile(r"\bsub_0x([0-9a-f]+)\b")
_POOL = re.compile(r"\bpool_0x([0-9a-f]+)\b")


class BodyDiff:
    """The unified diff of the two tier 3 bodies of a matched pair.

    A body names a function with no name by its address and a pool slot by its offset,
    and both move. So OLD's body is rewritten before it is compared: `sub_0x<address>`
    becomes the name NEW has for the function it was matched with, and `old_sub_0x...`
    where it was matched with none; `pool_0x<offset>` becomes NEW's offset where one
    slot in each build holds that value, and is left alone where several do."""

    def __init__(self, d: Diff):
        self.d = d
        self.old, self.new = Bodies(d.old), Bodies(d.new)
        self._slots = None

    def _slot_map(self) -> dict:
        d = self.d

        def table(side, through):
            start, size, tag = _pool_shape(side.image.arch)
            seen = {}
            for idx in range(len(side.fr.pool)):
                off = start + idx * size - tag
                tok, fn = side.token(idx)
                if fn >= 0 and through is not None:
                    fn = through[fn]
                    if fn < 0:
                        continue
                key = (tok, fn)
                seen[key] = off if key not in seen else -1
            return seen
        theirs = table(d.new, None)
        out = {}
        for key, off in table(d.old, d.pair_old).items():
            to = theirs.get(key, -1)
            if off >= 0 and to >= 0:
                out[off] = to
        return out

    def _rewrite(self, lines: list) -> list:
        d = self.d
        if self._slots is None:
            self._slots = self._slot_map()
        slots, old, new = self._slots, d.old, d.new
        base = old.image.anchor_va or 0

        def sub(m):
            i = old.index.get(int(m.group(1), 16) - base)
            if i is None:
                return m.group(0)
            j = d.pair_old[i]
            return new.label(j) if j >= 0 else "old_" + m.group(0)

        def pool(m):
            to = slots.get(int(m.group(1), 16))
            return m.group(0) if to is None else f"pool_0x{to:x}"
        return [_POOL.sub(pool, _SUB.sub(sub, ln)) for ln in lines]

    def lines(self, i: int, j: int, limit: int = BODY_LINES):
        """(diff lines, how many were cut). No lines where the two bodies read the
        same, which is what a change tier 3 does not show looks like."""
        import difflib
        a = self._rewrite(self.old.lines(i)[:_BODY_MAX])
        b = self.new.lines(j)[:_BODY_MAX]
        d = self.d
        out = list(difflib.unified_diff(
            a, b, lineterm="", n=2,
            fromfile=f"old {d.old.label(i)} {addr_label(d.old.image, d.old.starts[i])}",
            tofile=f"new {d.new.label(j)} {addr_label(d.new.image, d.new.starts[j])}"))
        if limit > 0 and len(out) > limit:
            return out[:limit], len(out) - limit
        return out, 0
