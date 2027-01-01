"""The function table and the call graph: what is in the image, and what calls what.

`function_table` lists every code range, including the top-level functions and those
obfuscation stripped of an owner, which the class list leaves out. Each row carries three
things particular to a Dart AOT image:

- Where its name came from: the snapshot, the ELF symbol table, the object store roots,
  or a match by shape against a reference build. These are evidence of different
  strength, so the table says which one it is (ORIGINS).
- The library that owns it. A Dart function belongs to a library url, so the table can
  group by `package:myapp/main.dart` and separate app code from framework code.
- Discarded functions. `--obfuscate` drops a function's Code object and keeps its
  instructions, so these ranges have no name and are listed without one.

`build_index` collects the call edges, of three kinds:

    direct      bl #target
    indirect    blr xN (blx rN on arm32): closures and virtual dispatch
    pool        ldr xN, [x27, #off] of a Function, torn off and called later

A virtual call goes through the dispatch table at the receiver's class id plus an offset,
which is its selector's. The functions that can be at that offset are the ones it may
reach (dispatch.Placement, which `selectors` prints too), so those sites are attributed by
offset. A closure call through a captured context stays unresolved.
"""
from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from dataclasses import dataclass, field, replace
from typing import NamedTuple

from .branches import arch_name, indirect_call, row_kinds
from .errors import JadartError
from .keep import in_memory, in_session, kept, settled

from .disasm import (CodeRange, MissingDisassembler, UnsupportedArch, disassemble_range,
                     va_of, pool_byte_offset, _mem_base_disp, _add_imm_from_pp,
                     require_decoder, x64_pool_offset,
                     MAX_INSNS, A64Words, A64_BL, A64_BLR, _PP, _word_load, _word_add_pp,
                     _word_loads_x, a64_words)
from .objstore import stub_names
from .vmstubs import vm_stub_names


@dataclass
class CallIndex:
    """Who calls whom, built in one sweep of the instructions image.

    Keyed on pc_offset throughout, the only identifier every range has: a name is
    optional, and a ref exists only for functions that kept their Code object.

    Direct and virtual edges are kept apart. A `bl` names one callee. A virtual site names
    an offset, which the dispatch table maps to a set of possible callees. Merged, one
    `toString` call site would add dozens of edges that look the same as direct calls.

    The virtual edges are not held pair by pair: one call of `build` may reach hundreds of
    functions, and every call at its offset the same ones. `targets` gives them for a
    site, and caller_counts and virtual_callers for a function.
    """
    callers: dict = field(default_factory=dict)    # target pc -> [caller pc, ...]
    callees: dict = field(default_factory=dict)    # caller pc -> [target pc, ...]
    indirect: dict = field(default_factory=dict)   # caller pc -> register call sites
    unresolved: int = 0                            # a call to no range start

    # virtual dispatch, through the serialized dispatch table
    sites: dict = field(default_factory=dict)      # caller pc -> [(call addr, immediate)]
    #: immediate -> {the pc of each function that can be at its offset}
    sel_targets: dict = field(default_factory=dict)
    #: immediate -> {the name of such a function: how many have it}. With more than one
    #: the selectors share the offset, and a call does not say which of them it is of.
    sel_names: dict = field(default_factory=dict)
    #: immediate -> the pc of the code that every filled cell at its offset holds
    lone: dict = field(default_factory=dict)
    #: call addr -> the pc it lands on, or None for none, where the code states the class
    #: id of the receiver
    fixed: dict = field(default_factory=dict)
    #: pcs the table may reach and nothing says through which offset: `gap` is why, or ""
    #: where it is that the snapshot has no name or no class for them
    unknown: set = field(default_factory=set)
    gap: str = ""
    #: pcs whose code was most likely that of more functions than the snapshot names, so a
    #: call may land there and be in no edge (Placement.twins)
    twins: set = field(default_factory=set)
    unread: list = field(default_factory=list)     # table calls whose offset is not read
    virtual_sites: int = 0                         # the calls in `sites`
    opaque_sites: int = 0                          # register calls nothing attributed
    undecodable: list = field(default_factory=list)  # pcs of ranges that would not decode
    #: The (caller pc, target pc) pairs in callers/callees that came from a pool load and
    #: not a `bl`. A function torn off the pool is called later through a register, so a
    #: graph draws it apart from a direct call (graph.py).
    pool: set = field(default_factory=set)
    #: Every load of a pool slot holding a Function with code, keyed by that function's
    #: own pc, as [(loading range pc, load pc)]. The pairs in `pool` are matched by name,
    #: so the first function of a name takes every slot of that name. A report that says
    #: which code refers to which function reads these instead (`behavior`, #447).
    pool_refs: dict = field(default_factory=dict)

    def targets(self, at: int, imm: int):
        """The pcs the virtual call at `at` through `imm` may land on."""
        if at in self.fixed:
            pc = self.fixed[at]
            return () if pc is None else (pc,)
        return (self.lone[imm],) if imm in self.lone else self.sel_targets.get(imm, ())

    def shared(self, at: int, imm: int) -> bool:
        """Whether that call may be of a selector with another name."""
        return (at not in self.fixed and imm not in self.lone
                and len(self.sel_names.get(imm, ())) > 1)

    def why_unknown(self, pc: int) -> str | None:
        """Why the calls that may land on the code at `pc` are not all known, or None."""
        if pc not in self.unknown:
            return None
        return self.gap or "the snapshot has no name or class for it"

    def virtual_callers(self, pcs) -> dict:
        """{pc of `pcs`: {immediate: {the pc of a function: [its calls through that
        immediate that may land on the first]}}}."""
        want, out = set(pcs), {pc: {} for pc in pcs}
        for caller, sites in self.sites.items():
            for at, imm in sites:
                for t in want.intersection(self.targets(at, imm)):
                    out[t].setdefault(imm, {}).setdefault(caller, []).append(at)
        return out

    def caller_counts(self) -> dict:
        """{pc: (functions with a virtual call that no other name's selector can be the
        one of, the other functions with one that may land there)}, for each pc that
        has any."""
        through, own, shared = {}, {}, {}
        for caller, sites in self.sites.items():
            for at, imm in sites:
                if at not in self.fixed:
                    through.setdefault(imm, set()).add(caller)
                elif self.fixed[at] is not None:
                    own.setdefault(self.fixed[at], []).append({caller})
        for imm, callers in through.items():
            into = shared if self.shared(-1, imm) else own
            for t in self.targets(-1, imm):
                into.setdefault(t, []).append(callers)
        out = {}
        for pc in own.keys() | shared.keys():
            mine = own.get(pc, ())
            if len(mine) == 1 and pc not in shared:
                out[pc] = (len(mine[0]), 0)
                continue
            sure = set().union(*mine)
            out[pc] = (len(sure), len(set().union(*shared.get(pc, ())) - sure))
        return out

    def overloads(self) -> dict:
        """{pc: how many functions can be where a virtual call to it goes, at most}."""
        out: dict = {}
        for imm in {imm for sites in self.sites.values() for _at, imm in sites}:
            n = 1 if imm in self.lone else sum(self.sel_names.get(imm, {}).values())
            for t in self.targets(-1, imm):
                out[t] = max(out.get(t, 0), n)
        for pc in self.fixed.values():
            if pc is not None:
                out.setdefault(pc, 1)
        return out


@kept
def own_names(fr):
    """`fr` as the call graph reads names out of it: with this snapshot's own strings and
    without its base objects' (baseobjects.py).

    The graph finds one kind of edge by name: a pool slot that names a function is an edge
    to the first function of that name (build_index). `==`, `[]`, `[]=`, `get:length` and
    `<anonymous closure>` are base strings on every release that has a vm snapshot, and
    many functions share them. With those names more ranges have to be decoded for edges
    that are then dropped. So the graph leaves the base names out there. Every other
    reader of `fr` gets them, the placement of the functions in the dispatch table
    included. The pool map the graph reads is built over this as well."""
    if not getattr(fr, "base_first_ref", 0):
        return fr
    first = fr.first_ref
    return replace(fr, strings={ref: s for ref, s in fr.strings.items() if ref >= first},
                   _names=None)


def _function_slot_pcs(image, fr, arch=None) -> dict:
    """Pool byte offset -> the pc of the Function the slot holds, for every slot that
    holds a Function with code. Taken from the slot's own object and not its name,
    which many functions share (#447)."""
    fns = {ref for ref, _nr, _ow, _kt in fr.functions}
    strings = fr.strings
    out = {}
    for i, (kind, val) in enumerate(fr.pool):
        if kind == "ref" and val in fns and strings.get(val) is None:
            cr = image.code_ranges.get(val)
            if cr is not None:
                out[pool_byte_offset(i, arch)] = cr.pc_offset
    return out


def _function_slots(fr, arch=None) -> dict:
    """Pool byte offset -> function name, for every slot build_pool_map labels `&name`.

    The graph reads nothing else of the pool map, and labelling every string and list
    would cost far more (#353). A slot is labelled `&name` where it holds a ref that is
    not a string and names a function with a name. _pool_label makes the same tests in
    the same order."""
    fname = {ref: fr.names.get(nr, "") for ref, nr, _ow, _kt in fr.functions}
    strings = fr.strings
    out = {}
    for i, (kind, val) in enumerate(fr.pool):
        if kind == "ref" and strings.get(val) is None:
            nm = fname.get(val)
            if nm:
                out[pool_byte_offset(i, arch)] = nm
    return out


#: Why no virtual call is given a target where the placement passed its bound.
OVER = "the dispatch table takes more work to read than any real one"


def targets_at(image, fr, imms, place=None) -> tuple:
    """What the dispatch table says of a call through each of `imms`: ({immediate: the
    pcs of the functions that can be at its offset}, {immediate: {their names: how many
    have it}}, {immediate: the pc of the code every class with a filled cell runs there}).

    The first is what `selectors` lists (dispatch.Placement, given as `place` where the
    caller has it). The last is so whatever the code is called, and where it has no name:
    the call runs that code or none."""
    from .dispatch import origin_element, placement, vm_classes
    place = place or placement(image, fr)
    if place is None:
        return {}, {}, {}
    pcs, origin = image.pcs, origin_element(image)
    vm_only = vm_classes(fr, getattr(image, "epoch", None))
    fits = place.fitting({imm + origin for imm in imms})
    to, names, lone = {}, {}, {}
    for imm in sorted(imms):
        refs = fits.get(imm + origin)
        if refs:
            to[imm] = settled({pcs[place.fns[ref][2]] for ref in refs})
            names[imm] = had = {}
            for nm in sorted(place.fns[ref][0] for ref in refs):
                had[nm] = had.get(nm, 0) + 1
        slot = place.alone(imm + origin, vm_only)
        if slot is not None:
            lone[imm] = pcs[slot]
    return to, names, lone


def _in_release(f):
    """expr.in_release, imported when `f` is first called: expr is not needed to load
    this module."""
    def bound(image, *a, **k):
        from .expr import in_release
        return in_release(f)(image, *a, **k)
    bound.__wrapped__ = f
    bound.__doc__ = f.__doc__
    bound.__name__ = f.__name__
    return bound


@kept
@_in_release
def build_index(image, fr=None, virtual: bool = True, only: set = None) -> CallIndex:
    """One pass over every code range, collecting direct, pool-mediated and virtual edges.

    A direct call whose target is not the start of a known range, or one the instruction
    word and capstone do not confirm, is counted in `unresolved` and not recorded. These
    are mostly calls into a stub's inner entries (arm32's write-barrier wrappers).

    The dispatch table is read after the sweep, so that only the offsets in use get
    resolved (targets_at).

    On arm64 only the ranges that need operands are decoded. A `bl` is one fixed opcode,
    so direct edges come straight off the raw words (A64Words), and the calls through the
    dispatch table off the few words each of them is made of (_a64_calls). A pool-mediated
    call needs its load resolved. So a range goes through capstone only when it holds a
    pool access that could name a function. The direct and pool edges of a range are the
    ones in its first MAX_INSNS instructions. Its virtual calls are read to the end.

    `only` (a set of pcs) builds the part of the graph that touches those ranges and no
    more: their callers, callees and register calls, and what the dispatch table says of
    them, each what the whole graph holds for them. Every range is still read, since any
    one of them may call these, but a range outside `only` is decoded only where a pool
    load in it names one of them. Nothing but the virtual calls of any other range is
    complete, and where those go is looked up only where it may be a range in `only`.
    """
    idx = CallIndex()
    ranges = image.all_ranges
    # Raise before any work: an image that cannot be decoded must not come back as a graph
    # of only its direct calls.
    arch_name = require_decoder(image) if ranges else None
    starts = {cr.pc_offset for cr in ranges}
    own = own_names(fr) if fr is not None else None
    fn_by_pool = (_function_slots(own, getattr(image, "arch", None))
                  if fr is not None else {})
    slot_pc = (_function_slot_pcs(image, fr, getattr(image, "arch", None))
               if fr is not None else {})
    name_to_pc = {}
    if fr is not None:
        from .disasm import function_name_by_pc
        for pc, nm in function_name_by_pc(image, own, owned=True).items():
            name_to_pc.setdefault(nm, pc)

    want_virtual = virtual and fr is not None

    # The raw word reading is arm64 only; any other decoder keeps the full sweep.
    words = A64Words(image.text) if arch_name == "arm64" else None
    # x86_64 reads a pool slot through r15 in any instruction (disasm.x64_pool_offset).
    x64 = arch_name == "x64"
    fn_offsets = set(fn_by_pool) | set(slot_pc)
    # The pool entries that name a range in `only`. Besides a `bl` and a dispatch site, a
    # load of one of these is the only way into it.
    into = fn_offsets if only is None else {
        off for off, nm in fn_by_pool.items() if name_to_pc.get(nm) in only} | {
        off for off, pc in slot_pc.items() if pc in only}

    calls = {} if words is None or not want_virtual else _a64_calls(
        image, words.words, idx.undecodable)
    # Of the calls through the table, the ones in the part of a range `indirect` counts.
    counted = sum(at - src < 4 * MAX_INSNS for src, its in calls.items()
                  for at, _imm, _cid in its)
    for cr in ranges:
        src = cr.pc_offset
        keep = None if only is None or src in only else only
        if words is not None and src % 4 == 0:
            rw = _read_words(words, image, cr, fn_offsets if keep is None else into)
            if not rw.need_pool:
                _words_edges(idx, src, rw.targets, rw.nblr, starts, keep)
                continue
        try:
            dis = disassemble_range(image, cr)
            if x64 and want_virtual:
                calls[src] = _x64_calls(image, dis if len(dis) < MAX_INSNS else
                                        disassemble_range(image, cr, cr.size or 512))
                counted += sum(one[0] <= dis[-1][0] for one in calls[src])
        except (MissingDisassembler, UnsupportedArch):
            # No range can be decoded: capstone is absent, or the architecture has no
            # decoder. Skipping each range would build an empty graph, which reads as
            # "nothing calls this".
            raise
        except Exception:
            # One range that will not decode must not stop the graph, and must not vanish
            # from it either: a missing function would read as one that nothing calls.
            # Recorded by pc so that the caller can say how many and which.
            idx.undecodable.append(src)
            continue
        # A pool-mediated edge interleaves with the direct ones in instruction order and
        # shares their dedupe, so a range that may have one is read from its decoded rows
        # throughout. What is a call is decided by the instruction word: arm32 has
        # conditional calls (`blls`, `bleq`, `blne`) that a test for `bl` misses (#44). A
        # call whose target the word and capstone do not confirm is counted as unresolved.
        far, seen = {}, set()
        for (addr, mn, op), (kind, t) in zip(dis, row_kinds(image, dis)):
            op = op or ""
            if kind in ("call", "ccall"):
                if t is None:
                    idx.unresolved += 1
                else:
                    _direct_edge(idx, src, t, starts, seen, keep)
            elif indirect_call(image, addr, mn):
                # Read off the word, since `blr` is arm64's name alone (#54).
                idx.indirect[src] = idx.indirect.get(src, 0) + 1
            elif (fn_by_pool or slot_pc) and (x64 or mn in ("ldr", "ldur")):
                md = None if x64 else _mem_base_disp(op)
                off = x64_pool_offset(mn, op) if x64 else None
                if md and md[0] == "x27":
                    off = md[1]
                elif md and md[0] in far:
                    off = far[md[0]] + md[1]
                # A function loaded from the pool is a reference to it even though the
                # call happens later through a register, so it belongs in the graph.
                own_pc = slot_pc.get(off) if off is not None else None
                if own_pc is not None and (keep is None or own_pc in keep):
                    idx.pool_refs.setdefault(own_pc, []).append((src, addr))
                t = name_to_pc.get(fn_by_pool.get(off)) if off is not None else None
                if t is not None and t not in seen:
                    seen.add(t)
                    if keep is None or t in keep:
                        idx.callees.setdefault(src, []).append(t)
                        idx.callers.setdefault(t, []).append(src)
                        idx.pool.add((src, t))

            fb = _add_imm_from_pp(op) if mn == "add" else None
            if fb is not None:
                far[fb[0]] = fb[1]
            elif far:
                far.pop(op.split(",", 1)[0].strip(), None)

    if want_virtual:
        _read_table(idx, image, fr, only, calls)
    # A register call that is none through the table is a closure call or a call through a
    # captured context. On arm32 it can be a virtual call too, since those are not read
    # there.
    idx.opaque_sites = sum(idx.indirect.values()) - counted
    idx.undecodable = sorted(set(idx.undecodable))
    # The order of a set as its members alone give it, for a graph read back from disk
    # (keep.settled).
    idx.pool = settled(idx.pool)
    return idx


def graph_notes(image, idx: CallIndex) -> list:
    """What every count and list of callers in `idx` leaves out, as lines to print."""
    notes, n = [], len(idx.undecodable)
    if n:
        shown = ", ".join(f"0x{pc:x}" for pc in idx.undecodable[:5])
        notes.append(f"{n} code ranges would not decode and are absent from the call "
                     f"graph: {shown}" + (f" and {n - 5} more" if n > 5 else ""))
    return notes + unread_note(image, idx.unread)


def unread_note(image, unread) -> list:
    """The line on the calls at the addresses `unread`, which are in no list of callers,
    or none."""
    if not unread:
        return []
    n, at = len(unread), sorted(unread)[:5]
    return [f"{n:,} call{'' if n == 1 else 's'} through the dispatch table at an offset "
            "that is not read may land on any function in it: "
            + ", ".join(f"0x{va_of(image, pc):x}" for pc in at)
            + (f" and {n - 5:,} more" if n > 5 else "")]


def _read_table(idx: CallIndex, image, fr, only, calls: dict) -> None:
    """Fill in the virtual calls, `calls` as _a64_calls gives them, and what the dispatch
    table says of them, for the functions in `only` where it is given."""
    from .dispatch import ORIGIN_ELEMENT, origin_element, placement, vm_classes
    pcs, stated = image.pcs, {}         # call addr -> (immediate, the class id it states)
    for src, its in sorted(calls.items()):
        idx.unread += [at for at, imm, _cid in its if imm is None]
        its = [one for one in its if one[1] is not None]
        if its:
            idx.sites[src] = [(at, imm) for at, imm, _cid in its]
            stated.update({at: (imm, cid) for at, imm, cid in its if cid is not None})
    idx.virtual_sites = sum(map(len, idx.sites.values()))
    place, known = placement(image, fr), set()
    if arch_name(image) not in ORIGIN_ELEMENT:
        idx.gap = f"the virtual calls of {arch_name(image)} are not read"
    elif place is not None:
        used = {imm for its in idx.sites.values() for _at, imm in its}
        origin, entries = origin_element(image), place.entries
        vm_only = vm_classes(fr, getattr(image, "epoch", None))
        slots = {s for s in place.rows if only is None or pcs[s] in only}
        # No call finds the code in a cell that none of the offsets and classes make.
        found = place.found([imm + origin for imm in used], vm_only,
                            slots & place.unknown)
        if only is not None:
            near = {off - origin for ref in place.placed(slots)
                    for off in place.offsets(ref)}
            used = {imm for imm in used if imm in near
                    or place.alone(imm + origin, vm_only) in slots} if slots else set()
        idx.sel_targets, idx.sel_names, idx.lone = targets_at(image, fr, used, place)
        for at, (imm, cid) in stated.items():
            k = cid + imm + origin
            ci = entries[k] if 0 <= k < len(entries) else None
            idx.fixed[at] = pcs[ci - 1] if ci is not None and 0 < ci <= len(pcs) else None
        known = slots - place.unknown
        idx.twins = settled({pcs[s] for s in known if place.twins(s)})
        known |= slots - found
        if place.over:
            idx.gap = OVER
    elif idx.sites or idx.unread:
        idx.gap = "no dispatch table is found in this snapshot"
    if idx.gap:
        idx.sel_targets, idx.sel_names, known = {}, {}, set()
    # Code in no cell of the table is called through none.
    table = place.rows if place is not None else range(len(pcs)) if idx.gap else ()
    idx.unknown = settled({pcs[s] for s in table if s not in known
                           and (only is None or pcs[s] in only)})


#: `ldr xT, [x21, xI, lsl #3]`, a load off the dispatch table by an index, as the bytes of
#: its word. No word that is not aligned can hide one: each byte is of a range of its own.
_A64_TABLE_LOAD = re.compile(rb"[\xa0-\xbf]\x7a[\x60-\x7f]\xf8")
#: How every call through the table ends, `ldr x30, [x21, x30, lsl #3]` and `blr x30`
#: (FlowGraphCompiler::EmitDispatchTableCall, flow_graph_compiler_arm64.cc).
_A64_TABLE_CALL = 0xF87E7ABE, 0xD63F03C0
#: The words an arm64 call is read in: from up to this many before the index, for the
#: class id where the code states it (_stated_class), to the `blr`.
_CID_ROWS = 16

#: The operand of a call through the dispatch table on x86_64. The load of the table
#: stands right before it, and the class id is in rcx (flow_graph_compiler_x64.cc).
_X64_CALL = re.compile(
    r"(?:qword ptr )?\[(\w+) \+ (\w+)\*8(?: ([+-]) (0x[0-9a-f]+|\d+))?\]")

#: The register a call through the table takes the class id from.
_CID_REG = {"arm64": re.compile(r"\b[xw]0\b"), "x64": re.compile(r"\b(?:[re]?cx|cl)\b")}


def _a64_calls(image, words, bad: list) -> dict:
    """{pc of an arm64 range: [(the address of a call through the dispatch table in it,
    the immediate the code adds to the class id or None where that is not read, the class
    id where the code states it or None)]}, in order. `words` are those of the image
    (disasm.a64_words). A range that would not decode where it has to be goes to `bad`.

    The compiler writes the index, the load and the call in one piece, with the class id
    in x0. So a call is read off its words, without knowing where the class id came from:
    out of the object, out of a join of two paths, or a number, which is Null's where the
    receiver is known to be null. A range with a load off the table in any other form is
    decoded and read as the lifter reads it (expr.detect_dispatch), and where that shows
    fewer calls than there are loads, the loads stand for calls that are not read."""
    out, odd = {}, {}
    ranges = sorted(image.all_ranges, key=lambda cr: cr.pc_offset)
    starts = [cr.pc_offset for cr in ranges]
    for m in _A64_TABLE_LOAD.finditer(image.text):
        at = m.start()
        i = bisect_right(starts, at) - 1
        if i < 0 or at - starts[i] >= (ranges[i].size or 512) or (at - starts[i]) % 4:
            continue                            # in no range, or across two instructions
        first, k, imm = starts[i], at // 4, None
        if at % 4 == 0 and (*words[k:k + 2],) == _A64_TABLE_CALL:
            imm = _a64_index(words, first // 4, k)
        if imm is None:
            odd.setdefault(i, []).append(at)
        else:
            out.setdefault(first, []).append((at + 4, imm, _a64_stated(
                image, ranges[i], words, k, bad)))
    for i, loads in sorted(odd.items()):
        from .expr import detect_dispatch
        its = out.setdefault(starts[i], [])
        have = {one[0] for one in its}
        found = [(at, imm, None) for at, (_recv, imm) in detect_dispatch(
            _decoded(image, ranges[i], bad)).items() if at not in have]
        its += found if len(found) >= len(loads) else [(at, None, None) for at in loads]
        its.sort(key=lambda one: one[0])
    return out


def _decoded(image, cr, bad: list) -> list:
    """The rows of a whole range, or none of them and its pc in `bad`."""
    try:
        return disassemble_range(image, cr, cr.size or 512)
    except (MissingDisassembler, UnsupportedArch):
        raise
    except Exception:
        bad.append(cr.pc_offset)        # one range must not hide the others' calls
        return []


def _a64_index(words, first: int, i: int) -> int | None:
    """What the words before word `i` add to the class id in x0 to make the index in x30,
    or None where they are not as the compiler writes them: an `add` or `sub` of an
    immediate, a `mov` where it is 0, or an `add` of a register set to a constant right
    before. `first` is where the function starts."""
    w = words[i - 1] if i > first else 0
    if w & 0xBF8003FF == 0x9100001E:            # add or sub x30, x0, #imm
        v = ((w >> 10) & 0xFFF) << (12 if (w >> 22) & 1 else 0)
        return -v if (w >> 30) & 1 else v
    if w == 0xAA0003FE:                         # mov x30, x0
        return 0
    if w & 0xFFE0FFFF != 0x8B00001E:            # add x30, x0, xN
        return None
    reg, halves = (w >> 16) & 31, []
    for j in range(i - 2, max(first - 1, i - 6), -1):
        w = words[j]
        if w & 31 != reg or not w >> 31:
            return None
        top, opc, at = (w >> 23) & 0x3F, (w >> 29) & 3, 16 * ((w >> 21) & 3)
        half = (w >> 5) & 0xFFFF
        if top == 0x25 and opc == 3:            # movk, sixteen bits of the number
            halves.append((at, half))
            continue
        if top == 0x25 and opc in (0, 2):       # movn, movz
            v = half << at if opc else ~(half << at)
        elif top == 0x24 and opc == 1 and (w >> 5) & 31 == 31:
            v = _bitmask_imm(w)                 # orr xN, xzr, #imm
            if v is None:
                return None
        else:
            return None
        for at, half in reversed(halves):
            v = v & ~(0xFFFF << at) | half << at
        v &= (1 << 64) - 1
        return v - (1 << 64) if v >> 63 else v
    return None


def _a64_stated(image, cr, words, i: int, bad: list) -> int | None:
    """_stated_class of the call whose load is word `i` of the range `cr`. Most take the
    class id out of an object right before (`ubfx x0, xN, #0xc, #0x14`), and only where a
    number was put in x0 after that is the range decoded."""
    for j in range(i - 2, max(cr.pc_offset // 4 - 1, i - 2 - _CID_ROWS), -1):
        w = words[j]
        if w & 0xFFFFFC1F == 0xD34C7C00:
            return None
        if w & 0xFFE0001F == 0xD2800000:        # mov x0, #imm
            dis = _decoded(image, cr, bad)
            at = next((n for n, row in enumerate(dis) if row[0] == i * 4), None)
            return None if at is None else _stated_class(image, dis, at)
    return None


def _x64_calls(image, dis) -> list:
    """What _a64_calls says of each call through the dispatch table in the rows `dis` of
    an x86_64 range."""
    from .vmstubs import x64_thread
    slot = (x64_thread(image) or {}).get("dispatch_table")
    out = []
    for i, (at, mn, op) in enumerate(dis):
        m = _X64_CALL.search(op) if mn == "call" else None
        if m is None:
            continue
        base, index, sign, disp = m.groups()
        disp = int(disp or "0", 0)
        load = tuple(dis[i - 1][1:3]) if i else None
        if index != "rcx" or disp % 8 or slot is None or load != (
                "mov", f"{base}, qword ptr [r14 + 0x{slot:x}]"):
            out.append((at, None, None))
        else:
            imm = disp // 8
            out.append((at, -imm if sign == "-" else imm, _stated_class(image, dis, i)))
    return out


def _stated_class(image, dis, i: int) -> int | None:
    """The class id the code puts as a number in the register the call at row `i` takes it
    from, or None where the rows before it do not show that one runs into the other."""
    arch = arch_name(image)
    names = _CID_REG[arch]
    for j in range(i - 1, max(-1, i - 2 - _CID_ROWS), -1):
        _at, mn, op = dis[j]
        if not names.search(op):
            continue
        reg, _comma, value = op.partition(", ")
        if arch == "arm64":
            if mn in ("add", "sub", "mov") and reg == "x30":
                continue                            # the index row itself
            value = value.removeprefix("#")
        if mn != "mov" or not names.fullmatch(reg) or not re.fullmatch(
                r"0x[0-9a-f]+|\d+", value):
            return None
        kinds = row_kinds(image, dis)
        after = {row[0] for row in dis[j + 1:i + 1]}
        if any(k is not None for k, _t in kinds[j:i]) or any(
                t in after for _k, t in kinds) or any(
                indirect_call(image, a, m) for a, m, _o in dis[j:i]):
            return None
        return int(value, 0)
    return None


def selector_sites(image, imm: int) -> tuple:
    """({pc of a function: [the call sites in it through the dispatch table at the
    immediate `imm`]}, [pcs of the ranges that would not decode])."""
    found, bad = _calls_at(image, {imm})
    return {pc: [at for at, _imm in its] for pc, its in found.items()}, bad


def selectors_called(image, imms) -> set:
    """Those of the immediates `imms` that a call through the dispatch table goes by, in
    one pass over the code. A range that will not decode shows no call."""
    found, _bad = _calls_at(image, set(imms), False)
    return {imm for its in found.values() for _at, imm in its}


def _calls_at(image, imms: set, every: bool = True) -> tuple:
    """({pc of a range: [(a call through the dispatch table in it, its immediate)]} for
    the immediates `imms`, [pcs of the ranges that would not decode]). Without `every`
    one call at each of them is enough.

    Not read off the graph, which reads much more. Of an x86_64 image only ranges with
    the bytes of such a call in them are decoded."""
    from .dispatch import ORIGIN_ELEMENT
    arch_name = require_decoder(image)
    if arch_name not in ORIGIN_ELEMENT:
        raise UnsupportedArch(f"the virtual calls of {arch_name} are not read, so no "
                              "line prints a selector of this binary")
    bad: list = []
    if arch_name == "arm64":
        calls = _in_release(_a64_calls)(image, a64_words(image.text), bad)
    else:
        calls, left = {}, set(imms)
        for cr, near in _x64_near(image, imms):
            if every or not left.isdisjoint(near):
                its = calls[cr.pc_offset] = _x64_calls(image, _decoded(image, cr, bad))
                left.difference_update(imm for _at, imm, _cid in its)
    out = {}
    for pc, its in calls.items():
        got = [(at, imm) for at, imm, _cid in its if imm in imms]
        if got:
            out[pc] = got
    return out, bad


#: FF /2 with a SIB byte after it, and a displacement of no, 8 or 32 bits.
_X64_TABLE_CALL = re.compile(rb"\xff[\x14\x54\x94]")


def _x64_near(image, imms: set) -> list:
    """[(a range of an x86_64 image, those of `imms` that the bytes of a
    `call [table + class id * 8 + imm * 8]` in it can be of)], for each that has any."""
    text, hits, out = image.text, [], []
    for m in _X64_TABLE_CALL.finditer(text):
        at = m.start()
        sib, size = text[at + 2:at + 3], {0x14: 0, 0x54: 1, 0x94: 4}[text[at + 1]]
        if sib and sib[0] >= 0xC0:                      # scale 8
            disp = int.from_bytes(text[at + 3:at + 3 + size], "little", signed=True)
            if not disp % 8 and disp // 8 in imms:
                hits.append((at, disp // 8))
    for cr in image.all_ranges:
        i = bisect_left(hits, (cr.pc_offset,))
        j = bisect_left(hits, (cr.pc_offset + (cr.size or 512),))
        if i < j:
            out.append((cr, {imm for _at, imm in hits[i:j]}))
    return out


def _bitmask_imm(w: int):
    """The value of an arm64 logical immediate (DecodeBitMasks), or None."""
    sf, n, immr, imms = w >> 31, (w >> 22) & 1, (w >> 16) & 63, (w >> 10) & 63
    if not sf and n:
        return None
    combined = (n << 6) | (~imms & 63)
    length = combined.bit_length() - 1
    if length < 1:
        return None
    size = 1 << length
    levels = size - 1
    s, r = imms & levels, immr & levels
    if s == levels:
        return None
    elem = (1 << (s + 1)) - 1
    elem = ((elem >> r) | (elem << (size - r))) & ((1 << size) - 1)
    width = 64 if sf else 32
    v = 0
    for i in range(width // size):
        v |= elem << (i * size)
    return v


def _words_edges(idx: CallIndex, src: int, targets: list, nblr: int, starts: set,
                 keep: set = None) -> None:
    """The direct edges and the `blr` count of one range, as read off its words."""
    seen = set()
    for t in targets:
        _direct_edge(idx, src, t, starts, seen, keep)
    if nblr:
        idx.indirect[src] = idx.indirect.get(src, 0) + nblr


def _direct_edge(idx: CallIndex, src: int, t: int, starts: set, seen: set,
                 keep: set = None) -> None:
    """Record `src` calling `t`, once per pair, or count it when `t` is not a range.
    With `keep`, an edge is recorded only when `t` is in it."""
    if t in starts:
        if t not in seen and (keep is None or t in keep):
            seen.add(t)
            idx.callees.setdefault(src, []).append(t)
            idx.callers.setdefault(t, []).append(src)
    else:
        idx.unresolved += 1


def _far_pool_hit(words: A64Words, first: int, nwords: int, fn_set: set) -> bool:
    """Whether any load off a far pool base in this window could name a function.

    A far load is two instructions, `add xD, x27, #hi` then `ldr xT, [xD, #lo]`. The
    second does not mention x27, so it is not a candidate and the whole window is walked.

    A base may be forgotten here only where the decoded path forgets it too, or an edge
    would be lost. The decoded path drops a base whenever an instruction's first operand
    spells that register, which includes a store or a compare that only reads it. Here a
    base is dropped only when a 64-bit load writes it, which is one of those cases. Dart
    builds a far load as `add x16, x27, #hi` then `ldr x16, [x16, #lo]`, reusing x16 at
    once, and dropping the base there keeps a later unrelated load off x16 from reading as
    a pool entry.

    Register 31 is never dropped. As a load destination it is spelled `xzr` and as a base
    `sp`: `add sp, x27, #hi; ldr xzr, [x0]; ldr x1, [sp, #8]` still reads through sp in
    the decoded path. An SVE load off a far base goes unread for the reason _read_words
    gives.
    """
    far = {}
    data = words.words
    for i in range(first, first + nwords):
        w = data[i]
        base = _word_add_pp(w)
        if base is not None:
            if base[0] != _PP:                # x27 itself is read directly, never as a base
                far[base[0]] = base[1]
            continue
        if not far:
            continue
        ld = _word_load(w)
        if ld is None:
            continue                          # not an ldr or ldur the decoded path resolves
        if ld[0] in far and far[ld[0]] + ld[1] in fn_set:
            return True
        rt = w & 31
        if rt != 31 and rt in far and _word_loads_x(w):
            del far[rt]                       # read first, then overwritten, as decoded
    return False


class _RangeWords(NamedTuple):
    """One range as read off its raw words, and whether it still needs a decode."""
    targets: list          # bl targets in instruction order
    nblr: int              # blr sites
    need_pool: bool        # a pool load may name a function


def _read_words(words: A64Words, image, cr, fn_offsets: set) -> _RangeWords:
    """Read one range off its raw words, in the window disassemble_range reads: `size or
    512` bytes capped at MAX_INSNS instructions.

    need_pool is set for a pool load, direct or far, whose offset is an entry that names a
    function. A missed one would read as "nothing calls this", so pool loads are read with
    _word_load and _word_add_pp, which read what the decoded path does for every scalar
    and floating point `ldr`, `ldur` and `add` from x27.

    They do not read the scalable forms: SVE `ldr z0, [x27]` and `ldr p0, [x27]`, and SME
    `ldr za[w12, 0], [x27]`, which the decoded path would resolve at displacement zero.
    Dart AOT emits none of them, and a vector, predicate or matrix loaded from the pool
    would not be a function reference.
    """
    end = min(len(image.text), cr.pc_offset + (cr.size or 512))
    nwords = min(max(0, end - cr.pc_offset) // 4, MAX_INSNS)
    targets, nblr, far, need_pool = [], 0, False, False
    for i, w in words.window(cr.pc_offset, nwords):
        if (w & 0xFC000000) == A64_BL:
            imm = w & 0x03FFFFFF
            if imm & 0x02000000:
                imm -= 0x04000000
            targets.append(i * 4 + imm * 4)
        elif (w & 0xFFFFFC1F) == A64_BLR:
            nblr += 1
        elif ((w >> 5) & 31) == _PP and fn_offsets and not need_pool:
            ld = _word_load(w)
            if ld is not None:
                need_pool = ld[1] in fn_offsets
            elif _word_add_pp(w) is not None:
                far = True                   # the load that uses it is not a candidate
            # Anything else with 27 in bits 5-9 is not an ldr, ldur or add from the pool,
            # the only three the decoded path resolves.
        # What is left is a pool word nothing asked about (no function entries, or the
        # range already needs a decode) or a 0xD6 word that is not a plain blr: ret, br,
        # or blraaz and its kin, which the decoded path does not count either.
    if far and not need_pool:
        need_pool = _far_pool_hit(words, cr.pc_offset // 4, nwords, fn_offsets)
    return _RangeWords(targets, nblr, need_pool)


# ---------------------------------------------------------------------------
# The function table
# ---------------------------------------------------------------------------

def _graph(image, fr, only) -> CallIndex:
    """build_index for `functions` and `xrefs`: the whole graph, or the part about the
    ranges in `only`.

    A session keeps the whole graph and never a part, so that a part is never read as
    the whole. The whole one also answers for a part, which holds the same edges for
    its ranges. The exception is an image with a range that would not decode: the whole
    graph drops that range's calls and names it in a note, where a part might never
    have tried it. The part is then built here, as it is outside a session."""
    if only is None:
        return build_index(image, fr)
    if in_session():
        whole = build_index(image, fr)
        if not whole.undecodable:
            return whole
    return build_index(image, fr, only=only)


@dataclass
class Func:
    pc_offset: int
    size: int
    name: str = ""
    origin: str = "anonymous"   # snapshot | symtab | signature | anonymous
    library: str = ""
    callers: int = 0
    callees: int = 0
    indirect: int = 0
    #: The functions with a call through the dispatch table that may land here, where no
    #: other name's selector is at the offset of the call. None where the snapshot does
    #: not say, and nothing else does (CallIndex.unknown).
    virtual_callers: int | None = 0
    virtual_shared: int = 0     # the others: with a call at an offset more names share
    virtual_open: bool = False  # more may land here, and the table does not say which
    overloads: int | None = 0   # how many functions can be where those calls go, at most
    #: The virtual address, which names the range when it has no name; see sub_label.
    va: int | None = None

    @property
    def label(self) -> str:
        return self.name or f"sub_0x{self.pc_offset if self.va is None else self.va:x}"


def virtual_count(f: Func) -> str:
    """The virtual callers of a row as `functions` and index.txt print them: how many
    there are, `N+` where more may be, and `?` where it is not known."""
    if f.virtual_callers is None:
        return "?"
    if f.virtual_shared or f.virtual_open:
        return f"{f.virtual_callers}+"
    return str(f.virtual_callers)


#: Where a name came from, strongest evidence first.
#:
#: `snapshot` was serialized into the binary. `symtab` came from the ELF symbol table on a
#: dwarf_stack_traces_mode build. `roots` is a runtime stub placed through a table
#: generated per release, either by its index in the snapshot's object store root run
#: (objstore.py, #234), or by its index in the vm snapshot's root run and the bytes it
#: shares with the isolate's copy (vmstubs.py, #462). `signature` was matched against a
#: reference binary and is an inference.
ORIGINS = ("snapshot", "shared", "symtab", "roots", "signature", "anonymous")


@kept
def range_names(image, fr, matched: dict = None) -> dict:
    """pc -> (name, origin) for every range that has a name, the ones `functions` prints.

    `matched` is a signature match (pc -> Match), whose names are inferences and carry
    the mark that says so. Shared by `functions` and `xrefs`, so the two call a range by
    the same name."""
    from .disasm import function_name_by_pc, shared_bodies
    from .fill import NAME_CUT, visible
    from .signatures import MARK

    snapshot_names = set()
    for ref, name_ref, _ow, _kt in fr.functions:
        cr = image.code_ranges.get(ref)
        if fr.names.get(name_ref, "") and cr is not None:
            snapshot_names.add(cr.pc_offset)
    symtab = image.symbol_names or {}
    roots = stub_names(image, fr, getattr(image, "epoch", None))
    roots.update(vm_stub_names(image, roots))
    names = function_name_by_pc(image, fr)
    matched = matched or {}
    out = {}
    shared = shared_bodies(image, fr)
    for pc in set(names) | set(matched):
        nm = names.get(pc, "")
        if nm and pc in shared and pc not in shared.named:
            # Several functions of different names: the label says so (shared_label).
            out[pc] = (nm, "shared")
        elif nm and pc in snapshot_names:
            out[pc] = (nm, "snapshot")
        elif nm and pc in symtab:
            out[pc] = (nm, "symtab")
        elif nm and pc in roots:
            out[pc] = (nm, "roots")
        elif pc in matched:
            out[pc] = (visible(matched[pc].name, limit=NAME_CUT) + MARK,     # #74, #94
                       "signature")
        elif nm:
            out[pc] = (nm, "snapshot")
    return out


def owner_class(fr, owner):
    """The Class a function's owner stands for. Function.owner is a Class or a
    PatchClass, and a PatchClass wraps the class it stands for (raw_object.h, its first
    ref), as fillwalk reads it for Field.owner. Without this a function behind a
    PatchClass would have no class and no library (#447)."""
    return getattr(fr, "patch_class", {}).get(owner, owner)


#: The library the kernel moves deduplicated mixin applications into. It is not where
#: their code was written, so a function placed there is placed again by its script.
MIXIN_DEDUP = "dart:mixin_deduplication"


def script_libraries(fr) -> dict:
    """Each Script ref mapped to the url of the one library the snapshot shows it is in:
    the library whose url is the script's own, or else the only library whose classes
    carry that script (a part file). A script with no such library, or with two, is left
    out: Library.used_scripts would say, but an AOT snapshot keeps it null (#447)."""
    urls = set(fr.library_urls.values())
    by_class = {}
    for cls, sc in fr.class_script.items():
        lib = fr.library_urls.get(fr.class_library.get(cls))
        if lib and lib != MIXIN_DEDUP:
            by_class.setdefault(sc, set()).add(lib)
    out = {sc: next(iter(libs)) for sc, libs in by_class.items() if len(libs) == 1}
    out.update({sc: u for sc, u in fr.script_urls.items()
                if u in urls and u != MIXIN_DEDUP})
    return out


def function_script(fr, owner):
    """The Script a function was declared in: its PatchClass's when its owner is one,
    else its class's, as Function::script() reads it (object.cc)."""
    if owner in getattr(fr, "patch_class", {}):
        return fr.patch_script.get(owner)
    return getattr(fr, "class_script", {}).get(owner)


@kept
def range_classes(image, fr) -> dict:
    """pc -> the name of the class that owns the range's function, where the snapshot
    records one. A closure, a stub and a top-level function have none, and neither has
    a body that functions of different classes share (disasm.shared_bodies)."""
    from .disasm import shared_bodies
    cls = {ref: fr.names.get(nr, "") for ref, nr, _cid, _s in fr.classes}
    owner = {ref: ow for ref, _nr, ow, _kt in fr.functions}
    shared = shared_bodies(image, fr)
    out = {}
    for ref, cr in image.code_ranges.items():
        if cr.pc_offset in shared and cr.pc_offset not in shared.classed:
            continue            # functions of several classes run this body
        nm = cls.get(owner_class(fr, owner.get(ref)))
        if nm:
            out[cr.pc_offset] = nm
    return out


#: A class name that the printed text also uses for a value: a register, a temporary,
#: an argument. `a1.f(...)` has to stay the call of a method on the argument.
_VALUE_WORD = re.compile(r"(?:[A-Za-z]{1,3}\d+|this|FP|SP|PP|THR|NULL|null|true|false)\Z")


def _library_prefixes(url: str) -> tuple:
    """The spellings a library url is told from another by, shortest first: the name of
    the dart: library or of the package (`ui`, `flutter`), then the whole path with dots
    (`flutter.src.painting.text_style`)."""
    path = url.split(":", 1)[-1]
    path = path[:-len(".dart")] if path.endswith(".dart") else path
    parts = [p for p in path.split("/") if p]
    if not parts or not all(re.fullmatch(r"[A-Za-z_]\w*", p) for p in parts):
        return ()
    return (parts[0], ".".join(parts))


def _class_spellings(fr) -> dict:
    """class ref -> how a callee names the class: its name, behind a library prefix
    where another class has the same name and a prefix tells the two apart. A class
    whose name is not its own even then, or reads as a value, is left out."""
    by_name = {}
    for ref, nr, _cid, _s in fr.classes:
        nm = fr.names.get(nr, "")
        if nm and nm != "::" and not _VALUE_WORD.match(nm):
            by_name.setdefault(nm, []).append(ref)
    out = {}
    for nm, refs in by_name.items():
        if len(refs) == 1:
            out[refs[0]] = nm
            continue
        options = [_library_prefixes(fr.library_urls.get(fr.class_library.get(r)) or "")
                   for r in refs]
        for k in range(2):
            pre = [o[k] if len(o) > k else None for o in options]
            if None not in pre and len(set(pre)) == len(pre):
                out.update({r: f"{p}.{nm}" for r, p in zip(refs, pre)})
                break
    return out


def callee_names(image, fr) -> dict:
    """pc_offset -> how tier 3 prints a direct call to the function there, for the
    functions the snapshot states a class and a static bit for.

    A bare `decrypt(t1, t4)` names one of every `decrypt` in the program. The Code's
    owner is one Function, its owner one Class (`owner_class`), and its kind tag says
    whether it is static (program.static_bit, solved for per snapshot):

    * a static function, a factory included, is `Class.name`, as Dart calls it;
    * an instance function is `Class#name`, and its receiver stays the first argument.
      Dart has no word for "this class's `name`, called without dispatch", and
      `Class.name(...)` would read as a static call. `--dart` spells it `Class$h$name`.

    Left as they are: a top-level function, which has no class; a constructor, whose
    name already begins with its class; a closure; a body several functions share
    unless they agree on name, class and static bit (disasm.shared_bodies); and every
    function where the static bit does not calibrate."""
    from .disasm import shared_bodies
    from .program import _CLOSURE_KINDS, static_bit
    bit = static_bit(fr)
    if bit is None:
        return {}
    spelled = _class_spellings(fr)
    shared = shared_bodies(image, fr)
    out = {}
    for ref, nr, ow, kt in fr.functions:
        cr = image.code_ranges.get(ref)
        nm = fr.names.get(nr, "")
        if cr is None or not nm or (kt & 0x1F) in _CLOSURE_KINDS:
            continue
        pc = cr.pc_offset
        static = bool((kt >> bit) & 1)
        if pc in shared and not (pc in shared.named and pc in shared.classed
                                 and shared.static.get(pc) is static):
            continue
        cls = spelled.get(owner_class(fr, ow))
        if not cls:
            continue
        own = cls.rsplit(".", 1)[-1]
        if nm == own or nm.startswith(own + "."):
            continue                    # a constructor: `Logger.`, `Uri.parse`
        out[pc] = f"{cls}.{nm}" if static else f"{cls}#{nm}"
    return out


def _unshare_libraries(image, fr, lib_by_pc: dict, lib_by_ref: dict) -> None:
    """Take out of `lib_by_pc` every body whose functions are not all of one library
    (disasm.shared_bodies): the library of the one that owns the Code is not the
    body's."""
    from .disasm import shared_bodies
    owner = {ref: ow for ref, _nr, ow, _kt in fr.functions}
    for pc, refs in shared_bodies(image, fr).items():
        if pc in lib_by_pc and len({lib_by_ref.get(owner_class(fr, owner.get(r)))
                                    for r in refs}) > 1:
            del lib_by_pc[pc]


def function_table(image, fr, hdr=None, sigs: str = None, only=None) -> tuple:
    """Every code range in the image as a Func. Returns (rows, graph_error, notes).

    `only` is a test on a row's name, origin and library, the columns that need no call
    graph. With it the graph is built for the rows it keeps (build_index's `only`), and
    every other row has None in its call columns.

    `notes` is a list of gaps the caller should print beside the table: ranges that were
    dropped from the graph, or a library attribution that could not be made.

    `graph_error` is None when the call graph was built, and the exception when it could
    not be: capstone is an optional extra, and an architecture may have no decoder. It is
    returned and not raised because the names, sizes and libraries come from the snapshot
    and are still right. The caller has to say that the call columns are missing, since
    their zeros would read as "nothing calls this".

    A session keeps the whole table and reads a narrowed query off it: the rows `only`
    keeps hold the same counts in both, and the caller prints no others. `_graph` says
    when that is not so, and the narrowed table is then built as it is outside a session.
    """
    if only is not None and not sigs and in_session():
        whole = _table(image, fr, hdr, None, None)
        if whole[3]:
            return whole[:3]
    return _table(image, fr, hdr, sigs, only)[:3]


@kept
def _table(image, fr, hdr, sigs, only) -> tuple:
    """function_table's rows, error and notes, and whether every range decoded."""
    matched = {}
    if sigs:
        from .signatures import library_for, match
        try:
            matched = match(image, fr, library_for(fr, sigs))
        except (MissingDisassembler, UnsupportedArch):
            matched = {}      # reported once below, through graph_error

    # function pc -> owning library, through the class that owns the function
    lib_by_pc = {}
    notes = []
    if hdr is not None:
        try:
            from .program import build_program
            prog = build_program(fr, hdr)
            lib_by_ref = {k.ref: k.library for k in prog.classes if k.library}
            placed = None
            for ref, _nr, ow, _kt in fr.functions:
                cr = image.code_ranges.get(ref)
                lib = lib_by_ref.get(owner_class(fr, ow))
                if cr is not None and lib == MIXIN_DEDUP:
                    # A mixin application's code was written in the mixin's library, and
                    # the dedup library would count it as Dart's own. Where its script
                    # proves no library, the synthetic one is kept.
                    if placed is None:
                        placed = script_libraries(fr)
                    lib = placed.get(function_script(fr, ow), lib)
                if cr is not None and lib:
                    lib_by_pc[cr.pc_offset] = lib
            _unshare_libraries(image, fr, lib_by_pc, lib_by_ref)
        except JadartError as e:
            # Every function then prints with no library, as it would for a snapshot that
            # records none, so the note says why. Anything that is not a JadartError is a
            # defect in this program and propagates to the caller.
            lib_by_pc = {}
            notes.append(f"library attribution unavailable: {e}")

    named = range_names(image, fr, matched)
    out = []
    for cr in image.all_ranges:
        pc = cr.pc_offset
        nm, origin = named.get(pc, ("", "anonymous"))
        out.append(Func(pc_offset=pc, size=cr.size, name=nm, origin=origin,
                        va=va_of(image, pc), library=lib_by_pc.get(pc, "")))
    wanted = None if only is None else {f.pc_offset for f in out if only(f)}

    graph_error = None
    try:
        idx = _graph(image, fr, wanted)
    except (MissingDisassembler, UnsupportedArch) as e:
        idx, graph_error = CallIndex(), e
    notes += graph_notes(image, idx)
    counts, share = idx.caller_counts(), idx.overloads()
    for f in out:
        pc = f.pc_offset
        if wanted is not None and pc not in wanted:
            f.callers = f.callees = f.indirect = f.virtual_callers = f.overloads = None
            f.virtual_shared = f.virtual_open = None
            continue
        f.callers = len(idx.callers.get(pc, ()))
        f.callees = len(idx.callees.get(pc, ()))
        f.indirect = idx.indirect.get(pc, 0)
        f.virtual_callers, f.virtual_shared = counts.get(pc, (0, 0))
        f.overloads = share.get(pc, 0)
        f.virtual_open = pc in idx.unknown or pc in idx.twins
        if pc in idx.unknown and not f.virtual_callers:
            f.virtual_callers = f.overloads = None
    out.sort(key=lambda f: f.pc_offset)
    return out, graph_error, notes, not idx.undecodable


class Use(NamedTuple):
    """How a function comes to use what a pattern names (`users`)."""
    kind: str       # "loads" a string or constant, "refers to" or "calls" a function
    what: str       # the label of the pool entry, or the name of the function
    at: int         # the pool offset, or the pc of the function
    #: The pcs of the functions between, nearest first. () where its own body has the
    #: instruction.
    through: tuple = ()


def users(image, fr, patterns, depth: int = 0, matched: dict = None,
          given: dict = None, read: list = None) -> tuple:
    """({pc: [[Use, ...] for each pattern]} of the functions that use every one of
    `patterns`, [how many use each]), for `functions --uses`.

    A body uses a pattern when it loads a pool entry whose label has the text in it,
    calls a function whose name has it, or loads a reference to such a function (a
    closure it hands on). Case is not told apart, as with `functions -f`. With `depth`,
    a function uses what the functions it calls or refers to use, up to that many steps
    away, and its uses are the nearest ones. `given` is what a reader named, pc -> name
    (notes.py): a function is found by that as well, and the use still says the name the
    binary has, or the address. A pattern nothing used has in it as typed is read as a
    regular expression (pattern.py), and then goes into `read`.

    What a call through the dispatch table or a register may reach is not followed: that
    would give a function the uses of every override of a selector it calls. So a function
    can use a thing and be missing here, and one that is here holds the instruction."""
    from .disasm import build_pool_map, pool_xrefs, sub_label
    from .fill import printable, quoted
    from .pattern import expression
    given = given or {}
    idx = _graph(image, fr, None)
    pool = build_pool_map(fr, getattr(image, "arch", None), image)
    labels = {off: pool.held.text(off, pool.get(off)) or ""
              for off in (pool_byte_offset(i, getattr(image, "arch", None))
                          for i, (kind, _v) in enumerate(fr.pool) if kind == "ref")}
    names = {pc: nm for pc, (nm, _origin) in range_names(image, fr, matched).items()}
    # target -> the functions that call it, and those that load a reference to it. The
    # graph's own pool pairs are matched by name, so they are left out (CallIndex).
    calls = {t: [c for c in cs if (c, t) not in idx.pool]
             for t, cs in idx.callers.items()}
    refers = {t: sorted({c for c, _at in at}) for t, at in idx.pool_refs.items()}

    def using(has) -> dict:
        """pc -> the uses of what `has` holds for the text of."""
        found: dict = {}
        # A slot that holds a Function is read below, by the function's own name.
        hits = {off: lab for off, lab in labels.items()
                if has(lab) and not lab.startswith("&")}
        for off, ranges in sorted(pool_xrefs(image, hits).items()):
            for cr in ranges:
                found.setdefault(cr.pc_offset, []).append(
                    Use("loads", hits[off], off))
        for t in sorted({*names, *given}):
            nm = names.get(t)
            if nm and has(nm) or t in given and has(given[t]):
                nm = nm or sub_label(image, t)
                for kind, by in (("calls", calls), ("refers to", refers)):
                    for c in by.get(t, ()):
                        found.setdefault(c, []).append(Use(kind, nm, t))
        return found

    out, count = None, []
    for pattern in patterns:
        want = {p.lower() for p in (pattern, printable(pattern), quoted(pattern)[1:-1])}
        found = using(lambda text: any(w in text.lower() for w in want))
        rx = expression(pattern, fold=True) if not found else None
        if rx is not None:
            found = using(rx.search)
            if found and read is not None:
                read.append(pattern)
        near = sorted(found)
        for _ in range(depth):
            reached: dict = {}
            for t in near:
                for c in (*calls.get(t, ()), *refers.get(t, ())):
                    if c not in found:
                        reached.setdefault(c, t)
            for c, t in reached.items():
                found[c] = [u._replace(through=(t, *u.through)) for u in found[t]]
            near = sorted(reached)
        count.append(len(found))
        out = ({pc: [us] for pc, us in found.items()} if out is None else
               {pc: [*out[pc], found[pc]] for pc in out if pc in found})
    return out or {}, count


class Through(NamedTuple):
    """The calls at one offset of the dispatch table that may land on a function."""
    imm: int            # the immediate the calls add to the class id
    names: dict         # the names of the functions that can be there: how many have it
    sites: dict         # pc of a function -> [the addresses of its calls]
    sure: bool          # the calls land on this function and on no other

    @property
    def shared(self) -> bool:
        """Whether the calls may be of a selector with another name."""
        return not self.sure and len(self.names) > 1

    @property
    def implementations(self) -> int:
        """How many functions can be where the calls go."""
        return 1 if self.sure else sum(self.names.values())


class Callers(NamedTuple):
    """Who calls a function, as far as the image says (callers_of)."""
    direct: list        # the pcs of the functions with a direct call or a reference
    virtual: list       # a Through for each offset, the ones only its name has first
    unknown: str | None     # why the calls through the table are not known, or None
    twins: bool         # a call may land here that is not listed (CallIndex.twins)
    #: Where the snapshot does not say which calls: (how many calls, in how many
    #: functions) find its code for some class. No other call can land on it.
    at_most: tuple | None

    def unsaid(self) -> list:
        """What the list of the virtual calls leaves open, a line each."""
        out = []
        if self.unknown:
            out.append(f"not known which {'other ' if self.virtual else ''}virtual calls "
                       f"may land here: {self.unknown}")
        if self.at_most:
            calls, fns = self.at_most
            out.append(f"at most {calls:,} virtual call{'' if calls == 1 else 's'} in "
                       f"{fns:,} function{'' if fns == 1 else 's'} can land here")
        if self.twins:
            out.append(f"{'more ' if self.virtual else ''}virtual calls may land here: a "
                       "function with the same code may have lost its name")
        return out


def callers_of(image, fr, targets) -> tuple:
    """({pc of `targets`: its Callers}, [what the lists leave out, a line each]), for the
    `xrefs` of a function.

    A direct entry calls this function. A virtual one calls a selector at an offset where
    this function can be, and lands on it only for the classes that run it. The two are
    kept apart so that a reader can tell which is certain."""
    idx = _graph(image, fr, set(targets))
    return callers_in(image, fr, idx, targets), graph_notes(image, idx)


def callers_in(image, fr, idx: CallIndex, targets) -> dict:
    """callers_of's answer, out of a graph that has the functions of `targets`."""
    from .dispatch import placement
    found, place, out = idx.virtual_callers(targets), None, {}
    for pc in targets:
        through = []
        for imm, callers in sorted(found[pc].items()):
            fixed = {c: [at for at in ats if at in idx.fixed]
                     for c, ats in callers.items()}
            rest = {c: [at for at in ats if at not in idx.fixed]
                    for c, ats in callers.items()}
            for sites, sure in ((fixed, True), (rest, imm in idx.lone)):
                sites = {c: ats for c, ats in sorted(sites.items()) if ats}
                if sites:
                    through.append(Through(imm, idx.sel_names.get(imm, {}), sites, sure))
        through.sort(key=lambda t: (not t.sure, t.shared))
        why, most = idx.why_unknown(pc), None
        if why is not None and not idx.gap:
            place = place or placement(image, fr)
            most = _at_most(image, fr, idx, pc, place)
        out[pc] = Callers(list(idx.callers.get(pc, ())), through, why, pc in idx.twins,
                          most)
    return out


def _at_most(image, fr, idx: CallIndex, pc: int, place) -> tuple | None:
    """(how many of the virtual calls in `idx`, in how many functions) find the code at
    `pc` in the cell of some class that can have an instance, or None where that is too
    much work, as in a crafted file. `place` is the image's Placement."""
    from .dispatch import origin_element, vm_classes
    origin = origin_element(image)
    may = place.through({imm + origin for its in idx.sites.values() for _at, imm in its},
                        vm_classes(fr, getattr(image, "epoch", None)),
                        [s for s, at in enumerate(image.pcs) if at == pc])
    if may is None:
        return None
    here = [sum(idx.fixed[at] == pc if at in idx.fixed else imm + origin in may
                for at, imm in its) for its in idx.sites.values()]
    return sum(here), len(here) - here.count(0)


def call_sites(image, fr, targets) -> dict:
    """For `behavior` (#447): each target pc to {"direct": [(caller pc, site pc)],
    "virtual": [(caller pc, site pc)], "reference": [(caller pc, load pc)]}. callers_of
    gives the calling functions; this gives the instructions.

    A direct call is a `bl` word of the caller that branches to the target, read over the
    window build_index read. Where the words are not arm64 the caller's rows are decoded
    and read as build_index reads them (row_kinds), and a caller whose call is not found
    there is given with None as its site (#448).

    A pool load of a slot holding the target is a reference and not a call: a tear-off or
    a closure's function, called later or never. It is matched by the slot's own Function
    (CallIndex.pool_refs), never by name, since the graph's pool pairs give every slot of
    a name to the first function of that name.

    A virtual site is given only when it can land nowhere else: every cell of the
    dispatch table at its offset that a class has is the target, with a name or without
    one, or the code states the class."""
    want = set(targets)
    idx = _graph(image, fr, want)
    by_pc = {cr.pc_offset: cr for cr in image.all_ranges}
    words = A64Words(image.text) if arch_name(image) == "arm64" else None
    out = {t: {"direct": [], "virtual": [], "reference": []} for t in want}
    decoded = {}        # caller -> [(site, target)] of its direct calls, off its rows

    def calls_of(cr):
        if cr.pc_offset not in decoded:
            dis = disassemble_range(image, cr)
            decoded[cr.pc_offset] = [(row[0], at) for row, (kind, at)
                                     in zip(dis, row_kinds(image, dis))
                                     if kind in ("call", "ccall") and at is not None]
        return decoded[cr.pc_offset]

    for t in want:
        for c in idx.callers.get(t, ()):
            cr = by_pc.get(c)
            if words is None or cr is None or c % 4:
                sites = ([pc for pc, at in calls_of(cr) if at == t]
                         if words is None and cr is not None else [])
                if sites or (c, t) not in idx.pool:
                    out[t]["direct"] += [(c, pc) for pc in sites or [None]]
                continue
            end = min(len(image.text), c + (cr.size or 512))
            nwords = min(max(0, end - c) // 4, MAX_INSNS)
            for i, w in words.window(c, nwords):
                if (w & 0xFC000000) == A64_BL:
                    imm = w & 0x03FFFFFF
                    if imm & 0x02000000:
                        imm -= 0x04000000
                    if i * 4 + imm * 4 == t:
                        out[t]["direct"].append((c, i * 4))
        out[t]["reference"] = sorted(set(idx.pool_refs.get(t, ())))
    for c, sites in idx.sites.items():
        for at, imm in sites:
            t = idx.fixed[at] if at in idx.fixed else idx.lone.get(imm)
            if t in want:
                out[t]["virtual"].append((c, at))
    for t in want:
        out[t]["virtual"].sort()
    return out
