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

A virtual call goes through the dispatch-table register, and its selector is recovered
from the table, so those sites are attributed by selector. A closure call through a
captured context stays unresolved.
"""
from __future__ import annotations

import re
from bisect import bisect_left
from collections import Counter
from dataclasses import dataclass, field, replace
from itertools import compress
from typing import NamedTuple

from .branches import arch_name, indirect_call, row_kinds
from .errors import JadartError
from .keep import in_memory, in_session, kept, settled

from .disasm import (CodeRange, MissingDisassembler, UnsupportedArch, disassemble_range,
                     va_of, pool_byte_offset, _mem_base_disp, _add_imm_from_pp,
                     require_decoder, x64_pool_offset,
                     MAX_INSNS, A64Words, A64_BL, A64_BLR, A64_DISPATCH, _PP, _word_load,
                     _word_add_pp, _word_loadstore, _word_loads_x)
from .objstore import stub_names
from .vmstubs import vm_stub_names


@dataclass
class CallIndex:
    """Who calls whom, built in one sweep of the instructions image.

    Keyed on pc_offset throughout, the only identifier every range has: a name is
    optional, and a ref exists only for functions that kept their Code object.

    Direct and virtual edges are kept apart. A `bl` names one callee. A virtual site names
    a selector, which the dispatch table maps to a set of possible callees. Merged, one
    `toString` call site would add dozens of edges that look the same as direct calls.
    """
    callers: dict = field(default_factory=dict)    # target pc -> [caller pc, ...]
    callees: dict = field(default_factory=dict)    # caller pc -> [target pc, ...]
    indirect: dict = field(default_factory=dict)   # caller pc -> register call sites
    unresolved: int = 0                            # a call to no range start

    # virtual dispatch, resolved through the serialized dispatch table
    sites: dict = field(default_factory=dict)      # caller pc -> [(blr addr, sel off)]
    may_call: dict = field(default_factory=dict)   # caller pc -> {possible target pc}
    may_be_called_by: dict = field(default_factory=dict)   # target pc -> {caller pc}
    sel_targets: dict = field(default_factory=dict)        # sel off -> {target pc}
    virtual_sites: int = 0                         # blr sites attributed to a selector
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


@kept
def own_names(fr):
    """`fr` as the call graph reads names out of it: with this snapshot's own strings and
    without its base objects' (baseobjects.py).

    The graph finds two kinds of edge by name. A pool slot that names a function is an
    edge to the first function of that name (build_index), and a virtual site's targets
    are the functions of whichever name most rows in reach of its offset carry
    (selector_targets). `==`, `[]`, `[]=`, `get:length` and `<anonymous closure>` are
    base strings on every release that has a vm snapshot, and many functions share
    them. With those names the vote returns larger sets for the same sites and is no
    more often right, and more ranges have to be decoded for edges that are then
    dropped. So the graph leaves the base names out until its edges come from the
    table's rows. Every other reader of `fr` gets them. The pool map the graph reads is
    built over this as well."""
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


def selector_targets(image, fr, offsets, extra_names: dict = None,
                     reach: set = None, ctx: tuple = None) -> dict:
    """Selector call-site immediate -> the set of functions a site could reach.

    The dispatch table maps array index k to a code_index, and `k = cid +
    selector_offset`, so walking every class id at one selector offset gives every
    implementation the runtime could land on. Only the offsets passed in, those seen at
    call sites, are resolved.

    The table is packed, and unrelated (class, selector) pairs share its rows, so the walk
    also returns functions that have nothing to do with the selector. They are filtered by
    name, as dispatch.build_selector_map does: every real implementation of a selector has
    the same method name, so the most common name among the candidates is taken as the
    selector and the other rows are dropped.

    The vote needs names, and an `--obfuscate` build has almost none. `extra_names` (pc ->
    name) supplies those from signature matching.

    `reach` (a set of pcs) passes over every offset whose candidates cannot include one of
    them: a pc is a candidate at an offset only through a row k that holds it, at the
    class id `k - sel`. The offsets that are kept get the whole vote, so their sets are
    the ones the call without `reach` returns, which an overload count needs.

    `ctx` is what _selector_ctx returned for the same `reach`, for a caller that has
    already read the table once.
    """
    from .dispatch import ORIGIN_ELEMENT_ARM64
    if not offsets:
        return {}
    if ctx is None:
        ctx = _selector_ctx(image, fr, reach)
    if ctx is None:
        return {}
    entries, slot_name, cids, cidset, rows = ctx
    pcs = image.pcs
    npc, nrows = len(pcs), len(entries)
    offsets = list(offsets)

    def vote(ci):
        """What the function a cell holds votes with: its method name, None for no
        function or no name. The vote compares method names, so the class qualifier of
        a matched `Class.method` comes off."""
        if ci is None or not 0 < ci <= npc:
            return None
        nm = slot_name.get(ci - 1) or ""        # slot = code_index - 1
        if not nm and extra_names:
            nm = extra_names.get(pcs[ci - 1], "").rsplit(".", 1)[-1]
        return nm or None

    # The whole graph votes at every offset its sites use, over every class id, and
    # read cell by cell that was a third of its time. So the vote of every cell is
    # read once, and an offset's candidates are cut out of that list: a slice for each
    # stretch of class ids, less the numbers in it that are no class's. Not for a few
    # offsets, where reading every cell of the table costs more than the votes.
    whole = len(offsets) * len(cids) >= nrows + npc
    votes = stretches = None
    out = {}
    for off in offsets:
        sel = off + ORIGIN_ELEMENT_ARM64        # call-site immediate back to row space
        if rows is not None and not any(k - sel in cidset for k in rows):
            continue
        if whole and votes is None:
            by_index = {ci: vote(ci) for ci in range(1, npc + 1)}
            votes = list(map(by_index.get, entries))
            stretches, first = [], 0
            for i in range(1, len(cids) + 1):
                if i == len(cids) or cids[i] - cids[i - 1] > _STRETCH:
                    held = bytearray(cids[i - 1] + 1 - cids[first])
                    for cid in cids[first:i]:
                        held[cid - cids[first]] = 1
                    stretches.append((cids[first], bytes(held)))
                    first = i
        # The class ids whose cell at this offset is in the table, lowest first, and
        # what those cells vote, in the same order.
        low, high = bisect_left(cids, -sel), bisect_left(cids, nrows - sel)
        if votes is None:
            window = [vote(entries[cid + sel]) for cid in cids[low:high]]
        else:
            window = []
            for first, held in stretches:
                lo, hi = first + sel, first + sel + len(held)
                if hi > 0 and lo < nrows:
                    skip = max(-lo, 0)
                    cells = votes[lo + skip:hi]
                    window += compress(cells, held[skip:skip + len(cells)])
        named = Counter(window)
        named.pop(None, None)
        if not named:
            continue                            # nothing to vote with: leave unresolved
        # Same rule as dispatch.build_selector_map: a tie has no winner.
        counts = list(named.values())
        most = max(counts)
        if counts.count(most) > 1:
            continue
        winner = list(named)[counts.index(most)]
        hits, at = set(), -1
        while True:
            try:
                at = window.index(winner, at + 1)
            except ValueError:
                break
            hits.add(pcs[entries[cids[low + at] + sel] - 1])
        if hits:
            out[off] = hits
    return out


#: How far apart two class ids may be and still be read in one slice of the table
#: (selector_targets). A slice of this many cells costs about what reading one cell by
#: itself does, so no table is read slower than cell by cell, and what marks the class
#: ids in a stretch is at most this many bytes for each.
_STRETCH = 16


def _selector_ctx(image, fr, reach: set = None):
    """What selector_targets reads before it votes: (entries, slot names, class ids,
    the same as a set, and the rows holding a pc of `reach` or None), or None when the
    snapshot has no dispatch table. Separate so that a query naming one function reads
    the table once for both the questions it asks of it (_settle_dispatch)."""
    from .dispatch import _slot_names, table_entries
    entries = table_entries(image, fr)
    if not entries:
        return None
    cids = sorted({cid & 0xFFFFFFFF for _r, _n, cid, _s in fr.classes})
    cidset = set(cids)
    npc = len(image.pcs)
    rows = None
    if reach is not None:
        rows = [k for k, ci in enumerate(entries)
                if ci is not None and 0 < ci <= npc and image.pcs[ci - 1] in reach]
        if len(rows) > len(cids):
            rows = None                         # the test would cost more than the vote
    # With no row that holds a pc of `reach`, every offset is passed over and nothing is
    # voted, so the names are not read either.
    slot_name = {} if rows == [] else _slot_names(own_names(fr), image)
    return entries, slot_name, cids, cidset, rows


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
def build_index(image, fr=None, virtual: bool = True,
                extra_names: dict = None, only: set = None) -> CallIndex:
    """One pass over every code range, collecting direct, pool-mediated and virtual edges.

    A direct call whose target is not the start of a known range, or one the instruction
    word and capstone do not confirm, is counted in `unresolved` and not recorded. These
    are mostly calls into a stub's inner entries (arm32's write-barrier wrappers).

    The dispatch table is read after the sweep, so that only the selector offsets in use
    get resolved.

    On arm64 only the ranges that need operands are decoded. A `bl` is one fixed opcode,
    so direct edges come straight off the raw words (A64Words). The other two kinds need
    text: detect_dispatch reads a virtual site off decoded instructions, and a
    pool-mediated call needs its load resolved. So a range goes through capstone only when
    it holds a `blr` beside a load from the dispatch table, or a pool access that could
    name a function.

    `only` (a set of pcs) builds the part of the graph that touches those ranges and no
    more: their callers, callees and register calls, the virtual sites that may reach
    them, and the selector sets they belong to, each what the whole graph holds for them.
    Every range is still read, since any one of them may call these, but a range outside
    `only` is decoded only where a call into `only` could be in it: a pool load naming one
    of them, or a dispatch site whose offset can reach one of them (_settle_dispatch).
    Nothing about any other range is complete, its dispatch sites included.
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
    if want_virtual:
        from .expr import detect_dispatch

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

    # With `only`, a range outside it that would be decoded for its dispatch sites alone
    # is put off until the offsets that can reach `only` are known (_settle_dispatch).
    deferred = [] if only is not None and words is not None and want_virtual else None
    for cr in ranges:
        src = cr.pc_offset
        keep = None if only is None or src in only else only
        if words is not None and src % 4 == 0:
            rw = _read_words(words, image, cr, fn_offsets if keep is None else into,
                             want_virtual)
        else:
            rw = _RangeWords(None, 0, want_virtual, True, None)
        if not (rw.need_virtual or rw.need_pool):
            _words_edges(idx, src, rw.targets, rw.nblr, starts, keep)
            continue
        if deferred is not None and keep is not None and not rw.need_pool:
            # Its direct edges and `blr` count come off the words whether it is decoded or
            # not, so they are taken now, which keeps them in range order.
            _words_edges(idx, src, rw.targets, rw.nblr, starts, keep)
            deferred.append((cr, rw.last_blr))
            continue
        # detect_dispatch answers each `blr` from the instructions before it, so a range
        # decoded only for dispatch can stop at its last `blr`.
        limit = MAX_INSNS if rw.need_pool else rw.last_blr
        try:
            dis = disassemble_range(image, cr, limit)
        except (MissingDisassembler, UnsupportedArch):
            # No range can be decoded: capstone is absent, or the architecture has no
            # decoder. Skipping each range would build an empty graph, which reads as
            # "nothing calls this".
            raise
        except Exception:
            # One range that will not decode must not stop the graph, and must not vanish
            # from it either: a missing function would read as one that nothing calls.
            # Recorded by pc so that the caller can say how many and which.
            idx.undecodable.append(cr.pc_offset)
            continue
        if rw.need_virtual:
            _add_sites(idx, src, detect_dispatch(dis))
        if not rw.need_pool:
            # Decoded for detect_dispatch alone: the words already gave every `bl` and
            # `blr` in order.
            _words_edges(idx, src, rw.targets, rw.nblr, starts, keep)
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

    sel_targets = None
    if deferred:
        sel_targets = _settle_dispatch(idx, image, fr, words, deferred, only,
                                       extra_names, detect_dispatch)

    # A register call the dispatch detector could not attribute is a closure call or a
    # call through a captured context. On arm32 it can be a virtual call too, since the
    # detector reads only arm64's `blr` off x21.
    idx.opaque_sites = sum(idx.indirect.values()) - idx.virtual_sites

    if want_virtual and idx.sites:
        offsets = {off for sites in idx.sites.values() for _a, off in sites}
        if sel_targets is not None:
            idx.sel_targets = {off: sel_targets[off] for off in offsets
                               if off in sel_targets}
        else:
            idx.sel_targets = selector_targets(image, fr, offsets, extra_names,
                                               reach=only)
        for caller, sites in idx.sites.items():
            for _addr, off in sites:
                for t in idx.sel_targets.get(off, ()):
                    if only is not None and t not in only:
                        continue
                    idx.may_call.setdefault(caller, set()).add(t)
                    idx.may_be_called_by.setdefault(t, set()).add(caller)
    # The order of each set as its members alone give it, for a graph read back from
    # disk (keep.settled).
    for sets in (idx.may_call, idx.may_be_called_by, idx.sel_targets):
        for k, v in sets.items():
            sets[k] = settled(v)
    idx.pool = settled(idx.pool)
    return idx


def _add_sites(idx: CallIndex, src: int, disp: dict) -> None:
    """Record the dispatch sites detect_dispatch found in range `src`."""
    for blr_addr, (_recv, off) in disp.items():
        if off is None:
            continue
        idx.sites.setdefault(src, []).append((blr_addr, off))
        idx.virtual_sites += 1


#: How many (offset, row) tests, and then (offset, class id) votes, _settle_dispatch may
#: make before it stops narrowing and decodes every range it put off, as the whole graph
#: does. The rows are the table rows holding a pc of `only`, at most one per class id
#: (_selector_ctx), and the offsets are at most the distinct values the put-off ranges
#: spell, so on a crafted image either could reach millions. A name inherited by thousands
#: of classes is also cheaper to decode than to test.
SETTLE_TESTS = 1 << 22


def _settle_dispatch(idx: CallIndex, image, fr, words, deferred: list, only: set,
                     extra_names, detect_dispatch) -> dict:
    """Decode the put-off ranges whose dispatch sites can reach `only`, and no others.
    Returns the selector sets voted on the way (offset -> pcs), each the whole set
    selector_targets gives that offset with `reach=only`, or None when it could not narrow
    and decoded every range.

    A virtual caller count and an overload count are right only over the offsets some site
    uses, so the sites have to be known. Most of them call selectors that cannot reach
    `only`, and the table can tell which without decoding them (#353).

    A site's offset is a number the range spells: an add or sub immediate onto the class
    id, a value a move put in the register added, or nothing at all (a copy of the class
    id, offset 0). _dispatch_values reads every such number off a range's words, a
    superset of what detect_dispatch can return for it. The vote runs over those numbers,
    passing over the ones no row of `only` lines up with as selector_targets does, and a
    range is decoded when it spells an offset whose set holds a pc of `only`. A range that
    spells none of them has no site that can reach `only`, so leaving it undecoded changes
    no count of `only`'s rows.

    build_index never puts off a range that is in `only`, so their own sites, which a
    callee graph reads (graph._virtual_callees), are all there.
    """
    from .dispatch import ORIGIN_ELEMENT_ARM64
    ctx = _selector_ctx(image, fr, only)
    if ctx is not None and ctx[4] == []:
        return {}                     # no row holds a pc of `only`: no site can reach it
    values = []
    if ctx is not None and ctx[4] is not None:
        values = [_dispatch_values(words, cr.pc_offset, lim) for cr, lim in deferred]
    cand = set().union(*values) if values else set()
    if values:
        # The vote's own reach test, made first so that it can be bounded. Offsets already
        # seen at a decoded site are voted as well: the sets returned stand in for
        # selector_targets over every offset build_index saw.
        cand.update(off for ss in idx.sites.values() for _a, off in ss)
        rows, cidset = ctx[4], ctx[3]
        if len(cand) * max(1, len(rows)) > SETTLE_TESTS:
            values = []
        else:
            cand = {off for off in cand
                    if any(k - (off + ORIGIN_ELEMENT_ARM64) in cidset for k in rows)}
            if len(cand) * len(ctx[2]) > SETTLE_TESTS:
                values = []                     # and the vote over what is left
    if not values:
        # No table, no rows to narrow by, or too many: decode them all.
        for cr, lim in deferred:
            _decode_sites(idx, image, cr, lim, detect_dispatch)
        return None
    sets = selector_targets(image, fr, cand, extra_names, reach=only, ctx=ctx)
    hit = {off for off, pcs in sets.items() if not only.isdisjoint(pcs)}
    for (cr, lim), vals in zip(deferred, values):
        if not hit.isdisjoint(vals):
            _decode_sites(idx, image, cr, lim, detect_dispatch)
    return sets


def _decode_sites(idx: CallIndex, image, cr, limit: int, detect_dispatch) -> None:
    """Decode one range for its dispatch sites, as build_index's loop does."""
    try:
        dis = disassemble_range(image, cr, limit)
    except (MissingDisassembler, UnsupportedArch):
        raise
    except Exception:
        idx.undecodable.append(cr.pc_offset)
        return
    _add_sites(idx, cr.pc_offset, detect_dispatch(dis))


def selector_sites(image, imm: int) -> tuple:
    """({pc of a function: [the call sites in it through the dispatch table at the
    immediate `imm`]}, [pcs of the ranges that would not decode]).

    Not read off the graph: that decodes most of the image, and does not read a dispatch
    call of x86_64. The words of a range say whether `imm` can be in it at all, and only
    the ranges that pass are decoded and asked (expr.detect_dispatch). They are few, so
    each is read to its end, past MAX_INSNS."""
    found, bad = _sites_at(image, {imm})
    return found.get(imm, {}), bad


def _sites_at(image, imms: set) -> tuple:
    """selector_sites of each of `imms`, in one pass: ({immediate: {pc: [call sites]}},
    [pcs of the ranges that would not decode])."""
    near = _near_table_calls(image, frozenset(imms))
    may = {cr.pc_offset for ranges in near.values() for cr in ranges}
    out, bad = {}, []
    for cr in image.all_ranges:
        if cr.pc_offset not in may:
            continue
        try:
            dis = disassemble_range(image, cr, cr.size or 512)
        except (MissingDisassembler, UnsupportedArch):
            raise
        except Exception:
            bad.append(cr.pc_offset)        # one range must not hide the others' calls
            continue
        for at, imm in sorted(_table_calls(image, dis).items()):
            if imm in imms:
                out.setdefault(imm, {}).setdefault(cr.pc_offset, []).append(at)
    return out, bad


def _table_calls(image, dis) -> dict:
    """{a call site through the dispatch table in the decoded rows `dis`: its
    immediate}, on x86_64 too."""
    from .expr import _callee_rows, detect_dispatch, image_target
    with image_target(image):
        return {at: imm for at, (_recv, imm) in detect_dispatch(
            _callee_rows(image, dis, None)).items() if imm is not None}


def table_calls(image, cr) -> dict:
    """_table_calls of a whole code range."""
    return _table_calls(image, disassemble_range(image, cr, cr.size or 512))


def callers_through(image, fr, imms) -> dict:
    """{immediate: the pcs of the functions with a call through the dispatch table at
    it}, for those of `imms` that have one. It is what selector_sites says. A session
    has the whole graph of an arm64 image, and with it the calls of every immediate."""
    if not imms:
        return {}
    if in_session() and require_decoder(image) == "arm64":
        every = callers_by_immediate(image, fr)
        return {imm: every[imm] for imm in imms if imm in every}
    return {imm: set(at) for imm, at in _sites_at(image, set(imms))[0].items()}


@in_memory
def callers_by_immediate(image, fr) -> dict:
    """{immediate: the pcs of the functions with a call at it}, for an arm64 image. The
    graph reads MAX_INSNS of a function, so the longer ones are read here."""
    out: dict = {}
    for pc, sites in build_index(image, fr, extra_names=None).sites.items():
        for _at, imm in sites:
            out.setdefault(imm, set()).add(pc)
    for cr in image.all_ranges:
        if cr.size > 4 * MAX_INSNS:
            for imm in table_calls(image, cr).values():
                out.setdefault(imm, set()).add(cr.pc_offset)
    return out


def selectors_called(image, imms) -> set:
    """Those of the immediates `imms` that a call through the dispatch table goes by:
    selector_sites for many of them, in one pass over the code. A range that will not
    decode shows no call."""
    near = _near_table_calls(image, frozenset(imms))
    out, read = set(), {}
    for imm, ranges in near.items():
        for cr in ranges:
            got = read.get(cr.pc_offset)
            if got is None:
                try:
                    got = set(table_calls(image, cr).values())
                except (MissingDisassembler, UnsupportedArch):
                    raise
                except Exception:
                    got = set()
                read[cr.pc_offset] = got
            if imm in got:
                out.add(imm)
                break
    return out


def _near_table_calls(image, imms: frozenset) -> dict:
    """{immediate: the ranges that can have a call through the dispatch table at it}, for
    each of `imms`, by the bytes of the code alone."""
    from .dispatch import ORIGIN_ELEMENT
    arch_name = require_decoder(image)
    if arch_name not in ORIGIN_ELEMENT:
        raise UnsupportedArch(f"the virtual calls of {arch_name} are not read, so no "
                              "line prints a selector of this binary")
    ranges = image.all_ranges
    if arch_name != "arm64":
        return {imm: _x64_table_calls(image, ranges, imm) for imm in imms}
    words, near = A64Words(image.text), {imm: [] for imm in imms}
    for cr in ranges:
        may = imms
        if not cr.pc_offset % 4:
            rw = _read_words(words, image, cr, frozenset(), True, cr.size or 512)
            may = (imms & _dispatch_values(words, cr.pc_offset, rw.last_blr)
                   if rw.need_virtual else ())
        for imm in may:
            near[imm].append(cr)
    return near


def _x64_table_calls(image, ranges, imm: int) -> list:
    """The ranges of an x86_64 image with the bytes of `call [table + class id * 8 +
    imm * 8]` in them: FF /2 with a SIB byte of scale 8 and the displacement, which is
    8, 32 or no bits wide."""
    disp = imm * 8
    forms = []
    if -(1 << 31) <= disp < 1 << 31:
        forms.append(b"\xff\x94[\xc0-\xff]" + re.escape(disp.to_bytes(4, "little",
                                                                     signed=True)))
    if -128 <= disp < 128:
        forms.append(b"\xff\x54[\xc0-\xff]" + re.escape(disp.to_bytes(1, "little",
                                                                     signed=True)))
    if not disp:
        forms.append(b"\xff\x14[\xc0-\xff]")
    if not forms:
        return []
    hits = [m.start() for m in re.finditer(b"|".join(forms), image.text, re.S)]
    out = []
    for cr in ranges:
        i = bisect_left(hits, cr.pc_offset)
        if i < len(hits) and hits[i] < cr.pc_offset + (cr.size or 512):
            out.append(cr)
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


def _dispatch_values(words, pc_offset: int, nwords: int) -> frozenset:
    """Every selector offset detect_dispatch could read in the first `nwords` words from
    `pc_offset`, and more. _settle_dispatch needs only a superset, and a value missing
    here would hide a site, so each number is taken with both signs and at both widths.

    detect_dispatch takes an offset from three places. An `add` or `sub` immediate onto
    the class id, twelve bits, shifted left by twelve or not. A register added to it
    whose value was set by a `mov` with an immediate, which is what capstone prints for
    movz, movn and an orr of a logical immediate with the zero register; a 32-bit one
    is read masked to 32 bits; a `movk` behind it sets sixteen bits of it. And a copy of
    the class id, offset 0, which no word spells."""
    data = words.words
    first = pc_offset // 4
    out = {0}
    held = {}                   # register -> what the last move of an immediate left
    for i in range(first, min(first + nwords, len(data))):
        w = data[i]
        top = (w >> 23) & 0x3F
        if top == 0x22 or top == 0x23:                 # add/sub (immediate)
            v = ((w >> 10) & 0xFFF) << (12 if (w >> 22) & 1 else 0)
            out.add(v)
            out.add(-v)
            continue
        if top == 0x25:                                # move wide
            opc = (w >> 29) & 3
            at = 16 * ((w >> 21) & 3)
            v = ((w >> 5) & 0xFFFF) << at
            if opc == 1 or opc == 3 and w & 31 not in held:
                continue                               # unallocated, or half a constant
            if opc == 3:
                v |= held[w & 31] & ~(0xFFFF << at)
            elif opc == 0:
                v = ~v
        elif top == 0x24 and (w >> 29) & 3 == 1 and (w >> 5) & 31 == 31:
            v = _bitmask_imm(w)                        # orr rd, zr, #imm
            if v is None:
                continue
        else:
            continue
        held[w & 31] = v
        v32 = v & 0xFFFFFFFF
        v64 = v & 0xFFFFFFFFFFFFFFFF
        for x in (v32, v64, v64 - (1 << 64) if v64 >> 63 else v64,
                  v32 - (1 << 32) if v32 >> 31 else v32):
            out.add(x)
            out.add(-x)
    return frozenset(out)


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
    """One range as read off its raw words, and what still needs a decode."""
    targets: list          # bl targets in instruction order; None when not read
    nblr: int              # blr sites
    need_virtual: bool     # detect_dispatch has something to find here
    need_pool: bool        # a pool load may name a function
    last_blr: int          # instructions up to and including the last blr


def _read_words(words: A64Words, image, cr, fn_offsets: set, want_virtual: bool,
                limit: int = MAX_INSNS):
    """Read one range off its raw words into a _RangeWords. The two flags say what, if
    anything, still needs the range decoded.

    The window is the one disassemble_range reads, `size or 512` bytes capped at `limit`
    instructions.

    need_virtual is set for a `blr` in a range that also loads from the dispatch table,
    when virtual sites are wanted, because only detect_dispatch can say which selector it
    calls. It attributes a `blr` only when its register came out of an indexed load off
    x21, so in a range with no such load every `blr` is a closure call, and counting them
    is enough.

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
    nwords = min(max(0, end - cr.pc_offset) // 4, limit)
    targets, nblr, far, dispatch, need_pool, last_blr = [], 0, False, False, False, 0
    first = cr.pc_offset // 4
    for i, w in words.window(cr.pc_offset, nwords):
        if (w & 0xFC000000) == A64_BL:
            imm = w & 0x03FFFFFF
            if imm & 0x02000000:
                imm -= 0x04000000
            targets.append(i * 4 + imm * 4)
        elif (w & 0xFFFFFC1F) == A64_BLR:
            nblr += 1
            last_blr = i - first + 1
        elif ((w >> 5) & 31) == A64_DISPATCH:
            dispatch = dispatch or _word_loadstore(w)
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
        need_pool = _far_pool_hit(words, first, nwords, fn_offsets)
    return _RangeWords(targets, nblr, bool(want_virtual and nblr and dispatch), need_pool,
                       last_blr)


# ---------------------------------------------------------------------------
# The function table
# ---------------------------------------------------------------------------

def _graph(image, fr, extra_names, only) -> CallIndex:
    """build_index for `functions` and `xrefs`: the whole graph, or the part about the
    ranges in `only`.

    A session keeps the whole graph and never a part, so that a part is never read as
    the whole. The whole one also answers for a part, which holds the same edges for
    its ranges. The exception is an image with a range that would not decode: the whole
    graph drops that range's calls and names it in a note, where a part might never
    have tried it. The part is then built here, as it is outside a session."""
    if only is None:
        return build_index(image, fr, extra_names=extra_names)
    if extra_names is None and in_session():
        whole = build_index(image, fr, extra_names=None)
        if not whole.undecodable:
            return whole
    return build_index(image, fr, extra_names=extra_names, only=only)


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
    virtual_callers: int = 0    # call sites that could reach this through the dispatch table
    overloads: int = 0          # how many functions share its selector; 1 means unambiguous
    #: The virtual address, which names the range when it has no name; see sub_label.
    va: int | None = None

    @property
    def label(self) -> str:
        return self.name or f"sub_0x{self.pc_offset if self.va is None else self.va:x}"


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
        idx = _graph(image, fr, {
            pc: m.name for pc, m in matched.items()} if matched else None, wanted)
    except (MissingDisassembler, UnsupportedArch) as e:
        idx, graph_error = CallIndex(), e
    if idx.undecodable:
        shown = ", ".join(f"0x{pc:x}" for pc in idx.undecodable[:5])
        more = f" and {len(idx.undecodable) - 5} more" if len(idx.undecodable) > 5 else ""
        notes.append(f"{len(idx.undecodable)} code ranges would not decode and are absent "
                     f"from the call graph: {shown}{more}")
    # How many implementations share a target's selector. With 1, a virtual site reaching
    # it can land nowhere else.
    share = {}
    for _off, tgts in idx.sel_targets.items():
        for t in tgts:
            share[t] = max(share.get(t, 0), len(tgts))

    for f in out:
        pc = f.pc_offset
        if wanted is not None and pc not in wanted:
            f.callers = f.callees = f.indirect = f.virtual_callers = f.overloads = None
            continue
        f.callers = len(idx.callers.get(pc, ()))
        f.callees = len(idx.callees.get(pc, ()))
        f.indirect = idx.indirect.get(pc, 0)
        f.virtual_callers = len(idx.may_be_called_by.get(pc, ()))
        f.overloads = share.get(pc, 0)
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
    idx = _graph(image, fr, None, None)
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


def callers_of(image, fr, targets, extra_names: dict = None) -> dict:
    """target pc -> {"direct": [CodeRange], "virtual": [CodeRange], "overloads": int}, for
    the `xrefs` of a function.

    A direct entry calls this function. A virtual entry calls its selector, and
    `overloads` says how many implementations share that: with 1 the site can only land
    here, with 82 it may never reach this one at runtime. The two are kept apart so that a
    reader can tell which is certain.
    """
    idx = _graph(image, fr, extra_names, set(targets))
    by_pc = {cr.pc_offset: cr for cr in image.all_ranges}
    share = {}
    for _off, tgts in idx.sel_targets.items():
        for t in tgts:
            share[t] = max(share.get(t, 0), len(tgts))
    out = {}
    for t in targets:
        out[t] = {
            "direct": [by_pc[c] for c in idx.callers.get(t, ()) if c in by_pc],
            "virtual": [by_pc[c] for c in sorted(idx.may_be_called_by.get(t, ()))
                        if c in by_pc],
            "overloads": share.get(t, 0),
        }
    return out


def call_sites(image, fr, targets, extra_names: dict = None) -> dict:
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

    A virtual site is given only when every row the dispatch table holds at its
    selector offset, named or not, is the target, so it can land nowhere else. The
    graph's own set is not enough: it keeps the implementations whose name wins a vote
    among the rows, which a nameless row never joins (selector_targets)."""
    want = set(targets)
    idx = _graph(image, fr, extra_names, want)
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
    ctx = None
    only = {}
    for t in want:
        for c in idx.may_be_called_by.get(t, ()):
            for addr, off in idx.sites.get(c, ()):
                if idx.sel_targets.get(off) == {t}:
                    only.setdefault(off, []).append((t, c, addr))
    if only:
        from .dispatch import ORIGIN_ELEMENT_ARM64
        ctx = _selector_ctx(image, fr, None)
    for off, hits in sorted(only.items()):
        if ctx is None:
            break
        entries, _names, cids, _cidset, _rows = ctx
        sel, npc = off + ORIGIN_ELEMENT_ARM64, len(image.pcs)
        rows = {image.pcs[entries[c + sel] - 1] for c in cids
                if 0 <= c + sel < len(entries) and entries[c + sel] is not None
                and 0 < entries[c + sel] <= npc}
        for t, c, addr in hits:
            if rows == {t}:
                out[t]["virtual"].append((c, addr))
    for t in want:
        out[t]["virtual"].sort()
    return out
