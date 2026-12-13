"""The function table and the call graph: what is in here, and what calls what.

Every disassembler opens on a function list (radare2's `afl`, IDA's Functions window,
Ghidra's Symbol Tree) and answers "who calls this" (`axt`, Ghidra's References To). jadart
had neither: `classes` lists members class by class, which leaves out top-level functions
and everything obfuscation stripped an owner from, and `xrefs` resolved ObjectPool entries
only. Measured on the corpus that is 349 pool references against 34,979 direct calls, so
the old answer to "where is this used" covered one call site in a hundred.

WHAT A DART AOT FUNCTION TABLE HAS THAT A NATIVE ONE DOES NOT:

  * Provenance. A name here is either read out of the snapshot, backfilled from the ELF
    symbol table, or matched against a reference build by shape. Those are three different
    strengths of evidence and the table says which, because a reader who cannot tell an
    inference from a fact has been misled. IDA and Ghidra show one name column.
  * The owning library. A Dart function belongs to a library url, so the table groups by
    `package:myapp/main.dart` rather than by address range, and app code separates from
    framework code with no reference binary and no list of known packages.
  * Discarded functions. `--obfuscate` drops a function's Code object while keeping its
    instructions. Those ranges are real, reachable, and nameless, and they are listed as
    such rather than omitted.

CALL EDGES COME IN THREE KINDS and only the first is a plain `bl`:

    direct      bl #target                     34,979 sites on the corpus binary
    indirect    blr xN (blx rN on arm32)        5,370   closures and virtual dispatch
    pool        ldr xN,[x27,#off] -> a Function    349   torn off and called later

The indirect ones are where a Dart image differs most from native code. A virtual call
goes through the dispatch-table register, and jadart already recovers the selector behind
it, so those sites are attributed by selector rather than left as "indirect". What remains
genuinely unresolvable is a closure call through a captured context.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import NamedTuple

from .branches import arch_name, indirect_call, row_kinds
from .errors import JadartError
from .keep import in_session, kept

from .disasm import (CodeRange, MissingDisassembler, UnsupportedArch, disassemble_range,
                     va_of, pool_byte_offset, _mem_base_disp, _add_imm_from_pp,
                     require_decoder, x64_pool_offset,
                     MAX_INSNS, A64Words, A64_BL, A64_BLR, A64_DISPATCH, _PP, _word_load,
                     _word_add_pp, _word_loadstore, _word_loads_x)
from .objstore import stub_names
from .vmstubs import vm_stub_names


@dataclass
class CallIndex:
    """Who calls whom, built in one sweep of the instruction image.

    Keyed on pc_offset throughout, because that is the only identifier every range has:
    a name is optional and a ref exists only for functions that kept their Code object.

    Direct and virtual edges are kept apart on purpose. A `bl` names one callee and that
    is a fact. A virtual site names a selector, and the dispatch table says which classes
    implement it, so the honest answer is a SET of possible callees. Merging the two would
    let one `toString` call site add sixty-odd edges indistinguishable from real ones, and
    "who calls this" would stop meaning anything.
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
    #: The (caller pc, target pc) pairs in callers/callees that a pool load made rather
    #: than a `bl`: a function torn off the pool is called later through a register, so
    #: a graph that draws it keeps it apart from a direct call (graph.py).
    pool: set = field(default_factory=set)
    #: Every load of a pool slot holding a Function with code, keyed by that function's
    #: own pc, as [(loading range pc, load pc)]. The pairs in `pool` are matched by name,
    #: so the first function of a name takes every slot of that name; a report that says
    #: which code refers to which function reads these instead (`behavior`, #447).
    pool_refs: dict = field(default_factory=dict)


@kept
def own_names(fr):
    """`fr` as the call graph reads names out of it: with this snapshot's own strings
    and without its base objects' (baseobjects.py).

    The graph finds two kinds of edge by name, and neither holds up once the names
    most functions share are known. A pool slot that names a function is an edge to
    the first function of that name (build_index), and a virtual site's targets are
    the functions of whichever name most rows in reach of its offset carry
    (selector_targets). `==`, `[]`, `[]=`, `get:length` and `<anonymous closure>` are
    base strings on every release that has a vm snapshot, 581 functions of the clean
    fixture have the last one alone, and with them the vote names 7,873 targets on
    that fixture where it named 2,883, for the same 2,580 sites. Measured against the
    rows themselves (dispatch._placements), 267 of the 286 offsets it settled had no
    target the table places there before those names were read, and 286 of 296 with
    them: the vote is not made better or worse by more names, only larger. So the
    graph keeps the names it had until its edges come from the table's rows, which is
    its own change, and every other reader of `fr` gets the base names. The pool map
    the graph reads is built over this as well: a range is decoded where it loads a
    slot that names a function, and with the closures named that was 8,164 ranges of
    one 3.11.5 app for 6,356, 0.37 s more in `functions`, for edges it then drops."""
    if not getattr(fr, "base_first_ref", 0):
        return fr
    first = fr.first_ref
    return replace(fr, strings={ref: s for ref, s in fr.strings.items() if ref >= first},
                   _names=None)


def _function_slot_pcs(image, fr, arch=None) -> dict:
    """Pool byte offset to the pc of the Function the slot holds, for every slot that
    holds a Function with code. The slot's own object, not its name, which many
    functions share (#447)."""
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

    The graph reads nothing else of the pool map, and the map labels every entry: on
    FluffyChat its strings and lists were 0.4 s of a one-name `functions` (#353). A slot
    is labelled `&name` where it holds a ref that is not a string and names a function
    with a name, which is what _pool_label tests, in that order."""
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

    This is what makes a virtual edge real rather than a label. The dispatch table maps
    array index k to a code_index, and `k = cid + selector_offset`, so walking every class
    id at one selector offset enumerates exactly the implementations the runtime could
    land on. It is the same table Tier 3.4 reads for names, decoded once and asked a
    different question.

    Only the offsets actually seen at call sites are resolved. Crossing every class id
    with every possible offset would be millions of lookups to answer a question nobody
    asked.

    THE PART THAT IS NOT OBVIOUS. `k = cid + selector_offset` is a packing, not a matrix:
    two different (class, selector) pairs legitimately share a row, so walking every class
    id at one offset returns the implementations of that selector MIXED WITH whatever
    unrelated pairs happen to land on the same rows. Taken raw, the median selector came
    back with 370 targets, which is nonsense for a method a few dozen classes override.
    The filter is the one Tier 3.4 already trusts for naming: every real implementation of
    a selector carries the same method name, so the modal name among the candidates is the
    selector, and rows disagreeing with it are collisions. That drops `toString` from 649
    candidates to the classes that actually define it.

    Which means this pass needs NAMES, and an `--obfuscate` build has almost none: the
    vote has nothing to vote with and virtual resolution collapses to a handful of
    selectors. `extra_names` (pc -> name) is how signature matching feeds it, so the two
    features compose instead of each stopping at the same wall.

    `reach` (a set of pcs) passes over every offset whose candidates cannot include one
    of them: a pc is a candidate at an offset only through a row k that holds it, at the
    class id `k - sel`, so an offset no such row lines up with has nothing to offer. The
    offsets that are kept get the whole vote, so their sets are the ones the call without
    `reach` returns, which is what an overload count needs.

    `ctx` is what _selector_ctx returned for the same `reach`, for a caller that has
    already read the table once.
    """
    from collections import Counter
    from .dispatch import ORIGIN_ELEMENT_ARM64
    if not offsets:
        return {}
    if ctx is None:
        ctx = _selector_ctx(image, fr, reach)
    if ctx is None:
        return {}
    entries, slot_name, cids, cidset, rows = ctx
    npc, nrows = len(image.pcs), len(entries)
    out = {}
    for off in offsets:
        sel = off + ORIGIN_ELEMENT_ARM64        # call-site immediate back to row space
        if rows is not None and not any(k - sel in cidset for k in rows):
            continue
        cand = []
        for c in cids:
            k = c + sel
            if 0 <= k < nrows:
                ci = entries[k]
                if ci is not None and 0 < ci <= npc:
                    slot = ci - 1               # slot = code_index - 1
                    pc = image.pcs[slot]
                    # A matched name is only a selector once its class qualifier is off:
                    # the vote compares method names, not `Class.method`.
                    nm = slot_name.get(slot) or ""
                    if not nm and extra_names:
                        nm = extra_names.get(pc, "").rsplit(".", 1)[-1]
                    cand.append((pc, nm))
        named = Counter(nm for _pc, nm in cand if nm)
        if not named:
            continue                            # nothing to vote with: leave unresolved
        top = named.most_common(2)
        # Same rule as dispatch.build_selector_map: a tie is not a winner. most_common
        # settles one by insertion order, which would attribute the call site to whichever
        # name happened to be counted first.
        if len(top) > 1 and top[1][1] == top[0][1]:
            continue
        winner, _n = top[0]
        hits = {pc for pc, nm in cand if nm == winner}
        if hits:
            out[off] = hits
    return out


def _selector_ctx(image, fr, reach: set = None):
    """What selector_targets reads before it votes: (entries, slot names, class ids, the
    same as a set, and the rows holding a pc of `reach` or None), or None when the
    snapshot has no dispatch table. Split out so that a query naming one function reads
    the table once for both the questions it asks of it (_settle_dispatch)."""
    from .dispatch import find_dispatch_table, _slot_names
    if not image.data or not image.data_length:
        return None
    found = find_dispatch_table(image.data, fr.end_pos, image.data_length,
                                fr.code_first_ref, len(image.pcs) + 1)
    if not found:
        return None
    _pos, entries, _end = found
    cids = sorted({cid & 0xFFFFFFFF for _r, _n, cid, _s in fr.classes})
    cidset = set(cids)
    npc = len(image.pcs)
    rows = None
    if reach is not None:
        rows = [k for k, ci in enumerate(entries)
                if ci is not None and 0 < ci <= npc and image.pcs[ci - 1] in reach]
        if len(rows) > len(cids):
            rows = None                         # the test would cost more than the vote
    # With no row to line up with, every offset is passed over and nothing is voted, so
    # the names the vote reads are not read either.
    slot_name = {} if rows == [] else _slot_names(own_names(fr), image)
    return entries, slot_name, cids, cidset, rows


@kept
def build_index(image, fr=None, virtual: bool = True,
                extra_names: dict = None, only: set = None) -> CallIndex:
    """One pass over every code range, collecting direct, pool-mediated and virtual edges.

    A direct call whose target is not the start of a known range, or one the instruction
    word and capstone do not confirm, is counted rather than recorded: mostly calls into
    a stub's inner entries (arm32's write-barrier wrappers), and silently dropping them
    would make the edge counts look complete when they are not.

    Virtual sites need the dispatch table, which is decoded after the sweep so that only
    the selector offsets actually used get resolved.

    Only the ranges that need operands are decoded. A `bl` is one fixed opcode, so direct
    edges come straight off the raw words (A64Words). The other two kinds need text: a
    virtual site is read by detect_dispatch off decoded instructions, and a pool-mediated
    call needs its load resolved. So a range goes through capstone only when it holds a
    `blr` beside a load from the dispatch table, or a pool access that could name a
    function, which is about a fifth of the ranges in a real image.
    Everything else is answered from the words, and the answer is the same one: capstone
    decodes every word of every range on all sixteen arm64 binaries in the corpus, so the
    words it would have printed a `bl` for are exactly the words read here.

    `only` (a set of pcs) builds the part of the graph that touches those ranges and no
    more: their callers, callees and register calls, the virtual sites that may reach
    them, and the selector sets they belong to, each one what the whole graph holds for
    them. Every range is still read, since any one of them may call these, but one that
    is not in `only` is decoded only where a call into `only` could hide in it: a pool
    load naming one of them, or a dispatch site whose offset can reach one of them
    (_settle_dispatch). Nothing about any other range is complete, its dispatch sites
    included. This is what a query naming one function pays instead of the whole image.
    """
    idx = CallIndex()
    ranges = image.all_ranges
    # Fail the way the full decode did, and before any work: an image that could not be
    # decoded must not come back as a graph of only its direct calls.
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
        for pc, nm in function_name_by_pc(image, own).items():
            name_to_pc.setdefault(nm, pc)

    want_virtual = virtual and fr is not None
    if want_virtual:
        from .expr import detect_dispatch

    # The raw word reading is arm64 only; any other decoder keeps the full sweep.
    words = A64Words(image.text) if arch_name == "arm64" else None
    # x86_64 reads a pool slot through r15 in any instruction (disasm.x64_pool_offset).
    x64 = arch_name == "x64"
    fn_offsets = set(fn_by_pool) | set(slot_pc)
    # The pool entries that name a range in `only`: the one way into it besides a `bl`
    # that a range outside it can hold.
    into = fn_offsets if only is None else {
        off for off, nm in fn_by_pool.items() if name_to_pc.get(nm) in only} | {
        off for off, pc in slot_pc.items() if pc in only}

    # With `only`, a range outside it that is decoded for its dispatch sites alone is
    # put off until the offsets that can reach `only` are known (_settle_dispatch).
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
            # Its direct edges and blr count come off the words whether it is decoded
            # or not, so they are taken now, in range order as the decoded path does.
            _words_edges(idx, src, rw.targets, rw.nblr, starts, keep)
            deferred.append((cr, rw.last_blr))
            continue
        # detect_dispatch answers each `blr` from the instructions before it, so a range
        # decoded only for dispatch can stop at its last `blr`. Nothing past that point
        # could change a site, and it is a little under a third of what they hold.
        limit = MAX_INSNS if rw.need_pool else rw.last_blr
        try:
            dis = disassemble_range(image, cr, limit)
        except (MissingDisassembler, UnsupportedArch):
            # Not per-range noise: capstone is absent, or this is arm32 and there is no
            # decoder for it. Swallowing it once per range built an EMPTY call graph and
            # presented it as fact, every arm32 function came back with zero callers,
            # which reads as "nothing calls this" rather than "we cannot see calls here".
            raise
        except Exception:
            # One range that will not decode must not take the graph down with it, but it
            # must not vanish either: a function missing from the graph reads as "nothing
            # calls this" when the truth is that nothing could look. Recorded by pc so the
            # caller can say how many and which.
            idx.undecodable.append(cr.pc_offset)
            continue
        if rw.need_virtual:
            _add_sites(idx, src, detect_dispatch(dis))
        if not rw.need_pool:
            # Decoded for detect_dispatch alone. The words already hold every `bl` and
            # `blr` in order, so re-reading them from text would only cost the time.
            _words_edges(idx, src, rw.targets, rw.nblr, starts, keep)
            continue
        # A pool-mediated edge interleaves with the direct ones in instruction order and
        # shares their dedupe, so a range that may have one keeps the whole decoded walk.
        # A call is what the instruction word says it is, as in disasm: the mnemonic
        # test this replaced (`bl` only) dropped arm32's `blls`, `bleq` and `blne`, a
        # quarter of its direct edges (#44). One whose target the word and capstone do
        # not confirm is counted like one to anything that is not a range.
        far, seen = {}, set()
        for (addr, mn, op), (kind, t) in zip(dis, row_kinds(image, dis)):
            op = op or ""
            if kind in ("call", "ccall"):
                if t is None:
                    idx.unresolved += 1
                else:
                    _direct_edge(idx, src, t, starts, seen, keep)
            elif indirect_call(image, addr, mn):
                # Off the word: `mn == "blr"` knew only arm64's name, and every function
                # of every arm32 build read 0 indirect sites, so 0 opaque ones too (#54).
                idx.indirect[src] = idx.indirect.get(src, 0) + 1
            elif (fn_by_pool or slot_pc) and (x64 or mn in ("ldr", "ldur")):
                md = None if x64 else _mem_base_disp(op)
                off = x64_pool_offset(mn, op) if x64 else None
                if md and md[0] == "x27":
                    off = md[1]
                elif md and md[0] in far:
                    off = far[md[0]] + md[1]
                # A function torn out of the pool is a reference to it even though the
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

    # Every register call the dispatch detector could not attribute is a closure call or
    # a call through a captured context, and on arm32, where the detector reads only
    # arm64's `blr` off x21, a virtual call as well. Counting them is the difference
    # between "we resolved the indirect calls" and knowing how many are left.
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
    return idx


def _add_sites(idx: CallIndex, src: int, disp: dict) -> None:
    """Record the dispatch sites detect_dispatch found in range `src`."""
    for blr_addr, (_recv, off) in disp.items():
        if off is None:
            continue
        idx.sites.setdefault(src, []).append((blr_addr, off))
        idx.virtual_sites += 1


#: How many (offset, row) tests, and then (offset, class id) votes, _settle_dispatch may
#: make before it gives the narrowing up and decodes every range it put off, as the
#: whole graph does. The rows are the table rows holding a pc of `only`, at most one per
#: class id (_selector_ctx), and the offsets at most the distinct values the put-off
#: ranges spell, so on a crafted image either could reach millions; a name inherited by
#: thousands of classes is cheaper decoded than tested.
SETTLE_TESTS = 1 << 22


def _settle_dispatch(idx: CallIndex, image, fr, words, deferred: list, only: set,
                     extra_names, detect_dispatch) -> dict:
    """Decode the put-off ranges whose dispatch sites can reach `only`, and no others.
    Returns the selector sets voted on the way (offset -> pcs), each the whole set
    selector_targets gives that offset with `reach=only`.

    A query naming one function used to decode every range with a dispatch site, about
    7,200 of FluffyChat's 88,618, only to learn which selector offsets they call, since a
    virtual caller count and an overload count are true only over the offsets some site
    really uses (#353). Most of those sites call selectors that cannot reach `only`, and
    which ones those are is a question about the table, not about the sites.

    So the order is turned around. A site's offset is a number the range spells: an
    add or sub immediate onto the class id, or a value a move put in the register added,
    or nothing at all (a copy of the class id, offset 0). _dispatch_values reads every
    such number off a range's words, a superset of what detect_dispatch can return for
    it. The vote then runs over those numbers, passing over the ones no row of `only`
    lines up with as selector_targets does, and a range is decoded when it spells an
    offset whose set holds a pc of `only`. A range that spells none of them has no site
    that can reach `only`, so leaving it undecoded changes no count of `only`'s rows.
    The ranges in `only` are put off by build_index never, so their own sites, which a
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
        # The vote's own reach test, taken first so that it can be bounded. Offsets
        # already seen at a decoded site are voted as well: the sets returned stand in
        # for selector_targets over every offset build_index saw.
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
    `pc_offset`, and more: a superset is all _settle_dispatch needs, and a value missing
    here would hide a site, so each number is taken with both signs and at both widths.

    detect_dispatch takes an offset from three places. An `add` or `sub` immediate onto
    the class id, twelve bits, shifted left by twelve or not. A register added to it whose
    value a `mov` with an immediate set, which capstone prints for movz, movn and an orr
    of a logical immediate with the zero register; a 32-bit one is read masked to 32
    bits. And a copy of the class id, offset 0, which no word spells."""
    data = words.words
    first = pc_offset // 4
    out = {0}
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
            if opc == 1 or opc == 3:                   # unallocated, movk
                continue
            v = ((w >> 5) & 0xFFFF) << (16 * ((w >> 21) & 3))
            if opc == 0:
                v = ~v
        elif top == 0x24 and (w >> 29) & 3 == 1 and (w >> 5) & 31 == 31:
            v = _bitmask_imm(w)                        # orr rd, zr, #imm
            if v is None:
                continue
        else:
            continue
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

    A far load is two instructions, `add xD, x27, #hi` then `ldr xT, [xD, #lo]`, and the
    second one does not mention x27, so it is not a candidate and the whole window is
    walked instead.

    What this may forget has to be a subset of what the decoded path forgets, or it would
    miss a load the decoded path resolves and lose an edge. The decoded path drops a base
    whenever an instruction's first operand spells that register, which includes a store
    or a compare that only reads it. This drops a base only when a 64-bit load writes it,
    which is one of those cases. Dart builds a far load as `add x16, x27, #hi` then
    `ldr x16, [x16, #lo]`, reusing x16 at once, and dropping the base there keeps a later
    unrelated load off x16 from reading as a pool entry. With _word_load reading every
    load exactly that saves little, one range in 8,194 on the clean fixture, but it is the
    same rule the decoded path applies, so the two agree on which bases are live.

    Register 31 is never dropped. As a load destination it is spelled `xzr` and as a base
    `sp`: `add sp, x27, #hi; ldr xzr, [x0]; ldr x1, [sp, #8]` still reads through sp in
    the decoded path, and dropping it here would lose that edge. An SVE load off a far
    base goes unread for the reason _read_words gives.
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


def _read_words(words: A64Words, image, cr, fn_offsets: set, want_virtual: bool):
    """Read one range off its raw words into a _RangeWords. The two flags say what, if
    anything, still needs the range decoded.

    The window is the one disassemble_range reads, `size or 512` bytes capped at
    MAX_INSNS instructions, so a range is scanned over exactly the words capstone would
    have been handed.

    need_virtual is a `blr` in a range that also loads from the dispatch table, when
    virtual sites are wanted, because only detect_dispatch can say which selector it
    calls. need_pool is a pool load, direct or far, whose offset is an entry that names a
    function. A missed one would read as "nothing calls this", which is the one answer
    the graph must not give by accident, so pool loads are read with _word_load and
    _word_add_pp, which say exactly what the decoded path reads out of capstone's text for
    every scalar and floating point `ldr`, `ldur` and `add` from x27.

    The shapes they do not read are the scalable ones: SVE `ldr z0, [x27]` and
    `ldr p0, [x27]`, and SME `ldr za[w12, 0], [x27]`. They sit outside that encoding
    group, and at displacement zero the decoded path would resolve them. Dart AOT emits
    none of them, and a vector, predicate or matrix loaded out of the object pool would
    not be a function reference if it did, so the edge that would be missed is one that
    should never have been drawn.

    A `blr` with no dispatch load anywhere in its range is answered here. detect_dispatch
    attributes a `blr` only when its register came out of an indexed load off x21, so
    such a range gives it nothing to find: every one of its calls is a closure call, and
    the count of them is all the graph keeps.
    """
    end = min(len(image.text), cr.pc_offset + (cr.size or 512))
    nwords = min(max(0, end - cr.pc_offset) // 4, MAX_INSNS)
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
            # anything else with 27 in bits 5-9 is not an ldr, ldur or add from the pool,
            # which are the only three the decoded path resolves
        # Whatever is left is a pool word nothing asked about (no function entries, or
        # the range already needs a decode) or a 0xD6 word that is not a plain blr: ret,
        # br, or blraaz and its kin, which the decoded path does not count either.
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

    A session keeps the whole graph and never a part, so a part is not there to be
    read as the whole. The whole one answers for a part too, since a part holds for its
    ranges what the whole holds for them, except where a range would not decode: the
    whole drops that range's calls and names it in a note, and a part decodes fewer
    ranges and may never have tried it. With one of those in the image a part is
    built here as it is outside a session."""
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


#: Where a name came from, strongest evidence first. `snapshot` was serialised into the
#: binary; `symtab` was backfilled from the ELF symbol table on a dwarf_stack_traces_mode
#: build; `roots` is a runtime stub placed by its index in the snapshot's object-store
#: root run, which is read out of this binary but means something only through a table
#: generated per release (objstore.py, #234), or by its index in the vm snapshot's
#: root run and the bytes it shares with the isolate's copy, through a table of the
#: same kind (vmstubs.py, #462); `signature` was matched against a
#: reference binary and is an inference, not a reading. Keeping them apart is the whole
#: point of showing an origin column.
ORIGINS = ("snapshot", "symtab", "roots", "signature", "anonymous")


@kept
def range_names(image, fr, matched: dict = None) -> dict:
    """pc -> (name, origin) for every range that has a name, the ones `functions` prints.

    `matched` is a signature match (pc -> Match), whose names are inferences and carry
    the mark that says so. Shared by `functions` and `xrefs`, so the two call a range by
    the same name."""
    from .disasm import function_name_by_pc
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
    for pc in set(names) | set(matched):
        nm = names.get(pc, "")
        if nm and pc in snapshot_names:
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
    ref), as fillwalk reads it for Field.owner. A function behind one is no less its
    class's: on kazumi 2,971 functions with code, `get`, `post` and `_dispatchRequest`
    among them, had no class and no library without this hop, and on tsdm 5,647, among
    them drift's field initializers (#447)."""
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
    records one. A closure, a stub and a top-level function have none."""
    cls = {ref: fr.names.get(nr, "") for ref, nr, _cid, _s in fr.classes}
    owner = {ref: ow for ref, _nr, ow, _kt in fr.functions}
    out = {}
    for ref, cr in image.code_ranges.items():
        nm = cls.get(owner_class(fr, owner.get(ref)))
        if nm:
            out[cr.pc_offset] = nm
    return out


def function_table(image, fr, hdr=None, sigs: str = None, only=None) -> tuple:
    """Every code range in the image as a Func. Returns (rows, graph_error, notes).

    `only` is a test on a row's name, origin and library, the columns that need no call
    graph. With it the graph is built for the rows it keeps (build_index's `only`), and
    every other row comes back with None in its call columns rather than a count nobody
    computed. A query for one name then costs a read of the image, not the whole graph.

    `notes` is a list of things the caller should print beside the table: ranges that
    were dropped from the graph, or a library attribution that could not be made. They
    are gaps in the output, and a gap that is not named reads as a fact.

    `graph_error` is None when the call graph was built, and the exception when it could
    not be: arm32 has no instruction decoder, and capstone is an optional extra. Both are
    returned rather than raised because the LIST still works there, names, sizes and
    owning libraries all come from the snapshot, which is target-independent. Only the
    columns that need decoded instructions are missing, and the caller says so instead of
    printing zeros that read as "nothing calls this".

    A session keeps the whole table and reads a narrowed query off it: the rows `only`
    keeps hold the same counts in both, and the caller prints no others. `_graph` says
    when that is not so, and the narrowed table is then built as it is anywhere else.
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
        from .signatures import load, match
        try:
            matched = match(image, fr, load(sigs))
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
                    # proves no library, the synthetic one is printed as it is.
                    if placed is None:
                        placed = script_libraries(fr)
                    lib = placed.get(function_script(fr, ow), lib)
                if cr is not None and lib:
                    lib_by_pc[cr.pc_offset] = lib
        except JadartError as e:
            # Every function then prints with no library, which is indistinguishable from
            # a snapshot that records none. Say why instead. Anything that is not a
            # JadartError is a defect in this program and propagates to the caller.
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
    # How many implementations share a target's selector. 1 means a virtual site reaching
    # it has exactly one possible landing, which is as good as a direct edge.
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


def callers_of(image, fr, targets, extra_names: dict = None) -> dict:
    """target pc -> {"direct": [CodeRange], "virtual": [CodeRange], "overloads": int},
    for the `xrefs` of a function.

    Direct and virtual are reported separately because they answer different questions. A
    direct entry calls this function. A virtual entry reaches this SELECTOR, and
    `overloads` says how many implementations share it: 1 means the site can only land
    here, 82 means it is one of eighty-two `toString`s and the site may never reach this
    one at runtime. Collapsing the two would turn a certainty into a maybe with no way to
    tell which is which.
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
    "virtual": [(caller pc, site pc)], "reference": [(caller pc, load pc)]}.

    callers_of says which functions call a target; a report a reviewer acts on also
    needs the instruction. A direct call is a `bl` word of the caller that branches to
    the target, read over the window build_index read. Where the words are not arm64
    the caller's rows are decoded and read as build_index reads them (row_kinds), and a
    caller whose call is not found there is given with None rather than a guess (#448).

    A pool load of a slot holding the target is a reference, not a call: a tear-off or
    a closure's function, called later or never. It is matched by the slot's own
    Function (CallIndex.pool_refs), never by name, since the graph's pool pairs give
    every slot of a name to the first function of that name.

    A virtual site is given only when every row the dispatch table holds at its
    selector offset, named or not, is the target, so it can land nowhere else. The
    graph's own set keeps the implementations whose name wins a vote among the rows,
    which a nameless row never joins (selector_targets)."""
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
