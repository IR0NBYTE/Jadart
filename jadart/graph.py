"""The call graph and one function's blocks, written out as graphs (#446).

The output is an edge list (for `-j`) or DOT, for finding a path from an entry point to a
sink in a graph tool. It comes from the same two builders the rest of Jadart reads:
callgraph.build_index for calls and expr.tier3_graph, the CFG the lifter structures, for
blocks.

Three rules hold across the module:

  * A virtual edge is a possible call. Its targets are the functions that can be at an
    offset of the dispatch table (callgraph.CallIndex.targets), and which one runs is the
    receiver's to say. It keeps kind `virtual` in `-j` and is dashed in DOT, so it never
    draws like a `bl`. Where functions of more than one name can be at the offset, the
    call may be of another selector, and the edge is of kind `shared`, dotted in DOT.
  * Names come from the binary. A DOT node id is the function's address, never its name,
    and a name is only ever a quoted, escaped label (dot_quote), so no name can close the
    string, add an attribute or start a statement.
  * Output is bounded. A graph around one function stops at `limit` nodes and five times
    as many edges and says what it left out; the whole graph has to be asked for.
"""
from __future__ import annotations

from dataclasses import replace

from .callgraph import (OVER, _graph, range_classes, range_names, targets_at,
                        unread_note)

#: How deep a graph around a function may go. Each level is one sweep of the image
#: (build_index with `only`), so the bound is on time as much as on output.
MAX_DEPTH = 6
#: Default bound on the nodes of a graph around a function; edges get EDGE_FACTOR times
#: as many.
NODE_LIMIT = 200
EDGE_FACTOR = 5
DIRECTIONS = ("both", "callers", "callees")
_KIND_ORDER = {"direct": 0, "pool": 1, "virtual": 2, "shared": 3}


def dot_quote(text: str) -> str:
    """`text` as one DOT quoted string that reads back as exactly that text.

    Inside a DOT string only a quote after a backslash is an escape to the parser, and
    Graphviz then reads backslash escapes of its own out of a label. So a backslash is
    doubled, a quote is escaped, and every control character is written out as visible
    text: a raw newline is legal inside a DOT string, but a backslash before one joins
    two lines. `]`, `;` and `->` are plain text inside the quotes."""
    out = []
    for ch in text:
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ord(ch) < 0x20 or ord(ch) == 0x7F:
            out.append(f"\\\\x{ord(ch):02x}")
        else:
            out.append(ch)
    return '"' + "".join(out) + '"'


def _namer(image, fr, matched):
    """pc -> {"name", "class"} the way xrefs names a range, and pc -> the label DOT and
    the text listing print: Class.name, the name, or sub_0x... for a range with none."""
    from .disasm import sub_label
    from .fill import NAME_CUT, visible
    names, classes = range_names(image, fr, matched), range_classes(image, fr)

    def who(pc):
        nm = names.get(pc, ("",))[0]
        cls = classes.get(pc, "")
        return {"name": nm, "class": visible(cls, limit=NAME_CUT) if cls else ""}

    def label(pc):
        w = who(pc)
        if not w["name"]:
            return sub_label(image, pc)
        # A top-level function's owner is the library's `::`, and a constructor's
        # name already starts with its class: neither is said twice.
        cls = w["class"]
        if not cls or cls == "::" or w["name"].startswith(cls + "."):
            return w["name"]
        return f"{cls}.{w['name']}"
    return who, label


def _virtual_callees(image, fr, idx, srcs) -> tuple:
    """({caller: {the pc of a function a virtual call of it may land on: the kind of the
    edge}}, how many virtual calls have no such function, why none is drawn or ""), for
    the callers in `srcs`.

    A graph built with `only` resolves the offsets its functions can be at and no others.
    The offsets the callers use besides are looked up here, in the same table."""
    sites = {s: idx.sites[s] for s in srcs if s in idx.sites}
    missing = {imm for ss in sites.values() for _at, imm in ss} - idx.sel_targets.keys()
    if missing and not idx.gap:
        from .dispatch import placement
        place = placement(image, fr)
        to, names, lone = targets_at(image, fr, missing, place)
        idx = replace(idx, sel_targets={**idx.sel_targets, **to}, sel_names={
            **idx.sel_names, **names}, lone={**idx.lone, **lone})
        if place.over:
            return {}, 0, OVER
    out, lost = {}, 0
    for s, ss in sites.items():
        mine = out[s] = {}
        for at, imm in ss:
            to = idx.targets(at, imm)
            kind = "shared" if idx.shared(at, imm) else "virtual"
            lost += not to
            for t in to:
                if mine.get(t) != "virtual":
                    mine[t] = kind
    return out, lost, idx.gap


def _virtual_callers(idx, pcs) -> list:
    """[(a function with a virtual call that may land on one of `pcs`, that one, the kind
    of the edge)]."""
    out = []
    for t, by in idx.virtual_callers(pcs).items():
        kinds = {}
        for imm, callers in by.items():
            for c, ats in callers.items():
                if not all(idx.shared(at, imm) for at in ats):
                    kinds[c] = "virtual"
                kinds.setdefault(c, "shared")
        out += [(c, t, kind) for c, kind in kinds.items()]
    return out


def _unsaid(gap: str, lost: int, unknown: int, twins: int) -> list:
    """The notes on what the virtual edges leave out: why none is drawn (`gap`), how many
    calls have no target, and how many of the functions whose callers were looked for may
    have more."""
    def some(n, one, many):
        return f"{n:,} {one if n == 1 else many}"
    if gap:
        return [f"no virtual call is drawn: {gap}"]
    out = []
    if lost:
        out.append(some(lost, "virtual call is", "virtual calls are") + " not drawn: no "
                   "function with a name and a class can be where "
                   + ("it goes" if lost == 1 else "they go"))
    if unknown:
        out.append("which virtual calls may land on " + some(
            unknown, "function", "functions") + " is not known: the snapshot has no name "
            "or no class for " + ("it" if unknown == 1 else "them"))
    if twins:
        out.append("more virtual calls may land on " + some(
            twins, "function", "functions") + ": other functions had the same code, and "
            "the snapshot may not name them all")
    return out


def call_graph(image, fr, roots, depth=1, direction="both", whole=False,
               limit=NODE_LIMIT, sigs=None) -> dict:
    """The call graph around the ranges `roots` (pcs), or the whole one.

    Around: up to `depth` levels of callers (what reaches a root) and of callees (what a
    root reaches), as `direction` says; `both` is the two together, not the callers of a
    callee. Each level builds the graph for that level's ranges only (build_index's
    `only`), so depth 1 costs what `xrefs function` does. An edge is drawn where one end
    was expanded: the edges among the outermost ranges are not looked for.

    `sigs` names the nodes the snapshot has no name for. A name matched by shape is no
    proof, so no edge comes of one.

    Returns {"nodes": [...], "edges": [...], "cut": {...} or None, "notes": [...]}, nodes
    as {"pc_offset", "va", "name", "class", "label", "depth"} and edges as {"from", "to",
    "kind"} keyed by pc_offset; the caller turns them into its output."""
    from .disasm import va_of
    matched = None
    if sigs:
        from .signatures import library_for, match
        matched = match(image, fr, library_for(fr, sigs))
    edges = {}                      # (from, to, kind) -> None, in the order found
    notes, undecodable = [], set()
    gap, lost, unknown, twins = "", 0, set(), set()     # _unsaid's
    unread: list = []

    def add(a, b, kind):
        edges.setdefault((a, b, kind), None)

    if whole:
        idx = _graph(image, fr, None)
        dist = {cr.pc_offset: None for cr in image.all_ranges}
        for src, tgts in idx.callees.items():
            for t in tgts:
                add(src, t, "pool" if (src, t) in idx.pool else "direct")
        into, lost, gap = _virtual_callees(image, fr, idx, idx.sites)
        for src, tgts in into.items():
            for t, kind in tgts.items():
                add(src, t, kind)
        undecodable.update(idx.undecodable)
        unknown, twins, unread = idx.unknown, idx.twins, idx.unread
    else:
        dist = {r: 0 for r in roots}
        up = set(roots) if direction in ("both", "callers") else set()
        down = set(roots) if direction in ("both", "callees") else set()
        level = 0
        while level < depth and (up or down):
            if limit and len(dist) >= limit:
                # Every node past here would be cut, so the sweep is not paid for.
                notes.append(f"stopped after depth {level} of {depth}: the bound of "
                             f"{limit} nodes was reached")
                break
            idx = _graph(image, fr, up | down)
            undecodable.update(idx.undecodable)
            unread = idx.unread                     # of the whole image at each level
            unknown |= up & idx.unknown
            twins |= up & idx.twins
            level += 1
            nup, ndown = set(), set()
            for t in sorted(up):
                for c in idx.callers.get(t, ()):
                    add(c, t, "pool" if (c, t) in idx.pool else "direct")
                    nup.add(c)
            for c, t, kind in _virtual_callers(idx, up):
                add(c, t, kind)
                nup.add(c)
            for s in sorted(down):
                for t in idx.callees.get(s, ()):
                    add(s, t, "pool" if (s, t) in idx.pool else "direct")
                    ndown.add(t)
            into, n, why = _virtual_callees(image, fr, idx, down)
            gap, lost = gap or why, lost + n
            for s, tgts in into.items():
                for t, kind in tgts.items():
                    add(s, t, kind)
                    ndown.add(t)
            up = {n for n in nup if n not in dist}
            down = {n for n in ndown if n not in dist}
            for n in sorted(up | down):
                dist[n] = level
    if undecodable:
        shown = ", ".join(f"0x{va_of(image, pc):x}" for pc in sorted(undecodable)[:5])
        rest = f" and {len(undecodable) - 5} more" if len(undecodable) > 5 else ""
        notes.append(f"{len(undecodable)} code ranges would not decode and their calls "
                     f"are absent from the graph: {shown}{rest}")
    notes += unread_note(image, unread)
    notes += _unsaid(gap, lost, len(unknown), len(twins))

    order = sorted(dist, key=lambda pc: (dist[pc] or 0, pc))
    elist = sorted(edges, key=lambda e: (e[0], e[1], _KIND_ORDER[e[2]]))
    cut = None
    if not whole and limit:
        keep = set(order[:limit])
        kept = [e for e in elist if e[0] in keep and e[1] in keep]
        emax = limit * EDGE_FACTOR
        stopped = level < depth and bool(up or down)
        if stopped or len(order) > limit or len(kept) > emax:
            cut = {"nodes": max(0, len(order) - limit),
                   "edges": len(elist) - min(len(kept), emax),
                   "depth": level if stopped else None}
            if cut["nodes"] or cut["edges"]:
                notes.append(f"cut at {limit} nodes and {emax} edges: {cut['nodes']} "
                             f"nodes and {cut['edges']} edges left out, nearest kept "
                             f"(raise with -n, or -n 0 for all)")
            order = order[:limit]
            # The edges nearest a root are the ones kept, then in address order again.
            near = sorted(kept, key=lambda e: (max(dist[e[0]] or 0, dist[e[1]] or 0),
                                                e[0], e[1], _KIND_ORDER[e[2]]))
            elist = sorted(near[:emax], key=lambda e: (e[0], e[1], _KIND_ORDER[e[2]]))
    who, label = _namer(image, fr, matched)
    nodes = [{"pc_offset": pc, "va": va_of(image, pc), **who(pc), "label": label(pc),
              "depth": dist[pc]} for pc in order]
    return {"nodes": nodes,
            "edges": [{"from": a, "to": b, "kind": k} for a, b, k in elist],
            "cut": cut, "notes": notes}


_CALL_STYLE = {"direct": "", "pool": ", style=bold",
               "virtual": ", style=dashed", "shared": ", style=dotted"}


def call_graph_dot(graph, image, title: str) -> list:
    """The lines of `graph` (call_graph's) as one DOT digraph. Node ids are addresses
    and every name is a quoted label. An edge's kind is its `class` attribute and its
    style, dashed for a virtual edge and dotted for a shared one."""
    from .disasm import va_of
    out = [f"digraph {dot_quote(title)} {{", "  node [shape=box];"]
    for n in graph["nodes"]:
        out.append(f'  "0x{n["va"]:x}" [label={dot_quote(n["label"])}];')
    for e in graph["edges"]:
        out.append(f'  "0x{va_of(image, e["from"]):x}" -> "0x{va_of(image, e["to"]):x}"'
                   f' [class="{e["kind"]}"{_CALL_STYLE[e["kind"]]}];')
    out.append("}")
    return out


def block_graph(image, cr, dis, ann, mono=None):
    """One function's blocks and the edges between them, from the graph the lifter builds
    (expr.tier3_graph), or None where it makes none. Raises expr.TooDeep as tier3_graph
    does.

    Blocks are {"start", "end", "instructions"} as pc_offsets, `end` the address after the
    last instruction. Edges are {"from", "to", "kind"}, one per successor the CFG records:
    `taken` and `fall` for the two arms of a conditional branch, `jump` for an
    unconditional one, `fall` where a block runs into the next. A call does not end a
    block in this CFG, so there is no call-return edge; a branch out of the function, a
    return and a trap end a block with no edge.

    The lifter reads x86_64 as rows of its own, several for some instructions
    (x64lift.py), so what is drawn there is tier 2's graph (cfg.build_cfg) over every
    row. A block ends where the row after its last one starts, rows being of any length
    there (#448)."""
    from .cfg import _is_cond, _target, _jumps, build_cfg
    from .disasm import cut_end
    from .expr import arm64_release, tier3_graph
    end_of_rows = getattr(ann, "end", None)
    if end_of_rows is None:
        with arm64_release(image):
            g = tier3_graph(ann, cut_end(cr, dis), mono)
        if g is None:
            return None
        g_blocks, entry, nxt, origin = g.blocks, g.entry, None, g.origin
    else:
        if not ann:
            return None
        (g_blocks, entry), origin = build_cfg(ann, tier2=True), {}
        addrs = [r[0] for r in ann]
        nxt = dict(zip(addrs, addrs[1:] + [end_of_rows]))
    blocks, edges = [], []
    # A block tier 3 copied, to print it at each goto, is one block of the code still, and
    # each edge to a copy of it is an edge to it (`Tier3Graph.origin`, #425).
    for addr in sorted(g_blocks.keys() - origin.keys()):
        blk = g_blocks[addr]
        if not blk.insns:
            continue
        last = blk.insns[-1]
        blocks.append({"start": addr, "end": last[0] + 4 if nxt is None else nxt[last[0]],
                       "instructions": len(blk.insns)})
        mn = blk.term
        if blk.cexit:
            kinds = ["fall"]
        elif _is_cond(mn):
            inside = _target(last[2]) is not None and blk.exit_target == -1
            kinds = ["taken", "fall"] if inside else ["fall"]
        elif _jumps(mn, last[2]):
            kinds = ["jump"]
        else:
            kinds = ["fall"]
        for i, to in enumerate(blk.succ):
            edges.append({"from": addr, "to": origin.get(to, to),
                          "kind": kinds[i] if i < len(kinds) else "fall"})
    return {"entry": entry, "blocks": blocks, "edges": edges}


_BLOCK_STYLE = {"taken": ", color=darkgreen", "fall": ", color=red",
                "jump": ""}


def block_graph_dot(graph, image, title: str) -> list:
    """The lines of one block_graph as a DOT digraph, block ids by start address."""
    from .disasm import va_of
    out = [f"digraph {dot_quote(title)} {{", "  node [shape=box];"]
    for b in graph["blocks"]:
        va = va_of(image, b["start"])
        n = b["instructions"]
        out.append(f'  "0x{va:x}" [label="0x{va:x} ({n} insn{"" if n == 1 else "s"})"'
                   + (", penwidth=2" if b["start"] == graph["entry"] else "") + "];")
    for e in graph["edges"]:
        out.append(f'  "0x{va_of(image, e["from"]):x}" -> "0x{va_of(image, e["to"]):x}"'
                   f' [class="{e["kind"]}"{_BLOCK_STYLE[e["kind"]]}];')
    out.append("}")
    return out
