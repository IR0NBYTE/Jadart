"""Tier 2: blocks and control flow structure."""
import re
import sys

from helpers import (
    CLEAN, _HOLDS_371, _TAIL_425, _ann, _capstone_available, _flags_371, _needs_capstone,
    _reads_371, _rows_noted_425, _skip, _word_image,
)


def test_tier2_control_flow_reconstruction():
    # benchWithdraw: `if (amount > balance) return false; balance -= amount; return true;`
    # structures to a real if/else (condition x2 > x3, return in both arms).
    if not _capstone_available():
        _skip("  SKIP test_tier2_control_flow_reconstruction (no capstone)")
    from jadart.disasm import (load_instructions, disassemble_function,
                               function_name_by_pc, build_pool_map)
    from jadart.cfg import build_cfg, structure, render
    image, fr, _ = load_instructions(CLEAN)
    refs = [ref for ref, nr, ow, kt in fr.functions if fr.strings.get(nr) == "benchWithdraw"]
    ann = _ann(image, disassemble_function(image, refs[0]),
               function_name_by_pc(image, fr), build_pool_map(fr))
    blocks, entry = build_cfg(ann)
    body = "\n".join(render(blocks, structure(blocks, entry), show=None))
    assert "if (x2 > x3) {" in body
    assert "} else {" in body
    assert body.count("return;") == 2   # return false / return true


def test_tier1_tier2_no_crash_over_sample():
    # The full annotate + build_cfg + structure + render pipeline must not raise on any
    # real function (e.g. a bare `[reg]` load with no displacement once broke the far-load
    # parser). Sweep a large sample and require zero exceptions.
    if not _capstone_available():
        _skip("  SKIP test_tier1_tier2_no_crash_over_sample (no capstone)")
    from jadart.disasm import (load_instructions, disassemble_function,
                               function_name_by_pc, build_pool_map)
    from jadart.cfg import build_cfg, structure, render
    image, fr, _ = load_instructions(CLEAN)
    pc_to_name = function_name_by_pc(image, fr)
    pool_map = build_pool_map(fr)
    ran = 0
    for ref, nr, ow, kt in fr.functions:
        dis = disassemble_function(image, ref)
        if not dis:
            continue
        ann = _ann(image, dis, pc_to_name, pool_map)
        blocks, entry = build_cfg(ann)
        render(blocks, structure(blocks, entry), show=None)
        ran += 1
        if ran >= 1500:
            break
    assert ran >= 1000, "sample too small to be meaningful"


def test_tier2_loop_body_is_reconstructed():
    # benchComputeChecksum: `for (final b in data) acc = (acc*31+b)&mask; return acc;`
    # The loop MUST reconstruct the real body (element load + accumulate) inside the
    # while, with the length test as an exit `break`, not a bare `return` in while(true)
    # (the old naive succ[0] walk dropped the body and followed the exit edge).
    if not _capstone_available():
        _skip("  SKIP test_tier2_loop_body_is_reconstructed (no capstone)")
    from jadart.disasm import (load_instructions, disassemble_function,
                               function_name_by_pc, build_pool_map)
    from jadart.cfg import build_cfg, structure, render
    image, fr, _ = load_instructions(CLEAN)
    refs = [ref for ref, nr, ow, kt in fr.functions if fr.strings.get(nr) == "benchComputeChecksum"]
    assert refs, "benchComputeChecksum not recovered"
    ann = _ann(image, disassemble_function(image, refs[0]),
               function_name_by_pc(image, fr), build_pool_map(fr))
    blocks, entry = build_cfg(ann)
    body = "\n".join(render(blocks, structure(blocks, entry), show=None))
    assert "while (true) {" in body
    # the multiply-by-31 accumulate (mul + #0x1f) must live INSIDE the loop body
    loop = body.split("while (true) {", 1)[1]
    assert "#0x1f" in loop and "mul" in loop, "loop body (acc*31) not reconstructed"
    assert "break;" in loop, "loop-exit test not structured as a break"


def test_logical_flags_do_not_claim_a_carry_comparison():
    # `tst`/`ands` force C=0 and V=0, so a carry- or overflow-based branch after one means
    # something the operands cannot express, `b.hi` there is unconditionally false, not
    # `(a & b) > 0`. Only the Z and N conditions are spelled.
    from jadart.cfg import _cond_text
    assert _cond_text((0, "tst", "x1, x2", ""), "b.eq", "#0") == "(x1 & x2) == 0"
    assert "?" in _cond_text((0, "tst", "x1, x2", ""), "b.hi", "#0")
    assert _cond_text((0, "ands", "x0, x1, x2", ""), "b.ne", "#0") == "(x1 & x2) != 0"


def test_a_follow_node_is_the_one_a_scan_to_the_end_of_the_function_finds():
    """A guard test (#302). `structure`'s `follow` pushes one tag per arm forward in
    reverse postorder and takes the first block the conditional dominates that carries
    both. It stopped only once no tagged block was left to visit, and now stops once no
    block left to visit carries one of the two. This holds each answer it gives, memo
    hits too, to that scan run to the end of the function, on 1,500 random graphs with
    arms that end in a sink, back edges, blocks nothing reaches and second entries,
    traced at the return with the graph, the order and the dominance test it had."""
    import random
    from jadart import cfg
    from jadart.cfg import Block, structure
    seen = {"found": 0, "none": 0, "dead": 0, "undominated": 0}

    def scanned(cur, blocks, rpo, dominates):
        succs = blocks[cur].succ
        if len(succs) != 2 or succs[0] == succs[1] or cur not in rpo:
            return None, False
        tag = {}
        for bit, s in enumerate(succs):
            if s in rpo and s != cur:
                tag[s] = tag.get(s, 0) | (1 << bit)
        both = len([s for s in succs if rpo.get(s, -1) > rpo[cur]]) == 2
        for n in sorted(rpo, key=rpo.get):
            t = tag.get(n, 0) if rpo[n] > rpo[cur] else 0
            if t == 3 and dominates(cur, n):
                return n, both
            if t == 3:
                seen["undominated"] += 1
            for s in blocks[n].succ if t else ():
                if s in rpo and rpo[s] > rpo[n]:
                    tag[s] = tag.get(s, 0) | t
        return None, both

    def returned(frame, event, arg):
        if event == "return":
            cur, up = frame.f_locals["cur"], frame
            while up.f_code.co_name != "structure":
                up = up.f_back
            f = up.f_locals                     # the graph `structure` was handed
            want, both = scanned(cur, f["blocks"], f["rpo"], f["dominates"])
            assert arg == want, (cur, arg, want)
            seen["found" if want is not None else "none"] += 1
            seen["dead"] += want is None and both
        return returned

    def calls(frame, _event, _arg):
        code = frame.f_code
        if code.co_name == "follow" and code.co_filename == cfg.__file__:
            return returned
        return None
    sys.settrace(calls)
    try:
        for seed in range(1500):
            rng = random.Random(seed)
            n = rng.randrange(2, 40)
            blocks = {}
            for i in range(n):
                a = 0x100 * i
                k = rng.choice((0, 1, 2, 2, 2))
                succ = [0x100 * min(n - 1, max(0, i + rng.randrange(-3, 8)))
                        for _ in range(k)]
                blocks[a] = Block(a, [(a, "nop", "", "")], succ,
                                  "b.ne" if k == 2 else "b" if k else "ret",
                                  "x0 != 0" if k == 2 else "")
            roots = tuple(0x100 * rng.randrange(n) for _ in range(rng.randrange(0, 3)))
            structure(blocks, 0, orphans=True, entries=roots)
    finally:
        sys.settrace(None)
    assert seen["found"] > 400 and seen["none"] > 3000, seen
    assert seen["dead"] > 1000 and seen["undominated"] > 500, seen


def test_a_follow_node_is_the_scan_s_where_an_arm_ends_late_or_shares_its_end():
    """A guard test (#311). An arm that ends in a block laid out after the rest of the
    function, or in one other branches share, is where a scan ran on to the end. This
    holds each answer `follow` reads off the dominator tree to the scan run to the end of
    the function, on 3,000 random graphs built the way those blocks come about: arms
    that end in a chain of blocks laid out after everything else, ends that several
    branches share, loops, and second entries. Traced at the return, as #302's guard
    is."""
    import random
    from jadart import cfg
    from jadart.cfg import Block, structure
    seen = {"found": 0, "none": 0, "undominated": 0, "late": 0}

    def scanned(cur, blocks, rpo, dominates, preds):
        succs = blocks[cur].succ
        if len(succs) != 2 or succs[0] == succs[1] or cur not in rpo:
            return None
        tag = {s: 1 << bit for bit, s in enumerate(succs) if rpo.get(s, -1) > rpo[cur]}
        for s in tag:
            # An arm whose block is no candidate the moment it is tagged, and which the
            # scan reaches only after the other arm's.
            if (all(p == cur for p in preds[s] if rpo.get(p, 1 << 30) < rpo[s])
                    and any(rpo[o] < rpo[s] for o in tag if o != s)):
                seen["late"] += 1
        for n in sorted(rpo, key=rpo.get):
            t = tag.get(n, 0) if rpo[n] > rpo[cur] else 0
            if t == 3 and dominates(cur, n):
                return n
            seen["undominated"] += bool(t) and not dominates(cur, n)
            for s in blocks[n].succ if t else ():
                if s in rpo and rpo[s] > rpo[n]:
                    tag[s] = tag.get(s, 0) | t
        return None

    def returned(frame, event, arg):
        if event == "return":
            cur, up = frame.f_locals["cur"], frame
            while up.f_code.co_name != "structure":
                up = up.f_back
            f = up.f_locals                     # the graph `structure` was handed
            want = scanned(cur, f["blocks"], f["rpo"], f["dominates"], f["preds"])
            assert arg == want, (cur, arg, want)
            seen["found" if want is not None else "none"] += 1
        return returned

    def calls(frame, _event, _arg):
        code = frame.f_code
        if code.co_name == "follow" and code.co_filename == cfg.__file__:
            return returned
        return None
    sys.settrace(calls)
    try:
        for seed in range(3000):
            rng = random.Random(seed)
            n, m = rng.randrange(2, 30), rng.randrange(1, 8)
            ends = [0x100 * (n + j) for j in range(m)]       # after everything else
            blocks = {}
            for i in range(n):
                a = 0x100 * i
                k = rng.choice((0, 1, 2, 2, 2))
                succ = [rng.choice(ends) if rng.random() < 0.3 else
                        0x100 * min(n - 1, max(0, i + rng.randrange(-3, 6)))
                        for _ in range(k)]
                blocks[a] = Block(a, [(a, "nop", "", "")], succ,
                                  "b.ne" if k == 2 else "b" if k else "ret",
                                  "x0 != 0" if k == 2 else "")
            for j, a in enumerate(ends):
                k = rng.choice((0, 0, 1, 2))
                succ = [rng.choice(ends[j + 1:] or [0x100 * rng.randrange(n)])
                        for _ in range(k)]
                blocks[a] = Block(a, [(a, "nop", "", "")], succ,
                                  "b.ne" if k == 2 else "b" if k else "brk",
                                  "x0 != 0" if k == 2 else "")
            roots = tuple(0x100 * rng.randrange(n + m)
                          for _ in range(rng.randrange(0, 3)))
            structure(blocks, 0, orphans=True, entries=roots)
    finally:
        sys.settrace(None)
    assert seen["found"] > 400 and seen["none"] > 3000, seen
    assert seen["undominated"] > 1000 and seen["late"] > 1000, seen


def test_a_follow_node_is_the_scan_s_where_it_is_read_off_the_dominator_tree():
    """A guard test (#342). `follow` reads the join off the dominator tree: the first
    child of the conditional, in reverse postorder, that both arms reach by forward
    edges. This holds each answer to the scan run to the end of the function, on 4,000
    random graphs of three kinds: code as a compiler lays it out, with returns part way
    down an arm; checks in a row that jump to blocks after them all, so that the joins
    are far below; and branches to anywhere, with ends that several share. Each with a
    few edges moved, which makes loops with two ways in, and with second entries.
    Traced at the return, as #302's guard is."""
    import random
    from jadart import cfg
    from jadart.cfg import Block, structure
    seen = {"found": 0, "none": 0, "far": 0, "read": 0}

    def scanned(cur, blocks, rpo, dominates):
        succs = blocks[cur].succ
        if len(succs) != 2 or succs[0] == succs[1] or cur not in rpo:
            return None
        tag = {s: 1 << bit for bit, s in enumerate(succs) if rpo.get(s, -1) > rpo[cur]}
        for n in sorted(rpo, key=rpo.get):
            t = tag.get(n, 0) if rpo[n] > rpo[cur] else 0
            if t == 3 and dominates(cur, n):
                return n
            for s in blocks[n].succ if t else ():
                if s in rpo and rpo[s] > rpo[n]:
                    tag[s] = tag.get(s, 0) | t
        return None

    def returned(frame, event, arg):
        if event == "return":
            cur, up = frame.f_locals["cur"], frame
            while up.f_code.co_name != "structure":
                up = up.f_back
            f = up.f_locals                     # the graph `structure` was handed
            want = scanned(cur, f["blocks"], f["rpo"], f["dominates"])
            assert arg == want, (cur, arg, want)
            seen["found" if want is not None else "none"] += 1
            if want is not None:
                seen["far"] += f["rpo"][want] - f["rpo"][cur] > 16
        return returned

    def calls(frame, _event, _arg):
        code = frame.f_code
        if code.co_filename == cfg.__file__:
            if code.co_name == "follow":
                return returned
            seen["read"] += code.co_name == "meet"
        return None

    def written(rng):
        # What a compiler lays out: statements in a row, if and else, loops, and
        # returns part way down an arm, which leave the conditional above no
        # post-dominator. Built last statement first, block 0 the entry.
        succs = [None]

        def block(*to):
            succs.append(list(to))
            return len(succs) - 1

        def row(k, after, deep):
            for _ in range(k):
                after = one(after, deep)
            return after

        def one(after, deep):
            r = rng.random()
            if deep > 4 or r < 0.25:
                return block(after)
            if r < 0.35:
                return block()
            if r < 0.50:
                return block(block(), after)
            if r < 0.90:
                return block(row(rng.randrange(4), after, deep + 1),
                             row(rng.randrange(4), after, deep + 1))
            head = block()
            succs[head] = [row(rng.randrange(1, 4), head, deep + 1), after]
            return head
        succs[0] = [row(rng.randrange(2, 9), block(), 0)]
        return succs

    def laddered(rng):
        # Checks in a row that each jump to one of the blocks after them all, twice
        # over, so the arms of one meet below every check after it.
        n, m = rng.randrange(2, 30), rng.randrange(1, 12)
        succs = [[2 * n + rng.randrange(m), i + 1] for i in range(2 * n)]
        return succs + [[2 * n + j + 1] if j + 1 < m and rng.random() < 0.3 else []
                        for j in range(m)]

    def tangled(rng):
        # Branches a few blocks back or any distance on, and ends after the rest.
        n, m = rng.randrange(2, 50), rng.randrange(1, 8)
        reach = rng.choice((6, 6, n, 2 * n))
        succs = []
        for i in range(n):
            k = rng.choice((0, 1, 2, 2, 2, 2))
            succs.append([n + rng.randrange(m) if rng.random() < 0.15 else
                          min(n - 1, max(0, i + rng.randrange(-3, reach)))
                          for _ in range(k)])
        for j in range(m):
            k = rng.choice((0, 0, 1, 2))
            succs.append([rng.randrange(n + j + 1, n + m) if j + 1 < m else
                          rng.randrange(n) for _ in range(k)])
        return succs
    sys.settrace(calls)
    try:
        for seed in range(4000):
            rng = random.Random(seed)
            succs = (written, laddered, tangled)[seed // 8 % 3](rng)
            for _ in range(rng.choice((0, 0, 1, 3))):        # and a few edges moved
                at = rng.choice([sc for sc in succs if sc] or [[0]])
                at[rng.randrange(len(at))] = rng.randrange(len(succs))
            blocks = {}
            for i, sc in enumerate(succs):
                a, k = 0x100 * i, len(sc)
                blocks[a] = Block(a, [(a, "nop", "", "")], [0x100 * t for t in sc],
                                  "b.ne" if k == 2 else "b" if k else "ret",
                                  "x0 != 0" if k == 2 else "")
            roots = tuple(0x100 * rng.randrange(len(succs))
                          for _ in range(rng.randrange(0, 3)))
            structure(blocks, 0, orphans=True, entries=roots)
    finally:
        sys.settrace(None)
    assert seen["found"] > 7000 and seen["none"] > 50000 and seen["far"] > 4000, seen
    assert seen["read"] > 25000, seen


def test_tier2_places_a_block_no_edge_reaches_and_says_so():
    """Tier 2 placed only what the entry reaches, so a catch entry after a `ret` or a `b`,
    which only an exception edge leads to, was in no statement: 8,580 instructions of the
    clean fixture, and nothing in the output said so (#67). `orphans` places every block,
    the unreached ones last, each after a note that no edge of the graph leads there."""
    from jadart.cfg import UNREACHED, build_cfg, render, structure
    # f(x1) { if (x1 == 0) return 7; return; } then a catch entry after the last `ret`
    rows = [("cmp", "x1, #0"), ("b.ne", "#0x10"), ("mov", "x0, #7"), ("ret", ""),
            ("ret", ""), ("sub", "x15, x29, #0x20"), ("mov", "x0, #3"), ("ret", "")]
    blocks, entry = build_cfg([(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)])
    plain = [ln.strip() for ln in render(blocks, structure(blocks, entry), show=None)]
    assert "sub x15, x29, #0x20" not in plain, plain
    body = [ln.strip() for ln in render(blocks, structure(blocks, entry, orphans=True),
                                         show=None)]
    assert body[:len(plain)] == plain, body            # only ever added at the end
    assert body[len(plain):] == ["// " + UNREACHED, "L_0x14:", "sub x15, x29, #0x20",
                                 "mov x0, #3", "return;"], body


def test_the_unreached_note_goes_only_where_no_edge_leads_in():
    """The note says no edge of the graph leads into a section, so a section another
    unreached section jumps to, or the code after a trap that one jumps back into, does
    not get it: the `goto` printed into it would say otherwise. On the clean fixture a
    catch body's own continuation was marked as maybe dead (#67 review)."""
    from jadart.cfg import UNREACHED, build_cfg, render, structure

    def body(rows):
        ann = [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)]
        blocks, entry = build_cfg(ann)
        stmts = structure(blocks, entry, orphans=True)
        return [ln.strip() for ln in render(blocks, stmts, show=None)]
    note = "// " + UNREACHED
    # ret | mov; ret @0x8 | sub; b 0x8 @0x10: only the last is reached by nothing
    out = body([("ret", ""), ("ret", ""), ("mov", "x0, #2"), ("ret", ""),
                ("sub", "x15, x29, #0x20"), ("b", "#0x8")])
    assert out.count(note) == 2 and out[out.index("L_0x8:") - 1] != note, out
    assert out[out.index("L_0x10:") - 1] == note and "goto L_0x8;" in out, out
    # brk | mov; ret @0x4 | sub; b 0x4: the code after the trap is jumped to
    out = body([("brk", "#0"), ("mov", "x0, #1"), ("ret", ""),
                ("sub", "x15, x29, #0x20"), ("b", "#0x4")])
    assert out[out.index("L_0x4:") - 1] != note, out
    assert out[out.index("L_0xc:") - 1] == note and "goto L_0x4;" in out, out


def test_an_unreached_tangle_too_deep_to_structure_is_counted_not_a_crash():
    """structure() recurses with the nesting, and a chain of conditionals each to its own
    `ret` raises RecursionError at a few hundred (#81). Main never placed unreached code,
    so placing it must not turn a crafted binary into a crash: what cannot be structured
    is counted in a note instead."""
    from jadart.cfg import build_cfg, structure
    n = 2000
    rows = [("ret", "")]
    for i in range(n):
        rows += [("cbz", f"x0, #{(1 + 2 * n + 1 + i) * 4:#x}"), ("mov", f"x1, #{i}")]
    rows += [("ret", "")] + [("ret", "")] * n
    blocks, entry = build_cfg([(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)])
    stmts = structure(blocks, entry, orphans=True)
    notes = [s[1] for s in stmts if s[0] == "note"]
    assert notes and "nested too deeply to structure; `disasm` lists them" in notes[-1]


def test_structure_places_a_cut_off_block_only_where_another_leads_to_it():
    """`cut` names where the edges the caller took out led. A block only those lead to
    stays out of the orphans; one another unreached block jumps to is still placed, since
    that jump is in the graph and the output shows it."""
    from jadart.cfg import build_cfg, render, structure
    # ret | mov; ret @0x4, cut | sub; b 0x4 @0xc, unreached
    rows = [("ret", ""), ("mov", "x0, #1"), ("ret", ""), ("sub", "x15, x29, #0x20"),
            ("b", "#0x4")]
    blocks, entry = build_cfg([(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)])
    alone = structure(blocks, entry, orphans=True, cut={0x4})
    assert ("label", 0x4) in alone and ("label", 0xc) in alone, alone
    rows = [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows[:3])]
    blocks, entry = build_cfg(rows)
    out = [ln.strip() for ln in render(blocks, structure(blocks, entry, orphans=True,
                                                         cut={0x4}), show=None)]
    assert out == ["return;"], out


def test_a_compound_condition_negates_as_a_whole():
    """`structure` prints the branch not taken, the negation of the branch's condition,
    whenever the body is the fall-through. Flipping only the first operator turned arm32's
    `cmp; cmpeq; beq` into `r1 != 0 && r0 == 0`, which is false for a value whose low word
    alone is zero though the CPU then runs the body: 2,821 of the 2,827 `&&` and `||`
    conditions in arm32-2.19.6's tier 2 (#70)."""
    from jadart.cfg import build_cfg, negate_cond, render, structure
    rows = [("cmp", "r1, #0"), ("cmpeq", "r0, #0"), ("beq", "#0x14"), ("mov", "r0, #1"),
            ("bx", "lr"), ("mov", "r0, #2"), ("bx", "lr")]
    blocks, entry = build_cfg([(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)])
    body = [ln.strip() for ln in render(blocks, structure(blocks, entry), show=None)]
    assert "if (r1 != 0 || r0 != 0) {" in body, body
    assert negate_cond("r1 != 0 || r0 != 0") == "r1 == 0 && r0 == 0"
    assert negate_cond("r2 != (r0 >> 1) || sb != (r0 >> 31)") == \
        "r2 == (r0 >> 1) && sb == (r0 >> 31)"
    assert negate_cond("!(isNaN(d0))") == "isNaN(d0)"
    assert negate_cond("isNaN(d0) || isNaN(d1)") == "!(isNaN(d0) || isNaN(d1))"
    assert negate_cond("!(a) || !(b)") == "a && b"
    assert negate_cond("isNaN(a < b)") == "!(isNaN(a < b))"     # an operand's own `<`
    assert negate_cond("(r0 & 1) == 0") == "(r0 & 1) != 0"
    assert negate_cond('x0 == "a || b == c"') == '!(x0 == "a || b == c")'


def test_code_after_a_trap_is_still_shown():
    """The code after a trap is reached by no edge once the trap ends its block, and it
    can be a catch entry, which only an exception edge leads to. `structure` placed only
    what the entry reaches, so ending the block dropped 182 instructions in 12 sections of
    the clean fixture, 5 of them opening with `sub x15, x29, #imm`, a catch entry's stack
    reset. It goes in as its own labelled section, and nothing leads into it."""
    from jadart.cfg import UNREACHED, build_cfg, render, structure
    rows = [("cmp", "x1, #0"), ("b.ne", "#0x10"), ("mov", "x0, #7"), ("ret", ""),
            ("bl", "#0x100"), ("brk", "#0"), ("sub", "x15, x29, #0x10"),
            ("mov", "x0, #3"), ("ret", "")]
    blocks, entry = build_cfg([(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)])
    assert blocks[0x10].succ == [] and 0x18 in blocks, blocks
    body = [ln.strip() for ln in render(blocks, structure(blocks, entry), show=None)]
    i = body.index("brk #0")
    assert body[i + 1:] == ["}", "// " + UNREACHED, "L_0x18:", "sub x15, x29, #0x10",
                            "mov x0, #3", "return;"], body
    assert not any(ln.startswith("goto") for ln in body), body


def test_a_goto_out_of_the_function_leaves_the_labels_after_it():
    """`render` printed `goto sub_0x..` for a branch out of the function by rebinding the
    name of its own label printer, so every `L_0x..:` after it in the same body printed
    nothing while the goto naming it stayed: 17 gotos to a missing label in the clean
    fixture's `export -t 2` (#66)."""
    from jadart.cfg import build_cfg, render
    from jadart.disasm import Printer
    blocks, _ = build_cfg([(0, "b", "#0x100", ""), (4, "mov", "x0, #1", ""),
                           (8, "ret", "", "")])
    stmts = [("goto", 4), ("exit", 0x100), ("label", 4), ("asm", 4)]
    for show in (Printer(_word_image([0xD503201F] * 3, "arm64", 0x1000)), None):
        body = [ln.strip() for ln in render(blocks, stmts, show=show)]
        assert body[:2] == ["goto L_0x4;", "goto sub_0x100;" if show is None
                            else "goto sub_0x1100;"], body
        assert body[2:] == ["L_0x4:", "mov x0, #1", "return;"], body


def test_dominators_are_the_ones_the_iteration_found():
    """A guard test (#319). `cfg._idoms` was Cooper, Harvey and Kennedy's iteration and
    is now Lengauer and Tarjan's algorithm. This holds both of what it returns, the
    immediate dominators and the order of the walk, to the iteration as main had it,
    copied here, on 20,000 random graphs: up to three edges out of a block, edges out
    of the map, self loops, an entry that is no block, and the graphs `structure`
    builds the post-dominators over."""
    import random
    from jadart.cfg import _idoms

    def iteration(blocks, entry, succ):
        order, seen, stack = [], set(), [entry]
        while stack:
            n = stack.pop()
            if n in seen or n not in blocks:
                continue
            seen.add(n)
            order.append(n)
            stack += [s for s in succ(n) if s in blocks]
        rpo = {n: i for i, n in enumerate(order)}
        preds = {n: [] for n in order}
        for n in order:
            for s in succ(n):
                if s in preds:
                    preds[s].append(n)
        idom = {entry: entry}

        def inter(a, b):
            while a != b:
                while rpo[a] > rpo[b]:
                    a = idom[a]
                while rpo[b] > rpo[a]:
                    b = idom[b]
            return a
        changed = True
        while changed:
            changed = False
            for n in order[1:]:
                new = None
                for p in preds[n]:
                    if p in idom:
                        new = p if new is None else inter(p, new)
                if new is not None and idom.get(n) != new:
                    idom[n], changed = new, True
        return idom, order
    deep = 0
    for seed in range(20000):
        rng = random.Random(seed)
        n = rng.randrange(1, 40)
        g = {i: [rng.randrange(n + 3) for _ in range(rng.choice((0, 1, 2, 2, 3)))]
             for i in range(n)}
        if seed % 2:                    # reversed, from a virtual exit, as structure does
            r = {-1: [i for i in g if not g[i]]}
            for i, ss in g.items():
                for s in ss:
                    r.setdefault(s, []).append(i)
            g, entry, blocks = r, -1, set(range(-1, n))
        else:
            entry, blocks = rng.randrange(n + 1), set(range(n))
        want = iteration(blocks, entry, lambda x: g.get(x, []))
        assert _idoms(blocks, entry, lambda x: g.get(x, [])) == want, seed
        depth = {entry: 0}
        for b in want[1][1:]:
            d, x = 0, b
            while want[0][x] != x:
                d, x = d + 1, want[0][x]
            depth[b] = d
        deep += max(depth.values()) >= 5
    assert deep > 4000, deep


def test_a_condition_reads_what_the_flags_hold():
    """Each unsigned condition `_cond_text` spells after an integer compare, a subtract
    or an add holds exactly when the CPU's flags make the branch go, over the values
    where the readings part: zero, the two ends of the signed range and of the unsigned.

    hs, lo, hi and ls read the carry, and printed `x5 < x6` for lo they were the signed
    comparison: `cmp x5, x6; cset x0, lo` disagreed with a CPU on 24 of 40 random
    entry states, and a bounds check, one unsigned compare of the index against the
    length, read as passing a negative index (#371). After an add the carry is the
    carry out, which printed as the sign of the sum. A condition with no exact
    spelling prints `?`, which nothing takes for a claim."""
    from jadart.cfg import _cond_text
    edge = [0, 1, 2, 7, (1 << 63) - 1, 1 << 63, (1 << 63) + 1, (1 << 64) - 2, (1 << 64) - 1]
    rows = {"cmp": "x5, x6", "subs": "x1, x5, x6", "cmn": "x5, x6", "adds": "x1, x5, x6"}
    spelled = 0
    for setter, op in rows.items():
        for cc, holds in _HOLDS_371.items():
            cond = _cond_text((0, setter, op, ""), "b." + cc, "#0")
            if "?" in cond:
                continue
            spelled += 1
            for a in edge:
                for b in edge:
                    assert (_reads_371(cond, {"x5": a, "x6": b})
                            == holds(*_flags_371(setter, a, b))), (
                        setter, cc, cond, hex(a), hex(b))
    # All four after each of the two subtracts; after an add hs and lo, the carry out,
    # and hi and ls declined.
    assert spelled == 12
    # ...and against a constant.
    for setter, op in (("cmp", "x5, #7"), ("subs", "x1, x5, #7"), ("cmn", "x5, #7"),
                       ("adds", "x1, x5, #7"), ("cmp", "x5, #0"), ("cmn", "x5, #0")):
        k = int(op.rsplit("#", 1)[1])
        for cc, holds in _HOLDS_371.items():
            cond = _cond_text((0, setter, op, ""), "b." + cc, "#0")
            if "?" in cond:
                assert setter in ("cmn", "adds") and cc in ("hi", "ls"), (setter, cc)
                continue
            for a in edge + [(1 << 64) - 7, (1 << 63) - 7, (1 << 63) + 7]:
                assert _reads_371(cond, {"x5": a}) == holds(*_flags_371(setter, a, k)), (
                    setter, cc, cond, hex(a))


def test_a_floating_point_compare_keeps_the_plain_operators():
    """The carry conditions after `fcmp` order two doubles, which have no unsigned
    reading: `fcmp d0, d1; b.lo` is `d0 < d1`. Those that also hold when a side is NaN
    are the negation of an ordering, never the reversed operator (#402)."""
    from jadart.cfg import _cond_text
    for cc, want in (("lo", "d0 < d1"), ("hs", "!(d0 < d1)"), ("hi", "!(d0 <= d1)"),
                     ("ls", "d0 <= d1"), ("mi", "d0 < d1"), ("pl", "!(d0 < d1)"),
                     ("lt", "!(d0 >= d1)"), ("ge", "d0 >= d1")):
        assert _cond_text((0, "fcmp", "d0, d1", ""), "b." + cc, "#0") == want
    assert _cond_text((0, "fcmp", "d0, d0", ""), "b.vs", "#0") == "isNaN(d0)"


def test_hi_and_ls_after_an_add_compare_the_operand_with_minus_the_constant():
    """hi and ls after `cmn` or `adds` read the carry out of the sum and whether it is
    zero, and printed `? u<= ?` (#419). The carry of a + k is set when a is above ~k,
    and with the sum not zero hi holds exactly when a is above -k, unsigned at the
    operand's width: `cmn w1, #5; b.hi` is `w1 u> -5`. With k = 0 there is no carry,
    hi never holds, and `a u> -1` says so. Against a register the zero sum needs a
    guard of its own, and the condition stays declined. The truth table runs each
    printed condition and its negation over the flags at 32 and at 64 bits."""
    from jadart.cfg import _cond_text, negate_cond
    assert _cond_text((0, "cmn", "w1, #5", ""), "b.hi", "#0") == "w1 u> -5"
    assert _cond_text((0, "adds", "x3, x1, #5", ""), "b.ls", "#0") == "x1 u<= -5"
    assert _cond_text((0, "cmn", "x1, #0", ""), "b.hi", "#0") == "x1 u> -1"
    for n, r in ((64, "x"), (32, "w")):
        m = (1 << n) - 1
        edge = [0, 1, 2, 3, 4, 5, 0x10, 0xfff, 1 << (n - 1), (1 << (n - 1)) - 1,
                m - 0xfff, m - 0x10, m - 5, m - 4, m - 3, m - 1, m]

        def reads(cond, a):
            lhs, rel, rhs = re.fullmatch(r"(.+) u([<>]=?) (.+)", cond).groups()
            x, y = (eval(side, {}, {r + "5": a}) & m for side in (lhs, rhs))
            return {"<": x < y, "<=": x <= y, ">": x > y, ">=": x >= y}[rel]
        for k in (0, 1, 4, 5, 0x10, 0xfff):
            for setter, op in (("cmn", f"{r}5, #{k}"), ("adds", f"{r}1, {r}5, #{k}")):
                for cc in ("hi", "ls"):
                    cond = _cond_text((0, setter, op, ""), "b." + cc, "#0")
                    for a in edge:
                        total = a + k
                        c, z = total >> n, int(total & m == 0)
                        want = _HOLDS_371[cc](0, z, c, 0)
                        assert reads(cond, a) == want, (op, cc, cond, hex(a))
                        assert reads(negate_cond(cond), a) != want, (op, cc, cond)
    for setter, op in (("cmn", "x1, x2"), ("adds", "w3, w1, w2")):
        for cc in ("hi", "ls"):
            assert "?" in _cond_text((0, setter, op, ""), "b." + cc, "#0"), (op, cc)


def test_the_step_past_a_trap_does_not_place_an_idle_block():
    """entry_reach steps from a block that ends a path to the block after it, which can
    be a catch entry. A block the caller marks `idle`, a stack check's slow path that
    is the stub call and the branch back, is not one, and the step leaves it where a
    `ret` before it does: out of what structure places, under no label (#423)."""
    from jadart.cfg import build_cfg, entry_reach, structure
    rows = [(0x0, "nop", "", ""), (0x4, "brk", "#0", ""), (0x8, "bl", "#0x100", ""),
            (0xc, "b", "#0x0", "")]
    blocks, entry = build_cfg(rows, traps=("brk",))
    assert entry_reach(blocks, entry) == {0x0, 0x8}
    blocks[0x8].idle = True
    assert entry_reach(blocks, entry) == {0x0}
    assert ("label", 0x8) not in structure(blocks, entry, orphans=True, cut={0x8})


def test_a_test_an_edge_the_caller_cut_leads_to_is_not_joined():
    """A block an edge the caller took out of the graph leads to has a way in the graph
    does not hold, as an entry of its own does, so `structure` folds it into no test
    before it, and it is placed as a block (#425)."""
    from jadart.cfg import Joined, build_cfg, structure
    blocks, entry = build_cfg(_rows_noted_425(_TAIL_425))

    def walk(ss):
        for s in ss:
            yield s
            if s[0] == "if":
                yield from walk(s[2])
                yield from walk(s[3])
    joined = list(walk(structure(blocks, entry, joins=True)))
    assert any(s[0] == "if" and isinstance(s[1], Joined) for s in joined)
    assert ("asm", 0x1010) not in joined, joined
    kept = list(walk(structure(blocks, entry, cut=frozenset({0x1010}), joins=True)))
    assert not any(s[0] == "if" and isinstance(s[1], Joined) for s in kept), kept
    assert ("asm", 0x1010) in kept, kept


def test_a_joined_condition_negates_by_de_morgan():
    """`!(a || b)` is `!a && !b`: negating a joined condition negates each test, keeps
    the block each is asked at, and a side of the other operator keeps its parentheses
    (#425)."""
    from jadart.cfg import Joined, negate_cond
    j = Joined(" || ", "x5 == 1", 0x10, Joined(" && ", "x6 < 2", 0x14, "x7 != 0"))
    assert j == "x5 == 1 || (x6 < 2 && x7 != 0)"
    n = negate_cond(j)
    assert isinstance(n, Joined) and n.at == 0x10 and n.right.at == 0x14
    assert n == "x5 != 1 && (x6 >= 2 || x7 == 0)"
    assert negate_cond(n) == j and j.blocks() == [0x10, 0x14]


def test_a_joined_condition_keeps_its_way_out_when_it_is_negated():
    """The lifter asks what is read past the way out two joined tests share, and an `if`
    printed the other way round holds the negation of the condition (#592)."""
    from jadart.cfg import Joined
    j = Joined(" || ", Joined(" || ", "x0 == 0", 8, "x1 == 0", 32), 16, "x2 == 0", 32)
    n = j.negated()
    assert (n.out, n.left.out, n.op, n.negated()) == (32, 32, " && ", j), n
    assert n.negated().out == 32


def test_x64_branch_names_are_no_arm_instruction():
    """The names tier 2 ends an x86_64 block at are read off the mnemonic alone on every
    machine, so none may be an instruction of arm64 or arm32 that goes on: past the ones
    they share, `ret` and `hlt`, capstone has none of them there, and no arm mnemonic has
    the space a prefix is read by (#589)."""
    _needs_capstone()
    import capstone
    from jadart.cfg import _LEAVES, _X64_CC, _X64_COUNT, TRAPS
    ours = (_LEAVES | TRAPS | set(_X64_CC) | set(_X64_COUNT) | {"jmp"}) - {
        "ret", "br", "bx", "hlt", "brk", "udf", "bkpt", "trap"}
    x64 = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    names = lambda md: {md.insn_name(i) for i in range(1, 4000)} - {None}
    assert ours <= names(x64), ours - names(x64)
    for arch in (capstone.CS_ARCH_ARM64, capstone.CS_ARCH_ARM):
        arm = names(capstone.Cs(arch, capstone.CS_MODE_ARM))
        assert len(arm) > 400 and not arm & ours, arm & ours
        assert not [n for n in arm if " " in n]


def test_x64_rows_stepped_over_write_what_capstone_says_they_write():
    """`_x64_writes` against capstone's own list of the registers written, over the
    encodings of every row the flag reader steps over: none writes a register it does not
    count, or a flag, or memory it does not count. Left out are the registers no
    condition can name: control, debug and MMX, and the segments that move no address in
    64-bit code. capstone lists no memory write for a `movups` store, so what is counted
    past its list is no failure."""
    _needs_capstone()
    import capstone
    from jadart.cfg import _x64_writes, _X64_FAMILY, _X64_KEEPS_FLAGS
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    unnamed = re.compile(r"(?:cr|dr|mm)\d+|[cdes]s")
    seen, strings = set(), 0
    for pre in (b"", b"\x66", b"\x67", b"\xf2", b"\xf3", b"\x64", b"\x48", b"\x4d",
                b"\x66\x48", b"\xf2\x48", b"\xf3\x48", b"\x67\xf2"):
        for op in [bytes([a]) for a in range(256)] + [b"\x0f" + bytes([a])
                                                      for a in range(256)]:
            for modrm in (0x00, 0x07, 0x44, 0xc1, 0xe0, 0xe8, 0xf7, 0xc4):
                code = pre + op + bytes([modrm, 0x18, 0x10]) + b"\0" * 8
                i = next(md.disasm(code, 0), None)
                if i is None or i.mnemonic not in _X64_KEEPS_FLAGS:
                    continue
                seen.add(i.mnemonic)
                regs, mem = _x64_writes(i.mnemonic, i.op_str)
                wrote = {_X64_FAMILY.get(n, n) for n in
                         map(i.reg_name, i.regs_access()[1])}
                wrote = {n for n in wrote if not unnamed.fullmatch(n)}
                what = (i.bytes.hex(), i.mnemonic, i.op_str, wrote, regs)
                assert wrote <= regs, what
                stores = any(o.type == capstone.CS_OP_MEM and
                             o.access & capstone.CS_AC_WRITE for o in i.operands)
                assert mem or not stores, what
                strings += i.op_str.count("[") > 1
    assert seen == _X64_KEEPS_FLAGS and strings, _X64_KEEPS_FLAGS - seen
