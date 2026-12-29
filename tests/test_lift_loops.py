"""Tier 3: loops."""
import re
import sys

from helpers import (
    _jumps_to, _lands_at,
    _CHECK_423, _CHECK_485, _FIRST_485, _FORMS_333, _LOOP_574, _MONO_ROWS, _RANGE_424,
    _SLOW_485, _STACK_424, _STORE_485, _THROW_424, _ahead_486, _capstone_available,
    _chain_584, _checks_485, _count_505, _gotos_kept, _graphs_282, _lift, _lift_340,
    _lift_485, _lift_502, _lift_asm, _lift_noted, _lift_rows, _no_gotos_425, _noted_509,
    _pair_502,
    _rows_333, _rows_485, _rows_noted_425, _second_485, _skip, _tag_read,
)


def test_tier3_reconstructs_loop_accumulator():
    # int benchComputeChecksum(List data) {
    #   for (b in data) acc = (acc*31 + b) & mask; return acc; }
    # The loop-carried accumulate must become an assignment with `* 31` and an element
    # read, the length test an exit `break`, and the index a `+= 1` increment.
    if not _capstone_available():
        _skip("  SKIP test_tier3_reconstructs_loop_accumulator (no capstone)")
    body = _lift("benchComputeChecksum")
    assert "while (true) {" in body
    loop = body.split("while (true) {", 1)[1]
    assert "break;" in loop
    assert "* 31" in loop                     # acc * 31 (mul + immediate lifted)
    # data[i]: base + index*scale. Asserted by SHAPE, not by which register happened to
    # hold the list, both operands are loop-carried, so both are named variables now and
    # pinning `[x4]` would pin the symptom this test's subject exists to remove.
    assert re.search(r"\bt\d+\[t\d+\]", loop), loop
    assert "+= 1" in loop                     # index increment materialised across the back edge
    # The accumulator is a NAMED loop variable bound before the loop, not a bare machine
    # register reset at the header. `acc` is live in and written, so it is carried.
    assert re.search(r"var t\d+ = ", body.split("while (true) {", 1)[0]), body
    assert not re.search(r"\b[wx](?:3[01]|[12]\d|\d)\b", loop), (
        "a loop-carried value printed as a machine register: " + loop)


def test_guard_a_loop_in_an_arm_carries_a_register_a_save_named():
    """A field read saved to a slot, a loop in one arm of an `if` that loads another
    slot into the register the read was in, and a store to the field before the slot
    is reloaded. The register took the save's name, and the join after the arm wrote
    it bare, as the value the function came in with: the loop has to carry it out,
    as it does where nothing is named (#481)."""
    body = _lift_asm([("stur", "x0, [x29, #-0x20]"), ("ldur", "x11, [x3, #0x17]"),
                      ("stur", "x11, [x29, #-8]"), ("tbz", "x0, #0, #0x24"),
                      ("mov", "x19, #0"), ("ldur", "x11, [x29, #-0x20]"),
                      ("add", "x19, x19, #1"), ("cmp", "x19, #2"), ("b.lt", "#0x14"),
                      ("stur", "x12, [x20, #0x17]"), ("ldp", "x12, x4, [x29, #-0x10]"),
                      ("stur", "x4, [x1, #0xf]"), ("mov", "x0, x11"), ("ret", "")])
    assert "x11" not in body and re.search(r"\bt\d+ = x0;", body), body


#: x0 is 16 above a loop that leaves by a goto from inside another, comes back to its
#: head by one, and has written x0 by then, to a value no name holds there (#589).
_BACK_589 = """
mov x6, #4
mov x0, #0x10
LA:
mov x16, #2
mov x11, #-1
mul x2, x0, x11
LB:
add x0, x4, x3
and x9, x16, #1
cbnz x9, LD
sub x8, x8, x2
mov x3, x6
cbz w8, LQ
b LR
LQ:
b LF
LR:
orr x0, x0, x25
subs x16, x16, #1
b.ne LB
subs x6, x6, #1
b.ne LA
LD:
add x8, x16, x8
b LG
LF:
mov x0, #5
LG:
str x8, [x7, #7]
str x0, [x7, #15]
ret
"""


def test_a_register_a_goto_back_to_a_loop_hands_on_lost_is_unknown_at_its_head():
    """A loop's head a goto comes back to had, for a register that goto hands on lost,
    the value the walk fell in with: `var t3 = 16;` below the label, on every trip, where
    the second one has something else in x0. It reads as a value nobody knows (#589)."""
    lines = _lift_485(_BACK_589)
    (label,) = [i for i, ln in enumerate(lines) if re.fullmatch(r"L_0x\w+:", ln)
                and lines[i + 1].startswith("var ")]
    assert f"goto {lines[label][:-1]};" in lines, lines
    assert re.fullmatch(r"var t\d+ = x0_unknown;", lines[label + 1]), lines
    assert not any(re.search(r"\b16\b", ln) for ln in lines), lines


def test_a_loop_does_not_leave_stale_values_behind_it():
    # `carried` is written-and-live-on-entry, and restoring only those left every register
    # the loop assigns WITHOUT reading first still holding its value from before the loop.
    # Set x9 to 5, write 7 to it in the body, and the code after the loop printed `return
    # 5;`, a confident wrong answer, which is the one thing this tool must not produce.
    body = _lift_asm([("mov", "x9, #5"), ("mov", "x9, #7"), ("cbnz", "x2, #4"),
                      ("mov", "x0, x9"), ("ret", "")])
    assert "return 5;" not in body, body
    # Nor `return x9;`, which reads as the x9 the function came in with: the loop sets
    # a name on each way out of it, and the return reads that (#468).
    assert "return x9;" not in body and "t0 = 7;" in body, body
    assert body.splitlines()[-1].strip() == "return t0;", body


def test_a_goto_into_a_loop_head_reads_no_name_the_goto_skipped():
    # A loop head a goto also reaches was left out of the goto join's rules, because the
    # loop binds its own names there; the way in the walk did not take brought a state it
    # never saw, and the body read `t0`, set only on the walked way (#125).
    from jadart.expr import _def_use, lift_function

    def lift(rows):
        return [ln.strip() for ln in lift_function(
            [(i * 4, *r, "") for i, r in enumerate(rows)])]
    body = lift([("mov", "x9, #1"), ("add", "x17, x14, #7"), ("sub", "x8, x0, x3"),
                 ("cbnz", "x5, #0x1c"), ("adcs", "x0, x0, x4"), ("cmp", "x6, x7"),
                 ("b.ge", "#0x28"), ("stur", "x8, [x2, #15]"), ("sub", "x9, x9, #1"),
                 ("tbz", "x9, #63, #0x1c"), ("ret", "")])
    # x8 is x0 - x3 on both ways in, and only the walked one spells it by a name: each
    # sets the one the loop reads. The bare x8 this asked for was a wrong value on both,
    # the one the function came in with.
    assert "x2.field_0x10 = t1;" in body and "goto L_0x1c;" in body, body
    assert body[body.index("L_0x1c:") - 1] == "t1 = t0;", body
    assert body[body.index("goto L_0x1c;") - 1] == "t1 = x0 - x3;", body
    assert "x2.field_0x10 = t0;" not in body, body
    # ...nor a value only the walked way in left in a register: the goto's way in still
    # has the x9 it came with, and main stored the 5 the other way set. Each way in
    # sets the name the store reads, 5 on the one the walk falls in by and x9 on the
    # goto; the bare x9 read on both was the value the function came in with, and on
    # 2 of 40 entry states the CPU stored the 5 (#504).
    body = lift([("and", "x10, x10, #7"), ("cbnz", "x5, #0x14"), ("mov", "x9, #5"),
                 ("cmp", "x6, x7"), ("b.ge", "#0x20"), ("stur", "x9, [x2, #0xf]"),
                 ("subs", "x10, x10, #1"), ("b.gt", "#0x14"), ("ret", "")])
    store = next(ln for ln in body if ln.startswith("x2.field_0x10 = "))
    name = store[len("x2.field_0x10 = "):-1]
    assert re.fullmatch(r"t\d+", name) and f"{name} = 5;" in body, body
    assert body[body.index("goto L_0x14;") - 1] == f"{name} = x9;", body
    # An instruction that keeps part of its destination reads it, so a raw one says
    # what it held.
    assert _def_use("bfi", "x0, x1, #3, #8") == ({"x0"}, {"x0", "x1"})
    assert _def_use("movk", "x0, #0x1234, lsl #16") == ({"x0"}, {"x0"})
    assert _def_use("ins", "v0.d[1], x3") == ({"d0"}, {"d0", "x3"})
    assert _def_use("ins", "v0.d[0], x3") == ({"d0"}, {"x3"})
    # capstone spells a lane insert `mov`, and only a low doubleword one replaces dN
    assert _def_use("mov", "v0.s[1], w3") == ({"d0"}, {"d0", "x3"})
    assert _def_use("mov", "v0.d[0], x3") == ({"d0"}, {"x3"})
    assert lift([("add", "x0, x2, #1"), ("bfi", "x0, x1, #3, #8"),
                 ("str", "x0, [x4, #7]"), ("ret", "")])[0] == (
        "bfi x0, x1, #3, #8   // x0 holds x2 + 1")


def test_a_loop_carries_a_register_it_reads_only_as_a_call_argument():
    # A loop decides what it carries from the registers its body reads before writing,
    # and a call read none: x2, passed to the call and then set from its result, printed
    # as the value from before the loop on every trip (#142).
    from jadart.expr import lift_function
    rows = [("mov", "x2, #0"), ("mov", "x1, x6"), ("bl", "#0x200"), ("mov", "x2, x0"),
            ("cbnz", "x0, #0x4"), ("ret", "")]
    body = [ln.strip() for ln in lift_function(
        [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)], arity=lambda pc: 2)]
    # The call declares what it left in x1, which the loop carries, so its own result
    # takes the number after that. The latch said `t1 = x6;` on main, the entry x6 on
    # every trip, where the callee may have left anything in x1 (#176). The `ret` reads
    # the call's result, which the loop carries out as `t0` (#574).
    assert body[:4] == ["var t0;", "var t1 = 0;", "var t2 = x6;", "while (true) {"], body
    res = re.fullmatch(r"var (t\d+) = sub_0x200\(t2, t1\);", body[5])
    assert body[4] == "var x6_unknown;" and res, body
    assert f"t1 = {res.group(1)};" in body and "t2 = x6_unknown;" in body, body
    assert f"t0 = {res.group(1)};" in body and body[-1] == "return t0;", body


def test_a_goto_backwards_out_of_a_loop_leaves_it():
    """Whether a goto leaves the loop is asked of the natural body, not of every ancestor
    of the header (#129).

    `_loop_nodes` closes BACKWARD over every predecessor, so it returns every ancestor of
    the header: on the clean fixture that put blocks which run before the loop into all
    6,131 of its loops, 70,789 such blocks. A goto back to one of those then read as
    staying inside the loop, so `_carry_out` wrote nothing back and the target read the
    loop's names holding what the PREVIOUS trip left, which is the hazard #123 is about
    at the other kind of edge. 46 gotos on each fixture answered this wrongly.

    `_loop_nodes` stays as it is where it is asked what the loop may WRITE, which wants an
    over-approximation, and where the blocks before the loop stand in for the ones between
    a store and the loop (#140). Replacing it there is a separate question, and the one
    the issue's own history records a revert for.
    """
    from jadart.cfg import build_cfg
    from jadart.expr import Lifter

    # Three blocks: the entry, a one-block loop at 0x8, and the return. The entry is a
    # predecessor of the header, so the ancestors closure holds it and the natural body
    # does not.
    rows = [("mov", "x5, #1"), ("add", "x5, x5, #1"),
            ("sub", "x9, x9, #1"), ("cbnz", "x9, #0x8"), ("ret", "")]
    blocks, entry = build_cfg(
        [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)], traps=())
    lf = Lifter(blocks, entry=entry)
    assert lf._loop_nodes(8) == frozenset({0, 8}), sorted(lf._loop_nodes(8))
    assert lf._back_loop(8) == frozenset({8}), sorted(lf._back_loop(8))
    # Walking that loop, a goto to the entry block leaves it: control is not at the
    # header again until it comes back round the way in.
    lf._carrying = [(8, {}, set())]
    assert lf._leaves_loop(entry) is True
    # ...and one to the header's own block does not.
    assert lf._leaves_loop(8) is False
    # Outside a loop the question does not arise.
    lf._carrying = []
    assert lf._leaves_loop(entry) is False


def _ranges_301(seed):
    """(rows, base, mono) of a random range for #301's guard: branches anywhere, so loops
    with several latches, a latch with both arms on the header, ways into a loop that
    skip its header, traps and returns, and in a third a monomorphic entry."""
    import random
    rng = random.Random(seed)
    n = rng.randrange(4, 64)
    base, mono, rows = 0, None, []
    if rng.random() < 0.3:
        base, mono, rows = 0x1000, 0x1008, list(_MONO_ROWS[:6])
    start = base + len(rows) * 4
    for _ in range(n):
        r = f"x{rng.randrange(4)}"
        t = f"#{start + rng.randrange(n + 1) * 4:#x}"
        rows.append(rng.choice([
            ("add", f"{r}, {r}, #1"), ("cmp", f"{r}, x1"), ("b.lt", t), ("b.ne", t),
            ("cbz", f"{r}, {t}"), ("cbnz", f"{r}, {t}"), ("b", t), ("ret", ""),
            ("brk", "#0")]))
    return rows + [("ret", "")], base, mono


def test_a_loop_body_holds_the_latches_a_scan_of_every_block_finds():
    """A guard test (#301). `structure`'s `loop_nodes` found a loop's latches by asking
    every block whether it jumps to the header and the header dominates it, and now takes
    them from the header's predecessors. This holds each loop body it returns, in tier 3
    lifts of 1,000 random ranges, to the body that scan gives, traced at the return with
    the graph and the dominance test the call had."""
    from jadart import cfg
    from jadart.expr import tier3_graph
    seen = {"loops": 0, "many": 0, "twice": 0, "outside": 0}

    def scanned(header, blocks, preds, dominates):
        latches = [n for n in blocks
                   if header in blocks[n].succ and dominates(header, n)]
        nodes, stack = {header}, list(latches)
        while stack:
            n = stack.pop()
            if n not in nodes:
                nodes.add(n)
                stack += [p for p in preds.get(n, ()) if dominates(header, p)]
        return nodes, latches

    def returned(frame, event, arg):
        if event == "return":
            header, up = frame.f_locals["header"], frame
            while up.f_code.co_name != "structure":
                up = up.f_back
            f = up.f_locals                     # the graph `structure` was handed
            want, latches = scanned(header, f["blocks"], f["preds"], f["dominates"])
            assert arg == want, (header, sorted(arg), sorted(want))
            seen["loops"] += 1
            seen["many"] += len(latches) > 1
            seen["twice"] += any(f["blocks"][n].succ.count(header) > 1 for n in latches)
            seen["outside"] += any(not f["dominates"](header, p)
                                   for p in f["preds"][header])
        return returned

    def calls(frame, _event, _arg):
        code = frame.f_code
        if code.co_name == "loop_nodes" and code.co_filename == cfg.__file__:
            return returned
        return None
    sys.settrace(calls)
    try:
        for seed in range(1000):
            rows, base, mono = _ranges_301(seed)
            tier3_graph([(base + i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)],
                        mono=mono)
    finally:
        sys.settrace(None)
    assert seen["loops"] > 600 and seen["many"] > 50, seen
    assert seen["twice"] > 0 and seen["outside"] > 500, seen


def test_a_loop_body_costs_the_same_per_instruction_at_any_length():
    """N loops in a row asked every block of the function whether it jumps to the loop's
    header, once per loop, to find the loop's latches: 3.0 million lines for 1,000 loops,
    and 2.50 s of `tier3_graph` at 8,000 loops where 2,000 took 0.16 (#301). Counted, not
    timed: the lines `structure`'s `loop_nodes` runs, per instruction, at 30 loops and at
    120. Scanning every block that was 35 and 125; from the header's predecessors, 3.6
    and 3.7."""
    from jadart import cfg
    from jadart.expr import tier3_graph
    ran = [0]

    def lines(frame, event, _arg):
        if event == "line":
            ran[0] += 1
        return lines

    def calls(frame, _event, _arg):
        code = frame.f_code
        if code.co_name == "loop_nodes" and code.co_filename == cfg.__file__:
            return lines
        return None

    def per_instruction(n):
        rows = []
        for _ in range(n):
            rows += [("add", "x2, x2, #1"), ("cmp", "x2, x1"),
                     ("b.lt", f"#{len(rows) * 4:#x}")]
        rows.append(("ret", ""))
        ran[0] = 0
        sys.settrace(calls)
        try:
            g = tier3_graph([(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)])
        finally:
            sys.settrace(None)
        assert sum(s[0] == "loop" for s in g.stmts) == n, g.stmts
        return ran[0] / len(rows)
    small, large = per_instruction(30), per_instruction(120)
    assert 0 < small and large < 1.5 * small, (small, large)


@_gotos_kept
def test_a_goto_out_of_a_loop_hands_on_what_the_last_trip_left():
    # A goto out of a loop handed its target the state the walk had at the jump, the
    # first trip's, where a register the loop writes later still held its value from
    # before the loop: `x2.field_0x60 = x5 + x1;`, and the CPU leaves on the second trip
    # with x6 + x1 (#154). The loop forgets such a register at its header.
    from jadart.expr import lift_function

    def lift(rows, **kw):
        return [ln.strip() for ln in lift_function(
            [(i * 4, r[0], r[1], r[2] if len(r) > 2 else "") for i, r in enumerate(rows)],
            **kw)]
    out = [("stur", "x7, [x2, #95]"), ("ret", "")]
    loop = [("mov", "x9, #2"), ("cmp", "x9, #1"), ("b.eq", "#0x20"),
            ("add", "x7, x6, x1"), ("sub", "x9, x9, #1"), ("tbz", "x9, #63, #0x8"),
            ("ret", "")]
    body = lift([("add", "x7, x5, x1")] + loop + out)
    # ...and has the loop name what a trip leaves in it, where the bare register read
    # as the x7 the function came in with (#468), at the foot: the `break` goes to a
    # `ret` that does not read x7, and copies nothing (#504).
    assert body[0] == "var t0 = x5 + x1;" and body.count("t0 = x6 + x1;") == 1, body
    assert body[-3:] == ["L_0x20:", "x2.field_0x60 = t0;", "return x0;"], body
    # One the loop does not write keeps its value, written after the loop or not.
    body = lift([("add", "x8, x5, x1")] + loop + [("stur", "x8, [x2, #95]"),
                                                  ("mov", "x8, #5"), ("ret", "")])
    assert "x2.field_0x60 = x5 + x1;" in body, body
    # Written on this trip before the goto, the value is this trip's, as before.
    body = lift([("add", "x7, x5, x1"), ("mov", "x9, #2"), ("add", "x7, x6, x1")]
                + loop[1:3] + loop[4:] + out)
    assert "x2.field_0x60 = x6 + x1;" in body, body
    # Where a printed line writes it, the bare register would read as that line's value,
    # so the loop carries it, as for a `break` (#123).
    body = lift([("add", "x7, x5, x1"), ("mov", "x9, #2"), ("cmp", "x9, #1"),
                 ("b.eq", "#0x24"), ("umulh", "x7, x10, x3")] + loop[3:] + out)
    # At the foot alone, as the `break` goes to a `ret` that reads no x7 (#504).
    assert "var t0 = x5 + x1;" in body and body.count("t0 = x6 + x1;") == 1, body
    assert "x2.field_0x60 = t0;" in body, body
    # Not where the target does not read it.
    body = lift([("add", "x8, x5, x1"), ("mov", "x9, #2"), ("cmp", "x9, #1"),
                 ("b.eq", "#0x24"), ("umulh", "x7, x10, x3")] + loop[3:]
                + [("stur", "x8, [x2, #95]"), ("ret", "")])
    assert "x2.field_0x60 = x5 + x1;" in body and "x6 + x1" not in str(body), body
    # A `break` before the trip writes it still carries it from its value before the
    # loop, as #123 has it.
    body = lift([("mov", "x7, #0"), ("mov", "x9, #2"), ("cmp", "x9, #1"),
                 ("b.eq", "#0x20"), ("umulh", "x7, x10, x3"), ("add", "x7, x5, x1"),
                 ("sub", "x9, x9, #1"), ("b", "#0x8")] + out)
    assert "var t0 = 0;" in body and "x2.field_0x60 = t0;" in body, body
    # ...and from the register where the loop had nothing for it: #123 took that for
    # the value before the loop, which a bare register is, and the store read the
    # `umulh` where the CPU has x5 + x1 from the trip before.
    body = lift([("mov", "x9, #2"), ("cbz", "x3, #0x18"), ("umulh", "x7, x10, x3"),
                 ("add", "x7, x5, x1"), ("sub", "x3, x3, #1"), ("b", "#0x4")] + out)
    assert "var t1 = x7;" in body and "x2.field_0x60 = t1;" in body, body
    # A goto whose target does not read it carries nothing: x7 here is the call's at
    # the `break`, and the store after the loop reads it bare, as before.
    body = lift([("mov", "x9, #2"), ("cmp", "x9, #1"), ("b.eq", "#0x2c"),
                 ("umulh", "x7, x10, x3"), ("bl", "#0x100"), ("cbz", "x0, #0x24"),
                 ("sub", "x9, x9, #1"), ("b", "#0x4"), ("ret", "")] + out
                + [("stur", "x8, [x2, #103]"), ("ret", "")])
    # x7 is the call's. The call declares what it left there, the loop carries that name
    # out, and the store says it where main said a bare x7 that read as the entry value
    # (#176). The carry starts from nothing: the `umulh` writes x7 before any line at
    # the head reads it, and `var t2 = x7;` was a dead store of the bare register
    # (#504). x8 and the base x2 are what they were on entry until the first call, and
    # what a call left from then on, so the loop carries them too (#743).
    m = re.search(r"t2\.field_0x60 = (t\d+);", "\n".join(body))
    assert m and f"var {m.group(1)};" in body, body
    m = re.search(r"t2\.field_0x68 = (t\d+);", "\n".join(body))
    assert m and f"var {m.group(1)} = x8;" in body and "var t2 = x2;" in body, body
    assert f"{m.group(1)} = x8_unknown;" in body and "t2 = x2_unknown;" in body, body
    # A join in the loop that names it starts from what the trip before left there, so
    # the loop carries it: `t1 = x7;` was the x7 the function came in with (#425). The
    # declaration is at the TOP here, not inside the loop: the goto target reads it after
    # the loop closes, and a declaration inside the loop does not dominate that read
    # (#198). The assignment stays where the value is, so this is the same program.
    body = lift([("add", "x7, x5, x1"), ("mov", "x9, #2"), ("cbz", "x3, #0x10"),
                 ("add", "x7, x6, x1"), ("cmp", "x9, #1"), ("b.eq", "#0x24"),
                 ("sub", "x9, x9, #1"), ("tbz", "x9, #63, #0x8")] + out[1:] + out)
    assert body[0] == "var t2;" and "t2 = t0;" in body and "t0 = t2;" in body, body
    assert "var t0 = x5 + x1;" in body and "x2.field_0x60 = t2;" in body, body
    # A goto out of two loops reads what the outer one wrote, and the outer loop
    # carries it, with a printed line writing it or with none (#468): on its first trip
    # x7, and below x8, is still x5 + x1.
    body = lift([("add", "x7, x5, x1"), ("mov", "x9, #2"), ("add", "x10, x9, #3"),
                 ("cmp", "x10, #1"), ("b.eq", "#0x2c"), ("sub", "x10, x10, #1"),
                 ("tbz", "x10, #63, #0xc"), ("add", "x7, x6, x1"), ("sub", "x9, x9, #1"),
                 ("tbz", "x9, #63, #0x8"), ("ret", "")] + out)
    assert body[0] == "var t0 = x5 + x1;" and "x2.field_0x60 = t0;" in body, body
    body = lift([("add", "x8, x5, x1"), ("mov", "x9, #2"), ("mov", "x10, #3"),
                 ("cmp", "x10, #1"), ("b.eq", "#0x30"), ("sub", "x10, x10, #1"),
                 ("tbz", "x10, #63, #0xc"), ("umulh", "x8, x6, x1"),
                 ("sub", "x9, x9, #1"), ("tbz", "x9, #63, #0x8"), ("ret", ""),
                 ("ret", ""), ("stur", "x8, [x2, #95]"), ("ret", "")])
    assert "var t0 = x5 + x1;" in body and "x2.field_0x60 = t0;" in body, body
    # Not a loop the goto stays in: the inner loop's goto into the outer body has the
    # `umulh` before it on every way there, and the outer loop names nothing.
    body = lift([("mov", "x9, #2"), ("mov", "x10, #3"), ("umulh", "x7, x6, x1"),
                 ("cmp", "x10, #1"), ("b.eq", "#0x24"), ("sub", "x10, x10, #1"),
                 ("tbz", "x10, #63, #0x8"), ("b", "#0x28"), ("ret", ""),
                 ("stur", "x7, [x2, #95]"), ("sub", "x9, x9, #1"),
                 ("tbz", "x9, #63, #0x4"), ("ret", "")])
    assert body[0] == "var t0 = 2;" and "x2.field_0x60 = x7;" in body, body
    # The target is a join, the block the outer loop leaves to as well. It now names the
    # value each way in holds, the goto's and the outer loop's own exit, rather than
    # reading x7 bare, which read the `umulh` a path that left first never ran (#123).
    body = lift([("add", "x7, x5, x1"), ("mov", "x9, #2"), ("mov", "x10, #3"),
                 ("cmp", "x10, #1"), ("b.eq", "#0x28"), ("umulh", "x7, x6, x1"),
                 ("sub", "x10, x10, #1"), ("tbz", "x10, #63, #0xc"),
                 ("sub", "x9, x9, #1"), ("tbz", "x9, #63, #0x8")] + out)
    # By shape, not by number, as the cases above it are: the number depends on how many
    # names are minted before it, and one fewer is now (#228).
    m = re.search(r"x2\.field_0x60 = (t\d+);", "\n".join(body))
    assert "var t0 = x5 + x1;" in body and m and f"var {m.group(1)};" == body[0], body
    # Not a loop the machine runs twice: the way back is past a trap, and the stack
    # check's slow path strip_boilerplate cut off is not part of the loop.
    for mid in (("brk", "#0"), ("nop", "")):
        body = lift([("add", "x7, x5, x1"), ("cbz", "x3, #0x20"), ("cmp", "x9, #1"),
                     ("b.eq", "#0x24"), mid, ("add", "x7, x6, x1"), ("b", "#0x4"),
                     ("ret", ""), ("ret", "")] + out)
        assert ("x2.field_0x60 = x5 + x1;" in body) == (mid[0] == "brk"), body
    # Nor does a slot such a header stores to come round with that value (#109).
    body = lift([("mov", "x5, #3"), ("stur", "x5, [x29, #-8]"),
                 ("ldur", "x0, [x29, #-8]"), ("stur", "x0, [x2, #7]"),
                 ("add", "x1, x0, #1"), ("stur", "x1, [x29, #-8]"), ("cbz", "x3, #0x24"),
                 ("brk", "#0"), ("b", "#0x8"), ("ret", "")])
    assert "x2.field_0x8 = 3;" in body, body
    body = lift([("add", "x7, x5, x1"), ("mov", "x9, #2"), ("ldr", "x16, [x26, #0x48]"),
                 ("cmp", "x15, x16"), ("b.ls", "#0x2c"), ("cmp", "x9, #1"),
                 ("b.eq", "#0x34"), ("sub", "x9, x9, #1"), ("tbz", "x9, #63, #0x8"),
                 ("ret", ""), ("ret", ""), ("bl", "#0x300", _STACK_424),
                 ("b", "#0x14")] + out)
    assert "x2.field_0x60 = x5 + x1;" in body, body
    # A register each trip reloads from the slot it was saved in, after a call takes
    # it, still holds its value from before the loop: `compareTo` reads x6 so.
    def reload(mid, call=("bl", "#0x100"), pre=None, reg="x6", whole=False):
        rows = list(pre or [("mov", "x6, #5"), ("stur", "x6, [x29, #-8]")])
        rows.append(("mov", "x19, #2"))
        head = len(rows) * 4
        rows += [("cmp", "x19, #1"), None, call] + mid + [
            ("sub", "x19, x19, #1"), ("tbz", f"x19, #63, #{head:#x}"), ("ret", "")]
        rows[head // 4 + 1] = ("b.eq", f"#{len(rows) * 4:#x}")
        body = lift(rows + [("stur", f"{reg}, [x2, #95]"), ("ret", "")])
        return body if whole else body[-2]

    def declined(mid, *more, **kw):
        """The store reads the register: bare, or under a name the loop sets on its way
        round where a trip writes it (#468), and not the value from before the loop."""
        body = reload(mid, *more, whole=True, **kw)
        m = re.fullmatch(r"[xt]2\.field_0x60 = ([xd]6|t\d+);", body[-2])
        return m is not None and (m.group(1)[0] != "t" or any(
            ln.startswith(m.group(1) + " = ") for ln in body))
    # t2 is the x2 of the entry until the call, and what that left from then on (#743).
    assert reload([("ldur", "x6, [x29, #-8]")]) == "t2.field_0x60 = 5;"
    # The base is a name here: this trip's `ldur x2` is the loop's own write, so after
    # the loop the machine holds the slot's value and not the x2 the function came in
    # with (#208). The VALUE, the 5 the slot holds, is what this asserts.
    assert reload([("ldur", "x2, [x29, #-8]"), ("mov", "x6, x2")]).endswith(
        ".field_0x60 = 5;")
    # A store beside the slot leaves it; and a double, reloaded after a call takes d6.
    for beside in (("stur", "x0, [x29, #-0x10]"), ("stp", "q0, q1, [x29, #-0x30]"),
                   ("sturb", "w0, [x29, #-9]"), ("sturh", "w0, [x29, #-0xa]"),
                   ("stur", "w0, [x29, #-0xc]"), ("stur", "x0, [x29]")):
        assert reload([beside, ("ldur", "x6, [x29, #-8]")]) == (
            "t2.field_0x60 = 5;"), beside
    double = [("fmov", "d6, #1.0"), ("stur", "d6, [x29, #-8]")]
    assert reload([("ldur", "d6, [x29, #-8]")], pre=double, reg="d6") == (
        "t2.field_0x60 = 1.0;")
    # Not where the trip stores to any byte of the slot, or through an index; reloads it
    # from another slot, whole or in a 128-bit load; writes it after the reload; reloads
    # only half of it; moves FP; or does not reload it at all.
    for mid, call in (([("ldur", "x6, [x29, #-8]"), ("stur", "x0, [x29, #-8]")], None),
                      ([("stur", "w0, [x29, #-4]"), ("ldur", "x6, [x29, #-8]")], None),
                      ([("sturb", "w0, [x29, #-1]"), ("ldur", "x6, [x29, #-8]")], None),
                      ([("stur", "w0, [x29, #-0xb]"), ("ldur", "x6, [x29, #-8]")], None),
                      ([("stp", "q0, q1, [x29, #-0x20]"), ("ldur", "x6, [x29, #-8]")],
                       None),
                      ([("ldur", "x6, [x29, #-8]"), ("str", "x0, [x29, x3]")], None),
                      ([("ldur", "x6, [x29, #-0x10]")], ("nop", "")),
                      ([("ldur", "x6, [x29, #-8]"), ("mov", "x6, x2")], None),
                      ([("ldur", "w6, [x29, #-8]")], None),
                      ([("ldrsw", "x6, [x29, #-8]")], None),
                      ([("add", "x29, x29, #0x10"), ("ldur", "x6, [x29, #-8]")], None),
                      ([("nop", "")], None)):
        assert declined(mid, call or ("bl", "#0x100")), mid
    # The same, for a trip that loads x2 itself. The store's base is a NAME there, because
    # after the loop the machine holds what the trip loaded and x2's own spelling says the
    # value the function came in with (#208). The reload is what this asserts, and it
    # still declines: the x6 the store reads is the name the loop sets to what the trip
    # itself worked out, the low half of the slot's 5 (#468).
    body = reload([("ldur", "x2, [x29, #-8]"), ("mov", "w6, w2")], ("bl", "#0x100"),
                  whole=True)
    # At the foot alone: the `break` goes to a `ret` that reads no x6 (#504). Both
    # `ret`s read the call's result, which the loop carries out as `t0` (#574).
    assert body[-2] == "t2.field_0x60 = t3;" and body.count("t3 = 5;") == 1, body
    assert body[-1] == "return t0;" and "t0 = t4;" in body, body
    for mid in ([("ldr", "q6, [x29, #-0x20]")], [("ldur", "q6, [x29, #-0x20]")],
                [("ldp", "q6, q7, [x29, #-0x40]")], [("ldr", "d6, [x29, #-0x20]")]):
        assert declined(mid, ("nop", ""), double, "d6"), mid
    # Nor where the register held another value before the loop than the slot it is
    # reloaded from, or comes round with one the way in did not hand it: x6 = x7 is 9.
    assert declined([("ldur", "x6, [x29, #-0x10]")], pre=[
        ("mov", "x6, #5"), ("stur", "x6, [x29, #-8]"), ("mov", "x7, #7"),
        ("stur", "x7, [x29, #-0x10]")])
    assert declined([("mov", "x6, x7"), ("ldur", "x7, [x29, #-8]")], ("nop", ""), [
        ("mov", "x6, #5"), ("stur", "x6, [x29, #-8]"), ("mov", "x7, #9")])
    # ...or where a frame address reaches a register, and a store through it can change
    # the slot.
    assert declined([("ldur", "x6, [x29, #-8]"), ("sub", "x3, x29, #0x10")])
    # A loop inside that takes it on its own way round, with nothing to reload it, is
    # one more way back.
    body = lift([("mov", "x6, #5"), ("stur", "x6, [x29, #-8]"), ("mov", "x19, #2"),
                 ("cmp", "x19, #1"), ("b.eq", "#0x30"), ("cbz", "x20, #0x24"),
                 ("bl", "#0x100"), ("b", "#0x14"), ("ret", ""), ("sub", "x19, x19, #1"),
                 ("tbz", "x19, #63, #0xc"), ("ret", ""), ("stur", "x6, [x2, #95]"),
                 ("ret", "")])
    # It holds the 5 until the call is made, and what the call left after that (#743).
    assert "t2.field_0x60 = t3;" in body and "var t3 = 5;" in body, body
    assert "t6 = x6_unknown;" in body and "t3 = t6;" in body, body
    # Nor where the value is spelled with a register or reads memory: the slot holds
    # `x6 + 1` from before a call took x6 and the register the same text from after,
    # or the field, which a store in the loop changes and the reload does not.
    body = lift([("add", "x7, x6, #1"), ("stur", "x7, [x29, #-8]"), ("bl", "#0x100"),
                 ("add", "x7, x6, #1"), ("mov", "x19, #2"), ("cmp", "x19, #1"),
                 ("b.eq", "#0x30"), ("bl", "#0x100"), ("ldur", "x7, [x29, #-8]"),
                 ("sub", "x19, x19, #1"), ("tbz", "x19, #63, #0x14"), ("ret", "")] + out)
    # The loop names it all the same (#468): `t1 + 1` on the way in, on the x6 the
    # call left, and from each trip the slot's `x6 + 1`, on the x6 the function came in
    # with.
    # At the foot alone: the `break` goes to a `ret` that reads no x7 (#504). The
    # `ret`s read the last call's result, the loop's or the one before it, under the
    # name the loop carries it out as, where they read the x0 the function came in
    # with (#574).
    assert "var t6 = x6_unknown + 1;" in body and body.count("t6 = x6 + 1;") == 1, body
    assert body[-3:] == ["L_0x30:", "t5.field_0x60 = t6;", "return t3;"], body
    assert "var t3 = t2;" in body and body.count("t3 = t8;") == 2, body
    # The slot may hold a read of memory where a trip stores to memory. A store to the
    # field read names the read where it is saved, before the loop (#481), and one to
    # another field, as here, leaves it as it was. The store after the loop printed
    # `x7`, the value the function came in with, where the trip had loaded the field.
    body = lift([("ldur", "x7, [x1, #7]"), ("stur", "x7, [x29, #-8]"), ("mov", "x19, #2"),
                 ("cmp", "x19, #1"), ("b.eq", "#0x28"), ("ldur", "x7, [x29, #-8]"),
                 ("stur", "x0, [x1, #15]"), ("sub", "x19, x19, #1"),
                 ("tbz", "x19, #63, #0xc"), ("ret", "")] + out, receiver={"x1": "this"})
    assert "var t1 = this.field_0x8;" in body and "x2.field_0x60 = t1;" in body, body


@_gotos_kept
def test_a_loop_reload_costs_its_length():
    # Which registers a trip reloads from their slots was a set of every register and
    # slot pair, rebuilt at each instruction, so a loop that writes many registers after
    # many slots took the two counts multiplied: 7.4 s for the first shape here. Then
    # each frame store in the trip was checked against every slot held: 5.9 s for the
    # second. One value per register, and a store looks up only the keys it can touch,
    # so each costs a constant per instruction (#154). Timed, not counted: a count of
    # the instructions stepped would not have seen the first, whose cost was per
    # instruction. Timed as a ratio, each shape at a size and at half of it: linear
    # gives 2 and quadratic 4, where a limit in seconds had less than three times headroom
    # on CI (#162). It is CPU time, as a shared runner can stop for one size and not the
    # other: by the clock on the wall the best of three gave 3.2 there once. A busy core
    # slows CPU time too, so a ratio over the limit is measured again, up to eight rounds
    # in all, and quadratic code is over it in every one.
    import time
    from jadart.expr import lift_function
    regs = [0, 1, 3, 5, 6, 7, 8, 9, 10, 11, 12, 13]

    def shape(slots, body):
        rows = [("mov", f"x{r}, #5") for r in regs]
        for i in range(2, slots + 2):
            rows += [("mov", f"x17, #-{8 * i:#x}"), ("str", "x0, [x29, x17]")]
        rows.append(("mov", "x19, #2"))
        head = len(rows) * 4
        rows += [("cmp", "x19, #1"), None] + body + [("mov", f"x{r}, #1") for r in regs]
        rows += [("sub", "x19, x19, #1"), ("tbz", f"x19, #63, #{head:#x}"), ("ret", "")]
        rows[head // 4 + 1] = ("b.eq", f"#{len(rows) * 4:#x}")
        rows += [("stur", "x0, [x2, #95]"), ("ret", "")]
        return [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)]
    def took(ann):
        start = time.process_time()
        body = lift_function(ann)
        assert body[-2].strip() == "x2.field_0x60 = t0;", body[-2:]
        return time.process_time() - start
    for slots, body in ((2000, [("mov", f"x14, #{j % 7}") for j in range(8000)]),
                        (5000, [("stur", "x14, [x29, #-8]")] * 20000)):
        half, whole = shape(slots // 2, body[:len(body) // 2]), shape(slots, body)
        small = large = float("inf")
        for done in range(1, 9):
            small, large = min(small, took(half)), min(large, took(whole))
            if done >= 3 and large < 3 * small:
                break
        assert large < 3 * small, (slots, small, large)


def test_guard_a_loop_whose_body_is_all_dead_is_not_dropped():
    """A loop never goes, even where its body is only dead names or an `if` that would
    go: the loop keeps a name, as before #570, rather than print a bare body or lose a
    loop that runs."""
    from jadart.expr import _drop_dead_phis
    loop = ["  var t0 = 0;", "  while (x0 != 0) {", "    t0 = 1;", "  }", "  return x0;"]
    assert _drop_dead_phis(loop, {"t0"}) == loop
    inner = ["  var t0 = 0;", "  while (x0 != 0) {", "    if (x1 != 0) {",
             "      t0 = 1;", "    }", "  }", "  return x0;"]
    assert _drop_dead_phis(inner, {"t0"}) == inner
    do = ["  var t0 = 0;", "  do {", "    t0 = 1;", "  } while (x0 != 0);",
          "  return x0;"]
    assert _drop_dead_phis(do, {"t0"}) == do


def test_a_register_the_loop_never_wrote_still_holds_its_value_after_it():
    """The loop's blocks are its OWN, the natural body read off the back edges (#228).

    `_loop_nodes` closes backward over the header's predecessors without stopping at the
    header, so it returns every ANCESTOR of it: on the clean fixture, 20,211 blocks across
    the 833 loops it is asked about where the body is 8,975, and 9,781 of the extra ones
    run BEFORE the loop. Three questions are asked of that set, and a block that ran
    before the loop answers none of them.

    #129 called this conservative. It is not. What the loop WRITES decides what is
    forgotten after it, and a forgotten register prints as its own bare name, which reads
    as the value the function came in with: the third case below holds a register the loop
    never touched, and main prints the entry value where the machine has what the line
    before the loop computed. That is #206's class, reached by counting a pre-loop write
    as the loop's.

    Taking the body instead needs the two things a trip can make stale written out above
    the loop, which the inflation was doing by accident (`_pin_loop`): a value whose text
    names a register the loop writes, and one that reads memory a trip stores to. Without
    them `--cfgmem` disagrees at seed 9.

    The body is the natural loop: the strongly connected set whose every entering edge
    reaches the header.
    """
    from jadart.expr import lift_function

    def lift(rows):
        return [ln.strip() for ln in lift_function(
            [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)])]

    # Written before the loop and read INSIDE it: not loop-carried, because no trip
    # assigns it. Main hoisted the value into a carried name and read that.
    inside = lift([("add", "x3, x1, #8"), ("mov", "x9, #3"), ("stur", "x3, [x2, #7]"),
                   ("sub", "x9, x9, #1"), ("cbnz", "x9, #0x8"), ("ret", "")])
    assert "x2.field_0x8 = x1 + 8;" in inside, inside
    assert not any(ln.startswith("var t0 = x1 + 8;") for ln in inside), inside
    # Read AFTER the loop, which the loop leaves alone: it still holds what that line put
    # there. Main forgot it and printed `x3`, the entry value.
    after = lift([("add", "x3, x1, #8"), ("mov", "x9, #3"), ("add", "x8, x8, #1"),
                  ("sub", "x9, x9, #1"), ("cbnz", "x9, #0x8"),
                  ("stur", "x3, [x2, #7]"), ("ret", "")])
    assert "x2.field_0x8 = x1 + 8;" in after, after
    # A value naming a register the loop DOES write is written out above the loop, where
    # it still means what it says.
    stale = lift([("add", "x3, x9, #0x22"), ("mov", "x11, #3"), ("add", "x9, x9, #1"),
                  ("sub", "x11, x11, #1"), ("cbnz", "x11, #0x8"),
                  ("stur", "x3, [x2, #7]"), ("ret", "")])
    assert "var t0 = x9 + 34;" in stale and "x2.field_0x8 = t0;" in stale, stale
    # So is one that reads memory a trip stores to: the load already happened.
    mem = lift([("ldur", "x3, [x1, #7]"), ("mov", "x11, #3"), ("stur", "x5, [x1, #7]"),
                ("sub", "x11, x11, #1"), ("cbnz", "x11, #0x8"),
                ("stur", "x3, [x2, #0xf]"), ("ret", "")])
    assert "var t0 = x1.field_0x8;" in mem, mem
    assert "x1.field_0x8 = x5;" in mem and "x2.field_0x10 = t0;" in mem, mem


def test_a_goto_out_of_nested_loops_names_what_the_join_reads():
    # A goto out of an inner loop to a block the outer loop also leaves to is a join the
    # structured walk never met: `_join_kill` dropped the register to its bare name, which
    # reads as the last printed line put it. `umulh x7` prints inside the loop and `add
    # x7, x5, x1` before it, so the store at the join read the `umulh` where the CPU, when
    # it leaves on the first inner trip, has `x5 + x1`. On main this prints `x2.field_0x1
    # = x7;`. A loop inside another was left open by #156; this is the join half (#123).
    from jadart.expr import lift_function
    rows = [("add", "x7, x5, x1"), ("mov", "x9, #2"), ("mov", "x10, #3"),
            ("cbz", "x3, #0x28"), ("umulh", "x7, x6, x1"), ("sub", "x10, x10, #1"),
            ("cbnz", "x10, #0xc"), ("sub", "x9, x9, #1"), ("cbnz", "x9, #0x8"),
            ("nop", ""), ("str", "x7, [x2]"), ("ret", "")]
    body = [ln.strip() for ln in lift_function(
        [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)])]
    store = next(ln for ln in body if ln.startswith("x2.field_0x1 ="))
    # The value carried out of the loops is bound before them and read at the join.
    assert "var t0 = x5 + x1;" in body, body
    name = store[len("x2.field_0x1 = "):].rstrip(";")
    assert re.fullmatch(r"t\d+", name), body          # a phi name, not the bare `x7`
    # It is written on every edge into the join: the goto out and the loops' own exit.
    assert sum(1 for ln in body if re.match(rf"{name} = ", ln)) >= 2, body


def test_a_loop_falls_out_to_a_block_some_run_can_enter():
    # A natural loop is the header plus the blocks IT DOMINATES that reach a latch without
    # passing it, and `loop_nodes` asked only the reaching half. A block no path from the
    # entry reaches is dominated by nothing, so it answers that half and no more, and the
    # backward walk from the latch took 0xc in. `loop_exit` counts each edge out of the
    # node set as a vote for where it goes, the three votes tie at one apiece, and the
    # lowest address wins, so 0x10 was printed as the block the loop falls out to: a path
    # no run takes, whose `add x2, x9, #0x1b` then supplied the value the join at 0x30
    # reads. On main this returns `x9 + 27 | x11` (#237).
    #
    # Found by `tools/irfuzz.py --cfg --nested` on two seeds the suite does not use, 2 in
    # about 36,000 generated graphs, both this shape. The lifter's `_back_loop` keeps such
    # a predecessor deliberately, because there the question is what the loop MAY write
    # and a handler with no edge in has to count; where the loop GOES is a claim.
    from jadart.cfg import build_cfg, structure
    from jadart.expr import lift_function
    rows = [("sub", "x7, x7, x7"), ("add", "x7, x7, #3"), ("b", "#0x18"),
            ("cbnz", "x9, #0x20"), ("add", "x2, x9, #0x1b"), ("b", "#0x30"),
            ("mul", "x5, x6, x12"), ("cbz", "x8, #0x2c"),
            ("sub", "x7, x7, #1"), ("cbnz", "x7, #0x18"), ("b", "#0x30"),
            ("mul", "x1, x5, x3"), ("orr", "x0, x2, x11"), ("ret", "")]
    ann = [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)]
    blocks, entry = build_cfg(ann)
    assert not [a for a in blocks if 0xc in blocks[a].succ], "0xc must have no way in"
    stmts = structure(blocks, entry)
    at = next(i for i, st in enumerate(stmts) if st[0] == "loop")
    nxt = next(st for st in stmts[at + 1:] if st[0] in ("asm", "label"))
    assert nxt[1] == 0x28, (
        f"the loop falls out to 0x{nxt[1]:x}, which no run can enter; 0x28 is the way "
        f"out its own blocks take")
    lines = lift_function(ann, arch="arm64")
    # The body, above the section 0xc is placed in after it (#266). That section prints
    # the return it reaches again, from its own state, and `x9 + 27` is right there.
    from jadart.cfg import UNREACHED
    note = "  // " + UNREACHED
    body = "\n".join(lines[:lines.index(note)] if note in lines else lines)
    assert "x9 + 27" not in body, (
        f"the join reads a value only the unreachable block computes\n{body}")
    assert "return x2 | x11;" in body, body


def test_a_loop_the_walk_re_enters_keeps_the_names_it_carries():
    # Third shape of #237, and the one the first guard broke. `_reenter` replaced the
    # register map and left `State.src` naming the block it had just disowned, and the
    # guard reads `src` on a LIVE arrival, so where a section nothing reaches falls into a
    # reachable loop HEADER the guard fired twice: once at the loop, rightly, and again at
    # the header's own block inside `_render_loop`, after the loop had bound its carried
    # registers to names. The second firing reset the map and took those names with it:
    # the counter's declaration and both of its write-backs left the output, so the
    # printed loop updated nothing and `sub x7, x7, #1` was nowhere in it. A loop that
    # cannot advance is a wrong answer, not a vague one.
    #
    # `_reenter` hands the state to the block it is entering now, and the call site makes
    # the same exclusion the goto-join meet makes four lines below it, for the same
    # reason. The shape: a trap at 0x4, the section after it at 0x8, and the header at
    # 0xc reachable only by the escape `goto` out of the loop whose header is 0x20.
    import re
    from jadart.cfg import build_cfg
    from jadart.expr import lift_function
    rows = [("cbz", "x1, #0x20"), ("brk", "#0"), ("add", "x2, x9, #0x1b"),
            ("mul", "x3, x9, x9"), ("sub", "x7, x7, #1"), ("cbnz", "x7, #0xc"),
            ("orr", "x0, x3, x11"), ("ret", ""),
            ("mul", "x5, x6, x12"), ("cbz", "x8, #0xc"), ("cbz", "x9, #0x3c"),
            ("cbz", "x10, #0x3c"), ("sub", "x6, x6, #1"), ("cbnz", "x6, #0x20"),
            ("ret", ""), ("add", "x4, x4, #2"), ("ret", "")]
    ann = [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)]
    blocks, _entry = build_cfg(ann)
    assert not [a for a in blocks if 0x8 in blocks[a].succ], "0x8 must have no way in"
    assert 0x20 in [a for a in blocks if 0xc in blocks[a].succ], (
        "0xc has to be reachable, by the escape out of the other loop")
    body = "\n".join(lift_function(ann, arch="arm64"))
    name = re.search(r"var (t\d+) = x7;", body)
    assert name, f"the loop carries x7 and nothing binds it\n{body}"
    held = name.group(1)
    assert f"({held} - 1) == 0" in body, (
        f"the loop tests the register, not the name it carries\n{body}")
    # At the foot: the `break` goes on to a `ret` that does not read x7, so it copies
    # nothing into the name (#504).
    assert body.count(f"{held} -= 1;") >= 1, (
        f"the trip's update is missing, so the printed loop cannot advance\n{body}")


def _rows_289(seed):
    """(rows, base, mono) of a random range for #289's guard: branches anywhere, loops,
    gotos into loops, traps, frame stores and calls, and in a third a monomorphic
    entry."""
    import random
    rng = random.Random(seed)
    n = rng.randrange(4, 48)
    base, mono, rows = 0, None, []
    if rng.random() < 0.3:
        base, mono, rows = 0x1000, 0x1008, list(_MONO_ROWS[:6])
    start = base + len(rows) * 4
    for _ in range(n):
        r, q = f"x{rng.randrange(7)}", f"x{rng.randrange(7)}"
        t = f"#{start + rng.randrange(n + 1) * 4:#x}"
        rows.append(rng.choice([
            ("add", f"{r}, {r}, #1"), ("cmp", f"{r}, {q}"), ("b.lt", t), ("b.ne", t),
            ("cbz", f"{r}, {t}"), ("b", t), ("ret", ""), ("brk", "#0"), ("bl", "#0x100"),
            ("mov", f"{r}, {q}"), ("stur", f"{r}, [x29, #-{rng.randrange(1, 4) * 8}]"),
            ("ldur", f"{r}, [x29, #-{rng.randrange(1, 4) * 8}]"),
            ("str", f"{r}, [x0, #{rng.randrange(4) * 8 + 8}]")]))
    return rows + [("ret", "")], base, mono


def test_loop_exits_and_goto_joins_answer_what_the_walks_over_ancestors_did():
    """A guard test (#289). A loop's exit asked `_exit_slots` what every block that
    reaches the header writes, and a goto's join asked `_join_kill` what the blocks
    between it and its immediate dominator write, each by walking the blocks once per
    loop or join; both are now worked out once over the graph's strongly connected
    pieces and a walk bounded by the dominator tree. This holds them to the walks, in
    the middle of real lifts of 300 random ranges and of _graphs_282's.

    Every join is asked again by the walk as main had it. Every loop exit is asked
    again of a state holding one frame slot per register, each naming that register
    and far from any store: a slot goes where the walk over `_loop_nodes` says a block
    writes the register, and its value is recorded where no block that calls does."""
    from jadart import expr
    from jadart.expr import V, P_ATOM, State, lift_function
    regs = ([f"x{i}" for i in range(31) if f"x{i}" not in expr._SPECIAL]
            + [f"d{i}" for i in range(8)])
    exits, kill = expr.Lifter._exit_slots, expr.Lifter._join_kill
    seen = {"probed": 0, "dropped": 0, "recorded": 0, "joins": 0, "killed": 0,
            "swept": 0}

    def exit_slots(self, st, header):
        probe = State()
        for i, r in enumerate(regs):
            probe.slot[f"x29-{4096 + 8 * i}"] = V(f"{r} + 1", P_ATOM)
        exits(self, probe, header)
        if probe.slot:
            ended = self._ended_blocks()
            near = {b for b in self._loop_nodes(header)
                    if b not in ended and not self._quiet(b)}
            written = self._written(near) - expr._SPECIAL
            unsafe = self._call_written(near)
            seen["probed"] += 1
            for i, r in enumerate(regs):
                k = f"x29-{4096 + 8 * i}"
                assert (k not in probe.slot) == (r in written), (header, r)
                assert (k in probe.dropped) == (r in written and r not in unsafe), (
                    header, r)
                seen["dropped"] += k not in probe.slot
                seen["recorded"] += k in probe.dropped
        return exits(self, st, header)

    def join_kill(self, addr, entry=False):
        if not getattr(self, "swept_333", False):
            # Every block, as a join of either kind, the first time a lift asks (#333).
            self.swept_333 = True
            for a in sorted(self.blocks):
                for e in (False, True):
                    join_kill(self, a, e)
                    seen["swept"] += 1
        got = kill(self, addr, entry)
        preds = self._preds.get(addr, ())
        if entry:
            preds = [p for p in preds if not self._dominates(addr, p)]
        back, stack = set(), list(preds)
        while stack:
            n = stack.pop()
            if n in back or n == addr:
                continue
            back.add(n)
            stack.extend(self._preds.get(n, ()))
        d = self._idom.get(addr)
        if d is not None and d != addr:
            fwd, stack = set(), [s for s in self.blocks[d].succ if s in self.blocks]
            while stack:
                n = stack.pop()
                if n in fwd or n == addr:
                    continue
                fwd.add(n)
                stack.extend(s for s in self.blocks[n].succ if s in self.blocks)
            back &= fwd
        want = (frozenset(self._written(back)) - expr._SPECIAL, self._writes_stack(back),
                self._writes_heap(back))
        assert got == want, (addr, entry, got, want)
        seen["joins"] += 1
        seen["killed"] += bool(want[0])
        return got
    graphs = [_rows_289(seed) for seed in range(300)]
    graphs += [(rows, base, mono) for _n, rows, base, mono, tier3 in _graphs_282()
               if tier3]
    graphs += [_rows_333(n, form) for n in (3, 12, 40) for form in _FORMS_333]
    graphs += [_rows_333_random(seed) for seed in range(150)]
    expr.Lifter._exit_slots, expr.Lifter._join_kill = exit_slots, join_kill
    walk = getattr(expr, "_KILL_WALK", 0)        # absent on main, where every join walks
    try:
        # Folded from the first join, then walked first as a lift does (_KILL_WALK).
        for expr._KILL_WALK in (0, walk):
            for rows, base, mono in graphs:
                lift_function([(base + i * 4, mn, op, "")
                               for i, (mn, op) in enumerate(rows)], mono=mono)
    finally:
        expr.Lifter._exit_slots, expr.Lifter._join_kill = exits, kill
        expr._KILL_WALK = walk
    assert seen["probed"] > 100 and seen["joins"] > 300, seen
    assert seen["swept"] > 40000, seen
    assert seen["dropped"] > 500 and seen["recorded"] > 100 and seen["killed"] > 100, seen


def test_loop_exits_and_goto_joins_cost_the_same_per_instruction_at_any_length():
    """N loops in a row asked `_exit_slots` about every block before each one, and N
    loops each leaving by a goto into the next one's body asked `_join_kill` to walk
    back over them and on over every block after: at 2,000 loops 79% of the time was
    `_exit_slots` and the cost about N * N (#289). Counted, not timed: the lines of
    expr.py and cfg.py those two run, per instruction, at 30 loops and at 120. Walked
    per loop that was 181 and 631 for loops in a row, and 257 and 865 with the gotos;
    folded once over the graph, and walked between a join and its dominator, 62 and 62,
    and 137 and 139."""
    from jadart import cfg, expr
    from jadart.expr import lift_function
    here = {expr.__file__, cfg.__file__}
    exits, kill = expr.Lifter._exit_slots, expr.Lifter._join_kill
    ran, depth = [0], [0]

    def lines(frame, event, _arg):
        if event == "line":
            ran[0] += 1
        return lines

    def calls(frame, _event, _arg):
        return lines if frame.f_code.co_filename in here else None

    def counted(fn):
        def run(*args, **kw):
            depth[0] += 1
            if depth[0] == 1:
                sys.settrace(calls)
            try:
                return fn(*args, **kw)
            finally:
                depth[0] -= 1
                if not depth[0]:
                    sys.settrace(None)
        return run

    def per_instruction(n, goto):
        rows = []
        for _ in range(n):
            h = len(rows) * 4
            if goto:
                rows += [("add", "x2, x2, #1"), ("cbz", f"x3, #{h + 20:#x}"),
                         ("cmp", "x2, x1"), ("b.lt", f"#{h:#x}")]
            else:
                rows += [("add", "x2, x2, #1"), ("cmp", "x2, x1"), ("b.lt", f"#{h:#x}")]
        rows += [("add", "x2, x2, #1"), ("ret", "")]
        ran[0] = 0
        lift_function([(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)])
        return ran[0] / len(rows)
    expr.Lifter._exit_slots = counted(exits)
    expr.Lifter._join_kill = counted(kill)
    try:
        for goto in (False, True):
            small, large = per_instruction(30, goto), per_instruction(120, goto)
            assert large < 1.5 * small, (goto, small, large)
    finally:
        expr.Lifter._exit_slots, expr.Lifter._join_kill = exits, kill


def _rows_332(seed):
    """(rows, base, mono) of a random nest of loops for #332's guard: loops up to six
    deep, each with a latch at its end, between them frame and heap stores and loads,
    calls, traps and moves, and branches out of a loop, past several, back into one or
    into another's body, to anywhere; in a quarter a monomorphic entry."""
    import random
    rng = random.Random(seed)
    base, mono, rows = 0, None, []
    if rng.random() < 0.25:
        base, mono, rows = 0x1000, 0x1008, list(_MONO_ROWS[:6])
    jumps = []

    def line():
        r, q = f"x{rng.randrange(1, 8)}", f"x{rng.randrange(1, 8)}"
        return rng.choice([
            ("add", f"{r}, {r}, #1"), ("mov", f"{r}, {q}"), ("add", f"{r}, {q}, {r}"),
            ("stur", f"{r}, [x29, #-{rng.randrange(1, 5) * 8}]"),
            ("ldur", f"{r}, [x29, #-{rng.randrange(1, 5) * 8}]"),
            ("str", f"{r}, [x0, #{rng.randrange(4) * 8 + 8}]"),
            ("ldr", f"{r}, [x0, #{rng.randrange(4) * 8 + 8}]"),
            ("str", f"{r}, [sp, #8]"), ("bl", "#0x100"), ("blr", "x5"), ("brk", "#0")])

    def loop(depth):
        head = len(rows)
        rows.append(line())
        for _ in range(rng.randrange(1, 4)):
            if depth < 6 and rng.random() < 0.6:
                loop(depth + 1)
            else:
                rows.append(line())
            if rng.random() < 0.3:
                jumps.append(len(rows))
                rows.append(("cbz", f"x{rng.randrange(1, 8)}, T"))
        rows.append(("cmp", "x2, x1"))
        rows.append(("b.lt", f"#{base + head * 4:#x}"))

    for _ in range(rng.randrange(1, 3)):
        loop(0)
        rows.append(line())
    rows.append(("ret", ""))
    for i in jumps:
        mn, op = rows[i]
        rows[i] = (mn, op.replace("T", f"#{base + rng.randrange(len(rows)) * 4:#x}"))
    return rows, base, mono


def test_nested_loop_bodies_and_what_they_hold_answer_what_the_walks_did():
    """A guard test (#332). Each loop's natural body, the body a second trip runs and
    the part of it the header reaches, what the loop reads before it writes, and what
    a set of blocks writes, stores or calls, were each worked out per loop by walking
    every block of it; the bodies are now built inner loops first taking the inner
    ones in whole, the liveness folded up that nest, and the rest read once per block.
    This holds each to the walk main had, in the middle of real lifts of 300 random
    nests of loops, 300 of #289's random ranges and _graphs_282's, and holds the
    structurer's output with the bodies built whole to its output with them walked.
    A loop exit is asked again of a state holding a slot at each frame offset the
    ranges store to, as well as of the walk's."""
    from jadart import cfg, expr
    from jadart.expr import V, P_ATOM, State, lift_function
    L = expr.Lifter
    old = {n: getattr(L, n) for n in (
        "_back_loop", "_trip_nodes", "_trip_body", "_written", "_writes_heap",
        "_writes_stack", "_writes_outgoing", "_exit_slots", "_reloads", "_render_loop")}
    seen = dict.fromkeys(("bodies", "nested", "trips", "live", "slots", "reloads"), 0)
    special = expr._SPECIAL - {expr._lr()}

    def roles(name):
        return next((r for r, v in expr._T.roles.items() if v == name), None)

    def written(self, nodes):
        w = set()
        for b in nodes:
            w |= set().union(
                *(expr._def_use(mn, o)[0] for (_a, mn, o, _n) in self.blocks[b].insns),
                *(self._moved_regs(a) for (a, _m, _o, _n) in self.blocks[b].insns
                  if a in self.frame_moves))
        return w

    def stores(self, nodes):
        for b in nodes:
            for (a, mn, op, _n) in self.blocks[b].insns:
                if mn in expr._STORES or expr._raw_store(mn):
                    yield a, mn, op, expr._addr(expr._split_ops(op))

    def heap(self, nodes):
        for a, _mn, _op, got in stores(self, nodes):
            if got is None or got[1] is expr._BAD_POST:
                return True
            role = expr._T.roles.get(got[0][0])
            if role not in ("SP", "FP"):
                return True
            if role == "FP":
                if self._fp_lost_set is None:
                    self._fp_lost_set = expr._fp_lost_at(self.blocks, self.raw)
                if a in self._fp_lost_set:
                    return True
        return False

    def stack(self, nodes):
        for _a, _mn, _op, got in stores(self, nodes):
            if got is None or got[1] is expr._BAD_POST:
                return True
            if expr._T.roles.get(got[0][0]) in ("SP", "FP"):
                return True
        return self._frame_escaped()

    def outgoing(self, nodes):
        sp = roles("SP")
        for b in nodes:
            for (a, mn, op, _n) in self.blocks[b].insns:
                if mn in expr._CALLS or a in self.frame_meets or a in self.frame_moves:
                    return True
                if mn in expr._STORES or expr._raw_store(mn):
                    if self._through_frame(a, mn, op):
                        return True
                    got = expr._addr(expr._split_ops(op))
                    if got is None or got[0][0] == sp or (
                            expr._T.roles.get(got[0][0]) == "FP"
                            and got[0][2] is not None):
                        return True
                    if expr._raw_store(mn) and expr._T.roles.get(got[0][0]) in (
                            "SP", "FP"):
                        return True
        return False

    def back_walk(self, header):
        tree = self._root_of.get(header)
        nodes, stack = {header}, [p for p in self._preds.get(header, ())
                                  if p not in self._idom or self._root_of.get(p) != tree
                                  or self._dominates(header, p)]
        while stack:
            n = stack.pop()
            if n not in nodes and n in self.blocks:
                nodes.add(n)
                stack.extend(self._preds.get(n, ()))
        return nodes

    def trip_walk(self, header):
        idom, ended, num = self._ridom, self._ended, self._rnum

        def dominated(n):
            if num is not None:
                return n == header or (header in num[0] and n in num[0]
                                       and num[0][header] <= num[0][n] < num[1][header])
            while n != header:
                up = idom.get(n)
                if up is None or up == n:
                    return False
                n = up
            return True
        nodes, stack = {header}, [p for p in self._preds.get(header, ())
                                  if p not in ended and dominated(p)]
        if not stack:
            return set()
        while stack:
            n = stack.pop()
            if n not in nodes and n not in ended:
                nodes.add(n)
                stack.extend(self._preds.get(n, ()))
        return nodes

    def back_loop(self, header):
        got = old["_back_loop"](self, header)
        want = back_walk(self, header)
        assert got == want, (header, sorted(got), sorted(want))
        seen["bodies"] += 1
        seen["nested"] += any(h != header and h in got and back_walk(self, h) - {h}
                              for h in got)
        return got

    def trip_nodes(self, header):
        got = old["_trip_nodes"](self, header)
        assert got == trip_walk(self, header), header
        seen["trips"] += bool(got)
        return got

    def trip_body(self, header):
        got = old["_trip_body"](self, header)
        trip = trip_walk(self, header)
        reach, stack = set(), [header] if trip else []
        while stack:
            n = stack.pop()
            if n not in reach:
                reach.add(n)
                stack.extend(s for s in self.blocks[n].succ if s in trip)
        assert got == reach, header
        return got

    def checked(name, ref):
        def run(self, nodes):
            got = old[name](self, nodes)
            assert got == ref(self, nodes), (name, sorted(nodes))
            return got
        return run

    def exit_walk(self, st, header):
        loop = {b for b in self._back_loop(header) if not self._quiet(b)}
        fp, sp = roles("FP"), roles("SP")
        if fp is None or self._frame_escaped() or fp in written(self, loop):
            st.slot.clear()
            return
        if sp is not None:
            for k in [k for k in st.slot if k.startswith(sp)]:
                del st.slot[k]
        wide = self._wide_slots()
        for b in sorted(loop):
            insns = self.blocks[b].insns
            for (_a, mn, op, _n) in insns:
                if mn in expr._STORES:
                    got = expr._addr(expr._split_ops(op))
                    if got is None or got[1] is expr._BAD_POST:
                        st.slot.clear()
                        return
            for i, keys, delta, ops, backs in self._accesses(b):
                if delta:
                    st.slot.clear()
                    return
                if backs is not None:
                    lo = int(keys[0][len(fp):])
                    expr._drop_stored(st.slot, fp, lo, lo + expr._access_width(
                        insns[i][1], ops[0]) * len(keys))
                    for off in range(lo - 15, lo - 7):
                        if f"{fp}{off:+d}" in wide:
                            st.slot.pop(f"{fp}{off:+d}", None)
        if heap(self, loop) or any(mn in ("bl", "blr") for b in loop
                                   for (_a, mn, _o, _n) in self.blocks[b].insns):
            for k in [k for k, v in st.slot.items() if self._reads_mem(v.text)]:
                del st.slot[k]
        w, unsafe = self._near_written(header)
        self._stale_slots(st, w, unsafe=unsafe)

    def exit_slots(self, st, header):
        probe = State()
        for off in range(-48, 8, 4):
            probe.slot[f"x29{off:+d}"] = V(rng_text[off % 3], P_ATOM)
        for state in (probe, st):
            want = state.copy()
            exit_walk(self, want, header)
            got = state.copy() if state is probe else state
            old["_exit_slots"](self, got, header)
            assert (got.slot, got.dropped) == (want.slot, want.dropped), header
            seen["slots"] += state is probe and len(want.slot) < len(probe.slot)

    def reloads(self, header, trip, st, regs):
        got = old["_reloads"](self, header, trip, st, regs)
        want = reload_walk(self, header, trip, st, regs)
        assert got == want, (header, got, want)
        seen["reloads"] += 1
        return got

    def reload_walk(self, header, trip, st, regs):
        fp = roles("FP")
        if fp is None or self._frame_escaped() or fp in written(self, trip):
            return set()
        held = {}
        narrow, files = self._narrow_slots(), self._slot_widths()[4]
        for k, v in st.slot.items():
            if (k.startswith(fp) and k[len(fp):][:1] in "+-" and k not in narrow
                    and len(files.get(k, ())) == 1
                    and not expr._ANY_REG.search(v.text)
                    and not self._reads_mem(v.text)):
                held[k] = v.text
        for b in trip:
            insns = self.blocks[b].insns
            for i, keys, delta, ops, backs in self._accesses(b):
                if delta:
                    return set()
                if backs is not None and held:
                    lo = int(keys[0][len(fp):])
                    expr._drop_stored(held, fp, lo, lo + expr._access_width(
                        insns[i][1], ops[0]) * len(keys))
        values = set(held.values())
        start = {r: st.get(r).text for r in regs if st.get(r).text in values}
        if not start:
            return set()
        return old["_reloads"](self, header, trip, st, regs)

    def render_loop(self, header, body, st, indent, depth):
        fresh = header not in self.carried
        out = old["_render_loop"](self, header, body, st, indent, depth)
        if fresh:
            nodes = back_walk(self, header)
            live = expr._live_in_header(self.blocks, nodes, header, self._preds,
                                        self._printed_liveness()[0])
            folded = getattr(self, "_loop_live_in", None)       # #332's, not on main
            if folded is not None:
                assert folded(header, self._back_loop(header)) == live, header
            # What the loop carries leaves out a block no entry reaches that comes in
            # past the head: one no walk back from the head finds through others (#593).
            lone = {b for b in nodes if b not in self._idom and b not in self.slow_paths}
            round_ = {header}
            while more := {p for b in round_ for p in self._preds.get(b, ())
                           if p in lone} - round_:
                round_ |= more
            if lone - round_:
                nodes = nodes - (lone - round_)
                live = expr._live_in_header(self.blocks, nodes, header, self._preds,
                                            self._printed_liveness()[0])
                seen["lone"] = seen.get("lone", 0) + 1
            want = ((live & written(self, nodes)) - special) | self.carry_more.get(
                header, frozenset())
            assert self.carried[header] == want, (header, self.carried[header], want)
            seen["live"] += bool(want)
        return out

    rng_text = ["x1 + 1", "x3", "x2.field_0x8"]
    graphs = [_rows_332(seed) for seed in range(300)]
    graphs += [_rows_289(seed) for seed in range(300)]
    graphs += [(rows, base, mono) for _n, rows, base, mono, _t in _graphs_282()]
    patched = dict(old, _back_loop=back_loop, _trip_nodes=trip_nodes,
                   _trip_body=trip_body, _written=checked("_written", written),
                   _writes_heap=checked("_writes_heap", heap),
                   _writes_stack=checked("_writes_stack", stack),
                   _writes_outgoing=checked("_writes_outgoing", outgoing),
                   _exit_slots=exit_slots, _reloads=reloads, _render_loop=render_loop)
    nest = getattr(cfg, "LoopNest", None)
    if nest is not None:
        closure = nest.closure

        def walked(self, header, latches):
            nodes, stack = {header}, list(latches)
            while stack:
                n = stack.pop()
                if n in nodes or not self.keep(header, n):
                    continue
                nodes.add(n)
                stack.extend(self.preds.get(n, ()))
            return frozenset(nodes)
    try:
        for name, fn in patched.items():
            setattr(L, name, fn)
        for rows, base, mono in graphs:
            ann = [(base + i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)]
            blocks, entry = cfg.build_cfg(ann)
            got = cfg.structure(blocks, entry, orphans=True)
            if nest is not None:
                nest.closure = walked
                try:
                    assert cfg.structure(blocks, entry, orphans=True) == got
                finally:
                    nest.closure = closure
            lift_function(ann, mono=mono)
    finally:
        for name, fn in old.items():
            setattr(L, name, fn)
    assert seen["bodies"] > 2000 and seen["nested"] > 500 and seen["trips"] > 1000, seen
    assert seen["live"] > 500 and seen["slots"] > 300 and seen["reloads"] > 300, seen
    assert seen["lone"] > 20, seen


def test_nested_loops_cost_the_same_per_instruction_at_any_depth():
    """N loops nested in each other, their headers in a row and their latches after them
    innermost first, cost about N * N to lift: 14 s of CPU at 2,000 where 250 took 0.23,
    `_render_loop` 82% of it (#332). Each loop walked its whole body to find it, again
    for the body a second trip runs and the part of it the header reaches, ran the
    liveness dataflow over it, and asked each of its blocks what it writes, stores and
    calls; the structurer walked it and counted its exits. Counted, not timed: the lines
    of expr.py and cfg.py the whole lift runs, per instruction, at 30 loops and at 120,
    with one counter and with six. Walked per loop that was 2,973 and 8,160 lines with
    one, and 3,698 and 9,221 with six; built inner loops first and folded up the nest,
    1,721 and 1,734, and 2,375 and 2,455."""
    from jadart import cfg, expr
    from jadart.expr import lift_function
    here = {expr.__file__, cfg.__file__}
    ran = [0]

    def lines(frame, event, _arg):
        if event == "line":
            ran[0] += 1
        return lines

    def calls(frame, _event, _arg):
        return lines if frame.f_code.co_filename in here else None

    def per_instruction(n, regs):
        rows = [("add", f"x{2 + i % regs}, x{2 + i % regs}, #1") for i in range(n)]
        for i in range(n):
            rows += [("cmp", "x2, x1"), ("b.lt", f"#{(n - 1 - i) * 4:#x}")]
        rows.append(("ret", ""))
        ran[0] = 0
        sys.settrace(calls)
        try:
            lift_function([(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)])
        finally:
            sys.settrace(None)
        return ran[0] / len(rows)
    for regs in (1, 6):
        small, large = per_instruction(30, regs), per_instruction(120, regs)
        assert 0 < small and large < 1.5 * small, (regs, small, large)


def _rows_333_random(seed):
    """(rows, base, mono) of a random range for #333's guard: conditionals that jump a
    row or three on, loops back to anywhere before, gotos, frame and field stores and
    calls between, in half of them one loop around it all, and in a quarter a
    monomorphic entry some of the body jumps back into."""
    import random
    rng = random.Random(seed)
    base, mono, rows = 0, None, []
    if rng.random() < 0.25:
        base, mono, rows = 0x1000, 0x1008, list(_MONO_ROWS[:6])
    start = base + len(rows) * 4
    body = []
    for _ in range(rng.randrange(3, 40)):
        h, r, k = start + len(body) * 4, f"x{rng.randrange(8)}", rng.random()
        put = rng.choice([("add", "x2, x2, #1"), ("stur", f"{r}, [x29, #-8]"),
                          ("str", f"{r}, [x0, #8]"), ("bl", "#0x100"),
                          ("mov", f"x{rng.randrange(8)}, {r}")])
        if k < 0.5:
            body += [("cbz", f"{r}, #{h + 4 * rng.choice([3, 3, 4, 5]):#x}"), put]
        elif k < 0.65:
            back = start + 4 * rng.randrange(len(body) + 1)
            body += [put, ("cmp", "x2, x1"), ("b.lt", f"#{back:#x}")]
        elif k < 0.75:
            body += [("b", f"#{h + 4 * rng.choice([2, 3, 6]):#x}"), put]
        elif k < 0.8 and mono:
            into = rng.choice([0x1000, 0x1008, 0x1014, 0x1018, 0x101c])
            body += [("cbz", f"{r}, #{into:#x}"), put]
        else:
            body.append(put)
    rows += body + [("add", "x2, x2, #1"), ("add", "x3, x3, #1"), ("add", "x2, x2, #1")]
    if rng.random() < 0.5:
        rows += [("cmp", "x2, x1"), ("b.lt", f"#{start:#x}")]
    return rows + [("ret", "")], base, mono


def test_a_value_naming_sp_is_right_past_a_loop_and_a_join():
    # A loop that moves SP is entered again with SP somewhere else, so a text naming SP
    # from before it is named before it; and where one way into a join moved SP and
    # another did not, each way writes the name its own text (#340).
    hold = ("add", "x0, x15, #0x238")
    assert _lift_340([hold, ("sub", "x15, x15, #0x20"), ("sub", "x2, x2, #1"),
                      ("cbnz", "x2, #0x4")]) == [
        "var t0 = SP + 0x238;", "var t1 = x2;", "while (true) {",
        "if ((t1 - 1) == 0) {", "break;", "}", "t1 -= 1;", "}",
        "return t0;"]
    assert _lift_340([hold, ("cbz", "x2, #0xc"), ("sub", "x15, x15, #0x20")]) == [
        "var t0 = SP + 0x238;", "if (x2 != 0) {", "t0 = SP + 0x258;", "}", "return t0;"]
    assert _lift_340([hold, ("cbz", "x2, #0x10"), ("sub", "x15, x15, #0x20"),
                      ("b", "#0x14"), ("sub", "x15, x15, #0x40"),
                      ("add", "x0, x0, #0")]) == [
        "var t0;", "if (x2 != 0) {", "t0 = SP + 0x258;", "} else {",
        "t0 = SP + 0x278;", "}", "return t0;"]
    # Two ways out of nested arms to one join, which the walk reaches by a goto.
    assert _lift_340([hold, ("cbz", "x2, #0x14"), ("sub", "x15, x15, #0x20"),
                      ("cbz", "x3, #0x14"), ("sub", "x15, x15, #0x20"),
                      ("add", "x0, x0, #8")]) == [
        "var t1 = SP + 0x238;", "if (x2 != 0) {", "var t0 = SP + 0x258;",
        "if (x3 != 0) {", "t0 = SP + 0x278;", "}", "t1 = t0;", "}", "return t1 + 8;"]
    # x15 itself is SP on every line, and is not carried through a join as a variable:
    # this printed `var t0 = x15;` and `t0 = SP & 0xfffffffffffffff0;` in the arm.
    assert _lift_340([("cbz", "x2, #0xc"), ("mov", "x19, x15"),
                      ("and", "x15, x15, #0xfffffffffffffff0"),
                      ("ldr", "x0, [x15, #8]")]) == ["var t0 = SP.field_0x8;",
                                                     "return t0;"]


def test_a_register_a_loop_wrote_reads_after_it_as_the_name_the_loop_set():
    """`and x2, x4, #1` in a loop that never reads x2 prints no line, so the loop gave
    x2 no name, and `cbnz x2, 1f; mov x4, #5; 1: mov x0, x4` after it read x2 bare: the
    x2 the function came in with. The `if` was then left out as one that reads a value
    the loop lost, and `return x4;` stood for both paths (#468). A register the loop
    writes and the code after it reads has a name the loop sets on each way out, the
    one a printed write already got it (#123)."""
    loop = [("and", "x2, x4, #1"), ("sub", "x7, x7, #1"), ("cbnz", "x7, #0x0")]
    tail = [("mov", "x4, #5"), ("mov", "x0, x4"), ("ret", "")]
    got = _lift_rows(loop + [("cbnz", "x2, #0x14")] + tail)
    # The loop writes x2 before any line at its head reads it, so the name has no value
    # on the way in and the back edge copies nothing into it: both were dead stores,
    # the first of the bare register (#504).
    assert got[:2] == ["var t0;", "var t1 = x7;"] and got.count("t0 = x4 & 1;") == 1
    assert got[-5:] == ["var t2 = x4;", "if (t0 == 0) {", "t2 = 5;", "}",
                        "return t2;"], got
    # Read in a comparison, as the value or the base of a store, in what is returned and
    # in a call's arguments, which print `(...)` where they cannot all be named.
    got = _lift_rows(loop + [("cmp", "x2, x6"), ("b.lt", "#0x18")] + tail)
    assert got[-4:] == ["if (t0 >= x6) {", "t2 = 5;", "}", "return t2;"], got
    got = _lift_rows(loop + [("stur", "x2, [x5, #7]"), ("ret", "")])
    assert got[-2:] == ["x5.field_0x8 = t0;", "return x0;"], got
    got = _lift_rows(loop + [("stur", "x5, [x2, #7]"), ("ret", "")])
    assert got[-2:] == ["t0.field_0x8 = x5;", "return x0;"], got
    got = _lift_rows(loop + [("mov", "x1, x2"), ("mov", "x2, #9"), ("bl", "#0x100"),
                             ("ret", "")], arity=lambda pc: 2)
    assert got[-1] == "return sub_0x100(t0, 9);" and got.count("t0 = x4 & 1;") == 1, got
    # Two registers, and the second loop reading what the first left.
    got = _lift_rows(loop[:1] + [("add", "x3, x5, #3")] + [
        ("sub", "x7, x7, #1"), ("cbnz", "x7, #0x0"), ("add", "x0, x2, x3"), ("ret", "")])
    assert got[-1] == "return t0 + t1;" and got.count("t1 = x5 + 3;") == 1, got
    got = _lift_rows(loop + [("and", "x3, x2, #1"), ("sub", "x8, x8, #1"),
                             ("cbnz", "x8, #0xc"), ("add", "x0, x2, x3"), ("ret", "")])
    assert got[-1] == "return t0 + t2;" and got.count("t2 = t0 & 1;") == 1, got
    # A loop left at its top, and one left from the middle with another value.
    got = _lift_rows([("cbz", "x7, #0x10"), ("and", "x2, x4, #1"), ("sub", "x7, x7, #1"),
                      ("b", "#0x0"), ("cbnz", "x2, #0x18")] + tail)
    assert got[:5] == ["var t0 = x2;", "var t1 = x7;", "while (true) {",
                       "if (t1 == 0) break;", "t0 = x4 & 1;"], got
    assert got[-4:] == ["if (t0 == 0) {", "t2 = 5;", "}", "return t2;"], got
    got = _lift_rows([("and", "x2, x4, #1"), ("cbnz", "x5, #0x14"), ("add", "x2, x6, #3"),
                      ("sub", "x7, x7, #1"), ("cbnz", "x7, #0x0"), ("cbnz", "x2, #0x1c")]
                     + tail)
    at = got.index("} else {")
    assert got[at + 1:at + 3] == ["t0 = x4 & 1;", "break;"], got
    assert got.count("t0 = x6 + 3;") == 1 and got[-4] == "if (t0 == 0) {", got
    # A loop in a loop: the outer one has the name on its own way out as well.
    got = _lift_rows([("mov", "x6, #2"), ("and", "x2, x4, x6"), ("sub", "x6, x6, #1"),
                      ("cbnz", "x6, #0x4"), ("add", "x4, x4, #1"), ("sub", "x7, x7, #1"),
                      ("cbnz", "x7, #0x0"), ("cbnz", "x2, #0x24")] + tail)
    assert got[0] == "var t0;" and got.count("t3 = t1 & t4;") == 1, got
    assert got.count("t0 = t3;") == 1 and got[-4] == "if (t0 == 0) {", got
    # Under a register nothing wrote, the `if` is as it was.
    assert _lift_rows(loop + [("cbnz", "x3, #0x14")] + tail)[-5:] == [
        "var t1 = x4;", "if (x3 == 0) {", "t1 = 5;", "}", "return t1;"]
    # And x2 written and put back with no loop between is the x2 that came in.
    back = _lift_rows([("mov", "x6, x2"), ("add", "x2, x4, #8"), ("mov", "x2, x6"),
                       ("cbnz", "x2, #0x14")] + tail)
    assert back == ["var t0 = x4;", "if (x2 == 0) {", "t0 = 5;", "}", "return t0;"], back


def test_a_call_in_a_later_loop_still_takes_the_register_an_earlier_loop_wrote():
    """A guard for what #485 leaves as it was. With no check the second loop reads the
    name, and a value set in line reads as itself through a loop with a check. With a
    call to a function on the slow path, the callee may leave anything in x12: the
    path is no cut, the call prints under the check (#509), and the store is of a name
    that call's arm sets to one no row sets, not of the 7 the first loop put there
    (#216)."""
    first = _FIRST_485 % "mov x12, #7"
    got = _lift_485(first + _second_485(_STORE_485, slow=None))
    assert got[0] == "var t0 = x12;" and "x8.field_0x18 = t0;" in got, got
    got = _lift_485("mov x12, #7\n" + _second_485(_STORE_485))
    assert "x8.field_0x18 = 7;" in got, got
    for inside, after in ((_STORE_485, ""), ("", _STORE_485)):
        got = _lift_485(first + _second_485(inside, after, slow="CALL"))
        at = next(i for i, ln in enumerate(got) if ln.endswith(" = foo(...);"))
        assert "if (SP u<= THR.field_0x48) {" in got[:at], got
        # Past the name the loop carries the call's result out under, which the `ret`
        # reads (#574).
        lost = [m for m in (re.fullmatch(r"(t\d+) = (x12_unknown);", ln)
                             for ln in got[at + 1:])
                if m and f"var {m.group(2)};" in got[:at]]
        assert lost and re.fullmatch(r"return t\d+;", got[-1]), got
        store = next(ln for ln in got if ".field_0x18 = " in ln)
        assert not store.endswith(("= t0;", "= 7;", "= x12;")), got


def test_a_register_a_loop_sets_after_a_stub_that_keeps_it_is_live_at_its_head():
    """The loop calls the write barrier's stub, then tests the x10 its last trip set.
    The stub keeps x10, but the liveness a loop's head is asked by gave the `bl` the
    volatile set, so x10 was dead at the head, the loop did not carry it, and the test
    read the x10 the function came in with on every trip, where an arm64 CPU reads the
    x7 + 2 of the trip before (#485)."""
    got = _lift_485("mov x2, #7\nmov x9, #7\nmov x10, #0\nand x3, x3, #3\n"
                    "and x4, x4, #3\nmov x5, #0\nL1:\ncmp x5, #2\nb.ge L2\nbl WB\n"
                    "tbz x10, #0, L3\nldur x9, [x8, #15]\nL3:\nadd x10, x7, #2\n"
                    "add x5, x5, #1\nb L1\nL2:\nmov x6, #0\nL4:\ncmp x6, x4\nb.ge L5\n"
                    "ldur x11, [x8, #7]\nstur x9, [x8, #23]\neor x2, x2, x5\n"
                    "add x6, x6, #1\nb L4\nL5:\nadd x0, x12, x11\nret\n")
    assert got[1] == "var t0 = 0;" and "if (t0 & 1 != 0) {" in got, got
    assert "t0 = x7 + 2;" in got and not any(re.search(r"\bx10\b", ln) for ln in got), got


def test_a_register_an_inner_loop_wrote_keeps_its_name_after_the_loop_around_it():
    """An inner loop writes x9, no line in either loop reads it and the store after both
    does. The second walk has the inner loop carry it, and that loop's exit then moved
    the outer header's own mark for x9 to the value the inner loop left. The outer
    loop's break at its head still held what the header forgot, which was no hazard
    any more, so the outer loop did not carry x9, the store read it bare, the inner
    name had no reader and the walk took it back: `x8.field_0x18 = x9;`, the x9 the
    function came in with, where an arm64 CPU stores what the last inner trip left.
    With no check the same rows printed the same before #485; with one they printed
    it once a check's stub stopped hiding the read."""
    src = ("and x3, x3, #3\nmov x9, #7\nmov x5, #0\nL2:\nCHECK\ncmp x5, x3\nb.ge L3\n"
           "mov x6, #0\nL6:\nCHECK\ncmp x6, x3\nb.ge L7\nsub x9, x7, x6\n"
           "add x6, x6, #1\nb L6\nL7:\nadd x5, x5, #1\nb L2\nL3:\n"
           "stur x9, [x8, #0x17]\nret\n")
    for on in (True, False):
        got = _lift_485(_checks_485(src, on))
        assert not any("x9" in ln for ln in got), got
        assert "var t1 = 7;" in got and got[-2] == "x8.field_0x18 = t1;", got
        assert "var t4 = x7 - t2;" in got and "t3 = t4;" in got and "t1 = t3;" in got, got


def test_a_register_an_earlier_loop_wrote_is_read_by_the_tail_of_a_later_loop():
    """A loop writes x2 and nothing in it reads x2; a second loop adds x2 to x9 on
    every trip. That add is the second loop's tail, the lines that set its names for
    the next trip, and no walk looked in them for a register an earlier loop had
    dropped, so the first loop never carried x2 and the tail printed `t3 += x2;`, the
    x2 the function came in with, where an arm64 CPU adds what the first loop left.
    With a check in the first loop and without one alike (#485)."""
    src = ("mov x10, #0\nmov x12, #0\nand x3, x3, #3\nand x4, x4, #3\nmov x5, #0\n"
           "L1:\nCHECK\ncmp x5, x4\nb.ge L2\nadd x12, x12, #1\nand x2, x9, #255\n"
           "add x5, x5, #1\nb L1\nL2:\nmov x6, #0\nL5:\ncmp x6, x4\nb.ge L6\n"
           "add x9, x9, x2\nadd x6, x6, #1\nb L5\nL6:\nadd x0, x12, x9\nret\n")
    for on in (True, False):
        got = _lift_485(_checks_485(src, on))
        assert [ln for ln in got if "x2" in ln] == ["var t1 = x2;"], got
        assert "t1 = x9 & 255;" in got and "t4 += t1;" in got, got
        assert got[-1] == "return t0 + t4;", got


def test_a_name_a_loop_carries_on_the_second_walk_reads_what_an_earlier_loop_wrote():
    """Three in a row: a loop writes x7, a second sets x10 from x7 and reads neither,
    and the store after it reads x10. The first walk prints no line for x10, the
    second has the second loop carry it and prints `t1 = t3 ^ x7;` for the first time,
    a read of the x7 the first loop wrote and dropped. Only that walk could see the
    read and there was no walk after it: the line shipped with the x7 the function
    came in with, where an arm64 CPU holds 4 (#485)."""
    src = ("and x3, x3, #3\nmov x7, #0\nmov x5, #0\nL1:\ncmp x5, #1\nb.ge L2\n"
           "add x7, x5, #4\nadd x5, x5, #1\nb L1\nL2:\nmov x6, #0\nL3:\nCHECK\n"
           "cmp x6, x3\nb.ge L4\neor x10, x6, x7\nadd x6, x6, #1\nb L3\nL4:\n"
           "stur x10, [x8, #0x17]\nret\n")
    for on in (True, False):
        got = _lift_485(_checks_485(src, on))
        assert not any("x7" in ln for ln in got), got
        assert "var t2 = t0 + 4;" in got and "t1 = t2;" in got, got
        assert "t3 = t4 ^ t1;" in got and got[-2] == "x8.field_0x18 = t3;", got


#: A loop over the fields of x1 that leaves three ways: a `ret` in line, a block past it
#: that returns, and one that reads x2 and x4, which the block before the loop set.
_GOTO_485 = ("ldur x4, [x2, #7]\nL1:\nCHECK\nldur x6, [x2, #31]\ncmp x6, x4\nb.ge LX\n"
             "cmp x3, x5\nb.ge LQ\nadd x9, x3, #1\nstur x9, [x2, #15]\n%s"
             "add x3, x6, #8\nstur x3, [x2, #31]\nmov x3, x9\nb L1\nLQ:\n"
             "mov x0, #0x101\nret\nLX:\nsub x5, x6, x4\nstur x5, [x2, #31]\n"
             "add x0, x5, x4\nret\n")


@_gotos_kept
def test_a_name_set_before_a_loop_is_read_where_a_goto_out_of_the_loop_lands():
    """A value a loop reads in a register is named before the loop, and where a line
    outside that block reads the name its `var` goes to the top of the body, which
    leaves `t0 = x1.field_0x8;` before the loop. With no `var` that line anchored the
    name nowhere and did not count as declaring it, so the target of the goto out of
    the loop took it for a name some way in had not set and read the register:
    `return t3 + x4;`, the x4 the function came in with. With a check the same rows
    read the name before #485 and lost it once the check's stub kept x4."""
    src = ("mov x2, x1\nldur x3, [x2, #15]\nand x3, x3, #1\nldur x4, [x2, #39]\n"
           "and x5, x4, #3\ncmp x3, x5\nb.lt LC\nmov x0, #0x101\nret\nLC:\n"
           + _GOTO_485 % "")
    for on in (False, True):
        got = _lift_485(_checks_485(src, on))
        assert not any("x4" in ln for ln in got), got
        assert got[0] == "var t0;" and "t0 = x1.field_0x8;" in got, got
        assert got[-3:] == ["var t3 = x1.field_0x20 - t0;", "x1.field_0x20 -= t0;",
                            "return t3 + t0;"], got
    # With a bounds check in the loop and a null check before it, the check's slow
    # path stands between the two blocks that throw. It printed as a goto back to a
    # label in the loop and prints nothing now (#423). The rows past the check read
    # the two names, as they did before #485: the stub keeping x2 and x4 is what took
    # the names from them.
    got = _lift_485(
        "stp x29, x30, [x15, #-16]!\nmov x29, x15\nmov x2, x1\nldur x3, [x2, #15]\n"
        "and x3, x3, #1\nldur x4, [x2, #39]\ncbz x4, LT\nand x5, x4, #3\ncmp x3, x5\n"
        "b.lt LC\nmov x0, #0x101\nmov x15, x29\nldp x29, x30, [x15], #16\nret\nLC:\n"
        + (_GOTO_485 % "ldur x10, [x2, #47]\nand x0, x10, #7\nmov x1, x3\ncmp x1, x0\n"
                       "b.hs LE\n").replace("CHECK\n", _CHECK_485)
        + "LT:\nbl THROW\n" + _SLOW_485 % "SOVF" + "LE:\nbl RANGE\n")
    assert not any(re.search(r"\bx[24]\b", ln) for ln in got), got
    assert any(ln.startswith("return t4 + t") for ln in got), got
    assert got[-1].startswith("return t4 + t") and "L_0x1048:" not in got, got


#: A walk down a chain that is the first statement of an `if` arm. The slow path of its
#: stack check stands after the block that throws, as a build lays it out, so the rows
#: it jumps back to keep a label inside the loop (#423).
_ARM_505 = ("ldur x1, [x8, #0x4b]\ncbz x1, LT\nL1:\nCHECK\nldur x2, [x1, #0x4b]\n"
            "cbz x2, LX\nmov x1, x2\nb L1\nLX:\nmov x0, x1\nret\nLT:\nbl THROW\n")


def test_a_loop_first_in_an_if_arm_keeps_its_name_past_the_label_in_it():
    """A loop that is the first statement of an `if` arm carries x1 as t0, and the slow
    path of its stack check jumps back to a label inside the loop. The loop's name was
    anchored at the block before the loop and there is none in the arm, so the label
    took it for a name some way in had not set and the rows under it read the register:
    `if (x1.field_0x4c == 0) {`, the x1 from before the loop on every trip, where an
    arm64 CPU reads the node the last trip moved to. With any row ahead of the loop in
    the arm, or with no check and so no label, the same rows read t0 (#505). Laid out
    after the throw, the slow path no longer puts a label in the loop (#423)."""
    for on in (True, False):
        got = _lift_485(_checks_485(_ARM_505, on))
        assert "L_0x1014:" not in got, got
        assert "if (t0.field_0x4c == 0) break;" in got, got
        assert "t0 = t0.field_0x4c;" in got and "return t0;" in got, got
        assert not any(re.search(r"\bx1\b", ln) for ln in got), got


def test_a_loop_after_a_loop_or_an_if_keeps_its_names_past_the_label_in_it():
    """The same for a loop that stands right after another loop, right after an `if`,
    or first in the body: no block stands before any of them, each lost its names at
    the label its check's slow path jumps back to, and each compare read the counter
    bare, `if (x6 >= (x3 & 7)) {`, the x6 from before the loop (#505)."""
    count = ("L%d:\n%scmp x%d, x3\nb.ge L%d\nadd x7, x7, x%d\nadd x%d, x%d, #1\n"
             "b L%d\n")
    head = "and x3, x3, #7\nmov x5, #0\nmov x6, #0\n"
    tail = "LX:\nadd x0, x7, x6\nadd x0, x0, x5\nret\nLT:\nbl THROW\n"
    after_loop = (head + "cbz x2, LT\n" + count % (1, "", 5, 2, 5, 5, 5, 1)
                  + count % (2, "CHECK\n", 6, 9, 6, 6, 6, 2) + "L9:\n" + tail)
    after_if = (head + "cbz x4, LT\ncbz x2, L2\nadd x7, x7, #1\n"
                + count % (2, "CHECK\n", 6, 9, 6, 6, 6, 2) + "L9:\n" + tail)
    for src in (after_loop, after_if):
        for on in (True, False):
            got = _lift_485(_checks_485(src, on))
            assert not any(ln.startswith("L_0x") for ln in got), got
            loops = got[got.index("while (true) {"):]
            assert not any(re.search(r"\bx[567]\b", ln) for ln in loops), got
    first = ("L1:\nCHECK\nldur x2, [x8, #0x17]\ncmp x5, x2\nb.ge LX\nadd x5, x5, #1\n"
             "tbz x5, #6, L1\nLX:\nmov x0, x5\ncbz x4, LT\nret\nLT:\nbl THROW\n")
    for on in (True, False):
        got = _lift_485(_checks_485(first, on))
        assert got[0] == "var t0 = x5;" and "L_0x100c:" not in got, got
        assert not any(re.search(r"\bx5\b", ln) for ln in got[1:]), got


def test_a_value_named_above_a_loop_first_in_an_if_arm_is_read_past_its_label():
    """A field read above a loop that stores is named above the loop, and that name is
    anchored where the loop's own are. First in an `if` arm it had no anchor, so the
    rows under the label in the loop read the register the name stands for,
    `x10.field_0x28 = x9 + x5;`, with x9 named t0 on the line above the loop (#505)."""
    src = ("ldur x9, [x8, #0x17]\nand x3, x3, #7\nmov x5, #0\ncbz x2, LT\nL1:\nCHECK\n"
           "cmp x5, x3\nb.ge LX\nstur x5, [x10, #0x1f]\nadd x6, x9, x5\n"
           "stur x6, [x10, #0x27]\nadd x5, x5, #1\nb L1\nLX:\nadd x0, x9, x5\nret\n"
           "LT:\nbl THROW\n")
    for on in (True, False):
        got = _lift_485(_checks_485(src, on))
        assert "L_0x101c:" not in got, got
        assert got[1:3] == ["var t0 = x8.field_0x18;", "var t1 = 0;"], got
        assert "x10.field_0x28 = t0 + t1;" in got and "return t0 + t1;" in got, got
        assert not any(re.search(r"\bx[59]\b", ln) for ln in got), got


#: Two arms that each throw, branch into the middle of the other half of themselves
#: and meet again, with x5 set after them: an `if` arm that runs on to its end past a
#: row that does not fall through.
_ARMS_505 = ("tbnz w23, #4, LC\ncbz x24, LA1\ncmp x24, #5\nb.eq LT1\ncmp x5, x25\n"
             "b.ne LB1\nLA1:\nmov x1, #0\nb LJ1\nLB1:\nsub x1, x5, #1\nLJ1:\n"
             "add x6, x6, #1\nb LJ\nLC:\ncbz x24, LA2\ncmp x24, #5\nb.eq LT2\n"
             "cmp x5, x25\nb.ne LB2\nLA2:\nmov x1, #0\nb LJ2\nLB2:\nlsr x1, x5, #1\n"
             "LJ2:\nadd x6, x6, #2\nLJ:\nmov x5, x1\n")
_THROWS_505 = "LT1:\nbl THROW\nLT2:\nbl THROW\n"


def _named_505(got, reg=5):
    """Whether the loop of `_COUNT_505` reads its two names, and not a register nobody
    knows, as it does where a name can't be kept. It reads one or the other. The label,
    which its check's slow path laid out after the throw jumped back to, is gone
    (#423)."""
    named = ["if (t0 >= x19) break;", "t0 += 1;", "t1 += 3;"]
    bare = [f"if (x{reg}_unknown >= x19) {{", f"t0 = x{reg}_unknown + 1;",
            "t1 = x6_unknown + 3;"]
    at = got.index("while (true) {")
    assert got[at - 2:at + 1] == ["var t0 = 0;", "var t1 = 0;", "while (true) {"], got
    assert not got[at + 1].startswith("L_0x"), got
    assert all(ln in got for ln in named) != all(ln in got for ln in bare), got
    return named[0] in got


@_gotos_kept
def test_a_counting_loop_first_in_an_if_arm_keeps_its_names_past_the_label_in_it():
    """The plain counting loop the guards below are built on reads its names under
    the label its check's slow path jumps back to, and so does the same loop with
    arms after it that all fall through or throw. Before #505 both read the
    registers there, `if (x5 >= x19) {` and `t1 = x6 + 3;`, the x5 and x6 from before
    the loop on every trip, and an arm64 CPU agreed in 1 and 2 of 40 states."""
    assert _named_505(_lift_485(_checks_485(_count_505())))
    got = _lift_485(_checks_485(_count_505(after=_ARMS_505) + _THROWS_505))
    assert _named_505(got) and "t4 = t1 + 1;" in got and "t4 = t1 + 2;" in got, got


def test_a_loop_a_goto_enters_at_its_first_row_reads_its_names_under_its_label():
    """The inner loop leaves to the first row of the outer one, so the outer loop's
    own label is a goto target. It stood above the loop's declarations, `L_0x100c:`
    and then `var t0 = 0;`, and the goto ran them again: read under the label, the
    count started over where an arm64 CPU goes on counting, wrong in 30 of 40 states.
    A guard here kept the loop reading the registers instead (#505), and those the CPU
    disagreed with in 17 of 40 states, and the printed body ran on forever in the
    other 23. The label is a goto join now: the goto sets the names the loop's own
    start from, the count one up, and the loop reads its names (#504)."""
    src = ("mov x5, #0\nmov x6, #0\ncbz x20, LT0\nL1:\nCHECK\nadd x5, x5, #1\n"
           "cmp x5, x19\nb.ge LX\nmov x9, #0\nLI:\ncmp x9, #2\nb.ge LIX\nadd x9, x9, #1\n"
           "add x6, x6, x9\ncmp x9, x23\nb.eq L1\nb LI\nLIX:\nadd x6, x6, #3\nb L1\n"
           "LX:\nadd x0, x6, x5\nret\nLT0:\nbl THROW\n")
    got = _lift_485(_checks_485(src))
    at = got.index("L_0x100c:")
    assert got[at - 2:at + 3] == ["t0 = 0;", "t1 = 0;", "L_0x100c:", "t2 = t0;",
                                  "var t3 = t1;"], got
    assert "L_0x1018:" not in got and "if ((t2 + 1) < x19) {" in got, got
    # Back into the loop from past it: Dart has no statement for that, so it stays a
    # goto. The jump to the code that holds it is a `break L_0x1044;`.
    assert got[_lands_at(got, "L_0x1044"):] == ["t0 = t2 + 1;", "t1 = t4 + 3;",
                                               "goto L_0x100c;"], got
    assert _jumps_to(got, "L_0x1044"), got
    assert not any(re.search(r"\bx[56]\b", ln) for ln in got), got


def test_a_loop_whose_check_s_slow_path_does_more_than_call_the_stub_prints_it():
    """The slow path of the loop's stack check holds a row of its own, or calls a
    function and not the stub. The branch to it was cut all the same, and the #505
    guard that stood here kept the loop reading registers, because the label the
    path jumps back to did not count what its rows write. Such a path is code now
    (#509): the check prints as a compare, the row or the call under it, and the
    loop reads its names with no label in it."""
    check = "ldr x16, [x26, #0x48]\ncmp x15, x16\nb.ls LS\nLB:\n"
    got = _lift_485(_count_505(check=check) + "LS:\nbl SOVF\nadd x5, x5, #1\nb LB\n")
    at = got.index("if (SP u<= THR.field_0x48) {")
    assert got[at - 1:at + 3] == ["var t2 = t0;", "if (SP u<= THR.field_0x48) {",
                                  "t2 = t0 + 1;", "}"], got
    assert "if (t2 >= x19) {" in got and "t1 += 3;" in got, got
    got = _lift_485(_count_505(check=check) + "LS:\nbl CALL\nb LB\n")
    at = got.index("if (SP u<= THR.field_0x48) {")
    assert "foo(...);" in got[at:at + 4], got
    assert not any(ln.startswith(("L_0x", "goto ")) for ln in got), got


def test_a_loop_count_past_a_type_testing_stub_reads_a_name_no_row_sets():
    """The counting loop with a type testing stub between its two sums. The stub may
    write what it does not hand back, here the count in x5 and the sum in x6, and the
    walk kept both across it, so a #505 guard stood here that kept the loop reading
    registers under its label. The walk forgets them at the stub now: the loop reads
    its names, and what it carries round is the count and the sum the stub left, names
    no row sets (#510)."""
    got = _lift_485(_checks_485(_count_505(5, row="bl TTS\n")))
    at = got.index("while (true) {")
    assert got[:2] == ["var x5_unknown;", "var x6_unknown;"], got
    assert got[at:at + 4] == ["while (true) {", "if (t0 >= x19) break;",
                              "t0 = x5_unknown + 1;", "t1 = x6_unknown;"], got


def test_a_loop_in_a_handler_counts_past_its_stack_check():
    """A counting loop in a section no edge reaches, a catch handler, whose stack check
    has its slow path after a throw of the body. The names a loop holds were dropped at
    the row that path comes back to unless a block that dominates the row sets them, and
    nothing dominates a row no entry reaches. So it printed `if (x5 < x19) {` and `goto`,
    with neither register ever set: a loop that never moves on, and `return x6 + x5;`."""
    got = _lift_485(_checks_485(
        "cbz x3, LT\nmov x0, x1\nret\nLH:\nmov x5, #0\nmov x6, x2\nL1:\nCHECK\n"
        "cmp x5, x19\nb.ge LX\nadd x5, x5, #1\nadd x6, x6, #3\nb L1\nLX:\n"
        "add x0, x6, x5\nret\nLT:\nbl THROW\n"))
    at = got.index("L_0x1014:")
    assert got[at - 2:] == ["t0 = 0;", "t1 = x2;", "L_0x1014:", "if (t0 < x19) {",
                            "t0 += 1;", "t1 += 3;", "goto L_0x1014;", "}",
                            "return t1 + t0;"], got


def test_a_copy_of_what_a_loop_left_is_still_known_in_the_next_loop():
    """The first loop leaves x5's value in x0, x0 is copied to x5, and the second loop
    writes x0 and puts x5 back as it was. The second loop's name for x5 goes, as no trip
    changes it, and the text it came in with stood in its lines: `t3 + x0[t2]`, where x0
    is an argument nobody passed. Only a register spelled as itself was put on record
    there, so no walk had the first loop carry x0 (#769)."""
    got = _lift_485(_checks_485(
        "cbz x9, LT\nldur x0, [x2, #0xf]\nstur x0, [x29, #-0x48]\nmov x6, #0\nL1:\n"
        "CHECK\ncmp x6, x3\nb.ge LX\nldur x5, [x29, #-0x48]\nadd x6, x6, #1\n"
        "mov x0, x5\nb L1\nLX:\nmov x5, x0\nmov x6, #0\nmov x7, #0\nL2:\nCHECK\n"
        "cmp x6, #9\nb.ge LY\nmov x0, x4\nldr x1, [x5, x6, lsl #3]\nadd x7, x7, x1\n"
        "add x6, x6, #1\nmov x8, x5\nmov x5, #0\nmov x5, x8\nb L2\nLY:\nmov x0, x7\n"
        "ret\nLT:\nbl THROW\n"))
    assert "var t0 = x2.field_0x10;" in got and "t0 = x2.field_0x10;" in got, got
    assert "var t5 = t4 + t0[t3];" in got, got


@_gotos_kept
def test_guard_a_loop_by_an_if_arm_that_runs_on_past_a_throw_reads_registers():
    """A guard (#505). An arm of an `if` throws, and a label under the throw starts
    rows that run on to the arm's end. The walk says such an arm does not fall
    through, so the rows after the `if` are lifted from a state that leaves the arm's
    way out of it out. With the `if` in the loop, a name kept at the loop's label was
    then dropped by the loop itself, which carried nothing: `if (x19 != 0) {` and
    `return 0 + x19;`, wrong on an arm64 CPU in 36 of 40 states. With the `if` after
    the loop and under a label, the rows after it read the loop's name for a register
    the arm set: wrong in 5 of 40. Either way no name of the loop's is read there. The
    label the check's slow path printed is gone, and the names go at its row all the
    same (#423). What is left past it is no value the function came in with, which a
    bare register would say, so it reads as one nobody knows."""
    src = ("mov x5, x19\nmov x6, #0\ncbz x20, LT0\nL1:\nCHECK\ncbz x5, LX\n" + _ARMS_505
           + "b L1\nLX:\nadd x0, x6, x5\nret\nLT0:\nbl THROW\n" + _THROWS_505)
    got = _lift_485(_checks_485(src))
    assert got[3:6] == ["var t0 = x19;", "var t1 = 0;", "while (true) {"], got
    assert got[6] == "if (x5_unknown != 0) {", got
    assert got.count("if (x5_unknown == x25) {") == 2, got
    assert got.count("t0 = x5_unknown;") == 2 and "return t1 + t0;" in got, got
    after = "tbnz w23, #3, LK\n" + _ARMS_505 + "LK:\n"
    got = _lift_485(_checks_485(_count_505(after=after) + _THROWS_505))
    assert not _named_505(got) and got.count("if (t0 == x25) {") == 2, got


def test_a_loop_whose_slow_path_comes_back_elsewhere_prints_the_check():
    """The slow path of the loop's stack check calls the stub and branches back, but
    past the row after the check; or two checks share one slow path, which comes back
    into the first loop from the second. No compiled check does either, and the
    branch was cut all the same, so the row the first one skips read as run on every
    trip. A check whose slow path does not come back to the row after its branch
    stays a compare and a branch, and the path prints where it goes (#509)."""
    past = ("mov x5, #0\nmov x6, #0\ncbz x20, LT0\nL1:\nldr x16, [x26, #0x48]\n"
            "cmp x15, x16\nb.ls LS0\nadd x6, x6, #3\nLB1:\ncmp x5, x19\nb.ge LX\n"
            "add x6, x6, x5\nadd x5, x5, #1\nb L1\nLX:\nadd x0, x6, x5\nret\n"
            "LT0:\nbl THROW\nLS0:\nbl SOVF\nb LB1\n")
    got = _lift_485(past)
    at = got.index("if (SP u> THR.field_0x48) {")
    assert got[at - 1:at + 3] == ["var t2 = t1;", "if (SP u> THR.field_0x48) {",
                                  "t2 = t1 + 3;", "}"], got
    assert "if (t0 >= x19) {" in got and "t0 += 1;" in got, got
    check = "ldr x16, [x26, #0x48]\ncmp x15, x16\nb.ls LS0\n"
    two = ("mov x5, #0\nmov x6, #0\nmov x7, #0\ncbz x20, LT0\nL1:\n" + check
           + "LB0:\ncmp x5, x19\nb.ge LX\nadd x6, x6, x5\nadd x5, x5, #1\nb L1\nLX:\n"
           "add x7, x7, #1\ncmp x7, #3\nb.ge LY\nmov x9, #0\nL2:\n" + check
           + "cmp x9, #2\nb.ge LX\nadd x6, x6, #5\nadd x9, x9, #1\nb L2\nLY:\n"
           "add x0, x6, x5\nret\nLT0:\nbl THROW\nLS0:\nbl SOVF\nb LB0\n")
    got = _lift_485(two)
    assert "if (SP u> THR.field_0x48) {" in got and _jumps_to(got, "L_0x106c"), got
    # The first check is the compiled one and is cut. The row the shared path jumps
    # back to heads a loop, and its label is a goto join whose names the path sets: the
    # loops read their names, where they read the registers (#505, #504).
    # The way back into the loop stays a goto, as Dart has no statement for it.
    assert got[_lands_at(got, "L_0x106c"):] == ["t3 = t9;", "t4 = t8 + 1;",
                                               "goto L_0x101c;"], got
    assert "if (t0 < x19) {" in got and "t0 += 1;" in got, got
    assert not any(re.search(r"\bx[567]\b", ln) for ln in got), got


def test_loops_by_a_loop_whose_first_row_a_goto_targets_read_their_names():
    """The outer loop's own label is no goto target, the first row of the loop in it
    is: the innermost loop leaves to it. The goto ran the declarations under that label
    again, here of the names the outer loop anchored at its first block, so `t3 = t0;`
    under it read a count that started over: wrong on an arm64 CPU in 30 of 40 states.
    A guard here left every loop of the function reading the registers instead (#505),
    and those the CPU disagreed with in 21 of 40 states, and the printed body ran on
    forever in the other 19. The goto sets the names under the label now, and every
    loop reads its own (#504)."""
    src = ("mov x5, #0\nmov x6, #0\nmov x7, #0\ncbz x20, LT0\nLA:\nCHECK\n"
           "add x7, x7, #1\ncmp x7, #3\nb.ge LXA\nL1:\nadd x5, x5, #1\ncmp x5, x19\n"
           "b.ge LA\nmov x9, #0\nLI:\ncmp x9, #2\nb.ge LIX\nadd x9, x9, #1\n"
           "add x6, x6, x9\ncmp x9, x23\nb.eq L1\nb LI\nLIX:\nadd x6, x6, #3\nb L1\n"
           "LXA:\nadd x0, x6, x5\nret\nLT0:\nbl THROW\n")
    got = _lift_485(_checks_485(src))
    at = got.index("L_0x1028:")
    assert got[at - 2:at + 3] == ["t3 = t0;", "t4 = t1;", "L_0x1028:", "t5 = t3;",
                                  "t6 = t4;"], got
    assert "if ((t2 + 1) < 3) {" in got and "if ((t5 + 1) < x19) {" in got, got
    # As above: the way back into the loop stays a goto.
    assert got[_lands_at(got, "L_0x1054"):] == ["t3 = t5 + 1;", "t4 = t7 + 3;",
                                               "goto L_0x1028;"], got
    assert not any(re.search(r"\bx[567]\b", ln) for ln in got), got


def test_a_branch_on_a_register_a_loop_lost_says_so_where_no_name_is_set():
    """Where the loop sets no name, the branch after it still prints, on `?`: what it
    tests has no name there, and neither `if (x2 == 0)` nor `return x4;` on every path
    is true (#468). A loop that a slot enters holding a read of memory, and that stores
    to another field of the object, sets one as any loop does. No name is set for a
    register the loop does not write itself: x7 here is the callee's to change, #216's
    class, and reads as it did."""
    from unittest import mock
    from jadart.expr import Lifter
    rows = [("ldur", "x7, [x1, #7]"), ("stur", "x7, [x29, #-8]"),
            ("add", "x2, x4, #8"), ("ldur", "x7, [x29, #-8]"),
            ("stur", "x7, [x1, #15]"), ("sub", "x9, x9, #1"),
            ("cbnz", "x9, #0x8"), ("cbnz", "x2, #0x24"), ("mov", "x4, #5"),
            ("mov", "x0, x4"), ("ret", "")]
    got = _lift_rows(rows)
    assert got[-5:] == ["var t2 = x4;", "if (t0 == 0) {", "t2 = 5;", "}",
                        "return t2;"], got
    assert "t0 = x4 + 8;" in got and not [ln for ln in got if "x2" in ln], got
    # The first walk, which asks for the name, tests a `?`.
    said, lost_in = [], Lifter._lost_in

    def spy(self, text, st):
        said.append(lost_in(self, text, st))
        return said[-1]
    with mock.patch.object(Lifter, "_lost_in", spy):
        _lift_rows(rows)
    assert "? == 0" in said and "t0 == 0" in said, said
    got = _lift_rows([("mov", "x9, #3"), ("bl", "#0x100"), ("sub", "x9, x9, #1"),
                      ("cbnz", "x9, #0x4"), ("stur", "x5, [x7, #0xb]"), ("ret", "")])
    # The call left x5 and x7, and neither is the entry's (#743).
    assert "t2.field_0xc = t1;" in got and "t2 = x7_unknown;" in got, got


def test_naming_what_a_row_of_loops_left_takes_two_walks_at_any_length():
    # The cost, counted and not timed: each loop here writes an x2 the store after it
    # reads, so each sets a name, and all of them on the one second walk. Which of the
    # names nothing reads is asked of the lines once: asked once a loop, 2,000 loops
    # took 25 s where main took 0.4 s and this takes 0.8 s (#468).
    import jadart.expr as expr
    from jadart.expr import lift_function
    init, never, made, asked = expr.Lifter.__init__, expr._never_read, [0], [0]

    def counted_init(self, *args, **kw):
        made[0] += 1
        return init(self, *args, **kw)

    def counted_never(lines, names):
        asked[0] += 1
        return never(lines, names)

    def row(n):
        rows = []
        for i in range(n):
            rows += [("and", "x2, x4, #1"), ("sub", "x7, x7, #1"),
                     ("cbnz", f"x7, #{len(rows) * 4:#x}"),
                     ("stur", f"x2, [x5, #{7 + 8 * (i % 50)}]")]
        return rows + [("ret", "")]

    def walks(n):
        made[0] = asked[0] = 0
        got = lift_function([(i * 4, mn, op, "") for i, (mn, op) in enumerate(row(n))])
        return made[0], asked[0], [ln.strip() for ln in got]
    expr.Lifter.__init__, expr._never_read = counted_init, counted_never
    try:
        (few, once, small), (many, again, large) = walks(8), walks(60)
    finally:
        expr.Lifter.__init__, expr._never_read = init, never
    assert few == many == 2 and once == again == 1, (few, many, once, again)
    assert small[-3:-1] == ["}", "x5.field_0x40 = t14;"], small[-4:]
    stores = [ln for ln in large if re.fullmatch(r"x5\.field_0x[0-9a-f]+ = t\d+;", ln)]
    assert len(stores) == 60, large[-6:]
    # Eleven lines a loop: no copy at the back edge, as each trip writes x2 before any
    # line reads it (#504).
    assert len(large) - len(small) == 11 * 52, (len(small), len(large))


@_gotos_kept
def test_a_name_set_on_the_way_to_a_label_or_round_a_loop_holds_the_tagged_word():
    """A join that gotos reach reads its name before the walk has seen every way in
    set it, and a loop's name is set again by each trip, so neither can say how each
    one holds its value: the name is the word the register holds (#478). Both
    printed the untagged field into the name and compared it as the word."""
    rows, done = _tag_read(0x2c, "w3")
    assert _lift_rows([
        ("ldur", "x8, [x10, #7]"), ("ldur", "x9, [x11, #7]"),
        ("ldur", "x12, [x10, #0xf]"), ("sbfiz", "x3, x8, #1, #0x1f"),
        ("cbz", "x1, #0x28"), ("sbfiz", "x3, x9, #1, #0x1f"), ("cbz", "x2, #0x2c"),
        ("sbfiz", "x3, x12, #1, #0x1f"), ("cbz", "x5, #0x28"),
        ("sbfiz", "x3, x8, #1, #0x1f"), ("add", "x4, x4, #1")] + rows) == [
        "var t1;", "var t2;", "if (x1 != 0) {", "if (x2 != 0) {", "var t0;",
        "if (x5 != 0) {", "t0 = x10.field_0x8;", "} else {", "t0 = x10.field_0x10;",
        "}", "t1 = t0.toSigned(31) << 1;", "L_0x28:", "t2 = t1;", "} else {",
        "t2 = x11.field_0x8.toSigned(31) << 1;", "}", "} else {",
        "t1 = x10.field_0x8.toSigned(31) << 1;", "goto L_0x28;", "}",
        "if (t2.toSigned(32) < 0x44) {"] + done
    rows, done = _tag_read(0x18)
    assert _lift_rows([
        ("ldur", "x8, [x10, #7]"), ("sbfiz", "x6, x8, #1, #0x1f"),
        ("add", "x7, x7, #1"), ("add", "x6, x6, #2"), ("sub", "x7, x7, #1"),
        ("cbnz", "x7, #0xc")] + rows) == [
        "var t0 = x10.field_0x8.toSigned(31) << 1;", "var t1 = x7 + 1;",
        "while (true) {", "if ((t1 - 1) == 0) {", "t0 += 2;", "break;",
        "}", "t0 += 2;", "t1 -= 1;", "}", "if (t0.toSigned(32) < 0x44) {"] + done


_NULL_424 = "  ; -> _iso_stub_NullCastErrorSharedWithoutFPURegsStub"


def test_a_loop_exit_into_a_throw_prints_the_throw_where_it_leaves():
    """A null check in a loop branches to a block past the return that throws. It was
    printed as a section of its own under a label, and the branch as a goto to it with
    the loop's name written back first: `t0 = x2; goto L_0x102c;`, a write nothing
    reads, since nothing follows a throw. That was 1,117 of the 4,062 goto targets of
    the clean fixture. The throw is printed where the branch is, as the source has it,
    and the label, the goto and the write-back are gone. A call followed by a trap is
    not such a block: tier 3 prints nothing for the trap, and in place the call would
    read as running on into what follows the `if` (#424)."""
    rows = [("ldur", "x2, [x1, #7]"), ("cbz", "x2, #0x1024"), ("mov", "x1, x2"),
            ("bl", "#0x9100", "  ; -> foo"), ("ldur", "x3, [x0, #7]"),
            ("cbz", "x3, #0x102c"), ("ldur", "x2, [x3, #0xf]"), ("b", "#0x1004"),
            ("brk", "#0"), ("mov", "x0, x22"), ("ret", ""), ("bl", "#0x9000", _NULL_424)]
    body = _lift_noted(rows)
    at = body.index("if (t1.field_0x8 == 0) {")
    assert body[at + 1:at + 3] == ["throw NullCastError();", "}"], body
    assert body.count("throw NullCastError();") == 1, body
    assert not any("goto" in ln or ln == "L_0x102c:" or ln == "t0 = x2;"
                   for ln in body), body
    assert body[-2] == "return NULL;", body
    # a plain range check, where no write-back stood: the same
    rows = [("mov", "x2, #0"), ("cmp", "x2, x3"), ("b.ge", "#0x1020"), ("cmp", "x2, x4"),
            ("b.hs", "#0x1028"), ("add", "x2, x2, #1"), ("b", "#0x1004"), ("brk", "#0"),
            ("mov", "x0, x2"), ("ret", ""), ("bl", "#0x9000", _RANGE_424)]
    body = _lift_noted(rows)
    assert body[:6] == ["var t0 = 0;", "while (true) {", "if (t0 < x3) {",
                        "if (t0 u>= x4) {", "throw RangeError();", "}"], body
    assert body[-2:] == ["return t0;", "L_0x101c:"], body
    # a call and then a trap: the goto and the label stay
    body = _lift_noted(rows[:-1] + [("bl", "#0x9000", "  ; -> fail"), ("brk", "#0")])
    assert body[4] == "goto L_0x1028;", body
    assert body[-3:-1] == ["L_0x1028:", "throw fail(...);"], body


def test_a_throw_printed_in_a_loop_still_names_what_an_inner_loop_left():
    """An inner loop with a stack check leaves the outer loop's registers behind, and
    the outer loop sums into one of them at its tail. The goto out of the outer loop
    wrote its names back, and those lines were where the registers were seen to be
    read, so that the inner loop carries them. With the throw printed in place of the
    goto nothing is written back, and the tail read `t1 = x3 + t5;`, the bare register,
    where it had read `t1 += t7;`. The read is on record at the throw as it was at the
    goto (#424)."""
    rows = [("mov", "x3, #0"), ("mov", "x2, #0"), ("ldr", "x16, [x26, #0x48]"),
            ("cmp", "x15, x16"), ("b.ls", "#0x1058"), ("cmp", "x2, x4"),
            ("b.ge", "#0x1050"), ("mov", "x5, #0"), ("ldr", "x16, [x26, #0x48]"),
            ("cmp", "x15, x16"), ("b.ls", "#0x1060"), ("cmp", "x5, x6"),
            ("b.ge", "#0x103c"), ("add", "x5, x5, #1"), ("b", "#0x1020"),
            ("cmp", "x5, x7"), ("b.hs", "#0x1068"), ("add", "x3, x3, x5"),
            ("add", "x2, x2, #1"), ("b", "#0x1008"), ("mov", "x0, x3"), ("ret", ""),
            ("bl", "#0x9000", _STACK_424), ("b", "#0x1014"),
            ("bl", "#0x9000", _STACK_424), ("b", "#0x102c"),
            ("bl", "#0x9100", _RANGE_424)]
    body = _lift_noted(rows)
    at = body.index("throw RangeError();")
    assert re.fullmatch(r"if \(t\d+ u>= x7\) \{", body[at - 1]), body
    assert not any("goto" in ln or ln.startswith("L_") for ln in body), body
    assert "t0 += 1;" in body and any(re.fullmatch(r"t1 \+= t\d+;", ln)
                                      for ln in body), body
    assert not any(re.search(r"\bx[23]\b", ln) for ln in body), body


def _join_after_loop_424(write, use):
    """A loop that `write`s x10, then two loops whose exits branch to one join that
    `use`s it: the join has two ways in and no throw anywhere."""
    return ([("and", "x3, x3, #7"), ("mov", "x12, #0"), ("cmp", "x12, x3"),
             ("b.ge", "#0x101c"), write, ("add", "x12, x12, #1"), ("b", "#0x1008"),
             ("add", "x2, x2, #1"), ("cmp", "x2, x4"), ("b.ge", "#0x1050"),
             ("cmp", "x2, x3"), ("b.lt", "#0x101c"), ("add", "x3, x3, #8"),
             ("add", "x2, x2, #3"), ("cmp", "x2, x5"), ("b.ge", "#0x1050"),
             ("cmp", "x2, x3"), ("b.lt", "#0x1034"), ("mov", "x0, x2"), ("ret", "")]
            + use)


def test_a_join_two_gotos_reach_keeps_the_marks_of_a_loop_before_it():
    """A guard: a section no edge reaches starts without the marks of the one printed
    before it, and that reset ran at every join that dropped to bare registers, where
    the marks are what the ways in left. x10, written in the first loop and not
    carried, then read as the value the function came in with: `if (x10 == 0)` where
    the CPU tests what the loop left, and `x10.field_0x8 = t2;` for a store through
    it. Only a block no edge reaches has its marks cleared (#424)."""
    body = _lift_noted(_join_after_loop_424(
        ("and", "x10, x4, #1"),
        [("cbnz", "x10, #0x1058"), ("mov", "x7, #5"), ("add", "x0, x7, x2"),
         ("ret", "")]))
    # The label is printed after a `return`, and no block between it and the one that
    # dominates it writes x10, so it reads what that block left: `t0`, the first loop's
    # name for it, where it had read `?` (#425).
    assert "if (t0 == 0) {" in body and "if (x10 == 0) {" not in body, body
    body = _lift_noted(_join_after_loop_424(
        ("add", "x10, x8, x12, lsl #3"),
        [("stur", "x2, [x10, #7]"), ("mov", "x1, x10"), ("bl", "#0x9100", "  ; -> foo"),
         ("ret", "")]))
    assert not any(ln.startswith("x10.") for ln in body), body


def test_a_throw_a_branch_and_a_jump_back_reach_prints_it_from_the_loop_s_name():
    """A check in a loop branches to a block that throws, and the slow path of the
    stack check that stands before that block jumps back to it. The branch prints the
    throw where it is, lifted from its own values, and the jump back kept its goto, so
    the block kept a section of its own, read from the registers: `throw x3 + 1;`
    under a label (#424). The slow path prints nothing now, and the loop's exit runs
    on into the throw, which reads the loop's name as the branch does (#423)."""
    body = _lift_noted([("mov", "x3, #0"), ("cmp", "x3, x4"), ("b.ge", "#0x1018"),
                        ("cbz", "x2, #0x1024"), ("add", "x3, x3, #1"), ("b", "#0x1004"),
                        ("ldr", "x16, [x26, #0x48]"), ("cmp", "x15, x16"),
                        ("b.ls", "#0x102c"), ("add", "x0, x3, #1"),
                        ("bl", "#0x9000", _THROW_424), ("bl", "#0x9200", _STACK_424),
                        ("b", "#0x1024")])
    at = body.index("if (x2 == 0) {")
    assert body[at + 1:at + 3] == ["throw t0 + 1;", "}"], body
    assert body[-2:] == ["}", "throw t0 + 1;"], body
    assert not any(ln.startswith(("L_0x", "goto ")) for ln in body), body


def test_the_walk_and_the_loop_sets_read_one_list_at_a_type_testing_stub():
    """What the walk forgets at a type testing stub and what a loop is told the stub
    may write were two lists, and the walk's was the shorter. Both are `_call_forgets`
    now: the registers a call may write but for the four the stub hands back, on arm64
    and under arm32's names (#510). The result register is in neither list: none of
    these stubs hands a result back."""
    import jadart.expr as E
    tts = "  ; -> _iso_stub_DefaultTypeTestStub"
    got = E._call_forgets("bl", tts)
    assert E._stub_defs(tts, frozenset(("x0",))) == got
    assert got == (E._A64_CLOBBERS - {"x0", "x1", "x2", "x8"}), sorted(got)
    assert {"x3", "x7", "x14", "x16", "x17", "d0", "d30", "x30"} <= got
    for other in ("  ; -> _iso_stub_StackOverflowSharedWithFPURegsStub",
                  "  ; -> _iso_stub_WriteBarrierWrappersStub"):
        assert E._call_forgets("bl", other) == {"x30", "x16", "x17"}, other
    with E.use_target(E.ARM32):
        got = E._call_forgets("bl", tts)
        assert {"r3", "r9", "r12", "d0", "d7", "r14"} <= got, sorted(got)
        assert not got & {"r0", "r1", "r2", "r8"}, sorted(got)


def test_guard_a_loop_past_a_type_testing_stub_reads_its_names():
    """A guard, which holds before and after. A loop is lifted from its header only
    where no stub may write a register that is live after it and that the walk does
    not forget (#505). A type testing stub loses the FPU registers, and counted there
    a register read after one, here d1, would make the counting loop past it read
    registers under its label. The walk forgets at the stub all that it loses, so the
    stub is passed over and the loop reads its names (#510)."""
    got = " ".join(_lift_485("bl TTS\nfmov d1, d1\n" + _checks_485(_count_505(5))))
    m = re.search(r"if \((t\d) >= x19\) break; (t\d) \+= 1; (t\d) \+= 3; \}", got)
    assert m and m.group(1) == m.group(2) != m.group(3), got
    assert f"return {m.group(3)} + {m.group(1)};" in got, got


_LOOP_507 = """
    L1:
    ldur x4, [x3, #0xf]
    cmp x7, x4
    b.ge LA
    cmp x7, x5
    b.ge LB
    add x7, x7, #1
    mov x2, x4
    b L1
"""


@_gotos_kept
def test_a_loop_carries_a_register_only_its_exits_read():
    """x2 is set above the loop and by a `mov` on its back edge, and read only where
    the loop is left: one exit printed past the loop, one placed as a section, both
    copying it into the name of the join they go to. The loop writes it with no
    line, so it was not carried, and both copies read `t1 = x2;`, the x2 the
    function came in with, where the CPU stores the field read above the loop or on
    the last trip (soft on 40 of 40 entry states). `?` would be right too (#507)."""
    body = _lift_485("""
        ldur x2, [x3, #7]
        mov x7, #0
    """ + _LOOP_507 + """
        LJ:
        stur x4, [x3, #0x17]
        ret
        LA:
        mov x4, x2
        b LJ
        LB:
        mov x4, x2
        b LJ
    """)
    assert not re.search(r"\bx2\b", "\n".join(body)), body
    assert "var t0 = x3.field_0x8;" in body and "t0 = x3.field_0x10;" in body, body
    assert body.count("t2 = t0;") == 2 and "x3.field_0x18 = t2;" in body, body


@_gotos_kept
def test_a_read_the_walk_that_names_a_join_prints_has_the_loop_carry_it():
    """Only the exit printed past the loop reads x2, into the name of a join that is
    reached by a goto as well. The first walk has no name for the join and prints no
    copy, so it finds nothing to carry; the walk that names the join prints the
    copy and records the read, and one more walk carries x2. That last walk ran
    only where the first had carried something (#507)."""
    body = _lift_485("""
        ldur x2, [x3, #7]
        mov x7, #0
    """ + _LOOP_507 + """
        LJ:
        stur x4, [x3, #0x17]
        ret
        LA:
        mov x4, x2
        b LJ
        LB:
        mov x4, x7
        b LJ
    """)
    assert not re.search(r"\bx2\b", "\n".join(body)), body
    assert "t0 = x3.field_0x10;" in body and "t2 = t0;" in body, body
    assert body[body.index("L_0x1038:") + 1] == "t2 = t1;", body


def test_a_section_a_loop_exit_goes_to_has_the_loop_carry_what_it_reads():
    """Only the exit placed as a section reads x2, and a later loop counts in x2
    before the section is printed. A section's lines are read against the marks the
    statement before it left, and the later loop had taken x2's away, so `t1 = x2;`
    in the section went unseen and the first loop did not carry x2. The goto out of
    the loop records the read itself, as a throw printed in place does (#507)."""
    body = _lift_485("""
        ldur x2, [x3, #7]
        mov x7, #0
    """ + _LOOP_507 + """
        LJ:
        stur x4, [x3, #0x17]
        mov x2, #0
        L9:
        cmp x2, x5
        b.ge L10
        add x2, x2, #1
        b L9
        L10:
        stur x2, [x3, #0x27]
        ret
        LA:
        mov x4, x7
        b LJ
        LB:
        mov x4, x2
        b LJ
    """)
    assert not re.search(r"\bx2\b", "\n".join(body)), body
    assert "var t0 = x3.field_0x8;" in body and "t0 = x3.field_0x10;" in body, body
    assert body[body.index("L_0x1050:") + 1] == "t2 = t0;", body


def test_an_exit_that_swaps_has_the_loop_carry_the_register_it_dropped():
    """The loop carries x2 and sets x4 by a `mov` it never reads; its exit swaps the
    two through x16. Past the swap x2 is spelled `x4`, a copy of the register the
    loop dropped, and the join name of x2 read `t3 = x4;`, the x4 from before the
    loop, where the CPU stores the field the last trip read. The record of such a
    read asked only for the join name's own register (#507)."""
    body = _lift_485("""
        ldur x2, [x3, #7]
        ldur x4, [x3, #0xf]
        cbz x6, LE
        mov x7, #0
        L1:
        cmp x7, x5
        b.ge LX
        stur x2, [x3, #0x1f]
        ldur x9, [x3, #0x17]
        add x2, x2, x9
        mov x4, x9
        add x7, x7, #1
        b L1
        LX:
        mov x16, x4
        mov x4, x2
        mov x2, x16
        b LJ
        LE:
        mov x4, #0
        mov x2, #0
        LJ:
        stur x2, [x3, #0x27]
        stur x4, [x3, #0x2f]
        ret
    """)
    assert not re.search(r"\bx[24]\b", "\n".join(body)), body
    assert "var t1 = x3.field_0x10;" in body and "t1 = x3.field_0x18;" in body, body
    assert "t3 = t1;" in body and "t4 = t0;" in body, body


@_gotos_kept
def test_an_exit_to_a_block_other_ways_reach_has_the_loop_carry_what_it_reads():
    """The loop leaves by a goto to a block the function also reaches without
    entering the loop. Such a block starts from what every way in agrees on, so the
    register the loop set by a `mov` read bare there, `x3.field_0x18 = x2;`, the x2
    the function came in with, on the way out of the loop as well. The goto records
    the read whatever the other ways in hold, the loop carries x2, and the two ways
    in each set the join's name (#507)."""
    body = _lift_485("""
        cbz x6, LJ
        mov x7, #0
        L1:
        ldur x4, [x3, #0xf]
        cmp x7, x4
        b.ge LA
        cmp x7, x5
        b.ge LJ
        add x7, x7, #1
        mov x2, x4
        b L1
        LA:
        stur x7, [x3, #0x1f]
        ret
        LJ:
        stur x2, [x3, #0x17]
        ret
    """)
    assert "var t0 = x2;" in body and "t0 = x3.field_0x10;" in body, body
    assert body[body.index("goto L_0x1030;") - 1] == "t2 = t0;", body
    assert body[body.index("L_0x1030:") - 1] == "t2 = x2;", body
    assert body[body.index("L_0x1030:") + 1] == "x3.field_0x18 = t2;", body


@_gotos_kept
def test_a_chain_of_loops_carries_what_each_hands_the_next():
    """Three loops in a row: the first sets x8 by a `mov`, the second copies x8 into
    x11 on its back edge, the third copies x11 into x2, and only the exits of the
    third read x2. Each walk shows one loop more: carrying x2 prints `t4 = x11;`,
    the first line to read what the second loop dropped, and carrying x11 prints the
    read of x8. One walk after the first stopped at the second loop, which read
    `t1 = x8;` (#507)."""
    body = _lift_485("""
        ldur x8, [x3, #7]
        mov x9, #0
        L0:
        ldur x10, [x3, #0x1f]
        cmp x9, x6
        b.ge L0X
        add x9, x9, #1
        mov x8, x10
        b L0
        L0X:
        ldur x11, [x3, #0x27]
        mov x9, #0
        LM:
        cmp x9, x5
        b.ge LMX
        add x9, x9, #1
        mov x11, x8
        b LM
        LMX:
        ldur x2, [x3, #0x2f]
        mov x7, #0
    """ + _LOOP_507.replace("mov x2, x4", "mov x2, x11") + """
        LJ:
        stur x4, [x3, #0x17]
        ret
        LA:
        mov x4, x2
        b LJ
        LB:
        mov x4, x2
        b LJ
    """)
    assert not re.search(r"\bx(2|8|11)\b", "\n".join(body)), body
    assert "t0 = x3.field_0x20;" in body and "t2 = t0;" in body, body
    assert "t4 = t2;" in body and body.count("t6 = t4;") == 2, body
    # Five loops take four such walks, and that many are made: no register of the
    # chain reads bare.
    regs, rows = ["x8", "x11", "x12", "x13", "x2"], []
    for j, r in enumerate(regs):
        rows += [f"ldur {r}, [x3, #{7 + 8 * j:#x}]", "mov x9, #0", f"L{j}:"]
        rows += ["ldur x10, [x3, #0x5f]"] * (j == 0)
        rows += ["cmp x9, x5", f"b.ge L{j}X", "add x9, x9, #1",
                 f"mov {r}, {regs[j - 1] if j else 'x10'}", f"b L{j}", f"L{j}X:"]
    body = _lift_485("\n".join(rows + ["stur x2, [x3, #0x67]", "ret"]))
    assert not re.search(r"\bx(2|8|11|12|13)\b", "\n".join(body)), body
    assert sum(ln.startswith("while") for ln in body) == 5, body


@_gotos_kept
def test_a_goto_out_of_a_later_loop_carries_what_an_earlier_one_dropped():
    """The first loop sets x11 by a `mov` and is left at its foot. A second loop
    leaves by a goto to a block the function also reaches past both loops, and
    that block stores x11. The second loop never wrote x11, so no loop the goto
    leaves had forgotten it, and the store read `x3.field_0x50 = x11;`, the x11
    from before the first loop. The mark the first loop left on the register
    says what it is, and the goto records the read from that (#507)."""
    body = _lift_485("""
        cbz x6, LS
        ldur x11, [x3, #7]
        mov x7, #0
        L0:
        ldur x4, [x3, #0xf]
        cmp x7, x5
        b.ge L0X
        add x7, x7, #1
        mov x11, x4
        b L0
        L0X:
        mov x7, #0
        L1:
        ldur x4, [x3, #0x17]
        cmp x7, x5
        b.ge L1X
        tbnz x4, #2, LS
        add x7, x7, #1
        b L1
        L1X:
        stur x7, [x3, #0x47]
        ret
        LS:
        stur x11, [x3, #0x4f]
        ret
    """)
    assert "var t0 = x3.field_0x8;" in body and "t0 = x3.field_0x10;" in body, body
    assert body[body.index("goto L_0x1048;") - 1] == "t3 = t0;", body
    assert body[body.index("L_0x1048:") - 1] == "t3 = x11;", body
    assert body[body.index("L_0x1048:") + 1] == "x3.field_0x50 = t3;", body


def test_a_goto_records_only_what_its_target_reads_of_the_loop_it_leaves():
    """The cost, counted and not timed. A goto out of an inner loop to a block of
    the outer one leaves the first and stays in the second. What it puts on record
    is for the loop it leaves, and of what its target reads. Recorded for the loop
    it stays in as well, or for a register the target does not read, a loop
    carried a name no line read and the step that takes such names away took it
    out again: the same body, one walk later (#507)."""
    import jadart.expr as expr
    rows = [("mov", "x9, #2"), ("mov", "x10, #3"), ("umulh", "x7, x6, x1"),
            ("cmp", "x10, #1"), ("b.eq", "#0x24"), ("sub", "x10, x10, #1"),
            ("tbz", "x10, #63, #0x8"), ("b", "#0x28"), ("ret", ""),
            ("stur", "x7, [x2, #95]"), ("sub", "x9, x9, #1"),
            ("tbz", "x9, #63, #0x4"), ("ret", "")]
    init, made = expr.Lifter.__init__, [0]

    def counted_init(self, *args, **kw):
        made[0] += 1
        return init(self, *args, **kw)
    expr.Lifter.__init__ = counted_init
    try:
        body = _lift_noted(rows, 0)
    finally:
        expr.Lifter.__init__ = init
    assert made[0] == 3, made[0]
    assert "x2.field_0x60 = x7;" in body, body


@_gotos_kept
def test_what_a_loop_names_for_a_label_is_asked_of_labels_and_once_a_block():
    """What a loop names for a label past it (#506) is asked where the function has a
    label at all, of labels only, and of each block of a nest once. N loops nested
    in each other and no goto: neither `_join_kill` nor `_block_joins` is asked.
    With one label, a jump out of the innermost loop to the last row, `_block_joins`
    is asked as often an instruction at 30 loops as at 120, where each loop asking
    its whole body made that 900 and 14,400 times (#332), and `_join_kill` as often
    at both sizes, where asked of every block a loop jumps to it was 265 and 1,075
    times. Counted, not timed."""
    from jadart import expr
    from jadart.expr import lift_function
    asked = {}

    def calls(frame, _event, _arg):
        code = frame.f_code
        if code.co_filename == expr.__file__:
            asked[code.co_name] = asked.get(code.co_name, 0) + 1

    def per_instruction(n, label):
        rows = [("add", "x2, x2, #1")] * n
        rows += [("cbz", f"x3, #{(3 * n + 1) * 4:#x}")] * label     # out of the nest
        for i in range(n):
            rows += [("cmp", "x2, x1"), ("b.lt", f"#{(n - 1 - i) * 4:#x}")]
        rows.append(("ret", ""))
        asked.clear()
        sys.settrace(calls)
        try:
            lift_function([(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)])
        finally:
            sys.settrace(None)
        return asked.get("_join_kill", 0), asked.get("_block_joins", 0) / len(rows)
    assert per_instruction(30, False) == (0, 0) == per_instruction(120, False)
    (few, small), (many, large) = per_instruction(30, True), per_instruction(120, True)
    assert 0 < small and large < 1.5 * small, (small, large)
    assert 0 < few == many, (few, many)       # of the label, not of every block


def test_a_loop_check_slow_path_after_a_throw_leaves_no_label_in_the_loop():
    """The slow path of a loop's stack check goes back into the loop. Laid out after
    the throw that ends the function, it put a label inside the loop and a goto to it
    after the body. Such a path prints nothing, in either order after the throw, and
    the throw reads the loop's name (#423)."""
    loop = ("mov x2, #0\nL:\nldr x16, [x26, #0x38]\ncmp x15, x16\nb.ls S2\nB2:\n"
            "add x2, x2, #1\ncmp x2, x1\nb.lt L\nmov x0, x2\nbl THROW\n")
    for paths in ("S:\nbl SOVF\nb B\nS2:\nbl SOVF\nb B2\n",
                  "S2:\nbl SOVF\nb B2\nS:\nbl SOVF\nb B\n"):
        got = _lift_485(_CHECK_423 + loop + paths)
        assert not any(ln.startswith(("L_0x", "goto ")) for ln in got), got
        assert got[0] == "var t0 = 0;" and got[-1] == "throw t0;", got


def test_a_loop_keeps_its_names_where_a_slow_path_after_a_ret_comes_back():
    """A slow path laid out after a `ret` never printed a label, so the names a loop
    holds at the row it comes back to were never dropped there. Where a framed or
    thread entry slow path, or a stub that leaks x17, keeps the loop from anchoring
    its names (#505), dropping them at every such row read the register from before
    the loop on every trip: `x1.field_0x4c` and `if (x5 >= x19) {`, where the CPU
    reads what the last trip left. Only a row that printed a label drops them (#423)."""
    frame = ("stp x29, x30, [x15, #-0x10]!\nmov x29, x15\nbl SOVF\nmov x15, x29\n"
             "ldp x29, x30, [x15], #0x10\n")
    thread = "ldr x30, [x26, #0x240]\nblr x30\n"
    check = "ldr x16, [x26, #0x48]\ncmp x15, x16\nb.ls SS\nBB:\n"
    arm = ("ldur x1, [x8, #0x4b]\ncbz x1, LT\nL1:\n" + check + "ldur x2, [x1, #0x4b]\n"
           "cbz x2, LX\nmov x1, x2\nb L1\nLX:\nmov x0, x1\nret\nSS:\n%sb BB\n"
           "LT:\nbl THROW\n")
    for slow in (frame, thread):
        got = _lift_485(arm % slow)
        assert got[2:6] == ["while (true) {", "if (t0.field_0x4c == 0) break;",
                            "t0 = t0.field_0x4c;", "}"], got
    count = ("mov x%d, #0\nmov x6, #0\ncbz x20, LT0\nL1:\n" + check + "cmp x%d, x19\n"
             "b.ge LX\nadd x6, x6, #3\nadd x%d, x%d, #1\nb L1\nLX:\nadd x0, x6, x%d\n"
             "ret\nSS:\n%sb BB\nLT0:\nbl THROW\n")
    got = _lift_485(count % (5, 5, 5, 5, 5, thread))
    assert got[3:8] == ["while (true) {", "if (t0 >= x19) break;", "t0 += 1;",
                        "t1 += 3;", "}"], got
    got = _lift_485(count % (17, 17, 17, 17, 17, "bl SOVF\n"))
    assert "t0 = x17_unknown + 1;" in got and "t1 += 3;" in got, got
    assert not any(re.search(r"\bx(17|6)\b", ln) for ln in got), got


#: An outer loop over x5 that stores x11 and, in its `if` arm, runs an inner loop over
#: x6 that writes x11 on every trip. `%s` is put in before the inner loop.
_NEST_504 = ("and x5, x5, #7\nand x6, x6, #7\nmov x7, #0\nL1:\ncmp x7, x5\nb.ge LX\n"
             "stur x11, [x3, #7]\n%smov x8, #0\nL2:\ncmp x8, x6\nb.ge L3\n"
             "add x11, x8, x2\nadd x8, x8, #1\nb L2\nL3:\nadd x7, x7, #1\nb L1\n"
             "LX:\nmov x0, #0\nret\nLZ:\nmov x0, #1\nret\n")


def _bare_504(got, *regs):
    """The lines of `got` that spell one of `regs` as itself."""
    return [ln for ln in got if any(re.search(r"\b%s\b" % r, ln) for r in regs)]


def test_an_outer_loop_reads_by_name_what_an_inner_loop_in_its_arm_wrote():
    """The outer loop carries x11, and its inner loop, in the outer loop's `if` arm,
    writes it on every trip. The join of an `if` whose other arm leaves the loop took
    the falling arm's registers and not its marks, what a loop wrote and its exit
    dropped (`State.opaque`). So the x11 the inner loop dropped was on no record past
    the `if`, the inner loop carried no name for it, and the outer loop's back edge
    copied it bare, `t0 = x11;`: from the second trip on the store read the x11 the
    function came in with. Now the inner loop carries it and the back edge reads that
    name, with the arm as the issue has it, the other arm returning, the loop in an
    arm nested in more, and a second or third loop round it (#504)."""
    issue = ("mov x5, #0\nL1:\ncmp x5, x3\nb.ge L2\nstur x11, [x8, #7]\nmov x6, #0\n"
             "L5:\ncmp x6, #2\nb.ge L6\nadd x11, x6, x2\nadd x6, x6, #1\nb L5\nL6:\n"
             "add x5, x5, #1\nb L1\nL2:\nmov x0, #0\nret\n")
    got = _lift_485(issue)
    assert got[:3] == ["var t2;", "var t0 = x11;", "var t1 = 0;"], got
    assert "t2 = t3 + x2;" in got and "t0 = t2;" in got, got
    assert _bare_504(got, "x11") == ["var t0 = x11;"], got
    returns = _NEST_504.replace("b.ge LX\n", "b.lt LB\nmov x0, #0\nret\nLB:\n")
    nested = _NEST_504 % ("ldur x4, [x3, #0xf]\ncbz x4, LZ\nldur x9, [x3, #0x17]\n"
                          "cbz x9, LQ\n")
    goto = _NEST_504 % "ldur x4, [x3, #0xf]\ncbz x4, LQ\n"
    for src in (_NEST_504 % "", returns % "", nested + "LQ:\nmov x0, #2\nret\n",
                goto.replace("LX:\n", "LX:\nstur x7, [x3, #0x1f]\nLQ:\n")):
        got = _lift_485(src)
        assert _bare_504(got, "x11") == ["var t0 = x11;"], got
        assert "t0 = t2;" in got, got
    # A load the inner loop moves in, and the store of a second inner loop that
    # reads what the first wrote.
    got = _lift_485(_NEST_504.replace("add x11, x8, x2\n", "mov x11, x4\n").replace(
        "L2:\n", "L2:\nldur x4, [x3, #0xf]\n") % "")
    assert _bare_504(got, "x11") == ["var t0 = x11;"] and "t0 = t2;" in got, got
    two = _NEST_504.replace("stur x11, [x3, #7]\n", "stur x11, [x3, #7]\n"
                            "stur x12, [x3, #0xf]\n").replace(
        "L3:\n", "L3:\nmov x9, #0\nL4:\ncmp x9, x6\nb.ge L5\neor x12, x9, x11\n"
        "add x9, x9, #1\nb L4\nL5:\n") % ""
    got = _lift_485(two)
    assert _bare_504(got, "x11", "x12") == ["var t0 = x11;", "var t1 = x12;"], got
    three = _NEST_504.replace("mov x8, #0\nL2:\n", "mov x9, #0\nL4:\ncmp x9, x6\n"
                              "b.ge L5\nstur x11, [x3, #0xf]\nmov x8, #0\nL2:\n").replace(
        "L3:\n", "L3:\nadd x9, x9, #1\nb L4\nL5:\n") % ""
    got = _lift_485(three)
    assert _bare_504(got, "x11") == ["var t0 = x11;"], got


def test_a_copy_made_in_an_outer_loops_arm_before_the_inner_loops_register_is_reset():
    """The arm copies the register the inner loop wrote, `mov x1, x11`, and sets it
    again, `mov x11, x4`. The register is known again and the copy still spells
    `x11`, which is what the second mark is for (`State.stale`). The join of the `if`
    kept neither mark, and the outer loop's back edge copied it as `t0 = x11;`, the
    x11 the function came in with. It is the inner loop's name now (#504)."""
    src = _NEST_504.replace("L3:\n", "L3:\nmov x1, x11\nmov x11, x4\n").replace(
        "stur x11, [x3, #7]", "stur x1, [x3, #7]") % ""
    got = _lift_485(src)
    assert "t0 = t3;" in got and "t1 = x4;" in got, got
    assert _bare_504(got, "x11") == ["var t1 = x11;"], got
    # With the other arm the one that falls, the same.
    got = _lift_485(src.replace("b.ge LX\n", "b.lt LB\nmov x0, #0\nret\nLB:\n"))
    assert "t0 = t3;" in got and _bare_504(got, "x11") == ["var t1 = x11;"], got


def test_a_later_loop_reads_by_name_what_a_goto_into_its_label_held_bare():
    """A goto out of the first loop and its other exit meet at a label, and the second
    loop after it copies x2, which the first loop set on its way out. The marks under
    a label are the ones the walk falls in with, and a goto's mark that x2 is what the
    loop left was seen nowhere, so the first loop carried no name for it and the
    second copied it bare, `t4 = x2;`: the x2 the function came in with, where the
    CPU has the field the first loop read. The way in that holds it bare puts it on
    record now, and the second loop reads the first loop's name (#504)."""
    src = ("and x12, x6, #3\nmov x2, #5\nmov x7, #0\nLh:\nldur x4, [x3, #0xf]\n"
           "cmp x7, x4\nb.ge Le1\nmov x2, x4\ncmp x7, x5\nb.ge Le0\nadd x7, x7, #1\n"
           "b Lh\nLe1:\nLj:\nstur x4, [x3, #0x47]\nmov x4, x2\nmov x13, #0\nLh9:\n"
           "cmp x13, x12\nb.ge Lx9\nadd x13, x13, #1\nmov x9, x2\nb Lh9\nLx9:\n"
           "stur x9, [x3, #0x4f]\nret\nLe0:\nmov x4, x7\nmov x4, x2\nb Lj\n")
    got = _lift_485(src)
    assert "var t0 = 5;" in got and "t6 = t3;" in got, got
    assert not _bare_504(got, "x2"), got


def test_a_joined_test_in_a_loop_prints_without_a_goto():
    """`if (i == 1 || i == n) count++;` in a counted loop: the two tests meet at the
    increment, and tier 3 printed the second way in as a goto into the arm of the first,
    `goto L_0x1020;` from its else, and a label inside the `if` (#425)."""
    got = [ln.strip() for ln in _lift_485(
        "mov x7, #0\nmov x8, #0\nL1:\ncmp x7, x5\nb.ge LE\ncmp x7, #1\nb.eq LC\n"
        "cmp x7, x6\nb.ne LN\nLC:\nadd x8, x8, #1\nLN:\nadd x7, x7, #1\nb L1\nLE:\n"
        "stur x8, [x3, #0xf]\nret\n")]
    assert not any(ln.startswith(("goto", "L_0x")) for ln in got), got
    assert "if (t0 == 1 || t0 == x6) {" in got, got


def test_a_loop_that_goes_back_while_either_test_holds_prints_one_condition():
    """`do { n--; count++; } while (n > 1 && n != m)`: the second test goes back to the
    first block, the loop's head, and both leave to one block. Tier 3 printed the two
    tests nested, with the rows of the loop's tail three times over, once in each way
    out and once on the way back; joined, they are one `if` that leaves (#425)."""
    got = [ln.strip() for ln in _lift_485(
        "mov x7, #0\nL1:\nadd x7, x7, #1\nsubs x5, x5, #1\nb.le LS\ncmp x5, x6\n"
        "b.ne L1\nLS:\nstur x7, [x3, #0xf]\nret\n")]
    # The way out copies only the count, which the block it leaves to stores (#504).
    assert got == ["var t0 = x5;", "var t1 = 0;", "while (true) {",
                   "if (t0 <= 1 || (t0 - 1) == x6) {", "t1 += 1;", "break;",
                   "}", "t0 -= 1;", "t1 += 1;", "}", "x3.field_0x10 = t1;",
                   "return x0;"], got


@_gotos_kept
def test_a_name_one_join_gives_a_loop_register_is_named_again_where_ways_meet():
    """A loop whose trip ends at a label two others lead to, each of which named x4,
    the loop's counter, on the ways into it. No block between writes x4, so the label
    keeps it, and the name it held was the first label's, declared on that way alone:
    dropped there, the back edge read the machine register, `t0 = x4 + 1`, and the loop
    never ended. It is named where the ways meet, as one they disagree about is (#425)."""
    got = [ln.strip() for ln in _lift_485(
        "mov x4, #0\nmov x8, #0\nLH:\ncmp x4, #6\nb.ge LX\ncbz x1, LT2\n"
        "tbnz x1, #1, T1\nLT2:\ntst x1, #255\nb.mi T0\ncbnz x2, T0\ncbnz x0, LX\n"
        "b.gt T0\ncmp x4, x3\nb.eq T0\ncmp x2, x3\nb.hs T1\nb T1\nT0:\n"
        "add x8, x8, #0x1\nb LL\nT1:\nadd x8, x8, #0x100\nLL:\nadd x4, x4, #1\n"
        "b LH\nLX:\nstur x8, [x20, #0x17]\nret\n")]
    back = [ln for ln in got if ln.startswith("t0 = ")]
    assert len(back) == 1 and re.fullmatch(r"t0 = t\d+ \+ 1;", back[0]), got


#: A loop that calls on each trip and carries x2 and x3 out of it, its initialisers
#: set at the top level of the body, and a value the call left read past its arm.
_CARRY_486 = """mov x2, x0
    mov x3, x1
    L1:
    cbz x3, L2
    ldr x4, [x3, #7]
    cbz x4, L3
    ldr x5, [x4, #0x17]
    cbz x5, L3
    bl CALL
    mov x2, x0
    ldr x3, [x4, #0xf]
    b L1
    L2:
    mov x0, x2
    bl CALL
    ret
    L3:
    bl THROW"""


def test_a_loop_initialiser_at_the_top_level_declares_its_name():
    """The names declared ahead are the ones the walk that ships reads out of scope
    (#486). The walk is made twice where a loop carries a register out, and the second
    numbers its temporaries anew, but took the first walk's set by name: `t2`, the
    value the call left that the first walk read past its arm, was declared ahead in
    the second, where `t2` is x3 as the loop starts. That printed `var t2;` at the top
    and `t2 = x1;` before the loop, where the line can declare it."""
    body = _lift_485(_CARRY_486)
    assert "var t2 = x1;" in body and "t2" not in _ahead_486(body), body
    want = re.fullmatch(r"(t\d+) = foo\(\.\.\.\);", [
        ln for ln in body if ln.endswith("= foo(...);")][0]).group(1)
    assert want in _ahead_486(body), body


def test_a_nested_loop_initialiser_declares_its_name():
    """The same in an inner loop (#486): its initialiser stands at the top level of
    the outer loop's arm, and the first walk's set, taken by name, declared it ahead
    as `var t3;` at the top of the body with `t3 = t1;` where `var t3 = t1;` does."""
    src = """mov x2, x0
    mov x3, x1
    L1:
    cbz x3, L2
    mov x6, x3
    L4:
    cbz x6, L5
    bl CALL
    mov x2, x0
    ldr x6, [x0, #0xf]
    b L4
    L5:
    ldr x3, [x2, #0x17]
    b L1
    L2:
    mov x0, x2
    ret"""
    body = _lift_485(src)
    assert "var t3 = t1;" in body and "t3" not in _ahead_486(body), body


#: #504: an inner loop leaves to a block after the `ret` that jumps back to the head of
#: the loop around it, a second back edge.
_BACK_504 = ("and x5, x5, #7\nand x6, x6, #7\nmov x7, #0\n%sL1:\ncmp x7, x5\nb.ge LX\n"
             "%sadd x7, x7, #1\nmov x8, #0\nL2:\ncmp x8, x6\nb.ge L3\n%scmp x8, #2\n"
             "b.eq Lo\nadd x8, x8, #1\nb L2\nL3:\n%sb L1\nLX:\n%smov x0, #0\nret\nLo:\n"
             "%sb L1\n")


def test_a_goto_back_to_a_loop_s_head_carries_on_from_where_it_left():
    """The goto back went to the label above the outer loop's names and ran them
    again from the values before the loop: the count started over at 0 and the store
    read the x11 from before it, and the printed body ran on forever in 18 of 40 entry
    states where an arm64 CPU returns. The way back through the label sets the names
    the loop's own start from, the count one up and the x11 the inner loop left, and
    the meet there counts the trip from the head to that back edge, which its own
    walk stops short of (#504)."""
    got = _lift_485(_BACK_504 % ("", "stur x11, [x3, #7]\n", "add x11, x8, x2\n",
                                 "mov x11, x7\n", "", "add x12, x8, #1\n"))
    at = got.index("L_0x100c:")
    assert got[at - 2:at + 3] == ["t0 = x11;", "t1 = 0;", "L_0x100c:", "var t2 = t0;",
                                  "var t3 = t1;"], got
    assert got[-4:] == ["L_0x104c:", "t0 = t4 + x2;", "t1 = t3 + 1;",
                        "goto L_0x100c;"], got


def test_a_way_back_to_a_loop_s_head_reads_no_name_the_loop_took_back():
    """The outer loop writes x11 only on the way back that a block past the `ret`
    takes, and reads it nowhere. Main printed nothing on that way and ran on forever
    in 18 of 40 entry states. Set there, `t0 = t4 + t2;` reads the outer loop's name
    for x11, which the walk took back to the value it came in with, as nothing in the
    loop it prints sets it, and no line set t2. An outer loop's name the state hands
    a block printed outside that loop is kept, as one of the innermost loop's is
    (#504)."""
    got = _lift_485(_BACK_504 % ("mov x11, #3\n", "", "", "", "stur x11, [x3, #0xf]\n",
                                 "add x11, x8, x11\n"))
    assert "var t2 = t0;" in got and "x3.field_0x10 = t2;" in got, got
    assert got[-4:] == ["L_0x1048:", "t0 = t4 + t2;", "t1 = t3 + 1;",
                        "goto L_0x1010;"], got


def test_a_goto_to_a_loop_s_head_from_a_loop_inside_it_carries_its_count_on():
    """The inner loop jumps straight to the outer loop's head and leaves to another
    block by more edges, so `structure` prints that jump as a goto inside the outer
    loop. The goto ran the outer loop's names again from their first values, the count
    from 0, and 23 of 40 entry states ran on forever. The meet at the head counts the
    trip to a back edge in a loop inside it, which may be a goto, and the goto sets
    the names the outer loop's own start from (#504)."""
    got = _lift_485("and x5, x5, #7\nand x6, x6, #7\nmov x7, #0\nmov x10, #1\nL1:\n"
                    "cmp x7, x5\nb.ge LX\nadd x7, x7, #1\nmov x8, #0\nL2:\ncmp x8, x6\n"
                    "b.ge L3\nadd x10, x10, x8\ncmp x10, #30\nb.gt L3\nadd x8, x8, #1\n"
                    "cmp x8, #2\nb.eq L1\nb L2\nL3:\nadd x10, x10, #5\nb L1\nLX:\n"
                    "stur x10, [x3, #0xf]\nstur x7, [x3, #0x17]\nmov x0, #0\nret\n")
    at = got.index("goto L_0x1010;")
    assert got[at - 2:at] == ["t1 = t3 + 1;", "t0 = t4;"], got
    at = got.index("L_0x1010:")
    assert got[at - 2:at + 3] == ["t0 = 1;", "t1 = 0;", "L_0x1010:", "var t2 = t0;",
                                  "var t3 = t1;"], got


def test_a_register_the_ways_into_a_loop_s_head_disagree_on_keeps_its_name():
    """x11 is set on one way into the outer loop and not on the other, and the way back
    a block past the `ret` takes leaves it as it is. That goto handed on the bare value
    the first walk had left at the head, and the count of the walks to make took the
    name for lost on that edge and walked on without it: the stores read the bare x11
    where the CPU has the 3. Main disagreed in 14 of 40 entry states and ran on forever
    in 23. The bare value the first walk leaves at the head is tagged with its label,
    as at any other goto join (#504)."""
    got = _lift_485("and x5, x5, #7\nand x6, x6, #7\n"
                    "mov x7, #0\ncbz x6, L1\nmov x11, #3\n"
                    "L1:\ncmp x7, x5\nb.ge LX\nstur x11, [x3, #7]\nadd x7, x7, #1\n"
                    "mov x8, #0\nL2:\ncmp x8, x6\nb.ge L1\nadd x8, x8, #1\ncmp x8, #2\n"
                    "b.eq Lo\nb L2\nLX:\nstur x11, [x3, #0xf]\nmov x0, #0\nret\nLo:\n"
                    "add x12, x8, #1\nb L1\n")
    at = got.index("L_0x1014:")
    assert got[at - 2:at + 2] == ["t1 = t0;", "t2 = 0;", "L_0x1014:", "var t3 = t2;"], got
    assert "x3.field_0x8 = t1;" in got and "x3.field_0x10 = t1;" in got, got


def test_a_loop_a_goto_reaches_anchors_its_names_at_its_head():
    """The second loop's head is a goto target, and its stack check's slow path, laid
    out past the throw, comes back to the row after the check, where the names are
    asked again. Main read the registers under the label and disagreed with an arm64
    CPU in 23 of 40 entry states and ran on forever in 17. The names were anchored at
    the block before the loop, which the goto passes by and so does not dominate that
    row: they were dropped there and the loop read x13 bare. Every way in runs their
    lines below the label, so they are anchored at the head (#504)."""
    got = _lift_485(_checks_485(
        "cbz x20, LT0\nand x6, x6, #7\nmov x7, #0\nLh:\nldur x4, [x3, #0xf]\n"
        "and x4, x4, #7\ncmp x7, x4\nb.ge Le1\nadd x2, x4, x7\ncmp x7, x5\nb.ge Le0\n"
        "add x7, x7, #1\nb Lh\nLe0:\nmov x13, #1\nb Lh9\nLe1:\nmov x2, x6\nmov x13, #0\n"
        "Lh9:\nadd x13, x13, #0\nCHECK\ncmp x13, x6\nb.ge Lx9\nadd x13, x13, #1\n"
        "mov x9, x2\nb Lh9\nLx9:\nstur x9, [x3, #0x4f]\nstur x2, [x3, #0x57]\nret\n"
        "LT0:\nbl THROW\n"))
    at = got.index("L_0x1040:")
    assert got[at - 2:at + 3] == ["t2 = 1;", "t3 = t0;", "L_0x1040:", "var t4 = t2;",
                                  "var t5 = x9;"], got
    assert "if (t4 >= (x6 & 7)) break;" in got, got
    assert not any(re.search(r"\bx13\b", ln) for ln in got), got


def test_a_loop_with_a_continue_and_a_goto_back_names_its_head():
    """The loop goes back to its head by a `continue` as well as at its foot, and a
    block past the `ret` jumps back there too. The `continue` is the loop's own back
    edge and comes round below the label, so it sets none of the label's names; left
    off the record, it counted among the ways in that must, and the label went
    unnamed. Main ran on forever in 9 of 40 entry states (#504)."""
    got = _lift_485(
        "cbz x20, LT0\nand x5, x5, #7\nand x6, x6, #7\nmov x7, #0\nmov x10, #1\nL1:\n"
        "cmp x7, x5\nb.ge LX\nadd x7, x7, #1\ntbz x6, #0, Lm\ncmp x7, x19\nb.hs LT1\n"
        "cmp x10, #20\nb.gt Lm\nadd x10, x10, #4\nb L1\nLm:\nadd x10, x10, x7\n"
        "mov x8, #0\nL2:\ncmp x8, x6\nb.ge L1\nadd x8, x8, #1\ncmp x8, #3\nb.eq Lo\n"
        "b L2\nLX:\nstur x10, [x3, #0xf]\nstur x7, [x3, #0x17]\nmov x0, #0\nret\nLo:\n"
        "lsl x10, x10, #1\nb L1\nLT0:\nbl THROW\nLT1:\nbl THROW\n")
    at = got.index("L_0x1014:")
    assert got[at - 2:at + 3] == ["t0 = 1;", "t1 = 0;", "L_0x1014:", "var t2 = t0;",
                                  "var t3 = t1;"], got
    assert "continue;" in got, got
    assert got[-3:] == ["t0 = t4 + t5 << 1;", "t1 = t5;", "goto L_0x1014;"], got


def test_a_loop_on_a_way_back_carries_out_what_the_head_reads():
    """The way back to the outer loop's head goes through a block past the `ret` with
    a loop of its own, which writes x0 on every trip and reads it on none, so it
    carried no name for it: the goto back handed x0 on lost, the head's join had no
    value for it on that way, and its label kept the 5 the first way in set, which an
    arm64 CPU contradicts in 18 of 40 entry states. Main ran on forever in 23. A
    register a loop dropped that a loop head's join reads is recorded as at any goto
    join, against the meet the head's label makes, and the loop carries it out
    (#504)."""
    got = _lift_485("and x5, x5, #7\nand x6, x6, #7\nmov x0, #5\nmov x7, #0\nL1:\n"
                    "cmp x7, x5\nb.ge LX\nstur x0, [x3, #7]\nadd x7, x7, #1\n"
                    "mov x8, #0\nL2:\ncmp x8, x6\nb.ge L1\nadd x8, x8, #1\ncmp x8, #2\n"
                    "b.eq Lo\nb L2\nLX:\nmov x0, #0\nret\nLo:\nmov x9, #0\nLs:\n"
                    "cmp x9, #2\nb.ge Lsx\nldur x0, [x3, #0x1f]\nadd x0, x0, x9\n"
                    "add x9, x9, #1\nb Ls\nLsx:\nb L1\n")
    at = got.index("L_0x1010:")
    assert got[at - 2:at + 2] == ["t0 = 5;", "t1 = 0;", "L_0x1010:", "var t2 = t0;"], got
    assert "x3.field_0x8 = t2;" in got and "t5 = x3.field_0x20 + t6;" in got, got
    assert got[-3:] == ["t0 = t5;", "t1 = t3 + 1;", "goto L_0x1010;"], got


@_gotos_kept
def test_a_join_on_a_way_back_to_a_loop_s_head_names_the_count():
    """The way back to the loop's head runs through joins printed past the body, and
    the first of them held the count in x19 by a name one way in had made. The join
    dropped it to bare, the goto handed the head nothing to name it by, and the head
    kept the count's first value: the printed body ran on forever in 27 of 40 entry
    states where an arm64 CPU returns, as on main. At a join on a way back to the head
    of a loop a goto reaches, a register that loop carries is named on every way in,
    as one the loop around the join carries is (#425, #504). The store keeps the two
    tests at L16 apart, which no fold may step inside a condition (#592)."""
    got = _lift_485("and x19, x6, #3\nL1:\ncbz x19, LX\nsub x19, x19, #1\n"
                    "add x5, x5, x6\nL9:\ncbnz x5, L15\nmov x0, x5\nret\nL15:\n"
                    "cmp x6, #2\nb.ge L16\nb L11\nL16:\ncbz x6, L17\nstur x3, [x20, #7]\n"
                    "cbz x5, L18\nL17:\nadd x4, x6, #2\nL18:\nb L3\nL11:\ncbz x25, L10\n"
                    "b L9\nL10:\nL3:\nb L1\nLX:\nstur x5, [x20, #0xf]\n"
                    "stur x4, [x20, #0x17]\nmov x0, #0\nret\n")
    at = got.index("L_0x1004:")
    assert got[at - 3:at + 4] == ["t0 = x6 & 3;", "t1 = x4;", "t2 = x5;", "L_0x1004:",
                                  "var t3 = t0;", "var t4 = t1;", "var t5 = t2;"], got
    at = got.index("L_0x1044:")
    assert got[at - 3:at + 5] == ["t6 = t11;", "t7 = t12;", "t8 = t13;", "L_0x1044:",
                                  "t0 = t6;", "t1 = t7;", "t2 = t8;",
                                  "goto L_0x1004;"], got
    assert "t11 = t3 - 1;" in got and "t9 = t3 - 1;" in got, got


def test_a_way_into_a_loop_s_head_names_a_parameter_by_its_name():
    """The way the walk falls in by sets the head's name for x11, which holds the
    parameter a1, and printed `t0 = x11;` where the loop's own names, and main's
    `var t0 = a1;` under the same label, read the parameter's name. An entry register
    no way wrote reads as its entry name into a loop's head too (#255, #504)."""
    from jadart.expr import lift_function
    rows = _rows_485(_BACK_504 % ("", "stur x11, [x3, #7]\n", "add x11, x8, x2\n",
                                  "mov x11, x7\n", "", "add x12, x8, #1\n"))
    got = [ln.strip() for ln in lift_function(
        [(0x1000 + 4 * i, *r, *("",) * (3 - len(r))) for i, r in enumerate(rows)],
        receiver={"x11": "a1"})]
    at = got.index("L_0x100c:")
    assert got[at - 2:at + 2] == ["t0 = a1;", "t1 = 0;", "L_0x100c:", "var t2 = t0;"], got
    assert got[-3:] == ["t0 = t4 + x2;", "t1 = t3 + 1;", "goto L_0x100c;"], got


def test_a_name_no_line_reads_at_the_head_prints_no_bare_copy_into_it():
    """The loop carries x8 for the one exit whose target reads it, and the `if` in it
    drops x8 to bare: the name started from `var t1 = x8;` and the back edge copied
    `t1 = x8;`, the bare register, a value the function never had at either place, as
    labplus `0x482ffc` printed. Neither is read: the loop writes x8 before any line at
    its head reads it. The name has no value on the way in and none at the foot, and
    is set at the exit alone (#504)."""
    got = _lift_485("and x5, x5, #7\nmov x7, #0\nL1:\ncmp x7, x5\nb.ge LX\n"
                    "add x8, x7, #1\ncmp x8, #5\nb.eq Lout\ntbz x7, #0, La\n"
                    "add x8, x7, #3\nb Lb\nLa:\nadd x8, x7, #5\nLb:\nadd x7, x7, #1\n"
                    "b L1\nLout:\nstur x8, [x3, #0xf]\nLX:\nmov x0, #0\nret\n")
    at = got.index("while (true) {")
    assert got[at - 1] == "var t1;" and got.count("t1 = t0 + 1;") == 1, got
    assert got[got.index("t1 = t0 + 1;") + 1] == "break;", got
    assert not any(re.search(r"\bx8\b", ln) for ln in got), got


@_gotos_kept
def test_a_continue_copies_no_name_the_loop_head_never_reads():
    """The loop writes x8 first on every trip and carries it for the `break` whose
    block stores it. An arm that goes back to the head by a `continue` copied its own
    x8 into the name, `t2 = t5;`, and the name started from `var t2 = x8;` and was
    copied `t2 = x8;` at the foot, both bare: none is read, as the head writes x8 before
    any line reads it (#504)."""
    got = _lift_485("cbz x20, LT0\nmov x7, #0\nmov x10, #1\nL1:\nadd x8, x7, #1\n"
                    "cmp x7, x5\nb.ge Lout\nadd x7, x7, #1\ntbz x6, #0, Lm\n"
                    "cmp x7, x19\nb.hs LT1\ncmp x10, #20\nb.gt Lm\nadd x10, x10, #4\n"
                    "add x8, x7, #9\nb L1\nLm:\nadd x10, x10, x7\nb L1\nLout:\n"
                    "stur x8, [x3, #0xf]\nstur x10, [x3, #0x17]\nret\nLT0:\nbl THROW\n"
                    "LT1:\nbl THROW\n")
    at = got.index("continue;")
    assert got[at - 2:at] == ["t0 += 4;", "t1 += 1;"], got
    assert "var t2;" in got and got.count("t2 = t1 + 1;") == 1, got
    assert not any(re.search(r"\bx8\b", ln) for ln in got), got


_LOOP_417 = "%s\nL:\ncmp w5, #0x20\nb.eq E\n%s\nb L\nE:\nmov x0, x5\nret\n"


def test_a_loop_carried_name_written_as_a_w_register_compares_with_no_conversion():
    """A name a loop carries, entered under 2**32 and written only through w5, which
    zero-extends, is under 2**32 at each test: `t0 == 0x20`, as clean 0xc480 tests its
    `t11` (#417)."""
    got = _lift_485(_LOOP_417 % ("and x5, x2, #0xffffffe0", "sub w5, w5, #0x20"))
    assert got == ["var t0 = x2 & 0xffffffe0;", "while (true) {",
                   "if (t0 == 0x20) break;", "t0 = (t0 - 32).toUnsigned(32);", "}",
                   "return t0;"], got


def test_guard_a_loop_carried_name_written_whole_or_entered_wide_keeps_conversion():
    """...but not one the loop writes through x5, which may carry above 2**32, or one
    it enters with a whole register (#417)."""
    got = _lift_485(_LOOP_417 % ("and x5, x2, #0xffffffe0", "sub x5, x5, #0x20"))
    assert got[2] == "if (t0.toUnsigned(32) == 0x20) break;", got
    got = _lift_485(_LOOP_417 % ("mov x5, x2", "sub w5, w5, #0x20"))
    assert got[2] == "if (t0.toUnsigned(32) == 0x20) break;", got


def test_tests_out_of_a_loop_join_over_an_argument_register_and_fp_compares():
    """The rows of the issue: two tests leave a loop to one place, and the second writes
    x0 first. No row past the loop reads x0, and the condition split into `if (t0 < 5) {
    if ((t0 + t0) >= x4) break; } else { break; }` all the same, where x9 for x0 printed
    one. A second test that is an `fcmp` split the same way (#592)."""
    loop = ("L1:\ncmp x3, #5\nb.ge L2\n%s\nb.ge L2\nadd x3, x3, #1\nb L1\nL2:\n"
            "mov x0, x3\nret\n")
    for rows, second in (("add x0, x3, x3\ncmp x0, x4", "(t0 + t0) >= x4"),
                         ("add x9, x3, x3\ncmp x9, x4", "(t0 + t0) >= x4"),
                         ("fcmp d0, d1", "d0 >= d1")):
        got = _lift_485(loop % rows)
        assert got == ["var t0 = x3;", "while (true) {",
                       f"if (t0 >= 5 || {second}) break;", "t0 += 1;", "}",
                       "return t0;"], got


@_gotos_kept
def test_a_loop_left_by_a_joined_test_names_what_it_carries_at_the_label_after():
    """A loop that ends where `x24 == 0`, or where x1, the value it carries round, is not
    zero, and a goto out of an inner loop to the same label, which returns x1. The two
    tests join, `t2 != 0 && t0 == 0`, and its else is the `break`. The break recorded
    only the last test as the block it leaves, so the label was short a way in, gave x1
    no phi, and printed `return x1;`: the value the caller passed, where the machine
    returns the one the loop carries. Each test the else is taken from is a way in, and
    both ways name it (#425). A load the second test carries, or none, alike."""
    loop = ("ldur x1, [x20, #0x27]\nLH:\ncbz x24, LX\n{}cbnz x1, LX\nLI:\n"
            "cbnz x2, LB\nbl CALL\ncbnz x0, LX\nb LI\nLB:\nb LH\nLX:\nmov x0, x1\nret\n")
    for rows in ("sub x24, x24, #1\n", ""):
        got = _lift_485(loop.format(rows))
        assert got[-1] != "return x1;", got
        name = got[-1][len("return "):-1]
        assert f"{name} = t0;" in got, got
        # The second value, or the name the inner loop carries it round under: after
        # it the outer one reads that, where it read the x1 it came in with (#574).
        sets = [ln[len(name) + 3:-1] for ln in got if ln.startswith(f"{name} = ")]
        assert any(".$2" in v or any(ln.startswith(f"{v} = ") and ".$2" in ln
                                     for ln in got) for v in sets), got


# ── field layout: the offset -> name map the snapshot still carries ───────────────


def test_a_goto_out_of_a_loop_reads_what_the_loop_left_in_the_register():
    # x2 is set from x3 at the top of each trip of the outer loop and may be set again in
    # the inner one. The way out of both reads it, and nothing in either loop does, so
    # neither carried it: the inner loop's `if` started its name from the bare register,
    # `t1 = x2;`, the x2 the function came in with (#425).
    got = _lift_485("""
        LA:
        mov x2, x3
        LB:
        cbnz x23, LC
        add x2, x0, x3
        cbz x24, LA
        LC:
        cbz x19, LR
        b LB
        LR:
        stur x2, [x20, #7]
    """ + "\n".join(f"stur x3, [x20, #{15 + 8 * k}]" for k in range(8)) + """
        mov x0, x2
        ret
    """)
    text = "\n".join(got)
    assert "x2;" not in text.replace("x20", ""), got
    # Nothing breaks out of the outer loop, so the lines after it are the goto's target
    # and read what the goto left, the name the `if` set. Read as fallen into, they had
    # the name of the outer loop, which no line sets.
    name = re.search(r"x20\.field_0x8 = (t\d+);", text).group(1)
    carried = re.search(r"var (t\d+) = x3;", text).group(1)
    assert f"return {name};" in got and f"{name} = x0 + x3;" in got, got
    assert f"{name} = {carried};" in got, got
    # So too a way out that throws, printed in the loop with no goto.
    body = _lift_noted([
        ("mov", "x2, x3"), ("cbnz", "x23, #0x1010"), ("add", "x2, x0, x3"),
        ("cbz", "x24, #0x1000"), ("cbz", "x19, #0x1018"), ("b", "#0x1004"),
        ("lsl", "x0, x2, #6"), ("bl", "#0x9000", _THROW_424)])
    assert "var t0 = x3;" in body and "t1 = t0;" in body, body
    assert {ln for ln in body if "throw" in ln} == {"throw t1 << 6;"}, body


def test_guard_a_register_a_loop_lost_stays_lost_where_one_way_reloads_it():
    """The loop loads x1, and past it one branch reads the argument back from its slot.
    What the loop left is lost past it, spelled `x1` like the argument, and the join of
    the two is the lost one: taken for the argument, `t1 = x1;` stood for both and the
    field the loop loads was printed nowhere."""
    got = _lift_485("""
        stp x29, x30, [x15, #-16]!
        mov x29, x15
        sub x15, x15, #16
        stur x1, [x29, #-8]
        tbz w2, #0, LA
        mov x1, #6
        b LB
        LA:
        and x4, x3, #3
        LL:
        ldur x1, [x20, #7]
        cbz x4, LX
        sub x4, x4, #1
        b LL
        LX:
        tbz w3, #4, LB
        ldur x1, [x29, #-8]
        LB:
        mov x0, x1
        mov x15, x29
        ldp x29, x30, [x15], #16
        ret
    """)
    at = got.index("t0 = x20.field_0x8;")
    assert got[at:] == ["t0 = x20.field_0x8;", "break;", "}", "t1 -= 1;", "}",
                        "var t2 = t0;", "if ((x3 >> 4) & 1 != 0) {", "t2 = x1;", "}",
                        "t3 = t2;", "}", "return t3;"], got


def test_a_register_tagged_after_a_loop_that_set_it_is_carried_out():
    """x2 is loaded in the loop and turned into a Smi after it. The tagged value reads the
    x2 the loop left, and was taken for a fresh one, so the loop never wrote it out: the
    `return` read the x2 the function came in with."""
    got = _lift_485("""
        LH:
        ldur x2, [x20, #23]
        cbz x6, LH
        sbfiz x2, x2, #1, #0x1f
        cbz x6, LJ
        LJ:
        add x0, x2, #1
        ret
        """)
    assert "t0 = x20.field_0x18;" in got, got
    assert got[-1] == "return (t0.toSigned(31) << 1) + 1;", got


def test_a_register_tagged_in_a_loop_leaves_it_tagged():
    """A raw `umulh` writes x2 in the loop and the next row makes it a Smi. At the way out
    it read as x2, which the raw line shows, and nothing said the shift: `x2 + 1`. Below,
    x3 is tagged on each trip and a way out puts x2, its value from before, back: that x2
    was lost at the loop's head, and the `return` read it as the function came in."""
    got = _lift_485("""
        LH:
        umulh x2, x0, x6
        sbfiz x2, x2, #1, #0x1f
        add x10, x10, #1
        tbz x10, #1, LH
        add x0, x2, #1
        ret
        """)
    assert "t1 = x2.toSigned(31) << 1;" in got and got[-1] == "return t1 + 1;", got
    got = _lift_485("""
        LH:
        mov x2, x3
        sbfiz x3, x2, #1, #0x1f
        cbz x6, LJ
        mov x1, #8
        tbnz x7, #2, LJ
        cmp x10, #2
        b.lt LH
        mov x3, x2
        sbfiz x2, x3, #1, #0x1f
        LJ:
        ldur x2, [x20, #23]
        stur x2, [x20, #31]
        stur x2, [x20, #39]
        stur x2, [x20, #47]
        stur x2, [x20, #55]
        stur x2, [x20, #63]
        stur x2, [x20, #71]
        add x0, x3, #1
        ret
        """)
    assert "t0 = t1;" in got and "t2 = t0;" in got, got
    assert not any(ln.endswith("= x2;") for ln in got), got


def test_a_copied_return_in_the_body_of_a_proven_entry_stays_in_that_body():
    """The sets of blocks tier 3 keeps beside the graph name the copies and not the
    block they took the place of: a monomorphic entry's body held the block's address
    after it was gone, and the lift raised a KeyError (#425)."""
    from jadart import expr
    seen = []
    real = expr._tier3_graph

    def spy(*args, **kw):
        g = real(*args, **kw)
        if g is not None:
            seen.append(g)
        return g
    from unittest import mock
    with mock.patch.object(expr, "_tier3_graph", spy):
        test_loop_exits_and_goto_joins_answer_what_the_walks_over_ancestors_did()
    copied = [g for g in seen if max(g.blocks) >= expr._COPY_AT]
    assert copied and any(g.second for g in copied)
    for g in copied:
        assert g.second <= g.blocks.keys() and g.trapped <= g.blocks.keys()
        for b in g.second:
            assert all(t in g.second for t in g.blocks[b].succ if t >= expr._COPY_AT)


def test_a_label_past_a_loop_is_left_the_ways_that_break_out_of_it():
    """Four ways lead to the return: two are tests in a loop, one is the test past it,
    and one is a `break` of the loop after that, which the goto printed there stands
    for. That goto was not taken for a way that could be copied, and as the one way left
    it was read off the state past the loop, which had no name for x5: `return x5;` for
    the field the loop loads (#425)."""
    got = _lift_485("""
        L4:
        sub x25, x25, #1
        cbz x25, L6
        and x24, x1, #3
        L7:
        cbz x24, LR
        sub x24, x24, #1
        ldur x5, [x6, #23]
        b L7
        L6:
        cbz x4, LR
        cbz x19, L10
        b L6
        L10:
        cbz x19, L13
        cbz x25, LR
        b L10
        L13:
        b L4
        LR:
        mov x0, x5
        ret
        """)
    load = [m.group(1) for ln in got
            if (m := re.fullmatch(r"(t\d+) = x6.field_0x18;", ln))]
    assert load and f"return {load[0]};" in got and got.count("return x5;") == 2, got


def test_what_follows_a_loop_nothing_leaves_reads_nothing_from_it():
    """The loop has no break, and the goto after it, which never ran, went with the copy
    of the return it named. The walk takes the rows after a loop for reached by it, so
    the test at LK read x1 as the loop left it, a value with no name, and printed
    `if (? == 0)` where every way there holds the x1 the function came in with (#425)."""
    got = _lift_485("""
        tbz w0, #3, LK
        cbz x1, LR
        cbz x6, LA
        LK:
        cbnz x1, LA
        eor x0, x1, x0
        LA:
        nop
        LO:
        nop
        LI:
        cbnz x0, LC
        tbz w6, #5, LF
        add x1, x25, #1
        LC:
        cbnz x5, LX
        cbz x6, LF
        cbz x2, LN
        ret
        LN:
        b LI
        LF:
        b LO
        nop
        LX:
        nop
        LR:
        ret
        """)
    assert "if (x1 == 0) {" in got and not [ln for ln in got if "?" in ln], got


def test_a_return_out_of_a_loop_moves_to_the_goto_where_it_is_short():
    """Eight rows move to the one goto that leads to them and nine stay under their label,
    as with a tail two branches share (#425)."""
    for rows, moved in ((8, True), (9, False)):
        tail = "stur x4, [x3, #0x27]\n" * (rows - 1) + "ret\n"
        got = _lift_485("LH:\ncbz x22, LT\nldur x22, [x22, #7]\ncbnz x23, LH\n"
                        "stur x19, [x20, #0x67]\nret\nLT:\n" + tail)
        assert _no_gotos_425(got) is moved, (rows, got)


def test_a_jump_out_of_a_loop_moves_with_where_it_goes():
    """A range decoded in part jumps to a row past the part, which prints as an address
    and not as another function. So it does where the block moves to the goto out of the
    loop (#425)."""
    from jadart import expr
    rows = _rows_noted_425("""
        L1:
        cbz x1, LA
        cbz x2, LT
        sub x1, x1, #1
        b L1
        LA:
        stur x5, [x9, #7]
        ret
        LT:
        mov x0, x4
        b #0x1800
        """)
    for end, kind in ((0x2000, "cut"), (None, "exit")):
        g = expr.tier3_graph(rows, cut_end=end)
        assert f"[('again', {0x1018}), ('{kind}', {0x1800})]" in str(g.stmts), g.stmts


def test_a_loop_that_saves_a_value_round_an_allocation_reads_the_one_it_came_in_with():
    """d3 is loaded in one loop and boxed in the next, which saves it round the stub and
    so never changes it. With nothing to carry the second loop read the register, and the
    first, which had dropped it, was not asked to carry it out: `d3` for the field."""
    got = _lift_485("""
        L1:
        ldur d3, [x1, #7]
        cbz x3, L2
        sub x3, x3, #1
        b L1
        L2:
        cbz x4, LS
        LB:
        stur d3, [x2, #7]
        sub x4, x4, #1
        cbnz x5, L2
        ret
        LS:
        str q3, [x15, #-0x10]!
        bl DBL
        ldr q3, [x15], #0x10
        b LB
        """)
    n = next(ln.split()[0] for ln in got if ln.endswith(" = x1.field_0x8;"))
    assert any(ln.endswith(f".field_0x8 = {n};") for ln in got), got
    assert not any("d3" in ln for ln in got), got
    got = _lift_485("""
        L1:
        ldur x7, [x1, #7]
        cbz x3, L2
        sub x3, x3, #1
        b L1
        L2:
        cbz x4, LS
        ret
        LS:
        str x7, [x15, #-8]!
        bl DBL
        ldr x7, [x15], #8
        stur x7, [x0, #7]
        ret
        """)
    n = next(ln.split()[-3] for ln in got if ln.endswith(" = x1.field_0x8;"))
    assert any(ln.endswith(f".field_0x8 = {n};") for ln in got), got


def test_a_call_result_made_in_a_loop_is_carried_out_of_it():
    """A loop that calls out leaves the last call's result in x0, and a `return` after
    it printed `return x0;`, the value the function came in with: the body named the
    result inside the loop and dropped it. A register the loop's own rows write is
    marked as lost at the exit and carried on the next walk where the code after reads
    it; a call's clobbers were left out of that mark (#208), and its result with them.
    The result is the loop's own value now, carried out from the head, the latch, an
    arm, the last of two calls and a break, and set before a loop whose trip count is
    an argument to the x0 the function came in with (#574)."""
    got = _lift_485(_LOOP_574 + "ret\n")
    assert got == ["var t2;", "var t0 = x0;", "var t1 = 3;", "while (true) {",
                   "if (t1 != 0) {", "t2 = foo(...);", "} else {", "break;", "}",
                   "t0 = t2;", "t1 -= 1;", "}", "return t0;"], got
    # At the latch: the loop runs once at least, so the name needs no value before it.
    got = _lift_485("mov x19, #3\nL1:\nsub x19, x19, #1\nbl CALL\ncbnz x19, L1\nret\n")
    assert got[0] == "var t0;" and "t0 = t2;" in got and got[-1] == "return t0;", got
    # In one arm of an `if` in the loop, which the other arm leaves as it came.
    got = _lift_485("mov x19, #3\nL1:\ncbz x19, L2\nsub x19, x19, #1\n"
                    "tbz x19, #0, L1\nbl CALL\nb L1\nL2:\nret\n")
    assert "t3 = t2;" in got and "t0 = t3;" in got and got[-1] == "return t0;", got
    # Two calls: the second one's result is the one the loop leaves.
    got = _lift_485("mov x19, #3\nL1:\ncbz x19, L2\nsub x19, x19, #1\nbl CALL\n"
                    "mov x23, x0\nbl CALL\nb L1\nL2:\nret\n")
    assert "var t2 = foo(...);" in got and "t3 = foo(...);" in got, got
    assert "t0 = t3;" in got and got[-1] == "return t0;", got
    # A trip count handed in: no trip leaves the x0 the function came in with.
    got = _lift_485(_LOOP_574.replace("mov x19, #3", "mov x19, x2") + "ret\n")
    assert got[1:3] == ["var t0 = x0;", "var t1 = x2;"], got
    assert "t0 = t2;" in got and got[-1] == "return t0;", got
    # A break right after the call writes the name back on its way out.
    got = _lift_485("mov x19, x2\nL1:\ncbz x19, L2\nsub x19, x19, #1\nbl CALL\n"
                    "tbnz x0, #0, L2\nb L1\nL2:\nret\n")
    at = got.index("if (t2 & 1 != 0) {")
    assert got[at + 1:at + 3] == ["t0 = t2;", "break;"], got
    assert got[-1] == "return t0;", got


def test_a_call_result_carried_out_of_a_loop_is_what_the_code_after_reads():
    """The result a loop of calls leaves in x0 read after it by a store, a compare and
    the next call's argument read the x0 the function came in with: `x20.field_0x18 =
    x0;`, `if (x0 <= 0x40)` and `foo(x0)`. They read the name the loop carries out
    (#574)."""
    got = _lift_485(_LOOP_574 + "stur x0, [x20, #23]\nret\n")
    assert got[-2:] == ["x20.field_0x18 = t0;", "return t0;"], got
    got = _lift_485(_LOOP_574 + "cmp x0, #0x40\nb.gt L3\nstur x19, [x20, #7]\nL3:\nret\n")
    assert "if (t0 <= 0x40) {" in got and got[-1] == "return t0;", got
    got = _lift_485(_LOOP_574 + "str x0, [x15, #-8]!\nbl CALL\nadd x15, x15, #8\nret\n")
    assert got[-1] == "return foo(t0);" and "t0 = t2;" in got, got


def test_a_register_a_call_in_a_loop_spoils():
    """`mov x3, x19`, a loop that calls, and `mov x0, x3` after it printed `return x3;`:
    the x3 the function came in with, dead since the first row. The CPU returns x19 where
    the loop runs no trip, and what the call left where it runs one (#743). The loop
    carries the register, as it does one its own rows write."""
    loop = "O:\ncbz x23, E\nsub x23, x23, #1\nbl #0x900\nb O\nE:\n"
    got = _lift_485("mov x3, x19\n" + loop + "mov x0, x3\nret\n")
    assert "var t1 = x19;" in got and "t1 = x3_unknown;" in got, got
    assert got[-1] == "return t1;", got
    # The entry's own value has a name of its own as well: it does not outlive a call.
    got = _lift_485(loop + "mov x0, x3\nret\n")
    assert "var t1 = x3;" in got and got[-1] == "return t1;", got
    # A double, a base, a branch.
    got = _lift_485("fmov d1, d2\n" + loop + "fmov d0, d1\nret\n")
    assert "var t0 = d2;" in got and "t0 = d1_unknown;" in got, got
    assert got[-1] == "return t0;", got
    got = _lift_485("mov x3, x19\n" + loop + "str x20, [x3, #7]\nret\n")
    assert any(re.fullmatch(r"t\d+\.field_0x8 = x20;", ln) for ln in got), got
    got = _lift_485("mov x3, x19\n" + loop + "cbz x3, G\nmov x0, #1\nret\nG:\n"
                    "mov x0, #3\nret\n")
    assert "if (t1 != 0) {" in got, got
    # A register no call spoils and no row writes keeps its name.
    got = _lift_485(loop + "mov x0, x20\nret\n")
    assert got[-1] == "return x20;", got


def test_a_register_an_inner_loop_spoils_goes_round_the_outer_one():
    """The two programs of `bench/` that found it. In the first the text returned `x3`
    where the CPU has x19; in the second the outer loop took `x6`, the entry's, into its
    second trip where the CPU still has the x25 of before the loop (#743)."""
    inner = ("I:\ncbz x25, D\nsub x25, x25, #1\ncbnz x1, I\nbl #0x900\nb I\nD:\nb O\n"
             "E:\n")
    got = _lift_485("mov x3, x19\nO:\ncbz x24, E\nsub x24, x24, #1\nand x25, x24, #3\n"
                    + inner + "mov x0, x3\nret\n")
    assert "return x3;" not in got and re.fullmatch(r"return t\d+;", got[-1]), got
    name = got[-1][len("return "):]
    assert f"var {name[:-1]} = x19;" in got, got
    got = _lift_485("mov x6, x19\nO:\ncbz x24, E\nsub x24, x24, #1\nadd x20, x20, x6\n"
                    "and x25, x24, #3\n" + inner + "mov x0, x20\nret\n")
    assert not [ln for ln in got if re.search(r"\bx6\b", ln)], got
    assert "t9 = x6;" not in got and any(ln.endswith("= x6_unknown;") for ln in got), got


def test_a_call_result_made_in_an_inner_loop_is_carried_out_of_both():
    """A call in an inner loop, its result read after the outer one: the inner loop
    carried nothing out and the outer one nothing round, and the `return` read x0 as
    it came in. Each loop around the call carries it (#574)."""
    got = _lift_485("mov x19, #2\nL1:\ncbz x19, L4\nsub x19, x19, #1\nmov x23, x2\n"
                    "L2:\ncbz x23, L3\nsub x23, x23, #1\nbl CALL\nb L2\nL3:\nb L1\n"
                    "L4:\nret\n")
    assert "var t0 = x0;" in got and "t3 = t0;" in got and "t7 = foo(...);" in got, got
    # The x2 the outer loop reads on each trip is the entry's until a call is made (#743).
    assert "t2 = t4;" in got and "t4 = x2_unknown;" in got and "var t5 = t2;" in got, got
    assert "t3 = t7;" in got and "t0 = t3;" in got and got[-1] == "return t0;", got


def test_a_double_a_call_in_a_loop_returns_is_carried_out_of_it():
    """A callee that returns a double hands it back in d0, and the store after a loop of
    such calls printed `x20.field_0x18 = d0;`, the d0 the function came in with (#574).
    """
    got = _lift_502(_LOOP_574 + "stur d0, [x20, #23]\nmov x0, x22\nret\n",
                    lambda pc: "d0")
    assert "var t0 = d0;" in got and "t0 = t2;" in got, got
    assert got[-2:] == ["x20.field_0x18 = t0;", "return NULL;"], got


def test_the_second_value_a_call_in_a_loop_hands_back_is_carried_out_of_it():
    """A call that hands back two values leaves the second in x1 (#502), and a read of
    x1 after a loop of such calls printed `x1`, the one the function came in with
    (#574)."""
    got = _lift_502(_LOOP_574 + "stur x1, [x20, #23]\nmov x0, x22\nret\n",
                    _pair_502({0x9000}))
    assert "var t0 = x1;" in got and "t0 = t2.$2;" in got, got
    assert got[-2:] == ["x20.field_0x18 = t0;", "return NULL;"], got


def test_a_chain_of_loops_hands_a_value_down_however_long_it_is():
    """Each loop of a chain that copies what the one before it set takes one more walk
    to carry it, and four was the most: the sixth loop read the register the first one
    wrote as it came in, `t1 = x2;`, and `x2 = x1` in the first loop was gone. The walk
    is asked once a loop now. Each name is followed back from the `return` to x0, and
    no line spells a register but that one (#584)."""
    for n in (5, 6, 7, 10, 14):
        for row, value in (("mov x%d, x%d", r"(\w+)"),
                           ("add x%d, x%d, #3", r"(\w+) \+ 3")):
            got = _lift_485(_chain_584(n, row))
            at = re.fullmatch(r"return (t\d+) \+ 1;", got[-1])
            assert at, (n, got)
            name, loops = at.group(1), 0
            while name != "x0":
                sets = [m.group(1) for ln in got
                        if (m := re.fullmatch(rf"{name} = {value};", ln))]
                assert len(sets) == 1, (n, name, got)
                name, loops = sets[0], loops + 1
            assert loops == n, (n, loops, got)
            assert {r for ln in got for r in re.findall(r"\bx\d+\b", ln)} == {"x0"}, got


def test_a_block_nothing_reaches_that_jumps_into_a_loop_is_no_part_of_it():
    """A block no edge leads to was counted in the loop it jumps into, and a register it
    writes forgotten at that loop's exit: `return x0;` past a loop that never writes x0,
    where the code before it had set `t0 = 8`. It is printed apart, and its jump says the
    names were not worked out for it, so the loop's own are kept (#593)."""
    rows = ("cbz x5, L9\nL4:\nb L5\n%sL5:\ntbz x6, #1, L4\nret\n"
            "L9:\nmov x0, #8\nb L4\n")
    clean = _lift_485(rows % "")
    assert clean[:4] == ["var t0 = x0;", "if (x5 == 0) {", "t0 = 8;", "}"], clean
    assert clean[-1] == "return t0;", clean
    for apart in ("mov x0, x7\n", "mov x0, x7\nadd x0, x0, #1\n"):
        got = _lift_485(rows % apart)
        assert got[:4] == clean[:4] and "return t0;" in got, got
        assert "return x0;" not in got, got
        # Printed still, under its note, and its jump still says what it leaves unsaid.
        assert any(ln.startswith("// reached by no edge") for ln in got), got
        assert any(ln.startswith("goto L_") and "not checked for this one" in ln
                   for ln in got), got
    # One that jumps to the head is a way round the loop, and counts (#278).
    got = _lift_485("mov x0, #8\nb L1\nmov x0, x7\nb L1\nL1:\nsub x9, x9, #1\n"
                    "cbnz x9, L1\nret\n")
    assert "return 8;" not in got, got
    # A register the loop itself writes is still the loop's, whatever else writes it.
    got = _lift_485("mov x9, #3\nL1:\nadd x0, x0, #1\nb L2\nmov x0, x7\nL2:\n"
                    "sub x9, x9, #1\ncbnz x9, L1\nret\n")
    assert "t0 += 1;" in got and "return t0;" in got, got


def test_a_register_a_loop_zeroes_is_not_carried_into_it():
    """`eor v1.16b, v1.16b, v1.16b`, the 0.0 of compiled code, counted as a read of d1,
    which kept d1 alive up to the loop's head. The loop then carried it from what the
    call before left there: `var t0;`, no line that sets it, and `var t1 = t0;` (#575).
    Nothing reads what d1 held, so there is nothing to carry."""
    from jadart.expr import _def_use
    got = _lift_485("bl #0x9000\nL:\neor v1.16b, v1.16b, v1.16b\nb L\n")
    assert got == ["sub_0x9000(...);", "while (true) {", "}"], got
    assert _def_use("eor", "v1.16b, v1.16b, v1.16b") == (frozenset({"d1"}), frozenset())


def test_guard_a_register_read_before_the_loop_zeroes_it_is_carried():
    """A guard for #575: here the trip stores d1 first and zeroes it after, so the value
    from before the loop is read on the first trip and 0.0 on the others. And an `eor`
    of two registers reads both."""
    from jadart.expr import _def_use
    got = _lift_485("mov x9, x0\nL:\nldur x5, [x9, #7]\ncbz x5, E\nstur d1, [x5, #7]\n"
                    "eor v1.16b, v1.16b, v1.16b\nb L\nE:\nmov x0, x9\nret\n")
    assert got[0] == "var t0 = d1;" and "t0 = 0.0;" in got, got
    assert "x0.field_0x8.field_0x8 = t0;" in got, got
    assert _def_use("eor", "v1.16b, v1.16b, v2.16b")[1] == {"d1", "d2"}
    assert _def_use("eor", "x1, x1, x2")[1] == {"x1", "x2"}


def test_a_label_on_a_cycle_that_is_no_loop_reads_what_comes_round():
    """The `b.lt` enters the cycle at L3 and the code above it at L2, so neither is a
    loop's head. What the code under L3 writes comes back to it by the goto, and was not
    among what the ways in may differ in, as each passes the label again: x24 was 4 on
    every trip, `if ((4 - 1) == 0)`."""
    got = _lift_485("""
        mov x24, #4
        cmp x10, x6
        b.lt L3
        L2:
        cmp x3, #0
        b.gt L3
        ret
        L3:
        sub x24, x24, #1
        cbnz x24, L2
        ret
        """)
    assert "(4 - 1)" not in " ".join(got), got
    test = next(m for ln in got for m in [re.fullmatch(r"if \(\((t\d+) - 1\) == 0\) {",
                                                       ln)] if m)
    name = test[1]
    assert f"{name} = 4;" in got, got
    back = got[next(i for i, ln in enumerate(got) if ln.startswith("goto L_")) - 1]
    other = re.fullmatch(rf"{name} = (t\d+);", back)
    assert other and f"{other[1]} = {name} - 1;" in got, got


def test_a_label_past_a_loop_reads_no_name_the_loop_took_back():
    """The `mov` past the first `ret` jumps to the loop's head, so the loop was given a
    name for x2, and took it back as no trip changes it. The code under a label the loop
    leaves to had been handed the name before, and read one no line sets: `if (t0 ==
    x10)`, with `t0` declared and nothing more."""
    got = _lift_485("""
        mov x24, #4
        tbnz x0, #0, L5
        ret
        mov x2, x3
        L5:
        cmp x1, #0
        b.le L6
        cmp x2, x6
        b.lt L6
        cbnz x24, L5
        b L7
        L6:
        cmp x2, x10
        b.ne L7
        ret
        L7:
        mov x0, x7
        ret
        """)
    assert "if (x2 == x10) {" in got, got
    # ...and in a value worked out from it, at a label with one way in.
    got = _lift_485("""
        mov x24, #2
        b L4
        sub x9, x7, #2
        L4:
        add x10, x9, #1
        tbnz x2, #1, L5
        fmov d0, #1.0
        fcmp d1, #0.0
        b.vs L5
        sub x24, x24, #1
        cbnz x24, L4
        b L5
        L5:
        stur x10, [x20, #0x17]
        ret
        """)
    at = next(i for i, ln in enumerate(got) if ln.startswith("goto L_"))
    under = got[got.index(got[at][5:-1] + ":") + 1]
    assert under == "x20.field_0x18 = x9 + 1;", got


#: A value loaded into x0, a loop whose header is a stack check and that never writes
#: x0, and x0 pushed for a call past the loop: `_grow` in `List.addAll` of Dart 2.18.
#: The two holes take rows for the loop's body and the rows of the check's slow path.
_KEPT_X0 = """
    stp x29, x30, [x15, #-0x10]!
    mov x29, x15
    ldr x0, [x29, #0x18]
    ldr x4, [x29, #0x10]
    ldr x6, [x29, #0x20]
    cmp x4, x6
    b.le DONE
    mov x3, x6
    LOOP:
    ldr x16, [x26, #0x48]
    cmp x15, x16
    b.ls SLOW
    BACK:
    {body}
    lsl x6, x3, #1
    orr x3, x6, #3
    cmp x4, x3
    b.gt LOOP
    stp x3, x0, [x15, #-0x10]!
    bl CALL
    add x15, x15, #0x10
    DONE:
    mov x0, x22
    mov x15, x29
    ldp x29, x30, [x15], #0x10
    ret
    SLOW:
    {slow}
    b BACK
"""


def _kept_x0(body="nop", slow="bl SOVF"):
    """Tier 3 of `_KEPT_X0`, and the first argument of its call to foo."""
    got = _lift_485(_KEPT_X0.format(body=body, slow=slow))
    call = [ln for ln in got if "foo(" in ln and "foo(...)" not in ln][-1]
    return got, call[call.index("foo(") + 4:].split(",")[0]


def test_a_register_keeps_its_value_past_a_stub_that_gives_it_back():
    """The stack overflow, write barrier and type-testing stubs hand no result back
    and keep x0, and each was counted as a write of it. The slow path of a stack check
    in a loop was then a write of x0 on the way round, so a value loaded into x0
    before the loop and pushed after it printed as the bare register, which reads as
    the value the function was called with: `_grow(x0, t4)` for `_grow(t0, t4)`."""
    from jadart.expr import _call_forgets
    for stub in ("StackOverflowSharedWithoutFPURegsStub", "WriteBarrierWrappersStub",
                 "StackOverflowSharedWithFPURegsStub", "ArrayWriteBarrierStub",
                 "DefaultTypeTestStub"):
        gone = _call_forgets("bl", "  ; -> _iso_stub_" + stub)
        assert "x0" not in gone and {"x16", "x17", "x30"} <= gone, stub
    assert "x0" in _call_forgets("bl", "  ; -> foo")
    assert "x0" in _call_forgets("bl", "  ; -> _iso_stub_AllocateDoubleStub")
    got, first = _kept_x0()
    assert got[0] == "var t0 = FP.field_0x18;" and first == "t0", got
    assert not [ln for ln in got if "x0" in ln], got


def test_guard_a_register_a_loop_or_its_slow_path_writes_is_not_the_value_before_it():
    """A guard, which passes without the fix: where the loop's body writes x0, or the
    slow path is no stack overflow stub's or writes x0 before the stub, x0 past the
    loop is not what was loaded before it."""
    for kw in (dict(body="add x0, x0, #8"), dict(body="ldur x0, [x3, #7]"),
               dict(slow="bl CALL"), dict(slow="mov x0, x22\n    bl SOVF")):
        got, first = _kept_x0(**kw)
        assert first != "t0", (kw, got)
    # the slow path that calls: its result is a way round the loop of its own
    got, _first = _kept_x0(slow="bl CALL")
    assert [ln for ln in got if ln.endswith("= foo(...);")], got


def test_a_register_the_loop_writes_past_a_stack_check_has_the_loop_s_name():
    """With the fix, the same four print the name each way round the loop sets, and
    not the bare register."""
    for kw in (dict(body="add x0, x0, #8"), dict(body="ldur x0, [x3, #7]"),
               dict(slow="bl CALL"), dict(slow="mov x0, x22\n    bl SOVF")):
        got, first = _kept_x0(**kw)
        assert first not in ("t0", "x0") and first[0] == "t", (kw, got)


_IN_LINE = """
    stp x29, x30, [x15, #-0x10]!
    mov x29, x15
    {rows}
    mov x15, x29
    ldp x29, x30, [x15], #0x10
    ret
"""


def test_a_value_read_past_a_stub_called_in_line_is_live_before_it():
    """The liveness a block's rows are walked with took every `bl` for a write of the
    volatile registers. So an argument read off the frame into x0 and cast was not
    live past the type-testing stub, took no name, and printed as the bare register
    where it was stored. A stub writes there what the walk forgets at it."""
    cast = _lift_485(_IN_LINE.format(rows="ldr x0, [x29, #0x10]\n    bl TTS\n"
                                          "    stur w0, [x1, #7]"))
    assert cast == ["var t0 = FP.field_0x10;", "x1.field_0x8 = t0;", "return t0;"], cast
    # x3 is none of the four a type-testing stub keeps
    lost = _lift_485(_IN_LINE.format(rows="ldr x3, [x29, #0x10]\n    bl TTS\n"
                                          "    stur w3, [x1, #7]\n    mov x0, x22"))
    assert lost == ["var x3_unknown;", "x1.field_0x8 = x3_unknown;",
                    "return NULL;"], lost
    kept = _lift_485(_IN_LINE.format(rows="ldur w0, [x2, #7]\n    stur w0, [x1, #7]\n"
                                          "    bl WB\n    stur w0, [x1, #11]"))
    assert kept[-2:] == ["x1.field_0xc = t0;", "return t0;"], kept
    # a call's result is the call's, and what x4 held is gone
    call = _lift_485(_IN_LINE.format(rows="ldr x0, [x29, #0x18]\n    ldr x4, [x29, #0x10]"
                                          "\n    bl CALL\n    bl WB\n"
                                          "    stur w0, [x4, #7]"))
    assert call == ["var x4_unknown;", "var t1 = foo(...);",
                    "x4_unknown.field_0x8 = t1;", "return t1;"], call


def test_the_liveness_of_a_function_keeps_what_a_stub_gives_back():
    """`_liveness`, which says whether a test's write is still wanted where it would be
    carried to, took a stub for a write of every volatile register too."""
    from jadart.expr import _liveness, _reg_mask, tier3_graph
    rows = _noted_509(_rows_485(_IN_LINE.format(
        rows="cbz x5, L\n    L:\n    bl SOVF\n    stur w0, [x2, #7]"), 0x1000), 0x1000)
    blocks = tier3_graph(rows).blocks
    at = next(b for b in blocks if any(r[1] == "bl" for r in blocks[b].insns))
    live = _liveness(blocks)[0][at]
    assert live & _reg_mask(("x0",)) and live & _reg_mask(("x2",)), live
    assert not live & _reg_mask(("x16",))


def test_the_wide_spelling_of_a_double_a_loop_carries_is_not_what_it_held_before():
    """`q1` and `d1` are one register, and a loop that adds to d1 leaves another q1 on
    each trip. The store of q1 at the top printed what it held before the loop, a zero, a
    field or a constant, on every one."""
    for first, was in (("movi v1.2d, #0", "0"), ("ldur q1, [x9, #7]", "x9.field16_0x8")):
        lines = _lift_485(f"""{first}
head:
stur q1, [x8, #7]
cbz x4, out
sub x4, x4, #1
fadd d1, d1, d2
b head
out:
stur q1, [x8, #0x27]
stur d1, [x8, #0x17]
ret""")
        for at in ("8", "28"):
            got, = [m[1] for ln in lines
                    if (m := re.match(rf"x8\.field16_0x{at} = (.+);", ln))]
            # A local with a declaration and no value: what no name here says.
            assert got != was and f"var {got};" in lines, (first, lines)
            assert not any(ln.startswith(f"{got} ") for ln in lines), (first, lines)
        assert any(re.match(r"t\d+ \+= d2;", ln) for ln in lines), lines


def test_guard_the_wide_spelling_of_a_double_a_loop_leaves_alone_reads_as_it_did():
    lines = _lift_485("""movi v1.2d, #0
head:
stur q1, [x8, #7]
cbz x4, out
sub x4, x4, #1
fadd d3, d3, d2
b head
out:
stur d3, [x8, #0x17]
ret""")
    assert "x8.field16_0x8 = 0;" in lines, lines


#: A loop with an `if` whose one arm writes x3 in a line printed as an instruction.
_RAW_ARM = """
    stp x29, x30, [x15, #-0x10]!
    mov x29, x15
    sub x15, x15, #0x20
    %s
    b:
    cbz x4, c
    rbit x3, x0
    c:
    cbz x10, d
    %s
    b b
    d:
    stur x3, [x20, #0x37]
    mov x15, x29
    ldp x29, x30, [x15], #0x10
    ret
    """


def test_a_register_one_arm_in_a_loop_writes_in_a_printed_line_is_carried_out():
    """x3 holds the field loaded above the loop on every trip that goes round the `rbit`.
    Both arms of the `if` spelled it `x3`, so the break took it for what the printed line
    says, and `x20.field_0x38 = x3;` past the loop read as the x3 the function came in
    with wherever that line never ran. The loop carries it under a name (#764)."""
    got = _lift_485(_RAW_ARM % ("ldur x3, [x20, #0x17]", "sub x10, x10, #1"))
    name = re.fullmatch(r"x20\.field_0x38 = (t\d+);", got[-2])
    assert name and f"var {name[1]} = x20.field_0x18;" in got, got
    at = got.index("rbit x3, x0")
    arm = re.fullmatch(r"(t\d+) = x3;", got[at + 1])
    assert arm and f"{name[1]} = {arm[1]};" in got[at:], got
    # So too where an earlier loop loaded it: that loop carries it to this one.
    first = "a:\nldur x3, [x20, #0x17]\ncbz x10, b\nsub x10, x10, #1\nb a"
    got = _lift_485(_RAW_ARM % (first, "nop"))
    name = re.fullmatch(r"x20\.field_0x38 = (t\d+);", got[-2])
    assert name and "rbit x3, x0" in got, got
    left = next(m[1] for m in map(re.compile(r"(t\d+) = x20\.field_0x18;").fullmatch,
                                  got) if m)
    assert f"var {name[1]} = {left};" in got, got


def test_guard_a_register_every_trip_writes_in_a_printed_line_stays_bare():
    """The guard on the test above. Where every way round the loop runs the printed
    line, the bare register is what that line says, and no name is made."""
    got = _lift_485(_RAW_ARM.replace("cbz x4, c\n", "") % (
        "ldur x3, [x20, #0x17]", "sub x10, x10, #1"))
    assert "rbit x3, x0" in got and got[-2] == "x20.field_0x38 = x3;", got
    assert [ln for ln in got if re.match(r"var t\d+", ln)] == ["var t0 = x10;"], got


#: Each trip saves x4, writes it, and loads it back.
_SAVED_ROUND = """
    stp x29, x30, [x15, #-0x10]!
    mov x29, x15
    sub x15, x15, #0x20
    a:
    stur x4, [x29, #-0x10]
    sub x10, x10, #1
    %s
    ldur x4, [x29, #-0x10]
    ldur x2, [x29, #-0x10]
    cbz x10, d
    b a
    d:
    stur x2, [x20, #0x2f]
    mov x15, x29
    ldp x29, x30, [x15], #0x10
    ret
    """


def test_a_loop_name_is_not_put_back_as_a_register_a_printed_line_of_the_loop_wrote():
    """x4 is the same on every trip, so the loop's name for it went, and each use read
    `x4` again. But the body prints `rbit x4, x5`, and past that line `x4` is what the
    line left: `t1 = x4;` at the break, where the machine has the x4 loaded back. The
    name stays (#767)."""
    got = _lift_485(_SAVED_ROUND % "rbit x4, x5")
    name = re.fullmatch(r"x20\.field_0x30 = (t\d+);", got[-2])
    at = got.index("rbit x4, x5")
    held = next(m[1] for m in map(re.compile(r"var (t\d+) = x4;").fullmatch, got) if m)
    assert name and f"{name[1]} = {held};" in got[at:], got
    assert not [ln for ln in got[at + 1:] if re.search(r"\bx4\b", ln)], got


def test_guard_a_loop_name_no_trip_changes_is_put_back_where_no_line_writes_it():
    """The guard on the test above. With no printed line that writes x4, the register's
    own name is right all through, and the loop makes no name for it."""
    got = _lift_485(_SAVED_ROUND % "nop")
    assert "t1 = x4;" in got and got[-2] == "x20.field_0x30 = t1;", got
    assert not [ln for ln in got if re.fullmatch(r"var t\d+ = x4;", ln)], got
