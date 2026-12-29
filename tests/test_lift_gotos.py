"""Tier 3: gotos and labels."""
import re

from helpers import (
    _jumps_to, _lands_at,
    _CHECK_423, CLEAN, _JOIN_ASM, _LABEL_506, _LEAF_425, _MONO_ROWS, _RANGE_424,
    _STACK_424, _THROW_424, _ann, _callee_358, _capstone_available, _checks_485,
    _gotos_kept, _lift_485, _lift_noted, _lift_rows, _no_gotos_425, _noted_509, _rows_485,
    _skip, _slots_509, _thread_365,
)


def test_every_goto_has_a_label_and_no_block_is_dropped():
    if not _capstone_available():
        _skip("test_every_goto_has_a_label_and_no_block_is_dropped (no capstone)")
    # structure() used to turn a block it reached twice into a goto and then never emit it.
    # The goto named a label no tier defined, so the output gave no sign that a hundred
    # instructions had gone missing, which is exactly the failure mode this project
    # claims not to have.
    import re
    from jadart.disasm import (load_instructions, disassemble_range, build_pool_map,
                               function_name_by_pc)
    from jadart.expr import lift_function, strip_boilerplate
    from jadart.cfg import build_cfg, structure

    def emitted(stmts, acc):
        for st in stmts:
            if st[0] == "asm":
                acc.add(st[1])
            elif st[0] == "loop":
                acc.add(st[1])
                emitted(st[2], acc)
            elif st[0] == "if":
                emitted(st[2], acc)
                emitted(st[3], acc)
        return acc

    image, fr, _hdr = load_instructions(CLEAN)
    pool_map, pc_to_name = build_pool_map(fr), function_name_by_pc(image, fr)
    checked = 0
    for cr in list(image.all_ranges)[:600]:
        dis = disassemble_range(image, cr)
        if not dis:
            continue
        ann = _ann(image, dis, pc_to_name, pool_map)
        blocks, entry = build_cfg(strip_boilerplate(ann))
        if not blocks:
            continue
        reach, stack = set(), [entry]
        while stack:
            n = stack.pop()
            if n in reach or n not in blocks:
                continue
            reach.add(n)
            stack.extend(blocks[n].succ)
        assert not (reach - emitted(structure(blocks, entry), set())), (
            f".text+0x{cr.pc_offset:x}: reachable blocks never emitted")
        text = "\n".join(lift_function(ann, pool_map))
        targets = set(re.findall(r"goto (L_0x[0-9a-f]+);", text))
        defined = set(re.findall(r"^\s*(L_0x[0-9a-f]+):", text, re.M))
        assert not targets - defined, (
            f".text+0x{cr.pc_offset:x}: goto to undefined {sorted(targets - defined)}")
        checked += 1
    assert checked >= 300, "sample too small to be meaningful"


@_gotos_kept
def test_a_goto_join_keeps_only_what_every_path_agrees_on():
    # walk() renders a tree, and a goto is the one edge whose source state never reaches
    # its target: the walker arrives with whatever the path it was on left behind. x0 at
    # the join is the third argument on one path and NULL on the other, so the only honest
    # rendering is the register itself, it was printed as a frame slot. x3 is written
    # once, in the block that dominates the join, so it survives and still reads as a slot;
    # that half is what keeps the fix from being "forget everything at a label".
    import re
    from jadart.expr import lift_function
    body = "\n".join(lift_function(
        [(i * 4, mn, op, "") for i, (mn, op) in enumerate(_JOIN_ASM)], arch="arm64"))
    stored = re.search(r"\.field_0x14 = ([^;]+);", body)
    assert stored, f"the join's store is missing entirely\n{body}"
    assert "FP[" not in stored.group(1), (
        f"the join claims x0 is {stored.group(1)}, which only one predecessor "
        f"justifies\n{body}")
    assert re.search(r"\.field_0x10 = FP\[", body), (
        f"x3 is written only by the join's immediate dominator, so it agrees on every "
        f"path and must survive the meet\n{body}")


def test_sections_past_a_trap_meet_each_other_at_their_labels():
    """A goto from one section past a trap into another is a way in the walk meets at
    the label, as one between the sections after the body is, and keeps no note: the
    join names `x3`, which each way in sets (#414). The section's own way into the
    body's `ret` returns what it computed, the name plus one, and not the body's
    `return 3;` (#283)."""
    rows = [("cbnz", "x2, #0x1024"), ("brk", "#0"),
            ("mov", "x3, #1"), ("add", "x0, x3, #1"), ("cbz", "x4, #0x1028"),
            ("brk", "#0"), ("mov", "x3, #9"), ("b", "#0x100c"), ("brk", "#0"),
            ("mov", "x0, #3"), ("ret", "")]
    body = _lift_rows(rows, 0x1000, receiver={"x1": "this"})
    assert body[:4] == ["var t0;", "if (x2 != 0) {", "return 3;", "}"], body
    assert ["L_0x1008:", "t0 = 1;", "L_0x100c:", "if (x4 == 0) {", "return t0 + 1;",
            "}"] == body[5:11], body
    at = body.index("goto L_0x100c;")
    assert body[at - 1] == "t0 = 9;" and not any("goto L_0x1028" in ln for ln in body)


def test_a_slow_path_laid_out_after_a_throw_keeps_its_goto():
    """Guard. A slow path that strip_boilerplate cut the edge into is placed past the
    throw before it, and it is the body's: the machine reaches it, from the stack check
    or the Mint box the strip folded, so it is not a section past a trap (#157, #283).
    The rows are `[]` of an Int32List on the clean fixture at 3.12.2, from 0x194460,
    where the box's store and the allocation stub's way back are left as they were.
    The label they share takes its names from that way in, the only one printed (#425)."""
    rows = [("stp", "x29, x30, [x15, #-0x10]!"), ("mov", "x29, x15"),
            ("ldr", "x2, [x29, #0x18]"), ("ldur", "w3, [x2, #0x13]"),
            ("ldr", "x4, [x29, #0x10]"), ("sbfx", "x5, x4, #1, #0x1f"),
            ("tbz", "w4, #0, #0x1020"), ("ldur", "x5, [x4, #7]"),
            ("sbfx", "x0, x3, #1, #0x1f"), ("mov", "x1, x5"), ("cmp", "x1, x0"),
            ("b.hs", "#0x1084"), ("ldur", "x1, [x2, #7]"), ("add", "x16, x1, x5, lsl #2"),
            ("ldrsw", "x2, [x16]"), ("sbfiz", "x0, x2, #1, #0x1f"),
            ("cmp", "w2, w0, asr #1"), ("b.eq", "#0x1078"),
            ("ldp", "x0, x1, [x26, #0x60]"), ("add", "x0, x0, #0x10"), ("cmp", "x1, x0"),
            ("b.ls", "#0x1088"), ("str", "x0, [x26, #0x60]"), ("sub", "x0, x0, #0xf"),
            ("mov", "x1, #0xd19c"), ("movk", "x1, #3, lsl #16"),
            ("stur", "x1, [x0, #-1]"), ("dmb", "ishst"), ("sxtw", "x1, w2"),
            ("stur", "x1, [x0, #7]"), ("mov", "x15, x29"),
            ("ldp", "x29, x30, [x15], #0x10"), ("ret", ""), ("bl", "#0x9000"),
            ("str", "x2, [x15, #-8]!"), ("bl", "#0x9100"), ("ldr", "x2, [x15], #8"),
            ("b", "#0x1070")]
    notes = {0x1084: "  ; -> _iso_stub_RangeErrorSharedWithoutFPURegsStub",
             0x108c: "  ; -> _iso_stub_AllocateMintStub"}
    from jadart.expr import lift_function, REJOIN
    ann = _slots_509([(0x1000 + i * 4, mn, op, notes.get(0x1000 + i * 4, ""))
                      for i, (mn, op) in enumerate(rows)])
    body = [ln.strip() for ln in lift_function(ann)]
    assert body[-9:] == ["L_0x1070:", "t3.field_0x8 = t4 << 32 >> 32;", "goto L_0x1078;",
                         "L_0x1088:", "var t5 = new int();",
                         "var t6 = (FP - 8).field_0x0;", "t3 = t5;", "t4 = t6;",
                         "goto L_0x1070;"], body
    assert not any(REJOIN in ln for ln in body), body


def test_a_goto_join_in_a_monomorphic_body_keeps_its_phi_name():
    """A goto out of nested loops to the block the outer loop leaves to is a join whose
    register a phi name carries (#123). The name is declared above the body, so it is in
    scope wherever the join's own entry is; anchored at the first instruction, which no
    block of the monomorphic body sits under, the join forgot it and stored the bare
    `x7` (#278)."""
    rows = _MONO_ROWS[:6] + [("add", "x7, x5, x1"), ("mov", "x9, #2"),
                             ("mov", "x10, #3"), ("cbz", "x3, #0x1040"),
                             ("umulh", "x7, x6, x1"), ("sub", "x10, x10, #1"),
                             ("cbnz", "x10, #0x1024"), ("sub", "x9, x9, #1"),
                             ("cbnz", "x9, #0x1020"), ("nop", ""), ("str", "x7, [x2]"),
                             ("ret", "")]
    body = _lift_rows(rows, 0x1000, mono=0x1008)
    store = next(ln for ln in body if ln.startswith("x2.field_0x1 = "))
    name = store[len("x2.field_0x1 = "):].rstrip(";")
    assert re.fullmatch(r"t\d+", name), body
    assert sum(1 for ln in body if ln.startswith(f"{name} = ")) >= 2, body


def test_a_section_that_starts_with_a_loop_reads_what_its_own_ways_in_left():
    """The section past the body starts with a loop. It was walked from the state of the
    code printed above it, where `eor x0, x0, x5` had run on the way to the other
    `ret`, and printed `return x0 ^ x5;` for the x0 no way to it writes. A value that
    the block before the ways part did set still reads as set there."""
    tail = [("cbnz", "x4, #0x1014"), ("cbnz", "x10, #0x1004"), ("eor", "x0, x0, x5"),
            ("b", "#0x101c"), ("sub", "x10, x10, #1"), ("cbnz", "x10, #0x1014"),
            ("ret", "")]
    for first, said in ((("nop", ""), "x0"), (("mov", "x0, x3"), "x3")):
        got = _lift_rows([first] + tail, 0x1000)
        cut = got.index("L_0x1014:")
        assert got[cut - 1] == f"return {said} ^ x5;", got
        assert got[-1] == f"return {said};" and "^" not in "".join(got[cut:]), got


def test_the_body_above_prints_the_same_with_a_monomorphic_body_jumping_into_it():
    """A goto from the monomorphic body into a loop of the code above it is a way into
    that loop the code above was not worked out for, and it prints as it did with the
    section left out: the loop's predecessor in the other dominator tree still counts as
    a latch, so the `mov x7, #9` it may run keeps x7 out of the loop's names. Taken as
    no latch, the return read the `mov x7, #3` above the loop: `return t0 + 3;` (#278).
    Nor is x7 what the function came in with, on either way in, as the bare name said."""
    rows = [("mov", "x7, #3"), ("b", "#0x1020")] + _MONO_ROWS[2:6] + [
        ("mov", "x7, #9"), ("b", "#0x1020"), ("add", "x2, x2, #1"), ("cmp", "x2, x1"),
        ("b.lt", "#0x1020"), ("add", "x0, x2, x7"), ("ret", "")]
    body = _lift_rows(rows, 0x1000, mono=0x1008)
    plain = _lift_rows(rows, 0x1000)
    cut = body.index("L_0x1008:") - 1
    assert body[:cut] == plain[:cut] and "return t0 + x7_unknown;" in body, body


@_gotos_kept
def test_a_function_writes_out_a_bounded_number_of_values_before_its_gotos():
    # A loop that spills S slots and leaves by G gotos asked `_arrive` for S x G
    # write-outs, every slot before every goto: 4,000 slots and 250 gotos took 6 s and a
    # gigabyte of declarations. Past _MAX_PINS a value is forgotten instead (#106).
    import jadart.expr as E
    rows, labels, fix = [], {}, []

    def emit(mn, op=""):
        rows.append([len(rows) * 4, mn, op, ""])
    emit("mov", "x3, #0")
    labels["loop"] = len(rows) * 4
    for k in range(400):
        emit("add", f"x8, x3, #{k + 1}")
        emit("str", f"x8, [x29, #{16 + 8 * k}]")
    emit("add", "x3, x3, #1")
    for g in range(60):
        emit("cmp", f"x3, x{1 + g % 2}")
        fix.append((len(rows), f"out{g}"))
        emit("b.eq", "")
    emit("cmp", "x3, #100")
    fix.append((len(rows), "loop"))
    emit("b.ne", "")
    emit("ret")
    for g in range(60):
        labels[f"out{g}"] = len(rows) * 4
        for k in range(400 if g == 0 else 1):
            emit("ldr", f"x10, [x29, #{16 + 8 * k}]")
            emit("add", "x0, x0, x10")
        emit("ret")
    for i, label in fix:
        rows[i][2] = f"#{labels[label]:#x}"
    most = []
    real, cap = E.Lifter._arrive, E._MAX_PINS

    def spy(self, *a, **k):
        out = real(self, *a, **k)
        most.append(len(self.pins))
        return out
    E.Lifter._arrive = spy
    try:
        E.lift_function([tuple(r) for r in rows])
        assert most and max(most) == cap, max(most)
        E._MAX_PINS, most[:] = 10, []
        E.lift_function([tuple(r) for r in rows])
        assert max(most) == 10, max(most)
    finally:
        E.Lifter._arrive, E._MAX_PINS = real, cap


@_gotos_kept
def test_a_join_a_goto_reaches_has_a_name_every_way_in_writes():
    """`umulh x3, x5, x6; cbz x1, 1f; mov x3, #7; cbz x2, 2f; 1: add x4, x4, #1; 2: mov
    x0, x3` printed `t0 = 7;` on the way that jumps to `2:` and `t0 = x3;` under the
    label `1:`, which both other ways reach: one with the `umulh` in x3 and one with
    7, and the 7 read as the `umulh` (#414). Only a register a loop carries had a
    name at a join a goto reaches. Each register the ways in disagree about and the
    code after it reads has one now, written on every edge into the join: by the
    block that falls into the label, above it, and before each goto."""
    tail = [("cbz", "x1, #0x10"), ("mov", "x3, #7"), ("cbz", "x2, #0x14"),
            ("add", "x4, x4, #1"), ("mov", "x0, x3"), ("ret", "")]
    assert _lift_rows([("umulh", "x3, x5, x6")] + tail) == [
        "var t0;", "var t1;", "umulh x3, x5, x6", "if (x1 != 0) {", "t1 = 7;",
        "if (x2 != 0) {", "t0 = 7;", "L_0x10:", "t1 = t0;", "}", "} else {",
        "t0 = x3;", "goto L_0x10;", "}", "return t1;"]
    # With no raw line it printed `return x3;` under no branch at all.
    assert _lift_rows(tail, base=4) == [
        "var t0;", "var t1;", "if (x1 != 0) {", "t1 = 7;", "if (x2 != 0) {", "t0 = 7;",
        "L_0x10:", "t1 = t0;", "}", "} else {", "t0 = x3;", "goto L_0x10;", "}",
        "return t1;"]


def test_a_way_into_a_goto_join_that_lost_the_register_does_not_leave_it_bare():
    """A way into a join a goto reaches that changed the register and ends with it
    spelled as itself has no value to give a name. The register stayed bare at the join,
    taken for a gap (#414), and the store there printed the d0 the function came in
    with, where the other way brings the double it loaded. Each way in sets a name now,
    and the way that lost it one nobody knows. The slow path of an allocation pushes q1
    and pops it into q0."""
    stub = "  ; -> _iso_stub_AllocateDoubleStub"
    rows = [("ldur", "d0, [x0, #7]", ""), ("cbz", "x1, #0x18", ""),
            ("str", "q1, [x15, #-0x10]!", ""), ("bl", "#0x100", stub),
            ("ldr", "q0, [x15], #0x10", ""), ("cbz", "x2, #0x1c", ""),
            ("add", "x4, x4, #1", ""), ("stur", "d0, [x3, #7]", ""),
            ("stur", "x4, [x3, #15]", ""), ("ret", "", "")]
    from jadart.expr import lift_function
    got = [ln.strip() for ln in lift_function(
        [(i * 4, mn, op, note) for i, (mn, op, note) in enumerate(rows)])]
    m = re.fullmatch(r"t\d+\.field_0x8 = (t\d+);", got[-3])
    assert m and f"{m[1]} = x0.field_0x8;" in got, got
    assert re.fullmatch(r"t\d+\.field_0x10 = t\d+;", got[-2]), got
    assert any(ln.endswith(" = d0_unknown;") for ln in got), got


@_gotos_kept
def test_naming_goto_joins_takes_no_more_walks_as_they_grow():
    # A guard on the cost, counted and not timed, which passes on main: naming the
    # joins takes the two walks the function took before, however many there are and
    # whichever names a way in could not set, and the blocks lifted per row do not
    # grow either (#414). Each unit is two joins a goto reaches; in the second shape
    # every way in that falls through has lost d0 at a stub's call, and in the third
    # every other.
    import jadart.expr as expr
    from jadart.expr import lift_function
    init, block, made, calls = expr.Lifter.__init__, expr.Lifter._lift_block, [0], [0]
    stub = "  ; -> _iso_stub_AllocateDoubleStub"

    def counted_init(self, *args, **kw):
        made[0] += 1
        return init(self, *args, **kw)

    def counted_block(self, addr, st):
        calls[0] += 1
        return block(self, addr, st)

    def chain(n, lost):
        rows = [("ldur", "d0, [x0, #7]", "")]
        for i in range(n):
            at = len(rows)
            if lost and i % lost == 0:
                rows += [("cbz", f"x1, #{(at + 5) * 4:#x}", ""),
                         ("str", "q0, [x15, #-0x10]!", ""), ("bl", "#0x100000", stub),
                         ("ldr", "q0, [x15], #0x10", ""),
                         ("cbz", f"x2, #{(at + 6) * 4:#x}", ""),
                         ("add", "x4, x4, #1", "")]
            else:
                rows += [("cbz", f"x1, #{(at + 3) * 4:#x}", ""), ("mov", "x3, x6", ""),
                         ("cbz", f"x2, #{(at + 4) * 4:#x}", ""),
                         ("add", "x4, x4, #1", "")]
        return rows + [("stur", "d0, [x11, #15]", ""), ("stur", "x3, [x11, #23]", ""),
                       ("stur", "x4, [x11, #31]", ""), ("ret", "", "")]

    def cost(n, lost):
        rows = chain(n, lost)
        made[0] = calls[0] = 0
        lift_function([(i * 4, mn, op, note) for i, (mn, op, note) in enumerate(rows)])
        return made[0], calls[0] / len(rows)
    expr.Lifter.__init__, expr.Lifter._lift_block = counted_init, counted_block
    try:
        for lost in (0, 1, 2):
            (walks, small), (more, large) = cost(50, lost), cost(200, lost)
            # Two: one that finds the joins and one that names them. The names a
            # way in could not set are counted off the first and not walked for.
            assert walks == more == 2, (lost, walks, more)
            assert 0 < large <= small * 1.25 + 1, (lost, small, large)
    finally:
        expr.Lifter.__init__, expr.Lifter._lift_block = init, block


def test_a_throw_a_path_falls_into_keeps_its_place_and_loses_its_label():
    """A block that throws can be the arm of an `if` after a loop and the target of a
    branch out of that loop as well. The arm stays where it is, the loop's branch prints
    a copy, and the label over the arm goes with the last goto that named it (#424)."""
    rows = [("mov", "x2, #0"), ("cmp", "x2, x3"), ("b.ge", "#0x1020"), ("cmp", "x2, x4"),
            ("b.hs", "#0x1028"), ("add", "x2, x2, #1"), ("b", "#0x1004"), ("brk", "#0"),
            ("cbz", "x2, #0x1030"), ("mov", "x7, x2"), ("bl", "#0x9000", _RANGE_424),
            ("brk", "#0"), ("mov", "x0, x2"), ("ret", "")]
    body = _lift_noted(rows)
    assert body[3:6] == ["if (t0 u>= x4) {", "throw RangeError();", "}"], body
    at = body.index("if (t0 != 0) {")
    assert body[at:at + 5] == ["if (t0 != 0) {", "throw RangeError();", "} else {",
                               "return t0;", "}"], body
    assert not any("goto" in ln or ln == "L_0x1028:" for ln in body), body


def test_a_stack_check_that_jumps_back_to_a_throw_prints_the_throw_once():
    """The slow path of a stack check was a section of labels and one goto back once
    the call to its stub was dropped, and where it went back to a block that throws
    the goto printed a second copy of the throw there, lifted from a section no edge
    reaches: kazumi's 0x26ad08 read `x1.field_0x10` for `t0.field_0x18.field_0x10`.
    The jump back stayed a goto, and the block it went to kept its label (#424). The
    slow path prints nothing now, so the throw prints once, where it is (#423)."""
    body = _lift_noted([("ldr", "x16, [x26, #0x48]"), ("cmp", "x15, x16"),
                        ("b.ls", "#0x1014"), ("ldur", "x0, [x1, #0x17]"),
                        ("bl", "#0x9000", _THROW_424), ("bl", "#0x9200", _STACK_424),
                        ("b", "#0x100c")])
    assert body == ["throw x1.field_0x18;"], body


def test_a_slow_path_that_jumps_to_a_throw_is_code_and_prints_the_throw():
    """The rows that test had before: the stack check opens the function, and its slow
    path jumps to a block past the return that throws, not back to the row after the
    check. No compiled check does, so the branch is not cut (#509): the check prints
    as a compare, and the throw its path reaches after it, from the values there."""
    body = _lift_noted([("ldr", "x16, [x26, #0x48]"), ("cmp", "x15, x16"),
                        ("b.ls", "#0x1034"), ("mov", "x3, #0"), ("cmp", "x3, x4"),
                        ("b.ge", "#0x1024"), ("cbz", "x2, #0x102c"),
                        ("add", "x3, x3, #1"), ("b", "#0x1010"), ("mov", "x0, x3"),
                        ("ret", ""), ("add", "x0, x3, #1"), ("bl", "#0x9000", _THROW_424),
                        ("bl", "#0x9200", _STACK_424), ("b", "#0x102c")])
    assert body[0] == "if (SP u> THR.field_0x48) {", body
    assert body[-3:] == ["return t0;", "}", "throw x3 + 1;"], body
    assert not any(ln.startswith(("L_0x", "goto ")) for ln in body), body


def test_a_throw_whose_only_goto_jumps_back_keeps_its_section():
    """A block that throws with a section of its own and one goto to it, from a section
    that is only that goto, is not moved: the goto stays and so do the label and the
    section it names. Moved, the section would go and the throw be printed under the
    jump back, from a state no edge brings there (#424)."""
    from jadart import expr
    from jadart.cfg import Block
    blocks = {0: Block(0, [(0, "ret", "", "")]),
              8: Block(8, [(8, "ldur", "x0, [x1, #0x17]", ""),
                           (0xc, "bl", "#0x9000", _THROW_424)], ends_path=True),
              0x10: Block(0x10, [(0x10, "bl", "#0x9200", _STACK_424),
                                 (0x14, "b", "#0x8", "")], succ=[8])}
    stmts = [("asm", 0), ("label", 8), ("asm", 8), ("label", 0x10), ("goto", 8)]
    assert expr._throws_in_place(blocks, list(stmts)) == stmts


def test_a_jump_out_of_a_function_prints_the_name_disasm_gives_its_target():
    """A range that ends in a jump to a runtime stub printed the target by address,
    `goto sub_0x2d43e4;`, beside a row `disasm` notes with the stub's name. Both tiers
    now print the name the note holds: tier 2 as the note has it, which is how it
    prints the row of a call, and tier 3 without the `_iso_stub_` and the `Stub`, which
    is how it prints a call to a stub. The list of calls names it the same way (#359)."""
    from jadart.cfg import render_function
    from jadart.expr import lift_function
    # Tier 3 prints the jump as the tail call it is, a throw as the throw (#588).
    for name, terse, said in (("_iso_stub_ResumeStub", "Resume", "return Resume(...);"),
                              ("_iso_stub_RangeErrorSharedWithoutFPURegsStub",
                               "RangeError", "throw RangeError();"),
                              ("_iso_stub_Odd", "Odd", "return Odd(...);"),
                              ("Foo.bar", "Foo.bar", "return Foo.bar(...);")):
        rows = _noted_509([("mov", "x3, x22"), ("b", "#0x9000", "  ; -> " + name)],
                          0x1000)
        two = [ln.strip() for ln in render_function(rows, show=None)]
        assert two == ["mov x3, x22", f"goto {name};"], two
        body = lift_function(rows)
        assert [ln.strip() for ln in body] == [said], list(body)
        assert body.calls == ((terse, "tail", 0x9000, 1),), body.calls
        # Under a condition as well, where a row carries the note.
        rows = _noted_509([("cmp", "x1, x2"), ("b.eq", "#0x9000", "  ; -> " + name),
                           ("ret", "")], 0x1000)
        assert f"goto {name};" in [ln.strip() for ln in render_function(rows, show=None)]
        assert f"goto {terse};" in [ln.strip() for ln in lift_function(rows)]


def test_a_jump_to_an_address_disasm_does_not_name_keeps_its_address():
    """The other half, which holds before and after: a jump whose row has no note goes
    to an address nothing names, and prints it as every surface prints such an address
    (#359)."""
    from jadart.cfg import render_function
    from jadart.expr import lift_function
    for note in ("", "  ; -> "):
        rows = _noted_509([("mov", "x3, x22"), ("b", "#0x9000", note)], 0x1000)
        assert render_function(rows, show=None)[-1].strip() == "goto sub_0x9000;", note
        body = lift_function(rows)
        assert [ln.strip() for ln in body] == ["return sub_0x9000(...);"], (
            note, list(body))                                   # a tail call (#588)
        assert body.calls == (("sub_0x9000", "tail", 0x9000, 1),), body.calls


def test_a_name_that_reads_as_something_else_is_not_printed_at_a_jump():
    """A name comes out of the file. A function a stranger named `L_0x1018` would print
    `goto L_0x1018;`, a jump to a label of the body, and one named `sub_0x5000` another
    address. Only a plain dotted name in ASCII that does not begin as one of the
    printer's own two spellings is printed at a jump, and any other keeps the address.
    Tier 3 asks again after it cuts a stub's name, which can cut to a label or to
    nothing (#359)."""
    from jadart.cfg import render_function
    from jadart.expr import lift_function

    def both(name):
        rows = _noted_509([("mov", "x3, x22"), ("b", "#0x9000", "  ; -> " + name)],
                          0x1000)
        body = lift_function(rows)
        # Tier 3 prints the jump as the tail call it is (#588), and the name in it.
        three = body[-1].strip()
        assert three.startswith("return ") and three.endswith("(...);"), three
        assert body.calls[0][0] == three[len("return "):-len("(...);")], body.calls
        return (render_function(rows, show=None)[-1].strip(),
                "goto " + three[len("return "):-len("(...);")] + ";")

    for name in ("L_0x1018", "sub_0x5000", "sub_0xABCD", "0x5000", "<unresolved>",
                 "a b", "x;y", "Foo.bar; //", "L_0x1018;", "9lives", "f(x)", "",
                 "L_0x1018.", "L_0x1018.a", "sub_0x5000.x", "L_0x1018~", "L_0x1018@1",
                 "L_0x1018$", "L_0x1018g", "get:x", "<anonymous closure>",
                 "\uff2c_0x1018", "caf\u00e9"):
        assert both(name) == ("goto sub_0x9000;",) * 2, name
    for name in ("Foo.bar", "_onPressed@19445826", "match~", "$async", "L_0x", "sub_0"):
        assert both(name) == (f"goto {name};",) * 2, name
    for name, terse in (("_iso_stub_L_0x1018Stub", "L_0x1018"), ("_iso_stub_", ""),
                        ("_iso_stub_sub_0x5000Stub", "sub_0x5000"),
                        ("_iso_stub_L_0x1018.aStub", "L_0x1018.a"),
                        ("x_iso_stub_L_0x1018", "xL_0x1018")):
        want = "goto sub_0x9000;" if terse != "xL_0x1018" else "goto xL_0x1018;"
        assert both(name) == (f"goto {name};", want), (name, terse)


def test_a_field_read_a_label_would_drop_is_named_on_each_way_into_it():
    """With the loop in an `if` arm and the label after the `if`, a way into the
    label does not pass the lines above the loop: a name made there would be set on
    some ways in and not the rest, so none is made. The label still drops what
    reads memory, and it read the register, `return t1 + x11;`. A register the
    code under the label reads is bound to the label's own name instead, as one
    the ways in disagree about is, and each way in writes what it holds: the field,
    read again where no store came between, or what that way set (#506)."""
    src = _LABEL_506 % "stur x12, [x3, #0x33]\n"
    arm = src.replace("mov x12, #0\n", "mov x12, #0\ntbz x4, #0, LJ\n")
    for on in (True, False):
        got = _lift_485(_checks_485(arm, on))
        assert got.count("t1 = x3.field_0x18;") == 2 and "return t2 + t1;" in got, got
        assert not any(re.search(r"\bx11\b", ln) for ln in got), got
        got = _lift_485(_checks_485(_LABEL_506 % "stur x12, [x3, #0x33]\nmov x11, #6\n",
                                    on))
        assert "t1 = x3.field_0x18;" in got and "t1 = 6;" in got, got
        assert "return t2 + t1;" in got, got


def test_a_stack_check_slow_path_after_a_throw_prints_no_label_and_no_goto():
    """A stack check's slow path laid out after a throw was placed by the step past
    the trap, and with its call to the stub dropped it printed as a label holding only
    a goto back, and the row it went back to took a label too: `L_0x35e4: goto
    L_0x35d8;` closed throwWithStackTrace, and 853 of the 4,062 goto targets on the
    clean fixture were such a jump back. The path is the rows strip_boilerplate cuts,
    which print nothing after a `ret`; after a throw they print nothing either, in each
    shape the strip cuts: the stub that keeps the FPU registers, a frame pushed around
    the call, and the stub's entry called through the thread, which printed `throw
    THR.field_0x240(...);` under a second copy of the throw (#423)."""
    rows = [("stp", "x29, x30, [x15, #-0x10]!"), ("mov", "x29, x15"),
            ("sub", "x15, x15, #0x10"), ("ldr", "x16, [x26, #0x48]"), ("cmp", "x15, x16"),
            ("b.ls", "#0x1024"), ("stp", "x2, x1, [x15]"),
            ("bl", "#0x102c", "  ; -> _throw@0150898"), ("brk", "#0"),
            ("bl", "#0x9000", _STACK_424), ("b", "#0x1018")]
    assert _lift_noted(rows) == ["throw _throw@0150898(x1, x2);"], _lift_noted(rows)
    frame = ("stp x29, x30, [x15, #-0x10]!\nmov x29, x15\nbl SOVF\nmov x15, x29\n"
             "ldp x29, x30, [x15], #0x10\n")
    for slow in ("bl SOVF\n", "bl SOVFF\n", frame, "ldr x30, [x26, #0x240]\nblr x30\n"):
        for end in ("bl THROW\n", "brk #0\n", "bl RANGE\n"):
            got = _lift_485(_CHECK_423 + "mov x0, x1\n" + end + "S:\n" + slow + "b B")
            want = {"bl THROW\n": ["throw x1;"], "brk #0\n": [],
                    "bl RANGE\n": ["throw RangeError();"]}[end]
            assert got == want, (slow, end, got)


def test_a_jump_through_a_thread_slot_is_the_tail_call_to_the_stub_it_holds():
    """A type-testing stub hands what it cannot decide to SlowTypeTest by jumping
    through the Thread's slot for its entry point, `ldr x16, [x26, #0x280]; br x16` in
    3.12.2, and the miss handler at a monomorphic entry does the same through
    SwitchableCallMiss's. Both printed the raw line and the slot by offset, `br x16   //
    x16 holds THR.field_0x280`, 512 lines on each fixture. The jump is the tail call to
    the stub and reads as a jump to one does, `goto SlowTypeTest;` (#359), through any
    register, through a copy of the thread, a copy or a spill of the word, an `ldur` or
    the second word of an `ldp`, and with the load blocks above the jump. `lift -j`
    lists it as a tail call (#365)."""
    from jadart.expr import lift_function
    thread = _thread_365()

    def lift(src):
        return _lift_noted(_rows_485(src), thread=thread)
    for src, want in (
            ("ldr x16, [x26, #0x280]\nbr x16\n", "SlowTypeTest"),
            ("ldr x16, [x26, #0x258]\nbr x16\n", "SwitchableCallMiss"),
            ("ldr x3, [x26, #0x228]\nbr x3\n", "AllocateObject"),
            ("ldr x4, [x26, #0x238]\nbr x4\n", "AllocateObjectSlow"),
            ("mov x25, x26\nldr x16, [x25, #0x280]\nbr x16\n", "SlowTypeTest"),
            ("ldr x16, [x26, #0x280]\nmov x17, x16\nbr x17\n", "SlowTypeTest"),
            ("ldur x16, [x26, #0x280]\nbr x16\n", "SlowTypeTest"),
            ("ldp x16, x17, [x26, #0x278]\nbr x17\n", "SlowTypeTest"),
            ("ldr x16, [x26, #0x280]\nstr x16, [x15, #-8]!\nldr x17, [x15], #8\n"
             "br x17\n", "SlowTypeTest"),
            ("ldr x16, [x26, #0x280]\ncbz x0, L1\nmov x1, #1\nL1:\nbr x16\n",
             "SlowTypeTest")):
        assert lift(src) == [f"return {want}(...);"], (src, lift(src))     # #588
    got = lift("cbz x0, L1\nldr x16, [x26, #0x280]\nbr x16\nL1:\nret\n")
    assert got == ["if (x0 != 0) {", "return SlowTypeTest(...);", "} else {",
                   "return x0;", "}"], got
    body = lift_function([(0x1000 + 4 * i, *r, "") for i, r in enumerate(
        _rows_485("ldr x16, [x26, #0x280]\nbr x16\n"))], thread=thread)
    assert body.calls == (("SlowTypeTest", "tail", None, 1),), body.calls


def test_a_jump_through_what_is_no_longer_the_slot_word_stays_the_raw_line():
    """What `goto` claims is that the register holds the word the slot holds, read
    whole. A register written since, the thread register written before the read, four
    bytes of the slot (which spell as the whole word does), a Smi tag of it, the Code
    the word points at, and a join of two slots each keep the raw line and its note,
    as does a slot the release does not name and a call through one (#365)."""
    thread = _thread_365()

    def lift(src):
        return _lift_noted(_rows_485(src), thread=thread)
    for src, want in (
            ("ldr x16, [x26, #0x288]\nbr x16\n", "x16 holds THR.field_0x288"),
            ("ldr x16, [x26, #0x280]\nmov x16, x0\nbr x16\n", "x16 holds x0"),
            ("ldr x26, [x0, #7]\nldr x16, [x26, #0x280]\nbr x16\n",
             "x16 holds x0.field_0x8.field_0x280"),
            ("ldr w16, [x26, #0x280]\nbr x16\n", "x16 holds THR.field_0x280"),
            ("ldr x16, [x26, #0x280]\nsbfiz x16, x16, #1, #0x1f\nbr x16\n",
             "x16 holds THR.field_0x280.toSigned(31) << 1"),
            ("ldr x9, [x26, #0x280]\nldr x16, [x9, #7]\nbr x16\n",
             "x16 holds THR.field_0x280.field_0x8")):
        assert lift(src) == [f"br x16   // {want}"], (src, lift(src))
    got = lift("cbz x0, L1\nldr x16, [x26, #0x280]\nb L2\nL1:\n"
               "ldr x16, [x26, #0x258]\nL2:\nbr x16\n")
    assert got[-1] == "br x16   // x16 holds t0", got
    got = lift("ldr x30, [x26, #0x280]\nblr x30\nret\n")
    assert got == ["return THR.field_0x280(...);"], got


#: A loop in an `if`, a second way out of the loop to the code after the `if`, and the
#: label that code carries: what `_evaluateAt`'s caller at 0x1542e4 on the clean
#: fixture prints, cut down.
_BREAK_TEXT = ["  if (a) {", "    return 1;", "  } else {", "    while (true) {",
               "      if (b) {", "        goto L_0x40;   // a note", "      }",
               "      t0 += 1;", "    }", "  }", "  L_0x40:", "  return 2;"]


def test_a_goto_out_of_the_statement_its_label_follows_prints_as_a_break():
    """`goto L;` to the label right after the statement it stands in is what Dart
    writes `break L;` for, with the label on the statement. It printed as a goto, the
    one jump Dart cannot read. The lines stay as they were but for the label."""
    from jadart.expr import label_breaks
    new = label_breaks(_BREAK_TEXT)
    assert new == ["  L_0x40: if (a) {", "    return 1;", "  } else {",
                   "    while (true) {", "      if (b) {",
                   "        break L_0x40;   // a note", "      }", "      t0 += 1;",
                   "    }", "  }", "  return 2;"], new
    # a goto to the label right before the loop it stands in is a continue
    loop = ["  L_0x10:", "  while (true) {", "    while (true) {", "      if (a) {",
            "        goto L_0x10;", "      }", "      if (b) break;", "    }",
            "    return 0;", "  }"]
    assert label_breaks(loop) == ["  L_0x10: while (true) {", "    while (true) {",
                                  "      if (a) {", "        continue L_0x10;",
                                  "      }", "      if (b) break;", "    }",
                                  "    return 0;", "  }"], label_breaks(loop)


def test_guard_a_goto_dart_has_no_statement_for_stays_a_goto():
    """A label stays a line of its own, with every goto to it, where one of them is
    not in the statement: a second goto from before the statement, from after the
    label, or one printed inside another line. So does a label a line stands between
    it and the brace, and one after a brace that closes no `if` or loop."""
    from jadart.expr import label_breaks
    for at, line in ((0, "  goto L_0x40;"), (12, "  goto L_0x40;"),
                     (0, "  if (c) goto L_0x40;"), (10, "  t1 = 0;")):
        text = list(_BREAK_TEXT)
        text.insert(at, line)
        assert label_breaks(text) == text, (at, line)
    backward = ["  L_0x10:", "  t0 = 1;", "  while (true) {", "    goto L_0x10;", "  }"]
    assert label_breaks(backward) == backward
    unused = ["  if (a) {", "    return 1;", "  }", "  L_0x40:", "  return 2;"]
    assert label_breaks(unused) == unused


@_gotos_kept
def test_a_value_the_joined_tests_carry_to_a_label_is_named_on_both_ways():
    """Two tests in a loop that both leave for the store, joined as one condition, and
    the loop's own exit that adds 100 on its way there. The goto the joined `if` prints
    is the way in of each test, so the value x8 holds is named before it: heard of the
    last test alone, the label read x8 bare and the add was printed nowhere (#425)."""
    got = [ln.strip() for ln in _lift_485(
        "mov x4, #0\nmov x8, #0\nLH:\ncmp x4, #20\nb.ge LE\ncmp x4, x5\nb.eq LF\n"
        "cmp x4, x6\nb.eq LF\nadd x8, x8, #1\nadd x4, x4, #1\nb LH\nLE:\n"
        "add x8, x8, #100\nLF:\nstur x8, [x20, #0x17]\nret\n")]
    at = got.index("if (t0 == x5 || t0 == x6) {")
    assert got[at + 1:at + 3] == ["t2 = t1;", "goto L_0x1030;"], got
    assert got[-4:] == ["t2 = t1 + 100;", "L_0x1030:", "x20.field_0x18 = t2;",
                        "return x0;"], got


def test_a_label_printed_past_a_return_reads_what_its_dominator_left():
    # A goto out of a loop past a joined test, to a label printed after the `return`:
    # the label was walked from its own registers, and read x9 bare, where every way in
    # carries the `x1 + 5` the block before the loop put there. _tryParseDouble in the
    # clean build printed `x3` and `x2` for its arguments this way (#425).
    from jadart.expr import lift_function
    rows = [("add", "x9, x1, #5"), ("mov", "x4, #0"), ("cmp", "x4, #20"),
            ("b.ge", "#0x24"), ("cmp", "x4, x5"), ("b.ne", "#0x2c"),
            ("cbnz", "x6, #0x2c"), ("add", "x4, x4, #1"), ("b", "#0x8"),
            ("mov", "x0, #0"), ("ret", ""), ("stur", "x9, [x20, #0x17]"), ("ret", "")]
    body = [ln.strip() for ln in lift_function(
        [(i * 4, *r, "") for i, r in enumerate(rows)])]
    assert "x20.field_0x18 = x1 + 5;" in body, body


@_gotos_kept
def test_a_dead_section_into_a_label_past_a_return_keeps_its_names():
    # L_0x44 is printed past a return, and the section at 0x3c that no edge reaches
    # falls into it too. That section is printed apart, so the join does not wait on it
    # to write the name: it printed `x4` there for the count the loop carried (#425).
    from jadart.expr import lift_function
    rows = [("mov", "x4, #0", ""), ("mov", "x8, #0", ""), ("add", "x9, x2, #3", ""),
            ("cmp", "x4, #8", ""), ("b.ge", "#0x34", ""), ("cbz", "x1, #0x20", ""),
            ("cmp", "x4, x5", ""), ("b.eq", "#0x44", ""), ("cmp", "x4, x6", ""),
            ("b.eq", "#0x44", ""), ("add", "x8, x8, #1", ""), ("add", "x4, x4, #1", ""),
            ("b", "#0xc", ""), ("stur", "x8, [x20, #0x17]", ""), ("ret", "", ""),
            ("mov", "x9, #0x4d", ""), ("b", "#0x44", ""),
            ("stur", "x9, [x20, #0x1f]", ""), ("stur", "x4, [x20, #0x27]", ""),
            ("ret", "", "")]
    body = "\n".join(lift_function([(i * 4, *r) for i, r in enumerate(rows)]))
    label = body.split("L_0x44:")[1].split("// reached")[0]
    assert "x20.field_0x28 = x4;" not in label, body


@_gotos_kept
def test_a_label_past_a_return_takes_no_role_register_from_its_dominator():
    # x21 is DISPATCH. The block before the loop set it to x2 and a block between
    # set it again, which `_join_kill` does not count for a role: the label read the
    # dominator's x2 where main printed the role (#425).
    from jadart.expr import lift_function
    rows = [("mov", "x4, #0", ""), ("mov", "x8, #0", ""), ("mov", "x21, x2", ""),
            ("mov", "x23, x3", ""), ("cmp", "x4, #8", ""), ("b.ge", "#0x50", ""),
            ("cbz", "x1, #0x34", ""), ("mov", "x21, x3", ""), ("mov", "x23, x2", ""),
            ("cmp", "x4, x5", ""), ("b.eq", "#0x58", ""), ("cmp", "x8, x7", ""),
            ("b.eq", "#0x6c", ""), ("cmp", "x4, x6", ""), ("b.eq", "#0x58", ""),
            ("cmp", "x8, x3", ""), ("b.eq", "#0x6c", ""), ("add", "x8, x8, #1", ""),
            ("add", "x4, x4, #1", ""), ("b", "#0x10", ""),
            ("stur", "x8, [x20, #0x17]", ""), ("ret", "", ""),
            ("stur", "x9, [x20, #0x1f]", ""), ("stur", "x4, [x20, #0x27]", ""),
            ("stur", "x21, [x20, #0x2f]", ""), ("stur", "x23, [x20, #0x37]", ""),
            ("ret", "", ""), ("stur", "x9, [x20, #0x47]", ""),
            ("stur", "x4, [x20, #0x4f]", ""), ("stur", "x8, [x20, #0x67]", ""),
            ("stur", "x21, [x20, #0x2f]", ""), ("stur", "x23, [x20, #0x37]", ""),
            ("ret", "", "")]
    body = "\n".join(lift_function([(i * 4, *r) for i, r in enumerate(rows)]))
    assert "x20.field_0x30 = x2;" not in body.split("L_0x6c:")[1], body


def test_a_field_read_a_goto_back_stores_over_is_one_name_on_each_way_in():
    """x10 holds a field read made before the outer loop, and nothing writes it again,
    while the way back that a block past the `ret` takes stores to that field. Main
    read the field under the label the goto went back to, after the store, and ran on
    forever in 23 of 40 entry states. The meet at the head drops a value that reads
    memory a way in may store over, and such a register is named on every way in, as
    one the ways disagree about is. The first walk tags it at the label, so the count
    of the walks to make does not take the name for lost on the goto that hands it on
    as it is (#504)."""
    got = _lift_485("and x5, x5, #7\nand x6, x6, #7\n"
                    "mov x7, #0\nldur x10, [x3, #0x1f]\nL1:\n"
                    "cmp x7, x5\nb.ge LX\nadd x7, x7, #1\nmov x8, #0\nL2:\ncmp x8, x6\n"
                    "b.ge L1\nadd x8, x8, #1\ncmp x8, #2\nb.eq Lo\nb L2\nLX:\n"
                    "stur x10, [x3, #0xf]\nstur x7, [x3, #0x17]\nmov x0, #0\nret\nLo:\n"
                    "stur x8, [x3, #0x1f]\nb L1\n")
    at = got.index("L_0x1010:")
    assert got[at - 2:at + 1] == ["t0 = x3.field_0x20;", "t1 = 0;", "L_0x1010:"], got
    assert "x3.field_0x10 = t0;" in got, got
    assert got[-3:] == ["x3.field_0x20 = t3;", "t1 = t2 + 1;", "goto L_0x1010;"], got


@_gotos_kept
def test_a_goto_that_copies_no_name_still_names_the_value_its_target_reads():
    """The goto's target reads x0, loaded through x6 at the index x3 holds, and not x3:
    the loop's `t0 += 1;` before the goto is a copy nothing reads, and goes (#504). The
    value in x0 is spelled with t0 and with x6's name, which the loop drops for the
    entry value it never changed, so the target cannot see either declared. Written out
    at the goto while it means what it says, it reads as `t2`; handed on as it was, the
    target dropped it and returned `x0 + 7`, the x0 the function came in with."""
    got = _lift_485("cbz x20, LT0\nmov x3, #0\nL1:\ncmp x3, x4\nb.ge Lout\n"
                    "add x3, x3, #1\nmov x9, x6\nmov x6, x9\n"
                    "ldr x0, [x6, x3, lsl #3]\ncmp x0, x5\n"
                    "b.eq Lg\nb L1\nLout:\nmov x0, #0\nret\nLg:\nadd x0, x0, #7\nret\n"
                    "LT0:\nbl THROW\n")
    (at,) = _jumps_to(got, "L_0x1034")
    assert got[at - 1] == "t2 = x6[t0 + 1];", got
    assert got[_lands_at(got, "L_0x1034")] == "return t2 + 7;", got


def test_a_goto_that_puts_a_register_back_keeps_what_the_other_way_set():
    """The same where a goto is one of the ways in: the block under the label stores 6
    from one branch and the argument read back from its slot from the other. The way that
    read it back was taken to have lost the register, so the label had no name for it and
    the block stored `x1` for both."""
    got = _lift_485("""
        stp x29, x30, [x15, #-16]!
        mov x29, x15
        sub x15, x15, #16
        stur x1, [x29, #-8]
        cbz x2, LA
        mov x1, #6
        cbz x3, LT
        stur x1, [x20, #7]
        b LJ
        LA:
        ldur x1, [x29, #-8]
        cbz x4, LT
        stur x1, [x20, #15]
        b LJ
        LT:
        stur x1, [x20, #23]
        bl #0x9000
        LJ:
        mov x15, x29
        ldp x29, x30, [x15], #16
        ret
    """)
    at = next(i for i, ln in enumerate(got) if ln.startswith("L_0x"))
    assert got[at - 1:at + 2] == ["t0 = 6;", got[at], "x20.field_0x18 = t0;"], got
    assert got[got.index(f"goto {got[at][:-1]};") - 1] == "t0 = x1;", got


def _rows_425(at):
    """Four stores of x19 into x20 from offset `at`: a block too long to copy."""
    return "\n".join(f"stur x19, [x20, #{at + 8 * n}]" for n in range(4))


def test_a_label_names_what_the_label_before_it_lost():
    """Three labels in a row in a loop that counts x23 down. The first gives the count a
    name, which the ways into the second that do not come by it never set, so it is lost
    there and the second asks for a name of its own. The third was handed the bare
    register with nothing to say a label had lost it, asked for none, and the loop
    started its count over on every trip, `t0 = x23;`."""
    got = _lift_485(f"""
        LH:
        cbz x23, LX
        sub x23, x23, #1
        cbz x4, LC
        tbz w4, #4, LA
        cbnz x19, LB
        tbz w2, #0, LX
        cbnz x4, LB
        LA:
        {_rows_425(7)}
        LB:
        {_rows_425(39)}
        LC:
        {_rows_425(71)}
        b LH
        LX:
        ret
    """)
    assert "t0 = x23;" not in got, got
    assert sum(ln.endswith("= t0 - 1;") for ln in got) == 5, got


def test_a_register_tagged_on_one_way_in_is_not_lost_at_a_label():
    """As above, where a goto makes the join and not an `if`: the edge that holds the
    tagged register was taken for one with no value for the name. Two labels that lead to
    each other, and one past a move of the register to itself, lost it one step on."""
    tag = "x0.toSigned(31) << 1;"
    two = _lift_485("""
        cbz x6, LB
        sbfiz x0, x0, #1, #0x1f
        tbz x6, #0, LJ
        LB:
        tbnz x8, #1, LJ
        LJ:
        ret
        """)
    moved = _lift_485("""
        mov x0, x0
        cbz x6, LB
        sbfiz x0, x0, #1, #0x1f
        tbnz x6, #1, LJ
        LB:
        stur x1, [x20, #7]
        stur x1, [x20, #15]
        stur x2, [x20, #23]
        stur x2, [x20, #31]
        LJ:
        ret
        """)
    for got in (two, moved):
        assert {"t0 = " + tag, "t1 = " + tag, "t0 = x0;", "t1 = t0;"} <= set(got), got
        assert got[-1] == "return t1;", got
    rings = _lift_485("""
        tbnz x6, #1, LB
        sbfiz x2, x2, #1, #0x1f
        LA:
        tbz x8, #1, LB
        b LJ
        LB:
        tbz x8, #0, LA
        LJ:
        add x0, x2, #1
        ret
        """)
    assert "t0 = x2.toSigned(31) << 1;" in rings and "t1 = x2;" in rings, rings
    assert rings[-1] == "return t2 + 1;", rings


def test_a_short_block_that_jumps_out_prints_at_each_way_in():
    """A tail call out of the function leads nowhere in it either, and its jump prints
    after the copy as after the block: `return sub_0x9000(...);` (#588) at each
    branch, where tier 3 printed a label and a goto to it (#425)."""
    got = _lift_485(_LEAF_425.format(tail="b #0x9000\n"))
    assert got.count("return sub_0x9000(...);") == 2 and _no_gotos_425(got), got


def test_a_jump_out_through_a_register_prints_at_each_way_in():
    """The function this issue shows ends in `ldr x16, [x26, #0x280]` and `br x16`, as
    every type test stub does: a jump out whose target no row names. It is copied as one
    to an address is, and `goto L_0x8f4f8;` led to a line that says `goto SlowTypeTest;`
    on the clean fixture (#425)."""
    got = _lift_485(_LEAF_425.format(tail="ldr x16, [x26, #0x280]\nbr x16\n"))
    assert len([ln for ln in got if ln.startswith("br x16")]) == 2, got
    assert _no_gotos_425(got), got


def test_a_long_block_that_returns_keeps_its_label():
    """Eight rows are copied and nine are not (`_TAIL_COPY`): a return with more than
    that before it is read once, under its label. A row strip_boilerplate blanked
    prints nothing and is not counted: the five that box a result made a one-line
    `return t6;` too long to copy (#425)."""
    for rows, blank, copied in ((8, 0, True), (9, 0, False), (8, 5, True)):
        tail = "stur x4, [x3, #0x27]\n" * (rows - 1) + "nop\n" * blank + "ret\n"
        got = _lift_485(_LEAF_425.format(tail=tail))
        assert _no_gotos_425(got) is copied, (rows, got)


def test_what_is_left_of_a_label_after_its_gotos_are_copied_reads_its_own_way_in():
    """Three ways into LJ: two branches out of a loop, and the code after the loop
    falling in. Copied in the text alone, both gotos went and the graph still had them
    lead to LJ, so it waited for names from ways that were gone and printed
    `x3.field_0x58 = x4;`, the x4 from before the loop, where the machine stores the
    one the loop loaded. Each copy is a block of its own in the graph, with the edges
    its goto stood for, and LJ has the one way in that is left (#425)."""
    got = _lift_485("""
        mov x2, #5
        ldur x8, [x3, #0x1f]
        mov x7, #0
        LH:
        ldur x4, [x3, #0xf]
        cbz x4, LA
        cbz x6, LB
        cmp x7, x5
        b.ge LE
        add x7, x7, #1
        mov x2, x7
        mov x8, x7
        b LH
        LE:
        stur x8, [x3, #0x4f]
        LJ:
        stur x4, [x3, #0x57]
        stur x2, [x3, #0x5f]
        ret
        LA:
        b LJ
        LB:
        mov x2, x8
        b LJ
    """)
    stores = [ln for ln in got if ln.startswith(("x3.field_0x58 =", "x3.field_0x60 ="))]
    assert len(stores) == 6, got
    assert "goto L_0x1034;" not in got and "L_0x1034:" not in got, got
    assert not [ln for ln in stores if re.search(r"= x\d+;", ln)], got


def test_a_label_its_copies_emptied_does_not_end_the_body():
    """Three loops, the outer one closed by a goto from past the inner two. Nothing
    breaks out of the middle one, so the goto after it to a return never runs. With
    every way into that return printed at its branch, the goto and the label it names
    were left, a block no edge reaches in the middle of the body, and the walk took it
    for the start of the sections after the body: the outer loop's `t0 = t1 - 1;` went
    and it never ended (#425). They go with the last edge."""
    body = """
        and x23, x5, #3
        LH:
        and x24, x4, #3
        LM:
        and x25, x4, #3
        LI:
        cbz x25, LT
        cbz x25, LR
        cbnz x25, LN
        ret
        LN:
        cbnz x4, LT
        b LI
        LT:
        cbz x24, LO
        sub x24, x24, #1
        b LM
        LO:
        cbz x23, LR
        sub x23, x23, #1
        b LH
        LR:
        """
    got = _lift_485(body + "ret\n")
    count = [m.group(1) for ln in got if (m := re.fullmatch(r"(t\d+) = t\d+ - 1;", ln))]
    assert count and f"var {count[0]};" in got, got
    assert f"{count[0]} = x5 & 3;" in got and got.count("return x0;") == 3, got
    for ln in got:
        assert not ln.startswith("goto L_") or ln[5:-1] + ":" in got, (ln, got)
    got = _lift_485(body + "b #0x9000\n")
    assert got.count("return sub_0x9000(...);") == 2, got               # #588
    assert got.count("return x0;") == 1, got


def test_a_label_only_dead_code_still_names_does_not_end_the_body():
    """The jump out at LT has a copy at each way in from the body, and a test nothing
    leads to, the last row, branches to it as well. Kept for that one, its label stood in
    mid body, and the goto back to the head of the outer loop, past it, wrote none of the
    names that loop carries: its counter went and it never ended (#425). The store keeps
    the two ways to L3 apart, which no fold may step inside a condition (#592)."""
    got = _lift_485("""
        cbz x24, L5
        b L3
        LT:
        b #0x9000
        L5:
        and x19, x3, #3
        LH:
        cbz x19, LT
        sub x19, x19, #1
        LI:
        cbz x23, LN
        sub x23, x23, #1
        cbz x3, L3
        stur x6, [x20, #39]
        cbz x3, L3
        b LI
        LN:
        b LH
        L3:
        b #0x9100
        cbz x25, LT
        """)
    count = [m.group(1) for ln in got if (m := re.fullmatch(r"(t\d+) = t\d+ - 1;", ln))]
    assert count and f"{count[0]} = x3 & 3;" in got, got
    for ln in got:
        assert not ln.startswith("goto L_") or ln[5:-1] + ":" in got, (ln, got)


def test_a_copy_that_saves_no_goto_is_put_back():
    """The branch back at L4 goes on to a `ret` a loop leaves to as well. A copy of it
    would go on to that same goto, so it saves none, and the block stays where it is, with
    the `ret` as its own copy (#425)."""
    got = _lift_485("""
        cbnz x6, L2
        cbz x6, L1
        b L3
        L2:
        cbz x24, L5
        cbz x4, L6
        b L7
        L6:
        ret
        L7:
        b L2
        L5:
        L3:
        b L6
        L1:
        ldur x3, [x20, #7]
        """)
    # one jump is left, out of the `if` to the code after it: a `break L_0x1020;`
    assert len(_jumps_to(got, r"L_0x[0-9a-f]+")) == 1, got
    assert len(_jumps_to(got, "L_0x1020")) == 1, got
    assert got.count("return x0;") == 2, got
    assert _lands_at(got, "L_0x1020") == len(got) - 1, got


def test_no_goto_names_the_address_of_a_copy():
    """A copy stands at an address no row has. Laid out with a copy of the `ret` for each
    goto to it, two branches lead to one of them, by a goto: that would print its label,
    `L_0x1000000000000:`, so the copy is put back (#425)."""
    got = _lift_485("""
        cbnz x1, LR
        cbz x2, LB
        cbnz x3, LA
        ret
        LA:
        cbz x6, LC
        cbz x7, LR
        b LD
        LC:
        cbnz x8, LR
        LD:
        ldur x3, [x20, #31]
        LB:
        sub x25, x25, #1
        LR:
        ret
        """)
    assert not [ln for ln in got if re.search(r"L_0x[0-9a-f]{7}", ln)], got


def test_a_copy_that_goes_on_to_a_goto_is_put_back():
    """Two lone branches lead on to the last `ret`. A copy of the first went on to a goto
    to the next, which saves none. With it put back, the next is copied and no goto is
    left (#425)."""
    got = _lift_485("""
        cbz x23, LR
        cbnz x1, LC
        cbz x2, LA
        cbnz x25, LT
        cbz x3, LB
        LA:
        stur x23, [x20, #31]
        LB:
        b LC
        LC:
        b LR
        LR:
        ret
        LT:
        ret
        """)
    assert _no_gotos_425(got), got


def test_copies_are_kept_only_where_they_leave_fewer_gotos():
    """The branch back to L2 is the one goto. With a copy of L2 on the way in the rows
    from L3 make a loop, and a goto leads out of that: one for one, and so the body is
    printed as it was (#425)."""
    got = _lift_485("""
        tbz w0, #4, L2
        b L3
        L2:
        nop
        L3:
        cbnz x23, L5
        L4:
        ret
        L5:
        cbz x0, L2
        cbz x23, L4
        ret
        """)
    assert not any(ln.startswith("while") for ln in got), got
    assert len([ln for ln in got if ln.startswith("goto L_")]) == 1, got


def test_the_ways_to_a_goto_are_the_blocks_the_statements_prove():
    """A copy takes the edges its goto stands for, so those are read off the statements
    (`_came_from`), and where they do not say, at a label or with no test before an arm,
    the goto stays (#425)."""
    from jadart.expr import _came_from
    arm = [("goto", 16)]
    stmts = [("asm", 4), ("if", "x2 == 0", arm, []), ("asm", 8), ("goto", 16)]
    up = {id(arm): (stmts, 1, True)}
    assert _came_from(arm, 0, up) == {4} and _came_from(stmts, 3, up) == {8}
    assert _came_from([("asm", 8), ("label", 4), ("goto", 16)], 2, {}) is None
    assert _came_from(arm, 0, {}) is None
    # Both arms of an `if` falling to one goto are two ways in. One with nothing in it is
    # the test's own edge, and is not proven with no test before it.
    both = [("asm", 0), ("if", "x1 == 0", [("asm", 8)], [("asm", 4)]), ("goto", 16)]
    assert _came_from(both, 2, {}) == {4, 8}
    one = [("asm", 0), ("if", "x1 == 0", [("asm", 8)], []), ("goto", 16)]
    assert _came_from(one, 2, {}) == {0, 8}
    assert _came_from(one[1:], 1, {}) is None
    # Nothing runs on from a return, and past a loop the ways in are its breaks.
    left = [("asm", 0), ("if", "x1 == 0", [("asm", 8), ("exit", 0x9000)], [("asm", 4)]),
            ("goto", 16)]
    assert _came_from(left, 2, {}) == {4}
    inner = [("asm", 4), ("if", "x2 == 0", [("break",)], [])]
    loop = [("loop", 4, inner), ("goto", 16)]
    up = {id(inner[1][2]): (inner, 1, True), ("break", id(inner)): [(inner[1][2], 0)]}
    assert _came_from(loop, 1, up) == {4}
    assert _came_from([("loop", 4, [("asm", 4)]), ("goto", 16)], 1, {}) == set()


def test_a_label_past_a_boxed_value_names_it_and_asks_nothing_of_the_slow_path():
    """x0 is x3 tagged at LJ, on the way through LB and on the copy of LB in the loop. The
    path that allocates a Mint leads to LJ too. It is never printed, and while the label
    waited for it to write its name x0 was printed as it is: `t7 = x0;` (#425). The store
    keeps the first two ways to LB apart (#592)."""
    got = _lift_485("""
        LH:
        cmp x5, x6
        b.ge LX
        cbnz x7, LB
        stur x9, [x20, #7]
        cmp x6, #3
        b.le LB
        stur x1, [x20, #15]
        cmp x6, #9
        b.hs LT
        cbnz x8, LB
        b LN
        LB:
        sbfiz x0, x3, #1, #0x1f
        cmp x3, x0, asr #1
        b.eq LJ
        bl MINT
        stur x3, [x0, #7]
        LJ:
        stp x0, x9, [x15, #-16]!
        LN:
        b LH
        LX:
        ret
        LT:
        bl CALL
        """)
    assert sum(ln.endswith(" = x3 << 1;") for ln in got) == 2, got
    assert not any(ln.endswith(" = x0;") and ln != "var t0 = x0;" for ln in got), got


def test_guard_a_label_keeps_its_names_when_the_body_is_walked_again():
    """Guard. The row past `b LH` is a section no edge reaches, leading to LB, whose label
    does not wait for it to write x0. The body is walked again once the loop's unread
    names are known, and the label has to know the section then too: it lost its name on
    that walk, and the `return` printed x24 (#425)."""
    got = _lift_485("""
        and x24, x1, #3
        LH:
        cbz x24, LC
        sub x24, x24, #1
        cbz x23, LB
        mov x1, #2
        b LH
        cbz x2, LC
        LB:
        mov x2, #9
        LC:
        mov x1, x1
        mov x0, x24
        ret
        """)
    assert [ln for ln in got if ln.startswith("return ")][0] == "return t2;", got
    assert got.count("t2 = t1;") == 2, got


def test_a_return_moves_to_a_goto_only_where_that_is_every_way_into_it():
    """One goto out of a loop to a return is where the return prints. Not where the block
    has another way in, falls under a note, which the machine comes into by no edge, or is
    an entry (#425)."""
    from jadart import expr
    from jadart.cfg import Block
    blocks = {4: Block(4, [(4, "cbz", "x2, #16", "")], succ=[16, 8]),
              8: Block(8, [(8, "b", "#4", "")], succ=[4]),
              16: Block(16, [(16, "ret", "", "")])}

    def moves(head=(), stay=frozenset(), ways=frozenset({4})):
        stmts = [("loop", 4, [("asm", 4), ("if", "x2 == 0", [("goto", 16)], []),
                              ("asm", 8)]), *head, ("label", 16), ("asm", 16)]
        return expr._moves(blocks, 16, expr._goto_sites(stmts), stay, {16: ways})
    assert moves() and not moves(head=[("note", "n")])
    assert not moves(stay={16}) and not moves(ways={4, 8})


def test_a_value_code_no_edge_reaches_goes_to_as_well_keeps_its_label():
    """The row that sets 9 goes on into LT, which two branches that set 5 and 6 go to.
    With one of those copied, the label was the 5's own block, below the line that names
    it, and the section's 9 was set nowhere (#425)."""
    got = _lift_485("cbz x1, LA\nmov x4, #5\ncbz x2, LT\nb LJ\nLA:\nmov x4, #6\n"
                    "cbz x5, LT\nb LJ\nmov x4, #9\nLT:\nmov x0, x4\nLJ:\n"
                    "stur x0, [x3, #0xf]\nret\n")
    at = got.index("t0 = 9;")
    assert got[at + 1].startswith("goto L_0x1020;"), got
    assert got[got.index("L_0x1020:") + 1] == "t1 = t0;", got


@_gotos_kept
def test_guard_591_goto_joins_that_store_q0_take_no_more_walks_as_they_grow():
    # A guard on the cost, which passes on main: the goto joins of
    # `test_naming_goto_joins_takes_no_more_walks_as_they_grow`, each way in losing d0
    # at a stub's call, with q0 stored after them. The q0 a join names for a value
    # nobody knows, forgotten on a path that did not declare it, leaves d0 what it was
    # and not bare, so no join loses d0 and the walks do not grow (#591).
    import jadart.expr as expr
    from jadart.expr import lift_function
    init, made = expr.Lifter.__init__, [0]
    stub = "  ; -> _iso_stub_AllocateDoubleStub"

    def counted_init(self, *args, **kw):
        made[0] += 1
        return init(self, *args, **kw)

    def walks(n):
        rows = [("ldur", "d0, [x0, #7]", "")]
        for _ in range(n):
            at = len(rows)
            rows += [("cbz", f"x1, #{(at + 5) * 4:#x}", ""),
                     ("str", "q0, [x15, #-0x10]!", ""), ("bl", "#0x100000", stub),
                     ("ldr", "q0, [x15], #0x10", ""),
                     ("cbz", f"x2, #{(at + 6) * 4:#x}", ""), ("add", "x4, x4, #1", "")]
        rows += [("stur", "d0, [x11, #15]", ""), ("stur", "q0, [x11, #31]", ""),
                 ("stur", "x4, [x11, #47]", ""), ("ret", "", "")]
        made[0] = 0
        lift_function([(i * 4, mn, op, note) for i, (mn, op, note) in enumerate(rows)])
        return made[0]

    expr.Lifter.__init__ = counted_init
    try:
        few, many = walks(20), walks(80)
        assert few == many <= 3, (few, many)
    finally:
        expr.Lifter.__init__ = init


# --- a jump out of the function is the call it tail calls (#588) ---

def test_a_jump_to_a_function_prints_the_call_it_tail_calls():
    """A `b` out of the function to another one is the call to it, which hands its
    result back to this function's caller. It printed `goto foo;` and dropped the
    arguments the rows had set up for it. It prints what `bl foo; ret` prints there,
    as the return, with the same argument list (#588)."""
    from jadart.expr import lift_function
    jump = _lift_485("add x0, x1, #1\nb CALL\n")
    assert jump == ["return foo(...);"], jump
    assert jump == _lift_485("add x0, x1, #1\nbl CALL\nret\n")
    # A callee whose arity is known gets the list a `bl` to it gets.
    ar = _callee_358(2, ("x1", "x2"))

    def lift(tail):
        rows = [("mov", "x1, #7"), ("add", "x2, x1, #2")] + tail
        return lift_function([(i * 4, mn, op, "  ; -> bar" if mn[0] == "b" else "")
                              for i, (mn, op) in enumerate(rows)], arity=ar)
    jump, call = lift([("b", "#0x100")]), lift([("bl", "#0x100"), ("ret", "")])
    assert [ln.strip() for ln in jump] == ["return bar(7, 7 + 2);"], list(jump)
    assert [ln.strip() for ln in jump] == [ln.strip() for ln in call], list(call)
    assert jump.calls == (("bar", "tail", 0x100, 1),), jump.calls
    # An address with no name is the call `bl` prints to it.
    got = _lift_noted([("mov", "x0, x22"), ("b", "#0x9000")])
    assert got == ["return sub_0x9000(...);"], got


def test_a_jump_to_a_stub_prints_the_call_to_the_stub():
    """A `b` to a VM stub prints as a `bl` spells a stub it keeps, `Resume(...)`, as
    the return: `_resume@` ends `mov x4, x22; b ResumeStub`, and a closure call with
    no such method ends in a jump to CallClosureNoSuchMethod. A stub a `bl` prints
    nothing for is still the call, so the range does not end in nothing, and a throw
    prints the throw a `bl` prints (#588)."""
    from jadart.expr import lift_function

    def lift(stub, pre=(("mov", "x4, x22"),)):
        return _lift_noted(pre + (("b", "#0x9000", f"  ; -> _iso_stub_{stub}Stub"),))
    assert lift("Resume") == ["return Resume(...);"], lift("Resume")
    assert lift("CallClosureNoSuchMethod") == ["return CallClosureNoSuchMethod(...);"]
    assert lift("DefaultTypeTest") == ["return DefaultTypeTest(...);"]
    # A stub whose name says the type prints its `new`, as a `bl` and `ret` there do.
    assert lift("AllocateArray") == ["return new List();"]
    assert _lift_noted((("bl", "#0x9000", "  ; -> _iso_stub_AllocateArrayStub"),
                        ("ret", ""))) == ["return new List();"]
    assert lift("Throw", (("mov", "x0, x1"),)) == ["throw x1;"], lift("Throw")
    assert lift("ReThrow") == ["rethrow;"], lift("ReThrow")
    assert lift("RangeErrorSharedWithoutFPURegs") == ["throw RangeError();"]
    body = lift_function(_noted_509((("mov", "x4, x22"),
                                     ("b", "#0x9000", "  ; -> _iso_stub_ResumeStub")),
                                    0x1000))
    assert body.calls == (("Resume", "tail", 0x9000, 1),), body.calls


#: A field loaded above the split, and a store on one way to L4 that ends its spelling.
_LOADED_ABOVE = """
    ldur x6, [x20, #0xf]
    cmp x6, x10
    b.ge L4
    stur x5, [x20, #%s]
    cbz x5, L6
    L4:
    tbnz x6, #0, L6
    fadd d3, d2, d1
    L6:
    stur d3, [x20, #0x2f]
    ret
    """


def test_a_value_loaded_above_a_label_is_named_on_each_way_to_it():
    """Both ways to L4 bring the field loaded into x6 above the split, one as `t0`, as
    the store on it may write that field, and the other as the field. No instruction
    writes x6 on the way, so the meet at the label kept it, and it was only then that
    the name one way never set was dropped: `if (x6 & 1 == 0)`, the x6 the function came
    in with, on neither way what the CPU tests."""
    got = _lift_485(_LOADED_ABOVE % "0xf")
    label = next(ln for ln in got if ln.startswith("L_"))
    at = got.index(label)
    assert got[at - 1] == "t1 = t0;" and "if (t1 & 1 == 0) {" in got[at:], got
    assert got[got.index(f"goto {label[:-1]};") - 1] == "t1 = x20.field_0x10;", got
    assert "var t0 = x20.field_0x10;" in got, got
    assert not [ln for ln in got if re.search(r"\bx6\b", ln)], got


def test_a_register_no_way_to_a_label_wrote_unseen_stays_bare():
    """The guard on the test above. A register nothing writes is what the function came
    in with on every way in, and one only a line printed raw writes is what that line
    says, so the bare register is right for both and takes no name."""
    got = _lift_485("""
        cbz x5, L4
        stur x6, [x20, #0xf]
        cbz x4, L6
        L4:
        tbnz x6, #0, L6
        stur x3, [x20, #0x17]
        L6:
        stur x6, [x20, #0x1f]
        ret
        """)
    assert "if (x6 & 1 == 0) {" in got and "x20.field_0x20 = x6;" in got, got
    assert not [ln for ln in got if re.search(r"\bt\d+\b|_unknown", ln)], got
    got = _lift_485((_LOADED_ABOVE % "0xf").replace("ldur x6, [x20, #0xf]",
                                                   "umulh x6, x6, x10"))
    assert "umulh x6, x6, x10" in got and "if (x6 & 1 == 0) {" in got, got
    assert not [ln for ln in got if "x6_unknown" in ln or ln.endswith("= x6;")], got


def test_a_label_does_not_take_an_fp_value_from_the_code_printed_above_it():
    """The `eor` clears d0 past the loop, on no way to L4, which the loop leaves to. The
    code under L4 is printed below it, and took from the walk the zero the other
    spelling of V0 holds there: `return 0.0;` for the d0 the function came in with."""
    got = _lift_485("""
        mov x24, #3
        L1:
        tbnz x3, #1, L4
        cbnz x24, L1
        eor v0.16b, v0.16b, v0.16b
        cbz x6, L6
        ret
        L4:
        fcmp d0, d3
        L6:
        ret
        """)
    at = next(i for i, ln in enumerate(got) if ln.startswith("L_"))
    assert got[at + 1] == "return d0;" and got.count("return 0.0;") == 2, got


def test_a_name_two_arms_set_is_not_read_past_a_goto_out_of_one():
    """Both arms of the `if` set a name for x1 as they end, and the goto out of the loop
    in the first leaves before it does. The name was taken as set at the block that
    decides the `if`, which is above the goto, so the label below read it on that way
    too, `return t1;` with nothing in it."""
    got = _lift_485("""
        mov x24, #2
        ldur x1, [x20, #0x1f]
        cmp x1, #4
        b.gt L7
        b L4
        b.ls L7
        L4:
        stur d1, [x20, #0x37]
        fcmp d3, d2
        b.lo L7
        cbnz x24, L4
        b.ne L7
        L7:
        mov x0, x1
        ret
        """)
    at = next(i for i, ln in enumerate(got) if ln.startswith("goto L_"))
    label = got.index(got[at][5:-1] + ":")
    name = re.fullmatch(r"return (t\d+);", got[label + 1])[1]
    assert got[at - 1] == f"{name} = t0;", got
    assert got[label - 1].startswith(f"{name} = "), got


#: Two ways save different values to one slot, and a goto goes into where they meet.
_SLOT_MET = """
    stp x29, x30, [x15, #-0x10]!
    mov x29, x15
    sub x15, x15, #0x20
    stur x2, [x29, #-16]
    mov x2, x0
    cbz x4, L2
    L1:
    %s
    cbz x1, L3
    L2:
    sub x9, x9, #1
    cbnz x9, L1
    L3:
    ldur x0, [x29, #-16]
    mov x15, x29
    ldp x29, x30, [x15], #0x10
    ret
    """


def test_a_slot_two_ways_to_a_label_fill_is_read_as_the_slot():
    """The slot holds the x2 the function came in with on one way to the label and x0 on
    the other. What it held above the `if` was dropped at the label, but only for the arm
    the label is in, and the code past the `if` went on with the record from above it:
    `return x2;` on both. It is the slot that is read, and that is all that is known."""
    got = _lift_485(_SLOT_MET % "stur x2, [x29, #-16]")
    name = re.fullmatch(r"return (t\d+);", got[-1])
    assert name and got[-2] == f"var {name[1]} = (FP - 16).field_0x0;", got
    # So too where the store is through a register that holds the slot's address.
    got = _lift_485(_SLOT_MET % "sub x7, x29, #16\nstr x5, [x7]")
    assert "return x2;" not in got and got[-2].endswith(" = (FP - 16).field_0x0;"), got
    # A store to another slot on the way leaves this one what it was, and it is said.
    got = _lift_485(_SLOT_MET % "stur x2, [x29, #-24]")
    assert got[-1] == "return x2;", got


#: Two loops that jump into each other's heads. Nothing breaks out of either, and the way
#: on to L6 is a goto from L4, which is printed below it.
_LOOPS_759 = """
    %s
    L0:
    sub x10, x10, #1
    L1:
    %s
    cbz x10, L3
    b L0
    L3:
    cbz x10, L4
    b L1
    L4:
    cbz x10, L5
    b L0
    L5:
    b L6
    L6:
    stur x1, [x20, #0x27]
    ret
    """


def _past_759(got):
    """(the lines under the label the last goto of `got` goes to, the line above that
    goto), where the label is printed above the goto."""
    at = max(i for i, ln in enumerate(got) if ln.startswith("goto L_"))
    label = got.index(got[at][5:-1] + ":")
    assert label < at, got
    return got[label + 1:label + 3], got[at - 1]


def test_a_label_printed_above_its_one_way_in_reads_what_the_goto_sets():
    """The label past the loops is printed before the goto that is its one way in, so the
    walk came to it with no state, and x1 printed as itself: `x20.field_0x28 = x1;`, the
    x1 the function came in with, where the loops had put 8 in it. The goto sets a name
    to what it brings, as a way into a label where several meet does (#759)."""
    for pre, row, value in (("nop", "mov x1, #8", "8"),
                            ("ldur x1, [x20, #0xf]", "nop", "x20.field_0x10"),
                            ("add x1, x2, #3", "nop", "x2 + 3")):
        got = _lift_485(_LOOPS_759 % (pre, row))
        past, set_at = _past_759(got)
        name = re.fullmatch(r"x20\.field_0x28 = (t\d+);", past[0])
        assert name and set_at == f"{name[1]} = {value};", (row, got)
        assert f"var {name[1]};" in got, got
        assert not [ln for ln in got if re.search(r"\bx1\b", ln)
                    and not ln.startswith("t")], got
    # What a loop adds to on each trip is the loop's own name at the goto.
    got = _lift_485(_LOOPS_759 % ("nop", "add x1, x1, #3"))
    past, set_at = _past_759(got)
    name = re.fullmatch(r"x20\.field_0x28 = (t\d+);", past[0])
    assert name and re.fullmatch(rf"{name[1]} = t\d+;", set_at), got
    # A call's result is what the call's line names.
    got = _lift_485(_LOOPS_759 % ("nop", "bl CALL"))
    past, _set_at = _past_759(got)
    assert "x1" not in past[0] and past[1] != "return x0;", got


def test_guard_759_a_label_above_its_way_in_keeps_a_register_no_row_wrote_unseen():
    """The guard on the test above. A register no row writes is what the function came in
    with at that label too, and one that only a line printed raw writes is what that
    line says: both stay bare, and no name is made for them."""
    got = _lift_485(_LOOPS_759 % ("nop", "nop"))
    past, set_at = _past_759(got)
    assert past == ["x20.field_0x28 = x1;", "return x0;"], got
    assert set_at == "}" and "var t0;" in got and "var t2;" not in got, got
    got = _lift_485(_LOOPS_759 % ("umulh x1, x1, x10", "nop"))
    past, set_at = _past_759(got)
    assert "umulh x1, x1, x10" in got and past[0] == "x20.field_0x28 = x1;", got
    assert set_at == "}" and not [ln for ln in got if "_unknown" in ln], got


#: x3 is set above two ways to the label at `r`, and one of them writes x4 on the way.
_NAMED_RAW = """
    stp x29, x30, [x15, #-0x10]!
    mov x29, x15
    sub x15, x15, #0x20
    add x3, x4, #4
    cbnz x5, q
    r:
    cbnz x3, s
    q:
    %s
    cbz x10, s
    b r
    s:
    stur x3, [x20, #0x37]
    mov x15, x29
    ldp x29, x30, [x15], #0x10
    ret
    """


def test_a_text_that_names_a_register_a_printed_line_wrote_is_not_kept_at_a_label():
    """No way to the label writes x3, so it kept its text there, `x4 + 4`. But one way
    comes past `rbit x4, x3`, a line printed as an instruction, and past it `x4` is what
    that line left: `if ((x4 + 4) == 0)` tested another value on that way round. Each
    way in sets a name, as for a register they disagree about (#764)."""
    got = _lift_485(_NAMED_RAW % "rbit x4, x3")
    at = next(i for i, ln in enumerate(got) if ln.startswith("L_"))
    name = re.fullmatch(r"(t\d+) = x4 \+ 4;", got[at - 1])
    assert name and f"if ({name[1]} == 0) {{" in got[at:], got
    raw = next(i for i, ln in enumerate(got) if ln.startswith("rbit x4, x3"))
    back = got.index(f"goto {got[at][:-1]};")
    assert raw < back and not [ln for ln in got[raw:back] if "x4 + 4" in ln], got
    assert re.fullmatch(rf"{name[1]} = t\d+;", got[back - 1]), got


def test_guard_a_text_that_names_a_register_written_unseen_is_kept_at_a_label():
    """The guard on the test above. A sum that prints no line leaves `x4` the value the
    function came in with in every text, and x3 is still `x4 + 4` past the label."""
    got = _lift_485(_NAMED_RAW % "add x4, x4, #1")
    assert "if ((x4 + 4) == 0) {" in got and got[-2] == "x20.field_0x38 = x4 + 4;", got


#: The second loop writes x2 with no line and is left by a goto, to a section that reads
#: x2 where it sets a name on its way to the label past the loop.
_LEFT_BY_GOTO = """
    stp x29, x30, [x15, #-0x10]!
    mov x29, x15
    sub x15, x15, #0x30
    a:
    cbz x10, h
    sub x10, x10, #1
    b a
    h:
    stur x6, [x29, #-0x18]
    sub x2, x5, #1
    ldur x7, [x29, #-0x18]
    cbnz x7, m
    ldur x5, [x29, #-0x28]
    cbnz x1, m
    cbz x10, e
    b h
    e:
    sub x7, %s, #4
    cbnz x6, n
    m:
    stur x7, [x29, #-0x20]
    n:
    ldur x7, [x29, #-0x20]
    stur x7, [x20, #0x57]
    mov x15, x29
    ldp x29, x30, [x15], #0x10
    ret
    """


def test_a_register_a_goto_takes_out_of_a_loop_is_not_bare_where_a_later_walk_reads_it():
    """The goto hands its target what x2 holds, `t1 - 1`, written out under a name while
    it still means that. The first walk printed no line that read it, so the next left
    the name out and x2 went on as itself. But that walk names the label past the loop,
    and the line that sets the name read it: `t4 = x2 - 4;`, the x2 the function came in
    with. The read goes on record, and the loop carries x2 out (#767)."""
    got = _lift_485(_LEFT_BY_GOTO % "x2")
    assert not [ln for ln in got if re.search(r"\bx2\b", ln)], got
    at = next(i for i, ln in enumerate(got) if ln.startswith("goto L_"))
    name = re.fullmatch(r"(t\d+) = (t\d+) - 1;", got[at - 1])
    assert name and f"var {name[2]} = x5;" in got, got
    section = got[got.index(got[at][5:-1] + ":"):]
    assert [ln for ln in section if ln.endswith(f" = {name[1]} - 4;")], got


def test_guard_a_register_no_loop_wrote_stays_bare_past_a_goto_out_of_one():
    """The guard on the test above. x3 is written nowhere, so it is what the function
    came in with in the section the goto goes to, and takes no name."""
    got = _lift_485(_LEFT_BY_GOTO % "x3")
    assert [ln for ln in got if ln.endswith(" = x3 - 4;")], got
    assert not [ln for ln in got if "_unknown" in ln], got
