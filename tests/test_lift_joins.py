"""Tier 3: joins, branches and conditions."""
import re
import sys

from helpers import (
    _CHECK_423, CLEAN, _CUT_509, _FRAME_581, _FRAMED_509, _INLINE_509, _KEPT_509,
    _LEAVE_581, _MINT_509, _MONO_ROWS, _NORETURN_594, _POOL_509, _POP_BOX, _PRO_346,
    _PUSH_BOX, _SAVE_509, _SAVES_509, _SMI_509, _STACK_424, _STORE_509, _THROW_424, _ann,
    _at_default_limit, _box_room, _callee_358, _capstone_available, _cmp_417, _cut_509,
    _dart_int, _gotos_kept, _lift_329, _lift_485, _lift_502, _lift_asm, _lift_noted,
    _lift_pooled_509, _lift_rows, _lost, _needs_capstone, _no_gotos_425, _noted_509,
    _pair_502, _rows_485, _rows_noted_425, _skip, _slot_572, _slots_509, _tag_read,
    _unknown_591, _unset_502, _untag_text, _w_env,
)


def test_a_join_keeps_what_the_two_arms_computed():
    # _merge keeps what both arms agree on and drops the rest, so a register each arm
    # computed differently left the join as a bare name with nothing anywhere saying what
    # either arm had put in it, and when both arms lifted to nothing else, the renderer
    # dropped the whole `if` as vacuous and the BRANCH went with it. A real case:
    # `scoreKey`'s `% 101` correction compiles to sdiv/msub then `if (r < 0) r += 101`,
    # and the entire correction was missing from the output.
    #
    # Pinned by BEHAVIOUR, not by spelling: the join value now gets a name rather than
    # being written back to the machine register, so what has to hold is that both arms'
    # arithmetic is in the output and that what the `return` names is the thing they wrote.
    # Asserting on `x0` would pin the old rendering, which was the defect being described
    # in the second half of the docstring above, a reader cannot tell that `x0` from one
    # the lifter lost.
    import re as _re
    body = _lift_asm([("cmp", "x1, x2"), ("b.lt", "#0x10"), ("add", "x0, x1, x2"),
                      ("b", "#0x14"), ("sub", "x0, x1, x2"), ("ret", "")])
    m = _re.search(r"return (\S+);", body)
    assert m, body
    ret = m.group(1)
    assert f"{ret} = x1 + x2;" in body and f"{ret} = x1 - x2;" in body, body
    # A register the arms merely move around is named too. Left alone it printed
    # `return x0;` under no `if` at all, the x0 the function came in with, which neither
    # arm leaves there (#409).
    body = _lift_asm([("cmp", "x1, x2"), ("b.lt", "#0x10"), ("mov", "x0, x1"),
                      ("b", "#0x14"), ("mov", "x0, x2"), ("ret", "")])
    ret = _re.search(r"return (\S+);", body).group(1)
    assert f"{ret} = x1;" in body and f"{ret} = x2;" in body, body


def test_guard_a_save_named_in_one_arm_does_not_leave_the_slot_an_older_value():
    """A slot saved twice, the second save in one arm of an `if`, then a store to the
    field and the reload. The first save was dropped when the second filled the slot,
    and a drop leaves a record a reload may spell; the name the arm gives the second
    save is a fill too, so it ends that record. Spelled, the reload read `x4`, the
    value the slot held before either save (#481). A frame address in x9 keeps the join
    from naming the slot; without it the reload is the name both ways in set (#572)."""
    rows = [("stur", "x4, [x29, #-8]"), ("ldur", "x4, [x20, #0x17]"),
            ("stur", "x4, [x29, #-8]"), ("cbnz", "x0, #0x18"),
            ("ldur", "x2, [x20, #0x17]"), ("stur", "x2, [x29, #-8]"),
            ("stur", "x10, [x20, #0x17]"), ("ldur", "x7, [x29, #-8]"),
            ("stur", "x7, [x23, #7]")]
    body = _lift_asm(rows + [("ret", "")])
    assert [ln.strip() for ln in body.splitlines()] == [
        "var t0 = x20.field_0x18;", "var t2;", "if (x0 == 0) {",
        "var t1 = x20.field_0x18;", "t2 = t1;", "} else {", "t2 = t0;", "}",
        "x20.field_0x18 = x10;", "x23.field_0x8 = t2;", "return x0;"], body
    body = _lift_asm(rows + [("sub", "x9, x29, #0x20"), ("ret", "")])
    got = re.search(r"x23\.field_0x8 = (\w+);", body)
    assert got and got.group(1) != "x4", body
    assert f"var {got.group(1)} = (FP - 8).field_0x0;" in body, body


def test_the_slot_dataflow_reaches_its_fixed_point_along_backward_branches():
    """`_slot_crossings` runs a worklist where `_liveness` sweeps, because a fact crosses
    one block per sweep along a chain of backward branches (#64). The answer has to be
    the same fixed point all the same: a field spilled at the top, then a chain of 40
    blocks each jumping back to the one before, then a call and the reload. The name
    is only given if the reload's liveness reaches the store through the whole chain.
    A frame move between store and reload is the other way a slot stops being the same
    address, and `_step` forgets every slot there, so nothing may be named across it."""
    from jadart.cfg import build_cfg
    from jadart.expr import Lifter, _liveness, lift_function, strip_boilerplate
    n = 40
    rows = [("ldur", "w4, [x20, #0xb]"), ("stur", "x4, [x29, #-0x10]"),
            ("b", f"#{(3 + 3 * (n - 1)) * 4:#x}"), ("bl", "#0x10000"),
            ("ldur", "x0, [x29, #-0x10]"), ("ret", "")]
    for i in range(1, n):
        rows += [("nop", ""), ("nop", ""),
                 ("b", f"#{(3 + 3 * (i - 1)) * 4 if i > 1 else 12:#x}")]
    ann = [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)]
    body = "\n".join(lift_function(ann))
    assert "var t0 = x20.field_0xc;" in body and "return t0;" in body, body
    blocks, entry = build_cfg(strip_boilerplate(ann), traps=())
    lifter = Lifter(blocks, entry=entry)
    assert lifter._liveout == _liveness(blocks)[1]
    assert lifter._slot_crossings() == {(4, "x29-16")}

    # A register reloaded from a slot stores back the value already there only while
    # nothing else was stored to the slot in between; after one it is a store like any.
    # Here the reload at the end reads the stale register's value, stored after the call.
    stale = [("ldur", "w4, [x20, #0xb]"), ("stur", "x4, [x29, #-0x10]"),
             ("ldur", "x19, [x29, #-0x10]"), ("ldur", "w5, [x20, #0xf]"),
             ("stur", "x5, [x29, #-0x10]"), ("bl", "#0x100"),
             ("stur", "x19, [x29, #-0x10]"), ("ldur", "x0, [x29, #-0x10]"), ("ret", "")]
    ann = [(i * 4, mn, op, "") for i, (mn, op) in enumerate(stale)]
    blocks, entry = build_cfg(strip_boilerplate(ann), traps=())
    assert Lifter(blocks, entry=entry)._slot_crossings() == frozenset()

    moved = [("ldur", "w4, [x20, #0xb]"), ("stur", "x4, [x29, #-0x10]"),
             ("bl", "#0x100"), ("ldr", "x5, [x29, #-8]!"),
             ("ldur", "x0, [x29, #-0x10]"), ("ret", "")]
    ann = [(i * 4, mn, op, "") for i, (mn, op) in enumerate(moved)]
    blocks, entry = build_cfg(strip_boilerplate(ann), traps=())
    assert Lifter(blocks, entry=entry)._slot_crossings() == frozenset()


def test_where_sp_is_known_is_said_above_a_test_two_branches_decide():
    """`x15 = SP;` stands where the rows know SP and a loop past them does not (#581).
    Its place was the block of the second of two tests, which prints as `&& x2 != 0` and
    no line of its own, so the loop read an x15 no line had set (#589)."""
    src = ("stp x29, x30, [x15, #-16]!\nmov x29, x15\nsub x15, x15, #0x40\ncbz x1, LX\n"
           "cbz x2, LX\nLL:\nstr x3, [x15, #8]\nsub x15, x15, x5\nsub x8, x8, #1\n"
           "cbnz x8, LL\nLX:\nmov x15, x29\nldp x29, x30, [x15], #16\nret")
    got = _lift_485(src)
    assert got[:2] == ["x15 = SP;", "if (x1 != 0 && x2 != 0) {"], got
    assert "x15.field_0x9 = x3;" in got and "x15 -= x5;" in got, got
    assert not any("x15" in ln for ln in _lift_485(
        src.replace("sub x15, x15, x5", "nop").replace("[x15, #8]", "[x7, #8]"))), src


#: The two arms of an `if` and the join after them, for `_slot_572`: #572's other half.
_ARMS_572 = """cbz x1, L1
{a}
b L2
L1:
{b}
L2:
"""


def _arms_572(a, b, before="", after=""):
    """What `_slot_572` lifts of an `if` whose arms run `a` and `b`, returning the slot,
    with rows `before` and `after` it."""
    return _slot_572(body=before + _ARMS_572.format(a=a, b=b) + after)[0]


def test_a_slot_the_arms_of_an_if_fill_reads_as_the_name_both_set():
    """`ColorScheme.copyWith` stores a field or its default to a frame slot on the two
    arms of an `if` and reads the slot after it. The arms printed nothing that said what
    they stored, and the read printed the memory, `(FP - 160).field_0x0`. Each arm sets
    one name and the read is that name: past a call, which takes the registers, with a
    value one arm leaves from before the `if`, and with no second name where the
    registers the arms stored from meet in one (#572)."""
    store = "stur x3, [x29, #-8]"
    load = "ldur x6, [x2, #7]\nstur x6, [x29, #-8]"
    assert _arms_572(store, load + "\nmov x6, #0") == [
        "var t0;", "if (x1 != 0) {", "t0 = x3;", "} else {", "t0 = x2.field_0x8;", "}",
        "return t0;"]
    lines = _arms_572(store, load, after="bl CALL\n")
    assert lines[0] == "var t1;" and lines[-1] == "return t1;", lines
    assert "t1 = x3;" in lines and "t1 = t0;" in lines, lines
    assert _arms_572("stur x4, [x29, #-8]", "stur x5, [x20, #7]", store + "\n") == [
        "var t0;", "if (x1 != 0) {", "t0 = x4;", "} else {", "x20.field_0x8 = x5;",
        "t0 = x3;", "}", "return t0;"]
    assert _arms_572("mov x6, x3\nstur x6, [x29, #-8]", load,
                     after="stur x6, [x20, #7]\n") == [
        "var t0;", "if (x1 != 0) {", "t0 = x3;", "} else {", "t0 = x2.field_0x8;", "}",
        "x20.field_0x8 = t0;", "return t0;"]
    # A Smi's tag is no part of the text of a value: the name is the word stored.
    lines = _arms_572(store, "sbfiz x6, x4, #1, #0x1f\nstur x6, [x29, #-8]",
                      after="ldur x0, [x29, #-8]\nadd x0, x0, #2\nstur x0, [x8, #7]\n")
    assert "t0 = x4.toSigned(31) << 1;" in lines, lines
    assert "x8.field_0x8 = t0 + 2;" in lines, lines


def test_guard_a_slot_an_arm_of_an_if_does_not_surely_fill_reads_as_the_memory():
    """A guard for #572: no name where one arm leaves the slot unknown, fills 4 bytes of
    it, writes over part of it, fills it from the other register file or moves FP, or
    where a frame address is in a register, through which a call may write the slot. Nor
    where an arm stores a value nobody knows, what a call left in a register or one
    worked out from a register a loop dropped, whose bare name reads as its value on
    entry."""
    store, other = "stur x3, [x29, #-8]", "stur x4, [x29, #-8]"
    loop = """mov x9, #3
    L3:
    ldur x6, [x5, #7]
    sub x9, x9, #1
    cbnz x9, L3
    add x7, x6, #1
    stur x7, [x29, #-8]"""
    for b, before, after in (
            ("stur x4, [x20, #7]", "", ""),
            ("stur w4, [x29, #-8]", "", ""),
            (other + "\nstur x5, [x29, #-4]", "", ""),
            ("stur d1, [x29, #-8]", "", ""),
            (other + "\nsub x29, x29, #8", "", ""),
            (other, "sub x2, x29, #8\n", "mov x1, x2\nbl CALL\n"),
            (other, "sub x9, x29, #8\n", "stur x5, [x9]\n"),
            (other, "bl CALL\n", ""),
            (loop, "", "")):
        lines = _arms_572(store, b, before, after)
        assert "FP - 8" in lines[-2] and lines[-1].startswith("return t"), (b, lines)
        assert not any(re.match(r"t\d+ = x[34]\b", ln) for ln in lines), (b, lines)
        # Nor is a number spent on a name the reload cannot read (`_reload`).
        assert "w4" not in b and "d1" not in b or "var t0 = " in lines[-2], (b, lines)
    # The top half of a q register is no value the walk can name.
    lines = _arms_572("stur q1, [x29, #-16]", "stur d2, [x29, #-8]",
                      after="ldur d0, [x29, #-8]\nstur d0, [x20, #7]\n")
    assert "var t0 = (FP - 8).field_0x0;" in lines, lines
    # What a loop reads at its head it reads of either arm of the trip before.
    lines = _slot_572(body="""stur x5, [x29, #-8]
    L3:
    ldur x5, [x29, #-8]
    cbz x5, L4
    cbz x1, L1
    ldur x3, [x5, #7]
    stur x3, [x29, #-8]
    b L3
    L1:
    ldur x4, [x5, #15]
    stur x4, [x29, #-8]
    b L3
    L4:
    """)[0]
    assert "(FP - 8).field_0x0 = t0.field_0x8;" in lines, lines
    assert "(FP - 8).field_0x0 = t0.field_0x10;" in lines, lines
    assert not any(re.match(r"t\d+ = t0\.", ln) for ln in lines), lines


#: #760's shape: x11 is the address of a frame slot. `{body}` stores through it and to
#: the slot, and reads the slot.
_CELL_760 = """sub x11, x29, #0x20
{body}
stur x1, [x20, #0x1f]
ret
"""
_ARM_760 = "cbz x4, L1\nstur x7, [x29, #-0x20]\nL1:\n"
_CELL = "(FP - 32).field_0x0"


def _cell_760(body):
    return _lift_485(_CELL_760.format(body=body))


def test_a_spill_to_a_cell_a_line_has_set_prints_its_store_where_the_cell_is_read():
    """A store through a copy of a frame address prints, `(FP - 32).field_0x0 = x0;`, and
    a spill prints nothing. A spill to that slot in one arm of an `if` left the text
    saying the slot still held x0 at the reload past the join, which is a read of the
    frame there (#760). The spill prints where such a read may follow it: by a reload
    or through the pointer, past a store the text gives no offset for, and round a
    loop, where the line that set the cell is printed below the read and the spill."""
    read = "ldur x1, [x29, #-0x20]\n"
    lines = _cell_760("stur x0, [x11]\n" + _ARM_760 + read)
    assert lines[:5] == [_CELL + " = x0;", "if (x4 != 0) {", _CELL + " = x7;", "}",
                         "var t0 = " + _CELL + ";"], lines
    lines = _cell_760("stur x0, [x11]\n" + _ARM_760 + "ldur x1, [x11]\n")
    assert lines[2:5] == [_CELL + " = x7;", "}", "x20.field_0x20 = " + _CELL + ";"], lines
    # The address is one of two, and the line that stores through it names neither.
    lines = _cell_760("cbz x3, L2\nsub x11, x29, #0x28\nL2:\nstur x0, [x11]\n"
                      + _ARM_760 + read)
    assert _CELL + " = x7;" in lines and "t0.field_0x1 = x0;" in lines, lines
    # A store printed raw says no offset either.
    lines = _cell_760("st1 {v0.16b}, [x11]\n" + _ARM_760 + read)
    assert _CELL + " = x7;" in lines, lines
    lines = _cell_760("mov x9, #3\nL2:\n" + read + """stur x1, [x20, #0x27]
    stur x7, [x29, #-0x20]
    cbz x4, L1
    stur x0, [x11]
    L1:
    sub x9, x9, #1
    cbnz x9, L2
    """)
    at = lines.index(_CELL + " = x7;")
    assert lines[at - 2:at + 3] == [
        "var t2 = " + _CELL + ";", "x20.field_0x28 = t2;", _CELL + " = x7;",
        "if (x4 != 0) {", _CELL + " = x0;"], lines


def test_a_spill_of_half_a_cell_a_line_has_set_prints_the_word_it_leaves():
    """`.field_0x0` is four bytes or eight, and a reload reads a slot as a word. A
    four-byte spill that has to print is the word with one half put in, as the plain
    line would say the whole word is the register (#760). A two-byte one says its
    width."""
    read = "ldur x1, [x29, #-0x20]\n"
    lines = _cell_760("stur x0, [x11]\nstur w4, [x29, #-0x20]\n" + read)
    assert lines[1] == (_CELL + " = " + _CELL
                        + " & 0xffffffff00000000 | x4 & 0xffffffff;"), lines
    lines = _cell_760("stur x0, [x11]\nstur w4, [x29, #-0x1c]\n" + read)
    assert lines[1] == _CELL + " = " + _CELL + " & 0xffffffff | x4 << 32;", lines
    lines = _cell_760("stur x0, [x11]\nsturh w4, [x29, #-0x20]\n" + read)
    assert lines[:3] == [_CELL + " = x0;", "(FP - 32).field2_0x0 = x4;",
                         "var t0 = " + _CELL + ";"], lines
    # So is the line that writes a slot back above a loop that forgets it: the upper
    # half is what the frame held, which that line said was the register's.
    lines = _lift_485("""stur w1, [x29, #-8]
    L1:
    sub x11, x29, #0x18
    stur x2, [x11]
    cbz x23, L2
    sub x23, x23, #1
    b L1
    L2:
    ldur x5, [x29, #-8]
    stur x5, [x20, #0x47]
    ret
    """)
    assert lines[0] == ("(FP - 8).field_0x0 = (FP - 8).field_0x0 & 0xffffffff00000000"
                        " | x1 & 0xffffffff;"), lines
    assert "(FP - 8).field_0x0 = x1;" not in lines, lines


def test_four_bytes_of_a_frame_slot_read_or_stored_are_half_of_its_word():
    """Four bytes of a slot printed as `.field_0x0`, which a line that sets the slot
    makes the whole word: the reload of four bytes read all eight of x0, and four
    bytes stored through the pointer set all eight (#760). A read is the word's lower
    half, `.toUnsigned(32)`, or its upper, `>>> 32`, by a reload and through the
    pointer, and a store through the pointer is the word it leaves."""
    for load, want in (("ldur w1, [x29, #-0x20]", ".toUnsigned(32)"),
                       ("ldur w1, [x11]", ".toUnsigned(32)"),
                       ("ldur w1, [x29, #-0x1c]", " >>> 32"),
                       ("sub x12, x29, #0x1c\nldur w1, [x12]", " >>> 32")):
        lines = _cell_760("stur x0, [x11]\n" + load + "\n")
        assert lines[0] == _CELL + " = x0;", (load, lines)
        assert any(ln.endswith(" = " + _CELL + want + ";") for ln in lines), (load, lines)
    read = "ldur x1, [x29, #-0x20]\n"
    lines = _cell_760("stur w6, [x11]\n" + read)
    assert lines[0] == (_CELL + " = " + _CELL
                        + " & 0xffffffff00000000 | x6 & 0xffffffff;"), lines
    lines = _cell_760("sub x12, x29, #0x1c\nstur w6, [x12]\n" + read)
    assert lines[0] == _CELL + " = " + _CELL + " & 0xffffffff | x6 << 32;", lines
    # A guard: four bytes of an object's field keep the plain spelling, which is all a
    # compressed pointer has there, and so do eight bytes of a slot. So do four bytes
    # of a slot where no line can set one: no frame address in a register, no loop.
    lines = _lift_485("stur x0, [x29, #-0x20]\nbl CALL\nldur w1, [x29, #-0x20]\n"
                      "stur x1, [x20, #0x1f]\nret\n")
    assert "var t1 = " + _CELL + ";" in lines, lines
    lines = _cell_760("stur x0, [x11]\nldur w1, [x20, #7]\nstur w1, [x20, #0xf]\n"
                      "ldur x1, [x11]\n")
    assert lines[:3] == [_CELL + " = x0;", "x20.field_0x10 = x20.field_0x8;",
                         "x20.field_0x20 = " + _CELL + ";"], lines


def test_guard_a_spill_no_read_of_a_set_cell_follows_prints_no_store():
    """A guard for #760: a spill stays out of the text where the reload spells what it
    stored, where the line is for another slot, where the only line that sets the cell
    runs after the read or after the spill, and where no line sets a cell at all. The
    read is then of the register, of a cell the text says nothing of or of what the
    later line put there, which is right without the line."""
    read = "ldur x1, [x29, #-0x20]\n"
    lines = _cell_760("stur x0, [x11]\nstur x7, [x29, #-0x20]\n" + read)
    assert lines == [_CELL + " = x0;", "x20.field_0x20 = x7;", "return x0;"], lines
    for body in ("sub x12, x29, #0x28\nstur x0, [x12]\n" + _ARM_760 + read,
                 _ARM_760 + read + "stur x0, [x11]\n",
                 "stur w4, [x29, #-0x20]\n" + read + "stur x0, [x11]\n",
                 "stur x7, [x29, #-0x20]\nst1 {v0.16b}, [x11]\n" + read,
                 _ARM_760 + read):
        lines = _cell_760(body)
        assert not any(" = x7;" in ln or " = x4;" in ln or "0xffffffff" in ln
                       for ln in lines), (body, lines)
        assert "var t0 = " + _CELL + ";" in lines, (body, lines)
    # With no frame address in a register the join names what the arms stored.
    lines = _lift_485("stur x0, [x29, #-0x20]\n" + _ARM_760 + read
                      + "stur x1, [x20, #0x1f]\nret\n")
    assert not any("FP" in ln for ln in lines), lines


def test_bit_test_branches_name_the_bit_not_the_branch_target():
    # `tbz x0, #0, #0x10` tests bit 0 of x0. The old rendering was `bit(x0, #0, #0x10)`,
    # which put the BRANCH TARGET inside what reads as a call: a predicate over a value
    # that is not an input to it.
    body = _lift_asm([("tbz", "x1, #0, #0xc"), ("mov", "x0, #1"), ("ret", ""),
                      ("mov", "x0, #2"), ("ret", "")])
    assert "bit(" not in body, body
    assert "x1 & 1" in body, body
    body = _lift_asm([("tbnz", "x1, #4, #0xc"), ("mov", "x0, #1"), ("ret", ""),
                      ("mov", "x0, #2"), ("ret", "")])
    assert "(x1 >> 4) & 1" in body, body


def test_the_return_register_survives_the_branch_that_set_it():
    # `ret` prints whatever `State.result` says the function last wrote a result to, and
    # that is a fact about the arms of an `if` exactly as the register map is. The join
    # copied reg/slot/elem out of the arm and left `result` behind, so a function that
    # computes its double in BOTH arms and returns at the join named x0, a register
    # nothing in it ever set. .text+0x29850 of the 3.12.2 clean build is the shape, and it
    # printed `return this.field_0x64;`: not merely vague, a different value.
    # 57 of 8,194 functions in that build return a different register with this in place.
    import re
    from jadart.expr import lift_function
    rows = [("cmp", "x1, xzr"), ("b.eq", "#0x10"), ("fadd", "d0, d1, d2"),
            ("b", "#0x14"), ("fsub", "d0, d1, d2"), ("ret", "")]
    body = "\n".join(lift_function(
        [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)], arch="arm64"))
    ret = re.search(r"return ([^;]+);", body)
    assert ret, f"no return rendered\n{body}"
    # Pinned by BEHAVIOUR: `State.result` still has to name the FP register, but the join
    # now binds that value to a name instead of writing it back to d0, so the check is that
    # what comes back is the double the arms computed. `ret.group(1) == "d0"` would pass
    # for a lifter that had lost the value and printed the bare register, which is exactly
    # the thing this file elsewhere calls a wrong answer.
    got = ret.group(1)
    assert got != "x0", (
        f"returns `{got}`; d0 is the only result register either arm wrote\n{body}")
    assert got == "d0" or (f"{got} = d1 + d2;" in body and f"{got} = d1 - d2;" in body), (
        f"returns `{got}`, which no arm binds to the double it computed\n{body}")


def test_a_named_join_value_is_bound_on_every_path_into_the_join():
    # A disagreement at an if-join is a phi, and it now gets a NAME instead of being
    # written back to the machine register: measured on the 3.12.2 corpus, 12,710 of the
    # 45,407 bare-register lines (28.0%) named a register the printed body assigns to
    # somewhere, and a reader cannot tell one of those from a register the lifter lost.
    #
    # The whole claim rests on the name being bound wherever it is read. A declaration
    # with no initialiser is only correct when EVERY arm assigns it; the initialiser is
    # what covers the arm that leaves the value alone. Getting that backwards prints a
    # variable that is read on a path nothing defines it on, which is worse than the
    # machine register it replaced.
    import re
    from jadart.expr import lift_function
    rows = [("cmp", "x1, x2"), ("b.lt", "#0x10"), ("add", "x0, x1, x2"),
            ("b", "#0x14"), ("sub", "x0, x1, x2"), ("ret", "")]
    lines = lift_function([(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)],
                          arch="arm64")
    body = "\n".join(lines)
    bare = [m.group(1) for m in
            (re.match(r"\s*var (t\d+);$", ln) for ln in lines) if m]
    assert bare, f"both arms compute x0, so the phi needs no initialiser\n{body}"
    for name in bare:
        # once per arm, and the arms are the only places it can be
        assert sum(1 for ln in lines
                   if re.match(rf"\s*{name} = ", ln)) == 2, f"{name}\n{body}"


def test_a_phi_result_is_bound_to_a_fresh_name_not_to_the_register():
    """The two staleness defects at a join are the same defect, and naming retires both.

    Writing an arm's disagreement into the MACHINE register is wrong twice over. Every
    tracked value spelled in terms of the old `x1` silently rereads it, the CPU returns
    (old x1) + x8 + (new x1) where the text said `x1 + x8 + x1`, and a later arm that
    reloads `x1` leaves each use after it reading the earlier assignment. 963 and 833 sites
    respectively on the 3.12.2 clean build, both found by tools/irfuzz.py --cfgmem.

    A fresh name cannot be shadowed, because nothing that already exists can be spelled in
    terms of a name that did not. So the fix is not a rescue pass over the damage; the
    damage has no way to occur. That is a claim about the RENDERING, and it is checked
    here as one: no printed phi ever assigns a machine register."""
    from jadart.expr import lift_function

    def body(rows):
        return "\n".join(lift_function(
            [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)], arch="arm64"))

    # The shadow. x3 is (entry x1) + x8, and the return adds the x1 the arm left.
    shadowed = body([("add", "x3, x1, x8"), ("cbz", "x13, #0x10"), ("mul", "x1, x5, x13"),
                     ("stur", "x1, [x2, #7]"), ("add", "x0, x3, x1"), ("ret", "")])
    assert "x1 = x5 * x13;" not in shadowed, (
        f"assigning the register is what made the shadow possible\n{shadowed}")
    assert "var t0 = x1;" in shadowed and "t0 = x5 * x13;" in shadowed, shadowed
    assert "return x1 + x8 + t0;" in shadowed, (
        f"the first x1 is the entry value and still spelled x1\n{shadowed}")

    # The reload. A join whose arms disagree between a name this lifter minted and a field
    # read has to be written out: dropping it to a bare `x3` throws away the binding that
    # is the only statement saying what x3 holds.
    reload_ = body([("cbz", "x8, #0xc"), ("mul", "x3, x14, x10"), ("b", "#0xc"),
                    ("cbnz", "x11, #0x18"), ("sub", "x4, x8, #0x18"), ("b", "#0x1c"),
                    ("ldur", "x3, [x20, #0xf]"), ("add", "x0, x13, x3"), ("ret", "")])
    assert "t1 = x20.field_0x10;" in reload_, (
        f"the second join disagrees between t0 and a field read\n{reload_}")
    assert "return x13 + t1;" in reload_, (
        f"a bare x3 here would drop the t0 binding on the other path\n{reload_}")

    # A value that names no phi result keeps its expression: the naming has to be about
    # the join, not about there being an `if` at all.
    kept = body([("add", "x3, x9, x8"), ("cbz", "x13, #0x10"), ("mul", "x1, x5, x13"),
                 ("stur", "x1, [x2, #7]"), ("add", "x0, x3, x1"), ("ret", "")])
    assert "return x9 + x8 + t0;" in kept, kept


def test_no_printed_phi_assigns_a_machine_register_anywhere_in_the_corpus():
    """The invariant above, over every function in the shipped build rather than three.

    A unit test fixes the shape on inputs chosen to show it. This one says the property
    holds where it has to: at every join the tool prints, in a real binary. `_phi_name` is
    the single place a join picks a name, so the check is that what it returns is never a
    register, read off the real rendering rather than off the method."""
    if not _capstone_available():
        _skip("  SKIP test_no_printed_phi_assigns_a_machine_register_anywhere_in_the_corpus")
    from jadart.disasm import (load_instructions, disassemble_function,
                               function_name_by_pc, build_pool_map)
    from jadart.expr import lift_function
    from jadart import expr

    image, fr, _hdr = load_instructions(CLEAN)
    pc_to_name, pool = function_name_by_pc(image, fr), build_pool_map(fr)
    seen, real = [], expr.Lifter._phi_name

    def spy(self, st, r):
        name = real(self, st, r)
        seen.append((r, name))
        return name

    expr.Lifter._phi_name = spy
    try:
        for ref, _nr, _ow, _kt in fr.functions[:1500]:
            dis = disassemble_function(image, ref)
            if dis:
                lift_function(_ann(image, dis, pc_to_name, pool), pool)
    finally:
        expr.Lifter._phi_name = real
    assert len(seen) > 100, f"only {len(seen)} joins rendered, so this proved nothing"
    bad = [(r, n) for r, n in seen if not re.fullmatch(r"t\d+", n)]
    assert not bad, f"a phi bound its result to a machine register: {bad[:5]}"


def test_two_identical_memory_reads_are_not_the_same_value_at_a_join():
    """A join decides an arm changed nothing by comparing TEXT, and text is not enough.

    Both the entry value of x0 and the arm's reloaded value print `x20.field_0x8`, so the
    arm looked like it had left the register alone and the join took the entry value,
    materialised as a declaration placed AFTER a store to that field, where it no longer
    means what it meant.

    `_pin_mem` does not cover this, and is right not to. It writes a value out before a
    store only where liveness says something reads it, and here both arms redefine x0
    before anything does, so the register is genuinely dead at the store. The join then
    resurrects the text. Trimmed and rebased from a graph tools/irfuzz.py
    --cfgmem --seed-outputs disagreed with the CPU on."""
    from jadart.expr import lift_function

    rows = [("ldur", "x0, [x20, #7]"), ("ldur", "x3, [x20, #0x1f]"),
            ("add", "x5, x14, x0"), ("stur", "x14, [x20, #7]"),
            ("cbz", "x12, #0x20"),
            ("stur", "x3, [x20, #7]"), ("ldur", "x0, [x20, #7]"), ("b", "#0x24"),
            ("mul", "x0, x11, x7"),
            ("cmp", "x0, x5"), ("ret", "")]
    out = "\n".join(lift_function(
        [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)], arch="arm64"))
    lines = [ln.strip() for ln in out.splitlines()]

    assert "var t1 = x20.field_0x8;" not in lines, (
        f"the field was stored to on the line above; this reads what the store put "
        f"there\n{out}")
    assert "var t1;" in lines, f"no arm's value survives the store, so there is nothing "\
                               f"to initialise the name with\n{out}"
    assert "t1 = x20.field_0x8;" in lines and "t1 = x11 * x7;" in lines, (
        f"both arms have to assign it, each after its own store\n{out}")
    assert lines.index("var t1;") < lines.index("t1 = x20.field_0x8;"), out


def test_a_conditional_whose_arms_both_return_still_gets_a_follow_node():
    # The immediate post-dominator of such a conditional is the virtual exit, because the
    # only thing the two arms have in common is leaving the function, 36% of the
    # conditionals in the image. Both arms were then walked with no stopping point, so
    # whichever ran second arrived at the block they share, found it already placed, and
    # turned into a goto.
    from jadart.cfg import build_cfg, structure
    from jadart.expr import strip_boilerplate

    #  0: cbz x1, 0x14        ; ->  A(0x8) or B(0x14)
    #  8: mov x0, #1          ; A
    #  c: b 0x18              ;   -> M
    # 14: mov x0, #2          ; B, falls into M
    # 18: ret                 ; M
    rows = [("cbz", "x1, #0x14"), ("mov", "x0, #1"), ("b", "#0x18"),
            ("mov", "x2, #7"), ("mov", "x0, #2"), ("ret", "")]
    ann = [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)]
    blocks, entry = build_cfg(strip_boilerplate(ann))
    stmts = structure(blocks, entry)
    kinds = []

    def walk(ss):
        for s in ss:
            kinds.append(s[0])
            if s[0] == "if":
                walk(s[2])
                walk(s[3])
            elif s[0] == "loop":
                walk(s[2])
    walk(stmts)
    assert "goto" not in kinds, stmts
    assert kinds.count("if") == 1, stmts


def test_a_follow_node_costs_the_same_where_an_arm_ends_after_the_rest():
    """N loops in a row with a check whose taken arm jumps to a `brk` after the `ret`,
    one per loop or one they all share: that block came last in reverse postorder, so
    `follow` carried the arm's bit, or both bits on a block the check does not dominate,
    to the end of the function for each check, 24 million blocks visited at 4,000 loops
    (#311). Counted, not timed: the lines run inside `follow`, per instruction, at 30
    loops and at 120. Scanned to the trap that was 156 and 606, and 154 and 582 with the
    trap shared; with the trap done with once nothing more can reach it, and the shared
    one never tagged where the check does not dominate it, 20 and 15, and 48 and 38;
    with the join read off the dominator tree, 11.5 and 11.6, and 10.7 and 10.7."""
    from jadart import cfg
    from jadart.expr import tier3_graph
    ran, inside = [0], [0]

    def lines(frame, event, _arg):
        if event == "line":
            ran[0] += 1
        elif event == "return" and frame.f_code.co_name == "follow":
            inside[0] -= 1
        return lines

    def calls(frame, _event, _arg):
        code = frame.f_code
        if code.co_filename != cfg.__file__:
            return None
        if code.co_name == "follow":
            inside[0] += 1
        return lines if inside[0] else None

    def per_instruction(n, shared):
        rows = []
        for _ in range(n):
            h = len(rows) * 4
            rows += [("add", "x2, x2, #1"), ("cbz", None), ("cmp", "x2, x1"),
                     ("b.lt", f"#{h:#x}")]
        rows.append(("ret", ""))
        for k in range(n):
            rows[4 * k + 1] = ("cbz", f"x9, #{len(rows) * 4:#x}")
            if not shared:
                rows.append(("brk", "#0"))
        if shared:
            rows.append(("brk", "#0"))
        ran[0] = 0
        sys.settrace(calls)
        try:
            g = tier3_graph([(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)])
        finally:
            sys.settrace(None)
        assert sum(s[0] == "loop" for s in g.stmts) == n, g.stmts
        return ran[0] / len(rows)
    for shared in (False, True):
        small, large = per_instruction(30, shared), per_instruction(120, shared)
        assert 0 < small and large < 1.5 * small, (shared, small, large)


@_gotos_kept
def test_a_follow_node_costs_the_same_where_the_joins_are_far_below():
    """N checks in a row that each jump to a block of their own after all of them, and
    N more that jump to the same blocks: every one of the first N meets its other arm
    in its block, N or more blocks below it, and `follow` scanned all of those for each
    (#342). Counted, not timed: the lines run inside `follow`, per instruction, at 30
    checks and at 120. Scanned that was 548 and 2,171; with the join read off the
    dominator tree once the scans had passed twice the function's blocks, 96 and 101;
    with every join read off it, 15.2 and 15.2."""
    from jadart import cfg
    from jadart.expr import tier3_graph
    ran, inside = [0], [0]

    def lines(frame, event, _arg):
        if event == "line":
            ran[0] += 1
        elif event == "return" and frame.f_code.co_name == "follow":
            inside[0] -= 1
        return lines

    def calls(frame, _event, _arg):
        code = frame.f_code
        if code.co_filename != cfg.__file__:
            return None
        if code.co_name == "follow":
            inside[0] += 1
        return lines if inside[0] else None

    def per_instruction(n):
        rows, joins = [], 2 * n * 4
        for mn in ("cbz", "cbnz"):
            rows += [(mn, f"x{k % 8}, #{joins + k * 8:#x}") for k in range(n)]
        for _ in range(n):
            rows += [("add", "x2, x2, #1"), ("ret", "")]
        ran[0] = 0
        sys.settrace(calls)
        try:
            g = tier3_graph([(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)])
        finally:
            sys.settrace(None)
        # the first check's two arms meet in its own block, the first after the checks
        assert [s[0] for s in g.stmts] == ["asm", "if", "asm"], g.stmts
        assert g.stmts[-1] == ("asm", joins) and str(g.stmts).count("('if'") == 2 * n
        return ran[0] / len(rows)
    small, large = per_instruction(30), per_instruction(120)
    assert 0 < small and large < 1.5 * small, (small, large)


def test_tier3_places_the_body_behind_a_monomorphic_entry():
    """Tier 3 placed only what the first instruction reaches, and a Code with a
    monomorphic entry starts on the miss handler's `br x16`, so its whole body left the
    output: `lift` of a `dyn:` forwarder printed that one line (#266). Where the snapshot
    says the code has one, the section 8 bytes in says it is the monomorphic entry, and
    where its normal entry is, and with no such word it gets the note any unreached
    section does. Either way it starts from bare registers: x1 is the receiver only where
    the function is entered at its first instruction, so it is not `this` here. Its miss
    branch runs into the miss handler, which leads nowhere, so that prints again in the
    arm rather than as a goto into the body above. Since #278 the monomorphic one is the
    check as a guard and the body after it, as the rows read lifted from +8."""
    from jadart.cfg import UNREACHED
    miss = "br x16   // x16 holds THR.field_0x258"
    plain = _lift_rows(_MONO_ROWS, 0x1000, receiver={"x1": "this"})
    assert plain == [miss, "// " + UNREACHED, "L_0x1008:",
                     "if (x5.toUnsigned(32) == (((x0.tags >> 12) & 0xfffff) << 1)) {",
                     "return x1.field_0x8;", "} else {", miss, "}"], plain
    from jadart.expr import MONOMORPHIC_ENTRY
    assert "its normal entry is 24 bytes in" in MONOMORPHIC_ENTRY
    body = _lift_rows(_MONO_ROWS, 0x1000, receiver={"x1": "this"}, mono=0x1008)
    assert body == [miss, "// " + MONOMORPHIC_ENTRY, "L_0x1008:",
                    "if (x5.toUnsigned(32) != (((x0.tags >> 12) & 0xfffff) << 1)) {",
                    miss, "}", "return x1.field_0x8;"], body
    # not a monomorphic entry: the address is not where the section starts
    assert _lift_rows(_MONO_ROWS, 0x1000, mono=0x100c)[1] == "// " + UNREACHED


def test_a_monomorphic_section_is_lifted_as_a_body_of_its_own():
    """The section #266 places at a monomorphic entry was lifted inside the walk of the
    whole range, from an entry it is not reached from, so it had no dominator: its loops
    came out as gotos and every join in it dropped to bare registers (#278). A goto loop
    printed its counter without the write-back, and a join printed `x9` where both ways
    in agreed on `x1.field_0x8`. It is structured and lifted as the body it is, from its
    own entry, as the same rows lifted from +8 read. It still names nothing: x1 is not
    `this` there. A call's result in d0 is named where it is read, as in a body."""
    from jadart.expr import MONOMORPHIC_ENTRY
    loop = _MONO_ROWS[:6] + [("mov", "x2, #0"), ("add", "x2, x2, #1"),
                             ("cmp", "x2, x1"), ("b.lt", "#0x101c"), ("mov", "x0, x2"),
                             ("ret", "")]
    body = _lift_rows(loop, 0x1000, receiver={"x1": "this"}, mono=0x1008)
    assert body[1:6] == ["// " + MONOMORPHIC_ENTRY, "L_0x1008:",
                         "if (x5.toUnsigned(32) != (((x0.tags >> 12) & 0xfffff) << 1)) {",
                         "br x16   // x16 holds THR.field_0x258", "}"], body
    assert body[6:] == ["var t0 = 0;", "while (true) {", "if ((t0 + 1) >= x1) {",
                        "t0 += 1;", "break;", "}", "t0 += 1;", "}", "return t0;"], body
    # a join two ways into it agree at, past a conditional that is not nested
    join = _MONO_ROWS[:6] + [("ldur", "x9, [x1, #7]"), ("cbz", "x2, #0x102c"),
                             ("cmp", "x3, #6"), ("b.ne", "#0x1040"), ("b", "#0x1034"),
                             ("cmp", "x4, #6"), ("b.gt", "#0x1040"),
                             ("cbz", "x9, #0x1040"), ("ldur", "x0, [x9, #0xb]"),
                             ("ret", ""), ("mov", "x0, x22"), ("ret", "")]
    body = _lift_rows(join, 0x1000, receiver={"x1": "this"}, mono=0x1008)
    assert "if (x1.field_0x8 != 0) {" in body, body
    assert "return x1.field_0x8.field_0xc;" in body, body
    assert not any(re.search(r"\b(x9|this)\b", ln.split("//")[0]) for ln in body), body
    # a call's result in d0 read past a join, which only a walk from the entry was asked
    # about: the store read the bare d0 (`_d0_result_reads`)
    dbl = _MONO_ROWS[:6] + [("bl", "#0x2000"), ("cbz", "x1, #0x1028"),
                            ("mov", "x0, #1"), ("b", "#0x102c"), ("mov", "x0, #2"),
                            ("stur", "d0, [x0, #7]"), ("ret", "")]
    body = _lift_rows(dbl, 0x1000, mono=0x1008,
                      returns=lambda pc: "d0" if pc == 0x2000 else None)
    assert "var t1 = sub_0x2000(...);" in body and "t2.field_0x8 = t1;" in body, body


def test_a_monomorphic_section_starts_bare_again_at_the_normal_entry():
    """The check at +8 falls into the normal entry at +24, which the callers enter as
    well (MegamorphicCallStub with the target Function in x0 and the entry address in x1,
    stub_code_compiler_arm64.cc:3643-3660 at 3.12.2), so nothing the check left there
    holds on every way in: the class id it loaded into x16, and the flags it set. A
    branch alone at +24 read the check's comparison, and x16 read as the class id
    (#278)."""
    rows = _MONO_ROWS[:6] + [("b.eq", "#0x1024"), ("mov", "x0, x16"), ("ret", ""),
                             ("mov", "x0, x22"), ("ret", "")]
    body = _lift_rows(rows, 0x1000, receiver={"x1": "this"}, mono=0x1008)
    assert body[7:] == ["if (? != ?) {", "return x16_unknown;", "} else {",
                        "return NULL;", "}"], body


def test_a_section_running_into_a_monomorphic_body_takes_the_rejoin_note():
    """A monomorphic entry's body is a body to the sections after it. A catch entry that
    jumps into it gets the REJOIN note, as one into the body above does, and is not a
    way in the body's own join meets: `x3` there is still `x1.field_0x8`, which the catch
    entry's `mov x3, #9` does not reach (#278). Where the body's own branch goes back
    into the code above it and that code leads on, it takes the note too."""
    from jadart.cfg import UNREACHED
    from jadart.expr import REJOIN
    rows = _MONO_ROWS[:6] + [("ldur", "x3, [x1, #7]"), ("cbz", "x2, #0x1028"),
                             ("mov", "x4, #1"), ("b", "#0x102c"), ("mov", "x4, #2"),
                             ("add", "x0, x3, x4"), ("cbz", "x0, #0x1038"), ("ret", ""),
                             ("mov", "x0, x22"), ("ret", ""),
                             ("sub", "x15, x29, #0x20"), ("mov", "x3, #9"),
                             ("b", "#0x102c")]
    body = _lift_rows(rows, 0x1000, receiver={"x1": "this"}, mono=0x1008)
    # x4 is 1 or 2 at the body's own join, which has a name since #409.
    assert "if ((x1.field_0x8 + t0) != 0) {" in body, body
    assert "t0 = 1;" in body and "t0 = 2;" in body, body
    assert body[-3:] == ["// " + UNREACHED, "L_0x1040:",
                         "goto L_0x102c;   // " + REJOIN], body
    back = [("b", "#0x1020"), ("brk", "#0")] + _MONO_ROWS[2:6] + [
        ("mov", "x0, #1"), ("ret", ""), ("cbz", "x1, #0x102c"), ("mov", "x0, #2"),
        ("ret", ""), ("mov", "x0, #3"), ("ret", "")]
    body = _lift_rows(back, 0x1000, receiver={"x1": "this"}, mono=0x1008)
    assert "goto L_0x1000;   // " + REJOIN in body, body


def test_a_monomorphic_entry_of_another_shape_is_lifted_as_before():
    """Only the shape MonomorphicCheckedEntryAOT emits is lifted as a body: a check that
    falls into a block of its own 16 bytes on. Anything else keeps #266's section, from
    bare registers, and says the same as one with no such word but the note."""
    from jadart.cfg import UNREACHED
    from jadart.expr import MONOMORPHIC_ENTRY
    rows = _MONO_ROWS[:5] + [("mov", "x3, x16"), ("b.ne", "#0x1000"), ("mov", "x0, x3"),
                             ("ret", "")]
    body = _lift_rows(rows, 0x1000, mono=0x1008)
    plain = _lift_rows(rows, 0x1000)
    assert plain[1] == "// " + UNREACHED and body[1] == "// " + MONOMORPHIC_ENTRY
    assert body[:1] + body[2:] == plain[:1] + plain[2:], body


@_gotos_kept
def test_a_check_that_also_branches_into_the_body_is_not_a_proven_entry():
    """Only a check whose taken arm goes back to the miss handler above it is lifted as
    the root of a body. One that also branches into the body dominated, as a root, a join
    the callers reach from +24 without it, and the meet there kept the `mov x4, #5` only
    the check ran: `return 5 + x2;`. Lifted as a section nothing reaches, it does not
    say 5 (#278). The join at +24 is the one the callers come in at, by no edge the walk
    prints, so it has no name for x4 where the snapshot says the code has such an
    entry, and without that word the same rows are a section whose joins have (#414).
    Nor does the return say `x4`, the value the callers bring: the goto above it is
    printed on a way that set x4 to 5. It says that nobody knows which."""
    from jadart.cfg import UNREACHED
    from jadart.expr import MONOMORPHIC_ENTRY
    rows = [("ldr", "x16, [x26, #0x258]"), ("br", "x16"), ("mov", "x4, #5"),
            ("mov", "x3, #2"), ("mov", "x6, #0"), ("cbnz", "x0, #0x1034"),
            ("add", "x2, x2, #1"), ("cmp", "x2, x1"), ("b.eq", "#0x1034"),
            ("cmp", "x2, #9"), ("b.lt", "#0x1018"), ("mov", "x0, #0"), ("ret", ""),
            ("add", "x0, x4, x2"), ("ret", "")]
    body = _lift_rows(rows, 0x1000, mono=0x1008)
    plain = _lift_rows(rows, 0x1000)
    assert body[3] == "// " + MONOMORPHIC_ENTRY and plain[5] == "// " + UNREACHED
    assert body[:3] == ["var t0;", "var x4_unknown;",
                        "br x16   // x16 holds THR.field_0x258"], body
    assert body[-8:] == ["t0 = x2 + 1;", "L_0x1034:", "return x4_unknown + t0;", "}",
                         "} else {", "t0 = x2;", "goto L_0x1034;", "}"], body
    assert not [ln for ln in body if ln.endswith("= 5;")], body
    # The x2 the loop counts up has a name of its own at the head too: read bare there,
    # the goto back said nothing of the 1 it adds.
    assert plain[-10:] == ["t2 = t0 + 1;", "t3 = t1;", "L_0x1034:", "return t3 + t2;",
                           "}", "} else {", "t2 = x2;", "t3 = 5;", "goto L_0x1034;",
                           "}"], plain
    assert plain[plain.index("goto L_0x1018;") - 1] == "t0 += 1;", plain


def test_lone_branches_after_the_normal_entry_read_no_flags_of_the_check():
    """The callers enter at +24 with flags of their own, so nothing there reads the
    check's comparison: not a `cset` at +24, which printed `x5 == (x16 << 1) ? 1 : 0`
    (`_flags_in`), nor a lone branch at +28 that falls out of a lone branch at +24, which
    printed `x5 >= (x16 << 1)` (cfg._conditions_from_the_block_before) (#278)."""
    cset = _MONO_ROWS[:6] + [("cset", "x0, eq"), ("ret", "")]
    body = _lift_rows(cset, 0x1000, mono=0x1008)
    assert body[6:] == ["cset x0, eq", "return x0;"], body
    two = _MONO_ROWS[:6] + [("b.eq", "#0x1028"), ("b.lt", "#0x1030"),
                            ("mov", "x0, #1"), ("ret", ""), ("mov", "x0, #2"),
                            ("ret", ""), ("mov", "x0, #3"), ("ret", "")]
    body = _lift_rows(two, 0x1000, mono=0x1008)
    assert body[6:8] == ["if (? != ?) {", "if (? >= ?) {"], body


def test_a_catch_entry_past_a_trap_in_a_monomorphic_body_is_a_section_of_its_own():
    """The code after a trap in the monomorphic body is reached by no edge from its
    entries, so it is not part of that body: a catch entry there is a section like any
    other. Its jump to a return of the body prints that return again from its own state,
    `9 + 1`, where it was a goto with no note into a join that kept the body's
    `x1.field_0x8` (#278; the same in a plain body is #283)."""
    from jadart.cfg import UNREACHED
    rows = _MONO_ROWS[:6] + [("ldur", "x3, [x1, #7]"), ("cbnz", "x2, #0x1030"),
                             ("brk", "#0"), ("sub", "x15, x29, #0x20"),
                             ("mov", "x3, #9"), ("b", "#0x1030"), ("add", "x0, x3, #1"),
                             ("ret", "")]
    body = _lift_rows(rows, 0x1000, mono=0x1008)
    assert body[6:9] == ["if (x2 != 0) {", "return x1.field_0x8 + 1;", "}"], body
    assert body[9:] == ["// " + UNREACHED, "L_0x1024:", "return 9 + 1;"], body


def test_a_call_a_brk_follows_ends_its_path_as_a_throw():
    """A call with nothing but a `brk` after it never returns, so it prints as a throw,
    as a call to a stub that throws does. Printed as a call, the arm read as going on
    into `t0 = 0` after the join, which the machine never reaches from it (#594)."""
    body = _lift_rows(_NORETURN_594, 0x1000)
    assert body == ["var t0;", "if (x4 != 0) {", "if ((x2 >> 63) & 1 != 0) {",
                    "THR.field_0x8a0 = x2;", "throw THR.field_0x210(...);", "}",
                    "t0 = 0;", "} else {", "t0 = 1;", "}", "return t0 + 2;"], body


def test_a_trap_in_a_reconstructed_branch_is_not_printed_raw():
    # A test reaches a trap-terminated block the structurer renders as a dead `else`. brk
    # was suppressed there already; udf was not, so it leaked into the lifted body (#179).
    body = _lift_asm([("cbz", "x1, #0x10"), ("mov", "x0, #2"), ("ret", ""),
                      ("nop", ""), ("udf", "#0")])
    assert "udf" not in body, f"udf leaked into a reconstructed branch:\n{body}"


def test_a_branch_reads_the_operands_its_flags_were_set_from():
    # `subs x1, x1, #8` sets the flags from the x1 it overwrites, and the branch after it
    # printed its condition with the x1 that was left: the clean fixture's copy loop read
    # `if (x1 == 8) break;` after the raw `subs`, where the machine leaves when the new x1
    # is 0 (#116). The condition is rendered from the operands as the flags saw them, and
    # an old value spelled with the register being overwritten is named first.
    from jadart.expr import lift_function

    def lift(rows):
        return [ln.strip() for ln in lift_function(rows)]

    # The `subs` prints no line of its own in these bodies: #239 models the VALUE a
    # flag-setting op writes, through the same twin `sub` is read by, and nothing here
    # reads the x1 it leaves. What this pins is the condition, which still has to read
    # the operands as the flags saw them.
    assert lift([(0, "subs", "x1, x1, #8", ""), (4, "b.ne", "#0xc", ""),
                 (8, "str", "xzr, [x2, #7]", ""), (12, "ret", "", "")]) == [
        "var t0 = x1;", "if (t0 == 8) {", "x2.field_0x8 = 0;", "}", "return x0;"]
    assert lift([(0, "ands", "x3, x3, #0xfffffff9", ""), (4, "b.eq", "#0xc", ""),
                 (8, "str", "xzr, [x2, #7]", ""), (12, "ret", "", "")])[:2] == [
        "var t0 = x3;", "if ((t0 & 0xfffffff9) != 0) {"]
    # an operand that is a field read keeps its text, and needs no name
    assert lift([(0, "ldur", "x1, [x2, #0xf]", ""), (4, "subs", "x1, x1, #8", ""),
                 (8, "b.ne", "#0x10", ""), (12, "str", "xzr, [x2, #7]", ""),
                 (16, "ret", "", "")])[0] == "if (x2.field_0x10 == 8) {"
    # and in the copy loop the loop's own name for x1 is the old value, which the trip
    # now also updates, since the `subs` writes one
    body = lift([(0, "ldr", "x0, [x3], #8", ""), (4, "str", "x0, [x4], #8", ""),
                 (8, "subs", "x1, x1, #8", ""), (12, "b.ne", "#0x0", ""),
                 (16, "ret", "", "")])
    # (t1: the x0 each trip loads and the code after the loop returns has t0, #468)
    assert "if (t1 == 8) {" in body, body
    assert "t1 -= 8;" in body, body
    # The flags are set from the sources, and an x1 the instruction only writes is no
    # source: nothing is named for it.
    assert lift([(0, "subs", "x1, x0, x2", ""), (4, "b.ne", "#0xc", ""),
                 (8, "str", "xzr, [x3, #7]", ""), (12, "ret", "", "")])[0] == (
        "if (x0 == x2) {")
    # A compare sets the flags without writing, and reads as it always did.
    assert lift([(0, "cmp", "x1, #8", ""), (4, "b.ne", "#0xc", ""),
                 (8, "str", "xzr, [x2, #7]", ""), (12, "ret", "", "")])[0] == (
        "if (x1 == 8) {")
    # A select reads the flags as the branch does.
    assert lift([(0, "subs", "x1, x1, #8", ""), (4, "csel", "x0, x3, x4, ne", ""),
                 (8, "ret", "", "")]) == [
        "var t0 = x1;", "return t0 != 8 ? x3 : x4;"]
    # cbz and tbz test their register as it is when they run, not the flags left by
    # the instruction before, and with nothing reading the flags nothing is named.
    # The register they test is the one the `subs` wrote, and #239 knows what that is
    # now, so it reads as the value rather than as the bare name after a raw line.
    assert lift([(0, "subs", "x1, x1, #8", ""), (4, "cbz", "x1, #0xc", ""),
                 (8, "str", "xzr, [x2, #7]", ""), (12, "ret", "", "")])[0] == (
        "if ((x1 - 8) != 0) {")
    assert lift([(0, "subs", "x1, x1, #2", ""), (4, "tbnz", "x1, #1, #0xc", ""),
                 (8, "str", "xzr, [x2, #7]", ""), (12, "ret", "", "")])[0] == (
        "if (((x1 - 2) >> 1) & 1 == 0) {")
    assert lift([(0, "ldur", "x0, [x2, #7]", ""), (4, "cmp", "x0, #5", ""),
                 (8, "stur", "xzr, [x2, #7]", ""), (12, "cbz", "x0, #0x14", ""),
                 (16, "stur", "x0, [x2, #0xf]", ""), (20, "ret", "", "")])[2] == (
        "if (t0 != 0) {")
    assert lift([(0, "subs", "x1, x1, #8", ""), (4, "str", "x1, [x2, #7]", ""),
                 (8, "ret", "", "")])[0] == "x2.field_0x8 = x1 - 8;"
    # ...nor where the flags are replaced, or an operand overwritten, before the select.
    # What says the select was declined is the select itself staying raw, since the
    # `subs` above it no longer prints a line of its own (#239).
    for row in (("sbcs", "x5, x6, x7"), ("mov", "x1, #3")):
        body = lift([(0, "subs", "x1, x1, #8", ""), (4, *row, ""),
                     (8, "csel", "x0, x3, x4, ne", ""), (12, "ret", "", "")])
        assert any(ln.startswith("csel ") for ln in body), body


#: The shape of 3.4.4's `Rect.fromPoints` (#121): x8 holds a field read before the
#: branches, and the only path that overwrites x2, which the read is spelled with, is the
#: `umulh` one, so the field is named there and nowhere else. Every other path reaches the
#: store at the end by a goto.
_FROM_POINTS = [
    ("ldur", "x8, [x2, #7]"), ("ldur", "x4, [x2, #15]"), ("ldur", "x5, [x3, #15]"),
    ("cmp", "x4, x5"), ("b.le", "#0x1c"), ("mov", "x6, x5"), ("b", "#0x70"),
    ("cmp", "x5, x4"), ("b.le", "#0x2c"), ("mov", "x6, x4"), ("b", "#0x70"),
    ("cmp", "x4, #0"), ("b.ne", "#0x3c"), ("add", "x6, x4, x5"), ("b", "#0x70"),
    ("cmp", "x4, #0"), ("b.ne", "#0x5c"), ("cmp", "x5, #7"), ("b.eq", "#0x5c"),
    ("b.ne", "#0x58"), ("umulh", "x2, x5, x5"), ("cmp", "x2, #0"), ("b.lt", "#0x64"),
    ("cmp", "x5, #9"), ("b.ne", "#0x6c"), ("mov", "x6, x5"), ("b", "#0x70"),
    ("mov", "x6, x4"), ("stur", "x6, [x1, #15]"), ("stur", "x8, [x1, #7]"), ("ret", "")]


@_gotos_kept
def test_a_join_reads_no_name_only_some_of_its_paths_set():
    # A name is set on the paths through the place it is set, and only those. A goto join
    # kept every register no block between wrote, and naming a value writes none, so the
    # join read a name only one path had set: `x1.field_0x8 = t10;` in the shape above
    # (#121). x8 is what the first row loaded on every path, under one name on the path
    # through the `umulh`, which writes the x2 it was loaded off, and as
    # `x2.field_0x8` on the others. So each way in sets a name for it. The bare x8 this
    # asked for read as the value the function came in with, which is on none of them.
    from jadart.expr import lift_function

    def lift(rows):
        return [ln.strip() for ln in lift_function(
            [(i * 4, *r, "") for i, r in enumerate(rows)])]
    body = lift(_FROM_POINTS)
    name = re.fullmatch(r"x1\.field_0x8 = (t\d+);", body[-2])
    assert name and "x1.field_0x8 = x8;" not in body, body
    assert "var t1 = x2.field_0x8;" in body and "= t1;" in " ".join(body), body
    assert not [ln for ln in body if re.search(r"\bx8\b", ln)], body
    # A loop that opens an arm declares its names inside the arm, not at the `if` above
    # it, so a goto past the arm does not find them set: here the label after the loop
    # read `t1`, set only in the loop.
    body = lift([("add", "x17, x14, #7"), ("swp", "x11, x7, [x17]"),
                 ("cbnz", "x3, #0x18"), ("stlr", "x7, [x17]"), ("b.eq", "#0x1c"),
                 ("tbz", "x9, #63, #0xc"), ("b", "#0x1c"), ("stur", "x7, [x2, #71]"),
                 ("ret", "")])
    assert body[-2] == "x2.field_0x48 = x7;", body
    body = lift([("add", "x8, x4, #49"), ("cbz", "x11, #0x18"), ("add", "x17, x14, #31"),
                 ("cbnz", "x0, #0x1c"), ("sub", "x10, x8, x1"), ("tbz", "x9, #63, #0x8"),
                 ("add", "x17, x14, #31"), ("swp", "x8, x4, [x17]"), ("ret", "")])
    # The note says what the register the line STORES holds, which is the value the
    # block before the loop put there: the loop does not write x8, so it is not
    # forgotten at the exit any more and the note has something to say (#228). And
    # x17: both ways into the label bring `x14 + 31`, the goto out of the loop and the
    # block that falls in past the `if`, an edge the join never saw before #461.
    assert body[-2] == "swp x8, x4, [x17]   // x17 holds t0, x8 holds x4 + 49", body
    assert body.count("t0 = x14 + 31;") == 2 and "var t0;" in body, body
    # The loop's head writes x17 before any line reads it, and so does the block its
    # `break` goes to. So nothing reads what the loop leaves there and the loop carries
    # no name for it: the label's own name is the one name x17 has (#504).
    assert not [ln for ln in body if ln.endswith("= x17;")], body
    # What a block that dominates the join names is set on every path, so it is kept:
    # a call's result, a phi bound above an `if` and a loop's name, each made before the
    # branches start.

    def ahead(prefix, tail):
        n = len(prefix) - 1
        moved = [(mn, f"#{int(op[1:], 16) + 4 * n:#x}")
                 if mn[0] == "b" and op.startswith("#") else (mn, op)
                 for mn, op in _FROM_POINTS[1:-2]]
        return lift(prefix + moved + tail)
    body = ahead([("bl", "#0x900"), ("mov", "x19, x0"), ("cbz", "x9, #0x14"),
                  ("add", "x10, x11, #1"), ("b", "#0x18"), ("add", "x10, x11, #2")],
                 [("stur", "x19, [x1, #0x17]"), ("stur", "x10, [x1, #0x1f]"),
                  ("ret", "")])
    # x1 read past the call is what the call handed back in it, the second field of
    # its result (#502), and not a bare x1 that read as the entry value (#176). The
    # point is the two names made above the branches, the result and the phi, which
    # the join still reads; their numbers move with the declarations minted first.
    joined = "\n".join(body)
    res = re.search(r"var (t\d+) = sub_0x900\(\.\.\.\);", joined)
    phi = re.search(r"\b(t\d+) = x11_unknown \+ 1;", joined)
    assert res and phi, body
    base = f"{res.group(1)}.$2"
    assert body[-3] == f"{base}.field_0x18 = {res.group(1)}.$1;", body
    assert body[-2] == f"{base}.field_0x20 = {phi.group(1)};", body
    body = ahead([("mov", "x8, #0"), ("add", "x8, x8, #1"), ("cmp", "x8, x13"),
                  ("b.lt", "#0x4")], [("stur", "x8, [x1, #7]"), ("ret", "")])
    assert body[-2] == "x1.field_0x8 = t0;", body
    # A raw write to a register in one arm changes it, though the register then prints as
    # itself, which is also how the value from before the `if` prints: the phi read the
    # entry x1 where the machine had the `umulh`.
    body = lift([("add", "x6, x1, #1"), ("cbz", "x7, #0x10"), ("umulh", "x1, x1, x3"),
                 ("b", "#0x14"), ("add", "x1, x1, #4"), ("stur", "x6, [x4, #7]"),
                 ("stur", "x1, [x4, #15]"), ("ret", "")])
    arm = body[body.index("umulh x1, x1, x3"):body.index("} else {")]
    assert "t1 = x1;" in arm and body[-2] == "x4.field_0x10 = t1;", body
    # ...as does a pointer the arm moves, `x4 += 8;`.
    body = lift([("cbz", "x7, #0x10"), ("ldr", "x0, [x4], #8"), ("str", "x0, [x5, #7]"),
                 ("b", "#0x14"), ("add", "x4, x4, #4"), ("stur", "x4, [x6, #7]"),
                 ("ret", "")])
    arm = body[body.index("x4 += 8;"):body.index("} else {")]
    assert "var t2;" in body and "t2 = x4;" in arm, body
    # A phi bound above an `if` holds what it was bound to only on the paths through the
    # binding. The clean fixture's `resolveAs` jumps into an arm of one from two places
    # outside it, and main declared it inside that arm: `var t1 = x0;`, which those
    # paths never ran, and then read `t1`. The arm a goto enters assigns it itself.
    _needs_capstone()
    from jadart.disasm import (load_instructions, disassemble_range, build_pool_map,
                               function_name_by_pc)
    from jadart.expr import make_arity_resolver
    image, fr, _hdr = load_instructions(CLEAN)
    p2n = function_name_by_pc(image, fr)
    pm, ar = build_pool_map(fr), make_arity_resolver(image)
    cr = next(c for c in image.all_ranges
              if c.pc_offset <= 0xae028 < c.pc_offset + (c.size or 0))
    body = [ln.strip() for ln in lift_function(
        _ann(image, disassemble_range(image, cr), p2n, pm), pm, arity=ar)]
    # Numbering is not the point and moves when another emitter mints a name first: the
    # declaration the goto-entered arm needs must be BARE, with no initialiser.
    assert not any(re.fullmatch(r"var t\d+ = x0;", l) for l in body), body
    assert any(re.fullmatch(r"var t\d+;", l) for l in body), body
    bare = [re.fullmatch(r"var (t\d+);", l).group(1) for l in body
            if re.fullmatch(r"var t\d+;", l) and f"{l[4:-1]} = false;" in body]
    assert len(bare) == 1, (bare, body)
    assert body.index("L_0xae0b0:") < body.index(f"{bare[0]} = false;"), body
    # ...and a phi an entered arm sets is set on every path into the `if`'s join, though
    # not on every path through its head: `ui.dart`'s goto into the arm keeps reading it.
    cr = next(c for c in image.all_ranges if c.pc_offset == 0x18d4e4)
    body = [ln.strip() for ln in lift_function(
        _ann(image, disassemble_range(image, cr), p2n, pm), pm, arity=ar)]
    # The call declines its argument list: the `stp x0, x1` before it is x0 and x1 saved
    # round the call and reloaded after, not two pushed arguments (#147). Which number it
    # gets is not the point and has moved twice, with #173 and again with #198, because it
    # counts the values named ahead of it.
    assert any(re.fullmatch(r"var t\d+ = pool_0x2650\.field_0x8\(\.\.\.\);", l)
               for l in body), body


def test_a_phi_name_nothing_reads_is_dropped():
    # `_phi` and `_render_loop` bind a name at a join or loop header whenever the paths
    # disagree about a register, before it is known whether the result is read. Where
    # nothing reads it, the declaration and the writes to it say nothing, `var t10 = t1;`
    # on an allocation slow path among them (#169). They go together, and stay whole where
    # dropping them would empty an if-arm or a loop body.
    from jadart.expr import _drop_dead_phis, lift_function, StackArity

    # the pass itself: a dead phi goes, decl and every assignment
    L = ["  var t0 = x1;", "  return x0;"]
    assert _drop_dead_phis(L, {"t0"}) == ["  return x0;"]
    split = ["  var t0;", "  if (c) {", "    t0 = x1;", "    keep();", "  } else {",
             "    t0 = x2;", "    other();", "  }", "  return x0;"]
    assert all("t0" not in ln for ln in _drop_dead_phis(split, {"t0"}))
    # a live phi stays
    live = ["  var t0 = x1;", "  t0 = t0 + 1;", "  return t0;"]
    assert _drop_dead_phis(live, {"t0"}) == live
    # kept whole where dropping would leave an arm holding nothing else
    alone = ["  var t0;", "  if (c) {", "    t0 = x1;", "  } else {", "    foo();", "  }",
             "  return x0;"]
    assert _drop_dead_phis(alone, {"t0"}) == alone
    # never dropped where an assignment makes a call: the call is a side effect
    call = ["  var t0;", "  t0 = foo(...);", "  bar();", "  return x0;"]
    assert _drop_dead_phis(call, {"t0"}) == call

    def lift(rows, **kw):
        rows = list(rows) + [("ret", "")]
        at, n = {}, 0
        for r in rows:
            if isinstance(r, str):
                at[r] = n * 4
            else:
                n += 1
        ann = []
        for r in (r for r in rows if not isinstance(r, str)):
            op = r[1]
            for nm, a in at.items():
                op = op.replace("@" + nm, "#%#x" % a)
            ann.append((len(ann) * 4, r[0], op, ""))
        return [ln.strip() for ln in lift_function(ann, **kw)]
    regs = [("mov", f"{r}, #{n}") for n, r in enumerate(("x1", "x2", "x3", "x5", "x6",
                                                         "x7"), 1)]
    one = {"arity": lambda pc: StackArity(6, 1)}
    # a loop carries the six argument registers for a call that declines to `...`, and
    # nothing reads them: the dead carries go, the call and the loop stay.
    out = lift(regs + [("str", "x9, [x15]"), "top", ("bl", "#0x200"),
                       ("stur", "x10, [x29, #-0x10]"), ("cbnz", "x20, @top")], **one)
    # The call's own number moves: it declares each clobbered register it left live
    # first, and those declarations are what the dead carries read (#176). The six that
    # are left over once the carries go are `_drop_unread`'s pass order, which its last
    # call already names and does not fix outside `blind_named`.
    assert any(re.fullmatch(r"var t\d+ = sub_0x200\(\.\.\.\);", ln) for ln in out), out
    assert not any(re.fullmatch(r"(var )?t\d+ = x1;", ln) for ln in out), out
    # The one name left is the call's result, which the `ret` reads past the loop
    # (#574).
    assert out[0] == "var t0;" and out[-1] == "return t0;", out
    assert not any(re.search(r"\{\s*\}", ln) for ln in out)
    # a loop whose carry is read keeps it
    out = lift([("mov", "x19, x1"), "top", ("bl", "#0x100"), ("add", "x19, x19, #1"),
                ("cbnz", "x20, @top"), ("stur", "x19, [x2, #7]")])
    # (t1, after the call's result the `ret` reads, `var t0;`, #574)
    assert "var t1 = x1;" in out and "t2.field_0x8 = t1;" in out, out
    assert out[0] == "var t0;" and out[-1] == "return t0;", out

    # and the if-join phi `_phi` binds: `values` on the clean fixture leaves a value NULL
    # unless a field is set, then nothing reads it, `var t = NULL; if (..) { t = ..; }`.
    _needs_capstone()
    import jadart
    body = [ln.strip() for ln in jadart.decompile(CLEAN, "0x29ce18")[0]["body"]]
    assert not any(ln.endswith("= NULL;") for ln in body), body
    assert "var t0 = InstantiateTypeArguments(...);" in body, body


def test_which_call_results_are_read_matches_a_walk_of_every_path():
    """A guard test (#296). `_d0_result_reads` carried the set of calls whose d0 may still
    be there forward, and now asks backward whether d0 is live past each call. Both have
    to be the answer of the plain question: a call in code the entry or a root reaches,
    on some path from which an instruction reads d0, or a `ret` hands it back, before
    anything writes it. On 400 random graphs, with loops, edges out of the map, blocks
    nothing reaches and extra roots, each instruction's kind is known here, and a walk
    of every path from every call is the oracle."""
    import random
    from jadart.cfg import Block
    from jadart.expr import _d0_result_reads
    kinds = [("call", "bl", "#0x100"), ("write", "blr", "x9"),
             ("write", "fmov", "d0, d1"), ("read", "fmov", "d1, d0"),
             ("both", "fadd", "d0, d0, d1"), ("none", "add", "x1, x1, #1"),
             ("ret", "ret", "")]
    seen = {True: 0, False: 0}
    for seed in range(400):
        rng = random.Random(seed)
        n = rng.randrange(1, 14)
        blocks, kind, returned = {}, {}, {}
        for i in range(n):
            b = 0x100 * i
            insns = []
            for j in range(rng.randrange(0, 5)):
                k, mn, op = rng.choice(kinds)
                a = b + 4 * j
                insns.append((a, mn, op, ""))
                if k == "ret":
                    returned[a] = rng.choice(("d0", "x0"))
                    k = "read" if returned[a] == "d0" else "none"
                kind[a] = k
            succ = [0x100 * rng.randrange(n) for _ in range(rng.randrange(0, 3))]
            if rng.random() < 0.1:
                succ.append(0xdead0)                     # out of the map
            blocks[b] = Block(b, insns, succ)
        entry = 0 if rng.random() < 0.95 else 0xbeef0
        roots = tuple(0x100 * rng.randrange(n) for _ in range(rng.randrange(0, 3)))

        def read_after(b, j):
            # Whether some path from just past instruction j of block b reads d0 before
            # anything writes it.
            done, todo = set(), [(b, j)]
            while todo:
                b, j = todo.pop()
                for (a, _mn, _op, _n) in blocks[b].insns[j:]:
                    if kind[a] in ("read", "both"):
                        return True
                    if kind[a] in ("call", "write"):
                        break
                else:
                    for s in blocks[b].succ:
                        if s in blocks and s not in done:
                            done.add(s)
                            todo.append((s, 0))
            return False
        reach, todo = set(), [r for r in (entry, *roots) if r in blocks]
        while todo:
            b = todo.pop()
            if b not in reach:
                reach.add(b)
                todo += [s for s in blocks[b].succ if s in blocks]
        want = {a for b in reach for j, (a, _m, _o, _n) in enumerate(blocks[b].insns)
                if kind[a] == "call" and read_after(b, j + 1)}
        got = _d0_result_reads(blocks, entry, returned, lambda *_a: True, roots)
        assert got == want, (seed, sorted(got), sorted(want))
        for a, k in kind.items():
            if k == "call":
                seen[a in want] += 1
    assert seen[True] > 100 and seen[False] > 100, seen


def test_a_trap_prunes_the_arm_that_calls_a_throw_and_traps():
    # Honouring a trap in tier 3 (#64): an arm that sets a value, calls a throw stub and
    # then traps never hands that value to the code after the `if`. With the false edge
    # past the `brk` (the old graph), this lifted to `var t1; ...; t1 = t0; return t1;`,
    # merging a value the machine never carries out. Tier 2 took the rule in #57; tier 3
    # takes it now, so the live arm's constant is the whole result.
    from jadart.expr import lift_function
    rows = [("cmp", "x1, #0"), ("b.ne", "#0x10"), ("mov", "x0, #7"), ("b", "#0x1c"),
            ("mov", "x0, #5"), ("bl", "#0x100"), ("brk", "#0"), ("ret", "")]
    body = "\n".join(lift_function([(i * 4, m, o, "")
                                    for i, (m, o) in enumerate(rows)]))
    assert "return 7;" in body, body
    # No phi over the trapping arm's value: it is not declared and not merged in.
    assert "var t" not in body and "return t" not in body, body


def test_a_value_a_join_lost_is_not_read_back_from_a_slot_as_the_register():
    # A register the arms of an `if` disagree about is dropped to its bare name, which
    # reads like the entry value and like a raw line\'s result. A frame slot that stored
    # it kept the text `x6` while a later join left `x6` meaning something else, and a
    # reload read the wrong one: two field stores both printed `x6` though the machine
    # holds different values (#140). The slot is now tied to the lost register and
    # dropped when it is reassigned, so the reload reads the register afresh.
    from jadart.expr import lift_function

    def lift(rows):
        rows = list(rows) + [("ret", "")]
        at, n = {}, 0
        for r in rows:
            if isinstance(r, str):
                at[r] = n * 4
            else:
                n += 1
        ann = []
        for r in (r for r in rows if not isinstance(r, str)):
            op = r[1]
            for nm, a in at.items():
                op = op.replace("@" + nm, "#%#x" % a)
            ann.append((len(ann) * 4, r[0], op, ""))
        return [ln.strip() for ln in lift_function(ann)]

    out = lift([("cmp", "x5, #0"), ("csel", "x6, x1, x2, eq"), ("stur", "x6, [x20, #7]"),
                ("cbz", "x5, @L1"), ("ldr", "x6, [x20, #0x17]"), ("b", "@J1"),
                "L1", ("ldr", "x6, [x20, #0x1f]"),
                "J1", ("stur", "x6, [x29, #-8]"),
                ("cbz", "x5, @L2"), ("ldr", "x6, [x20, #0x27]"), ("b", "@J2"),
                "L2", ("ldr", "x6, [x20, #0x2f]"),
                "J2", ("stur", "x6, [x20, #0x37]"),
                ("ldur", "x0, [x29, #-8]"), ("stur", "x0, [x20, #0x3f]")])
    # the slot read (field_0x40) must not share a name with the direct store: the two
    # are different values. Each join has its own name now (#409), and the reload reads
    # the first one's.
    assert out[1:7] == ["var t0;", "if (x5 != 0) {", "t0 = x20.field_0x18;", "} else {",
                        "t0 = x20.field_0x20;", "}"], out
    assert out[-3:] == ["x20.field_0x38 = t1;", "x20.field_0x40 = t0;", "return t0;"], out
    # a slot holding a lost register whose register is never reassigned still reads it:
    # here x6 is lost at the join, spilled, and read straight back.
    out = lift([("cbz", "x5, @A"), ("ldr", "x6, [x1, #7]"), ("b", "@B"),
                "A", ("ldr", "x6, [x1, #0xf]"),
                "B", ("stur", "x6, [x29, #-8]"), ("ldur", "x3, [x29, #-8]"),
                ("stur", "x3, [x20, #7]")])
    assert out[-2:] == ["x20.field_0x8 = t0;", "return x0;"], out   # the join's name

    # A loop that carries a lost register renames it; the slot that spilled it is dropped
    # there too, so a reload in the body reads the register, not the dangling name.
    out = lift([("cbz", "x5, @L1"), ("ldr", "x6, [x20, #0x17]"), ("b", "@J1"),
                "L1", ("ldr", "x6, [x20, #0x1f]"), "J1", ("stur", "x6, [x29, #-8]"),
                "LH", ("ldur", "x9, [x29, #-8]"), ("stur", "x9, [x20, #0x40]"),
                ("add", "x6, x6, #1"), ("subs", "x3, x3, #1"), ("cbnz", "x3, @LH"),
                ("stur", "x6, [x20, #0x48]")])
    # Still not x6, which the loop steps. The slot holds the join's name, written once
    # above the loop, and the reload reads that on every trip (#409).
    assert "x20.field_0x41 = t0;" in out, out
    assert "x20.field_0x41 = x6;" not in out, out

    # A lost value tied in only the else arm of a join: the slot is dropped, not left
    # untied, so a later reassignment cannot leave it reading stale.
    out = lift([("cbz", "x5, @E"), ("ldur", "x6, [x1, #7]"), ("b", "@M"),
                "E", ("cbz", "x4, @F"), ("ldur", "x6, [x1, #0xf]"), ("b", "@G"),
                "F", ("ldur", "x6, [x1, #0x17]"), "G", ("stur", "x6, [x29, #-8]"),
                "M", ("stur", "x6, [x29, #-8]"), ("ldur", "x6, [x1, #0x1f]"),
                ("ldur", "x9, [x29, #-8]"), ("stur", "x9, [x20, #0x27]")])
    assert out[-2:] == ["x20.field_0x28 = t1;", "return x0;"], out
    assert "x20.field_0x28 = x6;" not in out, out


def test_an_if_that_only_set_a_class_id_nothing_reads_goes_whole():
    """The rows of #570, `get:_error` on the clean fixture. A type test loads the class
    id, 60 for a Smi and the `tags` field's bits otherwise, and compares it; the walk
    strips the test, and the id is left set by an `if` and read by nothing. Dropping its
    lines would leave the arm empty, so `_drop_dead_phis` kept them: 605 such names on
    the clean build. Every arm of that `if` would empty and its condition makes no call,
    so the `if` goes whole, and with it a name only its condition read."""
    tts = ("tbz w0, #0, L1\nldur x4, [x0, #-1]\nubfx x4, x4, #0xc, #0x14\nL1:\n"
           "cmp x4, #0x875\nb.eq L2\nldr x8, [x27, #0x1678]\nldr x3, [x27, #0x1888]\n"
           "bl TTS\nL2:\n")
    got = _lift_485("mov x4, #0x3c\n" + tts + "ret\n")
    assert got == ["return x0;"], got

    # The same chain nested in an `else if` chain of the same kind: all of it goes, and
    # so does `t1`, which only the conditions read.
    from jadart.expr import _drop_dead_phis
    nested = ["  var t1 = x1.field_0x8;", "  var t0 = 60;", "  if (t1 & 1 != 0) {",
              "    t0 = 1;", "    if (x2 != 0) {", "      t0 = 2;", "    }",
              "  } else if (t1 == 3) {", "    t0 = 3;", "  } else {", "    t0 = 4;",
              "  }", "  return x0;"]
    assert _drop_dead_phis(nested, {"t0", "t1"}) == ["  return x0;"]


def test_guard_an_if_whose_condition_calls_is_kept_whole():
    """A condition that makes a call is a side effect: the `if` stays, and its arm keeps
    the dead name, as before #570, so the arm is not printed empty."""
    from jadart.expr import _drop_dead_phis
    lines = ["  var t0 = 60;", "  if (foo(x0) != 0) {", "    t0 = 1;", "  }",
             "  return x0;"]
    assert _drop_dead_phis(lines, {"t0"}) == lines
    chain = ["  var t0 = 60;", "  if (x0 != 0) {", "    t0 = 1;",
             "  } else if (bar(x1)) {", "    t0 = 2;", "  }", "  return x0;"]
    assert _drop_dead_phis(chain, {"t0"}) == chain


def test_guard_an_if_with_one_live_arm_is_unchanged():
    """Only an `if` every arm of which would empty goes (#570). One live arm keeps the
    chain as it was, the dead name included, so its other arm is not printed empty; a
    label or a jump in an arm keeps it too."""
    from jadart.expr import _drop_dead_phis
    live = ["  var t0 = 60;", "  if (x0 & 1 != 0) {", "    t0 = 1;", "  } else {",
            "    x1.field_0x8 = x0;", "  }", "  return x0;"]
    assert _drop_dead_phis(live, {"t0"}) == live
    label = ["  var t0 = 60;", "  if (x0 != 0) {", "    t0 = 1;", "  } else {",
             "    L1:", "  }", "  return x0;"]
    assert _drop_dead_phis(label, {"t0"}) == label
    jump = ["  var t0 = 60;", "  while (true) {", "    if (x0 != 0) {", "      t0 = 1;",
            "      break;", "    }", "    x0 = x0.field_0x8;", "  }", "  return x0;"]
    assert _drop_dead_phis(jump, {"t0"}) == [ln for ln in jump if "t0" not in ln]


def test_a_store_through_a_base_the_join_lost_names_it_unknown():
    """A store whose BASE register a join lost is written through a name, not through the
    register (#208, from #198).

    The two arms left different values in it, so the register's own name says the object
    the function came in with while the machine has one of the two others, and the store
    writes a field of the wrong object. That is #206's rule at the other map: a fallback
    must not borrow a name that already means something, and #216's at the other end of
    the same argument. The name has no initialiser, `var tN;`, which says the lifter does
    not know what this points at.

    `lost` and not every register the walk drops to its bare name. A loop exit drops the
    ones the loop writes, which takes the class from 17 stores to 147, and naming those
    costs 152 more blocks holding nothing but a declaration nothing reads, and contradicts
    the loop-reload expectations two tests below this one. Measured and left on the issue.
    """
    from jadart.expr import lift_function

    def lift(rows):
        return [ln.strip() for ln in lift_function(
            [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)])]

    # One arm loads x2 from itself, the other copies x4 into it, and the store after the
    # join uses x2 as its base.
    # The `nop` is a block nothing reaches, placed after the body since #266; the `if`
    # above the store is there only for the label its goto names.
    got = lift([("cbz", "x3, #0x10"), ("ldur", "x2, [x2, #7]"), ("b", "#0x14"),
                ("nop", ""), ("mov", "x2, x4"),
                ("stur", "x1, [x2, #0xb]"), ("ret", "")])
    # Since #409 the join has a name, so the base is known and no longer `var t0;`
    # with nothing assigned to it.
    assert got[:8] == ["var t0;", "if (x3 != 0) {", "t0 = x2.field_0x8;", "} else {",
                       "L_0x10:", "t0 = x4;", "}", "t0.field_0xc = x1;"], got
    # Where the arms AGREE the register is not lost and keeps its own name, which is the
    # value the function came in with and reads right.
    agree = lift([("cbz", "x3, #0x10"), ("mov", "x5, #1"), ("b", "#0x14"),
                  ("nop", ""), ("mov", "x5, #2"),
                  ("stur", "x1, [x2, #0xb]"), ("ret", "")])
    assert "x2.field_0xc = x1;" in agree, agree
    # And a role register is not renamed: THR, SP, FP and PP hold the same thing all the
    # way through, so their own spelling is right wherever it appears.
    thr = lift([("cbz", "x3, #0x10"), ("ldur", "x2, [x2, #7]"), ("b", "#0x14"),
                ("nop", ""), ("mov", "x2, x4"),
                ("stur", "x1, [x26, #0xb]"), ("ret", "")])
    assert "THR.field_0xb = x1;" in thr, thr


def _flat_stmts(stmts, out=None):
    """Every statement in a structured list, nesting flattened, for a membership test."""
    out = [] if out is None else out
    for st in stmts:
        out.append(st)
        if st[0] == "if":
            _flat_stmts(st[2], out)
            _flat_stmts(st[3], out)
        elif st[0] == "loop":
            _flat_stmts(st[2], out)
    return out


@_gotos_kept
def test_the_section_after_a_trap_does_not_feed_the_join_below_it():
    # `structure` places the code after a trap, or after a call that cannot return, as its
    # own section (#57, #234), because an exception edge the CFG does not model may reach
    # it. That section FALLS THROUGH into the block below it, and `_reenter` stated the
    # rule for a section that does not fall through only, so what the walk was carrying
    # out of it reached a block with other ways in: `add x2, x9, #0x1b` at 0x8 flowed into
    # the join at 0xc, whose other way in is the `goto` out of the loop, and `return x9 +
    # 27 | x11;` came out of a value that way in never computes (#237).
    #
    # The goto-join's own meet (`_join_kill`) is what exists to stop that, and it cannot
    # see this one: the narrowing it makes from the join's immediate dominator can never
    # hold a block no path from the entry reaches. The guard is `_reenter` asked on
    # arrival. The section is still placed either way: a catch entry is one of these.
    #
    # `subs` and not `sub`, which no fold may step inside a condition, so the loop's two
    # tests stay apart and the way out to 0xc stays a goto (#592).
    from jadart.cfg import build_cfg, structure
    from jadart.expr import lift_function
    rows = [("cbz", "x1, #0x14"), ("brk", "#0"), ("add", "x2, x9, #0x1b"),
            ("orr", "x0, x2, x11"), ("ret", ""),
            ("mul", "x5, x6, x12"), ("cbz", "x8, #0xc"), ("cbz", "x9, #0x28"),
            ("subs", "x7, x7, #1"), ("cbnz", "x7, #0x14"),
            ("add", "x4, x4, #2"), ("ret", "")]
    ann = [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)]
    blocks, entry = build_cfg(ann)
    assert not [a for a in blocks if 0x8 in blocks[a].succ], "0x8 must have no way in"
    assert sorted(a for a in blocks if 0xc in blocks[a].succ) == [0x8, 0x14]
    assert ("goto", 0xc) in _flat_stmts(structure(blocks, entry)), (
        "the join has to be one a goto reaches, or this tests nothing")
    body = "\n".join(lift_function(ann, arch="arm64"))
    assert "x9 + 27" not in body, (
        f"the join reads what the section above it wrote, on a path that never ran\n"
        f"{body}")
    assert "return x2 | x11;" in body, body
    assert "L_0x8:" in body, f"the section itself still has to be placed\n{body}"


def test_a_join_inside_a_section_nothing_reaches_keeps_what_both_its_paths_agree_on():
    # The other half of the question above, and the first fix for it got this wrong. A
    # region nothing reaches is still a region: its own flow is the only flow there is,
    # so a join INSIDE one, whose every way in is inside it too, has nothing to meet with.
    # Asking only whether the arriving state came out of such a region wiped the join at
    # 0x20 here, where both paths carry `x2 = x9 + 27` and the store printed it; the
    # output then read `x8.field_0x1 = x2;`, a bare register no line of the body binds,
    # for a value it had. So the guard asks for a predecessor the entry CAN reach, the one
    # the arriving state cannot speak for (#237).
    from jadart.cfg import build_cfg
    from jadart.expr import lift_function
    rows = [("cbz", "x1, #0x28"), ("brk", "#0"), ("add", "x2, x9, #0x1b"),
            ("cbz", "x3, #0x1c"), ("str", "x4, [x7]"), ("b", "#0x20"),
            ("nop", ""), ("str", "x5, [x7]"), ("str", "x2, [x8]"), ("ret", ""),
            ("str", "x6, [x9]"), ("ret", "")]
    ann = [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)]
    blocks, _entry = build_cfg(ann)
    reach = {0x0, 0x4, 0x28}
    assert not [a for a in blocks if 0x8 in blocks[a].succ], "0x8 must have no way in"
    assert not [p for p in (0x10, 0x1c) if p in reach], "the join's ways in are both in"
    body = "\n".join(lift_function(ann, arch="arm64"))
    assert "x8.field_0x1 = x9 + 27;" in body, (
        f"both ways into the join carry x9 + 27, so the store has it\n{body}")


def test_a_join_a_section_falls_into_still_binds_its_phi_name():
    # The arrival guard of #237 replaces the state of a block a section nothing reaches
    # falls into. `_join_write` runs right after it, on the same fall-through, and records
    # WHICH EDGE wrote the join's phi name; the join binds the register to that name only
    # where every way in wrote it. `_reenter` had put the join's own address in
    # `State.src` by then, so the record named the join and not the edge, no set of edges
    # could
    # ever cover the predecessors, and the join dropped to the bare machine register: #123
    # again, by another road.
    #
    # Here the loop writes x2 on both arms and prints it on one (`clz x2, x9` is a raw
    # line); the join at 0xc reads it. With the record right, the join reads a name every
    # edge binds, and the section's own edge binds it to the bare register, since that
    # value is the one no way in justifies. With the record wrong it read `x2`, which on
    # the `x10 == 0` path is the value the function came in with and not the `x9 + 1` the
    # machine has. `subs` keeps the loop's last two tests apart, as above (#592).
    import re
    from jadart.cfg import build_cfg
    from jadart.expr import lift_function
    rows = [("cbz", "xzr, #0x14"), ("brk", "#0"), ("add", "x2, x9, #0x1b"),
            ("orr", "x0, x2, x11"), ("ret", ""),
            ("cbz", "x10, #0x20"), ("clz", "x2, x9"), ("b", "#0x24"),
            ("add", "x2, x9, #1"),
            ("cbz", "x8, #0xc"), ("cbz", "x12, #0x34"),
            ("subs", "x7, x7, #1"), ("cbnz", "x7, #0x14"),
            ("add", "x4, x4, #2"), ("ret", "")]
    ann = [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)]
    blocks, _entry = build_cfg(ann)
    assert not [a for a in blocks if 0x8 in blocks[a].succ], "0x8 must have no way in"
    assert len([a for a in blocks if 0xc in blocks[a].succ]) > 1, "0xc has to be a join"
    body = "\n".join(lift_function(ann, arch="arm64"))
    ret = re.search(r"return (\S+) \| x11;", body)
    assert ret, f"no return rendered\n{body}"
    name = ret.group(1)
    assert re.fullmatch(r"t\d+", name), (
        f"the join returns `{name}`, which only one arm of the loop prints a write to"
        f"\n{body}")
    assert sum(1 for ln in body.split("\n")
               if re.match(rf"\s*{name} = ", ln)) >= 2, (
        f"`{name}` has to be written on every way into the join\n{body}")


def test_a_computed_address_is_one_under_a_name_and_past_a_join():
    """The record is the value's and not the text's: the type-argument store survived
    wherever the address was given a name first. The clean fixture's 0x19d860 steps x1
    by 0x10 round a loop and stores `stur w22, [x1, #-1]`, which printed `t3.tags =
    NULL;` under `var t3 = t0 + 1 + 16;` (#329). A name carries what its value was, and
    where the walk has only a register's name, at a loop header, a join or a label,
    the rows on every way in say whether any of them left arithmetic there
    (`_addr_facts`)."""
    lift = _lift_329
    # The loop cursor: the name is made before the body is walked.
    assert lift(("add", "x1, x0, #0x10"), ("stur", "w22, [x1, #-1]"),
                ("add", "x1, x1, #0x10"), ("cmp", "x1, x3"), ("b.lo", "#0x4")) == [
        "var t0 = x0 + 16;", "while (true) {", "(t0 - 1).field_0x1 = NULL;",
        "if ((t0 + 16) u>= x3) {", "break;", "}", "t0 += 16;", "}",
        "return x0;"]
    # Named because a store went by.
    assert lift(("add", "x0, x0, #1"), ("ldur", "w6, [x5, #0x4f]"),
                ("add", "x5, x0, x6, lsl #2"), ("stur", "x9, [x7, #0x4f]"),
                ("stur", "w1, [x5, #-1]"))[-2] == "(t0 - 1).field_0x1 = x1;"
    # Computed on one way in and an object pointer on the other.
    assert lift(("cbz", "x5, #0xc"), ("add", "x1, x1, #8"), ("b", "#0xc"),
                ("ldur", "x0, [x1, #-1]")) == [
        "var t0 = x1;", "if (x5 != 0) {", "t0 = x1 + 8;", "}",
        "return (t0 - 1).field_0x1;"]
    # Spilled and read back, past a call and past a join.
    spill = [("add", "x0, x1, #0x10"), ("stur", "x0, [x29, #-8]")]
    back = [("ldur", "x3, [x29, #-8]"), ("ldur", "x0, [x3, #-1]")]
    assert lift(*spill, ("bl", "#0x1000"), *back)[-1] == "return x1.field_0x10;"
    assert lift(*spill, ("cbz", "x5, #0x10"), ("bl", "#0x1000"), *back)[-1] == (
        "return x1.field_0x10;")
    # A Smi check is the compiler's word that the value is a Dart object: tagged on
    # one arm, a call's result on the other, the class id is still read off the header,
    # but only on the edge where the tag bit is set, and only of bit 0.
    arms = [("cbz", "x5, #0x10"), ("sbfiz", "x0, x1, #1, #0x1f"), ("b", "#0x14"),
            ("nop", ""), ("bl", "#0x1000")]
    read = [("ldur", "x2, [x0, #-1]"), ("mov", "x0, x2")]
    assert "t2 = t1.tags;" in lift(*arms, ("mov", "x2, x0"), ("tbz", "w0, #0, #0x24"),
                                   *read)
    assert "t2 = (t1 - 1).field_0x1;" in lift(*arms, ("mov", "x2, x0"),
                                              ("tbnz", "w0, #0, #0x24"), *read)
    assert "t2 = (t1 - 1).field_0x1;" in lift(*arms, ("mov", "x2, x0"),
                                              ("tbz", "w0, #1, #0x24"), *read)
    # `and w16, w0, w3; tbz w16, #0` is that check of two values at once, the Mint arm
    # of an integer equality: bit 0 of the AND is set only where it is set in both.
    both = ("and", "w16, w0, w3")
    assert "t4 = t2.tags;" in lift(*arms, both, ("tbz", "w16, #0, #0x24"), *read)
    assert "t4 = (t2 - 1).field_0x1;" in lift(*arms, both, ("tbnz", "w16, #0, #0x24"),
                                              *read)
    assert lift(("add", "x0, x1, #8"), ("tbz", "w0, #0, #0x10"), *read)[2] == (
        "t0 = x1.field_0x8;")


def _fanin_346(ways, depth):
    """A join with `ways` one-row blocks leading into it, and under it a tree of blocks
    `depth` deep, each reading a field off a register that no row after the frame is
    set up writes."""
    rows = _PRO_346 + [("ldr", "x1, [x29, #0x10]")]
    join = (len(rows) + ways) * 4
    rows += [("cbz", f"x5, #{join:#x}")] * ways

    def under(d):
        at = len(rows) * 4
        if not d:
            rows.extend([("ldur", "x2, [x1, #0xf]"), ("ret", "")])
            return
        rows.extend([("ldur", "x2, [x1, #0xf]"),
                     ("cbz", f"x5, #{at + 8 + (2 ** d - 1) * 8:#x}")])
        under(d - 1)
        under(d - 1)

    under(depth)
    return [(k * 4, mn, op, "") for k, (mn, op) in enumerate(rows)]


def test_a_join_with_many_ways_in_is_not_read_again_for_every_row_under_it():
    """`Lifter._row_plain` follows the ways into a block as it reads its rows, and a
    join has as many as the body has branches to it. With only the rows capped, every
    way in was followed again for every read under the join: 400 ways into one block
    and 1,023 reads under it, 2,450 rows and about as many ways in as lift at Python's
    own recursion limit, took 0.132 s where the body took 0.054 s before the shortcut.
    The ways in are capped as the rows are, and it takes 0.062 s. Counted, not timed:
    what `_row_plain` itself calls, per row of the body, at 75 ways in and at 300. A
    guard: main has no such shortcut (#346)."""
    from jadart import expr
    steps = [0]

    def count(frame, event, arg):
        if event == "c_call" and frame.f_code.co_name == "_row_plain":
            steps[0] += 1

    def per_row(ways, depth):
        rows = _fanin_346(ways, depth)
        steps[0] = 0
        was = sys.getprofile()
        sys.setprofile(count)
        try:
            expr.lift_function(rows)
        finally:
            sys.setprofile(was)
        assert steps[0], (ways, depth)
        return steps[0] / len(rows)

    small, large = per_row(75, 5), per_row(300, 7)
    assert large <= small * 1.5 + 1, (small, large)


def test_a_32_bit_equality_reads_whole_only_what_every_path_proves_a_reference():
    """Three operands of a 32-bit comparison that printed whole and are read by half
    (#370). The null register was known by its name, and holds null only until the
    body writes it: `mov x22, x5; cmp w1, w22` printed `x1 == x5`. An equality with
    null was the identity test whatever the other side, and a number the body computed
    is no reference: `add x1, x22, x5, lsl #32; cmp w1, w22` is equal for every x5 and
    printed `(NULL + (x5 << 32)) == NULL`. And a four-byte load was known for its own
    low half past a join with an eight-byte load of the same field, which prints the
    same: `x13.field_0x8 < x2.toUnsigned(32)`."""
    import random
    one = lambda rows, cc: _untag_text(list(rows) + [("cset", f"x0, {cc}")])[:-len(
        " ? 1 : 0")]
    moved = one([("mov", "x22, x5"), ("cmp", "w1, w22")], "eq")
    assert moved == "x1.toUnsigned(32) == x5.toUnsigned(32)"
    summed = one([("add", "x1, x22, x5, lsl #32"), ("cmp", "w1, w22")], "eq")
    assert summed == "(NULL + (x5 << 32)).toUnsigned(32) == NULL.toUnsigned(32)"
    assert one([("add", "x1, x5, #1"), ("cmp", "w1, w22")], "ne") == (
        "(x5 + 1).toUnsigned(32) != NULL.toUnsigned(32)")
    pool = [("ldr", "x16, [x27, #0x120]"), ("add", "x1, x5, #1"), ("cmp", "w1, w16")]
    assert one(pool, "ne") == "(x5 + 1).toUnsigned(32) != pool_0x120.toUnsigned(32)"
    rng = random.Random(3702)
    for _ in range(200):
        env = _w_env(rng, ("x1", "x5"))
        env["NULL"] = rng.getrandbits(64)
        assert bool(_dart_int(moved, env)) == ((env["x1"] ^ env["x5"]) & 0xffffffff == 0)
        assert _dart_int(summed, env) == 1, env
    # What may be a reference is still compared whole with one: a register, a field
    # of four bytes or of eight, a frame slot.
    assert one([("cmp", "w1, w22")], "eq") == "x1 == NULL"
    for load in ("ldur w1, [x13, #7]", "ldur x1, [x13, #7]"):
        assert one([tuple(load.split(" ", 1)), ("cmp", "w1, w22")], "ne") == (
            "x13.field_0x8 != NULL")

    def joined(first, second):
        return _lift_rows([("cbz", "x3, #0xc"), ("ldur", first), ("b", "#0x10"),
                           ("ldur", second), ("cmp", "w1, w2"), ("cset", "x0, lo"),
                           ("ret", "")])[-1]
    assert joined("w1, [x13, #7]", "x1, [x13, #7]") == (
        "return x13.field_0x8.toUnsigned(32) < x2.toUnsigned(32) ? 1 : 0;")
    assert joined("x1, [x13, #7]", "w1, [x13, #7]") == (
        "return x13.field_0x8.toUnsigned(32) < x2.toUnsigned(32) ? 1 : 0;")
    assert joined("w1, [x13, #7]", "w1, [x13, #7]") == (
        "return x13.field_0x8 < x2.toUnsigned(32) ? 1 : 0;")


def test_a_join_past_a_raw_write_names_what_each_way_in_left():
    # #368. `umulh` prints as the instruction, and the register it wrote reads bare after
    # it. An arm then wrote the register without printing a line, the join dropped it to
    # bare, the empty `if` went, and `return x3;` under the raw line said the product on
    # the way that had put 7 there: 38 of 40 entry states disagreed with the CPU.
    then = [("umulh", "x3, x5, x6"), ("cbz", "x1, #0xc"), ("mov", "x3, #7"),
            ("mov", "x0, x3"), ("ret", "")]
    assert _lift_rows(then) == [
        "umulh x3, x5, x6", "var t0 = x3;", "if (x1 != 0) {", "t0 = 7;", "}", "return t0;"]
    # Both arms write it, and neither value is the raw line's.
    both = [("umulh", "x3, x5, x6"), ("cbz", "x1, #0x10"), ("mov", "x3, #7"),
            ("b", "#0x14"), ("mov", "x3, #9"), ("mov", "x0, x3"), ("ret", "")]
    assert _lift_rows(both) == [
        "umulh x3, x5, x6", "var t0;", "if (x1 != 0) {", "t0 = 7;", "} else {",
        "t0 = 9;", "}", "return t0;"]
    # A raw line that reads the register after the join says what it holds there.
    raw_reader = [("udiv", "x3, x5, x6"), ("cbz", "x1, #0xc"), ("mov", "x3, x2"),
                  ("clz", "x0, x3"), ("ret", "")]
    assert _lift_rows(raw_reader) == [
        "udiv x3, x5, x6", "var t0 = x3;", "if (x1 != 0) {", "t0 = x2;", "}",
        "clz x0, x3   // x3 holds t0", "return x0;"]
    # Every instruction the census found printed raw on real code, and a few more, by
    # one road. The join of a register nothing printed a write to stays bare: that is
    # the value on entry, a gap and not a claim.
    for mn, ops in (("smulh", "x3, x5, x6"), ("fcvtms", "x3, d0"), ("fcvtps", "x3, d0"),
                    ("fcvtms", "w3, d0"), ("ldar", "x3, [x9]"), ("ldar", "w3, [x9]"),
                    ("adr", "x3, #0x40"), ("csel", "x3, x5, x6, vs"),
                    ("csinc", "x3, x5, x6, vs"), ("adc", "x3, x5, x6"),
                    ("adcs", "x3, x5, x6"), ("sbcs", "x3, x5, x6"), ("udiv", "w3, w5, w6"),
                    ("clz", "x3, x5"), ("smull", "x3, w5, w6"), ("rbit", "x3, x5"),
                    ("extr", "x3, x5, x6, #3")):
        got = _lift_rows([(mn, ops)] + then[1:])
        assert got[0] == f"{mn} {ops}" and got[1:] == [
            "var t0 = x3;", "if (x1 != 0) {", "t0 = 7;", "}", "return t0;"], (mn, got)
    # With no raw line it printed `return x3;`, the same wrong line (#409).
    assert _lift_rows([("cbz", "x1, #0x8"), ("mov", "x3, #7"), ("mov", "x0, x3"),
                       ("ret", "")]) == [
        "var t0 = x3;", "if (x1 != 0) {", "t0 = 7;", "}", "return t0;"]


def test_joins_past_raw_writes_cost_the_same_per_row_at_any_length():
    # A guard on the cost, counted and not timed: naming these joins adds no walk that
    # grows with them, so four times the rows is four times the blocks lifted. Each unit
    # is a raw write, an arm that writes over it, a join and a read; every fourth is a
    # join the structurer reaches by a goto.
    import jadart.expr as expr
    real, calls = expr.Lifter._lift_block, [0]

    def counted(self, addr, st):
        calls[0] += 1
        return real(self, addr, st)

    def per_row(n):
        rows = []
        for i in range(n):
            at = len(rows) * 4
            if i % 4 == 3:
                rows += [("clz", "x3, x5"), ("cbz", f"x1, #{at + 0x10:#x}"),
                         ("mov", "x3, x2"), ("cbz", f"x2, #{at + 0x14:#x}"),
                         ("add", "x4, x4, #1"), ("stur", "x3, [x11, #15]")]
            else:
                rows += [("umulh", "x3, x5, x6"), ("cbz", f"x1, #{at + 0xc:#x}"),
                         ("mov", "x3, #7"), ("stur", "x3, [x11, #15]")]
        calls[0] = 0
        _lift_rows(rows + [("ret", "")])
        return calls[0] / len(rows)
    expr.Lifter._lift_block = counted
    try:
        small, large = per_row(100), per_row(400)
        assert 0 < large <= small * 1.25 + 1, (small, large)
    finally:
        expr.Lifter._lift_block = real


def test_a_join_of_two_moves_has_a_name_the_lines_after_it_read():
    """`cbz x5, 1f; mov x2, x6; b 2f; 1: mov x2, x4; 2: mov x1, x2; mov x2, #9; bl f`
    printed `f(x2, 9)` under no branch at all: the machine passes x6 or x4 and never
    the x2 it came in with (#409). A join of two plain values, a name, a constant or a
    field read on each way in, was left as the bare register, and a bare register
    past the join reads as the value on entry. It has a name now, as a join of two
    computed values has: read through a copy, through a temporary computed from it,
    past the call, by a plain return, with one way in that writes nothing, and with
    three ways in."""
    two = dict(arity=lambda pc: 2)
    join = [("cbz", "x5, #0xc"), ("mov", "x2, x6"), ("b", "#0x10"), ("mov", "x2, x4")]
    named = ["var t0;", "if (x5 != 0) {", "t0 = x6;", "} else {", "t0 = x4;", "}"]
    call = [("mov", "x2, #9"), ("bl", "#0x100")]
    assert _lift_rows(join + [("mov", "x1, x2")] + call + [("ret", "")], **two) == \
        named + ["return sub_0x100(t0, 9);"]
    assert _lift_rows(join + [("add", "x3, x2, #1"), ("mov", "x1, x3")] + call
                      + [("ret", "")], **two) == named + ["return sub_0x100(t0 + 1, 9);"]
    # x1 past the call is the second value the call hands back (#502), so the return
    # reads that; the argument is the join's.
    assert _lift_rows(join + [("mov", "x1, x2")] + call + [("mov", "x0, x1"),
                      ("ret", "")], **two) == named + ["return sub_0x100(t0, 9).$2;"]
    assert _lift_rows(join + [("mov", "x0, x2"), ("ret", "")]) == named + ["return t0;"]
    # One way in writes nothing: the name starts as what the register came in with.
    assert _lift_rows([("cbz", "x5, #0x8"), ("mov", "x2, x6"), ("mov", "x0, x2"),
                       ("ret", "")]) == [
        "var t0 = x2;", "if (x5 != 0) {", "t0 = x6;", "}", "return t0;"]
    # Three ways in, as the issue's comment has it: it printed `return x3;`.
    assert _lift_rows([("cbz", "x1, #0x18"), ("cbz", "x2, #0x10"), ("mov", "x3, #1"),
                       ("b", "#0x1c"), ("mov", "x3, #2"), ("b", "#0x1c"),
                       ("mov", "x3, #3"), ("mov", "x0, x3"), ("ret", "")]) == [
        "var t1;", "if (x1 != 0) {", "var t0;", "if (x2 != 0) {", "t0 = 1;", "} else {",
        "t0 = 2;", "}", "t1 = t0;", "} else {", "t1 = 3;", "}", "return t1;"]


def test_a_join_one_way_in_lost_the_register_at_is_a_value_nobody_knows():
    """Where one way in changed the register and ends with it spelled as itself, that way
    has no value to give a name. The join was left the bare register, taken for a gap
    (#409), and it is none: a bare d0 is the d0 the function came in with. Here the slow
    path of an allocation pushes q1, calls the stub and pops that into q0."""
    stub = "  ; -> _iso_stub_AllocateDoubleStub"
    rows = [("ldur", "d0, [x0, #7]", ""), ("cbz", "x5, #0x14", ""),
            ("str", "q1, [x15, #-0x10]!", ""), ("bl", "#0x100", stub),
            ("ldr", "q0, [x15], #0x10", ""), ("stur", "d0, [x1, #7]", ""),
            ("ret", "", "")]
    from jadart.expr import lift_function
    got = [ln.strip() for ln in lift_function(
        [(i * 4, mn, op, note) for i, (mn, op, note) in enumerate(rows)])]
    assert "t5.field_0x8 = d0_unknown;" in got, got
    assert not [ln for ln in got if re.search(r"= d0;", ln)], got


def test_naming_plain_joins_costs_the_same_per_row_at_any_length():
    # The cost, counted and not timed: a name for a join of plain values adds no walk
    # that grows with the joins (#409). The counts hold on main as well; what fails
    # there is the store at the end, which read the bare x3. Two shapes: one-armed
    # joins in a row, each writing x3, and joins nested inside each other after a raw
    # write to x3 or a write the lifter models.
    import jadart.expr as expr
    real, calls = expr.Lifter._lift_block, [0]

    def counted(self, addr, st):
        calls[0] += 1
        return real(self, addr, st)

    def row(n):
        rows = []
        for i in range(n):
            rows += [("cbz", f"x{1 + i % 2}, #{(len(rows) + 2) * 4:#x}"),
                     ("mov", f"x3, #{i % 100}")]
        return rows

    def nest(n, first):
        rows, end = [(first, "x3, x5, x6")], (1 + 2 * n) * 4
        for i in range(n):
            rows += [("cbz", f"x{1 + i % 2}, #{end:#x}"), ("mov", f"x3, #{i % 100}")]
        return rows

    def per_row(rows):
        calls[0] = 0
        got = _lift_rows(rows + [("stur", "x3, [x11, #15]"), ("ret", "")])
        assert re.fullmatch(r"x11\.field_0x10 = t\d+;", got[-2]), got[-2:]
        return calls[0] / len(rows)
    expr.Lifter._lift_block = counted
    try:
        for shape in (row, lambda n: nest(n, "umulh"), lambda n: nest(n, "mul")):
            small, large = per_row(shape(100)), per_row(shape(400))
            assert 0 < large <= small * 1.25 + 1, (small, large)
    finally:
        expr.Lifter._lift_block = real


@_gotos_kept
def test_a_run_of_joins_that_each_lose_the_next_is_not_walked_try_by_try():
    # The cost, counted and not timed: each join here reads the name of the one before
    # through an `if`, the first has a way in that lost d0, and so every walk made
    # without the lost one finds the next lost. Three tries end with only what a loop
    # carries named. They were three walks of the whole function and a fourth for the
    # answer; the walk that names every join says which ones lean on which, so the
    # second and third were counted and three walks made, at any length (#414). It is
    # four now, at any length still: a join whose way in lost d0 reads a value nobody
    # knows, which an `if` below names, so the ones the count gave up are not all lost,
    # and the count that says so is thrown away.
    #
    # The way in that loses d0 pops into it what d1 was saved as, round a stub's call.
    # One that pops d0 itself keeps it. The first join here was
    # one an `if` falls into, which lost x3 only because the join never saw that way
    # in; it has a name now (#461, the test below), and nothing leans on a lost one.
    import jadart.expr as expr
    from jadart.expr import lift_function
    init, made = expr.Lifter.__init__, [0]
    stub = "  ; -> _iso_stub_AllocateDoubleStub"

    def counted_init(self, *args, **kw):
        made[0] += 1
        return init(self, *args, **kw)

    def cliff(n):
        rows = [("ldur", "d0, [x0, #7]", ""), ("cbz", "x1, #0x18", ""),
                ("str", "q1, [x15, #-0x10]!", ""), ("bl", "#0x100000", stub),
                ("ldr", "q0, [x15], #0x10", ""), ("cbz", "x2, #0x1c", ""),
                ("add", "x4, x4, #1", "")]
        for i in range(n):
            at = len(rows)
            rows += [("cbz", f"x1, #{(at + 3) * 4:#x}", ""),
                     ("ldur", f"d0, [x5, #{7 + 8 * (i % 50)}]", ""),
                     ("cbz", f"x2, #{(at + 4) * 4:#x}", ""), ("add", "x4, x4, #1", "")]
        return rows + [("stur", "d0, [x11, #23]", ""), ("stur", "x4, [x11, #31]", ""),
                       ("ret", "", "")]

    def walks(n):
        made[0] = 0
        got = lift_function([(i * 4, mn, op, note)
                             for i, (mn, op, note) in enumerate(cliff(n))])
        return made[0], got
    expr.Lifter.__init__ = counted_init
    try:
        (few, small), (many, large) = walks(8), walks(60)
    finally:
        expr.Lifter.__init__ = init
    assert few == many == 4, (few, many)
    # No join a goto reaches kept a name for d0, and none reads the d0 the function came
    # in with, which no way in brings: each says it is not known, and the store at the
    # end reads the field or that. It read `d0` for all of them.
    assert not [ln for ln in large if re.fullmatch(r"\s*t\d+ = d0;", ln)], large[:30]
    assert re.fullmatch(r"t\d+\.field_0x18 = t\d+;", large[-3].strip()), large[-4:]
    lost = [ln for ln in large if re.fullmatch(r"\s*t\d+ = d0_unknown(_\d+)?;", ln)]
    assert len(lost) == 60, len(lost)
    assert len(small) == 156 and len(large) == 936, (len(small), len(large))


@_gotos_kept
def test_a_join_an_if_falls_into_is_named_on_the_way_in_from_each_arm():
    """`umulh x3, x5, x6; cbz x1, 1f; mov x3, #7; cbz x2, 2f; mov x3, #8; cbz x5, 1f;
    mov x3, #9; 1: add x4, x4, #1; 2: mov x0, x3` printed `t1 = x3;` under `1:`, which
    three ways reach: one with the `umulh` in x3, one with 8 and one with 9, and the
    name set to 8 or 9 above it was read by nothing (#461). The walk records a way
    into a join against the block it leaves, and past an `if` that was the block that
    decided the `if`, for both arms: the block holding `mov x3, #9` was never seen
    to reach the label, a join is named only when every way in is printed, and so
    this one was dropped and read the register bare. The state now says which
    blocks it leaves (`State.ways`), one for each arm that runs on."""
    head = [("cbz", "x1, #0x1c"), ("mov", "x3, #7"), ("cbz", "x2, #0x20"),
            ("mov", "x3, #8"), ("cbz", "x5, #0x1c"), ("mov", "x3, #9")]
    tail = [("add", "x4, x4, #1"), ("mov", "x0, x3"), ("ret", "")]
    named = ["if (x1 != 0) {", "t2 = 7;", "if (x2 != 0) {", "var t0 = 8;",
             "if (x5 != 0) {", "t0 = 9;", "}", "t1 = t0;", "L_0x1c:", "t2 = t1;", "}",
             "} else {", "t1 = x3;", "goto L_0x1c;", "}", "return t2;"]
    assert _lift_rows([("umulh", "x3, x5, x6")] + head + tail) == [
        "var t1;", "var t2;", "umulh x3, x5, x6"] + named
    # With no raw line it printed `return x3;` under no branch at all.
    assert _lift_rows(head + tail, base=4) == ["var t1;", "var t2;"] + named
    # Four ways in: two gotos and an `if` inside an `if` that falls into the label.
    assert _lift_rows([("cbz", "x1, #0x20"), ("mov", "x3, #7"), ("cbz", "x2, #0x24"),
                       ("mov", "x3, #8"), ("cbz", "x5, #0x20"), ("mov", "x3, #9"),
                       ("cbz", "x6, #0x20"), ("mov", "x3, #10")] + tail) == [
        "var t2;", "var t3;", "if (x1 != 0) {", "t3 = 7;", "if (x2 != 0) {",
        "var t1 = 8;", "if (x5 != 0) {", "var t0 = 9;", "if (x6 != 0) {", "t0 = 10;",
        "}", "t1 = t0;", "}", "t2 = t1;", "L_0x20:", "t3 = t2;", "}", "} else {",
        "t2 = x3;", "goto L_0x20;", "}", "return t3;"]
    # The value the join brings, stored and compared: both read the name.
    stored = _lift_rows([("umulh", "x3, x5, x6")] + head + [
        ("stur", "x3, [x11, #15]"), ("mov", "x0, x3"), ("ret", "")])
    assert "x11.field_0x10 = t1;" in stored and "x11.field_0x10 = x3;" not in stored, \
        stored
    past = [("cbz", "x2, #0x28") if row == ("cbz", "x2, #0x20") else row for row in head]
    compared = _lift_rows([("umulh", "x3, x5, x6")] + past + [
        ("cmp", "x3, x4"), ("b.lt", "#0x28"), ("mov", "x3, #1"), ("mov", "x0, x3"),
        ("ret", "")])
    assert "if (t1 >= x4) {" in compared, compared


def test_a_join_keeps_the_tag_an_arm_put_on_its_value():
    """`sbfiz x6, x8, #1, #31` on one arm, `sbfiz x6, x9, #1, #31` on the other and
    `cmp w6, #0x44` after printed `t0 = x10.field_0x8;`, `t0 = x11.field_0x8;` and
    `if (t0.toSigned(32) < 0x44)`: the register holds twice the field, and the name
    took the text the lifter keeps for a tagged value and dropped the mark beside
    it that says it is tagged (#478). A name now carries the mark where both arms
    have it, and holds the word each arm leaves, spelled out, where they do not."""
    load = [("ldur", "x8, [x10, #7]"), ("ldur", "x9, [x11, #7]")]
    rows, done = _tag_read(0x18)
    arms = ["var t0;", "if (x2 != 0) {", "t0 = x10.field_0x8;", "} else {",
            "t0 = x11.field_0x8;", "}"]
    tagged = "if ((t0.toSigned(31) << 1) < 0x44) {"
    assert _lift_rows(load + [
        ("cbz", "x2, #0x14"), ("sbfiz", "x6, x8, #1, #0x1f"), ("b", "#0x18"),
        ("sbfiz", "x6, x9, #1, #0x1f")] + rows) == arms + [tagged] + done
    # The 32-bit form of the tag on both arms: the name is the low word of each.
    assert _lift_rows(load + [
        ("cbz", "x2, #0x14"), ("sbfiz", "w6, w8, #1, #0x1f"), ("b", "#0x18"),
        ("sbfiz", "w6, w9, #1, #0x1f")] + rows) == [
        "var t0;", "if (x2 != 0) {", "t0 = x10.field_0x8.toUnsigned(32);", "} else {",
        "t0 = x11.field_0x8.toUnsigned(32);", "}", tagged] + done
    # Tagged on one arm only: the name is the word, and the read is of a word.
    word = ["var t0;", "if (x2 != 0) {", "t0 = x10.field_0x8.toSigned(31) << 1;",
            "} else {"]
    plain = "if (t0.toSigned(32) < 0x44) {"
    assert _lift_rows(load + [
        ("cbz", "x2, #0x14"), ("sbfiz", "x6, x8, #1, #0x1f"), ("b", "#0x18"),
        ("mov", "x6, x9")] + rows) == word + ["t0 = x11.field_0x8;", "}", plain] + done
    # The same field on both arms, tagged on one: it printed no name and no `if`,
    # `if (x10.field_0x8.toSigned(32) < 0x44)`, as if the arms held one value.
    rows, done = _tag_read(0x10)
    assert _lift_rows([
        ("ldur", "x8, [x10, #7]"), ("mov", "x6, x8"), ("cbz", "x2, #0x10"),
        ("sbfiz", "x6, x8, #1, #0x1f")] + rows) == word + [
        "t0 = x10.field_0x8;", "}", plain] + done
    # Tagged on one arm and boxed on the other, which is tagged too.
    rows, done = _tag_read(0x2c)
    assert _lift_rows(load + [
        ("cbz", "x2, #0x14"), ("sbfiz", "x6, x8, #1, #0x1f"), ("b", "#0x2c"),
        ("sbfiz", "x0, x7, #1, #0x1f"), ("cmp", "x7, x0, asr #1"), ("b.eq", "#0x28"),
        ("bl", "#0x3000", _MINT_509), ("stur", "x7, [x0, #7]"),
        ("mov", "x6, x0")] + rows) == [
        "var t0;", "if (x2 != 0) {", "t0 = x10.field_0x8;", "} else {", "t0 = x7;",
        "}", tagged] + done


@_gotos_kept
def test_naming_a_join_an_if_falls_into_takes_two_walks_at_any_length():
    # The cost, counted and not timed: the join above and a run of joins a goto
    # reaches after it, each reading the name of the one before. It was three walks,
    # the first join dropped and each one after it found lost in turn; every join has
    # a name now and the function is walked twice, at any length (#461).
    import jadart.expr as expr
    from jadart.expr import lift_function
    init, made = expr.Lifter.__init__, [0]

    def counted_init(self, *args, **kw):
        made[0] += 1
        return init(self, *args, **kw)

    def run(n):
        rows = [("cbz", "x1, #0x18"), ("mov", "x3, #7"), ("cbz", "x2, #0x1c"),
                ("mov", "x3, #8"), ("cbz", "x5, #0x18"), ("mov", "x3, #9"),
                ("add", "x4, x4, #1")]
        for i in range(n):
            at = len(rows)
            rows += [("cbz", f"x1, #{(at + 3) * 4:#x}"), ("mov", f"x3, #{10 + i % 50}"),
                     ("cbz", f"x2, #{(at + 4) * 4:#x}"), ("add", "x4, x4, #1")]
        return rows + [("stur", "x3, [x11, #23]"), ("stur", "x4, [x11, #31]"),
                       ("ret", "")]

    def walks(n):
        made[0] = 0
        got = lift_function([(i * 4, mn, op, "") for i, (mn, op) in enumerate(run(n))])
        return made[0], got
    expr.Lifter.__init__ = counted_init
    try:
        (few, small), (many, large) = walks(8), walks(60)
    finally:
        expr.Lifter.__init__ = init
    assert few == many == 2, (few, many)
    assert re.fullmatch(r"x11\.field_0x18 = t\d+;", large[-3].strip()), large[-4:]
    # Lines for each join added, the same at both lengths.
    assert len(large) - len(small) == 16 * 52, (len(small), len(large))


def test_a_throw_several_paths_reach_prints_once_for_each_with_its_own_value():
    """Two paths set x0 and branch to one block that throws it. That printed a name
    declared above the body, set on each path, a label and a goto: `t0 = 2; goto
    L_0x1020;`. Each path prints its own copy of the block, lifted from the state it
    arrives with, so each throws the value it holds and the name has no reader left.
    One way in moves the block whatever its length. More than one copies it only up to
    eight instructions, the size of the larger of the two groups such blocks fall into
    on the fixtures: of the 38 with several ways in, 14 hold 2 to 5 and the other 24
    hold 11 or more. Past that the label and every goto to it stay (#424)."""
    head = [("cbz", "x2, #0x1010"), ("mov", "x0, #1"), ("cbz", "x3, #0x1020"),
            ("b", "#0x1018"), ("mov", "x0, #2"), ("cbz", "x4, #0x1020"),
            ("mov", "x0, #0"), ("ret", "")]
    throw = [("bl", "#0x9000", _THROW_424)]
    body = _lift_noted(head + throw)
    assert body == ["if (x2 != 0) {", "if (x3 == 0) {", "throw 1;", "}", "} else {",
                    "if (x4 == 0) {", "throw 2;", "}", "}", "return 0;"], body
    # eight instructions: still a copy each
    body = _lift_noted(head + [("add", "x0, x0, #1")] * 7 + throw)
    ones = " + 1" * 7
    assert [ln for ln in body if ln.startswith("throw")] == [
        f"throw 1{ones};", f"throw 2{ones};"], body
    assert not any("goto" in ln or ln.startswith("L_") for ln in body), body
    # nine: the block where it was, under its label, and the goto to it
    body = _lift_noted(head + [("add", "x0, x0, #1")] * 8 + throw)
    assert body.count("L_0x1020:") == 1 and body.count("goto L_0x1020;") == 1, body
    assert len([ln for ln in body if ln.startswith("throw")]) == 1, body
    # ...unless one goto is the only way in, which moves it whole
    rows = [("mov", "x2, #0"), ("cmp", "x2, x3"), ("b.ge", "#0x1020"), ("cmp", "x2, x4"),
            ("b.hs", "#0x1028"), ("add", "x2, x2, #1"), ("b", "#0x1004"), ("brk", "#0"),
            ("mov", "x0, x2"), ("ret", "")]
    body = _lift_noted(rows + [("add", "x0, x2, #1")] + [("add", "x0, x0, #1")] * 8
                       + throw)
    assert f"throw t0{ones} + 1 + 1;" in body, body
    assert not any("goto" in ln or ln == "L_0x1028:" for ln in body), body


def test_a_call_on_the_slow_path_of_a_stack_check_is_printed():
    """`ldr x16, [x26, #0x48]`, `cmp x15, x16` and `b.ls LS` were taken for a stack
    check and blanked whatever LS held. With `bl foo` and `b` back there, the call
    was printed nowhere and the 7 set before the check read as stored after it: a
    binary could hide a call from the reader (#509). The check is cut only where LS
    is the stub's call and no more. Any other path is code: the check prints as a
    compare and the path under it, a call no note names and a store beside the stub's
    call alike."""
    for call, text in (("CALL", "foo(...)"), ("#0x9100", "sub_0x9100(...)")):
        got = _lift_485(_CUT_509 % f"bl {call}\n")
        at = got.index("if (SP u<= THR.field_0x48) {")
        assert f"var t1 = {text};" in got[at:] and _KEPT_509[0] not in got, got
    got = _lift_485(_CUT_509 % "bl SOVF\nstur x1, [x20, #0x1f]\n")
    assert got == ["if (SP u<= THR.field_0x48) {", "x20.field_0x20 = x1;",
                   "}"] + _KEPT_509, got
    # The way back is a `b` and no other row: a call of the row after the check
    # prints, and a branch on a register, which prints nothing, is not cut either.
    assert "var t1 = sub_0x1010(...);" in _lift_485(_CUT_509 % "bl SOVF\nbl LB\n")
    assert "b.ls" not in _cut_509(_CUT_509 % "bl SOVF\ncbz x1, LB\n")
    assert "b.ls" in _cut_509(_CUT_509 % "bl SOVF\n")


def test_a_frame_around_the_call_on_a_slow_path_hides_no_other_row():
    """A function with no frame pushes one around the stub's call on the slow path of
    its stack check, and that path is cut as the plain one is. Its rows are read one
    by one: with a function in the stub's place, a pop that loads x12 where FP was
    pushed, or one more row before the branch back, the path is code (#509)."""
    got = _lift_485(_CUT_509 % (_FRAMED_509 % "CALL"))
    assert "var t1 = foo(...);" in got and _KEPT_509[0] not in got, got
    got = _lift_485(_CUT_509 % (_FRAMED_509 % "SOVF").replace("ldp x29,", "ldp x12,"))
    assert "var t0 = SP.field_0x0;" in got and "x20.field_0x18 = t1;" in got, got
    got = _lift_485(_CUT_509 % (_FRAMED_509 % "SOVF" + "mov x12, #9\n"))
    assert got == ["var t0 = 7;", "if (SP u<= THR.field_0x48) {", "t0 = 9;", "}",
                   "x20.field_0x18 = t0;", "return x0;"], got
    for old, new, text in (("mov x29, x15", "mov x12, x15", "var t0 = SP;"),
                           ("mov x15, x29", "mov x12, x29", "var t0 = FP;"),
                           ("bl SOVF", "b SOVF", "return StackOverflow(...);")):
        got = _lift_485(_CUT_509 % (_FRAMED_509 % "SOVF").replace(old, new))
        assert text in got, (old, got)
    # A push of x12 where FP's is prints nothing, and is not the frame's all the same.
    odd = (_FRAMED_509 % "SOVF").replace("stp x29, x30", "stp x12, x30")
    assert "b.ls" not in _cut_509(_CUT_509 % odd)
    assert "b.ls" in _cut_509(_CUT_509 % (_FRAMED_509 % "SOVF"))
    # A load where the push is and a store where the pop is, of the same operands.
    for old, new in (("stp x29, x30", "ldp x29, x30"), ("ldp x29, x30", "stp x29, x30")):
        odd = (_FRAMED_509 % "SOVF").replace(old, new)
        assert "b.ls" not in _cut_509(_CUT_509 % odd), old


def test_a_stack_check_whose_slow_path_is_not_among_the_rows_is_not_cut():
    """The slow path of a check in a function longer than the rows that are read lies
    past them, and a branch can leave the function. What is there cannot be read, so
    the check is not cut: it prints, with where it goes. Nor is it where the rows are
    not four bytes apart and the row counted to is not the one the branch names
    (#509)."""
    from jadart.expr import strip_boilerplate
    got = _lift_485("mov x12, #7\nldr x16, [x26, #0x48]\ncmp x15, x16\nb.ls #0x9000\n"
                    + _STORE_509)
    assert got == ["if (SP u<= THR.field_0x48) {", "goto sub_0x9000;", "}"] + _KEPT_509
    rows = [(0x1000, "ldr", "x16, [x26, #0x48]", ""), (0x1004, "cmp", "x15, x16", ""),
            (0x1008, "b.ls", "#0x1014", ""), (0x100c, "ret", "", ""),
            (0x1014, "stur", "x1, [x20, #0x17]", ""),
            (0x1018, "bl", "#0x9200", _STACK_424), (0x101c, "b", "#0x100c", "")]
    assert strip_boilerplate(rows) == rows
    # A slow path of any length is read no further than the rows a stub call has.
    long = rows[:3] + [(0x100c + 4 * i, "mov", "x1, x2", "") for i in range(5000)]
    long[2] = (0x1008, "b.ls", "#0x1010", "")
    assert strip_boilerplate(long) == long
    # The same rows with the one the branch names in its place are the check.
    whole = rows[:4] + [(0x1010, "brk", "#0", ""), (0x1014,) + rows[5][1:],
                        (0x1018,) + rows[6][1:]]
    assert [r[1] for r in strip_boilerplate(whole)[:3]] == ["nop"] * 3


def test_a_cut_smi_box_leaves_nothing_known_of_what_its_mint_path_may_write():
    """The fall through of a cut Smi box calls a stub that may write x16 and x17,
    and the `bl` writes LR. A Mint allocated in line writes its temporary, and its
    slow path calls a stub that keeps nothing but what is pushed around the call.
    The walk steps none of those rows, so 7 set in x17 before a box printed as
    stored after it. Each reads a name no row sets past the box, and a register the
    rows hand back reads as it was set (#509)."""
    kept = ["x20.field_0x18 = 7;"]
    box = _SMI_509 % "bl MINT\nstur x2, [x0, #7]\n"
    for reg in ("x16", "x17", "x30", "x12"):
        want = kept if reg == "x12" else _lost(reg)[:2]
        got = _lift_485(f"mov {reg}, #7\n" + box + f"stur {reg}, [x20, #0x17]\nret\n")
        assert got == want + ["return x2;"], (reg, got)
    # A d register is left as it was, as at a cut stack check: at the shared stub
    # that keeps the FPU registers, at one that is a call, and at the Mint allocated
    # in line. The shared stub that keeps none loses it.
    src = "ldur d1, [x20, #7]\n" + _SMI_509 + "stur d1, [x20, #0x17]\nret\n"
    for stub in ("MINTF", "MINT1"):
        assert _lift_485(src % f"bl {stub}\nstur x2, [x0, #7]\n") == [
            "x20.field_0x18 = x20.field_0x8;", "return x2;"], stub
    got = _lift_485("ldur d1, [x20, #7]\n" + _INLINE_509 % (
        "stur d1, [x20, #0x17]\n", _SAVE_509))
    assert got == ["x20.field_0x18 = x20.field_0x8;", "return x2;"], got
    # The frame around the call puts LR back; the call through the pool writes it.
    src = ("mov x30, #7\nmov x17, #9\n" + _SMI_509
           + "stur x30, [x20, #0x17]\nstur x17, [x20, #0x1f]\nret\n")
    assert _lift_485(src % (_FRAMED_509 % "MINT" + "stur x2, [x0, #7]\n")) == [
        "var x17_unknown;", "x20.field_0x18 = 7;", "x20.field_0x20 = x17_unknown;",
        "return x2;"]
    pool = _POOL_509 + "stur x2, [x0, #7]\n"
    assert _lift_pooled_509(src % pool) == ["var x17_unknown;", "var x30_unknown;",
                                            "x20.field_0x18 = x30_unknown;",
                                            "x20.field_0x20 = x17_unknown;", "return x2;"]
    assert _lift_pooled_509(src.replace("x30", "x12") % pool) == [
        "var x17_unknown;", "x20.field_0x18 = 7;", "x20.field_0x20 = x17_unknown;",
        "return x2;"]
    # A stub that is not a shared one keeps nothing.
    got = _lift_485("mov x12, #7\n" + _SMI_509 % "bl MINT1\nstur x2, [x0, #7]\n"
                    + _STORE_509)
    assert got == _lost("x12", "x2"), got
    # In line: the temporary, x3; x0, which the slow path's stub hands the Mint back
    # in; and of x4 and x6 the one that slow path does not push.
    for reg in ("x3", "x0", "x17"):
        got = _lift_485(f"mov {reg}, #7\n" + _INLINE_509 % (
            f"stur {reg}, [x20, #0x17]\n", _SAVE_509))
        assert got == _lost(reg, "x2"), (reg, got)
    got = _lift_485("mov x4, #7\nmov x6, #9\n" + _INLINE_509 % (
        "stur x4, [x20, #0x17]\nstur x6, [x20, #0x1f]\n", _SAVES_509))
    assert got == ["var x6_unknown;", "x20.field_0x18 = 7;",
                   "x20.field_0x20 = x6_unknown;",
                   "return x2;"], got
    # The temporary is written before the slow path, whatever that path pushes.
    slow = _SAVE_509.replace("str x2, [x15, #-8]!", "stp x3, x2, [x15, #-0x10]!").replace(
        "ldr x2, [x15], #8", "ldp x3, x2, [x15], #0x10")
    got = _lift_485("mov x3, #7\n" + _INLINE_509 % ("stur x3, [x20, #0x17]\n", slow))
    assert got == _lost("x3", "x2"), got


def test_a_join_names_the_first_of_two_values_a_call_on_one_arm_handed_back():
    """One arm of an `if` ends in a call that hands back two values and the other
    lost x0 at a stub. A join declines a name where an arm lost the register, but not
    where the other arm holds a name the lifter minted, and `t0.$1` was no such name
    to it: the store past the join read a bare x0 and the call's value went nowhere.
    It is spelled only in the printed body, as the name is (#502).

    A type testing stub gives x0 back, so the other arm no longer loses it there: it
    holds the 6 it was set to."""
    head = "stp x29, x30, [x15, #-16]!\nmov x29, x15\ncbz x2, LA\n"
    tail = "LJ:\nstur x0, [x20, #31]\nmov x15, x29\nldp x29, x30, [x15], #16\nret\n"
    call, stub, two = "bl CALL\n", "mov x0, #6\nbl TTS\n", _pair_502({0x9000})
    got = _lift_502(head + call + "b LJ\nLA:\n" + stub + tail, two)
    assert got == ["var t1;", "if (x2 != 0) {", "var t0 = foo(...);", "t1 = t0.$1;",
                   "} else {", "t1 = 6;", "}", "x20.field_0x20 = t1;",
                   "return t1;"], got
    # The call on the other arm.
    got = _lift_502(head + stub + "b LJ\nLA:\n" + call + tail, two)
    assert got == ["var t1;", "if (x2 != 0) {", "t1 = 6;", "} else {",
                   "var t0 = foo(...);", "t1 = t0.$1;", "}", "x20.field_0x20 = t1;",
                   "return t1;"], got


def test_a_read_of_x1_past_a_branch_or_a_stub_that_keeps_it_is_the_second_value():
    """Compiled code never reads a register a call destroyed, so a row that reads x1
    before anything writes it again reads what the call handed back, wherever the row
    is: past a branch, where the block the call is in says nothing, and past a stub
    that gives the registers back, which a row's liveness takes for a call that
    destroys them. The second of two calls in a row is the one whose x1 is read
    (#502)."""
    src = ("bl CALL\ncbz x2, L1\nmov x3, #1\nL1:\nstur x1, [x20, #23]\nmov x0, x22\n"
           "ret\n")
    assert _lift_502(src) == ["x20.field_0x18 = foo(...).$2;", "return NULL;"]
    for stub in ("WB", "TTS", "SOVF"):
        got = _lift_502(f"bl CALL\nbl {stub}\nstur x1, [x20, #23]\nmov x0, x22\nret\n")
        assert got == ["x20.field_0x18 = foo(...).$2;", "return NULL;"], (stub, got)
    got = _lift_502("bl CALL\nbl CALL\nstur x1, [x20, #23]\nmov x0, x22\nret\n")
    assert got == ["foo(...);", "x20.field_0x18 = foo(...).$2;", "return NULL;"], got
    # Both arms of a branch call, and the join reads what either handed back.
    src = ("cbz x2, L1\nbl CALL\nb L2\nL1:\nbl CALL\nL2:\nstur x1, [x20, #23]\n"
           "mov x0, x22\nret\n")
    got = _lift_502(src)
    assert not _unset_502(got) and sum(".$2" in ln for ln in got) == 2, got


def test_guard_a_slow_path_that_is_more_than_the_stub_call_stays_after_a_throw():
    """A guard: a slow path that does more than call the stub and go back, or goes back
    elsewhere, is not one strip_boilerplate cuts, and nothing here leaves it out after
    a throw. A store on it prints, and a call to another function, each under the
    check that leads to it; one that saves and restores a register prints as it did
    (#423). One that goes back to another row than the one after the check gives x0
    back as every such stub does, so the throw there is of the value each way holds."""
    def lift(slow, back="b B"):
        return _lift_485(_CHECK_423 + "mov x0, x1\nE:\nbl THROW\nS:\n" + slow + back)
    got = lift("bl SOVF\nstr x1, [x2, #8]\n")
    assert "x2.field_0x9 = x1;" in got and "if (SP u<= THR.field_0x38) {" in got, got
    got = lift("bl CALL\n")
    assert "var t0 = foo(...);" in got, got
    assert lift("str x2, [x15, #-8]!\nbl SOVF\nldr x2, [x15], #8\n") == ["throw x1;"]
    assert lift("bl SOVF\n", "b E") == [
        "var t0 = x0;", "if (SP u> THR.field_0x38) {", "t0 = x1;", "}", "throw t0;"]


def test_a_chain_of_tests_whose_failures_go_to_one_block_joins_with_and():
    """Three tests that each go to T where they fail, and on to S where all pass, with S
    and T meeting after. Tier 3 placed T in the arm of the last test and reached it from
    the other two by `goto L_0x1024;`. Joined, the chain is one `&&`, T its else and
    the meeting what the `if` falls through to; the value both arms leave in x7 is one
    name on each (#425)."""
    got = [ln.strip() for ln in _lift_485(
        "mov x7, x6\ncmp x5, #1\nb.eq LT\ncmp x6, #4\nb.gt LT\ncmp x5, #3\nb.ge LT\n"
        "add x7, x5, x6\nb LJ\nLT:\nstur x6, [x3, #0xf]\nLJ:\nmov x0, x7\nret\n")]
    assert got == ["var t0 = x6;", "if (x5 != 1 && x6 <= 4 && x5 < 3) {",
                   "t0 = x5 + x6;", "} else {", "x3.field_0x10 = x6;", "}",
                   "return t0;"], got


def test_tests_joined_two_ways_keep_their_parentheses():
    """X goes to S or tests Y; Y goes to T or tests Z; Z goes to S or T. Y and Z join
    first, to T where either goes there, and X takes the pair in, so S is reached where
    X holds and the pair does not: `x5 != 1 && (x6 == 2 || x7 != 3)` reads that only
    with the parentheses, `&&` binding before `||`. Tier 3 printed a goto to S (#425)."""
    got = [ln.strip() for ln in _lift_485(
        "cmp x5, #1\nb.eq LS\ncmp x6, #2\nb.eq LT\ncmp x7, #3\nb.eq LS\nLT:\n"
        "stur x6, [x3, #0x17]\nret\nLS:\nstur x5, [x3, #0xf]\nret\n")]
    assert got == ["if (x5 != 1 && (x6 == 2 || x7 != 3)) {", "x3.field_0x18 = x6;",
                   "return x0;", "} else {", "x3.field_0x10 = x5;", "return x0;",
                   "}"], got


def test_guard_a_second_test_that_computes_is_not_joined():
    """A guard for #425: the second test adds to x6 before it compares, and that row is
    the arm's, run only where the first test fails, so the two do not join and print
    nested as they did, the add read where it runs."""
    for test, cond in (("cmp x6, #2\nb.ne", "(x6 + 1) != 2"),
                       ("cbnz x6,", "(x6 + 1) != 0")):
        got = [ln.strip() for ln in _lift_485(
            f"cmp x5, #1\nb.eq LS\nadd x6, x6, #1\n{test} LT\nLS:\n"
            "stur x6, [x3, #0xf]\nret\nLT:\nstur x5, [x3, #0x17]\nret\n")]
        assert got[:3] == ["var t0 = x6;", "if (x5 != 1) {", f"if ({cond}) {{"], got


def test_a_test_at_the_target_of_the_branch_before_it_joins_as_well():
    """The second test can be where the first one branches to, `b.ne LY`, as well as
    where it falls through to: the first side is then the negation of the branch, the
    way it falls through to the shared block (#425)."""
    got = [ln.strip() for ln in _lift_485(
        "cmp x5, #1\nb.ne LY\nLS:\nstur x5, [x3, #0xf]\nret\nLY:\ncmp x6, #2\n"
        "b.eq LS\nstur x6, [x3, #0x17]\nret\n")]
    assert got[0] == "if (x5 != 1 && x6 != 2) {", got


@_gotos_kept
def test_guard_a_test_with_a_second_way_in_is_not_joined():
    """A guard for #425: a test that a block other than the one before it also goes
    to, here the add at LP, is asked on that way too, so it cannot be a side of the
    test before it, and it keeps its own `if` and the label the other way reaches.
    Nor a test at the entry that the last block goes back to: folded into that one, the
    entry left the graph and its test left the output."""
    from jadart.cfg import build_cfg, short_circuits
    src = ("cmp x7, #0\nb.eq LP\ncmp x5, #1\nb.eq LS\nLY:\ncmp x6, #2\nb.ne LT\nLS:\n"
           "stur x6, [x3, #0xf]\nret\nLT:\nstur x5, [x3, #0x17]\nret\nLP:\n"
           "add x6, x6, #1\nb LY\n")
    got = [ln.strip() for ln in _lift_485(src)]
    assert "if (t1 == 2) {" in got and "goto L_0x1018;" in got, got
    blocks, entry = build_cfg(_rows_noted_425(src))
    assert short_circuits(blocks, entry) == blocks
    got = [ln.strip() for ln in _lift_485(
        "L0:\ncmp x5, #2\nb.eq LA\nb LB\nLX:\ncmp x6, #0\nb.eq L0\nLA:\n"
        "stur x5, [x3, #0xf]\nret\nLB:\nsub x5, x5, #1\nb LX\n")]
    assert got[:3] == ["var t0 = x5;", "while (true) {", "if (t0 != 2) {"], got


@_gotos_kept
def test_a_test_with_a_second_way_in_stays_apart_beside_a_pair_that_joins():
    """Two tests that join in front of a test a second block also goes to: the pair
    prints as one condition, and the later test, which the add at LP reaches too, keeps
    its own `if` and label. Folded into the test before it as well, it left the graph
    with the add's edge still leading to it, and structuring raised a KeyError (#425)."""
    got = [ln.strip() for ln in _lift_485(
        "cmp x5, #1\nb.eq LA\ncmp x5, #2\nb.eq LA\nstur x5, [x3, #0x1f]\nLA:\n"
        "cmp x7, #0\nb.eq LP\ncmp x5, #3\nb.eq LS\nLY:\ncmp x6, #2\nb.ne LT\nLS:\n"
        "stur x6, [x3, #0xf]\nret\nLT:\nstur x5, [x3, #0x17]\nret\nLP:\n"
        "add x6, x6, #1\nb LY\n")]
    assert "if (x5 != 1 && x5 != 2) {" in got, got
    assert "t1 = x6 + 1;" in got and "if (t1 == 2) {" in got, got


def test_guard_tests_whose_arms_all_meet_print_nothing_of_their_own():
    """A guard for #425: three tests that all go to S, the last with both arms there,
    since S is the next row. Joined or not, every path reaches the store, so the body
    is the store and the return, with no `if` and no label."""
    got = [ln.strip() for ln in _lift_485(
        "cmp x5, #1\nb.eq LS\ncmp x6, #2\nb.eq LS\ncmp x7, #3\nb.eq LS\nLS:\n"
        "stur x6, [x3, #0xf]\nret\n")]
    assert got == ["x3.field_0x10 = x6;", "return x0;"], got


def test_the_rest_lists_the_rows_of_a_test_joined_to_the_one_before():
    """A section no edge reaches, too deeply nested to structure, that opens with two
    tests sharing a way out. The fold joins the second into the first and drops it from
    the graph it hands on, and the rest was listed from that graph: the second test's
    two rows were printed nowhere. It is listed from the whole one (#425)."""
    n = 1000
    end = 0x1000 + 4 * (5 + n + 2)
    exit_at = lambda k: end + 8 * (n - k)
    rows = [("ret", ""), ("cmp", "x0, #1"), ("b.eq", f"#{end + 8 * n:#x}"),
            ("cmp", "x1, #2"), ("b.eq", f"#{end + 8 * n:#x}")]
    rows += [("cbz", f"x{k % 8}, #{exit_at(k):#x}") for k in range(1, n + 1)]
    rows += [("mov", "x9, #0"), ("ret", "")]
    for k in range(n, 0, -1):
        rows += [("mov", f"x9, #{k:#x}"), ("ret", "")]
    rows += [("mov", "x9, #0x4d"), ("ret", "")]
    body = _at_default_limit(lambda: _lift_rows(rows, 0x1000))
    at = [int(ln.split()[0], 16) for ln in body if ln.startswith("0x")]
    assert sorted(at) == list(range(0x1004, 0x1000 + 4 * len(rows), 4)), (
        [hex(a) for a in sorted(set(range(0x1004, 0x1014, 4)) - set(at))])


def test_a_branch_alone_two_tests_lead_to_is_not_joined_to_them():
    """A `b.pl` with no compare of its own, reached from a `tbnz` that keeps the flags of
    one compare and from a branch after another. Folding the tests before it made it its
    one way in, and the joined side read flags that differ by the way taken, `? >= ?`,
    where the conditions before it were spelled. A branch alone with two ways in the
    graph as given keeps its own `if` (#425)."""
    got = [ln.strip() for ln in _lift_485(
        "cmp x1, x2\nb.mi A\ncmp x2, x0\nb.hs C\ntbnz w0, #5, D\nC:\ncmp x0, x2\n"
        "b.hs B\nD:\nb.pl B\nA:\nmov x9, #1\nstur x9, [x20, #0x17]\nret\nB:\n"
        "mov x9, #2\nstur x9, [x20, #0x17]\nret\n")]
    assert not any("?" in ln and ("&&" in ln or "||" in ln) for ln in got), got


def test_a_join_names_no_double_only_a_zeroing_past_it_reads():
    # `eor v2.16b, v2.16b, v2.16b` past the join counted as a read of d2, so d2 took a
    # phi there, and the arm with the call set it to the call's clobber, a name declared
    # and never set. Nothing past the join reads d2 before writing it. A join of
    # xeonjia printed `t11 = t7;` and `var t12 = t2;` for d2 and d4 this way (#425).
    from jadart.expr import lift_function
    rows = [("ldur", "d2, [x1, #7]", ""), ("cbz", "x2, #0xc", ""),
            ("bl", "#0x100", "  ; -> foo"), ("cbz", "x19, #0x18", ""),
            ("fmov", "d2, #1.00000000", ""), ("b", "#0x1c", ""),
            ("eor", "v2.16b, v2.16b, v2.16b", ""), ("stur", "d2, [x20, #7]", ""),
            ("ret", "", "")]
    body = "\n".join(lift_function([(i * 4, *r) for i, r in enumerate(rows)]))
    assert "x1.field_0x8" not in body and "var t0;" not in body, body
    one = re.search(r"(t\d+) = 1\.0;", body)
    assert one and f"{one.group(1)} = 0.0;" in body and "var t3" not in body, body


_SHORT_486 = """
stp x29, x30, [x15, #-16]!
mov x29, x15
and x23, x1, #3
L3:
cbz x23, L4
sub x23, x23, #1
tbz w1, #2, L5
cbnz x2, L6
mov x25, x2
cmp x1, x1
b.eq L7
L6:
add x1, x25, #2
L7:
cbnz x24, L8
cbz x1, L2
cbnz x25, L10
bl CALL
L10:
tbz w5, #5, L9
L8:
mov x3, x1
L9:
add x0, x5, x3
L5:
b L3
L4:
mov x15, x29
ldp x29, x30, [x15], #16
ret
L2:
add x25, x4, #1
mov x15, x29
ldp x29, x30, [x15], #16
ret
"""


def test_a_walk_short_of_a_join_name_is_not_what_ships():
    """The tries end on a walk that names every join, or the function is walked again
    (#486). A walk whose last try ended short of a name read the value the function came
    in with where the join met another: `t25 = x5 + x3;` for `add x0, x5, x3` under
    L9, where x3 is the `mov x3, x1` of L8 on one way in. The CPU disagreed on 18 of
    40 inputs. Each operand of the add is a name, as main printed `t39 = t38 + t37;`."""
    body = _lift_485(_SHORT_486)
    add = [ln.strip() for ln in body if re.fullmatch(r"\s*t\d+ = \S+ \+ \S+;", ln)
           and not ln.rstrip(";").endswith(" 2")]
    assert add and all(re.fullmatch(r"t\d+ = t\d+ \+ t\d+;", a) for a in add), body


def test_a_chain_of_join_names_nothing_reads_goes_whole():
    """A register a join or a loop hands on is named again at each join it passes, and
    where nothing reads the last name the whole chain says nothing. The pass took the
    names nothing read once, so only the last link went and the one before it was left
    set and never read (#491): `var t25 = t12;` once `var t38 = t25;` was gone. The
    reader may come before the set, round a loop."""
    from jadart.expr import _drop_dead_phis
    chain = ["  var t1 = q1;", "  var t2;", "  if (c) {", "    t2 = t1;", "    f();",
             "  } else {", "    t2 = x3;", "    g();", "  }", "  var t3 = t2;",
             "  return x0;"]
    out = _drop_dead_phis(chain, {"t1", "t2", "t3"})
    assert out == ["  if (c) {", "    f();", "  } else {", "    g();", "  }",
                   "  return x0;"], out
    loop = ["  var t1 = x1;", "  while (true) {", "    var t2 = t1;", "    if (c) {",
            "      break;", "    }", "    t1 = x2;", "    h();", "  }", "  return x0;"]
    out = _drop_dead_phis(loop, {"t1", "t2"})
    assert out == ["  while (true) {", "    if (c) {", "      break;", "    }",
                   "    h();", "  }", "  return x0;"], out


def test_a_join_name_both_arms_bound_compares_with_no_conversion():
    """A name an `if` joins, under 2**8 on one way in and 2**8 on the other, is under
    2**8 after it (#417)."""
    got = _cmp_417("cbz x3, A\nand x5, x2, #0xff\nb B\nA:\nand x5, x4, #0xf0\nB:\n")
    assert got[6] == "if (t0 == 3) {", got


def test_guard_a_join_name_one_arm_leaves_unbounded_keeps_its_conversion():
    """...but where one arm sets it to a whole register, its low 32 bits are what the
    compare reads, and the conversion stays (#417)."""
    got = _cmp_417("cbz x3, A\nand x5, x2, #0xff\nb B\nA:\nmov x5, x4\nB:\n")
    assert got[6] == "if (t0.toUnsigned(32) == 3) {", got


#: A Smi test and a class-id test that both go to LT: the class id is loaded into x9
#: between the two, and LT reads x6 or, in the guard, the x9 the load wrote (#425).
_CARRY_425 = ("tbz w0, #0, LT\nldur x9, [x0, #-1]\nubfx x9, x9, #0xc, #0x14\n"
              "cmp x9, #0x44\nb.ne LT\nstur x5, [x3, #0xf]\nret\nLT:\n"
              "stur {r}, [x3, #0x17]\nret\n")


def test_a_test_that_loads_what_it_compares_joins_the_test_before_it():
    """`if (x0 is heap && cid == 0x44)`: the class id is loaded between the Smi test and
    its compare, and those rows kept the second test out of the fold, so tier 3 printed
    it nested in the first, the shared way after both. Run where the first test
    holds, as the machine runs them, they are the condition's to hold, and nothing past
    the shared way out reads x9, so the two print as one `&&` (#425)."""
    got = _lift_485(_CARRY_425.format(r="x6"))
    assert got == ["if (x0 & 1 != 0 && ((x0.tags >> 12) & 0xfffff) == 0x44) {",
                   "x3.field_0x10 = x5;", "return x0;", "} else {",
                   "x3.field_0x18 = x6;", "return x0;", "}"], got


def test_guard_a_test_whose_rows_write_what_the_shared_way_out_reads_is_not_joined():
    """A guard for #425: the shared way out stores x9, which the class id load writes
    only where the Smi test holds. Joined, both ways would read the loaded value, so the
    tests stay nested and x9 is named on each way."""
    got = _lift_485(_CARRY_425.format(r="x9"))
    assert got[:3] == ["var t0 = x9;", "if (x0 & 1 != 0) {",
                       "if (((x0.tags >> 12) & 0xfffff) == 0x44) {"], got
    assert "x3.field_0x18 = t0;" in got, got


def test_guard_a_test_whose_rows_write_an_argument_register_is_not_joined():
    """A guard for #425: the class id goes into x1, and the shared way out calls a
    function the liveness here says reads nothing, while what a call prints reads its
    argument registers. Joined, the call would be spelled from the loaded x1 on the
    way the load never ran, so a row that writes an argument register a call past the
    way out may print is not carried (#592)."""
    got = _lift_485("tbz w0, #0, LT\nldur x1, [x0, #-1]\nubfx x1, x1, #0xc, #0x14\n"
                    "cmp x1, #0x44\nb.ne LT\nstur x5, [x3, #0xf]\nret\nLT:\n"
                    "bl #0x2000\nret\n")
    assert got[:2] == ["if (x0 & 1 != 0) {",
                       "if (((x0.tags >> 12) & 0xfffff) == 0x44) {"], got


#: A null test and a second test, `%s` its rows and its branch to LT, then what the shared
#: way out LT runs.
_CARRY_592 = ("cbz x2, LT\n%s\nstur x5, [x3, #0xf]\nmov x0, x5\nfmov d0, d7\nret\nLT:\n"
              "%s\n")


def test_a_joined_test_carries_loads_and_arithmetic_on_doubles():
    """A double loaded and added to in front of an `fcmp` is a value as an integer's is,
    and its rows step inside the condition (#592)."""
    got = _lift_485(_CARRY_592 % (
        "ldur d1, [x2, #7]\nfadd d1, d1, d0\nfcmp d1, d2\nb.lt LT",
        "stur x5, [x3, #0x17]\nmov x0, x5\nret"))
    assert got[0] == "if (x2 != 0 && (x2.field_0x8 + d0) >= d2) {", got


def test_joined_double_tests_are_right_of_a_nan_on_either_side():
    """`b.lt` after `fcmp` is taken of a NaN and `b.mi` is not, so the negation of `d0 <
    d1` is `!(d0 < d1)` and never `d0 >= d1`. De Morgan's turns over both sides of a
    joined test, and each printed condition is asked here for every condition code and
    every pair of values, a NaN among them, what the branches do (#592)."""
    import math
    nan = math.nan
    flags = lambda a, b: ((0, 0, 1, 1) if a != a or b != b else (0, 1, 1, 0) if a == b
                          else (1, 0, 0, 0) if a < b else (0, 0, 1, 0))
    taken = {"eq": lambda n, z, c, v: z, "ne": lambda n, z, c, v: not z,
             "mi": lambda n, z, c, v: n, "pl": lambda n, z, c, v: not n,
             "hs": lambda n, z, c, v: c, "lo": lambda n, z, c, v: not c,
             "hi": lambda n, z, c, v: c and not z, "ls": lambda n, z, c, v: not c or z,
             "ge": lambda n, z, c, v: n == v, "lt": lambda n, z, c, v: n != v,
             "gt": lambda n, z, c, v: not z and n == v,
             "le": lambda n, z, c, v: z or n != v,
             "vs": lambda n, z, c, v: v, "vc": lambda n, z, c, v: not v}
    values = [(a, b) for a in (nan, 0.0, 1.0) for b in (nan, 0.0, 1.0)]

    def holds(line, regs):
        text = line[len("if ("):-len(") {")]
        for old, new in (("&&", " and "), ("||", " or "), ("!(", " not ("),
                         ("isNaN", "math.isnan")):
            text = text.replace(old, new)
        return bool(eval(text, {"math": math}, regs))

    for one, f in taken.items():
        for two, g in taken.items():
            # Out where either is taken, and out where the second alone is.
            for near, leaves in (("LT", lambda x, y: x or y),
                                 ("LS", lambda x, y: not x and y)):
                src = (f"fcmp d0, d1\nb.{one} {near}\nfcmp d2, d3\nb.{two} LT\nLS:\n"
                       "stur x5, [x3, #0xf]\nret\nLT:\nstur x5, [x3, #0x17]\nret\n")
                got = _lift_485(src)
                assert sum(ln.startswith("if (") for ln in got) == 1, (src, got)
                stays = got[1] == "x3.field_0x10 = x5;"
                for a, b in values:
                    for c, d in values:
                        out = bool(leaves(f(*flags(a, b)), g(*flags(c, d))))
                        regs = {"d0": a, "d1": b, "d2": c, "d3": d}
                        assert holds(got[0], regs) == (out != stays), (src, regs, got[0])


def test_guard_a_joined_test_does_not_write_what_is_printed_past_its_way_out():
    """A guard for #592: on the way the first test takes out, the rows of the second never
    ran, so what they write must not be printed there. Each way out here reads x1, x0 or
    d0: a call that lists it, a stub and a jump out, which the machine's liveness does not
    know of, and a `ret` that hands it back and a raw line, which it does. The tests stay
    apart, and where the way out writes the register first they are one."""
    from jadart.expr import lift_function
    x1 = "ldur x1, [x2, #7]\ncmp x1, #4\nb.ne LT"
    x0, d0 = x1.replace("x1", "x0"), "ldur d0, [x2, #7]\nfcmp d0, d1\nb.ne LT"
    lists = _callee_358(1, ("x1",))
    out = "ldr x16, [x26, #0x280]\nbr x16"
    for rows, past, ar, after in (
            (x1, "bl #0x2000\nmov x0, x22\nret", lists, "mov x1, x6\n"),
            (x0, "ret", None, "mov x0, x6\n"),
            (d0, "ret", None, "fadd d0, d2, d3\n"),
            (x1, "bl TTS\nmov x0, x22\nret", None, None),
            (x1, out, None, None),
            (d0, "fmaxnm d5, d0, d1\nstur d5, [x3, #7]\nmov x0, x22\nret", None,
             "fmov d0, d2\n")):
        for first in ("", after):
            if first is None:
                continue        # everything is read there, whatever the rows before write
            src = _CARRY_592 % (rows, first + past)
            got = [ln.strip() for ln in lift_function(
                _slots_509(_noted_509(_rows_485(src), 0x1000)), arity=ar)]
            ifs = [ln for ln in got if ln.startswith("if (")]
            assert len(ifs) == (1 if first else 2), (src, got)
            assert ifs[0].startswith("if (x2 != 0" + (" && " if first else ") {")), got


def test_guard_a_joined_test_whose_rows_print_a_line_is_lifted_unjoined():
    """A guard for #425: the second of two tests that would join reloads a stack slot
    before it compares it, and the walk names it, `var t0 = (FP - 56).field_0x0;`. A
    condition has no place for that line: carried, it was dropped and t0 read with
    nothing in it, so the function is lifted again with that test nested, and the line
    prints where it ran. The test at 0x8c34 of isolate+0x8858 on the clean fixture was
    one, until its slot read as the name a loop leaves in it (#572)."""
    lines = _lift_485("""stp x29, x30, [x15, #-16]!
    mov x29, x15
    sub x15, x15, #64
    cbz x1, L2
    ldur x4, [x29, #-56]
    cmp x4, x2
    b.ne L2
    stur x4, [x3, #7]
    stur x4, [x3, #0xf]
    L2:
    mov x0, x3
    mov x15, x29
    ldp x29, x30, [x15], #16
    ret
    """)
    assert lines[:3] == ["if (x1 != 0) {", "var t0 = (FP - 56).field_0x0;",
                         "if (t0 == x2) {"], lines


def test_guard_a_thousand_tests_a_fold_joins_keep_the_rows_before_them_structured():
    """A thousand nested tests with an `add` to a register nothing reads between each
    two are one condition once those rows are carried, and `Joined.blocks` recursed
    once per test: where the section was too deep to structure, reading the blocks of
    that condition raised again inside the handler, and the whole function printed flat
    with its monomorphic entry check (#425). The section keeps its note and the check
    before it is structured."""
    from jadart.cfg import TOO_DEEP
    from jadart.expr import MONOMORPHIC_ENTRY
    end = 0x1018 + 8 * 1000
    rows = list(_MONO_ROWS[:6])
    for i in range(1000):
        rows += [("cbz", f"x{i % 8}, #{end:#x}"), ("add", "x9, x9, #1")]
    rows.append(("ret", ""))
    body = _at_default_limit(lambda: _lift_rows(rows, 0x1000, mono=0x1008))
    assert body[:3] == ["br x16   // x16 holds THR.field_0x258",
                        "// " + MONOMORPHIC_ENTRY, "// " + TOO_DEEP], body[:4]


def test_a_register_one_arm_puts_back_and_the_other_leaves_alone_is_not_lost():
    """x1 is read back from its slot on one arm of an `if` and not touched on the other:
    the argument either way. The two were taken to disagree, so the label after it, which
    a way that sets 6 also leads to, had no name for x1 and stored `x1` for both."""
    got = _lift_485("""
        stp x29, x30, [x15, #-16]!
        mov x29, x15
        sub x15, x15, #16
        stur x1, [x29, #-8]
        cbz x5, L0
        stur x2, [x20, #31]
        ldur x1, [x29, #-8]
        L0:
        cbz x2, LA
        mov x1, #6
        cbz x3, LT
        stur x1, [x20, #7]
        b LJ
        LA:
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


def test_d0_is_not_the_argument_where_one_arm_loads_q0():
    """One arm reads d0 back from its slot and the other loads q0, the same register under
    another name: d0 is the argument on the first alone. Untouched there instead, it is
    the argument on both, and the label after gets its name."""
    def lift(row):
        return _lift_485(f"""
            stp x29, x30, [x15, #-16]!
            mov x29, x15
            sub x15, x15, #32
            stur d0, [x29, #-16]
            cbz x5, L0
            ldur d0, [x29, #-16]
            b L1
            L0:
            {row}
            L1:
            cbz x2, LA
            fmov d0, #1.0
            cbz x3, LT
            stur d0, [x20, #7]
            b LJ
            LA:
            cbz x4, LT
            stur d0, [x20, #15]
            b LJ
            LT:
            stur d0, [x20, #23]
            bl #0x9000
            LJ:
            mov x15, x29
            ldp x29, x30, [x15], #16
            ret
        """)
    got = lift("ldur q0, [x20, #39]")
    # On the first it is the argument, and on the arm that loads q0 a double nobody
    # knows: not the argument as well (#591), and not left out of the join either.
    at = got.index("if (x5 == 0) {")
    t, v = re.fullmatch(r"(t\d+) = (t\d+);", got[at + 1]).groups()
    assert f"var {t} = d0;" == got[at - 1] and f"var {v};" in got, got
    got = lift("stur x2, [x20, #31]")
    assert "t0 = d0;" in got and "t0 = 1.0;" in got, got


def test_no_continue_prints_where_both_branches_above_it_have_left():
    """The block both branches of an `if` came to has copies at each of them, and the
    way back to the loop's head after it is on no path: it printed a `continue;`, with
    the loop's names written back above it, below an `if` whose branches both leave."""
    got = _lift_485("""
        LH:
        cbz x24, LX
        cbz x4, LB
        cbz x4, LA
        cbnz x4, LT
        cbnz x1, LB
        LA:
        b LC
        LB:
        bl #0x9000
        LC:
        b LH
        LX:
        ret
        LT:
        add x4, x4, #8
        ret
    """)
    text = " ".join(got)
    assert not re.search(r"else { goto \w+; } (t\d+ = \w+; )*continue;", text), got


def test_a_value_an_arm_moves_away_and_back_is_not_lost():
    """x1 holds x4 + 1 before the test. One arm keeps it in x9 around a store, puts it
    back and then writes x4: the same value, and not one computed again from an x4 that
    was lost. The name at the join took the bare register there, `t0 = x1;`. So too
    kept in a stack slot."""
    for away, back in (("mov x9, x1", "mov x1, x9"),
                       ("stur x1, [x29, #-8]", "ldur x1, [x29, #-8]")):
        got = _lift_485(f"""
            stp x29, x30, [x15, #-16]!
            mov x29, x15
            sub x15, x15, #16
            add x1, x4, #1
            cbz x2, LA
            {away}
            mov x1, #5
            stur x1, [x20, #7]
            {back}
            mov x4, #0
            b LB
            LA:
            mov x1, #9
            LB:
            stur x1, [x20, #15]
            stur x4, [x20, #23]
            mov x15, x29
            ldp x29, x30, [x15], #16
            ret
        """)
        assert "t0 = x1;" not in got and "var t0 = x4 + 1;" in got, got


def test_guard_a_register_lost_before_an_if_stays_lost_where_one_arm_puts_it_back():
    """x1 was overwritten before the `if`, and one arm sets it to the value the function
    came in with. The two are spelled alike, and past the join x1 is the lost one."""
    from jadart.expr import State, _came_in, _merge
    for back in (0, 1):
        st = State()
        st.tmpc = [0]
        st.forget("x1")
        arms = st.copy(), st.copy()
        arms[back].reg["x1"] = _came_in("x1")
        _merge(st, *arms)
        assert st.reg["x1"].text == "x1" and st.reg["x1"] is not _came_in("x1"), back


def test_guard_a_value_one_inner_arm_computes_again_is_not_the_one_from_before():
    """x1 holds x4 ^ x7 before the tests. Inside, one arm leaves it and the other computes
    it again from the x4 that `umulh` wrote: alike to read, and another value. The outer
    join may not set its name to the first one for both."""
    for away in ("", "mov x1, #5\nstur x1, [x20, #31]\nldur x1, [x29, #-8]\n"):
        got = _lift_485(f"""
            stp x29, x30, [x15, #-16]!
            mov x29, x15
            sub x15, x15, #16
            eor x1, x4, x7
            stur x1, [x29, #-8]
            cbz x2, LO
            cbnz x3, LI
            stur x7, [x20, #7]
            b LJ
            LI:
            umulh x4, x5, x6
            eor x1, x4, x7
            stur x1, [x29, #-8]
            LJ:
            stur x7, [x20, #23]
            {away}b LE
            LO:
            mov x1, #9
            LE:
            stur x1, [x20, #15]
            mov x15, x29
            ldp x29, x30, [x15], #16
            ret
        """)
        assert "t1 = 9;" in got and "var t1 = x4 ^ x7;" not in got, (away, got)


def test_a_register_one_arm_tags_is_not_lost():
    """x0 is shifted into a Smi or boxed in one arm and left alone in the other. The tag
    is a record beside the value, whose text is still `x0`, so the arm was taken for one
    that lost the register: it printed `return x0;` and the shift nowhere."""
    box = """
        cmp x1, x0, asr #1
        b.eq LJ
        bl MINT
        stur x1, [x0, #7]"""
    for rows, want in (("sbfiz x0, x0, #1, #0x1f", "t0 = x0.toSigned(31) << 1;"),
                       ("mov x1, x0\nsbfiz x0, x1, #1, #0x1f" + box, "t0 = x0 << 1;")):
        got = _lift_485(f"""
            tbz x7, #1, LJ
            {rows}
            LJ:
            ret
            """)
        assert got == ["var t0 = x0;", "if ((x7 >> 1) & 1 != 0) {", want, "}",
                       "return t0;"], got


def test_a_join_before_a_continue_names_what_the_arms_set():
    """A loop that adds 4 to x0 on some ways round, with a `continue` after the `if` whose
    arms meet there. The `continue` was taken to lead nowhere, so nothing read x0 at the
    join, it had no name, and the 4 was printed nowhere: `t0 = x0;` at the `continue`."""
    got = _lift_485("""
        LH:
        cbz x3, LX
        cbnz x4, LA
        cbnz x5, LT
        cbz x6, LH
        cbnz x7, LB
        LA:
        add x0, x0, #4
        LB:
        b LH
        LX:
        ret
        LT:
        mov x0, #1
        ret
    """)
    assert "t0 = x0;" not in got, got
    assert any(ln.endswith("= t0 + 4;") for ln in got), got


def test_a_branch_out_on_a_condition_is_not_a_block_to_copy():
    """The last row of a cut body can branch out of the function on a condition, and its
    block then leads nowhere in the graph as a tail call's does. It prints as an `if`,
    which a copy followed by the jump out alone would leave out (#425)."""
    from jadart import expr
    from jadart.cfg import build_cfg
    for mn, leaf in (("b.eq", False), ("b", True)):
        rows = [(0x1000, "cbz", "x1, #0x1008", ""), (0x1004, "ret", "", ""),
                (0x1008, "cmp", "x2, #1", ""), (0x100c, mn, "#0x9000", "")]
        blocks, _entry = build_cfg(rows, traps=expr.TRAPS, cut_end=0x2000)
        assert not blocks[0x1008].succ and blocks[0x1008].exit_target == 0x9000
        assert expr._leaf(blocks[0x1008]) is leaf, mn


def test_a_short_value_two_branches_share_prints_in_each():
    """`x is Foo` ends in two blocks that set its answer, and the null test, the Smi test
    and the class id test all lead to `false`: tier 3 printed it once, under a label in
    the arm that came first, with a `goto` from the other. Two branches into one tail
    print without one (#425). With no store between them the tests are one condition now,
    and `false` prints once (#592)."""
    rows = """
        cbz x1, LF
        tbz w1, #0, LF
        %s
        ldur x3, [x1, #-1]
        ubfx x3, x3, #0xc, #0x14
        cmp x3, #0x373
        b.eq LT
        cmp x3, #0x55f
        b.eq LT
        LF:
        add x0, x22, #0x30
        b LJ
        LT:
        add x0, x22, #0x20
        LJ:
        stur x0, [x2, #7]
        ret
        """
    got = _lift_485(rows % "stur x5, [x2, #0xf]")
    assert _no_gotos_425(got), got
    assert sum(ln.endswith(" = false;") for ln in got) == 2, got
    assert sum(ln.endswith(" = true;") for ln in got) == 1, got
    got = _lift_485(rows % "")
    cid = "((x1.tags >> 12) & 0xfffff)"
    assert got == [
        "var t0;",
        f"if (x1 != 0 && x1 & 1 != 0 && ({cid} == 0x373 || {cid} == 0x55f)) {{",
        "t0 = true;", "} else {", "t0 = false;", "}", "x2.field_0x8 = t0;",
        "return t0;"], got


def test_what_a_slow_path_saves_round_an_allocation_keeps_its_value():
    """Where there is no room for a double the code pushes the registers in use, calls
    the stub and pops them. The stub was read as any call is, so the pops found nothing
    and the arm printed `t6 = d2;` and `t3 = SP.field_0x8;` for what the other arm had by
    name: 363 lines in 133 functions of the clean fixture."""
    for slow in (
            _PUSH_BOX + "bl DBL\nmov x3, x0\n" + _POP_BOX,
            _PUSH_BOX + "bl MINT1\nmov x3, x0\n" + _POP_BOX,
            "str q1, [x15, #-0x10]!\nstr q2, [x15, #-0x10]!\nstp x2, x6, [x15, #-0x10]!\n"
            "bl DBL\nmov x3, x0\nldp x2, x6, [x15], #0x10\nldr q2, [x15], #0x10\n"
            "ldr q1, [x15], #0x10"):
        d, x, got = _box_room(slow)
        assert d and x and not any("SP" in ln or "= d" in ln for ln in got), got


def test_a_register_a_join_lost_is_not_marked_as_the_one_that_came_in():
    """No instruction writes d1 and the join past the loop, reached by a goto, has it for
    lost. The save must not set that right on one way only: the join then named it, and
    both ways assigned the name `d1` again."""
    got = _lift_485("""
        b.ge L3
        L1:
        cbz x25, L2
        cbnz x24, L6
        b LR
        L6:
        b L1
        L2:
        cbnz x24, LS
        LB:
        L3:
        stur d1, [x20, #0x27]
        LR:
        ret
        LS:
        stp q0, q1, [x15, #-0x20]!
        stp q2, q3, [x15, #-0x20]!
        stp x0, x1, [x15, #-0x10]!
        bl DBL
        ldp x0, x1, [x15], #0x10
        ldp q2, q3, [x15], #0x20
        ldp q0, q1, [x15], #0x20
        b LB
        """)
    assert "x20.field_0x28 = d1;" in got, got


def test_a_join_past_a_save_round_an_allocation_names_what_the_ways_bring():
    """x2 is the same after the slow path, and the pop of it is a write all the same. The
    head of the loop, which a goto reaches, then took the first way in for one that had
    lost x2 and gave it no name, so each trip read the x2 the function came in with."""
    got = _lift_485("""
        cbz x3, LS
        LB:
        L1:
        cbz x5, LR
        sub x5, x5, #1
        cbnz x2, L2
        ret
        L2:
        add x2, x2, #8
        L3:
        cbz x4, L4
        cmp x3, x2
        b.lt L5
        ret
        L5:
        b L3
        L4:
        b L1
        LR:
        mov x0, x2
        ret
        LS:
        stp x2, x4, [x15, #-0x10]!
        stp x3, x5, [x15, #-0x10]!
        bl DBL
        ldp x3, x5, [x15], #0x10
        ldp x2, x4, [x15], #0x10
        b LB
        """)
    n = next(m.group(1) for m in (re.fullmatch(r"(?:var )?(t\d+) = x2;", ln)
                                  for ln in got) if m)
    assert any(re.fullmatch(rf"{n} = t\d+ \+ 8;", ln) for ln in got), got


def test_a_join_whose_arm_wrote_d0_keeps_its_test_and_q0_from_that_arm():
    # One arm reloads the q0 the function came in with, the other writes d0. Both arms
    # read as that q0, so the join took them for one value and the `cbz x5` was gone
    # from the text (#591). The arm that wrote d0 leaves q0 a value nobody knows.
    out = _lift_485("""
        stp x29, x30, [x15, #-16]!
        mov x29, x15
        sub x15, x15, #64
        stur q0, [x29, #-56]
        cbz x5, L0
        ldur q0, [x29, #-56]
        b L1
        L0:
        fmov d0, #1.0
        L1:
        cbz x2, L2
        ldur q0, [x20, #39]
        L2:
        stur q0, [x20, #7]
        mov x15, x29
        ldp x29, x30, [x15], #16
        ret
        """)
    text = "\n".join(out)
    assert "if (x5 == 0) {" in text, out
    arm = out[out.index("if (x5 == 0) {") + 1:]
    arm = arm[:arm.index("}")]
    # the q0 phi starts as the entry q0 and the d0 arm sets it to an unknown name
    q = re.search(r"var (t\d+) = q0;", text).group(1)
    got = [ln for ln in arm if ln.startswith(f"{q} = ")]
    assert len(got) == 1 and got[0] != f"{q} = q0;", out
    assert _unknown_591(out, got[0][len(q) + 3:-1]), out
    # and the double returned is 1.0 on that path, not d0
    assert any(re.fullmatch(r"t\d+ = 1\.0;", ln) for ln in arm), out


def test_an_sp_lost_on_one_way_in_is_lost_at_the_join():
    """Not known on one way in is not known, and the way that knows says so, before a
    join as before a loop. SP is known again from FP, and in a frame that starts at it;
    where that frame ends SP is back at the place nobody knew (#581)."""
    assert _lift_485("cbz x1, J\nadd x15, x15, x2\nJ:\nldr x0, [x15]\nret") == [
        "x15 = SP;", "if (x1 != 0) {", "x15 = SP + x2;", "}", "var t0 = x15.field_0x1;",
        "return t0;"]
    got = _lift_485(_FRAME_581 + "L:\nsub x15, x15, x2\nsub x1, x1, #1\ncbnz x1, L\n"
                    "ldr x0, [x15]\n" + _LEAVE_581)
    assert "x15 = SP;" in got[:2] and "x15 -= x2;" in got, got
    assert got[-2:] == ["var t1 = x15.field_0x1;", "return t1;"], got
    got = _lift_485(_FRAME_581 + "sub x15, x15, x2\nldr x1, [x15]\nsub x15, x29, #0x20\n"
                    "ldr x0, [x15]\nadd x0, x0, x1\n" + _LEAVE_581)
    assert got == ["x15 = SP - x2;", "var t0 = x15.field_0x1;",
                   "var t1 = SP.field_0x0;", "return t1 + t0;"], got
    # Code the entry does not reach says nothing of what it does.
    assert _lift_485("J:\nldr x0, [x15]\nret\nmov x15, x2\nb J")[:2] == [
        "var t0 = SP.field_0x0;", "return t0;"]
    inner = ("sub x15, x15, x2\nstp x29, x30, [x15, #-0x10]!\nmov x29, x15\n"
             "ldr x1, [x15, #0x10]\nmov x15, x29\nldp x29, x30, [x15], #0x10\n")
    got = _lift_485(inner + "ldr x0, [x15]\nadd x0, x0, x1\nret")
    assert got == ["var t0 = FP.field_0x10;", "x15 = SP;", "var t1 = x15.field_0x1;",
                   "return t1 + t0;"], got


def test_a_part_of_an_arm_that_leaves_does_not_lose_the_register_it_writes():
    """The `ldur` writes x6 on a way that jumps on past the test of it. The arm it is in
    runs on into that test by its other end, where x6 is what the function came in with,
    and was taken for a value the arm had lost, so the `mov` in the other arm had no name
    to set: `if (x6 >= x7)`, where the CPU has x2 on that way."""
    got = _lift_485("""
        cmp x0, #4
        b.gt L2
        cmp x1, x10
        b.le L6
        mov x6, x2
        fcmp d3, d0
        b.ge L3
        ret
        L2:
        b.hi L5
        L3:
        cmp x6, x7
        b.lt L5
        ret
        L5:
        ldur x6, [x20, #0xf]
        L6:
        b.lt L7
        L7:
        mov x0, x7
        ret
        """)
    name = next(m[1] for ln in got for m in [re.fullmatch(r"if \((t\d+) >= x7\) {", ln)]
                if m)
    assert f"{name} = x2;" in got and f"{name} = x6;" in got, got


#: A label two gotos reach, past a frame slot filled above both.
_SLOT_LABEL = """{top}
 cbz x1, two
 {one}
 cbz x2, join
 mov x9, x6
 b mid
two:
 stur x7, [x29, #-0x10]
 cbz x7, join
mid:
 stur x9, [x20, #0x1f]
 ret
join:
 ldur x5, [x29, #-8]
 stur x5, [x20, #0x17]
 cbz x5, far
 stur x7, [x20, #0x27]
 stur x7, [x20, #0x2f]
 stur x7, [x20, #0x37]
 stur x7, [x20, #0x3f]
 stur x7, [x20, #0x47]
 stur x7, [x20, #0x4f]
 stur x7, [x20, #0x57]
far:
 stur x7, [x20, #0x67]
 stur x7, [x20, #0x6f]
 stur x7, [x20, #0x77]
 ret
"""


def _slot_at_label(top="stur x3, [x29, #-8]", one="stur x6, [x29, #-0x10]"):
    """What the reload at the label of `_SLOT_LABEL` is stored as, and the lines."""
    lines = _lift_485(_SLOT_LABEL.format(top=top.replace("; ", "\n"),
                                         one=one.replace("; ", "\n")))
    assert any(ln.startswith("goto ") for ln in lines), lines
    got, = [ln for ln in lines if ln.startswith("x20.field_0x18 = ")]
    return got.partition(" = ")[2].rstrip(";"), lines


def test_a_label_keeps_the_frame_slot_no_way_in_stores_to():
    """A store to one slot between a label and its dominator dropped every slot, and a
    reload of another printed the frame, `(FP - 8).field_0x0`, with no line that fills
    it. The slot no block in between writes holds one value on every way in."""
    got, lines = _slot_at_label()
    assert got == "x3", lines
    assert not any("FP - 8" in ln for ln in lines), lines
    # A field read above both ways is named where it was read, so a store to the field or
    # a call on one way in changes the memory and not the slot.
    field = "ldur x3, [x20, #0xf]; stur x3, [x29, #-8]"
    for one in ("stur x6, [x20, #0xf]; stur x6, [x29, #-0x10]",
                "bl #0x1000; stur x6, [x29, #-0x10]"):
        got, lines = _slot_at_label(field, one)
        assert f"var {got} = x20.field_0x10;" in lines, lines
    # A push for a call on one way is off SP, below every slot off FP.
    got, lines = _slot_at_label(
        "stp x29, x30, [x15, #-0x10]!; mov x29, x15; sub x15, x15, #0x20; "
        "stur x3, [x29, #-8]", "str x6, [x15, #-8]!; add x15, x15, #8")
    assert got == "x3", lines


def test_a_label_forgets_the_frame_slot_a_way_in_may_have_changed():
    """The slot itself stored to, whole or in part, off FP, through a pointer to it or
    off SP; or its text made of a loop's own name. The reload
    stays the read of the frame it is."""
    for top, one in (
            ("stur x3, [x29, #-8]", "stur x6, [x29, #-8]"),
            ("stur x3, [x29, #-8]", "stur x6, [x29, #-0xc]"),
            ("stur x3, [x29, #-8]; sub x9, x29, #8", "stur x6, [x9]"),
            ("stur x3, [x29, #-8]", "str x6, [x15, #-8]!; add x15, x15, #8"),
            ("stp x29, x30, [x15, #-0x10]!; mov x29, x15; sub x15, x15, #0x20; "
             "stur x3, [x29, #-8]", "str w6, [x15, #0x1c]"),
            ("sub x9, x29, #8; stur x3, [x29, #-8]", "mov x1, x9; bl #0x1000"),
            ("mov x3, #0; head:; add x3, x3, #1; stur x3, [x29, #-8]; cmp x3, #9; "
             "b.lt head", "stur x6, [x29, #-0x10]")):
        got, lines = _slot_at_label(top, one)
        assert f"var {got} = (FP - 8).field_0x0;" in lines, (one, lines)


#: A loop over a list as `dispose` has one: the item in FP-0x10, the next index in FP-8,
#: and in its body a label two tests go to and a call only one way makes.
_SLOT_LOOP = """
stp x29, x30, [x15, #-0x10]!
mov x29, x15
sub x15, x15, #0x30
stur x2, [x29, #-0x18]
mov x3, #0
head:
ldur x9, [x29, #-0x18]
cmp x3, #9
b.ge out
add x16, x9, x3, lsl #3
ldur x6, [x16, #0xf]
stur x6, [x29, #-0x10]
add x5, x3, #1
stur x5, [x29, #-8]
ldur x1, [x6, #0x17]
cbz x1, one
ldur x7, [x1, #0x27]
cbnz x7, skip
one:
cbnz x1, call
mov x0, x6
b set
call:
{call}
bl #0x1000
ldur x0, [x29, #-0x10]
set:
stur x4, [x0, #0x17]
skip:
ldur x3, [x29, #-8]
b head
out:
ret
"""


def test_a_label_in_a_loop_keeps_the_slot_the_same_trip_filled():
    """Going round the loop the ways into the label pass the block that filled the slots,
    and its own stores dropped them. The loop's next index printed as the frame, so the
    text did not say that it counts up (#755)."""
    def index(call):
        lines = _lift_485(_SLOT_LOOP.format(call=call))
        n, = [m[1] for ln in lines if (m := re.match(r"var (t\d+) = 0;", ln))]
        return n, lines
    n, lines = index("nop")
    item, = [m[1] for ln in lines if (m := re.match(rf"var (t\d+) = x2\[{n}\];", ln))]
    assert f"{n} += 1;" in lines, lines
    assert not any("FP - 8)" in ln or "FP - 16)" in ln for ln in lines), lines
    assert sum(ln.endswith(f" = {item};") for ln in lines) == 3, lines
    # What one way in stores, whole or in part, is what the slot holds on that way alone.
    for call in ("stur x4, [x29, #-8]", "stur w4, [x29, #-4]"):
        n, lines = index(call)
        assert f"{n} += 1;" not in lines, lines


def test_a_slot_saved_from_a_register_written_raw_on_a_way_in_reads_as_the_frame():
    """The slot holds what x3 was, and a line on one way to the label prints a write to
    x3 under its own name, so past it `x3` says something else."""
    got, lines = _slot_at_label(one="mrs x3, nzcv; stur x6, [x29, #-0x10]")
    assert "mrs x3, nzcv" in lines, lines
    assert f"var {got} = (FP - 8).field_0x0;" in lines, lines


def test_a_slot_saved_from_a_register_a_loop_wrote_is_not_the_one_the_function_had():
    """A loop loads x3 on each trip and the frame keeps the last one. x3 is written again
    after that, so the mark that a loop left it is gone where the slot is read, at a
    label or past another loop, and `x3` there would be the function's own. The loop
    carries the value out under a name, and the slot holds that (#759)."""
    loop = """stp x29, x30, [x15, #-0x10]!
mov x29, x15
sub x15, x15, #0x30
h:
ldur x3, [x20, #0x57]
cbz x10, e
sub x10, x10, #1
b h
e:
stur x3, [x29, #-8]
"""
    label = """cbnz x2, j
stur x0, [x29, #-0x20]
mov x3, #4
cbz x1, k
j:
ldur x0, [x29, #-8]
cbnz x4, k
k:
stur x0, [x20, #0x1f]
ret"""
    again = """add x3, x1, x5
g:
sub x3, x2, x5
cbz x10, m
b g
m:
ldur x0, [x29, #-8]
stur x0, [x20, #0x1f]
ret"""
    for rest in (label, again):
        lines = _lift_485(loop + rest)
        assert not any(re.search(r"\bx3\b", ln) for ln in lines), lines
        name, = [m[1] for ln in lines
                 if (m := re.match(r"(t\d+) = x20\.field_0x58;", ln))]
        assert lines[lines.index(f"{name} = x20.field_0x58;") + 1] == "break;", lines
        assert any(ln.endswith(f" = {name};") for ln in lines), lines


def test_a_name_set_on_a_way_in_is_not_what_the_slot_holds_at_the_label():
    """A slot saved above a loop holds the value a name had then. The loop sets the name
    again on each trip, and the label is past it."""
    lines = _lift_485("""
stp x29, x30, [x15, #-0x10]!
mov x29, x15
sub x15, x15, #0x30
mov x3, #0
outer:
stur x3, [x29, #-8]
cbz x1, join
stur x6, [x29, #-0x10]
inner:
add x3, x3, #1
cmp x3, #9
b.lt inner
cbz x2, join
stur x3, [x20, #0x27]
b next
join:
ldur x5, [x29, #-8]
stur x5, [x20, #0x17]
stur x7, [x20, #0x2f]
stur x7, [x20, #0x37]
stur x7, [x20, #0x3f]
stur x7, [x20, #0x47]
stur x7, [x20, #0x4f]
stur x7, [x20, #0x57]
next:
add x3, x3, #1
cmp x3, #0x40
b.lt outer
ret
""")
    got, = [ln for ln in lines if ln.startswith("x20.field_0x18 = ")]
    assert got == "x20.field_0x18 = t0;", lines
    assert not any(re.match(r"t0 \+= ", ln) for ln in lines[:lines.index(got)]), lines


def test_a_record_of_an_entry_register_crosses_a_label_and_a_loop():
    """x3 is saved at the top and written since, so the slot is the only place its value
    is left. A label and a loop that store to other slots alone leave it there."""
    got, lines = _slot_at_label(one="mov x3, #1; stur x3, [x29, #-0x10]")
    assert got == "x3", lines
    loop = """
stp x29, x30, [x15, #-0x10]!
mov x29, x15
sub x15, x15, #0x30
stur x3, [x29, #-8]
ldur x3, [x20, #7]
mov x9, #3
head:
{inside}
sub x9, x9, #1
cbnz x9, head
ldur x6, [x29, #-8]
stur x6, [x20, #0x17]
stur x3, [x20, #0x1f]
ret
"""
    lines = _lift_485(loop.format(inside="stur x9, [x29, #-0x10]"))
    assert "x20.field_0x18 = x3;" in lines, lines
    for inside in ("stur x9, [x29, #-8]", "stur w9, [x29, #-4]", "str x9, [x29, x7]",
                   "sub x8, x29, #8\nstur x9, [x8]"):
        lines = _lift_485(loop.format(inside=inside))
        assert "x20.field_0x18 = x3;" not in lines, (inside, lines)


def test_a_label_on_a_cycle_two_ways_enter_counts_what_its_own_code_stores():
    """The label and the block that jumps back to it are entered from above each, so
    neither is a loop's head, and what the label's own code stores to the slot is there
    the next time round. No block between the label and its dominator does so."""
    tail = _SLOT_LABEL[_SLOT_LABEL.index("join:"):].replace(
        "stur x7, [x20, #0x27]", "stur x7, [x29, #-8]").replace(
        " ret\n", " cbz x2, pin\nout:\n ret\n")
    lines = _lift_485("""stur x3, [x29, #-8]
 cbz x1, join
pin:
 stur x6, [x29, #-0x10]
 stur x6, [x20, #0x1f]
 cbz x6, out
""" + tail)
    assert "var t0 = (FP - 8).field_0x0;" in lines, lines
    assert "x20.field_0x18 = t0;" in lines, lines
