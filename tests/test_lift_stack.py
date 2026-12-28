"""Tier 3: the stack, the frame and its slots."""
import re
import struct
import sys

from helpers import (
    _BOX_ROOM, CLEAN, _CUT_509, _FRAME_581, _FRAMED_509, _JOIN_ASM, _KEPT_509, _KEPT_575,
    _LEAVE_581, _POP_BOX, _PUSH_BOX, _THREAD_509, _bits, _cmp_415, _cut_509, _frame_497,
    _gotos_kept, _held_fr, _held_pool_map, _lift_329, _lift_340, _lift_415, _lift_485,
    _lift_asm, _lift_noted, _lift_rows, _needs_capstone, _reads_frame, _rows_485, _skip,
    _stores, _unicorn_available, _w_field,
)


def test_a_spilled_field_is_named_where_it_is_stored_when_a_store_overwrites_it():
    """A slot holding a field read keeps its text, and a store to that field drops the
    slot. Round a loop the reload came first, and printed the field a later trip has
    overwritten: wrong on every CPU state. A register holding the read is named above
    the loop; the slot is now named where it is stored, as a call names it (#64), and
    the reload reads the name. Without a loop the reload read the frame raw."""
    loop = _lift_asm([("ldur", "x7, [x20, #7]"), ("stur", "x7, [x29, #-8]"),
                      ("mov", "x19, #0"), ("ldur", "x2, [x29, #-8]"),
                      ("stur", "x2, [x3, #7]"), ("stur", "x0, [x20, #7]"),
                      ("add", "x19, x19, #1"), ("cmp", "x19, #3"), ("b.lt", "#0xc"),
                      ("ret", "")])
    lines = [ln.strip() for ln in loop.splitlines()]
    assert "var t0 = x20.field_0x8;" in lines, loop
    assert lines.index("var t0 = x20.field_0x8;") < lines.index("while (true) {"), loop
    assert "x3.field_0x8 = t0;" in lines and loop.count("= x20.field_0x8") == 1, loop
    # The store before the reload in the body, and in one arm of an `if` in it.
    loop = _lift_asm([("ldur", "x7, [x20, #7]"), ("stur", "x7, [x29, #-8]"),
                      ("mov", "x19, #0"), ("ldur", "x2, [x29, #-8]"),
                      ("stur", "x2, [x3, #7]"), ("cbz", "x1, #0x1c"),
                      ("stur", "x0, [x20, #7]"), ("add", "x19, x19, #1"),
                      ("cmp", "x19, #3"), ("b.lt", "#0xc"), ("ret", "")])
    lines = [ln.strip() for ln in loop.splitlines()]
    assert "var t0 = x20.field_0x8;" in lines, loop
    assert lines.index("var t0 = x20.field_0x8;") < lines.index("while (true) {"), loop
    assert "x3.field_0x8 = t0;" in lines, loop
    line = _lift_asm([("ldur", "x7, [x20, #7]"), ("stur", "x7, [x29, #-8]"),
                      ("stur", "x0, [x20, #7]"), ("ldur", "x2, [x29, #-8]"),
                      ("stur", "x2, [x3, #7]"), ("ret", "")])
    lines = [ln.strip() for ln in line.splitlines()]
    assert lines[:3] == ["var t0 = x20.field_0x8;", "x20.field_0x8 = x0;",
                         "x3.field_0x8 = t0;"], line


def test_guard_a_spilled_field_no_store_overwrites_before_its_reload_stays_inline():
    """The name is only for a reload a store to the field comes before: a store at
    another offset, or one after the last reload, leaves the read printed where it is
    used, as it was."""
    other = _lift_asm([("ldur", "x7, [x20, #7]"), ("stur", "x7, [x29, #-8]"),
                       ("stur", "x0, [x20, #0xf]"), ("ldur", "x2, [x29, #-8]"),
                       ("stur", "x2, [x3, #0x17]"), ("ret", "")])
    assert "x3.field_0x18 = x20.field_0x8;" in other and "var" not in other, other
    after = _lift_asm([("ldur", "x7, [x20, #7]"), ("stur", "x7, [x29, #-8]"),
                       ("ldur", "x2, [x29, #-8]"), ("stur", "x2, [x3, #0xf]"),
                       ("stur", "x0, [x20, #7]"), ("ret", "")])
    assert "x3.field_0x10 = x20.field_0x8;" in after and "var" not in after, after


def test_a_field_saved_off_sp_is_named_where_it_is_stored_when_a_store_overwrites_it():
    """#481 with the slot off SP. A field read saved at [SP + 8] and reloaded round a
    loop that stores to the field printed the field read again on every trip: wrong on
    every CPU state. The read is now named where it is saved, as off FP, through an
    `stp` and `ldp` pair, a 32 bit save, and a store in an inner loop alike (#488)."""
    def named_once(rows, read="x1.field_0x8"):
        body = _lift_asm(rows)
        lines = [ln.strip() for ln in body.splitlines()]
        assert f"var t0 = {read};" in lines, body
        assert lines.index(f"var t0 = {read};") < lines.index("while (true) {"), body
        assert "x3.field_0x8 = t0;" in lines and body.count(f"= {read}") == 1, body

    tail = [("sub", "x19, x19, #1"), ("cbnz", "x19, #0xc"), ("ret", "")]
    named_once([("ldur", "x7, [x1, #7]"), ("stur", "x7, [x15, #8]"), ("mov", "x19, #3"),
                ("ldur", "x7, [x15, #8]"), ("stur", "x7, [x3, #7]"),
                ("stur", "x0, [x1, #7]")] + tail)
    named_once([("ldur", "x7, [x1, #7]"), ("stp", "x7, x2, [x15]"), ("mov", "x19, #3"),
                ("ldp", "x7, x6, [x15]"), ("stur", "x7, [x3, #7]"),
                ("stur", "x6, [x3, #0xf]"), ("stur", "x0, [x1, #7]"),
                ("sub", "x19, x19, #1"), ("cbnz", "x19, #0xc"), ("ret", "")])
    named_once([("ldur", "w7, [x1, #7]"), ("str", "w7, [x15, #8]"), ("mov", "x19, #3"),
                ("ldr", "w7, [x15, #8]"), ("stur", "w7, [x3, #7]"),
                ("stur", "x0, [x1, #7]")] + tail)
    named_once([("ldur", "x7, [x1, #7]"), ("stur", "x7, [x15, #8]"), ("mov", "x19, #3"),
                ("ldur", "x7, [x15, #8]"), ("stur", "x7, [x3, #7]"),
                ("mov", "x20, #2"), ("stur", "x0, [x1, #7]"), ("sub", "x20, x20, #1"),
                ("cbnz", "x20, #0x18")] + tail)
    # A store to x3.field_0x8 may write x1.field_0x8 too, so the read is named here as
    # well, as the same loop off FP is.
    named_once([("ldur", "x7, [x1, #7]"), ("stur", "x7, [x15, #8]"), ("mov", "x19, #3"),
                ("ldur", "x7, [x15, #8]"), ("stur", "x7, [x3, #7]"),
                ("stur", "x0, [x1, #0xf]")] + tail)
    # Without a loop the reload read the stack raw, in a line and in one arm.
    line = _lift_asm([("ldur", "x7, [x1, #7]"), ("stur", "x7, [x15, #8]"),
                      ("stur", "x0, [x1, #7]"), ("ldur", "x7, [x15, #8]"),
                      ("stur", "x7, [x3, #7]"), ("ret", "")])
    want = ["var t0 = x1.field_0x8;", "x1.field_0x8 = x0;", "x3.field_0x8 = t0;"]
    assert [ln.strip() for ln in line.splitlines()][:3] == want, line
    arm = _lift_asm([("ldur", "x7, [x1, #7]"), ("stur", "x7, [x15, #8]"),
                     ("cbz", "x2, #0x10"), ("stur", "x0, [x1, #7]"),
                     ("ldur", "x7, [x15, #8]"), ("stur", "x7, [x3, #7]"), ("ret", "")])
    assert "var t0 = x1.field_0x8;" in arm and "x3.field_0x8 = t0;" in arm, arm
    # Pushed for a call, the argument the store would change prints as the name.
    call = _lift_asm([("ldur", "x7, [x1, #7]"), ("str", "x7, [x15, #16]"),
                      ("str", "x2, [x15, #8]"), ("ldur", "x6, [x1, #0xf]"),
                      ("str", "x6, [x15]"), ("stur", "x0, [x1, #7]"), ("bl", "#0x100"),
                      ("ret", "")])
    assert "var t0 = x1.field_0x8;" in call, call
    assert "sub_0x100(t0, x2, x1.field_0x10)" in call, call


def test_a_field_saved_off_sp_is_named_across_a_move_of_sp():
    """The slot moves with SP: a push, a pop or a `sub` of SP between the save and the
    reload renames it. The read is named where it was saved, under the key it had there,
    and the reload past the move reads the name; it read the stack raw (#488)."""
    want = ["var t0 = x1.field_0x8;", "x1.field_0x8 = x0;", "x3.field_0x8 = t0;"]
    sub = _lift_asm([("ldur", "x7, [x1, #7]"), ("stur", "x7, [x15, #8]"),
                     ("sub", "x15, x15, #16"), ("stur", "x0, [x1, #7]"),
                     ("ldur", "x7, [x15, #0x18]"), ("stur", "x7, [x3, #7]"),
                     ("add", "x15, x15, #16"), ("ret", "")])
    assert [ln.strip() for ln in sub.splitlines()][:3] == want, sub
    pop = _lift_asm([("ldur", "x7, [x1, #7]"), ("stur", "x7, [x15, #16]"),
                     ("add", "x15, x15, #8"), ("stur", "x0, [x1, #7]"),
                     ("ldur", "x7, [x15, #8]"), ("stur", "x7, [x3, #7]"),
                     ("sub", "x15, x15, #8"), ("ret", "")])
    assert [ln.strip() for ln in pop.splitlines()][:3] == want, pop
    push = _lift_asm([("ldur", "x7, [x1, #7]"), ("stur", "x7, [x15, #8]"),
                      ("str", "x5, [x15, #-8]!"), ("mov", "x19, #3"),
                      ("ldur", "x7, [x15, #0x10]"), ("stur", "x7, [x3, #7]"),
                      ("stur", "x0, [x1, #7]"), ("sub", "x19, x19, #1"),
                      ("cbnz", "x19, #0x10"), ("add", "x15, x15, #8"), ("ret", "")])
    lines = [ln.strip() for ln in push.splitlines()]
    assert lines.index("var t0 = x1.field_0x8;") < lines.index("while (true) {"), push
    assert "x3.field_0x8 = t0;" in lines and "SP." not in push, push


def test_guard_a_field_saved_off_sp_no_store_may_change_stays_inline():
    """The name is only for a reload a store that may write the field comes before:
    round a loop that stores to other fields of both objects, the read off SP prints
    where it is used, as it did (#488)."""
    body = _lift_asm([("ldur", "x7, [x1, #7]"), ("stur", "x7, [x15, #8]"),
                      ("mov", "x19, #3"), ("ldur", "x7, [x15, #8]"),
                      ("stur", "x7, [x3, #0xf]"), ("stur", "x0, [x1, #0xf]"),
                      ("sub", "x19, x19, #1"), ("cbnz", "x19, #0xc"), ("ret", "")])
    assert "x3.field_0x10 = x1.field_0x8;" in body, body
    assert "var t0 = x1.field_0x8;" not in body, body


def test_guard_the_slot_map_keeps_its_unnamed_keys_in_step(monkeypatch):
    """`_Slots.unnamed` is every slot whose value is not a bare minted name, and a
    store asks only those whether they read what it writes (#481). A key it misses is
    a slot no store drops or names again, which prints a stale read, so the map is held
    to it through each way it is written and at every store of three lifts."""
    from types import SimpleNamespace as val
    from jadart import expr

    def held(s):
        want = {k for k, v in s.items()
                if not expr._MINTED_RE.fullmatch(getattr(v, "text", ""))}
        assert set(s.unnamed) == want, (dict(s), s.unnamed)

    s = expr._Slots()
    s["a"] = val(text="x1.field_0x8")
    s["b"] = val(text="t0")
    held(s)
    s["b"] = val(text="x2")              # a name replaced in place by a value
    s["a"] = val(text="t1")              # and a value by a name
    held(s)
    assert not s.ordered
    c = s.copy()
    c["c"] = val(text="x3[x4]")
    held(c)
    held(s)
    assert "c" not in s and not c.ordered
    del c["c"]
    c.pop("b")
    held(c)
    c.setdefault("d", val(text="(FP - 8).field_0x0"))
    c.update({"e": val(text="t2"), "f": val(text="x5")})
    c |= {"g": val(text="x6.field_0x10")}
    held(c)
    c.popitem()
    held(c)
    c.clear()
    held(c)
    assert c.ordered
    held(expr._slots_of({"a": val(text="t0"), "b": val(text="x1")}))

    asked = []
    real = expr.Lifter._pin_mem

    def checked(self, st, *a, **k):
        if type(st.slot) is expr._Slots:
            held(st.slot)
            asked.append(len(st.slot))
        return real(self, st, *a, **k)

    monkeypatch.setattr(expr.Lifter, "_pin_mem", checked)
    save = [("ldur", "x7, [x20, #7]"), ("stur", "x7, [x29, #-8]"),
            ("ldur", "x6, [x20, #0xf]"), ("stur", "x6, [x29, #-16]")]
    loop = [("mov", "x19, #0"), ("ldur", "x2, [x29, #-8]"), ("stur", "x2, [x3, #7]")]
    trip = [("add", "x19, x19, #1"), ("cmp", "x19, #3"), ("b.lt", "#0x14"),
            ("ldur", "x4, [x29, #-16]"), ("stur", "x4, [x3, #0x17]"), ("ret", "")]
    _lift_asm(save + loop + [("stur", "x0, [x20, #7]")] + trip)
    _lift_asm(save + loop + [("cbz", "x1, #0x24"), ("stur", "x0, [x20, #7]"),
                             ("add", "x19, x19, #1"), ("cmp", "x19, #3"),
                             ("b.lt", "#0x14"), ("ldur", "x4, [x29, #-16]"),
                             ("stur", "x4, [x3, #0x17]"), ("ret", "")])
    _lift_asm(save + [("stur", "x0, [x20, #7]"), ("stur", "x0, [x20, #0xf]"),
                      ("ldur", "x2, [x29, #-8]"), ("ldur", "x4, [x29, #-16]"),
                      ("stur", "x2, [x3, #7]"), ("stur", "x4, [x3, #0xf]"),
                      ("ret", "")])
    assert asked and max(asked) >= 2, asked
    # The default every map shares until a write needs its own is never written.
    assert expr._NO_UNNAMED == {}


def test_a_raw_store_to_the_frame_leaves_no_slot_of_a_block_known():
    """What a block's stores do to the frame's slots, as the exit of a loop and the end
    of an `if` ask it: one printed raw may have written any of them, and was counted as
    none (#589)."""
    from types import SimpleNamespace
    from jadart import expr
    lifter = expr.Lifter.__new__(expr.Lifter)
    lifter._accesses, lifter._wide_slots = (lambda b: []), (lambda: frozenset())
    for row, want in ((("stnp", "x2, x2, [x29, #-0x10]"), None),
                      (("stlr", "x2, [x15]"), None),
                      (("stnp", "x2, x2, [x5, #0x10]"), frozenset())):
        lifter.blocks = {0: SimpleNamespace(insns=[(0, *row, "")])}
        assert lifter._slot_store(0, "x29") == want, row


def test_a_word_read_off_the_frame_through_a_copy_is_named_before_a_store_to_a_slot():
    """A word loaded through a copy of SP or FP is an expression, `SP.field_0x0`, as a
    field is, and a spill after it prints no line: the read printed behind the spill and
    nothing said which of the two words it was. It has a name in front of the store, in
    a register, in the comparison it was for and in a slot (#589)."""
    frame = ("stp x29, x30, [x15, #-16]!\nmov x29, x15\nsub x15, x15, #0x20\n{}\n"
             "mov x15, x29\nldp x29, x30, [x15], #16\nret")
    put = "stur x1, [x29, #-0x20]\n"
    for rows, want in (
            ("mov x2, x15\nldr x2, [x2]\n" + put + "str x2, [x7, #7]",
             ["var t0 = SP.field_0x0;", "x7.field_0x8 = t0;", "return x0;"]),
            ("sub x2, x29, #0x20\nldr x2, [x2]\n" + put + "str x2, [x7, #7]",
             ["var t0 = (FP - 32).field_0x0;", "x7.field_0x8 = t0;", "return x0;"]),
            ("mov x2, x15\nldr x2, [x2]\nstr x2, [x7, #7]\n" + put,
             ["x7.field_0x8 = SP.field_0x0;", "return x0;"]),
            ("mov x2, x15\nldr x2, [x2]\ncmp x2, x3\n" + put + "cset x0, eq",
             ["var t0 = SP.field_0x0;", "return t0 == x3 ? 1 : 0;"])):
        got = _lift_485(frame.format(rows.rstrip("\n")))
        assert got == want, (rows, got)


def test_fp_scalar_arithmetic_lifts():
    from jadart.expr import canon
    assert canon("s3") == "d3" and canon("d3") == "d3"      # s is the low half of d
    assert canon("v3.2d") == "v3.2d"                        # vectors are NOT folded in
    body = _lift_asm([("fadd", "d0, d1, d2"), ("fmul", "d0, d0, d3"), ("ret", "")])
    assert "d1 + d2" in body and "*" in body, body
    body = _lift_asm([("fmov", "d1, #2.00000000"), ("fdiv", "d0, d5, d1"), ("ret", "")])
    assert "d5 / 2.0" in body, body
    body = _lift_asm([("scvtf", "d0, x1"), ("ret", "")])
    assert "x1.toDouble()" in body, body

    # Right operand of a non-commutative op must be parenthesised. `d1 - (d3 - d4)` printed
    # as `d1 - d3 - d4` reads as `(d1 - d3) - d4`, a different number. The integer half of
    # this was fixed in _bin; the FP path was a separate call site and kept the bug.
    body = _lift_asm([("fsub", "d2, d3, d4"), ("fsub", "d0, d1, d2"), ("ret", "")])
    assert "d1 - (d3 - d4)" in body, body
    body = _lift_asm([("fsub", "d2, d3, d4"), ("fdiv", "d0, d1, d2"), ("ret", "")])
    assert "d1 / (d3 - d4)" in body, body


def test_a_conversion_says_the_width_and_the_sign_it_reads():
    """`.toDouble()` converts a signed 64-bit integer and `.toInt()` makes one. The other
    forms read 32 bits, or read the integer unsigned, or stop at 32 bits, and each used
    to print as if it were one of those two."""
    def last(*rows):
        return [ln.strip() for ln in _lift_asm(list(rows) + [("ret", "")]).splitlines()]

    # A w source is its low 32 bits, signed for `scvtf` and unsigned for `ucvtf`.
    assert last(("scvtf", "d0, w1")) == ["return x1.toSigned(32).toDouble();"]
    assert last(("ucvtf", "d0, w1")) == ["return x1.toUnsigned(32).toDouble();"]
    # An unsigned 64-bit integer, a result rounded to single precision, a conversion
    # that saturates at 32 bits and one that saturates at zero have no spelling.
    for row in (("ucvtf", "d0, x1"), ("scvtf", "s0, x1")):
        assert last(row) == [" ".join(row), "return d0;"], row
    for row in (("fcvtzs", "w0, d0"), ("fcvtzu", "x0, d0"), ("fcvtzu", "w0, d0")):
        assert last(row) == [" ".join(row), "return x0;"], row
    # Guards. What the value proves is not said again: the Smi untag compiled code
    # converts, a byte, a sign-extended load, and a masked unsigned 64-bit source.
    assert last(("scvtf", "d0, x1")) == ["return x1.toDouble();"]
    assert last(("fcvtzs", "x0, d0")) == ["return d0.toInt();"]
    assert last(("ldur", "w1, [x2, #7]"), ("sbfx", "x1, x1, #1, #0x1f"),
                ("scvtf", "d0, w1")) == [
        "return (x2.field_0x8.toSigned(32) >> 1).toDouble();"]
    for mn in ("scvtf", "ucvtf"):
        assert last(("ldurb", "w1, [x2, #7]"), (mn, "d0, w1")) == [
            "return x2.field1_0x8.toDouble();"], mn
    assert last(("ldursw", "x1, [x2, #7]"), ("scvtf", "d0, w1")) == [
        "return (x2.field_0x8 << 32 >> 32).toDouble();"]
    assert last(("and", "x1, x1, #0xffff"), ("ucvtf", "d0, x1")) == [
        "return (x1 & 0xffff).toDouble();"]


def test_a_round_trip_through_single_precision_says_the_rounding():
    """`fcvt s0, d0; fcvt d1, s0` lifted as the identity, d1 = d0. The first rounds to
    single precision and the second widens what is left, so d1 is d0 rounded. A
    four-byte store of the single keeps the double's text: its width says the
    rounding. Single to double alone is exact."""
    def lift(rows):
        rows = [("ldur", "d0, [x1, #7]")] + rows + [("mov", "x0, x2"), ("ret", "")]
        return [ln.strip() for ln in _lift_asm(rows).split("\n")]
    out = lift([("fcvt", "s0, d0"), ("fcvt", "d1, s0"), ("stur", "d1, [x2, #7]")])
    assert out[0] == "x2.field_0x8 = float32(x1.field_0x8);", out
    # Arithmetic on the widened value reads the rounded one.
    out = lift([("fcvt", "s0, d0"), ("fcvt", "d1, s0"), ("fadd", "d4, d1, d2"),
                ("stur", "d4, [x2, #7]")])
    assert out[0] == "x2.field_0x8 = float32(x1.field_0x8) + d2;", out
    # Rounded once: a second narrowing of the same value changes nothing.
    out = lift([("fcvt", "s0, d0"), ("fcvt", "d1, s0"), ("fcvt", "s2, d1"),
                ("fcvt", "d3, s2"), ("stur", "d3, [x2, #7]")])
    assert out[0] == "x2.field_0x8 = float32(x1.field_0x8);", out
    # Guards: the store of the single, and a single widened with no narrowing before.
    out = lift([("fcvt", "s0, d0"), ("stur", "s0, [x2, #7]")])
    assert out[0] == "x2.field_0x8 = x1.field_0x8;", out
    out = lift([("ldur", "s3, [x1, #0xf]"), ("fcvt", "d3, s3"),
                ("stur", "d3, [x2, #7]")])
    assert out[0] == "x2.field_0x8 = x1.field_0x10;", out


def test_fmov_between_int_and_fp_is_not_a_move():
    # `fmov x0, d0` reinterprets the bits; modelling it as a move would invent a numeric
    # equality between an integer and a double.
    body = _lift_asm([("fadd", "d0, d1, d2"), ("fmov", "x0, d0"), ("ret", "")])
    assert "fmov" in body, body
    assert "return d1 + d2;" not in body, body


def test_two_frame_slots_do_not_render_as_the_same_element():
    # `add xD, x29, w2, sxtw #2; ldr xR, [xD, #disp]` is how a variadic entry reaches its
    # incoming arguments, and the displacement is which argument. _elem_access dropped it,
    # which is right for a heap object (0xf is Array's data offset less the tag) and
    # wrong for the frame, where there is no header to absorb it. Three separate arguments
    # then printed as one expression, so a store claimed a value it never held.
    import re
    from jadart.expr import lift_function
    body = "\n".join(lift_function(
        [(i * 4, mn, op, "") for i, (mn, op) in enumerate(_JOIN_ASM)], arch="arm64"))
    slots = set(re.findall(r"FP\[[^\]]*\]", body))
    assert len(slots) >= 2, (
        f"three frame slots rendered as {sorted(slots)}; distinct addresses must not "
        f"share an expression\n{body}")


def test_a_name_and_a_byte_offset_for_one_slot_alias_each_other():
    # The may-alias rule compares spellings, and a slot has two: the name the receiver's
    # map gives it and the byte offset any other base prints. `this.balance` and
    # `x2.field_0x8` are one address whenever x2 is the receiver, so a store through
    # either spelling has to pin a live read through the other, and a store to the heap
    # can never reach the thread's own slots, whatever offset they share (#240).
    from jadart.expr import lift_function

    def body(rows, fields=None):
        return "\n".join(lift_function(
            [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)],
            receiver={"x1": "this"}, fields=fields, arch="arm64"))

    named = {8: "balance"}
    by_offset = body([("ldur", "x3, [x1, #7]"), ("stur", "x4, [x2, #7]"),
                      ("stur", "x3, [x5, #0xf]"), ("ret", "")], named)
    assert "var t0 = this.balance;" in by_offset, by_offset
    assert "x5.field_0x10 = t0;" in by_offset, (
        f"the read of `balance` went stale across a store to its slot\n{by_offset}")

    by_name = body([("ldur", "x3, [x2, #7]"), ("stur", "x4, [x1, #7]"),
                    ("stur", "x3, [x5, #0xf]"), ("ret", "")], named)
    assert "var t0 = x2.field_0x8;" in by_name and "x5.field_0x10 = t0;" in by_name, (
        f"a store to `this.balance` left the same slot's offset read live\n{by_name}")

    elsewhere = body([("ldur", "x3, [x1, #7]"), ("stur", "x4, [x2, #0xf]"),
                      ("stur", "x3, [x5, #0xf]"), ("ret", "")], named)
    assert "x5.field_0x10 = this.balance;" in elsewhere and "var" not in elsewhere, (
        f"a store at another offset cannot reach `balance`\n{elsewhere}")

    thread = body([("ldr", "x3, [x26, #0x90]"), ("stur", "x3, [x1, #0x8f]"),
                   ("stur", "x3, [x1, #0x93]"), ("ret", "")])
    assert "var" not in thread and "this.field_0x94 = THR.field_0x90;" in thread, (
        f"a heap store pinned a read of the thread\n{thread}")


def test_a_heap_store_does_not_invalidate_a_frame_slot():
    # The rule this replaces answered "did anything store at all", and both callers used
    # that to throw the WHOLE stack-slot map away. A slot is keyed on a displacement from
    # SP or FP and the store path only writes it for a base whose role is SP or FP, so a
    # store through an object pointer cannot touch one. The separation is what makes
    # `_stale_slots` below safe to write; on its own it is worth almost nothing, because
    # 4,942 of the 5,414 corpus functions that store at all store to a frame slot too.
    from jadart.cfg import build_cfg
    from jadart.expr import Lifter
    def lifter(rows):
        blocks, entry = build_cfg([(i * 4, mn, op, "")
                                   for i, (mn, op) in enumerate(rows)])
        return Lifter(blocks, entry=entry), set(blocks)
    heap = [("str", "x1, [x2, #7]"), ("ret", "")]
    lif, nodes = lifter(heap)
    assert not lif._writes_stack(nodes)
    frame = [("str", "x1, [x29, #-8]"), ("ret", "")]
    lif, nodes = lifter(frame)
    assert lif._writes_stack(nodes)
    # ...unless the function first put a frame address somewhere a store can reach it
    escaped = [("add", "x3, x29, #0x10"), ("str", "x1, [x3, #7]"), ("ret", "")]
    lif, nodes = lifter(escaped)
    assert lif._writes_stack(nodes), "a frame address in a general register aliases"
    # Keeping the slot ADDRESS across the region is only half of it. The slot holds an
    # expression in machine registers, and `x1.field_0x8` stops describing it the moment
    # the region assigns to x1, the staleness `_pin` exists to stop, arriving by another
    # door. Before this, a region with no stores at all kept the stale text.
    from jadart.expr import State, V, P_POST
    st = State()
    st.slot["x29-8"] = V("x1.field_0x8", P_POST)
    st.slot["x29-16"] = V("this.field_0x8", P_POST)
    lif, _nodes = lifter(heap)
    lif._stale_slots(st, {"x1"})
    assert "x29-8" not in st.slot, "a slot spelled in terms of an overwritten register"
    assert "x29-16" in st.slot, "a slot naming no machine register is still good"


def test_a_frame_address_held_in_a_register_is_the_slot_it_names():
    # `mov x17, #0x238; add x17, x17, x15; str x1, [x17]` stores to the slot
    # `str x1, [x15, #0x238]` does. The add was read as an element address with the
    # constant as its base, so the store printed `0x238[SP] = x1;` and the reload of the
    # slot was not told it had been written (#328).
    from jadart.expr import lift_function

    def lift(rows):
        return [ln.strip() for ln in lift_function(
            [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows + [("ret", "")])])]
    for fr in ("x15", "x29"):
        for build in ([("mov", "x17, #0x238")],
                      [("mov", "x17, #0x238"), ("movk", "x17, #0, lsl #16")],
                      [("movz", "x17, #0x1, lsl #16"), ("movk", "x17, #0x238")]):
            off = 0x10238 if build[0][0] == "movz" else 0x238
            for add in (f"x17, x17, {fr}", f"x17, {fr}, x17"):
                for st, ld, pre in (("str x1, [x17]", f"ldr x0, [{fr}, #{off:#x}]", "x1"),
                                    ("str w1, [x17]", f"ldr w0, [{fr}, #{off:#x}]",
                                     "x1.toUnsigned(32)"),             # (#498)
                                    ("str x1, [x17, #8]",
                                     f"ldr x0, [{fr}, #{off + 8:#x}]", "x1")):
                    got = lift(build + [("add", add),
                                        (st.split()[0], st.split(" ", 1)[1]),
                                        (ld.split()[0], ld.split(" ", 1)[1])])
                    assert got == [f"return {pre};"], (fr, build, add, st, got)
    # A pair, loaded back through the displacement, and the slot after it.
    for w in "xw":
        got = lift([("mov", "x17, #0xf0"), ("add", "x17, x17, x15"),
                    ("stp", f"{w}1, {w}2, [x17]"), ("ldp", f"{w}3, {w}4, [x15, #0xf0]"),
                    ("add", "x0, x3, x4")])
        want = "x1 + x2" if w == "x" else "x1.toUnsigned(32) + x2.toUnsigned(32)"  # #498
        assert got == [f"return {want};"], got
    # Below the frame register: SP less a constant.
    assert lift([("mov", "x17, #0x80"), ("sub", "x17, x15, x17"), ("str", "x1, [x17]"),
                 ("ldur", "x0, [x15, #-0x80]")]) == ["return x1;"]
    # Another slot is another slot, and a held address tracks an add of its own.
    assert lift([("mov", "x17, #0x238"), ("add", "x17, x17, x15"), ("str", "x1, [x17]"),
                 ("str", "x2, [x15, #0x240]"),
                 ("ldr", "x0, [x15, #0x238]")]) == ["return x1;"]
    assert lift([("mov", "x17, #0x230"), ("add", "x17, x17, x15"),
                 ("add", "x17, x17, #8"), ("str", "x1, [x17]"),
                 ("ldr", "x0, [x15, #0x238]")]) == ["return x1;"]
    # A call may change x17 and a move of SP changes what it was taken off, so the
    # address is held to the next one of either and no further.
    for gap in ([("bl", "#0x100")], [("str", "x3, [x15, #-8]!")], [("mov", "x17, x3")]):
        got = lift([("mov", "x17, #0x238"), ("add", "x17, x17, x15")] + gap
                   + [("str", "x1, [x17]"), ("ldr", "x0, [x15, #0x238]")])
        assert "return x1;" not in got, (gap, got)
    # The same function as the displacement writes it gives the same lines, in a loop
    # that stores to the outgoing area and calls, which is what _writes_outgoing reads.
    held = [("mov", "x17, #0x238"), ("add", "x17, x17, x15"), ("str", "x1, [x17]")]
    direct = [("mov", "x16, #0"), ("mov", "x16, #1"), ("str", "x1, [x15, #0x238]")]
    for body in ([("bl", "#0x100"), ("ldr", "x0, [x15, #0x238]")],
                 [("str", "x3, [x15, #0x240]"), ("ldr", "x0, [x15, #0x238]")],
                 # a loop whose head is the store, so the address is held across the
                 # back edge into a block of its own
                 [("sub", "x2, x2, #1"), ("cbnz", "x2, #0x8"),
                  ("ldr", "x0, [x15, #0x238]")]):
        assert lift(held + body) == lift(direct + body), body
    # A call in the loop empties x17 on the back edge, so the store is not folded.
    got = lift(held + [("bl", "#0x100"), ("cbnz", "x2, #0x8"),
                       ("ldr", "x0, [x15, #0x238]")])
    assert "return x1;" not in got, got
    # ...and across a join, where one arm moves the address, it is not held.
    got = lift([("mov", "x17, #0x238"), ("add", "x17, x17, x15"), ("cbz", "x2, #0x14"),
                ("mov", "x17, x3"), ("b", "#0x14"), ("str", "x1, [x17]"),
                ("ldr", "x0, [x15, #0x238]")])
    assert "return x1;" not in got, got
    # A move of SP or FP that strip_boilerplate blanks to a `nop` still moves it: the
    # store is at old SP + 0x238, new SP + 0x258, so a load of new SP + 0x238 must not
    # read it back, and every load prints as the `add xD, xF, #imm` spelling does.
    for fr, imm, move, slots in (("x15", "#0x238", ("sub", "x15, x15, #0x20"),
                                  ("#0x238", "#0x258")),
                                 ("x29", "#0x38", ("mov", "x29, x15"), ("#0x38",))):
        for slot in slots:
            tail = [move, ("str", "x1, [x17]"), ("ldr", f"x0, [{fr}, {slot}]")]
            got = lift([("mov", f"x17, {imm}"), ("add", f"x17, x17, {fr}")] + tail)
            assert got == lift([("add", f"x17, {fr}, {imm}")] + tail), (fr, slot, got)
            assert got != ["return x1;"], (fr, slot, got)


def test_a_frame_slot_past_the_displacement_is_its_own_slot():
    # A slot too far from FP for the 9-bit displacement is reached through x17: `mov
    # x17, #-0x158; str d0, [x29, x17]`. Read as `[x29]`, every such slot was x29+0, so
    # a load took whatever was stored at another offset last (#137).
    from jadart.expr import lift_function

    def lift(rows):
        return [ln.strip() for ln in lift_function(
            [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows + [("ret", "")])])]
    assert lift([("mov", "x17, #-0x158"), ("str", "x1, [x29, x17]"),
                 ("mov", "x17, #-0x160"), ("str", "x2, [x29, x17]"),
                 ("mov", "x17, #-0x158"), ("ldr", "x0, [x29, x17]")]) == ["return x1;"]
    # The same slot as a displacement reaches it, under either spelling of the offset.
    assert lift([("mov", "x17, #-0x10"), ("str", "x1, [x29, x17]"),
                 ("ldur", "x0, [x29, #-0x10]")]) == ["return x1;"]
    assert lift([("mov", "x17, #0xfffffffffffffff0"), ("str", "x1, [x29, x17]"),
                 ("ldur", "x0, [x29, #-0x10]")]) == ["return x1;"]
    assert lift([("mov", "x17, #-0x158"), ("str", "x1, [x15, x17]"),
                 ("ldur", "x0, [x15, #-0x158]")]) == ["return x1;"]
    # A call may change x17, as a stub or a veneer uses it, so the offset is the `mov`'s
    # only right after it; and x17 itself is not what it was before the call.
    # The raw store may have written any slot, so the load that follows reads a slot the
    # walk no longer knows. It now says the read instead of keeping x0, which read as the
    # value the function came in with (#198).
    # The call declares x1 and x17 too, so the note says each holds a name for a value
    # nobody knows rather than nothing at all (#176). Still not the `mov`'s offset, which
    # is the point: nothing in the body names 0x158.
    got = lift([("stur", "x2, [x29, #-0x160]"), ("mov", "x17, #-0x158"),
                ("bl", "#0x100"), ("str", "x1, [x29, x17]"), ("mov", "x17, #-0x160"),
                ("ldr", "x0, [x29, x17]")])
    # x1 read past the call is the second value it hands back (#502).
    raw = next(ln for ln in got if ln.startswith("str x1, "))
    assert re.fullmatch(r"str x1, \[x29, x17\]   // x1 holds t\d+\.\$2, "
                        r"x17 holds x17_unknown", raw), got
    assert "0x158" not in "\n".join(got), got
    m = re.fullmatch(r"var (t\d+) = \(FP - 0x160\)\.field_0x0;", got[-2])
    assert m and got[-1] == f"return {m.group(1)};", got
    # ...and the 5 is gone with it: the call declares what it left in x17, where a bare
    # x17 read as the value the function came in with (#176).
    got = lift([("mov", "x17, #5"), ("bl", "#0x100"), ("mov", "x0, x17")])
    assert got[0] == "var x17_unknown;" and got[-1] == "return x17_unknown;", got
    # An offset changed since its `mov` is not the `mov`'s: this x17 is -0x158 again.
    # x17 changed since its `mov`, so the store went to a slot the walk cannot place and
    # the reload after it names the read instead of keeping x0 (#198).
    assert lift([("mov", "x17, #-0x158"), ("str", "x1, [x29, x17]"),
                 ("mov", "x17, #-0x160"), ("add", "x17, x17, #8"),
                 ("str", "x2, [x29, x17]"), ("mov", "x17, #-0x158"),
                 ("ldr", "x0, [x29, x17]")])[-1] == "return t0;"
    # An offset the lifter cannot read is printed, and a store through it may have
    # written any slot.
    assert lift([("stur", "x2, [x29, #-8]"), ("str", "x1, [x29, x3]"),
                 ("ldur", "x0, [x29, #-8]")]) == [
        "str x1, [x29, x3]", "var t0 = (FP - 8).field_0x0;", "return t0;"]
    assert lift([("stur", "x2, [x29, #-8]"), ("ldr", "x0, [x29, x3]")]) == [
        "ldr x0, [x29, x3]", "return x0;"]
    # A loop that stores through one rewrites every slot, the -8 it reloads too, off SP
    # as off FP.
    for base in ("x29", "x15"):
        # Not x2 and no longer x0 either: the slot is lost at the top of every trip, so
        # the reload names the read rather than keeping the register (#198).
        got = lift([("stur", "x2, [x29, #-8]"), ("ldur", "x0, [x29, #-8]"),
                    ("stur", "x0, [x1, #7]"), ("str", f"x3, [{base}, x4]"),
                    ("cbnz", "x5, #4")])
        # (t1, after `var t0 = x0;`: the x0 the code past the loop returns, #468). The
        # header first writes back the x2 the reload no longer sees (#582).
        assert got[0] == "(FP - 8).field_0x0 = x2;", got
        assert ["var t1 = (FP - 8).field_0x0;", "x1.field_0x8 = t1;"] == got[3:5], got
    # Only an offset set in the same block counts: x17 here is -0x158 or -0x160.
    assert lift([("mov", "x17, #-0x158"), ("cbz", "x5, #0xc"), ("mov", "x17, #-0x160"),
                 ("str", "x1, [x29, x17]"), ("mov", "x17, #-0x158"),
                 ("ldr", "x0, [x29, x17]")]) == [
        "var t0 = -0x158;", "if (x5 != 0) {", "t0 = -0x160;", "}",
        "str x1, [x29, x17]   // x17 holds t0",
        "var t1 = (FP - 0x158).field_0x0;", "return t1;"]


@_gotos_kept
def test_a_declined_frame_reload_names_the_read_and_not_the_register():
    """A frame reload the walk cannot answer says the read, under a fresh name (#198).

    It used to print NOTHING and keep the load's own register. The printed body reads a
    register it never assigns as the value the function came in with, so the output said
    the destination still held its entry argument. It does not: the load happened. That
    is one silent wrong read per declined reload, and it is the whole residual of #198,
    because no record of what the slot held reaches the cases that make up most of it:
    once a path may have written the slot, neither the register nor a name for the
    register is what the load reads. Naming the value at the spill instead measured four
    fewer reads on the clean build for 1.7% more output.

    So the rule is `_phi_name`'s, at the other end: always a fresh one, never the
    register. The read is spelled the way the lifter already spells that address when it
    is held in a register, `sub x0, x29, #0x40; ldur x3, [x0, #8]` printing
    `(FP - 64).field_0x8`, so the negative part of the displacement goes into the base
    and the field offset is the one read, with no tag bias (#407).

    Every assertion here prints a bare `x3` on main, except the two marked as guards."""
    from jadart.expr import lift_function

    def lift(rows):
        at, n = {}, 0
        for r in rows:
            if isinstance(r, str):
                at[r] = n * 4
            else:
                n += 1
        ann = []
        for r in (r for r in rows if not isinstance(r, str)):
            op = r[1]
            for name, a in at.items():
                op = op.replace("@" + name, "#%#x" % a)
            ann.append((len(ann) * 4, r[0], op, ""))
        return [ln.strip() for ln in lift_function(ann)]
    keep = [("stur", "x3, [x2, #7]"), ("ret", "")]

    # A slot the walk never saw a store to, below FP and above SP.
    assert lift([("ldur", "x3, [x29, #-8]")] + keep)[:2] == [
        "var t0 = (FP - 8).field_0x0;", "x2.field_0x8 = t0;"]
    assert lift([("ldur", "x3, [x15, #0x10]")] + keep)[:2] == [
        "var t0 = SP.field_0x10;", "x2.field_0x8 = t0;"]
    assert lift([("ldur", "x3, [x29]")] + keep)[:2] == [
        "var t0 = FP.field_0x0;", "x2.field_0x8 = t0;"]
    # A load narrower than a word says how many bytes it read, where it used to print
    # the eight-byte spelling masked, which said the same thing twice (#221).
    assert lift([("ldurh", "w3, [x29, #-8]")] + keep)[:2] == [
        "var t0 = (FP - 8).field2_0x0;", "x2.field_0x8 = t0;"]
    assert lift([("ldurb", "w3, [x29, #-8]")] + keep)[:2] == [
        "var t0 = (FP - 8).field1_0x0;", "x2.field_0x8 = t0;"]
    # The SIGN is a separate fact about the destination's 64 bits, and the shift pair is
    # still the only thing that says it.
    assert lift([("ldursh", "x3, [x29, #-8]")] + keep)[:2] == [
        "var t0 = (FP - 8).field2_0x0 << 48 >> 48;", "x2.field_0x8 = t0;"]
    # Four bytes keeps the plain spelling: this target compresses pointers, so a four-byte
    # read is what a reference field read looks like and the width is the representation's
    # rather than the value's (#221).
    assert lift([("ldur", "w3, [x29, #-8]")] + keep)[:2] == [
        "var t0 = (FP - 8).field_0x0;", "x2.field_0x8 = t0;"]
    # Only the half of a pair that is read again is named.
    assert lift([("ldp", "x3, x4, [x29, #-0x10]")] + keep)[:2] == [
        "var t0 = (FP - 16).field_0x0;", "x2.field_0x8 = t0;"]
    # The pass that drops a name nothing reads keeps one that is all its block holds: an
    # `if` arm is the walk's to render, and taking its only line prints `if (c) {` with
    # `}` under it. 112 empty blocks in 47 ranges of the clean build shipped without this.
    from jadart.expr import _drop_unread
    sole = ["  if (c) {", "    var t0 = (FP - 8).field_0x0;", "  }", "  f(x1);"]
    assert _drop_unread(sole, {"t0"}) == sole, _drop_unread(sole, {"t0"})
    more = ["  if (c) {", "    var t0 = (FP - 8).field_0x0;", "    f(x1);", "  }"]
    assert _drop_unread(more, {"t0"}) == [more[0], more[2], more[3]]
    # Liveness is keyed by `_regs` and not by `canon`, and the two disagree for the
    # floating-point file. Asking the state key minted a bit that is never live, so every
    # `q`, `v`, `h` and `b` reload was passed over however it was read: 1,169 of them off
    # FP on the clean build, in 260 ranges.
    from jadart.expr import _regs, canon
    assert canon("q3") == "q3" and _regs(("q3",)) == {"d3"}
    # A width the field spelling cannot say declines rather than claim eight bytes: the
    # general file has the `_extended` convention for that and the other one has none.
    # Only `s3` is a regression case, since `canon` already called it `d3` and the old
    # test matched; the rest are guards that hold either way.
    for r in ("q3", "v3", "s3", "h3", "b3"):
        got = lift([("ldur", f"{r}, [x29, #-8]"), ("stur", f"{r}, [x2, #7]")] + keep)
        assert not any("field_0x" in l and "var " in l for l in got), (r, got)
    assert lift([("ldur", "d3, [x29, #-8]"), ("stur", "d3, [x2, #7]")] + keep)[:2] == [
        "var t0 = (FP - 8).field_0x0;", "x2.field_0x8 = t0;"]
    # A guard: a register nothing reads again gets no line, because naming it would print
    # a value the reader never meets.
    assert lift([("ldur", "x3, [x29, #-8]"), ("mov", "x3, #1")] + keep)[0] == (
        "x2.field_0x8 = 1;")
    # A guard: a slot that round-trips still says what it holds, and says nothing of the
    # read. This is the case the old fallback was right about, 904 reader-visible reads on
    # the clean build, and it is the only one.
    assert lift([("stur", "x0, [x29, #-8]"), ("ldur", "x3, [x29, #-8]")] + keep)[0] == (
        "x2.field_0x8 = x0;")
    # The name is hoisted by the same rule as a phi name, so naming a reload inside a
    # block does not trade a wrong read for a read out of scope: the declaration goes to
    # the top and the read stays where the memory holds what it holds. (The goto target
    # here reads x3 rather than the name; that is the loop-exit class, #176.)
    got = lift([("mov", "x9, #3"), "top", ("ldur", "x3, [x29, #-8]"),
                ("cbz", "x1, @out"), ("sub", "x9, x9, #1"), ("cbnz", "x9, @top"),
                ("ret", ""), "out", ("stur", "x3, [x2, #7]"), ("ret", "")])
    assert got[0] == "var t1;" and "t1 = (FP - 8).field_0x0;" in got, got
    assert "var t1 = (FP - 8).field_0x0;" not in got, got


def test_a_frame_read_off_sp_says_where_it_is_in_the_frame_it_was_entered_with():
    """A read off SP is spelled against the frame the function was entered with (#207).

    `SP` in a read's text means SP AT that line, and the pushes and pops that move it
    print nothing, so two reads of two addresses printed one text and a reader had no way
    to tell them apart. Where the pass knows SP's place in the frame exactly, the read
    says that place instead, and one address then has one spelling whatever SP does. The
    accesses through FP were already rewritten into the coordinates of the frame FP
    started in (#165); this is the other half.
    """
    from jadart.expr import lift_function

    def lift(rows):
        return [ln.strip() for ln in lift_function(
            [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)])]

    # The body from the issue, which pushes two pairs, calls, and pops them back. The two
    # reads are sixteen bytes apart and both printed `SP.field_0x1`.
    body = [("stp", "x2, x3, [x15, #-0x10]!"), ("stp", "x4, x5, [x15, #-0x10]!"),
            ("bl", "#0x100"), ("ldp", "x4, x5, [x15], #0x10"),
            ("ldp", "x2, x3, [x15], #0x10"), ("stur", "x4, [x20, #7]"),
            ("stur", "x2, [x20, #0xf]"), ("ret", "")]
    enter = [("stp", "x29, x30, [x15, #-0x10]!"), ("mov", "x29, x15")]
    out = lift(enter + body)
    # A post-indexed load reads where SP is BEFORE its write-back, so the first pop takes
    # the pair 32 bytes under the frame and the second the pair 16 under it.
    assert ["var t0 = sub_0x100(...);", "var t1 = (FP - 32).field_0x0;",
            "var t2 = (FP - 16).field_0x0;"] == out[:3], out
    # Nothing to anchor to without a prologue: FP there is the caller's frame pointer, so
    # the reads stay off SP and the text still stands for both. This is the issue's own
    # listing, and it is the shape the fix does NOT reach.
    assert [l for l in lift(body) if "field_0x0;" in l] == [
        "var t1 = SP.field_0x0;", "var t2 = SP.field_0x0;"], lift(body)
    # An alignment leaves SP known only to within fifteen bytes, which names no address,
    # so the read declines and keeps the spelling that says only "off SP".
    aligned = enter + [("sub", "x15, x15, #0x20"), ("str", "x0, [x15, #8]"),
                       ("and", "x15, x15, #0xfffffffffffffff0"),
                       ("ldr", "x3, [x15, #8]"), ("stur", "x3, [x20, #7]"), ("ret", "")]
    assert "var t0 = SP.field_0x8;" in lift(aligned), lift(aligned)


def _reload_past(stores, head=()):
    """`x1 + 1` saved at FP - 8, x1 reassigned, `stores` run, then the slot reloaded
    and stored to a field: the body, and what the field store prints."""
    rows = list(head) + [("add", "x4, x1, #1"), ("stur", "x4, [x29, #-8]"),
                         ("mov", "x1, #5")] + list(stores) + [
        ("ldur", "x2, [x29, #-8]"), ("stur", "x2, [x3, #15]"), ("ret", "")]
    body = _lift_asm(rows)
    got = re.search(r"x3\.field_0x10 = ([^;]+);", body)
    assert got, body
    return body, got.group(1)


def _reads_the_slot(body, got):
    return got != "x1 + 1" and f"var {got} = (FP - 8).field_0x0;" in body


def _narrow_past(save, load, out="x2", value=(("add", "x4, x1, #1"),)):
    """`value` saved at FP - 8 with `save`, read back with `load` and stored to a field,
    once with x1 reassigned between (the slot's record) and once with the slot held:
    what the field store prints in each, and the first body."""
    got = []
    for mid in ([("mov", "x1, #5")], []):
        rows = list(value) + [save] + mid + [load, ("stur", f"{out}, [x3, #15]"),
                                             ("ret", "")]
        body = _lift_asm(rows)
        m = re.search(r"x3\.field_0x10 = ([^;]+);", body)
        assert m, body
        got.append((body, m.group(1)))
    return got[0][0], got[0][1], got[1][1]


def test_a_w_reload_of_a_dropped_x_slot_reads_the_slot():
    """`stur x4; mov x1, #5; ldur w2` printed `x1 + 1`, all 64 bits of the saved value,
    for the low half the w load reads: the width rule refuses a 4-byte load of a slot
    an 8-byte store fills, and the record path skipped it (#495). It reads the slot,
    as the reload of the held slot does."""
    body, got, live = _narrow_past(("stur", "x4, [x29, #-8]"), ("ldur", "w2, [x29, #-8]"))
    assert _reads_the_slot(body, got), body
    assert got == live, body


def test_a_half_word_reload_of_a_dropped_slot_is_extended():
    """`sturh w4; mov x1, #5; ldurh w2` printed `x1 + 1` where the held slot prints
    `x1 + 1 & 0xffff`: the record path skipped the extension (#495). A byte too."""
    for save, load, want in (("sturh", "ldurh", "x1 + 1 & 0xffff"),
                             ("sturb", "ldurb", "x1 + 1 & 0xff")):
        body, got, live = _narrow_past((save, "w4, [x29, #-8]"),
                                       (load, "w2, [x29, #-8]"))
        assert got == live == want, body


def test_a_signed_reload_of_a_dropped_slot_is_extended():
    """A signed load of a record printed the saved value as it was, `x1 + 1`, where the
    held slot prints it sign extended from the width it loads (#495)."""
    for save, load, want in (
            (("stur", "w4"), ("ldursw", "x2"), "x1 + 1 << 32 >> 32"),
            (("sturb", "w4"), ("ldursb", "x2"), "x1 + 1 << 56 >> 56"),
            (("sturh", "w4"), ("ldursh", "x2"), "x1 + 1 << 48 >> 48"),
            (("sturh", "w4"), ("ldursh", "w2"), "(x1 + 1 << 48 >> 48).toUnsigned(32)")):
        body, got, live = _narrow_past((save[0], save[1] + ", [x29, #-8]"),
                                       (load[0], load[1] + ", [x29, #-8]"))
        assert got == live == want, body


def test_an_x_reload_of_a_dropped_w_slot_reads_the_slot():
    """`stur w4; mov x1, #5; ldur x2` printed `x1 + 1` for 8 bytes of which the store
    wrote 4 (#495). A pair of x saves read back as two w loads likewise printed the
    first as `x1 + 1`."""
    body, got, live = _narrow_past(("stur", "w4, [x29, #-8]"), ("ldur", "x2, [x29, #-8]"))
    assert _reads_the_slot(body, got) and got == live, body
    body = _lift_asm([("add", "x4, x1, #1"), ("add", "x5, x1, #2"),
                      ("stp", "x4, x5, [x29, #-16]"), ("mov", "x1, #5"),
                      ("ldp", "w2, w6, [x29, #-16]"), ("stur", "x2, [x3, #15]"),
                      ("stur", "x6, [x3, #23]"), ("ret", "")])
    assert "x1 + " not in body, body


def test_a_reload_of_a_dropped_slot_into_the_other_file_reads_the_slot():
    """A load into the other register file reads the bits as another kind of value, so
    the held slot reads raw there; the record path printed `x1 + 1` for `ldur d2` of an
    x save and `x1.toDouble()` for `ldur x2` of a d save (#495)."""
    body, got, live = _narrow_past(("stur", "x4, [x29, #-8]"), ("ldur", "d2, [x29, #-8]"),
                                   out="d2")
    assert _reads_the_slot(body, got) and got == live, body
    body, got, live = _narrow_past(("stur", "d4, [x29, #-8]"), ("ldur", "x2, [x29, #-8]"),
                                   value=(("scvtf", "d4, x1"),))
    assert "toDouble" not in got and got == live, body


def test_guard_a_reload_of_a_dropped_slot_at_its_own_width_keeps_the_record():
    """The width and file rules allow these, so the record still spells what was saved:
    `stur x4; ldur x2`, `stur w4; ldur w2` and `stur d4; ldur d2`. The w row cut to its
    low 32 bits, as every w destination is (#498)."""
    for save, load, out, value, want in (
            ("x4", "x2", "x2", ("add", "x4, x1, #1"), "x1 + 1"),
            ("w4", "w2", "w2", ("add", "x4, x1, #1"), "(x1 + 1).toUnsigned(32)"),
            ("d4", "d2", "d2", ("scvtf", "d4, x1"), "x1.toDouble()")):
        body, got, live = _narrow_past(("stur", save + ", [x29, #-8]"),
                                       ("ldur", load + ", [x29, #-8]"), out=out,
                                       value=(value,))
        assert got == want, body


def test_a_w_reload_of_a_held_w_slot_is_cut_to_32_bits():
    """`add x4, x1, #1; stur w4; ldur w2` printed `x1 + 1` with the slot held (#498)."""
    body, got, live = _narrow_past(("stur", "w4, [x29, #-8]"), ("ldur", "w2, [x29, #-8]"))
    assert live == "(x1 + 1).toUnsigned(32)", body


def test_a_w_reload_of_a_dropped_w_slot_is_cut_to_32_bits():
    """The same with `mov x1, #5` between, read from the slot's record (#498)."""
    body, got, live = _narrow_past(("stur", "w4, [x29, #-8]"), ("ldur", "w2, [x29, #-8]"))
    assert got == "(x1 + 1).toUnsigned(32)", body


def test_a_w_pair_reload_is_cut_to_32_bits():
    """`stp w4, w5; ldp w2, w6` printed `x1 + 1` and `x1 + 2` (#498)."""
    body = _lift_asm([("add", "x4, x1, #1"), ("add", "x5, x1, #2"),
                      ("stp", "w4, w5, [x29, #-8]"), ("ldp", "w2, w6, [x29, #-8]"),
                      ("stur", "x2, [x3, #15]"), ("stur", "x6, [x3, #23]"), ("ret", "")])
    assert "x3.field_0x10 = (x1 + 1).toUnsigned(32);" in body, body
    assert "x3.field_0x18 = (x1 + 2).toUnsigned(32);" in body, body


def test_a_w_reload_off_sp_is_cut_to_32_bits():
    """`str w1, [x15, #8]; ldr w2, [x15, #8]` printed `x1` (#498)."""
    body, got = _w_field([("str", "w1, [x15, #8]"), ("ldr", "w2, [x15, #8]"),
                          ("stur", "x2, [x3, #15]")])
    assert got == "x1.toUnsigned(32)", body


def test_guard_a_32_bit_add_of_a_w_reload_is_cut_once():
    """A 32-bit operation on the reload reads its 64-bit value back, so the conversion
    prints once: `(x1 + 1).toUnsigned(32)` for `add w6, w2, #1`."""
    body, got = _w_field([("stur", "w1, [x29, #-8]"), ("ldur", "w2, [x29, #-8]"),
                          ("add", "w6, w2, #1"), ("stur", "x6, [x3, #15]")])
    assert got == "(x1 + 1).toUnsigned(32)", body


def test_guard_a_w_reload_of_a_value_that_fits_is_not_cut():
    """A saved `x1 & 0xff` fits in 32 bits, so the reload prints it as it is."""
    body, got = _w_field([("and", "x4, x1, #0xff"), ("stur", "w4, [x29, #-8]"),
                          ("ldur", "w2, [x29, #-8]"), ("stur", "x2, [x3, #15]")])
    assert got == "x1 & 255", body


def test_guard_a_w_reload_of_a_4_byte_field_read_is_not_cut():
    """A 4-byte field read is zero-extended already (`_known32`), so a save and reload
    of it through w prints it as it is, without a second `.toUnsigned(32)`."""
    body = _lift_asm([("ldur", "w4, [x20, #0xb]"), ("stur", "w4, [x29, #-0x10]"),
                      ("ldur", "w0, [x29, #-0x10]"), ("ret", "")])
    assert body.strip() == "return x20.field_0xc;", body


def test_a_q_store_over_a_dropped_slot_ends_its_record():
    """A save of `x1 + 1` at FP - 8 was dropped to a record when x1 was reassigned, and
    `stur q0, [x29, #-0x10]` then wrote all 16 bytes of FP - 16 and FP - 8. Only the
    keys still in the slot map lost what they held, so the reload printed the record,
    `x1 + 1`, for bytes q0 had replaced (#489). A pair of q registers likewise."""
    for stores in ([("stur", "q0, [x29, #-0x10]")], [("stp", "q0, q1, [x29, #-0x20]")]):
        body, got = _reload_past(stores)
        assert _reads_the_slot(body, got), body


def test_an_unaligned_store_over_a_dropped_slot_ends_its_record():
    """`stur x6, [x29, #-0xc]` writes the low half of the slot at FP - 8, whose record
    the reload printed as `x1 + 1` (#489). So do a byte and a half word into it."""
    for stores in ([("stur", "x6, [x29, #-0xc]")], [("sturb", "w6, [x29, #-3]")],
                   [("sturh", "w6, [x29, #-6]")]):
        body, got = _reload_past(stores)
        assert _reads_the_slot(body, got), body


def test_a_store_to_the_top_half_of_a_dropped_slot_ends_its_record():
    """`stur w6, [x29, #-4]` writes the top half of the slot at FP - 8, whose record
    the reload printed as `x1 + 1` (#489). In one arm of an `if` it may write it, so
    the reload past the join reads the slot too."""
    for stores in ([("stur", "w6, [x29, #-4]")],
                   [("cbz", "x6, #0x14"), ("stur", "w7, [x29, #-4]")],
                   [("cbz", "x6, #0x14"), ("stur", "q0, [x29, #-0x10]")]):
        body, got = _reload_past(stores)
        assert _reads_the_slot(body, got), body


def test_a_store_through_sp_ends_the_records_it_may_reach():
    """Where SP is not known against FP a store through SP may write any slot off FP,
    and the lifter drops them all; their records stayed, so the reload printed
    `x1 + 1` (#489). Where `sub x15, x29, #0x20` says how far apart they are, a store
    to SP + 24 is FP - 8 and ends the record too."""
    body, got = _reload_past([("sub", "x15, x15, x6"), ("stur", "x7, [x15, #0]")])
    assert _reads_the_slot(body, got), body
    body, got = _reload_past([("str", "x7, [x15, #24]")],
                             head=[("sub", "x15, x29, #0x20")])
    assert _reads_the_slot(body, got), body


def test_guard_a_store_beside_a_dropped_slot_keeps_its_record():
    """A store that writes none of the slot's bytes leaves its record, so the reload
    still spells what was saved: FP - 24 off FP, and SP + 8 where SP is FP - 32."""
    body, got = _reload_past([("stur", "x6, [x29, #-0x18]")])
    assert got == "x1 + 1", body
    body, got = _reload_past([("str", "x7, [x15, #8]")],
                             head=[("sub", "x15, x29, #0x20")])
    assert got == "x1 + 1", body


def test_a_reload_of_a_dropped_slot_reads_the_value_it_held():
    # A frame slot whose text names a register that is then reassigned is DROPPED, so the
    # text cannot read the new register (#173). What the reload then PRINTS is this test.
    #
    # It used to print the load's own destination, which names a different value: over 60
    # random register environments each case below stores what the slot held in 60 of 60
    # and the destination register's entry value in 0 of 60, and across the 3.12.2 clean
    # build the fallback misnamed 6,623 reads in 1,967 of 8,194 functions (#196).
    #
    # Sound because the drop is about the MAP, not the output: the instruction that
    # reassigned the register was folded, so it printed no assignment and the printed body
    # still reads that register as it did at the spill. `State.dropped` carries the
    # conditions that have to hold with it, and #199 is what happens without them.
    from jadart.expr import lift_function

    def lift(rows):
        rows = list(rows) + [("ret", "")]
        ann = [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)]
        return [ln.strip() for ln in lift_function(ann)]

    # the issue's case: x6 stored, reassigned by a mov, then reloaded into x3. The
    # machine stores the x6 that was spilled, which is what the body's `x6` still reads.
    out = lift([("stur", "x6, [x29, #-8]"), ("mov", "x6, x2"),
                ("ldur", "x3, [x29, #-8]"), ("stur", "x3, [x20, #7]")])
    assert "x20.field_0x8 = x6;" in out, out
    assert "x20.field_0x8 = x3;" not in out, out

    # a register reassigned by a load reads the same way: the load prints nothing either
    out = lift([("stur", "x6, [x29, #-8]"), ("ldr", "x6, [x7, #0x10]"),
                ("ldur", "x3, [x29, #-8]"), ("stur", "x3, [x20, #7]")])
    assert "x20.field_0x8 = x6;" in out, out
    assert "x20.field_0x8 = x3;" not in out, out

    # an EXPRESSION the slot held reads the same way. The text reads memory, so it is
    # spelled only while nothing has written memory since the drop (`State.stale_mem`);
    # nothing has here.
    out = lift([("ldr", "x5, [x7, #0x10]"), ("stur", "x5, [x29, #-8]"),
                ("mov", "x7, x2"), ("ldur", "x3, [x29, #-8]"),
                ("stur", "x3, [x20, #7]")])
    assert "x20.field_0x8 = x7.field_0x11;" in out, out
    assert "x20.field_0x8 = x3;" not in out, out

    # Put the bug back. With the record forgotten the reload no longer has the value the
    # slot held, so a pass above is not the shape being uninteresting. It says the read it
    # is rather than the register it used to keep, which is truthful and tells the reader
    # less, and is exactly why the record is worth having (#198).
    from jadart import expr
    real = expr.Lifter._reload

    def no_memory(self, st, key, mn, reg):
        st.dropped.clear()
        return real(self, st, key, mn, reg)

    expr.Lifter._reload = no_memory
    try:
        out = lift([("stur", "x6, [x29, #-8]"), ("mov", "x6, x2"),
                    ("ldur", "x3, [x29, #-8]"), ("stur", "x3, [x20, #7]")])
    finally:
        expr.Lifter._reload = real
    assert "x20.field_0x8 = x7.field_0x11;" not in out, out
    assert ["var t0 = (FP - 8).field_0x0;", "x20.field_0x8 = t0;"] == out[:2], out

    # a register reassigned by a reload off the frame drops the OTHER slots it names, not
    # just the straight-line writes: the slot it reads back is kept (dropping it would
    # collide two reloads), the rest go (#173). Here x6 reloads from [-0x10], so the [-8]
    # slot that names x6 is dropped and its reload spells the x6 it held. The kept slot is
    # never recorded, because `stale_on_write` records at the drop and not before it.
    out = lift([("stur", "x6, [x29, #-8]"), ("ldur", "x6, [x29, #-0x10]"),
                ("ldur", "x3, [x29, #-8]"), ("stur", "x3, [x20, #7]")])
    assert "x20.field_0x8 = x6;" in out, out
    assert "x20.field_0x8 = x3;" not in out, out

    # a slot whose register is never reassigned still reads it: the drop is tight, not a
    # blanket stale of every slot that names a register the block writes. The restore form
    # (a reload that reads a slot back into the register it names) keeps the slot too.
    out = lift([("stur", "x6, [x29, #-8]"), ("ldur", "x3, [x29, #-8]"),
                ("stur", "x3, [x20, #7]")])
    assert "x20.field_0x8 = x6;" in out, out
    out = lift([("stur", "x6, [x29, #-8]"), ("ldur", "x6, [x29, #-8]"),
                ("stur", "x6, [x20, #7]")])
    assert "x20.field_0x8 = x6;" in out, out


@_gotos_kept
def test_a_slot_or_lr_a_write_changed_out_of_sight_reads_as_changed():
    # What the review of #154 left (#162). A call writes LR, and LR read the same after
    # it. A store replaced only the slots it filled, so one it covered part of kept its
    # text, and a store `_step` prints raw, or one through SP over a slot kept through
    # FP, changed none. Each of these printed a value the machine no longer holds.
    from jadart.expr import StackArity, lift_function, _frame_meets

    def lift(rows, **kw):
        # A string row is a label, and `@name` in the operands is its address.
        rows = rows + [("ret", "")]
        at, n = {}, 0
        for r in rows:
            if isinstance(r, str):
                at[r] = n * 4
            else:
                n += 1
        ann = []
        for r in (r for r in rows if not isinstance(r, str)):
            op = r[1]
            for name, a in at.items():
                op = op.replace("@" + name, "#%#x" % a)
            ann.append((len(ann) * 4, r[0], op, r[2] if len(r) > 2 else ""))
        return [ln.strip() for ln in lift_function(ann, **kw)]

    def frame(size, *rows):
        # Dart's frame: FP at the saved pair, SP `size` below it.
        return [("stp", "x29, x30, [x15, #-0x10]!"), ("mov", "x29, x15"),
                ("sub", "x15, x15, #%#x" % size)] + list(rows)

    def loop(*inside):
        return [("mov", "x9, #3"), "top", *inside, ("sub", "x9, x9, #1"),
                ("cbnz", "x9, @top")]
    keep = [("stur", "x3, [x2, #7]")]
    throw = "  ; -> stub _iso_stub_ThrowStub"
    # LR after a call, after a stub that gives every register back, and after an atomic
    # that loads into it.
    # LR is the call's to clobber like any other register, so the store now says the name
    # the call declares for what it left there, where a bare x30 read as the LR the
    # function was entered with (#176). Either way it is not the slot the `stur` filled,
    # which is what this case is about, so that is what the assertion says.
    got = lift([("stur", "x30, [x29, #-8]"), ("bl", "#0x200"), ("mov", "x6, x30"),
                ("stur", "x6, [x2, #7]")])
    assert "var x30_unknown;" in got, got
    assert "x2_unknown.field_0x8 = x30_unknown;" in got, got
    assert "FP - 8" not in "\n".join(got), got
    check = "  ; -> stub _iso_stub_StackOverflowSharedWithFPURegsStub"
    assert lift([("bl", "#0x200", check), ("mov", "x6, x30"),
                 ("stur", "x6, [x2, #7]")])[0] == "x2.field_0x8 = x30;"
    assert lift([("ldadd", "x0, x30, [x1]"),
                 ("stur", "x30, [x2, #7]")])[1] == "x2.field_0x8 = x30;"
    def lost(got):
        return _reads_frame(got, "x2.field_0x8")
    # A store over part of a slot, and a load of a part, or of more than a part filled.
    load = ("ldur", "x3, [x29, #-0xc]")
    got = lift([("stur", "x0, [x29, #-0xc]"), ("stur", "x1, [x29, #-8]"), load]
                + keep)
    assert lost(got), got
    load = ("ldur", "x3, [x29, #-8]")
    got = lift([("stur", "x0, [x29, #-8]"), ("sturb", "w1, [x29, #-8]"), load]
                + keep)
    assert lost(got), got
    got = lift([("stur", "x0, [x29, #-8]"), ("ldurb", "w3, [x29, #-8]")]
                + keep)
    assert lost(got), got
    assert lift([("stur", "w0, [x29, #-8]"), ("ldur", "w3, [x29, #-8]")]
                + keep)[0] == "x2.field_0x8 = x0.toUnsigned(32);"   # (#498)
    # Nor does a trip's reload of a slot a byte store filled put back what was there:
    # the slot reads 5, and its 8 bytes are 0x1205.
    assert lift([("mov", "x0, #0x1234"), ("stur", "x0, [x29, #-8]"), ("mov", "x6, #5"),
                 ("strb", "w6, [x29, #-8]"), ("mov", "x19, #2"), "top",
                 ("cmp", "x19, #1"), ("b.eq", "@out"), ("bl", "#0x100"),
                 ("ldur", "x6, [x29, #-8]"), ("sub", "x19, x19, #1"),
                 ("tbz", "x19, #63, @top"), ("ret", ""), "out",
                 ("stur", "x6, [x2, #95]")])[-2] == "t2.field_0x60 = t3;"   # (#743)
    # q1 of a pair sits 16 bytes on, and 8 bytes into q0 is no slot, so the load names
    # the read rather than keeping d3 (#198).
    assert lift([("stp", "q0, q1, [x29, #-0x20]"), ("ldur", "d3, [x29, #-0x18]"),
                 ("stur", "d3, [x2, #7]")])[:2] == [
        "var t0 = (FP - 24).field_0x0;", "x2.field_0x8 = t0;"]
    # A write-back store lands off FP where it was, and FP is then 8 lower.
    assert lift([("str", "x0, [x29, #-8]!"), ("ldur", "x3, [x29, #-8]"), keep[0],
                 ("ldr", "x4, [x29]"), ("stur", "x4, [x2, #15]")])[:3] == [
        "var t0 = (FP - 8).field_0x0;", "x2.field_0x8 = t0;", "x2.field_0x10 = x0;"]
    # Stores `_step` leaves raw: off the frame, also in a loop, and to the heap a field,
    # or a slot holding one, was read from.
    got = lift([("stur", "x0, [x29, #-0x10]"), ("stnp", "x4, x5, [x29, #-0x10]"),
                 ("ldur", "x3, [x29, #-0x10]")] + keep)
    assert lost(got), got
    got = lift([("stur", "d0, [x29, #-0x20]")] + loop(("stnp", "x5, x6, [x29, #-0x20]"))
               + [("ldur", "d3, [x29, #-0x20]"), ("stur", "d3, [x2, #7]")])
    assert lost(got), got
    assert lift([("ldur", "x5, [x1, #7]"), ("stlr", "x0, [x16]"),
                 ("stur", "x5, [x2, #7]")])[:3] == [
        "var t0 = x1.field_0x8;", "stlr x0, [x16]", "x2.field_0x8 = t0;"]
    # A slot holding the read is named where it is saved, as the register is (#481).
    assert lift([("ldur", "x5, [x1, #7]"), ("stur", "x5, [x29, #-8]"),
                 ("stlr", "x0, [x16]"), load] + keep)[:3] == [
        "var t0 = x1.field_0x8;", "stlr x0, [x16]", "x2.field_0x8 = t0;"]
    # What a call takes off the stack, where a store broke the run of what was pushed:
    # one over half a slot, a raw one off the frame, one over a q register's top half.
    # Taken without them, the run reads as the whole list.
    assert lift([("stp", "x10, x9, [x15]"), ("bl", "#0x100")]) == [
        "return sub_0x100(x9, x10);"]
    assert lift([("stp", "x10, x9, [x15]"), ("str", "w12, [x15, #0xc]"),
                 ("bl", "#0x100")]) == ["return sub_0x100(...);"]
    assert lift([("str", "x9, [x15, #8]"), ("str", "x10, [x15]"),
                 ("stnp", "x4, x5, [x29, #-0x10]"), ("str", "x11, [x15]"),
                 ("bl", "#0x100")])[1] == "return sub_0x100(...);"
    regs = [("mov", f"{r}, #{n}") for n, r in enumerate(("x1", "x2", "x3", "x5",
                                                           "x6", "x7"), 1)]
    two = {"arity": lambda pc: StackArity(6, 2)}
    assert lift(regs + [("str", "q0, [x15, #-0x10]!"), ("str", "x9, [x15, #8]"),
                        ("bl", "#0x100")], **two) == ["return sub_0x100(...);"]
    # A q register pushed round a call is two of its 8-byte slots, and saved, not an
    # argument: `str q0; bl; ldr q0` round an allocation printed `f(q0)`.
    assert lift([("str", "q0, [x15, #-0x10]!"), ("bl", "#0x100"),
                 ("ldr", "q0, [x15], #0x10")]) == ["return sub_0x100(...);"]

    # Through SP over a slot kept off FP: the frame puts SP 16 below FP, so SP+8 is
    # FP-8. So is a push to FP-0x18, SP moved to FP-0x10 off FP, and a store below SP
    # once SP is aligned, which may be up to 15 lower. And through FP over an argument
    # pushed through SP, at SP+0. Each also in a loop, which drops the slot at its exit.
    over = [("stur", "x0, [x29, #-8]"), ("str", "x1, [x15, #8]"), load] + keep
    got = lift(frame(0x10, *over))
    assert lost(got), got
    got = lift(frame(0x10, over[0], ("str", "x1, [sp, #8]"), *over[2:]))
    assert lost(got), got   # SP by its other name
    assert lift(frame(0x20, *over))[0] == "x2.field_0x8 = x0;"    # SP+8 is FP-0x18
    got = lift(frame(0x10, ("stur", "x0, [x29, #-0x18]"), ("str", "x1, [x15, #-8]!"),
                      ("ldur", "x3, [x29, #-0x18]"), *keep))
    assert lost(got), got
    got = lift(frame(0x20, ("stur", "x0, [x29, #-8]"), ("sub", "x15, x29, #0x10"),
                      *over[1:]))
    assert lost(got), got
    got = lift(frame(0x10, ("stur", "x0, [x29, #-0x18]"),
                      ("and", "x15, x15, #0xfffffffffffffff0"), ("str", "x1, [x15]"),
                      ("ldur", "x3, [x29, #-0x18]"), *keep))
    assert lost(got), got
    got = lift(frame(0x10, ("stur", "d0, [x29, #-0x10]"), *loop(("str", "x5, [x15]")),
                     ("ldur", "d3, [x29, #-0x10]"), ("stur", "d3, [x2, #7]")))
    assert lost(got), got
    push = regs + [("str", "x9, [x15]"), ("stur", "x10, [x29, #-0x10]"), ("bl", "#0x100")]
    one = {"arity": lambda pc: StackArity(6, 1)}
    assert lift(frame(0x10, *push), **one)[0] == "return sub_0x100(...);"
    assert lift(frame(0x20, *push), **one)[0] == (
        "return sub_0x100(1, 2, 3, 4, 5, 6, x9);")
    # SP where the code that reaches a push leaves it: from code that took SP down, and
    # through the slow path strip_boilerplate cut off a box-or-tag check. The throw's own
    # edge is gone since #234, so the push is reached only by the branch, and what follows
    # the throw is placed as its own section rather than running into the join.
    saves = [("str", "x3, [x15, #-8]!"), ("bl", "#0x500"), ("ldr", "x3, [x15], #8")]
    for after in ((), (("mov", "x9, #0"),), (("sub", "x15, x15, #0x10"),)):
        # The call in `saves` declares what it left in x2 (#176), so the base is that
        # name; the slot reading x0 is what these cases are about, wherever the arm the
        # branch takes ends up printing it.
        body = lift(frame(0x20, ("stur", "x0, [x29, #-8]"), ("cbnz", "x4, @J"),
                          ("mov", "x15, x29"), ("bl", "#0x600", throw), *after,
                          "J", *saves, load, *keep))
        assert any(_stores(ln, "x0") for ln in body), (after, body)
    body = lift(frame(0x20, ("stur", "x0, [x29, #-8]"), ("cbz", "x4, @T"),
                      ("sbfiz", "x1, x0, #1, #0x1f"), ("cmp", "x0, x1, asr #1"),
                      ("b.eq", "@K"), ("cmp", "x5, x6"), ("b.ls", "@P"),
                      ("b", "@K"), "T", ("bl", "#0x600", throw), "P", *saves,
                      ("b", "@K"), "K", load, *keep))
    assert any(_stores(ln, "x0") for ln in body), body

    # A write-back store through FP is filed where FP is left, by the walk and by what
    # names a slot across a call alike, pre-index and post-index. SP's slots go when FP
    # moves, and SP loaded, through itself too, is not known.
    field = [("ldur", "x0, [x1, #7]")]
    # The call declares what it left in x2 between the name and the store, so the store's
    # base is that name and the result's number moves past it (#176).
    named = ["var t0 = x1.field_0x8;", "var x2_unknown;", "var t2 = sub_0x100(...);"]
    for rows in (field + [("str", "x0, [x29, #-8]!"), ("bl", "#0x100"),
                          ("ldr", "x3, [x29]")] + keep,
                 field + [("str", "x0, [x29], #8"), ("bl", "#0x100"),
                          ("ldur", "x3, [x29, #-8]")] + keep):
        got = lift(rows)
        assert got[:3] == named and _stores(got[3], "t0"), got
    got = lift(frame(0x20, ("str", "x0, [x29, #-0x10]!"), ("str", "x1, [x15, #0x10]"),
                      ("ldr", "x3, [x29], #0x10"), *keep))
    assert lost(got), got
    assert lift(frame(0x10, *regs, ("str", "x9, [x15]"), ("str", "x10, [x29, #-0x10]!"),
                      ("bl", "#0x100")), **one)[0] == "return sub_0x100(...);"
    got = lift(frame(0x20, ("stur", "x0, [x29, #-8]"), ("sub", "x16, x29, #8"),
                      ("str", "x16, [x15]"), ("ldr", "x15, [x15]"), ("str", "x1, [x15]"),
                      load, *keep))
    assert lost(got), got
    # A post-index store through SP lands where SP was, 8 above where it is.
    assert lift(regs + [("str", "x9, [x15], #-8"), ("bl", "#0x100")], **one)[0] == (
        "return sub_0x100(...);")
    # Round a loop: LR after its call; a slot a store covers part of; the outgoing area
    # a trip stores to, through SP or FP over it; a slot SP overwrites under a reload.
    out = lift([("mov", "x6, #0"), "top", ("stur", "x30, [x2, #7]"), ("bl", "#0x100"),
                ("cbnz", "x4, @top"), ("stur", "x30, [x2, #15]")])
    # The latch says the name the call declares for what it left in LR, where it said a
    # bare x30 that read as the LR the function was entered with (#176).
    # (t2, after the call's result the `ret` reads, `var t0;`, #574)
    assert "var t2 = LR;" in out and out[-1] == "return t0;", out
    assert "var x30_unknown;" in out and "t2 = x30_unknown;" in out, out
    got = lift([("stur", "x0, [x29, #-8]"), "top", load, *keep,
                 ("sturb", "w1, [x29, #-5]"), ("cbnz", "x4, @top")])
    assert lost(got), got
    got = lift([("str", "x5, [x15]"), "top", ("ldr", "x3, [x15]"), *keep,
                 ("str", "x6, [x15]"), ("cbnz", "x4, @top")])
    assert lost(got), got
    got = lift(frame(0x10, ("str", "x5, [x15]"), "top", ("ldr", "x3, [x15]"), *keep,
                      ("stur", "x6, [x29, #-0x10]"), ("cbnz", "x4, @top")))
    assert lost(got), got
    # LR after a loop that calls is what the call left (#743).
    got = lift(loop(("bl", "#0x100")) + [("mov", "x6, x30"), ("stur", "x6, [x2, #7]")])
    assert got[-2] == "t1.field_0x8 = t2;" and "t2 = x30_unknown;" in got, got
    # The call's own number moves: it declares each clobbered register it left live
    # first (#176), so match the shape rather than the number.
    assert any(re.fullmatch(r"var t\d+ = sub_0x200\(\.\.\.\);", ln) for ln in lift(
        frame(0x10, *regs, ("str", "x9, [x15]"), "top", ("bl", "#0x200"),
              ("stur", "x10, [x29, #-0x10]"), ("cbnz", "x20, @top")), **one))
    assert lift(frame(0x10, ("mov", "x6, #5"), ("stur", "x6, [x29, #-8]"),
                      "top", ("cbz", "x9, @out"), ("bl", "#0x200"),
                      ("str", "x7, [x15, #8]"), ("ldur", "x6, [x29, #-8]"),
                      ("cbnz", "x4, @top"), ("ret", ""), "out",
                      ("stur", "x6, [x2, #7]")))[-2] == "t1.field_0x8 = t2;"   # (#743)
    # A slot that starts below a push and ends in it; and what a call takes off the stack
    # before a loop, which a call in the loop takes, as `_drop_outgoing` has it.
    got = lift(frame(0x10, ("stur", "x0, [x29, #-0x14]"), ("str", "x1, [x15]"),
                      ("ldur", "x3, [x29, #-0x14]"), *keep))
    assert lost(got), got
    assert any(re.fullmatch(r"var t\d+ = sub_0x200\(\.\.\.\);", ln) for ln in lift(
        regs + [("str", "x9, [x15]"), "top", ("bl", "#0x200"),
                ("cbnz", "x20, @top")], **one))
    # A block the entry does not reach, that loses SP, says nothing of one it does.
    # Not by index: the call in `saves` declares what it left in x2 ahead of the store
    # (#176). The slot still reads x0, which is what this case is about.
    assert any(_stores(ln, "x0") for ln in lift(
        frame(0x20, ("stur", "x0, [x29, #-8]"), "J", *saves, load, *keep,
              ("ret", ""), ("mov", "x15, x0"), ("b", "@J"))))

    # The frame an FFI call builds for C ends where it began: what its calls push
    # meets no slot. Where SP is not known at a push, the push may meet any.
    from jadart.cfg import build_cfg
    from jadart.expr import strip_boilerplate

    def meets(rows):
        ann = [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows + [("ret", "")])]
        stripped = strip_boilerplate(ann)
        blocks, entry = build_cfg(stripped, traps=())
        return _frame_meets(blocks, entry, {a[0]: a[1:3] for a, s in zip(ann, stripped)
                                            if s[1:3] != a[1:3]})
    ffi = [("stur", "x0, [x29, #-8]"), ("str", "x29, [x15, #-8]!"), ("mov", "x29, x15"),
           ("sub", "x15, x15, #0x10"), ("and", "x15, x15, #0xfffffffffffffff0"),
           ("str", "x1, [x15]"), ("blr", "x9"), ("mov", "x15, x29"),
           ("ldr", "x29, [x15], #8"), ("str", "x2, [x15]"), ("ldur", "x3, [x29, #-8]")]
    assert meets(frame(0x10, *ffi)) == frozenset()
    # The two pushes, and the store through FP the second one may have been under.
    assert meets(frame(0x10, *ffi[:2], ("mov", "x15, x0"), *ffi[5:])) == {
        0xc, 0x18, 0x28}


def test_a_frame_written_out_of_sight_or_read_back_extended_reads_as_it_is():
    # What the review of #162 left (#165). A frame register moved where the walk did not
    # see it, a store went through a frame address held in a register, and a load that
    # extends read the stored text as it was: each printed a slot the machine no longer
    # holds, or holds as another value.
    from jadart.expr import lift_function

    def lift(rows, **kw):
        # A string row is a label, and `@name` in the operands is its address.
        rows = rows + [("ret", "")]
        at, n = {}, 0
        for r in rows:
            if isinstance(r, str):
                at[r] = n * 4
            else:
                n += 1
        ann = []
        for r in (r for r in rows if not isinstance(r, str)):
            op = r[1]
            for name, a in at.items():
                op = op.replace("@" + name, "#%#x" % a)
            ann.append((len(ann) * 4, r[0], op, r[2] if len(r) > 2 else ""))
        return [ln.strip() for ln in lift_function(ann, **kw)]

    def frame(size, *rows):
        return [("stp", "x29, x30, [x15, #-0x10]!"), ("mov", "x29, x15"),
                ("sub", "x15, x15, #%#x" % size)] + list(rows)

    def loop(*inside):
        return [("mov", "x9, #3"), "top", *inside, ("sub", "x9, x9, #1"),
                ("cbnz", "x9, @top")]
    keep = [("stur", "x3, [x2, #7]")]
    spill, load = ("stur", "x0, [x29, #-8]"), ("ldur", "x3, [x29, #-8]")
    held = "x2.field_0x8 = x0;"

    def lost(got):
        return _reads_frame(got, "x2.field_0x8")

    def gone_at(text):
        """A slot the walk LOST, which now says the read it is instead of keeping the
        load's own register. The register read as the value the function came in with, so
        every one of these cases printed a wrong value rather than a lost one (#198). The
        address is the one the moved frame register points at where the load is."""
        return [f"var t0 = {text};", "x2.field_0x8 = t0;"]

    # 1. FP moved by a move strip_boilerplate blanks, by arithmetic, and by a load into
    # it; SP by a blanked `sub` or `add`, an `and`, and a load through itself.
    assert lift([spill, ("mov", "x29, x15"), load] + keep)[:2] == gone_at(
        "(FP - 8).field_0x0")
    assert lift(frame(0x20, spill, ("mov", "x29, x15"), load, *keep))[:2] == gone_at(
        "(FP - 40).field_0x0")
    # x29 here is the pointer the `ldr` just put in it, not the frame, so the read is off
    # that value as through any other register, and claims no slot (#307).
    assert lift(frame(0x20, spill, ("ldr", "x29, [x1]"), load, *keep))[:2] == [
        "x2.field_0x8 = (x1.field_0x1 - 8).field_0x1;", "return x0;"]
    # FP moved by an amount known reads its slots where they now are.
    assert lift(frame(0x20, spill, ("add", "x29, x29, #8"), load, *keep))[:2] == gone_at(
        "FP.field_0x0")
    assert lift(frame(0x20, spill, ("add", "x29, x29, #8"), ("ldur", "x3, [x29, #-0x10]"),
                      *keep))[0] == held
    push, top = ("str", "x0, [x15, #8]"), ("ldr", "x3, [x15, #8]")
    # Each of these three used to print `SP.field_0x9`, one text for three addresses,
    # which is what made the spelling name nothing. Anchored to the frame the function was
    # entered with, each says where it really is: the frame is 0x20, so SP sits at FP - 32
    # before the move, and a read 8 above SP follows SP. The alignment is the one that
    # cannot be said, because it leaves SP known only to within 15 bytes (#207).
    for move, want in ((("sub", "x15, x15, #8"), "(FP - 32).field_0x0"),
                       (("add", "x15, x15, #8"), "(FP - 16).field_0x0"),
                       (("and", "x15, x15, #0xfffffffffffffff0"), "SP.field_0x8")):
        assert lift(frame(0x20, push, move, top, *keep))[:2] == gone_at(want), move
    # A load INTO SP is a reload of its own, and what is read off it is no slot (#581).
    got = lift(frame(0x20, push, ("ldr", "x15, [x15]"), top, *keep))
    assert got[:4] == ["var t0 = (FP - 32).field_0x0;", "x15 = t0;",
                       "var t1 = x15.field_0x9;", "x2.field_0x8 = t1;"], got
    # The pushed slot's own address, which SP - 8 plus 0x10 comes back to (#207). The
    # walk moves the slot with SP, and the reload reads what was pushed, as the stores
    # filed under the key it had before say it may (#488).
    assert lift(frame(0x20, push, ("sub", "x15, x15, #8"), ("ldr", "x3, [x15, #0x10]"),
                      *keep))[0] == held
    # An FFI call's frame and a leaf call's put FP back where it was: a slot kept from
    # before reads the same after, an access through the moved FP is to where it points,
    # and a store through it changes the slot it lands in.
    ffi = [("str", "x29, [x15, #-8]!"), ("mov", "x29, x15"),
           ("and", "x15, x15, #0xfffffffffffffff0")]
    out = [("blr", "x9"), ("mov", "x15, x29"), ("ldr", "x29, [x15], #8")]
    leaf = [("stp", "x29, x30, [x15, #-0x10]!"), ("mov", "x29, x15"),
            ("and", "x15, x15, #0xfffffffffffffff0")]
    back = [("blr", "x10"), ("mov", "x15, x29"), ("ldp", "x29, x30, [x15], #0x10")]
    field = [("ldur", "x0, [x1, #7]"), spill]
    for enter, leave, up in ((ffi, out, 0x20), (leaf, back, 0x28)):
        got = lift(frame(0x20, *field, *enter, *leave, load, *keep))
        # Not by index: the FFI epilogue's `ldr x29, [x15], #8` is a declined reload of
        # its own and is named, which the leaf one's `ldp` is not because neither
        # register it loads is read again.
        # The store's base is the name the call declares for x2, which it clobbers like
        # any other volatile register (#176); the slot read is what this case is about.
        assert got[0] == "var t0 = x1.field_0x8;", got
        assert "x2_unknown.field_0x8 = t0;" in got, got
        got = lift(frame(0x20, spill, *enter, ("ldur", "x3, [x29, #%#x]" % up), *keep,
                         *leave))
        assert got[0] == held, got                        # FP-8 through the moved FP
        got = lift(frame(0x20, spill, *enter, ("stur", "x5, [x29, #%#x]" % up), *leave,
                         load, *keep))
        assert _stores(got[-2], "x5"), got
    # A cell the push starts an FFI call's frame with and a leaf call's store into its
    # own frame use at different times, and cost no slot (`__constructor`).
    got = lift(frame(0x20, *field, *ffi, *out, *leaf, ("str", "x10, [x29, #8]"), *back,
                     load, *keep))
    assert _stores(got[-2], "t0"), got                 # and this
    # Where paths meet with FP in different places, the slots go.
    got = lift(frame(0x20, spill, ("cbz", "x4, @J"), *ffi[:2], "J", load, *keep))
    assert lost(got), got
    # A loop whose trip moves FP, or SP, where the walk does not see it starts with
    # neither's slots: on the second trip they are somewhere else.
    for rows in (frame(0x20, spill, *loop(load, *keep, ("mov", "x29, x15"))),
                 frame(0x20, push, *loop(top, *keep, ("sub", "x15, x15, #8")))):
        got = lift(rows)
        assert lost(got), got

    # 2. A store through a register that may hold a frame address: off FP or SP, through
    # a copy of one, and from one arm of a join, raw stores among them. Not one through
    # a register written since by a load or a call, which gives it a value of its own.
    sub = ("sub", "x16, x29, #8")
    got = lift(frame(0x20, spill, sub, ("str", "x1, [x16]"), load, *keep))
    assert lost(got), got
    got = lift(frame(0x20, push, ("add", "x16, x15, #8"), ("str", "x1, [x16]"), top,
                     *keep))
    assert lost(got), got
    got = lift(frame(0x20, spill, ("mov", "x17, x29"), ("mov", "x16, x17"),
                     ("stur", "x1, [x16, #-8]"), load, *keep))
    assert lost(got), got
    got = lift(frame(0x20, spill, ("cbz", "x4, @L"), sub, "L", ("str", "x1, [x16]"),
                     load, *keep))
    assert lost(got), got
    got = lift(frame(0x20, spill, sub, ("stlr", "x4, [x16]"), load, *keep))
    assert lost(got), got
    assert lift(frame(0x20, spill, sub, ("ldur", "x16, [x1, #7]"), ("str", "x4, [x16]"),
                      load, *keep))[1] == held            # guard: passes on main
    # Not by index: the call declares what it left in x9 and in x2, so the raw store and
    # the slot read both move down the body (#176). The slot still reads x0.
    assert _stores(lift(frame(0x20, spill, ("sub", "x9, x29, #8"), ("bl", "#0x400"),
                              ("str", "x4, [x9]"), load, *keep))[-2], "x0")  # and this
    got = lift(frame(0x20, spill, ("sub", "x19, x29, #8"), ("bl", "#0x400"),
                     ("str", "x4, [x19]"), load, *keep))
    assert lost(got), got
    # In a loop, the slot it may write, and the outgoing area, go at the top.
    for rows in (frame(0x20, spill, sub, *loop(load, *keep, ("str", "x9, [x16]"))),
                 frame(0x20, push, ("add", "x16, x15, #8"),
                       *loop(top, *keep, ("str", "x9, [x16]")))):
        got = lift(rows)
        assert lost(got), got

    # 3. A load that extends reads the slot as `sxtw` and `uxth` print it, and one into
    # the other register file reads none: it is `fmov`'s reinterpretation.
    for st, ld, want in (("stur w0", "ldursw x3", "x0 << 32 >> 32"),
                         ("sturh w0", "ldursh x3", "x0 << 48 >> 48"),
                         # Into a w register the extension stops at 32 bits (#374).
                         ("sturb w0", "ldursb w3", "(x0 << 56 >> 56).toUnsigned(32)"),
                         ("sturh w0", "ldurh w3", "x0 & 0xffff"),
                         ("sturb w0", "ldurb w3", "x0 & 0xff"),
                         ("stur w0", "ldur w3", "x0.toUnsigned(32)")):   # (#498)
        got = lift([(st.split()[0], st.split()[1] + ", [x29, #-8]"),
                    (ld.split()[0], ld.split()[1] + ", [x29, #-8]")] + keep)
        assert got[0] == "x2.field_0x8 = %s;" % want, (st, ld, got)
    assert lift([("stp", "w0, w1, [x29, #-8]"), ("ldpsw", "x3, x4, [x29, #-8]"),
                 ("stur", "x4, [x2, #7]")])[0] == "x2.field_0x8 = x1 << 32 >> 32;"
    assert lift([("and", "x0, x1, #0xff"), ("sturb", "w0, [x29, #-8]"),
                 ("ldurb", "w3, [x29, #-8]")] + keep)[0] == (
        "x2.field_0x8 = x1 & 255;")                       # it fits: passes on main
    # A reinterpretation reads no slot, so it names the read: `d3` read as the double the
    # function came in with, and the name reads as the bits that are there (#198).
    assert lift([spill, ("ldur", "d3, [x29, #-8]"), ("fadd", "d4, d3, d3"),
                 ("stur", "d4, [x2, #7]")])[:2] == [
        "var t0 = (FP - 8).field_0x0;", "x2.field_0x8 = t0 + t0;"]
    got = lift([("fadd", "d0, d1, d2"), ("stur", "d0, [x29, #-8]"), load] + keep)
    assert lost(got), got
    assert lift([("fadd", "d0, d1, d2"), ("stur", "d0, [x29, #-8]"),
                 ("ldur", "d3, [x29, #-8]"), ("stur", "d3, [x2, #7]")])[0] == (
        "x2.field_0x8 = d1 + d2;")                        # guard: passes on main


def test_strip_boilerplate_drops_the_fp_lr_pair_only_off_the_frame():
    """The frame chain is an `stp`/`ldp` of FP and LR off SP: the prologue's push and
    the epilogue's pop, `ldp x29, x30, [x15], #0x10`, the only base either fixture or
    FluffyChat uses for one. Off another base the pair loads FP and LR from an object
    or stores them to one, and `strip_boilerplate` made it a nop whatever the base was,
    which hid that write (#294)."""
    from jadart.expr import lift_function, strip_boilerplate

    def strip(mn, op):
        return strip_boilerplate([(0x1000, mn, op, ""), (0x1004, "ret", "", "")],
                                 set())[0][1]
    assert strip("ldp", "x29, x30, [x0, #0x10]") == "ldp"
    assert strip("stp", "x29, x30, [x0, #0x10]") == "stp"
    assert strip("ldp", "x29, x30, [x29]") == "ldp"
    for mn, op in (("ldp", "x29, x30, [x15], #0x10"), ("stp", "x29, x30, [x15, #-0x10]!"),
                   ("ldp", "x29, x30, [sp], #0x10"), ("stp", "x29, x30, [sp, #-0x10]!")):
        assert strip(mn, op) == "nop", (mn, op)

    def lift(rows):
        return [ln.strip() for ln in lift_function(
            [(0x1000 + i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)])]
    assert lift([("ldp", "x29, x30, [x0, #0x10]"), ("mov", "x0, x30"), ("ret", "")]) == [
        "return x0.field_0x19;"]
    assert lift([("stp", "x29, x30, [x0, #0x10]"), ("ret", "")]) == [
        "x0.field_0x11 = FP;", "x0.field_0x19 = LR;", "return x0;"]


def test_a_read_through_x29_past_a_write_that_is_not_the_frame_reads_its_value():
    """Tier 3 read an access off x29 as a frame slot by the register's role, even past a
    row that put something else there, so `ldr x29, [x0, #8]; ldur x0, [x29, #-8]`
    printed `(FP - 8).field_0x1`, a stack slot the machine does not touch, and a store
    through it printed nothing (#307). Past such a write x29 reads as x9 does in the
    same rows; the frame chain, its push, its pop and an FFI frame's restore, keeps the
    frame as it printed."""
    import re
    from jadart.expr import lift_function

    def lift(rows):
        return [ln.strip() for ln in lift_function(
            [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)])]

    def through(reg, rows):
        return lift([(mn, op.replace("@", reg)) for mn, op in rows])
    for rows, want in (
            ([("ldr", "@, [x0, #8]"), ("ldur", "x0, [@, #-8]"), ("ret", "")],
             ["return (x0.field_0x9 - 8).field_0x1;"]),
            ([("mov", "@, x1"), ("ldr", "x0, [@, #0x10]"), ("ret", "")],
             ["return x1.field_0x11;"]),
            ([("ldr", "@, [x0, #8]"), ("stur", "x1, [@, #-8]"), ("ret", "")],
             ["(x0.field_0x9 - 8).field_0x1 = x1;", "return x0;"])):
        assert through("x29", rows) == want, rows
        assert [re.sub(r"\bx9\b", "x29", ln) for ln in through("x9", rows)] == want, rows
    # Moved by an immediate it is still the value the write put there, not the frame.
    for mn in ("add", "sub"):
        rows = [("ldr", "@, [x0, #8]"), (mn, "@, @, #8"), ("ldur", "x0, [@, #-8]"),
                ("ret", "")]
        sign = "+" if mn == "add" else "-"
        want = [f"return (x0.field_0x9 {sign} 8 - 8).field_0x1;"]
        assert through("x29", rows) == want, rows
        assert [re.sub(r"\bx9\b", "x29", ln) for ln in through("x9", rows)] == want, rows
    # The issue's pair, which strip_boilerplate no longer drops off x0 (#294).
    assert lift([("ldp", "x29, x30, [x0, #0x10]"), ("ldur", "x0, [x29, #-8]"),
                 ("ret", "")]) == ["return (x0.field_0x11 - 8).field_0x1;"]
    # Two write-backs through it are its own, not FP's moves for `_frame_plan`.
    assert lift([("mov", "x29, x9"), ("ldr", "x2, [x29, #8]!"), ("ldr", "x3, [x29, #8]!"),
                 ("add", "x0, x29, #8"), ("ret", "")])[-1] == "return x29 + 8;"
    # Where only one way in wrote it, the join has a name, and no slot is claimed.
    assert lift([("cbz", "x2, #0xc"), ("ldr", "x29, [x0, #8]"), ("nop", ""),
                 ("ldur", "x0, [x29, #-8]"), ("ret", "")]) == [
        "var t0 = x29;", "if (x2 != 0) {", "t0 = x0.field_0x9;", "}",
        "return (t0 - 8).field_0x1;"]
    # The frame chain prints as it did: the push and the pop, and an FFI frame's, whose
    # pop off SP comes right after `mov x15, x29`. Without that move a pop off SP puts
    # what was pushed in x29, and is the value it reads as.
    assert lift([("stp", "x29, x30, [x15, #-0x10]!"), ("mov", "x29, x15"),
                 ("ldur", "x0, [x29, #0x10]"), ("mov", "x15, x29"),
                 ("ldp", "x29, x30, [x15], #0x10"), ("ret", "")]) == [
        "var t0 = FP.field_0x10;", "return t0;"]
    assert lift([("str", "x29, [x15, #-8]!"), ("mov", "x29, x15"), ("mov", "x15, x29"),
                 ("ldr", "x29, [x15], #8"), ("ldur", "x0, [x29, #-8]"), ("ret", "")]) == [
        "var t1 = (FP - 8).field_0x0;", "return t1;"]
    assert lift([("str", "x0, [x15, #-8]!"), ("ldr", "x29, [x15], #8"),
                 ("ldur", "x0, [x29, #-8]"), ("ret", "")]) == [
        "return (x0 - 8).field_0x1;"]


def test_x29_and_x30_read_as_their_role_again_where_the_frame_chain_gives_it_back():
    """`ldr x29, [x0, #8]; mov x29, x15; mov x0, x29` printed `return x0.field_0x9;`: the
    move is the frame chain, which strip_boilerplate blanks, so the role came back (#307)
    and no row wrote x29 in the lifted state, which kept the loaded value. The machine
    returns SP. A frame-chain row that gives the role back puts x29 back as FP: as a
    value, as a base, and at a join one way into which lost it; and x30 the same where
    the epilogue's pair pop puts the return address back (#331)."""
    from jadart.expr import lift_function

    def lift(rows):
        return [ln.strip() for ln in lift_function(
            [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)])]
    lose = ("ldr", "x29, [x0, #8]")
    for back in ([("mov", "x29, x15")], [("add", "x29, x15, #0")],
                 [("ldp", "x29, x30, [x15], #0x10")]):
        want = lift([*back, ("mov", "x0, x29"), ("ret", "")])
        assert lift([lose, *back, ("mov", "x0, x29"), ("ret", "")]) == want, back
        want = lift([*back, ("ldur", "x0, [x29, #-8]"), ("ret", "")])
        assert lift([lose, *back, ("ldur", "x0, [x29, #-8]"), ("ret", "")]) == want, back
    assert lift([lose, ("mov", "x29, x15"), ("mov", "x0, x29"), ("ret", "")]) == [
        "return FP;"]
    # The pop of an FFI frame gives it back too, but `mov x15, x29` took SP from what was
    # loaded, so the word popped is off that and not off SP (#581).
    pop = [lose, ("mov", "x15, x29"), ("ldr", "x29, [x15], #8")]
    popped = ["x15 = x0.field_0x9;", "var t0 = x15.field_0x1;", "x15 += 8;"]
    assert lift([*pop, ("mov", "x0, x29"), ("ret", "")]) == popped + ["return t0;"]
    assert lift([*pop, ("ldur", "x0, [x29, #-8]"), ("ret", "")]) == popped + [
        "var t1 = (FP - 8).field_0x0;", "return t1;"]
    # A move that is not the chain keeps the value, as #307 prints it.
    assert lift([lose, ("mov", "x29, x1"), ("mov", "x0, x29"), ("ret", "")]) == [
        "return x1;"]
    # At a join: the way that lost it and got it back, and the one that never lost it.
    assert lift([("cbz", "x2, #0x10"), lose, ("nop", ""), ("mov", "x29, x15"),
                 ("mov", "x0, x29"), ("ret", "")]) == ["return FP;"]
    # And the way that lost it and the one that did not meet under a name (#409).
    assert lift([("cbz", "x2, #0x8"), lose, ("mov", "x0, x29"), ("ret", "")]) == [
        "var t0 = x29;", "if (x2 != 0) {", "t0 = x0.field_0x9;", "}", "return t0;"]
    # LR: the pair's pop puts the return address back.
    assert lift([("ldr", "x30, [x0, #8]"), ("ldp", "x29, x30, [x15], #0x10"),
                 ("mov", "x0, x30"), ("ret", "")]) == ["return LR;"]
    assert lift([("ldr", "x30, [x0, #8]"), ("mov", "x0, x30"), ("ret", "")]) == [
        "return x0.field_0x9;"]


def test_a_pop_of_fp_that_is_not_the_epilogue_leaves_fp_unknown():
    """`Assembler::LeaveFrame` is `mov SP, FP` and then the pair's pop, which puts the
    caller's frame pointer back in FP. A pop of the pair with no such move in front of
    it takes a word some row pushed, and strip_boilerplate blanks it by its shape all
    the same, so a read of x29 past it printed `return FP;`, the frame pointer the
    function came in with, where the CPU returns the popped word. It now reads as the
    register, which nothing printed set, and nothing through it is a frame slot. The
    epilogue's own pop reads as before (#581)."""
    from jadart.expr import lift_function

    def lift(rows):
        return [ln.strip() for ln in lift_function(
            [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)])]
    pop = [("mov", "x10, x30"), ("ldp", "x29, x30, [x15], #0x10"), ("mov", "x30, x10")]
    got = lift(pop + [("mov", "x0, x29"), ("ret", "")])
    assert got == ["return x29;"], got
    got = lift(pop + [("ldur", "x0, [x29, #-8]"), ("ret", "")])
    assert got and not any("FP" in ln for ln in got), got
    got = lift(pop + [("stur", "x1, [x29, #-8]"), ("ret", "")])
    assert any("x29" in ln and ln.endswith("= x1;") for ln in got), got
    assert not any("FP" in ln for ln in got), got
    # On one way in only: what FP holds past the join is not known either.
    join = [("cbz", "x1, #0x10")] + pop + [("mov", "x0, x29"), ("ret", "")]
    assert lift(join) == ["return x29;"], lift(join)
    # The epilogue's pop reads as before, and so does a frame made after the other pop.
    end = [("mov", "x15, x29")] + pop[1:]
    assert lift(pop[:1] + end + [("mov", "x0, x29"), ("ret", "")]) == ["return FP;"]
    frame = [("stp", "x29, x30, [x15, #-0x10]!"), ("mov", "x29, x15")]
    got = lift(pop + frame + [("ldur", "x1, [x29, #-8]")] + end
               + [("mov", "x0, x1"), ("ret", "")])
    assert any("(FP - 8)" in ln for ln in got) and not any("x29" in ln for ln in got), got


def test_a_store_through_a_pointer_read_out_of_the_thread_or_the_frame_names_elements():
    """A store INTO the thread or the frame writes no word of the heap, so it names
    no element read. A store through a pointer LOADED from one writes the object the
    pointer holds, which may be any: `add x16, x13, x8, lsl #3; ldur x5, [x16, #0x17];
    ldr x9, [x26, #0x40]; stur x1, [x9, #0x17]; mov x0, x5` printed
    `THR.field_0x40.field_0x18 = x1;` and then `return x13[x8];`, the word the store
    wrote wherever the thread's field holds x13 and x8 is 0. The base's spelling
    starting at THR or at a frame address said the first and was taken for the
    second (#375)."""
    lift = _lift_329
    read = (("add", "x16, x13, x8, lsl #3"), ("ldur", "x5, [x16, #0x17]"))
    ret = ("mov", "x0, x5")
    assert lift(*read, ("ldr", "x9, [x26, #0x40]"), ("stur", "x1, [x9, #0x17]"),
                ret) == ["var t0 = x13[x8];", "THR.field_0x40.field_0x18 = x1;",
                         "return t0;"]
    assert lift(*read, ("ldr", "x9, [x26, #0x40]"), ("ldur", "x9, [x9, #7]"),
                ("stur", "x1, [x9, #0x17]"), ret) == [
        "var t0 = x13[x8];", "THR.field_0x40.field_0x8.field_0x18 = x1;", "return t0;"]
    assert lift(*read, ("sub", "x10, x29, #0x20"), ("ldr", "x9, [x10]"),
                ("stur", "x1, [x9, #0x17]"), ret) == [
        "var t0 = x13[x8];", "(FP - 32).field_0x0.field_0x18 = x1;", "return t0;"]
    # Into the thread, the frame and the object pool, which are no object's words.
    assert lift(*read, ("str", "x1, [x26, #0x40]"), ret) == [
        "THR.field_0x40 = x1;", "return x13[x8];"]
    assert lift(*read, ("sub", "x10, x29, #0x20"), ("str", "x1, [x10, #0x18]"),
                ret) == ["(FP - 32).field_0x18 = x1;", "return x13[x8];"]
    assert lift(*read, ("str", "x1, [x27, #0x40]"), ret) == [
        "pool_0x40 = x1;", "return x13[x8];"]


def _slots_375(shape, n):
    """About `n` rows that keep many reads in frame slots under many stores: "fields",
    header reads and then element stores; "elems", element reads at two data offsets
    and then field stores that end between them; "chains", reads four fields deep
    and then element stores."""
    rows = [("sub", "x15, x15, #0x8000")]
    if shape == "fields":
        for j in range(n // 5):
            rows += [("ldur", f"x2, [x{9 + j % 4}, #{7 + 8 * (j % 2)}]"),
                     ("str", f"x2, [x15, #{8 * (j % 4000)}]")]
    elif shape == "elems":
        for j in range(64):
            rows += [("add", "x8, x8, #1"), ("add", "x17, x11, x8, lsl #3"),
                     ("ldur", "x3, [x17, #0xf]")]
        for j in range((n - 200) // 6):
            rows += [("add", "x8, x8, #1"), ("add", "x16, x13, x8, lsl #3"),
                     ("ldur", "x2, [x16, #0x17]"),
                     ("str", f"x2, [x15, #{8 * (j % 4000)}]")]
        return rows + [("stur", "x1, [x12, #0xf]")] * (n - len(rows)) + [("ret", "")]
    else:
        for j in range(n // 8):
            rows += [("ldur", f"x2, [x{9 + j % 4}, #7]"), ("ldur", "x2, [x2, #7]"),
                     ("ldur", "x2, [x2, #0xf]"), ("ldur", "x2, [x2, #7]"),
                     ("str", f"x2, [x15, #{8 * (j % 4000)}]")]
    while len(rows) < n:
        rows += [("add", "x16, x13, x8, lsl #3"), ("stur", "x1, [x16, #0x17]")]
    return rows + [("ret", "")]


def test_reads_kept_in_slots_under_many_stores_cost_the_same_per_row():
    """Every store asked every slot of the frame whether it reads what the store
    writes, and #375 gave it two more things to ask: element reads kept in slots
    under field stores took 7.7 s at 4,000 rows where they had taken 1.6 (0.11
    now), and field reads under element stores 0.62 s where 0.23 (0.11 now). A
    store past the first few (`_PIN_WALK`) now keeps the texts it does not write,
    under everything the answer is made of, and the next store that asks the same
    asks only about the texts it has not seen; an element is looked for among the
    reads made since the text was last asked (`_elem_below`). Counted, not timed:
    the Python calls to lift each shape, per row, at about 1,000 rows and at about
    2,000. On main the larger takes 1.47, 1.54 and 1.27 times the calls per row of
    the smaller, and here 1.00, 1.02 and 1.00."""
    from jadart import expr
    calls = [0]

    def count(frame, event, arg):
        if event == "call":
            calls[0] += 1

    def per_row(shape, n):
        rows = [(i * 4, mn, op, "") for i, (mn, op) in
                enumerate(_slots_375(shape, n))]
        expr.lift_function(rows)                # the memos, filled
        calls[0] = 0
        was = sys.getprofile()
        sys.setprofile(count)
        try:
            expr.lift_function(rows)
        finally:
            sys.setprofile(was)
        return calls[0] / len(rows)

    for shape in ("fields", "elems", "chains"):
        small, large = per_row(shape, 1000), per_row(shape, 2000)
        assert large <= small * 1.1, (shape, small, large)


_PRO_340 = [("stp", "x29, x30, [x15, #-0x10]!"), ("mov", "x29, x15"),
            ("sub", "x15, x15, #0x40")]
_EPI_340 = [("mov", "x15, x29"), ("ldp", "x29, x30, [x15], #0x10")]
_FFI_IN_340 = [("str", "x29, [x15, #-8]!"), ("mov", "x29, x15")]
_FFI_OUT_340 = [("mov", "x15, x29"), ("ldr", "x29, [x15], #8")]


def test_an_address_off_sp_follows_sp_past_a_move():
    # `add x0, x15, #0x238; sub x15, x15, #0x20; ret` printed `return SP + 0x238;` and
    # the machine returns SP as it is at that line plus 0x258. `SP` is SP at the line it
    # is printed on, so a value that is SP plus a constant by its own record takes the
    # move into the constant, at every row that moves SP by an amount it states (#340).
    hold = ("add", "x0, x15, #0x238")
    for move, want in ((("sub", "x15, x15, #0x20"), "SP + 0x258"),
                       (("add", "x15, x15, #0x20"), "SP + 0x218"),
                       (("str", "x2, [x15, #-8]!"), "SP + 0x240"),
                       (("str", "w2, [x15, #-8]!"), "SP + 0x240"),
                       (("str", "x2, [x15], #-8"), "SP + 0x240"),
                       (("ldr", "x2, [x15], #8"), "SP + 0x230"),
                       (("ldr", "x2, [x15, #8]!"), "SP + 0x230"),
                       (("ldrb", "w2, [x15], #1"), "SP + 0x237"),
                       (("stp", "x2, x3, [x15, #-0x10]!"), "SP + 0x248"),
                       (("stp", "w2, w3, [x15, #-0x10]!"), "SP + 0x248"),
                       (("ldp", "x2, x3, [x15], #0x10"), "SP + 0x228"),
                       (("ldp", "w2, w3, [x15], #0x10"), "SP + 0x228"),
                       (("ldpsw", "x2, x3, [x15], #8"), "SP + 0x230")):
        assert _lift_340([hold, move]) == [f"return {want};"], move
    assert _lift_340([hold, ("push", "x1, x2")]) == ["push x1, x2", "return SP + 0x248;"]
    # Moves that cancel leave the text it had, and the constant goes through zero.
    assert _lift_340([hold, ("sub", "x15, x15, #0x20"), ("str", "x2, [x15, #-8]!"),
                      ("ldr", "x3, [x15], #8"),
                      ("add", "x15, x15, #0x20")]) == ["return SP + 0x238;"]
    assert _lift_340([("add", "x0, x15, #0x20"),
                      ("add", "x15, x15, #0x20")]) == ["return SP;"]
    assert _lift_340([("add", "x0, x15, #8"),
                      ("add", "x15, x15, #0x20")]) == ["return SP - 24;"]
    assert _lift_340([("sub", "x0, x15, #0x18"),
                      ("sub", "x15, x15, #0x20")]) == ["return SP + 8;"]
    # SP itself is the sum with no constant, and a sum built on after the move is one.
    assert _lift_340([("mov", "x0, x15"),
                      ("sub", "x15, x15, #0x20")]) == ["return SP + 32;"]
    assert _lift_340([("add", "x1, x15, #0x238"), ("sub", "x15, x15, #0x20"),
                      ("add", "x0, x1, #8")]) == ["return SP + 0x260;"]
    assert _lift_340([("add", "x1, x15, #0x238"), ("mov", "x0, x1"),
                      ("sub", "x15, x15, #0x20"),
                      ("sub", "x0, x0, x1")]) == ["return SP + 0x258 - (SP + 0x258);"]
    # Every reader: a load and a store through it, a compare, a call's argument.
    move = ("sub", "x15, x15, #0x20")
    assert _lift_340([("add", "x1, x15, #0x238"), move,
                      ("ldr", "x0, [x1]")]) == ["return (SP + 0x258).field_0x0;"]
    assert _lift_340([("add", "x17, x15, #0x238"), ("str", "x2, [x15, #-8]!"),
                      ("str", "x1, [x17]")]) == ["(SP + 0x240).field_0x0 = x1;",
                                                 "return x0;"]
    assert _lift_340([("add", "x1, x15, #0x238"), move, ("cmp", "x1, x3"),
                      ("b.lt", "#0x18"), ("mov", "x0, #1"), ("ret", ""),
                      ("mov", "x0, #2")])[0] == "if ((SP + 0x258) >= x3) {"
    # Without a move nothing changes: the guard, which passes before the fix too.
    assert _lift_340([hold]) == ["return SP + 0x238;"]
    assert _lift_340([("add", "x1, x15, #0x238"),
                      ("ldr", "x0, [x1]")]) == ["return (SP + 0x238).field_0x0;"]


def test_a_value_naming_sp_is_named_before_a_move_it_cannot_follow():
    # Where the value is not SP plus a constant, or the row does not say how far SP
    # moves, no rewrite of the text is right after the move. It is given a name while
    # the text still is, on the line before, and read by that name after (#340).
    move = ("sub", "x15, x15, #0x20")

    def named(text):
        return [f"var t0 = {text};", "return t0;"]
    # Not a constant off SP: an index, a 32-bit sum, a conditional, a read through it.
    assert _lift_340([("add", "x1, x15, x2, lsl #3"), move,
                      ("mov", "x0, x1")]) == named("SP + (x2 << 3)")
    assert _lift_340([("add", "w0, w15, #0x238"),
                      move]) == named("(SP + 0x238).toUnsigned(32)")
    assert _lift_340([("add", "x1, x15, #0x238"), ("cmp", "x2, #0"),
                      ("csel", "x0, x1, x3, eq"),
                      move]) == named("x2 == 0 ? SP + 0x238 : x3")
    assert _lift_340([("add", "x1, x15, x2, lsl #3"), move, ("ldr", "x0, [x1]")]) == [
        "var t0 = SP + (x2 << 3);", "return t0.field_0x1;"]
    assert _lift_340([("mov", "x2, x29"), ("sub", "x2, x2, x15"),
                      ("str", "x3, [x15, #-8]!"), ("mov", "x0, x2")]) == named("FP - SP")
    # SP moved by an amount the row does not state.
    hold = ("add", "x0, x15, #0x238")
    for lost in (("and", "x15, x15, #0xfffffffffffffff0"), ("sub", "x15, x15, x3"),
                 ("mov", "x15, x3"), ("mov", "x15, x29")):
        assert _lift_340([hold, lost]) == named("SP + 0x238"), lost
    # The row that moves SP reads the value itself: a push of an address off SP, whose
    # own line is neither before the move nor after it.
    assert _lift_340([("add", "x1, x15, #0x10"), ("str", "x1, [x15, #-8]!"),
                      ("ldr", "x0, [x15], #8")]) == named("SP + 16")
    assert _lift_340([("add", "x1, x15, #0x10"), ("add", "x2, x15, #0x20"),
                      ("stp", "x1, x2, [x15, #-0x10]!"), ("sub", "x0, x2, x1")]) == [
        "var t0 = SP + 16;", "var t1 = SP + 32;", "return t1 - t0;"]
    assert _lift_340([("add", "x1, x15, #0x238"), ("str", "x1, [x15, #-8]!"),
                      ("bl", "#0x1000"), ("add", "x15, x15, #8")]) == [
        "var t0 = SP + 0x238;", "return sub_0x1000(t0);"]
    # A slot holds a name and never the text, so a reload past the move is the name.
    assert _lift_340([("add", "x1, x15, #0x238"), ("stur", "x1, [x29, #-0x10]"), move,
                      ("ldur", "x0, [x29, #-0x10]")]) == named("SP + 0x238")
    # A read through the address is the bytes there when it was read.
    assert _lift_340([("add", "x17, x15, #0x238"), ("ldr", "x5, [x17]"),
                      ("str", "x2, [x15, #-8]!"), ("str", "x1, [x15, #0x240]"),
                      ("mov", "x0, x5")]) == named("(SP + 0x238).field_0x0")
    # The rows strip_boilerplate blanks move SP as much as the ones it leaves.
    assert _lift_340(_PRO_340 + [("add", "x0, x15, #8"), move]
                     + _EPI_340) == named("SP + 40")
    assert _lift_340([("add", "x0, x15, #8")] + _PRO_340 + _EPI_340) == named("SP + 88")
    # A row printed raw that writes x15 leaves the bare register, the lifter knowing
    # nothing of what it holds. A value spelled with that is named before the next move
    # the same way, in a register or in a slot.
    lost = ("mrs", "x15, nzcv")
    for rows in ([("add", "x0, x15, #8"), move],
                 [("add", "x0, x15, #8"), ("and", "x15, x15, #0xfffffffffffffff0")],
                 [("add", "x1, x15, #8"), ("stur", "x1, [x29, #-8]"), move,
                  ("ldur", "x0, [x29, #-8]")]):
        assert _lift_340([lost] + rows) == ["mrs x15, nzcv"] + named("x15 + 8"), rows
    # A push off it is a line of its own, as no row says where it goes (#581).
    assert _lift_340([lost, ("add", "x0, x15, #8"), ("str", "x2, [x15, #-8]!")]) == [
        "mrs x15, nzcv", "var t0 = x15 + 8;", "(x15 - 8).field_0x1 = x2;", "x15 -= 8;",
        "return t0;"]
    # ...and x15 stays the bare register after the row, as it was before #340.
    assert _lift_340([lost, ("add", "x0, x15, #8")]) == ["mrs x15, nzcv",
                                                         "return x15 + 8;"]
    # A value nothing reads again is not named: the guard.
    assert _lift_340([("add", "x1, x15, #8"), ("and", "x15, x15, #0xfffffffffffffff0"),
                      ("mov", "x0, x3")]) == ["return x3;"]
    assert _lift_340([("mov", "x2, x29"), ("sub", "x2, x2, x15"),
                      ("mov", "x0, x2")]) == ["return FP - SP;"]


def test_a_value_naming_fp_is_right_past_a_move_of_fp():
    # `FP` is the frame pointer of the frame in force at the line: where x29 was when
    # that frame began. Inside a frame a move of x29 by an amount the frame analysis
    # follows, an FFI call's own frame, goes into the offset, as it does for an access.
    # A move it does not follow begins another frame, and a value naming FP is named
    # before it (#340).
    def named(text):
        return [f"var t0 = {text};", "return t0;"]
    hold = ("add", "x0, x29, #8")
    for move in (("mov", "x29, x15"), ("sub", "x29, x29, #0x20"),
                 ("ldr", "x29, [x15], #8")):
        assert _lift_340([hold, move]) == named("FP + 8"), move
    assert _lift_340([("mov", "x0, x29"), ("mov", "x29, x15")]) == named("FP")
    assert _lift_340([hold] + _PRO_340 + _EPI_340) == named("FP + 8")
    assert _lift_340([("add", "x1, x29, #8"), ("mov", "x29, x15"), ("add", "x2, x29, #8"),
                      ("sub", "x0, x2, x1")]) == ["var t0 = FP + 8;",
                                                  "return FP + 8 - t0;"]
    # Inside the frame the prologue began, an FFI call's frame is 72 bytes down: the
    # push of x29 under the 0x40 of locals. `add x0, x29, #8` there is FP - 64, and a
    # load through x29 there has printed `(FP - 64).field_0x1` since #165.
    inner = _PRO_340 + _FFI_IN_340
    assert _lift_340(inner + [("add", "x0, x29, #8")] + _FFI_OUT_340) == [
        "return FP - 64;"]
    assert _lift_340(inner + [("mov", "x0, x29")] + _FFI_OUT_340) == ["return FP - 72;"]
    assert _lift_340(inner + [("ldr", "x0, [x29, #8]")] + _FFI_OUT_340) == [
        "var t0 = (FP - 64).field_0x0;", "return t0;"]
    assert _lift_340(_PRO_340 + [("add", "x0, x29, #8")] + _FFI_IN_340
                     + _FFI_OUT_340) == ["return FP + 8;"]
    assert _lift_340(_PRO_340 + [("add", "x1, x29, #8"), ("sub", "x29, x29, #0x20"),
                                 ("add", "x0, x29, #8"), ("sub", "x0, x0, x1"),
                                 ("add", "x29, x29, #0x20")]) == [
        "return FP - 24 - (FP + 8);"]
    # Two frames one after the other: FP in the second is not FP in the first.
    assert _lift_340(_FFI_IN_340 + [("add", "x16, x29, x4, lsl #3")] + _FFI_OUT_340
                     + [("mov", "x29, x15"), ("add", "x11, x29, x4, lsl #3"),
                        ("sub", "x0, x11, x16")]) == [
        "var t0 = FP + (x4 << 3);", "return FP + (x4 << 3) - t0;"]
    # Spelled with the bare register, past a row printed raw that wrote x29.
    for move in (("mov", "x29, x15"), ("sub", "x29, x29, #0x20"),
                 ("ldr", "x29, [x15], #8")):
        assert _lift_340([("mrs", "x29, nzcv"), hold, move]) == [
            "mrs x29, nzcv"] + named("x29 + 8"), move
    # No move: the guard.
    assert _lift_340([hold]) == ["return FP + 8;"]


def test_a_store_through_a_held_frame_address_agrees_with_the_reads_beside_it():
    # The store's text and the read's are of one SP, the one at their own line, so a
    # reader can tell whether they are the same bytes: `(SP + 0x238).field_0x1 = x1;`
    # under a push, beside `var t0 = SP.field_0x241;`, said they were not (#340). And a
    # read taken before the store, which the store may write, is still named before it,
    # through the held address or through the slot, whichever of the two each one is.
    push = ("str", "x2, [x15, #-8]!")
    held = ("add", "x17, x15, #0x238")
    assert _lift_340([held, push, ("str", "x3, [x15, #0x240]"), ("str", "x1, [x17]"),
                      ("ldr", "x0, [x15, #0x240]")]) == [
        "(SP + 0x240).field_0x0 = x1;", "var t0 = SP.field_0x240;", "return t0;"]
    assert _lift_340([("ldr", "x5, [x15, #0x240]"), held, push, ("str", "x1, [x17]"),
                      ("mov", "x0, x5")]) == [
        "var t0 = SP.field_0x240;", "(SP + 0x240).field_0x0 = x1;", "return t0;"]
    assert _lift_340([("add", "x16, x15, #0x238"), held, ("ldr", "x5, [x16]"), push,
                      ("str", "x1, [x17]"), ("mov", "x0, x5")]) == [
        "var t0 = (SP + 0x238).field_0x0;", "(SP + 0x240).field_0x0 = x1;",
        "return t0;"]
    assert _lift_340([held, push, ("str", "x1, [x15, #0x240]"),
                      ("ldr", "x0, [x17]")]) == ["return (SP + 0x240).field_0x0;"]
    # With no move between them both spellings were right already: the guard.
    assert _lift_340([("ldr", "x5, [x15, #0x238]"), held, ("str", "x1, [x17]"),
                      ("mov", "x0, x5")]) == [
        "var t0 = SP.field_0x238;", "(SP + 0x238).field_0x0 = x1;", "return t0;"]
    assert _lift_340([("ldur", "x5, [x29, #-0x10]"), ("sub", "x17, x29, #0x10"), push,
                      ("str", "x1, [x17]"), ("mov", "x0, x5")]) == [
        "var t0 = (FP - 16).field_0x0;", "(FP - 16).field_0x0 = x1;", "return t0;"]


def test_an_address_off_a_frame_register_is_what_the_cpu_returns():
    # Generated rows that build an address off SP or FP, move SP, add to the address or
    # not, and return it, run on a CPU: the text's constant off the register as the
    # return finds it is what x0 holds. 184 of these 300 printed another address (#340).
    _needs_capstone()
    if not _unicorn_available():
        _skip("  SKIP test_an_address_off_a_frame_register_is_what_the_cpu_returns"
              " (no unicorn)")
    import random
    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
    from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, arm64_const as a64
    from jadart.expr import lift_function
    md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)

    def imm(op, d, n, k):                       # add or sub xD, xN, #k
        return op | k << 10 | n << 5 | d
    add, sub = 0x91000000, 0xD1000000
    moves = (lambda r: imm(sub, 15, 15, 8 * r.randrange(1, 40)),
             lambda r: imm(add, 15, 15, 8 * r.randrange(1, 40)),
             lambda r: 0xF81F8DE2,              # str x2, [x15, #-8]!
             lambda r: 0xF84085E2,              # ldr x2, [x15], #8
             lambda r: 0xA9BF0DE2,              # stp x2, x3, [x15, #-0x10]!
             lambda r: 0xA8C10DE2)              # ldp x2, x3, [x15], #0x10
    rng, wrong = random.Random(340), []
    for case in range(300):
        base = rng.choice((15, 15, 29))
        words = [imm(add, 0, base, 8 * rng.randrange(0, 100))]
        for _ in range(rng.randrange(1, 6)):
            words.append(rng.choice(moves)(rng))
            if rng.random() < 0.3:
                words.append(imm(rng.choice((add, sub)), 0, 0, 8 * rng.randrange(1, 9)))
        words.append(0xD65F03C0)                # ret
        code = b"".join(struct.pack("<I", w) for w in words)
        rows = [(i.address, i.mnemonic, i.op_str, "") for i in md.disasm(code, 0)]
        assert len(rows) == len(words), case
        mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        mu.mem_map(0x10000, 0x1000)
        mu.mem_map(0x40000, 0x10000)
        mu.mem_write(0x10000, code)
        mu.reg_write(a64.UC_ARM64_REG_X15, 0x48000)
        mu.reg_write(a64.UC_ARM64_REG_X29, 0x4c000)
        mu.emu_start(0x10000, 0x10000 + len(code) - 4)
        cpu = {"SP": mu.reg_read(a64.UC_ARM64_REG_X15),
               "FP": mu.reg_read(a64.UC_ARM64_REG_X29)}
        got = [ln.strip() for ln in lift_function(rows)]
        m = re.fullmatch(r"return (SP|FP)((?: [+-] (?:0x[0-9a-f]+|\d+))*);", got[-1])
        assert m and len(got) == 1, (case, got)
        k = sum(int(sign + num, 0) for sign, num in
                re.findall(r" ([+-]) (0x[0-9a-f]+|\d+)", m.group(2)))
        if cpu[m.group(1)] + k != mu.reg_read(a64.UC_ARM64_REG_X0):
            wrong.append((case, got))
    assert not wrong, (len(wrong), wrong[:3])


def test_naming_at_a_frame_move_costs_the_same_per_row_at_any_length():
    # A guard on the cost, counted and not timed: each row that moves a frame register
    # looks at the registers, a fixed number, so four times the rows is four times the
    # looks, with every register holding a text that names SP and half the moves ones
    # the constant cannot follow. It has nothing to count before #340, where it fails
    # for want of the function and not for the cost.
    import jadart.expr as expr
    real, calls = expr._names_role, [0]

    def counted(v, role):
        calls[0] += 1
        return real(v, role)

    def per_row(n):
        rows = []
        for i in range(n):
            rows.append(("add", f"x{1 + i % 8}, x15, #{8 * (i % 100)}"))
            rows.append(("sub", "x15, x15, #0x10") if i % 2 else
                        ("and", "x15, x15, #0xfffffffffffffff0"))
            rows.append(("eor", f"x0, x0, x{1 + (i + 3) % 8}"))
        calls[0] = 0
        _lift_rows(rows + [("ret", "")])
        return calls[0] / len(rows)
    expr._names_role = counted
    try:
        small, large = per_row(200), per_row(800)
        assert 0 < large <= small * 1.25 + 1, (small, large)
    finally:
        expr._names_role = real


def test_a_pool_slot_loaded_into_a_d_register_prints_its_double():
    """`return a0.toDouble() / pool_0x3aa8 / pool_0x79b8 * pool_0x7978;` was the clean
    fixture's `linearized`: the slots hold the bits of 255.0, 12.92 and 100.0, and the
    `d` register they are loaded into says so. A slot loaded into an `s` register, which
    `canon` names d too, or into an x register, or holding a NaN no literal spells,
    prints as it did; a negative double binds as a unary minus (#362)."""
    fr = _held_fr([("imm", _bits(-0.0)), ("imm", _bits(1e16)), ("imm", _bits(255.0)),
                   ("imm", 0x7FF0000000000001), ("imm", _bits(-2.5))])
    rows = [("ldr", "d0, [x27, #0x10]"), ("ldr", "d1, [x27, #0x18]"),
            ("fadd", "d0, d0, d1"), ("stur", "d0, [x1, #0xf]"),
            ("ldr", "s2, [x27, #0x20]"), ("stur", "s2, [x1, #0x17]"),
            ("ldr", "d3, [x27, #0x28]"), ("stur", "d3, [x1, #0x1f]"),
            ("ldr", "d4, [x27, #0x30]"), ("fmul", "d4, d4, d4"),
            ("stur", "d4, [x1, #0x27]"), ("ldp", "d5, d6, [x27, #0x10]"),
            ("fsub", "d5, d6, d5"), ("stur", "d5, [x1, #0x2f]"),
            ("ldr", "x0, [x27, #0x20]"), ("ret", "")]
    assert _lift_rows(rows, pool_map=_held_pool_map(fr)) == [
        "x1.field_0x10 = -0.0 + 1e+16;", "x1.field_0x18 = pool_0x20;",
        "x1.field_0x20 = pool_0x28;", "x1.field_0x28 = -2.5 * -2.5;",
        "x1.field_0x30 = 1e+16 - -0.0;", "return pool_0x20;"]
    # With no reader, as a pool map from before #362 has, the offset as before.
    assert _lift_rows(rows[:4] + rows[-1:], pool_map={}) == [
        "x1.field_0x10 = pool_0x10 + pool_0x18;", "return pool_0x10 + pool_0x18;"]
    _needs_capstone()
    from jadart.cli import main
    import io
    import contextlib
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        assert main(["lift", CLEAN, "0x4c2bc"]) == 0
    assert "    return a0.toDouble() / 255.0 / 12.92 * 100.0;" in buf.getvalue()


def test_a_const_instance_slot_prints_bounded_and_as_an_object():
    """An instance that holds itself prints bounded, one the snapshot does not hold
    prints as its offset, a 4-byte load of the slot is no object and prints as before,
    and the instance compares as a reference does: whole, with no `.toUnsigned(32)`
    on it (#363)."""
    from jadart.expr import lift_function
    from jadart.held import _CUT
    fr = _held_fr([("ref", 100), ("ref", 101), ("ref", 102)],
                  instances={100: (600, 0, (100, 11)), 101: (600, 0, (11, 1))},
                  strings={11: "hi", 12: "Loop"}, classes=[(50, 12, 600, 0)])
    pm = _held_pool_map(fr)
    rows = [("ldr", "x1, [x27, #0x18]"), ("stur", "w1, [x0, #0xf]"),
            ("ldr", "x2, [x27, #0x20]"), ("stur", "w2, [x0, #0x13]"),
            ("ldr", "w3, [x27, #0x18]"), ("stur", "w3, [x0, #0x17]"),
            ("ldr", "x4, [x27, #0x10]"), ("stur", "w4, [x0, #0x1b]"), ("ret", "")]
    got = _lift_rows(rows, pool_map=pm)
    assert got[:3] == ['x0.field_0x10 = const Loop{field_0x8: "hi", field_0xc: null};',
                       "x0.field_0x14 = pool_0x20;", "x0.field_0x18 = pool_0x18;"]
    assert got[3] == ("x0.field_0x1c = const Loop{field_0x8: const Loop{field_0x8: "
                      'const Loop{...}, field_0xc: "hi"}, field_0xc: "hi"};')
    assert len(got[3]) < _CUT + 40 and got[4:] == ["return x0;"]
    body = lift_function([(i * 4, mn, op, "") for i, (mn, op) in enumerate(
        [("ldr", "x16, [x27, #0x18]"), ("cmp", "w5, w16"), ("cset", "x0, ne"),
         ("stur", "x0, [x9, #7]"), ("ret", "")])], pool_map=pm)
    assert any(ln.strip() == 'x9.field_0x8 = x5 != const Loop{field_0x8: "hi", '
               'field_0xc: null} ? 1 : 0;' for ln in body), body


def test_an_unboxed_field_is_a_number_only_with_all_its_bits():
    """A 32-bit target keeps a double in two fields, and each printed as the number: 1.0
    was `v: 0.0`. There both are words. A NaN of any bits is `double.nan` (#742)."""
    from jadart.held import Holdings
    from jadart.versions import Arch

    def said(arch, word, first, *fields):
        fr = _held_fr([("ref", 100)], instances={100: (600, word, fields)},
                      strings={12: "P", 13: "double", 15: "v"},
                      classes=[(50, 12, 600, 0), (60, 13, 61, 0)])
        fr.class_sizes, fr.class_unboxed = {600: (0, first + len(fields))}, {600: word}
        fr.class_library, fr.library_urls = {60: 70}, {70: "dart:core"}
        fr.fields, fr.field_meta = [(80, 15, 50)], {80: (0, 81)}
        fr.smi_values = {81: first}
        fr.field_type, fr.types = {80: 90}, {90: 61}
        return Holdings(fr, arch).object(100)["value"]

    arm = Arch(name="arm", word_size=4, compressed=False)
    arm64 = Arch(name="arm64", word_size=8, compressed=True)
    assert said(arm, 0b110, 1, 0, 0x3ff00000) \
        == "const P{v: 0x0 /* raw */, field_0x8: 0x3ff00000 /* raw */}"
    assert said(arm64, 0b1100, 2, 0, 0x3ff00000) == "const P{v: 1.0}"
    assert said(arm64, 0b1100, 2, 0, 0xfff80000) == "const P{v: double.nan}"


def test_two_const_instances_that_print_alike_stay_their_slots():
    """Two objects can spell the same text: a `Color` holds its value unboxed, and an
    unboxed field printed `?`. `ColorScheme.fromSwatch` picks one of two such colours on
    a branch, and a lift that printed both would join the arms as one value and lose
    the branch. A text that more than one object spells prints as the slot (#363). The
    two colours print by value now, and differ in it (#742)."""
    from jadart.expr import lift_function
    fr = _held_fr([("ref", 100), ("ref", 101), ("ref", 102), ("ref", 100)],
                  instances={100: (600, 0, (11,)), 101: (600, 0, (11,)),
                             102: (600, 0, (12,))},
                  strings={11: "hi", 12: "Loop"}, classes=[(50, 12, 600, 0)])
    rows = [("cmp", "x1, x2"), ("b.eq", "#0x10"), ("ldr", "x0, [x27, #0x10]"),
            ("b", "#0x14"), ("ldr", "x0, [x27, #0x18]"), ("stur", "w0, [x3, #0xf]"),
            ("ldr", "x4, [x27, #0x20]"), ("stur", "w4, [x3, #0x13]"),
            ("ldr", "x5, [x27, #0x28]"), ("stur", "w5, [x3, #0x17]"), ("ret", "")]
    body = [ln.strip() for ln in lift_function(
        [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)],
        pool_map=_held_pool_map(fr))]
    assert body == ["var t0;", "if (x1 != x2) {", "t0 = pool_0x10;", "} else {",
                    "t0 = pool_0x18;", "}", "x3.field_0x10 = t0;",
                    'x3.field_0x14 = const Loop{field_0x8: "Loop"};',
                    "x3.field_0x18 = pool_0x28;", "return t0;"], body
    _needs_capstone()
    from jadart.cli import main
    import io
    import contextlib
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        assert main(["lift", CLEAN, "0x17f0f0"]) == 0
    out = buf.getvalue()
    picked = [ln for ln in out.splitlines() if ln.startswith("    t6 = const Color{")]
    assert len(picked) == 2 and picked[0] != picked[1], out
    assert "pool_0x7520" not in out and "pool_0x7518" not in out, out
    assert "  t8.field_0x30 = t6;" in out


def test_a_const_instance_named_like_the_lifters_own_words_stays_its_slot():
    """A crafted snapshot can name an enum class `x1` and its value `field_0x8`. Printed
    as a value that reads as a field of the register x1; named `t1` it reads as a
    temporary and the lift declared `var t1;`. Any word the lifter spells itself, taken
    from its own tables, keeps the slot as `pool_0x...`; quoted strings, the label held
    gives a field with no name and its null are the binary's or held's (#363)."""
    from jadart.expr import _spells_own
    for text in ("x1.field_0x8", "t1.light", "Brightness.t1", "a0.b", "LR.x", "THR.c",
                 "PP.c", "this.c", "sub_0x10.c", "pool_0x8.c", "sel_x.c", "return.c",
                 "Foo{field_0x8: x1}", "SP{field_0x8: ?}",
                 "true.a", "const A{x1: true}"):
        assert _spells_own(text), text
    for text in ("Brightness.light", 'const Loop{field_0x8: "x1 t1"}',
                 "const Duration{field_0x8: ?}", "const A{field_0x10: null}",
                 "const A{field_0x8: true, field_0xc: false}",
                 "const A{field_0x8: 0x1 /* raw */, field_0x10: double.infinity}",
                 "Mode.ox1", "Color{value: 0x10}"):
        assert not _spells_own(text), text
    _needs_capstone()
    from jadart.disasm import load_instructions, build_pool_map
    from jadart.expr import lift_function
    image, fr, _hdr = load_instructions(CLEAN)
    pm = build_pool_map(fr, image.arch)
    ref = fr.pool[(0x9e0 - 16) // 8][1]
    cid = pm.held._insts[ref][0]
    cname = [nr for _r, nr, c, _s in fr.classes if c & 0xFFFFFFFF == cid][0]
    t = pm.held._tab()
    vname = pm.held._insts[ref][2][t["enum_off"] // t["cws"] - t["hw"]]
    rows = [("ldr", "x0, [x27, #0x9e0]"), ("stur", "w0, [x1, #7]"), ("ret", "")]

    def lift(pool_map):
        return [ln.strip() for ln in lift_function(
            [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)],
            pool_map=pool_map, arch=image.arch)]
    assert lift(pm) == ["x1.field_0x8 = Brightness.light;", "return Brightness.light;"]
    keep = (fr.strings[cname], fr.strings[vname])
    try:
        for a, b in (("x1", "field_0x8"), ("t1", "light"), ("Brightness", "t1")):
            fr.strings[cname], fr.strings[vname] = a, b
            got = lift(build_pool_map(fr, image.arch))
            want = ["x1.field_0x8 = pool_0x9e0;", "return pool_0x9e0;"]
            assert got == want, (a, b, got)
    finally:
        fr.strings[cname], fr.strings[vname] = keep


def _stated_fr(pool, objects, types=None, functions=(), doubles=None):
    """A FillResult whose refs 100 to 199 are Types, 200 to 299 TypeArguments and 300
    to 399 Closures, each object as fillwalk.Objects reads it back. Classes 600 `int`,
    601 `Map`, 602 `x1` and 603 `int` again, of another library."""
    from helpers import _held_fr
    fr = _held_fr(pool, strings={11: "int", 12: "Map", 13: "x1", 14: "lerp",
                                 15: "parse"},
                  classes=[(50, 11, 600, 0), (51, 12, 601, 0), (52, 13, 602, 0),
                           (53, 11, 603, 0)], doubles=doubles)
    fr.spans = [(100, 200, 49, "TypeCid"), (200, 300, 47, "TypeArgumentsCid"),
                (300, 400, 57, "ClosureCid"), (400, 500, 62, "DoubleCid")]
    fr.objects = dict(objects)
    fr.types = dict(types or {})
    fr.functions = list(functions)
    return fr


def _a_type(cid, nullable=False, args=1):
    """A Type as its fill writes it from 3.5: `type_test_stub`, `hash`, `arguments`,
    then `flags_` with the class id above the nullability bit and two state bits."""
    return ("TypeCid", ((cid << 3) | (0 if nullable else 1),), (5, 6, args))


def test_a_slot_that_holds_a_double_a_closure_or_a_type_prints_what_it_holds():
    """`xrefs pool` said what such a slot holds and tier 3 printed `pool_0x...` for it:
    `fontSize: pool_0xd228` for 20.0, `background: pool_0x7dd8` for the tear-off of
    `highestSurface`, a slot for the Type a cast names."""
    fr = _stated_fr(
        [("ref", 400), ("ref", 300), ("ref", 100), ("ref", 101), ("ref", 102)],
        {300: ("ClosureCid", (), (1, 1, 1, 70, 1, 9)),
         100: _a_type(600), 101: _a_type(601, nullable=True, args=200),
         102: _a_type(600, nullable=True),
         200: ("TypeArgumentsCid", (2, 0, 0), (1, 100, 102))},
        types={100: 600, 101: 601, 102: 600}, functions=[(70, 14, 50, 0)],
        doubles={400: _bits(-20.5)})
    pm = _held_pool_map(fr)
    rows = [("ldr", f"x1, [x27, #{0x10 + 8 * i:#x}]") for i in range(5)]
    rows = [r for i, ld in enumerate(rows) for r in (
        ld, ("stur", f"w1, [x0, #{0xf + 4 * i:#x}]"))] + [("ret", "")]
    assert _lift_rows(rows, pool_map=pm) == [
        "x0.field_0x10 = -20.5;",
        "x0.field_0x14 = const Closure{function: &lerp};",
        'x0.field_0x18 = const Type{"int"};',
        'x0.field_0x1c = const Type{"Map<int, int?>?"};',
        'x0.field_0x20 = const Type{"int?"};', "return x0;"]


def test_a_type_of_dart_3_0_prints_the_arguments_of_its_own_class_only():
    """Through 3.0 a Type holds the flattened vector, the superclasses' arguments
    first, and Type::PrintName writes NumTypeParameters() of them from index
    NumTypeArguments() - NumTypeParameters(). A 2.19.6 app has `AssetImage`, whose
    vector is the `<AssetBundleImageKey>` of its superclass, and it printed
    `const Type{"AssetImage<AssetBundleImageKey>"}`: a class with no type parameter."""
    def texts(flat=True, state=0x20, total=None, names=(11, 12), params=None):
        # 600 `int`; 601 `Map`, a class with no type parameter under a generic one;
        # 602 `x1` with one of its own after one inherited; 603 with two of its own
        vec = lambda *refs: ("TypeArgumentsCid", (len(refs), 0, 0), (1, *refs))
        objects = {100: _a_type(600), 101: _a_type(600, nullable=True),
                   102: _a_type(601, args=200), 103: _a_type(602, args=201),
                   104: _a_type(603, args=201), 105: _a_type(602, args=202),
                   200: vec(100), 201: vec(100, 101), 202: vec(101, 100, 100),
                   500: ("TypeParametersCid", (), (700, 1, 1, 1)),
                   501: ("TypeParametersCid", (), (701, 1, 1, 1))}
        fr = _stated_fr([("ref", r) for r in (102, 103, 104, 105, 200, 201)], objects,
                        types={100: 600, 101: 600, 102: 601, 103: 602, 104: 603,
                               105: 602})
        fr.spans.append((500, 600, 8, "TypeParametersCid"))
        fr.type_args_flat = flat
        fr.class_state = {600: state, 601: state, 602: state, 603: state}
        fr.class_type_args = {50: (1, 0), 51: (1, 1), 52: (500, 2), 53: (501, 2)}
        fr.class_type_args.update(total or {})
        fr.class_type_args.update(params or {})
        fr.arrays = {700: names[:1], 701: names}
        h = _held_pool_map(fr).held
        return [h.lift_value(0x10 + 8 * i) for i in range(6)]
    vectors = ['const TypeArguments{"int"}', 'const TypeArguments{"int, int?"}']
    assert texts() == ['const Type{"Map"}', 'const Type{"x1<int?>"}',
                       'const Type{"int<int, int?>"}', 'const Type{"x1<int>"}', *vectors]
    # ...where the same objects of 3.1 state all of each vector
    assert texts(flat=False) == [
        'const Type{"Map<int>"}', 'const Type{"x1<int, int?>"}',
        'const Type{"int<int, int?>"}', 'const Type{"x1<int?, int, int>"}', *vectors]
    # A class that is not type finalized, one that does not say how many arguments it
    # has, one the fill read no numbers of: the slot stays. So does one whose numbers
    # do not fit the vector, and one whose TypeParameters names are not an Array read.
    keep = [None, None, None, None, *vectors]
    assert texts(state=0x10) == keep
    assert texts(total={50: (1, -1), 51: (1, -1), 52: (500, -1), 53: (501, -1)}) == keep
    assert texts(total={51: (1, 2), 52: (500, 4), 53: (501, 1)}) == keep
    assert texts(params={51: (300, 1), 52: (502, 2), 53: (100, 2)}) == keep
    fr = _stated_fr([("ref", 102)], {102: _a_type(601, args=200),
                                     100: _a_type(600), 200: (
                                         "TypeArgumentsCid", (1, 0, 0), (1, 100))},
                    types={100: 600, 102: 601})
    fr.type_args_flat = True
    assert _held_pool_map(fr).held.lift_value(0x10) is None


def test_a_nullable_dynamic_void_or_null_prints_no_question_mark():
    """Dart writes `Null`, `dynamic` and `void`, whose Types are nullable, with no
    `?` (AbstractType::NullabilitySuffix). `Null?` was printed for the first."""
    from helpers import _held_fr
    fr = _held_fr([("ref", r) for r in (100, 101, 102, 103)],
                  strings={11: "Null", 12: "dynamic", 13: "void"},
                  classes=[(50, 11, 600, 0), (51, 12, 601, 0), (52, 13, 602, 0),
                           (53, 11, 603, 0)])
    fr.spans = [(100, 200, 49, "TypeCid")]
    fr.objects = {100 + i: _a_type(600 + i, nullable=True) for i in range(4)}
    fr.types = {100 + i: 600 + i for i in range(4)}
    fr.class_library = {50: 60, 53: 61}
    fr.library_urls = {60: "dart:core", 61: "package:a/a.dart"}
    h = _held_pool_map(fr).held
    assert [h.lift_value(0x10 + 8 * i) for i in range(4)] == [
        'const Type{"Null"}', 'const Type{"dynamic"}', 'const Type{"void"}',
        'const Type{"Null?"}']


def test_the_fixture_prints_the_tear_off_and_the_double_its_source_has():
    """material_color_utilities 0.13.0, lib/dynamiccolor/material_dynamic_colors.dart:
    `outlineVariant = DynamicColor.fromPalette(name: 'outline_variant', ..., background:
    MaterialDynamicColors.highestSurface, contrastCurve: ...)` at line 206, and `shadow
    = DynamicColor.fromPalette(..., tone: (s) => 0)` at 214, a closure that returns the
    double 0. The body printed `background: pool_0x7dd8` and `return pool_0x5140;`."""
    _needs_capstone()
    import jadart
    (fn,) = jadart.decompile(CLEAN, "0x18a1e8")        # init:outlineVariant
    assert fn["body"][-1].strip() == (
        'return DynamicColor.fromPalette(NULL, "outline_variant", t1, t2, background: '
        "const Closure{function: &highestSurface}, contrastCurve: t0);"), fn["body"]
    (fn,) = jadart.decompile(CLEAN, "0x2b7644")        # the `tone` of shadow
    assert [ln.strip() for ln in fn["body"]] == ["return 0.0;"], fn["body"]


def test_guard_a_slot_prints_only_what_the_snapshot_states_of_it():
    """Each of these stays `pool_0x...`: the text would be a guess, or two objects
    would print as one value and a join of them would lose the branch."""
    def slots(objects, types=None, functions=(), pool=None, doubles=None):
        fr = _stated_fr(pool or [("ref", r) for r in sorted(objects)], objects,
                        types=types, functions=functions, doubles=doubles)
        h = _held_pool_map(fr).held
        return [h.lift_value(0x10 + 8 * i) for i in range(len(fr.pool))]
    lerp, parse = (70, 14, 50, 0), (71, 15, 50, 0)
    # two closures of one function, and two of functions that share a name
    two = {300: ("ClosureCid", (), (1, 1, 1, 70, 1, 9)),
           301: ("ClosureCid", (), (1, 1, 1, 70, 8, 9))}
    assert slots(two, functions=[lerp]) == [None, None]
    assert slots({**two, 301: ("ClosureCid", (), (1, 1, 1, 71, 1, 9))},
                 functions=[lerp, (71, 14, 51, 0)]) == [None, None]
    # ...where two with different names print, and one slot named twice is one object
    assert slots({**two, 301: ("ClosureCid", (), (1, 1, 1, 71, 1, 9))},
                 functions=[lerp, parse]) == ["const Closure{function: &lerp}",
                                              "const Closure{function: &parse}"]
    assert slots(two, functions=[lerp], pool=[("ref", 300), ("ref", 300)]) == [
        "const Closure{function: &lerp}"] * 2
    # a closure whose function has no name, or with no function among its refs
    assert slots({300: ("ClosureCid", (), (1, 1, 1, 72, 1, 9))},
                 functions=[lerp]) == [None]
    # two classes of one name: `int` of one library is not `int` of another
    assert slots({100: _a_type(600), 101: _a_type(603)},
                 types={100: 600, 101: 603}) == [None, None]
    # a class id the fill did not read, a legacy type, a class with no name
    assert slots({100: _a_type(600)}, types={100: 601}) == [None]
    assert slots({100: ("TypeCid", ((600 << 4) | 2,), (5, 6, 1))},
                 types={100: 600}) == [None]
    assert slots({100: _a_type(650)}, types={100: 650}) == [None]
    # a vector with an element that is no Type, and one of another length than it says
    assert slots({100: _a_type(601, args=200),
                  200: ("TypeArgumentsCid", (2, 0, 0), (1, 100, 300))},
                 types={100: 601}, pool=[("ref", 100)]) == [None]
    assert slots({100: _a_type(601, args=200),
                  200: ("TypeArgumentsCid", (3, 0, 0), (1, 100, 100))},
                 types={100: 601}, pool=[("ref", 100)]) == [None]
    # a type that names itself ends
    assert slots({100: _a_type(601, args=200),
                  200: ("TypeArgumentsCid", (1, 0, 0), (1, 100))},
                 types={100: 601}, pool=[("ref", 100)]) == [None]
    # a NaN no literal gives, a slot that is no ref, an offset that is no slot
    assert slots({}, pool=[("ref", 400), ("imm", 5)],
                 doubles={400: 0x7FF8000000000001}) == [None, None]
    # a function named as the lifter names a register keeps the slot in the body. A
    # class so named does not: a Type's name is in quotes, where no rule reads a word
    fr = _stated_fr([("ref", 300), ("ref", 100)],
                    {300: ("ClosureCid", (), (1, 1, 1, 70, 1, 9)), 100: _a_type(602)},
                    types={100: 602}, functions=[(70, 13, 50, 0)])
    pm = _held_pool_map(fr)
    assert pm.held.lift_value(0x10) == "const Closure{function: &x1}"
    assert _lift_rows([("ldr", "x0, [x27, #0x10]"), ("ldr", "x1, [x27, #0x18]"),
                       ("stur", "w1, [x0, #7]"), ("ret", "")], pool_map=pm) == [
        'pool_0x10.field_0x8 = const Type{"x1"};', "return pool_0x10;"]


def test_a_slot_that_holds_a_vector_of_types_prints_the_types():
    """The type argument of `<int>[]` or of `f<int>(...)` is a TypeArguments in the
    pool, and the body printed `pool_0x810` for it. A vector prints its types
    where each is a Type the snapshot states; one with a type parameter in it, or one
    a second vector of the pool spells alike, keeps its slot."""
    vec = lambda *refs: ("TypeArgumentsCid", (len(refs), 0, 0), (1, *refs))
    objects = {100: _a_type(600), 101: _a_type(600, nullable=True),
               102: _a_type(603), 200: vec(100, 101), 201: vec(100, 300),
               202: vec(100), 203: vec(102),
               300: ("ClosureCid", (), (1, 1, 1, 70, 1, 9))}
    fr = _stated_fr([("ref", r) for r in (200, 201, 202, 203)], objects,
                    types={100: 600, 101: 600, 102: 603})
    h = _held_pool_map(fr).held
    assert [h.lift_value(0x10 + 8 * i) for i in range(4)] == [
        'const TypeArguments{"int, int?"}', None, None, None]
    assert _lift_rows([("ldr", "x0, [x27, #0x10]"), ("ret", "")],
                      pool_map=_held_pool_map(fr)) == [
        'return const TypeArguments{"int, int?"};']


def test_the_fixture_prints_the_type_argument_its_source_writes():
    """tests/fixtures/app/lib/constructs.dart, lines 67 and 88: `final out = <int>[];`
    and `benchFirstOrDefault<int>(seed.codeUnits, -1)`."""
    _needs_capstone()
    import jadart
    (fn,) = jadart.decompile(CLEAN, "0x1ee9f0")         # benchDecodeFlag
    assert 'var t1 = _GrowableList@0150898.(const TypeArguments{"int"}, 0);' in [
        ln.strip() for ln in fn["body"]], fn["body"]
    (fn,) = jadart.decompile(CLEAN, "benchRunAll")
    assert 'var t8 = benchFirstOrDefault(const TypeArguments{"int"}, t7, -1);' in [
        ln.strip() for ln in fn["body"]], fn["body"]


def test_two_slots_of_one_double_join_and_two_closures_do_not():
    """A Double is its value, so two slots that hold 20.0 are one value at a join. Two
    Closures are two objects: where the arms load different ones the body keeps the
    branch."""
    fr = _stated_fr(
        [("ref", 400), ("ref", 401), ("ref", 300), ("ref", 301)],
        {300: ("ClosureCid", (), (1, 1, 1, 70, 1, 9)),
         301: ("ClosureCid", (), (1, 1, 1, 71, 1, 9))},
        functions=[(70, 14, 50, 0), (71, 15, 50, 0)],
        doubles={400: _bits(20.0), 401: _bits(20.0)})
    pm = _held_pool_map(fr)

    def arms(a, b):
        return _lift_rows([("cmp", "x1, x2"), ("b.eq", "#0x10"),
                           ("ldr", f"x0, [x27, #{a:#x}]"), ("b", "#0x14"),
                           ("ldr", f"x0, [x27, #{b:#x}]"), ("ret", "")], pool_map=pm)
    assert arms(0x10, 0x18) == ["return 20.0;"]
    assert arms(0x20, 0x28) == [
        "var t0;", "if (x1 != x2) {", "t0 = const Closure{function: &lerp};",
        "} else {", "t0 = const Closure{function: &parse};", "}", "return t0;"]


def test_a_frame_or_stack_slot_is_spelled_at_the_offset_it_reads():
    """A frame or stack slot that fell through to the generic field spelling printed
    with the heap object's tag bias, `ldr x0, [x29, #0x10]` as `FP.field_0x11` and
    `ldur x0, [x29, #-8]` as `(FP - 8).field_0x1`: a byte off from the one read, where a
    slot of the thread printed the offset as written (#407). 9,127 lines of the clean
    fixture spelled FP or SP that way. Each slot now prints at the offset read, at
    each width, through a copy of FP or SP and through a sum off one."""
    lift = _lift_329
    for rows, want in (
            ([("ldr", "x0, [x29, #0x10]")], ["var t0 = FP.field_0x10;"]),
            ([("ldur", "x0, [x29, #-8]")], ["var t0 = (FP - 8).field_0x0;"]),
            ([("ldur", "x0, [x29, #-16]")], ["var t0 = (FP - 16).field_0x0;"]),
            ([("ldur", "x0, [x29, #-24]")], ["var t0 = (FP - 24).field_0x0;"]),
            ([("ldr", "x0, [x15, #0x10]")], ["var t0 = SP.field_0x10;"]),
            ([("ldr", "x0, [x15]")], ["var t0 = SP.field_0x0;"]),
            ([("ldur", "w0, [x29, #-12]")], ["var t0 = (FP - 12).field_0x0;"]),
            ([("ldp", "x0, x1, [x29, #-16]"), ("add", "x0, x0, x1")],
             ["var t0 = (FP - 16).field_0x0;", "var t1 = (FP - 8).field_0x0;"]),
            ([("ldp", "x0, x1, [x29, #0x10]"), ("sub", "x0, x1, x0")],
             ["var t0 = FP.field_0x10;", "var t1 = FP.field_0x18;"]),
            ([("mov", "x2, x29"), ("ldur", "x0, [x2, #-16]")],
             ["return (FP - 16).field_0x0;"]),
            ([("sub", "x2, x29, #0x20"), ("ldr", "x0, [x2, #8]")],
             ["return (FP - 32).field_0x8;"]),
            ([("add", "x2, x29, #0x20"), ("ldur", "x0, [x2, #-8]")],
             ["return FP.field_0x18;"]),
            ([("mov", "x2, x15"), ("ldr", "x0, [x2, #0x18]")], ["return SP.field_0x18;"]),
            ([("mov", "x2, x29"), ("stur", "x1, [x2, #-8]"), ("ldur", "x0, [x29, #-8]")],
             ["(FP - 8).field_0x0 = x1;", "var t0 = (FP - 8).field_0x0;"]),
            ([("sub", "x2, x29, #16"), ("stur", "x1, [x2, #-8]"),
              ("ldur", "x0, [x29, #-24]")],
             ["(FP - 24).field_0x0 = x1;", "var t0 = (FP - 24).field_0x0;"]),
            # Four bytes of a slot a line sets are half of its word: the plain pair of
            # lines returned all of x1 (#760).
            ([("mov", "x2, x29"), ("stur", "w1, [x2, #-12]"),
              ("ldur", "w0, [x29, #-12]")],
             ["(FP - 16).field_0x0 = (FP - 16).field_0x0 & 0xffffffff | x1 << 32;",
              "var t0 = (FP - 16).field_0x0 >>> 32;"]),
            ([("mov", "x2, x15"), ("str", "x1, [x2, #8]"), ("ldr", "x0, [x15, #8]")],
             ["SP.field_0x8 = x1;", "var t0 = SP.field_0x8;"])):
        got = lift(*rows)
        assert got[:len(want)] == want, (rows, got)
        assert not any(".field_0x1;" in l or "_0x11;" in l for l in got), (rows, got)
    # The frame and the heap are apart: a store to an object does not name a frame
    # read off a copy of FP, whatever offset each is spelled at.
    assert lift(("sub", "x0, x29, #0x10"), ("ldur", "x3, [x0, #0xf]"),
                ("stur", "x4, [x1, #7]"), ("mov", "x0, x3")) == [
        "x1.field_0x8 = x4;", "return (FP - 16).field_0xf;"]


#: The two stack overflow entries and the top of new space of each release, compressed,
#: as runtime_offsets_extracted.h has them; the guards below hold the table to them.
_THREAD_SLOTS_509 = {
    "2.19.6": (0x288, 0x290, 0x60), "3.3.4": (0x228, 0x230, 0x50),
    "3.5.4": (0x238, 0x240, 0x50), "3.6.2": (0x238, 0x240, 0x50),
    "3.11.5": (0x240, 0x248, 0x60), "3.12.2": (0x240, 0x248, 0x60),
    "3.13.0": (0x240, 0x248, 0x60)}


def test_guard_the_stack_checks_compiled_code_has_are_still_cut():
    """A guard (#509). The slow paths the nine binaries hold are cut as before: `bl`
    to either stack overflow stub and `b` to the row after the check, and the same
    with a frame pushed and popped around the call. Nothing of the check prints, and
    a register the stub hands back reads as it was set."""
    for slow in ("bl SOVF\n", "bl SOVFF\n", _FRAMED_509 % "SOVF", _FRAMED_509 % "SOVFF"):
        assert _lift_485(_CUT_509 % slow) == _KEPT_509, slow
    # In a deferred unit, through either stack overflow entry of the thread at the
    # offset each release has it: 0x240 in the 7,042 of the nine binaries, which are
    # 3.11.5 and 3.13.0.
    for dart, row in _THREAD_SLOTS_509.items():
        for off in row[:2]:
            got = _lift_485(_CUT_509 % _THREAD_509.replace("0x240", hex(off)), dart=dart)
            assert got == _KEPT_509, (dart, hex(off), got)


def test_a_stack_check_whose_limit_load_moves_thr_is_printed():
    """`ldr x16, [x26, #0x48]!` loads the limit as the check does and moves x26, the
    thread register, by 0x48, and so does the post index form. Both were taken for a
    stack check and blanked, and every load off THR after it read the wrong field
    with nothing printed to say so. Compiled code loads the limit with the plain
    offset, and none of the nine binaries loads off x26 with a write back (#509)."""
    for load in ("ldr x16, [x26, #0x48]!", "ldr x16, [x26], #0x48",
                 "ldur x16, [x26, #0x48]!"):
        src = _CUT_509.replace("ldr x16, [x26, #0x48]", load) % "bl SOVF\n"
        got = _lift_485(src)
        assert "x26 = THR + 72;" in got and "b.ls" not in _cut_509(src), (load, got)
    # An index register is no field either.
    src = _CUT_509.replace("#0x48]", "x1]") % "bl SOVF\n"
    assert "b.ls" not in _cut_509(src)


def test_guard_a_stack_check_s_plain_limit_load_is_still_cut():
    """A guard (#509). The limit load at a plain offset, by `ldr` or `ldur`, and the
    check under it print nothing."""
    for load in ("ldr x16, [x26, #0x48]", "ldur x16, [x26, #0x48]",
                 "ldr x16, [x26, #0x38]"):
        src = _CUT_509.replace("ldr x16, [x26, #0x48]", load) % "bl SOVF\n"
        assert _lift_485(src) == _KEPT_509 and "b.ls" in _cut_509(src), load


def test_a_pair_of_fp_and_lr_is_the_frame_s_only_as_its_push_or_its_pop():
    """An `stp` or `ldp` of x29 and x30 off SP was blanked as the frame's, at any
    offset, in either order, with or without write-back. So the pair stored over a
    slot left the slot reading what it held, `return x1;`, and a pop into the two
    swapped left FP reading as itself (#509). The push moves SP down by the pair's
    size first and the pop moves it up after, and no other row is the frame's."""
    from jadart.expr import strip_boilerplate
    assert _lift_485("str x1, [x15, #8]\nstp x29, x30, [x15, #8]\nldr x0, [x15, #8]\n"
                     "ret\n") == ["return FP;"]
    assert _lift_485("str x1, [x15]\nldp x30, x29, [x15], #0x10\nmov x0, x29\n"
                     "ret\n") == ["var t0 = SP.field_0x8;", "return t0;"]

    def strip(mn, op):
        return strip_boilerplate([(0x1000, mn, op, ""), (0x1004, "ret", "", "")])[0][1]
    for mn, op in (("stp", "x29, x30, [x15, #-0x20]!"),
                   ("stp", "x29, x30, [x15, #-0x10]"), ("stp", "x29, x30, [x15], #-0x10"),
                   ("ldp", "x29, x30, [x15], #0x20"), ("ldp", "x29, x30, [x15]"),
                   ("ldp", "x29, x30, [x15, #0x10]!"), ("ldp", "x29, x30, [x15, x1]"),
                   ("stp", "x30, x29, [x15, #-0x10]!"),
                   ("stp", "x29, x30, [x20, #-0x10]!"),
                   ("ldp", "x29, x30, [x20], #0x10")):
        assert strip(mn, op) == mn, (mn, op)
    assert strip("stp", "x29, x30, [x15, #-0x10]!") == "nop"
    assert strip("ldp", "x29, x30, [x15], #0x10") == "nop"


def test_a_store_to_a_pool_slot_is_spelled_as_a_load_of_it():
    """A read and a write of one object pool slot printed two names. The load
    of slot 0x27b0 is `pool_0x27b0`, and the store back to it printed as a field
    of the pool register, `PP.field_0x27b0 = t0;`, so a reader, or a search for
    either, took them for two things. The store is spelled as the load is, near
    and in a pair (#366)."""
    body = _lift_485("""
        ldr x0, [x27, #0x27b0]
        cbnz x0, LD
        bl CALL
        str x0, [x27, #0x27b0]
        LD:
        ret
    """)
    assert "if (pool_0x27b0 == 0) {" in body and "pool_0x27b0 = t0;" in body, body
    body = _lift_485("""
        stp x1, x2, [x27, #0x40]
        stur xzr, [x27, #0x50]
        ldp x3, x4, [x27, #0x40]
        stur x3, [x5, #7]
        stur x4, [x5, #0xf]
        ret
    """)
    assert body[:5] == ["pool_0x40 = x1;", "pool_0x48 = x2;", "pool_0x50 = 0;",
                        "x5.field_0x8 = pool_0x40;", "x5.field_0x10 = pool_0x48;"], body


def test_a_store_to_a_far_pool_slot_is_spelled_as_a_load_of_it():
    """A slot past the reach of one `ldr` is stored through a base, `add x16,
    x27, #9, lsl #12; str x0, [x16, #0x828]`. The load of it printed the slot,
    `pool_0x9828`, and the store a field of the base one byte past it,
    `pool_base_0x9000.field_0x829`, the bias of a tagged object that the pool
    does not have. Spelled as the load is, in a pair too (#366)."""
    body = _lift_485("""
        add x0, x27, #9, lsl #12
        ldr x0, [x0, #0x828]
        cbnz x0, LD
        bl CALL
        add x16, x27, #9, lsl #12
        str x0, [x16, #0x828]
        LD:
        ret
    """)
    assert "if (pool_0x9828 == 0) {" in body and "pool_0x9828 = t0;" in body, body
    body = _lift_485("""
        add x16, x27, #2, lsl #12
        stp x1, x2, [x16, #0x40]
        ret
    """)
    assert body[:2] == ["pool_0x2040 = x1;", "pool_0x2048 = x2;"], body


def test_an_address_further_into_the_pool_is_an_address_of_its_slot():
    """`add x16, x27, #1, lsl #12; add x16, x16, #0xdc8; ldp x30, x5, [x16]`
    loads slot 0x1dc8 to call through it, as nine calls on each fixture do. Only
    the first add was known as a way into the pool, so the second was a sum and
    the load a field of it: `(pool_base_0x1000 + 0xdc8).field_0x1(...)`, one
    byte past the slot. Each add off a pool address is one too (#366)."""
    body = _lift_485("""
        add x16, x27, #1, lsl #12
        add x16, x16, #0xdc8
        ldp x30, x5, [x16]
        blr x30
        ret
    """)
    assert body == ["return pool_0x1dc8(...);"], body
    body = _lift_485("""
        add x16, x27, #1, lsl #12
        add x16, x16, #0xdc8
        str x1, [x16]
        add x17, x27, #1, lsl #12
        add x17, x17, #0x100
        add x17, x17, #8
        ldr x0, [x17, #8]
        ret
    """)
    assert body == ["pool_0x1dc8 = x1;", "return pool_0x1110;"], body


def test_a_store_to_a_pool_slot_names_a_live_load_of_it_and_nothing_else():
    """The store was a field of `PP`, so the load of the slot it writes, which
    prints `pool_0x40`, did not read as the same bytes: a value loaded before the
    store printed after it as the slot, which then holds what was stored. And a
    far store was a field of an object at the base, so a live field read at the
    same offset of any object was named for it, where the pool holds no Dart
    object and no field or element is written. The load of the slot is named,
    near, far and under either word of a 16-byte store, and a field read is not
    (#366)."""
    for base, slot in (("x27", "pool_0x40"), ("x16", "pool_0x2040")):
        body = _lift_485(f"""
            add x16, x27, #2, lsl #12
            ldr x2, [{base}, #0x40]
            str x1, [{base}, #0x40]
            stur x2, [x5, #7]
            ret
        """)
        assert body[:3] == [f"var t0 = {slot};", f"{slot} = x1;",
                            "x5.field_0x8 = t0;"], body
    body = _lift_485("""
        ldr x2, [x27, #0x48]
        str q0, [x27, #0x40]
        stur x2, [x6, #7]
        ret
    """)
    assert body[:3] == ["var t0 = pool_0x48;", "pool_0x40 = q0;",
                        "x6.field_0x8 = t0;"], body
    body = _lift_485("""
        ldur x2, [x5, #0x3f]
        add x16, x27, #2, lsl #12
        str x1, [x16, #0x40]
        stur x2, [x6, #7]
        ret
    """)
    assert body[:2] == ["pool_0x2040 = x1;", "x6.field_0x8 = x5.field_0x40;"], body


def test_a_register_index_off_the_pool_is_no_slot():
    """`ldr x0, [x27, x1]` reads the word x1 bytes into the pool, which no row
    names, and printed as slot 0, `pool_0x0`, while the store at the same
    address printed `PP[x1]`. Off a far base the same load printed the base's
    own slot. Each is the element at its index, read and write alike (#366)."""
    body = _lift_485("""
        ldr x0, [x27, x1]
        str x2, [x27, x1]
        ret
    """)
    assert body == ["var t0 = PP[x1];", "PP[x1] = x2;", "return t0;"], body
    body = _lift_485("""
        add x16, x27, #1, lsl #12
        ldr x0, [x16, x1]
        ret
    """)
    assert body == ["return pool_base_0x1000[x1];"], body


def _rows_497(kind, k):
    """`k` saves of the kind `kind` names and then `k` stores to a field none of them
    reads: the shape of #497 and its neighbours."""
    src = []
    for i in range(k):
        src += {"plain": [f"add x7, x1, #{i}"],
                "fields": [f"ldur x7, [x1, #{8 * (i % 20) + 7}]"],
                "pool": [f"ldr x7, [x27, #{0x20 + 8 * (i % 3)}]", f"add x7, x7, #{i}"],
                "over": ["ldur x7, [x1, #0xf]", f"add x7, x7, #{i}"]}[kind]
        src.append(f"stur x7, [x29, #-{8 * (i + 1)}]")
    if kind == "over":
        for i in range(k):
            src += [f"add x7, x1, #{i}", f"stur x7, [x29, #-{8 * (i + 1)}]"]
    return _rows_485("\n".join(src + ["stur x2, [x3, #0x1f7]"] * k + ["ret"]))


def test_stores_after_many_saves_ask_only_the_slots_that_can_read_what_they_write():
    """A store to a field asked every slot the frame held whether its value reads that
    field, so a function that saves K values and then stores K times took K squared:
    8,000 of each took 6 s. A slot whose value reads no memory, `x1 + 5`, is one no
    store can change, and one that reads a field is one only a store to that field,
    or to any field of any object, can. So the slots that may read memory are kept by
    the name after each `.` of their text (`_Slots.heads`), and a store asks only those
    its spellings can be found in. Counted and not timed: the slots asked and the
    Python calls made, for each row, are the same at 150 saves and at 300, for saves
    that read no memory, other fields, the pool, and a field the store does not write
    but whose read is still to settle, and for saves overwritten with values that read
    nothing (#497). So are the slots the index is built from: once per map a store
    asks of, even where it is built empty, as it is for saves that read nothing."""
    from jadart import expr
    frames = ("<genexpr>", "<listcomp>", "<dictcomp>", "<setcomp>")
    walked, real, index = [], expr.Lifter._pin_mem, expr._index_mem
    built = [0]

    def indexed(s):
        built[0] += len(s.unnamed)
        return index(s)

    def spy(self, *a, **k):
        walked.append(self)
        return real(self, *a, **k)

    def cost(rows):
        calls = [0]

        def count(frame, event, arg):
            if event == "call" and frame.f_code.co_name not in frames and (
                    frame.f_globals.get("__name__", "").startswith("jadart")):
                calls[0] += 1

        walked.clear()
        built[0] = 0
        expr.Lifter._pin_mem, expr._index_mem = spy, indexed
        sys.setprofile(count)
        try:
            _lift_noted(rows)
        finally:
            sys.setprofile(None)
            expr.Lifter._pin_mem, expr._index_mem = real, index
        return (calls[0] / len(rows), walked[-1]._pin_walked / len(rows),
                built[0] / len(rows))

    for kind in ("plain", "fields", "pool", "over"):
        (c1, w1, b1), (c2, w2, b2) = (cost(_rows_497(kind, 150)),
                                      cost(_rows_497(kind, 300)))
        assert c2 <= c1 * 1.05 and w2 <= w1 * 1.05 + 0.1, (kind, c1, c2, w1, w2)
        assert b2 <= b1 * 1.05 + 0.1, (kind, b1, b2)
    # A frame of a few slots is asked one by one, as before: the index is no cheaper
    # for it, and ordinary code pays nothing for it.
    asked, ask = [], expr.Lifter._pin_ask
    expr.Lifter._pin_ask = lambda self, *a: asked.append(a) or ask(self, *a)
    try:
        _lift_noted(_rows_497("fields", 16))
        assert not asked
        _lift_noted(_rows_497("fields", 17))
        assert asked
    finally:
        expr.Lifter._pin_ask = ask


def test_guard_the_slot_map_keeps_its_memory_index_in_step(monkeypatch):
    """`_Slots.mem` is every slot whose value has a `.`, a `[` or `pool_` in it, with
    what `_Slots.heads` files it under, and a store past a few slots asks only the ones
    filed under its spellings (#497). A key either misses is a slot no store drops or
    names again, which prints a stale read, and one either keeps after the slot goes
    is a key the store looks up and does not find. So a built index is held to both
    through each way the map is written, and at every store of lifts with a join, a
    loop and a frame of many saves. And it is built only by a store that asks: a join
    or a copy makes a map with none, as most maps are never asked past a few slots,
    and a join or copy that built one cost a frame of saves and branches with no store
    half as much again as before (#497)."""
    from types import SimpleNamespace as val
    from jadart import expr

    def held(s):
        mem, heads = {}, {}
        for k, v in s.items():
            t = getattr(v, "text", "")
            if "." in t or "[" in t or "pool_" in t:
                mem[k] = expr._mem_runs(t)
                for r in mem[k]:
                    heads.setdefault(r, set()).add(k)
        assert s.mem == mem and {r: set(g) for r, g in s.heads.items()} == heads, (
            dict(s), s.mem, s.heads)

    s = expr._Slots()
    s["a"] = val(text="x1.field_0x8 + x2.balanceOwed")
    assert s.mem is None and s.heads is None      # no store has asked
    s["b"] = val(text="x3[x4]")
    s["c"] = val(text="pool_0x20")
    expr._index_mem(s)
    held(s)
    s["a"] = val(text="x1.field_0x10")       # one field read replaced by another
    s["b"] = val(text="x2")                  # and by a read of no memory
    held(s)
    c = s.copy()
    assert c.mem is None and c.heads is None      # a copy starts with none
    expr._index_mem(c)
    c["d"] = val(text="t0.$1.field_0x8")
    held(c)
    held(s)
    assert "d" not in s.mem and all("d" not in g for g in s.heads.values())
    del c["d"]
    c.pop("a")
    held(c)
    c.setdefault("e", val(text="(FP - 8).field_0x0"))
    c.update({"f": val(text="t2"), "g": val(text="x5[3]")})
    c |= {"h": val(text="x6.field_0x10")}
    held(c)
    c.popitem()
    held(c)
    c.clear()
    assert c.mem is None
    c["i"] = val(text="x7.field_0x8")
    assert c.mem is None
    e = expr._Slots({"j": val(text="x1 + 5")})
    expr._index_mem(e)      # built empty is built: a store asks it again for nothing
    assert e.mem == {} and e.heads == {} and e.mem is not expr._Slots.mem
    e["k"] = val(text="x2.tags")
    held(e)
    assert expr._slots_of({"a": val(text="t0"), "b": val(text="x1.tags")}).mem is None
    assert expr._NO_UNNAMED == {}

    seen, real, merge, ask = [], expr.Lifter._pin_mem, expr._merge, expr.Lifter._pin_ask

    def checked(self, st, *a, **k):
        if type(st.slot) is expr._Slots and st.slot.mem is not None:
            held(st.slot)
        return real(self, st, *a, **k)

    def asking(self, slots, *a, **k):
        got = ask(self, slots, *a, **k)
        if slots.mem is not None:
            held(slots)
            seen.append(len(slots.mem))
        return got

    def joined(dst, a, b, *r, **k):
        got = merge(dst, a, b, *r, **k)
        assert type(dst.slot) is not expr._Slots or dst.slot.mem is None, dst.slot.mem
        return got

    monkeypatch.setattr(expr.Lifter, "_pin_mem", checked)
    monkeypatch.setattr(expr.Lifter, "_pin_ask", asking)
    monkeypatch.setattr(expr, "_merge", joined)
    for after in ("cbz x0, J; stur x6, [x3, #0x1f]; J:; stur x6, [x1, #0xf]",
                  "L:; stur x6, [x1, #0xf]; sub x0, x0, #1; cbnz x0, L"):
        _frame_497(["ldur x7, [x1, #0x17]", "ldr x7, [x27, #0x20]",
                    "add x9, x1, x8, lsl #3; ldur x7, [x9, #0x17]"] * 2, after)
    assert seen and max(seen) >= 6, seen
    assert expr._NO_UNNAMED == {}


def test_guard_a_store_past_many_saves_is_asked_about_each_slot_it_can_change():
    """`Lifter._pin_ask`, the slots a store asks past `_PIN_FEW` (#497), held to what
    `reads` can be true of for each kind of store: a field store by its spellings,
    the may-alias selector of the header it may write, a longer name, `at`'s
    spellings, the selectors of reads still to settle, and an element below its
    bytes; a store that may write any field asks every slot that reads memory, and
    a pool store the pool's slots too. A spelling with no `.`, `[` or `pool_` is one
    the index cannot say anything of, and every slot is asked (#497)."""
    from types import SimpleNamespace as val
    from jadart import expr

    s = expr._Slots()
    for i in range(20):
        s[f"p{i}"] = val(text=f"x1 + {i}")
    for k, t in (("a", "x1.field_0x10 + 1"), ("b", "x2.tags"), ("c", "x1[x8]"),
                 ("d", "pool_0x20"), ("e", "x1.balanceOwed"), ("f", "x1.field_0x8")):
        s[k] = val(text=t)

    def ask(loc, texts=None, also=(), dotted=True, indexed=False, at=None, maybe=None,
            under=None, anywhere=False):
        got = expr.Lifter._pin_ask(None, s, loc, also, texts or (loc,), dotted, indexed,
                                   at, maybe, under, anywhere)
        return None if got is None else "".join(sorted(got))

    assert ask("x3.field_0x10") == "a"
    assert ask("x3.field_0x0", also=(".tags",)) == "b"
    assert ask("x3.balance") == "e"
    assert ask("x3.field_0x30", under=expr._LATER) == "c"
    assert ask("x3.field_0x30", at=("(x1 + x8).field_0x8",)) == "f"
    assert ask("x3.field_0x30", maybe=(".field_0x8",)) == "f"
    assert ask("x3.field_0x30") == ""
    assert ask("x3.field_0x30", anywhere=True) == ask("x3[x4]", dotted=False,
                                                      indexed=True) == "abcef"
    assert ask("pool_0x20", dotted=False) == "abcdef"
    assert ask("x5", dotted=False) is None
    assert ask("x3.field_0x30", at=("x5",)) is None
    assert ask("x3.field_0x30", maybe=("x",)) is None


def test_thread_object_slot_reads_whole():
    """A Thread slot of the release's block of objects is a reference on its own:
    against a register the compiler compares it as one, at both ends of the block. A
    slot past it holds an address, and keeps the exact low halves (#415)."""
    _needs_capstone()
    for off, whole in ((0x90, True), (0x88, True), (0x1f8, True), (0x200, False),
                       (0x80, False), (0x8c, False)):
        got = _lift_415(_cmp_415("", f"ldr x16, [x26, #{off:#x}]\n"))
        want = (f"if (x0 == THR.field_0x{off:x}) {{" if whole else
                f"if (x0.toUnsigned(32) == THR.field_0x{off:x}.toUnsigned(32)) {{")
        assert want in got, (hex(off), got)


def test_x0_saved_round_an_allocation_is_what_it_was_after_the_pop():
    """x0 is pushed and popped with the rest, and between the two it is the new object.
    It read as a word off the stack after the pop, `SP.field_0x0`."""
    save = _PUSH_BOX + "str x0, [x15, #-8]!\nbl DBL\nmov x3, x0\nldr x0, [x15], #8\n"
    src = _BOX_ROOM.replace("LB:", "LB:\nstur x0, [x2, #0x2f]")
    src = src.replace("fadd d2, d1, d0", "fadd d2, d1, d0\nadd x0, x5, #3")
    got = _lift_485(src.format(slow=save + _POP_BOX))
    assert "x2.field_0x28 = x1.field_0x10 + 3;" in got, got
    got = _lift_485("""
        add x0, x1, x5, lsl #2
        cbz x3, LS
        LB:
        stur w6, [x0, #0xf]
        ret
        LS:
        str x0, [x15, #-8]!
        bl DBL
        ldr x0, [x15], #8
        b LB
        """)
    assert got[-1] == "return x1 + (x5 << 2);" and "SP" not in " ".join(got), got


def test_a_box_whose_way_in_is_not_printed_does_not_name_what_it_pops():
    """The check for a small integer cuts off the arm that boxes a large one, and that
    arm's slow path then has no way in that was walked. What it saves is not known there:
    kept, x2 printed by its bare name, which reads as the x2 the function came in with,
    for a word loaded from a list."""
    got = _lift_485("""
        cmp x5, x6
        b.hs LE
        ldur x1, [x2, #7]
        add x16, x1, x5, lsl #2
        ldrsw x2, [x16]
        sbfiz x0, x2, #1, #0x1f
        cmp w2, w0, asr #1
        b.eq LR
        ldp x0, x1, [x26, #0x60]
        add x0, x0, #0x10
        cmp x1, x0
        b.ls LS
        str x0, [x26, #0x60]
        sub x0, x0, #0xf
        mov x1, #0xd19c
        movk x1, #3, lsl #16
        stur x1, [x0, #-1]
        dmb ishst
        LB:
        sxtw x1, w2
        stur x1, [x0, #7]
        LR:
        ret
        LE:
        bl RANGE
        LS:
        str x2, [x15, #-8]!
        bl MINT1
        ldr x2, [x15], #8
        b LB
        """)
    assert any("new int()" in ln for ln in got), got
    assert not any(re.search(r"\bx2\b(?!\.)", ln) for ln in got), got


def test_what_an_allocation_moves_is_named_in_a_slot_and_an_element():
    """The other places a value is held across the call: a frame slot, whether its value
    is there or only on record, the parts of an element address, and a read off the
    thread at an index."""
    def after(rows):
        got = _lift_485(rows + "\nret", dart="3.12.2")
        return got[next(i for i, ln in enumerate(got) if "new double();" in ln):]
    got = after("""
        ldr x5, [x26, #0x60]
        stur x5, [x29, #-8]
        bl DBL
        ldur x6, [x29, #-8]
        stur x6, [x19, #0x67]""")
    assert "x19.field_0x68 = t0;" in got, got
    got = after("""
        ldr x5, [x26, #0x60]
        add x5, x5, x4
        stur x5, [x29, #-8]
        mov x4, #3
        bl DBL
        ldur x6, [x29, #-8]
        stur x6, [x19, #0x67]""")
    assert not any("THR" in ln for ln in got), got
    got = after("""
        ldr x3, [x26, #0x60]
        add x23, x20, x3, lsl #3
        bl DBL
        ldur x5, [x23, #0xf]
        stur x5, [x19, #0x67]""")
    assert "x19.field_0x68 = t0.field_0x10;" in got, got
    got = after("""
        ldr x23, [x26, x20]
        bl DBL
        stur x23, [x19, #0x67]""")
    assert "x19.field_0x68 = t0;" in got, got


def test_a_byte_reload_of_a_byte_load_prints_the_load():
    """`ldrb w2; strb w2, [x29, #-8]; ldrb w0, [x29, #-8]` reads back the byte the slot
    holds, already under 2**8, and printed `x1.field1_0x8 & 0xff` (#586)."""
    got = _lift_485("ldrb w2, [x1, #7]\nstrb w2, [x29, #-8]\nldrb w0, [x29, #-8]\nret\n")
    assert got == ["return x1.field1_0x8;"], got


def test_a_move_of_a_whole_fp_register_is_the_allocators():
    """#571: `mov v1.16b, v0.16b` moves a value and `eor v4.16b, v4.16b, v4.16b` makes a
    0.0, so what is read back beside them where a block starts is read back for no call.
    `performLayout` of a published app starts one so, and calls `childForSlot`."""
    from jadart.expr import _wrote_how
    how = lambda mn, op: _wrote_how(mn, op, set())
    assert how("mov", "v1.16b, v0.16b") == how("fmov", "d1, d0") == "copy"
    assert how("eor", "v4.16b, v4.16b, v4.16b") == how("fmov", "d1, #1.0") == "const"
    assert how("fadd", "d0, d1, d2") == "def"
    # one lane of it is no whole register
    assert how("mov", "v0.d[1], v1.d[0]") == ""


def test_a_read_past_an_sp_no_row_places_is_not_a_slot_of_the_old_sp():
    """#581, the SP half: `add x15, x15, x2; ldr x0, [x15]` printed `var t0 =
    SP.field_0x0;`, as a read at the SP before the `add` does. The move is a line and the
    read is off x15, whatever wrote it: a register, one shifted or extended, a load, a
    copy of another register, the native `sp`, 32 bits of a sum, a write-back by a
    register or a row printed as it is."""
    for row, said in (
            ("add x15, x15, x2", ["x15 = SP + x2;"]),
            ("sub x15, x15, x2", ["x15 = SP - x2;"]),
            ("sub x15, x15, x2, lsl #3", ["x15 = SP - (x2 << 3);"]),
            ("add x15, x15, w2, sxtw #2", ["x15 = SP + (x2.toSigned(32) << 2);"]),
            ("mov x15, x2", ["x15 = x2;"]),
            ("ldr x15, [x1, #7]", ["x15 = x1.field_0x8;"]),
            ("mov x15, sp", ["mov x15, sp"]),
            ("add w15, w15, #8", ["x15 = (SP + 8).toUnsigned(32);"]),
            ("ld1 {v0.16b}, [x15], x2", ["x15 = SP;", "ld1 {v0.16b}, [x15], x2"]),
            ("bfi x15, x1, #0, #4", ["x15 = SP;", "bfi x15, x1, #0, #4"])):
        got = _lift_485(row + "\nldr x0, [x15]\nret")
        assert got == said + ["var t0 = x15.field_0x1;", "return t0;"], (row, got)
        # Nothing reads SP after it: no line, as before.
        assert _lift_485(row + "\nmov x0, x1\nret")[-1] == "return x1;", row
    assert _lift_485("add x15, x15, x2\nmov x0, x1\nret") == ["return x1;"]
    # An x29 that holds no frame pointer gives no place in the frame either.
    assert _lift_485("mov x29, x2\nmov x15, x29\nldr x0, [x15]\nret") == [
        "x15 = x2;", "var t0 = x15.field_0x1;", "return t0;"]


def test_a_slot_off_fp_outlives_a_lost_sp_until_a_store_through_it():
    """The slots off FP are where they were when SP is anywhere, and a store through
    that SP may be to any of them. And a word read through it may be a slot's, so it has
    a name before a store to a slot, which prints no line, can change it (#581)."""
    head = _FRAME_581 + "stur x1, [x29, #-8]\nadd x15, x15, x2\n"
    tail = "ldur x0, [x29, #-8]\n" + _LEAVE_581
    assert _lift_485(head + "ldr x3, [x15]\n" + tail)[-1] == "return x1;"
    for store in ("str x3, [x15]", "str x3, [x15, #-8]!", "stp x3, x4, [x15, #8]",
                  "st1 {v0.16b}, [x15]", "str w3, [x15]"):
        got = _lift_485(head + store + "\n" + tail)
        assert got[-2:] == ["var t0 = (FP - 8).field_0x0;", "return t0;"], (store, got)
    got = _lift_485(_FRAME_581 + "add x15, x15, x2\nldr x4, [x15]\n"
                    "stur x0, [x29, #-0x18]\nadd x0, x3, x4\n" + _LEAVE_581)
    assert got == ["x15 = SP + x2;", "var t0 = x15.field_0x1;", "return x3 + t0;"], got


def test_guard_sp_moved_by_a_constant_reads_as_it_did():
    """The guards for #581. A frame size no immediate holds is loaded into x17 and
    subtracted (AddImmediate), or is whole pages; and an inner frame's pop, an argument
    drop, a catch entry and the alignment before an FFI call move SP in the middle of a
    body. None is a line, and a slot is found across a constant one, in a register or
    not."""
    size = "mov x17, #0x5010\n"
    for move, at in (("sub x15, x15, #0x5010", 0x5018),
                     (size + "sub x15, x15, x17", 0x5018),
                     (size + "sub x15, x15, x17\nadd x15, x15, x17", 8),
                     ("mov x17, #0x10\nmovk x17, #1, lsl #16\nsub x15, x15, x17",
                      0x10018), ("sub x15, x15, #5, lsl #12", 0x5008)):
        got = _lift_485(_FRAME_581 + f"str x1, [x15, #8]\n{move}\n"
                        f"ldr x0, [x15, #{at:#x}]\n" + _LEAVE_581)
        assert got == ["return x1;"], (move, got)
    # Not a constant on every way in, or not past a call, which may change x17.
    got = _lift_485("mov x17, #8\ncbz x1, J\nmov x17, #16\nJ:\nsub x15, x15, x17\n"
                    "ldr x0, [x15]\nret")
    assert "x15 = SP - t0;" in got, got
    got = _lift_485("mov x17, #8\nbl #0x9000\nsub x15, x15, x17\nldr x0, [x15]\nret")
    assert "x15 = SP - x17_unknown;" in got, got
    align = "and x15, x15, #0xfffffffffffffff0\n"
    for rows, want in (
            ("str x1, [x15, #-8]!\nbl #0x9000\nadd x15, x15, #8\nldr x0, [x15, #8]\n",
             "(FP - 24).field_0x0"),
            ("str x29, [x15, #-8]!\nmov x29, x15\n" + align + "blr x9\nmov x15, x29\n"
             "ldr x29, [x15], #8\nldr x0, [x15]\n", "(FP - 32).field_0x0"),
            ("sub x15, x29, #0x20\nldr x0, [x15]\n", "SP.field_0x0"),
            (align + "ldr x0, [x15]\n", "SP.field_0x0")):
        got = _lift_485(_FRAME_581 + rows + _LEAVE_581)
        assert got[-2:] == [f"var t0 = {want};", "return t0;"], (rows, got)
        assert not any("x15" in ln for ln in got), got


def test_a_slot_holding_such_a_name_reads_as_memory_where_its_value_is_not_known():
    """A guard for #575: where a block no edge reaches writes x5 and jumps into the body,
    and where the loop writes the register x5 came from, the slot past the loop is not
    known to hold what x5 came in with."""
    _needs_capstone()
    arm = "mov x5, x2\nldur x4, [x29, #-8]\nb LT\n"
    for rows in (("x22", "", arm), ("x2", "mov x2, x6\n", "")):
        got = _lift_485(_KEPT_575 % rows)
        at = next(i for i, ln in enumerate(got) if "(FP - 16).field_0x0;" in ln)
        name = got[at].split()[1]
        assert got[at + 1] == f"x1.field_0x8 = {name};", got
