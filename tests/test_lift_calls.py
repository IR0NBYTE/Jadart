"""Tier 3: calls, receivers and results."""
import re
import sys

import jadart

from helpers import (
    _BARRIER_509, CLEAN, _CUT_509, _DISPATCH_358, _FAR_427, _FOLDS, _FRAME_580, _KEPT_509,
    _LOOP_574, _NORETURN_594, OBF, _POOL_358, _POOL_509, _POP_BOX, _PUSH3_358, _PUSH_BOX,
    _REGS_358, _SMI_509, _STORE_509, _SWITCH_427, _SWITCH_RUN_581, _THREAD_509, _TWO_580,
    _VALUE_425, _WAYS_425, _ann, _box_room, _callee_358, _dispatch_rows, _lift_358,
    _lift_485, _lift_asm, _lift_pooled_509, _lift_rows, _local_x4_426, _lost,
    _needs_capstone, _no_gotos_425, _noted_509, _ordinary_346, _pool_358, _reads_frame,
    _rows_noted_425, _signed_408, _spilled_579, _stc_pool_map, _stc_rows, _switch_427,
)


def test_a_call_result_is_named_when_something_reads_it():
    # `bl f` leaves its result in x0. The lifter recorded that by putting the bare string
    # "x0" in the register map, so every later use printed a machine register and nothing
    # in the output connected the value being returned to the call that produced it.
    import re
    body = _lift_asm([("bl", "#0x40"), ("ldur", "x1, [x0, #7]"), ("ldur", "x2, [x0, #0xf]"),
                      ("add", "x0, x1, x2"), ("ret", "")])
    assert "x0" not in body, body
    m = re.search(r"var (t\d+) = sub_0x40\(\.\.\.\);", body)
    assert m, body
    assert f"return {m.group(1)}.field_0x8 + {m.group(1)}.field_0x10;" in body, body
    # One reader on the very next line needs no name at all: the value crosses no
    # statement, so folding it there reorders nothing and duplicates nothing.
    body = _lift_asm([("bl", "#0x40"), ("ret", "")])
    assert body.strip() == "return sub_0x40(...);", body
    # A result nothing reads does not grow a variable nobody uses.
    body = _lift_asm([("bl", "#0x40"), ("mov", "x0, #1"), ("ret", "")])
    assert "var " not in body and "sub_0x40(...);" in body, body


def test_an_overwritten_receiver_does_not_read_back_as_this():
    # _merge dropped a register the two arms disagreed about by OMITTING it, and an
    # omitted register falls back to the receiver alias. So an instance method whose
    # then-arm overwrote x1 printed `this.field_0x8` afterwards, on a path where x1 is
    # provably not this. A disagreement is a fact about the register and the map has to
    # hold it, not leave a gap for something else to fill.
    from jadart.expr import lift_function
    rows = [("cbz", "x2, #0xc"), ("mov", "x1, #5"), ("b", "#0x10"),
            ("mov", "x3, #1"), ("ldur", "x0, [x1, #7]"), ("ret", "")]
    body = "\n".join(lift_function([(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)],
                                   receiver={"x1": "this"}))
    assert "this.field_0x8" not in body, body
    # ...and not as the x1 it came in with either, which is what `this` is: the join
    # has a name, x1 on the way that kept it and 5 on the other (#409).
    assert "x1.field_0x8" not in body, body
    assert [ln.strip() for ln in body.splitlines()] == [
        "var t0 = x1;", "if (x2 != 0) {", "t0 = 5;", "}", "return t0.field_0x8;"], body


def test_a_call_does_not_leave_the_values_it_destroyed_behind_it():
    # `_CALL_CLOBBERS` says what a call takes with it, kDartVolatileCpuRegs, R0-R14 plus
    # every V register but VTMP, and liveness has read it that way for a while. The VALUE
    # map did not: a call reset x0 and nothing else, so anything the state knew about
    # x1-x14 or d0-d30 walked through the call that destroyed it and was printed on the
    # far side as though it had survived. A wrong value, not a missing one.
    from jadart.expr import lift_function

    # an integer register: 5 cannot still be in x9 once the callee has run.
    body = _lift_asm([("mov", "x9, #5"), ("bl", "#0x40"), ("mov", "x0, x9"), ("ret", "")])
    assert "return 5;" not in body, body
    # Not `x9` either: the call DEFINES what it clobbered, so what it left in x9 has a
    # name of its own rather than the register's, which read as the entry x9 (#176).
    assert "return x9_unknown;" in body, body

    # a float register, which had no invalidation at all: `_result` only ever names the
    # INTEGER return register, so d0 kept its pre-call value across every call.
    body = _lift_asm([("fmov", "d0, #1.0"), ("bl", "#0x40"), ("fmov", "d1, d0"),
                      ("ret", "")])
    assert "1.0" not in body.split("bl", 1)[-1].split("sub_0x40", 1)[-1], body

    # the receiver alias, which is the worse spelling: a register the state does NOT
    # describe falls back through `_leaf` to `this`, so x1 after a call printed the
    # receiver on a path where x1 is whatever the callee left there.
    body = "\n".join(lift_function(
        [(i * 4, mn, op, "") for i, (mn, op) in enumerate(
            [("bl", "#0x40"), ("ldur", "x2, [x1, #7]"), ("ret", "")])],
        receiver={"x1": "this"}))
    assert "this.field_0x8" not in body, body

    # ...and a register the call does NOT clobber still says what it held. x19 is
    # kAbiPreservedCpuRegs, so dropping it would be honesty bought at the price of
    # everything the reader came for.
    body = _lift_asm([("mov", "x19, #5"), ("bl", "#0x40"), ("mov", "x0, x19"), ("ret", "")])
    assert "return 5;" in body, body

    # Arguments are read before the clobber, not after. They live in exactly the registers
    # the call is about to destroy, so the wrong order prints a bare register for every
    # argument of every call in the image.
    rows = [("mov", "x1, #7"), ("mov", "x2, #8"), ("bl", "#0x40"), ("ret", "")]
    body = "\n".join(lift_function(
        [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)],
        arity=lambda _pc: 2))
    assert "sub_0x40(7, 8)" in body, body


def _then_forget(rows):
    """`rows`, then a loop that calls and stores over half of [x29, #-0x10], after which
    the walk forgets that slot, then a reload of it to return. A name given to a spill
    in `rows` is then read by what `rows` print and by the write-back the loop's header
    prints for the slot (#582). The reload is from the register file the slot was
    stored from, as one from the other is no reload of it (#165)."""
    h = len(rows) + 1
    r = "d0" if any(op[:1] == "d" for _m, op in rows if "[x29, #-0x10]" in op) else "x0"
    return rows + [("mov", "x6, #0"), ("bl", "#0x100"), ("stur", "x6, [x29, #-0xc]"),
                   ("add", "x6, x6, #1"), ("cmp", "x6, #3"), ("b.lt", f"#{h * 4:#x}"),
                   ("ldur", f"{r}, [x29, #-0x10]"), ("ret", "")]


def test_a_spilled_field_is_named_where_it_is_stored_when_a_call_comes_between():
    """A frame slot keeps the TEXT of what was stored in it, so a field spilled before a
    call and reloaded after it printed as a fresh read of the field, which the callee may
    have rewritten. A concurrent modification guard, `length before == length after`,
    then reads as a field compared with itself (#64). The value gets its name at the
    store, and only when it reads memory and a reload after a call can see it."""
    guard = _lift_asm([("ldur", "w4, [x20, #0xb]"), ("stur", "x4, [x29, #-0x10]"),
                       ("bl", "#0x100"), ("ldur", "w0, [x20, #0xb]"),
                       ("ldur", "x2, [x29, #-0x10]"), ("cmp", "w0, w2"),
                       ("b.ne", "#0x24"), ("mov", "x0, #0"), ("ret", ""),
                       ("mov", "x0, #1"), ("ret", "")])
    lines = [ln.strip() for ln in guard.splitlines()]
    assert "if (x20.field_0xc == t0) {" in lines, guard
    assert lines.index("var t0 = x20.field_0xc;") < lines.index("sub_0x100(...);"), guard
    # The register it was stored from holds the same value and takes the same name, or
    # `_pin_call` names the one read a second time when that register outlives the call.
    once = _lift_asm([("ldur", "x19, [x20, #0xf]"), ("stur", "x19, [x29, #-0x10]"),
                      ("bl", "#0x100"), ("ldur", "x2, [x29, #-0x10]"),
                      ("add", "x0, x2, x19"), ("ret", "")])
    assert once.count("x20.field_0x10") == 1 and "return t0 + t0;" in once, once
    # ...and one value spilled to two slots by one `stp` is one name, not two. A pair of
    # 32-bit registers puts its second half four bytes on, where `_step` files it.
    pair = _lift_asm([("ldur", "w4, [x20, #0xb]"), ("stp", "x4, x4, [x29, #-0x10]"),
                      ("bl", "#0x100"), ("ldur", "x0, [x29, #-0x10]"),
                      ("ldur", "x1, [x29, #-0x8]"), ("add", "x0, x0, x1"), ("ret", "")])
    assert pair.count("var ") == 1 and "return t0 + t0;" in pair, pair
    pair = _lift_asm([("ldur", "w4, [x20, #0xb]"), ("ldur", "w5, [x20, #0xf]"),
                      ("stp", "w4, w5, [x29, #-0x10]"), ("bl", "#0x100"),
                      ("ldur", "w0, [x29, #-0xc]"), ("ret", "")])
    assert "var t0 = x20.field_0x10;" in pair and "return t0;" in pair, pair
    # A `ret` neither its callers nor its code decide falls back to the register written
    # last. Where that is d0, naming what d0 holds would claim it is returned, and a
    # function that allocates and fills an object returns x0: it prints the register.
    body = _lift_asm([("bl", "#0x100"), ("ldur", "d0, [x2, #7]"), ("fcmp", "d0, d0"),
                      ("stur", "d0, [x0, #7]"), ("ret", "")])
    assert body.splitlines()[-1].strip() == "return d0;", body

    # Only what needs it. Each of these spills the same field, and none of them has a
    # reload that a call stands in front of and that anything reads, so naming them would
    # be a declaration for nothing.
    from jadart.cfg import build_cfg
    from jadart.expr import Lifter, lift_function, strip_boilerplate

    def named(rows):
        """Whether `_slot_crossings` names a spill in `rows`, as (mnemonic, operands) or
        as annotated rows."""
        ann = [r if len(r) == 4 else (i * 4, r[0], r[1], "") for i, r in enumerate(rows)]
        blocks, entry = build_cfg(strip_boilerplate(ann), traps=())
        return bool(Lifter(blocks, entry=entry)._slot_crossings())
    for why, rows, want in (
            ("no call before the reload",
             [("ldur", "x0, [x29, #-0x10]"), ("ret", "")], "return x20.field_0xc;"),
            ("the reload is overwritten unread",
             [("bl", "#0x100"), ("ldur", "x2, [x29, #-0x10]"), ("mov", "x0, #3"),
              ("ret", "")], "return 3;"),
            ("the slot is stored again first",
             [("bl", "#0x100"), ("mov", "x5, #3"), ("stur", "x5, [x29, #-0x10]"),
              ("ldur", "x0, [x29, #-0x10]"), ("ret", "")], "return 3;"),
            ("a stub call is no call: it keeps the heap",
             [("bl", "#0x100"), ("ldur", "x0, [x29, #-0x10]"), ("ret", "")], None),
            # The walk forgets a slot after a loop that stores over part of it, so the
            # reload prints the register and the name would be read by nothing.
            ("the reload prints as the register",
             [("mov", "x6, #0"), ("bl", "#0x100"), ("stur", "x6, [x29, #-0xc]"),
              ("add", "x6, x6, #1"), ("cmp", "x6, #3"), ("b.lt", "#0xc"),
              ("ldur", "x0, [x29, #-0x10]"), ("ret", "")], "return x0;")):
        rows = [("ldur", "w4, [x20, #0xb]"), ("stur", "x4, [x29, #-0x10]")] + rows
        ann = [(i * 4, mn, op, "  ; -> _iso_stub_AllocateArrayStub"
                if want is None and mn == "bl" else "")
               for i, (mn, op) in enumerate(rows)]
        body = "\n".join(lift_function(ann))
        assert not re.search(r"\{\n\s*\}", body), (why, body)
        if "prints as" in why:
            # The reload says the read now instead of keeping x0, which read as the value
            # the function came in with (#198). The name comes from there and not from
            # `_slot_crossings`, which is what this case is about and what the assertion
            # on `named` below still checks.
            m = re.search(r"var (t\d+) = \(FP - 16\)\.field_0x0;", body)
            assert m and f"return {m.group(1)};" in body, (why, body)
            # Two names now. The call declares what it left in x6, which the loop reads
            # again, where a bare x6 read as the value the function came in with (#176).
            # The spill is still not named, which is what this case is for, so that is
            # what the second assertion says; the numbers move with whoever mints first.
            # The field is read once, by the write-back the loop's header prints before
            # the loop stores over half the slot (#582), and no call comes before that.
            assert "var t" not in body.split("(FP - 16).field_0x0 = x20.field_0xc;")[0], (
                why, body)
            assert body.count("x20.field_0xc") == 1, (why, body)
            assert body.count("var ") == 2 and "var x6_unknown;" in body, (why, body)
        else:
            assert "var " not in body, (why, body)
            assert "return " + ("x20.field_0xc;" if want is None else want[7:]) in body, (
                why, body)
        # Not named at all, rather than named and then found unread; and the other way
        # round where the loop stores over the slot (#157).
        assert named(ann) == ("prints as" in why), why
    # The second spill is of a field of the first, and the loop stores over its slot.
    # A name read only by the declaration of another that nothing reads went with it;
    # now the loop's header writes the slot back (#582), which reads the first name
    # after the call, so it stays, declared before the call that may change the field.
    body = _lift_asm([("ldur", "w4, [x20, #0xb]"), ("stur", "x4, [x29, #-0x10]"),
                      ("bl", "#0x100"), ("ldur", "x2, [x29, #-0x10]"),
                      ("ldur", "w5, [x2, #0xb]"), ("stur", "x5, [x29, #-0x18]"),
                      ("mov", "x6, #0"), ("bl", "#0x100"), ("stur", "x6, [x29, #-0x14]"),
                      ("add", "x6, x6, #1"), ("cmp", "x6, #3"), ("b.lt", "#0x1c"),
                      ("ldur", "x0, [x29, #-0x18]"), ("ret", "")])
    # The reload at the end says the read it is rather than keeping x0, which read as
    # the value the function came in with (#198).
    lines = [ln.strip() for ln in body.splitlines()]
    assert lines[:3] == ["var t0 = x20.field_0xc;", "sub_0x100(...);",
                         "(FP - 24).field_0x0 = t0.field_0xc;"], body
    assert "x2.field_0xc" not in body, body
    m = re.search(r"var (t\d+) = \(FP - 24\)\.field_0x0;", body)
    assert m and f"return {m.group(1)};" in body, body
    assert named([("ldur", "w4, [x20, #0xb]"), ("stur", "x4, [x29, #-0x10]"),
                  ("bl", "#0x100"), ("ldur", "x2, [x29, #-0x10]"),
                  ("ldur", "w5, [x2, #0xb]"), ("stur", "x5, [x29, #-0x18]"),
                  ("mov", "x6, #0"), ("bl", "#0x100"), ("stur", "x6, [x29, #-0x14]"),
                  ("add", "x6, x6, #1"), ("cmp", "x6, #3"), ("b.lt", "#0x1c"),
                  ("ldur", "x0, [x29, #-0x18]"), ("ret", "")])
    # Each arm spills its own field, the join forgets the slot they disagree on, and the
    # names are read by nothing. Where a name is all its arm holds it stays, not leaving
    # the arm empty; lifting again without the names instead printed the field read again
    # after the call, `x20.field_0x48 = x20.field_0x10`, where the machine stores the
    # value from before it. Without the frame address in x9 the join names the slot, and
    # each arm sets that name to its own (#572).
    for rows, sole in (
            ([("cbz", "x1, #0x1c"), ("ldur", "w4, [x23, #0xb]"),
              ("stur", "x4, [x29, #-0x10]"), ("str", "x5, [x24, #7]"), ("b", "#0x24"),
              ("ldur", "w4, [x23, #0xf]"), ("stur", "x4, [x29, #-0x10]")],
             "var t1 = x23.field_0x10;"),
            ([("cbz", "x1, #0x1c"), ("ldur", "w4, [x23, #0xb]"),
              ("stur", "x4, [x29, #-0x10]"), ("b", "#0x28"), ("nop", ""),
              ("ldur", "w4, [x23, #0xf]"), ("stur", "x4, [x29, #-0x10]"),
              ("str", "x5, [x24, #7]")], "var t0 = x23.field_0xc;")):
        rows = [("ldur", "w4, [x20, #0xb]"), ("stur", "x4, [x29, #-0x10]"), *rows,
                ("bl", "#0x100"), ("ldur", "x0, [x29, #-0x10]")]
        body = _lift_asm(rows + [("ret", "")])
        assert "t2 = t0;" in body and "t2 = t1;" in body and "return t2;" in body, body
        assert "var t0 = x23.field_0xc;" in body and sole in body, body
        body = _lift_asm(rows + [("sub", "x9, x29, #0x20"), ("ret", "")])
        assert not re.search(r"\{\n\s*\}", body), body
        # The join forgot the slot, so the reload says the read rather than keeping x0,
        # which read as the value the function came in with (#198).
        m = re.search(r"var (t\d+) = \(FP - 16\)\.field_0x0;", body)
        assert m and f"return {m.group(1)};" in body, body
        # Two names: the arm's, and the reload after the call, which says the read it
        # is rather than keeping x0 (#198).
        assert body.count("var ") == 2 and sole in body, body
    rows = [("ldur", "x2, [x20, #0xf]"), ("stur", "x2, [x29, #-0x18]"),
            ("ldur", "x5, [x20, #0x17]"), ("cbz", "x5, #0x1c"),
            ("ldur", "x2, [x20, #7]"), ("bl", "#0x100"), ("b", "#0x24"),
            ("ldur", "x3, [x20, #0xf]"), ("stur", "x3, [x29, #-0x18]"),
            ("ldur", "x24, [x29, #-0x18]"), ("bl", "#0x100"),
            ("ldur", "x3, [x29, #-0x18]"), ("stur", "x3, [x20, #0x47]")]
    body = _lift_asm(rows + [("ret", "")])
    assert "t2 = t0;" in body and "t2 = t1;" in body, body
    assert "x20.field_0x48 = t2;" in body, body
    body = _lift_asm(rows + [("sub", "x9, x29, #0x20"), ("ret", "")])
    assert _reads_frame(body.splitlines(), "x20.field_0x48"), body
    # ...and what a declaration that stays reads stays with it.
    body = _lift_asm([("ldur", "w4, [x20, #0xb]"), ("stur", "x4, [x29, #-0x10]"),
                      ("bl", "#0x100"), ("cbz", "x1, #0x24"),
                      ("ldur", "x2, [x29, #-0x10]"),
                      ("ldur", "w5, [x2, #0xb]"), ("stur", "x5, [x29, #-0x18]"),
                      ("b", "#0x30"), ("nop", ""), ("ldur", "w5, [x23, #0xb]"),
                      ("stur", "x5, [x29, #-0x18]"), ("str", "x6, [x24, #7]"),
                      ("bl", "#0x100"), ("ldur", "x0, [x29, #-0x18]"), ("ret", "")])
    # The two calls declare what they left in the registers the arms read, so the second
    # spill's name takes the number after those (#176); that it reads the first is the
    # point, so match the shape rather than the number.
    assert "var t0 = x20.field_0xc;" in body, body
    assert re.search(r"var t\d+ = t0\.field_0xc;", body), body
    # A name whose one printed use is the statement right after the store says no more
    # than the field did, and folds back into it like a call's result does. The arm that
    # calls stores over half the slot, so the join forgets it; a loop doing that now has
    # its header write the slot back (#582), which would be a second use.
    rows = [("ldur", "w4, [x20, #0xb]"), ("stur", "x4, [x29, #-0x10]"),
            ("cbz", "x4, #0x18"), ("bl", "#0x200"), ("mov", "x6, #0"),
            ("stur", "x6, [x29, #-0xc]"), ("bl", "#0x100"),
            ("ldur", "x0, [x29, #-0x10]"), ("ret", "")]
    body = _lift_asm(rows)
    # The guard still folds the field back into the condition. The one name is the
    # reload at the end, which says the read it is rather than keeping x0 (#198).
    assert "if (x20.field_0xc != 0) {" in body, body
    assert body.count("var ") == 1, body
    assert re.search(r"var (t\d+) = \(FP - 16\)\.field_0x0;\n\s*return \1;", body), body
    assert named(rows)
    # In brackets where it is more than one term, whatever the operator: `t0 * x6` is not
    # `a + 1 * x6`, and the precedence table holds no `/` or `>>>` to ask; see the CPU
    # check of these below.
    for rows, want in _FOLDS:
        body = _lift_asm(rows + [("bl", "#0x100"), ("ret", "")])
        # Nothing reads the slot again, so the fold is not named.
        assert want in body and "var " not in body, (want, body)
        # `_then_forget` names it at the store, as a reload after the call can see it.
        # The loop's header now writes the slot back before the loop stores over half of
        # it (#582), and that reads the name, so it stays: printing the fold twice would
        # read the field again after a store that may have changed it.
        body = _lift_asm(_then_forget(rows))
        m = re.search(r"var (t\d+) = [^;]+;", body)
        assert m and f"(FP - 16).field_0x0 = {m[1]};" in body, (want, body)
        assert body.index(m[0]) < body.index("(FP - 16).field_0x0 =") < body.index(
            "while (true)"), (want, body)
        assert re.search(r"var (t\d+) = \(FP - 16\)\.field_0x0;\n\s*return \1;",
                         body), (want, body)
        assert named(_then_forget(rows)), want
    # ...and a value that reads no memory cannot be changed by the callee.
    body = _lift_asm([("add", "x4, x19, #1"), ("stur", "x4, [x29, #-0x10]"),
                      ("bl", "#0x100"), ("ldur", "x0, [x29, #-0x10]"), ("ret", "")])
    assert "return x19 + 1;" in body and "var " not in body, body


def test_a_spill_passed_to_a_call_counts_as_read():
    """Liveness says a direct call reads no register, and a reload that only feeds a call
    looked unread, so its slot kept no name: `handleMessage` passed a spilled field on as
    an argument, and the argument printed as a fresh read of the field after the calls in
    between (#64). The printed arguments are what the reader reads: the registers of a
    call whose arity is known, and x0 for a throw."""
    from jadart.expr import lift_function
    spill = [("ldur", "w4, [x20, #0xb]", ""), ("stur", "x4, [x29, #-0x10]", ""),
             ("bl", "#0x100", "")]

    def lift(rows, arity=None):
        ann = [(i * 4, mn, op, note) for i, (mn, op, note) in enumerate(spill + rows)]
        return "\n".join(lift_function(ann, arity=arity))
    call = [("ldur", "x1, [x29, #-0x10]", ""), ("bl", "#0x200", ""), ("ret", "", "")]
    body = lift(call, arity=lambda pc: 1 if pc == 0x200 else None)
    assert "var t0 = x20.field_0xc;" in body and "sub_0x200(t0)" in body, body
    body = lift([("ldur", "x0, [x29, #-0x10]", ""),
                 ("bl", "#0x300", "  ; -> _iso_stub_ThrowStub"), ("ret", "", "")])
    assert "var t0 = x20.field_0xc;" in body and "throw t0;" in body, body
    # A call that prints `(...)` reads nothing the reader can see: one whose arity is not
    # known, and one to a stub, which `_call_args` never spells out.
    body = lift(call, arity=lambda pc: None)
    assert "var " not in body and "sub_0x200(...)" in body, body
    from jadart.cfg import build_cfg
    from jadart.expr import Lifter, strip_boilerplate
    for note, named in (("  ; -> stub Foo", False), ("  ; -> foo", True)):
        rows = spill + [("ldur", "x1, [x29, #-0x10]", ""), ("bl", "#0x200", note),
                        ("ret", "", "")]
        ann = [(i * 4, mn, op, n) for i, (mn, op, n) in enumerate(rows)]
        blocks, entry = build_cfg(strip_boilerplate(ann), traps=())
        lifter = Lifter(blocks, entry=entry, arity=lambda pc: 1)
        assert bool(lifter._slot_crossings()) == named, note


def test_no_field_is_compared_with_itself_after_a_call_on_the_clean_fixture():
    """The spill pattern of #64 in the clean fixture, beyond `forEach`: `_filterWhere`
    keeps a field in a slot across the predicate call and `updateChildren` across a
    child update, and each then compared the field with itself. Both print the value
    from before the call against the one after it now."""
    _needs_capstone()
    from jadart.disasm import (load_instructions, disassemble_range, build_pool_map,
                               function_name_by_pc)
    from jadart.expr import lift_function, make_arity_resolver
    image, fr, _hdr = load_instructions(CLEAN)
    p2n = function_name_by_pc(image, fr)
    pm, ar = build_pool_map(fr), make_arity_resolver(image)
    seen = set()
    for cr in image.all_ranges:
        name = p2n.get(cr.pc_offset) or ""
        if name.split("@")[0] not in ("forEach", "_filterWhere", "updateChildren"):
            continue
        dis = disassemble_range(image, cr)
        if not dis:
            continue
        body = "\n".join(lift_function(_ann(image, dis, p2n, pm), pm,
                                       receiver={"x1": "this"}, arity=ar))
        seen.add(name.split("@")[0])
        for a, b in re.findall(r"\(([^()]+) [=!]= ([^()]+)\)", body):
            assert a != b or "field_" not in a, (
                f"{name} at 0x{cr.pc_offset:x} compares {a!r} with itself:\n{body}")
    assert seen == {"forEach", "_filterWhere", "updateChildren"}, seen


def test_a_call_that_cannot_return_ends_its_block():
    """A `bl` to a stub that throws gets no fall-through, so the structurer cannot render
    a path the machine never takes (#234).

    Nothing in a `bl` says the callee does not come back, so the lift hands the addresses
    over (`_path_ends`) and `build_cfg` ends those blocks the way it ends one at a trap
    (#57). What was reached only through the old edge is still placed, as its own labelled
    section, so a callee wrongly taken for one that never returns hides no code."""
    from jadart.cfg import TRAPS, build_cfg
    from jadart.expr import _path_ends, lift_function
    throw = "  ; -> _iso_stub_NullCastErrorSharedWithoutFPURegsStub"
    rows = [("cbz", "x0, #0x8"), ("bl", "#0x100", throw), ("bl", "#0x100", throw),
            ("mov", "x0, #1"), ("ret", "")]
    ann = [(i * 4, r[0], r[1], r[2] if len(r) > 2 else "") for i, r in enumerate(rows)]
    blocks, _entry = build_cfg(ann, traps=TRAPS, ends=_path_ends(ann))
    assert [(a, b.succ, b.ends_path) for a, b in sorted(blocks.items())] == [
        (0x0, [0x8, 0x4], False), (0x4, [], True), (0x8, [], True), (0xc, [], False)]
    # Without the addresses the throw falls through to the next throw, and the code after
    # it is not even a block of its own: that is what main rendered as running next.
    kept, _e = build_cfg(ann, traps=TRAPS)
    assert kept[0x4].succ == [0x8] and not kept[0x4].ends_path
    assert 0xc not in kept
    # Each arm throws, nothing is printed under either, and the tail nothing reaches is
    # still there under its own label, and under the note that says so (#266).
    from jadart.cfg import UNREACHED
    assert [ln.strip() for ln in lift_function(ann)] == [
        "if (x0 != 0) {", "throw NullCastError();", "} else {",
        "throw NullCastError();", "}", "// " + UNREACHED, "L_0xc:", "return 1;"]


def test_a_caller_reading_the_result_says_which_register_it_is():
    # make_return_resolver reads the code after each `bl` for the first of x0 and d0 it
    # touches (#115). Only a READ counts, and only before anything else could have put
    # a value there.
    from jadart.expr import _read_after_call as after

    def rows(*pairs):
        return [(i * 4, mn, op) for i, (mn, op) in enumerate(pairs)]
    assert after(rows(("fadd", "d1, d0, d2"))) == "d0"
    assert after(rows(("mov", "x1, x0"))) == "x0"
    assert after(rows(("cbz", "x0, #0x40"))) == "x0"            # read before it branches
    assert after(rows(("mov", "x0, #1"), ("fadd", "d1, d0, d2"))) == "d0"
    assert after(rows(("eor", "v0.16b, v0.16b, v0.16b"), ("mov", "x1, x0"))) == "x0"
    assert after(rows(("ret", ""), ("mov", "x1, x0"))) is None  # handed straight back
    assert after(rows(("blr", "x0"))) == "x0"                   # a closure it returned
    got = after(rows(("mov", "x0, #1"), ("mov", "x1, x0"), ("fadd", "d1, d0, d2")))
    assert got == "d0", got                     # x0 read after it was written: not a vote
    assert after(rows(("b", "#0x40"), ("mov", "x1, x0"))) is None
    assert after(rows(("b.ne", "#0x40"), ("mov", "x1, x0"))) is None
    assert after(rows(("tbz", "w1, #0, #0x40"), ("mov", "x1, x0"))) is None
    assert after(rows(("bl", "#0x40"), ("mov", "x1, x0"))) is None
    assert after(rows((".word", "0xffffffff"), ("mov", "x1, x0"))) is None
    assert after(rows(("mov", "x0, #1"), ("fmov", "d0, #1.0"), ("mov", "x1, x0"))) is None
    assert after(rows(("stp", "d0, x0, [x15, #-0x10]!"))) is None   # both: says nothing


def test_the_callers_of_real_functions_say_what_they_return():
    # On the clean fixture (3.12.2), against what main printed (#115). `Rect.topRight`
    # (0x2c30d0) allocates its Offset and printed the last field stored into it, and
    # `MatrixUtils.getAsTranslation` (0x19b324) does the same on one path
    # and returns null on the other, where a double it compared is still in d0: its own
    # code cannot say which register comes back, and the callers, which read x0, do. It
    # printed `return d0;`. `Threshold.transformInternal` (0x28a76c) returns 0.0 or 1.0
    # in V0 and printed `return x0;`; its `ret` is now d0. The value prints as a bare
    # `d0` until the lifter models the `eor v0.16b` that zeroes it (#114).
    _needs_capstone()
    import contextlib
    import io
    from jadart import cli
    from jadart.disasm import load_instructions
    from jadart.expr import make_return_resolver
    from jadart.program import decompile_class
    image, _fr, _hdr = load_instructions(CLEAN)
    at = image.anchor_va
    res = make_return_resolver(image)
    assert res(0x2c30d0 - at) == "x0" and res(0x19b324 - at) == "x0"
    assert res(0x16b460 - at) == "d0"                 # _adjustMaxWidth
    assert res(0x28a76c - at) is None                 # nothing calls it directly
    assert res(0x2d5d4c - at) is None     # a stub that gives registers back: 19 callers
                                          # read d0 after it, and one reads x0
    assert res(len(image.text) + 64) is None          # an address in no function

    top = jadart.decompile(CLEAN, "0x2c30d0")[0]["body"]
    # `new Offset()` rather than `sub_0x...()`: the stub it allocates through is a Code
    # object the snapshot says the Offset class owns, which is where the name comes
    # from now (#240). What this test is about, which register the result comes back
    # in, is the same question either way.
    alloc = re.compile(r"var (t\d+) = new [A-Za-z0-9_$@]+\(\);")
    made = next(m for m in map(alloc.match, top) if m)
    assert top[-1] == f"return {made.group(1)};", top
    from jadart.cfg import build_cfg
    from jadart.disasm import build_pool_map, disassemble_range, function_name_by_pc
    from jadart.expr import _return_registers, strip_boilerplate
    p2n, pm = function_name_by_pc(image, _fr), build_pool_map(_fr)
    cr = next(c for c in image.all_ranges if c.pc_offset == 0x28a76c - at)
    blocks, entry = build_cfg(strip_boilerplate(
        _ann(image, disassemble_range(image, cr), p2n, pm)), traps=())
    regs = _return_registers(blocks, entry)
    assert regs and set(regs.values()) == {"d0"}, regs

    # Every surface that lifts asks the callers: the API, `lift`, and `decompile`.
    def made_and_returned(lines):
        got = [ln.strip() for ln in lines]
        made = [m.group(1) for ln in got for m in [re.match(r"var (t\d+) = new ", ln)]
                if m]
        rets = [ln for ln in got if ln.startswith("return ")]
        return made, rets
    made, rets = made_and_returned(jadart.decompile(CLEAN, "0x19b324")[0]["body"])
    assert rets == [f"return {made[-1]};", "return NULL;"], rets
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        assert cli.main(["lift", CLEAN, "0x19b324"]) == 0
    made, rets = made_and_returned(out.getvalue().splitlines())
    assert rets == [f"return {made[-1]};", "return NULL;"], rets
    body = re.search(r"getAsTranslation\([^)]*\) \{[^\n]*\n(.*?)\n  \}",
                     decompile_class(CLEAN, "MatrixUtils"), re.S)
    made, rets = made_and_returned(body.group(1).splitlines())
    assert rets == [f"return {made[-1]};", "return NULL;"], rets
    # ...and `ffi --full`, whose lifts no fixture reaches: it has no FFI library.
    import inspect
    assert "returns=returns" in inspect.getsource(cli.cmd_ffi)

    # The site index is bounded per function, in memory too: a crafted image can put
    # every word into calls to one function. A function past the bound is read not at
    # all rather than in part.
    import array
    import jadart.expr as E
    longest = [0]

    class Sites(array.array):
        def append(self, v):
            super().append(v)
            longest[0] = max(longest[0], len(self))
    old, real = E._MAX_SITES, array.array
    E._MAX_SITES, array.array = 0, Sites
    try:
        assert make_return_resolver(image)(0x16b460 - at) is None
    finally:
        E._MAX_SITES, array.array = old, real
    assert longest[0] == 1, longest
    # And it is arm64's question: another target is not read as one.
    import types
    from jadart.disasm import CodeRange
    other = types.SimpleNamespace(arch=types.SimpleNamespace(name="arm"),
                                  all_ranges=[CodeRange(0, 64, -1)])
    assert make_return_resolver(other)(0) is None

    # A made-up image for what the fixture cannot show. A backward call (a negative
    # offset) is still a call; an address in no function belongs to none; a caller is
    # read only up to its own end, never into the function placed after it; and a word
    # that only shares a call's low bits is not one: `stur x0, [x27]` read as a `bl`
    # would land 0xd80 bytes on.
    def bl(pc, to):
        return 0x94000000 | (((to - pc) >> 2) & 0x3FFFFFF)
    RET, NOP, MOV_X1_X0, FMOV_D1_D0 = 0xD65F03C0, 0xD503201F, 0xAA0003E1, 0x1E604001
    words = [NOP] * 0x400
    for at, w in ((0x00, RET), (0x04, NOP),                         # A, called back
                  (0x40, bl(0x40, 0x00)), (0x44, MOV_X1_X0), (0x48, RET),   # B
                  (0x80, bl(0x80, 0x100)),                          # C, ends at its call
                  (0x84, FMOV_D1_D0), (0x88, RET),                  # E, after C
                  (0x100, RET), (0x104, NOP),                       # D, called by C
                  (0x180, 0xF8000360), (0x184, FMOV_D1_D0),         # F, stur x0, [x27]
                  (0xF00, RET), (0xF04, NOP)):                      # G, called by none
        words[at // 4] = w
    made_up = types.SimpleNamespace(
        arch=None, text=b"".join(w.to_bytes(4, "little") for w in words),
        all_ranges=[CodeRange(0x00, 8, -1), CodeRange(0x40, 12, -1),
                    CodeRange(0x80, 4, -1), CodeRange(0x84, 8, -1),
                    CodeRange(0x100, 8, -1), CodeRange(0x180, 8, -1),
                    CodeRange(0xF00, 8, -1)])
    res = make_return_resolver(made_up)
    assert res(0x00) == "x0" and res(0x04) == "x0"
    assert res(0x20) is None and res(0x100) is None and res(0xF00) is None
    # Ranges a crafted image makes overlap: the call sits where the range found for it
    # has already ended, and is skipped rather than ending the lift with a TypeError.
    words = [RET, NOP] + [NOP] * 13 + [NOP, NOP, bl(0x44, 0x00), MOV_X1_X0]
    made_up = types.SimpleNamespace(
        arch=None, text=b"".join(w.to_bytes(4, "little") for w in words),
        all_ranges=[CodeRange(0x00, 8, -1), CodeRange(0x3c, 16, -1),
                    CodeRange(0x40, 4, -1)])
    assert make_return_resolver(made_up)(0x00) is None


def test_a_field_pinned_across_a_call_is_pinned_by_its_recovered_name_too():
    """Recovering a field's name must not cost it the staleness pinning.

    `_pin` writes a memory-derived value out before a call, because the callee can store
    anywhere and the register map holds an EXPRESSION, not a result. What counts as
    memory-derived was written when every field printed as `field_0x8`, and fields.py now
    prints `this.balance` for exactly the fields the snapshot still names, so the ones we
    understand best would have been the ones left stale, and the rendering would silently
    have got worse the more names were recovered.

    Nothing on the 3.12.2 clean build shows it: 9,795 lines carry a recovered name, and
    none of the 58 call sites that hold a memory value across a call spells one. So this
    is the whole evidence for the widening, and it is written to fail on the pattern that
    only knew the byte offset."""
    from jadart.expr import lift_function

    rows = [("ldur", "x19, [x1, #7]"), ("bl", "#0x40"), ("add", "x0, x19, #1"), ("ret", "")]
    ann = [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)]

    def body(fields):
        return "\n".join(lift_function(ann, {}, receiver={"x1": "this"}, arch="arm64",
                                       fields=fields))

    offs = body(None)
    assert "var t0 = this.field_0x8;" in offs and "return t0 + 1;" in offs, offs

    named = body({8: "balance"})
    assert "var t0 = this.balance;" in named, (
        f"the same read, named, and it was not pinned across the call\n{named}")
    assert "return t0 + 1;" in named, (
        f"the return still reads the field after a call that could store to it\n{named}")


def test_a_call_clobbers_every_volatile_register():
    """constants_arm64.h:557-561: kDartVolatileCpuRegs is R0 through R14, and every V
    register except VTMP (V31) is volatile too. Modelling a call as defining only x0 was
    wrong in the unsafe direction: liveness then treated a post-call read of x5 as a read
    of the value the CALLER passed, so entry_arity turned it into an argument."""
    from jadart.expr import _def_use, _CALL_CLOBBERS
    for mn, op in (("bl", "#0x1234"), ("blr", "x16")):
        defs, _uses = _def_use(mn, op)
        for r in ("x0", "x5", "x14", "x16", "x17", "d0", "d30"):
            assert r in defs, f"{mn} does not clobber {r}"
        for r in ("x15", "x19", "x22", "x26", "x27", "x28", "d31"):
            assert r not in defs, f"{mn} wrongly clobbers preserved/reserved {r}"
    # and TMP/TMP2, x16 and x17, which a stub or a veneer may use (#137), and LR, which
    # the call itself writes (#162)
    assert len(_CALL_CLOBBERS) == 15 + 2 + 1 + 31 and "x30" in _CALL_CLOBBERS


def test_only_a_subtype_test_cache_call_answers_in_x7():
    """Guards for #490, which pass on main: the result stays in x0 where x3 holds an
    object of another class, where the row after the call compares x0 and not x7, and
    where the callee is no pool object's entry point, or the entry of a pool object
    that is no Code and no object of the vm snapshot, and where x3 was loaded ahead of
    another call or written again after its load. The slow path calls the same way
    with a cache in x3 and reads x0 next, and names x0."""
    bare = ["var x7_unknown;", "pool_0x10.field_0x8(...);", "if (x7_unknown != NULL) {"]
    assert _stc_rows([("ldr", "x3, [x27, #0x20]")])[:3] == bare
    assert _stc_rows([("ldr", "x3, [x27, #0x18]")], test="w0")[:2] == [
        "var x7_unknown;", "if (pool_0x10.field_0x8(...) != NULL) {"]
    assert _stc_rows([("ldr", "x3, [x27, #0x18]")],
                     call=[("ldur", "x30, [x1, #7]"), ("blr", "x30")])[:3] == [
        "var x7_unknown;", "x1.field_0x8(...);", "if (x7_unknown != NULL) {"]
    for slot in ("0x20", "0x18"):       # an object of another class, and the cache
        call = [("ldr", f"x30, [x27, #{slot}]"), ("ldur", "x30, [x30, #7]"),
                ("blr", "x30")]
        assert _stc_rows([("ldr", "x3, [x27, #0x18]")], call=call)[:3] == [
            "var x7_unknown;", f"pool_{slot}.field_0x8(...);",
            "if (x7_unknown != NULL) {"]
    assert _stc_rows([("ldr", "x3, [x27, #0x18]"), ("blr", "x9")])[:4] == [
        "(dynamic call)(...);"] + bare
    assert _stc_rows([("ldr", "x3, [x27, #0x18]"), ("mov", "x3, x1")])[:3] == bare
    slow = [("ldr", "x8, [x27, #0x10]"), ("ldr", "x3, [x27, #0x18]"),
            ("ldr", "x30, [x27, #0x10]"), ("ldur", "x30, [x30, #7]"), ("blr", "x30"),
            ("cmp", "w0, w22"), ("b.eq", "#0x24"), ("mov", "x0, #1"), ("ret", ""),
            ("mov", "x0, #0"), ("ret", "")]
    assert _lift_rows(slow, pool_map=_stc_pool_map())[0] == (
        "if (pool_0x10.field_0x8(...) != NULL) {")


def test_a_field_name_is_printed_for_the_receiver_and_nothing_else():
    # The whole honesty rule in one test. The snapshot names the class of ONE value in the
    # register file, the receiver, so that is the only base a name may be attached to.
    # A name on x3 would be a claim about which class x3 holds, which nothing states.
    from jadart.expr import lift_function
    rows = [("ldur", "x0, [x1, #7]"), ("ldur", "x2, [x3, #7]"),
            ("add", "x0, x0, x2"), ("ret", "")]
    ann = [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)]
    out = "\n".join(lift_function(ann, receiver={"x1": "this"}, fields={8: "balance"}))
    assert "this.balance" in out, out
    assert "x3.field_0x8" in out, out
    assert "this.field_0x8" not in out, out
    # and with no map at all the rendering is exactly what it always was
    plain = "\n".join(lift_function(ann, receiver={"x1": "this"}))
    assert "this.field_0x8" in plain and "balance" not in plain, plain


def test_guard_a_thr_call_no_brk_follows_still_prints_as_a_call():
    """The same call with a row other than a `brk` after it, or a row between it and the
    `brk`, prints as a call that returns: only a `brk` right after it says it does not
    (#594)."""
    for k, row in ((5, ("nop", "")), (4, ("mov", "x3, #3"))):
        rows = list(_NORETURN_594)
        if k == 5:
            rows[5] = row
        else:
            rows[5:5] = [row]       # mov after the call, then the brk
            rows[1] = ("tbz", "x2, #0x3f, #0x101c")
            rows[0] = ("cbz", "x4, #0x1024")
            rows[8] = ("b", "#0x1028")
        body = _lift_rows(rows, 0x1000)
        assert "THR.field_0x210(...);" in body, (row, body)
        assert not any(ln.startswith("throw") for ln in body), (row, body)


def test_a_code_object_called_through_lr_is_read_at_its_tagged_offset():
    """LR is the role of a return address, not of every value in x30 (#280).

    `_byte_off` kept x30 in the untagged roles by its name, so a load through it took no
    heap-object tag bias. From 3.3 on, AOT code calls a pool Code through LR
    (`Assembler::BranchLink`, `code_reg = FLAG_precompiled_mode ? LR : CODE_REG`):
    `ldr x30, [x27, #0x13e0]; ldur x30, [x30, #7]` reads Code+8, the entry point, and it
    printed `pool_0x13e0.field_0x7(...)` beside `pool_0x13e8.field_0x8(...)` for the
    same read through x8. A value the code put in LR is spelled as in any register."""
    lift = _lift_rows
    # The call, off the pool, off the thread and off a far pool entry.
    assert lift([("ldr", "x30, [x27, #0x10]"), ("ldur", "x30, [x30, #7]"),
                 ("blr", "x30"), ("ret", "")]) == ["return pool_0x10.field_0x8(...);"]
    assert lift([("ldr", "x30, [x26, #0xd0]"), ("ldur", "x30, [x30, #7]"),
                 ("blr", "x30"), ("ret", "")]) == \
        ["return THR.field_0xd0.field_0x8(...);"]
    assert lift([("add", "x30, x27, #9, lsl #12"), ("ldr", "x30, [x30, #0x7e8]"),
                 ("ldur", "x30, [x30, #7]"), ("blr", "x30"), ("ret", "")]) == \
        ["return pool_0x97e8.field_0x8(...);"]
    # A read into another register, a store through LR, and a value moved into it.
    got = lift([("ldr", "x30, [x27, #0x10]"), ("ldur", "x0, [x30, #7]"),
                ("stur", "x0, [x19, #7]"), ("ret", "")])
    assert "x19.field_0x8 = pool_0x10.field_0x8;" in got, got
    assert lift([("ldr", "x30, [x27, #0x10]"), ("stur", "x0, [x30, #7]"),
                 ("ret", "")])[0] == "pool_0x10.field_0x8 = x0;"
    assert lift([("mov", "x30, x1"), ("ldur", "x0, [x30, #7]"), ("ret", "")]) == \
        ["return x1.field_0x8;"]
    # A copy of the thread in LR is the thread, as in any register (#273).
    assert lift([("mov", "x30, x26"), ("ldr", "x0, [x30, #0x68]"), ("ret", "")]) == \
        ["return THR.field_0x68;"]


def test_a_call_whose_descriptor_is_not_read_or_not_met_prints_no_list():
    """#358: a descriptor's list is all of it or `...`. Each of these printed what was
    pushed as the whole list."""
    pool = _pool_358(*_POOL_358)
    load = lambda off: [("ldr", f"x4, [x27, #{off:#x}]")]
    two = _callee_358(None, ("x1", "x2"), desc=True)
    none = _callee_358(None, (), desc=True)
    call, no = [("bl", "#0x100")], ["return sub_0x100(...);"]
    # fewer words pushed than its size
    assert _lift_358(_REGS_358 + _PUSH3_358[1:] + load(0x10) + call, pool, two) == no
    # nothing shows the second register carries an argument: it could be a double
    assert _lift_358(_REGS_358[:1] + _PUSH3_358 + load(0x10) + call, pool,
                     _callee_358(None, ("x1",), desc=True)) == no
    # a register past the count carries one
    assert _lift_358(_REGS_358 + [("mov", "x3, #1")] + _PUSH3_358 + load(0x10) + call,
                     pool, two) == no
    assert _lift_358(_REGS_358 + _PUSH3_358 + load(0x10) + call, pool,
                     _callee_358(None, ("x1", "x2", "x3"), desc=True)) == no
    # an Array that is no descriptor, and x4 written from somewhere else
    assert _lift_358(_PUSH3_358 + load(0x30) + call, pool, none) == no
    assert _lift_358(_PUSH3_358 + [("mov", "x4, x0")] + call, pool, none) == no
    # a release whose convention nobody read
    assert _lift_358([("stp", "x22, x1, [x15]")] + load(0x38) + call, pool,
                     _callee_358(None, (), desc=True, convention=None)) == no
    # a callee that reads x4, and no descriptor loaded for it
    assert _lift_358([("stp", "x22, x1, [x15]")] + call, pool, none) == no
    # one of the VM's own descriptors, a base object: nothing is in a register, so a
    # register written for the call contradicts it
    assert _lift_358(_REGS_358 + _PUSH3_358 + load(0x18) + call, pool, none) == no
    # ...and with none written what was pushed is the list. (Passes on main: a guard.)
    assert _lift_358(_PUSH3_358 + load(0x18) + call, pool, none) == [
        "return sub_0x100(NULL, NULL, NULL);"]
    # a dispatch call whose first argument is not the receiver it prints as its base
    assert _lift_358([("mov", "x1, x0"), ("mov", "x9, #3"), ("stp", "x22, x9, [x15]")]
                     + load(0x38) + _DISPATCH_358, pool, two) == [
        "return x0.sel_0x40(...);"]


def test_a_switchable_call_is_read_from_its_whole_sequence():
    """Each part of EmitInstanceCallAOT's sequence is asked for, and a call that
    misses one is no switchable call: x4 set to 0 and unread, x0 loaded from an
    aligned slot at or above SP and kept, SP not moved after, and the call's register
    and x5 loaded by one `ldp` from the pool, near or through an `add` chain on PP,
    and kept. A runtime call sets x4 to its argument count, 0 with saved registers
    pushed in front of it, and is not one either."""
    def swap(rows, old, new):
        return [new if r == old else r for r in rows]

    def after(rows, mark, row):
        i = rows.index(mark) + 1
        return rows[:i] + [row] + rows[i:]
    recv, pair = ("ldr", "x0, [x15]"), ("ldp", "x5, x30, [x27, #0x40]")
    far = ("add", "x16, x16, #0xdc0")
    no = [None]
    for rows in (swap(_SWITCH_427, ("mov", "x4, #0"), ("mov", "x4, #1")),
                 after(_SWITCH_427, ("mov", "x4, #0"), ("mov", "x9, x4")),
                 swap(_SWITCH_427, recv, ("ldr", "x0, [x29, #0x10]")),
                 swap(_SWITCH_427, recv, ("ldr", "x0, [x15, #4]")),
                 swap(_SWITCH_427, recv, ("ldr", "x0, [x15, #-8]")),
                 swap(_SWITCH_427, recv, ("ldr", "x0, [x15, #8]!")),
                 after(_SWITCH_427, recv, ("mov", "x0, x16")),
                 after(_SWITCH_427, recv, ("str", "x1, [x15, #-8]!")),
                 swap(_SWITCH_427, pair, ("ldp", "x6, x30, [x27, #0x40]")),
                 swap(_SWITCH_427, pair, ("ldp", "x30, x6, [x27, #0x40]")),
                 swap(_SWITCH_427, pair, ("ldp", "x5, x30, [x26, #0x40]")),
                 after(_SWITCH_427, pair, ("mov", "x30, x1")),
                 after(_SWITCH_427, pair, ("mov", "x5, x1")),
                 swap(_SWITCH_427, ("blr", "x30"), ("blr", "x16")),
                 swap(_FAR_427, ("add", "x16, x27, #1, lsl #12"),
                      ("add", "x16, x29, #1, lsl #12")),
                 after(_FAR_427, far, ("mov", "x16, x1")),
                 [("str", "x16, [x15, #-8]!"), ("ldr", "x5, [x26, #0x100]"),
                  ("mov", "x4, #0"), ("ldr", "x30, [x26, #0x210]"), ("blr", "x30")]):
        assert _switch_427(rows) == no, rows
    # a direct call is never one
    assert _switch_427(_SWITCH_427[:-2] + [("bl", "#0x100")]) == no


def test_a_switchable_call_lists_nothing_across_a_hidden_move_of_sp():
    """strip_boilerplate blanks `add x15, x15, #8` and `sub x15, x15, #8`, and a move
    of SP so hidden after the first push put the words or the receiver load somewhere
    other than the rows say: `pool_0x48(33, 40)` while x0 held 40. Such a list is not
    known. A blanked row before anything was pushed, a frame's or one before the call
    in front, changes nothing."""
    pool = _pool_358(*_POOL_358)
    no = ["return pool_0x48(...);"]
    pair = [("ldp", "x5, x30, [x27, #0x40]"), ("blr", "x30")]
    up = [("mov", "x16, #0x21"), ("str", "x16, [x15, #0x10]"), ("mov", "x16, #0x28"),
          ("str", "x16, [x15, #8]"), ("mov", "x4, #0"), ("ldr", "x0, [x15, #8]"),
          ("add", "x15, x15, #8")] + pair
    down = [("mov", "x16, #0x21"), ("str", "x16, [x15, #8]"), ("mov", "x4, #0"),
            ("ldr", "x0, [x15, #8]"), ("sub", "x15, x15, #8"),
            ("str", "x17, [x15]")] + pair
    first = [("mov", "x16, #0x21"), ("str", "x16, [x15, #0x10]"), ("mov", "x16, #0x28"),
             ("str", "x16, [x15, #8]"), ("add", "x15, x15, #8"), ("mov", "x4, #0"),
             ("ldr", "x0, [x15, #8]")] + pair
    for ar in (_callee_358(None, convention="stack"), _callee_358(None)):
        assert _lift_358(up, pool, ar) == no
        assert _lift_358(down, pool, ar) == no
        assert _lift_358(first, pool, ar) == no
    frame = [("sub", "x15, x15, #0x10")] + _SWITCH_427
    for rows in (frame, up + _SWITCH_427):
        assert _lift_358(rows, pool, _callee_358(None, convention="stack"))[-1].endswith(
            "(t0);"), rows


def test_a_switchable_call_reads_a_pool_offset_built_by_movz_and_movk():
    """LoadDoubleWordFromPoolIndex reaches an offset no `add` immediate holds by
    building it, `movz` and `movk`, and adding PP: the pair is still the pool's. Only
    that: a register added that is not PP, a sum into another register or of another
    register, a `movk` with no `movz` in front, another write first (a register
    move, a `movn`), and a call in between are no pool slot."""
    pool = _pool_358(*_POOL_358)
    head = _SWITCH_427[:4]
    build = [("mov", "x17, #0x2340"), ("movk", "x17, #0x1, lsl #16")]
    tail = [("ldp", "x5, x30, [x17]"), ("blr", "x30")]
    add = [("add", "x17, x17, x27")]
    wide = head + build + add + tail
    assert _lift_358(wide, pool, _callee_358(None, convention="stack"))[-1] == (
        "return PP[0x12340 + 8](t0);")
    assert _switch_427(wide) == [(1, 0)]
    for rows in (head + build + [("add", "x17, x17, x1")] + tail,
                 head + build + [("add", "x16, x17, x27"), ("ldp", "x5, x30, [x16]"),
                                 ("blr", "x30")],
                 head + build + [("add", "x17, x16, x27")] + tail,
                 head + build[1:] + add + tail,
                 head + build + [("mov", "x17, x1")] + build[1:] + add + tail,
                 head + [("mov", "x17, #5"), ("movn", "x17, #0x2340")] + build[1:]
                 + add + tail,
                 build[:1] + [("bl", "#0x100")] + head + build[1:] + add + tail):
        assert _switch_427(rows)[-1] is None, rows


def test_guard_a_switchable_call_declines_what_its_shape_does_not_say():
    """A switchable call lists exactly the words its receiver load says were pushed.
    One word fewer, or two more, is a list that is not known. Under the
    register convention an argument register or a V register written for the call
    contradicts the shape: the call takes none. And x4 set to 0 says nothing alone:
    a runtime call through THR, a target not from the pool, or x0 written after the
    receiver load keep printing `...`."""
    pool = _pool_358(*_POOL_358)
    stack, reg = _callee_358(None, convention="stack"), _callee_358(None)
    no = ["return pool_0x48(...);"]
    short = [("ldr", "x0, [x15, #8]") if r[1] == "x0, [x15]" else r for r in _SWITCH_427]
    assert _lift_358(short, pool, stack) == no
    two = [("str", "x22, [x15, #-8]!"), ("str", "x22, [x15, #-8]!")] + _SWITCH_427
    assert _lift_358(two, pool, stack) == no
    for row in (("mov", "x1, #7"), ("fmov", "d0, #1.0")):
        assert _lift_358(_SWITCH_427[:2] + [row] + _SWITCH_427[2:], pool, reg) == no
    runtime = [("str", "x16, [x15, #-8]!"), ("ldr", "x5, [x26, #0x100]"),
               ("mov", "x4, #0"), ("ldr", "x30, [x26, #0x210]"), ("blr", "x30")]
    assert _lift_358(runtime, pool, stack)[-1].endswith("(...);")
    assert _lift_358(_SWITCH_427[:-2] + [("ldr", "x30, [x0, #7]"), ("blr", "x30")],
                     pool, stack)[-1].endswith("(...);")
    assert _lift_358(_SWITCH_427[:-1] + [("mov", "x0, x16"), ("blr", "x30")], pool,
                     stack)[-1].endswith("(...);")


def test_a_switchable_call_is_read_only_from_one_unbroken_run():
    """EmitInstanceCallAOT emits `mov x4, #0`, the receiver load, the pool pair and
    the `blr` back to back, and the words were pushed in the call's own block. Rows
    read out of order or across what may move SP printed a list that was not the
    call's: pushes in a block a branch leaves, then a blanked `add x15, x15, #8`,
    gave `pool_0x48(33)` while x0 held 40; a frame pop after the pair gave
    `(dynamic call)(33, 40)`; a barrier stub between `movk` and the add of PP gave
    `t0[PP + 8](33)`; and a receiver load before the stores gave `pool_0x48(33, 40)`.
    Each is not known. So is a 32-bit sum taken for a pool slot, a one-operand `mov`
    that raised IndexError, and pushes further back than `_SWITCH_BACK` rows."""
    from jadart.expr import _SWITCH_BACK
    pool = _pool_358(*_POOL_358)
    wbn = "  ; -> _iso_stub_WriteBarrierWrappersStub"
    push2 = [("mov", "x9, #0x21"), ("str", "x9, [x15, #8]"), ("mov", "x9, #0x28"),
             ("str", "x9, [x15]")]
    pair = [("ldp", "x5, x30, [x27, #0x40]"), ("blr", "x30"), ("ret", "")]
    one = [("mov", "x9, #0x21"), ("str", "x9, [x15]"), ("mov", "x4, #0"),
           ("ldr", "x0, [x15]")]
    cases = {
        "earlier block": push2 + [("cbz", "x11, #0x18"), ("mov", "x12, #1"),
                                  ("mov", "x4, #0"), ("ldr", "x0, [x15]"),
                                  ("add", "x15, x15, #8")] + pair,
        "frame pop": [("mov", "x4, #0"), ("ldp", "x5, x30, [x27, #0x40]"),
                      ("ldp", "x29, x30, [x15], #0x10")] + push2
                     + [("ldr", "x0, [x15, #8]"), ("blr", "x30"), ("ret", "")],
        "barrier": [("mov", "x17, #0x2340"), ("movk", "x17, #0x1, lsl #16"),
                    ("tst", "x16, x28, lsr #32"), ("b.eq", "#0x14"),
                    ("bl", "#0x9000", wbn)] + one
                   + [("add", "x17, x17, x27"), ("ldp", "x5, x30, [x17]"),
                      ("blr", "x30"), ("ret", "")],
        "load first": [("mov", "x4, #0"), ("ldr", "x0, [x15, #8]")] + push2 + pair,
        "32-bit sum": one + [("mov", "x17, #0x2340"), ("add", "w17, w17, w27"),
                             ("ldp", "x5, x30, [x17]"), ("blr", "x30"), ("ret", "")],
        "one operand": one + [("mov", "x17"), ("movk", "x17, #0x1, lsl #16"),
                              ("add", "x17, x17, x27"), ("ldp", "x5, x30, [x17]"),
                              ("blr", "x30"), ("ret", "")],
        "far back": one[:2] + [("mov", "x9, x10")] * _SWITCH_BACK + one[2:] + pair,
    }
    for name, rows in cases.items():
        for ar in (_callee_358(None, convention="stack"), _callee_358(None)):
            got = _lift_358_noted(rows, pool, ar)
            assert got[-1].endswith("(...);"), (name, got)
    # the same with `_SWITCH_BACK` rows in front of `mov x4, #0` lists, and a store
    # further back than that is not read past: the list is not known
    near = one[:2] + [("mov", "x9, x10")] * (_SWITCH_BACK - 2) + one[2:] + pair
    assert _switch_427(near[:-1]) == [(1, 0)]
    beyond = [("str", "x9, [x15, #8]")] + near[:-1]
    assert _switch_427(beyond) == [None]


def test_a_switchable_call_declines_each_row_out_of_its_shape():
    """Each row of the run is asked for as EmitInstanceCallAOT and
    LoadDoubleWordFromPoolIndex emit it, and the pushes as the call's own block makes
    them. Every row below breaks one of those and nothing else, and each is a call
    whose list is not known."""
    def swap(rows, old, new):
        return [new if r == old else r for r in rows]
    push, x4, recv = ("str", "x16, [x15, #-8]!"), ("mov", "x4, #0"), ("ldr", "x0, [x15]")
    pair, call = ("ldp", "x5, x30, [x27, #0x40]"), ("blr", "x30")
    near = [push, x4, recv, pair, call]
    hi = ("mov", "x17, #0x2340")
    movk, add = ("movk", "x17, #0x1, lsl #16"), ("add", "x17, x17, x27")
    wide = [push, x4, recv, hi, movk, add, ("ldp", "x5, x30, [x17]"), call]
    lo, lo2 = ("add", "x16, x27, #1, lsl #12"), ("add", "x16, x16, #0xdc0")
    far = [push, x4, recv, lo, lo2, ("ldp", "x5, x30, [x16]"), call]
    assert [_switch_427(r) for r in (near, wide, far)] == [[(1, 0)]] * 3
    for rows in (swap(near, pair, ("ldp", "x5, x30, [x27, #0x40]!")),
                 swap(near, pair, ("ldp", "x5, x30, [x27, x1]")),
                 swap(near, pair, ("ldp", "x5, x30, [w27, #0x40]")),
                 wide[:4] + [movk, ("movk", "x17, #0x2, lsl #32"),
                             ("movk", "x17, #0x3, lsl #48"), movk] + wide[5:],
                 swap(wide, movk, ("movk", "x17, #0x1, lsl #8")),
                 swap(wide, movk, ("movk", "x17, x1, lsl #16")),
                 swap(wide, hi, ("movn", "x17, #0x2340")),
                 swap(wide, hi, ("mov", "x17, x1")),
                 swap(far, lo, ("add", "x16, x27, x1")),
                 swap(far, lo, ("add", "x16, x27, #1, lsl #2")),
                 [push, x4, recv, ("add", "x0, x27, #1, lsl #12"),
                  ("add", "x0, x0, #0xdc0"), ("ldp", "x5, x30, [x0]"), call],
                 [push, x4, recv, ("add", "x15, x27, #1, lsl #12"),
                  ("ldp", "x5, x30, [x15, #0x40]"), call],
                 swap(near, recv, ("ldr", "x1, [x15]")),
                 [push] + swap(near, recv, ("ldr", "x0, [x15, #8]!")),
                 near + [("b", "#0x8")],
                 [push, ("cbz", "x11, #0x100")] + near[1:],
                 [push, ("mov", "x9, x10")] + near[1:] + [("b", "#0x4")],
                 [push, ("nop", "")] + near[1:],
                 [push, ("dc", "zva, x15")] + near[1:],
                 [push, ("ldadd", "x1, x2, [x15]")] + near[1:],
                 [push, ("casal", "x1, x2, [x15]")] + near[1:],
                 [("add", "x2, x15, #0"), push, ("str", "x9, [x2]")] + near[1:],
                 [push, ("stlr", "x9, [x2]")] + near[1:],
                 [("mov", "x15, x29"), push] + near[1:],
                 swap(near, push, ("str", "w16, [x15, #-8]!"))):
        assert _switch_427(rows)[-1] is None, rows


def test_a_switchable_call_lists_no_return_address_and_no_partial_word():
    """A store over a pushed slot is the slot's value, and the walk skipped some:
    `str x30, [x15]` with nothing writing x30 in front stores the return address,
    and `pool_0x48(33, 40)` was printed where slot 0 held it (`stp x29, x30` gave
    `(33, FP)`); `strb`, `strh`, `sturb` and `sturh` over a slot, another kind of
    store, and a store off the native `sp`, were not read at all. Each is a list
    that is not known. x30 a row in the block wrote, as xeonjia pushes it after
    `ldr x30, [x29, #0x10]`, is that value. And the call is through x30, as
    EmitInstanceCallAOT calls LR: `ldp x5, x0` and `blr x0` overwrote the receiver."""
    pool = _pool_358(*_POOL_358)
    push = [("mov", "x9, #0x21"), ("str", "x9, [x15, #8]"), ("mov", "x9, #0x28"),
            ("str", "x9, [x15]")]
    run = [("mov", "x4, #0"), ("ldr", "x0, [x15, #8]"),
           ("ldp", "x5, x30, [x27, #0x40]"), ("blr", "x30")]
    byte = [("mov", "x10, #0x7b")]
    for rows in (push + [("str", "x30, [x15]")] + run,
                 push + [("stp", "x29, x30, [x15]")] + run,
                 push[:1] + [("ldr", "x30, [x29, #0x10]"), ("bl", "#0x4000")] + push[1:]
                 + [("stur", "x30, [x15]")] + run,
                 push + byte + [("strb", "w10, [x15]")] + run,
                 push + byte + [("strh", "w10, [x15]")] + run,
                 push + byte + [("sturb", "w10, [x15, #8]")] + run,
                 push + byte + [("sturh", "w10, [x15, #8]")] + run,
                 push + byte + [("str", "x10, [sp]")] + run,
                 push + byte + [("str", "x10, [x15], #0")] + run,
                 push + byte + [("stlr", "x10, [x15]")] + run,
                 push + byte + [("stnp", "x10, x10, [x15]")] + run,
                 push + run[:2] + [("ldp", "x5, x0, [x27, #0x40]"), ("blr", "x0")]):
        assert _switch_427(rows)[-1] is None, rows
        assert _lift_358(rows, pool, _callee_358(None, convention="stack"))[-1].endswith(
            "(...);"), rows
    scratch = [("ldr", "x30, [x29, #0x10]"), ("str", "x30, [x15, #-8]!")]
    assert _lift_358(scratch + _SWITCH_427[2:], pool,
                     _callee_358(None, convention="stack")) == [
        "var t0 = FP.field_0x10;", "return pool_0x48(t0);"]
    assert _switch_427(push + [("mov", "x30, #0x51"), ("str", "x30, [x15]")] + run) == [
        (2, 0)]


def _lift_358_noted(rows, pool, ar):
    """`_lift_358` for rows that carry a note, a stub's name."""
    from jadart.expr import lift_function
    return [ln.strip() for ln in lift_function(
        [(i * 4, r[0], r[1], r[2] if len(r) > 2 else "") for i, r in enumerate(rows)],
        pool, arity=ar)]


def test_a_call_whose_double_result_is_read_names_it():
    # A double comes back in d0, and a call's d0 result was never named: it read as d0,
    # which is also how the d0 the function was handed reads, and `ratioOfTones`
    # compared two calls' results as `d0 > d0` (#134).
    from jadart.expr import lift_function

    def lift(rows):
        rows = rows + [("ret", "", "")]
        return [ln.strip() for ln in lift_function(
            [(i * 4, mn, op, n) for i, (mn, op, n) in enumerate(rows)])]
    assert lift([("bl", "#0x100", "  ; -> foo"), ("stur", "d0, [x29, #-8]", ""),
                 ("bl", "#0x200", "  ; -> bar"), ("ldur", "d1, [x29, #-8]", ""),
                 ("fcmp", "d1, d0", ""), ("cset", "x0, gt", "")]) == [
        "var t0 = foo(...);", "var t1 = bar(...);", "return t0 > t1 ? 1 : 0;"]
    # A `ret` reads both registers, and is no evidence: this call returns nothing read.
    assert lift([("bl", "#0x100", "  ; -> foo"), ("mov", "x0, x22", "")]) == [
        "foo(...);", "return NULL;"]
    # Nor does the zero idiom, which writes d0 and reads nothing.
    assert lift([("bl", "#0x100", "  ; -> foo"), ("eor", "v0.16b, v0.16b, v0.16b", ""),
                 ("bl", "#0x200", "  ; -> bar"), ("mov", "x0, x22", "")]) == [
        "foo(...);", "bar(...);", "return NULL;"]
    # Nor does a `ret` read the register it does not hand back: d0 was live up to every
    # `return NULL;`, and each join on the way took a phi for it that nothing reads.
    assert lift([("bl", "#0x100", "  ; -> foo"), ("fcmp", "d0, #0.0", ""),
                 ("b.le", "#0x14", ""), ("bl", "#0x200", "  ; -> bar"), ("nop", "", ""),
                 ("mov", "x0, x22", "")]) == [
        "if (foo(...) > 0.0) {", "bar(...);", "}", "return NULL;"]
    # Where x0 is read after it, the result is x0's, as before.
    # The store's base is the name the call declares for x2, which it clobbers like any
    # other volatile register (#176); the result being x0's is what this line is for.
    got = lift([("bl", "#0x100", "  ; -> foo"), ("stur", "x0, [x2, #7]", "")])
    res = re.fullmatch(r"var (t\d+) = foo\(\.\.\.\);", got[1])
    assert got[0] == "var x2_unknown;" and res, got
    assert got[2] == f"x2_unknown.field_0x8 = {res.group(1)};", got
    # A stub's result is an object, so the double read past it is not the stub's. It
    # is not the 1.0 from before the call either: the stub destroys d0, and these rows
    # do not save it as the compiler's slow path does. This expected a bare `d0`, which
    # reads as the value the function came in with; it is `d0_unknown` now, as x2 is.
    got = lift([("fmov", "d0, #1.0", ""),
                ("bl", "#0x300", "  ; -> stub _iso_stub_AllocateDoubleStub"),
                ("stur", "d0, [x0, #7]", ""), ("mov", "x0, x2", "")])
    assert got == ["var d0_unknown;", "var x2_unknown;", "var t2 = new double();",
                   "t2.field_0x8 = d0_unknown;", "return x2_unknown;"], got


def test_which_call_results_are_read_costs_the_same_per_instruction_at_any_length():
    """N if/else diamonds in a row with a call in one arm: `_d0_result_reads` carried the
    set of calls whose d0 may still be there forward, rebuilt at each join and walked
    again each time it grew, and 1,000 diamonds took 8.05 s where 500 took 1.21 (#296).
    Counted, not timed: the lines of expr.py run inside the one call, per instruction,
    at 30 diamonds and at 120. Forward, that was 122 and 358, and growing with the length;
    backward, each block's bit is set once, and it is 48 and 44."""
    from jadart import expr
    from jadart.expr import _d0_result_reads, tier3_graph
    here = expr.__file__

    def per_instruction(n):
        rows = []
        for i in range(n):
            at = len(rows) * 4
            rows += [("cbz", f"x{i % 8}, #{at + 12:#x}"), ("ldr", "x10, [x27, #0x10]"),
                     ("b", f"#{at + 16:#x}"), ("bl", "#0x100"), ("ldur", "x9, [x10, #7]"),
                     ("stur", "x9, [x19, #7]")]
        ann = [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows + [("ret", "")])]
        g = tier3_graph(ann)
        ran = [0]

        def lines(frame, event, _arg):
            if event == "line":
                ran[0] += 1
            return lines

        def calls(frame, _event, _arg):
            return lines if frame.f_code.co_filename == here else None
        sys.settrace(calls)
        try:
            got = _d0_result_reads(g.blocks, g.entry, {}, lambda *_a: True, g.roots)
        finally:
            sys.settrace(None)
        assert got == frozenset(), got                 # no d0 is read
        return ran[0] / len(ann)
    small, large = per_instruction(30), per_instruction(120)
    assert large < 1.5 * small, (small, large)


#: `_NORETURN_594` with a direct call in place of the call through THR: an `if` arm
#: that calls `fail` and has a `brk` after the call, the shape of `finishChunkNumber`
#: at 0xa404 on the clean fixture (`bl fail; brk #0`).
_NORETURN_DIRECT = [("cbz", "x4, #0x1020"), ("tbz", "x2, #0x3f, #0x1018"),
                    ("str", "x2, [x26, #0x8a0]"), ("mov", "x1, x2"),
                    ("bl", "#0x9000", "  ; -> fail"), ("brk", "#0"),
                    ("mov", "x0, #0"), ("b", "#0x1024"), ("mov", "x0, #1"),
                    ("add", "x0, x0, #2"), ("ret", "")]


def test_a_direct_call_a_brk_follows_ends_its_path_as_a_throw():
    """`bl fail; brk #0`: the callee returns Never and the compiler puts a trap where
    nothing follows the call. It printed as a call, so the arm read as going on into
    `t0 = 0` after the join and on to the return, which the machine never reaches from
    it. A call through a register already ended its path as a throw (#594); the direct
    call and the call of a stub printed by its name do now too."""
    body = _lift_rows(_NORETURN_DIRECT, 0x1000)
    assert body == ["var t0;", "if (x4 != 0) {", "if ((x2 >> 63) & 1 != 0) {",
                    "THR.field_0x8a0 = x2;", "throw fail(...);", "}",
                    "t0 = 0;", "} else {", "t0 = 1;", "}", "return t0 + 2;"], body
    rows = list(_NORETURN_DIRECT)
    rows[4] = ("bl", "#0x9000", "  ; -> _iso_stub_NoSuchMethodDispatcherStub")
    body = _lift_rows(rows, 0x1000)
    assert "throw NoSuchMethodDispatcher(...);" in body, body
    assert "t0 = 0;" in body, body


def test_guard_a_direct_call_no_brk_follows_still_prints_as_a_call():
    """The same direct call with a row other than a `brk` after it, or a row between it
    and the `brk`, prints as a call that returns, and so does a stub that allocates:
    only a `brk` right after a call says the call does not return."""
    for k, row in ((5, ("nop", "")), (4, ("mov", "x3, #3"))):
        rows = list(_NORETURN_DIRECT)
        if k == 5:
            rows[5] = row
        else:
            rows[5:5] = [row]       # mov after the call, then the brk
            rows[1] = ("tbz", "x2, #0x3f, #0x101c")
            rows[0] = ("cbz", "x4, #0x1024")
            rows[8] = ("b", "#0x1028")
        body = _lift_rows(rows, 0x1000)
        assert "fail(...);" in body, (row, body)
        assert not any(ln.startswith("throw") for ln in body), (row, body)


def test_a_width_conversion_is_neither_a_call_nor_a_read_of_memory():
    """`.toSigned(n)` and `.toUnsigned(n)` are arithmetic on the value before them, and
    two rules that read the printed text took them for something else. `_CALL_IN_LINE`
    took one for a call, so `_drop_dead_phis` kept a phi nothing reads because an arm
    binding an untag or a 32-bit result looked like a side effect. `_READS_MEMORY` took
    `this.toSigned(` for a named field of the receiver, so an untag of `this` was
    assigned in each arm of an `if` rather than declared before it. Both were latent on
    main, which prints `.toUnsigned(32)` on a 32-bit result, and the untag's
    `.toSigned(32) >> 1` made them fire across the nine binaries #285 measured. A call
    that carries a conversion is still a call, and a field of `this` still reads
    memory."""
    from jadart.expr import _CALL_IN_LINE, _READS_MEMORY, _drop_dead_phis, lift_function

    def arms(v):
        return ["  var t4;", "  if (x0 != 0) {", f"    t4 = {v};",
                "    x3.field_0x8 = x4;", "  } else {", "    t4 = 0;",
                "    x3.field_0x8 = x5;", "  }", "  return x0;"]
    for v in ("x1.toSigned(32) >> 1", "(x1 + 2).toUnsigned(32)"):
        out = _drop_dead_phis(arms(v), {"t4"})
        assert not [ln for ln in out if "t4" in ln], (v, out)
    # Only the conversion the lifter prints, a literal width in the brackets: anything
    # else after those names is a call, and its phi stays.
    for v in ("f(x1).toSigned(32)", "Foo.toSigned(x1)"):
        called = _drop_dead_phis(arms(v), {"t4"})
        assert [ln for ln in called if "t4" in ln], (v, called)
    assert _CALL_IN_LINE.search("t4 = Foo.toSigned(x1);")
    assert not _CALL_IN_LINE.search("t4 = x1.toSigned(32) >> 1;")
    assert not _READS_MEMORY.search("this.toSigned(32) >> 1")
    assert not _READS_MEMORY.search("this.toUnsigned(32)")
    assert _READS_MEMORY.search("this.balance")
    assert _READS_MEMORY.search("this.toSigned(32).field_0x8")
    assert _READS_MEMORY.search("this.toSigned(x1)")
    # `get:isOdd` at 0x24238 on the clean fixture, the shape LoadInt64FromBoxOrSmi emits:
    # the untag, then the Mint's payload where the value is not a Smi.
    rows = [("sbfx", "x2, x1, #1, #0x1f"), ("tbz", "w1, #0, #0xc"),
            ("ldur", "x2, [x1, #7]"), ("stur", "x2, [x3, #7]"), ("ret", "")]
    body = [ln.strip() for ln in lift_function(
        [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)],
        receiver={"x1": "this"})]
    assert body[:2] == ["var t0 = this.toSigned(32) >> 1;", "if (this & 1 != 0) {"], body
    assert "} else {" not in body, body


#: Python calls made in jadart's own code to lift `_ordinary_346`'s forty bodies, as
#: recorded when #346 took the lift back to what it cost: 60,408 before it. Moved only
#: by a change that means to make ordinary code cost more, and says so. #502 adds 64:
#: each call asks whether it hands back a second value in x1, and the rows left in
#: its block that name x1 say. #417 adds 160: a 32-bit compare asks what bounds its
#: operands' names keep, and a loop-carried register is checked once per loop. #418
#: adds 56: a shift left by one asks whether it tags a value proved small. 58,312 until
#: a register's spelling came to be folded to its bit once, 53,744 until what a row
#: reads and writes came to be kept with its masks, and 52,064 until a text worked out
#: before came to be looked up without a call (#596). 33,202 until four passes that ask
#: every row what it reads and writes came to read that cache themselves. 31,819 until
#: each block came to ask whether a register it reads bare was written on the way to it.
#: 32,051 until the passes over every row came to look up a row's address, what it
#: writes and whether one register is live, a row with no flags in hand to skip the
#: flags, and a call to forget its registers in one pass (tests/test_lift_work.py).
_CALLS_346 = 26915


def _handler_table(*handlers, listed=True, start=0x1000):
    from jadart.fields import AllocLayout
    from jadart.handlers import CodeHandlers, Handler, HandlerTable
    allocs = AllocLayout()
    allocs.handlers = HandlerTable(codes={start: CodeHandlers(
        tuple(Handler(*h) for h in handlers), False, listed)})
    return allocs


#: A call inside a try, a return, and the catch entry at 0x1010: it resets SP and
#: hands x0, x1 and x19 to a call. The body copied x1 into x19 before its call.
_TRY_ROWS = [("mov", "x19, x1"), ("bl", "#0x2000"), ("mov", "x0, x19"), ("ret", ""),
             ("sub", "x15, x29, #0x10"), ("mov", "x2, x1"), ("mov", "x1, x0"),
             ("mov", "x3, x19"), ("bl", "#0x3000"), ("ret", "")]
_CATCH_0 = (0, 16, -1, True, True, False, (8,))      # try 0, handler at +16


def test_a_catch_entry_is_printed_as_one_and_reads_only_what_the_vm_sets():
    # The handler printed under "reached by no edge", with the exception as `x0` and
    # the stack trace as `x1`, the names the body's own x0 and x1 have. The VM enters
    # it with those two set (GenerateRunExceptionHandler) and nothing else known: x19
    # is whatever the call that threw left, and must not read as the body's x1.
    from helpers import _lift_noted
    ar = _callee_358(3, ("x1", "x2", "x3"))
    was = _lift_noted(_TRY_ROWS, arity=ar)
    assert was[2].startswith("// reached by no edge in this graph: a catch entry")
    assert was[3:] == ["L_0x1010:", "return sub_0x3000(x0, x1, x19);"]
    got = _lift_noted(_TRY_ROWS, arity=ar, allocs=_handler_table(_CATCH_0))
    assert got[:2] == was[:2]
    assert got[2] == ("// catch entry of try 0; catches every exception; covers the "
                      "return address 0x1008; the exception is e0 and its stack trace "
                      "st0")
    assert got[3:] == ["L_0x1010:", "return sub_0x3000(e0, st0, x19);"]


def test_a_catch_entry_says_what_its_flags_and_its_tables_say():
    from helpers import _lift_noted
    ar = _callee_358(3, ("x1", "x2", "x3"))

    def note(*handlers, **kw):
        out = _lift_noted(_TRY_ROWS, arity=ar, allocs=_handler_table(*handlers, **kw))
        return next(ln for ln in out if ln.startswith("// catch entry"))
    # Made by the compiler (a `finally`, async plumbing), not every exception, and no
    # stack trace asked for: x1 is then a trace only if the exception came with one.
    assert note((0, 16, -1, False, False, True, (8,))) == (
        "// catch entry of try 0; made by the compiler; covers the return address "
        "0x1008; the exception is e0, and st0 is a stack trace only if one was "
        "already made")
    # Try 1 is the one at 0x1010 and is inside try 0, whose handler is not in the
    # rows: a call of try 1 is try 0's too, and is listed once, under try 1.
    inner = note((0, 36, -1, True, True, True, (40,)), (1, 16, 0, True, True, False,
                                                       (8, 12)))
    assert inner.startswith("// catch entry of try 1, inside try 0; catches every "
                            "exception; covers the 2 return addresses 0x1008, "
                            "0x100c; the exception is e1 and its stack trace st1")
    outer = note((0, 16, -1, True, True, True, (40,)), (1, 36, 0, True, True, False,
                                                       (8, 12)))
    assert "covers the return address 0x1028 and those of try 1;" in outer
    # More calls than a line holds are counted, not dropped.
    many = note((0, 16, -1, True, True, False, tuple(range(4, 4 + 4 * 11, 4))))
    assert "covers the 11 return addresses 0x1004, " in many
    assert many.count("0x10") == 8 and "0x1020 and 3 more; " in many
    # No descriptors for the Code: the entry is still the handlers table's.
    assert "; the snapshot does not list what it covers; " in note(
        (0, 16, -1, True, True, False, ()), listed=False)
    assert "; covers no return address of its own; " in note(
        (0, 16, -1, True, True, False, ()))


def test_a_handler_an_edge_leads_into_is_not_printed_as_a_catch_entry():
    # Lifted from the edge, x1 at 0x1010 is the body's x0. An exception arrives with
    # another x0, so the block gets no names and the function says why.
    from helpers import _lift_noted
    ar = _callee_358(1, ("x1",))
    rows = [("bl", "#0x2000"), ("cbz", "x0, #0x1010"), ("mov", "x0, x22"), ("ret", ""),
            ("sub", "x15, x29, #0x10"), ("mov", "x1, x0"), ("bl", "#0x3000"),
            ("ret", "")]
    was = _lift_noted(rows, arity=ar)
    got = _lift_noted(rows, arity=ar, allocs=_handler_table((0, 16, -1, True, True,
                                                             False, (4,))))
    assert got[0] == ("// the catch entry of try 0 at 0x1010 is not printed as one: "
                      "its lines do not name the exception, and may be lifted from an "
                      "edge this graph draws into it, not from what an exception "
                      "arrives with")
    assert got[1:] == was and "e0" not in " ".join(got[1:])
    # A function with no handlers, one whose handlers were refused and a try with no
    # handler of its own print as before.
    for allocs in (_handler_table(_CATCH_0, start=0x2000),
                   _handler_table((0, 0, -1, False, False, True, ()))):
        assert _lift_noted(_TRY_ROWS, arity=ar, allocs=allocs) == _lift_noted(
            _TRY_ROWS, arity=ar)


def test_the_catch_entries_of_the_fixture_read_as_the_sdk_declares_them():
    # sdk/lib/async/zone.dart at 3.12.2, _RootZone:
    #     void runGuarded(void f()) {
    #       try {
    #         if (identical(_rootZone, Zone._current)) { f(); return; }
    #         _rootRun(null, null, this, f);
    #       } catch (e, s) { handleUncaughtError(e, s); }
    #     }
    # Three calls are in the try: the initializer of `Zone._current`, `f()` and
    # `_rootRun`. `handleUncaughtError` is inlined to `_rootHandleError(e, s)`.
    from helpers import _lift_json
    _needs_capstone()
    body = _lift_json("runGuarded")["body"]
    at = next(i for i, ln in enumerate(body) if ln.startswith("// catch entry"))
    assert body[at] == (
        "// catch entry of try 0; catches every exception; covers the 3 return "
        "addresses 0x139e40, 0x139e64, 0x139e90; the exception is e0 and its stack "
        "trace st0")
    assert body[at + 2:] == ["_rootHandleError@5048458(e0, st0);", "return NULL;"]
    assert not any("reached by no edge" in ln for ln in body)
    # packages/flutter/lib/src/services/binding.dart, the handler of a platform
    # message: `try { response = await handler(data); } catch (exception, stack) {
    # FlutterError.reportError(FlutterErrorDetails(exception: exception, stack:
    # stack, ...)); } finally { callback(response); }`. The catch is try 1, inside
    # the try the compiler makes for the finally, which runs the callback and
    # rethrows.
    import jadart
    body = jadart.decompile(CLEAN, "0x2d9728")[0]["body"]
    inner = next(i for i, ln in enumerate(body)
                 if ln.startswith("// catch entry of try 1, inside try 0; catches"))
    outer = next(i for i, ln in enumerate(body) if ln.startswith(
        "// catch entry of try 0; made by the compiler; catches every exception;"))
    assert inner < outer and body[outer].count("and those of try 1;") == 1
    caught = body[inner:outer]
    assert "t4.field_0x8 = e1;" in caught and "t4.field_0xc = st1;" in caught
    assert "FlutterError.reportError(t4);" in caught
    assert "rethrow;" in body[outer:] and "rethrow;" not in caught


def test_a_catch_entry_is_named_on_x86_64_from_rax_and_rdx():
    # kExceptionObjectReg and kStackTraceObjectReg are RAX and RDX there
    # (constants_x64.h:135-136).
    from helpers import CLEAN_X64, _capstone_available, _skip
    if not _capstone_available():
        return _skip("  SKIP the x86_64 catch entry (no capstone)")
    import jadart
    body = jadart.decompile(CLEAN_X64, "runGuarded")[0]["body"]
    at = next(i for i, ln in enumerate(body) if ln.startswith("// catch entry of try 0;"))
    assert "covers the 3 return addresses " in body[at]
    assert body[at + 2:] == ["_rootHandleError@5048458(e0, st0);", "return NULL;"]


def test_ordinary_code_lifts_in_the_python_calls_it_was_recorded_at():
    """Tier 3 came to lift ordinary code 7% slower over eight fixes, none of which
    showed up in a test: each added a little to every row. This counts the work, not
    the time, so it is the same number on every machine: the Python calls made in
    jadart's own modules to lift forty ordinary bodies, with the memos filled by a
    first pass so the order tests run in does not move it, and without the frames of
    generators and comprehensions, which Python versions count differently (the same
    count on 3.9, 3.11, 3.12, 3.13, 3.14 and 3.15). More than 1% over `_CALLS_346`
    fails. It sees what Python runs, which is where the 7% was, not time inside a
    regular expression or a set, and only the shapes `_ordinary_346` has (#346)."""
    from jadart import expr
    frames = ("<genexpr>", "<listcomp>", "<dictcomp>", "<setcomp>")
    calls = [0]

    def count(frame, event, arg):
        if event == "call" and frame.f_code.co_name not in frames and (
                frame.f_globals.get("__name__", "").startswith("jadart")):
            calls[0] += 1

    bodies = [_ordinary_346(i) for i in range(40)]
    for b in bodies:
        expr.lift_function(b)
    was = sys.getprofile()
    sys.setprofile(count)
    try:
        for b in bodies:
            expr.lift_function(b)
    finally:
        sys.setprofile(was)
    assert calls[0] <= _CALLS_346 * 1.01, (calls[0], _CALLS_346)


def test_d0_read_past_a_call_is_what_the_call_left_there():
    """A call destroys every V register. d0 read past one printed bare wherever the
    call's result had not been named in d0, and a bare register is the value the
    function came in with. The fixture's 0x140e84 boxes what `parseDouble` hands
    back, after a row has written x0, and printed `parseDouble(...);` and a store
    of `d0`. A call whose d0 a row reads, and whose x0 none does, hands back that
    double. Anywhere else d0 is `d0_unknown`, as d1 was."""
    def lift(rows):
        return [ln.strip() for ln in _lift_asm(rows).split("\n")]
    out = lift([("bl", "#0x4000"), ("mov", "x0, x22"), ("stur", "d0, [x2, #7]"),
                ("ret", "")])
    assert out[-3:] == ["var t1 = sub_0x4000(...);", "x2_unknown.field_0x8 = t1;",
                        "return NULL;"], out
    # x0 is the result that is read, so what d0 holds is not known.
    out = lift([("ldur", "d0, [x1, #7]"), ("bl", "#0x4000"), ("stur", "d0, [x2, #7]"),
                ("ret", "")])
    assert "var d0_unknown;" in out and "x2_unknown.field_0x8 = d0_unknown;" in out, out
    # A call through a register hands a double back the same way: the fixture's
    # 0x2c92a8 boxes what a C function the thread names left in d0.
    out = lift([("ldr", "x16, [x26, #0x748]"), ("blr", "x16"),
                ("ldur", "x0, [x26, #0x60]"), ("stur", "d0, [x0, #7]"), ("ret", "")])
    assert out[-2] == "THR.field_0x60.field_0x8 = THR.field_0x748(...);", out
    # Guard: the call's double, read by the next row that touches a result register.
    out = lift([("bl", "#0x4000"), ("stur", "d0, [x2, #7]"), ("mov", "x0, x22"),
                ("ret", "")])
    assert out[-2:] == ["x2_unknown.field_0x8 = t1;", "return NULL;"], out
    assert not any("d0" in ln for ln in out), out
    # Guard: a `ret` is no read of d0 where the function hands back x0.
    out = lift([("bl", "#0x4000"), ("mov", "x0, x22"), ("ret", "")])
    assert out == ["sub_0x4000(...);", "return NULL;"], out


def test_a_selector_offset_keeps_the_shift_of_its_immediate():
    """`sub x30, x0, #1, lsl #12` selects the row 0x1000 below the class id. The pass
    that follows the class id to the call read the immediate and dropped its shift, so
    the call printed as `sel_m0x1`, the name of another selector: 312 calls on the
    clean build, `_syncAll`'s among them (#376). An offset in a register is added whole
    or taken away whole, and a 32-bit move into it clears its top half."""
    from jadart.expr import detect_dispatch

    def call(*mid):
        return _lift_rows(_dispatch_rows(*mid))

    def offset(*mid):
        rows = _dispatch_rows(*mid)
        got = detect_dispatch([(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)])
        assert len(got) == 1, got
        return next(iter(got.values()))[1]
    assert call(("sub", "x30, x0, #1, lsl #12")) == ["return x2.sel_m0x1000(...);"]
    assert call(("add", "x30, x0, #1, lsl #12")) == ["return x2.sel_0x1000(...);"]
    assert offset(("sub", "x30, x0, #0xfff, lsl #12")) == -0xfff000
    assert offset(("add", "x30, x0, #0xabc, lsl #12")) == 0xabc000
    assert offset(("mov", "x17, #0x48e9"), ("sub", "x30, x0, x17")) == -0x48e9
    assert offset(("mov", "w17, #-0x1234"), ("add", "x30, x0, x17")) == 0xffffedcc


def test_a_selector_offset_the_pass_cannot_add_up_names_no_selector():
    """Where the row is not the class id plus a number the pass has read whole, the call
    has no selector, and it had one: a register shifted or extended as it is added was
    taken as the register, and a 32-bit add, which wraps where the 64-bit one does not,
    as the 64-bit one (#376)."""
    declined = ["var t0 = dispatch(...);   // virtual dispatch", "return t0;"]
    for mid in ([("mov", "x17, #0x48e9"), ("add", "x30, x0, x17, lsl #2")],
                [("mov", "x17, #0x48e9"), ("add", "x30, x0, w17, uxtw")],
                [("mov", "x17, #0x48e9"), ("add", "x30, x0, w17, sxtw #2")],
                [("mov", "x17, #0x48e9"), ("sub", "x30, x0, x17, lsl #12")],
                [("sub", "w30, w0, #1")], [("sub", "w30, w0, #1, lsl #12")],
                [("add", "w30, w0, #5")]):
        assert _lift_rows(_dispatch_rows(*mid)) == declined, mid


def test_a_selector_offset_in_one_step_or_two_guard():
    """A guard: these already printed the offset the machine uses, or none. An immediate
    as written, a constant moved into a register and added, a copy of the class id,
    which is offset zero; and an offset made by two subtractions has no selector."""
    def call(*mid):
        return _lift_rows(_dispatch_rows(*mid))
    declined = ["var t0 = dispatch(...);   // virtual dispatch", "return t0;"]
    assert call(("sub", "x30, x0, #1")) == ["return x2.sel_m0x1(...);"]
    assert call(("sub", "x30, x0, #0xfd8")) == ["return x2.sel_m0xfd8(...);"]
    assert call(("add", "x30, x0, #0x123")) == ["return x2.sel_0x123(...);"]
    assert call(("mov", "x17, #0x48e9"), ("add", "x30, x0, x17")) == [
        "return x2.sel_0x48e9(...);"]
    assert call(("mov", "x17, #-0x1234"), ("add", "x30, x0, x17")) == [
        "return x2.sel_m0x1234(...);"]
    assert call(("mov", "x30, x0")) == ["return x2.sel_0x0(...);"]
    assert call(("sub", "x30, x0, #1, lsl #12"), ("sub", "x30, x30, #0x234")) == declined


def test_a_selector_offset_past_sixteen_bits_is_read_from_its_two_halves():
    """The table of a large app has more than 65,536 cells, and an offset past that is a
    `mov` and a `movk`. Such a call printed as `dispatch(...)`, thousands of them in an
    app of 18 MB, and no command counted them as calls of their selector (#745). A `movk`
    on its own, or of another shape, still names nothing."""
    from jadart.callgraph import _dispatch_values
    from jadart.disasm import A64Words

    def call(*mid):
        return _lift_rows(_dispatch_rows(*mid))
    declined = ["var t0 = dispatch(...);   // virtual dispatch", "return t0;"]
    lo, hi, add = ("mov", "x17, #0x7d82"), ("movk", "x17, #1, lsl #16"), (
        "add", "x30, x0, x17")
    assert call(lo, hi, add) == ["return x2.sel_0x17d82(...);"]
    assert call(lo, hi, ("sub", "x30, x0, x17")) == ["return x2.sel_m0x17d82(...);"]
    assert call(("mov", "x17, #-0x235"), ("movk", "x17, #0xfffe, lsl #16"), add) == [
        "return x2.sel_m0x10235(...);"]
    for mid in ((hi, add), (lo, ("mov", "x17, x3"), hi, add),
                (lo, ("movk", "x17, #1, lsl #8"), add),
                (lo, ("movk", "x17, x1, lsl #16"), add),
                (lo, ("movk", "w17, #1, lsl #32"), add)):
        assert call(*mid)[-2:] == declined, mid
    # movz x17, #0x7d82; movk x17, #1, lsl #16, and the first with a movk of x16
    words = lambda *ws: A64Words(b"".join(w.to_bytes(4, "little") for w in ws))
    got = _dispatch_values(words(0xd28fb051, 0xf2a00031), 0, 2)
    assert {0x7d82, 0x17d82, -0x17d82} <= got
    assert 0x17d82 not in _dispatch_values(words(0xd28fb051, 0xf2a00030), 0, 2)


#: The rows that end a dispatch call once the row is in x30.
_TABLE_CALL = [("ldr", "x30, [x21, x30, lsl #3]"), ("blr", "x30"), ("ret", "")]


def test_a_dispatch_receiver_is_the_object_the_class_id_was_read_from():
    """The class id is read before the arguments are moved into place. In
    `_deactivateRecursively` it is read off x2, x2 goes to x1 and x2 is then loaded from
    the pool, and the call printed `pool_0x2a00.sel_m0xfd8(...)`: the receiver was
    whatever the register of the read held at the call (#377). It is the object as it
    was at the read, which x1 holds here, and where no register is proven to hold it and
    it was not pushed either, the call has no receiver."""
    from jadart.expr import detect_dispatch

    def site(rows):
        got = detect_dispatch([(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)])
        assert len(got) == 1, got
        return next(iter(got.values()))
    read = [("ldur", "x2, [x1, #0xf]"), ("ldur", "x0, [x2, #-1]"),
            ("ubfx", "x0, x0, #0xc, #0x14")]
    call = [("sub", "x30, x0, #0xfd8"), *_TABLE_CALL]
    pool = ("ldr", "x2, [x27, #0x2a00]")
    moved = [*read, ("mov", "x1, x2"), pool, *call]
    assert site(moved) == ("x1", -0xfd8)
    assert _lift_rows(moved) == ["return x1.field_0x10.sel_m0xfd8(...);"]
    # the register of the read, where nothing wrote it
    assert _lift_rows([*read, *call]) == ["return x1.field_0x10.sel_m0xfd8(...);"]
    none = ["var t0 = sel_m0xfd8(...);   // virtual dispatch", "return t0;"]
    for lost in ([pool],                                # written, and copied nowhere
                 [("mov", "w1, w2"), pool],             # half of it is not the object
                 [("mov", "x1, x2"), ("ldp", "x3, x1, [x5, #0x10]"), pool],
                 [("mov", "x1, x2"), ("mov", "x1, x3"), pool]):
        rows = [*read, *lost, *call]
        assert site(rows) == (None, -0xfd8), lost
        assert _lift_rows(rows) == none, lost
    # A call between the read and the dispatch takes every register it may write. The
    # class id is kept in x20 here, which a call leaves, and the object is not kept.
    kept = [("ldur", "x20, [x2, #-1]"), ("ubfx", "x20, x20, #0xc, #0x14"),
            ("mov", "x1, x2"), ("bl", "#0x4000"), ("sub", "x30, x20, #0xfd8"),
            *_TABLE_CALL]
    assert site(kept) == (None, -0xfd8)


def test_a_dispatch_receiver_is_what_every_way_to_the_call_leaves():
    """The receiver was followed down the rows between the class id read and the call
    as if they ran top to bottom. `cbz x5, L; mov x1, x2; L:` printed x1, which holds
    the object on one of the two ways to the call, and so did a copy that a block
    after the `ret` or a loop back edge writes over (#377). A row a branch names keeps
    what every way into it carries. The Smi check, a `tbz` on the row before the read
    that lands after the `ubfx`, carries the register of the read."""
    from jadart.expr import detect_dispatch

    def site(rows):
        got = detect_dispatch([(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)])
        assert len(got) == 1, got
        return next(iter(got.values()))
    read = [("ldur", "x0, [x2, #-1]"), ("ubfx", "x0, x0, #0xc, #0x14")]
    call = [("sub", "x30, x0, #8"), *_TABLE_CALL]
    pool = ("ldr", "x2, [x27, #0x10]")
    # The Smi check: the object is in x2 whether or not its class id was read off it.
    smi = [("mov", "x3, #0x3b"), ("tbz", "w2, #0, #0x10"), ("ldur", "x3, [x2, #-1]"),
           ("ubfx", "x3, x3, #0xc, #0x14")]
    by_reg = [*smi, ("mov", "x1, x2"), pool, ("sub", "x30, x3, #8"), *_TABLE_CALL]
    assert site(by_reg) == ("x1", -8)
    assert _lift_rows(by_reg)[-1] == "return x2.sel_m0x8(...);"
    by_slot = [*smi, ("ldur", "x16, [x1, #0x17]"), ("stp", "x16, x2, [x15]"),
               ("mov", "x2, x3"), ("mov", "x30, x2"), *_TABLE_CALL]
    assert site(by_slot) == (8, 0)
    assert _lift_rows(by_slot)[-1] == "return x2.sel_0x0(x1.field_0x18);"
    # A push the check jumps over is a push on one way only.
    early = [("mov", "x3, #0x3b"), ("tbz", "w2, #0, #0x14"), ("ldur", "x3, [x2, #-1]"),
             ("ubfx", "x3, x3, #0xc, #0x14"), ("str", "x2, [x15]"), ("mov", "x2, x3"),
             ("mov", "x30, x2"), *_TABLE_CALL]
    assert site(early) == (None, 0)
    # Only that check may skip the read: another test, register or bit proves nothing
    # about what x2 holds on the way that did not read it.
    for skip in (("cbz", "x5, #0x10"), ("tbz", "w4, #0, #0x10"),
                 ("tbz", "w2, #1, #0x10"), ("tbnz", "w2, #0, #0x10")):
        rows = [smi[0], skip, *smi[2:], ("mov", "x1, x2"), ("sub", "x30, x3, #8"),
                *_TABLE_CALL]
        assert site(rows) == (None, -8), skip
        assert not any(".sel_" in line for line in _lift_rows(rows)), skip
    # A copy on one way only: x1 is not the object when x5 is zero, x2 is on both.
    one = [*read, ("cbz", "x5, #0x10"), ("mov", "x1, x2"), *call]
    assert site(one) == ("x2", -8)
    assert _lift_rows(one) == ["return x2.sel_m0x8(...);"]
    # ... and where x2 is then written, no register holds it on both.
    lost = [*read, ("cbz", "x5, #0x10"), ("mov", "x1, x2"), pool, *call]
    assert site(lost) == (None, -8)
    # A block after the `ret` writes x1 and jumps back in.
    far = [*read, ("mov", "x1, x2"), ("cbz", "x5, #0x20"), *call,
           ("mov", "x1, x7"), ("b", "#0x10")]
    assert site(far) == (None, -8)
    assert _lift_rows(far)[:2] == ["var t0 = sel_m0x8(...);   // virtual dispatch",
                                   "return t0;"]
    # A loop back edge into the stretch, after x1 is written.
    loop = [*read, ("mov", "x1, x2"), ("sub", "x30, x0, #8"), ("mov", "x1, x0"),
            ("cbnz", "x0, #0xc"), *_TABLE_CALL]
    assert site(loop) == (None, -8)
    # A branch from above the row before the read carries nothing that was followed.
    above = [("cbz", "x5, #0x14"), ("nop", ""), *read, ("mov", "x1, x2"), *call]
    assert site(above) == (None, -8)
    # A jump through a register may land on any row of the body.
    assert site([*read, ("mov", "x1, x2"), *call[:-1], ("br", "x9")]) == (None, -8)
    # Both ways agree: the copy is made before the branch and x2 is lost on one.
    both = [*read, ("mov", "x1, x2"), ("cbz", "x5, #0x18"), pool, ("nop", ""), *call]
    assert site(both) == ("x1", -8)
    # A row after `b` that no branch names is not on any way to the call.
    over = [*read, ("mov", "x1, x2"), ("b", "#0x18"), ("mov", "x1, x7"), ("nop", ""),
            *call]
    assert site(over) == ("x1", -8)
    # A branch to the call itself, past a write of x1.
    late = [*read, ("mov", "x1, x2"), ("sub", "x30, x0, #8"),
            ("ldr", "x30, [x21, x30, lsl #3]"), ("cbz", "x5, #0x1c"), ("mov", "x1, x7"),
            ("blr", "x30"), ("ret", "")]
    assert site(late) == ("x2", -8)


def test_a_dispatch_receiver_that_went_to_the_stack_is_read_from_its_slot():
    """A call that takes its arguments on the stack pushes the receiver and then copies
    the class id over it: `stp x16, x0, [x15]; mov x0, x8`. The call printed
    `x0.sel_0x0(...)`, the register the class id is in, 426 times on the clean build
    (#377). The receiver is the value pushed, where that slot is argument zero at the
    call. `markNeedsBuild` pushes it below another value, and prints no receiver."""
    from jadart.expr import detect_dispatch

    def site(rows):
        got = detect_dispatch([(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)])
        assert len(got) == 1, got
        return next(iter(got.values()))
    read = [("ldur", "x0, [x2, #0x27]"), ("ldur", "x8, [x0, #-1]"),
            ("ubfx", "x8, x8, #0xc, #0x14")]
    call = [("mov", "x0, x8"), ("mov", "x30, x0"), *_TABLE_CALL]
    swap = [*read, ("ldur", "x16, [x1, #0x17]"), ("stp", "x16, x0, [x15]"), *call]
    assert site(swap) == (8, 0)
    assert _lift_rows(swap) == ["return x2.field_0x28.sel_0x0(x1.field_0x18);"]
    one = [*read, ("str", "x0, [x15]"), *call]
    assert site(one) == (0, 0)
    assert _lift_rows(one) == ["return x2.field_0x28.sel_0x0();"]
    # The slot is written again, or part of it is or may be, or SP moves under it.
    for after in ([("str", "x3, [x15]")], [("str", "w3, [x15, #4]")],
                  [("sturb", "w3, [x15, #7]")], [("sub", "x15, x15, #0x10")],
                  [("stp", "x3, x5, [x15, #-8]")], [("str", "x3, [x15], #8")],
                  [("str", "q0, [x15, #-8]")], [("stlr", "x3, [x15]")],
                  [("mov", "x15, x3")], [("dc", "zva, x15")]):
        rows = [*read, ("str", "x0, [x15]"), *after, *call]
        assert site(rows) == (None, 0), after
        assert not _lift_rows(rows)[0].startswith("return x"), after
    # Dart 2.19 pushes: each store moves SP down first, and the slot is that much up.
    tail = [("mov", "x17, #0x9a0e"), ("add", "x30, x0, x17"), *_TABLE_CALL]
    load = [("ldur", "x2, [x1, #0xf]"), ("ldur", "x0, [x2, #-1]"),
            ("ubfx", "x0, x0, #0xc, #0x14")]
    push = [*load, ("ldur", "x16, [x1, #0x17]"), ("stp", "x16, x2, [x15, #-0x10]!"),
            ("ldur", "x2, [x1, #0x1f]"), ("str", "x2, [x15, #-8]!"), *tail]
    assert site(push) == (16, 0x9a0e)
    assert _lift_rows(push) == [
        "return x1.field_0x10.sel_0x9a0e(x1.field_0x18, x1.field_0x20);"]
    for after in ([("add", "x15, x15, #8")], [("str", "x4, [x15, #8]!")],
                  [("str", "w4, [x15, #-8]!")], [("str", "x4, [x15], #-8")]):
        rows = [*load, ("str", "x2, [x15, #-8]!"), ("mov", "x2, x3"), *after, *tail]
        assert site(rows) == (None, 0x9a0e), after
        assert not _lift_rows(rows)[0].startswith("return x"), after
    # markNeedsBuild: pushed below a value from the pool, then its register reloaded.
    below = [("ldur", "x4, [x2, #0x27]"), ("ldur", "x0, [x4, #-1]"),
             ("ubfx", "x0, x0, #0xc, #0x14"), ("ldr", "x16, [x27, #0x2ab8]"),
             ("stp", "x4, x16, [x15]"), ("ldr", "x4, [x27, #0x818]"),
             ("mov", "x17, #0x498d"), ("add", "x30, x0, x17"), *_TABLE_CALL]
    assert site(below) == (0, 0x498d)
    assert _lift_rows(below) == [
        "var t0 = sel_0x498d(pool_0x2ab8, x2.field_0x28);   // virtual dispatch",
        "return t0;"]


def test_every_dispatch_receiver_on_the_clean_build_is_where_the_pass_says():
    """Each dispatch site of the clean build with its offset, by where its receiver is at
    the call: the first argument register, the register the class id was read off,
    the stack. 440 of the calls printed another value: the register the class id is in
    for those on the stack, and what was loaded over the receiver for 13 of those in a
    register (#377). The six with none are in bodies that jump through a register. The
    named bodies are the issue's. 751 more have an offset off a class id moved before
    the add (#404)."""
    _needs_capstone()
    import jadart
    from jadart.disasm import disassemble_range, load_instructions
    from jadart.expr import detect_dispatch
    image, _fr, _ = load_instructions(CLEAN)
    where = {"x1": 0, "other": 0, "stack": 0, "none": 0}
    for cr in image.all_ranges:
        dis = disassemble_range(image, cr)
        at = {row[0]: i for i, row in enumerate(dis)}
        for addr, (recv, off) in detect_dispatch(dis).items():
            if off is None:
                assert recv is None, hex(addr)
                continue
            if isinstance(recv, str):
                # No row from the read to the call writes it but a copy of the object.
                i = at[addr]
                wrote = [j for j in range(i - 1, max(i - 24, -1), -1)
                         if dis[j][2].split(",")[0] in (recv, "w" + recv[1:])
                         and dis[j][1] not in ("str", "stur", "stp", "cmp", "tbz", "tbnz",
                                               "cbz", "cbnz", "tst")]
                tags = [j for j in range(i - 1, max(i - 24, -1), -1)
                        if dis[j][1] == "ldur" and dis[j][2].endswith(", #-1]")]
                assert tags and (not wrote or wrote[0] < tags[0]
                                 or dis[wrote[0]][1] == "mov"), hex(addr)
            where["x1" if recv == "x1" else "other" if isinstance(recv, str)
                  else "none" if recv is None else "stack"] += 1
    assert where == {"x1": 2142, "other": 523, "stack": 660, "none": 6}, where
    for name, want, wrong in (
            ("_deactivateRecursively", "a0.sel_m0xfd8(", "pool_0x2a00."),
            ("markNeedsBuild", "sel_0x498d(const TypeArguments{"
             '"_RenderObjectSemantics@27266271"}, ', "pool_0x818.")):
        body = [ln for f in jadart.decompile(CLEAN, name) for ln in f["body"]]
        assert any(want in ln for ln in body), body
        assert not any(wrong in ln for ln in body), body


def test_following_a_dispatch_receiver_costs_the_same_per_row_guard():
    """A guard: the receiver is followed from the class id read to the call only over
    `_RECV_WINDOW` rows, so many calls off one read, the shape that would make the walk
    quadratic, cost the same per row at four times the length. Counted in rows whose
    writes are asked for, not in time."""
    from jadart import expr

    def per_row(blocks):
        rows = []
        for _ in range(blocks):
            rows.append(("ldur", "x0, [x2, #-1]"))
            for _ in range(15):
                rows += [("ubfx", "x3, x0, #0xc, #0x14"), ("sub", "x30, x3, #5"),
                         ("ldr", "x30, [x21, x30, lsl #3]"), ("blr", "x30")]
        for _ in range(blocks * 61):                # and the same again with no read
            rows += [("ubfx", "x3, x0, #0xc, #0x14"), ("sub", "x30, x3, #5"),
                     ("ldr", "x30, [x21, x30, lsl #3]"), ("blr", "x30")]
        calls = [0]
        real = expr._def_use

        def counted(mn, op):
            calls[0] += 1
            return real(mn, op)
        expr._def_use = counted
        try:
            got = expr.detect_dispatch(
                [(i * 4, m, o, "") for i, (m, o) in enumerate(rows)])
        finally:
            expr._def_use = real
        assert len(got) == blocks * 15 + blocks * 61
        return calls[0] / len(rows)
    small, large = per_row(8), per_row(32)
    assert large <= small * 1.25 + 1, (small, large)
    assert large <= getattr(expr, "_RECV_WINDOW", 64), large


def test_a_dispatch_call_drops_only_a_first_word_that_is_its_receiver():
    """Lifted with no arity resolver, a dispatch call with its receiver in a register
    took the first word pushed for the receiver and left it out of the list. Where an
    argument is the only word pushed after the class id read, `str x3, [x15]`, the
    call printed `x2.sel_m0xffe()`, a list that says there is none (#383). The first
    word pushed is dropped only where it is the receiver; otherwise the list is not
    known and prints `(...)`."""
    read = [("ldur", "x0, [x2, #-1]"), ("ubfx", "x0, x0, #0xc, #0x14")]
    call = [("sub", "x30, x0, #0xffe"), *_TABLE_CALL]

    def lift(*mid):
        return _lift_rows([*read, *mid, ("mov", "x1, x2"), *call])
    unknown = ["return x2.sel_m0xffe(...);"]
    assert lift(("str", "x3, [x15]")) == unknown
    # argument zero is something else, or nothing pushed is the receiver
    assert lift(("stp", "x2, x3, [x15]")) == unknown
    assert lift(("stp", "x3, x4, [x15]")) == unknown
    assert lift() == unknown
    # the receiver is argument zero, pushed with it, before it or before the read
    listed = ["return x2.sel_m0xffe(x3);"]
    assert lift(("stp", "x3, x2, [x15]")) == listed
    assert lift(("str", "x2, [x15, #8]"), ("str", "x3, [x15]")) == listed
    assert _lift_rows([("str", "x2, [x15, #8]"), *read, ("str", "x3, [x15]"),
                       ("mov", "x1, x2"), *call]) == listed


def _key(reg="x2", text='"id"', off=0x29f0):
    """The row that loads a String off the pool into `reg`, with `annotate`'s note."""
    return ("ldr", f"{reg}, [x27, #{off:#x}]", f"  ; = {text}")


def test_a_call_with_no_list_says_which_constants_its_argument_registers_hold():
    """`map['id']` compiles to the class id read, `mov x1, x3`, the key loaded into x2
    and the call through the table. The list is not read, so the body printed
    `x3.sel_m0x1000(...)` and the key nowhere, on each of the 14 reads of a `fromMap`.
    The rows say x2 holds the String at the call, and the line now says that much. It
    does not say the callee takes it: the list stays `(...)`."""
    read = [("ldur", "x0, [x3, #-1]"), ("ubfx", "x0, x0, #0xc, #0x14")]
    call = [("sub", "x30, x0, #1, lsl #12"), *_TABLE_CALL]
    rows = [*read, ("mov", "x1, x3"), _key(), *call]
    assert _lift_rows(rows) == ['return x3.sel_m0x1000(...);   // x2 holds "id"']
    # two registers, in the order of the registers, and a direct call says it too
    assert _lift_rows([*read, ("mov", "x1, x3"), _key("x5", '"b"', 0x30),
                       _key("x2", '"a"', 0x28), *call]) == [
        'return x3.sel_m0x1000(...);   // x2 holds "a", x5 holds "b"']
    assert _lift_rows([_key(), ("bl", "#0x100"), ("ret", "")]) == [
        'return sub_0x100(...);   // x2 holds "id"']
    # a call folded into the line that reads it keeps its note, and two calls on a
    # line keep one each
    got = _lift_rows([_key(), ("bl", "#0x100"), ("mov", "x1, x0"),
                      _key("x2", '"b"', 0x30), ("bl", "#0x200"), ("ret", "")])
    assert [ln.split("   // ")[1] for ln in got if "holds" in ln] == [
        'x2 holds "id"', 'x2 holds "b"'], got
    assert not any("\x05" in ln or "\x06" in ln for ln in got), got
    # `lift -j` lists the String, since a line shows it
    from jadart.expr import lift_function
    body = lift_function(_pooled(rows))
    assert [s for _off, s in body.strings] == ['"id"'], body.strings


def test_the_keys_a_fixture_function_reads_from_a_map_are_on_its_lines():
    """`RawKeyEvent.fromMessage` (flutter, services/raw_keyboard.dart) reads
    `message['keymap']` and, for `'android'`, builds `RawKeyEventDataAndroid(flags:
    message['flags'], codePoint: message['codePoint'], keyCode: ..., plainCodePoint:
    ..., scanCode: ..., metaState: ..., eventSource: message['source'], vendorId: ...,
    productId: ..., deviceId: ..., repeatCount: message['repeatCount'])`. Each read is
    a call through the table with the key in x2, and the body named none of the keys.
    They are on the lines now, in the order of the source."""
    _needs_capstone()
    (fn,) = jadart.decompile(CLEAN, "RawKeyEvent.fromMessage")
    keys = [m.group(1) for ln in fn["body"] for m in [re.search(
        r'\.sel_m0x1000\(\.\.\.\);   // x2 holds "(\w+)"$', ln)] if m]
    assert keys[:12] == [
        "keymap", "flags", "codePoint", "keyCode", "plainCodePoint", "scanCode",
        "metaState", "source", "vendorId", "productId", "deviceId", "repeatCount"], keys
    # The keymap is switched on, and the names the switch compares that no line shows
    # are after the body. `"android"` is on a line, so it is not among them.
    from jadart.expr import UNSHOWN
    last = fn["body"][-1].strip()
    assert last.startswith(f"// {UNSHOWN}: "), last
    assert '"macos"' in last and '"android"' not in last, last


def _pooled(rows):
    """`rows` as `annotate` hands them to the lifter: beside them, which row loads the
    String of which pool slot (disasm.Annotated.pool_at)."""
    from jadart.disasm import Annotated
    ann = Annotated(_noted_509(rows))
    for a, _mn, op, note in ann:
        if note.startswith("  ; = \""):
            ann.pool_at[a] = int(op.split("#")[1].rstrip("]"), 16)
    return ann


def test_guard_a_call_note_names_only_what_the_register_holds_at_the_call():
    """The note is a fact about the registers at the call and nothing wider."""
    read = [("ldur", "x0, [x3, #-1]"), ("ubfx", "x0, x0, #0xc, #0x14")]
    call = [("sub", "x30, x0, #1, lsl #12"), *_TABLE_CALL]
    plain = ["return x3.sel_m0x1000(...);"]
    # written again before the call, or held in a register that passes no argument
    assert _lift_rows([*read, ("mov", "x1, x3"), _key(), ("mov", "x2, x9"),
                       *call]) == plain
    assert _lift_rows([*read, ("mov", "x1, x3"), _key("x9"), *call]) == plain
    # loaded for a store and left in the register: it was not written for the call
    # (ThemeData's `materialTapTargetSize` sat in x6 at `Typography.material2014(...)`)
    assert _lift_rows([_key(), ("stur", "w2, [x3, #0x43]"), ("bl", "#0x100"),
                       ("ret", "")]) == ['x3.field_0x44 = "id";',
                                         "return sub_0x100(...);"]
    # a call between destroys the register: the second call has no note
    got = _lift_rows([_key(), ("bl", "#0x100"), ("bl", "#0x200"), ("ret", "")])
    assert got == ['sub_0x100(...);   // x2 holds "id"', "return sub_0x200(...);"], got
    # one arm loads it and the other does not: the join does not hold it
    got = _lift_rows([("cbz", "x9, #0x8"), _key(), ("bl", "#0x100"), ("ret", "")])
    assert got == ["return sub_0x100(...);"], got
    # a list that is read prints the constant as the argument it is, with no note,
    # though an argument register holds it as well
    assert _lift_rows([*read, _key("x2"), ("stp", "x2, x3, [x15]"),
                       ("mov", "x1, x3"), *call]) == [
        'return x3.sel_m0x1000("id");']
    # a const object too long to read beside a call is left out; a String never is
    long = "const Foo{" + ", ".join(f"field_{i:#x}: {i}" for i in range(8, 60, 4)) + "}"
    assert _lift_rows([_key("x2", long), ("bl", "#0x100"), ("ret", "")]) == [
        "return sub_0x100(...);"]
    text = '"' + "k" * 150 + '"'
    assert _lift_rows([_key("x2", text), ("bl", "#0x100"), ("ret", "")]) == [
        f"return sub_0x100(...);   // x2 holds {text}"]


def test_a_note_on_a_call_never_follows_a_brace():
    """`if (f(...)) {   // x2 holds "id"` hid the brace from every reader that finds a
    block by the end of a line, `--dart` and the oracles among them: 49 functions of
    the fixture no longer balanced. The note is above the `if`, and in the block where
    the line closes another one first."""
    got = _lift_rows([_key(), ("bl", "#0x100"), ("cbz", "x0, #0x18"),
                      ("bl", "#0x200"), ("mov", "x0, #2"), ("ret", ""),
                      ("mov", "x0, #4"), ("ret", "")])
    at = got.index('// x2 holds "id"')
    assert got[at + 1].startswith("if (sub_0x100(...)"), got
    assert got[at + 1].endswith("{"), got
    from jadart.expr import _NOTE_CLOSE, _NOTE_OPEN, _noted
    mark = f"{_NOTE_OPEN}0{_NOTE_CLOSE}"
    lines = ["  if (a) {", "    g();", f"  }} else if (f(...{mark})) {{", "    h();", "  }"]
    assert _noted(lines, {'x2 holds "id"': 0}, (), "  ", 1) == [
        "  if (a) {", "    g();", "  } else if (f(...)) {", '    // x2 holds "id"',
        "    h();", "  }"]


def test_a_string_the_code_loads_and_no_line_shows_is_listed_after_the_body():
    """A String pushed for a call whose list is not read is on no line, and `grep` over
    an export missed the function. The body ends with the Strings its code loads and
    none of its lines shows. One a line shows is not repeated."""
    from jadart.expr import UNSHOWN, lift_function
    rows = [("ldur", "x0, [x3, #-1]"), ("ubfx", "x0, x0, #0xc, #0x14"),
            _key("x9", '"hidden"', 0x30), ("str", "x9, [x15]"), ("mov", "x1, x3"),
            _key(), ("sub", "x30, x0, #1, lsl #12"), *_TABLE_CALL]
    body = lift_function(_pooled(rows))
    got = [ln.strip() for ln in body]
    assert got == ['return x3.sel_m0x1000(...);   // x2 holds "id"',
                   f'// {UNSHOWN}: "hidden"'], got
    assert sorted(s for _off, s in body.strings) == ['"hidden"', '"id"'], body.strings
    # nothing to say: no line is added
    body = lift_function(_pooled([_key(), ("mov", "x0, x2"), ("ret", "")]))
    assert [ln.strip() for ln in body] == ['return "id";'], list(body)


def test_a_class_id_moved_before_the_add_still_names_the_call():
    """`get:locale` reads the class id into x1, swaps it with the object through x16
    and adds the selector offset to the copy in x0, and the call printed
    `dispatch(...)`: only an add to the register the `ubfx` wrote was a selector
    (#404). A whole copy of the class id is the class id, in one move or two. One
    added to first, or moved through memory, is not followed."""
    from jadart.expr import detect_dispatch

    def site(*mid):
        rows = [("ldur", "x1, [x0, #-1]"), ("ubfx", "x1, x1, #0xc, #0x14"), *mid,
                *_TABLE_CALL]
        got = detect_dispatch([(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)])
        assert len(got) == 1, got
        return next(iter(got.values())), _lift_rows(rows)
    add = [("mov", "x17, #0x48e9"), ("add", "x30, x0, x17")]
    swap = [("mov", "x16, x0"), ("mov", "x0, x1"), ("mov", "x1, x16")]
    assert site(*swap, *add) == (("x1", 0x48e9), ["return x0.sel_0x48e9(...);"])
    assert site(("mov", "x16, x0"), ("mov", "x2, x1"), ("mov", "x0, x2"),
                ("mov", "x1, x16"), *add) == (("x1", 0x48e9),
                                              ["return x0.sel_0x48e9(...);"])
    assert site(*swap, ("sub", "x30, x0, #0xfd8"))[0] == ("x1", -0xfd8)
    # a sum of two adds is still not read, as it was not without the move
    assert site(("add", "x0, x1, #5"), ("sub", "x30, x0, #3"))[0] == (None, None)
    declined = ["var t0 = dispatch(...);   // virtual dispatch", "return t0;"]
    for mid in ([("mov", "x16, x0"), ("mov", "x2, x1"), ("stur", "x2, [x29, #-8]"),
                 ("ldur", "x0, [x29, #-8]"), ("mov", "x1, x16"), *add],
                [*swap[:2], ("ldr", "x0, [x27, #8]"), swap[2], *add],
                [*swap[:2], ("add", "w0, w0, #1"), swap[2], *add]):
        assert site(*mid) == ((None, None), declined), mid


def test_a_call_through_the_thread_is_cut_only_in_the_rows_a_deferred_unit_has():
    """A deferred unit calls the stack overflow stub through the entry the thread
    holds, `ldr x30, [x26, #N]`, `blr x30` and `b` back, and that slow path is cut.
    The same call through another register, or of another register than the one
    loaded, is not those rows and prints (#509). x17 is lost past it as past the stub
    by name, and a double where the entry is that of the stub that keeps no FPU
    register."""
    assert _lift_485(_CUT_509 % _THREAD_509) == _KEPT_509
    got = _lift_485(_CUT_509 % _THREAD_509.replace("x30", "x9"))
    assert "var t1 = THR.field_0x240(...);" in got and _KEPT_509[0] not in got, got
    got = _lift_485(_CUT_509 % _THREAD_509.replace("blr x30", "blr x12"))
    assert "var t1 = 7(...);" in got and _KEPT_509[0] not in got, got
    for reg, want in (("x17", _lost("x17")), ("x30", _lost("x30")), ("x12", _KEPT_509)):
        assert _lift_485(_CUT_509.replace("x12", reg) % _THREAD_509) == want, reg


def test_a_call_through_the_thread_is_cut_only_at_a_stack_overflow_entry():
    """`ldr x30, [x26, #N]`, `blr x30` and `b` back was cut for any N, and the
    thread holds the entries of stubs that throw and of one that calls a native
    pointer held in a register: any of them was called unseen. It is cut only where
    N is the entry of a stack overflow stub at the Thread offset the snapshot's
    release has it (`vmstubs.THREAD_SLOTS`), and where the release is not known
    neither is the entry, and the path prints (#509)."""
    for off in ("0x250", "0x280", "0x60", "0x700"):
        got = _lift_485(_CUT_509 % _THREAD_509.replace("0x240", off))
        assert f"var t1 = THR.field_{off}(...);" in got and _KEPT_509[0] not in got, got
    # 3.3.4 has the two entries at 0x228 and 0x230.
    got = _lift_485(_CUT_509 % _THREAD_509, dart="3.3.4")
    assert "var t1 = THR.field_0x240(...);" in got, got
    assert _lift_485(_CUT_509 % _THREAD_509.replace("0x240", "0x230"),
                     dart="3.3.4") == _KEPT_509
    for dart in (None, "1.0.0"):
        got = _lift_485(_CUT_509 % _THREAD_509, dart=dart)
        assert "var t1 = THR.field_0x240(...);" in got, (dart, got)


def test_the_rows_after_a_call_say_whether_its_caller_reads_a_second_value():
    """What the resolver reads after each `bl`: a read of x1 before anything writes
    it, on any way on from the call, as the lifter reads the same call. Both ways of
    a conditional branch are walked and a jump to where it goes, and a `bl` to a stub
    that gives x1 back is read past. Another call, an indirect jump, a trap, a row
    that does not decode and the end of the caller say nothing, and a `ret` asks
    whether the caller hands x1 on to its own callers (#502)."""
    from jadart.disasm import UNDECODABLE
    from jadart.expr import _reads_second

    def reads(*rows, **kw):
        return _reads_second({4 * i: r for i, r in enumerate(rows)}.get, 0, **kw)
    read, write = ("mov", "x3, x1"), ("mov", "x1, x2")
    assert reads(read)
    assert reads(("mov", "x3, x0"), ("ldur", "x2, [x1, #7]"))
    assert reads(("cbz", "x1, #0x10"))
    assert reads(("blr", "x1"))                  # read before the call it makes
    assert not reads(write, read)
    assert not reads(("mov", "x3, x10"), ("mov", "x4, x11"))
    # Down the way a branch falls through, the way it takes, and where a jump goes.
    assert reads(("tbnz", "w0, #4, #0x10"), read)
    assert reads(("cbz", "x0, #0x8"), write, read)
    assert reads(("b.eq", "#0x8"), write, read)
    assert reads(("b", "#0x8"), write, read)
    assert not reads(("b", "#0x8"), read, write)
    assert not reads(("cbz", "x0, #0x8"), write, write, read)
    # Round a loop once.
    assert not reads(("mov", "x3, x0"), ("cbz", "x0, #0x0"), ("b", "#0x0"))
    # A stub that gives x1 back is read past, and no other call is.
    kept = {"keeps": lambda op: op == "#0x100"}
    assert reads(("bl", "#0x100"), read, **kept)
    assert not reads(("bl", "#0x200"), read, **kept)
    assert not reads(("bl", "#0x100"), read)
    for stop in (("blr", "x9"), ("br", "x9"), ("brk", "#0"), ("hlt", "#0"),
                 (UNDECODABLE, "")):
        assert not reads(stop, read), stop
    # A `ret` hands x1 on where nothing wrote it, and what follows it is not read.
    assert not reads(("ret", ""), read)
    assert reads(("mov", "x3, x0"), ("ret", ""), hands_on=lambda: True)
    assert not reads(("mov", "x3, x0"), ("ret", ""), hands_on=lambda: False)
    assert not reads(write, ("ret", ""), hands_on=lambda: True)


def test_a_call_whose_x4_holds_no_descriptor_still_declines_what_it_cannot_list():
    """The other side of #426: a call whose x4 holds no descriptor is one handed none,
    and keeps every reason such a call has to print `...`. A callee that reads x4
    takes a list nothing here counts, a register written past the last the callee
    reads or a double is an argument the list would leave out, and a target no range
    covers is not known. A descriptor loaded from its pool slot is still the list,
    named arguments and all, whether or not the callee is seen to read x4 (#426)."""
    pool = _pool_358(*_POOL_358)
    no = ["return sub_0x100(...);"]
    assert _lift_358(_local_x4_426(_REGS_358), pool,
                     _callee_358(None, ("x1", "x2"), desc=True)) == no
    # ...whatever count the callee's loads give it.
    assert _lift_358(_local_x4_426(_REGS_358), pool,
                     _callee_358(2, ("x1", "x2"), desc=True)) == no
    assert _lift_358(_local_x4_426(_REGS_358), pool, _callee_358(1, ("x1",))) == no
    assert _lift_358(_local_x4_426(_REGS_358 + [("fmov", "d0, #1.0")]), pool,
                     _callee_358(2, ("x1", "x2"))) == no
    unknown = lambda pc: None
    unknown.args, unknown.entry, unknown.convention = (lambda pc: ()), (
        lambda pc: None), "reg"
    assert _lift_358(_local_x4_426([("str", "x22, [x15]")]), pool, unknown) == no
    assert _lift_358(_REGS_358 + _PUSH3_358 + [("ldr", "x4, [x27, #0x10]"),
                                               ("bl", "#0x100")], pool,
                     _callee_358(2, ("x1", "x2"))) == [
        "return sub_0x100(7, 9, left: NULL, top: NULL, right: NULL);"]


def test_the_resolver_says_which_v_registers_a_callee_reads_and_whether_it_has_this():
    """#408: a call that hands a callee doubles lists them up to the highest V register
    the callee reads, so `_entry_read` names them where it said only that one was read,
    and whether the callee takes a receiver is the static bit of its Function, which
    EntryNames hands the resolver. Where the bit does not calibrate, or no Function
    owns the code, nothing is said: the fallback that takes every Function for an
    instance method's would give a static callee a receiver."""
    from jadart.expr import _entry_read
    rows = lambda rs: [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rs)]
    assert _entry_read(rows([("ldur", "x9, [x1, #7]"), ("fadd", "d4, d1, d1"),
                             ("ret", "")]), False) == (None, (), (("x1",), False,
                                                                  ("d1",)))
    assert _entry_read(rows([("fadd", "d4, d2, d0"), ("ret", "")]), False)[2] == (
        (), False, ("d0", "d2"))
    # the zero idiom and a write first read nothing
    assert _entry_read(rows([("eor", "v0.16b, v0.16b, v0.16b"), ("fmov", "d1, #1.0"),
                             ("fadd", "d4, d1, d0"), ("ret", "")]), False)[2] == (
        (), False, False)
    _needs_capstone()
    import dataclasses
    from jadart.disasm import load_instructions, named_ranges
    from jadart.expr import make_arity_resolver
    from jadart.program import EntryNames, _KIND_INDEX
    image, fr, hdr = load_instructions(CLEAN)
    arity = make_arity_resolver(image)
    assert arity.receiver(0) is None
    EntryNames(image, fr, hdr.epoch, arity)
    # past the last range no Function owns the code
    assert arity.owner(len(image.text) + 0x1000) is None
    pc = lambda nm: named_ranges(image, fr, nm)[0][1].pc_offset
    assert arity.receiver(pc("scaleByDouble")) is True
    assert arity.receiver(pc("yFromLstar")) is False
    assert arity.entry(pc("yFromLstar"))[2] == ("d0",)
    # no static witness: the bit does not calibrate, and nothing is said
    witness = _KIND_INDEX["ImplicitStaticGetter"]
    blind = dataclasses.replace(fr, functions=[f for f in fr.functions
                                               if f[3] & 0x1F != witness])
    arity = make_arity_resolver(image)
    EntryNames(image, blind, hdr.epoch, arity)
    assert arity.receiver(pc("scaleByDouble")) is None
    # an obfuscated build: the ranges it kept no Code for are owned by nothing
    image, fr, hdr = load_instructions(OBF)
    arity = make_arity_resolver(image)
    EntryNames(image, fr, hdr.epoch, arity)
    lost = [cr for cr in image.all_ranges if cr.owner_ref == -1]
    assert lost and all(arity.receiver(cr.pc_offset) is None for cr in lost[:200])


_CALL_FIRST_486 = """
stp x29, x30, [x15, #-16]!
mov x29, x15
bl CALL
ldur x1, [x20, #31]
add x2, x0, #6
cbnz x1, E
cbnz x2, E
{arm}
E:
mov x0, {ret}
mov x15, x29
ldp x29, x30, [x15], #16
ret
"""


def _call_first_486(body):
    """Each line of `body` that reads the field, and whether the call stands before it
    in the text, which is the order Dart runs them in."""
    return [(ln.strip(), "foo(" in ln and ln.index("foo(") < ln.index("field_0x20"))
            for ln in body if "field_0x20" in ln]


def test_a_call_is_not_folded_behind_a_field_read_and_an_and():
    """A call made before a field read is not folded into a reader that reads the field
    first (#486). With a declaration between the call's line and its reader, the fold
    looked past the declaration and printed `if (x20.field_0x20 == 0 &&
    (foo(...) + 6) == 0) {`: the field read first, and the call only when it was 0. The
    CPU made the call on every input; the body made it on none of 40."""
    body = _lift_485(_CALL_FIRST_486.format(arm="add x1, x24, #5\nb J\nJ:", ret="x1"))
    assert body[0] == "var t0 = foo(...);", body
    assert not any(first for _, first in _call_first_486(body)), body


def test_a_call_is_not_folded_behind_a_field_read_with_nothing_between():
    """The same with no declaration between the two lines, a fault main had too (#486):
    a value used once is folded into its reader only where nothing the reader runs
    before the name can skip it or run ahead of it. A load may still move past a load. A
    value that is only arithmetic does nothing that can be seen and folds anywhere."""
    body = _lift_485(_CALL_FIRST_486.format(arm="stur x24, [x20, #7]", ret="x24"))
    assert body[0] == "var t0 = foo(...);", body
    from jadart.expr import _fold_keeps_order
    for value, reader, ok in (
            ("f()", "  return t0;", True), ("f()", "  a.m(t0);", True),
            ("f()", "  x.f = t0;", True), ("f()", "  if (t0 == 0) {", True),
            ("a + b", "  if (x.a == 0 && t0 == 0) {", True),
            ("new Closure(f, a1)", "  g(this.field_0x14, t0);", True),
            ("f()", "  this._a@3352 = t0;", True),
            ("f()", "  if (a0.toUnsigned(32) == (t0 << 1)) {", True),
            ("f()", "  this.field_0x24.m(this.field_0x24, t0);", False),
            ("f()", "  if (a || t0) {", False), ("x.f", "  foo(a.b, t0);", True),
            ("x.f", "  foo(g(), t0);", False), ("f()", "  foo(a.b, t0);", False),
            ("f()", "  foo(bar(x), t0);", False), ("f()", "  while (t0 != 0) {", False)):
        assert _fold_keeps_order(value, reader, "t0") is ok, (value, reader)


def test_a_double_is_lost_at_a_pool_call_box_that_keeps_no_fpu():
    """A Smi box whose fall through calls the stub through a pool slot is cut as the
    one that calls it with a `bl` is, and the stub's name says the same: the one that
    keeps no FPU register may write a double, and one read past the box is a name no
    row sets. The stub that keeps them leaves it as it was (#509)."""
    src = ("ldur d1, [x20, #7]\n" + _SMI_509 % (_POOL_509 + "stur x2, [x0, #7]\n")
           + "stur d1, [x20, #0x17]\nret\n")
    assert _lift_pooled_509(src) == ["var d1_unknown;", "x20.field_0x18 = d1_unknown;",
                                     "return x2;"]
    assert _lift_pooled_509(src, "_iso_stub_AllocateMintSharedWithFPURegsStub") == [
        "x20.field_0x18 = x20.field_0x8;", "return x2;"]


def test_a_signature_that_does_not_match_the_callee_code_lists_nothing():
    """The other side: a signature with more parameters that may be doubles than the
    callee reads V registers does not say which of them is boxed, and one that
    disagrees with the code over the receiver or the x registers read is not trusted.
    Each keeps `...` (#408). The one with a receiver the signature does not declare
    listed `(x5, 1.0)` before, on the code alone."""
    no = ["return sub_0x100(...);"]
    one = [("mov", "x1, x5"), ("fmov", "d0, #1.0"), ("bl", "#0x100")]
    for regs, recv, params in [(("x1",), False, (False, ("d", "d"))),
                               (("x1",), False, (False, ("x", "d", "d"))),
                               (("x1",), False, (True, ("d",))),
                               (("x1",), True, (False, ("x", "d"))),
                               (("x1", "x2"), False, (False, ("x", "d"))),
                               (("x1",), None, (False, ("x", "d")))]:
        assert _lift_358(one, None, _signed_408(regs, ("d0",), recv, params)) == no, (
            regs, recv, params)
    # two that may be doubles, both written, and a callee that reads only d0
    assert _lift_358([("fmov", "d1, #2.0")] + one, None, _signed_408(
        ("x1",), ("d0",), False, (False, ("x", "d", "d")))) == no
    # a receiver the code takes and the signature does not declare
    assert _lift_358(one, None,
                     _signed_408(("x1",), ("d0",), True, (False, ("d",)))) == no
    # an x register the callee hands on that the list does not hold: it reads only d0
    # and passes x1 on, which `(1.0)` would leave out
    fwd = _signed_408((), ("d0",), False, (False, ("d",)))
    fwd.forwards = lambda pc: ("x1", "d0")
    assert _lift_358(one, None, fwd) == no


def test_guard_a_register_popped_after_a_call_is_not_one_put_back():
    """A slow path saves d0 around its call and pops it. d0 holds the value loaded before
    the test, which nothing past the join spells, and it is no value the function was
    entered with. A bare `d0` said it was, so it prints as a value nobody knows. Naming
    the join would add three lines and say no more than that does."""
    got = _lift_485("""
        stp x29, x30, [x15, #-16]!
        mov x29, x15
        ldur d0, [x0, #0xb]
        cbz x2, LA
        str q0, [x15, #-0x10]!
        str x3, [x15, #-8]!
        bl #0x9000
        ldr x3, [x15], #8
        ldr q0, [x15], #0x10
        LA:
        stur d0, [x3, #7]
        mov x15, x29
        ldp x29, x30, [x15], #16
        ret
    """)
    assert got[-2:] == ["t5.field_0x8 = d0_unknown;", "return d0;"], got
    assert not any(ln.endswith((" = d0;", " = d0_unknown;")) for ln in got[:-2]), got


def test_only_a_short_tail_with_no_call_in_it_is_copied():
    """Three rows are copied and four are not (`_VALUE_COPY`), and no call is, however
    short its block: printed twice it would read as two calls (#425)."""
    for tail, copied in (("mov x0, #2\n", True),
                         ("stur x5, [x2, #0x1f]\nstur x6, [x2, #0x27]\n"
                          "mov x0, #2\n", True),
                         ("stur x5, [x2, #0x1f]\nstur x6, [x2, #0x27]\n"
                          "stur x7, [x2, #0x2f]\nmov x0, #2\n", False),
                         ("nop\nnop\nnop\nmov x0, #2\n", True),
                         ("bl #0x9000\n", False)):
        got = _lift_485(_VALUE_425.format(tail=tail))
        assert _no_gotos_425(got) is copied, (tail, got)
        assert sum("sub_0x9000" in ln for ln in got) == (tail[:2] == "bl"), got


def test_a_copy_of_a_dispatch_call_is_read_as_one():
    """What the rows before the lift say of a call, that it goes through the dispatch
    table, is kept by its address too, and holds for each copy of it (#425)."""
    call = ("ldur x0, [x1, #-1]\nubfx x0, x0, #0xc, #0x14\nsub x30, x0, #0xfda\n"
            "ldr x30, [x21, x30, lsl #3]\nblr x30")
    got = _lift_485(_WAYS_425.format(a="nop", b="nop", tail=call))
    assert got.count("return x1.sel_m0xfda(...);") == 2 and _no_gotos_425(got), got


def test_code_no_edge_reaches_keeps_its_own_value_at_a_tail_it_shares():
    """The rows after the second `b LJ` are reached by no edge, and go on to LT as two of
    the body's branches do. With one of those copied the label had one way in left, and
    read the 5 of that one for the section's goto too: the 9 was gone. The section has a
    copy as well, though one goto only took the place of another by it (#425)."""
    code = """
        cbz x1, LA
        mov x4, #5
        cbz x2, LT
        b LJ
        LA:
        mov x4, #6
        cbz x5, LT
        b LJ
        mov x4, #9
        {}
        LT:
        mov x0, x4
        LJ:
        stur x0, [x3, #0xf]
        {}
        ret
        """
    stores = "\n".join(f"stur x6, [x3, #{23 + 8 * k}]" for k in range(8))
    for more in "", stores:
        got = _lift_485(code.format("", more))
        at = next(i for i, ln in enumerate(got) if ln.startswith("// reached by no edge"))
        assert any(re.search(r"\b9;", ln) for ln in got[at:]), (more, got)
        assert not any(re.search(r"\b9;", ln) for ln in got[:at]), (more, got)


def test_a_tail_code_past_a_trap_goes_to_as_well_is_not_copied():
    """The section past the `brk` leaves to LT, as two of the body's branches do. It is
    no way in the lines under a label are worked out for, so LT keeps its label and the
    section the 9 it sets (#425)."""
    from jadart import expr
    rows = _rows_noted_425("""
        cbz x1, LA
        cbz x2, LT
        stur x5, [x9, #7]
        b LE
        LA:
        cbz x3, LT
        stur x6, [x9, #7]
        LE:
        cbz x7, LQ
        ret
        LQ:
        brk #0
        mov x4, #9
        cbz x6, LT
        stur x7, [x9, #15]
        ret
        LT:
        mov x0, x4
        ret
        """)
    assert not [b for b in expr.tier3_graph(rows).blocks if b >= expr._COPY_AT]
    got = [ln.strip() for ln in expr.lift_function(rows)]
    assert got.count("return 9;") == 1 and got.count("return x4;") == 1, got


def test_a_tail_left_to_the_code_past_a_trap_is_of_that_code():
    """LT is the tail of a branch out of the loop, and the code after a trap runs on into
    it. The branch has a copy, so LT is left to the code past the trap alone, and the
    blocks tier 3 takes for that code are asked of the new graph (#425)."""
    from jadart import cfg, expr
    rows = _rows_noted_425("""
        L4:
        cbz x23, L5
        cbz x1, LT
        b L4
        L5:
        brk #0
        nop
        LT:
        mov x0, x4
        ret
        """)
    g = expr.tier3_graph(rows)
    assert len([b for b in g.blocks if b >= expr._COPY_AT]) == 1, sorted(g.blocks)
    assert 0x1014 in g.trapped and g.trapped == cfg.past_trap(
        g.blocks, g.entry, cfg.entry_reach(g.blocks, g.entry), g.cut), g.trapped


def test_a_value_set_before_a_tail_that_reloads_the_register_is_kept():
    """`x = (c && f()) ? 6 : x`, x1 read back from its slot in a tail both tests go to.
    With a copy of the tail for each, the 6 is one way of two in and printed (#425)."""
    got = _lift_485("""
        stp x29, x30, [x15, #-16]!
        mov x29, x15
        sub x15, x15, #32
        stur x1, [x29, #-8]
        cbz x2, LA
        bl #0x9000
        cbz x0, LA
        mov x1, #6
        b LB
        LA:
        ldur x1, [x29, #-8]
        LB:
        stur x1, [x20, #15]
        mov x0, x1
        mov x15, x29
        ldp x29, x30, [x15], #16
        ret
    """)
    assert got == ["var t2 = x1;", "if (x2 != 0) {", "var t0 = sub_0x9000(...);",
                   "var t1 = x1;", "if (t0 != 0) {", "t1 = 6;", "}", "t2 = t1;", "}",
                   "x20.field_0x10 = t2;", "return t2;"], got


def test_a_register_the_rows_do_not_give_back_is_the_call_s():
    """What may not keep a value: one popped into another register or in another order,
    a double saved by its low half, a pop by less than was pushed, a pop left out, SP
    moved or a saved slot written on either side of the call, the result or another
    register moved where a pop then writes, into SP or out of one the call took, a push
    that leaves room, and a save round a call of anything but an allocation. Each reads
    as the call left it. FP and LR are the frame's and not values: never among them."""
    x_pair = "ldp x2, x6, [x15], #0x10\n"
    call = "bl DBL\nmov x3, x0\n"
    low = "stp d1, d2, [x15, #-0x10]!\nstp x2, x6, [x15, #-0x10]!\n"
    for slow in (
            _PUSH_BOX.replace("q2", "q3") + call + _POP_BOX,
            _PUSH_BOX + call + x_pair + "ldp q2, q1, [x15], #0x20",
            low + call + x_pair + "ldp d1, d2, [x15], #0x10",
            _PUSH_BOX + call + x_pair + "ldp q1, q2, [x15], #0x10",
            _PUSH_BOX + call + x_pair + "add x15, x15, #0x20"):
        d, x, got = _box_room(slow)
        assert x and not d, (slow, got)
    for slow in (
            _PUSH_BOX + "sub x15, x15, #0x10\n" + call + _POP_BOX,
            _PUSH_BOX + call + "add x15, x15, #0x10\n" + _POP_BOX,
            _PUSH_BOX + "str x5, [x15, #8]\n" + call + _POP_BOX,
            _PUSH_BOX + call + "str x0, [x15, #8]\n" + _POP_BOX,
            _PUSH_BOX + "bl DBL\nmov x6, x0\n" + _POP_BOX,
            _PUSH_BOX + "bl DBL\nmov x3, x6\n" + _POP_BOX,
            _PUSH_BOX + "bl DBL\nmov x15, x0\n" + _POP_BOX,
            _PUSH_BOX.replace("-0x10", "-0x20") + call + _POP_BOX,
            _PUSH_BOX + "bl CALL\nmov x3, x0\n" + _POP_BOX,
            "bl DBL\nmov x3, x0"):
        d, x, got = _box_room(slow)
        assert not d and not x, (slow, got)
    from jadart.expr import _saved_round, lift_function
    stub = "  ; -> _iso_stub_%sStub"
    rows = [("cbz", "x3, #0xc"), ("add", "x0, x2, #1"), ("ret", ""),
            ("str", "x2, [x15, #-8]!"), ("bl", "#0x900", None),
            ("ldr", "x2, [x15], #8"), ("b", "#0x4")]
    for name, kept in (("AllocateDouble", True), ("InstantiateTypeArguments", False)):
        got = lift_function(_noted_509([(*r[:2], stub % name) if len(r) > 2 else r
                                        for r in rows]))
        assert any("SP" in ln for ln in got) is not kept, (name, got)
    rows = _noted_509([("stp", "x29, x30, [x15, #-0x10]!"), ("bl", "#0x900"),
                       ("ldp", "x29, x30, [x15], #0x10")])
    assert not _saved_round(rows, 1)


def test_a_register_not_saved_round_an_allocation_is_the_call_s():
    """The stub is free to write every register the rows do not push: the one beside the
    saved ones reads as the call left it."""
    d, x, got = _box_room("stp q1, q2, [x15, #-0x20]!\nstr x2, [x15, #-8]!\nbl DBL\n"
                          "mov x3, x0\nldr x2, [x15], #8\nldp q1, q2, [x15], #0x20")
    assert d and not x, got


def test_a_store_of_part_of_a_pushed_word_leaves_the_call_list_unread():
    """`str x2, [SP]; str w9, [SP]` left the word reading x9 whole, and the call took
    it as an argument whose top half is x2's: `foo(x1, x9)` (#580). Each store here
    writes fewer bytes than a word of the list, on one way into the call or on every
    one, so the list is not known."""
    two = _TWO_580
    for stores in (two + "str w9, [x15]", two + "strh w9, [x15]",
                   two + "strb w9, [x15]", two + "str s0, [x15]",
                   "sub x15, x15, #16\nstr x1, [x15, #8]\nstr w9, [x15]",
                   "str x1, [x15, #-8]!\nstr w9, [x15, #-8]!",
                   "str x1, [x15, #-8]!\nstr w9, [x15, #-8]!\nstr x2, [x15, #-8]!",
                   "str x1, [x15, #-8]!\nsub x15, x15, #8\nstp w9, w10, [x15]",
                   two + "cbz x3, L1\nstr w9, [x15]\nb L2\nL1:\nstr x9, [x15]\nL2:",
                   two + "cbz x3, L1\nstr x9, [x15]\nb L2\nL1:\nstr w9, [x15]\nL2:"):
        assert _lift_485(_FRAME_580 % (stores + "\nbl CALL")) == [
            "return foo(...);"], stores
    # A call before the part store takes its list, and the one after does not.
    assert _lift_485(_FRAME_580 % (two + "bl CALL\nstr x3, [x15, #-8]!\n"
                                   "str x4, [x15, #-8]!\nstrb w9, [x15]\nbl CALL")) == [
        "foo(x1, x2);", "return foo(...);"]


def test_guard_574_a_copy_of_a_call_result_and_one_nothing_reads_print_as_before():
    """What #574 leaves as it was: a copy of the result the loop makes in a register
    of its own, read after the loop, is carried as any register the loop writes is;
    and a result nothing after the loop reads gets no name."""
    got = _lift_485("mov x19, #3\nmov x23, #0\nL1:\ncbz x19, L2\nsub x19, x19, #1\n"
                    "bl CALL\nmov x23, x0\nb L1\nL2:\nmov x0, x23\nret\n")
    assert "t1 = t2;" in got and got[-1] == "return t1;", got
    got = _lift_485(_LOOP_574 + "mov x0, x22\nret\n")
    assert got == ["var t0 = 3;", "while (true) {", "if (t0 != 0) {", "foo(...);",
                   "} else {", "break;", "}", "t0 -= 1;", "}", "return NULL;"], got


def test_a_register_read_after_a_call_destroyed_it_is_named_by_it():
    """A call leaves x4 with a value nobody knows. A read of it printed a temporary no
    line sets, `var t0; ... return t0;`, and at a join `t1 = t0;`, which reads as a value.
    The name says which register it is, the same in straight code, at a join and round a
    loop (#587)."""
    _needs_capstone()
    assert _lift_485("bl #0x9000\nmov x0, x4\nret\n") == [
        "var x4_unknown;", "sub_0x9000(...);", "return x4_unknown;"]
    body = _lift_485("cbz x1, L1\nbl #0x9000\nb L2\nL1:\nmov x4, #3\nL2:\nmov x0, x4\n"
                     "ret\n")
    arm = re.search(r"(t\d+) = x4_unknown;", "\n".join(body))
    assert arm and f"{arm.group(1)} = 3;" in body, body
    assert body[-1] == f"return {arm.group(1)};", body
    body = _lift_485("mov x4, #1\nL:\nstur x4, [x19, #7]\nbl #0x9000\ncbnz x0, L\nret\n")
    kept = re.search(r"var (t\d+) = 1;", "\n".join(body))
    assert kept and f"{kept.group(1)} = x4_unknown;" in body, body
    # a double, and the FPU register's name with it
    assert "x19.field_0x8 = d3_unknown;" in _lift_485(
        "bl #0x9000\nstur d3, [x19, #7]\nret\n")


def test_what_two_calls_leave_in_one_register_is_two_names():
    """What the second call leaves in x4 is not what the first one left, so the two reads
    may not print one name (#587)."""
    _needs_capstone()
    body = _lift_485("bl #0x9000\nstur x4, [x19, #7]\nbl #0x9100\nstur x4, [x19, #15]\n"
                     "ret\n")
    assert "x19.field_0x8 = x4_unknown;" in body, body
    assert "x19.field_0x10 = x4_unknown_2;" in body, body


def test_sp_put_back_from_its_copy_after_a_call_to_c_is_known():
    """A leaf FFI call keeps SP in x19 and puts it back after, `mov x15, sp` first. x19
    is one AAPCS64 has a C function keep, and a call with the native `sp` at the aligned
    SP is one to C. Where nothing says that, or something wrote the copy, it is any
    register (#581)."""
    leaf = ("mov x19, x15\nand x15, x15, #0xfffffffffffffff0\nmov x25, sp\nmov sp, x15\n"
            "blr x9\nmov x15, sp\nmov sp, x25\nmov x15, x19\nldr x0, [x15, #8]\nret\n")
    assert _lift_485(leaf) == ["(dynamic call)(...);", "var t2 = SP.field_0x8;",
                               "return t2;"]
    back = "mov x15, x19\n"
    for rows in (leaf.replace("mov sp, x15\n", ""), leaf.replace("x19", "x9"),
                 leaf.replace("and x15, x15, #0xfffffffffffffff0\n", ""),
                 leaf.replace(back, "ldr x19, [x1]\n" + back)):
        got = _lift_485(rows)
        assert got[-2].endswith(" = x15.field_0x9;"), (rows, got)


def test_guard_a_spill_a_call_may_write_or_that_is_in_the_list_is_not_kept():
    """The guards for #579. A store off SP is the slot's only where each call after it is
    shown to end below: a callee may write the words it is handed. And a store off FP is
    passed over only where its place against SP is known and outside the list."""
    push = [("str", "x1, [x15, #-8]!"), ("str", "x2, [x15, #-8]!")]
    spill, run = ("str", "x9, [x15, #0x10]"), _SWITCH_RUN_581
    raw = ["var t0 = (FP - 8).field_0x0;", "return t0;"]
    # A call no row says the list of; one handed the slot itself; pushed first it is
    # the type-argument vector, and the call's own.
    for rows in (push + [spill] + run + [("bl", "#0x900")],
                 push + [spill] + run + [("add", "x15, x15, #8")] + run,
                 [("str", "x9, [x15]")] + push + run):
        assert _spilled_579(rows)[-2:] == raw, rows
    assert _spilled_579([("str", "x9, [x15]")] + push + run)[0] == (
        "pool_0x18(x9, x1, x2);")
    # Two blocks on, a call is one the store reaches.
    got = _spilled_579(push + [spill] + run + [("cbz", "x0, #0x38"), ("cbz", "x3, #0x38"),
                                               ("bl", "#0x900"), ("nop", "")])
    assert "return x9;" not in got, got
    # Off FP: over a word of the list, whole or in part, where an alignment leaves SP
    # not known against FP, and where x29 holds something else.
    for rows in (push + [("stur", "x9, [x29, #-0x10]")],
                 push[:1] + [("stp", "x8, x9, [x29, #-0x10]")] + push[1:],
                 push + [("stur", "x9, [x29, #-0xc]")],
                 [("and", "x15, x15, #0xfffffffffffffff0"), push[0],
                  ("stur", "x9, [x29, #-8]"), push[1]],
                 [("ldr", "x29, [x3, #7]"), push[0], ("stur", "x9, [x29, #-8]"),
                  push[1]]):
        got = _spilled_579(rows + run)
        assert "pool_0x18(...);" in got, (rows, got)
    # By itself, (count, lead) with SP `at` below FP at the store between the pushes,
    # and how much lower it may be: at FP - 16 and FP - 8, x9 is over x1 and above it.
    from jadart.expr import _call_sites
    rows = [(i * 4, mn, op, "") for i, (mn, op) in enumerate(
        push[:1] + [("stur", "x9, [x29, #-8]")] + push[1:] + run)]
    for places, want in (({4: (-16, 0)}, (2, 0)), ({4: (-8, 0)}, None),
                         ({4: (-16, 15)}, None), ({4: None}, None), ({}, None)):
        assert _call_sites(rows, places)[6][4] == want, places


def _arms_575(second, said="d0"):
    """Tier 3 of a body that jumps through a register, as a `switch` with a jump table
    does, into two arms no edge reaches. The second calls `foo` at 0x100, which hands its
    result back in `said`, writes x0 and goes on with the rows `second`."""
    from jadart.expr import lift_function
    rows = [("mov", "x9, x1"), ("br", "x3"), ("mov", "x0, #9"), ("ret", ""),
            ("bl", "#0x100", "  ; -> foo"), ("mov", "x0, x22")] + second + [("ret", "")]
    says = {0x100: said, 0x200: "d0"}
    return [ln.strip() for ln in lift_function(_noted_509(rows), returns=says.get)]


def test_a_double_spilled_in_code_no_edge_reaches_is_the_call_s():
    """#575: a `switch` arm behind a jump table is printed though no edge reaches it, and
    which calls have their double read was worked out over the reached code alone.
    `get:textScaleFactor` in such an arm of the fixture lost its result, and the compare
    past the next call read a name no line sets: `var t10;`, `t10 != t11`."""
    _needs_capstone()
    spill = [("stur", "d0, [x29, #-0x18]"), ("bl", "#0x200", "  ; -> bar"),
             ("mov", "v1.16b, v0.16b"), ("ldur", "d0, [x29, #-0x18]"),
             ("fsub", "d2, d0, d1"), ("stur", "d2, [x19, #7]"), ("mov", "x0, x22")]
    body = _arms_575(spill)
    assert body[-4:] == ["var t0 = foo(...);", "var t1 = bar(...);",
                         "x19.field_0x8 = t0 - t1;", "return NULL;"], body


def test_a_call_no_edge_reaches_keeps_no_name_where_its_double_is_not_read():
    """A guard for #575: in the same arm, a double written over before the read is not the
    call's, and a call to a function the resolver says returns x0 is not given one.
    Where the resolver says nothing the rows decide: this expected the call unnamed
    and a bare `d0` stored, which reads as the value the function came in with."""
    _needs_capstone()
    over = _arms_575([("fmov", "d0, #1.0"), ("stur", "d0, [x19, #7]")])
    assert "foo(...);" in over and "x19.field_0x8 = 1.0;" in over, over
    body = _arms_575([("stur", "d0, [x19, #7]")], "x0")
    assert "foo(...);" in body and "x19.field_0x8 = d0_unknown;" in body, body
    body = _arms_575([("stur", "d0, [x19, #7]")], None)
    assert "x19.field_0x8 = foo(...);" in body, body


def test_a_call_through_another_slot_of_the_thread_is_no_write_barrier():
    """A guard for #575. A slot next to the two entries, a barrier entry of another
    release, rows of a release nobody knows, a load the call does not go through, and a
    branch to anywhere but past the call are code. And what the stub may write, x16 and
    x17, and the LR of the call are lost as they are at a `bl` to it (#509)."""
    src = "mov x2, #7\n" + _BARRIER_509 + _STORE_509.replace("x12", "x2")
    via = "ldr x30, [x26, #%s]\nblr x30\n"
    for rows, dart in ((via % "0x1f8", "3.12.2"), (via % "0x210", "3.12.2"),
                       (via % "0x208", "3.10.9"), (via % "0x208", None),
                       ("ldr x30, [x26, #0x208]\nblr x9\n", "3.12.2"),
                       ("ldr x30, [x26, #0x208]!\nblr x30\n", "3.12.2")):
        got = _lift_485(src % rows, dart=dart)
        assert "if ((x16 & (HEAP >>> 32)) != 0) {" in got, (rows, dart, got)
        assert "x2_unknown" in " ".join(got), (rows, dart, got)
    far = _lift_485("mov x2, #7\ntst x16, x28, lsr #32\nb.eq LF\n" + via % "0x208"
                    + "stur x2, [x20, #0x17]\nLF:\nret\n")
    assert "if ((x16 & (HEAP >>> 32)) != 0) {" in far, far
    for reg in ("x16", "x17", "x30"):
        got = _lift_485(f"mov {reg}, #7\n" + _BARRIER_509 % (via % "0x208")
                        + f"stur {reg}, [x20, #0x17]\nret\n")
        assert got == _lost(reg), got


# -- the class of a direct call's callee (callgraph.callee_names) ---------------------

def _cli_lift(target):
    import contextlib
    import io
    from jadart import cli
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        assert cli.main(["lift", CLEAN, target]) == 0, target
    return out.getvalue()


def test_a_direct_call_names_the_class_of_its_callee():
    """tests/fixtures/app/lib/constructs.dart, `benchRunAll`: `b.writeln(...)` on a
    StringBuffer, `acct.benchWithdraw(seed.length ~/ 2)` on a BenchAccount,
    `b.toString()`, and the top-level `benchCheckSecret(seed)`. `benchDecodeFlag` calls
    `base64.decode` and `utf8.decode`, and `benchFetchToken` returns an interpolated
    string, which the VM builds with the static `_StringBase._interpolate`
    (sdk/lib/_internal/vm/lib/string_patch.dart). Each printed as a bare name, and
    `decode(...)` twice for two different functions."""
    _needs_capstone()
    text = _cli_lift("benchRunAll")
    assert re.search(r"var t\d+ = BenchAccount#benchWithdraw\((t\d+), .* ~/ 2\);",
                     text), text
    assert text.count("StringBuffer#writeln(") == 7, text
    assert re.search(r"return StringBuffer#toString\(t0\);", text), text
    # A top-level function has no class, and a constructor's name already has its own.
    assert re.search(r"var t\d+ = benchCheckSecret\(a0\);", text), text
    assert "  StringBuffer.(t0);" in text.splitlines(), text
    assert not re.search(r"(?<![\w#.@])(writeln|benchWithdraw|toString)\(", text), text
    text = _cli_lift("benchDecodeFlag")
    assert "= Base64Codec#decode(" in text, text
    assert re.search(r"return Utf8Codec#decode\(const Utf8Codec\{.*\}, t\d+\);",
                     text), text
    assert "_GrowableList@0150898#_growToNextCapacity@0150898(" in text, text
    text = _cli_lift("benchFetchToken")
    assert re.search(r"return _StringBase@0150898\._interpolate@0150898\(t\d+\);",
                     text), text
    # x86_64 prints through the same printer, behind the one that marks its addresses.
    import os
    from helpers import CLEAN_X64
    if os.path.exists(CLEAN_X64):
        import contextlib
        import io
        from jadart import cli
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            assert cli.main(["lift", CLEAN_X64, "benchRunAll"]) == 0
        assert "= BenchAccount#benchWithdraw(t" in out.getvalue(), out.getvalue()
        assert out.getvalue().count("StringBuffer#writeln(") == 7, out.getvalue()
    # The same spelled to parse: `#` is `$h$`, one identifier, and it reads back.
    from jadart.dartspell import spell_body, unspell_body
    line = "  var t10 = BenchAccount#benchWithdraw(t9, a1);"
    assert spell_body([line]) == ["  var t10 = BenchAccount$h$benchWithdraw(t9, a1);"]
    for line in (line, "  return _Double@0150898#unary-(t0);",
                 "  if (BoxDecoration#==(this, a1)) {",
                 "  var t3 = ui.TextStyle#get:hashCode(t1);"):
        (dart,) = spell_body([line])
        assert re.fullmatch(r"[\w$ .=(),;{}]+", dart), dart
        assert unspell_body([dart]) == [line], dart


def test_a_callee_has_a_class_only_where_the_snapshot_states_one():
    """A guard for each refusal of callgraph.callee_names."""
    _needs_capstone()
    from types import SimpleNamespace as NS
    from jadart import callgraph as cg
    from jadart.disasm import load_instructions, named_ranges, rebaser
    image, fr, _hdr = load_instructions(CLEAN)
    names = cg.callee_names(image, fr)

    def at(name):
        return [names.get(cr.pc_offset) for _nm, cr in named_ranges(image, fr, name)]
    assert at("benchWithdraw") == ["BenchAccount#benchWithdraw"]
    assert at("benchRunAll") == [None]                      # top level: no class
    assert at("StringBuffer.") == [None]                    # a constructor
    # A body two functions share (shared_bodies): not one class, not one name.
    a = image.anchor_va
    assert names.get(0x1cecb4 - a) is None and names.get(0x2c4548 - a) is None
    assert not [v for v in names.values() if "<anonymous closure>" in v]
    # dart:ui and Flutter each have a TextStyle, so those two say which, and only they.
    styles = {v.split("#")[0] for v in names.values()
              if v.endswith("TextStyle#get:hashCode")}
    assert styles == {"ui.TextStyle", "flutter.TextStyle"}, styles
    assert not [v for v in names.values() if v.startswith(("core.", "flutter.Widget"))]
    # Without the snapshot's functions the printer names no class, as every caller
    # that hands the lifter rows of its own has it.
    assert rebaser(image).callee(next(iter(names))) is None
    assert rebaser(image, fr).callee(next(iter(names))) == next(iter(names.values()))
    # No static bit, no claim: a build whose kind tags do not calibrate.
    blind = NS(functions=[(r, n, o, 0) for r, n, o, _k in fr.functions],
               classes=fr.classes, names=fr.names, strings=fr.strings,
               func_code_index=fr.func_code_index, patch_class=fr.patch_class,
               library_urls=fr.library_urls, class_library=fr.class_library)
    assert cg.callee_names(NS(code_ranges=image.code_ranges, pcs=image.pcs), blind) == {}
    # A class named like a value of the text is not written before a callee.
    assert cg._VALUE_WORD.match("a1") and cg._VALUE_WORD.match("this")
    assert not cg._VALUE_WORD.match("BenchAccount") and not cg._VALUE_WORD.match("aB")
    # Two classes of one name in one library have no prefix that tells them apart.
    two = NS(classes=[(1, 10, 0, 0), (2, 10, 0, 0), (3, 11, 0, 0)],
             names={10: "Twin", 11: "Lone"}, class_library={1: 7, 2: 7, 3: 7},
             library_urls={7: "package:app/a.dart"})
    assert cg._class_spellings(two) == {3: "Lone"}
