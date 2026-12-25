"""Tier 3: fields, stores, allocations and the object pool."""
import re
import sys

import jadart

from helpers import (
    _BARRIER_509, CLEAN, _FORMS_333, _FRAME_580, _GOTO_SHAPES, _INLINE_509, _KEPT_509,
    OBF, _POOL_PP, _SAVE_509, _SAVES_509, _SENTINEL_415, _SPILL_509, _STORE_509,
    _TOP_RIGHT, _TWO_580, _ann, _annotate_pp, _at_default_limit, _capstone_available,
    _cmp_415, _cmp_417, _cut_509, _dart_int, _dispatch_rows, _frame_497, _lift_329,
    _lift_415, _lift_485, _lift_asm, _lift_rows, _needs_capstone, _noted_509,
    _ordinary_346, _rows_333, _rows_485, _rows_at, _saves_509, _skip, _slots_509, _stores,
    _sx, _unknown_591, _unset_502, _untag_text, _word_image,
)


def test_far_pool_loads_resolve_not_fake_field_reads():
    # A constant past the direct ldr range loads in two steps:
    #   add x1, x27, #9, lsl #12      <- PP-relative base, note the shift
    #   ldr x1, [x1, #0x2a0]          <- entry at 0x9000 + 0x2a0
    # The lifter used to model the add as PP+0x9 and then the load as a field read on it,
    # printing `PP+0x9.field_0x2a1`. That is not a field access and no such object exists,
    # which is exactly the kind of invented output this project is supposed to refuse.
    body = _lift_asm([("add", "x1, x27, #9, lsl #12"),
                      ("ldr", "x1, [x1, #0x2a0]"),
                      ("mov", "x0, x1"), ("ret", "")])
    assert "field_0x2a1" not in body, body
    assert "pool_0x92a0" in body, body
    # the shift matters: without it the entry would be 0x9 + 0x2a0
    assert "pool_0x2a9" not in body, body
    # direct loads are unaffected
    body = _lift_asm([("ldr", "x0, [x27, #0x40]"), ("ret", "")])
    assert "pool_0x40" in body, body


def test_writeback_addressing_is_modelled_not_dropped():
    # `ldr x2, [x4], #8` reads [x4] and THEN advances x4. Parsing only the last operand
    # found a bare `#8`, concluded there was no memory operand, and printed the whole
    # instruction as raw arm64, so the pointer bump that drives every copy loop in the
    # core library was invisible AND the loaded value was never attributed.
    body = _lift_asm([("ldr", "x0, [x4], #8"), ("ret", "")])
    assert "ldr" not in body, body
    assert "x4.field_0x1" in body, body           # the access is at the OLD base
    assert "x4 += 8;" in body, body               # and the base then moves
    # ...and the loaded value is pinned to a name BEFORE the base moves, so the text that
    # describes it does not quietly start describing the next element instead.
    assert body.index("var t0 = x4.field_0x1;") < body.index("x4 += 8;"), body
    assert "return t0;" in body, body
    # A pre-indexed store moves first, so the access is at base+disp.
    body = _lift_asm([("str", "x2, [x4, #0x10]!"), ("ret", "")])
    assert "str" not in body and "x4 += 16;" in body, body
    # A writeback amount that is not a readable immediate is not a guess to take.
    body = _lift_asm([("ldr", "x2, [x4], x5"), ("ret", "")])
    assert "ldr x2, [x4], x5" in body, body
    # ...nor is a writeback into the register being loaded, which arm64 calls
    # CONSTRAINED UNPREDICTABLE.
    body = _lift_asm([("ldr", "x4, [x4], #8"), ("ret", "")])
    assert "ldr x4, [x4], #8" in body, body


def test_store_pair_records_both_registers():
    # `stp a, b, [base, #d]` writes TWO registers, a at d and b at d + one slot. Recording
    # only the first is how a call's arguments went missing: they are pushed as pairs.
    out = _lift_asm([
        ("stp", "x16, x1, [x3, #0x10]"),
        ("ret", ""),
    ])
    assert "field_0x11" in out and "field_0x19" in out, out


def test_stored_smi_constants_carry_their_untagged_reading():
    # A Smi is stored shifted left by one, so `field_0xc = 8` is the integer 4 and nothing
    # on the line says so. That silent factor of two cost an hour on a CTF flag that turned
    # out to be (v >> 1) - 1.
    from jadart.expr import _smi_note, V, P_POST, P_ATOM
    note = lambda l, r: _smi_note(V(l, P_POST), V(r, P_ATOM))

    assert note("x0.field_0xc", "8") == "   // 4 if Smi"
    assert note("x0.field_0x1c", "-2") == "   // -1 if Smi"
    assert note("this.tags", "0x10") == "   // 8 if Smi"

    # Offered, never asserted, and silent when it would say nothing useful. Odd constants
    # are the proof that the invariant is not universal: Dart unboxes int fields, and an
    # unboxed slot holds a raw value that cannot be a Smi at all.
    assert note("this.field_0x14", "1") == "", "odd values are not Smis"
    assert note("x0.field_0xc", "0") == "", "zero reads the same either way"
    # An element may be typed data's, which is raw. The note says "if", and the walk asks
    # for none where the store is no tagged value's width (#742).
    assert note("x0[i]", "8") == "   // 4 if Smi"
    assert note("x0.field_0x8", "x1") == "", "only plain literals"


def test_a_constant_stored_in_an_object_this_body_made_prints_as_the_integer():
    """Every slot of a `new List()` is tagged, so its length and elements are Smis for
    certain: `t0.field_0xc = 6;   // 3 if Smi` asked what the file answers (#742)."""
    from jadart.expr import lift_function
    from types import SimpleNamespace as NS

    def lift(width, off, compressed=True):
        rows = [("bl", "#0x900", "  ; -> _iso_stub_AllocateGrowableArrayStub"),
                ("mov", "x1, #6", ""), ("stur", f"{width}1, [x0, #{off}]", ""),
                ("ret", "", "")]
        return [ln.strip() for ln in lift_function(
            [(i * 4, *r) for i, r in enumerate(rows)],
            arch=NS(name="arm64", compressed=compressed))]
    assert "t0.field_0xc = 3;" in lift("w", 0xb), lift("w", 0xb)
    assert "t0.field_0x10 = 3;" in lift("x", 0xf, compressed=False)
    assert "t0.field_0x8 = 6;" in lift("x", 7)      # two slots: no Smi


def test_bool_singletons_are_the_only_null_offsets_used():
    if not _capstone_available():
        _skip("test_bool_singletons_are_the_only_null_offsets_used (no capstone)")
    # Reading NULL+0x20 as `false` instead of `true` would invert a boolean in recovered
    # source, and nothing downstream would look wrong. The constants are not derivable from
    # the snapshot, so pin them: if a future epoch lays the VM heap out differently, some
    # other offset shows up here and this fails rather than the lifter quietly lying.
    from jadart.disasm import load_instructions, disassemble_range
    from jadart.expr import ARM64
    # Two assertions, because the offsets alone are not the claim. This used to read a
    # hand-duplicated `_NULL_CONSTS` that nothing in jadart/ imported, so swapping true and
    # false in the table the lifter DOES read inverted every recovered boolean and left
    # this green. Asserting against `ARM64.consts` fixes the first half of that and not the
    # second: the check below is `seen - set(...)`, which compares OFFSETS, and a swap
    # leaves the offsets identical. So the mapping is pinned here, by value and direction,
    # and the offsets are pinned below. Verified by mutation: swapping the two now fails.
    _NULL_CONSTS = ARM64.consts
    assert _NULL_CONSTS == {0x20: "true", 0x30: "false", 0x0: "null"}, (
        f"the boolean singletons moved or swapped: {_NULL_CONSTS}")

    for path in (CLEAN, OBF):
        image, _fr, _hdr = load_instructions(path)
        seen = set()
        for cr in list(image.all_ranges)[:2500]:
            for _a, mn, op in disassemble_range(image, cr):
                if mn == "add" and ", x22, #" in op:
                    try:
                        seen.add(int(op.split("#")[-1].split(",")[0], 0))
                    except ValueError:
                        pass
        unknown = seen - set(_NULL_CONSTS)
        assert not unknown, (
            f"{path}: NULL_REG offsets {sorted(hex(u) for u in unknown)} are not in "
            f"_NULL_CONSTS, so the lifter would render them as a field read on NULL")
        assert 0x20 in seen and 0x30 in seen, "both bool singletons should be referenced"


def test_a_filled_object_is_returned_not_its_last_field():
    # `ret` printed whichever of x0 and d0 the path wrote last (#115). A function that
    # allocates an object and fills its double fields writes x0 (the allocation) and then
    # d0 (each field value on its way into the object), so `Rect.topRight` printed
    # `return t1;`, its last field value, as what it returns. That d0 is read by a store,
    # nothing proves a double comes back, and the Offset in x0 is the return.
    from jadart.expr import lift_function
    body = "\n".join(lift_function(_rows_at(_TOP_RIGHT), arch="arm64"))
    made = re.search(r"var (t\d+) = new Offset\(", body)
    assert made, body
    assert body.rstrip().endswith(f"return {made.group(1)};"), body


def test_a_value_loaded_before_a_store_is_not_reread_after_it():
    # expr.py's register map holds EXPRESSIONS, not results, and a field expression only
    # means what it meant while the field still holds what it held. `_pin` already knew
    # this for the base register; nothing said it about the memory, so a value loaded
    # before a store to the same field kept printing as a read of that field, which
    # after the store names the value the store put there.
    #
    # `_LinkedHashMapMixin._insert` is the real one: it loads `_length` into x9, stores
    # `_length + 1` back, then indexes `_data` with x9, and the lifter printed the element
    # ONE PAST the one the machine writes. 1,146 printed expressions across 377 of the
    # 8,194 functions in the 3.12.2 clean build. Found by tools/irfuzz.py --mem.
    from jadart.expr import lift_function

    def body(rows):
        return "\n".join(lift_function(
            [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)], arch="arm64"))

    # load, overwrite the field, then use the loaded value: the machine returns old + 1.
    stale = body([("ldur", "x0, [x1, #7]"), ("stur", "x2, [x1, #7]"),
                  ("add", "x0, x0, #1"), ("ret", "")])
    assert "return x1.field_0x8 + 1;" not in stale, (
        f"the returned value is the field BEFORE the store, not after it\n{stale}")
    assert "var t0 = x1.field_0x8;" in stale and "return t0 + 1;" in stale, stale

    # the index case from _insert: the element written must be the old length.
    idx = body([("ldur", "x9, [x1, #0x13]"), ("add", "x2, x9, #1"),
                ("stur", "x2, [x1, #0x13]"), ("add", "x3, x4, x9, lsl #2"),
                ("stur", "x5, [x3, #7]"), ("ret", "")])
    assert "x1.field_0x14 << 2" not in idx, (
        f"the element index re-reads the length the store just changed\n{idx}")

    # A value nothing reads again must NOT be written out: liveness is what keeps
    # `balance -= amount` from growing a dead declaration for each register that
    # mentions the field. Both x3 and x4 do, and neither is live past the store.
    withdraw = body([("ldur", "x3, [x1, #7]"), ("sub", "x4, x3, x2"),
                     ("stur", "x4, [x1, #7]"), ("ret", "")])
    assert "-=" in withdraw and "var t" not in withdraw, withdraw

    # A store to a DIFFERENT field of the same object leaves the value alone: field_0x8
    # is not field_0x80, and a bare substring match would say it was.
    other = body([("ldur", "x0, [x1, #7]"), ("stur", "x2, [x1, #0x7f]"),
                  ("add", "x0, x0, #1"), ("ret", "")])
    assert "return x1.field_0x8 + 1;" in other, other


def test_a_store_that_may_alias_is_treated_as_one_that_does():
    # Two reads at DIFFERENT offsets of a heap object are two addresses and can never be
    # the same slot. Two at the SAME offset are one slot exactly when the base expressions
    # name one object, which the lifter cannot know, `setFrom` writes
    # `x1.field_0x8.field_0x18` while `x2.field_0x8.field_0x18` is live, and those are the
    # same address whenever the argument is the receiver. 700 store sites in 286 of the
    # 8,194 functions in the 3.12.2 clean build, and covering them cost 356 lines, 0.2%.
    from jadart.expr import lift_function

    def body(rows):
        return "\n".join(lift_function(
            [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)], arch="arm64"))

    may = body([("ldur", "x0, [x1, #7]"), ("stur", "x3, [x2, #7]"),
                ("add", "x4, x0, #1"), ("mov", "x0, x4"), ("ret", "")])
    assert "var t0 = x1.field_0x8;" in may and "return t0 + 1;" in may, may

    cannot = body([("ldur", "x0, [x1, #7]"), ("stur", "x3, [x2, #0xf]"),
                   ("add", "x4, x0, #1"), ("mov", "x0, x4"), ("ret", "")])
    assert "return x1.field_0x8 + 1;" in cannot, (
        f"a store at another offset cannot reach field_0x8\n{cannot}")

    # An element store with a register index reaches any element of that base.
    elem = body([("add", "x4, x1, x2, lsl #2"), ("ldur", "x0, [x4, #0xf]"),
                 ("add", "x5, x1, x3, lsl #2"), ("stur", "x6, [x5, #0xf]"),
                 ("add", "x0, x0, #1"), ("ret", "")])
    # The index steps by four and the access moves eight bytes, so it is in halves.
    assert "var t0 = x1[x2 / 2];" in elem and "return t0 + 1;" in elem, elem

    # A call can write anything, so anything memory-derived that survives it is named
    # first. x20 is callee-saved, so `_clobber_call` leaves it alone and only this does.
    across = body([("ldur", "x20, [x1, #7]"), ("bl", "#0x400"),
                   ("add", "x0, x20, #1"), ("ret", "")])
    assert "var t0 = x1.field_0x8;" in across, across
    assert across.index("var t0") < across.index("sub_0x400"), (
        f"the value has to be named BEFORE the call that may rewrite it\n{across}")
    assert "return t0 + 1;" in across, across


def test_a_writeback_addressing_mode_counts_as_writing_its_base():
    # `ldr x16, [x4], #8` advances x4, and `_def_use` reported no destination at all for
    # it. Every consumer reads that as "nothing was written here": `_written` is what
    # `_render_loop` uses to decide which registers a loop carries and what `_join_kill`
    # uses to decide which registers a goto join may keep, so a missing DEF keeps a value
    # the machine has already moved past, a wrong value, not a missing one.
    from jadart.expr import _def_use
    assert _def_use("ldr", "x16, [x4], #8")[0] == frozenset({"x16", "x4"})
    assert _def_use("str", "x16, [x2, #8]!")[0] == frozenset({"x2"})
    assert _def_use("ldp", "x0, x1, [x4], #0x10")[0] == frozenset({"x0", "x1", "x4"})
    # ...and a plain addressing mode still writes only what it loads
    assert _def_use("ldr", "x0, [x1, #8]")[0] == frozenset({"x0"})
    assert _def_use("str", "x0, [x1, #8]")[0] == frozenset()


def test_every_printed_write_to_a_machine_register_comes_from_a_pinned_bump():
    """`_pin` has one caller, and this is the reason that is enough.

    The register map holds EXPRESSIONS, so a printed `x3 = ...` is the dangerous kind of
    statement: from that line on, the token `x3` in the output means what the statement put
    there, and every tracked value still spelled in terms of the old x3 quietly rereads it.
    `_pin` writes those values out first, and it is wired to `_bump`, the base update of
    a writeback addressing mode, and to nothing else.

    That was once a gap covering every other writer. It is not one now, but only because
    of decisions made elsewhere: a join binds a fresh name rather than the register, a
    loop's carried value does too, and a call drops what it clobbers. Those are three
    separate mechanisms in three separate places, and nothing local to any of them says
    the fourth case cannot come back. So the property is checked where it can be seen
    whole (over every function in the shipped build, all 858 register writes) rather
    than argued from the three call sites."""
    if not _capstone_available():
        _skip("  SKIP test_every_printed_write_to_a_machine_register_comes_from_a_pinned_bump")
    from jadart import expr
    from jadart.disasm import (load_instructions, disassemble_function,
                               function_name_by_pc, build_pool_map)

    image, fr, _hdr = load_instructions(CLEAN)
    pc_to_name, pool = function_name_by_pc(image, fr), build_pool_map(fr)
    asn = re.compile(r"^\s*(?:x\d+|d\d+)\s*[-+*&|^~/]*=\s")
    from_bump, real = set(), expr.Lifter._bump

    def spy(self, st, base, delta):
        out = real(self, st, base, delta)
        from_bump.update(l.strip() for l in out if asn.match(l))
        return out

    expr.Lifter._bump = spy
    try:
        printed = []
        for ref, _nr, _ow, _kt in fr.functions:
            dis = disassemble_function(image, ref)
            if not dis:
                continue
            printed.extend(l.strip() for l in
                           expr.lift_function(_ann(image, dis, pc_to_name, pool), pool)
                           if asn.match(l))
    finally:
        expr.Lifter._bump = real
    assert len(printed) > 500, f"only {len(printed)} register writes, so this proved little"
    stray = [l for l in printed if l not in from_bump]
    assert not stray, (
        f"{len(stray)} register writes came from somewhere _pin does not guard: "
        f"{stray[:5]}")


def test_a_follow_node_costs_the_same_per_instruction_at_any_length():
    """N loops in a row whose bodies trap or return one way: `follow` pushed the other
    arm's tag on to the end of the function for each branch, 3.0 million blocks visited
    at 1,000 loops and 9.50 s of `tier3_graph` at 4,000 where 1,000 took 0.63 (#302).
    Counted, not timed: the lines `structure`'s `follow` runs, per instruction, at 30
    loops and at 120, an arm that traps and one that returns. Scanned to the end that was
    215 and 845 each; stopped once one arm's tag is gone, 8.5 and 8.6; read off the
    dominator tree, 2.4 and 2.4, `meet`'s own lines not counted."""
    from jadart import cfg
    from jadart.expr import tier3_graph
    ran = [0]

    def lines(frame, event, _arg):
        if event == "line":
            ran[0] += 1
        return lines

    def calls(frame, _event, _arg):
        code = frame.f_code
        if code.co_name == "follow" and code.co_filename == cfg.__file__:
            return lines
        return None

    def per_instruction(n, end):
        rows = []
        for _ in range(n):
            h = len(rows) * 4
            rows += [("add", "x2, x2, #1"), ("cbnz", f"x9, #{h + 12:#x}"), end,
                     ("cmp", "x2, x1"), ("b.lt", f"#{h:#x}")]
        rows.append(("ret", ""))
        ran[0] = 0
        sys.settrace(calls)
        try:
            g = tier3_graph([(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)])
        finally:
            sys.settrace(None)
        assert sum(s[0] == "loop" for s in g.stmts) == n, g.stmts
        return ran[0] / len(rows)
    for end in (("brk", "#0"), ("ret", "")):
        small, large = per_instruction(30, end), per_instruction(120, end)
        assert 0 < small and large < 1.5 * small, (end, small, large)


def test_the_smi_note_still_fires_on_a_named_field():
    # `_smi_note` recognised a store target by the literal spelling `.field_0x..`, so
    # recovering the name would have silently dropped the note that says what the stored
    # constant reads as. A named field is the same store.
    from jadart.expr import lift_function
    rows = [("mov", "x2, #8"), ("stur", "x2, [x1, #7]"), ("ret", "")]
    ann = [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)]
    out = "\n".join(lift_function(ann, receiver={"x1": "this"}, fields={8: "balance"}))
    assert "this.balance = 8;   // 4 if Smi" in out, out


def test_tier3_writes_an_adr_target_as_a_virtual_address():
    """The lifter keeps an `adr` as the instruction, and prints its target through the
    same rebaser as tiers 1 and 2 and `disasm` (#43)."""
    if not _capstone_available():
        _skip("  SKIP test_tier3_writes_an_adr_target_as_a_virtual_address (no capstone)")
    from jadart.branches import row_kinds
    from jadart.disasm import annotate, disassemble_range, rebaser
    from jadart.expr import lift_function
    words = [0xD503201F, 0x10000040, 0xD65F03C0, 0xD503201F]   # nop; adr x0, #0xc; ret
    image = _word_image(words, "arm64", 0x136A80)
    dis = disassemble_range(image, image.all_ranges[0])
    ann = annotate(dis, {}, None, kinds=row_kinds(image, dis))
    shown = [line.strip() for line in lift_function(ann, arch=image.arch,
                                                    show=rebaser(image))]
    assert "adr x0, 0x136a8c" in shown, shown
    raw = [line.strip() for line in lift_function(ann)]       # without show, as printed
    assert "adr x0, #0xc" in raw, raw


def test_a_value_spelled_with_a_register_a_raw_line_writes_is_named_first():
    # A raw line assigns its destination in the printed body, so a value the lifter
    # still held that was spelled with that register read as the new value after it:
    # `add x5, x1, #1; subs x1, x1, #8; str x5` printed `x1 + 1` for the old x1 (#118).
    from jadart.expr import lift_function

    def lift(rows):
        return [ln.strip() for ln in lift_function(
            [(i * 4, *r, "") for i, r in enumerate(rows)])]
    # `subs` was the first of these and is no longer one: #239 models the value it
    # writes, so it prints no raw line. `adcs` still does, because its value needs the
    # carry bit and nothing here can spell that.
    for raw in (("adcs", "x1, x1, x3"), ("mrs", "x1, nzcv"),
                ("fmov", "x1, d0"), ("ldr", "x1, [x1, #-8]!")):
        body = lift([("add", "x5, x1, #1"), raw, ("str", "x5, [x2, #7]"), ("ret", "")])
        assert body == ["var t0 = x1 + 1;", " ".join(raw), "x2.field_0x8 = t0;",
                        "return x0;"], raw
    # A frame slot holding one is named the same way.
    assert lift([("add", "x5, x1, #1"), ("stur", "x5, [x29, #-8]"),
                 ("adcs", "x1, x1, x3"), ("ldur", "x6, [x29, #-8]"),
                 ("str", "x6, [x2, #7]"), ("ret", "")]) == [
        "var t0 = x1 + 1;", "adcs x1, x1, x3", "x2.field_0x8 = t0;", "return x0;"]
    # In a block with no call or store in it too.
    assert lift([("add", "x5, x1, #1"), ("adcs", "x1, x1, x3"), ("mov", "x0, x5"),
                 ("ret", "")]) == ["var t0 = x1 + 1;", "adcs x1, x1, x3", "return t0;"]
    # A store that moves its base by a register moves it in the printed body as well.
    assert lift([("add", "x5, x1, #1"), ("str", "x0, [x1], x2"), ("str", "x5, [x4, #7]"),
                 ("str", "x1, [x4, #0xf]"), ("ret", "")]) == [
        "var t0 = x1 + 1;", "str x0, [x1], x2", "x4.field_0x8 = t0;",
        "x4.field_0x10 = x1;", "return x0;"]
    # An `ldp` writes both of its registers, and the second one was kept as it was. The
    # old value of a register the line writes is not named, it is not read again.
    assert lift([("add", "x2, x3, #1"), ("ldp", "x1, x2, [x1], #0x10"),
                 ("str", "x2, [x4, #7]"), ("ret", "")])[1] == "x4.field_0x8 = x2;"
    assert lift([("add", "x5, x2, #1"), ("ldp", "x1, x2, [x1], #0x10"),
                 ("str", "x5, [x4, #7]"), ("ret", "")])[0] == "var t0 = x2 + 1;"
    assert lift([("add", "x2, x1, #1"), ("add", "x5, x1, #2"),
                 ("ldp", "x1, x2, [x1], #0x10"), ("str", "x5, [x4, #7]"),
                 ("str", "x2, [x4, #0xf]"), ("ret", "")])[0] == "var t0 = x1 + 2;"
    # SP is SP no more where the line moves it by a register, or loads it: x15 by its
    # own name, which a line in front of the raw one gives the SP it had (#581).
    for raw in ("str x0, [x15], x1", "ldr x15, [x15, #8]!"):
        assert lift([tuple(raw.split(" ", 1)), ("add", "x5, x15, #8"),
                     ("str", "x5, [x4, #7]"), ("ret", "")]) == [
            "x15 = SP;", raw, "x4.field_0x8 = x15 + 8;", "return x0;"]
    # A store-release reads the register it names and writes none: x0 keeps its value.
    assert lift([("add", "x0, x1, #1"), ("add", "x17, x2, #27"), ("stlr", "x0, [x17]"),
                 ("str", "x0, [x3, #7]"), ("ret", "")])[1] == "x3.field_0x8 = x1 + 1;"
    # A comparison made from a value spelled with the register reads it no more.
    assert lift([("add", "x2, x1, #1"), ("cmp", "x2, #5"), ("umulh", "x1, x1, x3"),
                 ("csel", "x0, x4, x5, eq"), ("ret", "")])[1] == "csel x0, x4, x5, eq"
    # What a raw line writes is what the architecture says it writes: a store-release
    # none, an atomic its second register, a compare-and-swap its first, and `st1` the
    # base it moves. `br` reads its target.
    from jadart.expr import _def_use
    for mn, op, defs, uses in (
            ("stlr", "w0, [x17]", set(), {"x0", "x17"}),
            ("ldaddal", "x0, x1, [x2]", {"x1"}, {"x0", "x2"}),
            ("swp", "x0, x1, [x2]", {"x1"}, {"x0", "x2"}),
            ("cas", "x0, x1, [x2]", {"x0"}, {"x0", "x1", "x2"}),
            ("ldaxp", "x0, x1, [x2]", {"x0", "x1"}, {"x2"}),
            ("st1", "{v0.16b}, [x1], x2", {"x1"}, {"d0", "x1", "x2"}),
            ("br", "x16", set(), {"x16"})):
        assert _def_use(mn, op) == (defs, uses), (mn, _def_use(mn, op))
    # Nothing reads x5 after the line, so nothing is named, and a name nothing prints
    # is left out: `ret` counts d0 as read, and `isNaN` returns x0. The `subs` prints no
    # line of its own either, since #239 models the value and nothing reads x1 (`adcs`
    # below is the raw one, and its value needs a carry bit nothing here can spell).
    assert lift([("add", "x5, x1, #1"), ("subs", "x1, x1, #8"), ("ret", "")]) == [
        "return x0;"]
    assert lift([("add", "x5, x1, #1"), ("adcs", "x1, x1, x3"), ("ret", "")]) == [
        "adcs x1, x1, x3", "return x0;"]
    assert lift([("ldur", "d0, [x0, #7]"), ("fcmp", "d0, d0"),
                 ("csel", "x0, x16, x0, vc"), ("ret", "")]) == [
        "csel x0, x16, x0, vc", "return x0;"]


def test_a_bitfield_reads_as_wide_as_its_field():
    # `sbfx` carries the top bit of its field up, and tier 3 printed it as `(x >> lsb) &
    # mask`, which clears it; `sbfiz` and `ubfiz` printed `x << lsb` and kept every bit
    # above the field; and `ubfx` put its source in unbracketed, so `x1 & x2` read as
    # `x1 & (x2 >> 4)` (#124). Each form is checked against the arm64 definition on
    # random inputs, in Dart's 64-bit arithmetic.
    import random
    from jadart.expr import lift_function

    def text(mn, lsb, width, rows=()):
        body = lift_function([(i * 4, r[0], r[1], "") for i, r in enumerate(
            list(rows) + [(mn, f"x5, x3, #{lsb}, #{width}"), ("stur", "x5, [x2, #7]"),
                          ("ret", "")])])
        return body[0].strip().split(" = ", 1)[1].rstrip(";")
    assert text("sbfx", 4, 8) == "(x3 >> 4).toSigned(8)"
    assert text("sbfiz", 3, 8) == "x3.toSigned(8) << 3"
    assert text("ubfiz", 3, 8) == "(x3 & 0xff) << 3"
    assert text("sbfx", 4, 60) == "x3 >> 4" and text("ubfx", 4, 60) == "x3 >>> 4"
    assert text("ubfx", 4, 8, [("and", "x3, x1, x2")]) == "((x1 & x2) >> 4) & 0xff"
    # A negative literal is no atom to Dart's `.`: `-128.toSigned(8)` is
    # `-(128.toSigned(8))`, 1024 where the machine has -1024 for `<< 3`.
    assert text("sbfiz", 3, 8, [("mov", "x3, #-0x80")]) == "(-128).toSigned(8) << 3"
    # The Smi tag keeps the reading it had, the value. The untag reads bit 31 as the
    # sign, which `x3 >> 1` did not for an x3 whose top half disagrees (#285). The class
    # id read out of a tags word keeps its brackets.
    assert text("sbfiz", 1, 31) == "x3" and text("sbfx", 1, 31) == "x3.toSigned(32) >> 1"
    assert text("ubfx", 12, 20) == "(x3 >> 12) & 0xfffff"

    mask = (1 << 64) - 1

    def signed(v, n):
        v &= (1 << n) - 1
        return v - (1 << n) if v >> (n - 1) & 1 else v

    def arm(mn, x, lsb, width):
        field = (1 << width) - 1
        return {"ubfx": (x >> lsb) & field, "sbfx": signed(x >> lsb, width),
                "ubfiz": (x & field) << lsb, "sbfiz": signed(x, width) << lsb}[mn] & mask

    def dart(t, x):
        t = t.replace("x3 >>> ", "_u(x3) >> ")
        t = re.sub(r"(\([^()]*\)|\w+)\.toSigned\((\d+)\)", r"_s(\1, \2)", t)
        t = re.sub(r"\bx3\b", "_x", t)
        env = {"_s": signed, "_u": lambda v: v & mask, "_x": signed(x, 64)}
        return eval(t, env) & mask
    rng = random.Random(124)
    for mn in ("ubfx", "sbfx", "ubfiz", "sbfiz"):
        for lsb, width in ((4, 8), (4, 60), (3, 61), (12, 20), (7, 1), (5, 32), (1, 8),
                           (1, 63), (1, 31)):
            if mn == "sbfiz" and (lsb, width) in ((1, 63), (1, 31)):
                continue                                    # the Smi tag
            t = text(mn, lsb, width)
            for _ in range(200):
                x = rng.getrandbits(64)
                assert dart(t, x) == arm(mn, x, lsb, width), (mn, lsb, width, t, hex(x))


def test_a_displacement_below_the_base_is_not_a_negative_field_offset():
    """`ldr x16, [x1, #-8]!` is a read at x1 - 8, not field -7 of anything (#236).

    The biased offset came out negative and printed as one, `t3.field_0x-3`. There is no
    field at a negative offset: `.field_0xN` says offset N of the object the base points
    at, so a reader who takes it at face value is reading a claim nothing made. 236 lines
    of the clean export and 2 of the obf one, from 511 accesses over 60 of the clean
    image's ranges, nearly all of them `_quickCopy`'s backward copy loop at 0x1aace0.

    `Lifter._frame_read` was written to avoid exactly this, and its docstring says so, but
    nothing applied the rule to a base that is not a frame register. So the fix is that
    rule for every base: the displacement goes into the base expression and the offset
    stays a field offset, which is what the lifter already prints when the same address
    arrives in a register first.
    """
    from jadart.expr import lift_function

    def lift(rows):
        return [ln.strip() for ln in lift_function(
            [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)])]

    # The two instructions the issue cites, 0x1aadf4 and 0x1aadf8. The rebased base is
    # the same text the write-back prints on the next line, so the two agree on sight.
    got = lift([("ldr", "x16, [x1, #-8]!"), ("str", "x16, [x0, #-8]!"), ("ret", "")])
    assert got[:4] == ["var t0 = (x1 - 8).field_0x1;", "x1 -= 8;",
                       "(x0 - 8).field_0x1 = t0;", "x0 -= 8;"], got
    # 0x1aae00, the four-byte step, and 0x1aae10, the pair: both halves rebase, the
    # second one slot on from the first.
    assert lift([("ldr", "w16, [x1, #-4]!"), ("ret", "")])[0] == \
        "var t0 = (x1 - 4).field_0x1;"
    assert lift([("ldp", "x16, x17, [x1, #-0x10]!"), ("ret", "")])[:2] == [
        "var t0 = (x1 - 16).field_0x1;", "var t1 = (x1 - 8).field_0x1;"]
    # A narrower access keeps saying its width; only the offset moves.
    assert lift([("ldrh", "w16, [x1, #-2]!"), ("ret", "")])[0] == \
        "var t0 = (x1 - 2).field2_0x1;"
    # A store below the base, no write-back: both halves of the pair rebase too.
    assert lift([("stp", "x3, x4, [x1, #-0x10]"), ("ret", "")])[:2] == [
        "(x1 - 16).field_0x1 = x3;", "(x1 - 8).field_0x1 = x4;"]

    # What must NOT move. A displacement of -1 off a tagged pointer is offset 0, the
    # object header, because kHeapObjectTag is 1; it is the tag and not a step below the
    # base, and 11,184 of the clean image's 11,695 negative displacements are it.
    assert lift([("ldur", "x2, [x1, #-1]"), ("mov", "x0, x2"), ("ret", "")])[0] == \
        "return x1.tags;"
    # An untagged role register keeps its exact offset (docs/usage.md), and a positive
    # displacement keeps the bias. Neither is rebased.
    assert lift([("ldr", "x2, [x26, #0x68]"), ("mov", "x0, x2"), ("ret", "")])[0] == \
        "return THR.field_0x68;"
    assert lift([("ldur", "x2, [x1, #7]"), ("mov", "x0, x2"), ("ret", "")])[0] == \
        "return x1.field_0x8;"
    # And the rebase is exact for BOTH representations, because it folds the raw
    # displacement rather than the biased offset: the address is base + disp either way.
    # THR - 8 is one byte below where the old spelling's `THR.field_0x-8` would have read.
    assert lift([("ldur", "x2, [x26, #-8]"), ("mov", "x0, x2"), ("ret", "")])[0] == \
        "return (THR - 8).field_0x0;"


def test_a_copy_of_thr_is_read_and_written_at_the_offset_as_written():
    """THR is untagged in whichever register holds it (#273).

    `_byte_off` asked the register's NAME, so a read through a copy of x26 took the
    heap-object tag bias: `mov x25, x26; ldr x9, [x25, #0x7d0]` printed
    `THR.field_0x7d1` beside `THR.field_0x6c8` read through x26 itself, one Thread
    spelled two ways, the odd offset no slot at all. The walk already carries the copy
    as `THR`, through a move, a copy of the copy and a spill and its reload, so the
    value decides now and the offset is spelled as for x26."""
    lift = _lift_rows
    # The FFI call sequence at 0x1390e8 on the clean fixture, cut down to its reads.
    assert lift([("mov", "x25, x26"), ("ldr", "x9, [x25, #0x7d0]"),
                 ("str", "x9, [x26, #0x6c8]"), ("ret", "")])[0] == \
        "THR.field_0x6c8 = THR.field_0x7d0;"
    # A store through a copy of the copy, and a displacement below a copy, which goes
    # into the base as it does off x26.
    got = lift([("mov", "x25, x26"), ("mov", "x0, x25"), ("str", "x1, [x0, #0x6c8]"),
                ("ldur", "x2, [x25, #-8]"), ("stur", "x2, [x19, #7]"), ("ret", "")])
    assert got[:2] == ["THR.field_0x6c8 = x1;",
                       "x19.field_0x8 = (THR - 8).field_0x0;"], got
    # An element off a copy keeps its displacement, as one off x26 does. It was
    # dropped, which named another slot.
    assert lift([("mov", "x25, x26"), ("add", "x0, x25, x1, lsl #3"),
                 ("ldr", "x2, [x0, #0x18]"), ("mov", "x0, x2"), ("ret", "")]) == \
        ["return THR[x1 + 3];"]
    # A spill of the copy, and its reload after a call: the fixture's second read.
    got = lift([("mov", "x25, x26"), ("stur", "x25, [x29, #-0x50]"), ("bl", "#0x100"),
                ("ldur", "x0, [x29, #-0x50]"), ("ldr", "x9, [x0, #0x7d8]"),
                ("stur", "x9, [x19, #7]"), ("ret", "")])
    assert "x19.field_0x8 = THR.field_0x7d8;" in got, got

    # What must not move. An interior pointer is not the thread, an ordinary register
    # keeps the bias, and x26 itself reads as it did.
    assert lift([("add", "x25, x26, #0x10"), ("ldr", "x0, [x25, #8]"),
                 ("ret", "")]) == ["return (THR + 16).field_0x9;"]
    assert lift([("ldr", "x0, [x1, #0x7d0]"), ("ret", "")]) == \
        ["return x1.field_0x7d1;"]
    assert lift([("ldr", "x0, [x26, #0x7d0]"), ("ret", "")]) == \
        ["return THR.field_0x7d0;"]


def test_a_write_to_any_view_of_a_simd_register_reaches_the_double_in_it():
    # d0, v0.16b and q0 are one register, and tier 3 tracked a double under the spelling
    # it was written with: `eor v0.16b, v0.16b, v0.16b` (how the VM loads 0.0), `movi`,
    # `ldr q0` and `ins v0.d[0]` all left d0 describing the double loaded before them,
    # so the store after printed that (#114).
    from jadart.expr import lift_function

    def lift(mid):
        rows = [(0, "ldur", "d0, [x20, #7]", ""), mid, (8, "stur", "d0, [x21, #7]", ""),
                (12, "ret", "", "")]
        return [ln.strip() for ln in lift_function(rows)]

    # An `if` that leaves 0.0 in d1 on one arm names it at the join. The other arm
    # loads d1 from one of two fields, a join of two plain values that was once left
    # as the bare register, and the outer join with it: the store read the d1 the
    # function came in with (#409). Both have a name now.
    # The `nop` after the `b` is a block nothing reaches, placed after the body since
    # #266, and the label its goto names keeps the arm it opens from vanishing.
    rows = [("cbz", "x0, #0x10"), ("movi", "d1, #0"), ("b", "#0x24"), ("nop", ""),
            ("cbz", "x2, #0x1c"), ("ldur", "d1, [x3, #7]"), ("b", "#0x20"),
            ("ldur", "d1, [x3, #0xf]"), ("nop", ""), ("stur", "d1, [x4, #7]"),
            ("ret", "")]
    assert [ln.strip() for ln in lift_function(
        [(i * 4, *r, "") for i, r in enumerate(rows)])][:15] == [
        "var t1;", "if (x0 != 0) {", "t1 = 0.0;", "} else {", "L_0x10:", "var t0;",
        "if (x2 != 0) {", "t0 = x3.field_0x8;", "} else {", "t0 = x3.field_0x10;", "}",
        "t1 = t0;", "}", "x4.field_0x8 = t1;", "return x0;"]

    # the two ways the VM zeroes a double are 0.0
    for mid in ((4, "eor", "v0.16b, v0.16b, v0.16b", ""), (4, "movi", "v0.2d, #0", ""),
                (4, "movi", "d0, #0", "")):
        assert lift(mid) == ["DISPATCH.field_0x7 = 0.0;", "return 0.0;"], mid
    # anything else that writes the register leaves the double unknown, not stale: a
    # line kept raw leaves it its name, and the rest a variable nobody set (#591)
    for mid in ((4, "ins", "v0.d[0], x3", ""), (4, "movi", "v0.2d, #0xff", "")):
        assert lift(mid) == [f"{mid[1]} {mid[2]}", "DISPATCH.field_0x7 = d0;",
                             "return d0;"], mid
    # ...as an `eor` of two registers is, which printed no line at all (#575)
    assert lift((4, "eor", "v0.16b, v0.16b, v1.16b", "")) == [
        "eor v0.16b, v0.16b, v1.16b   // d0 holds x20.field_0x8",
        "DISPATCH.field_0x7 = d0;", "return d0;"]
    for mid in ((4, "ldr", "q0, [x22, #0x10]", ""),):
        got = lift(mid)
        t = got[0][4:-1]
        assert re.fullmatch(r"t\d+", t) and got == [
            f"var {t};", f"DISPATCH.field_0x7 = {t};", f"return {t};"], mid
    # and another register's write leaves it alone
    assert lift((4, "eor", "v1.16b, v1.16b, v1.16b", "")) == [
        "DISPATCH.field_0x7 = x20.field_0x8;", "return x20.field_0x8;"]
    # A q-register copy keeps reading as one, and a write to d0 in between ends it.
    copy = [(0, "ldr", "q0, [x1, #0x10]", ""), (4, "str", "q0, [x2, #0x10]", ""),
            (8, "ret", "", "")]
    stale = copy[:1] + [(4, "fmov", "d0, #1.0", ""), (8, "str", "q0, [x2, #0x10]", ""),
                        (12, "ret", "", "")]
    kept = [ln.strip() for ln in lift_function(copy)]
    ended = [ln.strip() for ln in lift_function(stale)]
    # `field16`, both sides: these move SIXTEEN bytes, and with the eight-byte spelling
    # the copy was character for character an eight-byte one and named half the bytes it
    # moved (#209).
    # (After the `var` the `ret` hands back: d0, the low half of a q0 nobody knows, #591.)
    assert kept[1] == "x2.field16_0x11 = x1.field16_0x11;", kept
    assert re.fullmatch(r"x2\.field16_0x11 = t\d+;", ended[1]), ended
    # and so does a call, which clobbers the register whatever it is called
    called = copy[:1] + [(4, "bl", "#0x100", ""), (8, "str", "q0, [x2, #0x10]", ""),
                         (12, "ret", "", "")]
    # The base is the name the call declares for x2, which it clobbers like any other
    # volatile register (#176); `= q0` is the point, that the copy ended at the call.
    got = [ln.strip() for ln in lift_function(called)]
    assert "x2_unknown.field16_0x11 = q0;" in got, got
    # and so does a loop that writes d0, whose state after it forgets d0
    looped = copy[:1] + [(4, "fmov", "d0, #1.0", ""), (8, "subs", "x3, x3, #1", ""),
                         (12, "b.ne", "#0x4", ""), (16, "str", "q0, [x2, #0x10]", ""),
                         (20, "ret", "", "")]
    # (q0 too: not the q0 it came in with, a value nobody knows, #591)
    assert any(re.fullmatch(r"x2\.field16_0x11 = t\d+;", ln)
               for ln in [ln.strip() for ln in lift_function(looped)])

    # Zeroing a double for a comparison is no vote on what the function returns: x0 here.
    assert [ln.strip() for ln in lift_function(
        [(0, "mov", "x0, x2", ""), (4, "eor", "v0.16b, v0.16b, v0.16b", ""),
         (8, "fcmp", "d1, d0", ""), (12, "ret", "", "")])] == ["return x2;"]
    # A loop that writes v0 writes d0, so the 0.0 from before it does not stand after it.
    after = [ln.strip() for ln in lift_function(
        [(0, "eor", "v0.16b, v0.16b, v0.16b", ""), (4, "mov", "v0.16b, v1.16b", ""),
         (8, "subs", "x3, x3, #1", ""), (12, "b.ne", "#0x4", ""),
         (16, "stur", "d0, [x2, #7]", ""), (20, "ret", "", "")])]
    # It holds what the last trip left, d1, under the name the loop sets (#468).
    assert "x2.field_0x8 = 0.0;" not in after and "t0 = d1;" in after, after
    assert "x2.field_0x8 = t0;" in after, after
    # A join one arm of which is the 0.0 the eor made is named, as a computed one is, so a
    # spill of it read back after a call still says what it holds.
    joined = [ln.strip() for ln in lift_function(
        [(0, "cbz", "x0, #0xc", ""), (4, "ldur", "d0, [x1, #7]", ""),
         (8, "b", "#0x10", ""),
         (12, "eor", "v0.16b, v0.16b, v0.16b", ""), (16, "stur", "d0, [x29, #-8]", ""),
         (20, "bl", "#0x100", ""), (24, "ldur", "d1, [x29, #-8]", ""),
         (28, "stur", "d1, [x2, #7]", ""), (32, "ret", "", "")])]
    # The base is the name the call declares for x2 (#176); the 0.0 reaching the store
    # through the spill is the point.
    assert "t0 = 0.0;" in joined, joined
    assert any(_stores(ln, "t0") for ln in joined), joined

    # The clean fixture's lerp clamps to [0.0, 1.0]: `eor v4.16b` zeroes d4, which held a
    # product a moment before, and main compared that product.
    _needs_capstone()
    from jadart.disasm import (load_instructions, disassemble_range, build_pool_map,
                               function_name_by_pc)
    from jadart.expr import make_arity_resolver
    image, fr, _hdr = load_instructions(CLEAN)
    p2n = function_name_by_pc(image, fr)
    pm, ar = build_pool_map(fr), make_arity_resolver(image)
    cr = next(c for c in image.all_ranges
              if c.pc_offset <= 0x11a9c8 < c.pc_offset + (c.size or 0))
    body = "\n".join(lift_function(_ann(image, disassemble_range(image, cr), p2n, pm),
                                   pm, arity=ar))
    assert "if (0.0 > (" in body, body
    assert "(d0 * x3.field_0x8) > (" not in body


def test_a_constant_is_not_printed_as_the_base_of_an_element():
    # `mov x17, #0x238; add x17, x17, x3; str x1, [x17]` is x3 plus 0x238, the eight
    # bytes 0x238 on from x3 as `add x17, x3, x17` has always read, which is element 71
    # of x3 and not element x3 of the number 0x238.
    # A shifted index off a number or two numbers is no element address and prints as
    # the sum it is (#328).
    from jadart.expr import lift_function

    def lift(rows):
        return [ln.strip() for ln in lift_function(
            [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows + [("ret", "")])])]
    a = lift([("mov", "x17, #0x238"), ("add", "x17, x17, x3"), ("str", "x1, [x17]")])
    b = lift([("mov", "x17, #0x238"), ("add", "x17, x3, x17"), ("str", "x1, [x17]")])
    assert a == b == ["x3[71] = x1;", "return x0;"], (a, b)
    assert lift([("mov", "x17, #0x238"), ("add", "x2, x17, x3"),
                 ("mov", "x0, x2")]) == ["return 0x238 + x3;"]
    for rows in ([("mov", "x17, #0x238"), ("add", "x17, x17, x3, lsl #3"),
                  ("str", "x1, [x17]")],
                 [("mov", "x17, #0x238"), ("mov", "x16, #8"), ("add", "x17, x17, x16"),
                  ("str", "x1, [x17]")]):
        got = lift(rows)
        assert not re.search(r"0x238\[|8\[", "\n".join(got)), got


def test_a_register_list_load_writes_every_register_in_it():
    # `ld1 {v0.16b, v1.16b}` writes d0 and d1, and only the first register of a list
    # was seen as written: a store of d1 after it printed the field d1 held before, and
    # the raw line said it read d1 (#134).
    from jadart.expr import lift_function

    def lift(rows):
        return [ln.strip() for ln in lift_function(
            [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows + [("ret", "")])])]
    assert lift([("ldur", "d1, [x4, #0xf]"), ("ld1", "{v0.16b, v1.16b}, [x1]"),
                 ("stur", "d1, [x5, #7]")])[:2] == [
        "ld1 {v0.16b, v1.16b}, [x1]", "x5.field_0x8 = d1;"]
    assert lift([("ldur", "q3, [x4, #0xf]"),
                 ("ld4", "{v0.2d, v1.2d, v2.2d, v3.2d}, [x2], #64"),
                 ("stur", "d3, [x5, #7]")])[1] == "x5.field_0x8 = d3;"
    # A lane of each keeps the rest of the register, so the line reads it too.
    assert lift([("ldur", "d5, [x4, #0xf]"), ("ld2", "{v4.s, v5.s}[1], [x3]"),
                 ("stur", "d5, [x5, #7]")])[:2] == [
        "ld2 {v4.s, v5.s}[1], [x3]   // d5 holds x4.field_0x10", "x5.field_0x8 = d5;"]
    # A store of a list writes none of them. It may write the field d1 was read from,
    # so that read is named first; through FP it cannot (#162).
    assert lift([("ldur", "d1, [x4, #0xf]"), ("st1", "{v0.16b, v1.16b}, [x1]"),
                 ("stur", "d1, [x5, #7]")])[:3] == [
        "var t0 = x4.field_0x10;", "st1 {v0.16b, v1.16b}, [x1]   // d1 holds t0",
        "x5.field_0x8 = t0;"]
    assert lift([("ldur", "d1, [x4, #0xf]"), ("st1", "{v0.16b, v1.16b}, [x29]"),
                 ("stur", "d1, [x5, #7]")])[1] == "x5.field_0x8 = x4.field_0x10;"


def test_return_facts_counts_only_reachable_d0_writes():
    # #184. _return_facts decides a function writes d0 at all, and proves a d0 return,
    # over the blocks the CPU can reach. A d0 write only a trap's false fall-through
    # reaches is not the function's own, so a function whose d0 writes are all unreachable
    # is left to _argument_returns, like one that never writes d0. Follow-up to #182, with
    # the same reachable basis #182 gave at_ret, only_ret and read.
    from jadart.expr import (returns_in_d0, strip_boilerplate, build_cfg,
                             use_target, ARM64, _return_registers, _return_facts, TRAPS)

    def facts_regs(rows, ev=None):
        a = [(i * 4, mn, op, n) for i, (mn, op, n) in enumerate(rows)]
        with use_target(ARM64):
            blocks, entry = build_cfg(strip_boilerplate(a), traps=TRAPS)
            got = (_return_registers(blocks, entry) if ev is None
                   else _return_registers(blocks, entry, lambda: ev))
            return _return_facts(blocks, entry) is None, returns_in_d0(a), got

    # A reachable pass-through `ret` whose only d0 write is in a dead block. Main counted
    # the dead write and labelled the ret d0 with no caller to ask. Now it has no d0 of
    # its own, so it defers: nothing without evidence, d0 once a caller says d0.
    passthrough = [("cbz",  "x1, #0x10", ""),  # 0x0 live -> 0x10
                   ("brk",  "#0", ""),         # 0x4 trap
                   ("fmov", "d0, #1.0", ""),   # 0x8 unreachable d0 write
                   ("ret",  "", ""),           # 0xc unreachable ret
                   ("ret",  "", "")]           # 0x10 live pass-through ret
    none0, d0_0, regs0 = facts_regs(passthrough)
    assert none0 and d0_0 is False and regs0 == {}   # defers, undecided with no caller
    assert facts_regs(passthrough, ev="d0")[2] == {16: "d0"}   # caller saying d0 decides

    # A reachable d0 write still counts, so the proof runs; an unreachable dead
    # d0-write-then-ret does not prove d0 for the live x0 ret (only_ret stays reachable,
    # #182). This exercises the proof that the pass-through above skips.
    mixed = [("fmov", "d0, #1.0", ""),  # 0x0 reachable d0 write
             ("str",  "d0, [x2]", ""),  # 0x4 stored
             ("cbz",  "x1, #0x18", ""),  # 0x8 -> 0x18
             ("brk",  "#0", ""),        # 0xc trap
             ("fmov", "d0, #2.0", ""),  # 0x10 unreachable d0 write
             ("ret",  "", ""),          # 0x14 unreachable ret
             ("mov",  "x0, x3", ""),    # 0x18 reachable x0 write
             ("ret",  "", "")]          # 0x1c reachable ret: returns x0
    none1, d0_1, regs1 = facts_regs(mixed)
    assert not none1                              # a reachable d0 write: the proof runs
    assert d0_1 is False and regs1 == {28: "x0"}  # the live ret is x0, not the dead d0


def test_a_register_expression_is_named_before_a_load_reassigns_it():
    # `add x3, x2, #0xad` leaves x3 holding the expression `x2 + 173`. `ldur x2, ...` then
    # reassigns x2, so printing x3 at the later store read the reloaded x2, not the value
    # x3 held (#187): `x20.field_0x8 = x2 + 173;` reads the reassigned x2. It is the
    # register-level twin of the frame-slot staleness #173 fixed; a load now writes
    # such a live expression out first, so the store reads what x3 held. Only a load (an
    # unrelated clobber), only a compound expression (a bare-register copy stays bare for
    # the argument / phi / read-afresh rules), only the register map (a slot is #173's).
    body = _lift_asm([("add", "x3, x2, #0xad"), ("ldur", "x2, [x29, #-8]"),
                      ("stur", "x3, [x20, #7]"), ("ret", "")])
    m = re.search(r"var (t\d+) = x2 \+ 173;", body)
    assert m, f"the expression was not named before the reload:\n{body}"
    assert f"x20.field_0x8 = {m.group(1)};" in body, body    # the store reads the name
    assert "field_0x8 = x2 + 173;" not in body, body          # not the reloaded x2


def test_a_self_referential_write_keeps_the_spelling_that_cancels():
    # A register reassigned from its own earlier value (`op d, .., d`, which includes a
    # plain `add d, d, #k`) leaves every value naming d spelled in terms of d, and this
    # pins the spellings the lifter prints for the shapes that produces.
    #
    # It is a spelling pin, NOT a correctness guard, and the distinction was measured:
    # see test_a_self_referential_write_is_right_under_printed_body_semantics. A
    # self-referential write prints no assignment, so d still means the value the function
    # came in with and both the spelling asserted here and the named-first alternative
    # agree with the CPU. An earlier version of this comment claimed the named-first
    # spelling was "correct in none" of 200 environments; that was scored by reading a
    # bare register as the machine's CURRENT value, which is not what the output means
    # (tools/irfuzz.py and the `_bump` invariant test both take the printed body's), so it
    # did not support the claim and is withdrawn.
    #
    # What the pin is worth is the temp it does not mint: naming one side of
    # `x4 + 214 - x4` costs a declaration and reads no better. Change these spellings if
    # something is gained, and show with tools/pbfuzz.py that the replacement still
    # agrees with the CPU.

    # partner is the write's own result: 214 for every input. Naming x7 first would
    # spell the same value as `t0 - x4`, for the cost of the declaration.
    body = _lift_asm([("add", "x7, x4, #0xd6"), ("sub", "x4, x7, x4"),
                      ("stur", "x4, [x20, #7]"), ("stur", "x7, [x20, #15]"), ("ret", "")])
    assert "x20.field_0x8 = x4 + 214 - x4;" in body, body
    assert re.search(r"var t\d+ = x4 \+ 214;", body) is None, body

    # partner is a source of the write, which the write's own spelling needs: 114 for
    # every input. Naming x3 first would spell it `x4 + 214 - t0`.
    body = _lift_asm([("add", "x7, x4, #0xd6"), ("add", "x3, x4, #100"),
                      ("sub", "x4, x7, x4"), ("sub", "x6, x7, x3"),
                      ("stur", "x6, [x20, #7]"), ("ret", "")])
    assert "x20.field_0x8 = x4 + 214 - (x4 + 100);" in body, body
    assert re.search(r"var t\d+ = x4 \+ 100;", body) is None, body

    # partner is a bare copy, which stays bare for the argument, phi and read-afresh rules
    # and so is never named first: all ones for every input.
    body = _lift_asm([("mvn", "x6, x4"), ("mov", "x3, x4"), ("lsr", "x4, x3, #4"),
                      ("orr", "x1, x6, x3"), ("stur", "x1, [x20, #7]"), ("ret", "")])
    assert "x20.field_0x8 = ~x4 | x4;" in body, body
    assert re.search(r"var t\d+ = ~x4;", body) is None, body

    # the partner is met across a FURTHER self-referential write, which leaves x4 as `~x4`
    # and so does not end the chain. Naming x1 at the move would spell it
    # `t0 + ~x4 * ~x4`.
    body = _lift_asm([("mvn", "x1, x4"), ("mov", "x4, x4"), ("mvn", "x4, x4"),
                      ("madd", "x5, x4, x4, x1"), ("stur", "x5, [x20, #7]"), ("ret", "")])
    assert "x20.field_0x8 = ~x4 + ~x4 * ~x4;" in body, body
    assert re.search(r"var t\d+ = ~x4;", body) is None, body

    # two values cancel EACH OTHER and neither is the register: x5 ^ x6 for every input.
    body = _lift_asm([("eor", "x4, x2, x6"), ("eor", "x3, x2, x5"),
                      ("eor", "x2, x4, x2"), ("eor", "x7, x3, x4"),
                      ("stur", "x7, [x20, #7]"), ("ret", "")])
    assert "x20.field_0x8 = x2 ^ x5 ^ (x2 ^ x6);" in body, body
    assert re.search(r"var t\d+ = x2 \^ x5;", body) is None, body


def test_dominance_costs_the_same_per_instruction_at_any_length():
    """N loops in a row, or N nested, asked the dominator tree whether one block was above
    another once per block each loop dominates, and answered by walking `idom` up from
    the lower: 42 million steps for 500 loops in a row and 13 s at 1,000 (#282). Counted,
    not timed: each lookup on a forest dominator_forest builds, per instruction, at 30
    loops and at 120. Walking, four times the loops cost about sixteen times as many
    lookups per instruction; numbered, about as many. So too the blocks `_own_written`
    is handed: gathered per loop, each loop's region held every block it dominates, and
    folded up the tree each block is handed once."""
    from jadart import cfg, expr
    from jadart.expr import lift_function
    looks, handed = [0], [0]

    class Counted(dict):
        def get(self, k, d=None):
            looks[0] += 1
            return dict.get(self, k, d)

        def __getitem__(self, k):
            looks[0] += 1
            return dict.__getitem__(self, k)

        def __contains__(self, k):
            looks[0] += 1
            return dict.__contains__(self, k)

    forest, own = cfg.dominator_forest, expr.Lifter._own_written

    def counted(*args, **kw):
        idom, order, trees = forest(*args, **kw)
        return Counted(idom), order, trees

    def own_written(self, nodes):
        handed[0] += len(nodes)
        return own(self, nodes)

    def per_instruction(n, nested):
        if nested:
            rows = [("add", f"x{2 + i % 6}, x{2 + i % 6}, #1") for i in range(n)]
            for i in range(n):
                rows += [("cmp", "x2, x1"), ("b.lt", f"#{(n - 1 - i) * 4:#x}")]
        else:
            rows = []
            for _ in range(n):
                rows += [("add", "x2, x2, #1"), ("cmp", "x2, x1"),
                         ("b.lt", f"#{len(rows) * 4:#x}")]
        rows.append(("ret", ""))
        looks[0] = handed[0] = 0
        lift_function([(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)])
        return looks[0] / len(rows), handed[0] / len(rows)
    expr.dominator_forest = cfg.dominator_forest = counted
    expr.Lifter._own_written = own_written
    try:
        for nested in (False, True):
            small, large = per_instruction(30, nested), per_instruction(120, nested)
            assert large[0] < 2 * small[0], ("lookups", nested, small, large)
            assert large[1] < 2 * small[1], ("blocks written", nested, small, large)
    finally:
        expr.dominator_forest = cfg.dominator_forest = forest
        expr.Lifter._own_written = own


def test_dominators_cost_the_same_per_instruction_at_any_length():
    """N checks that branch to one trap after the `ret`: Cooper, Harvey and Kennedy's
    iteration met the trap's N predecessors by walking each up the dominator tree it
    had so far, a chain N deep, so building the trees cost about N * N, 1.93 s of
    `tier3_graph` at 8,000 checks where 1,000 took 0.04 (#319). Counted, not timed: the
    lines run inside `cfg._idoms`, per instruction, at 30 checks and at 120. Iterated
    that was 104 and 194; by Lengauer and Tarjan, 69 and 69."""
    from jadart import cfg
    from jadart.expr import tier3_graph
    ran, inside = [0], [0]

    def lines(frame, event, _arg):
        if event == "line":
            ran[0] += 1
        elif event == "return" and frame.f_code.co_name == "_idoms":
            inside[0] -= 1
        return lines

    def calls(frame, _event, _arg):
        code = frame.f_code
        if code.co_filename != cfg.__file__:
            return None
        if code.co_name == "_idoms":
            inside[0] += 1
        return lines if inside[0] else None

    def per_instruction(n):
        rows = [("cbz", "x9, #END"), ("add", "x2, x2, #1")] * n + [("ret", "")]
        rows = [(mn, op.replace("END", f"{len(rows) * 4:#x}")) for mn, op in rows]
        rows.append(("brk", "#0"))
        ran[0] = 0
        sys.settrace(calls)
        try:
            tier3_graph([(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)])
        finally:
            sys.settrace(None)
        return ran[0] / len(rows)
    small, large = per_instruction(30), per_instruction(120)
    assert 0 < small and large < 1.5 * small, (small, large)


def test_overlapping_conditionals_cost_the_same_per_instruction_at_any_length():
    """N conditionals that each jump over their own block and the next conditional hang
    every join off the first one, and `_join_kill` walked the blocks between each join
    and it, most of the function each time: 2.34 s of CPU at 2,000 and about N * N
    (#333). Counted, not timed: the lines of expr.py and cfg.py `_join_kill` runs, per
    instruction, at 30 conditionals and at 120, as they are, in a loop, and behind a
    monomorphic entry. Walked per join that was 477 and 1,805, 1,955 and 8,071, and 450
    and 1,909; walked until the walks cover eight times the blocks and then folded
    once over the dominator tree (_KILL_WALK), 362 and 355, 775 and 801, and 181 and
    177."""
    from jadart import cfg, expr
    from jadart.expr import lift_function
    here = {expr.__file__, cfg.__file__}
    kill, ran, depth = expr.Lifter._join_kill, [0], [0]

    def lines(frame, event, _arg):
        if event == "line":
            ran[0] += 1
        return lines

    def calls(frame, _event, _arg):
        return lines if frame.f_code.co_filename in here else None

    def counted(*args, **kw):
        depth[0] += 1
        if depth[0] == 1:
            sys.settrace(calls)
        try:
            return kill(*args, **kw)
        finally:
            depth[0] -= 1
            if not depth[0]:
                sys.settrace(None)

    def per_instruction(n, form):
        rows, base, mono = _rows_333(n, form)
        ran[0] = 0
        lift_function([(base + i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)],
                      mono=mono)
        return ran[0] / len(rows)
    expr.Lifter._join_kill = counted
    try:
        got = {form: (per_instruction(30, form), per_instruction(120, form))
               for form in _FORMS_333}
    finally:
        expr.Lifter._join_kill = kill
    for form, (small, large) in got.items():
        assert 0 < small and large < 1.5 * small, (form, small, large)


def test_a_smi_untag_reads_the_value_a_w_write_left_through_its_low_half():
    """A 32-bit write leaves the value it truncated in `V.wide` (#235), and the untag
    reads only the low 32 bits, which are the same in both, so it reads that one: one
    conversion, not a truncation and a sign extension of the same bits (#285). A
    literal whose w write zero-extended it is still the literal to `toSigned(32)`."""
    assert _untag_text([("add", "w1, w5, #2"), ("sbfx", "x0, x1, #1, #0x1f")]) == (
        "(x5 + 2).toSigned(32) >> 1")
    assert _untag_text([("mov", "w1, #-2"), ("sbfx", "x0, x1, #1, #0x1f")]) == "-2 >> 1"


def test_an_element_access_off_the_data_offset_prints_the_address_it_reads():
    """An element address, `add x2, x3, x4, lsl #3`, is read at the data offset less the
    tag, and only that access is element x4. Tier 3 dropped every displacement, so
    stores at #0x17 and #0x1f printed `x3[x4] = x5;` then `x3[x4] = x6;`, the second
    reading as overwriting the first, and a load at #8 or #-8 read `x3[x4]` too (#308).
    Where one access reaches a data offset of the target the others print k strides on
    from it or as the address they read; where none or two do, every one prints its
    address. 0x1f is Closure's in 3.13.0, so it is one of two there. A call ends the
    entry where the walk forgets the register, and only there. An untagged base has no
    header, and its offset is 0."""
    add = ("add", "x2, x3, x4, lsl #3")

    def lift(*rows, tail=(("ret", ""),)):
        return " ".join(_lift_rows([add, *rows, *tail], base=0x1000))
    assert lift(("str", "x5, [x2, #0x17]"), ("str", "x6, [x2, #0x27]")) == (
        "x3[x4] = x5; x3[x4 + 2] = x6; return x0;")
    assert lift(("str", "x5, [x2, #0x17]"), ("str", "x6, [x2, #0x1f]")) == (
        "(x3 + (x4 << 3)).field_0x18 = x5; (x3 + (x4 << 3)).field_0x20 = x6; return x0;")
    # An access past a call the walk forgets x2 at says nothing about one before it.
    assert lift(("str", "x5, [x2, #0x1f]"), ("bl", "#0x2000"),
                ("ldr", "x0, [x2, #0x17]")) == (
        "(x3 + (x4 << 3)).field_0x20 = x5; var x2_unknown; sub_0x2000(...); "
        "return x2_unknown.field_0x18;")
    assert " ".join(_lift_rows([
        ("add", "x2, x3, x4, lsl #2"), ("str", "x5, [x2, #0x13]"), ("bl", "#0x2000"),
        ("ldur", "w0, [x2, #0xf]"), ("ret", "")], base=0x1000)) == (
        "(x3 + (x4 << 2)).field_0x14 = x5; var x2_unknown; sub_0x2000(...); "
        "return x2_unknown.field_0x10;")
    ret0 = (("ret", ""),)
    for disp, want in (("#0", "x3[x4]"), ("#0xf", "x3[x4]"), ("#0x17", "x3[x4]"),
                       ("#8", "(x3 + (x4 << 3)).field_0x9"),
                       ("#0x1f", "(x3 + (x4 << 3)).field_0x20"),
                       ("#-8", "(x3 + (x4 << 3) - 8).field_0x1")):
        assert lift(("ldur", f"x0, [x2, {disp}]"), tail=ret0) == f"return {want};", disp
    # Two data offsets, 0xf and 0x17, off one address: neither is shown to be it, on
    # one path or on two.
    both = "return (x3 + (x4 << 3)).field_0x10 + (x3 + (x4 << 3)).field_0x18;"
    assert lift(("ldur", "x0, [x2, #0xf]"), ("ldur", "x1, [x2, #0x17]"),
                ("add", "x0, x0, x1")) == both
    assert lift(("cbz", "x9, #0x100c"), ("ldur", "x0, [x2, #0xf]"),
                ("ldur", "x1, [x2, #0x17]"), ("add", "x0, x1, x1")) == (
        "return (x3 + (x4 << 3)).field_0x18 + (x3 + (x4 << 3)).field_0x18;")
    # The megamorphic cache's probe reads a key at 0xf and its target one element on.
    assert " ".join(_lift_rows([
        ("add", "x2, x3, x4, lsl #2"), ("ldur", "w0, [x2, #0xf]"),
        ("ldur", "w1, [x2, #0x13]"), ("add", "x0, x0, x1"), ("ret", "")])) == (
        "return x3[x4] + x3[x4 + 1];")
    # A frame address: whole strides fold, anything else is the address.
    assert " ".join(_lift_rows([
        ("add", "x2, x29, x4, lsl #2"), ("ldr", "x0, [x2, #0x18]"),
        ("ldr", "x1, [x2, #6]"), ("add", "x0, x0, x1"), ("ret", "")])) == (
        "return FP[(x4 + 6) / 2] + (FP + (x4 << 2)).field_0x7;")


def test_an_ldp_off_an_element_address_or_the_pool_loads_both_registers():
    """An `ldp` off an element address, PP or a far pool base took the element or pool
    path, set its first register and returned, so the second kept what it held:
    `ldp x0, x1, [x2]; add x0, x0, x1` printed `return x3[x4] + x1;`, x1 reading as its
    value on entry, and off PP `return pool_0x10 + x1;` (#306). The second word is one
    register's width on: an element where #308's rule shows it is one, else its
    address, and off the pool the entry 8 bytes on, or 4 for a w pair."""
    tail = [("add", "x0, x0, x1"), ("ret", "")]
    add = ("add", "x2, x3, x4, lsl #3")
    assert _lift_rows([add, ("ldp", "x0, x1, [x2]")] + tail) == [
        "return x3[x4] + x3[x4 + 1];"]
    assert _lift_rows([add, ("ldp", "w0, w1, [x2]")] + tail) == [
        "return x3[x4 * 2] + (x3 + (x4 << 3)).field_0x5;"]
    # Each word of an `ldpsw` extended, as the machine has it (#403).
    assert _lift_rows([("add", "x2, x3, x4, lsl #2"), ("ldpsw", "x0, x1, [x2]")]
                      + tail) == [
        "return (x3[x4] << 32 >> 32) + (x3[x4 + 1] << 32 >> 32);"]
    # Into the element address itself: both words off the address it held.
    assert _lift_rows([add, ("ldp", "x2, x1, [x2]"), ("add", "x0, x2, x1"),
                       ("ret", "")]) == ["return x3[x4] + x3[x4 + 1];"]
    assert _lift_rows([("ldp", "x0, x1, [x27, #0x10]")] + tail) == [
        "return pool_0x10 + pool_0x18;"]
    assert _lift_rows([("ldp", "w0, w1, [x27, #0x10]")] + tail) == [
        "return pool_0x10 + pool_0x14;"]
    assert _lift_rows([("add", "x16, x27, #8, lsl #12"), ("ldp", "x16, x1, [x16, #0x10]"),
                       ("add", "x0, x16, x1"), ("ret", "")]) == [
        "return pool_0x8010 + pool_0x8018;"]


def test_an_element_add_into_its_own_base_or_index_reads_the_operand_it_overwrote():
    """`add x3, x3, x4, lsl #3` makes the element address in the register its base was
    in, and the entry read the base after the write, so `ldr x0, [x3, #0x17]` printed
    `return (x3 + (x4 << 3))[x4];`, and with the index as destination `x3[x3 + (x4 <<
    3)]` (#314). Both operands are read before the add writes either."""
    tail = [("ret", "")]
    assert _lift_rows([("add", "x3, x3, x4, lsl #3"), ("ldr", "x0, [x3, #0x17]")]
                      + tail) == ["return x3[x4];"]
    assert _lift_rows([("add", "x4, x3, x4, lsl #3"), ("ldr", "x0, [x4, #0x17]")]
                      + tail) == ["return x3[x4];"]
    # The register itself is the address the add made.
    assert _lift_rows([("add", "x3, x3, x4, lsl #3"), ("ldr", "x0, [x3, #0x17]"),
                       ("add", "x0, x0, x3")] + tail) == [
        "return x3[x4] + (x3 + (x4 << 3));"]


def test_an_element_address_built_with_asr_prints_its_index_shifted():
    """`add x2, x3, x4, asr #1` adds x4 >> 1, and the element entry kept x4 itself, so
    `ldrb w0, [x2, #0x17]` printed `return x3[x4];`, what `lsl #0` prints (#315). The
    index is the shifted word, one byte a step; it reads as the Smi's value only where
    the walk saw the register tagged (#290)."""
    def lift(*rows):
        return _lift_rows([*rows, ("ret", "")])
    asr = ("add", "x2, x3, x4, asr #1")
    assert lift(asr, ("ldrb", "w0, [x2, #0x17]")) == ["return x3[x4 >> 1];"]
    assert lift(("add", "x2, x3, x4, lsl #0"), ("ldrb", "w0, [x2, #0x17]")) == [
        "return x3[x4];"]
    assert lift(asr, ("ldrb", "w0, [x2, #0x17]"), ("ldrb", "w1, [x2, #0x18]"),
                ("add", "x0, x0, x1")) == ["return x3[x4 >> 1] + x3[(x4 >> 1) + 1];"]
    assert lift(("sbfiz", "x4, x5, #1, #0x1f"), asr, ("ldrb", "w0, [x2, #0x17]")) == [
        "return x3[x5.toSigned(31)];"]


def test_an_stp_off_an_element_address_prints_both_stores():
    """An `stp` off an element address printed its first store and dropped the second:
    `add x2, x3, x4, lsl #3; stp x5, x6, [x2, #0x17]` printed `x3[x4] = x5;` and
    nothing for x6 (#316), the store side of #306. The second word is one register's
    width on, an element where #308's rule shows it is one and its address otherwise."""
    add = ("add", "x2, x3, x4, lsl #3")
    tail = [("ret", "")]
    assert _lift_rows([add, ("stp", "x5, x6, [x2]")] + tail) == [
        "x3[x4] = x5;", "x3[x4 + 1] = x6;", "return x0;"]
    assert _lift_rows([add, ("stp", "w5, w6, [x2]")] + tail) == [
        "x3[x4 * 2] = x5;", "(x3 + (x4 << 3)).field_0x5 = x6;", "return x0;"]
    # 0x17 and 0x1f are both data offsets on some release, so neither is shown to be.
    assert _lift_rows([add, ("stp", "x5, x6, [x2, #0x17]")] + tail) == [
        "(x3 + (x4 << 3)).field_0x18 = x5;", "(x3 + (x4 << 3)).field_0x20 = x6;",
        "return x0;"]


def test_a_load_from_null_plus_a_bool_offset_reads_the_word_there():
    """`add x0, x22, #0x20` is how arm64 code makes `true`: the object is at null +
    0x20. A load from that address reads a word inside the object, and printed `true`
    as well (#317). The table of offsets off NULL names objects only for the `add`."""
    def lift(*rows):
        return _lift_rows([*rows, ("ret", "")])
    assert lift(("ldr", "x0, [x22, #0x20]")) == ["return NULL.field_0x21;"]
    assert lift(("ldr", "x0, [x22, #0x30]")) == ["return NULL.field_0x31;"]
    assert lift(("add", "x0, x22, #0x20")) == ["return true;"]
    assert lift(("add", "x0, x22, #0x30")) == ["return false;"]


def test_an_offset_off_the_null_register_carries_the_tag_bias():
    """x22 holds null, loaded from `Thread::object_null_offset()` and so a tagged
    ObjectPtr like any other object, but the arm64 table listed it as untagged and an
    offset off it printed as written: `ldurb w0, [x22, #-1]`, null's header byte, read
    `(NULL - 1).field1_0x1`, where the same load off x1 reads `x1.field1_0x0` (#330).
    Every access off x22 is now spelled as the access off any other object, and as a copy
    of x22 already was, while the `add` that makes true and false is unchanged."""
    def lift(*rows):
        return _lift_rows([*rows, ("ret", "")])
    for rows in ([("ldurb", "w0, [{}, #-1]")], [("ldur", "x0, [{}, #-1]")],
                 [("ldr", "x0, [{}, #0x20]")], [("ldr", "w0, [{}, #7]")],
                 [("ldrb", "w0, [{}, #0xf]")], [("ldr", "x0, [{}, #-8]")],
                 [("ldp", "x0, x2, [{}, #0x10]"), ("add", "x0, x0, x2")],
                 [("str", "x2, [{}, #0xf]"), ("mov", "x0, x2")],
                 [("stp", "x2, x3, [{}, #0x10]"), ("mov", "x0, x2")],
                 [("add", "x3, {}, x2, lsl #3"), ("ldur", "x0, [x3, #0x17]")],
                 [("mov", "x3, {}"), ("ldr", "x0, [x3, #0x20]")]):
        off_x1 = lift(*[(m, o.format("x1")) for m, o in rows])
        assert lift(*[(m, o.format("x22")) for m, o in rows]) == [
            re.sub(r"\bx1\b", "NULL", ln) for ln in off_x1], rows
    assert lift(("ldurb", "w0, [x22, #-1]")) == ["return NULL.field1_0x0;"]
    assert lift(("ldur", "x0, [x22, #-1]")) == ["return NULL.tags;"]
    # The class id out of that tags word selects a dispatch-table row as any receiver's
    # does: the walk that follows it was keyed on the same set.
    call = [("ldur", "x0, [{}, #-1]"), ("ubfx", "x0, x0, #0xc, #0x14"),
            ("sub", "x30, x0, #0x30"), ("ldr", "x30, [x21, x30, lsl #3]"), ("blr", "x30")]
    assert lift(*[(m, o.format("x1")) for m, o in call]) == ["return x1.sel_m0x30(...);"]
    assert lift(*[(m, o.format("x22")) for m, o in call]) == [
        "return NULL.sel_m0x30(...);"]
    assert lift(("add", "x0, x22, #0x20")) == ["return true;"]
    assert lift(("add", "x0, x22, #0x30")) == ["return false;"]
    assert lift(("add", "x0, x22, #8")) == ["return NULL + 8;"]


def test_tags_is_printed_only_off_an_object_pointer():
    """`.tags` is the header word of the object a base points at, and offset 0 was
    spelled that way off any base: AllocateObjectParameterized's `add x5, x0, x5, lsl
    #2; stur w1, [x5, #-1]`, a type-argument store at an offset read from the class,
    printed `(t0 + 1 + (... << 2)).tags = x1;` (#329). A value now records that the
    lifter computed it (`V.calc`), the record follows it through a name, a slot, a
    32-bit view and a join, and off such a value offset 0 is the access at its address,
    exact off a tagged base and off an untagged one."""
    lift = _lift_329
    # The issue, and the constants of the address made one.
    assert lift(("add", "x0, x0, #1"), ("add", "x5, x0, x5, lsl #2"),
                ("stur", "w1, [x5, #-1]")) == [
        "(x0 + (x5 << 2)).field_0x1 = x1;", "return x0 + 1;"]
    assert lift(("sub", "x0, x2, #0xf"), ("stur", "x1, [x0, #-1]")) == [
        "(x2 - 16).field_0x1 = x1;", "return x2 - 15;"]
    assert lift(("stur", "x1, [x2, #-0x10]")) == ["(x2 - 16).field_0x1 = x1;",
                                                  "return x0;"]
    # An untagged base has no tag bias: these read THR + 0 and HEAP + 0, and the first
    # two printed `THR.field_0x1`, which is THR + 1, in the fix that was reverted.
    for rows, want in (
            ([("add", "x0, x26, #1"), ("ldur", "x0, [x0, #-1]")], "THR.field_0x0"),
            ([("add", "x0, x26, #8"), ("ldr", "x0, [x0, #-8]")],
             "(THR + 8 - 8).field_0x1"),
            ([("mov", "x5, x26"), ("add", "x0, x5, #1"), ("ldur", "x0, [x0, #-1]")],
             "THR.field_0x0"),
            ([("ldr", "x0, [x26]")], "THR.field_0x0"),
            ([("add", "x0, x28, #1"), ("ldur", "x0, [x0, #-1]")], "HEAP.field_0x0"),
            ([("ldr", "x0, [x28]")], "HEAP.field_0x0"),
            ([("mov", "x5, x28"), ("ldur", "x0, [x5, #-1]")], "(HEAP - 1).field_0x1"),
            ([("ldr", "x0, [x30]")], "LR.field_0x0")):
        assert lift(*rows) == [f"return {want};"], rows
    assert lift(("add", "x0, x26, #1"), ("stur", "x3, [x0, #-1]")) == [
        "THR.field_0x0 = x3;", "return THR + 1;"]
    # The constants of a longer sum are one offset.
    assert lift(("add", "x0, x2, #1"), ("add", "x0, x0, x3"), ("add", "x0, x0, #7"),
                ("ldur", "x0, [x0, #-1]")) == ["return (x2 + x3).field_0x8;"]
    # A tagged base carries the bias, a frame register its own convention, and the
    # null register is an object.
    for rows, want in (
            ([("add", "x0, x2, #1"), ("ldur", "x0, [x0, #-1]")], "x2.field_0x1"),
            ([("add", "x0, x2, #1"), ("ldurb", "w0, [x0, #-1]")], "x2.field1_0x1"),
            ([("add", "x0, x2, #2"), ("ldur", "x0, [x0, #-1]")], "x2.field_0x2"),
            ([("add", "x0, x22, #1"), ("ldur", "x0, [x0, #-1]")], "NULL.field_0x1"),
            ([("add", "x0, x29, #1"), ("ldur", "x0, [x0, #-1]")], "FP.field_0x0"),
            ([("ldur", "x0, [x22, #-1]")], "NULL.tags"),
            ([("ldur", "x0, [x1, #-1]")], "x1.tags")):
        assert lift(*rows) == [f"return {want};"], rows
    # Arithmetic of any kind, and a 32-bit view of it.
    for rows, want in (
            ([("and", "x0, x1, #0xfffffffffffffff0")],
             "((x1 & 0xfffffffffffffff0) - 1).field_0x1"),
            ([("lsl", "x0, x1, #3")], "((x1 << 3) - 1).field_0x1"),
            ([("mul", "x0, x1, x2")], "(x1 * x2 - 1).field_0x1"),
            ([("neg", "x0, x1")], "(-x1 - 1).field_0x1"),
            ([("mov", "x0, #0x10")], "15.field_0x1"),
            ([("add", "w0, w1, #1")], "((x1 + 1).toUnsigned(32) - 1).field_0x1"),
            ([("add", "x0, x1, x5")], "(x1 + x5 - 1).field_0x1")):
        assert lift(*rows, ("ldur", "x0, [x0, #-1]")) == [f"return {want};"], rows
    # A tagged Smi's word is arithmetic. One a Smi check left boxed is the object, and
    # so is the choice of two object pointers, but not of a pointer and a sum.
    assert lift(("sbfiz", "x0, x1, #1, #0x1f"), ("ldur", "x0, [x0, #-1]")) == [
        "return ((x1.toSigned(31) << 1) - 1).field_0x1;"]
    assert lift(("cmp", "x3, x4"), ("csel", "x0, x1, x2, eq"),
                ("ldur", "x0, [x0, #-1]")) == ["return (x3 == x4 ? x1 : x2).tags;"]
    assert lift(("add", "x2, x2, #8"), ("cmp", "x3, x4"), ("csel", "x0, x1, x2, eq"),
                ("ldur", "x0, [x0, #-1]")) == [
        "return ((x3 == x4 ? x1 : x2 + 8) - 1).field_0x1;"]
    assert lift(("cmp", "x3, x4"), ("csinc", "x0, x1, x2, eq"),
                ("ldur", "x0, [x0, #-1]")) == [
        "return ((x3 == x4 ? x1 : x2 + 1) - 1).field_0x1;"]


def test_a_store_through_a_computed_address_still_names_the_header_read_before_it():
    """A store at offset 0 off a computed address may write the header a live value
    read, as the `.tags` it used to be spelled as did, so the read is still named first.
    The fix that was reverted lost the name: `ldur x3, [x1, #-1]; add x0, x1, #8; sub
    x0, x0, #8; stur x4, [x0, #-1]; mov x0, x3` returned `x1.tags` read AFTER the store
    (#329). A sum that comes back to its base is the base, here and in the read."""
    lift = _lift_329
    assert lift(("ldur", "x3, [x1, #-1]"), ("add", "x0, x1, #8"), ("sub", "x0, x0, #8"),
                ("stur", "x4, [x0, #-1]"), ("mov", "x0, x3")) == [
        "var t0 = x1.tags;", "x1.tags = x4;", "return t0;"]
    assert lift(("add", "x0, x1, #8"), ("sub", "x0, x0, #8"), ("ldur", "x3, [x0, #-1]"),
                ("stur", "x4, [x1, #-1]"), ("mov", "x0, x3")) == [
        "var t0 = x1.tags;", "x1.tags = x4;", "return t0;"]
    assert lift(("ldur", "x3, [x1, #-1]"), ("add", "x0, x1, x5"),
                ("stur", "x4, [x0, #-1]"), ("mov", "x0, x3")) == [
        "var t0 = x1.tags;", "(x1 + x5 - 1).field_0x1 = x4;", "return t0;"]
    # The other way round: the read is the computed one and the store the header's,
    # through its own base or any other, at either width. x5 may be 0.
    assert lift(("add", "x0, x1, x5"), ("ldur", "x3, [x0, #-1]"),
                ("stur", "x4, [x1, #-1]"), ("mov", "x0, x3")) == [
        "var t0 = (x1 + x5 - 1).field_0x1;", "x1.tags = x4;", "return t0;"]
    assert lift(("add", "x0, x1, x5"), ("ldur", "x3, [x0, #-1]"),
                ("stur", "x4, [x7, #-1]"), ("mov", "x0, x3")) == [
        "var t0 = (x1 + x5 - 1).field_0x1;", "x7.tags = x4;", "return t0;"]
    assert lift(("add", "x0, x1, x5"), ("ldurb", "w3, [x0, #-1]"),
                ("sturb", "w4, [x1, #-1]"), ("mov", "x0, x3")) == [
        "var t0 = (x1 + x5 - 1).field1_0x1;", "x1.field1_0x0 = x4;", "return t0;"]
    # No header store, no name.
    assert lift(("add", "x0, x1, x5"), ("ldur", "x3, [x0, #-1]"), ("mov", "x0, x3")) == [
        "return (x1 + x5 - 1).field_0x1;"]
    # And the field at the address it is now spelled as.
    assert lift(("ldur", "x3, [x1, #0]"), ("add", "x0, x1, #1"),
                ("stur", "x4, [x0, #-1]"), ("mov", "x0, x3")) == [
        "var t0 = x1.field_0x1;", "x1.field_0x1 = x4;", "return t0;"]


def test_a_store_names_a_live_read_made_at_a_computed_address():
    """A read at a computed address is spelled by its address and not by a field, so a
    store matching fields by spelling did not name it: `add x0, x1, x5; ldur x3, [x0,
    #-1]; stur x4, [x1, #7]; mov x0, x3` returned `(x1 + x5 - 1).field_0x1` read AFTER
    the store, which writes it when x5 is 8 (#341). Each such read is recorded and every
    heap store names it, and the mirror: a store at a computed address may write any
    field of any object, so it names every live read of the heap. The frame stays out,
    as two fields of the object model do, and so does an element at a data offset
    against a field below it (#375 for one that reaches it)."""
    lift = _lift_329
    comp = ("add", "x0, x1, x5")
    for read, store, decl, line in (
            # the issue, at each width, and its stores: a pair, an unrelated base,
            # an element
            (("ldur", "x3, [x0, #-1]"), ("stur", "x4, [x1, #7]"),
             "(x1 + x5 - 1).field_0x1", "x1.field_0x8 = x4;"),
            (("ldur", "w3, [x0, #-1]"), ("stur", "w4, [x1, #7]"),
             "(x1 + x5 - 1).field_0x1", "x1.field_0x8 = x4;"),
            (("ldurb", "w3, [x0, #-1]"), ("sturb", "w4, [x1, #7]"),
             "(x1 + x5 - 1).field1_0x1", "x1.field1_0x8 = x4;"),
            (("ldur", "x3, [x0, #7]"), ("stur", "x4, [x1, #0xf]"),
             "(x1 + x5).field_0x8", "x1.field_0x10 = x4;"),
            (("ldur", "x3, [x0, #-1]"), ("stp", "x4, x6, [x1, #7]"),
             "(x1 + x5 - 1).field_0x1", "x1.field_0x8 = x4;"),
            (("ldur", "x3, [x0, #-1]"), ("stur", "x4, [x2, #7]"),
             "(x1 + x5 - 1).field_0x1", "x2.field_0x8 = x4;"),
            (("ldur", "x3, [x0, #-1]"), ("str", "x4, [x2, x6, lsl #3]"),
             "(x1 + x5 - 1).field_0x1", "x2[x6] = x4;"),
            # the mirror: the store is the computed one, at offset 0 and past it, a
            # pair, a displacement below the base, an element
            (("ldur", "x3, [x1, #7]"), ("stur", "x4, [x0, #-1]"),
             "x1.field_0x8", "(x1 + x5 - 1).field_0x1 = x4;"),
            (("ldur", "w3, [x1, #0xf]"), ("stur", "w4, [x0, #7]"),
             "x1.field_0x10", "(x1 + x5).field_0x8 = x4;"),
            (("ldurb", "w3, [x2, #7]"), ("sturb", "w4, [x0, #-1]"),
             "x2.field1_0x8", "(x1 + x5 - 1).field1_0x1 = x4;"),
            (("ldur", "x3, [x2, #0xf]"), ("stp", "x4, x6, [x0, #-1]"),
             "x2.field_0x10", "(x1 + x5 - 1).field_0x1 = x4;"),
            (("ldur", "x3, [x2, #7]"), ("stur", "x4, [x1, #-0x10]"),
             "x2.field_0x8", "(x1 - 16).field_0x1 = x4;"),
            (("ldr", "x3, [x2, x6, lsl #3]"), ("stur", "x4, [x0, #-1]"),
             "x2[x6]", "(x1 + x5 - 1).field_0x1 = x4;")):
        got = lift(comp, read, store, ("mov", "x0, x3"))
        assert got[0] == f"var t0 = {decl};" and line in got and got[-1] == (
            "return t0;"), (read, store, got)
    # A frame slot is not the heap, two plain fields at different offsets are two
    # addresses, and a field below the data offset is no element: nothing is named
    # for any of them.
    assert lift(comp, ("ldur", "x3, [x0, #-1]"), ("stur", "x4, [x29, #-8]"),
                ("mov", "x0, x3")) == ["return (x1 + x5 - 1).field_0x1;"]
    assert lift(("sub", "x0, x29, #0x10"), ("ldur", "x3, [x0, #0xf]"),
                ("stur", "x4, [x1, #7]"), ("mov", "x0, x3")) == [
        "x1.field_0x8 = x4;", "return (FP - 16).field_0xf;"]
    assert lift(("add", "x0, x29, #8"), ("ldur", "x3, [x1, #0xf]"),
                ("stur", "x4, [x0, #-1]"), ("mov", "x0, x3")) == [
        "FP.field_0x7 = x4;", "return x1.field_0x10;"]
    elem = ("add", "x5, x2, x6, lsl #3")
    assert lift(elem, ("ldur", "x3, [x5, #0x17]"), ("stur", "x4, [x1, #7]"),
                ("mov", "x0, x3")) == ["x1.field_0x8 = x4;", "return x2[x6];"]
    assert lift(("ldur", "x3, [x1, #0xf]"), elem, ("stur", "x4, [x5, #0x17]"),
                ("mov", "x0, x3")) == ["x2[x6] = x4;", "return x1.field_0x10;"]
    assert lift(("ldur", "x3, [x1, #7]"), ("stur", "x4, [x2, #0xf]"),
                ("mov", "x0, x3")) == ["x2.field_0x10 = x4;", "return x1.field_0x8;"]


def test_an_element_store_names_an_element_read_through_another_base():
    """A store names the live values that read what it writes. A field is matched by its
    selector under any base, since two registers may hold one object, but an element was
    matched by its base's text: `add x2, x3, x4, lsl #3; ldur x0, [x2, #0x17]; add x5,
    x6, x7, lsl #3; stur x9, [x5, #0x17]` printed `x6[x7] = x9;` and then
    `return x3[x4];`, the element after the store, where the machine returns it as it was
    before (#343). The two are one element when x6 is x3 and x7 is x4. Now an element
    store names every element read, whatever its base and index. A field below the
    data offset against an element is two things in the object model, as before."""
    lift = _lift_329
    ret = ("mov", "x0, x8")
    for read, store, line in (
            ((("add", "x2, x3, x4, lsl #3"), ("ldur", "x8, [x2, #0x17]")),
             (("add", "x5, x6, x7, lsl #3"), ("stur", "x9, [x5, #0x17]")),
             "x6[x7] = x9;"),
            ((("ldr", "x8, [x3, x4, lsl #3]"),),
             (("str", "x9, [x6, x7, lsl #3]"),), "x6[x7] = x9;"),
            ((("ldr", "x8, [x3, x4, lsl #3]"),),
             (("add", "x5, x6, x7, lsl #3"), ("stur", "x9, [x5, #0x17]")),
             "x6[x7] = x9;"),
            ((("add", "x2, x3, x4, lsl #3"), ("ldur", "x8, [x2, #0x17]")),
             (("str", "x9, [x3, x7, lsl #3]"),), "x3[x7] = x9;")):
        got = lift(*read, *store, ret)
        assert got[0].startswith("var t0 = x3[x4]") and line in got and got[-1] == (
            "return t0;"), (read, store, got)
    # The same element through the same base was named before, and still is.
    assert lift(("ldr", "x8, [x2, x4, lsl #3]"), ("str", "x9, [x2, x4, lsl #3]"),
                ret) == ["var t0 = x2[x4];", "x2[x4] = x9;", "return t0;"]
    # A field below the data offset is not an element, either way round.
    assert lift(("ldur", "x8, [x1, #7]"), ("add", "x5, x6, x7, lsl #3"),
                ("stur", "x9, [x5, #0x17]"), ret) == ["x6[x7] = x9;",
                                                      "return x1.field_0x8;"]
    assert lift(("add", "x5, x2, x4, lsl #3"), ("ldur", "x8, [x5, #0x17]"),
                ("stur", "x9, [x1, #7]"), ret) == ["x1.field_0x8 = x9;",
                                                   "return x2[x4];"]


def test_a_pair_store_reads_its_registers_and_address_before_either_store():
    """An `stp` reads both registers, and its address, before it writes either word, and
    it prints as two stores. The second was built before the first was printed, so a
    value that read the first word printed as the read under the line that had just
    changed it: `ldur x1, [x13, #8]; stp x2, x1, [x13, #8]` printed `x13.field_0x9 =
    x2;` and then `x13.field_0x11 = x13.field_0x9;`, which stores x2 twice where the
    machine stores the old word (#372). The first store now names what the second
    reads of the word it writes: the register stored, live after the `stp` or not, and
    the base the second word is addressed off."""
    lift = _lift_329
    # A field, with and without write back, a w pair, and the same register twice.
    for load, pair, want in (
            (("ldur", "x1, [x13, #8]"), ("stp", "x2, x1, [x13, #8]"),
             ["var t0 = x13.field_0x9;", "x13.field_0x9 = x2;", "x13.field_0x11 = t0;",
              "return x0;"]),
            (("ldur", "x1, [x13, #0x10]"), ("stp", "x2, x1, [x13, #0x10]!"),
             ["var t0 = x13.field_0x11;", "x13.field_0x11 = x2;",
              "x13.field_0x19 = t0;", "x13 += 16;", "return x0;"]),
            (("ldr", "x1, [x13]"), ("stp", "x2, x1, [x13], #0x10"),
             ["var t0 = x13.field_0x1;", "x13.field_0x1 = x2;", "x13.field_0x9 = t0;",
              "x13 += 16;", "return x0;"]),
            (("ldr", "w1, [x13, #8]"), ("stp", "w2, w1, [x13, #8]"),
             ["var t0 = x13.field_0x9;", "x13.field_0x9 = x2;", "x13.field_0xd = t0;",
              "return x0;"]),
            (("ldr", "x1, [x13, #8]"), ("stp", "xzr, x1, [x13, #8]"),
             ["var t0 = x13.field_0x9;", "x13.field_0x9 = 0;", "x13.field_0x11 = t0;",
              "return x0;"])):
        assert lift(load, pair) == want, (load, pair)
    # A value computed from the read, and one that is live after the pair.
    assert lift(("ldr", "x1, [x13, #8]"), ("add", "x1, x1, #5"),
                ("stp", "x2, x1, [x13, #8]")) == [
        "var t0 = x13.field_0x9 + 5;", "x13.field_0x9 = x2;", "x13.field_0x11 = t0;",
        "return x0;"]
    assert lift(("ldr", "x1, [x13, #8]"), ("stp", "x2, x1, [x13, #8]"),
                ("mov", "x0, x1")) == [
        "var t0 = x13.field_0x9;", "x13.field_0x9 = x2;", "x13.field_0x11 = t0;",
        "return t0;"]
    # The two words swapped: only the one the first store writes needs a name.
    assert lift(("ldp", "x1, x2, [x13, #8]"), ("stp", "x2, x1, [x13, #8]")) == [
        "var t0 = x13.field_0x9;", "x13.field_0x9 = x13.field_0x11;",
        "x13.field_0x11 = t0;", "return x0;"]
    # An element and an address the lifter computed.
    assert lift(("add", "x16, x13, x8, lsl #3"), ("ldr", "x1, [x16]"),
                ("stp", "x2, x1, [x16]")) == [
        "var t0 = x13[x8];", "x13[x8] = x2;", "x13[x8 + 1] = t0;", "return x0;"]
    assert lift(("add", "x16, x13, x8"), ("ldur", "x1, [x16, #8]"),
                ("stp", "x2, x1, [x16, #8]")) == [
        "var t0 = (x13 + x8).field_0x9;", "(x13 + x8).field_0x9 = x2;",
        "(x13 + x8).field_0x11 = t0;", "return x0;"]
    # The address the second word is stored at reads the first: a base loaded from
    # the field, and an index read from it.
    assert lift(("ldr", "x9, [x13, #8]"), ("stp", "x2, x1, [x9, #8]")) == [
        "var t0 = x13.field_0x9;", "x13.field_0x9.field_0x9 = x2;",
        "t0.field_0x11 = x1;", "return x0;"]
    assert lift(("ldr", "x8, [x13, #8]"), ("and", "x8, x8, #7"),
                ("add", "x16, x13, x8, lsl #3"), ("stp", "x2, x1, [x16, #8]")) == [
        "var t0 = x13 + ((x13.field_0x9 & 7) << 3);",
        "(x13 + ((x13.field_0x9 & 7) << 3)).field_0x9 = x2;", "t0.field_0x11 = x1;",
        "return x0;"]


def test_a_pair_store_that_reads_neither_word_prints_as_it_did():
    """Guards for #372: the second store of a pair takes a name only for what the
    first store may write. A value that reads the SECOND word, or another field,
    prints in place; a frame pair is two slots, as before; and an `ldp` into its own
    base still reads both words off the base as it was (#293)."""
    lift = _lift_329
    assert lift(("ldr", "x1, [x13, #0x10]"), ("add", "x1, x1, #1"),
                ("stp", "x2, x1, [x13, #8]")) == [
        "x13.field_0x9 = x2;", "x13.field_0x11 += 1;", "return x0;"]
    assert lift(("ldr", "x2, [x13, #0x10]"), ("stp", "x2, x1, [x13, #8]")) == [
        "x13.field_0x9 = x13.field_0x11;", "x13.field_0x11 = x1;", "return x0;"]
    assert lift(("ldr", "x1, [x12, #0x18]"), ("stp", "x2, x1, [x13, #8]")) == [
        "x13.field_0x9 = x2;", "x13.field_0x11 = x12.field_0x19;", "return x0;"]
    assert lift(("sub", "x15, x15, #0x20"), ("str", "x3, [x15, #8]"),
                ("ldr", "x1, [x15, #8]"), ("stp", "x2, x1, [x15, #8]"),
                ("ldr", "x0, [x15, #0x10]"), ("add", "x15, x15, #0x20")) == [
        "return x3;"]
    assert lift(("ldp", "x13, x0, [x13, #8]")) == ["return x13.field_0x11;"]
    assert lift(("ldp", "x0, x13, [x13, #8]"), ("mov", "x1, x13")) == [
        "return x13.field_0x9;"]


def test_a_field_read_and_an_element_that_may_be_one_word_are_named_before_the_store():
    """The elements of an object are the words from its data offset up, and a read at
    a fixed offset that reaches that far is one of them: `ldur x4, [x13, #0x17]; add
    x16, x13, x8, lsl #3; stur x1, [x16, #0x17]; mov x0, x4` printed `x13[x8] = x1;`
    and then `return x13.field_0x18;`, the word after the store, where the machine
    returns it as it was before whenever x8 is 0 (#375). An element store now names
    each live field read with a byte at the data offset or past it, a field store
    names each live element read whose data offset its bytes end past, and both
    through any base, since two registers may hold one object."""
    lift = _lift_329
    elem, ret = ("add", "x16, x13, x8, lsl #3"), ("mov", "x0, x4")
    # The issue and its mirror, at the data offset and above it, through another base.
    for base in ("x13", "x12"):
        for off, sel in ((0x17, "0x18"), (0x27, "0x28")):
            assert lift(("ldur", f"x4, [{base}, #{off:#x}]"), elem,
                        ("stur", "x1, [x16, #0x17]"), ret) == [
                f"var t0 = {base}.field_{sel};", "x13[x8] = x1;", "return t0;"]
            assert lift(elem, ("ldur", "x4, [x16, #0x17]"),
                        ("stur", f"x1, [{base}, #{off:#x}]"), ret) == [
                "var t0 = x13[x8];", f"{base}.field_{sel} = x1;", "return t0;"]
    # The width decides where a read ends: eight bytes at 0xc reach 0x10 and four do
    # not, a byte inside the data is in it, and sixteen bytes from 0x8 reach it.
    low = ("add", "x16, x13, x8, lsl #2")
    assert lift(("ldur", "x4, [x13, #0xb]"), low, ("stur", "w1, [x16, #0xf]"), ret) == [
        "var t0 = x13.field_0xc;", "x13[x8] = x1;", "return t0;"]
    assert lift(("ldur", "w4, [x13, #0xb]"), low, ("stur", "w1, [x16, #0xf]"), ret) == [
        "x13[x8] = x1;", "return x13.field_0xc;"]
    assert lift(("ldurb", "w4, [x13, #0x1a]"), elem, ("stur", "x1, [x16, #0x17]"),
                ret) == ["var t0 = x13.field1_0x1b;", "x13[x8] = x1;", "return t0;"]
    # (after the `var` for the d0 the function hands back, the low half of a q0 that
    # holds a value nobody knows, #591)
    assert lift(("ldur", "q0, [x13, #7]"), low, ("stur", "w1, [x16, #0xf]"),
                ("stur", "q0, [x20, #7]"))[1:3] == [
        "var t0 = x13.field16_0x8;", "x13[x8] = x1;"]
    assert lift(elem, ("ldur", "x4, [x16, #0x17]"), ("sturb", "w1, [x13, #0x1a]"),
                ret) == ["var t0 = x13[x8];", "x13.field1_0x1b = x1;", "return t0;"]
    # A field that ends below the data offset is the header, either way round.
    assert lift(("ldur", "x4, [x13, #0xf]"), elem, ("stur", "x1, [x16, #0x17]"),
                ret) == ["x13[x8] = x1;", "return x13.field_0x10;"]
    assert lift(elem, ("ldur", "x4, [x16, #0x17]"), ("stur", "x1, [x13, #0xf]"),
                ret) == ["x13.field_0x10 = x1;", "return x13[x8];"]
    assert lift(("ldur", "x4, [x13, #-1]"), elem, ("stur", "x1, [x16, #0x17]"),
                ret) == ["x13[x8] = x1;", "return x13.tags;"]
    # An element with no data offset shown is the access at its address: it may be
    # any field, the header too, and any field store may write it.
    for off, sel in ((7, "field_0x8"), (0x17, "field_0x18"), (-1, "tags")):
        assert lift(("ldur", f"x4, [x12, #{off:#x}]"), ("str", "x1, [x13, x8, lsl #3]"),
                    ret) == [f"var t0 = x12.{sel};", "x13[x8] = x1;", "return t0;"]
        assert lift(("ldr", "x4, [x13, x8, lsl #3]"), ("stur", f"x1, [x12, #{off:#x}]"),
                    ret) == ["var t0 = x13[x8];", f"x12.{sel} = x1;", "return t0;"]
    assert lift(("ldr", "x4, [x13, #0x10]"), elem, ("str", "x1, [x16]"), ret) == [
        "var t0 = x13.field_0x11;", "x13[x8] = x1;", "return t0;"]
    assert lift(elem, ("ldr", "x4, [x16]"), ("str", "x1, [x13, #0x10]"), ret) == [
        "var t0 = x13[x8];", "x13.field_0x11 = x1;", "return t0;"]
    # The frame is not the heap, and neither is the thread.
    frame = ("sub", "x0, x29, #0x10")
    assert lift(frame, ("ldur", "x4, [x0, #0x1f]"), elem, ("stur", "x1, [x16, #0x17]"),
                ret) == ["x13[x8] = x1;", "return (FP - 16).field_0x1f;"]
    assert lift(frame, elem, ("ldur", "x4, [x16, #0x17]"), ("stur", "x1, [x0, #0x1f]"),
                ret) == ["(FP - 16).field_0x1f = x1;", "return x13[x8];"]
    assert lift(("ldr", "x4, [x26, #0x700]"), elem, ("stur", "x1, [x16, #0x17]"),
                ret) == ["x13[x8] = x1;", "return THR.field_0x700;"]
    assert lift(elem, ("ldur", "x4, [x16, #0x17]"), ("str", "x1, [x26, #0x700]"),
                ret) == ["THR.field_0x700 = x1;", "return x13[x8];"]


#: An inline allocation as `_addr_facts` proves one: the top loaded from the thread,
#: bumped, stored back and tagged, and the header store.
_FRESH_375 = (("ldr", "x0, [x26, #0x50]"), ("add", "x1, x0, #0x30"),
              ("str", "x1, [x26, #0x50]"), ("add", "x0, x0, #1"),
              ("stur", "x2, [x0, #-1]"))
_FRESH_375_LINES = ["var t0 = THR.field_0x50;", "THR.field_0x50 += 48;",
                    "(t0 + 1).tags = x2;"]


def test_an_element_read_after_an_allocation_is_named_by_a_store_into_it():
    """A store into an object the rows before it allocated names the element reads
    made since the allocation, as any field store does (#375): one through the new
    pointer, and one through a field the pointer was stored to, are words of the new
    object. `(t0 + 1).field_0x18 = x3;` was followed by `return (t0 + 1)[x8];`."""
    lift = _lift_329
    store, tail = ("stur", "x3, [x0, #0x17]"), (("mov", "x6, x0"), ("mov", "x0, x5"))
    assert lift(*_FRESH_375, ("add", "x16, x0, x8, lsl #3"), ("ldur", "x5, [x16, #0x17]"),
                store, *tail) == _FRESH_375_LINES + [
        "var t1 = (t0 + 1)[x8];", "(t0 + 1).field_0x18 = x3;", "return t1;"]
    assert lift(*_FRESH_375, ("stur", "x0, [x13, #7]"), ("ldur", "x9, [x13, #7]"),
                ("add", "x16, x9, x8, lsl #3"), ("ldur", "x5, [x16, #0x17]"), store,
                *tail) == _FRESH_375_LINES + [
        "x13.field_0x8 = t0 + 1;", "var t1 = x13.field_0x8[x8];",
        "(t0 + 1).field_0x18 = x3;", "return t1;"]
    # Of two allocations, a read between them is after the first and before the
    # second, and a store through any other base is no store into a new object.
    read = (("add", "x16, x13, x8, lsl #3"), ("ldur", "x5, [x16, #0x17]"))
    assert lift(*_FRESH_375, ("mov", "x10, x0"), *read, *_FRESH_375, store,
                ("stur", "x3, [x10, #0x17]"), tail[1]) == _FRESH_375_LINES + [
        "var t1 = THR.field_0x50;", "THR.field_0x50 += 48;", "(t1 + 1).tags = x2;",
        "(t1 + 1).field_0x18 = x3;", "var t2 = x13[x8];", "(t0 + 1).field_0x18 = x3;",
        "return t2;"]
    assert lift(*read, *_FRESH_375, ("stur", "x3, [x12, #0x17]"), *tail) == (
        _FRESH_375_LINES + ["var t1 = x13[x8];", "x12.field_0x18 = x3;", "return t1;"])


def test_an_element_read_before_an_allocation_is_not_named_by_a_store_into_it():
    """An element read before an object was allocated is a word of some other
    object, and no store into the new one writes it, as no raw store into one
    reaches a field read (#341). The element stores of #375 named them: in 12 of 40
    ranges sampled from the nine binaries the new name was a typed data element in
    front of the header store of an allocation, `var t1 = x13[x8]; (t0 + 1).tags =
    x2;`. A guard against that: main, with no such rule, prints these as they are
    here."""
    lift = _lift_329
    tail = (("mov", "x6, x0"), ("mov", "x0, x5"))
    for read in ((("ldr", "x5, [x13, x8, lsl #3]"),),
                 (("add", "x16, x13, x8, lsl #3"), ("ldur", "x5, [x16, #0x17]"))):
        assert lift(*read, *_FRESH_375, *tail) == _FRESH_375_LINES + ["return x13[x8];"]
        assert lift(*read, *_FRESH_375, ("stur", "x3, [x0, #0x17]"), *tail) == (
            _FRESH_375_LINES + ["(t0 + 1).field_0x18 = x3;", "return x13[x8];"])


def test_a_body_walked_again_tells_the_reads_before_an_allocation_from_those_after():
    """A body is walked more than once (#204), and a walk tells what it read before
    an allocation from what it read after by how many names it had made by then. The
    counts are that walk's: kept with what the walks share, an earlier walk's were
    searched along with this one's, and the read before the allocation was named with
    the one after, `var t4 = x13[t2]; var t5 = x12[t2];`. The loop is the `pinned`
    one of `_GOTO_SHAPES`, which takes two walks where the code past the goto reads
    the loop's count, as the last row here does (#504); only the read after is named,
    and main, with no such rule, names neither."""
    from jadart import expr
    loop = [r[1:] for r in _GOTO_SHAPES["pinned"][0][:13]]
    walks, init = [], expr.Lifter.__init__
    try:
        def counted(self, *a, **k):
            walks.append(1)
            init(self, *a, **k)
        expr.Lifter.__init__ = counted
        got = _lift_329(
            *loop, ("ldr", "x5, [x13, x8, lsl #3]"), *_FRESH_375,
            ("ldr", "x7, [x12, x8, lsl #3]"), ("stur", "x4, [x0, #0x17]"),
            ("mov", "x6, x0"), ("add", "x0, x5, x7"), ("add", "x0, x0, x3"))
    finally:
        expr.Lifter.__init__ = init
    assert len(walks) == 2, walks
    assert got[-6:] == [
        "var t3 = THR.field_0x50;", "THR.field_0x50 += 48;", "(t3 + 1).tags = x2;",
        "var t4 = x12[t2];", "(t3 + 1).field_0x18 = t1;",
        "return x13[t2] + t4 + t0;"], got


def test_an_element_index_is_taken_to_be_zero_or_more():
    """What #375 names rests on an ASSUMPTION the lifter does not prove: an element's
    index is never negative, so `B[I]` off data offset D is at D or above and the
    header under it is no element. The compiler checks an index against the length
    before it uses one, and nothing in the rows says it did. Where it did not, `asr
    x8, x7, #63` making the index 0 or -1, the store below writes `x13.field_0x10`
    when x7 is negative and the value returned is printed as read after it. This
    keeps what is printed, wrong as it is there, so a change to the rule shows. A
    guard: main prints the same."""
    lift = _lift_329
    sign, elem = ("asr", "x8, x7, #63"), ("add", "x16, x13, x8, lsl #3")
    assert lift(sign, ("ldur", "x4, [x13, #0xf]"), elem, ("stur", "x1, [x16, #0x17]"),
                ("mov", "x0, x4")) == ["x13[x7 >> 63] = x1;", "return x13.field_0x10;"]
    assert lift(sign, elem, ("ldur", "x5, [x16, #0x17]"), ("stur", "x1, [x13, #0xf]"),
                ("mov", "x0, x5")) == ["x13.field_0x10 = x1;", "return x13[x7 >> 63];"]


def test_saves_named_at_their_stores_cost_the_same_per_row():
    """A field read saved to a slot, a store to the field and the reload, k times:
    to one slot, or to a slot per trip with every reload at the end. Each save is
    named where it is stored, which takes a second walk (#481). The first version
    asked the liveness of the block from its end at every drop, kept every site a
    text was saved at, and asked every named slot at every store after it: 36 s at
    40,000 rows where main takes 1.2. Counted, not timed, as above: the Python calls
    per row at about 1,000 rows and at about 2,000. Then the larger took 1.07 and 1.30
    times the calls per row of the smaller, and here 1.00 and 0.99."""
    from jadart import expr
    calls = [0]

    def count(frame, event, arg):
        if event == "call":
            calls[0] += 1

    def shape(name, k):
        rows = []
        for i in range(k):
            at = 8 if name == "same" else 8 * (i + 1)
            rows += [("ldur", "x7, [x1, #7]"), ("stur", f"x7, [x29, #-{at}]"),
                     ("stur", "x0, [x1, #7]")]
            if name == "same":
                rows += [("ldur", "x2, [x29, #-8]"), ("stur", "x2, [x3, #0xf]")]
        if name == "many":
            for i in range(k):
                rows += [("ldur", f"x2, [x29, #-{8 * (i + 1)}]"),
                         ("stur", "x2, [x3, #0xf]")]
        return [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows + [("ret", "")])]

    def per_row(name, k):
        rows = shape(name, k)
        calls[0] = 0
        was = sys.getprofile()
        sys.setprofile(count)
        try:
            out = expr.lift_function(rows)
        finally:
            sys.setprofile(was)
        assert not any("FP" in ln for ln in out), out
        return calls[0] / len(rows)

    for name in ("same", "many"):
        small, large = per_row(name, 200), per_row(name, 400)
        assert large <= small * 1.1, (name, small, large)


#: `Assembler::TryAllocateObject` and `TryAllocateArray` (assembler_arm64.cc, 3.12.2),
#: and the register bump of the allocation stubs (stub_code_compiler_arm64.cc,
#: AllocateArray), each up to the header store.
_ALLOC_OBJECT = [("ldp", "x0, x1, [x26, #0x50]"), ("add", "x0, x0, #0x20"),
                 ("cmp", "x1, x0"), ("b.ls", "#0x24"), ("str", "x0, [x26, #0x50]"),
                 ("sub", "x0, x0, #0x1f"), ("mov", "x2, #0x3e19c"),
                 ("stur", "x2, [x0, #-1]"), ("ret", ""), ("bl", "#0x1000")]
_ALLOC_ARRAY = [("ldr", "x0, [x26, #0x50]"), ("adds", "x1, x0, #0x30"),
                ("b.hs", "#0x2c"), ("ldr", "x2, [x26, #0x58]"), ("cmp", "x1, x2"),
                ("b.hs", "#0x2c"), ("str", "x1, [x26, #0x50]"), ("add", "x0, x0, #1"),
                ("mov", "x2, #0x5e09c"), ("stur", "x2, [x0, #-1]"), ("ret", ""),
                ("bl", "#0x1000")]
_ALLOC_STUB = [("ldr", "x0, [x26, #0x50]"), ("adds", "x1, x0, x2"), ("b.hs", "#0x2c"),
               ("ldr", "x3, [x26, #0x58]"), ("cmp", "x1, x3"), ("b.hs", "#0x2c"),
               ("str", "x1, [x26, #0x50]"), ("add", "x0, x0, #1"),
               ("orr", "x2, x2, #0x5e09c"), ("stur", "x2, [x0, #-1]"), ("ret", ""),
               ("bl", "#0x1000")]


def test_an_inline_allocation_makes_an_object_pointer_and_nothing_else_does():
    """An inline allocation is arithmetic that makes an object pointer: top is loaded
    from a thread field, bumped, stored back to the same field and tagged, and the
    store after it is the new object's header. Spelling every offset 0 off a sum as an
    address store, as the fix that was reverted did, rewrote about 16,000 true header
    stores on the nine binaries, `(t1 + 1).tags = x2 | 0x5e09c;` among them (#329).
    The rows prove it (`_addr_facts`), on every way in and with no table of thread
    offsets, and each thing the proof needs is taken away in turn."""
    lift = _lift_329
    assert "(t0 - 31).tags = 0x3e19c;" in lift(*_ALLOC_OBJECT)
    assert "(t0 + 1).tags = 0x5e09c;" in lift(*_ALLOC_ARRAY)
    assert "(t0 + 1).tags = x2 | 0x5e09c;" in lift(*_ALLOC_STUB)
    load, bump, back, tag, store = (("ldr", "x0, [x26, #0x50]"),
                                    ("add", "x1, x0, #0x30"),
                                    ("str", "x1, [x26, #0x50]"), ("add", "x0, x0, #1"),
                                    ("stur", "x2, [x0, #-1]"))
    proven = ["var t0 = THR.field_0x50;", "THR.field_0x50 += 48;", "(t0 + 1).tags = x2;",
              "return t0 + 1;"]
    assert lift(load, bump, back, tag, store) == proven
    # The pointer is one in a copy and under a name; a field of it is a field.
    assert lift(load, bump, back, tag, ("mov", "x4, x0"), ("stur", "x2, [x4, #-1]"),
                ("mov", "x0, x4")) == proven
    assert lift(load, bump, back, tag, ("add", "x4, x0, #0x10"),
                ("stur", "x2, [x4, #-1]"))[2] == "t0.field_0x11 = x2;"
    for rows, want in (
            # stored back to another field of the thread, or not stored back
            ([load, bump, ("str", "x1, [x26, #0x60]"), tag, store],
             "THR.field_0x50.field_0x1 = x2;"),
            ([load, bump, tag, store], "THR.field_0x50.field_0x1 = x2;"),
            # stored back on one way in only
            ([load, bump, ("cbz", "x5, #0x10"), back, tag, store], "t1.field_0x1 = x2;"),
            # the bump is not one: nothing added, or the low half stored
            ([load, ("str", "x0, [x26, #0x50]"), tag, store], "t0.field_0x1 = x2;"),
            ([load, bump, ("str", "w1, [x26, #0x50]"), tag, store],
             "t0.field_0x1 = x2;"),
            # a call between the load and the store back may have moved top; x1 past
            # it is the second value the call hands back (#502)
            ([load, bump, ("bl", "#0x1000"), back, tag, store],
             "t1.$1.field_0x1 = x2_unknown;"),
            # the start was written before the tag, or tagged with something else
            ([load, bump, back, ("mov", "x0, x7"), tag, store], "x7.field_0x1 = x2;"),
            ([load, bump, back, ("add", "x0, x0, #2"), store], "t0.field_0x2 = x2;"),
            # not the thread
            ([("ldr", "x0, [x5, #0x50]"), bump, ("str", "x1, [x5, #0x50]"), tag, store],
             "t0.field_0x1 = x2;"),
            # the end taken back by the wrong size
            ([("ldr", "x0, [x26, #0x50]"), ("add", "x0, x0, #0x20"),
              ("str", "x0, [x26, #0x50]"), ("sub", "x0, x0, #0x1e"), store],
             "(t0 - 31).field_0x1 = x2;")):
        got = lift(*rows)
        assert want in got and not any(".tags" in ln for ln in got), (rows, got)


def test_the_address_facts_cost_the_same_per_instruction_at_any_length():
    """`_addr_facts` is made once for a body, however many rows ask and however many
    times the body is walked, and each block is taken again only while a register's
    fact is raised, at most twice. Counted, not timed: the facts met and the constants
    added per instruction, over runs of add and store pairs, of joins and of loops, in
    a row and nested, at 40 and at 160 of each (#329). A guard: main has no such
    analysis, and the fix that was reverted folded text at every store instead, which
    took add and store pairs 1.65 times as long as main."""
    from jadart import expr
    from jadart.expr import lift_function
    made, work = [0], [0]
    facts, meet, add = expr._addr_facts, expr._af_meet, expr._af_add

    def counted_facts(*args, **kw):
        made[0] += 1
        return facts(*args, **kw)

    def counted_meet(a, b):
        work[0] += 1 + len(a) + len(b)
        return meet(a, b)

    def counted_add(f, k):
        work[0] += 1
        return add(f, k)

    def shape(name, n):
        # Each has a read the walk holds only a name for, off a register one way in
        # adds to, so the facts are asked for and no nearest write answers it (#346).
        rows = [("cbz", "x5, #0x8"), ("add", "x7, x7, #8"),
                ("ldur", "x2, [x7, #-1]")] if name == "pairs" else []
        for i in range(n):
            at = len(rows) * 4
            if name == "pairs":
                rows += [("add", "x0, x0, #8"), ("stur", "x3, [x0, #-1]")]
            elif name == "joins":
                rows += [("cbz", "x5, #%#x" % (at + 8)), ("add", "x1, x1, #8"),
                         ("ldur", "x2, [x1, #-1]")]
            elif name == "loops":
                rows += [("stur", "w22, [x1, #-1]"), ("add", "x1, x1, #0x10"),
                         ("cmp", "x1, x3"), ("b.lo", "#%#x" % at)]
            elif name == "nested":
                rows += [("stur", f"w22, [x{1 + i % 6}, #-1]"),
                         ("add", f"x{1 + i % 6}, x{1 + i % 6}, #0x10")]
        if name == "nested":
            for i in range(n):
                rows += [("cmp", "x1, x9"), ("b.lo", "#%#x" % ((n - 1 - i) * 8))]
        return rows + [("ret", "")]

    def per_instruction(name, n):
        rows = shape(name, n)
        made[0] = work[0] = 0
        lift_function([(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)])
        assert made[0] == 1, (name, n, made[0])
        return work[0] / len(rows)

    expr._addr_facts, expr._af_meet = counted_facts, counted_meet
    expr._af_add = counted_add
    try:
        for name in ("pairs", "joins", "loops", "nested"):
            small, large = per_instruction(name, 40), per_instruction(name, 160)
            assert large <= small * 1.25 + 1, (name, small, large)
    finally:
        expr._addr_facts, expr._af_meet, expr._af_add = facts, meet, add


def test_a_class_id_read_off_a_loaded_register_asks_for_no_address_facts():
    """Nearly every body reads a class id, `ldur x3, [x2, #-1]`, and each one asked
    `_addr_facts` for the whole body to learn that x2 was loaded a row or two up, which
    was 2.9% of the time tier 3 takes on the clean fixture. The rows before the read
    say so (`Lifter._row_plain`), and the analysis is made for none of the twenty
    ordinary bodies here, where it was made for eight of them, and no line they print
    differs from asking it at every row (#346)."""
    from jadart import expr
    made, facts = [0], expr._addr_facts

    def counted(*args, **kw):
        made[0] += 1
        return facts(*args, **kw)

    bodies = [_ordinary_346(i) for i in range(20)]
    expr._addr_facts = counted
    try:
        out = [expr.lift_function(b) for b in bodies]
        assert made[0] == 0, made[0]
        assert "  if (((t0.field_0x8.tags >> 12) & 0xfffff) == 0x40) {" in out[0]
        assert "  t2.field_0x30 = (t3.tags >> 12) & 0xfffff;" in out[3]
        plain = expr.Lifter._row_plain
        expr.Lifter._row_plain = lambda self, a: False
        try:
            assert [expr.lift_function(b) for b in bodies] == out
        finally:
            expr.Lifter._row_plain = plain
        assert made[0] == 8, made[0]
    finally:
        expr._addr_facts = facts


def test_a_store_finds_the_spellings_it_covers_as_its_pattern_did():
    """`_pin_mem` compiled `(?:a|b)(?![0-9a-fA-F])` of the spellings a store covers at
    every store, to ask each live value whether it reads one, and compiling them was
    4% of the time tier 3 takes on the clean fixture. `_spelled` looks for the same
    texts as text, and for the reads a body made at computed addresses and its
    element reads, whose pattern asked for a whole name. A guard that it finds
    exactly what each pattern does: every text of up to four pieces against every one
    and two spellings, the pieces chosen so one spelling sits inside another, ends at
    a hex digit, follows what a name is made of or is empty (#346)."""
    import itertools
    from jadart.expr import _spelled
    pieces = ("x1", ".field_0x8", ".field_0x80", "0", "g", "[", "_", "$", "@",
              "\u00e9", "\u00b2", "")
    texts = sorted({"".join(t) for k in range(5)
                    for t in itertools.product(pieces[:11], repeat=k)})
    spellings = [(a,) for a in pieces] + list(itertools.permutations(
        ("x1.field_0x8", ".field_0x8", "x1", "x1[", "0", ""), 2))
    for whole in (False, True):
        found = 0
        for spelling in spellings:
            pat = re.compile((r"(?<![\w$@])" if whole else "") + "(?:"
                             + "|".join(map(re.escape, spelling))
                             + r")(?![0-9a-fA-F])")
            for text in texts:
                want = pat.search(text) is not None
                assert _spelled(spelling, text, whole) is want, (spelling, text, whole)
                found += want
        assert 0 < found < len(spellings) * len(texts)
    assert _spelled(("t3[x4]",), "t3[x4] + 1", True)
    assert not _spelled(("t3[x4]",), "at3[x4] + 1", True)
    assert _spelled(("x1.field_0x8",), "x1.field_0x8 + x1.field_0x80")
    assert not _spelled(("x1.field_0x8",), "x1.field_0x80 + x1.field_0x8a")


def test_a_register_a_row_writes_keeps_no_dispatch_fact():
    """What the pass knows of a register ends where a row writes it. It ended only at
    the first register a row names, so the second register of an `ldp`, a base a load
    moves and whatever a call may write kept theirs: `mov x17, #5; ldp x3, x17, [x9];
    add x30, x0, x17` printed `sel_0x5`, and a call through the pool after a table
    call printed the table call's selector a second time (#376)."""
    declined = ["var t0 = dispatch(...);   // virtual dispatch", "return t0;"]
    for mid in ([("mov", "x17, #5"), ("ldp", "x3, x17, [x9]"), ("add", "x30, x0, x17")],
                [("mov", "x17, #5"), ("ldp", "x3, x17, [x9]"), ("sub", "x30, x0, x17")],
                [("mov", "x17, #5"), ("ldpsw", "x3, x17, [x9]"), ("add", "x30, x0, x17")],
                [("ldp", "x3, x0, [x9]"), ("add", "x30, x0, #5")],
                [("ldp", "x3, x0, [x9]"), ("mov", "x30, x0")]):
        assert _lift_rows(_dispatch_rows(*mid)) == declined, mid
    # A base that moves prints as the store or the load that moved it, then the call.
    for moved in (("ldr", "x3, [x17], #8"), ("ldr", "x3, [x17, #8]!"),
                  ("str", "x3, [x17, #8]!"), ("stp", "x3, x4, [x17], #0x10")):
        for add in (("add", "x30, x0, x17"), ("sub", "x30, x0, x17")):
            got = _lift_rows(_dispatch_rows(("mov", "x17, #5"), moved, add))
            assert "= dispatch(...);" in got[-2], (moved, add, got)
            assert not any("sel_" in ln for ln in got), (moved, add, got)
    # A call writes the registers a class id and a number are kept in.
    for mid in ([("bl", "#0x4000"), ("sub", "x30, x0, #5")],
                [("mov", "x17, #5"), ("bl", "#0x4000"), ("add", "x30, x0, x17")],
                [("mov", "x17, #5"), ("blr", "x9"), ("add", "x30, x0, x17")]):
        got = _lift_rows(_dispatch_rows(*mid))
        assert "= dispatch(...);" in got[-2], (mid, got)
        assert not any("sel_" in ln for ln in got), (mid, got)
    # The target a table call loaded is not the target of the next call.
    again = _dispatch_rows(("sub", "x30, x0, #5"))[:-1] + [
        ("add", "x16, x27, #0xf, lsl #12"), ("ldp", "x5, x30, [x16, #0x8d8]"),
        ("blr", "x30"), ("ret", "")]
    assert _lift_rows(again) == ["x2.sel_m0x5(...);", "return pool_0xf8e0(...);"]
    twice = _dispatch_rows(("sub", "x30, x0, #5"))[:-1] + [("blr", "x30"), ("ret", "")]
    got = _lift_rows(twice)
    assert [ln for ln in got if "sel_" in ln] == ["x2.sel_m0x5(...);"], got


def test_every_dispatch_offset_on_the_clean_build_is_the_one_in_the_word():
    """Each dispatch site whose row is made by an add or a subtract of an immediate, read
    again off the instruction word: twelve bits, the shift bit, the sign. 312 of the
    clean build's are shifted and each printed the unshifted number (#376); the body of
    `_syncAll` holds one. 609 more are read off a class id moved before the add (#404),
    69 of them shifted."""
    _needs_capstone()
    import struct
    import jadart
    from jadart.disasm import disassemble_range, load_instructions
    from jadart.expr import detect_dispatch
    image, _fr, _ = load_instructions(CLEAN)
    seen = shifted = 0
    wrong = []
    for cr in image.all_ranges:
        dis = disassemble_range(image, cr)
        for addr, (_recv, off) in detect_dispatch(dis).items():
            (w,) = struct.unpack_from("<I", image.text, addr - 8)
            if off is None or w & 0xBF80001F != 0x9100001E:
                continue                 # not `add x30, xN, #imm` or `sub x30, xN, #imm`
            seen += 1
            shifted += w >> 22 & 1
            imm = (w >> 10 & 0xfff) << (12 if w >> 22 & 1 else 0)
            if off != (-imm if w >> 30 & 1 else imm):
                wrong.append((hex(addr), off))
    assert not wrong, (len(wrong), wrong[:5])
    assert (seen, shifted) == (2294, 381), (seen, shifted)
    body = [ln for f in jadart.decompile(CLEAN, "_syncAll") for ln in f["body"]]
    assert any(".sel_m0x1000(" in ln for ln in body), body
    assert not any(".sel_m0x1(" in ln for ln in body), body


def test_a_signed_load_into_a_w_register_is_extended_to_32_bits():
    """`ldursh w0, [x13, #7]` sign-extends two bytes to 32 bits and clears the top half
    of x0. Tier 3 printed `x13.field2_0x8 << 48 >> 48`, the extension to 64 bits, which
    is negative where the register holds a positive value (#374). The same load into an
    x register is extended to 64, as it was. A frame slot and an element read the same
    way, and a 32-bit consumer reads the value before the truncation."""
    ret = lambda rows: _lift_rows(list(rows) + [("ret", "")])[-1]
    assert ret([("ldursh", "w0, [x13, #7]")]) == (
        "return (x13.field2_0x8 << 48 >> 48).toUnsigned(32);")
    assert ret([("ldursb", "w0, [x13, #7]")]) == (
        "return (x13.field1_0x8 << 56 >> 56).toUnsigned(32);")
    assert ret([("ldrsb", "w0, [x13, #8]")]) == (
        "return (x13.field1_0x9 << 56 >> 56).toUnsigned(32);")
    assert ret([("ldursh", "x0, [x13, #7]")]) == "return x13.field2_0x8 << 48 >> 48;"
    assert ret([("ldursw", "x0, [x13, #7]")]) == "return x13.field_0x8 << 32 >> 32;"
    slot = [("sturh", "w5, [x29, #-8]"), ("ldursh", "w0, [x29, #-8]")]
    assert ret(slot) == "return (x5 << 48 >> 48).toUnsigned(32);"
    assert ret([("ldrsh", "w0, [x9, x7, lsl #1]")]) == (
        "return (x9[x7] << 48 >> 48).toUnsigned(32);")
    # What the w register holds, read by a 64-bit add, a 32-bit one and a compare.
    load = [("ldursh", "w1, [x13, #7]")]
    assert ret(load + [("add", "x0, x1, x5")]) == (
        "return (x13.field2_0x8 << 48 >> 48).toUnsigned(32) + x5;")
    assert ret(load + [("add", "w0, w1, w5")]) == (
        "return ((x13.field2_0x8 << 48 >> 48) + x5).toUnsigned(32);")
    assert ret(load + [("cmp", "w1, #0"), ("cset", "x0, lt")]) == (
        "return (x13.field2_0x8 << 48 >> 48) < 0 ? 1 : 0;")
    # The value printed is the one the register holds. `<< 48 >> 48` on Dart's 64-bit
    # ints is `.toSigned(16)`, which `_dart_int` has and a wrapping shift it has not.
    text = ret([("ldursh", "w0, [x13, #7]")])[len("return "):-1]
    text = text.replace("x13.field2_0x8 << 48 >> 48", "f.toSigned(16)")
    for half in (0, 1, 0x7fff, 0x8000, 0xffff, 0x1234, 0xfedc):
        assert _dart_int(text, {"f": half}) == _sx(half, 16) & 0xffffffff, (text, half)


def test_a_signed_load_of_an_element_into_an_x_register_is_extended():
    """`ldrsw x0, [x9, x7]` copies the top bit of the word it reads up to 64 bits. Tier 3
    printed `x9[x7]`, the element as read, which is 0x91780000 where the register holds
    0xffffffff91780000: 12 of 40 entry states disagreed with the CPU (#403). At a
    register offset, shifted or extended, off an element address an `add` made, and
    each word of an `ldpsw`, the element now reads extended as a field does. Into a w
    register it stops at 32 bits (#374), and an unsigned load reads it as it is."""
    ret = lambda rows: _lift_rows(list(rows) + [("ret", "")])[-1]
    for ld, at in (("x0, [x9, x7]", "x7 / 4"), ("x0, [x9, x7, lsl #2]", "x7"),
                   ("x0, [x9, w7, sxtw #2]", "x7.toSigned(32)")):
        assert ret([("ldrsw", ld)]) == f"return x9[{at}] << 32 >> 32;", ld
    assert ret([("ldrsh", "x0, [x9, x7, lsl #1]")]) == "return x9[x7] << 48 >> 48;"
    assert ret([("ldrsb", "x0, [x9, x7]")]) == "return x9[x7] << 56 >> 56;"
    elem = [("add", "x11, x9, x7, lsl #2")]
    assert ret(elem + [("ldrsw", "x0, [x11]")]) == "return x9[x7] << 32 >> 32;"
    assert ret(elem + [("ldpsw", "x0, x1, [x11]"), ("add", "x0, x0, x1")]) == (
        "return (x9[x7] << 32 >> 32) + (x9[x7 + 1] << 32 >> 32);")
    # An `sxtw` of what is already extended is the identity, off a field as off an
    # element, and one narrower than the load still extends.
    for ld in ("x3, [x9, x7, lsl #2]", "x3, [x9, #8]"):
        got = ret([("ldrsw", ld), ("sxtw", "x0, w3")])
        assert got.count("<< 32 >> 32") == 1, (ld, got)
    assert ret([("ldrsw", "x3, [x9, x7, lsl #2]"), ("sxth", "x0, w3")]) == (
        "return x9[x7] << 32 >> 32 << 48 >> 48;")
    # As they were: into a w register, and the loads that do not extend.
    assert ret([("ldrsb", "w0, [x9, x7]")]) == (
        "return (x9[x7] << 56 >> 56).toUnsigned(32);")
    assert ret(elem + [("ldp", "w0, w1, [x11]"), ("add", "x0, x0, x1")]) == (
        "return x9[x7] + x9[x7 + 1];")
    for mn, ld in (("ldr", "w0, [x9, x7, lsl #2]"), ("ldrb", "w0, [x9, x7]"),
                   ("ldr", "x0, [x9, x7, lsl #3]")):
        assert ret([(mn, ld)]) == "return x9[x7];", ld
    # The printed value is the one the register holds: `<< 32 >> 32` on Dart's 64-bit
    # ints is `.toSigned(32)`.
    text = ret([("ldrsw", "x0, [x9, x7, lsl #2]")])[len("return "):-1]
    text = text.replace("x9[x7] << 32 >> 32", "e.toSigned(32)")
    for word in (0, 1, 0x7fffffff, 0x80000000, 0x91780000, 0xffffffff):
        assert _dart_int(text, {"e": word}) == _sx(word, 32) & (1 << 64) - 1, (text, word)


def test_a_store_names_a_live_read_it_writes_part_of_from_another_offset():
    """`ldur x1, [x13, #7]; stur w2, [x13, #11]; mov x0, x1` printed `x13.field_0xc =
    x2;` and then `return x13.field_0x8;`: the read took eight bytes at offset 8, the
    store wrote four of them at 0xc, and only a read at the store's own offset was
    named before it (#385). A store now names each live field read that has a byte
    of what it writes, whatever the two offsets and widths, through any base, and a
    read with no byte of it stays inline."""
    lift = _lift_329
    assert lift(("ldur", "x1, [x13, #7]"), ("stur", "w2, [x13, #11]"),
                ("mov", "x0, x1")) == ["var t0 = x13.field_0x8;", "x13.field_0xc = x2;",
                                       "return t0;"]
    load = {1: ("ldurb", "w1"), 2: ("ldurh", "w1"), 4: ("ldur", "w1"), 8: ("ldur", "x1")}
    store = {1: ("sturb", "w2"), 2: ("sturh", "w2"), 4: ("stur", "w2"),
             8: ("stur", "x2")}
    seen = set()
    for rw, (ld, r) in load.items():
        for sw, (st, v) in store.items():
            for so in range(0x10 - 8, 0x10 + 9):
                for base in ("x13", "x12"):
                    got = lift((ld, f"{r}, [x13, #0xf]"),
                               (st, f"{v}, [{base}, #{so - 1}]"), ("mov", "x0, x1"))
                    shared = so < 0x10 + rw and 0x10 < so + sw
                    assert (got[0].startswith("var t0 = x13.field") and len(got) == 3
                            and got[2] == "return t0;") if shared else (
                        len(got) == 2 and got[1].startswith("return x13.field")), (
                        rw, sw, so, base, got)
                    seen.add(shared)
    assert seen == {True, False}
    # A chain, a value computed from the read, and the word under a pair's second.
    assert lift(("ldur", "x9, [x13, #7]"), ("ldur", "x1, [x9, #0xf]"),
                ("ldur", "x10, [x12, #7]"), ("sturb", "w2, [x10, #0x16]"),
                ("mov", "x0, x1")) == ["var t0 = x13.field_0x8.field_0x10;",
                                       "x12.field_0x8.field1_0x17 = x2;", "return t0;"]
    assert lift(("ldur", "x1, [x13, #0xf]"), ("add", "x3, x1, x5"),
                ("stur", "w2, [x13, #0x13]"), ("mov", "x0, x3"))[0] == (
        "var t0 = x13.field_0x10 + x5;")
    assert lift(("ldur", "x1, [x13, #0x1c]"), ("stp", "x2, x5, [x13, #0x10]"),
                ("mov", "x0, x1")) == ["x13.field_0x11 = x2;", "var t0 = x13.field_0x1d;",
                                       "x13.field_0x19 = x5;", "return t0;"]
    # Sixteen bytes written over a word in their top half, and read under a byte.
    assert lift(("ldur", "w1, [x13, #0x13]"), ("stur", "q0, [x13, #7]"),
                ("mov", "x0, x1"))[0] == "var t0 = x13.field_0x14;"
    assert lift(("ldur", "q1, [x13, #7]"), ("sturb", "w2, [x13, #0x16]"),
                ("stur", "q1, [x12, #7]"))[0] == "var t0 = x13.field16_0x8;"
    # The thread is no object: its own fields by their offsets, and no object's.
    assert lift(("ldr", "x1, [x26, #0x40]"), ("str", "w2, [x26, #0x44]"),
                ("mov", "x0, x1")) == ["var t0 = THR.field_0x40;",
                                       "THR.field_0x44 = x2;", "return t0;"]
    assert lift(("ldur", "x1, [x13, #0x3f]"), ("str", "w2, [x26, #0x44]"),
                ("mov", "x0, x1")) == ["THR.field_0x44 = x2;", "return x13.field_0x40;"]
    # Nor is the pool, the frame, or an untagged role's own address, DISPATCH or HEAP,
    # in a register of its own or copied: a store into one names what was read off
    # it and no object's field.
    read = ("ldur", "x1, [x13, #0xf]")
    for into in ([("stur", "w2, [x21, #0x13]")], [("stur", "w2, [x28, #0x13]")],
                 [("stur", "w2, [x27, #0x13]")],
                 [("mov", "x9, x21"), ("stur", "w2, [x9, #0x13]")],
                 [("mov", "x9, x29"), ("stur", "w2, [x9, #0x13]")],
                 [("sub", "x9, x29, #0x40"), ("stur", "w2, [x9, #0x13]")]):
        got = lift(read, *into, ("mov", "x0, x1"))
        assert len(got) == 2 and got[1] == "return x13.field_0x10;", (into, got)
    assert lift(("ldur", "x1, [x21, #0x10]"), ("stur", "w2, [x21, #0x14]"),
                ("mov", "x0, x1")) == ["var t0 = DISPATCH.field_0x10;",
                                       "DISPATCH.field_0x14 = x2;", "return t0;"]
    # A pointer READ OUT of one of them is to whatever object that is, and a store
    # through it names the read, as does one through an address made from a role.
    for ptr, tgt in ((("ldr", "x9, [x21, #0x20]"), "DISPATCH.field_0x20"),
                     (("ldr", "x9, [x28, #0x20]"), "HEAP.field_0x20"),
                     (("ldr", "x9, [x26, #0x20]"), "THR.field_0x20"),
                     (("ldr", "x9, [x27, #0x20]"), "pool_0x20"),
                     (("add", "x9, x21, #8"), "(DISPATCH + 8)")):
        assert lift(ptr, read, ("stur", "w2, [x9, #0x13]"), ("mov", "x0, x1")) == [
            "var t0 = x13.field_0x10;", tgt + ".field_0x14 = x2;", "return t0;"], ptr
    assert lift(("ldr", "x9, [x29, #0x20]"), read, ("stur", "w2, [x9, #0x13]"),
                ("mov", "x0, x1")) == ["var t0 = FP.field_0x20;",
                                       "var t1 = x13.field_0x10;",
                                       "t0.field_0x14 = x2;", "return t1;"]
    # A recovered name is the word at its offset: eight bytes where the body read
    # eight there, and four where it read four.
    from jadart.expr import lift_function

    def named(*rows):
        ann = [(i * 4, mn, op, "") for i, (mn, op) in enumerate([*rows, ("ret", "")])]
        return [ln.strip() for ln in lift_function(ann, receiver={"x1": "this"},
                                                   fields={8: "balance"})]
    assert named(("ldur", "x3, [x1, #7]"), ("stur", "w2, [x4, #11]"),
                 ("mov", "x0, x3")) == ["var t0 = this.balance;", "x4.field_0xc = x2;",
                                        "return t0;"]
    assert named(("ldur", "w3, [x1, #7]"), ("stur", "w2, [x4, #11]"),
                 ("mov", "x0, x3")) == ["x4.field_0xc = x2;", "return this.balance;"]


def test_a_comparison_still_to_be_read_is_named_before_a_store_that_may_write_it():
    """`ldur x4, [x13, #0x17]; add x16, x13, x8, lsl #3; cmp x4, x2; stur x1, [x16,
    #0x17]; cset x0, eq` printed `x13[x8] = x1;` and then `return x13.field_0x18 == x2
    ? 1 : 0;`: x4 is dead after the `cmp`, so the store named nothing, and the
    comparison was printed under it from the text of its operand, which reads the word
    the store wrote where x8 is 0 (#386). The operands of a comparison something still
    reads are asked what a live register is asked, by every store."""
    lift = _lift_329
    ld, el = ("ldur", "x4, [x13, #0x17]"), ("add", "x16, x13, x8, lsl #3")
    assert lift(ld, el, ("cmp", "x4, x2"), ("stur", "x1, [x16, #0x17]"),
                ("cset", "x0, eq")) == ["var t0 = x13.field_0x18;", "x13[x8] = x1;",
                                        "return t0 == x2 ? 1 : 0;"]
    # Each instruction that leaves a comparison, each kind of store, each reader.
    sets = {"cmp x4, x2": "t0 {} x2", "cmp x2, x4": "x2 {} t0",
            "cmn x4, x2": "(t0 + x2) {} 0", "tst x4, #0xff": "(t0 & 0xff) {} 0",
            "subs x3, x4, x2": "t0 {} x2", "adds x3, x4, x2": "(t0 + x2) {} 0",
            "ands x3, x4, x2": "(t0 & x2) {} 0"}
    stores = {"stur x1, [x13, #0x17]": "x13.field_0x18 = x1;",
              "stur x1, [x12, #0x17]": "x12.field_0x18 = x1;",
              "sturb w1, [x12, #0x1a]": "x12.field1_0x1b = x1;",
              "stur w1, [x12, #0x1b]": "x12.field_0x1c = x1;",
              "stlr x1, [x20]": "stlr x1, [x20]"}
    reads = {"cset x0, eq": "return {} ? 1 : 0;",
             "csel x0, x7, x5, eq": "return {} ? x7 : x5;",
             "csinc x0, x7, x5, eq": "return {} ? x7 : x5 + 1;"}
    for flags, cond in sets.items():
        for store, line in stores.items():
            for read, ret in reads.items():
                got = lift(ld, *(tuple(x.split(" ", 1)) for x in (flags, store, read)))
                assert got == ["var t0 = x13.field_0x18;", line,
                               ret.format(cond.format("=="))], (flags, store, got)
    # Two operands that read memory are two names, in the order of the registers.
    assert lift(ld, ("ldur", "x6, [x13, #0x1f]"), ("cmp", "x6, x4"), el,
                ("stur", "x1, [x16, #0x17]"), ("cset", "x0, lt")) == [
        "var t0 = x13.field_0x18;", "var t1 = x13.field_0x20;", "x13[x8] = x1;",
        "return t1 < t0 ? 1 : 0;"]
    # A register that is live as well has the one name, and a 32-bit view keeps it.
    assert lift(ld, ("cmp", "x4, x2"), ("stur", "x1, [x12, #0x17]"), ("cset", "x3, eq"),
                ("add", "x0, x3, x4")) == [
        "var t0 = x13.field_0x18;", "x12.field_0x18 = x1;",
        "return (t0 == x2 ? 1 : 0) + t0;"]
    # Read in the block the comparison is handed to, with the store on either side
    # of the edge.
    assert _lift_rows([ld, ("cmp", "x4, x2"), ("stur", "x1, [x12, #0x17]"),
                       ("b", "#0x10"), ("cset", "x0, eq"), ("ret", "")]) == [
        "var t0 = x13.field_0x18;", "x12.field_0x18 = x1;", "return t0 == x2 ? 1 : 0;"]
    assert _lift_rows([ld, ("cmp", "x4, x2"), ("b.lt", "#0x14"), ("mov", "x0, #9"),
                       ("ret", ""), ("stur", "x1, [x12, #0x17]"), ("cset", "x0, eq"),
                       ("ret", "")]) == [
        "if (x13.field_0x18 >= x2) {", "return 9;", "} else {",
        "var t0 = x13.field_0x18;", "x12.field_0x18 = x1;", "return t0 == x2 ? 1 : 0;",
        "}"]
    # Nothing is named where nothing reads the comparison after the store, where the
    # flags are set again before they are read, or where the store has no byte of
    # what was compared.
    assert lift(ld, ("cmp", "x4, x2"), ("stur", "x1, [x12, #0x17]"),
                ("mov", "x0, x5")) == ["x12.field_0x18 = x1;", "return x5;"]
    assert lift(ld, ("cmp", "x4, x2"), ("stur", "x1, [x12, #0x17]"), ("cmp", "x5, x6"),
                ("cset", "x0, eq")) == ["x12.field_0x18 = x1;",
                                        "return x5 == x6 ? 1 : 0;"]
    assert lift(ld, ("cmp", "x4, x2"), ("stur", "x1, [x12, #0x27]"),
                ("cset", "x0, eq")) == ["x12.field_0x28 = x1;",
                                        "return x13.field_0x18 == x2 ? 1 : 0;"]
    assert lift(ld, ("cmp", "x4, x2"), ("stur", "w1, [x12, #0x1f]"),
                ("cset", "x0, eq")) == ["x12.field_0x20 = x1;",
                                        "return x13.field_0x18 == x2 ? 1 : 0;"]


def test_an_element_off_a_computed_base_is_the_access_at_a_computed_address():
    """`ldur x4, [x13, #7]; sub x9, x13, #0x20; add x16, x9, x8, lsl #3; stur x1, [x16,
    #0x17]; mov x0, x4` printed `(x13 - 32)[x8] = x1;` and then `return
    x13.field_0x8;`: the store is to `x13.field_0x8` where x8 is 2, and it was taken
    for an element of an object at `x13 - 32`, whose elements start at its data
    offset and so reach no field below it (#387). An element off a base the rows
    computed keeps its spelling and is the access at a computed address (#341): a
    store names every live read of the heap, and a read is named before any store to
    the heap. A base that is an object pointer is as it was."""
    lift = _lift_329
    ld, el = ("ldur", "x4, [x13, #7]"), ("add", "x16, x9, x8, lsl #3")
    st, ret = ("stur", "x1, [x16, #0x17]"), ("mov", "x0, x4")
    assert lift(ld, ("sub", "x9, x13, #0x20"), el, st, ret) == [
        "var t0 = x13.field_0x8;", "(x13 - 32)[x8] = x1;", "return t0;"]
    # A constant added, two taken off, a copy, an unshifted index, and the header of
    # an object read through another register.
    for made, text in (((("add", "x9, x13, #8"),), "(x13 + 8)[x8]"),
                       ((("sub", "x9, x13, #0x10"), ("sub", "x9, x9, #0x10")),
                        "(x13 - 16 - 16)[x8]"),
                       ((("sub", "x10, x13, #0x20"), ("mov", "x9, x10")),
                        "(x13 - 32)[x8]")):
        assert lift(ld, *made, el, st, ret) == [
            "var t0 = x13.field_0x8;", text + " = x1;", "return t0;"], made
    assert lift(ld, ("sub", "x9, x13, #0x20"), ("add", "x16, x9, x8"), st, ret) == [
        "var t0 = x13.field_0x8;", "(x13 - 32)[x8 / 8] = x1;", "return t0;"]
    assert lift(("ldur", "x4, [x12, #-1]"), ("sub", "x9, x13, #0x20"), el, st, ret) == [
        "var t0 = x12.tags;", "(x13 - 32)[x8] = x1;", "return t0;"]
    # Computed on one way in only: the walk has lost the value, and the rows say.
    assert lift(ld, ("mov", "x9, x13"), ("cbz", "x5, #0x10"), ("sub", "x9, x9, #0x20"),
                el, st, ret) == [
        "var t0 = x13;", "if (x5 != 0) {", "t0 = x13 - 32;", "}",
        "var t1 = x13.field_0x8;", "t0[x8] = x1;", "return t1;"]
    # Read through such a base, the element is named before a store to any field,
    # and not before a store into the thread.
    rd = (("sub", "x9, x13, #0x20"), el, ("ldur", "x4, [x16, #0x17]"))
    assert lift(*rd, ("stur", "x1, [x13, #7]"), ret) == [
        "var t0 = (x13 - 32)[x8];", "x13.field_0x8 = x1;", "return t0;"]
    assert lift(*rd, ("stur", "x1, [x26, #0x40]"), ret) == [
        "THR.field_0x40 = x1;", "return (x13 - 32)[x8];"]
    # An object pointer: the register itself, a copy, and a constant added and taken
    # off again. The element is at the data offset or past it, and the field below
    # stays inline, both ways round.
    for made in ((("mov", "x9, x13"),), (("add", "x9, x13, #8"), ("sub", "x9, x9, #8"))):
        assert lift(ld, *made, el, st, ret) == [
            "x13[x8] = x1;", "return x13.field_0x8;"], made
        assert lift(*made, el, ("ldur", "x4, [x16, #0x17]"), ("stur", "x1, [x13, #7]"),
                    ret) == ["x13.field_0x8 = x1;", "return x13[x8];"], made
    # ...and a base loaded from a field is one without the rows being asked.
    from jadart import expr
    made, facts = [0], expr._addr_facts

    def counted(*args, **kw):
        made[0] += 1
        return facts(*args, **kw)

    expr._addr_facts = counted
    try:
        assert lift(ld, ("ldur", "x9, [x13, #0xf]"), el, st, ret) == [
            "x13.field_0x10[x8] = x1;", "return x13.field_0x8;"]
        assert made[0] == 0, made[0]
    finally:
        expr._addr_facts = facts


def test_an_element_whose_index_is_built_from_an_object_is_at_a_computed_address():
    """`ldur x2, [x13, #7]; sub x9, x13, #0x20; add x16, x8, x9; stur x1, [x16,
    #0x17]; mov x0, x2` printed `x8[x13 - 32] = x1;` and then `return
    x13.field_0x8;`. An add with no shift has no base and no index, and where x8 is 16
    the store writes the word just read (#435). An index that is a register and a
    constant, or a register a live value reads a field of, may be the object: the
    spelling stays, and the access is at a computed address, as an element off a
    computed base is (#387). A plain index is as it was."""
    lift = _lift_329
    ld, ret = ("ldur", "x2, [x13, #7]"), ("mov", "x0, x2")
    st = ("stur", "x1, [x16, #0x17]")
    # The index is in bytes and the store moves eight, so it prints in eighths.
    for el, text in ((("add", "x16, x8, x9"), "x8[(x13 - 32) / 8]"),
                     (("add", "x16, x8, w9, sxtw"), "x8[(x13 - 32).toSigned(32) / 8]"),
                     (("add", "x16, x8, w9, uxtw"),
                      "x8[(x13 - 32).toUnsigned(32) / 8]")):
        assert lift(ld, ("sub", "x9, x13, #0x20"), el, st, ret) == [
            "var t0 = x13.field_0x8;", text + " = x1;", "return t0;"], el
    # A read of such an element is named before a store to the object's field.
    assert lift(("sub", "x9, x13, #0x20"), ("add", "x16, x8, x9"),
                ("ldur", "x2, [x16, #0x17]"), ("stur", "x1, [x13, #7]"), ret) == [
        "var t0 = x8[(x13 - 32) / 8];", "x13.field_0x8 = x1;", "return t0;"]
    # The object itself as the index, where a live value reads a field of it.
    assert lift(ld, ("add", "x16, x8, x13"), st, ret) == [
        "var t0 = x13.field_0x8;", "x8[x13 / 8] = x1;", "return t0;"]
    # A plain index, and a register no live value reads through, are as they were.
    assert lift(ld, ("add", "x16, x8, x9"), st, ret) == [
        "x8[x9 / 8] = x1;", "return x13.field_0x8;"]
    assert lift(("ldur", "x2, [x12, #7]"), ("add", "x16, x8, x13"), st, ret) == [
        "x8[x13 / 8] = x1;", "return x12.field_0x8;"]
    # A shifted index is an index: the base is the first register.
    assert lift(ld, ("add", "x16, x8, x13, lsl #3"), st, ret) == [
        "x8[x13] = x1;", "return x13.field_0x8;"]


def test_an_element_at_a_constant_index_below_zero_is_at_a_computed_address():
    """`ldur x2, [x13, #7]; mov x9, #-0x10; add x16, x13, x9; stur x1, [x16, #0x17];
    mov x0, x2` printed `x13[-16] = x1;` and then `return x13.field_0x8;`: the store
    writes x13 + 7, the word just read (#436). An element is taken to have an index of
    zero or more, and here the lifter can see it is not. The access keeps its spelling
    and is at a computed address, so a store names the live read of the word first and
    a load is named before a store to the heap. The sum itself is as it was."""
    lift = _lift_329
    ld, ret = ("ldur", "x2, [x13, #7]"), ("mov", "x0, x2")
    st = ("stur", "x1, [x16, #0x17]")
    for made, at in (((("mov", "x9, #-0x10"), ("add", "x16, x13, x9")), "x13[-2]"),
                     ((("mov", "x9, #-0x10"), ("add", "x16, x9, x13")), "x13[-2]"),
                     ((("mov", "w9, #-0x10"), ("add", "x16, x13, w9, sxtw")), "x13[-2]"),
                     ((("mov", "x9, #-0x2"), ("add", "x16, x13, x9, lsl #3")), "x13[-2]"),
                     ((("mov", "w9, #-0x2"), ("add", "x16, x13, w9, sxtw #3")),
                      "x13[-2]")):
        assert lift(ld, *made, st, ret) == [
            "var t0 = x13.field_0x8;", f"{at} = x1;", "return t0;"], made
    # A load through it, before a store to the word it read.
    assert lift(("mov", "x9, #-0x10"), ("add", "x16, x13, x9"),
                ("ldur", "x2, [x16, #0x17]"), ("stur", "x1, [x13, #7]"), ret) == [
        "var t0 = x13[-2];", "x13.field_0x8 = x1;", "return t0;"]
    # Zero or more is an element as it was, and so is a 32-bit word zero-extended.
    assert lift(ld, ("mov", "x9, #0x10"), ("add", "x16, x13, x9"), st, ret) == [
        "x13[2] = x1;", "return x13.field_0x8;"]
    assert lift(ld, ("mov", "w9, #-0x10"), ("add", "x16, x13, w9, uxtw"), st, ret) == [
        "x13[0x1ffffffe] = x1;", "return x13.field_0x8;"]


def test_lift_json_fields_are_kept_when_the_body_is_printed_flat():
    """A body too deep to structure is printed as its rows (#405). Its calls are still
    read, off the rows: a `bl` by its note and a `blr` by its register, so the fields
    are never missing and never empty only because the lifter gave up."""
    from jadart.disasm import body_reads
    from jadart.expr import lift_function
    n = 500
    end = 8 * n
    rows = []
    for i in range(n):
        rows += [(8 * i, "cmp", f"x{i % 7}, #{i}", ""),
                 (8 * i + 4, "b.eq", f"#{end + 16}", "")]
    rows += [(end, "bl", "#0x9000", "-> Foo"), (end + 4, "blr", "x5", ""),
             (end + 8, "bl", "#0x9000", "-> Foo"), (end + 12, "ret", "", ""),
             (end + 16, "ret", "", "")]
    body = _at_default_limit(lambda: lift_function(rows))
    assert body[0].strip().startswith("// "), body[:2]
    got = body_reads(body, None, frozenset())
    assert got == {"calls": [{"name": "Foo", "kind": "direct", "count": 2},
                             {"name": "x5", "kind": "indirect"}],
                   "strings": []}, got


def test_a_write_barrier_is_cut_only_where_its_rows_are_the_barrier():
    """`tst x16, x28, lsr #32` and a conditional branch were taken for a write
    barrier, and up to two stores, any `bl` and a load off SP after them were
    blanked with them: a call to a function, a store to an object and a load into a
    register were printed nowhere, and where the branch went somewhere else, nor was
    what stood there (#509). The rows are read one by one: `b.eq` to the row after a
    `bl` to a write barrier stub, and around that `bl` the push and the pop of LR and
    no other. Anything else is code."""
    test = "if ((x16 & (HEAP >>> 32)) != 0) {"
    got = _lift_485("mov x12, #7\n" + _BARRIER_509 % "bl CALL\n" + _STORE_509)
    assert "var t1 = foo(...);" in got[got.index(test):], got
    assert _KEPT_509[0] not in got, got
    got = _lift_485(_BARRIER_509 % "stur x1, [x20, #0x17]\nbl WB\n"
                    + "ldur x0, [x20, #0x17]\nret\n")
    assert got == [test, "x20.field_0x18 = x1;", "}", "return x20.field_0x18;"], got
    got = _lift_485("mov x5, #7\n" + _BARRIER_509 % "bl WB\nldr x5, [x15, #8]\n"
                    + "stur x5, [x20, #0x17]\nret\n")
    assert "var t0 = SP.field_0x8;" in got and "x20.field_0x18 = t1;" in got, got
    # A spill of another register than LR, popped into a third.
    spill = _SPILL_509.replace("str x30", "str x12").replace("ldr x30", "ldr x20")
    got = _lift_485("mov x12, #7\n" + _BARRIER_509 % spill + _STORE_509)
    assert "var t0 = SP.field_0x0;" in got and "t1.field_0x18 = 7;" in got, got
    # LR stored to an object where its push is, and x1 loaded where its pop is.
    for old, new in (("str x30, [x15, #-8]!", "str x30, [x20, #8]"),
                     ("ldr x30, [x15], #8", "ldr x1, [x15], #8")):
        got = _cut_509(_BARRIER_509 % _SPILL_509.replace(old, new) + _STORE_509)
        assert "tst" not in got, (old, got)
    assert "tst" in _cut_509(_BARRIER_509 % _SPILL_509 + _STORE_509)
    # The branch the other way round, and a jump to the stub where the call is.
    got = _lift_485("mov x17, #7\ntst x16, x28, lsr #32\nb.ne LA\nbl WB\nLA:\n"
                    "stur x17, [x20, #0x17]\nret\n")
    assert "if ((x16 & (HEAP >>> 32)) == 0) {" in got, got
    got = _lift_485("mov x12, #7\n" + _BARRIER_509 % "b WB\n" + _STORE_509)
    assert "return WriteBarrierWrappers(...);" in got, got
    # A branch past more than the call: the rows it skips and the call there print.
    got = _lift_485("mov x12, #7\ntst x16, x28, lsr #32\nb.eq LF\nbl WB\nLA:\n"
                    + _STORE_509 + "LF:\nbl CALL\nb LA\n")
    # (the barrier's way prints nothing, the stub giving back what it was handed, so
    # the test is of the other way)
    other = "if ((x16 & (HEAP >>> 32)) == 0) {"
    assert other in got and any(ln.endswith("= foo(...);") for ln in got), got


def test_guard_the_write_barriers_compiled_code_has_are_still_cut():
    """A guard (#509). A barrier by either stub's name, and with LR pushed and popped
    around the call as a function with no frame has it, prints nothing."""
    for rows in ("bl WB\n", "bl AWB\n", _SPILL_509, _SPILL_509.replace("WB", "AWB")):
        got = _lift_485("mov x12, #7\n" + _BARRIER_509 % rows + _STORE_509)
        assert got == _KEPT_509, (rows, got)


def test_a_mint_allocated_in_line_is_cut_only_with_the_rows_it_has():
    """The Mint a box allocates in line has a slow path of its own, which pushes the
    registers that are live, calls the stub, moves the Mint over, pops them in turn
    and goes back to the store of the value. With a function called there, a row
    more, a pop into another register or out of turn, the value not among what is
    pushed or the Mint among it, more rows of pushes than compiled code has, or
    another register stored into the Mint or widened for it, the rows are not the
    box and print (#509)."""
    test = "if (x2 != ((x2.toSigned(31) << 1) >> 1)) {"
    for old, new in (("bl MINT1", "bl CALL"),
                     ("mov x1, x0\n", "mov x1, x0\nmov x7, #1\n"),
                     ("ldp x4, x2", "ldp x2, x4"), ("x4, x2", "x4, x6"),
                     ("x4, x2", "x1, x2"), ("mov x1, x0", "mov x1, x4"),
                     ("ldr x5, [x15], #8\nldp x4, x2, [x15], #0x10\n",
                      "ldp x4, x2, [x15], #0x10\nldr x5, [x15], #8\n"),
                     ("ldr x5, [x15], #8\n", "")):
        got = _lift_485(_INLINE_509 % ("", _SAVES_509.replace(old, new)))
        assert test in got, (old, got)
    # Eight rows of pushes are the box and nine are not: no slow path is read further.
    assert _lift_485(_INLINE_509 % ("", _saves_509(7))) == ["return x2;"]
    assert test in _lift_485(_INLINE_509 % ("", _saves_509(8)))
    got = _lift_485(_INLINE_509 % ("", _SAVE_509.replace("bl MINT1", "bl CALL")))
    assert any(ln.endswith("= foo(...);") for ln in got) and test in got, got
    for old, new in (("stur x2, [x1, #7]", "stur x4, [x1, #7]"),
                     ("ldp x1, x3, [x26", "ldp x5, x3, [x26"), ("b LK", "b LE"),
                     ("str x2, [x15, #-8]!", "str x2, [x20, #8]")):
        got = _lift_485((_INLINE_509 % ("", _SAVE_509)).replace(old, new))
        assert test in got, (old, got)
    wide = (_INLINE_509 % ("", _SAVE_509)).replace("LK:\nstur x2,",
                                                   "LK:\nsxtw x3, w4\nstur x3,")
    assert test in _lift_485(wide)
    # The Mint allocated in x5 where the tag is in x1, and moved to x1 on the slow
    # path alone: past the box x1 is the tag on one path and the Mint on the other.
    src = _INLINE_509 % ("", _SAVE_509)
    a, b = src.index("ldp x1"), src.index("LE:")
    assert test in _lift_485(src[:a] + re.sub(r"\bx1\b", "x5", src[a:b]) + src[b:])
    # The slow path is the row its branch names: with the rows from it on four bytes
    # further, no row stands there, and the box is not cut.
    from jadart.expr import strip_boilerplate
    rows = _slots_509(_noted_509(_rows_485(src), 0x1000))
    at = [r[1] for r in rows].index("ret") + 1
    gap = _slots_509(rows[:at] + [(r[0] + 4,) + r[1:] for r in rows[at:]])
    assert strip_boilerplate(rows)[2][1] == "b"
    assert strip_boilerplate(gap)[2][1] == "b.eq"


def _mint_at_509(top="0x60", header=(0xd19c, 0x3)):
    """The Mint allocated in line of `_INLINE_509`, with `top` the Thread slot it
    bumps and `header` the halves of the header word it stores."""
    src = _INLINE_509 % ("", _SAVE_509)
    src = src.replace("#0x60]", f"#{top}]").replace("#0xd19c", f"#{header[0]:#x}")
    return src.replace("#0x3, lsl", f"#{header[1]:#x}, lsl")


def test_a_mint_allocated_in_line_is_cut_only_at_the_top_and_header_of_its_release():
    """The Mint allocated in line was cut for a bump of any Thread slot and any
    header word, so an object of any class taken out of any slot was a Mint the
    strip blanked. It is cut only where the slot is the top of new space the
    snapshot's release has (`vmstubs.THREAD_SLOTS`) and, where the release's profile
    says how a header holds its class, the class is Mint's. Where the release is not
    known the box prints (#509)."""
    test = "if (x2 != ((x2.toSigned(31) << 1) >> 1)) {"
    assert _lift_485(_mint_at_509()) == ["return x2;"]
    for src, dart in ((_mint_at_509("0x68"), "3.12.2"),
                      (_mint_at_509("0x50"), "3.12.2"),
                      (_mint_at_509(header=(0xd19c, 0x4)), "3.12.2"),
                      (_mint_at_509(header=(0xd19c, 0x0)), "3.12.2"),
                      (_mint_at_509(), None), (_mint_at_509(), "1.0.0"),
                      (_mint_at_509(), "3.3.4"),
                      (_mint_at_509("0x50", (0xd15c, 0x3)), "3.5.4")):
        got = _lift_485(src, dart=dart)
        assert test in got and "THR.field_" in "".join(got), (dart, src, got)
    # Before 3.4 the header packs the class another way and is not read.
    assert _lift_485(_mint_at_509("0x50", (0x1, 0x0)), dart="3.3.4") == ["return x2;"]


def test_a_mint_allocated_in_line_is_cut_at_each_release_the_binaries_have():
    """The top slot and header word of the 112 Mints allocated in line in the nine
    binaries, by release, are each cut (#509)."""
    for dart, top, header in (("3.13.0", "0x60", (0xd19c, 0x3)),
                              ("3.12.2", "0x60", (0xd19c, 0x3)),
                              ("3.11.5", "0x60", (0xd15c, 0x3)),
                              ("3.6.2", "0x50", (0xd15c, 0x3)),
                              ("3.5.4", "0x50", (0xc15c, 0x3)),
                              ("3.3.4", "0x50", (0xc148, 0x3)),
                              ("2.19.6", "0x60", (0xc108, 0x3))):
        got = _lift_485(_mint_at_509(top, header), dart=dart)
        assert got == ["return x2;"], (dart, got)


def test_a_build_that_discards_code_objects_names_both_values_too():
    """An obfuscated build keeps no Code object for an ordinary function, so nothing
    owns its range: 6,421 of the 8,188 on the obfuscated fixture. Only a Dart
    function's Code is discarded (Precompiler::DiscardCodeObjects), so such a range is
    a function's, and a call to it that hands back two values names both. Asked for a
    Function as owner, no call on that build handed back two (#502)."""
    _needs_capstone()
    from jadart.disasm import function_name_by_pc, load_instructions
    from jadart.expr import make_return_resolver
    image, fr, _hdr = load_instructions(OBF)
    at = image.anchor_va
    res = make_return_resolver(image, fr)
    distribute, make_pair, layout = 0x5f8f0, 0xa2258, 0x5f230
    owner = {cr.pc_offset: cr.owner_ref for cr in image.all_ranges}
    assert owner[distribute] == -1 and owner[make_pair] == -1
    assert res.pair(distribute) and res.pair(make_pair)
    names = function_name_by_pc(image, fr)
    stub = next(pc for pc, n in names.items()
                if n and "StackOverflowSharedWithoutFPURegs" in n)
    assert owner[stub] >= 0 and not res.may_pair(stub) and not res.pair(stub)
    # 185 more keep their Code and lost the Function that owned it, which leaves a
    # Smi of the Function class id as the owner. Those are functions as well: the
    # 141 of them with a `ret` may hand back two.
    dropped = [pc for pc, ref in owner.items() if fr.smi_values.get(ref) == 7]
    assert len(dropped) == 185 and sum(map(res.may_pair, dropped)) == 141
    body = jadart.decompile(OBF, hex(layout + at))[0]["body"]
    assert not _unset_502(body) and any(".$2" in ln for ln in body), body
    assert jadart.decompile(OBF, hex(make_pair + at))[0]["body"] == [
        "return (a0 << 1, a1);"]


def test_a_load_whose_offset_spells_x27_is_not_read_as_a_pool_load():
    """xeonjia's `ldr x4, [x26, #0x270]` reads a Thread slot, and its row was noted
    `= ""`, the string at pool offset 0x270, which tier 3 then printed for x4. A load
    was taken for one off PP when the text `x27` was anywhere in its operands, and
    `#0x270` holds it, as do `#0x278` and `#0x27f8`, and so does a load that writes
    x27. The offset was then read off whatever base the load had, and a far load
    through a register `add xD, x27, #hi` set, `[xD, #0x270]`, was read as 0x270 and
    not as hi + 0x270. A load is one off PP when its base register is x27."""
    from jadart.expr import lift_function
    for rows, field in (([("ldr", "x4, [x26, #0x270]"), ("mov", "x0, x4")], 0x270),
                        ([("ldur", "x0, [x26, #0x278]")], 0x278),
                        ([("ldr", "w0, [x26, #0x270]")], 0x270),
                        ([("ldr", "x27, [x26, #0x60]"), ("mov", "x0, x27")], 0x60)):
        ann = _annotate_pp(rows + [("ret", "")])
        assert not any(n for *_, n in ann), (rows, ann)
        assert [ln.strip() for ln in lift_function(ann, _POOL_PP)] == [
            f"return THR.field_{field:#x};"], rows
    ann = _annotate_pp([("ldr", "x0, [x1, #0x27f8]"), ("ret", "")])
    assert not ann[0][3], ann
    # a far load names the slot its two halves add up to
    ann = _annotate_pp([("add", "x1, x27, #8, lsl #12"), ("ldr", "x0, [x1, #0x270]"),
                        ("ret", "")])
    assert ann[1][3] == '  ; = "farhi"', ann
    assert [ln.strip() for ln in lift_function(ann, _POOL_PP)] == ['return "farhi";']


def test_guard_a_store_past_many_saves_names_each_save_that_reads_what_it_writes():
    """Past `_PIN_FEW` slots a store asks only those `_Slots.heads` files under one of
    its spellings (#497), and each save a store may change must still be among them:
    the field itself, under another base that may be the same object, a longer name
    the may-alias rule finds the store's name inside, the header word, an element a
    field store's bytes reach, a read at a computed address, a slot of the pool, a
    sixteen-byte store over the next field, and the saves kept across an `if` and its
    join. Each is named where it is saved and the reload prints the name, as with a
    few slots (#497)."""
    named = {"x1.field_0x10": ("ldur x7, [x1, #0xf]", "stur x6, [x1, #0xf]", {}),
             "x2.field_0x10": ("ldur x7, [x2, #0xf]", "stur x6, [x1, #0xf]", {}),
             "this.balanceOwed": ("ldur x7, [x1, #0x17]", "stur x6, [x1, #0xf]",
                                  {"receiver": {"x1": "this"},
                                   "fields": {0x10: "balance", 0x18: "balanceOwed"}}),
             "x2.tags": ("ldur w7, [x2, #-1]", "stur x6, [x3, #-1]", {}),
             "x1[x8]": ("add x9, x1, x8, lsl #3; ldur x7, [x9, #0x17]",
                        "stur x6, [x3, #7]; stur x6, [x3, #0x17]", {}),
             "(x1 + x8).field_0x8": ("add x9, x1, x8; ldur x7, [x9, #7]",
                                     "stur x6, [x3, #0x1f]; stur x6, [x3, #0x2f]", {}),
             "x1.field_0x18": ("ldur x7, [x1, #0x17]", "stp x6, x6, [x1, #0xf]", {})}
    for after in ("add x9, x3, x8; stur x6, [x9, #7]",
                  "stur x6, [x3, #0x1f]; add x9, x3, x8; stur x6, [x9, #7]",
                  "add x10, x3, x11, lsl #3; stur x6, [x10, #0x17]"):
        named[after + " "] = ("ldur x7, [x1, #0x17]", after, {})
    for after in ("cbz x0, J; stur x6, [x3, #0x1f]; J:; stur x6, [x1, #0xf]",
                  "cbz x0, J; stur x6, [x1, #0xf]; J:; stur x6, [x3, #0x1f]"):
        named[after] = ("ldur x7, [x1, #0xf]", after, {})
    for want, (save, after, kw) in named.items():
        body = _frame_497([save] * 3, after, **kw)
        text = want if want in body[0] else (
            "x1.field_0x18" if want.endswith(" ") else "x1.field_0x10")
        assert body[:3] == [f"var t{i} = {text};" for i in range(3)], (want, body)
        assert body[-4:] == [f"x4.field_0x108 = t{i};" for i in range(3)] + [
            "return x0;"], (want, body)
    body = _frame_497(["ldr x7, [x27, #0x20]"] * 3, "str x6, [x27, #0x20]")
    assert body[0] == "pool_0x20 = x6;" and "pool_0x20" not in "".join(body[1:]), body


def test_a_header_store_prints_no_smi_note():
    """`x5.tags = 0x3e19c;` printed `// 127182 if Smi` after it. `.tags` is the
    header word, off an object pointer only (#329): a class id and a size tag, never
    a Smi. Off a pointer no allocation here made the store keeps its line, without
    the note, and the barrier after it prints as it did (#360)."""
    body = _lift_485("""
        mov x4, #0xe19c
        movk x4, #3, lsl #16
        stur x4, [x5, #-1]
        dmb ishst
        stur x4, [x5, #7]
        ret
    """)
    assert body[:3] == ["x5.tags = 0x3e19c;", "dmb ishst",
                        "x5.field_0x8 = 0x3e19c;   // 127182 if Smi"], body


def test_guard_two_reserves_of_two_sizes_give_a_new_object_pointer():
    """A guard, which passes on main: `_addr_facts` carries the bytes a bump reserved
    with each offset into them, for the header's size tag (#360). Two ways in that
    reserved two amounts still agree on the offset, so the pointer made after the
    join is a new object's: its header reads as `.tags`, not as the word at a
    computed address."""
    body = _lift_485("""
        ldr x2, [x26, #0x60]
        cbz x1, BIG
        add x3, x2, #0x10
        str x3, [x26, #0x60]
        b JOIN
        BIG:
        add x3, x2, #0x20
        str x3, [x26, #0x60]
        JOIN:
        add x0, x2, #1
        ldur x5, [x0, #-1]
        ldur x6, [x0, #7]
        stur x4, [x0, #7]
        stur x5, [x7, #7]
        stur x6, [x7, #15]
        ret
    """)
    assert body[-5:] == ["var t3 = (t2 + 1).field_0x8;", "(t2 + 1).field_0x8 = x4;",
                         "x7.field_0x8 = (t2 + 1).tags;", "x7.field_0x10 = t3;",
                         "return t2 + 1;"], body


#: A static field's value, the word of the field table at THR + 0x78 on 3.12.2, and the
#: sentinel, the Thread slot at 0x90 of the block of objects 0x88 to 0x200 (#415).
_STATIC_415 = "ldr x0, [x26, #0x78]\nldr x0, [x0, #0x980]\n"


def test_static_field_against_sentinel_reads_whole():
    """`_getLocaleClosure` tests a late static against the sentinel the thread keeps:
    two references in one compressed heap, whose identity test the low halves are.
    It printed both sides with `.toUnsigned(32)` (#415)."""
    _needs_capstone()
    got = _lift_415(_cmp_415(_STATIC_415, _SENTINEL_415))
    assert "if (THR.field_0x78.field_0x981 == THR.field_0x90) {" in got, got


def test_static_field_value_reads_whole():
    """A word of the field table is a static field's value, an object, against a
    register too; a word read the same way off another Thread slot is not (#415)."""
    _needs_capstone()
    got = _lift_415(_cmp_415(_STATIC_415, "mov x16, x2\n"))
    assert "if (THR.field_0x78.field_0x981 == x2) {" in got, got
    got = _lift_415(_cmp_415("ldr x0, [x26, #0x70]\nldr x0, [x0, #0x980]\n",
                             "mov x16, x2\n"))
    assert ("if (THR.field_0x70.field_0x981.toUnsigned(32) == x2.toUnsigned(32)) {"
            in got), got


def _dispatch_words_353(variant):
    """An arm64 dispatch-table call whose selector offset `variant` puts on the class
    id, as words: ldur x1, [x0, #-1]; ubfx x1, x1, #12, #20; <variant>;
    ldr x30, [x21, x30, lsl #3]; blr x30."""
    ldur = 0xF8400000 | 0x1FF << 12 | 0 << 5 | 1
    ubfx = 0xD3400000 | 12 << 16 | 31 << 10 | 1 << 5 | 1
    ldr = 0xF8600000 | 30 << 16 | 0x7800 | 21 << 5 | 30
    blr = 0xD63F03C0
    return [ldur, ubfx, *variant, ldr, blr]


def test_the_word_reading_of_a_dispatch_offset_holds_every_offset_decoded():
    """_settle_dispatch leaves a range undecoded when none of the numbers its words spell
    is an offset that can reach the queried name (#353), so a number missed there would
    hide a virtual caller. Each way detect_dispatch takes an offset is crafted here: an
    add or sub immediate, shifted or not, and a register added or subtracted whose value
    a movz, a movn or an orr of a logical immediate set, at both widths. The offset the
    decoded rows give must be one _dispatch_values reads off the words."""
    _needs_capstone()
    from jadart.callgraph import _dispatch_values
    from jadart.disasm import A64Words, _decoder
    from jadart.expr import detect_dispatch
    add_r = 0x8B000000 | 17 << 16 | 1 << 5 | 30            # add x30, x1, x17
    sub_r = 0xCB000000 | 17 << 16 | 1 << 5 | 30            # sub x30, x1, x17
    imm = lambda base, sh, v: base | sh << 22 | v << 10 | 1 << 5 | 30     # noqa: E731
    variants = {
        "add #imm": [imm(0x91000000, 0, 0x123)],
        "sub #imm": [imm(0xD1000000, 0, 0x7)],
        "add #imm, lsl #12": [imm(0x91000000, 1, 0x2)],
        "sub #imm, lsl #12": [imm(0xD1000000, 1, 0x1)],
        "movz x": [0xD2800000 | 1 << 21 | 0x3 << 5 | 17, add_r],
        "movz w": [0x52800000 | 0x4D2 << 5 | 17, sub_r],
        "movn x": [0x92800000 | 0x5 << 5 | 17, add_r],
        "movn w": [0x12800000 | 0x5 << 5 | 17, sub_r],
        "orr x": [0xB2000000 | 1 << 22 | 0 << 16 | 0x3 << 10 | 31 << 5 | 17, add_r],
        "orr w": [0x32000000 | 0x4 << 16 | 0x3C << 10 | 31 << 5 | 17, sub_r],
        "orr x rotated": [0xB2000000 | 0 << 22 | 0x2 << 16 | 0x3A << 10 | 31 << 5 | 17,
                          add_r],
        "copy": [0xAA0103FE],                                   # mov x30, x1
    }
    md = _decoder("arm64")
    for name, variant in variants.items():
        words = _dispatch_words_353(variant)
        text = b"".join(w.to_bytes(4, "little") for w in words)
        dis = [(a, mn, op) for (a, _s, mn, op) in md.disasm_lite(text, 0)]
        assert len(dis) == len(words), (name, dis)
        offs = {off for _r, off in detect_dispatch(dis).values()}
        assert offs and None not in offs, (name, dis, offs)
        got = _dispatch_values(A64Words(text), 0, len(words))
        assert offs <= got, (name, dis, offs)


def test_every_fixture_dispatch_offset_is_one_its_words_spell():
    """The same holds over every dispatch site of both fixtures: each offset
    detect_dispatch reads in a range is among the numbers _dispatch_values reads off
    that range's words, over the window build_index decodes it for (#353)."""
    _needs_capstone()
    from jadart import callgraph
    from jadart.disasm import A64Words, MAX_INSNS, disassemble_range, load_instructions
    from jadart.expr import detect_dispatch
    sites = 0
    for lib in (CLEAN, OBF):
        image, _fr, _hdr = load_instructions(lib)
        words = A64Words(image.text)
        for cr in image.all_ranges:
            if cr.pc_offset % 4:
                continue
            rw = callgraph._read_words(words, image, cr, set(), True)
            if not rw.need_virtual:
                continue
            offs = {off for _r, off in detect_dispatch(
                disassemble_range(image, cr, MAX_INSNS)).values() if off is not None}
            sites += len(offs)
            got = callgraph._dispatch_values(words, cr.pc_offset, rw.last_blr)
            assert offs <= got, (lib, hex(cr.pc_offset), sorted(offs - got))
    assert sites > 1000, sites


def test_a_byte_element_read_by_name_compares_signed_with_no_conversion():
    """The same for a byte read as an element, at a register index (#417)."""
    got = _cmp_417("ldrb w5, [x1, x2]\nstur x6, [x1, #7]\n", "cmp w5, #3\nb.lt L\n")
    assert got[:3] == ["var t0 = x1[x2];", "x1.field_0x8 = x6;", "if (t0 >= 3) {"], got


def test_a_value_spelled_from_a_register_saved_round_an_allocation_is_not_named_anew():
    """The pop of x5 writes what x5 already holds, so `x5 + 1` in x19 still says what it
    said. Taken for a new x5 it was named in each arm: `var t5 = x5 + 1;` twice over."""
    got = _lift_485("""
        add x19, x5, #1
        cbz x3, LS
        LB:
        stur x19, [x2, #7]
        stur x5, [x2, #0xf]
        ret
        LS:
        str x5, [x15, #-8]!
        bl DBL
        ldr x5, [x15], #8
        b LB
        """)
    assert sum("x5 + 1" in ln for ln in got) == 1, got


def _read_round_a_box(read, reg="x5", save=True, dart="3.12.2"):
    """Tier 3 of a box with no room whose slow path saves `reg`, which the rows `read`
    set before it, and which is stored after the two ways meet."""
    push, pop = (f"str {reg}, [x15, #-8]!", f"ldr {reg}, [x15], #8") if save else ("", "")
    if reg[0] == "d" and save:
        push, pop = f"str q{reg[1:]}, [x15, #-0x10]!", f"ldr q{reg[1:]}, [x15], #0x10"
    return _lift_485(f"""
        {read}
        ldp x3, x4, [x26, #0x60]
        add x3, x3, #0x10
        cmp x4, x3
        b.ls LS
        str x3, [x26, #0x60]
        sub x3, x3, #0xf
        LB:
        stur d0, [x3, #7]
        stur {reg}, [x19, #0x67]
        ret
        LS:
        {push}
        bl DBL
        mov x3, x0
        {pop}
        b LB
        """, dart=dart)


def _named_before_the_stub(got, text):
    """Whether the way that calls the stub gives `text` a name above the call, and
    nothing below the call reads it."""
    n = next(i for i, ln in enumerate(got) if ln.endswith("new double();"))
    way = got.index("} else {")
    return (any(ln.startswith("var t") and ln.endswith(f" = {text};")
                for ln in got[way:n])
            and not any(text in ln for ln in got[n:]))


def test_what_an_allocation_moves_is_read_before_it():
    """The stub moves the top of new space, and a collection its end and other words of
    the thread. A register saved round the call holds what it read before, so it takes
    a name above the call: the arm printed `t4 = THR.field_0x60;` after the double was
    made, which is another address. So does one the stub itself keeps, x23, and x0,
    which the stub gives back last of all."""
    for read, text in (
            ("ldr x5, [x26, #0x60]", "THR.field_0x60"),
            ("ldr x5, [x26, #0x68]", "THR.field_0x68"),
            ("ldr x5, [x26, #0x48]", "THR.field_0x48"),
            ("ldr x5, [x26, #0x78]", "THR.field_0x78"),
            ("ldr x5, [x26, #0x60]\nadd x5, x5, #0x20", "THR.field_0x60 + 32"),
            ("ldur x5, [x1, #-1]", "x1.tags")):
        got = _read_round_a_box(read)
        assert _named_before_the_stub(got, text), (text, got)
    got = _read_round_a_box("ldr x23, [x26, #0x60]", "x23", save=False)
    assert _named_before_the_stub(got, "THR.field_0x60"), got
    got = _read_round_a_box("ldr x0, [x26, #0x60]", "x0")
    assert _named_before_the_stub(got, "THR.field_0x60"), got


def test_a_double_an_allocation_moves_is_read_before_it():
    """A V register is saved whole, q1, and its value is held as d1: a pin that asked for
    the register by the name of its save left the read off the thread below the call."""
    for read, text in (
            ("ldr d1, [x26, #0x68]", "THR.field_0x68"),
            ("ldr x5, [x26, #0x60]\nscvtf d1, x5", "THR.field_0x60.toDouble()")):
        got = _read_round_a_box(read, "d1")
        assert _named_before_the_stub(got, text), (text, got)


def test_what_nothing_reads_after_an_allocation_takes_no_name():
    """The rows of an in-line allocation load top and end themselves, so nearly every
    slow path has both in x0 and x1 as it calls the stub, with nothing to read them
    after. A name there is one line more in each, for a register not saved, for one
    whose pop nothing reads, and for a slot never loaded again."""
    def names(rows):
        return [ln for ln in _lift_485(rows, dart="3.12.2")
                if ln.startswith("var t") and " = THR." in ln]
    for save, back in (("str q0, [x15, #-0x10]!", "ldr q0, [x15], #0x10"),
                       ("str q0, [x15, #-0x10]!\nstr x1, [x15, #-8]!",
                        "ldr x1, [x15], #8\nldr q0, [x15], #0x10")):
        got = names(f"""
            ldp x0, x1, [x26, #0x60]
            add x0, x0, #0x10
            cmp x1, x0
            b.ls LS
            str x0, [x26, #0x60]
            sub x0, x0, #0xf
            LJ:
            stur d0, [x0, #7]
            ret
            LS:
            {save}
            bl DBL
            {back}
            b LJ
            """)
        assert got == ["var t0 = THR.field_0x60 + 16;"], got      # the way with room
    assert not names("""
        ldr x5, [x26, #0x60]
        stur x5, [x29, #-8]
        ldr d1, [x26, #0x68]
        ldr x0, [x26, #0x60]
        str q1, [x15, #-0x10]!
        str x0, [x15, #-8]!
        bl DBL
        ldr x0, [x15], #8
        ldr q1, [x15], #0x10
        mov x0, x20
        ret
        """)
    assert not names("""
        ldr x5, [x26, #0x60]
        stur x5, [x29, #-8]
        bl DBL
        mov x0, x20
        ret
        """)
    # x0 takes one name where V1 is popped beside it.
    assert len(names("""
        ldr x0, [x26, #0x60]
        str q1, [x15, #-0x10]!
        str x0, [x15, #-8]!
        bl DBL
        ldr x0, [x15], #8
        ldr q1, [x15], #0x10
        stur x0, [x19, #0x67]
        stur d1, [x19, #0x6f]
        ret
        """)) == 1


def test_a_header_of_any_width_is_read_before_an_allocation():
    """The collector keeps its bits in the low byte of a header, which a read of any
    width at 0 takes, and one off a pointer untagged by hand. The class id is above
    them, so the shift that takes it out needs no name."""
    for read, text in (
            ("ldurb w5, [x1, #-1]", "x1.field1_0x0"),
            ("ldurh w5, [x1, #-1]", "x1.field2_0x0"),
            ("ldur w5, [x1, #-1]", "x1.tags"),
            ("sub x5, x1, #1\nldrb w5, [x5]", "(x1 - 1).field1_0x1")):
        got = _read_round_a_box(read)
        assert _named_before_the_stub(got, text), (text, got)
    got = _lift_485("""
        ldur q1, [x1, #-1]
        str q1, [x15, #-0x10]!
        bl DBL
        ldr q1, [x15], #0x10
        stur q1, [x19, #0x67]
        ret
        """, dart="3.12.2")
    assert got[0] == "var t0 = x1.field16_0x0;", got
    assert "x19.field16_0x68 = t0;" in got, got
    for shift in ("lsr x5, x5, #12", "ubfx x5, x5, #12, #20"):
        got = _read_round_a_box("ldur x5, [x1, #-1]\n" + shift)
        assert not _named_before_the_stub(got, "x1.tags >>> 12"), got
        assert any("x1.tags >>" in ln for ln in got[got.index("}"):]), got


def test_what_an_allocation_does_not_move_keeps_its_text():
    """No stub writes the block of object slots of the thread, a static field or a field
    of an object made before the call, so a value that reads one needs no name. Which
    slots those are is the release's layout to say: with none, a read off the thread
    takes a name."""
    static = "ldr x5, [x26, #0x78]\nldr x5, [x5, #0x980]"
    for read, text, heap in (("ldr x5, [x26, #0x90]", "THR.field_0x90", False),
                             (static, "THR.field_0x78.field_0x981", False),
                             ("ldur x5, [x1, #0xf]", "x1.field_0x10", True)):
        got = _read_round_a_box(read)
        assert f"x19.field_0x68 = {text};" in got, (text, got)
        got = _read_round_a_box(read, dart=None)
        assert _named_before_the_stub(got, text) != heap, (text, got)


def test_a_write_to_d0_leaves_q0_a_value_nobody_knows():
    # d0 and q0 are one register. `fmov d0` after a load of q0 leaves q0 holding 1.0 in
    # its low half, and the q0 store printed `x20.field16_0x8 = q0;`, the q0 the function
    # came in with (#591). It holds a value the lifter does not know, and says so.
    out = _lift_485("ldur q0, [x20, #39]\nfmov d0, #1.0\nstur q0, [x20, #7]\nret\n")
    assert out[-1] == "return 1.0;"
    assert not any(re.search(r"\bq0\b", ln) for ln in out), out
    m = re.fullmatch(r"x20\.field16_0x8 = (t\d+);", out[-2])
    assert m and _unknown_591(out, m.group(1)), out
    # under s0 too, which is d0 to the lifter
    out = _lift_485("ldur q0, [x20, #39]\nfmov s0, #1.0\nstur q0, [x20, #7]\nret\n")
    assert not any(re.search(r"\bq0\b", ln) for ln in out), out


def test_d0_after_a_load_of_q0_is_not_the_entry_d0():
    # A load of q0 writes d0, its low half, with what the lifter spells under q0 only.
    # Reading d0 after it printed `return d0;`, the double the function came in with.
    out = _lift_485("ldur q0, [x20, #39]\nstur q0, [x20, #7]\nret\n")
    assert out[-2] == "x20.field16_0x8 = x20.field16_0x28;"
    m = re.fullmatch(r"return (t\d+);", out[-1])
    assert m and _unknown_591(out, m.group(1)), out


def test_guard_580_a_word_stored_whole_reads_as_before():
    """A whole store over the part, and a join whose ways both store the whole word,
    read their lists."""
    def lift(stores):
        return _lift_485(_FRAME_580 % (_TWO_580 + stores))

    assert lift("str w9, [x15]\nstr x3, [x15]\nbl CALL") == ["return foo(x1, x3);"]
    assert lift("cbz x3, L1\nstr x9, [x15]\nb L2\nL1:\nstr x9, [x15]\nL2:\n"
                "bl CALL") == ["return foo(x1, x9);"]


def test_a_w_copy_of_a_four_byte_load_prints_the_load():
    """A 4-byte load zero-extends what it reads, so `mov w0, w2` of it changes no bit,
    and printed `x1.field_0x8.toUnsigned(32)` where `ldur w0` alone printed the field.
    The same for a byte load, a name given to one, and a name a mask bounded (#586)."""
    assert _lift_485("ldur w2, [x1, #7]\nmov w0, w2\nret\n") == [
        "return x1.field_0x8;"]
    assert _lift_485("ldrb w2, [x1, #7]\nmov w0, w2\nret\n") == [
        "return x1.field1_0x8;"]
    got = _lift_485("ldurb w5, [x1, #7]\nstur x6, [x1, #7]\nmov w0, w5\nret\n")
    assert got == ["var t0 = x1.field1_0x8;", "x1.field_0x8 = x6;", "return t0;"], got
    got = _lift_485("ldur x2, [x1, #7]\nand x5, x2, #0xff\nstur x6, [x1, #7]\n"
                    "mov w0, w5\nret\n")
    assert got == ["var t0 = x1.field_0x8 & 255;", "x1.field_0x8 = x6;",
                   "return t0;"], got


def test_an_index_counts_elements_of_the_width_the_access_moves():
    """`lsl x1, x2, #1; add x16, x3, x1, lsl #1; ldur w0, [x16, #0xf]` printed
    `x3[x2 << 1]`, twice the element it reads, and `ldr x0, [x1, x2]`, a byte offset,
    printed `x1[x2]` as `ldr x0, [x1, x2, lsl #3]` does. `a[i]` is element i: the index
    is counted in the bytes the access moves, and one in another unit is divided or
    multiplied out exactly, never rounded."""
    ret = lambda *rows: _lift_rows(list(rows) + [("ret", "")])[-1]
    add = lambda mod: ("add", "x16, x3, x2" + mod)
    # The step is the width: the register is the index.
    for mod, ld in ((", lsl #2", ("ldur", "w0, [x16, #0xf]")),
                    (", lsl #3", ("ldur", "x0, [x16, #0x17]")),
                    (", lsl #1", ("ldurh", "w0, [x16, #0xf]")),
                    ("", ("ldurb", "w0, [x16, #0x17]"))):
        assert ret(add(mod), ld) == "return x3[x2];", (mod, ld)
    # A shift the rows made themselves is part of the step.
    assert ret(("lsl", "x1, x2, #1"), ("add", "x16, x3, x1, lsl #1"),
               ("ldur", "w0, [x16, #0xf]")) == "return x3[x2];"
    assert ret(("lsl", "x1, x2, #2"), ("str", "w0, [x3, x1]")) == "return x0;"
    assert _lift_rows([("lsl", "x1, x2, #2"), ("str", "w0, [x3, x1]"),
                       ("ret", "")])[0] == "x3[x2] = x0;"
    # A smaller step than the width divides, and a larger one multiplies.
    assert ret(add(", lsl #1"), ("ldur", "w0, [x16, #0xf]")) == "return x3[x2 / 2];"
    assert ret(add(""), ("ldur", "x0, [x16, #0x17]")) == "return x3[x2 / 8];"
    assert ret(add(", lsl #3"), ("ldurb", "w0, [x16, #0x17]")) == "return x3[x2 * 8];"
    assert ret(("ldr", "x0, [x3, x2]")) == "return x3[x2 / 8];"
    assert ret(("ldrh", "w0, [x3, x2]")) == "return x3[x2 / 2];"
    assert ret(("ldr", "x0, [x3, x2, lsl #3]")) == "return x3[x2];"
    # A constant index is the element's number, and no element where it is not whole.
    assert ret(("mov", "x2, #6"), add(", lsl #1"),
               ("ldur", "w0, [x16, #0xf]")) == "return x3[3];"
    assert ret(("mov", "x2, #3"), add(", lsl #1"),
               ("ldur", "w0, [x16, #0xf]")) == "return (x3 + (3 << 1)).field_0x10;"
    # The next element is one width on, and a step that is no width is none.
    assert ret(add(", lsl #2"), ("ldur", "w0, [x16, #0xf]"), ("ldur", "w1, [x16, #0x13]"),
               ("add", "x0, x0, x1")) == "return x3[x2] + x3[x2 + 1];"
    assert ret(add(", lsl #1"), ("ldur", "w0, [x16, #0xf]"), ("ldur", "w1, [x16, #0x13]"),
               ("add", "x0, x0, x1")) == "return x3[x2 / 2] + x3[(x2 + 2) / 2];"
    # The value a tag holds is the index, whatever made the tag.
    assert ret(("sbfiz", "x1, x2, #1, #31"), ("add", "x16, x3, x1, lsl #1"),
               ("ldur", "w0, [x16, #0xf]")) == "return x3[x2.toSigned(31)];"
    # The pool is named by its byte offsets, as `pool_0x10` is.
    assert ret(("ldr", "x0, [x27, x1]")) == "return PP[x1];"


def test_a_sign_extended_index_is_a_tagged_smi_under_compressed_pointers():
    """Under compressed pointers the VM sign-extends an index register from 32 bits
    where it holds a tagged Smi, whose upper half is not kept, and nowhere else
    (`expr._smi_index` cites the lines). `add x16, x3, w2, sxtw #1; ldur w0, [x16,
    #0xf]` reads element `x2 >> 1` of four bytes, and printed `x3[x2.toSigned(32)]`.
    An `add` that does not shift is also what an untagged index has, and a build
    without compressed pointers emits none of these, so neither proves a tag."""
    load = lambda rows, **kw: _lift_415(rows + "ret\n", **kw)[-1]
    smi = "x2.toSigned(32) >> 1"
    for rows in ("add x16, x3, w2, sxtw #1\nldur w0, [x16, #0xf]\n",
                 "add x16, x3, w2, sxtw #2\nldur x0, [x16, #0x17]\n",
                 "ldrh w0, [x3, w2, sxtw]\n"):
        assert load(rows) == f"return x3[{smi}];", rows
        assert smi not in load(rows, compressed=False), rows
    assert load("add x16, x3, w2, sxtw #1\nldur w0, [x16, #0xf]\n",
                compressed=False) == "return x3[x2.toSigned(32) / 2];"
    # An argument off the frame, il_arm64.cc:108: the count is tagged and a slot is
    # eight bytes.
    assert load("add x1, x29, w2, sxtw #2\nldr x0, [x1, #0x10]\n") == (
        f"return FP[({smi}) + 2];")
    # A constant index is the element's number, and an odd one is no Smi.
    assert load("mov x2, #0x102\nadd x16, x3, w2, sxtw #1\nldur w0, [x16, #0xf]\n") == (
        "return x3[129];")
    assert load("mov x2, #0x103\nadd x16, x3, w2, sxtw #1\nldur w0, [x16, #0xf]\n") == (
        "return (x3 + (0x103 << 1)).field_0x10;")
    # No shift, or a width that is not twice the step: the unit is the machine's.
    assert load("add x16, x3, w2, sxtw\nldurh w0, [x16, #0xf]\n") == (
        "return x3[x2.toSigned(32) / 2];")
    assert load("add x16, x3, w2, sxtw #1\nldur x0, [x16, #0x17]\n") == (
        "return x3[x2.toSigned(32) / 4];")
    assert load("ldr w0, [x3, w2, sxtw #2]\n") == "return x3[x2.toSigned(32)];"


def test_a_character_of_a_string_is_at_its_index_one_byte_or_two():
    """`String.[]` in the fixture reads a one-byte string with `sbfx x1, x1, #1, #0x1f;
    ldrb w1, [x0, x1]` and a two-byte one with `ldrh w1, [x0, w1, sxtw]`. The source
    reads the same character of both, and the two-byte read printed the tagged index,
    `(t1 + 15)[t0]`, twice the one beside it."""
    _needs_capstone()
    body = [ln.strip() for f in jadart.decompile(CLEAN, "0x142cec") for ln in f["body"]]
    reads = {m for ln in body for m in re.findall(r"\(t1 \+ 15\)\[([^\]]+)\]", ln)}
    assert reads == {"t0.toSigned(32) >> 1"}, body
    # benchDecodeFlag: `bytes[i] ^ 0x42` with i counting from 0 by 1.
    body = [ln.strip() for f in jadart.decompile(CLEAN, "benchDecodeFlag")
            for ln in f["body"]]
    assert "var t7 = t3[t6] ^ 66;" in body and "t6 += 1;" in body, body
