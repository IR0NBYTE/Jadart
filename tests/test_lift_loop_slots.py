"""Tier 3: frame slots, stores and fields in and around loops."""
import re
import types

from helpers import (
    _jumps_to,
    _CHECK_509, CLEAN, _FIRST_485, _KEPT_575, _LABEL_506, _LEFT_590, _RETURN_ASYNC,
    _SLOT_LOOP, _STACK_424, _STORE_485, _THROW_424, _checks_485, _count_505, _lift_485,
    _lift_asm, _lift_noted, _lift_rows, _needs_capstone, _reads_frame, _second_485,
    _slot_572,
)


def test_a_spilled_field_named_across_a_call_agrees_at_the_join_and_round_a_loop():
    """Naming at the CALL, the first cut at #64, put the name inside the arm or the loop
    body that made the call. The other arm still held the field, the arms disagreed at
    the join and the reload after it dropped to a bare register; inside a loop the field
    was read again on every trip, where the machine reads its spill. A name given at the
    store sits before the `if` and before the `while`, on every path to the reload."""
    join = _lift_asm([("ldur", "w4, [x20, #0xb]"), ("stur", "x4, [x29, #-0x10]"),
                      ("cbz", "x1, #0x10"), ("bl", "#0x100"),
                      ("ldur", "x0, [x29, #-0x10]"), ("ret", "")])
    lines = [ln.strip() for ln in join.splitlines()]
    assert lines[0] == "var t0 = x20.field_0xc;" and "return t0;" in lines, join

    loop = _lift_asm([("ldur", "w4, [x20, #0xb]"), ("stur", "x4, [x29, #-0x10]"),
                      ("mov", "x19, #0"), ("bl", "#0x100"),
                      ("ldur", "x2, [x29, #-0x10]"), ("add", "x19, x19, x2"),
                      ("cmp", "x19, #0x64"), ("b.lt", "#0xc"), ("mov", "x0, x19"),
                      ("ret", "")])
    lines = [ln.strip() for ln in loop.splitlines()]
    assert lines.index("var t0 = x20.field_0xc;") < lines.index("while (true) {"), loop
    assert "field_0xc" not in loop.split("while (true) {", 1)[1], loop
    # A spill written back unchanged around the call, `ldur x24, [k]; bl; stur x24, [k]`,
    # leaves the value from before the loop in the slot: the name is the store in front
    # of the loop's, where reading the field inside the loop gave the second trip the
    # field the first one wrote.
    loop = _lift_asm([("ldur", "x2, [x20, #0xf]"), ("stur", "x2, [x29, #-0x18]"),
                      ("mov", "x25, #0"), ("ldur", "x24, [x29, #-0x18]"),
                      ("bl", "#0x100"), ("stur", "x24, [x29, #-0x18]"),
                      ("stur", "x0, [x20, #0xf]"), ("stur", "x24, [x20, #7]"),
                      ("add", "x25, x25, #1"),
                      ("cmp", "x25, #2"), ("b.lt", "#0xc"), ("ret", "")])
    lines = [ln.strip() for ln in loop.splitlines()]
    assert lines.index("var t0 = x20.field_0x10;") < lines.index("while (true) {"), loop
    assert "x20.field_0x8 = t0;" in lines and loop.count("x20.field_0x10;") == 1, loop
    # The reload at the top of the body comes after a call too, the one the trip before
    # made: only the back edge says so.
    loop = _lift_asm([("ldur", "w4, [x20, #0xb]"), ("stur", "x4, [x29, #-0x10]"),
                      ("mov", "x19, #0"), ("ldur", "x2, [x29, #-0x10]"),
                      ("add", "x19, x19, x2"), ("bl", "#0x100"), ("cmp", "x19, #0x64"),
                      ("b.lt", "#0xc"), ("mov", "x0, x19"), ("ret", "")])
    lines = [ln.strip() for ln in loop.splitlines()]
    assert lines.index("var t0 = x20.field_0xc;") < lines.index("while (true) {"), loop
    assert "field_0xc" not in loop.split("while (true) {", 1)[1], loop


def test_a_loop_that_pops_reads_its_slots_off_sp_raw():
    """Two values saved off SP, then a loop that pops one and reads the slot SP then
    points at. Each trip pops, so the slot is another cell on the next trip: the head
    carried the save in under its key, and every trip read `x4 + 9`, the second save,
    where the CPU's second trip reads what was stored past it (#493)."""
    body = _lift_asm([("add", "x12, x0, #5"), ("add", "x2, x4, #9"),
                      ("stp", "x12, x2, [x15]"), ("mov", "x19, #0"),
                      ("ldr", "x2, [x15], #8"), ("ldur", "x10, [x15]"),
                      ("eor", "x11, x10, x11"), ("add", "x19, x19, #1"),
                      ("cmp", "x19, #2"), ("b.lt", "#0x10"), ("mov", "x0, x11"),
                      ("ret", "")])
    assert "x4 + 9" not in body and "SP.field_0x0" in body, body


def test_guard_a_loop_that_pops_and_pushes_back_keeps_its_slots_off_sp():
    """The same loop, but each trip loads back into place what it popped, so SP is where
    the head had it at the end of every trip: the save is still the slot's value, and
    the trip reads it as `x4 + 9`, as before (#493)."""
    body = _lift_asm([("add", "x12, x0, #5"), ("add", "x2, x4, #9"),
                      ("stp", "x12, x2, [x15]"), ("mov", "x19, #0"),
                      ("ldr", "x3, [x15], #8"), ("ldr", "x5, [x15, #-8]!"),
                      ("ldur", "x10, [x15, #8]"), ("eor", "x11, x10, x11"),
                      ("add", "x19, x19, #1"), ("cmp", "x19, #2"), ("b.lt", "#0x10"),
                      ("mov", "x0, x11"), ("ret", "")])
    assert "x4 + 9 ^ " in body and "SP." not in body, body


def test_a_slot_a_loop_leaves_holding_its_counter_reads_as_the_counter():
    """A loop that counts in a register and stores it to a frame slot each trip leaves
    the slot holding the count, and the code after it returns the slot. The loop
    drops every slot it stores to, so the return printed the memory, `(FP -
    8).field_0x0`, where the counter has a name, and the body never said what it
    returned. It reads as the name where every way out leaves the slot holding it: also
    past a call that takes the register, as in `get:length`, and where the register
    moves on after the store and nothing reads it past the loop. Not where one way round
    the trip does not store it (#572)."""
    store = "stur x3, [x29, #-8]"
    for top in (store, store + "\nadd x3, x3, #2",
                store + "\nbl CALL\nldur x3, [x29, #-8]"):
        lines, made = _slot_572(top)
        assert len(made) == 1 and lines[-1] == f"return {made[0]};", (top, lines)
    lines, _made = _slot_572("cbz x2, L3\nstur x3, [x29, #-8]\nL3:")
    assert "FP - 8" in lines[-2], lines


def test_a_slot_a_loop_leaves_is_not_the_name_a_break_left_behind():
    """A loop that adds one, stores and tests ends with its counter one past the name a
    `break` leaves it, as the name is written back there only where the register is
    read again. The CPU returns 5 from the slot, and the name is 4. The slot is the name
    where the `break` writes it. A way out that stores another register, and one that
    leaves an inner loop for the end of the outer one, do not leave it the counter
    (#572)."""
    count = """mov x3, #0
    L1:
    add x3, x3, #1
    stur x3, [x29, #-8]
    cmp x3, #5
    b.ne L1
    """
    lines, made = _slot_572(body=count)
    assert len(made) == 1 and lines[-1] != f"return {made[0]};", lines
    assert "FP - 8" in lines[-2], lines
    lines, made = _slot_572(body=count + "stur x3, [x1, #7]\n")
    assert f"{made[0]} += 1;" in lines and lines[-1] == f"return {made[0]};", lines
    # Stored, then moved on, and read past the loop: the `break` moves the name on too.
    lines, made = _slot_572(body="""mov x3, #0
    L1:
    stur x3, [x29, #-8]
    add x3, x3, #1
    cbz x2, L2
    sub x2, x2, #1
    b L1
    L2:
    stur x3, [x8, #7]
    """)
    assert f"{made[0]} += 1;" in lines and lines[-1] != f"return {made[0]};", lines
    # What comes after the loop is long enough to be printed once, with a goto to it.
    loop = """mov x3, #0
    L1:
    stur x3, [x29, #-8]
    cbz x1, L2
    ldur x1, [x1, #0xf]
    {body}
    add x3, x3, #1
    b L1
    L2:
    """ + "".join(f"add x7, x7, x{r}\nstur x7, [x8, #{8 * r + 7}]\n"
                  for r in range(9, 15))
    other = "cbz x2, L3\nstur x4, [x29, #-8]\ncbz x5, L2\nL3:"
    inner = ("L3:\ncbz x2, L4\nstur x4, [x29, #-8]\ncbz x5, L2\nsub x2, x2, #1\nb L3\n"
             "L4:")
    for body in (other, inner):
        lines, made = _slot_572(body=loop.replace("{body}", body))
        assert made and lines[-1] not in [f"return {n};" for n in made], lines
        assert "FP - 8" in lines[-2], lines
    assert _jumps_to(lines, r"L_0x[0-9a-f]+"), lines
    # A tagged word is not the number its name prints, and the untag after the loop
    # gives the number back only where the slot is known to be tagged.
    tagged = loop.replace("stur x3", "sbfiz x4, x3, #1, #0x1f\n    stur x4").replace(
        "{body}", "") + "ldur x0, [x29, #-8]\nadd x0, x0, #2\nstur x0, [x8, #7]\n"
    lines, made = _slot_572(body=tagged)
    assert f"x8.field_0x8 = {made[0]} + 2;" not in lines, lines
    # A double's name is its slot's, and no name is what 16 bytes hold.
    wide = """movi v1.2d, #0
    L1:
    stur {q}1, [x29, #-32]
    cbz x4, L2
    sub x4, x4, #1
    fadd d1, d1, d2
    b L1
    L2:
    ldur {q}3, [x29, #-32]
    stur {q}3, [x8, #7]
    """
    lines, _made = _slot_572(body=wide.replace("{q}", "d"))
    assert any(re.fullmatch(r"x8\.field_0x8 = t\d+;", ln) for ln in lines), lines
    assert not any("FP - 32" in ln for ln in lines), lines
    lines, _made = _slot_572(body=wide.replace("{q}", "q"))
    assert any("= (FP - 32).field16_0x0;" in ln for ln in lines), lines


def test_a_slot_that_holds_one_value_on_every_way_out_of_a_loop_reads_as_it():
    """`nextBreak` keeps the field it read in the frame, tests it and calls, and returns
    what it kept. Both ways out leave the slot holding that name, which is none the loop
    carries, and the text ended `return (FP - 8).field_0x0` (#755)."""
    def left(inside="", late="", after=""):
        return _lift_485(f"""stp x29, x30, [x15, #-0x10]!
mov x29, x15
sub x15, x15, #0x30
stur x20, [x29, #-0x18]
head:
ldur x3, [x20, #0xf]
stur x3, [x29, #-8]
cbz x3, out
bl #0x1000
ldur x20, [x29, #-0x18]
{inside}
tbnz w0, #0, head
{late}
out:
ldur x0, [x29, #-8]
ret
{after}
""".replace("\n\n", "\n"))
    lines = left()
    assert "t1 = t0.field_0x10;" in lines and lines[-1] == "return t1;", lines
    # One way out stores another value: each returns its own.
    lines = left(late="stur x20, [x29, #-8]")
    assert "return t0.field_0x10;" in lines and lines[-1] == "return t0;", lines
    # A store in the loop whose place is not known, or one through a pointer to the slot,
    # and a block no edge leads to that comes in at the head with the slot rewritten.
    for kw in ({"inside": "str x20, [x29, x7]"},
               {"inside": "sub x7, x29, #8\nstur x20, [x7]"},
               {"after": "stur x9, [x29, #-8]\nb head"}):
        lines = left(**kw)
        name, = [m[1] for ln in lines if (m := re.match(
            r"var (t\d+) = \(FP - 8\)\.field_0x0;", ln))]
        assert f"return {name};" in lines, (kw, lines)


_FRAME_761 = "stp x29, x30, [x15, #-0x10]!\nmov x29, x15\nsub x15, x15, #0x40\n"
_READ_761 = "ldur x7, [x29, #-8]\nstur x7, [x20, #0x57]\n"
_ROUND_761 = "cbz x9, out\nsub x9, x9, #1\nb head\nout:\n"


def _stored_761(src):
    """What `src` stores to field_0x58, a frame read by the name of its slot, and the
    lines."""
    lines = _lift_485(_FRAME_761 + src + "ret")
    got, = [m[1] for ln in lines if (m := re.match(r"x20\.field_0x58 = (.+);", ln))]
    for ln in lines:
        if ln.startswith(f"var {got} = (FP - 8).field_0x0;"):
            return "FP - 8", lines
    return got, lines


def test_a_slot_filled_above_a_loop_takes_no_name_from_a_line_in_it():
    """x2 is saved above the loop and a line of the loop writes x2. The slot took a name
    in front of that line, `t1 = x2;`, which on the second trip is what the line wrote on
    the first. The reload stands after the line, above it, past the loop, or past a loop
    inside the one that saves nothing (#761)."""
    for loop in (f"head:\nrbit x2, x0\n{_ROUND_761}{_READ_761}",
                 f"head:\nrbit x2, x0\n{_READ_761}{_ROUND_761}",
                 f"head:\n{_READ_761}rbit x2, x0\n{_ROUND_761}",
                 "head:\nmov x4, #3\nin:\nrbit x2, x0\nsub x4, x4, #1\ncbnz x4, in\n"
                 f"{_READ_761}{_ROUND_761}"):
        got, lines = _stored_761("stur x2, [x29, #-8]\n" + loop)
        assert got == "FP - 8", lines
        assert not any(re.match(r"(var )?t\d+ = x2;", ln) for ln in lines), lines
    # Filled on the same trip, it holds what x2 was then, and takes its name there.
    got, lines = _stored_761("head:\nadd x3, x0, x2\nstur x3, [x29, #-8]\nrbit x2, x0\n"
                             f"{_READ_761}{_ROUND_761}")
    assert got != "FP - 8" and got.startswith("x0 + t"), lines
    # And where nothing in the loop writes x2 the slot is x2.
    got, lines = _stored_761(f"stur x2, [x29, #-8]\nhead:\nrbit x3, x0\n{_ROUND_761}"
                             f"{_READ_761}")
    assert got == "x2", lines


def test_a_store_through_a_saved_address_of_a_slot_reaches_it():
    """The address of FP-8 goes to memory and comes back, and a store through it writes
    the slot, in a loop, on one way or on the only one (#761)."""
    for save, load in (("stur x11, [x29, #-0x10]", "ldur x12, [x29, #-0x10]"),
                       ("stur x11, [x20, #7]", "ldur x12, [x20, #7]")):
        top = f"sub x11, x29, #8\n{save}\nstur x1, [x29, #-8]\n"
        for rest in (f"{load}\nstur x2, [x12]\n{_READ_761}",
                     f"{load}\ncbz x3, skip\nstur x2, [x12]\nskip:\n{_READ_761}",
                     f"head:\n{load}\nstur x2, [x12]\n{_ROUND_761}{_READ_761}"):
            got, lines = _stored_761(top + rest)
            assert got == "FP - 8", lines
    # A saved value that is no address of the frame says nothing about one read back.
    got, lines = _stored_761("stur x2, [x29, #-0x10]\nstur x1, [x29, #-8]\n"
                             "ldur x12, [x29, #-0x10]\nstur x3, [x12, #7]\n" + _READ_761)
    assert got == "x1", lines


def test_sixteen_bytes_read_from_a_slot_eight_filled_are_not_the_eight():
    """`ldur q3` over a slot d1 was saved to, and the slot above it. The other way round,
    8 bytes of 16 are the low half and read as before (#761)."""
    lines = _lift_485(_FRAME_761 + "stur d1, [x29, #-0x20]\nstur x2, [x29, #-0x18]\n"
                      "ldur q3, [x29, #-0x20]\nstur q3, [x8, #0x27]\nret")
    assert "var t0 = (FP - 32).field16_0x0;" in lines, lines
    assert "x8.field16_0x28 = t0;" in lines, lines
    lines = _lift_485(_FRAME_761 + "stur q1, [x29, #-0x20]\nldur q3, [x29, #-0x20]\n"
                      "stur q3, [x8, #0x27]\nret")
    assert "x8.field16_0x28 = q1;" in lines, lines


def test_each_way_out_of_a_loop_has_a_say_in_what_a_slot_holds_after_it():
    """Two ways out leave the slot holding two values, and the one walked last does not
    decide alone."""
    lines = _lift_485("""stp x29, x30, [x15, #-0x10]!
mov x29, x15
sub x15, x15, #0x30
head:
stur x6, [x29, #-8]
ldur x3, [x20, #0xf]
cbz x3, out
stur x7, [x29, #-8]
cbz x10, out
sub x10, x10, #1
b head
out:
ldur x5, [x29, #-8]
stur x5, [x20, #0x47]
ret""")
    name, = [m[1] for ln in lines if (m := re.match(
        r"var (t\d+) = \(FP - 8\)\.field_0x0;", ln))]
    assert f"x20.field_0x48 = {name};" in lines, lines


def test_a_register_a_loop_wrote_and_no_name_carries_is_unknown_past_it():
    """An endless loop, one a branch goes round, and one that ends in a copy. The code
    after each printed the register bare, which says what the function came in with."""
    frame = "stp x29, x30, [x15, #-0x10]!\nmov x29, x15\nsub x15, x15, #0x30\n"
    for r, src in (("x1", """ldur x1, [x20, #0x17]
cbnz x1, z
h:
ldur x1, [x29, #-0x18]
b h
z:
stur x1, [x20, #0x27]
ret"""), ("x1", """stur x0, [x29, #-0x18]
stur x1, [x29, #-0x20]
cbnz x7, a
h:
ldur x1, [x29, #-0x20]
cbz x10, o
b h
o:
b z
a:
ldur x1, [x29, #-0x18]
z:
stur x1, [x20, #0x27]
ret"""), ("x4", """stur x4, [x29, #-0x10]
ldur x4, [x29, #-0x28]
cbz x2, z
sub x10, x10, #1
h:
ldur x4, [x29, #-0x18]
cbz x10, o
b h
o:
stur x4, [x29, #-0x10]
mov x4, #7
z:
ldur x1, [x29, #-0x10]
stur x1, [x20, #0x27]
ret""")):
        lines = _lift_485(frame + src)
        assert not any(re.search(rf"\b{r}\b", ln) for ln in lines), lines


#: A store to the frame as the lifter prints one it does not keep as a spill (#582).
_CELL_STORE_582 = re.compile(r"FP\b[^=;]*\.field\w* [-+*&|^]?= ")


def test_guard_an_invariant_spill_in_a_loop_prints_no_store():
    """#582 prints the stores of a slot a loop forgets, and only those. `this` saved
    before a loop and saved again around the call in it never changes: the loop keeps
    the slot (#109), its reload reads `this`, and neither save prints a line."""
    from jadart.expr import lift_function
    rows = [("mov", "x20, x1"), ("stur", "x20, [x29, #-8]"), ("bl", "#0x100"),
            ("ldur", "x2, [x29, #-8]"), ("ldur", "x0, [x2, #7]"),
            ("stur", "x20, [x29, #-8]"), ("cbnz", "x0, #0x8"), ("ret", "")]
    ann = [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)]
    body = "\n".join(lift_function(ann, receiver={"x1": "this"}))
    assert "while (true) {" in body and "this.field_0x8" in body, body
    assert not _CELL_STORE_582.search(body), body


def test_guard_a_slot_no_loop_forgets_prints_no_store():
    """A spill no loop forgets stays a spill, even beside one that is forgotten: a slot
    stored and reloaded in a straight line, one the loop only reads, and one each trip
    stores before it reads it, none of which a trip comes round to holding something
    new. Only the counter's slot, which the loop forgets, may print its stores (#582)."""
    from jadart.expr import lift_function
    straight = [("stur", "x1, [x29, #-8]"), ("bl", "#0x100"),
                ("ldur", "x0, [x29, #-8]"), ("ret", "")]
    body = "\n".join(lift_function([(i * 4, mn, op, "")
                                    for i, (mn, op) in enumerate(straight)]))
    assert not _CELL_STORE_582.search(body), body
    body = " ".join(_lift_485("""
        stp x29, x30, [x15, #-16]!
        mov x29, x15
        sub x15, x15, #32
        mov x0, #0
        mov x3, #5
        stur x3, [x29, #-16]
        mov x2, #3
        stur x2, [x29, #-8]
        L1:
        ldur x2, [x29, #-8]
        cbz x2, L2
        sub x2, x2, #1
        stur x2, [x29, #-8]
        ldur x3, [x29, #-16]
        add x0, x0, x3
        stur x0, [x29, #-24]
        ldur x4, [x29, #-24]
        add x0, x4, #1
        b L1
        L2:
        mov x15, x29
        ldp x29, x30, [x15], #16
        ret
    """))
    stores = _CELL_STORE_582.findall(body)
    assert all(m.startswith("FP - 8)") for m in stores), body
    assert "(FP - 16).field_0x0 =" not in body and "(FP - 24)" not in body, body


def test_a_loop_keeps_a_slot_it_only_writes_back():
    """The other half of #109. Forgetting every slot a loop stores to was measured and
    is mostly a loss: the stores are spills of a value the loop does not change, `this`
    saved again around a call, and the pre-loop text was right. A store keeps the slot
    when it writes back what it reloaded, or a register the loop never writes that held
    the slot's value on the way in; and a store on a path that throws never comes back
    round. A trap ends its block, and so does a call to a stub that throws, so a `b` after
    either closes no loop (#64, #234); a throw INSIDE a loop leaves it, and the loop is
    still a loop."""
    from jadart.expr import lift_function

    def lift(rows):
        ann = [(i * 4, r[0], r[1], r[2] if len(r) > 2 else "")
               for i, r in enumerate(rows)]
        return "\n".join(lift_function(ann, receiver={"x1": "this"}))
    for why, rows in (
            ("written back as reloaded",
             [("stur", "x1, [x29, #-8]"), ("ldur", "x2, [x29, #-8]"), ("bl", "#0x100"),
              ("ldur", "x2, [x29, #-8]"), ("stur", "x2, [x29, #-8]"),
              ("ldur", "x0, [x2, #7]"), ("cbnz", "x0, #0x4"), ("ret", "")]),
            ("a register the loop never writes",
             [("mov", "x20, x1"), ("stur", "x20, [x29, #-8]"), ("bl", "#0x100"),
              ("ldur", "x2, [x29, #-8]"), ("ldur", "x0, [x2, #7]"),
              ("stur", "x20, [x29, #-8]"), ("cbnz", "x0, #0x8"), ("ret", "")]),
            # A throw inside the body leaves the loop, and the loop is still a loop: the
            # `break` lands on the throw, and the trip after it is the one the back edge
            # below the throw makes.
            ("a throw on the way round",
             [("stur", "x1, [x29, #-8]"), ("ldur", "x2, [x29, #-8]"),
              ("ldur", "x0, [x2, #7]"), ("cbnz", "x0, #0x18"), ("stur", "x0, [x29, #-8]"),
              ("bl", "#0x100", "  ; -> _iso_stub_NullErrorSharedWithoutFPURegsStub"),
              ("bl", "#0x200"), ("cbnz", "x0, #0x4"), ("ret", "")])):
        body = lift(rows)
        assert "while (true) {" in body and "this.field_0x8" in body, (why, body)
        assert "x2.field_0x8" not in body, (why, body)
    # Past a trap, and past a call that cannot return, there is no loop at all: the block
    # ends there, so the `b` after it is unreachable and closes nothing (#64, #234). The
    # code after it is still placed, as its own labelled section holding that `b`, and the
    # slot still keeps `this`, not the register it was reloaded into.
    throws = "  ; -> _iso_stub_NullErrorSharedWithoutFPURegsStub"
    for why, rows in (
            ("past a trap",
             [("stur", "x1, [x29, #-8]"), ("ldur", "x2, [x29, #-8]"),
              ("ldur", "x0, [x2, #7]"), ("cbz", "x0, #0x14"), ("ret", ""),
              ("stur", "x0, [x29, #-8]"), ("bl", "#0x100"), ("brk", "#0"),
              ("b", "#0x4")]),
            ("past a throw stub",
             [("stur", "x1, [x29, #-8]"), ("ldur", "x2, [x29, #-8]"),
              ("ldur", "x0, [x2, #7]"), ("cbz", "x0, #0x14"), ("ret", ""),
              ("stur", "x0, [x29, #-8]"), ("bl", "#0x100", throws), ("b", "#0x4")]),
            # The only way back to the top runs through the throw, so the store at the
            # top is never read by a next trip: there is no loop.
            ("a loop only a throw closes",
             [("stur", "x1, [x29, #-8]"), ("ldur", "x2, [x29, #-8]"),
              ("ldur", "x0, [x2, #7]"), ("stur", "x0, [x29, #-8]"), ("cbz", "x0, #0x18"),
              ("ret", ""), ("bl", "#0x100", throws), ("b", "#0x4")])):
        body = lift(rows)
        assert "while (true) {" not in body and "this.field_0x8" in body, (why, body)
        assert "x2.field_0x8" not in body, (why, body)
        assert "goto L_0x4;" in body, (why, body)
    # ...and one that stores something else does forget it: the loop reads its own
    # value back at the top of the next trip, not `this`. So does a register that held
    # the slot's value on the way in, once the loop has changed it, and a loop that moves
    # the frame, whose slots are other addresses by the next trip.
    for why, rows in (
            ("another value",
             [("stur", "x1, [x29, #-8]"), ("bl", "#0x100"), ("ldur", "x2, [x29, #-8]"),
              ("ldur", "x0, [x2, #7]"), ("stur", "x0, [x29, #-8]"), ("cbnz", "x0, #0x4"),
              ("ret", "")]),
            ("its register, changed",
             [("mov", "x3, x1"), ("stur", "x3, [x29, #-8]"), ("mov", "x19, #0"),
              ("ldur", "x2, [x29, #-8]"), ("ldur", "x0, [x2, #7]"),
              ("stur", "x0, [x20, #0xf]"), ("add", "x3, x3, #8"),
              ("stur", "x3, [x29, #-8]"), ("add", "x19, x19, #1"), ("cmp", "x19, #3"),
              ("b.lt", "#0xc"), ("ret", "")]),
            ("the frame moves",
             [("stur", "x1, [x29, #-8]"), ("ldur", "x2, [x29, #-8]"),
              ("ldur", "x0, [x2, #7]"), ("ldr", "x5, [x29, #-8]!"),
              ("cbnz", "x0, #0x4"), ("ret", "")])):
        body = lift(rows)
        # Fresh, not the stale `this.field_0x8`. Read through the name the reload gives
        # the slot now rather than through x2, which read as the value the function came
        # in with (#198).
        assert "this.field_0x8" not in body, (why, body)
        assert re.search(r"var (t\d+) = \(?(?:FP|SP)[^;]*;[\s\S]*?\1\.field_0x8",
                         body), (why, body)
    # The counter of #109 itself, without the CPU the test above needs.
    body = lift([(t.split(" ", 1)[0], t.split(" ", 1)[1] if " " in t else "")
                 for _w, t in _SLOT_LOOP])
    # Still read afresh on every trip rather than folded to a constant. Read through the
    # name the reload gives the slot now, not through x1 (#198).
    assert "(1 + 1)" not in body, body
    m = re.search(r"var (t\d+) = \(?(?:FP|SP)[^;]*;", body)
    assert m and f"if (({m.group(1)} + 1) >= 0xa) {{" in body, body
    # A write-back is judged by slot key, and once the frame moves a key is another
    # address: a register reloaded before the move and stored after it is a new store.
    from jadart.expr import _frame_accesses
    rows = [("ldur", "x2, [x29, #-8]"), ("ldr", "x5, [x29, #-0x10]!"),
            ("stur", "x2, [x29, #-8]"), ("ldur", "x3, [x29, #-8]"),
            ("stur", "x3, [x29, #-8]")]
    got = _frame_accesses([(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)])
    assert [t[4] for t in got if t[4] is not None] == [[False], [True]]


def test_a_loop_rewriting_a_slot_that_held_a_lost_register_still_lifts():
    """Two rules forget the same frame slot at a loop's head. The slot holds x3 as a join
    lost it, and the loop writes x3, so the slot goes with it (#140); the loop also stores
    x6 there and reads it back at the top, so `_loop_rewrites` names it too (#109). The
    second was a `del` on the loop's state after the first had run, and raised KeyError
    out of `lift_function` on this range (#287). Applied first, both forget the slot, and
    the reload in the loop reads the slot afresh rather than the x3 the first trip saw."""
    from jadart.expr import lift_function
    rows = [("b.ne", "#0x20"), ("cbnz", "x1, #0x14"), ("b", "#0x8"), ("b.ge", "#0x1c"),
            ("nop", ""), ("stur", "x3, [x29, #-8]"), ("b.ne", "#0x24"), ("b.ne", "#0x18"),
            ("b", "#0x10"), ("cmp", "x5, x1"), ("ldur", "x5, [x29, #-8]"),
            ("stur", "x6, [x29, #-8]"), ("ldur", "x3, [x29, #-24]"), ("b", "#0xc"),
            ("ret", "")]
    ann = [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)]
    body = "\n".join(lift_function(ann))
    assert "while (true) {" in body, body
    assert re.search(r"var t\d+ = \(FP - 8\)", body), body
    # x3 is the value it came in with on the way from the entry alone: the joins the
    # loop's exits meet at name it, and the loop carries it out to them (#504).
    reads = [ln.strip() for ln in body.splitlines() if re.search(r"\bx3\b", ln)]
    assert all(re.fullmatch(r"(var )?t\d+ = x3;", ln) for ln in reads), body
    loop = body.split("while (true) {")[2:]
    assert loop and not any(re.search(r"\bx3\b", ln) for ln in loop), body


#: The instruction list tools/irfuzz.py --cfg generated when it first fuzzed control flow,
#: kept verbatim because it carries two separate defects at once. Block 0x14 is reachable
#: from nothing (the entry jumps over it to 0x28) and 0x28 is a loop whose only exit is
#: the `cbnz` at 0x40 falling through to 0x44.
_CFG_ASM = [
    ("sub", "x7, x7, x7"), ("add", "x7, x7, #4"), ("mul", "x2, x14, x11"),
    ("add", "x4, x1, x12"), ("b", "#0x28"),
    ("sub", "x2, x2, #0x1b"), ("sub", "x6, x9, x10"), ("sub", "x1, x5, #0xe"),
    ("cbnz", "x13, #0x30"),
    ("orr", "x0, x13, x11"),
    ("sub", "x5, x5, #0x37"), ("sub", "x6, x10, x7"),
    ("sub", "x2, x14, #0x20"), ("and", "x3, x1, x4"), ("add", "x6, x9, x8"),
    ("sub", "x7, x7, #1"), ("cbnz", "x7, #0x28"),
    ("and", "x3, x2, x4"), ("add", "x0, x5, #0x36"), ("mul", "x3, x6, x6"), ("ret", ""),
]


def test_a_loop_exit_writes_the_carried_values_back():
    # _render_loop names each loop-carried register and assigns the name at the BOTTOM of
    # the body. That is the copy for the back edge and only for it: a `break`, a `continue`
    # or a goto out of the loop jumps over it, so the code after the loop read a name one
    # trip behind the register. Here the exiting trip's `sub x5, x5, #0x37` and
    # `sub x7, x7, #1` were both dropped. The code after the loop reads x5 and not x7,
    # and a way out copies a name only where it goes on to read the register (#504).
    from jadart.expr import lift_function
    lines = lift_function(
        [(i * 4, mn, op, "") for i, (mn, op) in enumerate(_CFG_ASM)], arch="arm64")
    # `break` or `goto`: #237 narrowed the loop's node set to the blocks its header
    # dominates, and with the block nothing reaches out of the exit vote this graph leaves
    # by the edge the loop falls out to, which reads as `break` where it read as `goto`.
    # Either jumps over the copy at the bottom of the body, which is what this pins.
    leave = next((i for i, ln in enumerate(lines)
                  if ln.strip().startswith(("goto", "break"))), None)
    assert leave is not None, "\n".join(lines)
    before = [ln.strip() for ln in lines[:leave]]
    # the exiting path has to carry the trip it just ran, not leave it to the back edge
    assert sum(1 for ln in before if ln.startswith("t") and " -= 55;" in ln) >= 1, (
        "the loop exit skipped the update the trip it is leaving had already made\n"
        + "\n".join(lines))


def test_a_loop_names_what_it_computed_over_a_raw_write_it_printed():
    # A register a loop writes is forgotten at its exits and prints as itself, which reads
    # as the last value a printed line put in it: `umulh x7` printed, `add x7, x5, x1`
    # not, and the store after the loop printed `x7` where the machine has `x5 + x1`
    # (#123).
    from jadart.expr import lift_function

    def lift(tail):
        rows = [("mov", "x9, #2"), ("umulh", "x7, x10, x3"), ("add", "x7, x5, x1"),
                ("sub", "x9, x9, #1"), ("tbz", "x9, #63, #0x4")] + tail + [("ret", "")]
        return [ln.strip() for ln in lift_function(
            [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)])]
    body = lift([("stur", "x7, [x2, #95]")])
    # Set where the loop leaves alone: the `umulh` at the head writes x7 before any line
    # reads it, so the copy at the back edge was a dead store (#504).
    assert "umulh x7, x10, x3" in body and body.count("t0 = x5 + x1;") == 1, body
    assert "x2.field_0x60 = t0;" in body, body
    # Read only by a call that prints `(...)`, the name would say nothing: no name.
    body = lift([("ldur", "w2, [x7, #0x13]"), ("bl", "#0x40")])
    assert not any(ln.endswith("= x5 + x1;") for ln in body), body
    # The name starts from the value before the loop: a break that comes before the
    # body writes the register reads that, and an unset name read it as nothing. The
    # loop has to WRITE x7 for any of this to be about it, which it does here with the
    # raw `umulh`: where only the block BEFORE the loop wrote it, the register is not
    # forgotten at the exit and the value is printed where it is read, with no name
    # minted at all (#228).
    from jadart.expr import lift_function
    rows = [("add", "x7, x5, x1"), ("mov", "x9, #2"), ("cbz", "x3, #0x18"),
            ("umulh", "x7, x10, x3"), ("sub", "x9, x9, #1"), ("tbz", "x9, #63, #0x8"),
            ("stur", "x7, [x2, #95]"), ("ret", "")]
    body = [ln.strip() for ln in lift_function(
        [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)])]
    assert "var t0 = x5 + x1;" in body and "x2.field_0x60 = t0;" in body, body
    # Where the body prints no write to it either: bare, the register read as the x7
    # the function came in with (#468).
    rows = [("mov", "x9, #2"), ("add", "x7, x5, x1"), ("sub", "x9, x9, #1"),
            ("tbz", "x9, #63, #0x4"), ("stur", "x7, [x2, #95]"), ("ret", "")]
    body = [ln.strip() for ln in lift_function(
        [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)])]
    assert "t0 = x5 + x1;" in body and "x2.field_0x60 = t0;" in body, body


def test_a_slot_the_loop_does_not_store_to_survives_it():
    # A loop's exit dropped every frame slot where any block of `_loop_nodes` stored to
    # the frame, and those take in the blocks before the loop (#129). So a slot saved at
    # entry read back after the loop as the register it was reloaded into:
    # `_contentWidthFor` compares its first double argument and printed `d1 > t2`, which
    # reads as the second (#157). The exit now drops only the slots the loop's own blocks
    # may have stored to.
    from jadart.expr import lift_function

    def lift(rows):
        # In a frame, as `_contentWidthFor` is, with SP below every slot: where SP - FP
        # is not known, a store through SP may be to any slot (#162). The frame's three
        # instructions move every branch target in the function on by 12 bytes.
        def moved(mn, op):
            if mn == "b" or mn.startswith(("b.", "cb", "tb")):
                rest, _, at = op.rpartition("#")
                return mn, f"{rest}#{int(at, 0) + 12:#x}"
            return mn, op
        frame = [("stp", "x29, x30, [x15, #-0x10]!"), ("mov", "x29, x15"),
                 ("sub", "x15, x15, #0x50")]
        # A call to 0x9200 is one to the stub of the stack check, and noted as that.
        return [ln.strip() for ln in lift_function(
            [(i * 4, mn, op, _STACK_424 if op == "#0x9200" else "")
             for i, (mn, op) in enumerate(frame + [moved(*r) for r in rows])])]

    # `_contentWidthFor`'s shape: the doubles saved, then a stack check whose slow path,
    # laid out after a throw, jumps back past the check. The only back edge comes in past
    # the `brk`, so honouring the trap (#64) leaves no loop, and the slots read as stored.
    check = [("ldr", "x16, [x26, #0x48]"), ("cmp", "x15, x16"), ("b.ls", "#0x44")]
    head = [("stur", "d0, [x29, #-0x18]"), ("stur", "d1, [x29, #-0x20]")]
    body = [("ldur", "x0, [x1, #7]"), ("stur", "x0, [x29, #-0x10]"),
            ("cbz", "x0, #0x38"), ("ldur", "d1, [x29, #-0x18]"),
            ("stur", "d1, [x2, #15]"), ("ldur", "x3, [x29, #-0x10]"),
            ("stur", "x3, [x2, #23]"), ("mov", "x0, #0"), ("ret", "")]
    throw = [("str", "x16, [x15]"), ("bl", "#0x300"), ("brk", "#0")]
    slow = [("bl", "#0x9200"), ("b", "#0x14")]
    out = lift(head + check + body + throw + slow)
    assert "x2.field_0x10 = d0;" in out, out
    # With no loop the slot is not forgotten: the reload reads the value stored, named.
    assert "x2.field_0x18 = x1.field_0x8;" in out, out
    # The throw's call writes x1, which the loop carries for it; the slot saved from x1
    # holds it all the same.
    out = lift([head[0], ("stur", "x1, [x29, #-8]")] + check + body[:5]
               + [("ldur", "x3, [x29, #-8]")] + body[6:] + throw + slow)
    assert "x2.field_0x10 = d0;" in out and "x2.field_0x18 = x1;" in out, out
    # The store in the throw's block is on the path that throws, which the trap ends: it
    # never reaches the read on the way out, so the slot still reads as the entry double.
    out = lift(head + check + body + [("stur", "d16, [x29, #-0x18]")] + throw[1:] + slow)
    assert "x2.field_0x10 = d0;" in out, out

    # A loop of its own, counting down in x9: the slot at -0x20 holds d0 from before it.
    # It is read back from the register file it was stored from (#165).
    def counted(*inside, before=(("stur", "d0, [x29, #-0x20]"),)):
        r = "d6" if any(op[:1] == "d" for _m, op in before if "#-0x20" in op) else "x6"
        rows = list(before) + [("mov", "x9, #3")] + list(inside)
        rows += [("sub", "x9, x9, #1"), ("cbnz", "x9, #%#x" % (4 * (len(before) + 1))),
                 ("ldur", f"{r}, [x29, #-0x20]"), ("stur", f"{r}, [x2, #15]"),
                 ("ret", "")]
        return lift(rows)

    def kept(*inside, **kw):
        out = counted(*inside, **kw)
        return "x2.field_0x10 = d0;" in out
    assert kept(("add", "x5, x5, #1"))                     # it stores nothing
    assert kept(("ldur", "x5, [x29, #-0x20]"))             # it reads it
    assert kept(("stur", "x5, [x29, #-0x18]"))             # the slot above
    assert kept(("stur", "x5, [x29, #-0x28]"))             # the slot below
    assert kept(("stur", "w5, [x29, #-0x24]"))             # 4 bytes, ending below it
    assert kept(("stp", "q5, q6, [x29, #-0x40]"))          # 32 bytes up to it
    assert kept(("str", "x5, [x15]"))                      # the outgoing area
    assert not kept(("stur", "d5, [x29, #-0x20]"))         # the slot itself
    assert not kept(("stur", "w5, [x29, #-0x1c]"))         # its top half
    assert not kept(("stur", "w5, [x29, #-0x22]"))         # straddling its bottom
    assert not kept(("stp", "d5, d6, [x29, #-0x28]"))      # a pair over it
    assert not kept(("stp", "q5, q6, [x29, #-0x30]"))      # 32 bytes over it
    assert not kept(("str", "x5, [x29, x7]"))              # a place not known
    assert not kept(("str", "x5, [x9], x10"))              # an update not read
    assert not kept(("str", "x5, [x29, #-8]!"))            # the frame moves
    assert not kept(("add", "x29, x29, #0x10"))            # and so
    assert not kept(("add", "x9, x29, #0x10"), ("str", "x5, [x9]"))   # its address out
    # The blocks with a trap or a throw can be asked for before any trip is.
    from jadart.cfg import build_cfg
    from jadart.expr import Lifter
    rows = [("stur", "d0, [x29, #-0x20]"), ("mov", "x9, #3"), ("sub", "x9, x9, #1"),
            ("cbnz", "x9, #0x8"), ("ret", "")]
    blocks, entry = build_cfg([(i * 4, m, o, "") for i, (m, o) in enumerate(rows)],
                              traps=())
    lifter = Lifter(blocks, entry=entry)
    assert lifter._ended_blocks() == set() and lifter._trip_nodes(8) == {8}
    # A slot a q register filled is 16 bytes, and a store over its top half drops it.
    def wide(store):
        return lift([("stur", "q0, [x29, #-0x20]"), ("mov", "x9, #3"), store,
                     ("sub", "x9, x9, #1"), ("cbnz", "x9, #0x8"),
                     ("ldur", "q1, [x29, #-0x20]"), ("stur", "q1, [x2, #15]"),
                     ("ret", "")])
    # The store moves sixteen bytes and says so (#209). Where the loop dropped the slot
    # the reload now names the read as well, rather than keeping q1, which the printed
    # body never assigns; where the slot survives, q0 IS what it holds, the register the
    # function came in with, and that reads right. The read it names is of the q0 the
    # header writes back before the loop, all sixteen bytes of it (#582).
    assert ["(FP - 32).field16_0x0 = q0;", "var t1 = (FP - 32).field16_0x0;",
            "x2.field16_0x10 = t1;"] == [
        l for l in wide(("stur", "x5, [x29, #-0x18]")) if "field16" in l]
    assert "x2.field16_0x10 = q0;" in wide(("stur", "x5, [x29, #-0x10]"))
    assert "x2.field16_0x10 = q0;" in wide(("stur", "x5, [x29, #-0x28]"))
    # The outgoing area goes whatever the loop does: a call in it takes what was pushed,
    # and the call after it printed the 7 for its arguments.
    out = lift([("mov", "x5, #7"), ("str", "x5, [x15]"), ("mov", "x9, #3"),
                ("bl", "#0x100"), ("sub", "x9, x9, #1"), ("cbnz", "x9, #0xc"),
                ("bl", "#0x200"), ("ret", "")])
    assert out[-1] == "return sub_0x200(...);", out
    for inside in (("add", "x8, x8, #1"), ("str", "x6, [x15, #8]")):
        out = lift([("str", "x5, [x15, #8]"), ("mov", "x9, #3"), inside,
                    ("sub", "x9, x9, #1"), ("cbnz", "x9, #0x8"), ("ldr", "x7, [x15, #8]"),
                    ("stur", "x7, [x2, #15]"), ("ret", "")])
        # The slot is gone, so the reload says the read rather than keeping x7, which
        # read as the value the function came in with (#198).
        # Anchored to the frame the function was entered with, not spelled off the live
        # SP: this shape's frame is 0x50, so the read 8 above SP is FP - 72, and it stays
        # that whatever the loop did to SP in between (#207).
        m = [re.fullmatch(r"var (t\d+) = \(FP - 72\)\.field_0x0;", l) for l in out]
        named = next((g.group(1) for g in m if g), None)
        assert named and f"x2.field_0x10 = {named};" in out, out
    # A text that reads memory goes where the loop stores to memory or calls, and one
    # that names a register where the loop writes it.
    field = (("ldur", "x4, [x1, #7]"), ("stur", "x4, [x29, #-0x20]"))
    out = counted(("add", "x5, x5, #1"), before=field)
    assert "x2.field_0x10 = x1.field_0x8;" in out, out
    out = counted(("stur", "x5, [x1, #7]"), before=field)
    # The store took the slot, and the reload after the loop is still to come, so the
    # read is named where it is saved, as across a call (#481); the reload read the
    # frame raw before.
    assert out[0] == "var t0 = x1.field_0x8;" and out[-2] == "x2.field_0x10 = t0;", out
    # Across a call it has a name from before the loop (_slot_crossings), which holds.
    out = counted(("bl", "#0x100"), before=field)
    # x2 is what the call left (#743).
    assert out[0] == "var t0 = x1.field_0x8;" and "t2.field_0x10 = t0;" in out, out
    assert "t2 = x2_unknown;" in out, out
    # Where the register is written between the store and the loop, its text is still what
    # the function came in with, as no line sets x2: what was loaded since is spelled as
    # the field it is, and not as a second x2 (#140).
    out = counted(("add", "x8, x8, #1"), before=(
        ("add", "x4, x2, #1"), ("stur", "x4, [x29, #-0x20]"), ("ldur", "x2, [x2, #7]")))
    assert "x2.field_0x8.field_0x10 = x2 + 1;" in out, out
    reg = (("stur", "x5, [x29, #-0x20]"),)
    assert "x2.field_0x10 = x5;" in counted(("add", "x7, x7, #1"), before=reg)
    out = counted(("add", "x5, x5, #1"), before=reg)
    # The loop reassigns x5, so the slot goes and the reload spells the x5 it held
    # (#196): the loop carries its own name, so nothing printed assigns x5.
    assert "x2.field_0x10 = x5;" in out, out

    # A loop's own stack check: its slow path, laid out after the `ret`, is a block
    # nothing reaches that jumps into the body, which could be a handler the graph has
    # no edge into. It is the check's, so its stub hands every register back and
    # touches no field; a path that does more is no cut and prints (#509), and its
    # call writes d0 and may write a field, as any call in the loop.
    def checked(*slow, before=(("stur", "d0, [x29, #-0x20]"),), check=True):
        n = len(before)
        r = "d6" if any(op[:1] == "d" for _m, op in before if "#-0x20" in op) else "x6"
        test = [("ldr", "x16, [x26, #0x48]"), ("cmp", "x15, x16"),
                ("b.ls", "#%#x" % (4 * (n + 9)))] if check else [("nop", "")] * 3
        return lift(list(before) + [("mov", "x9, #3")] + test + [
            ("sub", "x9, x9, #1"),
            ("cbnz", "x9, #%#x" % (4 * (n + 1))), ("ldur", f"{r}, [x29, #-0x20]"),
            ("stur", f"{r}, [x2, #15]"), ("ret", "")]
            + [(mn, "#%#x" % (4 * (n + 4)) if mn == "b" else op) for mn, op in slow])
    quiet, busy = [("bl", "#0x9200"), ("b", "")], [("bl", "#0x200"), ("mov", "x9, #1"),
                                                    ("b", "")]
    assert "x2.field_0x10 = d0;" in checked(*quiet)
    assert _reads_frame(checked(*busy), "x2.field_0x10")
    assert _reads_frame(checked(*quiet, check=False), "x2.field_0x10")
    # Nor does one that jumps to the head itself, whether it calls or stores.
    for odd in ([("bl", "#0x200"), ("mov", "x9, #1")], [("stur", "d9, [x29, #-0x20]")]):
        out = lift([("stur", "d0, [x29, #-0x20]"), ("mov", "x9, #3"),
                    ("sub", "x9, x9, #1"), ("cbnz", "x9, #0x8"),
                    ("ldur", "d6, [x29, #-0x20]"), ("stur", "d6, [x2, #15]"), ("ret", "")]
                   + odd + [("b", "#0x8")])
        assert _reads_frame(out, "x2.field_0x10"), out
    field = (("ldur", "w4, [x20, #0xb]"), ("stur", "x4, [x29, #-0x20]"))
    assert "x2.field_0x10 = x20.field_0xc;" in checked(*quiet, before=field)
    out = checked(*busy, before=field)
    assert out[0] == "var t0 = x20.field_0xc;" and "t2.field_0x10 = t0;" in out, out
    assert any(ln.endswith("= sub_0x200(...);") for ln in out), out

    # And on the clean fixture.
    _needs_capstone()
    import jadart
    body = [ln.strip() for ln in jadart.decompile(CLEAN, "0x161360")[0]["body"]]
    assert "if (d0 > t2) {" in body and "t5 = d0;" in body, body


def test_a_store_through_a_base_the_loop_wrote_names_it_unknown():
    """A store whose base register the loop writes goes through a name (#208).

    After the loop the machine holds what the last trip put in that register, while the
    register's own name says the value the function came in with, so the store writes a
    field of the wrong object. Same rule as #206's at the other map and #216's at the
    other end: a fallback must not borrow a name that already means something. 39 stores
    on each fixture.

    A register written BEFORE the loop is not this, and the cases below hold it: it
    holds what that block put in it, which its own name says correctly (#228).

    A register only a call inside the loop clobbered was left out too, and read as the
    entry's after the loop: see test_a_register_a_call_in_a_loop_spoils (#743).
    """
    from jadart.expr import lift_function

    def lift(rows):
        return [ln.strip() for ln in lift_function(
            [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)])]

    # The loop loads x2 every trip, and the store after it is based on x2.
    got = lift([("mov", "x9, #3"), ("ldur", "x2, [x1, #7]"), ("sub", "x9, x9, #1"),
                ("cbnz", "x9, #0x4"), ("stur", "x5, [x2, #0xb]"), ("ret", "")])
    # It was a name with no value, `var t1;`. The loop now sets one to what each trip
    # loads, and the store goes through that (#468), on the way out alone: each trip
    # loads x2 before it reads it, so a copy at the back edge is a dead store (#504).
    assert "var t1;" not in got and got.count("t0 = x1.field_0x8;") == 1, got
    assert "t0.field_0xc = x5;" in got, got
    # A loop that only calls leaves in x2 what the call did, and it is no entry value
    # (#743).
    called = lift([("mov", "x9, #3"), ("bl", "#0x100"), ("sub", "x9, x9, #1"),
                   ("cbnz", "x9, #0x4"), ("stur", "x5, [x2, #0xb]"), ("ret", "")])
    assert "t1.field_0xc = t2;" in called, called
    assert "t1 = x2_unknown;" in called and "t2 = x5_unknown;" in called, called
    # A write BEFORE the loop keeps it too: x2 holds what that line put there.
    before = lift([("ldur", "x2, [x1, #7]"), ("mov", "x9, #3"), ("add", "x8, x8, #1"),
                   ("sub", "x9, x9, #1"), ("cbnz", "x9, #0x8"),
                   ("stur", "x5, [x2, #0xb]"), ("ret", "")])
    assert any(ln.endswith(".field_0xc = x5;") and not ln.startswith("var") for ln in
               before), before
    assert not any(ln == "var t1;" for ln in before), before
    # A register the loop carries is named by the carry, not by this: it has a value.
    walked = lift([("mov", "x9, #3"), ("ldur", "x2, [x2, #7]"), ("sub", "x9, x9, #1"),
                   ("cbnz", "x9, #0x4"), ("stur", "x5, [x2, #0xb]"), ("ret", "")])
    assert "var t0 = x2;" in walked, walked
    assert "t0.field_0xc = x5;" in walked, walked


def test_a_break_out_of_two_loops_writes_both_loops_names_back():
    """A break that leaves more than one loop makes every loop it leaves carry the
    register, not just the innermost (#176, from #123).

    The shape is #176's own: two loops, and two conditional exits out of the inner one
    that the structurer turns into breaks out of both. x7 is written before the loops by
    an instruction the lifter models and does not print, and again inside the inner loop
    by a raw line. On the path that breaks before the raw line the machine holds the
    first value, and the store after both loops printed a bare `x7`, which under the
    printed body rule reads as the value the function came in with.

    The hazard WAS recorded, against the inner loop, and the inner loop named it; the
    outer loop had still forgotten the register, so the code after both read it bare, the
    name had no reader, and `_lift_function` dropped the carry and walked again without
    it. Recording the hazard against every loop the break leaves is what makes the second
    walk's fix stick.
    """
    from jadart.expr import lift_function

    rows = [("add", "x7, x5, x1"), ("mov", "x9, #2"), ("mov", "x10, #3"),
            ("cbz", "x3, #0x34"), ("umulh", "x7, x6, x1"), ("cbz", "x4, #0x34"),
            ("sub", "x10, x10, #1"), ("cbnz", "x10, #0xc"),
            ("sub", "x9, x9, #1"), ("cbnz", "x9, #0x8"), ("ret", ""), ("ret", ""),
            ("ret", ""), ("stur", "x7, [x2, #95]"), ("ret", "")]
    got = [ln.strip() for ln in lift_function(
        [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)])]
    # The unprinted write is named before the loops, and the store reads that name and
    # not the register. Which name it is depends on the numbering, so the test reads the
    # store line and checks what it names.
    store = next(ln for ln in got if ln.startswith("x2.field_0x60 = "))
    named = store[len("x2.field_0x60 = "):-1]
    assert re.fullmatch(r"t\d+", named), store
    # ...through the name the outer loop's head is entered by, as the inner loop's
    # second exit is a goto back to that head that comes round through its label
    # (#504). Main set the name again from x5 + x1 there, and on the CPU all 40
    # entry states declined where these agree.
    init = next(ln for ln in got if ln.startswith(f"var {named} = "))
    assert f"{init[len(f'var {named} = '):-1]} = x5 + x1;" in got, got
    # The inner loop assigns it from x7 on each way out, after the raw line that wrote
    # x7, and the outer loop carries it on to the store.
    assert sum(1 for ln in got if re.fullmatch(r"t\d+ = x7;", ln)) >= 2, got
    assert f"{named} = t" in "\n".join(got), got


def test_a_register_a_loop_wrote_is_stored_by_a_later_loop_with_a_stack_check():
    """The rows of #485. The first loop sets x12 to 7 on each trip and the second, which
    opens with a stack check, stores it. The check's slow path is `bl` to the stub that
    keeps every register and `b` back, and a block's writes gave that `bl` the volatile
    set, as any call's. So the second loop carried x12, the store read the carried name,
    which then went back to `x12`, and nothing had seen a read of the register the first
    loop dropped: it set no name, and the store printed the x12 the function came in
    with, where an arm64 CPU stores 7 on each entry state the first loop runs on."""
    got = _lift_485("mov x2, #7\nmov x7, #0\nmov x9, #5\nmov x11, #4\nand x3, x3, #3\n"
                    + _FIRST_485 % "and x12, x2, #0xff" + _second_485(
                        _STORE_485 + "ldur x7, [x8, #7]\n",
                        "orr x10, x5, #0xf\nadd x0, x10, x10\n"))
    assert got[:2] == ["var t0 = x12;", "var t1 = 0;"] and "t0 = 7 & 255;" in got, got
    assert "x8.field_0x18 = t0;" in got and not any("x12" in ln for ln in got[1:]), got


def test_a_register_a_loop_wrote_keeps_its_name_in_a_loop_with_a_stack_check():
    """The same with `mov x12, #7` and nothing else: the second loop, which does not
    write x12, reads the name the first one sets, as it does with no check (#485)."""
    want = ["var t0 = x12;", "var t1 = 0;", "while (true) {",
            "if (t1 >= (x4 & 3)) break;", "t0 = 7;", "t1 += 1;", "}", "var t2 = 0;",
            "while (true) {", "if (t2 < 1) {", "x8.field_0x18 = t0;", "} else {",
            "break;", "}", "t2 += 1;", "}", "return x0;"]
    first = _FIRST_485 % "mov x12, #7"
    assert _lift_485(first + _second_485(_STORE_485)) == want
    # The write barrier's stub gives the registers back as well.
    assert _lift_485(first + _second_485(_STORE_485, slow="WB")) == want
    # A type-testing stub hands back x0, x1, x2 and x8 and no more: x2 keeps the name,
    # and x12 is still one the second loop may have changed. The second loop's count
    # in x5 is one it loses, so the check it stands under prints, and past it the
    # count is a name no row sets (#510).
    got = _lift_485(_FIRST_485 % "mov x2, #7"
                    + _second_485("stur x2, [x8, #0x17]\n", slow="TTS"))
    assert got[:1] == ["var x5_unknown;"] and got[1:8] == ["var t0 = x2;"] + want[1:7]
    assert got[8:] == ["var t2 = 0;", "while (true) {", "var t4 = t2;",
                       "if (SP u<= THR.field_0x48) {", "t4 = x5_unknown;", "}",
                       "if (t4 < 1) {",
                       "x8.field_0x18 = t0;", "} else {", "break;", "}",
                       "t2 = t4 + 1;", "}", "return x0;"], got
    # x12 is one the stub loses. The second loop carries the name the first one set,
    # and past the check the store reads it, a name no row sets on the slow path. It
    # read the bare x12, the first loop's write gone with it.
    got = _lift_485(first + _second_485(_STORE_485, slow="TTS"))
    assert "var t0 = x12;" in got and "var t2 = t0;" in got, got
    at = got.index("if (SP u<= THR.field_0x48) {")
    assert got[at - 2:at + 4] == ["var t6 = t2;", "var t7 = t3;",
                                  "if (SP u<= THR.field_0x48) {", "t6 = x12_unknown;",
                                  "t7 = x5_unknown;", "}"], got
    assert "x8.field_0x18 = t6;" in got and "x8.field_0x18 = x12;" not in got, got


def test_a_register_a_loop_wrote_keeps_its_name_after_a_loop_with_a_stack_check():
    """Read after the second loop, the first walk did see the read and the second gave
    x12 its name. The exit of the loop with the check then forgot every register its
    blocks write, the stub's call counted, so the store read a bare x12 again, the name
    had no reader and the walk took it back (#485)."""
    got = _lift_485(_FIRST_485 % "mov x12, #7" + _second_485(after=_STORE_485))
    assert got[:2] == ["var t0 = x12;", "var t1 = 0;"] and "t0 = 7;" in got, got
    assert got[-2:] == ["x8.field_0x18 = t0;", "return x0;"], got
    # A value set before a loop with a check is the value after it.
    got = _lift_485("mov x12, #7\n" + _second_485(after=_STORE_485))
    assert got[-2:] == ["x8.field_0x18 = 7;", "return x0;"], got


def test_a_register_the_innermost_of_three_loops_writes_keeps_its_name_after_all():
    """Three loops, each inside the last, and the innermost writes x2, which the
    return reads. The middle loop's exit moved the outer header's mark for x2 to the
    value the middle loop left, so the outer loop's exit took the register for one no
    loop had touched, did not carry it, and the return read the x2 the function came
    in with, where an arm64 CPU reads what the last inner trip left (#485)."""
    got = _lift_485("mov x2, #4\nand x3, x3, #3\nand x4, x4, #3\nmov x5, #0\nL2:\n"
                    "cmp x5, x4\nb.ge L3\nmov x6, #0\nL4:\ncmp x6, x3\nb.ge L5\n"
                    "and x13, x13, #3\nL6:\ncmp x13, #4\nb.ge L7\nadd x2, x11, x5\n"
                    "add x13, x13, #1\nb L6\nL7:\nadd x6, x6, #1\nb L4\nL5:\n"
                    "add x5, x5, #1\nb L2\nL3:\nadd x0, x2, x2\nret\n")
    assert re.fullmatch(r"return (t\d+) \+ \1;", got[-1]), got
    assert not any(re.search(r"\bx2\b", ln) for ln in got), got


def test_a_loop_count_in_x17_past_a_cut_stack_check_reads_a_name_no_row_sets():
    """The counting loop with x17 its count. The stub on the slow path of its stack
    check may write x17, and the walk never walks that path, so the rows after the
    check read the count from before it: `if (x17 >= x19) {` and `t0 = x17 + 1;`.
    They read a name no row sets now, as past the stub in line (#509)."""
    got = _lift_485(_checks_485(_count_505(17)))
    assert got[0] == "var x17_unknown;", got
    assert not any(ln.startswith("x17_unknown = ") for ln in got), got
    assert "if (x17_unknown >= x19) {" in got and "t0 = x17_unknown + 1;" in got, got
    assert not any(re.search(r"\bx17\b", ln) for ln in got), got


def test_a_loop_count_in_x17_past_a_write_barrier_reads_a_name_no_row_sets():
    """The counting loop with x17 its count and a write barrier in it. The stub may
    write x17, so the row after the stub adds 1 to a name no row sets. It printed
    `t0 = x17 + 1;`, the value from before the stub (#508). The stub of the loop's
    stack check may write x17 as well, so the test under the label reads another such
    name, where it read x17 bare (#509)."""
    got = _lift_485(_checks_485(_count_505(17, row="bl WB\n")))
    assert "if (x17_unknown >= x19) {" in got and "if (t0 >= x19) break;" not in got, got
    assert "t0 = x17_unknown_2 + 1;" in got, got
    assert not any(re.search(r"\bx17\b", ln) for ln in got), got
    assert got[:2] == ["var x17_unknown;", "var x17_unknown_2;"], got
    assert not any(re.match(r"x17_unknown(_2)? = ", ln) for ln in got), got
    assert "} else {" not in got[:got.index("while (true) {") + 3], got


def test_a_copy_of_a_register_a_loop_wrote_keeps_its_name_past_a_write_to_it():
    """`mov x1, x2; mov x2, x5` after a loop that wrote x2 leaves the loop's value in
    x1 under the spelling `x2`, and the write cleared the mark on x2, so the call
    printed `sub_0x100(x2, x5)`, the store `x3.field_0x8 = x2;` and a branch in a
    later block `if (x2 == 0)`, each on the x2 the function came in with. Named, a
    call's list with a lost register beside it printed that for the first time
    where it had been `(...)` (#468). So too past a loop that a slot enters holding a
    read of memory and that stores to another field, where the list was `...` and the
    branch read `?`."""
    loop = [("and", "x2, x4, #1"), ("sub", "x7, x7, #1"), ("cbnz", "x7, #0x0")]
    copy = [("mov", "x1, x2"), ("mov", "x2, x5")]
    two = dict(arity=lambda pc: 2)
    got = _lift_rows(loop + copy + [("bl", "#0x100"), ("ret", "")], **two)
    assert "t0 = x4 & 1;" in got and got[-1] == "return sub_0x100(t0, x5);", got
    got = _lift_rows(loop + [("add", "x2, x2, #1")] + copy
                     + [("bl", "#0x100"), ("ret", "")], **two)
    assert got[-1] == "return sub_0x100(t0 + 1, x5);", got
    got = _lift_rows(loop + copy + [("stur", "x1, [x3, #7]"), ("mov", "x0, x2"),
                                    ("ret", "")])
    assert got[-2:] == ["x3.field_0x8 = t0;", "return x5;"], got
    got = _lift_rows(loop + [("mov", "x1, x2"), ("mov", "x2, #9"),
                             ("cbnz", "x1, #0x1c"), ("mov", "x4, #5"),
                             ("add", "x0, x4, x2"), ("ret", "")])
    assert got[-5:] == ["var t2 = x4;", "if (t0 == 0) {", "t2 = 5;", "}",
                        "return t2 + 9;"], got
    unsure = [("ldur", "x7, [x1, #7]"), ("stur", "x7, [x29, #-8]"),
              ("add", "x2, x4, #8"), ("ldur", "x7, [x29, #-8]"),
              ("stur", "x7, [x1, #15]"), ("sub", "x9, x9, #1"), ("cbnz", "x9, #0x8")]
    got = _lift_rows(unsure + copy + [("bl", "#0x100"), ("ret", "")], **two)
    assert "t0 = x4 + 8;" in got and got[-1] == "return sub_0x100(t0, x5);", got
    got = _lift_rows(unsure + [("mov", "x3, x2"), ("mov", "x2, #9"),
                               ("cbnz", "x3, #0x2c"), ("mov", "x4, #5"),
                               ("add", "x0, x4, x2"), ("ret", "")])
    assert got[-5:] == ["var t2 = x4;", "if (t0 == 0) {", "t2 = 5;", "}",
                        "return t2 + 9;"], got


def test_a_jump_past_the_end_of_a_loop_does_not_take_what_its_breaks_left_in_a_slot():
    """Each break of the loop leaves its name t0 the x4 that the slot holds, so past the
    end of the loop the slot reads as t0 (#572). The branch at 0x8 leaves the loop to
    further on with x0 in t0, and the reload there printed `return t0;` for the x4 the
    slot still holds. Where every way on goes past the end of the loop, the name
    stays."""
    loop = [("stur", "x4, [x29, #-0x20]"), ("ldur", "x4, [x29, #-0x20]"),
            ("cbz", "x3, #0x18"), ("ldur", "x0, [x29, #-0x20]"), ("cbnz", "x10, #4")]
    got = _lift_rows(loop + [
        ("ldur", "x5, [x29, #-0x20]"), ("mov", "x4, x0"), ("cbnz", "x5, #0x20"),
        ("ldur", "x0, [x29, #-0x20]"), ("ret", "")])
    assert "break L_0x18;" in got and got[-1] == "return x4;", got
    loop[2] = ("nop", "")
    got = _lift_rows(loop + [
        ("cbz", "x5, #0x1c"), ("stur", "x0, [x1, #7]"), ("stur", "x0, [x1, #15]"),
        ("ldur", "x0, [x29, #-0x20]"), ("ret", "")])
    assert got[-2:] == ["x1.field_0x10 = t0;", "return t0;"], got


def test_a_loop_that_stores_to_memory_names_what_the_code_after_it_reads():
    """The slot enters the loop holding a read of memory and a trip stores to memory.
    Such a loop set no name for a register only the code after it reads, and that code
    printed the bare `x2`, the value the function came in with, where every trip had
    set it to x4 + 8. So too where the store is to the field the slot's text reads: the
    read is named where it was saved, and the reload past the loop has that name."""
    from unittest import mock
    from jadart.expr import Lifter

    def lift(field, *after):
        return _lift_rows([
            ("ldur", "x7, [x1, #7]"), ("stur", "x7, [x29, #-8]"), ("add", "x2, x4, #8"),
            ("ldur", "x6, [x29, #-8]"), ("stur", f"x3, [x1, #{field}]"),
            ("sub", "x9, x9, #1"), ("cbnz", "x9, #0x8"), *after, ("ret", "")])
    for field in (7, 15):
        got = lift(field, ("mov", "x0, x2"))
        assert "t0 = x4 + 8;" in got and got[-1] == "return t0;", got
        got = lift(field, ("stur", "x2, [x1, #0x17]"))
        assert "t0 = x4 + 8;" in got and got[-2] == "x1.field_0x18 = t0;", got
    after = ("mov", "x0, x6")
    got = lift(7, after)
    assert got[0] == "var t0 = x1.field_0x8;", got
    assert "t1 = t0;" in got and got[-1] == "return t1;", got
    # Where no walk gets to name the read, no line can say what x6 holds.
    with mock.patch.object(Lifter, "_slot_crossings", _no_crossings(Lifter)):
        got = lift(7, after)
    assert got[0] == "var x6_unknown;" and got[-1] == "return x6_unknown;", got


def _no_crossings(lifter):
    """`_slot_crossings` that works out the slots' liveness and finds none to name."""
    asked = lifter._slot_crossings

    def none(self):
        asked(self)
        return frozenset()
    return none


def test_a_throw_out_of_two_loops_writes_the_name_of_neither_back():
    """A branch out of an inner loop to a block that throws leaves the outer loop too.
    As a goto it made the inner loop's name one declared above the body, for the label
    to read. In place the throw reads the name where the loop declares it, and neither
    loop writes anything back (#424)."""
    rows = [("mov", "x2, #0"), ("cmp", "x2, x3"), ("b.ge", "#0x1038"), ("mov", "x5, #0"),
            ("cmp", "x5, x4"), ("b.ge", "#0x1030"), ("cmp", "x5, x6"),
            ("b.hs", "#0x1040"), ("add", "x5, x5, x2"), ("add", "x5, x5, #1"),
            ("b", "#0x1010"), ("brk", "#0"),
            ("add", "x2, x2, #1"), ("b", "#0x1004"), ("mov", "x0, x2"), ("ret", ""),
            ("mov", "x0, x5"), ("bl", "#0x9000", _THROW_424)]
    body = _lift_noted(rows)
    assert body[:8] == ["var t0 = 0;", "while (true) {", "if (t0 < x3) {", "var t1 = 0;",
                        "while (true) {", "if (t1 < x4) {", "if (t1 u>= x6) {",
                        "throw t1;"], body
    assert body[-2:] == ["return t0;", "L_0x102c:"], body
    assert not any("goto" in ln or ln == "L_0x1040:" for ln in body), body


def test_a_throw_printed_in_a_loop_names_a_register_the_loop_writes():
    """A guard: a register a loop writes and does not carry, read by a throw out of
    the loop, is forgotten at the header, and the goto to the throw's label was where
    that read was seen, so the loop carried it under a name. Printed in place, with
    no goto, the throw read x2 bare, the value the function came in with, where the
    CPU throws with the 6 or the `x4 & 3` the loop put there: `^ x2 << 6` for
    `^ t0 << 6`. The read is recorded where the throw leaves the loop (#424)."""
    rows = [("mov", "x2, #6"), ("mov", "x9, #0"), ("mov", "x10, #7"),
            ("and", "x3, x3, #3"), ("and", "x4, x4, #3"), ("add", "x11, x13, #3"),
            ("mov", "x5, #0"), ("cmp", "x5, x3"), ("b.ge", "#0x1040"),
            ("cmp", "x13, #17"), ("b.le", "#0x1048"), ("tbnz", "x5, #1, #0x1074"),
            ("and", "x2, x4, #3"), ("tbnz", "x9, #5, #0x1040"), ("add", "x5, x5, #1"),
            ("b", "#0x101c"), ("add", "x0, x7, x6"), ("ret", ""),
            ("ldur", "x14, [x8, #15]"), ("add", "x0, x14, x3"),
            ("eor", "x0, x0, x7, lsl #8"), ("sub", "x0, x0, x5"), ("add", "x0, x0, x7"),
            ("eor", "x0, x0, x5"), ("add", "x0, x0, x13, lsl #5"),
            ("sub", "x0, x0, x10, lsl #6"), ("eor", "x0, x0, x2, lsl #6"),
            ("add", "x0, x0, x13, lsl #6"), ("bl", "#0x9000", _THROW_424),
            ("add", "x0, x5, x9"), ("eor", "x0, x0, x9"), ("add", "x0, x0, x3"),
            ("add", "x0, x0, x12, lsl #8"), ("eor", "x0, x0, x4"),
            ("sub", "x0, x0, x9, lsl #8"), ("sub", "x0, x0, x11"),
            ("add", "x0, x0, x13"), ("bl", "#0x9000", _THROW_424)]
    body = _lift_noted(rows)
    throw = [ln for ln in body if ln.startswith("throw") and "<< 6" in ln]
    assert len(throw) == 1 and "x2" not in throw[0], body
    assert "var t0 = 6;" in body and "t0 = x4 & 3 & 3;" in body, body
    assert throw[0].endswith("^ t0 << 6) + (x13 << 6);"), body


def test_a_loop_reads_x17_at_its_head_as_a_stack_check_in_it_may_leave_it():
    """x17 is set to 7 before a loop and added at the loop's head, and the loop's
    stack check comes after the add. On a second trip x17 is what the stub left. No
    row of the loop writes it, so the loop carried nothing for it and printed
    `t2 += 7;` for every trip. The walk forgets x17 at the cut check, so the loop
    carries it and sets it there to a name no row sets (#509)."""
    got = _lift_485("mov x17, #7\nmov x5, #0\nmov x6, #0\nand x19, x19, #3\nL1:\n"
                    "add x6, x6, x17\ncmp x5, x19\nb.ge LX\n" + _CHECK_509
                    + "add x5, x5, #1\nb L1\nLX:\nmov x0, x6\nret\nLS:\nbl SOVF\nb LB\n")
    assert got[:2] == ["var x17_unknown;", "var t0 = 7;"], got
    assert "t0 = x17_unknown;" in got, got
    assert "var t4 = t2 + t0;" in got and "t2 += t0;" in got, got
    assert not any(ln.startswith("t3 = ") or "7;" in ln for ln in got[2:]), got


def test_a_field_read_above_a_loop_is_one_name_at_a_label_a_store_also_reaches():
    """x11 is read from a field above a loop that stores nothing. A goto out of the
    loop and the way past a store after it meet at a label, and the label drops every
    value spelled as a read of memory, as the store may have changed what that text
    means on one way in. So the rows under it read the register, `return t1 + x11;`,
    the x11 the function came in with. The load was made before the two ways parted:
    named above the loop it is one name on both, whatever the store writes, the field
    that was read included (#506)."""
    for store in ("stur x12, [x3, #0x33]\n", "stur x12, [x5, #0x17]\n",
                  "stur x12, [x3, #0x17]\n"):
        for on in (True, False):
            got = _lift_485(_checks_485(_LABEL_506 % store, on))
            assert got[:3] == ["var t2;", "var t0 = x3.field_0x18;", "var t1 = 0;"], got
            assert "if (t1 < t0) {" in got and "return t2 + t0;" in got, got
            assert not any(re.search(r"\bx11\b", ln) for ln in got), got
    # With no store on the way there the label drops nothing, and the read stays
    # where it is used.
    for on in (True, False):
        got = _lift_485(_checks_485(_LABEL_506 % "add x12, x12, #1\n", on))
        assert "if (t0 < x3.field_0x18) {" in got, got
        assert "return t1 + x3.field_0x18;" in got, got


def test_a_field_read_named_above_a_loop_is_one_the_label_reads_and_the_loop_keeps():
    """Only what the label reads is named: a second field the loop alone compares with
    stays a read in the loop. A register the loop counts in is named by the loop, from
    the field it starts at, and not a second time. And a loop that runs on into a
    later loop that stores names nothing: the later loop names the read above itself,
    as it did (#506)."""
    two = ("ldur x11, [x3, #0x17]\nldur x6, [x3, #0x1f]\nmov x12, #0\nL1:\nCHECK\n"
           "cmp x12, x11\nb.ge LX\ncmp x12, x6\nb.ge LJ\nadd x12, x12, #2\nb L1\nLX:\n"
           "stur x12, [x3, #0x33]\nLJ:\nadd x0, x12, x11\ncbz x4, LT\nret\n"
           "LT:\nbl THROW\n")
    count = (_LABEL_506 % "stur x12, [x3, #0x33]\n").replace(
        "mov x12, #0\n", "ldur x12, [x3, #0x1f]\n")
    row = ("ldur x11, [x3, #0x17]\nand x4, x4, #7\nmov x12, #0\nL1:\nCHECK\n"
           "cmp x12, x11\nb.ge L2\nadd x12, x12, #2\nb L1\nL2:\ncmp x12, x4\nb.ge LE\n"
           "stur x12, [x3, #0x33]\nadd x12, x12, x11\nb L2\nLE:\nadd x0, x12, x11\n"
           "cbz x4, LT\nret\nLT:\nbl THROW\n")
    import jadart.expr as expr
    init, made = expr.Lifter.__init__, [0]

    def counted_init(self, *args, **kw):
        made[0] += 1
        return init(self, *args, **kw)
    for on in (True, False):
        # The second field is no name of the label's either: put in its set, it took
        # a walk to find that nothing under the label reads it. Counted, not timed.
        expr.Lifter.__init__ = counted_init
        try:
            made[0] = 0
            got = _lift_485(_checks_485(two, on))
        finally:
            expr.Lifter.__init__ = init
        assert made[0] == 2, made[0]
        assert got[:3] == ["var t2;", "var t0 = x3.field_0x18;", "var t1 = 0;"], got
        assert "if (t1 >= x3.field_0x20) {" in got and "return t2 + t0;" in got, got
        got = _lift_485(_checks_485(count, on))
        assert got[:4] == ["var t2;", "var t0 = x3.field_0x18;",
                           "var t1 = x3.field_0x20;", "while (true) {"], got
        assert "return t2 + t0;" in got, got
        got = _lift_485(_checks_485(row, on))
        assert got[0] == "var t0 = 0;" and "var t1 = x3.field_0x18;" in got, got
        assert "if (t0 >= x3.field_0x18) break;" in got, got
        assert "return t2 + t1;" in got, got


def test_slots_shifted_round_a_loop_do_not_walk_it_once_a_slot():
    """A loop that moves each of n frame slots down by one drops one more slot's fact a
    trip, and `_addr_facts` walked its rows n times. A slot's fact is for the header
    still to come, and none past an edge back is a birth, so none is carried round
    (#576)."""
    from jadart import expr

    def block(at, rows, succ):
        return types.SimpleNamespace(succ=succ, insns=[
            (at + 4 * i, mn, op, "") for i, (mn, op) in enumerate(rows)])
    n = 40
    top = [("ldr", "x2, [x26, #0x60]"), ("add", "x4, x2, #0x10"),
           ("str", "x4, [x26, #0x60]"), ("add", "x2, x2, #1")]
    top += [("str", f"x2, [x29, #{8 * i}]") for i in range(n)]
    loop = []
    for i in range(n - 1):
        loop += [("ldr", f"x3, [x29, #{8 * i + 8}]"), ("str", f"x3, [x29, #{8 * i}]")]
    loop += [("str", f"x9, [x29, #{8 * n - 8}]"), ("cbnz", "x8, #0x8000")]
    meets, real = [0], expr._af_meet

    def counted(*a):
        meets[0] += 1
        return real(*a)
    expr._af_meet = counted
    try:
        expr._addr_facts({0: block(0x1000, top, [1]), 1: block(0x8000, loop, [1, 2]),
                          2: block(0x80000, [("ret", "")], [])},
                         {1: [0, 1], 2: [1]}, (0,), {})
    finally:
        expr._af_meet = real
    assert meets[0] <= 6, meets


#: #504: one loop leaves past its exit to a block laid out after the `ret`, which jumps
#: to the head of the loop after it.
_INTO_504 = ("and x6, x6, #7\nmov x7, #0\nLh:\nldur x4, [x3, #0xf]\nand x4, x4, #7\n"
             "cmp x7, x4\nb.ge Le1\nadd x2, x4, x7\ncmp x7, x5\nb.ge Le0\n"
             "add x7, x7, #1\nb Lh\nLe1:\nmov x2, x6\nmov x13, #0\nLh9:\ncmp x13, x6\n"
             "b.ge Lx9\nadd x13, x13, #1\nmov x9, x2\nb Lh9\nLx9:\nstur x9, [x3, #0x4f]\n"
             "stur x2, [x3, #0x57]\nret\nLe0:\nmov x13, #1\nb Lh9\n")


def test_a_goto_into_a_later_loop_s_head_writes_the_names_it_starts_from():
    """The head's label stood above the second loop's names, and its meet dropped x2
    and x13 to bare: the rows that set them on the way the walk falls in by, `mov x2,
    x6` and `mov x13, #0`, and the goto's own `mov x13, #1`, printed nowhere. An arm64
    CPU disagreed in 26 of 40 entry states and the printed body ran on forever in the
    other 14. The label is a goto join now: each way in sets a name for each register
    the ways disagree about, and the loop's names start from those (#504)."""
    got = _lift_485(_INTO_504)
    at = got.index("L_0x1034:")
    assert got[at - 2:at + 2] == ["t1 = 0;", "t2 = x6 & 7;", "L_0x1034:",
                                  "var t3 = t1;"], got
    assert got[-4:] == ["L_0x1054:", "t1 = 1;", "t2 = (x3.field_0x10 & 7) + t0;",
                        "goto L_0x1034;"], got
    assert "t4 = t2;" in got and "x3.field_0x58 = t2;" in got, got


def test_a_way_back_to_a_loop_s_head_keeps_a_frame_slot_it_never_stores_to():
    """The way back to the loop's head stores to one frame slot, and the meet at the
    head forgot every slot for it, so the read after the loop of another, saved before
    it, printed the frame where the loop never touches it, and an arm64 CPU disagreed
    in all 40 entry states. A slot the way back stores to is the loop's own to forget,
    slot by slot (`_loop_rewrites`), and the meet keeps the others. Main's goto set
    nothing, and the printed body ran on forever in 28 (#504)."""
    got = _lift_485("stp x29, x30, [x15, #-0x10]!\nmov x29, x15\nsub x15, x15, #0x40\n"
                    "ldur x9, [x1, #7]\nstur x9, [x29, #-0x20]\nand x5, x5, #7\n"
                    "and x6, x6, #7\nmov x7, #0\nL1:\ncmp x7, x5\nb.ge LX\n"
                    "add x7, x7, #1\nmov x8, #0\nL2:\ncmp x8, x6\nb.ge L1\n"
                    "add x8, x8, #1\ncmp x8, #2\nb.eq Lo\nb L2\nLX:\n"
                    "ldur x0, [x29, #-0x20]\nmov x15, x29\nldp x29, x30, [x15], #0x10\n"
                    "ret\nLo:\nstur x8, [x29, #-0x18]\nb L1\n")
    assert got[-4:] == ["return x1.field_0x8;", "L_0x1058:", "t0 = t1 + 1;",
                        "goto L_0x1020;"], got


def test_a_loop_before_a_break_writes_no_name_nothing_reads():
    """The inner loop's way out goes on to a `break` of the outer one, past which nothing
    reads the inner loop's x3. The `break` was taken to lead nowhere known, so the inner
    one wrote every name it carries on its way out."""
    got = _lift_485("""
        LH:
        stur x19, [x20, #7]
        LI:
        cbnz x3, LO
        cbz x23, LX
        bl #0x9000
        cbz x0, LX
        b LI
        LO:
        sub x23, x23, #1
        b LH
        LX:
        stur x0, [x20, #15]
        ret
    """)
    # The call's result is read past both loops, so that `break` writes the name the
    # loops carry it out under, and that one alone (#574).
    at = next(i for i, ln in enumerate(got) if ln.endswith(" = sub_0x9000(...);"))
    res = got[at].split(" = ")[0]
    assert got[at + 1] == f"if ({res} == 0) {{" and got[at + 3] == "break;", got
    assert re.fullmatch(rf"t\d+ = {res};", got[at + 2]), got


def test_an_async_return_in_a_loop_writes_none_of_the_loop_s_names():
    """The one way to the tail that completes an async function's future is out of the
    loop, so it prints there, as a return. The loop's names were written back before it,
    as before a jump out, and nothing reads them past a return: `t3 = t10; t4 = x3;` and
    two more stood above one on the clean fixture (#425)."""
    got = _lift_rows([
        ("bl", "#0x8000", "  ; -> _iso_stub_InitAsyncStub"), ("mov", "x3, #0"),
        ("cmp", "x3, x4"), ("b.ge", "#0x20"), ("ldur", "x5, [x6, #7]"),
        ("cbz", "x5, #0x28"), ("add", "x3, x3, #1"), ("b", "#0x8"),
        ("mov", "x0, #1"), ("b", "#0x9000", _RETURN_ASYNC),
        ("add", "x3, x3, #2"), ("mov", "x0, x3"), ("b", "#0x9000", _RETURN_ASYNC)])
    at = got.index("return t2 + 2;")
    assert got[at - 1] == "if (x6_unknown.field_0x8 == 0) {", got
    assert got.count("t2 += 1;") == 1, got


def test_a_tail_call_in_a_loop_writes_no_loop_name_back():
    """A tail call leaves the function as a return does, so the names a loop carries
    are not written back in front of it: nothing past the return reads them (#425,
    #588). The goto it was wrote them back, as a break does."""
    got = _lift_485("""
        mov x1, #0
        L1:
        add x1, x1, #1
        cmp x1, x2
        b.eq L2
        cmp x1, #8
        b.lt L1
        ret
        L2:
        mov x0, x1
        b CALL
    """)
    at = next(i for i, ln in enumerate(got) if ln.startswith("return foo("))
    assert "goto" not in " ".join(got), got
    assert got[at - 1] == "} else {", got


def test_a_loop_whose_body_always_leaves_prints_no_write_back():
    """The names a loop carries were written back at the foot of a body that never
    reaches it, `break; t3 = t8; t5 = t9;`: lines no run comes to and nothing reads. A
    block that ends in a jump ends there (#590)."""
    got = _lift_485(_LEFT_590)
    jumps = [i for i, ln in enumerate(got)
             if re.fullmatch(r"(break|continue|goto \w+|return.*);", ln)]
    assert jumps and any(got[i] == "break;" for i in jumps), got
    for i in jumps:
        assert i + 1 == len(got) or re.match(r"\}|L_0x\w+:$", got[i + 1]), (i, got)
    # A body some path runs off the end of keeps its write-back.
    got = _lift_485("mov x9, #2\nL1:\nadd x0, x0, #3\nsub x9, x9, #1\ncbnz x9, L1\nret\n")
    assert "t0 += 3;" in got and got[-1] == "return t0;", got


def test_a_slot_holding_a_name_the_loop_gave_up_reads_as_what_it_stood_for():
    """#575: a name for a register no trip changes goes from the loop's lines once the
    body is walked, and the state its way out had left with still spelled it. `parseJson`
    of lottie's LayerParser printed `var t13;`, which no line sets, and read it."""
    _needs_capstone()
    for came, said in (("x22", "NULL"), ("#7", "7"), ("x2", "x2")):
        got = _lift_485(_KEPT_575 % (came, "", ""))
        assert f"x1.field_0x8 = {said};" in got, (came, got)
        assert not any(re.fullmatch(r"var t\d+;", ln) for ln in got), got


#: x4 reloaded from a slot on every trip, where nothing in the loop reads it: no line of
#: the loop says what it leaves there.
_LEFT_IN_X4 = [("stur", "x3, [x29, #-0x10]"), ("mov", "x9, #3"),
               ("ldur", "x4, [x29, #-0x10]"), ("sub", "x9, x9, #1"),
               ("cbnz", "x9, #8")]


def test_a_register_a_loop_left_unknown_stays_so_when_its_own_name_is_put_back():
    """Two saves of what the loop left in x4, one put back in x4 and one read in a later
    block, printed `return x4;`: the write of x4 under its own name passed for the value
    the function came in with. So did a reload of x4 the lifter could not follow, which
    leaves the bare name in it. Each returns the x3 the slot held."""
    held = [("stur", "x4, [x29, #-8]")]
    for rows in (
            held + [("ldur", "x4, [x29, #-0x18]"), ("cbnz", "x5, #0x20"),
                    ("ldur", "x0, [x29, #-8]")],
            held + [("mov", "x4, #1"), ("ldur", "x4, [x29, #-8]"),
                    ("cbnz", "x5, #0x24"), ("mov", "x0, x4")],
            [("mov", "x1, x4"), ("mov", "x4, #1"), ("mov", "x4, x1"),
             ("cbnz", "x5, #0x24"), ("mov", "x0, x4")],
            [("mov", "x1, x4"), ("mov", "x4, #1"), ("mov", "x4, x1"), ("mov", "x4, #2"),
             ("cbnz", "x5, #0x28"), ("mov", "x0, x1")]):
        got = _lift_rows(_LEFT_IN_X4 + rows + [("ret", "")])
        assert "t0 = x3;" in got and got[-1] == "return t0;", (rows, got)


def test_a_register_put_back_as_it_came_in_reads_as_its_own_name_past_a_loop():
    """The x4 saved before the loop and reloaded after it is the one the function came in
    with, and no name is due. The name says so only where nothing still held spells it for
    what the loop left: beside a copy of that, the copy is named, and a condition on the
    reload prints no `?`. A line printed raw gives the name a value of its own."""
    save = [("stur", "x4, [x29, #-8]")]
    loop = save + _LEFT_IN_X4[:-1] + [("cbnz", "x9, #0xc")]
    back = [("ldur", "x4, [x29, #-8]")]
    got = _lift_rows(loop + back + [("cbnz", "x5, #0x20"), ("mov", "x0, x4"),
                                    ("ret", "")])
    assert got[-1] == "return x4;" and "x3" not in " ".join(got), got
    got = _lift_rows(loop + [("mov", "x1, x4")] + back
                     + [("cbnz", "x5, #0x24"), ("eor", "x0, x4, x1"), ("ret", "")])
    assert "t0 = x3;" in got and got[-1] == "return x4 ^ t0;", got
    got = _lift_rows(loop + [("stur", "x4, [x29, #-0x18]")] + back
                     + [("cbnz", "x4, #0x28"), ("mov", "x2, #1"), ("mov", "x0, x2"),
                        ("ret", "")])
    assert "if (x4 == 0) {" in got, got
    got = _lift_rows(_LEFT_IN_X4 + [("rbit", "x4, x3"), ("cbnz", "x5, #0x1c"),
                                    ("mov", "x0, x4"), ("ret", "")])
    assert got[-2:] == ["rbit x4, x3", "return x4;"], got
    # Written before anything past the loop reads it, x4 left nothing that could spell the
    # loop's value: the store is to the object the function came in with, whatever a slot
    # saved above the loop still says of x4.
    got = _lift_rows(save + [("ldur", "x5, [x4, #7]"), ("stur", "x5, [x29, #-0x18]")]
                     + _LEFT_IN_X4[:-1]
                     + [("cbnz", "x9, #0x14"), ("ldur", "x4, [x29, #-8]"),
                        ("stur", "x6, [x4, #0xf]"), ("ret", "")])
    assert "x4.field_0x10 = x6;" in got, got


def test_a_register_a_section_nothing_reaches_writes_is_unknown_past_the_loop_it_joins():
    """A section no entry reaches, `mov x0, #7; b head`, counts as a way round the loop it
    jumps to, so x0 was forgotten past the loop and printed `return x0;`. The function
    returns x0 as it came in on no way in: it is the x3 put there above the loop or what
    the section left. So it reads as unknown, and so it does past a call in the section.
    Where every break leaves the register as it came in, its own name stays."""
    for row in (("mov", "x0, #7"), ("bl", "#0x100")):
        got = _lift_rows([("mov", "x0, x3"), ("mov", "x9, #3"), ("b", "#0x14"), row,
                          ("b", "#0x14"), ("sub", "x9, x9, #1"),
                          ("cbnz", "x9, #0x14"), ("ret", "")])
        assert "return x0_unknown;" in got, got
    for row in (("mov", "x4, #7"), ("bl", "#0x100")):
        got = _lift_rows([("mov", "x9, #3"), ("b", "#0x10"), row, ("b", "#0x10"),
                          ("sub", "x9, x9, #1"), ("cbnz", "x9, #0x10"),
                          ("cbz", "x4, #0x20"), ("mov", "x0, x2"), ("ret", "")])
        assert "if (x4 != 0) {" in got, got


#: A loop writes x5, the code past it saves x5 to the frame and writes x5 again, and a
#: call comes before the slot is read back.
_SAVED_759 = """
    stp x29, x30, [x15, #-0x10]!
    mov x29, x15
    sub x15, x15, #0x20
    L0:
    %s
    cbz x23, L1
    sub x23, x23, #1
    b L0
    L1:
    stur x5, [x29, #-0x18]
    mov x5, #3
    bl CALL
    cbnz x19, L2
    stur x1, [x20, #0x17]
    L2:
    ldur x6, [x29, #-0x18]
    stur x6, [x20, #0x4f]
    mov x15, x29
    ldp x29, x30, [x15], #0x10
    ret
    """


def test_a_value_a_loop_left_that_is_saved_keeps_its_mark_past_a_call():
    """The slot holds what the loop left in x5, spelled `x5`. The `mov` wrote x5 again
    and the call then forgot it, and with it the mark that said the name was the loop's
    value, so the reload printed `x20.field_0x50 = x5;`, what the function came in with.
    The mark stays while the slot spells the register, and the loop carries the value
    out (#759)."""
    got = _lift_485(_SAVED_759 % "sub x5, x2, #7")
    name = re.fullmatch(r"x20\.field_0x50 = (t\d+);", got[-2])
    assert name and f"{name[1]} = x2 - 7;" in got, got
    # What a call in the loop left there is a value nobody knows.
    got = _lift_485(_SAVED_759 % "bl CALL")
    name = re.fullmatch(r"x20\.field_0x50 = (t\d+);", got[-2])
    assert name and f"{name[1]} = x5_unknown;" in got, got


def test_guard_759_a_saved_register_no_loop_wrote_reads_bare_past_a_call():
    """The guard on the test above. A loop that leaves x5 alone leaves no mark, and the
    slot holds the x5 the function came in with."""
    got = _lift_485(_SAVED_759 % "nop")
    assert got[-2] == "x20.field_0x50 = x5;", got
    assert not [ln for ln in got if "_unknown" in ln], got
