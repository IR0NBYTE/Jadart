"""Tier 3: the names given to values and registers."""
import os
import re
import sys
import types

import pytest

from helpers import (
    CLEAN, _HOLDS_371, _ahead_486, _ann, _capstone_available, _dart_int, _flags_371,
    _gotos_kept, _image_502, _lift, _lift_485, _lift_502, _lift_asm, _lift_json,
    _lift_rows, _needs_capstone, _noted_509, _ordinary_346, _pair_502, _reads_371, _rows,
    _rows_485, _rows_noted_425, _skip, _sx, _tag_418, _untag_text, _w_env,
)


def test_lift_does_not_depend_on_register_map_insertion_order():
    # Two runs of the same binary printed the same two values as `t10` and `t11` the other
    # way round, about one run in five. `_merge` iterated a SET of register names and
    # inserted them into the map in that order, and `_pin` walked the map in insertion
    # order to hand out temporary names, so Python's per-process string hash seed chose
    # the numbering. Reported once and recorded as unreproducible after five same-seed
    # runs, which is exactly how a 1-in-5 bug survives being looked for.
    #
    # Pinned at both ends: the merge must not care what order it is given, and the naming
    # must not care what order the map is in.
    from jadart.expr import State, V, P_ATOM, P_ADD, _merge, Lifter

    def merged(order):
        a, b = State(), State()
        for r in order:
            a.reg[r] = V(f"{r} + 1", P_ADD)          # both arms disagree about every one
            b.reg[r] = V(f"{r} + 2", P_ADD)
        out = State()
        _merge(out, a, b)
        return list(out.reg)

    fwd = ["x1", "x2", "x3", "x9", "x21"]
    assert merged(fwd) == merged(list(reversed(fwd))) == sorted(fwd, key=str)

    def pinned(order):
        st = State()
        for r in order:
            st.reg[r] = V(f"x4.field_0x{int(r[1:]):x}", 14)
        return Lifter({})._pin(st, "x4")

    assert pinned(fwd) == pinned(list(reversed(fwd))), "temp numbering follows insertion order"


def test_the_return_registers_def_use_sees_every_name_of_v0():
    # _rv_def_use answers one narrow question exactly (#115): which of x0 and d0 an
    # instruction writes and which it reads, V0 being d0 under every spelling.
    from jadart.expr import _rv_def_use as du
    X, D, XD, N = {"x0"}, {"d0"}, {"x0", "d0"}, set()
    cases = [
        ("mov", "v0.16b, v1.16b", D, N), ("mov", "x1, x0", N, X),
        ("ldp", "d1, d0, [x1]", D, N), ("ldr", "q0, [x15], #0x10", D, N),
        ("ldr", "x1, [x0], #8", X, X),             # writeback moves the base
        ("ld1", "{v0.d}[1], [x1]", D, D),          # one lane: the rest is kept
        ("str", "d0, [x0, #7]", N, XD), ("stur", "w0, [x1, #7]", N, X),
        ("str", "x1, [x0], #8", X, X), ("stxr", "w0, x1, [x2]", X, N),
        ("ldadd", "x0, x1, [x2]", N, X), ("swp", "x1, x0, [x2]", X, N),
        ("eor", "v0.16b, v0.16b, v0.16b", D, N),   # the zero idiom reads nothing
        ("eor", "x0, x0, x1", X, X), ("movk", "x0, #1, lsl #16", X, X),
        ("mov", "v0.d[1], x1", D, D), ("cas", "x0, x1, [x2]", X, X),
        ("fcmp", "d0, d1", N, D), ("ccmp", "x0, #1, #0, ne", N, X),
        ("cbz", "x0, #0x40", N, X), ("tbz", "w0, #0, #0x40", N, X),
        ("br", "x0", N, X), ("b.eq", "#0x40", N, N), ("b", "#0x40", N, N),
        ("blr", "x0", N, X),                       # the register it goes through
        ("bl", "#0x40", N, N), ("ret", "", N, N), ("fmov", "x0, d0", X, D),
        ("umov", "w0, v0.s[1]", X, D), ("fadd", "d10, d1, d20", N, N),
        ("mov", "x10, #0xd0", N, N), ("add", "x1, x27, #0xb0", N, N),
        ("mov", "x1, #0x0", N, N), ("blr", "x16", N, N),
        ("add", "x0, x1, #0xd0", X, N), ("str", "d0, [x1, #0x0]", N, D),
        ("fcvt", "s0, d1", D, N), ("ldr", "h0, [x1]", D, N), ("ldr", "b0, [x1]", D, N),
        ("fccmp", "d0, d1, #0, ne", N, D), ("ccmn", "x0, #1, #0, ne", N, X),
    ]
    # writes that keep part of what was there read it too
    for mn in ("movk", "fmla", "fmls", "mla", "mls", "bfi", "bfxil", "bfm", "sli", "sri",
               "tbx"):
        cases.append((mn, "v0.2d, v1.2d, v2.2d", D, D))
    # atomics that send their first operand and load into their second
    for mn in ("ldadd", "ldclr", "ldeor", "ldset", "ldsmax", "ldsmin", "ldumax",
               "ldumin", "swp"):
        cases.append((mn, "x0, x1, [x2]", N, X))
    for mn, op, defs, uses in cases:
        got = du(mn, op)
        assert (set(got[0]), set(got[1])) == (defs, uses), (mn, op, got)
    # A pop of the Dart stack is a slow path putting a register back, and only that.
    from jadart.expr import _rv_pop as pop
    assert pop("ldr", "q0, [x15], #0x10") and pop("ldp", "q0, q1, [x15], #0x20")
    assert not pop("ldr", "d0, [x1], #8") and not pop("ldr", "d0, [x15, #8]")
    assert not pop("str", "q0, [x15], #0x10") and not pop("ldr", "q0, [x15]")
    assert not pop("ldp", "q0, q1, [x15]")


#: A section nothing reaches, placed because the walk steps past a trap to the block
#: after it (#57), followed by a section a `goto` reaches. The `orr x0, x13, x11` at 0x8
#: is the only write to x0, and 0x10 has no edge from it.
#:
#: This shape used to be `_CFG_ASM` above, where the block nothing reaches was what the
#: loop fell out to. #237 took it out of the loop's node set, so there it is no longer
#: printed above the return at all and the test could no longer see its defect; the fact
#: it pins is unchanged, and the walk still prints a section nothing reaches here.
_UNREACHED_ASM = [
    ("cbz", "x1, #0x18"),                                   # 0x00
    ("brk", "#0"),                                          # 0x04  nothing runs past it
    ("orr", "x0, x13, x11"),                                # 0x08  no edge in
    ("ret", ""),                                            # 0x0c  and no fall-through
    ("add", "x5, x0, #0x36"),                               # 0x10  a goto target
    ("ret", ""),                                            # 0x14
    ("mul", "x5, x6, x12"),                                 # 0x18  the loop header
    ("cbz", "x8, #0x10"),                                   # 0x1c  out, and it loses
    ("cbz", "x9, #0x2c"),                                   # 0x20
    ("sub", "x7, x7, #1"),                                  # 0x24  the latch
    ("cbnz", "x7, #0x18"),                                  # 0x28
    ("add", "x4, x4, #2"),                                  # 0x2c  the way out two take
    ("ret", ""),                                            # 0x30
]


@_gotos_kept
def test_a_block_nothing_reaches_does_not_supply_a_value():
    # `structure` emits blocks in an order that is not always a path, and a block reachable
    # from nothing is still emitted, rightly, since dropping it would hide code an
    # exception edge may reach and the CFG does not model. What the walker was carrying then
    # flowed into whatever was printed after it: `orr x0, x13, x11`, in a block nothing
    # reaches, supplied the value for a `return` in a block it has no edge to.
    # 5,181 of the 8,194 functions in the 3.12.2 clean build contain such a block.
    import re
    from jadart.cfg import build_cfg
    from jadart.expr import lift_function
    ann = [(i * 4, mn, op, "") for i, (mn, op) in enumerate(_UNREACHED_ASM)]
    blocks, _entry = build_cfg(ann)
    assert not [a for a in blocks if 0x8 in blocks[a].succ], "0x8 must have no way in"
    assert [a for a in blocks if 0x10 in blocks[a].succ] == [0x18], (
        "0x10 has to take its state from 0x18, the one edge into it")
    body = "\n".join(lift_function(ann, arch="arm64"))
    assert "L_0x8:" in body, f"the section itself still has to be placed\n{body}"
    ret = re.search(r"return ([^;]+);\s*$", body)
    assert ret, f"no return rendered last\n{body}"
    assert "x13" not in ret.group(1), (
        f"returns `{ret.group(1)}`, which only the unreachable block computes\n{body}")


def test_the_single_use_fold_matches_a_whole_name():
    # `_inline_single_use` folds `var t0 = f(); return t0;` back together, and it decided
    # the next line was the use with a SUBSTRING test. `"t1" in "... = t10;"` is true, so
    # with t1 used exactly twice and its real use further down, the fold fired on a line
    # that does not mention t1: the substitution matched nothing, the declaration was
    # dropped anyway, and the surviving `t1` had nothing defining it. Latent rather than
    # live (0 of the corpus's 4,642 folds collide) but the numbering reaches t10 in
    # 1,600 of its functions, so it is a coincidence away.
    from jadart.expr import _inline_single_use
    lines = ["  var t1 = f();", "  x0.field_0x8 = t10;", "  return t1;"]
    got = _inline_single_use(lines, {"t1"})
    assert got == lines, got
    # ...and the fold it is there for still happens
    lines = ["  var t1 = f();", "  return t1;"]
    assert _inline_single_use(lines, {"t1"}) == ["  return f();"]


def test_a_group_of_assignments_all_read_the_values_from_before_it():
    # A phi group and a loop's carried write-back are parallel copies: every right-hand
    # side describes the state where the group starts. Written out one after another in
    # register order, `x5 = x13 ^ x11; x6 = x5 | x13;` reads the x5 the line above just
    # assigned, and the loop tail's `t0 += t1 + 1; t1 = t0;` hands t1 this trip's t0
    # instead of last trip's. 109 of the 1,728 multi-assignment groups in the 3.12.2 clean
    # build carry that hazard, 120 assignments in 34 functions. Found by
    # tools/irfuzz.py --cfgmem, which reads the group in order as a reader does.
    from jadart.expr import lift_function

    def body(rows):
        return "\n".join(lift_function(
            [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)], arch="arm64"))

    # A phi GROUP no longer carries the hazard: each arm assignment targets a name
    # minted for this join, and no right-hand side can name one, so the group is already
    # parallel. The loop write-back is the case that remains, and it is a real one.
    phi = body([("sub", "x6, x7, x1"), ("cbz", "x8, #0x10"), ("orr", "x6, x5, x13"),
                ("eor", "x5, x13, x11"), ("stur", "x6, [x20, #7]"),
                ("stur", "x5, [x20, #0xf]"), ("ret", "")])
    lines = [ln.strip() for ln in phi.splitlines()]
    assert "t1 = x5 | x13;" in lines and "t0 = x13 ^ x11;" in lines, phi
    assert "x5" not in [ln.split(" =")[0] for ln in lines], (
        f"x5 is never assigned, so t1 reads the entry value the machine read\n{phi}")

    loop = body([("mov", "x4, #1"), ("mov", "x5, #2"), ("add", "x6, x4, x5"),
                 ("mov", "x5, x4"), ("add", "x4, x6, #1"), ("cbnz", "x9, #0x8"),
                 ("add", "x0, x4, x5"), ("ret", "")])
    body_lines = [ln.strip() for ln in loop.splitlines()]
    assert "var t2 = t0;" in body_lines and "t1 = t2;" in body_lines, (
        f"the back edge gave t1 this trip's t0, not last trip's\n{loop}")
    assert body_lines.index("var t2 = t0;") < body_lines.index("t0 += t1 + 1;"), loop

    # And a join reads the values from before the `if` for the same reason, without
    # needing the lowering at all: every arm assignment targets a name minted for this
    # join, so an arm that also changes x5 changes `t1`, and the `x5` inside another arm
    # line is still the one the machine read there.
    later = body([("ldur", "x1, [x20, #0xf]"), ("sub", "x6, x7, x1"), ("cbz", "x8, #0x20"),
                  ("orr", "x6, x5, x13"), ("orr", "x5, x13, x2"), ("eor", "x5, x13, x11"),
                  ("mul", "x1, x9, x1"), ("and", "x2, x6, x8"), ("add", "x0, x2, x5"),
                  ("ret", "")])
    assert "t0 = (x5 | x13) & x8;" in later and "t1 = x13 ^ x11;" in later, (
        f"x5 is never assigned, so the first line still reads the old one\n{later}")
    assert "x5 =" not in later, f"a phi wrote a machine register\n{later}"

    plain = body([("mov", "x4, #1"), ("mov", "x5, #2"), ("add", "x4, x4, #1"),
                  ("add", "x5, x5, #3"), ("cbnz", "x9, #0x8"), ("add", "x0, x4, x5"),
                  ("ret", "")])
    assert "t0 += 1;" in plain and "t1 += 3;" in plain, plain
    assert "var t2" not in plain, f"a group with no hazard grew a temporary\n{plain}"


def test_tier3_places_a_catch_entry_with_bare_registers():
    """A catch entry after a `ret` is reached by an exception edge the graph does not
    have, and tier 3 left it out with nothing in its place (#266). It is placed after the
    body under the note, and entered with the exception in x0 and the stack trace in x1
    (constants_arm64.h, kStackTraceObjectReg), so neither reads as an entry name. A
    section that prints nothing, a `brk`, gets no note: a note over nothing read as being
    about the section after it."""
    from jadart.cfg import UNREACHED
    note = "// " + UNREACHED
    catch = [("ldur", "x0, [x1, #7]"), ("ret", ""), ("sub", "x15, x29, #0x20"),
             ("ldur", "x0, [x1, #0xb]"), ("ret", "")]
    body = _lift_rows(catch, receiver={"x1": "this", "x2": "a1"})
    assert body == ["return this.field_0x8;", note, "L_0x8:",
                    "return x1.field_0xc;"], body
    body = _lift_rows(catch[:2] + [("brk", "#0")] + catch[2:], receiver={"x1": "this"})
    assert body == ["return this.field_0x8;", "L_0x8:", note, "L_0xc:",
                    "return x1.field_0xc;"], body


def test_a_dead_trap_block_reads_no_undeclared_temp():
    # A trap-terminated block reached out of normal flow is a dead slow path, a guard the
    # machine never falls into. Its one predecessor's state can spell a value with a temp
    # the live path never declared, so the block read a name nothing bound: Random.nextInt
    # printed its divide-by-zero throw as `THR.field_0x210(..., t1, t0)` with t0 and t1
    # declared nowhere. Those now read as the bare registers they stood for (#179).
    _needs_capstone()
    body = _lift("nextInt")
    declared = set(re.findall(r"\bvar (t\d+)", body))
    used = set(re.findall(r"\b(t\d+)\b", body))
    assert not (used - declared), f"undeclared temps in body: {sorted(used - declared)}"


def test_the_dead_trap_forget_drops_only_undeclared_temps():
    # The capstone-free half of the one above: the forget a trap block runs keeps a temp a
    # `var` on the way to it declares and drops one nothing does, which then reads as its
    # bare register. `_declared_temps` reads the declared set off those lines (#179).
    from jadart.expr import State, V, P_ATOM, P_ADD, _declared_temps, _forget_temps
    assert _declared_temps(["  var t3 = x1;", "  foo(t3, t9);"]) == {3}
    assert _declared_temps(["var t0;", "  var t10 = y;"]) == {0, 10}
    st = State()
    st.reg["x0"] = V("t9", P_ATOM)          # a temp no line declared
    st.reg["x1"] = V("t3", P_ATOM)          # a declared temp
    st.reg["x2"] = V("t9 + 1", P_ADD)       # an expression over the undeclared one
    bound = _declared_temps(["  var t3 = x1;"])
    _forget_temps(st, lambda n: n not in bound)
    assert st.reg["x0"].text == "x0"        # undeclared t9 reads as its register
    assert st.reg["x2"].text == "x2"        # and so does the expression over it
    assert st.reg["x1"].text == "t3"        # the declared temp stays


def test_a_return_block_reads_no_undeclared_temp():
    # A no-successor block is not only a trap: a `return` block has none either. A loop that
    # collapses a register's carried name (the receiver x0, which the loop never writes)
    # drops the name's declaration but left a goto-target `return` reading it, so the
    # _OneByteString toUpperCase/toLowerCase ended `return t1;` with t1 declared nowhere.
    # The no-successor forget now covers return blocks, so they read the bare register
    # (`return x0`, the unchanged receiver) (#129). _lift picks the first same-named range
    # (a stub), so lift every match to reach the bodies that carry the loop.
    _needs_capstone()
    from jadart.disasm import (load_instructions, disassemble_function,
                               function_name_by_pc, build_pool_map, annotate)
    from jadart.branches import row_kinds
    from jadart.expr import lift_function
    image, fr, _ = load_instructions(CLEAN)
    pm, p2n = build_pool_map(fr), function_name_by_pc(image, fr)
    seen = 0
    for ref, nr, ow, kt in fr.functions:
        if fr.strings.get(nr) not in ("toUpperCase", "toLowerCase"):
            continue
        dis = disassemble_function(image, ref)
        body = "\n".join(lift_function(
            annotate(dis, p2n, pm, kinds=row_kinds(image, dis)), pm))
        declared = set(re.findall(r"\bvar (t\d+)", body))
        used = set(re.findall(r"\bt(\d+)\b", body))
        undeclared = {"t" + n for n in used} - declared
        assert not undeclared, f"{fr.strings.get(nr)} @0x{ref:x}: undeclared {sorted(undeclared)}"
        seen += 1
    assert seen >= 2, f"expected the cased-string helpers, lifted {seen}"


def test_a_raw_line_says_what_the_registers_it_reads_hold():
    # A raw line reads the machine registers it names, and a register tier 3 held as an
    # expression was never assigned in the printed body: `add x1, x1, #8; adcs x1, x1,
    # x3` printed the `adcs` alone, which reads as working on the entry x1 (#120). The
    # line says what each register it reads holds, in a comment, so the printed body
    # still assigns a register only where the machine's own instruction does.
    from jadart.expr import lift_function

    def lift(rows, **kw):
        return [ln.strip() for ln in lift_function(
            [(i * 4, *r, "") for i, r in enumerate(rows)], **kw)]
    assert lift([("add", "x1, x1, #8"), ("adcs", "x1, x1, x3"), ("str", "x1, [x2, #7]"),
                 ("ret", "")])[:2] == ["adcs x1, x1, x3   // x1 holds x1 + 8",
                                       "x2.field_0x8 = x1;"]
    assert lift([("add", "x17, x1, #27"), ("ldar", "w1, [x17]"), ("str", "x1, [x2, #7]"),
                 ("ret", "")])[0] == "ldar w1, [x17]   // x17 holds x1 + 27"
    # A value named before the line is held under its name, and that name is then read.
    assert lift([("add", "x5, x1, #1"), ("adcs", "x1, x1, x3"), ("adcs", "x5, x5, x3"),
                 ("str", "x5, [x4, #7]"), ("ret", "")])[:3] == [
        "var t0 = x1 + 1;", "adcs x1, x1, x3", "adcs x5, x5, x3   // x5 holds t0"]
    # Every register a store-release reads, a role register a value was moved into, and
    # the target of a `br`.
    assert lift([("add", "x1, x2, #8"), ("add", "x17, x3, #15"), ("stlr", "x1, [x17]"),
                 ("ret", "")])[0] == (
        "stlr x1, [x17]   // x1 holds x2 + 8, x17 holds x3 + 15")
    assert lift([("mov", "x22, x1"), ("ldar", "x0, [x22]"), ("str", "x0, [x2, #7]"),
                 ("ret", "")])[0] == "ldar x0, [x22]   // x22 holds x1"
    assert lift([("ldr", "x16, [x26, #0x258]"), ("br", "x16")]) == [
        "br x16   // x16 holds THR.field_0x258"]
    # A call's result only the note mentions is still a call in the code, not folded
    # into the note.
    # The call declares x2 as well, which the store after the raw line reads, so the
    # result takes the number after that declaration (#176). The note still reads the
    # result's name and the call is still a line of its own, which is the point.
    got = lift([("bl", "#0x100"), ("add", "x17, x0, #27"), ("mov", "x0, #0"),
                ("ldar", "w1, [x17]"), ("str", "x1, [x2, #7]"), ("ret", "")])
    res = re.fullmatch(r"var (t\d+) = sub_0x100\(\.\.\.\);", got[1])
    assert got[0] == "var x2_unknown;" and res, got
    assert got[2] == f"ldar w1, [x17]   // x17 holds {res.group(1)} + 27", got
    # A register that holds itself, or the receiver it was on entry, says nothing.
    # The note reads the loop's NAME for a register the loop writes...
    body = lift([("add", "x17, x14, #7"), ("cbnz", "x3, #0x1c"), ("stlr", "x7, [x17]"),
                 ("add", "x17, x17, #1"), ("tbz", "x9, #63, #0x8"),
                 ("stur", "x7, [x2, #71]"), ("ret", ""), ("ret", "")])
    assert "var t0 = x14 + 7;" in body, body
    assert "stlr x7, [x17]   // x17 holds t0" in body, body
    # ...and the value itself where there is no name, which is what one the loop does not
    # write now has: main carried it because the block before the loop wrote it (#228).
    body = lift([("add", "x17, x14, #7"), ("swp", "x11, x7, [x17]"),
                 ("cbnz", "x3, #0x18"), ("stlr", "x7, [x17]"), ("b.eq", "#0x1c"),
                 ("tbz", "x9, #63, #0xc"), ("b", "#0x1c"), ("stur", "x7, [x2, #71]"),
                 ("ret", "")])
    assert "stlr x7, [x17]   // x17 holds x14 + 7" in body, body
    assert not any(ln.startswith("var t") for ln in body), body
    assert lift([("adcs", "x1, x1, x3"), ("adcs", "x1, x1, x3"), ("str", "x1, [x2, #7]"),
                 ("ret", "")])[:2] == ["adcs x1, x1, x3", "adcs x1, x1, x3"]
    assert lift([("ldar", "w0, [x1]"), ("ret", "")], receiver={"x1": "this"})[0] == (
        "ldar w0, [x1]")


def test_a_raw_line_survives_a_pinned_name_the_hoist_took():
    """`_verbatim` reads `_pin`'s lines as declarations, and a hoisted one is not.

    A name the hoist took declares at the top of the body and ASSIGNS where the value is,
    `tN = ...;`, which `_DECL_RE` does not match because it requires `var`. `_verbatim`
    matched unconditionally to collect the names into `raw_names`, so such a line raised
    AttributeError, and an exception that escapes is exit 3: a bug in Jadart rather than
    bad input, which the threat model puts above a wrong answer.

    Nothing on either fixture hoists a name `_pin` writes out, which is why #212 shipped
    this green. The first change that makes `_verbatim` fire more often finds it, and one
    did: see #176."""
    from jadart.expr import Lifter, State, _DECL_RE

    hoisted = "t7 = x1 + 8;"
    assert _DECL_RE.match(hoisted) is None, "the premise: it is not a declaration"
    lf = Lifter.__new__(Lifter)
    lf.raw_names = set()
    lf._decl_leaned = set()
    lf._printed_regs = set()
    lf._shown_rows, lf._here = {}, 0
    lf._live_after = 0
    lf.alias = {}
    lf._pin = lambda st, r, live=None: [hoisted, "var t8 = x2;"]
    out = Lifter._verbatim(lf, State(), "adcs", "x1, x1, x3", "x1, x1, x3")
    assert any(l.startswith("adcs") for l in out), out
    # Only the declaration contributes a name; the assignment is already declared above.
    assert lf.raw_names == {"t8"}, lf.raw_names


def test_liveness_is_asked_about_one_register_however_the_operand_spells_it():
    """`_reg_mask` maps to the LIVENESS identity, so a state key asks the right question.

    d0, s0, v0, q0, h0, b0 and v0.16b are one machine register, and `_regs` builds every
    liveness set calling them all `d0`. The STATE is keyed by `canon` instead, which keeps
    the view spellings apart on purpose, so a value written under one is not read back
    under another; that is what the test below this one is about (#114).

    So the two are different names for one register, and a caller holding a state key asks
    about liveness with the wrong one. The bit table cannot say so: an unknown name MINTS
    a bit, which no liveness set holds, so the answer is a confident "not live". 1,169
    frame reloads off FP, every one of them read again, were passed over for exactly that
    (#198 review). Mapping inside `_reg_mask` makes all fifteen callers right at once.

    `canon` first, because `_fp_n` does not match `s`: that is what makes `s3` right too.
    """
    from jadart.expr import _fp_n, _reg_mask, _regs, canon

    d = _reg_mask(("d3",))
    for r in ("d3", "s3", "v3", "q3", "h3", "b3", "v3.16b", "v3.d[0]"):
        assert _reg_mask((r,)) == d, r
        # ...and the liveness SETS agree with the mask, since both go through `_regs`.
        assert _reg_mask(tuple(_regs((r,)))) == d, r
    assert _reg_mask(("w3",)) == _reg_mask(("x3",)) != d
    # The state does NOT fold them, and must not: `_other_views` is what needs them apart.
    assert canon("q3") == "q3" and canon("v3.16b") == "v3.16b"
    assert canon("s3") == "d3" and _fp_n("s3") is None


def test_a_register_expression_is_named_before_a_move_or_compute_reassigns_it():
    # The load case above generalises (#187): a MOVE or a COMPUTED RESULT reassigns a
    # register the same way a load does, so an expression still naming it goes stale.
    # `add x3, x2, #0xad` leaves x3 as `x2 + 173`; whether x2 is then overwritten by a
    # computed result, a move or a shift, the later store must read what x3 held, not the
    # reassigned x2. On the pre-generalisation renderer each of these printed the stale
    # `x2 + 173`.
    for reassign in [("add", "x2, x4, #1"), ("mov", "x2, x4"), ("lsl", "x2, x4, #3")]:
        body = _lift_asm([("add", "x3, x2, #0xad"), reassign,
                          ("stur", "x3, [x20, #7]"), ("ret", "")])
        m = re.search(r"var (t\d+) = x2 \+ 173;", body)
        assert m, f"{reassign} did not name the expression first:\n{body}"
        assert f"x20.field_0x8 = {m.group(1)};" in body, body   # the store reads the name
        assert "field_0x8 = x2 + 173;" not in body, body        # not the reassigned x2

    # A write whose own result still names the register it sets is left alone: a source
    # holds a value naming it, so the new value self-references the soon-stale register.
    # `add x7, x4, #0xd6; sub x4, x7, x4` prints `x4 + 214 - x4`, right only because that
    # stale x4 cancels the other; pinning x7 into a temp would leave `t0 - x4`, reading
    # reassigned x4 on one side only and printing the wrong value. The guard keeps the
    # cancelling spelling, matching the pre-generalisation renderer exactly.
    body = _lift_asm([("add", "x7, x4, #0xd6"), ("sub", "x4, x7, x4"),
                      ("stur", "x4, [x20, #7]"), ("ret", "")])
    assert "x20.field_0x8 = x4 + 214 - x4;" in body, body
    assert re.search(r"var t\d+ = x4 \+ 214;", body) is None, body


def test_every_name_the_body_reads_is_bound_somewhere_in_it():
    """No read of a name no line of the body binds, at any depth (#205).

    `parsePartialNumber` on the clean fixture, `0xd0c0` on the obfuscated one, read four
    names that nothing declared or assigned anywhere in its 181 lines: six reads, and the
    output is not valid Dart. Worse than a name merely out of scope, which at least has a
    declaration to look at.

    The cause is a loop collapsing a carried name. `_render_loop` binds every carried
    register to a name and, once the body is walked, collapses the ones the body never
    assigned, substituting the entry value back through the body and the tail. A goto out
    of the loop is handed the state from INSIDE it by `_arrive`, which still holds the
    name, and no substitution reaches that target's lines. `_carry_out` now counts such a
    register as escaped, the same way it counts one an exit writes back, so the loop keeps
    the name and the declaration stays.

    This is the invariant SSA gives a decompiler for free, and why Ghidra cannot print
    one: its `ClangVariableDecl` tokens come from the HighVariables the body uses, so a
    declaration is derived from the variable set rather than emitted where the value is.
    """
    if not _capstone_available():
        _skip("  SKIP test_every_name_the_body_reads_is_bound_somewhere_in_it")
    from jadart.disasm import (load_instructions, disassemble_range, function_name_by_pc,
                               build_pool_map)
    from jadart.expr import lift_function

    # The scan is deliberately free of any helper from `expr`: it reads the shipped text
    # the way a reader does, so the same check runs against any commit.
    name_re = re.compile(r"\bt\d+\b")
    bound_re = re.compile(r"(?:^|[{};]|\bvar\s+)\s*(t\d+)\s*(?:[-+*/&|^]?=(?!=)|;)")

    def undeclared(lines):
        bound = set(bound_re.findall("\n".join(lines)))
        out = []
        for ln in lines:
            rest = ln
            for m in bound_re.finditer(ln):
                rest = rest.replace(m.group(0), " ", 1)
            out += [n for n in name_re.findall(rest) if n not in bound]
        return out

    image, fr, _hdr = load_instructions(CLEAN)
    pc_to_name = function_name_by_pc(image, fr)
    pool_map = build_pool_map(fr)
    at = next((cr for cr in image.all_ranges if cr.pc_offset == 0x11090), None)
    assert at is not None, "parsePartialNumber is not at 0x11090 in this fixture"
    lines = lift_function(_ann(image, disassemble_range(image, at), pc_to_name, pool_map),
                          pool_map)
    body = [ln.rstrip() for ln in lines]
    assert len(body) > 150, len(body)        # the shape this is about, not a stub
    assert undeclared(body) == [], undeclared(body)
    # The loop that collapsed them is still there, and still collapses the names no goto
    # target was handed: the three it binds for registers the body does assign stay.
    assert sum(1 for ln in body if re.match(r"\s*while \(true\) \{", ln)) >= 3, body


def test_a_name_holds_only_while_the_register_holds_what_it_came_in_with():
    """The one defect this must never ship: an argument's name on a register that no
    longer holds the argument. The name rides the receiver alias, so a register the walk
    has recorded on ANY path, written, clobbered by a call, dropped at a join, forgotten
    at a loop, reads as the lifter always read it: bare, or by a fresh name."""
    from jadart.expr import lift_function
    names = {"x1": "this", "x2": "a1", "x5": "a3"}

    def lift(rows, **kw):
        return "\n".join(lift_function(_rows(rows), receiver=names, **kw))
    # rewritten on the straight line: the value that was moved in
    assert lift([("mov", "x2, x5"), ("ldur", "x0, [x2, #7]"), ("ret", "")]) == (
        "  return a3.field_0x8;")
    # rewritten on one arm of a join: the join's name after it (#409)
    body = lift([("cbz", "x3, #0xc"), ("mov", "x2, x5"), ("b", "#0xc"),
                 ("ldur", "x0, [x2, #7]"), ("ret", "")])
    assert "t0 = a3;" in body and "return t0.field_0x8;" in body, body
    assert "x2.field_0x8" not in body and "a1" not in body, body
    # destroyed by a call: a fresh name for a value nobody knows, never the argument
    body = lift([("bl", "#0x100", "  ; -> foo"), ("ldur", "x0, [x2, #7]"), ("ret", "")])
    assert "return x2_unknown.field_0x8;" in body and "a1" not in body, body
    # ...unless it was spilled before the call and reloaded after it, which is what the
    # compiler does with an argument it needs on both sides
    body = lift([("stur", "x2, [x29, #-8]"), ("bl", "#0x100", "  ; -> foo"),
                 ("ldur", "x2, [x29, #-8]"), ("ldur", "x0, [x2, #7]"), ("ret", "")])
    assert body.endswith("  return a1.field_0x8;"), body
    # rewritten by a loop: the carried name starts from the argument, and after the loop
    # the register reads as that name, never as the argument
    body = lift([("ldur", "x0, [x2, #7]"), ("add", "x2, x2, #8"), ("subs", "x3, x3, #1"),
                 ("b.ne", "#0x0"), ("ldur", "x0, [x2, #7]"), ("ret", "")])
    assert "var t0 = a1;" in body and "return t0.field_0x8;" in body, body
    assert "a1.field" not in body, body
    # A block no path from the entry reaches is handed no entry name. A catch block is
    # entered with the exception in x0 and the stack trace in x1, and `_run` on the
    # clean fixture printed `_list2(x0, this)` for the two of them.
    body = lift([("mov", "x0, x2"), ("bl", "#0x100", "  ; -> _iso_stub_ThrowStub"),
                 ("brk", "#0"), ("ldur", "x0, [x2, #7]"), ("ret", "")])
    assert "throw a1;" in body and "return x2.field_0x8;" in body, body
    body = lift([("bl", "#0x100", "  ; -> _iso_stub_ThrowStub"), ("brk", "#0"),
                 ("ldur", "x0, [x1, #7]"), ("ret", "")])
    code = "\n".join(ln for ln in body.splitlines() if not ln.strip().startswith("//"))
    assert "return x1.field_0x8;" in body and "this" not in code, body
    # A type-testing stub hands back x0, x1, x2 and x8 and nothing else
    # (TypeTestABI::kPreservedAbiRegisters), so x5 after one is not the argument: it
    # is a name no row sets (#510).
    body = lift([("bl", "#0x100", "  ; -> _iso_stub_DefaultTypeTestStub"),
                 ("ldur", "x0, [x5, #7]"), ("ret", "")])
    assert body == "  var x5_unknown;\n  return x5_unknown.field_0x8;", body
    body = lift([("bl", "#0x100", "  ; -> _iso_stub_DefaultTypeTestStub"),
                 ("ldur", "x0, [x1, #7]"), ("ldur", "x3, [x2, #7]"),
                 ("add", "x0, x0, x3"), ("ret", "")])
    assert body == "  return this.field_0x8 + a1.field_0x8;", body
    # ...and the same holds for a register that came to hold a name some other way: a
    # copy of an argument, a reload of one from its frame slot, or a copy of `this`.
    tts = ("bl", "#0x100", "  ; -> _iso_stub_DefaultTypeTestStub")
    for rows, reg in (([("mov", "x5, x2"), tts], "x5"),
                      ([("stur", "x5, [x29, #-8]"), ("bl", "#0x200", "  ; -> foo"),
                        ("ldur", "x5, [x29, #-8]"), tts], "x5"),
                      ([("mov", "x3, x1"), tts], "x3")):
        body = lift(rows + [("ldur", f"x0, [{reg}, #7]"), ("ret", "")])
        assert body.endswith(f"  return {reg}_unknown.field_0x8;"), body
        assert f"  var {reg}_unknown;" in body, body
    # A box-or-tag check is lifted down its fast path, and the Mint path it cuts calls a
    # stub whose fast path uses x1 as its temporary (AllocateMintABI::kTempReg), so x1
    # past the join is not `this`.
    body = lift([("sbfiz", "x0, x2, #1, #0x1f"), ("cmp", "x2, x0, asr #1"),
                 ("b.eq", "#0x14"),
                 ("bl", "#0x100",
                  "  ; -> _iso_stub_AllocateMintSharedWithoutFPURegsStub"),
                 ("stur", "x2, [x0, #7]"), ("ldur", "x0, [x1, #7]"), ("ret", "")])
    assert body.endswith("  return x1.field_0x8;") and "this" not in body, body


def test_a_value_built_with_its_defaults_is_the_value_it_was():
    """`V` is built about two million times lifting the clean fixture, nearly always
    with nothing but a text and a precedence, and its `__init__` stores only the fields
    that are not at their defaults (#346). A guard that nothing else about it moved:
    what it compares and hashes as, what it prints, every field read, `replace`, a
    copy and a pickle, and that it is still frozen."""
    import copy
    import dataclasses
    import pickle
    from jadart.expr import V, P_ATOM, _SMI_TAG
    bare, full = V("x0"), V("x0", P_ATOM, None, 64, 64, 0, False, None, False)
    names = [f.name for f in dataclasses.fields(V)]
    assert names == ["text", "prec", "wide", "bits", "sext", "smi", "calc", "at", "fp"]
    assert [getattr(bare, n) for n in names] == ["x0", P_ATOM, None, 64, 64, 0, False,
                                                 None, False]
    assert bare == full and hash(bare) == hash(full) and repr(bare) == repr(full)
    assert repr(bare) == ("V(text='x0', prec=%d, wide=None, bits=64, sext=64, smi=0, "
                          "calc=False, at=None, fp=False)" % P_ATOM)
    assert dataclasses.replace(bare, text="x1") == V("x1")
    assert dataclasses.asdict(bare) == dict(zip(names, ["x0", P_ATOM, None, 64, 64, 0,
                                                        False, None, False]))
    assert copy.copy(bare) == bare and pickle.loads(pickle.dumps(bare)) == bare
    other = V("x0", 3, V("x9"), 32, 31, _SMI_TAG, True, (1, 2, 3, 4), True)
    assert [getattr(other, n) for n in names] == ["x0", 3, V("x9"), 32, 31, _SMI_TAG,
                                                  True, (1, 2, 3, 4), True]
    assert dataclasses.replace(other, text="x1").wide == V("x9")
    assert pickle.loads(pickle.dumps(other)) == other
    for field, value in (("prec", 3), ("wide", V("x9")), ("bits", 32), ("sext", 32),
                         ("smi", _SMI_TAG)):
        assert V("x0", **{field: value}) != bare, field
        assert getattr(dataclasses.replace(bare, **{field: value}), field) == value
    # `calc`, `at` and `fp` say where a value came from and are no part of what it is.
    assert V("x0", calc=True, at=(1, 2, 3, 4), fp=True) == bare
    assert hash(V("x0", calc=True, at=(1, 2, 3, 4), fp=True)) == hash(bare)
    with pytest.raises(dataclasses.FrozenInstanceError):
        bare.text = "x1"
    with pytest.raises(dataclasses.FrozenInstanceError):
        bare.bits = 32


def test_an_extended_register_operand_reads_the_part_it_extends():
    """`add x0, x5, w6, sxtw` adds the low 32 bits of x6, sign-extended. Tier 3 printed
    `x5 + x6`, the register whole, and so for every extend, with a shift or without, on
    `add` and `sub` (#369). Each of the eight extends is checked against the arm64
    definition on random inputs, in the 64-bit form and the 32-bit one, where the result
    keeps its low half. An element address reads its index the same way, and a `cmn`
    with an extended operand, which `cmp` already declined, declines."""
    import random
    mask = (1 << 64) - 1
    one = lambda op: _untag_text([("add", f"x0, x5, {op}")])
    assert one("w6, sxtw") == "x5 + x6.toSigned(32)"
    assert one("w6, uxtw") == "x5 + x6.toUnsigned(32)"
    assert one("w6, uxtb") == "x5 + (x6 & 0xff)"
    assert one("w6, sxth #2") == "x5 + (x6.toSigned(16) << 2)"
    assert one("x6, sxtx #1") == "x5 + (x6 << 1)"
    assert _untag_text([("sub", "x0, x5, w6, uxtw #3")]) == (
        "x5 - (x6.toUnsigned(32) << 3)")
    # A value that already is the extension gets no second one, and a literal is folded.
    untag = [("sbfx", "x6, x6, #1, #0x1f"), ("add", "x0, x5, w6, sxtw")]
    assert _untag_text(untag) == "x5 + (x6.toSigned(32) >> 1)"
    assert _untag_text([("sxtw", "x6, w6"), ("add", "x0, x5, w6, sxtw")]) == (
        "x5 + (x6 << 32 >> 32)")
    assert _untag_text([("mov", "w6, #-5"), ("add", "x0, x5, w6, uxtw")]) == (
        "x5 + 0xfffffffb")
    # A 32-bit result truncated on the way is read before the truncation.
    assert _untag_text([("add", "w6, w6, w5"), ("add", "x0, x5, w6, sxtw")]) == (
        "x5 + (x6 + x5).toSigned(32)")
    rng = random.Random(369)
    extends = {"uxtb": 8, "uxth": 16, "uxtw": 32, "uxtx": 64,
               "sxtb": 8, "sxth": 16, "sxtw": 32, "sxtx": 64}
    for mn in ("add", "sub"):
        for kind, bits in extends.items():
            for sh in (0, 1, 3):
                tail = f"{kind} #{sh}" if sh else kind
                reg = "x6" if bits == 64 else "w6"
                wide = _untag_text([(mn, f"x0, x5, {reg}, {tail}")])
                low = _untag_text([(mn, f"w0, w5, w6, {tail}")])
                for _ in range(60):
                    env = _w_env(rng)
                    a, b = env["x5"], env["x6"]
                    part = _sx(b, bits) if kind[0] == "s" else b & ((1 << bits) - 1)
                    want = a + (part << sh) if mn == "add" else a - (part << sh)
                    assert _dart_int(wide, env) == want & mask, (wide, env)
                    part = _sx(b, min(bits, 32)) if kind[0] == "s" else (
                        b & ((1 << min(bits, 32)) - 1))
                    want = a + (part << sh) if mn == "add" else a - (part << sh)
                    assert _dart_int(low, env) == want & 0xffffffff, (low, env)
    # The index of an element address is the extended value, as the address is.
    elem = _lift_rows([("add", "x1, x13, w6, sxtw #2"), ("ldur", "w0, [x1, #0xf]"),
                       ("ret", "")])
    assert elem == ["return x13[x6.toSigned(32)];"], elem
    # A shifted `cmn` keeps its shift, and the carry out of the sum reads it as the
    # carry of `adds` does: it printed `?` while the sum was spelled without it.
    from jadart.cfg import _cond_text
    cmn = lambda cc: _cond_text((0, "cmn", "x5, x6, lsl #3", ""), "b." + cc, "#0")
    assert cmn("eq") == "(x5 + (x6 << 3)) == 0"
    assert cmn("hs") == "(x5 + (x6 << 3)) u< x5" and cmn("hi") == "? u> ?"
    assert _cond_text((0, "cmn", "w5, w6, lsl #3", ""), "b.hs", "#0") == (
        "(w5 + (w6 << 3)) u< w5")   # read at 32 bits where it is printed (#370)
    for cc in ("hs", "lo"):
        for _ in range(60):
            env = _w_env(rng)
            assert _reads_371(cmn(cc), env) == _HOLDS_371[cc](
                *_flags_371("cmn", env["x5"], env["x6"] << 3 & mask)), (cc, env)
    # `cmn x5, w6, sxtw` printed `(x5 + x6) < 0`. No spelling for it here: raw.
    for flags in ("cmn", "cmp"):
        body = _lift_rows([(flags, "x5, w6, sxtw"), ("cset", "x0, lt"), ("ret", "")])
        assert body == ["cset x0, lt", "return x0;"], body


def test_a_function_named_in_the_vm_snapshot_prints_by_its_name():
    """The same through the code: a call to a function whose name is a base string
    printed as its address, 1,291 call sites of the clean fixture, and prints the name
    the vm snapshot gives it (#364). `lift addGlobalRoute` printed `sub_0x2cb2c4(...);`
    where it prints `[]=(...);`, and no `sub_0x` is left in that body."""
    _needs_capstone()
    import collections
    from jadart.disasm import build_pool_map, function_name_by_pc, load_instructions
    body = _lift("addGlobalRoute")
    assert "  []=(...);" in body.split("\n") and "sub_0x" not in body, body
    image, fr, _ = load_instructions(CLEAN)
    assert (fr.base_first_ref, fr.first_ref) == (100, 1082)
    assert fr.strings[894] == "==" and fr.smi_values[904] == 0
    assert (len(fr.strings), len(fr.own_strings())) == (9817, 9013)
    names = collections.Counter(function_name_by_pc(image, fr).values())
    # 6,017 before, and 6,926 until the nine stubs an async or sync* function calls
    # took the names of the vm snapshot's copies (#462).
    assert sum(names.values()) == 6935, sum(names.values())
    assert [names[n] for n in ("==", "[]=", "<anonymous closure>", "add")] == [
        176, 68, 461, 40]
    # A pool slot holding a base string is that string, where it was `pool_0x408`.
    assert build_pool_map(fr)[0x408] == '"."'


def test_every_name_the_lifter_mints_counts_as_its_own():
    """The words a binary may not print as are read from the lifter's tables, not
    copied; this keeps that true for the names it mints with an f-string, so a new
    prefix (`sel_m0x`, `pool_base_0x`) is caught the day it is added (#363)."""
    from jadart.expr import _spells_own
    src = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                       "jadart")
    seen = set()
    for name in ("expr.py", "program.py", "cfg.py"):
        with open(os.path.join(src, name), encoding="utf-8") as fh:
            seen.update(re.findall(r'f"([A-Za-z_][A-Za-z_0-9]*)\{', fh.read()))
    assert {"t", "x", "a", "pool_0x", "sub_0x", "L_0x"} <= seen, sorted(seen)
    for prefix in sorted(seen):
        assert _spells_own(prefix + "1"), prefix


def test_guard_a_read_of_x1_that_is_not_a_second_value_reads_as_before():
    """What #502 leaves as it was: a stub's call followed by a read of x1, a call whose
    x1 is written before it is read, and a call whose x1 the next call destroys."""
    got = _lift_502("bl MINT1\nmov x3, x1\nstur x3, [x20, #23]\nret\n")
    assert got == ["var x1_unknown;", "var t1 = new int();",
                   "x20.field_0x18 = x1_unknown;",
                   "return t1;"], got
    got = _lift_502("bl CALL\nmov x1, #7\nstur x1, [x20, #23]\nret\n")
    assert got == ["var t0 = foo(...);", "x20.field_0x18 = 7;", "return t0;"], got
    got = _lift_502("bl CALL\nbl MINT1\nstur x1, [x20, #23]\nret\n")
    assert got == ["foo(...);", "var x1_unknown;", "var t1 = new int();",
                   "x20.field_0x18 = x1_unknown;", "return t1;"], got
    # A call whose double is read hands back that double and no second value.
    fp = _pair_502()
    fp.code_d0 = lambda pc: True
    got = _lift_502("bl CALL\nstur d0, [x20, #7]\nstur x1, [x20, #15]\nmov x0, x22\n"
                    "ret\n", fp)
    assert got == ["var x1_unknown;", "x20.field_0x8 = foo(...);",
                   "x20.field_0x10 = x1_unknown;",
                   "return NULL;"], got


def test_the_resolver_reads_a_second_value_the_ways_the_lifter_does(monkeypatch):
    """The caller that prints `t0.$2` and the callee that prints `return (a, b);` are
    read off the same rows, so they agree: a second value read past the write barrier
    of a store of the first, past a jump, some rows on, or by the callers of a
    function that hands both straight on. The rows outside the caller are another
    function's, a call to anything but a stub that keeps x1 destroys it, and a stub
    that hands a callee's x1 on is no function whose callers speak (#502)."""
    _needs_capstone()
    import types
    import jadart.disasm
    from jadart.expr import make_return_resolver

    def bl(pc, to):
        return 0x94000000 | (((to - pc) >> 2) & 0x3FFFFFF)

    def b(pc, to):
        return 0x14000000 | (((to - pc) >> 2) & 0x3FFFFFF)
    NOP, RET, READ, WRITE = 0xD503201F, 0xD65F03C0, 0xAA0103E3, 0xAA0203E1
    F, WB, G, J, M, P, Q, R, S, T, U, V = (0x40 * i for i in range(12))
    words, ranges = {}, []

    def put(at, code, owner=7):
        for i, w in enumerate(code):
            words[at + 4 * i] = w
        ranges.append((at, 4 * len(code), owner))
    for at in (F, G, J, M, P, Q, R, S, T, U, V):
        put(at, [NOP, RET])
    put(WB, [NOP, NOP, RET], owner=9)                     # a stub: no Function owns it
    put(0x400, [bl(0x400, F), bl(0x404, WB + 4), READ, RET])
    put(0x440, [bl(0x440, G), RET])                       # hands G's two straight on
    put(0x480, [bl(0x480, 0x440), READ, RET])             # to this one, which reads
    put(0x4c0, [bl(0x4c0, J)])                            # ends at the `bl`
    put(0x4c4, [READ, RET])
    put(0x500, [bl(0x500, M), bl(0x504, P), READ, RET])
    put(0x540, [bl(0x540, Q), b(0x544, 0x54c), WRITE, READ, RET])
    put(0x580, [bl(0x580, R), RET])                       # hands R's on to no reader
    put(0x5c0, [bl(0x5c0, S), RET], owner=9)              # a stub hands S's on
    put(0x600, [bl(0x600, 0x5c0), READ, RET])
    put(0x640, [bl(0x640, T), b(0x644, 0x4c4)])           # jumps out of itself
    put(0x680, [bl(0x680, U)] + [NOP] * 18 + [READ, RET])
    put(0x700, [bl(0x700, V)] + [NOP] * 70 + [READ, RET])
    # X's two pass through two functions to the one that reads them. A ring of
    # functions handing each other's on is no pair, and is one where a reader is.
    X, Y, Z, RA, RB, RC, RD = 0x900, 0x940, 0x980, 0xa00, 0xa40, 0xa80, 0xac0
    put(X, [NOP, RET])
    put(Y, [bl(Y, X), RET])
    put(Z, [bl(Z, Y), RET])
    put(0x9c0, [bl(0x9c0, Z), READ, RET])
    put(RA, [bl(RA, RB), RET])
    put(RB, [bl(RB, RA), RET])
    put(RC, [bl(RC, RD), RET])
    put(RD, [bl(RD, RC), RET])
    put(0xb00, [bl(0xb00, RD), READ, RET])
    # Two functions hand KK's on. The second is read, and the first is read only
    # through a third: found a pair by the second, KK says nothing of the first.
    KK, HA, HB, HC = 0xb40, 0xb80, 0xbc0, 0xc00
    put(KK, [NOP, RET])
    put(HA, [bl(HA, KK), RET])
    put(HB, [bl(HB, KK), RET])
    put(HC, [bl(HC, HA), RET])
    put(0xc40, [bl(0xc40, HB), READ, RET])
    put(0xc80, [bl(0xc80, HC), READ, RET])
    ranges.sort()
    fr = types.SimpleNamespace(functions=[(7, 0, 0, 0)])
    stub = {WB: "_iso_stub_WriteBarrierWrappersStub", P: "bar"}
    monkeypatch.setattr(jadart.disasm, "function_name_by_pc", lambda image, fr: stub)
    res = make_return_resolver(_image_502(words, ranges), fr)
    assert res.pair(F)                    # past the write barrier, entered past its start
    assert res.pair(0x440) and res.pair(G)        # read by a caller, and handed on
    assert not res.pair(J)                # the read is the next function's
    assert not res.pair(M)                # `bar` destroyed x1 before the read
    assert res.pair(Q)                    # past a jump
    assert not res.pair(R) and not res.pair(0x580)
    assert not res.pair(S)                # what a stub's callers read says nothing
    assert not res.pair(T)                # the jump leaves the caller
    assert res.pair(U)                    # 19 rows on
    assert not res.pair(V)                # 71 rows on is past what is read
    assert res.pair(X) and res.pair(Y) and res.pair(Z)
    assert not res.pair(RA) and not res.pair(RB)
    assert res.pair(RC) and res.pair(RD)
    assert res.pair(KK) and res.pair(HA) and res.pair(HC)
    # Whichever is asked first.
    again = make_return_resolver(_image_502(words, ranges), fr)
    assert again.pair(RD) and again.pair(RC) and again.pair(Z) and again.pair(X)
    assert not again.pair(RB) and not again.pair(RA) and not again.pair(R)
    # Without the snapshot's names no call is known for a stub's.
    assert not make_return_resolver(_image_502(words, ranges)).pair(F)
    # A stub that does not give x1 back destroys it like any call.
    stub[WB] = "_iso_stub_AllocateMintStub"
    assert not make_return_resolver(_image_502(words, ranges), fr).pair(F)


def test_the_resolver_says_which_functions_hand_back_two_values():
    """On the clean fixture: benchMakePair's callers read x1 after the call, and so do
    `_distributeSpace`'s, the call performLayout printed as `var t6;` beside it. A
    function whose callers read x0 alone, a stub and an address in no function hand
    back one. A stub's code is no Dart function's, so it cannot hand back two (#502)."""
    _needs_capstone()
    import types
    from jadart.disasm import load_instructions
    from jadart.expr import make_return_resolver
    image, fr, _hdr = load_instructions(CLEAN)
    at = image.anchor_va
    res = make_return_resolver(image, fr)
    make_pair, distribute, overflow = 0xb7f5c, 0x6f4d0, 0x19ebf0
    assert res.pair(make_pair) and res.pair(distribute)
    assert res.may_pair(make_pair)
    assert not res.pair(0x2c30d0 - at)            # Rect.topRight: its callers read x0
    assert not res.pair(overflow) and not res.may_pair(overflow)
    assert make_return_resolver(image).may_pair(overflow)    # no snapshot: no stubs
    assert not res.pair(len(image.text) + 64) and not res.may_pair(len(image.text) + 64)
    peers = types.SimpleNamespace(peers=lambda pc, n: [make_pair])
    assert res.pair_by_table(0x2c30d0 - at, peers)
    assert not res.pair_by_table(make_pair, types.SimpleNamespace(peers=lambda pc, n: []))
    assert not res.pair_by_table(len(image.text) + 64, peers)       # in no function


def test_a_chain_whose_last_copy_nothing_reads_carries_no_name():
    """Four loops hand a register on by a `mov`, and the exit of the last copies
    its register into one nothing reads. The machine reads it there, so each
    loop is carried in turn, and none of the names says anything: no line reads
    the last, only the write of the last reads the one before, and so on up the
    chain. The step that takes away a name nothing reads ran once and left the
    rest. It runs until none is left, and the counters are the only names
    (#507)."""
    regs, rows = ["x8", "x11", "x13", "x2"], []
    for j, r in enumerate(regs):
        rows += [f"ldur {r}, [x3, #{7 + 8 * j:#x}]", "mov x7, #0", f"L{j}:"]
        rows += ["ldur x10, [x3, #0x6f]"] * (j == 0)
        rows += ["cmp x7, x5", f"b.ge L{j}X"]
        rows += ["ldur x4, [x3, #0x67]", "tbnz x4, #1, LB"] * (j == 3)
        rows += ["add x7, x7, #1", f"mov {r}, {regs[j - 1] if j else 'x10'}",
                 f"b L{j}", f"L{j}X:"]
    body = _lift_485("\n".join(rows + ["stur x7, [x3, #0x77]", "ret", "LB:",
                                       "mov x10, x2", "ret"]))
    names = [ln for ln in body if re.match(r"(var )?t\d+ ", ln)]
    assert names == [f"{d}t{k}{op};" for k in range(4)
                     for d, op in (("var ", " = 0"), ("", " += 1"))], body


def test_a_test_reads_its_register_after_the_test_before_it_wrote_it():
    """`subs x5, x5, #1; b.eq S` then `cmp x5, #2; b.eq S`: the first side reads x5
    before the `subs` and the second after it, each from the flags of its own block.
    Spelled from the first block's alone, the second read `t0 != 2` too (#425)."""
    got = [ln.strip() for ln in _lift_485(
        "subs x5, x5, #1\nb.eq LS\ncmp x5, #2\nb.eq LS\nstur x6, [x3, #0x17]\nret\n"
        "LS:\nstur x5, [x3, #0xf]\nret\n")]
    assert got[:2] == ["var t0 = x5;", "if (t0 != 1 && (x5 - 1) != 2) {"], got


def test_guard_a_name_read_out_of_scope_in_one_walk_is_declared_ahead():
    """A guard, which passes on main: where the walk that ships is the first one, the
    set is its own and a name its loop reads past the arm that set it is declared
    ahead, `var t2;`, as before (#486). It is taken off that walk's own lines, with no
    walk made again for it: the set is marked as that walk's, or the last step took it
    for another walk's and walked once more to ask it again."""
    src = """mov x2, x0
    mov x3, x1
    L1:
    cbz x3, L2
    bl CALL
    mov x2, x0
    ldr x3, [x2, #0xf]
    b L1
    L2:
    mov x0, x2
    bl CALL
    tbz w0, #4, L5
    mov x0, #1
    ret
    L5:
    mov x0, #2
    ret"""
    from jadart import expr
    walks, was = [0], expr.Lifter.__init__

    def counted(self, *a, **kw):
        walks[0] += 1
        was(self, *a, **kw)

    expr.Lifter.__init__ = counted
    try:
        body = _lift_485(src)
    finally:
        expr.Lifter.__init__ = was
    assert _ahead_486(body) == {"t2"} and "t2 = foo(...);" in body, body
    assert walks[0] == 1, walks


def test_guard_a_name_a_carrying_walk_reads_out_of_scope_is_declared_ahead():
    """A guard, which passes on main: where a loop carries a register out, the walk
    made with the carry asks for its own names declared ahead and takes them (#486).
    Its set here is `t2`, the same name the first walk asked for: kept as the first
    walk's, it ended the asking with no walk to take it, and `var t2 = foo(...);`
    stood in the arm that set it with the loop's tail reading it past the arm."""
    src = """mov x2, x0
    mov x3, x1
    L1:
    cbz x3, L2
    ldr x4, [x3, #7]
    cbz x4, L2
    bl CALL
    mov x2, x0
    ldr x3, [x2, #0xf]
    b L1
    L2:
    mov x0, x2
    ret"""
    body = _lift_485(src)
    assert _ahead_486(body) == {"t2"} and "t2 = foo(...);" in body, body


def test_a_value_used_once_is_inlined_past_a_bare_declaration():
    """A name declared ahead is declared where its first set was, and that can be
    between a value used once and its reader: fluffychat isolate+0x18e5e4 printed
    `var t21 = any(t20, t19);`, `var t24;`, `if (t21) {` where main printed
    `if (any(t20, t19)) {`. A bare `var` computes nothing, so the fold looks past it,
    and past any run of them; a line that computes something still stops it."""
    from jadart.expr import _inline_single_use
    got = _inline_single_use(["  var t21 = any(t20, t19);", "  var t24;", "  var t25;",
                              "  if (t21) {", "    t24 = 1;", "  }"], {"t21"})
    assert got == ["  var t24;", "  var t25;", "  if (any(t20, t19)) {", "    t24 = 1;",
                   "  }"], got
    lines = ["  var t21 = any(t20, t19);", "  var t24 = f();", "  if (t21) {", "  }"]
    assert _inline_single_use(lines, {"t21", "t24"}) == lines


_SCOPE_486 = "\n".join(
    ["ldur d0, [x0, #7]", "cbz x1, A1", "str q0, [x15, #-0x10]!", "bl DBL",
     "ldr q0, [x15], #0x10", "cbz x2, A2", "A1:", "add x4, x4, #1", "A2:"]
    + [ln for i in range(10) for ln in (
        f"cbz x1, B{i}", f"ldur d0, [x5, #{7 + 8 * i}]", f"cbz x2, C{i}", f"B{i}:",
        "add x4, x4, #1", f"C{i}:")]
    + ["stur d0, [x11, #23]", "stur x4, [x11, #31]", "cmp x0, x4", "b.ge T1",
       "mov x1, x4", "bl CALL", "mov x4, x0", "and x19, x4, #3", "M2:", "cbz x4, M5",
       "cbz x3, M6", "mov x0, x1", "ret", "M6:", "M5:", "cbz x19, M3",
       "sub x19, x19, #1", "b M2", "M3:", "ret", "T1:", "ldur x6, [x20, #39]",
       "bl THROW"])


def test_no_name_is_read_outside_the_scope_of_its_declaration():
    """The set of names declared ahead is taken by the walk it was asked of, and a walk
    made with other pairs in doubt is still that walk (#486): which pairs a try counted
    changes nothing it prints. Keyed on them, the set was refused on every round and
    seven walks shipped `var t14;` inside `if (x1 != 0) {` with reads after the block
    closed, sixteen names in all. Main declared them at the top in three walks."""
    from jadart.expr import _out_of_scope, _unbound
    body = _lift_485(_SCOPE_486)
    assert not _out_of_scope(body) and not _unbound(body), body


def _set_never_read(body):
    """The `tN` names a lifted body assigns and no line of it reads (#491)."""
    from jadart.expr import _SET_RE, _TMP_RE
    assigned, read = set(), set()
    for ln in body:
        m = _SET_RE.match(ln)
        if m:
            assigned.add(m.group(1))
        read.update(_TMP_RE.findall(ln[m.end():] if m else ln))
    return assigned - read


def test_a_block_that_would_empty_keeps_one_dead_name():
    """A dead name stays where dropping it would leave a block holding nothing, and one
    is enough. Every dead name of such a block stayed, so `t10 = x1;` beside `t9 = x1;`
    stayed with it, though the arm keeps `t9 = x1;` for `t9 = t6;`, all the other arm
    holds (`_handleStatusChanged` on the clean fixture once the chain behind `t9` goes,
    #491)."""
    from jadart.expr import _drop_dead_phis
    # The third arm lives, so the `if` is not one every arm of which empties (#570).
    lines = ["  var t9;", "  var t10 = t6;", "  if (c) {", "    t9 = t6;",
             "  } else if (d) {", "    t9 = x1;", "    t10 = x1;", "  } else {",
             "    f(x);", "  }", "  return x0;"]
    out = _drop_dead_phis(lines, {"t9", "t10"})
    assert out == ["  var t9;", "  if (c) {", "    t9 = t6;", "  } else if (d) {",
                   "    t9 = x1;", "  } else {", "    f(x);", "  }", "  return x0;"], out


def test_guard_a_dead_name_kept_for_its_block_keeps_what_it_reads():
    """A guard, which passes on main: a dead name kept so that its block does not empty
    goes on reading what its lines read, so the name it copies stays even though the
    only reader is that kept line (#491). Dropping both and keeping one would print
    `t2 = t1;` with no line setting `t1`."""
    from jadart.expr import _drop_dead_phis
    lines = ["  var t1 = x1;", "  var t2;", "  if (c) {", "    t2 = t1;", "  } else {",
             "    f(x);", "  }", "  return x0;"]           # one live arm (#570)
    assert _drop_dead_phis(lines, {"t1", "t2"}) == lines


def test_guard_a_block_that_would_empty_keeps_the_name_a_line_read():
    """A guard, which passes on main: where every name of a block that would empty
    goes, the one kept is one some line read, which main kept as read, `t1 = FP[...];`
    for an optional argument, not the count beside it nothing read (#491). Keeping the
    block's first name printed `var t0;` with `t0 = 1;` and `t0 = 0;` in its place in
    the prologue of an async function on one of the corpus builds."""
    from jadart.expr import _drop_dead_phis
    lines = ["  var t0;", "  var t1;", "  if (c) {", "    t0 = 1;", "    t1 = y;",
             "  } else if (d) {", "    t0 = 0;", "    t1 = false;", "  } else {",
             "    f(x);", "  }", "  var t2 = t1;", "  return x0;"]   # one live arm (#570)
    out = _drop_dead_phis(lines, {"t0", "t1", "t2"})
    assert out == ["  var t1;", "  if (c) {", "    t1 = y;", "  } else if (d) {",
                   "    t1 = false;", "  } else {", "    f(x);", "  }",
                   "  return x0;"], out


def test_hash_code_and_solve_set_no_name_they_never_read():
    """`get:hashCode` on the clean fixture saves q1 to q3 round each of three slow paths,
    and each join named them again: `var t10 = q1;`, `var t24 = t11;` and `var t38 =
    t25;` were set and never read, the chains behind three names the pass took. And
    `solve()` read `var t25 = t21[t22 * t20 + t24];` only by a copy nothing reads, so it
    is left unread once the copy goes unless the pass takes such a value too (#491)."""
    _needs_capstone()
    for target in ("isolate+0xfc2ac", "isolate+0x14cc44"):
        body = _lift_json(target)["body"]
        assert not _set_never_read(body), (target, _set_never_read(body))


@_gotos_kept
def test_an_exit_whose_target_reads_no_name_copies_nothing_into_it():
    """The block two gotos leave to reads x8, so the loop carries it, and the `break`
    out to the block that only returns copied the bare register into the name, `t1 =
    x8;`, where nothing after it reads x8. A name no line reads at the head is set on
    a way out only where that way's target reads it: the gotos, and not the `break`
    (#504)."""
    got = _lift_485("and x5, x5, #7\nmov x7, #0\nL1:\ncmp x7, x5\nb.ge LX\n"
                    "add x8, x7, #1\ncmp x8, #5\nb.eq Lout\ntbz x7, #0, La\n"
                    "add x8, x7, #3\ncmp x8, #7\nb.eq Lout\nb Lb\nLa:\nadd x8, x7, #5\n"
                    "Lb:\nadd x7, x7, #1\ncmp x7, #6\nb.eq LX\nb L1\nLX:\nmov x0, #0\n"
                    "ret\nLout:\nstur x8, [x3, #0xf]\nmov x0, #1\nret\n")
    assert got.count("t1 = t0 + 3;") == 1 and got.count("t1 = t0 + 1;") == 1, got
    assert "if ((t0 + 1) == 6) break;" in got, got
    assert not any(re.search(r"\bx8\b", ln) for ln in got), got


def test_a_name_given_a_tagged_word_keeps_the_bound_of_the_value():
    """A name an `if` gives two such words is under 2**9, so it needs no conversion
    either (#418)."""
    got = _tag_418("cbz x3, A\nldurb w8, [x1, #7]\nlsl x6, x8, #1\nb B\nA:\n"
                   "ldurb w8, [x1, #9]\nlsl x6, x8, #1\nB:\n")
    assert got[6] == "if (t0 == 0x44) {", got


def test_a_way_in_that_puts_a_register_back_keeps_what_the_other_set():
    """`x = c ? 6 : x`, with x1 read back from its slot on the other way in. That way was
    taken to have lost x1, as a pop after a call has, so nothing named the two, and the 6
    was printed nowhere: `return x1;` for both. So too a copy, and x1 put back on both
    ways of a test inside."""
    push = "stp x29, x30, [x15, #-16]!\nmov x29, x15\nsub x15, x15, #32\n"
    pop = "mov x15, x29\nldp x29, x30, [x15], #16\nret\n"
    use = "LB:\nstur x1, [x20, #0xf]\nmov x0, x1\n"
    one = ["var t0 = x1;", "if (x2 != 0) {", "t0 = 6;", "}", "x20.field_0x10 = t0;",
           "return t0;"]
    slot = "ldur x1, [x29, #-8]\n"
    assert _lift_485(push + "stur x1, [x29, #-8]\ncbz x2, LA\nmov x1, #6\nb LB\nLA:\n"
                     + slot + use + pop) == one
    assert _lift_485("mov x9, x1\ncbz x2, LA\nmov x1, #6\nb LB\nLA:\nmov x1, x9\n"
                     + use + "ret\n") == one
    got = _lift_485(push + "stur x1, [x29, #-8]\ncbz x2, LA\ncbz x3, LC\nmov x1, #6\n"
                    "b LB\nLC:\n" + slot + "b LB\nLA:\n" + slot + use + pop)
    assert "t0 = 6;" in got and got[-1] == "return t1;", got


def test_a_raw_line_says_the_word_a_tagged_register_holds():
    """The note on a raw instruction gives the value of each register it reads. For one
    that holds a Smi it gave the integer, or nothing where that is the register's own."""
    for first, said in (([], "x1"), (["mov x1, x3"], "x3")):
        got = _lift_485("\n".join(first + [
            "sbfiz x1, x1, #1, #0x1f", "umulh x0, x1, x6", "ret"]))
        assert got[0].endswith(f"// x1 holds {said}.toSigned(31) << 1"), got


def test_a_copied_box_keeps_its_value_where_the_copies_meet():
    """Both ways to the box of x1 get a copy of it, so no label is left and the `if`s name
    x0 where they meet. One copy boxes x0 itself, which x1 holds there: the body came out
    as `return x0;` and nothing else (#425)."""
    got = _lift_485("""
        tbnz x7, #2, LB
        mov x1, x0
        tbz x0, #1, LJ
        LB:
        sbfiz x0, x1, #1, #0x1f
        cmp x1, x0, asr #1
        b.eq LJ
        bl MINT
        stur x1, [x0, #7]
        LJ:
        ret
        """)
    assert got == ["var t1;", "if ((x7 >> 2) & 1 == 0) {", "var t0 = x0;",
                   "if ((x0 >> 1) & 1 != 0) {", "t0 = x0 << 1;", "}", "t1 = t0;",
                   "} else {", "t1 = x1 << 1;", "}", "return t1;"], got


def test_a_block_that_may_leave_or_runs_off_the_rows_is_not_a_value_to_copy():
    """A tail that ends in a branch out of the function goes on to one block, and one the
    decoded rows end in goes on to none: neither only sets a value for the join (#425)."""
    from jadart import expr
    head = ("cbz x9, LX\ncbz x8, LB\nstur x5, [x9, #7]\nb LJ\nLX:\ncbz x1, LB\n"
            "stur x6, [x9, #7]\n{}LB:\nstur x7, [x9, #15]\n{}")
    join = "LJ:\nstur x0, [x2, #7]\nret\n"
    for end, copies in ((("b LJ\n", "cbz x5, #0x9000\n" + join), 0),
                        ((join, ""), 0), (("b LJ\n", join), 1)):
        g = expr.tier3_graph(_rows_noted_425(head.format(*end)))
        assert sum(b >= expr._COPY_AT for b in g.blocks) == copies, (end, g.blocks)


def test_a_register_with_no_value_is_not_saved_under_its_bare_name():
    """A bare name says what the function came in with. After a call in a loop x0 has no
    value, and at a join of a way past such a loop neither has x7: saved round the stub
    and kept, they printed `return x0;` and `x2.field_0x8 = x7;` for what the call left.
    They read as any other load of the stack does."""
    got = _lift_485("""
        L1:
        cbz x24, L3
        bl CALL
        b L1
        L3:
        cbz x23, LS
        b L3
        L4:
        ret
        LS:
        stp x0, x2, [x15, #-0x10]!
        stp x4, x7, [x15, #-0x10]!
        bl DBL
        ldp x4, x7, [x15], #0x10
        ldp x0, x2, [x15], #0x10
        b L4
        """)
    assert any("new double()" in ln for ln in got), got
    assert "return x0;" not in got, got
    got = _lift_485("""
        cbz x3, L3
        L1:
        cbz x5, L2
        sub x5, x5, #1
        bl CALL
        b L1
        L2:
        cbnz x6, L4
        stur x6, [x2, #0x1f]
        L4:
        b L5
        L3:
        cmp x5, x6
        b.ge L5
        ret
        L5:
        cbz x4, LS
        LB:
        stur x7, [x2, #7]
        ret
        LS:
        str x7, [x15, #-8]!
        bl DBL
        ldr x7, [x15], #8
        b LB
        """)
    assert any("new double()" in ln for ln in got), got
    assert not any(ln.endswith(".field_0x8 = x7;") for ln in got), got


def test_guard_591_a_raw_line_leaves_the_other_spellings_their_names():
    # A row printed verbatim writes the register, and the lines after it read what it
    # put there by the register's bare name, under every spelling (#114, #134).
    out = _lift_485("ldur q0, [x20, #39]\nins v0.d[0], x3\nstur q0, [x20, #7]\nret\n")
    assert out == ["ins v0.d[0], x3", "x20.field16_0x8 = q0;", "return d0;"]


def test_guard_586_a_cut_of_a_value_that_may_be_wider_stays():
    """What #586 leaves cut: a w copy of an argument or of an 8-byte load, a 32-bit sum
    of a 4-byte load, an extend narrower than the load, a reload of a w save of an
    argument, and a name one way into a join leaves unbounded."""
    for head, tail, want in (
            ("nop", "mov w0, w1", "x1.toUnsigned(32)"),
            ("ldur x2, [x1, #7]", "mov w0, w2", "x1.field_0x8.toUnsigned(32)"),
            ("ldur w2, [x1, #7]", "add w0, w2, #1", "(x1.field_0x8 + 1).toUnsigned(32)"),
            ("ldurh w2, [x1, #7]", "uxtb w0, w2", "x1.field2_0x8 & 0xff"),
            ("ldur w2, [x1, #7]", "uxth w0, w2", "x1.field_0x8 & 0xffff"),
            ("ldur x2, [x1, #7]", "add x0, x3, w2, uxtw",
             "x3 + x1.field_0x8.toUnsigned(32)"),
            ("stur w1, [x29, #-8]", "ldur w0, [x29, #-8]", "x1.toUnsigned(32)")):
        got = _lift_485(f"{head}\n{tail}\nret\n")
        assert got[-1] == f"return {want};", (tail, got)
    got = _lift_485("cbz x3, A\nand x5, x2, #0xff\nb B\nA:\nmov x5, x4\nB:\n"
                    "stur x6, [x1, #7]\nmov w0, w5\nret\n")
    assert got[-1] == "return t0.toUnsigned(32);", got


def test_guard_only_a_name_no_line_sets_is_spelled_unknown():
    """A string that spells a temporary is text of the binary and stays, and so does a
    temporary a line gives a value. A name read out of the snapshot that spells
    such a register is no value to print, as `t0` is not (#363, #587)."""
    import jadart.expr as E
    assert E._name_unknown(["var t0;", 'f("t0", t0, t1);   // x4 holds t0'],
                              {"t0": "x4"}) == [
        "var x4_unknown;", 'f("t0", x4_unknown, t1);   // x4 holds x4_unknown']
    for line in ("t0 = 3;", "var t0 = 3;", "t0 += 8;", "t0 ^= 1;"):
        assert E._name_unknown([line, "return t0;"], {"t0": "x4"}) == [
            line, "return t0;"]
    assert E._name_unknown(["if (t0 == 3) {"], {"t0": "x4"}) == [
        "if (x4_unknown == 3) {"]
    assert E._spells_own("x4_unknown") and E._spells_own("d3_unknown_2")
    assert not E._spells_own("x_unknown") and not E._spells_own("unknown")


def test_a_row_s_registers_and_its_masks_say_the_same():
    """`_def_use` keeps the masks and the registers `_lift_block` names a value ahead
    of beside each pair of sets, one for every row that reads and writes the same. They
    are what the sets say, on arm64 and after a turn as arm32, whose own registers are
    others (#596)."""
    from jadart import expr
    rows = {(mn, op) for i in range(20) for _a, mn, op, _n in _ordinary_346(i)}
    rows |= {("bl", "#0x40"), ("ret", ""), ("ldr", "x1, [x2, x3, lsl #3]"),
             ("mov", "x30, x15"), ("ldp", "q0, q1, [x15], #0x20"), ("nop", "")}

    def check():
        for mn, op in sorted(rows):
            pair = expr._def_use(mn, op)
            assert pair == expr._def_use_uncached(mn, op)
            assert expr._def_use_masks(mn, op) == tuple(map(expr._reg_mask, pair))
            named, mask = pair.named
            regs = sorted(set(pair[0]) - (expr._SPECIAL - {expr._lr()}))
            assert named == tuple((r, expr._reg_mask((r,))) for r in regs), (mn, op)
            assert mask == expr._reg_mask(regs)

    check()
    with expr.use_target(expr.ARM32):
        for mn, op in (("mov", "r0, r1"), ("ldr", "lr, [sp]"), ("mov", "r15, r1")):
            named = [r for r, _b in expr._def_use(mn, op).named[0]]
            assert named == sorted(set(expr._def_use(mn, op)[0])
                                   - (expr._SPECIAL - {expr._lr()})), (mn, op)
    check()


def _expr_that_picks_the_order_of_a_set():
    """A copy of jadart.expr whose loops walk a set of strings in the order `backwards`
    says, and which lists in `named` each line whose loop over one was open when a name
    was made. The order such a set has by itself is the hash seed's, one per process."""
    import ast
    from jadart import expr
    copy = types.ModuleType("jadart.expr_in_order")
    copy.backwards, copy.named, is_open = False, [], []

    def in_order(x, line):
        if not isinstance(x, (set, frozenset)) or len(x) < 2 or not all(
                isinstance(e, str) for e in x):
            yield from x
            return
        is_open.append(line)
        try:
            yield from sorted(x, reverse=copy.backwards)
        finally:
            is_open.remove(line)

    class Loops(ast.NodeTransformer):
        def loop(self, n):
            self.generic_visit(n)
            if isinstance(n.iter, (ast.Name, ast.Attribute, ast.BinOp, ast.Call)):
                at = n.iter
                n.iter = ast.fix_missing_locations(ast.copy_location(ast.Call(
                    ast.Name("_in_order", ast.Load()), [at, ast.Constant(at.lineno)],
                    []), at))
            return n
        visit_For = visit_comprehension = loop

    with open(expr.__file__, encoding="utf-8") as f:
        tree = Loops().visit(ast.parse(f.read()))
    copy.__package__, copy._in_order = "jadart", in_order
    sys.modules[copy.__name__] = copy           # its dataclasses look themselves up
    try:
        exec(compile(tree, expr.__file__, "exec"), copy.__dict__)
    finally:
        del sys.modules[copy.__name__]
    mint = copy.Lifter._mint

    def noted(self, *args):
        copy.named.extend(is_open)
        return mint(self, *args)
    copy.Lifter._mint = noted
    return copy


def test_no_name_is_made_in_the_order_of_a_set():
    # The first read of a value nobody knows gives it a name (`State.get`), so a loop
    # that reads the registers of a set numbers them in the order of the set, and that
    # is the hash seed's: one binary printed `if (!(t1 >= t2))` in one run and
    # `if (!(t2 >= t1))` in the next (#596). Each body reaches one of the loops that did.
    lift = _expr_that_picks_the_order_of_a_set()
    compared = """
ldur q0, [x20, #7]
ldur q1, [x20, #0x17]
fcmp d1, d0
b.ge L
stur x2, [x20, #0xf]
L:
ret
"""
    bodies = (compared, """
fadd d3, d3, d1
ldur q1, [x20, #7]
ldur q1, [x20, #0x1f]
fadd d1, d3, d2
""", """
L:
bl #0x9200
ldur q0, [x20, #0xf]
cbnz x24, L
fcsel d2, d1, d0, lt
""", """
bl #0x9200
stur d1, [x29, #-0x18]
ldur q2, [x20, #7]
L:
bl #0x9400
cbnz x24, L
""", """
L:
bl #0x9300
ldur q0, [x29, #-0x10]
b.gt M
fsub d0, d2, d3
b.gt L
b.lt M
M:
stur x2, [x20, #0x17]
ret
""", """
L:
bl #0x9200
ldur q1, [x20, #7]
b.gt M
cbnz x24, L
b M
M:
fsub d2, d2, d1
""", """
L:
csel x3, x3, x0, eq
bl #0x9000
b.lt M
cbnz x24, L
ldur q2, [x20, #0x1f]
M:
fcmp d2, d1
fcvt s1, d0
""", """
ret
L:
fcsel d2, d2, d0, lt
ldur q3, [x20, #0x1f]
M:
fcvt d0, s0
b.vc M
fcsel d2, d1, d3, lt
cbnz x24, L
""")
    for asm in bodies:
        rows, texts = _noted_509(_rows_485(asm), 0x1000), []
        for lift.backwards in (False, True):
            texts.append(lift.lift_function(rows))
            assert not lift.named, (asm, sorted(set(lift.named)))
        assert texts[0] == texts[1], (asm, texts)
    assert re.search(r"if \(!\(t\d+ >= t\d+\)\)", "\n".join(
        lift.lift_function(_noted_509(_rows_485(compared), 0x1000))))
