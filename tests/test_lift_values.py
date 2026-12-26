"""Tier 3: integers, doubles, widths and comparisons."""
import math
import os
import re

import jadart

from helpers import (
    _CHECK_509, CLEAN, _FRAMED_509, _HOLDS_371, _INLINE_509, _NAMED_418, _POOL_509,
    _SAVE_509, _SAVES_509, _SENTINEL_415, _SMI_509, _STORE_509, _THREAD_509, _ann,
    _box_509, _capstone_available, _cmp_415, _cmp_417, _cut_509, _dart_int, _flags_371,
    _lift_361, _lift_415, _lift_485, _lift_asm, _lift_pooled_509, _lift_rows, _lost,
    _needs_capstone, _noted_509, _reads_371, _rows_485, _skip, _sx, _tag_418, _tag_read,
    _untag_text, _w_env,
)


def test_tier3_strips_smi_box_idiom():
    # The Smi int-boxing idiom (sbfiz XD,XS,#1; cmp XS,XD,asr #1; b.eq; AllocateMint) must
    # not leak as a bogus self-comparison `if (x != x)`, and the Smi tag `sbfiz` must not
    # appear raw. benchRunAll boxes several int results and exercises this.
    if not _capstone_available():
        _skip("  SKIP test_tier3_strips_smi_box_idiom (no capstone)")
    import re
    from jadart.disasm import (load_instructions, disassemble_function,
                               function_name_by_pc, build_pool_map)
    from jadart.expr import lift_function, make_arity_resolver
    image, fr, _ = load_instructions(CLEAN)
    refs = [r for r, nr, ow, kt in fr.functions if fr.strings.get(nr) == "benchRunAll"]
    body = "\n".join(lift_function(
        _ann(image, disassemble_function(image, refs[0]),
             function_name_by_pc(image, fr), build_pool_map(fr)),
        build_pool_map(fr), arity=make_arity_resolver(image)))
    assert "sbfiz" not in body, "Smi tag (sbfiz) leaked as raw arm64"
    assert not re.search(r"if \((\w[\w.]*) != \1\)", body), "Smi overflow-check leaked as `x != x`"


def test_the_null_test_chain_that_found_the_false_edge_reads_as_source():
    """`FocusTraversalPolicy.next` on the clean fixture, which is the shape #234 names.

    The compiler lays out three one-instruction blocks, each a `bl` to the null-cast-error
    stub, so the arms of three null tests can branch into them. With the fall-through kept,
    the lift printed the last as `throw NullCastError(); goto L_0x12c928;`, a jump out of a
    throw, and the two `if`s above it lost their else arms to the edge. Nothing in the
    range changes but the edges, so the whole body is pinned here."""
    if not _capstone_available() or not os.path.exists(CLEAN):
        _skip("  SKIP test_the_null_test_chain_that_found_the_false_edge_reads_as_source")
    from jadart.disasm import (load_instructions, disassemble_range,
                               function_name_by_pc, build_pool_map)
    from jadart.expr import lift_function, make_arity_resolver
    image, fr, _ = load_instructions(CLEAN)
    cr = next(c for c in image.all_ranges if c.pc_offset == 0x12c8bc)
    dis = disassemble_range(image, cr)
    body = [ln.rstrip() for ln in lift_function(
        _ann(image, dis, function_name_by_pc(image, fr), build_pool_map(fr)),
        build_pool_map(fr), arity=make_arity_resolver(image))]
    assert body == [
        "  if (THR.field_0x78.field_0xad1 != NULL) {",
        "    if (THR.field_0x78.field_0xad1.field_0xf0 != NULL) {",
        "      if (THR.field_0x78.field_0xad1.field_0xf0.field_0x14.field_0x2c != NULL) {",
        "        return nextFocus(THR.field_0x78.field_0xad1.field_0xf0.field_0x14"
        ".field_0x2c);",
        "      } else {",
        "        throw NullCastError();",
        "      }",
        "    } else {",
        "      throw NullCastError();",
        "    }",
        "  } else {",
        "    throw NullCastError();",
        "  }"], body


def test_movk_completes_a_wide_constant():
    # A 32-bit constant is built in halves. Only the first was modelled, so `movk` printed
    # as raw arm64 and took the register it was building back to opaque with it.
    body = _lift_asm([("mov", "x2, #0x1c8"), ("movk", "x2, #0x3b, lsl #16"),
                      ("mov", "x0, x2"), ("ret", "")])
    assert "return 0x3b01c8;" in body, body
    # movk INSERTS into what is already there, so with an unknown starting value there is
    # nothing to compute and the instruction stays raw.
    body = _lift_asm([("ldr", "x2, [x3, #0x10]"), ("movk", "x2, #0x3b, lsl #16"),
                      ("mov", "x0, x2"), ("ret", "")])
    assert "movk" in body, body


def test_conditional_select_is_rendered_only_against_a_known_comparison():
    # csel is exact: the architecture defines it as `d = cond ? a : b`.
    body = _lift_asm([("cmp", "x1, x2"), ("csel", "x0, x3, x4, eq"), ("ret", "")])
    assert "return x1 == x2 ? x3 : x4;" in body, body
    body = _lift_asm([("cmp", "x1, x2"), ("cset", "x0, ne"), ("ret", "")])
    assert "return x1 != x2 ? 1 : 0;" in body, body
    body = _lift_asm([("cmp", "x1, x2"), ("csinc", "x0, x3, x4, lt"), ("ret", "")])
    assert "return x1 < x2 ? x3 : x4 + 1;" in body, body
    # Flags set somewhere this block cannot see are not a predicate we may print.
    body = _lift_asm([("csel", "x0, x3, x4, eq"), ("ret", "")])
    assert "csel" in body and "?" not in body, body
    # ...and neither are flags whose operands have since been overwritten.
    body = _lift_asm([("cmp", "x1, x2"), ("add", "x1, x1, #1"),
                      ("csel", "x0, x3, x4, eq"), ("ret", "")])
    assert "csel" in body, body
    # `vs` after fcmp means "unordered", i.e. a NaN operand. It has no relational
    # spelling, so it does not get one.
    body = _lift_asm([("fcmp", "d1, d2"), ("csel", "x0, x3, x4, vs"), ("ret", "")])
    assert "csel" in body, body


def test_a_double_comes_back_only_with_proof():
    # #115. d0 is the return only when the code proves it; otherwise x0 is.
    # A d0 nothing reads but the `ret`: `get:radiusMax` reads a double field off what a
    # call returned. x0 holds that call's result and is not what comes back, because the
    # compiler does not emit a write nothing reads.
    body = _lift_asm([("bl", "#0x40"), ("ldur", "d0, [x0, #0x87]"), ("ret", "")])
    assert body.strip() == "return sub_0x40(...).field_0x88;", body
    # x0 never written on the way to the `ret`: a compare reads the double, so the rule
    # above does not hold, and x0 would be whatever the function was handed.
    body = _lift_asm([("fadd", "d0, d0, d1"), ("fcmp", "d0, d2"), ("ret", "")])
    assert body.strip() == "return d0 + d1;", body
    # V0 under another name is still d0: `mov v0.16b, v1.16b` is how a double reaches
    # the return register at a join (`Threshold.transformInternal`), and an `eor` of V0
    # with itself writes 0.0 without reading anything.
    body = _lift_asm([("ldur", "x0, [x1, #7]"), ("ldur", "d1, [x0, #7]"),
                      ("cbz", "x2, #0x14"), ("mov", "v0.16b, v1.16b"), ("ret", ""),
                      ("eor", "v0.16b, v0.16b, v0.16b"), ("ret", "")])
    assert body.count("return ") == 2 and "return x1.field_0x8;" not in body, body
    # A slow path's restore is not such a write. `round` on 3.4.4 saves q0 around the
    # call that boxes its result and pops it back after; nothing reads it, and what the
    # function returns is the int it built in x0.
    body = _lift_asm([("ldur", "d0, [x1, #7]"), ("fcvtzs", "x0, d0"),
                      ("cbz", "x2, #0x10"), ("b", "#0x1c"), ("str", "q0, [x15, #-0x10]!"),
                      ("bl", "#0x40"), ("ldr", "q0, [x15], #0x10"), ("ret", "")])
    ret = re.search(r"return (t\d+);", body)
    assert ret and f"{ret.group(1)} = x1.field_0x8.toInt();" in body, body
    # Nothing proves either: x0 written, and the double read by a compare as well as by
    # the `ret`. The old rule would take d0, the register written last, and printing what
    # it holds would claim a double comes back; the `ret` says only the register (#64).
    body = _lift_asm([("ldur", "x0, [x1, #7]"), ("fadd", "d0, d0, d1"),
                      ("fcmp", "d0, d2"), ("ret", "")])
    assert body.strip().endswith("return d0;"), body


def test_a_width_change_renders_as_the_value_it_produces():
    """Sign and zero extension are VALUE changes, and printing the source register said
    they were not.

    `sxtb x0, w1` rendered as `x1`: for x1 = 0xff the machine holds -1 and the output read
    255. That is not a gap, it is a confident wrong answer, which is the one thing this
    lifter does not emit, `sbfiz` two lines above it already declines rather than
    approximate, and `lower.py` refuses the whole family.

    The unsigned forms have an exact Dart spelling and get it. The signed ones are a shift
    pair, exact because `>>` is arithmetic in Dart, the same fact that makes `lsr` render
    as `>>>` rather than `>>`."""
    from jadart.expr import lift_function

    def body(mn, ops):
        return "\n".join(lift_function(
            [(0, mn, ops, ""), (4, "ret", "", "")], arch="arm64")).strip()

    assert body("sxtb", "x0, w1") == "return x1 << 56 >> 56;", body("sxtb", "x0, w1")
    assert body("sxth", "x0, w1") == "return x1 << 48 >> 48;", body("sxth", "x0, w1")
    assert body("sxtw", "x0, w1") == "return x1 << 32 >> 32;", body("sxtw", "x0, w1")
    assert body("uxtb", "x0, w1") == "return x1 & 0xff;", body("uxtb", "x0, w1")
    assert body("uxth", "x0, w1") == "return x1 & 0xffff;", body("uxth", "x0, w1")
    assert body("uxtw", "x0, w1") == "return x1 & 0xffffffff;", body("uxtw", "x0, w1")

    # sbfx carries the sign; ubfx does not. Both used to render `& mask`.
    assert body("sbfx", "x0, x1, #0, #8") == "return x1 << 56 >> 56;", \
        body("sbfx", "x0, x1, #0, #8")
    assert body("ubfx", "x0, x1, #0, #8") == "return x1 & 0xff;", \
        body("ubfx", "x0, x1, #0, #8")


def test_the_two_right_shifts_are_told_apart():
    """Dart's `>>` is arithmetic and `>>>` is logical, and arm64's `asr` and `lsr` are the
    same distinction. Both rendered as `>>`, so a logical shift printed as a
    sign-propagating one, a different number for every negative value, at 308 sites in
    the clean build. `ror` has no Dart spelling and is still named rather than
    approximated, which is the rule this restores for `lsr`."""
    from jadart.expr import lift_function, _SHIFT_SYM

    def body(mn, ops):
        return "\n".join(lift_function(
            [(0, mn, ops, ""), (4, "ret", "", "")], arch="arm64")).strip()

    assert body("lsr", "x0, x1, #3") == "return x1 >>> 3;", body("lsr", "x0, x1, #3")
    assert body("asr", "x0, x1, #3") == "return x1 >> 3;", body("asr", "x0, x1, #3")
    assert body("lsl", "x0, x1, #3") == "return x1 << 3;", body("lsl", "x0, x1, #3")

    # The shifted-operand table and the standalone handler must not drift apart: they were
    # two separate dict literals with the same contents, and only one of them was wrong.
    assert _SHIFT_SYM == {"lsl": "<<", "lsr": ">>>", "asr": ">>"}, _SHIFT_SYM
    assert body("add", "x0, x1, x2, lsr #3") == "return x1 + (x2 >>> 3);", \
        body("add", "x0, x1, x2, lsr #3")


def test_an_extending_addressing_operand_carries_its_shift():
    # `sxtw #2` scales by four exactly as `lsl #2` does (A5.1.4 spells the amount the same
    # way), and reading only the lsl spelling recorded a stride of one for every frame
    # address in the image, the unit _elem_access folds a displacement in.
    from jadart.expr import _shift_amount
    assert _shift_amount("lsl #3") == 3
    assert _shift_amount("sxtw #2") == 2
    assert _shift_amount("uxtw #0") == 0
    assert _shift_amount("sxtw") == 0
    assert _shift_amount("x2") == 0


def test_a_quote_in_a_literal_does_not_end_it():
    """A literal printed between double quotes kept a `"` in it raw, so the literal ended
    early on its line: a string `a" ; isAdmin = true; x = "b` lifted to what reads as
    three statements, and clean's own ASCII table read as `"... !"` and then code (#83).
    The quote is `\\"` now, wherever a literal is quoted: a pool label in tiers 1 to 3
    and an element of a const list. A long literal is cut at the end of an escape, where
    `e[:197]` could leave half of one, and `xrefs string` and `strings -g` take the quote
    as typed or as printed."""
    import io
    import re
    import types
    import contextlib
    from jadart import cli
    from jadart.disasm import annotate, build_pool_map
    from jadart.expr import lift_function
    from jadart.fill import quoted
    evil = 'a" ; isAdmin = true; x = "b'
    assert quoted(evil) == '"a\\" ; isAdmin = true; x = \\"b"'
    assert quoted('\\"') == '"\\\\\\""'           # a backslash, then a quote
    literal = re.compile(r'"(?:[^"\\]|\\.)*"')       # what cli's literal scan reads
    for raw in (evil, '\\"', 'x"', '"', '\\'):
        assert literal.fullmatch(quoted(raw)), raw
    cut = quoted("x" * 196 + "\x1fz", 200)
    assert cut == '"' + "x" * 196 + '..."', cut         # not `\\x1...`
    assert quoted("x" * 196 + '"y', 200) == '"' + "x" * 196 + '\\"y"'
    fr = types.SimpleNamespace(functions=[], names={}, pool=[("ref", 1), ("ref", 2)],
                               strings={1: evil, 10: 'x"y'}, arrays={2: [10, 11]},
                               smi_values={11: 5})
    pool = build_pool_map(fr)
    assert pool == {0x10: quoted(evil), 0x18: 'const[2]{"x\\"y", 5}'}, pool
    ann = annotate([(0, "ldr", "x0, [x27, #0x10]"), (4, "ret", "")], {}, pool,
                   kinds=[(None, None), (None, None)])
    assert ann[0][3] == "  ; = " + quoted(evil)
    assert lift_function(ann, pool) == ['  return "a\\" ; isAdmin = true; x = \\"b";']
    if not os.path.exists(CLEAN):
        _skip("  SKIP test_a_quote_in_a_literal_does_not_end_it, CLI half (no fixture)")

    def run(*argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            rc = cli.main(list(argv))
        return rc, out.getvalue()
    # clean's pool 0x108 is `" is not supported by the platform. Refer to ...`
    for pattern in ('" is not supported', '\\" is not supported'):
        rc, out = run("xrefs", CLEAN, "string", pattern)
        assert rc == 0 and '\\" is not supported by the platform' in out, (pattern, out)
        rc, out = run("strings", CLEAN, "-g", pattern)
        assert rc == 0 and '" is not supported by the platform' in out, (pattern, out)
    rc, out = run("strings", CLEAN, "-g", 'android."')     # a quote that is not in it
    assert rc == 1 and "0 hits" in out, out[-200:]


def test_an_access_narrower_than_a_word_says_how_many_bytes_it_moved():
    """A byte or halfword access says its width, and four keeps the plain spelling (#221).

    A byte-offset spelling said nothing about how many bytes moved, so `strb w0` printed
    the same text as `str x0` and a reader could not tell a byte store from a word store.
    The store side overstated and the load side understated.

    FOUR is the exception. This target compresses pointers: 17,789 of the 20,941 four-byte
    loads on the clean build are followed by `add xN, xN, x28, lsl #32`, the
    decompression, so a four-byte read is what a reference field read looks like and the
    lifter prints the pointer it becomes. Marking those would decorate the most common
    read in the output with the width of a representation rather than of a value. The
    genuinely unsaid widths are one and two, 5,662 accesses, and sixteen, which had no
    other spelling at all (#209).
    """
    from jadart.expr import lift_function

    def lift(rows):
        return [ln.strip() for ln in lift_function(
            [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)])]

    for mn, reg, want in (("strb", "w0", "x2.field1_0x11 = x0;"),
                          ("strh", "w0", "x2.field2_0x11 = x0;"),
                          ("str", "w0", "x2.field_0x11 = x0;"),
                          ("str", "x0", "x2.field_0x11 = x0;")):
        assert lift([(mn, f"{reg}, [x2, #0x10]"), ("ret", "")])[0] == want, (mn, reg)
    # The load side, and the sign, which the width alone does not say: the shift pair is
    # how `_extended` spells a sign-extending load, and the ordinary load path said
    # neither the width nor the sign before.
    for mn, reg, want in (
            ("ldrb", "w0", "x2.field_0x8 = x1.field1_0x11;"),
            ("ldrh", "w0", "x2.field_0x8 = x1.field2_0x11;"),
            ("ldr", "w0", "x2.field_0x8 = x1.field_0x11;"),
            ("ldrsb", "x0", "x2.field_0x8 = x1.field1_0x11 << 56 >> 56;"),
            ("ldrsh", "x0", "x2.field_0x8 = x1.field2_0x11 << 48 >> 48;")):
        got = lift([(mn, f"{reg}, [x1, #0x10]"), ("stur", "x0, [x2, #7]"), ("ret", "")])
        assert got[0] == want, (mn, reg, got)
    # One write's bytes have more than one spelling now, so a live value that reads any of
    # them is still written out first. Without that these read memory the write changed.
    for store in (("strb", "w0, [x1, #0x10]"), ("strh", "w0, [x1, #0x10]")):
        got = lift([("ldr", "x3, [x1, #0x10]"), store,
                    ("stur", "x3, [x2, #7]"), ("ret", "")])
        assert got[0] == "var t0 = x1.field_0x11;", (store, got)
        assert got[2] == "x2.field_0x8 = t0;", (store, got)
    # and the other way round: an eight-byte write over a live one-byte read
    got = lift([("ldrb", "w3, [x1, #0x10]"), ("str", "x0, [x1, #0x10]"),
                ("stur", "x3, [x2, #7]"), ("ret", "")])
    assert got[0] == "var t0 = x1.field1_0x11;", got
    assert got[2] == "x2.field_0x8 = t0;", got


def test_lr_is_untagged_only_while_every_way_in_holds_a_return_address():
    """LR holds a return address on entry and after a call, and nowhere else the graph
    cannot show: a join keeps it only where every way in holds one, and code no edge
    reaches holds none (#280). Where it is not shown, a read through LR takes the bias,
    as one through any register of unknown value does. The entry value, a call's return
    address and a join every way into which holds one are guards and print the same on
    main; a join or a loop head one way into which does not, and code no edge reaches,
    do not."""
    from jadart.cfg import UNREACHED
    lift = _lift_rows
    read = [("ldr", "x0, [x30, #8]"), ("stur", "x0, [x19, #7]"), ("ret", "")]

    def through(rows):
        return [ln for ln in rows if ln.startswith("x19.field_0x8 = ")]
    # Guards: the entry value, what a call leaves, and a call after a pool load.
    assert through(lift(read)) == ["x19.field_0x8 = LR.field_0x8;"]
    got = through(lift([("bl", "#0x100")] + read))
    assert got == ["x19.field_0x8 = x30_unknown.field_0x8;"], got
    got = through(lift([("ldr", "x30, [x27, #0x10]"), ("bl", "#0x100")] + read))
    assert len(got) == 1 and got[0].endswith(".field_0x8;"), got

    # A join: kept where neither arm writes LR and where both call, not where one arm
    # loads a pool object into it.
    def join(arm):
        return through(lift([("cbz", "x2, #0xc"), arm, ("nop", "")] + read))
    assert join(("add", "x3, x3, #1")) == ["x19.field_0x8 = LR.field_0x8;"]
    assert join(("ldr", "x30, [x27, #0x10]")) == ["x19.field_0x8 = t0.field_0x9;"]
    got = through(lift([("cbz", "x2, #0xc"), ("bl", "#0x100"), ("b", "#0x10"),
                        ("bl", "#0x200")] + read))
    assert len(got) == 1 and got[0].endswith(".field_0x8;"), got
    # A loop head, entered with the return address and come back to with a pool object.
    got = lift([("ldr", "x0, [x30, #8]"), ("stur", "x0, [x19, #7]"),
                ("ldr", "x30, [x27, #0x10]"), ("subs", "x2, x2, #1"), ("b.ne", "#0x0"),
                ("ret", "")])
    # (t2: the x0 the loop loads and the function returns is named first, #468)
    assert through(got) == ["x19.field_0x8 = t2.field_0x9;"], got

    # Code no edge reaches falls into the read: the body has no proof there, and the
    # block printed again under the section, from the section's pool load, takes it too.
    got = lift([("cbz", "x3, #0x10"), ("mov", "x25, x1"), ("b", "#0x10"),
                ("ldr", "x30, [x27, #0x10]")] + read)
    at = got.index("// " + UNREACHED)
    assert through(got[:at]) == ["x19.field_0x8 = LR.field_0x9;"], got
    assert through(got[at:]) == ["x19.field_0x8 = pool_0x10.field_0x9;"], got

    # The dispatch-table call: LR is the index there, an interior value no read goes
    # through, and it prints as it did.
    assert lift([("sub", "x30, x0, #0xfda"), ("ldr", "x30, [x21, x30, lsl #3]"),
                 ("blr", "x30"), ("ret", "")]) == \
        ["var t0 = dispatch(...);   // virtual dispatch", "return t0;"]


def test_the_low_doubleword_lane_of_a_v_register_reads_what_dn_holds():
    """`v0.d[0]` is the low 64 bits of the register `d0` names, so a read of it reads d0.

    Keyed apart, the read found nothing under its own spelling and fell back to the bare
    operand. The printed body never assigns that, so under the printed-body rule it read
    as the value the function came in with: 31 lines on each fixture read the double a
    call had just returned as the entry v0. Every lane operand in both fixtures is this
    spelling and all 62 of them are reads, so folding it is the whole of that class
    (#209). Folded in `canon`, the one place, so a write to the lane lands on d0 too,
    which is what it overwrites (#134).
    """
    from jadart.expr import canon, lift_function

    assert canon("v0.d[0]") == "d0" and canon("v12.d[0]") == "d12"
    # Not the upper lane, which d0 does not name (#134), and not a whole-register view,
    # which is wider than d0 and is kept apart on purpose (#114).
    assert canon("v0.d[1]") == "v0.d[1]" and canon("v0.16b") == "v0.16b"
    assert canon("q0") == "q0" and canon("vx.d[0]") == "vx.d[0]"

    def lift(rows):
        return [ln.strip() for ln in lift_function(
            [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)])]

    # A double read from memory, then its bits read through the lane. The row moves bits
    # and not a number, so it prints raw as `fmov x0, d0` does, and its note says what
    # d0 holds, where it once named a register the body never assigns.
    out = lift([("ldur", "d0, [x1, #0x17]"), ("mov", "x0, v0.d[0]"),
                ("stur", "x0, [x2, #7]"), ("ret", "")])
    assert out[:2] == ["mov x0, v0.d[0]   // d0 holds x1.field_0x18",
                       "x2.field_0x8 = x0;"], out
    # The shape the fixtures have, the isInfinite test on a double a call returned: the
    # lane carries the call's result and not the register it came back in.
    out = lift([("bl", "#0x100"), ("mov", "x0, v0.d[0]"),
                ("and", "x0, x0, #0x7fffffffffffffff"),
                ("mov", "x17, #0x7ff0000000000000"), ("cmp", "x0, x17"),
                ("cset", "x1, eq"), ("stur", "x1, [x2, #7]"), ("ret", "")])
    assert "x2_unknown.field_0x8 = isInfinite(t1) ? 1 : 0;" in out, out
    # An expression, not only a name: the note reads whatever d0 holds.
    out = lift([("fadd", "d0, d0, d1"), ("mov", "x0, v0.d[0]"),
                ("stur", "x0, [x2, #7]"), ("ret", "")])
    assert out[:2] == ["mov x0, v0.d[0]   // d0 holds d0 + d1",
                       "x2.field_0x8 = x0;"], out
    # The write side, which neither fixture holds: an insert into the lane overwrites the
    # whole of d0, and it used to land on a key nothing reads, leaving d0 reading as the
    # entry value with no printed assignment anywhere.
    out = lift([("ldur", "d0, [x1, #0x17]"), ("mov", "v0.d[0], x3"),
                ("stur", "d0, [x2, #7]"), ("ret", "")])
    assert out[0] == "x2.field_0x8 = x3;", out
    # `ins` and `fmov` of a lane print the instruction instead, and a raw line is itself a
    # printed assignment, so d0 after one is read as that line left it (#187).
    for mn in ("ins", "fmov"):
        out = lift([("ldur", "d0, [x1, #0x17]"), (mn, "v0.d[0], x3"),
                    ("stur", "d0, [x2, #7]"), ("ret", "")])
        assert out[:2] == [f"{mn} v0.d[0], x3", "x2.field_0x8 = d0;"], (mn, out)


def test_a_test_of_a_doubles_bits_prints_the_test_and_other_reads_stay_raw():
    """`d.isInfinite` compiles to a move of the double's bits into an integer register,
    a mask of the sign and a compare with the bits of infinity (il_arm64.cc:3952 in
    3.12.2). Lifted as a move it printed `(d & 0x7fffffffffffffff) ==
    0x7ff0000000000000`, integer arithmetic on a double, and `d0 + d1 + 1` for the bits
    of a sum plus one. The test prints as the test. Any other read of the bits stays
    the raw row, as `fmov x0, d0` does."""
    from jadart.expr import lift_function

    def lift(rows):
        return [ln.strip() for ln in lift_function(
            [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)], arch="arm64")]

    def test(mask, cc, mov="mov", src="v0.d[0]"):
        return lift([("ldur", "d0, [x1, #7]"), (mov, "x0, " + src),
                     ("and", f"x0, x0, #{mask}"), ("mov", "x17, #0x7ff0000000000000"),
                     ("cmp", "x0, x17"), ("cset", "x2, " + cc), ("mov", "x0, x2"),
                     ("ret", "")])
    inf, exp = "0x7fffffffffffffff", "0x7ff0000000000000"
    assert test(inf, "eq") == ["return isInfinite(x1.field_0x8) ? 1 : 0;"]
    assert test(inf, "ne") == ["return !(isInfinite(x1.field_0x8)) ? 1 : 0;"]
    # The exponent alone is all ones for an infinity and for a NaN, and for no other.
    assert test(exp, "eq") == ["return !(isFinite(x1.field_0x8)) ? 1 : 0;"]
    assert test(exp, "ne") == ["return isFinite(x1.field_0x8) ? 1 : 0;"]
    assert test(inf, "eq", "fmov", "d0") == ["return isInfinite(x1.field_0x8) ? 1 : 0;"]
    # A branch reads the same compare.
    out = lift([("ldur", "d0, [x1, #7]"), ("mov", "x0, v0.d[0]"),
                ("and", "x0, x0, #" + inf), ("mov", "x17, #" + exp), ("cmp", "x0, x17"),
                ("b.eq", "#0x20"), ("mov", "x0, #1"), ("ret", ""),
                ("mov", "x0, #2"), ("ret", "")])
    assert out[0] == "if (!(isInfinite(x1.field_0x8))) {", out
    # Refused: an order, another mask, another constant, and bits that reach arithmetic.
    assert test(inf, "lt")[0].startswith("mov x0, v0.d[0]")
    assert test("0xfffffffffffff", "eq")[0].startswith("mov x0, v0.d[0]")
    out = lift([("ldur", "d0, [x1, #7]"), ("mov", "x0, v0.d[0]"),
                ("and", "x0, x0, #" + inf), ("mov", "x17, #0x7ff"), ("cmp", "x0, x17"),
                ("cset", "x2, eq"), ("mov", "x0, x2"), ("ret", "")])
    assert out[0].startswith("mov x0, v0.d[0]"), out
    out = lift([("fadd", "d0, d0, d1"), ("mov", "x0, v0.d[0]"), ("add", "x0, x0, #1"),
                ("ret", "")])
    assert out == ["mov x0, v0.d[0]   // d0 holds d0 + d1", "return x0 + 1;"], out


def test_a_32_bit_destination_clears_the_top_half():
    """arm64 writes the w view of a register by clearing its top half, and `canon` folds
    the two views onto one name, so a 32-bit result printed as a 64-bit one keeps bits the
    machine does not have. DESIGN section 13 counted the fold at 59,073 sites; 3,000 of
    them on the clean fixture compute a value into a w register.

    Measured against the CPU rather than argued. With the `w` exclusion dropped from
    `tools/irfuzz.py`'s operand filter, its text pass disagreed with the hardware on 32
    printed expressions in 2,001 runs of the clean fixture's own code and on 30 of obf,
    every one of them a 32-bit shift of a 64-bit shift's result (#235)."""
    from jadart.expr import lift_function

    def first(rows):
        body = lift_function([(i * 4, mn, op, "") for i, (mn, op) in enumerate(
            list(rows) + [("str", "x6, [x2, #7]"), ("ret", "")])])
        return body[0].strip().split(" = ", 1)[1].rstrip(";")
    # The shape the oracle caught: a 64-bit shift, then a 32-bit shift of its result.
    assert first([("lsl", "x2, x1, #1"), ("lsl", "w6, w2, #1")]) == (
        "(x1 << 1 << 1).toUnsigned(32)")
    # One truncation at the END of a chain of 32-bit operations and not one per step,
    # because each of them reads the w view and drops the same bits itself. That is where
    # a decompiler carrying a type puts its cast too.
    assert first([("lsl", "x2, x1, #1"), ("lsl", "w3, w2, #1"), ("add", "w4, w3, #8"),
                  ("sub", "w6, w4, #2")]) == "((x1 << 1 << 1) + 8 - 2).toUnsigned(32)"
    # A value that provably fits needs none: a mask that small, a literal, a 32-bit shift
    # right, or a result this already truncated.
    assert first([("and", "w2, w1, #0xff"), ("add", "w6, w2, w2")]) == (
        "(x1 & 255) + (x1 & 255)")
    assert first([("mov", "w2, #7"), ("mul", "w6, w2, w2")]) == "7 * 7"
    assert first([("lsr", "w2, w1, #3"), ("orr", "w6, w2, w2")]) == (
        "(x1 & 0xffffffff) >>> 3 | (x1 & 0xffffffff) >>> 3")
    # ...and a bound that follows the arithmetic, so a sum of two bytes needs no mask
    # where a sum of two 32-bit values does.
    assert first([("and", "w2, w1, #0xff"), ("and", "w3, w1, #0xff"),
                  ("add", "w6, w2, w3")]) == "(x1 & 255) + (x1 & 255)"
    assert first([("and", "w2, w1, #0xffffffff"), ("add", "w6, w2, w2")]) == (
        "((x1 & 0xffffffff) + (x1 & 0xffffffff)).toUnsigned(32)")
    # The 64-bit forms of the same instructions are untouched.
    assert first([("lsl", "x2, x1, #1"), ("lsl", "x6, x2, #1")]) == "x1 << 1 << 1"
    assert first([("add", "x2, x1, #8"), ("sub", "x6, x2, #2")]) == "x1 + 8 - 2"
    # A store is not a destination: narrowing its first operand would rewrite a value the
    # machine kept whole.
    body = lift_function([(0, "lsl", "x2, x1, #1", ""), (4, "str", "w2, [x3, #7]", ""),
                          (8, "ret", "", "")])
    assert [ln.strip() for ln in body][0] == "x3.field_0x8 = x1 << 1;"


def test_a_negative_literal_and_a_32_bit_shift_read_as_dart_reads_them():
    # A negative literal is an atom to the lifter and a unary minus to Dart: `neg` of it
    # printed `--128`, a decrement, and a field read off it `-128.field_0x8`, which Dart
    # reads as `-(128.field_0x8)`; `neg` of a `neg` printed `--x1` too. And a 32-bit
    # shift right printed as a 64-bit one, so the register's top half shifted into the
    # low 32 bits (#130).
    import random
    from jadart.expr import lift_function

    def first(rows):
        body = lift_function([(i * 4, mn, op, "") for i, (mn, op) in enumerate(
            list(rows) + [("str", "x6, [x2, #7]"), ("ret", "")])])
        return body[0].strip().split(" = ", 1)[1].rstrip(";")
    assert first([("mov", "x5, #-0x80"), ("neg", "x6, x5")]) == "-(-128)"
    assert first([("mov", "x5, #-0x80"), ("ldr", "x6, [x5, #7]")]) == "(-128).field_0x8"
    assert first([("neg", "x5, x1"), ("neg", "x6, x5")]) == "-(-x1)"
    assert first([("mov", "x5, #-0x80"), ("sub", "x6, x1, x5")]) == "x1 - -128"
    assert first([("lsr", "w6, w1, #3")]) == "(x1 & 0xffffffff) >>> 3"
    # The sign comes out of bit 31 and then the destination clears the top half, so the
    # value is a 32-bit pattern and not a negative Dart int (#235).
    assert first([("asr", "w6, w1, #3")]) == "(x1.toSigned(32) >> 3).toUnsigned(32)"
    assert first([("lsr", "x6, x1, #3")]) == "x1 >>> 3"
    # A value masked to fit already needs no second mask, as hash mixing mostly is.
    assert first([("and", "w5, w1, #0x7fffffff"), ("lsr", "w6, w5, #0xb")]) == (
        "(x1 & 0x7fffffff) >>> 11")
    assert first([("ubfx", "x5, x1, #0, #0x20"), ("lsr", "w6, w5, #0xb")]) == (
        "(x1 & 0xffffffff) >>> 11")
    assert first([("and", "w5, w1, #0x7fffffff"), ("asr", "w6, w5, #3")]) == (
        "(x1 & 0x7fffffff) >> 3")
    # ...but a sign still needs carrying out of bit 31,
    assert first([("ubfx", "x5, x1, #0, #0x20"), ("asr", "w6, w5, #3")]) == (
        "((x1 & 0xffffffff).toSigned(32) >> 3).toUnsigned(32)")
    assert first([("and", "w5, w1, #0x80000000"), ("asr", "w6, w5, #3")]) == (
        "((x1 & 0x80000000).toSigned(32) >> 3).toUnsigned(32)")
    # and a mask under an `|` bounds only its own side.
    assert first([("and", "w5, w1, #0xff"), ("orr", "w5, w2, w5"),
                  ("lsr", "w6, w5, #3")]) == "((x2 | x1 & 255) & 0xffffffff) >>> 3"

    mask32, mask64 = (1 << 32) - 1, (1 << 64) - 1

    def signed(v, n):
        v &= (1 << n) - 1
        return v - (1 << n) if v >> (n - 1) & 1 else v

    def dart(t, x):
        # The printed text, read as Dart reads it. `.toUnsigned(32)` is how a 32-bit
        # destination says it cleared the top half (#235), and it can wrap a whole
        # parenthesised expression, so it is taken off the tail rather than matched as a
        # name like `.toSigned(32)` is.
        while t.endswith(".toUnsigned(32)"):
            t = f"({t[:-len('.toUnsigned(32)')]}) & {mask32}"
        t = re.sub(r"(\w+)\.toSigned\(32\)", r"_s(\1, 32)", t)
        t = t.replace(">>>", ">>").replace("x1", "_x")
        return eval(t, {"_s": signed, "_x": x}) & mask64
    rng = random.Random(130)
    for mn in ("lsr", "asr"):
        for n in (1, 3, 11, 31):
            t = first([(mn, f"w6, w1, #{n}")])
            for _ in range(200):
                x = rng.getrandbits(64)
                low = x & mask32
                want = low >> n if mn == "lsr" else signed(low, 32) >> n
                assert dart(t, x) & mask32 == want & mask32, (mn, n, t, hex(x))


def test_an_insert_into_an_upper_lane_keeps_the_double_in_the_low_lane():
    # d0, v0.16b and q0 are one register, and #114 forgot the double under dN on any
    # write to a wider spelling. An insert into a lane entirely in the upper 64 bits
    # (`ins v0.d[1], x5`, `mov v0.d[1], ...`, `fmov v0.d[1], x5`, `.s[2]` and up) leaves
    # the low 64, which dN names, unchanged, so forgetting dN there declined a double the
    # machine still holds (#134). An insert into the low lane does change dN.
    from jadart.expr import lift_function, _upper_lane

    def lift(mid):
        rows = [("fadd", "d0, d1, d2"), mid, ("stur", "d0, [x2, #7]"), ("ret", "")]
        return [ln.strip() for ln in lift_function(
            [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)])]
    # upper-lane inserts keep d0 = d1 + d2
    assert lift(("ins", "v0.d[1], x5"))[-2] == "x2.field_0x8 = d1 + d2;"
    assert lift(("mov", "v0.d[1], v3.d[0]"))[-2] == "x2.field_0x8 = d1 + d2;"
    assert lift(("fmov", "v0.d[1], x5"))[-2] == "x2.field_0x8 = d1 + d2;"
    assert lift(("ins", "v0.s[2], w5"))[-2] == "x2.field_0x8 = d1 + d2;"
    # the insert still prints, its upper lane not being modelled
    assert any(ln.startswith("ins v0.d[1]") for ln in lift(("ins", "v0.d[1], x5")))
    # a write to the low lane changes dN, so it is forgotten and reads as itself
    assert lift(("ins", "v0.d[0], x5"))[-2] == "x2.field_0x8 = d0;"
    assert lift(("ins", "v0.s[0], w5"))[-2] == "x2.field_0x8 = d0;"
    assert lift(("ins", "v0.s[1], w5"))[-2] == "x2.field_0x8 = d0;"
    # a full-width write still forgets d0, as before (#114)
    assert lift(("mov", "v0.16b, v3.16b"))[-2] == "x2.field_0x8 = d3;"
    assert lift(("eor", "v0.16b, v0.16b, v0.16b"))[-2] == "x2.field_0x8 = 0.0;"
    # _upper_lane: the low element of each size is not upper
    assert [_upper_lane("v0." + s) for s in ("d[1]", "d[0]", "s[2]", "s[1]", "h[4]",
            "h[3]", "b[8]", "b[7]")] == [True, False, True, False, True, False, True, False]


def test_a_double_result_read_past_the_next_instruction_is_named():
    # A call's d0 result read after a reload of x0, or through a join, printed as d0, the
    # d0 the function was handed (#152), and a `ret` one path reaches from a call and one
    # from the function's own double printed the x0 phi: `getOffsetX` (#127). Only a call
    # to a function that returns d0 counts, by its callers or by its own code.
    from jadart.expr import _read_after_call, lift_function

    def lift(rows, said, own=None):
        def returns(pc):
            return said(pc) if callable(said) else said
        returns.code_d0 = lambda pc: own
        return [ln.strip() for ln in lift_function(
            [(i * 4, mn, op, n) for i, (mn, op, n) in enumerate(rows)], returns=returns)]
    reload = [("bl", "#0x100", "  ; -> foo"), ("ldur", "x0, [x29, #-8]", ""),
              ("stur", "d0, [x0, #7]", ""), ("ret", "", "")]
    # The reload between the call and the store reads a slot the walk never saw a store
    # to, so it names the read rather than keeping x0 (#198); the result is still the
    # call's, which is what this test is about.
    assert lift(reload, "d0")[:3] == [
        "var t0 = foo(...);", "var t1 = (FP - 8).field_0x0;", "t1.field_0x8 = t0;"]
    # Where neither the callers nor the callee's code say, the rows do: d0 is read
    # past the call and x0 is not. This expected `foo(...);` and a store of a bare
    # `d0`, which reads as the value the function came in with.
    assert lift(reload, None)[:3] == [
        "var t0 = foo(...);", "var t1 = (FP - 8).field_0x0;", "t1.field_0x8 = t0;"]
    assert lift(reload, "x0")[:4] == [
        "var d0_unknown;", "foo(...);", "var t1 = (FP - 8).field_0x0;",
        "t1.field_0x8 = d0_unknown;"]
    # Where the callers say nothing, the callee's own code decides (code_d0).
    assert lift(reload, None, own=True)[:3] == [
        "var t0 = foo(...);", "var t1 = (FP - 8).field_0x0;", "t1.field_0x8 = t0;"]
    assert lift(reload, None, own=False)[:3] == [
        "var t0 = foo(...);", "var t1 = (FP - 8).field_0x0;", "t1.field_0x8 = t0;"]
    mixed = [("cbz", "x1, #0x10", ""), ("bl", "#0x100", "  ; -> foo"), ("b", "#0x14", ""),
             ("nop", "", ""), ("fmov", "d0, #1.0", ""), ("ret", "", "")]
    # (the `nop` nothing reaches goes after the body, and its goto names the else arm)
    assert lift(mixed, "d0")[:9] == ["var t1;", "if (x1 != 0) {", "var t0 = foo(...);",
                                     "t1 = t0;", "} else {", "L_0x10:", "t1 = 1.0;", "}",
                                     "return t1;"]
    # Not where a stub's or a register call's d0 may reach the `ret`, on any one path: a
    # stub's result is an object, and a register call's callee is unknown.
    three = [("cbz", "x1, #0x14", ""), ("cbz", "x2, #0x1c", ""), mixed[1],
             ("b", "#0x20", ""), ("nop", "", ""), ("fmov", "d0, #1.0", ""),
             ("b", "#0x20", ""), ("blr", "x9", ""), ("ret", "", "")]
    for rows in (mixed[:1] + [("bl", "#0x300", "  ; -> stub _iso_stub_FooStub")]
                 + mixed[2:], mixed[:1] + [("blr", "x9", "")] + mixed[2:], three):
        body = lift(rows, "d0")
        assert not any(ln.endswith(" = 1.0;") or ln == "return d0;" for ln in body), body
    # A slow path's save of d0 is not a read of it: a call whose double is only saved,
    # and a throw, which the next slow path's save follows in memory.
    keep = "  ; -> stub _iso_stub_StackOverflowSharedWithFPURegsStub"
    saved = [("bl", "#0x100", "  ; -> foo"), ("mov", "x0, x1", ""),
             ("str", "q0, [x15, #-0x10]!", ""), ("bl", "#0x200", keep),
             ("ldr", "q0, [x15], #0x10", ""), ("ret", "", "")]
    # (x1 past the call is nobody's, and the stub gives x0 back holding it)
    assert lift(saved, lambda pc: "d0" if pc == 0x100 else "x0")[:3] == [
        "var x1_unknown;", "foo(...);", "return x1_unknown;"]
    # Nor is the restore, around a stub that gives every register back, a write: the d0
    # this `ret` hands back is the call's. The `ret` itself prints `d0`, because the
    # slot the save filled is dropped as x15 moves (#147).
    assert re.fullmatch(r"var t\d+ = foo\(\.\.\.\);", lift(saved, "d0")[0]), lift(
        saved, "d0")
    assert _read_after_call([(0, "str", "q0, [x15, #-0x10]!"),
                             (4, "fmov", "x0, d0")]) is None
    # A call's argument pushed is a read: `_adjustRect`'s callers pass on its Rect.
    assert _read_after_call([(0, "stp", "x0, x16, [x15, #-0x10]!")]) == "x0"
    assert _read_after_call([(0, "str", "d0, [x15, #-8]!")]) == "d0"
    # A stub, here an unnamed one on the slow path of a loop's stack check, gives every
    # register back: its callers say nothing, and the loop's d0 is not its result.
    loop = [("fmov", "d0, #1.0", ""), ("cbz", "x1, #0x18", ""), ("cbz", "x3, #0x20", ""),
            ("fadd", "d0, d0, d0", ""), ("sub", "x1, x1, #1", ""), ("b", "#0x4", ""),
            ("stur", "d0, [x2, #7]", ""), ("ret", "", ""), ("bl", "#0x300", ""),
            ("b", "#0xc", "")]
    body = lift(loop, None)
    # The phi's number moves with the names the stub's call site declares. The point is
    # that the call is given no double result (#176). What the loop reads past it is
    # what the call left in d0, as it is for x3 beside it: this expected a bare `d0`,
    # which reads as the value the function came in with.
    m = re.search(r"\b(t\d+) = d0_unknown;", "\n".join(body))
    assert m and f"t0 = {m.group(1)} + {m.group(1)};" in body, body


def test_a_flag_setting_alu_op_prints_the_value_it_wrote():
    # The flags and the value are two definitions of one instruction, and only the flags
    # were modelled: `subs x0, x1, x2` printed as arm64 where `sub x0, x1, x2` prints
    # `x1 - x2`, and the register it wrote read as nothing. 262 raw lines on the clean
    # fixture, the only difference being the flag suffix (#239).
    # The value comes from the plain twin.
    from jadart.expr import lift_function
    rows = lambda rs: [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rs)]

    def one(mn, op):
        return [ln.strip() for ln in lift_function(rows([(mn, op), ("ret", "")]),
                                                   arch="arm64")]
    for mn, want in (("subs", "return x1 - x2;"), ("adds", "return x1 + x2;"),
                     ("ands", "return x1 & x2;"), ("bics", "return x1 & ~x2;")):
        assert one(mn, "x0, x1, x2") == [want], (mn, one(mn, "x0, x1, x2"))
    assert one("negs", "x0, x1") == ["return -x1;"], one("negs", "x0, x1")
    # Writing the zero register is what `cmp` is, and `State.set` drops it, so there is
    # no value to print and the entry x0 is what the return reads.
    assert one("subs", "xzr, x1, x2") == ["return x0;"], one("subs", "xzr, x1, x2")
    # The flags still hold the comparison: the condition AND the value, from one line.
    body = [ln.strip() for ln in lift_function(
        rows([("subs", "x3, x1, x2"), ("b.eq", "#0x10"), ("mov", "x0, x3"), ("ret", ""),
              ("mov", "x0, xzr"), ("ret", "")]), arch="arm64")]
    assert "if (x1 != x2) {" in body, body
    assert "return x1 - x2;" in body, body


def test_a_select_reads_a_comparison_from_the_one_block_that_reaches_it():
    # `_flag_cond` declined wherever the flags were set in another block, which was 102
    # of its 106 declines on the clean fixture, and 78 `csel` lines printed as arm64 while
    # the same select beside its own `cmp` rendered exactly (#239).
    #
    # The comparison crosses an edge only where the block has one way in, the case with
    # nothing to meet.
    from jadart.cfg import build_cfg
    from jadart.expr import lift_function
    rows = lambda rs: [(0x1000 + i * 4, mn, op, "") for i, (mn, op) in enumerate(rs)]

    def body(rs):
        return [ln.strip() for ln in lift_function(rows(rs), {}, arch="arm64")]

    # one way in, over an unconditional branch: the predicate is known exactly
    assert body([("cmp", "x1, x2"), ("b", "#0x1008"),
                 ("csel", "x0, x1, x2, lt"), ("ret", "")]) == [
        "return x1 < x2 ? x1 : x2;"]
    # and over a conditional one, where the condition is spelled from it as well
    out = body([("cmp", "x1, x2"), ("b.eq", "#0x1010"), ("csel", "x0, x1, x2, lt"),
                ("ret", ""), ("mov", "x0, xzr"), ("ret", "")])
    assert "if (x1 != x2) {" in out and "return x1 < x2 ? x1 : x2;" in out, out
    # TWO ways in and it stays raw: the select would have to meet two comparisons, and
    # `_flag_cond`'s bar is that the predicate is known exactly.
    two = [("cmp", "x1, x2"), ("b.eq", "#0x100c"), ("cmp", "x3, x4"),
           ("csel", "x0, x1, x2, lt"), ("ret", "")]
    blocks, _e = build_cfg(rows(two))
    assert len([a for a in blocks if 0x100c in blocks[a].succ]) == 2
    assert any(ln.startswith("csel ") for ln in body(two)), body(two)
    # A comparison that overwrote an operand it compared is declined rather than re-read:
    # the arriving state has the NEW x1, and only the text the predecessor captured has
    # the old one (#116).
    assert any(ln.startswith("csel ") for ln in body(
        [("subs", "x1, x1, #8"), ("b", "#0x1008"), ("csel", "x0, x3, x4, ne", ),
         ("ret", "")])), "a comparison that overwrote its own operand must decline"
    # one it did not overwrite is read across the edge
    assert body([("subs", "x5, x1, x2"), ("b", "#0x1008"),
                 ("csel", "x0, x3, x4, ne"), ("ret", "")]) == [
        "return x1 != x2 ? x3 : x4;"]


def test_a_smi_untag_reads_bit_31_as_the_sign_of_any_source():
    """`sbfx xD, xN, #1, #31` is SmiUntag under compressed pointers: bits 1 to 31 of xN,
    sign-extended from bit 31, `xN.toSigned(32) >> 1` for every 64-bit xN. Tier 3
    printed `xN >> 1`, right only where bits 31 to 63 of xN already agree. After a
    32-bit add they do not: the top half is zero, so a negative Smi read as a large
    positive one, `((x2 << 1) + 2).toUnsigned(32) >> 1` (#285). A field load, a value a
    join named and an entry register say nothing about the top half either, and the VM
    leaves it zero (LoadCompressedSmi) or the heap base (LoadCompressed) there. Each
    form is checked against the arm64 definition on random inputs."""
    import random
    after_add = [("add", "w1, w0, #2"), ("sbfx", "x0, x1, #1, #0x1f")]
    assert _untag_text(after_add) == "(x0 + 2).toSigned(32) >> 1"
    assert _untag_text([("sbfx", "x0, x1, #1, #0x1f")]) == "x1.toSigned(32) >> 1"
    # A bound of 32 is not a sign: `V.bits` is unsigned, and bit 31 may be set.
    masked = [("and", "x1, x2, #0xffffffff"), ("sbfx", "x0, x1, #1, #0x1f")]
    assert _untag_text(masked) == "(x2 & 0xffffffff).toSigned(32) >> 1"
    # A literal proves its sign only inside the int32 range. 0x80000000 has bit 31 set and
    # nothing above it, so the machine has -0x40000000 where `0x80000000 >> 1` says
    # 0x40000000; -0x80000001 has bit 31 clear under a negative top half.
    mask = (1 << 64) - 1
    for imm, want in (("0x80000000", "0x80000000.toSigned(32) >> 1"),
                      ("-0x80000001", "(-0x80000001).toSigned(32) >> 1")):
        got = _untag_text([("mov", f"x1, #{imm}"), ("sbfx", "x0, x1, #1, #0x1f")])
        assert got == want, (imm, got)
        field = (int(imm, 0) & mask) >> 1 & ((1 << 31) - 1)
        machine = (field - (1 << 31) if field >> 30 else field) & mask
        assert _dart_int(got, {}) == machine, (imm, got, hex(machine))
    # The untagged value may be negative, so a 32-bit write of it is truncated again.
    chain = after_add + [("add", "w3, w0, #1")]
    assert _untag_text(chain, "x3").endswith(".toUnsigned(32)"), _untag_text(chain, "x3")

    def arm(x0, x1, x2):
        def sext(v, n):
            v &= (1 << n) - 1
            return v - (1 << n) if v >> (n - 1) & 1 else v
        mask = (1 << 64) - 1
        w1 = (x0 + 2) & 0xffffffff
        r0 = sext(w1 >> 1, 31) & mask
        return {"after_add": r0, "alone": sext(x1 >> 1, 31) & mask,
                "masked": sext((x2 & 0xffffffff) >> 1, 31) & mask,
                "chain": (r0 + 1) & 0xffffffff}
    texts = {"after_add": _untag_text(after_add),
             "alone": _untag_text([("sbfx", "x0, x1, #1, #0x1f")]),
             "masked": _untag_text(masked), "chain": _untag_text(chain, "x3")}
    rng = random.Random(285)
    for _ in range(400):
        # Negative Smis and values with bit 31 set are the inputs main got wrong.
        env = {r: rng.choice((rng.getrandbits(64), rng.getrandbits(32),
                              (1 << 64) - rng.getrandbits(31)))
               for r in ("x0", "x1", "x2")}
        want = arm(env["x0"], env["x1"], env["x2"])
        for k, t in texts.items():
            assert _dart_int(t, env) == want[k], (k, t, {r: hex(v)
                                                         for r, v in env.items()})


def test_a_smi_untag_keeps_the_shift_where_the_value_proves_its_sign():
    """Guard, passes on main: `>> 1` is exact where the source's bits 31 to 63 agree,
    and the value says so, a bound under 2**31 or a literal in the int32 range (#285).
    The value decides, not the pattern before it: a w write that fits in 31 bits keeps
    the shift, one that does not gets the conversion."""
    assert _untag_text([("and", "x1, x2, #0xfffe"), ("sbfx", "x0, x1, #1, #0x1f")]) == (
        "(x2 & 0xfffe) >> 1")
    assert _untag_text([("and", "w1, w2, #0x7ffffffe"),
                        ("sbfx", "x0, x1, #1, #0x1f")]) == "(x2 & 0x7ffffffe) >> 1"
    assert _untag_text([("mov", "x1, #-4"), ("sbfx", "x0, x1, #1, #0x1f")]) == "-4 >> 1"
    # The bottom of the int32 range is still in it.
    assert _untag_text([("mov", "x1, #-0x80000000"), ("sbfx", "x0, x1, #1, #0x1f")]) == (
        "-0x80000000 >> 1")


def test_a_32_bit_sdiv_divides_the_signed_low_halves():
    """`sdiv w0, w1, w2` divides the low 32 bits of each register, read as signed, and
    keeps the low half of the quotient. Tier 3 printed `(x1 ~/ x2).toUnsigned(32)`, the
    whole registers divided: 0x92b1d3f3 for x1 = 0x92b1d3f2ca02135e and x2 = 0xffffffff,
    where the CPU has 0x35fdeca2 (#291). Each operand is sign-extended unless its value
    says it already is, as a Smi untag's does, and the text is checked against the arm64
    definition on random inputs, INT32_MIN ~/ -1 among them. A zero divisor is left out:
    the CPU gives 0 and Dart throws, and compiled code tests the divisor first."""
    import random
    plain = _untag_text([("sdiv", "w0, w1, w2")])
    assert plain == "(x1.toSigned(32) ~/ x2.toSigned(32)).toUnsigned(32)", plain
    assert _dart_int(plain, {"x1": 0x92b1d3f2ca02135e, "x2": 0xffffffff}) == 0x35fdeca2
    # The shape both fixtures have, Smi `~/` and `%`: two untags, then the divide. Each
    # untag is a 31-bit signed value already, so neither gets a second conversion.
    untags = [("sbfx", "x1, x3, #1, #0x1f"), ("sbfx", "x2, x4, #1, #0x1f"),
              ("sdiv", "w0, w1, w2")]
    smi = _untag_text(untags)
    assert smi == "((x3.toSigned(32) >> 1) ~/ (x4.toSigned(32) >> 1)).toUnsigned(32)", smi
    after_add = _untag_text([("add", "w1, w5, #3"), ("sdiv", "w0, w1, w2")])
    assert after_add == "((x5 + 3).toSigned(32) ~/ x2.toSigned(32)).toUnsigned(32)", (
        after_add)
    # The 64-bit form divides the whole registers, and says so.
    assert _untag_text([("sdiv", "x0, x1, x2")]) == "x1 ~/ x2"

    def sext(v, n):
        v &= (1 << n) - 1
        return v - (1 << n) if v >> (n - 1) & 1 else v

    def sdiv_w(n, d):
        n, d = sext(n, 32), sext(d, 32)
        q = abs(n) // abs(d) * (1 if (n < 0) == (d < 0) else -1)
        return q & 0xffffffff
    edge = (0x80000000, 0xffffffff, 0x7fffffff, 1, 0x100000000, (1 << 64) - 1, 1 << 63,
            0xffffffff80000000, 0x1234567880000000)
    assert _dart_int(plain, {"x1": 0x80000000, "x2": 0xffffffff}) == 0x80000000
    rng = random.Random(291)
    for _ in range(600):
        env = {r: rng.choice((rng.getrandbits(64), rng.getrandbits(32), rng.choice(edge),
                              (1 << 64) - rng.getrandbits(31)))
               for r in ("x1", "x2", "x3", "x4", "x5")}
        cases = ((plain, env["x1"], env["x2"]),
                 (smi, sext(env["x3"] >> 1, 31), sext(env["x4"] >> 1, 31)),
                 (after_add, env["x5"] + 3, env["x2"]))
        for text, n, d in cases:
            if d & 0xffffffff:
                assert _dart_int(text, env) == sdiv_w(n, d), (
                    text, {r: hex(v) for r, v in env.items()})


def _lift_value(rows, reg="x0"):
    """The value tier 3 gives `reg` after `rows`, by the store the body ends with, and the
    declarations before it as (name, text) pairs."""
    from jadart.expr import lift_function
    body = [ln.strip() for ln in lift_function(_noted_509(
        list(rows) + [("stur", f"{reg}, [x9, #7]"), ("ret", "")]))]
    decl = re.compile(r"var (t\d+) = (.*);\Z")
    decls = [m.groups() for m in map(decl.match, body) if m]
    line = next(ln for ln in body if ln.startswith("x9.field_0x8 = "))
    return line.split(" = ", 1)[1].rstrip(";"), decls


def test_a_smi_tag_read_by_an_untag_gives_back_its_31_bits():
    """`sbfiz xD, xN, #1, #0x1f` is the Smi tag under compressed pointers, bits 0 to 30 of
    xN sign-extended and shifted up one, and tier 3 prints it as xN, the Dart value it
    tags. The untag `sbfx #1, #0x1f` printed machine arithmetic on that, so the pair
    divided twice: `x2.toSigned(32) >> 1` where the CPU has `x2.toSigned(31)` (#290). The
    tag records that the register holds the value tagged and the untag reads it back:
    for the w form, through a name a stale register gave it and through a frame slot.
    Past a box-or-tag check the Smi path proves x2 fits, so the box unboxes to x2 on
    both halves of an unbox, the untag and the Mint's value field. Each is checked
    against the arm64 definition, the box on the inputs that take the Smi path."""
    tag = [("sbfiz", "x1, x2, #1, #0x1f"), ("sbfx", "x0, x1, #1, #0x1f")]
    wtag = [("sbfiz", "w1, w2, #1, #0x1f"), ("sbfx", "x0, x1, #1, #0x1f")]
    box = _box_509("x2", "x1") + [("sbfx", "x0, x1, #1, #0x1f")]
    unbox = box + [("tbz", "w1, #0, #0x24"), ("ldur", "x0, [x1, #7]")]
    # x3 is written while x1 still holds its tag, so x1's value gets a name first.
    pinned = [("sbfiz", "w1, w3, #1, #0x1f"), ("asr", "w3, w5, #0x1a"),
              ("sbfx", "x0, x1, #1, #0x1f")]
    slot = [("add", "x3, x4, x5"), ("sbfiz", "x1, x3, #1, #0x1f"),
            ("stur", "x1, [x29, #-8]"), ("mov", "x1, #3"), ("ldur", "x6, [x29, #-8]"),
            ("sbfx", "x0, x6, #1, #0x1f")]
    want = {"tag": "x2.toSigned(31)", "wtag": "x2.toSigned(31)", "box": "x2",
            "unbox": "x2", "pinned": "t0.toSigned(31)", "slot": "(x4 + x5).toSigned(31)"}
    rows = {"tag": tag, "wtag": wtag, "box": box, "unbox": unbox, "pinned": pinned,
            "slot": slot}
    got = {k: _lift_value(r) for k, r in rows.items()}
    assert {k: g[0] for k, g in got.items()} == want, got
    # A value that provably fits in 31 signed bits is its own untag.
    fits = [("and", "x2, x5, #0xffff")] + tag
    assert _lift_value(fits)[0] == "x5 & 0xffff"

    def sext(v, n):
        v &= (1 << n) - 1
        return v - (1 << n) if v >> (n - 1) & 1 else v
    mask = (1 << 64) - 1

    def untag_of_tag(v):
        word = (sext(v, 31) << 1) & mask            # sbfiz #1, #0x1f
        return sext(word >> 1, 31) & mask           # sbfx #1, #0x1f, bits 1 to 31

    def machine(k, e):
        if k == "slot":
            return untag_of_tag(e["x4"] + e["x5"])
        return untag_of_tag(e["x3"] if k == "pinned" else e["x2"])
    import random
    rng = random.Random(290)
    for _ in range(400):
        env = {r: rng.choice((rng.getrandbits(64), rng.getrandbits(32), 0x40000000,
                              0x3fffffff, 0x7fffffff, 0x80000000, (1 << 64) - 1,
                              (1 << 64) - rng.getrandbits(31)))
               for r in ("x2", "x3", "x4", "x5")}
        for k, (text, decls) in got.items():
            if k in ("box", "unbox") and sext(env["x2"], 31) & mask != env["x2"]:
                continue                    # the Mint path, which the strip cuts
            scope = dict(env)
            for name, value in decls:
                scope[name] = _dart_int(value, scope)
            assert _dart_int(text, scope) == machine(k, env), (k, text, decls, {
                r: hex(v) for r, v in env.items()})


def test_a_smi_tag_still_prints_the_value_it_tags():
    """Guard, passes on main: a tag is read as the Dart value where nothing untags it,
    which is every one of the 1,211 tags on the clean fixture, each a box-or-tag check
    whose result is stored or passed on (#290)."""
    assert _lift_value([("sbfiz", "x1, x2, #1, #0x1f")], "x1")[0] == "x2"
    assert _lift_value(_box_509("x2", "x1"), "x1")[0] == "x2"


def test_the_unsigned_conditions_are_not_spelled_as_the_signed_ones():
    """The spelling: the signed operator with a `u` in front, `x5 u< x6`, on a branch, a
    conditional select and a conditional set alike, and its negation is unsigned too.
    The issue's three programs (#371)."""
    from jadart.cfg import _cond_text, negate_cond
    for cc, rel in (("hs", "u>="), ("cs", "u>="), ("lo", "u<"), ("cc", "u<"),
                    ("hi", "u>"), ("ls", "u<=")):
        assert _cond_text((0, "cmp", "x5, x6", ""), "b." + cc, "#0") == f"x5 {rel} x6"
        assert _cond_text((0, "subs", "x1, x5, x6", ""), "b." + cc, "#0") == f"x5 {rel} x6"
    assert negate_cond("x5 u< x6") == "x5 u>= x6" and negate_cond("x5 u> 3") == "x5 u<= 3"
    assert negate_cond("(x5 + x6) u< x5") == "(x5 + x6) u>= x5"
    assert _lift_rows([("cmp", "x5, x6"), ("cset", "x0, lo"), ("ret", "")]) == [
        "return x5 u< x6 ? 1 : 0;"]
    assert _lift_rows([("cmp", "x5, x6"), ("b.hi", "#0x10"), ("mov", "x0, #1"),
                       ("ret", ""), ("mov", "x0, #2"), ("ret", "")]) == [
        "if (x5 u<= x6) {", "return 1;", "} else {", "return 2;", "}"]
    assert _lift_rows([("adds", "x1, x5, x6"), ("cset", "x0, hs"), ("ret", "")]) == [
        "return (x5 + x6) u< x5 ? 1 : 0;"]
    # The select family, and the operands as they read at the compare.
    assert _lift_rows([("cmp", "x5, x6"), ("csel", "x0, x2, x3, hs"), ("ret", "")]) == [
        "return x5 u>= x6 ? x2 : x3;"]
    assert _lift_rows([("add", "x5, x5, #1"), ("cmp", "x5, x6"), ("cinc", "x0, x2, ls"),
                       ("ret", "")]) == ["return (x5 + 1) u<= x6 ? x2 + 1 : x2;"]
    assert _lift_rows([("subs", "x5, x5, x6"), ("b.lo", "#0x10"), ("mov", "x0, #1"),
                       ("ret", ""), ("mov", "x0, #2"), ("ret", "")])[:2] == [
        "var t0 = x5;", "if (t0 u>= x6) {"]
    # hi and ls after an add read the carry and Z at once: declined, the select raw.
    assert _lift_rows([("cmn", "x5, x6"), ("cset", "x0, hi"), ("ret", "")]) == [
        "cset x0, hi", "return x0;"]
    assert "?" in _cond_text((0, "adds", "x1, x5, x6", ""), "b.ls", "#0")
    # The conditions that are not the carry read as they did, but for the sign of the
    # difference, which is not the order of the operands (#399).
    assert _cond_text((0, "cmp", "x5, x6", ""), "b.mi", "#0") == "(x5 - x6) < 0"
    # A signed condition after an add compares a with -b (#400).
    assert _cond_text((0, "cmn", "x5, #4", ""), "b.lt", "#0") == "x5 < -4"


#: Whether condition code `cc` holds for the flags NZCV, from the Arm ARM.
_HOLDS_402 = {
    "eq": lambda n, z, c, v: z == 1, "ne": lambda n, z, c, v: z == 0,
    "hs": lambda n, z, c, v: c == 1, "cs": lambda n, z, c, v: c == 1,
    "lo": lambda n, z, c, v: c == 0, "cc": lambda n, z, c, v: c == 0,
    "mi": lambda n, z, c, v: n == 1, "pl": lambda n, z, c, v: n == 0,
    "vs": lambda n, z, c, v: v == 1, "vc": lambda n, z, c, v: v == 0,
    "hi": lambda n, z, c, v: c == 1 and z == 0, "ls": lambda n, z, c, v: c == 0 or z == 1,
    "ge": lambda n, z, c, v: n == v, "lt": lambda n, z, c, v: n != v,
    "gt": lambda n, z, c, v: z == 0 and n == v, "le": lambda n, z, c, v: z == 1 or n != v}


def _fcmp_flags(a, b):
    """NZCV after `fcmp` of two Python floats: less, equal, greater or unordered."""
    if math.isnan(a) or math.isnan(b):
        return 0, 0, 1, 1
    return (1, 0, 0, 0) if a < b else (0, 1, 1, 0) if a == b else (0, 0, 1, 0)


def _reads_402(cond, env):
    """What a printed condition over doubles says for `env`, read as Dart reads it: an
    ordering with a NaN side is false, `!=` true."""
    py = cond.replace("isNaN(", "math.isnan(").replace("!(", "not (")
    py = py.replace(" || ", " or ").replace(" && ", " and ")
    return bool(eval(py, {"math": math}, env))


def test_a_condition_after_a_floating_point_compare_holds_on_nan():
    """`fcmp` sets NZCV to 0011 when either side is NaN, and every condition that holds
    there (ne, hs, pl, hi, lt, le, vs) is true for NaN where an ordering is false. `fcmp
    d0, d1; b.lt` printed `d0 < d1`, and the branch the CPU takes on NaN read as not
    taken; hs, pl and ge all printed `d0 >= d1`, three conditions as one (#402). The
    truth table: each condition over NaN, the infinities, both zeros and two finite
    values, printed after `fcmp` and `fcmpe`, against a register and against zero, and
    its negation; then the branch, `cset` and `csel` as tier 3 prints them, each
    either exact or left raw."""
    from jadart.cfg import _cond_text, negate_cond
    vals = [math.nan, -math.inf, -1.5, -0.0, 0.0, 1.5, math.inf]
    for setter, op in (("fcmp", "d0, d1"), ("fcmpe", "d0, d1"), ("fcmp", "d0, #0.0")):
        for cc, holds in _HOLDS_402.items():
            cond = _cond_text((0, setter, op, ""), "b." + cc, "#0")
            for a in vals:
                for b in (vals if "#" not in op else [0.0]):
                    want = holds(*_fcmp_flags(a, b))
                    env = {"d0": a, "d1": b}
                    assert _reads_402(cond, env) == want, (setter, op, cc, cond, a, b)
                    assert _reads_402(negate_cond(cond), env) != want, (op, cc, a, b)
    for cc, holds in _HOLDS_402.items():
        fall = _lift_rows([("fcmp", "d0, d1"), ("b." + cc, "#0x10"), ("mov", "x0, #1"),
                           ("ret", ""), ("mov", "x0, #2"), ("ret", "")])
        assert fall[1:] == ["return 1;", "} else {", "return 2;", "}"], (cc, fall)
        cond = fall[0][len("if ("):-len(") {")]
        sel = {}
        for mn, ops, arms in (("cset", f"x0, {cc}", " ? 1 : 0;"),
                              ("csel", f"x0, x2, x3, {cc}", " ? x2 : x3;")):
            out = _lift_rows([("fcmp", "d0, d1"), (mn, ops), ("ret", "")])
            if out[0].endswith(arms):
                sel[mn] = out[0][len("return "):-len(arms)]
            else:
                assert out == [f"{mn} {ops}", "return x0;"], (cc, out)
        for a in vals:
            for b in vals:
                env, want = {"d0": a, "d1": b}, holds(*_fcmp_flags(a, b))
                assert _reads_402(cond, env) != want, (cc, cond, a, b)
                for mn, text in sel.items():
                    assert _reads_402(text, env) == want, (mn, cc, text, a, b)
    # Negated once the operand is a field: `x1.field_0x9 < 0.0` names no double, and
    # flipping its operator was the bug again.
    assert _lift_rows([("ldr", "d0, [x1, #8]"), ("fcmp", "d0, #0.0"), ("b.lt", "#0x10"),
                       ("b", "#0x14"), ("bl", "#0x100"), ("ret", "")])[0] == (
        "if (!(x1.field_0x9 >= 0.0)) {")


_HOLDS_399 = {"mi": lambda n, z, c, v: n == 1, "pl": lambda n, z, c, v: n == 0}


def test_a_sign_condition_after_a_compare_reads_the_difference():
    """mi and pl after `cmp` or `subs` read N, the sign of the difference as it wrapped
    at 64 bits, which is the order of the two operands only where the subtraction does
    not overflow. Printed as `x5 >= x6`, `cmp x5, x6; b.mi` fell through for x5 =
    0x8000000000000000 and x6 = 1 where the CPU leaves N clear, and 3 of 40 random entry
    states disagreed with a CPU (#399). The truth table: each printed condition and its
    negation against the flags, over the values where the readings part."""
    from jadart.cfg import _cond_text, negate_cond
    m = (1 << 64) - 1
    edge = [0, 1, 2, 7, (1 << 63) - 1, 1 << 63, (1 << 63) + 1, (1 << 64) - 2, m]
    forms = [("cmp", "x5, x6", lambda b: b), ("subs", "x1, x5, x6", lambda b: b),
             ("cmp", "x5, x6, lsl #2", lambda b: b << 2 & m),
             ("cmp", "x5, #7", lambda b: 7), ("subs", "x1, x5, #7", lambda b: 7),
             ("cmp", "x5, #0", lambda b: 0), ("cmp", "x5, xzr", lambda b: 0)]
    for setter, op, rhs in forms:
        for cc, holds in _HOLDS_399.items():
            cond = _cond_text((0, setter, op, ""), "b." + cc, "#0")
            for a in edge:
                for b in edge:
                    env, want = {"x5": a, "x6": b}, holds(*_flags_371(setter, a, rhs(b)))
                    assert _reads_371(cond, env) == want, (setter, op, cc, cond, a, b)
                    assert _reads_371(negate_cond(cond), env) != want, (op, cc, cond)
    # Against zero the difference is the operand, and reads as it did.
    assert _cond_text((0, "cmp", "x5, #0", ""), "b.mi", "#0") == "x5 < 0"
    assert _cond_text((0, "cmp", "x5, x6", ""), "b.pl", "#0") == "(x5 - x6) >= 0"
    # The issue's program, a conditional set and a select.
    assert _lift_rows([("cmp", "x5, x6"), ("b.mi", "#0x10"), ("mov", "x0, #1"),
                       ("ret", ""), ("mov", "x0, #2"), ("ret", "")]) == [
        "if ((x5 - x6) >= 0) {", "return 1;", "} else {", "return 2;", "}"]
    assert _lift_rows([("subs", "x1, x5, #4"), ("cset", "x0, mi"), ("ret", "")]) == [
        "return (x5 - 4) < 0 ? 1 : 0;"]
    assert _lift_rows([("cmp", "x5, x6, lsl #2"), ("csel", "x0, x2, x3, pl"),
                       ("ret", "")]) == ["return (x5 - (x6 << 2)) >= 0 ? x2 : x3;"]
    # At 32 bits the sign is bit 31 of the difference, as it was (#370).
    assert _lift_rows([("cmp", "w5, w6"), ("cset", "x0, pl"), ("ret", "")]) == [
        "return (x5 - x6).toSigned(32) >= 0 ? 1 : 0;"]
    assert _lift_rows([("cmp", "w5, #4"), ("cset", "x0, mi"), ("ret", "")]) == [
        "return (x5 - 4).toSigned(32) < 0 ? 1 : 0;"]


_HOLDS_400 = {"lt": lambda n, z, c, v: n != v, "ge": lambda n, z, c, v: n == v,
              "gt": lambda n, z, c, v: z == 0 and n == v,
              "le": lambda n, z, c, v: z == 1 or n != v}


def test_a_signed_condition_after_an_add_compares_the_operands():
    """lt, ge, gt and le after `cmn a, b` or `adds` read N and V of the sum, which is
    the order of `a` against `-b`. Printed as the sign of the wrapped sum, `cmn x5, #4;
    b.lt` fell through to `return 2` where `x5 + 4` overflows and the CPU does not
    branch (1 of 40 random entry states, #400). Against a constant `-b` is exact. Against
    a register it overflows itself for b = 0x8000000000000000, and has no spelling here:
    the condition is declined. At 32 bits the halves are added sign-extended (#370), as
    before. The truth table: each printed condition and its negation against the flags."""
    from jadart.cfg import _cond_text, negate_cond
    m = (1 << 64) - 1
    edge = [0, 1, 2, 7, (1 << 63) - 1, 1 << 63, (1 << 63) + 1, (1 << 64) - 2, m,
            (1 << 63) - 4, (1 << 63) - 5, (1 << 64) - 4, (1 << 64) - 5, (1 << 63) - 0x10]
    for setter, op, k in (("cmn", "x5, #4", 4), ("adds", "x1, x5, #4", 4),
                          ("cmn", "x5, #0x10", 0x10), ("cmn", "x5, #0", 0)):
        for cc, holds in _HOLDS_400.items():
            cond = _cond_text((0, setter, op, ""), "b." + cc, "#0")
            for a in edge:
                want = holds(*_flags_371(setter, a, k))
                assert _reads_371(cond, {"x5": a}) == want, (setter, op, cc, cond, hex(a))
                assert _reads_371(negate_cond(cond), {"x5": a}) != want, (op, cc, cond)
    assert _cond_text((0, "cmn", "x5, #4", ""), "b.lt", "#0") == "x5 < -4"
    assert _cond_text((0, "cmn", "x5, #0", ""), "b.ge", "#0") == "x5 >= 0"
    for setter, op in (("cmn", "x5, x6"), ("adds", "x1, x5, x6"),
                       ("cmn", "x5, x6, lsl #2")):
        for cc in _HOLDS_400:
            assert "?" in _cond_text((0, setter, op, ""), "b." + cc, "#0"), (op, cc)
    # The issue's program, and a select declined to its raw line.
    assert _lift_rows([("cmn", "x5, #4"), ("b.lt", "#0x10"), ("mov", "x0, #1"),
                       ("ret", ""), ("mov", "x0, #2"), ("ret", "")]) == [
        "if (x5 >= -4) {", "return 1;", "} else {", "return 2;", "}"]
    assert _lift_rows([("adds", "x1, x5, #1"), ("cset", "x0, gt"), ("ret", "")]) == [
        "return x5 > -1 ? 1 : 0;"]
    assert _lift_rows([("cmn", "x5, x6"), ("csel", "x0, x2, x3, lt"), ("ret", "")]) == [
        "csel x0, x2, x3, lt", "return x0;"]
    # Neither a sign test nor a 32-bit sum changes.
    assert _cond_text((0, "cmn", "x5, #4", ""), "b.mi", "#0") == "(x5 + 4) < 0"
    assert _lift_rows([("cmn", "w5, w6"), ("cset", "x0, lt"), ("ret", "")]) == [
        "return (x5.toSigned(32) + x6.toSigned(32)) < 0 ? 1 : 0;"]


def test_an_overflow_condition_after_integer_flags_is_declined():
    """V after an integer compare or add is the signed overflow of it, and no operator
    spells that: `cmp x5, x6; b.vs` printed `if (!(x5 vs x6))`, an operator Dart does
    not have, which a reader can only take for some order of the two (#401). The branch
    goes for x5 = 0x8000000000000000, x6 = 1, where x5 - x6 leaves the signed range, and
    not for x5 = 2, x6 = 1. Declined: the branch to `?`, which nothing takes for a
    claim, and a select to its raw line. After `fcmp` V is unordered, and keeps its
    `isNaN` spelling."""
    from jadart.cfg import _cond_text
    assert _flags_371("cmp", 1 << 63, 1)[3] == 1 and _flags_371("cmp", 2, 1)[3] == 0
    for setter, op in (("cmp", "x5, x6"), ("cmp", "w5, #4"), ("subs", "x1, x5, x6"),
                       ("cmn", "x5, x6"), ("adds", "x1, x5, #4"),
                       ("cmp", "x5, x6, lsl #2")):
        for cc in ("vs", "vc"):
            assert _cond_text((0, setter, op, ""), "b." + cc, "#0") == "?", (setter, cc)
    assert _lift_rows([("cmp", "x5, x6"), ("b.vs", "#0x10"), ("mov", "x0, #1"),
                       ("ret", ""), ("mov", "x0, #2"), ("ret", "")])[0] == "if (!(?)) {"
    for mn, ops in (("cset", "x0, vs"), ("csel", "x0, x2, x3, vc")):
        assert _lift_rows([("cmp", "x5, x6"), (mn, ops), ("ret", "")]) == [
            f"{mn} {ops}", "return x0;"]
    assert _cond_text((0, "fcmp", "d0, d1", ""), "b.vs", "#0") == "isNaN(d0) || isNaN(d1)"


def test_tier_2_spells_a_32_bit_signed_condition_after_an_add():
    """Tier 2 printed `cmn w5, w6` followed by `b.lt` and by `b.mi` as the same
    `(w5 + w6) < 0`. mi is the sign of the 32-bit sum as it wrapped, lt the sign taken
    without wrapping: for w5 = 0x7fffffff and w6 = 1 the sum wraps negative, mi holds
    and lt does not (#438). Tier 2 now spells lt, ge, gt and le as at 64 bits (#400):
    against a constant `w5 < -4`, against a register `?`. Tier 3 reads the sum as a sum
    of sign-extended halves and keeps it. The truth table runs each printed condition
    and its negation over the 32-bit flags, with w5 read as a signed 32-bit value."""
    from jadart.cfg import _cond_text, negate_cond, render_function

    def tier2(cc):
        rows = [("cmn", "w5, w6"), ("b." + cc, "#0x10"), ("mov", "x0, #1"), ("ret", ""),
                ("mov", "x0, #2"), ("ret", "")]
        lines = render_function([(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)],
                                show=None)
        return [ln.strip() for ln in lines if ln.strip().startswith("if (")]
    assert tier2("mi") == ["if ((w5 + w6) >= 0) {"]
    assert tier2("lt") == ["if (? >= ?) {"]
    m = (1 << 32) - 1
    edge = [0, 1, 2, 4, 0x7fffffff, 0x7ffffffc, 0x7ffffffb, 0x80000000, 0x80000001,
            0xfffffffc, 0xfffffffb, 0xfffffff0, m - 1, m]

    def flags(a, k):
        total = a + k
        r = total & m
        return (r >> 31, int(r == 0), total >> 32,
                int((a >> 31) == (k >> 31) and (r >> 31) != (a >> 31)))

    def reads(cond, a):
        lhs, rel, rhs = re.fullmatch(r"(.+) ([<>]=?) (.+)", cond).groups()
        x, y = (eval(side, {}, {"w5": _sx(a, 32)}) for side in (lhs, rhs))
        return {"<": x < y, "<=": x <= y, ">": x > y, ">=": x >= y}[rel]
    for setter, op, k in (("cmn", "w5, #4", 4), ("adds", "w1, w5, #4", 4),
                          ("cmn", "w5, #0x10", 0x10), ("cmn", "w5, #0", 0)):
        for cc, holds in _HOLDS_400.items():
            cond = _cond_text((0, setter, op, ""), "b." + cc, "#0", True)
            for a in edge:
                want = holds(*flags(a, k))
                assert reads(cond, a) == want, (setter, op, cc, cond, hex(a))
                assert reads(negate_cond(cond), a) != want, (setter, op, cc, cond)
    assert _cond_text((0, "cmn", "w5, #4", ""), "b.lt", "#0", True) == "w5 < -4"
    for setter, op in (("cmn", "w5, w6"), ("adds", "w1, w5, w6")):
        for cc in _HOLDS_400:
            assert "?" in _cond_text((0, setter, op, ""), "b." + cc, "#0", True), (op, cc)
        # mi keeps the sign of the sum, and tier 3 the sum it reads.
        assert _cond_text((0, setter, op, ""), "b.mi", "#0", True) == "(w5 + w6) < 0"
        assert _cond_text((0, setter, op, ""), "b.lt", "#0") == "(w5 + w6) < 0"

    assert _lift_rows([("cmn", "w5, w6"), ("cset", "x0, lt"), ("ret", "")]) == [
        "return (x5.toSigned(32) + x6.toSigned(32)) < 0 ? 1 : 0;"]


def test_two_adds_of_a_double_keep_their_order():
    """`fadd d0, d0, d1` twice across a loop edge printed `t0 += d1 + d1`, which adds
    twice d1 once: a double rounds after each add, so for t0 = 1e16 and d1 = 1.0 the
    machine's `(t0 + d1) + d1` is 1e16 and the printed `t0 + (d1 + d1)` is
    1.0000000000000002e16 (#437). A compound assignment over doubles now keeps only a
    remainder that binds tighter, and `fmul` had the same fold. Integers wrap, so `+`
    and `*` regroup there and keep it."""
    assert (1e16 + 1.0) + 1.0 != 1e16 + (1.0 + 1.0)

    def loop(op, r, cmp):
        return _lift_rows([(op, f"{r}0, {r}0, {r}1"), (cmp, f"{r}0, {r}2"),
                           ("b.ge", "#0x14"), (op, f"{r}0, {r}0, {r}1"), ("b", "#0"),
                           ("ret", "")])

    def body(r, sym, step, latch):
        return [f"var t0 = {r}0;", "while (true) {", f"if ((t0 {sym} {r}1) >= {r}2) {{",
                step, "break;", "}", latch, "}", "return t0;"]
    assert loop("fadd", "d", "fcmp") == body("d", "+", "t0 += d1;", "t0 = t0 + d1 + d1;")
    assert loop("fmul", "d", "fcmp") == body("d", "*", "t0 *= d1;", "t0 = t0 * d1 * d1;")
    assert loop("fsub", "d", "fcmp") == body("d", "-", "t0 -= d1;", "t0 = t0 - d1 - d1;")
    assert loop("add", "x", "cmp") == body("x", "+", "t0 += x1;", "t0 += x1 + x1;")
    assert loop("mul", "x", "cmp") == body("x", "*", "t0 *= x1;", "t0 *= x1 * x1;")


def _flags32(kind, a, b):
    """N, Z, C, V as arm64 sets them for 32-bit `a - b` (`cmp`), `a + b` (`cmn`) or
    `a & b` (`tst`)."""
    m = 0xffffffff
    a, b = a & m, b & m
    if kind == "tst":
        r = a & b
        return r >> 31, r == 0, 0, 0
    if kind == "cmp":
        r = (a - b) & m
        return r >> 31, r == 0, a >= b, ((a ^ b) & (a ^ r)) >> 31
    r = (a + b) & m
    return r >> 31, r == 0, (a + b) >> 32, (~(a ^ b) & (a ^ r) & m) >> 31


_HOLDS = {"eq": lambda n, z, c, v: z, "ne": lambda n, z, c, v: not z,
          "hs": lambda n, z, c, v: c, "lo": lambda n, z, c, v: not c,
          "mi": lambda n, z, c, v: n, "pl": lambda n, z, c, v: not n,
          "hi": lambda n, z, c, v: c and not z, "ls": lambda n, z, c, v: not c or z,
          "ge": lambda n, z, c, v: n == v, "lt": lambda n, z, c, v: n != v,
          "gt": lambda n, z, c, v: not z and n == v,
          "le": lambda n, z, c, v: z or n != v}


def test_a_compressed_slot_compared_with_a_smi_constant_prints_the_integer():
    """`ldur w1, [x0, #0xb]; add x1, x1, x28, lsl #32; cmp w1, #0x190; b.ne` is
    `statusCode == 200`, and printed `x0.field_0xc == 0x190`: HTTP 400 to a reader. A
    slot read with LoadCompressed holds a tagged value, and it equals an even word
    only as the Smi of half of it (`expr._slot_smi` cites the lines). Nothing else is
    proved: an odd word is no Smi, an ordering reads a pointer as a number, a load
    with no heap base added may be a raw 32-bit field, and a build without compressed
    pointers has none of this."""
    def cond(rows, **kw):
        body = _lift_415(rows + "mov x0, #1\nret\nL:\nmov x0, #2\nret\n", **kw)
        # What is not proved has the note on the line above it (#742).
        return next(ln for ln in body if ln.startswith("if "))
    load = "ldur w1, [x0, #0xb]\nadd x1, x1, x28, lsl #32\n"
    assert cond(load + "cmp w1, #0x190\nb.ne L\n") == "if (x0.field_0xc == 200) {"
    assert cond(load + "cmp w1, #0x322\nb.eq L\n") == "if (x0.field_0xc != 0x191) {"
    assert cond(load + "cmp w1, #20\nb.ne L\n") == "if (x0.field_0xc == 10) {"
    # Below zero: the word is the low half of the tagged value. A sum tested for
    # zero is left as the words it adds.
    assert cond(load + "mov w2, #-2\ncmp w1, w2\nb.ne L\n") == (
        "if (x0.field_0xc == -1) {")
    assert cond(load + "cmn w1, #2\nb.ne L\n") == (
        "if ((x0.field_0xc + 2).toUnsigned(32) == 0) {")
    # A name given to the value keeps what is known of it.
    named = _lift_415(load + "stur x2, [x0, #0xb]\ncmp w1, #0x190\nb.ne L\n"
                      "mov x0, #1\nret\nL:\nmov x0, #2\nret\n")
    assert named[:3] == ["var t0 = x0.field_0xc;", "x0.field_0xc = x2;",
                         "if (t0 == 200) {"], named
    # Refused.
    assert cond(load + "cmp w1, #0x191\nb.ne L\n") == "if (x0.field_0xc == 0x191) {"
    assert cond(load + "cmp w1, #0x190\nb.lt L\n") == (
        "if (x0.field_0xc.toSigned(32) >= 0x190) {")
    assert cond("ldur w1, [x0, #0xb]\ncmp w1, #0x190\nb.ne L\n") == (
        "if (x0.field_0xc == 0x190) {")
    assert cond("ldurh w1, [x0, #0xb]\nadd x1, x1, x28, lsl #32\ncmp w1, #0x190\n"
                "b.ne L\n") == "if (x0.field2_0xc == 0x190) {"
    assert cond(load + "cmp w1, #0x190\nb.ne L\n", compressed=False) == (
        "if (x0.field_0xc == 0x190) {")


def test_an_eight_byte_store_into_an_object_is_no_smi_under_compressed_pointers():
    """`mov x0, #0x20; stur x0, [x2, #0x13]` printed `x2.field_0x14 = 32;   // 16 if
    Smi`, an AES key length left open between 256 and 128 bits. Under compressed
    pointers a tagged slot of an instance is four bytes, so eight bytes at a field's
    offset are an unboxed number (`Lifter._raw_word` cites the lines). The note stays
    on a four-byte store, on the frame and the table of statics, whose slots are eight
    bytes and tagged, and on a build without compressed pointers. A constant stored to
    the thread is its VM tag or a flag, never a Smi (#742)."""
    store = lambda rows, **kw: _lift_415("mov x0, #0x20\n" + rows + "ret\n", **kw)[0]
    assert store("stur x0, [x2, #0x13]\n") == "x2.field_0x14 = 32;"
    assert store("stur x0, [x2, #7]\n") == "x2.field_0x8 = 32;"
    note = "   // 16 if Smi"
    assert store("stur w0, [x2, #0x13]\n") == "x2.field_0x14 = 32;" + note
    assert store("stur x0, [x2, #0x13]\n", compressed=False) == (
        "x2.field_0x14 = 32;" + note)
    for kw in ({}, {"compressed": False}):
        assert store("str x0, [x26, #0x40]\n", **kw) == "THR.field_0x40 = 32;"
    assert store("ldr x3, [x26, #0x78]\nstr x0, [x3, #0x1888]\n") == (
        "THR.field_0x78.field_0x1889 = 32;" + note)
    assert store("ldr x3, [x26, #0x78]\nstur x0, [x3, #0x87]\n") == (
        "THR.field_0x78.field_0x88 = 32;" + note)
    # A table of statics a name was given to: its slots are at eight-byte offsets of
    # an untagged address, which print odd.
    assert store("mov x3, x1\nstr x0, [x3, #0x1888]\n") == (
        "x1.field_0x1889 = 32;" + note)


def test_a_value_untagged_as_a_smi_compares_as_the_integer_it_is():
    """takeBytes of the clean fixture read `t3.field_0xc` once, printed it as
    `t3.field_0xc.toSigned(32) >> 1` where the code untagged it, and as `t3.field_0xc ==
    2` where it compared the same word with the integer 1: one value in two units
    (#742). SmiUntag, `sbfx xD, xN, #1, #0x1f`, is done to a tagged value alone."""
    head = "ldur w1, [x0, #0xb]\n"
    tail = "mov x0, #1\nret\nL:\nmov x0, #3\nret\n"
    use = "sbfx x2, x1, #1, #0x1f\nstur x2, [x0, #0x13]\n"
    assert "if (x0.field_0xc != 1) {" in _lift_415(
        head + use + "cmp w1, #2\nb.eq L\n" + tail)
    # Not proved, the word stays and the note says what it is if it is a Smi.
    assert ["// 1 if Smi", "if (x0.field_0xc != 2) {"] == _lift_415(
        head + "cmp w1, #2\nb.eq L\n" + tail)[:2]
    # Another field of the word is no SmiUntag.
    got = _lift_415(head + use.replace("#0x1f", "#0x1e") + "cmp w1, #2\nb.eq L\n"
                    + tail)
    assert "if (x0.field_0xc != 2) {" in got and "// 1 if Smi" in got, got


def test_a_constant_that_may_be_a_smi_says_so_wherever_it_prints():
    """`x1.field_0xc = 8;   // 4 if Smi` was the one place with a note: the same word in
    a comparison, a `return` or an argument list printed bare (#742)."""
    tail = "mov x0, #1\nret\nL:\nmov x0, #3\nret\n"
    cond = lambda cmp, **kw: _lift_415(cmp + "\nb.eq L\n" + tail, **kw)[:2]
    assert cond("cmp w1, #8") == ["// 4 if Smi", "if (x1.toUnsigned(32) != 8) {"]
    assert cond("cmp w1, #7")[0] == "if (x1.toUnsigned(32) != 7) {"     # odd: no Smi
    assert cond("cmp x1, #8")[0] == "if (x1 != 8) {"        # 64 bits: an unboxed int
    assert cond("cmp w1, #8", compressed=False)[0].startswith("if (")
    assert _lift_415("mov x0, #8\nret\n") == ["return 8;   // 4 if Smi"]
    assert _lift_415("mov x0, #9\nret\n") == ["return 9;"]
    assert _lift_415("mov x0, #0\nret\n") == ["return 0;"]
    # An element is a word of a List, and a byte is none.
    at = "add x3, x2, x1, lsl #2\nmov x0, #0x20\n"
    assert _lift_415(at + "stur w0, [x3, #0xf]\nret\n")[0].endswith(
        "[x1] = 32;   // 16 if Smi")
    assert _lift_415("mov x0, #0x20\nadd x3, x2, x1\nstrb w0, [x3, #0xf]\nret\n")[
        0].endswith("[x1] = 32;")


def test_a_constant_the_code_tagged_is_not_read_as_a_word_again():
    """`mov x1, #6; sbfiz x2, x1, #1, #0x1f` is the Smi 6, and prints as 6. Stored in a
    list it was halved once more, to 3, and a `return` of it said `// 3 if Smi`."""
    from types import SimpleNamespace as NS
    from jadart.expr import lift_function
    made = "mov x1, #6\nsbfiz x{}, x1, #1, #0x1f\n"
    assert _lift_415(made.format(0) + "ret\n") == ["return 6;"]
    assert _lift_415(made.format(2) + "stur w2, [x3, #0xb]\nret\n")[0] \
        == "x3.field_0xc = 6;"

    def lift(rows, **kw):
        return [ln.strip() for ln in lift_function(
            [(i * 4, *row) for i, row in enumerate(rows)],
            arch=NS(name="arm64", compressed=True), **kw)]

    tag = [("mov", "x1, #6", ""), ("sbfiz", "x2, x1, #1, #0x1f", "")]
    new = ("bl", "#0x900", "  ; -> _iso_stub_AllocateGrowableArrayStub")
    end = [("stur", "w2, [x0, #0xb]", ""), ("ret", "", "")]
    assert "t0.field_0xc = 6;" in lift([new, *tag, *end])
    assert "t0.field_0xc = 6;" in lift([new, ("mov", "x2, #12", ""), *end])
    call = [("bl", "#0x9000", ""), ("mov", "x15, x29", ""),
            ("ldp", "x29, x30, [x15], #0x10", ""), ("ret", "", "")]
    for kind in ("smi", None):
        arity = lambda pc: 2
        arity.takes_int = lambda pc, at: kind
        got = lift([("stp", "x29, x30, [x15, #-0x10]!", ""), ("mov", "x29, x15", ""),
                    *tag, ("mov", "x1, x5", ""), *call], arity=arity)
        assert got == ["return sub_0x9000(x5, 6);"], kind


def test_a_32_bit_comparison_reads_the_low_half_of_its_operands():
    """`cmp w1, #0; cset x0, lt` over a four-byte load printed `x13.field_0x8 < 0`, all
    64 bits of a value the CPU reads 32 of and never true, and `cbz w5` printed `x5 == 0`
    for an x5 of 0x100000000 (#370). A condition on w registers reads the low halves,
    sign-extended for a signed condition and zero-extended for an unsigned one. Every
    condition of `cmp`, `cmn` and `tst`, against a register, an immediate and a shifted
    register, is checked against the flags arm64 defines on random inputs."""
    import random
    cset = lambda rows, cc: _untag_text(list(rows) + [("cset", f"x0, {cc}")])
    load = [("ldur", "w1, [x13, #7]")]
    one = lambda rows, cc: cset(rows, cc)[:-len(" ? 1 : 0")]
    assert one(load + [("cmp", "w1, #0")], "lt") == "x13.field_0x8.toSigned(32) < 0"
    assert one([("cmp", "w5, w6")], "lt") == "x5.toSigned(32) < x6.toSigned(32)"
    assert one([("cmp", "w5, w6")], "lo") == "x5.toUnsigned(32) < x6.toUnsigned(32)"
    assert one([("cmp", "w5, #7")], "eq") == "x5.toUnsigned(32) == 7"
    assert one([("cmp", "w5, #0")], "mi") == "x5.toSigned(32) < 0"
    assert one([("cmp", "w5, w6")], "mi") == "(x5 - x6).toSigned(32) < 0"
    assert one([("cmn", "w5, w6")], "eq") == "(x5 + x6).toUnsigned(32) == 0"
    assert one([("tst", "w5, w6")], "ne") == "(x5 & x6).toUnsigned(32) != 0"
    # What a load of four bytes zero-extended is its own low half, and so is its name.
    assert one(load + [("cmp", "w1, #0")], "eq") == "x13.field_0x8 == 0"
    assert one(load + [("cmp", "w1, #4")], "hi") == "x13.field_0x8 > 4"
    assert one(load + [("cmp", "w1, w6")], "eq") == "x13.field_0x8 == x6.toUnsigned(32)"
    # An eight-byte read of the same field prints the same and is not known to fit.
    assert one([("ldur", "x1, [x13, #7]"), ("cmp", "w1, #0")], "eq") == (
        "x13.field_0x8.toUnsigned(32) == 0")
    # Two references are one object or two: the null register and a pool object are
    # read whole by `==`, and no other condition knows the pool object for one.
    assert one([("cmp", "w5, w22")], "eq") == "x5 == NULL"
    pool = [("ldr", "x16, [x27, #0x120]"), ("cmp", "w5, w16")]
    assert one(pool, "ne") == "x5 != pool_0x120"
    assert one(pool, "lo") == "x5.toUnsigned(32) < pool_0x120.toUnsigned(32)"
    # What a condition chose of `true` and `false` is one of the two objects, and the
    # `?` it is spelled with is not the `?` of a condition the lifter declines.
    chose = [("add", "x16, x22, #0x20"), ("add", "x17, x22, #0x30"), ("cmp", "x5, x6"),
             ("csel", "x1, x16, x17, gt"), ("cmp", "w1, w7")]
    assert one(chose, "eq") == "(x5 > x6 ? true : false) == x7"
    # An equality holds read either way, and reads the way that changes fewer operands.
    assert one([("mov", "x6, #-5"), ("cmp", "w5, w6")], "eq") == "x5.toSigned(32) == -5"
    # A Smi-tagged register is compared as the word it holds, and a class id, 20 bits
    # tagged, needs no truncation. An immediate keeps its spelling.
    assert one([("sbfiz", "x6, x5, #1, #31"), ("cmp", "w6, #0x800")], "lt") == (
        "(x5.toSigned(31) << 1) < 0x800")
    cid = [("ubfx", "x16, x16, #0xc, #0x14"), ("lsl", "x16, x16, #1")]
    assert one(cid + [("cmp", "w16, #0xbc")], "ne") == (
        "(((x16 >> 12) & 0xfffff) << 1) != 0xbc")
    # A branch reads its operand the same way, and one bit of it is that bit.
    arms = [("mov", "x0, #1"), ("ret", ""), ("mov", "x0, #2"), ("ret", "")]
    branch = lambda mn, op: _lift_rows([(mn, f"{op}, #0xc")] + arms)[0]
    assert branch("cbz", "w5") == "if (x5.toUnsigned(32) != 0) {"
    assert branch("cbnz", "w5") == "if (x5.toUnsigned(32) == 0) {"
    assert branch("tbz", "w5, #3") == "if ((x5 >> 3) & 1 != 0) {"
    less = _lift_rows([("cmp", "w5, w6"), ("b.ge", "#0x10")] + arms)[0]
    assert less == "if (x5.toSigned(32) < x6.toSigned(32)) {"

    rng = random.Random(370)
    shift = {"lsl": lambda v, n: v << n, "lsr": lambda v, n: (v & 0xffffffff) >> n,
             "asr": lambda v, n: _sx(v, 32) >> n}
    forms = [("cmp", "w5, w6", None), ("cmn", "w5, w6", None), ("tst", "w5, w6", None),
             ("cmp", "w5, #7", 7), ("cmp", "w5, #0", 0), ("cmn", "w5, #3", 3),
             ("tst", "w5, #0xff00", 0xff00)]
    forms += [("cmp", f"w5, w6, {sh} #{n}", (sh, n))
              for sh in shift for n in (1, 3, 31)]
    told = 0
    for kind, op, right in forms:
        for cc, holds in _HOLDS.items():
            text = cset([(kind, op)], cc)
            if text == "x0":
                # Declined, the `cset` left raw: only where the flags have no spelling,
                # which after an add of a register is hi and ls, the carry and the zero
                # flag at once (against a constant they are spelled since #419).
                assert (kind == "tst" and cc not in ("eq", "ne", "mi", "pl")
                        or kind == "cmn" and right is None
                        and cc in ("hi", "ls")), (op, cc)
                continue
            told += 1
            assert text.endswith(" ? 1 : 0"), text
            cond = text[:-len(" ? 1 : 0")].replace(">>>", ">>")
            for _ in range(60):
                env = _w_env(rng)
                b = (env["x6"] if right is None else right if isinstance(right, int)
                     else shift[right[0]](env["x6"], right[1]))
                want = bool(holds(*_flags32(kind, env["x5"], b)))
                assert bool(_dart_int(cond, env)) == want, (kind, op, cc, text, env)
    assert told == len(forms) * 12 - 2 * 8 - 2, told


def test_arithmetic_on_a_smi_tagged_register_reads_the_word_it_holds():
    """`sbfiz x1, x3, #1, #31` leaves x1 holding x3's low 31 bits shifted up one, and
    tier 3 names the register by the value it tags (#290). An instruction that computes
    with the register read that name: `add x0, x1, #2` printed `x3 + 2` where the CPU
    has `(x3.toSigned(31) << 1) + 2`, and so for every arithmetic, logical, shift and
    bitfield instruction, an operand with a shift or an extend, and a condition. A
    32-bit comparison of such a result compared a number the register never held
    (#370). Each reads the tagged word now, a shift right by one still gives the value
    back, and a store still prints the value. Every form is checked against arm64 on
    random inputs, the register past a box-or-tag check on those that take the Smi
    path."""
    import random
    tag = [("sbfiz", "x1, x3, #1, #0x1f")]
    box = _box_509("x3", "x1")
    one = lambda rows: _untag_text(tag + rows)
    assert one([("add", "x0, x1, #2")]) == "(x3.toSigned(31) << 1) + 2"
    assert one([("mul", "x0, x1, x4")]) == "(x3.toSigned(31) << 1) * x4"
    assert one([("add", "w0, w1, w4")]) == "((x3.toSigned(31) << 1) + x4).toUnsigned(32)"
    assert one([("asr", "x0, x1, #1")]) == "x3.toSigned(31)"
    assert one([("mov", "x0, x1")]) == "x3"
    assert _untag_text(box + [("add", "x0, x1, #2")]) == "(x3 << 1) + 2"
    assert _untag_text(box + [("asr", "x0, x1, #1")]) == "x3"
    assert one([("mov", "w1, w1"), ("asr", "w0, w1, #1")]) == (
        "x3.toSigned(31).toUnsigned(32)")
    assert one([("mov", "w1, w1"), ("asr", "x0, x1, #1")]) == (
        "(x3.toSigned(31) << 1).toUnsigned(32) >> 1")
    # The tagged word is its own low half sign-extended, so `sxtw` leaves it tagged.
    assert one([("sxtw", "x0, w1"), ("asr", "x0, x0, #1")]) == "x3.toSigned(31)"
    assert _untag_text(box + [("sxtw", "x1, w1"), ("add", "x0, x4, x1, asr #1")]) == (
        "x4 + x3")
    # Bit 0 of a boxed register says which path of the box-or-tag check filled it, the
    # Mint where the value does not fit in 31 bits; any other bit is a bit of the word.
    arms = [("mov", "x0, #1"), ("ret", ""), ("mov", "x0, #2"), ("ret", "")]
    assert _lift_rows(box + [("tbnz", "w1, #0, #0x24")] + arms)[0] == (
        "if (x3 == x3.toSigned(31)) {")
    assert _lift_rows(box + [("tbz", "w1, #0, #0x24")] + arms)[0] == (
        "if (x3 != x3.toSigned(31)) {")
    assert _lift_rows(box + [("tbz", "w1, #4, #0x24")] + arms)[0] == (
        "if (((x3 << 1) >> 4) & 1 != 0) {")
    assert _lift_rows(tag + [("tbz", "w1, #4, #0x10")] + arms)[0] == (
        "if (((x3.toSigned(31) << 1) >> 4) & 1 != 0) {")
    # A 64-bit unsigned condition reads the word with the unsigned operators (#371).
    # The signed ones fail for the half of the words that are negative.
    over = [("mov", "w2, #0x800"), ("cmp", "x1, x2")]
    assert one(over + [("cset", "x0, hi")]) == "(x3.toSigned(31) << 1) u> 0x800 ? 1 : 0"
    assert _lift_rows(tag + over + [("b.ls", "#0x18")] + arms)[0] == (
        "if ((x3.toSigned(31) << 1) u> 0x800) {")
    assert one(over + [("cset", "x0, gt")]) == "(x3.toSigned(31) << 1) > 0x800 ? 1 : 0"
    assert one([("adds", "x7, x1, x6"), ("cset", "x0, hs")]) == (
        "((x3.toSigned(31) << 1) + x6) u< (x3.toSigned(31) << 1) ? 1 : 0")
    rng = random.Random(371)
    for setter, op in (("cmp", "x1, x6"), ("cmp", "x6, x1"), ("adds", "x7, x1, x6")):
        for cc, holds in _HOLDS_371.items():
            text = one([(setter, op), ("cset", "x0, " + cc)])
            if text == "x0":
                assert setter == "adds" and cc in ("hi", "ls"), (setter, cc)
                continue
            lhs, rel, rhs = re.fullmatch(r"(.+) (u[<>]=?) (.+) \? 1 : 0", text).groups()
            for _ in range(60):
                env = _w_env(rng, ("x3", "x6"))
                word = _sx(env["x3"], 31) << 1 & (1 << 64) - 1
                a, b = (env["x6"], word) if op == "x6, x1" else (word, env["x6"])
                got = {"u<": int.__lt__, "u<=": int.__le__, "u>": int.__gt__,
                       "u>=": int.__ge__}[rel](_dart_int(lhs, env), _dart_int(rhs, env))
                assert got == holds(*_flags_371(setter, a, b)), (text, env)
    # The three a 32-bit comparison made wrong where two errors had cancelled.
    twice = [("lsl", "w1, w1, #1"), ("mov", "x2, #-2")]
    assert one(twice + [("cmp", "w1, w2"), ("cset", "x0, eq")]) == (
        "(x3.toSigned(31) << 1 << 1).toSigned(32) == -2 ? 1 : 0")
    assert one(twice + [("cmn", "w1, #2"), ("cset", "x0, eq")]) == (
        "((x3.toSigned(31) << 1 << 1) + 2).toUnsigned(32) == 0 ? 1 : 0")

    mask, m32 = (1 << 64) - 1, 0xffffffff
    s32, s64 = (lambda v: _sx(v, 32)), (lambda v: _sx(v, 64))
    forms = {                                   # w is the tagged word, y is x4
        "add x0, x1, #2": lambda w, y: w + 2,
        "add x0, x4, x1": lambda w, y: y + w,
        "add x0, x4, x1, lsl #2": lambda w, y: y + (w << 2),
        "add x0, x4, w1, sxtw": lambda w, y: y + s32(w),
        "add x0, x4, w1, uxtw #2": lambda w, y: y + ((w & m32) << 2),
        "sub x0, x1, x4": lambda w, y: w - y,
        "sub x0, x4, x1": lambda w, y: y - w,
        "neg x0, x1": lambda w, y: -w,
        "mul x0, x4, x1": lambda w, y: y * w,
        "madd x0, x1, x4, x4": lambda w, y: y + w * y,
        "and x0, x1, #0xff": lambda w, y: w & 0xff,
        "orr x0, x1, x4": lambda w, y: w | y,
        "eor x0, x4, x1": lambda w, y: y ^ w,
        "bic x0, x4, x1": lambda w, y: y & ~w,
        "mvn x0, x1": lambda w, y: ~w,
        "lsl x0, x1, #2": lambda w, y: w << 2,
        "asr x0, x1, #2": lambda w, y: s64(w) >> 2,
        "asr x0, x1, #1": lambda w, y: s64(w) >> 1,
        "ubfx x0, x1, #2, #8": lambda w, y: (w >> 2) & 0xff,
        "sbfx x0, x1, #2, #8": lambda w, y: _sx(w >> 2, 8),
        "sbfiz x0, x1, #2, #20": lambda w, y: _sx(w, 20) << 2,
        "ubfiz x0, x1, #2, #20": lambda w, y: (w & 0xfffff) << 2,
        "uxtw x0, w1": lambda w, y: w & m32,
        "add w0, w1, #2": lambda w, y: (w + 2) & m32,
        "sub w0, w4, w1": lambda w, y: (y - w) & m32,
        "lsl w0, w1, #1": lambda w, y: (w << 1) & m32,
        "lsr w0, w1, #1": lambda w, y: (w & m32) >> 1,
        "asr w0, w1, #3": lambda w, y: (s32(w) >> 3) & m32,
        "and w0, w1, w4": lambda w, y: w & y & m32,
        "orr w0, w4, w1, lsr #3": lambda w, y: (y | (w & m32) >> 3) & m32,
        "mul w0, w1, w4": lambda w, y: w * y & m32,
        "cmp x1, #8; cset x0, lt": lambda w, y: s64(w) < 8,
        "cmp x1, x4; cset x0, eq": lambda w, y: w == y,
        "tst x1, #0x10; cset x0, ne": lambda w, y: w & 0x10 != 0,
        "cmp w1, #8; cset x0, lt": lambda w, y: s32(w) < 8,
        "cmp w1, w4; cset x0, eq": lambda w, y: (w ^ y) & m32 == 0,
        "cmp w1, w4; cset x0, hi": lambda w, y: w & m32 > y & m32,
        "cmn w1, #2; cset x0, eq": lambda w, y: (w + 2) & m32 == 0,
        "lsl w1, w1, #1; mov x2, #-2; cmp w1, w2; cset x0, eq":
            lambda w, y: (w << 1) & m32 == 0xfffffffe,
        "lsl w1, w1, #1; mov x2, #-2; cmp w1, w2; cset x0, ne":
            lambda w, y: (w << 1) & m32 != 0xfffffffe,
        "lsl w1, w1, #1; cmn w1, #2; cset x0, eq":
            lambda w, y: ((w << 1) + 2) & m32 == 0,
        "lsl w1, w1, #1; cmp w1, #4; cset x0, lt": lambda w, y: s32(w << 1) < 4,
    }
    rng = random.Random(3701)
    edge = (0x3fffffff, 0x40000000, 0x7fffffff, 0x80000000, (1 << 64) - 1, 1 << 63)
    for head, fits in ((tag, False), (box, True)):
        for form, machine in forms.items():
            rows = [tuple(p.strip().split(" ", 1)) for p in form.split(";")]
            text = _untag_text(head + rows).replace(">>>", ">>")
            cond = text.endswith(" ? 1 : 0")
            text = text[:-len(" ? 1 : 0")] if cond else text
            for _ in range(60):
                env = {r: rng.choice((rng.getrandbits(64), rng.getrandbits(32),
                                      rng.getrandbits(30), mask - rng.getrandbits(30),
                                      rng.choice(edge))) for r in ("x3", "x4")}
                if fits and _sx(env["x3"], 31) & mask != env["x3"]:
                    continue                    # the Mint path, which the strip cuts
                want = machine((_sx(env["x3"], 31) << 1) & mask, env["x4"])
                got = _dart_int(text, env)
                assert (bool(got) == want if cond else got == want & mask), (
                    form, text, {r: hex(v) for r, v in env.items()})


def test_a_shifted_operand_of_a_32_bit_instruction_is_shifted_at_32_bits():
    """`add w0, w5, w6, asr #3` shifts the low half of x6, sign-extended. Tier 3 printed
    `(x5 + (x6 >> 3)).toUnsigned(32)`, a shift of all 64 bits that brings three bits of
    the top half down into the result, and so for `lsr` (#373). A left shift only moves
    bits up and out, and stays as it was. Every shift on the 32-bit forms of `add`,
    `sub`, `and`, `orr`, `eor` and `bic` is checked against arm64 on random inputs.
    `tst` dropped the shift of its operand at either width, `(x5 & x6) == 0` for
    `tst x5, x6, lsl #3`."""
    import random
    one = lambda mn, op: _untag_text([(mn, op)])
    assert one("add", "w0, w5, w6, asr #3") == (
        "(x5 + (x6.toSigned(32) >> 3)).toUnsigned(32)")
    assert one("add", "w0, w5, w6, lsr #3") == (
        "(x5 + (x6.toUnsigned(32) >>> 3)).toUnsigned(32)")
    assert one("add", "w0, w5, w6, lsl #3") == "(x5 + (x6 << 3)).toUnsigned(32)"
    assert one("eor", "w0, w5, w5, asr #31") == (
        "(x5 ^ x5.toSigned(32) >> 31).toUnsigned(32)")
    # The 64-bit forms shift the register whole, as they did.
    assert one("add", "x0, x5, x6, asr #3") == "x5 + (x6 >> 3)"
    assert one("add", "x0, x5, x6, lsr #3") == "x5 + (x6 >>> 3)"
    # No spelling for a rotate: the instruction stays raw.
    raw = _lift_rows([("eor", "w0, w5, w6, ror #3"), ("ret", "")])
    assert raw[0] == "eor w0, w5, w6, ror #3", raw

    rng = random.Random(373)
    m32 = 0xffffffff
    shift = {"lsl": lambda v, n: v << n, "lsr": lambda v, n: (v & m32) >> n,
             "asr": lambda v, n: _sx(v, 32) >> n}
    insn = {"add": lambda a, b: a + b, "sub": lambda a, b: a - b,
            "and": lambda a, b: a & b, "orr": lambda a, b: a | b,
            "eor": lambda a, b: a ^ b, "bic": lambda a, b: a & ~b}
    for mn, fn in insn.items():
        for sh, shifted in shift.items():
            for n in (1, 3, 17, 31):
                text = one(mn, f"w0, w5, w6, {sh} #{n}").replace(">>>", ">>")
                for _ in range(40):
                    env = _w_env(rng)
                    want = fn(env["x5"], shifted(env["x6"], n)) & m32
                    assert _dart_int(text, env) == want, (mn, sh, n, text, env)

    cset = lambda rows, cc: _untag_text(list(rows) + [("cset", f"x0, {cc}")])
    assert cset([("tst", "x5, x6, lsl #3")], "eq") == "(x5 & (x6 << 3)) == 0 ? 1 : 0"
    assert cset([("tst", "w5, w6, lsr #3")], "ne") == (
        "(x5 & (x6.toUnsigned(32) >>> 3)) != 0 ? 1 : 0")
    for sh, shifted in shift.items():
        for cc, holds in _HOLDS.items():
            if cc not in ("eq", "ne", "mi", "pl"):
                continue
            text = cset([("tst", f"w5, w6, {sh} #3")], cc)
            assert text.endswith(" ? 1 : 0"), text
            cond = text[:-len(" ? 1 : 0")].replace(">>>", ">>")
            for _ in range(60):
                env = _w_env(rng)
                want = bool(holds(*_flags32("tst", env["x5"], shifted(env["x6"], 3))))
                assert bool(_dart_int(cond, env)) == want, (sh, cc, text, env)


def test_a_name_for_a_tagged_value_keeps_the_width_the_tag_was_made_at():
    """`sbfiz w6, w8, #1, #31` leaves the tagged value in the low word and zeroes
    above it. Named, because a store came between, and compared as an x register, it
    printed `(t0.toSigned(31) << 1) < 0x44`, which is negative where the register is
    not: the name kept the tag and dropped the width beside it (#478)."""
    rows, done = _tag_read(0xc, "x6")
    assert _lift_rows([
        ("ldur", "x8, [x10, #7]"), ("sbfiz", "w6, w8, #1, #0x1f"),
        ("stur", "x9, [x11, #7]")] + rows) == [
        "var t0 = x10.field_0x8.toUnsigned(32);", "x11.field_0x8 = x9;",
        "if ((t0.toSigned(31) << 1).toUnsigned(32) < 0x44) {"] + done
    assert _lift_rows([
        ("ldur", "x8, [x10, #7]"), ("ldur", "x9, [x11, #7]"),
        ("sbfiz", "x6, x8, #1, #0x1f"), ("mov", "w6, w6"), ("stur", "x9, [x11, #7]"),
        ("add", "x0, x6, #2"), ("ret", "")]) == [
        "var t0 = x10.field_0x8.toUnsigned(32);", "x11.field_0x8 = x11.field_0x8;",
        "return (t0.toSigned(31) << 1).toUnsigned(32) + 2;"]
    # The name the flags of a `subs` are kept under: it printed `if (t0 < 4)`.
    assert _lift_rows([
        ("sbfiz", "x5, x5, #1, #0x1f"), ("subs", "x5, x5, #4"), ("b.ge", "#0x14"),
        ("mov", "x0, #1"), ("ret", ""), ("mov", "x0, #2"), ("ret", "")]) == [
        "var t0 = x5;", "if ((t0.toSigned(31) << 1) < 4) {"] + done


def test_a_smi_box_is_cut_only_where_its_fall_through_boxes_a_mint():
    """`sbfiz x0, x2, #1, #31`, `cmp x2, x0, asr #1` and `b.eq` or `b.ne` were taken
    for a box-or-tag check: the branch made unconditional, and whatever it skipped
    cut off. A call and a store on the fall through were printed nowhere, and with
    `b.ne` it was the Smi path that went (#509). The cut is made only where the fall
    through allocates a Mint, stores the value into it and runs into the branch's
    target. Any other is code, and the check prints as the compare it is."""
    test = "if (x2 != ((x2.toSigned(31) << 1) >> 1)) {"
    got = _lift_485("mov x12, #7\n" + _SMI_509 % ("bl CALL\n" + _STORE_509[:-4])
                    + "ret\n")
    assert got[1] == test and "var t1 = foo(...);" in got, got
    assert any(ln.startswith("x20.field_0x18 = ") for ln in got), got
    got = _lift_485("mov x12, #7\nsbfiz x0, x2, #1, #31\ncmp x2, x0, asr #1\nb.ne L\n"
                    "mov x12, #9\nL:\nstur x12, [x20, #0x17]\nmov x0, #0\nret\n")
    assert got == ["var t0 = 7;", "if (x2 == ((x2.toSigned(31) << 1) >> 1)) {", "t0 = 9;",
                   "}", "x20.field_0x18 = t0;", "return 0;"], got
    # The Mint allocated and the value stored to another object, and a store more
    # before the target.
    got = _lift_485(_SMI_509 % "bl MINT\nstur x2, [x20, #7]\n" + "ret\n")
    assert got[1] == test and "x20.field_0x8 = x2_unknown;" in got, got
    got = _lift_485(_SMI_509 % "bl MINT\nstur x2, [x0, #7]\nstur x1, [x20, #0x17]\n"
                    + "ret\n")
    assert got[1] == test and "x20.field_0x18 = x1_unknown;" in got, got
    # `b.ne` past the rows of a box skips them for the integer that does not fit, and
    # a tag in x3 beside a Mint in x0 leaves the integer in two places. Neither is cut.
    box = "bl MINT\nstur x2, [x0, #7]\n"
    assert _cut_509(_SMI_509 % box + "ret\n") == ["cmp", "b.eq"]
    assert _cut_509(_SMI_509.replace("b.eq", "b.ne") % box + "ret\n") == []
    odd = _SMI_509.replace("x0, x2, #1", "x3, x2, #1").replace("cmp x2, x0", "cmp x2, x3")
    assert _cut_509(odd % box + "ret\n") == []


def test_a_smi_box_is_cut_only_with_the_operands_compiled_code_has():
    """`sbfiz x0, x2, #1, #31; cmp x2, x0, asr #1` tests that x2 fits in a Smi. Any
    sbfiz with a shift of one and any `asr` was taken for it: the tag into the
    register it tags, another width, w registers and another shift were cut too,
    and each tests another thing, so `return x2` printed for a value the rows do not
    leave. Compiled code has the one form; any other prints as the test it is (#509)."""
    box = "bl MINT\nstur x2, [x0, #7]\n"
    assert _cut_509(_SMI_509 % box + "ret\n") == ["cmp", "b.eq"]
    test = "if (x2 != ((x2.toSigned(8) << 1) >> 1)) {"
    assert test in _lift_485(_SMI_509.replace("#31", "#8") % box + "ret\n")
    for old, new in (("#31", "#8"), ("#31", "#0x3f"), ("asr #1", "asr #2"),
                     ("x0, x2, #1, #31\ncmp x2, x0", "w0, w2, #1, #31\ncmp w2, w0"),
                     ("x0, x2, #1, #31\ncmp x2, x0", "x0, w2, #1, #31\ncmp x2, x0"),
                     ("cmp x2, x0, asr #1", "cmp x2, x0, asr #1, lsl #1")):
        assert _cut_509(_SMI_509.replace(old, new) % box + "ret\n") == [], new
    same = "sbfiz x0, x0, #1, #31\ncmp x0, x0, asr #1\nb.eq LE\n%sLE:\nret\n"
    assert _cut_509(same % "bl MINT\nstur x0, [x0, #7]\n") == []
    # The w halves compared test a 32 bit value, one the Mint takes widened (the
    # slow path test has it cut). With the value stored whole the test is of the low
    # half only and prints.
    half = _SMI_509.replace("cmp x2, x0", "cmp w2, w0")
    assert _cut_509(half % box + "ret\n") == []


def test_guard_the_smi_boxes_compiled_code_has_are_still_cut():
    """A guard (#509). The ways the nine binaries box a Mint on the fall through of
    a box-or-tag check are cut as before, and the value reads as the integer it is:
    the stub called, called with a frame around it, called as the Code a pool slot
    holds, and the Mint allocated in line with a slow path of its own, which pushes
    one register or several and widens a value of 32 bits before it stores it. The
    operands are those of every box in the nine binaries, the width spelled either way."""
    for call in ("bl MINT\n", "bl MINTF\n", _FRAMED_509 % "MINT"):
        got = _lift_485(_SMI_509 % (call + "stur x2, [x0, #7]\n") + "ret\n")
        assert got == ["return x2;"], (call, got)
    got = _lift_pooled_509(_SMI_509 % (_POOL_509 + "stur x2, [x0, #7]\n") + "ret\n")
    assert got == ["return x2;"], got
    box = _SMI_509.replace("#31", "#0x1f") % "bl MINT\nstur x2, [x0, #7]\n"
    assert _lift_485(box + "ret\n") == ["return x2;"]
    for slow in (_SAVE_509, _SAVES_509):
        assert _lift_485(_INLINE_509 % ("", slow)) == ["return x2;"], slow
    wide = (_INLINE_509 % ("", _SAVE_509)).replace(
        "LK:\nstur x2,", "dmb ishst\nLK:\nsxtw x3, w2\nstur x3,")
    assert _lift_485(wide) == ["return x2;"]


def test_a_double_is_lost_at_a_cut_that_keeps_no_fpu():
    """A cut stack check or Mint box whose stub is the one that keeps no FPU
    register left a double as it was past the cut, so a value the stub may have
    written printed as the one loaded before it. Compiled code calls that stub
    where no FPU register is live, so a double read past it is a name no row sets.
    The stub that keeps them leaves it as it was (#509)."""
    lost, kept = _lost("d1")[:2], ["x20.field_0x18 = x2.field_0x8;"]
    src = "ldur d1, [x2, #7]\n" + _CHECK_509 + "stur d1, [x20, #0x17]\nret\nLS:\n%sb LB\n"
    for slow, want in (("bl SOVF\n", lost), (_FRAMED_509 % "SOVF", lost),
                       (_THREAD_509, lost), ("bl SOVFF\n", kept),
                       (_FRAMED_509 % "SOVFF", kept),
                       (_THREAD_509.replace("0x240", "0x248"), kept)):
        assert _lift_485(src % slow) == want + ["return x0;"], slow
    lost, kept = _lost("d1")[:2], ["x20.field_0x18 = x20.field_0x8;"]
    box = "ldur d1, [x20, #7]\n" + _SMI_509 + "stur d1, [x20, #0x17]\nret\n"
    for slow, want in (("bl MINT\n", lost), (_FRAMED_509 % "MINT", lost),
                       ("bl MINTF\n", kept)):
        got = _lift_485(box % (slow + "stur x2, [x0, #7]\n"))
        assert got == want + ["return x2;"], (slow, got)
    inline = "ldur d1, [x20, #7]\n" + _INLINE_509
    for stub, want in (("MINT", lost), ("MINTF", kept), ("MINT1", kept)):
        got = _lift_485(inline % ("stur d1, [x20, #0x17]\n", _SAVE_509.replace(
            "MINT1", stub)))
        assert got == want + ["return x2;"], (stub, got)
    # The walk asks which FPU registers a row past the cut reads at the row it is
    # on, and at a cut row that is the cut: d1 read only on the path through it.
    src = ("ldur d1, [x2, #7]\ncbz x4, LX\nldr x16, [x26, #0x48]\ncmp x15, x16\nLT:\n"
           "b.ls LS\nLB:\nstur d1, [x20, #0x17]\nret\nLX:\nmov x0, #1\ncbz x6, LT\n"
           "fmov d1, d2\nstur d1, [x20, #0x1f]\nret\nLS:\nbl SOVF\nb LB\n")
    got = _lift_485(src)
    assert "x20.field_0x18 = d1_unknown;" in got, got
    assert "x20.field_0x18 = x2.field_0x8;" not in got, got


def test_a_bool_the_function_made_tested_by_bit_4_reads_as_the_bool():
    """An `add` off NULL is true or false, a `csel` of the two is one of them, and
    so is a name a join sets to one on each way in, a Bool or a call's result
    that is one. A test of bit 4 of any of those is a test of that Bool, not of
    a bit of it. A join with anything else on one way in, a Smi-tagged result
    too, keeps the bit (#361)."""
    test = "tbz w0, #4, L1\nstur x2, [x20, #0x83]\nL1:\nmov x0, x22\nret\n"
    assert _lift_361("add x0, x22, #0x30\n" + test)[0] == "if (!false) {"
    body = _lift_361("cmp x1, x2\nadd x16, x22, #0x20\nadd x0, x22, #0x30\n"
                     "csel x0, x16, x0, eq\n" + test)
    assert body[0] == "if (!(x1 == x2 ? true : false)) {", body
    join = "cbz x1, L0\nadd x0, x22, #0x30\nb L2\nL0:\n%s\nL2:\n" + test
    body = _lift_361(join % "add x0, x22, #0x20")
    assert body[1:7] == ["if (x1 != 0) {", "t0 = false;", "} else {", "t0 = true;", "}",
                         "if (!t0) {"], body

    def returns(pc):
        return None
    returns.bools = lambda pc, selectors=None: pc == 0x9000
    assert "if (!t2) {" in _lift_361(join % "bl CALL", returns=returns)
    assert "if ((t2 >> 4) & 1 != 0) {" in _lift_361(join % "bl CALL")
    tagged = join % "bl CALL\nsbfiz x0, x0, #1, #0x1f"
    assert "if ((t2 >> 4) & 1 != 0) {" in _lift_361(tagged, returns=returns)
    assert "if ((t0 >> 4) & 1 != 0) {" in _lift_361(join % "mov x0, x3")


def test_guard_reference_compares_need_proof():
    """Nothing is proved of two registers neither of which is the receiver, of the
    receiver of an uncompressed build, which compares references in 64 bits, or of a
    Thread slot of a release with no offsets: each keeps the exact low halves (#416)."""
    _needs_capstone()
    src = "cmp w1, w2\nb.ne L\nmov x0, #1\nret\nL:\nmov x0, #2\nret\n"
    assert "if (x1.toUnsigned(32) == x2.toUnsigned(32)) {" in _lift_415(src)
    got = _lift_415(src, compressed=False, receiver={"x1": "this"})
    assert "if (this.toUnsigned(32) == x2.toUnsigned(32)) {" in got, got
    got = _lift_415(_cmp_415("", _SENTINEL_415), dart=None)
    assert "if (x0.toUnsigned(32) == THR.field_0x90.toUnsigned(32)) {" in got, got


def test_a_name_keeps_the_bounds_of_the_value_it_names_for_a_32_bit_compare():
    """A value named before a store that may change what it read was a bare atom, so
    `and x5, x2, #0xff` compared with `cmp w5, #3` printed `t0.toUnsigned(32) == 3`.
    The name keeps the 8 bits its mask gave it (#417)."""
    got = _cmp_417("ldur x2, [x1, #7]\nand x5, x2, #0xff\nstur x6, [x1, #7]\n")
    assert got[:3] == ["var t0 = x1.field_0x8 & 255;", "x1.field_0x8 = x6;",
                       "if (t0 == 3) {"], got


def test_a_byte_read_by_name_compares_signed_with_no_conversion():
    """A byte a load zero-extended is under 2**8, so a signed 32-bit compare of the name
    it got reads it as it is: `t0 >= 3`, not `t0.toSigned(32) >= 3` (#417)."""
    got = _cmp_417("ldurb w5, [x1, #7]\nstur x6, [x1, #7]\n", "cmp w5, #3\nb.lt L\n")
    assert got[:3] == ["var t0 = x1.field1_0x8;", "x1.field_0x8 = x6;",
                       "if (t0 >= 3) {"], got


_BYTE_418 = "ldurb w8, [x1, #7]\nlsl x6, x8, #1\n"


def test_a_tagged_word_of_a_small_value_compares_as_the_value_against_half():
    """`lsl x6, x8, #1; cmp w6, #0x44` of a byte printed `(x8 << 1).toUnsigned(32) ==
    0x44`. A value under 2**30 tagged is its double, low half and all, so the compare
    reads the value against half the literal (#418), the same for an order."""
    assert _tag_418(_BYTE_418)[0] == "if (x1.field1_0x8 == 0x22) {"
    assert _tag_418(_NAMED_418)[2] == "if (t0 == 0x22) {"
    assert _tag_418(_NAMED_418, "cmp w6, #0x44\nb.lo L\n")[2] == "if (t0 >= 0x22) {"
    assert _tag_418(_NAMED_418, "cmp w6, #0x44\nb.lt L\n")[2] == "if (t0 >= 0x22) {"
    two = ("ldur x2, [x1, #7]\nand x8, x2, #0xff\nand x9, x2, #0xf0\nstur x6, [x1, #7]\n"
           "lsl x6, x8, #1\nlsl x7, x9, #1\n")
    assert _tag_418(two, "cmp w6, w7\nb.ne L\n")[3] == "if (t0 == t1) {"


def test_the_resolver_reads_which_parameters_a_signature_lets_be_doubles():
    """EntryNames._param_kinds (#408): a parameter declared as a class `double` is no
    subtype of is "x", and one declared as a supertype of `_Double`, found by class id,
    is "d". `Size./` takes its receiver and a double; `deflate` kept no signature; and
    `MediaQueryData.fromView` lists the division it does."""
    _needs_capstone()
    from jadart.disasm import load_instructions
    from jadart.expr import make_arity_resolver
    from jadart.program import _double_supertypes, entry_names
    image, fr, hdr = load_instructions(CLEAN)
    ar = make_arity_resolver(image)
    entry_names(image, fr, hdr, ar)
    assert ar.params(0xA5600) == (True, ("d",))
    assert ar.params(0x15F004) is None
    t = hdr.epoch.cid_table
    could = _double_supertypes(fr, t)
    for n in ("DoubleCid", "NumberCid", "InstanceCid", "DynamicCid", "VoidCid"):
        assert t.get(n) in could, n
    for n in ("OneByteStringCid", "MintCid", "BoolCid"):
        assert t.get(n, -1) not in could, n
    body = [ln for fn in jadart.decompile(CLEAN, "0xa4ca4") for ln in fn["body"]]
    assert ("this.field_0x8 = Size#/(a1.field_0x14.field_0x14, "
            "a1.field_0x14.field_0xc);") in (
        body), body


def test_a_logical_shift_and_a_division_keep_their_parentheses():
    """`>>>` and `/` had no place in the table of precedences, so a sum of one was put
    under a tighter operator with no parentheses: `(x1 >>> x2) + 1` times x3 has to print
    both. Found by the x86_64 oracle, in the lifter both machines share (#589)."""
    from jadart.expr import P_MUL, P_SHIFT, _BINOP_PREC
    assert _BINOP_PREC[">>>"] == P_SHIFT and _BINOP_PREC["/"] == P_MUL
    got = _lift_rows([("lsr", "x0, x1, x2"), ("add", "x0, x0, #1"),
                      ("mul", "x0, x0, x3"), ("ret", "")])
    assert got == ["return ((x1 >>> x2) + 1) * x3;"], got


def test_a_value_ending_in_a_32_bit_read_is_not_32_bits_wide():
    """`x1 + x2.toUnsigned(32)` ends in the reading and is 64 bits wide: taken for 32, a
    32-bit read of the sum printed with none of its own. Found by the x86_64 oracle
    (#589)."""
    got = _lift_rows([("mov", "w3, w2"), ("add", "x4, x1, x3"), ("mov", "w0, w4"),
                      ("ret", "")])
    assert got == ["return (x1 + x2.toUnsigned(32)).toUnsigned(32);"], got


def test_guard_591_plain_double_code_is_unchanged():
    out = _lift_485("fadd d0, d1, d2\nfmul d0, d0, d3\nfcmp d0, d4\nb.gt L1\n"
                    "fneg d0, d0\nL1:\nret\n")
    assert out == ["var t0 = (d1 + d2) * d3;", "if (!(((d1 + d2) * d3) > d4)) {",
                   "t0 = -((d1 + d2) * d3);", "}", "return t0;"]


def test_a_zero_extend_of_a_value_already_that_narrow_prints_the_value():
    """`uxtb`, `uxth`, `uxtw` and `ubfx` at bit 0, and an extended operand, of a value
    proved under 2**width printed a mask or a cut that changes nothing: `ldrb w2; uxtb
    w0, w2` printed `x1.field1_0x8 & 0xff`, and `and x2, x1, #0xf; uxtb w0, w2` printed
    `x1 & 15 & 0xff` (#586)."""
    for head, tail, want in (
            ("ldrb w2, [x1, #7]", "uxtb w0, w2", "x1.field1_0x8"),
            ("ldurh w2, [x1, #7]", "uxth w0, w2", "x1.field2_0x8"),
            ("ldur w2, [x1, #7]", "uxtw x0, w2", "x1.field_0x8"),
            ("ldrb w2, [x1, #7]", "ubfx x0, x2, #0, #8", "x1.field1_0x8"),
            ("ldur w2, [x1, #7]", "ubfx x0, x2, #0, #32", "x1.field_0x8"),
            ("and x2, x1, #0xf", "uxtb w0, w2", "x1 & 15"),
            ("and x2, x1, #0xf", "ubfx x0, x2, #0, #8", "x1 & 15"),
            ("ldur w2, [x1, #7]", "add x0, x3, w2, uxtw", "x3 + x1.field_0x8"),
            ("ldrb w2, [x1, #7]", "add x0, x3, w2, uxtb", "x3 + x1.field1_0x8")):
        got = _lift_485(f"{head}\n{tail}\nret\n")
        assert got == [f"return {want};"], (tail, got)


#: A setter that puts a double constant in d0 no row reads and NULL in x0 at each `ret`.
_SETTER_575 = """cbz x2, L1
fmov d0, #1.0
cbz x3, L2
stur x3, [x1, #7]
L2:
mov x0, x22
ret
L1:
mov x0, x22
ret
"""


def test_a_double_no_row_reads_is_not_returned_over_an_x0_set_for_each_ret():
    """#575: `set:gridDelegate` of tsdm_client puts 1.0 in d0 ahead of a branch, reads it
    on neither arm, and sets x0 to NULL before each `ret`. An unread write to d0 was
    proof that d0 comes back, and the way out before it printed `return d0_unknown;`."""
    _needs_capstone()
    got = _lift_485(_SETTER_575)
    assert got.count("return NULL;") == 2 and not any("d0" in ln for ln in got), got


def test_a_double_is_still_returned_where_x0_is_not_set_for_each_ret():
    """A guard for #575: d0 comes back where x0 is on one way out what the function came
    in with, a call's, one a row reads, or one a slow path gives back, and where the
    callers read d0 whatever x0 holds."""
    from jadart import cfg
    from jadart.expr import _return_registers
    _needs_capstone()

    def rets(src, said=None):
        blocks, entry = cfg.build_cfg(_noted_509(_rows_485(src), 0x1000))
        return set(_return_registers(blocks, entry, lambda: said).values())
    assert rets(_SETTER_575) == {"x0"}
    assert rets(_SETTER_575, "d0") == {"d0"}
    last = "L1:\nmov x0, x22\n"
    assert last in _SETTER_575
    for rows in ("L1:\n", "L1:\nmov x0, x22\nstur x0, [x1, #0xf]\n",
                 "L1:\nldp x0, x1, [x15], #0x10\n"):
        assert "d0" in rets(_SETTER_575.replace(last, rows)), rows
    assert "d0" in rets(_SETTER_575.replace("L2:\nmov x0, x22\n", "L2:\n"))


def _vector_575(rows):
    """Tier 3 of `rows` between a load of q0 and q1 and a store of q2."""
    return _lift_485("ldur q0, [x1, #7]\nldur q1, [x2, #7]\n" + rows
                     + "stur q2, [x20, #7]\nmov x0, x22\nret\n")


def test_a_lane_wise_row_of_an_integer_mnemonic_prints_as_it_is():
    """#575: `add v2.4s, v0.4s, v1.4s` is no integer `add`. Read as one it printed no
    line, and the store of q2 past it stored a name no line sets: Int32x4's `+` and `-`,
    and the masks of `dart:_http`'s `_unmask` and `createFrame` in fluffychat. It prints
    raw, as `fadd v2.4s` does, and so does an insert into any lane."""
    _needs_capstone()
    for row in ("add v2.4s, v0.4s, v1.4s", "sub v2.4s, v0.4s, v1.4s",
                "eor v2.16b, v1.16b, v0.16b", "fadd v2.4s, v0.4s, v1.4s"):
        got = _vector_575(row + "\n")
        at = got.index(row)
        assert got[at + 1:] == ["x20.field16_0x8 = q2;", "return NULL;"], (row, got)
    got = _vector_575("".join(f"mov v2.s[{k}], w3\n" for k in range(4)))
    assert [ln.split("   //")[0] for ln in got[-6:-1]] == [
        f"mov v2.s[{k}], w3" for k in range(4)] + ["x20.field16_0x8 = q2;"], got
