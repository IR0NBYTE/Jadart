"""Tier 3: everything the other test_lift_* files do not cover."""
import os
import random
import re
import sys

import pytest

import jadart

from helpers import (
    CLEAN, _LEAF_425, _MONO_ROWS, _NAMED_418, OBF, _RANGE_424, _STACK_424, _TAIL_425,
    _VALUE_425, _WAYS_425, _ann, _at_default_limit, _box_509, _callee_358,
    _capstone_available, _checks_485, _exported, _gotos_kept, _graphs_282, _lift,
    _lift_485, _lift_asm, _lift_noted, _lift_rows, _needs_capstone, _nested_ifs,
    _no_gotos_425, _noted_509, _ordinary_346, _rows, _rows_485, _rows_noted_425, _skip,
    _slots_509, _tag_418, _two_walks_596, _unset_502,
)


def test_tier3_reconstructs_benchwithdraw_expressions():
    # bool benchWithdraw(int amount) {
    #   if (amount > balance) return false; balance -= amount; return true; }
    # Tier 3 must lift the whole body to expressions: the field compare, the two bool
    # returns, and the compound field store-back (recognised as `-=`).
    if not _capstone_available():
        _skip("  SKIP test_tier3_reconstructs_benchwithdraw_expressions (no capstone)")
    body = _lift("benchWithdraw")
    assert "> x1.field_0x8" in body            # amount > balance (field load resolved)
    assert "return false;" in body            # NULL_REG+0x30 -> false
    assert "return true;" in body             # NULL_REG+0x20 -> true
    assert "x1.field_0x8 -= x2;" in body      # balance -= amount (compound store-back)
    assert "stur" not in body and "ldur" not in body   # no raw arm64 leaked


def test_a_concurrent_modification_guard_is_not_rendered_as_a_tautology():
    # The real defect the clobber fix was found by. dart:collection's
    # _CompactLinkedHashBase.forEach re-reads `_data` after calling the user's callback and
    # compares it against the copy it took before, which is how a map mutated during
    # iteration is caught. The saved copy sits in a frame slot and survives; the register
    # holding the receiver does not. With the post-call registers still describing their
    # pre-call values both sides rendered as `this.field_0x10`, so the guard read as a
    # comparison that can never fail and the throw behind it as dead code.
    if not _capstone_available():
        _skip("  SKIP test_a_concurrent_modification_guard_is_not_rendered_as_a_tautology")
    from jadart.disasm import (load_instructions, disassemble_range, build_pool_map,
                               function_name_by_pc)
    from jadart.expr import lift_function, make_arity_resolver
    image, fr, _hdr = load_instructions(CLEAN)
    p2n = function_name_by_pc(image, fr)
    pm, ar = build_pool_map(fr), make_arity_resolver(image)
    checked = 0
    for cr in image.all_ranges:
        if p2n.get(cr.pc_offset) != "forEach":
            continue
        dis = disassemble_range(image, cr)
        if not dis:
            continue
        body = "\n".join(lift_function(_ann(image, dis, p2n, pm), pm,
                                       receiver={"x1": "this"}, arity=ar))
        checked += 1
        # Shape, not spelling: no comparison anywhere may have the same text on both
        # sides. A guard that compares a value to itself is either the Smi box idiom
        # (stripped elsewhere) or a value the lifter lost track of.
        for a, b in re.findall(r"\(([^()]+) [=!]= ([^()]+)\)", body):
            assert a != b, f"self-comparison {a!r} in forEach:\n{body}"
    assert checked >= 2, f"expected the compact-hash forEach bodies, saw {checked}"


def test_tier3_attributes_virtual_dispatch():
    # benchCheckSecret is `return input == 'FLUBENCH...'`, an operator== dispatched through the
    # X21 dispatch table. Tier 3.3 attributes the call to the receiver + a stable selector offset
    # (sel_0x<off>) instead of an opaque (dynamic call).
    if not _capstone_available():
        _skip("  SKIP test_tier3_attributes_virtual_dispatch (no capstone)")
    from jadart.disasm import (load_instructions, disassemble_function,
                               function_name_by_pc, build_pool_map)
    from jadart.expr import lift_function, detect_dispatch, strip_boilerplate
    image, fr, _ = load_instructions(CLEAN)
    refs = [r for r, nr, ow, kt in fr.functions if fr.strings.get(nr) == "benchCheckSecret"]
    ann = _ann(image, disassemble_function(image, refs[0]),
               function_name_by_pc(image, fr), build_pool_map(fr))
    # detection recovers (receiver register, selector offset) for the dispatch blr
    d = detect_dispatch(strip_boilerplate(ann))
    assert d, "no X21 dispatch call detected in benchCheckSecret"
    recv, off = next(iter(d.values()))
    assert recv == "x1" and off is not None, f"receiver/offset not recovered: {(recv, off)}"
    # rendering: a receiver-attributed virtual call, not an opaque (dynamic call)
    body = "\n".join(lift_function(ann, build_pool_map(fr)))
    assert "x1.sel_0x" in body, "virtual dispatch not attributed to the receiver"
    assert "(dynamic call)" not in body


def test_simd_is_not_lifted_as_scalar():
    # The fabrication hazard: `fadd v0.2d, ...` is a lane-wise Float64x2 add, NOT a double
    # add. Rendering it as `a + b` would silently turn vector code into wrong scalar source.
    body = _lift_asm([("fadd", "v0.2d, v1.2d, v2.2d"), ("ret", "")])
    assert "v1.2d + v2.2d" not in body and "d1 + d2" not in body, body
    assert "fadd" in body, "unmodelled SIMD must fall back to raw arm64"
    body = _lift_asm([("fmul", "v0.4s, v1.4s, v2.4s"), ("ret", "")])
    assert "fmul" in body and "*" not in body.split("fmul")[0], body
    # ...but vmaxd/vmind ARE scalar double ops despite the .2d encoding (assembler_arm64.h
    # builds them with EmitSIMDThreeSameOp), and the SDK has no Float64x2 min/max, so the
    # form is unambiguous and IS lifted.
    body = _lift_asm([("fmax", "v0.2d, v1.2d, v2.2d"), ("ret", "")])
    assert "d1.max(d2)" in body, body


def test_a_condition_operand_is_bracketed_wherever_it_lands():
    # cfg builds the condition as TEXT, so the substitution point carries no precedence.
    # `tst` puts its operands inside an `&`, and dropping in an `orr` result unbracketed
    # printed `a | b & x3`, which Dart reads as `a | (b & x3)`: a different predicate.
    body = _lift_asm([("orr", "x1, x1, x2"), ("tst", "x1, x3"), ("b.eq", "#0x14"),
                      ("mov", "x0, #1"), ("ret", ""), ("mov", "x0, #2"), ("ret", "")])
    assert "((x1 | x2) & x3)" in body, body


def test_each_tier_refuses_the_targets_it_cannot_model():
    if not _capstone_available():
        _skip("test_each_tier_refuses_the_targets_it_cannot_model (no capstone)")
    # Capstone decodes one instruction set as another without complaining and returns
    # confident nonsense, so every tier has to refuse what it does not model, but they
    # do not all model the same thing, and collapsing them into one gate costs a tier that
    # works. Tier 1 decodes arm32 correctly; Tier 3 has register ROLES and does not.
    from jadart.disasm import InstrImage, CodeRange, disassemble_range, UnsupportedArch
    from jadart.expr import lift_function, LIFTABLE_ARCHS
    from jadart import versions

    arm32 = versions.Arch("arm", 4, False)

    # Tier 1 DECODES arm32, in ARM mode. `mov r0, #0`, not Thumb: asking capstone for
    # Thumb here yields a different, entirely plausible instruction stream.
    img = InstrImage(text=b"\x00\x00\xa0\xe3" * 4, pcs=[0], first_code=0,
                     code_ranges={}, all_ranges=[], arch=arm32)
    out = disassemble_range(img, CodeRange(pc_offset=0, size=16, owner_ref=-1))
    assert out and out[0][1] == "mov" and out[0][2].replace(" ", "") == "r0,#0", out

    # Tier 3 refuses it, because the roles are arm64's. Without this gate `ldr r0, [sl,
    # #0x3c]` (a canonical object read out of the thread) renders as `sl.field_0x3d`,
    # a field access on an untagged pointer with the tag bias added anyway.
    assert "arm" not in LIFTABLE_ARCHS and "arm64" in LIFTABLE_ARCHS
    try:
        lift_function([(0, "mov", "r0, #0", "")], arch=arm32)
        assert False, "Tier 3 must not lift a target whose register roles it lacks"
    except UnsupportedArch as e:
        assert "arm64" in str(e) and "Tier 1" in str(e)

    # An architecture with no decoder at all is still refused at the decoder. x64 has
    # one now (#448), so riscv64 stands for the targets that do not.
    img = InstrImage(text=b"\x13\x00\x00\x00" * 16, pcs=[0], first_code=0,
                     code_ranges={}, all_ranges=[],
                     arch=versions.Arch("riscv64", 8, True))
    try:
        disassemble_range(img, CodeRange(pc_offset=0, size=16, owner_ref=-1))
        assert False, "riscv64 has no decoder and must be refused"
    except UnsupportedArch as e:
        assert "riscv64" in str(e)

    # arm64 still decodes, and an image with no arch recorded stays permissive so nothing
    # that predates the field starts failing
    for arch in (versions.Arch("arm64", 8, True), None):
        img = InstrImage(text=b"\x1f\x20\x03\xd5" * 4, pcs=[0], first_code=0,
                         code_ranges={}, all_ranges=[], arch=arch)
        out = disassemble_range(img, CodeRange(pc_offset=0, size=16, owner_ref=-1))
        assert out and out[0][1] == "nop"


def test_a_compound_assignment_means_what_the_machine_computed():
    # `x = x * a - b` starts with the text `x * `, and `_assign` folded any assignment whose
    # right-hand side started that way. `x *= a - b` is `x * (a - b)`, a different value;
    # `x = x - a - b` folded to `x -= a - b`, which is `x - a + b`. Both were printed with
    # no sign that anything had been rearranged. Found by tools/irfuzz.py --cfg, which ran
    # `mul x6, x3, x14; sub x3, x6, x4` on a CPU and disagreed with `t0 *= x14 - (...)`.
    #
    # The fold is an identity exactly when the remainder binds tighter than the operator,
    # or is the same operator and associates, so the two legitimate cases below have to
    # keep folding, or the "fix" is just a rendering regression.
    from jadart.expr import lift_function, _folds_into

    def body(rows):
        return "\n".join(lift_function(
            [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)], arch="arm64"))

    wrong = body([("ldur", "x3, [x1, #7]"), ("mul", "x6, x3, x14"), ("sub", "x3, x6, x9"),
                  ("stur", "x3, [x1, #7]"), ("ret", "")])
    assert "*=" not in wrong, (
        f"`f = f * x14 - x9` folded to a compound form that reads as f * (x14 - x9)\n{wrong}")
    assert "x1.field_0x8 * x14 - x9" in wrong, wrong

    keeps = body([("ldur", "x3, [x1, #7]"), ("add", "x3, x3, x9"),
                  ("stur", "x3, [x1, #7]"), ("ret", "")])
    assert "+=" in keeps, f"a single-operand remainder must still fold\n{keeps}"
    tighter = body([("ldur", "x3, [x1, #7]"), ("mul", "x6, x9, x10"), ("sub", "x3, x3, x6"),
                    ("stur", "x3, [x1, #7]"), ("ret", "")])
    assert "-=" in tighter, f"`f = f - x9 * x10` is exactly `f -= x9 * x10`\n{tighter}"

    for sym, rest, ok in (("*", "a - b", False), ("-", "a - b", False), ("-", "a + b", False),
                          ("&", "a | b", False), ("-", "a * b", True), ("+", "a + b", True),
                          ("|", "a & b", True), ("-", "(a - b)", True), ("+", "a[i + 1]", True)):
        assert _folds_into(sym, rest) is ok, f"{sym}= {rest}"


def test_this_is_not_bound_where_no_function_owns_the_code():
    """`benchCheckSecret` is top-level (tests/fixtures/app/lib/constructs.dart:16). The clean
    build keeps its Function, whose static bit says x1 is no receiver; the obf build
    discards its Code, so the range has no owner at all, and since the receiver was
    decided by asking whether the owner was static, which a missing owner never is, it
    printed `this.sel_0x0(...)` (#259). Nothing in that range says it takes one."""
    if not _capstone_available():
        _skip("test_this_is_not_bound_where_no_function_owns_the_code (no capstone)")
    import jadart
    obf = [f["body"] for f in jadart.decompile(OBF, "isolate+0xa2618")]
    clean = [f["body"] for f in jadart.decompile(CLEAN, "benchCheckSecret")]
    # The same instructions, so the same body, whatever name the argument is given.
    assert obf == clean and len(obf) == 1, (obf, clean)
    # `==` is a string of the vm snapshot, so selector 0 has its name on both (#364).
    assert obf[0][-1].endswith('.==("FLUBENCH{str_literal_compare}");'), obf
    assert not any(re.search(r"\bthis\b", ln) for ln in obf[0]), obf
    # An instance method keeps its receiver, which is what the rule is for.
    body = jadart.decompile(CLEAN, "benchWithdraw")[0]["body"]
    assert any(ln.startswith("this.field_0x8 -= ") for ln in body), body


def test_operand_memoisation_is_transparent():
    """The operand parsers in expr.py are memoised, and the whole point is that nothing
    about what the tool prints changes. That is only true while they stay pure functions
    of their string argument, so it is checked against the uncached implementations over
    every operand string a real binary contains rather than trusted.

    The split cache also has a ceiling and empties itself on reaching it. A stale entry
    surviving a clear, or a rebuilt entry differing from the one discarded, would be
    invisible in ordinary use and wrong everywhere, so the sweep is long enough to trip
    the ceiling many times over."""
    if not _capstone_available():
        _skip("  SKIP test_operand_memoisation_is_transparent (no capstone)")
    from jadart.disasm import load_instructions, disassemble_range
    from jadart import expr

    image, _fr, _hdr = load_instructions(CLEAN)
    seen = 0
    for cr in image.all_ranges:
        for (_a, mn, op) in disassemble_range(image, cr):
            seen += 1
            assert expr._split_ops(op) == expr._split_ops_uncached(op)
            assert expr._mem(op) == expr._mem_uncached(op)
            for tok in expr._split_ops(op):
                assert expr.canon(tok) == expr._canon_uncached(tok)
                assert expr._imm(tok) == expr._imm_uncached(tok)
            assert expr._def_use(mn, op) == expr._def_use_uncached(mn, op)
    assert seen > 100000, f"only {seen} instructions checked"
    assert len(expr._SPLIT_CACHE) <= expr._SPLIT_CACHE_MAX, "the ceiling did not hold"


def test_a_field_of_an_object_this_body_allocated_is_named():
    # `_DataUri._computeUri` on the clean fixture allocates a _DataUri and initialises
    # the four `late final` fields _Uri declares to the uninitialised sentinel. Before
    # this, every one of them printed a byte offset off a `sub_0x...()` whose class
    # nothing said.
    _needs_capstone()
    body = "\n".join(jadart.decompile(CLEAN, "0x1597f4")[0]["body"])
    assert "new _DataUri@0150898()" in body, body
    for name in ("._text@0150898 = ", ".pathSegments = ", ".hashCode = ",
                 ".queryParametersAll = "):
        assert name in body, (name, body)
    # The slots whose own Field object was tree-shaken still print their offset, in the
    # same statement list: the attribution is not a licence to name what is not there.
    assert ".field_0x8 = " in body, body
    for off in ("0x24", "0x28", "0x2c", "0x30"):
        assert f".field_{off}" not in body, (off, body)


def test_a_cast_on_the_clean_fixture_names_what_the_source_reads():
    # `ContainerRenderObjectMixin.childAfter` is `final childParentData =
    # child.parentData! as ParentDataType; return childParentData.nextSibling;`, and in
    # RenderFlex's mixin application the type is FlexParentData, which every class that
    # implements also extends. `_Future._prependListeners` casts `_resultOrListeners` to
    # `_Future` and tests its `_state` (future_impl.dart). Both printed byte offsets.
    _needs_capstone()
    child_after = "\n".join(jadart.decompile(CLEAN, "0x15f68c")[0]["body"])
    assert "return t2.field_0x8.nextSibling;" in child_after, child_after
    prepend = "\n".join(jadart.decompile(CLEAN, "0x155530")[0]["body"])
    assert "._resultOrListeners@5048458._state@5048458 & 0x18" in prepend, prepend


def test_a_section_too_deep_to_structure_prints_its_rows():
    """A section no edge reaches that nests too deeply for `structure` was counted in a
    note, and the walk took that note for a section's over nothing and dropped it: 1,000
    ifs behind a monomorphic entry printed `br x16` and nothing else, and so did the same
    rows as a catch entry after a `ret` (#284). Each keeps its note, the monomorphic one
    where the snapshot says so, and its rows follow as `flat` prints a whole function
    too deep to structure, every one once and in address order. 50 deep is structured
    as before."""
    from jadart.cfg import TOO_DEEP, UNREACHED
    from jadart.expr import MONOMORPHIC_ENTRY

    def as_they_are(rows, base):
        return [f"0x{base + 4 * i:x}  {mn} {op}".rstrip()
                for i, (mn, op) in enumerate(rows)]
    mono = _MONO_ROWS[:6] + _nested_ifs(0x1018, 1000)
    catch = [("mov", "x0, #0"), ("ret", "")] + _nested_ifs(0x1008, 1000)
    body = _at_default_limit(lambda: _lift_rows(mono, 0x1000, mono=0x1008))
    assert body[:3] == ["br x16   // x16 holds THR.field_0x258",
                        "// " + MONOMORPHIC_ENTRY, "// " + TOO_DEEP], body[:4]
    assert body[3:] == as_they_are(mono[2:], 0x1008), body[3:6]
    body = _at_default_limit(lambda: _lift_rows(catch, 0x1000))
    assert body[:3] == ["return 0;", "// " + UNREACHED, "// " + TOO_DEEP], body[:4]
    assert body[3:] == as_they_are(catch[2:], 0x1008), body[3:6]
    body = _at_default_limit(lambda: _lift_rows(_MONO_ROWS[:6] + _nested_ifs(0x1018, 50),
                                                0x1000, mono=0x1008))
    assert "// " + MONOMORPHIC_ENTRY in body and "// " + TOO_DEEP not in body, body
    assert len(body) == 157 and body[-1] == "return x0;", body[-3:]


def test_tier3_graph_too_deep_raises_its_own_error_and_lift_prints_flat():
    """`tier3_graph` on a chain of 500 or more `cmp`/`b.eq` pairs ran out of Python's
    stack and the RecursionError escaped from whichever frame it hit, where
    `lift_function` on the same rows prints them flat (#405). It now raises TooDeep, a
    RecursionError, so a caller that caught one still does, and `lift_function` prints
    the flat rows as before. 200 pairs still make a graph, also after a TooDeep."""
    from jadart.cfg import TOO_DEEP
    from jadart.expr import TooDeep, lift_function, tier3_graph

    def chain(n):
        end = 8 * n
        rows = []
        for i in range(n):
            rows += [(8 * i, "cmp", f"x{i % 7}, #{i}", ""),
                     (8 * i + 4, "b.eq", f"#{end + 8}", "")]
        return rows + [(end, "mov", "x0, #1", ""), (end + 4, "ret", "", ""),
                       (end + 8, "mov", "x0, #2", ""), (end + 12, "ret", "", "")]
    assert issubclass(TooDeep, RecursionError)
    for n in (500, 1000, 4000):
        ann = chain(n)
        with pytest.raises(TooDeep, match=f"{len(ann)} rows"):
            _at_default_limit(lambda: tier3_graph(ann))
        body = [ln.strip() for ln in _at_default_limit(lambda: lift_function(ann))]
        assert body[0] == "// " + TOO_DEEP, body[:2]
        at = [int(ln.split()[0], 16) for ln in body[1:]]
        assert at == [a for a, *_ in ann], (n, at[:3], at[-3:])
    assert _at_default_limit(lambda: tier3_graph(chain(200))) is not None


def test_a_catch_entry_that_runs_on_into_the_body_says_what_it_does_there():
    """A catch entry that runs on into the body's own code reaches a block the body's
    names were worked out for. Read on from a goto, they say the handler's way in holds
    them too: `invokeCallback` on the clean fixture went on to `return t2;`, the
    callback's result, where the handler leaves null in x0 (#266). A block that leads
    nowhere is printed again under the section, from the section's own state; one that
    leads on stays a goto, which says its names were not checked for this way in. The
    body prints as it did with the section left out (#237 measured the meet that would
    drop it to bare registers there and set it aside)."""
    from jadart.cfg import UNREACHED
    rows = [("ldur", "x0, [x1, #7]"), ("b", "#0x10"), ("sub", "x15, x29, #0x20"),
            ("mov", "x0, x22"), ("ret", "")]
    body = _lift_rows(rows, receiver={"x1": "this"})
    assert body == ["return this.field_0x8;", "// " + UNREACHED, "L_0x8:",
                    "return NULL;"], body
    # the join leads on, through an `if`, so the section jumps to it
    rows[4:] = [("cbz", "x2, #0x18"), ("add", "x0, x0, #1"), ("ret", "")]
    body = _lift_rows(rows, receiver={"x1": "this"})
    assert body[0] == "L_0x10:" and body[-3:-1] == ["// " + UNREACHED, "L_0x8:"], body
    from jadart.expr import REJOIN
    assert body[-1] == "goto L_0x10;   // " + REJOIN, body


def test_a_catch_entry_past_a_trap_says_what_it_does_in_the_body():
    """`structure` places a section no edge leads into among the body's when a trap is
    all that comes before it, and it is no less a section than one after the body. Its
    goto into the body was printed bare: read on, a catch entry past a `brk` returned the
    body's `this.field_0x8 + 1` where its own `mov x3, #9` returns 10 (#283). A block
    that leads nowhere is printed again under it, from its own state; one that leads on
    stays a goto, with the REJOIN note. The body prints as it does with the section a
    trap that prints nothing, but for the label nothing names now."""
    from jadart.cfg import UNREACHED
    from jadart.expr import REJOIN
    note = "// " + UNREACHED
    rows = [("ldur", "x3, [x1, #7]"), ("cbnz", "x2, #0x1018"), ("brk", "#0"),
            ("sub", "x15, x29, #0x20"), ("mov", "x3, #9"), ("b", "#0x1018"),
            ("add", "x0, x3, #1"), ("ret", "")]
    body = _lift_rows(rows, 0x1000, receiver={"x1": "this"})
    assert body == ["if (x2 != 0) {", "return this.field_0x8 + 1;", "}", note,
                    "L_0x100c:", "return 9 + 1;"], body
    # the block leads on, so the section keeps its goto, and says so
    rows[7:] = [("cbz", "x4, #0x1024"), ("add", "x0, x0, #2"), ("ret", "")]
    body = _lift_rows(rows, 0x1000, receiver={"x1": "this"})
    assert body[-3:] == [note, "L_0x100c:", "goto L_0x1018;   // " + REJOIN], body
    alone = _lift_rows(rows[:3] + [("brk", "#0")] * 3 + rows[6:], 0x1000,
                       receiver={"x1": "this"})
    assert ([ln for ln in body[:-3] if not ln.startswith("L_")]
            == [ln for ln in alone if not ln.startswith("L_")]), (body, alone)


def test_tier3_leaves_out_what_strip_boilerplate_cuts_on_purpose():
    """strip_boilerplate takes out the branch to a stack check's slow path and the one
    into the slow path that boxes a Mint, so no edge of tier 3's graph reaches either.
    An edge does in the machine, so the note would list everything they can be but that:
    they stay out. A stack check's slow path laid out after a trap stays out as well,
    where the step past it placed it under a label of its own (#157, #423)."""
    from jadart.cfg import UNREACHED
    assert _lift_rows(_box_509("x1") + [("ret", "")]) == ["return x1;"]
    check = [("ldr", "x16, [x26, #0x48]"), ("cmp", "x15, x16"), ("b.ls", "#0x14"),
             ("mov", "x0, x22"), ("ret", ""), ("bl", "#0x500", _STACK_424),
             ("b", "#0xc")]
    assert _lift_rows(check) == ["return NULL;"]
    check[4] = ("brk", "#0")
    body = _lift_rows(check)
    assert body == [], body


def test_placing_the_sections_past_the_body_is_linear():
    """Each section no edge leads into that ends in a return or a throw had the walk
    scan every line printed so far for the temps it declares, and a crafted range of
    4,000 `ret` took 6.8 s where main took 0.02 s (#266). Right after `_reenter` drops
    to bare registers there is no temp to drop, so the scan runs only where the state
    spells one. Measured as CPU time against a range a quarter the size: four times the
    code may cost four times as much. A busy core slows CPU time too, so a ratio over the
    limit is measured again, up to eight rounds, and quadratic code is over it in each."""
    import time
    from jadart.expr import lift_function

    def took(n):
        ann = [(i * 4, "ret", "", "") for i in range(n)]
        start = time.process_time()
        lift_function(ann)
        return time.process_time() - start
    small = large = float("inf")
    for done in range(1, 9):
        small, large = min(small, took(1000)), min(large, took(4000))
        if done >= 3 and large < 8 * small:
            break
    assert large < 8 * small, (small, large)


def test_tier3_shows_the_fixture_forwarder_and_catch_entry():
    """The two cases #266 was found on, on the clean fixture: the `dyn:-` forwarder at
    0x104 printed only its miss handler, and `_dispatch` at 0x7ac3c lost the catch entry
    that reports "while routing a pointer event"."""
    _needs_capstone()
    if not os.path.exists(CLEAN):
        _skip("  SKIP test_tier3_shows_the_fixture_forwarder_and_catch_entry "
              "(no fixture)")
    body = jadart.decompile(CLEAN, "0x7ac3c")[0]["body"]
    at = [i for i, ln in enumerate(body) if ln.startswith("// catch entry of try 0; ")]
    assert len(at) == 1, body
    catch = body[at[0] + 1:]
    assert any("while routing a pointer event" in ln for ln in catch), body
    assert any(ln.startswith("FlutterError.reportError(") for ln in catch), body
    assert not any(re.search(r"\b(this|a\d)\b", ln.split("//")[0]) for ln in catch), catch
    body = jadart.decompile(CLEAN, "0x12aa10")[0]["body"]
    assert body[2] == "return t1.field_0x20(t0);" and body[-1] == "return NULL;", body
    body = jadart.decompile(CLEAN, "0x104")[0]["body"]
    miss = "return SwitchableCallMiss(...);"        # its tail call (#365, #588)
    # the check is a guard over its miss handler, and the body follows it (#278)
    assert body[0] == miss and body[4:6] == [miss, "}"], body
    # the call it forwards to: `-`, a name the vm snapshot holds (#364)
    assert body[-1] == "return Matrix4#-(t2, t3);", body
    from jadart.expr import MONOMORPHIC_ENTRY
    assert body[1] == "// " + MONOMORPHIC_ENTRY, body


def test_a_trap_mnemonic_is_not_printed_raw():
    # TRAPS are brk, hlt, udf, bkpt and trap: each ends a block and the machine runs past
    # none, so tier 3 prints no text for one. The suppression named only brk and hlt, so
    # udf, bkpt and trap fell through to the raw-instruction path and printed verbatim. An
    # all-zero word read as code decodes to `udf #0`, so this reaches the lifter from data
    # a crafted file presents as a function (#179).
    for trap in ("brk", "hlt", "udf", "bkpt", "trap"):
        body = _lift_asm([("mov", "x0, #1"), (trap, "#0")])
        assert trap not in body, f"{trap} printed raw: {body!r}"


def test_a_function_nested_too_deeply_prints_its_rows():
    """`structure` and the renderers recurse once per level of nesting, and a range of
    500 conditionals nested in each other ran out of Python's stack: RecursionError,
    which `export`, `decompile` and `lift` let out as exit 3, a bug in jadart, on a
    crafted binary (#81). Such a function prints its rows at their addresses instead,
    under a note saying why, at tiers 2 and 3; a shallower one is structured as before."""
    from jadart.cfg import TOO_DEEP, render_function
    from jadart.expr import lift_function

    def chain(k):                     # cbz x0, R_i; mov ...; ret; R_0: ret; R_1: ret; ...
        rows = []
        for i in range(k):
            rows += [(8 * i, "cbz", f"x0, #{0x100000 + 4 * i:#x}", ""),
                     (8 * i + 4, "mov", "x1, #1", "")]
        rows.append((8 * k, "ret", "", ""))
        return rows + [(0x100000 + 4 * i, "ret", "", "") for i in range(k)]
    for lines in (render_function(chain(2000), show=None), lift_function(chain(2000))):
        assert lines[0].strip() == f"// {TOO_DEEP}" and len(lines) == 1 + 6001, lines[:3]
        assert lines[1].strip() == "0x0  cbz x0, #0x100000", lines[1]
    cut = chain(2000)[:4000]                # the first 2,000 rows, cut short of 0x7d00
    for lines in (render_function(cut, cut_end=0x7d00, show=None),
                  lift_function(cut, cut_end=0x7d00)):
        assert lines[-1].strip() == "goto 0x3e80;  // TRUNCATED: past the instruction cut"
    shallow = render_function(chain(50), show=None)
    assert shallow[0].strip() == "if (x0 != 0) {", shallow[:2]
    assert lift_function(chain(50))[0].strip() == "if (x0 != 0) {"


def test_an_access_of_sixteen_bytes_says_so_and_not_eight():
    """A 16-byte access is spelled `.field16_0x8`, and the bytes it covers are matched
    under every spelling of them (#209).

    Sixteen bytes had no spelling at all, so `ldr q0` printed the eight-byte read of its
    low half and `str q0` an eight-byte write: a 16-byte copy came out character for
    character identical to an 8-byte one and named half the bytes it moved. 195 printed
    assignments on each fixture move sixteen bytes. The width goes in the spelling
    because this output has no types to put it in.
    """
    from jadart.expr import lift_function

    def lift(rows):
        return [ln.strip() for ln in lift_function(
            [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)])]

    # A 16-byte copy and an 8-byte copy are the same four instructions apart from the
    # register file, and used to print the same two lines.
    # (Its `var t0;` first is the d0 the `ret` hands back, the low half of a q0 nobody
    # knows the double in, #591.)
    assert "x2.field16_0x21 = x1.field16_0x11;" in lift(
        [("ldr", "q0, [x1, #0x10]"), ("str", "q0, [x2, #0x20]"), ("ret", "")])
    assert lift([("ldr", "d0, [x1, #0x10]"), ("str", "d0, [x2, #0x20]"), ("ret", "")]
                )[0] == "x2.field_0x21 = x1.field_0x11;"
    # A declined 16-byte reload off the frame names the read, now that there is a text
    # for it; it kept the load's own register before, which the body never assigns.
    frame = [("stp", "x29, x30, [x15, #-0x10]!"), ("mov", "x29, x15"),
             ("sub", "x15, x15, #0x20"), ("bl", "#0x100"),
             ("ldur", "q1, [x29, #-0x18]"), ("stur", "q1, [x2, #15]"), ("ret", "")]
    got = lift(frame)
    # The base is the name the call declares for x2, which it clobbers like any other
    # volatile register (#216).
    assert ["var t2 = (FP - 24).field16_0x0;", "x2_unknown.field16_0x10 = t2;"] == [
        ln for ln in got if "field16" in ln], got
    # A narrower access through that file still declines rather than claim a width: an
    # `s` read is four bytes and a masked double is not what the machine loaded.
    narrow = frame[:4] + [("ldur", "s1, [x29, #-0x18]"), ("stur", "s1, [x2, #15]"),
                          ("ret", "")]
    assert any(ln.endswith("= d1;") for ln in lift(narrow)), lift(narrow)

    # The bytes one write covers have more than one spelling now, and no two of them
    # contain each other, so a live value that reads any of them is pinned first. Without
    # that every one of these three reads memory the write had already changed.
    over = lift([("ldr", "x3, [x1, #0x10]"), ("str", "q0, [x1, #0x10]"),
                 ("stur", "x3, [x2, #7]"), ("ret", "")])
    assert over[:3] == ["var t0 = x1.field_0x11;", "x1.field16_0x11 = q0;",
                        "x2.field_0x8 = t0;"], over
    for store in (("str", "x3, [x1, #0x10]"), ("str", "x3, [x1, #0x18]")):
        inside = lift([("ldr", "q0, [x1, #0x10]"), store,
                       ("str", "q0, [x2, #0x20]"), ("ret", "")])
        # less the d0 the `ret` hands back, a value nobody knows (#591)
        assert re.fullmatch(r"var t\d+;", inside[0]) and inside[-1] == "return t1;"
        inside = inside[1:]
        assert inside[0] == "var t0 = x1.field16_0x11;", (store, inside)
        assert inside[2] == "x2.field16_0x21 = t0;", (store, inside)
    # The note that reads a stored literal as a Smi is about one word, so a write wider
    # than a field does not get one.
    from jadart.expr import V, P_ATOM, _smi_note
    assert _smi_note(V("x2.field_0x8", P_ATOM), V("4", P_ATOM)) != ""
    assert _smi_note(V("x2.field16_0x8", P_ATOM), V("4", P_ATOM)) == ""


@_gotos_kept
def test_a_copy_of_thr_is_the_thread_only_while_every_way_in_holds_it():
    """The role is the value the walk holds, so it ends where that value does (#273). A
    write or a call that clobbers the copy ends it, a join keeps it only where every way
    in holds the thread, and a section no edge leads into hands the body nothing. The
    guards print the same on main; the assertions that the role is KEPT do not."""
    from jadart.cfg import UNREACHED
    lift = _lift_rows
    # Overwritten: 0x213b2c on the clean fixture. x3 is the thread for one read, then the
    # object it loads, and the read through that is a tagged field again.
    got = lift([("mov", "x3, x26"), ("ldr", "x4, [x3, #0x688]"),
                ("ldr", "x3, [x4, #0x20]"), ("ldr", "x4, [x3, #0x430]"),
                ("stur", "x4, [x19, #7]"), ("ret", "")])
    assert got[0] == "x19.field_0x8 = THR.field_0x688.field_0x21.field_0x431;", got
    # Clobbered: x1 is volatile, so after the call it holds what the call handed back
    # there, its second value (#502), and not the thread.
    got = lift([("mov", "x1, x26"), ("bl", "#0x100"), ("ldr", "x9, [x1, #0x7d0]"),
                ("stur", "x9, [x19, #7]"), ("ret", "")])
    store = next(ln for ln in got if ln.startswith("x19.field_0x8 = "))
    assert re.fullmatch(r"x19\.field_0x8 = t\d+\.\$2\.field_0x7d1;", store), got

    # A join keeps it where both arms copy the thread, and not where one copies x1.
    def join(other):
        return lift([("cbz", "x3, #0xc"), ("mov", "x25, x26"), ("b", "#0x10"),
                     ("mov", other), ("ldr", "x9, [x25, #0x7d0]"),
                     ("stur", "x9, [x19, #7]"), ("ret", "")])
    assert join("x25, x26")[0] == "x19.field_0x8 = THR.field_0x7d0;", join("x25, x26")
    assert join("x25, x1") == [
        "var t0;", "if (x3 != 0) {", "t0 = THR;", "} else {", "t0 = x1;", "}",
        "x19.field_0x8 = t0.field_0x7d1;", "return x0;"], join("x25, x1")

    # A section no edge leads into copies the thread and falls into the join: the body
    # does not take the copy from it, and the block printed again under the section,
    # from the section's own state, does (#266).
    got = lift([("cbz", "x3, #0x10"), ("mov", "x25, x1"), ("b", "#0x10"),
                ("mov", "x25, x26"), ("ldr", "x9, [x25, #0x7d0]"),
                ("stur", "x9, [x19, #7]"), ("ret", "")])
    at = got.index("// " + UNREACHED)
    assert got[:at] == ["var t0 = x25;", "if (x3 != 0) {", "t0 = x1;", "}",
                        "x19.field_0x8 = t0.field_0x7d1;", "return x0;"], got
    assert got[at + 1:] == ["L_0xc:", "x19.field_0x8 = THR.field_0x7d0;",
                            "return x0;"], got
    # ...and the section after a trap, falling into a join a goto also reaches, hands it
    # nothing (#237's arrival guard): the copy at 0x8 never reaches the read at 0xc.
    # `subs` keeps the loop's last two tests apart, and the way out to 0xc a goto (#592).
    got = lift([("cbz", "x1, #0x18"), ("brk", "#0"), ("mov", "x25, x26"),
                ("ldr", "x9, [x25, #0x7d0]"), ("stur", "x9, [x19, #7]"), ("ret", ""),
                ("mul", "x5, x6, x12"), ("cbz", "x8, #0xc"), ("cbz", "x9, #0x2c"),
                ("subs", "x7, x7, #1"), ("cbnz", "x7, #0x18"), ("add", "x4, x4, #2"),
                ("ret", "")])
    assert "x19.field_0x8 = x25.field_0x7d1;" in got, got
    assert not [ln for ln in got if "THR" in ln], got


def test_remove_view_insets_on_the_clean_fixture_prints_every_argument():
    """#358 as reported, through the library API: each `copyWith` in
    `removeViewInsets` on the clean fixture passes x1, or x1 and x2, beside what it
    pushes, and names what it pushes."""
    _needs_capstone()
    lists = [m for fn in jadart.decompile(CLEAN, "removeViewInsets")
             for ln in fn["body"] for m in re.findall(r"copyWith\(([^()]*)\)", ln)]
    assert len(lists) == 3, lists
    for got in lists[:2]:
        args = got.split(", ")
        assert len(args) == 5 and args[2:] == ["left: NULL", "top: NULL",
                                               "right: NULL"], lists
    last = lists[2].split(", ")
    assert len(last) == 3 and last[1].startswith("viewPadding: ") and (
        last[2].startswith("viewInsets: ")), lists


def test_returns_in_d0_ignores_a_ret_only_a_traps_fall_through_reaches():
    # #178. returns_in_d0 asks whether a function hands back d0 at every `ret`. A `ret`
    # that only the false fall-through past a trap reaches is dead (a CPU never resumes
    # after a brk), so it must not count. Here the live ret returns d0; a dead ret after a
    # brk, whose last write to a return register is a call, is classed x0. With the trap
    # honoured only the live d0 ret is reachable, so the function returns d0.
    from jadart.expr import (returns_in_d0, strip_boilerplate, build_cfg,
                             use_target, ARM64, _return_registers, TRAPS)

    rows = [("fmov", "d0, #1.0", ""),   # d0 written on the live path, never x0
            ("cbz",  "x1, #0x14", ""),  # x1 == 0 -> the live ret at 0x14
            ("bl",   "#0x100", ""),     # otherwise a call, the last write to x0
            ("brk",  "#0", ""),         # a trap: no fall-through on a CPU
            ("ret",  "", ""),           # dead ret, in only on the trap's false edge
            ("ret",  "", "")]           # the live ret
    ann = [(i * 4, mn, op, n) for i, (mn, op, n) in enumerate(rows)]
    assert returns_in_d0(ann) is True

    # The dead ret is what the trap's false edge adds: counting it (traps=()) sees x0 too,
    # so returns_in_d0 said False on main. Honouring the trap drops it.
    with use_target(ARM64):
        b_off, e_off = build_cfg(strip_boilerplate(ann), traps=())
        b_on, e_on = build_cfg(strip_boilerplate(ann), traps=TRAPS)
        off = set(_return_registers(b_off, e_off).values())
        on = set(_return_registers(b_on, e_on).values())
    assert off == {"d0", "x0"}          # the dead ret counted, as main did
    assert on == {"d0"}                 # only the live ret, the trap honoured


def test_a_return_is_not_proven_d0_by_a_block_the_cpu_cannot_reach():
    # #182. _return_facts proves a d0 return from a write that reaches a `ret`, but it ran
    # that proof over every block, forward-unreachable ones included, where at_ret is
    # reachable-only. A block a CPU never enters can `fmov d0; ret`, which proved d0 for a
    # live `ret` that actually hands back x0. The proof now uses reachable blocks only.
    from jadart.expr import (returns_in_d0, strip_boilerplate, build_cfg,
                             use_target, ARM64, _return_registers, TRAPS)

    def regs(rows):
        ann = [(i * 4, mn, op, n) for i, (mn, op, n) in enumerate(rows)]
        with use_target(ARM64):
            blocks, entry = build_cfg(strip_boilerplate(ann), traps=TRAPS)
            return returns_in_d0(ann), _return_registers(blocks, entry)

    # The live `ret` returns x0; a block that only `fmov d0; ret`s has no in-edge at all.
    d0_only, mapping = regs([("mov",  "x0, x2", ""),   # 0x0 entry: returns x0
                             ("ret",  "", ""),          # 0x4 the live ret
                             ("fmov", "d0, #1.0", ""),  # 0x8 unreachable, no in-edge
                             ("ret",  "", "")])         # 0xc
    assert d0_only is False      # main proved d0 off the dead block and said True
    assert mapping == {}         # #184: dead d0 is not the fn's own; defers, renders x0

    # The same leak as it arises after #64/#178: the unreachable block sits past a `brk`,
    # so only the trap's removed false edge ever reached it.
    d0_only, mapping = regs([("cbz",  "x1, #0x1c", ""),  # 0x00 live: x1==0 -> 0x1c
                             ("brk",  "#0", ""),          # 0x04 trap, no fall-through
                             ("bl",   "#0x100", ""),      # 0x08 (dead past the brk)
                             ("ret",  "", ""),            # 0x0c
                             ("fmov", "d0, #1.0", ""),    # 0x10 unreachable
                             ("ret",  "", ""),            # 0x14
                             ("nop",  "", ""),            # 0x18
                             ("mov",  "x0, x2", ""),      # 0x1c live: returns x0
                             ("ret",  "", "")])           # 0x20
    assert d0_only is False
    assert mapping == {}         # #184: same; defers to _argument_returns, renders x0


def test_a_block_holding_a_nested_one_is_not_empty():
    """`_drop_dead_phis` keeps a dead phi WHOLE rather than leave a block holding nothing
    else. The lines it counts are a block's DIRECT ones, so a parent whose body is one
    dead declaration plus an `if` looked bare and the dead phi survived (#198).

    Invisible while a live declaration sat beside the dead one, which is why it went
    unnoticed until hoisting moved the live one away: 16 dead lines came back in 5
    functions, 4 of them naming a bare machine register. Both shapes are checked, since
    the one that held before is what made the other one hard to see.

    `_drop_unread_slots` has the same guard for the same reason and does NOT need the same
    change: its `elif` appends a block-opening line to the parent's body, so such a parent
    already fails the all-dropped test. That shape is load-bearing, and tidying it into
    this function's form would reintroduce the bug there."""
    from jadart.expr import _drop_dead_phis

    # The parent holds the dead declaration and an `if`, and the arm holds the dead
    # assignment and a statement, so neither would be left with nothing: it all goes.
    dead_alone = ["  var t13;", "  if (c) {", "    t13 = 1;", "    f(x);", "  }"]
    out = _drop_dead_phis(dead_alone, {"t13"})
    assert out == ["  if (c) {", "    f(x);", "  }"], out

    # The same body with a live declaration beside it: unchanged by this fix, which is
    # why the parent case went unnoticed until hoisting moved the live one away.
    beside_live = ["  var t14;", "  var t13;", "  if (c) {", "    t13 = 1;",
                   "    f(x);", "  }", "  g(t14);"]
    out = _drop_dead_phis(beside_live, {"t13", "t14"})
    assert "  var t13;" not in out and "  var t14;" in out, out

    # And the guard still fires where it must: an arm whose ONLY line is the dead phi
    # stays where another arm of its `if` lives, because the arm is the walk's to render.
    # Where every arm would empty, the whole `if` goes instead (#570).
    arm_would_empty = ["  var t13;", "  if (c) {", "    t13 = 1;", "  } else {",
                       "    f(x);", "  }"]
    assert _drop_dead_phis(arm_would_empty, {"t13"}) == arm_would_empty


def test_entry_args_reads_past_a_gap_and_declines_with_the_count():
    """`entry_arity` counts the LEADING run of argument registers read on entry, because a
    call site prints a list and a list cannot skip a slot. A name can: a register read
    before any write holds what the caller left in it whether or not the one before it
    was read. `classify(int score)` never touches `this`, so its count is 0 and x2 is
    still its argument. Every reason the count has to decline holds for the names."""
    from jadart.expr import entry_arity, entry_args
    ann = _rows([("ldur", "x0, [x2, #7]"), ("ldur", "x3, [x3, #7]"),
                 ("add", "x0, x0, x3"), ("ret", "")])
    assert entry_arity(ann) == 0 and entry_args(ann) == ("x2", "x3")
    ann = _rows([("ldur", "x0, [x1, #7]"), ("ldur", "x2, [x2, #7]"),
                 ("add", "x0, x0, x2"), ("ret", "")])
    assert entry_arity(ann) == 2 and entry_args(ann) == ("x1", "x2")
    ann = _rows([("ldur", "x0, [x1, #7]"), ("ldur", "x4, [x4, #7]"),   # ARGS_DESC_REG
                 ("add", "x0, x0, x4"), ("ret", "")])
    assert entry_arity(ann) is None and entry_args(ann) == ()
    if not _capstone_available():
        _skip("test_entry_args_reads_past_a_gap_and_declines_with_the_count"
              " (no capstone)")
    # On the fixture: an instance method that reads x2 and never `this` is named a1 all
    # the same, and its signature lists it. 101 such methods on this build.
    from jadart.disasm import load_instructions
    from jadart.expr import make_arity_resolver
    from jadart.program import EntryNames, static_function_refs
    image, fr, hdr = load_instructions(CLEAN)
    arity = make_arity_resolver(image)
    entry = EntryNames(image, fr, hdr.epoch, arity)
    statics = static_function_refs(fr)
    owners = {ref for ref, _n, _o, _k in fr.functions} - statics
    gap = [cr for cr in image.all_ranges
           if cr.owner_ref in owners and arity(cr.pc_offset) == 0
           and arity.args(cr.pc_offset) == ("x2",)]
    assert len(gap) >= 100, len(gap)
    for cr in gap:
        assert entry.names(cr) == {"x1": "this", "x2": "a1"}, (cr, entry.names(cr))
        assert entry.params(cr) == "a1"


def test_discarded_code_on_an_obfuscated_build_is_still_a_functions():
    """`--obfuscate` drops the Function and keeps its Code with no owner. Only a Dart
    function's Code is discarded (precompiler.cc, DiscardCodeObjects), so those ranges
    are named too, and they are exactly the table entries below first_entry_with_code."""
    if not _capstone_available():
        _skip("test_discarded_code_on_an_obfuscated_build_is_still_a_functions"
              " (no capstone)")
    from jadart.disasm import load_instructions
    from jadart.expr import make_arity_resolver
    from jadart.program import EntryNames
    image, fr, hdr = load_instructions(OBF)
    entry = EntryNames(image, fr, hdr.epoch, make_arity_resolver(image))
    below = set(image.pcs[:image.first_code])
    named = 0
    for cr in image.all_ranges:
        if cr.owner_ref != -1:
            continue
        assert cr.pc_offset in below, cr
        names = entry.names(cr)
        # No Function owns these, so nothing says x1 is a receiver: it is `a0` where the
        # body reads it, never `this` (#259).
        assert set(names.values()) <= {"a0", "a1", "a2", "a3", "a4", "a5"}, names
        named += bool(names)
    assert named >= 1500, named


def test_dominance_by_numbers_answers_what_the_walk_up_idom_did():
    """A guard test (#282). Whether one block dominates another was a walk up `idom`
    from the lower, and is now a check of two numbers (cfg.dom_numbers). This holds the
    numbers to the walk: on each graph of _graphs_282, `_dominates` agrees with
    `_dominators` on every ordered pair of blocks, a block in no tree and an address
    that is no block among them; and with the lifter's numbering turned off, which is
    the walk as main had it, the loop bodies, trips, regions, join kills, structure and
    lifted lines are the same. A numbering that is no forest is refused. `structure`
    keeps no walk: the forest it numbers is always one, so its numbering stays on."""
    from jadart import cfg, expr
    from jadart.cfg import build_cfg, entry_reach, structure
    from jadart.expr import Lifter, lift_function, tier3_graph

    assert cfg.dom_numbers({1: 2, 2: 1}) is None                  # a cycle, no root
    assert cfg.dom_numbers({1: 1, 2: 3}) is None                  # an idom off the map
    pre, end, _kids = cfg.dom_numbers({1: 1, 2: 1, 3: 3, 4: 3})   # two trees
    assert pre[1] <= pre[2] < end[1] and not pre[1] <= pre[3] < end[1]

    def built(name, rows, base, mono, tier3, numbered):
        ann = [(base + i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)]
        saved = expr.dom_numbers
        if not numbered:
            expr.dom_numbers = lambda idom: None
        try:
            if tier3:
                g = tier3_graph(ann, mono=mono)
                blocks, entry, roots = g.blocks, g.entry, g.roots
            else:
                blocks, entry = build_cfg(ann, traps=())
                roots = ()
            lf = Lifter(blocks, entry=entry)
            lf.roots, lf.placed = roots, frozenset(entry_reach(blocks, entry))
            lf._dom_tree()
            got = {"stmts": structure(blocks, entry, orphans=True, entries=roots),
                   "lines": lift_function(ann, mono=mono) if tier3 else None}
            for h in sorted(blocks):
                got[h] = (lf._back_loop(h), lf._trip_nodes(h), lf._region_written(h),
                          lf._join_kill(h), lf._join_kill(h, entry=True))
            asked = sorted(blocks) + [None, max(blocks) + 4096]
            got["pairs"] = {(a, b): lf._dominates(a, b) for a in asked for b in asked}
            return lf, got
        finally:
            expr.dom_numbers = saved

    for name, rows, base, mono, tier3 in _graphs_282():
        lf, got = built(name, rows, base, mono, tier3, True)
        walk, want = built(name, rows, base, mono, tier3, False)
        assert lf._dnum is not None and lf._rnum is not None, name
        assert walk._dnum is None and walk._rnum is None, name
        for (a, b), yes in got["pairs"].items():
            assert yes == (a in lf._dominators(b)), (name, a, b, yes)
        assert got == want, name
        if name == "second root":
            assert lf.roots and any(b not in lf._idom for b in lf.blocks), lf._idom
        if name == "trap":
            assert lf._ridom != lf._idom, (lf._ridom, lf._idom)


def test_an_ldp_into_its_own_base_reads_both_words_off_the_base_before_it():
    """`ldp x8, x0, [x8, #8]` reads both words at the address x8 held before it ran: the
    ARM ARM computes the address before either register is written. Tier 3 wrote x8 and
    then read the second word off the value just loaded, `x8.field_0x9.field_0x11`, and
    the w and ldpsw forms did the same (#293). The two shapes the ARM ARM leaves
    CONSTRAINED UNPREDICTABLE print as they are: a writeback into a loaded register at a
    zero immediate read as a plain load, and an ldp into one register twice kept the
    second word. capstone decodes neither, so they reach the lifter only as rows."""
    from jadart.expr import lift_function

    def lift(rows):
        return [ln.strip() for ln in lift_function(
            [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)])]
    tail = [("add", "x0, x0, x8"), ("ret", "")]
    assert lift([("ldp", "x8, x0, [x8, #8]")] + tail) == [
        "return x8.field_0x11 + x8.field_0x9;"]
    # The same second word the rows print with another first register.
    assert lift([("ldp", "x1, x0, [x8, #8]"), ("add", "x0, x0, x1"), ("ret", "")]) == [
        "return x8.field_0x11 + x8.field_0x9;"]
    assert lift([("ldp", "w8, w0, [x8, #8]")] + tail) == [
        "return x8.field_0xd + x8.field_0x9;"]
    assert lift([("ldpsw", "x8, x0, [x8, #-8]")] + tail) == [
        "return ((x8 - 4).field_0x1 << 32 >> 32) + ((x8 - 8).field_0x1 << 32 >> 32);"]
    for mn, op in (("ldp", "x8, x0, [x8, #0]!"), ("ldp", "x0, x8, [x8], #0"),
                   ("ldr", "x8, [x8, #0]!"), ("ldp", "x0, x0, [x8, #8]"),
                   ("ldpsw", "x0, x0, [x8]")):
        assert lift([(mn, op)] + tail) == [f"{mn} {op}", "return x0 + x8;"], (mn, op)
    assert lift([("ldp", "d0, d0, [x1]"), ("ret", "")]) == ["ldp d0, d0, [x1]",
                                                           "return d0;"]


def _shapes_346(name, n):
    """Bodies for the rows read before the analysis, `n` of each: `far`, a class id
    read 60 rows after its base was loaded; `reads`, every class id off one base
    loaded once at the top; `ladder`, a read under a run of branches that all meet
    above it; `moved`, a read off a copy of an address a loop adds to; `calls`, a read
    off a register a call forgot, and one off a register it kept; `made`, a read off
    a shift's result; `thread`, off a field of the thread once more is stored back;
    `stepped`, off the base a load and a store moved as they went."""
    rows = [("ldur", "x1, [x0, #7]")] if name == "reads" else []
    for i in range(n):
        at = len(rows) * 4
        if name == "far":
            rows += [("ldur", "x1, [x0, #7]")] + [("add", "x9, x9, #1")] * 60
            rows += [("ldur", "x2, [x1, #-1]"), ("stur", "x2, [x0, #0xf]")]
        elif name == "reads":
            rows += [("ldur", "x2, [x1, #-1]"), ("ubfx", "x2, x2, #0xc, #0x14"),
                     ("stur", "x2, [x0, #0xf]")]
        elif name == "ladder":
            rows += [("ldur", "x1, [x0, #7]")]
            for k in range(6):
                rows += [("cbz", f"x{3 + k}, #{at + 12 + 8 * k:#x}"),
                         ("add", "x9, x9, #1")]
            rows += [("ldur", "x2, [x1, #-1]"), ("stur", "x2, [x0, #0xf]")]
        elif name == "moved":
            rows += [("mov", "x6, x1"), ("ldur", "x2, [x6, #-1]"),
                     ("stur", "x2, [x0, #0xf]"), ("add", "x1, x1, #0x10"),
                     ("cmp", "x1, x3"), ("b.lo", f"#{at:#x}")]
        elif name == "calls":
            rows += [("add", "x1, x1, #8"), ("add", "x20, x20, #8"),
                     ("bl", "#0x90000"), ("ldur", "x2, [x1, #-1]"),
                     ("ldur", "x3, [x20, #-1]"), ("stur", "x2, [x0, #0xf]"),
                     ("stur", "x3, [x0, #0x17]")]
        elif name == "made":
            rows += [("lsl", "x1, x3, #1"), ("ldur", "x2, [x1, #-1]"),
                     ("stur", "x2, [x0, #0xf]")]
        elif name == "thread":
            rows += [("ldr", "x1, [x26, #0x48]"), ("add", "x5, x1, #0x20"),
                     ("str", "x5, [x26, #0x48]"), ("ldur", "x2, [x1, #-1]"),
                     ("stur", "x2, [x0, #0xf]")]
        elif name == "stepped":
            rows += [("ldur", "x1, [x0, #7]"), ("ldr", "x3, [x1], #8"),
                     ("ldur", "x2, [x1, #-1]"), ("stur", "x2, [x0, #0xf]"),
                     ("ldur", "x4, [x0, #7]"), ("str", "x3, [x4, #8]!"),
                     ("ldur", "x2, [x4, #-1]"), ("stur", "x2, [x0, #0x17]")]
    return [(k * 4, mn, op, "") for k, (mn, op) in enumerate(rows + [("ret", "")])]


def test_the_rows_before_a_read_never_say_plain_where_the_address_facts_do_not():
    """`Lifter._row_plain` answers for `_addr_facts` without making it, so it may say
    a row reads a plain value only where the analysis has no computed address there.
    Asked of every row of every body here, ordinary ones and ones made to mislead it,
    against the analysis made in full: no row both. A guard: main has no such
    shortcut (#346)."""
    from jadart import expr
    real = expr.Lifter._lift_block
    plain, computed, both = [0], [0], []

    def checked(self, *args, **kw):
        box = self._elem_box
        if "checked_346" not in box:
            box["checked_346"] = True
            rows = [t[0] for blk in self.blocks.values() for t in blk.insns]
            said = {r for r in rows if self._row_plain(r)}
            held = expr._addr_facts(self.blocks, self._preds,
                                    (self.entry, *self.roots), self.raw)[0]
            plain[0] += len(said)
            computed[0] += len(held)
            both.extend(sorted(said & held))
        return real(self, *args, **kw)

    expr.Lifter._lift_block = checked
    try:
        for i in range(10):
            expr.lift_function(_ordinary_346(i))
        for name in ("far", "reads", "ladder", "moved", "calls", "made", "thread",
                     "stepped"):
            for n in (1, 2, 5, 12):
                expr.lift_function(_shapes_346(name, n))
    finally:
        expr.Lifter._lift_block = real
    assert not both, both
    assert plain[0] > 200 and computed[0] > 20, (plain[0], computed[0])


def test_the_rows_read_before_the_address_facts_are_made_stay_bounded():
    """What `Lifter._row_plain` reads for one row is capped, `_PLAIN_ROWS`, and past
    the cap the analysis is made once and asked from then on, so the shortcut adds at
    most a constant per row however the body is shaped: every read 60 rows from its
    base's load, every read off one base at the top of the body, which read back to
    the top each time would be quadratic, and reads under a run of joins. Counted, not
    timed, at 40 and at 160 of each. A guard: main has no such shortcut (#346)."""
    from jadart import expr
    plain, row, forgets = expr.Lifter._row_plain, expr._af_row, expr._call_forgets
    inside, asks, read = [False], [0], [0]

    def counted_plain(self, a):
        asks[0] += 1
        inside[0] = True
        try:
            return plain(self, a)
        finally:
            inside[0] = False

    def counted_row(*args):
        read[0] += inside[0]
        return row(*args)

    def counted_forgets(*args):
        read[0] += inside[0]
        return forgets(*args)

    def per_instruction(name, n):
        rows = _shapes_346(name, n)
        asks[0] = read[0] = 0
        expr.lift_function(rows)
        assert asks[0] and read[0] <= asks[0] * (expr.Lifter._PLAIN_ROWS + 1), (
            name, n, asks[0], read[0])
        return read[0] / len(rows)

    expr.Lifter._row_plain, expr._af_row = counted_plain, counted_row
    expr._call_forgets = counted_forgets
    try:
        for name in ("far", "reads", "ladder", "moved", "calls"):
            small, large = per_instruction(name, 40), per_instruction(name, 160)
            assert large <= small * 1.25 + 1, (name, small, large)
    finally:
        expr.Lifter._row_plain, expr._af_row = plain, row
        expr._call_forgets = forgets


def test_a_body_that_keeps_reading_computed_addresses_costs_the_same_per_row():
    """A read at a computed address is kept by its text, for a store to find it live
    (#341), and the pattern of them was compiled again each time one was added. A body
    that makes such a read every few rows compiled a pattern of all it had made so far
    for each one: near the 4,000 rows the CLI takes, the `moved`, `calls` and `thread`
    shapes lifted in 1.76, 1.32 and 2.38 s. They are looked for as text (`_spelled`),
    and take 0.14, 0.13 and 0.08 s. Counted, not timed: the Python calls made to lift
    each shape, per row, at about 1,000 rows and at about 4,000. On main the larger
    takes 36, 22 and 57 times the calls per row of the smaller (#346)."""
    from jadart import expr
    calls = [0]

    def count(frame, event, arg):
        if event == "call":
            calls[0] += 1

    def per_row(name, n):
        rows = _shapes_346(name, n)
        expr.lift_function(rows)                # the memos, filled
        calls[0] = 0
        was = sys.getprofile()
        sys.setprofile(count)
        try:
            expr.lift_function(rows)
        finally:
            sys.setprofile(was)
        return calls[0] / len(rows)

    for name, small, large in (("moved", 160, 660), ("calls", 140, 570),
                               ("thread", 200, 799)):
        few, many = per_row(name, small), per_row(name, large)
        assert many <= few * 1.25 + 1, (name, few, many)


def test_a_catch_entry_does_not_start_with_the_marks_of_the_section_before_it():
    """A section no edge leads into starts from bare registers, and the marks a loop
    left on the state before it are about values that state held. They were kept: a
    catch entry after a loop that loads x1 printed `foo(...)` for the exception and the
    stack trace, unless a block that throws stood between the two and its call cleared
    the mark on the way. That block now prints where its branch is, so the entry gives
    the marks up itself (#424)."""
    rows = [("mov", "x6, #0"), ("ldur", "x1, [x4, #7]"), ("cmp", "x6, x5"),
            ("b.hs", "#0x1024"), ("add", "x6, x6, x1"), ("cmp", "x6, x3"),
            ("b.lt", "#0x1004"), ("mov", "x0, x6"), ("ret", ""),
            ("bl", "#0x9000", _RANGE_424), ("mov", "x2, x1"), ("mov", "x1, x0"),
            ("bl", "#0x9100", "  ; -> foo"), ("ret", "")]
    body = _lift_noted(rows, arity=lambda pc: 2 if pc == 0x9100 else None)
    assert body[-2:] == ["L_0x1028:", "return foo(x0, x1);"], body
    assert "throw RangeError();" in body and "goto L_0x1024;" not in body, body


def test_performlayout_reads_both_values_distributespace_hands_back():
    """End to end on the clean fixture: performLayout reads both values
    `_distributeSpace` hands back and declares no name it reads and never sets, and
    benchMakePair returns its record of two (#502)."""
    _needs_capstone()
    body = jadart.decompile(CLEAN, "0x1a5890")[0]["body"]
    lines = body.splitlines() if isinstance(body, str) else list(body)
    assert not _unset_502(lines), _unset_502(lines)
    text = "\n".join(lines)
    assert ".$1" in text and ".$2" in text, text
    body = jadart.decompile(CLEAN, "0x1ee9dc")[0]["body"]
    text = body if isinstance(body, str) else "\n".join(body)
    assert re.search(r"return \(.+, .+\);", text), text


def test_calls_handed_doubles_on_the_clean_fixture_list_them_in_source_order():
    """#408 as reported, through the library API. `solveToInt(hueDegrees, chroma,
    lstar)` hands `_findResultByJ(hueRadians, chroma, y)` three doubles and
    `_bisectToLimit(y, targetHue)` two, and printed `(...)` for both; `layout` hands
    `_resizeToFit` its receiver and two doubles. Each lists them in the order of the
    source. `computeDryLayout` zeroes v0 before `deflate`, which takes no double, and
    keeps `deflate(...)`: the zero may be a double nothing reads."""
    _needs_capstone()
    body = [ln for fn in jadart.decompile(CLEAN, "solveToInt") for ln in fn["body"]]
    hue = "t0 / 180.0 * 3.141592653589793"
    assert (f"var t2 = HctSolver._findResultByJ@379253021({hue}, d1, t1);"
            in body), body
    assert f"var t3 = HctSolver._bisectToLimit@379253021(t1, {hue});" in body, body
    assert "var t1 = ColorUtils.yFromLstar(d2);" in body, body
    body = [ln for fn in jadart.decompile(CLEAN, "layout") for ln in fn["body"]]
    assert any("_resizeToFit@44105366(t3, t2, t0)" in ln for ln in body), body
    body = [ln for fn in jadart.decompile(CLEAN, "computeDryLayout") for ln in fn["body"]]
    assert "var t5 = BoxConstraints#deflate(...);" in body, body
    # a double one call returns and the next takes as it came: `dragEnd(t0, d0)`
    body = [ln for fn in jadart.decompile(CLEAN, "_handleDragEnd@92053933")
            for ln in fn["body"]]
    at = body.index("_CupertinoBackGestureController@92053933#dragEnd(t0, t3);")
    assert body[at - 1] == ("var t3 = _CupertinoBackGestureDetectorState@92053933#"
                            "_convertToLogical@92053933(this, t1 / t2.field_0x8);")


def test_two_tests_that_share_a_way_out_print_as_one_condition():
    """`if (x5 == 1) goto S; if (x5 == 2) goto S; goto T;`, with T the tail an earlier
    test also goes to, has no nesting of plain `if`s that reaches S and T without a
    goto, since each has two ways in. Tier 3 printed the second test's way to T as
    `goto L_0x1020;` with T after the outer `if`. The second test is a compare and its
    branch and nothing else, so it finishes the first: one condition with two ways out,
    `x5 == 1 || x5 == 2`. The load of x9 before them is carried into the condition too,
    since only S reads it and S prints the field it read, so the Smi test joins them
    and T is the else of one `if` (#425)."""
    got = [ln.strip() for ln in _lift_485(_TAIL_425)]
    assert got == ["if (x0 & 1 != 0 && (x5 == 1 || x5 == 2)) {",
                   "x3.field_0x10 = x3.field_0x8;", "return x0;", "} else {",
                   "x3.field_0x18 = x6;", "return x0;", "}"], got


def test_the_class_id_check_of_issue_425_prints_without_a_goto():
    """The function at isolate+0x189f4 on the clean fixture returns x0 when it is a heap
    object of class 0x87c or 0x87f and jumps through the thread otherwise. Both the Smi
    test and the second class test go to that jump, and the second printed as
    `goto L_0x18a14;` to a label over it (#425). The class id load between the Smi test
    and the compares is carried into the condition, so all three tests are one."""
    _needs_capstone()
    body = [ln.strip() for f in jadart.decompile(CLEAN, "isolate+0x189f4")
            for ln in f["body"]]
    cid = "((x0.tags >> 12) & 0xfffff)"
    assert body == [f"if (x0 & 1 != 0 && ({cid} == 0x87c || {cid} == 0x87f)) {{",
                    "return x0;", "} else {", "return SlowTypeTest(...);", "}"], body


def test_guard_a_tagged_word_not_proved_small_or_odd_or_unconverted_keeps_its_form():
    """An unbounded register shifted, an odd literal, a value under 2**31 but not 2**30,
    and a word that reads with no conversion, as a class id does, print as before
    (#418)."""
    assert _tag_418("lsl x6, x8, #1\n")[0] == "if ((x8 << 1).toUnsigned(32) == 0x44) {"
    assert _tag_418(_NAMED_418, "cmp w6, #0x43\nb.ne L\n")[2] == (
        "if ((t0 << 1).toUnsigned(32) == 0x43) {")
    wide = ("ldur x2, [x1, #7]\nand x8, x2, #0x7fffffff\nstur x6, [x1, #7]\n"
            "lsl x6, x8, #1\n")
    assert _tag_418(wide)[2] == "if ((t0 << 1).toUnsigned(32) == 0x44) {"
    assert _tag_418("and x8, x2, #0xffff\nlsl x6, x8, #1\n")[0] == (
        "if (((x2 & 0xffff) << 1) == 0x44) {")
    assert _tag_418(_NAMED_418, "cmp w6, #0x44\nb.mi L\n")[2] == (
        "if (((t0 << 1) - 0x44).toSigned(32) >= 0) {")


def test_guard_a_tagged_word_whose_operand_converts_inside_keeps_its_form():
    """A class id read off an element whose index the compare's operand converts, `(x2
    - 2).toSigned(32)`, still reads with no conversion of its own, so it is compared
    tagged like any class id (#418)."""
    got = _tag_418("sub w9, w2, #2\nadd x9, x1, w9, sxtw #3\nldur x8, [x9, #7]\n"
                   "ubfx x8, x8, #12, #20\nlsl x6, x8, #1\n")
    assert got[0] == ("if (((((x1 + ((x2 - 2).toSigned(32) << 3)).field_0x8 >> 12) & "
                      "0xfffff) << 1) == 0x44) {"), got


def test_a_double_made_an_integer_is_boxed_past_one_condition_on_the_fixture():
    """`round` at 0x2cc314 on the clean fixture makes a double an integer, unless it is a
    NaN or out of a Smi's range, where it calls the runtime. The second test converts into
    x0, and the call was reached by `goto L_0x195908;` from the first (#592). The
    condition at isolate+0x19660, one before this, stays one."""
    _needs_capstone()
    lift = lambda at: [ln.strip() for f in jadart.decompile(CLEAN, at)
                       for ln in f["body"]]
    body = lift("0x2cc314")
    assert not [ln for ln in body if ln.startswith(("goto L_", "L_0x"))], body
    assert ("if (!(isNaN(t0)) && (t0.toInt() >> 30) == (t0.toInt() >> 63)) {"
            in body), body
    body = lift("isolate+0x19660")
    assert "if (t0 & 1 != 0 && (((t0.tags >> 12) & 0xfffff) - 60) u> 1) {" in body, body


def test_the_class_checks_at_isolate_0x88_print_as_one_condition():
    """isolate+0x88 on the clean fixture returns x0 where it is a heap object of one of
    a set of classes and goes to the slow type test otherwise. The class id load sits
    between the Smi test and the first compare, and tier 3 printed
    `goto L_0xb4;` to the slow path from inside the nested tests (#425)."""
    _needs_capstone()
    body = [ln.strip() for f in jadart.decompile(CLEAN, "isolate+0x88")
            for ln in f["body"]]
    assert not [ln for ln in body if ln.startswith(("goto L_", "L_0x"))], body
    assert body[0].startswith("if (x0 & 1 != 0 && ("), body
    assert body[-2:] == ["return SlowTypeTest(...);", "}"], body        # #588


def test_a_kept_answer_is_not_another_target_s():
    """What a call destroys is worked out once for each stub and kept (#596), and the
    registers a type test keeps are the target's, x0, x1, x2 and x8 on one machine and
    rax, rbx, rdx and rcx on the other. No kept answer reads a name `use_target` binds,
    so one made for either is not given for the other (#589)."""
    import inspect
    from jadart import cfg, expr
    note = "-> _iso_stub_TypeTestStub"
    seen = {}
    for tgt in (expr.ARM64, expr.X64, expr.ARM64, expr.X64):
        with expr.use_target(tgt):
            got = expr._call_forgets("bl", note)
            assert got == seen.setdefault(tgt.name, got), tgt.name
            assert not got & (tgt.tts_keeps - {tgt.ret_int}), (tgt.name, got)
            assert expr._CALL_CLOBBERS - tgt.tts_keeps <= got, (tgt.name, got)
    assert seen["arm64"] != seen["x64"]
    bound = set(re.findall(r"\w+", " ".join(re.findall(
        r"^    global (.*)$", inspect.getsource(expr.use_target.__wrapped__), re.M))))
    assert {"_T", "_TTS_KEEPS", "ARG_REGS", "_CALL_CLOBBERS"} <= bound, bound
    kept = [f for m in (expr, expr.x64lift, cfg) for f in vars(m).values()
            if hasattr(f, "cache_info")]
    assert expr._stub_forgets in kept and cfg.cond_of in kept
    for f in kept:
        assert not bound & set(f.__wrapped__.__code__.co_names), f.__name__


def test_a_short_block_that_returns_prints_at_each_way_in():
    """A block that returns ends its path as a throw does, so it reads the same at
    each branch to it. Tier 3 printed it once under a label, inside the arm that came
    first, and reached it by a goto from the other (#425)."""
    got = _lift_485(_LEAF_425.format(tail="mov x0, x4\nret\n"))
    assert got.count("return x4;") == 2 and _no_gotos_425(got), got


def test_copies_are_put_back_and_laid_out_again_twice():
    """Put back, a copy leaves a layout where another saves no goto: the third one is the
    first with every copy of use, and prints one goto less than the body has (#425)."""
    got = _lift_485("""
        tbz w4, #4, LR
        cbz x1, LA
        cbz x2, LC
        b LB
        LA:
        cbz x23, LB
        cbnz x5, LC
        LB:
        cbz x25, LC
        ret
        LC:
        b LR
        LR:
        ret
        """)
    assert len([ln for ln in got if ln.startswith("goto L_")]) == 2, got


def test_what_a_row_hid_holds_for_each_copy_of_it():
    """Tier 3 blanks the rows of the frame, of a write barrier and of a save round a
    call, and keeps by address what they did. A copy of such a block that lost that
    read the slot of a frame already torn down, `return x1;`, the x17 a barrier stub
    overwrites, `return x9;`, and listed the registers saved round a call as its
    arguments, where the block itself did not (#425)."""
    frame = "stp x29, x30, [x15, #-0x10]!\nmov x29, x15\nsub x15, x15, #0x20\n"

    def lift(tail, head=""):
        got = _lift_485(head + _WAYS_425.format(a="nop", b="nop", tail=tail))
        assert _no_gotos_425(got), got
        return got
    got = lift("mov x15, x29\nldp x29, x30, [x15], #0x10\nldur x0, [x29, #-8]",
               frame + "stur x1, [x29, #-8]\n")
    assert sum(ln.endswith(" = (FP - 8).field_0x0;") for ln in got) == 2, got
    assert "return x1;" not in got, got
    got = lift("stur x1, [x0, #7]\ntst x16, x28, lsr #32\nb.eq LW\nbl WB\nLW:\n"
               "mov x0, x17", "mov x17, x9\n")
    assert got.count("x0.field_0x8 = x1;") == 2 and "return x9;" not in got, got
    got = lift("stp x0, x1, [x15, #-0x10]!\nbl #0x9000\nldp x0, x1, [x15], #0x10", frame)
    assert got.count("sub_0x9000(...);") == 2, got


def test_a_function_that_cannot_be_laid_out_with_its_copies_prints_without_them():
    """Copies can nest a function deeper than it was. Where that is too deep to lay out,
    or leaves sections too deep to print as statements, the body is the one without them
    and keeps its goto (#425)."""
    from unittest import mock
    from jadart import expr
    rows = _rows_noted_425(_VALUE_425.format(tail="mov x0, #2\n"))
    real = expr.structure

    def deep(blocks, *args, **kw):
        if max(blocks) >= expr._COPY_AT:
            raise RecursionError
        return real(blocks, *args, **kw)

    def rest(blocks, *args, **kw):
        out = real(blocks, *args, **kw)
        return out + [("rest", ())] if max(blocks) >= expr._COPY_AT else out
    assert max(expr.tier3_graph(rows).blocks) >= expr._COPY_AT
    for fails in deep, rest:
        with mock.patch.object(expr, "structure", fails):
            g = expr.tier3_graph(rows)
        assert max(g.blocks) < expr._COPY_AT and "goto" in str(g.stmts), g.stmts


def test_a_block_the_machine_enters_by_another_way_does_not_move():
    """What `_throws_in_place` may not move: the entries and the blocks a blanked row led
    to (#425)."""
    from unittest import mock
    from jadart import expr
    src = _checks_485("L1:\nCHECK\ncbz x1, LA\ncbz x2, LT\nsub x1, x1, #1\nb L1\nLA:\n"
                      "stur x5, [x9, #7]\nret\nLT:\nmov x0, x4\nret\n")
    rows = _slots_509(_noted_509(_rows_485(src, 0x1000), 0x1000))
    with mock.patch.object(expr, "_throws_in_place", wraps=expr._throws_in_place) as put:
        g = expr.tier3_graph(rows)
    assert g.cut and put.call_args.args[2] == g.cut.union(g.roots, (g.entry,))


def test_copying_tails_takes_no_more_layouts_as_a_function_grows():
    """The cost, counted and not timed: a function is laid out again a fixed number of
    times however many tails it copies, the ways to a goto are asked a fixed number of
    times a goto, and the rows copied are few at each, where a block is padded with rows
    that print nothing as well: 480 copies of one with 5,000 took 15 s (#425)."""
    from unittest import mock
    from jadart import expr

    def counts(n):
        src = "".join(_VALUE_425.format(tail="mov x0, #2\n").replace("ret\n", "")
                      .replace("LF", f"LF{k}").replace("LJ", f"LJ{k}") for k in range(n))
        rows = _rows_noted_425(src + "ret\n")
        with mock.patch.object(expr, "structure", wraps=expr.structure) as laid, \
                mock.patch.object(expr, "_came_from", wraps=expr._came_from) as asked:
            g = expr.tier3_graph(rows)
        assert len([b for b in g.blocks if b >= expr._COPY_AT]) == n, sorted(g.blocks)
        return laid.call_count, asked.call_count
    (few, small), (many, large) = counts(5), counts(40)
    assert few == many <= 3 and large == 8 * small, (few, many, small, large)
    for pad, copied in ((4, True), (expr._COPY_ROWS, False)):
        for code, end in ((_VALUE_425, ""), (_LEAF_425, "ret\n")):
            tail = "nop\n" * pad + "mov x0, #2\n" + end
            g = expr.tier3_graph(_rows_noted_425(code.format(tail=tail)))
            assert (max(g.blocks) >= expr._COPY_AT) is copied, (pad, end)


def test_the_ranges_give_way_to_a_library_of_their_name(tmp_path, monkeypatch):
    """A library url is the binary's to choose, and the file of one that is named after
    the directory of the ranges stays where it was."""
    _needs_capstone()
    import importlib
    export = importlib.import_module("jadart.export")
    real = export.library_path
    mine = "package:flubench_corpus/constructs.dart"
    monkeypatch.setattr(export, "library_path", lambda url: os.path.join(
        "_RANGES", "stubs.dart") if url == mine else real(url))
    export.export(CLEAN, str(tmp_path), tier=1)
    _bodies, _empty, texts = _exported(tmp_path)
    assert f"// lib: {mine}" in texts["_RANGES/stubs.dart"]
    assert "_ranges~2/stubs.dart" in texts
    assert "in sources/_ranges~2/" in (tmp_path / "summary.txt").read_text()


def test_guard_591_a_spelling_reads_back_what_was_written_under_it():
    # A value written under a spelling reads back under that spelling as before.
    out = _lift_485("fmov d0, #1.0\nstur d0, [x20, #7]\nldur q1, [x20, #39]\n"
                    "stur q1, [x20, #23]\nret\n")
    assert out == ["x20.field_0x8 = 1.0;", "x20.field16_0x18 = x20.field16_0x28;",
                   "return 1.0;"]


def test_whether_a_printed_block_always_leaves():
    """`_leaves_all` reads it off the last line, and through an `if` whose arms both
    leave. Whatever it cannot tell runs on, so a write-back is only dropped where no path
    comes to it (#590)."""
    from jadart.expr import _leaves_all

    def leaves(text):
        return _leaves_all(["  " + ln for ln in text.strip("\n").splitlines()], "  ")
    for text in ("break;", "continue;", "return;", "return t0 + 1;", "goto L_0x10;",
                 "goto L_0x10;   // a note", "throw foo(...);", "rethrow;",
                 "t0 = 1;\nbreak;", "L_0x10:\nbreak;",
                 "if (a) {\n  break;\n} else {\n  return t0;\n}",
                 "if (a) {\n  t0 = 1;\n  if (b) {\n    break;\n  } else {\n"
                 "    return;\n  }\n} else {\n  goto L_0x10;\n}"):
        assert leaves(text), text
    for text in ("", "t0 = 1;", "break;\nL_0x10:", "breaker(...);", "if (a) break;",
                 "if (a) {\n  break;\n}", "while (true) {\n  break;\n}",
                 "if (a) {\n  t0 = 1;\n} else {\n  break;\n}",
                 "if (a) {\n  break;\n} else {\n  t0 = 1;\n}",
                 "if (a) {\n  break;\n} else {\n}",
                 "if (a) {\n  break;\n} else {\n  break;\n}\nif (b) {\n  break;\n}"):
        assert not leaves(text), text


def test_find_first_focus_on_the_clean_fixture_passes_its_named_argument_on():
    """#573 as reported: `findFirstFocus` reads `ignoreCurrentFocus` off the frame into
    x3 and calls with x1 and x2 as it got them. The list was `(...)`, and with no reader
    left the whole `if` that picks the value went too."""
    _needs_capstone()
    body = [ln.strip() for ln in jadart.decompile(CLEAN, "findFirstFocus")[0]["body"]]
    assert 'if (x4.field_0x20 == "ignoreCurrentFocus") {' in body, body
    assert body[-1] == ("return FocusTraversalPolicy#_findInitialFocus@86280150("
                        "this, x2, t0);"), body


def test_evaluate_on_the_clean_fixture_passes_the_double_it_loads():
    """#571 as reported: `evaluate` calls `transform` with a double it has just loaded
    and printed `(...)`. The call before it took every other register, and d0 is loaded
    for nothing else. The first call is through an offset `get:value` shares with a
    `handleTapCancel` that reads x3. It kept `(...)` while nothing said `evaluate` was
    handed no third argument to pass on. The calls made to `evaluate` do: several come
    right after a call that destroyed x3, so it takes none, and the callee is a getter."""
    _needs_capstone()
    body = [ln.strip() for ln in jadart.decompile(CLEAN, "evaluate")[0]["body"]]
    assert body == ["var t0 = a1.sel_m0xfec();",
                    "return this.sel_m0x628(t0.field_0x8);"], body


def test_a_second_walk_asks_nothing_of_the_graph_again():
    """What a walk works out from the graph alone, its liveness and what each call
    lists, the slots read past a call, the dominators, is the same for the next walk of
    it, and 346 functions of the clean fixture are walked again. It is worked out once
    and handed on (`Lifter._SAME_EACH_WALK`, #596)."""
    from jadart import expr
    made = {"walks": 0}
    names = ("_call_reads", "_slot_flow", "_dom_tree", "_postorder")
    was = {n: getattr(expr.Lifter, n) for n in names + ("__init__",)}

    def counting(name, key):
        real = was[name]

        def call(self, *args, **kw):
            made[key] = made.get(key, 0) + 1
            return real(self, *args, **kw)
        return call

    rows = _two_walks_596()
    for n in names:
        setattr(expr.Lifter, n, counting(n, n))
    expr.Lifter.__init__ = counting("__init__", "walks")
    try:
        got = expr.lift_function(rows, arity=_callee_358(1, ("x1",)))
    finally:
        for n, fn in was.items():
            setattr(expr.Lifter, n, fn)
    assert made["walks"] == 2, made
    blocks = len(expr.tier3_graph(rows).blocks)
    assert made["_call_reads"] == blocks and made["_slot_flow"] == 1, made
    assert made.get("_dom_tree", 0) <= 1 and made["_postorder"] == 1, made
    assert "  var t1 = t0.field_0x8;" in got, got           # what the second walk names


def test_what_a_function_reads_first_is_what_is_live_at_its_entry():
    """What a call to a function hands it was read off the liveness of its whole graph.
    The registers that can be arguments are followed from the entry instead, to the
    first row on each path that reads or writes them, and the answer is the same on any
    graph: loops, joins, blocks nothing reaches (#596)."""
    from jadart import expr
    from jadart.cfg import build_cfg
    rng = random.Random(596)
    regs = ["x1", "x2", "x3", "x5", "x4", "d0", "d1", "x9"]
    want = (*expr.ARG_REGS, "x4", *expr.FPU_ARG_REGS)
    some = 0
    for _ in range(400):
        n = rng.randrange(4, 24)
        rows = []
        for i in range(n):
            to, a, b = f"#{rng.randrange(n) * 4:#x}", *rng.sample(regs[:5], 2)
            mn, op = rng.choice([
                ("mov", f"{a}, {b}"), ("add", f"x9, {a}, {b}"), ("mov", "x9, #1"),
                ("fadd", "d1, d0, d1"), ("fmov", "d0, #1.0"), ("mov", f"{a}, #2"),
                ("cbz", f"{a}, {to}"), ("b.eq", to), ("b", to), ("ret", ""),
                ("str", f"{a}, [{b}, #8]"), ("bl", "#0x4000")])
            note = rng.choice(["", "  ; -> _iso_stub_AllocateContextStub"]
                              ) if mn == "bl" else ""
            rows.append((i * 4, mn, op, note))
        blocks, entry = build_cfg(rows, conds=False)
        live = expr._live_in_header(blocks, set(blocks), entry, None) & set(want)
        got = expr._mask_regs(expr._read_first(blocks, entry, expr._reg_mask(want)))
        assert got == live, rows
        some += bool(live)
        full, first = build_cfg(rows)           # the graph is the same without them
        assert first == entry and list(full) == list(blocks)
        for at, blk in full.items():
            blk.cond = blocks[at].cond
            blk.cexit = blocks[at].cexit
            assert blk == blocks[at], rows
    assert some > 100, some


def test_what_is_kept_by_text_is_the_target_s_own():
    """`canon`, `_mem` and `_def_use` look a text up in what was worked out before, and
    `use_target` empties what depends on the target's registers and puts it back. The
    registers a call forgets are kept by the target's own, and a token too long for a
    register is not kept (#596)."""
    from jadart import expr

    def said():
        return (expr.canon("sp"), expr._mem("[sp, #8]"), expr._def_use("mov", "sp, x1"),
                expr._def_use("mov", "x15, x1").frame, expr._call_forgets("blr", ""),
                expr._call_forgets("bl", "-> _iso_stub_AllocateArrayStub"))

    arm64 = said()
    assert arm64[0] == "x15" and arm64[1][0] == "x15" and arm64[3]
    assert expr._def_use("blr", "x0")[0] == expr._CALL_CLOBBERS
    with expr.use_target(expr.ARM32):
        arm32 = said()
        assert arm32[0] == "r13" and arm32[1][0] == "r13" and not arm32[3]
        assert arm32[4] == expr._CALL_CLOBBERS | {"r0"} and arm32[4] != arm64[4]
        assert expr._def_use("blr", "x0")[0] == expr._CALL_CLOBBERS
        assert arm32 == said()
    assert said() == arm64
    size = len(expr._CANON_CACHE)
    assert expr.canon("#0x12345") == "#0x12345" and len(expr._CANON_CACHE) == size
    assert expr._imm(None) is None and expr._imm("#0x10") == 16
    for regs in ((), ("x0",), ("d0", "x1", "x30")):
        assert expr._mask_regs(expr._reg_mask(regs)) == frozenset(regs)
    assert expr._mask_regs(-1) == frozenset(expr._BIT_REG)


def test_the_temporaries_of_a_line_are_kept_for_so_many_lines():
    from jadart import expr
    expr._LINE_TEMPS.clear()
    for i in range(expr._LINE_TEMPS_MAX + 5):
        assert expr._temps_in(f"t{i} = xt1 + t{i}.t2; // t3") == (
            f"t{i}", f"t{i}", "t2", "t3")
    assert 0 < len(expr._LINE_TEMPS) <= expr._LINE_TEMPS_MAX


def test_the_stubs_that_allocate_name_what_they_make():
    """Every header store the 26 stubs and intrinsics of each fixture printed as
    `.tags = x2 | 0x5e09c;` is the `new` of its class: `allocateOneByteString` makes a
    OneByteString of the length it was handed, with no raw `csel` (#577)."""
    _needs_capstone()
    for name, want in (("allocateOneByteString", r"OneByteString\(t0 .*>> 1\)"),
                       ("allocateTwoByteString", r"TwoByteString\(t0 .*>> 1\)"),
                       ("0x2d5564", r"List\(x2\.toSigned\(32\) >> 1\)"),
                       ("0x2d4474", r"Context\(x1\)"),
                       ("0x2d522c", r"Uint8Array\(x4\.toSigned\(32\) >> 1\)"),
                       ("0x2d4278", r"Record\(\.\.\.\)"),
                       ("0x157418", r"SuspendState\(\.\.\.\)")):
        body = jadart.decompile(CLEAN, name)[0]["body"]
        text = "\n".join(body)
        assert re.search(rf"var t\d+ = new {want};", text), (name, body)
        assert not re.search(r"\.tags = |\bcsel\b", text), (name, body)
        assert "dmb ishst" in text, (name, body)


def test_the_resume_stub_says_where_sp_went():
    """#581 on real code: the stub that resumes a suspended function makes room for its
    frame with `sub x15, x15, x1`, x1 the size, and copies the frame there. The body
    said `var t3 = SP;`, with nothing to tell that SP had moved. The one body on either
    fixture that reads SP past a move no row says the size of."""
    _needs_capstone()
    body = [ln.strip() for ln in jadart.decompile(CLEAN, "_iso_stub_ResumeStub")[0][
        "body"]]
    assert "x15 = SP - t0.field_0x8;" in body and "var t3 = x15;" in body, body
    assert not any(ln.endswith("= SP;") for ln in body), body


def test_a_scalar_row_of_the_same_mnemonics_is_still_followed():
    """A guard for #575: an integer `add`, a move of the low doubleword lane, which is
    dN, a copy of a whole register, and the `eor` that makes 0.0 print no row."""
    _needs_capstone()
    got = _lift_485("add x4, x1, x2\nmov v3.d[0], x4\nmov v5.16b, v3.16b\n"
                    "eor v6.16b, v6.16b, v6.16b\nstur d5, [x20, #7]\n"
                    "stur d6, [x20, #0xf]\nmov x0, x22\nret\n")
    assert got == ["x20.field_0x8 = x1 + x2;", "x20.field_0x10 = 0.0;",
                   "return NULL;"], got


def test_a_block_with_one_way_in_has_lost_what_that_way_had_lost_and_no_more():
    """#575: the walk takes the state of the one way into a block for it, and kept the
    marks of the loop printed since, whose exit drops what the loop writes. A way out
    from the loop's head, where x4 is `this` read back from its slot, stored to a name
    no line sets: `t67.field_0x20 = NULL;` in `visitSelector` of jsdict."""
    _needs_capstone()
    got = _lift_485("""\
stp x29, x30, [x15, #-0x10]!
mov x29, x15
sub x15, x15, #0x18
stur x1, [x29, #-8]
LH:
ldur x0, [x1, #7]
cmp x0, x2
b.ne LC
ldur x4, [x29, #-8]
ldur x0, [x4, #0x17]
cmp x0, x3
b.ge LO
ldur x4, [x4, #0xf]
stur x4, [x1, #7]
ldur x1, [x29, #-8]
b LH
LC:
stur x2, [x3, #0x37]
mov x0, x3
b LR
LO:
stur w22, [x4, #0x1f]
mov x0, x22
b LR
LR:
mov x15, x29
ldp x29, x30, [x15], #0x10
ret
""")
    assert "x1.field_0x20 = NULL;" in got, got
    assert "x3.field_0x38 = x2;" in got, got


def test_a_lift_leaves_nothing_for_the_garbage_collector():
    # A function inside `_lift_function` that names itself is a cycle, which keeps the
    # graph, the walk and all they hold of every function until a collection. The text
    # is the same, and a lift took 3% more CPU for it (#596).
    import gc

    from jadart import expr
    rows = [(0x1000, "ldr", "x0, [x1, #7]", ""), (0x1004, "cbz", "x0, #0x100c", ""),
            (0x1008, "add", "x0, x0, #1", ""), (0x100c, "ret", "", "")]
    was = gc.isenabled()
    gc.collect()
    gc.disable()
    try:
        expr.lift_function(rows)
        left = [type(o).__name__ for o in gc.get_objects()
                if isinstance(o, (expr.Lifter, expr.Tier3Graph, expr.State))]
    finally:
        if was:
            gc.enable()
    assert not left, left
