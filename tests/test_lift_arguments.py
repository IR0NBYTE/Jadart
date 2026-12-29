"""Tier 3: the arguments of a call."""
import re
import types

import jadart

from helpers import (
    _CHECK_509, CLEAN, _DISPATCH_358, _FAR_427, _FRAME_581, _LEAVE_581, _LEFT_590, OBF,
    _POOL_358, _PUSH3_358, _REGS_358, _RETURN_ASYNC, _SWITCH_427, _SWITCH_RUN_581,
    _TOP_RIGHT, _ann, _ar_571, _async_lift, _callee_358, _capstone_available, _chain_584,
    _double_408, _image_502, _lift_358, _lift_361, _lift_415, _lift_485, _lift_502,
    _lift_asm, _lift_noted, _lift_rows, _local_x4_426, _needs_capstone, _noted_509,
    _pair_502, _pool_358, _rows_485, _rows_at, _signed_408, _skip, _spilled_579,
    _switch_427, _two_walks_596, _unset_502, _w_field,
)


def test_tier3_reconstructs_call_arguments():
    # benchRunAll invokes the bench functions; Tier 3 must reconstruct each call's argument
    # list from the callee's register arity (x1..xk live-in), and fall back to `...` for the
    # stack calling convention (ArgumentsDescriptor set). Ground-truth arities:
    #   benchWithdraw(this, amount)=2, benchCheckSecret(input)=1, benchComputeChecksum(d)=1,
    #   benchFirstOrDefault(...)=stack (0 register args).
    if not _capstone_available():
        _skip("  SKIP test_tier3_reconstructs_call_arguments (no capstone)")
    from jadart.disasm import (load_instructions, disassemble_function,
                               function_name_by_pc, build_pool_map)
    from jadart.expr import lift_function, make_arity_resolver, entry_arity
    image, fr, _ = load_instructions(CLEAN)
    pc_to_name = function_name_by_pc(image, fr)
    pool_map = build_pool_map(fr)

    def arity_of(name):
        rf = [r for r, nr, ow, kt in fr.functions if fr.strings.get(nr) == name][0]
        dis = disassemble_function(image, rf)
        return entry_arity([(a, m, o, "") for a, m, o in dis])

    assert arity_of("benchWithdraw") == 2          # this + amount
    assert arity_of("benchCheckSecret") == 1       # input
    assert arity_of("benchComputeChecksum") == 1   # data
    assert arity_of("benchFirstOrDefault") is None  # stack convention -> unknown register arity

    refs = [r for r, nr, ow, kt in fr.functions if fr.strings.get(nr) == "benchRunAll"]
    ann = _ann(image, disassemble_function(image, refs[0]), pc_to_name, pool_map)
    body = "\n".join(lift_function(ann, pool_map, arity=make_arity_resolver(image)))
    import re
    assert "benchCheckSecret(x1)" in body                  # one register arg reconstructed
    # The stack convention is READ, not declined. Ground truth, constructs.dart:88:
    #     b.writeln(benchFirstOrDefault<int>(seed.codeUnits, -1));
    # Three values are pushed, because a generic function takes its type arguments as a
    # hidden first argument, so the reconstruction is (type args, items, fallback), and
    # the fallback is the `-1` in the source. `entry_arity` still declines for this callee
    # and must keep declining: it takes nothing in registers, which is WHY the values are
    # on the stack for the caller to have pushed.
    assert arity_of("benchFirstOrDefault") is None
    m = re.search(r"benchFirstOrDefault\(([^)]*)\)", body)
    assert m, body
    got = [a.strip() for a in m.group(1).split(",")]
    assert len(got) == 3, got
    assert got[0] == 'const TypeArguments{"int"}', got     # the <int>, by value
    assert got[2] == "-1", got                             # the fallback, straight from source
    # and `items` is the codeUnits view allocated two lines earlier, named at its definition
    assert re.search(rf"^\s*var {re.escape(got[1])} = \w", body, re.M), body
    # The one argument benchComputeChecksum takes is the list an earlier call built. That
    # value arrives in x0 and used to be printed as the bare register, which says nothing
    # about where it came from; it is named at the call that produced it, so the argument
    # names it and the definition is right there in the body.
    m = re.search(r"benchComputeChecksum\((t\d+)\)", body)
    assert m, body
    assert re.search(rf"^\s*var {m.group(1)} = \w", body, re.M), body
    # a 2-arg call renders two comma-separated arguments
    m = re.search(r"benchWithdraw\(([^)]*)\)", body)
    assert m and m.group(1).count(",") == 1, "benchWithdraw should show 2 reconstructed args"


def test_argument_reconstruction_does_not_depend_on_the_callee_having_a_name():
    # A missing NAME was treated as a missing signature. The two have nothing to do with
    # each other: the arity is read out of the callee's own entry code at the target
    # address. 13,923 direct call sites on the corpus binary fell back to `...` for no
    # reason beyond the callee having no recovered name, which is the whole of an
    # --obfuscate build, exactly where the argument list is the only thing left to read.
    if not _capstone_available():
        _skip("  SKIP test_argument_reconstruction_does_not_depend_on_the_callee_having_a_name")
    import re
    from jadart.disasm import (load_instructions, disassemble_range, build_pool_map,
                               function_name_by_pc)
    from jadart.expr import lift_function, make_arity_resolver

    for lib in (CLEAN, OBF):
        image, fr, _ = load_instructions(lib)
        pc_to_name, pool_map = function_name_by_pc(image, fr), build_pool_map(fr)
        arity = make_arity_resolver(image)
        named = anon = 0
        for cr in list(image.all_ranges)[:1500]:
            dis = disassemble_range(image, cr)
            if not dis:
                continue
            for ln in lift_function(_ann(image, dis, pc_to_name, pool_map), pool_map,
                                    arity=arity):
                for m in re.finditer(r"\bsub_0x[0-9a-f]+\(([^)]*)\)", ln):
                    anon += 1
                    named += m.group(1) != "..."
        assert anon > 50, f"{lib}: too few unnamed call sites to prove anything"
        assert named > anon // 10, (
            f"{lib}: {named} of {anon} unnamed call sites got an argument list")


def test_guard_a_slot_off_sp_renamed_by_a_push_is_still_an_argument():
    """A field read pushed, then another push: the move renames the first slot, and the
    call reads both in order. Naming follows the rename and must leave this alone, as
    it must a reload past the push with no store to the field between (#488)."""
    call = _lift_asm([("ldur", "x7, [x1, #7]"), ("str", "x7, [x15, #-8]!"),
                      ("str", "x5, [x15, #-8]!"), ("bl", "#0x100"),
                      ("add", "x15, x15, #16"), ("ret", "")])
    assert "return sub_0x100(x1.field_0x8, x5);" in call and "var" not in call, call


def test_stack_passed_arguments_are_recovered():
    # A virtual dispatch passes its arguments on the stack, so `input == 'FLAG{..}'` used to
    # render as `this.==(...)`, the literal recovered, and never shown. Argument zero sits
    # at the HIGHEST slot, so the run reads back downwards.
    from jadart.expr import Lifter, State, V, P_ATOM, _drop_outgoing
    read = lambda st, drop: Lifter._stack_args(Lifter.__new__(Lifter), st, drop)

    st = State()
    st.slot["x15+0"] = V('"secret"', P_ATOM)      # argument 1
    st.slot["x15+8"] = V("this", P_ATOM)          # argument 0, the receiver
    st.slot["x29-8"] = V("a_local", P_ATOM)       # a FRAME slot: a local, not an argument

    assert read(st, False) == 'this, "secret"'
    # when the receiver is already printed as the call's base, it drops out of the list
    assert read(st, True) == '"secret"'
    assert "a_local" not in read(st, False), "frame slots are not arguments"

    # a run that does not start at SP+0 is not an argument list
    stray = State()
    stray.slot["x15+8"] = V("stray", P_ATOM)
    assert read(stray, False) is None
    # nor is a run with a hole in it
    holed = State()
    holed.slot["x15+0"] = V("a", P_ATOM)
    holed.slot["x15+16"] = V("c", P_ATOM)
    assert read(holed, False) == "a", "stops at the hole rather than skipping it"

    # a call consumes the outgoing area; leaving it behind would let one call's arguments
    # be read back as the next call's
    _drop_outgoing(st)
    assert not [k for k in st.slot if k.startswith("x15")]
    assert "x29-8" in st.slot, "frame slots survive a call"


def test_which_register_each_ret_hands_back():
    # The decision table behind the last two tests, on the decisions themselves (#115).
    from jadart import expr as E
    from jadart.cfg import build_cfg

    def decide(rows, said=None, base=0):
        blocks, entry = build_cfg(_rows_at(rows, base), traps=())
        asked = []
        got = E._return_registers(blocks, entry,
                                  (lambda: asked.append(1) or said))
        return got, asked

    # A function that never writes V0 is left to the old rule where it writes x0 on the
    # way, and its callers are not even asked: their answer could not change what it
    # prints. One that does not hands back its d0 argument where they read d0 (#127).
    got, asked = decide([("ldur", "x0, [x1, #7]"), ("ret", "")], said="d0")
    assert got == {} and not asked, (got, asked)
    got, asked = decide([("str", "d0, [x1, #7]"), ("ldur", "x0, [x1, #7]"), ("ret", "")],
                        said="d0")
    assert got == {} and not asked, (got, asked)      # reading V0 is not writing it
    assert decide([("str", "d0, [x1, #7]"), ("ret", "")], said="d0")[0] == {4: "d0"}
    assert decide([("str", "d0, [x1, #7]"), ("ret", "")], said="x0")[0] == {}
    # The callers decide when they speak: here against the field value...
    got, _ = decide(_TOP_RIGHT, said="d0")
    assert got == {36: "d0"}, got
    # ...and here against a d0 only the `ret` reads.
    got, _ = decide([("bl", "#0x40"), ("ldur", "d0, [x0, #0x87]"), ("ret", "")],
                    said="x0")
    assert got == {8: "x0"}, got
    got, _ = decide(_TOP_RIGHT)
    assert got == {36: "x0"}, got
    # Proof without callers: x0 never written on the way (a compare reads the double, so
    # this is not the only-the-ret-reads-it rule), on one path or on both.
    got, _ = decide([("fadd", "d0, d0, d1"), ("fcmp", "d0, d2"), ("ret", "")])
    assert got == {8: "d0"}, got
    got, _ = decide([("cbz", "x2, #0x8"), ("fadd", "d0, d0, d1"), ("fcmp", "d0, d2"),
                     ("ret", "")])
    assert got == {12: "d0"}, got
    # ...but x0 written on SOME path is written: what d0 holds is only stored, so x0.
    got, _ = decide([("cbz", "x2, #0x8"), ("mov", "x0, x3"), ("fadd", "d0, d0, d1"),
                     ("stur", "d0, [x0, #7]"), ("ret", "")])
    assert got == {16: "x0"}, got
    # A stub that gives every register back is not a call here: d0 survives it, and
    # nothing but the `ret` reads it.
    stub = "-> stub _iso_stub_StackOverflowSharedWithFPURegsStub"
    got, _ = decide([("ldur", "x0, [x1, #7]"), ("ldur", "d0, [x0, #7]"),
                     ("bl", "#0x40", stub), ("ret", "")])
    assert got == {12: "d0"}, got
    # A double the function overwrote is not what it returns: the second write is only
    # stored, and the first, which a compare read, never reaches the `ret`.
    got, _ = decide([("ldur", "x0, [x1, #7]"), ("fmov", "d0, #1.0"), ("fcmp", "d0, d1"),
                     ("fmov", "d0, #2.0"), ("stur", "d0, [x0, #7]"), ("ret", "")])
    assert got == {20: "x0"}, got
    # A double passed to a call on one path is read there, so it is not the `ret`'s alone
    # on the other path either.
    got, _ = decide([("fmov", "d0, #1.0"), ("cbz", "x2, #0x10"), ("bl", "#0x40"),
                     ("b", "#0x80"), ("mov", "x0, x3"), ("ret", "")])
    assert got == {}, got
    # A double handed straight back from a call: both registers hold the call's result
    # and the lifter names it in x0, so that is the one printed.
    got, _ = decide([("fmov", "d0, #1.0"), ("bl", "#0x40"), ("ret", "")], said="d0")
    assert got == {8: "x0"}, got
    got, _ = decide([("fmov", "d0, #1.0"), ("blr", "x16"), ("ret", "")], said="d0")
    assert got == {8: "x0"}, got                    # a call through a register too
    got, _ = decide([("fmov", "d0, #1.0"), ("bl", "#0x40"), ("bl", "#0x80", stub),
                     ("ret", "")], said="d0")
    assert got == {12: "x0"}, got                   # a stub between changes nothing
    # ...but not once x0 is written after it: then only d0 has the call's double, and the
    # lifter's d0 does not say so.
    got, _ = decide([("fmov", "d0, #1.0"), ("bl", "#0x40"), ("mov", "x0, x2"),
                     ("ret", "")], said="d0")
    assert got == {}, got
    # A call on one path and a double of its own on the other: the lifter's d0 after the
    # call reads as the d0 the function was handed, so the join would claim the call's
    # path returns that. This `ret` is left alone (`getOffsetX`, 3.4.4).
    rows = [("cbnz", "x2, #0x14"), ("fmov", "d1, #16.0"), ("fsub", "d1, d1, d2"),
            ("mov", "v0.16b, v1.16b"), ("b", "#0x18"), ("bl", "#0x40"), ("ret", "")]
    got, _ = decide(rows, said="d0")
    assert got == {}, got
    # A double read by something other than a store, with x0 written as scratch: a sum
    # kept in V0 across a loop. Nothing proves either register, and the `ret` keeps the
    # old rule rather than a new guess; the callers can still settle it.
    rows = [("eor", "v0.16b, v0.16b, v0.16b"), ("mov", "x2, #0"), ("cmp", "x2, x3"),
            ("b.ge", "#0x24"), ("ldr", "d1, [x4, x2, lsl #3]"), ("fadd", "d0, d0, d1"),
            ("add", "x0, x2, #1"), ("mov", "x2, x0"), ("b", "#0x8"), ("ret", "")]
    assert decide(rows)[0] == {}
    assert decide(rows, said="d0")[0] == {36: "d0"}
    # A slow path restore is not proof. `round` reads its double (fcvtzs) and builds an
    # int in x0; the restore after the boxing call is what made it look like a double.
    rows = [("ldur", "d0, [x1, #7]"), ("fcvtzs", "x0, d0"), ("cbz", "x2, #0x10"),
            ("b", "#0x1c"), ("str", "q0, [x15, #-0x10]!"), ("bl", "#0x40"),
            ("ldr", "q0, [x15], #0x10"), ("ret", "")]
    assert decide(rows)[0] == {}
    # ...and only arm64 has these two registers: arm32 returns in r0 and d0, and an x0
    # that never appears must not read as "x0 never written".
    with E.use_target(E.ARM32):
        got, asked = decide([("vldr", "d0, [r1, #8]"), ("vstr", "d0, [r2, #8]"),
                             ("mov", "r0, r3"), ("bx", "lr")], said="d0")
    assert got == {} and not asked, (got, asked)


# --- calling convention and type flags ---------------------------------------

def test_x4_is_never_an_argument_register():
    """constants_arm64.h:152 reserves R4 as ARGS_DESC_REG and :654 lists the argument
    registers as {R1,R2,R3,R5,R6,R7}. jadart walked a contiguous x1,x2,x3,x4,... run,
    which both rendered the arguments descriptor as a fourth argument (55 functions on the
    corpus binary) and dropped the real fourth argument, which lives in X5 (265 functions
    have X5 live on entry without X4)."""
    from jadart.expr import ARG_REGS
    assert "x4" not in ARG_REGS, "x4 is ARGS_DESC_REG, never an argument"
    assert ARG_REGS == ("x1", "x2", "x3", "x5", "x6", "x7"), ARG_REGS


def test_entry_arity_refuses_when_the_args_descriptor_is_live():
    """A function reading X4 on entry is being handed an arguments descriptor, which Dart
    passes exactly when the signature has optional or named parameters and therefore does
    NOT pass in registers. Counting instead of refusing produced a fabricated argument."""
    if not _capstone_available():
        _skip("  SKIP test_entry_arity_refuses_when_the_args_descriptor_is_live")
    from jadart.disasm import (load_instructions, disassemble_range, build_pool_map,
                               function_name_by_pc)
    from jadart.expr import entry_arity, ARG_REGS
    image, fr, _ = load_instructions(CLEAN)
    names, pool = function_name_by_pc(image, fr), build_pool_map(fr)
    seen = 0
    for cr in image.all_ranges:
        try:
            dis = disassemble_range(image, cr)
        except Exception:
            continue
        if not dis:
            continue
        k = entry_arity(_ann(image, dis, names, pool))
        if k is None:
            continue
        seen += 1
        assert k <= len(ARG_REGS), f"arity {k} exceeds the {len(ARG_REGS)} argument registers"
    assert seen > 1000, f"only {seen} functions reported a register arity"


def test_a_value_read_only_as_a_call_argument_is_live_up_to_the_call():
    # `bl` reads no register to the machine, so a value read only as a call's argument
    # was dead to liveness: a raw line overwriting a register it is spelled with did not
    # name it first, and `foo(x1, x1 + 1)` passed the new x1 plus one (#122). A call
    # whose arity is known reads the arguments it prints.
    from jadart.expr import lift_function

    def lift(rows, k):
        return [ln.strip() for ln in lift_function(
            [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows + [("ret", "")])],
            arity=lambda pc: k)]
    assert lift([("add", "x2, x1, #1"), ("csel", "x1, x4, x5, eq"), ("bl", "#0x100")],
                2) == ["var t0 = x1 + 1;", "csel x1, x4, x5, eq",
                       "return sub_0x100(x1, t0);"]
    # Arms that disagree on an argument give it a name at the join, where it printed
    # as a bare register.
    joined = [("mov", "x1, x6"), ("cbz", "x3, #0x10"), ("add", "x2, x1, #1"),
              ("b", "#0x14"), ("add", "x2, x1, #2"), ("bl", "#0x200")]
    assert lift(joined, 2) == ["var t0;", "if (x3 != 0) {", "t0 = x6 + 1;", "} else {",
                               "t0 = x6 + 2;", "}", "return sub_0x200(x6, t0);"]
    # A register the callee does not take is not read.
    assert lift(joined, 1) == ["return sub_0x200(x6);"]
    # An arm that loads x2 in an inner `if` whose join keeps no value for it ends with
    # x2 spelled as itself, as on entry. The name takes x2 in that arm, after the inner
    # `if`, and not from before the outer one, where it held something else. Either
    # arm of the inner `if` may be the one that loads it.
    # The first argument is no longer the entry x6: x6 is the call's to clobber, so the
    # arm that calls leaves the name the call declares for it and the join takes a phi
    # over the two. Main passed x6 where the callee may have left anything (#176).
    # The inner join has a name of its own now, so the arm ends holding that (#409).
    # The call in the first arm is handed the x2 the function came in with (#573).
    head = ["var t3;", "var t4 = x6;", "if (x3 != 0) {", "var x6_unknown;",
            "var t1 = sub_0x500(x6, x2);", "t3 = t1;", "t4 = x6_unknown;", "} else {"]
    tail = ["t3 = t2;", "}", "return sub_0x200(t4, t3);"]
    both = ["var t2;", "if (x4 != 0) {", "t2 = x5.field_0x8;", "} else {",
            "t2 = x5.field_0x10;", "}"]
    second = ["var t2 = x2;", "if (x4 == 0) {", "t2 = x5.field_0x10;", "}"]
    first = ["var t2 = x2;", "if (x4 != 0) {", "t2 = x5.field_0x8;", "}"]
    for then, other, inner in (
            (("ldur", "x2, [x5, #7]"), ("ldur", "x2, [x5, #0xf]"), both),
            (("add", "x7, x7, #1"), ("ldur", "x2, [x5, #0xf]"), second),
            (("ldur", "x2, [x5, #7]"), ("add", "x7, x7, #1"), first)):
        assert lift([("mov", "x1, x6"), ("cbz", "x3, #0x14"), ("bl", "#0x500"),
                     ("mov", "x2, x0"), ("b", "#0x24"), ("cbz", "x4, #0x20"), then,
                     ("b", "#0x24"), other, ("mov", "x1, x6"), ("bl", "#0x200")],
                    2) == head + inner + tail, (then, other)
    # The same holds for a value recomputed after the loss: `x1 + 1` from x1 loaded in
    # the inner `if` is spelled as the `x1 + 1` from before the outer one, and is not it.
    assert lift([("add", "x2, x1, #1"), ("cbz", "x3, #0x20"), ("cbz", "x4, #0x14"),
                 ("ldur", "x1, [x5, #7]"), ("b", "#0x18"), ("ldur", "x1, [x5, #0xf]"),
                 ("add", "x2, x1, #1"), ("b", "#0x24"), ("mov", "x2, x7"),
                 ("bl", "#0x200")], 2) == [
        "var t1 = x1;", "var t2;", "if (x3 != 0) {", "var t0;", "if (x4 != 0) {",
        "t0 = x5.field_0x8;", "} else {", "t0 = x5.field_0x10;", "}", "t1 = t0;",
        "t2 = t0 + 1;", "} else {", "t2 = x7;", "}", "return sub_0x200(t1, t2);"]


def test_a_function_that_reads_its_arguments_off_the_stack_has_no_register_arity():
    # entry_arity counted x1..xN live on entry and gave 0 for a function that reads its
    # arguments off the stack where it did not recognise the read, so a call to it
    # printed `_absSub()` over the five values it pushed (#144): a frameless function
    # reads them off SP, and one indexes them through FP.
    from jadart.expr import entry_arity, lift_function

    def arity(rows):
        return entry_arity([(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)])
    frame = [("stp", "x29, x30, [x15, #-0x10]!"), ("mov", "x29, x15")]
    assert arity([("ldr", "x0, [x15]"), ("ret", "")]) is None
    assert arity(frame + [("add", "x1, x29, w0, sxtw #2"), ("ldr", "x1, [x1, #0x28]"),
                          ("ret", "")]) is None
    # A frame's own slots off SP are not arguments, nor is a field read, nor a local
    # below FP read through an index.
    assert arity(frame + [("sub", "x15, x15, #0x10"), ("ldr", "x0, [x15, #8]"),
                          ("ldur", "x2, [x1, #7]"), ("ret", "")]) == 1
    assert arity(frame + [("add", "x3, x29, w2, sxtw #2"), ("ldur", "x3, [x3, #-8]"),
                          ("ret", "")]) == 0
    # One that takes registers too keeps their count, as `hash6` does.
    assert arity([("ldr", "x0, [x15]"), ("ldur", "x2, [x1, #7]"), ("ret", "")]) == 1
    # and a call to such a function prints what was pushed, all of it: a second push
    # that moves SP renames the first push's slots rather than dropping them, so the
    # three values pushed as two pushes stay the three-argument list (#147). The lost
    # third argument of `_setFlag` was main's.
    def call(rows):
        rows = rows + [("bl", "#0x100"), ("ret", "")]
        return [ln.strip() for ln in lift_function(
            [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)],
            arity=lambda pc: None)]
    assert call([("stp", "x6, x7, [x15, #-0x10]!")]) == ["return sub_0x100(x7, x6);"]
    assert call([("stp", "x6, x7, [x15, #-0x10]!"), ("str", "x5, [x15, #-8]!")]) == [
        "return sub_0x100(x7, x6, x5);"]


def test_registers_saved_round_a_call_are_not_its_arguments():
    # A slow path spills volatile registers before a runtime call and reloads them after.
    # The spill lands in the outgoing area exactly as a pushed argument does, so main read
    # it back as the call's argument list, `pool_0x2650.field_0x7(t4, t3)` for a saved
    # `stp x0, x1` (#147). A save is told from an argument by what the code does after the
    # call: a save is reloaded into the registers it came from, an argument is dropped
    # with the outgoing area. A call whose pushes are reloaded reads no stack arguments.
    from jadart.expr import lift_function

    def call(rows):
        rows = rows + [("ret", "")]
        return [ln.strip() for ln in lift_function(
            [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)],
            arity=lambda pc: None)]
    # x0 saved round the call and reloaded after: not an argument.
    # The call consumes the outgoing area, so the reload reads a slot the walk no longer
    # knows and names the read. It used to print `return x0`, right here because the entry
    # x0 is what was saved, but spelled exactly like a reload that had given up (#198).
    saved = call([("str", "x0, [x15, #-8]!"), ("mov", "x0, #0x46"), ("bl", "#0x100"),
                  ("ldr", "x0, [x15], #8")])
    assert saved == ["sub_0x100(...);", "var t0 = SP.field_0x0;", "return t0;"], saved
    # a pair saved with stp and reloaded with ldp, as 0x18d4e4 does. Only x0 is read
    # again, so only x0's half is named.
    pair = call([("stp", "x0, x1, [x15, #-0x10]!"), ("mov", "x0, #0x42"),
                 ("bl", "#0x100"), ("ldp", "x0, x1, [x15], #0x10")])
    assert pair == ["sub_0x100(...);", "var t0 = SP.field_0x0;", "return t0;"], pair
    # the same push with no reload after is a real argument and still reads.
    arg = call([("str", "x0, [x15, #-8]!"), ("bl", "#0x100")])
    assert arg == ["return sub_0x100(x0);"], arg
    # a push dropped with the outgoing area (add x15), not reloaded, is an argument too.
    dropped = call([("str", "x0, [x15, #-8]!"), ("bl", "#0x100"),
                    ("add", "x15, x15, #8")])
    assert dropped == ["return sub_0x100(x0);"], dropped


def test_a_call_handed_an_arguments_descriptor_lists_register_and_named_arguments():
    """#358: `removeViewInsets` printed `copyWith(NULL, NULL, NULL)` for a call that
    passes two arguments in x1 and x2, three more on the stack and a descriptor in x4
    naming those three. The callee reads x4, so its arity was not known, and what was
    pushed printed as the whole list. The descriptor counts them: `count - size` in
    registers, `size` words pushed, and the names with their positions."""
    pool = _pool_358(*_POOL_358)
    load = lambda off: [("ldr", f"x4, [x27, #{off:#x}]")]
    two = _callee_358(None, ("x1", "x2"), desc=True)
    none = _callee_358(None, (), desc=True)
    call = [("bl", "#0x100")]
    # the issue's shape
    assert _lift_358(_REGS_358 + _PUSH3_358 + load(0x10) + call, pool, two) == [
        "return sub_0x100(7, 9, left: NULL, top: NULL, right: NULL);"]
    # a callee that never reads its last register parameter: the caller wrote it
    assert _lift_358(_REGS_358 + _PUSH3_358 + load(0x10) + call, pool,
                     _callee_358(None, ("x1",), desc=True)) == [
        "return sub_0x100(7, 9, left: NULL, top: NULL, right: NULL);"]
    # everything in registers, nothing pushed
    assert _lift_358(_REGS_358 + load(0x48) + call, pool, two) == [
        "return sub_0x100(7, 9);"]
    # a generic call: nothing in a register, the type-argument vector pushed first
    assert _lift_358([("mov", "x0, #3"), ("stp", "x0, x1, [x15, #8]"),
                      ("str", "x22, [x15]")] + load(0x20) + call, pool, none) == [
        "return sub_0x100(x1, 3, onError: NULL);"]
    # before 3.4 everything is pushed, and a register written says nothing
    old = _callee_358(None, (), desc=True, convention="stack")
    assert _lift_358(_REGS_358 + [("stp", "x22, x1, [x15]")] + load(0x38) + call,
                     pool, old) == ["return sub_0x100(7, n: NULL);"]
    # a dispatch call: the receiver is argument zero and prints as the base. It
    # printed `x0.sel_0x40()`, the one argument dropped as the receiver.
    recv = [("mov", "x1, x0")]
    assert _lift_358(recv + [("str", "x22, [x15]")] + load(0x28) + _DISPATCH_358,
                     pool, two) == ["return x0.sel_0x40(colorSpace: NULL);"]
    assert _lift_358(recv + [("mov", "x2, #9"), ("str", "x22, [x15]")] + load(0x40)
                     + _DISPATCH_358, pool, two) == ["return x0.sel_0x40(9, NULL);"]


def test_a_call_with_no_descriptor_lists_every_register_it_is_handed_or_none():
    """#358, the same rule without a descriptor. A callee that reads x2 and not x1
    printed `f()`; one handed more registers than it reads printed the ones it reads;
    a dispatch call with its receiver in x1 printed the words pushed, less the first
    as the receiver, whatever it was."""
    call = [("bl", "#0x100")]
    # the registers run to the highest one read
    assert _lift_358(_REGS_358 + call, None, _callee_358(0, ("x2",))) == [
        "return sub_0x100(7, 9);"]
    # x2 is written for the call and the callee is not seen to read it
    assert _lift_358(_REGS_358 + call, None, _callee_358(1, ("x1",))) == [
        "return sub_0x100(...);"]
    # a word pushed for a callee that reads only registers
    assert _lift_358(_REGS_358 + [("str", "x22, [x15]")] + call, None,
                     _callee_358(2, ("x1", "x2"))) == ["return sub_0x100(...);"]
    # registers written for a callee that reads only the stack
    assert _lift_358(_REGS_358 + [("str", "x22, [x15]")] + call, None,
                     _callee_358(None)) == ["return sub_0x100(...);"]
    # a dispatch call: a register argument beside what is pushed
    recv = [("mov", "x1, x0")]
    assert _lift_358(recv + [("mov", "x2, #9"), ("str", "x22, [x15]")]
                     + _DISPATCH_358, None, _callee_358(None)) == [
        "return x0.sel_0x40(...);"]
    # ...and a first word pushed that is not the receiver
    assert _lift_358([("mov", "x9, #3"), ("stp", "x22, x9, [x15]")] + _DISPATCH_358,
                     None, _callee_358(None)) == ["return x1.sel_0x40(...);"]
    # before 3.4 a callee that reads no argument is still handed what was pushed, and
    # that is every argument: it printed `sub_0x100()`. Nothing pushed is no argument,
    # which passes on main.
    old = _callee_358(0, convention="stack")
    assert _lift_358(_REGS_358 + [("str", "x22, [x15]")] + call, None, old) == [
        "return sub_0x100(NULL);"]
    assert _lift_358(_REGS_358 + call, None, old) == ["return sub_0x100();"]
    # Guards, which pass on main. The receiver pushed first is left out of the list;
    # before 3.4 a register written is no argument; a call through a Code's entry
    # point is a stub's, with registers of its own (#280); and with no resolver the
    # list is what was pushed.
    assert _lift_358(recv + [("stp", "x22, x1, [x15]")] + _DISPATCH_358, None,
                     _callee_358(None)) == ["return x0.sel_0x40(NULL);"]
    assert _lift_358(_REGS_358 + [("str", "x22, [x15]")] + call, None,
                     _callee_358(None, convention="stack")) == [
        "return sub_0x100(NULL);"]
    assert _lift_358([("stp", "x22, x1, [x15]"), ("mov", "x1, #1"),
                      ("ldr", "x30, [x27, #0x80]"), ("ldur", "x30, [x30, #7]"),
                      ("blr", "x30")], None, _callee_358(None)) == [
        "return pool_0x80.field_0x8(x1, NULL);"]
    assert _lift_358(_REGS_358 + [("str", "x22, [x15]")] + call) == [
        "return sub_0x100(NULL);"]


def test_a_call_prints_no_list_with_an_argument_it_cannot_write():
    """#358, the review: a list is the call's only where each value in it is. `getOffset`
    printed `getOffsetY(this, a1)` for a call that also passes 0.0 in d0, to a callee
    that reads no V register on entry; `substring` printed `checkValidRange(x2, x2,
    ...)`, the incoming x2 and then what a join left in x2 under the same name; and a
    descriptor the VM made printed the one word both ways in agree on as the list."""
    pool = _pool_358(*_POOL_358)
    load = lambda off: [("ldr", f"x4, [x27, #{off:#x}]")]
    call = [("bl", "#0x100")]
    two = _callee_358(2, ("x1", "x2"))
    # a V register written for the call, the callee not seen to read one
    assert _lift_358(_REGS_358 + [("fmov", "d0, #1.0")] + call, None, two) == [
        "return sub_0x100(...);"]
    assert _lift_358(_REGS_358 + [("eor", "v0.16b, v0.16b, v0.16b")] + call, None,
                     two) == ["return sub_0x100(...);"]
    # ...and beside a descriptor that counts two in registers
    assert _lift_358(_REGS_358 + [("fmov", "d0, #1.0")] + load(0x48) + call, pool,
                     _callee_358(None, ("x1", "x2"), desc=True)) == [
        "return sub_0x100(...);"]
    # x1 is the incoming x2 and x2 what one way in loaded: one name, two values, and
    # no list, until the join had a name of its own (#409)
    lost = [("mov", "x1, x2"), ("cbz", "x0, #0xc"), ("ldur", "x2, [x9, #7]")]
    assert _lift_358(lost + call, None, two) == [
        "var t0 = x2;", "if (x0 != 0) {", "t0 = x9.field_0x8;", "}",
        "return sub_0x100(x2, t0);"]
    # ...and a word pushed out of that register is the name
    assert _lift_358(lost + [("str", "x2, [x15]")] + load(0x18) + call, pool,
                     _callee_358(None, (), desc=True))[-1] == "return sub_0x100(t0);"
    # a descriptor the VM made does not count: two more words pushed one way in only
    some = [("str", "x22, [x15]"), ("cbz", "x0, #0xc"), ("stp", "x22, x22, [x15, #8]")]
    assert _lift_358(some + load(0x18) + call, pool,
                     _callee_358(None, (), desc=True))[-1] == "return sub_0x100(...);"
    # what an earlier call left in x1 is no argument: it printed `var t0; sub_0x200(7);
    # return sub_0x100(t0);`, a read of a name nothing assigns
    assert _lift_358([("mov", "x1, #7"), ("bl", "#0x200")] + call, None,
                     _callee_358(1, ("x1",))) == [
        "sub_0x200(7);", "return sub_0x100(...);"]
    # Guards, which pass on main. The VM's descriptor over words this block pushed
    # lists them. A receiver pushed first and its register used again is the base,
    # off its slot, and the rest is the list (#377).
    assert _lift_358([("stp", "x22, x22, [x15]")] + load(0x18) + call, pool,
                     _callee_358(None, (), desc=True)) == [
        "return sub_0x100(NULL, NULL);"]
    assert _lift_358([("ldur", "x0, [x2, #-1]"), ("ubfx", "x0, x0, #0xc, #0x14"),
                      ("str", "x2, [x15, #8]"), ("ldr", "x2, [x27, #0x80]"),
                      ("str", "x2, [x15]"), ("add", "x30, x0, #0x40"),
                      ("ldr", "x30, [x21, x30, lsl #3]"), ("blr", "x30")], pool,
                     _callee_358(None))[-1] == "return x2.sel_0x40(pool_0x80);"


def test_the_rows_before_a_call_say_what_its_argument_registers_hold():
    """#358: `_call_sites`, the descriptor a call is handed and the argument
    registers written for it, and `_args_convention`, the releases that is read in."""
    from jadart.expr import _call_sites, _args_convention

    def sites(rows):
        return [v[:4] for v in _call_sites([(i * 4, mn, op, "") for i, (mn, op)
                                            in enumerate(rows)]).values()]
    assert sites([("mov", "x1, x0"), ("ldr", "x4, [x27, #0x58]"), ("bl", "#0x100"),
                  ("bl", "#0x100")]) == [(0x58, 0, False, 0), (None, -1, False, 0)]
    # a far slot, and a descriptor outlives a read of x4
    assert sites([("add", "x4, x27, #0x8, lsl #12"), ("ldr", "x4, [x4, #0x10]"),
                  ("mov", "x9, x4"), ("bl", "#0x100")]) == [(0x8010, -1, False, 0)]
    # anything else in x4 is not one, unless it was read: then it was a temporary
    assert sites([("mov", "w4, #1"), ("bl", "#0x100")]) == [(-1, -1, False, 0)]
    assert sites([("ldr", "x4, [x4, #0x10]"), ("bl", "#0x100")]) == [(-1, -1, False, 0)]
    assert sites([("mov", "x4, x0"), ("add", "x5, x4, #1"), ("bl", "#0x100")]) == [
        (None, 3, False, 0)]
    # a register read since it was written is not written for the call, nor is the
    # one the call goes through; a V register is its own class
    assert sites([("mov", "x2, x0"), ("ldur", "x3, [x2, #7]"), ("fmov", "d1, x0"),
                  ("blr", "x3")]) == [(None, -1, True, 0)]
    # the words the block stored off SP, a pair as two, counted again after a call
    assert sites([("stp", "x0, x1, [x15, #8]"), ("str", "x2, [x15]"),
                  ("stur", "x2, [x29, #-8]"), ("bl", "#0x100"),
                  ("str", "x0, [x15, #-8]!"), ("bl", "#0x100")]) == [
        (None, -1, False, 3), (None, -1, False, 1)]
    assert [_args_convention(v) for v in ("2.17.6", "2.18.6", "2.19.6", "3.3.4", "3.4.0",
                                          "3.13.0", "3.14.0", "", None)] == [
        None, "stack", "stack", "stack", "reg", "reg", None, None, None]


#: The 3.12 shape: two words pushed, the receiver at SP + 8, the pair the other way.
_NEW_427 = [("ldr", "x16, [x29, #0x10]"), ("stp", "x16, x0, [x15]"), ("mov", "x4, #0"),
            ("ldr", "x0, [x15, #8]"), ("add", "x16, x27, #1, lsl #12"),
            ("add", "x16, x16, #0xdc8"), ("ldp", "x30, x5, [x16]"), ("blr", "x30")]


def test_a_switchable_call_lists_its_pushed_arguments():
    """A switchable call sets x4 to 0 for the GC (EmitInstanceCallAOT), and x4 so
    written was taken for an arguments descriptor that could not be read: xeonjia's
    _defaultToEncodable printed `field_0x9(...)` where it had printed `field_0x9(t0)`,
    and the clean 3.12 fixture `pool_0x1dc8(...)`. The stub it reaches never reads x4,
    and a receiver read off the stack says every argument was pushed, as many as the
    load says. x5 is the CallSiteData the pair loaded, and no register argument."""
    pool = _pool_358(*_POOL_358)
    stack, reg = _callee_358(None, convention="stack"), _callee_358(None)
    one = ["var t0 = FP.field_0x10;", "return pool_0x48(t0);"]
    assert _lift_358(_SWITCH_427, pool, stack) == one
    assert _lift_358(_FAR_427, pool, stack) == [one[0], "return pool_0x1dc8(t0);"]
    assert _lift_358(_NEW_427, pool, reg) == [
        "var t0 = FP.field_0x10;", "return pool_0x1dc8(x0, t0);"]
    # the count is the receiver load's, near or far, in either order of the pair
    deep = [("stp", "x16, x16, [x15, #-0x10]!")] + [
        ("ldr", "x0, [x15, #0x10]") if r[1] == "x0, [x15]" else r for r in _SWITCH_427]
    assert _switch_427(_SWITCH_427) == [(1, 0)] == _switch_427(_FAR_427)
    assert _switch_427(_NEW_427) == [(2, 0)] and _switch_427(deep) == [(3, 0)]


def test_a_generic_switchable_call_lists_its_type_arguments_first():
    """A generic call pushes its type-argument vector first, so deepest, above the
    words the receiver load counts (SizeWithoutTypeArgs, dart_entry.h), and printed
    `...`: 176 of tsdm_client's 281 switchable calls. Its stores fill one word more
    than the load says, and the vector heads the list as `_desc_args` lists one."""
    pool = _pool_358(*_POOL_358)
    tav = [("ldr", "x17, [x29, #0x18]"), ("str", "x17, [x15, #-8]!")]
    old = tav[:1] + [("str", "x17, [x15, #0x10]")]
    for ar in (_callee_358(None, convention="stack"), _callee_358(None)):
        assert _lift_358(tav + _SWITCH_427, pool, ar) == [
            "var t0 = FP.field_0x18;", "var t1 = FP.field_0x10;",
            "return pool_0x48(t0, t1);"]
        assert _lift_358(old + _NEW_427, pool, ar)[-1] == (
            "return pool_0x1dc8(t0, x0, t1);")
    assert _switch_427(tav + _SWITCH_427) == [(1, 1)]
    assert _switch_427(old + _NEW_427) == [(2, 1)]


def test_the_resolver_keeps_the_registers_a_callee_handed_a_descriptor_reads():
    """#358: `entry_arity` declines for a function that reads x4, and a call handed
    a descriptor still has to know which argument registers that function reads."""
    from jadart.expr import _entry_read, StackArity
    rows = lambda rs: [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rs)]
    got = _entry_read(rows([("ldur", "w0, [x4, #0xf]"), ("ldur", "x9, [x1, #7]"),
                            ("ldur", "x9, [x3, #7]"), ("ret", "")]), False)
    assert got == (None, (), (("x1", "x3"), True, None))
    assert _entry_read(rows([("ldur", "x9, [x2, #7]"), ("ret", "")]), False) == (
        0, ("x2",), (("x2",), False, False))
    # only stack arguments: the V registers are looked at where asked
    stack = rows([("ldr", "x9, [x15]"), ("fadd", "d2, d0, d0"), ("ret", "")])
    assert _entry_read(stack, False) == (None, (), ((), False, None))
    assert _entry_read(stack, False, True) == (None, (), ((), False, True))
    six = _entry_read(rows([("ldur", f"x9, [{r}, #7]") for r in
                            ("x1", "x2", "x3", "x5", "x6", "x7")]
                           + [("ldr", "x9, [x15]"), ("ret", "")]), False)
    assert isinstance(six[0], StackArity) and six[2] == (six[1], False, six[0].fpu)


def test_a_call_to_a_function_that_takes_a_double_does_not_list_its_other_arguments():
    # Dart passes doubles in V0 to V5, apart from the x registers (kFpuRegistersForArgs).
    # entry_arity counted only the x registers, so a call to `f(Object a, double b)`,
    # which reads x1 and d0, printed `f(x1)`, and one to `lerp(double, double, double)`
    # printed its arguments as the fields its caller happened to pass in x1 and x2 (#155).
    # A register argument list cannot say where the doubles go, so such a callee declines.
    from jadart.expr import entry_arity, lift_function

    def arity(rows):
        return entry_arity([(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)])
    # reads x1 and a double in d0: no register list says where the double goes
    assert arity([("ldur", "x9, [x1, #7]"), ("fadd", "d2, d0, d0"), ("ret", "")]) is None
    # a double in d0 and nothing else, where main printed `()`
    assert arity([("fadd", "d2, d0, d0"), ("ret", "")]) is None
    # a later double argument, in d3
    assert arity([("ldur", "x9, [x1, #7]"), ("ldur", "x9, [x2, #7]"),
                  ("fadd", "d4, d3, d3"), ("ret", "")]) is None
    # one that reads a double before a write of it does take it; the zero idiom and a
    # write first do not
    assert arity([("eor", "v0.16b, v0.16b, v0.16b"), ("ret", "")]) == 0
    assert arity([("fmov", "d0, #1.0"), ("fadd", "d2, d0, d0"), ("ret", "")]) == 0
    # A `ret` that hands d0 back is not a double argument: a function reading only x1 and
    # returning its object in x0 writes neither d0 nor x0 and makes no call, so it has
    # the same bare `ret`. It keeps its register count. (Passes on main.)
    assert arity([("ldur", "x9, [x1, #7]"), ("ret", "")]) == 1
    assert arity([("ldur", "x0, [x1, #7]"), ("ret", "")]) == 1
    # but a real read of the double in the body, beside that `ret`, does count
    assert arity([("fcmp", "d0, #0.0"), ("b.eq", "#0x8"), ("ret", ""),
                  ("ret", "")]) is None

    def call(k):
        rows = [("mov", "x1, #5"), ("fmov", "d0, #1.0"), ("bl", "#0x100"), ("ret", "")]
        return [ln.strip() for ln in lift_function(
            [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)], arity=lambda pc: k)]
    # a callee that takes a double declines, and so does one that reads no V register
    # where the caller wrote one for the call: `sub_0x100(5)` left the double out (#358)
    assert call(None) == ["return sub_0x100(...);"]
    assert call(1) == ["return sub_0x100(...);"]


def test_a_call_to_a_function_with_register_and_stack_arguments_prints_both():
    # Past six arguments Dart passes the rest on the stack, the last at SP+0, and a callee
    # that reads both printed one part as the whole list: its registers, `hash6(t68, ...)`
    # over the seventh it pushed, or, framed, only what was pushed (#148).
    from jadart.expr import entry_arity, lift_function, StackArity

    def rows(body):
        return [(i * 4, mn, op, "") for i, (mn, op) in enumerate(body)]
    regs = [("add", "x0, x1, x2"), ("add", "x0, x0, x3"), ("add", "x0, x0, x5"),
            ("add", "x0, x0, x6"), ("add", "x0, x0, x7")]
    framed = entry_arity(rows([("stp", "x29, x30, [x15, #-0x10]!"), ("mov", "x29, x15")]
                              + regs + [("ldr", "x9, [x29, #0x18]"),
                                        ("ldr", "x8, [x29, #0x10]"),
                                        ("mov", "x15, x29"),
                                        ("ldp", "x29, x30, [x15], #0x10"), ("ret", "")]))
    assert isinstance(framed, StackArity) and (framed, framed.need) == (6, 2)
    frameless = entry_arity(rows(regs + [("ldr", "x8, [x15]"), ("ret", "")]))
    assert isinstance(frameless, StackArity) and (frameless, frameless.need) == (6, 1)
    assert not isinstance(entry_arity(rows(regs + [("ret", "")])), StackArity)

    def framed_with(body):
        return rows([("stp", "x29, x30, [x15, #-0x10]!"), ("mov", "x29, x15")] + regs
                    + body + [("mov", "x15, x29"), ("ldp", "x29, x30, [x15], #0x10"),
                              ("ret", "")])
    # A q load reads two slots; FP+8 is the return address, not an argument; and one
    # handed an arguments descriptor in x4 takes the stack convention, whatever it reads.
    wide = entry_arity(framed_with([("ldr", "q8, [x29, #0x10]")]))
    assert (wide, wide.need) == (6, 2)
    assert not isinstance(entry_arity(framed_with([("ldr", "x8, [x29, #8]")])),
                          StackArity)
    assert entry_arity(framed_with([("add", "x9, x4, x1"),
                                    ("ldr", "x8, [x29, #0x10]")])) is None
    # Read through an index computed from FP, how far up it reads is not known.
    via = entry_arity(rows(regs + [("add", "x9, x29, x0"), ("ldr", "x8, [x9, #0x18]"),
                                   ("ret", "")]))
    assert isinstance(via, StackArity) and via.need is None
    # Nor where the instruction cut stopped the function short: the part left out could
    # read higher.
    short = entry_arity(rows(regs + [("ldr", "x8, [x15]")]), cut=True)
    assert isinstance(short, StackArity) and short.need is None

    def call(arity, pushes):
        body = [("mov", f"{r}, #{n}") for n, r in enumerate(("x1", "x2", "x3", "x5",
                                                               "x6", "x7"), 1)]
        return [ln.strip() for ln in lift_function(
            rows(body + pushes + [("bl", "#0x100"), ("ret", "")]),
            arity=lambda pc: arity)]
    both = [("stp", "x10, x11, [x15]")]
    assert call(StackArity(6, 2), both)[0] == (
        "return sub_0x100(1, 2, 3, 4, 5, 6, x11, x10);")
    # The first stack arguments sit highest, so one the callee does not read is past
    # `need`, and all that was pushed is printed.
    assert call(StackArity(6, 2), both + [("str", "x12, [x15, #0x10]")])[0] == (
        "return sub_0x100(1, 2, 3, 4, 5, 6, x12, x11, x10);")
    # Fewer pushed than it reads, nothing pushed, or fewer registers than six, is not the
    # list, and nor is one beside a double handed over in a V register
    # (kFpuRegistersForArgs).
    assert call(StackArity(6, 2), [("str", "x10, [x15]")])[0] == "return sub_0x100(...);"
    assert call(StackArity(5, 2), both)[0] == "return sub_0x100(...);"
    assert call(StackArity(6, 2, True), both)[0] == "return sub_0x100(...);"
    assert call(StackArity(6, 0), [])[0] == "return sub_0x100(...);"
    assert call(via, both)[0] == "return sub_0x100(...);"
    assert call(short, both)[0] == "return sub_0x100(...);"
    # A callee whose arity is not asked for takes what was pushed, as before.
    assert [ln.strip() for ln in lift_function(rows(both + [("bl", "#0x100"),
                                                           ("ret", "")]))][0] == (
        "return sub_0x100(x11, x10);")
    # One that reads only registers does not read what was pushed, so where they are not
    # known nor is its list: 3.4.4's `contains` printed `contains(0)`.
    lone = rows([("mov", "x1, #5"), ("str", "xzr, [x15]"), ("bl", "#0x100"), ("ret", "")])
    assert [ln.strip() for ln in lift_function(lone, arity=lambda pc: 2)][0] == (
        "return sub_0x100(...);")
    handed = entry_arity(rows(regs + [("fadd", "d0, d1, d2"), ("ldr", "x8, [x15]"),
                                      ("ret", "")]))
    zeroed = entry_arity(rows(regs + [("eor", "v1.16b, v1.16b, v1.16b"),
                                      ("fmov", "d0, d1"), ("ldr", "x8, [x15]"),
                                      ("ret", "")]))
    assert handed.fpu and not zeroed.fpu and not frameless.fpu
    assert entry_arity(rows(regs + [("cbz", "x1, #0x20"), ("fadd", "d2, d0, d0"),
                                    ("ldr", "x8, [x15]"), ("ret", "")])).fpu
    # Each of V0 to V5 is an argument register, and V6 is not.
    for r in ("d0", "d1", "d2", "d3", "d4", "d5", "d6"):
        got = entry_arity(rows(regs + [("fmov", f"d7, {r}"), ("ldr", "x8, [x15]"),
                                       ("ret", "")]))
        assert got.fpu == (r != "d6"), r
    # A `ret` no call and no write to x0 can come before hands back d0, the argument
    # (#127's `Curve.transform`); one after a write to x0 returns in x0.
    keep = [("add", "x8, x1, x2"), ("add", "x8, x8, x3"), ("add", "x8, x8, x5"),
            ("add", "x8, x8, x6"), ("add", "x8, x8, x7"), ("ldr", "x9, [x15]")]
    assert entry_arity(rows(keep + [("ret", "")])).fpu
    assert not entry_arity(rows(keep + [("mov", "x0, x9"), ("ret", "")])).fpu
    # A pair reads two slots, and a double the function writes before it reads it, on
    # every path, was not handed to it. A framed function's own outgoing slots are not
    # its arguments.
    pair = entry_arity(rows(regs + [("ldp", "x8, x9, [x15]"), ("ret", "")]))
    assert (pair, pair.need) == (6, 2)
    own = entry_arity(rows(regs + [("fmov", "d0, #1.0"), ("cbz", "x1, #0x24"),
                                   ("fadd", "d2, d0, d0"), ("ldr", "x8, [x15]"),
                                   ("ret", "")]))
    assert isinstance(own, StackArity) and not own.fpu
    assert not isinstance(entry_arity(rows(
        [("stp", "x29, x30, [x15, #-0x10]!"), ("mov", "x29, x15")] + regs
        + [("str", "x8, [x15]"), ("ldr", "x9, [x15]"), ("mov", "x15, x29"),
           ("ldp", "x29, x30, [x15], #0x10"), ("ret", "")])), StackArity)
    import pickle
    back = pickle.loads(pickle.dumps(StackArity(6, 2, True)))
    assert (back, back.need, back.fpu) == (6, 2, True)
    # ...and a call printed `...` reads no register of its own (Lifter._call_reads).
    from jadart import expr as E
    for k in (StackArity(5, 1), StackArity(6, 1, True), StackArity(6, None)):
        lifter = E.Lifter({}, arity=lambda pc: k)
        assert lifter._call_reads([(0, "bl", "#0x100", "")]) == {}
    assert E.Lifter({}, arity=lambda pc: StackArity(6, 1))._call_reads(
        [(0, "bl", "#0x100", "")]) == {0: E._reg_mask(E.ARG_REGS)}
    # An address computed from FP and then overwritten reads no argument through it: a
    # `sync*` method that takes only `this` would print `_childrenInPaintOrder(...)`.
    assert not isinstance(entry_arity(rows(
        [("stp", "x29, x30, [x15, #-0x10]!"), ("mov", "x29, x15"),
         ("ldur", "x2, [x1, #7]"), ("add", "x0, x29, w1, sxtw #2"),
         ("ldur", "x0, [x0, #-8]"),
         ("ldur", "w3, [x0, #0x17]"), ("mov", "x15, x29"),
         ("ldp", "x29, x30, [x15], #0x10"), ("ret", "")])), StackArity)
    # The arity resolver tells entry_arity where the cut stopped a range short. It
    # decodes, so it needs capstone, and the rest of this test does not.
    if not _capstone_available():
        return
    import struct
    from jadart import versions
    from jadart.disasm import InstrImage, CodeRange, MAX_INSNS
    from jadart.expr import make_arity_resolver
    # add x0, x1, x2; add x0, x0, x3 / x5 / x6 / x7; ldr x8, [x15]; then nops, ret
    head = [0x8B020020, 0x8B030000, 0x8B050000, 0x8B060000, 0x8B070000, 0xF94001E8]
    for pad, need in ((0, 1), (MAX_INSNS, None)):
        words = head + [0xD503201F] * pad + [0xD65F03C0]
        cr = CodeRange(pc_offset=0, size=4 * len(words), owner_ref=-1)
        image = InstrImage(text=b"".join(struct.pack("<I", w) for w in words), pcs=[0],
                           first_code=0, code_ranges={}, all_ranges=[cr],
                           arch=versions.Arch("arm64", 8, True))
        got = make_arity_resolver(image)(0)
        assert isinstance(got, StackArity) and (got, got.need) == (6, need), pad


def test_a_w_reload_of_a_w_save_of_an_argument_is_cut_to_32_bits():
    """`stur w1; ldur w2` printed `x1` for w2, all 64 bits of x1, where `mov w2, w1`
    prints `x1.toUnsigned(32)`: the load is 4 bytes into a w register (#498)."""
    body, got = _w_field([("stur", "w1, [x29, #-8]"), ("ldur", "w2, [x29, #-8]"),
                          ("stur", "x2, [x3, #15]")])
    assert got == "x1.toUnsigned(32)", body


# `await` and the async return (#462).

_AWAIT = "  ; -> _iso_stub_AwaitStub"


def test_an_await_prints_what_it_waits_for_and_names_what_it_hands_back():
    # `sub_0x157418();` said neither that the function waits there nor for what (#462).
    # The stub takes the awaited value in x0 and hands back in x0 what it completed
    # with, which gets a name where a later row reads it.
    field = ("ldur", "x0, [x1, #0xf]")
    done = [("mov", "x0, x22"), ("b", "#0x400", _RETURN_ASYNC)]
    assert _async_lift([field, ("bl", "#0x200", _AWAIT)] + done) == [
        "await x1.field_0x10;", "return NULL;"]
    assert _async_lift([field, ("bl", "#0x200", _AWAIT), ("ldur", "x0, [x0, #0xf]"),
                        ("b", "#0x400", _RETURN_ASYNC)]) == [
        "var t0 = await x1.field_0x10;", "return t0.field_0x10;"]
    assert _async_lift([field, ("bl", "#0x200", _AWAIT), ("mov", "x1, x0"),
                        ("bl", "#0x500"), ("b", "#0x400", _RETURN_ASYNC)],
                       arity=lambda pc: 1) == [
        "var t0 = await x1.field_0x10;", "return sub_0x500(t0);"]
    # The result is never folded into the row that reads it, as a call's is: `await`
    # binds looser than the `.field` after it, and `await f().x` waits for another
    # thing. The call it waits for is folded into it, which binds tighter.
    assert _async_lift([("bl", "#0x300"), ("bl", "#0x200", _AWAIT)] + done) == [
        "await sub_0x300(...);", "return NULL;"]
    assert _async_lift([("bl", "#0x300"), ("bl", "#0x200", _AWAIT),
                        ("add", "x0, x0, #2"), ("b", "#0x400", _RETURN_ASYNC)]) == [
        "var t0 = sub_0x300(...);", "var t1 = await t0;", "return t1 + 2;"]
    # An operand that binds looser than `await` is bracketed.
    assert _async_lift([("add", "x0, x1, x2"), ("bl", "#0x200", _AWAIT),
                        ("ret", "")]) == ["var t0 = await (x1 + x2);", "return t0;"]
    assert _async_lift([("mov", "x0, x22"), ("bl", "#0x200", _AWAIT), ("ret", "")]) == [
        "var t0 = await NULL;", "return t0;"]
    # A register the walk holds no value for is not printed as what is awaited.
    assert _async_lift([("bl", "#0x200", _AWAIT), ("ret", "")]) == [
        "var t0 = await ...;", "return t0;"]
    # The other await stub takes the value in the same register.
    checked = "  ; -> _iso_stub_AwaitWithTypeCheckStub"
    assert _async_lift([field, ("bl", "#0x200", checked), ("ret", "")]) == [
        "var t0 = await x1.field_0x10;", "return t0;"]
    # And a stub that is not one of the two is the call it was.
    assert _async_lift([field, ("bl", "#0x200", "  ; -> _iso_stub_YieldAsyncStarStub"),
                        ("ret", "")]) == ["return YieldAsyncStar(...);"]


def _stack_lift(rows, frame=True, **kw):
    """(lines, stack_read) of `rows` lifted, inside a frame of 0x20 bytes unless
    `frame` is False, and ended by a `ret` (#420)."""
    from jadart.expr import lift_function
    pro = [("stp", "x29, x30, [x15, #-0x10]!"), ("mov", "x29, x15"),
           ("sub", "x15, x15, #0x20")] if frame else []
    epi = [("mov", "x15, x29"), ("ldp", "x29, x30, [x15], #0x10")] if frame else []
    rows = [*pro, *rows, *epi, ("ret", "")]
    body = lift_function([(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)], **kw)
    return [ln.strip() for ln in body], body.stack_read


def test_a_stack_argument_reads_as_its_parameter():
    """An argument the caller pushed was read as a bare frame slot, `ldr x0, [x29,
    #0x10]` as `FP.field_0x10`, where the snapshot states how many parameters there are
    and so which slot holds which (#420). With those slots named, each read prints the
    parameter's name, the first parameter at the highest slot. A store to a slot, or FP
    escaping into another register, keeps every slot bare: the name would outlive the
    value. A word read is not the argument and keeps its spelling, and so does a slot
    read off SP, which nothing here maps to a parameter."""
    lift, st = _stack_lift, {0x18: "a0", 0x10: "a1"}
    assert lift([("ldr", "x0, [x29, #0x10]"), ("ldr", "x1, [x29, #0x18]"),
                 ("add", "x0, x0, x1")], stack=st) == (
        ["var t0 = a1;", "var t1 = a0;", "return t0 + t1;"], ("a0", "a1"))
    assert lift([("ldp", "x1, x0, [x29, #0x10]"), ("add", "x0, x0, x1")], stack=st) == (
        ["var t0 = a1;", "var t1 = a0;", "return t1 + t0;"], ("a0", "a1"))
    assert lift([("ldr", "x0, [x29, #0x18]")], stack=st)[1] == ("a0",)
    for rows in ([("str", "x2, [x29, #0x10]"), ("ldr", "x0, [x29, #0x18]")],
                 [("add", "x2, x29, #0x10"), ("ldr", "x0, [x29, #0x18]")],
                 [("mov", "x2, x29"), ("ldr", "x0, [x29, #0x18]")]):
        got = lift(rows, stack=st)
        assert got[1] == () and "var t0 = FP.field_0x18;" in got[0], (rows, got)
    assert lift([("ldur", "w0, [x29, #0x10]")], stack=st) == (
        ["var t0 = FP.field_0x10;", "return t0;"], ())
    got = lift([("ldr", "x0, [x15, #0x18]")], frame=False, stack=st)
    assert got[0][0] == "var t0 = SP.field_0x18;", got
    assert lift([("ldr", "x0, [x29, #0x18]")])[0][0] == "var t0 = FP.field_0x18;"
    if not _capstone_available():
        _skip("test_a_stack_argument_reads_as_its_parameter (no capstone)")
    # On the fixture: _ffi_resolver_function takes three, and its implicit closure four,
    # the closure first, both on the stack (ffi_resolver at 0x138f54, the wrapper at
    # 0x2f5ff8). A signature with optional parameters, or a generic one, declines.
    from jadart.branches import row_kinds
    from jadart.disasm import annotate, disassemble_range, load_instructions
    from jadart.expr import lift_function, make_arity_resolver
    from jadart.program import EntryNames
    image, fr, hdr = load_instructions(CLEAN)
    entry = EntryNames(image, fr, hdr.epoch, make_arity_resolver(image))
    by_pc = {cr.pc_offset: cr for cr in image.all_ranges}
    want = {0x24d4: ({0x20: "a0", 0x18: "a1", 0x10: "a2"}, "a0, a1, a2"),
            0x1bf578: ({0x28: "a0", 0x20: "a1", 0x18: "a2", 0x10: "a3"},
                       "a0, a1, a2, a3")}
    for pc, (names, header) in want.items():
        cr = by_pc[pc]
        assert entry.stack(cr) == names, (hex(pc), entry.stack(cr))
        dis = disassemble_range(image, cr)
        body = lift_function(annotate(dis, {}, {}, kinds=row_kinds(image, dis)),
                             stack=entry.stack(cr))
        assert entry.params(cr, body) == header, (hex(pc), entry.params(cr, body))
        assert not any("FP.field_0x" in ln for ln in body), body
    assert entry.stack(by_pc[0x1050]) == {} and entry.stack(by_pc[0x25a0]) == {}


def test_a_stack_argument_is_named_only_where_its_slot_still_holds_it():
    """A stack argument was named where its slot no longer held what the caller pushed
    (#420). The runtime writes a parameter's slot back when it unwinds to a catch entry,
    so the catch section read it as `var t4 = a1;`: a read in code a catch entry reaches
    keeps its frame spelling. A store through SP onto the slot, a q store at FP + 8
    over it, a read once the frame is torn down, or no frame at all keeps every slot
    bare, as does a read past the slots the count names: the count is not this code's."""
    lift, st = _stack_lift, {0x18: "a0", 0x10: "a1"}
    epi = [("mov", "x15, x29"), ("ldp", "x29, x30, [x15], #0x10"), ("ret", "")]
    lines, read = lift([("ldr", "x0, [x29, #0x18]"), *epi, ("sub", "x15, x29, #0x20"),
                        ("ldr", "x0, [x29, #0x10]")], stack=st)
    assert read == ("a0",) and "var t0 = a0;" in lines, lines
    assert "var t1 = FP.field_0x10;" in lines and "a1" not in str(lines), lines
    for rows, kw in (([("str", "x1, [x15, #0x30]")], {}),
                     ([("str", "q0, [x29, #8]")], {}),
                     ([("mov", "x3, x15"), ("str", "x1, [x3, #0x30]")], {}),
                     ([("ldr", "x1, [x29, #0x20]")], {}),
                     ([], {"frame": False})):
        lines, read = lift([*rows, ("ldr", "x0, [x29, #0x10]")], stack=st, **kw)
        assert read == () and any("FP.field_0x10" in ln for ln in lines), (rows, lines)
    lines, read = lift([*epi[:2], ("ldr", "x0, [x29, #0x10]")], frame=False, stack=st)
    assert read == (), lines
    lines, read = lift([("stp", "x29, x30, [x15, #-0x10]!"), ("mov", "x29, x15"),
                        *epi[:2], ("ldr", "x0, [x29, #0x10]")], frame=False, stack=st)
    assert read == () and "a1" not in str(lines), lines


def test_a_call_that_hands_back_two_values_reads_the_second_as_a_field_of_it():
    """A function returning a record of two fields hands them back unboxed, the first
    in x0 and the second in x1 (kPairOfTagged). The call named x0 only, and x1 took
    the name a register the call destroyed is given: `var t0;` with no value, read
    on the next line. The call keeps one name and the two read as its fields, `.$1`
    and `.$2`, where a row past it reads x1 before anything writes it (#502)."""
    got = _lift_502("bl CALL\nmov x3, x1\nstur x3, [x20, #23]\nret\n")
    assert got == ["var t0 = foo(...);", "x20.field_0x18 = t0.$2;",
                   "return t0.$1;"], got
    assert not _unset_502(got), got
    # Both read: one name, two fields.
    got = _lift_502("bl CALL\nmov x3, x1\nmov x4, x0\nstur x3, [x20, #23]\n"
                    "stur x4, [x20, #31]\nmov x0, x22\nret\n")
    assert got == ["var t0 = foo(...);", "x20.field_0x18 = t0.$2;",
                   "x20.field_0x20 = t0.$1;", "return NULL;"], got
    # Only the second read: the name is still given, and folds into its one reader.
    got = _lift_502("bl CALL\nstur x1, [x20, #23]\nmov x0, x22\nret\n")
    assert got == ["x20.field_0x18 = foo(...).$2;", "return NULL;"], got
    # A call through x1 reads it before it calls.
    got = _lift_502("bl CALL\nblr x1\nret\n")
    assert got == ["var t0 = foo(...);", "return t0.$2(...);"], got
    # The rows are read as arm64 spells x1, so another target's call is not asked.
    import types
    from jadart.expr import ARM32, Lifter, use_target
    with use_target(ARM32):
        assert not Lifter._two(types.SimpleNamespace(callees=None), None)


def test_a_function_that_hands_on_a_callees_two_values_returns_the_call():
    """Two values a callee handed back and this function hands straight on are the
    callee's record, `return t0;`, which folds into the call. Swapped, they are two
    (#502)."""
    both = _pair_502({0x1000, 0x9000})
    assert _lift_502("bl CALL\nret\n", both) == ["return foo(...);"]
    # The `ret` of a function that hands back two reads x1, and that is the read
    # that says a callee nothing else speaks for handed it back.
    assert _lift_502("bl CALL\nret\n", _pair_502({0x1000})) == ["return foo(...);"]
    got = _lift_502("bl CALL\nret\n", _pair_502({0x1000}, ()))
    assert got == ["var x1_unknown;", "var t1 = foo(...);",
                   "return (t1, x1_unknown);"], got
    got = _lift_502("bl CALL\nmov x5, x0\nmov x0, x1\nmov x1, x5\nret\n", both)
    assert got == ["var t0 = foo(...);", "return (t0.$2, t0.$1);"], got


def test_a_function_with_no_ret_hands_back_no_second_value():
    """A function that never returns is followed by code that is not its continuation,
    so a read of x1 after a call to it is no second value. One with a `ret`, read the
    same way, hands back two (#502)."""
    _needs_capstone()
    import types
    from jadart.disasm import CodeRange
    from jadart.expr import make_return_resolver

    def bl(pc, to):
        return 0x94000000 | (((to - pc) >> 2) & 0x3FFFFFF)
    RET, NOP, BRK, MOV_X3_X1 = 0xD65F03C0, 0xD503201F, 0xD4200000, 0xAA0103E3
    words = [NOP] * 0x100
    for at, w in ((0x00, BRK), (0x04, NOP),                           # A, no `ret`
                  (0x40, bl(0x40, 0x00)), (0x44, MOV_X3_X1), (0x48, RET),   # calls A
                  (0x80, NOP), (0x84, RET),                           # B
                  (0xc0, bl(0xc0, 0x80)), (0xc4, MOV_X3_X1), (0xc8, RET)):  # calls B
        words[at // 4] = w
    made_up = types.SimpleNamespace(
        arch=None, text=b"".join(w.to_bytes(4, "little") for w in words),
        all_ranges=[CodeRange(0x00, 8, -1), CodeRange(0x40, 12, -1),
                    CodeRange(0x80, 8, -1), CodeRange(0xc0, 12, -1)])
    res = make_return_resolver(made_up)
    assert not res.may_pair(0x00) and not res.pair(0x00)
    assert res.may_pair(0x80) and res.pair(0x80)
    # With a snapshot, a range a Function owns is a function's, and so is one with no
    # Code object, which a build keeps for anything but a function. A range something
    # else owns is a stub's.
    fr = types.SimpleNamespace(functions=[(7, 0, 0, 0)])
    made_up.all_ranges[2] = CodeRange(0x80, 8, 7)
    res = make_return_resolver(made_up, fr)
    assert res.pair(0x80) and res.may_pair(0xc0)
    made_up.all_ranges[2] = CodeRange(0x80, 8, 9)
    res = make_return_resolver(made_up, fr)
    assert not res.may_pair(0x80) and not res.pair(0x80)
    # A Function the build dropped and kept the code of leaves a Smi of its class id
    # as the owner, so that range is a function's too. A Smi of another class id is
    # what a dropped owner of another kind leaves.
    spans = [(30, 40, 5, "ClassCid"), (40, 50, 7, "FunctionCid")]
    fr = types.SimpleNamespace(functions=[(7, 0, 0, 0)], smi_values={21: 7, 22: 5},
                               spans=spans)
    made_up.all_ranges[2] = CodeRange(0x80, 8, 21)
    assert make_return_resolver(made_up, fr).pair(0x80)
    made_up.all_ranges[2] = CodeRange(0x80, 8, 22)
    assert not make_return_resolver(made_up, fr).may_pair(0x80)
    # The four bytes of a `ret` across two words are no `ret`.
    words[0x80 // 4:0x88 // 4] = [0x03C0201F, 0xD503D65F]
    made_up.text = b"".join(w.to_bytes(4, "little") for w in words)
    assert RET.to_bytes(4, "little") in made_up.text[0x80:0x88]
    assert not make_return_resolver(made_up).may_pair(0x80)


def test_a_call_whose_x4_holds_no_descriptor_lists_its_register_arguments():
    """`_queueFromTimeoutEvent` keeps a local in x4 across a static call that takes
    two registers, and the call printed `remove(...)` where it had printed `remove(t3,
    t4)`. x4 written anywhere but from a descriptor's pool slot was taken for an
    arguments descriptor that could not be read. The compiler loads one only for a
    callee whose prologue reads it, and a callee that never reads x4 before it writes
    it cannot see what x4 holds: the call is one handed none, and lists its registers
    as such a call does (#426)."""
    from jadart.expr import StackArity
    pool = _pool_358(*_POOL_358)
    two, call = _callee_358(2, ("x1", "x2")), [("bl", "#0x100")]
    regs = "return sub_0x100(7, 9);"
    # the issue's shape, and x4 written from a register or by arithmetic
    assert _lift_358(_local_x4_426(_REGS_358), pool, two) == [regs]
    assert _lift_358(_REGS_358 + [("mov", "x4, x0")] + call, pool, two) == [regs]
    assert _lift_358(_REGS_358 + [("add", "x4, x22, #0x10")] + call, pool, two) == [regs]
    # a pool slot that holds an Array and no descriptor
    assert _lift_358(_REGS_358 + [("ldr", "x4, [x27, #0x30]")] + call, pool, two) == [
        regs]
    # x4 written before the argument registers
    assert _lift_358([("ldur", "x4, [x29, #-0x10]")] + _REGS_358 + call, pool,
                     two) == [regs]
    # a callee of no argument, and one that reads x2 and never x1
    assert _lift_358(_local_x4_426([]), pool, _callee_358(0, ())) == [
        "return sub_0x100();"]
    assert _lift_358(_local_x4_426(_REGS_358), pool, _callee_358(0, ("x2",))) == [
        regs]
    # all six registers and a word pushed
    six = [("mov", f"{r}, #{j}") for j, r in enumerate(("x1", "x2", "x3", "x5", "x6",
                                                        "x7"))]
    assert _lift_358(_local_x4_426(six + [("str", "x22, [x15]")]), pool, _callee_358(
        StackArity(6, 1, False), ("x1", "x2", "x3", "x5", "x6", "x7"))) == [
        "return sub_0x100(0, 1, 2, 3, 4, 5, NULL);"]
    # before 3.4: what was pushed
    assert _lift_358(_local_x4_426([("str", "x22, [x15]")]), pool,
                     _callee_358(0, (), convention="stack")) == [
        "return sub_0x100(NULL);"]


def test_a_test_of_bit_4_of_a_call_that_hands_back_a_bool_reads_as_the_bool():
    """A test of bit 4 of what a direct call handed back is a test of a Bool where
    the callee's code hands one back on every way out, which the return resolver
    says (`bools`, asked with the selectors, whose operator == hands back one too).
    Where it does not, or no resolver is at hand, the bit stays. The negation is
    the `!` of the value where the `if` is turned round for an empty arm as well,
    and not `!(!t0)`, and the result `eor #0x10` flipped is the negation. A call
    to a function named operator == hands back a bool, and is bracketed under a
    `!`. A register that holds the result Smi-tagged holds no Bool, negated or not
    (#361)."""
    asked = []

    def returns(pc):
        return None

    def bools(pc, selectors=None):
        asked.append((pc, selectors))
        return pc == 0x9000
    returns.bools = bools
    src = """
        bl CALL
        tbz w0, #4, L1
        stur x2, [x20, #0x83]
        L1:
        mov x0, x22
        ret
    """
    assert _lift_361(src, returns=returns, selectors={0x8: "=="})[1] == (
        "if (!foo(...)) {"), asked
    assert asked and all(a == (0x9000, {0x8: "=="}) for a in asked), asked
    assert _lift_361(src)[1] == "if ((foo(...) >> 4) & 1 != 0) {"
    # `eor #0x10` of the result is its negation, and reads as that.
    flipped = src.replace("bl CALL", "bl CALL\neor x0, x0, #0x10")
    assert _lift_361(flipped, returns=returns)[1] == "if (foo(...)) {"
    assert "& 1 != 0) {" in _lift_361(flipped.replace("x0, x0", "x0, x1"),
                                      returns=returns)[1]
    # A function named operator == hands back a bool whatever its code shows.
    rows = _rows_485(src)
    rows[0] = ("bl", "#0x9000", "  ; -> ==")
    assert _lift_noted(rows)[1] == "if (!(==(...))) {"
    tagged = src.replace("bl CALL", "bl CALL\nsbfiz x0, x0, #1, #0x1f")
    assert "& 1 != 0) {" in _lift_361(tagged, returns=returns)[1]
    tagged = src.replace("bl CALL", "bl CALL\neor x0, x0, #0x10\nsbfiz x0, x0, #1, #0x1f")
    assert "& 1 != 0) {" in _lift_361(tagged, returns=returns)[1]
    returns.bools = lambda pc, selectors=None: False
    assert _lift_361(src, returns=returns)[1] == "if ((foo(...) >> 4) & 1 != 0) {"
    returns.bools = bools
    # The store is on the way the branch takes, so the `if` is turned round.
    flip = """
        bl CALL
        tbz w0, #4, L1
        b L2
        L1:
        stur x2, [x20, #0x83]
        L2:
        mov x0, x22
        ret
    """
    assert _lift_361(flip, returns=returns)[1] == "if (foo(...)) {"
    assert _lift_361(flip.replace("tbz", "tbnz"), returns=returns)[1] == (
        "if (!foo(...)) {")


def _bool_returns_361(src, eq=frozenset()):
    from jadart.expr import bool_returns
    return bool_returns(_noted_509(_rows_485(src), 0x1000), eq)


#: A frame of 0x10 bytes, true spilled to its slot at FP - 8, `%s` between the spill
#: and the reload, and the reload returned.
_SPILL_361 = """
    stp x29, x30, [x15, #-0x10]!
    mov x29, x15
    sub x15, x15, #0x10
    add x0, x22, #0x20
    stur x0, [x29, #-8]
    %s
    ldur x0, [x29, #-8]
    mov x15, x29
    ldp x29, x30, [x15], #0x10
    ret
"""


#: SP is not yet, or no longer, 0x10 below FP, and a store off it lands on another word
#: than the slot at the same offset: before the frame is set, before SP moves below FP,
#: and past the frame's pop.
_BEFORE_361 = """
    add x0, x22, #0x20
    str x0, [x15]
    stp x29, x30, [x15, #-0x10]!
    mov x29, x15
    sub x15, x15, #0x10
    ldur x0, [x29, #-0x10]
    mov x15, x29
    ldp x29, x30, [x15], #0x10
    ret
"""
_BETWEEN_361 = """
    stp x29, x30, [x15, #-0x10]!
    mov x29, x15
    add x0, x22, #0x20
    stur x0, [x29, #-8]
    str x3, [x15, #-8]
    sub x15, x15, #0x10
    ldur x0, [x29, #-8]
    mov x15, x29
    ldp x29, x30, [x15], #0x10
    ret
"""
#: The frame's address handed on before true is spilled, and a call that may write
#: the slot through it.
_HANDED_361 = """
    stp x29, x30, [x15, #-0x10]!
    mov x29, x15
    sub x15, x15, #0x10
    str x29, [x20, #7]
    add x0, x22, #0x20
    stur x0, [x29, #-8]
    bl CALL
    ldur x0, [x29, #-8]
    mov x15, x29
    ldp x29, x30, [x15], #0x10
    ret
"""
#: SP 0x10 or 0x18 below FP by the way in, and a store at SP + 8.
_JOINED_361 = """
    stp x29, x30, [x15, #-0x10]!
    mov x29, x15
    sub x15, x15, #0x10
    add x0, x22, #0x20
    stur x0, [x29, #-8]
    %s
    str x3, [x15, #8]
    ldur x0, [x29, #-8]
    mov x15, x29
    ldp x29, x30, [x15], #0x10
    ret
"""
_AFTER_361 = """
    stp x29, x30, [x15, #-0x10]!
    mov x29, x15
    sub x15, x15, #0x10
    stur x1, [x29, #-8]
    add x0, x22, #0x20
    mov x15, x29
    str x0, [x15, #8]
    ldur x0, [x29, #-8]
    ldp x29, x30, [x15], #0x10
    ret
"""


def test_a_function_returns_a_bool_where_its_code_hands_one_back_on_every_way():
    """What `bools` reads a callee by (#361): x0 at every `ret` is true or false,
    an `add` off NULL, moved, selected, negated by `eor #0x10`, reloaded from the
    spill slot it was stored to, or handed back by a call through the table to
    operator ==; or it is what a direct call handed back, which the answer then
    rests on. SP is followed as it moves, so a store off it lands on the word it
    does. A way that hands back null, an `add` off any register but NULL, a
    stub's result or a call's result through a register; a Bool spilled or
    reloaded as 32 bits; a slot a store, through an index, of 32 bits, off SP
    where SP is not known or with a writeback that cannot be read, may have
    written over; a slot of a frame whose address is handed on, or read
    once FP has moved; a block no edge reaches that hands back anything else, as
    a catch entry may; and a branch out of the function are each no proof."""
    two = "cbz x1, L\nadd x0, x22, #0x20\nret\nL:\nadd x0, x22, #0x30\nret\n"
    assert _bool_returns_361(two) == frozenset()
    assert _bool_returns_361("cmp x1, x2\nadd x16, x22, #0x20\nadd x0, x22, #0x30\n"
                             "csel x0, x16, x0, eq\nret\n") == frozenset()
    assert _bool_returns_361("add x2, x22, #0x30\neor x1, x2, #0x10\nmov x0, x1\n"
                             "ret\n") == frozenset()
    assert _bool_returns_361("cbz x1, L\nadd x0, x22, #0x20\nret\nL:\nbl CALL\n"
                             "ret\n") == frozenset({0x9000})
    for one, other in (("bl CALL", "add x0, x22, #0x20"),
                       ("add x0, x22, #0x20", "bl CALL")):
        got = _bool_returns_361(f"cbz x1, L\n{one}\nb J\nL:\n{other}\nJ:\nret\n")
        assert got == frozenset({0x9000}), (one, other)
    for between in ("bl CALL", "str x3, [x15]", "cmp x15, x16", "str x3, [x15, #-8]!",
                    "str x3, [x15], #8\nstr x5, [x15, #8]"):
        assert _bool_returns_361(_SPILL_361 % between) == frozenset(), between
    # A stack check's slow path runs back into the body with every register kept.
    check = "add x0, x22, #0x20\n" + _CHECK_509 + "ret\nLS:\nbl SOVF\nb LB\n"
    assert _bool_returns_361(check) == frozenset()
    table = "ldur x9, [x1, #-1]\nubfx x9, x9, #0xc, #0x14\nadd x30, x9, #0x40\n" \
            "ldr x30, [x21, x30, lsl #3]\nblr x30\nret\n"
    assert _bool_returns_361(table, frozenset({0x40})) == frozenset()
    for src in (two.replace("#0x30", "#0x28"),
                "cbz x1, L\nadd x0, x22, #0x20\nret\nL:\nmov x0, x22\nret\n",
                "add x0, x22, #0x20\nmov w0, w0\nret\n", "add x0, x5, #0x20\nret\n",
                "add x0, x22, #0x20\nbl TTS\nret\n",
                _SPILL_361.replace("stur x0, [x29, #-8]", "stur w0, [x29, #-8]") % "",
                _SPILL_361.replace("ldur x0, [x29, #-8]", "ldur w0, [x29, #-8]") % "",
                _SPILL_361 % "str x3, [x15], x4",
                "add x1, x22, #0x20\neor x0, x2, #0x10\nret\n",
                "add x16, x22, #0x20\ncsel x0, x16, x2, eq\nret\n",
                "add x0, x22, #0x20\nblr x5\nret\n",
                "add x1, x22, #0x20\nbl CALL\nmov x0, x1\nret\n",
                "cbz x1, L\nmov x0, x22\nb J\nL:\nadd x0, x22, #0x20\nJ:\nret\n",
                "cbz x1, L\nadd x0, x22, #0x20\nb J\nL:\nmov x0, x22\nJ:\nret\n",
                "cbz x1, L\nadd x0, x22, #0x20\nret\nL:\nb #0x9000\n",
                "cbz x1, L\nadd x0, x22, #0x20\nret\nL:\nbr x5\n",
                "mov x0, x1\nret\n", "add x0, x22, #0x20\nbrk #0\n",
                _SPILL_361.replace("ldur x0, [x29, #-8]", "ldur x0, [x29, #-0x10]"),
                *(_SPILL_361 % between for between in (
                    "str x3, [x15, #8]", "stur w3, [x29, #-4]", "str x3, [x29, x4]",
                    "add x2, x15, #0x10\nbl CALL", "str x29, [x1, #7]\nbl CALL",
                    "str x3, [x15, #8]!", "str x3, [x15], #8\nstr x5, [x15]",
                    "sub x15, x15, #8\nstr x3, [x15, #0x10]", "mov x29, x15")),
                _BEFORE_361, _BETWEEN_361, _AFTER_361, _HANDED_361,
                _HANDED_361.replace("str x29, [x20, #7]", "stp x29, x30, [x20, #7]"),
                _JOINED_361 % "cbz x1, J\nsub x15, x15, #8\nJ:",
                _JOINED_361 % "cbz x1, K\nb J\nK:\nsub x15, x15, #8\nJ:",
                _SPILL_361 % "str x3, [x29, #-0x10]!",
                _SPILL_361 % "mov x15, x29\nldp x29, x30, [x15], #0x10",
                "add x0, x22, #0x20\nstr x0, [x15]\nldr x0, [x29]\nret\n",
                # A block no edge reaches, as a catch entry is, which may return or
                # run into a `ret` with anything in x0.
                "add x0, x22, #0x20\nret\nmov x0, x22\nret\n",
                "add x0, x22, #0x20\nb J\nsub x15, x29, #0x10\nmov x0, x22\nJ:\nret\n",
                table):
        assert _bool_returns_361(src) is None, src


def test_a_call_hands_back_a_bool_only_through_a_finite_chain_of_calls():
    """`bools` asks each direct call a callee's answer rests on in turn (#361). A
    call that comes back round to one being asked about is a no, a proof that
    would read past _BOOL_DEPTH calls is a no, a chain of a thousand calls is
    not followed to its end, a call into the middle of a range reads the code
    from there, and each answer is the same whatever was asked before it."""
    _needs_capstone()
    import types
    from jadart.disasm import CodeRange
    from jadart.expr import make_return_resolver, _BOOL_DEPTH
    ret, true, false, null, nop = (0xD65F03C0, 0x910082C0, 0x9100C2C0, 0xAA1603E0,
                                   0xD503201F)

    def bl(at, to):
        return 0x94000000 | (((to - at) >> 2) & 0x3FFFFFF)

    def cbz(at, to):                    # cbz x1
        return 0xB4000000 | ((((to - at) >> 2) & 0x7FFFF) << 5) | 1
    fns = {0x00: lambda a: [bl(a, 0x40), ret],
           0x40: lambda a: [cbz(a, a + 12), true, ret, false, ret],
           0x80: lambda a: [bl(a, a), ret],
           0xc0: lambda a: [cbz(a, a + 12), true, ret, null, ret],
           0x100: lambda a: [cbz(a, a + 12), true, ret, bl(a + 12, 0x140), ret],
           0x140: lambda a: [bl(a, 0x100), ret],
           0x180: lambda a: [null, ret, true, ret]}
    chain = [0x200 + 0x10 * k for k in range(_BOOL_DEPTH + 1)]
    long = [0x400 + 0x10 * k for k in range(1000)]
    for at, to in zip(long, long[1:] + [0x40]):
        fns[at] = (lambda to: lambda a: [bl(a, to), ret])(to)
    for at, to in zip(chain, chain[1:] + [0x40]):
        fns[at] = (lambda to: lambda a: [bl(a, to), ret])(to)
    words = [nop] * (long[-1] // 4 + 4)
    ranges = []
    for at, f in fns.items():
        got = f(at)
        words[at // 4:at // 4 + len(got)] = got
        ranges.append(CodeRange(at, 4 * len(got), -1))
    image = types.SimpleNamespace(
        arch=None, text=b"".join(w.to_bytes(4, "little") for w in words),
        all_ranges=ranges, symbol_names={}, code_ranges={}, data=b"")
    res = make_return_resolver(image)
    assert [res.bools(pc) for pc in (0x00, 0x40, 0x80, 0xc0, 0x100, 0x140)] == [
        True, True, False, False, False, False]
    # A call to an entry past the start of a range runs the code from there on.
    assert res.bools(0x188) and not res.bools(0x180)
    want = [False] + [True] * (len(chain) - 1)
    res = make_return_resolver(image)
    assert [res.bools(pc) for pc in chain] == want
    res = make_return_resolver(image)
    assert [res.bools(pc) for pc in reversed(chain)] == want[::-1]
    assert not res.bools(long[0])


def test_a_call_handed_a_double_lists_it_where_the_order_of_its_arguments_is_known():
    """A call that wrote a double into a V register printed `...` for its whole list:
    `solveToInt` hands `_findResultByJ` three doubles in d0 to d2 and printed
    `_findResultByJ(...)`. From 3.4 each argument goes in the next register of its own
    class, the doubles in v0 up in the order of the list, so where nothing but the
    receiver is in an x register the list is known: a static callee's is its doubles,
    an instance one's its receiver and then its doubles. They run to the highest V
    register the callee reads, as the x registers do (#408)."""
    static, inst = _double_408((), ("d0",), False), _double_408(("x1",), ("d0",), True)
    one = [("fmov", "d0, #1.0"), ("bl", "#0x100")]
    assert _lift_358(one, None, static) == ["return sub_0x100(1.0);"]
    # the VM's 0.0, and a double the caller computed or loaded
    assert _lift_358([("eor", "v0.16b, v0.16b, v0.16b"), ("bl", "#0x100")], None,
                     static) == ["return sub_0x100(0.0);"]
    assert _lift_358([("scvtf", "d0, x3"), ("bl", "#0x100")], None, static) == [
        "return sub_0x100(x3.toDouble());"]
    assert _lift_358([("ldur", "d0, [x3, #7]"), ("bl", "#0x100")], None, static) == [
        "return sub_0x100(x3.field_0x8);"]
    # two doubles, in order, and a callee that reads only the second of them
    two = [("fmov", "d1, #2.0"), ("fmov", "d0, #1.0"), ("bl", "#0x100")]
    assert _lift_358(two, None, _double_408((), ("d0", "d1"), False)) == [
        "return sub_0x100(1.0, 2.0);"]
    assert _lift_358(two, None, _double_408((), ("d1",), False)) == [
        "return sub_0x100(1.0, 2.0);"]
    # the receiver first, whether or not the callee reads it
    assert _lift_358([("mov", "x1, x5")] + one, None, inst) == [
        "return sub_0x100(x5, 1.0);"]
    assert _lift_358([("mov", "x1, x5")] + one, None, _double_408((), ("d0",), True)) == [
        "return sub_0x100(x5, 1.0);"]
    # the call reads the double: a load of it is named before a store overwrites it
    assert _lift_358([("ldur", "d0, [x3, #7]"), ("stur", "x9, [x3, #7]"),
                      ("bl", "#0x100")], None, static) == [
        "var t0 = x3.field_0x8;", "x3.field_0x8 = x9;", "return sub_0x100(t0);"]
    # a d0 handed on as a call left it is that call's result, and gets a name
    assert _lift_358([("ldur", "d0, [x3, #7]"), ("bl", "#0x200"), ("bl", "#0x100")],
                     None, static) == ["var t0 = sub_0x200(x3.field_0x8);",
                                       "return sub_0x100(t0);"]
    # the function's own double, read back from where it kept it
    assert _lift_358([("stur", "d0, [x29, #-8]"), ("ldur", "d0, [x29, #-8]"),
                      ("bl", "#0x100")], None, static) == ["return sub_0x100(d0);"]


def test_a_call_handed_a_double_declines_where_the_order_of_its_arguments_is_not_known():
    """The other side of #408. Nothing says where a double sits among the arguments in
    x registers past the receiver: `f(Object a, double b)` and `f(double b, Object a)`
    both have `a` in x1 and `b` in d0. So a callee that reads such an x register, or one
    the caller wrote one for, declines, and so does one where it is not known whether
    it takes a receiver, which is every range an obfuscated build kept no Function for.
    A V register the caller wrote past the last one the callee reads is a double it
    does not read or no argument, and which is not said. A callee that reads no V
    register at all keeps its decline: `computeDryLayout` zeroes v0 before `deflate`,
    which reads x1 and x2 and no double, and the zero may be an argument nothing reads
    (#408). Passes on main, where every one of them declines."""
    no = ["return sub_0x100(...);"]
    one = [("fmov", "d0, #1.0"), ("bl", "#0x100")]
    x1 = [("mov", "x1, x5")]
    # an x argument past the receiver: read, or written for the call
    assert _lift_358(one, None, _double_408(("x1",), ("d0",), False)) == no
    assert _lift_358(x1 + one, None, _double_408(("x1",), ("d0",), False)) == no
    assert _lift_358(x1 + one, None, _double_408((), ("d0",), False)) == no
    assert _lift_358(x1 + [("mov", "x2, #3")] + one, None,
                     _double_408(("x1", "x2"), ("d0",), True)) == no
    assert _lift_358(x1 + [("mov", "x2, #3")] + one, None,
                     _double_408(("x1",), ("d0",), True)) == no
    # a receiver not known
    assert _lift_358(x1 + one, None, _double_408(("x1",), ("d0",), None)) == no
    assert _lift_358(one, None, _double_408((), ("d0",), None)) == no
    # a V register written past the callee's, and a word pushed it does not read
    assert _lift_358([("fmov", "d1, #2.0")] + one, None,
                     _double_408((), ("d0",), False)) == no
    assert _lift_358([("str", "x22, [x15]")] + one, None,
                     _double_408((), ("d0",), False)) == no
    # a callee that reads the stack or x4, or whose V registers are not listed
    assert _lift_358(one, None, _callee_358(None, (), fpu=True)) == no
    assert _lift_358(one, None, _double_408((), True, False)) == no
    assert _lift_358(one, None, _callee_358(None, (), desc=True)) == no
    # the shape of computeDryLayout: a zero, and a callee that reads no V register
    deflate = [("eor", "v0.16b, v0.16b, v0.16b"), ("ldur", "x1, [x29, #-0x10]"),
               ("mov", "x2, x3"), ("bl", "#0x100")]
    assert _lift_358(deflate, None, _callee_358(2, ("x1", "x2"))) == no
    # a d0 a call destroyed in another block prints as the one the function was
    # handed, and so does one a vector write the walk does not follow left
    assert _lift_358([("ldur", "d0, [x3, #7]"), ("bl", "#0x200"), ("b", "#0xc"),
                      ("bl", "#0x100")], None, _double_408((), ("d0",), False))[-1] == (
        no[0])
    assert _lift_358([("frecpe", "v0.2d, v1.2d"), ("bl", "#0x100")], None,
                     _double_408((), ("d0",), False))[-1] == no[0]
    # and so does one a call in this block destroyed, its result taken in x0
    assert _lift_358([("ldur", "d0, [x3, #7]"), ("bl", "#0x200"), ("mov", "x9, x0"),
                      ("bl", "#0x100")], None, _double_408((), ("d0",), False))[-1] == (
        no[0])
    # before 3.4 a V register carries no argument
    stack = _double_408((), ("d0",), False)
    stack.convention = "stack"
    assert _lift_358(one, None, stack) == no


def test_a_double_handed_to_a_call_is_one_the_lifter_holds_as_a_double():
    """A V register the walk holds no double for reads as its bare name, and in the
    printed body that is the double the function was handed. A call that lists
    doubles printed that name for a lane of a vector, a q register loaded whole, or a
    vector operation the walk does not follow: `ldur q1, [x3, #0xf]; mov v0.d[0],
    v1.d[0]` passes lane 0 of the Float64x2 at x3 and printed `f(d1)`. A double is
    listed where it is one the walk holds, or the bare name of a double handed in that
    the register still holds on every way in, moved there or kept in a frame slot and
    read back; otherwise the call prints `...`, as it did before #408."""
    static, two = _double_408((), ("d0",), False), _double_408((), ("d0", "d1"), False)
    inst = _double_408(("x1",), ("d0",), True)
    no = "return sub_0x100(...);"
    lane = [("ldur", "q1, [x3, #0xf]"), ("mov", "v0.d[0], v1.d[0]"), ("bl", "#0x100")]
    assert _lift_358(lane, None, static)[-1] == no
    assert _lift_358([("mov", "x1, x5")] + lane, None, inst)[-1] == no
    assert _lift_358([("frecpe", "v1.2d, v2.2d"), ("fmov", "d0, d1"), ("bl", "#0x100")],
                     None, static)[-1] == no
    assert _lift_358([("ldr", "q1, [x3, #0xf]"), ("mov", "v0.16b, v1.16b"),
                      ("bl", "#0x100")], None, static)[-1] == no
    assert _lift_358([("ldur", "d0, [x3, #7]"), ("ldr", "q0, [x4]"), ("bl", "#0x100")],
                     None, static)[-1] == no
    assert _lift_358([("ldur", "q2, [x3, #0xf]"), ("mov", "v1.d[0], v2.d[1]"),
                      ("fmov", "d0, #1.0"), ("bl", "#0x100")], None, two)[-1] == no
    assert _lift_358([("ldur", "q1, [x3, #0xf]"), ("mov", "v0.s[0], v1.s[0]"),
                      ("fcvt", "d0, s0"), ("bl", "#0x100")], None, static)[-1] == no
    # an x register's bits, and a double a call destroyed, moved on
    assert _lift_358([("mov", "v0.d[0], x3"), ("bl", "#0x100")], None, static)[-1] == no
    assert _lift_358([("ldur", "d1, [x3, #7]"), ("bl", "#0x200"), ("fmov", "d0, d1"),
                      ("bl", "#0x100")], None, static)[-1] == no
    assert _lift_358([("bl", "#0x200"), ("fmov", "d0, d1"), ("bl", "#0x100")], None,
                     static)[-1] == no
    assert _lift_358([("stur", "d0, [x29, #-8]"), ("ldur", "d0, [x29, #-8]"),
                      ("bl", "#0x200"), ("mov", "x9, x0"), ("bl", "#0x100")], None,
                     static)[-1] == no
    # a double handed in, moved to another register and kept in a slot across a call
    swap = [("mov", "v31.16b, v1.16b"), ("mov", "v1.16b, v0.16b"),
            ("mov", "v0.16b, v31.16b"), ("stur", "d1, [x29, #-8]"), ("bl", "#0x200"),
            ("ldur", "d0, [x29, #-8]"), ("bl", "#0x100")]
    assert _lift_358(swap, None, static) == ["sub_0x200(d1);", "return sub_0x100(d0);"]
    assert _lift_358([("mov", "v0.16b, v1.16b"), ("bl", "#0x100")], None, static) == [
        "return sub_0x100(d1);"]


def test_a_call_handed_a_double_declines_where_an_x_register_may_carry_an_argument():
    """#408's other way to leave an argument out. A callee that hands x1 on to a call
    it makes, and never reads it, reads no x register by its own rows, and was taken
    for one of doubles only; and an x register the caller wrote on another way into
    the call was not looked at. Both are arguments the list would leave out. What a
    callee hands on is `_handed_on`: what its calls read before it writes them, a
    direct call what its target reads, a leaf runtime call d0 and d1, and an indirect
    one x1 and each register below the highest written for it."""
    from jadart.expr import _handed_on
    one = [("fmov", "d0, #1.0"), ("bl", "#0x100")]
    no = "return sub_0x100(...);"
    fwd = _double_408((), ("d0",), False)
    fwd.forwards = lambda pc: ("x1", "d0")
    assert _lift_358(one, None, fwd)[-1] == no
    fwd.forwards = lambda pc: ("d0", "d1")
    assert _lift_358(one, None, fwd)[-1] == no
    fwd.forwards = lambda pc: ("d0",)
    assert _lift_358(one, None, fwd) == ["return sub_0x100(1.0);"]
    # written on another way in
    assert _lift_358([("mov", "x1, x5"), ("cbz", "x3, #0xc")] + one, None,
                     _double_408((), ("d0",), False))[-1] == no
    assert _lift_358([("mov", "x1, x5"), ("mov", "x2, #3"), ("cbz", "x3, #0x10")] + one,
                     None, _double_408(("x1",), ("d0",), True))[-1] == no
    rows = lambda rs: [(i * 4, mn, op, "")
                       for i, (mn, op) in enumerate(rs + [("ret", "")])]
    two = lambda t: ("x1", "x2")
    assert _handed_on(rows([("bl", "#0x200")]), two) == ("x1", "x2")
    assert _handed_on(rows([("mov", "x2, #1"), ("bl", "#0x200")]), two) == ("x1",)
    every = ("x1", "x2", "x3", "x5", "x6", "x7", "d0", "d1", "d2", "d3", "d4", "d5")
    assert _handed_on(rows([("bl", "#0x200")]), lambda t: None) == every
    # a leaf runtime call, a pushed list, and an indirect call with x3 written
    assert _handed_on(rows([("ldr", "x16, [x26, #0x748]"), ("blr", "x16")]), two) == (
        "d0", "d1")
    assert _handed_on(rows([("str", "x0, [x15]"), ("blr", "x30")]), two) == ()
    assert _handed_on(rows([("mov", "x3, #1"), ("blr", "x30")]), two) == ("x1", "x2")


def test_what_a_callee_hands_on_does_not_hang_on_which_call_was_lifted_first():
    """#408: what a callee hands on to its own calls is followed three calls down, and
    was kept by the callee's address alone. Worked out under a call to `f`, where
    `g` sits three calls down and the chain under it was cut, the answer for `g`
    left out the x1 that `g` hands on to a function two calls below it that reads
    it; a later call to `g` itself took it, and printed `sub_0x1300(1.0)` where the
    machine passes x1 too. Lifted first, the same call printed `sub_0x1300(...)`.
    An answer is kept by the depth it was worked out at."""
    import types
    import jadart.disasm as D
    from jadart.expr import lift_function, make_arity_resolver
    code = {0x1000: [("fadd", "d0, d0, d0"), ("bl", "#0x1100"), ("ret", "")],
            0x1100: [("bl", "#0x1200"), ("ret", "")],
            0x1200: [("bl", "#0x1300"), ("ret", "")],
            0x1300: [("fadd", "d0, d0, d0"), ("bl", "#0x1400"), ("ret", "")],
            0x1400: [("bl", "#0x1500"), ("ret", "")],
            0x1500: [("ldur", "x2, [x1, #7]"), ("ret", "")]}
    was = D.disassemble_range, D.truncated_by
    D.disassemble_range = lambda image, cr: [(cr.pc_offset + 4 * i, m, o) for i, (m, o)
                                             in enumerate(code[cr.pc_offset])]
    D.truncated_by = lambda cr, dis: None
    try:
        def resolver():
            ranges = [types.SimpleNamespace(pc_offset=pc, size=0x100, owner_ref=pc)
                      for pc in code]
            ar = make_arity_resolver(types.SimpleNamespace(
                all_ranges=ranges, epoch=types.SimpleNamespace(dart="3.4.0")))
            ar.receiver = lambda pc: False
            return ar

        def lift(target, ar):
            rows = [(0, "fmov", "d0, #1.0", ""), (4, "bl", f"#{target:#x}", ""),
                    (8, "ret", "", "")]
            return [ln.strip() for ln in lift_function(rows, None, arity=ar)]
        alone = lift(0x1300, resolver())
        ar = resolver()
        lift(0x1000, ar)
        assert alone == lift(0x1300, ar) == ["return sub_0x1300(...);"]
    finally:
        D.disassemble_range, D.truncated_by = was


def test_guard_a_register_a_way_back_hands_on_lost_is_not_the_entry_s():
    """A guard (#504). The goto back to the loop's head hands x19 on with no value any
    walk names. Dropped to bare at the head, the count would start from the x19 the
    function came in with, where an arm64 CPU counts down from x3 & 3, and 8 of 24
    entry states disagreed. With `x3 & 3` read under the label, the goto back ran the
    line again and the count started over (#589). The way in from the entry sets the
    label's name to it above the label, and the goto sets it to a value nobody knows."""
    got = _lift_485("and x19, x3, #3\nL3:\ncbz x19, L4\nsub x19, x19, #1\nL5:\n"
                    "cbz x25, L6\ncbz x23, L8\nbl CALL\ncbnz x0, L2\nb L4\nL8:\n"
                    "tbz w25, #1, L2\nb L5\nL6:\nb L3\nL4:\nret\nL2:\nmov x0, x3\n")
    assert got[got.index("while (true) {") - 3:][:3] == [
        "t0 = x3 & 3;", "L_0x1004:", "var t1 = t0;"], got
    assert got[-2:] == ["t0 = x19_unknown;", "goto L_0x1004;"], got
    assert "var x19_unknown;" in got
    assert not any(re.search(r"\bx19\b", ln) for ln in got), got
    assert sum("x3 & 3" in ln for ln in got) == 1, got


def test_receiver_against_argument_reads_whole():
    """`inSameErrorZone` compares its receiver with its argument, `cmp w1, w2`: the
    identity test of two tagged values in a compressed heap, `this == x2` (#416)."""
    _needs_capstone()
    src = "cmp w1, w2\nb.ne L\nmov x0, #1\nret\nL:\nmov x0, #2\nret\n"
    got = _lift_415(src, receiver={"x1": "this"})
    assert "if (this == x2) {" in got, got


def test_a_call_handed_a_double_lists_it_in_the_order_its_callee_signature_gives():
    """Where the callee kept its signature it says where each double sits among the x
    arguments: each parameter that may be a double goes in the next V register and
    every other in the next x register, the receiver in x1 first. Where as many may
    be doubles as the callee reads V registers, each of them is one, and the list is
    known. `MediaQueryData.fromView` hands `Size./(double)` its receiver in x1 and the
    ratio in d0 and printed `/(...)` (#408)."""
    one = [("mov", "x1, x5"), ("fmov", "d0, #1.0"), ("bl", "#0x100")]
    assert _lift_358(one, None, _signed_408(("x1",), ("d0",), False,
                                            (False, ("x", "d")))) == [
        "return sub_0x100(x5, 1.0);"]
    assert _lift_358(one, None, _signed_408(("x1",), ("d0",), False,
                                            (False, ("d", "x")))) == [
        "return sub_0x100(1.0, x5);"]
    inst = _signed_408(("x1", "x2"), ("d0",), True, (True, ("d", "x")))
    assert _lift_358([("mov", "x2, x6")] + one, None, inst) == [
        "return sub_0x100(x5, 1.0, x6);"]
    # Each class has its own six (ComputeCallingConvention's two allocators), and
    # nothing caps the two together: a receiver, a double and five more take x1 to x7
    # and d0, all of them in registers.
    seven = [("mov", f"x{r}, #{r}") for r in (1, 2, 3, 5, 6, 7)] + [
        ("fmov", "d0, #1.0"), ("bl", "#0x100")]
    xs = ("x1", "x2", "x3", "x5", "x6", "x7")
    assert _lift_358(seven, None, _signed_408(xs, ("d0",), True, (
        True, ("d", "x", "x", "x", "x", "x")))) == [
        "return sub_0x100(1, 1.0, 2, 3, 5, 6, 7);"]
    # ...and a seventh x one is pushed, which the registers do not show
    assert _lift_358(seven, None, _signed_408(xs, ("d0",), True, (
        True, ("d", "x", "x", "x", "x", "x", "x")))) == ["return sub_0x100(...);"]
    # a V register past the list is no argument: the signature counts them all
    assert _lift_358([("fmov", "d1, #2.0")] + one, None, _signed_408(
        ("x1",), ("d0",), False, (False, ("x", "d")))) == ["return sub_0x100(x5, 1.0);"]
    # the call reads the double: a load of it is named before a store overwrites it
    static = _signed_408((), ("d0",), False, (False, ("d",)))
    assert _lift_358([("ldur", "d0, [x3, #7]"), ("stur", "x9, [x3, #7]"),
                      ("bl", "#0x100")], None, static) == [
        "var t0 = x3.field_0x8;", "x3.field_0x8 = x9;", "return sub_0x100(t0);"]
    # a d0 handed on as a call left it is that call's result, and gets a name
    assert _lift_358([("ldur", "d0, [x3, #7]"), ("bl", "#0x200"), ("bl", "#0x100")],
                     None, static) == ["var t0 = sub_0x200(x3.field_0x8);",
                                       "return sub_0x100(t0);"]


def test_a_double_written_for_a_callee_whose_signature_takes_none_is_no_argument():
    """`computeDryLayout` zeroes v0 before `deflate`, which reads no V register, and
    the zero may be a double nothing reads: an override can ignore its double. Where
    the callee's signature declares no parameter a double can be passed in, it is no
    argument and the list is the x registers. One that declares such a parameter, or
    no signature, keeps `...`, and `deflate` kept none: the clean fixture still prints
    `deflate(...)` there (#408)."""
    deflate = [("eor", "v0.16b, v0.16b, v0.16b"), ("mov", "x1, x5"),
               ("mov", "x2, x3"), ("bl", "#0x100")]
    ar = _callee_358(2, ("x1", "x2"))
    ar.params = lambda pc: (False, ("x", "x"))
    assert _lift_358(deflate, None, ar) == ["return sub_0x100(x5, x3);"]
    ar.params = lambda pc: (False, ("x", "d"))
    assert _lift_358(deflate, None, ar) == ["return sub_0x100(...);"]
    ar.params = lambda pc: None
    assert _lift_358(deflate, None, ar) == ["return sub_0x100(...);"]


def test_a_double_written_for_a_call_the_vm_descriptor_puts_on_the_stack_is_no_argument():
    """A descriptor that is a base object counts every argument on the stack, so a V
    register written for the call is none of them. A closure call is always one: its
    target unknown to ComputeCallingConvention, nothing goes in a register, and the
    doubles `_computeSizes` loads into d0 and d1 before `blr x2` are its own, read
    back after it. It printed `a2.field_0x20(...)` (#408)."""
    pool = _pool_358(*_POOL_358)
    shape = [("stp", "x3, x0, [x15, #8]"), ("str", "x5, [x15]"),
             ("ldur", "d0, [x9, #7]"), ("fmov", "d1, #1.0"),
             ("ldr", "x4, [x27, #0x18]"), ("ldur", "x2, [x0, #0x1f]"), ("blr", "x2")]
    got = _lift_358(shape, pool, _callee_358(None))
    assert got[-1] == "return x0.field_0x20(x0, x3, x5);", got
    # an x register written for it is still read as the descriptor's contradiction
    got = _lift_358([("mov", "x1, #7")] + shape, pool, _callee_358(None))
    assert got[-1].endswith("(...);"), got
    # a descriptor that counts arguments in registers leaves no room for a double
    got = _lift_358([("mov", "x1, #7"), ("mov", "x2, #9"), ("fmov", "d0, #1.0"),
                     ("ldr", "x4, [x27, #0x48]"), ("bl", "#0x100")], pool,
                    _callee_358(None, ("x1", "x2"), desc=True))
    assert got == ["return sub_0x100(...);"], got


def test_a_store_above_a_switchable_calls_pushes_is_not_its_type_arguments():
    """A generic call pushes its type-argument vector before the arguments, so a store to
    the word above them made after them is a spill to the frame slot there, and the call
    does not take it. It was listed first, `pool_0x1dc8(x9, x1, x2)` (#579)."""
    pool = _pool_358(*_POOL_358)
    push = [("str", "x1, [x15, #-8]!"), ("str", "x2, [x15, #-8]!")]
    late = push + [("str", "x9, [x15, #0x10]")]
    first = [("str", "x9, [x15, #-8]!")] + push
    both = [("stp", "x1, x9, [x15, #-0x10]!"), push[1]]
    for ar in (_callee_358(None, convention="stack"), _callee_358(None)):
        for rows, args in ((late, "x1, x2"), (first, "x9, x1, x2"),
                           (both, "x9, x1, x2")):
            assert _lift_358(rows + _NEW_427[2:], pool, ar)[-1] == (
                f"return pool_0x1dc8({args});"), rows
    assert _switch_427(late + _NEW_427[2:]) == [(2, -1)]
    assert _switch_427(first + _NEW_427[2:]) == [(2, 1)] == _switch_427(
        both + _NEW_427[2:])
    # Into room made ahead, as 3.12 does it: by the order of the stores as well.
    at = {"x9": ("str", "x9, [x15, #0x10]"), "x1": ("str", "x1, [x15, #8]"),
          "x2": ("str", "x2, [x15]")}
    for order, lead in (("x9 x1 x2", 1), ("x9 x2 x1", 1), ("x1 x9 x2", -1),
                        ("x1 x2 x9", -1)):
        rows = [at[r] for r in order.split()] + _NEW_427[2:]
        assert _switch_427(rows) == [(2, lead)], order


def test_an_indirect_call_that_hands_back_two_values_reads_as_both():
    """x1 read after a call through a register is the second value the callee hands back,
    as it is after a direct one (#502) or one through the dispatch table. It printed
    `return t1 + t0;`, t0 declared and never set. A stub called through a Code object
    off the pool, or through the thread, keeps registers a Dart function does not, so
    x1 after one is no second value (#583)."""
    enter = "stp x29, x30, [x15, #-16]!\nmov x29, x15\n"
    leave = "mov x15, x29\nldp x29, x30, [x15], #16\nret\n"

    def lift(load, after):
        return _lift_485(enter + load + "blr x9\n" + after + leave)
    entry = "ldur x9, [x0, #7]\n"
    assert lift(entry, "add x0, x0, x1\n") == [
        "var t0 = x0.field_0x8(...);", "return t0.$1 + t0.$2;"]
    # The second alone, and past a branch.
    assert lift(entry, "mov x0, x1\n") == ["return x0.field_0x8(...).$2;"]
    got = lift(entry, "cbz x0, L1\nmov x0, x1\nL1:\n")
    assert "$2" in "".join(got) and "var t0;" not in got, got
    # x1 written before it is read, or never read: one value, as before.
    for after in ("mov x1, #4\nadd x0, x0, x1\n", "add x0, x0, #1\n", ""):
        assert not any("$" in ln for ln in lift(entry, after)), after
    for load in ("ldr x9, [x27, #0x10]\nldur x9, [x9, #7]\n", "ldr x9, [x26, #0x210]\n"):
        assert not any("$" in ln for ln in lift(load, "add x0, x0, x1\n")), load


def _pass_573(rows, n=2):
    """Tier 3 of `rows`, each call to a function that reads its first `n` registers."""
    return _lift_rows(rows, arity=lambda pc: n)


def test_a_register_handed_straight_on_is_an_argument_of_the_call():
    """A call printed `(...)` where the caller never set one of the registers its callee
    reads, though what the function was called with is still in it: `f(...)` in place of
    `f(x1, x2)`. It is listed where no way from the entry to the call writes it (#573)."""
    call = ("bl", "#0x200")
    assert _pass_573([call, ("ret", "")]) == ["return sub_0x200(x1, x2);"]
    assert _pass_573([("mov", "x2, #4"), call, ("ret", "")]) == [
        "return sub_0x200(x1, 4);"]
    # Past a branch neither arm of which writes it.
    got = _pass_573([("cbz", "x3, #0xc"), ("mov", "x2, #4"), ("b", "#0x10"),
                     ("mov", "x2, #5"), call, ("ret", "")])
    assert got[-1] == "return sub_0x200(x1, t0);", got
    # And in a loop that leaves it alone: x19 is kept by the call, x1 is not.
    got = _pass_573([("mov", "x19, #3"), ("sub", "x19, x19, #1"),
                     ("cbnz", "x19, #0x4"), call, ("ret", "")])
    assert got[-1] == "return sub_0x200(x1, x2);", got


def test_guard_a_register_some_way_in_wrote_is_not_handed_on():
    """What a register held on entry is an argument only where nothing wrote it on any
    way to the call: not after a call, which destroys it, and not on the first trip of a
    loop a call further down goes round (#573)."""
    call = ("bl", "#0x200")
    got = _pass_573([call, call, ("ret", "")])
    assert got[0] == "sub_0x200(x1, x2);" and "(x1" not in got[-1], got
    got = _pass_573([("mov", "x19, #3"), call, ("sub", "x19, x19, #1"),
                     ("cbnz", "x19, #0x4"), ("ret", "")])
    assert not any("sub_0x200(x1, x2)" in ln for ln in got), got
    # One arm calls out: past the join x1 is what either left.
    got = _pass_573([("cbz", "x3, #0x8"), ("bl", "#0x300"), call, ("ret", "")])
    assert "sub_0x200(x1, x2)" not in got[-1], got
    # A block no edge leads to may be a handler, which has the exception and the stack
    # trace in its registers and not what the function was called with.
    got = _pass_573([("ret", ""), call, ("ret", "")])
    assert not any("sub_0x200(x1, x2)" in ln for ln in got), got


def test_the_direct_calls_to_a_function_bound_what_it_is_handed(monkeypatch):
    """#571: make_return_resolver's `handed`. A call that leaves nothing in x3 says the
    function it calls takes no third argument, whatever its other calls leave there."""
    _needs_capstone()
    import jadart.disasm
    from jadart.expr import make_return_resolver
    F, G, NOP, RET = 0x00, 0x40, 0xD503201F, 0xD65F03C0
    USE = 0xAA0003E9                               # mov x9, x0: G hands back no double
    X2, X3 = 0xD2800022, 0xD2800023                # mov x2, #1; mov x3, #1
    words, ranges = {}, []

    def put(at, ws):
        words.update({at + 4 * i: w for i, w in enumerate(ws)})
        ranges.append((at, 4 * len(ws), 7))
    bl = lambda at, to: 0x94000000 | ((to - at) // 4) & 0x3FFFFFF
    put(F, [NOP, RET])
    put(G, [NOP, RET])
    put(0x80, [bl(0x80, G), USE, X2, X3, bl(0x90, F), RET])
    ar = _ar_571()
    ar.receiver = lambda pc: True
    monkeypatch.setattr(jadart.disasm, "function_name_by_pc", lambda image, fr: {})
    fr = types.SimpleNamespace(functions=[(7, 0, 0, 0)])
    first = make_return_resolver(_image_502(words, list(ranges)), fr)
    assert first.handed(F, ar, {}) == (0, 0)       # x1 holds nothing there
    assert first.handed(G, ar, {}) == (6, 6)       # its caller may hand all of them on
    assert first.handed(0x80, ar, {}) == (6, 6)    # nothing calls it
    X1 = 0xD2800021
    put(0xc0, [bl(0xc0, G), USE, X1, X2, bl(0xd0, F), RET])
    ranges = [r for r in ranges if r[0] != 0x80]
    again = make_return_resolver(_image_502(words, ranges), fr)
    assert again.handed(F, ar, {}) == (2, 0)
    # without the snapshot's names no call is known for one to a stub that throws
    assert make_return_resolver(_image_502(words, ranges)).handed(F, ar, {}) == (6, 6)


def test_the_clean_fixtures_functions_say_what_they_are_handed():
    """#571: EntryNames._takes and _entered, by a Function's kind and signature, over
    every Function that shares the code; and nothing but a closure's in a build that
    dropped some."""
    _needs_capstone()
    from jadart.disasm import load_instructions
    from jadart.expr import make_arity_resolver
    from jadart.program import _FUNCTION_KINDS, EntryNames
    for path, whole in ((CLEAN, True), (OBF, False)):
        image, fr, hdr = load_instructions(path)
        arity = make_arity_resolver(image)
        EntryNames(image, fr, hdr.epoch, arity)
        kind = {r: _FUNCTION_KINDS[k & 0x1F] for r, _n, _o, k in fr.functions}
        slot, seen = {}, set()
        for r, ci in fr.func_code_index.items():
            if ci:                              # 0 is a Function with no code
                slot.setdefault(ci, []).append(r)
        for ci, refs in slot.items():
            kinds = {kind[r] for r in refs}
            got = arity.entered(image.pcs[ci - 1])
            assert arity.alone(image.pcs[ci - 1]) == (whole and len(refs) == 1)
            if kinds <= {"ClosureFunction", "ImplicitClosureFunction"}:
                assert got == (0, 0)
            elif kinds == {"ImplicitGetter"}:
                assert got == ((1, 0) if whole else (6, 6))
            elif "ImplicitGetter" in kinds:
                assert not whole or got[0] >= 1, kinds
            seen.add(got)
        assert (len(seen) > 5) == whole, seen


def test_the_first_function_asked_about_is_the_one_answered_for():
    """EntryNames._run_as works its table out when it is first asked, and the loop that
    does so wrote over the address it was asked for: the first answer was the last
    function's of the binary. So `jadart lift` of one function, or the first body a
    process of an export lifts, could print an argument list nothing proves:
    `a3.skip(a4)` for `a3.skip(...)`."""
    _needs_capstone()
    from jadart.disasm import load_instructions
    from jadart.expr import make_arity_resolver
    from jadart.program import EntryNames
    image, fr, hdr = load_instructions(CLEAN)

    def fresh():
        arity = make_arity_resolver(image)
        EntryNames(image, fr, hdr.epoch, arity)
        return arity
    warm = fresh()
    warm.entered(image.pcs[-1])
    pcs = image.pcs[::len(image.pcs) // 12]
    want = [(warm.entered(pc), warm.alone(pc)) for pc in pcs]
    assert len(set(want)) > 2
    assert [fresh().entered(pc) for pc in pcs] == [w[0] for w in want]
    assert [fresh().alone(pc) for pc in pcs] == [w[1] for w in want]


def test_what_a_function_is_handed_hangs_on_no_question_before(monkeypatch):
    """`handed` reads the first _MAX_SITES callers of a function. It counted a later one
    as well where another question had read that caller, so a body printed one list or
    another by what was lifted before it."""
    _needs_capstone()
    import jadart.disasm
    from jadart import expr
    F, G, H, NOP, RET = 0x00, 0x40, 0x60, 0xD503201F, 0xD65F03C0
    USE, X1, X2, X3 = 0xAA0003E9, 0xD2800021, 0xD2800022, 0xD2800023
    words, ranges = {}, []

    def put(at, ws):
        words.update({at + 4 * i: w for i, w in enumerate(ws)})
        ranges.append((at, 4 * len(ws), 7))
    bl = lambda at, to: 0x94000000 | ((to - at) // 4) & 0x3FFFFFF
    for at in (F, G, H):
        put(at, [NOP, RET])
    put(0x80, [bl(0x80, G), USE, X1, X2, bl(0x90, F), RET])
    put(0xc0, [bl(0xc0, G), USE, X2, X3, bl(0xd0, F), bl(0xd4, H), RET])
    ar = _ar_571()
    ar.receiver = lambda pc: True
    monkeypatch.setattr(jadart.disasm, "function_name_by_pc", lambda image, fr: {})
    fr = types.SimpleNamespace(functions=[(7, 0, 0, 0)])
    ask = lambda: expr.make_return_resolver(_image_502(words, list(ranges)), fr).handed
    assert ask()(F, ar, {}) == (0, 0)              # both callers, and the second says x1
    monkeypatch.setattr(expr, "_MAX_SITES", 1)
    assert ask()(F, ar, {}) == (2, 0)
    later = ask()
    later(H, ar, {})                               # reads the second caller of F
    assert later(F, ar, {}) == (2, 0)


def test_no_walk_changes_what_the_next_is_handed():
    """The other half of it: each fact a walk hands on is as it was when the walk made
    it, whatever the walks after it did, and a walk that works them all out itself
    prints the same lines. A dict may gain an answer for a row not asked about before
    and loses or changes none (#596)."""
    import copy
    from jadart import expr
    facts, real = expr.Lifter._SAME_EACH_WALK, expr.Lifter.walk
    seen, deep = [], [0]

    def walk(self, *args, **kw):
        deep[0] += 1
        try:
            return real(self, *args, **kw)
        finally:
            deep[0] -= 1
            if not deep[0]:
                seen.append((self.blocks, {n: getattr(self, n) for n in facts},
                             copy.deepcopy({n: getattr(self, n) for n in facts})))

    def kept(was, now):
        if isinstance(was, dict) and isinstance(now, dict):
            return all(k in now and now[k] == v for k, v in was.items())
        return was == now

    def lift(body):
        return _lift_485(body) if isinstance(body, str) else expr.lift_function(
            body, arity=_callee_358(1, ("x1",)))

    # Six walks and more for a chain of loops, each to carry one more register.
    bodies = [_two_walks_596(), _chain_584(6, "mov x%d, x%d"),
              _chain_584(5, "add x%d, x%d, #3"), _LEFT_590]
    again = 0
    expr.Lifter.walk = walk
    try:
        for rows in bodies:
            del seen[:]
            out = lift(rows)
            for (blocks, live, was), (then, later, _w) in zip(seen, seen[1:]):
                if blocks is not then:
                    continue
                again += 1
                for n in facts:
                    assert kept(was[n], live[n]), (n, was[n], live[n])
                    assert was[n] is None or later[n] is live[n], n
            expr.Lifter._SAME_EACH_WALK = ()
            try:
                assert lift(rows) == out
            finally:
                expr.Lifter._SAME_EACH_WALK = facts
    finally:
        expr.Lifter.walk = real
    assert again >= 10, again


def test_what_is_pushed_past_an_sp_no_row_places_prints_and_is_no_argument():
    """Past such a move a push is the store it is, a pop the load, and each move of x15
    a line, so `x15` says where every one of them goes. A call that takes its arguments
    off SP prints `(...)`, and a value stored at the old SP is not what is read (#581)."""
    assert _lift_485("sub x15, x15, x2\nstr x1, [x15, #-8]!\nldr x0, [x15], #8\n"
                     "sub x15, x15, #0x10\nldr x3, [x15]\nadd x0, x0, x3\nret") == [
        "x15 = SP - x2;", "(x15 - 8).field_0x1 = x1;", "x15 -= 8;",
        "var t0 = x15.field_0x1;", "x15 += 8;", "x15 -= 16;",
        "var t1 = x15.field_0x1;", "return t0 + t1;"]
    pool, run = _pool_358(*_POOL_358), _SWITCH_RUN_581
    push = [("stp", "x2, x1, [x15, #-0x10]!")]
    lost = [("add", "x15, x15, x3")]
    for ar in (_callee_358(None, convention="stack"), _callee_358(None)):
        assert _lift_358(push + run, pool, ar) == ["return pool_0x18(x1, x2);"]
        assert _lift_358(lost + push + run, pool, ar)[-1] == "return pool_0x18(...);"
        got = _lift_358(push + lost + run, pool, ar)
        assert got == ["x15 = SP + x3;", "return pool_0x18(...);"], got
    # A callee that takes all it has on the stack: not `f()` either.
    one = _callee_358(1, convention="stack")
    got = _lift_358([("str", "x1, [x15, #-8]!"), ("add", "x15, x15, x3"),
                     ("bl", "#0x900")], None, one)
    assert got[-1] == "return sub_0x900(...);", got
    # What was stored at the old SP is not read back at the new one.
    got = _lift_485(_FRAME_581 + "str x1, [x15]\nadd x15, x15, x2\nldr x0, [x15]\n"
                    + _LEAVE_581)
    assert got == ["x15 = SP + x2;", "var t0 = x15.field_0x1;", "return t0;"], got


def test_a_spill_among_a_switchable_calls_pushes_is_kept_and_is_no_argument():
    """#579: `x9` kept in the slot above two pushes was listed as the call's type
    arguments where the store was off SP. After that was put right the slot still read
    raw there, `return (FP - 8).field_0x0`, and off FP, `stur x9, [x29, #-8]`, the same
    store cost the call its list. Both say what the machine does, wherever the store
    stands among the pushes."""
    one, two = ("str", "x1, [x15, #-8]!"), ("str", "x2, [x15, #-8]!")
    for ar in (_callee_358(None, convention="stack"), _callee_358(None)):
        for rows in ([one, two, ("str", "x9, [x15, #0x10]")],
                     [one, two, ("stur", "x9, [x29, #-8]")],
                     [one, ("str", "x9, [x15, #8]"), two],
                     [one, ("stur", "x9, [x29, #-8]"), two],
                     [("stur", "x9, [x29, #-8]"), one, two]):
            assert _spilled_579(rows + _SWITCH_RUN_581, ar) == [
                "pool_0x18(x1, x2);", "return x9;"], rows
    # A store of half the slot is none of the list either, and the slot reads raw.
    got = _spilled_579([one, ("stur", "w9, [x29, #-8]"), two] + _SWITCH_RUN_581)
    assert got[0] == "pool_0x18(x1, x2);" and "return x9;" not in got, got


def _dynamic_lift(rows, names, ar=None):
    """Tier 3 of `rows` and a `ret`, with an UnlinkedCall of that name in each of those
    pool slots."""
    from jadart.expr import lift_function
    from jadart.fields import AllocLayout
    allocs = AllocLayout()
    allocs.dynamic_slots = dict(names)
    return [ln.strip() for ln in lift_function(
        [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows + [("ret", "")])],
        _pool_358(*_POOL_358), arity=ar or _callee_358(None), allocs=allocs)]


def test_a_switchable_call_prints_the_name_its_unlinked_call_looks_up():
    """A dynamic call is a switchable call, printed as its entry's pool slot,
    `pool_0x48(t0)`. The slot beside the entry holds an UnlinkedCall with the name of
    the method (UnlinkedCall::target_name), and the first word pushed is the receiver
    the run loads back, so it reads as a call on it."""
    stack = _callee_358(None, convention="stack")
    one = "var t0 = FP.field_0x10;"
    # Before 3.4 the data is the first of the pair, and the entry the second.
    assert _dynamic_lift(_SWITCH_427, {0x40: "dyn:toJson"}, stack) == [
        one, "return t0.dyn:toJson();"]
    assert _dynamic_lift(_FAR_427, {0x1dc0: "toMap"}, stack) == [
        one, "return t0.toMap();"]
    # From 3.4 the entry comes first, and here the receiver is x0 with one argument.
    assert _dynamic_lift(_NEW_427, {0x1dd0: "dyn:[]"}) == [
        one, "return x0.dyn:[](t0);"]
    # A generic call's type-argument vector heads the list, and the receiver is not
    # split off behind it.
    tav = [("ldr", "x17, [x29, #0x18]"), ("str", "x17, [x15, #-8]!")]
    assert _dynamic_lift(tav + _SWITCH_427, {0x40: "dyn:cast"}, stack)[-2:] == [
        "var t2 = dyn:cast(t0, t1);   // dynamic call", "return t2;"]


def test_a_switchable_call_is_named_only_by_the_slot_beside_its_entry():
    stack = _callee_358(None, convention="stack")
    plain = ["var t0 = FP.field_0x10;", "return pool_0x48(t0);"]
    # No UnlinkedCall in the data slot: the call has run and been patched, or it is
    # another kind of call site data.
    assert _dynamic_lift(_SWITCH_427, {}, stack) == plain
    assert _dynamic_lift(_SWITCH_427, {0x50: "dyn:a", 0x38: "dyn:b"}, stack) == plain
    # The entry's own slot is no data slot, whatever it is said to hold.
    assert _dynamic_lift(_SWITCH_427, {0x48: "dyn:a"}, stack) == plain
    # A call that is not a switchable call's run is not named: x4 is a count here.
    rows = [(mn, "x4, #1") if op == "x4, #0" else (mn, op) for mn, op in _SWITCH_427]
    assert not any("dyn:" in ln for ln in _dynamic_lift(rows, {0x40: "dyn:a"}, stack))
    # Nor a dispatch call, whose selector says what it is.
    assert not any("dyn:" in ln for ln in _dynamic_lift(
        _DISPATCH_358, {0x40: "dyn:a", 0x48: "dyn:a"}))


def test_the_data_slot_of_a_switchable_call_is_read_beside_its_entry():
    from jadart.disasm import pool_byte_offset
    from jadart.fields import dynamic_slots
    from jadart.fillwalk import FillResult
    fr = FillResult(strings={7: "dyn:toJson", 8: "toMap", 9: ""}, functions=[],
                    fields=[], classes=[], types={}, codes=[], end_pos=0, first_ref=10,
                    pool=[("empty", 0), ("ref", 50), ("imm", 1), ("ref", 51),
                          ("empty", 0), ("ref", 50), ("ref", 52), ("ref", 60),
                          ("empty", 0), ("ref", 53)])
    fr.unlinked_calls = {50: (7, 30), 51: (8, 30), 52: (7, 30), 53: (9, 30)}
    image = types.SimpleNamespace(arch=None)
    at = pool_byte_offset
    # After its entry, and before it as 2.19 has the two. One with no slot the loader
    # fills beside it is not at a call site, and one with no name names nothing.
    assert dynamic_slots(image, fr) == {at(1): "dyn:toJson", at(3): "toMap",
                                        at(5): "dyn:toJson"}


def test_the_dynamic_calls_of_the_fixture_read_as_their_source():
    # packages/flutter/lib/src/animation/tween.dart, Tween.lerp:
    #     return (begin as dynamic) + ((end as dynamic) - (begin as dynamic)) * t as T;
    # and sdk/lib/convert/json.dart: `dynamic _defaultToEncodable(dynamic object) =>
    # object.toJson();`.
    _needs_capstone()
    from helpers import _lift_json
    fn = _lift_json("0x25d838")
    text = "\n".join(fn["body"])
    assert fn["name"] == "lerp"
    m = re.search(r"var (t\d+) = this\.begin;\n\s*var (t\d+) = this\.end\.dyn:-\(\1\);",
                  text)
    assert m, text
    begin, diff = m.groups()
    m = re.search(rf"var (t\d+) = {diff}\.dyn:\*\((t\d+)\);\n\s*"
                  rf"var (t\d+) = {begin}\.dyn:\+\(\1\);", text)
    assert m and f"return {m.group(3)};" in text, text
    assert [c["name"] for c in fn["calls"] if c["kind"] == "virtual"] == [
        "dyn:-", "dyn:*", "dyn:+"], fn["calls"]
    fn = _lift_json("0x205d6c")
    assert fn["name"] == "_defaultToEncodable@12003594"
    assert [ln.strip() for ln in fn["body"]] == ["return a0.dyn:toJson();"], fn["body"]
