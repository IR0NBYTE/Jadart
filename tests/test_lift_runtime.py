"""Tier 3: runtime stubs and throws."""
import os
import re
import sys

from helpers import (
    _BARRIER_509, _CHECK_509, CLEAN, DART_3_13, _FIRST_485, _FRAMED_509, _KEPT_509,
    KNOWN_HASH, OBF, _POOL_509, _RETURN_ASYNC, _SMI_509, _SPILL_509, _STACK_424,
    _STORE_485, _STORE_509, _THROW_424, _ann, _async_lift, _at_default_limit,
    _capstone_available, _image_of, _lift_485, _lift_pooled_509, _lost, _needs_capstone,
    _noted_509, _rows_485, _second_485, _skip, _stc_rows,
)


def test_tier3_renders_runtime_stubs_semantically():
    # On a real app (dwarf build, stubs named in the ELF), VM runtime stubs must render as
    # source operations (throw / new) or be dropped (stack check, write barrier, type test) -
    # never as a raw `stub _iso_stub_...` call. Portable: set JADART_REALAPP_LIB.
    lib = os.environ.get("JADART_REALAPP_LIB")
    if not lib or not os.path.exists(lib) or not _capstone_available():
        _skip("  SKIP test_tier3_renders_runtime_stubs_semantically "
              "(set JADART_REALAPP_LIB to an unstripped dwarf-mode libapp.so)")
    from jadart.disasm import (load_instructions, disassemble_range,
                               function_name_by_pc, build_pool_map)
    from jadart.expr import lift_function, make_arity_resolver
    image, fr, _ = load_instructions(lib)
    p2n = function_name_by_pc(image, fr)
    pm = build_pool_map(fr)
    ar = make_arity_resolver(image)
    leaked = throws = news = 0
    for cr in image.all_ranges[:3000]:
        dis = disassemble_range(image, cr)
        if not dis:
            continue
        body = "\n".join(lift_function(_ann(image, dis, p2n, pm), pm, arity=ar))
        if "_iso_stub_" in body:
            leaked += 1
        throws += body.count("throw ")
        news += body.count("new ")
    assert leaked == 0, f"{leaked} functions leaked a raw _iso_stub_ call"
    assert throws > 0 and news > 0, "expected some throw / new renderings on a real app"


def test_runtime_stubs_are_named_from_the_object_store_roots():
    """A stub has no Function object and a release build keeps no symbol for one, so its
    name comes from the isolate snapshot's own object-store roots (#234).

    Both fixtures are plain `flutter build apk --release` output, features
    `no-dwarf_stack_traces_mode`, and before this they carried ZERO stub names: every
    stub-aware rule in the lifter was dead code on the build a user actually has, and a
    call that cannot return printed as `sub_0x2d5d00(...)`, an ordinary call that does."""
    from jadart.disasm import load_instructions
    from jadart.expr import _classify_stub
    from jadart.objstore import stub_names
    for lib in (CLEAN, OBF):
        image, fr, hdr = load_instructions(lib)
        got = stub_names(image, fr, hdr.epoch)
        assert len(got) == 76, (lib, len(got))
        # Each named pc is a range the image really has, and none of them had a name of
        # its own: a stub's Code is owned by no Function, which is why the map had none.
        starts = {cr.pc_offset for cr in image.all_ranges}
        assert set(got) <= starts, sorted(set(got) - starts)
        fname = {ref: fr.strings.get(nr, "") for ref, nr, _ow, _kt in fr.functions}
        owned = {cr.pc_offset for ow, cr in image.code_ranges.items() if fname.get(ow)}
        assert not (set(got) & owned), sorted(set(got) & owned)
        names = set(got.values())
        for want in ("_iso_stub_ThrowStub", "_iso_stub_AllocateArrayStub",
                     "_iso_stub_NullCastErrorSharedWithoutFPURegsStub",
                     "_iso_stub_StackOverflowSharedWithoutFPURegsStub"):
            assert want in names, (lib, want)
    # The eight ranges #234 measured, which are 50.1% of the clean export's printed calls.
    # The last of them is the reason a prologue-shape heuristic was not enough: it spills
    # the whole register file like the shared stubs do, and it returns.
    image, fr, hdr = load_instructions(CLEAN)
    got = stub_names(image, fr, hdr.epoch)
    want = {0x19f280: "NullCastErrorSharedWithoutFPURegs",
            0x19f120: "RangeErrorSharedWithoutFPURegs",
            0x19ebf0: "StackOverflowSharedWithoutFPURegs",
            0x19f1b0: "RangeErrorSharedWithFPURegs",
            0x19f508: "LateInitializationErrorSharedWithoutFPURegs",
            0x19f430: "NullErrorSharedWithoutFPURegs",
            0x19f2cc: "NullCastErrorSharedWithFPURegs",
            0x19e0e4: "AllocateFloat64Array"}
    for pc, nm in want.items():
        assert got.get(pc) == f"_iso_stub_{nm}Stub", (hex(pc), got.get(pc))
    # and the taxonomy those names wake up, which is the point of naming them
    assert _classify_stub(got[0x19f280]) == ("throw_err", "NullCastError")
    assert _classify_stub(got[0x19ebf0]) == ("suppress", None)
    assert _classify_stub(got[0x19e0e4]) == ("alloc", "Float64List")


def test_a_named_stub_agrees_with_what_its_body_does():
    """The one cross-check that reads the TEXT rather than the stream.

    A root index could still be mis-mapped by a release that replaced one Code field with
    another in place, where the count and the Code positions both still fit. The body says
    otherwise: a stub named as a throw cannot contain a `ret` (all 17 of them on each
    fixture have none), and one named as an allocation has to be able to return, by a
    `ret` or by the tail jump `AllocateUnhandledException` ends with. It is a check here
    and not in the lift because it needs a disassembly (#234)."""
    if not _capstone_available():
        _skip("  SKIP test_a_named_stub_agrees_with_what_its_body_does (no capstone)")
    from jadart.disasm import load_instructions, disassemble_range
    from jadart.expr import _classify_stub
    from jadart.objstore import stub_names
    jumps = ("br", "braa", "brab", "braaz", "brabz")
    for lib in (CLEAN, OBF):
        image, fr, hdr = load_instructions(lib)
        ranges = {cr.pc_offset: cr for cr in image.all_ranges}
        seen = {}
        for pc, nm in sorted(stub_names(image, fr, hdr.epoch).items()):
            kind = _classify_stub(nm)[0]
            mns = [mn for _a, mn, _op in disassemble_range(image, ranges[pc])]
            seen[kind] = seen.get(kind, 0) + 1
            if kind in ("throw", "rethrow", "throw_err"):
                assert "ret" not in mns, (lib, nm, "named as a throw and it returns")
            if kind == "alloc":
                assert "ret" in mns or any(m in jumps for m in mns), (lib, nm)
        assert seen["throw_err"] == 15 and seen["throw"] == 1 and seen["rethrow"] == 1
        assert seen["alloc"] == 36, (lib, seen)


def test_tier3_renders_runtime_stubs_semantically_on_a_release_build():
    """The fixture half of the real-app test above, which a release build could not reach
    before #234: with no stub named, every one of these printed as a plain call, so the
    whole semantic rendering path had no test that ran in CI.

    Over the first 3,000 ranges of the clean fixture this is 1,705 `throw` and 886 `new`
    where main has none of either, and still no range leaking a raw `_iso_stub_` call."""
    if not _capstone_available():
        _skip("  SKIP test_tier3_renders_runtime_stubs_semantically_on_a_release_build")
    from jadart.disasm import (load_instructions, disassemble_range,
                               function_name_by_pc, build_pool_map)
    from jadart.expr import lift_function, make_arity_resolver
    image, fr, _ = load_instructions(CLEAN)
    p2n, pm, ar = function_name_by_pc(image, fr), build_pool_map(fr), \
        make_arity_resolver(image)
    leaked = throws = news = 0
    for cr in image.all_ranges[:3000]:
        dis = disassemble_range(image, cr)
        if not dis:
            continue
        body = "\n".join(lift_function(_ann(image, dis, p2n, pm), pm, arity=ar))
        if "_iso_stub_" in body:
            leaked += 1
        throws += body.count("throw ")
        news += body.count("new ")
    assert leaked == 0, f"{leaked} functions leaked a raw _iso_stub_ call"
    assert throws > 1000 and news > 500, (throws, news)


def test_a_subtype_test_cache_stub_answers_in_x7():
    """A subtype test cache stub answers in R7 (TypeTestABI::
    kSubtypeTestCacheResultReg), and the compiler compares that with null first. The
    result was named in x0, so the name the compare read was one nothing set: `var t0;
    pool_0x28.field_0x8(...); if (t0 != NULL) {` (#490)."""
    want = ["var t0 = pool_0x10.field_0x8(...);", "if (t0 != NULL) {", "return t0;",
            "} else {", "return 0;", "}"]
    assert _stc_rows([("ldr", "x3, [x27, #0x18]")]) == want
    # The cache in a far slot, as fluffychat's 0x4559ac has it.
    assert _stc_rows([("add", "x3, x27, #1, lsl #12"), ("ldr", "x3, [x3, #0x10]")]) == want
    # x0 is no result of this call: a read of it reads a value the lifter does not know.
    assert _stc_rows([("ldr", "x3, [x27, #0x18]")], read="x0")[:3] == [
        "var x0_unknown;", "if (pool_0x10.field_0x8(...) != NULL) {",
        "return x0_unknown;"]


def test_a_stub_that_returns_a_value_is_a_call_to_the_return_rule():
    # `InitLate*`, `InitAsync` and `CloneContext` hand a value back in x0, so the
    # return rule must not read a d0 written before one as what the `ret` after it hands
    # back (#127). They are also not dropped like the stubs that give every register back:
    # dropping them left the stale x0 standing in for the value they return, which is a
    # whole lazy-init getter printed as `return x0;` (#234).
    from jadart.expr import lift_function

    def lift(stub):
        rows = [("ldur", "d0, [x1, #0xf]", ""), ("fadd", "d0, d0, d0", ""),
                ("bl", "#0x200", f"  ; -> stub _iso_stub_{stub}Stub"), ("ret", "", "")]
        return [ln.strip() for ln in lift_function(
            [(i * 4, mn, op, n) for i, (mn, op, n) in enumerate(rows)])]
    for stub in ("InitLateStaticField", "InitLateFinalInstanceField", "InitAsync",
                 "CloneContext"):
        assert lift(stub) == [f"return {stub}(...);"], stub
    # `Await` hands one back too, and reads as the `await` it is (#462). Nothing set x0
    # before it here, so what it waits for is not said.
    assert lift("Await") == ["var t0 = await ...;", "return t0;"]
    # A stub that does give every register back leaves the double where it was. One
    # whose name says `WithoutFPURegs` keeps no V register, so d0 is not known after it
    # and the double is not what comes back (#508).
    assert lift("StackOverflowSharedWithFPURegs") == [
        "return x1.field_0x10 + x1.field_0x10;"]
    assert lift("StackOverflowSharedWithoutFPURegs") == ["var d0_unknown;",
                                                         "return d0_unknown;"]


def test_a_dart_3_13_stub_is_named_by_its_symbol_only_where_the_roots_agree(monkeypatch):
    """3.13 symbol tables spell a stub `stub X` where 3.12 wrote `stub _iso_stub_XStub`
    (StubCode::ForEachStub lost the object-store branch that supplied it), so a
    symbolized 3.13 build would hide every stub from the lifter's rules. The symbol is
    spelled the lifter's way, and it has to agree with the roots: where they differ
    the layout is wrong for this binary, and the compiler's names stand alone.

    Through 3.12 nothing changes: a symbol wins and the roots fill the gaps."""
    from types import SimpleNamespace
    from jadart import disasm, versions
    from jadart.expr import _classify_stub

    fr = SimpleNamespace(functions=[], strings={}, names={})

    def names(epoch, symbols, roots):
        monkeypatch.setattr(disasm, "stub_names", lambda _i, _f, _e: dict(roots))
        image = SimpleNamespace(symbol_names=symbols, code_ranges={}, epoch=epoch)
        return disasm.function_name_by_pc(image, fr)

    e313 = versions._EPOCHS[DART_3_13]
    throw, null, rng = ("_iso_stub_ThrowStub", "_iso_stub_NullErrorSharedWithFPURegsStub",
                        "_iso_stub_RangeErrorSharedWithFPURegsStub")
    # no symbol table, which is every release build so far: the roots' names
    assert names(e313, {}, {0x10: throw}) == {0x10: throw}
    # a symbol table that agrees, beside a function symbol it does not touch
    assert names(e313, {0x10: "stub Throw", 0x40: "Foo.bar"}, {0x10: throw}) == {
        0x10: throw, 0x40: "Foo.bar"}
    # no roots to compare with: the symbols, spelled so a throw is still a throw
    got = names(e313, {0x10: "stub NullErrorSharedWithFPURegs (#2)"}, {})
    assert got == {0x10: null} and _classify_stub(got[0x10]) == ("throw_err", "NullError")
    # the roots put NullError where the compiler wrote RangeError: the roots are wrong
    # for this binary, so none of their names is used
    assert names(e313, {0x10: "stub RangeErrorSharedWithFPURegs"},
                 {0x10: null, 0x20: throw}) == {0x10: rng}
    # a stub the roots do not have, and a stub where the compiler wrote a function
    assert names(e313, {0x10: "stub Throw", 0x30: "stub ReThrow"}, {0x10: throw}) == {
        0x10: throw, 0x30: "_iso_stub_ReThrowStub"}
    assert names(e313, {0x10: "Foo.bar"}, {0x10: throw, 0x20: null}) == {0x10: "Foo.bar"}

    e312 = versions._EPOCHS[KNOWN_HASH]
    assert names(e312, {0x10: "stub _iso_stub_ThrowStub"},
                 {0x10: "_iso_stub_ReThrowStub", 0x20: throw}) == {
        0x10: "stub _iso_stub_ThrowStub", 0x20: throw}

    # 3.13 sizes a closure by its captured slots and has a stub per size; each still
    # allocates a Closure, and 3.12's single stub reads as it did.
    for n in range(1, 5):
        assert _classify_stub(f"_iso_stub_AllocateClosure{n}Stub") == ("alloc", "Closure")
    assert _classify_stub("_iso_stub_AllocateClosureStub") == ("alloc", "Closure")


def test_a_register_read_past_a_stub_that_keeps_it_is_live_before_the_call():
    """Liveness asked the same question of the same row: with the stub's call in line,
    not on a side path, x12 was dead before it, so the first loop's exit found no reader
    for what it dropped, and the store past the call read a bare x12 (#485)."""
    first = _FIRST_485 % "mov x12, #7"
    got = _lift_485(first + "bl SOVF\n" + _STORE_485 + "ret\n")
    assert got[0] == "var t0 = x12;" and got[-2] == "x8.field_0x18 = t0;", got
    # ...and in a loop, where the call comes before the read on every trip.
    got = _lift_485(first + _second_485("bl SOVF\n" + _STORE_485, slow=None))
    assert got[0] == "var t0 = x12;" and "x8.field_0x18 = t0;" in got, got


def test_a_stub_that_gives_the_registers_back_may_still_write_x17():
    """A guard for what #485 leaves as it was. A stub saves the registers Dart allocates
    and not x16 and x17, which any callee may use: a value set in x17 before a loop with
    a check is not known after it. The store is of a name that holds the 7 until the
    check calls the stub, and `x17_unknown` from there (#743). With no check the loop has
    no call and the store is of the 7."""
    got = _lift_485("mov x17, #7\n" + _second_485(after="stur x17, [x8, #0x17]\n"))
    assert got[-2:] == ["x8.field_0x18 = t0;", "return x0;"], got
    assert "var t0 = 7;" in got and "t0 = x17_unknown;" in got, got
    got = _lift_485("mov x17, #7\n"
                    + _second_485(after="stur x17, [x8, #0x17]\n", slow=None))
    assert got[-2:] == ["x8.field_0x18 = 7;", "return x0;"], got


def test_a_stub_that_keeps_no_fpu_register_may_write_a_d_register():
    """A guard for what #485 leaves as it was. The stack overflow stub the check calls
    is the one `WithoutFPURegs`, which does not save them: a double set in d1 before a
    loop with that check is not known after it, and `d1_unknown` where the stub ran
    (#743). With no check the store is of the 1.0."""
    src = "fmov d1, #1.0\n"
    got = _lift_485(src + _second_485(after="stur d1, [x8, #0x17]\n"))
    assert got[-2:] == ["x8.field_0x18 = t0;", "return x0;"], got
    assert "var t0 = 1.0;" in got and "t0 = d1_unknown;" in got, got
    got = _lift_485(src + _second_485(after="stur d1, [x8, #0x17]\n", slow=None))
    assert got[-2:] == ["x8.field_0x18 = 1.0;", "return x0;"], got


def test_x16_and_x17_do_not_live_through_a_stub_call():
    """A stub that gives the file back need not save x16 and x17, IP0 and IP1, and the
    stack overflow stub itself writes x17. `mov x17, #7; bl SOVF` then a store of x17
    printed 7, where an arm64 CPU stores what the stub left. The store reads a name no
    row sets now, at the write barrier and at a type testing stub alike (#508)."""
    for reg in ("x16", "x17"):
        for stub in ("SOVF", "WB", "TTS"):
            got = _lift_485(f"mov {reg}, #7\nbl {stub}\nstur {reg}, [x20, #23]\nret\n")
            assert got == _lost(reg), (reg, got)
    # A register the stub gives back still reads what was set before it.
    assert _lift_485("mov x17, #7\nmov x4, #9\nbl SOVF\nstur x4, [x20, #23]\nret\n") == [
        "x20.field_0x18 = 9;", "return x0;"]


def test_a_double_does_not_live_through_a_stub_that_keeps_no_fpu_register():
    """A stub whose name says `WithoutFPURegs` saves no V register, so a double read
    before it is not what d1 holds after it; it printed the field. The write barrier
    keeps them, and there d1 still reads the field (#508)."""
    src = "ldur d1, [x2, #7]\nbl %s\nstur d1, [x20, #23]\nret\n"
    assert _lift_485(src % "SOVF") == ["var d1_unknown;", "x20.field_0x18 = d1_unknown;",
                                       "return x0;"]
    assert _lift_485(src % "WB") == ["x20.field_0x18 = x2.field_0x8;", "return x0;"]


def test_an_async_function_returns_what_it_hands_its_return_stub():
    # An async function does not `ret`: it jumps to a stub with the value in x0, and
    # that printed as `goto sub_0x157164;` with the value computed for nothing (#462).
    for stub in ("ReturnAsync", "ReturnAsyncNotFuture", "ReturnAsyncStar"):
        note = f"  ; -> _iso_stub_{stub}Stub"
        assert _async_lift([("mov", "x0, x22"), ("b", "#0x400", note)]) == [
            "return NULL;"], stub
    # The jump reads x0 as a `ret` does, so what a call left there is the call's
    # value and not a statement followed by a bare register.
    assert _async_lift([("bl", "#0x300"), ("b", "#0x400", _RETURN_ASYNC)]) == [
        "return sub_0x300(...);"]
    assert _async_lift([("bl", "#0x300"), ("add", "x0, x0, #2"),
                        ("b", "#0x400", _RETURN_ASYNC)]) == ["return sub_0x300(...) + 2;"]
    # Each arm that leaves through the stub returns its own value.
    assert _async_lift([("cbz", "x1, #0x10"), ("mov", "x0, x22"),
                        ("b", "#0x400", _RETURN_ASYNC), ("brk", "#0"),
                        ("mov", "x0, #4"), ("b", "#0x400", _RETURN_ASYNC)])[:5] == [
        "if (x1 != 0) {", "return NULL;", "} else {", "return 4;", "}"]
    # A jump out of the function to anything else is the tail call it is (#588).
    assert _async_lift([("mov", "x0, x22"), ("b", "#0x400")]) == [
        "return sub_0x400(...);"]
    assert _async_lift([("mov", "x0, x22"),
                        ("b", "#0x400", "  ; -> _iso_stub_AllocateArrayStub")]) == [
        "return new List();"]
    # And only a jump is a return: a call to the stub comes back.
    assert _async_lift([("mov", "x0, x22"), ("bl", "#0x400", _RETURN_ASYNC),
                        ("ret", "")]) == ["return ReturnAsync(...);"]


def _loops_to_one_throw_424(k, base=0x1000):
    """`k` loops in a row, each left by a range check to ONE block that throws x2 + 1."""
    end = base + 4 * (6 * k + 2)
    rows = []
    for i in range(k):
        rows += [("add", "x2, x2, #1"), ("cmp", "x2, x4"), ("b.hs", f"#{end:#x}"),
                 ("cmp", "x2, x3"), ("b.lt", f"#{base + 24 * i:#x}"),
                 ("add", "x3, x3, #8")]
    rows += [("mov", "x0, x2"), ("ret", ""), ("add", "x0, x2, #1"),
             ("bl", "#0x9000", _THROW_424)]
    return [(base + 4 * i, r[0], r[1], r[2] if len(r) > 2 else "")
            for i, r in enumerate(rows)]


def test_many_ways_into_one_throw_cost_the_same_for_each():
    """A block that throws is printed once for each way in, so a body with many ways
    into one must not pay for all of them at each: 400 loops that each leave to the same
    two instructions lift in 0.12 s, where the label and its 400 gotos took 0.20 s.
    Counted, not timed: the Python calls made to lift the body, per row, at 50 loops
    and at 200, which is 186 and 187 here and 280 on main, where each is a goto. The
    pass that moves them walks the statements with a list and not the call stack, so a
    body nested deeper than Python's own limit goes through it (#424)."""
    from jadart import expr
    from jadart.cfg import Block
    calls = [0]

    def count(frame, event, arg):
        if event == "call":
            calls[0] += 1

    def per_row(k):
        rows = _loops_to_one_throw_424(k)
        body = [ln.strip() for ln in expr.lift_function(rows)]      # the memos, filled
        assert len([ln for ln in body if ln.startswith("throw t")]) == k, body[:30]
        assert not any("goto" in ln or ln.startswith("L_") for ln in body), body[:30]
        calls[0] = 0
        was = sys.getprofile()
        sys.setprofile(count)
        try:
            expr.lift_function(rows)
        finally:
            sys.setprofile(was)
        return calls[0] / len(rows)

    small, large = per_row(50), per_row(200)
    assert large <= small * 1.1 + 1, (small, large)
    # 3,000 `if`s deep, at the limit the CLI runs with
    blocks = {0x9000: Block(0x9000, [(0x9000, "bl", "#0x100", "")], ends_path=True)}
    stmts = inner = [("goto", 0x9000)]
    for _ in range(3000):
        stmts = [("if", "x1 == 0", stmts, [])]
    stmts += [("label", 0x9000), ("asm", 0x9000)]
    out = _at_default_limit(lambda: expr._throws_in_place(blocks, stmts))
    assert inner == [("again", 0x9000)] and len(out) == 1 and out[0][0] == "if", out[-2:]


#: A call into the runtime as Assembler::CallRuntime emits it at 3.12.2: the entry off
#: the thread into x5, the argument count into x4, and the call through the CallToRuntime
#: stub's entry, THR + 0x210 on a compressed build. The first is `_indexSizeToHashMask`'s
#: (0x145cb4 of the clean fixture), which never comes back.
_RUNTIME_578 = ("stp x1, x3, [x15, #-0x10]!\nldr x5, [x26, #0x470]\nmov x4, #%d\n"
                "ldr x30, [x26, #0x210]\nblr x30\n")


def test_a_call_into_the_runtime_is_named_by_the_entry_it_calls():
    """Every call into the VM runtime printed `THR.field_0x210(...)`, the slot of the
    stub all of them go through, so the 98 such calls of the clean fixture read the
    same whichever of their 35 entries they called. One is named by the Thread slot x5
    was read from, `runtime_0x470()`, with `(...)` where x4 says there are arguments,
    and only where the call goes through the CallToRuntime entry at the offset the
    release has it, x5 is a word of the thread and x4 a count the body set (#578)."""
    from jadart.vmstubs import THREAD_SLOT_NAMES, THREAD_SLOTS
    got = _lift_485(_RUNTIME_578 % 0 + "brk #0\n")
    assert "throw runtime_0x470();" in got and not any("0x210" in ln for ln in got), got
    got = _lift_485(_RUNTIME_578.replace("0x470", "0x4a8") % 2 + "ret\n")
    assert any("runtime_0x4a8(...)" in ln for ln in got), got
    assert not any("THR.field_0x210" in ln for ln in got), got

    def stays(src, **how):
        got = _lift_485(src, **how)
        assert any("THR.field_0x210(" in ln for ln in got), (src, how, got)
        assert not any("runtime_0x" in ln for ln in got), (src, how, got)
    # x4 a value the body did not set to a count, or x5 not a word of the thread
    stays(_RUNTIME_578.replace("mov x4, #%d", "mov x4, x2") + "brk #0\n")
    stays(_RUNTIME_578.replace("ldr x5, [x26, #0x470]", "mov x5, x2") % 1 + "brk #0\n")
    # a release whose CallToRuntime entry sits elsewhere (3.3.4: 0x1f8), or one with no
    # table at all, does not read 0x210 as it
    stays(_RUNTIME_578 % 0 + "brk #0\n", dart="3.3.4")
    stays(_RUNTIME_578 % 0 + "brk #0\n", dart=None)
    got = _lift_485((_RUNTIME_578 % 0).replace("0x210", "0x1f8") + "brk #0\n",
                    dart="3.3.4")
    assert "throw runtime_0x470();" in got, got

    # The column is runtime_offsets_extracted.h's
    # AOT_Thread_call_to_runtime_entry_point_offset, compressed then not.
    assert THREAD_SLOT_NAMES[-1] == "call_to_runtime"
    assert all(len(r) == len(THREAD_SLOT_NAMES) for v in THREAD_SLOTS.values() for r in v)
    for dart, want in (("2.19.6", (0x258, 0x258)), ("3.3.4", (0x1f8, 0x1f0)),
                       ("3.12.2", (0x210, 0x208)), ("3.13.0", (0x210, 0x208))):
        assert tuple(r[-1] for r in THREAD_SLOTS[dart]) == want, dart


def test_a_cut_stack_check_leaves_nothing_known_of_what_its_stub_may_write():
    """The stub on a cut slow path hands the register file back but for x16 and x17.
    The `bl` to it writes LR, and the check itself loads its limit. The walk never
    walks that path, so `mov x17, #7`, a check and a store of x17 printed 7, where an
    arm64 CPU stores what the stub left. Past a cut check each reads a name no row
    sets, as it does past the stub in line (#508, #509)."""
    slow = "LS:\nbl %s\nb LB\n"
    for reg in ("x16", "x17", "x30"):
        got = _lift_485(f"mov {reg}, #7\n" + _CHECK_509
                        + f"stur {reg}, [x20, #0x17]\nret\n" + slow % "SOVF")
        assert got == _lost(reg), (reg, got)
    # The limit loaded into another register: it is not the 7 from before the check.
    assert _lift_485("mov x5, #7\n" + _CHECK_509.replace("x16", "x5")
                     + "stur x5, [x20, #0x17]\nret\n" + slow % "SOVF") == _lost("x5")
    # A d register is left as it was where the stub keeps the FPU registers. Where
    # it keeps none it is lost, as test_a_double_is_lost_at_a_cut_that_keeps_no_fpu has.
    src = "ldur d1, [x2, #7]\n" + _CHECK_509 + "stur d1, [x20, #0x17]\nret\n" + slow
    assert _lift_485(src % "SOVFF") == ["x20.field_0x18 = x2.field_0x8;", "return x0;"]
    # With the frame around the call the pop gives LR back; x17 is lost all the same.
    got = _lift_485("mov x30, #7\nmov x17, #9\n" + _CHECK_509
                    + "stur x30, [x20, #0x17]\nstur x17, [x20, #0x1f]\nret\nLS:\n"
                    + _FRAMED_509 % "SOVF" + "b LB\n")
    assert got == ["var x17_unknown;", "x20.field_0x18 = 7;",
                   "x20.field_0x20 = x17_unknown;",
                   "return x0;"], got
    # x0 the stub hands back, as it does x12 in the tests above.
    assert _lift_485("mov x0, #7\n" + _CHECK_509 + "ret\n" + slow % "SOVF") == [
        "return 7;"]


def test_a_call_into_the_wrappers_stub_off_an_entry_s_start_is_printed():
    """Each entry of the write barrier wrappers stub is 0x20 bytes, and every call into
    it in the nine binaries lands on an entry's start. Any address inside the stub
    was taken for a barrier, so a `bl` 8 bytes into an entry, which runs the entry's
    call of the barrier with no object moved in and returns, was blanked with its
    test. It is no barrier: the test, the branch and the call print (#509)."""
    from jadart import disasm
    from jadart.expr import lift_function
    rows = [(0x1000 + 4 * i, *r) for i, r in enumerate(
        [("mov", "x12, #7"), ("tst", "x16, x28, lsr #32"), ("b.eq", "#0x1010"),
         ("bl", "#0x9028"), ("stur", "x12, [x20, #0x17]"), ("ret", "")])]
    names = disasm.Names({0x9000: "_iso_stub_WriteBarrierWrappersStub"})
    names.wrappers = (0x9000, 0x9280)
    for at, cut in ((0x9028, False), (0x9008, False), (0x927c, False),
                    (0x9020, True), (0x9260, True)):
        kinds = [(None, None)] * 6
        kinds[2], kinds[3] = ("cjump", 0x1010), ("call", at)
        rows[3] = (0x100c, "bl", f"#0x{at:x}")
        ann = disasm.annotate(rows, names, None, kinds=kinds)
        body = [ln.strip() for ln in lift_function(ann)]
        assert (ann.barrier == {0x100c}) == cut, at
        assert (body == _KEPT_509) == cut, (at, body)
        if not cut:
            assert f"var t1 = sub_0x{at:x}(...);" in body, body


def test_a_cut_write_barrier_leaves_nothing_known_of_what_its_stub_may_write():
    """The write barrier stubs may write x16 and x17, the `bl` to one writes LR, and
    the barrier's `tst` sets the flags. The rows are blanked and the walk steps none
    of them, so a value set in x17 before a barrier printed as stored after it, and
    a `csel` after one read the compare from before it. Each is unknown past a cut
    barrier: a name no row sets, and a `csel` that prints as it is. LR pushed and
    popped around the call is kept (#509)."""
    got = _lift_485("mov x17, #7\nmov x16, #9\n" + _BARRIER_509 % "bl WB\n"
                    + "stur x17, [x20, #0x17]\nstur x16, [x20, #0x1f]\nret\n")
    assert got == ["var x16_unknown;", "var x17_unknown;",
                   "x20.field_0x18 = x17_unknown;", "x20.field_0x20 = x16_unknown;",
                   "return x0;"], got
    src = ("mov x30, #7\nmov x17, #9\n" + _BARRIER_509
           + "stur x30, [x20, #0x17]\nstur x17, [x20, #0x1f]\nret\n")
    assert _lift_485(src % "bl WB\n") == [
        "var x17_unknown;", "var x30_unknown;", "x20.field_0x18 = x30_unknown;",
        "x20.field_0x20 = x17_unknown;",
        "return x0;"]
    assert _lift_485(src % _SPILL_509) == [
        "var x17_unknown;", "x20.field_0x18 = 7;", "x20.field_0x20 = x17_unknown;",
        "return x0;"]
    got = _lift_485("cmp x1, x2\n" + _BARRIER_509 % "bl WB\n"
                    + "csel x0, x3, x4, eq\nret\n")
    assert got == ["csel x0, x3, x4, eq", "return x0;"], got
    # What a cut may write counts as written by its block. A loop that stores x17 at
    # its head and has the barrier after carries it; it printed 7 for every trip.
    got = _lift_485("mov x17, #7\nmov x5, #0\nand x19, x19, #3\nL1:\ncmp x5, x19\n"
                    "b.ge LX\nstur x17, [x20, #0x17]\n" + _BARRIER_509 % "bl WB\n"
                    + "add x5, x5, #1\nb L1\nLX:\nret\n")
    assert got[:2] == ["var x17_unknown;", "var t0 = 7;"], got
    assert "t0 = x17_unknown;" in got, got
    assert "x20.field_0x18 = t0;" in got and "x20.field_0x18 = 7;" not in got, got


def test_a_call_through_a_pool_slot_is_cut_only_where_the_slot_holds_the_mint_stub():
    """A Smi box whose fall through calls the Code a pool slot holds was cut whatever
    the slot held: the call to a function there was printed nowhere. It is cut only
    where annotate read the slot and it holds the stub that allocates a Mint. With a
    function there, another stub, or a slot the pool says nothing of, the call is a
    call and the test prints (#509)."""
    test = "if (x2 != ((x2.toSigned(31) << 1) >> 1)) {"
    src = _SMI_509 % (_POOL_509 + "stur x2, [x0, #7]\n") + "ret\n"
    assert _lift_pooled_509(src) == ["return x2;"]
    for held in ("foo", "_iso_stub_AllocateDoubleStub", None):
        assert test in _lift_pooled_509(src, held), held
    # The stub that is not a shared one keeps no register, as its `bl` does not.
    src = "mov x12, #7\n" + _SMI_509 % (_POOL_509 + "stur x2, [x0, #7]\n") + _STORE_509
    assert _lift_pooled_509(src, "_iso_stub_AllocateMintStub") == [
        "var x12_unknown;", "x20.field_0x18 = x12_unknown;", "return x2;"]
    assert _lift_pooled_509(src) == ["x20.field_0x18 = 7;", "return x2;"]


#: A function that hands back the d0 it was given, or its d1, past a stack check whose
#: slow path calls `%s`.
_OWN_D0_509 = (_CHECK_509 + "fcmp d1, d0\nb.lt L1\nfmov d0, d1\nL1:\nret\n"
               "LS:\nbl %s\nb LB\n")


def test_a_callee_hands_back_its_d0_past_a_stack_check_only_where_the_stub_is_named():
    """`returns_in_d0` blanked a stack check by its shape, as the lift did, so a
    function whose slow path called another read as one that hands back the d0 it was
    given: the call was no part of what was read (#509). The check is cut where the
    call is the stub's by its name and nowhere else, so rows that carry no notes keep
    it, and the call there is one that may hand a result back."""
    from jadart.expr import returns_in_d0

    def rows(call):
        return _noted_509(_rows_485(_OWN_D0_509 % call), 0x1000)
    assert returns_in_d0(rows("SOVF")) and not returns_in_d0(rows("CALL"))
    assert not returns_in_d0([r[:3] + ("",) for r in rows("SOVF")])
    # The names say what is cut and no more. Past the cut a type test's stub is a
    # call, as it was while a callee's rows had no notes, so a setter that leaves a
    # constant in d0 across one is not said to return it.
    kept = _CHECK_509 + ("fmov d0, #1.00000000\nbl TTS\nmov x0, x22\nret\n"
                         "LS:\nbl SOVF\nb LB\n")
    assert not returns_in_d0(_noted_509(_rows_485(kept), 0x1000))


def test_the_return_resolver_knows_a_stack_check_s_stub_by_the_snapshot_s_names():
    """`make_return_resolver` read a callee's rows with no names. Once a stack check
    was cut by the name of its stub alone, `code_d0` took the stub's call in every
    callee for one that may hand a result back, and two functions of the nine
    binaries' 282,151 ranges that return the d0 they were given past a check stopped
    being counted. Handed the snapshot it names a callee's calls as the lift does
    (`function_name_by_pc`). Without one, or where the call is to another function,
    the check stays code (#509)."""
    _needs_capstone()
    import types
    from jadart.disasm import CodeRange
    from jadart.expr import make_return_resolver
    words = [0xF9402750, 0xEB1001FF, 0x540000A9,    # the check, its `b.ls` to 0x1c
             0x1E602020, 0x5400004B, 0x1E604020,    # fcmp d1, d0; b.lt 0x18; fmov d0, d1
             0xD65F03C0,                            # 0x18: ret
             0x94000000 | (0x40 - 0x1c) // 4,       # 0x1c: bl 0x40
             0x17FFFFFB]                            # 0x20: b 0xc
    words += [0xD503201F] * 7 + [0xD65F03C0, 0xD503201F]

    def image(name):
        return types.SimpleNamespace(
            arch=None, text=b"".join(w.to_bytes(4, "little") for w in words),
            all_ranges=[CodeRange(0x00, 0x24, -1), CodeRange(0x40, 8, -1)],
            symbol_names={0x40: name}, code_ranges={}, data=b"")
    fr = types.SimpleNamespace(names={}, strings={}, functions=[], end_pos=0)
    stub = _STACK_424[7:]
    assert make_return_resolver(image(stub), fr).code_d0(0x00)
    assert not make_return_resolver(image("foo"), fr).code_d0(0x00)
    assert not make_return_resolver(image(stub)).code_d0(0x00)


# --- what a type testing stub hands back (#510) ---

def test_a_type_testing_stub_hands_back_four_registers_and_no_other():
    """A type testing stub gives back the instance, the type and the two type argument
    vectors, x0, x8, x2 and x1, and may leave anything in every other register a call
    may write. The walk forgot there only a register that still read as an argument,
    so a value set in x3 before the stub printed as kept after it, a 7 where the CPU
    stores what the stub left. Every such register now reads after the stub as a name
    no row sets (#510)."""
    for r in ("x3", "x4", "x5", "x6", "x7", "x9", "x10", "x11", "x12", "x13", "x14",
              "x16", "x17"):
        got = _lift_485(f"mov {r}, #7\nbl TTS\nstur {r}, [x20, #23]\nret\n")
        assert got == _lost(r), (r, got)
    # Whatever the register held: a sum, a field, a copy of an argument, its own
    # value at the entry.
    for row in ("add x3, x2, #1", "ldur x3, [x2, #7]", "mov x3, x2", ""):
        got = _lift_485(row + "\nbl TTS\nstur x3, [x20, #23]\nret\n")
        assert got == _lost("x3"), (row, got)
    # The FPU registers go with them: the stub's slow path enters the runtime.
    got = _lift_485("ldur d1, [x2, #7]\nbl TTS\nstur d1, [x20, #23]\nret\n")
    assert got == _lost("d1"), got
    got = _lift_485("scvtf d2, x3\nbl TTS\nfadd d0, d2, d2\nret\n")
    assert got == ["var d2_unknown;", "return d2_unknown + d2_unknown;"], got
    # Two of them are two names.
    got = _lift_485("mov x3, #7\nmov x5, #9\nbl TTS\nstur x3, [x20, #23]\n"
                    "stur x5, [x20, #31]\nret\n")
    assert got == ["var x3_unknown;", "var x5_unknown;", "x20.field_0x18 = x3_unknown;",
                   "x20.field_0x20 = x5_unknown;", "return x0;"], got
    # The stub on one path only: the name is written where that path joins the other.
    got = _lift_485("mov x3, #7\ncbz x1, L1\nbl TTS\nL1:\nstur x3, [x20, #23]\nret\n")
    assert got == ["var x3_unknown;", "var t1 = 7;", "if (x1 != 0) {", "t1 = x3_unknown;",
                   "}",
                   "x20.field_0x18 = t1;", "return x0;"], got
    # Round a loop: the store on the first trip is the 7 and on a later one is not.
    got = _lift_485("and x2, x2, #3\nmov x3, #7\nmov x1, #0\nL1:\ncmp x1, x2\nb.ge L2\n"
                    "stur x3, [x20, #23]\nbl TTS\nadd x1, x1, #1\nb L1\nL2:\nret\n")
    assert "var t1 = 7;" in got and "x20.field_0x18 = t1;" in got, got
    assert "t1 = x3_unknown;" in got and "x20.field_0x18 = 7;" not in got, got


def test_a_type_testing_stub_keeps_what_it_hands_back_and_no_other_stub_changes():
    """The other half, which holds before and after: x1, x2 and x8 come back from a type
    testing stub as they went in, a register set again after the stub is the new value
    with no name declared for the old one, and a stack overflow stub or a write barrier
    still gives back x3 (#510)."""
    kept = ["x20.field_0x18 = 7;", "return x0;"]
    for r in ("x1", "x2", "x8"):
        got = _lift_485(f"mov {r}, #7\nbl TTS\nstur {r}, [x20, #23]\nret\n")
        assert got == kept, (r, got)
    got = _lift_485("mov x3, #9\nbl TTS\nmov x3, #7\nstur x3, [x20, #23]\nret\n")
    assert got == kept, got
    for stub in ("SOVF", "SOVFF", "WB", "AWB"):
        got = _lift_485(f"mov x3, #7\nbl {stub}\nstur x3, [x20, #23]\nret\n")
        assert got == kept, (stub, got)


def test_an_fpu_register_is_lost_at_a_stub_only_where_a_row_reads_it():
    """A type testing stub loses the FPU registers too, and one that is read after it
    reads as a name no row sets. Liveness alone cannot say which is read: the 0.0
    compiled code makes, `eor v1.16b, v1.16b, v1.16b`, counts as a read of the register
    it zeroes, so a double left in d1 before the stub took a name there that no line
    read. The rows past the stub are asked, and the zeroing is no read (#510)."""
    zero = "eor v1.16b, v1.16b, v1.16b\n"
    load, store = "ldur d1, [x2, #7]\n", "stur d1, [x20, #23]\nret\n"
    # Zeroed before any row reads it, on every path: nothing is named.
    for src in (load + "bl TTS\n" + zero + store,
                load + "cbz x1, L1\nbl TTS\nL1:\n" + zero + store):
        assert _lift_485(src) == ["x20.field_0x18 = 0.0;", "return x0;"], src
    # Zeroed in the stub's own block: the stub gives it no name there, so the one name
    # the join takes is the first.
    got = _lift_485(load + "cbz x1, L1\nbl TTS\n" + zero + "L1:\n" + store)
    assert got == ["var t0;", "if (x1 != 0) {", "t0 = 0.0;", "} else {",
                   "t0 = x2.field_0x8;", "}", "x20.field_0x18 = t0;", "return x0;"], got
    # Zeroed on one path and read on the other.
    got = _lift_485(load + "bl TTS\ncbz x1, L1\n" + zero + "L1:\n" + store)
    assert got == ["var d1_unknown;", "var t1 = d1_unknown;", "if (x1 != 0) {",
                   "t1 = 0.0;", "}",
                   "x20.field_0x18 = t1;", "return x0;"], got
    # Read past a second stub, in a later block, that keeps the FPU registers.
    got = _lift_485(load + "bl TTS\ncbz x1, L1\nmov x5, #1\nL1:\nbl SOVFF\n" + store)
    assert got == ["var d1_unknown;", "x20.field_0x18 = d1_unknown;", "return x0;"], got
    # Read by a loop past the stub.
    got = _lift_485(load + "bl TTS\nL1:\ncbz x1, L2\nstur d1, [x20, #23]\nb L1\n"
                    "L2:\nret\n")
    assert got[0] == "var d1_unknown;" and "x20.field_0x18 = d1_unknown;" in got, got
    assert "x2.field_0x8" not in " ".join(got), got
    # A `ret` that hands back d0 reads it. One that hands back x0 does not, though a
    # path to it goes round the zeroing that liveness takes for a read.
    assert _lift_485("ldur d0, [x2, #7]\nbl TTS\nret\n") == ["var d0_unknown;",
                                                             "return d0_unknown;"]
    got = _lift_485("ldur d0, [x2, #7]\nstur d0, [x20, #31]\ncbz x1, L1\nbl TTS\nL1:\n"
                    "cbz x2, L2\neor v0.16b, v0.16b, v0.16b\nstur d0, [x20, #23]\n"
                    "L2:\nmov x0, x22\nret\n")
    assert got == ["x20.field_0x20 = x2.field_0x8;", "if (x2 != 0) {",
                   "x20.field_0x18 = 0.0;", "}", "return NULL;"], got


def test_the_rows_past_a_stub_are_read_once_however_many_stubs_ask():
    """Each stub that loses an FPU register asks which rows past it read the register.
    Walked afresh for each one, a crafted function of 4,000 stubs took 173 s where main
    takes 0.4 s. The rows are read once for the function and the answer kept, whatever
    the number of stubs (#510). The d1 stored at the end is one they each lose."""
    import jadart.expr as E
    passes, real = [], E.Lifter._backward

    def counted(self, step, live_in, init, *a):
        if "_fpu_read_ahead" in step.__qualname__:
            passes.append(self)
        return real(self, step, live_in, init, *a)
    E.Lifter._backward = counted
    try:
        for n in (50, 300):
            del passes[:]
            stubs = "".join(f"cbz x1, L{k}\nbl TTS\nL{k}:\n" for k in range(n))
            got = _lift_485("ldur d1, [x2, #7]\n" + stubs + "stur d1, [x20, #23]\nret\n")
            assert re.fullmatch(r"x20\.field_0x18 = t\d+;", got[-2]), (n, got[-3:])
            # once for each lift, and this one is lifted again to hoist its names
            assert 0 < len(passes) == len(set(map(id, passes))) <= 2, (n, len(passes))
    finally:
        E.Lifter._backward = real


def test_what_a_stub_reads_is_worked_out_once_for_all_who_call_it():
    """`forwards` asks what a callee reads, and for a stub it decoded the stub and built
    its graph at every call it came to: 186 stubs 2,740 times on the clean fixture. It
    is a property of the stub alone, so it is asked once (#596)."""
    _needs_capstone()
    from jadart import expr
    from jadart.disasm import CodeRange
    ret, mov = 0xD65F03C0, 0xAA0203E0                       # mov x0, x2
    bl = lambda frm, to: 0x94000000 | (to - frm) // 4 & 0x3FFFFFF           # noqa: E731
    words = [mov, ret]
    for k in range(6):                                      # six callers of the stub
        words += [bl(8 + 8 * k, 0), ret]
    image, _all = _image_of(words)
    image.all_ranges = [CodeRange(8 * k, 8, -1) for k in range(7)]
    real, asked = expr._handed_on, []

    def counted(rows, reads, stub=False):
        asked.append((rows[0][0], stub))
        return real(rows, reads, stub)

    expr._handed_on = counted
    try:
        arity = expr.make_arity_resolver(image)
        got = [arity.forwards(8 + 8 * k) for k in range(6)]
    finally:
        expr._handed_on = real
    assert got == [("x2", "d0")] * 6            # a `ret` reads d0 as well as x0
    assert [a for a in asked if a[1]] == [(0, True)], asked


def test_a_write_barrier_called_through_the_thread_keeps_what_its_stub_keeps():
    """#575: a deferred unit reaches the barrier stubs by the entry the thread holds,
    `ldr x30, [x26, #0x208]; blr x30` for the array's at 3.12.2. That was a call, which
    destroys x2, and the list `pm` of tsdm_client fills read as `x2_unknown` after the
    first store. At either entry of the release it is the barrier it is by `bl`."""
    src = "mov x2, #7\n" + _BARRIER_509 + _STORE_509.replace("x12", "x2")
    for dart, slots in (("3.12.2", (0x200, 0x208)), ("3.10.9", (0x1f8, 0x200))):
        for off in slots:
            got = _lift_485(src % f"ldr x30, [x26, #{off:#x}]\nblr x30\n", dart=dart)
            assert got == _KEPT_509, (dart, off, got)


def test_a_field_read_before_a_stub_that_runs_dart_code_is_printed_before_it():
    """A late field's initializer, and whatever runs over an `await` or a `yield`, may
    write any field. One read before such a stub and spilled round it printed after it,
    `t0.field_0x28 = x1.field_0x18 * d0;` below the call, where the machine stores the
    value the field had. A stub that runs nothing of the program's still costs no name,
    and one nobody knows counts as a call (#589)."""
    from jadart.expr import _runs_dart, lift_function
    asm = """
stp x29, x30, [x15, #-0x10]!
mov x29, x15
sub x15, x15, #0x10
ldur d3, [x1, #0x17]
fmul d3, d3, d0
stur d3, [x29, #-0x10]
bl #0x9000
ldur d0, [x29, #-0x10]
stur d0, [x0, #0x27]
mov x15, x29
ldp x29, x30, [x15], #0x10
ret
"""
    rows = _noted_509(_rows_485(asm), 0x1000)

    def lift(callee):
        return [ln.strip() for ln in lift_function(
            [(a, mn, op, f"  ; -> {callee}" if mn == "bl" else "")
             for a, mn, op, _n in rows])]
    runs = ("InitLateStaticField", "InitLateFinalStaticField", "InitLateInstanceField",
            "InitSharedLateStaticField", "InitLateFinalInstanceField", "YieldAsyncStar",
            "SuspendSyncStarAtYield", "SuspendSyncStarAtStart", "CallClosureNoSuchMethod",
            "SomeStubOfALaterRelease")
    for name in (*runs, "Await", "AwaitWithTypeCheck"):
        stub = f"_iso_stub_{name}Stub"
        got = lift(stub)
        call = "await ..." if name[:5] == "Await" else name + "(...)"
        assert got[-4:] == ["var t0 = x1.field_0x18 * d0;", f"var t1 = {call};",
                            "t1.field_0x28 = t0;", "return t1;"], (name, got)
        assert _runs_dart(stub)
    for name in ("InitAsync", "CloneContext", "AllocateContext", "AllocateArray"):
        stub = f"_iso_stub_{name}Stub"
        got = lift(stub)
        assert got[-2:] == ["t0.field_0x28 = x1.field_0x18 * d0;", "return t0;"], got
        assert not _runs_dart(stub)
    for name in ("StackOverflowSharedWithoutFPURegs", "ArrayWriteBarrier", "Throw",
                 "DefaultTypeTest", "RangeErrorSharedWithFPURegs", "CloneSuspendState",
                 "InitSyncStar", "InitAsyncStar", "DoubleToInteger",
                 "InstantiateTypeArguments", "Subtype2TestCache"):
        assert not _runs_dart(f"_iso_stub_{name}Stub"), name
