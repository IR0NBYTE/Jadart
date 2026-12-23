"""The arm32 target."""
import os
import re

from helpers import (
    _A32_ANCHOR, CLEAN, CORPUS, _STACK_424, _ann, _capstone_available, _skip, _word_image,
)


def test_arm32_target_table_is_right_where_it_is_checkable():
    """The arm32 roles are built and correct; the tier that uses them is still gated.

    A role table is a claim about the calling convention, and the two claims most able to
    do harm quietly are which register is the thread and which thread offsets hold the Bool
    singletons, getting the second pair backwards inverts every boolean in the output.
    Both are pinned here against real source: benchWithdraw returns false on the
    over-balance path and true on the success path, so THR+0x3c and THR+0x38 are not a
    reading of the SDK that happens to look plausible.

    What this does NOT assert is that arm32 is liftable. It is not, and semdiff says so:
    3/9 to 5/9 against the app's own source where arm64 scores 9/9. See LIFTABLE_ARCHS.
    """
    if not _capstone_available():
        _skip("  SKIP test_arm32_target_table_is_right_where_it_is_checkable")
    arm32 = os.path.join(CORPUS, "arm32-3.3.4", "libapp.so")
    if not os.path.exists(arm32):
        _skip("  SKIP test_arm32_target_table_is_right_where_it_is_checkable (no arm32)")
    from jadart import expr as E
    from jadart.disasm import (load_instructions, disassemble_range, build_pool_map,
                               function_name_by_pc)
    from jadart.program import instance_function_refs, receiver_for

    assert E.ARM32.roles["r10"] == "THR" and E.ARM32.consts_base == "THR"
    assert E.ARM32.consts == {0x34: "null", 0x38: "true", 0x3c: "false"}
    assert E.ARM32.arg_regs == (), "arm32 has no kCpuRegistersForArgs; args go on the stack"
    # Still gated, and the gate is the point: a table is not a measurement.
    assert "arm" not in E.LIFTABLE_ARCHS and "arm" in E.TARGETS

    image, fr, hdr = load_instructions(arm32)
    pc_to_name = function_name_by_pc(image, fr)
    pool_map = build_pool_map(fr)
    pc = next(pc for pc, n in pc_to_name.items() if n == "benchWithdraw")
    cr = next(c for c in image.all_ranges if c.pc_offset == pc)
    ann = _ann(image, disassemble_range(image, cr), pc_to_name, pool_map)
    recv = receiver_for(cr.owner_ref, instance_refs=instance_function_refs(fr))
    with E.use_target(E.ARM32):
        body = "\n".join(E._lift_function(ann, pool_map, recv, None, "  ", 1, None))
    # `bool benchWithdraw(int amount) { if (amount > balance) return false;
    #                                   balance -= amount; return true; }`
    assert "return false;" in body, body
    assert "return true;" in body, body
    assert body.index("return true;") < body.index("return false;"), (
        "the singletons are the wrong way round: " + body)

    # ...and the target binding is restored, so one lift cannot leak into the next.
    assert E._T is E.ARM64 and E.ARG_REGS == E.ARM64.arg_regs


# ── branch operands decided by the instruction word, not the mnemonic (#37) ─

#: nop x4 so every target is >= 0x10 and printed in hex, then the forms under test.
_A32_WORDS = [0xE320F000] * 4 + [
    0x0A000002,   # 0x10 beq   0x20
    0x9B000003,   # 0x14 blls  0x28
    0xEA000000,   # 0x18 b     0x20
    0xEB000000,   # 0x1c bl    0x24
    0xE59F0008,   # 0x20 ldr r0, [pc, #8]   (reads PC, but no code address)
    0xE12FFF1E,   # 0x24 bx lr
    0xE8BD8010,   # 0x28 pop {r4, pc}
    0xE1A0900F,   # 0x2c mov sb, pc
    0x1AFFFFF6,   # 0x30 bne   0x10   (backward: the immediate is negative)
    0x9BFFFFF5,   # 0x34 blls  0x10
]


def _disasm_cli(monkeypatch, image, *extra):
    """Run the real `disasm` command over a synthetic image."""
    import io
    import types
    import contextlib
    from jadart import cli, disasm
    fr = types.SimpleNamespace(functions=[], strings={}, names={}, pool=[], arrays={},
                               smi_values={}, codes=[])
    monkeypatch.setattr(disasm, "load_instructions", lambda p: (image, fr, None))
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = cli.main(["disasm", CLEAN, f"0x{image.anchor_va:x}", *extra])
    return rc, buf.getvalue()


def test_arm32_conditional_branches_print_as_addresses_in_disasm(monkeypatch):
    """arm32's conditional branches print their target as a virtual address.

    The print layer decided which operands were code addresses from the mnemonic, a list
    that knew arm64's `b.eq` and not arm32's `beq` or `blls`, so over every range of
    arm32-2.19.6 48,839 of 85,944 targets stayed pc_offsets beside virtual addresses. The
    word decides it now."""
    if not _capstone_available():
        _skip("  SKIP test_arm32_conditional_branches_print_as_addresses_in_disasm"
              " (no capstone)")
    rc, out = _disasm_cli(monkeypatch, _word_image(_A32_WORDS, "arm", _A32_ANCHOR))
    assert rc == 0, out
    lines = {" ".join(line.split()) for line in out.splitlines()}
    want = {"0x154e10 beq 0x154e20", "0x154e14 blls 0x154e28",
            "0x154e18 b 0x154e20", "0x154e1c bl 0x154e24",
            "0x154e30 bne 0x154e10", "0x154e34 blls 0x154e10",
            # PC is read or written, but no code address is named: left as printed
            "0x154e20 ldr r0, [pc, #8]", "0x154e24 bx lr", "0x154e28 pop {r4, pc}",
            "0x154e2c mov sb, pc"}
    missing = want - lines
    assert not missing, f"missing {sorted(missing)} in:\n{out}"


def test_arm32_conditional_branches_json_target_va(monkeypatch):
    """`-j` carries target_va for arm32 conditional branches; `operands` stays as is."""
    import json as _json
    if not _capstone_available():
        _skip("  SKIP test_arm32_conditional_branches_json_target_va (no capstone)")
    rc, out = _disasm_cli(monkeypatch, _word_image(_A32_WORDS, "arm", _A32_ANCHOR), "-j")
    assert rc == 0, out
    rows = {i["addr"]: i for i in _json.loads(out)["functions"][0]["instructions"]}
    assert rows[0x10]["operands"] == "#0x20"            # capstone's text is kept as is
    assert rows[0x10]["target_va"] == 0x154E20          # beq
    assert rows[0x14]["target_va"] == 0x154E28          # blls
    assert rows[0x18]["target_va"] == 0x154E20          # b
    assert rows[0x1C]["target_va"] == 0x154E24          # bl
    assert rows[0x30]["target_va"] == 0x154E10          # bne, backward
    assert rows[0x34]["target_va"] == 0x154E10          # blls, backward
    for a in (0x20, 0x24, 0x28, 0x2C):
        assert rows[a]["target_va"] is None, rows[a]


def test_arm32_conditional_calls_are_named(monkeypatch):
    """A conditional call names its callee, the way an unconditional one always did.

    The name was looked up only for `bl` and `b`, so `blls` to the stack-overflow stub and
    `bleq` to the null-error stubs went unnamed: 9,554 calls on arm32-2.19.6."""
    if not _capstone_available():
        _skip("  SKIP test_arm32_conditional_calls_are_named (no capstone)")
    image = _word_image(_A32_WORDS, "arm", _A32_ANCHOR)
    image.symbol_names = {0x28: "callee"}
    rc, out = _disasm_cli(monkeypatch, image)
    assert rc == 0, out
    lines = {" ".join(line.split()) for line in out.splitlines()}
    assert "0x154e14 blls 0x154e28 ; -> callee" in lines, out


def test_tier1_labels_arm32_conditional_branches():
    """Tier 1 gives an arm32 conditional branch a block label, as it does arm64's.

    `decompile -t 1` printed `blt #0x3e984` under a virtual-address header, unlabelled,
    while the `b` beside it got `L1`: over every range of arm32-2.19.6, 7,583 targets
    were labelled where the word gives 35,458."""
    if not _capstone_available():
        _skip("  SKIP test_tier1_labels_arm32_conditional_branches (no capstone)")
    from jadart.branches import row_kinds
    from jadart.disasm import disassemble_range, render_body
    image = _word_image(_A32_WORDS, "arm", _A32_ANCHOR)
    dis = disassemble_range(image, image.all_ranges[0])
    body = [" ".join(line.split()) for line in
            render_body(dis, {}, None, kinds=row_kinds(image, dis), show=None)]
    # beq and b both land on 0x20, the backward bne on 0x10; blls is a call, no label
    assert "beq L1" in body and "b L1" in body and "bne L0" in body, body
    assert "L0:" in body and "L1:" in body, body
    assert not any(line.startswith("blls L") for line in body), body


def test_tier2_names_arm32_conditional_calls(monkeypatch, tmp_path):
    """Tier 2 names a conditional call, as tier 1 does, and keeps its condition.

    #41 found callees from the instruction word only where `annotate` was given the row
    kinds, and the tier 2 callers did not pass them: `export -t 2` of arm32-2.19.6 named
    0 of the 8,375 conditional calls it prints, 7,046 of which `-t 1` names (#42).
    `annotate` requires them now. This goes through decompile_class and export, over a
    one-method class on the synthetic image, and also checks that no call or branch
    operand in either tier is left a pc_offset (#43)."""
    import importlib
    import types
    if not _capstone_available():
        _skip("  SKIP test_tier2_names_arm32_conditional_calls (no capstone)")
    program, disasm = importlib.import_module("jadart.program"), importlib.import_module(
        "jadart.disasm")
    image = _word_image(_A32_WORDS, "arm", _A32_ANCHOR)
    image.symbol_names = {0x28: "callee"}              # the target of `blls` at 0x14
    image.code_ranges = {7: image.all_ranges[0]}
    fr = types.SimpleNamespace(functions=[(7, 1, 3, 0)], strings={1: "run"},
                               names={1: "run"}, pool=[], arrays={}, smi_values={},
                               codes=[], field_meta=None, classes=[], spans=[],
                               library_urls={}, class_library={}, class_script={},
                               script_urls={}, closure_parent={}, func_data={})
    box = types.SimpleNamespace(name="Box", ref=3, super_name="Object", members=[])
    prog = types.SimpleNamespace(user_classes=lambda: [box], classes=[box],
                                 libraries=lambda: {"package:app/box.dart": [box]},
                                 epoch_name="e", dart="2.19.6")
    hdr = types.SimpleNamespace(arch="arm")
    monkeypatch.setattr(disasm, "load_instructions", lambda path: (image, fr, hdr))
    monkeypatch.setattr(program, "build_program", lambda fr, hdr: prog)
    export = importlib.import_module("jadart.export")
    for tier in (1, 2):
        out = program.decompile_class("synthetic", "Box", tier=tier)
        tree = tmp_path / f"t{tier}"
        export.export("synthetic", str(tree), tier=tier)
        sources = (tree / "sources").rglob("*")
        out += "".join(f.read_text() for f in sources if f.is_file())
        body = [" ".join(line.split()) for line in out.splitlines()]
        # once from decompile_class and once from the exported source, and written as
        # a virtual address (#43)
        assert body.count("blls 0x154e28 ; -> callee") == 2, (tier, out)
        assert not any(line.startswith("call callee") for line in body), out
        if tier == 1:                       # an unnamed call, and a backward call
            assert "bl 0x154e24" in body and "blls 0x154e10" in body, out
        assert not any(re.match(r"b\w* #0x", line) for line in body), out
    try:
        disasm.annotate([(0x14, "blls", "#0x28")], {0x28: "callee"})
    except TypeError:
        pass                               # no caller can fall back to the mnemonic test
    else:
        assert False, "annotate ran without the row kinds"


def test_a32_exit_reads_returns_and_indirect_jumps_off_the_word():
    """Which arm32 words leave the function: the forms of return and indirect jump, with
    their condition, and not calls, compares or ordinary data processing (#45)."""
    from jadart.branches import a32_exit
    want = {0xE8BD8800: ("", True),      # pop {fp, pc}
            0x08BD8800: ("eq", True),    # popeq {fp, pc}
            0xE12FFF1E: ("", True),      # bx lr
            0x012FFF1E: ("eq", True),    # bxeq lr
            0xE12FFF12: ("", False),     # bx r2
            0xE49DF004: ("", True),      # ldr pc, [sp], #4, printed pop {pc}
            0xE590F000: ("", False),     # ldr pc, [r0]
            0x159AF01C: ("ne", False),   # ldrne pc, [sl, #0x1c]
            0xE8908000: ("", False),     # ldm r0, {pc}
            0xE1A0F00E: ("", True),      # mov pc, lr
            0xE08FF100: ("", False),     # add pc, pc, r0, lsl #2
            0xE12FFF32: None,            # blx r2, a call
            0xEB000000: None,            # bl
            0xEA000000: None,            # b, a direct branch row_kinds reads
            0xE3500000: None,            # cmp r0, #0
            0xE1A00001: None,            # mov r0, r1
            0xE5D0F000: None,            # ldrb pc, [r0], not a word load
            0xE8BD0800: None}            # pop {fp}
    for w, ex in want.items():
        assert a32_exit(w) == ex, (hex(w), a32_exit(w), ex)


def test_arm32_returns_and_indirect_jumps_end_their_block():
    """A return or indirect jump ends its block with no successor, and a conditional one
    ends it with an exit as well as the fallthrough.

    build_cfg ended a block only at `b`, `ret`, `br`, `bx` and the conditional branches,
    so arm32's usual return, `pop {fp, pc}`, got an edge to the code after it, and tier 2
    rendered that code as if it ran after the return: in a quarter of the functions of
    every arm32 build (#45)."""
    if not _capstone_available():
        _skip("  SKIP test_arm32_returns_and_indirect_jumps_end_their_block"
              " (no capstone)")
    from jadart.branches import exits, row_kinds
    from jadart.cfg import build_cfg, render, structure
    from jadart.disasm import annotate, disassemble_range

    def cfg(words):
        image = _word_image(words, "arm", _A32_ANCHOR)
        dis = disassemble_range(image, image.all_ranges[0])
        ann = annotate(dis, {}, None, kinds=row_kinds(image, dis))
        blocks, entry = build_cfg(ann, exits=exits(image, dis))
        body = [line.strip() for line in render(blocks, structure(blocks, entry),
                                                show=None)]
        return blocks, body

    # cmp r0, #0; bne #0x10; mov r0, #1; pop {fp, pc}; mov r0, #2; pop {fp, pc}
    blocks, body = cfg([0xE3500000, 0x1A000001, 0xE3A00001, 0xE8BD8800,
                        0xE3A00002, 0xE8BD8800])
    assert blocks[0x8].succ == [] and blocks[0x8].exit == "return", blocks[0x8]
    assert body.count("return;") == 2 and not any("pop" in line for line in body), body
    # each of these ends its block; on main each one stayed in the middle of it
    for word, exit_kind, conditional in ((0x012FFF1E, "return", True),   # bxeq lr
                                         (0x18BD8800, "return", True),   # popne {fp, pc}
                                         (0xE49DF004, "return", False),  # pop {pc}
                                         (0xE8908000, "jump", False),    # ldm r0, {pc}
                                         (0xE1A0F00E, "return", False),  # mov pc, lr
                                         (0x159AF01C, "jump", True)):    # ldrne pc, [...]
        blocks, body = cfg([0xE3500000, word, 0xE3A00001, 0xE12FFF1E])
        blk = blocks[0]
        assert blk.insns[-1][0] == 4 and blk.exit == exit_kind, (hex(word), blk)
        assert blk.cexit == conditional, (hex(word), blk)
        assert blk.succ == ([8] if conditional else []), (hex(word), blk.succ)
        if conditional:
            leave = "return;" if exit_kind == "return" else "ldrne pc, [sl, #0x1c]"
            i = body.index("if (r0 != 0) {" if word == 0x18BD8800 or word == 0x159AF01C
                           else "if (r0 == 0) {")
            assert body[i + 1] == leave, (hex(word), body)
    # at a loop header too, where the header went the unconditional way and its exit
    # was dropped, so the loop read as having no way out
    for word, leave in ((0x159AF01C, "ldrne pc, [sl, #0x1c]"), (0x012FFF1E, "return;")):
        # mov r0, #1; cmp r0, #0; <exit>; add r0, r0, #1; b #4; bx lr
        blocks, body = cfg([0xE3A00001, 0xE3500000, word, 0xE2800001, 0xEAFFFFFB,
                            0xE12FFF1E])
        assert "while (true) {" in body and leave in body, (hex(word), body)
        assert body[body.index(leave) - 1].startswith("if ("), (hex(word), body)


def test_a_condition_reads_the_compare_arm32_puts_further_back():
    """On arm32 the flags a branch reads were often set a step further back than the
    instruction before it, and 8,606 of arm32-2.19.6's tier 2 conditions printed as
    `? op ?` (#70): a double compared with `vcmp.f64` then `vmrs`, the 64-bit equality
    `cmp; cmpeq`, the Smi tag test `asrs rD, rS, #1; blo`, and a second branch on the same
    compare, which starts a block of its own. A float `vs` is a NaN test, and printed as
    `d0 vs d1` it named no predicate at all."""
    from jadart.cfg import _cond_for, build_cfg

    def rows(*t):
        return [(i * 4, mn, op, "") for i, (mn, op) in enumerate(t)]
    vcmp = ("vcmp.f64", "d0, d1"), ("vmrs", "APSR_nzcv, fpscr")
    assert _cond_for(rows(*vcmp), "bgt", "#0x40") == "d0 > d1"
    assert _cond_for(rows(*vcmp), "bvs", "#0x40") == "isNaN(d0) || isNaN(d1)"
    against_zero = rows(("vcmp.f64", "d0, #0"), vcmp[1])
    assert _cond_for(against_zero, "bvc", "#0x40") == "!(isNaN(d0))"
    assert _cond_for(rows(("fcmp", "d2, d2")), "b.vs", "#0x40") == "isNaN(d2)"
    chain = ("cmp", "r1, #0"), ("cmpeq", "r0, #0")
    assert _cond_for(rows(*chain), "beq", "#0x40") == "r1 == 0 && r0 == 0"
    assert _cond_for(rows(*chain), "bne", "#0x40") == "r1 != 0 || r0 != 0"
    assert "?" in _cond_for(rows(*chain), "bgt", "#0x40")     # not one compare's flags
    smi = rows(("asrs", "r1, r0, #1"))
    assert _cond_for(smi, "blo", "#0x40") == "(r0 & 1) == 0"
    assert _cond_for(smi, "beq", "#0x40") == "(r0 >> 1) == 0"
    assert "?" in _cond_for(rows(("asrs", "r0, r0, #1")), "blo", "#0x40")    # source gone
    blocks, _ = build_cfg(rows(("cmp", "r0, r1"), ("blt", "#0x10"), ("bgt", "#0x14"),
                               ("mov", "r0, #0"), ("bx", "lr"), ("bx", "lr")))
    assert blocks[0].cond == "r0 < r1" and blocks[8].cond == "r0 > r1", blocks
    # a second predecessor could have set other flags, so it stays unread
    blocks, _ = build_cfg(rows(("cmp", "r0, r1"), ("blt", "#0x8"), ("bgt", "#0x14"),
                               ("b", "#0x8"), ("bx", "lr"), ("bx", "lr")))
    assert "?" in blocks[8].cond, blocks


def test_code_target_refuses_when_capstone_token_disagrees():
    """A printed target that the word does not give is left exactly as printed."""
    from jadart.disasm import rebase_operand, target_va
    image = _word_image(_A32_WORDS, "arm", _A32_ANCHOR)
    assert rebase_operand(image, 0x10, "#0x20") == "0x154e20"
    assert target_va(image, 0x10, "#0x20") == 0x154E20
    # the word at 0x10 says 0x20; a printed 0x24 is a disagreement, so neither is trusted
    assert rebase_operand(image, 0x10, "#0x24") == "#0x24"
    assert target_va(image, 0x10, "#0x24") is None
    # a word that is not a branch keeps its operand even when the operand looks like one
    assert rebase_operand(image, 0x20, "#0x20") == "#0x20"


def test_arm32_corpus_disasm_conditional_branch_and_call():
    """The same on a real arm32 build, when the research corpus is checked out."""
    import io
    import contextlib
    if not _capstone_available():
        _skip("  SKIP test_arm32_corpus_disasm_conditional_branch_and_call (no capstone)")
    lib = os.path.join(CORPUS, "arm32-2.19.6", "libapp.so")
    if not os.path.exists(lib):
        _skip("  SKIP test_arm32_corpus_disasm_conditional_branch_and_call (no corpus)")
    from jadart import cli
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        cli.main(["disasm", lib, "isolate+0x972c"])
    out = " ".join(buf.getvalue().split())
    # anchor 0x154e00; radare2 and LLVM objdump both give these targets
    assert "bne 0x15e568" in out, out
    assert "blls 0x356c04" in out, out
    assert "#0x9768" not in out and "#0x201e04" not in out, out


def test_arm32_corpus_decompile_tier1_labels_conditional_branches():
    """`decompile -t 1` labels both `blt` in `CertificateException`, the issue's example.

    render_body is tested on its own above; this goes through decompile_class, so a tier-1
    caller that stops passing the word-decided kinds fails here."""
    if not _capstone_available():
        _skip("  SKIP test_arm32_corpus_decompile_tier1_labels_conditional_branches"
              " (no capstone)")
    lib = os.path.join(CORPUS, "arm32-2.19.6", "libapp.so")
    if not os.path.exists(lib):
        _skip("  SKIP test_arm32_corpus_decompile_tier1_labels_conditional_branches"
              " (no corpus)")
    from jadart.program import decompile_class
    out = decompile_class(lib, "CertificateException", structured=False)
    body = [" ".join(line.split()) for line in out.splitlines()]
    blt = [line for line in body if line.startswith("blt ")]
    assert len(blt) == 2 and all(line.split()[1].startswith("L") for line in blt), blt
    for line in blt:
        assert line.split()[1] + ":" in body, (line, out)


def test_a_copy_of_r10_is_the_thread_on_arm32_too():
    """arm32 keeps the thread in r10 and reads null, true and false out of it, so a copy
    of r10 reads them as r10 does, and its other slots at the offset as written (#273).
    arm32 is not in LIFTABLE_ARCHS, so this binds the target directly, as the arm32
    target test does. The width is matched loosely: it is not what this is about."""
    from jadart import expr as E
    rows = [("mov", "r4, sl"), ("ldr", "r0, [r4, #0x38]"), ("ldr", "r1, [r4, #0x40]"),
            ("str", "r1, [r4, #0x44]"), ("str", "r0, [r2, #7]"), ("bx", "lr")]
    with E.use_target(E.ARM32):
        body = [ln.strip() for ln in E._lift_function(
            [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)],
            None, None, None, "  ", 1, None)]
    assert re.fullmatch(r"THR\.field\d*_0x44 = THR\.field\d*_0x40;", body[0]), body
    assert re.fullmatch(r"r2\.field\d*_0x8 = true;", body[1]), body
    assert body[-1] == "return true;", body
    assert E._T is E.ARM64


def test_lr_on_arm32_rows_is_untagged_only_as_a_return_address():
    """r14 is arm32's LR and the same rule holds there: a Code object it is loaded with is
    read at its tagged offset, the entry value and a call's return address at the offset
    as written (#280). arm32 is not in LIFTABLE_ARCHS, so no command lifts its rows; this
    binds the target directly, as the arm32 tests do. The width is matched loosely."""
    from jadart import expr as E

    def lift(rows):
        with E.use_target(E.ARM32):
            return [ln.strip() for ln in E._lift_function(
                [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)],
                None, None, None, "  ", 1, None)]
    read = [("ldr", "r0, [lr, #3]"), ("str", "r0, [r1, #3]"), ("bx", "lr")]
    got = lift([("ldr", "lr, [r5, #0x1f]")] + read)
    assert re.fullmatch(r"r1\.field\d*_0x4 = pool_0x1f\.field\d*_0x4;", got[0]), got
    got = lift(read)
    assert re.fullmatch(r"r1\.field\d*_0x4 = LR\.field\d*_0x3;", got[0]), got
    got = lift([("bl", "#0x100")] + read)
    assert any(re.fullmatch(r"r1\.field\d*_0x4 = \w+\.field\d*_0x3;", ln)
               for ln in got), got
    assert E._T is E.ARM64


def test_a_smi_untag_on_arm32_rows_reads_bit_31_as_the_sign():
    """arm32 is not in LIFTABLE_ARCHS, so no command lifts its rows, and its SmiUntag is
    `asr` (kSmiBits 30 on a 32-bit word). The branch runs if a caller binds the target
    directly, as the arm32 tests do, and prints the exact form there too (#285)."""
    from jadart import expr as E
    rows = [("sbfx", "r0, r1, #1, #0x1f"), ("str", "r0, [r2, #7]"), ("bx", "lr")]
    with E.use_target(E.ARM32):
        body = [ln.strip() for ln in E._lift_function(
            [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)],
            None, None, None, "  ", 1, None)]
    assert any(ln.endswith(" = r1.toSigned(32) >> 1;") for ln in body), body
    assert E._T is E.ARM64


def test_an_arm32_stack_check_is_blanked_only_where_its_call_is_to_the_stub():
    """arm32 makes the branch of a stack check the call itself, `blls` to the stub,
    and the three rows were blanked whatever the `blls` called (#509). They are
    where the note names the stack overflow stub, and stay where it names anything
    else or nothing."""
    from jadart import expr

    def strip(note):
        rows = [(0, "ldr", "ip, [sl, #0x1c]", ""), (4, "cmp", "sp, ip", ""),
                (8, "blls", "#0x100", note), (0xc, "bx", "lr", "")]
        return [r[1] for r in expr.strip_boilerplate(rows)[:3]]
    with expr.use_target(expr.ARM32):
        assert strip(_STACK_424) == ["nop"] * 3
        writes = {}
        expr.strip_boilerplate([(0, "ldr", "ip, [sl, #0x1c]", ""),
                                (4, "cmp", "sp, ip", ""),
                                (8, "blls", "#0x100", _STACK_424)], None, writes)
        # LR is the call's, and r12 holds the limit the check loaded.
        assert set(writes) == {8} and writes[8] >= {"r14", "r12"}, writes
        assert strip("  ; -> callee") == ["ldr", "cmp", "blls"]
        assert strip("") == ["ldr", "cmp", "blls"]
