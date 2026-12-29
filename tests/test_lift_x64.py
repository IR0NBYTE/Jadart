"""Tier 3 on x86_64."""
import json
import os
import re

from helpers import (
    CLEAN, CLEAN_X64, ROOT, _ROW_REG, _callee_358, _needs_capstone, _unicorn_available,
    _x64_fixture,
)


OBF_X64 = os.path.join(ROOT, "tests/fixtures/obf-x64/lib/x86_64/libapp.so")


def _x64_image(text: bytes):
    from jadart.disasm import InstrImage
    from jadart import versions
    return InstrImage(text=text, pcs=[0], first_code=0, code_ranges={}, all_ranges=[],
                      arch=versions.Arch("x64", 8, True))


def test_x64_decodes_rows_of_any_width_and_stops_at_a_lost_place():
    """x86_64 decodes, one row per instruction of whatever length, and the rows end on
    the range's last byte. A byte capstone rejects is not stepped over as an arm word
    is: x86 decodes from a wrong start into code that looks right, so the sweep has lost
    its place and every byte from there is printed as `.byte`, which no reader takes
    for an instruction (#448)."""
    _needs_capstone()
    from jadart.disasm import CodeRange, disassemble_range, truncated_by
    # push rbp; mov rbp, rsp; mov rax, [r15 + 0x10f]; ret; int3 x3
    code = (b"\x55" b"\x48\x89\xe5" b"\x49\x8b\x87\x0f\x01\x00\x00" b"\xc3"
            b"\xcc\xcc\xcc")
    img = _x64_image(code)
    rows = disassemble_range(img, CodeRange(pc_offset=0, size=len(code), owner_ref=-1))
    assert [(a, mn) for a, mn, _ in rows] == [
        (0, "push"), (1, "mov"), (4, "mov"), (11, "ret"), (12, "int3"), (13, "int3"),
        (14, "int3")], rows
    assert rows[2][2] == "rax, qword ptr [r15 + 0x10f]", rows[2]
    assert rows.end == len(code)

    # 0x06 is `push es`, which 64-bit mode does not have.
    code = b"\x55\x06\x90\x48\x89\xe5"
    rows = disassemble_range(_x64_image(code),
                             CodeRange(pc_offset=0, size=len(code), owner_ref=-1))
    assert [(a, mn, op) for a, mn, op in rows] == [
        (0, "push", "rbp"), (1, ".byte", "0x06"), (2, ".byte", "0x90"),
        (3, ".byte", "0x48"), (4, ".byte", "0x89"), (5, ".byte", "0xe5")], rows
    assert rows.end == len(code)

    # A cut says how much it left out, counted in instructions, not words.
    code = b"\x90" * 10
    cr = CodeRange(pc_offset=0, size=10, owner_ref=-1)
    rows = disassemble_range(_x64_image(code), cr, max_insns=4)
    assert len(rows) == 4 and rows.end == 4 and truncated_by(cr, rows, 4) == 6


def test_x64_bench_check_secret_names_the_literal_it_compares():
    """`benchCheckSecret` compares its argument with 'FLUBENCH{str_literal_compare}',
    and the listing has to say so on the load: one slot off and the note names the
    neighbouring object, so this pins the pool shape on real code, as it did for
    arm32. Both builds, because obfuscation renames the function and not the
    string (#448)."""
    _needs_capstone()
    from jadart.disasm import (named_ranges, disassemble_range, annotate,
                               build_pool_map, function_name_by_pc)
    from jadart.branches import row_kinds
    for path, name in ((CLEAN_X64, "benchCheckSecret"), (OBF_X64, None)):
        image, fr, _hdr = _x64_fixture(path)
        pool = build_pool_map(fr, image.arch)
        names = function_name_by_pc(image, fr)
        if name is None:
            ranges = [(names.get(cr.pc_offset), cr) for cr in image.all_ranges]
        else:
            ranges = named_ranges(image, fr, name)
            assert len(ranges) == 1, ranges
        hits = []
        for _nm, cr in ranges:
            dis = disassemble_range(image, cr)
            for addr, mn, op, note in annotate(dis, names, pool,
                                               kinds=row_kinds(image, dis)):
                if note.endswith('= "FLUBENCH{str_literal_compare}"'):
                    hits.append((cr.pc_offset, mn, op))
        assert len(hits) == 1, (path, hits)
        _pc, mn, op = hits[0]
        assert mn == "mov" and "[r15 + 0x" in op, hits


def test_x64_calls_are_named_after_the_function_or_stub_they_land_on():
    """A direct call is `E8` and a rel32 from the end of the instruction; the target is
    taken from the bytes and kept only where capstone prints the same number, then
    named after the range it starts. The listing names functions and stubs alike, and
    the call graph sees the same edges, so `xrefs` and `functions` agree with it
    (#448)."""
    _needs_capstone()
    from jadart.branches import row_kinds
    from jadart.disasm import (named_ranges, disassemble_range, annotate,
                               function_name_by_pc)
    from jadart.callgraph import build_index
    # call +0x10 (to 0x15); jmp +0 (to 0xa); jne back to 0; ret
    code = b"\xe8\x10\x00\x00\x00" b"\xe9\x00\x00\x00\x00" b"\x75\xf4" b"\xc3"
    code += b"\xcc" * (0x16 - len(code))
    img = _x64_image(code)
    rows = [(0, "call", "0x15"), (5, "jmp", "0xa"), (10, "jne", "0"), (12, "ret", "")]
    assert row_kinds(img, rows) == [("call", 0x15), ("jump", 0xa), ("cjump", 0),
                                    (None, None)]
    # capstone printing another number is not confirmed
    assert row_kinds(img, [(0, "call", "0x16")]) == [("call", None)]

    image, fr, _hdr = _x64_fixture()
    names = function_name_by_pc(image, fr)
    notes = set()                               # FluBenchApp.build builds a ThemeData
    for _nm, cr in named_ranges(image, fr, "build"):
        dis = disassemble_range(image, cr)
        notes.update(note for _a, mn, _op, note in annotate(dis, names, None,
                                                            kinds=row_kinds(image, dis))
                     if mn == "call")
    assert "  ; -> ThemeData." in notes, sorted(notes)[:20]
    (_nm, run), = named_ranges(image, fr, "benchRunAll")
    (_nm, sec), = named_ranges(image, fr, "benchCheckSecret")
    idx = build_index(image, fr)
    assert run.pc_offset in idx.callers.get(sec.pc_offset, []), "xrefs lost the edge"
    assert not idx.undecodable
    stubs = 0
    for cr in image.all_ranges:
        dis = disassemble_range(image, cr)
        stubs += sum(1 for _a, mn, _op, note in annotate(dis, names, None,
                                                         kinds=row_kinds(image, dis))
                     if mn == "call" and "-> _iso_stub_" in note)
    assert stubs > 1000, stubs


def test_x64_async_stubs_are_named_from_the_vm_snapshot_copy():
    """The async entry and return stubs have no root to name them, so they are named
    after the vm snapshot's copy of the same code, and only above a floor that keeps
    out the one-instruction stubs that share their bytes. On x86_64 they are 28 bytes,
    under arm64's floor of 32, so InitAsync went unnamed and 29 calls to it read as
    calls to nothing (#448)."""
    _needs_capstone()
    from jadart.objstore import stub_names
    from jadart.vmstubs import vm_stub_names
    for path in (CLEAN_X64, OBF_X64):
        image, fr, _hdr = _x64_fixture(path)
        got = set(vm_stub_names(image, stub_names(image, fr, image.epoch)).values())
        assert {"_iso_stub_InitAsyncStub", "_iso_stub_ReturnAsyncStub",
                "_iso_stub_InitSyncStarStub", "_iso_stub_AwaitStub"} <= got, got
        assert len(got) == 9, got


def _x64_conds(*rows):
    """The condition tier 2 reads at each conditional jump of `rows`, in address order.
    A row is the hex of one instruction, or a one-byte jcc opcode alone (`"7c"`), which
    is given a rel8 to the `ret` the rows end with (#448)."""
    from jadart.cfg import build_cfg, _is_cond
    from jadart.disasm import CodeRange, disassemble_range, Annotated
    size = sum(len(bytes.fromhex(r)) + (len(r) == 2 and 0x70 <= int(r, 16) <= 0x7f)
               for r in rows)
    code = b""
    for r in rows:
        b = bytes.fromhex(r)
        if len(b) == 1 and 0x70 <= b[0] <= 0x7f:
            b += bytes([size - len(code) - 2])
        code += b
    code += b"\xc3"
    img = _x64_image(code)
    dis = disassemble_range(img, CodeRange(pc_offset=0, size=len(code), owner_ref=-1))
    ann = Annotated((a, m, o, "") for a, m, o in dis)
    ann.end = dis.end
    blocks, _ = build_cfg(ann, tier2=True)
    return [b.cond for _a, b in sorted(blocks.items())
            if b.insns and _is_cond(b.insns[-1][1])]


def test_x64_tier2_reads_the_flags_from_the_row_that_set_them():
    """An x86_64 jump tests the flags the last row that writes them left, and the moves,
    `lea`, `push` and `pop` between write none, so the compare before them is the one.
    But a row stepped over that writes what the compare named changed the value the
    condition would name, and it is `?`. A jump alone in its block, which the one before
    falls into, reads that block's compare, as on arm32 (#448)."""
    _needs_capstone()
    # cmp rdi, rsi; mov rax, rdx; lea rcx, [rax + 8]; push rbx; jl
    assert _x64_conds("4839f7", "4889d0", "488d4808", "53", "7c") == ["rdi < rsi"]
    # cmp rdi, rsi; mov rdi, rdx; jl: the compare's rdi is gone
    assert _x64_conds("4839f7", "4889d7", "7c") == ["?"]
    # cmp rdi, rsi; jl; jg
    assert _x64_conds("4839f7", "7c", "7f") == ["rdi < rsi", "rdi > rsi"]
    # cmp rdi, rsi; jl; mov rax, rdx; jg: past the jump, over a move
    assert _x64_conds("4839f7", "7c", "4889d0", "7f") == ["rdi < rsi", "rdi > rsi"]
    # ...but not over one that writes rdi, in the block of the second jump
    assert _x64_conds("4839f7", "7c", "4889d7", "7f") == ["rdi < rsi", "?"]


def test_x64_tier2_names_each_jump_family_by_what_set_the_flags():
    """Each x86_64 jump reads as the arm64 condition code of its test (`jb` is `lo`,
    unsigned below), and what it means depends on what set the flags: after `cmp`, an
    order of the two sides; after `test`, `sub` and the logical ops, the result against
    0; after `add`, `jb` is a carry out, the sum below what was added (#448)."""
    _needs_capstone()
    cmp = "4839f7"                                  # cmp rdi, rsi
    for op, want in (("7c", "rdi < rsi"), ("7d", "rdi >= rsi"), ("7e", "rdi <= rsi"),
                     ("7f", "rdi > rsi"), ("72", "rdi u< rsi"), ("73", "rdi u>= rsi"),
                     ("76", "rdi u<= rsi"), ("77", "rdi u> rsi"), ("74", "rdi == rsi"),
                     ("75", "rdi != rsi")):
        assert _x64_conds(cmp, op) == [want], op
    assert _x64_conds("4885ff", "74") == ["rdi == 0"]           # test rdi, rdi; je
    assert _x64_conds("4885ff", "78") == ["rdi < 0"]            # test rdi, rdi; js
    assert _x64_conds("4885ff", "7f") == ["rdi > 0"]            # test rdi, rdi; jg
    assert _x64_conds("4885f7", "75") == ["(rdi & rsi) != 0"]   # test rdi, rsi; jne
    assert _x64_conds("4883e908", "75") == ["rcx != 0"]         # sub rcx, 8; jne
    assert _x64_conds("4883e908", "79") == ["rcx >= 0"]         # sub rcx, 8; jns
    assert _x64_conds("4801f9", "72") == ["rcx u< rdi"]         # add rcx, rdi; jb
    assert _x64_conds("4801f9", "73") == ["rcx u>= rdi"]        # add rcx, rdi; jae


def test_x64_tier2_prints_a_question_mark_for_flags_it_cannot_spell():
    """What no operator spells is `?`, not a guess: `inc` and `dec` leave the carry as
    it was, a shift by `cl` writes no flag when `cl` is 0, and an overflow or the carry
    of a `sub` names the value the row wrote over. A `test` never carries (#448)."""
    _needs_capstone()
    assert _x64_conds("48ffc9", "75") == ["?"]                  # dec rcx; jne
    assert _x64_conds("48ffc1", "74") == ["?"]                  # inc rcx; je
    assert _x64_conds("48d3e1", "74") == ["?"]                  # shl rcx, cl; je
    assert _x64_conds("4839f7", "70") == ["?"]                  # cmp rdi, rsi; jo
    assert _x64_conds("4883e908", "7c") == ["?"]                # sub rcx, 8; jl
    assert _x64_conds("4885ff", "72") == ["?"]                  # test rdi, rdi; jb


def test_x64_tier2_names_the_bit_a_shift_moves_into_the_carry():
    """Dart tests a Smi's tag on x86_64 as `movsxd rbx, edx; sar rbx, 1; jae`, where
    arm64 has `tbz w2, #0`: the carry holds the bit shifted out, and the copy before the
    shift still names it. Without the copy the shifted register is all there is, and it
    no longer holds that bit (#448)."""
    _needs_capstone()
    assert _x64_conds("4863da", "48d1fb", "73") == ["edx & 1 == 0"]
    assert _x64_conds("4863da", "48d1fb", "72") == ["edx & 1 != 0"]
    assert _x64_conds("48d1fb", "73") == ["?"]                  # sar rbx, 1; jae
    # A wider shift names a higher bit, and `shr` shifts the same one out.
    assert _x64_conds("4889d3", "48c1fb03", "72") == ["(rdx >> 2) & 1 != 0"]
    assert _x64_conds("4889d3", "48d1eb", "73") == ["rdx & 1 == 0"]
    assert _x64_conds("480fbeda", "48c1fb08", "72") == ["(dl >> 7) & 1 != 0"]


def test_x64_tier2_names_no_bit_the_copied_register_does_not_hold():
    """The register the copy before a shift came from names the bit in the carry only
    while it holds it. Written again before the jump, `mov rbx, rdx; sar rbx, 1; mov
    rdx, rax; jae` printed `rdx & 1 == 0` of the new rdx, and a bit past the width that
    `movsx` copied printed as one of `dl`, 0 where the CPU shifts out the sign (#448)."""
    _needs_capstone()
    for rows, why in (
            (("4889d3", "48d1fb", "4889c2", "73"), "rdx written since"),
            (("480fbeda", "48c1fb09", "72"), "bit 8 of a copied dl is its sign"),
            (("89d3", "48c1fb21", "72"), "bit 32 of a copied edx is 0"),
            (("4889d3", "d1fb", "74"), "sar ebx, 1 sets ZF by the result"),
            (("4863db", "48d1fb", "73"), "movsxd rbx, ebx: the shift wrote over it"),
            (("4889d1", "48d1fb", "73"), "mov rcx, rdx: not the register shifted"),
            (("88d7", "48d1fb", "73"), "mov bh, dl: bit 0 of rbx is another"),
            (("4889d3", "48d3fb", "73"), "sar rbx, cl")):
        assert _x64_conds(*rows) == ["?"], why


def test_x64_tier2_steps_over_no_row_that_changes_what_the_compare_read():
    """Each kind of row that writes no flag and can still change an operand of the
    compare before it: a store, `push` and `pop` by the memory and the rsp they write,
    and a write to any part of a register or to an xmm register (#448)."""
    _needs_capstone()
    for rows, why in (
            (("4839ec", "53", "72"), "cmp rsp, rbp; push rbx"),
            (("493b7e48", "53", "74"), "cmp rdi, [r14 + 0x48]; push rbx"),
            (("493b7e48", "8f03", "74"), "cmp rdi, [r14 + 0x48]; pop [rbx]"),
            (("4839f7", "5f", "7c"), "cmp rdi, rsi; pop rdi"),
            (("4839f7", "89d7", "7c"), "cmp rdi, rsi; mov edi, edx"),
            (("660f2fc1", "660f28c2", "77"), "comisd xmm0, xmm1; movapd xmm0, xmm2")):
        assert _x64_conds(*rows) == ["?"], why


def test_x64_tier2_reads_each_flag_by_the_row_that_left_it():
    """The forms one table each would miss: the sign of a difference is not an order, a
    logical op clears the carry, `add` carries where the sum is below what was added and
    cannot say so of a register added to itself, a `sub` wrote over what it borrowed
    from, and memory compared with a literal keeps its width. A literal is printed as
    the operand's width holds it, and a signed order reads it as signed (#448)."""
    _needs_capstone()
    for rows, want in (
            (("4839f7", "78"), "(rdi - rsi) < 0"),                # cmp rdi, rsi; js
            (("4885ff", "76"), "rdi == 0"),                       # test rdi, rdi; jbe
            (("4885ff", "77"), "rdi != 0"),                       # test rdi, rdi; ja
            (("4821f9", "75"), "rcx != 0"),                       # and rcx, rdi; jne
            (("4809f9", "74"), "rcx == 0"),                       # or rcx, rdi; je
            (("4831f9", "74"), "rcx == 0"),                       # xor rcx, rdi; je
            (("4801c9", "72"), "?"),                              # add rcx, rcx; jb
            (("4883e908", "72"), "?"),                            # sub rcx, 8; jb
            (("833b05", "74"), "dword ptr [rbx] == 5"),           # cmp dword [rbx], 5
            (("81f938ffffff", "7c"), "ecx < -200"),               # cmp ecx, -200; jl
            (("813b38ffffff", "7f"), "dword ptr [rbx] > -200"),   # cmp dword [rbx], -200
            (("80f980", "7d"), "cl >= -128"),                     # cmp cl, -128; jge
            (("81f938ffffff", "72"), "ecx u< 0xffffff38")):       # ...and jb, unsigned
        assert _x64_conds(*rows) == [want], rows


def test_x64_tier2_reads_flags_only_down_the_one_path_to_a_jump():
    """A jump alone in its block reads the compare its path came from through every jump
    it fell past, and none where two paths meet, where each left flags of its own, or
    where it is the taken side of the jump before: past a taken `jp` a side is NaN, and
    `jb` read there as if neither were (#448)."""
    _needs_capstone()
    assert _x64_conds("4839f7", "7c", "7f", "74") == ["rdi < rsi", "rdi > rsi",
                                                      "rdi == rsi"]
    # cmp rdi, rsi; je L; cmp rsi, rdi; L: jl
    assert _x64_conds("4839f7", "7403", "4839fe", "7c") == ["rdi == rsi", "?"]
    # cmp rdi, rsi; jl; L: je; cmp rsi, rdi; jmp L
    assert _x64_conds("4839f7", "7c", "74", "4839fe", "ebf9") == ["rdi < rsi", "?"]
    nan = "isNaN(xmm0) || isNaN(xmm1)"
    # comisd xmm0, xmm1; jp L; ret; L: jb
    assert _x64_conds("660f2fc1", "7a01", "c3", "72") == [nan, "?"]
    # comisd xmm0, xmm1; jnp; jb: past `jnp` one is NaN, and the plain order is false
    assert _x64_conds("660f2fc1", "7b", "72") == [f"!({nan})", "!(xmm0 >= xmm1)"]


def test_x64_tier2_reads_rows_of_any_length_to_the_end_of_the_function():
    """Where a block's last row ends is where the next one starts, and the function ends
    where its last row does: a jump two bytes past a one-byte `ret` leaves it, the code
    after an `int3` is placed, a cut function says where it goes on, and `jmp rax` goes
    nowhere the graph can name. Four bytes a row, as on arm64, missed each (#448)."""
    _needs_capstone()
    from jadart.cfg import build_cfg, entry_reach, flat, render_function
    from jadart.disasm import CodeRange, disassemble_range, Annotated

    def rows_of(code, note=""):
        code = bytes.fromhex(code)
        dis = disassemble_range(_x64_image(code),
                                CodeRange(pc_offset=0, size=len(code), owner_ref=-1))
        ann = Annotated((a, m, o, note if m == "call" else "") for a, m, o in dis)
        ann.end = dis.end
        return ann
    # test rdi, rdi; je 7; ret: 7 is past the end at 6
    blocks, _ = build_cfg(rows_of("4885ff7402c3"), tier2=True)
    assert blocks[0].exit_target == 7 and blocks[0].succ == [5], blocks
    # test rdi, rdi; je 7; jmp rax; ret
    rows = rows_of("4885ff7402ffe0c3")
    blocks, _ = build_cfg(rows, tier2=True)
    assert blocks[5].succ == [], blocks
    assert "    jmp rax" in render_function(rows, show=None)
    # call 5; int3; ret, the call one that does not return
    blocks, entry = build_cfg(rows_of("e800000000c3"), ends=frozenset({0}))
    assert entry_reach(blocks, entry) == {0, 5}, blocks
    # test rdi, rdi; je 7; jmp 0, cut there: the `jmp` does not run on past the cut
    rows = rows_of("4885ff7402ebf9")
    blocks, _ = build_cfg(rows, cut_end=100, tier2=True)
    assert blocks[5].cut_next == -1 and blocks[5].succ == [0], blocks
    assert not [ln for ln in render_function(rows, cut_end=100, show=None) if "jmp" in ln]
    rows = rows_of("4885ff90")                      # test rdi, rdi; nop
    assert flat(rows, show=None, cut_end=100)[-1].startswith("  goto 0x4;")
    assert flat(rows, show=None, cut_end=4)[-1] == "  0x3  nop"
    rows = rows_of("e800000000c3", "  ; -> foo")
    assert render_function(rows, show=None) == ["  call foo();", "  return;"]


def test_x64_tier2_reads_comisd_with_its_nan_case():
    """`comisd` sets the flags as an unsigned compare would, and a NaN on either side
    sets all of ZF, PF and CF, so `je`, `jb` and `jbe` also hold on NaN and `jp` is the
    NaN test. The compiler tests `jp` first; past its fall through neither side is NaN
    and the order reads plain. Without it the condition says the NaN case. An ordering
    of xmm registers negates as `!( )`, as one of d registers does on arm64 (#448)."""
    _needs_capstone()
    from jadart.cfg import negate_cond
    c = "660f2fc1"                                  # comisd xmm0, xmm1
    assert _x64_conds(c, "7a", "72") == ["isNaN(xmm0) || isNaN(xmm1)", "xmm0 < xmm1"]
    assert _x64_conds(c, "7a", "74") == ["isNaN(xmm0) || isNaN(xmm1)", "xmm0 == xmm1"]
    assert _x64_conds(c, "72") == ["!(xmm0 >= xmm1)"]
    assert _x64_conds(c, "77") == ["xmm0 > xmm1"]
    assert _x64_conds(c, "74") == ["xmm0 == xmm1 || isNaN(xmm0) || isNaN(xmm1)"]
    assert _x64_conds(c, "75") == ["!(xmm0 == xmm1 || isNaN(xmm0) || isNaN(xmm1))"]
    assert _x64_conds("660f2fc0", "7b") == ["!(isNaN(xmm0))"]   # comisd xmm0, xmm0; jnp
    assert _x64_conds(c, "7c") == ["?"]             # no signed order after comisd
    assert negate_cond("xmm0 < xmm1") == "!(xmm0 < xmm1)"


def test_x64_tier2_reads_a_compare_against_memory():
    """Dart compares against memory on x86_64, `cmp rsp, qword ptr [r14 + 0x48]` for the
    stack check, and the condition names the memory as the operand, its width given by
    the register. A store stepped over between that compare and its jump may have
    written that memory, and then the condition is `?` (#448)."""
    _needs_capstone()
    assert _x64_conds("493b6648", "76") == ["rsp u<= [r14 + 0x48]"]
    # mov qword ptr [rbx], rax between the two
    assert _x64_conds("493b6648", "488903", "76") == ["?"]
    # cmp rdi, rsi; mov qword ptr [rbx], rax; jl: no memory in the compare
    assert _x64_conds("4839f7", "488903", "7c") == ["rdi < rsi"]


def test_x64_tier2_conditions_read_as_their_arm64_twins():
    """The flubench functions compiled for x86_64 and for arm64 test the same things,
    and tier 2 has to read each as its arm64 twin reads, register names aside (#448)."""
    _needs_capstone()
    from jadart.cfg import build_cfg, _is_cond
    from jadart.disasm import (disassemble_range, named_ranges, Annotated,
                               load_instructions)
    want = {"benchCheckSecret": ["rsp u<= [r14 + 0x48]"],
            "benchComputeChecksum": ["rsp u<= [r14 + 0x48]", "rsi >= rbx", "edx != 0xbc"],
            "benchDecodeFlag": ["rsp u<= [r14 + 0x48]", "rsp u<= [r14 + 0x48]",
                                "rdx >= rbx", "r8 != rdi"],
            "benchFirstOrDefault": ["rsp u<= [r14 + 0x48]", "ecx != 0"],
            "benchWithdraw": ["rsi <= rcx"]}
    twin = {"benchCheckSecret": ["x15 u<= x16"],
            "benchComputeChecksum": ["x15 u<= x16", "x4 >= x3", "w1 != 0xbc"],
            "benchDecodeFlag": ["x15 u<= x16", "x15 u<= x16", "x4 >= x3", "x6 != x1"],
            "benchFirstOrDefault": ["x15 u<= x16", "w2 != 0"],
            "benchWithdraw": ["x2 <= x3"]}
    for path, expect in ((_x64_fixture() and CLEAN_X64, want), (CLEAN, twin)):
        image, fr, _ = load_instructions(path)
        for nm, conds in expect.items():
            (_n, cr), = named_ranges(image, fr, nm)[:1]
            dis = disassemble_range(image, cr)
            ann = Annotated((a, m, o, "") for a, m, o in dis)
            ann.end = getattr(dis, "end", None)
            blocks, _ = build_cfg(ann, tier2=True)
            got = [b.cond for _a, b in sorted(blocks.items())
                   if b.insns and _is_cond(b.insns[-1][1])]
            assert got == conds, (path, nm, got)
    # the same operators, in the same places
    for nm in want:
        strip = lambda cs: [c.split(" ")[1] for c in cs]
        assert strip(want[nm]) == strip(twin[nm]), nm


def test_x64_tier2_blocks_end_where_their_last_row_does(tmp_path):
    """`disasm --graph` on x86_64 draws tier 2's own graph, there being no lifter, and a
    block ends where the row after its last one starts: rows are of any length there.
    `jmp` to an address is an edge, `ret` and `int3` end their block with none, and
    `decompile -t 2` prints the stack check as the `if` it is (#448)."""
    _needs_capstone()
    import io
    import contextlib
    import json
    from jadart import cli
    _x64_fixture()
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        assert cli.main(["-j", "disasm", "--graph", CLEAN_X64, "benchCheckSecret"]) == 0
    doc = json.loads(out.getvalue())
    fn = doc[0] if isinstance(doc, list) else doc["functions"][0]
    spans = [(b["start"] - fn["va"], b["end"] - fn["va"]) for b in fn["blocks"]]
    assert spans == [(0, 0x12), (0x12, 0x34), (0x34, 0x3d), (0x3d, 0x3e), (0x3e, 0x3f),
                     (0x3f, 0x40)], spans
    kinds = sorted(e["kind"] for e in fn["edges"])
    assert kinds == ["fall", "jump", "taken"], kinds
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        assert cli.main(["decompile", "-t", "2", CLEAN_X64, "FluBenchApp"]) == 0
    text = out.getvalue()
    assert "Tier 2 control-flow" in text
    assert "if (rsp u<= [r14 + 0x48]) {" in text and "jbe" not in text, text[:600]


def test_x64_branches_read_rel32_conditionals_rex_and_indirect_calls():
    """The x86_64 branch forms the Dart assembler writes, each read off its bytes: `0F 8x`
    conditional jumps with a rel32, which a long `if` uses and which would otherwise print
    as a raw offset into the image; a REX byte in front, which moves the opcode one byte
    on; and `FF /2`, a call through a register or memory, which is the indirect call the
    call graph counts. `FF /4` is a jump through one and no call (#448)."""
    from jadart.branches import x64_branch, indirect_call, CJUMP, CALL, JUMP, row_kinds
    # je +0x10 (rel32), from 0: 6 bytes, so the target is 0x16
    code = b"\x0f\x84\x10\x00\x00\x00" + b"\xcc" * 0x20
    assert x64_branch(code, 0) == (CJUMP, 0x16)
    img = _x64_image(code)
    assert row_kinds(img, [(0, "je", "0x16")]) == [("cjump", 0x16)]
    assert x64_branch(b"\x48\xe8\x00\x00\x00\x00", 0) == (CALL, 6)
    assert x64_branch(b"\x41\xe9\x02\x00\x00\x00", 0) == (JUMP, 8)
    for code, want in ((b"\xff\xd0", True),             # call rax
                       (b"\x41\xff\xd3", True),         # call r11
                       (b"\x41\xff\x56\x08", True),     # call qword ptr [r14 + 8]
                       (b"\xff\xe0", False),            # jmp rax
                       (b"\x41\xff\xe3", False),        # jmp r11
                       (b"\xe8\x00\x00\x00\x00", False)):
        assert indirect_call(_x64_image(code + b"\xcc" * 8), 0) is want, code


def test_x64_byte_rows_carry_no_branch():
    """After a byte capstone rejects, the rest of the range prints as `.byte` rows, one
    per byte. A byte there that happens to be `E8` or `FF D0` starts nothing, so it is
    no call: read as one, it showed in `xrefs` as an unresolved or indirect call that no
    instruction makes (#448)."""
    _needs_capstone()
    from jadart.branches import row_kinds, indirect_call
    from jadart.disasm import CodeRange, disassemble_range, UNDECODABLE_BYTE
    code = b"\x06" + b"\xe8\x00\x00\x00\x00" + b"\xff\xd0" + b"\x0f\x84\x00\x00\x00\x00"
    img = _x64_image(code)
    rows = disassemble_range(img, CodeRange(pc_offset=0, size=len(code), owner_ref=-1))
    assert {mn for _a, mn, _op in rows} == {UNDECODABLE_BYTE}, rows
    assert row_kinds(img, rows) == [(None, None)] * len(rows)
    assert not any(indirect_call(img, a, mn) for a, mn, _op in rows)
    # the same bytes decoded are calls, so the rows and not the bytes decide
    assert row_kinds(img, [(1, "call", "6")]) == [("call", 6)]
    assert indirect_call(img, 6, "call")


def test_x64_branch_targets_print_as_addresses():
    """capstone prints an x86_64 branch target bare, `call 0x15`, with no `#` to find it
    by. It is an offset into the instructions image, and printed beside virtual addresses
    it reads as one, so it is rewritten to the address it is (#448)."""
    from jadart.disasm import rebase_operand
    code = b"\xe8\x10\x00\x00\x00" + b"\xcc" * 0x20
    img = _x64_image(code)
    img.anchor_va = 0x1000
    assert rebase_operand(img, 0, "0x15") == "0x1015"
    assert rebase_operand(img, 0, "0x16") == "0x16"      # not the target: left alone


def test_x64_write_barrier_calls_are_marked_on_each_entry():
    """A store's write barrier is a call into an entry of the wrappers stub, one entry
    per object register, and only the first has a name. Each is 13 bytes on x86_64,
    against 0x20 on arm64, so read with arm64's size only the calls to entry 0 were
    known for what they are. All 1843 calls past it are marked, as arm64's are (#448)."""
    _needs_capstone()
    from jadart.branches import row_kinds
    from jadart.disasm import disassemble_range, annotate, function_name_by_pc
    image, fr, _hdr = _x64_fixture()
    names = function_name_by_pc(image, fr)
    lo, hi = names.wrappers
    assert hi - lo == 144 and names.wrapper_entry == 13, (lo, hi)
    marked = 0
    for cr in image.all_ranges:
        dis = disassemble_range(image, cr)
        marked += len(annotate(dis, names, None, kinds=row_kinds(image, dis)).barrier)
    assert marked == 1843, marked


# x86_64 at tier 3 (#589). A case is a function's bytes, the assembly they are, the names
# of the functions at 0x100, 0x110 and so on that it may call, and the body it prints,
# on one line.
def _x64_ann(code, names=(), dart="3.12.2", base=0x100):
    """The annotated rows of `code`, a function's hex, of the release `dart`, and the
    image they are in, with `names` at 0x100, 0x110 and so on."""
    from types import SimpleNamespace
    from jadart import vmstubs
    from jadart.branches import row_kinds
    from jadart.disasm import CodeRange, annotate, disassemble_range
    raw = bytes.fromhex(code)
    img = _x64_image(raw + b"\xcc" * (0x200 - len(raw)))
    img.epoch = SimpleNamespace(dart=dart, tag=None, cid_table=None)
    dis = disassemble_range(img, CodeRange(pc_offset=0, size=len(raw), owner_ref=-1))
    ann = annotate(dis, {base + 16 * i: n for i, n in enumerate(names)}, {},
                   kinds=row_kinds(img, dis))
    ann.thread_slots = vmstubs.thread_slots(img)
    return ann, img


def _x64_lift(code, names=(), **kw):
    """What tier 3 prints for `code`, on one line."""
    from jadart.expr import lift_function
    ann, img = _x64_ann(code, names)
    return " ".join(ln.strip() for ln in lift_function(ann, {}, arch=img.arch, **kw))


def test_x64_xmm0_read_past_a_call_is_what_the_call_left_there():
    """xmm0 is x86_64's d0: a call destroys it and hands a double back in it. Read
    past a call it printed bare, as the value the function came in with. It is the
    call's result where no row reads rax, and `xmm0_unknown` where one does."""
    _needs_capstone()
    call, store = "e800100000", "f20f114607"       # call +0x1000; movsd [rsi+7], xmm0
    got = _x64_lift(call + "b801000000" + store + "c3")         # mov eax, 1 between
    assert got == ("var rsi_unknown; var t1 = sub_0x1005(...); "
                   "rsi_unknown.field_0x8 = t1; return 1;"), got
    got = _x64_lift(call + store + "c3")                        # rax is handed back
    assert "rsi_unknown.field_0x8 = xmm0_unknown; return t2;" in got, got
    assert " = xmm0;" not in got, got


def test_x64_lea_of_a_number_into_a_32_bit_register_has_no_sign():
    """`lea eax, [-8]` leaves 0xfffffff8 in rax, the low half of the address under
    zeros, and it read as the 64 bit number 0xfffffffffffffff8. The compiler writes a
    number with `mov`, so this is a body somebody else made, and it reads as what the
    machine does. Each case is stepped on the CPU where there is one."""
    _needs_capstone()
    cases = (("8d0425f8ffffffc3", "lea eax, [-8]; ret", 0xFFFFFFF8, -4),
             ("8d042500000080c3", "lea eax, [0x80000000]; ret", 0x80000000, -0x40000000),
             ("8d042578563412c3", "lea eax, [0x12345678]; ret", 0x12345678, 0x91A2B3C),
             ("488d0425f8ffffffc3", "lea rax, [-8]; ret", 0xFFFFFFFFFFFFFFF8, None))
    # The note is the Smi whose word the low half is, its sign with it (#742). A word of
    # more than four bytes is none.
    for code, asm, want, smi in cases:
        note = "" if smi is None else f"   // {smi} if Smi"
        assert _x64_lift(code) == f"return {want:#x};{note}", asm
    if not _unicorn_available():
        return
    import unicorn
    from unicorn import x86_const as x
    for code, asm, want, _smi in cases:
        raw = bytes.fromhex(code)
        mu = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
        mu.mem_map(0x10000, 0x1000)
        mu.mem_write(0x10000, raw)
        mu.reg_write(x.UC_X86_REG_RAX, 0x1122334455667788)
        mu.emu_start(0x10000, 0x10000 + len(raw) - 1)
        assert mu.reg_read(x.UC_X86_REG_RAX) == want, asm


def test_x64_two_operand_arithmetic_reads_as_what_it_computes():
    """Two operand arithmetic overwrites its first source, an operand may be memory,
    read or read and written, and `lea` adds without an access: each reads as the value
    it leaves (#589)."""
    _needs_capstone()
    for code, asm, names, want in (
            ("4889f84829f0c3",
             "mov rax, rdi; sub rax, rsi; ret",
             (),
             "return rdi - rsi;"),
            ("4889f848034607c3",
             "mov rax, rdi; add rax, [rsi+7]; ret",
             (),
             "return rdi + rsi.field_0x8;"),
            ("4883470705498b8688000000c3",
             "add qword ptr [rdi+7], 5; mov rax, [r14+0x88]; ret",
             (),
             "rdi.field_0x8 += 5; return NULL;"),
            ("4829770f488b470fc3",
             "sub [rdi+0xf], rsi; mov rax, [rdi+0xf]; ret",
             (),
             "rdi.field_0x10 -= rsi; return rdi.field_0x10;"),
            ("488d44b703c3",
             "lea rax, [rdi+rsi*4+3]; ret",
             (),
             "return rdi + (rsi << 2) + 3;"),
            ("488d47ffc3",
             "lea rax, [rdi-1]; ret",
             (),
             "return rdi - 1;"),
            ("8d043fc3",
             "lea eax, [rdi+rdi]; ret",
             (),
             "return (rdi << 1).toUnsigned(32);"),
            ("4889f848f7d848f7d0c3",
             "mov rax, rdi; neg rax; not rax; ret",
             (),
             "return ~-rdi;"),
            ("4889f84889f148914829c8c3",
             "mov rax, rdi; mov rcx, rsi; xchg rax, rcx; sub rax, rcx; ret",
             (),
             "return rsi - rdi;"),
            ("4889f8480fafc6c3",
             "mov rax, rdi; imul rax, rsi; ret",
             (),
             "return rdi * rsi;"),
            ("486bc71fc3",
             "imul rax, rdi, 0x1f; ret",
             (),
             "return rdi * 31;"),
            ("31c0c3",
             "xor eax, eax; ret",
             (),
             "return 0;"),
            ("4889fa4883c701488d043ac3",
             "mov rdx, rdi; add rdi, 1; lea rax, [rdx+rdi]; ret",
             (),
             "return rdi + (rdi + 1);"),
            ):
        assert _x64_lift(code, names) == want, asm


def test_x64_writes_keep_or_clear_the_rest_of_a_register():
    """A 32-bit write clears the upper half of its register and an 8 or 16-bit one keeps
    the rest; `movsx`, `movzx` and `movsxd` say the width they read (#589)."""
    _needs_capstone()
    for code, asm, names, want in (
            ("89f8c3",
             "mov eax, edi; ret",
             (),
             "return rdi.toUnsigned(32);"),
            ("4889f889c0c3",
             "mov rax, rdi; mov eax, eax; ret",
             (),
             "return rdi & 0xffffffff;"),
            ("4889f8b001c3",
             "mov rax, rdi; mov al, 1; ret",
             (),
             "return rdi & -0x100 | 1 & 255;"),
            ("4889f86689f0c3",
             "mov rax, rdi; mov ax, si; ret",
             (),
             "return rdi & -0x10000 | rsi & 0xffff;"),
            ("4889f8b401c3",
             "mov rax, rdi; mov ah, 1; ret",
             (),
             "mov ah, 1   // rax holds rdi return rax;"),
            ("480fbec7c3",
             "movsx rax, dil; ret",
             (),
             "return rdi << 56 >> 56;"),
            ("400fb6c7c3",
             "movzx eax, dil; ret",
             (),
             "return rdi & 0xff;"),
            ("0fbfc7c3",
             "movsx eax, di; ret",
             (),
             "return (rdi << 48 >> 48).toUnsigned(32);"),
            ("0fb7c6c3",
             "movzx eax, si; ret",
             (),
             "return rsi & 0xffff;"),
            ("4863c7c3",
             "movsxd rax, edi; ret",
             (),
             "return rdi << 32 >> 32;"),
            ("89f801f0c3",
             "mov eax, edi; add eax, esi; ret",
             (),
             "return (rdi + rsi).toUnsigned(32);"),
            ("0fb6470fc3",
             "movzx eax, byte ptr [rdi+0xf]; ret",
             (),
             "return rdi.field1_0x10;"),
            ("8b4707c3",
             "mov eax, [rdi+7]; ret",
             (),
             "return rdi.field_0x8;"),
            ):
        assert _x64_lift(code, names) == want, asm


def test_x64_division_and_shifts_by_cl_say_what_the_machine_does():
    """`idiv` divides rdx:rax, so it is a division only after the `cqo` or `cdq` that
    makes it one, and leaves the remainder in rdx. A shift by `cl` takes the count
    modulo the width, which prints, since Dart's own shift does not (#589)."""
    _needs_capstone()
    for code, asm, names, want in (
            ("4889f8489948f7fec3",
             "mov rax, rdi; cqo; idiv rsi; ret",
             (),
             "return rdi ~/ rsi;"),
            ("4889f8489948f7fe4889d0c3",
             "mov rax, rdi; cqo; idiv rsi; mov rax, rdx; ret",
             (),
             "return rdi - rdi ~/ rsi * rsi;"),
            ("89f899f7fec3",
             "mov eax, edi; cdq; idiv esi; ret",
             (),
             "return (rdi.toSigned(32) ~/ rsi.toSigned(32)).toUnsigned(32);"),
            ("4889f848f7fec3",
             "mov rax, rdi; idiv rsi; ret",
             (),
             "idiv rsi   // rax holds rdi return rax;"),
            ("4889f831d248f7f6c3",
             "mov rax, rdi; xor edx, edx; div rsi; ret",
             (),
             "div rsi   // rax holds rdi, rdx holds 0 return rax;"),
            ("4889f14889f848d3f8c3",
             "mov rcx, rsi; mov rax, rdi; sar rax, cl; ret",
             (),
             "return rdi >> (rsi & 63);"),
            ("4889f189f8d3e0c3",
             "mov rcx, rsi; mov eax, edi; shl eax, cl; ret",
             (),
             "return (rdi << (rsi & 31)).toUnsigned(32);"),
            ("4889f14889f848d3e8c3",
             "mov rcx, rsi; mov rax, rdi; shr rax, cl; ret",
             (),
             "return rdi >>> (rsi & 63);"),
            ("4889f848c1e003c3",
             "mov rax, rdi; shl rax, 3; ret",
             (),
             "return rdi << 3;"),
            ("89f8c1e80cc3",
             "mov eax, edi; shr eax, 0xc; ret",
             (),
             "return (rdi.toUnsigned(32) >> 12) & 0xfffff;"),
            ):
        assert _x64_lift(code, names) == want, asm


def test_x64_a_jump_reads_the_flags_the_row_before_it_left():
    """Each conditional jump reads as the compare, test or arithmetic whose flags reach
    it, the overflow of `inc` counted, and as `?` where two may or the flag has no
    spelling. The arm printed first is the one the jump is not taken to (#589)."""
    _needs_capstone()
    for code, asm, names, want in (
            ("4839f77506b801000000c3b802000000c3",
             "cmp rdi, rsi; jne 1f; mov eax, 1; ret; 1: mov eax, 2; ret",
             (),
             "if (rdi == rsi) { return 1; } "
             "else { return 2;   // 1 if Smi }"),
            ("4839f77c06b801000000c3b802000000c3",
             "cmp rdi, rsi; jl 1f; mov eax, 1; ret; 1: mov eax, 2; ret",
             (),
             "if (rdi >= rsi) { return 1; } "
             "else { return 2;   // 1 if Smi }"),
            ("4839f77e06b801000000c3b802000000c3",
             "cmp rdi, rsi; jle 1f; mov eax, 1; ret; 1: mov eax, 2; ret",
             (),
             "if (rdi > rsi) { return 1; } "
             "else { return 2;   // 1 if Smi }"),
            ("4839f77f06b801000000c3b802000000c3",
             "cmp rdi, rsi; jg 1f; mov eax, 1; ret; 1: mov eax, 2; ret",
             (),
             "if (rdi <= rsi) { return 1; } "
             "else { return 2;   // 1 if Smi }"),
            ("4839f77d06b801000000c3b802000000c3",
             "cmp rdi, rsi; jge 1f; mov eax, 1; ret; 1: mov eax, 2; ret",
             (),
             "if (rdi < rsi) { return 1; } "
             "else { return 2;   // 1 if Smi }"),
            ("4839f77206b801000000c3b802000000c3",
             "cmp rdi, rsi; jb 1f; mov eax, 1; ret; 1: mov eax, 2; ret",
             (),
             "if (rdi u>= rsi) { return 1; } "
             "else { return 2;   // 1 if Smi }"),
            ("4839f77606b801000000c3b802000000c3",
             "cmp rdi, rsi; jbe 1f; mov eax, 1; ret; 1: mov eax, 2; ret",
             (),
             "if (rdi u> rsi) { return 1; } "
             "else { return 2;   // 1 if Smi }"),
            ("4839f77706b801000000c3b802000000c3",
             "cmp rdi, rsi; ja 1f; mov eax, 1; ret; 1: mov eax, 2; ret",
             (),
             "if (rdi u<= rsi) { return 1; } "
             "else { return 2;   // 1 if Smi }"),
            ("4839f77306b801000000c3b802000000c3",
             "cmp rdi, rsi; jae 1f; mov eax, 1; ret; 1: mov eax, 2; ret",
             (),
             "if (rdi u< rsi) { return 1; } "
             "else { return 2;   // 1 if Smi }"),
            ("4839f77806b801000000c3b802000000c3",
             "cmp rdi, rsi; js 1f; mov eax, 1; ret; 1: mov eax, 2; ret",
             (),
             "if ((rdi - rsi) >= 0) { return 1; } "
             "else { return 2;   // 1 if Smi }"),
            ("4839f77006b801000000c3b802000000c3",
             "cmp rdi, rsi; jo 1f; mov eax, 1; ret; 1: mov eax, 2; ret",
             (),
             "if (!(?)) { return 1; } "
             "else { return 2;   // 1 if Smi }"),
            ("4839f77a06b801000000c3b802000000c3",
             "cmp rdi, rsi; jp 1f; mov eax, 1; ret; 1: mov eax, 2; ret",
             (),
             "if (!(?)) { return 1; } "
             "else { return 2;   // 1 if Smi }"),
            ("4885f77406b801000000c3b802000000c3",
             "test rdi, rsi; je 1f; mov eax, 1; ret; 1: mov eax, 2; ret",
             (),
             "if ((rdi & rsi) != 0) { return 1; } "
             "else { return 2;   // 1 if Smi }"),
            ("40f6c7017406b801000000c3b802000000c3",
             "test dil, 1; je 1f; mov eax, 1; ret; 1: mov eax, 2; ret",
             (),
             "if (rdi & 1 != 0) { return 1; } "
             "else { return 2;   // 1 if Smi }"),
            ("4889f84883e8087406b801000000c3b802000000c3",
             "mov rax, rdi; sub rax, 8; je 1f; mov eax, 1; ret; 1: mov eax, 2; ret",
             (),
             "if (rdi != 8) { return 1; } "
             "else { return 2;   // 1 if Smi }"),
            ("483b7e077c06b801000000c3b802000000c3",
             "cmp rdi, [rsi+7]; jl 1f; mov eax, 1; ret; 1: mov eax, 2; ret",
             (),
             "if (rdi >= rsi.field_0x8) { return 1; } "
             "else { return 2;   // 1 if Smi }"),
            ("837f07047506b801000000c3b802000000c3",
             "cmp dword ptr [rdi+7], 4; jne 1f; mov eax, 1; ret; 1: mov eax, 2; ret",
             (),
             "// 2 if Smi if (rdi.field_0x8 == 4) { return 1; } "
             "else { return 2;   // 1 if Smi }"),
            ("48ffc77c06b801000000c3b802000000c3",
             "inc rdi; jl 1f; mov eax, 1; ret; 1: mov eax, 2; ret",
             (),
             "var t0 = rdi; if (t0 >= -1) { return 1; } "
             "else { return 2;   // 1 if Smi }"),
            ("4839f74889d77c06b801000000c3b802000000c3",
             "cmp rdi, rsi; mov rdi, rdx; jl 1f; mov eax, 1; ret; 1: mov eax, 2; ret",
             (),
             "if (rdi >= rsi) { return 1; } "
             "else { return 2;   // 1 if Smi }"),
            ("4839f774034839d77c06b801000000c3b802000000c3",
             "cmp rdi, rsi; je 2f; cmp rdi, rdx; 2: jl 1f; mov eax, 1; ret; 1: mov eax, "
             "2; ret",
             (),
             "if (? >= ?) { return 1; } "
             "else { return 2;   // 1 if Smi }"),
            ("480fbae7037306b801000000c3b802000000c3",
             "bt rdi, 3; jae 1f; mov eax, 1; ret; 1: mov eax, 2; ret",
             (),
             "bt rdi, 3 if (? u< ?) { return 1; } "
             "else { return 2;   // 1 if Smi }"),
            ):
        assert _x64_lift(code, names) == want, asm


def test_x64_comisd_setcc_and_cmovcc_say_what_nan_does():
    """`comisd` sets carry and zero for a NaN: a bare `jb` is taken for one and `ja` is
    not, and `jp` first takes it away. `setcc` and `cmovcc` read the same flags, a
    `cmovcc` that writes a register its own compare read included (#589)."""
    _needs_capstone()
    for code, asm, names, want in (
            ("660f2fca7a087406b801000000c3b802000000c3",
             "comisd xmm1, xmm2; jp 1f; je 1f; mov eax, 1; ret; 1: mov eax, 2; ret",
             (),
             "if (!(isNaN(xmm1) || isNaN(xmm2)) && xmm1 != xmm2) { return 1; } "
             "else { return 2;   // 1 if Smi }"),
            ("660f2fca7706b801000000c3b802000000c3",
             "comisd xmm1, xmm2; ja 1f; mov eax, 1; ret; 1: mov eax, 2; ret",
             (),
             "if (!(xmm1 > xmm2)) { return 1; } "
             "else { return 2;   // 1 if Smi }"),
            ("660f2fca7206b801000000c3b802000000c3",
             "comisd xmm1, xmm2; jb 1f; mov eax, 1; ret; 1: mov eax, 2; ret",
             (),
             "if (xmm1 >= xmm2) { return 1; } "
             "else { return 2;   // 1 if Smi }"),
            ("660f2fca7406b801000000c3b802000000c3",
             "comisd xmm1, xmm2; je 1f; mov eax, 1; ret; 1: mov eax, 2; ret",
             (),
             "if (!(isNaN(xmm1) || isNaN(xmm2)) && xmm1 != xmm2) { return 1; } "
             "else { return 2;   // 1 if Smi }"),
            ("31c04839f70f9cc0c3",
             "xor eax, eax; cmp rdi, rsi; setl al; ret",
             (),
             "return rdi < rsi ? 1 : 0;"),
            ("4839f70f95c00fb6c0c3",
             "cmp rdi, rsi; setne al; movzx eax, al; ret",
             (),
             "return (rdi != rsi ? 1 : 0) & 0xff;"),
            ("4839f74889f8480f4fc6c3",
             "cmp rdi, rsi; mov rax, rdi; cmovg rax, rsi; ret",
             (),
             "return rdi > rsi ? rsi : rdi;"),
            ("4839f7480f4cfa480f4dfe4889f8c3",
             "cmp rdi, rsi; cmovl rdi, rdx; cmovge rdi, rsi; mov rax, rdi; ret",
             (),
             "return rdi >= rsi ? rsi : (rdi < rsi ? rdx : rdi);"),
            ("31c0660f2fca0f9ac0c3",
             "xor eax, eax; comisd xmm1, xmm2; setp al; ret",
             (),
             "setp al return rax;"),
            ("0f28c1f20f59c2f20f584707c3",
             "movaps xmm0, xmm1; mulsd xmm0, xmm2; addsd xmm0, [rdi+7]; ret",
             (),
             "return xmm1 * xmm2 + rdi.field_0x8;"),
            ("f2480f2ac7c3",
             "cvtsi2sd xmm0, rdi; ret",
             (),
             "return rdi.toDouble();"),
            ("0f57c0c3",
             "xorps xmm0, xmm0; ret",
             (),
             "return 0.0;"),
            ):
        assert _x64_lift(code, names) == want, asm


def test_x64_null_true_and_false_come_from_the_thread():
    """The machine keeps null, true, false and the heap base in its thread: a compressed
    load adds the base, a compare with the null slot tests for null, and a Smi loses its
    tag with a sign extending move and a shift that leaves the tag in the carry
    (#589)."""
    _needs_capstone()
    for code, asm, names, want in (
            ("8b470f49034658413b86880000007508498b8698000000c3498b86a0000000c3",
             "mov eax, [rdi+0xf]; add rax, [r14+0x58]; cmp eax, [r14+0x88]; jne 1f; mov "
             "rax, [r14+0x98]; ret; 1: mov rax, [r14+0xa0]; ret",
             (),
             "if (rdi.field_0x10 == NULL) { return true; } else { return false; }"),
            ("498b8688000000c3",
             "mov rax, [r14+0x88]; ret",
             (),
             "return NULL;"),
            ("8b470749034658a8107406b801000000c3b802000000c3",
             "mov eax, [rdi+7]; add rax, [r14+0x58]; test al, 0x10; je 1f; mov eax, 1; r"
             "et; 1: mov eax, 2; ret",
             (),
             "if ((rdi.field_0x8 >> 4) & 1 != 0) { return 1; } "
             "else { return 2;   // 1 if Smi }"),
            ("4863c748d1f87304488b4707c3",
             "movsxd rax, edi; sar rax, 1; jae 1f; mov rax, [rdi+7]; 1: ret",
             (),
             "var t0 = rdi.toSigned(32) >> 1; if (rdi & 1 != 0) { t0 = rdi.field_0x8; } "
             "return t0;"),
            ("b93c00000040f6c70174068b4fffc1e90c4889c8c3",
             "mov ecx, 0x3c; test dil, 1; je 1f; mov ecx, [rdi-1]; shr ecx, 0xc; 1: mov "
             "rax, rcx; ret",
             (),
             "var t0 = 60; if (rdi & 1 != 0) { t0 = (rdi.tags >> 12) & 0xfffff; } return"
             " t0;"),
            ):
        assert _x64_lift(code, names) == want, asm


def test_x64_calls_stubs_and_checks_read_as_arm64s_do():
    """A dispatch call is its selector, a pushed list is a call's arguments, an
    allocation stub is `new`, a write barrier and a stack check print nothing, a null
    check throws, and `int3` ends what a throwing call does not come back from
    (#589)."""
    _needs_capstone()
    for code, asm, names, want in (
            ("554889e54883ec208b4fffc1e90c498b4670ff94c8001000004889ec5dc3",
             "push rbp; mov rbp, rsp; sub rsp, 0x20; mov ecx, [rdi-1]; shr ecx, 0xc; mov"
             " rax, [r14+0x70]; call [rax+rcx*8+0x1000]; mov rsp, rbp; pop rbp; ret",
             (),
             "return rdi.sel_0x200(...);"),
            ("554889e54883ec2048897c240848893424e8ea0000004889ec5dc3",
             "push rbp; mov rbp, rsp; sub rsp, 0x20; mov [rsp+8], rdi; mov [rsp], rsi; c"
             "all F1; mov rsp, rbp; pop rbp; ret",
             ("foo",),
             "return foo(rdi, rsi);"),
            ("554889e54883ec2048897df8e8ef000000488b4df889480f4889ec5dc3",
             "push rbp; mov rbp, rsp; sub rsp, 0x20; mov [rbp-8], rdi; call F1; mov rcx,"
             " [rbp-8]; mov [rax+0xf], ecx; mov rsp, rbp; pop rbp; ret",
             ("_iso_stub_AllocateArrayStub",),
             "var t0 = new List(); t0.field_0x10 = rdi; return t0;"),
            ("554889e54883ec204889f0894707448a5fff41c1eb0245235e50448458ff7405e8db000000"
             "4889f84889ec5dc3",
             "push rbp; mov rbp, rsp; sub rsp, 0x20; mov rax, rsi; mov [rdi+7], eax; mov"
             " r11b, [rdi-1]; shr r11d, 2; and r11d, [r14+0x50]; test [rax-1], r11b; je "
             "1f; call F1; 1: mov rax, rdi; mov rsp, rbp; pop rbp; ret",
             ("_iso_stub_WriteBarrierStub",),
             "rdi.field_0x8 = rsi; return rdi;"),
            ("554889e54883ec20493b66487609488b47074889ec5dc341ff9640020000ebee",
             "push rbp; mov rbp, rsp; sub rsp, 0x20; cmp rsp, [r14+0x48]; jbe 2f; 1: mov"
             " rax, [rdi+7]; mov rsp, rbp; pop rbp; ret; 2: call [r14+0x240]; jmp 1b",
             (),
             "return rdi.field_0x8;"),
            ("554889e54883ec20413bbe880000007409488b47074889ec5dc3e8e1000000cccccccccccc"
             "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
             "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
             "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
             "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
             "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
             "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
             "push rbp; mov rbp, rsp; sub rsp, 0x20; cmp edi, [r14+0x88]; je 1f; mov rax"
             ", [rdi+7]; mov rsp, rbp; pop rbp; ret; 1: call F1; int3",
             ("_iso_stub_NullErrorSharedWithoutFPURegsStub",),
             "if (rdi != NULL) { return rdi.field_0x8; } else { throw NullError(); } L_0"
             "x1f:"),
            ("554889e54883ec204889f8e8f0000000cc4889f0c3cccccccccccccccccccccccccccccccc"
             "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
             "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
             "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
             "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
             "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
             "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
             "push rbp; mov rbp, rsp; sub rsp, 0x20; mov rax, rdi; call F1; int3; mov ra"
             "x, rsi; ret",
             ("_iso_stub_ThrowStub",),
             "throw rdi; L_0x10: // reached by no edge in this graph: a catch entry, ano"
             "ther entry point, a jump through a register, or dead code L_0x11: return r"
             "si;"),
            ("554889e54883ec20488b4510480345184889ec5dc3",
             "push rbp; mov rbp, rsp; sub rsp, 0x20; mov rax, [rbp+0x10]; add rax, [rbp+"
             "0x18]; mov rsp, rbp; pop rbp; ret",
             (),
             "var t0 = FP.field_0x10; var t1 = FP.field_0x18; return t0 + t1;"),
            ("554889e54883ec2048897df8e8ef000000488b45f84889ec5dc3",
             "push rbp; mov rbp, rsp; sub rsp, 0x20; mov [rbp-8], rdi; call F1; mov rax,"
             " [rbp-8]; mov rsp, rbp; pop rbp; ret",
             ("foo",),
             "foo(...); return rdi;"),
            ("554889e54883ec20e8f30000004889f84889ec5dc3",
             "push rbp; mov rbp, rsp; sub rsp, 0x20; call F1; mov rax, rdi; mov rsp, rbp"
             "; pop rbp; ret",
             ("foo",),
             "var rdi_unknown; foo(...); return rdi_unknown;"),
            ):
        assert _x64_lift(code, names) == want, asm


def test_x64_a_box_reads_as_the_integer_in_it():
    """AllocateMint's fast path is a tag, a test that nothing was lost and a stub that
    boxes what was: the number is what is passed on, as on arm64 (#589)."""
    _needs_capstone()
    for code, asm, names, want in (
            ("554889e54883ec20488d043f4889fb48c1fb1e4883c3014883fb027209e8de000000488978"
             "074889ec5dc3",
             "push rbp; mov rbp, rsp; sub rsp, 0x20; lea rax, [rdi+rdi]; mov rbx, rdi; s"
             "ar rbx, 0x1e; add rbx, 1; cmp rbx, 2; jb 1f; call F1; mov [rax+7], rdi; 1:"
             " ; mov rsp, rbp; pop rbp; ret",
             ("_iso_stub_AllocateMintSharedWithoutFPURegsStub",),
             "return rdi;"),
            ):
        assert _x64_lift(code, names) == want, asm


def test_x64_what_is_not_modelled_prints_raw_and_is_forgotten():
    """An instruction nothing here models prints as the machine wrote it, with what its
    registers held, and what it may have written is not known after it: a wrong value
    never prints (#589)."""
    _needs_capstone()
    for code, asm, names, want in (
            ("4889f848f7ee4889d0c3",
             "mov rax, rdi; imul rsi; mov rax, rdx; ret",
             (),
             "imul rsi   // rax holds rdi return rdx;"),
            ("4889f14889f80fa24801c8c3",
             "mov rcx, rsi; mov rax, rdi; cpuid; add rax, rcx; ret",
             (),
             "cpuid   // rax holds rdi, rcx holds rsi return rax + rcx;"),
            ("488b4707df7f07c3",
             "mov rax, [rdi+7]; fistp qword ptr [rdi+7]; ret",
             (),
             "fistp qword ptr [rdi + 7]   // rax holds rdi.field_0x8 return rax;"),
            ("488b4707f0480fc1770748034707c3",
             "mov rax, [rdi+7]; lock xadd [rdi+7], rsi; add rax, [rdi+7]; ret",
             (),
             "var t0 = rdi.field_0x8; lock xadd qword ptr [rdi + 7], rsi   // rax holds "
             "t0 return t0 + rdi.field_0x8;"),
            ("660f50c14883e001c3",
             "movmskpd eax, xmm1; and rax, 1; ret",
             (),
             "movmskpd eax, xmm1 return rax & 1;"),
            ("0fa2c3",
             "cpuid; ret",
             (),
             "cpuid return rax;"),
            ("4889f24889f848f7e74829d0c3",
             "mov rdx, rsi; mov rax, rdi; mul rdi; sub rax, rdx; ret",
             (),
             "mul rdi   // rax holds rdi return rax - rdx;"),
            ):
        assert _x64_lift(code, names) == want, asm


def test_x64_a_c_call_keeps_what_its_abi_keeps():
    """Code about to call C aligns rsp, and such a call gives rbx, r12 and r13 back
    (kAbiPreservedCpuRegs, constants_x64.h). A Dart call gives none back. The copies out
    and back around a C call read no argument the function does not (#589)."""
    _needs_capstone()
    for code, asm, names, want in (
            ("554889e54883ec204889fb4989f4554889e54883e4f0ffd14889ec5d4a8d04234889ec5dc3",
             "push rbp; mov rbp, rsp; sub rsp, 0x20; mov rbx, rdi; mov r12, rsi; push rb"
             "p; mov rbp, rsp; and rsp, -16; call rcx; mov rsp, rbp; pop rbp; lea rax, ["
             "rbx+r12]; mov rsp, rbp; pop rbp; ret",
             (),
             "(dynamic call)(...); return rdi + rsi;"),
            ("554889e54883ec204889fbffd14889d84889ec5dc3",
             "push rbp; mov rbp, rsp; sub rsp, 0x20; mov rbx, rdi; call rcx; mov rax, rb"
             "x; mov rsp, rbp; pop rbp; ret",
             (),
             "var rbx_unknown; (dynamic call)(...); return rbx_unknown;"),
            ):
        assert _x64_lift(code, names) == want, asm
    from jadart import expr, x64lift
    # push rbp; mov rbp, rsp; and rsp, -16; call rcx; and then nothing, or mov rax, rbx
    code = "554889e54883e4f0ffd1{}4889ec5dc3"
    for past, want in (("", ()), ("4889d8", ("x5",))):
        rows = x64lift.translate(_x64_ann(code.format(past))[0])
        with expr.use_target(expr.X64):
            assert expr._entry_read(rows, False)[2][0] == want, past


def test_x64_rsp_is_followed_and_its_loss_says_so():
    """rsp moved by what a register holds is somewhere no line said, so the move is a
    line and a read off rsp past it is off `rsp`. Moved by a constant, in a register or
    not, it is where it was, and so is it after a leaf FFI call, which keeps it in rbx,
    r12 or r13 over the call, as arm64's x19 to x28 do: no `rsp = ` there (#581). What a
    row that stays raw does to rsp counts too, and SP names rsp itself in a function
    that moves it so with no frame, where it is past the return address otherwise."""
    _needs_capstone()
    for code, asm, names, want in (
            ("554889e54883ec104989e44883e4f0488b7d10ffd04c89e4488b45f8488b0c244801c8488"
             "9ec5dc3",
             "push rbp; mov rbp, rsp; sub rsp, 0x10; mov r12, rsp; and rsp, -16; mov rdi"
             ", [rbp+0x10]; call rax; mov rsp, r12; mov rax, [rbp-8]; mov rcx, [rsp]; ad"
             "d rax, rcx; mov rsp, rbp; pop rbp; ret",
             (),
             "(dynamic call)(...); var t1 = (FP - 8).field_0x0; var t2 = SP.field_0x0; r"
             "eturn t1 + t2;"),
            ("554889e54883ec104889e3ffd04889dc488b04244889ec5dc3",
             "the same with rbx over a call that is not aligned, which is no C call",
             (),
             "var rbx_unknown; (dynamic call)(...); rsp = rbx_unknown; var t1 = rsp.fiel"
             "d_0x1; return t1;"),
            ("554889e54883ec1048897df84829cc48893424488b45f84889ec5dc3",
             "push rbp; mov rbp, rsp; sub rsp, 0x10; mov [rbp-8], rdi; sub rsp, rcx; mov"
             " [rsp], rsi; mov rax, [rbp-8]; mov rsp, rbp; pop rbp; ret",
             (),
             "rsp = SP - rcx; rsp.field_0x1 = rsi; var t0 = (FP - 8).field_0x0; return t"
             "0;"),
            ("554889e54883ec1048897de8b9080000004829cc48893424488b0424c9c3",
             "push rbp; mov rbp, rsp; sub rsp, 0x10; mov [rbp-0x18], rdi; mov ecx, 8; su"
             "b rsp, rcx; mov [rsp], rsi; mov rax, [rsp]; leave; ret",
             (),
             "return rsi;"),
            ("4829cc488b4424084801ccc3",
             "sub rsp, rcx; mov rax, [rsp+8]; add rsp, rcx; ret",
             (),
             "rsp = SP - rcx; var t0 = rsp.field_0x9; return t0;"),
            ("488b442408c3",
             "mov rax, [rsp+8]; ret",
             (),
             "var t0 = SP.field_0x0; return t0;"),
            ("554889e54883ec1048893c249c488b4424084889ec5dc3",
             "push rbp; mov rbp, rsp; sub rsp, 0x10; mov [rsp], rdi; pushfq; mov rax, [r"
             "sp+8]; mov rsp, rbp; pop rbp; ret",
             (),
             "rsp = SP; pushfq var t0 = rsp.field_0x9; return t0;"),
            ("554889e54883ec1048893c244887f4488b04244889ec5dc3",
             "push rbp; mov rbp, rsp; sub rsp, 0x10; mov [rsp], rdi; xchg rsp, rsi; mov "
             "rax, [rsp]; mov rsp, rbp; pop rbp; ret",
             (),
             "rsp = SP; xchg rsp, rsi var t0 = rsp.field_0x1; return t0;"),
            ):
        assert _x64_lift(code, names) == want, asm


def test_x64_jumps_on_the_count_register_take_one_off_it():
    """`loop` is a decrement of rcx and a branch, `jrcxz` a branch alone, and a 67 prefix
    makes each one's register ecx. The flag `loope` reads beside it is one a compare left
    before the decrement: `?`, and so is what a jump past any of them reads (#589)."""
    _needs_capstone()
    for code, asm, names, want in (
            ("4889c8e30348ffc0c3",
             "mov rax, rcx; jrcxz 1f; inc rax; 1: ret",
             (),
             "var t0 = rcx; if (rcx != 0) { t0 = rcx + 1; } return t0;"),
            ("4889c867e30348ffc0c3",
             "mov rax, rcx; jecxz 1f; inc rax; 1: ret",
             (),
             "var t0 = rcx; if (rcx.toUnsigned(32) != 0) { t0 = rcx + 1; } return t0;"),
            ("e2034889f94889c8c3",
             "loop 1f; mov rcx, rdi; 1: mov rax, rcx; ret",
             (),
             "var t0 = rcx - 1; if ((rcx - 1) == 0) { t0 = rdi; } return t0;"),
            ("67e2034889f94889c8c3",
             "the same behind a 67",
             (),
             "var t0 = (rcx - 1).toUnsigned(32); if ((rcx - 1).toUnsigned(32) == 0) { t0"
             " = rdi; } return t0;"),
            ("31c04801f8e2fbc3",
             "xor eax, eax; 1: add rax, rdi; loop 1b; ret",
             (),
             "var t0 = 0; var t1 = rcx; while (true) { if ((t1 - 1) == 0) { t0 += rdi; b"
             "reak; } t0 += rdi; t1 -= 1; } return t0;"),
            ("4839c7e1034889f8c3",
             "cmp rdi, rax; loope 1f; mov rax, rdi; 1: ret",
             (),
             "var t1; if ((rcx - 1) != 0) { var t0 = rax; if (? != ?) { t0 = rdi; } t1 ="
             " t0; } else { t1 = rdi; } return t1;"),
            ("4839d9e2034889f874034889f0c3",
             "cmp rcx, rbx; loop 1f; mov rax, rdi; 1: je 2f; mov rax, rsi; 2: ret",
             (),
             "var t0 = rax; if ((rcx - 1) == 0) { t0 = rdi; } var t1 = t0; if (? != ?) {"
             " t1 = rsi; } return t1;"),
            ):
        assert _x64_lift(code, names) == want, asm


def test_x64_a_prefixed_branch_and_a_rare_return_end_a_block_at_tier_three():
    """`bnd jne`, `bnd jmp`, `notrack jmp` and `repz ret` go where the bare ones go. A
    far return or jump and a return from an interrupt end their block and print as they
    are, once, and `ud0` traps as `ud2` does: no path runs on from one (#589)."""
    _needs_capstone()
    dead = ("// reached by no edge in this graph: a catch entry, another entry point, a "
            "jump through a register, or dead code ")
    for code, asm, names, want in (
            ("4839f8f275034889f8f3c3",
             "cmp rax, rdi; bnd jne 1f; mov rax, rdi; 1: repz ret",
             (),
             "var t0 = rax; if (rax == rdi) { t0 = rdi; } return t0;"),
            ("4889c8f2eb034889f8c3",
             "mov rax, rcx; bnd jmp 1f; mov rax, rdi; 1: ret",
             (),
             "return rcx; " + dead + "L_0x6: return rdi;"),
            ("4889c83effe0",
             "mov rax, rcx; notrack jmp rax",
             (),
             "notrack jmp rax   // rax holds rcx"),
            ("4889c848cf4889f8c3",
             "mov rax, rcx; iretq; mov rax, rdi; ret",
             (),
             "iretq   // rax holds rcx " + dead + "L_0x5: return rdi;"),
            ("4889c8cb",
             "mov rax, rcx; retf",
             (),
             "retf   // rax holds rcx"),
            ("4889c848ff2f",
             "mov rax, rcx; ljmp [rdi]",
             (),
             "ljmp [rdi]   // rax holds rcx"),
            ("4839c774020fff4889f8c3",
             "cmp rdi, rax; je 1f; ud0; 1: mov rax, rdi; ret",
             (),
             "if (rdi == rax) { return rdi; }"),
            ):
        assert _x64_lift(code, names) == want, asm


def test_x64_movsd_is_two_instructions():
    """capstone calls the SSE move of a double and the string move `movsd` both. The one
    writes an xmm register, so a raw one leaves nothing known of it, and the other steps
    rdi and rsi, so a compare of them ahead of it is not the jump's to print (#589)."""
    _needs_capstone()
    for code, asm, names, want in (
            ("f20f580500000000f20f100500000000f20f58c0c3",
             "addsd xmm0, [rip]; movsd xmm0, [rip]; addsd xmm0, xmm0; ret",
             (),
             "addsd xmm0, qword ptr [rip] movsd xmm0, qword ptr [rip] return xmm0 + xmm0"
             ";"),
            ("660f57c0f20f100500000000f20f58c0c3",
             "xorpd xmm0, xmm0; movsd xmm0, [rip]; addsd xmm0, xmm0; ret",
             (),
             "movsd xmm0, qword ptr [rip]   // xmm0 holds 0.0 return xmm0 + xmm0;"),
            ("4839f7f2a574044889f8c34889f0c3",
             "cmp rdi, rsi; movsd [rdi], [rsi]; je 1f; mov rax, rdi; ret; 1: mov rax, rs"
             "i; ret",
             (),
             "movsd dword ptr [rdi], dword ptr [rsi] if (? != ?) { return rdi; } else { "
             "return rsi; }"),
            ):
        assert _x64_lift(code, names) == want, asm


def test_x64_a_raw_row_says_which_registers_no_call_writes_it_does():
    """rsp, rbp, r14 and r15 are written by no call, and a raw row that writes one says
    so: SP and FP are lost past it, by `_sp_effect` as by `_def_use`. A push or a pop of
    no whole word moves rsp by what these rows do not model (#581)."""
    _needs_capstone()
    from jadart import expr, x64lift
    for code, asm, want in (
            ("6656", "push si", {"x15"}),
            ("668f07", "pop word ptr [rdi]", {"x15"}),
            ("9d", "popfq", {"x15"}),
            ("480fcc", "bswap rsp", {"x15"}),
            ("c8100000", "enter 0x10, 0", {"x15", "x29"}),
            ("0fc8", "bswap eax", {"x0"}),
            ("4d0fc8", "bswap r8", {"x6"}),
            ("490fce", "bswap r14", {"x26"})):
        rows = x64lift.translate(_x64_ann(code + "c3")[0])
        (raw,) = [r for r in rows if r[1] in ("asm", "stasm")]
        with expr.use_target(expr.X64):
            defs, _uses = expr._def_use(raw[1], raw[2])
            assert defs == want, (asm, raw)
            assert expr._sp_effect(raw[1], raw[2]) == (
                expr._SP_GONE if "x15" in want else None), (asm, raw)
    # A mnemonic nothing is known of, that names rbp: every register and that one.
    rows = x64lift.translate(_x64_ann("0fc7f5c3")[0])            # rdrand ebp
    (raw,) = [r for r in rows if r[1] == "stasm"]
    with expr.use_target(expr.X64):
        assert {"x0", "x29", "d0"} <= expr._def_use(raw[1], raw[2])[0], raw


def test_x64_a_switchable_calls_list_is_as_long_as_its_receiver_load_says():
    """`mov rdx, [rsp+8*k]`, the stub and the CallSiteData off r15, and `call rcx` is a
    switchable call of k + 1 words, arm64's `ldr x0`, `ldp x5, x30` and `blr x30`. A
    word kept in the frame slot just above them is no argument and is kept over the
    call, and one pushed first is the type-argument vector, as there (#579)."""
    _needs_capstone()
    head, spill = "554889e54883ec08", "4c894c2410"          # mov [rsp+0x10], r9
    run, leave = "488b542408498b4f17498b5f1fffd1", "488b45f8c9c3"
    kept = "pool_0x17(rdi, rsi); return r9;"
    raw = "var t0 = (FP - 8).field_0x0; return t0;"
    for ar in (_callee_358(None, convention="stack"), _callee_358(None)):
        for rows, want in (
                ("5756" + spill + run, kept),               # push rdi; push rsi
                ("5756" + "4c894df8" + run, kept),          # mov [rbp-8], r9
                ("57" + "4c894c2408" + "56" + run, kept),
                ("5756" + spill + run.replace("498b4f17498b5f1f", "498b5f1f498b4f17"),
                 kept),
                ("4c890c24" + "5756" + run, "pool_0x17(r9, rdi, rsi); " + raw),
                # rdx from elsewhere: no such call, and nothing says how many.
                ("5756" + spill + run.replace("488b542408", "488b5508"), None)):
            got = _x64_lift(head + rows + leave, arity=ar)
            assert got == want if want else got.endswith(raw), (rows, got)


def test_x64_a_raw_row_that_writes_memory_ends_what_a_slot_holds():
    """A raw row that may write anywhere may write a frame slot, and one whose address is
    off rbp does: the slot is read again after either. One that writes an object leaves
    the frame as it was. And a raw row between two tests keeps them apart: joined, the
    line would have nowhere to go (#572, #592)."""
    _needs_capstone()
    keep = "554889e54883ec1048897df8{}488b45f84889ec5dc3"   # [rbp-8] = rdi; ..; return it
    for code, asm, names, want in (
            (keep.format("0fa2"), "cpuid", (),
             "cpuid var t0 = (FP - 8).field_0x0; return t0;"),
            (keep.format("f0480fc175f8"), "lock xadd [rbp-8], rsi", (),
             "lock xadd qword ptr [rbp - 8], rsi var t0 = (FP - 8).field_0x0; return t0"
             ";"),
            ("554889e54883ec20488d7c2408488b3ff0480fc17424084889f84889ec5dc3",
             "lea rdi, [rsp+8]; mov rdi, [rdi]; lock xadd [rsp+8], rsi; mov rax, rdi",
             (),
             "var t0 = (SP + 8).field_0x0; lock xadd qword ptr [rsp + 8], rsi return t0;"
             ),
            (keep.format("f0480fc17607"), "lock xadd [rsi+7], rsi", (),
             "lock xadd qword ptr [rsi + 7], rsi return rdi;"),
            ("4885ff74094885f674044889f8c34889f0c3",
             "test rdi, rdi; je 1f; test rsi, rsi; je 1f; mov rax, rdi; ret; 1: mov rax,"
             " rsi; ret",
             (),
             "if (rdi != 0 && rsi != 0) { return rdi; } else { return rsi; }"),
            ("4885ff740b0fc84885f674044889f8c34889f0c3",
             "the same with bswap eax in between",
             (),
             "if (rdi != 0) { bswap eax if (rsi != 0) { return rdi; } } return rsi;"),
            ):
        assert _x64_lift(code, names) == want, asm


def test_x64_a_size_tag_is_read_past_rows_that_stay_raw():
    """The header an x86_64 stub builds from a size reads as arm64's does (#577), and a
    raw row between ends what was known of the thread's top and of what it writes."""
    _needs_capstone()
    from jadart import expr
    top = expr._SizeTerms()
    with expr.use_target(expr.X64):
        for row in ((0, "ldr", "x0, [x26, #0x60]", ""), (4, "asm", "x3|x3", ""),
                    (8, "add", "x3, x3, x0", ""), (12, "str", "x3, [x26, #0x60]", "")):
            top.step(row)
        assert top.reserve is not None
        for row in ((16, "ldr", "x0, [x26, #0x60]", ""), (20, "stasm", "|x1", "")):
            top.step(row)
        assert top.reserve is None and not top.kept
        top.step((24, "asm", "x0|x0", ""))
        assert top.read("x0") == ("o", 24, "x0")
    img, fr, _h = _x64_fixture()
    from jadart.branches import row_kinds
    from jadart.disasm import annotate, disassemble_range, function_name_by_pc
    from jadart.fields import lift_tables
    _layout, allocs, _casts = lift_tables(img, fr, False)
    names = function_name_by_pc(img, fr)
    for name, said in (("allocateOneByteString", "new OneByteString("),
                       ("allocateTwoByteString", "new TwoByteString(")):
        pc = next(p for p, n in names.items() if n == name)
        cr = next(c for c in img.all_ranges if c.pc_offset == pc)
        dis = disassemble_range(img, cr)
        text = "\n".join(expr.lift_function(
            annotate(dis, names, {}, kinds=row_kinds(img, dis)), {}, arch=img.arch,
            allocs=allocs))
        assert said in text and ".tags = " not in text, text


def test_x64_a_barrier_called_through_the_thread_is_no_call():
    """A deferred unit calls the array's barrier stub by the entry the thread holds,
    `call [r14 + 0x208]` at 3.12.2, and it keeps every register there as it does by a
    direct call (#575, #589). Another slot of the thread is a call, which keeps none."""
    _needs_capstone()
    code = ("554889e5b9070000004889f0448a5aff41c1eb0245235e50448458ff740741ff96{:02x}0200"
            "0048894a0f4889ec5dc3")
    # push rbp; mov rbp, rsp; mov ecx, 7; mov rax, rsi; mov r11b, [rdx-1]; shr r11d, 2
    # and r11d, [r14+0x50]; test [rax-1], r11b; je 1f; call [r14+0x2..]; 1:
    # mov [rdx+0xf], rcx; mov rsp, rbp; pop rbp; ret
    for off in (0x00, 0x08):
        assert _x64_lift(code.format(off)) == "rdx.field_0x10 = 7; return rsi;", off
    got = _x64_lift(code.format(0x10))
    assert "THR.field_0x210(...)" in got and "rdx_unknown" in got, got


def test_x64_a_dispatch_call_lists_what_was_written_for_it():
    """#571 on x86_64: the registers a call through the table is handed are xmm1 up for a
    double, the ones a move goes through on its way are r11, xmm15 and the rows' own, and
    a function's own way in is asked about by its pc_offset (#589)."""
    _needs_capstone()
    from jadart import expr
    with expr.use_target(expr.X64):
        assert "d0" not in expr._EVERY_ARG and "d6" in expr._EVERY_ARG
        assert expr._MAKES_ROOM >= {"x0", "d0", "x16", "d15", "x9"}
        assert "d31" not in expr._MAKES_ROOM
    assert expr._MAKES_ROOM == expr._EVERY_ARG | {"x0", "x16", "x17", "d31"}
    asked = []

    def arity(pc):
        return None
    arity.convention = "reg"
    arity.entered = lambda pc: asked.append(pc) or (1, 0)
    arity.owner = arity.receiver = arity.entry = lambda pc: None
    # push rbp; mov rbp, rsp; sub rsp, 0x20; mov ecx, [rdi-1]; shr ecx, 0xc
    # mov rsi, [rdi+7]; mov rax, [r14+0x70]; call [rax+rcx*8+0x1000]
    # mov rsp, rbp; pop rbp; ret
    code = ("554889e54883ec208b4fffc1e90c488b7707498b4670ff94c8001000004889ec5dc3")
    assert _x64_lift(code, arity=arity) == (
        "return rdi.sel_0x200(rdi.field_0x8);"), asked
    assert asked and set(asked) == {0}, asked


def test_x64_direct_calls_say_how_much_a_function_is_handed():
    """The direct calls to a function bound what it is handed on x86_64 too, found by
    their E8 byte in callers read there (#571), and none for less than it reads: a stack
    check calls its stub through the thread, and stood for a call of the function to
    itself with nothing in rdi. A call through the table lists what was written for it:
    `putIfAbsent` by its offset, with a key and a closure (#589)."""
    _needs_capstone()
    import contextlib
    import io
    from jadart import cli, expr
    from jadart.disasm import function_name_by_pc
    from jadart.fields import lift_tables
    from jadart.program import EntryNames
    img, fr, _h = _x64_fixture()
    arity = expr.make_arity_resolver(img)
    EntryNames(img, fr, img.epoch, arity)
    allocs = lift_tables(img, fr, False)[1].by_pc
    handed = expr.make_return_resolver(img, fr).handed
    names = function_name_by_pc(img, fr)
    with expr.use_target(expr.X64):
        for pc in sorted(p for p, n in names.items() if n[:4] in ("get:", "benc")):
            got = arity.entry(pc)
            assert not got or not got[0] or got[0][-1] in expr.ARG_REGS[
                :handed(pc, arity, allocs)[0]], (hex(pc), names[pc], got)
        for name, most in (("benchCheckSecret", 1), ("benchComputeChecksum", 2),
                           ("get:_allRouteOverlayEntries@39124995", 1)):
            (pc,) = [p for p, n in names.items() if n == name]
            assert handed(pc, arity, allocs) == (most, 0), name
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        assert cli.main(["lift", CLEAN_X64, "get:_rawValues"]) == 0
    text = out.getvalue()
    assert re.search(r'var t1 = this\.field_0x8\.sel_0x24a6\("v", t0\);', text), text


def test_x64_a_resumed_await_is_no_return():
    """A suspend stub comes back five bytes past its call (kResumePcDistance), so the
    rows that take the frame down in between are what suspending runs: `return await
    f()` was read where the function goes on (#589)."""
    _needs_capstone()
    for code, asm, names, want in (
            ("554889e54883ec204889f8e8f00000004889ec5dc3488b40074889ec5dc3",
             "push rbp; mov rbp, rsp; sub rsp, 0x20; mov rax, rdi; call F1; mov rsp, rbp"
             "; pop rbp; ret; mov rax, [rax+7]; mov rsp, rbp; pop rbp; ret",
             ("_iso_stub_AwaitStub",),
             "var t0 = await ...; return t0.field_0x8;"),
            ):
        assert _x64_lift(code, names) == want, asm


def test_x64_rows_spell_the_abi_of_x86_64():
    """What a stub or a call is handed is in the registers x86_64's ABI names, not the
    ones arm64's rows of the same spelling would mean: the arguments in rdi, rsi, rdx,
    rbx, r8 and r9, the doubles in xmm1 to xmm6 (constants_x64.h, #589)."""
    from jadart import expr, x64lift
    t = expr.X64
    assert [x64lift.X64_REG[r] for r in t.arg_regs] == [
        "rdi", "rsi", "rdx", "rbx", "r8", "r9"]
    assert [x64lift.X64_REG[r] for r in t.fpu_args] == [f"xmm{i}" for i in range(1, 7)]
    assert x64lift.X64_REG[t.ret_int] == "rax" and x64lift.X64_REG[t.ret_fp] == "xmm0"
    assert {x64lift.X64_REG[r] for r in t.tts_keeps} == {"rax", "rbx", "rdx", "rcx"}
    assert expr.TARGETS["x64"] is t
    # Bound for one lift only: the next one of another machine reads its own.
    assert expr._T is expr.ARM64 and expr.FPU_ARG_REGS[0] == "d0"


def test_x64_a_release_with_no_thread_table_claims_no_null():
    """A thread's slots are read by the release's own offsets, so a function of a release
    with no table prints the load and not null (#589)."""
    _needs_capstone()
    from jadart.expr import lift_function
    code = "498b8688000000c3"                           # mov rax, [r14 + 0x88]; ret
    ann, img = _x64_ann(code)
    assert lift_function(ann, {}, arch=img.arch)[0].strip() == "return NULL;"
    ann, img = _x64_ann(code, dart="1.0")
    assert ann.thread_slots is None
    assert lift_function(ann, {}, arch=img.arch)[0].strip() == "return THR.field_0x88;"


def test_x64_raw_rows_say_what_they_may_write():
    """A mnemonic the translator does not know writes every register and any memory, and
    one it knows names what it writes, which is what the lifter forgets (#589)."""
    _needs_capstone()
    from jadart import expr, x64lift
    # mov rcx, rsi; cpuid; ret
    rows = x64lift.translate(_x64_ann("4889f10fa2c3")[0])
    assert isinstance(rows, x64lift.Rows)
    (raw,) = [r for r in rows if r[1] == "stasm"]
    with expr.use_target(expr.X64):
        defs, _uses = expr._def_use(raw[1], raw[2])
    assert {"x0", "x1", "x5", "x8"} <= defs, raw
    # movmskpd eax, xmm1; ret: one register, no memory
    rows = x64lift.translate(_x64_ann("660f50c1c3")[0])
    (raw,) = [r for r in rows if r[1] == "asm"]
    with expr.use_target(expr.X64):
        assert expr._def_use(raw[1], raw[2])[0] == {"x0"}, raw


def test_x64_a_name_out_of_the_binary_is_not_taken_for_a_register():
    """A register is renamed where it stands alone. A field, a method, a string or a named
    argument called `x1` is a name of the program and stays, and a class called `rax`
    prints as no value (#589, #363)."""
    from jadart import expr, x64lift
    ann = [(0, "ret", "", "")]
    rows = x64lift.Rows()
    for line, want in (("return x1 + x2.x1;", "return rdi + rsi.x1;"),
                       ('f("x1", x1: x2);', 'f("x1", x1: rsi);'),
                       ("x1(d1);", "x1(xmm1);"), ("return x1_unknown;",
                                                  "return rdi_unknown;")):
        assert x64lift.spelled([line], rows, ann) == [want], line
    with expr.use_target(expr.X64):
        assert expr._spells_own("rax") and expr._spells_own("xmm3")
        assert not expr._spells_own("Raxel")
    assert not expr._spells_own("rax")


def test_x64_tier_three_reads_the_fixture_in_x86_64s_own_names():
    """`lift`, `decompile -t 3` and `ffi` read an x86_64 build, and no register of the
    rows the lifter works on is left in what they print (#589). They refused it by name
    until the lifter was built (#448)."""
    _needs_capstone()
    import contextlib
    import io
    from jadart import cli
    _x64_fixture()

    def ran(*argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            assert cli.main(list(argv)) == 0, argv
        return out.getvalue()

    assert 'return a0.==("FLUBENCH{str_literal_compare}");' in ran(
        "lift", CLEAN_X64, "benchCheckSecret")
    text = ran("lift", CLEAN_X64, "benchWithdraw")
    assert "return false;" in text and "return true;" in text, text
    text = ran("lift", CLEAN_X64, "benchComputeChecksum")
    assert "* 31" in text and "while" in text, text
    text = ran("decompile", "-t", "3", CLEAN_X64, "FluBenchApp")
    assert "Tier 3 expressions" in text and "new MaterialApp()" in text, text
    assert not _ROW_REG.search(text), _ROW_REG.search(text)
    for tier, head in (("1", "Tier 1 annotated x64"), ("2", "Tier 2 control-flow")):
        assert head in ran("decompile", "-t", tier, CLEAN_X64, "FluBenchApp")
    assert '"CoTaskMemAlloc"' in ran("ffi", CLEAN_X64)
    got = json.loads(ran("lift", "-j", CLEAN_X64, "benchCheckSecret"))["functions"]
    assert [c["name"] for f in got for c in f["calls"]] == ["=="], got


def test_x64_every_fpu_register_a_slow_path_saves_comes_back():
    """The slow path of an allocation keeps every live FPU register round its call:
    `sub rsp, 0x20; movups [rsp], xmm0; movups [rsp + 0x10], xmm1`, and the same back.
    One register was followed and two or more were not, so a double read after it was a
    name no line sets, `var t16; ... t15 = t16;`: 261 reads in the two test apps."""
    _needs_capstone()
    import re
    from jadart import x64lift
    save = {1: "4883ec10 0f110424", 2: "4883ec20 0f110424 0f114c2410",
            3: "4883ec30 0f110424 0f114c2410 0f11542420"}
    back = {1: "0f100424 4883c410", 2: "0f100424 0f104c2410 4883c420",
            3: "0f100424 0f104c2410 0f10542420 4883c430"}

    def rows(code):
        return [(r[1], r[2]) for r in x64lift.translate(_x64_ann(code)[0])]

    for k in (1, 2, 3):
        got = rows("554889e5" + save[k] + "ffd0" + back[k] + "5dc3")
        assert [r for r in got if r[1].startswith("q")] == [
            ("str", f"q{x}, [x15, #-0x10]!") for x in reversed(range(k))] + [
            ("ldr", f"q{x}, [x15], #0x10") for x in range(k)], (k, got)
    # A run that leaves a hole, or takes back more than it read, is not that.
    for code in (save[2].replace("0f114c2410", "0f114c2418"),
                 save[2].replace("4883ec20", "4883ec30")):
        assert not [r for r in rows("554889e5" + code + "ffd04889ec5dc3")
                    if r[0] == "str" and r[1].endswith("[x15, #-0x10]!")], code

    import contextlib
    import io
    from jadart import cli
    _x64_fixture()
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        assert cli.main(["lift", CLEAN_X64, "0x276414"]) == 0
    text = out.getvalue()
    assert text.count(".field_0x8 = t") == 2, text
    for t in re.findall(r"= (t\d+);", text):
        assert re.search(rf"\b{t} = ", text), (t, text)


def test_x64_what_reads_only_arm64_still_refuses_by_name():
    """`diff` compares arm64 words and `hook` writes a script for arm64's calling
    convention. Tier 3 on x86_64 changes neither, and both say so (#589)."""
    _needs_capstone()
    import contextlib
    import io
    from jadart import cli
    _x64_fixture()
    for argv, want in ((["diff", CLEAN_X64, CLEAN_X64], "implemented for arm64"),
                       (["hook", CLEAN_X64, "benchCheckSecret"], "arm64 builds only")):
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            rc = cli.main(argv)
        assert rc != 0 and want in err.getvalue() and "x64" in err.getvalue(), err


def test_x64_selectors_count_from_the_origin_of_x86_64():
    """A dispatch call's immediate is short of its row by DispatchTable::kOriginElement,
    4096 on arm64 and 16 on x86_64 (dispatch_table.h). Read with arm64's, the names
    sat 4,080 rows from their calls (#589)."""
    from types import SimpleNamespace
    from jadart.dispatch import origin_element
    from jadart import versions
    assert origin_element(SimpleNamespace(arch=versions.Arch("x64", 8, True))) == 16
    assert origin_element(SimpleNamespace(arch=versions.Arch("arm64", 8, True))) == 4096
    assert origin_element(SimpleNamespace()) == 4096
    _needs_capstone()
    from jadart.dispatch import recover_selectors
    got = recover_selectors(*_x64_fixture())
    assert got.get(0) == "==" and len(got) == 188, (got.get(0), len(got))


def test_x64_allocations_casts_and_accessors_are_read_from_x86_64_stubs():
    """An allocation stub loads the class id into r8 as tags, a cast's destination is in
    rbx and an implicit accessor is one load: the tables tier 3 names fields from are
    read off x86_64's own code, and nothing it reads disagrees with the snapshot
    (#589)."""
    _needs_capstone()
    from jadart.fields import (recover_accessors, recover_allocations, recover_casts,
                               recover_fields)
    image, fr, _hdr = _x64_fixture()
    layout = recover_fields(fr, image.arch)
    allocs = recover_allocations(image, fr, layout)
    assert allocs.confirmed == allocs.stubs == 962 and not allocs.refused
    names = recover_accessors(image, fr, layout)
    assert names.agreed == 170 and names.disagreed == 0
    casts = recover_casts(image, fr, layout)
    assert casts.stats == {"stubs of a closed class read": 250,
                           "classes refused by their own stub": 0}, casts.stats


def _x64_tier2_589(code):
    """(rows, kinds, blocks, tier 2 lines) of `code`, hex, as `decompile -t 2` has it."""
    from jadart.branches import row_kinds
    from jadart.cfg import build_cfg, render_function
    from jadart.disasm import CodeRange, annotate, disassemble_range
    code = bytes.fromhex(code)
    img = _x64_image(code)
    dis = disassemble_range(img, CodeRange(pc_offset=0, size=len(code), owner_ref=-1))
    kinds = row_kinds(img, dis)
    ann = annotate(dis, {}, {}, kinds=kinds)
    blocks, _entry = build_cfg(ann, tier2=True)
    return dis, kinds, blocks, [ln.strip() for ln in render_function(ann, show=None)]


def test_x64_a_branch_behind_a_prefix_is_read_as_the_branch_it_is():
    """`bnd` (F2), the `repz` of `repz ret` (F3), `notrack` (3E) and the other segment
    prefixes, `67` and a REX byte change neither what a branch is nor where it goes, and
    `E0` to `E3` are jumps. Read as no branch, a `bnd call` was missing from the call
    graph and its target printed as an offset into the image. `66` is refused as it was:
    on some machines it cuts the displacement to 16 bits (#589)."""
    from jadart.branches import x64_branch, indirect_call, CJUMP, CALL, JUMP, NONE
    for code, want in (("f2e810000000", (CALL, 0x16)), ("f2e910000000", (JUMP, 0x16)),
                       ("f2eb10", (JUMP, 0x13)), ("f27410", (CJUMP, 0x13)),
                       ("f20f8410000000", (CJUMP, 0x17)), ("3ee910000000", (JUMP, 0x16)),
                       ("f3eb10", (JUMP, 0x13)), ("3ef2eb10", (JUMP, 0x14)),
                       ("e310", (CJUMP, 0x12)), ("67e310", (CJUMP, 0x13)),
                       ("e2fe", (CJUMP, 0)), ("e110", (CJUMP, 0x12)),
                       ("e010", (CJUMP, 0x12)), ("f248e210", (CJUMP, 0x14)),
                       ("66e910000000", (NONE, None)), ("66e310", (NONE, None)),
                       ("f266eb10", (NONE, None)), ("f3c3", (NONE, None)),
                       # no instruction has 15 prefixes, and one needs an opcode
                       ("2e" * 15 + "eb10", (NONE, None)), ("2e" * 8, (NONE, None))):
        assert x64_branch(bytes.fromhex(code), 0) == want, code
    assert x64_branch(b"\x2e" * 13 + b"\xeb\x10", 0) == (JUMP, 0x1f)
    for code, want in (("f2ffd0", True), ("3effd0", True), ("3ef2ff10", True),
                       ("f341ffd3", True), ("ff18", True), ("48ff18", True),
                       ("f2ffe0", False), ("3effe0", False), ("ff28", False),
                       ("ff", False), ("f2", False)):
        assert indirect_call(_x64_image(bytes.fromhex(code)), 0) is want, code


def test_x64_branches_behind_every_prefix_agree_with_capstone():
    """Over every run of up to two prefixes in front of each branch opcode, the class and
    target read off the bytes are the ones capstone decodes, and tier 2 ends the block at
    each branch, return and trap, with an edge to the target and one past a conditional
    (#589)."""
    _needs_capstone()
    import itertools
    import capstone
    from capstone import x86
    from jadart.branches import x64_branch, indirect_call, CALL, CJUMP, JUMP, NONE
    from jadart.cfg import build_cfg, _is_cond
    from jadart.disasm import CodeRange, disassemble_range
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    ops = [bytes([b, 2]) for b in (*range(0x70, 0x80), 0xE0, 0xE1, 0xE2, 0xE3, 0xEB)]
    ops += [bytes.fromhex(h) for h in (
        "e802000000 e902000000 0f8402000000 ffd0 ff10 ff18 ffe0 ff20 ff28 "
        "c3 c20800 cb ca0800 cf cc f4 0f0b").split()]
    pre, seen = [0xF2, 0xF3, 0x3E, 0x2E, 0x64, 0x67, 0x48, 0x41], set()
    for n in range(3):
        for ps, op in itertools.product(itertools.product(pre, repeat=n), ops):
            code = bytes(ps) + op + b"\x90\x90\xc3"
            i = next(md.disasm(code, 0))
            seen.add(i.mnemonic)
            size, far = len(code) - 3, len(code) - 1
            assert i.size == size, code.hex()
            call = i.group(capstone.CS_GRP_CALL)
            near = i.group(capstone.CS_GRP_BRANCH_RELATIVE)
            want = (NONE if not near else CALL if call else
                    JUMP if i.id == x86.X86_INS_JMP else CJUMP)
            assert x64_branch(code, 0) == (want, far if near else None), code.hex()
            img = _x64_image(code)
            assert indirect_call(img, 0) is (call and not near), code.hex()
            dis = disassemble_range(img, CodeRange(pc_offset=0, size=len(code),
                                                   owner_ref=-1))
            rows = [(*r, "") for r in dis]
            blk = build_cfg(type(dis)(rows, dis.end, ecx=dis.ecx), tier2=True)[0][0]
            assert len(blk.insns) == (3 if call else 1) + bool(call), (i.mnemonic, blk)
            succ = {CJUMP: [far, size], JUMP: [far]}.get(want, [])
            assert blk.succ == succ and _is_cond(blk.term) == (want == CJUMP), blk
    assert {"bnd jmp", "bnd je", "bnd call", "bnd ret", "notrack jmp", "notrack call",
            "bnd notrack jmp", "repz ret", "bnd retf", "jrcxz", "jecxz", "bnd jrcxz",
            "loop", "loope", "loopne", "ljmp", "retfq", "iretq", "iretd"} <= seen, seen


def test_x64_jumps_on_the_count_register_say_what_they_test():
    """`jrcxz` tests rcx. `loop` takes one off it, writing no flag, and goes on while it
    is not 0, so the condition is `--rcx != 0`, the write in it: the row itself is not
    printed. A `67` prefix makes it ecx, which capstone's text does not say of a `loop`,
    nor of `jrcxz` with a `66` beside it. Checked against a CPU emulator (#589)."""
    _needs_capstone()
    for code, want in (("e300c3", "rcx == 0"), ("67e300c3", "ecx == 0"),
                       ("6667e300c3", "ecx == 0"), ("f2e300c3", "rcx == 0"),
                       ("66e300c3", "rcx == 0"), ("e200c3", "--rcx != 0"),
                       ("67e200c3", "--ecx != 0"), ("f248e200c3", "--rcx != 0")):
        assert _x64_tier2_589(code)[2][0].cond == want, code
    # mov rax, rcx; L: inc rax; loop L; ret
    assert _x64_tier2_589("4889c848ffc0e2fbc3")[3] == [
        "mov rax, rcx", "while (true) {", "inc rax", "if (--rcx == 0) {", "break;", "}",
        "}", "return;"]
    # jrcxz L; mov rax, rcx; L: ret
    assert _x64_tier2_589("e3034889c8c3")[3] == [
        "if (rcx != 0) {", "mov rax, rcx", "}", "return;"]
    # loop to the next row: nothing is left of it but the decrement, which stays
    assert _x64_tier2_589("e200c3")[3] == ["if (--rcx == 0) {", "}", "return;"]


def test_x64_loope_reads_the_compare_and_not_the_rcx_it_changed():
    """`loope` and `loopne` also ask for ZF, which the compare before them left. One that
    named rcx read it before the decrement, and so did a jump past a `loop` that reads
    the same compare: named there, rcx would be the new value, and it is `?` (#589)."""
    _needs_capstone()

    def conds(code):
        return [b.cond for _a, b in sorted(_x64_tier2_589(code)[2].items()) if b.cond]
    assert conds("4839d0e100c3") == ["--rcx != 0 && rax == rdx"]      # cmp rax, rdx
    assert conds("4839d0e000c3") == ["--rcx != 0 && rax != rdx"]
    assert conds("e100c3") == ["--rcx != 0 && ?"]                     # no compare
    assert conds("4839d1e100c3") == ["--rcx != 0 && ?"]               # cmp rcx, rdx
    assert conds("80f905e000c3") == ["--rcx != 0 && ?"]               # cmp cl, 5
    assert conds("483901e100c3") == ["--rcx != 0 && ?"]               # cmp [rcx], rax
    # comisd xmm0, xmm1: an `||` inside is kept apart
    assert conds("660f2fc1e100c3") == [
        "--rcx != 0 && (xmm0 == xmm1 || isNaN(xmm0) || isNaN(xmm1))"]
    # cmp; loop; je: `loop` wrote no flag, and rcx
    assert conds("4839d0e2007400c3") == ["--rcx != 0", "?"]           # two ways in
    assert conds("4839d0e2027400c3") == ["--rcx != 0", "rax == rdx"]
    assert conds("4839d1e2027400c3") == ["--rcx != 0", "?"]
    assert conds("4839d1e3027400c3") == ["rcx == 0", "rcx == rdx"]    # jrcxz writes none
    # ...and past a `bnd jp` neither side is a NaN, as past a `jp`
    assert conds("660f2fc1f27a027200c3")[1] == "xmm0 < xmm1"
    assert _x64_tier2_589("4839d0e1034889c8c3")[3][1] == (
        "if (--rcx == 0 || rax != rdx) {")


def test_x64_rare_returns_and_traps_end_their_block():
    """Nothing runs on past a far return, an `iretq`, a `sysret`, a far jump, `ud1` or a
    return behind a prefix. Each printed the code after it as running next. Only a near
    return reads `return;`: the others put back more than an address, and stay as
    they are (#589)."""
    _needs_capstone()
    for code, line in (("f3c3", "return;"), ("f2c3", "return;"), ("f3c20800", "return;"),
                       ("cb", "retf"), ("ca0800", "retf 8"), ("48cb", "retfq"),
                       ("cf", "iretd"), ("48cf", "iretq"), ("0f07", "sysret"),
                       ("480f35", "sysexitq"), ("48ff28", "ljmp [rax]"),
                       ("ff28", "jmp ptr [rax]"), ("f2ffe0", "bnd jmp rax"),
                       ("3effe0", "notrack jmp rax"), ("f3cc", "int3"), ("66f4", "hlt"),
                       ("f30f0b", "ud2"), ("0fb9", "ud1"), ("0fff", "ud0")):
        _dis, _k, blocks, lines = _x64_tier2_589(code + "90c3")
        assert len(blocks[0].insns) == 1 and blocks[0].succ == [], code
        assert lines[0] == line and lines[1].startswith("// reached by no edge"), lines
    # a syscall and an `int` come back, and a call is no end behind a prefix either
    for code in ("0f05", "cd80", "f2ffd0", "3effd0", "ff18", "f2e800000000"):
        blocks = _x64_tier2_589(code + "90c3")[2]
        assert list(blocks) == [0], code


def test_x64_every_command_reads_a_prefixed_branch_alike(tmp_path):
    """The flubench library with `benchWithdraw` written over by a `bnd call`, a
    `notrack call`, a `bnd je`, a `repz ret`, a `loop` and a `bnd jmp` out: `disasm` and
    its `-j` give each target as an address and name the callee, `xrefs` lists the call,
    and the graph and tier 2 have the same blocks (#589)."""
    _needs_capstone()
    import contextlib
    import io
    import json
    import struct
    from jadart import cli
    from jadart.disasm import named_ranges, va_of
    image, fr, _hdr = _x64_fixture()
    (_n, me), = named_ranges(image, fr, "benchWithdraw")
    (_n, to), = named_ranges(image, fr, "benchFirstOrDefault")

    def rel(at):
        return struct.pack("<i", to.pc_offset - (me.pc_offset + at))
    code = (b"\xf2\xe8" + rel(6)                    # 0: bnd call benchFirstOrDefault
            + b"\x3e\xff\xd0"                       # 6: notrack call rax
            + b"\x48\x39\xd0\xf2\x74\x02"           # 9: cmp rax, rdx; 12: bnd je 17
            + b"\xf3\xc3"                           # 15: repz ret
            + b"\x48\xff\xc0\xe2\xfb"               # 17: inc rax; 20: loop 17
            + b"\xf2\xe9" + rel(28))                # 22: bnd jmp benchFirstOrDefault
    code += b"\xcc" * (me.size - len(code))
    with open(CLEAN_X64, "rb") as f:
        data = f.read()
    at = data.index(image.text[me.pc_offset:me.pc_offset + me.size])
    lib = str(tmp_path / "libapp.so")
    with open(lib, "wb") as f:
        f.write(data[:at] + code + data[at + me.size:])

    def run(*argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            assert cli.main(list(argv)) == 0, argv
        return out.getvalue()
    va, callee = va_of(image, me.pc_offset), va_of(image, to.pc_offset)
    rows = {r["addr"] - me.pc_offset: r for r in json.loads(
        run("-j", "disasm", lib, "benchWithdraw"))["functions"][0]["instructions"]}
    assert {k: r["target_va"] for k, r in rows.items() if r["target_va"]} == {
        0: callee, 12: va + 17, 20: va + 17, 22: callee}, rows
    assert rows[0]["note"] == rows[22]["note"] == "-> benchFirstOrDefault", rows
    text = run("disasm", lib, "benchWithdraw")
    assert f"bnd call 0x{callee:x}  ; -> benchFirstOrDefault" in text, text
    assert "benchWithdraw" in run("xrefs", lib, "function", "benchFirstOrDefault")
    fn = json.loads(run("-j", "disasm", "--graph", lib, "benchWithdraw"))
    fn = fn["functions"][0]
    assert [(b["start"] - va, b["end"] - va) for b in fn["blocks"]][:4] == [
        (0, 15), (15, 17), (17, 22), (22, 28)], fn
    assert [(e["from"] - va, e["to"] - va, e["kind"]) for e in fn["edges"]][:4] == [
        (0, 17, "taken"), (0, 15, "fall"), (17, 17, "taken"), (17, 22, "fall")], fn
    out = [ln.strip() for ln in run("decompile", "-t", "2", lib, "BenchAccount")
           .splitlines()]
    k = next(i for i, ln in enumerate(out) if ln.startswith("benchWithdraw("))
    assert out[k + 1:k + 14] == [
        "call benchFirstOrDefault();", "notrack call rax", "cmp rax, rdx",
        "if (rax != rdx) {", "return;", "} else {", "while (true) {", "inc rax",
        "if (--rcx == 0) {", "break;", "}", "}",
        "goto benchFirstOrDefault;"], out[k:k + 16]


def test_x64_tier2_reads_no_compare_past_a_string_move_that_steps_its_registers():
    """`movsd` is the SSE move and, with memory on both sides, the string move, which
    steps rdi and rsi and says so nowhere in its text. `cmp rdi, rsi; movsd dword ptr
    [rdi], dword ptr [rsi]; je` printed `rdi == rsi`, of the registers after the step.
    Behind an F2 it counts rcx down too, and capstone prints no prefix for it. What it
    does not write keeps its condition, and so does a compare past the SSE move."""
    _needs_capstone()
    for rows, want in (
            (("4839f7", "a5", "74"), "?"),                     # cmp rdi, rsi; movsd
            (("4839fa", "a5", "7c"), "?"),                     # cmp rdx, rdi
            (("39ce", "a5", "74"), "?"),                       # cmp esi, ecx
            (("4839f7", "67a5", "74"), "?"),                   # movsd [edi], [esi]
            (("4839d1", "f2a5", "74"), "?"),                   # cmp rcx, rdx; F2 movsd
            (("48395608", "a5", "74"), "?"),                   # cmp [rsi + 8], rdx
            (("48395308", "a5", "74"), "?"),                   # cmp [rbx + 8], rdx
            (("4839d0", "a5", "74"), "rax == rdx"),            # cmp rax, rdx
            (("4839d0", "f2a5", "74"), "rax == rdx"),
            (("4839f7", "f20f1007", "74"), "rdi == rsi"),      # movsd xmm0, [rdi]
            (("4839f7", "f20f1107", "74"), "rdi == rsi")):     # movsd [rdi], xmm0
        assert _x64_conds(*rows) == [want], rows
    # ...past a jump, and beside the decrement of a `loope`
    assert _x64_conds("4839f7", "7c", "a5", "74") == ["rdi < rsi", "?"]
    assert _x64_conds("4839f7", "a5", "e100") == ["--rcx != 0 && ?"]


def test_x64_tier2_steps_over_a_row_by_what_it_writes():
    """A compare through fs names an address that a write to fs moves, and a long `nop`
    has an operand and writes nothing. Every other row that writes a register its text
    leaves out, or steps a string, is in no list of rows to step over, so past it the
    condition is `?`, not the compare before it."""
    _needs_capstone()
    fs = "6448390425280000" "00"                    # cmp qword ptr fs:[0x28], rax
    assert _x64_conds(fs, "74") == ["fs:[0x28] == rax"]
    assert _x64_conds(fs, "8ee0", "74") == ["?"]                        # mov fs, eax
    assert _x64_conds(fs, "0fa1", "74") == ["?"]                        # pop fs
    assert _x64_conds(fs, "8ee8", "74") == ["fs:[0x28] == rax"]         # mov gs, eax
    # cmp rsp, qword ptr [r14 + 0x48]; nop dword ptr [rax]; jbe
    assert _x64_conds("493b6648", "0f1f00", "76") == ["rsp u<= [r14 + 0x48]"]
    assert _x64_conds("4839d0", "0f1fc0", "74") == ["rax == rdx"]       # nop eax
    for row in ("a4 66a5 48a5 a6 a7 48a7 aa ab 48ab ac ad 48ad ae af 48af "    # strings
                "f3a4 f3a5 f348a5 f2a4 f3a6 f2a7 f3aa f348ab f3ac f2ae f3af "
                "4887f7 4893 480fc1f7 99 4899 98 4898 48f7e2 48f7ea 48f7f1 "
                "c9 c8100000 e800000000 0fa2 0f31 f20fc2c100 0fc8").split():
        assert _x64_conds("4839f7", row, "74") == ["?"], row
