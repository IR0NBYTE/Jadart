"""The oracles in tools/: irfuzz, pbfuzz, cfgcheck, semdiff."""
import os
import re
import sys

import pytest

from helpers import (
    CLEAN, CLEAN_X64, _FOLDS, _GOTO_SHAPES, _MINT_509, _MONO_ROWS, _SLOT_LOOP, _STACK_424,
    _TAIL_425, _at_default_limit, _capstone_available, _gotos_kept, _lift_485, _lift_rows,
    _needs_capstone, _nested_ifs, _noted_509, _rows_485, _skip, _unicorn_available,
    _word_image, _x64_fixture,
)


def _encode_fold(mn, op):
    """The word for one of the instructions in _FOLDS, or None."""
    m = re.match(r"(\w+) ([xd])(\d+), \[x(\d+), #(-?0x[0-9a-f]+|-?\d+)\]$", f"{mn} {op}")
    if m:
        base = {("ldur", "x"): 0xF8400000, ("stur", "x"): 0xF8000000,
                ("ldur", "d"): 0xFC400000, ("stur", "d"): 0xFC000000}[(m[1], m[2])]
        return base | (int(m[5], 0) & 0x1ff) << 12 | int(m[4]) << 5 | int(m[3])
    regs = [int(r) for r in re.findall(r"[xd](\d+)", op)]
    imm = re.search(r"#(\d+)", op)
    if mn == "fdiv":
        return 0x1E601800 | regs[2] << 16 | regs[1] << 5 | regs[0]
    if mn == "lsr":
        return 0xD340FC00 | int(imm[1]) << 16 | regs[1] << 5 | regs[0]
    if mn == "add" and imm:
        return 0x91000000 | int(imm[1]) << 10 | regs[1] << 5 | regs[0]
    return None


def test_a_folded_slot_name_keeps_its_brackets_against_the_cpu():
    """The two folds of _FOLDS whose operator the precedence table lacks, run on the
    CPU: the right-hand side the lifter prints, evaluated with the fields the CPU read,
    has to give what the CPU stored. Without the brackets it gave `a / b / c` for
    `a / (b / c)`, and `a >>> 3 + 1` for `(a >>> 3) + 1` (#64)."""
    if not _unicorn_available() or not _capstone_available():
        _skip("  SKIP test_a_folded_slot_name_keeps_its_brackets_against_the_cpu")
    import ast
    import struct as _struct
    import capstone
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import irfuzz
    from jadart.expr import lift_function
    unicorn, Uc, ARCH, MODE, a64 = irfuzz._unicorn()
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)

    def ev(node, env):
        if isinstance(node, ast.Expression):
            return ev(node.body, env)
        if isinstance(node, ast.Name):
            return env[node.id]
        if isinstance(node, ast.Constant):
            return node.value
        a, b = ev(node.left, env), ev(node.right, env)
        return {ast.Add: lambda: a + b, ast.Div: lambda: a / b,
                ast.RShift: lambda: a >> b}[type(node.op)]()
    for (rows, want), fields, fmt, out in (
            (_FOLDS[1], {8: 6.0, 16: 3.0, 24: 12.0}, "<d", 0x20),
            (_FOLDS[2], {8: 0x1000}, "<Q", 0x10)):
        words = [_encode_fold(mn, op) for mn, op in rows]
        code = b"".join(_struct.pack("<I", w) for w in words)
        assert [f"{i.mnemonic} {i.op_str}" for i in md.disasm(code, 0)] == [
            f"{mn} {op}" for mn, op in rows]
        mu = Uc(ARCH, MODE)
        mu.mem_map(irfuzz.BASE, 0x1000)
        mu.mem_write(irfuzz.BASE, code)
        mu.mem_map(0x200000, 0x1000)
        mu.mem_map(0x300000, 0x1000)
        for off, val in fields.items():
            mu.mem_write(0x300000 + off, _struct.pack(fmt, val))
        mu.reg_write(a64.UC_ARM64_REG_X20, 0x300001)
        mu.reg_write(a64.UC_ARM64_REG_X29, 0x200800)
        mu.reg_write(a64.UC_ARM64_REG_CPACR_EL1, 0x300000)      # FP on
        mu.emu_start(irfuzz.BASE, irfuzz.BASE + len(code))
        cpu = _struct.unpack(fmt, mu.mem_read(0x300000 + out, 8))[0]
        ann = [(i * 4, mn, op, "") for i, (mn, op) in enumerate(
            rows + [("bl", "#0x100"), ("ret", "")])]
        line = next(ln for ln in lift_function(ann) if f"field_{out:#x} =" in ln)
        rhs = line.split(" = ", 1)[1].rstrip(";").replace(">>>", ">>")
        rhs = re.sub(r"x20\.field_0x([0-9a-f]+)", lambda m: f"f{int(m[1], 16)}", rhs)
        env = {f"f{off}": val for off, val in fields.items()}
        assert ev(ast.parse(rhs, mode="eval"), env) == cpu, (line, cpu)


def test_a_loop_that_stores_to_a_slot_does_not_read_its_pre_loop_value():
    """The walk of a loop starts from the state before it, so a slot the body stores a
    new value to kept its pre-loop text at the top of every trip (#109). The counter
    above printed as `(1 + 1) >= 0xa`, a loop that never ends, where the CPU counts the
    slot to 10 and returns. Checked against the CPU: the printed body is run with the
    frame's memory, so the forgotten slot's reload reads what the text wrote there, and
    it has to return what the CPU does. Run without that memory, a reload was a value
    the run could not decide, and a body that never wrote the cell passed (#582)."""
    if not _unicorn_available() or not _capstone_available():
        _skip("  SKIP test_a_loop_that_stores_to_a_slot_does_not_read_its_pre_loop_value")
    import struct as _struct
    import capstone
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import irfuzz
    from jadart.expr import lift_function
    code = b"".join(_struct.pack("<I", w) for w, _t in _SLOT_LOOP)
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    ann = [(i.address, i.mnemonic, i.op_str, "") for i in md.disasm(code, 0)]
    assert [f"{m} {o}".strip() for _a, m, o, _n in ann] == [t for _w, t in _SLOT_LOOP]

    unicorn, Uc, ARCH, MODE, a64 = irfuzz._unicorn()
    mu = Uc(ARCH, MODE)
    mu.mem_map(irfuzz.BASE, 0x1000)
    mu.mem_write(irfuzz.BASE, code)
    mu.mem_map(0x200000, 0x1000)
    mu.reg_write(a64.UC_ARM64_REG_X29, 0x200800)
    mu.emu_start(irfuzz.BASE, irfuzz.BASE + len(code) - 4)
    assert mu.reg_read(a64.UC_ARM64_REG_X0) == 10

    lines = lift_function(ann)
    body = "\n".join(lines)
    assert "(1 + 1)" not in body, body
    assert _run_582(lines) == 10, body


def _run_582(lines, calls=()):
    """What the printed body returns, run with the frame's memory (`irfuzz._run_body`).
    Each line that is nothing but a call to one of `calls` is dropped: the tests give
    those callees a bare `ret`, which changes nothing the body reads."""
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import irfuzz
    lines = [ln for ln in lines if not any(ln.strip() == f"{c}(...);" for c in calls)]
    env = {f"x{i}": 0 for i in range(31)}
    env["xzr"] = 0
    prog = irfuzz._parse_body([ln.strip() for ln in lines], frame=True)[0]
    _run, _wrote, ret = irfuzz._run_body(prog, env, 512, frame={})
    return ret


#: #582's loop, a counter kept in a frame slot: three trips adding 7 each, 21. And the
#: same with a call in the loop, which keeps the sum in a slot too, as nothing else
#: survives a call; `bl CALL` is to the `ret` after the function. As `as -arch arm64`
#: encodes them, a word a row.
_COUNT_582 = """
stp x29, x30, [x15, #-16]!
mov x29, x15
sub x15, x15, #16
mov x0, #0
mov x2, #3
stur x2, [x29, #-8]
L1:
ldur x2, [x29, #-8]
cbz x2, L2
sub x2, x2, #1
stur x2, [x29, #-8]
add x0, x0, #7
b L1
L2:
mov x15, x29
ldp x29, x30, [x15], #16
ret
"""
_COUNT_582_WORDS = (0xA9BF79FD, 0xAA0F03FD, 0xD10041EF, 0xD2800000, 0xD2800062,
                    0xF81F83A2, 0xF85F83A2, 0xB40000A2, 0xD1000442, 0xF81F83A2,
                    0x91001C00, 0x17FFFFFB, 0xAA1D03EF, 0xA8C179FD, 0xD65F03C0)
_CALL_582 = """
stp x29, x30, [x15, #-16]!
mov x29, x15
sub x15, x15, #16
mov x0, #0
stur x0, [x29, #-16]
mov x2, #3
stur x2, [x29, #-8]
L1:
ldur x2, [x29, #-8]
cbz x2, L2
sub x2, x2, #1
stur x2, [x29, #-8]
bl CALL
ldur x0, [x29, #-16]
add x0, x0, #7
stur x0, [x29, #-16]
b L1
L2:
ldur x0, [x29, #-16]
mov x15, x29
ldp x29, x30, [x15], #16
ret
"""
_CALL_582_WORDS = (0xA9BF79FD, 0xAA0F03FD, 0xD10041EF, 0xD2800000, 0xF81F03A0,
                   0xD2800062, 0xF81F83A2, 0xF85F83A2, 0xB4000102, 0xD1000442,
                   0xF81F83A2, 0x94000009, 0xF85F03A0, 0x91001C00, 0xF81F03A0,
                   0x17FFFFF8, 0xF85F03A0, 0xAA1D03EF, 0xA8C179FD, 0xD65F03C0,
                   0xD65F03C0)


def test_a_loop_counter_in_a_frame_slot_prints_the_stores_it_reads():
    """A loop that keeps its counter in a frame slot printed as one that never ends:
    the header forgets the slot (#109), so the reload prints the memory it reads,
    `(FP - 8).field_0x0`, while both stores to it were spills and printed nothing. The
    text read a cell it never wrote, and the CPU returns 21 (#582). The slot's value on
    the way in is now written back before the loop, and its stores print from there,
    so the printed body, run with the frame's memory, returns what the CPU does. With
    a call in the loop too, whose sum lives in a second slot."""
    import struct as _struct
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import irfuzz
    progs = ((_COUNT_582, _COUNT_582_WORDS, 1), (_CALL_582, _CALL_582_WORDS, 2))
    for src, _words, _stop in progs:
        lines = _lift_485(src)
        assert _run_582(lines, ("foo",)) == 21, " ".join(lines)
    # The CPU half: the words are the source above, and the machine returns 21 too.
    if not _unicorn_available():
        _skip("  SKIP test_a_loop_counter_in_a_frame_slot_prints_the_stores_it_reads,"
              " CPU half")
    for src, words, stop in progs:
        code = b"".join(_struct.pack("<I", w) for w in words)
        if _capstone_available():
            import capstone
            md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
            mns = [i.mnemonic for i in md.disasm(code, 0)]
            assert mns == [ln.split()[0] for ln in src.split("\n")
                           if ln and not ln.endswith(":")] + ["ret"] * (stop - 1)
        unicorn, Uc, ARCH, MODE, a64 = irfuzz._unicorn()
        mu = Uc(ARCH, MODE)
        mu.mem_map(irfuzz.BASE, 0x1000)
        mu.mem_write(irfuzz.BASE, code)
        mu.mem_map(0x200000, 0x1000)
        mu.reg_write(a64.UC_ARM64_REG_X15, 0x200800)
        mu.emu_start(irfuzz.BASE, irfuzz.BASE + len(code) - 4 * stop)
        assert mu.reg_read(a64.UC_ARM64_REG_X0) == 21


#: Two loops, one in the other, over one frame slot, which the inner one forgets. In
#: the first the head of the outer loop stores 7 each trip, ahead of its test, and the
#: inner loop stores 3: the way out is past the head's store, so 7. In the second a trip
#: stores 5, and then leaves or stores again and counts in the slot in the inner loop:
#: the first trip counts to 11 and the second leaves, so 5. As `as -arch arm64` encodes
#: them.
_HEAD_572 = """
stp x29, x30, [x15, #-16]!
mov x29, x15
sub x15, x15, #16
mov x1, #3
mov x3, #7
mov x4, #2
stur x4, [x29, #-16]
mov x6, #1
L1:
stur x3, [x29, #-16]
cbz x6, L2
mov x7, #4
L4:
cbz x7, L5
stur x1, [x29, #-16]
sub x7, x7, #1
b L4
L5:
ldur x1, [x29, #-16]
add x1, x1, #8
sub x6, x6, #1
b L1
L2:
ldur x0, [x29, #-16]
mov x15, x29
ldp x29, x30, [x15], #16
ret
"""
_HEAD_572_WORDS = (0xA9BF79FD, 0xAA0F03FD, 0xD10041EF, 0xD2800061, 0xD28000E3,
                   0xD2800044, 0xF81F03A4, 0xD2800026, 0xF81F03A3, 0xB4000146,
                   0xD2800087, 0xB4000087, 0xF81F03A1, 0xD10004E7, 0x17FFFFFD,
                   0xF85F03A1, 0x91002021, 0xD10004C6, 0x17FFFFF6, 0xF85F03A0,
                   0xAA1D03EF, 0xA8C179FD, 0xD65F03C0)
_LEAVE_572 = """
stp x29, x30, [x15, #-16]!
mov x29, x15
sub x15, x15, #16
mov x1, #5
mov x3, #9
mov x6, #3
L4:
cbz x6, L5
stur x1, [x29, #-8]
tbz x6, #0, L5
stur x3, [x29, #-8]
mov x7, #2
L8:
ldur x3, [x29, #-8]
cbz x7, L9
add x3, x3, #1
sub x7, x7, #1
stur x3, [x29, #-8]
b L8
L9:
sub x6, x6, #1
b L4
L5:
ldur x0, [x29, #-8]
mov x15, x29
ldp x29, x30, [x15], #16
ret
"""
_LEAVE_572_WORDS = (0xA9BF79FD, 0xAA0F03FD, 0xD10041EF, 0xD28000A1, 0xD2800123,
                    0xD2800066, 0xB40001A6, 0xF81F83A1, 0x36000166, 0xF81F83A3,
                    0xD2800047, 0xF85F83A3, 0xB40000A7, 0x91000463, 0xD10004E7,
                    0xF81F83A3, 0x17FFFFFB, 0xD10004C6, 0x17FFFFF4, 0xF85F83A0,
                    0xAA1D03EF, 0xA8C179FD, 0xD65F03C0)


def test_a_slot_some_store_prints_for_prints_each_store_a_read_of_it_may_follow():
    """A slot is in the text from where a loop forgets it: its value is written back
    above the loop and its stores print from there (#582). A store the walk had passed
    by then stayed silent, and it may run after those lines do. The head of an outer
    loop stored 7 each trip, the inner loop wrote the slot back and printed its own
    store of 3, and the read past both loops was of a cell the text had last given 3:
    the CPU returns 7. And a trip that stored 5 and left read the 11 the trip before had
    counted to. Each read of memory is now followed back to the lines that fill its
    cell, and a silent store met on the way has the function walked again with every
    store to that cell printed (#572). Both are run against the CPU."""
    import struct as _struct
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import irfuzz
    progs = ((_HEAD_572, _HEAD_572_WORDS, "(FP - 16).field_0x0 = 7;", 7),
             (_LEAVE_572, _LEAVE_572_WORDS, "(FP - 8).field_0x0 = 5;", 5))
    for src, _words, store, want in progs:
        lines = _lift_485(src)
        assert lines.count(store) == 1, " ".join(lines)
        assert _run_582(lines) == want, " ".join(lines)
    # The slot's stores print once each: the line above the loop is not one more. The 2
    # from before it has no line, as no read is left that it reaches (#755).
    assert sum("(FP - 16).field_0x0 = " in ln for ln in _lift_485(_HEAD_572)) == 2
    if not _unicorn_available():
        return              # the text is held above; the CPU half needs the emulator
    for src, words, _store, want in progs:
        code = b"".join(_struct.pack("<I", w) for w in words)
        if _capstone_available():
            import capstone
            md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
            assert [i.mnemonic for i in md.disasm(code, 0)] == [
                ln.split()[0] for ln in src.split("\n") if ln and not ln.endswith(":")]
        unicorn, Uc, ARCH, MODE, a64 = irfuzz._unicorn()
        mu = Uc(ARCH, MODE)
        mu.mem_map(irfuzz.BASE, 0x1000)
        mu.mem_write(irfuzz.BASE, code)
        mu.mem_map(0x200000, 0x1000)
        mu.reg_write(a64.UC_ARM64_REG_X15, 0x200800)
        mu.emu_start(irfuzz.BASE, irfuzz.BASE + len(code) - 4)
        assert mu.reg_read(a64.UC_ARM64_REG_X0) == want


#: Two loops, one in the other, over a sum kept in a frame slot: x2 trips of the outer,
#: each adding 7 once and leaving the inner to a block tier 3 prints past the loop,
#: which goes back to the head by a goto. `{above}` runs before the outer loop.
_REFILL_589 = """
stp x29, x30, [x15, #-16]!
mov x29, x15
sub x15, x15, #16
stur x1, [x29, #-8]
{above}
HEAD:
cmp x4, x5
IN:
cbz x3, LEAVE
b BODY
LEAVE:
b OUT
BODY:
ldur x9, [x29, #-8]
add x9, x9, #7
stur x9, [x29, #-8]
sub x3, x3, #1
cbnz x4, NEXT
b BACK
NEXT:
b IN
BACK:
sub x2, x2, #1
cbnz x2, HEAD
OUT:
ldur x0, [x29, #-8]
mov x15, x29
ldp x29, x30, [x15], #16
ret
"""
_ABOVE_589 = """
FIND:
cbz x7, NONE
sub x7, x7, #1
sub x8, x8, #1
cbz x8, HEAD
b FIND
NONE:
str x2, [x6, #7]"""


def test_a_slot_a_loop_forgets_is_written_once_where_a_goto_comes_back_to_its_head():
    """The line that writes a forgotten slot's value above its loop (#582) stood below
    the label of the loop's head. A goto back to that label ran it again on each trip
    and put the first value back: the sum below read 12 for 26, and a decoder of the
    clean x86_64 build lost its character. It stands above the label, and where a goto
    reaches the head from above the loop too, each way in writes it (#589)."""
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import irfuzz_x64 as fz                                # its reader follows a goto
    for above, gotos, regs in (("", 0, {}), (_ABOVE_589, 1, {"x7": 3, "x8": 2}),
                               (_ABOVE_589, 1, {"x7": 1, "x8": 5})):
        lines = _lift_485(_REFILL_589.replace("{above}", above))
        body = "\n".join(lines)
        (label,) = [i for i, ln in enumerate(lines) if re.fullmatch(r"L_0x\w+:", ln)
                    and lines[i + 1].startswith("var ")]
        assert lines.count(f"goto {lines[label][:-1]};") == 1 + gotos, body
        assert lines.count("(FP - 8).field_0x0 = x1;") == 1 + gotos, body
        env = dict({f"x{i}": 0 for i in range(31)}, x1=5, x2=3, x3=4, x6=0x1001,
                   FP=0x800, **regs)
        st = fz.State(env, {}, {0x7F8: (64, "i"), 0x1008: (64, "i")})
        ret = st.value(fz.parse(fz.run_body(lines, st, {})))
        assert ret == 5 + 3 * 7, (ret, body)


def test_the_memory_oracle_catches_a_stale_field_expression():
    """An oracle that passes everything proves nothing, so the defect goes back in.

    `--mem` is the only instrument that reaches memory at all: the corpus oracles refuse
    any operand containing `[`, and the generated control-flow functions emit no load or
    store. Disabling `_pin_mem` restores exactly the state the fix left, and the harness
    has to fail."""
    if not _unicorn_available() or not _capstone_available():
        _skip("  SKIP test_the_memory_oracle_catches_a_stale_field_expression")
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import irfuzz
    from jadart import expr

    assert irfuzz.run_mem(count=40, trials=20, seed=7, verbose=False) == 0, (
        "the memory oracle disagreed with the CPU on the shipping lifter")

    pin = expr.Lifter._pin_mem
    try:
        expr.Lifter._pin_mem = lambda self, st, loc, *a, **k: []
        assert irfuzz.run_mem(count=40, trials=20, seed=7, verbose=False) != 0, (
            "the memory oracle passed with the staleness defect put back")
    finally:
        expr.Lifter._pin_mem = pin


def test_the_index_oracles_catch_an_index_in_the_machines_unit():
    """`irfuzz --index` and `pbfuzz --index` read `a[i]` as the bytes of element i and
    compare them with what the CPU read or wrote. With the index printed in the
    machine's unit again, a tagged register or a byte offset as it stands, both have
    to disagree, or they score nothing."""
    if not _unicorn_available() or not _capstone_available():
        _skip("  SKIP test_the_index_oracles_catch_an_index_in_the_machines_unit")
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import irfuzz
    import pbfuzz
    from jadart import expr

    assert irfuzz.verify_index_encodings() == []
    assert irfuzz.run_index(count=80, trials=12, seed=3, verbose=False) == 0
    got = pbfuzz.run(60, 6, 3, False, False, index=True)
    assert got["wrong"] == 0 and got["clean"] > 30, got

    real = expr.Lifter._elem_index
    try:
        expr.Lifter._elem_index = (
            lambda self, idx_v, s, width, off, tag, frac=False:
            real(self, idx_v, s, 0, off, None))
        assert irfuzz.run_index(count=80, trials=12, seed=3, verbose=False) != 0
        assert pbfuzz.run(60, 6, 3, False, False, index=True)["wrong"] > 0
    finally:
        expr.Lifter._elem_index = real


def test_the_frame_slot_oracle_catches_a_value_the_slot_no_longer_holds():
    """`irfuzz --slots` runs what tier 3 prints for values saved in the frame. A name set
    again on a way to the reload prints a value the CPU does not store, and the oracle
    has to say so (#755)."""
    if not _unicorn_available() or not _capstone_available():
        _skip("  SKIP test_the_frame_slot_oracle")
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import irfuzz_slots
    from jadart import expr

    assert irfuzz_slots.run(200, 6, 1) == 0
    bad = (663, 722, 892)
    assert not any(irfuzz_slots.run(1, 6, 1, first=i) for i in bad)
    real = expr.Lifter._set_between
    try:
        expr.Lifter._set_between = lambda self, name, d, addr, near: False
        assert all(irfuzz_slots.run(1, 6, 1, first=i) for i in bad)
    finally:
        expr.Lifter._set_between = real


def test_the_frame_slot_oracle_catches_a_register_read_above_the_goto_that_brings_it():
    """Loops that jump into each other's heads leave by a goto printed below the label it
    goes to. Without a name the goto sets, the label reads the register as the value the
    function came in with, and the oracle has to say so (#759)."""
    if not _unicorn_available() or not _capstone_available():
        _skip("  SKIP test_the_frame_slot_oracle (a label above its goto)")
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import irfuzz_slots
    from jadart import expr

    bad = ((1, 1208), (2, 127), (3, 561), (4, 2472))
    assert not any(irfuzz_slots.run(1, 6, seed, first=i) for seed, i in bad)
    real = expr.Lifter._join_unproved
    try:
        expr.Lifter._join_unproved = lambda self, addr, st: (
            real(self, addr, st) if len(self._preds.get(addr, ())) > 1 else None)
        assert all(irfuzz_slots.run(1, 6, seed, first=i) for seed, i in bad)
    finally:
        expr.Lifter._join_unproved = real


def test_the_control_flow_memory_oracle_catches_every_defect_it_found():
    """Teeth for `--cfgmem`, the only instrument that reads the printed program AS A
    PROGRAM: statements in order, on the path the CPU took.

    It found four defects. Only one of the four can still be put back and caught, and
    saying which is more useful than a row of green asserts:

    `_pin_mem` off restores the stale field read, and the oracle catches it at every seed
    below. That one is live teeth.

    The two join defects were fixed by NAMING the join result rather than by a rescue
    pass, so there is no switch to flip: with the register back in `_phi_name` the whole
    rendering changes, a phi register's exit expression becomes the bare register, and the
    oracle rightly declines to score what the lifter is declining to claim. A property of
    the rendering is held by a test of the rendering,
    test_a_phi_result_is_bound_to_a_fresh_name_not_to_the_register, and the corpus
    invariant beside it.

    `_parallel_copy` needed a new mode to be testable at all. Naming the join retired the
    phi-group hazard, leaving the loop write-back, and a loop-carried variable is seeded
    from x0-x7, the registers the generator writes and the harness deliberately leaves
    UNBOUND so a bare one reads as the lifter declining rather than as a claim about the
    entry state. Every carried value was therefore undecidable and never scored: with the
    fix off, 15,000 graphs across six seeds produced no mismatch at all. `--seed-outputs`
    loads those registers from memory first, which gives the chain a decidable start
    without changing what a bare register means, and the defect is caught again. It names
    its case, as the heap-meet gate does and for the reason given there: the shape is one
    graph in a thousand, and a seed is a draw (#230)."""
    if not _unicorn_available() or not _capstone_available():
        _skip("  SKIP test_the_control_flow_memory_oracle_catches_every_defect_it_found")
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import irfuzz
    from jadart import expr

    for count, seed in ((60, 1), (150, 2), (150, 9), (200, 46)):
        assert irfuzz.run_cfgmem(count, 25, seed, False) == 0, (
            f"clean lifter, and it disagreed at seed {seed}")

    pin, copy = expr.Lifter._pin_mem, expr.Lifter._parallel_copy
    try:
        expr.Lifter._pin_mem = lambda self, st, loc, *a, **k: []
        for count, seed in ((60, 1), (150, 2), (200, 46)):
            assert irfuzz.run_cfgmem(count, 25, seed, False) != 0, (
                f"the oracle passed at seed {seed} with the stale field read put back")
        expr.Lifter._pin_mem = pin
        # The case with `sub x1, x2, #0x36` after the loop reading x1 instead: a goto
        # out of the loop writes a name back only where its target reads the register,
        # and x1's is the copy the order of the write-back matters for (#504).
        case = [[0xd100d821 if w == 0xd100d841 else w
                 for w in irfuzz.cfgmem_program(7, 1048)]]
        rc, out = _cfgmem_case(irfuzz, case, seed=7)
        interp, scored = _cfgmem_scored(out)
        assert rc == 0 and interp == 1 and scored, (
            "the write-back gate's case is not interpreted and clean any more: "
            f"{rc}, {out}")
        expr.Lifter._parallel_copy = lambda self, st, pairs, pad: [
            pad + self._assign(expr.V(n, expr.P_ATOM), v) for n, v in pairs]
        assert _cfgmem_case(irfuzz, case, seed=7)[0] != 0, (
            "the oracle passed with the loop write-back lowered to a plain sequence")
    finally:
        expr.Lifter._pin_mem, expr.Lifter._parallel_copy = pin, copy


def test_the_scalar_fp_oracle_catches_a_precedence_slip():
    """The scalar-FP path had no oracle over it at all until now, and it has already
    diverged from the integer path once: when `_bin` learned to bracket its right operand,
    `fsub d0, d1, d2` with d2 holding `d3 - d4` kept printing `d1 - d3 - d4`. That was
    found by reading. This puts it back, and a second slip with it, and both have to fire.

    A Python float is an IEEE-754 binary64 and `+ - * /` and sqrt are correctly rounded in
    both, so the comparison is bit-exact with no approximation anywhere in it."""
    if not _unicorn_available() or not _capstone_available():
        _skip("  SKIP test_the_scalar_fp_oracle_catches_a_precedence_slip")
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import irfuzz
    from jadart import expr

    assert irfuzz.run_fp(CLEAN, 120, 20, 3, False) == 0, (
        "the printed scalar-double expressions disagreed with the CPU")
    good = expr._bin
    try:
        expr._bin = lambda a, op, b, prec: expr.V(
            f"{expr._wrap(a, prec)} {op} {expr._wrap(b, prec)}", prec)
        assert irfuzz.run_fp(CLEAN, 120, 20, 3, False) != 0, (
            "the FP oracle passed with the right operand unbracketed")
        expr._bin = lambda a, op, b, prec: (good(b, op, a, prec) if op in ("-", "/")
                                            else good(a, op, b, prec))
        assert irfuzz.run_fp(CLEAN, 120, 20, 3, False) != 0, (
            "the FP oracle passed with fsub and fdiv reading their operands backwards")
    finally:
        expr._bin = good


def test_irfuzz_memory_encodings_and_field_names_are_what_they_claim():
    """The field-name mapping is the half that would fail silently.

    The oracle seeds `x20.field_0x{8k}` from the word at SCRATCH+8k, which is only the
    same place while expr.py spells `[x20, #8k-1]` that way. If it ever spelled a
    different offset every trial would still run and compare against the wrong address,
    and the harness would report a clean pass."""
    if not _capstone_available():
        _skip("  SKIP test_irfuzz_memory_encodings_and_field_names_are_what_they_claim")
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import irfuzz
    bad = irfuzz.verify_mem_encodings()
    assert not bad, f"memory encodings or field names are not as claimed: {bad}"


def test_the_control_flow_oracle_catches_a_join_name_bound_on_one_path():
    # Teeth for the check above, on the harness rather than on the lifter. tools/irfuzz.py
    # --cfg now RUNS the printed body, which is what lets it decide a value with two
    # definitions, `_resolve_temps` folds a name assigned once and gives up on every
    # phi. Reading a declared-but-unassigned name has to count as a defect and not as a
    # refusal, or the oracle passes on exactly the mistake it was added for. The generator
    # produces the shape about once in 400 graphs, so it is pinned here directly.
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import irfuzz
    good = ["var t0;", "if (x8 == 0) {", "  t0 = x9 + 1;", "} else {", "  t0 = x9 - 1;",
            "}", "return t0;"]
    env = {f"x{i}": i * 7 + 1 for i in range(31)}
    env["xzr"] = 0
    _run, _wrote, ret = irfuzz._run_body(irfuzz._parse_body(good)[0], dict(env), 512)
    assert ret == env["x9"] - 1, ret
    bad = [ln for ln in good if ln != "  t0 = x9 - 1;"]
    try:
        irfuzz._run_body(irfuzz._parse_body(bad)[0], dict(env), 512)
    except irfuzz._Unsound:
        pass
    else:
        raise AssertionError("the oracle accepted a body that reads an unbound name")


def test_a_goto_join_gets_the_meet_for_the_heap_as_well_as_the_registers():
    """`_join_kill` gave a goto join the meet for registers and for stack slots. The heap
    had none, so a value spelled `x20.field_0x8` survived a join one of whose paths had
    just stored there, with that store a few lines up, right next to the goto.

    Held by the oracle rather than by a hand-built graph, because the shape needs an edge
    `structure` cannot nest, which is not something to fake convincingly. It is held on
    ONE NAMED case of the generator's own stream, and not on a count and a seed, because
    the shape is about one generated graph in seven thousand: with the corpus pinned,
    switching `_writes_heap` off disagreed at seed 1 and at seed 12 and nowhere else in
    twelve runs of 1,200 graphs. Case 135 of seed 1 is one of them, a DAG whose `b` over
    the next block is the goto, storing `x20.field_0x18` on one arm and reading it at the
    join. Clean, it scores 50 printed expressions and 100 field values over 25 trials.

    Asserting on a seed was asserting on the draw, and the draw used to move with the
    lifter: `run_cfgmem` took the programs and the trial seeds from one generator, so an
    ablation INSIDE the lifter changed which programs came after it and the gate read as
    blind (#230). The scored counts are checked here too, so a case that stops being
    interpreted fails loudly rather than passing as a clean run."""
    if not _unicorn_available() or not _capstone_available():
        _skip("  SKIP test_a_goto_join_gets_the_meet_for_the_heap_as_well_as_the_registers")
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import irfuzz
    from jadart import expr

    # The broad clean run with `--seed-outputs` over a non-nested corpus, which the named
    # case below replaces as the TEETH but not as coverage.
    assert irfuzz.run_cfgmem(150, 25, 1, False, seed_outs=True) == 0, (
        "clean lifter, and it disagreed")
    case = [irfuzz.cfgmem_program(1, 135)]
    rc, out = _cfgmem_case(irfuzz, case)
    assert rc == 0, "clean lifter, and it disagreed on the case this is about"
    interp, scored = _cfgmem_scored(out)
    assert interp == 1 and scored, (
        f"the case is no longer interpreted, so the gate has nothing to catch: {out}")
    real = expr.Lifter._writes_heap
    try:
        expr.Lifter._writes_heap = lambda self, nodes: False
        assert _cfgmem_case(irfuzz, case)[0] != 0, (
            "the oracle passed with the heap meet switched off")
    finally:
        expr.Lifter._writes_heap = real


def test_structured_output_claims_exactly_the_edges_the_cfg_has():
    if not _capstone_available():
        _skip("test_structured_output_claims_exactly_the_edges_the_cfg_has (no capstone)")
    # "Every block is placed once and none is dropped" is necessary and nowhere near
    # sufficient. A structuring pass can place every block exactly once and still claim an
    # edge that does not exist, which is the failure mode that matters: an `if` whose arms
    # both ran into an outer boundary rendered as two EMPTY arms, the renderer dropped it
    # as vacuous, and the branch to the other successor left the output with nothing
    # saying so. This reads the tree back as a program, asks where the rendering says
    # control goes after each block, and compares against the block's real successors.
    # Over the whole image, not a sample: 8,194 functions, and the answer has to be zero.
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import cfgcheck
    n, badfn, edges, dropped, twice, worst, exit_bad, exit_first, deep, t3 = cfgcheck.run(
        CLEAN)
    assert n > 8000, f"only {n} functions structured; the fixture is not the whole image"
    assert (edges, dropped, twice, exit_bad, deep) == (0, 0, 0, 0, 0), (
        f"{edges} edge violations, {dropped} dropped, {twice} duplicated: {worst}; "
        f"{exit_bad} exit violations: {exit_first}")
    # ...and tier 3's own graph, with every block no edge reaches placed (#266)
    assert t3["n"] > 8000 and (t3["edges"], t3["dropped"], t3["twice"]) == (0, 0, 0), t3


def _cfgmem_case(irfuzz, progs, seed: int = 1) -> tuple:
    """Run `--cfgmem` over NAMED programs, and give back its code and its report.

    The report is the half that says whether the case was scored at all. A gate asserting
    on the code alone reads a case gone undecidable as a clean pass (#230)."""
    import io, contextlib
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = irfuzz.run_cfgmem(len(progs), 25, seed, False, seed_outs=True, progs=progs)
    return rc, buf.getvalue().strip()


def _cfgmem_scored(out: str) -> tuple:
    """(graphs interpreted, printed expressions evaluated), from a `--cfgmem` report."""
    m = re.search(r"(\d+) interpreted, (\d+) printed expressions", out)
    return (int(m.group(1)), int(m.group(2))) if m else (0, 0)


def _cfgmem_drawn(irfuzz, expr, ablate: bool) -> tuple:
    """The GENERATED graph counts `--cfgmem` reports, with `_pin_mem` off or on."""
    import io, contextlib
    real = expr.Lifter._pin_mem
    if ablate:
        expr.Lifter._pin_mem = lambda self, st, loc, *a, **k: []
    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf):
            irfuzz.run_cfgmem(120, 25, 5, False, seed_outs=True)
    finally:
        expr.Lifter._pin_mem = real
    m = re.search(r"\((\d+) joins, (\d+) with a back edge, (\d+) needing a goto\)",
                  buf.getvalue())
    assert m, f"no report to read the corpus off:\n{buf.getvalue()}"
    return m.groups()


def test_the_memory_oracle_draws_the_same_corpus_whatever_the_lifter_does():
    """The generator must not be able to see the lifter it is generating for.

    `run_cfgmem` drew the programs AND the per-trial register seeds from one
    `random.Random`. How many trials a case runs is decided by the lifter, which breaks
    out of them on a mismatch and on an undecidable text, so an ablation inside the lifter
    changed which programs came after it: 407 joins and 26 gotos clean against 414 and 30
    with the heap meet switched off, over the same 400 graphs and the same seed.

    Nothing inside the lifter may change a count of what the GENERATOR drew, and these
    are such counts. Two trees cannot be compared while they can, and an ablation gate
    hanging on one case in four hundred reads as blind the moment anything moves: #228
    spent three generator rewrites and a sample raised to 2,400 cases on it before this
    was found. `run_cfg` has always given the trials a generator of their own, and says
    why in a comment; `run_cfgmem` is a copy of that loop which did not (#230).

    `_pin_mem` off is the ablation used because it disagrees early and often, so it moves
    the draw furthest."""
    if not _unicorn_available() or not _capstone_available():
        _skip("  SKIP test_the_memory_oracle_draws_the_same_corpus"
              "_whatever_the_lifter_does")
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import irfuzz
    from jadart import expr

    assert _cfgmem_drawn(irfuzz, expr, False) == _cfgmem_drawn(irfuzz, expr, True), (
        "the graphs generated depend on what the lifter did with the ones before them")


def test_lowering_matches_the_cpu_on_real_corpus_code():
    """Synthetic cases test the rules someone thought to write. This tests the ones the
    compiler actually emits, in the combinations it emits them."""
    if not _unicorn_available() or not _capstone_available():
        _skip("  SKIP test_lowering_matches_the_cpu_on_real_corpus_code")
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import irfuzz
    rc = irfuzz.run_corpus(CLEAN, want=60, trials=25, seed=3, verbose=False)
    assert rc == 0, "the lowering disagreed with the CPU on real code"


def test_irfuzz_encodings_decode_to_what_they_claim():
    """The oracle hardcodes instruction encodings so it needs only unicorn. Two of the
    fifteen were wrong when written, and this check is what caught them: without it the
    harness fuzzes a different instruction than the DAG models and reports a pass."""
    if not _capstone_available():
        _skip("  SKIP test_irfuzz_encodings_decode_to_what_they_claim (no capstone)")
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import irfuzz
    bad = irfuzz.verify_encodings()
    assert not bad, f"encodings do not decode as claimed: {bad}"
    assert len(irfuzz.CASES) >= 15


def test_cfgcheck_judges_exits_by_capstone_not_by_build_cfg():
    """cfgcheck compared the rendering against the CFG and so passed a wrong CFG rendered
    faithfully. Its exit check reads each word through capstone instead: 0 violations on
    the synthetic arm32 ranges with the exits, and every range flagged without them."""
    if not _capstone_available():
        _skip("  SKIP test_cfgcheck_judges_exits_by_capstone_not_by_build_cfg"
              " (no capstone)")
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    from cfgcheck import _A32_RANGES, synthetic
    good, broken = synthetic()
    assert good == 0 and broken == len(_A32_RANGES), (good, broken)


def test_the_sections_after_one_too_deep_print_their_rows_under_their_notes():
    """`structure` stops placing at the section too deep for it, and the sections after
    it are printed as they are too, each under its own note, so that no row is left out
    and none is printed twice; cfgcheck counts them as placed (#284)."""
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import cfgcheck
    from jadart.cfg import UNREACHED
    from jadart.expr import tier3_graph
    rows = (_MONO_ROWS[:6] + _nested_ifs(0x1018, 1000)
            + [("sub", "x15, x29, #0x20"), ("mov", "x0, x22"), ("ret", "")])
    ann = [(0x1000 + i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)]
    g = _at_default_limit(lambda: tier3_graph(ann, mono=0x1008))
    assert cfgcheck.tier3_left_out(g) == (set(), set(), set()), g.stmts[-1][0]
    body = _at_default_limit(lambda: _lift_rows(rows, 0x1000, mono=0x1008))
    at = [int(ln.split()[0], 16) for ln in body if ln.startswith("0x")]
    assert at == list(range(0x1008, 0x1000 + 4 * len(rows), 4)), (at[:3], at[-3:])
    end = 0x1000 + 4 * len(rows)
    assert body[-4:] == ["// " + UNREACHED, f"0x{end - 12:x}  sub x15, x29, #0x20",
                         f"0x{end - 8:x}  mov x0, x22", f"0x{end - 4:x}  ret"], body[-4:]


def test_cfgcheck_counts_the_blocks_tier3_leaves_out():
    """cfgcheck counted only the blocks the entry reaches, so tier 3 dropping a catch
    entry read as 0 dropped blocks (#266). It counts the blocks no edge reaches that
    tier 3's statements leave out, apart from the ones strip_boilerplate cut off, and it
    has to see the drop when the orphans are taken back out."""
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import cfgcheck
    from jadart.cfg import structure
    from jadart.expr import tier3_graph
    rows = [("ldr", "x16, [x26, #0x48]"), ("cmp", "x15, x16"), ("b.ls", "#0x24"),
            ("sbfiz", "x0, x1, #1, #0x1f"), ("cmp", "x1, x0, asr #1"), ("b.eq", "#0x20"),
            ("bl", "#0x400", _MINT_509), ("stur", "x1, [x0, #7]"), ("ret", ""),
            ("bl", "#0x500", _STACK_424), ("b", "#0xc"),
            ("sub", "x15, x29, #0x20"), ("ldur", "x0, [x1, #0xb]"), ("ret", "")]
    g = tier3_graph(_noted_509(rows))
    assert cfgcheck.tier3_left_out(g) == (set(), {0x18}, {0x24}), g.stmts
    main = g._replace(stmts=structure(g.blocks, g.entry))
    assert cfgcheck.tier3_left_out(main) == ({0x2c}, {0x18}, {0x24})


def test_cfgcheck_reads_where_a_break_to_a_label_goes():
    """cfgcheck --spelling reads the text with `break L;` and the text with `goto L;`
    and holds each jump to the same line. A label put on the wrong statement, a
    `continue` where the jump left the loop, and a jump whose label no statement
    around it carries are each reported."""
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import cfgcheck
    from jadart.expr import label_breaks
    old = ["if (a) {", "  while (true) {", "    if (b) {", "      goto L_0x40;", "    }",
           "    t0 += 1;", "  }", "  f();", "}", "L_0x40:", "return 2;"]
    new = label_breaks(old)
    assert any(ln == "      break L_0x40;" for ln in new), new
    assert cfgcheck.jumps_read(old) == cfgcheck.jumps_read(new)
    assert cfgcheck.jumps_read(new)[1] == [9], cfgcheck.jumps_read(new)
    # the label on the loop: the jump would go on with `f();`
    wrong = [ln[len("L_0x40: "):] if ln.startswith("L_0x40: ") else ln for ln in new]
    wrong[1] = "  L_0x40: while (true) {"
    assert cfgcheck.jumps_read(wrong)[0] == cfgcheck.jumps_read(old)[0]
    assert cfgcheck.jumps_read(wrong)[1] == [7]
    # a continue where the jump left
    again = [ln.replace("break L_0x40;", "continue L_0x40;") for ln in wrong]
    assert cfgcheck.jumps_read(again)[1] == [1]
    # a label the jump does not stand under
    out = ["L_0x40: if (a) {", "}", "break L_0x40;"]
    assert cfgcheck.jumps_read(out)[1] == [None]


def test_cfgcheck_spelling_is_clean_on_the_fixture_and_sees_a_planted_defect():
    """On every 100th function of the clean fixture no `break L;` goes anywhere but
    where its goto went. With label_breaks made to respell every goto in a statement
    its label follows, whatever else names the label, the same run reports it."""
    _needs_capstone()
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import cfgcheck
    from jadart import expr
    r = cfgcheck.spelling(CLEAN, 100)
    assert r["bad"] == 0 and r["breaks"] > 0, r
    assert r["breaks"] + r["continues"] + r["left"] == r["gotos"], r
    real = expr.label_breaks

    def planted(lines):
        out = real(lines)
        return [ln.replace("break L_0x", "continue L_0x") for ln in out]
    expr.label_breaks = planted
    try:
        r = cfgcheck.spelling(CLEAN, 100)
    finally:
        expr.label_breaks = real
    assert r["bad"] > 0 and r["first"] is not None, r


def test_census_reads_a_note_after_a_throw_as_no_statement():
    """pbfuzz's census counts a line under a `throw` as code no path reaches, and must
    stay 0. The note tier 3 now prints over a section no edge leads into is not code, and
    37 of them right after a `throw` on the clean fixture read as dead statements (#266).
    It is looked past, so a statement after one still counts."""
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import pbfuzz
    from jadart.cfg import UNREACHED
    note = "// " + UNREACHED
    assert pbfuzz._shape(["throw t0;", note, "L_0x8:", "return x0;"])["dead"] == 0
    assert pbfuzz._shape(["throw t0;", note, "return x0;"])["dead"] == 1


def _regcheck(run):
    """The faults tools/regcheck.py reports in what `run` lifts."""
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import regcheck
    got = regcheck.check(run)
    assert got.count["reads"] and not got.count["not settled"], got.count
    return [(f.name, f.kind, f.line) for f in got.faults]


#: A double loaded or left alone, then stored: the way that loads it and the way that
#: does not meet at the store.
_BARE_ROWS = [("cbz", "x5, #0x10"), ("ldur", "d0, [x0, #7]"), ("fadd", "d1, d0, d0"),
              ("b", "#0x14"), ("fmov", "d1, #2.0"), ("stur", "d1, [x1, #7]"),
              ("stur", "d0, [x1, #15]"), ("ret", "")]


def test_the_register_check_reports_a_register_no_line_says_was_written():
    """`tools/regcheck.py` asks of every bare register which rows can have set it. With
    the rules that name a value the walk lost taken out, the text states the register the
    function came in with, and the check has to say so, with the line it stands in."""
    from jadart import expr

    def lift(rows):
        return lambda: expr.lift_function(
            [(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)])
    # A call in the way: x3 past it is what the call left there.
    call = [("mov", "x0, x3"), ("bl", "#0x9000"), ("cbz", "x0, #0x10"),
            ("stur", "x3, [x1, #7]"), ("stur", "x3, [x20, #15]"), ("ret", "")]
    assert _regcheck(lift(_BARE_ROWS)) == _regcheck(lift(call)) == []
    real = expr.Lifter._leaf
    try:
        expr.Lifter._leaf = lambda self, reg, st: (
            expr.V("x3", expr.P_ATOM) if reg == "x3" else real(self, reg, st))
        got = _regcheck(lift(call))
    finally:
        expr.Lifter._leaf = real
    assert [g[:2] for g in got] == [("x3", "never")] * 2, got
    assert got[1][2] == "x20.field_0x10 = x3;", got


def test_the_register_check_finds_what_the_last_guard_of_the_walk_stops():
    """With `_own_no_more` out, a value a slow path's call destroyed prints as d1, and the
    check reports the store of it, and nothing with the guard in."""
    from jadart import expr
    from test_fields import _converted
    assert _regcheck(lambda: _converted(stub="Await")) == []
    assert _regcheck(_converted) == []
    real = expr.Lifter._own_no_more
    try:
        expr.Lifter._own_no_more = lambda *a, **k: None
        got = _regcheck(lambda: _converted(stub="Await"))
    finally:
        expr.Lifter._own_no_more = real
    assert [g[:2] for g in got] == [("d1", "some way")], got
    assert got[0][2].endswith(".field_0x8 = d1;"), got


def _fncheck():
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import fncheck
    return fncheck


def _fn_run(lines, segs, regs=None, sites=None, seed=7, widths=None, **more):
    """`lines` interpreted by tools/fncheck.py against a machine trace written by hand:
    what it scored, or the Bad or Undecided it raised."""
    f = _fncheck()
    start = {f"x{i}": 0 for i in range(31)}
    start.update(regs or {})
    facts = {"fp": f.STACK + 0x4000, "frame": {}, "reads": {}, "framed": True}
    said = more.pop("said", None)
    facts.update(more)
    text = f.Text(f.Program(lines, said), start, f.Image(seed), segs, facts, sites or {},
                  widths or {}, seed)
    try:
        return text.run()
    except (f.Bad, f.Undecided) as e:
        return e


def test_fncheck_reads_the_printed_text_as_dart_reads_it():
    """The reader of tools/fncheck.py, on traces written by hand, so it runs without
    unicorn. A reader that got a line wrong would report defects of its own, or miss
    the lifter's: `&` binds tighter than `!=` in Dart, a `//` in a string is no note,
    `-(a, b)` is a call of the operator's function, and a failed test goes to the next
    `else if`."""
    f = _fncheck()
    ret = lambda v: [([], ("ret", v, 0))]
    assert _fn_run(["  return x1 + 2;"], ret(7), {"x1": 5})["the value returned"] == 1
    assert isinstance(_fn_run(["  return x1 + 2;"], ret(8), {"x1": 5}), f.Bad)
    body = ["  if (x1 & 1 != 0) {", "    return 1;", "  } else if (x1 == 4) {",
            "    return 2;", "  } else {", "    return 3;", "  }"]
    for x1, want in ((3, 1), (4, 2), (6, 3)):
        assert not isinstance(_fn_run(body, ret(want), {"x1": x1}), Exception), x1
        assert isinstance(_fn_run(body, ret(want + 5), {"x1": x1}), f.Bad), x1
    loop = ["  var t0 = 0;", "  while (true) {", "    if (t0 == 3) break;",
            "    t0 += 1;   // \"a note\"", "  }", "  goto L_0x10;", "  return 9;",
            "  L_0x10:", "  return t0 << 1;"]
    assert not isinstance(_fn_run(loop, ret(6)), Exception)
    toks, _ = f.tokens('f("a // b", x1)')
    assert [t[1] for t in toks if t[0] == "str"] == ['"a // b"']
    assert f._comment('x = "a // b";   // x1 holds t0') == 'x = "a // b";   '
    call = f.Program(["  var t0 = -(x1, x2);"]).stmt(0)[3]
    assert call[0] == "call" and call[1] == "-" and len(call[3]) == 2
    assert f.Program(["  var t0 = -(x1 + x2);"]).stmt(0)[3][0] == "un"


def test_fncheck_follows_a_break_to_a_label_as_dart_does():
    """`break L;` goes on after the statement that carries `L`, through every loop
    between, and `continue L;` to the top of the loop that carries it. A break out of
    the wrong statement returns another value, and one whose label no statement around
    it carries is a claim Dart refuses."""
    f = _fncheck()
    ret = lambda v: [([], ("ret", v, 0))]
    text = ["  L_0x40: if (x1 == 1) {", "    while (true) {", "      if (x2 == 2) {",
            "        break L_0x40;", "      }", "      return 5;", "    }",
            "    return 6;", "  }", "  return 7;"]
    regs = {"x1": 1, "x2": 2}
    assert _fn_run(text, ret(7), regs)["the value returned"] == 1
    assert isinstance(_fn_run(text, ret(6), regs), f.Bad)
    on_loop = [text[0][len("  L_0x40: "):], "    L_0x40: while (true) {"] + text[2:]
    assert _fn_run(on_loop, ret(6), regs)["the value returned"] == 1
    assert isinstance(_fn_run(on_loop, ret(7), regs), f.Bad)
    again = ["  var t0 = 0;", "  L_0x10: while (true) {", "    t0 += 1;",
             "    if (t0 == 3) {", "      return t0;", "    }", "    while (true) {",
             "      continue L_0x10;", "    }", "  }"]
    assert _fn_run(again, ret(3))["the value returned"] == 1
    out = ["  L_0x40: if (x1 == 1) {", "  }", "  break L_0x40;", "  return 7;"]
    assert isinstance(_fn_run(out, ret(7), regs), f.Bad)


def test_fncheck_tells_a_wrong_line_from_one_it_cannot_score():
    """The three outcomes of tools/fncheck.py, each from a planted line, on traces
    written by hand. A store the machine does not make, a store the text leaves out,
    two arguments swapped and a call left out disagree. A value the text declines to
    state (`x4_unknown`) is not scored where it is stored and makes the run undecided
    where it decides the way, and so does a line kept as an instruction: none of the
    three may read as a defect of the lifter."""
    f = _fncheck()
    obj = f.OBJ[0]
    regs = {"x1": obj, "x2": 0x2a, "x3": 0x11}
    store = (obj + 7, 4, 0x2a, True)
    one = [([store], ("ret", f.NULLP, 0))]
    good = ["  x1.field_0x8 = x2;", "  return NULL;"]
    assert _fn_run(good, one, regs)["store bytes"] == 4
    assert isinstance(_fn_run(["  x1.field_0x8 = x3;", "  return NULL;"], one, regs),
                      f.Bad)
    assert isinstance(_fn_run(["  x1.field_0xc = x2;", "  return NULL;"], one, regs),
                      f.Bad)
    assert isinstance(_fn_run(["  return NULL;"], one, regs), f.Bad)
    assert isinstance(_fn_run(good, [([], ("ret", f.NULLP, 0))], regs), f.Bad)
    kept = _fn_run(["  x1.field_0x8 = x4_unknown;", "  return NULL;"], one, regs)
    assert kept["store bytes not stated"] == 4 and "store bytes" not in kept
    for lines in (["  if (x4_unknown == 0) {", "  }"], ["  csel x2, x16, x2, ls"]):
        got = _fn_run(lines + ["  return NULL;"], one, regs)
        assert isinstance(got, f.Undecided) and not isinstance(got, f.Bad), lines

    now = [regs.get(f"x{i}", 0) for i in range(31)]
    site = {0x100: [{"name": "f", "kind": "direct",
                     "args": [("r", "x1", False), ("r", "x2", False)]}]}
    res = f.call_result(7, 0)
    segs = [([], ("call", 0x100, now, bytes(256), 0, True, False)),
            ([], ("ret", res[0], res[1]))]
    assert _fn_run(["  return f(x1, x2);"], segs, regs, site)["calls"] == 1
    for line in ("  return f(x2, x1);", "  return g(x1, x2);", "  return x1;",
                 "  f(x1, x2);", "  return f(x1, x2) + 2;"):
        lines = [line] + (["  return NULL;"] if not line.startswith("  return") else [])
        assert isinstance(_fn_run(lines, segs, regs, site), f.Bad), line
    # A field read again after a call that may write it: the call rewrote the field,
    # and the text that kept the value from before is the correct one.
    at, before = next((a, f.Image(7).load(a, 4)) for a, v in f.Image(7).clobber(0)
                      if 0 < a - obj < 0x40 and v != f.Image(7).load(a, 4))
    field = f"x1.field_0x{at - obj + 1:x}"
    segs = [([], ("call", 0x100, now, bytes(256), 0, True, False)),
            ([], ("ret", f.HEAP | before, 0))]
    keeps = [f"  var t0 = {field};", "  f(x1, x2);", "  return t0;"]
    widths = {at - obj: {4}}
    assert _fn_run(keeps, segs, regs, site, widths=widths)["the value returned"] == 1
    late = ["  f(x1, x2);", f"  return {field};"]
    assert isinstance(_fn_run(late, segs, regs, site, widths=widths), f.Bad)


def test_fncheck_scores_a_double_pushed_as_an_argument_where_the_text_states_one():
    """Before Dart 3.4 every argument is pushed, and an unboxed double is pushed from a
    d register: `Rect.deflate` is `ldr d0, [fp, #16]; fneg d1, d0; str d1, [sp, #-8]!`
    and prints `inflate(t1, -t0)`. The tool negated the word as an integer and
    reported the right text as wrong. A frame word every row loads into a d register
    is a double, so the negation flips the sign bit and the argument is scored. Where
    the text's value is not known to be a double, an argument word a d register wrote
    is counted apart and not scored. A word an x register wrote is held as before."""
    import struct
    f = _fncheck()
    # What the caller left at fp + 16, and the same double with its sign flipped.
    four = f.Image(7).load(f.STACK + 0x4010, 8)
    minus = four ^ (1 << 63)
    words = struct.pack("<QQ", minus, 0x55) + bytes(240)
    site = {0x100: [{"name": "f", "kind": "direct",
                     "args": [("s", 8, False), ("s", 0, False)]}]}
    res = f.call_result(7, 0)
    pushed = {"fp_words": {0: frozenset({0})}}

    def segs(regs):
        now = [regs.get(f"x{i}", 0) for i in range(31)]
        return [([], ("call", 0x100, now, words, 0, True, False)),
                ([], ("ret", res[0], res[1]))]

    # The double comes off the frame: scored, and a wrong one is reported.
    slot = dict(pushed, fdoubles=frozenset({16}))
    text = ["  var t0 = FP.field_0x10;", "  return f(0x55, -t0);"]
    got = _fn_run(text, segs({}), {}, site, **slot)
    assert got["argument 1 of the call"] == 1, got
    assert "arguments that are doubles" not in got, got
    plain = ["  var t0 = FP.field_0x10;", "  return f(0x55, t0);"]
    assert isinstance(_fn_run(plain, segs({}), {}, site, **slot), f.Bad)
    # The same word from a register the text says nothing of: an integer negation
    # is reported where the push is not known, and counted apart where it is.
    regs = {"x1": four}
    word = ["  return f(0x55, -x1);"]
    assert isinstance(_fn_run(word, segs(regs), regs, site), f.Bad)
    got = _fn_run(word, segs(regs), regs, site, **pushed)
    assert got["arguments that are doubles"] == 1 and got["argument 0 of the call"] == 1
    # the other argument is a word, and a wrong one is still a wrong one
    wrong = _fn_run(["  return f(0x56, -x1);"], segs(regs), regs, site, **pushed)
    assert isinstance(wrong, f.Bad)


def test_fncheck_tells_a_single_stored_from_a_reference_to_a_boxed_double():
    """`x1.field_0x10 = 18.0` is `stur s0, [x1, #0xf]` of a single, or `stur w17,
    [x1, #0xf]` of a reference to the pool's box of 18.0, which tier 3 prints as the
    double it holds. The tool held the reference against the bits of the single and
    reported the right text as wrong. A store from a w register is counted apart."""
    f = _fncheck()
    regs = {"x1": f.OBJ[0]}
    at, text = f.OBJ[0] + 0xf, ["  x1.field_0x10 = 18.0;", "  return x1;"]
    end = ("ret", f.OBJ[0], 0)
    single = _fn_run(text, [([(at, 4, 0x41900000, "fp")], end)], regs)
    assert single["store bytes"] == 4, single
    assert isinstance(_fn_run(text, [([(at, 4, 0x41900001, "fp")], end)], regs), f.Bad)
    boxed = _fn_run(text, [([(at, 4, 0x00123451, True)], end)], regs)
    assert boxed["doubles stored by reference"] == 1, boxed


def test_fncheck_holds_a_literal_double_to_the_pool_s_box_of_it():
    """Tier 3 prints a slot of the pool that holds a Double as the double. Stored from
    a w register or handed on in an x register it is a reference to that box, so the
    machine's word must be a slot of the pool whose object is a Double of that value.
    A literal of another value, and one the pool has no box of, are reported."""
    f = _fncheck()
    regs = {"x1": f.OBJ[0]}
    at, end = f.OBJ[0] + 0xf, ("ret", f.OBJ[0], 0)
    box = f.Image(7).load(f.PP + 0x120, 8)             # what the slot holds here
    other = f.Image(7).load(f.PP + 0x128, 8)
    boxes = {"boxes": {f.D.of(18.0).bits: [0x120], f.D.of(2.5).bits: [0x128]}}
    segs = [([(at, 4, box & 0xffffffff, True)], end)]
    got = _fn_run(["  x1.field_0x10 = 18.0;", "  return x1;"], segs, regs, **boxes)
    assert got["doubles stored by reference"] == 1 and got["store bytes"] == 4, got
    for wrong in ("2.5", "19.0"):
        bad = _fn_run([f"  x1.field_0x10 = {wrong};", "  return x1;"], segs, regs,
                      **boxes)
        assert isinstance(bad, f.Bad) and "box" in str(bad), (wrong, bad)
    # Handed to a call in a register: the whole word.
    now = [0] * 31
    now[1] = box
    site = {0x100: [{"name": "g", "kind": "direct", "args": [("r", "x1", False)]}]}
    res = f.call_result(7, 0)
    call = [([], ("call", 0x100, now, bytes(256), 0, True, False)),
            ([], ("ret", res[0], res[1]))]
    assert _fn_run(["  return g(18.0);"], call, {}, site, **boxes)[
        "argument 0 of the call"] == 1
    assert isinstance(_fn_run(["  return g(2.5);"], call, {}, site, **boxes), f.Bad)
    assert other != box


def test_fncheck_reads_a_const_as_the_slot_of_the_pool_that_prints_it():
    """A const object, a const Closure, a Type and a TypeArguments print by what they
    hold only where one object of the pool has that text, so the text names a slot
    and the machine's word is held to it. They were all undecided. A const another
    slot prints is reported, and one no slot prints is still undecided."""
    f = _fncheck()
    said = {'const Type{"int"}': [0x200], 'const Type{"num"}': [0x208],
            'const Pad{field_0x8: "a}", field_0xc: const Type{"int"}}': [0x210],
            "const Two{}": [0x218, 0x220]}
    assert f.pool_spelled('  f(const Type{"int"}, x1);', said) == "  f(pool_0x200, x1);"
    assert f.pool_spelled(
        '  x = const Pad{field_0x8: "a}", field_0xc: const Type{"int"}};',
        said) == "  x = pool_0x210;"
    for kept in ("  x = const Two{};", '  x = const Type{"bool"};', "  x = isconst y;"):
        assert f.pool_spelled(kept, said) == kept, kept
    regs = {"x1": f.OBJ[0]}
    at, end = f.OBJ[0] + 0xf, ("ret", f.OBJ[0], 0)
    word = f.Image(7).load(f.PP + 0x200, 8) & 0xffffffff
    segs = [([(at, 4, word, True)], end)]

    def run(const):
        return _fn_run([f"  x1.field_0x10 = {const};", "  return x1;"], segs, regs,
                       said=said)
    assert run('const Type{"int"}')["store bytes"] == 4
    assert isinstance(run('const Type{"num"}'), f.Bad)
    assert isinstance(run('const Type{"bool"}'), f.Undecided)


#: Two functions of the fixture that tools/fncheck.py scores in every run, and lines
#: of their text with a defect put in: (the text as printed, the text with the defect).
#: 0x149e94 is `var t0 = sub_0x320e0(...); SubListIterable.(t0, x1, x2, NULL); return
#: t0;` and 0x361c8 a `List.add` with its store, its length and its grow call.
_FNCHECK_PLANTED = {
    0x149e94: [("(t0, x1, x2, NULL)", "(t0, x2, x1, NULL)"),
               ("return t0;", "return x1;"),
               ("x2, NULL)", "x2, true)")],
    0x361c8: [("t1.field_0x8 = x2;", ""),
              ("t2 + 1 << 1", "t2 + 2 << 1"),
              ("var t0 = x1.field_0x10;", "var t0 = x1.field_0xc;"),
              ("(t2 << 2) + 15", "(t2 << 2) + 19"),
              ("if (t2 == ", "if (t2 != ")],
}


def test_fncheck_runs_real_functions_and_reports_each_planted_defect():
    """tools/fncheck.py on two whole functions of the fixture: the text as printed
    agrees with the CPU in every run, and each of eight defects put in a line of it
    is reported. The defects are the kinds a wrong fold makes: two arguments swapped,
    a wrong value returned, a store left out, a wrong field, a wrong constant, a test
    the wrong way round."""
    if not _unicorn_available() or not _capstone_available():
        _skip("  SKIP test_fncheck_runs_real_functions_and_reports_each_planted_defect")
    f = _fncheck()
    binary = f.Binary(CLEAN)
    by_pc = {cr.pc_offset: cr for cr in binary.ranges()}
    for pc, planted in _FNCHECK_PLANTED.items():
        cr = by_pc[pc]
        ann, lines, sites, entry = binary.lift(cr)
        got = f.check(binary, cr, 6, 1, (ann, lines, sites, entry))
        assert [r[0] for r in got] == ["agreed"] * 6, (hex(pc), got)
        scored = sum(n for r in got for n in r[2].values())
        assert scored >= 12, (hex(pc), got)
        for old, new in planted:
            bad = [ln.replace(old, new) for ln in lines]
            assert bad != lines, (hex(pc), old, lines)
            got = f.check(binary, cr, 6, 1, (ann, bad, sites, entry))
            assert sum(r[0] == "disagreed" for r in got) >= 4, (hex(pc), old, got)


#: Functions of the fixture whose elements and doubles tools/fncheck.py scores, with a
#: defect put in a line: 0x23ca4 fills a list and copies it element by element, and
#: 0xd9be0 compares the double fields of two points.
_FNCHECK_ELEMENTS = {
    0x23ca4: [(r"(t\d+)\[(t\d+)\] = (t\d+);", r"\1[\2 + 1] = \3;"),
              (r"= (t\d+)\[(t\d+)\]\.toSigned", r"= \1[\2 << 1].toSigned"),
              (r"= (t\d+)\[(t\d+)\]\.toSigned", r"= \1[\2 + 1].toSigned")],
    0xd9be0: [(r"if \((t11.field_0x10) > (t5.field_0x10)\) \{", r"if (\1 < \2) {"),
              (r"if \((t5.field_0x10) > (t11.field_0x10)\) \{", r"if (\1 < \2) {")],
}


def test_fncheck_scores_an_element_by_its_index_and_a_test_of_doubles():
    """`a[i]` was a value tools/fncheck.py did not read and a store it gave up at, and
    a compare of doubles ended the run. An element is now the access of the machine's
    that index i reaches, so an index one off or in the machine's unit is a
    disagreement, and a test of two doubles is computed as the CPU computes it."""
    if not _unicorn_available() or not _capstone_available():
        _skip("  SKIP test_fncheck_scores_an_element_by_its_index_and_a_test_of_doubles")
    f = _fncheck()
    binary = f.Binary(CLEAN)
    by_pc = {cr.pc_offset: cr for cr in binary.ranges()}
    for pc, planted in _FNCHECK_ELEMENTS.items():
        cr = by_pc[pc]
        ann, lines, sites, entry = binary.lift(cr)
        got = f.check(binary, cr, 6, 1, (ann, lines, sites, entry))
        assert "disagreed" not in [r[0] for r in got], (hex(pc), got)
        agreed = [r for r in got if r[0] == "agreed"]
        assert len(agreed) >= 3, (hex(pc), got)
        kinds = {k for r in agreed for k in r[2]}
        assert kinds & {"element reads", "element stores", "tests of doubles"}, kinds
        for old, new in planted:
            bad = [re.sub(old, new, ln) for ln in lines]
            assert bad != lines, (hex(pc), old, lines)
            got = f.check(binary, cr, 6, 1, (ann, bad, sites, entry))
            assert sum(r[0] == "disagreed" for r in got) >= 1, (hex(pc), old, got)


def test_a_sample_of_the_fixture_agrees_with_the_cpu():
    """Every 40th function of the fixture, run on an emulated CPU from two starts, does
    what its text says. The second number keeps the tool honest: a change that makes a
    run undecided, and not wrong, is seen here too (284 to 335 of 410 agreed over six
    seeds)."""
    if not _unicorn_available() or not _capstone_available():
        _skip("  SKIP test_a_sample_of_the_fixture_agrees_with_the_cpu")
    import io
    out = io.StringIO()
    res = _fncheck().sweep(CLEAN, step=40, trials=2, out=out)
    assert not res["bad"], out.getvalue()
    assert res["runs"]["agreed"] >= 250, out.getvalue()


def test_fncheck_reports_a_field_read_moved_past_a_call():
    """A defect put back in the lifter, not in its text: with `_slot_crossings` empty a
    field read kept in a frame slot over a call is spelled as the field at the reload,
    so the text reads it after the call, which may have written it (#64). The fixture's
    function at 0xbe6b4 passes such a read to its second call. tools/fncheck.py agrees
    with the lift as it is and disagrees with the planted one: its calls rewrite the
    fields of the objects in play, which is what makes the two texts differ."""
    if not _unicorn_available() or not _capstone_available():
        _skip("  SKIP test_fncheck_reports_a_field_read_moved_past_a_call")
    from jadart import expr
    f = _fncheck()
    binary = f.Binary(CLEAN)
    cr = next(c for c in binary.ranges() if c.pc_offset == 0xbe6b4)
    good = binary.lift(cr)
    assert [r[0] for r in f.check(binary, cr, 8, 1, good)] == ["agreed"] * 8
    keep = expr.Lifter._slot_crossings
    expr.Lifter._slot_crossings = lambda self: frozenset()
    try:
        planted = binary.lift(cr)
    finally:
        expr.Lifter._slot_crossings = keep
    assert planted[1] != good[1], planted[1]
    got = f.check(binary, cr, 8, 1, planted)
    bad = [r for r in got if r[0] == "disagreed"]
    assert len(bad) >= 2 and all("argument 0" in r[1] for r in bad), got
    assert binary.lift(cr)[1] == good[1]


def test_a_trap_ends_its_block_and_nothing_runs_on_past_it():
    """A `brk` or `bkpt` ends its block with no successor.

    build_cfg ended a block only at a branch or a return, so the code after a trap was an
    edge from it, and tier 2 printed that code as what runs next: 939 `brk` on the clean
    fixture and 519 `bkpt` on arm32-2.19.6 sat inside a block (#57). cfgcheck reads a
    trap off its instruction word, not off capstone's mnemonic as build_cfg does, and it
    has to flag the graph built without the rule."""
    _needs_capstone()
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import cfgcheck
    from jadart.branches import exits, row_kinds
    from jadart.cfg import build_cfg
    from jadart.disasm import annotate, disassemble_range
    # mov #1; <trap> #0; mov #2; return
    for arch, words, trap in (
            ("arm64", [0xD2800020, 0xD4200000, 0xD2800040, 0xD65F03C0], "brk"),
            ("arm", [0xE3A00001, 0xE1200070, 0xE3A00002, 0xE12FFF1E], "bkpt"),
            ("arm", [0xE3A00001, 0xE7FFDEFE, 0xE3A00002, 0xE12FFF1E], "trap")):
        image = _word_image(words, arch, 0x1000)
        cr = image.all_ranges[0]
        dis = disassemble_range(image, cr)
        blocks = cfgcheck._tier2_cfg(image, dis, {}, None)
        assert [ins[1] for ins in blocks[0].insns] == ["mov", trap], (arch, blocks[0])
        assert blocks[0].succ == [] and not any(8 in b.succ for b in blocks.values())
        assert cfgcheck.exit_violations(image, cr, blocks) == [], arch
        ann = annotate(dis, {}, None, kinds=row_kinds(image, dis))
        old = build_cfg(ann, exits=exits(image, dis), traps=())[0]
        assert cfgcheck.exit_violations(image, cr, old) == [(4, "mid-block")], arch


def test_a_function_cut_short_says_where_it_goes_on():
    """The instruction cut stops a long function before its end (#70). A conditional at
    the cut whose target is earlier had its not-taken arm recorded nowhere, so `mov; cmp;
    b.gt #0x0` printed as `while (true) { }`, an infinite loop, at tiers 2 and 3. And a
    branch into the part left out printed as `goto sub_0x...`, the name of another
    function, where the address is inside this one: 2,679 such lines in the 46 cut
    ranges of the corpus. Both now go to the address, marked as past the cut, and
    cfgcheck checks the fallthrough past it is printed."""
    _needs_capstone()
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import cfgcheck
    from jadart.branches import exits, row_kinds
    from jadart.cfg import build_cfg, render, structure
    from jadart.disasm import Printer, annotate, cut_end, disassemble_range
    from jadart.expr import lift_function
    loop = [(0, "mov", "x0, #1", ""), (4, "cmp", "x0, #2", ""), (8, "b.gt", "#0x0", "")]
    for cut in (None, 0x40):
        blocks, entry = build_cfg(loop, cut_end=cut)
        body = [ln.strip() for ln in render(blocks, structure(blocks, entry), show=None)]
        lifted = [ln.strip() for ln in lift_function(loop, cut_end=cut)]
        past = "goto 0xc;  // TRUNCATED: past the instruction cut"
        if cut is None:                       # the rows alone: a function that ends there
            assert past not in body and lifted == ["while (true) {", "}"], lifted
        else:
            assert body[3:5] == ["if (x0 <= 2) {", past], body
            assert past in lifted, lifted
    # cmp #0; b.gt/bgt 0x14; three movs; return. Decoded only as far as the branch.
    for arch, words, cond in (
            ("arm64", [0xF100007F, 0x5400008C, 0xD2800020, 0xD2800040, 0xD2800060,
                       0xD65F03C0], "if (x3 > 0) {"),
            ("arm", [0xE3530000, 0xCA000002, 0xE3A00001, 0xE3A00002, 0xE3A00003,
                     0xE12FFF1E], "if (r3 > 0) {")):
        image = _word_image(words, arch, 0x1000)
        cr = image.all_ranges[0]
        dis = disassemble_range(image, cr, max_insns=2)
        end = cut_end(cr, dis, max_insns=2)
        assert end == 0x18 and cut_end(cr, disassemble_range(image, cr)) is None
        ann = annotate(dis, {}, None, kinds=row_kinds(image, dis))
        blocks, entry = build_cfg(ann, exits=exits(image, dis), cut_end=end)
        stmts = structure(blocks, entry)
        body = [ln.strip() for ln in render(blocks, stmts, show=Printer(image))]
        assert body[-4:] == [cond, "goto 0x1014;  // TRUNCATED: past the instruction cut",
                             "}", "goto 0x1008;  // TRUNCATED: past the instruction cut"]
        assert cfgcheck.check_function(blocks, stmts)[0] == [], arch
        assert cfgcheck.exit_violations(image, cr, blocks) == [], arch
        old, entry = build_cfg(ann, exits=exits(image, dis))
        # the old rendering ran nowhere past the cut, and called the branch into the part
        # left out a branch out of the function, which is #70's mistake (#107)
        assert cfgcheck.check_function(blocks, structure(old, entry))[0] == [
            (0, ["no cut rendered"], []),
            (0, ["exit 0x14"], ["cut 0x8", "cut 0x14"])], arch
        # A target past the end of the range is another function's, as it was.
        far = build_cfg(ann, exits=exits(image, dis), cut_end=0x10)[0]
        assert not far[0].past_cut and far[0].cut_next == 8, far
    # A trap does not run on past the cut, though tier 3 keeps the edge past one.
    trap = [(0, "bl", "#0x100", ""), (4, "brk", "#0", "")]
    assert build_cfg(trap, traps=(), cut_end=0x40)[0][0].cut_next == -1
    assert not any("TRUNCATED" in ln for ln in lift_function(trap, cut_end=0x40))


def test_a_conditional_at_the_cut_keeps_its_taken_edge():
    """A conditional branch that is the last instruction decoded, with its target past
    the cut, was recorded neither as a successor nor as an exit: tier 2 printed an `if`
    with both arms empty, which says the branch goes nowhere. One range of arm32-3.6.2
    ends this way at the MAX_INSNS cut (#58). The target is the block's exit now, and
    cfgcheck checks every branch target capstone reads against the graph."""
    _needs_capstone()
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import copy
    import cfgcheck
    from jadart.branches import exits, row_kinds
    from jadart.cfg import build_cfg, render, structure
    from jadart.disasm import Printer, annotate, disassemble_range
    # cmp #0; b.gt/bgt 0x14; three movs; return. Decoded only as far as the branch.
    for arch, words, cond in (
            ("arm64", [0xF100007F, 0x5400008C, 0xD2800020, 0xD2800040, 0xD2800060,
                       0xD65F03C0], "if (x3 > 0) {"),
            ("arm", [0xE3530000, 0xCA000002, 0xE3A00001, 0xE3A00002, 0xE3A00003,
                     0xE12FFF1E], "if (r3 > 0) {")):
        image = _word_image(words, arch, 0x1000)
        cr = image.all_ranges[0]
        dis = disassemble_range(image, cr, max_insns=2)
        assert [r[0] for r in dis] == [0, 4], (arch, dis)
        ann = annotate(dis, {}, None, kinds=row_kinds(image, dis))
        blocks, entry = build_cfg(ann, exits=exits(image, dis))
        assert blocks[0].succ == [] and blocks[0].exit_target == 0x14, (arch, blocks[0])
        stmts = structure(blocks, entry)
        body = [ln.strip() for ln in render(blocks, stmts, show=Printer(image))]
        assert body[-3:] == [cond, "goto sub_0x1014;", "}"], (arch, body)
        assert cfgcheck.check_function(blocks, stmts)[0] == [], arch
        assert cfgcheck.exit_violations(image, cr, blocks) == [], arch
        lost = copy.deepcopy(blocks)
        lost[0].exit_target = -1
        assert cfgcheck.exit_violations(image, cr, lost) == [(4, "exit not recorded")]
        # decoded whole, the target is in the code, and a graph without it is caught too
        dis = disassemble_range(image, cr)
        ann = annotate(dis, {}, None, kinds=row_kinds(image, dis))
        blocks, _ = build_cfg(ann, exits=exits(image, dis))
        assert 0x14 in blocks[0].succ, (arch, blocks[0])
        assert cfgcheck.exit_violations(image, cr, blocks) == [], arch
        blocks[0].succ.remove(0x14)
        assert cfgcheck.exit_violations(image, cr, blocks) == [(4, "taken edge missing")]


def test_a_branch_out_from_inside_a_loop_or_an_if_is_read_as_leaving():
    # Two readings of a branch out of the function (or past the instruction cut) from
    # inside a structured region (#86). cfgcheck skipped it, so an arm that leaves read
    # as falling through to whatever followed, and reported an edge the rendering never
    # claimed. Tier 3 left without writing the loop's names back, as a break does, so a
    # name read one trip behind its register.
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import copy
    import cfgcheck
    from jadart.cfg import build_cfg, structure
    from jadart.expr import lift_function

    # A block at the cut whose arms both leave, inside an `if` with code after it: main
    # read it as going on to block 4. Found by building random functions.
    rows = [(0, "b.gt", "#0x1c", ""), (4, "b", "#0x1000", ""),
            (8, "b.eq", "#0x1000", ""), (12, "mov", "x0, #4", ""),
            (16, "cmp", "x0, #1", ""), (20, "b", "#0x1000", ""),
            (24, "cbz", "x0, #0x1000", ""), (28, "b", "#0x18", ""),
            (32, "b.eq", "#0x18", ""), (36, "mov", "x2, #1", ""),
            (40, "b.gt", "#0x30", "")]
    blocks, entry = build_cfg(rows, traps=(), cut_end=60)
    stmts = structure(blocks, entry)
    assert cfgcheck.check_function(blocks, stmts)[0] == []
    # A loop whose back edge is at the cut runs on past it, which is past the last block
    # decoded and so no block; it has no exit of its own to say so.
    spin = [(0, "mov", "x0, #1", ""), (4, "cmp", "x0, #2", ""), (8, "b.gt", "#0x0", "")]
    b2, e2 = build_cfg(spin, traps=(), cut_end=0x40)
    assert b2[0].cut_next == 0xc and b2[0].exit_target < 0
    assert cfgcheck.check_function(b2, structure(b2, e2))[0] == []
    # and an exit the rendering drops is a violation now, where it read as the
    # fallthrough before
    exits = [b for b in blocks.values() if b.exit_target >= 0 and b.succ]
    assert exits

    def drop_exits(seq):
        out = []
        for s in seq:
            if s[0] == "if":
                s = ("if", s[1], [] if s[2] and s[2][0][0] == "exit" else
                     drop_exits(s[2]), drop_exits(s[3]))
            elif s[0] == "loop":
                s = ("loop", s[1], drop_exits(s[2]))
            out.append(s)
        return out

    bad = cfgcheck.check_function(blocks, drop_exits(copy.deepcopy(stmts)))[0]
    assert bad == [(24, [28], [28, "exit 0x1000"])], bad
    # and a branch out with nothing after it is held to saying so: rendered as a jump
    # back into the function it passed, with no successor to compare against
    out = build_cfg([(0, "mov", "x0, #1", ""), (4, "b", "#0x1000", "")], traps=())[0]
    assert cfgcheck.check_function(out, [("asm", 0), ("exit", 0x1000)])[0] == []
    for wrong in ([("asm", 0), ("goto", 0)], [("asm", 0)],
                  [("asm", 0), ("exit", 0x2000)], [("asm", 0), ("goto", 0x1000)]):
        assert cfgcheck.check_function(out, wrong)[0] == [(0, ["no exit rendered"], [])]

    # Tier 3: a counted loop that leaves the function, or runs past the cut, writes its
    # name back first, as its break does.
    loop = [(0, "mov", "x0, #0", ""), (4, "add", "x0, x0, #1", ""),
            (8, "cmp", "x0, #0xa", "")]
    for last, cut, leave in ((("b.eq", "#0x1000"), None, "goto sub_0x1000;"),
                             (("b.eq", "#0x20"), 0x40,
                              "goto 0x20;  // TRUNCATED: past the instruction cut")):
        body = [ln.strip() for ln in lift_function(
            loop + [(12, *last, ""), (16, "b", "#0x4", "")], cut_end=cut)]
        assert body[body.index(leave) - 1] == "t0 += 1;", body
    # From an inner loop, the inner loop's names, as a break from it writes back. Not the
    # outer loop's too: written after the inner ones they read names the inner loop has
    # just reassigned, which printed values the CPU contradicts (#86, review).
    nested = [(0, "mov", "x0, #0", ""), (4, "mov", "x1, #0", ""),
              (8, "add", "x1, x1, #1", ""), (12, "add", "x0, x0, #2", ""),
              (16, "cmp", "x1, #5", ""), (20, "b.eq", "#0x1000", ""),
              (24, "cmp", "x1, #3", ""), (28, "b.ne", "#0x8", ""),
              (32, "add", "x0, x0, #1", ""), (36, "b", "#0x4", "")]
    body = [ln.strip() for ln in lift_function(nested)]
    at = body.index("goto sub_0x1000;")
    brk = body.index("break;")
    # The `break` copies x1's name too where the code after it reads x1: here the
    # outer loop sets x1 again first, and only the goto out of the function, whose
    # reader is not printed, writes it (#504).
    assert body[at - 2:at] == ["t1 += 2;", "t2 += 1;"], body
    assert body[brk - 1] == "t1 += 2;", body
    assert body[at - 3] == "if ((t2 + 1) == 5) {", body

    # A conditional return or indirect jump on arm32 leaves too, and its arm claims None
    # where the block records a cexit: bxeq lr, popne {fp, pc}, ldrne pc, [sl, #0x1c].
    _needs_capstone()
    import struct
    from jadart.disasm import InstrImage, CodeRange, disassemble_range
    for words in cfgcheck._A32_RANGES[1:3] + cfgcheck._A32_RANGES[6:7]:
        image = InstrImage(text=b"".join(struct.pack("<I", w) for w in words), pcs=[0],
                           first_code=0, code_ranges={}, all_ranges=[], symbol_names={})
        image.arch = type("Arch", (), {"name": "arm", "compressed": False,
                                       "word_size": 4})()
        image.anchor_va = None
        cr = CodeRange(pc_offset=0, size=4 * len(words), owner_ref=-1)
        blocks = cfgcheck._tier2_cfg(image, disassemble_range(image, cr), {}, {}, True)
        assert any(b.cexit for b in blocks.values())
        stmts = structure(blocks, min(blocks))
        assert cfgcheck.check_function(blocks, stmts)[0] == [], words


@_gotos_kept
def test_a_goto_target_reads_what_the_jump_left():
    # A block only a goto reaches is lifted from the state its one predecessor left, and
    # that state was recorded BEFORE the printed program writes loop names back on the
    # way there (#106). The write-back changes what a name means, and the target went on
    # reading the old meaning: 2.19.6's parsePartialKeyword returned `t4 + 1` right after
    # `t4 += 1;`, one more than the CPU, and 3.4.4's parsePartialString passed `t0` where
    # the machine passes the t0 from before `t0 = x0;`. Each shape is one way in.
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import struct
    from jadart import expr

    lifted, walks = {}, []
    init = expr.Lifter.__init__
    try:
        def counted(self, *a, **k):
            walks.append(1)
            init(self, *a, **k)
        expr.Lifter.__init__ = counted
        for name, (rows, _args, before, want, old) in _GOTO_SHAPES.items():
            walks.clear()
            lines = expr.lift_function([(4 * i, mn, op, "")
                                        for i, (_w, mn, op) in enumerate(rows)],
                                       arity=lambda pc: 1)
            body = [ln.strip() for ln in lines]
            at = body.index(before[-1])
            assert body[at - len(before) + 1:at + 1] == before, (name, body)
            assert want in body and old not in body, (name, body)
            lifted[name] = (lines, len(walks))
    finally:
        expr.Lifter.__init__ = init
    # A second walk is what keeps a value written out for nothing out of the output;
    # one nothing past the jump can read is not written out to begin with. `pinned` took
    # a third: its two pins are read at the goto target, so the hoist wants them and
    # the hoist decides on the lines as they will ship (#204). Moving a declaration to
    # the top changes that one line, so the lines are rewritten and not walked again.
    # `joined` takes a second, the one that writes the name its join has (#414).
    assert [lifted[k][1] for k in ("renamed", "joined", "pinned")] == [1, 2, 2], lifted

    # And on a CPU: the value the printed program returns is the one the machine does.
    if not _unicorn_available() or not _capstone_available():
        _skip("  SKIP test_a_goto_target_reads_what_the_jump_left, CPU half")
    import irfuzz
    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
    from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, arm64_const as a64
    md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    for name, (rows, args, _b, _w, _o) in _GOTO_SHAPES.items():
        code = b"".join(struct.pack("<I", w) for w, _m, _o in rows)
        assert [(i.mnemonic, i.op_str) for i in md.disasm(code, 0)] == [
            (m, o) for _w, m, o in rows], name
        if args is None:
            continue
        base, end = 0x10000, 0x10000 + len(code)
        mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        mu.mem_map(base, 0x1000)
        mu.mem_map(0x20000, 0x1000)                   # a frame for the slot x29 names
        mu.mem_write(base, code)
        for reg, v in args.items():
            mu.reg_write(getattr(a64, f"UC_ARM64_REG_X{reg[1:]}"), v)
        mu.reg_write(a64.UC_ARM64_REG_X29, 0x20800)
        mu.reg_write(a64.UC_ARM64_REG_X30, end)
        mu.emu_start(base, end, count=1000)
        env = dict(args, xzr=0)
        ret = irfuzz._run_printed([ln.strip() for ln in lifted[name][0]], env)
        got = irfuzz._ev(irfuzz._mem_expr(ret), env)
        assert got == mu.reg_read(a64.UC_ARM64_REG_X0), (name, ret, got)


def test_the_nested_loop_oracle_catches_a_goto_target_read_stale():
    """Teeth for `irfuzz --cfgmem --nested`, which generates the shape #106 was found in.

    `_gen_function` builds one loop at most, so a goto out of two never came up and the
    oracle reported nothing on a lifter that had the defect. Without `_arrive` a goto's
    target is lifted from the state before the write-back again, and the nested graphs
    have to catch it; `--cfg` runs them too, and has to stay clean."""
    if not _unicorn_available() or not _capstone_available():
        _skip("  SKIP test_the_nested_loop_oracle_catches_a_goto_target_read_stale")
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import irfuzz
    from jadart import expr

    assert irfuzz.run_cfg(200, 25, 1, False, nested=True) == 0
    for seed in (1, 3):
        got = irfuzz.run_cfgmem(300, 50, seed, False, seed_outs=True, nested=True)
        assert got == 0, f"the nested graphs disagreed with the CPU at seed {seed}"
    arrive = expr.Lifter._arrive
    try:
        expr.Lifter._arrive = lambda self, addr, st, moved, pad="", spelled=None: []
        assert irfuzz.run_cfgmem(300, 50, 3, False, seed_outs=True, nested=True) != 0, (
            "the nested graphs passed with a goto's target read from before its copy")
    finally:
        expr.Lifter._arrive = arrive


def test_cfgcheck_holds_a_leaving_arm_to_its_kind_and_target():
    # cfgcheck read every arm that leaves as None, whichever way it left and to where, so
    # a branch into the part past the cut rendered as one out of the function (#70's
    # mistake), an exit pointed somewhere else, or an exit arm emptied with the
    # fallthrough nested in the other arm all passed (#107). Each correct rendering
    # below passes, and each wrong one is reported.
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import cfgcheck
    from jadart.cfg import EXIT_INDIRECT, EXIT_RETURN, build_cfg, structure

    def check(rows, stmts=None, cut=None):
        blocks, entry = build_cfg(rows, traps=(), cut_end=cut)
        return cfgcheck.check_function(blocks, stmts or structure(blocks, entry))[0]

    out = [(0, "mov", "x0, #1", ""), (4, "b", "#0x1000", "")]
    assert check(out) == [] and check(out, [("asm", 0), ("exit", 0x1000)]) == []
    assert check(out, [("asm", 0), ("cut", 0x1000)]) == [(0, ["no exit rendered"], [])]

    past = [(0, "mov", "x0, #1", ""), (4, "b", "#0x20", "")]
    assert check(past, cut=0x40) == []
    assert check(past, [("asm", 0), ("exit", 0x20)], cut=0x40) == [
        (0, ["no exit rendered"], [])]

    cond = [(0, "cmp", "x0, #1", ""), (4, "b.eq", "#0x1000", ""), (8, "ret", "", "")]
    good = [("asm", 0), ("if", "x0 == 1", [("exit", 0x1000)], []), ("asm", 8)]
    assert check(cond) == [] and check(cond, good) == []
    elsewhere = [("asm", 0), ("if", "x0 == 1", [("exit", 0x2000)], []), ("asm", 8)]
    assert check(cond, elsewhere) == [(0, [8, "exit 0x2000"], [8, "exit 0x1000"])]
    as_cut = [("asm", 0), ("if", "x0 == 1", [("cut", 0x1000)], []), ("asm", 8)]
    assert check(cond, as_cut) == [(0, [8, "cut 0x1000"], [8, "exit 0x1000"])]
    # the exit arm emptied and the fallthrough nested in the other one, at the end
    nested = [("asm", 0), ("if", "x0 == 1", [], [("asm", 8)])]
    assert check(cond, nested) == [(0, [8], [8, "exit 0x1000"])]

    # A conditional return is a return, and an indirect jump an indirect jump.
    _needs_capstone()
    import struct
    from jadart.disasm import InstrImage, CodeRange, disassemble_range
    words = cfgcheck._A32_RANGES[2]                      # popne {fp, pc}
    image = InstrImage(text=b"".join(struct.pack("<I", w) for w in words), pcs=[0],
                       first_code=0, code_ranges={}, all_ranges=[], symbol_names={})
    image.arch = type("Arch", (), {"name": "arm", "compressed": False,
                                   "word_size": 4})()
    image.anchor_va = None
    cr = CodeRange(pc_offset=0, size=4 * len(words), owner_ref=-1)
    blocks = cfgcheck._tier2_cfg(image, disassemble_range(image, cr), {}, {}, True)
    stmts = structure(blocks, min(blocks))
    assert cfgcheck.check_function(blocks, stmts)[0] == []

    def swap(seq):
        return [("if", s[1], [("exit", EXIT_INDIRECT, "x") if t[:2] == ("exit",
                                                                       EXIT_RETURN)
                              else t for t in s[2]], s[3]) if s[0] == "if" else s
                for s in seq]

    assert cfgcheck.check_function(blocks, swap(stmts))[0] == [
        (0, [8, "exit indirect"], [8, "exit return"])]


def test_cfgcheck_knows_which_arm_of_an_if_is_taken():
    # cfgcheck compared the set of places an `if`'s arms go with the block's, never which
    # arm is which, so an `if` whose arms were the other way round, each running exactly
    # when it should not, passed (#58's class, #110). Under the block's own condition the
    # then-arm is the branch taken; under its negation, the one not taken.
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import cfgcheck
    from jadart.cfg import build_cfg, negate_cond, structure

    def check(rows, stmts=None, cut=None):
        blocks, entry = build_cfg(rows, traps=(), cut_end=cut)
        return cfgcheck.check_function(blocks, stmts or structure(blocks, entry))[0]

    # two blocks: taken (0x10) and not taken (0x8)
    two = [(0, "cmp", "x0, #1", ""), (4, "b.eq", "#0x10", ""), (8, "mov", "x1, #1", ""),
           (12, "ret", "", ""), (16, "mov", "x1, #2", ""), (20, "ret", "", "")]
    blocks, entry = build_cfg(two, traps=())
    cond = blocks[0].cond
    good = structure(blocks, entry)
    assert check(two) == [] and good[1][1] == negate_cond(cond)
    for stmts in ([("asm", 0), ("if", cond, [("asm", 16)],
                                [("asm", 8)])],
                  [("asm", 0), ("if", negate_cond(cond), [("asm", 8)],
                                [("asm", 16)])]):
        assert check(two, stmts) == []
    swapped = [("asm", 0), ("if", negate_cond(cond), [("asm", 16)],
                            [("asm", 8)])]
    assert check(two, swapped) == [(0, ["arms the wrong way round"], [16])]
    # a condition that is neither the block's nor its negation says nothing of the arms
    other = [("asm", 0), ("if", "x9 == 7", [("asm", 16)], [("asm", 8)])]
    assert check(two, other) == [(0, ["arms the wrong way round"], [16])]

    # a branch out of the function: under its own condition the exit is the then-arm
    out = [(0, "cmp", "x0, #1", ""), (4, "b.eq", "#0x1000", ""), (8, "ret", "", "")]
    blocks, entry = build_cfg(out, traps=())
    cond = blocks[0].cond
    assert check(out) == []
    inverted = [("asm", 0), ("if", negate_cond(cond), [("exit", 0x1000)], []),
                ("asm", 8)]
    assert check(out, inverted) == [(0, ["arms the wrong way round"], ["exit 0x1000"])]

    # at the cut: under the negation, the then-arm runs on past it
    spin = [(0, "mov", "x0, #1", ""), (4, "cmp", "x0, #2", ""), (8, "b.gt", "#0x0", "")]
    blocks, entry = build_cfg(spin, traps=(), cut_end=0x40)
    cond = blocks[0].cond
    assert check(spin, cut=0x40) == []
    turned = [("loop", 0, [("asm", 0), ("if", cond, [("cut", 0xc)], [])])]
    assert check(spin, turned, cut=0x40) == [(0, ["arms the wrong way round"], [0])]
    # and with no cut, a loop whose not-taken arm runs off the end of the body has no way
    # out written down, which is said as that rather than as a swap
    assert check(spin) == [(0, ["runs off the end, and nothing says so"], [0])]


def test_the_width_conversions_are_evaluated_by_the_oracle():
    """The other half of #235. `tools/irfuzz.py` excluded every w operand by construction,
    so no gate in this repo could see the class at all, and its evaluator knew neither
    `toUnsigned` nor `toSigned`, so each expression carrying one DECLINED rather than
    being checked.

    Both halves matter in order. Dropping the exclusion alone leaves 3,500 of the clean
    fixture's expressions undecidable and reports no mismatches, which is what a hollow
    fix looks like. With the evaluator taught, its text pass checks 255,731 expressions
    where main checks 250,770, and disagrees with the CPU nowhere."""
    import ast
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import irfuzz

    def ev(text, **env):
        return irfuzz._ev(ast.parse(irfuzz._texpr(text), mode="eval"), env)
    assert ev("x1.toUnsigned(32)", x1=0xdeadbeef00000001) == 1
    assert ev("x1.toUnsigned(64)", x1=(1 << 64) - 1) == (1 << 64) - 1
    assert ev("x1.toSigned(32)", x1=0x80000000) == -(1 << 31)
    assert ev("x1.toSigned(32)", x1=0xffffffff7fffffff) == (1 << 31) - 1
    assert ev("(x1 << 1).toUnsigned(32)", x1=0x90000000) == 0x20000000
    # A width outside the range declines rather than guessing, as every other decline in
    # that evaluator does.
    for bad in ("x1.toUnsigned(0)", "x1.toSigned(65)", "x1.toDouble()"):
        with pytest.raises(irfuzz._Undecidable):
            ev(bad, x1=1)
    # ...and the operand filter admits the class, which is what puts it under a gate: the
    # text pass over the fixture's own code now draws runs that write a w register.
    if not _capstone_available() or not os.path.exists(CLEAN):
        _skip("  SKIP the operand-filter half (no capstone, or no clean fixture)")
    runs = irfuzz.expr_cases(CLEAN, want=200)
    assert runs, "no pure-arithmetic runs at all"
    w = sum(1 for run, _code in runs
            for _a, _mn, op in run if re.search(r"\bw\d+\b", op))
    assert w > 0, "the oracle still draws no 32-bit operand"


def test_pbfuzz_says_what_it_assembles():
    """Every encoder the printed-body oracle uses, decoded back by capstone.

    The same contract irfuzz's own `verify_encodings` has, and for the same reason: a
    harness that fuzzes a different instruction than the one it names reports a clean
    pass and proves nothing."""
    if not _capstone_available():
        _skip("  SKIP test_pbfuzz_says_what_it_assembles")
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import pbfuzz
    bad = pbfuzz.verify_encodings()
    assert not bad, "\n".join(f"wanted {w!r}, capstone read {g!r}" for w, g in bad)


def test_a_self_referential_write_is_right_under_printed_body_semantics():
    """The open half of #187, measured against a real CPU, and the answer is that there
    is nothing to fix.

    A register in the output starts at the value the function came in with and means
    whatever the printed body last assigned it. `expr._verbatim` states it ("a register
    the lifter holds as an expression was never assigned in the printed body"), the
    `_bump` invariant test states the consequence ("from that line on, the token `x3` in
    the output means what the statement put there"), and `tools/irfuzz.py` implements it.
    A self-referential write prints no assignment, so `add x4, x4, #1` leaves `x4` still
    meaning the argument and `x4 + 1` is exactly what the machine stored.

    So the pin #187 would have generalised here is not a missing guard, and the two
    spellings below are not right by luck. Only a PRINTED register write makes a spelling
    stale, which is `_pin`'s job: the last case puts that bug back and the oracle catches
    it, so a pass here is not the harness scoring nothing.
    """
    if not _unicorn_available() or not _capstone_available():
        _skip("  SKIP test_a_self_referential_write_is_right_under_printed_body_semantics")
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import pbfuzz
    from jadart import expr
    P = pbfuzz

    def ldur(t, n, i):
        return (f"ldur x{t}, [x{n}, #{i:#x}]", P.enc_ldur(t, n, i))

    def stur(t, n, i):
        return (f"stur x{t}, [x{n}, #{i:#x}]", P.enc_stur(t, n, i))

    def alu(mn, d, n, m):
        tmpl, enc = next(x for x in P.ALU if x[0].startswith(mn + " "))
        return (tmpl.format(d=f"x{d}", n=f"x{n}", m=f"x{m}"), enc(d, n, m))

    def addi(d, n, i):
        return (f"add x{d}, x{n}, #{i:#x}", P.IMM[0][1](d, n, i))

    def ldr_post(t, n, i):
        return (f"ldr x{t}, [x{n}], #{i:#x}", P.enc_ldr_post(t, n, i))

    ret = ("ret", P.RET_WORD)
    oracle = P.Oracle()
    # The value registers are preloaded, so each holds a field expression and a bare
    # register anywhere is unambiguously the lifter declining (a lost value "rests
    # on the bare register meaning nothing to the reader"). That is what makes a
    # self-referential spelling scoreable rather than skipped.
    pre = [ldur(d, P.SEED_BASE, 8 * k) for k, d in enumerate((3, 4, 5, 7))]
    cases = {
        # the simplest self-reference there is
        "add x4, x4, #1": pre + [addi(4, 4, 1), stur(4, P.OBS, 7), ret],
        # the spelling the #187 guard keeps, whose two references cancel
        "sub x4, x7, x4 after add x7, x4, #0xd6": pre + [
            addi(7, 4, 0xD6), alu("sub", 4, 7, 4), stur(4, P.OBS, 7), ret],
        # a self-referential write whose partner is a term that reads zero
        "sub x4, x4, x3 after add x4, x3, x4": pre + [
            alu("add", 4, 3, 4), alu("sub", 3, 5, 5), alu("sub", 4, 4, 3),
            stur(4, P.OBS, 7), ret],
    }
    for what, rows in cases.items():
        clean, wrong, _dec, _undec, lines = oracle.score(rows, trials=40, seed=7,
                                                         bind_values=False)
        assert wrong == 0 and clean >= 30, (
            f"{what} disagreed with the CPU in {wrong} of {clean + wrong} "
            "environments:\n  " + "\n  ".join(l.strip() for l in lines))

    # Put the bug back. A value spelled off x9 is stale once `_bump` PRINTS `x9 = x9 + 8`,
    # and that is the one case in this family that is a real defect. With both guards
    # disabled the oracle must call it wrong, or a pass above proves nothing.
    stale = [addi(3, 9, 0xAD), ldr_post(4, 9, 8), stur(3, P.OBS, 7), ret]
    clean, wrong, _d, _u, lines = oracle.score(stale, trials=40, seed=7,
                                               bind_values=True)
    assert wrong == 0 and clean >= 30, "\n  ".join(l.strip() for l in lines)
    real_pin, real_name = expr.Lifter._pin, expr.Lifter._name_stale_reg
    expr.Lifter._pin = lambda self, st, name, live=None: []
    expr.Lifter._name_stale_reg = lambda self, st, name, live, guard_feed=False: []
    try:
        clean, wrong, _d, _u, lines = oracle.score(stale, trials=40, seed=7,
                                                   bind_values=True)
    finally:
        expr.Lifter._pin, expr.Lifter._name_stale_reg = real_pin, real_name
    assert wrong >= 30 and clean == 0, (
        "with both pins disabled the oracle still agreed with the CPU, so it is not "
        "measuring the staleness it claims to:\n  "
        + "\n  ".join(l.strip() for l in lines))


def test_a_declined_frame_read_is_not_scored_as_a_disagreement():
    """A frame reload the lifter DECLINES to spell is not a defect, and the sweep used to
    report it as one (#238).

    `tools/pbfuzz.py --cases 3000` reported nine disagreements and every one of them was
    this shape. A spill to a frame slot is tracked in the slot map and printed as
    nothing, so the CPU's slot holds the register it spilled while the printed body's
    still holds the bytes the run started with, and the read #198 prints where the reload
    declines, `var t1 = (FP - 24).field_0x0;`, is the one line that reads one of each.
    The text is right; the harness was comparing two different images and calling the gap
    a wrong answer, which is the one thing an oracle may not do.

    Three scorings of one shape, because the two halves of the fix answer different
    questions. With both, the spill is replayed into the image both sides start from, so
    the declined read is still SCORED and agrees: the path #198 added gets a gate and not
    an exemption. With the replay off and the write log on, the read is a DECLINE and not
    a disagreement, which is the floor under every spill of a value the machine computes.
    With neither, the false positive is back, which is what says this test measures it.
    """
    if not _unicorn_available() or not _capstone_available():
        _skip("  SKIP test_a_declined_frame_read_is_not_scored_as_a_disagreement")
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import pbfuzz

    adcs = next(x for x in pbfuzz.RAW if x[0].startswith("adcs"))
    # The smallest run that shows it, shrunk from the first case the sweep reported: the
    # slot holds x3, a PRINTED write to x3 supersedes that record, and the reload of the
    # slot can then spell nothing and says the read instead.
    rows = [("stur x3, [x29, #-0x18]", pbfuzz.enc_stur(3, pbfuzz.FPR, -24)),
            ("ldr x3, [x11], #0x8", pbfuzz.enc_ldr_post(3, 11, 8)),
            ("adcs x3, x3, x4", adcs[1](3, 3, 4)),
            ("ldur x5, [x29, #-0x18]", pbfuzz.enc_ldur(5, pbfuzz.FPR, -24)),
            ("stur x5, [x20, #0x17]", pbfuzz.enc_stur(5, pbfuzz.OBS, 23)),
            ("ret", pbfuzz.RET_WORD)]
    oracle = pbfuzz.Oracle()
    out = oracle.score(rows, trials=12, seed=7, bind_values=True)
    body = "\n  ".join(l.strip() for l in out[-1])
    assert "var t1 = (FP - 24).field_0x0;" in body, body   # the shape, still the shape
    assert out[1] == 0, (
        f"the scorer called a declined frame read a disagreement in {out[1]} of 12 "
        f"environments (#238):\n  {body}")
    assert out[0] == 12, (
        f"the declined read was not scored at all ({out[:-1]}), so the path #198 added "
        f"is exempt rather than gated:\n  {body}")

    class _Deaf(list):
        """A write log that records nothing, which is the state before #238."""

        def append(self, item):
            pass

    real = pbfuzz.entry_spills
    pbfuzz.entry_spills = lambda ann, defuse: {}
    try:
        half = oracle.score(rows, trials=12, seed=7, bind_values=True)
        oracle.wrote = _Deaf()
        none = oracle.score(rows, trials=12, seed=7, bind_values=True)
    finally:
        pbfuzz.entry_spills = real
        oracle.wrote = []
    assert (half[0], half[1], half[2]) == (0, 0, 12), (
        f"without the replay the frame read scored {half[:-1]}, where it has to be a "
        f"decline in all 12: a spill of a computed value cannot be replayed and must "
        f"fall back on this")
    assert none[1] == 12, (
        f"with neither half the scorer called the shape wrong in only {none[1]} of 12 "
        f"environments, so this test is not measuring the false positive it claims to")

    # And the sweep the issue reports, at the size the suite can afford. Two of these
    # four hundred cases were disagreements before, and the number nothing gated is how
    # a real defect of this class would have arrived: "three instead of two".
    tot = pbfuzz.run(400, 12, 1, False, False)
    assert tot["wrong"] == 0, f"{tot['wrong']} of {tot['scored']} scored runs disagreed"
    assert tot["scored"] >= 320 and tot["disagreed"] == 0, tot
    # Not a sweep that scores nothing: every class is reported, and the declines are the
    # runs where the printed body refused rather than runs this harness could not read.
    assert tot["clean"] == tot["scored"] and tot["declined"] > 0, tot


def test_a_name_is_not_read_after_its_declaration_closed():
    """The lifter printed `var t1 = x7;` inside a `while` and read `t1` at a goto target
    after the loop closed: a reference to something no longer declared, which a Dart
    parser rejects and an agent resolves to nothing. 1,488 such reads in 517 of 8,194
    ranges on the clean build, now 171 in 122 (#198).

    Counted by `expr._out_of_scope` and nowhere else. Four separate scripts of mine
    drifted from its rules and each reported a number I had to withdraw, so the only
    supported way to measure this is the function the lifter itself uses, through the
    `hits` list it fills on the same walk. Counting occurrences of the returned SET
    afterwards is a different and wrong number, because a name can be in scope on one
    line and out on another."""
    if not _capstone_available():
        _skip("  SKIP test_a_name_is_not_read_after_its_declaration_closed")
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import pbfuzz
    from jadart import expr

    # the shape, as the lifter prints it: a declaration that has closed, and one that has not
    closed = ["  while (true) {", "    var t1 = x7;", "  }", "  x2.field_0x8 = t1;"]
    hits = []
    assert expr._out_of_scope(closed, hits) == {"t1"} and len(hits) == 1, hits
    hoisted = ["  var t1;", "  while (true) {", "    t1 = x7;", "  }",
               "  x2.field_0x8 = t1;"]
    assert expr._out_of_scope(hoisted) == set()
    # a use in the note a raw line carries is not a read: `_inline_single_use` refuses to
    # fold into one for the same reason, and hoisting on a comment moved a name for nobody
    noted = ["  while (true) {", "    var t1 = x7;", "  }",
             "  fmov x3, d0   // d0 holds t1"]
    assert expr._out_of_scope(noted) == set()
    # an inner declaration shadowing an outer one leaves the outer in scope
    shadowed = ["  var t1 = 1;", "  if (c) {", "    var t1 = 2;", "  }",
                "  x2.field_0x8 = t1;"]
    assert expr._out_of_scope(shadowed) == set()

    got = pbfuzz.census(CLEAN)
    assert got["lifted"] > 8000, f"only {got['lifted']} ranges lifted"
    # Zero since #234, where the last five went: `State.set` mints a name for a value too
    # long to inline, it was the one minting site outside `_mint`, and a name the hoist
    # does not know about cannot be moved to the top of the body. Now that it is known,
    # nothing is left reading a declaration that has closed.
    assert got["oos"] == 0, (
        f"{got['oos']} reads of a name whose declaration has closed, in "
        f"{got['oos_fns']} ranges, where there were none; see #204, #205 and #234")
    # And NO name read that the body never binds at all, which is not valid Dart and
    # leaves a reader nothing to go on. Four of them shipped, six reads, all in
    # `parsePartialNumber` on both fixtures (#205). A bound, not a budget: this one is
    # exactly zero.
    assert got["undecl"] == 0, (
        f"{got['undecl']} names read that no line of the body binds; see #205")


def test_no_frame_slot_record_outlives_the_path_that_made_it():
    """The gate for #196's class, and the one check for it that needs no emulator.

    A reload that spells a register the slot did not hold, and a record spelled on a path
    that superseded it, are both properties of the printed body and the instruction list.
    So this runs wherever capstone does, which is every pull request. It exists because
    #197 shipped 2,023 stale spellings past four green CI jobs, a clean suite and five
    CPU-verified shapes: nothing automated looked at this class, in either direction
    (`irfuzz` generates no x29-relative frame slot, and `tools/pbfuzz.py`'s fuzzing half
    scores any store resting on a written register as a decline).

    Two assertions, and they are different in kind. STALE must be zero: a record spelled
    after its own path superseded it is `#199` and there is no acceptable number of them.
    WRONG READS is the residual #198 tracks, recorded here so it can only go down; lower
    the number when it does, and find the cause before raising it.

    The census forks its bookkeeping where the lifter forks `State` and scores only the
    last walk of each range, because `lift_function` walks up to three times. Five earlier
    measurements of this class were wrong for want of one of those, so the second half of
    this test puts the bug back and checks the census still sees it."""
    if not _capstone_available():
        _skip("  SKIP test_no_frame_slot_record_outlives_the_path_that_made_it")
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import pbfuzz
    from jadart import expr

    got = pbfuzz.census(CLEAN)
    assert got["ranges"] > 8000, f"only {got['ranges']} ranges, so this proved little"
    assert got["spelled"] > 1000, f"only {got['spelled']} records spelled"
    assert got["stale"] == 0, (
        f"{got['stale']} frame-slot records were spelled after their own path had "
        f"superseded them; see #199 and State.dropped's invariant")
    # Two numbers, because they can move in opposite directions. ACTIONABLE is where the
    # slot held a spelling that was still available; it is what #198's frame-model work
    # takes down. TOTAL adds the reads whose slot held a NAME out of its declaration's
    # scope, which cannot be spelled at all and so are a forced decline. Naming a spill
    # earlier moves reads from the first into the second without the reader gaining
    # anything, so a change that improves one must not quietly worsen the other.
    # Both numbers moved at #234, and down: a call that cannot return no longer hands its
    # block's state to the join under it, so a reload on the far side finds the spelling
    # the arm that DOES arrive left. 2,579 to 2,089, and the share with it, 30.3% to
    # 23.3%, over 451 more records spelled. 1,061 to 149 at #755, where a label and a loop
    # began to keep the record of a slot nothing on the way stores to.
    assert got["wrong"] <= 149, (
        f"{got['wrong']} reloads spell a register where the slot held a spelling that was "
        f"available, up from 149; see #198. {got['diff_reg']} held another register, "
        f"{got['expr']} an expression")
    assert got["wrong"] / max(1, got["spelled"]) <= 0.014, (
        f"{got['wrong']} of {got['spelled']} spelled records read back wrong, a higher "
        f"share than the 1.3% #755 left; a count that rises with the records spelled is "
        f"the same residual, a rising share is a new one")
    # 2,856 to 2,886 when the census began to follow `_reenter`'s reset, which is not the
    # same count: main read 2,853 judged against the path printed above a reset, and
    # 2,886 against the way in the state came by. Then 2,896 at #266, the code tier 3 now
    # places adding 10 wrong reads, all of them in it. Then 2,899 at #278, `wrong` at
    # 2,082 still and `name` 814 to 817: a monomorphic section lifted as a body keeps its
    # frame, so three loop latches, one in each of the `dyn:call` closures at 0x1be718,
    # 0x1bea7c and 0x1bedac, see a slot that held a name out of scope where they saw none.
    # Each prints as a declined read, as the same rows lifted from +8 do.
    # 174 since #755.
    assert got["wrong"] + got["name"] <= 174, (
        f"{got['wrong'] + got['name']} reloads in total name a different value than the "
        f"slot held, up from 174, of which {got['name']} are names out of scope")
    # And the reader-visible half of #198, which the two numbers above cannot see: they
    # score what `_reload` DECIDES, and the fix for a decline is at the call site, which
    # names the read rather than keeping the load's own register. A register the printed
    # body never assigns reads as the value the function came in with, so every line this
    # removes is a line that stopped claiming one. Counted with `tools/quality.py`'s own
    # regex, not a copy of it.
    assert got["regline"] <= 26393, (
        f"{got['regline']} lines carry a bare machine register, up from 26393; a reload "
        f"that declines must name the read and not keep the register (#198)")
    # And no block is left holding nothing. A pass that drops a declaration nothing reads
    # can take the only line an `if` arm has: `_drop_unread_slots`, `_drop_dead_phis` and
    # `_drop_unread` each guard against it, and 112 empty blocks in 47 ranges shipped
    # while the third one did not. There is no acceptable number of these.
    assert got["empty"] == 0, (
        f"{got['empty']} rendered blocks hold nothing, `if (c) {{` with `}}` under it; a "
        f"pass dropped the only line an arm had (#198)")
    # And the rest of the rendered text's own invariants (#210). These exist because a
    # per-symptom COUNT cannot see a shape: #206 verified its counts over two review
    # rounds and still nearly shipped 112 empty blocks. Four are exact, because there is
    # no acceptable number of them.
    # `dead` is #234's: a statement under a `throw` is code no path reaches, and with the
    # runtime stubs named and the throw's fall-through edge still in the graph there were
    # 1,224 of them on this fixture, phi write-backs for the path that never arrives and
    # `goto`s out of a throw.
    for k, why in (("unbalanced", "functions whose braces do not balance"),
                   ("twice", "names the body declares twice"),
                   ("above", "names read on a line above their declaration"),
                   ("dead", "statements printed under a `throw`, which no path reaches")):
        assert got[k] == 0, f"{got[k]} {why} (#210, #234)"
    # A bound, not a zero: `_drop_unread`'s guard trades an empty block for a block whose
    # only line is a declaration nothing reads, which is the honest side of that trade and
    # the same one `_drop_unread_slots` already makes.
    # 1,398 to 1,489 at #234, one shape, and a named stub is what
    # uncovers it: a type-test stub is dropped, so the class-id load in front of it
    # (`var t11 = 60; if (x & 1 != 0) { t11 = (x.tags >> 12) & 0xfffff; }`) is left with
    # nothing reading it, and the arm of that `if` is a block holding one dead assignment.
    # Dropping a computation whose only reader was a suppressed stub is the fix, and it is
    # `_drop_unread`'s business rather than the naming's.
    # 1,489 to 1,527 at #266, all in the code tier 3 now places: over `lift`'s own output
    # 1,144 to 1,179, every one of the 35 in a section past the body. 1,528 at #278: the
    # section at 0x1be718, lifted as a body, writes the phi of x4 under its null test,
    # which nothing reads, as the same rows lifted from +8 do.
    assert got["sole"] <= 1528, (
        f"{got['sole']} blocks hold nothing but a declaration nothing reads, up from "
        f"1528; see the guard in `_drop_unread` (#210)")

    # Put the bug back, twice, on a subset for speed. #197 was both of these at once. The
    # one slot of the fixture that shows the first is `copyWith`'s at 0x17b1c4, which the
    # join names since #572, a fill that says what the slot holds: here it is not named.
    real_note, real_copy, real_merge = (expr.State.note_slot, expr.State.copy,
                                        expr._merge)
    real_phi = expr.Lifter._phi_slots

    def no_supersede(self, key, v):
        kept = self.dropped.get(key)
        out = real_note(self, key, v)
        if kept is not None:
            self.dropped[key] = kept          # a fill no longer kills the record
        return out

    def shared(self):
        s = real_copy(self)
        s.dropped = self.dropped              # the arms share one map
        return s

    def no_intersect(dst, a, b):
        kept = dict(a.dropped)
        real_merge(dst, a, b)
        dst.dropped = kept                    # the join no longer intersects

    for what, patch in (("a fill no longer supersedes", ("note_slot", no_supersede)),
                        ("records leak across paths", ("copy", shared))):
        name, fn = patch
        setattr(expr.State, name, fn)
        if name == "copy":
            expr._merge = no_intersect
        else:
            expr.Lifter._phi_slots = lambda self, *a: {}
        try:
            bad = pbfuzz.census(CLEAN, limit=3000)
        finally:
            expr.State.note_slot, expr.State.copy = real_note, real_copy
            expr._merge, expr.Lifter._phi_slots = real_merge, real_phi
        assert bad["stale"] > 0, (
            f"with {what} the census still reported 0 stale records, so it is not "
            f"measuring what it claims")


def test_the_census_judges_a_reload_past_a_reset_by_the_way_in_it_came():
    """The census keeps, per walk state, what each frame slot was filled with, and judges
    a reload the lifter declines against it. `_reenter` hands a block a slot map of its
    own, the one predecessor's exit state or none at all, and the history stayed with the
    path printed above: past a trap, an honest decline read as a wrong read of the
    register that path had stored. The history follows the reset now: 17 wrong reads
    went on the clean fixture and 3 were judged against the predecessor they came by."""
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import pbfuzz
    from jadart import expr
    rows = [("stur", "x2, [x29, #-8]"), ("brk", "#0"), ("ldur", "x3, [x29, #-8]"),
            ("stur", "x3, [x4, #7]"), ("ret", "")]
    restore, _tot, walk, _hist, _alive = pbfuzz._census_hooks(expr)
    try:
        expr.lift_function([(i * 4, mn, op, "") for i, (mn, op) in enumerate(rows)])
    finally:
        restore()
    got = walk["cur"]
    assert (got["diff_reg"], got["never"]) == (0, 1), got


def test_the_generated_corpus_can_draw_a_flag_setting_alu_op():
    # The gate for the value above, and the reason it had to be built: a flag-setting op
    # sits next to the branch that reads it, and a branch ends a straight-line run, so
    # `expr_cases` draws 5 runs containing one out of 6,623 over the whole clean fixture
    # and the default sweep reaches none of them. Nothing in this repo could see the
    # class, which is what #235 says is the real defect.
    #
    # Its own pool, drawn under `--flags`, because every named case in this suite is a
    # (seed, index) coordinate into a generator stream and widening the shared pool moves
    # all of them (#230).
    #
    # The encoding half needs capstone to decode what it claims, so it skips without it,
    # the way every other test that reaches a disassembler here does. The pool itself is
    # checked either way, since the tables and the generator are stdlib only.
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import irfuzz
    import random
    if _capstone_available():
        assert not irfuzz.verify_fuzz_encodings(), "a claimed text does not decode"
    flagged = {t.split()[0] for t, _enc in irfuzz._FUZZ_FLAG_ALU + irfuzz._FUZZ_FLAG_IMM}
    assert flagged == {"adds", "subs", "ands", "bics"}, flagged
    assert flagged <= irfuzz._PURE, "the oracle has to treat them as value-preserving"
    plain = {t.split()[0] for t, _enc in irfuzz._FUZZ_ALU + irfuzz._FUZZ_IMM}
    assert not (plain & flagged), "the shared pool must not move: named cases index it"
    # and the graphs really contain them when asked, and really do not when not
    for flags, want in ((True, True), (False, False)):
        seen = set()
        for i in range(60):
            words = irfuzz._gen_function(random.Random(i), flags=flags)
            seen |= {w & 0xFF800000 for w in words}
        drew = bool(seen & {0xAB000000, 0xEB000000, 0xEA000000, 0xB1000000, 0xF1000000})
        assert drew == want, (flags, drew)


def test_irfuzz_scores_an_argument_name_as_the_value_the_register_came_in_with():
    """`tools/irfuzz.py --args` lifts the generated graphs with the six argument registers
    named and binds each name to the register's entry value, so a name printed where the
    register no longer holds it disagrees with the CPU. Without the flag such a read
    prints the bare register and declines, so the oracle never asked. The teeth: put a
    loop's forget back and the same graphs disagree."""
    if not _capstone_available():
        _skip("test_irfuzz_scores_an_argument_name_as_the_value_the_register_came_in_"
              "with")
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import irfuzz
    from jadart import expr
    if irfuzz._unicorn() is None:
        _skip("test_irfuzz_scores_an_argument_name_as_the_value_the_register_came_in_"
              "with (no unicorn)")
    assert irfuzz.run_cfg(200, 25, 1, False, args=True) == 0, "argument names disagree"
    orig = expr.Lifter._render_loop

    def leaky(self, header, body, st, indent, depth):
        out = orig(self, header, body, st, indent, depth)
        for r in list(st.reg):
            if r in self.alias and st.reg[r].text == r:
                del st.reg[r]               # the loop wrote it; forget that it did
        return out
    expr.Lifter._render_loop = leaky
    try:
        assert irfuzz.run_cfg(200, 25, 1, False, args=True) != 0, (
            "a register the loop rewrote read as the argument and the oracle did not see")
    finally:
        expr.Lifter._render_loop = orig


def test_a_block_printed_only_where_its_goto_stood_is_not_counted_as_dropped():
    """cfgcheck counts the blocks no edge from the entry reaches that tier 3 prints
    nowhere. A block that throws is printed where the goto to it stood, as `again`,
    and one only a section reaches then has no place of its own, so it was counted as
    dropped though it is printed. None is on the two fixtures, where each of the 1,098
    blocks moved is one the entry reaches (#424)."""
    import types
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import cfgcheck
    from jadart.cfg import Block
    blocks = {0: Block(0, [(0, "ret", "", "")]),
              8: Block(8, [(8, "cbz", "x0, #0x10", "")], succ=[0x10, 0xc]),
              0xc: Block(0xc, [(0xc, "ret", "", "")]),
              0x10: Block(0x10, [(0x10, "bl", "#0x100", "")], ends_path=True)}
    stmts = [("asm", 0), ("asm", 8),
             ("if", "x0 == 0", [("again", 0x10)], [("asm", 0xc)])]
    g = types.SimpleNamespace(blocks=blocks, entry=0, cut=frozenset(), slow=frozenset(),
                              stmts=stmts)
    assert cfgcheck.tier3_left_out(g) == (set(), set(), set())
    g.stmts = stmts[:2] + [("if", "x0 == 0", [], [("asm", 0xc)])]
    assert cfgcheck.tier3_left_out(g) == ({0x10}, set(), set())


def test_cfgcheck_reads_a_joined_condition_off_the_tests_it_holds():
    """cfgcheck asks of an `if` that its arms go where its block's branch goes. A joined
    condition holds the branches of several blocks, so it is read off those: where it
    holds, where it does not, and the blocks it places. The shapes above check clean,
    and the same condition with its arms the other way round, or claiming a test its
    first does not ask, is flagged (#425)."""
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import cfgcheck
    from jadart.cfg import Joined
    from jadart.expr import tier3_graph
    g = tier3_graph(_noted_509(_rows_485(_TAIL_425), 0x1000))
    joined = []

    def find(ss):
        for s in ss:
            if s[0] == "if":
                if isinstance(s[1], Joined):
                    joined.append(s)
                find(s[2])
                find(s[3])
    find(g.stmts)
    assert len(joined) == 1 and joined[0][1].blocks() == [0x1004, 0x1010], g.stmts
    bad, placed = cfgcheck.check_function(g.blocks, g.stmts)
    assert bad == [] and sorted(placed) == sorted(g.blocks), (bad, placed)
    _, cond, then, els = joined[0]

    def swap(ss, new):
        return [new if s is joined[0] else
                ("if", s[1], swap(s[2], new), swap(s[3], new)) if s[0] == "if" else s
                for s in ss]
    # The Smi test holds the class tests' pair, its load carried in front (#425).
    pair = cond.right

    def outer(c):
        return Joined(cond.op, cond.left, cond.at, c)
    for new in (("if", cond, els, then),
                ("if", outer(Joined(" || ", pair.left, 0x1018, pair.right)), then, els),
                ("if", outer(Joined(" && ", pair.left, pair.at, pair.right)), then, els)):
        assert cfgcheck.check_function(g.blocks, swap(g.stmts, new))[0], new


def test_cfgcheck_reads_x64_exits_from_the_bytes():
    """cfgcheck's exit check reads x86_64 through capstone with each instruction's own
    length and a trap from its bytes: 0 violations on the synthetic x86_64 ranges, and
    every one flagged when build_cfg is told of no traps (#448)."""
    _needs_capstone()
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    from cfgcheck import _X64_RANGES, synthetic_x64
    good, broken = synthetic_x64()
    assert good == 0 and broken >= len(_X64_RANGES), (good, broken)


def test_an_x86_64_oracle_agrees_with_the_printed_text():
    """irfuzz --x64 runs crafted x86_64 on a CPU and the lifted text beside it, straight,
    with branches and with memory, and finds no value the text gets wrong. A text changed
    by one is found, so the comparison compares (#589)."""
    if not _unicorn_available() or not _capstone_available():
        _skip("  SKIP test_an_x86_64_oracle_agrees_with_the_printed_text (no unicorn)")
    import contextlib
    import io
    import random
    from collections import Counter
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import irfuzz_x64 as fz
    for mode, nested in (("straight", False), ("cfg", False), ("cfgmem", True)):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = fz.run(25, 6, 589, mode, nested)
        assert rc == 0 and " 0 mismatches" in out.getvalue(), out.getvalue()
    # Among them ones that move rsp by a register, and count down with `loop`.
    text = [r[1] for i in range(25) for m, n in (("straight", False), ("cfg", False),
                                                 ("cfgmem", True))
            for r in fz.case(589, i, m, n)]
    for what in ("sub rsp, r", "mov rsp, r", "qword ptr [rsp + ", "loop ", "bnd "):
        assert any(what in t for t in text), what
    oracle, wrong = fz.Oracle(), 0
    # Programs it found wrong: one loops back to a head by a goto, over a slot the trips
    # store to, two read the frame through a copy of rsp and then store there, and one
    # has the line that says where rsp is behind the first of two tests.
    for at in ((11, 162, "cfgmem", True), (36, 197, "cfg", False), (36, 53, "cfg", True),
               (72, 192, "cfgmem", True)):
        prog = fz.case(*at, oracle.slots)
        tally = {"runs": 0, "values": 0, "unknown": 0, "undecidable": 0, "unended": 0,
                 "why": Counter()}
        assert not oracle.score(prog, oracle.lift(prog), 40, random.Random(1), tally), at
        assert tally["values"] > 50, (at, tally)
    for i in range(10):
        prog = fz.case(589, i, "straight", False, oracle.slots)
        body = [re.sub(r"^(\s*\S*field_0x\w+ = |\s*return )(.*);$",
                       r"\g<1>(\g<2>) + 1;", ln) for ln in oracle.lift(prog)]
        tally = {"runs": 0, "values": 0, "unknown": 0, "undecidable": 0, "unended": 0,
                 "why": Counter()}
        wrong += bool(oracle.score(prog, body, 4, random.Random(i), tally))
    assert wrong >= 5, wrong


def test_semdiff_holds_on_the_x86_64_build():
    """The bench bodies of the x86_64 fixture state what their source does, by the checks
    the corpus is held to, which run on a build given by path (#589)."""
    _needs_capstone()
    _x64_fixture()
    import contextlib
    import io
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import semdiff
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = semdiff.main([CLEAN_X64])
    text = out.getvalue()
    row = next(ln for ln in text.splitlines() if "x64" in ln and "+" in ln)
    assert rc == 0 and row.count("+") == len(semdiff.CHECKS) and "X" not in row, text
