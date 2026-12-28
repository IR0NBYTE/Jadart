#!/usr/bin/env python3
"""The control-flow oracle of irfuzz.py for values kept in the frame, on arm64 (#755).

Dart keeps what has to outlive a call in the frame, and tier 3 prints no line for such a
store where it can say what the slot holds. So a reload says what every way in agrees on,
or that it is a read of the frame. The programs of irfuzz.py hold no frame at all.

A generated function saves registers to a few slots, writes the registers again, reloads
them at joins, in loops and past them, and runs on an emulated CPU. The body tier 3 prints
for it, through `expr.lift_function` as the commands do, runs in irfuzz_x64.py's reader on
the same registers. The function ends by storing its registers to an object, and each of
those stores is compared.

A register under its own name is what the function came in with. A frame read with no line
that fills it is the lifter saying it does not know, and is counted and not compared: the
slots start out unknown to the reader.

What it has found is mended: a register that loops jumping into each other wrote, printed
as the function's own (#759), a slot whose register a raw line in a loop writes (#761), a
register a raw line writes on one way only (#764), and with `--pointers` a store with no
line to a slot that a printed one went to before, and half a slot read as all of it
(#760).

    python3 tools/irfuzz.py --slots 1000
    python3 tools/irfuzz.py --slots 1000 --raw         # lines printed as instructions
    python3 tools/irfuzz.py --slots 1000 --pointers    # through one to a slot, and halves
"""
from __future__ import annotations

import os
import random
import re
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import irfuzz as ir
import irfuzz_x64 as fz

OBJ, STACK = 0x300000, 0x400000
FP = STACK + 0x800
#: The registers a program computes in, its slots in 8-byte steps below FP, the register
#: its loops count down in, and the one that holds the object.
REGS, SLOTS, COUNT, BASE = range(8), range(1, 6), 10, 20
ENTER = (0xA9BF79FD, 0xAA0F03FD, 0xD10101EF)    # stp x29, x30; mov x29, x15; sub x15
LEAVE = (0xAA1D03EF, 0xA8C179FD, 0xD65F03C0)    # mov x15, x29; ldp x29, x30; ret


def _movz(d, k):
    return 0xD2800000 | k << 5 | d


def _addi(d, n, k, sub=False):
    return (0xD1000000 if sub else 0x91000000) | k << 10 | n << 5 | d


def _add(d, n, m, sub=False):
    return (0xCB000000 if sub else 0x8B000000) | m << 16 | n << 5 | d


def _rbit(d, n):
    return 0xDAC00000 | n << 5 | d


_RAW = re.compile(r"rbit (x\d+), (x\d+)(?:   // \2 holds (.+))?$")


def _run_raw(st, line) -> bool:
    """Run `line` in the reader's state `st` where it is a `rbit`, which tier 3 prints as
    the instruction it is, with what its source holds where the text knows better."""
    m = _RAW.match(line)
    if m is None:
        return False
    try:
        v = st.integer(fz.parse(m[3] or m[2]))
    except fz.Undecidable:
        st.forget(m[1])
    else:
        st.env[m[1]] = fz.s64(int(f"{v & fz.M64:064b}"[::-1], 2))
    return True


def _row(rng, lent, raw=False) -> list:
    """One or two instructions of a block."""
    if raw and rng.random() < 0.08:
        return [_rbit(rng.choice(REGS), rng.choice(REGS))]
    r, k = rng.choice(REGS), rng.choice(SLOTS)
    pick = rng.random()
    if pick < 0.34:
        return [ir._enc_stur(r, 29, -8 * k)]
    if pick < 0.6:
        return [ir._enc_ldur(r, 29, -8 * k)]
    if pick < 0.7:
        return [_movz(r, rng.randrange(1, 9))]
    if pick < 0.84:
        return [_addi(r, rng.choice(REGS), rng.randrange(1, 9), rng.random() < 0.3)]
    if pick < 0.9:
        return [_add(r, rng.choice(REGS), rng.choice(REGS), rng.random() < 0.3)]
    if pick < 0.94:
        return [ir._enc_ldur(r, BASE, 7 + 8 * rng.randrange(3))]
    if pick < 0.955 or not lent:
        return [ir._enc_stur(r, BASE, 7 + 8 * rng.randrange(3))]
    # Through x11, which holds the address of a slot or of its upper half, and four
    # bytes of a slot: the w form of a store or a load is its x form less bit 30.
    half, wide = 4 * rng.randrange(2), ~0x40000000
    if pick < 0.97:
        return [_addi(11, 29, 8 * k, True), ir._enc_stur(r, 11, 0)]
    if pick < 0.976:
        return [_addi(11, 29, 8 * k - half, True), ir._enc_stur(r, 11, 0) & wide]
    if pick < 0.982:
        return [_addi(11, 29, 8 * k, True), ir._enc_ldur(r, 11, 0)]
    if pick < 0.987:
        return [_addi(11, 29, 8 * k - half, True), ir._enc_ldur(r, 11, 0) & wide]
    if pick < 0.994:
        return [ir._enc_stur(r, 29, -8 * k + half) & wide]
    return [ir._enc_ldur(r, 29, -8 * k + half) & wide]


def program(rng, lent: bool = False, raw: bool = False) -> list:
    """The words of one function, with stores and loads through a pointer to a slot and
    of half a slot where `lent` asks for them, and with instructions tier 3 prints as
    they are where `raw` does. A block ends in a test and a jump on, a jump back that
    the count in x10 bounds, or by running on into the next."""
    n = rng.randrange(4, 11)
    blocks = [[w for _ in range(rng.randrange(1, 5)) for w in _row(rng, lent, raw)]
              for _ in range(n)]
    ends: list = [None] * n
    for i in range(n - 1):
        pick, on = rng.random(), rng.randrange(i + 1, n)
        if pick < 0.5:
            ends[i] = ("cb", rng.choice(REGS), rng.random() < 0.5, on)
        elif pick < 0.62:
            ends[i] = ("b", on)
        elif pick < 0.85:
            ends[i] = ("back", rng.randrange(0, i + 1))
    size = {None: 0, "cb": 1, "b": 1, "back": 3}
    at, a = [], len(ENTER)
    for body, end in zip(blocks, ends):
        at.append(a)
        a += len(body) + size[end and end[0]]
    words = list(ENTER)
    for body, end in zip(blocks, ends):
        words += body
        if end is None:
            continue
        if end[0] == "cb":
            words.append(ir._enc_cbz(end[1], at[end[3]] - len(words), end[2]))
        elif end[0] == "b":
            words.append(ir._enc_b(at[end[1]] - len(words)))
        else:
            words.append(ir._enc_cbz(COUNT, 3, False))
            words.append(_addi(COUNT, COUNT, 1, True))
            words.append(ir._enc_b(at[end[1]] - len(words)))
    words += [ir._enc_ldur(r, 29, -8 * k)
              for r, k in zip((5, 6, 7), rng.sample(SLOTS, 3))]
    words += [ir._enc_stur(r, BASE, 0x1F + 8 * r) for r in REGS]
    return words + list(LEAVE)


def case(seed: int, index: int, lent: bool = False, raw: bool = False) -> list:
    """The words of case `index` of `seed`, each case drawn on its own."""
    return program(random.Random(seed * 1_000_003 + index), lent, raw)


def lift(words) -> tuple:
    """(rows, printed lines) of `words`."""
    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
    from jadart.expr import lift_function
    md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    code = b"".join(struct.pack("<I", w) for w in words)
    ann = [(i.address, i.mnemonic, i.op_str, "") for i in md.disasm(code, ir.BASE)]
    assert len(ann) == len(words), "a word the disassembler does not read"
    return ann, [ln.strip() for ln in lift_function(ann, {}, arch="arm64",
                                                      mono=None)]


def trial(words, lines, rng) -> dict:
    """{register: (what the text stores for it or None, what the CPU does)}."""
    _u, Uc, ARCH, MODE, a64 = ir._unicorn()
    seeded = {i: rng.choice((0, 1, rng.getrandbits(62))) for i in range(29)}
    seeded[COUNT], seeded[BASE] = rng.randrange(0, 5), OBJ + 1
    seeded[29], seeded[30] = STACK + 0xC00, ir.BASE + 4 * len(words)
    fields = [rng.getrandbits(62) for _ in range(16)]
    mu = Uc(ARCH, MODE)
    for at in (ir.BASE, OBJ, STACK):
        mu.mem_map(at, 0x2000)
    mu.mem_write(ir.BASE, b"".join(struct.pack("<I", w) for w in words))
    mu.mem_write(OBJ + 8, struct.pack("<16Q", *fields))
    mu.mem_write(STACK, rng.randbytes(0x1000))
    for i, v in seeded.items():
        mu.reg_write(getattr(a64, f"UC_ARM64_REG_X{i}"), v)
    mu.reg_write(a64.UC_ARM64_REG_X15, FP + 16)
    mu.emu_start(ir.BASE, seeded[30], count=40000)
    assert mu.reg_read(a64.UC_ARM64_REG_PC) == seeded[30], "the program did not end"
    env = {f"x{i}": v for i, v in seeded.items()}
    env["FP"] = FP
    widths = {FP - 8 * k: (64, "i") for k in range(1, 9)}
    widths.update({OBJ + 8 + 8 * k: (64, "i") for k in range(16)})
    mem = {OBJ + 8 + i: b for i, b in enumerate(struct.pack("<16Q", *fields))}
    st = fz.State(env, mem, widths)
    fz.run_body(lines, st, {"raw": _run_raw})
    out = {}
    for r in REGS:
        at = OBJ + 0x20 + 8 * r
        got = [st.mem.get(at + i) for i in range(8)]
        out[f"x{r}"] = (None if None in got else int.from_bytes(bytes(got), "little"),
                        struct.unpack("<Q", mu.mem_read(at, 8))[0])
    return out


def run(count: int, trials: int, seed: int, verbose: bool = False,
        lent: bool = False, first: int = 0, raw: bool = False) -> int:
    if ir._unicorn() is None:
        print("SKIP: unicorn is not installed")
        return 0
    right = unknown = undecided = wrong = reads = 0
    for index in range(first, first + count):
        words = case(seed, index, lent, raw)
        rows, lines = lift(words)
        reads += sum(".field_0x0" in ln and "(FP - " in ln.partition(" = ")[2]
                     for ln in lines)
        rng, bad = random.Random(index), None
        for _ in range(trials):
            try:
                got = trial(words, lines, rng)
            except fz.Undecidable as ex:
                undecided += 1
                if verbose:
                    print(f"  case {index}: {ex}")
                continue
            for r, (text, cpu) in got.items():
                right += text == cpu
                unknown += text is None
                if text is not None and text != cpu and bad is None:
                    bad = f"{r}: text {text:#x} cpu {cpu:#x}"
        if bad:
            wrong += 1
            if wrong <= 3:
                print(f"MISMATCH slots, case {index} of seed {seed}, {bad}")
                print("\n".join(f"    {a:#x}  {m} {o}" for a, m, o, _n in rows))
                print("  lifted:\n" + "\n".join(f"    {ln}" for ln in lines))
    print(f"{count} generated functions with values in the frame, {reads} frame reads "
          f"printed, {right} stored values right, {unknown} the text does not know, "
          f"{undecided} runs undecidable, {wrong} mismatches")
    return 1 if wrong else 0
