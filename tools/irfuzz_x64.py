#!/usr/bin/env python3
"""The control-flow and memory oracle of irfuzz.py for x86_64 (#589).

A generated x86_64 function runs on an emulated CPU, and the body tier 3 prints for it
runs in the interpreter below, on the same registers and the same memory. Every value
the text gives is compared with the CPU's: what it stores, what it returns.

It goes through `expr.lift_function` with `arch="x64"`, the call the commands make, so
x64lift.py, the lifter and the renaming of its text are all under it. The registers a
program computes are stored in an object at its end, so each one is a statement of the
text and none is read out of the lifter's state.

THE TEXT IS READ AS DART. An int is 64 bits and signed, `+ - * <<` wrap, `>>` keeps the
sign and `>>>` does not, `<` is signed and `u<` is not, `~/` truncates. arm64's
evaluator declines a comparison whose sign the text did not say; here it does say it,
and an x86_64 condition read with the wrong one is what this has to catch.

WHAT IT DECLINES, as irfuzz.py does: a register printed under its own name with nothing
assigned to it, which is the lifter saying it does not know. A line that prints an
instruction as the machine wrote it makes every register the instruction writes such a
name, and all memory where it writes memory: if the lifter had gone on using what the
register held before, the text would say so with a value, and the value is compared.

THE STACK. Some programs move rsp by what a register holds, by a constant in one and by
one written out, and spill off rsp and off rbp at once, so that a store through one lands
on a slot of the other. `SP` in a text is rsp at that line and a slot's store prints no
line, so neither can be run from the text alone: there is a `cld`, which prints as it is,
in front of each such instruction, and at the k-th one the run passes, `SP` and the
stack's memory are what the CPU had at its k-th (#581).

    python3 tools/irfuzz.py --x64 1000                   # straight code
    python3 tools/irfuzz.py --x64 --cfg 1000             # branches and loops
    python3 tools/irfuzz.py --x64 --cfgmem 1000          # and memory
    python3 tools/irfuzz.py --x64 --cfgmem 1000 --nested
"""
from __future__ import annotations

import collections
import functools
import math
import os
import random
import re
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

CODE, OBJ, OUT, STACK, THR, NULL = (0x100000, 0x300000, 0x310000, 0x400000, 0x500000,
                                    0x600000)
M64 = (1 << 64) - 1

R64 = ("rax rcx rdx rbx rsp rbp rsi rdi r8 r9 r10 r11 r12 r13 r14 r15").split()
R32 = ("eax ecx edx ebx esp ebp esi edi".split() + [f"r{i}d" for i in range(8, 16)])
R16 = ("ax cx dx bx sp bp si di".split() + [f"r{i}w" for i in range(8, 16)])
R8 = ("al cl dl bl spl bpl sil dil".split() + [f"r{i}b" for i in range(8, 16)])
NAMES = {64: R64, 32: R32, 16: R16, 8: R8}
AX, CX, DX, BX, SP, BP, SI, DI = range(8)
SIZE = {8: "byte", 16: "word", 32: "dword", 64: "qword", 128: "xmmword"}
CCS = "o no b ae e ne be a s ns p np l ge le g".split()

#: What a program may write, and what it only reads: numbers in r10, r12 and r13, the
#: object in rdi, the one the results go to in r9. rcx is a count for shifts too.
DST = (AX, CX, DX, BX, SI, 8)
SRC = (10, 12, 13)
CTR, CTR2 = 11, 8
FDST, FSRC = (0, 1, 2, 3), (4, 5)


class Mem(collections.namedtuple("Mem", "base index scale disp")):
    """`[base + index*scale + disp]`, by register numbers; index None for none."""

    def text(self, bits):
        out = R64[self.base]
        if self.index is not None:
            out += f" + {R64[self.index]}" + (f"*{self.scale}" if self.scale > 1 else "")
        if self.disp:
            d = abs(self.disp)
            out += f" {'-' if self.disp < 0 else '+'} {d if d < 10 else hex(d)}"
        return f"{SIZE[bits]} ptr [{out}]"


def _enc(opc, reg, rm, w=0, pre=b"", imm=b"", byte=()):
    """One instruction: prefixes, REX, opcode, ModRM and what follows it. `rm` is a
    register's number or a Mem; `byte` is the registers read as 8 bits, which need a REX
    for the low byte of rsp, rbp, rsi and rdi."""
    rex, tail = 8 * w | (reg >> 3) << 2, b""
    if isinstance(rm, Mem):
        b, x = rm.base, rm.index
        rex |= b >> 3
        d = rm.disp
        mod = 0 if not d and b & 7 != 5 else 1 if -128 <= d < 128 else 2
        if x is None and b & 7 != 4:
            body = bytes([mod << 6 | (reg & 7) << 3 | b & 7])
        else:
            rex |= (0 if x is None else x >> 3) << 1
            body = bytes([mod << 6 | (reg & 7) << 3 | 4,
                          {1: 0, 2: 1, 4: 2, 8: 3}[rm.scale] << 6
                          | (4 if x is None else x & 7) << 3 | b & 7])
        tail = b"" if not mod else struct.pack("<b" if mod == 1 else "<i", d)
    else:
        rex |= rm >> 3
        body = bytes([0xC0 | (reg & 7) << 3 | rm & 7])
    need = rex or any(4 <= r < 8 for r in byte)
    return pre + (bytes([0x40 | rex]) if need else b"") + opc + body + tail + imm


def _imm(n, bits=32):
    return struct.pack("<i" if bits == 32 else "<b", n)


def _num(n, bits=64):
    """An immediate, without a sign below 64 bits as capstone prints it."""
    if n < 0 and bits < 64:
        n &= (1 << bits) - 1
    return (("-" if n < 0 else "") + (str(abs(n)) if abs(n) < 10 else hex(abs(n))))


ALU = {"add": 0, "or": 1, "and": 4, "sub": 5, "xor": 6, "cmp": 7}


def _operand(x, bits):
    return x.text(bits) if isinstance(x, Mem) else NAMES[bits][x]


def alu(mn, bits, d, s):
    """`mn d, s`: a register or a Mem either side, or an immediate `("i", n)`."""
    n, w = ALU[mn], bits == 64
    pre = b"\x66" if bits == 16 else b""
    if type(s) is tuple:
        k = s[1]
        short = bits != 8 and -128 <= k < 128
        imm = _imm(k, 8) if short or bits == 8 else (
            struct.pack("<h", k) if bits == 16 else _imm(k))
        code = b"\x80" if bits == 8 else b"\x83" if short else b"\x81"
        return (_enc(code, n, d, w, pre, imm,
                     () if isinstance(d, Mem) or bits != 8 else (d,)),
                f"{mn} {_operand(d, bits)}, {_num(k, bits)}")
    byte = [x for x in (d, s) if bits == 8 and not isinstance(x, Mem)]
    if isinstance(s, Mem):
        op, reg, rm = n * 8 + (2 if bits == 8 else 3), d, s
    else:
        op, reg, rm = n * 8 + (0 if bits == 8 else 1), s, d
    return (_enc(bytes([op]), reg, rm, w, pre, byte=byte),
            f"{mn} {_operand(d, bits)}, {_operand(s, bits)}")


def mov(bits, d, s):
    pre, w = b"\x66" if bits == 16 else b"", bits == 64
    text = f"mov {_operand(d, bits)}, "
    if type(s) is tuple:
        k = s[1]
        if isinstance(d, Mem):
            return (_enc(b"\xc6" if bits == 8 else b"\xc7", 0, d, w, pre, _imm(k, 8)
                         if bits == 8 else struct.pack("<h", k) if bits == 16
                         else _imm(k)), text + _num(k, bits))
        if bits == 64 and not -1 << 31 <= k < 1 << 31:
            return (bytes([0x48 | d >> 3, 0xB8 | d & 7]) + struct.pack("<q", k),
                    f"movabs {R64[d]}, {_num(k)}")
        if bits == 64:
            return _enc(b"\xc7", 0, d, 1, imm=_imm(k)), text + _num(k)
        return ((b"\x41" if d > 7 else b"") + bytes([0xB8 | d & 7]) + _imm(k),
                text + _num(k, 32))
    byte = [x for x in (d, s) if bits == 8 and not isinstance(x, Mem)]
    if isinstance(s, Mem):
        op, reg, rm = 0x8A if bits == 8 else 0x8B, d, s
    else:
        op, reg, rm = 0x88 if bits == 8 else 0x89, s, d
    return _enc(bytes([op]), reg, rm, w, pre, byte=byte), text + _operand(s, bits)


def extend(signed, to, of, d, s):
    """movzx, movsx and movsxd."""
    if of == 32:
        return _enc(b"\x63", d, s, 1), f"movsxd {R64[d]}, {_operand(s, 32)}"
    op = (0xBE if signed else 0xB6) + (of == 16)
    return (_enc(bytes([0x0F, op]), d, s, to == 64,
                 byte=() if isinstance(s, Mem) or of != 8 else (s,)),
            f"mov{'sx' if signed else 'zx'} {NAMES[to][d]}, {_operand(s, of)}")


def lea(bits, d, m):
    return (_enc(b"\x8d", d, m, bits == 64),
            f"lea {NAMES[bits][d]}, {m.text(64).replace('qword ptr ', '')}")


def shift(mn, bits, d, k):
    """By an immediate, or by `cl` for k None."""
    n, w = {"shl": 4, "shr": 5, "sar": 7, "rol": 0}[mn], bits == 64
    text = f"{mn} {_operand(d, bits)}"
    if k is None:
        return _enc(b"\xd3", n, d, w), text + ", cl"
    if k == 1:
        return _enc(b"\xd1", n, d, w), text + ", 1"
    return _enc(b"\xc1", n, d, w, imm=bytes([k])), f"{text}, {_num(k)}"


def unary(mn, bits, d):
    op, n = {"not": (0xF7, 2), "neg": (0xF7, 3), "mul": (0xF7, 4), "imul": (0xF7, 5),
             "idiv": (0xF7, 7), "inc": (0xFF, 0), "dec": (0xFF, 1)}[mn]
    return _enc(bytes([op]), n, d, bits == 64), f"{mn} {_operand(d, bits)}"


def imul(bits, d, s, k=None):
    w, text = bits == 64, f"imul {NAMES[bits][d]}, {_operand(s, bits)}"
    if k is None:
        return _enc(b"\x0f\xaf", d, s, w), text
    short = -128 <= k < 128
    return (_enc(b"\x6b" if short else b"\x69", d, s, w, imm=_imm(k, 8 if short else 32)),
            f"{text}, {_num(k, bits)}")


def test(bits, a, b):
    w, pre = bits == 64, b"\x66" if bits == 16 else b""
    byte = [x for x in (a, b) if bits == 8 and not isinstance(x, (Mem, tuple))]
    if type(b) is tuple:
        k = b[1]
        return (_enc(b"\xf6" if bits == 8 else b"\xf7", 0, a, w, pre, _imm(k, 8)
                     if bits == 8 else struct.pack("<h", k) if bits == 16 else _imm(k),
                     byte), f"test {_operand(a, bits)}, {_num(k, bits)}")
    return (_enc(b"\x84" if bits == 8 else b"\x85", b, a, w, pre, byte=byte),
            f"test {_operand(a, bits)}, {NAMES[bits][b]}")


def setcc(cc, d):
    return (_enc(bytes([0x0F, 0x90 + CCS.index(cc)]), 0, d, byte=(d,)),
            f"set{cc} {R8[d]}")


def cmov(cc, bits, d, s):
    return (_enc(bytes([0x0F, 0x40 + CCS.index(cc)]), d, s, bits == 64),
            f"cmov{cc} {NAMES[bits][d]}, {_operand(s, bits)}")


def xchg(bits, a, b):
    return (_enc(b"\x87", b, a, bits == 64),
            f"xchg {NAMES[bits][a]}, {NAMES[bits][b]}")


def bt(bits, a, k):
    return (_enc(b"\x0f\xba", 4, a, bits == 64, imm=bytes([k])),
            f"bt {NAMES[bits][a]}, {_num(k)}")


def special(mn):
    return {"leave": b"\xc9", "cld": b"\xfc", "pushfq": b"\x9c",
            "repz ret": b"\xf3\xc3"}[mn], mn


def pushi(k):
    return b"\x6a" + _imm(k, 8), f"push {_num(k)}"


def xchgm(m, r):
    return _enc(b"\x87", r, m, 1), f"xchg {m.text(64)}, {R64[r]}"


def plain(mn):
    return {"cdq": b"\x99", "cqo": b"\x48\x99", "cwde": b"\x98", "cdqe": b"\x48\x98",
            "ret": b"\xc3", "nop": b"\x90"}[mn], mn


def push(r):
    return (b"\x41" if r > 7 else b"") + bytes([0x50 | r & 7]), f"push {R64[r]}"


def pop(r):
    return (b"\x41" if r > 7 else b"") + bytes([0x58 | r & 7]), f"pop {R64[r]}"


def _xop(x, bits):
    return x.text(bits) if isinstance(x, Mem) else f"xmm{x}"


FARITH = {"addsd": 0x58, "mulsd": 0x59, "subsd": 0x5C, "divsd": 0x5E, "sqrtsd": 0x51}


def farith(mn, d, s):
    return (_enc(bytes([0x0F, FARITH[mn]]), d, s, pre=b"\xf2"),
            f"{mn} xmm{d}, {_xop(s, 64)}")


def fcomi(mn, a, b):
    return (_enc(b"\x0f\x2f" if mn == "comisd" else b"\x0f\x2e", a, b, pre=b"\x66"),
            f"{mn} xmm{a}, {_xop(b, 64)}")


def fmov(d, s):
    if isinstance(d, Mem):
        return _enc(b"\x0f\x11", s, d, pre=b"\xf2"), f"movsd {d.text(64)}, xmm{s}"
    if isinstance(s, Mem):
        return _enc(b"\x0f\x10", d, s, pre=b"\xf2"), f"movsd xmm{d}, {s.text(64)}"
    return _enc(b"\x0f\x28", d, s), f"movaps xmm{d}, xmm{s}"


def fzero(d):
    return _enc(b"\x0f\x57", d, d), f"xorps xmm{d}, xmm{d}"


def cvtsi2sd(bits, d, s):
    return (_enc(b"\x0f\x2a", d, s, bits == 64, pre=b"\xf2"),
            f"cvtsi2sd xmm{d}, {_operand(s, bits)}")


def cvttsd2si(d, s):
    return _enc(b"\x0f\x2c", d, s, 1, pre=b"\xf2"), f"cvttsd2si {R64[d]}, {_xop(s, 64)}"


def jcc(cc):
    return ("j", b"\x0f" + bytes([0x80 + CCS.index(cc)]), f"j{cc}")


JMP = ("j", b"\xe9", "jmp")
#: The jumps on the count register, which have 8 bits of displacement: `counted` reaches
#: a block with one by way of a `jmp`. A 67 in front counts in ecx and prints the same.
COUNTED = {"loopne": 0xE0, "loope": 0xE1, "loop": 0xE2, "jrcxz": 0xE3}


def counted(mn, to, narrow=False) -> list:
    """`mn to; ` as `mn A; jmp B; A: jmp to; B:`."""
    text = "jecxz" if narrow and mn == "jrcxz" else mn
    return [(("j8", (b"\x67" if narrow else b"") + bytes([COUNTED[mn]]), text), 2),
            (("j", b"\xe9", "jmp"), ("+", 2)), (JMP, to)]


#: An instruction that moves rsp by what no constant in it says. A function with none of
#: these and no frame calls rsp + 8 `SP`, past the return address (x64lift's THE STACK).
_MOVES_SP = re.compile(r"(?:add|sub) rsp, r|and rsp|pushfq|mov rsp, |leave")


# -- the machine's memory --------------------------------------------------------------

#: The object's fields: offset -> (bits, what is in it). The words are kept apart by
#: width because the text spells a 4 byte read as an 8 byte one; the bytes at 0x40 and
#: the word over them are read both ways.
FIELDS = {**{8 * i: (64, "i") for i in range(1, 5)},
          **{0x28 + 4 * i: (32, "i") for i in range(4)},
          **{0x38 + i: (8, "i") for i in range(4)},
          **{0x3C + 2 * i: (16, "i") for i in range(2)},
          0x40: (64, "i"), **{0x40 + i: (8, "i") for i in range(1, 8)},
          **{0x48 + 8 * i: (64, "d") for i in range(3)}}
RESULTS = {8 + 8 * i: (64, "i") for i in range(12)}
FRESULTS = {8 + 8 * i: (64, "d") for i in range(12, 16)}
LOCALS = (-8, -16, -24)


def field(off, base=DI):
    return Mem(base, None, 1, off - 1)


# -- programs --------------------------------------------------------------------------

def _pick(rng, *weighted):
    total = sum(w for w, _ in weighted)
    roll = rng.random() * total
    for w, x in weighted:
        roll -= w
        if roll < 0:
            return x
    return weighted[-1][1]


def _immediate(rng, bits=64):
    top = 1 << min(bits, 32) - 1
    return rng.choice((rng.randint(1, 9), rng.randint(-128, 127),
                       rng.randint(-top, top - 1),
                       1 << rng.randint(0, min(bits, 32) - 2), -top, top - 1, 0, -1))


class Gen:
    """The straight code of one block, a list of (bytes, text)."""

    def __init__(self, rng, mem, framed, slots, dst=DST, src=(), moves=False):
        self.rng, self.mem, self.framed, self.slots = rng, mem, framed, slots
        self.dst = dst
        self.src = SRC + dst + tuple(src)
        self.moves = moves

    def width(self):
        return self.rng.choice((64, 64, 32))

    def _slot(self, bits, kind="i"):
        rng = self.rng
        offs = [o for o, (b, k) in FIELDS.items() if b == bits and k == kind]
        if bits == 64 and kind == "i" and self.framed and rng.random() < 0.3:
            return Mem(BP, None, 1, rng.choice(LOCALS))
        return field(rng.choice(offs))

    def source(self, bits, memory=0.3):
        """A register, or a field where the program has memory."""
        if self.mem and self.rng.random() < memory:
            return self._slot(bits)
        return self.rng.choice(self.src)

    def one(self) -> list:
        rng, bits = self.rng, self.width()
        d = rng.choice(self.dst)
        kind = _pick(rng, (5, "alu"), (3, "alui"), (3, "mov"), (1.5, "movi"), (2, "lea"),
                     (2.5, "shift"), (1.2, "cl"), (1.2, "unary"), (1.5, "imul"),
                     (2.5, "extend"), (0.7, "wide"), (0.6, "div"), (0.7, "xchg"),
                     (2, "setcc"), (2, "cmov"), (0.8, "narrow"), (0.6, "raw"),
                     (1.5, "smi"), (0.6, "zero"), (0.6, "sign"),
                     (3 if self.mem else 0, "store"), (2 if self.mem else 0, "rmw"),
                     (1 if self.mem else 0, "const"), (2.5, "double"),
                     (0.7 if self.framed else 0, "stack"), (6 if self.moves else 0, "sp"))
        return getattr(self, "_" + kind)(rng, bits, d)

    def _alu(self, rng, bits, d):
        return [alu(rng.choice(("add", "sub", "and", "or", "xor")), bits, d,
                    self.source(bits))]

    def _alui(self, rng, bits, d):
        return [alu(rng.choice(("add", "sub", "and", "or", "xor")), bits, d,
                    ("i", _immediate(rng)))]

    def _mov(self, rng, bits, d):
        return [mov(bits, d, self.source(bits, 0.6))]

    def _movi(self, rng, bits, d):
        k = rng.choice((_immediate(rng), rng.getrandbits(63) - (1 << 62)))
        return [mov(bits, d, ("i", k if bits == 64 else (k + (1 << 31)) % (1 << 32)
                              - (1 << 31)))]

    def _lea(self, rng, bits, d):
        x = rng.choice(self.src + (None,))
        return [lea(bits, d, Mem(rng.choice(self.src), x,
                                 1 if x is None else rng.choice((1, 2, 4, 8)),
                                 rng.choice((0, _immediate(rng)))))]

    def _shift(self, rng, bits, d):
        return [shift(rng.choice(("shl", "shr", "sar")), bits, d,
                      rng.choice((1, 2, rng.randint(1, bits - 1))))]

    def _cl(self, rng, bits, d):
        if CX not in self.dst or d == CX:
            return self._shift(rng, bits, d)
        return [mov(32, CX, rng.choice((("i", rng.randint(0, 70)), rng.choice(SRC)))),
                shift(rng.choice(("shl", "shr", "sar")), bits, d, None)]

    def _unary(self, rng, bits, d):
        return [unary(rng.choice(("not", "neg", "inc", "dec")), bits, d)]

    def _imul(self, rng, bits, d):
        s = self.source(bits)
        return [imul(bits, d, s, rng.choice((None, _immediate(rng))))]

    def _extend(self, rng, bits, d):
        of = rng.choice((8, 8, 16, 32))
        signed = rng.random() < 0.5
        return [extend(signed, 64 if of == 32 else bits, of, d, self.source(of, 0.5))]

    def _wide(self, rng, bits, d):
        s = rng.choice(self.src)
        if AX not in self.dst or DX not in self.dst:
            return []
        return [unary(rng.choice(("mul", "imul")), rng.choice((64, 64, 32)), s)]

    def _div(self, rng, bits, d):
        s = rng.choice([x for x in self.src if x not in (AX, DX, CX)])
        if AX not in self.dst or DX not in self.dst or CX not in self.dst:
            return []
        # A divisor between 1 and 0x400, so nothing faults.
        make = [mov(bits, CX, s), alu("and", bits, CX, ("i", 0x3FF)),
                unary("inc", bits, CX)]
        if rng.random() < 0.3:
            make.append(unary("neg", bits, CX))
            make = [alu("or", bits, AX, ("i", 1)), shift("shr", bits, AX, 1)] + make
        return make + [plain("cqo" if bits == 64 else "cdq"), unary("idiv", bits, CX)]

    def _xchg(self, rng, bits, d):
        o = rng.choice([x for x in self.dst if x != d])
        return [xchg(bits, d, o)]

    def _sets(self, rng):
        """An instruction whose flags something reads next, and the conditions that ask
        of it."""
        bits, every = self.width(), CCS[:10] + CCS[12:]
        a, b = rng.choice(self.src), self.source(bits)
        # The carry and the overflow after `and` or `test` are clear, and no compiler asks
        # for them; the lifter says it does not know, which ends the run.
        logic = every if rng.random() < 0.05 else [c for c in every
                                                   if c not in ("o", "no", "b", "ae")]
        kind = _pick(rng, (5, "cmp"), (2, "cmpi"), (1, "cmpm"), (2, "test"), (1, "testi"),
                     (2, "alu"), (1, "step"), (1, "shift"), (1, "narrow"), (0.3, "bt"),
                     (3, "fcmp"), (0.5, "neg"), (0.4, "mul"))
        if kind == "cmp":
            return [alu("cmp", bits, a, b)], every
        if kind == "cmpi":
            return [alu("cmp", bits, a, ("i", _immediate(rng)))], every
        if kind == "cmpm":
            if not self.mem:
                return [alu("cmp", bits, a, a)], every
            return [alu("cmp", bits, self._slot(bits), rng.choice(
                (a, ("i", _immediate(rng)))))], every
        if kind == "test":
            return [test(bits, a, rng.choice((a, rng.choice(self.src))))], logic
        if kind == "testi":
            return [test(bits, a, ("i", rng.choice((1, 1 << rng.randint(0, 30),
                                                     _immediate(rng)))))], logic
        if kind == "alu":
            mn = rng.choice(("add", "sub", "and", "or", "xor"))
            return ([alu(mn, bits, rng.choice(self.dst),
                         rng.choice((b, ("i", _immediate(rng)))))],
                    every if mn in ("add", "sub") else logic)
        if kind == "step":
            return [unary(rng.choice(("inc", "dec")), bits, rng.choice(self.dst))], (
                every if rng.random() < 0.05 else ("e", "ne", "l", "ge", "le", "g", "s",
                                                   "ns", "o", "no"))
        if kind == "neg":
            return [unary("neg", bits, rng.choice(self.dst))], every
        if kind == "mul":
            return [imul(bits, rng.choice(self.dst), a)], ("o", "no")
        if kind == "shift":
            mn, k = rng.choice(("shl", "shr", "sar")), rng.choice((1, rng.randint(1, 31)))
            return ([shift(mn, bits, rng.choice(self.dst), k)],
                    ("b", "ae", "e", "ne", "s", "ns") + (
                        ("o", "no") if k == 1 and mn == "shl" else ()))
        if kind == "bt":
            return [bt(bits, a, rng.randint(0, bits - 1))], ("b", "ae")
        if kind == "fcmp":
            return ([fcomi(rng.choice(("comisd", "ucomisd")), rng.choice(FDST + FSRC),
                           rng.choice(FDST + FSRC))],
                    ("a", "ae", "b", "be", "p", "np", "e", "ne", "a", "ae", "b", "be"))
        of = rng.choice((8, 16))
        other = rng.choice((rng.choice(self.src), ("i", _immediate(rng, of))))
        if rng.random() < 0.4:
            return [test(of, a, other)], ("e", "ne")
        return [alu("cmp", of, self._slot(of) if self.mem and rng.random() < 0.4 else a,
                    other)], every[2:8] + every[10:]

    def _setcc(self, rng, bits, d):
        got, ccs = self._sets(rng)
        out = got + self._between(rng) + [setcc(rng.choice(ccs), d)]
        if rng.random() < 0.7:
            out.append(extend(False, 32, 8, d, d))
        elif rng.random() < 0.6:
            out = [mov(32, d, ("i", 0))] + out
        return out

    def _cmov(self, rng, bits, d):
        got, ccs = self._sets(rng)
        out = got + self._between(rng)
        for _ in range(rng.choice((1, 1, 2))):
            out.append(cmov(rng.choice(ccs), bits, rng.choice(self.dst),
                            self.source(bits, 0.2)))
        return out

    def _between(self, rng):
        """What compiled code puts between a compare and its reader: moves."""
        if rng.random() < 0.6:
            return []
        return [rng.choice((
            mov(self.width(), rng.choice(self.dst), rng.choice(self.src)),
            lea(64, rng.choice(self.dst),
                Mem(rng.choice(self.src), None, 1, rng.randint(-9, 99)))))]

    def branch(self, rng):
        """(the rows before a conditional branch, its condition)."""
        got, ccs = self._sets(rng)
        return got + self._between(rng), rng.choice(ccs)

    def _narrow(self, rng, bits, d):
        of = rng.choice((8, 16))
        return [rng.choice((mov(of, d, rng.choice(self.src)),
                            alu(rng.choice(("add", "and", "xor")), of, d,
                                rng.choice(self.src))))]

    def _raw(self, rng, bits, d):
        return [rng.choice((shift("rol", bits, d, rng.randint(1, 31)),
                            cvttsd2si(d, rng.choice(FDST + FSRC)),
                            plain("nop")))]

    def _smi(self, rng, bits, d):
        s = rng.choice(self.src)
        return rng.choice(([extend(True, 64, 32, d, s), shift("sar", 64, d, 1)],
                           [lea(64, d, Mem(s, s, 1, 0))],
                           [shift("sar", 64, d, 1)], [alu("add", 64, d, d)]))

    def _zero(self, rng, bits, d):
        return [alu("xor", 32, d, d)]

    def _sign(self, rng, bits, d):
        return [plain(rng.choice(("cdq", "cqo", "cwde", "cdqe")))]

    def _store(self, rng, bits, d):
        of = rng.choice((64, 64, 32, 8, 16))
        if rng.random() < 0.25:
            return [mov(of, self._slot(of), ("i", _immediate(rng, of)))]
        return [mov(of, self._slot(of), rng.choice(self.src))]

    def _rmw(self, rng, bits, d):
        of = rng.choice((bits, bits, 8, 16))
        return [alu(rng.choice(("add", "sub", "and", "or", "xor")), of, self._slot(of),
                    rng.choice((rng.choice(self.src), ("i", _immediate(rng, of)))))]

    def _const(self, rng, bits, d):
        slot = Mem(14, None, 1, self.slots[rng.choice(("null", "true", "false"))])
        if rng.random() < 0.5:
            return [mov(64, d, slot)]
        return [alu("cmp", 64, rng.choice(self.src), slot),
                setcc(rng.choice(("e", "ne")), d), extend(False, 32, 8, d, d)]

    def _double(self, rng, bits, d):
        x, s = rng.choice(FDST), rng.choice(FDST + FSRC)
        if self.mem and rng.random() < 0.4:
            s = self._slot(64, "d")
            if rng.random() < 0.4:
                return [fmov(s, x)]
        kind = rng.randint(0, 7)
        if kind < 4:
            return [farith(rng.choice(("addsd", "subsd", "mulsd", "divsd")), x, s)]
        if kind == 4:
            return [farith("sqrtsd", x, s)]
        if kind == 5:
            return [cvtsi2sd(bits, x, rng.choice(self.src))]
        if kind == 6:
            return [fzero(x)]
        return [fmov(x, s)]

    def _stack(self, rng, bits, d):
        s = rng.choice(self.src)
        return self._marked([push(s), *self._mov(rng, bits, rng.choice(self.dst)),
                             pop(d)])

    def _marked(self, rows):
        """`rows` with a `cld` in front of each and one after, in a program that puts rsp
        where nothing says (THE STACK, above)."""
        if not self.moves:
            return rows
        return [x for r in rows for x in (special("cld"), r)] + [special("cld")]

    def _sp(self, rng, bits, d):
        """rsp moved, and words stored and read back off it and off rbp. In a frame rsp
        is between 0x20 and 0x40 below rbp wherever a block starts, and where it is in
        there may be known or not; without one it goes back where it was."""
        regs = list(self.dst)
        rng.shuffle(regs)
        t, keep = regs[:2]              # what the last move back is made with, if any
        free = [x for x in regs[2:]] or [d]
        lo, hi = (-0x40, -0x20) if self.framed else (-8, -8)
        out, depth, saved = [], 0, None

        def some(r):
            """0, 8, 16 or 24 in `r`, by a value or by a constant."""
            if rng.random() < 0.35:
                k = 8 * rng.randint(0, 3)
                return [mov(32, r, ("i", k)) if rng.random() < 0.5 else
                        mov(64, r, ("i", k))], k, k
            return [mov(64, r, rng.choice(self.src)),
                    alu("and", rng.choice((32, 64)), r, ("i", 0x18))], 0, 24
        if not self.framed:
            # The copy that puts it back, or the amount that does.
            if rng.random() < 0.5:
                out, saved = [mov(64, keep, SP)], "copy"
            else:
                make, _a, b = some(keep)
                out, saved = make + [alu("sub", 64, SP, keep)], "sum"
                lo -= b
        for _ in range(rng.randint(2, 7)):
            kind = _pick(rng, (3, "push"), (3, "pop"), (4, "store"), (4, "load"),
                         (1.5, "imm"), (2.5, "reg"), (0.6, "align"), (1, "addr"),
                         (0.4, "flags"), (0.5, "swap"), (3, "bp"), (3, "bpl"))
            top = -hi // 8 - 1              # words over rsp that are the program's own
            s, e = rng.choice(self.src), rng.choice(free)
            if kind == "push":
                out.append(rng.choice((push(s), push(s), pushi(rng.randint(-99, 99)))))
                lo, hi, depth = lo - 8, hi - 8, depth + 1
            elif kind == "pop" and depth:
                out.append(pop(e))
                lo, hi, depth = lo + 8, hi + 8, depth - 1
            elif kind in ("store", "load", "swap", "addr") and top > 0:
                m = Mem(SP, None, 1, 8 * rng.randint(0, min(top, 6) - 1))
                if kind == "addr":
                    out += [mov(64, e, SP) if not m.disp else lea(64, e, m)]
                    m = Mem(e, None, 1, 0)
                    kind = rng.choice(("store", "load", ""))
                if kind:
                    out.append(mov(64, m, s) if kind == "store" else xchgm(m, e)
                               if kind == "swap" else mov(64, e, m))
            elif kind == "imm" and (self.framed or saved == "copy"):
                out.append(alu("sub", 64, SP, ("i", 8 * rng.randint(1, 4))))
                lo, hi = lo - 32, hi - 8
            elif kind == "reg" and (self.framed or saved == "copy"):
                make, a, b = some(t)
                up = rng.random() < 0.4 and hi + b <= -16
                out += make + [alu("add" if up else "sub", 64, SP, t)]
                lo, hi = (lo + a, hi + b) if up else (lo - b, hi - a)
                depth = 0
            elif kind == "align" and (self.framed or saved == "copy"):
                out.append(alu("and", 64, SP, ("i", -16)))
                lo, depth = lo - 8, 0
            elif kind == "flags" and (self.framed or saved == "copy"):
                out.append(special("pushfq"))
                lo, hi = lo - 8, hi - 8
            elif kind in ("bp", "bpl") and self.framed:
                m = Mem(BP, None, 1, -8 * rng.randint(1, 12))
                out.append(mov(64, m, s) if kind == "bp" else mov(64, e, m))
        if saved == "copy":
            out.append(mov(64, SP, keep))
        elif saved == "sum":
            if depth:
                out.append(alu("add", 64, SP, ("i", 8 * depth)))
            out.append(alu("add", 64, SP, keep))
        else:
            at, how = rng.choice((0x20, 0x20, 0x20, 0x28, 0x30, 0x40)), rng.random()
            if how < 0.5:
                out.append(lea(64, SP, Mem(BP, None, 1, -at)))
            else:
                out.append(lea(64, keep, Mem(BP, None, 1, -0x40)))
                if how < 0.8:
                    make, _a, _b = some(t)
                    out += make + [alu("add", 64, keep, t)]
                out.append(mov(64, SP, keep))
        return self._marked(out)


def program(rng, slots, mem=True, blocks=None, nested=False) -> list:
    """One function, a list of (bytes, text), as `irfuzz._gen_function` and
    `_gen_nested` make them for arm64: forward branches from anywhere to anywhere ahead,
    and back edges that count down registers nothing else writes, into loops with one
    entry. `blocks` is how many, 1 for straight code."""
    framed, moves = rng.random() < 0.6, rng.random() < 0.4
    # What the latches count in: rcx is `loop`'s, and then nothing else writes it.
    ctr = CX if rng.random() < 0.25 else CTR
    loops, out = {}, None           # latch -> (header, counter)
    if nested:
        h2 = rng.randint(1, 2)
        h1 = h2 + rng.randint(1, 2)
        l1 = h1 + rng.randint(1, 2)
        l2 = l1 + rng.randint(1, 2)
        n = l2 + 4
        loops = {l1: (h1, ctr), l2: (h2, CTR2)}
        out = rng.randint(h1, l1 - 1)
    else:
        n = blocks or rng.randint(3, 7)
        if n >= 4 and rng.random() < 0.5:
            h1 = h2 = rng.randint(1, n - 2)
            loops = {rng.randint(h1, n - 2): (h1, ctr)}
    dst = tuple(r for r in DST if r not in [c for _h, c in loops.values()])
    g = Gen(rng, mem, framed, slots, dst,
            [c for _h, c in loops.values()], moves)
    body = [[r for _ in range(rng.randint(4, 12) if n == 1 else rng.randint(1, 3))
             for r in g.one()] for _ in range(n)]
    if nested and mem:
        body[n - 2] = [mov(64, field(8 * i), rng.choice(dst)) for i in range(1, 5)
                       if rng.random() < 0.6] + body[n - 2]
    heads = {h: latch for latch, (h, _c) in loops.items()}

    def allowed(b):
        """Where block `b` may branch: past no header into a loop."""
        if nested:
            a_, t_, f_ = n - 3, n - 2, n - 1
            if b == out:
                return [t_]
            if b == a_:
                return [f_]
            if b < h2:
                return list(range(b + 1, h2 + 1))
            if b < h1:
                return list(range(b + 1, h1 + 1)) + [a_, f_]
            return [x for x in range(b + 1, n) if x != t_]
        hi = h1 if loops and b < h1 else n - 1
        return list(range(b + 1, hi + 1))

    rows, labels = [], {}
    if framed:
        rows += [push(BP), mov(64, BP, SP), alu("sub", 64, SP, ("i", 0x20))]
    # Every register the program writes starts as a field, which the text can say.
    for i, r in enumerate(dst + (() if nested or loops else (CTR,))):
        rows.append(mov(64, r, field(8 + 8 * (i % 4))) if i < 4 else
                    mov(64, r, field(0x40)))
    for i, x in enumerate(FDST):
        rows.append(fmov(x, field(0x48 + 8 * (i % 3))))
    if framed:
        rows += [mov(64, Mem(BP, None, 1, d), rng.choice(SRC)) for d in LOCALS]
    for h, latch in heads.items():
        start = [mov(32, loops[latch][1], ("i", rng.randint(2, 4)))]
        if nested and h == h1:
            body[h2] = start + body[h2]
        else:
            rows += start
    for b in range(n):
        labels[b] = len(rows)
        rows += [special("cld")] if moves else []
        rows += body[b]
        if b == n - 1:
            break
        if b in loops:
            h, c = loops[b]
            if c == CX and rng.random() < 0.7:
                mn = rng.choice(("loop", "loop", "loop", "loope", "loopne"))
                rows += (g.branch(rng)[0] if mn != "loop" else []) + counted(
                    mn, h, rng.random() < 0.3)
                continue
            rows += [unary("dec", 64, c)] if rng.random() < 0.5 else [
                alu("sub", 64, c, ("i", 1))]
            if rng.random() < 0.5:
                rows.append(test(64, c, c))
            rows.append((jcc("ne"), h))
            continue
        kind = rng.choice(("fall", "fall", "jcc", "jcc", "jcc", "jmp"))
        if nested and b == n - 3:
            kind = "jmp"
        elif nested and b == n - 2:
            kind = "fall"
        elif b == out:
            kind = "jcc"
        if kind == "jcc":
            before, cc = g.branch(rng)
            rows += before
            to = rng.choice(allowed(b))
            if rng.random() < 0.12:         # a jump on rcx, which may take one off it
                mn = rng.choice(list(COUNTED) if CX in dst else ("jrcxz",))
                rows += counted(mn, to, rng.random() < 0.3)
                continue
            if before and "comisd" in before[0][1] and rng.random() < 0.5:
                rows.append((jcc("p"), rng.choice(allowed(b))))
            j, op, mn = jcc(cc)
            rows.append(((j, b"\xf2" + op, "bnd " + mn) if rng.random() < 0.1 else
                         (j, op, mn), to))
        elif kind == "jmp" and allowed(b):
            rows.append((("j", b"\xf2\xe9", "bnd jmp") if rng.random() < 0.1 else JMP,
                         rng.choice(allowed(b))))
    # What it computed, in the second object, so that each value is a line of the text.
    for i, r in enumerate(dst):
        if r != AX and rng.random() < 0.8:
            rows.append(mov(64, field(8 + 8 * i, 9), r))
    for i, x in enumerate(FDST):
        if rng.random() < 0.7:
            rows.append(fmov(field(8 + 8 * (12 + i), 9), x))
    if framed:
        rows += [special("leave")] if moves and rng.random() < 0.3 else [
            mov(64, SP, BP), pop(BP)]
    rows.append(special("repz ret") if rng.random() < 0.1 else plain("ret"))
    return assemble(rows, labels)


def assemble(rows, labels) -> list:
    """`rows` with the jumps' displacements filled in, all of 32 bits but a counted
    jump's (`counted`), whose target is a number of rows ahead."""
    at, starts = 0, []
    for r in rows:
        starts.append(at)
        at += (len(r[0][1]) + (4 if r[0][0] == "j" else 1) if type(r[0]) is tuple
               else len(r[0]))
    out = []
    for i, (r, here) in enumerate(zip(rows, starts)):
        if type(r[0]) is tuple:
            (kind, op, mn), to = r
            if kind == "j8":
                t = starts[i + to]
                out.append((op + struct.pack("<b", t - here - len(op) - 1),
                            f"{mn} {CODE + t:#x}"))
                continue
            t = starts[i + to[1] if type(to) is tuple else labels[to]]
            out.append((op + struct.pack("<i", t - here - len(op) - 4),
                        f"{mn} {CODE + t:#x}"))
        else:
            out.append(r)
    return out


def _same_text(got, want):
    """Whether capstone's text is the one meant. It gives some immediates a sign and
    some none, which is a spelling and not another number."""
    a, _, x = got.rpartition(", ")
    b, _, y = want.rpartition(", ")
    if a != b or "[" in x + y or not (x + y).replace("-", "").isalnum():
        return got == want
    first = a.split(" ", 1)[-1].split(",")[0]
    bits = next((n for n, t in NAMES.items() if first in t), None) or next(
        (n for n, t in SIZE.items() if first.startswith(t + " ")), 64)
    try:
        return not (int(x, 0) - int(y, 0)) % (1 << bits)
    except ValueError:
        return got == want


def decoded(prog) -> list:
    """The program as capstone reads it, checked against what each instruction was meant
    to be: a wrong encoding would test another instruction and pass."""
    from capstone import CS_ARCH_X86, CS_MODE_64, Cs
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    rows = [(i.address, i.mnemonic, i.op_str) for i in
            md.disasm(b"".join(r[0] for r in prog), CODE)]
    for (a, mn, op), (_code, text) in zip(rows, prog):
        if not _same_text(f"{mn} {op}".rstrip(), text):
            raise ValueError(f"encoded {text!r}, which decodes as {mn} {op}")
    if len(rows) != len(prog):
        raise ValueError(f"{len(prog)} instructions decode as {len(rows)}")
    return rows


# -- the text, run --------------------------------------------------------------------

class Undecidable(Exception):
    """The printed text does not say enough to decide this trial."""


class Wrong(Exception):
    """The printed text says of the stack what the CPU does not."""


_LEX = re.compile(r"\s*(?:(\d+\.\d+(?:e[-+]?\d+)?)|(0x[0-9a-fA-F]+|\d+)"
                  r"|([A-Za-z_$][\w$]*)"
                  r"|(u<=|u>=|u<|u>|>>>|<<|>>|~/|<=|>=|==|!=|&&|\|\|"
                  r"|[-+*/%&|^~!<>?:().,\[\]]))")
_LEVEL = {"||": 1, "&&": 2, "==": 3, "!=": 3, "<": 4, "<=": 4, ">": 4, ">=": 4,
          "u<": 4, "u<=": 4, "u>": 4, "u>=": 4, "|": 5, "^": 6, "&": 7, "<<": 8,
          ">>": 8, ">>>": 8, "+": 9, "-": 9, "*": 10, "/": 10, "~/": 10, "%": 10}


@functools.lru_cache(65536)
def parse(text: str):
    """The printed expression as a tree, by Dart's precedence."""
    toks, at = [], 0
    text = text.strip()
    while at < len(text):
        m = _LEX.match(text, at)
        # `u<` is one word only between two operands: `tmpu < 3` never prints.
        if m is None or not m.group().strip():
            raise Undecidable(f"not an expression: {text!r}")
        toks.append(m.groups())
        at = m.end()
    pos = [0]

    def peek():
        t = toks[pos[0]] if pos[0] < len(toks) else None
        if t and t[2] == "u" and pos[0] + 1 < len(toks) and toks[pos[0] + 1][3] in (
                "<", "<=", ">", ">="):
            return "u" + toks[pos[0] + 1][3], 2
        return (t[3] if t else None), 1

    def eat(want):
        t, n = peek()
        if t != want:
            raise Undecidable(f"expected {want!r} in {text!r}")
        pos[0] += n

    def primary():
        if pos[0] >= len(toks):
            raise Undecidable(f"cut short: {text!r}")
        f, n, name, op = toks[pos[0]]
        pos[0] += 1
        if f:
            e = ("num", float(f))
        elif n:
            e = ("num", int(n, 0))
        elif name == "isNaN" and peek()[0] == "(":
            eat("(")
            e = ("call", tern(), "isNaN", ())
            eat(")")
        elif name:
            e = ("name", name)
        elif op == "(":
            e = tern()
            eat(")")
        elif op == "-":
            return ("neg", primary())
        elif op == "~":
            return ("inv", primary())
        elif op == "!":
            return ("not", primary())
        else:
            raise Undecidable(f"unexpected {op!r} in {text!r}")
        while peek()[0] == ".":
            pos[0] += 1
            member = toks[pos[0]][2] if pos[0] < len(toks) else None
            pos[0] += 1
            if member is None:
                raise Undecidable(f"no member in {text!r}")
            if peek()[0] == "(":
                eat("(")
                args = []
                while peek()[0] != ")":
                    args.append(tern())
                    if peek()[0] == ",":
                        eat(",")
                eat(")")
                e = ("call", e, member, tuple(args))
            else:
                e = ("field", e, member)
        if peek()[0] in ("(", "["):
            raise Undecidable(f"a call or an element: {text!r}")
        return e

    def binary(level):
        e = primary()
        while True:
            op, n = peek()
            lv = _LEVEL.get(op, 0)
            if lv < level or not lv:
                return e
            pos[0] += n
            e = ("bin", op, e, binary(lv + 1))

    def tern():
        c = binary(1)
        if peek()[0] != "?":
            return c
        eat("?")
        a = tern()
        eat(":")
        return ("tern", c, a, tern())
    e = tern()
    if pos[0] != len(toks):
        raise Undecidable(f"more after the expression: {text!r}")
    return e


def s64(v):
    v &= M64
    return v - (1 << 64) if v >> 63 else v


def bits_of(v):
    """The 64 bits a value is in the machine."""
    if isinstance(v, float):
        return struct.unpack("<Q", struct.pack("<d", v))[0]
    return int(v) & M64


_FIELD = re.compile(r"field(1|2|)_0x([0-9a-f]+)$")
_TAGS = {"tags": (0, 64)}


class State:
    """One run of a printed body: names, and memory a byte at a time, None for a byte
    the text no longer says."""

    def __init__(self, env, mem, widths, seen=()):
        self.env, self.mem, self.widths = env, mem, widths
        #: what the CPU had at each `cld`: (rsp, what SP is there, the stack's bytes)
        self.seen, self.at, self.stored = seen, -1, {}

    def mark(self):
        """The next `cld`: SP and the stack as the CPU had them there. A store through
        the stack the text made since the last one has to be one the CPU made."""
        self.at += 1
        if self.at >= len(self.seen):
            raise Undecidable("the text ran past the CPU")
        rsp, sp, stack = self.seen[self.at]
        for a, b in self.stored.items():
            if b is not None and stack[a - STACK] != b:
                raise Wrong(f"stack {a - self.widths['sp']:#x}: text {b:#x} cpu "
                            f"{stack[a - STACK]:#x} at cld {self.at}")
        self.stored.clear()
        self.env["SP"] = sp
        self.env.setdefault("rsp", rsp)
        self.mem.update((STACK + i, b) for i, b in enumerate(stack))

    def place(self, e):
        """(address, bits, kind) of a field expression."""
        m = _FIELD.match(e[2])
        if m is None:
            raise Undecidable(f"field {e[2]}")
        base = self.value(e[1])
        if not isinstance(base, int):
            raise Undecidable("a base that is no address")
        frame = _on_frame(e[1])
        at = (base + int(m.group(2), 16) - (0 if frame else 1)) & M64
        bits, kind = self.widths.get(at, (None, None))
        if m.group(1):
            bits = 8 * int(m.group(1))
            kind = "i"
        if bits is None or not frame and not base & 1 and not (
                STACK <= base < STACK + 0x1000):
            raise Undecidable(f"no field at {at:#x}")
        return at, bits, kind

    def value(self, e):
        k = e[0]
        if k == "num":
            return e[1] if isinstance(e[1], float) else s64(e[1])
        if k == "name":
            v = self.env.get(e[1])
            if v is None:
                raise Undecidable(f"{e[1]} is not known")
            if e[1] == "rsp" and self.at >= 0 and v not in (
                    s[0] for s in self.seen[self.at:self.at + 2]):
                raise Wrong(f"rsp: text {v:#x} cpu {self.seen[self.at][0]:#x} at cld "
                            f"{self.at}")
            return v
        if k == "neg":
            v = self.value(e[1])
            return -v if isinstance(v, float) else s64(-v)
        if k == "inv":
            return s64(~self.integer(e[1]))
        if k == "not":
            return not self.truth(e[1])
        if k == "tern":
            return self.value(e[2] if self.truth(e[1]) else e[3])
        if k == "field":
            at, bits, kind = self.place(e)
            got = [self.mem.get(at + i) for i in range(bits // 8)]
            if None in got:
                raise Undecidable(f"memory at {at:#x} is not known")
            raw = bytes(got)
            return struct.unpack("<d", raw)[0] if kind == "d" else s64(
                int.from_bytes(raw, "little"))
        if k == "call":
            return self.method(e)
        return self.binary(e)

    def method(self, e):
        _k, of, name, args = e
        v = self.value(of)
        if name in ("toSigned", "toUnsigned") and len(args) == 1:
            n = self.integer(args[0])
            v = int(v) & (1 << n) - 1
            return s64(v) if name == "toUnsigned" else v - (v >> n - 1 << n)
        if args:
            raise Undecidable(f"method {name}")
        if name == "toDouble" and isinstance(v, int):
            return float(v)
        if name == "abs" and isinstance(v, float):
            return abs(v)
        if name == "sqrt" and isinstance(v, float):
            return math.nan if v < 0 else math.sqrt(v)
        if name == "isNaN" and isinstance(v, float):
            return v != v
        raise Undecidable(f"method {name}")

    def integer(self, e):
        v = self.value(e)
        if isinstance(v, float):
            raise Undecidable("a double where a number is meant")
        return int(v)

    def truth(self, e):
        v = self.value(e)
        if type(v) is not bool:
            raise Undecidable("a condition that is no bool")
        return v

    def binary(self, e):
        _k, op, a, b = e
        if op == "&&":
            return self.truth(a) and self.truth(b)
        if op == "||":
            return self.truth(a) or self.truth(b)
        x, y = self.value(a), self.value(b)
        if isinstance(x, float) or isinstance(y, float):
            return self.double(op, x, y, a, b)
        x, y = int(x), int(y)
        if op[0] == "u":
            x, y, op = x & M64, y & M64, op[1:]
        order = {"==": x == y, "!=": x != y, "<": x < y, "<=": x <= y, ">": x > y,
                 ">=": x >= y}
        if op in order:
            return order[op]
        if op in ("+", "-", "*", "&", "|", "^"):
            return s64({"+": x + y, "-": x - y, "*": x * y, "&": x & y, "|": x | y,
                        "^": x ^ y}[op])
        if op in ("<<", ">>", ">>>"):
            if y < 0:
                raise Undecidable("a negative shift")
            if y > 63:                      # Dart shifts everything out
                return -1 if op == ">>" and x < 0 else 0
            return s64(x << y if op == "<<" else x >> y if op == ">>" else (x & M64) >> y)
        if not y:
            raise Undecidable("a division by zero")
        if op == "~/":
            return s64(abs(x) // abs(y) * (1 if (x < 0) == (y < 0) else -1))
        if op == "%":
            return x % abs(y)
        raise Undecidable(f"operator {op}")

    def double(self, op, x, y, a, b):
        # A literal 0 beside a double is the double zero, which fcmp compares with.
        for v, e in ((x, a), (y, b)):
            if not isinstance(v, float) and e[0] != "num":
                raise Undecidable("a double and a number")
        x, y = float(x), float(y)
        order = {"==": x == y, "!=": x != y, "<": x < y, "<=": x <= y, ">": x > y,
                 ">=": x >= y}
        if op in order:
            return order[op]
        try:
            if op == "/":
                if y == 0:
                    return math.nan if x == 0 or x != x else math.copysign(
                        math.inf, x) * math.copysign(1, y)
                return x / y
            return {"+": x + y, "-": x - y, "*": x * y}[op]
        except KeyError:
            raise Undecidable(f"operator {op} of doubles") from None

    # -- statements ------------------------------------------------------------------

    def forget(self, name):
        self.env.pop(name, None)

    def assign(self, lhs, op, text):
        if op:
            text = f"{lhs} {op} ({text})"
        try:
            v = self.value(parse(text))
        except Undecidable:
            v = None
        e = parse(lhs)
        if e[0] == "name":
            if v is None:
                self.forget(lhs)
            else:
                self.env[lhs] = v
            return
        try:
            at, bits, kind = self.place(e)
        except Undecidable:
            self.mem.clear()                # it may be any of them
            return
        raw = None if v is None else bits_of(v).to_bytes(8, "little")
        for i in range(bits // 8):
            self.mem[at + i] = None if raw is None else raw[i]
            if STACK <= at < STACK + 0x1000:
                self.stored[at + i] = self.mem[at + i]


def _on_frame(e):
    """Whether an address stands on FP or SP, whose slots have no tag in their offset."""
    if e[0] == "bin" and e[1] in "+-":
        return _on_frame(e[2])
    return e[0] == "name" and e[1] in ("FP", "SP", "THR")


_LHS = r"[A-Za-z_][\w$]*|\(?[A-Za-z_][^=;]*?\)?\.field\w*"
_SET = re.compile(rf"(?:var |final )?({_LHS}) (<<|>>>|>>|~/|[-+*/&|^])?= (.+);$")
_DECL = re.compile(r"(?:var|final) (\w+);$")
_RET = re.compile(r"return(?: (.+))?;$")
_STEP = 400


def run_body(lines, st, defs):
    """Run a printed body; ("return", text or None) of the one it reached. `defs` says
    what a line that is an instruction writes: (registers, whether memory too). Its
    "raw", where it has one, runs such a line itself, and says whether it did."""
    from irfuzz import _flatten, _parse_stmts, _Undecidable
    count = [0]

    def gen():
        count[0] += 1
        return f"#{count[0]}"

    def fix(seq):
        return [("if", fix(s[2]), (s[1], fix(s[3]))) if s[0] == "if" else
                ("loop", fix(s[1]), None) if s[0] == "loop" else s for s in seq]
    ops = []
    try:
        tree, _i = _parse_stmts(lines, 0, False)
        _flatten(fix(tree), ops, None, None, gen)
    except _Undecidable as ex:
        raise Undecidable(str(ex)) from None
    labels = {a: i for i, (kind, a, _b) in enumerate(ops) if kind == "label"}
    pc, left = 0, _STEP * max(len(ops), 1)
    while pc < len(ops):
        left -= 1
        if left < 0:
            raise Undecidable("the printed body did not end")
        kind, a, b = ops[pc]
        pc += 1
        if kind == "label":
            continue
        if kind in ("jz", "jnz"):
            if st.truth(parse(a)) != (kind == "jnz"):
                continue
            a, kind = b, "jump"
        if kind == "jump":
            if a not in labels:
                raise Undecidable(f"no label {a}")
            pc = labels[a]
            continue
        s = a.split("   //")[0].rstrip()
        m = _RET.match(s)
        if m:
            return m.group(1)
        m = _DECL.match(s)
        if m:
            st.forget(m.group(1))
            continue
        m = _SET.match(s)
        if m:
            st.assign(*m.groups())
            continue
        if "raw" in defs and defs["raw"](st, a):
            continue
        if s not in defs:
            raise Undecidable(f"statement {s!r}")
        if s == "cld":
            st.mark()
            continue
        regs, memory = defs[s]
        for r in regs:
            st.forget(r)
        if memory:
            st.mem.clear()
    raise Undecidable("the body ran off its end")


# -- the oracle -----------------------------------------------------------------------

def _slots():
    """Where a release's thread keeps null, true and false, by name."""
    from jadart.vmstubs import X64_THREAD, X64_THREAD_NAMES
    return dict(zip(X64_THREAD_NAMES, X64_THREAD["3.12.2"][0]))


class Oracle:
    """The CPU and the lifter, for programs of the shape `program` makes."""

    def __init__(self):
        import capstone
        import unicorn
        from unicorn import x86_const as x
        self.x, self.unicorn = x, unicorn
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.md.detail = True
        self.regs = {r: getattr(x, "UC_X86_REG_" + r.upper()) for r in R64}
        self.slots = _slots()
        widths = {OBJ + o: w for o, w in FIELDS.items()}
        widths.update({OUT + o: w for o, w in {**RESULTS, **FRESULTS}.items()})
        self.sp = STACK + 0x800
        for d in range(-0x200, 0x10, 8):
            widths[self.sp + d] = (64, "i")
        widths["sp"] = self.sp
        self.widths = widths

    def lift(self, prog, rows=None):
        """The printed body of `prog`."""
        from jadart import expr
        from jadart.disasm import Annotated
        rows = rows or decoded(prog)
        ann = Annotated((a, mn, op, "") for a, mn, op in rows)
        ann.thread_slots = _Thread(self.slots)
        ann.end = rows[-1][0] + len(prog[-1][0])
        ann.ecx = frozenset(a for (a, _m, _o), r in zip(rows, prog)
                            if r[0][:1] == b"\x67")
        return expr.lift_function(ann, {}, arch="x64", mono=None, indent="  ", depth=0)

    def defs(self, prog):
        """{an instruction's text: (the registers it writes, whether memory)}."""
        out = {}
        for ins in self.md.disasm(b"".join(r[0] for r in prog), CODE):
            _r, w = ins.regs_access()
            names = set()
            for r in w:
                n = ins.reg_name(r)
                for table in (R64, R32, R16, R8):
                    if n in table:
                        names.add(R64[table.index(n)])
                if n[:3] == "xmm":
                    names.add(n)
            text = f"{ins.mnemonic} {ins.op_str}".rstrip()
            out[text] = (names, ins.op_str.split(",")[0].endswith("]")
                         and ins.mnemonic not in ("cmp", "test", "bt"))
        return out

    def trial(self, prog, rng):
        """(the registers and memory a run starts with, as the text may name them; the
        CPU after it; and what it had at each `cld`), or None where it did not return."""
        x = self.x
        mu = self.unicorn.Uc(self.unicorn.UC_ARCH_X86, self.unicorn.UC_MODE_64)
        for base, size in ((CODE, 0x4000), (OBJ, 0x20000), (STACK, 0x1000), (THR, 0x2000),
                           (NULL, 0x1000)):
            mu.mem_map(base, size)
        code = b"".join(r[0] for r in prog)
        mu.mem_write(CODE, code)
        near = [0, 1, -1, 2, 1 << 31, (1 << 31) - 1, -(1 << 31), 1 << 32, 1 << 63,
                (1 << 63) - 1, 1 << 30, 0xFFFFFFFF, 0x80, 0x7F, 0xFF, 0x8000, 0xFFFF]

        def number():
            k = rng.random()
            v = (rng.getrandbits(64) if k < 0.4 else rng.getrandbits(8) - 100 if k < 0.7
                 else rng.choice(near) + rng.randint(-1, 1))
            return v & M64

        def double():
            k = rng.random()
            return (rng.choice((0.0, -0.0, 1.0, math.nan, math.inf, -math.inf, 1e300))
                    if k < 0.35 else float(rng.randint(-5, 5)) if k < 0.6
                    else rng.uniform(-1e6, 1e6))
        # Values that are often equal, so that a compare goes both ways.
        few = [number() for _ in range(4)]
        env, mem = {}, {}
        for r in R64:
            env[r] = few[rng.randrange(4)] if rng.random() < 0.4 else number()
        env.update(rdi=OBJ + 1, r9=OUT + 1, r14=THR, rsp=self.sp, r15=0)
        for off, (bits, kind) in FIELDS.items():
            raw = (struct.pack("<d", double()) if kind == "d" else
                   (few[rng.randrange(4)] if rng.random() < 0.4 else number())
                   .to_bytes(8, "little")[:bits // 8])
            for i, b in enumerate(raw):
                mem[OBJ + off + i] = b
        for at in range(OBJ, OBJ + 0x80):
            mem.setdefault(at, 0)
        mu.mem_write(OBJ, bytes(mem[OBJ + i] for i in range(0x80)))
        for name, at in (("null", 0), ("true", 0x20), ("false", 0x30)):
            mu.mem_write(THR + self.slots[name], struct.pack("<Q", NULL + 1 + at))
        end = CODE + 0x3F00
        mu.mem_write(self.sp, struct.pack("<Q", end))
        for r, v in env.items():
            mu.reg_write(self.regs[r], v)
        fenv = {f"xmm{i}": double() for i in range(8)}
        for r, v in fenv.items():
            mu.reg_write(getattr(x, "UC_X86_REG_" + r.upper()), bits_of(v))
        seen, at = [], CODE
        marks = set()
        above = 0 if any(_MOVES_SP.match(r[1]) for r in prog) else 8
        for byte, text in prog:
            if text == "cld":
                marks.add(at)
            at += len(byte)

        def passed(_mu, a, _n, _d):
            if a in marks:
                rsp = mu.reg_read(self.regs["rsp"])
                seen.append((rsp, rsp + above, bytes(mu.mem_read(STACK, 0x1000))))
        if marks:
            mu.hook_add(self.unicorn.UC_HOOK_CODE, passed)
        try:
            mu.emu_start(CODE, end, count=4000)
        except self.unicorn.UcError:
            return None
        if mu.reg_read(x.UC_X86_REG_RIP) != end:
            return None
        names = {R64[r]: s64(env[R64[r]]) for r in SRC + (DI, 9)}
        names.update({f"xmm{i}": fenv[f"xmm{i}"] for i in FSRC})
        names.update(FP=self.sp - 8, SP=self.sp - 8, THR=THR, null=NULL + 1,
                     true=NULL + 0x21, false=NULL + 0x31)
        return names, mem, mu, seen

    def score(self, prog, body, trials, rng, tally):
        """The first value the text has and the CPU does not, as a message, or None."""
        lines, defs = [ln.strip() for ln in body], self.defs(prog)
        for _ in range(trials):
            got = self.trial(prog, rng)
            if got is None:
                tally["unended"] += 1
                continue
            env, mem, mu, seen = got
            st = State(env, dict(mem), self.widths, seen)
            first = {k: v for k, v in env.items()}
            try:
                ret = run_body(lines, st, defs)
            except Wrong as ex:
                return str(ex)
            except Undecidable as ex:
                tally["undecidable"] += 1
                tally["why"][re.sub(r"0x[0-9a-f]+|\d+", "N", str(ex))[:60]] += 1
                continue
            tally["runs"] += 1

            def say(what, a, b, first=first, mem=mem):
                held = {o: bytes(mem[OBJ + o + i] for i in range(n // 8))
                        for o, (n, _k) in FIELDS.items()}
                return (f"{what}: text {a} cpu {b}\n  in "
                        + " ".join(f"{k}={v}" for k, v in first.items())
                        + "\n  object "
                        + " ".join(f"{o:#x}={int.from_bytes(v, 'little'):#x}"
                                   for o, v in held.items()))
            if ret is not None:
                try:
                    v = st.value(parse(ret))
                except Wrong as ex:
                    return str(ex)
                except Undecidable:
                    tally["unknown"] += 1
                else:
                    want = (mu.reg_read(self.x.UC_X86_REG_XMM0) & M64
                            if isinstance(v, float) else mu.reg_read(self.regs["rax"]))
                    tally["values"] += 1
                    if not same(v, want):
                        return say(f"return {ret}", hex(bits_of(v)), hex(want))
            for base, table in ((OBJ, FIELDS), (OUT, {**RESULTS, **FRESULTS})):
                for off, (bits, kind) in table.items():
                    raw = [st.mem.get(base + off + i) for i in range(bits // 8)]
                    if None in raw:
                        tally["unknown"] += (base + off) in st.mem
                        continue
                    want = bytes(mu.mem_read(base + off, bits // 8))
                    tally["values"] += 1
                    if bytes(raw) != want and not (kind == "d" and _nan(bytes(raw))
                                                   and _nan(want)):
                        return say(f"field {off:#x} of {'rdi' if base == OBJ else 'r9'}",
                                   bytes(raw)[::-1].hex(), want[::-1].hex())
        return None


class _Thread:
    """What x64lift reads of `Annotated.thread_slots`: what the thread holds."""

    stack_limit = so_nofpu = so_fpu = -1

    def __init__(self, x64):
        self.x64 = x64

    def __getattr__(self, _name):
        return None


def _nan(raw):
    v = struct.unpack("<d", raw)[0]
    return v != v


def same(v, want):
    if isinstance(v, float) and v != v:
        return _nan(struct.pack("<Q", want))
    return bits_of(v) == want


def case(seed, index, mode="cfgmem", nested=False, slots=None):
    """The program that is case `index` of `seed`, each with a generator of its own so
    that one can be named without the ones before it."""
    rng = random.Random(f"{seed}/{index}")
    return program(rng, slots or _slots(), mem=mode != "cfg",
                   blocks=1 if mode == "straight" else None, nested=nested)


def run(count, trials, seed, mode="straight", nested=False, verbose=False,
        progs=None) -> int:
    """Fuzz `count` programs. Prints the first mismatches and a count; 1 where any."""
    try:
        oracle = Oracle()
    except ImportError as ex:
        print(f"SKIP: {ex.name} is not installed (pip install unicorn capstone)")
        return 0
    kept = collections.Counter()
    tally = {"runs": 0, "values": 0, "unknown": 0, "undecidable": 0, "unended": 0,
             "why": collections.Counter()}
    bad = lines = 0
    for index in range(len(progs) if progs else count):
        prog = progs[index] if progs else case(seed, index, mode, nested, oracle.slots)
        body = oracle.lift(prog)
        text = {r[1] for r in prog} - {"cld"}
        kept.update(s.split()[0] for s in (ln.strip().split("   //")[0] for ln in body)
                    if s in text)
        lines += sum(ln.strip() != "cld" for ln in body)
        got = oracle.score(prog, body, trials, random.Random(f"{seed}/{index}/t"), tally)
        if got:
            bad += 1
            if bad <= 5:
                print(f"MISMATCH x64 {mode}{' nested' if nested else ''} seed {seed} "
                      f"case {index}, {got}")
                for a, mn, op in decoded(prog):
                    print(f"    {a - CODE:#06x}  {mn} {op}")
                print("  lifted:")
                for ln in body:
                    print(f"    {ln}")
        elif verbose:
            print(f"  ok  case {index}, {len(prog)} instructions")
    print(f"\nx64 {mode}{' nested' if nested else ''}, seed {seed}: "
          f"{len(progs) if progs else count} programs, {tally['runs']} runs of the "
          f"printed text, {tally['values']} values compared ({tally['unknown']} the text "
          f"left unknown), {tally['undecidable']} runs undecidable, "
          f"{sum(kept.values())} of {lines} lines kept as instructions, {bad} mismatches")
    if verbose:
        print("  kept: " + ", ".join(f"{mn} {n}" for mn, n in kept.most_common(30)))
        for why, n in tally["why"].most_common(12):
            print(f"  {n:6}  {why}")
    return 1 if bad else 0
