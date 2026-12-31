"""Translates x86_64 rows into the three operand rows expr.py lifts (#589).

expr.py reads one machine: three operand arithmetic, loads and stores apart from it, flags
a compare sets and a branch reads, and null, the heap base and the dispatch table in
registers. All its rules about wrong values are written against that machine. This module
rewrites each x86_64 instruction into rows of that shape that do exactly what the
instruction does, and the lifter runs on those. The result is renamed, so a body reads
`rax` and `rdi`, and an instruction that stays raw prints as x86_64 wrote it.

The rows use arm64's spelling and register names, which say nothing about the binary: x0
here is rax, and `X64_REG` is the whole mapping.

The rule is the lifter's: an unknown is fine and a wrong value never is. A row is written
only where it computes what the instruction computes, for every input. Anything else
becomes an `asm` row, which prints as the machine wrote it and names every register the
instruction may write, or `stasm` where it may write memory as well. A mnemonic this
module does not know is taken to write every register and any memory.

Flags. x86_64 sets them on nearly every arithmetic instruction and reads few. Each reader,
`jcc`, `setcc` and `cmovcc`, is traced back to the one instruction whose flags reach it on
every path (`_flow`), and only then does that instruction write a flag row. Where two
reach it, a call is in between, or the setter leaves the flag undefined or in a form the
lifter cannot read, a `flags` row drops what is known and the condition prints as `?`.

The stack. `call` pushes the return address and `push rbp` one word more, where arm64
pushes FP and LR as a pair. SP in these rows is where arm64's would be: rsp in a frame,
and rsp + 8, past the return address, before one is built (`_flow`). So an incoming stack
argument is at FP + 0x10 and an outgoing one at SP, where the lifter looks for them. The
exception is a function that sets rsp to something other than a constant offset while it
has no frame: there SP is rsp throughout.

Addresses. The lifter steps from a row to the next by four. The rows are numbered that way
from BASE, which no pc_offset reaches, and `Rows.real` says which instruction each one
came from. Labels and jumps are turned back in the text.
"""
from __future__ import annotations

import copy
import functools
import re

from .cfg import _LEAVES, _X64_COUNT, TRAPS, _bare

#: Where the rows of a function are numbered from. It is past any pc_offset an image has,
#: so a target outside the function is never taken for one of these rows.
BASE = 1 << 44

#: The target given to a call of a stub through its entry in the thread. No function is at
#: this address, so looking the target up finds none. With the call's own address, every
#: stack check would read as the function calling itself (#571, #589).
_THREAD = BASE - 4

#: General registers by number, as capstone spells each width -> the row's register.
_NUM = {"ax": 0, "di": 1, "si": 2, "dx": 3, "10": 4, "bx": 5, "8": 6, "9": 7, "cx": 8,
        "11": 16, "12": 24, "13": 25, "14": 26, "15": 27, "bp": 29, "sp": 15}
#: Row registers no x86_64 register maps to, used for what an instruction computes on the
#: way: a memory operand's value, an address, half of an exchange.
_TEMPS = ("x9", "x10", "x11", "x12", "x13", "x14")
_FTEMPS = tuple(f"d{i}" for i in range(16, 30))
#: Where rbx, r12 and r13 are kept while a C function runs. C code preserves them
#: (kAbiPreservedCpuRegs, constants_x64.h), and no call writes the registers used here.
_SAVED = {"x5": "x23", "x24": "x19", "x25": "x20"}
#: An address computed for one access. It is not among the temporaries, so an access never
#: takes the register that holds its own operand's value.
_ADDR = "x17"


def _registers():
    """{spelling: (row register, width, whether it is bits 8 to 15)}."""
    out = {}
    for name, n in _NUM.items():
        x = f"x{n}"
        if name.isdigit():
            out.update({"r" + name: (x, 64, False), f"r{name}d": (x, 32, False),
                        f"r{name}w": (x, 16, False), f"r{name}b": (x, 8, False)})
        else:
            low = name[0] + "l" if name[1] == "x" else name + "l"
            out.update({"r" + name: (x, 64, False), "e" + name: (x, 32, False),
                        name: (x, 16, False), low: (x, 8, False)})
            if name[1] == "x":
                out[name[0] + "h"] = (x, 8, True)
    return out


REGISTERS = _registers()
#: Row register -> the name a body prints it under.
X64_REG = {f"x{n}": "r" + name for name, n in _NUM.items()}
X64_REG.update({f"d{i}": f"xmm{i}" for i in range(16)})
X64_REG.update(dict.fromkeys((*_TEMPS, *_FTEMPS, *_SAVED.values(), _ADDR), "tmp"))

#: The words a body prints for the machine's registers, at any width, and for a value none
#: of them holds. A name from the binary that is one of these is not printed as a value
#: (expr._spells_own).
OWN_WORDS = frozenset((*REGISTERS, *X64_REG.values(), *(f"ymm{i}" for i in range(16))))

#: Every register that a call or an unknown instruction may write.
VOLATILE = frozenset([x for x in X64_REG if x[0] == "x"
                      and x not in ("x15", "x29", "x26", "x27", *_SAVED.values())]
                     + ["x30"] + [f"d{i}" for i in range(32)])
_EVERY = " ".join(sorted(VOLATILE - {"x30", _ADDR} - set(_TEMPS) - set(_FTEMPS)))

_MEM = re.compile(r"(?:(byte|word|dword|qword|xmmword|tbyte|ymmword|\w+) ptr )?"
                  r"(?:(\w\w):)?\[(.*)\]$")
_BITS = {"byte": 8, "word": 16, "dword": 32, "qword": 64, "xmmword": 128}
_XMM = re.compile(r"xmm(\d+)$")


class _Mem:
    """A memory operand. `ok` is False where these rows cannot express its address: a
    segment override, `rip`, an address computed in 32 bits, or a size with no load."""
    __slots__ = ("bits", "base", "index", "scale", "disp", "ok")

    def __init__(self, bits, base, index, scale, disp, ok):
        self.bits, self.base, self.index = bits, base, index
        self.scale, self.disp, self.ok = scale, disp, ok


def _number(tok: str):
    try:
        return int(tok, 0)
    except ValueError:
        return None


@functools.lru_cache(4096)
def _memory(tok: str):
    m = _MEM.match(tok)
    if m is None:
        return None
    base = index = None
    scale, disp, ok = 1, 0, m.group(2) is None
    text = m.group(3).replace(" - ", " + -")
    for part in text.split(" + "):
        part = part.strip()
        n = _number(part)
        if n is not None:
            disp += n
            continue
        reg, star, s = part.partition("*")
        r = REGISTERS.get(reg)
        if r is None or r[1] != 64:
            ok = False
        elif star or base is not None:
            if index is not None:
                ok = False
            index, scale = r[0], int(s) if star else 1
        else:
            base = r[0]
    bits = _BITS.get(m.group(1), 0)
    if index == "x15":              # rsp cannot be an index, only the base
        if scale == 1 and base is not None:
            base, index = index, base
        else:
            ok = False
    return _Mem(bits, base, index, scale, disp, ok)


def _split(op: str) -> list:
    """The operands. No x86_64 operand has a comma inside it."""
    return [p.strip() for p in op.split(",")] if op else []


# -- flags ---------------------------------------------------------------------------

#: A condition as x86_64 spells it -> one spelling for each condition.
_CC = {"e": "e", "z": "e", "ne": "ne", "nz": "ne", "l": "l", "nge": "l", "ge": "ge",
       "nl": "ge", "le": "le", "ng": "le", "g": "g", "nle": "g", "b": "b", "nae": "b",
       "c": "b", "ae": "ae", "nb": "ae", "nc": "ae", "be": "be", "na": "be", "a": "a",
       "nbe": "a", "s": "s", "ns": "ns", "o": "o", "no": "no", "p": "p", "pe": "p",
       "np": "np", "po": "np"}
_NOT = {"e": "ne", "ne": "e", "l": "ge", "ge": "l", "le": "g", "g": "le", "b": "ae",
        "ae": "b", "be": "a", "a": "be", "s": "ns", "ns": "s", "o": "no", "no": "o",
        "p": "np", "np": "p"}

_ORDER = {"e": "eq", "ne": "ne", "l": "lt", "ge": "ge", "le": "le", "g": "gt",
          "s": "mi", "ns": "pl", "o": "vs", "no": "vc"}
#: After `a - b`. x86_64's carry is the borrow and arm64's is its negation, and each
#: machine's conditions are spelled for its own carry: `jb` is `b.lo`.
_SUB = {**_ORDER, "b": "lo", "ae": "hs", "a": "hi", "be": "ls"}
#: After `a + b` the carry is the carry out on both machines. `ja` and `jbe` combine it
#: with Z the other way round from `hi` and `ls`, so no arm64 condition matches them.
_ADD = {**_ORDER, "b": "hs", "ae": "lo"}
#: `inc` and `dec` leave the carry as it was.
_STEP = dict(_ORDER)
#: `and`, `or`, `xor` and `test` clear the carry and the overflow. `cmp r, #0` does too,
#: except that arm64 sets the carry there, so `ja` is "not zero" and `jbe` "zero".
_LOGIC = {**{k: v for k, v in _ORDER.items() if k not in ("o", "no")},
          "a": "ne", "be": "eq"}
_TST = {"e": "eq", "ne": "ne", "s": "mi", "ns": "pl", "a": "ne", "be": "eq"}
#: After `comisd`, which reads unordered as below and equal at once. `fcmp` reads it as
#: neither, and lt, le, ge and gt are true and false on a NaN where jb, jbe, jae and ja
#: are. `je` and `jne` need the `jp` pair (`_reader`).
_FCMP = {"p": "vs", "np": "vc", "a": "gt", "ae": "ge", "b": "lt", "be": "le"}
#: The same where an earlier `jp` has shown that neither side is NaN.
_FCMP_ORDERED = {"a": "gt", "ae": "ge", "b": "mi", "be": "ls", "e": "eq", "ne": "ne"}

#: How each mnemonic sets the flags, for those whose flags these rows can hold.
_SETS = {"cmp": "sub", "sub": "sub", "neg": "sub", "add": "add", "and": "logic",
         "or": "logic", "xor": "logic", "test": "logic", "inc": "step", "dec": "step",
         "shl": "shift", "sal": "shift", "shr": "shift", "sar": "shift",
         "comisd": "fcmp", "ucomisd": "fcmp", "comiss": "fcmp", "ucomiss": "fcmp"}
#: The mnemonics that write no flag (Intel SDM volume 2). Any other clears what is known.
_NO_FLAGS = frozenset("""
mov movabs movzx movsx movsxd lea push pop xchg nop cdq cqo cwde cdqe cwd cbw not leave
int3 ud2 hlt jmp ret bswap std cld pause
movsd movss movaps movups movapd movupd movdqa movdqu movq movd movhlps movlhps movhpd
movlpd movhps movlps movmskpd movmskps pmovmskb cvtsi2sd cvtsi2ss cvtsd2ss cvtss2sd
cvttsd2si cvttss2si cvtsd2si cvtss2si cvtps2pd cvtpd2ps cvtdq2ps cvtdq2pd
addsd subsd mulsd divsd sqrtsd maxsd minsd addss subss mulss divss sqrtss maxss minss
addpd subpd mulpd divpd sqrtpd maxpd minpd addps subps mulps divps sqrtps maxps minps
xorps xorpd andps andpd andnps andnpd orps orpd pxor pand por pandn roundsd roundss
unpcklps unpcklpd unpckhps unpckhpd shufps shufpd pshufd cmppd cmpps rcpps rsqrtps
insertps extractps pextrd pextrq pinsrd pinsrq
""".split())
#: String moves, with or without a `rep`. They write rdi, rsi and rcx, and memory at rdi.
_STRING = re.compile(r"(?:rep |repe |repne )?(movs|stos)[bwdq]$")

#: Mnemonics that read and write their first operand, only read the others, and touch no
#: other register. The flags they leave are not ones these rows hold.
_FIRST_DST = frozenset("""
adc sbb rol ror rcl rcr shld shrd bsf bsr btr bts btc bswap popcnt tzcnt lzcnt
movq movd movhlps movlhps movhpd movlpd movhps movlps movmskpd movmskps pmovmskb
cvtsd2si cvtss2si cvttsd2si cvttss2si cvtps2pd cvtpd2ps cvtdq2ps cvtdq2pd cvtsi2ss
maxsd minsd maxss minss addpd subpd mulpd divpd sqrtpd maxpd minpd addps subps mulps
divps sqrtps maxps minps xorps xorpd andps andpd andnps andnpd orps orpd pxor pand por
pandn roundsd roundss unpcklps unpcklpd unpckhps unpckhpd shufps shufpd pshufd cmppd
cmpps rcpps rsqrtps insertps extractps pextrd pextrq pinsrd pinsrq sqrtsd sqrtss
addss subss mulss divss
""".split())

#: The ones that write their first operand whole and do not read it: a register of 32 bits
#: or more, or the low half of an xmm register, which is all these rows track of one.
_WRITES_ONLY = frozenset("""
mov movabs movzx movsx movsxd lea movq movmskpd movmskps pmovmskb cvtsd2si cvtss2si
cvttsd2si cvttss2si popcnt tzcnt lzcnt movups movaps movupd movapd movdqa movdqu
roundsd sqrtsd cvtss2sd
""".split())

_DIGIT = re.compile(r"#(-?)0x(?=\d(?![0-9a-f]))")
_JCC = re.compile(r"j([a-z]+)$")
_SETCC = re.compile(r"set([a-z]+)$")
_CMOV = re.compile(r"cmov([a-z]+)$")
#: The moves that compiled code puts between a compare and what reads it.
_MOVES = frozenset("""
mov movabs movzx movsx movsxd lea movsd movss movaps movups movapd movupd xchg
""".split())
_ROW_REG = re.compile(r"\b([xwds])(\d+)\b")
_STOPS = TRAPS | _LEAVES | {"retn", "jmp"}
#: The `frame` of every row in a function where SP is rsp throughout (`_flow`).
_RSP = 1 << 20


@functools.lru_cache(4096)
def _reads_flags(mn: str):
    """The condition a row reads, or None. Kept by mnemonic: every pass asks it of
    every row, and the answer is made of the mnemonic alone."""
    if mn in _X64_COUNT:
        return None                 # `_i_count` handles what `loope` reads
    if mn[0] == "j" and mn != "jmp":
        m = _JCC.match(mn)
        return _CC.get(m.group(1), "?") if m else "?"
    for rx in (_SETCC, _CMOV):
        m = rx.match(mn)
        if m:
            return _CC.get(m.group(1), "?")
    return None


class Rows(list):
    """The rows the lifter reads, (address, mnemonic, operands, note), with what
    `disasm.Annotated` keeps and the way back to the binary: `real` maps each row to
    its instruction."""

    end = None

    def __init__(self):
        super().__init__()
        self.pool_at, self.barrier, self.code_at = {}, set(), {}
        self.thread_slots = None
        self.real = {}          # row -> its instruction
        self.at = {}            # instruction -> its first row
        self.group = {}         # row -> (its instruction's place, how many, its rows)
        self.apart = set()      # the instructions where SP in the rows is not rsp
        self.stop = 0           # the end of the instructions, a pc_offset

    def back(self, addr):
        """The pc_offset a row's address stands for, or `addr` where it is none."""
        if addr is None or not BASE <= addr < 2 * BASE:
            return addr
        got = self.real.get(addr)
        return got if got is not None else self.stop + (addr - BASE - 4 * len(self))

    def forth(self, addr):
        """The row that stands for `addr`, or `addr` where none does."""
        if addr is None:
            return None
        if addr >= self.stop:       # past a cut: rows that are not decoded
            return BASE + 4 * len(self) + addr - self.stop
        return self.at.get(addr, addr)


#: What an `await` or a `yield` calls (SuspendInstr, il.cc).
_SUSPENDS = re.compile(r"_iso_stub_(?:Await|AwaitWithTypeCheck|YieldAsyncStar"
                       r"|SuspendSyncStarAt(?:Start|Yield))Stub$")


def _resumed(ann):
    """`ann` with the return after each suspending call replaced by `nop`.

    The stub gives the future to the caller by returning to `mov rsp, rbp; pop rbp;
    ret`, and once it has a value resumes at the instruction after those five bytes
    (SuspendStubABI::kResumePcDistance, constants_x64.h). On arm64 the distance is 0
    and there is no such return. Read as code, the return would end the function at the
    `await`."""
    out = None
    for i in range(len(ann) - 4):
        r = ann[i]
        if (r[1] == "call" and "-> " in r[3] and _SUSPENDS.search(r[3].rstrip())
                and [t[1:3] for t in ann[i + 1:i + 4]]
                == [("mov", "rsp, rbp"), ("pop", "rbp"), ("ret", "")]
                and ann[i + 4][0] == ann[i + 1][0] + 5):
            if out is None:
                out = copy.copy(ann)
            for k in range(i + 1, i + 4):
                out[k] = (ann[k][0], "nop", "", "")
    return out if out is not None else ann


def _unprefixed(ann):
    """`ann` with no prefix on a branch, a call or a trap. `bnd jmp`, `notrack call`
    and `repz ret` go where the bare ones do, and `spelled` prints each with its prefix
    (#589)."""
    out = None
    for i, r in enumerate(ann):
        if " " in r[1]:
            mn = _bare(r[1])
            if mn in _STOPS or mn == "call" or _jumps(mn):
                out = copy.copy(ann) if out is None else out
                out[i] = (r[0], mn, *r[2:])
    return ann if out is None else out


def _jumps(mn: str) -> bool:
    """Whether a row with no prefix may go to an address it names."""
    return mn[0] == "j" or mn in _X64_COUNT


def _is_string(mn: str, ops) -> bool:
    """Whether the row is a string move. `movsd` is also an SSE move, of an xmm."""
    return bool(_STRING.match(mn)) and not any(o[:3] == "xmm" for o in ops)


class _Tr:
    """Rewrites one function."""

    def __init__(self, ann, mono=None, cut=None, plain=(), raw=()):
        ann = _resumed(_unprefixed(ann))
        self.ann, self.cut = ann, cut
        self.plain, self.kept = plain, raw
        slots = getattr(ann, "thread_slots", None)
        self.slots = getattr(slots, "x64", None) or {}
        #: thread offset -> the stack overflow stub whose entry it holds
        self.through = {} if slots is None else {
            slots.so_nofpu: "StackOverflowSharedWithoutFPURegs",
            slots.so_fpu: "StackOverflowSharedWithFPURegs"}
        self.out = []               # [mnemonic, operands, target, note]
        self.src = []               # the instruction each came from
        self.index = {r[0]: i for i, r in enumerate(ann)}
        self.n = len(ann)
        self.stop = getattr(ann, "end", None) or (ann[-1][0] + 4 if ann else 0)
        self.ops = [_split(r[2]) for r in ann]
        #: Where each row jumps to, an address or None, and its place among the rows, or
        #: None: asked of a row by each pass, and made of the row alone, which nothing
        #: changes once it is here.
        self.goes = [_number(ops[0]) if _jumps(r[1]) and len(ops) == 1 else None
                     for r, ops in zip(ann, self.ops)]
        self.lands = [self.index.get(t) for t in self.goes]
        self.entries = [i for i in (0, self.index.get(mono)) if i is not None]
        self.leaders = set(self.entries)
        for i, r in enumerate(ann):
            j = self._jump_to(i)
            if j is not None:
                self.leaders.add(j)
            if r[1] in _STOPS or _jumps(r[1]):
                self.leaders.add(i + 1)
        #: where a jump goes, or an entry
        self.targets = {self._target(i) for i in range(self.n)}
        self.targets.update(ann[i][0] for i in self.entries)
        self.next_temp = self.next_ftemp = 0
        self.zero, self.table, self.aligned = set(), set(), False
        #: the temporaries of a compare that waits, and the reader it waits for (`_hold`)
        self.busy, self.held = set(), {}
        self._flow()

    # -- the graph ---------------------------------------------------------------

    def _target(self, i):
        return self.goes[i]

    def _jump_to(self, i):
        return self.lands[i]

    def _next(self, i):
        """The rows that may run after row `i`."""
        mn = self.ann[i][1]
        out = []
        j = self._jump_to(i)
        if j is not None:
            out.append(j)
        if mn not in _STOPS and i + 1 < self.n:
            out.append(i + 1)
        return out

    def _pushes_frame(self, i):
        """Whether row `i` is `push rbp` with `mov rbp, rsp` right after it."""
        return (self.ann[i][1] == "push" and self.ops[i] == ["rbp"] and i + 1 < self.n
                and self.ann[i + 1][1] == "mov" and self.ops[i + 1] == ["rbp", "rsp"]
                and i + 1 not in self.leaders)

    def _word(self, mn, tok):
        """Whether these rows model `push tok` or `pop tok`, which has to move a whole
        word."""
        r, m = REGISTERS.get(tok), _memory(tok)
        if mn == "pop":
            return r is not None and r[1] == 64 and r[0] != "x15"
        return (r[1] == 64 if r is not None else m.bits == 64 and m.ok
                if m is not None else _number(tok) is not None)

    def _loses_sp(self, i):
        """Whether row `i` changes rsp by anything other than a constant these rows can
        add."""
        mn, ops = self.ann[i][1], self.ops[i]
        stack = mn[:4] == "push" or mn[:3] == "pop" and mn != "popcnt"
        if not (stack or mn in ("leave", "enter") or "sp" in self.ann[i][2]):
            return False
        if i not in self.kept:
            if mn in ("push", "pop") and self._word(mn, ops[0]):
                return False
            if ops and ops[0] == "rsp" and (
                    mn in ("add", "sub") and _number(ops[1]) is not None
                    or mn == "mov" and ops[1] == "rsp"):
                return False
            m = _memory(ops[1]) if mn == "lea" and ops[0] == "rsp" else None
            if m is not None and m.ok and m.base == "x15" and m.index is None:
                return False
        return "x15" in self._raw_form(i)[0]

    def _flow(self):
        """Work out what reaches each row. `frame` is how many frames are open there, -1
        for none. `flag` is (the row whose flags are live, whether a `jp` has shown its
        two doubles are ordered), or None.

        SP in the rows is rsp + 8 where `frame` is -1. That fails where a row outside a
        frame sets rsp to a value no constant gives, or where a path in a frame meets
        one outside it. In such a function SP is rsp all through, `_RSP` (#581)."""
        n = self.n
        frame, flag = [_UNSEEN] * n, [_UNSEEN] * n

        def give(i, fr, fl):
            a = fr if frame[i] is _UNSEEN else fr if frame[i] == fr else None
            had = flag[i]
            b = (fl if had is _UNSEEN else None if fl is None or had is None
                 or fl[0] != had[0] else (fl[0], fl[1] and had[1]))
            if a != frame[i] or b != flag[i] or frame[i] is _UNSEEN:
                frame[i], flag[i] = a, b
                work.append(i)

        work = []
        for i in self.entries:
            give(i, -1, None)
        flat = False
        fresh, framed = 0, any(self._pushes_frame(i) for i in range(n))
        while True:
            while work:
                i = work.pop()
                mn = self.ann[i][1]
                fr, fl = frame[i], flag[i]
                if fr is not None:
                    if self._pushes_frame(i):
                        fr += 1
                    elif fr == -1 and self._loses_sp(i):
                        flat = True
                    elif mn in ("pop", "leave") and fr >= 0 and (
                            mn == "leave" or self.ops[i] == ["rbp"]):
                        fr -= 1
                    elif mn == "enter":
                        fr += 1
                if mn in _SETS:
                    kind = _SETS[mn]
                    if kind == "shift":
                        k = self._amount(i)
                        fl = (i, False) if k else fl if k == 0 else None
                    else:
                        fl = (i, False)
                elif mn == "call" or not (
                        mn in _NO_FLAGS or _reads_flags(mn) or _STRING.match(mn)
                        or mn in ("jrcxz", "jecxz")):
                    fl = None
                to = self._jump_to(i)
                for j in self._next(i):
                    f = fl
                    if fl is not None and mn in ("jp", "jnp", "jpe", "jpo"):
                        taken = j == to and j != i + 1
                        if taken == (mn in ("jnp", "jpo")) and to != i + 1:
                            f = (fl[0], True)
                    give(j, fr, f)
            # No row runs into a catch entry or the code past a trap. Such code is in the
            # frame its function builds. A `nop` that pads an entry to its offset is in no
            # frame.
            while fresh < n and (frame[fresh] is not _UNSEEN
                                 or self.ann[fresh][1] == "nop"):
                fresh += 1
            if fresh == n:
                break
            give(fresh, 0 if framed else -1, None)
        flat = flat or None in frame
        self.frame = [_RSP if flat else -1 if x is _UNSEEN else x for x in frame]
        self.flag = [None if x is _UNSEEN else x for x in flag]
        #: setter -> the conditions read of it, and the rows that read them
        self.wants, self.readers = {}, {}
        for i, r in enumerate(self.ann):
            cc = _reads_flags(r[1])
            if cc is not None and self.flag[i] is not None:
                self.wants.setdefault(self.flag[i][0], set()).add(cc)
                self.readers.setdefault(self.flag[i][0], []).append(i)
        #: setter -> {condition: arm64's, or None}, filled as the setter is written
        self.means = {}

    def _amount(self, i):
        """The bits a shift with an immediate moves by, None for one by `cl`."""
        ops = self.ops[i]
        if len(ops) == 1:
            return 1
        k = _number(ops[1])
        if k is None:
            return None
        wide = REGISTERS.get(ops[0], (0, 32))[1] == 64 or "qword" in ops[0]
        return k & (63 if wide else 31)

    # -- writing rows ------------------------------------------------------------

    def put(self, mn, op="", to=None, note=""):
        """Append one row. A number up to 9 is spelled in decimal, as capstone does:
        the lifter reads some rows as text, `stur x1, [x0, #7]` for a Mint's value."""
        if "#" in op:
            op = _DIGIT.sub(r"#\1", op)
        self.out.append((mn, op, to, note))
        self.src.append(self.i)

    def temp(self):
        while True:
            self.next_temp = (self.next_temp + 1) % len(_TEMPS)
            t = _TEMPS[self.next_temp]
            if t not in self.busy:
                return t

    def ftemp(self):
        while True:
            self.next_ftemp = (self.next_ftemp + 1) % len(_FTEMPS)
            t = _FTEMPS[self.next_ftemp]
            if t not in self.busy:
                return t

    def run(self) -> Rows:
        first, groups = {}, []
        i, n = 0, self.n
        # The int3 that pad a function up to its alignment are not part of its code.
        while (n > 1 and self.ann[n - 1][1] == "int3" and self.ann[n - 2][1] in _STOPS
                and self.ann[n - 1][0] not in self.targets):
            n -= 1
        while i < n:
            self.i = i
            if i in self.leaders:
                self.zero.clear()
                self.table.clear()
                self.aligned = False
            first[i] = len(self.out)
            if self.ann[i][1] == "nop" and i + 1 < n:
                i += 1              # a jump to it goes to the row after it
                continue
            self._release(i)
            took = self._idiom(i) if i not in self.plain else 0
            if not took:
                self._one(i)
                self._hold(i, first[i])
                took = 1
            if len(self.out) == first[i]:
                self.put("nop")
            groups.append((i, took, range(first[i], len(self.out))))
            i += took
        rows = Rows()
        at = {self.ann[i][0]: BASE + 4 * k for i, k in first.items()}
        rows.at, rows.stop = at, self.stop
        rows.apart = {i for i, fr in enumerate(self.frame) if fr == -1}
        rows.thread_slots = getattr(self.ann, "thread_slots", None)
        code_at = getattr(self.ann, "code_at", {})
        pool_at = getattr(self.ann, "pool_at", {})
        barrier = getattr(self.ann, "barrier", ())
        size = 4 * len(self.out)
        for k, ((mn, op, to, note), i) in enumerate(zip(self.out, self.src)):
            a, real = BASE + 4 * k, self.ann[i][0]
            if to is not None:
                # A call's target stays a pc_offset, so a function that calls itself is
                # looked up as any other callee is.
                t = to if mn == "bl" else at.get(
                    to, BASE + size + to - self.stop
                    if self.cut and self.stop <= to < self.cut else to)
                op = f"{op}, #0x{t:x}" if op else f"#0x{t:x}"
            rows.append((a, mn, op, note))
            rows.real[a] = real
            if note.startswith("  ; = ") and real in pool_at:
                rows.pool_at[a] = pool_at[real]
            if mn in ("ldr", "ldur") and "[x27" in op and real in code_at:
                rows.code_at[a] = code_at[real]
            if mn == "bl" and real in barrier:
                rows.barrier.add(a)
        for g in groups:
            for k in g[2]:
                rows.group[BASE + 4 * k] = g
        return rows

    # -- operands ----------------------------------------------------------------

    def _w(self, reg, bits):
        return "w" + reg[1:] if bits <= 32 else reg

    def address(self, m):
        """The row's memory operand for `m`, `[xB, #d]`, after an add that computes the
        base where there is an index. None where these rows cannot express the address."""
        if not m.ok:
            return None
        disp = m.disp
        if "x15" == m.base:
            disp -= 0 if self.frame[self.i] >= 0 else 8
        base = m.base
        if base == "x27" and m.index is None:
            pass                    # the pool, tagged on both sides (pool_byte_offset)
        if m.index is not None:
            sh = {1: 0, 2: 1, 4: 2, 8: 3}[m.scale]
            if base is None:
                self.put("lsl", f"{_ADDR}, {m.index}, #{sh}") if sh else self.put(
                    "mov", f"{_ADDR}, {m.index}")
            else:
                self.put("add", f"{_ADDR}, {base}, {m.index}"
                         + (f", lsl #{sh}" if sh else ""))
            base = _ADDR
        elif base is None:
            self.put("mov", f"{_ADDR}, #{disp:#x}")
            return f"[{_ADDR}]"
        return f"[{base}, #{disp:#x}]" if disp else f"[{base}]"

    def constant(self, m):
        """The row (mnemonic, operands) that puts in a register what the thread holds
        at `m`, where arm64 keeps that value in one. None for anything else."""
        if m.base != "x26" or m.index is not None or not m.ok:
            return None
        for name, x, w in (("null", ("mov", "{x}, x22"), ("mov", "{w}, w22")),
                           ("true", ("add", "{x}, x22, #0x20"),
                            ("add", "{w}, w22, #0x20")),
                           ("false", ("add", "{x}, x22, #0x30"),
                            ("add", "{w}, w22, #0x30")),
                           ("heap_base", ("lsl", "{x}, x28, #32"), None),
                           ("dispatch_table", ("mov", "{x}, x21"), None)):
            if self.slots.get(name) == m.disp:
                return x if m.bits == 64 else w if m.bits == 32 else None
        return None

    def load(self, m, d, signed=0):
        """Load `m` into register `d`: whole for a 32 or 64 bit operand, zero extended
        below that, or sign extended to `signed` bits. False where it cannot."""
        got = None if signed else self.constant(m)
        if got is not None:
            self.put(got[0], got[1].format(x=d, w="w" + d[1:]))
            return True
        mn = {8: "ldurb", 16: "ldurh", 32: "ldur", 64: "ldur"}.get(m.bits)
        if signed:
            mn = {8: "ldursb", 16: "ldursh", 32: "ldursw"}.get(m.bits)
        if mn is None:
            return False
        at = self.address(m)
        if at is None:
            return False
        if m.base in ("x26", "x27") and mn == "ldur":
            mn = "ldr"                  # how arm64 reads the thread and the pool
        self.put(mn, f"{self._w(d, signed or m.bits)}, {at}", note=self._note(m))
        return True

    def store(self, m, s):
        """Store the low bits of `s` in `m`. False where it cannot."""
        mn = {8: "sturb", 16: "sturh", 32: "stur", 64: "stur"}.get(m.bits)
        at = self.address(m) if mn else None
        if at is None:
            return False
        if m.base == "x26" and mn == "stur":
            mn = "str"                  # and how it writes the thread
        self.put(mn, f"{self._w(s, m.bits)}, {at}")
        return True

    def _note(self, m):
        return self.ann[self.i][3] if m.base == "x27" else ""

    def value(self, tok, bits):
        """The register an operand's value is in, or "#imm", or None. `bits` is the
        operation's width, and an immediate is sign extended from it."""
        r = REGISTERS.get(tok)
        if r is not None:
            if r[2] or r[1] != bits:
                return None
            if r[0] == "x15":
                if bits != 64:
                    return None
                if self.frame[self.i] < 0:
                    t = self.temp()
                    self.put("sub", f"{t}, x15, #0x8")
                    return t
            return r[0]
        n = _number(tok)
        if n is not None:
            n &= (1 << bits) - 1
            return f"#{n - (1 << bits) if n >> (bits - 1) else n}"
        m = _memory(tok)
        if m is None or m.bits != bits:
            return None
        got = self.constant(m)
        if got is not None and got[0] == "mov" and "22" in got[1]:
            return "x22"
        t = self.temp()
        return t if self.load(m, t) else None

    # -- what is not modelled ----------------------------------------------------

    def raw(self, defs=(), uses=(), mem=None, any_mem=False):
        """Write the instruction as it is, with the registers it may write and reads,
        and the memory it may write: the operand `mem`, or any."""
        if mem is not None and ("x15" in defs or "x29" in defs):
            mem, any_mem = None, True
        op = " ".join(sorted(set(defs))) + "|" + " ".join(sorted(set(uses)))
        if mem is not None or any_mem:
            at = None
            if mem is not None and mem.ok and mem.index is None and mem.base:
                at = self.address(mem)
            if at is not None:
                self.put("stasm", f"{op}, {at}")
            else:
                # The rows cannot follow the address, so any memory may be written.
                self.put("stasm", op)
        else:
            self.put("asm", op)
        self._wrote(defs)

    def _wrote(self, regs):
        for r in regs:
            self.zero.discard(r)
            self.table.discard(r)

    def _regs(self, tok):
        """The registers an operand names."""
        r = REGISTERS.get(tok)
        if r is not None:
            return [r[0]]
        x = _XMM.match(tok)
        if x:
            return [f"d{x.group(1)}"]
        m = _memory(tok)
        return [r for r in (m.base, m.index) if r] if m is not None else []

    def generic(self, i):
        """Write the raw row of instruction `i`, from what is known of its mnemonic."""
        self.raw(*self._raw_form(i))

    def _raw_form(self, i):
        """(the registers instruction `i` may write, those it reads, the operand of the
        memory it may write or None, whether it may write any memory)."""
        mn, ops = self.ann[i][1], self.ops[i]
        bare = mn[5:] if mn.startswith("lock ") else mn
        mem = _memory(ops[0]) if ops else None
        uses = [r for o in ops for r in self._regs(o)]
        first = REGISTERS.get(ops[0]) if ops else None
        if ops and mem is None and (bare in _WRITES_ONLY or len(ops) == 3
                                    and bare == "imul") and (
                first is None or first[1] >= 32):
            uses = [r for o in ops[1:] for r in self._regs(o)]
        if _is_string(mn, ops):
            return ["x1", "x2", "x8"], ["x0", "x1", "x2", "x8"], None, True
        if bare in ("std", "cld", "pause", "mfence", "lfence", "sfence"):
            return [], [], None, False
        if bare in ("push", "pop", "pushf", "pushfq", "popf", "popfq"):
            to = self._regs(ops[0]) if bare == "pop" and mem is None and ops else []
            return to + ["x15"], [r for r in uses if r not in to] + ["x15"], None, (
                bare[:4] == "push" or mem is not None)
        if bare in ("leave", "enter"):
            return ["x15", "x29"], ["x15", "x29"], None, bare == "enter"
        if bare in ("mul", "imul", "div", "idiv") and len(ops) == 1:
            return (["x0", "x3"], uses + ["x0", "x3"][:1 + bare.endswith("div")], None,
                    False)
        if bare in ("cmpxchg", "xadd") and len(ops) == 2:
            defs = self._regs(ops[1]) if bare == "xadd" else ["x0"]
            return defs + ([] if mem is not None else self._regs(ops[0])), (
                uses + ["x0"]), mem, False
        if bare in ("bt", "cmp", "test", "comisd", "ucomisd", "comiss", "ucomiss"):
            return [], uses, None, False
        if (bare in _FIRST_DST or bare in _SETS or bare in _PLAIN
                or _CMOV.match(bare) or _SETCC.match(bare)):
            return [] if mem is not None else self._regs(ops[0]), uses, mem, False
        if bare == "xchg":
            return uses if mem is None else self._regs(ops[1]), uses, mem, False
        # Unknown: every volatile register, and any it names that no call writes.
        every = _EVERY.split()
        return every + [r for o in ops if _memory(o) is None for r in self._regs(o)], (
            every + uses), None, True

    # -- flags -------------------------------------------------------------------

    def compared(self, i, kind, a, b, bits, plus=False):
        """Write the row that sets the flags of `a - b`, or of `a + b`, and record how
        each condition reads them."""
        w = lambda r: r if r[0] == "#" else self._w(r, bits)
        if b == f"#{-(1 << bits - 1)}":
            # The negated number does not fit this width: `cmn` would overflow the other
            # way.
            t = self.temp()
            self.put("mov", f"{w(t)}, {b}")
            b = t
        if plus:
            self.put("cmn", f"{w(a)}, {w(b)}")
        elif b[0] == "#" and b[1] == "-":
            self.put("cmn", f"{w(a)}, #{-int(b[1:]):#x}")
        else:
            self.put("cmp", f"{w(a)}, " + (f"#{int(b[1:]):#x}" if b[0] == "#" else w(b)))
        self.means[i] = kind

    def _hold(self, i, first):
        """Keep the comparison instruction `i` wrote where its readers find it.

        The lifter reads a branch's condition off the row in front of it, and drops a
        comparison once one of its registers is written. x86_64 has moves, which touch
        no flag, between a compare and its reader: `test al, 1; mov esi, 0x3c; je`. So
        an operand one of them overwrites is copied first, and the comparison waits for
        the branch. This is done only where nothing but such moves is in between."""
        want = [j for j in self.readers.get(i, ()) if j > i]
        end = i + 1
        while end < self.n and end not in self.leaders:
            end += 1
        want = [j for j in want if j < end]
        if (not want or want == [i + 1] or i not in self.means or len(self.out) == first
                or self.out[-1][0] not in ("cmp", "cmn", "tst", "fcmp")):
            return
        last, wrote = max(want), set()
        for k in range(i + 1, last):
            mn, ops = self.ann[k][1], self.ops[k]
            if _is_string(mn, ops):
                return
            if mn not in _MOVES and k not in want or not ops:
                if mn != "nop":
                    return
            elif "[" not in ops[0]:
                wrote.update(self._regs(ops[0]))
            if mn == "xchg":
                wrote.update(self._regs(ops[1]))
        mn, op, to, note = self.out.pop()
        self.src.pop()

        def keep(m):
            r = ("d" if m.group(1) in "ds" else "x") + m.group(2)
            if r not in wrote:
                return m.group()
            if r[0] == "d":
                t = self.ftemp()
                self.put("fmov", f"{t}, {r}")
            else:
                t = self.temp()
                self.put("mov", f"{t}, {r}")
            self.busy.add(t)
            wrote.discard(r)
            return m.group(1) + t[1:]
        parts = _split(op)
        op = ", ".join(_ROW_REG.sub(keep, p) for p in (parts if parts[0] != parts[-1]
                                                       else parts[:1]))
        if len(parts) > 1 and parts[0] == parts[-1]:
            op += ", " + op
        self.busy.update(("d" if k in "ds" else "x") + n for k, n in
                         _ROW_REG.findall(op) if "x" + n in _TEMPS or "d" + n in _FTEMPS)
        jumps = self.ann[last][1][0] == "j"
        if min(want) != last or not jumps:
            self.put(mn, op, to, note)
        if last > i + 1 or not jumps:
            self.held[last] = (mn, op) if jumps else None

    def _release(self, i):
        """Write the comparison that waited for row `i`, and free its temporaries."""
        if i not in self.held:
            return
        row = self.held.pop(i)
        self.busy.clear()
        if row is None:
            return
        mn, op = row
        cc = _reads_flags(self.ann[i][1])
        reg, _, n = op.partition(", #")
        n = _number(n) or 0
        if mn == "tst" and n > 0 and not n & (n - 1) and cc in ("e", "ne"):
            self.held[i] = ("tbz" if cc == "e" else "tbnz",
                            f"{reg}, #{n.bit_length() - 1:#x}")
            return
        self.put(mn, op)

    def _reader(self, i, cc):
        """The condition row `i` reads, as arm64 spells it, or None. `("vs", c)` and
        `("vc", c)` are two conditions, on a comparison of doubles that may be NaN:
        `je` holds on either and `jne` needs both."""
        fl = self.flag[i]
        if fl is None:
            return None
        means = self.means.get(fl[0])
        if means is None:
            return None
        if means is _FCMP:
            if fl[1]:
                return _FCMP_ORDERED.get(cc)
            if cc == "e":
                return ("vs", "eq")
            if cc == "ne":
                return ("vc", "ne")
        return means.get(cc)

    # -- one instruction ---------------------------------------------------------

    def _one(self, i):
        mn, ops = self.ann[i][1], self.ops[i]
        cc = _reads_flags(mn)
        if cc is not None and (mn[0] == "j" or i not in self.kept):
            return self._read(i, mn, ops, cc)
        m = getattr(self, "_i_" + _METHOD.get(mn, mn), None)
        mark, src = len(self.out), len(self.src)
        kept = i in self.kept and mn not in _STOPS and not _jumps(mn)
        if m is None or kept or m(i, mn, ops) is False:
            # Drop any rows half written for it and keep the instruction raw.
            del self.out[mark:], self.src[src:]
            self.means.pop(i, None)
            self.generic(i)

    def _reg(self, tok, bits=(32, 64)):
        """(row register, width) of a general register operand these rows can write."""
        r = REGISTERS.get(tok)
        return None if r is None or r[1] not in bits or r[0] == "x15" else r[:2]

    def _bits(self, *toks):
        """The width of an operation, from the first operand that gives one, or 0."""
        for t in toks:
            r = REGISTERS.get(t)
            if r is not None:
                return r[1]
            m = _memory(t)
            if m is not None:
                return m.bits
        return 0

    def _set(self, mn, d, bits, *rest):
        """Write `mn d, ...` at the operation's width, an immediate as it is."""
        def show(t):
            return self._w(t, bits) if t[0] == "x" else t
        self.put(mn, ", ".join([self._w(d, bits)] + [show(t) for t in rest]))
        self._wrote((d,))

    def _i_nop(self, i, mn, ops):
        self.put("nop")

    def _low(self, d, s, bits):
        """Put the low `bits` of `s` in `d` and keep the rest of `d`."""
        t = self.temp()
        self.put("and", f"{t}, {s}, #{(1 << bits) - 1:#x}")
        self.put("and", f"{d}, {d}, #{-(1 << bits):#x}")
        self.put("orr", f"{d}, {d}, {t}")
        self._wrote((d,))

    def _i_trap(self, i, mn, ops):
        self.put("brk", "#0")

    def _i_mov(self, i, mn, ops):
        d, s = ops
        rd, m = REGISTERS.get(d), None
        if rd is None:
            m = _memory(d)
            if m is None:
                return False
            n = _number(s)
            if n is not None:
                if not n & ((1 << m.bits) - 1):
                    return self.store(m, "xzr")
                v = self.value(s, m.bits)
                t = self.temp()
                self.put("mov", f"{self._w(t, m.bits)}, {v}")
                return self.store(m, t)
            v = self.value(s, m.bits)
            return v is not None and self.store(m, v)
        reg, bits, high = rd
        if bits < 32 and not high and reg != "x15":
            v = self.value(s, bits)
            if v is None:
                return False
            if v[0] == "#":
                t = self.temp()
                self.put("mov", f"{t}, {v}")
                v = t
            self._low(reg, v, bits)
            return
        if high or bits < 32:
            return False
        if reg == "x15":
            return bits == 64 and self._to_sp(s)
        if d == s and bits == 32:
            # A 32 bit register moved to itself only clears the upper half, which is how
            # `x & 0xffffffff` is compiled.
            self._set("and", reg, 64, reg, "#0xffffffff")
            return
        mem = _memory(s)
        if mem is not None:
            if mem.bits != bits:
                return False
            name = self.slots.get("dispatch_table")
            table = mem.base == "x26" and mem.index is None and mem.disp == name
            if not self.load(mem, reg):
                return False
            self._wrote((reg,))
            if table and name is not None and bits == 64:
                self.table.add(reg)
            return
        n = _number(s)
        if n is not None:
            n &= (1 << bits) - 1
            if bits == 64 and n >> 63:
                n -= 1 << 64
            self._set("mov", reg, 64, f"#{n:#x}")
            if not n:
                self.zero.add(reg)
            return
        if s == "rsp":
            if self.frame[i] < 0:
                self._set("sub", reg, 64, "x15", "#0x8")
            else:
                self._set("mov", reg, 64, "x15")
            return
        v = self.value(s, bits)
        if v is None:
            return False
        self._set("mov", reg, bits, v)

    def _to_sp(self, s):
        """`mov rsp, s`."""
        if s == "rsp":
            return
        v = self.value(s, 64)
        if v is None:
            return False
        self.put("mov", f"x15, {v}")

    def _i_movzx(self, i, mn, ops):
        d, s = self._reg(ops[0]), REGISTERS.get(ops[1])
        if d is None:
            return False
        if s is None:
            m = _memory(ops[1])
            if m is None or m.bits not in (8, 16) or not self.load(m, d[0]):
                return False
            self._wrote((d[0],))
        elif s[2]:
            return False
        else:
            self._set({8: "uxtb", 16: "uxth"}[s[1]], d[0], 32, self._w(s[0], 32))

    def _i_movsx(self, i, mn, ops):
        d, s = self._reg(ops[0]), REGISTERS.get(ops[1])
        if d is None:
            return False
        if s is None:
            m = _memory(ops[1])
            if m is None or m.bits not in (8, 16, 32) or m.bits >= d[1]:
                return False
            if not self.load(m, d[0], signed=d[1]):
                return False
            self._wrote((d[0],))
        elif s[2] or s[1] >= d[1]:
            return False
        else:
            self.put({8: "sxtb", 16: "sxth", 32: "sxtw"}[s[1]],
                     f"{self._w(d[0], d[1])}, {self._w(s[0], 32)}")
            self._wrote((d[0],))

    def _i_lea(self, i, mn, ops):
        r, m = REGISTERS.get(ops[0]), _memory(ops[1])
        if m is None or not m.ok or r is None or r[1] not in (32, 64):
            return False
        (d, bits, _h), disp, fr = r, m.disp, self.frame[i]
        if "x15" in (m.base, d) and bits != 64:
            return False
        if m.base == "x15" and d != "x15" and fr < 0:
            disp -= 8
        base, sh = m.base, {1: 0, 2: 1, 4: 2, 8: 3}[m.scale]
        # Where there is an index the first row reads both registers and writes `d`, so
        # `d` can be the base of the row that adds the displacement.
        if m.index is None:
            if base is None:
                # A constant. A 32 bit register takes its low half, with no sign.
                n = disp & 0xFFFFFFFF if bits == 32 else disp
                self._set("mov", d, 64, f"#{n:#x}")
                return
        elif base is None:
            self._set("lsl" if sh else "mov", d, bits, m.index,
                      *([f"#{sh}"] if sh else []))
            base = d
        elif base == m.index and not sh:
            self._set("lsl", d, bits, base, "#1")
            base = d
        else:
            self._set("add", d, bits, base, m.index, *([f"lsl #{sh}"] if sh else []))
            base = d
        if disp:
            self._set("add" if disp > 0 else "sub", d, bits, base, f"#{abs(disp):#x}")
        elif base != d or bits == 32 and m.index is None:
            self._set("mov", d, bits, base)

    def _i_xchg(self, i, mn, ops):
        a, b = self._reg(ops[0]), self._reg(ops[1])
        if a is None or b is None or a[1] != b[1]:
            return False
        t = self.temp()
        self.put("mov", f"{t}, {a[0]}")
        self._set("mov", a[0], a[1], b[0])
        self._set("mov", b[0], a[1], t)

    def _i_push(self, i, mn, ops):
        fr = self.frame[i]
        if self._pushes_frame(i) and fr < 0:
            self.put("stp", "x29, x30, [x15, #-0x10]!")
            return
        v = self.value(ops[0], 64)
        if v is None:
            return False
        if v[0] == "#":
            t = self.temp()
            self.put("mov", f"{t}, {v}")
            v = t
        if fr >= 0:
            self.put("str", f"{v}, [x15, #-8]!")
        else:
            self.put("sub", "x15, x15, #0x8")
            self.put("str", f"{v}, [x15, #-8]")

    def _i_pop(self, i, mn, ops):
        fr, r = self.frame[i], self._reg(ops[0], (64,))
        if r is None:
            return False
        if fr == 0 and ops[0] == "rbp":
            self.put("ldp", "x29, x30, [x15], #0x10")
        elif fr >= 0:
            self.put("ldr", f"{r[0]}, [x15], #8")
        else:
            self.put("ldr", f"{r[0]}, [x15, #-8]")
            self.put("add", "x15, x15, #0x8")
        self._wrote((r[0],))

    def _i_count(self, i, mn, ops):
        """The jumps on the count register, which `loop` decrements first. A flag that
        one of them reads was set before that and is not traced: it prints as `?`."""
        c = "w8" if mn == "jecxz" or self.ann[i][0] in getattr(
            self.ann, "ecx", ()) else "x8"
        t = _number(ops[0])
        if mn in ("jrcxz", "jecxz"):
            self.put("cbz", c, to=t)
            return
        self.put("sub", f"{c}, {c}, #1")
        self._wrote(("x8",))
        if mn == "loop":
            self.put("cbnz", c, to=t)
            return
        self.put("cbz", c, to=self.ann[i + 1][0] if i + 1 < self.n else self.stop)
        self.put("flags")
        self.put("b.eq" if mn == "loope" else "b.ne", to=t)

    def _i_away(self, i, mn, ops):
        """A return or a jump that restores more than an address (cfg._LEAVES)."""
        self.put("asm", f"|{_EVERY}")
        self.put("br", "x30")

    def _i_leave(self, i, mn, ops):
        self.put("mov", "x15, x29")
        self.put(*(("ldp", "x29, x30, [x15], #0x10") if self.frame[i] == 0 else
                   ("ldr", "x29, [x15], #8")))

    def _alu(self, i, mn, ops):
        """`add`, `sub`, `and`, `or` and `xor`."""
        arm = {"add": "add", "sub": "sub", "and": "and", "or": "orr", "xor": "eor"}[mn]
        (d, s), kind = ops, _SETS[mn]
        rd, wants = REGISTERS.get(d), self.wants.get(i)
        m = _memory(d) if rd is None else None
        bits = rd[1] if rd is not None else m.bits if m is not None else 0
        if rd is not None and rd[0] == "x15":
            n = _number(s)
            if bits != 64 or s == "rsp":
                return False
            if n is None:
                b = self.value(s, 64)
                if b is None:
                    return False
                self.put(arm, f"x15, x15, {b}")
                return
            if mn in ("add", "sub"):
                n -= (n >> 63) << 64
                if n < 0:
                    arm, n = ("sub" if arm == "add" else "add"), -n
            self.put(arm, f"x15, x15, #{n:#x}")
            # The C ABI's stack alignment, which only code about to call C makes.
            self.aligned = arm == "and" and n == (1 << 64) - 16
            return
        if m is not None:
            if bits < 32 and wants:
                return False
            b = self.value(s, bits)
            a = self.temp() if b is not None else None
            if a is None or not self.load(m, a):
                return False
            self._compute(i, arm, kind, wants, a, a, b, max(bits, 32))
            return self.store(m, a)
        if rd is not None and bits < 32 and not rd[2] and not wants:
            b = self.value(s, bits)
            if b is None:
                return False
            t = self.temp()
            self._set(arm, t, 32, rd[0], b if b[0] != "#" else
                      f"#{int(b[1:]) & (1 << bits) - 1:#x}")
            self._low(rd[0], t, bits)
            return
        if rd is None or bits < 32 or rd[2]:
            return False
        d = rd[0]
        if mn == "xor" and d == (REGISTERS.get(s) or " ")[0]:
            self._set("mov", d, 64, "#0")
            self.zero.add(d)
            if wants:
                self.compared(i, _LOGIC, d, "#0", bits)
            return
        mem = _memory(s)
        if mn == "add" and bits == 64 and mem is not None and not wants and (
                self.slots.get("heap_base") == mem.disp and mem.base == "x26"
                and mem.index is None and mem.ok and mem.bits == 64):
            self.put("add", f"{d}, {d}, x28, lsl #32")
            self._wrote((d,))
            return
        b = self.value(s, bits)
        if b is None:
            return False
        self._compute(i, arm, kind, wants, d, d, b, bits)

    def _compute(self, i, arm, kind, wants, d, a, b, bits):
        """Write `arm d, a, b`, and its flags where something reads them."""
        if arm == "add" and a == b and not wants:
            arm, b = "lsl", "#1"
        if b[0] == "#":
            n = int(b[1:])
            if arm in ("add", "sub") and n < 0:
                if not wants:
                    arm, n = ("sub" if arm == "add" else "add"), -n
            elif n < 0 and bits == 32:
                n += 1 << 32
            b = f"#{n:#x}"
        if wants and kind in ("add", "sub"):
            self._set(arm + "s", d, bits, a, b)
            self.means[i] = _ADD if kind == "add" else _SUB
            return
        self._set(arm, d, bits, a, b)
        if wants:
            self.compared(i, _LOGIC, d, "#0", bits)

    def _i_step(self, i, mn, ops):
        d, wants = self._reg(ops[0]), self.wants.get(i)
        if d is None:
            return False
        arm = "add" if mn == "inc" else "sub"
        self._set(arm + ("s" if wants else ""), d[0], d[1], d[0], "#1")
        if wants:
            self.means[i] = _STEP

    def _i_neg(self, i, mn, ops):
        d = self._reg(ops[0])
        if d is None:
            return False
        if self.wants.get(i):
            self._set("subs", d[0], d[1], "xzr", d[0])
            self.means[i] = _SUB
        else:
            self._set("neg", d[0], d[1], d[0])

    def _i_not(self, i, mn, ops):
        d = self._reg(ops[0])
        if d is None:
            return False
        self._set("mvn", d[0], d[1], d[0])

    def _i_shift(self, i, mn, ops):
        d, k, wants = self._reg(ops[0]), self._amount(i), self.wants.get(i)
        if d is None:
            return False
        (d, bits), arm = d, {"shr": "lsr", "sar": "asr"}.get(mn, "lsl")
        if k is None:
            if ops[1] != "cl":
                return False
            # The machine takes only the count's low bits, and a Dart shift takes all of
            # it.
            t = self.temp()
            self._set("and", t, bits, "x8", f"#{bits - 1:#x}")
            self._set(arm, d, bits, d, t)
            return
        if not k:
            if bits == 32:
                self._set("mov", d, 32, d)
            return
        after = None
        if wants and wants <= {"b", "ae"}:
            # The carry is the last bit shifted out.
            bit = bits - k if arm == "lsl" else k - 1
            t = self.temp()
            self.put("mov", f"{t}, {d}")
            self.put("tst", f"{self._w(t, bits)}, #{1 << bit:#x}")
            self.means[i] = {"b": "ne", "ae": "eq"}
        elif wants and wants <= {"o", "no"} and arm == "lsl" and k == 1:
            # Twice the value overflows where its top two bits differ, which is where
            # adding half the range to it goes past the top. This is the test of a new
            # Smi.
            t = self.temp()
            self.put("add", f"{self._w(t, bits)}, {self._w(d, bits)}, "
                            f"#{1 << (bits - 2):#x}")
            self.put("cmp", f"{self._w(t, bits)}, #0")
            self.means[i] = {"o": "lt", "no": "ge"}
        elif wants and wants <= {"e", "ne", "s", "ns"}:
            after = {k: _LOGIC[k] for k in wants}
        if arm == "lsr" and bits == 32 and k == 12:
            # The class id of a header word, extracted as arm64 does it
            # (`detect_dispatch`).
            self._set("ubfx", d, 64, d, "#0xc", "#0x14")
        else:
            self._set(arm, d, bits, d, f"#{k:#x}")
        if after:
            self.compared(i, after, d, "#0", bits)

    def _i_imul(self, i, mn, ops):
        if len(ops) == 1:
            bits = self._bits(ops[0])
            s = self.value(ops[0], 64) if bits == 64 else None
            if s is None:
                return False
            if s == "x3":
                t = self.temp()
                self.put("mov", f"{t}, {s}")
                s = t
            self.put("smulh", f"x3, x0, {s}")
            self.put("mul", f"x0, x0, {s}")
            self._wrote(("x0", "x3"))
            return
        d = self._reg(ops[0])
        if d is None:
            return False
        a = self.value(ops[-2] if len(ops) == 3 else ops[0], d[1])
        b = self.value(ops[-1], d[1])
        if a is None or b is None:
            return False
        if b[0] == "#":
            t = self.temp()
            self.put("mov", f"{t}, {b}")
            b = t
        self._set("mul", d[0], d[1], a, b)

    def _i_mul(self, i, mn, ops):
        s = self.value(ops[0], 64) if self._bits(ops[0]) == 64 else None
        if s is None:
            return False
        if s == "x3":
            t = self.temp()
            self.put("mov", f"{t}, {s}")
            s = t
        self.put("umulh", f"x3, x0, {s}")
        self.put("mul", f"x0, x0, {s}")
        self._wrote(("x0", "x3"))

    def _i_widen(self, i, mn, ops):
        if mn == "cdq":
            self._set("asr", "x3", 32, "x0", "#0x1f")
        elif mn == "cqo":
            self._set("asr", "x3", 64, "x0", "#0x3f")
        elif mn == "cwde":
            self._set("sxth", "x0", 32, "w0")
        elif mn == "cdqe":
            self.put("sxtw", "x0, w0")
            self._wrote(("x0",))
        else:
            self.raw(["x0"] if mn == "cbw" else ["x3"], ["x0", "x3"])

    def _i_idiv(self, i, mn, ops):
        # Only where rax was widened into rdx right before: any other dividend has 128
        # bits.
        bits = self._bits(ops[0])
        if (not i or i in self.leaders
                or self.ann[i - 1][1] != {32: "cdq", 64: "cqo"}.get(bits)):
            return False
        s = self.value(ops[0], bits)
        if s is None or s == "x3":
            return False
        t = self.temp()
        self._set("sdiv", t, bits, "x0", s)
        self._set("msub", "x3", bits, t, s, "x0")
        self._set("mov", "x0", bits, t)

    def _i_cmp(self, i, mn, ops):
        wants, bits = self.wants.get(i), self._bits(*ops)
        if not wants:
            return
        m = _memory(ops[1])
        if (ops[0] == "rsp" and self.frame[i] >= 0
                and m is not None and m.base == "x26" and m.index is None and m.ok):
            self.put("ldr", f"{_ADDR}, [x26, #{m.disp:#x}]")
            self.put("cmp", f"x15, {_ADDR}")
            self.means[i] = _SUB
            return
        if bits in (8, 16):
            return self._narrow_cmp(i, ops, bits, wants)
        a, b = self.value(ops[0], bits), self.value(ops[1], bits)
        if a is None or b is None or a[0] == "#":
            return False
        self.compared(i, _SUB, a, b, bits)

    def _narrow_cmp(self, i, ops, bits, wants):
        """A compare of bytes or half words, both extended to 32 bits: with zeros for
        equality or an unsigned order, with the sign for a signed one."""
        if wants <= {"e", "ne", "b", "ae", "a", "be"}:
            signed = False
        elif wants <= {"e", "ne", "l", "ge", "le", "g"}:
            signed = True
        else:
            return False
        got = []
        for tok in ops:
            n, r, m = _number(tok), REGISTERS.get(tok), _memory(tok)
            if n is not None:
                n &= (1 << bits) - 1
                got.append(f"#{n - (1 << bits) if signed and n >> (bits - 1) else n}")
                continue
            t = self.temp()
            if r is not None and not r[2]:
                self.put(f"{'s' if signed else 'u'}xt{'b' if bits == 8 else 'h'}",
                         f"{self._w(t, 32)}, {self._w(r[0], 32)}")
            elif m is None or not self.load(m, t, signed=32 if signed else 0):
                return False
            got.append(t)
        if got[0][0] == "#":
            return False
        self.compared(i, _SUB, got[0], got[1], 32)

    def _i_test(self, i, mn, ops):
        wants, bits = self.wants.get(i), self._bits(*ops)
        if not wants:
            return
        (a, b), n = ops, _number(ops[1])
        if bits < 32:
            # Only the low bits are tested, which a mask leaves. The sign is another bit.
            if not wants <= {"e", "ne", "a", "be"}:
                return False
            ra, rb = REGISTERS.get(a), REGISTERS.get(b)
            if ra is None:
                m, x = _memory(a), self.temp()
                if m is None or not self.load(m, x):
                    return False
            elif ra[2]:
                return False
            else:
                x = ra[0]
            full = (1 << bits) - 1
            if n is None and a != b:
                if rb is None or rb[2]:
                    return False
                t = self.temp()
                self._set("and", t, 32, x, rb[0])
                x = t
            self.put("tst", f"{self._w(x, 32)}, #{full if n is None else n & full:#x}")
            self.means[i] = _TST
            return
        x = self.value(a, bits)
        if x is None or x[0] == "#":
            return False
        if a == b:
            self.compared(i, _LOGIC, x, "#0", bits)
            return
        y = self.value(b, bits)
        if y is None:
            return False
        if y[0] == "#":
            y = f"#{int(y[1:]) & ((1 << bits) - 1):#x}"
        if wants <= set(_TST):
            y = y if y[0] == "#" else self._w(y, bits)
            self.put("tst", f"{self._w(x, bits)}, {y}")
            self.means[i] = _TST
            return
        t = self.temp()
        self._set("and", t, bits, x, y)
        self.compared(i, _LOGIC, t, "#0", bits)

    # -- calls and jumps -----------------------------------------------------------

    def _i_call(self, i, mn, ops):
        note, t = self.ann[i][3], _number(ops[0])
        self.zero.clear()
        if t is not None:
            self.put("bl", to=t, note=note)
            self.table.clear()
            return
        r, m = REGISTERS.get(ops[0]), _memory(ops[0])
        table, self.table = self.table, set()
        if r is not None and self._safepoint(i, r[0]):
            self.raw(["x16"], ["x16"], any_mem=True)
            return
        if r is not None:
            c, self.aligned = self.aligned, False
            for a, b in _SAVED.items() if c else ():
                self.put("mov", f"{b}, {a}")
            self.put("blr", r[0])
            for a, b in _SAVED.items() if c else ():
                self.put("mov", f"{a}, {b}")
            return
        if m is None or m.bits != 64 or not m.ok:
            return False
        stub = (self.through.get(m.disp) if m.base == "x26" and m.index is None else None)
        if stub is not None:
            # Stack checks call the stub through the thread; arm64 calls it directly.
            self.put("bl", to=_THREAD, note=f"  ; -> _iso_stub_{stub}Stub")
            return
        if (m.base in table and m.index is not None and m.scale == 8
                and not m.disp % 8):
            row = m.disp // 8
            if row:
                self.put("add" if row > 0 else "sub", f"x30, {m.index}, #{abs(row):#x}")
            else:
                self.put("mov", f"x30, {m.index}")
            self.put("ldr", "x30, [x21, x30, lsl #3]")
        elif not self.load(m, "x30"):
            return False
        self.put("blr", "x30")

    def _safepoint(self, i, r):
        """Whether the call at `i` is the slow way into or out of a safepoint, which
        preserves every register but r11 (GenerateEnterSafepointStub): `lock cmpxchg
        [thread + state], r11; mov r11, rax; pop rax; cmp r11, state; je past; mov r11,
        [thread + stub]; mov r11, [r11 + 7]; call r11` (EnterFullSafepoint and
        ExitFullSafepoint, assembler_x64.cc)."""
        ops = self.ops
        if r != "x16" or i < 7 or any(self._entered(j) for j in range(i - 6, i + 1)):
            return False
        at = i - 7
        stub = (_memory(ops[i - 2][1])
                if self.ann[i - 2][1] == "mov" and ops[i - 2][0] == "r11" else None)
        return (self.ann[at][1] == "lock cmpxchg"
                and ops[at][0].startswith("qword ptr [r14")
                and [self.ann[at + k][1] for k in (1, 2, 3, 4, 6)]
                == ["mov", "pop", "cmp", "je", "mov"]
                and ops[at + 1] == ["r11", "rax"] and ops[at + 2] == ["rax"]
                and ops[at + 3][0] == "r11"
                and i + 1 < self.n and self._target(at + 4) == self.ann[i + 1][0]
                and stub is not None and stub.base == "x26" and stub.index is None
                and ops[i - 1] == ["r11", "qword ptr [r11 + 7]"])

    def _i_jmp(self, i, mn, ops):
        note, t = self.ann[i][3], _number(ops[0])
        if t is not None:
            self.put("b", to=t, note=note)
            return
        r, m = REGISTERS.get(ops[0]), _memory(ops[0])
        if r is None:
            if m is None or m.bits != 64 or not self.load(m, _ADDR):
                # The target is not read: this is a jump these rows cannot name.
                self.put("asm", "|" + " ".join(self._regs(ops[0])))
                self.put("br", "x30")
                return
            r = (_ADDR,)
        self.put("br", r[0])

    def _i_ret(self, i, mn, ops):
        self.put("ret")

    def _read(self, i, mn, ops, cc):
        """`jcc`, `setcc` and `cmovcc`."""
        got = self._reader(i, cc)
        if i in self.held:              # one bit, which the jump tests itself
            self.put(*self.held.pop(i), to=_number(ops[0]))
            return
        if got is None:
            self.put("flags")
        if mn[0] == "j":
            t = _number(ops[0])
            if type(got) is tuple:
                if cc == "e":
                    self.put("b.vs", to=t)
                    self.put("b.eq", to=t)
                    return
                after = self.ann[i + 1][0] if i + 1 < self.n else self.stop
                self.put("b.vs", to=after)
                self.put("b.ne", to=t)
                return
            self.put("b." + (got or _SUB.get(cc, "vs")), to=t)
            return
        d = REGISTERS.get(ops[0])
        if mn.startswith("set"):
            if got is None or d is None or d[2]:
                self.raw(() if d is None else (d[0],), self._regs(ops[0]),
                         _memory(ops[0]) if d is None else None)
                return
            # Zero already, or made so by the `movzx` of the byte right after.
            whole = d[0] in self.zero or (
                self._is(i, 1, "movzx", None, ops[0])
                and self._reg(self.ops[i + 1][0]) == (d[0], 32))
            t = d[0] if whole else self.temp()
            if type(got) is tuple:
                h = self.temp()
                self.put("cset", f"{self._w(h, 32)}, {got[1]}")
                if cc == "e":           # equal, or unordered
                    self.put("csinc", f"w{t[1:]}, w{h[1:]}, wzr, vc")
                else:                   # neither
                    self.put("csel", f"w{t[1:]}, w{h[1:]}, wzr, vc")
            else:
                self.put("cset", f"{self._w(t, 32)}, {got}")
            self._wrote((d[0],))
            if not whole:
                self._low(d[0], t, 8)
            return
        d = self._reg(ops[0])
        s = self.value(ops[1], d[1]) if d is not None else None
        if s is None or type(got) is tuple or got is None:
            self.raw(self._regs(ops[0]), self._regs(ops[0]) + self._regs(ops[1]))
            return
        if any(d[0] in self._regs(o) for o in self.ops[self.flag[i][0]]):
            # `cmp rbx, rax; cmovl rbx, rax` writes a register it compared, and the lifter
            # drops a comparison at the row that does.
            t = self.temp()
            self._set("csel", t, d[1], s, d[0], got)
            self.put("mov", f"{d[0]}, {t}")
            return
        self._set("csel", d[0], d[1], s, d[0], got)

    # -- doubles -------------------------------------------------------------------

    def _x(self, tok):
        m = _XMM.match(tok)
        return m.group(1) if m else None

    def _fp(self, tok, kind):
        """The register a double (`d`) or single (`s`) operand is in, or None."""
        n = self._x(tok)
        if n is not None:
            return kind + n
        m = _memory(tok)
        if m is None or m.bits != {"d": 64, "s": 32}[kind]:
            return None
        t = kind + self.ftemp()[1:]
        return t if self._fload(m, t) else None

    def _fload(self, m, d):
        at = self.address(m)
        if at is None:
            return False
        self.put("ldr" if m.base == "x27" else "ldur", f"{d}, {at}", note=self._note(m))
        return True

    def _i_fmove(self, i, mn, ops):
        bits = {"movsd": 64, "movss": 32}.get(mn, 128)
        kind = {64: "d", 32: "s", 128: "q"}[bits]
        d, s = self._x(ops[0]), self._x(ops[1])
        if d is not None and s is not None:
            if bits == 32:
                return False            # the high half of the double is kept
            if bits == 64:
                self.put("fmov", f"d{d}, d{s}")
            else:
                self.put("mov", f"v{d}.16b, v{s}.16b")
            return
        m = _memory(ops[1] if d is not None else ops[0])
        if m is None or m.bits != bits or d is s is None:
            return False
        if d is not None:
            return self._fload(m, kind + d)
        at = self.address(m)
        if at is None:
            return False
        self.put("stur", f"{kind}{s}, {at}")

    def _i_farith(self, i, mn, ops):
        arm = {"addsd": "fadd", "subsd": "fsub", "mulsd": "fmul", "divsd": "fdiv"}[mn]
        d, b = self._x(ops[0]), self._fp(ops[1], "d")
        if d is None or b is None:
            return False
        self.put(arm, f"d{d}, d{d}, {b}")

    def _i_sqrtsd(self, i, mn, ops):
        d, b = self._x(ops[0]), self._fp(ops[1], "d")
        if d is None or b is None:
            return False
        self.put("fsqrt", f"d{d}, {b}")

    def _i_fxor(self, i, mn, ops):
        d = self._x(ops[0])
        if d is None or ops[0] != ops[1]:
            return False
        self.put("eor", f"v{d}.16b, v{d}.16b, v{d}.16b")

    def _i_cvtsi2sd(self, i, mn, ops):
        d, bits = self._x(ops[0]), self._bits(ops[1])
        s = self.value(ops[1], bits) if bits in (32, 64) else None
        if d is None or s is None:
            return False
        if bits == 32:
            t = self.temp()
            self.put("sxtw", f"{t}, {self._w(s, 32)}")
            s = t
        self.put("scvtf", f"d{d}, {s}")

    def _i_fcvt(self, i, mn, ops):
        to, of = ("s", "d") if mn == "cvtsd2ss" else ("d", "s")
        d, s = self._x(ops[0]), self._fp(ops[1], of)
        if d is None or s is None:
            return False
        self.put("fcvt", f"{to}{d}, {s}")

    def _i_fcmp(self, i, mn, ops):
        if not self.wants.get(i):
            return
        kind = "d" if mn.endswith("sd") else "s"
        a, b = self._fp(ops[0], kind), self._fp(ops[1], kind)
        if a is None or b is None:
            return False
        self.put("fcmp", f"{a}, {b}")
        self.means[i] = _FCMP

    # -- several instructions that are one thing -------------------------------------

    def _is(self, i, k, mn, *ops):
        """Whether the row `k` after `i` is `mn` with these operands (None for any), and
        no jump comes in at it."""
        j = i + k
        if j >= self.n or (k and j in self.leaders) or self.ann[j][1] != mn:
            return False
        got = self.ops[j]
        return len(got) == len(ops) and all(w is None or w == g for w, g in zip(ops, got))

    def _idiom(self, i) -> int:
        """Rewrite a sequence from `i` that compiled code uses for one operation into
        the rows expr.py knows for it. Returns how many instructions it took, or 0."""
        f = _IDIOMS.get(self.ann[i][1])
        if f is None:
            return 0
        for name in f:
            mark = len(self.out)
            took = getattr(self, name)(i)
            if took:
                return took
            del self.out[mark:], self.src[mark:]
        return 0

    def _d_barrier(self, i):
        """The write barrier: `mov r11b, [obj - 1]; shr r11d, 2; and r11d, [thread +
        mask]; test [val - 1], r11b; je past; call stub` (StoreBarrier,
        assembler_x64.cc). It leaves nothing of the program's in r11, and the row at
        which the lifter hides the barrier writes that register."""
        t8 = REGISTERS.get(self.ops[i][0])
        obj = _memory(self.ops[i][1])
        if t8 is None or t8[1] != 8 or t8[2] or obj is None or obj.disp != -1:
            return 0
        x = t8[0]
        if x != "x16":
            return 0
        mask = val = None
        if self._is(i, 2, "and", "r11d", None) and self._is(i, 3, "test", None, "r11b"):
            mask, val = _memory(self.ops[i + 2][1]), _memory(self.ops[i + 3][0])
        if (not self._is(i, 1, "shr", "r11d", "2") or mask is None or val is None
                or mask.base != "x26" or mask.index is not None
                or mask.disp != self.slots.get("barrier_mask", -1) or val.disp != -1
                or not self._is(i, 4, "je", None) or not self._is(i, 5, "call", None)
                and not (i + 5 < self.n and self.ann[i + 5][1] == "call")):
            return 0
        call = self.ann[i + 5]
        after = self.ann[i + 6][0] if i + 6 < self.n else self.stop
        if (self._target(i + 4) != after or self._entered(i + 5)
                or not ("WriteBarrier" in call[3]
                        or call[0] in getattr(self.ann, "barrier", ())
                        or self._through_thread(self.ops[i + 5]))):
            return 0
        self.put("tst", "x16, x28, lsr #32")
        self.put("b.eq", to=after)
        self.i = i + 5
        self._i_call(self.i, "call", self.ops[self.i])
        self._wrote(("x16",))
        return 6

    def _through_thread(self, ops):
        """Whether a call's operands are the entry of a barrier stub in the thread,
        which is how a deferred unit calls one (`ThreadSlots.barriers`, #575)."""
        m = _memory(ops[0]) if ops else None
        slots = getattr(self.ann, "thread_slots", None)
        return (slots is not None and m is not None and m.ok and m.bits == 64
                and m.base == "x26" and m.index is None and m.disp in slots.barriers)

    def _entered(self, i):
        """Whether a jump goes to row `i`. `leaders` is wider: it also has each row
        after a jump."""
        return self.ann[i][0] in self.targets

    def _d_box(self, i):
        """A 64-bit integer boxed: `lea rax, [s + s]; mov rbx, s; sar rbx, 30; add rbx,
        1; cmp rbx, 2; jb past; call AllocateMint`. The tagged value matters only where
        the jump is taken, since the call overwrites it otherwise, so arm64's `sbfiz`,
        which keeps 31 bits, gives the same result."""
        m = _memory(self.ops[i][1])
        s = m.base if m is not None else None
        if (self.ops[i][0] != "rax" or s is None or m.index != s or m.scale != 1
                or m.disp or not m.ok or s in ("x0", "x5", "x15")):
            return 0
        name = X64_REG[s]
        if not (self._is(i, 1, "mov", "rbx", name)
                and self._is(i, 2, "sar", "rbx", "0x1e")
                and self._is(i, 3, "add", "rbx", "1")
                and self._is(i, 4, "cmp", "rbx", "2")
                and self._is(i, 5, "jb", None) and i + 6 < self.n
                and self.wants.get(i + 4) == {"b"} and len(self.readers[i + 4]) == 1):
            return 0
        # A function with no frame of its own builds one around the call.
        c = i + 6 + 2 * (self.ann[i + 6][1] == "push" and self._is(i + 6, 1, "mov", "rbp",
                                                                   "rsp"))
        if (c >= self.n or self.ann[c][1] != "call"
                or "AllocateMint" not in self.ann[c][3]
                or any(self._entered(j) for j in range(i + 6, c + 1))):
            return 0
        self.put("asr", f"x5, {s}, #0x1e")
        self.put("add", "x5, x5, #0x1")
        self.put("sbfiz", f"x0, {s}, #1, #0x1f")
        self.put("cmp", f"{s}, x0, asr #1")
        self.put("b.eq", to=self._target(i + 5))
        self._wrote(("x0", "x5"))
        return 6

    def _d_untag(self, i):
        """A Smi untagged, `movsxd d, s; sar d, 1`. Where the value may be a Mint this
        is also the test of its tag, `jae past`: the carry is the bit shifted out."""
        d, s = REGISTERS.get(self.ops[i][0]), REGISTERS.get(self.ops[i][1])
        if (d is None or s is None or d[1] != 64 or s[1] != 32 or "x15" in (d[0], s[0])
                or not self._is(i, 1, "sar", self.ops[i][0], "1")):
            return 0
        d, s, wants = d[0], s[0], self.wants.get(i + 1)
        if not wants:
            self._set("sbfx", d, 64, s, "#1", "#0x1f")
            return 2
        if not wants <= {"b", "ae"}:
            return 0
        if (d != s and self.readers[i + 1] == [i + 2] and self.ann[i + 2][1][0] == "j"
                and i + 2 not in self.leaders):
            self._set("sbfx", d, 64, s, "#1", "#0x1f")
            self.i = i + 2
            self.put("tbz" if "ae" in wants else "tbnz", f"{self._w(s, 32)}, #0",
                     to=self._target(i + 2))
            return 3
        if d == s:
            t = self.temp()
            self.put("mov", f"{t}, {s}")
            s = t
        self.put("tst", f"{self._w(s, 32)}, #0x1")
        self._set("sbfx", d, 64, s, "#1", "#0x1f")
        self.means[i + 1] = {"b": "ne", "ae": "eq"}
        return 2

    def _d_class_id(self, i):
        """The class id out of an object's header, `mov r32, [obj - 1]; shr r32, 12`.
        As on arm64, the header is read whole and bits 12 to 31 are taken. The wider
        read is safe because the bits above 31 are not used."""
        r = REGISTERS.get(self.ops[i][0])
        m = _memory(self.ops[i][1])
        if (r is None or r[1] != 32 or m is None or m.bits != 32 or m.disp != -1
                or not m.ok or m.index is not None
                or m.base in ("x15", "x26", "x27", None)
                or not self._is(i, 1, "shr", self.ops[i][0], "0xc")
                or self.wants.get(i + 1)):
            return 0
        self.put("ldur", f"{r[0]}, [{m.base}, #-1]")
        self._set("ubfx", r[0], 64, r[0], "#0xc", "#0x14")
        return 2

    def _d_bit(self, i):
        """One bit tested and branched on: `test r, 1 << k; je past` is `tbz`."""
        r, n = REGISTERS.get(self.ops[i][0]), _number(self.ops[i][1])
        if r is None or n is None or r[2] or self.readers.get(i) != [i + 1]:
            return 0
        n &= (1 << r[1]) - 1
        cc = _reads_flags(self.ann[i + 1][1])
        if (not n or n & (n - 1) or cc not in ("e", "ne") or i + 1 in self.leaders
                or self.ann[i + 1][1][0] != "j"):
            return 0
        k = n.bit_length() - 1
        self.i = i + 1
        self.put("tbz" if cc == "e" else "tbnz",
                 f"{self._w(r[0], 64 if k > 31 else 32)}, #{k:#x}" if k else
                 f"{self._w(r[0], 32)}, #0", to=self._target(i + 1))
        return 2

    def _d_check(self, i):
        """The stack check of a function with no frame.

        It compares the limit with rsp, which is 8 below what these rows call SP there.
        So it is written as arm64's check only where it is nothing but a stack check:
        the branch goes to a call of a stack overflow stub, in a frame of its own, and
        back."""
        m, slots = _memory(self.ops[i][1]), getattr(self.ann, "thread_slots", None)
        if (self.ops[i][0] != "rsp" or self.frame[i] != -1 or m is None or not m.ok
                or slots is None or m.base != "x26" or m.index is not None
                or m.disp != slots.stack_limit or not self._is(i, 1, "jbe", None)):
            return 0
        j = self._jump_to(i + 1)
        if j is None or j + 5 >= self.n:
            return 0
        call = _memory(self.ops[j + 2][0]) if self.ann[j + 2][1] == "call" else None
        if not (self._pushes_frame(j) and call is not None and call.ok
                and call.base == "x26" and call.index is None
                and call.disp in (slots.so_nofpu, slots.so_fpu)
                and self._is(j, 3, "mov", "rsp", "rbp") and self._is(j, 4, "pop", "rbp")
                and self._target(j + 5) == self.ann[i + 2][0]
                and self.ann[j + 5][1] == "jmp"):
            return 0
        self.put("ldr", f"{_ADDR}, [x26, #{m.disp:#x}]")
        self.put("cmp", f"x15, {_ADDR}")
        self.put("b.ls", to=self._target(i + 1))
        return 2

    def _fpu_run(self, i, saves: bool):
        """The FPU registers a run of `movups` rows from row `i` on saves to
        [rsp], [rsp + 0x10] and up, or restores from there: the lowest first, as the
        assembler writes them. No jump comes in past the first row of the whole."""
        out = []
        while i + len(out) < self.n and self.ann[i + len(out)][1] == "movups":
            if (out or saves) and i + len(out) in self.leaders:
                break
            ops = self.ops[i + len(out)]
            at = f"xmmword ptr [rsp + {16 * len(out):#x}]" if out else "xmmword ptr [rsp]"
            if len(ops) != 2 or ops[0 if saves else 1] != at:
                break
            x = self._x(ops[1 if saves else 0])
            if x is None or x in out:
                break
            out.append(x)
        return out

    def _d_save(self, i):
        """Whole FPU registers pushed, `sub rsp, 0x20; movups [rsp], x; movups
        [rsp + 0x10], y`: the slow path of an allocation keeps every live one so."""
        if (self.ops[i][0] != "rsp" or self.wants.get(i) or self.frame[i] < 0
                or i + 1 >= self.n):
            return 0
        regs = self._fpu_run(i + 1, True)
        if not regs or self.ops[i][1] != f"{16 * len(regs):#x}":
            return 0
        for x in reversed(regs):
            self.put("str", f"q{x}, [x15, #-0x10]!")
        return 1 + len(regs)

    def _d_restore(self, i):
        """Whole FPU registers popped, `movups x, [rsp]; movups y, [rsp + 0x10];
        add rsp, 0x20`."""
        regs = self._fpu_run(i, False)
        k = len(regs)
        if (not k or self.frame[i] < 0 or self.wants.get(i + k)
                or not self._is(i, k, "add", "rsp", f"{16 * k:#x}")):
            return 0
        for x in regs:
            self.put("ldr", f"q{x}, [x15], #0x10")
        return k + 1

    def _d_sign(self, i):
        """A double negated or made positive: `mov r, [thread + slot]; movups t, [r];
        xorpd t, x`, where the thread holds a pointer to the mask, or `andpd` for the
        magnitude. Either operand of the last row may be the mask."""
        r, m = self._reg(self.ops[i][0], (64,)), _memory(self.ops[i][1])
        if r is None or m is None or m.base != "x26" or m.index is not None or not m.ok:
            return 0
        for slot, mns, arm in (("double_negate", ("xorps", "xorpd"), "fneg"),
                               ("double_abs", ("andps", "andpd"), "fabs")):
            if self.slots.get(slot) != m.disp or m.bits != 64:
                continue
            ptr = f"xmmword ptr [{self.ops[i][0]}]"
            for mv in ("movups", "movaps", "movupd", "movapd"):
                if self._is(i, 1, mv, None, ptr):
                    t = self.ops[i + 1][0]
                    for mn in mns:
                        if self._is(i, 2, mn, None, None):
                            a, b = self.ops[i + 2]
                            x = b if a == t else a if b == t else None
                            if x is None or x == t or self._x(x) is None:
                                return 0
                            self.load(m, r[0])
                            self._wrote((r[0],))
                            if a != t:      # the mask stays in its own register
                                self._fload(_memory(ptr), "q" + self._x(t))
                            self.put(arm, f"d{self._x(a)}, d{self._x(x)}")
                            return 3
            for mn in mns:
                if self._is(i, 1, mn, None, ptr):
                    self.load(m, r[0])
                    self._wrote((r[0],))
                    d = self._x(self.ops[i + 1][0])
                    self.put(arm, f"d{d}, d{d}")
                    return 2
        return 0


#: Mnemonic -> the `_i_` method it shares with others.
_METHOD = {**dict.fromkeys(TRAPS, "trap"), **dict.fromkeys(_X64_COUNT, "count"),
           **dict.fromkeys(_LEAVES - {"ret", "br", "bx"}, "away"),
           "movabs": "mov", "movsxd": "movsx", "inc": "step", "dec": "step",
           "shl": "shift", "sal": "shift", "shr": "shift", "sar": "shift",
           "retn": "ret",
           **dict.fromkeys(("add", "sub", "and", "or", "xor"), "alu_"),
           **dict.fromkeys(("cdq", "cqo", "cwde", "cdqe", "cwd", "cbw"), "widen"),
           **dict.fromkeys(("movsd", "movss", "movaps", "movups", "movapd", "movupd",
                            "movdqa", "movdqu"), "fmove"),
           **dict.fromkeys(("addsd", "subsd", "mulsd", "divsd"), "farith"),
           **dict.fromkeys(("xorps", "xorpd", "pxor"), "fxor"),
           **dict.fromkeys(("cvtsd2ss", "cvtss2sd"), "fcvt"),
           **dict.fromkeys(("comisd", "ucomisd", "comiss", "ucomiss"), "fcmp")}
_Tr._i_alu_ = _Tr._alu
#: The first mnemonic of each sequence `_Tr._idiom` reads.
_IDIOMS = {"mov": ("_d_barrier", "_d_class_id", "_d_sign"), "lea": ("_d_box",),
           "movsxd": ("_d_untag",), "test": ("_d_bit",), "cmp": ("_d_check",),
           "sub": ("_d_save",),
           "movups": ("_d_restore",)}

_UNSEEN = object()
#: Modelled above, and raw with the first operand written where one form of it is not.
_PLAIN = frozenset("""
mov movabs movzx movsx movsxd lea not cvtsi2sd cvtsd2ss cvtss2sd addsd subsd mulsd divsd
movsd movss movaps movups movapd movupd movdqa movdqu imul pop
""".split())


def translate(ann, mono=None, cut_end=None, plain=(), raw=()) -> Rows:
    """The rows expr.py reads for the annotated x86_64 rows `ann` (module docstring).
    `plain` has the instructions not to be read as part of a longer sequence, and `raw`
    those to keep as they are, both by their place in `ann`."""
    return _Tr(ann, mono, cut_end, plain, raw).run()


def bare(image, dis) -> Rows:
    """The rows of a function as `translate` writes them, for callers outside a lift:
    no notes, but with what the release's thread holds."""
    from .branches import row_kinds
    from .disasm import annotate
    from .vmstubs import thread_slots
    ann = annotate(dis, {}, None, kinds=row_kinds(image, dis))
    ann.thread_slots = thread_slots(image)
    return translate(ann)


def over_c(rows) -> list:
    """`rows` with each C call as one row that writes what its ABI lets it write. The
    rows `_i_call` puts around a call copy rbx, r12 and r13 out and back. Those copies
    are not reads: otherwise an FFI trampoline of one argument appears to take one in
    rbx too (#589)."""
    out, n = list(rows), len(_SAVED)
    to = [f"{b}, {a}" for a, b in _SAVED.items()]
    back = [f"{a}, {b}" for a, b in _SAVED.items()]
    gone = " ".join(sorted(VOLATILE - _SAVED.keys()))
    for i in range(n, len(out) - n):
        around = out[i - n:i] + out[i + 1:i + 1 + n]
        if out[i][1] == "blr" and [r[1] for r in around] == ["mov"] * 2 * n and (
                [r[2] for r in around] == to + back):
            for k in (*range(i - n, i), *range(i + 1, i + 1 + n)):
                out[k] = (out[k][0], "nop", *out[k][2:])
            out[i] = (out[i][0], "asm", f"{gone}|{out[i][2]}", *out[i][3:])
    return out


class Callers:
    """Who calls a function directly, and the rows after each such call, for
    expr.make_return_resolver. A `call` is the byte E8 and four of displacement, which
    other bytes can match by chance. So the index holds each place that could be a
    call, and one counts only where the caller's own instructions have it (`_calls`)."""

    #: How many instructions are decoded at a time.
    STEP = 16

    def __init__(self, image, ranges):
        self.image, self.ranges = image, ranges
        self._called: dict = {}

    def index(self) -> dict:
        """{range: the pc_offset of each place that may call it}."""
        text, out = self.image.text, {}
        starts = {cr.pc_offset: k for k, cr in enumerate(self.ranges)}
        offs = getattr(self.image, "entry_offsets", None) or {}
        for pc, off in offs.items():
            if off is not None and pc in starts:
                starts[pc + off] = starts[pc]
        at = text.find(b"\xe8")
        while 0 <= at < len(text) - 4:
            k = starts.get(at + 5 + int.from_bytes(text[at + 1:at + 5], "little",
                                                   signed=True))
            if k is not None:
                out.setdefault(k, []).append(at)
            at = text.find(b"\xe8", at + 1)
        return out

    def _calls(self, k) -> frozenset:
        """The pc_offset of each direct call in range `k`."""
        got = self._called.get(k)
        if got is None:
            from .disasm import disassemble_range
            got = self._called[k] = frozenset(
                a for a, mn, op in disassemble_range(self.image, self.ranges[k])
                if _bare(mn) == "call" and _number(op) is not None)
        return got

    def _window(self, k, pc) -> Rows:
        """The rows of the next STEP instructions of range `k` from `pc`. The frame and
        the flags there are not known, nor which flags are read later."""
        from .disasm import CodeRange, disassemble_range
        end = self.ranges[k].pc_offset + (self.ranges[k].size or 0)
        if not self.ranges[k].pc_offset <= pc < end:
            return Rows()
        return bare(self.image, disassemble_range(
            self.image, CodeRange(pc, end - pc, -1), max_insns=self.STEP))

    def after(self, site, k, most) -> list:
        """The rows after the call at `site` in range `k`, `most` of them; none where
        the range has no direct call there."""
        if site not in self._calls(k):
            return []
        return [r[:3] for r in self._window(k, site + 5)[:most]]

    def walk(self, site, k, most):
        """(where the rows after the call at `site` begin, a function from an address
        to (mnemonic, operands) from there on, `most` rows in all), or (None, _) where
        the range has no direct call there. Rows are read as they are asked for, and a
        jump's operand says where the rows it goes to will be."""
        rows, goes, bases = {}, {}, {}

        def enter(pc):
            if pc not in bases:
                bases[pc] = BASE + (len(bases) + 1 << 24)
                goes[bases[pc]] = pc
            return bases[pc]

        def at(a):
            if a in rows:
                return rows[a]
            pc = goes.pop(a, None)
            if pc is None or len(rows) >= most:
                return None
            win = self._window(k, pc)
            for j, (_a, mn, op, _n) in enumerate(win):
                if mn[0] in "bt" and mn != "bl" and "#0x" in op:
                    head, _, t = op.rpartition("#")
                    if mn == "b" or mn[1:2] == "." or mn[:2] == "tb":
                        t = int(t, 16)
                        t = a + t - BASE if t >= BASE else enter(t)
                        op = f"{head}#{t:#x}"
                rows[a + 4 * j] = (mn, op)
            goes[a + 4 * len(win)] = win.stop
            return rows.get(a)
        if site not in self._calls(k):
            return None, at
        return enter(site + 5), at


# -- the lift ------------------------------------------------------------------------

class _Show:
    """Prints a row's address as a marker that `spelled` finds and replaces."""

    def __init__(self, show):
        self.show = show
        if hasattr(show, "label"):
            self.label = show.label
        if hasattr(show, "callee"):         # a callee is a range of its own, by pc_offset
            self.callee = show.callee

    def __call__(self, addr, op):
        return op

    def address(self, addr):
        return f"\x03{addr:x}\x04"

    def mark(self, addr):
        return f"\x01{addr:x}\x02"


class _Real:
    """A resolver by pc_offset that also accepts the address of a row."""

    def __init__(self, of, rows):
        self._of, self._rows = of, rows

    def __call__(self, pc, *more):
        return self._of(self._rows.back(pc), *more)

    def __getattr__(self, name):
        got = getattr(self._of, name)
        return _Real(got, self._rows) if callable(got) else got


#: How many times a function is lifted again, each time with a few more instructions kept
#: raw, before all that are left are. Compiled code takes two at most.
_AGAIN = 4


def lift(ann, *, arch, show=None, cut_end=None, returns=None, arity=None, mono=None,
         **more):
    """`expr.lift_function` for x86_64 rows.

    An instruction that several rows stand for may end up modelled in part: a row the
    lifter keeps raw prints the whole instruction, and the others then repeat part of
    what it did. A function where that happened is lifted again with the instruction
    kept whole (`_torn`)."""
    from . import expr as E
    plain, raw = set(), set()
    for n in range(len(ann) + 2):
        rows = translate(ann, mono, cut_end, plain, raw)
        body = E.lift_function(
            rows, arch=arch, show=_Show(show), cut_end=rows.forth(cut_end),
            returns=None if returns is None else _Real(returns, rows),
            arity=None if arity is None else _Real(arity, rows),
            mono=rows.at.get(mono), **more)
        torn = _torn(body, rows, E._def_use)
        if not torn:
            break
        for i, took in torn:
            if n >= _AGAIN:
                plain.update(range(len(ann)))
                raw.update(k for k, _t in torn)
            elif i in plain or took == 1:
                raw.add(i)
            plain.add(i)
    out = E.Body(spelled(body, rows, ann, show))
    out.calls = tuple((_named(n), kind, None if to == _THREAD else to, times)
                      for n, kind, to, times in body.calls)
    out.strings, out.stack_read = body.strings, body.stack_read
    out.stack_params = body.stack_params
    return out


_MARKED = re.compile("\x01([0-9a-f]+)\x02")
_HELPERS = frozenset(_TEMPS + _FTEMPS + (_ADDR, "x30"))


def _torn(lines, rows, def_use) -> set:
    """The instructions, (place, how many), that `lines` print raw from one row while
    another of their rows also has an effect. A row before it that only works out an
    address or a value for it, in one of this module's registers, does not count."""
    out = set()
    for ln in lines:
        for m in _MARKED.finditer(ln):
            a = int(m.group(1), 16)
            i, took, ks = rows.group[a]
            k = (a - BASE) // 4
            if rows[k][1] == "br" and took == 1:
                continue            # the jump itself, through what its load put in x17
            if rows[ks[-1]][1] == "br" and rows[k][1] == "asm":
                continue            # a jump these rows cannot name
            if took > 1 or k != ks[-1] or any(
                    rows[j][1][:2] == "st" or not def_use(*rows[j][1:3])[0] <= _HELPERS
                    for j in ks[:-1]):
                out.add((i, took))
    return out


# -- the text ------------------------------------------------------------------------

#: What `spelled` reads in a line: a string literal, which stays; a label, or a function
#: with no name, by its address; a row's place; and a register that stands alone. A
#: register name after a dot is a field or a method, one inside a word is not a register,
#: and one before a colon, `x1: `, is a named argument.
_TOKEN = re.compile(r"""('(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*")"""
                    r"|\b((?:L|sub)_)0x([0-9a-f]{12,})\b"
                    "|\x03([0-9a-f]+)\x04"
                    r"|(?<![\w.$@#])([xwdsqv](?:3[01]|[12]?\d))(?=_unknown|(?![\w$@(:]))")
_FLAT = re.compile("(\\s*)\x03([0-9a-f]+)\x04  ")
_HOLDS = re.compile(r", (?=[\w]+ holds )")


def _named(text: str) -> str:
    """`text` with the rows' registers under the machine's names."""
    return _TOKEN.sub(lambda m: _register(m.group(5)) if m.group(5) else m.group(), text)


def _register(t: str) -> str:
    return X64_REG.get(("x" if t[0] in "xw" else "d") + t[1:], t)


def spelled(lines, rows: Rows, ann, show=None) -> list:
    """The lifter's lines about `rows` turned into lines about the binary: registers
    under their own names, labels at the instructions they stand for, and each raw
    instruction as x86_64 wrote it."""
    where = getattr(show, "address", lambda a: f"0x{a:x}")

    def token(m):
        word, kind, at, place, reg = m.groups()
        if word:
            return word
        if reg:
            return _register(reg)
        if place:
            return where(rows.back(int(place, 16)))
        return f"{kind}0x{rows.back(int(at, 16)):x}"

    def shown(i):
        a, mn, op = ann[i][:3]
        return f"{mn} {show(a, op) if show is not None else op}".rstrip()

    out, last = [], None
    for ln in lines:
        flat = _FLAT.match(ln)
        if flat is not None:
            i, took, ks = rows.group[int(flat.group(2), 16)]
            if i != last:
                out += [f"{flat.group(1)}{where(ann[j][0])}  {shown(j)}{ann[j][3]}"
                        for j in range(i, i + took)]
            last = i
            continue
        last = None
        m = _MARKED.search(ln)
        if m is None:
            out.append(_TOKEN.sub(token, ln))
            continue
        at = int(m.group(1), 16)
        i, _took, ks = rows.group[at]
        k = (at - BASE) // 4
        if rows[k][1] == "br" and k > ks[0] and rows[k - 1][1] == "asm":
            continue                # the line before is its instruction
        pad = ln[:len(ln) - len(ln.lstrip())]
        held = [_TOKEN.sub(token, h) for h in _HOLDS.split(ln[m.end():].strip()) if h]
        held = [h for h in held if not h.startswith("tmp ")
                and not (h.startswith("rsp ") and i in rows.apart)
                and not re.fullmatch(r"(\w+) holds \1", h)]
        out.append(pad + shown(i) + (f"   // {', '.join(held)}" if held else ""))
    return out
