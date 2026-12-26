"""Shared mini-language interpreter, CPU event trace, alignment and site labels (RULES.md)."""
import os, sys, re, struct, random
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import core
from core import parse, Undecidable, BASE, STUB, END, MEM, MEMSZ, STACK_LO, M64, UREG, make_env, draw, patch_calls, s64
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_LITTLE_ENDIAN, UC_HOOK_MEM_WRITE, UC_HOOK_MEM_READ, UC_HOOK_CODE
from unicorn import arm64_const as A

CLOBBER = [f"x{i}" for i in list(range(1, 15)) + [16, 17]]
NENV = 8
md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
md.detail = True


class Abort(Exception):
    pass


def heap(addr):
    return MEM <= addr < STACK_LO


# ------------------------------------------------------------------ CPU trace
class CpuTrace:
    def __init__(self):
        uc = Uc(UC_ARCH_ARM64, UC_MODE_LITTLE_ENDIAN)
        uc.mem_map(BASE, 0x4000)
        uc.mem_map(MEM, MEMSZ)
        uc.hook_add(UC_HOOK_MEM_WRITE, self._wr)
        uc.hook_add(UC_HOOK_CODE, self._stub, begin=STUB, end=STUB)
        uc.mem_write(STUB, struct.pack("<I", 0xD65F03C0))
        self.uc = uc

    def _wr(self, uc, acc, at, size, val, _d):
        if heap(at):
            pc = uc.reg_read(A.UC_ARM64_REG_PC) - BASE
            self.ev.append(("store", pc, at, size, val & ((1 << (8 * size)) - 1)))

    def _stub(self, uc, addr, size, _d):
        k = self.ncall
        self.ncall += 1
        self.ev.append(("call", uc.reg_read(UREG[30]) - 4 - BASE, "callee", uc.reg_read(UREG[1])))
        uc.reg_write(UREG[0], self.rets[k % len(self.rets)])
        for i in list(range(1, 15)) + [16, 17]:
            uc.reg_write(UREG[i], 0xDEAD000000000000 | (k << 8) | i)

    def run(self, code, regs, mem, rets):
        uc = self.uc
        self.ev, self.ncall, self.rets = [], 0, rets
        uc.mem_write(BASE, code + b"\0" * 8)
        uc.ctl_remove_cache(BASE, BASE + 0x4000)   # unicorn keeps translated blocks across writes
        uc.mem_write(MEM, mem)
        for i in range(31):
            uc.reg_write(UREG[i], regs[f"x{i}"])
        uc.reg_write(A.UC_ARM64_REG_NZCV, 0)
        try:
            uc.emu_start(BASE, END, count=4000)
        except Exception:
            return None
        if uc.reg_read(A.UC_ARM64_REG_PC) != END:
            return None
        self.ev.append(("ret", -1, uc.reg_read(UREG[0])))
        return self.ev


def envs(pid, n=NENV):
    rng = random.Random(pid * 1000 + 17)
    out = []
    for _ in range(n):
        regs, mem = make_env(rng, [5, 6, 20])
        rets = [draw(rng) for _ in range(8)]
        out.append((regs, mem, rets))
    return out


# ------------------------------------------------------------------ structure
SINGLE_IF = re.compile(r"^if \((.+)\) (?!\{)(.+;)$")


def _split_single_if(s):
    """`if (E) stmt;` with balanced E."""
    if not s.startswith("if (") or s.endswith("{"):
        return None
    depth = 0
    for i in range(3, len(s)):
        c = s[i]
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                rest = s[i + 1:].strip()
                if rest.endswith(";") and not rest.startswith("{"):
                    return s[4:i], rest
                return None
    return None


#: A statement with a label of its own: `L_0x1466c: while (true) {`.
LABELLED = re.compile(r"^(\w+): ((?:while|if|for) \(.*\) \{|do \{|try \{|\{)$")


def compile_lines(lines):
    """(ops, labels) of a text's lines. `break L;` leaves the statement labelled L and
    `continue L;` starts the next round of the loop labelled L, from any depth in it."""
    ops, stack, n, named = [], [], [0], []

    def gen():
        n[0] += 1
        return f"#{n[0]}"

    def loop_of():
        for fr in reversed(stack):
            if fr[0] in ("loop", "do"):
                return fr
        return None

    def emit_simple(s):
        if s == "break;":
            fr = loop_of()
            ops.append(("jump", fr[2]) if fr else ("abort", "break outside a loop"))
        elif s == "continue;":
            fr = loop_of()
            ops.append(("jump", fr[3] if fr[0] == "do" else fr[1]) if fr else ("abort", "continue outside a loop"))
        elif re.match(r"^goto (\w+);$", s):
            ops.append(("jump", s[5:-1].strip()))
        elif re.match(r"^(?:break|continue) \w+;$", s):
            word, name = s[:-1].split()
            fr = next((f for l, f in reversed(named) if l == name
                       and any(f is x for x in stack)), None)
            if fr is None or word == "continue" and fr[0] not in ("loop", "do"):
                raise Undecidable(f"{word} of no statement {name}")
            ops.append(("jump", fr[3] if word == "continue" and fr[0] == "do" else
                        fr[1] if word == "continue" else fr[2]))
        else:
            ops.append(("stmt", s))

    joined = []
    for s in lines:
        if not s:
            continue
        if joined and joined[-1] == "}" and (s == "else {" or (s.startswith("else if (") and s.endswith("{"))):
            joined[-1] = "} " + s             # `}` and `else {` on separate lines
            continue
        joined.append(s)
    for s in joined:
        label = LABELLED.match(s)
        depth = len(stack)
        if label:                             # a goto may name the label as well
            ops.append(("label", label.group(1)))
            s = label.group(2)
        if s.startswith("if (") and s.endswith(") {"):
            els, end = gen(), gen()
            ops.append(("jz", s[4:-3], els))
            stack.append(["if", els, end, False])
        elif s.startswith("} else if (") and s.endswith(") {"):
            if not stack or stack[-1][0] != "if":
                raise Undecidable("else without if")
            fr = stack[-1]
            ops.append(("jump", fr[2]))
            ops.append(("label", fr[1]))
            fr[1] = gen()
            ops.append(("jz", s[11:-3], fr[1]))
        elif s in ("} else {",):
            if not stack or stack[-1][0] != "if":
                raise Undecidable("else without if")
            fr = stack[-1]
            ops.append(("jump", fr[2]))
            ops.append(("label", fr[1]))
            fr[3] = True
        elif s == "while (true) {" or s == "for (;;) {":
            top, end = gen(), gen()
            ops.append(("label", top))
            stack.append(["loop", top, end])
        elif s.startswith("while (") and s.endswith(") {"):
            top, end = gen(), gen()
            ops.append(("label", top))
            ops.append(("jz", s[7:-3], end))
            stack.append(["loop", top, end])
        elif s == "do {":
            top, end, cont = gen(), gen(), gen()
            ops.append(("label", top))
            stack.append(["do", top, end, cont])
        elif s.startswith("} while (") and s.endswith(");"):
            if not stack or stack[-1][0] != "do":
                raise Undecidable("do-while without do")
            fr = stack.pop()
            ops.append(("label", fr[3]))
            ops.append(("jnz", s[9:-2], fr[1]))
            ops.append(("label", fr[2]))
        elif s == "try {":
            els, end = gen(), gen()
            stack.append(["if", els, end, False])
        elif s.startswith("} catch") or s.startswith("} on ") or s == "} finally {":
            if not stack or stack[-1][0] != "if":
                raise Undecidable("catch without try")
            fr = stack[-1]
            if s == "} finally {":
                continue                       # finally runs after the try body
            ops.append(("jump", fr[2]))        # no planted program throws
            ops.append(("label", fr[1]))
            fr[3] = True
        elif s == "{":
            stack.append(["blk", None, gen()])
        elif s == "}":
            if not stack:
                raise Undecidable("unbalanced }")
            fr = stack.pop()
            if fr[0] == "if":
                if not fr[3]:
                    ops.append(("label", fr[1]))
                ops.append(("label", fr[2]))
            elif fr[0] == "loop":
                ops.append(("jump", fr[1]))
                ops.append(("label", fr[2]))
            elif fr[0] == "do":
                raise Undecidable("do closed without while")
            else:
                ops.append(("label", fr[2]))
        elif re.match(r"^\w+:;?$", s):
            ops.append(("label", s.rstrip(";").rstrip(":")))
        else:
            sp = _split_single_if(s)
            if sp:
                end = gen()
                ops.append(("jz", sp[0], end))
                emit_simple(sp[1])
                ops.append(("label", end))
            elif s.endswith("{") or s.startswith("}"):
                raise Undecidable(f"structure {s[:40]!r}")
            else:
                emit_simple(s)
        if label:
            if len(stack) != depth + 1:
                raise Undecidable(f"label of no statement {s[:40]!r}")
            named.append((label.group(1), stack[-1]))
    if stack:
        raise Undecidable("block never closed")
    labels = {}
    for i, op in enumerate(ops):
        if op[0] == "label":
            labels.setdefault(op[1], i)
    return ops, labels


# ------------------------------------------------------------------ dialect base
class Dialect:
    name = "base"
    callee = set()
    asm = False
    ALIAS = {}

    def body_lines(self, text):
        raise NotImplementedError

    def reg_of(self, n):
        n = self.ALIAS.get(n, n)
        if re.fullmatch(r"x\d+", n) and int(n[1:]) <= 30:
            return n
        if n in ("xzr", "wzr"):
            return "xzr"
        return None

    def attr(self, fname):
        """(offset, width) of a field spelling, or ('ret', k) for a call-result part, or None."""
        return None


def strip_comments(s):
    s = re.sub(r"/\*.*?\*/", "", s)
    k = s.find("//")
    if k >= 0:
        s = s[:k]
    return s.strip()


# ------------------------------------------------------------------ the mini-language interpreter
class Run:
    def __init__(self, dialect, regs, mem, rets, words, level, mutate=None):
        self.d = dialect
        self.reg = {k: v for k, v in regs.items()}
        self.tmp = {}
        self.mem = bytearray(mem)
        self.memunk = set()
        self.rets = rets
        self.words = words
        self.level = level
        self.ncall = 0
        self.ev = []
        self.stopped = None
        self.mutate = mutate or {}
        self.at = -1

    # values: int or None (unknown)
    def lookup(self, n):
        if n in self.tmp:
            return self.tmp[n]
        r = self.d.reg_of(n)
        if r == "xzr":
            return 0
        if r:
            return self.reg[r]
        if n in ("true",):
            return 1
        if n in ("false",):
            return 0
        return None                            # a name the text never defined

    def load(self, addr, width):
        if addr is None:
            return None
        width = width or 8
        off = addr - MEM
        if not (0 <= off <= MEMSZ - width):
            return None
        if any(a in self.memunk for a in range(addr, addr + width)):
            return None
        return int.from_bytes(self.mem[off:off + width], "little")

    def store(self, addr, width, val, event=True):
        if event and (addr is None or heap(addr)):
            self.ev.append(("store", addr, width, val, self.at))
        if addr is None:
            return
        width = width or 8
        off = addr - MEM
        if not (0 <= off <= MEMSZ - width):
            return
        if val is None:
            self.memunk.update(range(addr, addr + width))
        else:
            self.memunk.difference_update(range(addr, addr + width))
            self.mem[off:off + width] = (val & ((1 << (8 * width)) - 1)).to_bytes(width, "little")

    def do_call(self, target, args):
        vals = [self.ev_(a) for a in args if a[0] != "dots"]
        if not vals and self.level == "M":
            # level M (RULES.md change 5): a call that prints no argument passes the register at the call
            vals = [self.reg.get("x1")]
        k = self.ncall
        self.ncall += 1
        self.ev.append(("call", target, vals or None, self.at))
        for r in CLOBBER:
            self.reg[r] = None
        return self.rets[k % len(self.rets)]

    def ev_(self, n):
        k = n[0]
        if k == "num":
            return n[1] & M64
        if k == "name":
            v = self.lookup(n[1])
            return None if v is None else v & M64
        if k == "un":
            v = self.ev_(n[2])
            if v is None:
                return None
            return (-v) & M64 if n[1] == "-" else (~v) & M64 if n[1] == "~" else int(not v)
        if k == "tern":
            c = self.ev_(n[1])
            if c is None:
                return None
            return self.ev_(n[2]) if c else self.ev_(n[3])
        if k == "bin":
            op = n[1]
            if op in ("&&", "||"):
                a = self.ev_(n[2])
                if a is not None and ((op == "&&" and not a) or (op == "||" and a)):
                    return int(bool(a))
                b = self.ev_(n[3])
                if a is None or b is None:
                    return None
                return int(bool(b))
            a, b = self.ev_(n[2]), self.ev_(n[3])
            if a is None or b is None:
                return None
            try:
                return binop(op, a, b)
            except Undecidable:
                return None
        if k == "attr":
            fa = self.d.attr(n[2])
            if fa is None:
                self.ev_(n[1])
                return None
            if fa[0] == "ret":
                v = self.ev_(n[1])
                return v if fa[1] == 1 else None
            base = self.ev_(n[1])
            return self.load(None if base is None else (base + fa[0]) & M64, fa[1])
        if k == "call":
            name, args = n[1], n[2]
            return self.do_call(name, args)
        if k == "meth":
            if n[1][0] == "name" and self.lookup(n[1][1]) is None and self.d.reg_of(n[1][1]) is None \
                    and n[1][1] not in self.tmp:
                return self.do_call(f"{n[1][1]}.{n[2]}", n[3])
            v = self.ev_(n[1])
            if v is not None and n[2] in ("toUnsigned", "toSigned") and len(n[3]) == 1 and n[3][0][0] == "num":
                bits = n[3][0][1]
                v &= (1 << bits) - 1
                if n[2] == "toSigned" and bits and v >> (bits - 1):
                    v -= 1 << bits
                return v & M64
            return None
        if k == "idx":
            self.ev_(n[1]); self.ev_(n[2])
            return None
        return None

    def assign(self, lhs, op, rhs):
        v = self.ev_(parse(rhs))
        node = parse(lhs)
        if node[0] == "name":
            n = node[1]
            r = self.d.reg_of(n)
            if op:
                old = self.lookup(n)
                v = None if old is None or v is None else binop_safe(op, old, v)
            if r and n not in self.tmp:
                if r != "xzr":
                    self.reg[r] = v
            else:
                self.tmp[n] = v
            return
        if node[0] == "attr":
            fa = self.d.attr(node[2])
            base = self.ev_(node[1])
            if fa is None or fa[0] == "ret":
                self.store(None, None, None)
                return
            addr = None if base is None else (base + fa[0]) & M64
            if op:
                old = self.load(addr, fa[1])
                v = None if old is None or v is None else binop_safe(op, old, v)
            self.store(addr, fa[1], v)
            return
        if node[0] == "idx":
            self.store(None, None, None)
            return
        raise Abort(f"assignment to {lhs[:30]!r}")

    def stmt(self, s):
        if s == "return;" or s == "return":
            return ("ret", self.reg["x0"] if self.level == "M" else None)
        if s.startswith("return ") or s.startswith("return("):
            e = s[6:].strip().rstrip(";").strip()
            try:
                # `return (a, b);` is a record in two registers: a is x0, the one scored.
                return ("ret", [self.ev_(parse(x)) for x in pair(e) or (e,)][0])
            except Undecidable:
                raise Abort("unreadable return")
        if not s.endswith(";"):
            return self.raw(s)
        m = re.match(r"^(?:var|final|dynamic|int|const|late|bool|num|double|Object\??)\s+(\w+);$", s)
        if m:
            n = m.group(1)
            if not self.d.reg_of(n):
                self.tmp[n] = None
            return None
        s2 = re.sub(r"^(?:var|final|dynamic|int|const|late|bool|num|double)\s+(?=\w+ =)", "", s)
        m = core.ASSIGN.match(s2)
        if m and m.group(1).count("(") == m.group(1).count(")"):
            try:
                self.assign(m.group(1), m.group(2), m.group(3))
            except Undecidable as e:
                raise Abort(str(e))
            return None
        try:
            node = parse(s2[:-1])
        except Undecidable as e:
            raise Abort(str(e))
        if node[0] in ("call", "meth"):
            self.ev_(node)
            return None
        raise Abort(f"statement {s[:40]!r}")

    def raw(self, s):
        key = re.sub(r"\s+", " ", s).strip()
        w = self.words.get(key)
        if w is None:
            raise Abort(f"unreadable line {s[:40]!r}")
        word, defs, uses, mn = w
        if mn.startswith("b") or mn in ("cbz", "cbnz", "tbz", "tbnz", "ret"):
            raise Abort("raw branch")
        if self.level == "S":
            for d in defs:
                if d in self.reg:
                    self.reg[d] = None
            if any(x in ("st", "stp", "stur", "str") for x in [mn[:2], mn]) or mn.startswith("st"):
                self.store(None, None, None)
            return None
        regs = {}
        unk = False
        for i in range(31):
            v = self.reg[f"x{i}"]
            if v is None and f"x{i}" in uses:
                unk = True
            regs[i] = v or 0
        uc = SCRATCH
        uc.mem_write(core.SCR, struct.pack("<I", word))
        uc.ctl_remove_cache(BASE, BASE + 0x4000)
        uc.mem_write(MEM, bytes(self.mem))
        for i in range(31):
            uc.reg_write(UREG[i], regs[i])
        HOOKS.clear()
        try:
            uc.emu_start(core.SCR, core.SCR + 4, count=1)
        except Exception:
            raise Abort("raw line faulted")
        for d in defs:
            if d in self.reg:
                self.reg[d] = None if unk else uc.reg_read(UREG[int(d[1:])])
        for (at, size, val) in HOOKS.get("w", []):
            self.store(at, size, None if unk else val)
        return None


def pair(e):
    """The two halves of `(a, b)`, else None."""
    if not (e.startswith("(") and e.endswith(")")):
        return None
    depth, cuts = 0, []
    for i, c in enumerate(e[1:-1], 1):
        depth += (c in "([") - (c in ")]")
        if depth < 0:
            return None
        if c == "," and not depth:
            cuts.append(i)
    return (e[1:cuts[0]], e[cuts[0] + 1:-1]) if len(cuts) == 1 else None


def binop(op, a, b):
    if op == "+": return (a + b) & M64
    if op == "-": return (a - b) & M64
    if op == "*": return (a * b) & M64
    if op == "&": return a & b
    if op == "|": return a | b
    if op == "^": return a ^ b
    if op in ("<<", ">>", ">>>"):
        if b > 63:
            raise Undecidable("shift")
        if op == "<<": return (a << b) & M64
        if op == ">>>": return a >> b
        return (s64(a) >> b) & M64
    if op == "==": return int(a == b)
    if op == "!=": return int(a != b)
    sa, sb = s64(a), s64(b)
    if op == "<": return int(sa < sb)
    if op == ">": return int(sa > sb)
    if op == "<=": return int(sa <= sb)
    if op == ">=": return int(sa >= sb)
    if op in ("~/", "/"):
        if sb == 0: raise Undecidable("div0")
        q = abs(sa) // abs(sb)
        return (q if (sa < 0) == (sb < 0) else -q) & M64
    if op == "%":
        if sb == 0: raise Undecidable("mod0")
        return (sa % abs(sb)) & M64
    raise Undecidable(op)


def binop_safe(op, a, b):
    try:
        return binop(op, a, b)
    except Undecidable:
        return None


SCRATCH = Uc(UC_ARCH_ARM64, UC_MODE_LITTLE_ENDIAN)
SCRATCH.mem_map(BASE, 0x4000)
SCRATCH.mem_map(MEM, MEMSZ)
HOOKS = {}


def _scr_wr(uc, acc, at, size, val, _d):
    HOOKS.setdefault("w", []).append((at, size, val & ((1 << (8 * size)) - 1)))


def _scr_rd(uc, acc, at, size, val, _d):
    HOOKS.setdefault("r", []).append((at, size))


SCRATCH.hook_add(UC_HOOK_MEM_WRITE, _scr_wr)
SCRATCH.hook_add(UC_HOOK_MEM_READ, _scr_rd)


def run_text(dialect, compiled, regs, mem, rets, words, level, budget=20000, path=None):
    """Tool event list and whether the run stopped early."""
    ops, labels = compiled
    r = Run(dialect, regs, mem, rets, words, level)
    pc = 0
    try:
        while pc < len(ops):
            budget -= 1
            if budget < 0:
                raise Abort("budget")
            op = ops[pc]
            k = op[0]
            if k == "label":
                pc += 1
            elif k == "stmt":
                r.at = pc
                if path is not None:
                    path.append(op[1].strip())
                out = r.stmt(op[1])
                if out:
                    r.ev.append(("ret", out[1], pc))
                    return r.ev, None
                pc += 1
            elif k == "jump":
                if op[1] not in labels:
                    raise Abort("jump to undefined label")
                pc = labels[op[1]]
            elif k == "abort":
                raise Abort(op[1])
            else:
                r.at = pc
                try:
                    c = r.ev_(parse(op[1]))
                except Undecidable as e:
                    raise Abort(str(e))
                if path is not None:
                    path.append(f"[{op[1].strip()}] = {c}")
                if c is None:
                    raise Abort("branch on unknown: " + op[1].strip()[:80])
                taken = bool(c) if k == "jnz" else not c
                if taken:
                    if op[2] not in labels:
                        raise Abort("jump to undefined label")
                    pc = labels[op[2]]
                else:
                    pc += 1
        return r.ev, None                    # the text ended: what it did not do is missing
    except Abort as e:
        return r.ev, str(e)


# ------------------------------------------------------------------ asm mode (the disassembly baseline)
FLAGW = core.FLAG_WRITE
FLAGR = core.FLAG_READ | {"b.eq", "b.ne", "b.lt", "b.ge", "b.gt", "b.le", "b.hi", "b.hs", "b.lo",
                          "b.ls", "b.mi", "b.pl", "b.vs", "b.vc", "b.cs", "b.cc"}


def _xreg(name):
    m = re.fullmatch(r"[xw](\d+)", name)
    if m:
        return f"x{m.group(1)}"
    return {"fp": "x29", "lr": "x30"}.get(name)


def decode(code):
    """pc -> (mnemonic, operands, uses, defs). Def/use comes from Jadart's own table
    (capstone's regs_access gets `cmp` backwards)."""
    out = {}
    with core.use_target(core.ARM64):
        for i in md.disasm(code, BASE):
            defs, uses = (set(core.canon(r) for r in side) for side in core._def_use(i.mnemonic, i.op_str))
            uses = {u for u in uses if re.fullmatch(r"x\d+", u)}
            defs = {u for u in defs if re.fullmatch(r"x\d+", u)}
            out[i.address - BASE] = (i.mnemonic, i.op_str, uses, defs)
    return out


def run_asm(code, dec, regs, mem, rets, mutate=(), budget=4000, path=None):
    """Step the planted program one instruction at a time; registers a call overwrote,
    and anything computed from them, are unknown."""
    uc = SCRATCH
    pcode = patch_calls(code)
    uc.mem_write(BASE, pcode + b"\0" * 8)
    uc.mem_write(STUB, struct.pack("<I", 0xD65F03C0))
    uc.ctl_remove_cache(BASE, BASE + 0x4000)
    uc.mem_write(MEM, mem)
    for i in range(31):
        uc.reg_write(UREG[i], regs[f"x{i}"])
    uc.reg_write(A.UC_ARM64_REG_NZCV, 0)
    unk, memunk, flagunk = set(), set(), False
    ev, ncall, pc = [], 0, 0
    while budget > 0:
        budget -= 1
        if pc not in dec:
            return ev, "pc left the body"
        mn, ops_, uses, defs = dec[pc]
        if path is not None:
            path.append(pc)
        HOOKS.clear()
        try:
            uc.emu_start(BASE + pc, END + 4, count=1)
        except Exception:
            return ev, "faulted"
        bad = bool(uses & unk) or (mn in FLAGR and flagunk)
        for (at, size) in HOOKS.get("r", []):
            if any(a in memunk for a in range(at, at + size)):
                bad = True
        if mn in ("cbz", "cbnz", "tbz", "tbnz") or mn.startswith("b.") or mn in ("csel",) and bad:
            if bad:
                return ev, "branch on unknown"
        for (at, size, val) in HOOKS.get("w", []):
            v = None if bad else val
            if pc in mutate and v is not None:
                v = (v + 1) & ((1 << (8 * size)) - 1)
                uc.mem_write(at, v.to_bytes(size, "little"))
            if heap(at):
                ev.append(("store", at, size, v, pc))
            rng_ = range(at, at + size)
            if v is None:
                memunk.update(rng_)
            else:
                memunk.difference_update(rng_)
        x1unk = "x1" in unk              # the argument as the bl sees it, before its defs
        for d in defs:
            (unk.add if bad else unk.discard)(d)
        if mn in FLAGW:
            flagunk = bad
        npc = uc.reg_read(A.UC_ARM64_REG_PC)
        if npc == STUB:
            k = ncall
            ncall += 1
            ev.append(("call", "mutated" if pc in mutate else "callee",
                       [None if x1unk else uc.reg_read(UREG[1])], pc))
            uc.reg_write(UREG[0], rets[k % len(rets)])
            unk.discard("x0")
            unk.update(CLOBBER)
            npc = uc.reg_read(UREG[30])
        if npc == END:
            x0 = None if "x0" in unk else uc.reg_read(UREG[0])
            if "ret" in mutate and x0 is not None:
                x0 = (x0 + 1) & M64
            ev.append(("ret", x0, pc))
            return ev, None
        pc = npc - BASE
    return ev, "budget"


# ------------------------------------------------------------------ alignment and labels
def align(cpu, tool, callee):
    """LCS alignment. Returns per-CPU-event outcome list and the number of unmatched tool events."""
    n, m = len(cpu), len(tool)

    def ok(c, t):
        if c[0] != t[0]:
            return False
        if c[0] == "store":
            return t[1] is None or t[1] == c[2]
        return True

    L = [[0] * (m + 1) for _ in range(n + 1)]
    for i in range(n - 1, -1, -1):
        for j in range(m - 1, -1, -1):
            if ok(cpu[i], tool[j]):
                L[i][j] = 1 + L[i + 1][j + 1]
            else:
                L[i][j] = max(L[i + 1][j], L[i][j + 1])
    i = j = 0
    out = [None] * n
    align.pairs = {}
    unmatched = []
    while i < n and j < m:
        if ok(cpu[i], tool[j]) and L[i][j] == 1 + L[i + 1][j + 1]:
            c, t = cpu[i], tool[j]
            align.pairs[i] = t
            if c[0] == "store":
                v = t[3]
                out[i] = "unknown" if v is None else (
                    "correct" if (v & ((1 << (8 * c[3])) - 1)) == c[4] else "wrong")
            elif c[0] == "call":
                out[i] = "correct" if t[1] in callee else "wrong"
            else:
                out[i] = "unknown" if t[1] is None else ("correct" if t[1] == c[2] else "wrong")
            i += 1
            j += 1
        elif L[i + 1][j] >= L[i][j + 1]:
            i += 1
        else:
            unmatched.append(tool[j][-1])
            j += 1
    unmatched += [t[-1] for t in tool[j:]]
    return out, unmatched


RANK = {"wrong": 3, "unknown": 2, "missing": 1, "correct": 0}


def site_of(e):
    return ("ret",) if e[0] == "ret" else (e[0], e[1])


def label_program(cpu_runs, tool_runs, callee):
    """cpu_runs: list of CPU event lists; tool_runs: list of (events, stopped) or None (no body)."""
    labels, phantom, detail, every, paired = {}, set(), [], [], []
    for k, cev in enumerate(cpu_runs):
        if cev is None:
            continue
        tr = tool_runs[k] if tool_runs is not None else None
        if tr is None:
            outs, un, stopped = ["missing"] * len(cev), [], None
        else:
            tev, stopped = tr
            outs, un = align(cev, tev, callee)
            phantom.update(un)
        pairs = getattr(align, "pairs", {}) if tr is not None else {}
        for idx, (e, o) in enumerate(zip(cev, outs)):
            if e[-1] == "undefined":
                continue                       # no right answer exists (RULES.md, ground truth)
            if o is None:
                o = "unknown" if stopped else "missing"
            s = site_of(e)
            if s not in labels or RANK[o] > RANK[labels[s]]:
                labels[s] = o
            if o == "wrong":
                detail.append((k, s, e, pairs.get(idx)))
            every.append((k, s, e, o))
            paired.append(pairs.get(idx))
    label_program.every = every
    label_program.paired = paired
    return labels, len(phantom), detail


def defined_events(code, dec, env_list, cpu_runs):
    """Keep only CPU events whose occurrence and value the ABI defines: the ones the
    disassembly baseline reproduces with a known value. An event after a branch on a
    register a call overwrote, or whose value comes from one, has no right answer."""
    out = []
    for env, cev in zip(env_list, cpu_runs):
        if cev is None:
            out.append(None)
            continue
        bev, _stop = run_asm(code, dec, *env)
        res, _un = align(cev, bev, {"callee"})
        pairs = dict(align.pairs)
        row = []
        for idx, (e, o) in enumerate(zip(cev, res)):
            if e[0] == "call" and (o != "correct" or pairs[idx][2][0] is None):
                e = e[:3] + (None,)            # x1 is not defined at this call
            row.append(e + ("defined",) if o == "correct" else e + ("undefined",))
        out.append(row)
    return out


def arg_labels(every, paired, dec):
    """Call argument, scored as a site of its own (RULES.md change 4). The generator's
    argument is x1, set by the instruction just before the bl; an instance counts only
    when the baseline knows x1 there. A tool's call is correct if one of its printed
    argument values equals x1, unknown if none matches and one is unknown, wrong if all
    are known and none matches, missing if it prints no argument or no matching call."""
    labels = {}
    for (k, s, e, o), t in zip(every, paired):
        if e[0] != "call" or e[3] is None or "x1" not in dec.get(e[1] - 4, ("", "", set(), set()))[3]:
            continue
        if o == "missing" or t is None:
            a = "unknown" if o == "unknown" else "missing"
        elif t[2] is None:
            a = "missing"
        elif e[3] in [v for v in t[2] if v is not None]:
            a = "correct"
        elif any(v is None for v in t[2]):
            a = "unknown"
        else:
            a = "wrong"
        if s not in labels or RANK[a] > RANK[labels[s]]:
            labels[s] = a
    return labels
