"""The parts of the expression oracle the bench uses: the constants of the emulated
memory map, the expression parser, the input draws and the call patcher. The parser
reads the pseudo-Dart operators every tool prints; `ir.py` runs statements with it."""
import os, sys, re, struct
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.environ.get("JADART_FW", os.path.join(HERE, "..", "framework")))
from unicorn import arm64_const as A
from jadart.expr import use_target, ARM64, _def_use, canon  # noqa: F401 (ir.py reads them)

BASE = 0x100000
STUB = BASE + 0x3000
END = BASE + 0x3800
SCR = BASE + 0x3C00
MEM = 0x400000
MEMSZ = 0x10000
STACK_LO = MEM + 0xC000
SP0 = MEM + 0xE000
M64 = (1 << 64) - 1
BL_PLACEHOLDER = 0x94000000
UREG = {i: getattr(A, f"UC_ARM64_REG_X{i}") for i in range(31)}
FLAG_READ = {"csel", "csinc", "csinv", "csneg", "cset", "csetm", "cinc", "cinv", "cneg",
             "adc", "adcs", "sbc", "sbcs", "ngc", "ngcs", "ccmp", "ccmn", "fcsel"}
FLAG_WRITE = {"adds", "subs", "ands", "bics", "adcs", "sbcs", "negs", "ngcs", "cmp", "cmn",
              "tst", "ccmp", "ccmn"}


class Undecidable(Exception):
    pass


def s64(v):
    v &= M64
    return v - (1 << 64) if v >> 63 else v


def patch_calls(code: bytes) -> bytes:
    out = bytearray(code)
    for k in range(0, len(code), 4):
        if struct.unpack_from("<I", code, k)[0] == BL_PLACEHOLDER:
            delta = (STUB - (BASE + k)) // 4
            struct.pack_into("<I", out, k, 0x94000000 | (delta & 0x03FFFFFF))
    return bytes(out)

# ---------------------------------------------------------------- expression parser
TOK = re.compile(r"\s*(0x[0-9a-fA-F]+|\d+|[A-Za-z_]\w*|\.\.\.|>>>|>>|<<|~/|==|!=|<=|>=|&&|\|\||"
                 r"[-+*/%&|^~!<>?:()\[\].,])")
_PCACHE = {}


def parse(text):
    r = _PCACHE.get(text)
    if r is None:
        toks, pos, s = [], 0, text.strip()
        while pos < len(s):
            m = TOK.match(s, pos)
            if not m:
                raise Undecidable(f"token at {s[pos:pos + 12]!r}")
            toks.append(m.group(1))
            pos = m.end()
        p = _P(toks)
        r = p.tern()
        if p.i != len(toks):
            raise Undecidable(f"trailing {toks[p.i]!r} in {text!r}")
        _PCACHE[text] = r
    return r


LEVELS = [("||",), ("&&",), ("==", "!="), ("<", ">", "<=", ">="), ("|",), ("^",), ("&",),
          ("<<", ">>", ">>>"), ("+", "-"), ("*", "~/", "%", "/")]


class _P:
    def __init__(self, toks):
        self.t, self.i = toks, 0

    def peek(self):
        return self.t[self.i] if self.i < len(self.t) else None

    def eat(self, tok=None):
        cur = self.peek()
        if cur is None or (tok is not None and cur != tok):
            raise Undecidable(f"expected {tok!r}, got {cur!r}")
        self.i += 1
        return cur

    def tern(self):
        c = self.binary(0)
        if self.peek() == "?":
            self.eat()
            a = self.tern()
            self.eat(":")
            b = self.tern()
            return ("tern", c, a, b)
        return c

    def binary(self, lvl):
        if lvl == len(LEVELS):
            return self.unary()
        a = self.binary(lvl + 1)
        while self.peek() in LEVELS[lvl]:
            op = self.eat()
            b = self.binary(lvl + 1)
            a = ("bin", op, a, b)
        return a

    def unary(self):
        if self.peek() in ("-", "~", "!"):
            op = self.eat()
            return ("un", op, self.unary())
        return self.postfix()

    def args(self):
        self.eat("(")
        out = []
        while self.peek() != ")":
            if self.peek() == "...":
                self.eat()
                out.append(("dots",))
            else:
                out.append(self.tern())
            if self.peek() == ",":
                self.eat()
        self.eat(")")
        return out

    def postfix(self):
        tok = self.eat()
        if tok == "(":
            e = self.tern()
            self.eat(")")
        elif tok[0].isdigit():
            e = ("num", int(tok, 0))
        elif tok[0].isalpha() or tok[0] == "_":
            if self.peek() == "(":
                e = ("call", tok, self.args())
            else:
                e = ("name", tok)
        else:
            raise Undecidable(f"unexpected {tok!r}")
        while True:
            nxt = self.peek()
            if nxt == ".":
                self.eat()
                name = self.eat()
                if self.peek() == "(":
                    e = ("meth", e, name, self.args())
                else:
                    e = ("attr", e, name)
            elif nxt == "[":
                self.eat()
                ix = self.tern()
                self.eat("]")
                e = ("idx", e, ix)
            else:
                return e


ASSIGN = re.compile(r"^(.*?) ([-+*&|^%]|~/|<<|>>>|>>)?= (.*);$")


SMALL = (0, 1, 2, 3, 5, 7, 8, 31, 32, 33, 63)
EDGE = (0, 1, M64, 1 << 63, (1 << 63) - 1, 1 << 31, (1 << 31) - 1, (1 << 32) - 1, 1 << 32,
        0xFFFFFFFF80000000, 0x80000000FFFFFFFF, 0xFF, 0x100, 0xFFFF, 0x7FFFFFFFFFFFFFFE)


def draw(rng):
    r = rng.random()
    if r < 0.35:
        return rng.getrandbits(64)
    if r < 0.50:
        return rng.choice(SMALL)
    if r < 0.62:
        return rng.getrandbits(32)
    if r < 0.72:
        return (-rng.randint(1, 300)) & M64
    if r < 0.80:
        return rng.randint(0, 300)
    if r < 0.88:
        return (rng.getrandbits(32) | 0xFFFFFFFF00000000) & M64
    return rng.choice(EDGE)


def make_env(rng, bases, small=()):
    regs = {}
    vals = []
    for i in range(31):
        if i in bases:
            regs[f"x{i}"] = MEM + 0x1000 + bases.index(i) * 0x800 + 8 * rng.randrange(8, 0x40) + (rng.random() < 0.5)
        elif i in small:
            regs[f"x{i}"] = rng.randrange(0, 64)
        else:
            v = draw(rng)
            if vals and rng.random() < 0.15:
                v = rng.choice(vals)
            vals.append(v)
            regs[f"x{i}"] = v
    regs["x15"] = SP0
    regs["x29"] = SP0 + 0x100
    regs["x30"] = END
    for i, r in enumerate((26, 27, 28, 22, 21)):
        regs[f"x{r}"] = MEM + 0x8000 + i * 0x400
    mem = bytearray(rng.randbytes(MEMSZ))
    for k in range(0, 0xC000, 8):
        r = rng.random()
        if r < 0.25:
            struct.pack_into("<Q", mem, k, MEM + 0x1000 + 8 * rng.randrange(0, 0x600) + (rng.random() < 0.5))
        elif r < 0.45:
            struct.pack_into("<Q", mem, k, draw(rng))
    return regs, bytes(mem)
