"""Reads what Jadart prints for a real body and runs it in the World the CPU ran in.

Track A's texts are integers, fields and one call. A real body prints strings, doubles,
constants, allocations, names of fields and of other functions, so the parser here is a
wider one; the statements and jumps are read by ir.compile_lines, as in track A. What a
text leaves open (the width of a field, where the elements of a list begin, which offset
a field's name stands for) is answered from the binary or from what the CPU itself read
at that address: RULES.md, track B, lists each answer."""
import math
import os
import re
import struct
import sys
from fractions import Fraction

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
import ir  # noqa: E402
from ir import Abort, Undecidable, s64  # noqa: E402
from machine import (DREG, LOST, XREG, Cpu, Unmodelled, alloc_key, called,  # noqa: E402
                     observable, stub_kind)
from unicorn import arm64_const as A  # noqa: E402
from world import (CONST, DISPATCH, ENTRY, FALSE, H, HEAP, M64, NULL, POOL,  # noqa: E402
                   SP0, STACK, STATIC, TEXT, THREAD, TRUE, Memory, bits)

# ---------------------------------------------------------------- the parser
TOK = re.compile(r"""\s*(?:
    (?P<str>"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')
  | (?P<junk>0x\ -\ [0-9a-f]+|\#\w+(?=[,)]))
  | (?P<flt>\d+\.\d+(?:[eE][-+]?\d+)?|\d+[eE][-+]?\d+)
  | (?P<num>0x[0-9a-fA-F]+|\d+)
  | (?P<anon><anonymous\ closure>)
  | (?P<cmp>(?<=\s)u[<>]=?(?=\s))
  | (?P<name>[A-Za-z_$][\w$@&]*\#(?:unary-|\[\]=?|==|~/|<<|>>>?|[<>]=?|[-+*/%&|^~])(?=\()
        |unary-(?=\()|(?<=\.)[-+*/%~<>=&|^\[\]]{1,3}_[0-9a-f]+(?=\()
        |(?:(?:dyn|get|set|init|ext|static):)*[A-Za-z_$][\w$]*(?:@\d+)?
        (?:(?:[&|][A-Za-z_$]|\#(?:(?:dyn|get|set|init):)*(?=[\w@$])
             |\|[-+*/%<>=\[\]]+(?=@))[\w$]*(?:@\d+)?)*)
  | (?P<op>\[\]=(?=\()|\[\](?=\()|\.\.\.|\.\.|>>>=|<<=|>>=(?=\s)|~/=|[-+*/%&|^]=(?=\s)
        |>>>|>>|<<|~/|==|!=|<=|>=|&&|\|\||[-+*/%&|^~!<>?:()\[\]{}.,=@;])
    )""", re.X)
LEVELS = [("||",), ("&&",), ("==", "!="),
          ("<", ">", "<=", ">=", "u<", "u>", "u<=", "u>="), ("|",), ("^",), ("&",),
          ("<<", ">>", ">>>"), ("+", "-"), ("*", "~/", "%", "/")]
SETS = {"=", "+=", "-=", "*=", "/=", "~/=", "%=", "&=", "|=", "^=", "<<=", ">>=", ">>>="}
OPNAMES = {"==", "<", ">", "<=", ">=", "+", "-", "*", "/", "%", "~/", "&", "|", "^", "<<",
           ">>", ">>>", "[]", "[]=", "~"}
ESC = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v"}
_CACHE = {}


def unquote(s):
    def one(m):
        c = m.group(1)
        if c[0] == "u":
            return chr(int(c[1:].strip("{}"), 16))
        if c[0] == "x":
            return chr(int(c[1:], 16))
        return ESC.get(c, c)
    return re.sub(r"\\(u\{[0-9a-fA-F]+\}|u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|.)", one,
                  s[1:-1], flags=re.S)


class P:
    """One statement or expression. Nodes are track A's, and: str, flt, list, new, const,
    unk, deref, cascade, named, await, tuple."""

    def __init__(self, s):
        self.t, pos, s = [], 0, s.strip()
        while pos < len(s):
            m = TOK.match(s, pos)
            if not m:
                raise Undecidable(f"token at {s[pos:pos + 12]!r}")
            self.t.append((m.lastgroup, m.group(m.lastgroup), m.start(m.lastgroup)))
            pos = m.end()
        self.i, self.s = 0, s

    def peek(self, k=0):
        return self.t[self.i + k][1] if self.i + k < len(self.t) else None

    def kind(self, k=0):
        return self.t[self.i + k][0] if self.i + k < len(self.t) else None

    def eat(self, tok=None):
        cur = self.peek()
        if cur is None or tok is not None and cur != tok:
            raise Undecidable(f"expected {tok!r}, got {cur!r}")
        self.i += 1
        return cur

    def stmt(self):
        """("set", lhs, op, rhs) or ("do", expr)."""
        e = self.expr()
        if self.peek() in SETS:
            op = self.eat()
            e = ("set", e, op[:-1], self.expr())
        else:
            e = ("do", e)
        if self.i != len(self.t):
            raise Undecidable(f"trailing {self.peek()!r}")
        return e

    def expr(self):
        e = self.tern()
        if self.peek() == "..":
            sets = []
            while self.peek() == "..":
                self.eat()
                f = self.eat()
                if self.peek() == "(":
                    sets.append(("meth", f, self.args()))
                    continue
                ix = None
                if self.peek() == "[":
                    self.eat()
                    ix = self.tern()
                    self.eat("]")
                if self.peek() != "=":      # a constructor without a name, `C..x`
                    e = ("unk",)
                    continue
                self.eat("=")
                sets.append((f, ix, self.tern()))
            e = ("cascade", e, sets)
        return e

    def tern(self):
        c = self.binary(0)
        if self.peek() == "?":
            self.eat()
            a = self.tern()
            self.eat(":")
            return ("tern", c, a, self.tern())
        return c

    def binary(self, lvl):
        if lvl == len(LEVELS):
            return self.unary()
        a = self.binary(lvl + 1)
        while self.peek() in LEVELS[lvl] and self.kind() != "str":
            op = self.eat()
            a = ("bin", op, a, self.binary(lvl + 1))
        return a

    def unary(self):
        k, tok = self.kind(), self.peek()
        if k == "op" and tok in OPNAMES | {"!"} and self.peek(1) == "(" \
                and self.t[self.i + 1][2] == self.t[self.i][2] + len(tok):
            at = self.i                 # `==(a, b)`: a function named after an operator
            self.eat()
            args = self.args() if tok != "!" else []
            if tok in ("==", "[]", "[]=", "<=", ">=", "<", ">", "<<", ">>", ">>>", "~/",
                       "%", "/", "+", "&", "|", "^") \
                    or len(args) > 1 or args == [("dots",)]:
                return self.after(("call", tok, args))
            self.i = at
        if k == "op" and tok in ("-", "~", "!"):
            self.eat()
            return ("un", tok, self.unary())
        if k == "op" and tok == "*":
            self.eat()
            return ("deref", self.unary())
        if k == "name" and tok == "await":
            self.eat()
            return ("await", self.unary())
        return self.after(self.prim())

    def args(self):
        self.eat("(")
        out = []
        while self.peek() != ")":
            if self.peek() == "...":
                self.eat()
                out.append(("dots",))
            else:
                if self.kind() == "name" and self.peek(1) == ":":
                    nm = self.eat()
                    self.eat()
                    if nm in ("TypeArgs", "Type"):
                        self.types()
                        out.append(("named", nm, ("unk",)))
                        if self.peek() == ",":
                            self.eat()
                        continue
                    out.append(("named", nm, self.expr()))
                else:
                    out.append(self.expr())
            if self.peek() == ",":
                self.eat()
            elif self.peek() != ")":
                raise Undecidable(f"argument list at {self.peek()!r}")
        self.eat(")")
        return out

    def types(self):
        depth = 0
        while self.peek() is not None:
            c = self.peek()
            if depth == 0 and c in (",", ")", ";", "]", "==", "!=", "?"):
                return
            depth += {"<": 1, "(": 1, "[": 1, "{": 1, ">": -1, ")": -1, "]": -1, "}": -1,
                      ">>": -2, ">>>": -3}.get(c, 0)
            if c in (">", ">>", ">>>"):
                depth = max(depth, 0)       # the front of a type's name may be cut off
            self.eat()

    def close(self, a, b):
        """Skip a bracketed text whose content is not read."""
        self.eat(a)
        depth = 1
        while depth:
            c = self.eat()
            depth += (c == a) - (c == b)

    def const(self):
        """After `const`: a constant object by its class and fields, as printed."""
        if self.kind() == "name":
            name = self.eat()
            if self.peek() == "{" and self.kind(1) == "str" and self.peek(2) == "}":
                self.eat()                  # `const Type{"int?"}`
                text = unquote(self.eat())
                self.eat()
                return ("spelled", name, text)
            if self.peek() == "{":
                self.eat()
                fields, whole = [], True
                while self.peek() != "}":
                    if self.peek() == "...":
                        self.eat()
                        whole = False
                    else:
                        f = self.eat()
                        if self.peek() != ":":
                            raise Undecidable("constant")
                        self.eat()
                        fields.append((f, self.part()))
                    if self.peek() == ",":
                        self.eat()
                self.eat("}")
                return ("const", name, tuple(fields), whole)
            return self.after(("name", name))
        size = at = None
        while self.peek() == "[" and self.kind(1) == "num":
            size = int(self.peek(1), 0)
            self.close("[", "]")
        if self.peek() == "@":               # `@0x3b48`, the slot of the pool it is in
            self.eat()
            at = self.eat()
            at = int(at, 0) if at[:1].isdigit() else None
        items, whole = [], True
        if self.peek() in ("{", "["):
            end = {"{": "}", "[": "]"}[self.eat()]
            while self.peek() != end:
                if self.peek() == "...":
                    self.eat()
                    whole = False
                else:
                    items.append(self.part())
                if self.peek() == ",":
                    self.eat()
            self.eat(end)
        return ("list_of", size, at, tuple(items), whole)

    def part(self):
        """A field of a printed constant."""
        if self.peek() == "?":
            self.eat()
            return ("unk",)
        if self.peek() == "const":
            self.eat()
            return self.const()
        if self.peek() == "&" and self.kind(1) in ("name", "anon"):
            self.eat()                      # `const Closure{function: &f}`
            return ("func", self.eat())
        if self.kind() == "name" and self.peek(1) == "{" or self.peek() in ("[", "{"):
            return self.const()
        return self.tern()

    def prim(self):
        k, tok = self.kind(), self.peek()
        if tok is None:
            raise Undecidable("nothing where a value is due")
        self.i += 1
        if k == "str":
            return ("str", unquote(tok))
        if k == "flt":
            return ("flt", float(tok))
        if k == "num":
            return ("num", int(tok, 0))
        if k == "anon":
            return ("call", tok, self.args()) if self.peek() == "(" else ("name", tok)
        if k == "name":
            if tok == "new" and self.kind() == "name":
                name = self.eat()
                while self.peek() == "." and self.kind(1) == "name":
                    self.eat()
                    name += "." + self.eat()
                if self.peek() == "<":
                    self.close("<", ">")
                return ("new", name, self.args() if self.peek() == "(" else [])
            if tok == "const":
                return self.const()
            if self.peek() == "(":
                return ("call", tok, self.args())
            if tok in ("TypeArgs", "Type") and self.peek() == ":":
                self.eat()                  # a type, which no event asks for
                self.types()
                return ("unk",)
            return ("name", tok)
        if tok == "(":
            if self.peek() == ")":          # an empty condition
                self.eat()
                return ("unk",)
            e = self.expr()
            if self.peek() == ",":
                e = [e]
                while self.peek() == ",":
                    self.eat()
                    e.append(self.expr())
                e = ("tuple", e)
            self.eat(")")
            return e
        if tok == "[":
            out = []
            while self.peek() != "]":
                out.append(self.expr())
                if self.peek() == ",":
                    self.eat()
            self.eat("]")
            return ("list", out)
        if k == "junk":
            return ("unk",)
        if tok == "?":                      # `? a : b`: a condition the tool left blank
            if self.peek() not in (None, ",", ")", "}", "]"):
                self.tern()
                self.eat(":")
                self.tern()
            return ("unk",)
        if tok == ".":                      # `.+0x4`, an address of the code
            self.eat("+")
            self.eat()
            return ("unk",)
        if tok == "<":
            self.i -= 1
            self.close("<", ">")
            return ("unk",)
        raise Undecidable(f"unexpected {tok!r}")

    def after(self, e):
        while True:
            nxt = self.peek()
            if nxt == ".":
                self.eat()
                if self.peek() == "(":      # the unnamed constructor, `C.(a)`
                    e = ("meth", e, "", self.args())
                    continue
                name = self.eat()
                if self.peek() == "(":
                    e = ("meth", e, name, self.args())
                else:
                    e = ("attr", e, name)
            elif nxt == "[" and self.kind() == "op":
                self.eat()
                ix = self.tern()
                self.eat("]")
                e = ("idx", e, ix)
            elif self.kind() == "name" and nxt in ("is", "as"):
                raise Undecidable("a type operator")
            else:
                return e


def parse(text, stmt=False):
    got = _CACHE.get((text, stmt))
    if got is None:
        try:
            p = P(text)
            got = p.stmt() if stmt else p.expr()
            if not stmt and p.i != len(p.t):
                raise Undecidable(f"trailing {p.peek()!r}")
        except Undecidable as e:
            got = e
        except (ValueError, IndexError, RecursionError) as e:
            got = Undecidable(str(e))
        _CACHE[text, stmt] = got
    if isinstance(got, Undecidable):
        raise got
    return got


# ---------------------------------------------------------------- values
class Text(str):
    """A string the text prints that no constant of the binary is."""


class Thing:
    """A printed constant that names no object of the pool."""
    def __init__(self, name):
        self.name = name


class Slot(int):
    """What a load of a compressed pointer slot left: a reference or a tagged Smi. `sure`
    where the CPU itself made that load, so that no other kind of word is possible."""
    sure = False


class Got(int):
    """What a call left in x0, with the World's key of the call for its other parts."""


def unbits(raw, size=8):
    return struct.unpack("<d" if size == 8 else "<f", raw.to_bytes(size, "little"))[0]


def f32(x):
    try:
        return struct.unpack("<I", struct.pack("<f", x))[0]
    except OverflowError:
        return 0x7F800000 | (x < 0) << 31


def raw_of(v, size=8):
    """The machine word that holds `v`, or None."""
    if v is None or isinstance(v, (Text, Thing)):
        return None
    if isinstance(v, bool):
        v = TRUE if v else FALSE
    if isinstance(v, float):
        return bits(v) if size == 8 else f32(v) if size == 4 else None
    return v & (1 << 8 * size) - 1


def tagged(a, b):
    """Two words equal as Dart holds them: the low halves, where one of the two is a heap
    address and the other's upper half says no more than a sign does."""
    if a == b:
        return True
    ha, hb = a >> 32, b >> 32
    return (a ^ b) & 0xFFFFFFFF == 0 and HEAP in (ha, hb) \
        and {ha, hb} <= {0, HEAP, 0xFFFFFFFF}


def content(world, v):
    """What a number, a string or a boxed value at address `v` states, or None."""
    o = world.app.objects.get(world.objs.get(v), ("", 0))
    return o[:2] if o[0] in ("string", "int", "double") else None


class Pair(tuple):
    """The two values of `return (a, b);`."""


class Box(int):
    """A number box of the text's own, as a value it hands out: `held` is the number."""


def same(world, t, v):
    """Whether the value `v` of a text is the CPU's `t` (machine.Trace.value)."""
    held = getattr(v, "held", None)
    if held is not None:
        if same(world, t, held):
            return True
        if t["box"]:                         # one box, and another number in it
            return False
    raw, size = t["raw"], t["size"]
    mask = (1 << 8 * size) - 1
    if isinstance(v, float):
        if v != v and t["fp"]:
            return unbits(raw, size) != unbits(raw, size) if size in (4, 8) else False
        if (raw_of(v, size) or 0) == raw and size in (4, 8):
            return True
        return bool(t["box"]) and t["box"] == ("double", bits(v))
    if isinstance(v, bool):
        return tagged(raw, (TRUE if v else FALSE) & mask) or raw == int(v)
    if isinstance(v, (Text, Thing)):
        return False
    if (v ^ raw) & mask == 0 or size == 8 and tagged(raw, v & M64):
        return True
    if t["smi"]:                            # tagged by the code just before
        wide = s64(raw) if size == 8 and raw >> 32 != 0 else raw - (1 << 32) \
            if raw >> 31 & 1 else raw
        if s64(v) == wide >> 1 or (v ^ raw) & 0xFFFFFFFF == 0:
            return True
    if t["box"] and t["box"][1] == v & M64:
        return True
    if size >= 4:
        a = content(world, H | raw & 0xFFFFFFFF)
        return a is not None and a == content(world, H | v & 0xFFFFFFFF)
    return False


# -------------------------------------------------------- the machine a text runs on
#: Bytes of an access by its kind; the rest are words of 4.
SIZES = {"x": 8, "d": 8, "b": 1, "sb": 1, "h": 2, "sh": 2, "q": 16}


class Ended(Exception):
    """The text reached the end of the function: a throw, or a call that never returns."""


def types_in(text):
    """The types a text spells, `int, List<String?>`, as snap.App states them: (class,
    whether nullable, the types it is applied to or None)."""
    toks = re.findall(r"[^<>,?\s]+|[<>,?]", text) + [""]

    def some():
        out = []
        while True:
            name, args = toks.pop(0), None
            if toks[0] == "<":
                toks.pop(0)
                args = some()
                if toks.pop(0) != ">":
                    raise Undecidable("a type")
            null = toks[0] == "?"
            if null:
                toks.pop(0)
            out.append((name, null, args))
            if toks[0] != ",":
                return tuple(out)
            toks.pop(0)
    try:
        got = some()
    except IndexError:
        raise Undecidable("a type")
    if toks != [""]:
        raise Undecidable("a type")
    return got


def same_type(have, said):
    """Whether the Type the snapshot states is the one a text spells. dynamic, void and
    Null take no `?`."""
    if have is None or have[0] != said[0] \
            or have[1] != said[1] and have[0] not in ("dynamic", "void", "Null"):
        return False
    a, b = have[2] or (), said[2] or ()
    return len(a) == len(b) and all(same_type(x, y) for x, y in zip(a, b))


def prefixes(url):
    """What may stand before a class to tell its library: `ui`, or the path with dots."""
    parts = url.split(":", 1)[-1].removesuffix(".dart").split("/")
    return parts[0], ".".join(parts)


def owned(name):
    """`Class#name` as (class, name), else None: `_extension#0` is one name, and so is
    `Extension|get#name`, for no class has a bar in its name."""
    cls, sharp, rest = name.partition("#")
    return (cls, rest) if sharp and "|" not in cls and not re.match(r"\d", rest) \
        else None


def plain(name):
    """A function's name with no privacy key, no accessor colon, and one spelling for the
    unary minus."""
    name = re.sub(r"@\d+|(?<=\w)_\d{7,}(?=$|\.)", "", name)
    name = re.sub(r"^(?:dyn:|get:|set:|init:)+", "", name)
    return {"unary-": "-"}.get(name, name).strip("_")


class Run:
    """One text (or the disassembly) in one World: `ev` is what it did."""

    def __init__(self, dialect, body, world, trace, level):
        self.d, self.b, self.w, self.t = dialect, body, world, trace
        self.app, self.level = body.app, level
        self.mem = Memory(world)
        self.reg = {f"x{i}": v for i, v in world.regs.items()}
        self.reg.update({f"d{i}": v for i, v in world.fregs.items()})
        if not dialect.asm and not dialect.registers:
            # No argument: a text that names one before it sets it has lost its value.
            for r in (0, *range(8, 15), *range(16, 21), 23, 24, 25):
                self.reg[f"x{r}"] = None
            self.reg.update({f"d{r}": None for r in range(8, 32)})
        if body.frame and not dialect.asm:   # a text starts after the frame is made
            self.reg["x29"] = SP0 - 0x10
            self.reg["x15"] = SP0 - body.room
        self.tmp, self.slots, self.unk = {}, {}, set()
        self.own = set()                     # the frame's words the text wrote
        self.count, self.ev = {}, []
        self.at, self.nzcv, self.cpu, self.dirty = -1, 0, None, None
        slot = {n: o for o, n in self.app.stacked.get(body.pc, {}).items()}.get("this")
        slot = body.receiver if slot is None else slot
        self.this = world.regs[1] if slot is None else \
            self.mem.read(SP0 - 0x10 + slot, 8)
        self.next = 0                        # the CPU's next call, for a shared name

    # --- names
    def lookup(self, n):
        if n in self.tmp:
            return self.tmp[n]
        got = self.d.name(self, n)
        if got is not NotImplemented:
            return got
        r = self.d.reg_of(n)
        if r == "xzr":
            return 0
        if r:
            return self.reg[r]
        return self.common(n)

    def common(self, n):
        if n in ("null", "NULL"):
            return NULL
        if n in ("true", "false"):
            return TRUE if n == "true" else FALSE
        if re.fullmatch(r"d\d+", n):
            v = self.reg.get(n)
            return None if v is None else unbits(v)
        if n in ("nan", "infinity"):
            return float(n[:3])
        return None

    def known(self, n):
        return n in self.tmp or self.lookup(n) is not None or self.d.reg_of(n)

    def static(self, node):
        """The address of the word of the static field that a text names, `Class.field`
        or a library's bare `field`: the word of its number in the table the thread
        points at, as the code finds it. False where it names none, None where two
        fields read alike or the table is not known."""
        path = node
        while path[0] == "attr":
            path = path[1]
        name = self.dotted(node) if path[0] == "name" else None
        if self.d.asm or name not in self.app.statics or self.known(name.split(".")[0]):
            return False
        word, table = self.app.statics[name], self.app.field_table
        if word is None or table is None:
            return None
        return raw_of(self.load(THREAD, table, 8)) + 8 * word

    # --- memory
    def kind(self, at, off):
        """How the word at `at` is read: as the CPU read it in this run, or as the body
        reads that displacement everywhere, or as a compressed reference."""
        k = self.t.kinds.get(at)
        if k:
            return k
        if STACK[0] <= at < STACK[1] or THREAD <= at < DISPATCH + 0x1000000 or off == -1:
            return "x"
        ks = self.b.offs.get(off, ())
        k = next(iter(ks)) if len(ks) == 1 else "c"
        return "c" if k == "w" else k

    def load(self, base, off, width=None):
        base = raw_of(base)
        if base is None:
            return None
        at = base + off & M64
        if at < 1 << 32 and at not in self.t.kinds and H | at in self.t.kinds:
            at |= H                      # the code unpacks what it takes for an object
        if STACK[0] <= at < STACK[1] and at in self.slots and width in (None, 8):
            return self.slots[at]
        if STACK[0] <= at < SP0 and at not in self.own:
            return None                      # a local the text never wrote
        k = self.kind(at, off)
        size = SIZES.get(k, 4)
        if width and width != size:
            size, k = width, {1: "b", 2: "h", 4: "w", 8: "x"}.get(width, "q")
        if any(at + i in self.unk for i in range(size)):
            return None
        raw = self.mem.read(at, size)
        if k == "d":
            return unbits(raw)
        if k == "s":
            return unbits(raw, 4)
        if k == "c":
            got = Slot(H | raw if raw & 1 else raw)
            got.sure = self.t.kinds.get(at) == "c"
            return got
        if k in ("sb", "sh", "sw"):
            top = 1 << 8 * size - 1
            return (raw ^ top) - top & M64
        return raw

    def out(self, v):
        """A value as an event shows it: a number box with what is in it by now. The code
        makes one only where the number is no Smi; a text that lost that test makes it
        every time, and the number is the same."""
        if isinstance(v, Pair):
            return Pair(self.out(x) for x in v)
        if isinstance(v, int) and not isinstance(v, bool):
            at = H | v & 0xFFFFFFFF
            if at in self.w.box and v >> 32 in (0, HEAP):
                box = Box(v)
                box.held = self.load(at, 7, 8)
                return box
        return v

    def store(self, base, off, val, width=None):
        base = raw_of(base)
        if base is None:
            self.ev.append(("store", None, None, val, self.at))
            return
        at = base + off & M64
        k = self.kind(at, off)
        size = width or SIZES.get(k, 4)
        if STACK[0] <= at < STACK[1]:
            self.own.add(at)
            self.slots.pop(at, None)
            if size == 8:
                self.slots[at] = val
        elif observable(self.w, at):
            self.ev.append(("store", at, size, self.out(val), self.at))
        raw = raw_of(val, size)
        if raw is None:
            self.unk.update(range(at, at + size))
        else:
            self.unk.difference_update(range(at, at + size))
            self.mem.write(at, size, raw)

    def field(self, base, f):
        """[(offset, width)] a field's spelling may stand for, off the value `base`."""
        got, b = self.d.attr(f), raw_of(base)
        if got and got[0] != "ret" and self.d.untagged and b is not None and f != "tags" \
                and (STACK[0] <= b < STACK[1] or THREAD <= b < TEXT):
            got = got[0] + 1, got[1]         # not a heap object: no tag to take off
        if got is None:
            got = self.d.offsets(self, f)
            cls = self.class_of(b) if len(got) > 1 else None
            if f in self.app.layout.get(cls, ()):
                return [(self.app.layout[cls][f], None)]
            if len(got) > 1 and b is not None:
                got = {o for o in got if b + o & M64 in self.t.kinds} or got
            return [(o, None) for o in got]
        return [got]

    def class_of(self, b):
        """The Class of the object at `b` where the code says it: the receiver, or what an
        allocation of this run made."""
        if b == self.this:
            return self.app.of_class.get(self.b.pc)
        for (key, _n), at in self.w.fresh.items():
            if at == b and isinstance(key[1], int):
                return self.app.of_class.get(key[1])
        return None

    def element(self, base, ix):
        """The address `base[ix]` is: `ix` elements of the size of the access past where
        element 0 is. The text prints neither that size nor where element 0 is. They are
        what the CPU used on that base in this run, else what the body's element accesses
        have in common. `ix` may be a Fraction (`x[i / 8]`): the address is exact, and
        one between two bytes is none."""
        b = raw_of(base)
        i = ix if isinstance(ix, Fraction) else raw_of(ix)
        if b is None or i is None:
            return None
        frame = STACK[0] <= b < STACK[1]
        forms = self.t.elems.get(b) \
            or {(d, n) for fr, d, n in self.b.forms if fr == frame}
        got = {(n, self.start_of(b, n, [d for d, z in forms if z == n]))
               for _d, n in forms}
        if len(got) != 1:
            return None
        (size, start), = got
        if start is None:
            return None
        far = i * size
        return b + int(far) + start & M64 if far == int(far) else None

    def index(self, ix):
        """The value of an index. A quotient in one is exact: it is not rounded."""
        if ix[0] == "bin" and ix[1] == "/" and ix[3][0] == "num" and ix[3][1]:
            v = raw_of(self.ev_(ix[2]))
            return None if v is None else Fraction(s64(v), ix[3][1])
        if ix[0] == "bin" and ix[1] in ("+", "-") and \
                any(n[0] == "bin" and n[1] == "/" for n in ix[2:]):
            a, b = self.index(ix[2]), self.index(ix[3])
            if a is None or b is None:
                return None
            a, b = (x if isinstance(x, Fraction) else s64(raw_of(x)) for x in (a, b))
            return Fraction(a + b if ix[1] == "+" else a - b)
        return self.ev_(ix)

    def start_of(self, b, size, ds):
        """Where the elements begin off the base: 0 for a raw address, 0xf for a list of
        references or a string, 0x17 for typed data. A constant part of an index is
        folded into the displacement, so words from 0x17 on are those of typed data or
        of a list two elements in. The length the code reads tells them apart, 0x13 or
        0xb, and never the text. None where it reads neither or both."""
        if STACK[0] <= b < STACK[1] or not any(d & 1 for d in ds):
            return 0
        low = min(d for d in ds if d & 1)
        if low < 0x17 or size != 4:
            return 0x17 if low >= 0x17 else 0xF
        data, words = (b + at in self.t.kinds for at in (0x13, 0xB))
        return None if data == words else 0x17 if data else 0xF

    # --- constants
    def constant(self, want):
        """The address of the constant that `want(ref)` holds for: of those this body
        loads, else of the whole pool. None where two different ones do."""
        for refs in (self.b.refs(), list(self.app.objects)):
            hit = [r for r in refs if want(r)]
            if hit:
                kinds = {repr(self.app.objects[r]) for r in hit}
                if len(kinds) > 1 or len(set(hit)) > 1 \
                        and self.app.objects[hit[0]][0] in ("type", "types", "closure"):
                    return None
                return self.w.constant(hit[0])
        return False

    def text(self, s):
        got = self.constant(lambda r: self.app.objects[r] == ("string", s))
        if got:
            return got
        cut = re.sub(r"(?:\.\.\.|\u2026)$", "", s)
        if cut != s and len(cut) > 20:       # printed in part
            got = self.constant(lambda r: self.app.objects[r][0] == "string"
                                and self.app.objects[r][1].startswith(cut))
        return got or Text(s)

    def fits(self, ref, node):
        """Whether the constant `ref` is what a text prints as `node`."""
        k, o = node[0], self.app.objects.get(ref, ("other", 0))
        if k == "unk":
            return True
        if k == "spelled":
            kind = {"Type": "type", "TypeArguments": "types"}.get(node[1])
            if kind is None or o[0] != kind:
                return False
            have, said = o[1] if kind == "types" else (o[1],), types_in(node[2])
            return len(have) == len(said) and \
                all(same_type(a, b) for a, b in zip(have, said))
        if k == "func":
            return False                     # only a Closure holds one
        if k == "const" and node[1] == "Closure":
            return o[0] == "closure" and o[1] is not None \
                and node[2] == (("function", ("func", o[1])),)
        if k == "const":
            if o[0] != "instance" or plain(self.app.cids.get(o[1], "")) != plain(node[1]):
                return False
            for f, sub in node[2]:
                got = self.d.attr(f)
                offs = {got[0]} if got else self.d.offsets(self, f)
                if not any(self.part(o, off, sub) for off in offs):
                    return False
            return True
        if k == "list_of":
            _k, size, _at, items, whole = node
            return o[0] == "array" and len(o[1]) in (size, None if size else len(o[1])) \
                and (len(items) == len(o[1]) or not whole and len(items) < len(o[1])) \
                and all(self.fits(r, n) for r, n in zip(o[1], items))
        if k == "str":
            return o == ("string", node[1])
        if k in ("num", "flt"):
            return o == ("int", node[1]) or o == ("double", bits(float(node[1])))
        if k == "un" and node[1] == "-" and node[2][0] in ("num", "flt"):
            v = -node[2][1]
            return o in (("int", v), ("int", v & M64), ("double", bits(float(v))))
        if k == "name":
            if node[1] in ("null", "NULL"):
                return o[0] == "null"
            if node[1] in ("true", "false"):
                return o == ("bool", node[1]) or not self.app.bools and o[0] == "base"
            return True
        if k == "attr" and node[1][0] == "name":
            return self.enum(o, node[1][1], node[2])
        return True

    def part(self, o, off, sub):
        i = (off + 1 - 8) // 4
        if not 0 <= i < len(o[3]):
            return False
        if o[2] >> (i + 2) & 1:              # a raw word, two of them where it is wide
            lo = o[3][i] & 0xFFFFFFFF
            hi = o[3][i + 1] & 0xFFFFFFFF if i + 1 < len(o[3]) else 0
            if sub[0] == "num":
                return sub[1] in (lo, lo | hi << 32)
            return sub[0] != "flt" or bits(sub[1]) == lo | hi << 32
        return self.fits(o[3][i], sub)

    def enum(self, o, cls, name):
        """`Colour.red`: the constant of class Colour that holds the string "red"."""
        return o[0] == "instance" and plain(self.app.cids.get(o[1], "")) == plain(cls) \
            and any(self.app.objects.get(r) == ("string", name.split("@")[0])
                    for r in o[3] if isinstance(r, int))

    # --- calls
    def by_name(self, name, owner=""):
        """What a printed callee is: (kind, detail), as machine.called says of the CPU's.
        A name is looked for among what this body calls. With the name of a class before
        it only a function of that class will do: else the text's callee is not known."""
        if owner:
            return self.of_class(name, owner)
        if name.startswith("dyn:"):
            return self.looked_up(name)
        nm, hit = plain(name), []
        for t, (k, what) in self.b.callees.items():
            if k == "call":
                have = self.app.names.get(what, "")
                short = plain(have.rsplit(".", 1)[-1]) if have[-1:] != "." else ""
                if nm and nm in (plain(have), short):
                    hit.append(what)
        if len(hit) > 1:                     # `unary-` is not `-`, nor `get:x` a method x
            bare = [re.sub(r"@\d+", "", self.app.names.get(t, "")).rsplit(".", 1)[-1]
                    for t in hit]
            hit = [t for t, n in zip(hit, bare) if n == name.rsplit(".", 1)[-1]] or hit
        if hit:
            return "call", tuple(hit)
        return self.made(name) or self.stub(name)

    def of_class(self, name, owner):
        """The function `name` of the class `owner`, `ui.Image` where a library tells two
        classes of one name apart. A constructor's own name begins with its class."""
        lib, _, cls = owner.rpartition(".")
        names = {name, f"{cls}.{name}"} | ({cls} if not name else set())
        hit = {what for k, what in self.b.callees.values() if k == "call"
               and any(c == cls and n in names and (not lib or lib in prefixes(url))
                       for c, url, n in self.app.owners.get(what, ()))}
        return ("call", tuple(sorted(hit))) if hit else ("unnamed", f"{owner}.{name}")

    def looked_up(self, name):
        """A call by name, `x.dyn:m(a)`: the name is one the code hands to the lookup."""
        have = {self.app.dynamic.get(v).removeprefix("dyn:")
                for k, v in map(self.app.pool.get, self.b.slots & set(self.app.pool))
                if k == "ref" and v in self.app.dynamic}
        return "dynamic" if name.removeprefix("dyn:") in have else "unnamed", name

    def made(self, name):
        """An allocation by the name of its class: as printed, else without the privacy
        key, else without the underscore, for `_ValueNotifier` is not `ValueNotifier`."""
        for form in (str, lambda n: re.sub(r"@\d+", "", n), plain):
            for k, what in self.b.callees.values():
                if k == "allocate" and not isinstance(what, str) \
                        and form(self.app.allocates.get(what, "")) == form(name):
                    return "allocate", what
        return None

    def stub(self, name):
        """A stub of the runtime by name, else a call the text gives no address for."""
        k, _r = stub_kind(name)
        return "dynamic" if k == "unmodelled" else k, name

    def pointed(self, v):
        """What a call through the address `v` reaches."""
        v = raw_of(v)
        if v is None:
            return "dynamic", None
        if v in self.t.typed:
            return "nothing", "type test"
        if ENTRY <= v < ENTRY + 0x10000000:
            ref = (v - ENTRY) // 0x40
            name = self.app.code_refs.get(ref)
            return (stub_kind(name)[0], name) if name else ("nothing", "type test")
        if STATIC <= v < CONST and v & 0x3FFF == 1:
            return "throw", "runtime entry"      # the CPU runs into no other kind
        return "dynamic", None

    def one_of(self, hit):
        """The callee a call goes to where one name stands for several: the next of them
        the CPU calls after the calls told so far."""
        calls = [e[2] for e in self.t.events if e[0] == "call"]
        for k in range(self.next, len(calls)):
            if calls[k] in hit:
                self.next = k + 1
                return calls[k]
        return hit[0]

    def invoke(self, kind, what, args, shown=None):
        """One call: its event, and what it hands back. `shown`: a target to record in
        place of the real one (the mutation check)."""
        end = False
        first = self.reg.get("x1") if self.d.registers else None
        vals = [None if a[0] == "dots" else self.out(self.ev_(a))
                for a in args if a[0] != "named"]
        if any(a[0] == "dots" for a in args) or not args:
            vals = [first] if self.d.registers and self.level == "M" else None
        if kind == "call":
            what = self.one_of(what if isinstance(what, tuple) else (what,))
        if kind in ("call", "dynamic"):
            self.ev.append(("call", shown or (what if kind == "call" else None), vals,
                            self.at))
            key = ("f", what) if kind == "call" else ("dynamic",)
            end = kind == "call" and any(v == ("call", what) and t in self.b.ends
                                         for t, v in self.b.callees.items())
        elif kind == "throw":
            self.ev.append(("throw", self.at))
            end = True
        elif kind == "unnamed":              # a name that no callee of the body has
            self.ev.append(("call", "?", vals, self.at))
            return None
        elif kind == "nothing":
            return None
        elif kind == "allocate":
            key = alloc_key(what) if isinstance(what, str) else ("new", what)
            box = "int" if key == ("new", "box") else None
            v = self.w.allocate(key, self.next_of(key), box)
            self.put("x0", v)
            return v
        elif kind == "is":
            v = self.w.result(("is",), self.next_of(("is",)))
            self.put(stub_kind(what)[1], v)
            return v
        elif kind == "keeps":
            v = self.w.result(stub_kind(what)[1], self.next_of(stub_kind(what)[1]))
            self.put("x0", v)
            return v
        elif kind == "value":
            key = stub_kind(what)[1]
        elif kind == "return":
            v = vals[0] if vals else self.reg.get("x0") if self.d.registers else None
            self.ev.append(("ret", self.out(v), self.at))
            end = True
        else:
            raise Abort(f"a call with no rule: {what}")
        if end:
            raise Ended
        n = self.next_of(key)
        if self.d.registers:
            for r in LOST:
                self.put(f"x{r}", None)
            for r in range(32):
                self.put(f"d{r}", None)
            for part in ("x0", "x1", "d0", "d1") if kind != "value" else ("x0",):
                self.put(part, self.w.result(key, n, part))
        fp = self.t.isfp.get((key, n))
        if fp is None:
            seen = {v for (k, _n), v in self.t.isfp.items() if k == key}
            fp = seen == {True}
        if fp:
            return unbits(self.w.result(key, n, "d0"))
        got = Got(self.w.result(key, n))
        got.key = key, n
        return got

    def next_of(self, key):
        n = self.count.get(key, 0)
        self.count[key] = n + 1
        return n

    def put(self, r, v):
        if self.d.registers:
            self.reg[r] = v
            if self.dirty is not None:
                self.dirty.add(r)

    # --- expressions
    def truth(self, v):
        """A value as a condition."""
        if v is None or isinstance(v, (Text, Thing)):
            return None
        if isinstance(v, (bool, float)):
            return bool(v)
        return False if v == FALSE else bool(v)

    def ev_(self, n):
        return getattr(self, "e_" + n[0])(*n[1:])

    def e_num(self, v):
        return v & M64

    def e_flt(self, v):
        return v

    def e_unk(self):
        return None

    def e_dots(self):
        return None

    def e_str(self, s):
        return self.text(s)

    def e_name(self, n):
        at = self.static(("name", n))
        return self.lookup(n) if at is False else None if at is None else \
            self.load(at, 0, 8)

    def e_list(self, parts):
        for p in parts:
            self.ev_(p)
        return None

    def e_tuple(self, parts):
        """A record of two, handed back in x0 and x1. No other has a register each."""
        if len(parts) != 2 or any(p[0] == "tuple" for p in parts):
            raise Undecidable("a record")
        return Pair(self.ev_(p) for p in parts)

    def e_named(self, _n, v):
        return self.ev_(v)

    def e_const(self, name, fields, whole):
        got = self.constant(lambda r: self.fits(r, ("const", name, fields, whole)))
        return Thing(name) if got is False else got

    def e_spelled(self, name, text):
        got = self.constant(lambda r: self.fits(r, ("spelled", name, text)))
        return Thing(name) if got is False else got

    def e_list_of(self, size, at, items, whole):
        if at is not None and self.app.pool.get(at, "x")[0] == "ref":
            return self.load(POOL, at, 8)
        got = self.constant(lambda r: self.fits(r, ("list_of", size, at, items, whole)))
        return Thing("array") if got is False else got

    def e_await(self, v):
        self.ev_(v)
        return self.invoke("value", "Await", [])

    def e_deref(self, v):
        return self.load(self.ev_(v), 0)

    def e_cascade(self, v, sets):
        base = self.ev_(v)
        for s in sets:
            if s[0] == "meth":
                self.e_meth(("name", "?"), s[1], s[2])
                continue
            f, ix, val = s
            val = self.ev_(val)
            if ix is not None:
                base_ = self.member(base, f)
                at = self.element(base_, self.index(ix))
                self.store(at, 0, val)
                continue
            self.assign_field(base, f, val)
        return base

    def accessor(self, base, f):
        """Whether `x.f` is a getter or setter called through the dispatch table and not a
        field: Dart spells the two alike. It is a field where the CPU read or wrote a
        field of that name of `x` in this run, or where the body makes no such call."""
        if not self.b.virtual or self.d.attr(f):
            return False
        base = raw_of(base)
        return not any(base is not None and base + o & M64 in self.t.kinds
                       for o in self.d.offsets(self, f))

    def assign_field(self, base, f, val):
        if self.accessor(base, f):
            self.invoke("dynamic", f, [])
            return
        offs = self.field(base, f)
        if len(offs) == 1 and offs[0][0] != "ret":
            self.store(base, offs[0][0], val, offs[0][1])
        else:
            self.store(None, 0, val)

    def member(self, base, f):
        if self.accessor(base, f):
            return self.invoke("dynamic", f, [])
        offs = self.field(base, f)
        if len(offs) != 1:
            return None
        o, w = offs[0]
        if o == "ret":
            if w == 2 and isinstance(base, Got):
                return self.w.result(*base.key, "x1")
            return base
        return self.load(base, o, w)

    def e_attr(self, base, f):
        at = self.static(("attr", base, f))
        if at is not False:
            red = base[0] == "name" and any(
                self.enum(self.app.objects[r], base[1], f) for r in self.b.refs())
            return None if at is None or red else self.load(at, 0, 8)
        if base[0] == "name" and not self.known(base[1]):
            if base[1] == "double" and f in ("nan", "infinity"):
                return float(f[:3])
            if self.d.attr(f) is None:
                got = self.constant(lambda r: self.enum(self.app.objects[r], base[1], f))
                if got:
                    return got
            return None
        return self.member(self.ev_(base), f)

    def e_idx(self, base, ix):
        return self.load(self.element(self.ev_(base), self.index(ix)), 0)

    def e_tern(self, c, a, b):
        c = self.truth(self.ev_(c))
        return None if c is None else self.ev_(a if c else b)

    def e_un(self, op, v):
        v = self.ev_(v)
        if op == "!":
            v = self.truth(v)
            return None if v is None else not v
        if isinstance(v, float):
            return -v if op == "-" else None
        v = raw_of(v)
        return None if v is None else (-v if op == "-" else ~v) & M64

    def e_bin(self, op, a, b):
        if op in ("&&", "||"):
            x = self.truth(self.ev_(a))
            if x is not None and x == (op == "||"):
                return x
            y = self.truth(self.ev_(b))
            return None if x is None or y is None else y
        x, y = self.ev_(a), self.ev_(b)
        if op in ("==", "!="):
            for v, n, k in ((x, b, y), (y, a, x)):
                if isinstance(v, Slot) and self.whole(n) and k is not None:
                    return self.smi(op, v, s64(k))
        return self.op(op, x, y)

    @staticmethod
    def whole(n):
        """Whether a node is an integer the text prints as such, or a sum of them."""
        return n[0] == "num" or n[0] == "un" and Run.whole(n[2]) \
            or n[0] == "bin" and Run.whole(n[2]) and Run.whole(n[3])

    @staticmethod
    def smi(op, slot, n):
        """A pointer slot's value equal to a constant: the Dart integer, so the word is
        the Smi of it. An ordering and arithmetic have the word. Where the CPU did not
        make the load the slot may hold a plain word, and the two readings have to
        agree."""
        low = int(slot) & 0xFFFFFFFF
        got = {low == 2 * n & 0xFFFFFFFF} | (set() if slot.sure else
                                             {low == n & 0xFFFFFFFF})
        return got.pop() == (op == "==") if len(got) == 1 else None

    def op(self, op, a, b):
        if op in ("==", "!="):
            r = self.equal(a, b)
            return None if r is None else r == (op == "==")
        if a is None or b is None or isinstance(a, (Text, Thing)) or \
                isinstance(b, (Text, Thing)):
            return None
        if op in ("&", "|", "^", "<<", ">>", ">>>"):       # of a double: of its bits
            a, b = raw_of(a), raw_of(b)
        if isinstance(a, float) or isinstance(b, float):
            return self.real(op, a, b)
        a, b = (int(x) & M64 for x in (a, b))
        if op[0] == "u":
            return {"u<": a < b, "u>": a > b, "u<=": a <= b, "u>=": a >= b}[op]
        v = ir.binop_safe(op, a, b)
        return bool(v) if v is not None and op in ("<", ">", "<=", ">=") else v

    def equal(self, a, b):
        if a is None or b is None:
            return None
        if isinstance(a, (Text, Thing)) or isinstance(b, (Text, Thing)):
            return None if isinstance(a, Thing) or isinstance(b, Thing) else False
        if isinstance(a, float) or isinstance(b, float):
            return self.real("==", a, b)
        if isinstance(a, bool) and isinstance(b, bool):
            return a == b
        for x, y in ((a, b), (b, a)):
            if isinstance(x, bool) and y in (0, 1):
                return int(x) == y
        a, b = raw_of(a), raw_of(b)
        if tagged(a, b):
            return True
        x = content(self.w, a)
        return x is not None and x == content(self.w, b)

    def real(self, op, a, b):
        def num(x):
            if isinstance(x, float):
                return x
            x = int(x) & M64
            return float(s64(x)) if abs(s64(x)) < 1 << 40 else unbits(x)
        a, b = num(a), num(b)
        try:
            return {"+": lambda: a + b, "-": lambda: a - b, "*": lambda: a * b,
                    "/": lambda: a / b, "==": lambda: a == b, "<": lambda: a < b,
                    ">": lambda: a > b, "<=": lambda: a <= b, ">=": lambda: a >= b}[op]()
        except ZeroDivisionError:
            return math.nan if a == 0 or a != a else \
                math.copysign(math.inf, a) * math.copysign(1, b)
        except (KeyError, OverflowError):
            return None

    # --- calls in a text
    def e_new(self, name, args):
        if not args and name in ("Context", "Closure", "List", "double", "int") or \
                name in ("Closure", "Context", "double", "int"):
            for a in args:
                self.ev_(a)
            stub = {"List": "AllocateArray", "double": "BoxDouble", "int": "BoxMint"}
            return self.invoke("allocate", stub.get(name, "Allocate" + name), [])
        cls, _, ctor = name.partition(".")
        got = self.made(name) if not ctor else None
        if got:
            for a in args:
                self.ev_(a)
            return self.invoke(*got, [])
        kind, what = self.by_name(name if ctor else name + ".")
        if kind == "dynamic":
            kind, what = self.by_name(name)
        if kind == "dynamic" and not ctor:
            return self.invoke("allocate", "Allocate" + name, [])
        return self.invoke(kind, what, args)

    def e_call(self, name, args):
        got = self.d.helper(self, name, args)
        if got is not NotImplemented:
            return got
        if name in self.tmp:
            return self.invoke(*self.pointed(self.tmp[name]), args)
        kind, what = self.by_name(*reversed(owned(name) or ("", name)))
        if kind == "allocate":
            for a in args:
                self.ev_(a)
            args = []
        got = self.invoke(kind, what, args)
        if name.startswith("InitLate") and args and not self.loads_field(args[-1]):
            return Thing("the value of another field")
        return got

    def loads_field(self, node):
        """Whether the body loads the Field a text names, for a stub that is given one.
        True where the text names none: a bare name may be a value of its own."""
        names = self.app.field_names
        if node[0] != "attr" and (node[0] != "name" or node[1] not in names.values()):
            return True
        slots = [self.app.pool.get(o, ("", 0)) for o in self.b.slots]
        held = {names[v] for k, v in slots if k == "ref" and v in names}
        return not held or node[-1] in held

    def e_meth(self, base, name, args):
        if base[0] in ("name", "attr") and not self.valued(base):
            owner = self.dotted(base)
            if owned(name):                  # `ui.Image#dispose(x)`
                cls, name = owned(name)
                owner += "." + cls
            kind, what = self.by_name(name or owner + ".", owner if name else "")
            return self.invoke(kind, what, args)
        v = self.ev_(base)
        if name in ("toUnsigned", "toSigned") and len(args) == 1 and args[0][0] == "num":
            v = raw_of(v)
            if v is None:
                return None
            n = args[0][1]
            v &= (1 << n) - 1
            return (v - (1 << n) if name == "toSigned" and v >> n - 1 else v) & M64
        if isinstance(v, float) and name in ("max", "min") and len(args) == 1:
            return extreme(name, v, self.ev_(args[0]))      # fmax and fmin
        num = self.number(v, name) if not args else NotImplemented
        if num is not NotImplemented:
            return num
        if self.d.attr(name) or self.d.offsets(self, name):
            return self.invoke(*self.pointed(self.member(v, name)), args)
        kind, what = self.looked_up(name) if name.startswith("dyn:") else \
            ("dynamic", name)
        return self.invoke(kind, what, args)

    def number(self, v, name):
        """`x.toDouble()` and the like on a number: an instruction, not a call."""
        if isinstance(v, float):
            if name in ("abs", "sqrt", "toInt", "toDouble", "floorToDouble",
                        "ceilToDouble", "truncateToDouble", "roundToDouble", "truncate",
                        "floor", "ceil"):
                return numeric(v, name)
        elif name in ("toDouble", "toInt", "abs", "sqrt"):
            if v is None:
                return None
            v = raw_of(v)
            if v >> 32 != HEAP or name == "toDouble" and "scvtf" in self.b.mns:
                return float(s64(v)) if name == "toDouble" else \
                    abs(s64(v)) if name == "abs" else v
        return NotImplemented

    def valued(self, base):
        """Whether a dotted name is a value here and not the name of a class."""
        while base[0] == "attr":
            if self.static(base) is not False or base[1][0] == "name" and any(
                    self.enum(self.app.objects[r], base[1][1], base[2])
                    for r in self.b.refs()):
                return True
            base = base[1]
        if self.static(base) is not False:
            return True
        return base[0] != "name" or bool(self.known(base[1]))

    def dotted(self, base):
        return base[1] if base[0] == "name" else self.dotted(base[1]) + "." + base[2]

    # --- statements
    def assign(self, lhs, op, val):
        k = lhs[0]
        if op:
            old = self.ev_(lhs)
            val = self.op(op, old, val)
        at = self.static(lhs) if k in ("name", "attr") else False
        if at is not False:
            self.store(at, 0, val, 8)
        elif k == "name":
            if self.d.set(self, lhs[1], val):
                return
            if self.d.reg_of(lhs[1]) != "xzr":
                self.tmp[lhs[1]] = val
        elif k == "attr":
            self.assign_field(self.ev_(lhs[1]), lhs[2], val)
        elif k == "idx":
            base = self.element(self.ev_(lhs[1]), self.index(lhs[2]))
            self.store(base, 0, val)
        elif k == "deref":
            self.store(self.ev_(lhs[1]), 0, val)
        else:
            raise Abort("assignment to no place")

    def stmt(self, s):
        if s in ("return;", "return"):
            return ("ret", self.reg["x0"] if self.level == "M" else None)
        if re.match(r"return\b", s) and s.endswith(";"):
            try:
                return ("ret", self.ev_(parse(s[6:-1])))
            except Undecidable as e:
                raise Abort(f"unreadable return: {e}")
        if s == "rethrow;":
            self.ev.append(("throw", self.at))
            raise Ended
        if s.startswith("throw ") and s.endswith(";"):
            try:
                node = parse(s[6:-1])
            except Undecidable as e:
                raise Abort(f"unreadable throw: {e}")
            self.ev_(node)                   # a stub that throws ends the run in here
            self.ev.append(("throw", self.at))
            raise Ended
        m = re.match(r"(?:(?:static|late|final|const|var|dynamic"
                     r"|(?!return|await|new|goto)[A-Za-z_]\w*(?:<[\w<>, ?]*>)?\??)\s+)+"
                     r"(?=[A-Za-z_]\w*(?: =|;))", s)
        if m and s.endswith(";"):
            s = s[m.end():]
            if re.fullmatch(r"\w+;", s):
                self.tmp[s[:-1]] = None
                return None
        if not s.endswith(";"):
            return self.raw(s)
        try:
            node = parse(s[:-1], True)
        except Undecidable as e:
            raise Abort(str(e))
        if node[0] == "set":
            self.assign(node[1], node[2], self.ev_(node[3]))
        else:
            self.ev_(node[1])
        return None

    # --- machine lines
    def raw(self, s):
        """An instruction the text leaves as it is."""
        s, _, note = s.partition("\0")
        i = self.b.lines.get(re.sub(r"\s+", " ", s.replace("#", "")).strip())
        if i is None:
            raise Abort(f"unreadable line {s[:40]!r}")
        for r, e in re.findall(r"\b([xd]\d+) holds (.+?)(?=, [xd]\d+ holds |$)", note):
            try:
                self.reg[r] = raw_of(self.ev_(parse(e)))
            except Undecidable:
                self.reg[r] = None
        if self.level == "S":
            for d in i.defs:
                self.reg[d] = None
            if i.mem and i.mn.startswith("st"):
                self.store(None, 0, None)
            return None
        self.step(i)
        for d in i.defs:                     # what the text calls by the register's name
            self.tmp.pop(d, None)
        return None

    def step(self, i):
        """One instruction on the CPU over this run's own registers and memory; the pc
        after it. A register whose value is not known makes what it writes unknown."""
        if self.cpu is None or Cpu.cur is not self.cpu:
            self.cpu, self.dirty = Cpu(self.b, {}, {}, self.mem), set(self.reg)
        c = self.cpu
        for r in set(self.reg) if not self.d.asm else self.dirty:
            v = self.reg[r]
            (c.uc.reg_write((XREG if r[0] == "x" else DREG)[int(r[1:])], v or 0))
        self.dirty = set()
        c.uc.reg_write(A.UC_ARM64_REG_NZCV, self.nzcv or 0)
        dim = any(self.reg.get(u, 0) is None for u in i.uses) or \
            self.nzcv is None and (i.mn[:2] in ("b.", "cs", "ci", "cn", "cc", "fc")
                                   or i.mn in ("adc", "sbc"))
        try:
            npc = c.step(i.pc)
        except Unmodelled as e:
            raise Abort(str(e))
        dim = dim or any(a + k in self.unk for a, n in c.reads for k in range(n))
        if dim and (npc != i.pc + 4 or i.mn.startswith(("b.", "cb", "tb"))):
            raise Abort("branch on unknown")
        for at, size, val in c.writes:
            self.own.add(at)
            self.slots.pop(at, None)
            if dim:
                self.unk.update(range(at, at + size))
            else:
                self.unk.difference_update(range(at, at + size))
            if observable(self.w, at):
                self.ev.append(("store", at, size, None if dim else val, self.at))
        for d in i.defs:
            if d in self.reg:
                self.reg[d] = None if dim else c.uc.reg_read(
                    (XREG if d[0] == "x" else DREG)[int(d[1:])])
        self.nzcv = c.uc.reg_read(A.UC_ARM64_REG_NZCV)
        return npc


def extreme(name, a, b):
    """fmax or fmin of two doubles."""
    if not isinstance(b, float):
        return None
    if a != a or b != b:
        return math.nan
    if a == b == 0:
        a, b = sorted((a, b), key=lambda x: math.copysign(1, x))
    return max(b, a) if name == "max" else min(a, b)


def numeric(v, name):
    if name in ("toInt", "truncate", "floor", "ceil"):
        if v != v:
            return 0
        if abs(v) >= 2.0 ** 63:
            return (1 << 63) - 1 if v > 0 else 1 << 63
        return {"floor": math.floor, "ceil": math.ceil}.get(name, int)(v) & M64
    if name == "sqrt":
        return math.sqrt(v) if v >= 0 else math.nan
    if v != v or abs(v) == math.inf:
        return abs(v) if name == "abs" else v
    return {"abs": abs, "toDouble": float,
            "floorToDouble": lambda x: float(math.floor(x)),
            "ceilToDouble": lambda x: float(math.ceil(x)),
            "truncateToDouble": lambda x: float(math.trunc(x)),
            "roundToDouble": lambda x: math.copysign(math.floor(abs(x) + 0.5), x),
            }[name](v)


def idle(r, s):
    """Whether a statement only calls a write barrier: nothing a run can show."""
    m = re.fullmatch(r"(?:\w+ )?(?:\w+ = )?(\w+)\((.*)\);", s.split("\0")[0].strip())
    if not m:
        return False
    at = re.search(r"0x([0-9a-f]+)$", m.group(1))
    if at:
        return called(r.app, int(at.group(1), 16) - r.app.va)[0] == "nothing"
    return "WriteBarrier" in m.group(1)


def meet(r, ops, labels, *ways):
    """Where the two ways out of a branch meet with nothing done on either but a write
    barrier, or None. A text prints that barrier's test and may lose the register it
    reads; a run goes on past it, for either way leads to the same."""
    ends = []
    for at in ways:
        for _ in range(12):
            if at is None or at >= len(ops):
                break
            if ops[at][0] == "jump":
                at = labels.get(ops[at][1])
            elif ops[at][0] == "label" or ops[at][0] == "stmt" and idle(r, ops[at][1]):
                at += 1
            else:
                break
        ends.append(at)
    return ends[0] if ends[0] == ends[1] else None


def run_text(dialect, compiled, body, world, trace, level, budget=20000, path=None):
    """(events, why the run stopped early or None) of a text in one World."""
    r = Run(dialect, body, world, trace, level)
    if dialect.asm:
        return run_asm(r, compiled or {}, path)
    ops, labels = compiled
    pc = 0
    try:
        while pc < len(ops):
            budget -= 1
            if budget < 0:
                raise Abort("budget")
            op = ops[pc]
            r.at = pc
            if op[0] == "stmt":
                if path is not None:
                    path.append(op[1].split("\0")[0].strip())
                out = r.stmt(op[1])
                if out:
                    r.ev.append(("ret", r.out(out[1]), pc))
                    return r.ev, None
            elif op[0] == "abort":
                raise Abort(op[1])
            elif op[0] != "label":
                go = True
                if op[0] != "jump":
                    try:
                        c = r.truth(r.ev_(parse(op[1])))
                    except Undecidable as e:
                        raise Abort(str(e))
                    if path is not None:
                        path.append(f"[{op[1].strip()}] = {c}")
                    if c is None:
                        met = meet(r, ops, labels, pc + 1, labels.get(op[2]))
                        if met is not None:
                            pc = met
                            continue
                        raise Abort("branch on unknown: " + op[1].strip()[:80])
                    go = c if op[0] == "jnz" else not c
                if go:
                    to = op[1] if op[0] == "jump" else op[2]
                    if to not in labels:
                        raise Abort("jump to undefined label")
                    pc = labels[to]
                    continue
            pc += 1
        return r.ev, None
    except Ended:
        return r.ev, None
    except Abort as e:
        return r.ev, str(e)
    except RecursionError:
        return r.ev, "too deep"


def run_asm(r, mutate, path=None):
    """The disassembly baseline: the body's own instructions, each on the CPU over the
    tools' side of the harness, its calls answered by `invoke` as a text's are. What a
    register calls through is told by the address in it, where the CPU's side goes by
    where it was loaded from. `mutate` {pc or "ret"} alters what those sites do."""
    b, pc = r.b, r.b.entry
    try:
        for _ in range(8000):
            i = b.ins.get(pc)
            if i is None:
                return r.ev, "pc left the body"
            r.at = pc
            if path is not None:
                path.append(pc)
            n = len(r.ev)
            if i.mn in ("bl", "blr"):
                kind, what = b.callees[i.target] if i.mn == "bl" else \
                    r.pointed(r.reg[i.ops[0]])
                r.invoke(kind, what, [], -1 if pc in mutate else None)
                if kind in ("call", "dynamic") and b.noreturn(pc):
                    return r.ev, None
                pc += 4
                continue
            if i.mn == "ret" or i.mn == "b" and i.target not in b.ins:
                v = r.reg["x0"]
                if "ret" in mutate and v is not None:
                    v = v ^ 0x40000
                    r.reg["d0"] = (r.reg["d0"] or 0) ^ 0x40000
                r.ev.append(("ret", v, pc))
                return r.ev, None
            pc = r.step(i)
            if i.pc in mutate:
                for k in range(n, len(r.ev)):
                    e = r.ev[k]
                    if e[0] == "store" and e[3] is not None:
                        v = e[3] ^ 4
                        r.ev[k] = e[:3] + (v,) + e[4:]
        return r.ev, "budget"
    except Ended:
        return r.ev, None
    except Abort as e:
        return r.ev, str(e)
