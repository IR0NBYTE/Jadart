"""The shapes of the lifter's own classes, in small."""
from __future__ import annotations

import functools
import re
from dataclasses import dataclass, field, replace
from operator import attrgetter
from typing import NamedTuple

P_ATOM = 100
_SETATTR = object.__setattr__
_MISS = object()
_NAME = attrgetter("text")
_HEX = re.compile(r"0x[0-9a-f]+")


class _Memo(dict):
    __slots__ = ("of",)

    def __init__(self, of):
        self.of = of

    def __missing__(self, key):
        v = self[key] = self.of(key)
        return v


def _double(s):
    return s + s


_CACHE = _Memo(_double)
canon = _CACHE.__getitem__
_is_hex = _Memo(_HEX.match).__getitem__


@dataclass(frozen=True)
class V:
    text: str
    prec: int = P_ATOM
    wide: object = None
    bits: int = 64
    calc: bool = field(default=False, compare=False)

    def __init__(self, text, prec=P_ATOM, wide=None, bits=64, calc=False):
        put = _SETATTR
        put(self, "text", text)
        put(self, "prec", prec)
        if wide is not None:
            put(self, "wide", wide)
        if bits != 64:
            put(self, "bits", bits)
        if calc is not False:
            put(self, "calc", calc)

    def narrow(self, bits):
        return replace(self, bits=bits)

    @property
    def atom(self):
        return self.prec >= P_ATOM


class Pair(NamedTuple):
    left: V
    right: V = None
    note: str = ""


class _Slots(dict):
    __slots__ = ("writes",)

    def __init__(self):
        super().__init__()
        self.writes = 0

    def __setitem__(self, k, v):
        self.writes += 1
        super().__setitem__(k, v)

    def pop(self, k, *default):
        self.writes += 1
        return super().pop(k, *default)


class State:
    __slots__ = ("regs", "slots", "depth", "tag")

    def __init__(self):
        self.regs = {}
        self.slots = _Slots()
        self.depth = 0

    def copy(self):
        s = State()
        s.regs = dict(self.regs)
        s.slots = self.slots
        s.depth = self.depth + 1
        return s

    def forget(self, reg):
        self.regs.pop(reg, None)
        for k in [k for k, v in self.regs.items() if reg in v.text]:
            del self.regs[k]


class Joined(str):
    def __new__(cls, text, parts=()):
        self = super().__new__(cls, text)
        self.parts = parts
        return self


class Arity(int):
    exact = True


@functools.lru_cache(maxsize=None)
def split(op):
    return tuple(p.strip() for p in op.split(","))


def _bin(a, op, b, prec):
    return V("%s %s %s" % (a.text, op, b.text), prec, bits=min(a.bits, b.bits))


def t_v():
    a = V("x0")
    b = V("x1", bits=32)
    c = _bin(a, "+", b, 10)
    d = c.narrow(8)
    e = replace(d, text="q", calc=True)
    table = {a: 1, b: 2}
    same = V("x0")
    out = [a, b, c, d, e, a == same, a is same, len({a, same}), table[same],
           a.wide, a.bits, b.bits, a.calc, e.calc, a.atom, c.atom, repr(c), str(a),
           a != b, V("x", calc=True) == V("x"), _NAME(a), sorted([b, a, c], key=_NAME),
           getattr(a, "wide", 5), getattr(a, "nope", 5), hasattr(a, "bits"),
           hasattr(a, "nope")]
    return out


def t_memo():
    out = [canon("ab"), len(_CACHE) >= 1,
           bool(_is_hex("0x1f")), _is_hex("zz"), _is_hex("0x1f").group(0)]
    m = _Memo(len)
    out.append([m["abc"], m["abc"], m.get("zz"), "abc" in m, list(m.items())])
    return out


def t_state():
    s = State()
    s.regs["x0"] = V("a + x1")
    s.regs["x1"] = V("b")
    s.regs["x2"] = V("x1 * 2")
    s.slots["k"] = 1
    s.slots["j"] = 2
    s.slots.pop("k")
    s.slots.pop("zz", None)
    t = s.copy()
    t.forget("x1")
    return [s, t, s.slots is t.slots, s.slots.writes, sorted(t.regs), hasattr(s, "tag"),
            len(s.slots), dict(s.slots), isinstance(s.slots, dict),
            type(s.slots).__name__]


def t_misc2():
    j = Joined("a && b", ("a", "b"))
    p = Pair(V("l"))
    q = Pair(p.left, note="n")
    left, right, note = q
    n = Arity(3)
    return [j, j.parts, j + "!", type(j + "!").__name__, j.upper(), len(j), j == "a && b",
            {j: 1}["a && b"], p, q, p.right, q.note, left, note, p == Pair(V("l")), q[0],
            len(q), n + 1, n.exact, type(n + 1).__name__, isinstance(n, int), n == 3,
            split("a, b ,c"), _MISS is _MISS,
            [x for x in (1, _MISS, 2) if x is not _MISS], "%s" % j, f"{j}|{n}|{p.note!r}",
            str(j) == j, tuple(q)[2]]
