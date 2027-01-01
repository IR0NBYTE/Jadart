"""What a class is given when Python makes it, and the special methods Python calls:
the engine does the same or gives the call up. (The cases review found.)"""
from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import NamedTuple


# ---- hasattr and getattr with a default, through a __getattr__ that raises

class Holder:
    kind = "k"

    def __init__(self):
        self.size = 4

    def twice(self):
        return self.size * 2


class Real:
    def __init__(self, of, rows):
        self._of, self._rows = of, rows

    def __getattr__(self, name):
        got = getattr(self._of, name)
        return Real(got, self._rows) if callable(got) else got


class Fussy:
    def __init__(self, v):
        self.v = v

    @property
    def half(self):
        if self.v % 2:
            raise AttributeError("odd")
        return self.v // 2

    @property
    def third(self):
        if self.v % 3:
            raise ValueError("not by three")
        return self.v // 3


class Raises:
    def __getattr__(self, name):
        raise AttributeError(name)


def t_hasattr_raises(k):
    r = Raises()
    if k == 0:
        return [hasattr(r, "x"), getattr(r, "x", 7), getattr(r, "x", None),
                hasattr(Real(r, {}), "x"), getattr(Real(r, {}), "size", 3)]
    if k == 1:
        return [hasattr(5, "x"), hasattr(None, "size"), getattr("s", "kind", 1),
                getattr([], "twice", 2), hasattr(Holder(), "size"),
                hasattr(Holder(), "x")]
    try:
        return r.x
    except AttributeError:
        return "attr"


def t_hasattr(k):
    r = Real(Holder(), {})
    if k == 0:
        return [hasattr(r, "missing"), hasattr(r, "kind"), hasattr(r, "size"),
                hasattr(r, "_of"), hasattr(r, "twice")]
    if k == 1:
        return [getattr(r, "missing", 7), getattr(r, "kind", 7), getattr(r, "size", None)]
    if k == 2:
        name = "miss" + "ing"
        return [hasattr(r, name), getattr(r, name, 8), getattr(r, "si" + "ze", 9)]
    if k == 3:
        try:
            return r.missing
        except AttributeError:
            return "attr"
    if k == 4:
        return [hasattr(Fussy(3), "half"), hasattr(Fussy(4), "half"),
                getattr(Fussy(5), "half", -1), getattr(Fussy(6), "half", -1)]
    try:
        return hasattr(Fussy(4), "third")
    except ValueError:
        return "value"


# ---- the __repr__, __eq__ and __hash__ a dataclass is given

@dataclass
class Shown:
    x: int
    tags: list = field(default_factory=list)
    skip: int = field(default=0, compare=False, repr=False)
    _names: object = field(default=None, repr=False, compare=False)


@dataclass(repr=False)
class Quiet(Shown):
    more: int = 0


@dataclass
class Loud(Quiet):
    last: str = "z"


class Worded:
    def __init__(self, v):
        self.v = v

    def __repr__(self):
        return "W<%d>" % self.v

    def __eq__(self, other):
        return isinstance(other, Worded) and self.v % 10 == other.v % 10

    def __hash__(self):
        return self.v % 10


@dataclass
class Under(Worded):
    # dataclasses writes __repr__ and __eq__ for it, and takes __hash__ away.
    w: int = 0

    def __init__(self, v, w=0):
        self.v = v
        self.w = w


@dataclass(eq=False)
class Kept(Worded):
    # Nothing is written but __repr__: __eq__ and __hash__ stay the base's.
    w: int = 0

    def __init__(self, v, w=0):
        self.v = v
        self.w = w


@dataclass(frozen=True)
class Frozen:
    a: int
    b: str = "b"
    c: int = field(default=0, compare=False)


@dataclass(frozen=True)
class FrozenOwn:
    a: int
    b: int = 0

    def __hash__(self):
        return self.a % 4


@dataclass(frozen=True, eq=False)
class ById:
    a: int


class Plain(Frozen):
    pass


def t_dc_repr(k):
    if k == 0:
        return [repr(Shown(0)), repr(Shown(1, ["a"], 5)), str(Shown(2, [], 3, "n"))]
    if k == 1:
        return [repr(Quiet(1, [], 2, None, 9)), repr(Loud(1, [], 2, None, 9, "q"))]
    if k == 2:
        return [repr(Under(3, 4)), repr(Kept(3, 4)), repr(Worded(5)), str(Kept(1)),
                f"{Under(1, 2)}", "%s|%r" % (Kept(7), Under(7))]
    if k == 3:
        return [repr(Frozen(1)), repr(FrozenOwn(2, 3)), repr(Plain(4, "p", 5)),
                repr([Frozen(1, "x", 9)])]
    return [repr((Shown(1),)), repr({1: Frozen(2)}), "%s" % [Under(0)]]


def t_dc_eq(k):
    if k == 0:
        return [Shown(1) == Shown(1), Shown(1) == Shown(1, [], 9), Shown(1) != Shown(2),
                Shown(1, ["a"]) == Shown(1, ["a"], 3, "n"), Shown(1) == Quiet(1),
                Quiet(1, [], 0, None, 2) == Quiet(1, [], 5, None, 2),
                Quiet(1, [], 0, None, 2) == Quiet(1, [], 0, None, 3)]
    if k == 1:
        # Under compares its fields (w alone); Kept as Worded does.
        return [Under(1, 2) == Under(11, 2), Under(1, 2) == Under(1, 3),
                Kept(1, 2) == Kept(11, 3), Kept(1, 2) == Kept(2, 2),
                Kept(1) == Worded(21), Worded(21) == Kept(1), Under(1) == Worded(1),
                Worded(1) == Under(1), Under(1, 2) != Under(5, 2)]
    if k == 2:
        return [Frozen(1) == Frozen(1, "b", 7), Frozen(1) == Frozen(2),
                Frozen(1) == Plain(1), Plain(1) == Plain(1, "b", 3),
                FrozenOwn(1, 2) == FrozenOwn(1, 2), FrozenOwn(1, 2) == FrozenOwn(5, 2),
                ById(1) == ById(1)]
    x = ById(3)
    return [x == x, x != x, x in [ById(3)], x in [x], [x] == [x], (x, 1) == (x, 1)]


@dataclass(frozen=True)
class Nums:
    a: int
    b: tuple = ()
    c: int = field(default=0, compare=False)


def t_dc_hash(k):
    if k == 0:
        return [len({Frozen(1), Frozen(1, "b", 2)}),
                len({Frozen(1), Frozen(2)}), {Frozen(3): "x"}[Frozen(3, "b", 8)],
                len({Plain(1), Plain(1, "b", 4), Plain(2)}),
                hash(Nums(1)) == hash(Nums(1, (), 5)),
                hash(Nums(2, (1, 2))) == hash((2, (1, 2))),
                hash(Nums(3)) == hash((3, ())), hash(Nums(4, (), 9))]
    return [hash(FrozenOwn(6, 1)), len({FrozenOwn(1, 1), FrozenOwn(5, 1)}),
            len({FrozenOwn(1, 1), FrozenOwn(1, 1)}), hash(Worded(13)), hash(Kept(27)),
            len({Kept(1), Kept(11), Kept(2)}), len({Worded(4), Kept(14)})]


def x_dc_hash(k):
    # The hash of text is another number in every run; a class without __hash__ has none.
    if k == 0:
        return hash(Frozen(1)) == hash(Frozen(1, "b", 5))
    out = []
    for x in (Shown(1), Under(1), Quiet(1)):
        try:
            out.append(hash(x))
        except TypeError:
            out.append("type")
    return out


def x_dc_unhashable(k):
    # No __hash__ at all: Python raises TypeError. The engine gives the call up.
    x = [Shown(1), Under(1, 2), Quiet(3)][k]
    try:
        return len({x})
    except TypeError:
        return "type"


class NoHash(Worded):
    def __eq__(self, other):
        return self is other


def x_eq_no_hash(k):
    x = NoHash(5)
    try:
        return hash(x) if k == 0 else {x: 1}[x]
    except TypeError:
        return "type"


def t_frozen(k):
    f = Frozen(1)
    if k == 0:
        return [f.a, f.b, f.c, hasattr(f, "a"), hasattr(f, "zz")]
    p = Plain(2)
    return [p.a, p == Plain(2), repr(p)]


def x_frozen_set(k):
    f = Frozen(1)
    try:
        if k == 0:
            f.a = 5
        else:
            del f.a
    except AttributeError:
        return "attr"
    return f.a


# ---- classes over tuple, str, int and dict

class Pair(tuple):
    def __new__(cls, a, b):
        return tuple.__new__(cls, (a, b))


class NT(NamedTuple):
    ref: int
    name: str = "k"


class NT1(NamedTuple):
    ref: int


class T1(tuple):
    pass


def t_one_item(k):
    if k == 0:
        return ["%s" % NT1(0), "%5s|" % NT1(0), "%r" % NT1(0), "%s!" % T1((0,)),
                "%d" % T1((7,)), repr(NT1(0)), repr(T1((0,))), repr([T1((0, 0))]),
                repr({1: T1((2,))}), str([T1(())])]
    return "%s%s" % T1((1, 2))


def x_one_item(k):
    # Too many or too few for the format: TypeError in Python.
    try:
        return "%s" % (T1((1, 2)) if k == 0 else T1(()))
    except TypeError:
        return "type"


class Joined(str):
    def __new__(cls, op, a, b):
        self = str.__new__(cls, a + op + b)
        self.op = op
        return self


class Tagged(int):
    def __new__(cls, v, tag):
        self = int.__new__(cls, v)
        self.tag = tag
        return self


class Slots(dict):
    def __init__(self, *a):
        dict.__init__(self)
        self.sets = 0
        for k, v in dict(*a).items():
            self[k] = v

    def __setitem__(self, key, value):
        self.sets += 1
        dict.__setitem__(self, key, value)

    def __ior__(self, other):
        for k in other:
            self.setdefault(k, other[k])
        return self


class Adds:
    def __init__(self):
        self.seen = []

    def __ior__(self, other):
        self.seen.append(other)
        return self


def t_tuple_sub(k):
    u = Pair((0, 1), (1,))
    if k == 0:
        return [repr(u), str(u), f"{u}", "%s" % (u,), "%r" % (u,), repr([u]), len(u),
                u == ((0, 1), (1,)), isinstance(u, tuple), isinstance(u, Pair)]
    if k == 1:
        t = NT(0)
        return [repr(t), str(t), f"{t}", "%s" % (t,), t == (0, "k"), t.ref, t.name, t[1],
                repr((t,)), "%s %s" % t, "%s-%s" % NT(3, "z"), "%d%s" % t]
    return ["%s %s" % u, "%s and %s" % Pair(1, "b")]


def x_tuple_sub(k):
    u = Pair((0, 1), (1,))
    try:
        return "%s" % (u if k == 0 else NT(0, "k"))
    except TypeError:
        return "type"


def t_nt_set(k):
    t = NT(0, "k")
    try:
        if k == 0:
            t.ref = 5
        else:
            del t.ref
    except AttributeError:
        return ["attr", t.ref, t]
    return [t.ref, t]


def t_str_sub(k):
    j = Joined(" || ", "a0", "b0")
    if k == 0:
        return [j.partition("zz")[0] is j, j.rpartition("zz")[2] is j, (j % ()) is j,
                re.match(".*", j).string is j, re.search("a", j).string is j,
                j.partition("zz")[0].op, isinstance(j.rpartition("q")[2], Joined)]
    if k == 1:
        a, sep, b = j.partition(" || ")
        return [a, sep, b, isinstance(a, Joined), isinstance(b, Joined),
                isinstance(j.strip(), Joined), isinstance(j % {}, Joined),
                isinstance(str(j), Joined), isinstance(j[:], Joined), j.op, len(j)]
    if k == 2:
        sep = Joined("", "|", "|")
        got = "a||b".partition(sep)
        return [got, got[1] is sep, isinstance(got[1], Joined),
                "a||b".rpartition(sep)[1] is sep,
                isinstance("ab".partition(sep)[0], Joined)]
    if k == 3:
        e = Joined("", "", "")
        return [isinstance(e % (), Joined), (e % ()) == "", isinstance(j + "", Joined),
                isinstance("%s" % j, Joined), isinstance(f"{j}", Joined)]
    if k == 4:
        return [all(m.string is j for m in re.finditer("[ab]", j)), (j % {}) is j,
                isinstance(Joined("%", "a", "s") % (1,), Joined)]
    m = re.match("(a)(.)", j)
    return [m.string is j, m.group(0), isinstance(m.group(0), Joined), m.string.op,
            isinstance(re.sub("zz", "", j), Joined),
            isinstance(re.split("zz", j)[0], Joined)]


def t_int_sub(k):
    s = Tagged(2, "t")
    if k == 0:
        got = list(enumerate("ab", s))
        return [got, isinstance(got[0][0], Tagged), isinstance(got[1][0], Tagged), s.tag]
    return [list(enumerate("ab", True)), list(enumerate("a", start=-3)),
            isinstance(list(enumerate("ab", True))[0][0], bool)]


def x_int_sub(k):
    try:
        return list(enumerate("ab", 1.0 if k == 0 else 2 ** 70))
    except TypeError:
        return "type"


def t_ior(k):
    if k == 0:
        d = Slots({0: 1})
        d |= {0: 5, 1: 6}
        return [dict(d), d.sets, isinstance(d, Slots)]
    if k == 1:
        a = Adds()
        b = a
        a |= 3
        a |= "x"
        return [a.seen, a is b]
    d = {1: 2}
    e = d
    d |= {3: 4}
    s = {1}
    s |= {2}
    return [d, e is d, s, 5 | 2]


# ---- a Mapping of the program

class Names(Mapping):
    def __init__(self, rows):
        self._rows = dict(rows)

    def __getitem__(self, key):
        return self._rows[key]

    def __iter__(self):
        return iter(self._rows)

    def __len__(self):
        return len(self._rows)


def t_mapping_cls(k):
    m = Names({1: "a", 2: "b"})
    if k == 0:
        return [m[1], m.get(2), m.get(3), m.get(3, "z"), 1 in m, 3 in m, len(m), list(m),
                sorted(m), bool(m), bool(Names({}))]
    try:
        return m[9]
    except KeyError:
        return "key"


def x_mapping(k):
    # What collections.abc.Mapping itself does: compare, hash, the views.
    m, n = Names({1: "a"}), Names({1: "a"})
    try:
        if k == 0:
            return m == n
        if k == 1:
            return m != n
        if k == 2:
            return m == m
        if k == 3:
            return hash(m)
        if k == 4:
            return list(m.items())
        if k == 5:
            return m == {1: "a"}
        if k == 6:
            return m in [n]
        return {m: 1}
    except TypeError:
        return "type"


# ---- special methods the engine does not call: the class is Python's

class Ordered:
    def __init__(self, v, log):
        self.v, self.log = v, log

    def __lt__(self, other):
        self.log.append(("lt", self.v, other.v))
        return self.v < other.v

    def __gt__(self, other):
        self.log.append(("gt", self.v, other.v))
        return self.v > other.v


class Formats:
    def __format__(self, spec):
        return "f[%s]" % spec

    def __str__(self):
        return "s"


class Guarded:
    def __init__(self):
        self.log = []
        self.a = 1

    def __delattr__(self, name):
        self.log.append(name)


class Summed:
    def __init__(self, v):
        self.v = v

    def __add__(self, other):
        return Summed(self.v + other.v)

    def __radd__(self, other):
        return Summed(self.v + other)


class OrSub(dict):
    def __or__(self, other):
        return "or called"


class IaddList(list):
    def __iadd__(self, other):
        self.append(("iadd", len(other)))
        return self


class AddList(list):
    def __add__(self, other):
        return "add called"


class IorLog(dict):
    def __ior__(self, other):
        self.update(other)
        self["log"] = self.get("log", 0) + 1
        return self


def x_over_builtin(k):
    if k == 0:
        return OrSub({0: 1}) | {0: 2}
    if k == 1:
        x = IaddList([0])
        x += [0, 0]
        return list(x)
    if k == 2:
        return AddList([0]) + [0]
    d = IorLog({0: 1})
    d |= {0: 6}
    return dict(d)


class Indexed:
    def __index__(self):
        return 2


class Old:
    def __getitem__(self, i):
        if i > 2:
            raise IndexError(i)
        return i * 10


@dataclass(frozen=True)
class FrozenEq:
    a: int

    def __eq__(self, other):
        return True


def x_not_called(k):
    log = []
    if k == 0:
        xs = [Ordered(v, log) for v in (3, 1, 2)]
        return [[x.v for x in sorted(xs)], log]
    if k == 1:
        xs = [Ordered(v, log) for v in (3, 1, 2)]
        return [[x.v for x in sorted(xs, reverse=True)], log]
    if k == 2:
        return [max(Ordered(1, log), Ordered(2, log)).v,
                min(Ordered(1, log), Ordered(2, log)).v,
                log]
    if k == 3:
        x = Formats()
        return [f"{x}", "{}".format(x), f"{x:>3}", format(x), str(x)]
    if k == 4:
        g = Guarded()
        del g.a
        del g.missing
        return [g.log, g.a]
    if k == 5:
        return [(Summed(1) + Summed(2)).v, (5 + Summed(1)).v,
                sum([Summed(1), Summed(2)]).v]
    if k == 6:
        return ["abcd"[Indexed()], [1, 2, 3][Indexed():], list(range(Indexed()))]
    if k == 7:
        o = Old()
        return [list(o), 20 in o, 5 in o, [v for v in o]]
    return [FrozenEq(1) == FrozenEq(2), hash(FrozenEq(1)) == hash(FrozenEq(1)),
            len({FrozenEq(1), FrozenEq(2)})]


# ---- what has no one order is not sorted here

def x_sort_odd(k):
    nan = float("nan")
    if k == 0:
        return sorted([3.0, nan, 1.0, 2.0, nan, 0.5])
    if k == 1:
        return sorted([{1}, {2}, {1, 2}, set(), {3}], reverse=True)
    if k == 2:
        return sorted([(1, nan), (1, 2.0), (0, nan), (1, 1.0)])
    if k == 3:
        xs = [2.0, nan, 1.0]
        xs.sort()
        return xs
    if k == 4:
        return sorted([[nan], [1.0], [0.5]], key=lambda v: (v, 1))
    return sorted(["b", "a", "c"], key=lambda s: {s} if s != "a" else {"a", "b"})


def t_sort_plain(k):
    if k == 0:
        return sorted([3.0, 1, 2.5, -1, True, 0.0, -0.0])
    if k == 1:
        return sorted([(1, "b"), (1, "a"), (0, "z"), (1, "a", 0)], reverse=True)
    if k == 2:
        return [max(1.0, float("nan")) == 1.0, min([2, 1.5, 3]), max([(1, 2), (1, 3)]),
                max("abc", key=lambda c: -ord(c)), min([], default=None)]
    xs = [[2, "b"], [1, "c"], [2, "a"]]
    xs.sort()
    return xs


# ---------------------------------------------------------------- sets across the wire

class NT2(NamedTuple):
    pc: int
    size: int = 0


class I2(int):
    pass


@dataclass(frozen=True)
class FD2:
    x: int
    y: int = 0


def _grown(items, more, drop):
    s = set(items)
    for m in more:
        s.add(m)
    for it in items[::drop]:
        s.discard(it)
    return s


def _wire_sets():
    out = [
        set([(32, None), (40, None)]), set([(48, None), (56, None)]),
        set([("", 16), ("", 56)]), set([NT2(32, 0), NT2(40, 0)]),
        set([I2(0), I2(64), I2(72)]), set([FD2(32), FD2(40)]),
        set([range(7), range(9)]), set(["", 8, 16, 24]), set([b"", 8, 16]),
        set([None, 0, 8, 16, 1 << 40]), frozenset([(1, None), (9, None), (17, None)]),
        frozenset([frozenset([1, 9]), frozenset([17, 25]), 33]),
    ]
    for n in range(2, 40, 3):
        items = [(8 * i * (n % 5 + 1), None) for i in range(n)]
        out.append(_grown(items, [NT2(i, 0) for i in range(0, 8 * n, 24)], 3))
        out.append(_grown([NT2(8 * i, i % 2) for i in range(n)],
                          [(i, None) for i in range(n)], 2))
        out.append(_grown([FD2(8 * i) for i in range(n)], ["", b""], 4))
        out.append(_grown([I2(8 * i) for i in range(n)], [range(i) for i in range(4)], 5))
        out.append(_grown(list(range(0, 64 * n, 64)), [None, "", (0, "")], 2))
    return out


_WIRE_SETS = _wire_sets()


def t_set_in(s):
    return list(s)


def t_set_in_more(s, k):
    t = set(s)
    for i in range(k):
        s.add((8 * i, None))
        s.add(NT2(8 * i, 0))
    for x in list(t)[::2]:
        s.discard(x)
    return list(s), list(t), list(s | t), list(s & t), list(s - t), list(t ^ s)


def x_set_out(s, k):
    for i in range(k):
        s.add((8 * i, None))
    return s


def x_set_out_made(n, drop):
    return _grown([(8 * i, None) for i in range(n)], [NT2(8 * i, 0) for i in range(n)],
                  drop), \
        frozenset(I2(64 * i) for i in range(n)), set(range(0, 8 * n, 8)), \
        {FD2(8 * i) for i in range(n)} | {""}


# ---------------------------------------------------------------- ranges and words

def t_range_slice(a, b, c, lo, hi, st):
    r = range(a, b, c)
    s = r[lo:hi:st]
    t = r[lo:hi]
    return list(s), (s.start, s.stop, s.step), len(s), list(t), (t.start, t.stop,
                                                                 t.step), \
        list(r[:-1]), list(r[1:]), list(r[::-1]), [j for j in r[:-1]]


def x_args_worded(k, v):
    try:
        if k == 0:
            return float(v)
        if k == 1:
            return [1, 2].index(v)
        if k == 2:
            return int(v)
        if k == 3:
            return chr(v)
        return (1, 2).index(v)
    except Exception as e:
        return e.args


def t_chr_kind(v):
    try:
        return chr(v)
    except Exception as e:
        return type(e).__name__
