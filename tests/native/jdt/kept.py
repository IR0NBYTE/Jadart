"""What the engine keeps: tables handed over once and named by number afterwards.
`make()` builds them in Python; every `k_*` takes them first, and must come out as
in Python; `r_*` must be given up."""
from __future__ import annotations

import bisect
import collections
import copy
import re
import struct
from array import array


class Box:
    def __init__(self, v):
        self.v = v
        self.cache = {}

    def get(self):
        return self.v


class Slotted:
    __slots__ = ("a", "b")

    def __init__(self, a, b):
        self.a = a
        self.b = b


def _make_counter(start):
    n = [start]

    def bump(by=1, *, twice=False):
        n[0] += by * (2 if twice else 1)
        return n[0]

    def peek():
        return n[0]
    bump.label = "bump"
    return bump, peek


def _adder(k):
    return lambda x: x + k


def _fact():
    def f(n):
        return 1 if n < 2 else n * f(n - 1)
    return f


class Pair(tuple):
    """A tuple with attributes worked out from its items."""

    def __new__(cls, pair):
        self = tuple.__new__(cls, pair)
        self.total = pair[0] + pair[1]
        self.names = ("a", "b")
        return self


_PAIRS = {1: Pair((1, 2)), 2: Pair((30, 40))}
_PICK = {"n": (lambda: _ONE, lambda: _TWO, 5), "s": (lambda x: x, lambda y: y, 6)}
_ONE, _TWO = 1, 2


def _pick(which, a=lambda v: None, b=lambda v: False,
          c=lambda v, w=3: (v, w)):
    return [a(which), b(which), c(which)]


class Lazy:
    """What a class works out and keys by id() is no part of a copy of it."""

    def __init__(self, rows):
        self.rows = rows
        self._memo = {}

    def __getstate__(self):
        return {**vars(self), "_memo": {}}

    def total(self):
        got = self._memo.get(id(self.rows))
        if got is None:
            got = self._memo[id(self.rows)] = sum(self.rows)
        return got


_RX_ALL = re.compile(r"(?s).*")
_RX_NONE = re.compile(r"\d{9}")
#: What may hand back the very str it was given. One to a line: a function is known
#: by its line.
_SAME = [
    lambda s: s.strip(),
    lambda s: s.lstrip(),
    lambda s: s.rstrip("#"),
    lambda s: s.replace("#", "!"),
    lambda s: s.replace("", ""),
    lambda s: s.replace("a", "a"),
    lambda s: s.lower(),
    lambda s: s.upper(),
    lambda s: s[:],
    lambda s: s[0:],
    lambda s: s[0:len(s)],
    lambda s: s[::1],
    lambda s: str(s),
    lambda s: s + "",
    lambda s: "" + s,
    lambda s: s * 1,
    lambda s: 1 * s,
    lambda s: "".join([s]),
    lambda s: "-".join((s,)),
    lambda s: "".join(iter([s])),
    lambda s: s.ljust(1),
    lambda s: s.rjust(0),
    lambda s: s.zfill(1),
    lambda s: s.removeprefix("#"),
    lambda s: s.removesuffix("#"),
    lambda s: s.partition("#")[0],
    lambda s: s.rpartition("#")[2],
    lambda s: s.split("#")[0],
    lambda s: s.rsplit("#")[0],
    lambda s: s.split("#", 1)[0],
    lambda s: (s.splitlines() or [""])[0],
    lambda s: s.title(),
    lambda s: s.capitalize(),
    lambda s: s.translate({}),
    lambda s: s.format(),
    lambda s: "%s" % s,
    lambda s: "%s" % (s,),
    lambda s: f"{s}",
    lambda s: f"{s!s}",
    lambda s: f"{s:}",
    lambda s: f"{s}{''}",
    lambda s: format(s),
    lambda s: format(s, ""),
    lambda s: "{}".format(s),
    lambda s: "{0}".format(s),
    lambda s: s.encode().decode(),
    lambda s: _RX_ALL.match(s).group(),
    lambda s: _RX_ALL.match(s).group(0),
    lambda s: _RX_ALL.match(s)[0],
    lambda s: _RX_ALL.fullmatch(s).group(),
    lambda s: _RX_NONE.sub("!", s),
    lambda s: _RX_NONE.split(s)[0],
    lambda s: (_RX_ALL.findall(s) or [""])[0],
    lambda s: max(s, ""),
    lambda s: min([s]),
    lambda s: s or "x",
    lambda s: s and s,
    lambda s: copy.copy(s),
    lambda s: (s,)[0],
    lambda s: [s][0],
    lambda s: {1: s}[1],
    lambda s: {1: s}.get(1),
    lambda s: Box(s).v,
    lambda s: getattr(Box(s), "v"),
    lambda s: next(iter([s])),
    lambda s: list(map(str, [s]))[0],
    lambda s: sorted([s])[0],
    lambda s: list({s: 1})[0],
    lambda s: list({s})[0],
    lambda s: s if s else s,
    lambda s: (lambda x: x)(s),
    lambda s: "".join(s),
    lambda s: s.center(1),
    lambda s: s.expandtabs(),
    lambda s: s.swapcase().swapcase(),
    lambda s: s.casefold(),
]


_SAME_T = [
    lambda t: tuple(t),
    lambda t: t[:],
    lambda t: t[0:],
    lambda t: t[0:len(t)],
    lambda t: t[::1],
    lambda t: t + (),
    lambda t: () + t,
    lambda t: t * 1,
    lambda t: 1 * t,
    lambda t: copy.copy(t),
    lambda t: tuple(list(t)),
    lambda t: tuple(x for x in t),
    lambda t: (*t,),
    lambda t: t or (1,),
    lambda t: [t][0],
    lambda t: {1: t}[1],
    lambda t: max([t]),
    lambda t: sorted([t])[0],
    lambda t: list({t: 1})[0],
    lambda t: next(iter({t})),
    lambda t: tuple(reversed(tuple(reversed(t)))),
    lambda t: tuple(sorted(t)),
    lambda t: (lambda *a: a)(*t),
    lambda t: tuple(map(lambda x: x, t)),
    lambda t: copy.deepcopy(t),
    lambda t: t[0:99],
    lambda t: t[-99:],
    lambda t: (lambda *a: a)(*t)[:],
    lambda t: (lambda a: a)(t),
    lambda t: (lambda *a: a[0])(t),
    lambda t: (lambda **k: k["a"])(a=t),
    lambda t: [x for x in [t]][0],
    lambda t: dict([(1, t)])[1],
    lambda t: list(zip([t], [1]))[0][0],
    lambda t: next(iter([t])),
    lambda t: [t, t][1],
]


def x_same_t(t, i, j):
    s = t.tups[j]
    r = _SAME_T[i](s)
    return [r is s, id(r) == id(s), r == s]


_SAME_F = [
    lambda f: frozenset(f),
    lambda f: f.copy(),
    lambda f: copy.copy(f),
    lambda f: f | f,
    lambda f: f | frozenset(),
    lambda f: f | set(),
    lambda f: f & f,
    lambda f: f - frozenset(),
    lambda f: f - set(),
    lambda f: f ^ frozenset(),
    lambda f: f.union(),
    lambda f: f.union(f),
    lambda f: f.union(f, f),
    lambda f: f.union(f, f, f),
    lambda f: f.intersection(f),
    lambda f: f.difference(()),
    lambda f: f.difference((), ()),
    lambda f: f.symmetric_difference(()),
    lambda f: frozenset(list(f)),
    lambda f: frozenset(x for x in f),
    lambda f: frozenset(set(f)),
    lambda f: frozenset([x for x in f]),
    lambda f: f or frozenset([1]),
    lambda f: [f][0],
    lambda f: {1: f}[1],
    lambda f: {1: f}.setdefault(1, frozenset()),
    lambda f: {}.setdefault(1, f),
    lambda f: {}.get(1, f),
    lambda f: next(iter({f})),
    lambda f: list({f: 1})[0],
    lambda f: (lambda a: a)(f),
    lambda f: frozenset().union(f),
    lambda f: frozenset() | f,
    lambda f: frozenset(f) | f,
    lambda f: frozenset(frozenset(f)),
    lambda f: frozenset(f).copy(),
    lambda f: f - f,
    lambda f: f & frozenset(),
    lambda f: frozenset(),
    lambda f: frozenset(()),
    lambda f: frozenset(f - f),
    lambda f: (f - f).copy(),
]


def x_same_f(t, i, j):
    # Three frozensets that came with the tables, three made here.
    n = len(t.tups)
    s = (t.frozen + [frozenset([n, j]), frozenset(t.tups[:1]) - frozenset(),
                     frozenset(())])[j]
    r = _SAME_F[i](s)
    e = t.frozen[2]
    return [r is s, id(r) == id(s), r == s, r is e, r is frozenset(), r is (s - s),
            type(r) is frozenset]


def k_frozen(t):
    a, b, c = t.frozen
    d = t.frozen_again
    return [a is d[0], a is d[1], a == d[1], id(a) == id(d[0]), id(a) == id(d[1]),
            b is a, c is d[2], id(c) == id(d[2]),
            {id(x): i for i, x in enumerate(t.frozen + d)}[id(d[1])]]


_SENT = "sentinel"
_PAIR = ("p", 1)
_FROZ = frozenset(["z"])
_ONE = "q"


def _is(a, b):
    return a is b


def k_state_ident(t):
    # What the program's state holds and a table holds too is one object.
    d = {1: _SENT}
    return [t.sent[0] is _SENT, d[1] is _SENT, d.get(2, 0) is _SENT, t.sent[1] is _PAIR,
            t.sent[2] is _FROZ, t.sent[3] is _ONE, t.sent[4] is _SENT,
            t.sent[4] == _SENT, id(t.sent[0]) == id(_SENT), _is(_PAIR, _PAIR),
            _is(t.sent[4], t.sent[0]), _is(_SENT, _SENT), _is(_FROZ, t.sent[2])]


def r_state_literal(t):
    # One constant for Python; the engine cannot know that.
    return _is("sentinel", _SENT)


def k_many_args(t):
    rows = [[i, i + 1] for i in range(100)]
    return [sorted(frozenset().union(*rows)) == list(range(101)), len(list(zip(*rows))),
            max(*[r[0] for r in rows]), (lambda *a: len(a))(*range(70))]


def x_same_d(t, i, j):
    # A tuple a display makes here, where the one above came with the tables.
    n = len(t.tups)
    s = [(n, [j]), (t,), (j, "a", None, n, n)][j]
    r = _SAME_T[i](s)
    return [r is s, id(r) == id(s), r == s]


def k_made(t):
    a = (len(t.tups), [1])
    b = (len(t.tups), [1])
    frames = [a, b]
    inner = frames[-1]
    out = [f is inner for f in frames]
    out += [a is b, a is a, [x is y for x in frames for y in (a, b)], id(a) == id(b),
            id(a) == id(frames[0]), {id(x): i for i, x in enumerate(frames)}[id(b)],
            a is t.tups[0], t.tups[0] is t.tups_again[0]]
    return out


def x_same(t, i, j):
    """Whether an operation handed back the str it was given: as in Python, or the
    engine gives the question up."""
    s = t.ident[j]
    r = _SAME[i](s)
    return [r is s, id(r) == id(s), r == s]


def k_ident(t):
    a, b = t.ident, t.ident_again
    seen = {}
    for s in a + b:
        seen.setdefault(id(s), []).append(s)
    p, q = t.tups, t.tups_again
    return [a[0] is b[0], a[0] is b[1], a[0] == b[1], id(a[0]) == id(b[0]),
            id(a[0]) == id(b[1]), a[2] is b[2], a[3] is b[3], a[0] is a[1],
            sorted(len(v) for v in seen.values()), len(seen),
            p[0] is q[0], p[0] is q[1], p[0] == q[1], id(p[0]) == id(q[0]),
            id(p[0]) == id(q[1]), p[1] is q[2], id(p[1]) == id(q[2]), p[0] is p[2],
            p[0] is a[0], {(id(x), i): i for i, x in enumerate(p + q)}[(id(q[0]), 3)]]


def r_ident_literal(t):
    return t.ident[0] is "abc def"


def r_ident_made(t):
    return id(t.ident[0][:3] + t.ident[0][3:]) == id(t.ident[0])


def k_lazy(t):
    return [t.seen.total(), t.seen.total(), len(t.seen._memo)]


def k_colls(t):
    w, c = t.ways, t.count
    out = [w[3], len(w), 5 in w, w.get(5), len(w), w[5], len(w), sorted(w),
           type(w) is dict, isinstance(w, dict), isinstance(w, collections.defaultdict),
           c["a"], c["zz"], len(c), "zz" in c, sorted(c.items()), c.most_common(1),
           c.most_common(), isinstance(c, dict), type(c) is collections.Counter]
    w[5].append(1)
    c["b"] += 2
    c.update("bz")
    c.update({"q": 4})
    del c["nope"]
    return out + [w[5], sorted(c.items()), c.most_common(2)]


def k_colls_back(t):
    return [t.ways, t.count]


class Tables:
    def __init__(self):
        self.box = Box(7)
        self.same = self.box
        self.items = [self.box, Slotted(1, "x"), (1, 2.5, "s", b"b", None, True)]
        self.bump, self.peek = _make_counter(10)
        self.add3 = _adder(3)
        self.fact = _fact()
        self.words = array("I", [1, 2, 3, 70000])
        self.longs = array("Q", [1 << 63, 5])
        self.view = memoryview(b"\x01\x00\x00\x00\x02\x00\x00\x00").cast("I")
        self.fmt = struct.Struct("<HI")
        self.unpack = struct.Struct("<I").unpack_from
        self.pat = re.compile(r"(\d+)-(\d+)")
        self.method = self.box.get
        self.mod = bisect
        self.big = 1 << 80
        self.loop = [1]
        self.loop.append(self.loop)
        self.fz = frozenset({3, 1, 2})
        self.names = {"a": Slotted(2, None), "b": None}
        self.box.late = "set from outside"
        self.pair = Pair((5, 6))
        self.empty = Pair(((), ()))
        # Strs made as a table's are: each an object of its own, but for the two
        # CPython keeps one of (the empty one, a single character).
        self.ident = [b"abc def".decode(), b"Abc\tDef".decode(), b"a".decode(),
                      b"".decode()]
        self.ident_again = [self.ident[0], b"abc def".decode(), b"a".decode(),
                            b"".decode()]
        self.tups = [tuple([1, 2, 3]), tuple([]), tuple(["a"])]
        self.tups_again = [self.tups[0], tuple([1, 2, 3]), tuple([])]
        self.frozen = [frozenset([1, 2]), frozenset(["a"]), frozenset()]
        self.frozen_again = [self.frozen[0], frozenset([1, 2]), frozenset([])]
        self.sent = [_SENT, _PAIR, _FROZ, _ONE, "".join(["senti", "nel"])]
        self.ways = collections.defaultdict(list)
        self.ways[3].append("x")
        self.count = collections.Counter("abca")
        self.seen = Lazy([4, 5])
        self.seen.total()


def make():
    return Tables()


def k_same(t):
    return [t.box is t.same, t.items[0] is t.box, t.loop[1] is t.loop, t.box.v,
            t.items[1].a, t.items[1].b, t.items[2], t.big, sorted(t.fz), t.box.late,
            t.names["a"].a, t.names["b"]]


def k_closure(t):
    a = t.bump()
    b = t.bump(5)
    c = t.bump(1, twice=True)
    return [a, b, c, t.peek(), t.bump.label, t.add3(4), t.fact(10)]


def k_closure_again(t):
    # What the last call left in the cell is still there.
    return [t.peek(), t.bump(by=100)]


def k_arrays(t):
    return [len(t.words), t.words[3], list(t.words), t.longs[0], t.view[1], len(t.view),
            t.fmt.unpack(b"\x01\x00\x02\x00\x00\x00"), t.unpack(b"\x05\x00\x00\x00", 0),
            t.pat.match("12-34").groups(), t.method(),
            bisect.bisect_left(t.words, 3)]


def k_tuple_attrs(t):
    made = Pair((7, 8))
    return [t.pair.total, t.pair.names, t.pair[0], len(t.pair), t.empty.total,
            _PAIRS[1].total, _PAIRS[2].total, _PAIRS[2][1], made.total, made.names,
            made == (7, 8), isinstance(t.pair, tuple), type(t.pair) is Pair]


def k_tuple_back(t):
    return Pair((t.pair.total, 1))


def k_twins(t):
    a, b, n = _PICK["n"]
    return [a(), b(), n, _pick(4), _pick(5, b=lambda v: v + 1)]


def k_arg(t, box, pair):
    # An argument that is one of the kept objects is that object, also inside another.
    return [box is t.box, box.v, pair[0] is t.box, pair[1] is t.loop, len(pair)]


def k_back(t):
    return t.box


def k_back_in(t):
    return [t.box, t.loop, (t.same, 3)]


def k_write(t):
    t.box.cache[len(t.box.cache)] = [len(t.box.cache)]
    return sorted(t.box.cache.items())


def k_carried(t):
    m = t.mod
    return [m is t.mod, m is None, [m][0] is t.mod, isinstance(m, Box)]


def r_carried_attr(t):
    return t.mod.bisect_left([1, 2], 2)


def r_carried_truth(t):
    return bool(t.mod)


def r_carried_eq(t):
    return t.mod == 3


def r_carried_in(t):
    return t.mod in [1, 2]


def r_carried_type(t):
    return isinstance(t.mod, str)


def r_carried_hash(t):
    return {t.mod: 1}


def r_carried_str(t):
    return "%s" % (t.mod,)
