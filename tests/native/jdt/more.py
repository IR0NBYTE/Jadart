"""What the lifter leans on past the basics: generators, context managers, generator
expressions as values, imports inside functions, attributes set on functions and on
instances from outside, struct and array. `t_*` must come out as in Python; `r_*`
must be given up by the engine."""
from __future__ import annotations

import contextlib
import functools
import struct
from array import array
from collections.abc import Mapping

from . import helper
from . import helper as H

_STATE = "idle"
_LOG = []


def _gen(n):
    for i in range(n):
        if i == 3:
            continue
        yield i * i
    yield -1


def _gen2(xs):
    yield from xs
    yield from _gen(2)


def _noisy(n, log):
    log.append("start")
    for i in range(n):
        log.append(("yield", i))
        yield i
    log.append("end")


def t_gen():
    g = _gen(6)
    first = next(g)
    rest = list(g)
    return [first, rest, list(_gen2("ab")), next(_gen(0)), next(g, "done"), sum(_gen(5)),
            [x for x in _gen(4) if x], tuple(_gen2(())), sorted(_gen(5), reverse=True),
            dict(enumerate(_gen(3))), list(zip(_gen(3), _gen(9))), max(_gen(6))]


def t_gen_lazy():
    log = []
    g = _noisy(3, log)
    log.append("made")
    out = []
    for x in g:
        log.append(("got", x))
        out.append(x)
        if x == 1:
            break
    log.append(next(g, None))
    log.append(next(g, None))
    log.append(next(g, None))
    h = _noisy(2, log)
    next(h)
    h.close()
    log.append(next(h, "closed"))
    return out, log


@contextlib.contextmanager
def _bound(v):
    global _STATE
    old = _STATE
    _STATE = v
    _LOG.append(("in", v))
    try:
        yield old
    finally:
        _STATE = old
        _LOG.append(("out", v))


@contextlib.contextmanager
def _quiet(log):
    try:
        yield
    except KeyError:
        log.append("swallowed")


def _state_now():
    return _STATE


def _first_big(xs):
    for x in xs:
        with _bound(x):
            if x > 2:
                return (x, _state_now())
            if x == 1:
                continue
            if x == 2:
                break
    return ("none", _state_now())


def t_ctx():
    del _LOG[:]
    out = []
    with _bound("a") as was:
        out.append((was, _state_now()))
        with _bound("b"):
            out.append(_state_now())
        out.append(_state_now())
    out.append(_state_now())
    try:
        with _bound("c"):
            out.append(_state_now())
            raise ValueError("x")
    except ValueError as e:
        out.append(("caught", e.args, _state_now()))
    with contextlib.nullcontext():
        out.append("null")
    with contextlib.nullcontext(5) as five:
        out.append(five)

    def pick(flag):
        return _bound("d") if flag else contextlib.nullcontext()

    for flag in (True, False):
        with pick(flag):
            out.append(_state_now())
    out.append(_first_big([0, 1, 5, 7]))
    out.append(_first_big([0, 1, 2, 7]))
    out.append(_first_big([]))
    with _quiet(out):
        out.append("before")
        {}["missing"]
        out.append("not reached")
    try:
        with _quiet(out):
            raise IndexError("through")
    except IndexError as e:
        out.append(e.args)
    with _bound("e"), _bound("f") as was:
        out.append((was, _state_now()))
    return out, list(_LOG), _state_now()


def _total(it):
    t = 0
    for x in it:
        t += x
    return t


def t_genexp():
    xs = [3, 1, 4, 1, 5]
    g = (x * 2 for x in xs if x != 4)
    xs.append(9)                    # seen: the list is read as the generator runs
    a = _total(g)
    b = _total(x for x in xs)
    d = dict.fromkeys(x % 3 for x in xs)
    z = list(zip((x for x in xs), (y * y for y in xs), "abcdefg"))
    m = max((x for x in xs), key=lambda v: -v)
    s = set()
    s.update(x + 1 for x in xs)
    lst = [0]
    lst.extend(len(lst) for _ in range(3))      # each sees the list so far
    j = ",".join(str(x) for x in xs)
    dd = {}
    dd.update((x, x * x) for x in xs)
    fs = frozenset(x for x in xs)
    nested = [list(y + x for y in range(x)) for x in range(4)]
    return [a, b, d, z, m, sorted(s), lst, j, dd, sorted(fs), any(x > 4 for x in xs),
            all(x for x in xs), sum(x for x in xs), min(x for x in xs),
            sorted(x for x in xs), tuple(x for x in xs), nested,
            list(x for x in xs if x > 3), set(x for x in xs) == set(xs)]


def _apply(mod, v):
    return mod.twice(v) + mod.BASE + len(mod.NAMES)


def t_local_import():
    from .helper import twice, BASE
    import struct as st
    from . import helper as hh
    import bisect
    return [twice(4), BASE, st.calcsize("<I"), hh.twice(2), helper.BASE, H.twice(1),
            _apply(helper, 5), _apply(H, 6), bisect.bisect_left([1, 3, 5], 4),
            helper.cmp_imm((7, 8), 7)]


def _make_resolver(table):
    cache = {}

    def of(k):
        got = cache.get(k)
        if got is None:
            got = cache[k] = table.get(k, 0) * 2
        return got

    of.table = table
    of.peek = lambda k: cache.get(k)
    of.count = lambda: len(cache)
    return of


def _logged(f):
    @functools.wraps(f)
    def inner(*a):
        _LOG.append(len(a))
        return f(*a)
    return inner


def _under(f):
    @functools.wraps(f)
    def bound(image, *a, **k):
        with _bound(image):
            return f(image, *a, **k)
    return bound


@_logged
def _add(a, b):
    return a + b


@_under
def _show(image, x, y=2):
    return (image, x, y, _state_now())


_RESOLVE = _make_resolver({"k": 21})


def t_funcattr():
    del _LOG[:]
    of = _make_resolver({"a": 1, "b": 5})
    out = [of("a"), of("b"), of("zz"), of.peek("a"), of.peek("q"), of.count(),
           of.table["b"], getattr(of, "nothing", "dflt"), hasattr(of, "peek")]
    w = _logged(_total)
    out.append(w([1, 2, 3]))
    out.append(_add(2, 3))
    out.append(_show("img", 1))
    out.append(_show("img", 1, y=5))
    out.append(_RESOLVE("k"))
    out.append(_RESOLVE.table)
    out.append(_RESOLVE.count())
    return out, list(_LOG), _state_now()


class Bag:
    def __init__(self, a):
        self.a = a


def t_extra():
    b = Bag(1)
    setattr(b, "late", 5)
    b.other = "x"
    out = [b.a, b.late, b.other, getattr(b, "missing", None), hasattr(b, "late"),
           hasattr(b, "nope")]
    del b.other
    out.append(hasattr(b, "other"))
    b.late += 1
    out.append(b.late)
    return out


class Pair(tuple):
    def __new__(cls, a, b):
        self = tuple.__new__(cls, (a, b))
        self.total = a + b
        self.tag = None
        return self

    def swap(self):
        p = Pair(self[1], self[0])
        p.tag = "swapped"
        return p


def t_tuplesub():
    p = Pair(3, 4)
    q = p.swap()
    return [p[0], p[1], p.total, p.tag, q.tag, q[0], len(q), p == (3, 4), tuple(q),
            isinstance(p, tuple), hash(p) == hash((3, 4)), {p: 1}[(3, 4)], list(p),
            p + (5,), q.total, [a for a in q]]


class Lazy:
    def __init__(self, n):
        self.n = n
        self.calls = 0

    @functools.cached_property
    def squares(self):
        self.calls += 1
        return [i * i for i in range(self.n)]


def t_cached():
    z = Lazy(4)
    a = z.squares
    b = z.squares
    return [a, a is b, z.calls]


class Names(Mapping):
    def __init__(self, d):
        self._d = d

    def __getitem__(self, k):
        return self._d[k]

    def __iter__(self):
        return iter(self._d)

    def __len__(self):
        return len(self._d)


def t_mapping():
    n = Names({"a": 1, "b": 2})
    return [n["a"], n.get("b"), n.get("zz"), n.get("zz", 7), "a" in n, "q" in n, len(n),
            list(n)]


def t_struct():
    data = bytes(range(64))
    word = struct.Struct("<I").unpack_from
    n = 5
    out = [struct.unpack_from("<IIII", data, 4), struct.unpack_from("<q", data, 8)[0],
           struct.unpack("<d", struct.pack("<Q", 0x400921FB54442D18))[0],
           struct.calcsize("<3IH"), word(data, 12)[0], struct.unpack_from(f"<{n}I", data),
           struct.pack("<3I", *[1, 2, 3]), struct.unpack(">Hh", b"\xff\xfe\xff\xfe"),
           struct.pack("<q", -2), struct.unpack_from("<Q", b"\xff" * 8)[0],
           struct.unpack_from("<i", data, 60)[0], struct.pack(">HB3s", 258, 7, b"ab"),
           struct.unpack("<2sx?", b"hi\x00\x01")]
    try:
        struct.unpack_from("<I", data, 62)
    except struct.error:
        out.append("short")
    try:
        word(data, 100)
    except (IndexError, struct.error):
        out.append("short2")
    try:
        struct.pack("<I", -1)
    except struct.error:
        out.append("range")
    return out


def t_array():
    import bisect
    a = array("I")
    for i in range(20):
        a.append(i * 3)
    b = array("Q", [1, 2 ** 63, 5])
    c = array("I", (x for x in range(4)))
    out = [len(a), a[3], a[-1], list(a[2:5]), [x for x in a if x % 2],
           bisect.bisect_left(a, 10), list(b), b[1], list(c), a.tolist()[:3],
           bool(array("I")), bool(a), a.tobytes()[:8]]
    try:
        a.append(-1)
    except OverflowError:
        out.append("range")
    try:
        a[40]
    except IndexError:
        out.append("index")
    return out


def t_zip():
    return [list(zip("abc", [1, 2, 3], (4, 5, 6), range(3))),
            list(zip("abcd", [1, 2, 3], (4, 5), range(9), "xyz"))]


def t_worded():
    out = []
    try:
        [][1]
    except IndexError:
        out.append("index")
    try:
        {}["k"]
    except KeyError as e:
        out.append(e.args)
    try:
        raise ValueError("mine", 3)
    except ValueError as e:
        out.append((str(e), e.args))
    return out


def r_worded():
    try:
        [][1]
    except IndexError as e:
        return str(e)


def r_ctx_refuse():
    with _bound("stuck"):
        try:
            [][1]
        except IndexError as e:
            return str(e)


def t_zz_after_refuse():
    return _STATE


def r_not_had():
    return [1, 2].__sizeof__()


class Rows(list):
    """A class value that an instance may hide with one of its own."""
    end = None
    width = 4

    def __init__(self, *a):
        super().__init__(*a)
        self.at = {}

    def span(self):
        return (self.end, self.width)


def _mark(rows, end):
    rows.end = end
    return rows


def t_own_over_class():
    a, b = Rows([1, 2]), Rows()
    out = [a.end, a.width, a.span(), b.span()]
    _mark(a, 99)
    a.width = 8
    out += [a.end, a.width, a.span(), b.end, b.width, b.span(), Rows.end, Rows.width,
            getattr(a, "end"), getattr(b, "end", "none"), hasattr(a, "end"), list(a)]
    return out


# ------------------------------------------------------------------ the library

import collections
import dataclasses
import itertools
import re


@dataclasses.dataclass
class Rec:
    a: int
    b: str = "x"
    c: list = dataclasses.field(default_factory=list)


@dataclasses.dataclass
class Rec2(Rec):
    d: int = 0
    b: str = "y"


def _islice(it, a):
    if len(a) == 1:
        return itertools.islice(it, a[0])
    if len(a) == 2:
        return itertools.islice(it, a[0], a[1])
    return itertools.islice(it, a[0], a[1], a[2])


def _pull(it, a):
    """What islice hands on, and what it left in the iterator under it."""
    got = list(_islice(it, a))
    return got, list(it)


def t_islice():
    out = []
    for a in [(0,), (1,), (3,), (9,), (None,), (1, 4), (1, None), (0, 0), (2, 2),
              (4, 2), (0, 9, 2), (1, 9, 3), (None, None, None), (None, 5, 2),
              (2, None, 2), (True, 3), (0, 6, True)]:
        out.append(_pull(iter(range(7)), a))
        out.append(list(_islice("abcdefg", a)))
        out.append(list(_islice((x * x for x in range(7)), a)))
    it = iter(range(10))
    sl = itertools.islice(it, 2, 4)
    out += [next(sl), next(it), list(sl), list(it)]
    for bad in [(-1,), (1, -1), (-2, 3), (0, 3, 0), (0, 3, -1), ("a",), (1.0,),
                (0, 2.5), (0, 3, "x"), (None, -1)]:
        try:
            out.append(list(_islice(range(5), bad)))
        except ValueError:
            out.append("ValueError")
    return out


def t_defaultdict():
    d = collections.defaultdict(list)
    d["a"].append(1)
    d["b"]
    d["a"].append(2)
    e = collections.defaultdict(set)
    for k, v in [(1, 2), (1, 3), (2, 2)]:
        e[k].add(v)
    n = collections.defaultdict(int)
    for ch in "hello":
        n[ch] += 1
    z = collections.defaultdict()
    try:
        z[1]
        miss = "none"
    except KeyError as err:
        miss = err.args
    f = collections.defaultdict(lambda: [0])
    f[9][0] += 5
    c = d.copy()
    c["new"].append(7)
    plain = dict(d)
    return [sorted(d.items()), len(d), "zz" in d, d.get("zz"), len(d),
            sorted((k, sorted(v)) for k, v in e.items()), sorted(n.items()), miss,
            f[9], f[8], type(d) is dict, isinstance(d, dict), type(plain) is dict,
            isinstance(d, collections.defaultdict), type(c) is type(d), sorted(c),
            sorted(d), d == {"a": [1, 2], "b": []}, list(d), d.pop("b"), list(d),
            d.setdefault("q", 5), d.default_factory is list, bool(z), len(z)]


def t_counter():
    c = collections.Counter()
    c.update(["x", "y", "x"])
    c["z"] += 3
    d = collections.Counter("mississippi")
    e = collections.Counter({"a": 2, "b": 0})
    e.update({"a": 1, "c": 5})
    del e["nothing"]
    empty = collections.Counter()
    empty.update({"k": "not a count"})
    out = [sorted(c.items()), c["x"], c["nope"], "nope" in c, len(c), list(d),
           d.most_common(), d.most_common(2), d.most_common(1), d.most_common(0),
           d.most_common(-3), d.most_common(99), d.most_common(None),
           sorted(e.items()), list(e), dict(empty), max(d.values()), sum(d.values()),
           not c, not collections.Counter(), isinstance(c, dict), type(c) is dict,
           c == {"x": 2, "y": 1, "z": 3}, list(c.copy()), type(c.copy()) is type(c),
           collections.Counter(x % 3 for x in range(10)).most_common(),
           collections.Counter([3, 1, 3, 2, 1, 3]).most_common(2)]
    votes = collections.Counter(itertools.filterfalse({1, 2}.__contains__,
                                                      [1, 5, 2, 5, 7, 9, 7]))
    most = max(votes.values())
    out.append(min(itertools.compress(votes, map(most.__eq__, votes.values()))))
    return out


def r_counter_repr():
    return repr(collections.Counter("ab"))


def r_counter_eq():
    return collections.Counter("ab") == collections.Counter("ba")


def r_defaultdict_repr():
    return str(collections.defaultdict(list))


def r_defaultdict_or():
    return collections.defaultdict(list) | {1: 2}


def t_dataclass_fields():
    r, s = Rec(1), Rec2(2, d=4)
    again = Rec(**{f: getattr(r, f) for f in r.__dataclass_fields__})
    return [list(r.__dataclass_fields__), list(s.__dataclass_fields__),
            list(Rec2.__dataclass_fields__), again == r, again is r, again.c is r.c,
            len(Rec.__dataclass_fields__), "b" in r.__dataclass_fields__,
            Rec.__dataclass_fields__ is r.__dataclass_fields__,
            Rec.__dataclass_fields__ is Rec2.__dataclass_fields__,
            [f.name for f in dataclasses.fields(s)],
            [f.name for f in dataclasses.fields(Rec)], s.b, s.d]


def r_field_type():
    return Rec.__dataclass_fields__["a"].type


def r_field_is():
    return Rec.__dataclass_fields__["a"] is Rec2.__dataclass_fields__["a"]


def t_unicode_errors():
    out = []
    for raw in [b"\xff", b"ok", b"\xc3\x28", b"\xe2\x82"]:
        try:
            out.append(raw.decode())
        except UnicodeDecodeError as e:
            out.append(type(e).__name__)
        try:
            out.append(raw.decode("ascii"))
        except UnicodeError as e:
            out.append([type(e).__name__, isinstance(e, ValueError),
                        isinstance(e, UnicodeDecodeError),
                        isinstance(e, UnicodeEncodeError)])
    for text in ["\xe9", "ok", "\u20ac", "\udc80"]:
        try:
            out.append(text.encode("ascii"))
        except UnicodeEncodeError as e:
            out.append(type(e).__name__)
        try:
            out.append(text.encode())
        except ValueError as e:
            out.append(type(e).__name__)
    return out


def t_type_names():
    p = re.compile("a")
    return [type(p).__name__, type(p.match("a")).__name__, type(p).__module__,
            type(collections.deque()).__name__, type(collections.deque()).__module__,
            type(collections.Counter()).__name__, type(collections.Counter()).__module__,
            type(collections.defaultdict()).__name__, type(1).__name__,
            type(None).__name__, type(t_type_names).__name__, type(Rec).__name__,
            Rec.__name__, type(Rec(1)).__name__, type([]).__module__]


def t_isprintable():
    out = [chr(c).isprintable() for c in range(256)]
    out += ["".isprintable(), "abc def".isprintable(), "abc\tdef".isprintable(),
            "caf\xe9".isprintable(), "a\xa0b".isprintable(), "x\x7f".isprintable()]
    return out


def t_set_many():
    a, b, c = {1, 2}, [2, 3, 40], (5, 1)
    s = {7}
    s.update(a, b, c)
    return [sorted(frozenset().union(a, b, c)), sorted(a.union(b, c, a, [9])),
            type(frozenset().union(a, b, c)) is frozenset, sorted(a.union(*[b, c, b])),
            sorted(frozenset().union(*[])), sorted(frozenset([4]).union(*[a])),
            sorted(s), a.keys if False else {1: 2}.keys().isdisjoint([3, 4]),
            {1: 2}.keys().isdisjoint([3, 1]), {1: 2}.items().isdisjoint([(1, 2)]),
            {1: 2}.items().isdisjoint([(1, 3)]), {}.keys().isdisjoint([])]


class Hider:
    def __init__(self, n):
        self.n = n

    def step(self):
        return self.n + 1

    def twice(self):
        return self.n * 2

    def plain(self):
        # An attribute of the instance that hides the method of its class.
        self.step = self.twice
        return self


def t_hidden_method():
    a, b = Hider(5), Hider(5).plain()
    out = [a.step(), b.step(), a.twice(), b.twice()]
    f = b.step
    out.append(f())
    out.append([h.step() for h in (a, b, Hider(3).plain(), Hider(4))])
    del b.step
    out.append(b.step())
    return out


def _wide_samples():
    out = []
    for cp in list(range(0x100, 0x600)) + list(range(0x1e00, 0x2200)) + \
            list(range(0x2c00, 0x2e00)) + list(range(0xa640, 0xa7ff)) + \
            list(range(0xff00, 0xff60)) + list(range(0x10400, 0x10450)) + \
            list(range(0x1d400, 0x1d420)) + list(range(0x1f600, 0x1f610)) + \
            [0x3042, 0x4e2d, 0xac00, 0xe000, 0xd800, 0x16e40, 0x1e900, 0x1e922,
             0x20000, 0x30000, 0xe0041, 0xe0100]:
        out.append(chr(cp))
    return out


_WIDE = _wide_samples()
_W = re.compile(r"\w+")
_D = re.compile(r"\d")
_SP = re.compile(r"\s")
_B = re.compile(r"\b\w")


def x_wide_case(k):
    # One character at a time, and in a text; where a character becomes several, or
    # is the capital sigma, the engine gives the call up.
    c = _WIDE[k]
    return [c.lower(), c.upper(), ("a" + c + "B").lower(), ("a" + c + "B").upper(),
            len(c.lower()), (c + c).lower() == c.lower() * 2]


def t_wide_class(k):
    out = []
    for c in _WIDE[k::41]:
        out.append((c.isalnum(), c.isdecimal(), c.isspace(), ("a" + c).isalnum(),
                    bool(_W.fullmatch(c)), bool(_D.match(c)), bool(_SP.match(c)),
                    len(_W.findall("ab" + c + " " + c + "9")), bool(_B.search(c)),
                    (c + " x").split(), (" " + c + " ").strip() == c))
    return out


def r_wide_private_plane(k):
    return chr(0xf0000 + k).isalnum()


def r_wide_unassigned_plane(k):
    return chr(0x50000 + k).lower()


def t_bytes_classes(k):
    out = []
    for i in range(k, 256, 7):
        b = bytes([i])
        out.append((b.isalpha(), b.isdigit(), b.isalnum(), b.isspace(), b.isupper(),
                    b.islower(), (b + b"a").islower(), (b + b"A").isupper(),
                    (b"a" + b).isalnum(), b.lower(), b.upper()))
    return out


def _view_dict(r, n, kind):
    d = {}
    for _ in range(n):
        if kind == 0:
            k = r.randrange(48)
        elif kind == 1:
            k = 8 * r.randrange(40) + r.randrange(2)
        elif kind == 2:
            k = (r.randrange(5), r.randrange(5))
        else:
            k = r.choice([r.randrange(30), -r.randrange(30), 1 << (3 + r.randrange(9))])
        d[k] = r.randrange(3)
    for k in list(d):
        if r.random() < 0.25:
            del d[k]
    return d


def view_case(seed, n):
    """Two dicts and a set with histories, for t_views (made by the runner)."""
    import random
    r = random.Random(seed)
    kind = seed % 4
    a, b = _view_dict(r, n, kind), _view_dict(r, r.randrange(1, 2 * n), kind)
    s = set(b)
    for k in list(s):
        if r.random() < 0.3:
            s.discard(k)
    for k in list(a)[:r.randrange(4)]:
        s.add(k)
    return a, b, s


def t_views(a, b, s):
    fs = frozenset(s)
    lst = list(b)
    ak, bk, ai, bi = a.keys(), b.keys(), a.items(), b.items()
    out = [list(ak - bk), list(ak | bk), list(ak & bk), list(ak ^ bk),
           list(bk - ak), list(bk & ak), list(ak - s), list(ak | s), list(ak & s),
           list(ak ^ s), list(s - ak), list(s | ak), list(s & ak), list(s ^ ak),
           list(fs - ak), list(fs & ak), list(ak & fs), list(ak - lst), list(ak | lst),
           list(ak & lst), list(ak ^ lst), list(ak | b), list(ak - b), list(ak & b),
           list(ak ^ b), list(ai - bi), list(ai | bi), list(ai & bi), list(bi & ai),
           list(lst - ak), list(a.values() | bk), list(ak - a.values()),
           list(ak - ak), list(ak & ak), list(ak | ak), list(ak ^ ak), list({*a, *s}),
           list({*a}), list({*s, 5}), list({7, *lst, *b}), list({*ak, *fs})]
    return out


class HashAs:
    def __init__(self, h):
        self.h = h

    def __hash__(self):
        return self.h

    def __eq__(self, other):
        return self is other


def t_hash_values(k):
    # hash() uses 64 bits; what __hash__ answers is the hash itself where it fits.
    vals = [frozenset(range(k, k + 3)), frozenset([-1 - k]), frozenset(), (k, k + 1),
            (k, (k, 2.5)), frozenset([(k, 1), (2, k)]), 2 ** 61 + k, -(2 ** 62) - k,
            2 ** 64 + k, 1.5 * k, float("inf"), k == 1, 2 ** 200 + k]
    big = [HashAs(2 ** 62 + k), HashAs(-(2 ** 63)), HashAs(2 ** 63 - 1 - k),
           HashAs(2 ** 64 + k), HashAs(-1), HashAs(-(2 ** 70) - k), HashAs(k == 0)]
    return [hash(v) for v in vals] + [hash(b) for b in big] + \
        [len({b: 1 for b in big}), hash(hash(vals[0])) == hash(vals[0])]


def t_none_in_sets(k):
    s = {None, k, k + 8, k + 16, 3}
    s.discard(k + 8)
    d = {None: 1, k: 2}
    return [list(s), list({None, 1} | {2, k}), hash(None) == hash(None), list(d),
            list(frozenset([None, k, 17, 33])), list({(None, k), (k, None), None})]


def r_set_display_consts(n):
    # Python keeps this display as a constant whose table differs with the version.
    return list({35, 3, 20})


def t_set_display_member(n):
    return [n in {35, 3, 20}, n not in {1, 2, 3, None},
            list({"b", "a", "c"} - {"a", "b"})]


_INT_TEXT = ["\x1c1", "1\x1f", "\x851", "1\xa0", " 12 ", "\t-7\n", "\x0b3\x0c", "1 2", "",
             " ", "+", "-", "1_0", "_1", "1_", "1__0", "0x1f", "0b11", "0o17", "00",
             "007",
             "1\xe9", "\xb2", "\xa0\x85 5\x85", "5\x1c", "\x7f1", "1\x7f", "12abc",
             "9" * 30, "-" + "9" * 40, "  +0  ", "0_0", "1e3", "1.0", "\x00", "1\x00",
             "a" * 250, "'\"" + "b" * 250, "\\" * 120]
_INT_WIDE = [" 1\u2003", "\u20031", "\u3000-5\u3000", "1_0\u2002", "\u2003", "1\u20ac",
             "1 2\u2003", "\x1d\u2003 7", "7\u2003\x1d", "\u2003\x1d7", "\u0100",
             "\u2028 8 \u2029", "8\u200b", "\ufeff8", "1\ud800", "\U0001f600"]
_INT_DIGIT = ["\u0661\u0662", "1\u0663", "\uff11\uff12", "12\U0001d7d8", "\u0661_\u0662"]


def t_int_text(i, base):
    s = _INT_TEXT[i]
    try:
        return int(s, base) if base >= 0 else int(s)
    except ValueError as e:
        return "no: " + str(e)


def t_int_wide(i, base):
    s = _INT_WIDE[i]
    try:
        return int(s, base) if base >= 0 else int(s)
    except ValueError:
        return "no"


def x_int_digit(i):
    # The value of a digit of another script: the engine gives these up.
    return int(_INT_DIGIT[i])


def r_int_long(n):
    return len(str(int("7" * 700) + n))


def r_int_long_text(n):
    return str(10 ** 700 + n)


def t_int_long_ok(n):
    return [str(int("7" * 630) + n), int("f" * 900, 16) == 16 ** 900 - 1,
            len(bin(1 << 5000)), len(hex(1 << 5000)), len("%x" % (1 << 5000))]


def r_views_items_xor(n):
    a, b = {1: n, 2: n}, {2: n, 3: n}
    return list(a.items() ^ b.items())


class Bare:
    __slots__ = ("text", "prec")


_PUT = object.__setattr__


def t_renamed_new(n):
    # Names for object.__new__ and a global function, given at once.
    new, put = object.__new__, _PUT
    out = []
    for i in range(n % 5 + 1):
        v = new(Bare)
        put(v, "text", "r%d" % i)
        put(v, "prec", i)
        out.append((v.text, v.prec, type(v) is Bare))
    return out


def x_renamed_half(n):
    # One of the two is no name for a function: the statement stays what it is, and
    # object.__new__ as a value is not the engine's.
    new, k = object.__new__, n
    v = new(Bare)
    v.text = k
    return [v.text, k + 1]


def t_zip_many():
    rows = [(1, "a", None), (2, "b", True), (3, "c", False)]
    names, kinds, bits = (set(col) for col in zip(*rows))
    it = iter(range(10))
    z = zip(it, [1])
    first = list(z)
    again = list(z)
    out = [sorted(names), sorted(kinds), len(bits), first, again, next(it),
           list(zip()), list(zip(*[])), list(zip(*[[1, 2]])),
           list(zip(*[[1, 2], "ab", (5, 6), [7, 8, 9], range(4)]))]
    return out


def _nanish(x):
    return ["nan", struct.pack("<d", x)[7] >> 7] if x != x else x


def t_float_words():
    out = []
    for s in ("inf", "-inf", "+inf", "Infinity", "-INFINITY", " iNf\n", "nan", "-nan",
              "+NaN", " 1.5 ", "1e5", "-.5", "+5.", "1e", "e5", "", " ", "in", "infinit",
              "nan1", "1.5\x00", "1 2", "\t-1.25e-3\r\n", "--1", "1e+400", "-1e-400",
              "0.1", "123456789012345678901234567890"):
        try:
            out.append(_nanish(float(s)))
        except ValueError:
            out.append("ValueError")
    return out


def r_float_underscore():
    return float("1_000.5")


def r_float_latin():
    return float("\xa01.5")
