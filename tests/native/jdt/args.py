"""Calls that name their arguments, leave some out, or go through a builtin class:
bound as Python binds them, or given up. Each form that the engine gives up where it
is translated stands in a function of its own, so the others are still asked."""
import bisect
import copy
import functools
import heapq
import itertools
import re
from collections import Counter, defaultdict, deque

_B = b"\x01\x02\x83"
_XS = [1, 3, 3, 5, 8, 13]


def t_from_bytes(k):
    b = _B
    if k == 0:
        return int.from_bytes(b, "little")
    if k == 1:
        return int.from_bytes(b, byteorder="big")
    if k == 2:
        return int.from_bytes(bytes=b, byteorder="little")
    if k == 3:
        return int.from_bytes(b, "big", signed=True)
    return int.from_bytes(b, signed=True, byteorder="little")


def x_fb_default(b):
    return int.from_bytes(b)


def x_fb_signed_only(b):
    return int.from_bytes(b, signed=True)


def x_fb_pos_signed(b):
    return int.from_bytes(b, "little", True)


def x_fb_value(k, b):
    f = int.from_bytes
    if k == 0:
        return f(b)
    if k == 1:
        return f(b, "little", True)
    if k == 2:
        return f(b, signed=True)
    if k == 3:
        return f(b, "little", order="big")
    if k == 4:
        return f(b, "little")
    if k == 5:
        return f(b, signed=True, byteorder="little")
    return f(bytes=b, byteorder="big", signed=False)


def t_tb_forms(k, n):
    if k == 0:
        return n.to_bytes(2, "little")
    if k == 1:
        return n.to_bytes(length=2, byteorder="big")
    if k == 2:
        return n.to_bytes(2, "little", signed=True)
    if k == 3:
        return n.to_bytes(2, byteorder="big", signed=False)
    if k == 4:
        return int.to_bytes(n, 2, "little")
    if k == 5:
        return int.bit_length(n)
    return int.to_bytes(n, 4, "big")


def x_tb_pos_signed(n):
    return n.to_bytes(2, "little", True)


def x_tb_class_short(n):
    return int.to_bytes(n)


def x_tb_value(k, n):
    f = n.to_bytes
    if k == 0:
        return f(2, "little", True)
    if k == 1:
        return f(2)
    return f()


def x_int_add(n):
    return int.__add__(n, 1)


def x_int_eq(n):
    return int.__eq__(n, "a")


def x_int_hash(n):
    return int.__hash__(n)


def x_object_repr(n):
    return object.__repr__(n)[:8]


def x_object_eq(n):
    return object.__eq__(n, n)


def x_str_eq(k):
    return str.__eq__("a", "a" if k else 1)


def t_class_plain(k):
    s, xs, d, t = "abc", [3, 1, 2], {1: "one"}, (1, 2, 1)
    if k == 0:
        return str.upper(s)
    if k == 1:
        return str.join(",", ["a", "b"])
    if k == 2:
        return dict.get(d, 1), dict.get(d, 2, "no")
    if k == 3:
        list.append(xs, 9)
        return xs
    if k == 4:
        return tuple.index(t, 2), tuple.count(t, 1)
    if k == 5:
        return list.__len__(xs), dict.__getitem__(d, 1), str.__contains__(s, "b")
    if k == 6:
        dict.__setitem__(d, 5, "five")
        return d
    return str.isprintable(s)


def x_class_wrong(k):
    if k == 0:
        return str.upper(5)
    if k == 1:
        return list.append((1, 2), 3)
    if k == 2:
        return dict.get([1], 0)
    if k == 3:
        return set.add(frozenset((1,)), 2)
    if k == 4:
        return int.bit_length("a")
    return str.join(1, ["a"])


def x_class_value(k):
    t = (int, str, list)[k % 3]
    if k == 0:
        return t.bit_length(5)
    if k == 1:
        return t.upper("ab")
    if k == 2:
        return t.__len__([1, 2])
    if k == 3:
        return t.__add__(1, 2)
    if k == 4:
        return t.upper(5)
    if k == 5:
        return t.index((1, 2), 2)
    return t.__eq__(1, 1)


def t_eq_named(k):
    n = 258
    if k == 0:
        return n.__eq__(258), n.__eq__(7), (2 ** 70).__eq__(2 ** 70)
    if k == 1:
        return "a".__eq__("a"), "a".__eq__("b")
    if k == 2:
        return (1, 2).__eq__((1, 2)), [1].__eq__([2]), {1: 2}.__eq__({1: 2})
    return n.__eq__(True), b"a".__eq__(b"a"), {1}.__eq__(frozenset((1,)))


def x_eq_kinds(k):
    n = 258
    if k == 0:
        return n.__eq__("a")
    if k == 1:
        return "a".__eq__(1)
    if k == 2:
        return n.__eq__(258.0)
    if k == 3:
        return (1.0).__eq__(1)
    if k == 4:
        return (1, 2).__eq__([1, 2])
    return [1].__eq__(None)


def t_bisect(k, x):
    xs = _XS
    if k == 0:
        return bisect.bisect_left(xs, x), bisect.bisect_right(xs, x), bisect.bisect(xs, x)
    if k == 1:
        return bisect.bisect_left(xs, x, 1), bisect.bisect_right(xs, x, lo=2)
    if k == 2:
        return bisect.bisect_left(xs, x, 0, 4), bisect.bisect_right(xs, x, hi=3)
    if k == 3:
        return bisect.bisect_left(xs, x, hi=None), bisect.bisect_left(a=xs, x=x)
    if k == 4:
        return bisect.bisect_left(xs, x, 0, -2), bisect.bisect_right(xs, x, 3, 2)
    ys = list(xs)
    bisect.insort(ys, x)
    bisect.insort_right(ys, x, 0, len(ys))
    return ys


def x_bisect_odd(k, x):
    xs = _XS
    if k == 0:
        return bisect.bisect_left(xs, x, hi=-1)
    if k == 1:
        return bisect.bisect_right(xs, x, 0, -1)
    if k == 2:
        return bisect.bisect_left(xs, x, -1)
    if k == 3:
        return bisect.bisect_left(xs, -x, key=lambda v: -v)
    ys = list(xs)
    bisect.insort(ys, x, 0, -1)
    return ys


def x_bisect_key_pos(x):
    return bisect.bisect_left(_XS, x, 0, 3, abs)


def t_deque(k, xs):
    q = deque(xs)
    if k == 0:
        return [v for v in q], len(q)
    if k == 1:
        out = []
        for i, v in enumerate(q):
            q[i] = v * 2            # no change of its length: allowed while read
            out.append(v)
        return out, list(q)
    if k == 2:
        out = []
        while q:
            out.append(q.popleft())
            if out[-1] % 3 == 1:
                q.append(out[-1] + 1)
        return out
    it = iter(q)
    first = next(it, None)
    return first, list(it), next(it, "end")


def x_deque_changed(k, xs):
    q = deque(xs)
    if k == 0:
        return [q.popleft() for v in q]
    if k == 1:
        out = []
        for v in q:
            out.append(v)
            if v == 0:
                q.append(7)
        return out
    if k == 2:
        it = iter(q)
        got = list(it)
        q.append(1)
        return got, next(it, "end")
    if k == 3:
        for v in q:
            q.clear()
        return list(q)
    it = iter(q)
    q.appendleft(4)
    q.popleft()
    try:
        return next(it, "end")
    except RuntimeError:
        return "changed"


def x_zip3(a, b, c):
    return list(itertools.zip_longest(a, b, c))


def x_counter_kw(xs):
    return sorted(Counter(iterable=xs).items())


def x_defdict_kw(k):
    d = defaultdict(default_factory=int)
    return sorted(d), d.default_factory is None, d.get(k)


def x_heap_kw(xs):
    h = list(xs)
    heapq.heapify(h)
    heapq.heappush(heap=h, item=0)
    return h


def x_str_object(v):
    return str(object=v)


def x_sum_kw(xs):
    return sum(iterable=xs)


def _neg(v):
    return -v


def t_sort_named(k, xs):
    ys = list(xs)
    if k == 0:
        ys.sort(key=_neg)
    elif k == 1:
        ys.sort(reverse=True, key=_neg)
    elif k == 2:
        s = ys.sort
        s(key=_neg, reverse=True)
    elif k == 3:
        f = sorted
        return f(ys, key=_neg), f(ys, reverse=True), min(ys, key=_neg, default=0)
    else:
        ys.sort()
    return ys


def x_sort_pos(xs):
    ys = list(xs)
    ys.sort(_neg)
    return ys


def x_sort_pos_named(xs):
    ys = list(xs)
    ys.sort(_neg, reverse=True)
    return ys


def x_sort_value(k, xs):
    ys = list(xs)
    s = ys.sort
    if k == 0:
        s(_neg)
    elif k == 1:
        s(cmp=_neg)
    elif k == 2:
        s(key=_neg, foo=1)
    elif k == 3:
        f = sorted
        return f(ys, cmp=_neg)
    elif k == 4:
        f = min
        return f(ys, keys=_neg)
    elif k == 5:
        f = enumerate
        return list(f(ys, begin=1))
    else:
        f = sorted
        return f(ys, key=_neg, reverse=False, extra=None)
    return ys


def t_split_named(k):
    s = "a,b,c,d"
    if k == 0:
        return s.split(sep=","), s.split(",", maxsplit=1), s.rsplit(sep=",", maxsplit=2)
    if k == 1:
        return s.split(maxsplit=1), b"a b c".split(maxsplit=1), b"a,b".rsplit(sep=b",")
    f = s.split
    return f(sep=","), f(",", maxsplit=2), f(maxsplit=0)


def x_split_twice(s):
    return s.split(",", sep=";")


def x_split_pattern(k, s):
    p = re.compile(",")
    if k == 0:
        return p.split(sep=s)
    if k == 1:
        return p.split(string=s)
    if k == 2:
        return p.split(s, maxsplit=1)
    f = p.split
    return f(sep=s)


def x_split_value(k, s):
    f = s.split
    if k == 0:
        return f(",", sep=";")
    if k == 1:
        return f(seps=",")
    return f(",", 1, maxsplit=2)


def x_none_number(k):
    n = 2
    if k == 0:
        return "a,b".split(",", None)
    if k == 1:
        return "a,b".replace("a", "b", None)
    if k == 2:
        return [n].index(n, None)
    if k == 3:
        return (n, 2).index(2, None)
    if k == 4:
        return b"a,b".split(b",", None)
    if k == 5:
        return re.compile(",").split("a,b", None)
    if k == 6:
        return re.compile(",").sub("x", "a,b", None)
    if k == 7:
        return re.compile("a").match("a,b", None) is None
    if k == 8:
        return sorted([2, 1], reverse=None)
    if k == 9:
        xs = [2, 1]
        xs.sort(reverse="yes")
        return xs
    if k == 10:
        return frozenset((1,)).update()
    if k == 11:
        return sorted([2, 1], reverse=2 ** 40)
    return [n].index(n, 0, None)


def t_none_allowed(k):
    if k == 0:
        return "abc".find("b", None), "a b".split(None), "a b".split(None, 1)
    if k == 1:
        return "abc".startswith("b", None, None), "abc".count("b"), "abc".rfind("c", None)
    if k == 2:
        return sorted([2, 1], key=None), min([2, 1], key=None), round(2.5, None)
    return ([1, 2, 1].index(1, 1), (1, 2, 1).index(1, 1, 3), sorted([1, 2], reverse=1),
            sorted([2, 1], reverse=True), [1, 2, 1].count(1), (1, 2, 1).count(2))


def x_fromkeys_none():
    return dict.fromkeys()


def x_fromkeys_three(d):
    return dict.fromkeys(d, [5], 2)


def x_fromkeys_value(k, d):
    t = dict
    if k == 0:
        return t.fromkeys(d, [5], 2)
    if k == 1:
        return t.fromkeys()
    if k == 2:
        return t.fromkeys(d)
    return t.fromkeys(d, 7)


def t_fromkeys(d):
    return dict.fromkeys(d), dict.fromkeys(d, 7), dict.fromkeys("ab", 0)


def t_class_called(k):
    g = (range, int, str, list, frozenset, bool, float, tuple)[k % 8]
    if k == 0:
        return list(g(3)), list(g(1, 5)), list(g(1, 9, 2)), list(range(*[2, 4]))
    if k == 1:
        return g("12", 8), g(), g("7"), int(*["12", 8])
    if k == 2:
        return g(5), g(), str(*[b"ab"])
    if k == 3:
        return g(), g((1, 2)), list(*["ab"])
    if k == 4:
        return g(), g([4]), frozenset(*[(5,)])
    if k == 5:
        return g(), g(3), bool(*[0])
    if k == 6:
        return g(), g("1.5"), float(*[2])
    return g(), g([1, 2]), tuple(*[[3]])


def x_class_called(k):
    g = (range, str, int, list, bool, object, frozenset, float, bytes, tuple)[k % 10]
    if k == 0:
        return list(g())
    if k == 1:
        return g(b"ab", "ascii")
    if k == 2:
        return g("12", 8, 1)
    if k == 3:
        return g([1], 1)
    if k == 4:
        return g(1, 1)
    if k == 5:
        return type(g(1))
    if k == 6:
        return g([1], [2])
    if k == 7:
        return g("1.5", 1)
    if k == 8:
        return g([65, 66], 1)
    if k == 9:
        return g([1], [2])
    if k == 10:
        return list(range(*[]))
    if k == 11:
        return str(*[b"ab", "ascii"])
    if k == 12:
        return int(*["12", 8, 1])
    if k == 13:
        return list(range(*[1, 9, 2, 1]))
    return dict(*[{1: 2}, 1])


def t_bytes_find(k):
    b = b"a,b"
    return b.find(44), b.rfind(98), b.find(0), b.find(255), b.find(b","), 44 in b


def x_bytes_find(k):
    b = b"a,b"
    if k == 0:
        return b.find(-1)
    if k == 1:
        return b.rfind(256)
    if k == 2:
        return b.rfind(-1)
    return b.find(2 ** 70)


def x_bisect_unordered(k, x):
    if k == 0:
        return bisect.bisect_left({1: 2}, x)
    if k == 1:
        return bisect.bisect_left({1: 2}, x, 1)
    if k == 2:
        return bisect.bisect_left({1}, x, 1)
    if k == 3:
        return bisect.bisect_right({0: 5, 1: 7}, x)
    return bisect.bisect_left(frozenset((1, 2)), x)


def t_bisect_rows(x):
    return (bisect.bisect_left((1, 3, 5), x), bisect.bisect_right(range(0, 10, 2), x),
            bisect.bisect_left("abc", "b"), bisect.bisect(deque([1, 3, 5]), x))


def x_bit_count(n):
    f = n.bit_count
    return n.bit_count(), f(), getattr(n, "bit_count")()


def t_affix(k):
    s = "abc"
    if k == 0:
        return s.startswith("a", -10 ** 30), s.startswith("", 5), s.endswith("c",
                                                                             10 ** 30)
    if k == 1:
        return s.startswith(("x", "a")), s.startswith(("a", "b"), 1), s.endswith("", 3)
    return s.startswith("", 3), s.startswith("", 4), s.endswith(("c",), 0, 3)


def x_affix_type(k):
    s = "abc"
    if k == 0:
        return s.startswith(0, 2)
    if k == 1:
        return s.startswith(("a", 1), 5)
    if k == 2:
        return s.startswith(1, 5)
    if k == 3:
        return s.endswith((1,), 9)
    return s.startswith(("a", 1))


def x_fromhex_kw(v):
    return bytes.fromhex(v, zz=1)


def x_maketrans_kw(a, b):
    return str.maketrans(a, b, zz=1)


def x_fromhex_unknown(k):
    if k == 0:
        return float.fromhex("0x1p3")
    if k == 1:
        return bytearray.fromhex("")
    return type(b"x").fromhex("00ff")


def _kw_g(a, b=2, *rest, c=5, **kw):
    return (a, b, rest, c, sorted(kw.items()))


def t_kw_stars(n):
    d = {"c": n, "z": 1}
    return (_kw_g(n, **d), _kw_g(**{"a": n}, **{"b": 2}), _kw_g(n, 3, 4, **{"y": 0}),
            _kw_g(*[n, 1], **{}), _kw_g(n, c=1, **{"q": 2}), {**d, "c": 0, **{"z": 5}})


def x_kw_twice(n, k):
    if k == 0:
        return _kw_g(n, c=1, **{"c": 2})
    if k == 1:
        return _kw_g(**{"a": n}, **{"a": 2})
    if k == 2:
        return _kw_g(n, **{"c": 2}, c=1)
    if k == 3:
        return _kw_g(n, **{"a": 2})
    if k == 4:
        return _kw_g(n, **{1: 2})
    if k == 5:
        return _kw_g(n, **[("c", 2)])
    if k == 6:
        return {**[("c", n)]}
    return {**n}


def x_dict_two(n):
    return dict([("a", 1)], [("b", 2)], c=n)


def x_dict_two_star(n, k):
    if k == 0:
        return dict(*[{1: 2}, {3: 4}], **{"c": n})
    if k == 1:
        return dict(*[{1: 2}], **{"c": n}, **{"c": 1})
    g = (dict, int)[k - 2]
    return g({1: 2}, {3: 4}, c=n)


def t_dict_star(n, k):
    g = (dict, int)[k]
    return dict(*[{1: 2}], **{"c": n}), g({1: n}, c=n), g(c=n), dict(*[], **{})


class _NoX:
    y = 1


def x_class_attr_words(k):
    try:
        if k == 0:
            return _NoX.x
        if k == 1:
            return getattr(_NoX, "x")
        return _NoX().x
    except AttributeError as e:
        return str(e)


def t_class_attr_caught(k):
    try:
        if k == 0:
            return _NoX.x
        return getattr(_NoX, "x")
    except AttributeError:
        return "none"


def x_partial_kw(a, b):
    return functools.partial(max, a, zz=1)(b)


def x_counter_fromkeys(a):
    x = Counter(a)
    return type(x).fromkeys([1])


class _Disp:
    """Methods found by a name put together while the program runs."""

    def __init__(self, n):
        self.n = n

    def _i_add(self, k):
        return self.n + k

    def _base(self, k):
        return self.n * k

    def one(self, mn, k):
        m = getattr(self, "_i_" + mn, None)
        if m is None:
            return ("none", mn)
        return m(k)

    def strict(self, mn):
        return getattr(self, "_i_" + mn)


_Disp._i_mul_ = _Disp._base


class _Fwd:
    """As x64lift._Real: what it does not have, the one inside has."""

    def __init__(self, of):
        self._of = of

    def __getattr__(self, name):
        got = getattr(self._of, name)
        return _Fwd(got) if callable(got) else got


def _fwd_of(k):
    def of(pc):
        return pc + k
    of.pair = k
    return of


def t_named_at_run(n, mn):
    d = _Disp(n)
    return d.one(mn, 3), d._i_mul_(2), getattr(d, "_i_" + "mul_")(5)


def t_named_absent(n, mn):
    d = _Disp(n)
    try:
        return d.strict(mn)(1)
    except AttributeError as e:
        return str(e)


def x_named_dunder(n, mn):
    d = _Disp(n)
    return getattr(d, "__" + mn + "__", None) is None


def t_fwd(k, name):
    f = _Fwd(_fwd_of(k))
    return f.pair, getattr(f, "pair", None), getattr(f, name, "no"), f._of(1)


def x_fwd_missing(k, name):
    f = _Fwd(_fwd_of(k))
    return getattr(f, name)


_PAT_A = re.compile("a")


def x_need_left_out(n, k):
    if k == 0:
        return (n % 7).to_bytes(signed=False)
    if k == 1:
        return (n % 7).to_bytes(byteorder="little")
    if k == 2:
        return True.to_bytes(signed=False)
    if k == 3:
        return n.to_bytes(byteorder="little")
    if k == 4:
        return _PAT_A.sub("b", count=1)
    if k == 5:
        return _PAT_A.sub(string="aa", count=1)
    if k == 6:
        return _PAT_A.sub(count=1)
    if k == 7:
        return _PAT_A.subn(string="aa")
    return _PAT_A.subn(count=1)


def x_need_builtin(n, k):
    g = (sorted, enumerate, sum, max, min, int)[k]
    if k == 0:
        return g(key=len)
    if k == 1:
        return list(g(start=1))
    if k == 2:
        return g(start=n)
    if k == 3:
        return g(default=n)
    if k == 4:
        return g(key=len)
    return g(base=10)


def t_need_given(n):
    return (_PAT_A.subn("b", string="aa", count=1), _PAT_A.subn(repl="b", string="aa"),
            (n % 7).to_bytes(length=2, byteorder="little"),
            (n % 7).to_bytes(2, byteorder="big", signed=True), _PAT_A.sub("b", "aaa"))


def x_sub_named(n):
    # `sub` is also an attribute of a class of this package: left to the run.
    return _PAT_A.sub("b", string="aa", count=1)


def t_set_init(n, k):
    x = {n, 2}
    if k == 0:
        r = set.__init__(x)
    elif k == 1:
        r = set.__init__(x, [(5, 6)])
    elif k == 2:
        r = set.__init__(x, x)
    else:
        r = set.__init__(x, "pq")
    return (r, x, len(x))


def t_frozenset_init(n, k):
    x = frozenset((n, 2))
    r = frozenset.__init__(x, [(5, 6)]) if k else frozenset.__init__(x, "pq")
    return (r, x)


def x_set_init_two(n):
    x = {n}
    return set.__init__(x, [1], [2]), x


def t_format_named(d, k):
    if k == 0:
        return "{x}, x22".format(x=d, w="w" + d[1:]), "{w}!{x}".format(x=d, w="w" + d[1:])
    if k == 1:
        return ("{} {x} {}".format(1, 2, x=d), "{0} {x} {0}".format(1, x=d),
                "{x!r:>6}".format(x=d))
    if k == 2:
        return "{{x}} {x}".format(x=d, y=1), "{a b}".format(**{"a b": d}), "".format(x=1)
    return "{x:>5}|{x:<5}|".format(x=d), "{1} {0}".format(d, 2, z=3)


def x_format_wrong(d, k):
    try:
        if k == 0:
            return "{y}".format(x=d)
        if k == 1:
            return "{} {0}".format(d, x=1)
        if k == 2:
            return "{0} {}".format(d)
        if k == 3:
            return "{2}".format(d, x=1)
        if k == 4:
            return "{x.real}".format(x=1)
        if k == 5:
            return "{1a}".format(d)
        return "{x".format(x=d)
    except (KeyError, IndexError, ValueError) as e:
        return type(e).__name__


class _Notes(list):
    """As disasm.Annotated: a list with what stands beside its items."""

    end = None

    def __init__(self, *a):
        super().__init__(*a)
        self.at = {}
        self.seen = set()


class _Counted(dict):
    def __init__(self):
        super().__init__()
        self.n = 0


class _Own(list):
    def append(self, x):
        super().append(x + 1)


def t_copy_container(n):
    a = _Notes([n, 2, 3])
    a.at[1] = n
    a.late = "x"
    b = copy.copy(a)
    b[0] = 9
    b.append(4)
    b.late = "y"
    b.end = 7
    b.seen.add(n)
    d = _Counted()
    d[n] = 1
    d.n = 5
    e = copy.copy(d)
    e[2] = 3
    e.n += 1
    return (list(a), list(b), a.at is b.at, a.seen, a.late, b.late, a.end, b.end,
            type(b) is _Notes, dict(d), dict(e), d.n, e.n, type(e) is _Counted)


def x_copy_own(n):
    a = _Own()
    a.append(n)
    return list(copy.copy(a))


class _OsKin(OSError):
    pass


class _PlainErr(Exception):
    pass


def x_oserror(k):
    g = (OSError, str)[0]
    if k == 0:
        return str(OSError(2, "x"))
    if k == 1:
        return type(OSError(2, "x")).__name__
    if k == 2:
        return OSError(2, "x", "f").args
    if k == 3:
        return str(g(13, "x"))
    if k == 4:
        e = _OsKin(2, "x")
        return (str(e), e.args)
    if k == 5:
        try:
            raise OSError(k, "x")
        except Exception as e:
            return "%s" % e
    a = [17, "x", "f"]
    return str(g(*a))


def t_oserror_plain(k):
    g = (OSError, str)[0]
    return (str(OSError()), str(OSError("x")), OSError("x").args, repr(OSError("x")),
            type(OSError(k)).__name__, str(g(k)), _OsKin("y").args, str(_OsKin()))


def x_unicode_error(k):
    if k == 0:
        return str(UnicodeDecodeError("utf-8", b"a\xffb", 1, 3, "bad"))
    if k == 1:
        return UnicodeDecodeError("utf-8", b"\xff", 0, 1).args
    if k == 2:
        return UnicodeDecodeError().args
    if k == 3:
        return str(UnicodeEncodeError("ascii", "\u00e9", 0, 1, "bad"))
    g = (UnicodeDecodeError, UnicodeEncodeError)[k % 2]
    return g("utf-8", b"a", 0, 1, "bad").args


def t_unicode_caught(k):
    try:
        return (b"a\xffb" if k else b"ab").decode("utf-8")
    except UnicodeDecodeError:
        return "caught"


def x_exc_kw(k):
    g = (ValueError, _PlainErr, KeyError, OSError)[k % 4]
    if k < 4:
        return g(x=1).args
    if k < 8:
        return g("a", x=1).args
    return _PlainErr("a", x=1).args


def x_exc_kw_direct(k):
    return ValueError(x=k).args


def x_range_bool(k):
    g = (range, int)[0]
    if k == 0:
        return repr(g(True))
    if k == 1:
        return repr(range(False, True))
    if k == 2:
        return repr(g(0, 5, True))
    return (repr(g(k)), repr(range(1, k)), repr(g(0, k, 2)))
