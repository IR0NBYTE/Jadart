"""What review found in numbers, formats, bytes and hashes: every answer here is the
same in CPython whatever the hash seed, and is the engine's or a refusal."""
import struct


def _near(x, k):
    (bits,) = struct.unpack("<q", struct.pack("<d", x))
    return struct.unpack("<d", struct.pack("<q", bits + k))[0]


_POWERS = [2.0 ** k for k in range(-1074, 1024)]
_FLOATS = (_POWERS + [_near(x, 1) for x in _POWERS[1:-1:5]]
           + [_near(x, -1) for x in _POWERS[2::5]]
           + [x * 3 for x in _POWERS[1:-2:7]] + [x * 10 for x in _POWERS[1:-4:11]]
           + [0.1, 1e22, 1e23, 5e-324, 1.7976931348623157e308, 123456789.12345679, 1 / 3,
              2 / 3, 1e16, 1e-5, 0.0001, 0.00001234, 123456789012345680.0,
              9007199254740993.0,
              -0.0, 0.0, 1e15, 9999999999999998.0, 1e17, 0.1 + 0.2, 2.5e-5, 1.0, -1.5,
              100.0,
              1234.5, 5e-5, 9.999999999999999e22, 1e21, 123e-7, 4.35, 0.5, 2.0 ** 0.5])


def t_float_repr(lo, hi):
    out = []
    for x in _FLOATS[lo:hi]:
        out.append(repr(x))
        out.append(str(-x))
        out.append("%r|%s" % (x, x))
        out.append(f"{x}|{x!r}")
    return out


_FDIV = [(1.0, 0.1), (-1.0, 0.1), (1.0, -0.1), (7.5, 2.0), (-7.5, 2.0), (7.5, -2.0),
         (0.0, 1.0), (-0.0, 1.0), (0.0, -1.0), (5.0, 0.0), (1e300, 1e-300), (5, 2.0),
         (5.5, 2), (-5, 2.0), (1.0, 3.0), (6.0, 3.0), (-6.0, 3.0), (6.0, -3.0),
         (1e17, 3.0),
         (0.3, 0.1), (float("inf"), 2.0), (2.0, float("inf")), (-2.0, float("inf")),
         (float("nan"), 1.0), (1.0, float("nan")), (3.0, 1.5), (-3.0, 1.5), (3.0, -1.5),
         (1e-320, 3.0), (-1e-320, 3.0), (2.0 ** 53, 0.7), (0.7, 2.0 ** 53),
         (-0.7, 2.0 ** 53),
         (5, 0.0), (0.0, 0.0), (True, 0.3), (10.0, 0.1), (100.0, 0.01), (1.1, 1.1),
         (-1.1, 1.1), (4.0, 0.4), (1e308, 1e-10), (9.0, 0.3), (0.9, 0.3), (-0.9, 0.3)]


def t_float_divmod(i, op):
    a, b = _FDIV[i]
    try:
        if op == 0:
            r = a // b
        elif op == 1:
            r = a % b
        else:
            r = divmod(a, b)
    except ZeroDivisionError:
        return "zero"
    return repr(r)


_POW = [(2.0, 0.5), (2, -1), (0, -1), (0.0, -1.0), (10.0, 400), (10.0, -400),
        (-2.0, 3), (-2.0, 2), (-1.0, 1e300), (float("nan"), 0), (0.0, 0),
        (2, 10), (2, 100), (-2, -3), (0.0, 3.0), (-0.0, 3.0), (-0.0, 2.0),
        (1e200, 2), (3, 0.5), (True, -1), (2, 0.0), (float("inf"), 0), (1.0, 0.0),
        (-0.0, -3), (1.5, 2), (-1.5, 3), (2, -1074), (2, -1075), (10, -2), (-10, -3),
        (7, 0),
        (0, 0), (0, 5), (-3, 3), (3, 2.0), (2.5, -2), (1e-200, 2), (-1e200, 3),
        (-1e200, 2)]


_POW_ODD = [(-8.0, 1 / 3), (1.0, float("nan")), (float("inf"), -1), (2.0, float("inf")),
            (0.5, float("-inf")), (float("nan"), 2.0), (float("inf"), 0.5)]


def x_pow_odd(i):
    # A complex, or an infinity or a NaN on the way in: left to Python.
    a, b = _POW_ODD[i]
    return repr(a ** b)


def t_pow(i):
    a, b = _POW[i]
    try:
        r = a ** b
    except ZeroDivisionError:
        return "zero"
    except OverflowError:
        return "over"
    return repr(r)


_SPECS = ["<05", "05", "-5", "#5", ">05", "^07", "=5", "+5", " 5", "5", "<5", ".2", "5.1",
          "05.1", "x", "#x", "08x", "#010x", ",", "_", "010,", "+08.3f", ".1%", "%", "e",
          "g", ".0g", "d", "s", "c", "n", "5c", "+c", "#c", "<<5", "0<5", "00005", "0=5",
          "+05", "5,", "05_", "x<05", "=05", "^05", "<+05", ">#07x", "0", "00", "-", "+",
          " ", "#", "-05", "z5", "5s", "05s", "<5s", "-5s", "#5s", ".1f", "08.2e", "+.3g",
          "010.1%", "<010.1%", ",.2f", "_.2f", "010,.2f", "X", "#X", "#b", "#o", "_x",
          ",x",
          "_b", ",d", "_d", "10_d", "<10_d", "010_d", "=+7", ">>3", "5.", ".",
          "1000000000",
          ".f", "ss", "", "F", "E", "G", ".3F", "+.2E", "12G"]
_FVALS = [5, -5, 0, 255, "ab", "", 3.5, -3.5, float("inf"), float("-inf"), float("nan"),
          True, 65, 1234567, 2 ** 70, 1e10, 0.000123, -0.0, "abcdefg", 1e300, 123456.789]


_SPECS_USED = ["x", "08x", "#x", "5", "<5", ">5", "^7", "05", "+d", ",", ".2f", "08.3f",
               ".1%", "e", ".3e", "g", "d", "s", "<10", ">10s", "5d", "X", "#010x", "b",
               "o",
               "#b", "_x", "<05", ">05", "^05", "x<7", "0>4", "+5", " d", "5s", ".3s",
               "^10s", "5.1f", "+.2f", ".0f", "10.4g", "_d", "#o", "c", "4c", "<4c", "%"]
_FVALS_USED = [5, -5, 0, 255, "ab", 3.5, True, 1234567, -0.0, 1e10, 65, -3.25, "",
               2 ** 40]


def t_format_used(i, j):
    # The specs a program writes: every one is answered.
    v = _FVALS_USED[i]
    s = _SPECS_USED[j]
    try:
        return [format(v, s), f"{v:{s}}"]
    except ValueError:
        return "value"
    except OverflowError:
        return "over"


def x_format(i, j):
    v = _FVALS[i]
    s = _SPECS[j]
    try:
        return [format(v, s), f"{v:{s}}"]
    except ValueError:
        return "value"
    except OverflowError:
        return "over"


_PCT = [("%.*s", (-1, "abc")), ("%.*s", (2, "abc")), ("%*d", (-5, 3)), ("%*d", (5, 3)),
        ("%c", (2 ** 32 + 65,)), ("%c", (65,)), ("%c", (0x110000,)), ("%c", (-1,)),
        ("%c", ("a",)), ("%-05d", (3,)), ("%05d", (-3,)), ("%+05d", (3,)), ("% d", (3,)),
        ("%#x", (255,)), ("%#010x", (255,)), ("%.3d", (5,)), ("%5.3d", (-5,)),
        ("%x", (-255,)),
        ("%5s|", ("ab",)), ("%-5s|", ("ab",)), ("%.1s", ("ab",)), ("%05s", ("ab",)),
        ("%e", (1234.5,)), ("%g", (1e-5,)), ("%g", (1e20,)), ("%.0f", (0.5,)),
        ("%.0f", (1.5,)),
        ("%5.1f|", (2.25,)), ("%-8.2f|", (2.5,)), ("%08.2f", (-2.5,)),
        ("%+.1e", (12345.678,)),
        ("%d", (3.9,)), ("%d", (-3.9,)), ("%i", (7,)), ("%u", (7,)), ("%o", (8,)),
        ("%#o", (8,)),
        ("%X", (255,)), ("%%", ()), ("%5%", (1,)), ("%r", ("a",)), ("%a", ("\xe9",)),
        ("%s %s", (1, 2)), ("%(a)s", {"a": 1}), ("%(a)05d|%(b)-4s|", {"a": 3, "b": "x"}),
        ("%c", (2 ** 40,)), ("%f", (float("inf"),)), ("%5.1f", (float("nan"),)),
        ("%05.1f", (float("inf"),)), ("%+f", (float("nan"),)), ("%.*f", (-2, 1.5)),
        ("%.*d", (-3, 7)), ("%*.*f|", (8, 2, 3.14159)), ("%-*d|", (4, 7)),
        ("%c", (True,)),
        ("%5c|", (66,)), ("%-5c|", ("z",)), ("%.2s|%.0s|", ("abc", "def")),
        ("%+d % d", (0, 0)),
        ("%#X", (255,)), ("%#.3x", (5,)), ("%08.3d", (-5,)), ("%+08x", (255,)),
        ("% 05d", (7,)),
        ("%d", (2 ** 70,)), ("%x", (2 ** 70,)), ("%5d|%-5d|", (-12, -12)),
        ("%s", (None,)),
        ("%s", ((1, 2),)), ("%d%%", (50,)), ("%c%c", (104, "i")), ("%c", (0x10ffff,)),
        ("%c", (0xd800,)), ("%c", (256,)), ("%3c|", (0x20ac,)), ("%d", (float("nan"),)),
        ("%d", (float("inf"),)), ("%.3s", (12345,)), ("%5.2s|", ("abc",))]


def x_percent_odd(i):
    # A TypeError of Python's own making is a refusal in the engine.
    f, args = [("%5%", ()), ("%-5%|", ()), ("%.2%", ()), ("abc", (1,))][i]
    try:
        return f % args
    except TypeError:
        return "type"
    except ValueError:
        return "value"


def t_percent(i):
    f, args = _PCT[i]
    try:
        return f % args
    except ValueError:
        return "value"
    except OverflowError:
        return "over"


_BIN = [(b"ab", b"cabd"), (b"", b"abc"), (b"abc", b""), (97, b"abc"), (255, b"\xff"),
        (256, b"abc"), (b"abc", b"abc"), (b"abd", b"abc"), (-1, b"a"), (b"", b""),
        (0, b""),
        (b"bc", b"abc"), (b"abcd", b"abc"), (True, b"\x01"), (False, b"\x01"),
        (98, b"abc"),
        (b"\x00", b"a\x00b"), (b"\x00\x00", b"a\x00b"), (0, b"a\x00b"), (b"aab", b"aaab")]


def t_bytes_in(i):
    a, b = _BIN[i]
    try:
        return a in b, a not in b
    except ValueError:
        return "value"


_TRANS = [{97: 98}, {"a": "b"}, {"a": None}, {"a": 98, "c": "xyz"}, {}, {"ab": 1},
          {"a": "", 98: "B"}, {"\xe9": "e"}, {"": 1}]


def t_maketrans(i):
    try:
        t = str.maketrans(_TRANS[i])
    except ValueError:
        return "value"
    return [sorted(t.items(), key=repr), "abcabc\xe9".translate(t)]


def t_maketrans2(i):
    a, b = [("abc", "xyz"), ("", ""), ("ab", "x"), ("\xe9", "e")][i]
    try:
        t = str.maketrans(a, b)
    except ValueError:
        return "value"
    return [sorted(t.items()), "abcabc\xe9".translate(t)]


_TB = [(-1, 1, "big", False), (256, 1, "big", False), (255, 1, "big", False),
       (-1, 1, "big", True), (128, 1, "big", True), (0, 0, "big", False),
       (1, 0, "big", False),
       (5, -1, "big", False), (5, 2, "middle", False), (-1, -1, "big", False),
       (-1, 1, "middle", False), (5, -1, "middle", False), (-129, 1, "little", True),
       (-128, 1, "little", True), (0x1234, 2, "little", False), (0x1234, 2, "big", False),
       (-2, 4, "little", True), (2 ** 31, 4, "big", True), (2 ** 31, 4, "big", False),
       (0, 0, "little", True), (-1, 0, "little", True), (300, 1, "little", False)]


def t_to_bytes(i):
    n, length, order, signed = _TB[i]
    try:
        return n.to_bytes(length, order, signed=signed)
    except ValueError:
        return "value"
    except OverflowError:
        return "over"


_BIS = [b"abc", b"\xe9", b"ABC", b"12", b"\xb2", b" \t", b"\xa0", b"a1", b"", b"Ab",
        b"\xc0",
        b"\x1c", b"a b", b"A1", b"\xaa", b"\xb5", b"1\xb9"]


def t_bytes_is(i):
    b = _BIS[i]
    return [b.isalpha(), b.isdigit(), b.isalnum(), b.isspace(), b.isupper(), b.islower()]


def t_bytes_case(i):
    b = _BIS[i]
    return [b.upper(), b.lower()]


_RANGES = [range(0), range(3), range(0, 3), range(1, 1), range(5, 0), range(0, 3, 2),
           range(0, 4, 2), range(0, 1, 5), range(0, 1, 7), range(3, 0, -1),
           range(2, -1, -1),
           range(10, 0, -3), range(10, 1, -3), range(0, 10, 3), range(0, 12, 3),
           range(1, 2)]


def t_range_eq(i, j):
    a, b = _RANGES[i], _RANGES[j]
    d = {a: "first"}
    return [a == b, a != b, hash(a) == hash(b), d.get(b), len({a, b}), b in [a],
            (a, 1) == (b, 1)]


def t_int_base(i):
    s, base = [("1", 37), ("1", 1), ("1", -1), ("10", 36), ("z", 36), ("1", 2 ** 32 + 10),
               ("1", 0), ("0x1f", 0), ("1", 2), ("12", 2), ("1", 2 ** 40),
               ("1", -2 ** 40)][i]
    try:
        return int(s, base)
    except ValueError:
        return "value"


_HASHED = [0, 1, -1, 2 ** 61 - 1, 2 ** 61, -2 ** 63, 1.5, float("inf"), "", b"", (1, 2),
           ("", 0), frozenset([1, 2]), True, (b"", 1.0), 2 ** 70, -0.0, (), ((), ("",)),
           frozenset(), frozenset([""]), range(3), range(0), (range(2), 1), 0.1, -1.0,
           1e300]


def t_hash_fixed(i):
    return hash(_HASHED[i])


def r_hash_text(i):
    return hash(["a", b"a", ("a", 1), frozenset(["a"]), ((), ("", "ab")), "ab" * 20][i])


def x_hash_nan(i):
    return hash([float("nan"), (1, float("nan"))][i])


class _Plain:
    pass


class _Own:
    def __init__(self, k):
        self.k = k

    def __hash__(self):
        return self.k * 7

    def __eq__(self, other):
        return isinstance(other, _Own) and other.k == self.k


def r_hash_object(i):
    return hash([_Plain(), (1, _Plain()), len, _Plain][i])


def t_hash_own(k):
    return hash(_Own(k)), hash((_Own(k), 1)), len({_Own(k), _Own(k), _Own(k + 1)})


class _Meth:
    def go(self):
        return 1

    def stop(self):
        return 2


def t_bound_keys(n):
    # A method read twice is two objects that are equal: a dict finds the one by the
    # other.
    a, b = _Meth(), _Meth()
    d = {a.go: "a.go", a.stop: "a.stop", b.go: "b.go"}
    s = {a.go, a.go, b.go, a.stop}
    return [d[a.go], d[a.stop], d[b.go], d.get(b.stop), len(d), len(s), a.go in s,
            b.stop in s, a.go == a.go, a.go == b.go, a.go != a.stop, n]


def t_sum(kind):
    try:
        if kind == 0:
            return sum([1, 2, 3])
        if kind == 1:
            return sum([1, 2, 3], 10)
        if kind == 2:
            return sum([[1], [2]], [])
        if kind == 3:
            return repr(sum([1, 2.5]))
        if kind == 4:
            return repr(sum([2.5], 1))
        if kind == 5:
            return sum([True, True, 5])
        if kind == 6:
            return sum(x * x for x in range(10))
        if kind == 7:
            return sum([], 7)
        if kind == 8:
            return sum([(1,), (2,)], ())
        return sum([2 ** 62, 2 ** 62, 2 ** 62])
    except TypeError:
        return "type"


def x_sum_floats(kind):
    # Compensated from 3.12 on: given up there, plain before.
    if kind == 0:
        return repr(sum([0.1] * 10))
    if kind == 1:
        return repr(sum([1e100, 1.0, -1e100]))
    if kind == 2:
        return repr(sum([0.1, 0.2], 0.3))
    return repr(sum([1, 0.1, 2, 0.2]))


# ---- the empty text in sets: one order in CPython under every seed

_POOL = ["", b"", 0, 1, 2, 3, 7, 8, 9, 15, 16, 17, 31, 32, 33, 64, -1, -2, -8, 0.0, 0.5,
         2.5,
         1e300, True, False, (), ("",), ("", 0), (0, ""), (b"",), ("", ""), 1 << 40,
         (1 << 61) - 1, 1 << 61, -(1 << 61), 2 ** 70, frozenset(), frozenset([""])]


def empty_case(seed):
    import random
    rnd = random.Random(seed)
    n = rnd.choice((2, 3, 3, 4, 5, 6, 8, 12, 20, 40))
    items = [rnd.randrange(len(_POOL)) for _ in range(n)]
    if rnd.random() < 0.8:
        items[rnd.randrange(n)] = 0
    other = [rnd.randrange(len(_POOL)) for _ in range(rnd.choice((0, 1, 2, 5, 12)))]
    return (items, other, seed % 8)


def t_empty_text(items, other, kind):
    items = [_POOL[i] for i in items]
    other = [_POOL[i] for i in other]
    if kind == 0:
        return list(set(items)), list(frozenset(items)), repr(set(items)), list({*items})
    if kind == 1:
        return hash(frozenset(items)), hash(tuple(items)), hash((tuple(items),
                                                                 "")), hash(("",))
    if kind == 2:
        d = dict.fromkeys(items)
        k = d.keys()
        return list(k | other), list(k & other), list(k - other), list(k ^ other)
    if kind == 3:
        s, o = set(items), set(other)
        return (list(s | o), list(s & o), list(s - o), list(s ^ o), list(o | s),
                list(o - s))
    if kind == 4:
        s = set(items)
        out = []
        while s:
            out.append(s.pop())
        return out
    if kind == 5:
        return list({(x, i % 2) for i,
                     x in enumerate(items)}), list({("", x) for x in items})
    if kind == 6:
        s = set(items)
        for x in other:
            s.add(x)
        for x in items[::2]:
            s.discard(x)
        return list(s), sorted(map(repr, s))
    seen = set()
    out = []
    for x in items:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out, list(seen)


def t_empty_pairs(i, j):
    a, b = _POOL[i], _POOL[j]
    return list({a, b}), list({b, a}), [hash(a), hash(b)]


# ---- what a class says of ==, !=, truth and length

class _Ne:
    def __init__(self, v):
        self.v = v

    def __ne__(self, other):
        return self.v % 2 != other.v % 2


class _Both:
    calls = 0

    def __init__(self, v):
        self.v = v

    def __eq__(self, other):
        if not isinstance(other, _Both):
            return NotImplemented
        return self.v == other.v

    def __ne__(self, other):
        if not isinstance(other, _Both):
            return NotImplemented
        return self.v + 1 != other.v

    def __hash__(self):
        return self.v


class _Never:
    # Equal to nothing, itself included.
    def __eq__(self, other):
        return False

    def __hash__(self):
        return 7


class _Base:
    def __init__(self, v):
        self.v = v

    def __eq__(self, other):
        # Not the same from the two sides: Python asks the subclass first.
        return isinstance(other, type(self)) and self.v == other.v

    def __hash__(self):
        return 1


class _Derived(_Base):
    pass


class _Odd:
    def __init__(self, v):
        self.v = v

    def __eq__(self, other):
        return self.v          # whatever it holds, not a bool

    def __hash__(self):
        return 3


class _Sized:
    def __init__(self, n):
        self.n = n

    def __len__(self):
        return self.n


class _Truth:
    def __init__(self, t):
        self.t = t

    def __bool__(self):
        return self.t


def _special_0():
    return [_Ne(0) != _Ne(2), _Ne(0) != _Ne(1), _Ne(1) == _Ne(1), not (_Ne(1) != _Ne(3))]


def _special_1():
    a, b = _Both(1), _Both(1)
    return [a == b, a != b, a != _Both(2), a == _Both(2), a != 5, a == 5, 5 != a, 5 == a,
            a in [b], [a] == [b], [a] != [b], (a, 1) != (b, 1), {a: 1}.get(b)]


def _special_2():
    x = _Never()
    return [x == x, x != x, x in [x], [x] == [x], (x,) == (x,), [x].count(x),
            [x].index(x), x in {x}, {x: 1}.get(x), x in (x,), x in {x: 2}]


def _special_3():
    b, d = _Base(1), _Derived(1)
    return [b == d, d == b, b != d, d != b, b == _Base(1), d == _Derived(1), b in [d],
            d in [b], [b] == [d], [d] == [b]]


def _special_4():
    return [bool(_Sized(0)), bool(_Sized(2)), len(_Sized(3)), not _Sized(0),
            1 if _Sized(1) else 0]


def _special_5():
    try:
        return len(_Sized(-1))
    except ValueError:
        return "value"


def _special_6():
    try:
        return bool(_Sized(-1))
    except ValueError:
        return "value"


def _special_7():
    return [bool(_Truth(True)), bool(_Truth(False)), not _Truth(True)]


def _special_8():
    a = _Both(3)
    return [a != a, a == a, _Ne(4) != _Ne(4)]


def _special_9():
    xs = [_Both(k % 3) for k in range(7)]
    return [len(set(xs)), sorted(x.v for x in set(xs)), xs.count(_Both(1)),
            xs.index(_Both(2)), _Both(2) in xs, _Both(9) in xs]


_SPECIAL = [_special_0, _special_1, _special_2, _special_3, _special_4, _special_5,
            _special_6, _special_7, _special_8, _special_9]


def t_special(k):
    return _SPECIAL[k]()


def x_special_odd(k):
    # A comparison that hands back an object: Python's `==` is that object.
    a = _Odd(k)
    return [a == _Odd(0), repr(a == _Odd(1))]


def x_special_bool(k):
    # __bool__ that answers no bool is an error in Python.
    try:
        return bool(_Truth(k))
    except TypeError:
        return "type"


def x_isinstance_deep(n):
    return t_isinstance_nested(n)


def t_isinstance_nested(n):
    t = (int,)
    for _ in range(n):
        t = (str, t)
    return isinstance(5, t), isinstance(5.5, t), issubclass(bool, t), issubclass(float, t)
