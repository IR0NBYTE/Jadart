"""Small programs for the engine, each a function without arguments or with plain ones.
The differential test calls every `t_*` here in Python and in the engine."""
from __future__ import annotations

import functools
import re
from dataclasses import dataclass, field

_WORD = re.compile(r"[a-z]+(\d*)")
TABLE = {"a": 1, "b": 2, "c": 3}
NUMS = frozenset({5, 1, 77, 1000, 33, 8})


def t_arith():
    out = []
    for a in (0, 1, -1, 7, -7, 2 ** 40, -(2 ** 40), 2 ** 70, -(2 ** 70), 3 ** 50):
        for b in (1, -1, 3, -3, 2 ** 33, 2 ** 65, -(2 ** 65)):
            out.append((a + b, a - b, a * b, a // b, a % b, a & b, a | b, a ^ b,
                        a << 3, a >> 2, -a, ~a, abs(a), a == b, a < b, a >= b))
    return out


def t_str():
    s = "  Hello, World  "
    return [s.strip(), s.lower(), s.upper(), s.split(), s.split(","), s.replace("l", "L"),
            s.find("o"), s.rfind("o"), s.startswith("  H"), s.endswith("x"), len(s),
            s[2:7], s[::-1], s[-3:], "-".join(["a", "b", "c"]), "abc" * 3, "x" in s,
            s.partition(","), s.rpartition("o"), f"{len(s):>5}|{s.strip()!r}|{3.5:.2f}",
            "%s=%d (%x)" % ("k", 42, 255), s.strip().isalpha(), "abc123".isalnum(),
            "007".zfill(5), "a,b,,c".split(",", 2), repr("q'uote"),
            str(12345678901234567890),
            hex(255), int("ff", 16), int(" 42 "), "tab\tnew\n".splitlines(), s.count("l"),
            "a" < "b", "abc" < "abd", "Zebra".casefold() if False else "zebra",
            s.strip().removeprefix("Hello"), "x".ljust(4, ".") + "|", "x".rjust(4) + "|"]


def t_containers():
    d = {}
    for i in range(20):
        d[i * 7 % 11] = i
    d.pop(3, None)
    del d[0]
    l = [x * x for x in range(10) if x % 3]
    l.append(99)
    l.extend([1, 2])
    l.sort(reverse=True)
    l2 = sorted(l, key=lambda x: (x % 5, -x))
    s = {x % 7 for x in range(30)}
    s.discard(2)
    s.add(100)
    t = tuple(sorted(s))
    fs = frozenset(s) | NUMS
    dd = {k: v for k, v in TABLE.items() if v != 2}
    dd.setdefault("z", []).append(1)
    return [d, list(d), list(d.items()), l, l2, t, sorted(fs), dd, list(reversed(l)),
            l[1:4], l[::2], sum(l), min(l), max(l), any(x > 90 for x in l),
            all(x for x in l), list(enumerate("abc")), list(zip("ab", (1, 2))),
            dict(zip("xy", (1, 2))), [*l[:2], *t[:2]], {**dd, "q": 1}, len(d),
            3 in d, 99 in l, (1, 2) + (3,), [0] * 3, list(NUMS), list(s), divmod(17, 5)]


@dataclass
class Point:
    x: int
    y: int = 0
    tags: list = field(default_factory=list)

    def norm1(self):
        return abs(self.x) + abs(self.y)

    def moved(self, dx, dy=0):
        return Point(self.x + dx, self.y + dy, list(self.tags))


@dataclass(frozen=True)
class Key:
    name: str
    n: int = 0


class Stack(list):
    def top(self):
        return self[-1]


class Memo(dict):
    def __missing__(self, k):
        v = self[k] = k * 2
        return v


class Named(str):
    def __new__(cls, text, extra):
        self = super().__new__(cls, text.upper())
        self.extra = extra
        return self


def t_classes():
    p = Point(3, -4)
    q = p.moved(1, dy=2)
    q.tags.append("moved")
    k1, k2 = Key("a", 1), Key("a", 1)
    st = Stack([1, 2])
    st.append(3)
    m = Memo()
    n = Named("abc", 7)
    return [p, q, p.norm1(), q.norm1(), p == Point(3, -4), p != q, k1 == k2,
            len({k1, k2}), {k1: 1}[k2], st, st.top(), len(st), m[21], m[21], m,
            n, n.extra, n + "!", n == "ABC", isinstance(n, str), isinstance(st, list),
            isinstance(p, Point), repr(p), repr(k1), str(n)]


@functools.cache
def fib(n):
    return n if n < 2 else fib(n - 1) + fib(n - 2)


def t_closures():
    acc = []

    def add(x, scale=2):
        acc.append(x * scale)
        return len(acc)

    count = 0

    def bump():
        nonlocal count
        count += 1
        return count

    fs = [lambda y, i=i: y + i for i in range(3)]
    add(1)
    add(2, scale=5)
    bump()
    bump()
    return [acc, count, [f(10) for f in fs], fib(60), sorted("bca", key=ord)]


def t_regex():
    m = _WORD.match("abc123 def")
    out = [m.group(0), m.group(1), m.span(), m.start(1), _WORD.findall("ab1 cd22 e"),
           re.sub(r"\d+", "#", "a1b22c333"), re.split(r",\s*", "a, b,c"),
           bool(re.fullmatch(r"0x[0-9a-f]+|\d", "0x1f")),
           re.search(r"(?<=#)\w+", "x #tag").group(),
           [x.group() for x in re.finditer(r"\b\w", "ab cd ef")],
           re.sub(r"(\w)(\w)", r"\2\1", "abcd"), re.escape("a.b*c"),
           re.match(r"(?P<a>x+)(?P<b>y*)", "xxyz").groupdict() if False else None,
           re.compile(r"^\s*(\w+)\s*=\s*(.*?)\s*$", re.M).findall("a = 1\n b=2 \n")]
    return out


def t_exceptions():
    out = []
    try:
        {}["k"]
    except KeyError as e:
        out.append(("key", e.args))
    try:
        int("zz")
    except ValueError:
        out.append("value")
    try:
        [1][5]
    except (IndexError, KeyError):
        out.append("index")
    finally:
        out.append("finally")
    for i in range(5):
        try:
            if i == 1:
                continue
            if i == 3:
                break
            out.append(i)
        finally:
            out.append(-i)

    def inner():
        try:
            return "body"
        finally:
            out.append("inner finally")

    out.append(inner())
    try:
        raise RuntimeError("boom", 3)
    except Exception as e:
        out.append((type(e).__name__, e.args, str(e)))
    return out


def t_misc(n, words):
    total = 0
    i = 0
    while True:
        i += 1
        if i > n:
            break
        if i % 2:
            continue
        total += i
    else:
        total = -1
    a, (b, *c), d = 1, (2, 3, 4), 5
    x = y = [0]
    x += [1]
    lens = {w: len(w) for w in words}
    best = max(words, key=len) if words else None
    first = next((w for w in words if w.startswith("b")), "none")
    return [total, a, b, c, d, x is y, lens, best, first, bool(words), not words,
            1 if words else 2, words and words[0], words or "empty", 3 < n <= 10,
            [w for w in words if "a" in w and len(w) > 2], id(x) == id(y)]
