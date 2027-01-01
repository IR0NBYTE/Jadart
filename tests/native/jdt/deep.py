"""Recursion at the edge: where Python stops with RecursionError the engine must give
the call up, and where the engine answers Python must have answered the same. The
runner calls these under the limit a program starts with, 1000."""
from __future__ import annotations

import functools
from dataclasses import dataclass
from typing import NamedTuple


def d_plain(n):
    return 0 if n == 0 else 1 + d_plain(n - 1)


def d_sortkey(k):
    return 0 if k == 0 else 1 + sorted([k - 1], key=d_sortkey)[0]


def d_genexpr(n):
    return 0 if n == 0 else 1 + sum(d_genexpr(n - 1) for _ in (1,))


def d_join(n):
    return "" if n == 0 else "".join(d_join(n - 1) + "a" for _ in (1,))


def d_listcomp(n):
    return 0 if n == 0 else 1 + [d_listcomp(n - 1) for _ in (1,)][0]


def d_lambda(n):
    return 0 if n == 0 else 1 + (lambda: d_lambda(n - 1))()


def d_maxkey(n):
    return 0 if n == 0 else 1 + max([n - 1], key=d_maxkey)


def d_map(n):
    return 0 if n == 0 else 1 + list(map(d_map, [n - 1]))[0]


def d_filter(n):
    return 0 if n == 0 else 1 + len(list(filter(d_filter, [n - 1])))


def d_partial(n):
    return 0 if n == 0 else 1 + functools.partial(d_partial, n - 1)()


def d_anymap(n):
    return n == 0 or not any(map(d_anymap, [n - 1])) or n > 0


@functools.lru_cache(maxsize=None)
def _memo(n, of):
    return 0 if n == 0 else 1 + _memo(n - 1, of)


def d_memo(n):
    return _memo(n, n)


def r_memo_clear(n):
    # The cache's wrapper is another type than a function, with methods of its own.
    _memo.cache_clear()
    return n


def r_memo_attr(n):
    return _memo.cache_info


def _walk(n):
    if n:
        for x in _walk(n - 1):
            yield x
    yield n


def d_gen(n):
    return sum(_walk(n))


class Node:
    def __init__(self, sub):
        self.sub = sub

    def __str__(self):
        return "n" + str(self.sub)

    def __repr__(self):
        return "r%r" % (self.sub,)

    def __eq__(self, other):
        return isinstance(other, Node) and self.sub == other.sub

    def __hash__(self):
        return hash(self.sub) + 1

    def __len__(self):
        return 0 if self.sub is None else 1 + len(self.sub)

    def __lt__(self, other):
        return self.sub is not None and other.sub is not None and self.sub < other.sub

    def __contains__(self, x):
        return self.sub is not None and (x == 0 or x - 1 in self.sub)

    def __getitem__(self, i):
        return 0 if self.sub is None else 1 + self.sub[i]

    def __call__(self):
        return 0 if self.sub is None else 1 + self.sub()

    def __bool__(self):
        return self.sub is None or not self.sub or True

    @property
    def deep(self):
        return 0 if self.sub is None else 1 + self.sub.deep


class InList:
    def __init__(self, sub):
        self.sub = sub

    def __repr__(self):
        return "i" + repr([self.sub])


class JoinMap:
    def __init__(self, sub):
        self.sub = sub

    def __str__(self):
        return "j" + "".join(map(str, [self.sub]))


class Fmt:
    def __init__(self, sub):
        self.sub = sub

    def __str__(self):
        return "f{}".format(self.sub)


class FStr:
    def __init__(self, sub):
        self.sub = sub

    def __str__(self):
        return f"g{self.sub}"


class Pct:
    def __init__(self, sub):
        self.sub = sub

    def __str__(self):
        return "p%s" % (self.sub,)


class SortStr:
    def __init__(self, sub):
        self.sub = sub

    def __str__(self):
        return "s" + str(len(sorted([self.sub], key=str)))


class MaxStr:
    def __init__(self, sub):
        self.sub = sub

    def __str__(self):
        return "m" + max(map(str, [self.sub]))


class Made:
    def __init__(self, n):
        self.sub = Made(n - 1) if n else None


@dataclass(frozen=True)
class Leaf:
    sub: object


class Pair(NamedTuple):
    sub: object
    tag: int


def _chain(n, cls=Node):
    c = cls(None)
    for _ in range(n):
        c = cls(c)
    return c


def d_str(n):
    return len(str(_chain(n)))


def d_fstr(n):
    return len(f"{_chain(n)}")


def d_repr_obj(n):
    return len(repr(_chain(n)))


def d_repr_inlist(n):
    return len(repr(_chain(n, InList)))


def d_joinmap(n):
    return len(str(_chain(n, JoinMap)))


def d_format(n):
    return len(str(_chain(n, Fmt)))


def d_fstr_in(n):
    return len(str(_chain(n, FStr)))


def d_percent(n):
    return len(str(_chain(n, Pct)))


def d_sortstr(n):
    return len(str(_chain(n, SortStr)))


def d_maxstr(n):
    return len(str(_chain(n, MaxStr)))


def d_eq_obj(n):
    return _chain(n) == _chain(n)


def d_in_list(n):
    return _chain(n) in [1, _chain(n)]


def d_hash_obj(n):
    return hash(_chain(n)) == hash(_chain(n))


def d_key_obj(n):
    return {_chain(n): 1}.get(_chain(n))


def d_len_obj(n):
    return len(_chain(n))


def d_lt_obj(n):
    return _chain(n) < _chain(n)


def d_sorted_obj(n):
    return len(sorted([_chain(n), _chain(n)]))


def d_contains_obj(n):
    return n in _chain(n)


def d_getitem_obj(n):
    return _chain(n)[0]


def d_call_obj(n):
    return _chain(n)()


def d_bool_obj(n):
    return bool(_chain(n))


def d_prop_obj(n):
    return _chain(n).deep


def d_made(n):
    return Made(n).sub is None


def d_dc_eq(n):
    return _chain(n, Leaf) == _chain(n, Leaf)


def d_dc_repr(n):
    return len(repr(_chain(n, Leaf)))


def d_dc_hash(n):
    return hash(_chain(n, Leaf)) == hash(_chain(n, Leaf))


def d_nt_repr(n):
    c = Pair(None, 0)
    for _ in range(n):
        c = Pair(c, 1)
    return len(repr(c))


def _nest(n, kind):
    a = () if kind == 0 else [] if kind == 1 else {}
    for _ in range(n):
        a = (a,) if kind == 0 else [a] if kind == 1 else {0: a}
    return a


def d_data_eq(n, kind):
    a, b = _nest(n, kind), _nest(n, kind)
    return [a == b, a != b, a in [1, b], [1, a].index(b), [a, a].count(b)]


def d_data_lt(n, kind):
    a, b = _nest(n, kind), _nest(n, kind)
    return [a < b, a <= b, sorted([a, b]) == [a, b], min(a, b) == a]


def d_data_repr(n, kind):
    a = _nest(n, kind)
    return [len(repr(a)), len(str(a)), len("%s|%r" % (a, a))]


def d_data_hash(n):
    return hash(_nest(n, 0)) == hash(_nest(n, 0))


def d_data_key(n):
    a, b = _nest(n, 0), _nest(n, 0)
    return [{a: 1}.get(b), len({a, b})]


def d_data_setin(n):
    a = frozenset()
    for _ in range(n):
        a = frozenset([a])
    b = frozenset()
    for _ in range(n):
        b = frozenset([b])
    return [a == b, a in {b}, a <= b]


def d_data_return(n):
    return _nest(n, 0)
