"""Random walks over sets and dicts: the order a loop takes over each must be
CPython's."""
from __future__ import annotations


def _rng(seed):
    state = [seed * 2654435761 % 4294967296 or 1]

    def nxt(n):
        x = state[0]
        x ^= (x << 13) % 4294967296
        x ^= x >> 17
        x ^= (x << 5) % 4294967296
        state[0] = x
        return x % n
    return nxt


def _elem(r, kind):
    k = r(10) if kind == 0 else kind
    if k < 5:
        return r(40)
    if k < 7:
        return r(100000) * 4 + 16384
    if k == 7:
        return -r(50) - 1
    if k == 8:
        return (r(5), r(5))
    return r(1 << 40) * 8


def t_sets(seed, steps, only=-1):
    r = _rng(seed)
    kind = r(3) * 5         # 0: mixed, 5: aligned addresses, 10: big
    sets = [set(), set(), set()]
    out = []
    for step in range(steps):
        op = r(36)
        if only >= 0 and op >= 8 and op != only:
            op = 0
        i, j = r(3), r(3)
        s, t = sets[i], sets[j]
        if op < 8:
            s.add(_elem(r, kind))
        elif op < 11:
            s.discard(_elem(r, kind))
        elif op == 11:
            if s:
                out.append(s.pop())
        elif op == 12:
            s.update([_elem(r, kind) for _ in range(r(12))])
        elif op == 13:
            s.update(t)
        elif op == 14:
            sets[i] = s | t
        elif op == 15:
            sets[i] = s & t
        elif op == 16:
            sets[i] = s - t
        elif op == 17:
            sets[i] = s ^ t
        elif op == 18:
            s |= t
        elif op == 19:
            s &= t
        elif op == 20:
            s -= t
        elif op == 21:
            s ^= t
        elif op == 22:
            sets[i] = set(t)
        elif op == 23:
            sets[i] = set(list(t))
        elif op == 24:
            sets[i] = {x for x in t if r(4)}
        elif op == 25:
            sets[i] = set(frozenset(t) | {_elem(r, kind)})
        elif op == 26:
            sets[i] = t.copy()
        elif op == 27:
            s.difference_update([_elem(r, kind) for _ in range(r(6))])
        elif op == 28:
            sets[i] = t.union([_elem(r, kind)], s)
        elif op == 30:
            sets[i] = t.difference([_elem(r, kind)], s)
        elif op == 31:
            sets[i] = t.intersection(s, sets[r(3)])
        elif op == 32:
            s.intersection_update(t)
        elif op == 33:
            sets[i] = s.symmetric_difference(list(t)[:r(5)])
        elif op == 34:
            s.symmetric_difference_update(t)
        elif op == 35:
            sets[i] = set(sorted(t, key=repr))
            s.clear()
            s.add(_elem(r, kind))
        else:
            for _ in range(r(40)):
                s.add(_elem(r, kind))
        if step % 3 == 0:
            out.append(list(sets[i]))
    out.append([list(s) for s in sets])
    out.append([sorted(s, key=repr) == sorted(set(list(s)), key=repr) for s in sets])
    fs = frozenset(sets[0])
    out.append([list(fs), list(fs | sets[1]), list(fs & sets[1]), list(fs - sets[1])])
    return out


def t_dicts(seed, steps):
    r = _rng(seed)
    d = {}
    out = []
    for step in range(steps):
        op = r(12)
        k = _elem(r, 0) if r(2) else str(r(30))
        if op < 5:
            d[k] = step
        elif op < 7:
            d.pop(k, None)
        elif op == 7:
            d.setdefault(k, []).append(step) if not isinstance(d.get(k, []), int) else 0
        elif op == 8:
            if d:
                out.append(d.popitem())
        elif op == 9:
            d = dict(d)
        elif op == 10:
            d.update({k: step, str(step): k})
        else:
            d = {a: b for a, b in d.items() if r(5)}
        if step % 4 == 0:
            out.append(list(d))
    out.append(list(d.items()))
    return out


def t_order(s, fs, extra):
    """The order of sets that came from outside, and of what is made of them."""
    t = set(s)
    u = s | fs
    out = [list(s), list(fs), list(t), list(u), list(s - fs), list(fs - s),
           [x for x in s if x in fs], sorted(s, key=repr)[:3]]
    for x in extra:
        s.add(x)
    out.append(list(s))
    if s:
        out.append(s.pop())
        out.append(list(s))
    return out
