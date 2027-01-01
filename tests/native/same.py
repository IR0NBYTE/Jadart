"""Whether two Python values are the same down to their types, their order and their
sharing; where they are not, the path to the first difference."""
import dataclasses


def fixed_hash(x):
    """Whether hash(x) is the same in every run of CPython, so that a program may hang
    on where x is in a set."""
    t = type(x)
    if x is None or t in (int, bool, float, range):
        return True
    if t in (str, bytes):
        return len(x) == 0
    if isinstance(x, tuple) and t.__hash__ is tuple.__hash__:
        return all(fixed_hash(y) for y in tuple.__iter__(x))
    if t is frozenset:
        return all(fixed_hash(y) for y in x)
    if isinstance(x, int) and t.__hash__ is int.__hash__:
        return True
    if dataclasses.is_dataclass(x) and t.__dataclass_params__.frozen \
            and t.__dataclass_params__.eq and "__hash__" in vars(t):
        return all(fixed_hash(getattr(x, f.name))
                   for f in dataclasses.fields(x) if f.compare)
    return False


def _items(x):
    """The items of a tuple or a list as the builtin walks them, whatever its class
    says of iteration."""
    return tuple.__iter__(x) if isinstance(x, tuple) else list.__iter__(x)


def deep_eq(a, b, order=None, path="", seen=None):
    """None if equal, else a text that says where they differ. `order`: for the
    sets of `b`, by id, the order the engine iterates them in."""
    if seen is None:
        seen = {}
    if a is b:
        return None
    ta, tb = type(a), type(b)
    if ta is not tb:
        return "%s: %s against %s (%.80r / %.80r)" % (path, ta.__name__, tb.__name__,
                                                      a, b)
    if ta in (int, str, bytes, bool, type(None)):
        return None if a == b else "%s: %.100r against %.100r" % (path, a, b)
    if ta is float:
        return None if repr(a) == repr(b) else "%s: %r against %r" % (path, a, b)
    key = (id(a), id(b))
    if key in seen:
        return None
    seen[key] = True
    if isinstance(a, (tuple, list)):
        if len(a) != len(b):
            return "%s: length %d against %d (%.150r / %.150r)" % (
                path, len(a), len(b), a, b)
        for i, (x, y) in enumerate(zip(_items(a), _items(b))):
            r = deep_eq(x, y, order, "%s[%d]" % (path, i), seen)
            if r:
                return r
        if isinstance(a, list) and ta is not list:
            return attrs_eq(a, b, order, path, seen)
        return None
    if isinstance(a, dict):
        ka, kb = list(dict.keys(a)), list(dict.keys(b))
        if len(ka) != len(kb):
            return "%s: %d keys against %d (%.150r / %.150r)" % (
                path, len(ka), len(kb), ka, kb)
        for i, (x, y) in enumerate(zip(ka, kb)):
            r = deep_eq(x, y, order, "%s.key%d" % (path, i), seen)
            if r:
                return r
            r = deep_eq(dict.__getitem__(a, x), dict.__getitem__(b, y), order,
                        "%s[%.40r]" % (path, x), seen)
            if r:
                return r
        if ta is not dict:
            return attrs_eq(a, b, order, path, seen)
        return None
    if ta in (set, frozenset):
        if len(a) != len(b):
            return "%s: set of %d against %d (%.150r / %.150r)" % (
                path, len(a), len(b), a, b)
        la = order.get(id(a)) if order is not None else None
        if la is None:
            la = list(a)
        lb = order.get(id(b)) if order is not None else None
        if lb is None:
            lb = list(b)
        if all(fixed_hash(x) for x in la):
            for i, (x, y) in enumerate(zip(la, lb)):
                r = deep_eq(x, y, order, "%s{%d}" % (path, i), seen)
                if r:
                    return r + "   [set order: %.120r against %.120r]" % (la, lb)
            return None
        # No order to hold to: the same members.
        if all(isinstance(x, str) for x in la):
            return None if a == b else "%s: sets differ: %.150r / %.150r" % (
                path, sorted(a), sorted(b))
        rest = list(lb)
        for x in la:
            for j, y in enumerate(rest):
                if deep_eq(x, y, order, path, dict(seen)) is None:
                    del rest[j]
                    break
            else:
                return "%s: a member with no match: %.100r" % (path, x)
        return None
    if ta is range:
        if a == b and (a.start, a.stop, a.step) == (b.start, b.stop, b.step):
            return None
        return "%s: %r against %r" % (path, a, b)
    if isinstance(a, (str, int)):
        base = str if isinstance(a, str) else int
        if base.__str__(a) != base.__str__(b):
            return "%s: %.100r against %.100r" % (path, a, b)
        return attrs_eq(a, b, order, path, seen)
    if isinstance(a, BaseException):
        return deep_eq(a.args, b.args, order, path + ".args", seen) \
            or attrs_eq(a, b, order, path, seen)
    if isinstance(a, type) or callable(a) and not hasattr(a, "__dict__"):
        return None if a is b or a == b else "%s: %r against %r" % (path, a, b)
    if hasattr(a, "pattern") and hasattr(a, "flags"):
        if (a.pattern, a.flags) == (b.pattern, b.flags):
            return None
        return "%s: patterns" % path
    return attrs_eq(a, b, order, path, seen)


def slot_names(t):
    names = []
    for k in t.__mro__:
        s = k.__dict__.get("__slots__", ())
        if isinstance(s, str):
            s = (s,)
        names.extend(n for n in s if n not in ("__dict__", "__weakref__"))
    return names


def attrs_eq(a, b, order, path, seen):
    absent = object()
    names = slot_names(type(a))
    da, db = getattr(a, "__dict__", None), getattr(b, "__dict__", None)
    if da is not None or db is not None:
        da, db = da or {}, db or {}
        for n in list(da) + [n for n in db if n not in da]:
            if n not in names:
                names.append(n)
    for n in names:
        if n.startswith("__"):
            continue
        try:
            x = object.__getattribute__(a, n)
        except AttributeError:
            x = absent
        try:
            y = object.__getattribute__(b, n)
        except AttributeError:
            y = absent
        if x is absent or y is absent:
            if x is not y:
                return "%s.%s: set on one side only" % (path, n)
            continue
        r = deep_eq(x, y, order, "%s.%s" % (path, n), seen)
        if r:
            return r
    return None
