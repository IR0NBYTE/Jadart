"""The running program held against what the engine was made from.

The translator reads in the source what a name of a module or of a class stands for,
and the generated code relies on it: a call of `f` is a call of that definition, a
method is the one the body of its class wrote. The running program can say otherwise,
in ways no reading of the source shows: a name bound again from somewhere else, a
method put in another's place, a second name taken away again, an attribute stored on
a function, a setting changed after the engine took the program's state. The engine
would then answer for a program that is not the one running.

`differs` finds the first such thing in the program's code and `state` in what its
modules hold. Whoever is about to ask the engine looks here first, and lifts in
Python where there is one (lifts.start).
"""
from __future__ import annotations

import functools
import sys
import types

_LRU = type(functools.lru_cache(lambda: 0))
_ABSENT = object()


def _is_def(fn, mod, name, line):
    """Whether `fn` is the function the source of `mod` defines as `name` on `line`
    (where a code object counts from: its first decorator)."""
    if type(fn) is not types.FunctionType:
        return False
    code = fn.__code__
    return code.co_name == name and code.co_firstlineno == line and \
        fn.__globals__.get("__name__") == mod


def _library(qual):
    """What the dotted name `qual` stands for outside the program: the longest module
    of it that is loaded, then attributes."""
    parts = qual.split(".")
    for n in range(len(parts), 0, -1):
        obj = sys.modules.get(".".join(parts[:n]))
        if obj is not None:
            for part in parts[n:]:
                obj = getattr(obj, part)
            return obj
    raise LookupError(qual)


def _under(name, value):
    """The function a class holds under `name`, whatever wraps it there."""
    if type(value) in (staticmethod, classmethod):
        return value.__func__
    if type(value) is property:
        return value.fget
    if type(value) is functools.cached_property:
        return value.func
    return value


def _bound(row, mods):
    """(whether the name of `row` is bound as the source binds it, the function it
    stands for where it is one)."""
    m, name, kind = row[0], row[1], row[2]
    mod = mods.get(m)
    have = vars(mod).get(name, _ABSENT) if mod is not None else _ABSENT
    if kind == "def":
        return _is_def(have, m, name, row[3]), have
    if kind == "cache":
        fn = getattr(have, "__wrapped__", None)
        return type(have) is _LRU and _is_def(fn, m, name, row[3]), fn
    if kind == "ctxmgr":
        fn = getattr(have, "__wrapped__", None)
        return (type(have) is types.FunctionType
                and have.__globals__.get("__name__") == "contextlib"
                and _is_def(fn, m, name, row[3])), fn
    if kind == "class":
        return (isinstance(have, type) and have.__module__ == m
                and have.__qualname__ == name), None
    if kind == "is":
        other = mods.get(row[3])
        return (have is not _ABSENT and other is not None
                and have is vars(other).get(row[4], _ABSENT)), None
    if kind == "module":
        # The module of that name, or, of `import a.b`, the package it is in.
        return (type(have) is types.ModuleType
                and (have is mods.get(row[3]) or have.__name__ == row[3]
                     or row[3].startswith(have.__name__ + "."))), None
    try:                                    # "lib"
        return have is _library(row[3]), None
    except (LookupError, AttributeError):
        return True, None                   # not to be found by its name: not held


def differs(manifest, stored, gather=None):
    """What of the program's code is not as the engine has it, as text; None where
    nothing is: the names of its modules, the methods of its classes, what is
    stored on its functions.

    `stored` maps id(function) to (the function, what its __dict__ held when the
    engine was told). With `gather`, a list, every function the manifest names is
    appended to it and nothing is said: the engine is being told."""
    mods = sys.modules
    telling = gather is not None
    fns = gather if telling else []
    for row in manifest.get("bound", ()):
        ok, fn = _bound(row, mods)
        if ok:
            if fn is not None:
                fns.append(fn)
        elif not telling:
            return "%s.%s is not what the source of the module makes it" % (
                row[0], row[1])
    files = {getattr(mods.get(m), "__file__", None) for m in manifest["modules"]}
    files.discard(None)
    for m, cname, defs, known in manifest.get("shapes", ()):
        mod = mods.get(m)
        cls = vars(mod).get(cname) if mod is not None else None
        if not (isinstance(cls, type) and cls.__module__ == m
                and cls.__qualname__ == cname):
            if telling:
                continue
            return "%s.%s is not the class the source of the module defines" % (
                m, cname)
        own = cls.__dict__
        for name, (kind, dmod, dname, line) in defs.items():
            value = own.get(name)
            if kind == "def":
                # Python wraps three special methods by itself.
                ok = type(value) in (types.FunctionType, _IMPLICIT.get(name))
            else:
                ok = type(value) is _WRAPS[kind]
            fn = _under(name, value)
            if ok and _is_def(fn, dmod, dname, line):
                fns.append(fn)
            elif not telling:
                return "%s.%s.%s is not what the body of the class makes it" % (
                    m, cname, name)
        if telling:
            continue
        for name, value in own.items():
            if name in defs or name in known:
                continue
            fn = _under(name, value)
            if type(fn) is types.FunctionType and fn.__code__.co_filename in files:
                return "%s.%s.%s is a function the class was given outside its " \
                    "body" % (m, cname, name)
    if telling:
        return None
    for fn in fns:
        had = stored.get(id(fn))
        now = fn.__dict__
        if had is None:
            same = not now
        else:
            same = len(now) == len(had[1]) and \
                all(_unchanged(now.get(k, _ABSENT), (None, v))
                    for k, v in had[1].items())
        if not same:
            return "what is stored on the function %s.%s changed since the engine " \
                "took the program" % (fn.__module__, fn.__qualname__)
    return None


_SCALARS = (int, float, str, bytes, bool, type(None))
_SEQS = (list, tuple)
_SETS = (set, frozenset)


def _typed(v):
    return (type(v), v)


def _kept(v, inner, top=True, left=8):
    """What the table `v` holds, kept apart from it: (its type, its items kept the
    same way), or (None, the object) for what is no table. A list, dict or set
    inside another is looked into only with `inner`: without it the program takes
    items out of the table, and may change one it took, which is then none of the
    loader's business."""
    t = type(v)
    if left and (top or inner or t in (tuple, frozenset)):
        if t in _SEQS:
            return t, [_kept(x, inner, False, left - 1) for x in v]
        if t is dict:
            return t, [(_kept(k, inner, False, left - 1),
                        _kept(x, inner, False, left - 1)) for k, x in v.items()]
        if t in _SETS:
            return t, frozenset(map(_typed, v))
    return None, v


def _unchanged(v, kept):
    """Whether `v` holds what `kept` (_kept) says it held."""
    t, had = kept
    if t is None:
        if type(had) is float:
            # By what it prints: 0.0 is not -0.0. A NaN is equal to nothing, and is
            # found in a table only as the object it is.
            return type(v) is float and \
                (repr(v) == repr(had) if had == had else v is had)
        if type(had) in _SCALARS:
            # Two numbers or texts that say the same are the same setting.
            return type(v) is type(had) and v == had
        return v is had
    if type(v) is not t or len(v) != len(had):
        return False
    if t in _SEQS:
        return all(_unchanged(x, k) for x, k in zip(v, had))
    if t is dict:
        return all(_unchanged(k, kk) and _unchanged(x, kx)
                   for (k, x), (kk, kx) in zip(v.items(), had))
    return frozenset(map(_typed, v)) == had


def tables(manifest, sent):
    """For the rows of the state that hold a table nothing in the program changes in
    place (manifest "settled"): what each holds, kept for `state` to look at again.
    The tables inside one the program takes items out of, or hands on, are left
    out."""
    items = set(manifest.get("items", ()))
    return {i: _kept(sent[i], i not in items)
            for i in manifest.get("settled", ()) if i in sent
            and type(sent[i]) in (list, dict, set, frozenset, tuple)}


def state(schema, sent, kept):
    """What of the program's state is not what the engine was given, as text; None
    where nothing is. `sent` maps the index of a row of the manifest's `state` to
    the object the engine was given for it, `kept` (tables) the rows whose items
    are held too. A number or a text counts by what it says, anything else by
    being the same object."""
    from . import wire
    rows = schema.manifest["state"]
    for i, was in sent.items():
        ent = rows[i]
        try:
            now = wire.held(schema, ent)
        except Exception:
            now = _ABSENT
        if not _unchanged(now, (None, was)):
            return "%s is not what it was when the engine took the program's " \
                "state" % ".".join(str(part) for part in ent[1:4])
        if i in kept and not _unchanged(now, kept[i]):
            return "%s does not hold what it held when the engine took the " \
                "program's state" % ".".join(str(part) for part in ent[1:4])
    return None


_WRAPS = {"static": staticmethod, "classmethod": classmethod, "property": property,
          "cachedprop": functools.cached_property}
_IMPLICIT = {"__new__": staticmethod, "__init_subclass__": classmethod,
             "__class_getitem__": classmethod}
