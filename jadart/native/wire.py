"""Python values as bytes for the native engine, and back.

The engine is no CPython extension: it knows nothing of Python's objects, and what
crosses is a flat byte string (rt/rt_wire.cpp reads and writes the same form). A value
is a tag and its payload; every value but None, a bool and a small int is numbered as
it is first written, and a later mention of the same object is a reference to that
number, so two names for one object are still one object on the other side.

What has no form here (a generator, an object of a class the engine does not lay out)
raises `Unencodable`, and the caller leaves that piece to Python. Among the tables of
an image, which the engine keeps, such a thing may go as a mark instead: the engine
carries it from place to place, and gives up the function that asks anything of it.
"""
from __future__ import annotations

import array
import collections
import ctypes
import functools
import hashlib
import importlib
import operator
import re
import struct
import sys
import types

SMALL = 1 << 61             # a small int: -SMALL <= i < SMALL


class Unencodable(Exception):
    """A value the engine has no form for."""


# How the engine's kinds map to Python's builtin types, by the ids rt.h gives them.
BUILTIN_TIDS = {int: 0, type(None): 1, bool: 2, float: 4, str: 5, bytes: 6, tuple: 7,
                list: 8, dict: 9, set: 10, type: 37, frozenset: 38, object: 39}
EXC_TIDS = {}
for _i, _n in enumerate(
        "BaseException Exception TypeError ValueError KeyError IndexError "
        "AttributeError StopIteration RuntimeError RecursionError AssertionError "
        "NotImplementedError OverflowError ZeroDivisionError LookupError "
        "ArithmeticError NameError UnboundLocalError OSError UnicodeError".split()):
    EXC_TIDS[getattr(__builtins__, _n) if not isinstance(__builtins__, dict)
             else __builtins__[_n]] = 40 + _i
EXC_TIDS[struct.error] = 60
EXC_TIDS[UnicodeDecodeError] = 64
EXC_TIDS[UnicodeEncodeError] = 65
BUILTIN_TIDS[collections.defaultdict] = 66
BUILTIN_TIDS[collections.Counter] = 67
TID_TYPES = {v: k for k, v in BUILTIN_TIDS.items()}
TID_TYPES.update({v: k for k, v in EXC_TIDS.items()})


# ------------------------------------------------------------------ a set's table

class _SetObject(ctypes.Structure):
    _fields_ = [("ob_refcnt", ctypes.c_ssize_t), ("ob_type", ctypes.c_void_p),
                ("fill", ctypes.c_ssize_t), ("used", ctypes.c_ssize_t),
                ("mask", ctypes.c_ssize_t), ("table", ctypes.c_void_p),
                ("hash", ctypes.c_ssize_t), ("finger", ctypes.c_ssize_t)]


class _SetEntry(ctypes.Structure):
    _fields_ = [("key", ctypes.c_void_p), ("hash", ctypes.c_ssize_t)]


def set_table(s):
    """(mask, fill, finger, [(slot, key or DUMMY)]) of the set `s` as CPython holds
    it: the order a loop takes over a set of numbers is the order of its table, and
    the table is what its history made it."""
    so = _SetObject.from_address(id(s))
    mask = so.mask
    entries = (_SetEntry * (mask + 1)).from_address(so.table)
    out = []
    for i in range(mask + 1):
        e = entries[i]
        if not e.key:
            continue
        if e.hash == -1:
            out.append((i, DUMMY))
        else:
            out.append((i, ctypes.cast(e.key, ctypes.py_object).value))
    return mask, so.fill, so.finger, out


DUMMY = object()


#: The versions of CPython whose set was read against `set_table`, first and last.
#: The proof below follows pointers: on a later one that kept the size and moved a
#: field it could end the process where it should say no.
SET_LAYOUT_READ = ((3, 9), (3, 15))


def _set_table_works():
    """Whether this CPython lays a set out as `set_table` reads it."""
    try:
        if set.__basicsize__ != 200 or sys.implementation.name != "cpython" or \
                not SET_LAYOUT_READ[0] <= sys.version_info[:2] <= SET_LAYOUT_READ[1]:
            return False
        for probe in ({3, 1, 2}, frozenset(range(40)), {(1, 2), 7, -1}):
            mask, fill, finger, got = set_table(probe)
            keys = [k for _, k in got if k is not DUMMY]
            if len(keys) != len(probe) or set(keys) != set(probe) or fill != len(got):
                return False
            if [k for k in probe] != keys or mask + 1 < len(probe):
                return False
        s = set(range(20))
        for i in range(15):
            s.discard(i)
        mask, fill, finger, got = set_table(s)
        if sum(1 for _, k in got if k is DUMMY) + len(s) != fill:
            return False
        return True
    except Exception:
        return False


SET_TABLE = _set_table_works()


def source_digest(data: bytes) -> str:
    """What stands for the text of a module: the same for a checkout with CRLF line
    ends or a byte order mark, which Python reads as the same program."""
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    return hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest()


def seeded(x) -> bool:
    """Whether hash(x) is another number in the next run of CPython for sure: text is
    hashed with the seed of the run, and what has no __hash__ of its own by where it
    lies. No program can hang on where such a member is in a set. (None is hashed by
    where it lies too before 3.12, in a place that is the same from run to run on
    some systems: the engine is told its hash.)"""
    t = type(x)
    if t is str or t is bytes:
        return len(x) > 0
    return x is not None and t.__hash__ is object.__hash__


# ------------------------------------------------------------------ the program's map

class Schema:
    """What the engine's manifest says of the program, against the running Python."""

    def __init__(self, manifest):
        self.manifest = manifest
        self.by_class = {}          # class -> (tid, kind, slots)
        self.ahead = set()          # the tuple classes whose instances have attributes
        self.by_tid = {}
        self.exports = {}           # (module, qualname, line) -> index
        self.funcs = manifest["funcs"]
        self.builtins = set(manifest.get("builtins", ()))
        self.by_tid[39] = (object, "K_INST", [], False)
        self._fobj = {}
        for c in manifest["classes"]:
            try:
                cls = getattr(importlib.import_module(c["module"]), c["name"])
            except Exception:
                continue
            info = (c["tid"], c["kind"], c["slots"], c.get("exc", False))
            if c.get("ahead"):
                self.ahead.add(cls)
            self.by_class[cls] = info
            self.by_tid[c["tid"]] = (cls,) + info[1:]
        for i, (mod, qual, line) in enumerate(self.funcs):
            self.exports[(mod, qual, line)] = i
        # A function is known by its code: the module it was written in, its name and
        # its first line. (__module__ and __qualname__ are what functools.wraps
        # copies onto a wrapper.) Two of one name on one line are not told apart.
        self.by_code = self._by_code((i, mod, qual.rpartition(".")[2], line)
                                     for i, (mod, qual, line) in enumerate(self.funcs))
        nested = [(ent[0], tuple(ent[4]), tuple(ent[5]), ent[6])
                  for ent in manifest.get("nested", ())]
        self.nested = self._by_code(
            (info, ent[1], ent[2], ent[3])
            for info, ent in zip(nested, manifest.get("nested", ())))
        # Lambdas of one line: told apart by their parameters and the names in
        # their code, where the translator found those to differ.
        self.twins = {}
        for kind, ix, mod, name, line, params, names in manifest.get("twins", ()):
            what = ("f", ix) if kind == "f" else ("n", nested[ix])
            self.twins.setdefault((mod, name, line), {})[
                (tuple(params), frozenset(names))] = what
        #: Functions the state table itself places (a lambda written as a default):
        #: id -> (its number among the engine's functions, the function).
        self.placed = {}
        self.slot_sets = {}         # class -> the names it has a place for
        self.copied = {}            # class -> whether it says what a copy keeps
        self.outside = {}           # type -> whether no class of the program is in it
        #: What the engine keeps for good: the number of each object by its id, and
        #: the objects themselves in that order (held, so that no id comes back).
        self.kept = {}
        self.kept_objs = []

    @staticmethod
    def _by_code(rows):
        out, twice = {}, set()
        for what, mod, name, line in rows:
            key = (mod, name, line)
            if key in out:
                twice.add(key)
            out[key] = what
        for key in twice:
            del out[key]
        return out

    @staticmethod
    def code_key(fn):
        code = fn.__code__
        return (fn.__globals__.get("__name__"), code.co_name, code.co_firstlineno)

    def export_of(self, fn):
        if getattr(fn, "__code__", None) is None:
            return None
        return self.by_code.get(self.code_key(fn))

    def is_outside(self, t):
        """Whether `t` is a type of which the engine knows nothing at all: no class
        of the program is among its bases."""
        got = self.outside.get(t)
        if got is None:
            got = self.outside[t] = not any(k in self.by_class for k in t.__mro__)
        return got

    def function(self, i):
        """The Python function that export `i` was made from."""
        got = self._fobj.get(i)
        if got is None:
            mod, qual, line = self.funcs[i]
            obj = importlib.import_module(mod)
            for part in qual.split("."):
                obj = getattr(obj, part) if not isinstance(obj, type) else \
                    obj.__dict__[part]
                obj = getattr(obj, "__func__", obj)
            got = self._fobj[i] = obj
        return got


# ------------------------------------------------------------------ encoding

class Encoder:
    def __init__(self, schema, keeping=False):
        self.s = schema
        self.out = bytearray()
        if keeping:
            # Writing what the engine is to keep: the numbers go on from the last.
            self.memo, self.keep, self.kept = schema.kept, schema.kept_objs, None
        else:
            self.memo = {}
            self.keep = []          # so that no id is used twice while we write
            self.kept = schema.kept or None
        #: Whether what has no form goes as a mark the engine carries (the tables of
        #: an image) or stops the writing (the arguments of a call).
        self.carry = keeping
        self.carried = {}           # type name -> how many went as a mark

    def varint(self, v):
        out = self.out
        while v >= 0x80:
            out.append((v & 0x7f) | 0x80)
            v >>= 7
        out.append(v)

    def mark(self):
        return len(self.out), len(self.keep)

    def rollback(self, mark):
        n, k = mark
        del self.out[n:]
        for obj in self.keep[k:]:
            self.memo.pop(id(obj), None)
        del self.keep[k:]

    def number(self, obj):
        self.memo[id(obj)] = len(self.memo)
        self.keep.append(obj)

    def enc(self, x):
        out = self.out
        if x is None:
            out.append(0x4e)                    # N
            return
        if x is True:
            out.append(0x54)                    # T
            return
        if x is False:
            out.append(0x46)                    # F
            return
        t = type(x)
        if t is int and -SMALL <= x < SMALL:
            out.append(0x69)                    # i
            self.varint((x << 1) ^ (x >> 63) if x >= 0 else ((-x - 1) << 1) | 1)
            return
        got = self.memo.get(id(x))
        if got is not None:
            out.append(0x72)                    # r
            self.varint(got)
            return
        if self.kept is not None:
            got = self.kept.get(id(x))
            if got is not None:
                out.append(0x6b)                # k: one the engine keeps
                self.varint(got)
                return
        self.number(x)
        if t is str:
            data = x.encode("utf-8", "surrogatepass")
            out.append(0x73)
            self.varint(len(data))
            out += data
        elif t is tuple:
            out.append(0x74)
            self.varint(len(x))
            for y in x:
                self.enc(y)
        elif t is list:
            out.append(0x6c)
            self.varint(len(x))
            for y in x:
                self.enc(y)
        elif t is dict:
            out.append(0x64)
            self.varint(len(x))
            for k, v in x.items():
                self.enc(k)
                self.enc(v)
        elif t is set or t is frozenset:
            self.enc_set(x, t is frozenset)
        elif t is int:
            data = str(x).encode()
            out.append(0x49)
            self.varint(len(data))
            out += data
        elif t is float:
            out.append(0x66)
            out += struct.pack("<d", x)
        elif t is bytes:
            out.append(0x62)
            self.varint(len(x))
            out += x
        elif t is range:
            if x.step == 0 or not all(-SMALL <= v < SMALL
                                      for v in (x.start, x.stop, x.step)):
                raise Unencodable("a range the engine does not hold")
            out.append(0x67)
            self.enc(x.start)
            self.enc(x.stop)
            self.enc(x.step)
        else:
            self.enc_other(x, t)

    def enc_set(self, x, frozen):
        out = self.out
        # The table itself goes where its layout can show: several members, or a
        # table that members have left (what they leave behind decides where the
        # next ones go). Each member goes with its hash, and the engine follows the
        # table where it hashes every member to the same number: then the order of
        # the set is the same in every run, and the program may hang on it. A set
        # with a member that is hashed anew in each run is in no order to keep.
        table = None
        if not any(seeded(y) for y in x):
            if SET_TABLE:
                table = set_table(x)
                if len(x) < 2 and table[1] == len(x):
                    table = None
            elif len(x) >= 2:
                raise Unencodable("a set whose order may count, on a Python whose "
                                  "sets cannot be read")
        if table is None:
            out.append(0x5a if frozen else 0x53)
            self.varint(len(x))
            for y in x:
                self.enc(y)
            return
        mask, fill, finger, entries = table
        out.append(0x58)                        # X
        out.append(1 if frozen else 0)
        self.varint(mask)
        self.varint(fill)
        self.varint(len(entries))
        self.varint(finger)
        for slot, key in entries:
            self.varint(slot)
            if key is DUMMY:
                out.append(0x44)
            else:
                self.enc(key)
                out += hash(key).to_bytes(8, "little", signed=True)

    def enc_slots(self, x, slots, exc):
        t = type(x)
        how = self.s.copied.get(t)
        if how is None:
            how = self.s.copied[t] = next(
                (name for name in ("handed", "__getstate__")
                 if any(name in vars(k) for k in t.__mro__ if k is not object)), "")
        if how:
            # What the class says a copy starts with, the engine's (`handed`) or any
            # (cache.py writes that one): an answer it keyed by id(), or worked out for
            # one command, is not in it.
            d = getattr(x, how)()
            if type(d) is not dict:
                raise Unencodable("a %s whose state is no dict" % t.__name__)
        else:
            d = getattr(x, "__dict__", None)
        extra = None
        if d:
            known = self.s.slot_sets.get(t)
            if known is None:
                known = self.s.slot_sets[t] = frozenset(slots)
            for name in d:
                if name not in known:
                    if "__jd_extra__" not in known:
                        raise Unencodable("an attribute the engine has no place for: "
                                          "%s.%s" % (t.__name__, name))
                    if extra is None:
                        extra = {}
                    extra[name] = d[name]
        self.varint(len(slots))
        for name in slots:
            if exc and name == "args":
                self.enc(x.args)
                continue
            if name == "__jd_extra__":
                # What Python keeps in the instance's dict under a name no slot is for.
                if extra is None:
                    self.out.append(0x55)
                else:
                    self.enc(extra)
                continue
            if d is not None and name in d:
                self.enc(d[name])
                continue
            desc = getattr(t, name, None)
            if type(desc) is types.MemberDescriptorType:
                try:
                    v = desc.__get__(x, t)
                except AttributeError:
                    self.out.append(0x55)       # U: not set
                    continue
                self.enc(v)
            else:
                self.out.append(0x55)

    def enc_other(self, x, t):
        out = self.out
        info = self.s.by_class.get(t)
        if info is not None:
            tid, kind, slots, exc = info
            out.append(0x4f)                    # O
            self.varint(tid)
            if kind == "K_INST":
                out.append(0x6f)
                self.enc_slots(x, slots, exc)
            elif kind == "K_DICT":
                out.append(0x64)
                self.varint(len(x))
                for k in dict.keys(x):
                    self.enc(k)
                    self.enc(dict.__getitem__(x, k))
                self.enc_slots(x, slots, False)
            elif kind == "K_LIST":
                out.append(0x6c)
                self.varint(len(x))
                for y in list.__iter__(x):
                    self.enc(y)
                self.enc_slots(x, slots, False)
            elif kind == "K_TUPLE":
                out.append(0x74)
                self.varint(len(x))
                for y in tuple.__iter__(x):
                    self.enc(y)
                if t in self.s.ahead:
                    self.enc_slots(x, slots, False)
                elif getattr(x, "__dict__", None):
                    raise Unencodable("an attribute the engine has no place for: %s.%s"
                                      % (t.__name__, next(iter(x.__dict__))))
            elif kind == "K_STRSUB":
                out.append(0x77)
                self.enc(str.__getitem__(x, slice(None)))
                self.enc_slots(x, slots, False)
            elif kind == "K_INTSUB":
                out.append(0x77)
                self.enc(int.__int__(x))
                self.enc_slots(x, slots, False)
            else:
                raise Unencodable("a class of kind " + kind)
            return
        if isinstance(x, type):
            info = self.s.by_class.get(x)
            tid = info[0] if info is not None else BUILTIN_TIDS.get(x)
            if tid is None:
                tid = EXC_TIDS.get(x)
            if tid is None:
                raise Unencodable("the class %s" % x.__name__)
            out.append(0x43)                    # C
            self.varint(tid)
            return
        if t is types.FunctionType:
            self.enc_function(x)
            return
        if t is types.MethodType:
            out.append(0x6d)                    # m: a method bound to its object
            self.enc(x.__self__)
            self.enc(x.__func__)
            return
        if t is types.CellType:
            out.append(0x65)                    # e
            try:
                v = x.cell_contents
            except ValueError:
                out.append(0x55)
            else:
                self.enc(v)
            return
        if t is array.array:
            if x.typecode not in "bBhHiIlLqQ":
                raise Unencodable("an array of " + x.typecode)
            data = x.tobytes()
            out.append(0x61)                    # a
            out.append(ord(x.typecode))
            self.varint(x.itemsize)
            self.varint(len(data))
            out += data
            return
        if t is memoryview:
            self.enc_view(x)
            return
        if t is struct.Struct:
            out.append(0x75)                    # u
            self.enc(x.format)
            return
        if t is collections.defaultdict or t is collections.Counter:
            if t is collections.Counter:
                if x.__dict__:
                    raise Unencodable("a Counter with attributes of its own")
                out.append(0x6e)                # n
            else:
                out.append(0x6a)                # j: what makes its values, then it
                self.enc(x.default_factory)
            self.varint(len(x))
            for k in dict.keys(x):
                self.enc(k)
                self.enc(dict.__getitem__(x, k))
            return
        if t is functools.partial:
            if x.__dict__:
                raise Unencodable("a partial with attributes of its own")
            out.append(0x70)                    # p
            self.enc(x.func)
            self.enc(x.args)
            if x.keywords:
                self.enc(x.keywords)
            else:
                out.append(0x55)
            return
        if t.__name__ == "Cs" and t.__module__ == "capstone":
            # The decoder is capstone's own, in this very process: its handle.
            out.append(0x79)                    # y
            self.varint(x.csh.value)
            return
        if t is _LRU:
            i = self.s.export_of(x.__wrapped__)
            if i is None:
                raise Unencodable("a cached function the engine does not have")
            out.append(0x47)
            self.varint(i)
            return
        if t is _PATTERN:
            out.append(0x50)                    # P
            self.enc(x.pattern)
            self.enc(int(x.flags))
            return
        if isinstance(x, types.BuiltinFunctionType) or t is _METHOD_WRAPPER:
            owner = getattr(x, "__self__", None)
            if owner is not None and not isinstance(owner, (types.ModuleType, type)):
                out.append(0x4d)                # M: a builtin method bound to a value
                self.enc(owner)
                self.enc(x.__name__)
                return
            name = x.__name__
            if getattr(x, "__module__", None) not in (None, "builtins"):
                name = x.__module__ + "." + name
            if isinstance(owner, type) or name not in self.s.builtins:
                raise Unencodable("the builtin %s" % name)
            out.append(0x42)                    # B: a builtin by name
            self.enc(name)
            return
        if t is object:
            out.append(0x4f)
            self.varint(39)
            out.append(0x6f)
            self.varint(0)
            return
        if t is operator.attrgetter or t is operator.itemgetter:
            args = x.__reduce__()[1]
            if len(args) != 1 or (t is operator.attrgetter and "." in args[0]):
                raise Unencodable("a getter of several things")
            out.append(0x41 if t is operator.attrgetter else 0x48)
            self.enc(args[0])
            return
        if isinstance(x, BaseException):
            tid = EXC_TIDS.get(t)
            if tid is not None:
                out.append(0x45)                # E
                self.varint(tid)
                self.enc(x.args)
                return
        if self.carry and self.s.is_outside(t):
            name = "%s.%s" % (t.__module__, t.__qualname__)
            self.carried[name] = self.carried.get(name, 0) + 1
            out.append(0x71)                    # q
            return
        raise Unencodable("a value of type %s.%s" % (t.__module__, t.__qualname__))

    def enc_function(self, x):
        out = self.out
        key = self.s.code_key(x)
        attrs = x.__dict__
        i = self.s.by_code.get(key)
        info = self.s.nested.get(key)
        if i is None and info is None:
            placed = self.s.placed.get(id(x))
            if placed is not None:
                i = placed[0]
            else:
                code = x.__code__
                n = code.co_argcount + code.co_kwonlyargcount \
                    + bool(code.co_flags & 4) + bool(code.co_flags & 8)
                kind, what = self.s.twins.get(key, {}).get(
                    (code.co_varnames[:n], frozenset(code.co_names)), (None, None))
                if kind == "f":
                    i = what
                elif kind == "n":
                    info = what
        if i is not None and not x.__closure__:
            if not attrs:
                out.append(0x47)                # G: a function of the program
                self.varint(i)
            else:
                out.append(0x68)                # h: and what was set on it
                self.varint(i)
                self.enc(attrs)
            return
        if info is None:
            raise Unencodable("a function the engine does not have: %s.%s"
                              % (x.__module__, x.__qualname__))
        # One made while the program ran: its code by number, then its defaults, the
        # cells it closes over in the engine's order, and what was set on it.
        ix, free, kwonly, ndefaults = info
        dflt = x.__defaults__ or ()
        kwd = x.__kwdefaults__ or {}
        names = x.__code__.co_freevars
        if len(dflt) != ndefaults or any(n not in kwonly for n in kwd) or \
                any(n not in names for n in free):
            raise Unencodable("a function that is not as the source has it: %s.%s"
                              % (x.__module__, x.__qualname__))
        out.append(0x63)                        # c
        self.varint(ix)
        self.varint(len(free))
        if not dflt and not kwd:
            self.varint(0)
        else:
            self.varint(ndefaults + len(kwonly))
            for v in dflt:
                self.enc(v)
            for n in kwonly:
                if n in kwd:
                    self.enc(kwd[n])
                else:
                    out.append(0x55)
        for n in free:
            self.enc(x.__closure__[names.index(n)])
        if attrs:
            self.enc(attrs)
        else:
            out.append(0x55)

    def enc_view(self, x):
        """A memoryview: the engine reads through one, and only over bytes that
        nothing can change."""
        base = x.obj
        if type(base) is not bytes or x.ndim != 1 or not x.contiguous or \
                x.format not in tuple("bBhHiIlLqQ"):
            raise Unencodable("a memoryview the engine does not hold")
        if x.nbytes > len(base) or x.tobytes() != base[:x.nbytes]:
            # Not from the start of its bytes: a copy of what it shows is as good,
            # since neither can change.
            base = x.tobytes()
        out = self.out
        out.append(0x76)                        # v
        out.append(ord(x.format))
        self.varint(x.itemsize)
        self.enc(base)
        self.varint(0)
        self.varint(x.nbytes // x.itemsize)


_LRU = type(functools.lru_cache(lambda: 0))
_PATTERN = type(re.compile(""))
_METHOD_WRAPPER = type({}.__len__)


def encode(schema, value) -> bytes:
    e = Encoder(schema)
    e.enc(value)
    return bytes(e.out)


def keep(schema, value):
    """The wire form of `value` for the engine to keep, and what in it went as a
    mark the engine only carries ({type name: count}). Every object written is
    numbered for good: a later call names it by that number. If the writing stops
    (Unencodable), nothing is numbered."""
    e = Encoder(schema, keeping=True)
    mark = e.mark()
    try:
        e.enc(value)
    except BaseException:
        e.rollback(mark)
        raise
    return bytes(e.out), e.carried


# ------------------------------------------------------------------ decoding

class Decoder:
    def __init__(self, schema, data):
        self.s = schema
        self.d = data
        self.i = 0
        self.memo = []
        self.set_order = {}         # id(set) -> its items in the engine's order

    def varint(self):
        d = self.d
        v = shift = 0
        while True:
            b = d[self.i]
            self.i += 1
            v |= (b & 0x7f) << shift
            if not b & 0x80:
                return v
            shift += 7

    def slots(self, obj, slots, exc=False):
        n = self.varint()
        if n != len(slots):
            raise ValueError("a layout the engine and Python do not share")
        for name in slots:
            if self.d[self.i] == 0x55:
                self.i += 1
                continue
            v = self.dec()
            if exc and name == "args":
                obj.args = v
            elif name == "__jd_extra__":
                obj.__dict__.update(v)
            else:
                object.__setattr__(obj, name, v)

    def dec(self):
        tag = self.d[self.i]
        self.i += 1
        if tag == 0x4e:
            return None
        if tag == 0x54:
            return True
        if tag == 0x46:
            return False
        if tag == 0x69:
            u = self.varint()
            return (u >> 1) ^ -(u & 1)
        if tag == 0x72:
            v = self.memo[self.varint()]
            if v is _PENDING:
                raise ValueError("a tuple that holds itself")
            return v
        if tag == 0x6b:
            return self.s.kept_objs[self.varint()]
        tid = 0
        if tag == 0x4f:
            tid = self.varint()
            tag = self.d[self.i]
            self.i += 1
        slot = len(self.memo)
        self.memo.append(_PENDING)
        v = self.dec_obj(tag, tid, slot)
        self.memo[slot] = v
        return v

    def take(self, n):
        v = self.d[self.i:self.i + n]
        self.i += n
        return v

    def dec_obj(self, tag, tid, slot):
        memo = self.memo
        cls = kind = slots = None
        if tid:
            cls, kind, slots, exc = self.s.by_tid[tid]
        if tag == 0x73:
            return bytes(self.take(self.varint())).decode("utf-8", "surrogatepass")
        if tag == 0x74:
            n = self.varint()
            items = [self.dec() for _ in range(n)]
            if cls is None:
                return tuple(items)
            v = tuple.__new__(cls, items)
            if cls in self.s.ahead:
                self.slots(v, slots)
            return v
        if tag == 0x6c:
            v = memo[slot] = [] if cls is None else cls.__new__(cls)
            for _ in range(self.varint()):
                list.append(v, self.dec())
            if cls is not None:
                self.slots(v, slots)
            return v
        if tag == 0x64:
            v = memo[slot] = {} if cls is None else cls.__new__(cls)
            for _ in range(self.varint()):
                k = self.dec()
                dict.__setitem__(v, k, self.dec())
            if cls is not None:
                self.slots(v, slots)
            return v
        if tag == 0x6a or tag == 0x6e:
            if tag == 0x6a:
                v = memo[slot] = collections.defaultdict()
                v.default_factory = self.dec()
            else:
                v = memo[slot] = collections.Counter()
            for _ in range(self.varint()):
                k = self.dec()
                dict.__setitem__(v, k, self.dec())
            return v
        if tag == 0x53 or tag == 0x5a:
            n = self.varint()
            items = [self.dec() for _ in range(n)]
            v = set(items) if tag == 0x53 else frozenset(items)
            self.set_order[id(v)] = items
            return v
        if tag == 0x58:
            # A set with its table, from the engine or as this module wrote it. The
            # set Python makes of the members has a table of its own making. Where
            # the engine hashed every member as Python does, the program may hang on
            # the order, now or after the next member is added: the two tables have
            # to be one, or the answer is not Python's.
            frozen = self.d[self.i]
            self.i += 1
            mask, fill, n, finger = (self.varint(), self.varint(), self.varint(),
                                     self.varint())
            table, items, same = [], [], True
            for _ in range(n):
                at = self.varint()
                if self.d[self.i] == 0x44:
                    self.i += 1
                    table.append((at, DUMMY))
                    continue
                k = self.dec()
                h = int.from_bytes(self.take(8), "little", signed=True)
                table.append((at, k))
                items.append(k)
                same = same and hash(k) == h
            v = frozenset(items) if frozen else set(items)
            self.set_order[id(v)] = items
            if same and (len(items) >= 2 or fill != len(items)):
                if not SET_TABLE:
                    raise ValueError("a set whose order may count, on a Python whose "
                                     "sets cannot be made to order")
                mine = set_table(v)
                if (mine[:3] != (mask, fill, finger) or len(mine[3]) != len(table)
                        or any(a != b or p is not q
                               for (a, p), (b, q) in zip(mine[3], table))):
                    raise ValueError("a set whose table Python does not make from "
                                     "its members")
            return v
        if tag == 0x50:
            return re.compile(self.dec(), self.dec())
        if tag == 0x4d:
            owner = self.dec()
            return getattr(owner, self.dec())
        if tag == 0x42:
            name = self.dec()
            mod, _, attr = name.rpartition(".")
            return getattr(importlib.import_module(mod or "builtins"), attr)
        if tag == 0x41:
            return operator.attrgetter(self.dec())
        if tag == 0x48:
            return operator.itemgetter(self.dec())
        if tag == 0x49:
            return int(bytes(self.take(self.varint())))
        if tag == 0x66:
            return struct.unpack("<d", bytes(self.take(8)))[0]
        if tag == 0x62:
            return bytes(self.take(self.varint()))
        if tag == 0x6f:
            v = memo[slot] = object() if cls is object else cls.__new__(cls)
            self.slots(v, slots, exc)
            return v
        if tag == 0x77:
            inner = self.dec()
            base = str if kind == "K_STRSUB" else int
            v = memo[slot] = base.__new__(cls, inner)
            self.slots(v, slots)
            return v
        if tag == 0x67:
            return range(self.dec(), self.dec(), self.dec())
        if tag == 0x43:
            t = self.varint()
            if t in self.s.by_tid:
                return self.s.by_tid[t][0]
            return TID_TYPES[t]
        if tag == 0x47:
            return self.s.function(self.varint())
        if tag == 0x45:
            t = self.varint()
            args = self.dec()
            return TID_TYPES[t](*args)
        raise ValueError("an unknown tag from the engine: %r" % chr(tag))


_PENDING = object()


def decode(schema, data):
    d = Decoder(schema, data)
    return d.dec(), d


# ------------------------------------------------------------------ the state

def function_named(module, qualname):
    """The plain function behind `module.qualname`, through the wrappers a decorator
    the translator knows puts around it; None if it is not there as expected."""
    obj = module
    for part in qualname.split("."):
        if isinstance(obj, type):
            obj = obj.__dict__.get(part)
        else:
            obj = getattr(obj, part, None)
        if obj is None:
            return None
    if isinstance(obj, (staticmethod, classmethod)):
        obj = obj.__func__
    if isinstance(obj, property):
        obj = obj.fget
    if type(obj) is _LRU:
        obj = obj.__wrapped__
    return obj if type(obj) is types.FunctionType else None


def written_at(fn, line):
    """`fn`, or the function under its wrappers (functools.wraps) whose code starts
    at `line`: a decorator the translator does not know leaves the name standing for
    a wrapper, and the defaults are those of the function as written."""
    for _ in range(16):
        if fn is None or line == -1 or fn.__code__.co_firstlineno == line:
            return fn
        fn = getattr(fn, "__wrapped__", None)
        if type(fn) is _LRU:
            fn = fn.__wrapped__
        if type(fn) is not types.FunctionType:
            return None
    return None


def placed_lambda(schema, name):
    """The lambda the state table has placed under the engine's number in `name`
    ("<lambda>#N"), or None."""
    try:
        want = int(name.partition("#")[2])
    except ValueError:
        return None
    for number, fn in schema.placed.values():
        if number == want:
            return fn
    return None


#: What `held` answers where the program has nothing in a row's place.
ABSENT = object()


def held(schema, ent):
    """What the running program holds, now, in the place the row `ent` of the
    manifest's `state` names: a global, a value of a class, the default of a field
    or of a parameter. ABSENT where there is none."""
    import dataclasses

    kind = ent[0]
    mod = sys.modules.get(ent[1])
    if mod is None:
        mod = importlib.import_module(ent[1])
    if kind == "g":
        return mod.__dict__.get(ent[2], ABSENT)
    if kind == "c":
        return getattr(mod, ent[2]).__dict__.get(ent[3], ABSENT)
    if kind == "f":
        f = getattr(mod, ent[2]).__dataclass_fields__[ent[3]]
        value = f.default if ent[4] == "value" else f.default_factory
        return ABSENT if value is dataclasses.MISSING else value
    if kind == "n":
        return getattr(mod, ent[2])._field_defaults.get(ent[3], ABSENT)
    if ent[2].startswith("<lambda>"):
        fn = placed_lambda(schema, ent[2])
    else:
        fn = written_at(function_named(mod, ent[2]), ent[4])
    if kind == "d":
        if fn is not None and fn.__defaults__ is not None and \
                ent[4] in (-1, fn.__code__.co_firstlineno) and \
                ent[3] < len(fn.__defaults__):
            return fn.__defaults__[ent[3]]
    elif ent[5] and fn is not None and fn.__code__.co_firstlineno == ent[4] and \
            fn.__kwdefaults__:
        return fn.__kwdefaults__.get(ent[3], ABSENT)
    return ABSENT


def state(schema, sent=None):
    """The wire form of what the engine reads off Python: for each entry of the
    manifest's `state`, the value this process holds, or a mark that it has none the
    engine can take. Returns the bytes and why each mark was written. `sent`, a
    dict, is given the object written for each entry, by its index (check.py holds
    the program against them later)."""
    # Numbered with what the engine keeps: an object of the program's state that a
    # table holds too, or an argument, is then the one object in the engine that it
    # is in Python, and `is` between the two has Python's answer.
    e = Encoder(schema, keeping=True)
    e.carry = False
    missing = {}
    entries = schema.manifest["state"]
    e.number(entries)                   # the list itself is value 0
    e.out.append(0x6c)
    e.varint(len(entries))
    askers = {tuple(a) for a in schema.manifest.get("askers", ())}
    for i, ent in enumerate(entries):
        kind, modname = ent[0], ent[1]
        asker = kind == "g" and (modname, ent[2]) in askers
        if kind == "k" and not ent[5]:
            e.out.append(0x55)          # a parameter with no default
            continue
        try:
            # What the asker keeps for itself is None here: translate.ASKERS.
            value = None if asker else held(schema, ent)
        except Exception as err:
            missing[i] = "%s: %s" % (type(err).__name__, err)
            value = ABSENT
        if value is ABSENT:
            e.out.append(0x55)
            missing.setdefault(i, "not there")
            continue
        if kind in "dk" and len(ent) > (5 if kind == "d" else 6) and \
                type(value) is types.FunctionType:
            # A lambda written as this default: the row says which of the engine's
            # functions it is, and its line.
            code = value.__code__
            if code.co_name == "<lambda>" and code.co_firstlineno == ent[-1] and \
                    value.__globals__.get("__name__") == modname and \
                    not value.__closure__ and not value.__dict__:
                schema.placed[id(value)] = (ent[-2], value)
        mark = e.mark()
        try:
            e.enc(value)
        except (Unencodable, RecursionError) as err:
            e.rollback(mark)
            e.out.append(0x55)
            missing[i] = str(err) or type(err).__name__
        else:
            if sent is not None and not asker:
                sent[i] = value
    return bytes(e.out), missing
