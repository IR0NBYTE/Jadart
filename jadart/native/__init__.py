"""The optional native engine: Jadart's lifter as machine code.

`translate.py` writes C++ from the Python source and `rt/` is the runtime under it. The
engine is a shared library found at run time and loaded through ctypes; without it, or
with JADART_NATIVE=0, everything runs in Python as before. Whatever the engine cannot
do exactly as CPython would, it gives up, and Python does that piece.
"""
from __future__ import annotations

import hashlib
import importlib
import json
import os
import sys

from . import check, wire

try:
    import ctypes
except ImportError:             # a Python built without it has no engine, and no error
    ctypes = None

OK, RAISED, REFUSED, BROKEN = 0, 1, 2, 3

#: A level of the engine (rt/rt.h: Frame) costs CPython at most this many units of
#: its recursion limit, in the version that counts the most: 3.9 and 3.10 count the
#: builtin under way and a level of str() or == besides the frame.
UNITS_A_LEVEL = 3
#: Units kept back: for what the engine does in one step where the standard library
#: nests calls of its own (a copy, an enum looked up, an isinstance of an abstract
#: class), and for the builtins under way in the caller that no measure shows.
MARGIN = 64
#: The most levels in any case, however high the limit was set.
DEEPEST = 320
#: Bytes of the stack that the walks of the start leave untouched: Python 3.12 and
#: 3.13 count their own depth in C and never look at the stack itself.
STACK_FLOOR = 512 << 10
#: A seal is a line of JSON; a longer file is not one.
SEAL_MOST = 4096


def _units_left(most):
    """How many more calls deep Python lets the caller go, `most` at most. Found by
    going there, as serve.headroom does: what counts besides frames differs with the
    version, and only Python knows what its caller has under way."""
    def down(n):
        if n >= most:
            return n
        try:
            return down(n + 1)
        except RecursionError:
            return n
    return down(0)


def _frames():
    frame, n = sys._getframe(1), 0
    while frame is not None:
        n += 1
        frame = frame.f_back
    return n


class _NoRoom(Exception):
    """The stack would not hold the walk that was being tried."""


def _nested(inner, n):
    for _ in range(n):
        inner = (inner,)
    return inner


def _follows(levels, left):
    """Whether this Python goes as deep as `levels` levels of the engine may cost
    it, in a walk over nested data and in calls a builtin makes, and the bytes of
    stack the deeper of the two took. From Python 3.12 these have a limit apart from
    the recursion limit (a count in 3.12 and 3.13, the stack from 3.14) that nothing
    tells, so it is tried. `left()` is the engine's word on how much stack is left
    (below zero: not known): a walk that would come within STACK_FLOOR of the end is
    not made, since 3.12 and 3.13 would run off it and take the process along."""
    n = UNITS_A_LEVEL * levels + MARGIN
    top = left()
    known = top >= 0
    took = [0, 0]

    def back(k):
        if known:
            room = left()
            if room < STACK_FLOOR:
                raise _NoRoom()
            if not k:
                took[0] = top - room
        return k and max((k - 1,), key=back)

    class Bottom:
        # Where a comparison of nested tuples ends: how deep in the stack that is.
        def __eq__(self, other):
            took[1] = top - left()
            return True

    limit = sys.getrecursionlimit()
    try:
        sys.setrecursionlimit(max(limit, _frames() + n + 100))
        if known:
            # The walk over data runs no Python on its way down: what it takes is
            # measured on a short one first.
            short = 32
            if top < 2 * STACK_FLOOR or not _nested(Bottom(), short) == _nested(0, short):
                return False, 0
            took[1] = (took[1] // short + 1) * n * 5 // 4
            if top - took[1] < STACK_FLOOR:
                return False, 0
        ok = _nested((), n) == _nested((), n) and back(n) == n - 1
        return ok, max(took)
    except (RecursionError, _NoRoom):
        return False, 0
    finally:
        sys.setrecursionlimit(limit)


def unfit():
    """Why no engine can serve the Python that runs, as text; None where one can."""
    if sys.implementation.name != "cpython":
        return "it follows CPython, and this is %s" % sys.implementation.name
    if not wire.SET_TABLE:
        return ("it walks a set as CPython does, and has not been held against how this "
                "Python (%s) keeps one" % sys.version.split(" (")[0])
    return None


def made_with():
    """One digest of what an engine is made with besides the modules it translates:
    the translator, the runtime and this loader. An engine made with another of any
    of them is another program, and is not this loader's."""
    here = os.path.dirname(os.path.abspath(__file__))
    h = hashlib.sha256()
    for folder, sub in ((here, ""), (os.path.join(here, "rt"), "rt/")):
        for name in sorted(os.listdir(folder)):
            if name.endswith((".py", ".h", ".cpp", ".inc", ".json")):
                with open(os.path.join(folder, name), "rb") as f:
                    # With the line ends the repository has, whatever this checkout
                    # made of them: the engine is made from the same text either way.
                    data = f.read().replace(b"\r\n", b"\n")
                h.update(b"%s %d\n" % ((sub + name).encode(), len(data)))
                h.update(data)
    return h.hexdigest()


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def seal(path):
    """Write beside the engine at `path` what a whole and current one is: its length,
    its digest, and the digest of what it was made with. Whoever builds an engine
    does this last; a file with no seal, or with another, is never loaded."""
    with open(path, "rb") as f:
        data = f.read()
    text = json.dumps({"bytes": len(data), "sha256": _digest(data),
                       "made_with": made_with()})
    new = "%s.seal.%d.new" % (path, os.getpid())    # nobody else's
    with open(new, "w") as f:
        f.write(text + "\n")
    os.replace(new, path + ".seal")


def _ends_early(data):
    """Whether an ELF file is shorter than its own header says. The system's loader maps
    what the header names and dies of what is not there, and a seal says only that the
    file is as it was when it was sealed."""
    import struct
    if data[:6] != b"\x7fELF\x02\x01" or len(data) < 64:
        return False                    # the loader says what is wrong with it
    segments, sections = struct.unpack_from("<QQ", data, 32)
    size, count, wide, rows = struct.unpack_from("<4H", data, 54)
    ends = [segments + size * count, sections + wide * rows]
    if size >= 56 and max(ends) <= len(data):
        for at in range(segments, segments + size * count, size):
            start, in_file = (struct.unpack_from("<Q", data, at + k)[0] for k in (8, 32))
            ends.append(start + in_file)
    return max(ends) > len(data)


def unsealed(path):
    """Why the file at `path` is not the engine its seal describes, or None. Asked
    before the file is loaded: one cut short or damaged can end the process inside
    the system's loader, or load and answer wrong, and neither can be caught."""
    try:
        with open(path + ".seal", "rb") as f:
            text = f.read(SEAL_MOST + 1)
        with open(path, "rb") as f:
            data = f.read()
    except OSError as e:
        return "it has no seal that can be read (%s)" % type(e).__name__
    try:
        want = json.loads(text.decode("ascii")) if len(text) <= SEAL_MOST else None
    except (ValueError, RecursionError):
        want = None
    if not isinstance(want, dict):
        return "its seal is not one"
    if type(want.get("bytes")) is not int or want["bytes"] != len(data) \
            or want.get("sha256") != _digest(data):
        return "the file is not the one that was sealed: cut short, or changed"
    if _ends_early(data):
        return "the file ends before its own header says it does"
    try:
        made = made_with()
    except OSError as e:
        return "what an engine is made with is not all here (%s)" % type(e).__name__
    if want.get("made_with") != made:
        return "it was made with another translator, runtime or loader"
    return None


class Engine:
    """One loaded engine. `call(name, args)` answers (status, value)."""

    def __init__(self, path, check_source=True):
        why = unfit() or unsealed(str(path))
        if why:
            raise RuntimeError("the native engine is not loaded: %s" % why)
        try:
            lib = self.lib = ctypes.CDLL(str(path))
            u8p = ctypes.POINTER(ctypes.c_ubyte)
            lib.jd_init.restype = ctypes.c_int
            lib.jd_error.restype = ctypes.c_char_p
            lib.jd_manifest.restype = ctypes.c_char_p
            lib.jd_export.argtypes = [ctypes.c_char_p]
            lib.jd_state.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
            lib.jd_call.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_size_t,
                                    ctypes.POINTER(u8p), ctypes.POINTER(ctypes.c_size_t)]
            lib.jd_replay.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_size_t,
                                      ctypes.c_int, ctypes.POINTER(u8p),
                                      ctypes.POINTER(ctypes.c_size_t),
                                      ctypes.POINTER(ctypes.c_int64)]
            lib.jd_allocated.restype = ctypes.c_uint64
            lib.jd_set_depth.argtypes = [ctypes.c_int]
            lib.jd_py_has.argtypes = [ctypes.c_int, ctypes.c_char_p]
            lib.jd_python.argtypes = [ctypes.c_uint]
            lib.jd_hash_none.argtypes = [ctypes.c_int64]
            lib.jd_chars.argtypes = [ctypes.c_uint, ctypes.c_uint, ctypes.c_char_p,
                                     ctypes.c_char_p, ctypes.c_char_p]
            lib.jd_keep.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
            lib.jd_kept.restype = ctypes.c_uint64
            lib.jd_capstone.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                                        ctypes.POINTER(ctypes.c_size_t)]
            lib.jd_stack_left.restype = ctypes.c_int64
            lib.jd_stack_need.argtypes = [ctypes.c_int64]
        except (OSError, AttributeError) as e:
            # Not a library the system loads, or not an engine: no entry of it
            # is called.
            raise RuntimeError("the native engine is not loaded: %s" % e) from None
        #: Why the engine may not be used any more in this process, or None.
        self.broken = None
        #: The most levels a call may go, and what was allowed at each depth of the
        #: caller: {(recursion limit, frames in use): levels}.
        self.deepest = DEEPEST
        self._levels = {}
        self._depth = None
        self._decoder_told = False
        if lib.jd_init() != 0:
            raise RuntimeError("the native engine did not start: %s" % self.error())
        if sys.version_info >= (3, 12):
            took = 0
            while self.deepest >= 20:
                ok, took = _follows(self.deepest, lib.jd_stack_left)
                if ok:
                    break
                self.deepest //= 2
            if self.deepest < 20:
                raise RuntimeError("the native engine did not start: this Python, on "
                                   "this stack, stops a recursion sooner than the "
                                   "engine can follow")
            # A call from deeper in the stack than this is one Python itself might
            # not follow as far as it did here.
            lib.jd_stack_need(took + STACK_FLOOR if took else 0)
        lib.jd_python(sys.hexversion)
        lib.jd_hash_none(hash(None))
        self._tell_chars()
        self.manifest = json.loads(lib.jd_manifest().decode())
        if check_source:
            self._check_source()
        for row in self.manifest.get("shapes", ()):
            row[3] = frozenset(row[3])
        self.schema = wire.Schema(self.manifest)
        self._tell_types()
        sent = {}
        blob, self.missing = wire.state(self.schema, sent)
        if lib.jd_state(blob, len(blob)) != 0 or lib.jd_kept() != len(self.schema.kept):
            raise RuntimeError("the native engine did not take the program's state: %s"
                               % self.error())
        self._ids = {}
        # What the engine was given and reads, for `changed` to hold the program
        # against: a global that functions only store to is never read here.
        unread = set(self.manifest.get("unread", ()))
        self._sent = {i: v for i, v in sent.items() if i not in unread}
        self._tables = check.tables(self.manifest, self._sent)
        self._stored = {}
        self._never = None
        self._tell_stored()
        why = self.changed()
        if why:
            # The translator read the source another way than Python ran it, or
            # something changed the program before now. Either way the engine
            # would answer for another program than this one.
            raise RuntimeError("the program is not the one the native engine was "
                               "made from: " + why)

    def tell_decoder(self):
        """Hand the engine capstone's own functions, once Python has loaded it: the
        engine then decodes with the handle Python's `Cs` holds, and no Python runs
        between two instructions. Without capstone the engine decodes nothing, and
        gives up whatever needs to."""
        cs = sys.modules.get("capstone")
        if self._decoder_told or cs is None:
            return self._decoder_told
        try:
            lib, insn = cs._cs, cs._cs_insn
            addr = [ctypes.cast(getattr(lib, n), ctypes.c_void_p).value
                    for n in ("cs_disasm", "cs_free", "cs_errno")]
            layout = (ctypes.c_size_t * 7)(
                ctypes.sizeof(insn), insn.address.offset, insn.size.offset,
                insn.mnemonic.offset, insn.mnemonic.size, insn.op_str.offset,
                insn.op_str.size)
            if insn.address.size != 8 or insn.size.size != 2 or not all(addr):
                return False
        except (AttributeError, TypeError, ValueError):
            return False            # another capstone than the one this was written to
        self.lib.jd_capstone(addr[0], addr[1], addr[2], layout)
        self._decoder_told = True
        return True

    def _tell_stored(self):
        """Hand the engine what the modules stored on their own functions as they
        were imported (`fn.name = value` after the def). The engine's function of
        that name is an object of its own that was never told, and a read of such
        a name off it would say that there is none."""
        fns = []
        check.differs(self.manifest, {}, gather=fns)
        stored = {id(f): (f, dict(f.__dict__)) for f in fns if f.__dict__}
        if stored:
            try:
                self.keep([f for f, _had in stored.values()])
            except wire.Unencodable as e:
                self._never = "what the program stored on its functions has no " \
                    "form for the engine: %s" % e
        self._stored = stored

    def changed(self):
        """What of the running program is not, now, what the engine was made from
        and given, as text; None where nothing is (check.py). Asked before a run of
        questions: the engine answers for the program it has, not for one whose
        names, methods or settings were changed under it."""
        if self._never:
            return self._never
        return check.differs(self.manifest, self._stored) or \
            check.state(self.schema, self._sent, self._tables)

    def keep(self, value):
        """Hand `value` (the tables of an image) to the engine for good. Whatever of
        it comes by again, as an argument or inside one, is then the very object the
        engine holds, and costs a number to send. Answers what in it the engine only
        carries, as {type name: count}. Raises wire.Unencodable if it has no form,
        RuntimeError if the engine does not take it."""
        if self.broken:
            raise RuntimeError(self.broken)
        self.tell_decoder()
        blob, carried = wire.keep(self.schema, value)
        if self.lib.jd_keep(blob, len(blob)) != 0 or \
                self.lib.jd_kept() != len(self.schema.kept):
            # The two sides no longer count alike: nothing may be named by number.
            self.broken = "the native engine did not keep the tables: %s" % self.error()
            raise RuntimeError(self.broken)
        return carried

    #: The planes of Unicode the engine is told about. The others hold nothing but
    #: private use and what no version has assigned; the engine gives up a call that
    #: asks for the class or the case of a character there.
    PLANES = (0, 1, 2, 3, 14)

    def _tell_chars(self):
        """Tell the engine what this Python knows of the characters above 255: which
        are \\w, \\d and \\s to `re` (so alphanumeric, decimal and space to str), and
        what each becomes under lower() and upper(). Unicode's tables change between
        versions of Python: read off the running one, the engine's answers are its
        answers. A character that becomes several is marked, and given up."""
        import re
        low = bytes(range(256))
        classes = ((re.compile(r"\w+"), b"\x01"), (re.compile(r"\d+"), b"\x03"),
                   (re.compile(r"\s+"), b"\x04"))
        for plane in self.PLANES:
            rows = []
            for hi in range(256):
                row = bytearray(1024)
                row[0::4] = low
                row[1::4] = bytes([hi]) * 256
                row[2::4] = bytes([plane]) * 256
                rows.append(bytes(row).decode("utf-32-le", "surrogatepass"))
            if plane == 0:
                del rows[0]             # the engine has the first 256 itself
            first = (plane << 16) + (256 if plane == 0 else 0)
            text = "".join(rows)
            cls = bytearray(len(text))
            for pattern, mark in classes:
                # Each class is inside the one before or apart from it, so the last
                # mark written is the whole answer.
                for m in pattern.finditer(text):
                    cls[m.start():m.end()] = mark * (m.end() - m.start())
            maps = []
            for name, many in (("lower", 8), ("upper", 16)):
                parts = []
                for k, row in enumerate(rows):
                    got = getattr(row, name)()
                    if len(got) != 256:
                        # Some character here becomes several: one at a time.
                        fixed = []
                        for i, c in enumerate(row):
                            one = getattr(c, name)()
                            if len(one) != 1:
                                cls[k * 256 + i] |= many
                                one = c
                            fixed.append(one)
                        got = "".join(fixed)
                    parts.append(got)
                maps.append("".join(parts).encode("utf-32-le", "surrogatepass"))
            if len(maps[0]) != 4 * len(text) or len(maps[1]) != 4 * len(text) or \
                    self.lib.jd_chars(first, len(text), bytes(cls), maps[0], maps[1]):
                return                  # the engine then gives such calls up

    def _tell_types(self):
        """Tell the engine which names each type has in this Python. Where it finds
        no attribute and Python has one, the gap is the engine's, and the answer is
        to give the function up, never AttributeError (rt_obj.cpp: py_may_have)."""
        import collections
        import re
        import struct
        import types
        rows = {0: (int,), 1: (type(None),), 2: (bool,), 4: (float,), 5: (str,),
                6: (bytes,), 7: (tuple,), 8: (list,), 9: (dict,), 10: (set,),
                11: (object,), 12: (types.FunctionType,),
                13: (types.MethodType, types.BuiltinMethodType),
                14: (type,), 15: (types.CellType,), 16: (range,), 17: (slice,),
                18: (re.Pattern,), 19: (re.Match,), 20: (types.GeneratorType,),
                21: (types.BuiltinFunctionType,), 22: (type(NotImplemented),),
                23: (type(Ellipsis),), 24: (bytearray,), 25: (collections.deque,),
                33: (struct.Struct,), 38: (frozenset,), 39: (object,),
                66: (collections.defaultdict,), 67: (collections.Counter,)}
        for cls, tid in wire.EXC_TIDS.items():
            rows[tid] = (cls,)
        for cls, info in self.schema.by_class.items():
            rows[info[0]] = (cls,)
        for row, types_ in rows.items():
            names = set()
            for t in types_:
                names.update(dir(t))
            self.lib.jd_py_has(row, "\n".join(sorted(names)).encode())

    def _check_source(self):
        """The engine was made from one exact text of each module: any other text
        and it is another program."""
        for name, sha in self.manifest["modules"].items():
            mod = importlib.import_module(name)
            with open(mod.__file__, "rb") as f:
                if wire.source_digest(f.read()) != sha:
                    raise RuntimeError("the native engine was built from another "
                                       "version of %s" % name)

    def error(self):
        return (self.lib.jd_error() or b"").decode("utf-8", "replace")

    def export(self, name):
        i = self._ids.get(name)
        if i is None:
            i = self._ids[name] = self.lib.jd_export(name.encode())
        return i

    def call(self, name, args):
        """Call export `name` ("module:qualname") with the tuple `args`."""
        if self.broken:
            return BROKEN, self.broken
        i = self.export(name)
        if i < 0:
            return REFUSED, "no such function in the engine: " + name
        try:
            blob = wire.encode(self.schema, tuple(args))
        except (wire.Unencodable, RecursionError) as e:
            return REFUSED, str(e) or type(e).__name__
        if not self._budget(_frames()):
            return REFUSED, "too little of Python's recursion limit left for the engine"
        out = ctypes.POINTER(ctypes.c_ubyte)()
        n = ctypes.c_size_t()
        status = self.lib.jd_call(i, blob, len(blob), ctypes.byref(out), ctypes.byref(n))
        if status != OK:
            return status, self.error()
        data = ctypes.string_at(out, n.value)
        try:
            value, _ = wire.decode(self.schema, data)
        except RecursionError:
            # An answer nested deeper than this Python reads. Not the lifter's own
            # RecursionError: the caller would take that for a body too deep.
            return REFUSED, "an answer nested too deep to read"
        except Exception as e:
            # An answer Python cannot make of what was sent (a key it does not hash,
            # say): the engine held what Python would not have. Given up, as any
            # doubt is, and not an error of the caller's.
            return REFUSED, "an answer that Python does not read (%s)" % type(e).__name__
        return OK, value

    def levels(self, frames):
        """How deep the engine's calls may go for a caller `frames` deep: a third of
        what the caller has left of Python's limit, less the margin. Past it the
        engine gives a call up (rt/rt.h: Frame), so it never answers where Python
        would have stopped with RecursionError."""
        key = (sys.getrecursionlimit(), frames)
        levels = self._levels.get(key)
        if levels is None:
            left = _units_left(UNITS_A_LEVEL * self.deepest + MARGIN)
            levels = max(0, min(self.deepest, (left - MARGIN) // UNITS_A_LEVEL))
            self._levels[key] = levels
        return levels

    def read(self, data):
        """The value of an answer in its wire form (`ask`)."""
        return wire.decode(self.schema, data)[0]

    def _budget(self, frames):
        """Tell the engine the levels of `levels(frames)`, and answer them."""
        levels = self.levels(frames)
        if levels != self._depth:
            self.lib.jd_set_depth(levels)
            self._depth = levels
        return levels

    def ask(self, i, args, levels):
        """As `call`, for a process that only passes the answer on (lifts.py): the
        export by its number, the levels the asker has left where it stands, and
        the answer in its wire form, or the text of why there is none."""
        if self.broken:
            return BROKEN, self.broken.encode()
        try:
            blob = wire.encode(self.schema, tuple(args))
        except (wire.Unencodable, RecursionError) as e:
            return REFUSED, (str(e) or type(e).__name__).encode()
        if levels <= 0 or i < 0:
            return REFUSED, b"nothing the engine may be asked"
        if levels != self._depth:
            self.lib.jd_set_depth(min(levels, self.deepest))
            self._depth = levels
        out = ctypes.POINTER(ctypes.c_ubyte)()
        n = ctypes.c_size_t()
        status = self.lib.jd_call(i, blob, len(blob), ctypes.byref(out),
                                  ctypes.byref(n))
        if status != OK:
            return status, self.error().encode()
        return OK, ctypes.string_at(out, n.value)

    def replay(self, name, blobs, repeat=1):
        """For measuring: call `name` on each of `blobs` (the wire form of a tuple of
        arguments each), `repeat` rounds over. Answers the nanoseconds the quickest
        round spent inside the calls, and for each sample of the last round (status,
        the wire form of (result, arguments afterwards) or the text of the error)."""
        import struct
        i = self.export(name)
        if i < 0:
            raise KeyError(name)
        blob = b"".join(struct.pack("<I", len(b)) + b for b in blobs)
        self._budget(_frames())
        out = ctypes.POINTER(ctypes.c_ubyte)()
        n = ctypes.c_size_t()
        ns = ctypes.c_int64()
        status = self.lib.jd_replay(i, blob, len(blob), repeat, ctypes.byref(out),
                                    ctypes.byref(n), ctypes.byref(ns))
        if status != OK:
            raise RuntimeError(self.error())
        data = ctypes.string_at(out, n.value)
        res = []
        at = 0
        while at < len(data):
            st = data[at]
            ln = struct.unpack_from("<I", data, at + 1)[0]
            res.append((st, data[at + 5:at + 5 + ln]))
            at += 5 + ln
        return ns.value, res


#: The Engine of each library this process has started: a library starts once.
_started = {}


def load(path):
    """The Engine of the library at `path` in this process, started at the first
    call. Raises what Engine raises."""
    path = os.path.abspath(str(path))
    engine = _started.get(path)
    if engine is None:
        engine = _started[path] = Engine(path)
    return engine


def switched_off():
    """Whether the environment says, now, that there is to be no engine."""
    return os.environ.get("JADART_NATIVE", "").strip().lower() in (
        "0", "off", "no", "false")


def find():
    """The path of the engine built for this machine, or None. JADART_NATIVE_LIB
    names it, and then it is that file or none; else it is the one beside this
    package. JADART_NATIVE=0 says there is none."""
    if ctypes is None or switched_off():
        return None
    path = os.environ.get("JADART_NATIVE_LIB")
    if not path:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            "libjadart_native.so")
    return path if os.path.exists(path) else None
