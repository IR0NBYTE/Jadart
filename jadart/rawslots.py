"""Whether an unboxed field holds an int or a double.

A class says in its unboxed-fields bitmap which slots hold a raw word (fillwalk.py), not
what the word is: `0x3fe0000000000000` is the double 0.5 and also an int. A const instance
in the pool holds such words, and held.py prints one as a number only where this module
proves which of the two it is. There are two proofs, and nothing else counts as one:

  * The type the Field declares. The compiler unboxes a field only where its value is a
    non-nullable int or double, so a slot whose Field is declared `double` holds a
    double, and one declared `int` an int. `num`, `Object` and a type parameter say
    nothing. Few Field objects survive in a release build.
  * The register a method of the class moves the slot through. An unboxed double is
    loaded into an FPU register and an unboxed int into a general one, on every target
    (LoadFieldInstr::EmitNativeCode, il.cc:4685 at 3.12.2). A store counts only from an
    FPU register: the constant 0.0 is stored from the zero register
    (StoreFieldInstr::EmitNativeCode, il.cc:8165), which would read as an int. The
    receiver is proved, not assumed (fields._receiver_accesses), and only a method the
    snapshot states to be an instance one is asked.

A slot belongs to the class that declares it, so the methods of every subclass count too.
Where two proofs disagree the slot has no kind. A size or a value that looks like one of
the two is no proof: `0x40` may be 64 or 3.16e-322."""
from __future__ import annotations

from .fields import _receiver_accesses

#: The function kinds whose first argument is an instance of their owner. A closure's is
#: the closure, and a dispatcher is not code of its class.
_OWN_KINDS = ("RegularFunction", "GetterFunction", "SetterFunction", "Constructor",
              "ImplicitGetter", "ImplicitSetter")
#: The most code words a method is read to. A longer one is left out: it costs more than
#: it can add, since a class reads its fields in its short methods too.
_MAX_WORDS = 1000
#: How many arguments an operator takes, the receiver among them. The language fixes it,
#: no other function can have such a name, and `--obfuscate` keeps it.
_OPERATORS = {**dict.fromkeys(("==", "<", ">", "<=", ">=", "+", "-", "*", "/", "~/", "%",
                               "&", "|", "^", "<<", ">>", ">>>", "[]"), 2),
              "[]=": 3, "~": 1, "unary-": 1}


def _rows(image, cr, pc: int) -> list:
    """The rows of the range `cr` from the entry `pc`, in the lifter's spelling."""
    from .disasm import disassemble_range
    from .x64lift import bare
    rows = [r for r in disassemble_range(image, cr) if r[0] >= pc]
    return bare(image, rows) if rows and image.arch.name == "x64" else rows


class SlotKinds:
    """`kind(cls, off)` for the unboxed slot at byte `off` of the class ref `cls`:
    "int", "double", or None where nothing proves it.

    A class's methods are read when one of its slots is first asked about, so a command
    that prints one instance reads the methods of one class."""

    def __init__(self, image, fr, arch):
        self._image, self._fr, self._arch = image, fr, arch
        self._cws = arch.compressed_word_size
        self._cid = {ref: cid & 0xFFFFFFFF for ref, _n, cid, _s in fr.classes}
        by_cid: dict = {}
        for ref, cid in self._cid.items():
            by_cid.setdefault(cid, ref)
        self._by_cid = by_cid
        self._super, self._subs = {}, {}
        for ref, _n, _cid, sref in fr.classes:
            st = fr.types.get(sref)
            up = by_cid.get(st & 0xFFFFFFFF) if st is not None else None
            if up is not None and up != ref:
                self._super[ref] = up
                self._subs.setdefault(up, []).append(ref)
        self._methods = None
        self._function = {}             # ref -> (name ref, kind) of the methods
        self._typed = None
        self._read: dict = {}
        self._seen: dict = {}           # (declaring class, offset) -> {"int", "double"}
        self._names = None

    def ready(self) -> None:
        """Build the tables of the whole program a first question would: what the Fields
        declare, the methods of each class, and the names their code is read with
        (held.Holdings.ready)."""
        self._declared()
        if self._methods is None:
            self._methods = self._by_class()
        if self._names is None and self._methods:
            from .disasm import function_name_by_pc
            self._names = function_name_by_pc(self._image, self._fr)

    def kind(self, cls: int, off: int):
        if off % self._cws:
            return None
        home = self._home(cls, off)
        if home is None:
            return None
        got = set(self._declared().get((home, off), ()))
        if self._methods is None:
            self._methods = self._by_class()
        for c in self._below(home):
            if c not in self._read:
                self._read[c] = True
                self._read_class(c)
        got |= self._seen.get((home, off), set())
        return next(iter(got)) if len(got) == 1 else None

    # -- classes ----------------------------------------------------------------------

    def _unboxed(self, cls: int, off: int) -> bool:
        cid = self._cid.get(cls)
        size = self._fr.class_sizes.get(cid)
        w = off // self._cws
        return (size is not None and w < size[1]
                and bool((self._fr.class_unboxed.get(cid, 0) >> w) & 1))

    def _home(self, cls: int, off: int):
        """The class that declares the slot: the highest one above `cls` whose instances
        have it, or None where `cls` keeps no raw word there."""
        home = None
        for _ in range(64):
            if cls is None or not self._unboxed(cls, off):
                return home
            home, cls = cls, self._super.get(cls)
        return None

    def _below(self, cls: int) -> list:
        """`cls` and every class under it."""
        out, work, seen = [], [cls], {cls}
        while work:
            c = work.pop()
            out.append(c)
            for s in self._subs.get(c, ()):
                if s not in seen:
                    seen.add(s)
                    work.append(s)
        return out

    def _owner(self, ref: int):
        return ref if ref in self._cid else self._fr.patch_class.get(ref)

    # -- the type a Field declares ----------------------------------------------------

    def _declared(self) -> dict:
        """{(class, byte offset): ("int",) or ("double",)} from the Field objects."""
        if self._typed is not None:
            return self._typed
        from .fields import _STATIC_BIT
        fr, out = self._fr, {}
        names = {}
        for ref, name_ref, _cid, _s in fr.classes:
            nm = fr.names.get(name_ref, "")
            if nm in ("int", "double") and fr.library_urls.get(
                    fr.class_library.get(ref)) in ("dart:core", "dart.core"):
                names[ref] = nm
        types = getattr(fr, "field_type", None) or {}
        for ref, _name, owner in fr.fields:
            bits, value = fr.field_meta.get(ref, (1 << _STATIC_BIT, None))
            word, cls = fr.smi_values.get(value), self._owner(owner)
            if (bits >> _STATIC_BIT) & 1 or word is None or cls is None:
                continue
            t = fr.types.get(types.get(ref))
            nm = names.get(self._by_cid.get(t & 0xFFFFFFFF)) if t is not None else None
            if nm is not None and self._unboxed(cls, word * self._cws):
                out.setdefault((cls, word * self._cws), []).append(nm)
        self._typed = out
        return out

    # -- the code ---------------------------------------------------------------------

    def _by_class(self) -> dict:
        """{class ref: the refs of its instance methods}, empty where the snapshot does
        not say which methods are static, or for code this package does not read."""
        from .program import _KIND_INDEX, static_bit
        fr, out = self._fr, {}
        bit = static_bit(fr)
        if self._image is None or bit is None or self._arch.name not in ("arm64", "x64"):
            return out
        kinds = {_KIND_INDEX[k] for k in _OWN_KINDS}
        for ref, name_ref, owner, kt in fr.functions:
            if (kt & 0x1F) in kinds and not (kt >> bit) & 1:
                cls = self._owner(owner)
                if cls is not None:
                    self._function[ref] = name_ref, kt & 0x1F
                    out.setdefault(cls, []).append(ref)
        return out

    def _read_class(self, cls: int) -> None:
        """Note what each method of `cls` proves of a slot it reaches through `this`."""
        from .disasm import MissingDisassembler, function_name_by_pc
        image, fr = self._image, self._fr
        entries = getattr(image, "entry_offsets", None) or {}
        for ref in self._methods.get(cls, ()):
            cr = image.code_ranges.get(ref)
            if cr is None or not 0 < cr.size <= 4 * _MAX_WORDS:
                continue
            skip = entries.get(cr.pc_offset, 0)
            if skip is None:
                continue
            try:
                rows = _rows(image, cr, cr.pc_offset + skip)
            except MissingDisassembler:
                self._methods = {}
                return
            if self._names is None:
                self._names = function_name_by_pc(image, fr)
            moved: set = set()
            if rows:
                _receiver_accesses(rows, self._arity(ref), self._arch, moved, self._names)
            for load, off, letter in moved:
                kind = ("double" if letter == "d"
                        else "int" if letter == "x" and load else None)
                if kind and off > 0 and not off % self._cws:
                    home = self._home(cls, off)
                    if home is not None:
                        self._seen.setdefault((home, off), set()).add(kind)

    def _arity(self, ref: int):
        """How many arguments the method is pushed where it takes them on the stack: what
        its kind or the operator it is fixes, or the count its signature states
        (program.EntryNames.stack). None where nothing states it, or where the caller's
        arguments descriptor decides."""
        from .program import _KIND_INDEX
        fr = self._fr
        name_ref, kind = self._function[ref]
        if kind in (_KIND_INDEX["GetterFunction"], _KIND_INDEX["ImplicitGetter"]):
            return 1
        if kind in (_KIND_INDEX["SetterFunction"], _KIND_INDEX["ImplicitSetter"]):
            return 2
        known = _OPERATORS.get(fr.names.get(name_ref, ""))
        if known is not None:
            return known
        counts = fr.ftype_counts.get(fr.func_signature.get(ref, -1))
        if counts is None or counts[1] or not counts[0] & 1 or counts[0] >> 16 & 0x3FFF:
            return None
        return (counts[0] >> 2) & 0x3FFF or None


def argument_kind(image, cr, pc: int, at, names):
    """"smi" where the function of the range `cr` a call to `pc` lands in takes a tagged
    value at `at`, "int" where it takes an unboxed int there, and None where its code does
    not say. `at` is an argument register, or for an argument on the stack how many up
    from the last one pushed it is, that one being 1. For a target with compressed
    pointers.

    An argument is one or the other at every call: the type flow analysis chooses once per
    function (expr._return_registers says where), so one use settles it. fields._shape
    lists the uses that do. Beside those, a tagged value is what has a header to read, and
    an unboxed int what is stored to a field in all eight bytes, whose tagged slots are
    four.

    An intrinsic written by hand takes its arguments on the stack and compares two
    references in all eight bytes (StringEquality, asm_intrinsifier_arm64.cc). It runs
    before any frame is made, so code that reads the stack without one says nothing of
    an unboxed int."""
    moved: set = set()
    if cr.size <= 4 * _MAX_WORDS:
        rows = _rows(image, cr, pc)
        if rows:
            reg, nth = (at, None) if isinstance(at, str) else ("", at)
            _receiver_accesses(rows, nth, image.arch, moved, names, reg)
            if nth is not None and not (rows[0][1] == "stp" and "x30" in rows[0][2]):
                moved.discard("int")
    got = moved & {"smi", "int"}
    return next(iter(got)) if len(got) == 1 else None
