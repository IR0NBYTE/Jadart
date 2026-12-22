"""Recovered-program model + Tier 0 skeleton emitter (jadart M3 / Tier 0+).

Ties the alloc walk + fill walk together and resolves the object graph into a
readable program: classes (with name, superclass, fields, methods) and functions.
`emit_tier0` renders that as skeleton Dart, the "JADX moment": a navigable
class/method/field tree, which no other Flutter RE tool produces. Bodies are out
of scope for Tier 0 (they need the instruction lift).
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .keep import kept
from .stream import ReadStream
from .macho import open_container
from . import versions, cids as C
from .snapshot import images, parse_blob, UnknownEpoch
from .clusters import walk_alloc
from .fillwalk import walk_fill
from .baseobjects import base_objects


@dataclass
class Member:
    name: str
    kind: str = "method"    # method | ctor | getter | setter | field
    offset: int = -1        # fields: byte offset in the instance, -1 for a static or when
                            # this Field object did not survive with its offset (fields.py)
    unboxed: bool = False   # fields: the slot holds a raw int/double, not a tagged pointer


@dataclass
class Klass:
    ref: int
    name: str
    class_id: int
    super_name: str = ""
    members: list = field(default_factory=list)
    library: str = ""       # the library url this class was declared in, e.g.
                            # "package:myapp/main.dart" or "dart:core"


@dataclass
class Program:
    epoch_name: str
    dart: str
    strings: dict           # ref -> str
    classes: list           # Klass (all)
    num_objects: int
    num_predefined_cids: int = 0   # from the epoch; 0 falls back to the bundled cid table

    def libraries(self) -> dict:
        """library url -> [Klass], for every class that records one.

        The url comes out of the snapshot, so telling application code from framework code
        needs no reference binary and no list of known packages: an app's own classes sit
        under its own package, e.g. "package:myapp/main.dart"."""
        out: dict = {}
        for k in self.classes:
            if k.library:
                out.setdefault(k.library, []).append(k)
        return out

    def user_classes(self) -> list:
        """Classes with an app/framework cid (>= predefined boundary) and a real name.

        The boundary is the EPOCH's, not the bundled table's. cids.py is generated from a
        newer SDK and reports 176 predefined cids where this epoch has 175, which silently
        dropped the class at cid 175 (`Vector4`) from every Tier 0 listing."""
        b = self.num_predefined_cids or C.NUM_PREDEFINED_CIDS
        return [k for k in self.classes
                if (k.class_id & 0xFFFFFFFF) >= b and k.name and not k.name.startswith("<")]


# FOR_EACH_RAW_FUNCTION_KIND, raw_object.h, in declaration order. Function.kind_tag
# carries the index in its low five bits, so this is per-release data in principle:
# inserting a kind renumbers everything after it, and the cid table proves the SDK does
# that between releases. In practice it has not moved. raw_object.h was fetched for every
# one of the 19 registered releases, 2.19.0-444.2.beta through 3.13.0, and all 19 declare
# exactly this list. When a release newer than 3.13 is registered, repeat that check:
#
#   from tools.sdk_source import fetch
#   re.findall(r"V\((\w+)\)", fetch(tag, "raw_object.h").decode())  # inside the macro
#
# and if the list differs, this table moves onto Epoch beside the cid table.
_FUNCTION_KINDS = (
    "RegularFunction", "ClosureFunction", "ImplicitClosureFunction", "GetterFunction",
    "SetterFunction", "Constructor", "ImplicitGetter", "ImplicitSetter",
    "ImplicitStaticGetter", "FieldInitializer", "MethodExtractor",
    "NoSuchMethodDispatcher", "InvokeFieldDispatcher", "IrregexpFunction",
    "DynamicInvocationForwarder", "FfiTrampoline", "RecordFieldGetter",
)
_KIND_INDEX = {name: i for i, name in enumerate(_FUNCTION_KINDS)}
#: The kinds whose implicit parameter is the closure they were called through.
_CLOSURE_KINDS = frozenset({_KIND_INDEX["ClosureFunction"],
                            _KIND_INDEX["ImplicitClosureFunction"]})
#: The kinds a call hands its receiver and nothing else: a getter as written, the one of
#: an instance field, the `get:foo` that tears `foo` off, and a record field's (#571).
_GETTER_KINDS = frozenset(_KIND_INDEX[n] for n in (
    "GetterFunction", "ImplicitGetter", "MethodExtractor", "RecordFieldGetter"))

# Only the kinds that get a label; anything else prints as a plain method.
_FN_KIND = {_KIND_INDEX["Constructor"]: "ctor",
            _KIND_INDEX["GetterFunction"]: "getter",
            _KIND_INDEX["SetterFunction"]: "setter"}


def _decode_fn_kind(kind_tag: int) -> str:
    return _FN_KIND.get(kind_tag & 0x1F, "method")


# Kinds whose staticness the SDK's own comments state by definition, which is what makes
# them usable as witnesses: ImplicitGetter/ImplicitSetter are "for instance fields",
# MethodExtractor returns "a closure on the receiver", the dispatchers and the dynamic
# forwarder all act on a receiver, and ImplicitStaticGetter is "for static fields".
_KIND_INSTANCE = frozenset(_KIND_INDEX[n] for n in (
    "ImplicitGetter", "ImplicitSetter", "MethodExtractor", "NoSuchMethodDispatcher",
    "InvokeFieldDispatcher", "DynamicInvocationForwarder", "RecordFieldGetter"))
_KIND_STATIC = frozenset({_KIND_INDEX["ImplicitStaticGetter"]})


def static_bit(fr) -> int | None:
    """Which bit of Function.kind_tag is StaticBit, calibrated against this binary.

    Not hardcoded, because the position is derived three widths deep,
    `StaticBit = ModifierBits::kNextBit`, and ModifierBits sits above RecognizedBits which
    sits above KindBits (object.h), so any of them can move between releases and a
    wrong constant would silently mislabel every method.

    Instead, solve for it. Some function kinds have a staticness the SDK fixes by
    definition, so the answer is the bit that is 0 for every instance witness and 1 for
    every static one. Returns None when no bit or more than one bit fits, and the caller
    must then decline to claim anything: with only three witness kinds the obfuscated
    build admitted both bit 3 and bit 16, which is exactly the ambiguity this has to
    report rather than resolve by picking. Measured bit 16 on 2.19.6 through 3.12.2,
    obfuscated builds included.
    """
    inst = [kt for _r, _n, _o, kt in fr.functions if (kt & 0x1F) in _KIND_INSTANCE]
    stat = [kt for _r, _n, _o, kt in fr.functions if (kt & 0x1F) in _KIND_STATIC]
    if not inst or not stat:
        return None
    fits = [b for b in range(32)
            if all(not (k >> b) & 1 for k in inst) and all((k >> b) & 1 for k in stat)]
    return fits[0] if len(fits) == 1 else None


def static_function_refs(fr) -> frozenset:
    """Refs of the functions that take no receiver. Empty when the bit is unresolvable,
    which makes every caller fall back to treating functions as instance methods."""
    b = static_bit(fr)
    if b is None:
        return frozenset()
    return frozenset(r for r, _n, _o, kt in fr.functions if (kt >> b) & 1)


def instance_function_refs(fr) -> frozenset:
    """Refs of the Functions that take a receiver: every Function the static bit leaves
    clear, and every Function where the bit does not calibrate, the fallback
    static_function_refs describes.

    Only a Function is ever in it. A range whose Code has some other owner, or no Code at
    all, is the code of no Function this snapshot still describes, so nothing in it says
    the range takes a receiver (#259)."""
    static = static_function_refs(fr)
    return frozenset(r for r, _n, _o, _kt in fr.functions if r not in static)


def receiver_for(owner_ref: int, *, instance_refs: frozenset) -> dict:
    """The lifter's `receiver` argument: x1 holds `this` only where the code is an
    instance method's. `owner_ref` is the owner of the range's Code (CodeRange.owner_ref)
    and `instance_refs` is instance_function_refs(fr). It is keyword-only because it
    replaced a positional set of the STATIC functions: a caller still handing that over
    by position fails here rather than giving every static function `this` (#259).

    Passing `{"x1": "this"}` unconditionally printed a receiver that does not exist in
    every static and top-level function, roughly 450 of them on the corpus binary,
    across about 1,900 output lines. x1 there is the first real parameter, so the rendered
    code attributed a field access to a `this` the function was never handed.

    Asking only whether the owner was static still printed `this` wherever the owner was
    not a Function at all, and an obfuscated build discards most of them. On the obf
    fixture 6,421 ranges have no Code object and 185 a Smi in place of a dropped
    Function; on both fixtures 921 are owned by a Class (allocation stubs), 339 and 338
    by a type (type-testing stubs) and 85 by null (the VM's stubs). `benchCheckSecret`, a
    top-level function, printed `this.sel_0x0(...)` on obf and `x1.sel_0x0(...)` on
    clean. Whether such a range takes a receiver is not stated, so x1 stays a register.

    Nothing else in the snapshot proves it for them either. The dispatch table only
    holds instance methods, but AOT shares one Code between functions whose instructions
    match, and 2 of its 2,563 targets on the clean fixture are owned by a static
    closure: 0x2b5900 is a `return NULL;` that static functions, constructors and
    closures share. The monomorphic-entry flag marks only instance code, but its 78 Code
    objects all have a Function owner on both fixtures, so it adds no range."""
    return {"x1": "this"} if owner_ref in instance_refs else {}


class EntryNames:
    """What the argument registers hold when a function is entered, per code range: the
    lifter's `receiver` map (`names`) and the list a signature line prints (`params`).

    x1 is `this` exactly where `receiver_for` says so. Past that, a register gets a name
    where three things hold, each read from the binary:

    * the release passes fixed parameters in registers at all. That is Dart 3.4 on, and
      the snapshot hash pins the release (hooks._register_cc);
    * the code is a Dart function's, of a kind the VM does not always call through the
      stack (`_function_code`);
    * the body reads the register before it writes it, by the pass every call site
      already asks for a callee's arity (expr.make_arity_resolver, entry_args). Compiled
      Dart reads no register it was not handed, so such a register holds what the caller
      left in it, and in a register of DartCallingConvention::kCpuRegistersForArgs under
      that convention that is an argument.

    Where the resolver declines (an arguments descriptor, stack arguments only, a double
    in a V register) nothing is named and the body keeps its bare registers, as it does
    for an argument register the body never reads.

    The name states which register and nothing more. `aN` is the value the function was
    entered with in register N of x1, x2, x3, x5, x6, x7, counted from 0, so `a0` is the
    slot an instance method has `this` in and `a1` is always what arrived in x2. That is
    also its position in the list a direct call to the function prints, which is built
    from the same registers in the same order (Lifter._call_args). It is NOT a position
    in the Dart parameter list, which the snapshot does not state: a double is passed in
    a V register beside these, so in `f(double a, Object b)` it is `b` that arrives in
    x1. And it is no Dart name or type, neither of which survives for these.

    Whether a register STILL holds that value at a given use is the lifter's to decide,
    and it decides it the way it always has for `this`: `Lifter._leaf` prints the name
    only while the state map has never recorded the register, on any path."""

    def __init__(self, image, fr, epoch, arity):
        from .expr import FPU_ARG_REGS, LIFTABLE_ARCHS, TARGETS
        arch = getattr(getattr(image, "arch", None), "name", None)
        self._image, self._fpu = image, FPU_ARG_REGS
        tgt = TARGETS.get(arch) if arch in LIFTABLE_ARCHS else None
        self._arity = arity
        self._instance = instance_function_refs(fr)
        self._owners, self._discarded = _function_code(image, fr, epoch)
        #: No registers where the target is not one tier 3 lifts or the release has no
        #: register convention, and then the resolver is never asked.
        has_code = bool(self._owners or self._discarded)
        self._regs = tgt.arg_regs if tgt is not None and has_code else ()
        # What a stack argument is named by: the counts of each Function's signature
        # (#420). Only for a target tier 3 lifts.
        self._fr = fr if tgt is not None else None
        self._kinds = None
        from .hooks import _register_cc
        self._reg_cc = epoch is not None and _register_cc(epoch.dart)
        # Whether a callee takes a receiver, for a call that hands it a double
        # (expr.Lifter._plan_fpu, #408). Only where the static bit calibrates: the
        # fallback that takes every Function for an instance method's would give a
        # static one a receiver it is not handed.
        self._static = static_function_refs(fr) if static_bit(fr) is not None else None
        if self._static is not None and getattr(arity, "owner", None) is not None:
            arity.receiver = self._takes_receiver
            # And the kind of each parameter its signature declares, where it kept one
            # (`_param_kinds`, #408).
            if self._fr is not None and epoch is not None:
                self._epoch, self._could = epoch, None
                arity.params = lambda pc: self._param_kinds(arity.owner(pc))
                # and the most registers of each class any of them is handed (#571)
                self._kind = {r: k & 0x1F for r, _n, _o, k in fr.functions}
                self._on, self._starts = None, None
                arity.takes, arity.entered = self._takes, self._entered
                arity.alone = lambda pc: len(self._run_as(pc)) == 1 and self._whole

    def _takes_receiver(self, pc):
        """True where the code covering `pc` is an instance method's, False where it is
        a static function's, and None where no Function this snapshot describes owns
        it, the code of an obfuscated build's discarded Code among them."""
        o = self._arity.owner(pc)
        if o in self._static:
            return False
        return True if o in self._instance else None

    def _takes(self, ref):
        """(the most x, the most V) argument registers the Function `ref` is handed its
        arguments in, by its kind and, where it kept one, its signature (#571).

        The receiver's for a getter; none at all where the VM calls it through the stack
        whatever it takes (hooks.STACK_KINDS); a setter's one argument in the next
        register of either class; and as many of each as the signature declares
        parameters that may go there (`_param_kinds`)."""
        from .hooks import STACK_KINDS
        kind = self._kind.get(ref)
        name = _FUNCTION_KINDS[kind] if kind is not None and (
            kind < len(_FUNCTION_KINDS)) else ""
        if kind in _GETTER_KINDS:
            return 1, 0
        if name in STACK_KINDS:
            return 0, 0
        nx, nv = len(self._regs), len(self._fpu)
        got = self._param_kinds(ref)
        if got is not None:
            return (min(nx, got[0] + len(got[1])), min(nv, got[1].count("d")))
        return (2, 1) if name in ("SetterFunction", "ImplicitSetter") else (nx, nv)

    def _entered(self, pc):
        """`_takes` for whatever Function the code at `pc` runs as: a register past
        those holds nothing when it is entered. AOT keeps one copy of code that comes
        out the same, so it is the most any Function with this code takes. The snapshot
        has to have kept them all for that. Where it dropped some, an obfuscated build,
        only a function that takes no register at all is told: a dropped one with the
        same code reads none either, so the object it makes a call on is the same one,
        the call is the same call, and what it hands over is what this one does."""
        refs = self._run_as(pc)
        got = [self._takes(r) for r in refs]
        if not got or not self._whole and any(g != (0, 0) for g in got):
            return len(self._regs), len(self._fpu)
        return max(g[0] for g in got), max(g[1] for g in got)

    def _run_as(self, pc) -> tuple:
        """The Functions whose code_index names the range that covers `pc`. `_whole` is
        then whether the snapshot kept every Function that has code: a dropped one's
        range has no owner, or a Smi for one (`_function_code`)."""
        import bisect
        if self._on is None:
            fr, image = self._fr, self._image
            by: dict = {}
            for ref, ci in fr.func_code_index.items():
                by.setdefault(ci, []).append(ref)
            self._on = {pc: tuple(by.get(i, ())) for i, pc in enumerate(image.pcs, 1)}
            self._starts = sorted(cr.pc_offset for cr in image.all_ranges)
            self._whole = not any(cr.owner_ref == -1 or cr.owner_ref in fr.smi_values
                                  for cr in image.all_ranges)
        i = bisect.bisect_right(self._starts, pc) - 1
        return self._on.get(self._starts[i], ()) if i >= 0 else ()

    def _param_kinds(self, o):
        """(whether the first parameter is implicit, a "d" or an "x" for each one after
        it) for the Function `o`, the owner of a call's target, from the signature it
        kept, or None where it kept none or the list is not all in registers.

        "d" is a parameter that may be passed as an unboxed double in a V register, and
        "x" one that cannot be. Which ones are unboxed is the type flow analysis's,
        `UnboxingInfoMetadata`, and it is not in the snapshot (expr._return_registers).
        But it unboxes a parameter only where the type it infers for it is a subtype of
        `double` that is not nullable (_getUnboxingType in type_flow/unboxing_info.dart),
        and what it infers is what the callers pass, which the declared type bounds. So a
        parameter declared as a class `double` is no subtype of, `String`, `int`, `Size`,
        is "x", and one declared as `double`, `num`, `Object`, `Comparable`, a top type,
        a type parameter or anything else this cannot place is "d". The supertypes of
        double are found by class id, through `_Double`'s superclass and interfaces, so
        that an obfuscated build, which renames `Comparable`, reads the same.

        Declined: a generic function, which may be handed a type argument vector, and
        one with optional parameters, which is handed an arguments descriptor; the code
        of a dropped Function, and a signature whose count and types disagree."""
        fr = self._fr
        could = self._could
        if could is None:
            could = self._could = _double_supertypes(fr, self._epoch.cid_table)
        if not could:
            return None
        sig = fr.func_signature.get(o, -1)
        counts = fr.ftype_counts.get(sig)
        params = fr.arrays.get(fr.ftype_params.get(sig, -1))
        if counts is None or counts[1] or params is None:
            return None
        packed = counts[0]
        implicit, n = packed & 1, (packed >> 2) & 0x3FFF
        if (packed >> 16) & 0x3FFF or n != len(params) or n < implicit:
            return None
        kinds = tuple("x" if t in fr.types and fr.types[t] & 0xFFFFFFFF not in could
                      else "d" for t in params[implicit:])
        return bool(implicit), kinds

    def _read(self, cr) -> tuple:
        """(the resolver's count, the registers to name) for the code at `cr`: (None, ())
        where the resolver is not asked or declines, and no register where the code is
        not a function's."""
        args = getattr(self._arity, "args", None)
        if args is None or not self._regs:
            return None, ()
        k = self._arity(cr.pc_offset)
        if cr.owner_ref == -1:
            mine = cr.pc_offset in self._discarded
        else:
            mine = cr.owner_ref in self._owners
        return k, (args(cr.pc_offset) if mine and k is not None else ())

    def names(self, cr) -> dict:
        """{register: name} for the code range `cr`."""
        names = receiver_for(cr.owner_ref, instance_refs=self._instance)
        for reg in self._read(cr)[1]:
            names.setdefault(reg, f"a{self._regs.index(reg)}")
        return names

    def stack(self, cr) -> dict:
        """{offset from FP: name} for the arguments the code at `cr` is handed on the
        stack, where the snapshot states how many there are; {} anywhere else (#420).

        The count is the signature's: a FunctionType's packed_parameter_counts, which
        the fill reads (fillwalk.FillResult.ftype_counts) as UntaggedFunctionType lays
        it out in raw_object.h, 2.19.6 to 3.13.0: one bit of implicit parameters (the
        receiver or the closure), one saying the optional ones are named, then fourteen
        bits of fixed parameters, the implicit one among them, and fourteen of optional
        ones. On the clean fixture 1,605 of the 6,849 Functions with code keep one.

        Where they are is the calling convention's. Before 3.4, and for the kinds the VM
        always calls through the stack (hooks.STACK_KINDS), every fixed parameter is
        pushed, the first one first, so parameter i of n sits at FP + 0x10 + 8 * (n - 1 -
        i) once the frame is set up: the wrapper at 0x2f5ff8 is an implicit closure of
        four, its closure and three arguments, and reads 0x20, 0x18 and 0x10. From 3.4 a
        function of another kind is handed its first six in registers and the rest on
        the stack, unless it is generic or the type flow analysis kept them all on the
        stack, which the snapshot does not say. Its own entry code does: one that reads
        only the stack and has no more than six parameters takes all of them there, since
        six in registers would have left it nothing to read. One that reads registers and
        the stack (a StackArity) is declined: a double it never reads may have taken a V
        register, and then the registers do not say where the stack part starts.

        The name is the parameter's index in that order, `a0` first. The first is `this`,
        the name x1 gets under the register convention, where it is the implicit
        parameter of an instance method's. A closure's implicit parameter is the closure,
        and keeps `a0`. This says only which slot each parameter was pushed to: the lift
        decides where a slot still holds it (expr._args_kept).

        Declined, so that the slots keep printing as frame reads, where the count is not
        all there is to it: a function with optional parameters, which is handed an
        arguments descriptor and copies them into its frame as it counts them, a generic
        one, which may be handed a type argument vector too, an entry that reads the
        arguments descriptor, and, from 3.4, a function that reads a double argument or
        has more than six parameters and reads only the stack: either could have been
        handed some in registers, and how many is not said."""
        fr, args = self._fr, getattr(self._arity, "entry", None)
        if fr is None or args is None:
            return {}
        counts = fr.ftype_counts.get(fr.func_signature.get(cr.owner_ref, -1))
        if counts is None or counts[1]:
            return {}
        packed = counts[0]
        n, optional = (packed >> 2) & 0x3FFF, (packed >> 16) & 0x3FFF
        entry = args(cr.pc_offset)
        if not n or optional or entry is None or entry[1]:
            return {}
        from .hooks import STACK_KINDS
        if self._kinds is None:
            self._kinds = {r: kt & 0x1F for r, _n, _o, kt in fr.functions}
        kind = self._kinds.get(cr.owner_ref)
        if kind is None or kind >= len(_FUNCTION_KINDS):
            return {}
        if self._reg_cc and _FUNCTION_KINDS[kind] not in STACK_KINDS:
            # A double is handed in a V register beside these, so a function that reads
            # one does not say which parameters the six registers held.
            if (entry[2] or self._arity(cr.pc_offset) is not None or entry[0]
                    or n > 6):
                return {}
        out = {0x10 + 8 * (n - 1 - i): f"a{i}" for i in range(n)}
        if (packed & 1 and kind not in _CLOSURE_KINDS
                and receiver_for(cr.owner_ref, instance_refs=self._instance)):
            out[0x10 + 8 * (n - 1)] = "this"
        return out

    def params(self, cr, body=None) -> str:
        """What a signature line puts between its brackets: the names the body reads its
        register arguments by, in call order and without the receiver; nothing where it
        reads none; and `...` where the list is not read, the spelling a call whose list
        is not read already has. A function that takes more on the stack ends in `...`.

        It lists what the BODY READS. A parameter the body never reads is not in it, so
        `f(a1, a3)` reads the registers either side of one it leaves alone, and nothing
        here says how many parameters the Dart function declares.

        `body` is the function's lifted Body. Where it read its stack arguments by name
        (`stack`, #420) the list is every parameter the signature counts, `a0` to the
        last, without the receiver, whether the body reads it or not: never a part of
        them. Where the lift declined them the list is what it was before."""
        from .expr import StackArity
        stack = getattr(body, "stack_params", ())
        if stack:
            return ", ".join(n for n in stack if n != "this")
        k, regs = self._read(cr)
        if k is None or (k and not regs):
            return "..."
        names = self.names(cr)
        listed = [names[r] for r in regs if names[r] != "this"]
        if isinstance(k, StackArity):
            listed.append("...")
        return ", ".join(listed)


def _double_supertypes(fr, table) -> frozenset:
    """The class ids a parameter declared as one of may be handed a double in: `_Double`
    and every class above it, by superclass and by interface, and the top and bottom
    types. Empty where the walk does not reach `num` and `Object` (kInstanceCid, the
    Dart class; kObjectCid is the VM's own) from `_Double`, and
    nothing then says a declared type cannot hold a double (EntryNames._param_kinds)."""
    cls = {cid & 0xFFFFFFFF: (ref, sref) for ref, _n, cid, sref in fr.classes}
    start, want = table.get("DoubleCid", -1), (table.get("NumberCid", -1),
                                                table.get("InstanceCid", -1))
    seen, work = set(), [start]
    while work:
        c = work.pop()
        if c in seen or c not in cls:
            continue
        seen.add(c)
        ref, sref = cls[c]
        if sref in fr.types:
            work.append(fr.types[sref] & 0xFFFFFFFF)
        for t in fr.arrays.get(fr.class_interfaces.get(ref, -1)) or ():
            if t in fr.types:
                work.append(fr.types[t] & 0xFFFFFFFF)
    if not all(w in seen for w in want):
        return frozenset()
    tops = ("DynamicCid", "VoidCid", "NeverCid", "FutureOrCid")
    return frozenset(seen | {table.get(n, -1) for n in tops} - {-1})


@kept
def entry_names(image, fr, hdr, arity) -> EntryNames:
    """EntryNames for a loaded image: built once in a `jadart serve` session (keep.py)."""
    return EntryNames(image, fr, hdr.epoch, arity)


def _function_code(image, fr, epoch) -> tuple:
    """(owner refs, pcs): the code that is a Dart function's and may be entered with its
    fixed parameters in registers. Both empty where the release does not pass them so.

    A range is one in three ways, each read from the snapshot:

    * its Code is owned by a Function whose kind the VM does not always call through the
      stack (hooks.STACK_KINDS, which is `MaxNumberOfParametersInRegisters` in object.cc).
      Belt and braces: of the clean fixture's 1,075 ranges of those kinds the resolver
      counts a register for none, 249 read nothing and 826 decline;
    * its Code is owned by a Smi holding the Function class id. The precompiler leaves
      that behind when it drops a Function and keeps its Code: `owner =
      WeakSerializationReference::New(owner, Smi::New(owner.GetClassId()))`
      (precompiler.cc, drop_function, 3.12.2), and the serializer writes the
      replacement. 185 ranges of the obf fixture, none of the clean one;
    * it has no Code object at all, an instructions-table entry below
      `first_entry_with_code`. Only a function's Code is discarded: "Only discard Code
      objects corresponding to Dart functions", `if (!code.IsFunctionCode() ||
      code.IsUnknownDartCode()) return;` (precompiler.cc, DiscardCodeObjects, 3.12.2).
      6,421 ranges of the obf fixture, which is every range of it with no owner.

    Everything else is left out on purpose. An allocation stub is owned by its Class, a
    type-testing stub by its type, and the VM's own stubs by nothing, and each takes its
    operands in the registers of an ABI of its own (constants_arm64.h, TypeTestABI: the
    instance in x0, the type arguments in x2 and x1), so what x1 holds there is not an
    argument of the Dart calling convention. On the clean fixture 64 such ranges read an
    argument register on entry: 37 owned by a type, 26 VM stubs and 1 other.

    The facts this rests on were read at 3.12.2 and checked unchanged at 3.13.0: the
    argument registers, TypeTestABI's preserved registers, drop_function,
    DiscardCodeObjects and MaxNumberOfParametersInRegisters. `_register_cc` has no upper
    bound, so when a release newer than 3.13 is registered, repeat that check.
    """
    from .hooks import STACK_KINDS, _register_cc
    if epoch is None or not _register_cc(epoch.dart):
        return frozenset(), frozenset()
    owners = set()
    for ref, _n, _o, kt in fr.functions:
        kind = kt & 0x1F
        if kind < len(_FUNCTION_KINDS) and _FUNCTION_KINDS[kind] not in STACK_KINDS:
            owners.add(ref)
    cid = epoch.cid_table.get("FunctionCid")
    if cid >= 0:
        owners.update(ref for ref, v in fr.smi_values.items() if v == cid)
    discarded = frozenset(image.pcs[:max(image.first_code, 0)])
    return frozenset(owners), discarded


@kept
def build_program(fr, hdr, raw: bool = False) -> Program:
    """Resolve a completed fill-walk result into the Program model (names, owners,
    fields, superclasses). Shared by recover_program and the decompile view.

    Names and library urls are escaped and cut as names (fill.visible, #74, #94), since
    they come out of the binary and are printed; `raw` keeps them as written, for
    interop, which escapes and cuts them itself where it prints them."""
    from .fill import NAME_CUT, visible
    S = fr.strings if raw else fr.names

    def url(ref):
        u = fr.library_urls.get(fr.class_library.get(ref, -1), "")
        return u if raw else visible(u, limit=NAME_CUT)

    classes = []
    by_ref = {}
    by_cid = {}
    for ref, name_ref, cid, super_ref in fr.classes:
        k = Klass(ref=ref, name=S.get(name_ref, ""), class_id=cid, library=url(ref))
        classes.append(k)
        by_ref[ref] = k
        by_cid[cid & 0xFFFFFFFF] = k
        k._super_ref = super_ref   # temp, resolved below

    # superclass: class.super_type ref -> Type -> type_class_id -> class name
    for k in classes:
        tcid = fr.types.get(getattr(k, "_super_ref", -1))
        if tcid is not None:
            sup = by_cid.get(tcid & 0xFFFFFFFF)
            if sup and sup.name and not sup.name.startswith("<"):
                k.super_name = sup.name

    # methods (Function.owner) + fields (Field.owner) grouped into their class
    for ref, name_ref, owner_ref, kind_tag in fr.functions:
        owner = by_ref.get(owner_ref)
        nm = S.get(name_ref, "")
        if owner and nm:
            owner.members.append(Member(name=nm, kind=_decode_fn_kind(kind_tag)))
    # A surviving Field still says where it lives, so Tier 0 can print the layout and not
    # only the name list. See fields.py for why that is a fact rather than an inference.
    from .fields import recover_fields
    layout = recover_fields(fr, hdr.arch)
    for ref, name_ref, owner_ref in fr.fields:
        owner = by_ref.get(owner_ref) or by_ref.get(fr.patch_class.get(owner_ref, -1))
        nm = S.get(name_ref, "")
        if owner and nm:
            off = layout.offset_of.get(ref, -1)
            fi = layout.by_class.get(owner.ref, {}).get(off)
            owner.members.append(Member(name=nm, kind="field", offset=off,
                                        unboxed=bool(fi and fi.unboxed)))

    # The program's own strings: a base object's is the vm snapshot's (baseobjects.py),
    # there to resolve a name, and the count `classes` prints is not of those.
    own = fr.strings
    if fr.base_first_ref:
        own = {ref: s for ref, s in own.items() if ref >= fr.first_ref}
    return Program(epoch_name=hdr.epoch.name, dart=hdr.epoch.dart, strings=own,
                   classes=classes, num_objects=hdr.num_objects,
                   num_predefined_cids=hdr.epoch.num_predefined_cids)


@kept
def recover_program(path) -> Program:
    """Full pipeline on the isolate snapshot: header -> alloc walk -> fill walk ->
    resolve names/owners/fields/superclasses. Fail-loud on unknown epoch or desync."""
    from .source import read_binary
    src = read_binary(path)
    container = open_container(src.data)
    blob = container.symbol_bytes(images(container, src.label).data)
    hdr = parse_blob(blob, "isolate", strict=True)
    if hdr.epoch is None:
        raise UnknownEpoch(f"unknown epoch for {src.label}")
    st = ReadStream(blob, 52)
    st.read_cstring()
    for _ in range(5):
        st.read_unsigned()
    clusters = walk_alloc(st, hdr.num_base_objects, hdr.num_objects, hdr.num_clusters,
                          epoch=hdr.epoch, is_root_unit=True, arch=hdr.arch)
    fr = walk_fill(st, clusters, hdr.epoch, arch=hdr.arch,
                   base=base_objects(container, hdr, src.data))
    return build_program(fr, hdr)


def decompile_class(path, class_name: str, max_methods: int = 40,
                    structured: bool = True, tier: int = 3,
                    sigs: str | None = None) -> str | None:
    """The unified JADX-for-Flutter view: the Tier 0 class header (extends + members)
    with each method's body, at the requested tier:
      tier 3 (default): expression reconstruction (pseudo-Dart statements)
      tier 2:           control-flow skeleton with annotated arm64 bodies
      tier 1:           block-labelled annotated arm64 (structured=False)
    structured=False forces tier 1."""
    from .branches import exits, row_kinds
    from .disasm import (load_instructions, disassemble_function, build_pool_map,
                         render_body, annotate, truncated_by, addr_label, rebaser,
                         cut_end, monomorphic_entry)
    from .signatures import names_with_signatures
    from .cfg import render_function
    from .expr import lift_function, make_arity_resolver, make_return_resolver
    from .dispatch import recover_selectors
    from .fields import lift_tables
    from .vmstubs import thread_jumps
    image, fr, hdr = load_instructions(path)
    from .disasm import require_tier
    require_tier(image, 1 if not structured else tier)   # x86_64 reads tier 1 (#448)
    prog = build_program(fr, hdr)
    S = fr.names                         # names, as printed (#74)

    targets = [k for k in prog.user_classes() if k.name == class_name]
    if not targets:
        return None                      # not found: caller decides how to report
    k = targets[0]

    # function name+ref by owner class ref
    cls_ref = {kk.name: kk.ref for kk in prog.classes}
    my_ref = cls_ref.get(class_name)
    method_refs = [(S.get(nr, ""), ref, kt) for ref, nr, ow, kt in fr.functions
                   if ow == my_ref and S.get(nr)]

    pc_to_name, signote = names_with_signatures(image, fr, sigs)
    pool_map = build_pool_map(fr, getattr(image, "arch", None))

    tname = {1: "Tier 1 annotated " + (getattr(getattr(image, "arch", None), "name", None) or "arm64"),
             2: "Tier 2 control-flow", 3: "Tier 3 expressions"}
    lvl = 1 if not structured else tier
    head = f"class {k.name}"
    if k.super_name and k.super_name != "Object":
        head += f" extends {k.super_name}"
    lines = [f"// jadart decompile ({tname.get(lvl, 'Tier 3 expressions')}, "
             f"epoch {prog.epoch_name}, dart {prog.dart})"]
    if signote:
        lines.append(f"// {signote}")
    lines.append(head + " {")
    # an instance method receives `this` in x1, the first argument (receiver_for)
    arity = make_arity_resolver(image) if lvl >= 3 else None
    entry = entry_names(image, fr, hdr, arity) if lvl >= 3 else None
    returns = make_return_resolver(image, fr) if lvl >= 3 else None
    selectors = recover_selectors(image, fr, hdr) if lvl >= 3 else None
    layout, allocs, casts = (lift_tables(image, fr, False) if lvl >= 3
                             else (None, None, None))
    thread = thread_jumps(image)
    for nm, ref, kt in sorted(method_refs)[:max_methods]:
        disp = nm.split(":", 1)[1] if nm.startswith(("get:", "set:")) else nm.rstrip(".")
        dis = disassemble_function(image, ref)
        if not dis:
            lines.append(f"  {disp}();  // no code (inlined / abstract / no range)")
            continue
        cr = image.code_ranges[ref]
        cut = truncated_by(cr, dis)
        note = f", TRUNCATED: {len(dis)} of {len(dis) + cut} instructions" if cut else ""
        # The names the tier 3 body reads its arguments by. The other tiers print the
        # machine's registers, so their brackets stay empty, as they were. Asked after
        # the lift, which says which stack arguments the body read by name (#420).
        body = None
        if lvl >= 3:
            ann = annotate(dis, pc_to_name, pool_map, kinds=row_kinds(image, dis))
            body = lift_function(ann, pool_map, receiver=entry.names(cr),
                                 arity=arity, indent="  ", depth=2,
                                 selectors=selectors,
                                 arch=getattr(image, "arch", None),
                                 fields=layout.for_function(ref),
                                 allocs=allocs, casts=casts,
                                 show=rebaser(image), cut_end=cut_end(cr, dis),
                                 returns=returns,
                                 mono=monomorphic_entry(image, cr),
                                 stack=entry.stack(cr), thread=thread)
        elif lvl == 2:
            ann = annotate(dis, pc_to_name, pool_map, kinds=row_kinds(image, dis))
            body = render_function(ann, exits=exits(image, dis),
                                   cut_end=cut_end(cr, dis), indent="  ", depth=2,
                                   show=rebaser(image))
        else:
            body = render_body(dis, pc_to_name, pool_map, indent="      ",
                               kinds=row_kinds(image, dis), show=rebaser(image))
        params = entry.params(cr, body) if entry is not None else ""
        lines.append(f"  {disp}({params}) {{  // {addr_label(image, cr.pc_offset)}, "
                     f"{cr.size} bytes{note}")
        lines.extend(body)
        lines.append("  }")
    lines.append("}")
    return "\n".join(lines)


def emit_tier0(prog: Program, name_filter: str | None = None) -> str:
    """Render a Tier 0 skeleton: classes with superclass, fields, and methods."""
    def keep(k: Klass) -> bool:
        if name_filter is None:
            return True
        return name_filter in k.name or any(name_filter in m.name for m in k.members)

    order = {"field": 0, "ctor": 1, "getter": 2, "setter": 3, "method": 4}
    out = []
    for k in sorted(prog.user_classes(), key=lambda x: x.name):
        if not keep(k):
            continue
        head = f"class {k.name}"
        if k.super_name and k.super_name != "Object":
            head += f" extends {k.super_name}"
        out.append(head + " {")
        seen = set()
        for m in sorted(k.members, key=lambda m: (order.get(m.kind, 9), m.name)):
            # strip Dart's internal name decorations (get:/set: prefixes, ctor trailing dot)
            nm = m.name.split(":", 1)[1] if m.name.startswith(("get:", "set:")) else m.name
            if m.kind == "field":
                # The offset is where the reader goes when the receiver is a bare register
                # and the name cannot be substituted: `x2.field_0x18` is this slot.
                where = (f";   // @0x{m.offset:x}" + (" unboxed" if m.unboxed else "")
                         if m.offset >= 0 else ";")
                sig, suffix = nm, where
            elif m.kind == "getter":
                sig, suffix = f"get {nm}", ";"
            elif m.kind == "setter":
                sig, suffix = f"set {nm}(_)", " { ... }"
            elif m.kind == "ctor":
                sig, suffix = f"{nm.rstrip('.')}()", " { ... }"
            else:
                sig, suffix = f"{nm}()", " { ... }"
            if (m.kind, sig) in seen:
                continue
            seen.add((m.kind, sig))
            out.append(f"  {sig}{suffix}")
        out.append("}")
    return "\n".join(out)
