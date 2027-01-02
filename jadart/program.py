"""The class and function model of a program, and the Tier 0 listing printed from it.

`recover_program` runs the alloc walk and the fill walk over the isolate snapshot, and
`build_program` resolves the result into a `Program`: every class with its name,
superclass, library, fields and methods. `emit_tier0` prints that as a skeleton in Dart
syntax, without bodies, which need the instruction lift. `decompile_class` prints one
class with the bodies.

`EntryNames` says what the argument registers and stack slots hold when a function is
entered. The lifter and the signature lines both take their parameter names from it.
"""
from __future__ import annotations

import contextlib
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
    static: bool = False    # fields: a static, which has no place in an instance
    slot: int = -1          # static fields: byte offset in the isolate's field table, -1
                            # where the id is shared or not this table's (fields.py)
    ref: int = 0            # functions: the Function object

    def where(self) -> str:
        """The comment a class listing puts after a field: where its value is kept."""
        if self.static:
            return "   // static" + (f" @0x{self.slot:x}" if self.slot >= 0 else "")
        if self.offset < 0:
            return ""
        return f"   // @0x{self.offset:x}" + (" unboxed" if self.unboxed else "")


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
        """{library url: [Klass]}, for every class that records a library.

        The url comes from the snapshot, and an app's own classes sit under its own
        package, e.g. "package:myapp/main.dart", so application code is told from
        framework code without a reference binary or a list of known packages."""
        out: dict = {}
        for k in self.classes:
            if k.library:
                out.setdefault(k.library, []).append(k)
        return out

    def app_library(self) -> str:
        """The url of the library that declares the top-level `main`, or "" where there
        is not exactly one. A Dart program starts there, so its package is the app's own.
        The class tree states it, so it costs no function table (behavior.app_package
        takes it from that one)."""
        libs = {k.library for k in self.classes if k.name == "::" and k.library
                and any(m.name == "main" for m in k.members)}
        return libs.pop() if len(libs) == 1 else ""

    def user_classes(self) -> list:
        """The classes with a real name and a class id past the predefined ones.

        The boundary is the epoch's where it states one. The bundled table in cids.py
        is generated from a newer SDK with a different number of predefined cids, and
        would drop a class at the boundary."""
        b = self.num_predefined_cids or C.NUM_PREDEFINED_CIDS
        return [k for k in self.classes
                if (k.class_id & 0xFFFFFFFF) >= b and k.name and not k.name.startswith("<")]


# FOR_EACH_RAW_FUNCTION_KIND, raw_object.h, in declaration order. Function.kind_tag
# carries the index in its low five bits, so removing a kind renumbers everything after
# it, which Dart 3.15 did. The list is versions.FUNCTION_KINDS, the numbering of 2.19.0
# to 3.14.5, and the fill pass rewrites the kind of any release that declares another
# list into it (Epoch.function_kinds), so every reader below sees one numbering. When a
# release is registered, compare its list:
#
#   python3 tools/gen_epoch.py --tag TAG      # prints function_kinds where it differs
_FUNCTION_KINDS = versions.FUNCTION_KINDS
_KIND_INDEX = {name: i for i, name in enumerate(_FUNCTION_KINDS)}
#: The kinds whose implicit parameter is the closure they were called through.
_CLOSURE_KINDS = frozenset({_KIND_INDEX["ClosureFunction"],
                            _KIND_INDEX["ImplicitClosureFunction"]})
#: The kinds a selector can name (Function::IsDynamicFunction, object.cc). A constructor
#: or the initializer of a field is no cell of the dispatch table, though its code can be
#: one a cell holds.
_SELECTOR_KINDS = frozenset(_KIND_INDEX[n] for n in (
    "RegularFunction", "GetterFunction", "SetterFunction", "ImplicitGetter",
    "ImplicitSetter", "MethodExtractor", "NoSuchMethodDispatcher",
    "InvokeFieldDispatcher", "DynamicInvocationForwarder", "RecordFieldGetter"))
#: The kinds that are handed their receiver and nothing else: a written getter, the
#: implicit getter of an instance field, the `get:foo` that tears `foo` off, and a record
#: field's getter (#571).
_GETTER_KINDS = frozenset(_KIND_INDEX[n] for n in (
    "GetterFunction", "ImplicitGetter", "MethodExtractor", "RecordFieldGetter"))

# Only the kinds that get a label; anything else prints as a plain method.
_FN_KIND = {_KIND_INDEX["Constructor"]: "ctor",
            _KIND_INDEX["GetterFunction"]: "getter",
            _KIND_INDEX["SetterFunction"]: "setter"}


def _decode_fn_kind(kind_tag: int) -> str:
    return _FN_KIND.get(kind_tag & 0x1F, "method")


# Kinds whose staticness the SDK's own comments fix by definition, so `static_bit` can use
# them as witnesses: ImplicitGetter/ImplicitSetter are "for instance fields",
# MethodExtractor returns "a closure on the receiver", the dispatchers and the dynamic
# forwarder all act on a receiver, and ImplicitStaticGetter is "for static fields".
_KIND_INSTANCE = frozenset(_KIND_INDEX[n] for n in (
    "ImplicitGetter", "ImplicitSetter", "MethodExtractor", "NoSuchMethodDispatcher",
    "InvokeFieldDispatcher", "DynamicInvocationForwarder", "RecordFieldGetter"))
_KIND_STATIC = frozenset({_KIND_INDEX["ImplicitStaticGetter"]})


def static_bit(fr) -> int | None:
    """Which bit of Function.kind_tag is StaticBit in this binary, or None when no bit or
    more than one bit fits. On None the caller must claim nothing about staticness.

    The position is not hardcoded. `StaticBit = ModifierBits::kNextBit`, and ModifierBits
    sits above RecognizedBits, which sits above KindBits (object.h), so a change of any
    width moves it, and a wrong constant would mislabel every method without an error. The
    bit is solved for instead: it is the one that is 0 for every function of a kind that
    is always an instance's and 1 for every function of a kind that is always static. With
    few witnesses several bits can fit, and that is reported as None. It is bit 16 on
    2.19.6 through 3.12.2.
    """
    inst = [kt for _r, _n, _o, kt in fr.functions if (kt & 0x1F) in _KIND_INSTANCE]
    stat = [kt for _r, _n, _o, kt in fr.functions if (kt & 0x1F) in _KIND_STATIC]
    if not inst or not stat:
        return None
    fits = [b for b in range(32)
            if all(not (k >> b) & 1 for k in inst) and all((k >> b) & 1 for k in stat)]
    return fits[0] if len(fits) == 1 else None


def static_function_refs(fr) -> frozenset:
    """Refs of the functions that take no receiver. Empty when the static bit does not
    calibrate, and every caller then treats functions as instance methods."""
    b = static_bit(fr)
    if b is None:
        return frozenset()
    return frozenset(r for r, _n, _o, kt in fr.functions if (kt >> b) & 1)


def instance_function_refs(fr) -> frozenset:
    """Refs of the Functions that take a receiver: those with the static bit clear, or
    every Function where the bit does not calibrate.

    Only a Function is ever in it. A range whose Code has another owner, or no Code at
    all, belongs to no Function this snapshot still describes, so nothing says it takes
    a receiver (#259)."""
    static = static_function_refs(fr)
    return frozenset(r for r, _n, _o, _kt in fr.functions if r not in static)


def _not_all_instance(image, fr) -> frozenset:
    """The refs of the Functions whose body is also the body of a function that is not
    stated to be an instance one (disasm.shared_bodies). x1 is `this` for the one and the
    first parameter for the other, so in that body it is a register."""
    from .disasm import shared_bodies
    shared = shared_bodies(image, fr)
    return frozenset(ref for pc, refs in shared.items()
                     if shared.static.get(pc) is not False for ref in refs)


def receiver_for(owner_ref: int, *, instance_refs: frozenset) -> dict:
    """The lifter's `receiver` argument: `{"x1": "this"}` where the code is an instance
    method's, and {} everywhere else.

    `owner_ref` is the owner of the range's Code (CodeRange.owner_ref) and `instance_refs`
    is instance_function_refs(fr). It is keyword-only so that a caller passing a set of
    static functions by position fails here (#259).

    In a static or top-level function x1 is the first real parameter, so naming it `this`
    would attribute field accesses to a receiver the function was never handed. The same
    holds where the owner is not a Function: an allocation stub is owned by a Class, a
    type-testing stub by a type, a VM stub by null, and an obfuscated build drops the
    owner of many ranges. Whether such a range takes a receiver is not stated, so x1 stays
    a register.

    Nothing else in the snapshot settles it. The dispatch table holds only instance
    methods, but AOT shares one Code between functions whose instructions match, so a
    target can be a static function's code too. The monomorphic-entry flag marks only
    instance code, and the Code objects that have it already have a Function owner."""
    return {"x1": "this"} if owner_ref in instance_refs else {}


class EntryNames:
    """What the argument registers hold when a function is entered, per code range: the
    lifter's `receiver` map (`names`) and the list a signature line prints (`params`).

    x1 is `this` exactly where `receiver_for` says so. Any other register gets a name only
    where three things hold, each read from the binary:

    * the release passes fixed parameters in registers, which is Dart 3.4 on
      (hooks._register_cc);
    * the code is a Dart function's, of a kind the VM does not always call through the
      stack (`_function_code`);
    * the body reads the register before it writes it, by the pass that also gives a
      callee's arity (expr.make_arity_resolver, entry_args). Compiled Dart reads no
      register it was not handed, so a register of
      DartCallingConvention::kCpuRegistersForArgs read that way holds an argument.

    Where the resolver declines (an arguments descriptor, stack arguments only, a double
    in a V register) nothing is named and the body keeps its bare registers.

    `aN` is the value the function was entered with in register N of x1, x2, x3, x5, x6,
    x7, counted from 0, so `a0` is where an instance method has `this` and `a1` is always
    what arrived in x2. A direct call to the function prints its arguments in the same
    order (Lifter._call_args). N is not a position in the Dart parameter list, which the
    snapshot does not state: a double is passed in a V register, so in `f(double a, Object
    b)` it is `b` that arrives in x1.

    Whether a register still holds that value at a given use is the lifter's to decide:
    `Lifter._leaf` prints the name only while the state map has never recorded the
    register, on any path."""

    def __init__(self, image, fr, epoch, arity):
        from .expr import LIFTABLE_ARCHS, TARGETS
        arch = getattr(getattr(image, "arch", None), "name", None)
        self._image = image
        tgt = TARGETS.get(arch) if arch in LIFTABLE_ARCHS else None
        self._fpu = tgt.fpu_args if tgt is not None else ()
        self._arity = arity
        self._instance = instance_function_refs(fr) - _not_all_instance(image, fr)
        self._owners, self._discarded = _function_code(image, fr, epoch)
        #: Empty where tier 3 does not lift the target or the release has no register
        #: convention. The resolver is then never asked.
        has_code = bool(self._owners or self._discarded)
        self._regs = tgt.arg_regs if tgt is not None and has_code else ()
        # The source of the names of stack arguments: the counts in each Function's
        # signature (#420). Only for a target tier 3 lifts.
        self._fr = fr if tgt is not None else None
        self._kinds = None
        from .hooks import _register_cc
        self._reg_cc = epoch is not None and _register_cc(epoch.dart)
        # Whether a callee takes a receiver, for a call that hands it a double
        # (expr.Lifter._plan_fpu, #408). Only where the static bit calibrates: the
        # fallback that treats every Function as an instance method would give a static
        # one a receiver it is not handed.
        self._static = static_function_refs(fr) if static_bit(fr) is not None else None
        if self._static is not None and getattr(arity, "owner", None) is not None:
            arity.receiver = self._takes_receiver
            # The kind of each parameter the callee's signature declares, where it kept
            # one (`_param_kinds`, #408).
            if self._fr is not None and epoch is not None:
                self._epoch, self._could = epoch, None
                arity.params = lambda pc: self._param_kinds(arity.owner(pc))
                # The most registers of each class a callee is handed (#571).
                self._kind = {r: k & 0x1F for r, _n, _o, k in fr.functions}
                self._on, self._starts = None, None
                arity.takes, arity.entered = self._takes, self._entered
                self._int_args, self._names = {}, None
                arity.takes_int = self._takes_int
                arity.alone = lambda pc: len(self._run_as(pc)) == 1 and self._whole

    def ready(self) -> None:
        """Build the tables of the whole program that the first questions build: which
        Functions run the code of each range, the kind of each, the classes a double
        may be declared as, and the names a callee's code is read with. For a caller
        about to fork, whose children would each build their own (export)."""
        if getattr(self, "_on", 0) is None:
            self._run_as(0)
        if self._fr is not None:
            if getattr(self, "_could", 0) is None:
                self._could = _double_supertypes(self._fr, self._epoch.cid_table)
            if self._kinds is None:
                self._kinds = {r: kt & 0x1F for r, _n, _o, kt in self._fr.functions}
        if getattr(self, "_names", 0) is None and self._image.arch.compressed:
            from .disasm import function_name_by_pc
            self._names = function_name_by_pc(self._image, self._fr)

    def _takes_int(self, pc, at):
        """"smi" or "int" where the code a call to `pc` lands on proves that it takes a
        tagged value at `at`, or an unboxed int, else None (rawslots.argument_kind).
        Only a target with compressed pointers tells the two apart."""
        key = pc, at
        if key not in self._int_args:
            from .disasm import function_name_by_pc
            from .rawslots import argument_kind
            cr, got = self._arity.covers(pc), None
            if cr is not None and self._image.arch.compressed:
                if self._names is None:         # of the whole binary, so worked out once
                    self._names = function_name_by_pc(self._image, self._fr)
                got = argument_kind(self._image, cr, pc, at, self._names)
            self._int_args[key] = got
        return self._int_args[key]

    def _takes_receiver(self, pc):
        """True where the code covering `pc` is an instance method's, False where it is
        a static function's, and None where no Function this snapshot describes owns
        it, as with the discarded Code of an obfuscated build."""
        o = self._arity.owner(pc)
        if o in self._static:
            return False
        return True if o in self._instance else None

    def _takes(self, ref):
        """(the most x, the most V) argument registers the Function `ref` is handed its
        arguments in, by its kind and, where it kept one, its signature (#571).

        A getter takes only its receiver, and a kind the VM calls through the stack
        (hooks.STACK_KINDS) takes no register. A signature gives as many of each as it
        declares parameters that may go there (`_param_kinds`). Without one, a setter
        takes its receiver and one argument in the next register of either class, and
        any other kind may take them all."""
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
        """`_takes` for whatever Function the code at `pc` runs as: a register past those
        holds nothing on entry.

        AOT keeps one copy of code that comes out the same, so this is the most any
        Function with this code takes, and the snapshot has to have kept them all.
        Where it dropped some, as an obfuscated build does, the answer is every
        register, unless each Function it kept takes none: a dropped one with the same
        code reads none either, so its calls hand over the same values."""
        refs = self._run_as(pc)
        got = [self._takes(r) for r in refs]
        if not got or not self._whole and any(g != (0, 0) for g in got):
            return len(self._regs), len(self._fpu)
        return max(g[0] for g in got), max(g[1] for g in got)

    def _run_as(self, pc) -> tuple:
        """The Functions whose code_index names the range that covers `pc`. Also sets
        `_whole`, whether the snapshot kept every Function that has code: the range of
        a dropped one has no owner, or a Smi for one (`_function_code`)."""
        import bisect
        if self._on is None:
            fr, image = self._fr, self._image
            by: dict = {}
            for ref, ci in fr.func_code_index.items():
                by.setdefault(ci, []).append(ref)
            # Two entries can be at one address (Epoch.code_text_inline).
            on: dict = {}
            for i, at in enumerate(image.pcs, 1):       # not `pc`, which was asked for
                on[at] = on.get(at, ()) + tuple(by.get(i, ()))
            self._starts = sorted(cr.pc_offset for cr in image.all_ranges)
            self._whole = not any(cr.owner_ref == -1 or cr.owner_ref in fr.smi_values
                                  for cr in image.all_ranges)
            self._on = on               # last, so a build that stops leaves no table
        i = bisect.bisect_right(self._starts, pc) - 1
        return self._on.get(self._starts[i], ()) if i >= 0 else ()

    def _param_kinds(self, o):
        """(whether the first parameter is implicit, a "d" or an "x" for each one after
        it) for the Function `o`, from the signature it kept. None where it kept none or
        the parameters are not all in registers.

        "d" is a parameter that may be passed as an unboxed double in a V register, and
        "x" one that cannot be. The snapshot does not say which are unboxed: that is the
        type flow analysis's `UnboxingInfoMetadata` (expr._return_registers). But a
        parameter is unboxed only where its inferred type is a non-nullable subtype of
        `double` (_getUnboxingType in type_flow/unboxing_info.dart), and the declared type
        bounds the inferred one. So a parameter declared as a class that is no supertype
        of double (`String`, `int`, `Size`) is "x", and one declared as `double`, `num`,
        `Object`, `Comparable`, a top type, a type parameter or anything this cannot place
        is "d". The supertypes of double are found by class id, so an obfuscated build,
        which renames `Comparable`, reads the same.

        Declined: a generic function, which may be handed a type argument vector; one
        with optional parameters, which is handed an arguments descriptor; the code of
        a dropped Function; and a signature whose count and types disagree."""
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
        """(the resolver's count, the registers to name) for the code at `cr`. (None,
        ()) where the resolver is not asked or declines, and no registers where the
        code is not a function's."""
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

        The count is the signature's packed_parameter_counts
        (fillwalk.FillResult.ftype_counts), laid out by UntaggedFunctionType in
        raw_object.h, 2.19.6 to 3.13.0: one bit of implicit parameters (the receiver or
        the closure), one saying the optional ones are named, fourteen bits of fixed
        parameters, the implicit one among them, and fourteen of optional ones.

        The place is the calling convention's. Before 3.4, and for the kinds the VM always
        calls through the stack (hooks.STACK_KINDS), every fixed parameter is pushed, the
        first one first, so parameter i of n sits at FP + 0x10 + 8 * (n - 1 - i) once the
        frame is set up.

        From 3.4 a function of another kind is handed its first six in registers and the
        rest on the stack, unless it is generic or the type flow analysis kept them all on
        the stack, which the snapshot does not say. The entry code does: a function that
        reads only the stack and has no more than six parameters takes all of them there.
        One that reads registers and the stack (a StackArity) is declined: a double it
        never reads may have taken a V register, and then the registers do not say where
        the stack part starts.

        The name is the parameter's index in that order, `a0` first. The first is `this`
        where it is the implicit parameter of an instance method; a closure's implicit
        parameter is the closure and keeps `a0`. This says only which slot each parameter
        was pushed to: the lift decides where a slot still holds it (expr._args_kept).

        Also declined, so that the slots print as frame reads: a function with optional
        parameters, which copies them into its frame by its arguments descriptor; a
        generic one, which may be handed a type argument vector; an entry that reads
        the arguments descriptor; and, from 3.4, a function that reads a double
        argument, or has more than six parameters and reads only the stack, since some
        may have been handed in registers."""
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
        register arguments by, in call order and without the receiver. Empty where it
        reads none, and `...` where the list is not known, as a call prints it. A function
        that takes more on the stack ends in `...`.

        A parameter the body never reads is not listed, so `f(a1, a3)` does not say how
        many parameters the Dart function declares.

        `body` is the function's lifted Body. Where it read its stack arguments by name
        (`stack`, #420) the list is every parameter the signature counts, without the
        receiver, whether the body reads it or not."""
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
    """The class ids a parameter may be declared as and still be handed a double:
    `_Double`, every class above it by superclass and by interface, and the top and bottom
    types.

    Empty where the walk from `_Double` does not reach both `num` and `Object`. Nothing
    then says a declared type cannot hold a double (EntryNames._param_kinds). `Object`
    is kInstanceCid, the Dart class; kObjectCid is the VM's own."""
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

    A range qualifies in one of three ways, each read from the snapshot:

    * its Code is owned by a Function whose kind the VM does not always call through the
      stack (hooks.STACK_KINDS, which is `MaxNumberOfParametersInRegisters` in object.cc);
    * its Code is owned by a Smi holding the Function class id. The precompiler leaves
      that behind when it drops a Function and keeps its Code: `owner =
      WeakSerializationReference::New(owner, Smi::New(owner.GetClassId()))`
      (precompiler.cc, drop_function, 3.12.2), and the serializer writes the replacement;
    * it has no Code object at all, an instructions-table entry below
      `first_entry_with_code`. Only a function's Code is discarded: `if
      (!code.IsFunctionCode() || code.IsUnknownDartCode()) return;` (precompiler.cc,
      DiscardCodeObjects, 3.12.2).

    Everything else is left out on purpose. An allocation stub is owned by its Class, a
    type-testing stub by its type, and the VM's own stubs by nothing. Each takes its
    operands in the registers of its own ABI (constants_arm64.h, TypeTestABI: the instance
    in x0, the type arguments in x2 and x1), so what x1 holds there is not a Dart
    argument.

    These facts were read at 3.12.2 and are unchanged at 3.13.0: the argument registers,
    TypeTestABI's preserved registers, drop_function, DiscardCodeObjects and
    MaxNumberOfParametersInRegisters. `_register_cc` has no upper bound, so repeat the
    check when a release newer than 3.13 is registered.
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
    """The Program model of a completed fill walk: names, owners, fields and superclasses.

    Names and library urls come out of the binary and are printed, so they are escaped
    and cut as names (fill.visible, #74, #94). `raw` keeps them as written, for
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

    # A Function's owner is a Class or a PatchClass (raw_object.h:1553-1554 at
    # 3.12.2), and a PatchClass stands for the class it wraps (:1344-1349), as for a
    # Field below. Every other listing reads it so (callgraph.owner_class).
    from .callgraph import owner_class
    for ref, name_ref, owner_ref, kind_tag in fr.functions:
        owner = by_ref.get(owner_class(fr, owner_ref))
        nm = S.get(name_ref, "")
        if owner and nm:
            owner.members.append(Member(name=nm, kind=_decode_fn_kind(kind_tag),
                                        ref=ref))
    # A surviving Field still says where it lives, so Tier 0 prints the layout too
    # (fields.py).
    from .fields import recover_fields, recover_statics, _STATIC_BIT
    layout = recover_fields(fr, hdr.arch)
    statics = recover_statics(hdr, fr)
    for ref, name_ref, owner_ref in fr.fields:
        owner = by_ref.get(owner_ref) or by_ref.get(fr.patch_class.get(owner_ref, -1))
        nm = S.get(name_ref, "")
        if owner and nm:
            off = layout.offset_of.get(ref, -1)
            fi = layout.by_class.get(owner.ref, {}).get(off)
            slot = statics.slot(ref)
            bits = fr.field_meta.get(ref)
            owner.members.append(Member(
                name=nm, kind="field", offset=off, unboxed=bool(fi and fi.unboxed),
                static=bool(bits and (bits[0] >> _STATIC_BIT) & 1),
                slot=-1 if slot is None else slot))

    # Only the program's own strings: a base object's belongs to the vm snapshot
    # (baseobjects.py). It is there to resolve a name and is not part of the count
    # `classes` prints.
    own = fr.strings
    if fr.base_first_ref:
        own = {ref: s for ref, s in own.items() if ref >= fr.first_ref}
    return Program(epoch_name=hdr.epoch.name, dart=hdr.epoch.dart, strings=own,
                   classes=classes, num_objects=hdr.num_objects,
                   num_predefined_cids=hdr.epoch.num_predefined_cids)


@kept
def recover_program(path) -> Program:
    """The Program of the isolate snapshot in the binary at `path`. Raises UnknownEpoch
    for a snapshot hash that is not registered, and fails on a walk that loses its
    place."""
    from .source import read_binary
    src = read_binary(path)
    container = open_container(src.data)
    blob = container.symbol_bytes(images(container, src.label).data)
    hdr = parse_blob(blob, "isolate", strict=True)
    if hdr.epoch is None:
        raise UnknownEpoch(f"unknown epoch for {src.label}")
    st = ReadStream.at_clusters(hdr.epoch, blob)
    clusters = walk_alloc(st, hdr.num_base_objects, hdr.num_objects, hdr.num_clusters,
                          epoch=hdr.epoch, is_root_unit=True, arch=hdr.arch)
    fr = walk_fill(st, clusters, hdr.epoch, arch=hdr.arch,
                   base=base_objects(container, hdr, src.data))
    return build_program(fr, hdr)


class SeveralClasses(LookupError):
    """A class name given without its library key that more than one private class has.
    `names` are their full names, each of which picks one.

    Or, with `same` set, one name that more than one class has: two libraries each
    declare a `TextStyle`, and on an obfuscated build two such classes are recovered
    as one name too, since the obfuscator gives a name one word wherever it is
    declared. `names` then says where each is, `libraries` holds those urls, none is
    picked, and a library given to decompile_class picks one."""

    def __init__(self, asked: str, names: list, same: bool = False,
                 libraries: list = ()):
        super().__init__(asked)
        self.asked, self.names, self.same = asked, names, same
        self.libraries = list(libraries)


def classes_named(prog, class_name: str, fr=None) -> list:
    """The user classes called `class_name`: by the exact name, else by the name with
    its library key left out, the way a function is found (disasm.same_name). With the
    FillResult `fr` a recovered name is also found unmarked and under the name the
    binary has (identifiers.spellings)."""
    if fr is not None:
        from .identifiers import spellings
        for spelled in spellings(fr, class_name):
            got = classes_named(prog, spelled)
            if got:
                return got
        return []
    from .disasm import same_name
    user = prog.user_classes()
    # Last, the classes the VM predefines (Object, String, _GrowableList). They hold
    # compiled methods too and `export` prints them, so they can be asked for.
    core = [k for k in prog.classes if k.name and not k.name.startswith("<")]
    return ([k for k in user if k.name == class_name]
            or [k for k in user if same_name(class_name, k.name)]
            or [k for k in core if k.name == class_name]
            or [k for k in core if same_name(class_name, k.name)])


def decompile_class(path, class_name: str, max_methods: int = None,
                    structured: bool = True, tier: int = 3,
                    sigs: str | None = None,
                    sigs_any_release: bool = False,
                    library: str | None = None, notes=None) -> str | None:
    """The class named `class_name` as text, its header and each method's body, or None
    where the program has no such class. The body is printed at the requested tier:

      tier 3 (default): expression reconstruction (pseudo-Dart statements)
      tier 2:           control-flow skeleton with annotated machine code
      tier 1:           block-labelled annotated machine code

    `structured=False` forces tier 1. Every method is printed, as `export` prints the
    class. `max_methods` cuts the class there, and its last line then says how many
    methods were left out. `notes` is what a reader gave the binary (notes.Notes)."""
    from .branches import exits, row_kinds
    from .disasm import shared_bodies
    from .disasm import (load_instructions, disassemble_function, build_pool_map,
                         render_body, annotate, truncated_by, addr_label, rebaser,
                         cut_end, monomorphic_entry)
    from .signatures import names_with_signatures
    from .cfg import render_function
    from .expr import (image_target, lift_function, make_arity_resolver,
                       make_return_resolver)
    from .dispatch import recover_selectors
    from .fields import lift_tables
    from .vmstubs import thread_jumps
    image, fr, hdr = load_instructions(path)
    from .disasm import require_tier
    require_tier(image, 1 if not structured else tier)
    if sigs:
        # the identifiers too, so that a class is printed here as everywhere else
        from .signatures import with_identifiers
        fr = with_identifiers(path, image, fr, hdr, sigs, sigs_any_release)
    given = notes.on(image, fr, hdr) if notes else None
    prog = build_program(fr, hdr)
    S = fr.names                         # names, as printed (#74)

    targets = classes_named(prog, class_name, fr)
    if not targets:
        return None                      # not found: caller decides how to report
    if library:
        # as `classes -l`: a part of the url, and the whole url where one class has it
        targets = ([kk for kk in targets if kk.library == library]
                   or [kk for kk in targets if library in (kk.library or "")])
        if not targets:
            return None
    if len({kk.name for kk in targets}) > 1:
        raise SeveralClasses(class_name, sorted({kk.name for kk in targets}))
    if len(targets) > 1:
        # One name, several classes: the first was printed and nothing said so.
        targets.sort(key=lambda kk: (kk.library or "", kk.class_id))
        raise SeveralClasses(
            class_name, [f"{kk.name} in {kk.library or 'a library with no url'}"
                         for kk in targets], same=True,
            libraries=[kk.library or "" for kk in targets])
    k = targets[0]
    my_ref = k.ref
    from .callgraph import owner_class
    method_refs = [(S.get(nr, ""), ref, kt) for ref, nr, ow, kt in fr.functions
                   if owner_class(fr, ow) == my_ref and S.get(nr)]

    pc_to_name, signote = names_with_signatures(image, fr, sigs)
    pool_map = build_pool_map(fr, getattr(image, "arch", None), image)
    # Tiers 1 and 2 only print a name, so a given one can stand in the table.
    shown = given.listed(pc_to_name) if given else pc_to_name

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
    if given:
        lines += given.members(my_ref)
    # an instance method receives `this` in x1, the first argument (receiver_for)
    arity = make_arity_resolver(image) if lvl >= 3 else None
    entry = entry_names(image, fr, hdr, arity) if lvl >= 3 else None
    returns = make_return_resolver(image, fr) if lvl >= 3 else None
    selectors = recover_selectors(image, fr, hdr) if lvl >= 3 else None
    layout, allocs, casts = (lift_tables(image, fr, False) if lvl >= 3
                             else (None, None, None))
    thread = thread_jumps(image)
    # The lifter's tables for this image, bound over the bodies of the class and not
    # at each one, which forgets between two of them what the operands of the first
    # read as (export.lifting).
    with image_target(image) if lvl >= 3 else contextlib.nullcontext():
        for nm, ref, kt in sorted(method_refs)[:max_methods]:
            disp = (nm.split(":", 1)[1] if nm.startswith(("get:", "set:"))
                    else nm.rstrip("."))
            dis = disassemble_function(image, ref)
            if not dis:
                lines.append(f"  {disp}();  // " + (_elsewhere(image, fr, ref) or
                             "no code (inlined / abstract / no range)"))
                continue
            cr = image.code_ranges[ref]
            cut = truncated_by(cr, dis)
            note = (f", TRUNCATED: {len(dis)} of {len(dis) + cut} instructions"
                    if cut else "")
            # Only the tier 3 body reads its arguments by name. The other tiers print
            # registers, so their brackets stay empty. `entry.params` is asked after the
            # lift, which says which stack arguments the body read by name (#420).
            body = None
            show = rebaser(image, fr if lvl >= 3 else None)
            if lvl >= 3:
                if given:
                    show = given.printer(show, pc_to_name)
                ann = annotate(dis, pc_to_name, pool_map, kinds=row_kinds(image, dis))
                body = lift_function(ann, pool_map, receiver=entry.names(cr),
                                     arity=arity, indent="  ", depth=2,
                                     selectors=selectors,
                                     arch=getattr(image, "arch", None),
                                     fields=layout.for_member(ref),
                                     allocs=allocs, casts=casts,
                                     show=show, cut_end=cut_end(cr, dis),
                                     returns=returns,
                                     mono=monomorphic_entry(image, cr),
                                     stack=entry.stack(cr), thread=thread)
            elif lvl == 2:
                ann = annotate(dis, shown, pool_map, kinds=row_kinds(image, dis))
                body = render_function(ann, exits=exits(image, dis),
                                       cut_end=cut_end(cr, dis), indent="  ", depth=2,
                                       show=show)
            else:
                body = render_body(dis, shown, pool_map, indent="      ",
                                   kinds=row_kinds(image, dis), show=show)
            params = entry.params(cr, body) if entry is not None else ""
            if given:
                body = (given.under(cr.pc_offset, disp, "    ")
                        + given.lines(body, given.receiver(layout, ref, True)))
                disp = given.head(cr.pc_offset, disp)
            n = len(shared_bodies(image, fr).owners(cr.pc_offset))
            note += f", the code of {n} functions" if n else ""
            lines.append(f"  {disp}({params}) {{  // {addr_label(image, cr.pc_offset)}, "
                         f"{cr.size} bytes{note}")
            lines.extend(body)
            lines.append("  }")
    left = len(method_refs) - len(method_refs[:max_methods])
    if left:
        lines.append(f"  // {left} more methods left out: max_methods is {max_methods}")
    lines.append("}")
    return "\n".join(lines)


def libraries_named(path, asked: str) -> list:
    """The urls of the libraries `asked` names: one whole url, else those of the source
    files whose path ends in it, `login.dart` or `lib/src/login.dart`."""
    if not asked.endswith(".dart") and ":" not in asked:
        return []                       # a class nobody has, and not a file
    from .export import library_path
    urls = sorted(recover_program(path).libraries())
    if asked in urls:
        return [asked]
    # A package's url leaves out the `lib` its files are in.
    ends = {"/" + end.replace("\\", "/").strip("/") for end in (
        asked, asked.removeprefix("lib/"))}
    return [url for url in urls if url.endswith(tuple(ends))
            or ("/" + library_path(url)).endswith(tuple(ends))]


def decompile_library(path, url: str, **how) -> str | None:
    """Every class the library `url` declares as decompile_class prints it, in the order
    of an export's file: `::`, which holds the top-level functions, then by name. `how`
    is decompile_class's. None where it declares none."""
    names = sorted(k.name for k in recover_program(path).libraries().get(url, ())
                   if k.name and not k.name.startswith("<"))
    parts = [decompile_class(path, name, library=url, **how) for name in names]
    parts = [text for text in parts if text]
    if not parts:
        return None
    # What stands over the first class is over each of them.
    head = next(k for k, line in enumerate(parts[0].split("\n"))
                if not line.startswith("//"))
    top = parts[0].split("\n")[:head]
    return "\n".join([*top, f"// lib: {url}", "", "\n\n".join(
        "\n".join(text.split("\n")[head:]) for text in parts)])


def _elsewhere(image, fr, ref) -> str:
    """What to print for a function with no Code of its own whose `code_index` names a
    body another function owns (disasm.shared_bodies), or whose Code is in a deferred
    unit's own file: where it is. "" for any other function."""
    from .disasm import addr_label, shared_bodies
    if ref in fr.deferred_owners:
        return "its code is in a deferred unit, not in this file"
    pc = shared_bodies(image, fr).body.get(ref)
    return "" if pc is None else (
        f"no code (of its own: the body at {addr_label(image, pc)}, "
        "with other functions)")


def emit_tier0(prog: Program, name_filter: str | None = None,
               libraries: bool = False, given=None) -> str:
    """The Tier 0 skeleton of `prog`: classes with superclass, fields and methods.
    `name_filter` keeps the classes whose name, or a member's name, contains it.
    `libraries` puts the library a class was declared in behind its first line. With
    `given` (notes.Given) what a reader wrote of a class stands at its head, and a
    function has the name it was given."""
    def called(m: Member) -> str:
        return given.record_of(m.ref).get("given", "") if given is not None else ""

    def keep(k: Klass) -> bool:
        if name_filter is None:
            return True
        return name_filter in k.name or any(name_filter in m.name
                                            or name_filter in called(m)
                                            for m in k.members)

    order = {"field": 0, "ctor": 1, "getter": 2, "setter": 3, "method": 4}
    out = []
    for k in sorted(prog.user_classes(), key=lambda x: x.name):
        if not keep(k):
            continue
        head = f"class {k.name}"
        if k.super_name and k.super_name != "Object":
            head += f" extends {k.super_name}"
        where = f"  // {k.library}" if libraries and k.library else ""
        out.append(head + " {" + where)
        if given is not None:
            out += given.members(k.ref)
        seen = set()
        for m in sorted(k.members, key=lambda m: (order.get(m.kind, 9), m.name)):
            # strip Dart's internal name decorations (get:/set: prefixes, ctor trailing dot)
            nm = m.name.split(":", 1)[1] if m.name.startswith(("get:", "set:")) else m.name
            own, mine = nm, called(m)
            nm = mine or nm
            if m.kind == "field":
                # The offset lets a reader find the slot when the receiver is a bare
                # register and the lift could not put the field's name in: `x2.field_0x18`
                # is this slot.
                # A static's is its word in the table the Thread points at, which a
                # body below tier 3 reads by that offset.
                sig, suffix = nm, ";" + m.where()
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
            if mine:
                suffix += f"  // the binary calls it {own}"
            out.append(f"  {sig}{suffix}")
        out.append("}")
    return "\n".join(out)
