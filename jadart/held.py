"""What an ObjectPool slot holds, read from the snapshot.

`xrefs pool` asks what any slot holds (#443). The lifter prints a slot loaded as a double
by its number (#362), and a slot holding a const instance by its class and fields (#363).

Everything here comes out of the binary and is printed, so it is bounded: a string is cut
and escaped by fill.quoted, a name comes through fr.names, an instance is spelled to at
most _CUT characters and _DEPTH levels (an instance can name itself), and each answer is
worked out once per object. Where the snapshot does not say what a thing is, the answer is
the class id or the ref. A field the class keeps unboxed is a number where rawslots.py
proves it an int or a double, and else the word itself marked `/* raw */`, since its bits
alone do not say which it is. An object of the vm snapshot is only a ref.
"""
from __future__ import annotations

import bisect
import re
import struct

from .keep import kept, settled

_M64 = 0xFFFFFFFFFFFFFFFF
#: The quiet NaN `double.nan` is on every target Dart compiles for (0.0 / 0.0 on arm64
#: and x64 alike). Another NaN has bits no literal gives back, so it is not printed.
_NAN = 0x7FF8000000000000
#: The longest an instance is spelled, as printed, and how deep it opens the instances it
#: names. Past either it ends `...`, which bounds the cost of a crafted instance that
#: names itself or a long chain of them.
_CUT = 200
_DEPTH = 2
#: How long a string a field holds may print inside an instance, quoted.
_FIELD_STR = 40
#: How many of an instance's fields `xrefs -j` lists.
_JSON_FIELDS = 64
#: An enum value's name as printed after its class: an identifier of the length a
#: person writes. Anything else in `_name` prints as a field like any other.
_ENUM_NAME = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]{0,63}\Z")
#: dart:core's `_Enum` and its `_name` field, as a snapshot names them: a private name
#: carries its library's key after an `@`.
_PRIVATE_ENUM = re.compile(r"_Enum(?:@\d+)?\Z")
_PRIVATE_NAME = re.compile(r"_name(?:@\d+)?\Z")
#: The clusters `lift_value` reads back, and the longest vector of types it spells.
_STATED = ("ClosureCid", "TypeCid", "TypeArgumentsCid")
_VECTOR = 8
#: The ref of null: the first base object of every snapshot (vmstubs.NULL_REF).
_NULL_REF = 1
#: A class name a Type prints by: an identifier, with the key of a private one.
_TYPE_NAME = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]{0,63}(?:@\d+)?\Z")


def double_text(bits: int):
    """A double's 64 bits as a literal that reads back to the same bits, or None.

    `repr` is the shortest text Python reads back to the same double, and it always has
    a point or an exponent, so an integral value cannot read as an int (`255.0`, `1e+16`).
    -0.0 keeps its sign. The infinities and the one NaN that has a name print by it."""
    bits &= _M64
    if bits == _NAN:
        return "double.nan"
    x = struct.unpack("<d", struct.pack("<Q", bits))[0]
    if x != x:
        return None
    if x in (float("inf"), float("-inf")):
        return "double.infinity" if x > 0 else "-double.infinity"
    return repr(x)


@kept
def _same_text(fr, arch):
    """The refs in the pool that `Holdings._stated` gives a text another ref of the pool
    has too. It reads every object the pool names, so it is a table of its own."""
    held, by = Holdings(fr, arch), {}
    for ref in {v for k, v in fr.pool if k == "ref"}:
        t = held._stated(ref)
        if t is not None:
            by.setdefault(t, []).append(ref)
    return settled({ref for refs in by.values() if len(refs) > 1 for ref in refs})


class _Laid(dict):
    """A class's ref -> its fields by offset, each class's found when it is first asked
    for. A table and not a function, so that it can be handed on (`Holdings.handed`)."""

    def __init__(self, layout):
        super().__init__()
        self.layout = layout

    def __missing__(self, cls):
        got = self[cls] = self.layout.for_class(cls) if self.layout is not None else {}
        return got


class Holdings:
    """What each pool slot and each object it names holds, for one FillResult.

    Built with the pool map and asked lazily: a lift asks about the few slots its body
    loads, `xrefs pool` about one. `image` is the code, where it was read: a method's
    code can prove what an unboxed field holds (rawslots.py)."""

    def __init__(self, fr, arch=None, image=None):
        self.fr = fr
        self.image = image
        self._kinds = None
        self.arch = arch
        spans = getattr(fr, "spans", None) or []
        self._spans = spans
        self._starts = [s[0] for s in spans]
        self._first = getattr(fr, "first_ref", 0)
        # Where the vm snapshot was read, the base objects from `base_first_ref` on are
        # its strings, Smis and Arrays (baseobjects.py); only those below it are made
        # by the VM and stated nowhere.
        self._vm_made = getattr(fr, "base_first_ref", 0) or self._first
        #: A FillResult made by hand, as a test makes one, may carry no instances.
        self._insts = getattr(fr, "instances", None) or {}
        self._memo = {}
        self._texts = {}
        self._tables = None
        self._groups = None
        self._same_text = None

    def __getstate__(self):
        # A copy (cache.py writes one) starts with nothing worked out: what was asked
        # so far depends on the command.
        return {**self.handed(), "_tables": None, "_groups": None, "_same_text": None,
                "_kinds": None}

    def handed(self) -> dict:
        """What a copy within one run of the program starts with, the native engine's
        (native/wire.py): the tables of `ready`, which each of its processes would else
        build again, and nothing of what was asked of single objects."""
        return {**vars(self), "_memo": {}, "_texts": {}}

    def ready(self) -> None:
        """Build the tables of the whole pool that a first question would build: of the
        classes and functions, of the instances a slot names, of the texts two objects
        share, and of the methods that say what an unboxed field holds. For a caller
        about to fork, whose children would each build their own (export)."""
        self._tab()
        self._grouped()
        if self._same_text is None:
            self._same_text = _same_text(self.fr, self.arch)
        kinds = self._slot_kinds()
        if kinds is not None:
            kinds.ready()

    # -- the slot ---------------------------------------------------------------------

    def index(self, off: int):
        """The pool index a `[PP, #off]` load of `off` reads, or None where `off` is not
        the offset of a slot."""
        from .disasm import _pool_shape
        start, size, tag = _pool_shape(self.arch)
        q, r = divmod(off + tag - start, size)
        if r or not 0 <= q < len(self.fr.pool):
            return None
        return q

    def slot(self, off: int):
        """What the slot at `off` holds, as a dict for `xrefs -j`, or None where `off` is
        not a slot. `kind` is always there; `class`, `cid`, `value` and the rest only
        where the snapshot says them."""
        idx = self.index(off)
        if idx is None:
            return None
        kind, val = self.fr.pool[idx]
        if kind == "imm":
            out = {"kind": "immediate", "value": f"0x{val & _M64:x}"}
            d = double_text(val) if self._word() == 8 else None
            if d is not None:
                out["double"] = d
            return out
        if kind == "native":
            return {"kind": "native function"}
        if kind != "ref":
            # A call site's entry the VM writes when the program runs.
            return {"kind": "runtime entry"}
        return self.object(val)

    def ref(self, off: int):
        """The ref of the object the slot at `off` holds, or None where `off` is not a
        slot or the slot holds no object."""
        idx = self.index(off)
        if idx is None:
            return None
        kind, val = self.fr.pool[idx]
        return val if kind == "ref" else None

    def text(self, off: int, label=None):
        """The slot as `xrefs pool` heads it, in one line: the pool map's label where
        it has one, else what `slot` says. None where `off` is not a slot."""
        if label is not None:
            return label
        got = self.slot(off)
        if got is None:
            return None
        k, v = got["kind"], got.get("value")
        if k == "immediate":
            d = got.get("double")
            return f"immediate {v}" + (f" ({d} as a double)" if d else "")
        if k == "instance":
            return v if v is not None else f"instance of class id {got['cid']}"
        if k in ("int", "double", "bool", "string", "function", "list") and v is not None:
            return f"{k} {v}"
        if k == "null":
            return "null"
        if k == "vm object":
            return f"vm object ref {got['ref']}"
        if k == "object":
            return f"{got['class']} object"
        if k == "unknown":
            return f"unknown object ref {got['ref']}"
        return k if v is None else f"{k} {v}"

    def lift_double(self, off: int):
        """The text a load of slot `off` into a d register prints: the double whose bits
        the slot holds, or None where it holds no raw word, or bits no literal gives."""
        if self._word() != 8:
            return None
        idx = self.index(off)
        if idx is None:
            return None
        kind, val = self.fr.pool[idx]
        return double_text(val) if kind == "imm" else None

    def lift_object(self, off: int):
        """The text a load of slot `off` into a general register prints where the slot
        names a const instance whose class the snapshot holds, else None."""
        idx = self.index(off)
        if idx is None:
            return None
        kind, val = self.fr.pool[idx]
        if kind != "ref" or val not in self._insts:
            return None
        got = self._inst_text(val, 0)
        # Two objects can spell alike (a field prints `?`, or is cut). A lift that met
        # both would join them as one value, so a text that names more than one stays a
        # slot.
        return got if got is not None and not self._alike(val, got) else None

    def lift_value(self, off: int):
        """The text a load of slot `off` into a general register prints where the slot
        names a Double, a const Closure, or a Type or a vector of types the snapshot
        states in full, else None. `lift_object` is asked first, for a const instance.

        A Double is its value, which two slots that spell alike share. The others are
        objects, and a text two of them in the pool have is given to neither,
        as for an instance: a lift that met both would join them as one value."""
        idx = self.index(off)
        if idx is None:
            return None
        kind, val = self.fr.pool[idx]
        if kind != "ref":
            return None
        bits = getattr(self.fr, "doubles", {}).get(val)
        if bits is not None:
            return double_text(bits)
        got = self._stated(val)
        if got is None:
            return None
        if self._same_text is None:
            self._same_text = _same_text(self.fr, self.arch)
        return None if val in self._same_text else got

    def _cluster(self, ref: int):
        """(cluster name, scalars, refs) of `ref` where it is a Closure, a Type or a
        TypeArguments, read back from the snapshot (fillwalk.Objects), else None."""
        span = self._span(ref)
        if span is None or span[3] not in _STATED:
            return None
        got = (getattr(self.fr, "objects", None) or {}).get(ref)
        return got if got is not None and got[0] == span[3] else None

    def _stated(self, ref: int):
        """What a const Closure, a Type or a TypeArguments is, as text, or None where
        the snapshot does not state all of it."""
        key = ("stated", ref)
        if key not in self._texts:
            self._texts[key] = None
            obj = self._cluster(ref)
            if obj is not None and obj[0] == "ClosureCid":
                self._texts[key] = self._closure_text(obj)
            elif obj is not None and obj[0] == "TypeCid":
                got = self._type_text(ref, 0)
                # Quoted: `int?` and `Map<K, V>` are no expressions, and nothing that
                # reads the line reads a word inside a literal.
                self._texts[key] = None if got is None else f'const Type{{"{got}"}}'
            elif obj is not None:
                vec = self._vector(ref, 0)
                self._texts[key] = (None if vec is None else
                                    f'const TypeArguments{{"{", ".join(vec)}"}}')
        return self._texts[key]

    def _closure_text(self, obj):
        """A Closure by its function. Of the refs a Closure writes (raw_object.h:3114-3138
        at 3.12.2: three TypeArguments, `function`, `context`, `hash`) only `function`
        can be a Function, so the one ref that is a Function with a name is it."""
        fname = self._tab()["fname"]
        fns = [r for r in obj[2] if fname.get(r)]
        return f"const Closure{{function: &{fname[fns[0]]}}}" if len(fns) == 1 else None

    def type_text(self, ref: int):
        """The Type at `ref` as Dart writes it, or None where the snapshot does not state
        all of it."""
        return self._type_text(ref, 0)

    def type_args(self, ref: int):
        """The refs of what the Type at `ref` has between its brackets, or None where it
        has nothing there or the snapshot does not state it."""
        obj, cid = self._cluster(ref), self.fr.types.get(ref)
        if obj is None or obj[0] != "TypeCid":
            return None
        vectors = [e for e in map(self._elements, obj[2]) if e is not None]
        return self._own_args(self._tab()["by_cid"].get(cid), cid, vectors[0]
                              ) if len(vectors) == 1 else None

    def _type_text(self, ref: int, depth: int):
        """A Type as Dart writes it: `int`, `String?`, `Map<String, int>`.

        The class is the one `flags_` names (fillwalk._fill_type). Bit 0 of `flags_` is
        NullabilityBit from 3.5 and the two low bits are NullabilityBits before
        (raw_object.h:2973 at 3.12.2, :2632 at 2.19.6), 0 for nullable and 1 for
        non-nullable (object.h:1195-1198, :990-993 at 2.19.6); a third value is a legacy
        type and is not spelled. The shift is not handed to this class, so it is the one
        of 3 and 4 that gives the class id the fill read, and where both or neither do
        nothing is printed.

        `arguments` is the one ref of a Type that can be a TypeArguments
        (raw_object.h:2999, :2656 at 2.19.6). With none the class is written alone, as
        Dart writes a raw type. A vector is spelled where each element that is written
        is such a Type; which elements are is `_own_args`."""
        obj = self._cluster(ref)
        if obj is None or obj[0] != "TypeCid" or len(obj[1]) != 1 or depth > _DEPTH:
            return None
        t = self._tab()
        cid = self.fr.types.get(ref)
        flags = obj[1][0]
        shifts = [s for s in (3, 4) if (flags >> s) & 0xFFFFF == cid]
        cls = t["by_cid"].get(cid) if cid is not None else None
        name = t["cname"].get(cls)
        if len(shifts) != 1 or not name or not _TYPE_NAME.match(name):
            return None
        null = flags & ((1 << (shifts[0] - 2)) - 1)
        if null > 1:
            return None
        vectors = [r for r in obj[2] if self._cluster(r) is not None
                   and self._cluster(r)[0] == "TypeArgumentsCid"]
        if len(vectors) > 1:
            return None
        if vectors:
            elems = self._own_args(cls, cid, self._elements(vectors[0]))
            if elems is None or len(elems) > _VECTOR:
                return None
            args = [self._type_text(r, depth + 1) for r in elems]
            if None in args:
                return None
            if args:
                name += f"<{', '.join(args)}>"
        return name if null or self._no_suffix(cls, name) else name + "?"

    def _no_suffix(self, cls: int, name: str) -> bool:
        """Whether Dart writes no `?` after this class though its Type is nullable:
        dynamic, void and Null (AbstractType::NullabilitySuffix, object.cc:22241 at
        3.12.2, :20839 at 2.19.6). No class of an app can be named by the first two
        words, and Null is the one of dart:core."""
        if name in ("dynamic", "void"):
            return True
        urls = getattr(self.fr, "library_urls", None) or {}
        lib = (getattr(self.fr, "class_library", None) or {}).get(cls)
        return name == "Null" and urls.get(lib) == "dart:core"

    def _elements(self, ref: int):
        """The element refs of a TypeArguments, or None. Its fill writes the length,
        the hash, the nullability, `instantiations` and then the elements
        (app_snapshot.cc:1569-1577 at 3.12.2, :870-880 at 2.19.6)."""
        obj = self._cluster(ref)
        if obj is None or obj[0] != "TypeArgumentsCid" or not obj[1]:
            return None
        elems = obj[2][1:]
        return elems if len(elems) == obj[1][0] else None

    def _own_args(self, cls: int, cid: int, elems):
        """The elements of a Type's vector that Dart writes after the class name.

        From 3.1 the vector holds the class's own type parameters and all of it is
        written. Through 3.0 it is the flattened vector, the arguments of the
        superclasses first, and Type::PrintName writes `NumTypeParameters()` elements
        from index `NumTypeArguments() - NumTypeParameters()` where the class is type
        finalized (object.cc:22187-22225 at 3.0.0, :21951-21989 at 2.19.6; the change
        is Epoch.type_args_flat). So `AssetImage`, which has no type parameter and
        whose vector is that of `ImageProvider<AssetBundleImageKey>`, is written alone.

        There the three numbers must be stated: the loading state in the class's
        state bits (kClassLoadingPos = 4, two bits, kTypeFinalized = 2: object.h:1883
        and raw_object.h:963-975 at 2.19.6, the same at 3.0.7), `num_type_arguments`,
        and the length of the `names` of its TypeParameters (TypeParameters::Length,
        object.cc:6303 at 2.19.6), which is its first pointer (raw_object.h:2597). A
        class with no TypeParameters has none of its own. Else None."""
        if elems is None or not elems:
            return None
        if not getattr(self.fr, "type_args_flat", False):
            return elems
        params, total = (getattr(self.fr, "class_type_args", None) or {}).get(
            cls, (None, -1))
        state = (getattr(self.fr, "class_state", None) or {}).get(cid)
        if params is None or state is None or (state >> 4) & 3 != 2:
            return None
        if params == _NULL_REF:
            own = 0
        else:
            span = self._span(params)
            obj = (getattr(self.fr, "objects", None) or {}).get(params)
            if (span is None or span[3] != "TypeParametersCid" or obj is None
                    or obj[0] != span[3] or len(obj[2]) != 4):
                return None
            names = (getattr(self.fr, "arrays", None) or {}).get(obj[2][0])
            if names is None:
                return None
            own = len(names)
        if not 0 <= own <= total <= len(elems):
            return None
        return elems[total - own:total]

    def _vector(self, ref: int, depth: int):
        """The types of a TypeArguments, each as `_type_text` spells it, or None."""
        elems = self._elements(ref)
        if elems is None or not 0 < len(elems) <= _VECTOR:
            return None
        out = [self._type_text(r, depth) for r in elems]
        return None if None in out else out

    def _alike(self, ref: int, text: str) -> bool:
        """Whether another instance a slot names spells as `ref` does. Only an instance
        of a class with the same name can, so only those are spelled. The class of each
        slot's instance is its cluster's, known without reading the instance."""
        groups, t = self._grouped(), self._tab()
        cname = t["cname"].get(t["by_cid"].get(self._insts[ref][0]), "")
        return any(other != ref and self._inst_text(other, 0) == text
                   for other in sorted(groups.get(cname, ())))

    def _grouped(self) -> dict:
        """class name -> the instances the pool's slots name of a class so named."""
        if self._groups is None:
            t = self._tab()
            cid_of = getattr(self._insts, "cid_of", None)
            groups: dict = {}
            for kind, val in self.fr.pool:
                if kind != "ref" or val not in self._insts:
                    continue
                cid = cid_of(val) if cid_of is not None else self._insts[val][0]
                cls = t["by_cid"].get(cid)
                if cls is not None:
                    groups.setdefault(t["cname"].get(cls) or "", set()).add(val)
            self._groups = groups
        return self._groups

    # -- objects ----------------------------------------------------------------------

    def object(self, ref: int) -> dict:
        got = self._memo.get(ref)
        if got is None:
            got = self._memo[ref] = self._object(ref)
        return got

    def _object(self, ref: int) -> dict:
        fr = self.fr
        if ref == 1:
            # The first base object every release adds is null (AddVMIsolateBaseObjects);
            # an arguments descriptor's terminator is read the same way (disasm).
            return {"kind": "null"}
        b = (getattr(fr, "bools", None) or {}).get(ref)
        if b is not None:
            return {"kind": "bool", "value": b}
        if 0 < ref < self._vm_made:
            return {"kind": "vm object", "ref": ref}
        s = fr.strings.get(ref)
        if s is not None:
            from .fill import quoted
            from .disasm import _LITERAL_CUT
            return {"kind": "string", "value": quoted(s, _LITERAL_CUT)}
        fn = self._tab()["fname"].get(ref)
        if fn is not None:
            out = {"kind": "function"}
            if fn:
                out["value"] = f"&{fn}"
            return out
        v = fr.smi_values.get(ref)
        if v is not None:
            return {"kind": "int", "value": _int_text(v)}
        b = getattr(fr, "doubles", {}).get(ref)
        if b is not None:
            out = {"kind": "double", "bits": f"0x{b:x}"}
            d = double_text(b)
            if d is not None:
                out["value"] = d
            return out
        inst = self._insts.get(ref)
        if inst is not None:
            return self._instance(ref, inst)
        elems = (getattr(fr, "arrays", None) or {}).get(ref)
        if elems is not None:
            from .disasm import _list_label, _at
            out = {"kind": "list", "length": len(elems)}
            lab = _list_label(fr, ref, {})
            if lab is not None:
                out["value"] = _at(lab, 0) if isinstance(lab, str) else (
                    f"const[{lab[0]}]{{{lab[1]}, ...}}")
            return out
        span = self._span(ref)
        if span is None:
            if 0 < ref < self._first:
                return {"kind": "vm object", "ref": ref}
            return {"kind": "unknown", "ref": ref}
        name = span[3]
        return {"kind": "object", "class": name[:-3] if name.endswith("Cid") else name,
                "cid": span[2]}

    def _span(self, ref: int):
        i = bisect.bisect_right(self._starts, ref) - 1
        if i < 0:
            return None
        s = self._spans[i]
        return s if s[0] <= ref < s[1] else None

    def _instance(self, ref: int, inst) -> dict:
        cid, bitmap, fields = inst
        t = self._tab()
        cls = t["by_cid"].get(cid)
        out = {"kind": "instance", "cid": cid}
        if cls is None:
            return out
        out["class"] = t["cname"].get(cls, "")
        text = self._inst_text(ref, 0)
        if text is not None:
            out["value"] = text
        names = t["fields"][cls]
        listed, more = [], 0
        for off, raw, v in self._slots(bitmap, fields):
            if len(listed) == _JSON_FIELDS:
                more += 1
                continue
            f = {"offset": off}
            if off in names:
                f["name"] = names[off]
            if raw:
                f["raw"] = f"0x{v:x}"
                kind = self._kind(cls, off)
                if kind is not None:
                    f["kind"], f["value"] = kind, self._raw_text(cls, off, v)
            else:
                f["value"] = self._value_text(v, 1)
            listed.append(f)
        out["fields"] = listed
        if more:
            out["more_fields"] = more
        return out

    def _slots(self, bitmap: int, fields):
        """(offset, unboxed, value) for each field of an instance, in order.

        On a 64-bit target with compressed pointers a slot is four bytes, and an
        unboxed field fills the two slots of its word, each written as its own 32 bits.
        Such an int or double is yielded as one field, its word put back together low
        half first."""
        t = self._tab()
        hw, cws = t["hw"], t["cws"]
        per = max(1, self._word() // cws)
        j, n = 0, len(fields)
        while j < n:
            if not (bitmap >> (hw + j)) & 1:
                yield (hw + j) * cws, False, fields[j]
                j += 1
                continue
            w, k = fields[j], 1
            if per > 1:
                w &= 0xFFFFFFFF
                while k < per and j + k < n and (bitmap >> (hw + j + k)) & 1:
                    w |= (fields[j + k] & 0xFFFFFFFF) << (32 * k)
                    k += 1
            yield (hw + j) * cws, True, w
            j += k

    def _inst_text(self, ref: int, depth: int):
        key = (ref, depth)
        if key in self._texts:
            return self._texts[key]
        self._texts[key] = None                 # a cycle met while spelling it
        got = self._texts[key] = self._spell(ref, depth)
        return got

    def _spell(self, ref: int, depth: int):
        cid, bitmap, fields = self._insts[ref]
        t = self._tab()
        cls = t["by_cid"].get(cid)
        if cls is None:
            return None
        cname = t["cname"].get(cls) or ""
        if not cname:
            return None
        en = self._enum_name(cls, fields)
        if en is not None:
            return f"{cname}.{en}"
        head = f"const {cname}"
        if depth >= _DEPTH:
            return head + "{...}"
        names = t["fields"][cls]
        parts, total = [], len(head) + 2
        for off, raw, v in self._slots(bitmap, fields):
            name = names.get(off) or f"field_0x{off:x}"
            val = (self._raw_text(cls, off, v) if raw
                   else self._value_text(v, depth + 1))
            piece = f"{name}: {val}"
            if total + len(piece) + 5 > _CUT:
                parts.append("...")
                break
            parts.append(piece)
            total += len(piece) + 2
        return head + "{" + ", ".join(parts) + "}"

    def _kind(self, cls: int, off: int):
        """"int" or "double" where the unboxed slot of `cls` at `off` is proved to hold
        one, else None (rawslots.SlotKinds). On a 32-bit target the two halves of such a
        slot are two fields here, and neither is the number."""
        kinds = self._slot_kinds()
        return kinds.kind(cls, off) if kinds is not None else None

    def _slot_kinds(self):
        """The rawslots.SlotKinds of this snapshot, or None on a target it has no
        answer for."""
        if self.arch is None or self._word() != 8:
            return None
        if self._kinds is None:
            from .rawslots import SlotKinds
            self._kinds = SlotKinds(self.image, self.fr, self.arch)
        return self._kinds

    def _raw_text(self, cls: int, off: int, word: int) -> str:
        """The word an unboxed field holds: as the number it is proved to be, else as the
        word with a mark that says nothing proves which number that is."""
        kind = self._kind(cls, off)
        got = None
        if kind == "int":
            got = _int_text(word - (1 << 64) if word >> 63 else word)
        elif kind == "double":
            got = double_text(word) or "double.nan"      # a NaN of other bits
        return got if got is not None else f"0x{word:x} /* raw */"

    def _value_text(self, ref: int, depth: int) -> str:
        """A field's value inside an instance: short, and `?` for what is not known."""
        fr = self.fr
        if ref in self._insts:
            got = self._inst_text(ref, depth)
            return got if got is not None else "?"
        if ref in fr.strings:
            from .fill import quoted
            return quoted(fr.strings[ref], _FIELD_STR)
        got = self.object(ref)
        k = got["kind"]
        if k == "null":
            return "null"
        if k in ("int", "double", "bool", "function") and "value" in got:
            return got["value"]
        if k == "list" and "value" in got and len(got["value"]) <= _CUT // 2:
            return got["value"]
        if k == "object":
            return f"<{got['class']}>"
        return "?"

    # -- tables, built once and only when an object asks ---------------------------------

    def _word(self) -> int:
        return getattr(self.arch, "word_size", 8) if self.arch is not None else 8

    def _tab(self) -> dict:
        if self._tables is not None:
            return self._tables
        fr, arch = self.fr, self.arch
        names = fr.names
        by_cid, cname, sup = {}, {}, {}
        for ref, name_ref, cid, super_ref in fr.classes:
            by_cid.setdefault(cid & 0xFFFFFFFF, ref)
            cname[ref] = names.get(name_ref, "")
            sup[ref] = super_ref
        layout = None
        if arch is not None and getattr(fr, "field_meta", None):
            from .fields import recover_fields
            layout = recover_fields(fr, arch)
        enum = None
        for ref, nm in cname.items():
            # A product snapshot keeps dart:core's name and drops its url.
            if _PRIVATE_ENUM.match(nm) and fr.library_urls.get(
                    fr.class_library.get(ref)) in ("dart:core", "dart.core"):
                enum = ref if enum is None else -1      # two of them: neither is it
        enum_off = None
        if enum not in (None, -1) and layout is not None:
            offs = [off for off, fi in layout.by_class.get(enum, {}).items()
                    if _PRIVATE_NAME.match(fi.name) and not fi.unboxed]
            enum_off = offs[0] if len(offs) == 1 else None
        self._tables = {
            "by_cid": by_cid, "cname": cname, "sup": sup, "fields": _Laid(layout),
            "fname": {ref: names.get(nr, "") for ref, nr, _o, _k in fr.functions},
            "enum": enum if enum_off is not None else None, "enum_off": enum_off,
            "hw": arch.instance_header_words if arch is not None else 2,
            "cws": arch.compressed_word_size if arch is not None else 8,
            "is_enum": {},
        }
        return self._tables

    def _enum_name(self, cls: int, fields):
        """The name an instance of an enum holds, where `cls` extends dart:core's _Enum
        and the `_name` slot that class declares holds a String that is an identifier."""
        t = self._tab()
        enum, off = t["enum"], t["enum_off"]
        if enum is None or not self._extends(cls, enum):
            return None
        j = off // t["cws"] - t["hw"]
        if not 0 <= j < len(fields):
            return None
        s = self.fr.strings.get(fields[j])
        return s if s is not None and _ENUM_NAME.match(s) else None

    def _extends(self, cls: int, target: int) -> bool:
        t = self._tab()
        memo = t["is_enum"]
        if cls in memo:
            return memo[cls]
        seen, at, hit = [], cls, False
        types = self.fr.types
        for _ in range(64):
            if at is None or at in memo:
                hit = bool(at is not None and memo[at])
                break
            seen.append(at)
            if at == target:
                hit = True
                break
            st = types.get(t["sup"].get(at, -1))
            at = t["by_cid"].get(st & 0xFFFFFFFF) if st is not None else None
            if at in seen:
                break
        for c in seen:
            memo[c] = hit
        return hit


def _int_text(v: int) -> str:
    return hex(v) if abs(v) > 9 else str(v)
