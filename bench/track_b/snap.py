"""What the harness knows of one app: its machine code, where each function starts, which
library it belongs to, which addresses are stubs of the runtime, and what each slot of
the object pool holds. Read by Jadart's loader (as plant.py's hosts are in track A), the
same facts for every text, and none of them read from one. `table_starts` reads the
starts a second time, from the raw instructions table, without that loader."""
import os
import pickle
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import core  # noqa: F401,E402 (puts this checkout's package on the path)
from jadart.callgraph import (MIXIN_DEDUP, function_script, owner_class,  # noqa: E402
                              range_names, script_libraries)
from jadart.disasm import (build_pool_map, load_instructions,  # noqa: E402
                           pool_byte_offset)
from jadart.expr import make_arity_resolver  # noqa: E402
from jadart.fields import SHARED_BIT, recover_accessors, recover_fields  # noqa: E402
from jadart.program import EntryNames  # noqa: E402
from jadart.vmstubs import VM_STUBS, thread_slots  # noqa: E402

VERSION = 14                 # of the pickled form


def bool_refs(dart):
    """{ref: `true` or `false`} among the objects a snapshot of release `dart` starts
    from, by their place in the list AddBaseObjects adds before it reads anything, the
    first of which is ref 1 (the SDK's app_snapshot.cc). {} past what was read."""
    v = tuple(int(x) for x in dart.split(".")[:2]) if dart else (99,)
    if v > (3, 15):
        return {}
    if v >= (3, 13):
        return {3: "true", 2: "false"}
    true = 9 if v < (3, 0) else 11 if (3, 2) <= v < (3, 5) else 10
    return {true: "true", true + 1: "false"}


def table_starts(data):
    """The pc offset of every entry of the instructions table, from the isolate
    snapshot's bytes alone: header, five numbers, then the table the fifth points at."""
    length, = struct.unpack_from("<q", data, 4)
    at = data.index(b"\0", 52) + 1
    nums = []
    for _ in range(5):
        v = shift = 0
        while True:                      # seven bits a byte, the last one marked
            b = data[at]
            at += 1
            if b > 127:
                v |= (b - 128) << shift
                break
            v |= b << shift
            shift += 7
        nums.append(v)
    image = (length + 4 + 63) & ~63
    table = image + nums[4] + 16
    n, = struct.unpack_from("<I", data, table + 4)
    return [struct.unpack_from("<I", data, table + 16 + 8 * i)[0] for i in range(n)]


class App:
    """text, va (of offset 0), starts {pc: size}, entry {pc: the pc calls land on},
    library {pc: url}, names {pc: name}, owner {pc: class}, stubs {pc: runtime stub name},
    allocates {pc: class name of an allocation stub}, type_tests {pc}: the stubs that
    check a value against a type, pool {byte offset: (kind, value)}, where a "ref" names
    a row of `objects`: {ref: (kind, content)}, what the snapshot states of the constants
    the pool reaches, and code_refs {ref: stub name} what a Code among them is. fields
    {name: {the displacements a field of that name has}}, off a tagged pointer. stacked
    {pc: {FP offset: name}}: the parameters passed on the stack, first one highest.
    owners {pc: {(class, library url, function)}}: every function the body at pc is of.
    statics {`Class.field`, or the bare name of a library's: its word's number in the
    table of static fields, None where two fields read alike}, field_table: where the
    thread keeps that table's address. dynamic {ref: the name an UnlinkedCall looks
    up}. field_names {ref: name} of the Field objects."""

    def __init__(self, path):
        im, fr, hdr = load_instructions(path)
        self.path, self.dart = path, im.epoch.dart
        self.text = bytes(im.text)
        self.va = im.anchor_va
        self.table = table_starts(im.data)
        self.starts = {cr.pc_offset: cr.size for cr in im.all_ranges}
        self.entry = {pc: pc + (off or 0) for pc, off in (im.entry_offsets or {}).items()}
        cls = {ref: fr.names.get(nr, "") for ref, nr, _cid, _s in fr.classes}
        cid = {ref: c for ref, _nr, c, _s in fr.classes}
        by_cid = {c: ref for ref, c in cid.items()}
        fn = {ref: (fr.names.get(nr, ""), ow) for ref, nr, ow, _kt in fr.functions}
        scripts = script_libraries(fr)
        names = range_names(im, fr)
        self.functions, self.library, self.owner = set(), {}, {}
        self.of_class = {}                    # a method's or an allocation's Class ref
        self.names, self.stubs, self.allocates = {}, {}, {}
        self.alloc_cid = {}
        for pc, (nm, origin) in names.items():
            self.names[pc] = nm
            if nm.startswith("_iso_stub_"):
                self.stubs[pc] = nm[len("_iso_stub_"):]
        for ref, cr in im.code_ranges.items():
            pc = cr.pc_offset
            if ref in fn:
                self.functions.add(pc)
                ow = owner_class(fr, fn[ref][1])
                self.owner[pc] = cls.get(ow, "")
                self.of_class[pc] = ow
                lib = fr.library_urls.get(fr.class_library.get(ow))
                if lib == MIXIN_DEDUP or not lib:
                    lib = scripts.get(function_script(fr, fn[ref][1]), lib)
                self.library[pc] = lib or ""
                self.names.setdefault(pc, fn[ref][0])
            elif ref in cls:
                self.allocates[pc] = cls[ref]
                self.of_class[pc] = ref
                self.alloc_cid[pc] = cid[ref]
        self.functions -= set(self.stubs)
        self.owners = {}
        for ref, cr in im.code_ranges.items():
            if ref in fn:
                ow = owner_class(fr, fn[ref][1])
                self.owners.setdefault(cr.pc_offset, set()).add(
                    (cls.get(ow, ""), fr.library_urls.get(fr.class_library.get(ow), ""),
                     fn[ref][0]))
        self.statics = self._statics(fr, cls, self.dart)
        self.field_names = {ref: fr.names.get(nr, "") for ref, nr, _ow in fr.fields}
        self.field_table = getattr(thread_slots(im), "field_table", None)
        self.dynamic = {ref: fr.names.get(got[0], fr.strings.get(got[0], ""))
                        for ref, got in (fr.unlinked_calls or {}).items()}
        types = set(fr.types)
        self.type_tests = {im.pcs[im.first_code + ci] for _r, ow, ci in fr.codes
                           if ow in types and 0 <= im.first_code + ci < len(im.pcs)}
        # What a pool slot holding a Code object calls: a stub of this image, or one of
        # the vm snapshot's, by the release's own list.
        self.code_refs = dict(zip(im.vm_stub_refs, VM_STUBS.get(self.dart, ())))
        for ref, _ow, ci in fr.codes:
            slot = im.first_code + ci
            if 0 <= slot < len(im.pcs) and im.pcs[slot] in self.stubs:
                self.code_refs[ref] = self.stubs[im.pcs[slot]].removesuffix("Stub")
        labels = build_pool_map(fr, im.arch)
        self.pool, self.objects, self.labels = {}, {}, {}
        kinds = [(lo, hi, c) for lo, hi, c, _n in fr.spans]
        todo, self.bools = [], bool_refs(self.dart)
        for i, (kind, val) in enumerate(fr.pool):
            off = pool_byte_offset(i, im.arch)
            self.pool[off] = (kind, val)
            if kind == "ref":
                todo.append((val, 0))
                if labels.get(off):
                    self.labels[val] = labels[off]
        while todo:
            ref, depth = todo.pop()
            if ref in self.objects:
                continue
            got = self.objects[ref] = ("bool", self.bools[ref]) if ref in self.bools \
                else self._object(fr, ref, cls, fn, kinds, by_cid)
            if depth < 4 and got[0] in ("array", "instance"):
                todo += [(r, depth + 1) for r in got[-1]
                         if isinstance(r, int) and r < fr.code_first_ref * 4]
        self.cids = {c: cls[r] for r, c in cid.items() if cls[r]}
        self.fields = {}
        layout = recover_fields(fr, im.arch)
        layout.add_accessor_names(recover_accessors(im, fr, layout))
        self.layout = {}
        for ref, rows in layout.by_class.items():
            self.layout[ref] = {f.name: off - 1 for off, f in rows.items()}
            for off, field in rows.items():
                self.fields.setdefault(field.name, set()).add(off - 1)
        self.bare = {}
        for nm, offs in self.fields.items():
            self.bare.setdefault(nm.split("@")[0].strip("_"), set()).update(offs)
        entry = EntryNames(im, fr, hdr.epoch, make_arity_resolver(im))
        self.stacked = {cr.pc_offset: got for ref, cr in im.code_ranges.items()
                        if ref in fn and (got := entry.stack(cr))}

    @staticmethod
    def _statics(fr, cls, dart):
        """{how a static field is spelled: the number of its word}, from the Field
        objects themselves. Bit 1 of a Field's kind says static, and its value is then
        the number. A shared field's word is in another table, so it has none here."""
        out, shared = {}, SHARED_BIT.get(dart)
        named = {ref: (fr.names.get(nr, ""), ow) for ref, nr, ow in fr.fields}
        for ref, (kind, value) in (fr.field_meta or {}).items():
            name, ow = named.get(ref, ("", None))
            word = fr.smi_values.get(value)
            if not kind >> 1 & 1 or not name or word is None or word < 0:
                continue
            c = cls.get(ow if ow in cls else fr.patch_class.get(ow), "")
            text = name if c in ("", "::") else f"{c}.{name}"
            if shared is not None and kind >> shared & 1:
                word = None
            out[text] = word if text not in out else None
        return out

    @staticmethod
    def _type(fr, ref, cls, cid, depth=0):
        """(class, whether nullable, the types it is applied to or None) of a Type, read
        off its fill: the flags hold the class id and, in bit 0, 0 for nullable."""
        kind, nums, refs = (fr.objects or {}).get(ref, ("", (), ()))
        if kind != "TypeCid" or depth > 6:
            return None
        name = cls.get(cid.get(fr.types.get(ref)))
        args = None
        for r in refs:
            if (fr.objects or {}).get(r, ("",))[0] == "TypeArgumentsCid":
                own = App._own(fr, cid.get(fr.types.get(ref)), r)
                args = App._types(fr, r, cls, cid, depth + 1)
                args = args[len(args) - own:]
        return name, not nums[0] & 1, args

    @staticmethod
    def _own(fr, of, ref):
        """How many of a Type's arguments its class `of` takes. They are the last: through
        Dart 3.0 the vector begins with what the superclasses are applied to, which no
        text writes. All of them where the snapshot does not say."""
        n = len(fr.objects[ref][2]) - 1
        params = (getattr(fr, "class_type_args", None) or {}).get(of, (None,))[0]
        if not getattr(fr, "type_args_flat", False) or params is None:
            return n
        made = (fr.objects or {}).get(params)
        if made is None:                          # null: the class takes none
            return 0 if params == 1 else n
        names = (fr.arrays or {}).get(made[2][0]) if made[2] else None
        return n if names is None else min(n, len(names))

    @staticmethod
    def _types(fr, ref, cls, cid, depth=0):
        """The elements of a TypeArguments, each as `_type` gives it."""
        return tuple(App._type(fr, r, cls, cid, depth) for r in fr.objects[ref][2][1:])

    @staticmethod
    def _object(fr, ref, cls, fn, spans, cid):
        """(kind, content) of one object of the snapshot."""
        if ref == 1:
            return ("null", None)
        if ref in fr.types:
            return ("type", App._type(fr, ref, cls, cid))
        made = (fr.objects or {}).get(ref, ("",))
        if made[0] == "TypeArgumentsCid":
            return ("types", App._types(fr, ref, cls, cid))
        if made[0] == "ClosureCid":
            of = [fn[r][0] for r in made[2] if r in fn]
            return ("closure", of[0] if len(of) == 1 else None)
        if ref in fr.strings:
            return ("string", fr.strings[ref])
        if ref in fn:
            return ("function", fn[ref][0])
        if ref in cls:
            return ("class", cls[ref])
        n = (fr.smi_values or {}).get(ref)
        if n is not None:
            return ("int", n)
        if ref in (fr.doubles or {}):
            return ("double", fr.doubles[ref])
        if ref in (fr.arrays or {}):
            return ("array", tuple(fr.arrays[ref]))
        if ref in (fr.instances or {}):
            c, bits, fields = fr.instances[ref]
            return ("instance", c, bits, tuple(fields))
        for lo, hi, c in spans:
            if lo <= ref < hi:
                return ("other", c)
        return ("base", ref)


def load(path):
    """App(path), kept beside the library once read."""
    kept = path + ".app"
    try:
        with open(kept, "rb") as f:
            v, a = pickle.load(f)
        if v == VERSION and a.path == path:
            return a
    except (OSError, EOFError, ValueError, AttributeError):
        pass
    a = App(path)
    with open(kept, "wb") as f:
        pickle.dump((VERSION, a), f)
    return a
