"""What the harness knows of one app: its machine code, where each function starts, which
library it belongs to, which addresses are stubs of the runtime, and what each slot of
the object pool holds. Read by Jadart's loader (as plant.py's hosts are in track A), the
same facts for every tool, and none of them from a tool's text. `table_starts` reads the
starts a second time, from the raw instructions table, without that loader."""
import os
import pickle
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import core  # noqa: F401,E402 (puts this checkout's framework on the path)
from jadart.callgraph import (MIXIN_DEDUP, function_script, owner_class,  # noqa: E402
                              range_names, script_libraries)
from jadart.disasm import (build_pool_map, load_instructions,  # noqa: E402
                           pool_byte_offset)
from jadart.expr import make_arity_resolver  # noqa: E402
from jadart.fields import recover_accessors, recover_fields  # noqa: E402
from jadart.program import EntryNames  # noqa: E402
from jadart.vmstubs import VM_STUBS  # noqa: E402

VERSION = 10                 # of the pickled form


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
    {pc: {FP offset: name}}: the parameters passed on the stack, first one highest."""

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
        todo = []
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
            got = self.objects[ref] = self._object(fr, ref, cls, fn, kinds)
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
    def _object(fr, ref, cls, fn, spans):
        """(kind, content) of one object of the snapshot."""
        if ref == 1:
            return ("null", None)
        if ref in fr.types:
            return ("type", None)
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
