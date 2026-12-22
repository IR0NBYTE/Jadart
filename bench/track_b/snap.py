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
from jadart.callgraph import (MIXIN_DEDUP, function_script, owner_class, range_names,  # noqa: E402
                              script_libraries)
from jadart.disasm import build_pool_map, load_instructions, pool_byte_offset  # noqa: E402

VERSION = 3                 # of the pickled form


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
    allocates {pc: class name of an allocation stub}, pool {byte offset: (kind, value)}."""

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
                lib = fr.library_urls.get(fr.class_library.get(ow))
                if lib == MIXIN_DEDUP or not lib:
                    lib = scripts.get(function_script(fr, fn[ref][1]), lib)
                self.library[pc] = lib or ""
                self.names.setdefault(pc, fn[ref][0])
            elif ref in cls:
                self.allocates[pc] = cls[ref]
                self.alloc_cid[pc] = cid[ref]
        self.functions -= set(self.stubs)
        labels = build_pool_map(fr, im.arch)
        self.pool = {}
        for i, (kind, val) in enumerate(fr.pool):
            off = pool_byte_offset(i, im.arch)
            if kind == "imm":
                self.pool[off] = ("imm", val)
            elif kind == "ref":
                self.pool[off] = self._object(fr, val, cls, fn, labels.get(off))
            else:
                self.pool[off] = (kind, None)
        self.cids = {c: cls[r] for r, c in cid.items() if cls[r]}

    @staticmethod
    def _object(fr, val, cls, fn, label):
        if val in fr.strings:
            return ("string", fr.strings[val])
        if val in fn:
            return ("function", fn[val][0])
        if val in cls:
            return ("class", cls[val])
        n = (fr.smi_values or {}).get(val)
        if n is not None:
            return ("smi", n)
        d = (fr.doubles or {}).get(val)
        if d is not None:
            return ("double", d)
        return ("object", label or "")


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
