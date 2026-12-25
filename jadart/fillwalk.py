"""The fill pass of a snapshot, walked in full.

After the alloc pass, the fill pass runs over every cluster in the same order. Each
object writes its field data: a run of ref ids (ReadRefId, big-endian, from Dart 2.18)
and then scalars, sometimes with a length per object. Walking all of it reaches the Class
and Function clusters, whose NAME refs resolve against the string pool.

Grammar partly ported from BSD licensed Go code, see THIRD_PARTY_NOTICES.md, resolved to
the Dart 3.9-3.12 AOT PRODUCT / compressed-pointers profile and cross-checked with
runtime/vm/{app_snapshot.cc,raw_object.h}. The walk must land exactly at the roots, which
are the end of the fill section.

Profile constants (Dart 3.12.2): fill refs = ReadRefId; compressed pointers (instance
header = 2 words); Code numRefs=6, no text-offset-delta, no interleaved state_bits;
top-level cid threshold = 1<<20; classes carry no token positions in AOT.
"""
from __future__ import annotations

from .errors import JadartError

import bisect
import re
from array import array
from collections.abc import Mapping
from dataclasses import dataclass, field

from . import cids as C
from .stream import ReadStream
from .clusters import Cluster, RODATA

# scalar op codes
U = "U"          # ReadUnsigned            -> read_unsigned
T = "T"          # Read<int/uint 16/32/64> -> read_int (signed varint, marker 192)
B = "B"          # Read<bool/uint8/int8>   -> one raw byte
R = "R"          # ReadRef (trailing)      -> read_ref_id


#: A scalar only a static Field has: its id in the field table, written after its
#: value through Dart 2.17.
STATIC_ID = "static id"


def _scalar(st: ReadStream, op: str) -> int:
    if op == U:
        return st.read_unsigned()
    if op == T:
        return st.read_int()
    if op == B:
        return st.byte()
    if op == R:
        return st.read_ref_id()
    raise ValueError(f"bad scalar op {op}")


# FillRefs specs for the 3.12 profile: name -> (num_refs, scalars, name_idx, owner_idx)
# name_idx/owner_idx = -1 when absent. Cids <96 are numbered identically to the epoch's
# low-cid table, so keying by name is exact here.
_REFS = {
    "PatchClassCid":         (2,  [],            -1, -1),
    "FunctionCid":           (4,  [U, T],         0,  1),   # name, owner, signature, data + code_index(U) + kind_tag(T)
    "TypeParametersCid":     (4,  [],            -1, -1),
    "ClosureDataCid":        (2,  [U],           -1, -1),
    # ReadFromTo covers signature_type..callback_exceptional_return (4 refs), then
    # callback_id as Read<int32_t> and ffi_function_kind as Read<uint8_t>. Identical in
    # 3.11.5 and 3.12.2.
    "FfiTrampolineDataCid":  (4,  [T, B],        -1, -1),
    "FieldCid":              (4,  [T, R],         0,  1),   # kind_bits(T) + host_offset(RefId)
    "ScriptCid":             (1,  [T],            0, -1),   # url + kernel_script_index
    "LibraryCid":            (10, [T, T, B, B],   0,  1),   # name, url
    "UnlinkedCallCid":       (2,  [B],            0, -1),
    # LibraryPrefix is `import ... deferred as x`. WriteFromTo runs from `name` to
    # to_snapshot(kind), and for kFullAOT that is `imports_` (raw_object.h:2891), so the
    # importer is not serialized: two refs, not three. Then num_imports_ as
    # Write<uint16_t> and is_deferred_load_ as Write<bool> (app_snapshot.cc:4711).
    "LibraryPrefixCid":      (2,  [T, B],        0, -1),
    "SubtypeTestCacheCid":   (1,  [T, T],        -1, -1),
    "LoadingUnitCid":        (1,  [T],           -1, -1),
    "TypeCid":               (3,  [U],           -1, -1),
    "FunctionTypeCid":       (6,  [B, T, T],     -1, -1),
    "RecordTypeCid":         (4,  [B],           -1, -1),
    "TypeParameterCid":      (3,  [T, T, B],     -1, -1),
    "ClosureCid":            (6,  [],            -1, -1),
    "ConstMapCid":           (5,  [],            -1, -1),
    "ConstSetCid":           (5,  [],            -1, -1),
    "GrowableObjectArrayCid": (3, [],            -1, -1),
    "NamespaceCid":          (1,  [],            -1, -1),
    "MonomorphicSmiableCallCid": (0, [T, T],     -1, -1),
}

_INLINE_BYTES = frozenset({"PcDescriptorsCid", "CodeSourceMapCid",
                           "LocalVarDescriptorsCid"})
_NONE = frozenset({"MintCid", "SentinelCid", "InstructionsTableCid"})
#: The three classes of the Simd128 cluster, whose fill is the 16 bytes of each value
#: (Simd128DeserializationCluster::ReadFill, app_snapshot.cc:5823-5835 at 3.13.0).
_SIMD128 = frozenset({"Float32x4Cid", "Int32x4Cid", "Float64x2Cid"})

_TD_ELEMENT_SIZES = [1, 1, 1, 2, 2, 4, 4, 8, 8, 4, 8, 16, 16, 16]  # by typed-data type index


def own_strings(fr) -> list:
    """`FillResult.own_strings` for anything that holds `strings`. The arm32 callers of
    the export pass a bare namespace, which states no base objects and so owns every
    string it holds."""
    if not getattr(fr, "base_first_ref", 0):
        return list(fr.strings.values())
    first = fr.first_ref
    return [s for ref, s in fr.strings.items() if ref >= first]


@dataclass
class FillResult:
    strings: dict          # ref_id -> str (from all String clusters)
    functions: list        # (ref_id, name_ref, owner_ref, kind_tag)
    fields: list           # (ref_id, name_ref, owner_ref)
    classes: list          # (ref_id, name_ref, class_id, super_ref)
    types: dict            # ref_id -> type_class_id (for superclass/type resolution)
    codes: list            # (ref_id, owner_ref, instr_index) for main (non-deferred) codes
    pool: list             # ObjectPool entries in index order: (kind, ref_or_imm)
    end_pos: int
    code_first_ref: int = -1   # the Code cluster's first ref id; the serialized dispatch
                               # table repeats it, which anchors the table exactly (see
                               # dispatch.py / Serializer::WriteDispatchTable)
    #: The first ref this snapshot's own clusters allocate. Every ref below it is a base
    #: object, one the VM snapshot holds and this one only names (Serializer::
    #: AddBaseObject), so nothing here says what it is. 0 where that is not known.
    first_ref: int = 0
    #: The first ref the vm snapshot's own clusters allocate, or 0 where no vm snapshot
    #: was read (baseobjects.py). `strings`, `smi_values` and `arrays` then hold what it
    #: states for the refs from here to `first_ref`. A ref below this one is an object the
    #: VM makes before it loads any snapshot, which no file states.
    base_first_ref: int = 0
    # Values the snapshot encodes twice, kept for the acceptance gates (verify.py). The
    # fill pass reads each one anyway, and each can be checked against a value the alloc
    # pass read.
    func_code_index: dict = field(default_factory=dict)   # function ref -> code_index
    #: Where the instructions of each Code of the root unit start in the instructions
    #: image, in the order of the Code cluster, for a release that writes that with
    #: the Code (Epoch.code_text_inline). None for one with an instructions table.
    code_offsets: list | None = None
    #: The owners of the Code of deferred units: functions whose instructions are in a
    #: unit's own file (`libapp.so-2.part.so`), not in the one that was read.
    deferred_owners: frozenset = frozenset()
    class_sizes: dict = field(default_factory=dict)       # class_id -> (inst_size, next_fo)
    #: cluster index -> the (length, is_two_byte) pairs the fill pass read, in order. The
    #: alloc pass read the same pairs into Cluster.lengths, and G4 compares the two
    #: elementwise.
    string_lengths: dict = field(default_factory=dict)
    # Which library each class came from. The snapshot records it, so telling application
    # code from framework code needs no reference binary and no list of framework
    # packages.
    class_library: dict = field(default_factory=dict)     # class ref -> library ref
    library_urls: dict = field(default_factory=dict)      # library ref -> url string
    # Where each Field lives: for an instance field, the byte offset that a lifted
    # `field_0x8` is spelled with. See fields.py for the join.
    field_meta: dict = field(default_factory=dict)        # Field ref -> (kind_bits, value ref)
    #: Field ref -> the ref of its declared type, the third pointer a Field writes in
    #: every release read (raw_object.h UntaggedField: name, owner, type).
    field_type: dict = field(default_factory=dict)
    patch_class: dict = field(default_factory=dict)       # PatchClass ref -> wrapped Class ref
    #: A PatchClass's Script ref, a class's (UntaggedClass [6]) and a Script's url. A
    #: function a mixin application owns sits in the synthetic dart:mixin_deduplication
    #: library, and its script is the only record of the file it was declared in (#447).
    patch_script: dict = field(default_factory=dict)
    script_urls: dict = field(default_factory=dict)
    class_script: dict = field(default_factory=dict)
    #: Code instructions-table index -> payload_info, which the serializer writes as
    #: `unchecked_offset << 1 | has_monomorphic_entry` (app_snapshot.cc WriteInstructions,
    #: the same in 2.19.6 and 3.12.2). The range of a function with a monomorphic entry
    #: opens on the miss handler, so a hook or a label placed at the start of the range is
    #: on code that normal calls never execute.
    code_payload_info: dict = field(default_factory=dict)
    func_data: dict = field(default_factory=dict)         # Function ref -> its `data` ref
    #: ClosureData ref -> the Function the closure was made in, its first ref
    #: (raw_object.h UntaggedClosureData, parent_function). Null in most of an obfuscated
    #: build.
    closure_parent: dict = field(default_factory=dict)
    #: UnlinkedCall ref -> (its target name's ref, its arguments descriptor's ref), the
    #: two refs of UntaggedCallSiteData (raw_object.h:2719-2726 at 3.12.2). The pool
    #: slot beside a switchable call's entry holds one until the call first runs.
    unlinked_calls: dict = field(default_factory=dict)
    #: ExceptionHandlers ref -> (whether the Code is an async function's, or None in a
    #: release that does not say; its entries, each (handler pc offset, outer try index,
    #: needs_stacktrace, has_catch_all, is_generated)), the fields of
    #: ExceptionHandlerInfo (raw_object.h:2540-2560 at 3.12.2). An entry's place is its
    #: try index.
    handlers: dict = field(default_factory=dict)
    #: PcDescriptors ref -> its encoded bytes (handlers.decode_descriptors).
    descriptors: dict = field(default_factory=dict)
    #: Code ref -> (its ExceptionHandlers ref, its PcDescriptors ref), for the Codes of
    #: `codes`.
    code_tables: dict = field(default_factory=dict)
    #: Function ref -> its `signature` ref, and FunctionType ref -> its `parameter_types`
    #: Array ref. An instance function's first parameter type is its receiver's. Another
    #: cluster than the function's owner writes it, so fields.py can check a PatchClass
    #: owner against it (#240).
    func_signature: dict = field(default_factory=dict)
    ftype_params: dict = field(default_factory=dict)
    #: FunctionType ref -> (packed_parameter_counts, packed_type_parameter_counts), the
    #: two counts its fill writes after its refs (#420). Decoded by program.stack_params.
    ftype_counts: dict = field(default_factory=dict)
    smi_values: dict = field(default_factory=dict)        # Mint/Smi ref -> the int it holds
    #: For each Double ref, the 64 bits it holds as an unsigned int, which is the value of
    #: a pool slot naming a Double (#443). Kept as one array of words per cluster, eight
    #: bytes a Double.
    doubles: Mapping = field(default_factory=dict)
    #: ref -> the 16 bytes of a Float32x4, Int32x4 or Float64x2 constant.
    simd128: dict = field(default_factory=dict)
    #: For each Instance ref, (class id, unboxed-fields bitmap as written, fields).
    #: `fields` holds one entry per slot from the header to next_field_offset: a ref, or
    #: for a slot the bitmap marks unboxed, the word the stream wrote for it (#363).
    #: Decoded from the stream when asked (Instances), so the fill keeps no entry per
    #: object.
    instances: Mapping = field(default_factory=dict)
    #: (first ref, ref past the last, class id, cluster name) for every cluster in ref
    #: order, which says what kind of object any ref this snapshot allocates is (#443).
    spans: list = field(default_factory=list)
    # A const list's elements. Dart puts every const data table in one of these: a
    # keystream, an S-box, a lookup of magic constants. Kept as refs, because an element
    # may be a Smi, a string or any other object, and the caller resolves it.
    arrays: dict = field(default_factory=dict)            # Array ref -> tuple of elem refs
    # Which of a class's slots hold a raw value rather than a tagged pointer. Bit i is the
    # slot at byte offset i * kCompressedWordSize (object.cc:3915,
    # `host_bitmap.Set(host_offset / kCompressedWordSize)`), the same unit as a Field's
    # target_offset_.
    class_unboxed: dict = field(default_factory=dict)     # class_id -> unboxed-fields bitmap
    class_state: dict = field(default_factory=dict)       # class_id -> Class::state_bits
    #: Each class ref's `interfaces` Array ref: every type it implements and every mixin
    #: it applies. A class with none points at the VM's empty array, a base object, so
    #: the ref resolves to no Array here (fields.recover_casts).
    class_interfaces: dict = field(default_factory=dict)
    #: From 3.13, per Code cluster: the refs of the LazyCompile and UnknownDartCode stubs,
    #: which the fill reads ahead of the cluster's objects. The roots hold the same two
    #: refs at the positions the release's stub list gives those names, which ties the
    #: generated stub table to this binary (objstore.stub_anchors).
    code_stub_refs: list = field(default_factory=list)
    #: The objects of the clusters the fill reads and keeps nothing of (type arguments,
    #: Closures, const maps, FunctionTypes and the like), each read back from the snapshot
    #: when asked (Objects). Only `jadart diff` needs them, to compare a pool slot by what
    #: it holds.
    objects: Mapping = field(default_factory=dict)
    #: Each class ref's `fields` Array ref, its fields in declaration order.
    class_fields: dict = field(default_factory=dict)
    #: Pool index -> the entry's behavior, for the entries read as "empty": what the VM
    #: puts there at load time (ObjectPool::SnapshotBehavior), which is all they state.
    pool_behavior: dict = field(default_factory=dict)
    #: From 3.13, cluster index -> the lengths the fill pass read for a sized cluster
    #: (Closure, ContextScope, LocalVarDescriptors), in order. The alloc pass read the
    #: same lengths into Cluster.lengths. The fill stays in step whatever the alloc said,
    #: so G17 compares them.
    sized_lengths: dict = field(default_factory=dict)
    #: Class ref -> (its `type_parameters` ref, num_type_arguments as the class states
    #: it, -1 where it does not).
    class_type_args: dict = field(default_factory=dict)
    #: Whether a Type's `arguments` is the flattened vector (Epoch.type_args_flat).
    type_args_flat: bool = False
    #: {ref: "true" or "false"} for the two bools, which no file writes (Epoch.bool_refs).
    bools: dict = field(default_factory=dict)
    _names: object = field(default=None, repr=False, compare=False)

    @property
    def names(self) -> "_Names":
        """`strings` read as names: each passes through fill.visible() when it is looked
        up, and is cut at fill.NAME_CUT.

        Names come out of the same string clusters as literals, so a crafted snapshot can
        put a control character, a line break or a bidi override in one (#74). A name can
        also be any length, and one string can name many functions, so printing a long one
        whole multiplies the output (#94).

        `strings` stays as it was read, for the commands that print literals and escape
        them with printable(). The view is rebuilt if `strings` is replaced, so a copy
        of this result never reads another one's names."""
        if self._names is None or self._names.strings is not self.strings:
            self._names = _Names(self.strings)
        return self._names

    def own_strings(self) -> list:
        """The strings this snapshot's own clusters hold, once per ref: `strings` less
        the base objects'. The `strings` command and the export list these, so the list
        is the same whether the vm snapshot was read or not."""
        return own_strings(self)


#: A name Dart's obfuscator makes: its counter spelled in a..z A..Z
#: (precompiler.cc:3907-3928 NextName at 3.12.2).
_RENAMED = re.compile(r"[A-Za-z]+\Z")


def obfuscated(fr) -> bool:
    """Whether Dart's obfuscator ran on the build the FillResult `fr` was read from.

    True is a proof. A library's url and a script's url are URIs and carry a scheme
    (`dart:`, `package:`, `file:`). Precompiler::Obfuscate replaces the url of every
    script, and of every library that is not `dart:`, by a renamed word
    (precompiler.cc:3379-3401 at 3.12.2, :2919-2941 at 2.14.0). Nothing else writes
    a word there, so one url that is such a word says the obfuscator ran.

    The libraries are not enough. From 2.17.0 the import uri of a library that holds
    an entry point or keep-name pragma is on the list of names never renamed
    (pkg/vm/lib/transformations/obfuscation_prohibitions_annotator.dart:49), so a
    program of one such library keeps every library url while its classes are
    renamed. A script that is a part of a `dart:` library is no library's import uri
    and is always renamed, and every program holds some.

    False is as sure where the snapshot holds scripts. One built without them and
    with every library url kept reads False.

    A library the snapshot gives no url is listed under its name (`dart._internal`),
    with or without the vm snapshot. A name with a dot in it is no renamed word."""
    return any(u and _RENAMED.match(u)
               for urls in (fr.library_urls, fr.script_urls) for u in urls.values())


class _Names(Mapping):
    """A read-only view of a strings dict, with each value escaped once, on first use.

    The cache is keyed by the string's id(), not by the ref: refs on one RO data string
    share one object (#91), and a key per ref would give each its own escaped copy
    (#94). A key by value would compare a second equal copy whole on every lookup. The
    entry holds the string, so no other object can take that id while it is kept."""

    def __init__(self, strings: dict):
        self.strings = strings
        self._seen = {}

    def __getstate__(self):
        # What a copy starts with (cache.py writes one): an id names nothing in
        # another process.
        return {"strings": self.strings, "_seen": {}}

    def __getitem__(self, ref):
        s = self.strings[ref]
        hit = self._seen.get(id(s))
        if hit is None:
            from .fill import NAME_CUT, visible
            hit = self._seen[id(s)] = (s, visible(s, limit=NAME_CUT))
        return hit[1]

    def __iter__(self):
        return iter(self.strings)

    def __len__(self):
        return len(self.strings)


def _td_element_size(cid: int, epoch) -> int:
    if not epoch.td_int8_cid:
        return 1
    idx = (cid - epoch.td_int8_cid) // epoch.td_stride
    return _TD_ELEMENT_SIZES[idx] if 0 <= idx < len(_TD_ELEMENT_SIZES) else 1


def walk_fill(st: ReadStream, clusters: list[Cluster], epoch, *,
              oracle: dict | None = None, arch=None, base=None) -> FillResult:
    """Consume the whole fill pass and return what it holds. `st` must be at the start of
    the fill section, right after the alloc walk. Raises FillError for a cluster it has no
    grammar for.

    `oracle` is {cluster_index: end_offset}: where given, a cluster that ends at another
    position raises FillError.

    `base` is what the vm snapshot states for this snapshot's base objects
    (baseobjects.BaseObjects), or None. Its strings, Smis and Arrays go into the result
    under their refs before any cluster is read, so a name, a library url or a
    descriptor's number that is a base object resolves like any other."""
    strings: dict = dict(base.strings) if base is not None else {}
    string_lengths: dict = {}
    arrays: dict = dict(base.arrays) if base is not None else {}
    doubles = Doubles()
    instances = Instances(st.data, epoch)
    objects = Objects(st.data, epoch)
    simd128: dict = {}
    class_fields: dict = {}
    class_type_args: dict = {}
    pool_behavior: dict = {}
    functions: list = []
    fields: list = []
    classes: list = []
    types: dict = {}
    codes: list = []
    deferred_owners: list = []
    code_payload_info: dict = {}
    pool: list = []
    func_code_index: dict = {}
    code_offsets: list = []
    type_class_refs: dict = {}
    class_sizes: dict = {}
    class_unboxed: dict = {}
    class_state: dict = {}
    class_interfaces: dict = {}
    class_library: dict = {}
    libraries: list = []
    meta = {"field": {}, "fieldtype": {}, "patch": {}, "fdata": {}, "fsig": {},
            "ftparams": {}, "fcount": {}, "pscript": {}, "script": {},
            "cscript": {}, "cparent": {},
            "ucall": {}, "handlers": {}, "pcdesc": {}, "ctables": {}, "epoch": epoch,
            # ref -> length of each TypeArguments, which the alloc pass read
            "talen": {c.start_ref + k: n for c in clusters
                      if c.name == "TypeArgumentsCid" and c.lengths
                      for k, n in enumerate(c.lengths)}}
    code_stub_refs: list = []
    sized_lengths: dict = {}
    instr_index = [0]      # running instructions-table index across Code clusters
    pools_with_entries = 0
    rodata_text = _ROText()  # RO data offset -> its String, decoded once per fill (#91)
    boundary = epoch.num_predefined_cids or epoch.cid_table.num_predefined
    # The base table is the 3.2+ shape; an older epoch supplies only what it differs by.
    _refs = dict(_REFS, **epoch.fill_overrides) if epoch.fill_overrides else _REFS

    inline = getattr(epoch, "code_text_inline", False)
    if inline:
        meta["code_refs"] = next((range(cl.start_ref, cl.start_ref + cl.main_count)
                                  for cl in clusters if cl.name == "CodeCid"), range(0))
    for cl in clusters:
        name = cl.name
        n = cl.count
        at = st.pos
        grammar = None
        # --- dispatch, mirroring ReadFill order (fill.go) ---
        if cl.pattern == RODATA:
            # RODataDeserializationCluster::ReadFill is empty (app_snapshot.cc:3765): the
            # alloc pass made these objects from the RO data image, so nothing is consumed
            # here. The strings are read out of the image, not the stream.
            if cl.name in ("StringCid", "OneByteStringCid", "TwoByteStringCid"):
                _rodata_strings(st.data, cl, strings, epoch.cid_table, arch, rodata_text,
                                epoch)
            elif cl.name == "PcDescriptorsCid":
                _rodata_descriptors(st.data, cl, meta["pcdesc"], arch, epoch)
        elif cl.name == "StringCid":
            seen_lengths = []
            for i in range(n):
                enc = st.read_unsigned()
                length, two = enc >> 1, (enc & 1)
                seen_lengths.append((length, two))
                raw = st.read_bytes(length * 2 if two else length)
                strings[cl.start_ref + i] = (
                    raw.decode("utf-16-le", "surrogatepass") if two
                    else raw.decode("latin-1"))
            string_lengths[cl.index] = seen_lengths
        elif name in _NONE or (name == "WeakSerializationReferenceCid"
                               and getattr(epoch, "wsr_cluster_bare", False)):
            pass
        elif name == "DoubleCid":
            # Read<double> = Read64 varint, the double's bits as an int64
            doubles.add(cl.start_ref, array("Q", [st.read_int() & 0xFFFFFFFFFFFFFFFF
                                                  for _ in range(n)]))
        elif name in _SIMD128 and getattr(epoch, "simd128_cluster", False):
            for i in range(n):
                simd128[cl.start_ref + i] = bytes(st.read_bytes(16))
        elif name == "CodeCid":
            pair = None
            if inline:
                _fill_code_inline(st, cl, codes, instr_index, code_payload_info,
                                  code_offsets,
                                  getattr(epoch, "code_state_in_fill", False),
                                  deferred_owners, meta["ctables"])
            else:
                pair = _fill_code(st, cl, codes, instr_index, code_payload_info,
                                  epoch.code_stub_refs, deferred_owners,
                                  meta["ctables"])
            if pair is not None:
                code_stub_refs.append(pair)
        elif name == "ObjectPoolCid":
            pools_with_entries += _fill_object_pool(
                st, cl, pool, epoch.objpool_has_behavior, epoch.objpool_tagged_first,
                pool_behavior, getattr(epoch, "objpool_native_wrapper", False))
            if epoch.merged and pools_with_entries > 1:
                # `pool` is the pool PP points at, and every `pool_0x...` is an index into
                # it. 3.13 also writes the empty pool the vm snapshot used to hold, ahead
                # of it and with no entries. Entries in a second pool would shift every
                # index after them, and nothing here says which pool is the global one.
                raise FillError(
                    f"cluster #{cl.index} brings the ObjectPools with entries to "
                    f"{pools_with_entries}. A Dart {epoch.dart} program snapshot "
                    f"holds the global pool and the empty one, so jadart will not "
                    f"guess which of these the code indexes.")
        elif name in ("ArrayCid", "ImmutableArrayCid"):
            grammar = ("array",)
            for i in range(n):
                ln = st.read_unsigned()
                st.read_ref_id()       # type_arguments
                arrays[cl.start_ref + i] = tuple(st.read_ref_id() for _ in range(ln))
        elif name == "WeakArrayCid":
            for _ in range(n):
                ln = st.read_unsigned()
                for _ in range(ln):
                    st.read_ref_id()
        elif name == "TypeArgumentsCid":
            grammar = ("targs",)
            for _ in range(n):
                ln = st.read_unsigned()
                st.read_int()          # hash
                st.read_unsigned()     # nullability
                st.read_ref_id()       # instantiations
                for _ in range(ln):
                    st.read_ref_id()
        elif name == "ExceptionHandlersCid":
            for i in range(n):
                raw = st.read_unsigned()
                length = raw >> 1 if epoch.handlers_packed else raw
                st.read_ref_id()       # handled_types_data
                # pc_offset, outer_try_index, then needs_stacktrace, has_catch_all and
                # is_generated, a byte each (app_snapshot.cc:3845-3850 at 3.12.2).
                rows = tuple((st.read_int(), st.read_int(), st.byte(), st.byte(),
                              st.byte()) for _ in range(length))
                meta["handlers"][cl.start_ref + i] = (
                    bool(raw & 1) if epoch.handlers_packed else None, rows)
        elif name == "ContextCid":
            for _ in range(n):
                ln = st.read_unsigned()
                st.read_ref_id()       # parent
                for _ in range(ln):
                    st.read_ref_id()
        elif name == "RecordCid":
            for _ in range(n):
                shape = st.read_unsigned()
                if epoch.record_has_field_names:
                    # 2.19: the varint is a plain field count, and a field_names array ref
                    # follows it. 3.0 packed the count into a RecordShape and dropped the
                    # array, so the same byte means something else either side of that line.
                    st.read_ref_id()
                    count = shape
                else:
                    count = shape & 0xFFFF
                for _ in range(count):
                    st.read_ref_id()
        elif name in epoch.fill_sized:
            # Must come before _INLINE_BYTES and _refs: LocalVarDescriptors and Closure
            # are in those tables too, with the shape an older release gives them.
            grammar = ("sized",) + tuple(epoch.fill_sized[name])
            sized_lengths[cl.index] = _fill_sized(st, cl, epoch.fill_sized[name])
        elif name in _INLINE_BYTES:
            keep = meta["pcdesc"] if name == "PcDescriptorsCid" else None
            for i in range(n):
                ln = st.read_unsigned()
                raw = st.read_bytes(ln)
                if keep is not None:
                    keep[cl.start_ref + i] = bytes(raw)
        elif name == "CompressedStackMapsCid":
            # flags_and_size and then the payload, whose length is the word's bits from
            # 2 up (CompressedStackMapsSerializationCluster::WriteFill,
            # app_snapshot.cc:3586-3591 at 3.12.2; SizeField, raw_object.h:2063-2067 at
            # 2.15.1). The alloc pass wrote the same length. A snapshot from 2.16 on
            # keeps its stack maps in the instructions table and has none here.
            for i in range(n):
                ln = st.read_unsigned() >> 2
                if cl.lengths is not None and cl.lengths[i] != ln:
                    raise FillError(
                        f"cluster #{cl.index} (CompressedStackMapsCid): object {i} is "
                        f"{cl.lengths[i]} bytes in the alloc pass and {ln} in the fill")
                st.read_bytes(ln)
        elif epoch.typed_data_kind(cl.cid) == "internal":
            esz = _td_element_size(cl.cid, epoch)
            grammar = ("bytes", esz)
            for _ in range(n):
                ln = st.read_unsigned()
                st.read_bytes(ln * esz)
        elif cl.name == "ClassCid":
            _fill_class(st, cl, classes, class_sizes, class_library, class_unboxed,
                        class_state, class_interfaces, class_fields, meta["cscript"],
                        1 << epoch.cid_tag_bits,
                        getattr(epoch, "class_user_name", False), class_type_args)
        elif cl.name == "TypeCid":
            if getattr(epoch, "type_class_id_ref", False):
                grammar = ("refs", 4, (B,))
                for i in range(n):
                    st.read_ref_id()
                    type_class_refs[cl.start_ref + i] = st.read_ref_id()
                    st.read_ref_id(); st.read_ref_id()
                    st.byte()
            else:
                grammar = ("refs", 3, (U, B) if epoch.type_class_id_own else (U,))
                _fill_type(st, cl, types, epoch.type_class_id_shift,
                           epoch.type_class_id_own)
        elif cl.cid >= boundary or cl.name == "InstanceCid":
            _fill_instance(st, cl, arch, instances)
        elif name in _refs:
            grammar = ("refs", _refs[name][0], tuple(_refs[name][1]))
            _fill_refs(st, cl, _refs[name], functions, fields, func_code_index,
                       libraries, meta)
        else:
            raise FillError(f"no fill grammar for cluster #{cl.index} cid {cl.cid} "
                            f"({name}) at 0x{st.pos:x}")

        if grammar is not None:
            objects.add(cl.start_ref, n, name, at, st.pos, grammar)
        if oracle is not None:
            exp = oracle.get(cl.index)
            if exp is not None and st.pos != exp:
                raise FillError(
                    f"fill desync at cluster #{cl.index} ({name}, count={n}): "
                    f"ended 0x{st.pos:x}, oracle 0x{exp:x} (delta {st.pos - exp})")

    code_first = next((cl.start_ref for cl in clusters if cl.name == "CodeCid"), -1)
    smi_values = dict(base.smi_values) if base is not None else {}
    for cl in clusters:
        if cl.mint_values:
            smi_values.update(zip(range(cl.start_ref, cl.stop_ref), cl.mint_values))
    for ref, smi in type_class_refs.items():
        # The Smi a Type's class id is (Epoch.type_class_id_ref).
        if smi not in smi_values:
            raise FillError(f"Type {ref} names ref {smi} as its class id, and that is "
                            f"no Smi of this snapshot")
        types[ref] = smi_values[smi]
    return FillResult(strings=strings, functions=functions, fields=fields,
                      classes=classes, types=types, codes=codes, pool=pool, end_pos=st.pos,
                      code_first_ref=code_first, func_code_index=func_code_index,
                      code_offsets=code_offsets if inline else None,
                      deferred_owners=frozenset(deferred_owners),
                      first_ref=min((cl.start_ref for cl in clusters), default=0),
                      class_sizes=class_sizes, class_unboxed=class_unboxed,
                      class_state=class_state, class_interfaces=class_interfaces,
                      code_stub_refs=code_stub_refs,
                      sized_lengths=sized_lengths,
                      string_lengths=string_lengths,
                      class_library=class_library,
                      library_urls={r: (strings.get(u) or strings.get(n) or '')
                                   for r, n, u in libraries},
                      field_meta=meta["field"], field_type=meta["fieldtype"],
                      patch_class=meta["patch"],
                      patch_script=meta["pscript"], class_script=meta["cscript"],
                      script_urls={r: strings.get(u, "")
                                   for r, u in meta["script"].items()},
                      code_payload_info=code_payload_info,
                      func_data=meta["fdata"], closure_parent=meta["cparent"],
                      unlinked_calls=meta["ucall"],
                      handlers=meta["handlers"], descriptors=meta["pcdesc"],
                      code_tables=meta["ctables"],
                      func_signature=meta["fsig"], ftype_params=meta["ftparams"],
                      ftype_counts=meta["fcount"],
                      arrays=arrays, doubles=doubles, simd128=simd128,
                      instances=instances, objects=objects, class_fields=class_fields,
                      pool_behavior=pool_behavior, class_type_args=class_type_args,
                      type_args_flat=getattr(epoch, "type_args_flat", False),
                      bools=dict(zip(getattr(epoch, "bool_refs", None) or (),
                                     ("true", "false"))),
                      spans=[(cl.start_ref, cl.start_ref + cl.count, cl.cid, cl.name)
                             for cl in clusters],
                      base_first_ref=base.first_ref if base is not None else 0,
                      smi_values=smi_values)


class FillError(JadartError):
    pass


class _ROText(dict):
    """RO data offset -> its String, each decoded once per fill (#91), and the number
    of characters decoded so far. Strings that do not overlap cannot hold more
    characters than the file has bytes, so a count past that is a crafted image."""
    chars = 0


def _rodata_strings(blob: bytes, cl, strings: dict, table, arch=None,
                    decoded: _ROText = None, epoch=None) -> None:
    """Read a RO data String cluster's text out of the RO data image into `strings`.

    On uncompressed-pointer targets the strings are not in the stream: the alloc pass
    reads offsets into the read-only data image and the fill pass reads nothing. Each
    object is a plain heap String at `roundUp(Snapshot::length(), align) + offset`, with
    the cid in the header selecting one- or two-byte characters (tag bits 12..31, or
    where `epoch` puts it). Without this no name is recovered on iOS, and the walk still
    completes without an error.

    The header depends on the target. HASH_IN_OBJECT_HEADER is defined only for 64-bit
    (globals.h): there the hash is in the upper half of the 8-byte tags word and
    UntaggedString declares length alone, `[tags+hash 8][length 8]`. On 32-bit, String has
    a hash field ahead of length: `[tags 4][hash 4][length 4]`, and through 2.18 behind
    it (Epoch.string_hash_first).

    A string is decoded once per offset and shared by every ref there. A delta of 0 is
    a valid encoding, so a crafted cluster can put any number of refs on one long
    string (#91). Strings can also overlap, each running to the end of the image.
    FillError is raised once the strings come to more characters than the file has
    bytes. `decoded` carries the strings and the count across the clusters of one fill."""
    import struct as _struct
    offsets = cl.rodata_offsets or []
    if not offsets:
        return
    word = arch.word_size if arch else 8
    slot = arch.compressed_word_size if arch else 8
    # 64-bit keeps the hash in the header word; 32-bit stores it as a field of its own.
    hash_field = 0 if word == 8 else slot
    hash_first = getattr(epoch, "string_hash_first", True)
    len_off = word + (hash_field if hash_first else 0)
    shift = getattr(epoch, "cid_tag_shift", 12)
    mask = (1 << getattr(epoch, "cid_tag_bits", 20)) - 1
    from .disasm import _string_header_size
    head = _string_header_size(word, slot)      # rounded to a word: that is where data starts
    len_fmt = "<Q" if slot == 8 else "<I"
    header_length = _struct.unpack_from("<q", blob, 4)[0] + 4      # Snapshot::length()
    align = getattr(epoch, "data_image_align", 64)
    image = (header_length + align - 1) & ~(align - 1)
    if decoded is None:
        decoded = _ROText()
    for i, off in enumerate(offsets):
        base = image + off
        if base not in decoded:
            text = _rodata_string(blob, base, head, len_off, len_fmt, table, shift, mask)
            decoded[base] = text
            decoded.chars += len(text or "")
            if decoded.chars > len(blob):
                raise FillError(
                    f"RO data strings overlap: cluster #{cl.index} brings them to "
                    f"{decoded.chars} characters in a {len(blob)} byte file")
        if decoded[base] is not None:
            strings[cl.start_ref + i] = decoded[base]


def _rodata_descriptors(blob: bytes, cl, out: dict, arch=None, epoch=None) -> None:
    """Read a RO data PcDescriptors cluster's bytes out of the RO data image into `out`.

    The object is its tags word, `uword length_` in bytes and the data
    (raw_object.h:2315-2322 at 3.12.2). One that runs past the file is left out, and
    so is all that follows once the bytes kept come to more than the file has."""
    import struct as _struct
    word = arch.word_size if arch else 8
    fmt = "<Q" if word == 8 else "<I"
    header_length = _struct.unpack_from("<q", blob, 4)[0] + 4      # Snapshot::length()
    align = getattr(epoch, "data_image_align", 64)
    image = (header_length + align - 1) & ~(align - 1)
    kept = 0
    for i, off in enumerate(cl.rodata_offsets or ()):
        base = image + off
        if base < 0 or base + 2 * word > len(blob):
            continue
        length, = _struct.unpack_from(fmt, blob, base + word)
        if base + 2 * word + length > len(blob):
            continue
        kept += length
        if kept > len(blob):
            return
        out[cl.start_ref + i] = bytes(blob[base + 2 * word:base + 2 * word + length])


def _rodata_string(blob: bytes, base: int, head: int, len_off: int, len_fmt: str, table,
                   shift: int = 12, mask: int = 0xFFFFF):
    """The String at `base` in the RO data image, or None when it runs past the file."""
    import struct as _struct
    if base + head > len(blob):
        return None
    tags, = _struct.unpack_from("<I", blob, base)
    length_smi, = _struct.unpack_from(len_fmt, blob, base + len_off)
    length = length_smi >> 1
    cid = (tags >> shift) & mask
    two = (cid == table.cid("TwoByteStringCid"))
    nbytes = length * 2 if two else length
    # len_fmt is unsigned, so length cannot be negative. This bound is all that stops a
    # garbage tags word from asking for a multi-gigabyte slice.
    if base + head + nbytes > len(blob):
        return None
    raw = blob[base + head:base + head + nbytes]
    return raw.decode("utf-16-le", "surrogatepass") if two else raw.decode("latin-1")


def _fill_refs(st, cl, spec, functions, fields, func_code_index=None,
               libraries=None, meta=None):
    num_refs, scalars, name_idx, owner_idx = spec
    is_func = (cl.name == "FunctionCid")
    is_field = (cl.name == "FieldCid")
    is_patch = (cl.name == "PatchClassCid")
    code_refs = meta.get("code_refs") if meta is not None and is_func else None
    # A release that numbers its function kinds differently (Epoch.function_kinds).
    kind_map = (meta["epoch"].function_kind_map()
                if meta is not None and is_func else None)
    # FunctionType's `parameter_types`, whose slot moved at 3.1
    # (Epoch.ftype_params_index). Asked of the epoch only where there is a FunctionType to
    # read.
    params_at = (meta["epoch"].ftype_params_index
                 if meta is not None and cl.name == "FunctionTypeCid" else -1)
    # parameter_names, the third pointer of a Function through 2.13
    # (Epoch.class_user_name), is read and not counted, so the others keep their places.
    extra = 2 if is_func and num_refs == 5 else -1
    for i in range(cl.count):
        name_ref = owner_ref = first_ref = second_ref = data_ref = sig_ref = -1
        last_ref = -1
        for j in range(num_refs):
            r = st.read_ref_id()
            if j == extra:
                continue
            last_ref = r
            j -= extra >= 0 and j > extra
            if j == 0:
                first_ref = r
            if j == 1:
                second_ref = r
            if j == 2:
                sig_ref = r             # Function's 3rd ref is `signature`
            if j == params_at:
                meta["ftparams"][cl.start_ref + i] = r
            if j == 3:
                data_ref = r            # Function's 4th ref is `data`; for an implicit
                                        # accessor that is the Field it accesses
            if j == name_idx:
                name_ref = r
            if j == owner_idx:
                owner_ref = r
        kind_tag = 0
        code_index = -1
        kind_bits = 0
        value_ref = -1
        got = []
        for op in scalars:
            if op == STATIC_ID:
                # Field::kStaticBit is bit 1 (object.h:4498 at 2.17.7).
                if kind_bits >> 1 & 1:
                    st.read_unsigned()
                continue
            v = _scalar(st, op)
            if params_at >= 0:
                got.append(v)
            if is_func and op == T:
                kind_tag = v            # Function's last T scalar is kind_tag
                if kind_map is not None:
                    # into the layout every reader knows: the kind as
                    # versions.FUNCTION_KINDS numbers it in five bits, and above it
                    # the bits this release wrote above its own kind field
                    bits, to = kind_map
                    kind_tag = (v >> bits) << 5 | to[v & ((1 << bits) - 1)]
            elif is_func and op == U:
                code_index = v          # Function's U scalar is its Code's code_index
                if code_refs is not None:
                    # Through 2.15 it is the Code's ref. One outside the root unit's
                    # Code is a stub of the vm isolate: no code of its own.
                    code_index = v - code_refs[0] + 1 if v in code_refs else 0
            elif is_field and op == T:
                kind_bits = v           # Field's T scalar is kind_bits_ (Write<uint32_t>)
            elif is_field and op == R:
                # WriteFieldValue at app_snapshot.cc:2236-2238: a ref to the Smi holding
                # either the static field's table id or the instance field's offset in
                # compressed words. Which one is selected by StaticBit.
                value_ref = v
        if len(got) == 3:
            # [flags, packed_parameter_counts, packed_type_parameter_counts]: the order
            # FunctionType's ReadFill reads them in, unchanged across the registered
            # releases (the spec above).
            meta["fcount"][cl.start_ref + i] = (got[1], got[2])
        elif len(got) == 2:
            # Through 2.13 one word: the parent's type arguments in 8 bits, the
            # implicit parameter, the named bit, and the fixed and the optional counts
            # in 10 bits each (UntaggedFunctionType, raw_object.h:2476-2510 at 2.13.4,
            # the widths at :1229-1233). Its type parameters are the TypeArguments it
            # points at second. Stored as the two words 2.14 writes.
            word = got[1]
            own = meta["talen"].get(second_ref)
            if own is None and second_ref != 1:
                raise FillError(
                    f"FunctionType {cl.start_ref + i} has ref {second_ref} for its "
                    f"type parameters, which is neither null nor a TypeArguments")
            meta["fcount"][cl.start_ref + i] = (
                word >> 8 & 3 | (word >> 10 & 0x3FF) << 2 | (word >> 20 & 0x3FF) << 16,
                word & 0xFF | (own or 0) << 8)
        if libraries is not None and cl.name == "LibraryCid":
            # Both name and url: internal libraries (the patch libraries that hold private
            # VM classes like _RegExp) have a name but no url, and dropping them loses
            # every class they own.
            libraries.append((cl.start_ref + i, name_ref, owner_ref))
        if is_func:
            functions.append((cl.start_ref + i, name_ref, owner_ref, kind_tag))
            if func_code_index is not None and code_index >= 0:
                func_code_index[cl.start_ref + i] = code_index
            if meta is not None and data_ref != -1:
                meta["fdata"][cl.start_ref + i] = data_ref
            if meta is not None and sig_ref != -1:
                meta["fsig"][cl.start_ref + i] = sig_ref
        elif is_field:
            fields.append((cl.start_ref + i, name_ref, owner_ref))
            if meta is not None:
                meta["field"][cl.start_ref + i] = (kind_bits, value_ref)
                meta["fieldtype"][cl.start_ref + i] = sig_ref
        elif cl.name == "ClosureDataCid" and meta is not None:
            meta["cparent"][cl.start_ref + i] = first_ref
        elif cl.name == "UnlinkedCallCid" and meta is not None:
            meta["ucall"][cl.start_ref + i] = (first_ref, second_ref)
        elif is_patch and meta is not None:
            # Field.owner is a Class or a PatchClass (object.h Field::owner), and a
            # PatchClass's first ref is the class it wraps (raw_object.h:1348). Without
            # this hop the owner of such a field resolves to nothing.
            meta["patch"][cl.start_ref + i] = first_ref
            # Its last is the Script it came from (raw_object.h UntaggedPatchClass:
            # VISIT_TO(script) when precompiled): the second from 3.2, the third where
            # origin_class sits between them (2.19 to 3.1, versions.py _FILL_OVERRIDES).
            meta["pscript"][cl.start_ref + i] = last_ref
        elif cl.name == "ScriptCid" and meta is not None:
            meta["script"][cl.start_ref + i] = name_ref     # its one ref is the url


def _fill_class(st, cl, classes, class_sizes=None, class_library=None, class_unboxed=None,
                class_state=None, class_interfaces=None, class_fields=None,
                class_script=None, top_level: int = 1 << 20, user_name: bool = False,
                class_type_args=None):
    for i in range(cl.count):
        refs = [st.read_ref_id() for _ in range(15 if user_name else 13)]
        if user_name:
            # user_name is the second and allocation_stub the last
            # (Epoch.class_user_name). Without them the order is the one below.
            del refs[14], refs[1]
        # UntaggedClass ReadFromTo order (PRODUCT AOT): [0]name [1]functions
        # [2]functions_hash_table [3]fields [4]offset_in_words_to_field [5]interfaces
        # [6]script [7]library [8]type_parameters [9]super_type [10]constants
        # [11]... [12]invocation_dispatcher_cache.
        name_ref = refs[0]
        super_ref = refs[9]
        if class_library is not None:
            class_library[cl.start_ref + i] = refs[7]
        if class_interfaces is not None:
            class_interfaces[cl.start_ref + i] = refs[5]
        if class_script is not None:
            class_script[cl.start_ref + i] = refs[6]
        if class_fields is not None:
            class_fields[cl.start_ref + i] = refs[3]
        class_id = st.read_int()
        instance_size = st.read_int()
        next_field_offset = st.read_int()
        if class_sizes is not None:
            # cross-checkable against the INSTANCE cluster's alloc-pass pair (see verify.py)
            class_sizes[class_id & 0xFFFFFFFF] = (instance_size, next_field_offset)
        st.read_int()   # type_args_offset
        num_type_arguments = st.read_int()   # int16
        if class_type_args is not None:
            class_type_args[cl.start_ref + i] = (refs[8], num_type_arguments)
        st.read_int()   # num_native_fields (uint16)
        if user_name:
            # And its two token positions are written in an AOT snapshot too
            # (WriteClass, clustered_snapshot.cc:321-322 at 2.13.4).
            st.read_int(); st.read_int()
        state_bits = st.read_int()   # uint32
        if class_state is not None:
            class_state[class_id & 0xFFFFFFFF] = state_bits
        if i < cl.main_count or (class_id & 0xFFFFFFFF) < top_level:
            bitmap = st.read_unsigned()   # unboxed-fields bitmap
            if class_unboxed is not None:
                class_unboxed[class_id & 0xFFFFFFFF] = bitmap
        classes.append((cl.start_ref + i, name_ref, class_id, super_ref))


def _fill_type(st, cl, types, shift: int = 3, own: bool = False):
    # v3.x Type fill: ReadFromTo = 3 refs (type_test_stub, arguments, hash), then
    # ReadUnsigned(flags). 3.x folded UntaggedType::type_class_id_ into the flags word.
    for i in range(cl.count):
        st.read_ref_id(); st.read_ref_id(); st.read_ref_id()
        flags = st.read_unsigned()
        if own:
            # Through 2.18 that scalar is type_class_id_ itself, and a byte of
            # type state and nullability follows (Epoch.type_class_id_own).
            st.byte()
            types[cl.start_ref + i] = flags
            continue
        # UntaggedAbstractType.flags_ (raw_object.h): nullability, then TypeStateBits (2),
        # then TypeClassIdBits (20). `kTypeClassIdShift = TypeStateBits::kNextBit`, so the
        # shift follows the width of nullability: `NullabilityBits` is 2 bits through
        # 3.4.4 (shift 4) and `NullabilityBit` is 1 bit from 3.5.4 (shift 3). The wrong
        # shift raises no error; it breaks superclass resolution.
        types[cl.start_ref + i] = (flags >> shift) & 0xFFFFF


def _fill_instance(st, cl, arch=None, instances=None):
    bitmap = st.read_unsigned()
    nfo = cl.next_field_offset
    header_words = arch.instance_header_words if arch else 2
    # ReadWordWith32BitReads loops kBitsPerWord/kBitsPerInt32 times, so an unboxed field is
    # two 32-bit reads on a 64-bit target and one on a 32-bit one.
    per_word = arch.read32_per_word if arch else 2
    num_fields = max(0, nfo - header_words)
    marks = array("Q")
    if num_fields:
        # Where every _MARK-th object starts, so Instances can read any one of them by
        # skipping at most _MARK - 1 others. This is 8 bytes per _MARK objects, and an
        # object with a field takes at least a byte of the stream, so the marks stay
        # smaller than the file.
        for i in range(0, cl.count, _MARK):
            marks.append(st.pos)
            for _ in range(min(_MARK, cl.count - i)):
                for j in range(num_fields):
                    if (bitmap >> (header_words + j)) & 1:
                        for _ in range(per_word):
                            st.read_int()
                    else:
                        st.read_ref_id()
    if instances is not None:
        instances.add(cl.start_ref, cl.count, cl.cid, bitmap,
                      (header_words, num_fields, per_word), marks)


#: Instances keeps the stream position of one object in this many.
_MARK = 16


def _read_fields(st, bitmap, header_words, num_fields, per_word, got):
    """One object's fields off `st`, appended to `got` where it is a list."""
    for j in range(num_fields):
        if (bitmap >> (header_words + j)) & 1:
            # The low half comes first (datastream.h).
            w = 0
            for k in range(per_word):
                w |= (st.read_int() & 0xFFFFFFFF) << (32 * k)
            if got is not None:
                got.append(w)
        else:
            r = st.read_ref_id()
            if got is not None:
                got.append(r)


class _ByRef(Mapping):
    """A read-only map over runs of refs, one run per cluster, found by bisection."""

    def __init__(self):
        self._starts: list = []
        self._runs: list = []
        self._len = 0

    def _put(self, start: int, count: int, run) -> None:
        if count <= 0:
            return
        k = bisect.bisect_right(self._starts, start)
        self._starts.insert(k, start)
        self._runs.insert(k, (start, count, run))
        self._len += count

    def _run(self, ref):
        if not isinstance(ref, int):
            return None
        k = bisect.bisect_right(self._starts, ref) - 1
        if k < 0:
            return None
        start, count, run = self._runs[k]
        return (ref - start, run) if ref < start + count else None

    def __contains__(self, ref) -> bool:
        return self._run(ref) is not None

    def __getitem__(self, ref):
        got = self._run(ref)
        if got is None:
            raise KeyError(ref)
        return self._value(*got)

    def __len__(self) -> int:
        return self._len

    def __iter__(self):
        for start, count, _run in self._runs:
            yield from range(start, start + count)


class Doubles(_ByRef):
    """Each Double ref to its 64 bits, from one array of words per cluster."""

    def add(self, start: int, words) -> None:
        self._put(start, len(words), words)

    def _value(self, i, words):
        return words[i]


class Instances(_ByRef):
    """Each Instance ref to (class id, bitmap, fields), read back from the snapshot's
    bytes when asked.

    The fill keeps a cluster's shape and where one object in _MARK starts, and no entry
    per object: a cluster can declare millions of objects that take a byte of the
    stream each, or none at all where they have no fields."""

    def __init__(self, data=b"", epoch=None):
        super().__init__()
        self._data = data
        self._epoch = epoch
        self._memo: dict = {}

    def __getstate__(self):
        return {**vars(self), "_memo": {}}      # keyed by id, as _Names._seen is

    def add(self, start, count, cid, bitmap, shape, marks) -> None:
        self._put(start, count, (cid, bitmap, shape, marks))

    def cid_of(self, ref):
        """The class id of the instance `ref`, from its cluster, reading nothing."""
        got = self._run(ref)
        return got[1][0] if got is not None else None

    def _value(self, i, run):
        cid, bitmap, (hw, nf, per_word), marks = run
        key = (id(run), i)
        got = self._memo.get(key)
        if got is not None:
            return got
        fields: list = []
        if nf:
            st = _stream(self._epoch, self._data, marks[i // _MARK])
            for _ in range(i % _MARK):
                _read_fields(st, bitmap, hw, nf, per_word, None)
            _read_fields(st, bitmap, hw, nf, per_word, fields)
        got = self._memo[key] = (cid, bitmap, tuple(fields))
        return got

class Objects(_ByRef):
    """Each ref of a cluster the fill keeps nothing of, to (cluster name, scalars, refs),
    read back from the snapshot's bytes when asked.

    `scalars` are the values the grammar reads that are not refs, in order, and a typed
    data object's bytes. `refs` are in stream order.

    The fill keeps where the cluster starts and ends and the grammar it was read with.
    The first lookup reads the whole cluster again with that grammar. Where it does not
    end where the fill did, every object of it is None."""

    def __init__(self, data=b"", epoch=None):
        super().__init__()
        self._data = data
        self._epoch = epoch
        self._read: dict = {}

    def __getstate__(self):
        return {**vars(self), "_read": {}}      # keyed by id, as _Names._seen is

    def add(self, start, count, name, pos, end, grammar) -> None:
        self._put(start, count, (name, pos, end, grammar, count))

    def _value(self, i, run):
        got = self._read.get(id(run))
        if got is None:
            try:
                got = _reread(_stream(self._epoch, self._data, run[1]), run)
            except JadartError:
                got = ()
            self._read[id(run)] = got
        return got[i] if i < len(got) else None


def _stream(epoch, data, pos) -> ReadStream:
    """A stream for reading a cluster back. No epoch is a table with nothing in it."""
    return ReadStream(data, pos) if epoch is None else ReadStream.of(epoch, data, pos)


def _reread(st, run) -> list:
    name, pos, end, grammar, count = run
    ref = st.read_ref_id
    out = []
    kind = grammar[0]
    for _ in range(count):
        if kind == "refs":
            refs = tuple(ref() for _ in range(grammar[1]))
            scal = []
            for op in grammar[2]:
                if op != STATIC_ID:
                    scal.append(_scalar(st, op))
                elif scal[0] >> 1 & 1:      # the Field's kind_bits_, as in _fill_refs
                    scal.append(st.read_unsigned())
            out.append((name, tuple(scal), refs))
        elif kind == "array":
            ln = st.read_unsigned()
            out.append((name, (ln,), tuple(ref() for _ in range(ln + 1))))
        elif kind == "targs":
            ln = st.read_unsigned()
            head = (ln, st.read_int(), st.read_unsigned())
            out.append((name, head, tuple(ref() for _ in range(ln + 1))))
        elif kind == "sized":
            _, head, fixed, per = grammar
            ln = st.read_unsigned()
            scal = (ln,) + tuple(_scalar(st, op) for op in head)
            out.append((name, scal,
                        tuple(ref() for _ in range(fixed + (per or 0) * ln))))
        elif kind == "bytes":
            ln = st.read_unsigned()
            out.append((name, (ln, bytes(st.read_bytes(ln * grammar[1]))), ()))
        else:
            return []
    if st.pos != end:
        raise FillError(f"{name} read back ends at 0x{st.pos:x}, the fill at 0x{end:x}")
    return out


def _fill_sized(st, cl, spec):
    """Read a cluster whose objects each state a length that sizes a run of their refs.
    Returns the lengths read, for G17.

    `spec` is (scalars after the length, fixed refs, refs per element), from
    versions._FILL_SIZED. None for the last means only an empty object has a checked
    grammar, and any other raises FillError. The length comes from the file and drives
    the loop, but every ref takes at least one byte of the stream, which raises
    TruncatedSnapshot at its end."""
    head, fixed, per = spec
    lengths = []
    for _ in range(cl.count):
        length = st.read_unsigned()
        lengths.append(length)
        if per is None and length:
            raise FillError(
                f"cluster #{cl.index} holds a {cl.name[:-3]} of length {length} at "
                f"0x{st.pos:x}. The only one a product AOT snapshot has shown is the "
                f"empty one, so there is no checked grammar for its elements and "
                f"jadart will not read them on the source's word.")
        for op in head:
            _scalar(st, op)
        for _ in range(fixed + (per or 0) * length):
            st.read_ref_id()
    return lengths


def _fill_code_inline(st, cl, codes, instr_index, payload_info, offsets,
                      state_in_fill=False, deferred=None, tables=None):
    """Read one Code cluster's fill as 2.15 writes it (Epoch.code_text_inline), and
    append to `offsets` where the instructions of each Code of the root unit start.

    A Code of the root unit opens with the distance from the last one's instructions
    and its payload_info. A discarded one then has its stack maps and no more. The
    others, and every deferred one, have seven refs: owner, exception handlers, pc
    descriptors, catch entry, stack maps, inlined functions and code source map
    (CodeSerializationCluster::WriteFill, app_snapshot.cc:1974-2065 at 2.15.1, with
    use_bare_instructions, which keeps the object pool out).

    With `state_in_fill` (Epoch.code_state_in_fill) every Code has its stack maps and
    its state bits next, and one whose DiscardedBit is set, bit 3 (object.h:6400-6403
    at 2.13.4), ends there. The others go on with the six other refs
    (CodeDeserializationCluster::ReadFill, clustered_snapshot.cc:2099-2134)."""
    for i in range(cl.stop_ref - cl.start_ref):
        index = -1
        if i < cl.main_count:
            at = (offsets[-1] if offsets else 0) + st.read_unsigned()
            offsets.append(at)
            index = instr_index[0]
            instr_index[0] += 1
            payload_info[index] = st.read_unsigned()
            if not state_in_fill and cl.lengths[i]:
                st.read_ref_id()        # compressed_stackmaps
                continue
        if state_in_fill:
            st.read_ref_id()            # compressed_stackmaps
            if st.read_int() >> 3 & 1:
                continue
        owner_ref = st.read_ref_id()
        # Handlers and descriptors are the first two in either form.
        rest = [st.read_ref_id() for _ in range(5 if state_in_fill else 6)]
        if index >= 0:
            codes.append((cl.start_ref + i, owner_ref, index))
            if tables is not None:
                tables[cl.start_ref + i] = (rest[0], rest[1])
        elif deferred is not None:
            deferred.append(owner_ref)


def _fill_code(st, cl, codes, instr_index, payload_info=None, stub_refs=False,
               deferred=None, tables=None):
    """Read one Code cluster's fill. Returns the two stub refs a 3.13 one opens with,
    or None for an older release, which writes none.

    The cluster holds the Code of the root unit and then that of the deferred units
    of an app with deferred components, and the fill has both
    (CodeDeserializationCluster::ReadFill, app_snapshot.cc:2995-3064 at 3.14.5). A
    deferred one has the six refs and no payload_info: its instructions are in its
    unit's own file (Deserializer::ReadInstructions, :9897-9911). The owner of each
    is appended to `deferred`."""
    pair = None
    if stub_refs:
        # 3.13: the LazyCompile and UnknownDartCode stubs by ref, once per cluster and
        # ahead of its objects (CodeDeserializationCluster::ReadFill). Through 3.12 the
        # deserializer took both from the vm isolate and nothing was written here.
        pair = (st.read_ref_id(), st.read_ref_id())
    for i in range(cl.stop_ref - cl.start_ref):
        cluster_index = -1
        if i < cl.main_count:
            info = st.read_unsigned()   # payload_info
            if payload_info is not None:
                payload_info[instr_index[0]] = info
            cluster_index = instr_index[0]
            instr_index[0] += 1
        # owner, exception handlers, pc descriptors, catch entry, inlined ids and
        # code source map
        refs = [st.read_ref_id() for _ in range(6)]
        owner_ref = refs[0]
        if cluster_index >= 0:
            codes.append((cl.start_ref + i, owner_ref, cluster_index))
            if tables is not None:
                tables[cl.start_ref + i] = (refs[1], refs[2])
        elif deferred is not None:
            deferred.append(owner_ref)
    return pair


def _fill_object_pool(st, cl, pool, has_behavior: bool = True, tagged_first: bool = False,
                      behaviors=None, wrapper: bool = False):
    """Append every entry of this cluster's pools to `pool`; returns how many of the
    pools had any."""
    nonempty = 0
    for _ in range(cl.count):
        length = st.read_unsigned()
        nonempty += bool(length)
        for _ in range(length):
            bits = st.byte()
            if not has_behavior:
                # Dart 3.2 and earlier: TypeBits is the low 7 bits and PatchableBit is bit
                # 7, so the patchable flag is masked off. Read as a 3.3 behavior, it would
                # skip the value of every patchable entry and desync.
                typ = bits & 0x7F
                if tagged_first:
                    # 3.1 numbers kTaggedObject first; 3.2 swapped it with kImmediate.
                    typ = {0: 1, 1: 0}.get(typ, typ)
                if typ == 0:
                    pool.append(("imm", st.read_int()))
                elif typ == 1:
                    pool.append(("ref", st.read_ref_id()))
                elif wrapper and typ in (2, 3):
                    # kNativeFunction and kNativeFunctionWrapper
                    # (Epoch.objpool_native_wrapper).
                    pool.append(("native", 0))
                elif typ in (2, 3, 4) and not wrapper:
                    # kNativeFunction, kSwitchableCallMissEntryPoint and
                    # kMegamorphicCallEntryPoint all resolve to a runtime address the VM
                    # fills in, so none has a value in the stream. The last two were
                    # removed in 3.3.
                    if typ != 2 and behaviors is not None:
                        behaviors[len(pool)] = 0x100 | typ
                    pool.append(("native" if typ == 2 else "empty", 0))
                else:
                    raise FillError(f"objpool bad type {typ} bits 0x{bits:02x}")
                continue
            behavior = bits >> 5
            typ = bits & 0x0F
            if behavior == 0:
                if typ == 0:
                    pool.append(("imm", st.read_int()))       # raw immediate
                elif typ == 1:
                    pool.append(("ref", st.read_ref_id()))    # tagged object ref
                elif typ == 2:
                    pool.append(("native", 0))                # native function
                else:
                    raise FillError(f"objpool bad type {typ} bits 0x{bits:02x}")
            elif behavior in (1, 2, 3, 4):
                if behaviors is not None:
                    behaviors[len(pool)] = bits
                pool.append(("empty", 0))
            else:
                raise FillError(f"objpool bad behavior {behavior} bits 0x{bits:02x}")
    return nonempty
