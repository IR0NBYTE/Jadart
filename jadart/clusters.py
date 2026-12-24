"""The alloc pass of a Dart clustered snapshot.

`walk_alloc` reads each cluster's tag word, decodes the cid and the canonical and
immutable bits, and consumes that cluster's ReadAlloc bytes, assigning dense ref ids. It
returns the clusters in order (cid, count, ref range) and leaves the stream at the start
of the fill pass, which fillwalk.py reads.

The grammar is runtime/vm/app_snapshot.cc @ c6d9d592 (docs/snapshot-format.md), kFullAOT.
What differs between releases comes from the Epoch, and the pointer model from the Arch:
RODataDeserializationCluster exists only without DART_COMPRESSED_POINTERS, and there it
reads PcDescriptors, CodeSourceMap, CompressedStackMaps and the root unit's strings. A
release build has no marker between clusters.

An unknown cid raises AllocError, since a guessed read pattern would desync the varint
stream. After the walk the number of assigned refs must equal num_objects. A wrong pattern
nearly always misses that count, but the uncompressed grammar reads as many varints as the
compressed one, so the target is resolved first (versions.py).
"""
from __future__ import annotations

from .errors import JadartError

from dataclasses import dataclass

from . import cids as C
from .stream import ReadStream

# alloc-read pattern codes
FIXED = "fixed"              # U count
VARIABLE = "variable"        # U count; per-obj U length
INSTANCE = "instance"        # U count; I32 next_field_offset; I32 instance_size
STRING = "string"            # U count; per-obj U (length<<1 | is_two_byte); +CSL
CODE = "code"                # U count; count x I32; U deferred; deferred x I32
MINT = "mint"                # U count; count x I64
CLASS = "class"              # predefined_count U; predefined x ReadCid(I32); new_count U
                             # (one count from 3.13: epoch.class_alloc_predefined)
RODATA = "rodata"            # U count; per-obj U delta (<< kObjectAlignmentLog2); +CSL.
                             # Uncompressed-pointer targets only; the objects live in the
                             # RO data image and their ReadFill is EMPTY.

# Clusters whose ReadAlloc appends a canonical-set layout suffix when the cluster is
# canonical and in the root unit (app_snapshot.cc BuildCanonicalSetFromLayout).
_CSL_NAMES = ("TypeArgumentsCid", "TypeCid", "FunctionTypeCid", "RecordTypeCid",
              "TypeParameterCid", "StringCid")


# Per-class alloc pattern for the ReadCluster switch, keyed by cid enum name. `_Routing`
# adds the String, Code, Mint and Class patterns, and `_pattern_for` sends RO data
# clusters elsewhere on uncompressed targets before it asks. Names that never appear as
# concrete serialized objects are absent, and an unknown one raises. The clusters in
# `_CSL_NAMES` carry a canonical-set tail on top.
#
# The sets give the 3.12.2 patterns. Two clusters differ in 3.13: Class alloc reads
# predefined_count + predefined x ReadCid(int32) + new_count here and one count there, and
# Closure alloc is fixed here and carries a per-object length there. Both are switches on
# the Epoch (class_alloc_predefined, closure_sized).
_FIXED_NAMES = frozenset({
    "PatchClassCid", "TypeParametersCid", "FunctionCid", "ClosureDataCid",
    "FfiTrampolineDataCid", "FieldCid", "ScriptCid", "LibraryCid", "NamespaceCid",
    "DoubleCid", "GrowableObjectArrayCid", "ConstMapCid", "ConstSetCid",
    "UnlinkedCallCid", "ICDataCid", "MegamorphicCacheCid", "SubtypeTestCacheCid",
    "LoadingUnitCid", "ApiErrorCid", "LanguageErrorCid", "UnhandledExceptionCid",
    "UnwindErrorCid", "LibraryPrefixCid", "StackTraceCid", "RegExpCid",
    # TypeRef was its own class until 3.1. Later cid tables have no such name.
    "TypeRefCid",
    "WeakPropertyCid", "SingleTargetCacheCid", "MonomorphicSmiableCallCid",
    "SentinelCid", "Float32x4Cid", "Int32x4Cid", "Float64x2Cid",
    "WeakSerializationReferenceCid", "MirrorReferenceCid", "WeakReferenceCid",
    "FinalizerCid", "NativeFinalizerCid", "FinalizerEntryCid", "SuspendStateCid",
    "ReceivePortCid", "SendPortCid", "CapabilityCid", "TransferableTypedDataCid",
    "UserTagCid", "PointerCid", "DynamicLibraryCid",
    "ClosureCid",   # FIXED through 3.12; VARIABLE where epoch.closure_sized (3.13)
    "TypeCid", "FunctionTypeCid", "RecordTypeCid", "TypeParameterCid",  # + CSL tail
})
_VARIABLE_NAMES = frozenset({
    "TypeArgumentsCid",   # + CSL tail
    "ObjectPoolCid", "PcDescriptorsCid", "CodeSourceMapCid", "CompressedStackMapsCid",
    "LocalVarDescriptorsCid", "ExceptionHandlersCid", "ContextCid", "ContextScopeCid",
    "RecordCid", "ArrayCid", "ImmutableArrayCid", "WeakArrayCid",
})
# The sets above name classes, and class names are stable across releases. The cid behind
# a name is not: Bytecode was added at cid 19 in 3.6, shifting the whole tail, and
# UnlinkedCall / MonomorphicSmiableCall / CallSiteData were reordered in 3.9. So the cid
# -> pattern map is built per epoch.
_ROUTING_CACHE: dict = {}


class _Routing:
    """Cid-keyed dispatch derived from one epoch's cid numbering."""

    __slots__ = ("switch", "ffi_instance", "rodata_always", "rodata_root_only",
                 "instance_cid", "closure_cid", "names", "csl_cids")

    def __init__(self, table):
        self.names = table.names
        switch = {}
        for cid, name in table.names.items():
            if name in _FIXED_NAMES:
                switch[cid] = FIXED
            elif name in _VARIABLE_NAMES:
                switch[cid] = VARIABLE
        for nm, pattern in (("StringCid", STRING), ("CodeCid", CODE),
                            ("MintCid", MINT), ("ClassCid", CLASS)):
            switch[table.cid(nm)] = pattern
        self.switch = switch
        # FFI native-type cids have no cluster of their own and fall through to the
        # generic InstanceDeserializationCluster (app_snapshot.cc:9617-9621). The "Ffi"
        # prefix alone is not enough: FfiTrampolineData is an ordinary VM object with its
        # own FIXED cluster, and reading it as an instance takes two extra varints and
        # desyncs the rest of the pass. So a cid is an FFI instance only if no other
        # pattern has claimed it.
        self.ffi_instance = frozenset(c for c, n in table.names.items()
                                      if n.startswith("Ffi") and c not in switch)
        # Cids ReadCluster sends to RODataDeserializationCluster on uncompressed-pointer
        # targets (app_snapshot.cc:9391-9408); the string cids only in the root unit.
        self.rodata_always = frozenset(table.cid(n) for n in (
            "PcDescriptorsCid", "CodeSourceMapCid", "CompressedStackMapsCid"))
        self.rodata_root_only = frozenset(table.cid(n) for n in (
            "StringCid", "OneByteStringCid", "TwoByteStringCid"))
        self.instance_cid = table.cid("InstanceCid")
        self.closure_cid = table.cid("ClosureCid")
        # 2.18 has no RecordType, the one of these a release lacks.
        self.csl_cids = frozenset(table.cid(n) for n in _CSL_NAMES
                                  if n != "RecordTypeCid" or table.get(n) >= 0)


def routing(epoch) -> _Routing:
    """Cached per-epoch routing. Keyed on the table, since epochs share tables."""
    table = epoch.cid_table
    # The entry holds the table, and the lookup checks it. With the id() alone, a table
    # built at runtime and then freed could have its address reused, and the lookup would
    # return another epoch's grammar.
    hit = _ROUTING_CACHE.get(id(table))
    if hit is not None and hit[0] is table:
        return hit[1]
    r = _Routing(table)
    _ROUTING_CACHE[id(table)] = (table, r)
    return r


@dataclass
class Cluster:
    index: int
    cid: int
    canonical: bool
    immutable: bool
    pattern: str
    count: int
    start_ref: int      # first ref id assigned by this cluster (1-based)
    stop_ref: int       # one past the last
    alloc_start: int    # byte offset of this cluster's alloc data (after tag)
    alloc_end: int      # byte offset just past this cluster's alloc reads
    lengths: list | None = None   # per-object lengths for VARIABLE/STRING (for fill)
    next_field_offset: int = 0    # INSTANCE clusters: next_field_offset_in_words (for FillInstance)
    instance_size: int = 0        # INSTANCE clusters: instance_size_in_words
    main_count: int = 0           # CODE: non-deferred count; CLASS: predefined count (for fill)
    # Kept for the acceptance gates (verify.py): the alloc pass reads both anyway, and the
    # snapshot encodes them again elsewhere.
    predefined_cids: list | None = None   # CLASS: the alloc-pass cid list (vs the fill pass)
    rodata_offsets: list | None = None    # RODATA: per-object offsets into the RO data image
    csl: tuple | None = None              # canonical-set layout: (table_length, first, gaps)
    mint_values: list | None = None       # MINT: the int64 each Smi/Mint in this cluster holds
    # Resolved with the epoch's own numbering when the cluster is made. The fill pass
    # picks its grammar by this name, so a cid resolved under the wrong epoch would pick
    # the wrong field layout.
    name: str = ""


class AllocError(JadartError):
    """Alloc-pass desync, with the partial cluster list when there is one: the counts
    read just before the desync show where the grammar is wrong."""

    def __init__(self, message, clusters=None):
        super().__init__(message)
        self.clusters = clusters or []


def _pattern_for(cid: int, epoch, arch=None, is_root_unit: bool = True) -> str:
    # The dispatch order mirrors Deserializer::ReadCluster (app:9371-9628). The user-class
    # boundary and the typed-data range come from the epoch, since they shift across Dart
    # versions.

    # On uncompressed targets, RO data has to be checked before the typed-data and switch
    # cases, the order ReadCluster uses. Otherwise the STRING/VARIABLE patterns claim
    # these cids and read a grammar that is not there.
    r = routing(epoch)
    if arch is not None and arch.rodata_clusters:
        if cid in r.rodata_always or (is_root_unit and cid in r.rodata_root_only):
            return RODATA

    boundary = epoch.num_predefined_cids or epoch.cid_table.num_predefined
    if cid >= boundary or cid == r.instance_cid:
        return INSTANCE
    # Typed data is checked before the FFI and switch cases, as ReadCluster does, and by
    # the epoch's numeric range. A check by name would misroute it: the main-derived FFI
    # names put FfiStruct at a typed-data cid.
    tdk = epoch.typed_data_kind(cid)
    if tdk == "view_or_external":
        return FIXED
    if tdk == "internal":
        return VARIABLE
    if cid in r.ffi_instance:
        return INSTANCE
    p = r.switch.get(cid)
    if cid == r.closure_cid and epoch.closure_sized:
        # ClosureDeserializationCluster::ReadAlloc at 3.13.0: a count, then a length
        # per object. The length sizes the closure's data slots, so the fill reads it
        # again; no canonical-set tail, which only the six _CSL_NAMES clusters have.
        return VARIABLE
    if p is None:
        raise AllocError(
            f"no alloc pattern for cid {cid} ({r.names.get(cid, '?')}) under epoch "
            f"{epoch.name}. Refusing to guess (would desync the stream). Extend the "
            "switch from the grammar spec.")
    return p


def walk_alloc(st: ReadStream, num_base_objects: int, num_objects: int,
               num_clusters: int, *, epoch, is_root_unit: bool = True,
               arch=None, vm: bool = False) -> list[Cluster]:
    """Consume the whole alloc pass and return the clusters in order. `st` must be at the
    first cluster tag, right after the 5 header varints. `epoch` is the resolved
    versions.Epoch. Raises AllocError on an unknown cid, on a header that counts more
    objects than there are bytes left, and on a desync (assigned refs != num_objects).

    `vm` reads the vm snapshot, which is a root unit with one difference: its String
    cluster is canonical and carries no canonical-set layout. The deserializer builds
    that cluster with `!is_non_root_unit_ && isolate_group() !=
    Dart::vm_isolate_group()` (app_snapshot.cc:9375 at 3.12.2; the same line in every
    release from 2.19.6 to 3.12.2), because the vm isolate's symbol table is written as
    an object of its own and handed over as a root. A String cluster in the RO data
    image keeps its layout in the vm snapshot too (RODataSerializationCluster,
    `is_canonical && IsStringClassId(cid)`), and is read as any root unit's."""
    if epoch is None:
        raise AllocError("epoch is required")
    tag_decode = epoch.tag.decode
    # Before 3.4 the tag is a uint64 (cid<<1|canonical); from 3.4 it is the uint32 object
    # header word.
    read_tag = st.read_uint64_tag if epoch.tag.wide else st.read_uint32_tag
    r = routing(epoch)
    _names = r.names

    # The object count is a varint the file chooses, so it is held to the bytes left
    # before any loop runs. Nearly every object reads a length, a ref or a byte, so a
    # short stream ends its loop. An instance with no field reads nothing in either pass
    # (_fill_instance reads per field), and a crafted count of those would loop without
    # end (#451). Real snapshots hold well under one object per byte left here.
    own, left = num_objects - num_base_objects, len(st.data) - st.pos
    if own > left:
        raise AllocError(
            f"the header counts {own} objects, and {left} bytes are left to describe "
            f"them. An object that takes no byte is an instance with no field, and a "
            f"snapshot that counts more of those than it has bytes is not walked.")

    next_ref = num_base_objects + 1     # kFirstReference=1; base objs fill [1..num_base]
    clusters: list[Cluster] = []

    apart = getattr(epoch, "canonical_clusters_first", False)
    for i in range(num_clusters):
        if apart:
            # ReadCid, and canonical by its place in the list.
            cid, canon, imm = st.read_int(), i < st.canonical_clusters, False
        else:
            cid, canon, imm = tag_decode(read_tag())
        pattern = _pattern_for(cid, epoch, arch, is_root_unit)
        alloc_start = st.pos
        lengths = None

        if pattern == CLASS and not epoch.class_alloc_predefined:
            # 3.13: ReadAllocFixedSize. The predefined classes are objects of this
            # cluster like any other, so there is no cid list here and the fill reads
            # every class the one way (main_count 0 selects that in _fill_class).
            count = st.read_unsigned()
            start_ref = next_ref
            next_ref += count
            clusters.append(Cluster(
                index=i, cid=cid, canonical=canon, immutable=imm, pattern=pattern,
                name=_names.get(cid, f"cid{cid}"),
                count=count, start_ref=start_ref, stop_ref=next_ref,
                alloc_start=alloc_start, alloc_end=st.pos, lengths=None))
            continue

        if pattern == CLASS:
            # predefined_count; (v2.10 heuristic: if > NUM_PREDEFINED_CIDS it was a total
            # prefix, re-read); predefined x ReadCid(=Read<int32>, signed marker); new_count.
            predefined = st.read_unsigned()
            # The boundary is this epoch's: cids.py is generated from one SDK and the
            # count changes between releases.
            if predefined > (epoch.num_predefined_cids or C.NUM_PREDEFINED_CIDS):
                predefined = st.read_unsigned()
            predefined_cids = [st.read_int() for _ in range(predefined)]   # ReadCid
            new_count = st.read_unsigned()
            count = predefined + new_count
            start_ref = next_ref
            next_ref += count
            clusters.append(Cluster(
                index=i, cid=cid, canonical=canon, immutable=imm, pattern=pattern,
                name=_names.get(cid, f"cid{cid}"),
                count=count, start_ref=start_ref, stop_ref=next_ref,
                alloc_start=alloc_start, alloc_end=st.pos, lengths=None,
                main_count=predefined, predefined_cids=predefined_cids))
            continue

        if pattern == RODATA:
            # RODataDeserializationCluster::ReadAlloc (app_snapshot.cc:3750-3763): a
            # count, then one delta per object, which accumulates into an offset into the
            # RO data image, pre-divided by the object alignment. ReadFill is empty,
            # because the payload is in the image.
            count = st.read_unsigned()
            shift = arch.object_alignment_log2 if arch else 4
            run, offsets = 0, []
            for _ in range(count):
                run += st.read_unsigned() << shift
                offsets.append(run)
            csl = None
            # Through 2.13 the String cluster of a root unit has the layout wherever it
            # stands, and only Type's layout counts the objects left out of the set
            # (RODataDeserializationCluster::ReadAlloc and WriteCanonicalSetLayout,
            # clustered_snapshot.cc:2756 and :565-579 at 2.13.4).
            if is_root_unit and (_names.get(cid) == "StringCid" if apart else canon):
                table_length = st.read_unsigned()
                first_element = 0 if apart else st.read_unsigned()
                gaps = [st.read_unsigned() for _ in range(count - first_element)]
                csl = (table_length, first_element, gaps)
            start_ref = next_ref
            next_ref += count
            clusters.append(Cluster(
                index=i, cid=cid, canonical=canon, immutable=imm, pattern=pattern,
                name=_names.get(cid, f"cid{cid}"),
                count=count, start_ref=start_ref, stop_ref=next_ref,
                alloc_start=alloc_start, alloc_end=st.pos, lengths=None,
                rodata_offsets=offsets, csl=csl))
            continue

        if (getattr(epoch, "wsr_cluster_bare", False)
                and _names.get(cid) == "WeakSerializationReferenceCid"):
            clusters.append(Cluster(
                index=i, cid=cid, canonical=canon, immutable=imm, pattern=pattern,
                name=_names[cid], count=0, start_ref=next_ref, stop_ref=next_ref,
                alloc_start=alloc_start, alloc_end=st.pos, lengths=None))
            continue

        count = st.read_unsigned()
        nfo = iss = code_main_count = 0
        mint_values = None

        if pattern == INSTANCE:
            nfo = st.read_int()   # next_field_offset_in_words (I32 signed varint)
            iss = st.read_int()   # instance_size_in_words
            advance = count
        elif pattern == FIXED:
            advance = count
        elif pattern == VARIABLE:
            lengths = [st.read_unsigned() for _ in range(count)]
            advance = count
        elif pattern == STRING:
            lengths = []
            for _ in range(count):
                enc = st.read_unsigned()
                lengths.append((enc >> 1, bool(enc & 1)))  # (length, is_two_byte)
            advance = count
        elif pattern == CODE:
            # Per code a state_bits int32, and nothing in it changes what the fill reads.
            # The serializer allocates no discarded Code
            # (CodeSerializationCluster::WriteAlloc skips them, from 2.19 on), so every
            # Code here has the full fill. DiscardedBit must not be read out of these
            # words: it is never set, and 3.14 put CanBeDeoptimizedBit ahead of it, so bit
            # 3 became AliveBit (#449).
            state_later = getattr(epoch, "code_state_in_fill", False)
            bits = [] if state_later else [st.read_int() for _ in range(count)]
            if epoch.code_text_inline and not state_later:
                # Through 2.15 a discarded Code is here, and its fill is shorter.
                lengths = [bool(b >> 3 & 1) for b in bits]
            deferred = st.read_unsigned()
            for _ in range(0 if state_later else deferred):
                st.read_int()
            advance = count + deferred
            code_main_count = count      # non-deferred codes
        elif pattern == MINT:
            # The Smi/Mint cluster writes its values here, in the alloc pass
            # (MintSerializationCluster::WriteAlloc, app_snapshot.cc:5365,
            # `s->Write<int64_t>(value)`), and nowhere else in the stream. A Field's byte
            # offset or static-field id is a Smi reached by ref (:2236-2238), so these
            # numbers are what turns `field_0x8` into a name.
            mint_values = [st.read_int() for _ in range(count)]
            advance = count
        else:
            raise AllocError(f"unhandled pattern {pattern}")

        # canonical-set layout suffix (root unit + canonical only)
        csl = None
        if (cid in r.csl_cids and is_root_unit and canon
                and not (vm and pattern == STRING)):
            table_length = st.read_unsigned()
            first_element = (0 if apart and _names.get(cid) != "TypeCid"
                             else st.read_unsigned())
            num_gap = count - first_element
            gaps = [st.read_unsigned() for _ in range(num_gap)]     # FillGap
            csl = (table_length, first_element, gaps)

        start_ref = next_ref
        next_ref += advance
        clusters.append(Cluster(
            index=i, cid=cid, canonical=canon, immutable=imm, pattern=pattern,
                name=_names.get(cid, f"cid{cid}"),
            count=count, start_ref=start_ref, stop_ref=next_ref,
            alloc_start=alloc_start, alloc_end=st.pos, lengths=lengths,
            next_field_offset=nfo, instance_size=iss,
            main_count=code_main_count, csl=csl,
            mint_values=mint_values))

    assigned = next_ref - 1
    if assigned != num_objects:
        raise AllocError(
            f"alloc desync: assigned {assigned} refs but header says "
            f"num_objects={num_objects} (delta {assigned - num_objects}). "
            f"walked {len(clusters)}/{num_clusters} clusters.", clusters)
    return clusters
