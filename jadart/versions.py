"""Resolve a snapshot's version hash and features to a parse profile.

A snapshot's 32-char version hash (MD5 of the VM snapshot source files) identifies a
"format epoch": the cid table, tag-bit layout, and cluster grammar. The hash alone does
not select a grammar, because a build flag changes part of it. `Deserializer::ReadCluster`
gates on `#if !defined(DART_COMPRESSED_POINTERS)` (app_snapshot.cc:9391) and routes
String, PcDescriptors, CodeSourceMap and CompressedStackMaps to
RODataDeserializationCluster, whose ReadFill is empty and whose payload is in the data
image instead of the stream. The arm64, x64 and arm32 builds of one app carry the same
hash, and arm32 is `no-compressed-pointers`. So the profile key is (hash, architecture,
pointer model).

The target must be resolved before any walk. The alloc-pass self-check (`assigned ==
num_objects`) passes on an arm32 blob read with the compressed profile, because
RODataDeserializationCluster::ReadAlloc also reads one varint per object, and the error
would only show in the fill pass.

Never parse with a guessed profile. An unknown hash returns None and the caller raises
UnknownEpoch. A known hash on a target with no grammar raises UnsupportedTarget naming the
target.
"""
from __future__ import annotations

from .errors import JadartError

from dataclasses import dataclass, field

from .cidtables import (ERA_2_13, ERA_2_14, ERA_2_15, ERA_2_16, ERA_2_17, ERA_2_18,
                        ERA_2_19, ERA_3_0, ERA_3_1, ERA_3_4, ERA_3_6, ERA_3_9, ERA_3_13,
                        ERA_3_14, CidTable)
from .objstore import LAYOUTS, RootLayout


@dataclass
class TagLayout:
    """How a cluster tag encodes its cid, and how wide the read is.

    Before Dart 3.4, ReadCluster read a uint64 holding `cid << 1 | is_canonical`, with
    no immutable flag. From 3.4 the cluster tag is an object header word: the cid is in
    ClassIdTag's field, and canonical and immutable have their own bits. The epoch
    names refer to that boundary."""

    # bit positions in the 32-bit object/cluster tag word (raw_object.h)
    cid_shift: int = 12
    cid_bits: int = 20
    canonical_bit: int = 1
    immutable_bit: int = 7
    # "objectheader" (3.4+) or "cid_and_canonical" (3.3 and earlier)
    packing: str = "objectheader"

    @property
    def wide(self) -> bool:
        """True when the tag is read as a uint64 rather than a uint32."""
        return self.packing == "cid_and_canonical"

    def decode(self, tag: int):
        if self.packing == "cid_and_canonical":
            # app_snapshot.cc @3.3: cid = (v >> 1) & kMaxUint32, canonical = v & 1.
            return (tag >> 1) & 0xFFFFFFFF, bool(tag & 1), False
        cid = (tag >> self.cid_shift) & ((1 << self.cid_bits) - 1)
        canonical = bool((tag >> self.canonical_bit) & 1)
        immutable = bool((tag >> self.immutable_bit) & 1)
        return cid, canonical, immutable


class UnsupportedTarget(JadartError):
    """The release is known and jadart has no checked grammar to read this target with.

    UnknownEpoch is for a version hash that is not registered. This one is raised by
    `resolve` when the features string names no architecture or pointer model, when the
    release has no validated cluster grammar, or when this architecture and pointer
    model is not among the targets validated for it. Only the header has been read by
    then, so no cluster is walked with the wrong grammar."""


# Architectures the features string can name (dart.cc emits "<arch> <os> <pointer model>").
# word_size is the target word in bytes. `compressed` comes from the features string, not
# from the arch: android arm64/x64 are compressed, iOS arm64 and android arm32 are not.
_ARCH_WORDS = {"arm64": 8, "x64": 8, "arm": 4, "riscv32": 4, "riscv64": 8, "ia32": 4}


@dataclass(frozen=True)
class Arch:
    """The target half of a parse profile."""
    name: str
    word_size: int
    compressed: bool
    #: Why tier 3 is not built for this target at the snapshot's release, or "" where it
    #: is (_NOT_LIFTED). It rides on the target because expr.require_liftable is asked
    #: about the target by every command whose answer the lifter gives.
    not_lifted: str = field(default="", compare=False)
    #: Epoch.cid_tag_bits of the snapshot's release, which rides here for the same
    #: reason: the lifter is handed the target, and picks its table of the machine by
    #: how the release lays an object's header out (expr.target_of).
    cid_tag_bits: int = field(default=20, compare=False)

    @property
    def compressed_word_size(self) -> int:
        """Size of an in-object pointer slot; instance field offsets are counted in these."""
        return 4 if self.compressed else self.word_size

    @property
    def object_alignment_log2(self) -> int:
        """kObjectAlignmentLog2: objects align to 2 words. RODataDeserializationCluster
        stores its running offset pre-shifted by this (app_snapshot.cc:3755)."""
        return (2 * self.word_size).bit_length() - 1

    @property
    def read32_per_word(self) -> int:
        """How many 32-bit reads make one word in the stream.

        An unboxed instance field is written with ReadWordWith32BitReads, whose loop
        count is kBitsPerWord / kBitsPerInt32 (datastream.h): two on a 64-bit target,
        one on a 32-bit one. A wrong count desyncs the fill from the first object that
        has such a field."""
        return self.word_size // 4

    @property
    def instance_header_words(self) -> int:
        """Header slots to skip before an instance's first field.

        The header is UntaggedObject's `uword tags_`, one target word: eight bytes on a
        64-bit target and four on a 32-bit one. Field offsets are counted in pointer
        slots, so the header is two slots with 64-bit compressed pointers and one slot
        with uncompressed ones."""
        return self.word_size // self.compressed_word_size

    @property
    def rodata_clusters(self) -> bool:
        """True when String/PcDescriptors/CodeSourceMap/CompressedStackMaps deserialize as
        RODataDeserializationCluster: payload in the data image, empty ReadFill
        (app_snapshot.cc:9391). The pointer model selects this, not the architecture."""
        return not self.compressed

    @property
    def grammar_key(self) -> tuple:
        """What the cluster grammar depends on. arm64 and x64 android share one key."""
        return (self.word_size, self.compressed)

    def __str__(self) -> str:
        return f"{self.name}/{'compressed' if self.compressed else 'uncompressed'}-pointers"


def parse_features(features: str) -> dict:
    """Decode the snapshot features string into the flags that select a parse profile.
    dart.cc appends "<arch> <os> <compressed-pointers|no-compressed-pointers>"."""
    tokens = features.split()
    arch_name = next((t for t in tokens if t in _ARCH_WORDS), None)
    if arch_name is None:
        # Older releases wrote the target as <arch>-<abi>: "arm64-sysv", "arm-eabi".
        for t in tokens:
            head = t.split("-", 1)[0]
            if head in _ARCH_WORDS:
                arch_name = head
                break
    compressed = None
    if "compressed-pointers" in tokens:
        compressed = True
    if "no-compressed-pointers" in tokens:
        compressed = False
    return {
        "arch": arch_name,
        "compressed": compressed,
        "os": next((t for t in tokens
                    if t in ("android", "ios", "macos", "linux", "windows", "fuchsia")), None),
        "product": "product" in tokens,
        "dwarf_stack_traces": "dwarf_stack_traces_mode" in tokens,
        "tokens": tokens,
    }


@dataclass(frozen=True)
class Profile:
    """A fully-resolved parse profile: the format epoch plus the target it was built for."""
    epoch: "Epoch"
    arch: Arch


#: FOR_EACH_RAW_FUNCTION_KIND, raw_object.h, in declaration order, as every release from
#: 2.19.0 to 3.14.5 declares it. Function.kind_tag carries the index in its low five
#: bits, and this is the numbering the rest of jadart reads (program.py). A release that
#: declares another list states it on its Epoch, and the fill pass maps each index to
#: this one by name.
FUNCTION_KINDS = (
    "RegularFunction", "ClosureFunction", "ImplicitClosureFunction", "GetterFunction",
    "SetterFunction", "Constructor", "ImplicitGetter", "ImplicitSetter",
    "ImplicitStaticGetter", "FieldInitializer", "MethodExtractor",
    "NoSuchMethodDispatcher", "InvokeFieldDispatcher", "IrregexpFunction",
    "DynamicInvocationForwarder", "FfiTrampoline", "RecordFieldGetter",
)
#: The list from 3.15.0-118.1.beta on: IrregexpFunction is gone (raw_object.h:1408-1440
#: at that tag against :1392-1426 at 3.14.4), so the three kinds behind it are each one
#: lower. Sixteen kinds also fit in four bits where seventeen took five (kKindBitSize
#: is the bit length of the last kind), so the recognizer, the modifier and every flag
#: of kind_tag sit one bit lower too. Nothing in the stream gets longer or shorter, and
#: every gate passes on a 3.15 build read the old way: fifty functions of a small
#: program are then taken for record field getters and no static bit is found.
_FUNCTION_KINDS_3_15 = tuple(k for k in FUNCTION_KINDS if k != "IrregexpFunction")


@dataclass
class Epoch:
    name: str            # human label
    dart: str            # Dart SDK version(s), best-effort
    tag: TagLayout = field(default_factory=TagLayout)
    # cid -> class-name numbering. Cluster routing is written against class names, which
    # are stable. The numbers behind them are not, so the table comes from the epoch.
    cid_table: CidTable = ERA_3_9
    num_predefined_cids: int = 0   # 0 = unknown; boundary for user classes
    # typed-data cid family layout (varies per epoch; class additions shift it).
    # internal typed-data cids are [td_int8..td_byte_data_view) with stride td_stride,
    # remainder 0 = internal (variable-size), other remainders = view/external.
    td_int8_cid: int = 0
    td_byte_data_view_cid: int = 0
    td_stride: int = 4
    # Through 2.18 a Type writes its class id as a scalar of its own and then one byte
    # of state and nullability (app_snapshot.cc:4178-4183 at 2.18.6). 2.19 packed both
    # into one flags word.
    type_class_id_own: bool = False
    # Whether a Type's `arguments` is the flattened vector of its class, the
    # superclasses' arguments first. dart-lang/sdk 7247a1b3b7 ("Avoid
    # expanding/flattening type arguments vectors in Type objects") made it the class's
    # own type parameters: object.cc has Type::GetInstanceTypeArguments from
    # 3.1.0-63.1.beta, the first tag with the change, and not at 3.0.7, where
    # Type::PrintName still cuts the own ones out of the vector (object.cc:22187-22225
    # at 3.0.0).
    type_args_flat: bool = False
    #: The refs of `true` and `false` among the objects every snapshot starts from, or
    #: None where this release's list was not read (_BOOL_REFS).
    bool_refs: tuple | None = None
    # Through 2.14 a Type's class id is a Smi it points at, the second of four
    # pointers, and the byte of state follows them (UntaggedType, raw_object.h:2519-2530
    # at 2.14.4; TypeDeserializationCluster::ReadFill, clustered_snapshot.cc:3868-3877).
    type_class_id_ref: bool = False
    # Through 2.14 the features say `compressed` where pointers are compressed and
    # nothing where they are not (dart.cc:1025 at 2.14.4). 2.15 states both.
    pointer_model_stated: bool = True
    # Through 2.14 ObjectPool::EntryType has kNativeFunctionWrapper as its fourth
    # member, which writes nothing (object_pool_builder.h:28-33,
    # clustered_snapshot.cc ObjectPoolSerializationCluster::WriteFill at 2.14.4).
    # 2.15 put the two call entry points there.
    objpool_native_wrapper: bool = False
    # Through 2.13 the header counts the canonical clusters apart from the others, they
    # come first in both passes, and a cluster opens with its class id alone
    # (Deserializer::Deserialize and ReadCluster, clustered_snapshot.cc:7532-7591 and
    # :7093-7094 at 2.13.4). 2.14 writes one list and a canonical bit beside each id.
    canonical_clusters_first: bool = False
    # Through 2.13 a Code's state bits are in its fill, after its stack maps, and the
    # alloc pass has nothing per Code (clustered_snapshot.cc:2073-2134 at 2.13.4).
    code_state_in_fill: bool = False
    # Through 2.13 a Class has user_name after its name and allocation_stub at the end
    # of what an AOT snapshot holds (raw_object.h UntaggedClass at 2.13.4), and writes
    # its two token positions there too. A Function has parameter_names ahead of its
    # signature (UntaggedFunction).
    class_user_name: bool = False
    # Through 2.13 the WeakSerializationReference cluster is its class id and no more:
    # no count, no object and no fill (clustered_snapshot.cc:2394-2396, :2428-2429 at
    # 2.13.4). 2.14 writes no such cluster.
    wsr_cluster_bare: bool = False
    # Where the class id sits in the 32 low bits of an object header, and the first id
    # of a top-level class. Through 2.18 the id is 16 bits from bit 16 under an 8 bit
    # size tag (raw_object.h:159-175 at 2.18.6) and top-level classes start at 1 << 16
    # (class_table.h:444). 2.19 widened the id to 20 bits from bit 12
    # (raw_object.h:159-175 at 2.19.6) and moved the others up with it.
    cid_tag_shift: int = 12
    cid_tag_bits: int = 20
    # A 32-bit String keeps its hash in a field, and 2.19 moved that field ahead of
    # the length (raw_object.h:2838-2848 at 2.18.6, :2856-2866 at 2.19.6).
    string_hash_first: bool = True
    # What Snapshot::DataImage rounds the snapshot's length up to: kMaxObjectAlignment
    # through 2.18 (snapshot.h:86, pointer_tagging.h:75 at 2.18.6), and
    # kObjectStartAlignment since (snapshot.h:86, pointer_tagging.h:74 at 2.19.6).
    data_image_align: int = 64
    # The counts a snapshot states after its features. 2.17 has a sixth, the length of
    # the static field table, between the cluster count and the instructions table's
    # (Deserializer::Deserialize, app_snapshot.cc:8135-8140 at 2.17.7).
    header_counts: int = 5
    # Through 2.15 the snapshot has no instructions table. Each Code of the root unit
    # writes how far its instructions start after the last one's, and its
    # payload_info (Serializer::WriteInstructions, app_snapshot.cc:6686-6705 at
    # 2.15.1), so the header states the table's length and no offset
    # (Deserializer::Deserialize, :7839-7843). A discarded Code is in the cluster, with
    # DiscardedBit, bit 3, set in the state bits its alloc writes (object.h:6683), and
    # fills in only its stack maps. A Function names its Code by ref
    # (FunctionSerializationCluster::WriteFill, :1109). 2.16 made the table an object
    # of the data image, left discarded Code out of the cluster and gave each Code an
    # index.
    code_text_inline: bool = False
    # And 2.18 moved the static fields' initial values from the Field cluster to the
    # end of the roots (ProgramSerializationRoots::WriteRoots, app_snapshot.cc at
    # 2.18.6, against FieldSerializationCluster::WriteFill at 2.17.7).
    statics_in_roots: bool = True
    # 2.18 gave a ref its own encoding (ReadRefId, datastream.h:101-123 at 2.18.6).
    # Before it a ref is an unsigned like any other (ReadRef, app_snapshot.h:676 at
    # 2.17.7).
    ref_ids: bool = True
    # 2.18 packed a flag under the entry count of an ExceptionHandlers
    # (raw_object.h:2263-2270 at 2.18.6). 2.17 writes the count alone
    # (app_snapshot.cc:3083 at 2.17.7).
    handlers_packed: bool = True
    # ObjectPool entry bits. From 3.3 the byte packs TypeBits(0..3), PatchableBit(4) and
    # SnapshotBehaviorBits(5..7). Before that TypeBits is 7 bits wide with PatchableBit at
    # 7, and the enum still has two entry types that 3.3 dropped,
    # kSwitchableCallMissEntryPoint and kMegamorphicCallEntryPoint. The cluster tag
    # changed one release later, at 3.3/3.4, so each has its own switch.
    objpool_has_behavior: bool = True
    # ObjectPool::EntryType numbering. 3.1 orders it kTaggedObject=0, kImmediate=1; 3.2
    # swapped the two. A tagged entry is then spelled 0x80 instead of 0x81. Read the wrong
    # way round, a ref id is taken for a signed immediate, and every byte-count check
    # still agrees.
    objpool_tagged_first: bool = False
    # Record layout. From 3.0 the cluster reads a packed RecordShape whose low 16 bits are
    # the field count. 2.19 reads a plain field count and then a field_names array ref,
    # one more ref per record.
    record_has_field_names: bool = False
    # Where TypeClassIdBits starts in UntaggedAbstractType.flags_. The field sits above
    # NullabilityBits and TypeStateBits. Nullability is `BitField<uint32_t, uint8_t, 0,
    # 2>` through 3.4.4 and `BitField<..., 0, 1>` from 3.5.4 (raw_object.h,
    # UntaggedAbstractType). TypeStateBits is 2 wide in both and `kTypeClassIdShift =
    # TypeStateBits::kNextBit`, so the shift is 4 through 3.4 and 3 from 3.5. A wrong
    # shift raises no error; it resolves fewer superclasses.
    type_class_id_shift: int = 3
    # Which of a FunctionType's six serialized refs is `parameter_types`. The range is
    # `VISIT_FROM(type_test_stub) .. VISIT_TO`, and `hash` moved at 3.1. Through 3.0.6 it
    # is the last field of UntaggedFunctionType (type_test_stub, type_parameters,
    # result_type, parameter_types, named_parameter_names, hash). From 3.1.5 it is the
    # second field of UntaggedAbstractType, which pushes the four that follow it down by
    # one (raw_object.h at 3.13.0: type_test_stub and hash at :2984-2985, parameter_types
    # at :3051). The count stays six, so the byte-count checks agree either way.
    ftype_params_index: int = 4
    # This release's FOR_EACH_RAW_FUNCTION_KIND where it is not FUNCTION_KINDS. Empty
    # means it is. A gate cannot tell the two apart, so it is read from raw_object.h for
    # every release (tools/gen_epoch.py prints it).
    function_kinds: tuple = ()
    # Per-cluster fill-spec overrides, same shape as fillwalk._REFS. The base table holds
    # the 3.2+ shape and an older epoch states its differences here. How many refs a class
    # serializes is set by `VISIT_FROM .. to_snapshot(kFullAOT)` in raw_object.h, so it
    # can change with no change in app_snapshot.cc. Library declares fifteen pointers and
    # serializes ten.
    fill_overrides: dict = field(default_factory=dict)
    # Clusters whose objects carry a length and a run of refs that length sizes, as
    # fillwalk._fill_sized reads them. Empty before 3.13, the first release whose AOT
    # snapshots hold a sized Closure, a ContextScope or a LocalVarDescriptors (see
    # _FILL_SIZED below).
    fill_sized: dict = field(default_factory=dict)
    # Four switches for what Dart 3.13 changed when it folded the vm snapshot into
    # the program's (DESIGN 3), separate because each is a separate read:
    #
    # merged          one snapshot per library and no vm one. The header's
    #                 Snapshot::Kind is numbered without kFullCore (snapshot.h), the
    #                 base objects are `base_objects` fixed roots rather than the vm
    #                 snapshot's object table, and the roots open with the Roots struct
    #                 and the class table before the ObjectStore.
    # class_alloc_predefined
    #                 ClassDeserializationCluster::ReadAlloc reads a predefined count,
    #                 that many cids and then the new-class count. From 3.13 the
    #                 predefined classes are written like any other and it is
    #                 ReadAllocFixedSize, one count.
    # closure_sized   a Closure is variable length: ReadAlloc reads a length per
    #                 object and ReadFill reads it again before the refs it sizes.
    # code_stub_refs  CodeDeserializationCluster::ReadFill opens with two ref ids,
    #                 the LazyCompile and UnknownDartCode stubs, which used to come
    #                 from the vm isolate.
    merged: bool = False
    base_objects: int | None = None
    class_alloc_predefined: bool = True
    closure_sized: bool = False
    # simd128_cluster a Float32x4, Int32x4 or Float64x2 constant has a cluster. 3.3.4
    #                 has none (no such case in Deserializer::ReadCluster) and cannot
    #                 write one. 3.4.4 has it (app_snapshot.cc:7901-7903).
    simd128_cluster: bool = True
    code_stub_refs: bool = False
    # (word_size, compressed) combinations this epoch's cluster grammar covers.
    # Declaring it lets an unsupported target be rejected instead of mis-parsed.
    grammars: frozenset = frozenset({(8, True)})
    # Where this release's AOT snapshot roots are, which is what names a runtime stub on a
    # build that carries no symbol for one (objstore.py, #234). Keyed on the release, not
    # the epoch: the root count is the ObjectStore's field count, which changes in nearly
    # every release. None means stubs stay unnamed.
    roots: RootLayout | None = None
    notes: str = ""
    # Every release known to write this hash, as `--version` prints it. Empty means `dart`
    # alone. `dart` stays the build the entry was registered from, because the stub and
    # root tables are keyed on it.
    releases: str = ""

    def function_kind_map(self):
        """None when Function.kind_tag numbers its kinds as FUNCTION_KINDS does, else
        (bits, map): the width of KindBits in this release and, for each value it can
        hold, the index of that kind in FUNCTION_KINDS.

        The width is `Utils::BitLength` of the last kind (raw_object.h, kKindBitSize),
        so a list of sixteen kinds is four bits wide where seventeen take five, and
        every field above KindBits sits one bit lower. A value this release does not
        declare maps past the end of FUNCTION_KINDS, which no reader names."""
        if not self.function_kinds or self.function_kinds == FUNCTION_KINDS:
            return None
        canon = {name: i for i, name in enumerate(FUNCTION_KINDS)}
        bits = (len(self.function_kinds) - 1).bit_length()
        mapped = [canon[name] for name in self.function_kinds]
        return bits, tuple(mapped + [31] * ((1 << bits) - len(mapped)))

    def typed_data_kind(self, cid: int) -> str | None:
        """'internal' | 'view_or_external' | None, per this epoch's typed-data range."""
        if not self.td_int8_cid or cid < self.td_int8_cid or cid >= self.td_byte_data_view_cid:
            return None
        return "internal" if (cid - self.td_int8_cid) % self.td_stride == 0 else "view_or_external"


# hash -> Epoch. The hash is a pure function of VM source bytes, so different Dart
# versions with identical snapshot files can share one. This is a map of format epochs,
# not of SDK versions.
_EPOCHS: dict[str, Epoch] = {
    # measured from a Flutter 3.44.4 / Dart 3.12.2 release build (arm64).
    "ace654289f5abc240509fc941453ebc5": Epoch(
        name="objectheader-3.12",
        dart="3.12.2",
        releases="3.12.1 to 3.12.2",
        tag=TagLayout(cid_shift=12, cid_bits=20, canonical_bit=1, immutable_bit=7),
        num_predefined_cids=175,
        td_int8_cid=112, td_byte_data_view_cid=168, td_stride=4,
        bool_refs=(10, 11),
        # All three targets. arm64/x64 android are compressed; iOS arm64 is uncompressed,
        # which routes String/PcDescriptors/CodeSourceMap/CompressedStackMaps through
        # RODataDeserializationCluster; android arm32 is uncompressed on a 32-bit word,
        # which needs that same ROData grammar plus a 32-bit container.
        grammars=frozenset({(8, True), (8, False), (4, False)}),
        roots=LAYOUTS["3.12.2"],
        notes="ObjectHeader tag era. cid numbering + Class/Closure alloc match the "
              "3.9-3.12 profile, which differs from the SDK main (3.13) checkout the base "
              "grammar was read from.",
    ),
}

# The rest of the ObjectHeader era, one entry per distinct snapshot hash. These share
# 3.12.2's cluster grammar: every ReadAlloc and ReadFill body in app_snapshot.cc was
# diffed from 3.4.0 up, with the preprocessor resolved for an AOT product build, and no
# cluster changes the bytes it reads. The class-id table in class_id.h does change, and
# tools/gen_epoch.py derives it per release.
#
# A profile claims a target only once the Tier-A gates pass on a real binary.
_IDENTIFIED = {
    # hash: (name, dart, cid table, td_int8_cid, td_byte_data_view_cid, immutable bit)
    "41be3daaabd524b8aa7423bc24584957": ("objectheader-3.12", "3.12.0", ERA_3_9, 112, 168, 7),
    "78da37fed6bf1489361a312568249f3f": ("objectheader-3.11", "3.11.5", ERA_3_9, 112, 168, 6),
    "1ce86630892e2dca9a8543fdb8ed8e22": ("objectheader-3.10", "3.10.9", ERA_3_9, 112, 168, 6),
    "97ff04a728735e6b6b098bdf983faaba": ("objectheader-3.9", "3.9.2", ERA_3_9, 112, 168, 6),
    # Flutter 3.32.0 pins Dart revision b04011c7, which is not a released tag. Reachable
    # through tools/sdk_source.dart_revision_for_flutter.
    "830f4f59e7969c70b595182826435c19": ("objectheader-3.8", "3.8.1", ERA_3_6, 112, 168, 6),
    "d91c0e6f35f0eb2e44124e8f42aa44a7": ("objectheader-3.7", "3.7.2", ERA_3_6, 112, 168, 6),
    "f956f595844a2f845a55707faaaa51e4": ("objectheader-3.6", "3.6.2", ERA_3_6, 112, 168, 6),
    # 3.5 and 3.4 predate Bytecode at cid 19, so their whole table sits one lower.
    "80a49c7111088100a233b2ae788e1f48": ("objectheader-3.5", "3.5.4", ERA_3_4, 111, 167, 6),
    "d20a1be77c3d3c41b2a5accaee1ce549": ("objectheader-3.4", "3.4.4", ERA_3_4, 111, 167, 6),
    # 3.3 back to 3.1 predate the object-header cluster tag, so they are a different naming
    # family, and they still carry ExternalOneByteString / ExternalTwoByteString at 95/96,
    # which puts the typed-data range two higher than 3.4's.
    "ee1eb666c76a5cb7746faf39d0b97547": ("cidcanonical-3.3", "3.3.4", ERA_3_1, 113, 169, 0),
    "f71c76320d35b65f1164dbaa6d95fe09": ("cidcanonical-3.2", "3.2.6", ERA_3_1, 113, 169, 0),
    "7dbbeeb8ef7b91338640dca3927636de": ("cidcanonical-3.1", "3.1.5", ERA_3_1, 113, 169, 0),
    # 3.0 still has TypeRef as its own class and predates WeakArray, so its table runs one
    # longer again and the typed-data range sits one higher than 3.1's.
    "90b56a561f70cd55e972cb49b79b3d8b": ("cidcanonical-3.0", "3.0.6", ERA_3_0, 114, 170, 0),
    # 2.19, the oldest supported. Records still store a field_names array instead of a
    # packed shape, which changes how the Record cluster is read.
    "adb4292f3ec25074ca70abcd2d5c7251": ("cidcanonical-2.19", "2.19.6", ERA_2_19, 113, 169, 0),
    # 2.13, Flutter 2.2. Against 2.14: Epoch.canonical_clusters_first,
    # code_state_in_fill and class_user_name, five fills (_FILL_OVERRIDES), and the
    # class ids.
    "e4a09dbf2bb120fe4674e0576617a0dc":
        ("cidcanonical-2.13", "2.13.4", ERA_2_13, 100, 142, 0),
    # 2.14, Flutter 2.5. Against 2.15: Epoch.type_class_id_ref, pointer_model_stated
    # and objpool_native_wrapper, and the class ids.
    "9cf77f4405212c45daf608e1cd646852":
        ("cidcanonical-2.14", "2.14.4", ERA_2_14, 104, 146, 0),
    # 2.15, Flutter 2.8. Against 2.16: Epoch.code_text_inline, and IntPtr sits earlier
    # among the FFI classes.
    "adf563436d12ba0d50ea5beb7f3be1bb":
        ("cidcanonical-2.15", "2.15.1", ERA_2_15, 106, 148, 0),
    # 2.16, Flutter 2.10. It writes what 2.17 writes: app_snapshot.cc differs in no
    # WriteAlloc and no WriteFill. No Finalizer classes and no WeakReference.
    "d56742caf7b3b3f4bd2df93a9bbb5503":
        ("cidcanonical-2.16", "2.16.2", ERA_2_16, 106, 148, 0),
    # 2.17, Flutter 3.0. Against 2.18: no SuspendState, a ref is a plain unsigned, a
    # Function writes its packed fields, a static Field its value and its id, and the
    # header counts the static fields.
    "1441d6b13b8623fa7fbf61433abebd31":
        ("cidcanonical-2.17", "2.17.6", ERA_2_17, 110, 152, 0),
    # 2.18, Flutter 3.3. No records, three typed data classes to an element type, and a
    # Type writes its class id and its state as two scalars.
    "b6d0a1f034d158b0d37b51d559379697":
        ("cidcanonical-2.18", "2.18.6", ERA_2_18, 111, 153, 0),
    "b0e899ec5a90e4661501f0b69e9dd70f":
        ("cidcanonical-2.18", "2.18.0", ERA_2_18, 111, 153, 0),
    # Second releases of eras already above, found by running tools/sdk_source.py
    # --identify over every stable tag and then every beta. Betas belong here because
    # Flutter's beta channel pins a Dart build that is a release tag of its own, and an
    # app published from it carries that build's hash.
    "aa64af18e7d086041ac127cc4bc50c5e": ("cidcanonical-3.0", "3.0.1", ERA_3_0, 114, 170, 0),
    "8b43434a6666a4f8eb2de8ecf8be4f82": ("cidcanonical-3.3", "3.3.0-174.2.beta",
                                         ERA_3_1, 113, 169, 0),
    "501ef5cbd64ca70b6b42672346af6a8a": ("cidcanonical-2.19", "2.19.0-444.2.beta",
                                         ERA_2_19, 113, 169, 0),
    # 3.13 writes one snapshot per library, with LinkedHashBase at cid 96 pushing the
    # typed-data range up by one. Its tag word is 3.12's: the header bitfields in
    # raw_object.h, CardRememberedBit through ClassIdTag, are identical at 3.12.2 and
    # 3.13.0. What it reads differently is in the Epoch switches (`merged` and the
    # three beside it) and _FILL_SIZED.
    "0451907c2eaa8467e848c0067bfe8ed4": ("objectheader-3.13", "3.13.0", ERA_3_13,
                                         113, 169, 7),
    # 3.14, from the beta Flutter 3.50.0-0.4.pre pins (#449). Against 3.13.0 the AOT
    # stream changes in one place: LocalVarDescriptor got a cid of its own at 28, so every
    # cid from 28 up is one higher and the typed-data range moves with it. The header
    # bitfields, the Snapshot::Kind numbering, the base objects and every ReadAlloc and
    # ReadFill an AOT snapshot reaches read as they did at 3.13.0. Code state_bits gained
    # CanBeDeoptimizedBit, which clusters.py does not decode (see CODE).
    # LocalVarDescriptors hold a ref to a LocalVarDescriptor per entry rather than a name,
    # but the one a product build carries is empty (_FILL_SIZED).
    "6b959e9909a17b8e29b0663a6d99e646": ("objectheader-3.14", "3.14.0-315.3.beta",
                                         ERA_3_14, 114, 170, 7),
    # 3.15, from the two betas Flutter 3.51.0-0.1.pre to 3.52.0-0.2.pre pin. Against
    # 3.14.4 no ReadAlloc or ReadFill changes and class_id.h is the same file. Three
    # things do change. The roots lose four handles (1694, objstore.ROOTS_3_15).
    # Function kinds are renumbered (_FUNCTION_KINDS_3_15). And at 235.1 the count of
    # parent type arguments moves from FunctionType's packed_type_parameter_counts to
    # Function's packed_fields (raw_object.h:1685-1700 and :3137 at that tag), two
    # words jadart reads whole and does not decode.
    "3d20a5ddcccc3190bf086bc37d678162": ("objectheader-3.15", "3.15.0-118.1.beta",
                                         ERA_3_14, 114, 170, 7),
    "413824795eb22e1d23e2f5b9bec5c0f8": ("objectheader-3.15", "3.15.0-235.1.beta",
                                         ERA_3_14, 114, 170, 7),
}

#: The stable releases that write each hash, as `--version` prints them: the first and
#: the last, where there is more than one. Each hash was computed from the tag's own
#: source (tools/sdk_source.py) and is recorded in tools/tagwatch_hashes.json, and a
#: test holds this table to that one. A hash only betas write has no row. For 3.14 the
#: SDKs themselves were read as well: gen_snapshot of stable 3.14.0 to 3.14.3 from the
#: dart-archive carries `6b959e99...` and writes it into an AOT snapshot header.
#:
#: The hash covers fifteen files (tools/make_version.py). The tables jadart keys on a
#: release come from four more, class_id.h, object_store.h, stub_code_list.h and
#: compiler/runtime_offsets_extracted.h. All four are byte for byte the same at every
#: tag of a row, checked for each tag listed in tools/tagwatch_hashes.json.
_RELEASES = {
    "e4a09dbf2bb120fe4674e0576617a0dc": "2.13.0 to 2.13.4",
    "9cf77f4405212c45daf608e1cd646852": "2.14.0 to 2.14.4",
    "adf563436d12ba0d50ea5beb7f3be1bb": "2.15.0 to 2.15.1",
    "d56742caf7b3b3f4bd2df93a9bbb5503": "2.16.0 to 2.16.2",
    "1441d6b13b8623fa7fbf61433abebd31": "2.17.0 to 2.17.7",
    "b0e899ec5a90e4661501f0b69e9dd70f": "2.18.0 to 2.18.5",
    "b6d0a1f034d158b0d37b51d559379697": "2.18.6 to 2.18.7",
    "501ef5cbd64ca70b6b42672346af6a8a": "2.19.0",
    "adb4292f3ec25074ca70abcd2d5c7251": "2.19.1 to 2.19.6",
    "aa64af18e7d086041ac127cc4bc50c5e": "3.0.0 to 3.0.2",
    "90b56a561f70cd55e972cb49b79b3d8b": "3.0.3 to 3.0.7",
    "7dbbeeb8ef7b91338640dca3927636de": "3.1.0 to 3.1.5",
    "f71c76320d35b65f1164dbaa6d95fe09": "3.2.0 to 3.2.6",
    "ee1eb666c76a5cb7746faf39d0b97547": "3.3.0 to 3.3.4",
    "d20a1be77c3d3c41b2a5accaee1ce549": "3.4.0 to 3.4.4",
    "80a49c7111088100a233b2ae788e1f48": "3.5.0 to 3.5.4",
    "f956f595844a2f845a55707faaaa51e4": "3.6.0 to 3.6.2",
    "d91c0e6f35f0eb2e44124e8f42aa44a7": "3.7.0 to 3.7.3",
    "830f4f59e7969c70b595182826435c19": "3.8.0 to 3.8.3",
    "97ff04a728735e6b6b098bdf983faaba": "3.9.0 to 3.9.4",
    "1ce86630892e2dca9a8543fdb8ed8e22": "3.10.0 to 3.10.9",
    "78da37fed6bf1489361a312568249f3f": "3.11.0 to 3.11.6",
    "41be3daaabd524b8aa7423bc24584957": "3.12.0",
    "ace654289f5abc240509fc941453ebc5": "3.12.1 to 3.12.2",
    "0451907c2eaa8467e848c0067bfe8ed4": "3.13.0 to 3.13.7",
    "6b959e9909a17b8e29b0663a6d99e646": "3.14.0 to 3.14.5",
}

#: Hashes seen in a real app and not placed. The features string of this one has
#: `no-msan`, which dart.cc gained at 3.5.0, and lacks `shared_data`, which it gained at
#: 3.9.0, so the build is somewhere in 3.5.x-3.8.x. Every stable and beta tag in that
#: window gives a different hash, which leaves the dev tags.
_UNIDENTIFIED = {
    "853774151675607809640123f1ab2cab": "Dart 3.5.x-3.8.x dev, arm64 android (com.open_usos)",
}

#: Stable Dart releases from before 2.13.0, the oldest jadart reads, by the hash they
#: write: Flutter 1.12 (Dart 2.7) to Flutter 2.0 (Dart 2.12). Apps of that age are still
#: published: 4 of 215 counted on F-Droid in December 2026 carry one of these hashes.
#: Each hash was computed from the first and the last tag named, and from every tag
#: between that exists, with tools/sdk_source.py --tag TAG --hash.
_OLDER = {
    "20e5c4f7dc44368ac5a17643b93665f6": "2.7.2",
    "be7d304ff826e2dfac63538e227c3cc5": "2.8.4",
    "04645b6182fad3d68350d84669869ce5": "2.9.3",
    "8ee4ef7a67df9845fba331734198a953": "2.10.0 to 2.10.5",
    "5b97292b25f0a715613b7a28e0734f77": "2.12.0 to 2.12.4",
}

#: Released Dart tags jadart does not read, by the hash they write: every stable and
#: beta tag from 2.13.0 on that is recorded in tools/tagwatch_hashes.json and has no
#: entry above. They are here so that a refusal can name the release. A test holds this
#: table to that file.
_NOT_READ = {
    "7a5b240780941844bae88eca5dbaa7b8":
        "2.14.0-188.1.beta 2.14.0-188.3.beta 2.14.0-188.5.beta",
    "659a72e41e3276e882709901c27de33d": "2.14.0-301.2.beta",
    "b555f636e5ed67c4cd65ec7250ff2930": "2.14.0-377.1.beta",
    "f10776149bf76be288def3c2ca73bdc1": "2.15.0-82.1.beta 2.15.0-82.2.beta",
    "24d9d411c2f90c8fbe8907f99e89d4b0": "2.15.0-178.1.beta",
    "3318fe66091c0ffbb64faec39976cb7d": "2.16.0-80.1.beta",
    "ded6ef11c73fdc638d6ff6d3ad22a67b": "2.17.0-69.1.beta 2.17.0-69.2.beta",
    "a0cb0c928b23bc17a26e062b351dc44d": "2.17.0-182.1.beta 2.17.0-182.2.beta",
    "6a9b5a03a7e784a4558b10c769f188d9": "2.18.0-44.1.beta",
    "8e50e448b241be23b9e990094f4dca39": "2.18.0-165.1.beta",
    "1044d5d7857485639caee4798a5dcbb7": "2.19.0-146.1.beta 2.19.0-146.2.beta",
    "b6a1c0b8562a7680adedfbb8fcc5a065": "2.19.0-255.2.beta",
    "1bd8ca171064c8b8d387e47f96375a6f": "2.19.0-374.1.beta 2.19.0-374.2.beta",
    "c7dc2f8f88f49836586d90b0dbf9d45d": "2.19.0-444.1.beta",
    "8860f13fdeacf945548b94e3293739dc": "3.0.0-218.1.beta",
    "618084be871d017013dc342a8ecadba6":
        "3.0.0-290.1.beta 3.0.0-290.2.beta 3.0.0-290.3.beta",
    "36b0375d284ee2af0d0fffc6e6e48fde": "3.1.0-63.1.beta",
    "16ad76edd19b537bf6ea64fdd31977a7": "3.1.0-163.1.beta",
    "b63f41229f2d3db31322b62c3d39978a": "3.2.0-42.1.beta 3.2.0-42.2.beta",
    "fd89ca26d38c62af5c097a16d3418736": "3.2.0-134.1.beta",
    "f105cf3d66970fb41bf76f12d9b38f6d": "3.2.0-210.1.beta",
    "2445dfd4be914b9035e6646f36970b3c": "3.3.0-91.1.beta",
    "2fbca81aa1c7c6f0f5181417a7970d07": "3.3.0-279.1.beta",
    "de526b6b436ed4145f228d96208f3c94": "3.4.0-99.1.beta",
    "75f170bc3de3cc2026e3e159bef60351": "3.4.0-190.1.beta 3.4.0-190.2.beta",
    "ee17e0dcd4903f37202fce913d63a7b8": "3.5.0-180.2.beta 3.5.0-180.3.beta",
    "13fc296ae53a2c88d454ab149588c7bb": "3.6.0-149.3.beta",
    "8d97f46f9e092e886d13bfafe3fc7004": "3.6.0-216.1.beta",
    "97f52ee782b130538ba1dca8de3ad8b2": "3.7.0-209.1.beta",
    "0a841ba78a1c491593464ebbc79a6bbb": "3.8.0-70.1.beta",
    "3a2ef32389087437ce26ed8546143b8b": "3.8.0-171.1.beta 3.8.0-171.2.beta",
    "23d3f13db16f63a2bdfdd5a7b1a0cf4a":
        "3.8.0-278.1.beta 3.8.0-278.2.beta 3.8.0-278.3.beta",
    "b3e43f5515d5dccf94e318501ab449d2": "3.9.0-100.2.beta",
    "478acceee22b35bdc3f900f25fbf034e": "3.9.0-196.1.beta",
    "9aae8d42a3210e23500dab9059c4c7d3": "3.10.0-75.1.beta 3.10.0-75.2.beta",
    "c028881d8dd895fcffd491d564385ec3": "3.10.0-162.1.beta",
    "fccec22a373dd8145ab65f9e025d1efc": "3.11.0-93.1.beta 3.11.0-93.2.beta",
    "c7a14e8e2a87c24124d24f8c78ffdfa6": "3.11.0-200.1.beta",
    "a59a308cdeae331199cd983d24e81440": "3.12.0-113.1.beta 3.12.0-113.2.beta",
    "fccb1c9c3827207e1a0cd08e410ae81b": "3.12.0-210.1.beta 3.12.0-210.2.beta",
    "0e09f558782dbc8f6f1f0b637445f2e9": "3.13.0-103.1.beta",
    "14a89e27c9943d9a3ccf3fedc7e9261c": "3.13.0-167.1.beta",
    "7a1ea3f6f5cf1089a7f6e55d7f20dbfd": "3.14.0-95.1.beta 3.14.0-95.2.beta",
    "6c91ad5a9463a69a8895df0faf7c02dc": "3.14.0-211.1.beta",
}
#: The newest tag the two tables know, which bounds what "no release writes this hash"
#: can mean.
NEWEST_TAG_KNOWN = "3.15.0-235.2.beta"

# Epoch families that are identified but not claimed. An entry here keeps its hash in the
# registry, so the failure names the release, and gets an empty grammar set, so nothing
# tries to parse it: the alloc pass can succeed on a wrong grammar and return a false
# object graph. A family leaves this set only when the Tier-A gates pass on a real binary.
_UNVALIDATED = set()

# Per-epoch fill deltas against the 3.2+ base table in fillwalk._REFS.
#
# PatchClass serializes `VISIT_FROM(patched_class) .. to_snapshot(kFullAOT) = script_`:
# patched_class, origin_class and script in 3.1, and only wrapped_class and script from
# 3.2. app_snapshot.cc does not show the change, so a diff of the serializer misses it.
#
# The scalar op codes are spelled out because fillwalk cannot be imported here: it imports
# clusters, which imports this module.
_T, _B = "T", "B"          # signed varint / one raw byte

#: Keyed on the epoch family, not the release. Every switch below is a property of the
#: format era, and a second release of the same era (3.0.1 beside 3.0.6) must get the same
#: ones.
_FILL_OVERRIDES = {
    "cidcanonical-3.1": {"PatchClassCid": (3, [], -1, -1)},
    "cidcanonical-2.19": {
        "PatchClassCid": (3, [], -1, -1),
        # TypeParameter is type_test_stub (inherited) plus hash and bound, where 3.1 has
        # type_test_stub, hash and a single owner. `hash` moved up into AbstractType in
        # 3.1, so the count stays three. The scalars differ: 2.19 writes
        # parameterized_class_id as an int32 and base/index as single bytes, and 3.0
        # widened the latter two.
        "TypeParameterCid": (3, [_T, _B, _B, _B], -1, -1),
        "SubtypeTestCacheCid": (1, [], -1, -1),
        "FfiTrampolineDataCid": (4, [_T], -1, -1),
        "TypeRefCid": (2, [], -1, -1),
    },
    "cidcanonical-2.18": {
        "PatchClassCid": (3, [], -1, -1),
        "TypeParameterCid": (3, [_T, _B, _B, _B], -1, -1),
        "SubtypeTestCacheCid": (1, [], -1, -1),
        "FfiTrampolineDataCid": (4, ["U"], -1, -1),
        "TypeRefCid": (2, [], -1, -1),
    },
    "cidcanonical-2.17": {
        "PatchClassCid": (3, [], -1, -1),
        "TypeParameterCid": (3, [_T, _B, _B, _B], -1, -1),
        "SubtypeTestCacheCid": (1, [], -1, -1),
        "FfiTrampolineDataCid": (4, ["U"], -1, -1),
        "TypeRefCid": (2, [], -1, -1),
        # packed_fields_ is written in every kind of snapshot, ahead of kind_tag_
        # (app_snapshot.cc:1021-1022 at 2.17.7). 2.18 kept it out of an AOT one.
        "FunctionCid": (4, ["U", _T, _T], 0, 1),
        # A static field writes its initial value where an instance field writes its
        # offset, and then its id in the field table (app_snapshot.cc:1456-1464 at
        # 2.17.7). 2.18 moved the values to the roots and writes the id as the ref.
        "FieldCid": (4, [_T, "R", "static id"], 0, 1),
    },
    "cidcanonical-3.0": {
        "PatchClassCid": (3, [], -1, -1),
        # TypeParameter carried a base/index int32 that 3.1 dropped.
        "TypeParameterCid": (3, [_T, _T, _T, _B], -1, -1),
        # SubtypeTestCache gained its two cache counters in 3.1.
        "SubtypeTestCacheCid": (1, [], -1, -1),
        # FfiTrampolineData gained the callback-kind byte in 3.1.
        "FfiTrampolineDataCid": (4, [_T], -1, -1),
        # TypeRef: ReadFromTo over type_test_stub (inherited from UntaggedAbstractType,
        # where VISIT_FROM sits) plus its own `type`, and no scalars.
        "TypeRefCid": (2, [], -1, -1),
    },
}
_FILL_OVERRIDES["cidcanonical-2.16"] = _FILL_OVERRIDES["cidcanonical-2.17"]
_FILL_OVERRIDES["cidcanonical-2.15"] = _FILL_OVERRIDES["cidcanonical-2.17"]
_FILL_OVERRIDES["cidcanonical-2.14"] = _FILL_OVERRIDES["cidcanonical-2.17"]
#: 2.13 against 2.14, from raw_object.h and the ReadFill of each cluster in
#: clustered_snapshot.cc at 2.13.4. A Function has parameter_names as a fifth pointer.
#: ClosureData has default_type_arguments as a third. A TypeParameter has name and
#: default_argument, five in all, and writes base and index as 16 bits each. A
#: FunctionType has one packed word after its byte. A Script writes line_offset and
#: col_offset ahead of its index.
_FILL_OVERRIDES["cidcanonical-2.13"] = dict(
    _FILL_OVERRIDES["cidcanonical-2.17"],
    FunctionCid=(5, ["U", _T, _T], 0, 1),
    ClosureDataCid=(3, ["U"], -1, -1),
    TypeParameterCid=(5, [_T, _T, _T, _B], -1, -1),
    FunctionTypeCid=(6, [_B, _T], -1, -1),
    ScriptCid=(1, [_T, _T, _T], 0, -1),
)
#: The shapes of four error clusters that 3.13 writes and no earlier epoch has a row for.
#: 3.13 writes these objects into its one snapshot as the targets of its Roots handles
#: (roots.h, HANDLE_ROOTS_LIST), so a real app carries a cluster of each. Read from
#: app_snapshot.cc and raw_object.h at 3.13.0: ApiError and UnwindError are `message`, the
#: second with its is_user_initiated bool; LanguageError is previous_error through
#: formatted_message, a token position, a bool and an int8; UnhandledException is
#: exception and stacktrace. Kept off the base table so an older epoch refuses one of
#: these: nobody has checked the layout there.
_FILL_OVERRIDES["objectheader-3.13"] = {
    "ApiErrorCid": (1, [], -1, -1),
    "UnwindErrorCid": (1, [_B], -1, -1),
    "LanguageErrorCid": (4, [_T, _B, _B], -1, -1),
    "UnhandledExceptionCid": (2, [], -1, -1),
}
#: The same four at 3.14: raw_object.h and their clusters in app_snapshot.cc did not
#: change between 3.13.0 and 3.14.0-315.3.beta (#449).
_FILL_OVERRIDES["objectheader-3.14"] = _FILL_OVERRIDES["objectheader-3.13"]
_FILL_OVERRIDES["objectheader-3.15"] = _FILL_OVERRIDES["objectheader-3.13"]

#: Clusters whose objects open with a length that sizes a run of refs, keyed on the
#: family: name -> (scalars after the length, fixed refs, refs per element). All three are
#: ReadFromTo(obj, length) in app_snapshot.cc at 3.13.0.
#:
#: Closure is length_and_flags, hash and function, then `length` data slots (raw_object.h,
#: COMPRESSED_VARIABLE_POINTER_FIELDS after `function`). Both counts were checked on a
#: real app, with closures of length 1 and 2. Any other length rests on the source alone.
#:
#: ContextScope and LocalVarDescriptors have None for the per-element count, which means
#: only an empty one is read. Both are debugging data the precompiler drops, so a product
#: AOT snapshot holds only the empty singleton of each, there as a Roots handle: the
#: length, and for ContextScope the is_implicit bool behind it. The source gives a longer
#: one ten pointers per ContextScope variable, and a name per LocalVarDescriptors entry
#: and then five scalars each. No binary has confirmed that, so one with a length is
#: refused.
_FILL_SIZED = {
    "objectheader-3.13": {
        "ClosureCid": ([], 3, 1),
        "ContextScopeCid": ([_B], 0, None),
        "LocalVarDescriptorsCid": ([], 0, None),
    },
}
#: 3.14 reads the three the same way. LocalVarDescriptors entries became refs to
#: LocalVarDescriptor objects, one per entry where 3.13 had a name. The empty one a
#: product build carries is unchanged, and one with a length is still refused (#449).
_FILL_SIZED["objectheader-3.14"] = _FILL_SIZED["objectheader-3.13"]
_FILL_SIZED["objectheader-3.15"] = _FILL_SIZED["objectheader-3.13"]
#: One snapshot per library, from 3.13 (DESIGN 3). The class alloc, the Closure length and
#: the Code cluster's two stub refs arrived with it. Each is its own switch on the Epoch,
#: so a later release can change one of them alone.
_MERGED = frozenset({"objectheader-3.13", "objectheader-3.14", "objectheader-3.15"})
#: Families that number their function kinds differently from FUNCTION_KINDS.
_KINDS = {"objectheader-3.15": _FUNCTION_KINDS_3_15}
#: ProgramDeserializationRoots::AddBaseObjects at 3.13.0: null, false, true and the four
#: sentinels.
_MERGED_BASE_OBJECTS = 7
#: The targets a family's grammar has passed the gates on, where that is not all three.
#: A new release goes in here with the targets its binaries cover, and `resolve` refuses
#: the others by name. 3.13 and 3.14 were arm64 android only (#449) until 58
#: builds passed every Tier A gate, by the gen_snapshot of Flutter 3.47.9 and 3.50.4 for
#: android arm, arm64 and x64, and by that of the Dart 3.13.7 and 3.14.4 SDKs for linux
#: arm and arm64, the arm64 ones as Mach-O dylibs too. No Xcode build is among them.
#: 2.18 has passed them on Android builds alone, arm, arm64 and x64, so a 64-bit build
#: with uncompressed pointers, which an iOS app is, has not been through them.
#: 2.17 and 2.16 the same.
_GRAMMARS: dict = {"cidcanonical-2.18": frozenset({(8, True), (4, False)}),
                   "cidcanonical-2.17": frozenset({(8, True), (4, False)}),
                   "cidcanonical-2.16": frozenset({(8, True), (4, False)}),
                   "cidcanonical-2.15": frozenset({(8, True), (4, False)}),
                   # No Flutter release built 2.14 with compressed pointers.
                   "cidcanonical-2.14": frozenset({(8, False), (4, False)}),
                   "cidcanonical-2.13": frozenset({(8, False), (4, False)})}
#: Every target any epoch's grammar covers.
_ALL_GRAMMARS = frozenset({(8, True), (8, False), (4, False)})
#: The families tier 3 is refused on, each with what is not proven for it. Through
#: 2.18 an object's header has the class id where Epoch.cid_tag_shift says, and the
#: code loads it with `ldurh cid, [obj, #1]` (LoadClassId, assembler_arm64.cc:1397-1405
#: at 2.18.6). Read as 2.19 writes them, a virtual call prints as an unnamed dispatch
#: and an inline `new double()` as `new cid960()`, the id shifted by four bits, which
#: in a large app is some other class's name. On arm64 the lifter reads 2.18 by its
#: own header (expr.ARM64_CID16). On x86_64 it does not (_NOT_LIFTED_ON), and before
#: 2.18 on no machine.
_NOT_LIFTED = {
    "cidcanonical-2.17":
        "Dart 2.17 keeps the class id in bits 16 to 31 of an object's header, and "
        "compiles an async function into a closure and a state machine, and the lifter "
        "reads neither",
}
for _minor in ("2.16", "2.15", "2.14", "2.13"):
    _NOT_LIFTED[f"cidcanonical-{_minor}"] = _NOT_LIFTED["cidcanonical-2.17"].replace(
        "Dart 2.17", f"Dart {_minor}")

#: Refused on one machine of a family: (family, architecture) -> why.
_NOT_LIFTED_ON = {
    ("cidcanonical-2.18", "x64"):
        "Dart 2.18 keeps the class id in bits 16 to 31 of an object's header and loads "
        "it with a two byte read, and on x86_64 the lifter reads class ids and "
        "allocations as Dart 2.19 and later write them",
}


def not_lifted(family: str, arch: str) -> str:
    """Why tier 3 is not built for the family `family` on the machine `arch`, or ""."""
    return _NOT_LIFTED.get(family, "") or _NOT_LIFTED_ON.get((family, arch), "")


#: The families that write what the Epoch fields from header_counts to
#: handlers_packed say of 2.17: the lines cited there are the same text at 2.16.2.
_PRE_2_15 = frozenset({"cidcanonical-2.13", "cidcanonical-2.14"})
_PRE_2_16 = _PRE_2_15 | {"cidcanonical-2.15"}
_PRE_2_18 = _PRE_2_16 | {"cidcanonical-2.16", "cidcanonical-2.17"}
#: The families from before 2.19, which share what the Epoch fields from
#: type_class_id_own to data_image_align say of 2.18: the lines cited there are the
#: same text at 2.17.7 and at 2.16.2.
_PRE_2_19 = _PRE_2_18 | {"cidcanonical-2.18"}
#: SnapshotBehavior entered the ObjectPool entry byte in 3.3, and before that the entry's
#: tagged flag came first.
_PRE_BEHAVIOUR = _PRE_2_19 | {"cidcanonical-2.19", "cidcanonical-3.0",
                              "cidcanonical-3.1", "cidcanonical-3.2"}
_TAGGED_FIRST = _PRE_2_19 | {"cidcanonical-2.19", "cidcanonical-3.0",
                             "cidcanonical-3.1"}
#: `hash` is UntaggedFunctionType's last pointer through 3.0 and UntaggedAbstractType's
#: second from 3.1, so `parameter_types` is one slot earlier on these families. They are
#: also the ones whose Types hold a flattened vector (Epoch.type_args_flat).
_FTYPE_HASH_LAST = _PRE_2_19 | {"cidcanonical-2.19", "cidcanonical-3.0"}
#: NullabilityBits narrowed from 2 bits to 1 at 3.5, moving TypeClassIdBits down. 2.18
#: has the two bits and no flags word for them to shift (Epoch.type_class_id_own).
_WIDE_NULLABILITY = _PRE_2_19 | {"cidcanonical-2.19", "cidcanonical-3.0",
                                 "cidcanonical-3.1", "cidcanonical-3.2",
                                 "cidcanonical-3.3", "objectheader-3.4"}

#: The refs of `true` and `false`, by their place in the list AddBaseObjects adds before
#: it reads anything, the first of which is ref 1 (app_snapshot.cc, clustered_snapshot.cc
#: through 2.14). The list was read at 2.13.4, 2.14.4, 2.15.1, 2.16.2, 2.17.7, 2.18.0,
#: 2.18.7, 2.19.6, 3.0.7, 3.1.5, 3.2.6, 3.3.4, 3.4.4, 3.5.4 to 3.12.2, 3.13.0, 3.14.5 and
#: 3.15.0-235.2.beta. The isolate snapshot takes the vm one's objects as its own base
#: objects in order (baseobjects.py), so the refs are the same in both.
_BOOL_REFS = {
    **{n: (9, 10) for n in _PRE_2_19 | {"cidcanonical-2.19"}},
    **{n: (11, 12) for n in ("cidcanonical-3.2", "cidcanonical-3.3", "objectheader-3.4")},
    **{n: (3, 2) for n in _MERGED},
}
_BOOLS_AT_10 = frozenset({"cidcanonical-3.0", "cidcanonical-3.1"} | {
    f"objectheader-3.{n}" for n in range(5, 13)})

for _h, (_name, _dart, _table, _td0, _tdv, _imm) in _IDENTIFIED.items():
    _EPOCHS[_h] = Epoch(
        name=_name, dart=_dart, cid_table=_table, releases=_RELEASES.get(_h, ""),
        # ClassIdTag is `BitField<..., SizeTagBits::kNextBit, 20>` throughout this era, so
        # the cid field is at bit 12 in all of them. The immutable bit moved: a canonical
        # String cluster tag reads 0x5d082 on 3.12.2 (bit 7) and 0x5d042 on 3.11.5 (bit
        # 6), and 3.4's raw_object.h spells kImmutableBit = 6 as a literal. An immutable
        # bit of 0 in the table marks the pre-3.4 packing, which has no such flag and
        # where the cid is not a bitfield.
        tag=(TagLayout(packing="cid_and_canonical") if _imm == 0 else
             TagLayout(cid_shift=12, cid_bits=20, canonical_bit=1, immutable_bit=_imm)),
        num_predefined_cids=_table.num_predefined,
        objpool_has_behavior=(_name not in _PRE_BEHAVIOUR),
        fill_overrides=_FILL_OVERRIDES.get(_name, {}),
        fill_sized=_FILL_SIZED.get(_name, {}),
        function_kinds=_KINDS.get(_name, ()),
        merged=(_name in _MERGED),
        base_objects=(_MERGED_BASE_OBJECTS if _name in _MERGED else None),
        class_alloc_predefined=(_name not in _MERGED),
        closure_sized=(_name in _MERGED),
        simd128_cluster=(not _name.startswith("cidcanonical-")),
        code_stub_refs=(_name in _MERGED),
        objpool_tagged_first=(_name in _TAGGED_FIRST),
        record_has_field_names=(_name == "cidcanonical-2.19"),
        type_class_id_shift=(4 if _name in _WIDE_NULLABILITY else 3),
        ftype_params_index=(3 if _name in _FTYPE_HASH_LAST else 4),
        td_int8_cid=_td0, td_byte_data_view_cid=_tdv,
        td_stride=(3 if _name in _PRE_2_19 else 4),
        type_class_id_own=(_name in _PRE_2_19),
        type_args_flat=(_name in _FTYPE_HASH_LAST),
        bool_refs=_BOOL_REFS.get(_name, (10, 11) if _name in _BOOLS_AT_10 else None),
        cid_tag_shift=(16 if _name in _PRE_2_19 else 12),
        cid_tag_bits=(16 if _name in _PRE_2_19 else 20),
        string_hash_first=(_name not in _PRE_2_19),
        data_image_align=(16 if _name in _PRE_2_19 else 64),
        header_counts=(6 if _name in ("cidcanonical-2.16", "cidcanonical-2.17")
                       else 5),
        code_text_inline=(_name in _PRE_2_16),
        type_class_id_ref=(_name in _PRE_2_15),
        pointer_model_stated=(_name not in _PRE_2_15),
        objpool_native_wrapper=(_name in _PRE_2_15),
        canonical_clusters_first=(_name == "cidcanonical-2.13"),
        code_state_in_fill=(_name == "cidcanonical-2.13"),
        class_user_name=(_name == "cidcanonical-2.13"),
        wsr_cluster_bare=(_name == "cidcanonical-2.13"),
        statics_in_roots=(_name not in _PRE_2_18),
        ref_ids=(_name not in _PRE_2_18),
        handlers_packed=(_name not in _PRE_2_18),
        roots=LAYOUTS.get(_dart),
        grammars=(frozenset() if _name in _UNVALIDATED else
                  _GRAMMARS.get(_name, _ALL_GRAMMARS)),
        notes=(f"Dart {_dart}: identified, but the cluster grammar has not passed the "
               f"acceptance gates on a real binary yet" if _name in _UNVALIDATED else
               f"Dart {_dart}: one snapshot per library. The reads that differ from "
               f"3.12.2 are taken from the {_dart} source, then gated on a real binary"
               if _name in _MERGED else
               f"Dart {_dart}: AOT cluster grammar verified identical to 3.12.2 by source "
               f"diff, then gated on a real binary"),
    )


def resolve(version_hash: str, features: str) -> Profile | None:
    """Resolve (hash, features) to a Profile, or None when the hash is unknown.

    Raises UnsupportedTarget for a known version on a target with no grammar, or where
    the features string names no architecture or pointer model. Continuing would start
    a walk that can pass the alloc-pass self-check with the wrong grammar."""
    epoch = _EPOCHS.get(version_hash)
    if epoch is None:
        return None                     # unknown epoch: caller raises UnknownEpoch
    f = parse_features(features)
    if not epoch.pointer_model_stated:
        f["compressed"] = "compressed" in f["tokens"]
    if f["arch"] is None or f["compressed"] is None:
        raise UnsupportedTarget(
            f"epoch {epoch.name} recognised, but the features string names no "
            f"{'architecture' if f['arch'] is None else 'pointer model'}: {features!r}")
    arch = Arch(name=f["arch"], word_size=_ARCH_WORDS[f["arch"]],
                compressed=f["compressed"], cid_tag_bits=epoch.cid_tag_bits,
                not_lifted=not_lifted(epoch.name, f["arch"]))
    if epoch.code_text_inline and "no-use_bare_instructions" in f["tokens"]:
        # Each Code then writes an Instructions offset and its own object pool
        # (app_snapshot.cc:6708-6709 and :2045-2051 at 2.15.1), which nothing here
        # reads. Flutter never built an app that way.
        raise UnsupportedTarget(
            f"epoch {epoch.name} (dart {epoch.dart}) is read where it was built with "
            f"bare instructions, and the features of this one say "
            f"no-use_bare_instructions. Every Code then has its own object pool, and "
            f"jadart has no grammar for that.")
    if not epoch.grammars:
        # Identified, but with no validated cluster grammar for any target, so the message
        # must not blame the pointer model.
        raise UnsupportedTarget(
            f"epoch {epoch.name} (dart {epoch.dart}) is identified but has no validated "
            f"cluster grammar, so there is nothing to parse it with. Deriving one means "
            f"working out this release's per-cluster ReadAlloc deltas and confirming them "
            f"with `--verify` on a binary built by that SDK.")
    if arch.grammar_key not in epoch.grammars and arch.grammar_key in _ALL_GRAMMARS:
        # A grammar jadart has, held back for this release: no build of it for this target
        # has been through the gates (_GRAMMARS). The message below would say the grammar
        # is missing.
        gated = ", ".join(f"{w * 8}-bit {'compressed' if c else 'uncompressed'}"
                          for w, c in sorted(epoch.grammars))
        raise UnsupportedTarget(
            f"epoch {epoch.name} (dart {epoch.dart}) is supported for {gated} pointers "
            f"only, and this is {arch}. No {arch} build of Dart {epoch.dart} has passed "
            f"the acceptance gates, so jadart will not claim to read one. Adding it "
            f"means listing the target in versions._GRAMMARS and seeing `jadart verify` "
            f"pass on a real one.")
    if arch.grammar_key not in epoch.grammars:
        supported = ", ".join(f"{w * 8}-bit {'compressed' if c else 'uncompressed'}"
                              for w, c in sorted(epoch.grammars))
        raise UnsupportedTarget(
            f"epoch {epoch.name} (dart {epoch.dart}) has no cluster grammar for {arch}. "
            f"Supported: {supported}. Refusing to parse: "
            f"{'no-' if not arch.compressed else ''}compressed-pointers selects a "
            f"different cluster routing (RODataDeserializationCluster for String/"
            f"PcDescriptors/CodeSourceMap/CompressedStackMaps), which this profile "
            f"does not implement.")
    return Profile(epoch=epoch, arch=arch)


def known_hashes() -> list[str]:
    return sorted(_EPOCHS)


def _release_order(dart: str) -> tuple:
    """Sort key for a Dart release, prereleases included.

    `3.3.0-174.2.beta` sorts before `3.3.0`: a beta carries the version it is working
    towards. Must not raise on a prerelease, because the unknown-epoch message is built
    with it."""
    base, _, pre = dart.partition("-")
    nums = tuple(int(p) if p.isdigit() else 0 for p in base.split("."))
    # A stable release is later than every prerelease of the same number, so it sorts last.
    return nums, (0, pre) if pre else (1, "")


def known_epochs() -> list[Epoch]:
    """Every registered epoch, oldest Dart release first."""
    return sorted(_EPOCHS.values(), key=lambda e: _release_order(e.dart))


REPOSITORY = "https://github.com/IR0NBYTE/Jadart"


def place_unknown(version_hash: str) -> list:
    """What is known about a hash with no entry, and what its owner can do: the lines
    of the unknown-epoch refusal after its first.

    Four cases, told apart by what the tables prove. A hash a released tag writes is
    named; where every such tag is later than the newest release read, the build is
    newer than this jadart, and otherwise it is a beta from between releases that are
    read. A stable release from before the oldest one read is named too (_OLDER).
    Any other hash is no stable or beta release from 2.13.0 to NEWEST_TAG_KNOWN, which
    leaves an older or a later release, or a build that is not a release. Nothing here
    says which, so the text does not either."""
    known = known_epochs()
    lo = (known[0].releases or known[0].dart).split()[0]
    hi = (known[-1].releases or known[-1].dart).split()[-1]
    lines = [f"jadart reads Dart {lo} through {hi} (`jadart --version` lists every "
             f"release)."]
    tags = _NOT_READ.get(version_hash, "").split()
    update = (f"Get the newest jadart ({REPOSITORY}): a later version may read it. If "
              f"that one refuses it too, open an issue there with this hash.")
    if tags:
        named = " or ".join(tags) if len(tags) < 3 else f"{tags[0]} to {tags[-1]}"
        newest = _release_order(hi)
        if all(_release_order(t) > newest for t in tags):
            lines += [f"This build is Dart {named}, a beta newer than every release "
                      f"this jadart reads.", update]
        else:
            lines += [f"This build is Dart {named}, a beta from between two releases "
                      f"that are read. Its stable release is read, so an app rebuilt "
                      f"with stable Flutter is too. To have this beta read, open an "
                      f"issue at {REPOSITORY} with this hash."]
        return lines
    if version_hash in _OLDER:
        return lines + [
            f"This build is Dart {_OLDER[version_hash]}, older than every release "
            f"jadart reads: its app was built with a Flutter from before 2.2.0. No "
            f"version of jadart has read a release that old. A build of the app made "
            f"with Flutter 2.2.0 or later is read."]
    if len(version_hash) != 32 or set(version_hash) - set("0123456789abcdef"):
        return lines + ["The hash is not 32 hex digits, so this header was not written "
                        "by a Dart release build, or the file is damaged."]
    if version_hash in _UNIDENTIFIED:
        lines += [f"Seen before and not placed: {_UNIDENTIFIED[version_hash]}."]
    lines += [f"No stable or beta Dart release from {lo} to {NEWEST_TAG_KNOWN} writes "
              f"this hash. So the build is older, or from a later release, or from one "
              f"that is not a release: Flutter's main channel, a dev tag or a custom "
              f"engine.",
              update,
              f"To find the release yourself, in a checkout of that repository:  "
              f"python3 tools/sdk_source.py --identify {version_hash}  (add --flutter "
              f"VERSION if you know the Flutter version; needs network).",
              "`jadart info --lenient FILE` prints the header fields of a build it "
              "does not read."]
    return lines
