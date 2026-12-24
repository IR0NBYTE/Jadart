# The Dart AOT snapshot format

The facts about the format that Jadart depends on, with the place in `dart-lang/sdk`
that states each. Unless a release is named, file and line references are to
`runtime/vm` at commit `c6d9d592` (main, 2026-07-04). References for Dart 3.13 are to
the 3.13.0 tag.

## The images

Through Dart 3.12 a library holds two snapshots, the VM one and the isolate one, each a
data image and an instructions image. ELF and Mach-O export them as
`_kDartVmSnapshotData`, `_kDartVmSnapshotInstructions`, `_kDartIsolateSnapshotData` and
`_kDartIsolateSnapshotInstructions`.

- A data image is the clustered stream described below. The isolate one holds the app's
  object graph.
- An instructions image is machine code written by `ImageWriter`, outside the stream.
  Its header is two words, `{ImageSize, InstructionsSectionOffset}`. The stream refers to
  code by offset only: `WriteInstructions` (app_snapshot.cc:8669) packs
  `(unchecked_offset << 1) | HasMonomorphicEntry`.

From Dart 3.13 a library holds one snapshot, exported as `_kDartSnapshotData` and
`_kDartSnapshotText` ([below](#dart-313-one-snapshot)).

## The stream

```
magic 0xdcdcf5f5 (int32) | length (int64) | kind (int64)     snapshot.h:35-42
version hash, 32 ASCII characters, not terminated            app_snapshot.cc:8867
features string, NUL terminated
num_base_objects | num_objects | num_clusters |
  instr_table_len | instr_table_rodata_offset                unsigned varints
cluster[0..N] alloc
cluster[0..N] fill
roots
dispatch table
```

- `length` excludes the four magic bytes.
- `kind` is `kFullAOT` for a release app: 3 through Dart 3.12 and 2 from 3.13, which
  dropped `kFullCore` from the enum (snapshot.h:24). Jadart reads `kFullAOT` only.
- A release stream is not self-delimiting. The marker words between clusters exist only
  in debug builds (app_snapshot.cc:9064, 9089).

### Two passes

`Serializer::Serialize` (app_snapshot.cc:8927) buckets every reachable object into a
cluster by class id, then writes two passes:

- **alloc** (loop at :9060): each cluster writes a tag word, its object count, and a
  length per object where the size varies. Each object gets the next reference id. No
  field is written.
- **fill** (loop at :9086): each cluster writes its objects' scalars and references.
  Every id exists by now, so a forward reference is an ordinary one.

Base objects (null, true, false, sentinels, predefined classes) are numbered first and
never written. `Deserializer::Deserialize` (:9928) replays the same order. There are
about 51 cluster kinds, each with hand-written read and write code and no declarative
schema.

A user class has a class id at or above `kNumPredefinedCids` and is read by the generic
Instance cluster, whose layout the snapshot's own `Class` object describes. Every
predefined class id has a cluster of its own (`ReadCluster`, :9364).

### Encoding (datastream.h)

- The cluster tag word has the layout of an object header (raw_object.h:185-313):
  canonical bit 1, deeply-immutable bit 7, size tag bits 8-11, class id bits 12-31.
  Before Dart 3.4 the tag was `cid << 1 | canonical` in a uint64.
- A reference id (`ReadRefId`, :107) is an unsigned big-endian varint, 7 bits a byte, at
  most four bytes, the high bit marking the last byte.
- `Read` (:234) is a signed varint for scalars, `ReadUnsigned` (:102) an unsigned one
  for counts and lengths. LEB128 (:177-225) is used for the instructions table deltas.

### The version hash

The hash is the MD5 of the concatenated VM source files that define the format
(`tools/make_version.py`, `MakeSnapshotHashString`). The VM compares it exactly
(`VerifyVersion`, :9732), and compares the features string too (`VerifyFeatures`,
:9767).

- Two releases with identical format sources share a hash.
- The hash says nothing about architecture or build flags. Those are in the features
  string, so a grammar is chosen by hash and features together.
- There is no official table from hash to release. `tools/sdk_source.py` computes the
  hash of any SDK tag from its source.

### Pointer compression

With `DART_COMPRESSED_POINTERS` (Android arm64, x86_64) a heap reference is four bytes.
The stream's varints do not change. Instance field offsets and sizes do, and so does
part of the grammar: `ReadCluster` is guarded by `#if !defined(DART_COMPRESSED_POINTERS)`
(app_snapshot.cc:9391) and without compression routes String, PcDescriptors,
CodeSourceMap and CompressedStackMaps to `RODataDeserializationCluster`, whose payload
is in the data image and whose `ReadFill` is empty. iOS and arm32 builds are
uncompressed.

Four quantities follow the target: the compressed word size, the object alignment, the
number of header words of an instance, and the number of 32-bit reads per unboxed word.

## What changed between releases

- **2.13 to 2.14**: the header stops counting the canonical clusters apart, and each
  cluster says beside its class id whether it is canonical. Every canonical set says
  how many objects it leaves out, where only `Type`'s did. A `Code`'s state bits
  move from the fill to the alloc pass. `Class` loses `user_name`,
  `allocation_stub` and its token positions from an AOT snapshot, `Function` loses
  `parameter_names`, `FunctionType` splits its packed word in two, and the
  `TypeParameters` class arrives. The cluster of `WeakSerializationReference`,
  which was a class id and nothing more, goes.
- **2.14 to 2.15**: a `Type` stops pointing at a Smi for its class id and writes the
  id as a number. The fourth kind of `ObjectPool` entry, a native function's wrapper,
  goes, and two call entry points take its place. The features string states the
  pointer model either way, where 2.14 says `compressed` or nothing. Android arm64
  gets compressed pointers. Class ids move (class_id.h).
- **2.15 to 2.16**: the instructions table becomes an object of the data image, and
  the header gains its offset. Before, each `Code` wrote how far its instructions
  start after the last one's, a discarded `Code` stayed in the cluster with only its
  stack maps, and a `Function` named its `Code` by ref. Two `Code` objects whose
  instructions were merged are two entries at one address in 2.15 and one entry
  from 2.16. The FFI class `IntPtr` moves to the end of its group (class_id.h).
- **2.16 to 2.17**: what a snapshot writes does not change. Five class ids are added,
  four `Finalizer` classes and `WeakReference`, and the FFI class `IntPtr` loses its
  own (class_id.h).
- **2.17 to 2.18**: a ref gets an encoding of its own, most significant group first,
  where it was an unsigned like any other (datastream.h). The header loses its fourth
  count, the length of the static field table, and the initial values of static fields
  move from the `Field` cluster to the end of the roots: a static `Field` wrote its
  value and its id, and now writes its id as a ref (app_snapshot.cc). A `Function`
  stops writing its packed fields. An `ExceptionHandlers` writes its entry count
  shifted up one, under a flag for an async handler (raw_object.h). `SuspendState` is
  added, the one new class id, with the stubs that suspend and resume a function.
- **2.18 to 2.19**: 17 class ids are added, `Record`, `RecordType` and an unmodifiable
  view for each typed data class, so typed data classes come four to an element type
  and not three (class_id.h). A `Type` writes one flags word where it wrote its class
  id and a byte of state (app_snapshot.cc). The class id in an object's header widens
  from 16 bits at bit 16 to 20 bits at bit 12, and top-level class ids move from
  `1 << 16` up to `1 << 20` (raw_object.h, class_table.h). The data image is aligned to
  64 bytes and not 16 (snapshot.h). A 32-bit `String` gets its hash ahead of its length
  (raw_object.h). The four hash map and set classes are renamed.
- **2.19 to 3.0**: `Record` swaps a field-names pointer for a packed shape
  (app_snapshot.cc).
- **3.1 to 3.2**: `PatchClass` drops a field from its serialised range (raw_object.h,
  `to_snapshot`). `ObjectPool::EntryType` renumbers, `kTaggedObject` from 0 to 1
  (object_pool_builder.h).
- **3.2 to 3.3**: the pool entry byte gains `SnapshotBehaviorBits` and `TypeBits` narrows
  from 7 bits to 4 (object_pool_builder.h).
- **3.3 to 3.4**: the cluster tag becomes an object header word (app_snapshot.cc,
  `ReadCluster`).
- **3.9 to 3.10**: `UnlinkedCall` and `MonomorphicSmiableCall` swap class ids
  (class_id.h).
- **3.11 to 3.12**: the header's immutable bit moves from 6 to 7.
- **3.12 to 3.13**: the VM and isolate snapshots merge (app_snapshot.cc, roots.h).
- **3.13 to 3.14**: one class id is inserted at 28, and the roots grow from 1,689 to
  1,698 (class_id.h, object_store.h).
- **3.14 to 3.15** (betas): `IrregexpFunction` leaves the function kinds, so
  `DynamicInvocationForwarder`, `FfiTrampoline` and `RecordFieldGetter` are one lower,
  the kind field of `Function.kind_tag` is four bits where it was five and every field
  above it sits one bit lower (raw_object.h). The roots shrink from 1,698 to 1,694
  (object_store.h).

Through 3.12 only the 3.4 change alters how many bytes a cluster reads. The others move
a cutoff, repack a bitfield or renumber an enum: every length still agrees and the
values come out wrong. Three rules follow for reading the SDK:

- Read `to_snapshot(kFullAOT)`, not the GC's field range. `Library` declares fifteen
  pointers and serialises ten.
- Resolve `DART_PRECOMPILED_RUNTIME` and `PRODUCT` before comparing two releases.
- Class ids are positional. The table has to be generated per release.

## Dart 3.13: one snapshot

`FullSnapshotWriter` takes one data stream and one `ImageWriter`; `WriteVMSnapshot` and
the `VM*Roots` classes are gone (app_snapshot.cc:10050, :10154). What is left reads like
an isolate snapshot, with these differences (app_snapshot.cc at 3.13.0 unless named):

- **Seven base objects**: null, false, true and four sentinels (`AddBaseObjects`,
  :7452). The VM aborts on any other count (:9983).
- **Nine small clusters come first**, the roots' own empty singletons
  (`CreateEarlyClusters`, :8901). One is an empty ObjectPool, so there are two pools and
  code uses the second.
- **Class alloc is one count** (`ReadAllocFixedSize`, :1084).
- **A Closure has a length** in both passes (:5547; raw_object.h:3130).
- **The Code fill opens with two references**, the LazyCompile and UnknownDartCode stubs
  (:2997).
- **Six clusters appear in an AOT snapshot for the first time**: LocalVarDescriptors
  (:3839), ContextScope (:4106), ApiError (:4503), LanguageError (:4566),
  UnhandledException (:4631) and UnwindError (:4694). A product build holds the empty
  singleton of the first two.
- **The roots open with 1,518 references that are not the ObjectStore** (`ReadRoots`,
  :7479): the Roots struct (roots.h) and one Class per predefined class id less the
  eleven `IsAbsentCid` names (:7175). The ObjectStore follows with 171 fields and no
  stub among them.
- **LinkedHashBase has class id 96** (class_id.h:315), so later ids are one higher than
  in 3.9 to 3.12.
- **Stubs are named differently** in a symbol table: `stub <Name>` where 3.12 wrote
  `stub _iso_stub_<Name>Stub` (stub_code.cc:355 at 3.12.2).

Unchanged between the 3.12.2 and 3.13.0 tags: the object header bits, the pool entry
encoding, the instructions table, the dispatch table, the argument registers and the
entry offsets.

Dart 3.14 is 3.13 with LocalVarDescriptor inserted at class id 28 and nine more roots.
Dart 3.15 reads every cluster as 3.14 does and gives a Function's kind another meaning.

## Machine code conventions

| role | arm64 | x86_64 | arm32 |
|---|---|---|---|
| thread | `x26` | `r14` | `r10` |
| object pool | `x27`, untagged | `r15`, tagged | `r5`, tagged |
| Dart stack pointer | `x15` | `rsp` | |
| frame pointer | `x29` | `rbp` | `r11` |
| null | `x22` | read from the thread | read from the thread |
| dispatch table | `x21` | read from the thread | `r7` |
| heap base | `x28` | read from the thread | |
| arguments | `x1 x2 x3 x5 x6 x7` | `rdi rsi rdx rbx r8 r9` | |
| double arguments | `v0` to `v5` | `xmm1` to `xmm6` | |
| result | `x0`, `v0` | `rax`, `xmm0` | |

Sources: `constants_arm64.h`, `constants_x64.h`, `constants_arm.h`,
`dart_calling_conventions.cc`.

- From Dart 3.4 the fixed parameters of most functions are passed in the argument
  registers, receiver first. Before 3.4, and for closures, tear-offs and other functions
  that take an arguments descriptor, they are on the Dart stack, last argument first.
- On arm64 `true` is at `null + 0x20` and `false` at `null + 0x30`.
- Object pool entry `idx` on arm64 is at byte offset `0x10 + idx * 8` from the untagged
  pool pointer (`runtime_offsets_extracted.h`). A constant beyond the range of one load
  is reached with `add xD, x27, #hi; ldr xN, [xD, #lo]`. On arm32 elements start at 8,
  are 4 bytes each, and the pool pointer is tagged.
- A heap pointer has its low bit set, so field `f` of an object is read at `f - 1`. A
  small integer (Smi) has the low bit clear and its value shifted left by one.
- A function with a monomorphic entry starts with the miss handler. The class check is
  at +8, and the normal entry at +24 on arm64 and +22 on x86_64. Through Dart 2.18 the
  check is one instruction shorter on arm64 and arm, and the entry is at +20 and +12.
- The dispatch table register points at element `kOriginElement` of the table, 4096 on
  arm64 and 16 on x86_64. A call site's selector offset is its immediate plus that
  origin.
- x86_64 code holds no data between instructions: a switch reads its offsets from a pool
  array (`il_x64.cc:6667-6683`), and padding is `nop` and `int3`. Jadart checks on each
  binary that every range decodes to its last byte and every branch lands on an
  instruction.
- Dart's arm32 backend emits ARM (A32) code, not Thumb.

## Fields

`FieldSerializationCluster::WriteFill` (app_snapshot.cc:2234-2239) writes, for an
instance field, `Smi::New(Field::TargetOffsetOf(field))`: the field's offset in
compressed words. A static field writes its table id in that place. The class's
`offset_in_words_to_field` table is empty in an AOT snapshot, so a `Field` object that
was not tree-shaken is the only record of a field's name.
