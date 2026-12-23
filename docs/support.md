# Platform and version support, in detail

Moved out of the README. The summary table lives there; this is the reasoning behind it,
including what "supported" is allowed to mean and where each target stops.

## Platform and version support

A target is a `(format epoch, architecture, pointer model)` triple, not just a version.
Pointer model is a build flag: `Deserializer::ReadCluster` gates on
`#if !defined(DART_COMPRESSED_POINTERS)` (app_snapshot.cc:9391) and routes String,
PcDescriptors, CodeSourceMap and CompressedStackMaps through a different cluster whose
payload lives in the data image rather than the stream. The arm64, x64 and arm32 builds of
one app all carry the same version hash, and one of them needs a different grammar.

| target | container | pointers | status |
|--------|-----------|----------|--------|
| Android arm64 | ELF64 | compressed | supported, every applicable Tier-A gate (9 to 11 of the 12, by target) |
| x86_64 (emulator, desktop) | ELF64 | compressed | supported, every applicable Tier-A gate (9 to 11 of the 12, by target). Every tier reads it; `diff` and `hook` refuse: see below |
| iOS / macOS arm64 | Mach-O 64 | uncompressed | supported, every applicable Tier-A gate (9 to 11 of the 12, by target) |
| Android arm32 (`armeabi-v7a`) | ELF32 | uncompressed | supported, every applicable Tier-A gate (9 to 11 of the 12, by target). Tiers 1 and 2 decode; Tier 3 refuses: see below |
| riscv32, riscv64, ia32 | n/a | n/a | recognised in the features string, refused by name |
| arm64e (iOS, macOS) | Mach-O 64 | n/a | features token or cpusubtype, refused by name |
| Windows x64 (`app.so`) | PE | n/a | `MZ` at offset 0, refused by name |
| module snapshot (modular AOT) | Mach-O 64 | n/a | its header, refused by name |
| Dart bytecode (dynamic modules) | own | n/a | its magic, refused by name |

The last four are the inputs [whats-coming.md](whats-coming.md) describes. Each is refused
with `NotReadYet`, which says what the file is and points at that page.

x64 shares a grammar key with arm64, which is why the snapshot layer parsed x86_64 with no
changes. That makes architecture-independence a demonstration rather than a claim.

**x64 is read at every tier.** On the flubench x64 build (Flutter 3.44.0, Dart 3.12.0)
100% of instructions decode, against 99.83% on arm64, every range decodes to its last
byte, and pool loads, stubs and calls are named. Tier 3 rewrites each instruction as the
rows the arm64 lifter reads and lifts those, so `lift`, `ffi`, `decompile` and `export`
work, with `--dart` and `-j` (#589). It is held to the source of the bench app (`semdiff`,
9 of 9) and to the CPU (`irfuzz --x64`, no mismatch). A condition prints `?` where the
flags come from an instruction jadart does not spell, 0.18% of them at Tier 2 against
0.12% on arm64, and an instruction the lifter does not model prints as itself: 989 of
195,454 lines.

Three things to know on x64. `diff` and `hook` refuse it by name, being written for arm64
bytes. The build that was read is one release: others decode and lift by the SDK's word
and not by a binary's. And the call graph counts a call through the dispatch table as
indirect, where on arm64 it says which row. [x86_64-design.md](x86_64-design.md) has the
design, the checks and what stays raw.

**arm32 decodes, and stops where it stops being right.** `disasm`, `functions`, `xrefs` and
`decompile -t 1/-t 2` all work on `armeabi-v7a`: 99.34% of instructions decode across the
thirteen arm32 corpus builds, against 99.83% on arm64. ARM mode, not Thumb, which was
probed rather than assumed: Dart's arm32 backend emits A32 throughout, and the same bytes
decode as coherent Dart one way and as unrelated branches the other.

`lift` and `decompile -t 3` refuse, and the boundary is exactly where the register ROLES
start mattering. `ldr r0, [sl, #0x3c]` reads a canonical object out of the thread; with no
role for r10 it renders as `sl.field_0x3d`, a field access on an untagged pointer with the
tag bias added anyway, and nothing in the output says so. Annotated arm32 needs none of
that model and is honest without it, so the two tiers are gated separately rather than
together. Everything from the snapshot works regardless: classes, libraries, strings,
selectors.

Version coverage, measured. `tools/sdk_source.py` computes the snapshot hash any SDK tag
*would* produce by fetching the 15 `runtime/vm` files that `tools/make_version.py` hashes,
about 2.5 MiB over HTTP, with no clone and no VM build. Predicted and observed hashes have
agreed on every corpus build, so a release can be identified before any binary of it exists.

**Dart 2.19.6 through 3.14.3 are supported**: twenty registered format epochs across
sixteen grammar families, each gated on a real binary. Thirteen are also gated on a 32-bit
build of that release: 2.19.6, 3.0.6, 3.1.5, 3.2.6, 3.3.4, 3.4.4, 3.5.4, 3.6.2, 3.7.2,
3.9.2, 3.10.9, 3.11.5 and 3.12.2. The rest are not. 3.13 and 3.14 are each gated on one
Android arm64 build, so they claim 64-bit compressed pointers and refuse an iOS or arm32
build by name. Three of the twenty were registered from beta builds, because Flutter's
beta channel pins a Dart release of its own and an app published from it carries that hash
for ever.

The rule for a new release is three independently built binaries, one of them an
`--obfuscate` build ([CONTRIBUTING.md](../CONTRIBUTING.md)). These rest on less:

- One binary: 2.19.0-444.2.beta, 3.0.1 and 3.3.0-174.2.beta, on one F-Droid app each, and
  3.13.0 and 3.14, on one Android arm64 build each.
- At most two: 3.0.6, 3.1.5 and 3.8.1.
- An `--obfuscate` build has been through the gates for 3.12.0 (x86_64) and 3.12.2 (arm64)
  only.

A new release still needs the three.

The 3.14 entry, hash `6b959e9909a17b8e29b0663a6d99e646`, covers stable 3.14.0 to 3.14.3
and the beta Flutter 3.50.0-0.4.pre ships, Dart 3.14.0-315.3.beta, which is the build it
was registered from and gated on (`tools/build_corpus.py`). The stable releases were
read, not assumed: the official SDKs for 3.14.0, 3.14.1, 3.14.2 and 3.14.3 each carry
that hash in `gen_snapshot` and write it into the header of an AOT snapshot they
compile. Those desktop snapshots have uncompressed pointers, a target the entry does
not claim, so `info` refuses them by name; no stable 3.14 Android arm64 build has been
through `verify` yet. Its format is 3.13's with one cid inserted:
LocalVarDescriptor became an object of its own at cid 28, so every cid from 28 up is one
higher, and the roots grew from 1,689 to 1,698 (eight more handles, three of them
stubs, and one more class). A Code object's state bits also gained a bit, which moved
the discarded flag; jadart no longer reads that flag, because no supported release
writes a discarded Code into the snapshot. `jadart --version` prints the registry,
oldest first, with the targets each epoch covers.

`tools/tagwatch.py` keeps the list honest. It hashes every stable and beta Dart tag from
2.19.6 up, from a recorded table or from the tag's own source, and exits 1 naming each tag
whose hash is neither registered nor acknowledged in its table with a reason (the older
betas a registered stable release superseded). A Dart release that moves the format is
then a named failure on the day it is tagged, not an UnknownEpoch report from a user.

An epoch usually covers a whole minor line, so one profile serves every 3.11 release. That
is a measurement, not a rule, and it fails in both directions: 3.12.0 and 3.12.2 have
*different* hashes, while 3.1 through 3.3 differ from each other only in the cid table. On
the older lines it is finer still, since 3.0.0 and 3.0.7 diverge. A tool that assumed one
profile per minor version would be wrong about several of them.

"Identified, no grammar" is still a deliberate state for a release nothing has been gated
on, and Jadart says so out loud rather than guessing:

```
jadart: epoch <name> (dart <version>) is identified but has no validated cluster
grammar, so there is nothing to parse it with. Deriving one means working out this
release's per-cluster ReadAlloc deltas and confirming them with `--verify` on a binary
built by that SDK.
```

Reaching back to 2.19 turned up six format changes, and **only one of them alters how many
bytes a cluster reads**. The cluster tag stops being `cid<<1|canonical` in a uint64 and
becomes an object header word at 3.4. `ObjectPool`'s entry byte gains `SnapshotBehaviorBits`
at 3.3, and one release earlier its `EntryType` enum renumbers so `kTaggedObject` moves
from 0 to 1: same layout, same lengths, different meaning. `PatchClass` drops a field from
its serialized range at 3.2, which is declared in `raw_object.h`'s `to_snapshot`, not in the
serializer. `Record` swaps a field-names pointer for a packed shape at 3.0. Diffing the
serializer alone would have reported "no drift" for five of the six.

