# What Jadart reads

A target is a Dart release, an architecture and a pointer model together. The pointer
model is a build flag: the arm64 and arm32 builds of one app carry the same version hash
and need different grammars. `jadart --version` prints every release and the targets it
is read on.

## Platforms

| target | container | pointers | status |
|---|---|---|---|
| Android arm64 | ELF64 | compressed | every command |
| x86_64 (emulator, Linux desktop) | ELF64 | compressed | all but `diff`, `hook` |
| iOS, macOS arm64 | Mach-O 64 | uncompressed | all but `hook` |
| Android arm32 (`armeabi-v7a`) | ELF32 | uncompressed | tiers 0 to 2; `lift` refuses |
| riscv32, riscv64, ia32 | | | refused by name |
| arm64e (iOS, macOS) | Mach-O 64 | | refused by name |
| Windows x64 (`app.so`) | PE | | refused by name |
| module snapshot, Dart bytecode | | | refused by name |

The last three rows are inputs [whats-coming.md](whats-coming.md) describes.

**x86_64.** Read at every tier. It was built and checked on one release, Dart 3.12.0;
other releases decode by what the SDK source says and not by a binary. `diff` and `hook`
are written for arm64 and refuse it. The call graph counts a call through the dispatch
table as indirect there, where on arm64 it names the table row.

**arm32.** `disasm`, `functions`, `xrefs` and `decompile -t 1` and `-t 2` work. `lift`
and `decompile -t 3` refuse: a Dart `int` is 64 bits and lives in a pair of registers
there, and the lifted output does not yet agree with the test app's source. Everything
read from the snapshot (classes, libraries, strings, selectors) works.

**iOS.** An `App.framework/App` binary or an IPA. For Dart 3.13 and 3.14 the evidence is
builds made here, not an app from a store: see below. A universal binary is read
through its arm64 slice, or its x86_64 slice where it has no arm64 one. An IPA taken
from the App Store is encrypted with FairPlay and is refused with those words: dump
the decrypted binary from a device the app is installed on, and give Jadart that.

## Dart releases

Dart 2.13.0 to 3.14.5 are read, which is every Dart a Flutter stable release from 2.2.0
on has shipped: twenty-seven format entries, each tested on a real binary.
`jadart --version` names the stable releases behind each entry. Two more entries read
the Dart 3.15 betas that Flutter's beta channel pins.

- Dart 2.13 (Flutter 2.2) has one entry, 2.13.0 to 2.13.4, read as far as 2.14:
  tier 1, tier 2 and the snapshot commands, with tier 3 refused for the same reasons.
  Its header states no count of Code to hold the read to, so `verify` skips that one
  gate (G8) and says so. It is tested on three published Android arm64 apps and on
  36 builds `tools/engine_corpus.py` makes with the `gen_snapshot` of Flutter 2.2.0
  and 2.2.3 for Android arm, arm64 and x86_64, twelve with `--obfuscate` and six
  with `--dwarf-stack-traces`. All pass every other Tier A gate, and the 18 plain
  builds read as their source declares. A `LinkedHashMap` cluster, which no build
  or app here has, is refused: its fill is not written.
- Dart 2.14 (Flutter 2.5) has one entry, 2.14.0 to 2.14.4, read as far as 2.15:
  tier 1, tier 2 and the snapshot commands, with tier 3 refused for the same reasons.
  Its Android arm64 and x86_64 builds have full-width pointers. It is tested on four
  published Android arm64 apps and on 36 builds `tools/engine_corpus.py` makes with
  the `gen_snapshot` of Flutter 2.5.0 and 2.5.3 for Android arm, arm64 and x86_64,
  twelve with `--obfuscate` and six with `--dwarf-stack-traces`. All pass every
  Tier A gate, and the 18 plain builds read as their source declares. A build with
  compressed pointers, which no Flutter release made, is refused.
- Dart 2.15 (Flutter 2.8) has one entry, 2.15.0 and 2.15.1, read as far as 2.16:
  tier 1, tier 2 and the snapshot commands, with tier 3 refused for the same reasons.
  It has no instructions table, and jadart builds one from what each `Code` writes.
  No published app was at hand, so it rests on builds alone: 33 that
  `tools/engine_corpus.py` makes with the `gen_snapshot` of Flutter 2.8.0 and 2.8.1
  for Android arm, arm64 and x86_64, twelve with `--obfuscate` and three with
  `--dwarf-stack-traces`, which is what leaves `Code` objects out. All pass every
  Tier A gate, and the 18 plain builds read as their source declares. A build
  without `use_bare_instructions` is refused, and so is a 64-bit one with
  uncompressed pointers.
- Dart 2.16 (Flutter 2.10) has one entry, 2.16.0 to 2.16.2, read with the grammar of
  2.17 and as far: tier 1, tier 2 and the snapshot commands, with tier 3 refused for
  the same reasons. It is tested on two published Android arm64 apps and on 30 builds
  `tools/engine_corpus.py` makes with the `gen_snapshot` of Flutter 2.10.0 and 2.10.5
  for Android arm, arm64 and x86_64, twelve of them with `--obfuscate`. All pass every
  Tier A gate, and the 18 plain builds read as their source declares. A 64-bit build
  with uncompressed pointers is refused.
- Dart 2.17 (Flutter 3.0) has one entry, 2.17.0 to 2.17.7, read at
  tier 1, tier 2 and every command that reads the snapshot. Tier 3 is refused with the
  reason: the class id is where 2.18 keeps it, and an async function is compiled into a
  closure and a state machine, which the lifter does not read. It is tested on two
  published Android arm64 apps and on 30 builds `tools/engine_corpus.py` makes with
  the `gen_snapshot` of Flutter 3.0.0 and 3.0.5 for Android arm, arm64 and x86_64,
  twelve of them with `--obfuscate`. All pass every Tier A gate, and the 18 plain builds
  read as their source declares. A 64-bit build with uncompressed pointers is refused.
- Dart 2.18 (Flutter 3.3) has two entries, 2.18.0 to 2.18.5 and 2.18.6 to 2.18.7. They
  are read at every tier on arm64, and at tier 1 and tier 2 and by every command that
  reads the snapshot on x86_64 and arm. Tier 3 on x86_64 is refused with the reason:
  2.18 keeps the class id in bits 16 to 31 of an object's header and loads it with a
  two byte read, and on x86_64 the lifter reads class ids and allocations as 2.19 and
  later write them. On arm64 the class id load of 2.18 is read as such where a call or
  a type check uses it, and anywhere else it prints as the two byte field it is,
  `x.field2_0x2`. They are tested on five published Android
  apps, four arm64 and one x86_64, and on 30 builds `tools/engine_corpus.py` makes with
  the `gen_snapshot` of Flutter 3.3.0 and 3.3.10 for Android arm, arm64 and x86_64,
  twelve of them with `--obfuscate`. All pass every Tier A gate, and the 18 plain builds
  read as their source declares. Tier 3 on arm64 is tested on two of those builds and
  one published app: `tools/cfgcheck.py` finds no violation in their 1950, 1944 and
  20327 functions, and `tools/fncheck.py` agrees with the emulated CPU in 25608 runs
  and disagrees in 14, in 5 functions, each on text the lifter prints for the same
  instructions of any release. A 64-bit build with uncompressed pointers, which an
  iOS app is, is refused: none has been through the gates.

- Thirteen are also tested on a 32-bit build: 2.19.6, 3.0.6, 3.1.5, 3.2.6, 3.3.4, 3.4.4,
  3.5.4, 3.6.2, 3.7.2, 3.9.2, 3.10.9, 3.11.5 and 3.12.2.
- 3.13 and 3.14 are each tested on one Android arm64 app, and on 58 builds of small Dart
  programs, some with `--obfuscate`, which all pass every Tier A gate: 36 by the
  `gen_snapshot` of Flutter 3.47.9 and 3.50.4 for Android arm, arm64 and x86_64, and 22
  by that of the Dart 3.13.7 and 3.14.4 SDKs for linux arm and arm64, the arm64 ones as
  ELF and as Mach-O dylibs. No iOS app built by Xcode has been read for these two
  releases.
- The 3.14 entry covers stable 3.14.0 to 3.14.5 and the beta 3.14.0-315.3.beta, which all
  carry one hash.
- The 3.15 betas, 3.15.0-118.1.beta (Flutter 3.51.0-0.1.pre to 0.3.pre) and
  3.15.0-235.1.beta and 235.2.beta (Flutter 3.52.0-0.1.pre and 0.2.pre), are tested on
  78 builds of small Dart programs, some with `--obfuscate`, which all pass every Tier A
  gate: 60 by the `gen_snapshot` of Flutter 3.51.0-0.3.pre and 3.52.0-0.2.pre for
  Android arm, arm64 and x86_64, and 18 by that of the two Dart SDKs for linux arm64,
  as ELF and as Mach-O dylibs. No published app and no build made by `flutter build`
  or Xcode has been read. Stable 3.15 is not out: if its hash differs it is refused
  until it is registered.
- Three entries were registered from beta builds: 2.19.0-444.2.beta, 3.3.0-174.2.beta
  and 3.14. A Flutter beta pins a Dart build of its own, and an app published from it
  carries that hash. The first of them is also the hash of stable 2.19.0, the Dart of
  Flutter 3.7.0.

The rule for a new release is three independently built binaries, one of them an
`--obfuscate` build ([dev/new-dart-version.md](dev/new-dart-version.md)).

Every entry meets it on small programs built by its own compilers. For one Flutter
release of each entry, 23 releases from 3.7.0 to 3.52.0-0.2.pre, `tools/engine_corpus.py`
compiled three Dart programs, two of them a second time with `--obfuscate`, with that
release's `gen_snapshot` for Android arm, arm64 and x86_64: 345 builds, and every Tier A
gate passes on each. The 207 that are not obfuscated are also held to their source:
every function's kind, static or not and `async` or `sync*`, every closure's
parameters, the abstract, implemented and const flags of every class, the static bit
of every top-level field, and the string literals in the pool read as the source
declares, on every entry and all three targets.

These are programs of some sixty lines that use `dart:ui`. They are not Flutter apps
and not apps from a store: no widget tree, no plugin, no deferred component and no
`flutter build` is behind them. Counting only apps, these entries rest on less than
the rule:

- one app: 2.19.0-444.2.beta, 3.0.1, 3.3.0-174.2.beta, 3.13.0 and 3.14;
- at most two: 3.0.6, 3.1.5 and 3.8.1;
- none: the two 3.15 betas;
- an `--obfuscate` build of an app has been tested for 3.12.0 (x86_64) and 3.12.2
  (arm64) only.

One format entry usually covers a whole minor line, but not always: 3.12.0 and 3.12.2
have different hashes, and so do 3.0.0 and 3.0.7. Jadart keys on the hash, never on the
version number.

## What is refused

Jadart stops with exit code 2 and a message instead of parsing with a grammar that might
be wrong. A wrong grammar does not crash: it produces a plausible object graph that is
false.

- A version hash that is not registered: `unknown format epoch`. The message names the
  release where the hash is that of a released Dart tag, says when it is newer than
  every release read or older than all of them (Dart 2.7 to 2.12, a Flutter from
  before 2.2.0, which some published apps still are), and otherwise prints the
  `tools/sdk_source.py --identify` command that places it.
- A registered release on a target with no grammar: `UnsupportedTarget`, naming the
  target.
- Tier 3 on Dart 2.13 to 2.17, and on Dart 2.18 for x86_64: `UnsupportedArch`, with
  what is not proven for it.
  `disasm`, `decompile -t 2` and the snapshot commands read the file.
- A registered release whose grammar is not tested yet: `identified but has no validated
  cluster grammar`.
- A library that exports both snapshot layouts: no engine loads the two together.
- A truncated or corrupt snapshot: a typed error, never a traceback.
- A file that is not a Flutter binary.

`info --lenient` tries an unknown version hash with the nearest grammar. It does not
override the other refusals: a known release on a pointer model with no grammar would be
read with a grammar known to be wrong.

In a sample of 48 published apps, one was built from a Dart revision that is neither a
stable nor a beta tag. Such a build is refused until someone identifies it.

## Limits of the output

- Names of locals and parameters are not in a release build. Most field names are not
  either: a field keeps its name only when the compiler kept its `Field` object, which on
  the test app is 245 instance fields. On that app 15% of the field reads off `this`
  print a name.
- A name is attached to a field only where the class of the object is stated in the
  binary. Guessing the class from the offset is not done.
- `--obfuscate` removes the app's names and the library names. Strings, constants,
  structure and the direct calls are unchanged. On an obfuscated build virtual calls get
  almost no names, because naming a selector needs class names to agree on it. Which
  virtual calls may land on a function is not known there for most of them. The output
  says so, with how many calls can at the most.
- A default release build moves names into the ELF symbol table
  (`dwarf_stack_traces_mode`). Jadart reads them from a library that still has its symbol
  table; a stripped one has lost them.
- `export` and `decompile` cut a function of more than 4,000 instructions and mark it
  `TRUNCATED`. `lift` and `disasm` print the one function they are asked for whole.
- Of an app with deferred components the root `libapp.so` is read: every class and
  function name, and the code of the root unit. A function of a deferred unit is
  listed with a note that its code is elsewhere. The unit files themselves
  (`libapp.so-2.part.so`) are refused by name, so their code and constants are not
  read.
- There is no graphical interface.
