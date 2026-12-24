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

Dart 2.19.0 to 3.14.5 are read, which is every Dart a Flutter stable release from 3.7.0
on has shipped: twenty format entries, each tested on a real binary. `jadart --version`
names the stable releases behind each entry. Two more entries read the Dart 3.15 betas
that Flutter's beta channel pins.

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
  every release read or older than all of them (Dart 2.7 to 2.18, a Flutter from
  before 3.7.0, which many published apps still are), and otherwise prints the
  `tools/sdk_source.py --identify` command that places it.
- A registered release on a target with no grammar: `UnsupportedTarget`, naming the
  target.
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
  structure and the call graph are unchanged. On an obfuscated build virtual calls get
  almost no names, because naming a selector needs class names to agree on it.
- A default release build moves names into the ELF symbol table
  (`dwarf_stack_traces_mode`). Jadart reads them from a library that still has its symbol
  table; a stripped one has lost them.
- A function of more than 4,000 instructions is cut and marked `TRUNCATED`.
- Deferred components (split snapshots) are not read.
- There is no graphical interface.
