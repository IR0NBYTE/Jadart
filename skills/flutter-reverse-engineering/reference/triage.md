# Triage: an unknown app, from container to a map

Goal of the first pass: decide whether jadart can read the build, whether it is
obfuscated, which Dart/Flutter release it is, and what the app is made of, before you read
a single function. Everything here runs on the committed test app; set a shorthand:

```
F=tests/fixtures/clean/lib/arm64-v8a/libapp.so
```

## Find the code inside the container

`jadart` opens the container for you and reads the library in place; nothing is unpacked
to disk. Give it any of:

- an **APK** (Android), an **IPA** (iOS), an **AAB**, or a split bundle (**XAPK**, APKM,
  APKS): jadart reaches `lib/<abi>/libapp.so`, or the iOS `App`, inside;
- a directory that was unzipped already;
- a bare `libapp.so`, or an iOS `App.framework/App` binary.

On Android the Dart code is `lib/<abi>/libapp.so`; `lib/<abi>/libflutter.so` beside it is
the engine, the same for every app. On iOS it is `Frameworks/App.framework/App`, with
`Flutter.framework/Flutter` the engine. An IPA taken from the App Store is FairPlay
encrypted and is refused by name: dump the decrypted binary from a device first.

A universal Mach-O is read through its arm64 slice (or x86_64 where there is no arm64).
Pick the ABI deliberately: if an APK ships several, jadart reads one `libapp.so`; they are
the same program compiled for different machines.

## `notes`: was somebody here before you

`jadart notes app.apk` lists the names and comments a reader gave this very library, and
exits 1 when there are none. If there are some, start from them: each is a claim, with
what shows it in the comment. How to write your own is in [SKILL.md](../SKILL.md).

## `info`: can it be read, and what is it

```
$ jadart info $F
[vm] snapshot
  kind            kFullAOT
  version_hash    ace654289f5abc240509fc941453ebc5
  epoch           objectheader-3.12  (dart 3.12.2)
  target          arm64/compressed-pointers
  ...
[isolate] snapshot
  ...
  objects         54145
[flutter]
  release         unknown: no libflutter.so beside it
[addresses]
  anchor          _kDartIsolateSnapshotInstructions
  anchor va       0x136a80  (file offset 0x136a80, 1833776 bytes)
  rule            the address jadart prints is this plus the pc_offset
```

- `epoch` and `version_hash` name the Dart release. The snapshot carries a hash of the VM
  source, not a version number, so jadart keys on the hash. An unregistered hash is
  refused with `unknown format epoch` and the command that identifies it: report the hash,
  do not force it.
- `target` is the architecture and pointer model. arm64/compressed is the common Android
  case; iOS is arm64 uncompressed; emulators and desktop are x86_64.
- `[flutter]` names the Flutter release **when the engine is beside the snapshot** (an
  APK, IPA or folder). A bare `libapp.so`, like this fixture, has no engine, so the line
  reads `unknown`. On a real APK it prints, for example, `release 3.44.4 (Dart 3.12.2)`.
- `[addresses]` gives the anchor symbol (`_kDartIsolateSnapshotInstructions`, or
  `_kDartSnapshotText` from Dart 3.13). Every address jadart prints is this plus the
  code's offset, so it lines up with a debugger and a rebased load.

## `verify`: did the parse actually work

A wrong grammar does not crash; it produces a believable, false object graph. `verify`
compares values the snapshot states twice in places written by different code.

```
$ jadart verify $F
libapp.so  objectheader-3.12  arm64/compressed-pointers
Tier A 11/11, Tier B 3/3, 66342 checks. Grammar consistent.
```

Tier A gates are byte-exact; a failure means the grammar is wrong. `-v` prints every gate
and what it checked. If verify passes, trust everything downstream. If it refuses, believe
the refusal over any later output.

## Obfuscated or not

`info` says so directly. On an obfuscated build it adds a `[names]` section with the exact
recipe to bring names back:

```
[names]
  this build is obfuscated. A reference build with names brings back the names
  of library code and the identifiers this app shares with it:
  1. build any app with one of Flutter 3.44.1 to 3.44.9 ...
  2. jadart signatures ref/.../app-release.apk -o reference.sig
  3. jadart export APP -o out --sigs reference.sig
```

The tell under the hood: the obfuscator renames the Dart core and Flutter libraries along
with the app, so on an obfuscated build only about 3% of functions keep a name and
`classes`/`libraries` come back nearly empty of app names. Strings, constants, structure
and the call graph are all intact. When names are gone, switch to
[obfuscated.md](obfuscated.md); do not keep searching by name.

## Map the app against its libraries

`libraries -a` hides `dart:` and `package:flutter` and shows the packages the app actually
pulls in. This is the quickest read of what the app is:

```
$ jadart libraries -a $F
// 21 libraries  (epoch objectheader-3.12, dart 3.12.2)

    4  package:flubench_corpus/main.dart
    2  package:flubench_corpus/constructs.dart
    6  package:vector_math/vector_math_64.dart
    4  package:collection/src/equality.dart
    ...
```

The package that declares `main` is the app's own code (here `flubench_corpus`); the rest
are third-party packages whose source you can often read online to understand recovered
library code. `classes -f <name>` then drills in:

```
$ jadart classes $F -f BenchAccount
class BenchAccount {
  benchWithdraw() { ... }
}
```

Field names mostly do not survive, so a class may list only its methods. That is expected,
not a parse failure.

## Deferred components

An app with deferred imports ships its root unit as `libapp.so` and each deferred unit as
a `libapp.so-N.part.so` beside it. jadart reads the **root** unit: every class and
function **name** is visible, and the code of the root unit is lifted. The code of a
deferred unit is in its part file, which jadart refuses, so its methods are listed with a
note:

```
$ jadart decompile tests/fixtures/deferred/lib/arm64-v8a/libapp.so Vault
class Vault {
  describeDeferred();  // its code is in a deferred unit, not in this file
  withdrawDeferred();  // its code is in a deferred unit, not in this file
}
```

So `classes` and `decompile` show the shape, but `lift` of a deferred-unit function
reports it as not recovered (the code range is not in this file). If you need that code,
you need the part file, which is a separate loading unit the platform fetches at runtime.
