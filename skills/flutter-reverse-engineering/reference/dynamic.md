# Closing static gaps: `symbols`, `hook`, and other tools

Static reading recovers the code, the strings, the constants and the call graph. It does
not recover runtime values: an argument list jadart could not read (`f(...)`), a host
assembled from parts, which override a virtual `dispatch(...)` actually takes, the content
of a platform-channel reply. Those gaps close at run time, on a build and a device you are
authorised to run. jadart does not run the app; it hands the right addresses and a logging
script to the tools that do.

```
F=tests/fixtures/clean/lib/arm64-v8a/libapp.so
```

## `symbols`: addresses for IDA, Ghidra, radare2

```
$ jadart symbols $F -f benchWithdraw
// 8194 code ranges, 6934 named
// va = 0x136a80 (_kDartIsolateSnapshotInstructions) + pc_offset; file offset = ...
va           file_off      size  entry  name
0x1eebac     0x1eebac        36         BenchAccount.benchWithdraw
```

Every code range gets its virtual address, file offset, size and name. `--format` writes a
script that names them all inside another tool, and ignores `-f`/`--named`/`-n`:

```
jadart symbols $F --format r2 > a.r2        # radare2
jadart symbols $F --format ghidra > a.py    # Ghidra (pyghidra)
jadart symbols $F --format ida > a.py       # IDA
```

```
r2 -i a.r2 libapp.so
pyghidraRun -H proj p -import libapp.so -postScript a.py
idat -A -S"a.py --exit" libapp.so
```

Two things make these safe to paste into a disassembler:

- Every offset is relative to the exported instructions anchor
  (`_kDartIsolateSnapshotInstructions`, or `_kDartSnapshotText` from Dart 3.13), so a
  rebased load still lines up. `jadart info` prints the anchor.
- A script checks the image size and the bytes of three functions and applies **nothing**
  to a binary it was not built for, so you cannot silently misname the wrong file.

A function with a monomorphic entry gets a second label where calls land; its range still
starts at the class-check entry. Names are reduced to `[A-Za-z0-9_]` plus the address,
with the full Dart name carried in a comment.

## `hook`: a Frida logging script on the right address

```
$ jadart hook $F benchWithdraw | head
// Jadart 1.5.0 Frida hooks: 1 function(s) in ... Dart 3.12.2 (objectheader-3.12), arm64.
// Run: frida -U -f <package> -l <this file>  (Frida 16.7 or later, or 17)
// The hooks only log. Each one is placed at the address calls land on ...
const MODULE = 'libapp.so';  // the engine's default; an app can rename it in its manifest
const STACK_SLOTS = 4;       // Dart stack words shown on entry; [x15+0] is the LAST stack argument
const SHOW_DOUBLES = true;   // d0-d5, where unboxed double arguments arrive ...
```

```
jadart hook app.apk Vault.unlock > hook.js
frida -U -f com.example.app -l hook.js
```

- **Android arm64 only.** It waits for `libapp.so`, checks the bytes, and attaches where
  calls actually land. A refusal for another target is about the target, not the app.
- It reads arguments from where that Dart release passes them: the argument registers
  (`x1, x2, x3, x5, x6, x7` from Dart 3.4 for most functions) or the Dart stack (before
  that, and for closures). This is exactly the ambiguity static reading leaves, and the
  hook logs the real values.
- **It only logs. It changes nothing in the process.** Use it to observe the argument a
  `(...)` hid, the value a `?` could not resolve, or which function a virtual call
  reached; then go back to the static reading with the fact in hand. Hook one function or
  a few you reasoned your way to, named as `functions`/`symbols` print them; `--all` hooks
  every match of an ambiguous name.

## When you need the native side

A platform channel's native handler and any `dart:ffi` target live outside `libapp.so` --
in `classes.dex`, the app's own `.so`, or the Mach-O. `jadart ffi` names the shared
objects the pool mentions and the lines where symbol names appear; take those names and
addresses to a native-code tool. Keep the boundary clear in a report: what crosses the
channel, versus what the native code then does with it.

## Scope

These are observation tools for a build you are authorised to run and analyse. Logging
calls and reading arguments to understand and document behaviour is in scope; using the
same access to tamper with another party's app, bypass its protections in the field, or
evade its defences is not. Report what you observed and the command that observed it.
