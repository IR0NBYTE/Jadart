<h1 align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/logo/jadart-logo-dark.png"><img src="docs/logo/jadart-logo.png" alt="Jadart" width="600"></picture></h1>

[![tests][ci-badge]][ci]
[![licence: MIT](https://img.shields.io/badge/licence-MIT-blue.svg)](LICENSE)
[![python: 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](#install)

[ci-badge]: https://github.com/IR0NBYTE/Jadart/actions/workflows/tests.yml/badge.svg
[ci]: https://github.com/IR0NBYTE/Jadart/actions/workflows/tests.yml

Jadart is a decompiler for Flutter apps. It reads the Dart AOT snapshot inside an APK, an
IPA or a bare `libapp.so` and prints the class tree, each function as pseudo-Dart, the
strings, the constants and the call graph. It is a command line tool written in Python,
and it runs offline.

## Example

This method is in the test app the repository ships
([constructs.dart](tests/fixtures/app/lib/constructs.dart)):

```dart
bool benchWithdraw(int amount) {
  if (amount > balance) return false;
  balance -= amount;
  return true;
}
```

Jadart reads it back from the compiled library:

```
$ jadart lift tests/fixtures/clean/lib/arm64-v8a/libapp.so benchWithdraw
// benchWithdraw(a1)  0x1eebac  (36 bytes)
  if (a1 > this.field_0x8) {
    return false;
  } else {
    this.field_0x8 -= a1;
    return true;
  }
```

The branch, the comparison, the assignment and the two constants are recovered. The names
`amount` and `balance` are not in the binary, so the output has `a1`, the value that
arrived in the second argument register, and `field_0x8`, the field at offset 8.
[docs/output.md](docs/output.md) explains every such spelling.

## Install

Python 3.9 or newer.

```bash
git clone https://github.com/IR0NBYTE/Jadart.git
cd Jadart
python3 -m pip install '.[disasm]'
```

`[disasm]` adds [capstone](https://www.capstone-engine.org/), which every command that
reads machine code needs. Without it `info`, `classes`, `libraries`, `strings` and
`verify` still work. Jadart is not on PyPI.

This installs the `main` branch. For the last release, run `git checkout v1.6.0` before
the install; the [changelog](CHANGELOG.md) says what each one changed. Releases up to
1.5.0 install with `pip install './framework[disasm]'`, a command that still works here.

## Quick start

The test app is committed as a compiled library, so these run as written from the
repository root:

```bash
F=tests/fixtures/clean/lib/arm64-v8a/libapp.so
jadart info $F                               # Dart release, target, object counts
jadart classes $F -f BenchAccount            # classes and their members
jadart lift $F benchWithdraw                 # one function as pseudo-Dart
jadart xrefs $F string str_literal_compare   # the code that uses a string
jadart export $F -o out/                     # the whole app as a folder of files
```

On your own app, give the APK or IPA in place of the library: `jadart export app.apk -o
out/`. The output of `export` is one `.dart` file per library under `out/sources/`, the
Flutter assets, and text files with the strings, the constants and a summary of what was
recovered.

## Commands

| command | prints |
|---|---|
| `info` | the Dart and Flutter release, the target and the object counts |
| `export` | the whole app as a folder: sources, assets, strings, constants |
| `classes`, `libraries` | the class tree, and the libraries the app was built from |
| `functions` | every function, with its address, size and callers, or those that use a text |
| `lift`, `decompile` | one function, or one class, as pseudo-Dart |
| `context` | one function with its callers, its closures and what it calls, in one answer |
| `disasm` | one function as annotated machine code |
| `strings`, `constants` | the string pool and the constant lists |
| `selectors` | the names recovered for virtual calls, and what one can land on |
| `xrefs` | what uses a string, a pool entry, a function or a static; the call graph |
| `ffi` | where the app calls into native libraries |
| `behavior` | network, crypto and file use, by caller |
| `rename`, `note`, `notes` | names and comments of your own, in every output from then on |
| `diff` | what changed between two builds of one app |
| `symbols` | names and addresses as an IDA, Ghidra or radare2 script |
| `hook` | a Frida script that logs calls to a function |
| `signatures` | a library of names from reference builds, for obfuscated apps |
| `verify` | the checks that the snapshot was parsed correctly |
| `serve` | keeps one binary loaded so later commands answer quickly |
| `mcp` | the same answers for an agent, over the Model Context Protocol |

`-j` prints JSON from any command, and `--budget N` cuts a long answer to N characters
with the command for the rest. Exit code is `0` on success, `1` when nothing in the
binary matched what you asked for or an acceptance gate failed, `2` when the input will
not parse or the command line is wrong, `3` when jadart itself has a bug, which is never
your file's fault, and `130` when interrupted. [docs/usage.md](docs/usage.md) describes
each command.

## What it supports

| input | status |
|---|---|
| Android arm64 | every command |
| x86_64 (emulator, Linux desktop) | every command but `diff` and `hook` |
| iOS and macOS arm64 | every command but `hook` |
| Android arm32 | everything up to structured machine code; no pseudo-Dart |
| Windows, riscv, ia32, arm64e | refused, with the reason |

Dart 2.13.0 to 3.14.5 are read: every Dart release Flutter stable has shipped since
Flutter 2.2.0 has an entry, and so have the Dart 3.15 betas of Flutter's beta channel.
Dart 2.13 to 2.17 are read up to structured machine code, with no pseudo-Dart, and
so is Dart 2.18 on x86_64. A build from a Dart release that is not registered is
refused with its version hash and the command that identifies it.
[docs/support.md](docs/support.md) has the full table and what each entry was tested on.

## Limits

- **The output is not the original source.** Names of local variables and parameters are
  not in a release build, and most field names are not either. Types are mostly absent.
- **It reads like low level code.** A value the lifter cannot name prints as the register
  that holds it, an instruction it does not model prints as assembly, and some loops come
  out with `goto`. About one function in twenty of the test app has a `goto`.
- **Nothing is guessed.** An argument list that could not be read prints `(...)`, an
  unknown value prints `?`, and a virtual call whose name is not in the binary prints
  `sel_0x...`. The output is therefore less complete than a guess would be.
- **Obfuscated builds keep their strings and lose their names.** `--obfuscate` renames
  the app and the libraries it uses. `--sigs` brings library names back from a reference
  build, and the identifiers the app shares with it: class and argument names. A name
  only the app uses cannot be recovered.
- **A large app takes minutes to export.** `export` took one to six minutes on each of
  the 12 apps of the benchmark. The first command on a binary parses it: about a second
  on the test app, up to ten on an 18 MB library. It keeps its tables under
  `~/.cache/jadart`, so a later one takes a second or two there. `jadart serve` keeps a
  binary loaded between commands. On Linux one command builds an optional
  [native engine](docs/usage.md#a-faster-export-the-native-engine) that exports an arm64
  app to the same files in less than half the time. See
  [docs/performance.md](docs/performance.md).
- **There is no graphical interface.**

## How it is checked

`jadart verify` compares values the snapshot states twice, so a wrong parse is reported
as a failure. The lifter is checked by running what it prints against an emulated CPU.
[docs/correctness.md](docs/correctness.md) lists the checks and what they do not cover.

`bench/` scores the printed text of real functions against the CPU. The benchmark is made
by Jadart's authors, and one of its two tracks favours Jadart by construction: read
[bench/RESULTS.md](bench/RESULTS.md) before quoting a number from it.

## Documentation

| page | answers |
|---|---|
| [usage](docs/usage.md) | how do I use each command? |
| [output](docs/output.md) | what does this line of output mean? |
| [support](docs/support.md) | will it read my binary? |
| [how it works](docs/how-it-works.md) | what a Flutter app holds, and how it is read |
| [snapshot format](docs/snapshot-format.md) | the format, by Dart release |
| [correctness](docs/correctness.md) | how do I know the output is right? |
| [performance](docs/performance.md) | how long does it take? |
| [what's coming](docs/whats-coming.md) | Dart SDK changes it does not read yet |
| [architecture](docs/dev/architecture.md) | where is the code for each stage? |
| [new Dart release](docs/dev/new-dart-version.md) | how do I add a release or a target? |
| [developer tools](docs/dev/tools.md) | what do the scripts in `tools/` do? |
| [benchmark](bench/README.md) | its rules and its results |
| [changelog](CHANGELOG.md) | what changed in each release |

[skills/flutter-reverse-engineering/SKILL.md](skills/flutter-reverse-engineering/SKILL.md)
is an instruction file for coding agents that run Jadart from a shell. It holds the rules
for reading the output, how to report a gap in it, and a map from a question to the
command that answers it. The files in `reference/` beside it are loaded as a task needs
them: a whole app from start to finish, a first pass, tier 3 output, tracing one question,
a security review, obfuscated builds, two builds compared, dynamic tools and scripting.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security reports go through a private advisory:
see [SECURITY.md](SECURITY.md).

## Licence

MIT, see [LICENSE](LICENSE). Part of the snapshot grammar is ported from BSD licensed
code: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
