# Changelog

What changed for someone who uses Jadart, newest first.

The version number covers the interface: the commands and their options, the exit codes,
the shape of `--json`, the names exported from the `jadart` package (`header`, `program`,
`verify`, `export`, `decompile`, `strings`, `selectors`, `constants`) and the exceptions
they raise. Everything under `jadart.*` submodules is implementation and may move in a
minor release. Support for a new Dart release is a minor release.

Tier 3 text is not part of the interface. It changes in most releases as more of it is
recovered, so compare two exports only when the same version made both.

## Unreleased

### Added

- Tier 3 reads x86_64: `lift`, `decompile`, `export` and `ffi` print pseudo code for an
  x86_64 build. `diff` and `hook` still read arm64 only (#589).
- `export --dart` and `lift --dart` print text that parses as Dart. It is not a program:
  names stay undeclared and every unknown is still marked.
- `bench/`, an open benchmark that scores a decompiler by running what it prints against
  a CPU. Track A uses generated programs, track B 600 functions of 12 published apps
  (#600).
- Stable Dart 3.14.0 to 3.14.3 is supported (#449).
- `tools/tagwatch.py` reports released Dart tags whose hash is not registered.

### Changed

- The repository has the usual layout: the package, `tests/`, `tools/` and
  `pyproject.toml` are at the root, and the install command is `pip install '.[disasm]'`.
  `pip install ./framework` still works from a checkout. The fixtures moved from
  `flubench/artifacts/` to `tests/fixtures/`.
- `export` into a directory that already holds an export needs `--replace`, and a second
  export no longer leaves files of the first (#595).
- A call into the runtime prints as `runtime_0x470(...)`, named by its entry (#578).
- A tail call prints as a call that returns its result, not as `goto Name;` (#588).
- A runtime call that never returns prints as a throw (#594).
- Tier 3 takes about 9% less CPU than 1.5.0 and prints the same (#596).
- `lift` of one function takes about 36% fewer CPU cycles and prints the same (#656).
- `lift`, `disasm`, `xrefs` and `diff` exit with 2 on a build they do not read, as every
  other command does. They exited with 1 (#657).

### Fixed

- The same binary prints the same text in every run (#596).
- `jadart serve` always stops when asked.
- `disasm` and `lift` find a VM stub by the name `functions` prints (#585).
- More calls list their arguments: calls through the dispatch table, calls that pass the
  caller's own arguments on, and calls through a register (#571, #573, #583).
- Values carried around loops and across `goto` are named in more places, and a value
  one path does not justify is no longer printed (#572, #574, #575, #582, #584, #590,
  #593).
- Reads through the stack and frame pointers are followed only where their position is
  known (#579, #580, #581).
- An object allocated in line is named as `new` of its class (#576, #577).
- `summary.txt` of an `export --dart` says how much of the tree is kept as text (#602).
- `tools/bench.py --check` no longer fails on machine load (#603).
- A read of a frame slot after two nested loops shows the outer loop's value where the
  CPU holds it, not the inner loop's (#572).
- x86_64: `lea` of a number into a 32 bit register is not sign extended to 64 bits.
- Without capstone, the first refused `lift` is no longer held in memory for as long as
  the process runs (#657).

## 1.5.0 - 2026-12-15

### Added

- `jadart serve` keeps one binary loaded, and `--server` or `JADART_SERVER` sends a
  command to it (#352).
- `jadart diff OLD NEW` reports what changed between two builds of an app (#445).
- `jadart behavior` lists what an app reaches for: network, files, crypto, platform
  channels (#447).
- x86_64 builds answer `disasm`, `functions`, `xrefs`, `behavior` and `decompile` up to
  tier 2 (#448).
- The call graph around a function and the blocks of one function, as graphs (#446).
- `lift -j` lists what each body calls and which strings it uses (#444).
- `xrefs pool OFFSET` says what any pool slot holds (#443).
- `constants FILE OFFSET` prints the one const list at that pool offset.
- The Dart 3.14 beta shipped with Flutter 3.50.0 beta is read, Android arm64 only (#449).
- `docs/whats-coming.md`: three Dart SDK changes that will need work (#450).

### Changed

- `export` writes every piece of code, closures and field initializers included, and
  runs one process per CPU up to 8. `jadart.export()` has `max_methods=None` and
  `jobs=1`.
- The VM snapshot is read, so more stubs and classes have names.
- `-j` prints one compact line when stdout is not a terminal.
- `xrefs` prints the name of the referring function.
- `lift` and `disasm` asked by address print the name `functions` gives the range.
- A module snapshot, an arm64e build, a Dart bytecode file and a Windows PE file are
  refused by name (#463).
- A header that counts more objects than the stream can hold raises `AllocError`.
- `functions -f NAME` and `xrefs function NAME` build the call graph for that name only
  (#353).
- A pool slot that holds a const instance or a double prints its value (#362, #363).

### Fixed

- `export` no longer stops when the process runs out of file descriptors.
- Many tier 3 bodies: names where registers stood, `u<` for unsigned compares, 32-bit
  compares of references and small values (#415 to #418).

## 1.4.0 - 2026-11-12

### Added

- Dart 3.13 is supported (#254).
- Field names in more places: on an object the function allocated, on a value a cast
  let through, and in methods of a patch class (#7, #240).
- Incoming arguments are named, and the first line of a function lists the ones its
  body reads: `name(a1) {` (#255).
- `jadart.decompile()` and the JSON of `lift` gain `params`.

### Changed

- A 32-bit result prints `.toUnsigned(32)`.
- A snapshot kind other than full AOT is refused. `info --lenient` prints `?1` to `?3`
  for a kind it cannot be sure of.
- `check.sh` runs the suite with capstone blocked, as CI does (#277).

## 1.3.0 - 2026-10-29

### Changed

- Every name and literal is printed escaped, and a name longer than 200 characters is
  cut with its real length stated.
- `export` never writes over a file: a library or asset whose path is taken gets `~N`
  before its extension.
- Exit code 3 means a bug in Jadart, and three cases no longer use it. `signatures -o`
  to a path it cannot write exits 2, an `export` path collision is resolved, and a
  function nested too deeply to structure prints its instructions.
- Three malformed inputs that used to parse are refused with exit code 2: an oversized
  features string, a stripped binary with three or more snapshot magics, and a
  container whose tables run past the end of the file.
- `xrefs` counts the matching entries that no code loads directly.
- Tier 3 bodies read differently nearly everywhere: a value a call may have changed is
  no longer printed as if it were still known.

### Added

- `tools/pbfuzz.py`, which runs printed bodies of real functions against an emulated
  CPU (#187, #197).

## 1.2.0 - 2026-10-03

### Added

- `jadart symbols`: names at their virtual addresses, for other tools.
- `jadart hook`: a Frida script on the right address that reads the right registers.
- `xrefs` takes the kind of thing to look for (#22).
- Exit code 3 for a bug in Jadart, where it used to exit 2 as if the input were bad.
- The skill in `skills/flutter-reverse-engineering/`.

### Changed

- Every printed address is a virtual address, and a range with no name is `sub_0x<va>`.
- An APK or IPA is read in place. Nothing is written to disk, and a member is inflated
  under a size bound (#18).
- `--json` names a container's member in `"file"`.
- `verify` prints two lines when every gate passes; `-v` prints the table.
- A selector name that rested on a tied vote is no longer printed.
- From Python, a path that does not exist raises `InputError`.
- `functions` is about twice as fast (#17).

## 1.1.0 - 2026-09-06

### Added

- Field names, where the snapshot still carries them, with three gates that check their
  offsets.
- Const lists print their elements.
- `JadartError`, the base of every exception the package raises.

### Fixed

- `jadart.decompile()` printed a receiver for functions that have none.
- Exceptions that were not `JadartError` escaped the library.
- The package did not import on Python 3.9.
- A change of width printed as a value it does not produce.
- State cached for one target was used for another.

## 1.0.0 - 2026-08-17

First release with a stable interface.

- `jadart ffi`: the native boundary of an app, from the object pool.
- The gates pass on `libapp.so` from published apps, not only on the test app.
- `LibraryPrefix` clusters are read, which every app with a deferred import has.
- The snapshot kind was reported wrong for every file.
- Tier 3: a call no longer leaves behind values it destroyed, and a `goto` target no
  longer reads a value from a path that did not reach it.

## Before 1.0.0

Development releases. The history is in the git log.
