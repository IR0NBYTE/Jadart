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

- `python -m jadart.native.build` builds an optional engine that `export` lifts with
  from then on: the lifter's own modules, translated to C++ and compiled. The files are
  the same byte for byte. On 4 CPUs an app of 18 MB takes 36 s where it takes 79 and one
  of 5.1 MB 9 s where it takes 22. An x86_64 library gains a fifth of the time. It takes
  more memory, up to 512 MB beside each process of the export and no more than a quarter
  of the machine's for all of them. It needs Linux, a C++ compiler and two to three
  minutes. An install stays pure Python and builds nothing by itself, and without the
  engine `export` does what it did. After an update it has to be built again: one built
  from another source is not used, and a line on stderr says so. `JADART_NATIVE=0` turns
  it off ([docs/usage.md](docs/usage.md#a-faster-export-the-native-engine)) (#785).
- `jadart mcp app.apk` answers an agent's questions over the Model Context Protocol: for
  an agent without a shell, or one with many questions about one app, which stays loaded.
  Its tools find a word, read a function or a class, follow who uses it, say what a
  virtual call can reach and what the app does, and take any other command line that
  reads the app. An answer is the text the command prints; a long one comes in pages and
  says so in its first line. It opens the apps on its command line and those under
  `--root DIR`, and writes nothing unless `--out DIR` is given (#782).
- `libraries --packages` prints a line for each package, the app's own first.
  `classes -v` and `symbols -v` print the library of each row. `xrefs string TEXT -i`
  does not tell upper from lower case (#782).
- `context FILE FUNCTION` gives in one answer what it takes to explain a function: its
  body, the lines that call it, the closures it makes, the helpers it calls, the lines
  that set its fields, what its virtual calls may reach, and the strings and lists the
  body shows cut. It took an `xrefs` and a `lift` for each of them. An answer has at most
  8,000 characters, or what `--budget N` says, and counts what it has no room for with the
  command that prints it (#788).
- `--budget N` and `--lines A:B` print a part of a long answer in whole lines, and a last
  line with the command that goes on. They are options of `lift`, `decompile`, `disasm`,
  `functions`, `xrefs`, `strings`, `constants`, `classes`, `libraries`, `selectors`, `ffi`
  and `behavior`. With `-j` the document says so in `page` (#788).
- `lift --outline` and `decompile --outline` leave out the lines of a body that only move
  or compute, and number the others (#788).
- `export --index` writes `index.txt`, one line for each function: its address, its file
  and line, its size, who calls it, what it calls, its behaviours and its strings
  (#788).
- `rename FILE TARGET NAME` and `note FILE TARGET TEXT` give a name or a comment of your
  own, and every command prints it from then on. A given name ends in `^`, with `--dart`
  in `$given$`, and a line of yours begins with `//^ `. A target is a function, a field of
  a class, a selector, a static field or a pool entry. A comment can go on an instruction
  or a class too. A given name is taken wherever a name is asked for, and the files and
  scripts of `symbols` have it too. Nothing else in an answer changes: with `-j` the
  binary's name stays in its field and `given`, `note` and `line_notes` are beside it.
  They are kept in one file for each binary, by its hash, under
  `~/.local/share/jadart/notes`, or where `--notes PATH` or `JADART_NOTES` says.
  `--no-notes` prints the binary alone
  ([docs/usage.md](docs/usage.md#names-and-comments-of-your-own-rename-note-notes))
  (#790).
- `notes FILE` lists the names and comments of a binary, `--remove` takes some out, and
  `--import` takes many at once. `notes OLD --port NEW` carries them to the next build of
  an app where `diff` proves that the target is the same, and lists the rest with the
  reason (#790).
- `decompile FILE login.dart` prints the classes and top-level functions of a source
  file, which is given by its url or by the end of its path (#792).
- `strings`, `classes` and `libraries` take `-i`, in any order with `-g` or `-f`. A
  search that finds nothing says how much there is in another case, and `classes` and
  `functions` how much there is in a library with the text in its url (#792).

### Changed

- A search for `login|auth` finds what either word finds. A text is looked for as typed,
  as before. Where nothing has it, `strings -g`, `classes -f`, `libraries -g`,
  `functions -f` and `--uses`, `symbols -f` and `xrefs string` now read it as a regular
  expression and say so, with `-j` in `read_as`. They said that there is nothing. The
  tool `search` of `jadart mcp`, and `grep` of each of its tools, take `a|b` (#792).
- `selectors FILE 0xe6c` takes the number of a printed `sel_m0xe6c` alone (#792).
- `export` starts a process for each CPU up to 64. It stopped at eight, and half of a
  machine of 16 stood idle: an 18 MB app that took about 44 s there takes about 26,
  by the times of its runs of code replayed (`docs/performance.md`). Memory bounds the
  number as before, and `--jobs N` starts at most N (#778).
- `export` starts a process for each 16 KB of code to lift, where it took 64 KB. With
  `-a`, an app's own 276 KB got four processes on any machine and took 3.6 s. On 16
  CPUs they get 16 and take 2.1 s, by the same replay. With less code for each, more
  processes do not shorten an export (#778).
- In a container, `export` counts the CPU time the container is given (`cpu.max`), not
  the CPUs it lists. It started a process for each CPU listed (#778).
- The files of an export are the same as before, whatever the number of processes.
  The work is cut into runs that get shorter, handed out in the order of the files
  with a run that is long for its place taken earlier, so no process ends long after
  the others and files are written all through the export, as before. The tables the
  first function lifted builds are built once, before the processes start (#778).
- `export` hands a class with more than 8 KB of code to its processes as runs of its
  methods and puts the text of the class together, the same text. A class was one
  piece of work, and the export waited for the process that had the longest one. An
  app's own 958 KB of code with one class of 244 KB take 2.8 s on 16 CPUs and 2.3 s on
  32 where they took 3.0, by the times of their runs replayed (#778).
- `functions`, `xrefs function`, `xrefs --graph`, `behavior` and `context` answer sooner
  the first time they are asked about a large app. The calls through the dispatch table
  are read off the words of an arm64 library, where the code was decoded for them, and
  only the functions that are asked about are looked for in the table. `functions -n 5`
  takes about 3 s on an app of 9.6 MB where it took 4.9 (#780, #794).
- Tier 3 lifts a whole binary with about 5% less CPU time, and the text is the same byte
  for byte. The rows after a call are decoded as they are read, a word printed before is
  not handed to capstone again, a register or an operand is looked up where it was
  worked out for each pass, and a callee on x86_64 is translated once (#776).
  One case can differ: a body nested so deep that Python's recursion runs out under it
  prints flat, and the lifter now needs up to four frames fewer or two more. Such a body
  could already print either way, by what was lifted before it. Of 318,425 functions
  none needs more than 300 of the 985 or so frames there are.
- `export` of an x86_64 library takes 4 to 8% less CPU time, and of an arm64 library
  of Dart 2.18 8% less, with the same text. The lifter's tables for the library's
  machine are bound once for the bodies of a file, and by `decompile` for those of a
  class. Bound at each body, the lifter forgot between two of them what an operand
  reads as. An arm64 library of Dart 2.19 or later is lifted with the tables the
  lifter starts with, as before (#778).
- Tier 3 lifts with about 1% less work, and the text is the same byte for byte. Naming
  the values that a write is about to destroy, and joining two paths, sorted every
  register held to use one or two of them (#786).
- With `--dart`, a name that `--sigs` inferred is `Offset$sig$`, which parses. It was
  `Offset~`, and `new Offset~();` is not Dart (#790).

### Fixed

- `xrefs FILE function`, its graph, `functions`, `behavior` and `context` name the calls
  through the dispatch table that can land on a method. They went by the name that most
  cells at an offset of the table have, and most of those are of other methods: a
  widget's `build` had 313 virtual callers where one call can run it, and the 613 calls
  of `==` were given to functions named `skip`. A call at an offset that two names share
  is listed as shared, with the names. Where the binary does not say, no number is made
  up: `functions` prints `?`, or `2+` for two and maybe more, and `xrefs` says `not known
  which virtual calls may land here`, with how many can at the most. An x86_64 build has
  virtual callers too. With `-j`, `virtual_callers` and `overloads` can be `null`, and
  `virtual_callers_shared`, `virtual_callers_complete` and the `selectors` of a function
  are new (#794).
- `lift FILE -- --` says that no function is named `--`, as on a newer Python. It ended in
  an internal error before Python 3.12.5. A name of thousands of parts is turned down at
  once, where it took 15 s (#794).
- `classes -l URL` lists the classes of the libraries that match and no others. It
  listed each class that has the name of one of them too, and as every library has a
  `::`, an app's own came with the top-level functions of all the rest (#792).
- `xrefs FILE field THR.field_0x78.field_0xad1` and `xrefs FILE pool pool_0xb18` take a
  static field and a pool entry as a body spells them. They exited with 1 and with 2
  (#790).
- `behavior` said "no call or reference from outside Dart, Flutter and its own libraries"
  of every category where it had no call graph to look in, as on a machine without
  capstone. It says that the callers are not known, and the same of who loads a host or
  a shared object where no code can be read: an x86_64 app with a shared object ended
  the command with exit code 2 there. With `-j`, `calls`, the counts of callers without
  a library and `referenced_by` are `null`, not `[]` and `0` (#784).

## 1.6.0 - 2026-12-30

### What a script has to change

No command, option or exported name is gone. These answer differently from 1.5.0:

- `export` into a folder that holds an export exits with 2 and wants `--replace`.
  `jadart.export()` raises `InputError` there and wants `replace=True` (#595).
- `lift` and `disasm` of a name that more than 8 functions carry exit with 1 and list
  them; `--all` prints every one. `decompile` of a name that two classes have exits with
  1 too, and `-l` picks one. All printed something and exited with 0 (#673, #728).
- `strings -g PATTERN` exits with 1 where nothing matches. It exited with 0 (#732).
- `lift`, `disasm`, `xrefs` and `diff` exit with 2 on a build they do not read. They
  exited with 1 (#657).
- With `-j`, a command line that is refused is a JSON document (#662).
- A signature file made by 1.5.0 still names functions. It has to be built again to
  name classes and arguments too (#681).
- A command leaves tables under `~/.cache/jadart` that hold names, strings and code of
  the app. `JADART_CACHE=0` keeps nothing (#739).

### Added

- Tier 3 reads x86_64: `lift`, `decompile`, `export` and `ffi` print pseudo code for an
  x86_64 build. `diff` and `hook` still read arm64 only (#589).
- Older apps are read: Dart 2.13 to 2.18, which is Flutter 2.2 to 3.3. `classes`,
  `functions`, `strings`, `disasm`, `xrefs`, `verify` and `decompile -t 2` work on them.
  Dart 2.18 on arm64 is decompiled too (#731). Below it, and for 2.18 on x86_64, tier 3
  is refused with the reason (#684, #717).
- Stable Dart 3.14.0 to 3.14.5 and the Dart 3.15 betas are supported (#449, #674).
- Dart 3.13 and 3.14 are read on iOS, macOS and Android arm32 too. This was tested on
  builds made with the SDK's own compiler, not yet on an app from a store (#664).
- `--sigs` recovers names of an obfuscated build: a class or an argument name that two
  or more functions shared with a reference build agree on. Each one ends in `~`, and
  `symbols --identifiers` lists what it rests on. A signature file written by an older
  Jadart has to be built again for this (#681, #683, #693).
- `info` names the Flutter release of an app from the engine beside the snapshot, for
  every stable release from 2.2.0 on. On an obfuscated build it prints the commands that
  recover names (#675, #694, #716, #719).
- Split bundles are read: XAPK, APKM and APKS files, with nothing unpacked (#685).
- A universal Mach-O is read through its arm64 slice, or its x86_64 one (#686).
- Static fields, late fields, VM stubs and dynamic calls print by name:
  `Zone._current@5048458` for `THR.field_0x78.field_0x6a1` (#699).
- `xrefs FILE field Class.field` lists the functions that read a static field and the
  ones that write it (#699).
- `selectors FILE sel_0x4def` lists the functions a virtual call with no name can land
  on, and counts the cells of the dispatch table it cannot explain. It takes the call as
  a line prints it, or a recovered name, and `--class NAME` says what one receiver runs.
  `xrefs FILE function sel_0x4def` lists the calls. It ended with an error (#745).
- `functions --uses TEXT` finds a function by what it does: the ones that load a string
  or a constant with TEXT in it, spelled as `lift` prints it, or call a function so
  named. `--uses` twice asks for both, and `--depth N` counts what the functions it calls
  use (#745, #753).
- The handler of a `try` prints as a catch entry, with the calls it covers and the
  exception and stack trace by name (#720).
- A call whose arguments are not read says which constants its argument registers hold:
  `t7.sel_m0x1000(...);   // x2 holds "id"`. Strings a function loads and no line shows
  are listed at its end (#708).
- `behavior` lists the hosts that the strings of an app name, with the functions that
  load each one. `docs/usage.md` says which strings count (#727).
- `diff OLD NEW --app` lists only the functions declared outside `dart:` and
  `package:flutter`, and says how many it leaves out (#730).
- `decompile -l URL` picks a class by its library, where two have the same name (#728).
- `classes --sigs` lists the classes with their recovered names (#722).
- `export --dart` and `lift --dart` print text that parses as Dart. It is not a program:
  names stay undeclared and every unknown is still marked.
- `bench/`, an open benchmark that scores a decompiler by running what it prints against
  a CPU. Track A uses generated programs, track B 600 functions of 12 published apps
  (#600). It reads the text of this version (#741).
- For work on Jadart: `tools/fncheck.py` runs whole functions of a real binary against
  their text on an emulated CPU, and a sample of the test app runs in CI (#735, #737).
  `tools/regcheck.py` runs nothing and asks of every register printed bare, in every
  function of a binary, which rows can have set it. CI holds the test app to 0 (#770).
  `tools/parsefuzz.py` damages a file and runs commands on it, `tools/engine_corpus.py`
  builds test programs with the compilers of any Flutter release, `tools/tagwatch.py`
  reports Dart tags whose hash is not registered, and `tools/appsweep.py --abi` picks
  the ABI of the apps it fetches (#721).

### Changed

- The skill file for coding agents, `skills/flutter-reverse-engineering/`, is a short
  `SKILL.md` with the rules and a map from a question to a command, and nine files it
  loads as a task needs them: a whole app from start to finish, a first pass, reading
  tier 3, tracing one question, a security review, obfuscated builds, two builds compared,
  dynamic tools and scripting. Every example in them runs in the tests (#771).
- `docs/output.md` says what the index of `FP[n]` counts: words of eight bytes (#771).
- The second command on a binary is faster: the tables a command builds are kept under
  `~/.cache/jadart`. On an 18 MB library `lift` of one function goes from 4.7 s to 0.9 s
  and `functions` from 9.1 s to 0.4 s. The files hold names, strings and code of the app
  and only you can read them. `--no-cache` or `JADART_CACHE=0` turns it off (#739).
- The repository has the usual layout: the package, `tests/`, `tools/` and
  `pyproject.toml` are at the root, and the install command is `pip install '.[disasm]'`.
  `pip install ./framework` still works from a checkout. The fixtures moved from
  `flubench/artifacts/` to `tests/fixtures/`.
- The numbers and bools of a const instance print: `const Offset{field_0x8: 0.25,
  field_0x10: 0.0}` for `const Offset{field_0x8: ?, field_0x10: ?}`. One that nothing
  proves an int or a double is the raw word, marked `/* raw */`. `xrefs FILE pool -j`
  gives `kind` and `value` beside `raw` (#742).
- A small integer prints as the integer where the code proves it is one, in a call's
  arguments too, and `// 4 if Smi` stands wherever that stays open: at a comparison, a
  `return` and a call as at a store (#742).
- `a[i]` in tier 3 is element `i`. It was the machine's index register, which is twice
  the element for a tagged Smi and a byte offset elsewhere (#697).
- A double, a const closure, a type and a list of type arguments print by value where
  tier 3 printed `pool_0x...`: `fontSize: 20.0`, `const Type{"Map<String, int>?"}`. One
  that the snapshot does not state in full, or that reads the same as another, keeps its
  slot (#729).
- A direct call prints the class of the function it calls: `Uri.parse(t3)` for a static
  one, `Encrypter#decrypt(t1, t4)` for one called on an object without a lookup (#698).
- `lift` and `disasm` answer a name that more than 8 functions carry with the list of
  them and exit code 1. `--all` prints every one. Where a name prints several, each says
  its class and library (#673, #706).
- `strings -g PATTERN` prints its hits without the overview of the pool, and says how
  many it left out (#678, #703). It exits with 1 when nothing matches, where it exited
  with 0 (#732).
- `export` into a directory that already holds an export needs `--replace`, and a second
  export no longer leaves files of the first (#595).
- A call into the runtime prints as `runtime_0x470(...)`, named by its entry (#578).
- A tail call prints as a call that returns its result, not as `goto Name;` (#588).
- A call that never returns prints as a throw (#594, #688).
- A `goto` that leaves the statement around it prints as `break L;`, with the label on
  the statement as Dart has it. That is about one in seven on the test app (#715).
- `export` of the test app takes 3.9 s where 1.5.0 took 4.7 s, with about 11% fewer CPU
  instructions (#596).
- The first command on a binary does more than in 1.5.0. `lift` of one function takes
  about 40% more CPU instructions on the test app, because a call through the dispatch
  table lists its arguments now (#571), and `info` reads the whole snapshot to say
  whether the build is obfuscated (#694): 0.11 s on the test app where it took 0.05 s.
  Later commands read the cache, all but `info`.
- `lift`, `disasm`, `xrefs` and `diff` exit with 2 on a build they do not read, as every
  other command does. They exited with 1 (#657).
- A build from a Dart release that is not read is refused with the name of the release
  and what to do next (#671, #680). `--version` names the releases behind each entry.
- The line that names the library read from an archive gives its path, which says the
  ABI (#704).
- `summary.txt` of an export says how many bodies were cut (#682).

### Fixed

- A register printed bare is the value the function came in with, or what a line printed
  as an instruction wrote, everywhere in the test app and in every shape the tests hold.
  Four ways round that are closed. A loop in a `catch` handler lost the names it counts
  with at its stack check and never moved on: `if (x5 < x19) {` with no line setting x5.
  A register lost on one way into a label nobody jumps to read as itself, and reads as
  `x3_unknown`. What the slow path of `floor()`, `round()` and the like saves round its
  call keeps its value: `x2.field_0x8 = 2.0;` where `d1` stood, and `this` where a local
  held `(FP - 64).field_0x0`. A copy of what one loop left, read in the next loop, has
  the name the first loop gives it: `t7[t22]` where it printed `x0[t21]` (#769).
- A register that a loop wrote and no name carries out reads as `x1_unknown` after an
  endless loop, or one a branch goes round. It printed as the value the function was
  entered with. Generated programs found it, and the code of the test app has none
  (#755).
- A register that a call in a loop spoils no longer prints after the loop as the value
  the function was entered with: `return x3;` where the code returns what it had put in
  x3 before the loop. It is a local now, `t1`, and `x3_unknown` once a call was made. The
  benchmark's generated programs found it, and the code of the test app has none (#743).
- The same binary prints the same text in every run (#596).
- A reload of a frame slot prints the read of the frame, and not a value the slot no
  longer holds, in three more places: a slot filled above a loop from a register a line
  of the loop writes, a slot written through its own address after that was saved and
  read back, and 16 bytes read where a store filled 8. No function of the test app
  printed one (#761).
- A 16-byte store of a register that a loop adds to as a double no longer prints what the
  register held before the loop. `q1` and `d1` are one register, and `x8.field16_0x8 = 0;`
  stood in a loop that changes it on each trip. It reads as a local with no value now
  (#756).
- A function lifted alone prints as it does in an export. The first one a process
  lifted could show an argument list of a virtual call that nothing proved (#748).
- A code body that several functions share is no longer named after one of them. It is
  `shared_0x...` where they do not agree, and `lift`, `xrefs`, `functions` and the
  others list the functions. Any of their names finds it (#698).
- The binary Jadart reads is the one the platform would load. An ELF is read by its
  segments and dynamic table, a Mach-O as dyld maps it, and an APK through
  `lib/<abi>/libapp.so`. A file made to show another snapshot than the one that runs is
  read by the one that runs, or refused (#668, #669, #686).
- The main library of an app with deferred components is read. The code in its other
  files is not read yet, and a function that is there says so (#707).
- A snapshot with a const `Float64x2`, `Float32x4` or `Int32x4` is read (#695).
- `decompile` prints every method of a class. It stopped after 40. It also finds the
  classes the VM defines, such as `Object` (#702, #709), and a method written in a patch
  file, as many of the core libraries are: `StackTrace` printed empty (#726).
- `decompile` of a name that two classes have, such as `TextStyle`, lists both with their
  libraries. It printed one and did not say so (#728).
- `decompile`, `lift`, `disasm` and `xrefs` find a recovered name of an obfuscated build
  with and without its `~`, and print it alike (#722).
- `lift` and `disasm` print all of a function longer than 4,000 instructions (#690).
- A register read at a label that is printed above the one `goto` to it is no longer
  the value the function was entered with. Loops that jump into each other's heads end
  that way, and `x20.field_0x20 = x0;` stood past two of them that had put 2 in x0. The
  `goto` sets a name to what it brings, `t2 = 2;`, and the label reads `t2`. Generated
  programs found it, and the code of the test app has none. Nor is a register that a
  loop wrote, saved to the frame after it and read back past a call: the loop carries
  it out as a local, or it reads as `x5_unknown` (#759).
- A register that one way writes unseen and another in a line printed as an
  instruction, `rbit x3, x0`, no longer reads as `x3` where the two meet past a loop:
  that says the value the function came in with on the way the line never ran. The loop
  carries it under a name. Nor is `x4 + 4` kept at a label that one way reaches past a
  printed line that wrote x4. Generated programs found both, and the code of the test
  app has none (#764).
- A register that a loop writes with no line and a `goto` takes out of the loop no
  longer reads as itself in the code the `goto` reaches, where a name is set on the way
  to a label: `t4 = x2 - 4;` read the x2 the function was entered with. The loop
  carries it out. Nor does a loop put a register's own name back for a value no trip
  changes where a line of the loop printed as an instruction, `rbit x4, x5`, wrote
  that register. Generated programs found both, and the code of the test app has none
  (#767).
- `lift`, `disasm` and `xrefs` take `Class.method`, and a private name without the key
  after its `@` (#673).
- `xrefs --class` keeps the references of every class of the name (#678). `xrefs string`
  says when the string is in the snapshot and not in the object pool (#705).
- An encrypted App Store binary is refused by name, with what to do next (#686).
- A string that holds half of a surrogate pair is kept, and printed as an escape (#700).
- The name of an archive's member (#660) and a path the user gave (#725, #732) are
  printed escaped. An archive with damaged bytes is refused, not answered with a
  traceback (#665).
- Output that cannot be written is one line on stderr and exit code 2 (#661, #691). An
  export that was stopped can be run again with `--replace` (#679).
- With `-j`, a command line that is refused is a JSON document too (#662). A mistyped
  command is answered with the nearest ones (#666).
- `jadart serve` always stops when asked.
- An address pasted without its `0x` is read as one where no function has that name, and
  a line says so (#713). `hook` does the same (#732).
- On apps of Dart 2.13 to 2.15, `selectors` and the virtual callers of `functions` and
  `xrefs` are read from the right cell. The table counts from zero there, so each cell
  gave the function before its own (#745).
- A virtual call whose selector offset takes more than 16 bits, as in an arm64 app of
  18 MB, prints with its selector: `t14.sel_0x17d82(...)` or a name for `dispatch(t14,
  ...)`. The virtual callers of `functions` and `xrefs` count it (#745).
- `hook` and the exported symbols have the right entry of a function in an app of Dart
  2.13 to 2.18 on arm64 and arm. It was one instruction late (#712).
- The script of `symbols --format r2` works in radare2 5.5.0. It refused every binary
  there (#711). It gives a function with two entries its whole range (#723).
- An obfuscated build whose libraries all kept their url is no longer taken for one with
  its names. `--sigs` on a build with names says that nothing was looked for (#714).
- `tools/gen_epoch.py` reads the layout of the object header for every release (#718).
- `disasm` and `lift` find a VM stub by the name `functions` prints (#585).
- Tier 3 no longer prints a value that is not proven in these places: a register or a
  stack slot read after a loop (#572, #670, #733, #738), a register read past a check of
  the stack or of a type (#736), a double read past a call (#734), a conversion between
  an integer and a double of another width (#667), a double rounded to single precision
  (#724), the bits of a double used as a number (#710), and a value one path does not
  justify (#572, #574, #575, #582, #584, #590, #593).
- A value kept in the frame is still known at a label where no way in stores to its slot.
  It read as the frame, `(FP - 8).field_0x0`, after a store to any other slot (#751).
  So it is in a loop, and after one that leaves the same value in the slot on every way
  out: `t1 += 1;` for a loop's next index, `return t1;` for `return (FP - 8).field_0x0;`
  (#755).
- `statusCode == 200` prints as that, where it printed the tagged word `0x190` (#687).
- More calls list their arguments: calls through the dispatch table, calls that pass the
  caller's own arguments on, and calls through a register (#571, #573, #583).
- Reads through the stack and frame pointers are followed only where their position is
  known (#579, #580, #581).
- An object allocated in line is named as `new` of its class (#576, #577), and a closure
  made after a loop names its context (#692).
- `summary.txt` of an `export --dart` says how much of the tree is kept as text (#602).
- `export --dart` and `lift --dart` spell the function of a const closure, `&lerp`, as
  one name, `$and$lerp`. Dart could not parse the file that held one.
- `tools/bench.py --check` no longer fails on machine load (#603).
- A store to a frame slot prints where a line has already set the slot and the text
  reads it afterwards. A store through a pointer to the slot printed, `(FP - 32).field_0x0
  = x0;`, a later store to the slot itself did not, and a read of the slot past both
  gave the first value. Where a line can set a slot, four bytes of it are read and
  stored as half of its word, `(FP - 32).field_0x0.toUnsigned(32)`: the plain spelling
  read or set all eight (#760).
- x86_64: `lea` of a number into a 32 bit register is not sign extended to 64 bits.
- x86_64: a double kept in a register over the slow path of an allocation has its value
  after it, where two or more were kept at once. It printed a name that no line sets,
  261 times in the two test apps.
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
