# Track A scoring rules

Drafted on 2026-12-15 before any score was computed. Not every rule was fixed then: five
changes were made after the first numbers existed, all on 2026-12-15, and each is listed
at the bottom with its reason (phantom counting, the mutation check, defined events only,
call arguments, and the review changes). A later change must be listed the same way.

## Inputs

- The fixture `flubench/artifacts/clean/lib/arm64-v8a/libapp.so` is copied, never written.
- `plant.py gen SEED N` generates programs with `gen.py` (seeded). It keeps only
  programs that never throw and fit in 380 bytes. It writes each one over the body of a
  real function of at least 400 bytes, pads the rest with `brk`, and points every `bl` at
  one real callee (pc 0x588, `Matrix4.clone`).
- Every tool decompiles the whole planted library with its own default output. Rival
  binaries run only through `rivals/run.sh` (no network, empty working folder).

## Ground truth

Each program runs on unicorn (the setup in `core.py`) in 8 environments, drawn
with `random.Random(program_id * 1000 + 17)` and `core.make_env`. Base registers are x5,
x6 and x20. The call stub returns a drawn value in x0 and overwrites x1-x14, x16 and x17,
as a Dart call may.

## Events

An event is something a caller could observe:

1. **store**: a write to the heap window below the stack (address, width, value).
   Stack writes are not events.
2. **call**: a call, scored on its target. The argument is scored separately, in its own
   column that never enters the headline (see change 4 below).
3. **return**: the value in x0 at `ret`.

A **site** is a static event: the pc of a store or `bl`, plus one return site per program.
Only sites the CPU reached in at least one environment count, and only event instances
the calling convention defines: a value or a path that depends on a register a call
overwrote (x1-x14, x16, x17 after the stub) has no right answer, so it is dropped. In
practice an instance is kept when the disassembly baseline, which tracks those
registers as unknown, reproduces it with a known value. The event total is the
number of such sites over all programs.

## Running a tool's text

Each adapter turns the tool's body into one shared mini-language and spells registers,
fields and calls the way the calibration plants showed (`plant.py calib`, then
`calibrate.py`).
The shared interpreter (`ir.py`) runs it from the same registers and memory as the CPU.

- A value the text never defines (an unassigned temporary, an unresolvable named field,
  a register that a call overwrote) is *unknown*. Unknown values propagate.
- A branch on an unknown value, a statement the interpreter cannot read, or a body over
  its step budget stops the run there. Nothing after it is guessed.
- Text a tool marks as left out is unknown. For AOTopsy that is the marker
  `// --- code omitted by the structured walk, shown verbatim ---` and every
  `// orphan block N` after it (AOTopsy prints the marker over code its structured walk
  could not place, so the text no longer says where control goes): a run that
  falls off the structured text into the marker stops there, and the events after it are
  unknown, not missing and not wrong. A `goto` to a label inside an orphan block is
  followed.
- A text that loops past the step budget without printing the CPU's event is unknown, not
  missing. This is the reading kinder to the rival: the loop usually stands for a
  countdown the tool did not print, and a reader might infer it.
- A call clobbers x1-x14, x16 and x17 in every dialect, because that is what the register
  names mean across a call.
- Loads read the interpreter's own memory, so a tool's earlier wrong store is visible to
  its later loads.

## Matching and the four counts

In each environment the tool's event sequence is aligned with the CPU's in order, using a
longest-common-subsequence match. A store matches a CPU store with the same address, or
any CPU store if the tool's address is unknown. A call matches a call. A return matches
the return. A matched instance is *correct* if its value agrees (a store's value is
compared under the CPU's width, a call on its target). It is *wrong* if the value differs,
and *unknown* if the tool's value is unknown. An unmatched CPU event is *missing*, or
*unknown* if the tool's run stopped early.

Each site gets one label over all its instances, with this precedence:
**wrong > unknown > missing > correct**. So correct + wrong + unknown + missing = event
total, for every tool.

A tool event the CPU never made is a **phantom**. Phantoms are counted per static tool
statement, like sites: a statement of the tool's text that produced an unmatched event in
any environment counts once.

- precision = correct / (correct + wrong + phantom)
- recall = correct / event total

If the tool printed no body for a planted function, all its sites are missing.

## Levels

- **M (machine)**: raw instruction lines that a tool leaves in its text are executed on
  unicorn, and a bare `return;` returns the x0 register.
- **S (source)**: a raw instruction line makes every register it writes unknown (and any
  memory store it makes an unknown-valued store), and a bare `return;` returns unknown.

The disassembly baseline is scored at level M only. At level S it would be all unknown by
construction.

## Headline

95% intervals come from 2000 bootstrap resamples of programs (seed 7). Tool X beats tool
Y only if X's precision and recall intervals both lie wholly above Y's. Otherwise the
table says *trade-off* or *tie*. Every column is printed whichever tool leads it.

## Harness validation (stop conditions)

1. The disassembly baseline must score precision 1.00 at level M.
2. Mutation: in the baseline text, each event site the unmutated baseline scores correct
   is altered with probability 10% (seed 11): a stored or returned value gets +1, a call
   gets another target. The reported wrong rate over decided sites,
   wrong / (correct + wrong), must be within 2 points of 10%.
3. At least 30 `wrong` sites per tool (fewer if the tool has fewer), sampled at random,
   are checked by hand against the planted program. At least 90% must hold before any
   number goes into RESULTS.md.

## Changes after the first number

- 2026-12-15, phantom counting. The first draft counted phantoms as the largest number of
  unmatched dynamic events in one environment. A 60-program debugging run showed one
  runaway loop in a tool's text producing thousands of phantoms, so one bad statement
  outweighed every site. Phantoms are now counted per static statement, matching how
  sites are counted. The change was made while the harness was still being debugged (the
  baseline still had an interpreter bug), before any number was recorded for RESULTS.md.
- 2026-12-15, mutation check. The first draft altered 10% of all reached sites and divided
  by all sites. A site the baseline cannot decide (a value that depends on what a call
  overwrote) stays unknown when altered, so that draft could not measure 10% and read
  5.2%. The check now alters only sites the baseline decides, and calls are included.
- 2026-12-15, defined events only. The hand check found AOTopsy `wrong` returns where the
  CPU returned a register the call stub had overwritten (0xdead...). No text can be right
  there, so such instances are now dropped for every tool (see Ground truth). Found
  during the hand check, before RESULTS.md had any number.
- 2026-12-15, call arguments (change 4), asked for after the first table. The generator
  passes one argument, in x1, set by the instruction just before the `bl`. An argument
  instance exists for a defined call event (Ground truth) when that instruction writes
  x1 and the baseline knows x1 at the `bl`. Its truth is the CPU's x1 at the call. It is
  scored at level S, per call site, with the same precedence as events, against the
  tool's call that the alignment paired with the CPU's call:
  - correct: one of the argument values the tool prints equals the CPU's x1;
  - wrong: the tool prints arguments, all are known, and none equals it;
  - unknown: none equals it and at least one is unknown, or the call itself is unknown;
  - missing: the tool prints no argument (`clone(...)`, `clone_588()`, `Matrix4_clone()`),
    or the call itself is missing (including a function with no body).
  The baseline scores 1.00 on it. The argument column is reported beside the table and
  is not part of precision, recall or the headline. The event counts are unchanged.
- 2026-12-15, after a review of the adapters (change 5).
  - AOTopsy: the marker `// --- code omitted by the structured walk, shown verbatim ---`
    and each `// orphan block N` after it are unknown: AOTopsy prints the marker over
    code its structured walk could not place.
    The adapter had stripped them as comments, so a run fell into dead orphan code and
    scored it. Falling into the marker now stops the run (unknown), as the rule under
    "Running a tool's text" says. Every tool was rescored.
  - Arguments are also scored at level M. There, a call that prints no argument passes the
    register x1 at the call, read from the tool's own text; at level S such a call's
    argument is missing, as before. Same instances and labels at both levels.
  - Change 3 stays, but every table is also printed over all 1025 sites (`--all-sites`).
  - AOTopsy: a call to `_block_N()` is unknown. AOTopsy outlines such a block after the
    function's own closing brace, and its body jumps to labels of the enclosing function,
    so a literal run cannot follow it. Found in the redone hand check (program 291, which
    had been scored wrong from the call stub's return value). Three bodies use it.

# Track B: real functions of real apps

Track B scores the same tools, by the same counts and with the same interpreter, on
functions taken out of released apps. Nothing is planted. This part of the file was
written in two steps, each committed before what it governs: how the apps and functions
are chosen, before any app was picked or any tool was run on one; how a real body is run,
before any tool's text for a drawn function was read.

## Which apps

`track_b/pool.py` lists every package of F-Droid whose newest arm64-v8a file is a Flutter
app, from F-Droid's index (index-v2.json, timestamp 1797797630992, sha256 in
`track_b/pool.json.gz`) and the first bytes of each libapp.so. The pool holds the package,
version, licence, sizes, sha256 and snapshot header of 556 apps. `track_b/choose.py` takes
from it, by machine:

1. The licence is one of a list of open source licences written in choose.py.
2. The snapshot's hash is in the table of releases that each of the four tools ships. That
   leaves 13 hashes, Dart 2.19.6 to 3.12.2. The newest release a tool lists does not help
   it when another does not list it: 3.13 and 3.14 are out, though Jadart reads both.
3. It is a release build with compressed pointers whose names are in the snapshot. A build
   with `--obfuscate` or `--split-debug-info` is out: which code is the app's own, and
   whom a call names, are read off names. A build is taken as obfuscated when its
   libapp.so does not hold the string `package:flutter/src/widgets/framework.dart`.
4. libapp.so is 2 to 20 MB unpacked.
5. The apps are put in the order of sha256("track-b-1:" + package) and taken from the top.
   An app is passed over when two apps of its Dart release, or one app of its author (host
   and owner of its source URL), are already in. The first 12 are the sample.

No APK is committed. apps.json records the 12 with the sha256 of the APK and of its
libapp.so, and `choose.py fetch DIR` downloads them again.

## Which functions

1. The functions of an app are the entries of its instructions table whose Code belongs to
   a Function, each address once. Stubs (allocation, type tests, the VM's own) are not
   functions. The list is read by Jadart's loader, as track A's hosts are; the starts are
   checked against the raw instructions table of the snapshot, parsed apart from it.
2. Out: a function of a library named `dart:...` or `package:flutter/...`. What is left is
   the app's own code and the packages it uses, the code somebody opens an app to read.
   The SDK's and the framework's functions would otherwise be most of every app, and the
   same ones in each.
3. The size, up to the next entry of the table, is 48 to 1024 bytes. Below that a function
   is a getter or a constant; above it a body can no longer be checked by hand.
4. From those, in address order, `random.Random("track-b-1:" + package)` draws 50 per app:
   600 functions.

No app and no function is dropped once a score has been seen. A drawn function that the
CPU cannot run by the rules below stays in the table of drawn functions, with its reason.
