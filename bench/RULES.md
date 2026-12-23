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
- 2026-12-22, faults of the readers found in track B that track A shared (change 6, #600).
  Every tool was rescored on both seeds and both levels. Jadart and both flutterdec rows
  do not move.
  - dae: it prints a run of register writes by the name of the register, and folds one
    into another. The adapter read them as printed. They are now put in the order of the
    code by the address on each line, and a register that a later line reads from before a
    write between them is taken before that write. Both tracks use the same code
    (`adapters/lines.py`), and `CODE_REG` and the line of the frame, which only track A
    showed to stand in such a run, are now read so in track B as well.
  - dae: `gotoLabel(0xA)` where the instruction at 0xA prints nothing goes on to the next
    one that does. It does not go past a branch: the text left it out, so the jump stays
    unknown.
  - AOTopsy: it prints a field by name where a class of the library or an accessor tells
    it one (`x20._alpha`, `x20.hasScheme_160e98`), and by number (`x20.f39`) elsewhere. A
    named one counted as unknown. It is now the one place such a field can be at that the
    program touches and the text does not give by number; more than one, or none, stays
    unknown. `counter`, `flag`, `result` and `accumulator` are names given by use, and
    stand for `f7`. The places were read off the fixture's class layouts and accessors.
  - AOTopsy: a call folded into a store, `x20.f15 = clone(...)`, gets back the name `tN`
    that later lines use. No site moves by it.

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

## How a real body is run

`track_b/machine.py` steps the body's own machine code on unicorn. Nothing outside the
body runs: every call is answered. What the body reads comes from a `World`
(`track_b/world.py`) made from a seed, `"track-b-1:<package>:<pc>:<k>"`, and from the
snapshot, never from a tool's text, so every tool is held to the same runs.

**Stated by the snapshot, and so real:** the code, the object pool and the constants it
points at (strings, numbers, arrays, instances, types), the class ids, the dispatch table
as a table of distinct entries, and where each field of each class lies.

**Made up:** the registers and stack slots a caller fills, the arguments descriptor, the
heap, the static fields, and what a call returns.

- A tagged value is an object 62% of the time, a small non-negative Smi 18%, `null` 8%,
  `true` or `false` 8% and another integer 4%. An object's memory is drawn word by word in
  the same way, with a header whose class id is, half of the time, one the body compares.
- A drawn value that the code then uses as another kind of value is drawn again as that
  kind, and the run starts over: an object where it is dereferenced, a bool where its bool
  bit is tested, a double or an integer where 8 bytes are read, an address where the base
  is not tagged, 0 to 1000 where an integer is made a Smi. After 60 such restarts the
  state is given up.
- No Smi drawn into memory is negative. Few texts say whether a 32 bit read is signed.
- The memory of a new object is all `null`, and no other reference reaches it.

**How a call is answered**, by what it reaches:

| target | answer | an event |
|---|---|---|
| a function, by address | x0, x1, d0, d1 drawn anew; every other register but SP, FP and the VM's own is spoiled (Dart has no callee-saved register) | call |
| the dispatch table, a closure, a switchable call | the same | call, with no callee told |
| an allocation stub, a number box | a new object | no |
| a stub that throws, a runtime entry followed by a trap | the run ends | throw |
| a type test, a write barrier, the stack check | nothing changes | no |
| `is`, late fields, `await`, type arguments | the result register drawn | no |

A function whose every call site is followed by a trap ends the run, as it does in the
app.

**A function is scored in the first 8 entry states that run to their end** (a return or a
throw, within 6000 steps), out of 40. A function that has none is *not run*. It is so for
every tool alike, because no text has been looked at. What stops one:

- *two entries*: the code starts with another function's miss handler, and no tool's text
  says at which of the two entries it starts;
- *a C function*, *a native call* or *a runtime entry of the thread*: the body calls
  native code directly, and what that does is not in the snapshot;
- *a stub the loader has no name for*.

Of the 600 drawn functions **575 are run** and 25 are not: 11 have two entries, 6 call a C
function, 3 a runtime entry and 5 a stub without a name (`async` bodies of the one app
built with Dart 3.8.1). RESULTS.md repeats the split. The 575 runs reach 81% of the
instructions. What they do not reach is not scored.

## Events of a real body

Track A's three events, and a fourth:

1. **store**: a write to an object or a static field, by address, width and value. The
   frame, the outgoing arguments and the VM's thread are not: a caller cannot see them.
   Nor is the number inside a box, which is how a value is held and not what it is.
2. **call**: a call of a function. One made by address is scored on its callee. For one
   through the dispatch table or a closure only the fact is scored, for no text and no
   listing says whom it reaches.
3. **return**: the value handed back, x0 or d0. Where both may be meant either is right.
4. **throw**: the body ends by throwing.

"Defined events only" is not needed here: the disassembly baseline knows every value, so
no event is dropped. The argument column is scored at direct calls whose callee reads x1
before it writes it, and stays out of the headline.

## How a text is run on it

`track_b/text.py` is one interpreter for all tools; `track_b/spell.py` holds how each
spells its registers, locals, stubs and comments. They were written against functions of
a fixture that is not one of the 12 apps (Dart 3.12.2, 300 functions drawn with
`random.Random("fx")`), with the same care for each tool: every group of misses was read
until what was left was the text's own. They were then checked on 300 other functions of
it (`random.Random("fx2")`), where every score stayed within 0.07 of the first sample's.
What follows holds for every tool.

- **Unknown is no guess.** What the text does not say is unknown and spreads. A branch on
  it, a statement that cannot be read, a jump to a label that is not there or 20000 steps
  end the run, and what is left of it is unknown, not missing.
- **A value agrees** with the CPU's when it is equal under the width of the store or
  register; for a compressed reference, in its low 32 bits. An integer agrees with its Smi
  and with a box that holds it, a double with its bits and its box, a constant with
  another object of the same content. Tools differ in which they print.
- **Memory** is read at the width the CPU used at that address, else the one the body uses
  at that displacement, else as a compressed reference. A frame slot below the entry SP
  that the text never wrote is unknown.
- **`x.name`** is the field of that name in the class of `x`, where the class is known.
  Else it is whichever field of that name the CPU touched on `x`. More than one
  candidate: unknown. In a body with calls through the dispatch table `x.name` is a
  getter's call when the CPU touched no such field of `x`, for Dart spells the two alike.
  AOTopsy prints such calls as calls, so there it is always a field.
- **`x[i]`** starts, and scales `i`, as the CPU did on that object in that run. The texts
  do not say.
- **A branch on an unknown value** whose two ways meet again with nothing between them but
  a write barrier is no stop: either way leads to the same.
- **A callee** is known by its address where the text gives it, else by its name among the
  functions the body calls. If two share the name, it is the next of them that the CPU
  calls. A name the body does not call directly is a call with no callee told: right for a
  dispatch call, unknown for a direct one. A named callee for a dispatch call is wrong.
- **A result** is a double when the code reads d0 first.
- **M and S** as in track A. In both, a text that runs off its end makes no return.
- **A register that carries no argument** (x0, x8 and up, d8 and up) is unknown until the
  text sets it, in the tools whose names are not registers.

Readings that only one tool needed, each in its favour:

- AOTopsy: `unresolved_Instance_N` is the constant of class N if the pool holds one.
  `counter`, `flag` and `accumulator` stand for `argN` or `tN`; not yet set, they are the
  first argument the text does not name. A call of `dispatchTarget` is of the stub that
  fills in type arguments, and one of `indirectTarget_x9` is a type test. A name that ends
  in an address is what is at that address. A call folded into a store, `local_m8 = f();`,
  gets back the name `tN` its number in the text gives it, where later lines use that name
  and none sets it. `SP` is the frame pointer where an argument is found by its place from
  the end. A private field, printed without its library's key, is the one of the library
  that has most of the text's private names. `)..result =` right behind an allocation is
  the field at 7.
- dae: it prints a run of register writes by the name of the register and not in the order
  of the code. They are put back in order by the address on each line. `/* signed */` is
  carried out. A jump to an instruction that prints nothing goes to the next, and one to
  the stub an `async` body ends in is a return, printed or not. A compare of a `wN` with a
  constant is one of 32 bits with sign. `// frame: A, B, mem(SP, N)` is the pair of
  arguments it describes, and `vA_16b` is the double in it.
- flutterdec: SP against the thread's limit is the stack check. The target in the comment
  behind an indirect call is used.
- Jadart: a parameter in its header that the caller passes on the stack is read from the
  slot it has there, and `this` of a function that lists none from the receiver's. An
  array constant printed with its place in the pool is that constant. An instruction it
  leaves as one (`ldar x0, [x17]`) is carried out as written.

flutterdec runs with its internal backend. The Blutter backend needs a Blutter built for
each app's Dart release and is not part of track B.

## Counts and intervals

Matching, the four labels, phantoms, precision and recall are track A's. Only the
alignment is stricter to state: of all pairings in order, one with the most correct pairs,
and among those one with the most pairs. A drawn function for which a tool prints no text
is missing in full.

Intervals are 95%, from 2000 resamples (seed 7), twice: over functions, and over apps.
Functions of one app share its Dart release and its style, so **the interval over apps is
the one a claim about another app rests on**, and "beats" is judged on it.

Before a table is believed: the baseline must score 1.000 at level M, a 10% mutation of a
text's right events (seed 11) must turn 10% ± 2 points of the baseline's wrong, and 30
events drawn at random, checked by hand against the disassembly, must hold at 90%.

## Changes to track B after the first number

The rule, the apps and the 600 functions have not changed. The readers had met one Dart
release before the first scores on the twelve apps. Those showed what the readers did not
know of the others, and two faults of the truth. Each was found by reading events against
the disassembly.

The truth (`machine.py`):

1. A double that a call returned and the body looked at before handing it on was compared
   as x0 only. d0 is accepted too.
2. A raw address used with an index is now drawn as an address. An integer near 2^64 made
   the emulator report a read elsewhere than where the code reads.

The readers:

3. AOTopsy: `sentinel`, `THR.object_sentinel` and `THR.empty_array`, a callee printed
   `E | m(`, and the lost `tN` above.
4. dae: putting its lines in order could rename a register the run had already set. Also
   jumps to the return stub, and bodies whose first instruction is folded away, which
   were counted as not printed. A line is cut short when it is huge: dae writes one
   library of two apps as 4.6 GB, and no drawn function is in it.
5. Jadart: `this` of a function that lists no parameter and has it on the stack, and an
   array constant printed with its place in the pool.
6. All: the barrier's branch above, an allocation of `_X` where `X` is allocated too, the
   start of an array of 32 bit numbers, and `"://"` in a string, which was taken for a
   comment and cut the body short. That last one is in `adapters/extract.py`, which track
   A uses: its bodies are the same with it for every tool on both seeds.

The next ones came out of the audit below, after a first full table (RESULTS.md has both):

7. dae: the value a register had before it was set anew is taken right before that line
   and not at the start of the run; the barrier's scratch register, printed once for two
   constants; the pair of arguments, the vector registers and their order, the 32 bit
   compare and the `async` end above.
8. AOTopsy: a callee named by an address inside the code, or one that a jump out of the
   body reaches; `SP` for the frame pointer; `..result`; the library of a private field;
   and its own note that it leaves code out at this point ends the run as unknown, where
   the run had gone on into the next piece printed.
9. AOTopsy and flutterdec: a register that carries no argument, above; and the value of a
   return through the `async` stub where the text shows none, which was read as a value.
10. All: a number box that a text makes itself agrees with the number in it, as above. The
    code makes one only for a number that is no Smi; dae prints that test wrong and so
    makes one every time, which was counted as a wrong value 16 times.

## Audit of the readers

The readers were written beside Jadart, by people who know its text best. So a fault in
the reading of another tool is the likeliest way for this track to be unfair, and it is
measured. For each of the other tools 60 events labelled wrong or phantom are drawn with
`random.Random(seed)`, and 40 labelled missing or unknown. Each is read against the
disassembly, the CPU's path and the path the text took. An event is a *scorer fault* when
the text, read as its author means it, says what the code does, or says nothing where the
scorer has it say something wrong. The reader is then mended, whoever it helps, and a
fresh sample is drawn with the next seed, until one has at most 2 scorer faults in 60. The
faults of the last sample are mended too, but its rate is published as it was. For Jadart
every event that is not correct is read.
