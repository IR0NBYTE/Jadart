# Track A scoring rules

Drafted on 2026-12-15 before any score was computed. Not every rule was fixed then: seven
changes were made after the first numbers existed. They are listed under "Changes after
the first number", and a later change must be listed the same way.

Two texts are scored: what Jadart prints, and the disassembly baseline, which is the
planted instructions themselves run by the same interpreter.

## Inputs

- The fixture `tests/fixtures/clean/lib/arm64-v8a/libapp.so` is copied, never written.
- `plant.py gen SEED N` generates programs with `gen.py` (seeded). It keeps only
  programs that never throw and fit in 380 bytes. It writes each one over the body of a
  real function of at least 400 bytes, pads the rest with `brk`, and points every `bl` at
  one real callee (pc 0x588, `Matrix4.clone`).
- Jadart decompiles the whole planted library with its default output.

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
   column that never enters precision or recall (see change 4 below).
3. **return**: the value in x0 at `ret`.

A **site** is a static event: the pc of a store or `bl`, plus one return site per program.
Only sites the CPU reached in at least one environment count, and only event instances
the calling convention defines: a value or a path that depends on a register a call
overwrote (x1-x14, x16, x17 after the stub) has no right answer, so it is dropped. In
practice an instance is kept when the disassembly baseline, which tracks those
registers as unknown, reproduces it with a known value. The event total is the
number of such sites over all programs.

## Running a text

An adapter turns a printed body into one mini-language and spells registers, fields and
calls the way the calibration plants showed (`plant.py calib`, then `calibrate.py`).
The interpreter (`ir.py`) runs it from the same registers and memory as the CPU.

- A value the text never defines (an unassigned temporary, an unresolvable named field,
  a register that a call overwrote) is *unknown*. Unknown values propagate.
- A branch on an unknown value, a statement the interpreter cannot read, or a body over
  its step budget stops the run there. Nothing after it is guessed.
- A text that loops past the step budget without printing the CPU's event is unknown, not
  missing. This is the kinder reading: such a loop usually stands for a countdown that
  was not printed, and a reader might infer it.
- A call clobbers x1-x14, x16 and x17, because that is what the register names mean across
  a call.
- Loads read the interpreter's own memory, so an earlier wrong store of the text is
  visible to its later loads.

## Matching and the four counts

In each environment the text's event sequence is aligned with the CPU's in order, using a
longest-common-subsequence match. A store matches a CPU store with the same address, or
any CPU store if the text's address is unknown. A call matches a call. A return matches
the return. A matched instance is *correct* if its value agrees (a store's value is
compared under the CPU's width, a call on its target). It is *wrong* if the value differs,
and *unknown* if the text's value is unknown. An unmatched CPU event is *missing*, or
*unknown* if the text's run stopped early.

Each site gets one label over all its instances, with this precedence:
**wrong > unknown > missing > correct**. So correct + wrong + unknown + missing = event
total.

An event of the text that the CPU never made is a **phantom**. Phantoms are counted per
static statement, like sites: a statement of the text that produced an unmatched event in
any environment counts once.

- precision = correct / (correct + wrong + phantom)
- recall = correct / event total

If no body was printed for a planted function, all its sites are missing.

## Levels

- **M (machine)**: raw instruction lines left in the text are executed on unicorn, and a
  bare `return;` returns the x0 register.
- **S (source)**: a raw instruction line makes every register it writes unknown (and any
  memory store it makes an unknown-valued store), and a bare `return;` returns unknown.

The disassembly baseline is scored at level M only. At level S it would be all unknown by
construction.

## Intervals

95% intervals come from 2000 bootstrap resamples of programs (seed 7). Every column is
printed as it was measured.

## Harness validation (stop conditions)

1. The disassembly baseline must score precision 1.00 at level M.
2. Mutation: in the baseline text, each event site the unmutated baseline scores correct
   is altered with probability 10% (seed 11): a stored or returned value gets +1, a call
   gets another target. The reported wrong rate over decided sites,
   wrong / (correct + wrong), must be within 2 points of 10%.
3. At least 30 `wrong` sites (fewer if there are fewer), sampled at random, are checked by
   hand against the planted program. At least 90% must hold before any number goes into
   RESULTS.md.

## Changes after the first number

The first five were made on 2026-12-15, the sixth on 2026-12-22, the seventh on
2026-12-25.

1. Phantoms are counted per static statement, as sites are. Counted per dynamic event,
   one runaway loop in a text outweighed every site.
2. The mutation check alters only sites the baseline decides, calls included. A site the
   baseline cannot decide stays unknown when it is altered, so the first form could not
   reach 10%.
3. Only defined events are scored (Events, above). Where the CPU returns a register the
   call stub overwrote, no text can be right.
4. Call arguments are scored, in a column of their own (Call arguments, below).
5. Arguments are scored at level M as well: a call that prints no argument passes the
   register x1 as it stands at the call, read from the text itself. At level S its
   argument is missing. Every table is also printed over all 1,025 sites
   (`--all-sites`), without change 3.
6. `adapters/extract.py`, which both tracks use, took `"://"` in a string for a comment
   and cut the body short. It reads on past it. No body of either seed changes by it.
7. The adapter reads what Jadart prints since 1.5.0 (#741): a label on a loop, an `if` or
   a block, which `break L;` leaves and `continue L;` starts again; `return (a, b);`, a
   record in two registers, of which `a` is x0 and the only one scored; and
   `Matrix4#clone(...)`, the callee with its class. `clone` of another class is another
   function, and wrong. A `break` or `continue` of a label that is not around it makes
   the text unreadable. Before this, 90 of the 880 sites of seed 20261215 were unknown
   only because the text was not read (RESULTS.md, "Track A").

## Call arguments

The generator passes one argument, in x1, set by the instruction just before the `bl`.
An argument instance exists for a defined call event when that instruction writes x1 and
the baseline knows x1 at the `bl`. Its truth is the CPU's x1 at the call. It is scored per
call site, with the same precedence as events, against the text's call that the
alignment paired with the CPU's call:

- correct: one of the argument values the text prints equals the CPU's x1;
- wrong: the text prints arguments, all are known, and none equals it;
- unknown: none equals it and at least one is unknown, or the call itself is unknown;
- missing: the text prints no argument (`clone(...)`), or the call itself is missing
  (including a function with no body).

The baseline scores 1.00 on it. The argument column is reported beside the table and is
not part of precision or recall.

# Track B: real functions of real apps

Track B scores Jadart and the baseline, by the same counts, on functions taken out of
released apps. Nothing is planted. This part of the file was written in two steps, each
committed before what it governs: how the apps and functions are chosen, before any app
was picked or decompiled; how a real body is run, before any text of a drawn function was
read.

## Which apps

`track_b/pool.py` lists every package of F-Droid whose newest arm64-v8a file is a Flutter
app, from F-Droid's index (index-v2.json, timestamp 1797797630992, sha256 in
`track_b/pool.json.gz`) and the first bytes of each libapp.so. The pool holds the package,
version, licence, sizes, sha256 and snapshot header of 556 apps. `track_b/choose.py` takes
from it, by machine:

1. The licence is one of a list of open source licences written in choose.py.
2. The snapshot's hash is one of the 13 listed in choose.py, Dart 2.19.6 to 3.12.2. 3.13
   and 3.14 are outside that range, though Jadart reads both.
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
snapshot, never from a printed text, so every text is held to the same runs.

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
throw, within 6000 steps), out of 40. A function that has none is *not run*. No text has
been looked at when that is decided. What stops one:

- *two entries*: the code starts with another function's miss handler, and no text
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
before it writes it, and stays out of precision and recall.

## How a text is run on it

`track_b/text.py` is the interpreter; `track_b/spell.py` holds how a text spells its
registers, locals, stubs and comments. They were written against functions of a fixture
that is not one of the 12 apps (Dart 3.12.2, 300 functions drawn with
`random.Random("fx")`): every group of misses was read until what was left was the text's
own. They were then checked on 300 other functions of it (`random.Random("fx2")`), where
every score stayed within 0.07 of the first sample's.

- **Unknown is no guess.** What the text does not say is unknown and spreads. A branch on
  it, a statement that cannot be read, a jump to a label that is not there or 20000 steps
  end the run, and what is left of it is unknown, not missing.
- **A value agrees** with the CPU's when it is equal under the width of the store or
  register; for a compressed reference, in its low 32 bits. An integer agrees with its Smi
  and with a box that holds it, a double with its bits and its box, a constant with
  another object of the same content.
- **Memory** is read at the width the CPU used at that address, else the one the body uses
  at that displacement, else as a compressed reference. A frame slot below the entry SP
  that the text never wrote is unknown.
- **`x.name`** is the field of that name in the class of `x`, where the class is known.
  Else it is whichever field of that name the CPU touched on `x`. More than one
  candidate: unknown. In a body with calls through the dispatch table `x.name` is a
  getter's call when the CPU touched no such field of `x`, for Dart spells the two alike.
- **`x[i]`** is `i` elements past element 0, and an element is as wide as the access. The
  text prints neither that width nor where element 0 is. They are what the CPU used on
  that object in that run, else what the element accesses of the body have in common, else
  unknown. Elements of four bytes from 0x17 on are typed data's, or a list's from its
  third on: the length the code reads says which, and where it reads neither the address
  is unknown. The index is taken as printed: `x[i / 8]` is not rounded, and an address
  between two bytes is unknown. No other index is tried where it does not fit.
- **A static field**, `Class.field` or a library's `field`, is the word that the number in
  its Field object gives in the thread's table of them. Where two fields read alike, or
  the table is not known, it is unknown.
- **A constant** is the object of the snapshot that the text spells, looked for among
  those the body loads and then in the whole pool: a string or a number by its value, an
  instance by its class and the fields printed, an enum value by its class and name, a
  type or a list of types by classes, arguments and `?`, a closure by its function. Two
  different objects that fit are unknown. One that does not exist is wrong where it is
  stored, passed or returned, and a comparison with it is unknown.
- **An integer** that a text says a compressed slot is equal to, or is not, is the Dart
  integer, as Jadart prints it, so the slot has to hold its Smi. It may be written as a
  sum. An ordering of the slot and arithmetic on it have the tagged word, as
  `x.f.toSigned(32) >> 1` does. Where the CPU did not make that load, the slot may also
  hold a plain word, and the comparison is unknown when the two readings differ.
- **A catch entry** is not run: nothing in a drawn run throws into one. A body ends where
  its catch entries begin, as it does at its last line.
- **A branch on an unknown value** whose two ways meet again with nothing between them but
  a write barrier is no stop: either way leads to the same.
- **A callee** is known by its address where the text gives it, else by its name among the
  functions the body calls. If two share the name, it is the next of them that the CPU
  calls. A name the body does not call directly is a call with no callee told: right for a
  dispatch call, unknown for a direct one. A named callee for a dispatch call is wrong.
  With a class before it, `Class#name(` or `Class.name(`, and a library before that,
  only a function of that class and name will do. If the body calls none, the call and
  what it returns are unknown, whatever the CPU called.
- **`x.dyn:name(...)`** is a call with no callee told, as a dispatch call is. The name has
  to be one that a lookup record in a pool slot of the body holds, else the call is
  unknown. If the body looks up several names, which of them this call has is not checked.
- **A result** is a double when the code reads d0 first.
- **M and S** as in track A. In both, a text that runs off its end makes no return.
- **A register that carries no argument** (x0, x8 and up, d8 and up) is unknown until the
  text sets it.

Readings of Jadart's own forms, each in its favour:

- A parameter in its header that the caller passes on the stack is read from the slot it
  has there, and `this` of a function that lists none from the receiver's.
- An array constant printed with its place in the pool is that constant.
- An instruction it leaves as one (`ldar x0, [x17]`) is carried out as written.

## Counts and intervals

Matching, the four labels, phantoms, precision and recall are track A's. Only the
alignment is stricter to state: of all pairings in order, one with the most correct pairs,
and among those one with the most pairs. A drawn function for which no text is printed is
missing in full.

Intervals are 95%, from 2000 resamples (seed 7), twice: over functions, and over apps.
Functions of one app share its Dart release and its style, so **the interval over apps is
the one a claim about another app rests on**.

Before a table is believed: the baseline must score 1.000 at level M, a 10% mutation of a
text's right events (seed 11) must turn 10% of the baseline's wrong, within 2 points, and
30 events drawn at random, checked by hand against the disassembly, must hold at 90%.

## Changes to track B after the first number

The rule, the apps and the 600 functions have not changed. The readers had met one Dart
release before the first scores on the twelve apps; these are the changes since.

The truth (`machine.py`):

1. A double that a call returned and the body looked at before handing it on was compared
   as x0 only. d0 is accepted too.
2. A raw address used with an index is now drawn as an address. An integer near 2^64 made
   the emulator report a read elsewhere than where the code reads.

The readers:

3. `this` of a function that lists no parameter and has it on the stack, and an array
   constant printed with its place in the pool.
4. The barrier's branch above, an allocation of `_X` where `X` is allocated too, the
   start of an array of 32 bit numbers, and `"://"` in a string, which was taken for a
   comment and cut the body short.

The last one came after a first full table:

5. A number box that a text makes itself agrees with the number in it, as above. The code
   makes one only for a number that is no Smi.

Made on 2026-12-25, when the tables were scored again with a later Jadart, whose text has
forms the readers did not know (#741). What was drawn and what the CPU did are the same:
the recorded events of the eight sample functions are equal to the byte.

6. The forms above are read: a class before a callee, static fields by name, types,
   closures and lists of types by value, `x.dyn:name(...)`, labels as in track A,
   `return (a, b);`, `float32`, `isInfinite` and `isFinite`, and where catch entries
   begin.
7. `x[i]` counts elements, as Jadart's text has done since #697. The reader took `i` for
   the machine's index before, and tried twice and half of it too, taking the one that
   reached the CPU's element. That is gone.
8. A name with a class before it no longer falls back to any function of that name.
9. A number box whose number is known to be another one than the CPU's is wrong. It was
   right when the box itself was the same object.
10. Which pool slots a body loads: an address made by two additions is followed, and a
    register that was written over no longer counts as one.
11. A 32 bit load that the code untags (`sbfx x1, x0, #1, #0x1f`) left a Smi, as one it
    unpacks to a pointer left a reference. It was read as a plain word, so a text that
    says 1 for the Smi 1 was wrong and one that says its tagged word 2 was right.
    The rule for an integer above came with it: only an equality reads the slot so.
12. `true` and `false` in a constant are the two objects of that name. Either stood for
    both before, so a constant that differs from another in that alone was not found.

A review of changes 6 to 12 found texts that were wrong and scored right. No label of the
575 functions differs with these:

13. The second half of `return (a, b);` is compared with x1, and a record that is not of
    two values is not read. The trace keeps x1 at the return for it, so the recorded
    returns have one value more than before.
14. Where element 0 of a list of 32 bit words lies follows from the length the code reads.
    It followed from the constant in the text's index, so `x[i + 2]` was right for `x[i]`.
15. `== 1 + 1` is the integer 2, as `== 2` is. It was the word.
16. Through Dart 3.0 a type's arguments are the last of its vector, as many as the class
    takes. Any run of them fitted before, so `Map<String>` was `Map<String, String>`.
17. The field a text names in `InitLateStaticField(X)` has to be one the body loads.

## Audit of the readers

The readers were written beside Jadart, by people who know its text best. So every event
of Jadart's that is not correct is read against the disassembly, the CPU's path and the
path the text took. An event is a *scorer fault* when the text, read as its author means
it, says what the code does, or says nothing where the scorer has it say something wrong.
The reader is then mended. This reads no event labelled correct: only the hand check
does, so it is the one check here against a reading too kind to Jadart.
