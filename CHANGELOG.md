# Changelog

Notable changes to jadart. Dates are the day the work landed on `main`.

The version number covers the **interface**, not the internals: the command set and their
options, the exit codes, the shape of `--json`, and the names re-exported from the `jadart`
package (`header`, `program`, `verify`, `export`, `decompile`, `strings`, `selectors`,
`constants`), and the exception classes those raise.
Everything under `jadart.*` submodules is implementation and may move in a minor release.
A new Dart format epoch is a minor release, because it only ever adds binaries that parse.

## Unreleased

### Added

- **The open benchmark has a track B: real functions of real apps.** Track A plants
  programs from the generator Jadart is fuzzed on, which favours it. Track B takes 12
  Flutter apps of F-Droid and 50 functions of each by a rule fixed before any tool saw
  one, steps the real code on an emulated CPU in made-up states, and holds each tool's
  text to every store, call, return and throw. 575 of the 600 can be run. Of 3,197 events
  Jadart shows 98.7% right, 42 unknown and none wrong; dae 89.2%, AOTopsy 80.4% and
  flutterdec 8.3%. `bench/RESULTS.md` has the intervals, the first scores beside the final
  ones, how often the reading of each rival was at fault in the events checked by hand,
  what the track is biased towards and what Jadart loses: mostly a value read back from a
  frame slot whose write the text never shows (#600).

- **Tier 3 reads x86_64.** `lift`, `decompile`, `export` and `ffi` print pseudo code for
  an x86_64 build, `--dart` and `-j` included; they stopped at tier 2 and refused it by
  name. Each instruction is rewritten as the rows the arm64 lifter reads, so every rule
  about a stale value, a join or a store holds there too, and the body comes back with
  that machine's names, `rax` and `rdi`. An instruction that is not modelled prints as
  itself and drops what it may have written: 989 of the 195,454 lines of the fixture.
  The gate was set before the work: `semdiff` holds 9 of 9 checks against the bench app's
  source, and `irfuzz --x64`, which runs crafted code on an emulated CPU beside the text
  printed for it, compared 5.0 million values over 10,000 programs with no mismatch. Of
  2,195 functions named once in both builds of the app, 85.9% make the same calls as on
  arm64, 97.7% hold the same strings, 79.1% touch the same field offsets and 92.6% return
  the same expressions; the two builds are of two SDK releases, which is most of the rest.
  `diff` and `hook` still read arm64 only and say so (#589).

- **`semdiff` scores builds given on the command line**, named by release and machine, as
  well as those of the corpus (#589).

- **`bench/` has a second flutterdec row, fed by Blutter and an APK.** The first row used
  the backend that recovers no names. With Blutter it prints 281 of the 500 planted
  functions where it printed 156, and recall is 0.286 against 0.160 (0.286 against 0.138
  on seed 777) at a precision that is not told apart. The 219 it misses are in `dart:`
  libraries, which Blutter leaves out of the dump flutterdec reads. The rivals now run on
  Linux too, in a network namespace, and `bench/rivals/run.sh` runs nothing where it
  cannot deny the network. AOTopsy, dae and flutterdec built for Linux score exactly what
  the macOS binaries did. (#599)

- **`export --dart` and `lift --dart` print text that parses as Dart.** Tier 3 is
  pseudo-Dart, and `f(...)`, `name@123`, `a u< b`, `goto L;` and a label before a
  closing brace stop a Dart parser: `dart format` took 1,581 of the clean fixture's
  8,194 bodies and none of the open benchmark's 500. With `--dart` the same text is
  respelled token for token, `f(unknownArgs)`, `name$123`, `ult(a, b)`, `goto(#L);`,
  `asm("csel x2, x16, x2, ls");`, and every file begins with the declarations of the
  eleven words the mode adds. All 8,194 bodies of the clean fixture, all 8,188 of the
  obfuscated one and all 500 of the benchmark now parse. Nothing is lifted twice and
  nothing is guessed. Every unknown is still a word to count, a jump is a call Dart
  reads as never returning, and `jadart.dartspell.unspell` gives the default text
  back character for character, which is how the benchmark scores the two spellings
  equal, site for site. The text parses and is not a program: `dart analyze` still
  reports about 87,000 errors on the clean fixture, names that no file declares, and
  the mode does not declare them away. Without the flag the tree is byte for byte
  what it was.

- **`bench/` scores Flutter decompilers by running what they print.** Each tool
  decompiles a copy of the clean fixture with 500 generated programs planted over real
  bodies, and the text it prints for each is run under one interpreter and compared with
  the CPU, store by store, call by call and at the return. Jadart 1.5.0, AOTopsy 1.6.0,
  dae 0.1.17 and flutterdec 0.1.0-alpha.4 are scored, on two seeds, with intervals and
  hand checks of every rival's wrong, missing and unknown sites. Jadart leads on values
  (precision and recall 0.997, where the rivals reach 0.81 to 0.88 and 0.16 to 0.57) and
  trails on speed and on output that parses as Dart. The programs come from the
  generator Jadart is fuzzed on, which favours it; `bench/RESULTS.md` says so first.
  `bench/rerun_jadart.sh` reproduces Jadart's rows with no rival installed.

- **`tools/tagwatch.py` names every Dart tag whose hash is not registered.** A release
  that moves the snapshot format used to surface as a user's UnknownEpoch report. The
  tool hashes every stable and beta tag from 2.19.6 up, from the recorded table
  `tools/tagwatch_hashes.json` or from the tag's own source when the table lacks it,
  and exits 1 naming each tag versions.py cannot read and nobody has acknowledged.
  Every stable tag is registered. The 43 older betas that are not are acknowledged in
  the table, each with its reason, such as a beta its registered stable release
  superseded. `3.15.0-118.1.beta` is not, so the tool fails today naming it. It reads
  Dart tags only: a Flutter beta whose Dart build has no published tag is not seen.

### Changed

- **`docs/lift-cost.md` says where the time of a lift went.** Every change to the lifter
  since 1.1.0 was timed against the one before it. Fourteen cost 3% or more, twelve of
  them between 1.2.0 and 1.3.0, and the page names each with what it bought. A lift takes
  0.91 of the CPU it took on 1.5.0 and 3.26 times what it took on 1.1.0. That speed is not
  back: the time goes into checks that change what is printed (#596).

- **A lift leaves nothing behind for the garbage collector to find.** The step that walks
  a body once more for a slot a loop forgets called itself, and a function inside another
  that names itself is a reference cycle: the graph and the walk of every function lifted
  stayed in memory until a collection, whether it was walked again or not. On both arm64
  fixtures that was 3% of the CPU of a lift. Its caller asks again instead, and what is
  printed is the same (#596).

- **Tier 3 takes another 7 to 11% less CPU, and prints the same.** What an operand or a
  mnemonic says was worked out once and then fetched through a function 18 million times
  a lift; it is a plain lookup now, and a lift of the clean fixture makes a third fewer
  Python calls. What a function reads first is followed from its entry and no longer
  read off the liveness of its whole graph, a call asks only the registers that are live
  after it, and four analyses of a whole body are left out where the body has nothing
  for them to find. Peak memory is 2 to 3% lower. With the entry before this one that is
  about 0.85 of the CPU, so `lift` is still more than three times what it was on 1.1.0.
  No single step is behind that: no line of the lifter is over 1.5% of the time, and
  what each check costs is in the pull request (#596).

- **`bench/plant.py replay` plants each program at the host its row records.** It
  worked the hosts out again, every named code range of 400 bytes or more and then
  every Nth, and stopped on an assert when they were not the recorded ones, so a
  loader change that added or dropped one range anywhere left no recorded seed to
  score. Each row is now checked instead: a range of its size and name still starts at
  its pc, and its callee at its own. The first row that does not hold, or is malformed,
  is named and nothing is written. Both seeds plant the same bytes as before (#598).

- A call into the runtime prints as `runtime_0x470(...)`, named by its entry's Thread
  slot, where it printed `THR.field_0x210(...)`, and `lift -j` lists it under a new
  kind, `runtime`, where it was `indirect` (#578).

- **`export` into a directory that already holds an export needs `--replace`.** It used
  to write over it, and now exits 2 with an InputError that names what it found and the
  two ways on, before the binary is read. Re-running `export` into the default
  `jadart-out` is the common case. `jadart.export()` takes `replace=True` for the same,
  and `tools/bench.py` passes it, since it exports into one folder several times.

- The benchmark now remembers the last release. `tools/bench.py --check` held each
  change to 1.5 times the baseline before it, and since every change that moves a number
  retakes that baseline, a run of small steps could add up to anything: lifting every
  code range of the clean fixture took 6.1 s on 1.2.0 and 18.4 s on 1.3.0, and no single
  change tripped the check. `--check` now also holds the run to
  `flubench/bench/release.json`, the same workloads measured on 1.5.0 and retaken only
  when a release is cut, with the same limits, whatever baseline `--file` names. It
  judges only on the machine and Python that file names, and says so elsewhere.

- **Stable Dart 3.14.0 to 3.14.3 is named as supported.** The 3.14 entry was registered
  from the beta Flutter 3.50.0-0.4.pre ships (#449), and the stable releases were only
  predicted from source to share its hash. Four official SDKs now prove it: 3.14.0,
  3.14.1, 3.14.2 and 3.14.3 each carry `6b959e99...` in `gen_snapshot` and its sibling
  binaries, and each writes it into the header of an AOT snapshot it compiles. The hash
  is the VM's own compatibility key, so a stable build reads as the beta does. No app
  fixture built by a stable 3.14 Flutter exists yet. `jadart --version`, the README and
  docs/support.md say 3.14.0 to 3.14.3. The entry still claims 64-bit compressed
  pointers only, so the uncompressed desktop snapshots those SDKs build are refused by
  name.

### Fixed

- **A slot a loop forgets keeps what the trips store when a goto comes back to its head.**
  The line that writes such a slot's first value above the loop stood below the label of
  the loop's head, so a `goto` back to that label ran it again on each trip and put the
  first value back. It stands above the label now, and each `goto` that reaches the head
  from above the loop writes it too. On the clean x86_64 build one body printed so, a
  decoder that lost the character it had read. No body of the two arm64 fixtures does,
  and both exports are the same byte for byte. The x86_64 oracle found it (#589).

- **A word read off the frame through a copy of SP or FP has a name before a store to
  the frame.** `mov x2, x15`, `ldr x2, [x2]` and a spill to that slot printed the read
  behind the spill, which prints no line, so `SP.field_0x0` said the word the spill had
  put there. It is `var t0 = SP.field_0x0;` in front of it now, and in front of a store
  that prints raw. The two arm64 exports are the same. The x86_64 oracle found it (#589).

- **A register that a goto takes back to a loop's head as a lost value is unknown there.**
  It kept, on every trip, the value it had on the way in from above, which only the first
  trip has: `var t4 = 16;` below the head's label for a register the loop had written
  since. It reads `x0_unknown` now. And a store to the frame that prints raw counts in
  what an arm of an `if` or a loop leaves of the frame's slots. The two arm64 exports are
  the same. The x86_64 oracle found the first (#589).

- **`x15 = SP;` is printed above an `if` of two tests.** Where a loop past the `if`
  moves SP by a register, that line says where SP was, and its place was the block of
  the second test, which has no line of its own: `if (x1 != 0 && x2 != 0)` and then
  `x15 -= x5;` off an x15 no line had set. No body of the arm64 fixtures has it. The
  x86_64 oracle found it (#589).

- **`>>>` and `/` keep their brackets, and a sum ending in a 32-bit read is not 32 bits
  wide.** `(x1 >>> x2) + 1` times x3 printed with no brackets, which Dart groups another
  way, and `x1 + x2.toUnsigned(32)` was taken for a 32-bit value whole, so a 32-bit read
  of it was not printed. No body of the two arm64 fixtures holds either, and both exports
  are the same byte for byte. The x86_64 oracle found both (#589).

- **A field read before an `await`, a `yield` or a late field's initializer is printed
  before it.** The value was spilled over the call and its text, `x1.field_0x18 * d0`,
  printed where the slot is read back, below the call. That call runs code of the
  program, which may write the field, so the line could say another value than the
  machine holds. It has a name now, set above the call, as over a call to any function.
  A stub that allocates, checks or throws runs none of it and costs no name, as before;
  one that is not known to counts as a call. Found while building #589.

- **The same binary prints the same text in every run.** Two names could swap places
  between two runs, `if (!(t1 >= t2))` in one and `if (!(t2 >= t1))` in the next, where a
  comparison read two double registers last loaded as `q0` and `q1`: each took its name at
  that read, and the two were read in an order Python picks anew for every process. Eight
  places in the lifter read registers in such an order and all of them go by name now. No
  function of the fixtures or of the three apps tried has the case (#596).

- **The names no line sets are gone from nearly all code.** `_computeSizes`, as #575
  reports it, was right since #631. A check of every name declared ahead and set on no
  way in found six more causes. A `switch` arm behind a jump table, which no edge
  reaches, lost a call's double: `get:textScaleFactor(...)` on its own line and then
  `t10 != t11`. A write barrier a deferred unit calls through the thread was a call that
  destroys the list being filled, `x2_unknown` after each store in tsdm_client's `pm`.
  A double constant nothing reads was proof that a function returns one, `return
  d0_unknown;` in `set:gridDelegate` for `return NULL;`. `add v2.4s, v0.4s, v1.4s` and
  `eor` on vectors printed no line, and the store past them stored a name no line sets:
  they print raw, as `fadd v2.4s` does. And a slot read past a loop could spell a name
  the loop had given up: it reads as the value the name stood for, or as the slot where
  that is not known. A block a `goto` alone reaches took the marks of the loop printed
  before it, `t67.field_0x20 = NULL;` for a field of `t5` in jsdict's `visitSelector`:
  what is lost there is what that `goto` had lost (#575).

- **More calls through the dispatch table list their arguments.** Of the 1,575 calls to an
  unnamed selector on the clean fixture 746 print `(...)` where 889 did, and 1,543 of
  2,721 on the obfuscated one where 1,676 did. What a function is handed when it is
  entered counts now: a getter its receiver, a closure nothing in a register, and any
  other no more than each direct call to it leaves a value in, so the first call of
  `evaluate` prints `a1.sel_m0xfec()`. The stubs that are calls to the allocator destroy
  every register, so the closure made for a call is its argument:
  `removeListener(new Closure(_updateTicker, this))`. A copy the call leaves nowhere else,
  and a move right before it, are written for it. x4 is no arguments descriptor where the
  body left a value of its own in it. Where the offset has a name the functions there say
  how many arguments a call has: `_fastSetRange(t9, t10 - t9, t11, t12)`.

  Two writes no longer count as an argument. A try starts a block with no label, where
  the register allocator reads values back that no call takes, and `mov v1.16b, v0.16b`
  is one of its moves and was taken for an instruction. In two published apps they made
  a third argument for `get:iterator` and for `childForSlot`. In a function that catches,
  only a value an instruction made counts, and five lists of the fixtures are `(...)`
  again for it. An offset with no name keeps `(...)` where only the functions there say
  that a call has arguments: the snapshot drops a getter whose code another function has,
  and it may be the one that is called (#571).

- **A label a goto reaches reads no value from one way in for all of them.** A field loaded
  above a split was given a name on the one way to the label that stored to memory. The
  name was dropped at the label, as the other way never sets it, and the register printed
  bare: `if (x6 & 1 == 0) {`, the x6 the function came in with, where the CPU tests the
  field on both. Each way in sets a name for such a register now, and where one cannot, the
  register reads as `x6_unknown`. A register nothing writes, or only a line printed raw,
  stays as it was. The same shape printed wrong in five more ways, all corrected: a label
  on a cycle that is no loop's head read `4 - 1` on every trip, a label past a loop read a
  name the loop had taken back, a label took an FP value from the code printed above it, a
  goto out of an arm skipped the line that set the name it went on to, and a part of an arm
  that never reaches its end lost the register it writes. A frame slot that two ways to a
  label fill with different values reads as the slot, `(FP - 16).field_0x0`, and not as
  what it held above the `if`. Of 10,800 generated functions 220 printed a wrong value, and
  14 do. In those 14, code no edge reaches jumps to the head of a loop, and what it writes
  reads bare past the loop. No function of either fixture has that shape or changes by more
  than the numbers of its temporaries.

- **A spill among a switchable call's pushes is kept, and the call keeps its list.** `x9`
  stored in the frame slot above two pushes printed one of two ways, and neither said all
  the rows do: stored off SP, the slot read raw after the call, `return (FP -
  8).field_0x0;`, and stored off FP, the call lost its arguments. Both print
  `pool_0x18(x1, x2);` and `return x9;` now. A store off FP between the pushes is passed
  over where its place against SP is known and outside the list. A store off SP is the
  slot's where each call after it is shown to end its list below. No such store is on
  either fixture, and their output is the same (#579).

- **A read through SP is a slot only where a row says where SP is.** `add x15, x15, x2`
  and then `ldr x0, [x15]` printed `var t0 = SP.field_0x0;`, as a read before the `add`
  does. The move prints now, `x15 = SP + x2;`, and what goes through x15 after it is off
  `x15`: `var t0 = x15.field_0x1;`. So do a load into x15, a copy of another register and
  a write-back by a register. A push there prints as the store it is, a call that takes
  its arguments off SP prints `(...)`, and a store through that SP drops the slots off FP
  it may write. SP is known again from FP, in a frame that starts at it, and from the
  copy a leaf FFI call keeps in x19. A frame size loaded into x17 is the constant it is,
  so a slot is found across it. A move nothing reads SP after prints nothing. On both
  fixtures one body changes, the stub that resumes a suspended function, which now says
  where the frame it copies goes: `x15 = SP - t0.field_0x8;` (#581).

- **A slot both arms of an `if` fill reads as one name after it.** A value or its default
  stored to a frame slot on the two arms of an `if` was dropped at the join, so the arms
  printed nothing that said what they stored and the read after printed the memory:
  `ColorScheme.copyWith` ended `var t51 = (FP - 160).field_0x0; t50.field_0x84 = t51;`,
  and `ThemeData.lerp` lost the `if` that picks one of two fields whole. Each arm sets
  one name now and the read is that name. Only where the walk knows what both arms leave
  in all 8 bytes of the slot, no goto reaches the join and no frame address is in a
  register, which is two reads on each fixture (#572).

- **A string move is seen to change rdi and rsi.** On x86_64 tier 2 reads a condition past
  the rows that write no flag, and `?` where one of them wrote what the compare named.
  `movsd dword ptr [rdi], dword ptr [rsi]` shares its name with the SSE move and does not
  say it steps both registers, so `cmp rdi, rsi`, that row and `je` printed `if (rdi ==
  rsi)`, a test of the new values. It prints `?` now, as does a compare through `fs:` past
  a write to fs. A long `nop` no longer costs a compare against memory its condition. The
  flubench builds hold no such case and print as they did.

- Tier 2 ends a block at the x86_64 branches Dart is not known to write as well.
  `jrcxz`, `loop`, a jump behind `bnd` or `notrack`, `repz ret`, a far return and `iretq`
  ran on into the code after them, and `functions` and `xrefs` did not count a `bnd call`.
  `loop` takes one off rcx before it tests it, so it prints `if (--rcx == 0) {`. Nothing
  changes in the flubench builds, which hold none of them. (#589)

- **An allocation stub's header store names the object it makes.** The stubs and string
  intrinsics that allocate an object of a size they work out built its header from that
  size, and printed a raw `csel` and `(t1 + 1).tags = x2 | 0x5e09c;`. The store is
  `var t3 = new OneByteString(t0 << 32 >> 32 >> 1);` now, and what follows is stored in
  `t3`. The class is that of the constant, where the register is shown to add nothing but
  the size tag and the size is the one the rows reserved. The length prints where the
  size is the class's for it and the rows store it as the object's length, in 20
  of the 26 bodies on each fixture; a record and a suspend state, whose size is of no
  length, print `new Record(...)` and `new SuspendState(...)`. The barrier is a row of
  the stub and still prints. No `.tags =` line is left on either fixture (#577).

- **Tier 3 takes 6 to 8% less CPU, and prints the same.** It read the same things over
  and over: each range was decoded when it was lifted, again for what a call to it reads,
  and again after each call in it, 1.46 million rows on the clean fixture for 457,622
  instructions; 186 stubs had what they read worked out 2,740 times; and a function
  walked twice had its liveness, its calls' argument lists, its frame slots and its
  dominators worked out for each walk. Each is done once now. Peak memory grows by 3 to
  5 MB, and the exported sources of both fixtures are the same byte for byte. `lift` is
  still about four times what it was on 1.1.0: the cost came a little at a time, most of
  it over the 96 commits from 1.2.0 to 1.3.0, and is spread over what they added (#596).

- **Two tests join over an argument register or an `fcmp`.** Tests with one way out print
  as one condition, but not where a row between them wrote an argument or FP register, nor
  where the second compared doubles: `round` tested for a NaN, then for a value too large
  for a Smi, and reached the call for either with a `goto`. It prints `if (!(isNaN(t0)) &&
  (t0.toInt() >> 30) == (t0.toInt() >> 63)) {` now. What such a row writes must not be
  printed where the first test already left, so what the body prints there is asked, a
  call's list, a `return`, a stub and a jump out among it, and the tests stay apart where
  it may be. The clean fixture goes from 1,190 gotos to 1,036 and the obfuscated one from
  1,191 to 1,039, with no condition split that was one before (#592).

- A register read after a call destroyed it is named by it. A call leaves x4 with a value
  nobody knows, and a read of it printed `var t0;` and `return t0;`, a name no line sets,
  which looks like a lifting fault, or at a join `t1 = t0;`, which looks like a value. It
  prints `x4_unknown` now, the same in straight code, at a join and round a loop, and
  `x4_unknown_2` for what another call left there. (#587)

- **A call through the dispatch table lists its arguments where they can be counted.**
  The function that runs is not known, so most of these calls printed `(...)`: 1,300 of
  the 1,575 to an unnamed selector on the clean fixture. Two things count them now. Where
  every function the table can hold at that offset is a getter, or a method whose kept
  signature has no parameter, the call hands over its receiver and prints `()`. And a
  call destroys every register, so where the block sets argument registers after one, and
  the next register along holds nothing, what it set is the list: `evaluate` prints
  `this.sel_m0x628(t0.field_0x8)`. Of the 1,300, 889 still print `(...)`, and 1,676 of
  1,834 on the obfuscated fixture, which drops the functions the first needs. A register
  the caller may only be holding for later, a copy, a double beside an x register or a
  function at the offset that may take more all keep `(...)` (#571).

- **A slot a loop leaves holding its counter reads as the counter.** A loop that counts
  in a register and stores it to a frame slot each trip leaves the slot holding the
  count, and the code after it reads the slot. Every slot the loop stores to was dropped
  at its exit, so the read printed the memory: `get:length` ended `var t5 = (FP -
  8).field_0x0; return t5;` where its loop counts in `t3`, and the body never said what
  it returned. What each way out of the loop leaves in a slot is now noted, and where
  they all leave it the value of one name of the loop, the read after the loop is that
  name. 183 such reads on the clean fixture, in 99 functions (#572).

- **A register a loop zeroes is not carried into it.** The `eor v1.16b, v1.16b, v1.16b`
  that makes 0.0 counted as a read of d1, so a loop carried d1 round for nothing, and
  after a call it carried it from a name declared and never set: `var t0;` then `var t1 =
  t0;`. It reads nothing now. Four functions change on each fixture, by 11 lines out and 7
  in (#575).

- **A pop of FP that is not the epilogue leaves FP unknown.** strip_boilerplate blanks a
  pop of the FP and LR pair off SP by its shape, and every such pop was read as the frame
  chain, so `mov x10, x30; ldp x29, x30, [x15], #0x10; mov x30, x10; mov x0, x29`
  printed `return FP;`, the frame pointer the function came in with, where the CPU
  returns the word it popped. `Assembler::LeaveFrame` moves SP to FP right before its
  pop, and a pop is now the chain only with that move in front of it, blanked or not, as
  an FFI frame's already was. Past any other, x29 reads as the register and nothing off
  it is a frame slot (#581).

- **An object allocated in line is its own `new` through a spill of its pointer.** Where
  the pointer was stored to a frame slot and read back into another register, a header
  stored through the copy printed raw, `(t0 - 15).tags = 0x3e19c;`, and the one stored
  through the pointer itself after it printed as the `new`. The reload now holds the new
  object as a `mov` copy does, so the first header store is the `new` and the second a
  store to it. Only a word stored and reloaded off FP is carried, and nothing that may
  have written the slot or FP may stand between. The slot is the object too from then
  on: read back after the header, it printed `return t0 - 15;` beside a `new double();`
  nothing used (#576).

- **Track A of the benchmark read dae and AOTopsy a little too low.** Writing track B
  showed faults of the readers that track A shared. dae prints a run of register writes by
  the name of the register, and the lines were read as printed, not in the order of the
  code; a jump to an instruction that prints nothing was followed nowhere; and a field
  AOTopsy prints by name, `x20._alpha`, counted as unknown. Mended and scored again on
  both seeds, dae goes from 0.805 to 0.808 in precision and from 0.566 to 0.568 in
  recall, AOTopsy from 0.865 to 0.868 and from 0.493 to 0.507. Jadart and flutterdec do
  not move. Jadart stays ahead of every rival on both; but on the 72 programs with no
  loop it is no longer ahead of dae on precision, as `bench/RESULTS.md` said (#600).

- **The benchmark's readers of rival output are tested on every run.** `bench/` reads
  what AOTopsy, dae and flutterdec print with one adapter each, and nothing in the suite
  ran them: the benchmark's tests need unicorn, which CI does not have, and score only
  Jadart's text. A change that broke an adapter would have moved a rival's row in
  `RESULTS.md` and passed. `bench/samples/` now holds a few bodies of each tool's
  recorded output, cut from the scored run, with what the CPU did for each, and a test
  per tool checks which programs are found, where a body ends and the label of every
  site, with no rival binary, no unicorn and no capstone. Each regular expression in the
  adapters was broken in turn, and every break fails a test. The adapters and the scores
  are unchanged. (#597)
- **A call lists the arguments its caller passes on untouched.** A function that hands a
  parameter to a call in the register it came in sets no register for it, and the whole
  list printed `(...)`: `_completeError(...)` for `_completeError(this.field_0x24, a1,
  a2)`. A value whose only reader was such a list was dropped with it, the `if` that picks
  `ignoreCurrentFocus` in `findFirstFocus` among them. The register is listed now where
  the callee reads it, or the arguments descriptor counts it, and no way from the entry to
  the call writes it. On the clean fixture 6,601 calls printed `(...)` and 6,146 do. A
  block no edge leads to is left out, as a handler comes in with the exception in those
  registers (#573).

- **A call through a register can hand back two values.** A record of two fields comes
  back in x0 and x1, and x1 read after a direct call or a dispatch call is its second
  field, `t0.$2`. After a call through a closure's or an object's entry point the read
  was left to a name no line sets, `return t1 + t0;`. It reads `return t0.$1 + t0.$2;`
  now. A stub reached through a Code object off the pool, or through the thread, may give
  x1 back unchanged, and is left as it was (#583).

- **A value spilled just above a switchable call's arguments is not one of them.** A
  generic call pushes its type-argument vector first, one word above what the receiver
  load counts, and any store to that word was read as the vector. One made after the
  arguments were pushed is a spill to the frame slot there: `pool_0x1dc8(x9, x1, x2)` now
  reads `pool_0x1dc8(x1, x2)`. No call on either fixture is one (#579).

- **A block nothing reaches that jumps into a loop no longer takes a value from the code
  after it.** One that comes in past the loop's head was counted as part of the loop, so
  a register it alone writes was forgotten at the exit: a function that set `t0 = 8`
  before the loop ended `return x0;`, the value it came in with. The block is printed
  apart, under its note, and its jump already says the names were not checked for it, so
  the registers it writes are no longer the loop's. What it may store to the frame still
  counts, as it may be a handler, and so does a block that jumps to the head (#593).

- **A loop prints no write-back past the jump that leaves it.** Where every path through
  a loop's body ends in a `break`, a `goto` or a `return`, the names the loop carries
  were still written back at its foot, `break; t3 = t8; t5 = t9;`, lines that never run
  and that nothing reads. They are gone where the last line of the body is a jump, or
  closes an `if` whose arms both end in one. Five functions change on the clean fixture:
  `print.dart` had seven such lines in a row, `t12 = x10;` to `t18 = x9;`, each spelling
  a bare register (#590).

- **A value handed down a long chain of loops is carried through all of them.** Loops
  that each copy what the loop before them set take one more walk per loop to carry,
  and four was the most a function got. The sixth loop of such a chain read the bare
  register the first one wrote, `t1 = x2;`, the x2 the function came in with, and the
  first loop's copy was gone from the text. The walk is asked once for each loop of the
  function now, and still stops at the first one that carries nothing more, so a body
  with five or fewer prints as it did. Nothing changes on either fixture (#584).

- **A call's result made in a loop is carried out of the loop.** A loop that called
  out left the last call's result in x0, and the code after it read x0 bare: `return
  x0;`, the value the function came in with, where the machine returns what the last
  call gave back. The body named the result inside the loop and dropped it. A register
  the loop's own rows write is marked lost at its exit, so a read after the loop is
  carried under a name on the next walk, and a call's writes were left out of that mark
  (#208), its result with them. The register a call in the loop names its result in,
  x0, d0 for a double and x1 too for the second of two values, now counts as the
  loop's own write, so the result is carried out from the head, the latch, an arm and
  a break, through a loop around the loop, and starts from the value the function came
  in with where the loop may not run. Registers a call destroys without returning in
  them are left as they were (#587). One function changes on each fixture, the same
  one: `parsePartialString` handed `chunkStringEscapeU` the x0 it came in with after
  its loop, where the machine holds the receiver the loop never changes, and now
  hands it `this` (#574).

- **`--dart` keeps the brace of a block as code when it keeps a line whole.** A line
  with no Dart spelling is kept as `verbatim("...")`, and a kept line that opened a
  block took its `{` into the string while the matching `}` stayed outside, so the
  braces no longer paired and `dart format` refused the whole file. A kept line that
  opens a block now prints as `if (verbatim("...")) {`, after a `} ` when it closes
  one too, and one that only closes prints as `} verbatim("...");`, so the braces
  pair and `unspell` still gives the printed line back. The printer writes no such
  line today, so neither fixture's export changes (#601).
- **`summary.txt` of an `export --dart` says how much of the tree is kept as text.** A
  line the spelling cannot express is kept as `verbatim("...")` and an instruction the
  lifter does not model as `asm("...")`, and both only showed to a grep of every file
  (#602). Two lines under `spelling` now count each, and the bodies that hold any:
  322 `asm` lines in 221 bodies and no `verbatim` line on the clean fixture and on the
  obfuscated one, the same with any `--jobs`. `export -j` carries the same counts as
  `kept`, with `--dart` only.

- **`tools/bench.py --check` no longer fails a change on the load of the machine.**
  `export` and `exportobf` run one process per core, so their time follows whatever
  else runs: a change to README.md alone failed at 2.4 and 3.1 times the baseline while
  tests ran beside it (#603). Their time is still measured and printed, and is now
  judged against neither the baseline nor the release. What it stood for is held
  elsewhere: the work they spread by `lift`, which runs in one process, their peak RSS
  by both files, the release now included, and the spreading itself by a test that
  fails when a parallel export lifts its bodies in the parent, which is how a worker
  that answers nothing would make it slower with nothing else to show.

- **A call into the runtime is named by the entry it calls.** Every such call reads the
  entry into x5 off the thread, the argument count into x4, and goes through the one
  CallToRuntime slot, so tier 3 printed all of them as `THR.field_0x210(...)` whatever
  they called: 98 calls in 88 functions on the clean fixture, to 35 different entries.
  Each now prints as the Thread slot its entry is read from, `throw runtime_0x470();` in
  `_indexSizeToHashMask`, with `()` where x4 is 0 and `(...)` where it counts arguments.
  The slot of the stub comes from each release's own offsets header, so a release with
  no row, or a call of any other shape, prints as before (#578).

- **A second export into one directory no longer leaves the first one's files.** The
  writers only add files, so exporting the clean fixture and then the obfuscated one into
  one folder left 304 files of the clean build beside the obfuscated tree, readable names
  included, and nothing said which run wrote which (#595). Such a directory is now
  refused, and `--replace` takes the earlier export away: only the names an export
  writes, and only just before the new one writes its first file, so neither a bad input,
  `--sigs` included, nor a failure on the way costs the old tree. An export is known by
  the `summary.txt` it writes, so a directory that holds `assets/` or `sources/` without
  one, a Flutter project say, is refused even with `--replace`, and nothing in it is
  removed.

- **`disasm` and `lift` find a VM stub by the name `functions` prints.** `functions`
  lists the stubs of a build by name, as `_iso_stub_InitAsyncStub`, but `disasm` and
  `lift` refused that name and took the stub only by its address. A name is now also
  looked up in the table the address path reads (#406), so every name `functions` prints
  reads back: all 85 stubs of the clean fixture resolve by name, each to its own range
  (#585).

- **A zero extension of a value already that narrow is left off.** A 32-bit copy of a
  4-byte load printed `.toUnsigned(32)`, and `uxtb`, `uxth`, `uxtw` and `ubfx` at bit 0
  of a value proved under their width printed a mask that changes no bit, as in
  `t5 = ... & 0x7fffffff & 0xffffffff;`. They now print the value. Across the nine
  binaries the tests export this removes 9,773 such masks from 2,265 functions. In 17
  of them an expression now under the 200-character naming limit prints in full at
  each use instead of under a name, so those grow (#586).

- **A tail call prints as the call it is, returning its result, not as `goto Name;`.**
  A jump out of the function read like a jump to a label and dropped the call's
  arguments. A type-testing stub now ends in `return SlowTypeTest(...);`, a monomorphic
  entry in `return SwitchableCallMiss(...);` and `_resume` in `return Resume(...);`,
  and a jump to a function lists the arguments a `bl` there would. A class's allocation
  stub that jumps through a Thread slot prints `return new C();`. This changes 12,196
  functions across the nine binaries the tests export, each only in that line (#588).

- **A call no longer reads a pushed word that a narrower store wrote part of.**
  `str x2, [SP]; str w9, [SP]; bl foo` printed `foo(x1, x9)`, where the word's top half
  is x2's and not x9's. A `w`, `h`, `b` or `s` store over a word of the outgoing area
  now leaves the call's list unread, `foo(...)`, also where only one arm of an `if`
  stored part of it. None of the nine binaries the tests export stores part of a pushed
  word, so their output is unchanged (#580).

- **A register written under one spelling no longer reads as untouched under another.**
  d0, q0 and v0.16b are one register, but a write to d0 left q0 reading as the value it
  held when the function was entered: `ldur q0; fmov d0, #1.0; stur q0` printed
  `x20.field16_0x8 = q0;`, and an `if` whose arms differed only that way lost its test.
  A write that zeroes the whole register now makes every spelling read zero, and any
  other write leaves the others a value the lifter declares unknown, `var tN;`. The two
  fixtures change in 19 functions each, 18 of them only in the numbers of their temps
  (#591).

- **A loop that keeps a value in a frame slot prints the stores it reads.** Tier 3 forgets
  at a loop's head a slot the loop stores a new value to (#109), so the reload prints as
  the memory it is, `(FP - 8).field_0x0`. But a store to a frame slot is a spill and
  printed nothing, so no line wrote that cell, and a counter kept in a slot read as a
  loop that never ends. The slot's value on the way in is now written before the loop,
  and from there on each store to its bytes prints. A loop counting a slot down from 3
  now returns 21, as the CPU does. Spills no loop forgets still print nothing; the
  fixtures do not change, and 19 functions over the seven apps of the sweep do (#582).

- **A type test the walk strips no longer leaves its class id behind.** Where the walk
  drops a type test, the load that fed it stayed: `var t0 = 60;` and an `if` that sets
  `t0` from the `tags` field, read by nothing, because taking the dead name would have
  left the arm empty. `get:_error` on the clean fixture printed four lines for a getter
  that returns one field. An `if` whose every arm holds only names nothing reads, and
  whose conditions make no call, now goes whole. Unread class id names fall from 605 to
  13 on the clean fixture and from 11,409 to 247 over the nine binaries of the sweep. A
  loop, a label, a jump or a call keeps the `if` as it was (#570).

- **A runtime call that never returns prints as a throw.** Where the compiler puts a
  `brk` right after a call, nothing follows the call, but tier 3 printed it as a call
  that returns, so under an `if` the arm read as going on into the code after the join.
  `_indexSizeToHashMask` on the clean fixture printed `THR.field_0x210(...);` and then
  `t2 = 0;`, which a negative shift count never reaches. Such a call now prints as
  `throw THR.field_0x210(...);`, as a call to a stub that throws does. That is 47 calls
  on the clean fixture and 1,646 over the seven apps of the sweep. Only a `brk` that is
  the very next row counts (#594).

- **`jadart serve` always hears a stop.** Python runs a signal handler between bytecodes,
  so a SIGINT, SIGTERM or SIGHUP that landed just as the server went back to wait for
  the next client was only seen when that wait ended: at the next request, or after the
  idle time, 30 minutes by default. The server now waits at most a second at a time and
  keeps the idle clock itself, so a stop is seen within a second, `--idle N` still stops
  N minutes after the last request, and `--idle 0` still runs until stopped.

## 1.5.0 - 2026-12-15

Upgrading from 1.4.0. Every command and option of 1.4.0 is still there, and each exit
code means what it meant. A few things a script may hold on to are different:

- Tier 3 bodies changed in many functions: names where bare registers stood, `u<` for an
  unsigned compare, `await`, `new Closure(f, ctx)`, doubles and const instances where pool
  offsets stood. Temporaries such as `t3` are numbered differently. Match on what a line
  does, not on the number.
- `-j` prints one compact line when stdout is not a terminal, and indents only on a
  terminal. The parsed value is the same.
- `export` writes every piece of code: closures and field initializers after the classes
  of their library, and code with no known library in `sources/_ranges/` (`_ranges~2` on
  a name clash). `--app` leaves that code out and says how much.
- `summary.txt` has new lines (`ranges`, `bodies`, `code X of Y bytes ... printed`, and
  the counts left out), and its methods line ends in "in the files of their libraries".
- `jadart.export()` has `max_methods=None` (was 200) and `jobs=1`; its stats gain
  `no_code`, `cut_methods`, `ranges`, `bodies`, `bytes_printed`, `bytes_total`, `percent`.
- `jadart export` runs in several processes, one per CPU up to 8 and within a quarter of
  memory; `--jobs 1` gives one. The tree is the same bytes for any count.
- `xrefs` text prints the referring function's name after its size; `-j` entries in
  `referenced_by`, `called_by` and `may_be_called_by` gain `name` and `class` (`""` when
  none).
- `xrefs pool OFFSET` answers every slot, with a header line in text and `holds` in `-j`.
  A valid slot nothing labelled exits 0 where it exited 1.
- `lift -j` and `jadart.decompile()` gain `calls` and `strings`.
- `lift` and `disasm` asked by address print the name `functions` gives the range.
- The vm snapshot is read, so `functions`, `classes`, `selectors` and the rest name more
  and count differently, and a library prints by its url, `dart:core` (was `dart.core`).
- A refused vm snapshot is said once on stderr and in `notes` of `-j`, and `verify` fails
  G13 for it (Tier B, exit unchanged).
- A module snapshot, an arm64e build, a Dart bytecode file and a Windows PE file raise
  `NotReadYet`, exit 2, `"type": "NotReadYet"` in `-j`. It is an `InputError` and a
  `ContainerError`, re-exported from `jadart`. arm64e used to raise `UnsupportedTarget`.
- A header that counts more objects than the stream has bytes for raises `AllocError`.
- x86_64 builds answer `disasm`, `functions`, `xrefs`, `behavior` and `decompile -t 1` and
  `-t 2`, where they were refused. `-t 3` and `ffi` still refuse them.
- The Dart 3.14 beta hash (Flutter 3.50.0 beta) is read, Android arm64 compressed only.
- New: `serve`, `diff`, `behavior`; `--server` and `--server-wait` (or `JADART_SERVER`,
  `JADART_SERVER_WAIT`); `xrefs function NAME --graph`, `--depth`, `--direction`, `--dot`,
  `--whole`, `-n`; `disasm NAME --graph`, `--dot`; `constants FILE OFFSET`; `--jobs`.

### Added

- **`decompile -t 2` and `disasm --graph` read x86_64 blocks and conditions (#448).** A
  conditional jump prints what it tests, taken from the last row before it that writes
  flags: `cmp rdi, rsi; jl` is `rdi < rsi`, a `comisd` says its NaN case unless a `jp`
  ruled it out, and the Smi tag test `sar rbx, 1; jae` names the bit of the register
  copied before it. Where a row between changed what the compare read, or no operator
  spells the flag, it prints `?`: 77 of 43,671 conditions on the clean fixture. 87,118
  conditions of the two fixtures were run on a CPU emulator and none was wrong. Pseudo
  code stays refused by name, as docs/x86_64-design.md recommends.

- **`disasm`, `functions`, `xrefs` and `decompile -t 1` read x86_64 code (#448).** An
  emulator image or a Linux desktop build parsed, and every command that reads
  instructions refused it. Its rows now decode with their pool entries, THR slots and
  stub names as on arm64, and calls are named after the function or stub they land on,
  write barriers with the entry they take. Rows there are of any length, so a byte that
  does not decode ends the range as `.byte` rows and not a guess at where the next row
  starts. `behavior` gives each call's address. `ffi` and pseudo code refuse x86_64 by
  name. The bench app is in the fixtures built for x86_64, clean and obfuscated.

- **The Dart 3.14 beta that Flutter 3.50.0-0.4.pre ships is registered (#449).** An app
  built from Flutter's beta channel carried a hash jadart refused. Against 3.13 its
  format moved in two places: `LocalVarDescriptor` became a class of its own at cid 28,
  so every cid above it is one higher, and a new bit in a Code's state moved the one
  jadart read as "discarded", so every Code read as discarded and the fill after them
  fell apart. No release jadart supports writes a discarded Code, so that bit is no
  longer read at all. Like 3.13, the entry is gated on one Android arm64 build and
  claims 64-bit compressed pointers only. A stable 3.14 release is a new entry once its
  SDK has been read.

- **`behavior APP` says what an app reaches for, for a security review (#447).** A
  review of an unknown app opens on the same questions: does it open sockets, which
  crypto does it carry, does it touch files, storage, the clipboard, a webview, a
  platform channel or native code. Each was a search by hand over `classes`, `strings`,
  `xrefs` and `ffi`. `behavior` answers them on one page: per category, the library
  functions the binary carries and the functions that call them, each with its address
  and call site, the app's own package (the one whose library declares `main`) apart
  from other packages. The 21 categories are data shipped with the package
  (`behavior.json`), each entry naming its library and the API reference that documents
  it. A function belongs to a category only where the snapshot places it in a listed
  library, never by a substring of its name, and a caller is listed only where a `bl` to
  it is decoded; a load of its own pool slot is listed as a reference. What it cannot
  place, it counts: on an obfuscated build most code has no Function object and the
  report says so. On the seven test apps: 10 to 15 categories, 9 to 976 call sites
  from the app's own package, 1 to 6 seconds each.

- **`diff OLD NEW` says what changed between two builds of an app (#445).** Two exports
  diffed as text say everything changed, as every address, pool offset and `sub_0x`
  name moves when one function grows. `diff` pairs the functions of two builds, by a
  qualified name each has once, by code one function on each side has, or by where it
  sits (a call site, an owner, a dispatch table entry), and compares each pair on its
  raw instruction words with what moves taken out. A pair is `unchanged` only where that
  is proven: the same words, each operand taken out at the same place, and every call,
  pool slot, patched slot and static field, its initial value included, shown to be
  the same thing. `changed` is a difference read in a pair a name or its code pins;
  `undecided` is the rest, with the reason. In an obfuscated build a class taken by its
  class id, a superclass or a field offset makes a pair `unchanged by position`, named in
  each row and in `-j` and counted at the end, as class ids shift between versions. The
  dispatch tables are compared entry by entry on a line of their own, not per call.
  Functions only one build has are listed as added or removed; `--body` prints a changed
  pair's tier 3 bodies side by side. Each fixture against itself: all unchanged. Clean
  against obfuscated: 7,505 of 8,194 paired, 5,061 unchanged, 1,554 by position, 47
  changed, 843 undecided, in 0.8 s. FluffyChat against itself: 1.8 s, or 7.8 s and
  1.0 GB with the matching run forced. Time and memory stay linear in the input on two
  very different or crafted builds. A class id held only as an instruction's operand
  is compared as a number, not as the class it names.

- **The call graph around a function, and one function's blocks, as a graph (#446).**
  Reading the shape of the code meant chaining `xrefs` by hand. `xrefs ... function NAME
  --graph` now writes the function, its callers and callees, `--depth N` levels out (1 to
  6) in one `--direction`; `-j` gives `nodes` and `edges` with a `kind` of direct, pool
  or virtual, and `--dot` writes Graphviz with addresses as node ids and every name
  quoted, so a name with quotes, backslashes, newlines or `->` stays one label. A virtual
  edge is a call that may land there and is drawn dashed. The graph stops at 200 nodes
  and 1000 edges, keeps the nearest, and says what it cut; `--whole` writes every
  function. `disasm NAME --graph` prints the blocks the lifter builds, with start, end,
  instruction count and `fall`, `taken` and `jump` edges. On the clean fixture the depth
  1 graph of `benchFetchToken` is the one caller `xrefs` lists and the 6 callees
  `functions` counts; it takes 0.465 s against 0.461 s for `xrefs function`, best of 5,
  because it builds the index only for the functions it reaches. The whole graph, 8194
  nodes and 47358 edges, takes 0.78 s. Existing text and `-j` output is unchanged.

- **`lift -j` lists what each body calls and which Strings it prints (#444).** An agent
  had to grep `body` for both, and could not tell a call through a selector from one to
  an address. Each function now has `calls`, one entry per callee in order of first use
  with its `kind` (direct, alloc, stub, tail, virtual, indirect), its `va` where the
  callee is a range in the binary and a `count` where the body calls it more than once,
  and `strings`, one entry per pool slot with the text as printed and the offset `xrefs
  pool` takes. Both are recorded by the lifter while it prints, so a call printed
  `(...)` counts and a body printed flat has them too; `jadart.decompile()` carries them
  as well. Checked against the text of 30 functions per fixture: clean 107 calls and 22
  strings, obf 119 and 9, every one accounted for. Text output is unchanged byte for
  byte. Lifting all 8194 ranges of the clean fixture, best of 5, is 21.39 s before and
  21.64 s after; `lift -j` of `benchFetchToken` grows from 403 to 797 bytes.

- **`jadart serve` keeps one binary loaded, and `--server` asks it (#352).** Every
  command is a process of its own, and it spent nearly all of its time on work that does
  not depend on the question: `lift` of a 200 byte function out of FluffyChat's 26 MB
  `libapp.so` was 1.38 s, 0.004 s of it the lift. `jadart serve <libapp> --socket PATH`
  holds the binary in one process, and a command given `--server PATH`, or run with
  `JADART_SERVER=PATH`, prints what that process answers. The output, stderr and exit
  code are the ones the command gives on its own: compared byte for byte on 79 command
  lines per fixture and 128 on FluffyChat, 20 functions of 8 to 901,452 bytes among
  them, three passes each in different orders, no difference. On FluffyChat, each call a
  fresh process, best of 3, on its own and then through a server that has answered it
  once: `lift` 1.38 s and 0.09 s, `disasm` 0.81 and 0.09, `decompile` of a class 1.58
  and 0.16, `xrefs string` 1.23 and 0.07, `xrefs function` 2.51 and 0.10, `functions`
  5.54 and 0.07, `functions -f` 2.70 and 0.08, `classes -f` 0.69 and 0.08, `strings -g`
  0.68 and 0.16. `lift` of the 28 KB function is 1.94 and 0.35, which is the lift
  itself, `symbols -f` 1.00 and 0.27, and `info` is 0.05 and 0.07. The server keeps the
  whole call graph and never a part of one, so the first `functions` or `xrefs function`
  it is asked takes 5.5 s there even when it names one function. A command with no
  server named is unchanged: nine commands timed against the commit before in
  alternation, best times within 1.1 percent.

  Nothing is written but the socket, mode 0600, at the path given, and what the server
  keeps is in its memory (813 MB for FluffyChat after all of the above) and is never
  stored or read back. The socket has to be in a directory only its user can write,
  which `/tmp` is not, and a symbolic link at its path is not followed. A client is
  answered only by a server that read the same bytes (it sends the SHA-256 of its
  file), is the same build of jadart under the same Python and capstone as the server
  was when it started, and whose socket belongs to the same user; otherwise it says why
  in one line on stderr and answers by itself. It does the same when no answer has come
  in 10 seconds (`--server-wait`, `JADART_SERVER_WAIT`), and a server gives a client 5
  seconds to send its request. A served command may recurse exactly as deep as its
  client could have, so a body tier 3 prints flat for want of depth is the same body
  either way, and `-j` is indented or compact by what the client's stdout is. `export`
  and any command with `--sigs` always answer by themselves. The server stops after 30
  idle minutes (`--idle`). Unix sockets only, so not Windows.

- `constants <libapp.so> OFFSET` prints the one const list at that pool offset, the
  `@0xb9b0` a body prints in `const[47] @0xb9b0{...}`, with or without the `@`, in text
  and in `-j`. Following one label used to cost the whole listing: 173,012 bytes on
  FluffyChat's libapp.so, where the one table is 108 bytes at the median of its 550
  truncated lists and 26,526 at the largest. The list prints whole: a slot sharing
  another's list, or a long string the full listing printed earlier, is spelled out
  rather than sent to a line this run leaves out. An offset no list sits at exits 1 and
  says so, and prints no neighbour. Without an offset the output is unchanged.

- **`docs/x86_64-design.md` proposes how to read x86_64 code (#448).** An x86_64
  `libapp.so` parses and stops at structure. The page sets the x64 register roles and
  the calling convention beside arm64's, and the machine code each tier reads beside
  the form the x64 assembler emits, cited to the SDK at one pinned commit. It
  recommends capstone's x86 mode over a decoder of our own, says what variable length
  instructions break and how instruction boundaries are proven on each binary, sizes
  the change file by file, and stages it: tier 1 at about 750 lines, tier 2 at about
  450, tier 3 not proposed. No x86_64 binary was read for it and nothing is built, so
  `disasm` and `lift` refuse x86_64 as before.

- **`docs/whats-coming.md` reads three Dart SDK changes at one commit (#450).** Modular
  AOT module snapshots, dynamic modules run as bytecode inside the AOT runtime, and
  arm64e pointer authentication each change what a binary holds. The page cites the SDK
  source at one pinned commit for what each adds, says what jadart does with it today,
  and names the bytes a refusal would test. Nothing is refused by name yet: a made-up
  module header is an unknown epoch with stream bytes for a hash, an arm64e features
  string is said to name no architecture, and a bytecode file is an unrecognised
  container.

- `xrefs pool OFFSET` says what the slot holds, for every slot (#443). `lift
  benchFetchToken` prints `Future.delayed(pool_0x2d0, pool_0x96f0)`, and asked about
  either slot `xrefs pool` said no ObjectPool entry held it: only a slot the pool map
  already names answered. The clean fixture's tier 3 prints 1,666 distinct `pool_0x...`
  slots; `xrefs pool` answered none of them with a kind and answers all 1,666 now: 616
  const instances, 574 other objects by class, 210 runtime entries, 136 immediates, 46
  strings only the vm snapshot holds (#460), 37 lists, 26 doubles, 19 VM objects and 2
  ints. A VM object is one the VM makes before it loads a snapshot, or one of the vm
  snapshot's that is not a string, a Smi or an Array, which is all of it that is read.
  The text form prints one header line over the list it printed before, `// pool_0x2d0
  TypeArguments object`, `// pool_0x2138 DiagnosticLevel.info`, `// pool_0x3aa8
  immediate 0x406fe00000000000 (255.0 as a double)`, and `-j` adds a `holds` field to
  each entry: the kind, the class and value where the snapshot has them, an instance's
  fields by offset and name. What it reads out of the binary is escaped and cut as a
  string literal is, and an instance inside an instance is spelled two deep at most, so
  one that holds itself prints bounded. An offset that is no slot, off the grid or past
  the pool's end, is still a miss. `lift` prints the same bytes: both fixtures, every
  range, compared against the commit before.

### Changed

- **`export` decompiles in several processes.** One per CPU up to eight, and no more than
  a quarter of the memory of the machine or the container allows for; `--jobs N` sets it.
  On a 14 core machine the clean fixture went from 22.8 to 4.0 s and an app of 88,618
  functions from 150 to 24 s. Each process holds 75 MB of the one and 370 MB of the
  other, so 0.6 and 2.8 GB at the peak where one process took 0.1 and 0.5. The tree is
  the same bytes for any number, and an error comes at the point it came before. One
  process is still used on Windows, which has no `fork`, and by the `export` function
  unless it is told `jobs`.

- **A 32 bit compare of a small value reads it without a conversion (#417, #418).** A
  name had no bounds of its own, so a value a mask, a zero extending load or a loop's
  w writes held in 32 bits printed a conversion once it was named:
  `t3.toUnsigned(32) == 0xbc` for `t3 = ((a0.tags >> 12) & 0xfffff) << 1`. A name now
  keeps the bounds of the value it stands for, for the compare only; a join name keeps
  the weaker of its arms', a loop carried name is bounded where it comes in bounded and
  every write in the loop is to its w view, and a byte or half word element is under
  2^8 or 2^16. And a small integer's tagged word compared in 32 bits,
  `(x8 << 1).toUnsigned(32) == 0x44`, reads `x8 == 0x22` where x8 is proved under 2^30
  and the literal is even. A class id compare keeps its tagged literal, and an
  unproved value or an odd literal keeps the exact form. Across the nine binaries 1,352
  of 273,863 functions change, 3,385 lines, each a dropped conversion or a tagged
  compare read untagged.

- **`functions -f NAME` and `xrefs function NAME` read about what one name needs
  (#353).** A query for one name decoded every range that holds a dispatch site, 7,247
  of FluffyChat's 88,618, to learn which selector offsets the image calls, and built
  the whole pool map to read the slots that name a function. The offsets a range can
  spell are now read off its words, the dispatch table is voted only at the offsets
  whose row holds the name, only the ranges that spell one are decoded, and the graph
  reads only the pool slots that name a function. On FluffyChat `functions -f
  get:avatarUrl` goes from 2.88 to 1.43 s and `xrefs function` from 2.69 to 1.25 s,
  against 1.05 s for `symbols -f`, cold, best of 3. A name whose rows outnumber the
  class ids, such as `toString` or `==`, takes the old path, as do the reach tests past
  a cap. Output is the same bytes as before for both fixtures and 20 FluffyChat names,
  in text and `-j`.

- **A 32 bit compare of two references reads as their identity (#415, #416).** On a
  compressed pointer build two references share the heap's upper half, so `cmp w1, w2`
  is their identity test, and tier 3 printed it as two numbers:
  `this.toUnsigned(32) == a1.toUnsigned(32)` for `this == a1`, and a static field's
  value against the sentinel the thread keeps with both sides converted. Where one side
  is proved a reference, the receiver, a slot of the thread's block of cached objects
  (the null object, the sentinel, true and false, the stubs' Code) at the release's
  offsets, or a static field's value off the field table, the compare reads whole. The
  compiler compares a reference in 32 bits only against another tagged value, so the
  other side needs only to be a value the body did not compute. On an uncompressed
  build, or where neither side is proved, the exact form stays. On the clean fixture
  534 of the 793 such equalities read whole; across the nine binaries 15,199 of
  273,863 functions change, each line only by the conversions it lost.

- **Four kinds of file Jadart does not read are refused by name (#463).** A module
  snapshot from the modular AOT compiler, an arm64e build, a Dart bytecode file and a
  Windows PE file were refused with a message about something else: an unknown format
  epoch, a features string with no architecture, an unrecognised container. A lenient
  parse took the module header's format version and CPU name as a version hash and
  went on. Each now raises `NotReadYet`, an `InputError` and a `ContainerError`, whose
  one line says what the file is, that Jadart does not read it yet, and points at
  docs/whats-coming.md; `-j` gives `"type": "NotReadYet"` with the same four fields as
  before and exit 2. The tests are the page's and read a few header bytes: kind 3 with
  `81`, a CPU name and a NUL at offset 20 (kind 3 alone is kFullAOT through 3.12); the
  features token `arm64e` or Mach-O cpusubtype `0x80000002`; `33 43 42 44`; `MZ`. `info`
  and `info -j` print the same bytes before and after on 36 binaries, the two fixtures,
  27 corpus builds and seven apps. `info` on the clean fixture, best of 5, is 49.8 ms
  before and 49.0 ms after.

- **A pool slot loaded into a `d` register prints its double (#362).** `linearized`
  printed `return a0.toDouble() / pool_0x3aa8 / pool_0x79b8 * pool_0x7978;`, where the
  three slots hold the bits of 255.0, 12.92 and 100.0 and the `d` register they are
  loaded into says they are a double. It prints `return a0.toDouble() / 255.0 / 12.92 *
  100.0;` now. The number is written so that it reads back to the same 64 bits: -0.0
  stays -0.0, 1e16 is `1e+16`, the infinities are `double.infinity` and
  `-double.infinity`, the one NaN Dart spells is `double.nan`, and a NaN with any other
  payload, which no literal gives, prints as its offset as before. A slot loaded into an
  `s` or an `x` register prints as before. Tier 3 dumps of the nine binaries: 3,591
  ranges change, 18,564 lines out and 18,561 in (120 ranges and 1,106 / 1,107 lines on
  each fixture, 736 and 3,750 / 3,746 on FluffyChat, the most). Typical lines:
  `t1.field_0x20 = pool_0x7ed0;` is `t1.field_0x20 = 75.0;`, `if ((t12 - t6) >
  pool_0xc418) {` is `if ((t12 - t6) > -1e-10) {`, and `var t1 = t0.field_0x8 /
  pool_0x99c0;` is `var t1 = t0.field_0x8 / 1000000.0;`.

- **A pool slot that holds a const instance prints the instance (#363).**
  `DiagnosticsNode.message` printed `t0.field_0x24 = pool_0x2318;` and `t0.field_0x28 =
  pool_0x2138;`, and the snapshot states both objects: the slot's ref falls in a cluster
  whose class id names the class. They print `const _NoDefaultValue@19198569{}` and
  `DiagnosticLevel.info` now. An enum value prints by the `_name` it holds; any other
  instance as `const Class{field: value, ...}`, its fields by the names the snapshot
  keeps and by offset where it keeps none, an unboxed field as `?` since the snapshot
  does not say whether its bits are an int or a double, and a field it cannot spell as
  `?` too. What is read out of the binary is escaped and cut as a string literal is, the
  whole is cut near 200 characters, and an instance inside an instance is spelled two
  deep at most, so one that holds itself prints bounded. The instance compares as a
  reference, whole. A slot whose object the snapshot does not hold prints as before. Two
  objects can spell alike, as two `Color` constants do with their value unboxed, and a
  lift that printed both would join a branch that picks one of them as one value: a text
  that more than one object in the pool spells prints as the slot, so
  `ColorScheme.fromSwatch` keeps both arms. A crafted snapshot can name a class or a
  value anything, and `x1.field_0x8` or `t1` printed as a value reads as a register's
  field or a temporary: a text with a word the lifter spells itself, a register, a
  temporary, a parameter, `this`, a role such as `THR` or `PP`, a name it mints such as
  `field_0x`, `pool_0x` or `sub_0x`, or a keyword, prints as the slot. The words come
  from the lifter's own tables and patterns. Tier 3 dumps of the nine binaries against
  the commit before: 18,761 ranges change, 58,788 lines out and as many in (645 ranges
  and 1,562 lines on the clean fixture, 640 and 1,557 on the obfuscated one, 3,790 and
  12,215 on FluffyChat, the most). Typical lines: `t5.colorSpace = pool_0x77c8;` is
  `t5.colorSpace = ColorSpace.sRGB;`, `this.field_0x20 = pool_0xab40;` is
  `this.field_0x20 = const _RoutePlaceholder@39124995{};`, and `var t86 =
  layoutChild(this, pool_0xad08, t85);` is `var t86 = layoutChild(this,
  _ScaffoldSlot@71420462.snackBar, t85);`.

- **`follow` finds a join one way, off the dominator tree, and the scan is gone.** It had
  two: a scan that pushed a tag per arm forward in reverse postorder, and `meet`, which
  reads the same join off the dominator tree and which took over once the scans of a
  function had passed twice its blocks (#342). The scan, `FOLLOW_NEAR`, `FOLLOW_SWEPT`
  and what kept count for them go, 143 lines of `cfg.py` for 24, and with them the walk
  up `idom` that `structure` kept for a numbering it could not get: `_idoms` gives every
  block an idom numbered before it and the trees of the forest share no block, so
  `dom_numbers` never returns None there. Tier 3 of both fixtures and the seven
  app-sweep libraries is byte-identical to 1.4.0. Three alternating lifts of the clean
  fixture, 1.4.0 against it with every join read off the tree, took 23.76 and 23.40,
  23.31 and 23.25, 23.30 and 23.34 s of CPU. The crafted shapes, CPU microseconds per row at 500,
  1,000, 2,000 and 4,000 loops, 1.4.0 then this: #302's 4.7, 4.9, 4.9, 5.6 and 4.7, 4.9,
  5.1, 5.7; #311's 5.1, 5.4, 5.2, 5.7 and 4.8, 4.9, 4.9, 5.6, and with the trap shared
  5.1, 5.4, 5.5, 5.4 and 4.5, 4.8, 4.9, 5.1; #342's at 240, 500, 1,000 and 2,000 checks,
  the recursion limit raised, 7.2, 7.5, 8.9, 12.0 and 5.6, 6.1, 7.4, 10.4. Lines run
  inside `follow` per instruction, at 30 and 120: #302's 13.1 and 13.2 to 2.4 and 2.4,
  `meet` not counted; #311's 20.9 and 16.2 to 11.5 and 11.6, and 40.8 and 37.4 to 10.7
  and 10.7; #342's 96.4 and 101.4 to 15.2 and 15.2.

- **`xrefs` names the function behind each reference, so its printed output changes.** A
  reference printed as `0x23b720       168 bytes` now prints as `0x23b720       168 bytes
  FluBenchApp.build`: the name `functions` gives the range, after the class that owns it
  where the snapshot records one. A range with no name still prints as its address. In
  `-j` every entry of `referenced_by`, `called_by` and `may_be_called_by` gains `name`
  and `class`, each `""` when there is none. 50 references drawn at random on the clean
  fixture carry the name `functions` and `lift` give the same range, with no mismatch.

- **`functions -f NAME` and `xrefs function NAME` build the call graph for that name
  only.** Both decoded every range in the image and then kept one row. A filter on name,
  library, `--named` or `--anonymous` now picks the rows first, and the graph keeps only
  the edges that touch them. On FluffyChat (88,618 ranges), best of 3: `functions -f
  get:avatarUrl` 6.94 s to 3.26 s, `xrefs function get:avatarUrl` 6.44 s to 2.86 s,
  against 1.21 s for `symbols -f`. What is left is the dispatch-table decode that `vin`,
  `overloads` and virtual call sites need from every call site in the image; the counts
  printed are the whole graph's. Output is byte-identical to 1.4.0 on 81 queries over the
  two fixtures and FluffyChat.

- **`-j` is compact when stdout is not a terminal.** Every `-j` document was written with
  two-space indentation, which an agent reading through a pipe paid for byte by byte.
  Off a terminal it is now one line with no whitespace between tokens; a terminal still
  gets it indented. The parsed value is unchanged: `json.loads` of the new output equals
  1.4.0's for all 54 commands compared over both fixtures (27 each, successes, misses and
  errors). Those 54 shrink from 7,378,962 to 4,870,369 bytes (34%); on the clean fixture
  `disasm -j get:first` goes from 140,500 to 74,891 bytes, `lift -j get:first` from
  14,634 to 9,845 and `classes -j` from 830,555 to 501,167.

### Fixed

- **A value saved round an allocation keeps its name.** Where an object allocated in line
  finds no room, its slow path pushes the live registers, calls the stub and pops them.
  That arm printed the registers bare after the call, as in `t77 = d1;`, where the other
  arm had the value. The pushes and pops are now read as the save they are. On five
  binaries 6,187 lines in 2,874 functions printed such a register, and none does now. In
  `removeViewInsets` of the clean fixture a field that was set to `d1` is now set to
  `0.0.max(this.field_0x2c.field_0x20 - t0.field_0x20)`.

- **`export` prints every piece of code in the binary, and says how much that is.** It
  stopped at 200 methods a class and left out each function the snapshot keeps apart
  from its class, closures and field initializers for the most part, and each code range
  with no function. An obfuscated build lost nearly everything: 1.7% of the bytes of
  code in the fixture were printed, 87.3% in the clean one and 76.6% in FluffyChat, and
  `summary.txt` counted methods that were nowhere in the tree. Now it is 100%, 99.8% and
  99.9%. Those functions come after the classes of their library, with the class and,
  for a closure, the function it is written in over each. What no library is known for
  goes to `sources/_ranges/` by address, under the name `lift` gives it, and no owner is
  guessed. `summary.txt` counts the bodies, the methods marked `no code` and the bytes
  printed out of those in the instruction table. `--app` leaves out the code no library
  is known for and says how much that was. `max_methods` of `jadart.export()` has no
  limit unless one is passed, and then each class says what it left out. Bodies printed
  before read the same. FluffyChat takes 33 s where it took 24, and one process holds
  949 MB where it held 541: one field initializer there is 901,452 bytes, and lifting it
  whole takes the rest.

- **`export` no longer stops where the process is out of descriptors.** Each worker takes
  a pipe, and with a low `ulimit -n` and a high `--jobs` the first one that could not be
  had ended in an internal error with nothing written. It goes on with the workers it has.

- **A short tail two branches share prints in each of them, not as a goto (#425).** Two
  branches into one block have no nesting of `if`s that prints the block once, so tier 3
  printed it under a label in the first and wrote a `goto` in the other. `x is Foo` is
  the common one: the null test, the Smi test and the class id test all lead to `false`.
  A block that returns or jumps out of the function within eight rows, or sets a value
  for the join after it within three and calls nothing, now has a copy for each `goto`,
  where that leaves fewer of them. On nine binaries gotos go from 62,858 to 27,695.
  `disasm --graph` shows the blocks of the code as before.

- **A register one path turns into a Smi keeps its value (#425).** The tag is kept beside
  the value's text, which still read as the register, so the path was taken for one that
  had lost it. After an `if` or at a label that gave `return x0;` with the shift printed
  nowhere, and a loop did not write out the value a later shift read.

- **What two branches set is named before a `continue` or a `break` (#425).** The code
  after an `if` says which registers need a name there, and a `continue` was taken to lead
  nowhere: the loop wrote `t0 = x0;` and a `+ 4` on one way round was printed nowhere. An
  inner loop before a `break` also no longer sets names nothing reads.

- **A value moved away and back in one branch keeps its value (#425).** Kept in another
  register or a stack slot while a branch used its own, it was taken for one computed
  again from a register the branch had overwritten, and the name after the `if` was set
  to the bare register: `t0 = x1;` for `x4 + 1`.

- **A loop's count goes on under the second of two labels (#425).** A label drops a name
  only one of the ways into it sets, and gets a name of its own. The next label was handed
  the bare register with nothing to say a label had lost it, so it got none, and the loop
  wrote `t0 = x23;` at its end: the count started over on every trip.

- **A value one branch sets is kept where the other reloads the register (#425).**
  `x = c ? 6 : x` with x read back from its stack slot printed `return x1;` for both and
  the 6 nowhere: the way that put x1 back was taken to have lost it. Both now have a name,
  after an `if` and under a label a `goto` leads to.

- **The code a goto out of a loop reaches reads what the loop left (#425).** A register
  the loop sets and reads nowhere printed as the value the function came in with, where
  an `if` in the loop started a name from it: `t1 = x2;`. And a block printed after a loop
  that nothing breaks out of was read as fallen into, so the target of a goto out of an
  inner loop read the outer loop's name, which no line sets.

- **A call that hands a double beside other arguments lists them where the snapshot
  proves the order (#408).** The VM puts doubles in V registers and the rest in x
  registers, counted apart, so the registers alone do not say how they interleave, and
  such a call printed `(...)`. Where the callee kept its signature, its declared types
  give the order; a closure call's descriptor puts every argument on the stack, so the
  pushed words are the list. A callee with no signature still prints `(...)`: nothing in
  an AOT snapshot then says whether a 0.0 in `v0` is an argument it ignores.

- **Two tests that share a way out print as one condition when the second loads what it
  compares (#425).** A type check loads the class id before it compares, and those rows
  kept the two tests apart, so one of them printed a `goto`. They now run inside the
  condition wherever nothing past the shared way out reads what they write. On the clean
  fixture `goto` statements fall from 3,120 to 2,802, and on fluffychat from 14,524 to
  12,515. A `break` out of a loop through such a test now names what the loop carried,
  where it printed the bare register.

- **`functions` and `xrefs` name the class and library of code a patch class owns.** A
  function whose owner is a PatchClass, the wrapper Dart puts around patched and mixed
  in code, came out with no class and no library in `functions` and in every `xrefs`
  that names the referring function. The owner is now followed through the wrapper. A
  deduplicated mixin application, which the kernel moves into the synthetic library
  `dart:mixin_deduplication`, has its code placed in the library its script names, a
  part file in the one library whose classes carry it. On the nine test binaries 38 to
  5,647 functions per binary gain a library, and nothing else in the output changes.

- **A stack check's thread call and a Mint allocated in line are cut only at their
  release's own slots, and a double does not live through a stub that keeps none
  (#509).** A stack check whose slow path calls through the thread was cut for any
  Thread offset, so a call to any runtime entry printed nowhere, and a Mint allocated
  in line was cut for a bump of any thread slot with any header. Each is now cut only
  at the offsets the snapshot's release has, the stack overflow entries and the top of
  new space, and with Mint's class id in the header where the release says how a header
  holds it (3.4 on). The offsets are a table in the package for every release Jadart
  reads, from the SDK's `runtime_offsets_extracted.h`, which `tools/gen_thread_slots.py`
  regenerates; with no release known nothing is cut. All 7,042 thread calls and 112 in
  line Mints in the nine binaries are at their release's slots. A stub that keeps no
  FPU register now writes the d registers at a cut, as it does called in line, so a
  double set before it reads as a name no row sets after it. Of the nine binaries'
  273,863 functions 5 change: four only renumber their names, and tsdm `0x63bf2c`
  returns a name no row sets in place of the `d0` a stack check's stub may have written.
  A stub is known by the name the snapshot gives its code; a snapshot that names other
  code as a stub is not caught.

- **A Smi box is cut only where its operands and its call are the ones compiled code
  has (#509).** A box whose fall through called through a pool slot was cut whatever
  Code the slot held, so a call to any function there printed nowhere; it is cut now
  only where the slot holds the stub that allocates a Mint, as all 683 such calls in
  the nine binaries do. The `sbfiz` test was cut for any shift by one and any shifted
  compare: the same register twice, another width or w registers were all taken for
  the box, which printed a value the rows do not leave. It now takes two x registers,
  width 31, and the compare of the two, or of their w halves where the Mint stores the
  value widened by an `sxtw`. All 28,246 boxes in the nine binaries, Dart 2.19 to
  3.13, are one of those, and none of their 273,863 functions changes.

- **A write barrier and a stack check are cut only in the form compiled code has
  (#509).** A call anywhere inside the write barrier wrappers stub was taken for a
  barrier, and a `bl` 8 bytes into one of its entries was blanked with its test and
  printed nowhere. The stub has 20 entries of 0x20 bytes, and all 51,176 calls into it
  in the nine binaries land on an entry's start; a call to any other address in it now
  prints. A stack check's limit load with a pre or post index write back moves THR and
  was blanked with the check; it now prints, `x26 = THR + 72;`. No load off THR in the
  nine binaries writes back, and none of their 273,863 functions changes.

- **A loop copies a name only where its register is read next (#504).** A loop names
  each register it carries and copied the name at its foot and on each way out, from
  what the register held there, whether or not anything after read it. Where a join in
  the loop had dropped the register, the copy printed it bare: `t2 = x8;` at the foot
  and before two gotos out of labplus `0x482ffc`'s loop, and `var t2 = x8;` on the way
  in, values the function never had there and no line reads. A `break` or a goto now
  copies a name only where the block it goes to reads the register, and a register no
  line at the loop's head reads, carried for one exit (#517), has no value on the way
  in and no copy at the foot or at a `continue`. A way out of the function writes every
  name, and a value a goto hands on that is spelled with a name it no longer copies is
  written out first, as before. On an arm64 CPU no state of the generated programs that
  agreed disagrees, and 171 more agree. Across the nine binaries 7,723 of 273,863
  functions change and none grows: their lines go from 913,279 to 877,890 and their
  bare copies from 31,178 to 11,453. Eleven read a register where they read a name, a
  name set only from that same register, or a closure call's arguments, which go on the
  stack and print wrong either way.

- **A goto into a loop's head sets the names the loop starts from (#504).** The label
  of a loop head a goto reaches stands above the loop's names, `L_0x1034:` and then
  `var t3 = x13;`, and the goto runs them again. The walk dropped every register its
  ways in disagree about to bare there and named none. On the way it fell in by, the
  rows that set them printed nowhere, `mov x2, x6` and `mov x13, #0` before the second
  of two loops; a second back edge printed as a goto, from a block past the `ret` or
  out of a loop inside, ran the names again from the values before the loop and
  started the count over. The label is a goto join now: each way in sets a name for
  what the ways disagree about, a goto's back edge among them, and the loop's names
  start from those, anchored at the head. The rule that kept every loop of a function
  reading registers once any loop's head was a goto target (#505) is gone. A loop on
  such a way back carries out what the head reads, a join on it names what the loop
  carries, and the loop keeps a name it never sets in its body, which the way back
  reads. A register only a goto back writes that no walk can name keeps what the way
  in has, as before. On an arm64 CPU the issue's two programs went from 26 of 40 entry
  states disagreeing and 14 running on forever, and 18 running on forever, to 40 of 40
  agreeing. Of the 10,900 generated programs of #486's review none loses an agreeing
  state, 1,431 states come to agree and hard ones go from 282 to 205; 15 programs show
  a disagreement on a state where main ran on forever or could not be judged. 170 of
  the 273,863 ranges of the nine binaries change, none in error and none shorter by a
  fifth, with 1,468 lines more, most of them the copies each way in makes, and in those
  ranges lines that copy a bare register into a name go from 1,533 to 1,441.
- **A name set only for another that nothing reads goes with it (#491).** A register
  a join or a loop hands on is named again at each join it passes, and where nothing
  read the last name the pass that drops such names took that one alone: the one
  before it stayed, set and never read, `var t25 = t12;` once `var t38 = t25;` went.
  `get:hashCode` on the clean fixture printed three such chains, for the q1 to q3 it
  saves round three slow paths. A name now goes once every line reading it goes, and
  so does a load whose one reader was such a copy. Where a dead name stays because its
  block would hold nothing else, one name keeps the block, not every dead name in it.
  A name its own lines read stays as before: `hash` sums into one round its loop and
  reads the sum after it from the frame slot the loop stores it to. 2,637 of the
  273,863 ranges of the nine binaries change and 33,434 lines go. Every line removed
  sets a name the new body never reads, but for 57 values now used once and inlined
  and 69 declarations joined to their first assignment. Names set and never read in
  those ranges fall from 9,940 to 3,930, and names read and never set from 25 to 21.

- **A call is no longer folded behind what its reader runs first (#486).** A value
  used once is put back into its one reader, the next line. Where that value was a
  call or a load and the reader ran something before the name, the fold moved it:
  `var t0 = foo(...);` then `if (x20.field_0x20 == 0 && (t0 + 6) == 0) {` printed as
  `if (x20.field_0x20 == 0 && (foo(...) + 6) == 0) {`, which reads the field first and
  makes the call only when it was 0, where the code made it every time. A call or load
  now folds only where no `&&`, `||` or `?` stands before the name and no call runs
  ahead of it, nor a field read ahead of a call; a loop head never takes one.
  Arithmetic and a closure of names fold anywhere. Two ranges of each fixture change,
  `layoutChild(this, _ScaffoldSlot@71420462.statusBar, t104);` among them.

- **A name is declared ahead only where the walk that prints it needs that (#486).**
  The body is walked again where a loop carries a register out, and that walk numbers
  its temporaries anew, but took the names the first walk wanted declared ahead by
  name: `_callPerformLayout` printed `var t3;` at the top and `t3 = a2;` before its
  loop, where the first walk's `t3` was the second's `t4`. A walk now takes the set only
  from a walk made the same way, and the one that ships asks for its own. A value used
  once is now inlined past a bare `var tN;` too, which computes nothing: a declaration
  moved to where its name is set could stand between `var t21 = any(t20, t19);` and
  `if (t21) {`. 262 ranges of each fixture change, with 275 fewer declarations ahead,
  and only where a declaration stands, a value made once and read once inlined,
  `throw noElement();` for `t92 = noElement();` and `throw t92;`, and a load nothing
  reads dropped.

- **Two tests that share a way out print as one condition, not a goto (#425).** `if (a)
  goto S; if (b) goto S; T` has no nesting of plain ifs that reaches both S and T, so
  tier 3 printed the second test's way out as a goto: the class check at isolate+0x189f4
  on the clean fixture. A test whose one way in is the test before it, and whose rows
  are a compare and its branch, is now folded into that one before structuring, as
  `a || b` or `a && b`, each side spelled from the flags of its own block, and the
  check prints its two class ids joined with `||` and the tail after the `if`. A test
  that computes, or that another block also goes to, keeps its own `if`. On the clean
  fixture gotos go from 3674 to 3120 and labels from 3315 to 3069 over 478 ranges,
  none with more gotos, and cfgcheck, which reads a joined condition off the branches
  of its tests, finds no edge violation; the obfuscated fixture moves the same way.
  Each arm of a joined `if` is entered from every test whose branch takes it, so a
  goto or a join past it names what the earlier tests carry there too, and a label
  printed after a `return` reads, for a register no block on the way writes, what the
  block that dominates it left: `_tryParseDouble` prints `a0` and `a2` at its label
  where it had printed `x2` and `x3`. A branch alone that two tests lead to keeps its
  own `if`, and a function too deep to structure lists the rows of each joined test.
  A join names no double that only a zeroing `eor` past it reads: that counts as a
  read, and the arm with a call set the name to the call's clobber, a name declared
  and never set, where the join had been a label a goto reached.
  A section no edge reaches does not hold up the names of a label it falls into, and
  a label past a return takes no role register from its dominator, which a block
  between may have set.
- **An object allocated in line prints as its `new` (#360).** A Double boxed in line
  bumps the thread's top and writes its own header, and that printed as a field store
  with a Smi note and the barrier as a raw line, `(t1 - 15).tags = 0x3e19c; // 127182
  if Smi` and `dmb ishst`, beside a slow path that prints `new double()`. Where the
  pointer is proven an inline allocation's (#329), the word stored at its offset 0 is
  the header: the class id is bits 12 to 31 and the size tag bits 8 to 11, in units of
  two words (raw_object.h). Where the size tag agrees with the bytes the bump
  reserved, the store prints as the `new` of that class, `var t2 = new double();`,
  spelled as the slow path's stub call spells it, a class of the program by the
  allocation stub whose header names it, and the class id, `cid62`, where nothing
  names it. The pointer is then that name in every register that holds it, so the join
  with the slow path reads one value, the `dmb ishst` right after the store prints
  nothing, and a header store that stays, off a pointer no allocation here made, has
  no Smi note. The store is a birth only where `_addr_facts` has it as the first word
  stored at offset 0 after its own bump, on every way in, with no loop's head between
  them, and the bump reserved one size to check the tag against: a second header word
  through the pointer, one in a loop the bump is outside of, or one after a join of
  two bumps keeps its line. On each fixture all 570 header stores in 291 ranges print
  as their `new`, `dmb` lines fall from 598 to 28, and the name the new top had, which
  nothing reads now, goes with them: 569 lines. The header's class agrees with the
  slow path's `new` at all 540 sites that have one. No other line changes but names:
  temporaries renumber, and in 2 ranges a declaration moves.
- **An outer loop reads by name what an inner loop in its `if` arm wrote (#504).** The
  join of an `if` whose other arm leaves took the falling arm's registers and not its
  marks, the ones that say a loop wrote a register and its exit dropped it, and a copy
  of one made before it was set again. So the x11 an inner loop wrote on every trip was
  on no record past the `if`, the inner loop carried no name for it, and the outer
  loop's back edge copied it bare, `t0 = x11;`: from the second trip on the store read
  the x11 the function came in with, and 39 of 40 entry states disagreed with the CPU.
  The join takes the arm's marks with its registers now, and the back edge reads the
  inner loop's name, `t0 = t2;`. A way into a label that holds such a register bare,
  where the code under the label reads it, puts it on record too: the marks under a
  label are the ones of the way the walk falls in by, and a later loop copied the x2 a
  goto out of the first loop held, `t4 = x2;`, where it now reads the first loop's name.
- **A switchable call lists its pushed arguments again (#427).** Such a call sets x4
  to 0 before it loads the receiver back off the stack and the stub's pair from the
  pool, and x4 so written was taken for an arguments descriptor that could not be
  read: xeonjia's `_defaultToEncodable` printed `pool_0x1dc8(...)` where it had
  listed `t0`. The stubs such a call reaches never read x4, so the call is now read
  from the run EmitInstanceCallAOT emits back to back, `mov x4, #0`, the receiver
  load, the pool pair near, through `add` on PP or through a far slot `movz` and
  `movk` build, and `blr x30`, with nothing between. Its list is the words the
  call's own block pushed, which must fill exactly the slots the receiver load says,
  or one more for a generic call, whose type-argument vector heads the list. A row
  in the run, a branch, pushes in another block, a narrow store over a slot, a store
  of x30 while it holds the return address, and after the first push a blanked row,
  another write of SP or any other write of memory leave the call's `...`, and so
  does an argument register written for it. A runtime call that sets x4 to 0 as its
  count is not such a call and keeps its `...`. On the nine test binaries 1,466
  such calls are found, 207 of them generic, and 1,442 list their arguments, all
  11 on each FluBench fixture and all 195 on xeonjia among them. The other 24 keep
  `...`, an argument register being written for each.
- **Stores after many saves take time in step with the rows (#497).** A store to a
  field asked every slot the frame held whether its value reads that field, so a
  function that saves K values and then stores K times took K squared: 8,000 of each
  took 5.95 s and 16,000 about 26 s. The slot map now also keeps the slots whose value
  may read memory, filed by the name after each `.` of their text, and a store asks
  only those its spellings, its may-alias selectors and the reads still to settle can
  be found in. A value that reads no memory, `x1 + 5`, is asked by no store, and a
  store that may write any field still asks every slot that reads memory. The same
  rows take 0.43 s, and 16,000 of each 0.92 s. The index is built at the first store
  that needs it, and a copy or a join of the map starts without one, so code that
  never stores past a frame of 16 slots or fewer pays nothing for it. The clean
  fixture exports byte for byte as before.
- **A test of a value proven to be a bool reads as the bool (#361).** true is
  null + 0x20 and false null + 0x30, so compiled code tests a bool by bit 4, which is
  clear for true, and `set:selectionColor` printed `if ((this.field_0x84.==(a1) >> 4) & 1
  == 0)` for `if (this.field_0x84 == a1)`. Where the value is proven to be one of the
  two, the test now prints as the value, `if (this.field_0x84.==(a1))`, or its `!`. The
  proof is one of four things: the value is what operator == handed back, through the
  dispatch table or from a function of that name, which the language has return a
  bool; what a direct call handed back where the callee's own code returns true or
  false on every way out, through moves, selects, `eor #0x10`, its spill slots and the
  calls whose results it returns, at most 8 calls deep; a `csel` of true and false; or
  a join of two of these. A value not proven, a field, an argument or a call through
  an unnamed selector, keeps the bit test. On the clean fixture 1,452 of the 2,782 bit
  4 tests printed change, the tests of 1,450 rows: 865 by operator ==, 443 by the
  callee's code, 125 by a join and 17 by a select. On the obfuscated one 1,449 change,
  and on neither does any other line.
- **CI fails when a test fails.** The tests step piped pytest into `tee`, and the shell
  GitHub gives a `run` step has no `pipefail`, so the step's status was `tee`'s: a test
  that failed showed green. One did on Python 3.9 in most runs, the serve test whose
  client sends a byte every tenth of a second until the server drops it. The server
  closes with that byte still queued in its socket, and a unix socket on Linux reports
  that to the client as a reset where macOS reports the end, which the test read as an
  error. It reads a reset after the server hangs up as the end now, and the step sets
  `pipefail`.
- **A call that hands its callee doubles lists them (#408).** A call that wrote a
  double into a V register printed `(...)` for its whole list: `solveToInt` hands
  `_findResultByJ` three doubles in d0 to d2 and printed `_findResultByJ(...)`. From
  3.4 each argument goes in the next register of its own class, the doubles in v0 up
  in the order of the list and the others in x1 up (dart_calling_conventions.cc), so
  the doubles are in order among themselves but nothing says where they sit among
  the x registers. The list is now printed where that does not matter: a static
  callee that is handed nothing in an x register, and an instance one handed only its
  receiver, which comes first, as the static bit of its Function says. It runs to the
  highest V register the callee reads. What the callee reads counts what it hands on
  untouched to a call of its own, and an x register the caller wrote on any way into
  the call. A double is listed where the walk holds it as one, or where it is a
  double the function was handed, still in a register or kept in a frame slot on
  every way in; a lane of a vector or a q register loaded whole still prints `(...)`.
  So do a callee handed an x argument past the receiver, one whose code no Function
  owns, a V register past the last the callee reads, and `deflate` in
  `computeDryLayout`: it reads x1 and x2 and no double, and the 0.0 the caller leaves
  in v0 may be a double it never reads. A double a call returns and the next call
  takes as it came is named, `var t3 = _convertToLogical(this, t1 / t2.field_0x8);
  dragEnd(t0, t3);`, where it printed as the d0 the function was handed. On the clean
  fixture 241 calls go from `(...)` to a list and 8 more only renumber a temporary;
  each changed site's callee was walked again from its entry, and it reads no x
  register past the receiver slot, no x4, and exactly the V registers up to the last
  one listed. The obfuscated fixture keeps no Function for these callees and is
  unchanged.
- **A load is read as one off the pool only when its base register is x27.** A load was
  taken for a pool load when the text `x27` was anywhere in its operands, and `#0x270`,
  `#0x278` and `#0x27f8` hold it, as does a load that writes x27. So xeonjia's `ldr x4,
  [x26, #0x270]`, a Thread slot, was noted `= ""`, the string at pool offset 0x270, and
  tier 3 printed that string for x4; a far load `[xD, #0x270]` off `add xD, x27, #hi`
  was read at 0x270 and not at hi + 0x270; and signatures read the pool the same way, so
  a range whose Thread load spelled a native's slot was left out of every library as a
  thunk. Over the two fixtures and seven app libraries 1,371 pool notes go, every one on
  a load whose base is not x27 (918 with `x27` in the offset, 453 that write x27), 371
  far loads change to the slot they read and 514 far loads gain a note; no note on a
  load off x27 changes. 17 ranges of xeonjia, fluffychat and clean are no longer taken
  for native thunks, and 2 whose far load reads one now are. Tier 3 of both fixtures is
  unchanged byte for byte: the loads whose notes change there write x27, or are far
  loads, which tier 3 reads off the pool itself.

- **A jump through a Thread slot reads as the tail call to the stub it holds (#365).**
  A type-testing stub hands what it cannot decide to SlowTypeTest by jumping through
  the Thread's slot for its entry point, and the miss handler at a monomorphic entry
  jumps to SwitchableCallMiss the same way. Each printed the raw line and the slot by
  offset, `br x16   // x16 holds THR.field_0x280`, 512 lines on each fixture. The
  Thread's layout moves from release to release, so the slots are now read off the
  SDK's runtime_offsets_extracted.h at the tag of every release Jadart registers, for
  compressed and uncompressed pointers, and a jump through one prints as a jump to a
  stub does, `goto SlowTypeTest;`, which `lift -j` lists as a tail call. The table
  holds the four slots compiled code jumps through: SlowTypeTest, SwitchableCallMiss,
  AllocateObject and AllocateObjectSlow. On the two fixtures and the seven app-sweep
  libraries every `ldr xN, [x26, #off]; br xN`, 12,187 of them, is through one of the
  four at its release's offset, and none is left raw in the bodies that hold them. A
  slot the table does not name, a register written since the read, four bytes of the
  slot and a release Jadart does not register print as before.

- **A stack check's slow path after a throw prints no label and no goto (#423).** The
  slow path is a call to the overflow stub and a branch back to the row after the
  check. Laid out after a `ret` it printed nothing, but after a throw the step that
  places the code past a trap placed it too, and it printed as a label holding only a
  goto back, which put a label on the row it went back to as well:
  `throwWithStackTrace` ended in `L_0x35e4: goto L_0x35d8;`. Such a path now stays out
  wherever it sits, in each shape the check is cut for (the stub that keeps the FPU
  registers, a frame pushed around the call, the stub called through the thread, where
  it printed `throw THR.field_0x240(...);`). A slow path that does anything else is
  printed as before. On the clean fixture goto targets fall from 2913 to 2064 and
  labels holding only a goto from 864 to 15, the same on obf; 637 ranges change on
  each, 564 and 552 of them by the labels and gotos alone. In the rest the row the
  path came back to no longer meets a state that knows nothing, so a frame slot read
  there reads the name it holds, `this` for `(FP - 16).field_0x0`. Where a label
  stood, a name no block that dominates the row anchors is still dropped there, as it
  was at the label: a loop whose names cannot be anchored (#505) would read them on
  every trip where the CPU reloads the next node. After a `ret` nothing is dropped.
- **A pool slot prints one name, read or written (#366).** The load of a slot of the
  object pool prints `pool_0x27b0`, and the store back to it printed as a field of the
  pool register, `PP.field_0x27b0 = t1;`, so `__getRootIsolateToken` on the clean
  fixture seemed to test one thing and set another. A store through a far base was
  worse, `pool_base_0x9000.field_0x829`, one byte past the slot, and an address one more
  `add` into the pool was a sum the load was a field of: `(pool_base_0x1000 +
  0xdc8).field_0x1(...)`. Each is now the slot as a load spells it, `pool_0x27b0`,
  `pool_0x9828` and `pool_0x1dc8(...)`, as every load and `ffi` name a slot. On each
  fixture 102 lines change, 34 near stores, 59 far ones and 9 calls, and no other
  line, and neither fixture prints `PP.field_0x` or `pool_base_0x` any more.
  Because the store did not read as the slot, a load of the slot from before it
  printed after it as the slot, the value stored, and a far store named a field read
  of any object at the same offset, where the pool holds none; both are right now.
  And a load with a register for an index, `ldr x0, [x27, x1]`, printed slot 0; it
  is `PP[x1]`, as its store was.

- **A call lists its arguments when x4 holds an ordinary value (#426).** A call whose
  x4 was written anywhere but from a descriptor's pool slot was taken to carry an
  arguments descriptor that could not be read, and printed `(...)`:
  `_queueFromTimeoutEvent` keeps a local in x4 across a static call that takes two
  registers, and printed `remove(...)` where it had printed `remove(t3, t4)`. The
  compiler loads x4 only for a callee whose prologue reads it, and a callee that
  never reads x4 before it writes it cannot see what x4 holds, so such a call is now
  one handed no descriptor and keeps every reason that call has to print `(...)`. On
  the clean fixture 44 of the 224 calls declined this way change, 41 of them from
  `(...)` to a full list, 40 the same list as before the descriptor rule and one more
  complete. Each changed site's callee was walked again: it reads no x4, no incoming
  stack word and no register past the list. Of the rest, 136 are indirect calls,
  runtime calls with an argument count in x4 and dispatch calls; 34 allocate and print
  `new` either way; and 10 write a register past the last their callee reads and one a
  double, which a call handed no descriptor declines too. The obfuscated fixture
  changes the same way.

- **A read of memory is kept under a name past a label a store reaches (#506).** At a
  label a store reaches by some way, the lifter drops every value spelled as a read
  of memory, since the store may have changed what that text means on one way in.
  The rows under the label then read the register bare: a field loaded above a loop,
  with a goto out of the loop and the way past a store after it meeting at a label,
  printed `return t1 + x11;`, the x11 the function came in with. Two things keep the
  value now. A read a label past a loop would drop is named above the loop, where the
  lines above the loop are on every way to that label: one name, whatever the store
  writes, the field that was read included. And a register the code under such a
  label reads is bound to the label's own name, as one the ways in disagree about
  is, each way in writing what it holds. The sum prints `return t2 + t0;` after
  `var t0 = x3.field_0x18;`.
- **A loop carries a register only its exits read (#507).** A loop that sets a register
  by a `mov` on its back edge prints no line for the write, and where the loop reads
  it nowhere it was not carried under a name. Its exits then read the register bare:
  three of them in fluffychat's `findMatches` printed `t55 = x2;`, the x2 from before
  the loop, where the CPU holds what the last trip left. A loop carries such a
  register where a bare read of it past the loop is on record, and the read was lost
  in three places. The walk that names a join is the first to print the copy into it,
  and one more walk was made only where the first had carried something, and one at
  most: a chain of loops that each hand a register to the next by a `mov` takes a
  walk for each, and up to four are made now. An exit placed as a section was read
  against the marks of whatever statement came before the section, and one to a block
  other ways reach was not read at all, so the goto out of the loop now records the
  read itself, for a register the loop's own instructions write and the target reads,
  and for one an earlier loop dropped.
  And the line a join writes into an arm was read for the join's own register only,
  where an exit that swaps two registers leaves the dropped one's name in the other:
  it is read as any other line is. The loop now prints `var t0 = x3.field_0x8;` above
  it, `t0 = x3.field_0x10;` at the foot of the trip and `t2 = t0;` at each exit.
- **A call that hands back a record of two fields names both (#502).** A Dart function
  whose return type is a record of two fields hands them back unboxed, the first in x0
  and the second in x1 (kPairOfTagged). The lifter named x0 alone, so a caller reading
  x1 read it as a register the call destroyed, `var t6;` with no value, and the callee
  printed `return a0 << 1;` for `benchMakePair`, the second value dropped. The call now
  keeps its one name and the two read as its fields, `t7.$1` and `t7.$2`, and such a
  function prints `return (a0 << 1, a1);`, or `return t0;` where it hands a callee's
  two values straight on. A call hands back two where a row past it reads x1 before
  anything writes it again, in its block, past a branch or past a stub that gives the
  registers back, and its callee is a Dart function's code that has a `ret`: one a
  Function owns, one whose Function the build dropped, or one nothing owns, as on an
  obfuscated build, which keeps a Code object for anything but a function. A function
  returns both where a direct caller reads x1 that way, past the write barrier of a
  store of the first value too, where a caller hands both straight on and a caller
  further out reads x1, or where a caller of another implementation of its selector
  does, which speaks for a direct call to it as well. A join takes `t7.$1` for a name
  the lifter minted, so an arm that ends in such a call gives the join its value. On
  both fixtures performLayout reads both values `_distributeSpace` hands back, and
  declares no name it never sets.
- **A type testing stub hands back four registers and no other (#510).** `mov x3, #7`, a
  call to a type testing stub and a store of x3 printed the 7, where the CPU stores what
  the stub left in x3. The stub gives back the instance, the type and the two type
  argument vectors, x0, x8, x2 and x1, and the compiler counts on no other register
  across it, the FPU registers included (`TypeTestABI` and
  `AssertAssignableInstr::MakeLocationSummary`, the same from 2.19.6 to 3.13.0 on arm64
  and arm). The walk forgot there only a register that still read as an argument. It now
  forgets every register a call may write but those four, and one that is read again
  reads as a name no row sets, `var t0;`. What a loop is told the stub may write is the
  same list, and the loop anchor guard of #505 passes over such a stub. An FPU register
  is lost only where a row past the stub reads it: liveness counts the 0.0 compiled code
  makes, `eor v0.16b, v0.16b, v0.16b`, as a read of the register, and going by liveness
  alone gave a name no line read in 143 ranges of the nine binaries. On 1,297 crafted
  programs run on an arm64 CPU the states a sound value contradicts go from 1,504 to 202
  and the agreeing ones from 6,647 to 11,529; no program has more of the first. Of the
  273,863 ranges of the nine binaries 116 change and none is in error. No line of them
  reads a name no row sets but a write to another name. In 35 an argument read through
  the arguments descriptor in x4 is named before the stub, where it was spelled at its
  use after it. In 63 a name written back on leaving a loop past the stub is written
  from the bare register, 127 lines, which is the write nothing reads of #491. 39 change
  only in names no line reads. Left as it was: x0 after the stub prints bare though the
  stub keeps it; a q register read after the stub prints bare, as after any call; a
  register a stub in a loop loses reads bare past a join with an arm that sets it, which
  main does with any call in the loop (#504, #506 and #507 are the family); and a read
  past a second stub in the same block prints the bare register.

- **A jump out of a function names the stub it goes to (#359).** A range that ends in a
  `b` to a runtime stub printed `goto sub_0x2d43e4;`, the stub by its address, beside a
  row that `disasm` notes with the stub's name. Both tiers now take the name from that
  note. Tier 2 prints it as the note has it, `goto _iso_stub_ResumeStub;`, and tier 3 as
  it spells a stub at a call, `goto Resume;`. An address with no note prints as it did.
  A name comes out of the file, so one is printed at a jump only where it is a plain
  dotted name in ASCII that does not begin as a spelling the printer writes itself: a
  function a stranger named `L_0x1018` would read as a jump to a label of the body, and
  it keeps the address. The common case is a class's allocation stub: three rows that
  build the new instance's tags in x2 and jump to `AllocateObjectStub` or
  `AllocateObjectParameterizedStub`. Tier 3 now prints such a range as what it does,
  `return new Matrix4();`. It says so only where the Code's owner is a class whose id
  and size the tags word carries, the walk holds that word in x2 at the jump, and no row
  before the jump does anything but build it. Any other body keeps its `goto`. Of the
  273,863 ranges of the nine binaries 25,097 change, one line each: 24,943 allocation
  stubs print their class, and 154 jumps print `CallClosureNoSuchMethod` (145) or
  `Resume` (9). No `goto sub_0x...` line is left in the nine. In `lift -j` the `calls`
  entry of such a jump carries the name the body prints, and an allocation stub's entry
  is `alloc` with the class where it was `tail` with the address. A conditional branch
  out of a function has no note in `disasm` and still prints the address; the nine
  binaries hold none.

- **A slow path is cut only where its rows are the stub call (#509).** The lifter took
  `ldr x16, [x26, #0x48]`, `cmp x15, x16`, `b.ls` for a stack check and blanked the
  three rows without reading where the branch went. The rows there were then
  unreachable and never printed, so `bl` to any function and `b` back hid the call, and
  a value set before the check printed as kept after it. A crafted binary could keep a
  call out of the text that way. A check is now cut only where its slow path is one of
  the three sets of rows compiled code has in the nine binaries: the `bl` to the stack
  overflow stub and the `b` back to the row after the check (164,309), the same with
  the frame pair pushed and popped around the call (92), or the call through the
  thread that a deferred unit makes (7,042). Any other check stays code and prints as
  `if (SP u<= THR.field_0x48) {` with its call inside. The write barrier, the Smi box
  and the frame pair were cut by their shape in the same way and now read the rows
  they hide: a barrier is cut where the rows are the barrier's own and its call lands
  in a write barrier stub, a box where its fall through allocates the Mint and stores
  the value, through the stub or in line, and a pair of FP and LR only as the push or
  the pop of the frame. Past a cut check or box the walk keeps nothing of what the
  hidden rows may write, x16, x17, LR and the check's limit register: `mov x17, #7`, a
  check and a store of x17 printed 7 and now reads a name no row sets. The loop anchor
  check of #505 reads the same rows through the same test.
  This is the first part of #509. Still taken as read, and each a way to hide a row on
  crafted input: which entry of the thread a deferred unit's slow path calls, which
  Code the pool slot of a boxing call holds, which thread slot and header a Mint
  allocated in line uses, a d register across a check whose stub saves no FPU register
  (read as kept, since forgetting it changed the text of 593 ranges in seven binaries
  where the compiler holds none), a pop of the frame pair in the middle of a function,
  a barrier's call that lands inside the wrappers stub off the start of an entry, the
  registers and the width of a Smi box's tag test, a write back on the load of the
  stack limit, and any `add`, `sub` or `mov` of SP, blanked as the frame's wherever it
  stands. A stub is known by the name the snapshot gives its code, here as everywhere
  in the lifter.
  On 76 crafted forms the agreeing states rise from 1,222 to 2,093 and the disagreeing
  fall from 655 to 73, 33 forms better and none worse. On the 61 loop and label
  programs they go from 1,266 to 1,507 and from 195 to 133. On 400 generated programs
  disagreeing states fall from 145 to 0, the other 2,900 tally as before. Of the 464
  hunt programs 22 are better; six, a check whose slow path calls a type test or write
  barrier stub, now print that path and agree on 13 of 40 states where the cut text
  agreed on 40, none disagreeing. In the nine binaries 50 of 273,863 ranges change:
  40 long functions print the 216 checks whose slow path lies past the 4,000 row cut,
  each as an `if` with a `goto` past the cut, and 10 intrinsics print the Mint they
  allocate in line, whose failure runs into the function's own body.

- **x16, x17 and the d registers no longer live through a stub call (#508).** At a `bl`
  to a stub that gives the register file back, the stack overflow, write barrier and
  type test stubs, the walk forgot only LR, so `mov x17, #7; bl` to the stack overflow
  stub, then a store of x17, printed `x20.field_0x18 = 7;` where the stub had left its
  own value. Any stub may write x16 and x17 without saving them, and one whose name says
  `WithoutFPURegs` keeps no d register. The walk now forgets those registers at such a
  stub, and a read of one past it is a name no row sets, declared at the top of the
  body: `var t0;` and `x20.field_0x18 = t0;`. A stub on a stack check's cut slow path is
  not walked, so it is not covered by this change, and loops there read as before. On
  the reproducer the CPU agrees on 40 of 40 states, from 0. On 15 crafted rows the
  agreeing states rise from 266 to 453 of 600 and the disagreeing fall from 67 to 27,
  none worse. On the 464 hunt programs agreeing states rise from 9,921 to 13,041 and
  disagreeing fall from 1,189 to 869, 28 programs better and none worse. The 21 forms,
  3,300 generated programs and 61 loop and label programs print as before, and no
  range of the nine binaries changes.

- **A loop keeps its names past a label inside it wherever the loop stands (#505).** A
  loop that opens with a stack check prints a label inside itself, the row the check's
  slow path jumps back to. Where the loop was the first statement of an `if` arm, or came
  straight after another loop or an `if`, the rows past that label read the loop's
  register bare: `if (x1.field_0x4c != NULL) {` and `t13 = x1.field_0x4c;` in
  `_findGroups` of the clean fixture, where `t13` holds the node from the second trip on.
  A name is read at a label only where the block it was declared in dominates the label,
  and a loop's names took that block from the rows before the loop: with no rows there
  they had none, and the label dropped them. The names a loop carries and the values it
  names above itself are now declared at the loop's own first block in that case. Five
  shapes are left as they were, because a name kept at a label is wrong in them, as it is
  today where rows do stand before the loop: a goto that enters any loop of the function
  at its first row, a stack check whose slow path does more than call its stub, a slow
  path that two checks share or that comes back anywhere but the row after its check, a
  stub that may write a register read after it, and an `if` anywhere in the function with
  an arm that runs on past a row that does not fall through. On the nine binaries 64 of
  the 273,863 ranges change, 888 lines out and 955 in. 52 read a name where they read a
  register, 10 change shape as well, as where a walk down a list gains the `t13 =
  t13.field_0x38;` it had lost, and 2 gain a bare read, `t3 = x1;` on a way out of the
  loop after a call, which sets the name from what the call left and is read by nothing.
  Typical lines: `if (x1.field_0x4c != NULL) {` is now `if (t13.field_0x4c != NULL) {`,
  `t0 = x1.field_0x18;` is `t0 = t0.field_0x18;`, and `_addPending@5048458(x0, const
  _DelayedDone@5048458{});` passes `t13`. 8 more ranges, the same generator body in eight
  of the binaries, have such an arm and print as before, and 8 where the first row of
  another loop is a goto target, one range in each of five binaries and two sorts and a
  reader in FluffyChat. No error is new, and names read but never set stay at 1,528 in 434
  ranges. On 20 crafted shapes the agreeing CPU states rise from 512 to 800 of 800, and on
  49 written to break the change from 399 to 943 of 1,960 with none worse than on main. On
  21 forms, 3,300 generated and 464 crafted programs none is worse than on main, and the
  agreeing CPU states stay at 107,839 and 9,921 on main and on this change.

- **A register a loop wrote keeps its name through a loop with a stack check (#485).** A
  value one loop left in x12, stored in or after a later loop that opens with a stack
  check, printed as the bare `x12`, the value the function came in with, where the same
  rows with no check printed the name the first loop set. The check's slow path calls
  the stack overflow stub, which gives every register back, but the sets a loop is
  lifted by counted that `bl` as writing every volatile register: the later loop carried
  x12 or forgot it at its exit, and the first loop's name went with it. Those sets and
  liveness now take what such a stub writes from the list the walk forgets there, x0 and
  LR, and still count x16 and x17 as written, which any callee may use unsaved, and the
  d registers at a stub that keeps no FPU register. A call to any other function on that
  path still leaves the register unknown. That let four older loop faults through,
  fixed with it: an inner loop's exit no longer hides the outer loop's own mark for a
  register, the tail of a loop puts on record a read of a register an earlier loop
  dropped, a name a loop carries on the second walk can set off one more walk where its
  lines read such a register, and a name the hoist took above a loop is anchored there,
  so a goto out of the loop reads it. On 21 crafted shapes the agreeing CPU states rise
  from 305 to 586 of 840. Of 3,300 generated programs they rise
  from 79,736 to 107,253, and the states the CPU contradicts through a bare register
  read fall from 31,852 to 6,084. Five programs have more such states than before and
  six agree on fewer, those six around a call to another function. The states
  contradicted by sound values alone stay at 174 and rise in no program. Every real loop
  has this check, so output changes: on the nine binaries 2,435 of the 273,863 ranges
  change, 788 of them read a register bare in fewer places and 15 gain such a read, 4 of
  them rightly and 11 where an older loop fault now shows. No error is new. Names
  declared and read but never set fall from 1,559 in 461 ranges to 1,528 in 434.

- **The answer of a subtype test cache stub is bound to its call (#490).** Compiled code
  that loads a `SubtypeTestCache` from the pool into x3, calls a stub through the pool
  and tests x7 against null printed `var t0;`, then the call on its own line, then
  `if (t0 != NULL) {`, a name nothing set. The stub answers in x7, so the call now reads
  `var t0 = pool_0x28.field_0x8(...);`. It is decided from the instructions alone: the
  callee is the entry point of a Code or of an object of the vm snapshot that a pool
  slot holds, x3 holds a pool slot whose object is a `SubtypeTestCache`, and the next
  instruction compares w7 with null. Any other call still answers in x0. At such a call
  x0 is no longer the result, so a later read of x0 reads a value the lifter does not
  know. On the nine binaries 2,232 calls fit all three, and of the calls
  followed by that compare none fits only one of the other two. 1,702 of the 273,863
  ranges change, every one only by that binding, and no error is new. Names declared and
  read but never set fall from 3,791 in 2,145 ranges to 1,559 in 461, and no range gains
  one. The ones left are other shapes, most of them read only by copies (#491).

- **A 4 byte reload into a w register prints its low 32 bits (#498).** A save of
  `x1 + 1` with `stur w4` read back with `ldur w2` printed all 64 bits of `x1 + 1`, held
  slot or record, where `mov w2, w4` prints `(x1 + 1).toUnsigned(32)`: the reload handed
  on the saved value as it was. It is cut as every w destination is now, and a value that
  fits in 32 bits, such as `x1 & 255`, or that a load of 4 bytes or fewer read, still
  prints as it is. A 32 bit operation on the reload prints the conversion once. Of 16
  crafted shapes (a w, pair, push and pop, SP, loop and join reload, a copy to x), 10 go
  from contradicted or undecided on 23 of 40 CPU states to right on 40 and the other 6
  print as before. Of the 2,400 generated programs of #495 the agreeing states rise from
  85,175 to 85,600 and the contradicted or undecided fall from 425 to 0. Of 800 new ones
  that save 4 bytes off FP or SP and reload them into w, the agreeing states rise from
  26,418 to 32,000 and the contradicted or undecided fall from 5,582 to 0, with no
  program worse. On the nine binaries none of the 273,863 ranges changes, and no error
  is new.

- **A narrow reload of a dropped frame slot follows the slot's rules (#495).** A save of
  `x1 + 1` at FP - 8 is kept as a record once x1 is reassigned, and a reload that read
  the record skipped the width rule, the register file rule and the extension a narrow
  or signed load gives the held slot: `stur x4; ldur w2` printed all of `x1 + 1`,
  `sturh w4; ldurh w2` printed it without `& 0xffff`, and `ldursb x2` without the sign
  extension. A record now reads only where the slot would, extended the same way; where
  the rules refuse, the reload reads the slot raw, as the held slot does. Of 14 crafted
  shapes, 9 go from undecided on 20 to 40 of 40 CPU states to right on 40 (a w, x, byte,
  half word or pair reload, signed or not). A reload into the other register file now
  reads raw too: `ldur d2` of an x save printed `x1 + 1`, right in its bits, and reads
  `(FP - 8).field_0x0` now, as the held slot already did; `ldur x2` of a d save printed
  `x1.toDouble()`. Of the 1,600 generated programs of #489 the agreeing states rise from
  53,345 to 54,360 and the undecided fall from 1,015 to 0. Of 800 new ones that save
  1 to 8 bytes and reload 1 to 8, signed or not, into w, x or d, the agreeing states rise
  from 20,488 to 30,815 and the undecided fall from 7,889 to 322, with no program worse.
  The 17 programs still wrong reload a 4 byte save with `ldur w`, which prints all 64
  bits of the value on main too (#498). On the nine binaries none of the 273,863 ranges
  changes, and no error is new.

- **A store over part of a dropped frame slot ends what the slot was known to hold
  (#489).** A save of `x1 + 1` at FP - 8 is kept as a record once x1 is reassigned, and
  a store that wrote the slot's bytes under another key, `stur q0, [x29, #-0x10]`,
  `stur x6, [x29, #-0xc]` or `stur w6, [x29, #-4]`, left that record alive, so the
  reload printed `x1 + 1` for bytes the store had replaced. A store now ends the record
  of every key its bytes cover, as it ends the slots, and so does a store through SP
  that may reach the slot. Of 24 crafted shapes, 9 go from undecided on 39 or 40 CPU
  states to right on 40 (a q store, a q pair, an unaligned store, the top half, a byte,
  a half word, a store in one arm of an if, a store through SP known against FP), 3
  more with a CPU side that cannot judge them now read the slot raw, a store beside
  the slot and one through SP that cannot reach it keep the saved value, and a reload
  of a slot a q store fills elsewhere reads it raw where it read the save. Of 1,600
  generated programs run on 40 CPU states each, the agreeing states rise from 40,874 to
  53,345 and the undecided fall from 13,486 to 1,015, none contradicted on either
  tree, and no program agrees on fewer states. On the nine binaries none of the
  273,863 ranges changes, and no error is new.

- **A read saved off SP is named where a store would change it (#488).** #481 named a
  read held in a slot off FP at the store that saved it, but a slot off SP was still
  dropped, so a reload after a store to the field printed the raw `SP.field_0x8` or, in
  a loop, a fresh read of the field on every trip. The same mechanism now covers SP:
  the save is named, `var t0 = x1.field_0x8;` before the loop, and the reload reads
  `t0`. A slot a push, a pop or a `sub` of SP renames keeps its save, and a reload of
  it counts the stores filed under the keys it had before. Of the crafted shapes, a
  loop, a pair, a 32 bit save and an inner loop go from wrong on 40 of 40 CPU states
  to right on 40, a pop and a `sub` of SP from 40 undecided to 40 right, and the
  rest agreed before and after; a call argument read from a slot now prints the name.
  On the nine binaries 4 of the 273,863 ranges change, only in how their names are
  numbered, with no error. Of 1,800 generated programs off SP run on 40 CPU states
  each, together with the fix below, the agreeing states rise from 61,052 to 61,579
  and the contradicted ones fall from 249 to 114, and no program agrees on fewer
  states or is contradicted on more. A store off SP no longer scans every slot for
  FP's in a function that never stores off FP, so 40,000 saves lift in 1.6 to 1.8
  times what they took before, as the function walks twice.
- **A loop that moves SP reads its slots off SP from the stack (#493).** A slot off SP
  is named by how far it is from SP, so where a trip round a loop leaves SP somewhere
  other than where the head had it, the same name is another cell on the next trip.
  The head kept the slots saved before the loop all the same, and a loop that popped
  read the value saved before it on every trip: a register saved and read back printed
  `x4 + 9` where the CPU's second trip reads what was stored past it. The head now
  sums the moves on every path round the loop, as `_step` counts them, the way Ghidra
  and angr track the stack offset; where a path does not come back to zero, two paths
  meet a block at different offsets or a move is by an amount not known, it drops
  every slot off SP and the body reads `SP.field_0x0`. A loop that pushes and pops the
  same on every path keeps its slots as before, and an `if` needs nothing, as a join
  keeps a slot only where both arms hold the same value under the same key. A crafted
  loop that pops goes from 40 of 40 CPU states undecided to 40 right. Of 600
  generated programs that push and pop inside loops, balanced and not, the agreeing
  states rise from 17,602 to 17,719 and the contradicted ones fall from 53 to 40, with
  no program worse. A function with no move of SP in a loop pays a lookup per loop.

- **A read saved to the frame is named where a store would change it (#481).** A store
  already named a read of memory held in a register, and a call named one held in a
  frame slot, but a store dropped a slot holding a read of the field it wrote, so the
  reload after it printed the raw frame, `(FP - 8).field_0x0`, or, in a loop, a fresh
  read of the field on every trip, which the second trip does not load. Where the slot
  is still to be reloaded, the read is now named at the store that saved it, as across
  a call, with the same alias rule: `var t0 = x1.field_0x8;` before the loop, and the
  trip stores `t0`. The reproducer goes from wrong on all 40 CPU states to right on all
  40. Of nine more shapes, the store in an if arm goes from 39 wrong to 40 right, an
  inner loop and two slots from 40 wrong to 40 right, an element read from 1 wrong to
  none, a read of a read from 3 undecided to 3 right, and the other four agreed before
  and after. Naming a save also clears the record of the value the slot held before,
  which a call left behind too: where two arms each named it, or a call came between,
  the reload printed that old register, and now prints the value or the raw read. A
  register a loop in an arm writes after taking the slot's name is carried by the loop
  rather than printed bare. A store asks only the slots that do not hold a bare name,
  so a function of thousands of saves lifts in linear time, in under twice what it
  took before (1.8 to 1.9 times at 40,000 to 160,000 rows), as it walks twice. The
  rule is the one Ghidra, jadx and angr follow: a read of memory prints at its use only
  where nothing that may write it lies on a path between. On the nine binaries 998 of
  the 273,863 ranges change, with no error, in 281 more lines (32,726 out, 33,007 in),
  and 1,359 raw frame reads go (87,699 to 86,340), net of 17 new ones printed where a
  stale register was. Other ranges print one name for a value a loop read afresh, as
  the length of a growable list in `add`. A slot that no reload reaches is still
  dropped, not named. Of 4,300 generated programs run on 40 CPU states each, the states
  the CPU contradicts fall from 399 to 240 and the agreeing ones rise from 125,688 to
  130,765; two programs agree on fewer states, at a bare register main prints too
  (#485). Left for their own issues: a slot off SP (#488), a 16 byte store over a slot
  (#489), a name read that nothing sets (#490) and carried names nothing reads (#491).

- **A branch to a block that only throws prints the throw (#424).** The compiler lays a
  function's error paths out after its last return, so a check inside a loop branches
  out of the loop to one, and tier 3 had no statement for that edge but a goto. `detach`
  on the clean fixture read `t0 = x2;` and `goto L_0x148ec0;` in its loop, with
  `L_0x148ec0:` and `throw NullCastError();` after its `return NULL;`. A throw ends its
  path, so it reads the same wherever it is printed, and the loop now reads `throw
  NullCastError();` where the goto stood: no goto, no label, and no `t0 = x2;`, which
  wrote the loop's name back for code after the label that a throw does not have.
  `fillRange` read `goto L_0x16248;` under its bounds check and reads `throw
  RangeError();`. The rule is the same outside a loop. A block one goto reaches moves to
  it. A block with more ways in prints once at each, lifted from the values that way
  holds, where it is 8 instructions or fewer: the two fixtures have 38 such blocks, 14
  of 2 to 5 instructions and 24 of 11 or more, and a long one reads better once, under
  its label, so it keeps the label and every goto. A block the code above falls into
  stays where it is and loses its label with the last goto. A goto that is the whole of
  its section, the jump back of a stack check's slow path, stays a goto, since a copy
  there would be lifted from a section no edge reaches. Two shapes are left as they
  were: a block that ends at a trap after a call, which prints as a call and would read
  as going on into the code under it, and an error path of more than one block. On the
  clean fixture 1,100 of 5,623 gotos and as many labels go, 410 of the 8,194 ranges
  change and 79 of the 1,428 that held a goto hold none, in 3,940 fewer lines (204,274
  to 200,334); on the obfuscated one 1,100 of 5,628 gotos go, 410 of the 8,188 ranges
  change, and the lines are 204,386 to 200,445. Of the 1,117 blocks on each that throw
  and were a goto's target, 1,098 moved, 2 print a copy and 17 keep their 23 gotos. On
  the nine binaries 24,033 of 127,322 gotos go, 8,486 of the 273,863 ranges change and
  1,698 of the 32,077 that held a goto hold none, in 92,371 fewer lines and with no
  error; goto targets that hold only a throw go from 19,988 to 97, nearly all of those
  left the target of such a jump back. Two things rode on the goto and are kept without
  it. Its write-back was where a register an inner loop left behind was seen read, which
  is what makes that loop carry it under a name, so a throw out of the outer loop now
  reports the same read. So does a register the loop itself writes and does not carry:
  read by the throw, it is still carried under a name and not printed bare, as the value
  the function came in with. And a section no edge reaches, a catch entry, starts
  without the marks of the section printed before it, which a throw block lifted between
  the two had been clearing. A join keeps them: there they are what the ways in left. 14
  crafted forms (a throw out of one loop and out of two, several ways in with a value
  each, a block over the bound, one the code falls into, one after an inner loop) agree
  with an arm64 CPU on all 530 entry states it ran, before and after: 13 of them held a
  goto and 2 still do, the block over the bound and the trap. Of 3,320 generated
  programs with a throw none prints a wrong line before or after; 52 agree with the CPU
  on more entry states than before and 10 on fewer, where the throw reads a bare
  register that the goto's label read under a name, a fault that is there with no throw
  in sight (#485). 14 ranges of each fixture give a thrown value that is used once a
  name, `t92 = noElement();` and `throw t92;`, from how names are declared ahead (#486).
  `tools/cfgcheck.py` counts a block printed where its goto stood as placed. Lifting the
  clean fixture takes 22.1 s of CPU against 22.8 s, two runs of each.

- **A name keeps the tag of the value it is set to (#478).** `sbfiz x6, x8, #1, #31`
  tags a small integer: the register holds twice the value. The lifter keeps that as a
  mark beside the value and not in its text, and a name took the text and dropped the
  mark. With the tag made on each arm of an `if` and `cmp w6, #0x44` after it, the body
  read `t0 = x10.field_0x8;`, `t0 = x11.field_0x8;` and `if (t0.toSigned(32) < 0x44)`:
  the field against a constant the machine compares with twice the field, wrong on 19 of
  40 entry states against an arm64 CPU. A name now carries the mark, and the width the
  tag was made at, wherever a value is named: before a store, across a call, for the
  flags of a `subs`. At a join the name carries it where both arms hold their value
  tagged at one width, and the read is `if ((t0.toSigned(31) << 1) < 0x44)`. Where one
  arm is tagged and the other is not, the name is set to the word each arm leaves, `t0 =
  x10.field_0x8.toSigned(31) << 1;` beside `t0 = x11.field_0x8;`. A name set on the way
  to a label a goto reaches, or round a loop, is always the word. Of 136 crafted forms,
  each condition code after the join on x and w registers, three ways in, a goto join, a
  loop, and the value stored, passed, returned and used as an index, 28 agreed with the
  CPU and 130 do. One is a frame slot the body declines to read, and five return or
  store the tagged value, where the body prints the integer as it does with no join.
  None that agreed is wrong, and the two generated sets do not move: 20,420 programs
  give 17,082 agreeing and 5 wrong before and after, and 10,600 others 8,847 and none.
  On the nine binaries 1,149 of 273,863 ranges change, 2,886 lines replaced by 2,996,
  none with an error: 51 ranges and 85 lines on each fixture, such as `t7 = t6;` to `t7
  = t6 << 1;` where the other arm sets `t7 = a2;`, the argument as it came in, and `t58
  = 16 - t43;` to `t58 = 16 - t43 << 1;`. The clean fixture lifts in 23.3 s before and
  after.

- **A stack argument reads as its parameter (#420).** An argument the caller pushed
  printed as a bare frame slot, `FP.field_0x10`, though the snapshot states how many
  parameters the function takes. Where it does, with no optional or type parameters and
  no arguments descriptor, each slot read prints its name in the order of the list, the
  first at the highest slot, and the signature lists every parameter, `a0` to the last:
  `_ffi_resolver_function@9050071(a0, a1, a2)` at 0x138f54 reads `var t2 = a0;` where it
  read `var t2 = FP.field_0x20;`. The receiver of an instance method is `this`, and a
  closure's implicit parameter stays `a0`. `lift`, `export` and the Python API all pass
  the names. The slots stay bare, and the signature as it was, where the function has
  no prologue, stores over a slot through FP or SP at any width, lets either go into
  another register, reads one after its frame is torn down, or reads past the slots the
  count names, and a read in code a catch entry reaches stays bare too. On the clean
  fixture the ranges that read a bare argument slot go from 1,498 to 784, and the lines
  from 4,413 to 2,967; 714 ranges and 1,446 lines change on clean and 78 and 174 on
  obf, each line replaced by one. A forwarder's `var t0 = FP.field_0x10;` is `var t0 =
  a1;` and its `var t2 = FP.field_0x18;` is `var t2 = this;`. Lifting the clean fixture
  takes 23.3 s of CPU against 22.8 s before.

- **A frame or stack slot is spelled at the offset the instruction reads (#407).** `ldr
  x0, [x29, #0x10]` printed `FP.field_0x11` and `ldur x0, [x29, #-24]` printed `(FP -
  24).field_0x1`: the frame took the tag bias of a heap object, which it is not, so the
  offset named a byte the code never reads. A slot of the thread was already spelled at
  its offset, and the frame and the stack are spelled the same way now, also through a
  copy of FP or SP and a sum off one, `add x0, x29, #8; ldur x3, [x0, #-8]` reading
  `FP.field_0x0`. A read off the frame is kept apart from the heap reads a store through
  another base may cover, so a heap store no longer names a frame slot. 2,217 ranges
  and 9,165 lines change on the clean fixture and 2,215 and 9,167 on obf, each line
  replaced by one; the 8,770 lines at a biased word offset on clean are 0. `var t0 =
  FP.field_0x11;` is `var t0 = FP.field_0x10;`, `var t2 = (FP - 24).field_0x1;` is
  `var t2 = (FP - 24).field_0x0;` and `var t0 = SP.field_0x1;` is `var t0 =
  SP.field_0x0;`.
  tools/pbfuzz.py reads the new spelling.

- **What a loop leaves in a register has a name the code after it reads (#468).** `1: and
  x2, x4, #1; sub x7, x7, #1; cbnz x7, 1b; cbnz x2, 2f; mov x4, #5; 2: mov x0, x4`
  printed `return x4;` under no branch at all and returned the wrong value from 16 of 40
  entry states. Nothing in the loop reads x2, so the loop had no line for it, and after
  the loop the register read bare, as the value the function came in with, and the
  branch on it was dropped. The walk now notes each register a loop wrote that the code
  after it reads, and the loop sets a name for it on a second walk: `var t0 = x2;` above
  the loop, `t0 = x4 & 1;` on the way out and `if (t0 == 0) {` after it. A copy of such a
  register that outlives a write to it is followed too (`mov x1, x2; mov x2, x5; str x1,
  [x10, #8]`). Where no name can be set, in a loop that stores to memory while a stack
  slot holds a read of memory, the branch is printed `if (? == 0) {` and a call
  `f(...)`: a gap, and no claim. Of fifteen forms (a branch on an `and` and on an `add`,
  a compare, a return, a call, a store's address and its value, two registers, nested
  loops, a test at the top, a break in the middle, a raw line in the loop, a copy
  stored, added to in place and branched on) twelve disagreed with the CPU, in 1 to 40
  of 40 entry states each, and all fifteen agree in every state the CPU runs. Of the
  unicorn oracle's 20,420 generated programs 17,082 agree where 16,540 did, and of 10,600
  more 8,847 where 8,135 did; no program that agreed is wrong now. The oracle counts 5
  wrong where it counted 3: the two new ones were gaps before, and each reads memory
  after an `x13[i] = v` store the oracle cannot place and leaves out; with that store at
  an offset it can place, the same two programs print the same names and neither is
  wrong. A row of loops that each leave a register the next lines read is walked twice
  where it was walked once and printed the register bare: 2,000 of them take 1.0 s
  against 0.45 s, the four such shapes timed 1.8 to 2.2 times what they took, and the
  time still grows with the length alone. The fifteen other shapes are within 1.1 times
  what they took, and the clean fixture lifts in 23.2 s against 23.2 s, its 184 changed
  ranges in 4.7 s against 4.2 s. 125 ranges change on each fixture, 8,763 lines replaced
  by 9,523 on the clean one and 8,712 by 9,470 on the obfuscated one, all but 519 of the
  lines out a temporary's number moving up: `return x1;` to `return t2;` under `var t2 =
  false;` and `t2 = true;`, `x0.field_0x44 = t1;` to `t1.field_0x44 = t2;` under `var t1
  = this;`, and `_createSemanticsConfigForTextInfo@162149678(...)` to the same call with
  `(this, t7, 0)`. 36 fewer lines print `(...)` on each fixture, and two more conditions
  read `?`, both where a bare register stood. With #461, 3,530 of the 273,863 ranges of
  the two fixtures and seven apps change, 255,793 lines replaced by 286,502 (14,954 by
  45,663 with the numbers of temporaries left out); 508 fewer lines print `(...)`, and
  121 conditions newly read `?`, 116 where a bare register stood and 5 where no branch
  was printed. Twelve changed ranges of the clean fixture were read against the
  disassembly and the change is right in all twelve.

- **A join an `if` falls into is named on the way in from each arm (#461).** `umulh x3,
  x5, x6; cbz x1, 1f; mov x3, #7; cbz x2, 2f; mov x3, #8; cbz x5, 1f; mov x3, #9; 1: add
  x4, x4, #1; 2: mov x0, x3` printed `t1 = x3;` under the label `1:`, which three ways
  reach, one with the `umulh` in x3, one with 8 and one with 9, and returned the wrong
  value from 39 of 40 entry states; with no raw line it printed `return x3;` under no
  branch at all. The walk recorded a way into a join against the block that decided the
  `if` above it, for both arms, so the block holding `mov x3, #9` was never seen to reach
  the label, and a join is named only when every way in is printed: this one was dropped
  and read the register bare. The state now says which blocks it leaves, one for each arm
  that runs on, and the name is set above the label, `t1 = t0;`, and before the goto, `t1
  = x3;`. Of ten forms of the join (three and four ways in, with a raw line and without,
  out of a loop, into a store, a compare and a call, two registers, an arm that leaves)
  eight disagreed with the CPU, in 20 to 39 of 40 entry states each, and all ten agree in
  all 40. The unicorn oracle's 20,420 generated programs stand where they stood, 16,540
  agreeing and 3 wrong, and of 10,600 more 8,135 agree where 8,060 did; no program that
  agreed is wrong now. A function with such a join and a run of joins after it is walked
  twice where it was walked three times (2,000 joins in 0.80 s against 1.03 s), and 4,000
  of the join in a row take 2.5 s against 1.3 s, two walks where one walk printed `x3`;
  the twelve other shapes #409 timed are within 1.1 times what they took. 71 ranges change
  on each fixture, 3,172 lines replaced by 3,912 on the clean one and 3,171 by 3,911 on
  the obfuscated one, all but 220 of the lines out a temporary's number moving up: `return
  isPointerAllowed(x2, a1);` to `return isPointerAllowed(t1, a1);` under `t1 = this;` on
  both ways in, `return x0;` to `return t5;` under `t5 = a1 - a3;` and `t5 = 0;`, and
  `x1.field_0x18 = NULL;` to `t2.field_0x18 = NULL;` under `t2 = this;`. The 8,123 ranges
  of the clean fixture that print as before lift in 21.0 s against 21.6 s.

- **Values that meet at a join have a name the lines after it read (#409, #414).** `cbz
  x5, 1f; mov x2, x6; b 2f; 1: mov x2, x4; 2: mov x1, x2; mov x2, #9; bl f` printed
  `f(x2, 9)` under no branch at all: a join had a name only when an arm computed
  something, two moves left the register bare, and a bare register past the join reads
  as the value it had on entry. And `umulh x3, x5, x6; cbz x1, 1f; mov x3, #7; cbz x2,
  2f; 1: add x4, x4, #1; 2: mov x0, x3` printed `t0 = 7;` on the way that jumps to `2:`
  and `t0 = x3;` under the label `1:`, which the way holding 7 reaches as well, so the
  7 read as the `umulh`: at a join a goto reaches, only a register a loop carries had
  a name. A join has a name now whatever the arms hold, `var t0; if (x5 != 0) { t0 =
  x6; } else { t0 = x4; }` and then `f(t0, 9)`, with an arm that writes nothing (`var
  t0 = x2;`) and with three ways in. At a join a goto reaches, every register the ways
  in write and the code after it reads has one, set on each edge: above the label by
  the block that falls into it and before each goto, in one parallel copy with the
  loop's write-back where the goto also leaves a loop. Five declines keep the bare
  register, a gap as before: an arm that changed the register and has no value to
  give, such as a `q0` pushed and popped around an allocation stub; a join the walk
  does not print every edge into; a register one way in lost; the join at the normal
  entry behind a monomorphic one, which callers reach by no printed edge; and an `if`
  whose arms print nothing, where its condition reads a register a loop wrote in no
  printed line, since `add x2, x4, #8` in a loop and `cbnz x2, 1f; mov x4, #5; 1: mov
  x0, x4` after it would print `if (x2 == 0)` on the x2 the function came in with.
  Which names a walk would lose is counted off what the walks so far saw each name
  rest on, and checked by the one walk that follows, where each used to be found by
  walking again without it; and a declaration that only moves to the top of the body
  moves in the lines already printed. 1,500 random functions dense in gotos take
  3,857 walks, against 2,502 before the change and 5,580 walking each try. 4,000
  joins a goto reaches lift in 1.5 s against 1.0 s, in 4.8 s against 3.2 s when each
  follows a call, and in 6.0 s against 4.0 s where each loses the next; 4,000
  one-armed joins in a row take 0.29 s against 0.19 s and print 16,002 lines where
  they printed 2; a function of 7,085 rows that took 11.3 s takes 11.7 s; and 949
  joins nested after a raw line (#422) lift in 0.07 s where they took 3.3 s, since
  `_phi` reads each line once and not once for every `if` or loop around it. A
  function whose joins all end with no name is walked 3 times against 2. Lifting the
  nine binaries takes 640 s of CPU against 672 s. In the unicorn oracle's 20,420
  generated programs with joins, 40 entry states each, the ones that agree with the
  CPU go from 12,430 to 16,540 and the ones with a wrong run from 1,102 to 3, which
  were wrong before and not at a join; no program that agreed is wrong now. 25,312 of
  273,863 ranges change on the nine binaries, 1,069 and 1,070 of them on the fixtures,
  and 875,155 lines are replaced by 1,222,141, such as `markNeedsLayout(x1);` to
  `markNeedsLayout(t4);` under `t4 = this;` on both ways in, and `return x0;` to
  `return t5;` under `t5 = x8;` and `t5 = x1;`.

- **The suite's listing helper leaves nothing behind (#466).** While it runs it stands
  a remembering function in for `disasm.build_pool_map`, and `jadart.callgraph`, imported
  for the first time in that window since #406, kept it: a test that built a call graph
  later in the same process got the obf fixture's pool map and lost 301 direct edges of
  the clean one. No command was affected, only the order tests may run in. The helper
  imports the module first and checks that no module kept a stand-in.

- **A count the stream cannot pay for is refused before it is walked (#451).** A cluster
  of instances with no field reads nothing for each object, in the alloc pass or in the
  fill, so its count cost time and no bytes: 215 bytes that declare 16,000,000 such
  instances took 0.55 s to walk, and at 2^40 the same bytes would not have finished.
  Every command that walks the clusters ran that loop. The alloc walk now refuses a
  snapshot whose header counts more objects than it has bytes left, before it reads a
  cluster and in time that does not depend on the count (`AllocError`). Of 71 snapshots
  measured, vm and isolate, from the two fixtures, the seven app-sweep libraries and 27
  corpus builds of Dart 2.19.6 to 3.13, the most any holds is 0.30 objects for each
  byte left and none has a cluster of more than one such instance. All of them read as
  before: the same classes, strings and `verify` checks on each, and tier 3 prints the
  same lines on both fixtures.

- **A virtual call whose class id is moved before the add names its selector.**
  Most calls give the class id to the add in another register, `mov x0, x1` then
  `sub x30, x0, #0xfc2`, and only a class id added to where it was read was followed,
  so these printed `dispatch(...)` with no selector and the receiver as an argument
  (#404). A copy of the class id is now read as the class id, once or twice moved; a
  sum of two adds, a copy through the frame and a register written over in between
  still print `dispatch(...)`. The clean fixture had 755 such lines in 454 functions
  and has 4 in 3. Ranges changed: clean 451 of 8,194 (869 lines out, 805 in), obf 448
  of 8,188 (864 out, 801 in), fluffychat 2,351 of 88,618 (4,312 out, 4,145 in), where
  `dispatch(` lines go from 8,733 to 4,916. Three of them on the clean fixture:

      var t5 = dispatch(a3, a4 + t4);   // virtual dispatch
      var t5 = a3.sel_m0xfc2(a4 + t4);

      var t19 = dispatch(t18, growable: false);   // virtual dispatch
      var t19 = t18.toList(growable: false);

      var t0 = dispatch(...);   // virtual dispatch
      var t0 = this.field_0x14.sel_m0x1000(...);

  The call graph reads a virtual site by the same offset, so `functions` and `xrefs
  function` change with it. On the clean fixture the sites it reads go from 2,580 to
  3,331, and 468 of the 8,194 functions list more virtual callers, 15,536 to 22,509
  summed over them: `xrefs function removeLast` lists 5 virtual call sites where it
  listed 2. Direct callers and callees are the same.

  The lift of each fixture takes the same CPU: 24.2 s against 24.0, and 23.9 against
  23.7, one run each.

- **A virtual call lifted with no arity resolver lists what it pushed, or `(...)`.**
  With no resolver the list of a dispatch call is the words pushed, and where its
  receiver is in a register the first of them was dropped as the receiver without
  looking. A word pushed after the class id read, `str x3, [x15]`, was that first word,
  and the call printed `x2.sel_m0xffe()`, an empty list that says there are no arguments
  (#383). The first word is dropped now only where it is the receiver, the rule a call
  with a resolver already kept, and the list is `(...)` otherwise. Over the clean
  fixture, 25 calls lifted with no resolver printed a list shorter than what was pushed,
  22 of them empty, and none do now: they print `(...)`. Three of them:
  `t17.sel_m0xffe()` with `4` pushed, `this.invoke()` with `a2` pushed, and
  `t5.findAnnotations(t5, t3, t6, true)` with `t4` pushed first; each now ends in
  `(...)`. Every command passes a resolver, and no command's output changes: both
  fixtures differ in 0 of their 8,194 and 8,188 ranges, and at the 3,333 virtual calls
  of the clean fixture the receiver and the list printed are the same at each. Lifting
  the clean fixture's 3,333 calls with no resolver takes 11.3 s of CPU against 11.2 on
  main, and the dump 24.0 s against 27.0, one run each.

- **Two adds of a double keep their order.** `fadd d0, d0, d1` twice across a loop edge
  printed `t0 += d1 + d1`, which regroups the adds: a double rounds after each one, and
  for t0 = 1e16 and d1 = 1.0 the machine's `(t0 + d1) + d1` is 1e16 where the printed
  `t0 + (d1 + d1)` is 1.0000000000000002e16 (#437). A compound assignment of a double
  now keeps only a remainder that binds tighter, so the line is `t0 = t0 + d1 + d1`,
  and `fmul` had the same fold, now `t0 = t0 * d1 * d1`. `fsub` and `fdiv` did not
  regroup and do not change, and integers, which wrap and regroup exactly, keep
  `t0 += x1 + x1`. Tier 3 dumps of the nine binaries: 1 line changes, in one range
  of FluffyChat (0xb860b8), a sum of eight doubles that printed
  `t5.field_0x8[t8] += t5.field_0x8[t8 + 7] + (...) + (...)` and now prints
  `t5.field_0x8[t8] = t5.field_0x8[t8] + t5.field_0x8[t8 + 7] + (...) + (...)`.
- **hi and ls after an add compare against minus the constant.** hi after `cmn` or
  `adds` is the carry out of the sum with the sum not zero, and it printed `? u<= ?`
  (#419). With a constant k that is not zero, hi holds exactly when the operand is above
  -k at its width, so `cmn w1, #5; b.hi` is `w1 u> -5` and ls is `w1 u<= -5`. With k
  zero nothing carries and hi never holds, `x1 u> -1`. Against a register the zero sum
  needs a test of its own, and those stay `?`. Checked on the CPU for x and w, `cmn` and
  `adds`, k of 0, 1, 5 and 0xfff: 44 of 48 forms per width agree on 60 of 60 inputs,
  where 32 did, and the other 4 are the register forms. Tier 3 dumps of the two
  fixtures: 0 lines change.
- **Tier 2 tells lt from mi after a 32-bit add.** `cmn w5, w6` followed by `b.lt` and by
  `b.mi` both printed `(w5 + w6) < 0`, where mi is the sign of the 32-bit sum as it
  wrapped and lt that sign taken without wrapping: for w5 = 0x7fffffff and w6 = 1 the
  sum wraps negative, mi holds and lt does not (#438). lt, ge, gt and le after a 32-bit
  `cmn` or `adds` now print as the 64-bit forms do since #400, `w5 < -4` against a
  constant and `?` against a register, and mi and pl keep the sum. Tier 3 already
  printed these exactly and reads the sum itself, so it does not change: 0 lines on the
  two fixtures. Tier 2 does not change there either: `export -t 2` of both fixtures
  before and after, compared with `diff -r`, is 0 lines in 638 files, and the tier 2
  output before has no 32-bit sum compared with 0 to change.

- **`lift` and `disasm` asked for a range by its address print the name `functions`
  lists.** `lift FILE 0x1e9c18` printed `// sub_0x1e9c18(a1)` and its `-j` name was
  `sub_0x1e9c18`, where `functions` lists the range as `build` (#406). The address form
  now takes the name from the same table `functions` and `xrefs` use, in the text header
  and in the `-j` name, and keeps `sub_0x...` for a range with none; `xrefs` by address
  and `jadart.decompile` follow. Of 50 random ranges on the clean fixture, 32 of them
  named, the header and `-j` name of both commands matched `functions` for 18 before and
  all 50 now. Asked by name the output is unchanged: 144 runs of both commands, text and
  `-j`, over 18 names on each fixture are byte for byte as before. The pinned `disasm`
  sample of every 32nd range, which asks by address, is regenerated: 181 headers and 181
  `-j` names on the clean fixture and 8 and 8 on the obf one move from `sub_0x...` to
  the name, and nothing else. A name a `--sigs` match infers is not used by the address
  form; not measured.
- **`tier3_graph` on rows nested too deeply raises `TooDeep`, not a stray
  `RecursionError`.** On a chain of 500 or more `cmp`/`b.eq` pairs it ran out of
  Python's stack, and the `RecursionError` escaped from whichever frame it hit, while
  `lift_function` on the same rows printed them flat (#405). It now raises
  `jadart.expr.TooDeep`, which names the row count and is a `RecursionError`, so a
  caller that caught one, as tools/cfgcheck.py and `lift_function` do, still does.
  `lift_function` prints those rows flat as before. At 500, 1,000, 2,000 and 4,000
  pairs `tier3_graph` gives up in 0.004, 0.007, 0.013 and 0.026 s, as before; 200 pairs
  still make a graph. Neither fixture's output changes.
- **A signed load of an element into an `x` register is extended.** `ldrsw x0, [x9, x7,
  lsl #2]` printed `return x9[x7];`, the word as read, where the register holds it
  sign-extended to 64 bits: 0xffffffff80000000 for an element of 0x80000000 (#403). The
  same held for `ldrsb` and `ldrsh`, at a register offset with or without a shift, at an
  extended one, off an element address an `add` built, and for both words of `ldpsw`.
  These now print `x9[x7] << 32 >> 32`, as a field load at a constant offset did. An
  `sxtw` of a value `ldrsw` already extended now adds nothing, where it printed the
  extension twice (`<< 32 >> 32 << 32 >> 32`); field loads printed that too. The unicorn
  oracle, over 618 programs (signed and unsigned loads, seven address forms and `ldp`
  pairs, ten readers) at 40 entry states, went from 75 programs with a wrong run and 543
  agreeing to none wrong and all 618 agreeing. On each fixture 25 of about 8,190 ranges
  change, 59 lines out and 59 in, none with an error: 35 lines gain the extension and 24
  lose the doubled one.

- **An element whose index is built from an object is the access at a computed
  address.** `ldur x2, [x13, #7]; sub x9, x13, #0x20; add x16, x8, x9; stur x1, [x16,
  #0x17]; mov x0, x2` printed `x8[x13 - 32] = x1;` and then `return x13.field_0x8;`. An
  add with no shift has no base and no index, either register may hold the object, and
  where x8 is 16 the store writes the word just read (#435). Where the second register
  of such an add is a register and a constant, or a register a live value reads a field
  of, the element keeps its spelling and is the access at a computed address, as an
  element off a computed base is (#387): this prints `var t0 = x13.field_0x8;` and
  returns `t0`, and a read of such an element is named before a store to the heap. A
  plain index, `x8[x9]`, is as it was. The unicorn oracle at 40 entry states went from
  11 wrong runs to none on the case, and agrees on 40 of 40 for the load, the 32-bit
  index sign- and zero-extended, the operands the other way round, and the object
  itself as the index. On the two fixtures 4 of 16,382 ranges change, 12 lines out and
  20 in, each a field read named before an element store whose index is a counter and
  a constant: `if ((a1 + 1 + 1) u< (a0.field_0x14.toSigned(32) >> 1)) {` is now `var
  t0 = a0.field_0x14.toSigned(32) >> 1;` and `if ((a1 + 1 + 1) u< t0) {`, and
  `this.field_0x10[t1 + 1 + 1] = ...` is now `t2[t1 + 1 + 1] = ...` under `var t2 =
  this.field_0x10;`.

- **An element at a constant index below zero is the access at a computed address.**
  `ldur x2, [x13, #7]; mov x9, #-0x10; add x16, x13, x9; stur x1, [x16, #0x17]; mov
  x0, x2` printed `x13[-16] = x1;` and then `return x13.field_0x8;`, but the store
  writes x13 + 7, the word just read (#436). An element is taken to have an index of
  zero or more, and here the lifter can see it is not. The access keeps its spelling
  and is at a computed address, as #435's is: the store now prints after `var t0 =
  x13.field_0x8;` and returns `t0`, and a load through it is named before a store to
  the heap. The add itself prints as it did. The unicorn oracle at 40 entry states
  went from all 40 runs wrong to 40 of 40 agreeing on the store, the load, both
  operand orders, a 32-bit index sign-extended, `movn` for the constant, and a scaled
  index (`lsl #3`, `sxtw #3`). No range changes on the two fixtures or the seven apps.
- **vs and vc after integer flags are declined.** V after a compare or an add is its
  signed overflow, which no Dart operator spells, and `cmp x5, x6; b.vs` printed
  `if (!(x5 vs x6))`, an operator that does not exist (#401). The branch now prints `?`,
  the decline the lifter already uses, and `cset` and `csel` stay raw as before. After
  `fcmp` V is "unordered" and keeps its `isNaN` spelling. 69 lines change on the nine
  binaries, 6 on each fixture, such as `if (!(t0 vs t1)) {` to `if (!(?)) {`.
- **Conditions after a float compare hold when a side is NaN.** `fcmp` leaves NZCV at
  0011 when either side is NaN, and every ordering is then false. `fcmp d0, d1; b.lt`
  printed `d0 < d1`, so the branch the CPU takes on NaN read as not taken; pl, hs and ge
  all printed `d0 >= d1`; and a fall through printed the reversed operator, `t0 <= 1.0`
  for the CPU's "not `t0 > 1.0`" (#402). Each condition is now an ordering or the
  negation of one: lt is `!(d0 >= d1)`, hs and pl `!(d0 < d1)`, hi `!(d0 <= d1)`, le
  `!(d0 > d1)`, and a negation is always `!(...)`, also once a load has replaced the
  register. A truth table over NaN, both infinities, both zeros and two finite values
  checks each condition and its negation, the branch, `cset` and `csel`; the unicorn
  oracle does not run doubles. 2,913 lines in 1,388 ranges change on the nine binaries,
  75 on each fixture, such as `if (t0 <= 1.0) {` to `if (!(t0 > 1.0)) {`.
- **lt, ge, gt and le after an add compare the operand with minus the other.**
  `cmn x5, #4; b.lt` printed `(x5 + 4) < 0`, the sign of the sum as it wrapped, where lt
  reads N and V together, the sign of the sum taken without wrapping: for x5 =
  0x7fffffffffffffff the CPU falls through and the printed test said it branches, 1 of
  40 random entry states (#400). After `cmn` and `adds` with a constant they now print
  `x5 < -4`, exact since minus a constant fits. With a register, minus it overflows at
  the most negative value and the condition prints `?`. At 32 bits nothing changes. In
  the unicorn oracle's 1,008 condition programs the 60 with a wrong run, all of them
  signed conditions after an add on `x` registers, went to none, 12 of them now
  declined. 110 lines in 76 ranges change on the nine binaries, 8 on each fixture, such
  as `if ((t82 + 0x16) >= 0) {` to `if (t82 >= -22) {`.
- **mi and pl after a compare read the sign of the difference.** `cmp x5, x6; b.mi`
  printed `x5 >= x6` on the fall through, the signed order of the operands, where N is
  the sign of `x5 - x6` as it wrapped: for x5 = 0x8000000000000000 and x6 = 1 the CPU
  falls through and the printed test is false, 3 of 40 random entry states (#399). After
  `cmp` and `subs` they now print `(x5 - x6) < 0` and `(x5 - x6) >= 0`, which Dart's
  64-bit ints wrap exactly as the machine does; against zero they print `x5 < 0` as
  before, and at 32 bits bit 31 of the difference as before. The unicorn oracle, over
  1,008 programs (12 flag setters, 14 conditions, a branch, a `cset` and a `csel`, `x`
  and `w`) at 60 entry states, went from 90 programs with a wrong run to 60, all 60 a
  signed condition after an add (#400); 144 mi and pl programs all agree, against 114.
  One line changes on each of the nine binaries, on the fixtures `if (t3 >= 1) {` to
  `if ((t3 - 1) >= 0) {`.
- **An element off a base that may hold a computed address is the access at that
  address.** `ldur x4, [x13, #7]; sub x9, x13, #0x20; add x16, x9, x8, lsl #3; stur x1,
  [x16, #0x17]; mov x0, x4` printed `(x13 - 32)[x8] = x1;` and then `return
  x13.field_0x8;`: the store was taken for an element of an object of its own, which
  reaches no field of another, where its base is x13 less a constant and an index of 2
  writes the word just read (#387). An element whose base may hold an address the lifter
  computed, by the whole-body facts a field at a computed address already asks (#341),
  keeps its spelling and is a store to a raw address: every live read of the heap is
  named first, so this prints `var t0 = x13.field_0x8;` and returns `t0`. A read of such
  an element is named before any store to the heap. A base read from a field is an
  element of an object as before and asks for no facts; any other base costs its body
  the one pass that makes them. The unicorn oracle, over 3,137 programs (a base made
  sixteen ways, x13 and a constant among them, five forms of the address, element stores
  against eleven reads and element reads against ten stores, in both orders and under a
  comparison) at 40 entry states, went from 625 programs with a wrong run to none; 212
  it cannot decide, before and after. Two forms print as elements as they did and are
  wrong as they were: the address in the second register of an unshifted `add x16, x8,
  x9`, and an index that is a constant in a register, `mov x9, #-0x10; add x16, x13,
  x9`. No line of either fixture changes. With the two fixes under this one, on the two
  fixtures and the seven app-sweep libraries 240 of 273,863 ranges change, 8,417 lines
  out and 8,905 in, 15,678 of those 17,322 only renumbering a temporary, with 413 more
  declarations and no error.
- **The operands of a comparison still to be read are named before a store that may
  write them.** `ldur x4, [x13, #0x17]; add x16, x13, x8, lsl #3; cmp x4, x2; stur x1,
  [x16, #0x17]; cset x0, eq` printed `x13[x8] = x1;` and then `return x13.field_0x18 ==
  x2 ? 1 : 0;`: the machine compared the field before the store and the line compares it
  after (#386). The flags are kept as the operands that set them, and a store named the
  live registers and frame slots that read what it writes but not those operands. It now
  names them as well, where a conditional select, a branch or the block the flags are
  handed to may still read them, so this prints `var t0 = x13.field_0x18;` first and
  `return t0 == x2 ? 1 : 0;`. A comparison that was printed as a raw line because a
  store had come between prints as an expression: `ldr x0, [x5]; adds x0, x0, x1; str
  x0, [x5], #8; cset x2, lo` gives `(t0 + x1) u>= t0 ? 1 : 0` where it gave `cset x2,
  lo`. The unicorn oracle, over 5,993 programs (a field, a 32-bit field, an element and
  a sum compared thirteen ways at `x` and `w`, seven kinds of store, seven conditions,
  read by `cset`, `csel`, `csinc`, a branch, the next block and a `ccmp` chain) at 40
  entry states, went from 1,729 programs with a wrong run to 143. Those 143 are wrong
  with the store taken out as well, as 85 of 85 such programs are before this change:
  `cmp x4, x2; cset x0, mi` prints `<`, which is not the sign of the difference where
  the subtraction overflows, and `cmn` and `adds` read by `lt` and `ge` likewise. On the
  two fixtures one range in each changes, ten lines that only renumber a temporary: the
  name taken for an operand whose branch prints `?` has no reader, so its declaration is
  not printed.
- **A store names every live read it writes part of, wherever that read began.** `ldur
  x1, [x13, #7]; stur w2, [x13, #11]; mov x0, x1` printed `x13.field_0xc = x2;` and then
  `return x13.field_0x8;`: the read took eight bytes at offset 8, the store wrote four
  of them at 0xc, and only a read spelled at the store's own offset was named before it
  (#385). A field store now names each live field read that shares a byte with what it
  writes, at any two offsets and widths and through any base an object can be read
  through, so this prints `var t0 = x13.field_0x8;` first and returns `t0`. A read with
  no byte of the write stays inline. A store into the thread, the pool, the frame or an
  untagged role's own address, DISPATCH or HEAP, is into memory no Dart object lives in
  and names only what was read off that base; a store through a pointer read out of one
  of them names every read it may write. The spelling of a word does not say four bytes
  or eight, so it is taken for eight at an offset the body read eight at and for four
  elsewhere, as an element store takes it: a four-byte read at an offset the body also
  read eight at is named before a store that begins where it ends, which it need not be.
  The unicorn oracle, over 4,887 programs (reads and stores of 1, 2, 4 and 8 bytes at
  every pair of offsets that can overlap, off a field, an element, a frame slot, the
  thread, a pair, a header, a chain and sixteen bytes) at 40 entry states, went from 874
  programs with a wrong run to none; 717 it cannot decide, against 655 before. On the
  two fixtures 16 of 16,382 ranges change, 172 lines out and 238 in, 224 of those 410
  only renumbering a temporary, with 52 more declarations and no error. After
  `this.field_0xc = x2.field_0x8;`, `this.field_0x14 = x2.field_0x10;` is now
  `this.field_0x14 = t0;` with `var t0 = x2.field_0x10;` above the first store; after
  `t0.field_0x18.field_0x10.field_0xc = 0;`, `handleNext(t0.field_0x18.field_0x10, ...)`
  is `handleNext(t1, ...)` with `var t1 = t0.field_0x18.field_0x10;` above the store;
  and `t3 = this.field_0x8.field16_0x1;` under `(t0 - 31).tags = 0x4129c;` is `var t1 =
  this.field_0x8.field16_0x1;` above it.
- **A branch after an instruction printed raw keeps the value each arm left.** After
  `umulh x3, x5, x6`, a `cbz x1` over `mov x3, #7` and a `ret` of `x3` printed
  `return x3;`, the bare register reading as the last printed write, which was the raw
  line: the arm that set 7 and the branch with it were gone (#368). The join of two plain
  values is now named when the register has no printed write of its own yet, so it
  prints `var t0 = x3; if (x1 != 0) { t0 = 7; } return t0;`. A join with no raw line
  before it prints as it did. The unicorn oracle, over 6,336 programs (22 raw forms, six
  branches, six arms, four readers, `x` and `w`) at 40 entry states, went from 2,236
  programs with a wrong run to none; 1,572 it cannot decide, against 1,656 before. A
  join reached by a `goto` still claims the raw value, as before (974 of 2,640 such
  programs wrong on both). On the two fixtures and the seven app-sweep libraries 602 of
  273,863 ranges change, 52,903 lines out and 59,852 in, none with an error; 98,344 of
  those 112,755 lines differ only in a temporary's number.
- **A name the vm snapshot holds is read from it (#364).** Through Dart 3.12 a library
  holds two snapshots. The isolate one numbers its objects after the vm one's and writes
  an object of the vm one as that number and nothing else, and nothing read the vm
  snapshot. So `==`, `[]=`, `add`, `call` and `<anonymous closure>` were no name at all:
  on the clean fixture 1,073 of 7,892 functions, 412 of 2,350 classes and 19 of 420
  fields are named by a string only the vm snapshot holds, and 1,291 call sites printed
  `sub_0x...` for a function the file names. The vm snapshot is now read with the
  isolate snapshot's grammar, alloc pass and fill pass, and its ref N is base ref N:
  the strings, the Smis and the Arrays. The one difference is in the alloc pass, where
  the vm snapshot's String cluster has no canonical-set layout behind it, and it is the
  same line of `app_snapshot.cc` in all 15 registered releases from 2.19.6 to 3.12.2.
  Read on 35 real builds, the two fixtures, six app-sweep libraries and 27 corpus
  builds: 14 releases from 2.19.6 to 3.12.2 on arm64 and 13 of them on arm32. On each
  the fill and the roots behind it end on the last byte the header counts. Dart 3.13
  writes one snapshot with seven fixed base objects, so there is nothing to read there.
  Not read anywhere: the vm snapshot's own base objects, refs 1 to 99 on 3.12.2 (null,
  true, false, the cached arguments descriptors), which the VM makes before it loads a
  snapshot and no file states, and the names of its stubs.

  The vm snapshot is used whole or not at all. It has to carry the isolate snapshot's
  version and target, hold exactly the objects the isolate header counts as base, walk
  to the last byte its header counts, and end on the roots the VM reads there, held to
  what the 35 builds have: every Code object of the vm snapshot once, last, in any
  order; before them a WeakArray or an Array, or null as on every arm32 build; and
  before that no ref, as before 3.9, or strings that between them name every string
  the vm snapshot holds, 806 roots for 804 strings on 3.12.2. Which release writes the
  symbols, how many it has and their order are not looked up, so roots with no symbol
  pass on a 3.12 build and so do the symbols in another order; the strings are read by
  the fill either way, and the roots add no name and move none. Short of that it is
  refused (`BaseObjectsError`, or the typed error of the walk) and the file reads as it
  did before: base refs blank.

  A refusal is said, since a listing with a fifth of its names missing looks like any
  other. A command that read the snapshot says it once on stderr, `// the vm snapshot
  is not read, so what only it names is left unnamed:` and the reason; a `-j` document
  that is an object carries the same line in `notes`; and `verify` fails G13 with the
  reason, where it passed on two counts that agree and printed "Grammar consistent"
  over a vm snapshot that does not walk. G13 is Tier B, so the exit code is as it was.

  A clean vm snapshot is 15 KB and costs 1 ms. A crafted one costs its length: 0.34 s
  for 3.2 MB of roots, each root one bisection over the clusters, and a count of
  objects the bytes cannot pay for is refused before it is walked (#451), so the 215
  bytes that count 2^40 instances with no field are a typed error at once.

  Printed output changes on every build that has a vm snapshot. On the clean fixture
  `functions` names 6,849 ranges where it named 5,940, and `classes` lists 2,231 classes
  and 6,730 members where it listed 1,843 and 5,779: 323 of the new ones are the
  top-level class of a library, which a 3.13 build already lists. In tier 3, 1,316 of
  its 8,194 ranges change, 2,837 lines, none with an error. Paired line for line that is
  2,833 changes: 1,291 calls print the function's name where they printed `sub_0x...`,
  457 calls of an allocation stub print `new Class()`, 592 dispatches print the
  selector's name where they printed `sel_0x...` and 83 where they printed `sel_m0x...`,
  352 lines print a string where they printed `pool_0x...`, 57 print a field's name
  where they printed `field_0x...`, and one call prints its arguments. `sub_0x...(` is
  on 655 lines where it was on 2,403. A pool slot holding a base object is mentioned 420
  times in 241 ranges where it was 770 in 401, and the 420 are 405 stubs of the VM and
  15 of its own base objects, which no file names. The obf fixture, whose vm snapshot
  holds the same 804 strings: 870 of 8,188 ranges, 1,712 lines.
  Three of the lines: `return sub_0x136c08(t2, t3);` is now `return -(t2, t3);`,
  `var t6 = sub_0x137ac4();` is now `var t6 = new ArgumentError();`, and
  `t6.field_0x30 = pool_0x408;` is now `t6.field_0x30 = ".";`.

  An arguments descriptor names its numbers by ref, and the vm snapshot of the 3.3.4,
  3.5.4 and 3.6.2 builds holds the Smis 0, 1 and 2, so nearly every descriptor there
  had two base refs and was not read. Of the loads of a descriptor from the pool, 571
  of 8,398 named one read in full on a Dart 3.5.4 app and 6,501 do now; on a 3.6.2 app
  554 of 9,595 and 7,661.
  Where the vm snapshot was read nothing about a descriptor is worked out any more: a
  number that is still not a Smi is not one, and only an object older than the vm
  snapshot is taken for one of the VM's cached descriptors.
  `sub_0x...(` is on 3,143 lines of the 3.5.4 app where it was on 7,597, and a call
  printed as `(...)` on 19,305 where it was on 25,731; on the 3.6.2 app 3,688 for 9,921
  and 21,085 for 28,564. Over the two fixtures and the seven app-sweep libraries 35,511
  of 273,863 ranges change, 129,924 lines for 138,421, none with an error, and none on
  FluffyChat, a 3.13 build.

  Three things read as before, on purpose. `strings` lists the isolate snapshot's own
  strings, 9,013 on the clean fixture, not the 804 symbols of the VM. The call graph
  (`callers`, `callees`, `functions`' counts) reads no name from the vm snapshot: it
  settles a virtual site by the name most rows near its offset carry, and with 461
  functions named `<anonymous closure>` the same 2,580 sites came to 95,352 virtual
  edges where they had 15,536, no more right than before. And a library is printed by
  its url where the snapshot has one, so `dart.core` is now `dart:core`, a string of the
  vm snapshot; `export` writes the same paths. `xrefs string` matches the entries that
  have text now, 573 closures by `<anonymous closure>` among them, and `verify` counts
  19 more fields under G12, 66,342 checks on the clean fixture where it counted 66,323.

  The same names reach every other reader of them. `xrefs` prints a top-level function
  with its class, `::.benchRunAll` where it printed `benchRunAll`, as it does on a 3.13
  build. `disasm` changes 101 lines of every 32nd range of the clean fixture and 30 of
  the obf one: 28 and 1 headers print the range's name, 42 and 5 calls and 31 and 24
  pool loads gain a note. `selectors` names `==`, `[]` and `[]=`, 136 offsets for 133,
  and `==` on the obf fixture, 2 for 1. `symbols` names 6,925 of the clean fixture's
  8,194 ranges where it named 6,016, in all four formats: the radare2 script is 38,540
  lines where it was 36,722. `hook` embeds 2,406 class names where it embedded 2,018,
  and one of its three byte checks is taken at another range. `constants` prints a
  const list whose elements are objects of the vm snapshot: 7 lists on the clean
  fixture where it printed 4, and 15 for 4 on a 3.5.4 build. `libraries` counts 323
  libraries on the clean fixture where it counted 322, and 308 for 306 on the obf one,
  where `libraries -a` no longer lists 13 `dart:` libraries under an obfuscated name,
  284 for 297. One more closed class of the clean fixture has a name to be cast by, and
  two of the obf one. The implicit-accessor channel, which named six slots of the clean
  fixture whose Field's name is a vm string, finds them named and adds none.

  Cost, best of three, before and after. On FluffyChat, a 3.13 build with nothing to
  read: `info` 0.05 and 0.05 s, `classes` 0.72 and 0.72, `functions` 5.45 and 5.48,
  `lift` of one function 1.37 and 1.39. On Kazumi, a 3.11.5 build whose vm snapshot is
  read: 0.05 and 0.06, 0.37 and 0.37, 2.51 and 2.51, 0.66 and 0.65.

- **A signed load into a `w` register is extended to 32 bits.** `ldursh w0, [x13, #7]`
  printed `x13.field2_0x8 << 48 >> 48`, the field sign-extended to 64 bits, where the
  register holds it extended to 32 with the top half clear: 0xffff8000 for a field of
  0x8000, not -32768 (#374). `ldrsb`, `ldrsh`, `ldursb` and `ldursh` into a `w`
  register now print `(x13.field2_0x8 << 48 >> 48).toUnsigned(32)`, off a field, a
  frame slot read back and an element. Into an `x` register they print as they did.
  Neither fixture has such a load, so no line of theirs changes after #373, and no line
  of the seven app-sweep libraries has the new spelling. The unicorn oracle, over the
  911 programs the assembler accepts of every signed load into `w` and `x` and a use
  after it, at 40 entry states, went from 268 programs with a wrong run to 94, all 94
  a signed load into an `x` register at a register offset or off an element, which
  prints unextended as it did. With the three fixes under this one, 32,704 of 273,863
  ranges change on the two fixtures and the seven app-sweep libraries, 72,185 lines,
  none with an error.

- **The README's logo passes the Markdown check again, and the check reads a
  `<picture>`.** The new header serves one logo in light mode and another in dark with
  a `<picture>` element, as GitHub documents it, and `tools/fencecheck.py` refused the
  tag, the `<source>` inside it and a heading left open over six lines, so the step
  "Markdown code fences close" failed on main and on every pull request (#411). The
  header is one line now, and the check allows a `<picture>` that closes on the line
  that opens it and a `<source>` inside one, with `media` and `srcset`. A `<source>`
  on its own is still refused: only beside the `<img>` a renderer falls back to does
  every renderer agree on what is shown.
- **A shifted operand of a 32-bit instruction is shifted at 32 bits.** `add w0, w5, w6,
  asr #3` printed `(x5 + (x6 >> 3)).toUnsigned(32)`: the 64-bit shift brings the top
  half of x6 down into the result, and takes its sign from bit 63 (#373). A right shift
  of a `w` operand now shifts the low half alone, signed for `asr`,
  `(x5 + (x6.toSigned(32) >> 3)).toUnsigned(32)`, and unsigned for `lsr`,
  `(x5 + (x6.toUnsigned(32) >>> 3)).toUnsigned(32)`, on `add`, `sub`, `and`, `orr`,
  `eor`, `bic` and their flag-setting forms. `lsl` was right in the low half and is
  unchanged, and `ror` stays the raw instruction. `tst x5, x6, lsl #3` and `ands` and
  `bics` with a shifted operand lost the shift at either width, `(x5 & x6) == 0`, and
  keep it now. After #370, 5 ranges change on each fixture, 6 lines. A string hash's
  `t1 = (t1 + (t0 + 15)[t2] + (t1 + (t0 + 15)[t2] << 10) ^ t1 + (t0 + 15)[t2] + (t1 +
  (t0 + 15)[t2] << 10) >>> 6).toUnsigned(32);` is now `t1 = (t1 + (t0 + 15)[t2] + (t1 +
  (t0 + 15)[t2] << 10) ^ (t1 + (t0 + 15)[t2] + (t1 + (t0 + 15)[t2] << 10))
  .toUnsigned(32) >>> 6).toUnsigned(32);`, its last step
  `t1 + (t1 << 3) ^ t1 + (t1 << 3) >>> 11` is
  `t1 + (t1 << 3) ^ (t1 + (t1 << 3)).toUnsigned(32) >>> 11`, and the write barrier's
  `if (((t6.field1_0x0 & t2.field1_0x0 >>> 2) & HEAP) != 0) {` is
  `if (((t6.field1_0x0 & t2.field1_0x0 >>> 2) & (HEAP >>> 32)) != 0) {`. The unicorn
  oracle, over the 1,291 programs the assembler accepts of every shift kind on those
  instructions at 40 entry states, went from 422 programs with a wrong run to none.
- **A 32-bit comparison reads the low half of its operands.** `ldur w1, [x13, #7];
  cmp w1, #0; cset x0, lt` printed `x13.field_0x8 < 0 ? 1 : 0`, which a zero-extended
  load never is, and `cbz w5` printed `if (x5 != 0)`, true of an x5 of 0x100000000 that
  the branch reads as zero: the condition was spelled over the whole registers (#370).
  `cmp`, `cmn`, `tst`, `subs`, `adds`, `ands`, `bics`, `cbz` and `cbnz` on `w`
  registers now read each operand as the flags do, by the condition, and `csel` and
  `cset` with them. `lt`, `ge`, `gt` and `le` compare the halves sign-extended,
  `x5.toSigned(32) < x6.toSigned(32)`. `lo`, `hs`, `hi` and `ls` compare them
  zero-extended, `x5.toUnsigned(32) < x6.toUnsigned(32)`, with the plain operator: a
  zero-extended half is never negative, so `<` is the unsigned comparison there and the
  `u<` of a 64-bit one would say nothing more. `mi` and `pl` test bit 31 of the
  difference, `(x5 - x6).toSigned(32) < 0`. `==` and `!=` hold either way and take the
  reading with fewer conversions. The sum of a `cmn` and the conjunction of a `tst` are
  truncated before they are tested, and a carry is the sum of the two low halves
  against `0x100000000`, after a `cmn` with a shifted operand as well; `hi` and `ls`
  after an `adds` or a `cmn` are declined, `? u> ?`, as they are at 64 bits. A
  conversion the value's own bounds prove the identity is left off: after a load of
  four bytes or fewer, a mask, or a sign extension. A value that is a four-byte load
  on one path and an eight-byte load on the other keeps it.
  An equality stays the identity test it is, `x0 == NULL`, only where one side is an
  object every path names (the null register while it holds null, `true`, `false`, a
  pool object, a string) and the other is a register, a field, a call result or a
  value with no bit above 31: compressed pointers are compared in their low half and
  print without the heap base. A sum is not one, and neither is the null register once
  it is written: `mov x22, x5; cmp w1, w22` is
  `x1.toUnsigned(32) == x5.toUnsigned(32)`.
  Comparing at 32 bits showed what a Smi-tagged register had been read as. After
  `sbfiz x1, x3, #1, #31` tier 3 names x1 by the value it tags, and `add x0, x1, #2`
  printed `x3 + 2` where the CPU adds to the tagged word; a 32-bit comparison of such
  a result was right only where two errors cancelled. Every instruction that computes
  with a tagged register now reads the word, `(x3.toSigned(31) << 1) + 2`, at either
  width: arithmetic, logic, shifts, bitfields, extends, a shifted or extended operand,
  a conditional select and a condition. A shift right by one still gives the value
  back and a store still prints the value. Bit 0 of a register past the box-or-tag
  check says which of its two paths filled it, and `tbz w1, #0` prints
  `x3 == x3.toSigned(31)`; any other `tbz` or `tbnz` reads the same bit of the whole
  register as before. A 64-bit unsigned condition over a tagged register reads the
  word like the rest, `(x3.toSigned(31) << 1) u> 0x800`, exact for the half of the
  words that are negative as well.
  After #369, 1,337 ranges of 8,194 change on the clean fixture and 1,337 of 8,188 on
  the obfuscated one, 2,858 and 2,859 lines: `if ((x4.field_0x14 - 4) >= 2) {` is now
  `if ((x4.field_0x14 - 4).toSigned(32) >= 2) {`,
  `if (THR.field_0x78.field_0x981 == THR.field_0x90) {` is
  `if (THR.field_0x78.field_0x981.toUnsigned(32) == THR.field_0x90.toUnsigned(32)) {`,
  and `if (a2 < 0x800) {`, which printed the value of a Smi-tagged register against a
  bound on the tagged word, is `if ((a2 << 1) < 0x800) {`. Of the clean fixture's 2,858
  lines, 1,895 are an equality where an operand nothing proves to be 32 bits wide gains
  `.toUnsigned(32)`, 1,052 of them against a thread field such as `THR.field_0x90`;
  139 are an ordered comparison that gains a conversion; 800 follow a Smi-tagged
  register, 575 of them gaining the `<< 1` of the word; 14 drop a conversion a
  bound now proves; and 10 are an unsigned comparison of operands a mask proves 32
  bits wide, which drops its `u`: `if ((t21 & 0xffffffff & 15) u< 0xa) {` is
  `if ((t21 & 0xffffffff & 15) < 0xa) {`. No condition that printed is declined. The
  unicorn oracle, over 2,988 programs of those instructions on `w` registers under
  every condition at 40 entry states, went from 1,093 programs with a wrong run to
  none, and the 48 the extend sweep had left agree as well. Over 816 more, the four
  unsigned conditions on a tagged register at 100 entry states, 766 agree and 50 are
  the declined `hi` and `ls` after an add. The forty ordinary bodies of the call count
  test take 58,008 calls, 32 more than before.
- **An extended register operand reads the part it extends.** `add x0, x5, w6, sxtw`
  adds the low 32 bits of x6, sign-extended, and tier 3 printed `return x5 + x6;`, the
  register whole: the extend was dropped and only the shift after it kept (#369). Each
  of `uxtb`, `uxth`, `uxtw`, `sxtb`, `sxth` and `sxtw` now prints what it reads, with
  its shift, on `add`, `sub` and their flag-setting forms: `x5 + x6.toSigned(32)`,
  `x5 - (x6.toUnsigned(32) << 3)`, `x5 + (x6 & 0xff)`. A value that already is the
  extension gets no second one, and the index of an element address is the extended
  value too. `cmn` with an extended operand declines as `cmp` did, where it printed
  `(x5 + x6) < 0`, and `cmn x5, x6, lsl #3` keeps its shift. The 64-bit carry after
  it, which was declined while the sum left the shift out, is the carry out of that
  sum, `(x5 + (x6 << 3)) u< x5`. On the two fixtures 107 ranges of 8,194 and 107 of
  8,188 change, 410 and 411 lines, nearly all of them the index of an element read off
  `add xD, xB, wI, sxtw #n`:
  `FP[x4.field_0x14 - 4 + 6]` is now `FP[(x4.field_0x14 - 4).toSigned(32) + 6]`,
  `x4[(x2 << 1 << 1) + 8]` is `x4[((x2 << 1 << 1) + 8).toSigned(32)]` and
  `t0[t1] = t2.field16_0x8;` is `t0[t1.toSigned(32)] = t2.field16_0x8;`. The unicorn
  oracle, over 3,160 programs of every extend on `add`, `sub`, `cmp`, `cmn`, `adds`
  and `subs` at 40 entry states each, went from 795 programs with a wrong run to
  48, all 48 a Smi-tagged operand added whole, which the 64-bit
  `add x0, x5, x6` prints the same way on main.
- **A call lists every argument it passes, or prints `(...)`.** `removeViewInsets`
  printed `copyWith(NULL, NULL, NULL)` twice and `copyWith(t5, t6)` for three calls
  that each pass two more arguments in x1 and x2 and an arguments descriptor in x4
  (#358). The callee reads x4, so its arity was not known and the words pushed printed
  as the whole list. They now print `copyWith(t6, t7, left: NULL, top: NULL, right:
  NULL)`, the same over `t0, pool_0x5140`, and `copyWith(this, viewPadding: t8,
  viewInsets: t9)`. The descriptor is the Array `[type_args_len, count, size,
  positional_count, (name, position)..., null]` (`dart_entry.h`, the same from 2.19.6
  to 3.13.0), and `size` is the words on the stack
  (`FlowGraph::ComputeArgumentsSizeInWords`), so `count - size` arguments are in
  registers: the first ones in x1, x2, x3, x5, x6, x7 from Dart 3.4 to 3.13
  (`dart_calling_conventions.cc`, `ComputeCallingConvention`), and none from 2.19 to
  3.3, where that file does not exist. A named argument prints `name: value` at its
  position, and a generic call's type-argument vector heads the list.

  The rule is all or nothing, with a descriptor and without. A descriptor call prints
  `(...)` where x4 was not loaded from the pool, where the Array is not read in full,
  and where the registers seen to carry an argument are not `count - size` of them. A
  number in the Array that the VM snapshot already holds is a base object whose value
  this snapshot does not state: one such is solved from the rest of the descriptor,
  more than one is not read, and before 3.11 that is most descriptors (6,067 calls on
  the 3.5.4 app, 28 on the clean fixture). A descriptor that is itself a base object
  is one of the VM's cached ones, `(type_args_len, n, n)` with no names, and counts
  nothing here: the words pushed are its list where the call's own block stored that
  many off SP, and words that only one way in pushed are no list. With no descriptor,
  a call prints `(...)` where the caller wrote an argument register past the last one
  its callee reads, where it wrote one for a callee of no known arity, and where a
  dispatch call was handed one beside its receiver: each printed the part of the list
  the callee was seen to read, or the part pushed. The registers of a callee run to
  the highest one it reads, so `f(a, b)` over a callee that reads x2 and never x1 no
  longer prints `f()`. Before 3.4 a callee that reads no argument is handed what was
  pushed, and printed `f()` over it.

  A list is the call's only where each value in it is. From 3.4 a call that a V
  register was written for prints `(...)`: `getOffsetY()` on the clean fixture is
  handed `this`, `a1` and 0.0 in d0. A register a join or a loop left prints as its
  bare name, which reads as the value the function came in with, so a list that names
  one prints `(...)`, as does one that names what an earlier call left in a register,
  a temporary nothing assigns. A dispatch call's receiver is the one proved at the
  call (#390), in a register or in the slot it was pushed to, and it leaves the list
  only where argument zero is seen to be it.

  Over both fixtures and the seven app-sweep libraries 48,011 of 273,863 functions
  change, 298,881 lines for 299,335. 34,462 calls gain a full list: 12,736 printed
  `(...)`, 19,674 printed fewer arguments and 2,052 printed theirs unnamed. 61,218
  calls that printed a list print `(...)`, and 673 keep their length with a value
  spelled through another temporary or a nested call that changed. 15,077 dispatch
  calls keep a list through the receiver proved at the call, 14,936 of them with the
  receiver in its slot, where the register the class id was read off no longer holds
  it. On the clean fixture that is 1,788 of 8,194 functions, 1,325 calls gained and
  1,800 fallen, and `(...)` goes from 5,290 to 6,661. Every other changed line is a
  name: a value a call now reads gets a temporary, one it no longer reads loses it,
  and a branch that held only such a line is laid out the other way. Each changed
  function makes the same calls, stores, returns, throws, jumps and allocations as
  before, counted on all 48,011; in three, `var t0 = a1.field_0x38; a1.field_0x38 =
  t0 + 1;` became `a1.field_0x38 += 1;`. A lift made with no arity resolver, which no
  command does, prints as it did.
- **An unsigned condition is printed as one.** `hs`, `lo`, `hi` and `ls` read the
  carry: after `cmp` and `subs` they compare the two operands as unsigned numbers, and
  they printed with Dart's operators, which are signed. `cmp x5, x6; cset x0, lo`
  printed `x5 < x6 ? 1 : 0` and `cmp x5, x6; b.hi` printed `if (x5 <= x6)`, a different
  test whenever exactly one side has its top bit set: 24 of 40 random entry states
  against a CPU, and a bounds check, one unsigned compare of the index against the
  length, read as letting a negative index through (#371). Dart has no unsigned
  comparison to borrow, so the spelling is the signed operator with a `u` in front of
  it, `x5 u< x6`, which nobody takes for the signed one. It is made in one place,
  `cfg._unsigned`, and its negation is unsigned too, `u<` to `u>=`. After `adds` and
  `cmn` the carry is the carry out of the sum, and it printed as the sum's sign:
  `adds x1, x5, x6; cset x0, hs` was `(x5 + x6) >= 0 ? 1 : 0` and is
  `(x5 + x6) u< x5 ? 1 : 0`, true where the sum wrapped. `hi` and `ls` after an add
  test the carry and Z at once and print `?`, as the carry conditions after `tst` did
  already, so a select on one stays the raw instruction. After `fcmp` the four order
  two doubles and keep the plain operators. Over the two fixtures and the seven
  app-sweep libraries 29,247 of 273,863 ranges change and 72,631 lines, each one a
  comparison respelled in place, none added or dropped: 72,465 gain the `u` and
  nothing else, and 166 are the carry out of an add, the overflow test of an inline
  allocation. 72,523 of them are `if` lines, and 26,640 of those are the bounds check
  shape, the test over `throw RangeError();`. On the clean fixture that is 1,251 of
  8,194 ranges and 3,249 lines, 1,296 of them bounds checks. Three of them, as they
  were and as they are. A class id range test, which the signed reading passes for
  every id below 0x438:
  `if ((((x0.tags >> 12) & 0xfffff) - 0x438) > 0x5a) {` is now
  `if ((((x0.tags >> 12) & 0xfffff) - 0x438) u> 0x5a) {`. Index 0 against a length:
  `if (0 < (this.field_0x8.field_0x14.toSigned(32) >> 1)) {` is now
  `if (0 u< (this.field_0x8.field_0x14.toSigned(32) >> 1)) {`. An allocation's top
  plus its size, where the sign of the sum said nothing about the wrap:
  `if ((THR.field_0x60 + ((t0 << 32 >> 32) + 31 & 0xfffffffffffffff0)) < 0) {` is now
  `if ((THR.field_0x60 + ((t0 << 32 >> 32) + 31 & 0xfffffffffffffff0)) u>=
  THR.field_0x60) {`. Against the unicorn oracle, of 422 programs that set, branch or
  select on one of the four between x registers, 40 entry states each, 166 printed a
  wrong test and none does now. aotopsy and flutterdec print these conditions with
  the signed operators; blutter and unflutter print no condition. `mi` and `pl`, the
  signed conditions after an add, and a compare of w registers print as they did.
- **A field read and an element that may be one word are named before the store.** The
  elements of an object are the words from its data offset up, and a read at a fixed
  offset that reaches that far is one of them. The lifter kept the two apart: `ldur x4,
  [x13, #0x17]; add x16, x13, x8, lsl #3; stur x1, [x16, #0x17]; mov x0, x4` printed
  `x13[x8] = x1;` and then `return x13.field_0x18;`, the word after the store, where the
  machine returns it as it was before whenever x8 is 0 (#375). An element read and then a
  field store went wrong the same way. The rule is now what the layout allows. An element
  printed `B[I]` off a data offset D is at D or above for an index of zero or more, so an
  element store names each live field read with a byte at D or past it, and a field store
  names each live element read whose D its bytes end past, both through any base, since
  two registers may hold one object. A constant below the index, `B[I - 1]`, lowers D by
  that many strides. A field that ends below D is the header and no element, so
  `x13.field_0x10` stays inline across `x13[x8] = x1;` at a data offset of 0x18. That an
  index is never negative is an assumption and not something the lifter proves: the
  compiler checks an index against the length before it uses one, and nothing in the rows
  says it did. Where it did not, `asr x8, x7, #63` making the index 0 or -1, `x13[x8]` can
  be `x13.field_0x10` and the two are printed apart, as they are on main, and a test keeps
  that case as it prints. The width decides where a field ends: sixteen bytes, two and one
  are in the spelling, and a word counts eight where this body read eight at that offset
  and four anywhere else. An element with no data offset shown, `[x13, x8, lsl #3]` or a
  displacement of 0, is the access at its address, so its store names every live heap read
  and every field store names its read, as a raw address does (#341). A store into the
  frame, THR or PP is into no Dart object and names no element. A store through a pointer
  read out of one of them is into whatever object that is, and names them as any field
  store does: `ldr x9, [x26, #0x40]; stur x1, [x9, #0x17]` prints
  `THR.field_0x40.field_0x18 = x1;` with the element read before it named. A store into an
  object the rows before it allocated names only the elements read since the allocation,
  because nothing read before the object was made is a word of it, as a raw store into one
  names no earlier read (#341). Without that, 363 more values took a name over the nine
  binaries below, 355 of them an element right in front of the header store of a new
  object. Two tests said a field read stays inline across a register-offset element store,
  which is the case above with no displacement, and now say it across a proven element
  whose data starts past the field. In each fixture 57 bodies change, 34 of them only in
  the numbers of their temporaries, where a name was made and nothing read it, and 24
  values gain a name: 2 element reads, 10 field reads and 12 join and arithmetic values
  the new names move. Three of the changes: `t1[t3].field_0x44 = NULL;` after
  `t1[t3].field_0x40 = a1;` is now `t4.field_0x44 = NULL;` with `var t4 = t1[t3];` before
  the first store; a list add, `t0.field_0x10[t1] = pool_0x9650;` and then a read of
  `t0.field_0x10.field_0xc`, takes `var t2 = t0.field_0x10;` before the store and reads
  `t2.field_0xc`; and `this.field_0x14 = t6.field_0x8[t3] & ...` after `this.field_0xc =
  48;` reads `t10`, which is set to `t6.field_0x8[t3]` before that store. Over the two
  fixtures and the seven app-sweep libraries, with the pair store fix under it, 1,231 of
  273,863 bodies change, 306 of them only in the numbers of their temporaries, and 1,890
  values gain a name: 877 field reads, 709 reads at a computed address, 69 element reads
  and 235 join and arithmetic values; 71,212 lines go and 73,258 come, most of them
  temporaries renumbered, and no body fails to lift. A frame of thousands of slots under
  thousands of stores costs less than it did. Every store asked every slot whether it
  reads what the store writes; past sixteen slots walked for each row of the body, a store
  keeps the slot texts it does not write and the next store that asks the same asks only
  about the texts it has not seen. 8,000 rows of element reads kept in slots under field
  stores lift in 0.27 s where they took 6.2, and of field reads under element stores in
  0.27 s where 0.77, and the Python calls per row are the same at 1,000 rows and at 2,000,
  where the larger took 1.3 to 1.5 times the smaller. The unicorn oracle, with a new area
  of field and element accesses through bases that may be one object and indexes from 0 to
  3, found a wrong run in 35, 42, 45 and 36 of 3,000 programs on four seeds and finds none
  it can judge: the one left is a 16-byte copy, which it reads as zero, and prints as it
  does on main. The count of Python calls to lift forty ordinary bodies is 57,976, under
  the 58,032 recorded.
- **A pair store reads both registers and its address before it stores either word.**
  `stp` printed as two stores in a row, and the second took its value and its address
  as they are spelled after the first: `ldur x1, [x13, #8]; stp x2, x1, [x13, #8]`
  printed `x13.field_0x9 = x2;` and then `x13.field_0x11 = x13.field_0x9;`, which
  stores x2 twice, where the machine stores the word it loaded (#372). The first store
  now names what the second register and the base hold wherever either reads the word
  it writes, so the pair prints `var t0 = x13.field_0x9;`, `x13.field_0x9 = x2;` and
  `x13.field_0x11 = t0;`. The same at an element, at a raw address, with write back
  before or after, with 32-bit registers, and where the base is itself loaded off the
  word the first store writes. A pair pushed to the frame goes through the slots as it
  did, and `ldp` into a register its own address uses (#293) is untouched. Both
  fixtures have the case in 61 bodies, 59 of them the copy of a list onto itself, a
  pair at a time: `ldp x16, x17, [x25, #-0x10]!; stp x16, x17, [x24, #-0x10]!` printed
  `(t0 - 16).field_0x1 = (t1 - 16).field_0x1;` and then
  `(t0 - 8).field_0x1 = (t1 - 8).field_0x1;`, the second word read after a store that
  writes it whenever the two ranges are one word apart, and now prints
  `var t3 = (t1 - 8).field_0x1;` before the two stores and `(t0 - 8).field_0x1 = t3;`
  after. In each fixture 61 bodies change and 120 values gain a name, 59 reads at a
  computed address and 61 field reads, and every other changed line is a temporary
  renumbered. The unicorn oracle, with a new area that reads a word and stores a pair
  over it at each kind of address, found a wrong run in 32, 34 and 34 of 3,000 programs
  on three seeds and finds none. The count of Python calls to lift forty ordinary
  bodies is 58,032 as it was.
- **A virtual call prints the object its class id was read from as its receiver.** The
  class id of a dispatch table call is read off the receiver before the arguments are
  put in place, and the call printed whatever the register of that read held by the
  call. `ldur x0, [x2, #-1]`, then `mov x1, x2` and `ldr x2, [x27, #0x2a00]`, printed
  `pool_0x2a00.sel_m0xfd8(...)`. A call that takes its arguments on the stack pushes
  the receiver and copies the class id over it, `stp x16, x0, [x15]; mov x0, x8`, and
  printed `x0.sel_0x0(...)`, the class id (#377). The object is followed from the read
  to the call now. A whole register `mov` out of a register that holds it makes
  another holder and any other write ends one. A holder stored off SP is in that slot
  until a store reaches the slot or SP moves, other than by a Dart 2.19 push, which
  moves the slot with it. What the call prints has to hold on every way to it, not
  down the rows in address order: a row a branch names keeps what the ways into it
  agree on, so `cbz x5, L; mov x1, x2; L:` leaves x2 and not x1. The Smi check,
  `tbz w2, #0` on the row before the read and over it, carries the register it tests.
  A branch into the stretch from anywhere else, a loop back edge included, leaves no
  receiver, and so does a `br` anywhere in the body, which may land on any row. The
  call prints a register that still holds the object, the first argument register
  where it does; failing that the value pushed, where its slot is argument zero of the
  call; failing that no receiver, and every pushed value is then an argument:
  `sel_0x498d(pool_0x2ab8, ...)   // virtual dispatch`. The read may be 64 rows above
  the call, and the furthest on the nine binaries is 19. The separate reading of the
  words at every dispatch site disagreed with 457 of the clean fixture's 2,580
  receivers and with 9,784 of the 53,680 on the seven app-sweep libraries, and with
  none now: 2,129 in a register, 445 in a slot and 6 not given on the fixture, 44,063,
  9,479 and 138 on the libraries. A second check walks each body's flow graph back
  from the call to the read and keeps what all the ways down it agree on: the 58,690
  receivers given on the nine binaries hold on every way, the Smi check at 4,969 calls
  is the only way to a call that skips its read, and the 150 not given are the calls
  in bodies with a `br`, where a getter prints as `get:iterator(...)`. As
  printed, 2,573 of the fixture's 2,580 calls carry the value the lifter held at the
  read and seven print no receiver. Each fixture changes in 231 bodies, 457 lines out
  and 554 in, and the nine binaries in 5,455 bodies, 10,585 lines out and 14,232 in;
  with the entry below, 7,430 bodies, 14,893 lines out and 18,568 in. Among the calls
  printed by offset on the nine, a bare register as the receiver goes from 9,153 to
  1,291, a pool entry from 97 to none, and 127 print no receiver. Three of the lines:
  `pool_0x2a00.sel_m0xfd8(...);` is now `a0.sel_m0xfd8(...);`,
  `var t34 = x0.sel_0x0(t26);` is now
  `var t34 = this.field_0x8.field_0x28.sel_0x0(t26);`, and
  `var t5 = pool_0x818.sel_0x498d(t3.field_0x10[t2]);` is now
  `var t5 = sel_0x498d(pool_0x2ab8, t3.field_0x10[t2]);   // virtual dispatch`. The
  selector of every call is as it was, and the 607 with a source name are the same
  607. The pass takes 75 ms over the clean fixture's 457,622 rows, against 47 with the
  entry below alone and 85 before it, in three alternating runs, and the nine binaries
  lift in 619 s of CPU against 614 and 615, one run each on a loaded machine.
- **A virtual call names the selector its shifted immediate adds up to.** A call through
  the dispatch table adds the selector offset to the class id and loads its target from
  the table at the sum. The pass that reads the offset took the immediate of that `add`
  or `sub` and dropped its shift: `sub x30, x0, #1, lsl #12` is offset -0x1000 and
  printed `t0.sel_m0x1(...)`, the name of another selector (#376). The shift is applied
  now. An addend in a register counts only where it is a whole `x` register a `mov`
  loaded, with nothing shifting or extending it, under `sub` as under `add`, and a
  `mov` into a `w` register loads 32 bits. What the pass knows of a register goes with
  every write of it, not only a write by the row's first operand: the second register
  of an `ldp`, a base that a load or store moves, and what a call may write.
  `mov x17, #5; ldp x3, x17, [x9]; add x30, x0, x17` named the selector at offset 5,
  and a call through the pool after a table call, `ldp x5, x30, [x16]; blr x30`,
  printed as the table call again. A sum the pass cannot make prints `dispatch(...)`
  and names nothing. A separate reading of the instruction words at every dispatch
  site, written for this, disagreed with 312 of the 2,580 offsets the pass gives on the
  clean fixture and with 3,624 of the 53,680 on the seven app-sweep libraries, and
  agrees with every one now; 105 more calls in four of the libraries were no table
  call at all, 68 of them under a selector. Over the two fixtures and the seven
  libraries 2,199 bodies change, 4,359 lines out and 4,387 in: 4,248 calls go from
  offset -1 to -0x1000, 312 of them in 164 bodies of each fixture. Three of the lines:
  `if ((t8.sel_m0x1(...) >> 4) & 1 != 0) {` is now
  `if ((t8.sel_m0x1000(...) >> 4) & 1 != 0) {`, `var t4 = t3.sel_m0x1(...);` is now
  `var t4 = t3.sel_m0x1000(...);`, and `var t5 = x3.sel_m0x12b();` is now
  `var t5 = (pool_base_0xb000 + 0xd90).field_0x9(t4);`. No call gains or loses a
  source name on the clean fixture, 607 before and after. `jadart xrefs` reads virtual
  call sites with the same pass, so on the clean fixture those 312 sites go from the 7
  functions at offset -1 to the 12 at -0x1000, and the edges a virtual call may take
  from 14,583 to 15,536. The pass takes 47 ms over the clean fixture's 457,622 rows
  against 85, in three alternating runs.
- **The agent skill gave the wrong exit codes.** It said `0` on success and `2` on
  failure, but a name that is not in the binary exits `1`, a bug in jadart exits `3` and
  an interrupt `130`, so an agent branching on `2` read a miss as success. The skill,
  the README and the `--help` epilog now carry the same sentence, naming `0`, `1`, `2`,
  `3` and `130`; what the command line returns is unchanged.
- **A closure allocation names the function it runs and the context it captured
  (#442).** `benchMakeAdder` returns `(int x) => base + x` and printed
  `return new Closure();`, which says neither what the closure runs nor what it closed
  over, and so did all 942 closure allocations of each fixture. The allocation stub
  takes the Function in its first argument register, loaded from the object pool in
  front of the call, and the context in the second; the four 3.13 stubs take a length
  there and the context in the third, read off what each stub stores on 14 corpus
  releases and six apps. The function prints where the block loads a pool slot that
  holds a Function and the walk holds that same slot in the register: by its name, or as
  `sub_0x...`, the address of its code, where its name is the `<anonymous closure>`
  every one of them has. The context prints where the walk holds a value for its
  register and not the bare register. Each prints `...` where the rows do not say it,
  and `new Closure(...)` where they say neither. On the clean fixture all 942 print the
  function, 350 by name and 592 by address, and 913 the context: 283 `NULL`, 259 `this`,
  358 a value the body named, such as the `new Context()` it built, and 13 another
  value. The other 29 print `...`, 28 of them a tear-off getter that reads its receiver
  off the caller's stack; the obf fixture has 33. Read by hand against the rows and the
  Dart source at 20 sites, every 47th: 20 functions right, 19 contexts right and one
  `...`. `benchMakeAdder` now reads `var t0 = new Context();`,
  `t0.field_0x10 = a0 << 1;`, `return new Closure(sub_0x1eec70, t0);`, and
  `lift sub_0x1eec70` is the `<anonymous closure>` that adds its argument to that field.
  617 of 8,194 ranges change on the clean fixture and 617 of 8,188 on the obf one, 1,039
  lines for 1,136 on each. 942 are the allocations, and the 97 added are a context that
  is read twice now and so has a name: `new Context().field_0x10 = this;` is
  `var t0 = new Context();` and `t0.field_0x10 = this;`. The 13 sites that printed
  `new ClosureTA()` or `new ClosureGeneric()`, a class no program has, print
  `new Closure(...)` as the rest do. Typical lines: `return new Closure();` is
  `return new Closure(_localeClosure@35065589, t1);`, `var t0 = new Closure();` is
  `var t0 = new Closure(_computeDryLayout@26392247, this);`, and
  `setState(this, new Closure());` is `setState(this, new Closure(sub_0x1eee7c, t0));`.
  Lifting every range takes what it did: 21.7 s of CPU before and 21.7 after on the
  clean fixture, 21.4 and 21.5 on the obf one.
- **An `await` prints as one and an async function returns its value (#462).**
  `benchFetchToken` awaits a `Future.delayed` and returns a string, and printed
  `sub_0x15765c();`, `sub_0x157418();` and `goto sub_0x157164;`: three addresses, for
  the stubs that start an async function, suspend it and complete its future. The
  isolate snapshot's roots stop naming stubs at `slow_tts_stub`, in front of every one
  an async or a sync* function calls. Through Dart 3.12 the vm snapshot beside it holds
  each of those stubs a second time, one for each entry of the release's
  `VM_STUB_CODE_LIST` in that order and made by the same generator. A stub the roots
  leave out now takes the name of the vm snapshot's stub it is the same code as, byte
  for byte or but for the pool slot a load names, and only where the binary in hand
  proves the list is its own: the vm snapshot has exactly as many stubs as the list has
  names, every stub the roots do name is the code of the vm stub at its name's position
  (69 to 76 of them a build, and no fewer than 32 is accepted), and the range is the
  code of one stub and no other. Where any of that fails the stubs stay `sub_0x...`.
  There is a list for 2.19.6, 3.0.6, 3.1.5, 3.2.6, 3.3.4, 3.4.4, 3.5.4, 3.6.2, 3.7.2,
  3.9.2, 3.10.9, 3.11.5, 3.12.0 and 3.12.2, each read on a real build: on the 26 corpus
  builds that keep a symbol table the names agree with the symbols wherever there is
  one. 3.13 names every stub from its roots already. 2.19.0-444.2.beta, 3.0.1,
  3.3.0-174.2.beta and 3.8.1 have no build to check a list on, so they have none and
  print as before, and so does a stub on arm32 whose pool slot differs. `Await` takes
  the awaited value in x0 and hands the result back in x0: the call prints `await v;`,
  or `var tN = await v;` where the result is read, and `await ...;` where the paths into
  it do not agree on the value. An async body ends in a branch to `ReturnAsync`,
  `ReturnAsyncNotFuture` or `ReturnAsyncStar` with its value in x0, which prints
  `return v;`. `benchFetchToken` now reads `InitAsync(...);`,
  `await Future.delayed(pool_0x2d0, pool_0x96f0);`, the three lines that build the
  string's parts and `return _interpolate@0150898(t1);`, and `_run` reads
  `var t4 = benchFetchToken(t2);`, `var t5 = await t4;` and ends `return NULL;`. On the
  clean fixture 181 lines printed one of nine such stubs by its address and none does
  now: the 40 calls to `Await` and `AwaitWithTypeCheck` print `await`, 23 of them naming
  the result and none `...`; the 78 branches to a return stub print `return` with the
  value, where two arms set it the one named where they meet; 50 print
  `InitAsync(...)` and 13 `InitSyncStar(...)`, `SuspendSyncStarAtStart(...)`,
  `SuspendSyncStarAtYield(...)` or
  `CloneSuspendState(...)`. Kazumi (3.11.5) had 4,398 such lines by address and prints
  1,616 `await`, none of them `await ...;`; FluffyChat (3.13) printed `Await(...)` or
  `AwaitWithTypeCheck(...)` 3,096 times and `goto sub_0x...` 2,933 and prints `await`,
  one of them `await ...;`, and `return`. Read by hand against the rows at 20 of the
  clean fixture's 40 `await` lines, every second one: all 20 print the value x0 holds at
  the call. The init and suspend stubs stay calls by name and no `yield` is printed:
  what a sync* body hands its suspend stub is not the value it yields. In `lift -j` an
  `await` and a return through a stub are not calls and are not listed in `calls`; a
  stub that still prints as a call by name, `InitAsync` and the like, is listed with
  kind `stub`. `benchFetchToken` listed `sub_0x15765c` and `sub_0x157418` as `direct`
  and `sub_0x157164` as `tail`, and lists `InitAsync` as `stub`, `Future.delayed`,
  `List` and `_interpolate@0150898`. Naming nine more stubs moves what other commands
  print on the clean fixture as well: the `functions` header reads `roots 85` and
  `anonymous 1260` where it read `roots 76` and `anonymous 1269`; `symbols` names 6,934
  of the 8,194 ranges where it named 6,925; `functions -f Async` matches 20 where it
  matched 17; `disasm` notes a branch to one of them as it notes any stub,
  `bl 0x157418  ; -> _iso_stub_AwaitStub`, three more rows in `benchFetchToken`; and
  the second of the three code byte checks `hook` and `symbols --format r2` make before
  they apply anything, the middle named range, is at 0xeb4f8 where it was at 0xeb5d0.
  55 of 8,194 ranges change on the clean fixture and 55 of 8,188 on the obf one, 304
  lines for 305 on each. Measured together with the closure change above, against the
  tree before both, 27,639 of the nine binaries' 273,863 ranges change, 85,931 lines for
  87,499, and no range has an error on either side: 664 ranges and 1,343 lines for 1,441
  on each fixture, 6,115 ranges and 20,503 lines for 20,322 on FluffyChat, 4,723 and
  15,372 for 15,515 on Kazumi, and 5,427, 3,365, 3,388, 1,728 and 1,565 ranges on apps
  built with 3.11.5, 3.6.2, 3.5.4, 3.3.4 and 2.19.6, each of which has its stubs named
  by the vm snapshot's copy. Typical lines: `sub_0x15765c();` is `InitAsync(...);`,
  `var t5 = sub_0x157418();` is `var t5 = await t4;`, and
  `play(SystemSoundType.click);` with
  `goto sub_0x174524;` under it is `return play(SystemSoundType.click);`. Lifting every
  range takes what it did: 21.7 s of CPU before and 21.9 after on the clean fixture,
  21.5 and 21.6 on the obf one.

## 1.4.0 - 2026-11-12

Upgrading from 1.3.0. The commands and their options are the same. A few things a script
may hold on to are different:

- Tier 3 bodies name more values, so temporaries such as `t3` are numbered differently in
  a few thousand functions. Match on what a line does, not on the number.
- The first line of a function lists the arguments its body reads, `name(a1) {` where it
  was `name() {`.
- A 32 bit result prints `.toUnsigned(32)`.
- `jadart.decompile()` and the JSON of `lift` gain `params`. `jadart.header()` has no
  `vm` entry on a Dart 3.13 library, which holds one snapshot.
- A header that declares a snapshot kind other than kFullAOT, and a symbol shorter than
  the image it holds, are refused where they used to be read.
- `info --lenient` prints `?1` to `?3` for a snapshot kind it cannot be sure of, where it
  used to print a name.

### Added

- **A field of a value a cast let through is named, on the edges after the cast.** A
  name was printed off `this` and off an object the body allocated, the two bases whose
  class the snapshot states. A cast states a third. `x as C`, an implicit downcast and a
  covariant parameter check compile to `AssertAssignable`: inline class-id checks that
  jump past the stub, then a `bl` to C's type-testing stub with the value in x0 and the
  `Type` in x8, which returns only if the value is assignable. Where no class implements
  C, every subtype extends it and keeps C's fields at C's offsets, so past the cast C's
  map names the value's slots: `childAfter` printed `return t2.field_0x8.field_0x14;`
  and now prints `return t2.field_0x8.nextSibling;`, `parentData as FlexParentData` in
  RenderFlex's mixin application. A destination with type arguments is called through
  the entry point its Type holds, `ldr x9, [x8, #7]; blr x9`, and that call proves the
  same; a type parameter's, called through x4 with the TypeParameter in x8, proves
  nothing. `fields.cast_accesses` is a forward must-analysis over the body's CFG, with
  value numbers through copies and frame slots and intersection at every join, so a name
  is printed only where every path to the access proves the class; a join that code the
  entry does not reach flows into, a catch handler or an unchecked entry, knows nothing,
  and one where each path proves the class of a different value gives the join's value
  that class.

  Each piece of evidence is checked against a second encoding, and one disagreement
  refuses. `Class::is_implemented` against every class's `interfaces` array, 598 entries
  on each fixture and 776 to 2,358 on the seven app-sweep libraries, 0 contradicted; the
  abstract bit, which lets a check accept an id no instance has, against every class
  owning an allocation stub, 921 and 1,832 to 5,346, 0 carrying it; every specialised
  type-testing stub's own code, read path by path for the class ids it returns on,
  against its class's subclasses, 237 and 235 stubs and 399 to 1,362, all read and 0
  accepting an id outside the class, null and the ids the compiler's ranges treat as
  "don't care"; the two shared default stubs, which only their names identify, read as
  accepting null alone; and every inline check's accepted ids, 179 and 101 edges and 575
  to 1,287, 0 outside. A stub that let through a class outside its own would refuse that
  class everywhere, and an inline check that did declines its cast.

  Measured over every range against the commit before. Clean fixture: 96 accesses named
  of the 302 the analysis gives a class, every one from a `Field` object and none named
  by another channel (`nextSibling` and `previousSibling` off four `ParentData` classes,
  a `_Future`'s `_state`, `RenderMouseRegion.onEnter` and `onExit`,
  `_StreamControllerAddStreamState._varData`); 47 bodies and 98 lines change, each a
  one-for-one substitution of a byte offset by a name recorded for that range and offset,
  and `tools/quality.py`'s byte-offset row goes 52,626 to 52,556 with every other row and
  the line total the same. Obf fixture: 8 named, 8 lines, byte-offset row 54,162 to
  54,157. xeonjia (2.19.6), jsdict (3.3.4), labplus (3.5.4), anytime (3.6.2), kazumi and
  tsdm_client (3.11.5) and FluffyChat (3.13.0): 309, 305, 352, 414, 373, 496 and 397
  named, on 365, 316, 369, 442, 393, 556 and 414 lines, every one a substitution. `jadart
  export` changes 21 lines in 6 files on the clean fixture, all substitutions, and none
  on the obf one. A destination some class implements is still refused, where an
  abstract implementer with no concrete subclass would not need to be: 12 accesses over
  the nine binaries. `tools/pbfuzz.py --census` reads 2,086 wrong and 0 stale on both
  fixtures and `tools/cfgcheck.py` 0 violations, before and after. See DESIGN 13.1 (c).

  What it may cost is bounded. The walk sweeps the blocks in reverse postorder, carries
  the classes proven rather than every cast that proved them, and is charged per state
  entry it meets or scans: a body that spends 1,000 units per instruction is declined
  with nothing named. With no budget, the most any of the 3,890 bodies the analysis runs
  on in the two fixtures and the seven apps spends is 316 per instruction, and the 99th
  percentile 191 to 208. A crafted loop that casts and reads 200 times over, 1,003
  instructions, took 13.9 s against 0.028 s for the same body lifted without casts and
  now takes about as long as that.

- **An incoming argument is named by the register it arrived in.** The body printed an
  argument as the machine register it came in, `if (x2 < 0x28)`, while the pass every
  call site asks for a callee's arity had already read that x2 as the function's second
  register argument. Now `program.EntryNames` hands the lifter the same map the receiver
  already rode in on, `{"x1": "this", "x2": "a1"}`, built from three facts the binary
  states: the release passes fixed parameters in registers (Dart 3.4 on, which the
  snapshot hash pins), the code is a Dart function's of a kind the VM does not always call
  through the stack (its `Function`, the Smi the precompiler leaves for a dropped one, or
  a table entry below `first_entry_with_code`, which `DiscardCodeObjects` only does to a
  function's Code), and the body reads the register before it writes it (`entry_args`,
  the live set `entry_arity` was already computing). Compiled Dart reads no register it
  was not handed, so such a register holds what the caller left there, and in a register
  of `kCpuRegistersForArgs` that is an argument. `aN` says which register and nothing
  more: slot N of x1, x2, x3, x5, x6, x7, which is also the value's position in a direct
  call's printed list. Not a Dart name or type, neither of which the snapshot keeps for
  these, and not a position in the Dart parameter list, since a double rides in a V
  register beside them. jadx's fallback is the same shape, `rN` for a parameter with no
  debug name (NameGen.java); AOTopsy's `arg1` is the same slot.

  Whether a register STILL holds the argument at a use is decided the way it always was
  for `this`: `Lifter._leaf` prints the name only while the state map has never recorded
  the register on any path, and every write, call clobber, disagreeing join, loop forget
  and goto meet records it. Two places did not. A block no path from the entry reaches
  was handed an empty map, so a catch block's x1, the stack trace, printed `this`:
  `_run`'s `_list2(x0, this)` on the clean fixture, 1 line on each fixture, now
  `(x0, x1)`. A type-testing stub was taken to give every register back where it keeps
  four (`TypeTestABI::kPreservedAbiRegisters`), so x3, x5, x6 and x7 now go bare after
  one, and so does any of them holding a copy of a name, `mov x5, x2` or a reload of a
  spilled argument. And the Mint slow path the box-or-tag strip cuts calls a stub that
  uses x1 as its temporary (`AllocateMintABI::kTempReg`), so x1 is recorded where the
  strip cuts it. No line on either fixture reads such a register there; a crafted body
  can, and printed `a1`, `a3` or `this` for it. The leading run of
  argument registers is what a call list needs, but a name can skip a slot: `classify`
  never touches `this`, reads x2, and is `classify(a1)`; 253 counted ranges on the
  clean fixture read a register past a gap. Checked against the snapshot where it still
  says: 428 functions keep their `FunctionType` and resolve, the highest register read is
  never past `num_fixed_parameters` on any of them, and in the 11 that read past a gap it
  is exactly the last. Of the 1,075 ranges of the stack-calling kinds the pass counts a
  register for none. Where it declines, an arguments descriptor (372 ranges), stack
  arguments only (1,559) or a double in a V register (226), nothing is named.

  The signature lists what the body reads, `checksum(a1)`, without the receiver;
  `withdraw()` reads no argument, and `f(...)` is a list the lifter did not read, the
  spelling a call to it already prints. `jadart lift` prints the same list in its header
  and `-j` carries it as `params`, as does `jadart.decompile()`.

  Measured with `tools/quality.py`: lines carrying a bare machine register fall from
  19,446 to 12,289 on the clean fixture (10.5% to 6.7%) and from 18,269 to 11,929 on
  the obfuscated one (9.9% to 6.5%); 2,251 of the clean fixture's 8,194 ranges and
  2,004 of the obfuscated one's get a name past `this`, on 8,481 and 7,516 lines.
  `ellipsis`, `goto`, `rawasm` and `label` are identical. The line total falls 185,227
  to 184,060 and the byte-offset field count 53,463 to 52,626 (54,970 to 54,152 on obf)
  for one reason: a value spelled off an argument's name does not go stale when the
  register is reused, so it is not written out first. 6,138 ranges are byte-identical,
  1,594 change by the name alone on 5,117 lines, and 462 are restructured: declined
  frame reads fall 5,141 to 4,328, a spilled argument's reload,
  `var t7 = (FP - 24).field_0x1;`, now reading the argument, where the slot held the
  bare register before and the fallback read it back as itself; `var tN =`
  declarations fall 35,359 to 34,364; the rest is the same statement spelled with a
  different temporary boundary, `(t3 >> 1)` as `t3`. `jadart export` changes 260 of
  323 files on the clean fixture, 3,036 signature lines of which 1,112 become `(...)`
  and 1,924 list a name; on the obfuscated one only 163 signatures change, to `(...)`,
  since its surviving `Function`s are the closures and dispatchers. A register live
  into a loop that still holds what the function was entered with now reads by its
  entry name in the loop too, `var t0 = a1;` and `if (t1 < a3)` where it printed the
  register: 117 lines in 39 ranges on the clean fixture, 37 of them the `var` that
  starts a loop and the rest reads inside one, 48 of the 117 `this`.

  `tools/irfuzz.py --args` lifts the generated graphs with the six argument registers
  named and scores each name as its register's entry value: 0 mismatches over 2,000
  graphs in each of `--cfg`, `--cfg --nested`, `--cfg --flags`, `--cfgmem`, `--cfgmem
  --nested` and `--cfgmem --seed-outputs --nested`, 1,272 to 1,887 bodies printing a
  name per run. The three `--cfg` runs leave no printed expression undecidable, where
  without the flag the bare registers left up to 28,150; the three `--cfgmem` runs
  leave 90,826 to 125,324, against 75,952 to 184,389 without it. Put a
  loop's forget back and 200 graphs disagree 19 times; the join meet, 6 in 600; the
  merge record, 6 in 600 with memory; without the flag all three read 0. Every other
  oracle is unchanged on both fixtures: `irfuzz --corpus` 0 mismatches, `pbfuzz` 0
  disagreements and its census identical, `cfgcheck` 0 violations. Closes #255.

- **A method a `PatchClass` owns names the fields of `this`.** `Function.owner` is a
  Class or a PatchClass, and `Function::Owner` (object.cc:11358) resolves the second to
  the class it wraps. The lifter read only the first, so every member a mixin
  application takes from its mixin and every member a patch file adds to a core class,
  1,145 functions on the clean fixture, had no receiver class at all and nothing off
  `this` in them could carry a name: `describeSemanticsConfiguration` of
  `SemanticsAnnotationsMixin` printed `this.field_0x58` for the `late bool _container`
  its own source declares.
  `recover_fields` already took this hop for `Field.owner`, and dispatch.py for the class
  a table row belongs to; `fields._place_patched` is the third reader of the same fact.

  Three refusals, because the hop is a statement about `this` and not only about an
  owner. The function's StaticBit has to calibrate on the snapshot (`program.static_bit`
  returns None on two of the seven real apps measured, where every caller already treats
  every function as an instance method; the hop adds nothing there). Its kind has to be
  one whose first argument is the receiver, a method, an accessor, a generative
  constructor or an implicit accessor, so 748 static methods, factories, closures and
  forwarders on the clean fixture are declined. And where the function kept its
  signature, `FunctionType.parameter_types[0]`, the receiver's own type written by the
  FunctionType cluster and resolved through a `Type`'s class id, has to name the wrapped
  class: 337 of 337 do, over both fixtures and five real apps from 2.19.6 to 3.13.0,
  with the 42,716 Class-owned functions that also speak agreeing 42,716 times as the
  control, and one disagreement places none of them, the rule `recover_fields` applies
  to an offset outside its owner. `Epoch.ftype_params_index` says which of a
  FunctionType's six refs that array is, because `hash` moved from the end of
  UntaggedFunctionType to UntaggedAbstractType at 3.1 (raw_object.h, read on all
  nineteen registered releases; 3.13.0 keeps it at slot 4, raw_object.h:2984-2985 and
  :3051).

  397 functions placed on the clean fixture, 346 of them members of a mixin application,
  and 17 on the obf one. `tools/quality.py`'s byte-offset field row goes 53,511 to 53,463
  on the clean fixture (28.9% either way) and stays 54,970 on the obf one; 37 bodies and
  103 lines change on clean, every one a one-for-one substitution of a byte offset by the
  name the wrapped class's own `Field` object carries (`this._container@27266271`,
  `this._widget@20042623`, 17 distinct names), and 0 on obf, whose names are obfuscated
  too. The line total, `regline`, `ellipsis`, `goto`, `rawasm` and `label` are identical
  on both. `export` is unchanged byte for byte, because it and the `decompile` command
  list a class's methods by the owner ref and so have never written a PatchClass-owned
  method at all; `lift`, the `jadart.decompile` API and `tools/quality.py` see the
  change. On dev.labplus.app (3.5.4) 148 lines in 64 bodies change, on
  uk.me.amugofjava.anytime (3.6.2) 240 in 79 and on chat.fluffy.fluffychat (3.13.0,
  1,362 functions placed) 497 in 143, all substitutions; the two below 3.4 place 799 and
  761 functions and change no line, because their receiver arrives on the stack and is
  never `this` to the lifter. `tools/pbfuzz.py --census` reads the same as on main on
  both fixtures,
  2,086 wrong reads and 0 stale records, and `tools/cfgcheck.py` reports 0 violations of
  any kind on either. DESIGN 13.1 carries the per-channel measurement this came
  out of, zeros included: the type system was measured for seven sources of a base's
  class before this one was built, the cast channel is the one that remains and needs
  flow, and a callee's identity under `dedup_instructions` is refuted as a source with
  a counterexample. Part of #240.
- **A field whose `Field` object survives without a readable name is named by the
  implicit accessor the compiler made for it.** `KernelLoader::GenerateFieldAccessors`
  makes an instance field's getter and setter as `kImplicitGetter` and `kImplicitSetter`,
  named from the field, and sets each one's `data` to the Field itself
  (`set_accessor_field`); `BuildGraphOfFieldAccessor` builds the body out of that Field
  and parameter 0 alone. So the name and the slot are both the Field's, and the offset
  is the Field's own Smi, not a reading of the code. A Field usually names itself and is
  in the map already; `fields.recover_accessors` adds a name only where the Field's name
  is a string the VM snapshot holds, a base object the isolate snapshot refers to and
  never writes (`r`, `g`, `b`, `end`, `state`), while the accessor's `get:g` is written
  into the isolate snapshot.

  Two checks against second encodings, and one contradiction of either refuses the whole
  channel, the rule `recover_fields` applies to itself. Where the Field does name itself
  the two names must be equal: 145 of 145 on the clean fixture, 78 of 78 on the obf one.
  And the body, followed from the entry convention (x1, or the first pushed argument),
  through copies, spills and reloads, must reach the receiver at the Field's offset and
  nowhere else for a store: 84 on the clean fixture, 0 differing. A hand-written `get:`
  or `set:` is never read; see Fixed for what reading them cost.

  6 offsets over 3 classes on the clean fixture: `Color`'s `r`, `g` and `b`,
  `_AsyncStarStreamController`'s `controller` and `asyncStarBody`, and
  `_ConstantTickerModeDataListenable.value`. They take `tools/quality.py`'s byte-offset
  field row from 54,266 to 54,217 before the allocation channel, 49 lines. The obf
  fixture gains 0, because its accessor names are obfuscated too. Part of #240.
- **Dart 3.13, the current Flutter stable, is a registered epoch.** Hash
  `0451907c2eaa8467e848c0067bfe8ed4` is the 3.13.0 tag (`tools/sdk_source.py
  --identify`), which makes nineteen epochs over fifteen grammar families. It is the
  release that merged the vm and isolate snapshots into one (DESIGN 3), and nine
  things in the stream changed with that. Each is its own switch on the Epoch or a
  generated table, taken from the 3.13.0 source:

  - `Snapshot::Kind` lost kFullCore, so an AOT snapshot is kind 2. `info` names the
    kind from the epoch's own enum.
  - The base objects are seven fixed roots, not the vm snapshot's object table.
  - The roots' own objects are written first, so nine small clusters sit ahead of the
    canonical String cluster, and there are two ObjectPools: the empty one, then the
    one the code indexes.
  - Class alloc is a single count, a Closure carries a length in both passes, and the
    Code fill opens with two stub refs.
  - LocalVarDescriptors, ContextScope, ApiError, LanguageError, UnhandledException
    and UnwindError reach an AOT snapshot for the first time.
  - The roots open with 1,518 refs ahead of the ObjectStore: the Roots struct and
    the class table. The runtime stubs are 173 handles in that struct now, named by
    `VM_STUB_CODE_LIST`, so `tools/gen_objstore.py` reads roots.h and the lists it
    names, and `--check` re-derives the 3.13 layout with the other eighteen.
  - `LinkedHashBase` has a cid, 96, which moves every cid from there up by one
    (`ERA_3_13`, from `tools/gen_cids.py`).

  `verify` decided when it was right. On FluffyChat's F-Droid build (26.1 MB, the only
  3.13 binary there was) Tier A is 13 of 13 and Tier B 3 of 3 over 551,075 checks,
  the stream ending on the exact byte. The G3 gate lost what it compared, since the
  alloc pass no longer lists the predefined cids, and has a replacement: the 161
  class-table roots are read in cid order, each Class states its own id in the fill
  pass, and they sit behind 1,357 other roots, so a root run off by one ref fails all
  161. Two Tier-A gates are new and run only on 3.13. G16 binds the generated stub
  table to the binary: the Code fill names the LazyCompile and UnknownDartCode stubs by
  ref, and the roots must hold those refs where the stub list puts those names, so a
  table with a stub inserted or lost ahead of either fails, and then no stub is named.
  G17 compares the 456 lengths a Closure, ContextScope or LocalVarDescriptors states in
  each pass. G13 compares the header's base objects with the seven the release fixes.

  Against AOTopsy on the same file: 88,618 code ranges at the same 88,618 addresses,
  and the same owning class on every one of the 79,575 it gives an owner for. It lists
  10,679 classes to our 10,713; the 34 are the zero-size VM classes its listing skips,
  and all 10,679 are in ours under the same id and name. All 173 stubs are named, a
  stub named as a throw has no `ret` in its body, and a whole `export` is 2,572
  libraries, 83,330 methods and 1,102,633 lines in 125 s at a 403 MB peak, the same
  bytes on a second run. `functions` is the peak of any command, 558 MB.

  What it does not claim. 64-bit compressed pointers only, the target of that one
  binary: an iOS or arm32 3.13 build is refused by name, and an x86_64 one shares the
  grammar key with nothing behind it. A header the VM would not load as an app's AOT
  snapshot is refused before anything is read: any kind but kFullAOT, kModule included,
  and any base-object count but seven. Three shapes no binary has shown are refused
  rather than read on the source's word: a ContextScope or LocalVarDescriptors with
  anything in it, and a second ObjectPool with entries. Two stubs swapped between
  G16's anchors would pass every gate; their order is the source's, which
  `tools/gen_objstore.py --check` re-derives. On a build that keeps a symbol table, a
  stub's `stub X` symbol is spelled `_iso_stub_XStub` for the lifter and has to agree
  with the roots or the roots' names are dropped; no such 3.13 build has been seen. No
  3.13 fixture can be built with the 3.12.2 SDK this repository pins, so CI reads a
  hand-written 3.13 snapshot and the real-app test skips there.

  No output byte changes on an older release: 15 command outputs and the export tree
  of both fixtures, and 7 command outputs on each of six real apps from 2.19.6 to
  3.11.5, compare equal to main's. Closes #254.
- **A field of an object the body allocated is named, and the allocation says which
  class it is.** `Lifter._field` printed a recovered name only off `this`, because
  `Function.owner` was the only thing in the snapshot that stated a base's class, and
  59,131 of the 69,074 byte-offset field accesses on the clean fixture (85.6%) are off
  something else. There is a second such statement. `Code::owner()` is the Function,
  Class or AbstractType the code belongs to, and the VM makes a CLASS the owner of
  exactly one kind of code: that class's allocation stub, which
  `StubCode::GetAllocationStubForClass` builds and `Class::allocation_stub_` holds. 921
  of the 8,194 Code objects on each fixture are such stubs, called from 3,185 sites, so
  a `bl` to one allocates an instance of a class the snapshot names and the result is a
  base whose class is read rather than guessed.

  The stub's own body confirms it, which is what makes this a fact rather than a reading
  of one. Each loads the header word the new object will carry into
  `AllocateObjectABI::kTagsReg`, and bits 12..31 of that word are the class id, the same
  field `expr.detect_dispatch` extracts with `ubfx cid, tags, #0xc, #0x14`. That id is
  the owner Class's own id on 921 of 921 stubs on both fixtures, 0 disagreements, and
  one disagreement refuses the whole map on the argument `recover_fields` already makes
  about an offset outside its owner: all 921 owners were read the same way. Bits 8..11
  hold instance_size / kObjectAlignment and agree with the Class cluster's instance size
  on all 916 where four bits can hold it, which is a second agreement from a different
  half of the serialiser.

  Measured over all 8,194 and 8,188 ranges. Byte-offset field accesses 69,074 to 68,388
  on the clean fixture and 70,764 to 70,536 on the obf one; `tools/quality.py`'s
  per-line count 54,266 to 53,740 (29.3% to 29.0%) and 55,041 to 54,970, with `regline`,
  `ellipsis`, `goto`, `rawasm` and the line total identical on both. 2,573 allocations
  rendered as `new C()` becomes 5,193 and 5,138, so a call that printed
  `sub_0x16a418(...)` now prints `new Paint()`. Every one of the 2,410 changed export
  lines is a one-for-one substitution and none of them prints a byte offset it did not
  print before. `tools/pbfuzz.py --census` is unchanged at 2,086 wrong reads and 0 stale
  records on both, and `tools/irfuzz.py --corpus` on both fixtures, `--mem 15000` and
  `--cfgmem 6000` report 0 mismatches.

  The refusals are the half that had to hold. A name still comes only out of the owner's
  field map, so a slot whose `Field` object was tree-shaken keeps its offset: 6,812 of
  the 7,504 accesses this attributes on the clean fixture are not named. `instance_size`
  bounds the object, so an offset outside it cannot be a field of this class, and one
  that appears drops the whole attribution for that base rather than naming the one
  access it could still look up. The guard fires 0 times on either fixture, which is
  7,504 and 7,515 independent displacements out of the compiled code agreeing with the
  owner's instance geometry. A stub whose owner class has no surviving name is left out
  as well, 12 of 921 and 17 of 921: the class id is proven either way, but a field name
  off a value whose provenance the reader cannot see is a name with no way to check it.

  What this is NOT is the `_ALLOC_TYPE` half of the same idea, which was measured first
  and is worth exactly nothing. The object-store allocation stubs name `List`,
  `Context`, `Closure`, `double` and the typed-data arrays, and 2,536 field accesses on
  each fixture are off one of those results; 0 of them can be named, because every type
  in that table is a VM representation with no Dart `Field` object. The other source, a
  dominating cid comparison, was measured too: 1,631 single-cid comparisons feed an
  eq/ne branch on the clean fixture and 535 field accesses sit off the proven receiver
  on the proven edge, of which the field map names 17. See DESIGN section 13.

### Changed

- **Tier 3 lifts ordinary code about as fast as it did eight fixes ago, and prints what
  it printed.** The fixes from #329 to #343 each added a little to every row or every
  store, none of it seen by a test, and together the clean fixture came to lift in about
  24.0 s of CPU where it had taken 22.1. Lift CPU seconds of the clean fixture in three
  alternating runs, 01a6769 then this: 21.96 and 22.23, 22.10 and 22.30, 22.16 and
  22.45, so 0.9% to 1.3% over where it was. After #343 then this: 24.01 and 22.43, 24.07
  and 23.18, 24.84 and 22.56. Tier 3 of both fixtures and of the seven app-sweep
  libraries is byte-identical to what #343 left. What went, largest first. The address
  analysis of #329 (`_addr_facts`) was made for the whole body by 462 of every 1,024
  bodies, nearly always to learn that the register a class id is read off was loaded a
  row or two up. `Lifter._row_plain` reads back from the row to the nearest write of
  that register on every way in, 64 rows and 64 ways in at most, and answers where each
  is a load, a call or another write that leaves no fact: 85 of the 1,024 still make the
  analysis, and its rows are compiled once per text (`_af_row`), not once per body. Of
  the 457,622 rows of the clean fixture it calls 330,765 plain, and none of them is one
  of the 9,255 the analysis has reading a computed address. `_pin_mem` compiled a
  pattern of the spellings a store covers at every store, 3,906 compiles of 1,808
  patterns in those 1,024 bodies and 4% of the lift. That one is older than the eight
  fixes: `re` keeps 512 patterns, and nearly every store has its own. `_spelled` looks
  for the same texts as text, and for the reads a body made at computed addresses and
  its element reads (#341, #343), whose patterns were compiled again in every body, and
  only in a body that made such a read: 180 of the 1,024, from 462. `V` is built about
  2.1 million times in a lift, and its `__init__` stores only the fields that are not at
  their defaults: 377 ns each to 142 ns. A row is stepped without the two calls that
  came to stand in front of every one (`_chain_gives`), which only a blanked row, or one
  that names x29 or x30 past a lost frame pointer, needs. A body that makes a read at a
  computed address every few rows had the pattern of all of them compiled again for each
  one: near the 4,000 rows the CLI takes, three crafted shapes lifted in 1.76, 1.32 and
  2.38 s, and take 0.14, 0.13 and 0.08 s. A test now counts the Python calls made in
  jadart's own code to lift forty ordinary bodies, 58,032 where it was 60,408, and fails
  at 1% over. The count is the same on Python 3.9, 3.11, 3.12, 3.13, 3.14 and 3.15 and
  under any hash seed; it does not see time inside `re` or a set, and it sees only the
  shapes those forty bodies have. What is left of the difference is spread thin over the
  checks the eight fixes make at every row and every store (#346).

- **`check.sh` runs the suite with capstone blocked, as CI does.** CI's
  install-without-capstone job requires every test that decodes an instruction to skip
  there rather than fail, and nothing local ran that: a cast-channel test that loaded the
  fixture without skipping passed `check.sh --full` and was first seen failing on CI
  (#277). `framework/tests/conftest.py` makes capstone unimportable in every worker when
  `JADART_TEST_NO_CAPSTONE` is set, and the fast set now runs the suite that way too:
  339 pass and 148 skip in about 7 seconds. With that test's skip taken back out, the
  step fails.

- **CONTRIBUTING.md and framework/README.md no longer state a test count.** They said
  378 and 397 while pytest collects 466; each copy went stale on the next change that
  added a test. Both point to the top-level README's Tests section instead, so there is
  one count to keep current.

- **A signature line says what the body reads.** `name() {` meant nothing; it now
  lists the argument registers the body reads by their names, `benchWithdraw(a1) {`,
  stays `()` where it reads none, and is `(...)` where the list was not read, at tier 3
  only. Tiers 1 and 2 print the machine's registers and keep their empty brackets.
  `jadart lift`'s header comment carries the same list, `// benchWithdraw(a1)  0x1eebac
  (36 bytes)`, and its `-j` output and `jadart.decompile()` gain a `params` string.
  That is an addition to the interface this file's version number covers, the shape
  of `--json` and a re-exported function, so it is a minor release; nothing is
  removed or renamed.
- `expr.entry_args` and `make_arity_resolver(...).args` give the registers a function
  reads its arguments from, from the same pass and cache as the count. `receiver_for`
  is unchanged and `EntryNames` builds on it; every lift call site now goes through
  `EntryNames` (#255).
- **`info --lenient` names a snapshot kind only where the number settles it.** The
  kind enum is numbered differently from Dart 3.13, so on a hash no epoch holds the
  number alone does not say which kind it is: 0 is `kFull` either way and 1 to 3 now
  print as `?1` to `?3`, where they printed the pre-3.13 name. That name was wrong on
  the first real 3.13 app, a release AOT snapshot reported as `kFullJIT`. A registered
  epoch is unaffected.
- **The quick path of `snapshot.walk_isolate` reads the canonical strings wherever
  their cluster is.** It returned an empty list whenever the first cluster was not
  String, which is every 3.13 snapshot. Through 3.12 a canonical String cluster is
  always first, so nothing changes there.
- **EVAL.md re-measures the field, because the tool it was scored against no longer
  exists.** `zboralski/unflutter`, the backend every row of the Phase 0 comparison used,
  has been removed by its author; the maintained successor is `BroNils/aotopsy`, a fork
  that adds x86_64, a decompiler and Frida export, and `caverav/flutterdec` is a second
  new entrant that emits pseudo-Dart. So taxonomy item 4, that every other tool stops at
  assembly or Ghidra C, is no longer true and says so. AOTopsy was built and run on the
  same two fixtures: it renders the same 8,194 ranges in 261,039 lines against our
  185,227, sees 71,068 field accesses against our 71,036 and names none of them against
  our 2,693, recovers a selector offset for 2,319 of 3,425 dispatch sites against our
  2,580 of 3,333 and names none against our 607, prints 31,500 goto lines against our
  5,493, and leaves 5,223 bodies partly unrendered where we leave none. It refuses an
  iOS dylib that we parse. On the real apps it is the other way around: FluffyChat's
  current F-Droid build is Dart 3.13.0, which AOTopsy reads and we refuse, and the
  section says so rather than leaving the axis unmeasured.

- **Every countable claim in the README was re-measured against this commit.** Each was
  true when it was written, none of them is gated, and the page itself describes that
  failure mode two sections further down. What had drifted: the goto fallback (19.2% of
  functions, now 1,414 of 8,194 at 17.3%), the share of conditionals whose arms each end
  in their own return (36%, now 38.5%), the Tier 0 member count (5,756, now 5,779), the
  dispatch sites that recover both a receiver and an offset (about 74%, now 2,580 of
  3,333 at 77.4%), the pipeline's exception-free range count (over 9,000, now the two
  fixtures' 16,382 with 0 exceptions), and the tests a fresh clone runs (around 177, now
  about 405 of 436). The showcase printed bare machine registers through `checksum`'s
  loop, which a run today names `t0` to `t5`. The 7.8% irreducible figure had no
  measurement behind it: 201 of the clean fixture's 8,194 functions (2.5%) hold a
  retreating edge whose target does not dominate it, and all 201 emit a goto, so none of
  them is a graph the structurer could have rendered without one.
- **The field-name sections say what names a field, which is three channels now and not
  one.** The README and EVAL's matching paragraph both still said a name is printed on
  `this` because `this` is the only value whose class the snapshot states, which the
  allocation-stub and accessor channels (#240) made false. Measured on the clean fixture,
  with the accessor channel as #258 left it: the three take byte-offset field lines from
  55,089 to 53,511, the field map 823 of them, the accessors 49 more and the allocation
  stubs 706 more, so 1,495 of the 10,758 lines that would carry a `this.field_0x` are
  cleared (13.9%).

### Fixed

- **An element store names a live element read through another base.** A store names
  the live values that read what it writes. A field is matched by its selector under
  any base, since two registers may hold one object, but an element was matched by its
  base's text: `add x2, x3, x4, lsl #3; ldur x0, [x2, #0x17]; add x5, x6, x7, lsl #3;
  stur x9, [x5, #0x17]` printed `x6[x7] = x9;` and then `return x3[x4];`, the element
  after the store, where the machine returns it as it was before (#343). The two are
  one element when x6 is x3 and x7 is x4. Each element read is now recorded where it
  is made, as a read at a computed address is (#341), and an element store names every
  one still live, whatever its base and index. An element of the frame, and a field
  against an element, are left as they were. Over the two fixtures and the seven
  app-sweep libraries, 97 bodies change and 522 values gain a name: 245 element reads
  (181 before an element store, 64 carried to a later field store), 37 field reads, 15
  reads at a computed address, 6 frame words and 219 join and arithmetic values the new
  names move. Every other changed line is the old one once the names are inlined and
  temporaries renumbered. The unicorn oracle, now with a second element address that
  may be the first, went from 10, 11 and 14 wrong runs on three seeds of 3,000 to none.
  With #341, a tier 3 dump of the clean fixture takes 24.30, 23.97 and 24.26 s against
  main's 23.86, 23.72 and 23.76 in three alternating pairs, 1.7% more in all.
- **A read at a computed address is named before a store that may write it.** A store
  names the live values that read what it writes, matched by the field's spelling or
  selector. A read at an address the lifter computed, `(x1 + x5 - 1).field_0x1`, is
  spelled off no field, so no store matched it: `add x0, x1, x5; ldur x3, [x0, #-1];
  stur x4, [x1, #7]` printed `x1.field_0x8 = x4;` and then
  `return (x1 + x5 - 1).field_0x1;`, the word as it is after the store, where the
  machine returns it as it was before (#341). The lifter assumes Dart's object model,
  where two fields never overlap and a proven element `x3[x4]` is no field, and only an
  access spelled as a raw address is outside it. So a read at a raw address is recorded
  where it is made and named before any store to the heap, and a store at a raw address
  names every live read of the heap first: fields, elements and raw reads. A store off
  an object the body just allocated (#329) names nothing more, since it cannot reach
  older memory. Reads and stores of the frame, `FP.field_0x8` and `(FP - 8).field_0x1`,
  stay out, and fields against elements are unchanged. Over the two fixtures and the
  seven app-sweep libraries, 3,443 bodies change and 1,661 values gain a name: 1,137
  raw reads, 375 fields, 25 elements, and 124 join values the new names move. Every
  other line is main's once the new names are inlined and temporaries renumbered, save
  where a frame slot holding a heap read is dropped and its reload prints as the frame
  word, as a slot the store's spelling reads always was (14 bodies), and where a name
  made on one arm makes a join of it, so a later line names a part (10). The
  unicorn oracle, with runs where a proven element overlaps a plain field set aside,
  went from 169, 166 and 160 wrong of 3,000 on three seeds to none. The analysis that
  decides a raw address is made only where a live value could be named by it, so a
  tier 3 dump of the clean fixture takes 24.60, 24.53 and 24.64 s against main's 24.38,
  24.36 and 24.05 in three alternating pairs, 1.3% more in all.

- **A value that names `SP` or `FP` is right on every line it is printed on.** `SP` in
  a text is SP at that line, and a value built off it kept its text when SP moved:
  `add x0, x15, #0x238; sub x15, x15, #0x20; ret` printed `return SP + 0x238;` where the
  machine returns SP as it then is plus 0x258, and `add x17, x15, #0x238; str x2, [x15,
  #-8]!; str x1, [x17]` printed the store at `(SP + 0x238)`, eight bytes from where it
  goes and beside reads spelled off the SP the push left (#340). Before a row that moves
  a frame register the walk now sees to every register whose text names it
  (`Lifter._role_stale`). A value that is the register plus a constant by its own
  record, `V.at` (#329), takes the move into the constant where the row says how far:
  an `add` or `sub` of x15, a push, a pop, a pair with write-back, and the rows
  strip_boilerplate blanks, read back through `raw`. Any other value is declared under
  a name on the line before the move, while its text is right, and read by the name
  after: a sum with an index, a 32-bit sum, a read through the address, `FP - SP`, and
  every value under `and x15, x15, #0xfffffffffffffff0` or `mov x15, x29`, which do not
  say how far SP goes. One nothing reads again is dropped. A slot holds such a value by
  name from the spill on, a loop that moves the register names it before the loop, and
  at a join that a way in moved the register past it is forgotten and the register is
  printed bare. `FP` is the frame in force at the line, so a value naming it is named
  where a frame begins or ends, and inside an FFI call's frame `add x0, x29, #8` under
  0x40 of locals is `FP - 64`, the coordinates `ldr x0, [x29, #8]` has been read in
  since #165, where it printed `FP + 8`. x15 itself reads as `SP` after every row that
  writes it: `and x15, x15, #0xfffffffffffffff0` left the walk holding
  `SP & 0xfffffffffffffff0` for the register, the SP of the row before, and a join then
  carried x15 as a variable, `var t15 = x15;` against `t3 = SP & 0xfffffffffffffff0;`.
  A row printed raw that writes it, `mrs x15, nzcv`, still leaves the bare register,
  and a value spelled `x15 + 8` after one is named before the next move as well.
  Checked against the CPU: 9,000 generated functions that build an address off SP or
  FP, move the register, then return the address or load or store through it, run
  under unicorn. main printed another address on 6,403 of them and this on none: 8,943
  agree and 57 fault in the emulator before the line. Over the nine binaries 1,666
  functions hold a value naming SP when SP moves and 448 one naming FP where a frame
  changes, 3,444 and 560 values named and 4 rebased; 48 of the names are read by a line
  that prints, the rest being the SP an FFI call saves. 408 of 273,863 ranges print
  differently: 287 lose the x15 variable, 7,257 lines, and 4 of those now declare a
  name at the top that was declared in place, 48 gain a named value and 73 only
  renumber. Three alternating dumps of the clean fixture took 24.03, 24.47 and 23.93 s
  on main and 24.82, 24.40 and 24.15 s here, about 1% more.
  The CPU check is a test that needs unicorn, which CI does not install, so CI's cap
  on skipped tests goes from 33 to 34 and the README's count with it.

- **A conditional whose arms meet far below it finds the join without scanning down to
  it.** `follow` pushes a tag per arm forward in reverse postorder until a block the
  conditional dominates carries both, so it passed every block between a branch and its
  join, and N conditionals whose joins are N blocks on cost N * N: N checks in a row that
  each jump to a block of their own after all of them, then N more that jump to the same
  blocks (#342). The CLI nests 248 of those, and past that prints the function's rows as
  they are, having scanned for 248 of them first: at 1,000, 4,000, 16,000 and 64,000 rows
  a lift took 0.08, 0.73, 3.45 and 15.61 s of CPU, 94 to 98% of it in `follow`, 75 to 244
  us per row where the clean fixture's functions average 51; at 245 checks, which still
  nest, 147 us per row, 47% of it in `follow`. The join is a child of the conditional in
  the dominator tree, and every block below one child carries that child's tags, so the
  first child in reverse postorder that both arms reach by forward edges is the answer,
  read off the children and their edges in alone. Once the scans of a function have
  passed twice its blocks (`FOLLOW_SWEPT`), `follow` reads it there. The same lifts take
  0.01, 0.03, 0.09 and 0.40 s, 6 to 10 us per row, and 81 us per row at 245 checks; with
  the recursion limit raised, 250, 500, 1,000 and 2,000 checks took 0.15, 0.54, 2.09 and
  8.18 s and take 0.08, 0.27, 0.98 and 3.63, what is left being the 64 MB of nested text
  at 2,000. Counted in lines run inside `follow` per instruction, 30 and 120 checks took
  548 and 2,171 and take 96 and 101. The answer is the same: on 4,000 random graphs, a
  quarter with every join read off the tree and a quarter with every one scanned, each is
  what the scan to the end of the function gives; over the 290,872 calls of it in the
  tier 2 graphs of both fixtures and the seven app-sweep libraries the scan, the tree and
  the change-over agree on every one; and the whole-binary tier 3 dump of all nine is
  byte-identical to main's, as is that of both fixtures with every join read off the
  tree. Ordinary code costs no more: three alternating tier 3 dumps of the clean fixture
  average 24.59 s against 24.91 s on main, and the clean fixture's 11,126 calls of
  `follow` take 47 ms where they took 51.

- **`.tags` is printed only off an object pointer.** Offset 0 of a tagged pointer is
  its header word, and every access at offset 0 was spelled that way whatever the base
  held: `add x0, x0, #1; add x5, x0, x5, lsl #2; stur w1, [x5, #-1]` printed
  `(x0 + 1 + (x5 << 2)).tags = x1;`, the header of no object, where the store is at the
  address the sum makes (#329). What the base is now travels with the value, as `V.smi`
  does (#290): `V.calc` marks a value arithmetic made and `V.at` the base and the
  constant a sum stands on, kept through names, pins, slots, 32-bit views and joins.
  The walk's map holds only what every path agrees on, so `_addr_facts`, one forward
  pass over the body's rows, answers where a name or a join hides the sum: a loop
  cursor printed `t3.tags = NULL;`. An access at offset 0 off a computed address is the
  access at that address with the constants made one: `(x0 + (x5 << 2)).field_0x1 = x1;`
  for the row above, and `sub x0, x2, #15; stur x1, [x0, #-1]` is
  `(x2 - 16).field_0x1 = x1;` as `stur x1, [x2, #-16]` is. A sum that comes back to its
  base is the base, so `add x0, x1, #8; sub x0, x0, #8; ldur x3, [x0, #-1]` still reads
  `x1.tags`, and a store through one still names the reads live before it. Off the
  thread, the heap base and the link register there is no tag bias to take off:
  `add x0, x26, #1; ldur x3, [x0, #-1]` reads `THR.field_0x0`, the word the CPU reads.
  A store through a computed address names every live header read before it, as the
  `.tags` it was spelled as did. A Smi's tagged word is an address and the object a Smi
  check found is not, whether `tbz` tests the value or the `and` of two of them; `csel`
  of two object pointers is one.
  An inline allocation is the one sum that is an object pointer, and the rows prove it
  with no table of thread offsets: top loaded from a field of the thread, bumped by a
  constant or a register, stored back to that same field on every way in, then tagged
  (`TryAllocateObject` and `TryAllocateArray` in `assembler_arm64.cc`, and the
  allocation stubs). Such a store keeps `(t1 + 1).tags = x2 | 0x5e09c;`; a bump that is
  not stored back, or goes to another field, or a 32-bit store, does not.
  On each fixture 35 lines change in 31 functions of 8,194 (clean) and 8,188
  (obfuscated): 22 byte accesses at offset 0 off a cursor a loop advances
  (`t7.field1_0x0 = t8.field1_0x0;` is `(t7 - 1).field1_0x1 = (t8 - 1).field1_0x1;`),
  11 sums whose constants cancel (`x9 - 1 + 1` is `x9`), one header store through a
  named cursor and the issue's line. `.tags` lines go from 3,483 to 3,481 and from 3,482
  to 3,480. Of the 11,657 accesses at offset 0 in the clean build 46 are an address,
  and a backward search of the disassembly over every way in, sharing nothing with the
  lifter but the registers a call clobbers, finds an object pointer under each of the
  other 11,610: 622 of them a proven allocation. The same search on the commit before
  flags those 46 and nothing else. Against Unicorn, 45 shapes each print the address
  the CPU reads; the commit before misses four of them, all off THR, HEAP, LR or a Smi.
  The pass is linear in the rows (work per instruction is the same at 40 and at 160
  rows on four shapes), and three alternating lifts of the clean build average 24.23 s
  of CPU against 23.78 s on main, 1.9% more. A header store names each live read at
  a computed address before it too, whatever the store's base: `(x1 + x5 - 1)` is
  x1's header where x5 is 0, and the two spellings no longer look alike.

- **Deeply nested loop bodies are built inner loops first and what they hold is folded
  up the nest.** Tier 3 walked each loop's body back from its latches on its own, then
  walked it again for what it writes, what it keeps live at the header and which slots
  it stores, so N loops nested in one another cost about N * N to lift: counted in
  lines of `expr.py` and `cfg.py` run, a lift took 2,973 lines per instruction at 30
  deep and 8,160 at 120 (#332). Once the bodies walked come to more than twice the
  function's blocks, `cfg.LoopNest` builds each body once, taking in an inner body
  whole when its header dominates it, and the lifter folds the registers written, the
  stores, calls and slots of a body from its own blocks and its inner bodies' answers;
  the live registers at a header come from a summary per inner loop of what is live at
  its header and what each exit leaves unwritten. The same lifts take 1,721 and 1,734
  lines. In CPU, 30, 120, 240 and 490 deep, the last the deepest the CLI structures,
  took 83, 177, 315 and 588 us per row and take 67, 81, 113 and 175; with the recursion
  limit raised, 250, 500, 1,000 and 2,000 deep took 0.24, 0.92, 3.52 and 14.07 s and
  take 0.09, 0.27, 0.94 and 3.54. Past the CLI's depth cap the growth that remains is
  the size of the output: 2,000 loops deep print 32.2 million characters, most of them
  indentation, and the passes that read them back. Ordinary code is walked as it was:
  of the 721 functions with a loop in the clean fixture none walks its loops twice
  over, and lifting every range of it took 22.53 s of CPU before and 22.54 s after,
  the mean of three alternating runs each. Bodies whose header does not reach every
  block, as in irreducible code, are walked as before too. No output changes: the nine
  binaries lift to the same text, and a new test holds every changed walk to the old
  one inside lifts of random loop nests.

- **A goto join's kill set is folded over the dominator tree, not walked per join.**
  `_join_kill` asks what the blocks between a join and its immediate dominator write, and
  #289 bounded that walk by the tree. N conditionals that each jump over their own block
  and the next conditional hang every join off the first one, so that region was most of
  the function for each join, and `lift_function` took 0.05, 0.16, 0.62 and 2.41 s of CPU
  at 250, 500, 1,000 and 2,000 conditionals; 0.18, 0.65, 2.55 and 10.06 s with a loop
  around them, and 0.06, 0.21, 0.78 and 3.03 s behind a monomorphic entry (#333). The
  region is the blocks below the dominator that reach the join, and where the dominator
  is on a cycle, what it reaches of its strongly connected piece without the join. What
  reaches each block from below its own dominator is now worked out once, in piece order,
  and a join folds it up the tree from each way in, in jumps of a power of two; a piece's
  blocks are looked up by their numbers in the tree, and what a dominator reaches past
  its own subtree is worked out once per dominator. Another root's tree takes the same
  path where no path leaves it and comes back, as a mono entry's body is; a tree one does
  come back into, and a block in no tree, are walked as before. The three answers are the
  walk's on every block of 11,000 random ranges, asked as a join of either kind, and the
  whole-binary tier 3 dump of both fixtures and of the seven app-sweep libraries is
  byte-identical to main's. A function walks its joins as before until the walks have
  covered eight times its blocks (`_KILL_WALK`) and builds the fold only then, so the
  walks stay linear and a function whose joins sit close under their dominators never
  pays for it: with every function folded the clean fixture lifted 1.4% slower, 23.74 s
  of CPU against 23.40 s over three alternating runs, and walked first it lifts in 23.09
  s against 23.36 s. `_join_kill` ran 477 and 1,805 lines per instruction at 30 and 120
  conditionals and now runs 362 and 355; in a loop 1,955 and 8,071, now 775 and 801.
  Those sizes now take 0.02, 0.08, 0.26 and 0.99 s, 0.07, 0.24, 0.85 and 3.25 s, and
  0.03, 0.08, 0.27 and 0.96 s. What is left grows with the output: 2,000 conditionals
  nest 2,000 deep and print 20 MB, nearly all of it indentation.

- **A frame address held in a register is the frame slot it names.** `mov x17, #0x238;
  add x17, x17, x15; str x1, [x17]` stores to the slot `str x1, [x15, #0x238]` does, and
  printed `0x238[SP] = x1;`, an element of the number 0x238, while the reload of that
  slot did not see the store (#328). Before the frame analyses run, a forward
  must-dataflow over the blocks tracks the constants `mov`, `movz` and `movk` build and
  the registers an `add` or `sub` of one to x15 or x29 makes, either operand order,
  intersecting at every join and cleared by a call, a write of the register, or a move
  of SP or FP, read off the row as it was where strip_boilerplate blanked it. A plain
  access through such a register is read as `[x15, #imm]` or `[x29, #imm]`, so the
  slot keys, the reloads, the outgoing arguments and the frame plan are the ones the
  direct form gets, for `str`, `ldr`, `stp` and `ldp` of x and w. A constant plus any
  other register prints with the register as the base, `x3[0x238]`, as the swapped
  spelling always did; a shifted index off a number, or two numbers, is no element
  address. Against unicorn 2.1.4, a store through the held address reloaded through
  `[x15, #imm]` or `[x29, #imm]`, both operand orders, x and w, single and pair, and
  `sub`: main reads back none of the 18, this reads back all 18. With a blanked SP or FP
  move between the add and the access, 32 cases, none is claimed. Of the nine binaries
  only tsdm_client adds a constant to x15 or x29 from a register, 4 adds in 1 range;
  there the eight `0x238[SP] = NULL;` style lines go, 59 reloads of frame slots that
  stood in for the call's outgoing arguments go, and `ThemeData.(...)` takes the stored
  values, 68 lines out and 13 in, every one classified. The other eight are
  byte-identical.
  None of aotopsy, blutter, flutterdec and unflutter folds such an address into a slot.

- **An offset off the null register carries the tag bias.** x22 holds null, which the VM
  loads from `Thread::object_null_offset()`: an ObjectPtr, tagged like any other object.
  The arm64 table listed it with the untagged roles, so an offset off it printed as
  written: `ldurb w0, [x22, #-1]`, null's header byte, read `(NULL - 1).field1_0x1`
  where the same load off x1 reads `x1.field1_0x0`, and `ldr x0, [x22, #0x20]` read
  `NULL.field_0x20` where a copy of x22 already read `NULL.field_0x21` (#330). x22 is
  out of the set, so a load, a store, a pair and an element address off it are spelled
  as off any tagged pointer: `NULL.field1_0x0`, `NULL.tags`, `NULL.field_0x21`,
  `NULL[x2]`. `add x0, x22, #0x20` and `#0x30` still print `true` and `false`:
  `kTrueOffsetFromNull` and `kFalseOffsetFromNull` (`pointer_tagging.h`, two and three
  times `kObjectAlignment`, 0x20 and 0x30 on a 64-bit target) are distances between two
  tagged pointers, and that table is not keyed on the set. aotopsy and flutterdec seed
  x22 as the value `null` and take a field off it down the tagged path; blutter names
  the two Bools off the `add` alone. arm32 has no null register. On the nine binaries
  one line changes in each, nine in all, the header-byte read:
  `(NULL - 1).field1_0x1` to `NULL.field1_0x0`.

- **x29 and x30 read as the frame again where the frame chain gives it back.**
  `ldr x29, [x0, #8]; mov x29, x15; mov x0, x29; ret` printed `return x0.field_0x9;`
  and the machine returns SP; it now prints `return FP;`, as the same rows without the
  load always did. The move is the frame chain, which `strip_boilerplate` blanks, so
  #307 gave the role back but no row wrote x29 in the lifted state, and the register
  map kept the loaded value as a value, a base and past a join. `Lifter._step` now
  puts x29 back as FP after a chain row that follows a lost write (the move or add off
  SP, the epilogue's `ldp x29, x30, [x15], #0x10`), and x30 back as LR after that
  pop, which `_holds_ra` also reads as a return address; an FFI frame's `ldr x29,
  [x15], #8` is a load the walk steps and keeps its value. A function that never
  writes x29 outside the chain is untouched. Against unicorn 2.1.4, straight-line runs
  of a lost write, a chain row and reads through the register: main printed 1,659 of
  4,000 wrong values (seed 1) and 1,670 of 4,000 (seed 2), the branch 0 of each, and
  #307's own oracle still 0 of 3,000 (#331).

- **A load from null plus 0x20 reads the word there.** arm64 code makes `true` and
  `false` with `add xD, x22, #0x20` and `#0x30`, the objects sitting at those offsets
  from null, and the load path read the same table: `ldr x0, [x22, #0x20]`, a word
  inside `true`, printed `return true;` (#317). The table is read on the load path only
  where it is the thread's, as on arm32, and the load prints `NULL.field_0x20`. The VM's
  own decoder names the two off an `add` alone (`instructions_arm64.cc`, Rn NULL_REG,
  with `kTrueOffsetFromNull` and `kFalseOffsetFromNull` from `pointer_tagging.h`), and so
  do aotopsy and blutter. The nine binaries load from x22 once each, `ldurb` at -1, and
  their tier 3 dump is byte-identical to main's.

- **An `stp` off an element address prints both stores.** An element store printed one
  target, so `add x2, x3, x4, lsl #3; stp x5, x6, [x2]` printed `x3[x4] = x5;` and
  nothing for x6 (#316), the store side of #306. Each word is now a store of its own,
  the second one register's width on, an element where the rule of #308 shows it is one,
  `x3[x4 + 1] = x6;`, and the store to its address where it does not. Against unicorn
  2.1.4, `stp` of x and w pairs at six displacements off an element address whose `add`
  writes its base, its index or neither, 3,000 runs: main prints one store for 905, and
  this two for all 3,000, each at the address the CPU wrote and holding what it wrote,
  with the fix of #314 in; without it 642 still differ, every one an add into its own
  base or index. On the nine binaries 5 lines change in one range of
  kzs.th000.tsdm_client, four second stores and the name of the value one of them
  writes, classed by script.

- **An element address built with `asr` prints its index shifted.** `add x2, x3, x4, asr
  #1` adds x4 >> 1, and the element entry kept x4 itself, so `ldrb w0, [x2, #0x17]`
  printed `return x3[x4];`, what `lsl #0` prints (#315). A right shift scales by no
  power of two, so the index is the shifted word, one byte a step: `x3[x4 >> 1]`. The
  VM shifts right by one only to untag a Smi index (`ElementAddressForRegIndex`), but
  nothing about x4 says it holds one unless the walk saw it tagged (#290); there the
  index and the address read the Smi's value, `x3[x5.toSigned(31)]` after `sbfiz x4,
  x5, #1, #0x1f`, and anywhere else the word shifted as the machine shifts it. Against
  unicorn 2.1.4, a load or two off an `asr` element address, a third of them with the
  index tagged first, 3,000 runs: main reads 1,844 registers wrong and the fix of #314
  alone 1,804, and this reads all 4,041 right. Against #314, 149 lines change in 149
  ranges of the nine binaries, classed by script: 147 the post-indexed load of a copy
  loop, `t22.field_0x8[t19 << 32 >> 32 >> 1]` for `t22.field_0x8[t19 << 32 >> 32]`,
  and 2 an add whose value had halved a Smi the walk saw tagged, `(0 + (t0 >> 1))` now
  `(0 + t0)`, in xyz.deepdaikon.xeonjia.

- **An element add into its own base or index reads the operand it overwrote.** `add x3,
  x3, x4, lsl #3` makes an element address in the register its base was in, and the
  entry read the base after the add had written it, so `ldr x0, [x3, #0x17]` printed
  `return (x3 + (x4 << 3))[x4];`, and with the index as destination `x3[x3 + (x4 <<
  3)]` (#314). Both operands are now read before the write: `return x3[x4];`. Against
  unicorn 2.1.4, a load or two off an element address whose `add` writes its base, its
  index or neither, lsl or sxtw, 2,000 runs: main reads 535 registers wrong, every one
  off an add into its own base or index, and this reads all 2,686 right. Against
  main, 689 lines change in 288 ranges of the nine binaries, classed by script with
  none left over: 254 an index that held the address and 95 a base that did, now the
  operand, `t0.field_0x8[t1.toSigned(32) >> 1]` for `t0.field_0x8[t0.field_0x8 +
  (t1.toSigned(32) >> 1)]`; and 340 in five ranges, one `toDouble` in five apps, where
  the shorter elements move which values cross the 200 characters past which
  `State.set` names a value, so the temporaries are spilled and numbered differently.
  Lifted with no such limit, those five ranges differ in 68 lines, every one an index.

- **The dominator trees are built by Lengauer and Tarjan's algorithm.** `cfg._idoms`,
  behind every dominator and post-dominator tree tier 3 asks, was Cooper, Harvey and
  Kennedy's iteration, which meets a block's predecessors by walking each up the tree
  it has so far. N checks that branch to one trap after the `ret` walked the trap's N
  predecessors up a chain N deep, so `tier3_graph` took 0.04, 0.13, 0.49, 1.93 and 8.07
  s of CPU at 1,000, 2,000, 4,000, 8,000 and 16,000 checks (#319). Semidominators now
  come from one pass in reverse walk order with path compression, as LLVM's Semi-NCA
  computes them, and the immediate dominators from Lengauer and Tarjan's buckets rather
  than Semi-NCA's walk up the tree, which a block whose walk parent lies far below its
  semidominator can make as long. The answer is the same: on 20,000 random graphs, half
  of them reversed from a virtual exit, the idoms and the walk order are the
  iteration's, and the whole-binary tier 3 dump of both fixtures and of the seven
  app-sweep libraries is byte-identical to main's. Those checks now take 0.01, 0.02,
  0.04, 0.08 and 0.16 s, and the clean fixture's 25,115 calls 0.340 s where they took
  0.353.

- **An `ldp` off the pool or an element address loads both registers.** Tier 3 read an
  `ldp` off PP, a far pool base or an element address as a load of its first register
  and returned there, so the second kept what it held: `add x2, x3, x4, lsl #3; ldp x0,
  x1, [x2]; add x0, x0, x1` printed `return x3[x4] + x1;`, x1 reading as its value on
  entry, and `ldp x0, x1, [x27, #0x10]` printed `return pool_0x10 + x1;` (#306). The
  second word is one register's width on: off the pool the entry 8 bytes on,
  `pool_0x18`, or 4 for a w pair, and off an element address an element where the rule
  of #308 shows it is one, `x3[x4 + 1]`, and the read at its address where it does not.
  Against unicorn 2.1.4, random `ldp`, w `ldp` and `ldpsw` rows off PP, a far pool base,
  an element address on a tagged base or on FP and a plain base, three seeds of 5,000:
  main disagrees on 12,754 of the 30,000 registers they load and prints an element for
  2,748 more where neither word reaches a data offset, the fix of #308 alone disagrees
  on 9,223, every one a second register, and this agrees on all 30,000.
  On the nine binaries 234 `ldp` rows are off a far pool base, `add x16, x27, #2, lsl
  #12; ldp x5, x30, [x16, #0xc0]; blr x30` in a switchable call, and none off PP or an
  element address. Where the second register is x30, 82 rows on the four built before
  3.11, the call reads it: 50 lines change in 23 ranges, each classed by script, the
  callee printed `x30` 27 times, `(dynamic call)` 4 and a stale value of x30 19, as in
  `"toc"(t30, "toc")`, and now the pool entry it was loaded from, `pool_0xe058(t30,
  "toc")`. Every other line of the tier 3 dump is as the fix of #308 prints it.

- **An element address prints an element only at its data offset or whole strides on.**
  An indexed access computes `add x2, x3, x4, lsl #3` and reads x2 at the data offset
  less the heap-object tag, and tier 3 dropped the displacement on any base not known
  to be untagged, so every access off one address printed as the same element: `str
  x5, [x2, #0x17]; str x6, [x2, #0x1f]` printed `x3[x4] = x5;` and then `x3[x4] = x6;`,
  the second reading as overwriting the first where the machine writes two elements,
  and a load at #8 or #-8 printed `x3[x4]` too (#308). The displacement that reaches an
  element is the VM's `DataOffsetFor(cid)` less the tag, or 0 for external data. The
  AOT offsets in `runtime_offsets_extracted.h` at 2.19.6, 3.12.2 and 3.13.0 put Array,
  the strings and Record at 0x10 and TypeArguments and TypedData at 0x18 on compressed
  arm64, so 0, 0xf and 0x17, 43,650 of the 44,291 element accesses off a base of
  unknown tag on the nine binaries; 3.13.0 adds Closure, at 0x20. Which class the base
  holds is not known, so a backward pass over the CFG gives each element address the
  data offsets its accesses reach, 0x1f among them; where that is one of the first
  three, the access there is `base[index]`, one k strides on `base[index + k]` and any
  other the read or write at its address, and otherwise every access prints its
  address. `str x5, [x2, #0x17]; str x6, [x2, #0x27]` prints `x3[x4] = x5; x3[x4 + 2] =
  x6;`, and the pair at 0x17 and 0x1f prints the two addresses, since on a 3.13 binary
  either can be the data offset. A call ends an element address where the walk forgets
  the register, and a frame address keeps offset 0. Against main, 667 lines change in
  568 ranges of the nine binaries, each classed by script with none left over: 561 are
  a copy loop's pre-indexed store at -8, which read as the element it starts from and
  is now `(A - 8).field_0x1 = ...`; 54 `_estimateQuotientDigit`, which reads two words
  at 0xb and 0x13 off one address and printed both as one element; 28 a write barrier
  stub's push onto a block a thread field points to, at 0x10 off it; 9 a store at 0x1f
  and 7 one at -1 off an object plus a field offset, the second the type arguments
  AllocateObjectParameterized stores, spelled `.tags` as offset 0 is off any base; 4 a
  read 4 or 8 bytes past one at 0 off a pointer into native or hash-table memory, which
  printed as the read at 0 and is now k bytes on, `[i + 4]`; and 4 the same read where
  the address was spilled first, now its address with the `ldrsw`'s sign extension.
  Lift CPU of the nine is 1.03x main's.

- **A conditional's follow node no longer waits on a block laid out after the rest.**
  `follow` stops once no block left to visit carries one arm's bit (#302), but an arm
  that jumps to a trap or a slow path placed after the `ret` keeps its bit on that
  block, which reverse postorder puts last, so each such check still scanned the rest
  of the function; and where several checks share that block it carried both bits,
  dominated by none of them but the first, which no stop could see. N loops in a row
  with such a check visited 24 million blocks at 4,000 loops, and `tier3_graph` took
  7.05 s of CPU where 1,000 took 0.44 (#311). A block more than `FOLLOW_NEAR` (16)
  places on that the conditional does not dominate is now never tagged, as nothing it
  leads to can be the follow node either; and one with one bit, all of whose edges in
  come from blocks done with, passes its bit on at once and is done with, one for each
  tagged block the scan visits. The answer is the same: on 3,000 random graphs with
  ends laid out last and shared, half of them with every block asked, each follow node
  is the one the scan to the end gives, crafted shapes print the same text, and the
  whole-binary tier 3 dump of both fixtures and of the seven app-sweep libraries is
  byte-identical to main's. CPU seconds of `tier3_graph`, main then this, at 1,000,
  2,000, 4,000 and 8,000 loops: a trap per loop 0.44, 1.75, 7.05 and 28.50 against
  0.02, 0.05, 0.11 and 0.24; one trap they share 0.40, 1.56, 6.20 and 26.90 against
  0.08, 0.27, 1.02 and 4.26, where what is left is `_idoms` building the post-dominator
  tree, 0.94 s of the 1.02 at 4,000. On the clean fixture `follow` takes 0.054 s where
  it took 0.060; asking every block, it took 0.068.

- **A read through x29 past a write that is not the frame chain reads its value.**
  Tier 3 read an access off x29 as a frame slot by the register's role, even past a row
  that put something else there: `ldr x29, [x0, #8]; ldur x0, [x29, #-8]; ret` printed
  `var t0 = (FP - 8).field_0x1; return t0;`, a stack slot the machine does not touch,
  and now prints `return (x0.field_0x9 - 8).field_0x1;`, what the same rows print
  through x9; a store through it printed nothing and now prints the field it writes
  (#307). `_fp_lost_at` finds the rows FP may not hold the frame pointer before, a
  forward may-analysis over the graph, linear in rows plus edges: a load into x29, a
  move or add from another register and an `ldp` into it off any base but SP end the
  role; the frame chain gives it back, the prologue's move, the epilogue's pop and an
  FFI frame's `ldr x29, [x15], #8`, taken as the chain only right after `mov x15, x29`,
  as blutter's leave-frame matcher takes it (all 2,550 of those pops in the clean
  fixture and the seven app-sweep libraries have the move); and FP plus or minus an
  immediate keeps what it held, the frame where it held the frame (#165), the loaded
  value where it held that. Past such a write the load, store and write-back go
  through x29 as through any register, `_frame_plan` leaves them as written, and a
  store there counts as a write to the heap. The #165 test that read
  `(FP - 8).field_0x1` past `ldr x29, [x1]` now reads `(x1.field_0x1 - 8).field_0x1`.
  LR already followed its value (#280).
  Against unicorn, 6,000 generated runs that write x29 and then read, store, move or
  add an immediate to it: main printed `FP` for 1,704 and a wrong value for 1,940; this
  matches the CPU on 5,955, and the other 45 print exactly what the same rows print
  through x10.
  Compiled code writes x29 outside the chain once in the nine binaries, `mov x29, x2`
  in a FluffyChat stub at 0xcfffd8 that sets SP, FP and THR from its arguments, and the
  tier 3 dump of all nine is byte-identical to main's.

- **A conditional's follow node is found without scanning on past a dead arm.** Where
  the two arms of a conditional meet only at the exit, `structure`'s `follow` pushes one
  tag per arm forward in reverse postorder to find the block both reach, and stopped
  only once no tagged block was left to visit. An arm that ends in a trap or a return
  passes its tag on to nothing, yet the other arm's carried the scan to the end of the
  function, so N such branches cost about N * N: N loops in a row whose bodies trap one
  way visited 3.0 million blocks at 1,000 loops, and `tier3_graph` took 9.37 s of CPU at
  4,000 where 1,000 took 0.60 (#302). It now counts the blocks still to visit that carry
  each tag and stops once either count is 0, since no block can then come to carry
  both; an arm that is a back edge carries none from the start. The answer is the same:
  on 1,500 random graphs each follow node is the one the scan to the end gives, crafted
  shapes print the same text, and the whole-binary tier 3 dump of both fixtures and of
  the seven app-sweep libraries is byte-identical to main's. CPU seconds of
  `tier3_graph` on those loops, main then this: 1,000, 2,000, 4,000 and 8,000 loops
  0.60, 2.31, 9.37 and 38.45 against 0.11, 0.39, 1.51 and 6.24, the rest of it the latch
  scan of #301; with that fixed too, 0.02, 0.05, 0.10 and 0.22. An arm that dies in a
  block laid out after the rest of the function, a trap the taken arm jumps to at the
  end, is still reached last, and N such checks still visit about N * N blocks.

- **A loop's latches are read off its header's predecessors.** `structure` builds a
  loop's body back from its latches, the blocks the header dominates that jump to it,
  and found them by asking every block of the function whether it jumps to the header,
  once per loop. So N loops in a row cost about N * N: 3.0 million lines of that scan at
  1,000 loops, and 2.50 s of CPU in `tier3_graph` at 8,000 where 2,000 took 0.16 (#301).
  The predecessor lists `structure` already builds hold them, in the same order. The
  answer is the same: in tier 3 lifts of 1,000 random ranges every loop body is the one
  the scan gives, and the whole-binary tier 3 dump of both fixtures and of the seven
  app-sweep libraries is byte-identical to main's. CPU seconds of `tier3_graph`, main
  then this: 2,000, 4,000, 8,000 and 16,000 loops in a row 0.16, 0.61, 2.50 and 9.93
  against 0.02, 0.04, 0.09 and 0.17. N loops nested in each other still cost about
  N * N here, since each loop's body holds every loop inside it: 88 and 358 lines of
  `loop_nodes` per instruction at 30 and 120 loops, where the scan made it 148 and 598.

- **The frame's push and pop are stripped only off SP.** `strip_boilerplate` made any
  `stp` or `ldp` of x29 and x30 a nop as the frame chain, whatever its base, so `ldp
  x29, x30, [x0, #0x10]` loaded FP and LR from an object with no line saying so: with
  `mov x0, x30; ret` after it, `return LR;`, which now prints `return
  x0.field_0x19;`, and `stp x29, x30, [x0, #0x10]` now prints its two stores (#294).
  The pair is stripped where its base is SP and nowhere else, FP included: every one
  on the two fixtures and FluffyChat is off x15, the push pre-indexed and the pop
  post-indexed, 15,136, 15,126 and 89,493 of them, all stripped as before, and the
  tier 3 dump of those three and the six other app-sweep libraries is byte-identical
  to main's.

- **An `ldp` into its own base reads both words off the base it had.** `ldp x8, x0,
  [x8, #8]` loads both words from the address x8 held before it ran, and tier 3 wrote
  x8 first and read the second word off the value just loaded: with `add x0, x0, x8;
  ret` after it, `return x8.field_0x9.field_0x11 + x8.field_0x9;`, which now prints
  `return x8.field_0x11 + x8.field_0x9;`, the second word the same rows print with x1
  as the first register (#293). The w and `ldpsw` forms had the same fault. The two
  load shapes the ARM ARM leaves CONSTRAINED UNPREDICTABLE now print as they are: a
  writeback into a loaded register at a zero immediate, `[x8, #0]!` or `[x8], #0`,
  which read as a plain load, and an `ldp` into one register twice, which kept the
  second word. capstone decodes neither, so only rows handed to `lift_function` reach
  them. Against unicorn, every `ldp` and `ldpsw` capstone decodes with the base as the
  first, the second or neither register, x and w, signed offset, pre and post-index at
  four immediates, 60 in all: 12 printed a wrong value on main and none do now; of 22
  unpredictable rows, 19 picked one outcome on main and none do now. No `ldp` or
  `ldpsw` on either fixture or FluffyChat names its base as a register or one register
  twice, and no load there writes back into its own base, 4,081,069 instructions in
  all; the tier 3 dump of those three and the six other app-sweep libraries is
  byte-identical to main's.

- **A Smi tag read back gives the value back, not half of it.** `sbfiz xD, xN, #1, #0x1f`
  is the Smi tag under compressed pointers, bits 0 to 30 of xN sign-extended and shifted
  up one. Tier 3 prints it as xN, the Dart value it tags, which is how a store, a call and
  a return read it, but the untag `sbfx #1, #0x1f` printed machine arithmetic on that
  value, so a tag read back was divided twice: `sbfiz x1, x2, #1, #0x1f; sbfx x0, x1, #1,
  #0x1f` printed `x2.toSigned(32) >> 1` where the CPU has bits 0 to 30 of x2
  sign-extended, `x2.toSigned(31)`, and the w form printed the same (#290). The tag now
  records on its value that the register holds it tagged, `V.smi`, and the untag reads it
  back: `x2.toSigned(31)`, or x2 where the value's bound proves it fits. Every tag on the
  fixtures and the seven app-sweep libraries is a box-or-tag check, `cmp xN, xD, asr #1;
  b.eq`, and the path tier 3 follows past it is the one where that comparison found xN
  fits, so there the register holds xN boxed and both halves of an unbox give xN back: the
  untag, and the Mint's value field, `ldur xR, [xD, #7]`, which printed as a field of the
  int, `a1.field_0x8`. The record goes where the value goes, through a 32-bit write, a
  name a stale register or a frame slot gives it, and a tag of a tagged register, which
  tags the word. Two paths that disagree on it agree on the value and drop the record, so
  a getter that boxes on one path and loads the field on the other still returns the
  field, and an untag past such a join reads the word as before.

  Measured against main over every range, lines counted by `difflib`. 16 ranges change on
  each fixture, 19 lines: 17 read a boxed value's Mint field as the value, `if (a1 ==
  THR.field_0x78.field_0x9b1.field_0x8)` for `a1.field_0x8 == ...`, and 2 untag a box, at
  0xfbfd4, which multiplied half the value, `(t0.field_0x8.toSigned(32) >> 1) * 0x2d51`,
  and multiplies `t0.field_0x8`. On FluffyChat, kazumi, labplus, jsdict, tsdm_client,
  anytime and xeonjia 45, 43, 41, 36, 52, 48 and 32 ranges change: 56, 47, 38, 31, 56, 46
  and 30 Mint-field lines, 4, 2, 4, 4, 4, 2 and 0 untag lines, and in 1, 0, 5, 6, 0, 7 and
  5 ranges an unbox, `t8 = t1.toSigned(32) >> 1; if (t1 & 1 != 0) { t8 = t1.field_0x8; }`,
  collapses to the value, with the temporaries after it renumbered. Most are the loop
  counter of `ChangeNotifier.notifyListeners`, reloaded boxed from its frame slot after
  each listener call, which reads `t1 += 1` where it read `t1 = t8 + 1`, one more than
  half of t1. Against unicorn 2.1.4, over random runs of up to seven instructions with a
  tag that end in an untag, three seeds of 5,000: of the runs where nothing but a tag or
  the untag reads a tag, 10,363 of 11,524 disagree on main and 0 of 11,551 here. Runs
  where another instruction reads a tag, an add, a shift or a compare, still read the
  value as the word, 675 of 3,303 disagree here and 3,089 of 3,294 on main; that is the
  reading of a tag by arithmetic, which this does not change.

- **A 32-bit `sdiv` divides the low halves of its registers, read as signed.** `sdiv w0,
  w1, w2` divides the low 32 bits of each register as signed values and keeps the low half
  of the quotient. Tier 3 printed `(x1 ~/ x2).toUnsigned(32)`, the whole registers
  divided: for x1 = 0x92b1d3f2ca02135e and x2 = 0xffffffff the CPU has 0x35fdeca2 and the
  text 0x92b1d3f3 (#291). It now prints `(x1.toSigned(32) ~/
  x2.toSigned(32)).toUnsigned(32)`, with a `.toSigned(32)` left off where the operand is
  already sign-extended from bit 31 or lower. `V.sext` records that: a signed bound, set
  where the text prints `.toSigned(k)` and carried through `>>` by a literal, so a Smi
  untag has 31. INT32_MIN ~/ -1 is 0x80000000 on the CPU and in the text. A zero divisor
  gives 0 on the CPU and throws in Dart; compiled code tests the divisor first. `sdiv x`
  was right and is unchanged, and `udiv`, which none of the nine binaries has in a w form,
  still prints as arm64.

  Measured against main. Every 32-bit sdiv on the fixtures and the seven app-sweep
  libraries, 2 on each fixture and 2, 4, 2, 2, 2, 2 and 2 on FluffyChat, kazumi, labplus,
  jsdict, tsdm_client, anytime and xeonjia, is the Smi `~/` or `%`: a `cbz` on the divisor
  and two untags, then the divide. An untag is a 31-bit value, so all 20 print as before
  and no line of either fixture or any of the seven libraries changes. Against unicorn
  2.1.4, over random runs of up to three instructions that end in an sdiv, three seeds of
  4,000: 7,547 of 8,928 w runs disagree on main and 0 of 8,848 here; 115 x runs disagree
  on main, each after an earlier w sdiv, and 0 here.

- **A loop's exit and a goto's join are worked out once, not per loop.** At each loop's
  exit `_exit_slots` asked `_loop_nodes` for the header and every block that reaches it,
  and what those write; at each goto's join `_join_kill` walked back over every block
  that reaches the target and on over every block its immediate dominator reaches. So N
  loops in a row cost about N * N to lift (#289): `add; cmp; b.lt` 8,000 times took
  18.97 s of CPU in `lift_function`, and 8,000 loops each leaving by a `cbz` into the
  next one's body 35.91. `_loop_nodes` is the same set for every block of a strongly
  connected piece of the graph, so what the exit asks is now folded once over the pieces
  in a topological order (`cfg.strong_components`, Tarjan's algorithm, iterative). The
  join walks back from the target only through the blocks between it and its
  dominator, read off the dominator tree: a block the dominator is above counts unless
  the target is above it too, and any other only where it is in the dominator's piece
  and the dominator reaches it there. A join in a tree of another entry, or in none, is
  walked as before. Output is unchanged: the whole-binary tier 3 dump of both fixtures
  and of the seven app-sweep libraries is byte-identical to main's, and in lifts of 300
  random ranges and of #282's graphs every exit and every join answers what the walks
  did. CPU seconds at 1,000, 2,000, 4,000 and 8,000 loops, main then this: in a row
  0.39, 1.32, 5.06 and 18.97 against 0.14, 0.36, 1.03 and 3.29; leaving by a `cbz`
  0.67, 2.45, 9.09 and 35.91 against 0.15, 0.31, 0.64 and 1.29; leaving by a `b` to the
  next head 1.44, 5.43, 21.25 and 90.48 against 0.40, 1.12, 3.56 and 12.61; with an
  if/else in each body 1.32, 4.69, 18.29 and 74.98 against 0.47, 1.26, 3.72 and 13.31;
  trapping one way round 1.33, 5.08, 19.68 and 78.90 against 0.77, 2.71, 10.32 and
  40.69. What still grows about four times per doubling is the structurer,
  `cfg.structure`, 58%, 72% and 66% of the first, third and fourth at 4,000, where
  `loop_nodes` scans every block for each loop's latches, and 92% of the last, in
  `follow`; the exit and the join take at most 6% each.

- **Which calls' results in d0 are read is worked out in one pass.** `_d0_result_reads`
  decides which calls' d0 a later read or a `ret` sees, on every lift of a function that
  calls something. It carried forward the set of calls whose d0 may still be there,
  rebuilt that set at every join and walked a block again each time it grew, so N if/else
  diamonds with a call in one arm cost about the cube of N: 1,000 took 8.05 s of CPU in
  `lift_function`, which `lift`, `decompile` and `export` call, 7.61 of them in that one
  call, and 2,000 took 58.07 (#296). It now asks backward whether d0 is live right after
  each call, one bit per block that is set at most once, the question liveness answers,
  over the blocks the entry or a root reaches. The answer is the same: on 400 random
  graphs with loops, edges out of the map, unreached blocks and extra roots it is what a
  walk of every path from every call gives, and the whole-binary tier 3 dump of both
  fixtures and of the seven app-sweep libraries is byte-identical to main's. CPU seconds,
  main then this: 250, 500, 1,000 and 2,000 diamonds 0.25, 1.23, 8.05 and 58.07 against
  0.11, 0.22, 0.44 and 0.88, and 8,000 take 3.90; the pass itself takes 0.01 s at 2,000.
  The same rows with every eighth join reading d0, so some results are read, print the
  same lines in 0.22 s at 500, 1.23 on main.

- **A loop that stores over a slot holding a register a join lost lifts.** Two rules
  forget a frame slot at a loop's head: one holding the value of a register a join lost
  goes when the loop writes or carries that register (#140), and one the loop stores a
  new value to that the next trip reads goes by `_loop_rewrites` (#109). The second was
  a `del` on the loop's state after the first had run, so a slot both named raised
  `KeyError: 'x29-8'` out of `lift_function` on a crafted 15-row range (#287). The
  rewrites now apply to the copy of the state before anything else drops a slot from
  it, where every slot they name is still there, and the slot is forgotten once: the
  reload in the loop reads it afresh, as a slot a loop rewrites does anywhere else.
  None of the nine binaries reached it, 0 errors in main's dumps of the two fixtures
  and the seven app-sweep libraries, and none of their lines change; 4,000 random
  graphs of up to 200 rows lift on this as on main.

- **A section too deep to structure prints its rows.** `structure` places a section no
  edge leads into after the body, and one nested too deeply for it ends the placing with
  a note counting what is left and saying `disasm` lists it. Tier 3's walk took that note
  for a section's over nothing and dropped it, so the rows left the output with no word:
  1,000 nested ifs behind a monomorphic entry printed `br x16   // x16 holds
  THR.field_0x258` and nothing else, without the monomorphic note either, and so did the
  same rows as a catch entry after a `ret`, at the CLI's recursion limit (#284). Each
  section left now keeps its note, the monomorphic one where the snapshot says so, and
  its rows follow as they are, at their addresses, as a whole function too deep to
  structure prints them, under `// nested too deeply to structure; its instructions
  follow as they are, in address order`; a section after it follows under its own note,
  and a block a goto names gets its label. Every row of the range is printed once. The
  body above prints as it did. In `lift`, `decompile`, `export`, `ffi` and
  `jadart.decompile`; tier 2 keeps its count, which was never dropped.

  Measured at the CLI's recursion limit: 1,000 ifs behind +8, 2,007 rows, went from 1
  line to 2,008, the two notes and 2,005 rows; 5,000 from 1 to 10,008; the catch entry
  from 1 line to 2,004. 50 deep is structured as before, 108 lines. Neither fixture has
  such a section, and neither changes a line. Printing the rest is linear: 200 catch
  entries each 600 deep, 240,202 rows, lift in 1.45 s of CPU against 1.05 s on main,
  which printed one line; 20,000 deep behind +8 takes 13.3 s here and 13.5 s on main,
  13.0 of them in `_idoms`, the same on both.

- **A section past a trap says what it does in the body.** `structure` places a section
  no edge leads into among the body's sections when all that comes before it is a trap
  or a call that cannot return, and tier 3 took it for body there: its goto into the body
  was printed bare. A catch entry past a `brk` that sets `x3 = 9` and jumps to the body's
  `add x0, x3, #1; ret` read as the body's `return this.field_0x8 + 1;`, where its own
  way in returns 10 (#283). It is now a section wherever `structure` puts it, as one after
  the body is: a block of the body that leads nowhere is printed again under it, from its
  own state, `return 9 + 1;`; a goto to one that leads on says `// the names past that
  label were worked out for the ways in above it, not checked for this one`; a goto to
  another such section is a way in the walk meets at the label, as one between the
  sections after the body is; and the body prints as it does without it, but for a label
  no goto names any more. A block past a trap that an edge reaches stays body, and so does
  a slow path laid out after a throw that an edge strip_boilerplate cut leads to, a stack
  check's or the one that boxes a Mint. The issue's example on the clean fixture, a
  section ending `goto L_0x175418;` in `resolve`, was a misread: that goto, and every one
  of the 6 bare gotos on each fixture from under a section's note to a label above it,
  is a stack check's slow path, `bl StackOverflowShared...; b back`, which the cut edge
  reaches, and each stays bare. In `lift`, `decompile`, `export`, `ffi` and
  `jadart.decompile`; tier 2 is unchanged.

  Measured over every range of the fixtures at the CLI's recursion limit: each has 762
  sections past a trap in 491 ranges, and no goto out of one reaches the body or another
  such section, so neither changes a line (0 of 8,194 and 0 of 8,188 ranges differ from
  main). On the seven app-sweep libraries one range changes, tsdm_client's at 0x8c0068,
  20 lines for 22: a catch entry's loop, placed past a trap, ran on into the body's
  `remove(t2, t1); goto sub_0x741930;` through a bare goto, and that block is now printed
  again under it, `remove(t25, t26);` with both read from the frame slots it loads
  itself. The body loses `L_0x8c04e8:`, which no goto names any more, and 17 lines are
  the later temporaries renumbered past the two new names. On crafted ranges of 1,000
  and 4,000 sections past a trap, each a catch entry
  with a branch back into the body, main printed 1,000 and 4,000 bare gotos and this
  prints none: to a loop head each takes the note, and to the `ret` each prints it again.
  4,000 of them lift in 0.26 s of CPU, 0.25 s on main; the clean fixture's largest range,
  `hash` at 0xed904 with 4,000 rows, in 0.125 s, best of five, and 0.124 s on main.

- **A Code object called through LR is read at its tagged offset.** Tier 3 kept x30, LR,
  among its untagged roles by name, so a read through it took no heap-object tag bias.
  From 3.3 on, AOT code calls a pool Code through LR: `Assembler::BranchLink` takes
  `code_reg = FLAG_precompiled_mode ? LR : CODE_REG` and calls `FieldAddress(code_reg,
  Code::entry_point_offset(entry_kind))` (assembler_arm64.cc:833-845 at 3.12.2, and so
  at every tag read from 3.3.0-174.2.beta to 3.13.0; 2.19.6 to 3.2.6 load CODE_REG).
  `ldr x30, [x27, #0x13e0]; ldur x30, [x30, #7]; blr x30` reads Code+8, the entry
  point, and `_get_ffi_native_resolver` at 0x25a0 on the clean fixture printed
  `pool_0x13e0.field_0x7(x1, NULL);` beside `pool_0x13e8.field_0x8(...);`, the same read
  through x8, where 0x7 is no word-aligned field (#280). LR is untagged now only where
  tier 3's graph proves it holds a return address: on entry with no write on any way in,
  or after a call. That is a must-analysis over the blocks, one bit each, so a join holds
  it only where every predecessor does and code no edge reaches holds it nowhere. Any
  other read or store through LR takes the bias, as one through any register of unknown
  value does, in `lift`, `decompile`, `export`, `ffi` and `jadart.decompile`. arm32's
  r14 takes the same rule, which no command reaches, as no command lifts arm32 rows.

  Measured with `lift` over every range against main, at the CLI's recursion limit.
  Every read through LR on both fixtures and the seven app-sweep libraries follows a
  load into LR earlier in its own block, from the pool, a far pool entry or the thread,
  and takes the bias now; none reads a return address and none stores through LR.
  Clean: 520 reads, 520 lines in 356 ranges change, each `pool_0x....field_0x7(` to
  `.field_0x8(`, and no other line; obf the same, 520 in 356. The apps: 23,598 lines in
  12,645 ranges, FluffyChat 14,565, kazumi 1,816, labplus 969, jsdict 897, tsdm_client
  4,119 and anytime 1,232, and none on xeonjia (2.19.6, which calls through CODE_REG).
  652 of tsdm_client's call the unchecked entry, `.field_0x17(` to `.field_0x18(`,
  Code+0x18 (raw_object.h:2026 at 3.11.5); every other one is `.field_0x7(` to
  `.field_0x8(`. The three reads through a Code LR loads from the thread, one on kazumi
  and two on tsdm_client, print no line. Lines calling `pool_0x....field_0x7(` go from
  520 and 520 to 0 on the fixtures and from 22,946 to 0 on the apps, and no read through
  LR takes an odd offset on any of the nine. `tools/quality.py`, `pbfuzz --census` and
  its 400 generated runs, `irfuzz --corpus`, `--cfg` and `--cfg --nested`, and `cfgcheck`
  print what they print on main. `export` changes 398 lines in 43 files of the clean
  fixture and 79 in 7 of the obf one, all that respelling, and tier 2 is byte-identical.
  CPU seconds of `lift_function`, main then this: the clean fixture's largest range,
  0xed904, 0.121 on both, best of 9; FluffyChat's, 0x750f3c, 0.232 and 0.228, best of 5;
  4,000 calls through LR in a row 0.20 on both, 20,000 reads through LR in one block
  0.15, 1,000 loops reading LR at their head 0.51, and 2,000 joins each reading LR, one
  arm loading it and the other calling, 59.0 and 58.6, which is main's cost for that
  shape and not this change's.

- **A Smi untag reads bit 31 as the sign.** `sbfx xD, xN, #1, #0x1f` is SmiUntag under
  compressed pointers, `sbfm` with immr 1 and imms kSmiBits + 1 = 31 at all eight tags
  read from 2.19.6 to 3.13.0: bits 1 to 31 of xN, sign-extended from bit 31, which is
  `xN.toSigned(32) >> 1` for every 64-bit xN. Tier 3 printed `xN >> 1`, which is that
  only where bits 31 to 63 of xN already agree, and the VM leaves them zero after a
  32-bit Smi add and after LoadCompressedSmi, and the heap base after LoadCompressed.
  `copyWith` at 0x5d10 on the clean fixture, `add w2, w5, #2; sbfx x5, x2, #1, #0x1f`,
  printed `t0 = ((x2 << 1) + 2).toUnsigned(32) >> 1;`, a large positive number where the
  machine has a negative one (#285). The value decides now, in `lift`, `decompile`,
  `export`, `ffi` and `jadart.decompile`. `>> 1` stays where the value proves bits 31 to
  63 agree, a bound under 2^31 or an int32 literal; a bound of 32 proves nothing, since
  `V.bits` is unsigned. A value a 32-bit write left is read through its low half, `t0 =
  ((x2 << 1) + 2).toSigned(32) >> 1;`, and anything else, a field load, a call result, a
  joined value or an entry register, takes the conversion too: a string's length reads
  `a0.field_0xc.field_0x8.toSigned(32) >> 1`. Two rules that read the printed text now
  know a width conversion is arithmetic: `_drop_dead_phis` took `.toSigned(` and
  `.toUnsigned(` for a call and kept a phi nothing reads, and `_READS_MEMORY` took
  `this.toSigned(` for a field of the receiver and assigned an untag of `this` in each
  arm of an `if`.

  Measured with `lift` over every range against main. Of the 3,731 untag sites on the
  clean fixture, 216 read a value a 32-bit write left, 3,507 one of unknown width and 8
  one proven to fit; 217, 3,507 and 8 of 3,732 on obf, and 5,071, 70,639 and 319 of
  76,029 on the seven app-sweep libraries. Lines with `.toUnsigned(32) >> 1` go from 216
  and 217 to 0 on the fixtures and from 1,043, 820, 550, 354, 1,286, 645 and 314 to 0 on
  FluffyChat, kazumi, labplus, jsdict, tsdm_client, anytime and xeonjia. Lines are
  counted per range over a `difflib.SequenceMatcher` alignment of this output with
  main's: in a replaced run of equal length the n-th lines pair up, a pair counts once as
  a respelling where this line respells to main's, and every other line counts on its
  own side. On clean 4,547 lines are respellings, and 4 ranges change more: a value that
  crosses the 200-character naming limit is named a step earlier and the names after it
  renumber, leaving 62 lines here and 59 of main's that are not respellings. Obf has
  4,518, and 62 and 59 in 4 ranges; the apps 92,678, and 1,234 and 1,206 in 51 ranges.
  With the naming limit lifted on both sides, every changed line in those ranges is a
  respelling. 22 more of main's lines go on the apps, in 11 ranges: dead phis main kept,
  named-argument indices bound to `((x << 1) + 2).toUnsigned(32) >> 1` that nothing
  reads, because `_drop_dead_phis` read `.toUnsigned(` as a call. On main the two rules
  misread nothing else in the nine binaries.
  `irfuzz`'s expression pass, widened locally to take `sbfx` and to read `>>` as Dart's
  arithmetic shift, over every straight-line run holding an untag: 1,967 of 2,109 runs
  disagree with the CPU on main and 0 here on clean, 1,967 of 2,111 and 0 on obf, and
  38,112 of 39,982 and 0 on the apps. `quality` counts 3 more lines on each fixture,
  the naming limit's, and as many bare-register and byte-offset lines as main does;
  `pbfuzz --census`, its 400 generated runs, `irfuzz --corpus` and `cfgcheck` print
  what they print on main. `export` of the clean fixture replaces 3,462 lines with 3,464
  in 101 of its 328 files, and its 213 `.toUnsigned(32) >> 1` lines go to 0; tier 2 is
  byte-identical. `ffi --full` changes 2 lines on tsdm_client and none on FluffyChat.

- **A run of loops no longer costs the cube of its length to lift.** Whether one block
  dominates another was a walk up `idom` from the lower one, and tier 3 asked it of every
  block each loop's header dominates, so 1,000 loops in a row (`add; cmp; b.lt` back to
  itself) took 13 s in `lift_function`, which `lift`, `decompile` and `export` all call,
  and 2,000 took 108 s: a crafted range stalled them (#282). Each dominator forest is now
  numbered once in preorder (`cfg.dom_numbers`, iterative), and a block is above another
  where its number and the end of its subtree's run bracket the other's, the check LLVM's
  `DominatorTreeBase::dominates` makes after `updateDFSNumbers`. Every question the lifter
  and the structurer answered by the walk is answered that way, including the forest
  `_trip_nodes` builds where a trap ends its path; the walk is kept for a map that is no
  forest, which `_idoms` never builds. What a loop's region writes, the header's subtree,
  is folded up the tree once rather than gathered per loop. Output is unchanged: the
  whole-binary tier 3 dump of both fixtures and of the seven app-sweep libraries, and
  `export` at tiers 3 and 2 of both fixtures, are byte-identical to main's. CPU seconds of
  `lift_function`, main then this: 125, 250, 500, 1,000 and 2,000 loops in a row 0.05,
  0.27, 1.89, 13.48 and 107.84 against 0.02, 0.04, 0.12, 0.38 and 1.29; 75, 150 and 300
  nested loops 0.10, 0.52 and 3.32 against 0.05, 0.15 and 0.51; 1,000 in a row behind a
  monomorphic entry 13.41 against 0.38; 1,000 loops each leaving by a goto into the next
  one's head, which `_join_kill` meets, 41.09 against 1.15. The clean fixture's largest
  range, `hash` at 0xed904, takes 0.119 s on both, best of 5. What is left grows about 3.4
  times per doubling, not 7 to 8: `_exit_slots` asks `_loop_nodes` for every block before
  each loop, 79% of 2,000 loops in a row under cProfile, and `_join_kill` walks back over
  the same blocks, 25% of the goto shape at 1,000.

- **A monomorphic section is lifted as the body it is, from its own entry.** #266
  placed the code a Code's monomorphic entry reaches as a section after the body, but
  lifted it inside the walk of the whole range, which starts on the miss handler and
  reaches none of it. Nothing in the section had a dominator, so the structurer found
  no loop in it and no join a dominator speaks for, and the lifter met each of its joins
  over everything that can reach it. The clean fixture's 868-byte `dyn:call` at
  0x2f5198 tested `x9 == NULL` where the same rows lifted from +8 name the value `t3`,
  and printed the loop after it as gotos whose counter no line assigned, so the printed
  loop never advanced; FluffyChat's `toLowerCase` printed three such loops. The check at
  +8 and the normal entry at +24 now each root a dominator tree of their own
  (`cfg.dominator_forest`): the body is placed first among the sections, the check is a
  guard over its miss handler with the body after it, and the analyses that ask for
  dominators, and the one that names a call's result in d0, ask from those roots. It
  starts from bare registers at +8, as before, and again at +24. A switchable call
  enters +8 with the receiver in x0 and the class id it expects in x5
  (flow_graph_compiler_arm64.cc:556-575 at 3.12.2), but +24 on is also the normal
  entry's code, which MegamorphicCallStub enters with the target Function in x0 and the
  entry address in x1 (stub_code_compiler_arm64.cc:3643-3660), so none of those, nor
  `this` or an `aN`, holds on every way in; and nothing from +24 on reads the check's
  flags, through a `cset` or a chain of lone branches, or the class id it left in x16.
  Only the shape MonomorphicCheckedEntryAOT emits is lifted so, a check that branches
  back to the miss handler and falls into a block of its own 16 bytes on: the same
  function and the same offsets, 8 and 24, in all 19 registered releases
  (assembler_arm64.cc:1941-1965 and object.h:5922-5923 at 3.12.2). A check that also
  branched into the body would dominate code the callers reach without it. The one
  flagged range of another shape, FluffyChat's `FixCallersTargetStub`, is lifted as
  before. The body is what its entries reach along the graph's edges: the code past a
  trap in it is a section like any other, so a catch entry there that jumps to a return
  prints the return again from its own state, and one that jumps on takes the REJOIN
  note, as a section after the body that jumps into it does; neither is a way in the
  body's joins meet. In a plain body the code past a trap is still part of it (#283).

  Measured with `lift` over every range against main. Clean fixture: all 78 sections
  change, 188,003 lines to 187,872; their bare-register lines go 215 to 183, of which 78
  are the miss handler's `br x16` under its guard and the other 105 are as many as the
  same rows have lifted from +8; loops 0 to 3, as from +8, and gotos 36 to 15. 67 sections
  say what the +8 lift says, the check and its miss branch aside, and the other 11 only
  lack the stack check's slow path past their throw, which the +8 lift places as a body
  does and main does not print either. Nothing else changes but 3 `var tN;` at the top of
  a body, for a name its section reads in a loop. The obf fixture is the same, 188,090 to
  187,959. Over the seven app-sweep libraries 4,004 of 4,005 sections change, 4,860,135
  lines to 4,855,275; bare-register lines 9,477 to 8,598, 4,004 of them the miss
  handler's; loops 0 to 173, as from +8, and gotos 1,718 to 801. 3,912 sections say what
  the +8 lift says and 92 only lack code past a trap, a stack check's slow path or, in 20,
  a Mint's, which main does not print either. 180 `var tN;` are added and 1 dropped at the
  top of 164 bodies, and no other line changes. No section prints `this` or an `aN`, on
  any of the nine. `export` changes 12 of the clean fixture's 328 files (850 lines out,
  728 in), 11 of obf's 312 (845, 724) and 837 of the apps' 10,232 (39,049, 35,168); tier 2
  is byte-identical on both fixtures. `tools/quality.py`, clean, main then this: 188,001
  and 187,870 lines, bare-register lines 12,768 and 12,736, byte-offset fields 53,835 and
  53,834, gotos 5,644 and 5,623 in 1,434 and 1,428 functions, labels 6,128 and 6,113,
  `(...)` and raw lines the same. `pbfuzz --census` keeps 2,082 wrong reads and 0 stale on
  both fixtures; out-of-scope names go 814 to 817, three loop latches that now see the
  slot they reload held a name, each printed as a declined read as from +8, and blocks
  holding only a declaration nothing reads 1,527 to 1,528, a phi under 0x1be718's null
  test, as from +8. `irfuzz --corpus`, the pbfuzz cases and `cfgcheck` (0 edge violations,
  0 dropped) read as on main. `export` takes as long as on main, 16 s and 17 s on the
  clean fixture and 124 s and 125 s on FluffyChat. A section costs what its rows cost
  lifted from +8, 0.007 s to 0.011 s for the one at 0x1be718: a body's loops are dominator
  work it now does, and 1,000 loops in a row behind a monomorphic entry take 13.4 s, as
  the same rows do as a plain body on main (#282). Behind a check of another shape they
  take 0.31 s, as on main.

- **A read or write through a copy of THR is at the offset as written.** x26 holds the
  Thread, an untagged address, so `ldr x9, [x26, #0x6c8]` prints `THR.field_0x6c8`.
  Through a copy it took the heap-object tag bias, because `_byte_off` asked the
  register's name: the FFI call sequence at 0x1390e8 on the clean fixture, `mov x25,
  x26; ldr x9, [x25, #0x7d0]`, printed `THR.field_0x6c8 = THR.field_0x7d1;`, one Thread
  spelled two ways in one line and the odd offset no slot. The walk already holds the
  copy as `THR` wherever it can show the register holds the thread: through a move, a
  spill and its reload, and a join every way in agrees on. A write, a call that
  clobbers the copy, a join that disagrees and a section no edge leads into each leave
  it something else, and `add x25, x26, #0x10` is `THR + 16`, not the thread. So the
  value decides now, in `lift`, `decompile`, `export`, `ffi` and `jadart.decompile`,
  and that line prints `THR.field_0x6c8 = THR.field_0x7d0;`. An element off a copy
  keeps its displacement as one off x26 does, and on arm32, which reads null, true and
  false out of r10, a copy of r10 reads them too. Only the thread follows its value:
  the null in x22 is a tagged object, a copy of FP or SP is already spelled with the
  bias the frame read itself carries, no copy of PP, the heap base or the dispatch
  table appears in the nine binaries below, and LR is copied once, by a FluffyChat
  stub keeping its return address.

  Measured with `lift` over every range against main. Lines with an odd THR offset go
  from 466 in 118 ranges to 0 on each fixture, and from 207, 278, 605, 669, 754, 729 and
  844 to 0 on xeonjia, jsdict, labplus, anytime, kazumi, tsdm_client and FluffyChat.
  Those are exactly the lines that change, each the same line with every odd THR offset
  one lower, and no other line changes. `export` changes 438 lines in 8 files of the
  clean fixture, the same substitution, and tier 2 is byte-identical. A must-analysis
  of the graph written apart from the lifter, following copies through registers and
  frame slots, with a block no edge leads into knowing only x26, proves the thread at
  every access the walk now reads as THR: 234 on each fixture, 207 to 425 on the apps.
  It proves it at 50 more, 1 on each fixture and 0 to 27 on the apps, where the walk
  declines the frame reload that brings the copy back (`var t38 = (FP - 80).field_0x1;`)
  and the access keeps the spelling of any unknown base. No access holds the thread on
  some paths only. `tools/quality.py`, `pbfuzz --census` and its 400 generated
  runs, `irfuzz --corpus` on both fixtures, `--cfg` and `--cfg --nested`, and
  `cfgcheck` print what they print on main. The largest range, 4,000 instructions,
  lifts in 0.119 s on main and here, and a crafted range that copies the thread from
  register to register through 4,000 joins in 0.59 to 0.61 s on both. Closes #273.

- **Tier 3 places the code only a second entry or a catch entry reaches.** It structured
  a range from its first instruction and placed nothing else, so a block no edge leads
  into left the output with nothing in its place: `lift` of the `dyn:-` forwarder at
  0x104 printed only the miss handler's `br x16`, and `_dispatch` at 0x7ac3c lost the
  catch entry that reports "while routing a pointer event". `lift`, `decompile`,
  `export`, `ffi` and `jadart.decompile` now place every such block after the body, as
  tier 2 has since #67, each section under the note that lists what it can be. The one
  at a Code's monomorphic entry says that instead, where the snapshot flags the code as
  having one, and that its normal entry is 24 bytes in: the same payload_info bit puts
  the entry a monomorphic call takes at the payload start plus 8 and `entry_point` at
  plus 24 (app_snapshot.cc:9625-9644 at 3.12.2, object.h:5922-5923). A catch entry is
  not named as one, since jadart does not read the ExceptionHandlers it walks past. A
  section starts from bare registers, as a block no path reaches does since #255. Where
  it runs on into a block of the body that leads nowhere, a return, a throw or a jump
  out, that block is printed again under it from its own state, so `invokeCallback`'s
  catch entry ends `return NULL;` and not in a goto to the body's `return t2;`, the
  callback's result. Where the block leads on, the goto says the names past its label
  were worked out for the body's ways in, not checked for this one. Dropping the body
  to bare registers at such a label instead changed 641 lines in 49 functions of the
  clean fixture, the static meet #237 measured and set aside. What strip_boilerplate
  cuts off on purpose stays out, a stack check's slow path and the one that boxes a
  Mint, and so does the note over a section that prints nothing, a `brk`. The code
  after a trap, which tier 3 placed with no note, now gets one.

  `tools/cfgcheck.py` counted only what the entry reaches and read 0 dropped blocks. It
  now checks tier 3's own graph too: on main 2,435 blocks with code in 858 functions no
  edge reaches and tier 3 leaves out, 2,436 on obf. 1,216 of them, in 610 functions, are
  the Mint slow path and stay out; the other 1,219 (1,220 on obf), in 258 functions, are
  placed, and it reads 0 dropped and 0 edge violations, a block printed again included.

  The changed answer, measured with `lift` over every range against main. On the clean
  fixture 184,062 lines become 188,003: 261 ranges gain 3,882 lines of sections under
  334 notes, 78 of them the monomorphic entry, one for each range the snapshot flags.
  The sections print 126 blocks of the body again and keep 49 gotos into it, each with
  its note. The bodies gain 49 labels, 6 notes and 1 declaration, and 3 lines that
  printed before change in 3 functions: an `if` no longer flipped round an arm that now
  holds a label. The obfuscated fixture is the same, to one line of sections. Over the
  seven app-sweep libraries 4,724,313 lines become 4,860,117: 6,951 ranges gain 134,857
  lines under 10,487 notes, 4,004 of them monomorphic entries, with 5,256 blocks printed
  again and 969 gotos noted; the bodies gain 641 labels, 199 notes, 100 declarations and
  3 `} else {` round an arm that now holds a label, and 4 lines that printed before
  change, 2 such flips and 2 calls folded into the next statement split from it by a
  label. `export` changes 35 of the clean fixture's 328 files, 163,083 lines to 165,915
  of which 3 are removed, and 13 of obf's 312, 16,434 to 17,724. Tier 2 is
  byte-identical on both. `tools/quality.py` on the clean fixture, main then this:
  184,060 and 188,001 lines, bare-register lines 12,353 and 12,768, offset fields
  52,626 and 53,905, `(...)` 5,139 and 5,288, gotos 5,493 and 5,644 in 1,414 and 1,434
  functions, raw lines 1,288 and 1,394, all 106 more in the sections and 78 of them the
  miss handler's `br x16` printed again; obf moves the same way. `pbfuzz` and `irfuzz
  --corpus`, `--cfg` and `--cfg --nested` do not reach the new sections: their counts
  are identical to main's. `pbfuzz --census` reads 2,072 wrong reads on main and 2,082
  here, the 10 more in the sections, 0 stale, and a note after a `throw` no longer
  counts as a statement under it, 37 on the clean fixture. Blocks holding only a
  declaration nothing reads go from 1,489 to 1,527, all in the sections. A crafted
  range of 4,000 `ret` lifts in 0.10 s, where scanning the printed lines at every
  section took 6.8 s. Closes #266.

- **`pbfuzz --census` judges a reload past `_reenter` by the way in the state came by.**
  The census keeps, per walk state, what each frame slot was filled with, and counts a
  reload the lifter declines as a wrong read when the slot held another register.
  `Lifter._reenter` hands a block a slot map of its own, its one predecessor's exit state
  or none at all, and the history stayed with the path printed above it, so past a trap
  an honest decline read as a wrong read of the register that path had stored. The
  history now follows the reset. On the clean fixture that takes 17 wrong reads away and
  judges 3 against the predecessor they came by, 2,086 to 2,072, and the same on obf.
  Reloads that name a value the slot did not hold, names out of scope included, go from
  2,853 to 2,886 under the new count, and the bound in
  `test_no_frame_slot_record_outlives_the_path_that_made_it` moves with them. The
  lifter's output does not change, only the oracle's reading of it.

- **A code symbol that ends before its instructions image is refused, not read as empty
  code.** The image states its own length in its first word, header and payload
  together (`Image::HeaderField::ImageSize`, image_snapshot.h:113 at 3.12.2), and the
  container sizes the symbol that holds it, so nothing made the one hold the other.
  Slicing the image clamps where a struct read would fail, so a short symbol was read
  as far as it went. The clean fixture with `_kDartIsolateSnapshotInstructions`'
  `st_size` set to 0 exited 0 from every command: `verify` said `Tier A 9/9, Tier B
  2/3 ... Grammar consistent.`, `functions` listed 8,193 ranges with sizes and no bytes
  behind them, `lift benchWithdraw` printed nothing and `decompile` said `no code
  (inlined / abstract / no range)`. A symbol shorter than the image says it is, or
  than its header, is now a `TruncatedSnapshot`, exit 2, that names it, and so is a
  table that places code at or past the image's end. That catches a cut inside the
  last function too, which the table alone cannot see, since it gives no sizes. The
  word equals the symbol's size on both fixtures and the seven app-sweep libraries,
  2.19.6 to 3.13.0, and `verify` prints the same line as before on all nine. A Mach-O
  symbol runs to its section's end and may hold more than the image, so only a shorter
  one is refused. `info` reads only the data symbol's header and still exits 0.
  Closes #267.

- **A header that declares any kind but kFullAOT is refused on every release, not only
  on 3.13.** Through Dart 3.12 the header's snapshot kind was held only to the range of
  the enum, so a kFull, kFullCore or kFullJIT header was read with the AOT grammar and
  passed: the clean fixture with the isolate header's kind set to 0 printed `kind kFull`
  in `info` and verified Tier A 11/11 over 66,323 checks, and so did kinds 1 and 2, the
  vm header set to any of the three, the obfuscated fixture at 9/9, and five real apps
  from 2.19.6 to 3.11.5 with the isolate header set to 0 or 2. These headers used to be
  read and are now refused with an `InputError`, exit 2, that names the kind declared
  and the one the release writes: the isolate header by all 17 commands, `info` with or
  without `--lenient`, and the vm header by `info` and `verify`, the two that read it.
  The others never read the vm header, so an edit to it alone changes nothing there,
  as before. kFullAOT is 3 at every registered tag from 2.19.0-444.2.beta to 3.12.2
  (snapshot.h:28) and 2 at 3.13.0 (snapshot.h:27), where #254 already refused the rest
  with the same message, so 3.13 reads as before. A hash no epoch holds is still held
  to the range alone under `--lenient`, since nothing says which enum numbers its kind.
  `info` and `verify`, plain and `-j`, are byte-identical to main's on both fixtures and
  on the seven real apps from 2.19.6 to 3.13.0. Closes #260.

- **A range no Function owns no longer prints its first argument as `this`.**
  `program.receiver_for` handed the lifter `{"x1": "this"}` for every range whose owner
  was not a static Function, and a range whose Code has no Function owner never is one.
  `benchCheckSecret`, a top-level function (flubench/app/lib/constructs.dart:16), is
  `benchCheckSecret(a0)` with `return a0.sel_0x0("FLUBENCH{str_literal_compare}");` on
  the clean fixture, which keeps its Function and the static bit, and on the obf one,
  which discards both, it was `sub_0x159098()` with `return this.sel_0x0(...)`: a
  receiver the function was never handed, and so a signature that listed no argument.
  x1 is now `this` only in a range whose Code a Function owns and the static bit leaves
  clear (`program.instance_function_refs`). Elsewhere it is what any other argument
  register is, `a0` where the code is a Dart function's and the body reads x1 before
  writing it (`EntryNames`, #255), and a bare register otherwise, so the obf
  `benchCheckSecret` now reads exactly as the clean one does. `receiver_for` takes the
  set as the keyword `instance_refs=`, because it replaced a positional set of the
  static functions and a caller still passing that would have inverted silently.
  `tools/semdiff.py`, which still handed `this` to every function, asks it too.

  The owners that are not a Function: on the obf fixture 6,421 ranges with no Code
  object and 185 whose owner is the Smi left for a dropped Function; on both fixtures 921
  allocation stubs (a Class), 339 and 338 type-testing stubs (a type) and 85 VM stubs
  (null). Nothing else in the snapshot says one of them takes a receiver. The dispatch
  table holds only instance methods, but AOT keeps one Code for functions whose code
  matches, and 2 of its 2,563 targets on the clean fixture are owned by a static
  closure (0x2b5900 is a `return NULL;` that static functions, constructors and closures
  share). The 78 Code objects with a monomorphic entry, which only instance code has,
  are all owned by a Function on both fixtures.

  Lines printing `this` over every range whose owner is not a Function, string literals
  not counted, against main with #255: 84 in 23 ranges on the clean fixture and 15,207
  in 3,800 on the obf one, and on the seven appsweep apps 269 in 58
  (chat.fluffy.fluffychat), 164 in 34 (com.predidit.kazumi), 108 in 27
  (dev.labplus.app), 125 in 29 (io.github.petlyh.jsdict), 188 in 37
  (kzs.th000.tsdm_client), 172 in 31 (uk.me.amugofjava.anytime) and 67 in 24
  (xyz.deepdaikon.xeonjia). All of them are 0 now. On the clean fixture and six of the
  apps every changed body is `this` turned into `x1` and nothing else, since none of
  those ranges is a Dart function's code. On the obf fixture 3,804 bodies change: 3,520
  turn `this` into `a0` and nothing else, on 13,618 lines; 234 turn it into `x1`, on
  1,224; and 50 also change shape, 5,435 lines to 5,592, because a register can go
  stale where a name cannot, so reads off x1 are written into temps first. One VM stub
  on chat.fluffy.fluffychat does the same, 31 lines to 32. `tools/quality.py` on the
  clean fixture: bare-register lines 12,289 to 12,353, every other row and the line
  total identical. On the obf one: lines 183,990 to 184,147, bare-register lines 11,929
  to 13,037, byte-offset fields 54,152 to 54,163, and `(...)`, goto, rawasm and labels
  identical.

  Nothing changes for a Function where the static bit does not calibrate, which is
  still read as every Function taking a receiver. That is the two 3.11.5 apps, where 1
  and 7 instance-kind witnesses carry bit 16, the bit both fixtures and the other five
  apps calibrate to, so no bit fits. There 13,780 of com.predidit.kazumi's 29,911 ranges
  a Function owns print `this`, 60,595 lines, and 16,108 of kzs.th000.tsdm_client's
  41,755, 67,745 lines. Bit 16 is set on the Function of 1,279 and 1,714 of those
  ranges, 5,353 and 7,720 lines, and on the seven binaries where it calibrates it means
  static. None of them is a closure, a static getter or a field initializer.
  Closes #259.

- **A data symbol that ends before its InstructionsTable is refused, not a crash.**
  `parse_instructions_table` read the table out of the data symbol's bytes at the offset
  the snapshot header gives, `roundUp(Snapshot::length(), 64)` plus
  `instructions_table_rodata_offset`, then `length` entries after it, and checked neither
  against the symbol. The clean fixture with `_kDartIsolateSnapshotData`'s `st_size` cut
  from 1,142,672 to 938,140, three bytes of the file, still parses its header, and
  `verify` and `functions` exited 3 with `unpack_from requires a buffer of at least
  938272 bytes`, the wording for a bug in jadart. The four-word preamble and the
  `length * 8` bytes of entries are now bounded against the symbol before either is
  read, and a short one is a `TruncatedSnapshot`, exit 2, that names it:
  `_kDartIsolateSnapshotData: the symbol is 938140 bytes, and its snapshot header puts
  the InstructionsTable at 938240..938272, past the symbol's end.` A Dart 3.13 library
  is named by its `_kDartSnapshotData`, and a crafted table offset or `length` that runs
  past the symbol is refused by the same two checks. `info` reads only the header and
  still exits 0.

  The bound is exact. A symbol that ends where the table does, 1,003,824 bytes on the
  clean fixture and 11,490,928 on FluffyChat (3.13.0), verifies with the same gates and
  check counts as the whole one, and the clean fixture's `functions` output is byte for
  byte the same; a byte less is refused. On the two fixtures and the seven app-sweep
  libraries, 2.19.6 to 3.13.0, the table ends 138,752 to 949,280 bytes before the
  symbol does, and all nine load as before. AOTopsy refuses the 938,140 cut with exit 1,
  `instrtable: data too short for table at offset 938240 (need 938272, have 938140)`,
  without naming the symbol. Closes #256.

- **A store pins a live read of the same slot whichever way either one spells it.**
  `Lifter._pin_mem` decides may-alias on the selector: two accesses at one offset are one
  slot whenever their bases may be one object, which the lifter cannot know. A slot has
  two spellings, though, the name a recovered map gives it and the byte offset any other
  base prints, and the rule compared the spellings, so a read through one stayed live
  across a store through the other. `InputMismatchException.` printed
  `this.field_0x1c = x2.field_0x20` after `this.offendingToken = ...`, a store to offset
  0x20 of a receiver x2 may be, and `divert` read `t7.field_0xc` after `t8.begin = ...`
  had written offset 0xc. `Lifter._covers` now spells every slot a write lands on both
  ways, by its offset and by each name the walk has printed at that offset, so the read
  is named before the store as it already was where both sides printed an offset. And a
  heap store no longer pins a read off THR or PP: those are the thread and the object
  pool, not Dart objects, and the obf fixture wrote `var t0 = THR.field_0x90;` in front
  of a constructor whose clean twin, storing through a name, did not.

  Measured against main over every range: 0 bodies change on the clean fixture and 1 on
  the obf one (that THR pin, one line fewer); 2, 1, 4, 4, 6, 5 and 6 on
  xeonjia (2.19.6), jsdict (3.3.4), labplus (3.5.4), anytime (3.6.2), kazumi and
  tsdm_client (3.11.5) and FluffyChat (3.13.0), 28 bodies in all and 18 lines more. 19
  of them name a value a same-offset store may overwrite, `pull` (the overscroll glow
  controller) and `divert` on most apps, or drop a frame slot that held one; 1,
  FluffyChat's `build`, prints one declaration nothing reads fewer; the other 8 only
  renumber, a pin whose name nothing then read. Where the store's base is an object the
  body just allocated the read could not in fact go stale, and the rule cannot see that
  for a name any more than it could for an offset. DESIGN 13.1 had measured this gap as
  one body on the clean fixture and none on the obf one; on this main it is 0 and 1, and
  the 1 is the THR pin.

- **A Dart 3.13 library is refused for its epoch by every command, not for a symbol it
  never had.** Dart 3.13 writes one snapshot where every release before it wrote a vm
  and an isolate one, and exports it as `_kDartSnapshotData` and `_kDartSnapshotText`
  (DESIGN 3). `info` reached the header through the magic scan and named the unknown
  epoch. Every other command asked the container for `_kDartIsolateSnapshotData` by
  name and answered `no symbol '_kDartIsolateSnapshotData' in this ELF. If this is a
  Flutter app, the snapshot is in libapp.so, not here`, about the libapp.so itself. On
  FluffyChat's current F-Droid build (26.1 MB, Dart 3.13.0) that was 15 of the 16
  commands; all 16 now exit 2 with the one `UnknownEpoch` text, and `export` writes
  nothing.

  `snapshot.images` says which of the two layouts a container carries, and
  `load_instructions`, `recover_program`, `walk_isolate` and `tools/build_corpus.py`
  start from it. The symbols only locate the images; the grammar still comes from the
  version hash, so a renamed symbol cannot select a parse. A library exporting both
  layouts is refused rather than read one way. `info` keys the single snapshot
  `isolate` and reports its instructions symbol as the anchor, and the Frida, IDA,
  Ghidra and radare2 scripts name the anchor the file exports instead of a constant:
  a script that resolved `_kDartIsolateSnapshotInstructions` in a 3.13 library would
  find nothing. No output byte changes on a library from 3.12 or earlier: the 15
  command outputs, a hook script and the whole `export` tree of each fixture (328 and
  312 files) compare equal to main's.

  The refusal for a file with neither layout now says what is true of it. A stripped
  libapp.so is told a snapshot starts at the offset the magic is at and that the
  symbols are what is missing; only a file with no snapshot in it is still pointed at
  libapp.so. The 3.13 epoch itself is #254. Closes #253.
- **A hand-written setter's name is no longer printed as its field's name.** The accessor
  channel added earlier in this release (#240) read every `get:` and `set:` Function
  whose body was one access off x1 or x2, and named that slot after the Function. That
  is right for an implicit accessor and wrong for a hand-written one: Dart forbids a
  field and a setter of one name in one class, so `set capacity` stores into
  `_capacity`. 56 of the 61 offsets it named on the clean fixture came from hand-written
  setters, and 263 printed lines carried one of those names: `this.capacity = x2;` inside
  `_Channel.set:capacity`, `this.ellipsis` and `this.locale` in `TextPainter` for
  `_ellipsis` and `_locale`, 269 names in all, 43 distinct (`alignment` 33,
  `textDirection` 27, `devicePixelRatio` 25). Its validation agreed 40 times out of 40,
  and all 40 were implicit accessors, so it never met a case that was wrong. The store
  rule did not ask what the base held either, so `RenderAnimatedSize.set:reverseDuration`,
  which stores into the controller it loads, named the receiver's offset 44, and the
  channel refused itself on all six real apps measured for #240 and named nothing there.
  It now reads only `kImplicitGetter` and `kImplicitSetter`, takes the offset from the
  Field the accessor's `data` points at, and checks the body against it from the entry
  convention; see Added.

  `tools/quality.py`'s byte-offset field row goes 53,296 to 53,511 on the clean fixture
  (28.8% to 28.9%), the honest number: 263 lines lose a name and one gains one
  (`_ConstantTickerModeDataListenable.value`, whose getter is more than the load), in 124
  bodies, every one a one-for-one substitution, and the allocation channel names 18 lines
  fewer because those names reached it through the field map. 262 export lines change on
  the clean fixture (261 lose a name, 1 gains one) and none on the obf one, whose
  `field` row stays 54,970; the line total, `regline`, `ellipsis`, `goto`, `rawasm` and
  `label` are identical on both, `tools/pbfuzz.py --census` reads as on main (2,086
  wrong reads, 0 stale records) and `tools/cfgcheck.py` reports 0 violations on either.
  On the six real apps the channel no longer refuses
  itself and names 6 to 12 offsets each: 13, 40, 126, 348, 495 and 668 printed lines
  gain a name (xeonjia, jsdict, labplus, anytime, kazumi, tsdm_client), mostly `Color`'s
  `r`, `g` and `b` and `Tween.end`, every one a substitution and none withdrawn. #258.

- **A displacement below the base is not a negative field offset.** A pre-indexed access
  kept the heap-object tag bias and came out as `t3.field_0x-3`, which is not a field and
  not an address a reader can use: `.field_0xN` says offset N of the object the base
  points at, and no object has one at -3. 236 lines of the clean export and 2 of the obf
  one, from 511 accesses over 60 of the 2,082 clean ranges that use one at all,
  nearly all of them `_quickCopy`'s backward copy loop at 0x1aace0 (`ldr x16, [x1, #-8]!`,
  at -2, -4, -8 and -16) plus a walk off one saved interior pointer from -64 to -176.
  `Lifter._frame_read` was written to avoid exactly this and its docstring says so, but
  nothing applied the rule to a base that is not a frame register. The other tools move
  the negative part into the base or refuse to spell it. Ghidra composes the same default
  name, `field_0x` plus hex, only past `if (ct->getSize() <= suboff || suboff < 0) throw
  LowlevelError("PTRSUB out of bounds into struct")` (`PrintC::opPtrsub`), and upstream of
  the printer `TypeStruct::isOffsetValid` answers false for a negative offset, so
  `RulePtrsubUndo` rewrites the PTRSUB back to an INT_ADD and the access prints as plain
  pointer arithmetic. Hex-Rays does this change's rewrite: a structure offset applied to a
  negative number "usually converts the whole (var-num) expression into the
  CONTAINING_RECORD macro". Binary Ninja cannot spell one, a structure member's offset
  being unsigned. So `_rebase` is `_frame_read`'s rule for every base: the displacement
  goes into the base expression and the offset stays a field offset, `(t4 - 8).field_0x1`,
  which is the same text the write-back prints on the next line. It folds the RAW
  displacement rather than the biased offset, so it is exact for a tagged and an untagged
  base alike and needs no representation bit; and the tag case does not overlap, so
  `ldur x0, [x1, #-1]` is still offset 0, the object header, `.tags`, which is 11,184 of
  the clean image's 11,695 negative displacements. Both exports lose every negative
  spelling, 236 lines to 0 and 2 to 0, and in the whole-image sweep 284 lines become 286
  on each fixture. The two added lines are #209's may-alias pin firing where it could not:
  `_pin_mem` takes the written selector with `_FIELD_LHS`, which `.field_0x-7` does not
  match, so a store below the base never froze a live read at the same offset through
  another base, and one of those reads is now named instead of re-read after the store.
  `tools/quality.py` reports the class 210 lines larger on each fixture for the same kind
  of reason, its `_FIELD_RE` cannot match a negative number either, so the byte-offset
  field symptom was understated rather than absent (clean 54,056 to 54,266, obf 54,831 to
  55,041); no other symptom moves. `pbfuzz --census` is unchanged on both fixtures, 2,086
  wrong reads and 0 stale records, and `irfuzz --corpus --runs 2001`, `--mem 15000` and
  `--cfgmem 6000` report 0 mismatches. None of those oracles can score this class:
  `corpus_cases` and `expr_cases` drop any operand containing `[`, and the memory
  generator draws only the displacements 7, 15, 23 and 31, so the gate for it is a test.
- **`tools/pbfuzz.py --cases` no longer scores a declined frame read as a disagreement.**
  The sweep reported 9 disagreements at 3,000 runs and every one of them was the harness's
  own. A spill to a frame slot is tracked in the slot map and printed as nothing, so the
  CPU runs `stur x1, [x29, #-8]` while the printed body's slot still holds the bytes the
  run started with, and the read #198 prints where a reload declines,
  `var t1 = (FP - 24).field_0x1;`, is the one line that reads one of each. Measured over
  the same corpus: 9 of the 2,429 scored runs printed a frame read and all 9 were called
  wrong, 2,411 printed none and none were. Keeping the three outcomes apart is the
  convention wherever this is done. Alive2 counts "incorrect transformations",
  "failed-to-prove transformations" and its own errors in three separate fields, and its
  `error()` adds "Couldn't prove the correctness of the transformation" without the
  unsound flag wherever an approximation reached the model, so a limit of the checker is
  never a defect of the subject. Csmith keeps its generated programs clear of the 191
  undefined and 52 unspecified behaviours of C99 rather than reading a diverging checksum
  on one as a miscompilation. `tools/irfuzz.py` draws the same line with two exception
  types and by leaving the registers a run writes unbound, so a bare one declines by
  itself. So both halves are modelled here: the spills of a register still holding the
  value the function came in with are replayed into the one memory image both sides start
  from, which leaves the declined reload SCORED rather than exempt, and everything else
  the machine wrote and the printed body printed no store for is taken from a unicorn
  write hook and read as a decline, which is where a spill of a computed value lands.
  `Declined` is a subclass of `Undecidable`, `Oracle.score` returns the four counts and
  `run` returns totals per class. Over the same 3,000 generated runs the sweep goes from
  2,429 scored, 2,420 clean and 9 disagreeing to 2,429 scored, 2,429 clean and 0
  disagreeing, the 571 unscored runs are reported as declines rather than as this
  harness's own limit, and 400 cases of the sweep are now gated so the next one of these
  cannot arrive as "10 instead of 9". At seed 9100 the same 3,000 runs go from 2,456
  scored, 2,449 clean and 7 disagreeing to 2,454 scored, 2,454 clean and 0 disagreeing:
  five of the seven are scored and agree, and the other two read a slot a later spill had
  overwritten with a value the machine computes, which no replay can anticipate, so they
  decline. No run that agreed before stopped being scored. The number moved because the
  scoring was wrong and not because the lifter changed: nothing under `jadart/` is
  touched, `tools/quality.py --json` and `jadart export` are byte-identical on both
  fixtures, and `pbfuzz --census` is unchanged at 2,086 wrong reads and 0 stale records
  on each.
- **A named field off an allocation still goes stale with the memory it reads.**
  `_READS_MEMORY` decides which tracked values an invalidation drops, and it matches the
  `field_0x` spelling plus `this.<name>`, the second alternative existing for exactly
  this reason: once a field has a name the read no longer spells `field_0x`. An
  allocation's result is a minted name, so there is no fixed spelling to match and
  `t7.<name>` is the same shape as `t7.someGetter`; which names are allocation bases is
  a fact about the body rather than about the text, so the ten invalidation sites ask
  the lifter (`Lifter._reads_mem`) and it consults that set. Without it `_pin_call`
  stopped seeing two values on the clean fixture and both were read after a call that
  could have written them. Free where nothing was allocated, which is most functions.

- **A flag-setting ALU op prints the value it wrote.** `subs x0, x1, x2` printed as arm64
  where `sub x0, x1, x2` prints `x1 - x2`, the only difference being the flag suffix, and
  the register it wrote then read as nothing: 262 raw lines on the clean fixture, 131
  `subs`, 103 `ands` and 28 `adds`. The flags and the value are two definitions of one
  instruction and only the flags were modelled. Every other tool splits them. Ghidra
  translates one instruction to a sequence of p-code operations each of which writes at
  most one varnode, so the register result is its own operation and the flag bits are
  theirs. Binary Ninja lifts the value as the ordinary definition and puts the flag IL
  beside it, only where a consumer reads it. LLVM's AArch64 `SUBSWrr` writes its GPR and
  carries `implicit-def $nzcv`, and the selector emits `$wzr = SUBSWrr` where the value
  is unused, which is what `cmp` is. So the value is taken from the plain twin
  (`_FLAG_VALUE`) and the flags stay with `_note_flags`; writing the zero register is that
  same `cmp` form written out, and `State.set` already drops it. On the clean fixture raw
  arm64 lines go 1,553 to 1,291 with `subs`, `ands` and `adds` gone from the histogram
  entirely, lines carrying a bare machine register 20,015 to 19,449, 254 lines off the
  output, and the #198 wrong-reload residual 2,089 to 2,086. The obf fixture moves by the
  same amounts.
- **A select reads the comparison the one block that reaches it left.** `_flag_cond`
  declined wherever the flags were set in another block, which was 102 of its 106 declines
  on the clean fixture, and 78 `csel` lines printed as arm64 while the same select beside
  its own `cmp` rendered exactly. The other tools keep this fact in state rather than per
  block: VEX holds the last flag-setting op and its operands in guest state (`CC_OP`,
  `CC_DEP1`, `CC_DEP2`) and computes the condition where it is READ, so it crosses an edge
  like any value; Hex-Rays makes the condition its own microinstruction over the two
  comparands; Binary Ninja resolves a flag use where the flags were set by one instruction
  that reaches it. `self._flags` already is such a thunk, so what was missing is the edge.
  It is taken only where the block has ONE predecessor, the one case with nothing to meet,
  and the values are re-read from the arriving state rather than carried as the text the
  predecessor captured, since that text can name a temp declared in a block `structure`
  printed elsewhere (#237). A comparison that overwrote an operand it compared is declined
  instead of re-read, because only the captured text has the old value there (#116). Three
  more selects render, raw arm64 1,291 to 1,288, and the census does not move. The ceiling
  is in the measurement rather than in an argument: of the 99 that still decline, 48 are
  joins, whose two ways in would have to agree before anything could be spelled, 13 had
  their comparison dropped before the edge and 4 are blocks nothing reaches.
- **The generated corpus can draw a flag-setting ALU op.** No gate in this repo could
  see the value above. One of those ops sits next to the branch that reads it, and a
  branch ends a straight-line run, so `tools/irfuzz.py`'s `expr_cases` draws 5 runs
  containing one out of 6,623 over the whole clean fixture and the default sweep reaches
  none of them, which is the shape #235 calls the real defect. The four register forms
  and two immediate forms are drawn now under `--flags`, in a pool of their own and as a
  pass of its own in the standard sweep, because every named case in the suite is a
  (seed, index) coordinate into a generator stream and widening the shared pool would
  move all of them (#230). On the generated graphs the oracle goes from 300 register
  results run against a CPU to 17,800, and from 127,350 printed expressions to 246,750,
  with no disagreement on any seed. `bic` and `bics` join the value-preserving set with
  them, since `xN & ~xM` is the operation exactly and leaving `bic` out would say the
  suffix mattered to the arithmetic.
- **A loop falls out to a block some run can enter.** A natural loop is the header plus
  the blocks it DOMINATES that reach a latch without passing the header, and `loop_nodes`
  asked the dominance half of its latches and only the reaching half of the body. A block
  no path from the entry reaches is dominated by nothing, so it answers the reaching half
  and no more: the backward walk took one in, `loop_exit` counted its edge out of the node
  set as a vote for where the loop goes, and with the votes tied the lowest address won,
  so the structurer printed a block no run enters as the one the loop falls out to, and
  the state the code after the loop is spelled from carried that block's writes. LLVM says
  the same from the other end, that for a block the entry cannot reach the concept of a
  loop is undefined, since dominance is. Hex-Rays
  (`mba_t::remove_empty_and_unreachable_blocks`) and Ghidra (its "Eliminate unreachable
  code" option, on by default) get there by deleting the block, which this does not do,
  because a catch entry is such a block and the CFG does not model the exception edge
  (#57, #234). 980 of the clean fixture's 1,154 loops held one, in 621 ranges, and not one
  of them picked a different exit, so no line of either fixture moves and the clean export
  is byte-identical. `tools/irfuzz.py --cfg --nested` finds the ones that do, 2 in about
  36,000 generated graphs, where the exit state claimed `x2 = x9 + 27` and `x2 = x14 *
  x12` for a register the CPU leaves at the value it was called with. Where the pick does
  change, Tier 3 prints less: 6 of 4,000 generated graphs place 20 instructions fewer, all
  of them in blocks nothing reaches, which Tier 3 does not place at all
  (`structure(..., orphans=False)`) and only printed here because the bogus exit put them
  after the loop with no label and no note. Tier 2 asks for the orphans and still places
  every one of them: 0 of the same 4,000 graphs place fewer with `orphans=True`. The
  lifter's `_back_loop` keeps such a predecessor deliberately, because there the question
  is what the loop MAY write and a handler with no edge in has to count; where the loop
  GOES is a claim, and the two now differ on purpose.
- **A section nothing reaches hands no state to a block that has another way in.**
  `structure` places a block no edge leads into, and the code after a trap or a call that
  cannot return, as its own labelled section, for the same reason: an exception edge may
  reach it. The section FALLS THROUGH into whatever the tree put below it, and `_reenter`
  stated the rule for a section that does not fall through only, so where the block below
  had other ways in it read what the section wrote on a path none of them takes. That is
  what a goto-join's own meet (`_join_kill`) exists to prevent, and it could not see this
  one: the narrowing it makes from the join's dominator cannot hold a block the entry does
  not reach. The guard is `_reenter` itself, asked on arrival.

  It asks TWO things, and the first attempt asked only one. A region nothing reaches is
  still a region, so a join inside one, every way into which is inside it too, has nothing
  to meet with: asking only where the state came from wiped such a join in `resolve`
  (`.text+0x1753f0`) on both fixtures, where both paths carry `x9 + 27` and the store
  printed it, and left `x8.field_0x1 = x2;`, a bare register no line of that body binds,
  for a value the output had. Every firing the naive version had on either fixture was
  that case. So the guard also asks for a predecessor the entry CAN reach, the one way in
  the arriving state cannot speak for, and then it fires nowhere on either fixture and
  nowhere in 8,000 generated graphs: no `tools/quality.py` symptom moves, the clean export
  is byte-identical, and `pbfuzz --census` is unchanged. The shape is neither fixture's
  and the generator does not draw it, so the gate for it is a test, which fails both
  without the guard and with the naive one.

  And `_reenter` hands the state to the block it is entering now. It replaced the register
  map and left `State.src` naming the block it had just disowned, which was enough while
  it only ran where nothing fell through and the block was lifted straight after it; read
  on a live arrival, the stale source fired the guard a second time inside `_render_loop`,
  after the loop had bound its carried registers to names, and that reset took the names
  with it. A counter's declaration and both of its write-backs left a loop, so the printed
  loop could not advance and the `sub x7, x7, #1` that drives it was nowhere in the body:
  a wrong answer rather than a vague one. The call site also makes the same `carried`
  exclusion the meet four lines below it makes, for the reason stated there, and hands
  `_join_write` the edge the walk arrived by, since a goto-join's phi record is about the
  EDGE and not the values: taking it from a state the guard has just replaced left
  `_join_wrote` short of a predecessor, so no join could bind its name on every way in and
  the register read bare there, which is #123 by another road.

  Widening the meet instead, so that a join forgets whatever an unreachable ancestor
  writes whichever way the walk came in, costs 1,488 bare-register lines on the clean
  fixture and 1,643 on obf and fixes nothing this does not. Closes #237.
- **A release build names its runtime stubs.** Every stub-aware rule in the lifter keys
  off an `_iso_stub_<Base>Stub` name: `_classify_stub` decides whether a `bl` is a
  throw, an allocation or machinery to drop, `_noreturn` whether a path ends there, and
  `_pin_call` whether the call gives every register back. A default `flutter build apk
  --release` gives it none, because a stub's `Code` is owned by no `Function` and the
  .so carries no symbol table, so both fixtures carried 0 stub names and the whole
  taxonomy was dead code on the build a user actually has. 16,438 of the clean image's
  34,979 direct call sites (47.0%) are calls to a stub, and six of those targets end in
  `blr x30; brk #0` and cannot return, yet printed as `sub_0x2d5d00(...)`, an ordinary
  Dart call that does. The name now comes from the snapshot's own object-store roots,
  where the isolate's `ObjectStore` fields are serialised in declaration order and the
  tail of that run is the stubs: 76 named on each fixture, from a table
  `tools/gen_objstore.py` expands out of each release's `object_store.h` (ten distinct
  root runs over the eighteen registered epochs). The table is checked against the
  binary on every parse, all 244 of 244 roots agreeing on the fixtures about which are
  `Code`, and nothing is named when they do not: naming a stub after its neighbour would
  be worse than leaving it `sub_0x...`. Tier 3 output changes on every build. On the
  clean image, `(...)` calls go from 9,196 to 5,139, lines from 188,930 to 184,380,
  byte-offset fields from 55,572 to 55,181, bare-register lines from 20,460 to 20,618,
  and `sub_0x2d5d00(...)` now prints as `throw NullCastError();`. The obf fixture moves
  by the same amounts. Tiers 1 and 2 gain the name in their listings, 1,126 lines of the
  clean disasm sample and 1,198 of the obf one, each a `bl` that gained a `; ->
  _iso_stub_...Stub` note and nothing else. `jadart functions` gains a fifth name
  origin, `roots`, kept apart from `snapshot`, `symtab` and `signature` because it is a
  position read out of this binary interpreted through a per-release table; under it the
  stack-overflow stub is the most-called range in the clean image, 5,093 callers. Half
  of #234; the entry below is the other half, and the two go together because a call
  that cannot return is only visible as one once the stub is named.
- **A stub that hands a value back is a call, not machinery to drop.** `_classify_stub`
  grouped the stubs that return a value in x0 (`InitLate*`, `Await`, `InitAsync`,
  `CloneContext`) with the stack-check, write-barrier and type-test stubs, which give
  every register back and are dropped. Dropping a call that returns something left the
  stale x0 standing in for the value: a lazy-init getter whose `if` arm called
  `InitLateFinalInstanceField` came out as `return x0;`, a whole body replaced by a bare
  register, thirteen times on the clean fixture once stub naming started working. They
  render as the calls they are now, `var t0 = InitLateFinalInstanceField(...);`, which
  is what `_rv_call` already assumed about them (#127). This was reachable before this
  change on a dwarf build with a symbol table, where the stubs were named.
- **A call that cannot return no longer falls through.** `build_cfg` ended a block at a
  terminator, at a trap mnemonic (#57) or at an address `exits` named, and a `bl` is
  none of those, so a call to a stub that throws kept its fall-through edge and the
  structurer rendered a path the machine never takes. `FocusTraversalPolicy.next` is the
  shape: three one-instruction blocks, each a `bl` to the null-cast-error stub, where
  the last printed `throw NullCastError(); goto L_0x12c928;`, a jump out of a throw, and
  the two `if`s above it lost their else arms to the edge. The same edge fed joins, so a
  phi met a value from a path that never arrives: 1,224 statements on the clean fixture
  printed under a `throw`. The lift now hands `build_cfg` the addresses nothing runs
  past (`expr._path_ends`) and those blocks end with no successor, as a trap's does; a
  block that ends a path also reports that it does not fall through, so an `if` arm that
  throws contributes nothing to the join. The code that was reached only through the old
  edge is still placed, as its own labelled section, the way the code after a trap is:
  angr drops such blocks after removing the edge, and Ghidra and Hex-Rays eliminate
  them, which is why both document a callee wrongly marked as non-returning hiding real
  source. Measured instead of argued: over the 16,382 ranges of the two fixtures not one
  instruction the structurer placed before stopped being placed, and `cfgcheck` reports
  0 edge violations and 0 dropped blocks on both. On the clean image this takes
  statements under a `throw` to 0, `goto`s from 6,830 to 5,493 and the functions
  emitting one from 1,649 to 1,414 (20.1% to 17.3%), lines with a bare machine register
  from 20,460 to 20,015, byte-offset fields from 55,572 to 54,069, and 3,451 lines off
  the output; the obf fixture moves by the same amounts. Tier 2 is untouched, and its
  export of the clean fixture is byte-identical. `tools/pbfuzz.py`'s census gains a
  `dead` counter for a statement under a `throw`, which has to be 0. Closes #234.
- **A spill name can be hoisted, so nothing reads a declaration that has closed.**
  `State.set` mints a name when a value is too long to inline, and it was the one
  minting site outside `Lifter._mint`, which #204 moved the other thirteen into so that
  a declaration could be lifted to the top of the body and the assignment left where the
  value is. A name the hoist does not know about cannot be moved, so a spill declared
  inside an `if` arm and read after the arm closed had no way to be fixed: five such
  reads shipped on the clean fixture, the residual #205 left. Those names are shared
  with the lifter now, and the count is 0. One read remains of a name no line binds at
  all, in one range of each fixture, where a walk the lifter discarded minted it and the
  walk that shipped did not; `_lift_function` declares it at the top, which everywhere
  else in that file means a value the lifter does not know.
- **A 32-bit destination says it cleared the top half.** arm64 writes the w view of a
  register by clearing its top 32 bits, and `canon()` folds the w view onto the x view,
  so the lifter printed the same text for a 32-bit result as for a 64-bit one and the
  top half it kept was a value the machine does not have. DESIGN section 13 listed the
  fold as one of three latent correctness issues, 59,073 sites; 3,727 of the clean
  fixture's 457,622 instructions compute into a w register. A 32-bit result now prints
  `.toUnsigned(32)`, which pairs with the `.toSigned(32)` an `asr` on a w register
  already printed, and that spelling says the register's width rather than a mask the
  program asked for. Two rules keep it off the rest of the output: reading the w view of
  a register takes the low 32 bits, so a consumer is handed the value as it was before
  the truncation and truncates its own result instead, which leaves one
  `.toUnsigned(32)` at the end of a chain of 32-bit operations rather than one on every
  step; and a conservative bound on each value (`V.bits`) leaves alone a result that
  provably has no bit above 31, a mask that small, a literal, a 32-bit shift right, or a
  sum of two bytes. 638 truncations reach the clean export, and not one
  `tools/quality.py` symptom moves on either fixture: the same 185,479 lines, 20,015
  bare-register lines and 54,069 byte-offset fields.
  `tools/irfuzz.py` no longer excludes w operands, which is what puts the class under a
  gate at all, and its evaluator understands both conversions: without them 3,500 of the
  clean fixture's printed expressions decline instead of being checked and nothing is
  reported, where it now checks 255,731 of them against 250,770 on main and finds no
  disagreement with the CPU in 2,002 runs on either fixture, where main has 32 and 30.
  Closes #235.

## 1.3.0 - 2026-10-29

Upgrading from 1.2.0. The command set, the options and `--json`'s `format_version` are
unchanged, and the JSON shape only gains fields, but some values a script may hold on to
are different now:

- Every name and every literal prints ESCAPED. A function, class, field or library name,
  an ELF symbol, a `--sigs` name and a string literal spell a C1 control, a format or bidi
  character, a zero width space and a character past the BMP as `\xNN`, `\uNNNN` or
  `\UNNNNNNNN`, and a `"` inside a quoted literal as `\"`. `strings -g`, `libraries -g`
  and `xrefs string` read a pattern as typed or as printed, so either spelling matches.
- A name longer than 200 characters as printed ends in `\... (N chars)`, N its real
  length, everywhere it prints, `jadart.program()` included. `symbols -j` cuts `name`,
  `owner` and `library` and says so in a `cut` dict, `qualified` stays whole, and
  `strings.txt` still prints each string once and whole. A name past 200 characters is not
  signable.
- `constants` quotes a list's string elements, where it printed them bare and
  comma-joined, and a slot reaching a list it has already printed says `same as 0x...`,
  `same_as` in `--json`.
- `export` writes nothing over anything. A library or asset whose path another took
  already, which obfuscation and a case-insensitive filesystem make ordinary, gets a `~N`
  before its extension: on a Mac the obfuscated fixture's export listed 307 libraries and
  held 208, and holds 307 now. A failure names the side it came from, the archive or the
  output directory.
- Three exits moved off 3, which means a bug in jadart. `signatures -o` into a missing
  directory, a directory it may not write or a path under a file raises `InputError`,
  exit 2, naming the path; an `export` path collision is resolved rather than fatal; and
  a function nested too deeply to structure prints its instructions under a comment where
  `export -t 2`, `decompile` and `lift` raised RecursionError.
- Three inputs are refused where they were parsed, each an exit 2. A features string past
  4096 bytes, a stripped binary whose snapshot magic is at three or more file offsets,
  since a library holds two, and an ELF or Mach-O whose name and table reads come to more
  than the file holds, a `ContainerError`.
- `xrefs` reports the matching entries no code loads directly again, as a count in the
  text output and under `"unloaded"` in `-j`, where 1.2.0 dropped them without a word. A
  pattern only such entries match lists them, says so and exits 0 as 1.1.0 did, and its
  `-j` is `"ok": true` with `"count": 0` where 1.2.0 gave `"ok": false`. `--class` is
  unchanged and reports no `"unloaded"`.
- A branch into the part of a function the 4,000-instruction cut left out prints a
  `goto` to that address with a comment saying it is past the cut, where it printed
  `goto sub_0x..`, which names another function.
- The decompiled body reads differently nearly everywhere, which is most of this release.
  New spellings a script may meet: `.field1_0x8` and `.field2_0x8` for a one or two byte
  access and `.field16_0x8` for a sixteen byte one, `(FP - 32).field_0x1` for a frame read
  the walk cannot answer, `tN` names for a loop-carried or join value, `// xN holds ...`
  on a raw line, `.toSigned(n)` for a bit field, and `(...)` where a call's arguments are
  not reconstructed. Tier 2 and tier 3 text is a reading of the code, not a stable format.

### Added

- **`tools/pbfuzz.py --census`, a gate for #196's class that needs no emulator.** A reload
  that spells a register the slot did not hold, and a record spelled on a path that
  superseded it, are both properties of the printed body and the instruction list, so this
  runs wherever capstone does, which is every pull request. That matters because nothing
  automated looked at this class before, in either direction: `irfuzz` generates no
  x29-relative frame slot, and `pbfuzz`'s fuzzing half scores any store resting on a
  written register as undecidable. #197 shipped 2,023 stale spellings past four green CI
  jobs, a clean suite and five CPU-verified shapes.

  It reads every range of a real image (`image.all_ranges`, 8,194 on the clean fixture and
  8,188 on the obf one, not the 6,849 and 238 that `fr.functions` gives), forks its
  bookkeeping where the lifter forks `State`, and scores only the last walk of each range
  because `lift_function` walks up to three times. Five earlier measurements of this class
  were wrong for want of one of those, so the census carries them rather than a scratch
  script. On `4623d71`: 8,606 records spelled, 0 stale, and 3,427 reads that name a
  different value than the slot held, of which 2,608 are ACTIONABLE (the slot held a
  register or an expression that was still available) and 819 are names out of their
  declaration's scope, which cannot be spelled at all.

  That split is the point rather than bookkeeping. Naming a spill earlier moves reads from
  the first number into the second without the reader gaining anything, so the test
  asserts
  both: the stale count is zero, which has no acceptable non-zero value; the actionable
  count has not risen above 2,608; and the total has not risen above 3,427. It then puts
  #197's bug back, both halves of it, and checks the census still reports it: a fill that
  no longer supersedes gives 20, records shared across arms give 561.

- **`tools/pbfuzz.py`, a differential oracle for the printed body where a register write
  is printed.** The existing oracles could not reach that case: `irfuzz._exec_one` raises
  on a line printed raw, so the case is dropped, and `irfuzz._mem_expr` maps
  `x20.field_0xN` to a fixed slot key, so a `_bump` that advances the base still reads the
  old slot. Those two are how the printed body assigns a register, and a printed register
  write is the precondition for the staleness #187 was opened for, so that class had never
  been measured. The new oracle generates straight-line runs mixing self-referential
  writes, write-back bases, raw lines and spill/reload round trips through an x29 frame
  slot, then interprets the printed body against a real CPU: a raw line is executed on the
  CPU against the body's own state with its `// x1 holds x1 + 8` note bound first, and
  memory is a real array, so a moved base reads where it now points. A store is scored
  only where every register in its text is an argument the run never writes or one the
  printed body has already assigned, because a bare register can be the lifter declining
  and FINDINGS.md records that the two are not distinguishable from the output. Clean:
  8,000 runs, 7,998 scored, 0 disagreements over seeds 1 to 16 and 12 environments each.
  Teeth over seeds 1 to 8 of the same set: `_pin` returning nothing makes 653 of 3,998
  scored runs disagree, where main has 0 of 4,000. Needs unicorn, as `irfuzz` does, and is
  not part of `check.sh`.


### Changed

- **The self-referential half of #187 is measured, and it is not a defect.** A register
  in the output means the value the function came in with until a printed statement
  assigns it, which is what `_verbatim`, `_phi_name`, the `_bump` invariant test and
  `tools/irfuzz.py` all take it to mean. A self-referential write prints no assignment, so
  `add x4, x4, #1` followed by a store prints `x4 + 1`, which is what the machine stored.
  The guard that keeps `x4 + 214 - x4` from being named apart is therefore a spelling
  choice, worth the declaration it does not mint, not a correctness guard. No output byte
  changes: this replaces a claim, not the renderer.
  `test_a_self_referential_write_keeps_the_spelling_that_cancels` said each named-first
  spelling was "correct in none" of 200 environments; that was scored by reading a bare
  register as the machine's current value rather than the printed body's, so it did not
  support the claim and is withdrawn. The assertions stand as spelling pins and
  `test_a_self_referential_write_is_right_under_printed_body_semantics` carries the
  measurement.

- **Declarations nothing reads, bound by a phi, are dropped.** `_phi` and `_render_loop`
  bind a name at a join or a loop header whenever the paths disagree about a register,
  before the body is printed and so before it is known whether the result is read. Where
  nothing reads it, the declaration and the writes to it on each arm say nothing, and a
  loop that carried six argument registers for a call that then declined to `(...)` left
  a dozen such lines. They are now dropped, together, declaration and every assignment;
  a phi stays whole where dropping it would leave an if-arm or a loop body holding
  nothing else (the one line that says the arm ran, as a dead slot name is kept), and
  where an assignment makes a call, the call being a side effect. Dropping a dead name
  can leave the value it was copied from read once, which then folds into its use, so a
  few lines read tighter too (`var t = this.field_0xc; ... t.field_0xc` becomes
  `this.field_0xc.field_0xc`). Tier 3 exports lose dead lines in 340 functions on the
  clean fixture, 223 on 2.19.6, 334 on 3.4.4 and 343 on 3.10.9, and none on obf; every
  change is a line removal or that fold, no live value moves, and no block is left
  empty. Closes #169.


### Fixed

- **A loop asked what every ANCESTOR of its header writes, and forgot the answer.**
  `_loop_nodes` closes backward over the header's predecessors without stopping at the
  header, so it returns every ancestor of it: on the clean fixture, 20,211 blocks across
  the 833 loops it is asked about where the natural body is 8,975, and 9,781 of the extra
  ones run BEFORE the loop. #129 called the inflation conservative. It is not: what the
  loop WRITES decides what is forgotten after it, a forgotten register prints as its own
  bare name, and a bare name reads as the value the function came in with, so a register
  the loop never touched came out holding the entry value where the machine has what the
  line before the loop computed. That is #206's class, reached by counting a pre-loop
  write as the loop's. The three questions asked of that set, what the loop writes, what
  it carries, and whether a break leaves it, now ask the natural body off the back edges,
  which is also what the field means by a loop: LLVM's is the maximal strongly connected
  set whose every entering edge reaches the header, and Ghidra's `LoopBody` marks the same
  one by Tarjan's method. 723 statements that ended in a bare register are gone, 8,872
  lines change on each fixture and the image is 394 shorter, `regline` falls 26,432 to
  26,365 and quality's bare-register lines 20,540 to 20,460, `sole` 1,398 to 1,397, and
  every census counter that must be zero is. The two things a trip can make stale are now
  written out above the loop, which the inflation was doing by accident through the
  carried name: a value whose text names a register the loop writes, and one that reads
  memory a trip stores to. That is `_pin` and `_pin_mem`'s argument at the region, asked
  over `_trip_body` so that a stack check's slow path, which gives back every register it
  is handed, pins nothing (#228).

- **The memory oracle drew its corpus from the lifter it was testing.** `--cfgmem` took
  the programs it generates and the per-trial register seeds from one `random.Random`, and
  how many trials a case runs is decided by the lifter, which breaks out of them on a
  mismatch and on an undecidable text. An ablation INSIDE the lifter therefore changed
  which programs came after it: 407 joins and 26 gotos clean against 414 and 30 with the
  heap meet switched off, over the same 400 graphs at the same seed. Two trees could not
  be compared on the result, and the two ablation gates that hang on a single case in
  hundreds read as blind the moment anything moved. The trials now draw from a generator
  of their own, as `run_cfg`'s have always done, and `run_mem` with them. With the corpus
  holding still, a gate can name the ONE case it is about rather than a count and a seed:
  the heap-meet gate asks case 135 of seed 1 and the loop write-back gate case 1048 of
  seed 7, both of them checked for being interpreted at all so that a case gone
  undecidable fails loudly instead of passing as a clean run (#230).

- **A store through a base the loop wrote names it unknown.** After the loop the machine
  holds what the last trip put in that register, while the register's own name says the
  value the function came in with, so the store wrote a field of the wrong object. It now
  goes through a name with no initialiser, which is #206's rule at the other map and
  #216's at the other end of the same argument. 39 stores on each fixture, 274 lines
  changed, and every census counter holds, `sole` at 1,398 and `wrong` at 2,579 among
  them. Two cases are deliberately not this and the test holds them: a register only a
  CALL inside the loop clobbered, which is #216's class and whose inclusion renames the
  base of every store after a loop that calls, and a register written BEFORE the loop,
  which holds what that line put there. The second needs the marking to ask the blocks the
  header dominates rather than `_loop_nodes`, which returns every ancestor of the header
  and so counts pre-loop writes as the loop's; that set is added for this one reader
  rather than changing what `written` and `carried` are computed over, which is #228
  (#208).

- **An access narrower than a word says how many bytes it moved.** A byte-offset spelling
  said nothing about the width, so `strb w0` printed the same text as `str x0` and a
  reader could not tell a byte store from a word store: the store side overstated and the
  load side understated. One and two bytes now say so, `.field1_0x8` and `.field2_0x8`, on
  both sides, and a sign-extending load carries the shift pair that says the sign, which
  the width alone does not; the ordinary load path printed neither before, so `ldrsb x0`
  read as the whole eight bytes unextended. FOUR keeps the plain spelling, because this
  target compresses pointers: 17,789 of the 20,941 four-byte loads on the clean build are
  followed by `add xN, xN, x28, lsl #32`, the decompression, so a four-byte read is what a
  reference field read looks like and the lifter prints the pointer it becomes. Marking
  those would decorate the most common read in the output with the width of a
  representation rather than of a value. In `_name_blind` the unsigned mask goes, since
  the spelling now says the width and `((FP - 8).field_0x1 & 0xffff)` said it twice.
  `_covers` gained the narrow spellings, so a write of one width still pins a live read of
  the same bytes under another: 96 four-byte stores on the clean build pin something, and
  without that they would stop. 491 lines change on the clean fixture, 10 more in all, and
  every census counter holds (#221).

- **A store through a base the join lost names it unknown.** The two arms left different
  values in the register, so `x2.field_0xc = x1;` claimed the object the function came in
  with while the machine has one of the two others, and the store wrote a field of the
  wrong object. It now goes through a name with no initialiser, `var tN;`, which says the
  lifter does not know what this points at: #206's rule at the other map, and #216's at
  the other end of the same argument, that a fallback must not borrow a name that already
  means something. 17 stores in 11 ranges of each fixture, `regline` 26,431 to 26,411, and
  every other census counter unchanged, `sole` at 1,398 among them. The issue's own
  measurement is 147 such stores over all 8,194 ranges; the other 130 come from a loop
  exit, where naming them costs 152 more blocks holding nothing but a declaration nothing
  reads and contradicts thirteen loop-reload expectations, so that half is measured and
  written up on the issue rather than shipped (#208).

- **A break out of two loops makes both of them carry the register.** `_render_loop`
  records an exit hazard for a register a break leaves holding something other than its
  own name, and `_lift_function` walks again with that register carried so the break names
  what it holds. Recorded against the innermost loop only, a break that leaves TWO loops
  named the register at the inner one and the outer one had still forgotten it, so the
  code after both read it bare, the name had no reader, and the walk dropped the carry and
  ran again without it: the second walk's fix came undone by the third. The hazard now
  goes to every loop the break leaves, which are the frames still on `_carrying` when the
  inner loop's own has been popped. On #176's own shape the store after both loops read a
  bare `x7` whose last write on one way in was an instruction the lifter models and does
  not print, so it read as the value the function came in with; it now reads a name bound
  to that write before the loops and assigned from x7 on each way out. No line of either
  fixture changes, the shape is not in them, and the test is the issue's listing (#176).

- **A goto backwards out of a loop leaves it.** `_loop_nodes` closes backward over every
  predecessor of the loop header, so it returns every ANCESTOR of the header: on the clean
  fixture that put blocks which run before the loop into all 6,131 of its loops, 70,789
  such blocks. Asked whether a goto leaves the loop, it answered no for a jump back to one
  of those, so the loop's carried names were not written back and the target read them
  holding what the previous trip left, which is the hazard #123 is about at the other kind
  of edge. 46 gotos on each fixture answered this wrongly, and the question now goes to
  `_back_loop`, the natural body, which was written for this issue and already had the
  dominance test. Six of 8,194 ranges change, 31 lines more on each fixture, 8 more
  carrying a bare register; the reads at those targets now name the value the goto left
  rather than one the loop had moved on from. `_loop_nodes` is unchanged where it is asked
  what the loop may WRITE, which wants an over-approximation, and where the blocks before
  the loop stand in for the ones between a store and the loop (#140); replacing it there
  was attempted again today and still fails `--cfgmem`, with the reason recorded on the
  issue. Every census counter holds, `undecl` 0 and `oos` 5, and 80 `--cfgmem` runs over
  40 seeds in both modes are clean, seed 9 among them, which is the seed that caught the
  previous attempt (#129).

- **Every name the body reads is bound somewhere in it.** `parsePartialNumber` read four
  names that no line declared or assigned anywhere in its 181 lines, six reads in all, so
  the output was not valid Dart and a reader had nothing to go on, which is worse than a
  name merely out of scope. A loop binds every carried register to a name and, once the
  body is walked, collapses the ones the body never assigned, substituting the entry value
  back through the body and the tail; a goto out of the loop is handed the state from
  INSIDE it, which still holds the name, and no substitution reaches that target's lines.
  `_carry_out` now counts such a register as escaped, the same way it counts one an exit
  writes back, so the loop keeps the name and the declaration stays. Only where the target
  has a single predecessor, since a join reads the register bare and a name kept for one
  of those would be a tautology. And loop-carried names are hoistable now, like every
  other name a join binds: #204 did that for `_mint` and left this site out, which is why
  its reads were counted and not fixed. Four undeclared names on each fixture to 0, and
  reads of a name whose declaration has closed from 28 in 11 ranges to 5 in 5.
  `pbfuzz.census` counts the first as `undecl` and the gate holds it at exactly zero: it
  is the one invariant here that is not a budget. 79 more lines on each fixture, 18 fewer
  carrying a bare register, and every other census counter unchanged (#205).

- **An access of sixteen bytes says so.** `.field_0x8` is eight bytes, and sixteen had no
  spelling at all, so `ldr q0` printed the eight-byte read of its low half and `str q0` an
  eight-byte write: a 16-byte copy came out character for character identical to an 8-byte
  one and named half the bytes it moved. 195 printed assignments on each fixture move
  sixteen bytes, 42 of them naming a bare q register, which the printed body never assigns
  and so reads as the value the function came in with. They now read and write
  `.field16_0x8`, a declined 16-byte reload names the read like any other, and all 198 of
  them carry a value. The width goes in the spelling because this output has no types to
  put it in: Ghidra gives a 128-bit register the type `undefined1 [16]` and slices it
  `._0_8_`, offset then size, and Hex-Rays gives it `_OWORD`, a type whose only known
  property is that it is sixteen bytes. Neither leaves the width unsaid. The bytes one
  write covers now have more than one spelling and no two of them contain each other, so
  `_pin_mem` matches every spelling of them (`_covers`); without that, three shapes in the
  new test read memory the write had already changed, and one of them, an eight-byte write
  to the top half of a live 16-byte read, is a staleness main could not represent at all.
  A narrower access through the floating-point file still declines rather than claim a
  width it cannot spell, and a narrower one in the general file is still the eight-byte
  read masked or extended. 0.65% more output, 1,223 lines on each fixture, almost all of
  it joins that now say which path a value came from instead of leaving a bare register to
  stand for both. Every census invariant unchanged: `wrong` 2,579, `name` 836, `oos` 28,
  `sole` 1,398, `empty`/`stale`/`unbalanced`/`twice`/`above` 0. A changed answer: every
  16-byte access, and the Smi note no longer offered for a write wider than a field
  (#209).

- **The low doubleword lane of a V register reads what dN holds.** `v0.d[0]` is the low 64
  bits of the register `d0` names, and the two were keyed apart, so the read found nothing
  under its own spelling and fell back to the bare operand. The printed body never assigns
  that, so it read as the value the function came in with: the isInfinite test Dart emits
  after a call that returns a double printed `if ((v0.d[0] & 0x7fffffffffffffff) !=
  0x7ff0000000000000)`, naming the entry v0 where the machine reads the double the call
  had just returned. 31 lines on each fixture, and every lane operand in both images is
  this one spelling, all 62 of them reads. Folded in `canon`, the one place, so a write to
  the lane lands on d0 too, which is what it overwrites (#134). `regline` 26,257 to 26,235
  on the clean build and 26,244 to 26,222 on the obfuscated one, one line shorter on each,
  and every other census counter unchanged. The same fold fixes the write side, which
  neither fixture holds: `mov v0.d[0], x3`, capstone's spelling for an insert into the low
  lane, wrote a key nothing reads and left d0 reading as the entry value with no printed
  assignment at all; `ins` and `fmov` of a lane print the instruction instead, and a raw
  line is itself a printed assignment (#187), so those were already consistent. A changed
  answer: those 31 lines per fixture.
  The 24 lines per fixture that still carry a bare q or v register are the other half of
  #209, a 16-byte value with no spelling, and are untouched (#209).

- **A frame read off SP says where it is in the frame the function was entered with.**
  `SP` in a read's text means SP AT that line, and the pushes and pops that move it print
  nothing, so `var t1 = SP.field_0x1; var t2 = SP.field_0x1;` stood for two addresses
  sixteen bytes apart and nothing in the output said SP had moved. The reads through FP
  were already rewritten into the coordinates of the frame FP started in (#165); this is
  the half that was left. `_frame_plan` now records SP's place in that frame at every
  access through it, and a declined reload spells its address against that place wherever
  it is known exactly, so one address has one spelling whatever SP does since. The place
  is recorded as the addressing mode sees it, BEFORE any write-back, because a
  post-indexed `ldp` reads sixteen bytes below where it leaves SP, which is the shape the
  issue opened with. Measured the same on both fixtures: 1,021 of 1,559 reads off SP
  anchor, and of 641 reads in 71 ranges whose text stood for more than one address, 574
  now say which. The 538 that decline are not a skipped analysis: the pass never places SP
  in its frame at all there, and running it in every function that READS through SP rather
  than only where something is stored through it anchors 0 more. A function with no
  prologue has nothing to anchor to, FP there being the caller's, and its reads are
  unchanged. A changed answer: every read off SP whose place is known now prints an offset
  from FP where it printed one from SP. `docs/usage.md` says what each spelling means
  (#207).

- **The rendered output's shape is gated, not only its per-symptom counts.** A count says
  how much and not what shape, and that is how #206 came within one review round of
  shipping 112 blocks rendered as `if (c) {` with `}` under it: two rounds verified its
  numbers and its composition, and neither looked at the text around the lines it changed.
  `cfgcheck` could not see it either, since it checks CFG edges and not rendered arms.
  `pbfuzz.census` now counts five invariants of the text itself and
  `test_no_frame_slot_record_outlives_the_path_that_made_it` holds four of them at exactly
  zero: blocks that hold nothing, functions whose braces do not balance under the scanner
  the drop passes use, a name the body declares twice, and a name read on a line above its
  declaration. The fifth, blocks whose only line is a declaration nothing reads, is a
  bound at 1,398, because `_drop_unread`'s guard trades an empty block for one of those on
  purpose. All five read the same on both fixtures. A sixth was measured and left out: a
  declaration whose text repeats one already used in the same function comes to 12,192 and
  cannot tell #207's defect from reading one field twice, and a number that cannot say
  which it is counting is not a gate (#210).

- **A call defines what it clobbers.** `State.forget` left a register holding its OWN bare
  name, and the printed body never assigns that, so it read as the value the function came
  in with. After a call that is whatever the callee left: `f(this); x1.field_0x8 = x2;`
  claimed the entry x2. The register's name was already taken, so reusing it as the
  definition was the bug. The call now DEFINES each volatile register it destroyed that
  liveness says is read again, with a fresh name and no initialiser, `var tN;`: a value the
  lifter does not know, which cannot be confused with an argument. Not the return
  registers, which `_result` names.

  **A changed answer, on every call site with a live volatile register.** Over all 8,194
  clean ranges and 8,188 obfuscated ones: lines 182,119 to 183,876 on the clean build and
  182,128 to 183,885 on the obfuscated one; lines carrying a bare machine register 26,633
  to 26,257 and 26,620 to 26,244; reads of a name whose declaration has closed unchanged
  at 28 in 11 on both, and blocks the rendering leaves empty still 0. The whole-image lift
  costs about 4% more, 16.68s to 17.47s, best of three in each of two runs alternating
  between the checkouts, and peak RSS does not move. All nine CPU oracle tests pass with
  the same scored population as main, to the expression: the generated bodies hold no
  calls, which is on `irfuzz`'s own list of what it cannot check, so this shape is one no
  oracle sees either way.

  This is what the field does rather than reuse the register's name. Ghidra emits an
  INDIRECT at a call, a placeholder for possible indirect effects used for SSA
  construction, whose output carries nothing through from before it; GCC's RTL SSA makes a
  clobber a definition in its own right, marking the register as holding an unknown value.
  It is also `_phi_name`'s own rule, always a fresh one and never the register.

  Printing the instruction raw instead was tried four ways first and each had a blocker,
  the decisive one being that `irfuzz._exec_one` scores a raw line as undecidable, so every
  converted line stopped being checked and the oracle lost the power to see a defect class.
  Defining the register keeps every line a statement, which is why this is the design.
  What it does not reach: a register clobbered inside a loop and read after it still prints
  the bare register, because the loop carries nothing for it. 74 of the new declarations
  per fixture, in 30 ranges, are read by nothing, which is `_drop_unread`'s pass order and
  not this change: its last call says why it stays restricted to `blind_named` (#176).

- **A raw line no longer crashes on a pinned name the hoist took.** `_verbatim` collects
  the names `_pin` wrote out into `raw_names` by matching each line as a declaration, and
  a name the hoist took is not one: it declares at the top of the body and assigns where
  the value is, `tN = ...;`, which the pattern does not match because it requires `var`.
  Matching unconditionally raised `AttributeError`, and an exception that escapes is exit
  3, a bug in Jadart rather than bad input. Nothing on either fixture hoists a name `_pin`
  writes out, so this shipped green with the hoist in; the first change that made
  `_verbatim` fire more often found it (#212, found working on #176).

- **A bare `q` or `v` register is counted.** `tools/quality.py`'s register pattern matched
  `w`, `x`, `d` and `s` only, so a line whose only register was `q0` or `v1` counted as
  carrying none, and `pbfuzz.census`'s `regline` inherited that because it uses that same
  pattern rather than a copy. The 1,169 declined 16-byte frame reads that still print
  their register were invisible to every number in the repo. 55 lines on the clean build
  and 55 on the obfuscated one are counted now; no output changes, the lifted lines are
  identical (#209).

- **A name is hoistable whichever site minted it.** Thirteen places allocated
  `t{tmpc}` themselves and then each decided for itself whether the name could be
  hoisted into scope. Only two could, `_phi` and `_name_blind`, so a name any other site
  minted and a later line read outside the block it was declared in was a read of
  something undeclared. `_mint` hands out every name now and owns the hoist split, the
  declaration going to the top of the body and the assignment staying where the value is,
  and `_lift_function` asks one set rather than two. Over all 8,194 clean ranges and
  8,188 obfuscated ones, **reads of a name whose declaration has closed go 164 in 115
  ranges to 28 in 11**, the same on both. 36 fewer lines carry a bare machine register as
  well, because a name in scope is a name the reader can be given. Output grows 167 lines
  for the declarations that moved, and one synthetic shape takes a third walk because the
  hoist decides on the lines as they will ship.

  What is left is in one pathological function and `_concatAll`: names minted by `_phi`
  and `_join_write`, which allocate outside `_mint` and declare elsewhere, plus the four
  that are declared nowhere at all (#205). Raising the hoist's iteration bound from 4 to
  12 changes none of them, so the residue is not a bound.

- **Liveness is asked about one register however the operand spells it.** `d0`, `s0`,
  `v0`, `q0`, `h0`, `b0` and `v0.16b` are one machine register, and `_regs` builds every
  liveness set calling them all `d0`. The STATE is keyed by `canon`, which keeps the view
  spellings apart on purpose so a value written under one is not read back under another
  (#114). The two are therefore different names for one register, and a caller holding a
  state key was asking about liveness with the wrong one. The bit table could not say so:
  an unknown name MINTED a bit, no liveness set held it, and the answer came back a
  confident "not live". That is how 1,169 frame reloads off the frame pointer, every one
  of them read again, came to be passed over (found reviewing #206). `_reg_mask` now maps
  through the identity the sets were built with, which makes all fifteen callers right
  rather than leaving each to remember which name to use.

  No output changes from that on its own: byte-identical over all 8,194 clean and 8,188
  obfuscated ranges. What it exposes is that `_pin_mem` can be right to name a value while
  the reader cannot use the name: `ldr q0` leaves `d0` holding the low half of a 16-byte
  read, which a field spelling cannot say, so the `ret` reading `d0` declines and the name
  goes unread. Its names are recorded in `raw_names` now, so the pass that drops what
  nothing reads takes them. **63 declarations nothing reads leave the output**, on each
  fixture.

- **A declined frame reload no longer reads as the value the function came in with.** A
  reload the walk cannot answer printed NOTHING and kept the load's own register. The
  printed body reads a register it never assigns as the incoming value, so

      ldur x3, [x29, #-8]        // a slot the walk lost
      stur x3, [x2, #7]

  printed `x2.field_0x8 = x3;`, which says the destination still holds the x3 the
  function was called with. It does not: the load happened. The reload now says the read
  it is, under a fresh name, which is `_phi_name`'s rule at the other end, always a fresh
  one and never the register:

      var t0 = (FP - 8).field_0x1;
      x2.field_0x8 = t0;

  The address is the base expression and `.field_0x1` is the read at it, which is the
  spelling the lifter already prints when that address is held in a register.
  `docs/usage.md` now says so, and says that FP and SP mean those registers at that line.

  **A changed answer, and a wide one.** `tools/quality.py` on the clean build: lines
  173,025 to 186,090, **lines carrying a bare machine register 33,797 to 20,678**, 19.5%
  of the output to 11.1%, byte-offset field lines 44,423 to 55,238, 25.7% to 29.7%, raw
  arm64 lines 1,553 either way and every other symptom unchanged to the line. Over the
  same ranges through `pbfuzz.census`, which lifts without a receiver, arity or field
  names: 171,119 lines to 182,015 and reads of a name out of its declaration's scope 171
  in 122 ranges to 164 in 115, on the obfuscated build too. Names nothing reads come out
  at 4,713 against 4,712, level: the pass that drops them runs once more for these names,
  after the passes that can delete a reader, and it now also keeps one that is all its
  block holds, which the two beside it already did. An `if` arm is the walk's to render,
  and taking its only line printed `if (c) {` with `}` under it, 112 times in 47 of those
  ranges, where main has none.
  `pbfuzz.census` counts those now and the gate holds them at zero.

  Where the slot held the load's own register the old output was right, 904 of that class
  on the clean build, and those are a named read now: still right at that line, and no
  longer spelled exactly like a reload that had given up.

  **What it does not do.** A read through the floating-point file declines unless it is
  exactly eight bytes, because that file has no convention for saying less where the
  general one has `_extended`: a 16-byte `q` or `v`, and a 4, 2 or 1-byte `s`, `h` or `b`.
  On the clean build that is 1,169 reads off the frame, all of them 16-byte, whose
  register is read again, so those still print it.

  And no record of what a slot held closes this class, which is what the attempts
  on #198 kept finding: once a path may have written the slot, neither the register nor a
  name for the register is what the load reads. Naming the value at the spill measured
  four fewer reads for 1.7% more output (#198).

- **A name is no longer read after its declaration has closed.** `_phi` declares its name
  at the level of the `if` it belongs to, which dominates the arms but not the reader:
  where that `if` is nested in an arm, the arm closes and the name is gone while a later
  line still reads it. The lifter printed

      while (true) {
        var t1 = x7;
        ...
      }
      L_0x24:
      x2.field_0x60 = t1;

  where `t1` is declared inside the loop and read at a goto target after it closes. A Dart
  parser rejects that and an agent reading the output resolves it to nothing. **1,488 such
  reads in 517 of 8,194 ranges** on the clean build and the same on obf, now 171 in 122.

  The declaration moves to the top of the body, joining the goto-join phis already
  declared there. The INITIALISER stays where it was, because it is the value from before
  that `if`, so `var t1 = x7;` inside the loop becomes `var t1;` at the top and `t1 = x7;`
  in place: the same assignment point and the same value. Definite assignment over a
  line-level CFG of the printed body finds no path reaching a hoisted read without passing
  its assignment, on either fixture.

  `_drop_dead_phis` also stops calling a block empty when it holds a nested one, which the
  hoist requires. That function keeps a dead phi whole rather than leave a block with
  nothing else, and the lines it counts are a block's DIRECT ones, so a parent whose body
  is one dead declaration plus an `if` looked bare. Invisible while a live declaration sat
  beside the dead one; the moment hoisting moved the live one away, 16 dead lines came back
  in 5 functions, 4 naming a bare machine register. The fix also drops **162 net lines in
  50 functions** that were already dead on main, every one a phi name nothing reads and
  none carrying a call, so lines naming a bare machine register go 33,836 to 33,797.

  What is left is two different things. Seventeen reads are of phi names, twelve of them
  minted by `_render_loop` and `_join_write`, which only `_phi` can act on today. The rest
  are call results and slot names whose declaration has closed in the same way, a class
  this does not reach because `_phi` is the only emission site consulting the decision.

  **A changed answer.** 88 files of the clean export differ. Two output changes beyond the
  declarations, both stated because an unstated one blocks: the 162 dead lines above, and
  **58 fewer `var tN = <call>;` lines**, because `_inline_single_use` folds a call into the
  next statement when that statement is its only reader and a hoisted `var tN;` was the
  line between. Both acceptance gates read as before (Tier A 11/11 and 9/9, Tier B 3/3),
  `cfgcheck` is clean on both fixtures, the export is byte-identical across two hash seeds,
  `pbfuzz --census` is unchanged at 2,608 actionable reads and 0 stale records, and the CPU
  oracles are unchanged at 0 mismatches. Lift 1.04x and export 1.02x against a baseline
  recorded from main on the same machine. One pinned assertion moves, and it was pinning
  the defect.

- **A reload of a dropped frame slot reads the value it held, not the load's own
  register.** `stale_on_write` drops a slot whose text names a register that is then
  reassigned (#173), and `_reload` fell back to spelling the LOAD'S OWN destination. That
  is right only where the slot held that very register, whose entry value the printed body
  still reads, so the reload round-trips; where it held anything else the fallback named a
  different value. `stur x6, [x29, #-8]; mov x6, x2; ldur x3, [x29, #-8]; stur x3, [x20, #7]`
  printed `x20.field_0x8 = x3;` for the x6 the machine stores, and now prints `= x6;`.

  Sound because the drop is about the MAP, not the output: the instruction that reassigned
  the register was FOLDED, so it printed no assignment and the printed body still reads
  that register as it did at the spill. The conditions that makes true are written at
  `State.dropped` and carried with it: nothing filled the slot, the key still names the
  same address, no write touched memory the text reads, and the printed body assigned none
  of the registers the text names. The record lives on the `State` so it forks with the
  arms and `_merge` intersects it, and it is killed by a FILL rather than by the slot
  leaving the map, because a store to a key already absent removes nothing.

  Across the 3.12.2 clean build the fallback misnamed **6,623 reads in 1,967 of 8,194
  functions**, now 2,129 in 545. The rest are slots lost to `_forget_frame` and `_merge`,
  which record nothing, and are #198. Nineteen shapes were scored against a real CPU over
  40 random register environments each: every one either agrees in 40 of 40 or declines,
  and none states a value. The four cases of
  `test_a_reload_of_a_dropped_slot_reads_the_value_it_held` carry the 0-of-60 against
  60-of-60 numbers, and it ends by putting the bug back.

  This is the second attempt. The first (#197) remembered the same thing on the Lifter and
  invalidated it nowhere, which printed 2,023 stale spellings on the clean build and was
  reverted in #200; #199 records the repros. What is different here is the kill condition,
  the scope, and that a region-level drop (`_stale_slots` at a loop exit) records only for
  keys whose text names no register a call in the region may have left holding something
  else.

  **A changed answer.** 180 files of the clean export differ. The size does not: 144,727
  lines to 144,728, with 3 fewer declarations. The obf export does not change, though that
  covers only 8,249 of its lifted lines and is not the evidence it looks like; measured
  over all 8,188 obf ranges the lifted output differs by about 8,000 lines with no
  staleness and no ordering residual. Both acceptance gates read as before (Tier A 11/11
  and 9/9, Tier B 3/3), `cfgcheck` is clean on both fixtures, and the export is
  byte-identical across two hash seeds.

- **A register expression is named before a move or a computed result reassigns a register
  it names.** The load pass below is the same hazard for the two other ways a register is
  reassigned: `add x3, x2, #0xad; add x2, x4, #1; stur x3, [..]` and the `mov x2, x4` form
  both printed `x20.field_0x8 = x2 + 173;`, reading the reassigned x2 where the machine
  stored the entry x2 plus 173. `_lift_block` now writes such a live expression out before
  any reassigning instruction, not only a load. What it leaves untouched is the still-open
  self-referential case, a store that reads a register set from its own earlier value and is
  right on main only by that stale read: a register live into a join (the phi machinery
  renames the arm write, keeping its pre-branch meaning, so a pin only adds a redundant phi
  temp); a write whose own result already names the register it sets, because a source holds
  a value that does (`sub x4, x7, x4`, right only by `x4 + 214 - x4` cancelling); a value a
  later self-referential store in the block reads; and a conditional select, which reads the
  flags to render. A differential against a real CPU (unicorn) that resolves each named
  value and reads the store in program order finds 0 regressions: over 69,116 straight-line
  runs, and a further 64,000 from a generator emphasising shifted operands, multiply-
  accumulate and self-referential writes, with about 2,031 fixes. The clean export changes
  about 9,000 lines, 265 of them named expressions and the rest the temp renumbering each
  ripples through its function; obf is unchanged and the raw-instruction line count does not
  move. Part of #187: a register reassigned self-referentially and the loop-invariant case
  #129 leaves are still read stale.

- **A register expression is named before a load reassigns a register it names.** The
  register map holds expressions, not results, and substitutes them into their uses later,
  which is sound only while the registers inside them still hold what they held. A load that
  reassigns one of those registers broke that: `add x3, x2, #0xad; ldur x2, [..]; stur x3,
  [..]` printed `x20.field_0x8 = x2 + 173;`, reading the reloaded x2, where the machine
  stored the entry x2 plus 173. This is the register-map twin of the frame-slot staleness
  #173 fixed, and the register half of #187; `_pin` already wrote such a value out before a
  base moves and before a raw line, and a load now does the same through `_name_stale_reg`.
  Only a load (an unrelated clobber), only a compound expression (a bare-register copy stays
  bare for the argument, phi and read-afresh rules), only the register map (a slot stays
  #173's), and only an expression every register of which still holds its bare self: one
  already stale from an untracked move or computed result is left alone, or naming it would
  freeze the wrong value and defeat the slot reload (#173) that still read it right. A
  differential against a real CPU (unicorn) that resolves each named value and reads the
  store in program order (the fp-slot oracle alone cannot, since a named store reads a temp
  it treats as undecidable) finds main reads the reloaded register and this reads the value
  the register held: 0 regressions over 66,000 generated runs where the same generator finds
  6 without the bare-self guard, and 90 fixes with 0 wrong on the functions the fixtures
  change. The clean export changes about 13,000 lines, but the change is some 320 named
  expressions in 224 functions; the rest is the temp renumbering each new name ripples
  through its function. 7 lines change on obf. Part of #187; the move and computed-result
  cases are the entry above, and the loop-invariant case #129 leaves is still read stale.

- **A return reached out of flow reads no undeclared temp.** The no-successor forget #179
  added for trap blocks now covers every block the walk reaches out of normal flow that
  has no successor, a return or an indirect jump out of the function as much as a trap. A
  loop that collapses a register's carried name (the receiver, which the loop never
  writes) drops the name's declaration but left a goto-target `return` reading it, so
  `_OneByteString.toUpperCase` and `toLowerCase` ended `return t1;` with t1 declared
  nowhere; they now read the bare register, `return x0`, the unchanged receiver. Two lines
  change on the clean fixture, none on obf. Part of #129 (the loop-latch and
  register-text-staleness halves remain, the latter tracked as #187).

- **A trap block reads no undeclared temp, and tier 3 prints no trap mnemonic raw.**
  Tier 3 renders a block the machine reaches out of normal flow (a goto, not fall-through)
  that ends in a trap as its one predecessor left it. A trap ends a block with no
  successor, so that state reaches no later line, and it could spell a value with a temp
  the live path never declared, so the block read a name nothing bound: `Random.nextInt`'s
  divide-by-zero throw printed `THR.field_0x210(..., t1, t0)` with t0 and t1 declared
  nowhere. A register keeps its temp name only while it is not reassigned, so the bare
  register is the same value; such a block now reads a name no `var` on the way to it
  declares as that register, and keeps the temps that are declared. The change is one line
  of the clean export, the nextInt throw, and none on obf. Separately,
  the tier-3 rule that prints no text for a trap listed only `brk` and `hlt`, so `udf`,
  `bkpt` and `trap` fell through and printed verbatim; all of `TRAPS` is dropped now, as
  `brk` was. No fixture holds a `udf` or `bkpt`, and an all-zero word read as code decodes
  to `udf`, so this changes no exported byte and covers crafted or other-toolchain input.
  Closes #179.

- **A frame slot reads its register afresh once a register its text names is reassigned.**
  A slot that spills a stable register keeps that register's name as its text, so a reload
  read the register's new value where the machine holds the one stored: `stur x6; mov x6,
  x1; ldur x3` printed `x20.field_0x8 = x6`, the reassigned x6, not the stored one. It is
  the stable-register twin of #140, which covered only a value a join lost; the hazard is
  any slot whose text names a register written between the store and the read. A slot now
  goes stale on the straight-line write that reassigns a register it names, the tight
  per-write form of the `_stale_slots` pass a goto join and a loop already run, keyed off
  the register by a reverse index so a write costs a lookup, not a scan. Not at a call,
  whose clobbers are named across it (#64) and whose outgoing arguments a drop would lose;
  a reload off the frame drops the other slots its register names but keeps the one it
  reads back, whose drop would collide two reloads. Exports change 184 files on the clean
  fixture, a stale register or expression becoming the register the reload reads, and none
  on obf. A targeted spill, reassign and reload differential against a real CPU (unicorn)
  corrects 1,654 lifted values and adds no new mismatch; 407 stale reads of shapes this
  does not reach remain, as on main. Closes #173.

- **Tier 3 honours traps in its CFG.** A `brk`, `hlt`, `udf` or `bkpt` ends its block
  with no edge past it, the rule tier 2 took in #57; `_lift_function` and `entry_arity`
  no longer build the graph with `traps=()`. Dart emits a trap after a call that cannot
  return, and the false edge past it let the walk run on. An arm that sets a value, calls
  a throw stub and traps now hands nothing to the code after the `if`: `cmp x1, #0; b.ne;
  mov x0, #7; b; mov x0, #5; bl; brk` lifts to `return 7;`, where it was `var t1; ...;
  t1 = t0; return t1;`. Removing the edge is sound, the machine never falls through a
  trap, so it only drops spurious joins: on the clean fixture 3,017 lines of code the
  walk ran on past a trap go, 932 bare-register declines become named values, and 445
  more reads spell `this`. Naming frame slots across a call (#64, landed earlier) is
  what keeps `_CompactLinkedHashBase.forEach`'s guard from reading `this.field_0xc !=
  this.field_0xc`: field self-comparisons on the clean fixture stay at 2, where the rule
  without the slot naming had 7. Exports change 87 files on the clean fixture and none
  on obf. Closes #64.

- **`returns_in_d0` honours traps too.** #64 flipped the lift and `entry_arity` to
  `traps=TRAPS` but left the third library call site, the selector-recovery helper
  `returns_in_d0`, at `traps=()`. It asks whether a function hands back a double at every
  `ret`, and the false edge past a trap kept a dead `ret` reachable, so a function whose
  only live `ret` returns d0 but which traps after a throw on another arm read as
  returning d0 and x0 both, and the helper said no where yes was right. It now ends a
  block at a trap, as the lift does. No exported byte changes on the clean fixture or obf:
  the helper runs 127 times on the clean build and once on obf, and its answer is the same
  with the trap honoured on every one, so this is a latent fix the two fixtures do not
  reach; a crafted test pins the corrected answer. Closes #178.

- **A return is not proven a double by a block the CPU cannot reach.** `_return_facts`
  decides a `ret` hands back d0 when a write to d0 reaches it, but it ran that proof over
  every block, forward-unreachable ones included, where the set of returns it classifies
  is reachable-only. A block a CPU never enters (its one in-edge was a trap's false
  fall-through, gone since #64) can `fmov d0; ret`, which proved d0 for a live `ret` that
  returns x0, so the function read as returning a double where it returns a tagged value.
  Honouring traps in `returns_in_d0` (#178) exposed one more such block. The proof now
  runs over the reachable blocks, the basis the return set already used. No exported byte
  changes on either fixture and no return verdict flips across every function (6,849 on
  the clean fixture, 238 on obf). The `read` flag this corrects differs on 10 of them and
  9 on obf, all with a forward-unreachable block; on the one whose `ret` is itself
  reachable (clean 0x16afcc) the classification gains the correct `x0` where the dead
  block had left it unresolved. A crafted test pins the case. Closes #182.

- **A function's own d0 is a d0 write the CPU can reach.** #182 made the return proof use
  the reachable blocks; the gate that decides a function writes d0 at all, and so goes
  through that proof rather than to `_argument_returns`, still ran over every block. A
  function whose only d0 write is in a block a CPU never enters was read as writing d0 of
  its own, so a reachable pass-through `ret` was labelled x0 with no caller to ask, where
  the honest answer is the argument's register once a caller or the peers of its selector
  speak. The gate now counts a d0 write only where the CPU can reach it, the basis #182
  gave the rest of the proof. No exported byte changes on either fixture, and no return
  verdict flips (6,849 functions on the clean fixture, 238 on obf); 22 and 21 now defer to
  `_argument_returns`, each either with no reachable `ret` or rendering the same register
  through `State.result`. Two crafted tests pin it. Closes #184.

- **A goto out of nested loops to a join names the value it carries, not the bare
  register.** A goto from an inner loop to a block the outer loop also leaves to reaches
  a join the structured walk never met, and `_join_kill` dropped the registers it
  disagrees about to their bare names, which read as the last printed line put them: a
  raw line's from inside the loop. With `umulh x7` printed in the loop and `add x7, x5,
  x1` before it, the store at the join read the `umulh`, where a path that leaves on the
  first inner trip has `x5 + x1` (#123). The loop now carries such a register past the
  join (`_note_goto` no longer stops where the target is a join), and the join reads a
  phi name written on every edge into it, the goto's and the loop's own exit, as the
  if/else join already does (`_join_write`). The single-loop case was #156; this is the
  nested half it left open, and the join half of #129. Tier 3 exports are unchanged on
  the clean fixture, 2.19.6, 3.4.4, 3.10.9 and obf: the shape needs the carried value
  read at the join, which the fixtures do not do, so the fix shows on the generated
  graphs of `tools/irfuzz.py --cfgmem --nested`, which it leaves clean. One crafted case
  in the tests that recorded the bare-register limit now asserts the named value. Part
  of #123.

- **A call's pushed arguments survive a second push, and saved registers no longer read
  as arguments.** `_stack_args` reads a call's arguments off the SP-relative slots, and
  two things went wrong (#147). A second push that moved SP dropped what the first push
  stored, so `stp x6, x7; str x5; bl` read one argument where three were pushed; the
  slots are now renamed by the move instead of dropped, and the whole list reads. That
  exposed the second: a slow path that spills volatile registers round a runtime call and
  reloads them after left the spill in the outgoing area, and the call printed it as its
  arguments, `pool_0x2650.field_0x7(t4, t3)` for a saved `stp x0, x1` on the clean
  fixture. A save is now told from an argument by what the code does after the call
  (`_save_wrapped_calls`): a run of pushes a run of pops reloads into the same registers
  is a save, and the call reads no stack arguments. Tier 3 exports change in 30 functions
  on the clean fixture, 1455 on 2.19.6, 36 on 3.4.4 and 31 on 3.10.9, and none on obf:
  dropped argument lists now read in full, and saved registers decline. Closes #147.

- **A value a join lost is no longer read back from a frame slot as the register.** A
  register the two arms of an `if` disagree about is dropped to its bare name, which
  reads like the entry value and like a raw line's result. A frame slot that spilled one
  kept the text `x6` while a later join left `x6` meaning something else, so a reload read
  the wrong value: two field stores printed `x6` for values the machine holds apart
  (#140). The slot is now tied to the lost register (`State.lost`, `State.lost_slot`) and
  dropped when that register is reassigned, when its name no longer describes the slot;
  until then the slot reads right, and the reload after reads the register afresh rather
  than a stale name. The outgoing argument area is untouched, its values read at the call
  before any reassignment. Tier 3 exports change in 498 functions on the clean fixture,
  374 on 2.19.6, 525 on 3.4.4 and 536 on 3.10.9, and none on obf: each a reload that read
  a stale register now reading the loaded value under its own name, which cannot be a
  wrong value, only a decline. Closes #140.

- **A write to a V register's upper lane no longer forgets the double in its low lane.**
  d0, v0.16b and q0 are one register, and #114 forgot the double tracked under dN on any
  write to a wider spelling. An insert into a lane entirely in the upper 64 bits (`ins
  v0.d[1], x5`, `mov v0.d[1], v3.d[0]`, `fmov v0.d[1], x5`, `.s[2]` and up) leaves the
  low 64 bits, which dN names, unchanged, so forgetting dN there declined a double the
  machine still holds. Now such an insert keeps dN, forgets only the wider spellings, and
  prints raw. An insert into the low lane (`.d[0]`, `.s[0]`, `.s[1]`, ...) still changes
  dN. No corpus export changes (none of the four builds inserts into an upper lane over
  a tracked double), so this restores a value the shape would lose rather than altering
  any current output. Part of #134.

- **A call to a function that takes a double left the double out of its argument list.**
  Dart passes a function's first six doubles in V0 to V5, apart from the x registers it
  passes integers and objects in. `entry_arity` counted only the x registers, so a
  register-only callee that also took a double had its double dropped: a call to
  `f(Object a, double b)`, which reads x1 and d0, printed `f(x1)`, and a call to
  `lerp(double, double, double)` printed the fields its caller happened to hold in x1
  and x2, a list that did not even start at the first argument. A register argument list
  cannot say where the doubles fall, so such a callee now declines to `...`, the same way
  a callee that takes both register and stack arguments and is handed a double already
  does (#148). `entry_arity` reads the V argument registers with `_fpu_args_live`,
  ignoring a `ret` that hands d0 back, which a function that only reads x registers and
  returns its object in x0 has too. Tier 3 exports change at 219 call sites on the clean
  fixture, 223 on 3.4.4 and 225 on 3.10.9, and at none on obf or 2.19.6, each a double
  taker's list, `lerp(x1.field_0x8, x2.field_0x10)` and `scale(this.field_0x8)` among
  them, now `(...)`. Closes #155.

- **A frame written out of sight, or read back wider, read as it was.** Three cases the
  review of #162 left, each on `main` too. A frame register moved where the walk did not
  see it moved: `strip_boilerplate` blanks every `mov x29, x15` and every `add` or `sub`
  of SP, not only the prologue's, so an FFI call's frame, which gives the C call a frame
  of its own and puts FP back after, and an SP adjust past the prologue, both kept the old
  slots, and a slot read through the moved register printed what was stored where it
  pointed before. A store through a register holding a frame address, built with `sub x16,
  x29, #8` or an FFI call's `add xD, SP, #imm`, left the slot it wrote reading as before.
  A load that extends what it reads printed the stored text whole: `stur w0; ldursw x3`
  read x3 as x0 where `sxtw x3, w0` reads it as `x0 << 32 >> 32`, and a narrow load took
  the low bits of a wider value as the whole of it. Now the walk is handed the frame moves
  `strip_boilerplate` blanked and drops the moved register's slots there, an FFI or leaf
  call's accesses through the moved FP are keyed into the frame it points into so a slot
  kept from before the call reads the same after, a store through a register that may hold
  a frame address (a forward analysis over the functions where one reaches a register)
  forgets the slots it may write, and a reload reads a slot only through the register file
  it was stored from and extends a narrow read as `sxtw` and `uxth` print it. Tier 3
  exports change in 110 functions on the clean fixture, 107 on 3.4.4, 110 on 3.10.9 and
  in none on obf or 2.19.6, almost all a saved FP printed as a native runtime call's
  argument, `THR.field_0x7d9(x29)`, now `(...)`, and a load past the FFI frame it is
  keyed into, `THR.field_0x6c8 = x0.field_0x7d9`. A store through a frame address in a
  register changes essentially no output, as the corpus reads through such addresses far
  more than it writes through them, but it was wrong where it did. Closes #165.

- **LR after a call, and a slot a store changed out of sight, read as changed.** A call
  writes LR with its own return address, and LR read the same after one as before it, two
  values under one name in one loop. A store replaced only the slots it filled, so one at
  -8 left the slot at -0xc with its top half changed, there and round a loop, and a load
  narrower or wider than the store before it read that store's whole value. A store
  `_step` prints raw (`stnp`, `stlr`, `st1`, an exclusive store, an atomic) changed no
  slot and named no field read it may have changed, and a store through SP was not checked
  against the slots kept through FP, nor one through FP against the arguments a call takes
  through SP, nor either round a loop. Now a call forgets LR, and a loop with one carries
  it; a store forgets each slot it writes a byte of, and a load reads a slot only at the
  width it was stored; a raw store off the frame forgets every slot and one elsewhere
  names each field read first; a loop header forgets the outgoing area where a trip may
  write it; and `_frame_meets` follows SP - FP through the function, an FFI call's frame
  and the slow paths `strip_boilerplate` cuts off included, so that only a store that may
  reach the other register's slots forgets them. FP moving takes SP's slots with it, and
  SP loaded, through itself too, is not known. A pair of q registers put the second 8
  bytes on, not 16, and a write-back store through FP, and a post-index one through SP,
  was filed where the register had been. The top half of a q register is no argument, so a
  q register saved round a call no longer reads as one: `pool_0x2650.field_0x7(q0)`, the
  inline box's slow path saving q0 round its allocation, prints `(...)`. Tier 3 exports
  change in 11 functions on the clean fixture, 10 on 2.19.6, 17 on 3.4.4 and 11 on 3.10.9,
  and in none on obf: 8, 10, 14 and 8 of those q saves; 2, 0, 3 and 2 that named the
  dispatch target a call then overwrites in LR; and `WidgetStateMapper.resolve` on clean
  and 3.10.9, whose temporaries are numbered one lower, where a store reached only past a
  throw is one of those `_frame_meets` finds, in 2 to 8 functions a build. The loop reload
  cost test compares two sizes rather than a time in seconds, and nested loops cost about
  half what they did, 0.58 s for 300 deep against 1.02 s, as each block's frame accesses,
  writes and reload steps are worked out once for all the loops around it. Closes #162.

- **A slot the loop does not store to survives it.** A loop's exit forgot every frame slot
  where a block of `_loop_nodes` stored to the frame, and those take in the blocks before
  the loop too (#129), which store to it as a rule. So a value saved before the loop read
  back after it as the register it was reloaded into: `_contentWidthFor` compares its
  first double argument with a call's result and printed `if (d1 > t2)`, which reads as
  its second (#157). The exit now drops only the slots a store in the loop's own blocks
  overlaps, 16 bytes of one a q register filled and 8 of any other: the natural loop of
  its back edges less a stack check's slow path, whose stub hands back every live register
  and stores to no slot; `strip_boilerplate` records the slow paths of the checks it takes
  out. The outgoing area goes at every exit, as a call in the loop takes what was pushed.
  A store it cannot place, a frame that moves or whose address reaches a register still
  drops them all. A slot whose text reads memory still goes where the loop stores to
  memory or calls, and one whose text names a register where the loop or the code before
  it writes that register, a block with a trap or a throw aside. `_contentWidthFor` now
  prints `if (d0 > t2)`, and `readValue` calls `readValueOfType(this, t2, x2)` where it
  printed `(x1, t2, x3)`. Tier 3 exports change in 183 functions on the clean fixture, 76
  on 2.19.6, 160 on 3.4.4 and 190 on 3.10.9, and in none on obf, where a bare register
  after a loop now reads as what its slot holds. Closes #157.

- **A goto out of a loop hands on what the last trip left.** A goto out of a loop handed
  its target the state the walk had at the jump, which is the first trip's: a register the
  loop writes further down still held its value from before the loop, so the target of a
  `b.eq` out of a counted loop stored `x5 + x1` where the CPU, leaving on the second trip,
  holds `x6 + x1`. A loop now forgets at its header each register it writes and does not
  carry, and the target reads the register. Where a printed line writes it, the bare
  register would read as that line's value, so each loop the goto leaves carries it where
  the goto is the target's only way in, as for a `break` (#123), now also for a `break`
  that leaves before the trip writes it. A register each trip reloads, through 64-bit
  loads and moves, from a frame slot that held its value before the loop and that the trip
  does not store to, keeps that value: a call in `compareTo`'s loop takes x6, and each
  trip reloads it. Only the loop a second trip runs counts, not a way back past a trap or
  a throw, nor a stack check's slow path that the boilerplate strip cut off. Tier 3
  exports change in `_removeDotSegments` and `_normalizeRelativePath` on the clean fixture
  and 3.10.9, and in `_removeDotSegments` on 3.4.4, where a flag the loop sets printed as
  the `false` it starts as; none on 2.19.6 or obf. Closes #154.

- **A call to a function with register and stack arguments prints both.** A Dart function
  that takes register arguments gets its first six integer and object arguments in x1, x2,
  x3, x5, x6 and x7, its first six unboxed doubles in V0 to V5, and the rest on the stack,
  the last one at SP+0. Some take none in registers, closures, generic functions and
  dispatchers among them. A callee that reads both registers and the stack had two answers
  from `entry_arity`, and the call printed one part as the whole list: framed, only what
  was pushed, `_addEntry(x2)` and `GlyphInfo._(x16, x30)`; frameless, as `hash6` to
  `hash20` are, only its registers (no export prints a call to one). `entry_arity` now
  gives such a callee a `StackArity`, its register count, how many stack slots it reads
  and whether it is handed a double in a V register. The call prints its six register
  arguments and then all that was pushed, `GlyphInfo._(t0, x2, x3, x5, x6, x7, x16, x30)`,
  and `...` where the list is not known: fewer than six registers read, a double handed
  over beside them, fewer values pushed than it reads or none, a stack read through an
  index computed from FP, or a callee the instruction cut stops short, neither of which
  says how far up it reads, or a register argument the caller holds no value for. A double
  counts as handed over where the callee reads d0 to d5 before writing them, or hands d0
  back at a `ret` no call and no write to x0 can come before. One that only hands a double
  on to a call, or hands it back after a write to x0, is not seen to take one. On the
  fixtures none is handed one: where a callee whose call prints a full list could hand d0
  to d5 on or back, every call to it finds them left there by a call that returns no
  double, and none returns in d0. A callee that reads only registers no longer takes what
  was pushed for its list where they are not known: 3.4.4's `contains` printed
  `contains(0)`, a value its callee never reads, and prints `contains(...)`. An address
  computed from FP and then overwritten is not taken for a read of arguments through it,
  or a `sync*` method that takes only `this`, as `_childrenInPaintOrder` does, would look
  like such a callee. Tier 3 exports change in 28 functions on the clean fixture, 27 on
  3.4.4 and 31 on 3.10.9, and in none on 2.19.6 or obf. 19 or 20 calls a build print both
  parts, each with as many pushed values as its callee reads, and 8 to 12 print `...`
  where they printed one part. Closes #148.

- **A function that hands back its double argument returns d0.** One that never writes d0
  had no rule of its own code to decide which register its `ret` hands back, so
  `Curve.transform`, which returns its argument where it is 0.0 or 1.0, printed
  `return x0;`, and so did `_Linear.transformInternal`, which only hands its argument
  back. A `ret` that neither a call nor a write to x0 can come before now returns d0 where
  the function's callers read d0. Where no direct caller reads either register, as for a
  function only the dispatch table calls, the other implementations of its selector speak
  for it: each returns in the register its own callers read, or in d0 where its own code
  hands back d0, and they have to agree. They are the functions the table places at one
  offset under one name whose classes share one below `Object`, where every concrete class
  under that one holds one of them in its row. Two selectors of one name that share an
  offset are told apart unless their classes are all the concrete ones under the class
  they share. A stub that gives every register back is not a call. Tier 3 exports change
  in those two functions on the clean fixture and 3.10.9, and in none on the other builds;
  obf's `Curve.transform`, which its export does not print, lifts to `return d0;` too.
  obf's table names one offset, not that one, so its `_Linear.transformInternal` still
  prints `return x0;` (#159). Closes #127.

- **A call's double read past the next instruction is named.** A call's d0 result got a
  name only where the very next of x0 and d0 an instruction touched was a read of d0.
  After a reload of x0, an inline box or a join it printed as `d0`, the d0 the function
  was handed: `BoxConstraints.constrain` stored `d0` as its width, and
  `_getYShiftPosition` multiplied `d0` for `transform`'s result. A `ret` one path reaches
  from a call and another from the function's own double was left to the x0 phi, so
  `getOffsetX` returned `x2.field_0x18` where it returns `_rightOffsetX`'s result. A pass
  over d0 now finds each call whose double reaches a read or a `ret` that hands d0 back,
  and names it, where it is a direct call to a function its callers read d0 from, or whose
  own code hands back d0, and such a `ret` now returns d0. A named stub is not one, and a
  slow path's save of q0 laid out after a throw no longer reads as the throw's caller
  reading its result. Tier 3 exports change in 29 functions on the clean fixture, 17 on
  2.19.6, 26 on 3.4.4 and 31 on 3.10.9. Closes #152, part of #127.

- **A loop names what it computed over a raw write it printed.** A register a loop writes
  is forgotten at its exits, and prints after the loop as itself, which reads as the last
  value a printed line put in it. Where that was a raw line in the loop, `umulh x7, ...`,
  and a line after it the loop did not print, `add x7, x5, x1`, the store after the loop
  read the `umulh`. A first walk now notes each register a `break` holds something else
  in, that the code after the loop reads and that the body prints a write to, and the walk
  runs again with the loop carrying it from its value before the loop, so each `break`
  names what it holds. A name nothing then reads, the register's only reader a call that
  prints `(...)`, is left out. A loop inside another is not covered: its node set holds
  the loop around it (#129). Tier 3 exports change in one function on each corpus build
  and the clean fixture: `_append` in serialization.dart on clean, 3.4.4 and 3.10.9, and
  `_synchronizeModifiers` on 2.19.6. Part of #123.

- **A call whose double result is read next names it.** A double comes back in d0, and a
  call's d0 result was never named: it read as d0, which is also how the d0 the function
  was handed reads, so `ratioOfTones` compared two calls' results as `d0 > d0`. Where the
  next of x0 and d0 an instruction after a call touches is d0, read, and x0 is not read,
  the result is the double, and gets the name; `eor v0.16b, v0.16b, v0.16b` writes d0 and
  reads nothing. A result that waits past a write to x0, a reload or a box, still prints
  as d0. A `ret` no longer reads the register it does not hand back, so d0 is not live up
  to a `return NULL;`, where every join on the way took a phi for it that nothing read.
  Tier 3 exports change in 149 functions on the clean fixture, 107 on 2.19.6, 135 on 3.4.4
  and 146 on 3.10.9. Part of #134 and #127.

- **A call to a function that reads its arguments off the stack prints what it pushed.**
  `entry_arity` counts the registers a function reads on entry and declines where it reads
  stack arguments off FP, but a frameless function reads them off SP, `ldr x0, [x15]`, and
  one that indexes them computes the address from FP, `add x1, x29, w0, sxtw #2; ldr x1,
  [x1, #0x28]`. Where such a function reads no register, it counted 0 and a call to it
  printed `f()`: `_absSub()` for the five values `_absSubSetSign` pushes. It declines now,
  and the call prints what was pushed, `_absSub(T5, T0, T6, T7, T8)`. One that reads
  registers as well keeps their count (#148). A call whose pushed arguments a second push
  cut short, as `stp ...!; str ...!` does, printed the part left as its argument list,
  `_doSort(x16)`; it prints `...` now (#147). The check in `_call_args` for an arguments
  descriptor in x4 never fired for a `bl`, as the call's own clobber of x4 set it and the
  call cleared it first; it is gone, since the callee's arity already declines where x4 is
  live on entry, and where it could have fired it would have been wrong, a descriptor
  coming with the fixed arguments still in x1..xN. Tier 3 exports change in 42 functions
  on the clean fixture, 35 on 3.4.4 and 37 on 3.10.9, and in 1,324 on 2.19.6, which pushes
  its arguments that way: 2,691 of the lines it gains are a call printing `...` where it
  printed part of its arguments. Closes #144.

- **A loop carries a register it reads only as a call argument.** A loop decides what it
  carries from the registers its body reads before writing, and a call read none, so a
  value passed to a call and set again later in the loop printed as its value from before
  the loop on every trip: `writeMap` wrote its first separator, `"`, before every key,
  where every later trip writes `,"`. The carried set now counts a call's printed
  arguments, as the function's liveness does since #122. A call whose argument register
  was never set before the loop printed `(...)`, and now names it, a bare register as
  often as not. Tier 3 exports change in 12 functions on the clean fixture, 7 on 3.4.4 and
  14 on 3.10.9; 2.19.6, which passes no arguments in registers, does not change. Closes
  #142.

- **A stub that returns a value is a call to the return rule.** The walk suppresses
  `InitLate*`, `Await`, `InitAsync` and `CloneContext` as it does the stubs that give
  every register back, and the rule that decides whether a `ret` hands back x0 or d0 took
  them that way too: a d0 written before one read as what the `ret` after it returns. They
  return their value in x0, so to that rule they are calls now. No tier 3 export changes
  on the fixtures. `tools/bench.py` (`lift`), `quality.py` and `semdiff.py` lift with the
  return rule now, as `export` does: the bench `lift` digest changes, and `quality.py`'s
  count of bare-register lines on the clean fixture goes from 37,248 to 37,233. Part of
  #127.

- **A dispatch offset other selectors share is not named.** The dispatch table is packed
  by row displacement, so selectors whose classes never meet can take the same offset, and
  a call site's immediate does not say which one it calls; the vote gave the offset to the
  name with the most defining classes. The clean build's 0x9c0e8 tests a bool and printed
  `.textScaleFactor`, a double getter, `controller.stream` printed `.maximumSize`, and 122
  calls of `.length` printed `.perform()`. Each function is now placed where the table
  puts it, in the rows of the concrete classes at or below its class that inherit it (an
  abstract class has no row; its abstract bit is read from the Class), and an offset is
  named only where every function placed there spells the one selector, a function with no
  name counting as another, and no function that fits more than one offset fits it. A
  sharer none of that can see, a getter whose `return false` some other function owns, is
  caught at the call site: a call whose result is read from x0 is not named for a selector
  that returns a double. 133 of the 168 names stay on the clean build, naming 607 of its
  2,580 recovered dispatch sites (974 before), and about 51% of the sites on the 2.19.6,
  3.4.4 and 3.10.9 builds (about 65% before). Closes #128.

- **A value read only as a call's argument is live up to the call.** `bl` reads no
  register to the machine, so tier 3 took a value read only as a call's argument, or as
  what a `throw` throws, as dead. A raw line overwriting a register it was spelled with
  did not name it first, and `foo(x1, x1 + 1)` passed the new x1 plus one; arms that
  disagreed on an argument left it a bare register after the join; and a call whose result
  is thrown printed `tooFew(); throw x0;`. A call whose callee's arity is known now reads
  the arguments it prints, and a throw reads x0: `throw tooFew();`. The extra phis exposed
  one more case, also fixed: an arm that loses a register at a join inside it, or
  recomputes from one it lost there, ends with the register spelled as it was before the
  `if`, and the phi took the value from before the `if`. Such an arm now assigns the
  register itself. Tier 3 exports change in 161 functions on the clean fixture, 117 on
  2.19.6, 243 on 3.4.4 and 257 on 3.10.9, most of them one of those three. Closes #122.

- **A register list load writes every register in it.** `ld1 {v0.16b, v1.16b}` writes
  d0 and d1, and tier 3 took only the first register of a list as written and the rest
  as read: a store of d1 after the load printed the field d1 held before, and the raw
  line said it read d1. Every register in the list is written now, and a load of one
  lane of each, `ld2 {v4.s, v5.s}[1]`, reads them too, since it keeps the other lanes.
  None of the five fixtures has a register list, so exports do not change. Part of
  #134.

- **A frame slot past the displacement is its own slot.** A slot further from FP than the
  9-bit displacement reaches is addressed through a register, `mov x17, #-0x158; str d0,
  [x29, x17]`, and tier 3 read every such access as `[x29]`, so all of them were one slot
  and a reload printed whatever was stored at another offset last. The offset is now read
  from the `mov` right before the access, which is where all 2,758 such accesses on the
  five fixtures set it. An offset it cannot read is printed as the instruction, and a
  store through one, off FP or SP, forgets every slot. A call now takes x16 and x17 with
  it too: they are scratch registers a stub or a veneer may use, and a value set in x17
  before a call printed as still there after it. Tier 3 exports change in 6 functions on
  the clean fixture (1,031 lines), 5 on 2.19.6, 8 on 3.4.4 and 6 on 3.10.9,
  `ColorScheme`'s `copyWith`, `fromSeed`, `hashCode` and `lerp` and `ThemeData`'s
  `copyWith`, `lerp` and constructor among them. obf does not change, as its export lifts
  none of the functions with such an access. Closes #137.

- **A negative number and a 32-bit shift read as Dart reads them.** Tier 3 gave a
  negative literal the precedence of a name, so `neg` of it printed `--128`, which is
  Dart's decrement, a field read off it `-128.field_0x8`, which Dart reads as
  `-(128.field_0x8)`, and `neg` of a `neg` printed `--x1`. They print `-(-128)`,
  `(-128).field_0x8` and `-(-x1)` now. A 32-bit shift right, `lsr w` or `asr w`, printed
  as a shift of the 64-bit register, which shifts its top half into the low 32 bits; it
  reads the low half now, `(x1 & 0xffffffff) >>> 3` and `x1.toSigned(32) >> 3`, except
  where the value is already masked to fit, as w values and hash mixing mostly are. A
  compressed Smi untagged with `asr w` comes out negative where it is. Tier 3 exports
  change by 42 lines on the clean fixture, 114 on 2.19.6, 52 on 3.4.4 and 40 on 3.10.9;
  obf does not change. Closes #130.

- **A goto into a loop's head reads no name and no value the goto skipped.** A loop
  head a goto also reaches was left out of the goto join's rules, because the loop binds
  its own names there, and the way in the walk did not take brought a state it never
  saw: the body read a name set only on the walked way in, and a value only that way
  left in a register (a 5 stored where the goto's way still has the register it came
  with). The goto join's meet, over the ways into the loop and not its latches, now
  applies there before the loop binds its names, with the rule for names of #121. And
  an instruction that keeps part of its destination, `movk`, `bfi`, `bfxil`, or a lane
  insert as capstone prints it (`mov v0.s[1], w3`), counts as reading it, so liveness
  sees the read and a raw one says what the register held. Tier 3 exports change in 11
  functions on the clean fixture (50 lines), 9 on 2.19.6, 11 on 3.4.4 and 13 on 3.10.9,
  each a value the ways in disagree on that now prints as its register. Closes #125.

- **A field saved in a frame slot across a call keeps the value it had when it was
  saved.** Tier 3 tracks what a slot `[x29, #d]` holds as the text stored there, so a
  field spilled before a call and reloaded after it printed as a fresh read of the field,
  which the callee may have rewritten, and often off a register the call had already
  clobbered. A concurrent modification guard, the length saved before a callback against
  the length after it, read as a field compared with itself: `_filterWhere` and
  `updateChildren` on the clean fixture, `lastWhere` and `markNeedsLayout` on 2.19.6. Such
  a value is now named where it is stored, `var t3 = this.field_0x10;`, when a reload of
  it after a call is printed: a backward dataflow over the frame slots finds those
  stores, a reload that only feeds a call's printed arguments counts as printed, and a
  spill written back unchanged around a call is not a new store, so the store before it
  is the one named (recognised within one block; see FINDINGS.md). Naming at the store
  puts the name above any `if` or loop the call is in, so the arms agree at the join and a
  loop does not read the field again on each trip. A name nothing ends up printing is
  left out, except where it is all an arm of an `if` holds, and one whose only use is the
  next statement folds back into it, in brackets unless it is one term. Field
  self-comparisons in the `export -t 3` go from 4 to 2 on the clean fixture (the two left
  are `fcmp` NaN checks), 15 to 14 on 2.19.6 and 3 to 2 on 3.10.9, and stay at 2 on 3.4.4;
  no build gains one. On the clean fixture 1,404 of 4,982 functions change, in 174 files,
  and the export grows from 143,760 to 147,637 lines; 4 of 166 change on the obfuscated
  fixture, and 1,354, 1,288 and 1,287 on the 2.19.6, 3.4.4 and 3.10.9 corpus builds. On
  8,000 generated functions that spill fields across calls and loops, run on the CPU,
  main's printed program disagreed with it on 1,378 and never ended on 2,357; it
  disagrees on none now and always ends. Lifting every range of the clean fixture takes
  8.1 s against 7.1 s before. A `ret` neither its callers nor its code decide, which
  falls back to d0 because d0 was written last, prints `return d0;` rather than what d0
  holds: with the spill named, `StadiumBorder.lerpFrom` returned the field where the
  machine returns the object it allocates. Part of #64; the trap rule is not in this
  change.

- **A loop that keeps a counter in a frame slot no longer reads the slot's first value on
  every trip.** The walk of a loop starts from the state before it, so a slot the body
  stores a new value to printed its pre-loop text at the top of the loop: a counter kept
  in a slot read `(1 + 1) >= 0xa`, a loop that never ends, where the CPU counts to 10 and
  returns. A slot the loop stores a new value to and reads at its top is forgotten there,
  and the reload prints its register. One it only writes back with the value it already
  held keeps it, and a store on a path that throws does not count, since tier 3's graph
  still runs on past a trap and past a throw stub with nothing after it. Closes #109.

- **A write to any spelling of a SIMD register reaches the double in it.** `d0`, `v0.16b`
  and `q0` are one register, and tier 3 tracked a double under the spelling it was
  written with, so a write under another left `d0` describing the value before it. `eor
  vN.16b, vN.16b, vN.16b`, which is how the VM loads 0.0, did exactly that, and so did
  `movi`, `ldr q0`, `ins v0.d[0]` and a call: the clean fixture's `lerp` printed its
  clamp to [0.0, 1.0] as `(d0 * x3.field_0x8) > (...)`, comparing a product the machine
  had just zeroed, and stores, returns and comparisons all over printed a bare `d0` or an
  older value where the machine has 0.0. The zeroing idioms are 0.0 now, any other write
  under another spelling makes the double unknown, and a call clobbers a V register under
  every spelling. An `if` whose arms leave different doubles in a register, one of them
  a literal, now names it at the join as it does for any other value, where it printed
  nothing and left a bare `d0` after, except where the other arm's double is the bare
  register, which a join inside that arm can leave where the value is lost. Tier 3
  exports change in 142 functions on the clean fixture (8,484 lines in 65 files, the
  export growing from 135,343 to 137,015 lines, most of it such an `if`), 175 on 2.19.6,
  183 on 3.4.4 and 154 on 3.10.9; obf does not change. Run on a CPU, those functions
  print 118, 590, 286 and 117 values right that main printed wrong, and 19 that main
  named right go bare, all in one function, the `pow` cases of `_findResultByJ`.
  `st1 {v0.16b}` now reads d0 too. Closes #114.

- **A `ret` hands back x0 unless something proves a double.** Tier 3 printed whichever of
  x0 and d0 a path wrote last, so a function that allocates an object and then fills its
  double fields printed its last field value as what it returns: `Rect.topRight` on the
  3.4.4 corpus build printed `return t1;`, the field, where it returns the Offset in `t0`.
  The snapshot cannot say which register comes back on any of the 18 registered releases:
  `Function::has_unboxed_double_return` reads `unboxed_parameters_info_`, which the AOT
  runtime compiles out and the Function cluster never writes. So the code says it. d0
  comes back when the function's callers read d0 after their `bl` to it, when a path to
  the `ret` never writes x0 but writes d0, or when a d0 the function wrote reaches the
  `ret` with nothing else reading it, a slow path's restore aside; x0 when its callers
  read x0, or when what d0 holds there was only ever stored. A `ret` none of that decides,
  such as a double summed in a loop that leaves x0 as scratch, keeps the old rule, and
  where that is d0 says only the register (see the frame-slot entry). Tier 3 exports
  change in 112 functions on clean, 103 on 2.19.6, 111 on 3.4.4 and 113 on 3.10.9 (265,
  255, 264 and 262 lines), and in none on obf. Of those 439, 296 are confirmed by their
  callers and the other 143 were read against the arm64, 118 of them returning a fresh
  allocation untouched; every one named a register its function does not return. Across 52
  arm64 builds, these five and 47 apps, 145,939 functions write V0: none the code proves
  returns d0 has callers that read x0, and the 424 whose callers read d0 where the code
  chose x0 print the same either way. The issue's loose count, functions that fill an
  object and return another temp, goes from 147 to 117 on 3.4.4, and every `ret` of those
  117 returns x0: the object they fill is not what they return. Tiers 1 and 2 are byte for
  byte as before. Closes #115.

- **A goto's target reads what the goto left.** A block only a goto reaches is lifted
  from the state its one predecessor left, and that state was taken before the printed
  program writes loop names back on the way there: in the goto's own write-back, and in
  a `break`'s when the goto follows a loop. So the target read a name with the meaning it
  had before the jump. 2.19.6's `parsePartialKeyword` returned `t4 + 1` right after
  `t4 += 1;`, one more than the machine does, and 3.4.4's `parsePartialString` passed `t0`
  to `chunkStringEscapeU` where the machine passes the `t0` from before `t0 = x0;`. The
  target now starts from the state as the jump leaves it: a value spelled as one of the
  registers the write-back copies reads as that name, any other value that mentions a
  name about to change is written out first (`var t27 = t0;`) where the target can read
  it, and what a `break` on the way wrote back is taken from the state past its loop. A
  function where some of those turn out unread is lifted again without them, 98 of the
  clean fixture's 8,194, so nothing else is renumbered. The tier 3 export changes in 4
  functions of the clean fixture, 8 of 2.19.6, 4 of 3.4.4 and 5 of 3.10.9, and in none
  of the obfuscated fixture; tiers 1 and 2 are unchanged. Run on a CPU with random
  inputs, those functions reached 12 of their 26 changed targets, where main printed 38
  register or slot values the machine contradicts: 10 now read right and 28 print the
  bare register. No value in them reads wrong now that main had right. A value written
  out before a goto is kept past a later join its target dominates, and a crafted
  function's write-outs stop at 2,048, past which a value is forgotten: one with 4,000
  slots and 250 gotos took 6 s and a gigabyte. In `tools/bench.py`, `export` and the
  whole-image `lift` take 4 to 5% and 3 to 4% longer. `tools/irfuzz.py --nested`
  generates a loop in a loop with a branch out of both, which no generated graph had:
  with `--cfgmem --seed-outputs` it finds 4, 8 and 3 mismatches in 500 graphs on main at
  seeds 1 to 3, and none now. `--cfg` scores the state the return is lifted in, as
  `--cfgmem` does: the mismatches it reported on main at seed 2, and at seed 7 with 1,500
  graphs (#125), came from the last block printed, not the return. Its trials draw from
  a generator of their own per graph, so what one graph scores no longer moves the
  graphs after it. Closes #106.

- **A bit field reads as wide as it is.** `sbfx` carries the top bit of its field up,
  and tier 3 printed it as `(x >> lsb) & mask`, which clears it, so a negative field read
  as a large positive one. `sbfiz` and `ubfiz` printed `x << lsb` and kept every bit
  above the field, and at `lsb` 1 printed the bare source as a Smi tag whatever the
  width: the clean fixture's `hashCode`s, `ubfiz x0, x0, #1, #0x1e`, returned their hash
  without the `& 0x3fffffff` the machine applies. And `ubfx` put its source in
  unbracketed, so `x1 & x2` read as `x1 & (x2 >> 4)`. They print `(x >>
  lsb).toSigned(width)`, `x.toSigned(width) << lsb`, `(x & mask) << lsb` and `((x1 & x2)
  >> 4) & mask` now, and a field that runs to the top bit as a plain shift. Only the Smi
  untag `sbfx #1, #31` and the Smi tag `sbfiz #1, #31` or `#63` keep the reading they
  had, `x >> 1` and the value itself (see `tools/irfuzz.py`); the hash is tagged in the
  open now, `<< 1`. Tier 3 exports change by 6 lines on the clean fixture and 4 on each
  of the 2.19.6, 3.4.4 and 3.10.9 corpus builds. Closes #124.

- **A raw line says what the registers it reads hold.** A raw line reads the machine
  registers it names, and tier 3 holds most registers as expressions it prints only where
  something reads them, so a register a raw line read could hold a value the printed
  body never gave it: `add x1, x1, #8; adcs x1, x1, x3` printed the `adcs` alone, which
  reads as working on the entry x1. The line now says what each such register holds,
  `adcs x1, x1, x3   // x1 holds x1 + 8`, in a comment rather than an assignment, so the
  printed body still assigns a register only where the machine's own instruction does.
  On the clean fixture's `export -t 3` that is 369 raw lines in 207 functions, 114 of
  them a `subs`, 75 a `br`, 49 an `ands`, 46 a `csel` and 31 an `ldar`; 348 in 191 on
  3.4.4. A name such a comment reads keeps its declaration, so a call's result it
  mentions is no longer folded into the next line (`var t3 = lerpDouble(...)`). A
  flag-setting instruction also no longer names the old value of a destination it does
  not read, as `subs x1, x0, x2` named x1 (#116). Closes #120.

- **A name is read only on paths that set it.** Tier 3 read a name on paths that never
  set it, in three ways. A goto join kept every register no block between wrote, and
  naming a value writes none, so a call's result or a phi named on one path into the
  join was read on the others. A phi bound above an `if` with the value from before it
  was skipped by a `goto` into the arm that left it alone: the clean fixture's
  `resolveAs` declared `var t1 = x0;` inside an arm two gotos jump into, then read `t1`.
  And an arm whose raw line or moved pointer left a register printing as itself counted
  as having left it alone. At a goto join, a value spelled with a name set in a block
  that does not dominate the join is now forgotten, and an arm a goto enters, or that
  prints a write to the register, assigns the phi itself. A definite-assignment check
  over every printed function finds a name read on a path that never set it in 108
  functions of the clean fixture's `export -t 3` before and 8 after, 114 and 3 on
  2.19.6, 93 and 3 on 3.4.4, 100 and 7 on 3.10.9, and in no function more often than
  before. With the changes above and below, tier 3 exports change in 323 functions on
  the clean fixture (2,499 lines in 65 files), 300 on 3.4.4, 298 on 3.10.9, 287 on
  2.19.6 and 82 on obf, and the clean export grows from 141,867 to 142,084 lines.
  Closes #121.

- **A raw line no longer changes what an earlier value reads as.** An instruction tier 3
  prints as it is assigns the registers it writes, so a value the lifter still held that
  was spelled with one of them read as the new value after it: `add x5, x1, #1; subs x1,
  x1, #8; str x5` printed `x1 + 1` for the old x1. Each such value still read later is
  named first (`var t0 = x1 + 1;`), as tier 3 already did before a pointer moves, a
  comparison captured from one is dropped, and every register a raw line writes is
  forgotten. What it writes is read as the architecture defines it: an `ldp` writes its
  second register too, a store-release or an atomic store none, an atomic load-op its
  second register and a compare-and-swap its first, and `st1 {v0.16b}, [x1], x2` moves
  its base; `br` reads its target. A name only another raw line would read is left out.
  A value read only as a call's argument is not counted as read yet (#122). Closes #118.

- **A branch reads the operands its flags were set from.** `subs x1, x1, #8` sets the
  flags from the x1 it is overwriting, and tier 3 rendered the branch after it with the
  x1 that was left: a copy loop in the clean fixture (0x2d32c8) printed `if (x1 == 8)`
  after the raw `subs`, where the machine leaves when the new x1 is 0. A branch's
  condition is rendered from the operands as the flag-setting instruction read them,
  which the lifter already kept for `csel`, and where something reads the flags an old
  value spelled with the register being overwritten is named first (`var t0 = x1;`),
  for a `csel` too. A `cbz` or `tbz` reads its register as it is. Of the conditions
  this changes, 118 of 213 on the clean fixture and 114 of 207 on 3.4.4 were wrong
  after a `subs` or `adds`; the rest follow an `ands`, which reads the same either way.
  Tier 3 exports change by 1,923 lines in 7 files on the clean fixture, 1,803 in 7 on
  3.4.4 and 1,870 in 7 on 3.10.9, much of it later temps renumbered, and by 8 and 12
  lines on obf and 2.19.6. Closes #116.

- **cfgcheck knows which arm of an `if` is taken.** It compared the set of places an
  `if`'s arms go with the set the block's CFG records, never which arm was which, so an
  `if` rendered the other way round, each arm running exactly when it should not, passed:
  #58's class of defect. Under the block's own condition the then-arm has to be the
  branch taken, under its negation the one not taken, for every shape the structurer
  emits (two successors, a branch out, a conditional return, a branch at the cut). Every
  corpus build and the fixtures still read 0, and so do 150,000 random functions. Closes
  #110.

- **cfgcheck holds an arm that leaves to the way its block leaves.** It read every branch
  out of the function or past the instruction cut as one and the same, so a rendering
  that called a branch into the part past the cut a branch out of the function, which is
  #70's mistake, passed; so did a conditional exit pointed at another address, a
  conditional return rendered as an indirect jump, and an exit arm emptied with the
  fallthrough nested in the other arm at the end of the function. Each block's ways out
  are read off its own record now (its branch elsewhere, its conditional return or
  indirect jump, where it runs on past the cut), and its arms have to reach exactly
  those, of that kind and to that address, besides its successors; running off the end of
  the body is the last block's only. Its reports name the ways out, as `exit 0x...`, `cut
  0x...`, `exit return` or `exit indirect`. Every corpus build, arm64 and arm32, and
  120,000 random functions still read 0. Closes #107.

- **`export` writes no asset over another, and blames a failure on the side it came
  from.** An APK's or IPA's assets went where their names said, as libraries did before
  #96: on the Brod & Co. apk with two members added, `Logo.txt` and `logo.txt` left one
  file on macOS, named `Logo.txt` and holding `logo.txt`'s bytes, while `assets.txt`
  listed both; a file another member needed as a directory refused the whole archive with
  exit 2 once the sources were written; a name the archive held twice kept only the last;
  and jadart's own `NOTICES`, `dependencies.txt` and `AssetManifest.decoded.json` were
  written over assets of those names, on macOS even when the archive's source was only
  `notices.z`. Assets take the library rule now, names held twice and names that clean up
  the same included, and jadart's files come from the members named exactly `NOTICES.Z`
  and `AssetManifest.bin` (the first, where the archive holds the name twice: main read
  the last), are taken before the assets, and are left out where an asset needs one of
  their names as a directory. `assets.txt` lists what each asset was written as and the
  moves, and `summary.txt` counts them. The library rule also renames: a Windows device
  name (`con.txt` becomes `_con.txt`), a control character or one of `<>:"|?*` (`_`), a
  trailing dot or space (dropped), a name past 119 bytes (cut) and a path past 16
  directories, on every platform, where the raw name went to disk before. Every member is
  checked against the size limits before any is written, where one past them refused the
  archive with part of it on disk. A failure writing the output, `<out>/assets` a file or
  a directory it may not write, was reported as `<apk>: cannot read this archive`, a
  `ContainerError` about an archive that is fine; it is an `InputError` naming the output
  directory now, and a failure reading the archive is still its `ContainerError`. The
  four Flutter apks on hand export byte for byte as before. Closes #104.

- **A snapshot's features string is read only as long as a real one can be.** It names
  the build's VM flags and target, in under 160 bytes in every AOT build measured, and it
  was read to its NUL however far away that was, kept whole, and printed whole by `info
  -j` and returned by `jadart.header()`: a 16.8 MB file of two headers whose features
  were the real flags and then 8 MB of `0xff` gave 100.7 MB of JSON and a 208 MB peak,
  every one of those bytes a six-character escape. A features string longer than 4096
  bytes is refused now with an `InputError` (exit 2) that says so; one with no NUL at all
  that runs past 4096 bytes raised `TruncatedSnapshot` before and is that `InputError`
  too, and one that ends inside the bound with no NUL is still reported truncated. The 92
  headers of 46 real libapp.so hold 118 to 156 bytes and read as before. Closes #101.

- **`export` no longer writes one library over another.** A library goes where its url
  says, and nothing checked that two did not land in one place. Obfuscation names
  libraries by short tokens, and `Ahd` and `ahd` are one file on macOS and Windows: the
  second overwrote the first, so on a Mac the obfuscated fixture's export listed 307
  libraries and held 208, HiveHex lost 128 and an obfuscated flagcheck build 129, without
  a word. A library whose file another needed as a directory (`package:zz/foo` and
  `package:zz/foo.dart/bar`) ended the export with exit 3, and so could a long url under
  a long output directory, past the 1024 bytes macOS takes in one path. Each library's
  path is now held unique under Unicode's canonical caseless match, which is how APFS
  compares names: the first in sorted order keeps its name, a path another library needs
  as a directory stays one, and the file that gives way takes `~2` (or the next free
  number) before `.dart`, on every platform alike. `summary.txt` lists each move, the
  terminal says how many, and `-j` gives them as `renamed`; the `files` list names the
  new paths. On a disk that ignores case this recovers the libraries main lost; on Linux,
  where main wrote both of each pair, those 356 files across the three builds keep their
  contents under the new names. A path component is held to 120 bytes of UTF-8 rather
  than 120 characters, which ext4 refused past 255 bytes, a Windows device name is caught
  after that cut as well as before and now takes in COM0, LPT0 and the superscript
  digits, a path goes at most 16 directories and 400 bytes down (real ones go 3 and 71),
  a lone surrogate is replaced like any character a filename cannot hold, and a file name
  that cuts to nothing is `unnamed.dart`. A library whose url is `_unattributed` lost its
  classes to the ones with no library; those go beside it now, and the summary names the
  file they went to, or says `-a` left them out, where it named a file `-a` never wrote.
  An output directory that is a file, or under one, is refused before the binary is read,
  and any failure to write the sources or the listings beside them (permission, a full
  disk) is an `InputError` (exit 2) naming it, where those were exit 3 too; assets are
  #104. On the fixtures, four corpus builds and the CTF apps, every file main wrote has
  the same contents. Closes #96.

- **A branch out of the function from inside a loop or an `if` reads as one.** cfgcheck
  read a branch out of the function, or past the instruction cut, as nothing at all, so
  an arm that leaves claimed whatever followed it and the check reported an edge the
  rendering never claimed: random small functions turned up about 30 to 50 per 90,000,
  every one of that shape. It reads them as leaving now, and holds an arm that leaves to
  the block's own way out, so a rendering that drops an exit is caught where it passed
  before, and a block that only branches out has to be followed by saying so, where a
  jump back into the function there passed; every corpus build still reads 0. Tier 3 left
  a loop through such a branch without writing the loop's names back, as a `break` does,
  so they said nothing of what the registers held where control left; the innermost
  loop's are written back now, as for a `break`. No corpus build or fixture has that
  shape, and their tier 3 exports are unchanged. Closes #86.

- **`signatures -o` into a path it cannot write exits 2.** A missing directory, a
  directory, a path under a file, a directory it may not write or a name too long raised
  the `OSError` from opening the file, and the CLI reported it as a bug in Jadart, with
  exit 3. Each is an `InputError` (exit 2) naming the path now, and the first three are
  refused before the references are read, so they no longer cost a build first; so is an
  empty `-o`, and so is a reference given as `-o`, or the libapp.so inside a reference
  given as a directory, which the library used to be written over. A write that fails
  part way, on a full disk say, or at Ctrl-C, leaves no library cut short behind, since
  one loads as a smaller library with nothing to say so: the file is emptied through its
  own descriptor, which reaches it behind a symlink or a hard link too, and removed while
  the path still names it. A broken pipe on `-o /dev/stdout` is that same exit 2, where
  it was 0. Closes #97.

- **A stripped binary is read for two snapshots at most.** With no `_kDart*SnapshotData`
  symbols, the snapshots are found by scanning for their magic, and each hit was parsed
  out of a copy of the rest of the file and listed: an ELF of 201 byte snapshot headers
  took 2.5s at 8 MB and 9.7s at 16 MB, four times that for each doubling, and `info`
  printed 459,074 lines for the 8 MB one, while a 32 MB file of nothing but the magic
  peaked at 429 MB listing its offsets before it was refused. A library holds two
  snapshots at most, the vm and the isolate one, so the scan stops at a third and refuses
  the file with an `InputError` (exit 2) that gives the offsets, before any is parsed;
  `jadart.header()` and `jadart.parse_libapp()` raise it where they returned a `blobN`
  for each. Each of those files is refused in 0.04s. A file with a third hit that did not
  parse was refused before too, with that hit's parse error; it is the count that is
  reported now. Each of 46 real libapp.so has the magic exactly twice, and with its
  section headers removed still reads to the two headers its symbols name. Closes #99.

- **A container's tables cannot cost more than the file.** An ELF or Mach-O gives the
  offset of each symbol's name, of each symbol table and of a segment's sections, and
  their counts, and nothing stopped them from overlapping, so a crafted file made every
  command pay a product before it ran: a symbol at each byte of one 20,000 byte name
  kept 200M characters and 260 MB from a 500 KB ELF, and as much from a 340 KB Mach-O;
  5,000 ELF section names into one long string kept 87M characters from 340 KB; 2,000
  section headers on one symbol table read it 2,000 times, 24s for 1.4 MB, and 2,000
  Mach-O symbol table commands on one table took 25s for 1 MB; 2,000 Mach-O segment
  commands each claiming 2,000 sections they do not hold made 4M sections and 554 MB
  from 304 KB. Symbols that all name one string read it whole once each, and a file that
  is half one name and half symbols on it took 29s to read as a 3.2 MB ELF and 76s as a
  3.2 MB Mach-O, four times that for each doubling. Finding a Mach-O snapshot blob's end
  also looked its section up again for each `_kDart` symbol, symbols times sections:
  0.61s at 383 KB, four times that for each doubling. A symbol on a name offset read
  already is skipped now, since the first symbol of a name is the one kept, and the
  names, the symbol tables and the Mach-O section headers each refuse the file with a
  `ContainerError` (exit 2) once reading them comes to more bytes than the file has,
  which only overlap can do: a table that runs past the end of the file says so first.
  The blob's end needs no lookup, since it is inside its section already; only where
  sections overlap, which they do in none of the 2,447 real Mach-O files, can it come
  out shorter than before. Each of those files is refused, or read, in under 0.03s and
  45 MB. Over 4,537 real ELF and Mach-O files, the corpus, the fixtures, the CTF apps
  and the NDK and Homebrew libraries among them, names came to at most 0.45 of the file
  and symbol tables to 0.68; 99 hold names sharing a tail, which a budget of the string
  table's size would have refused; and every one reads to the same symbols, sections and
  `_kDart` blobs as before. Remembering the offsets read costs a large symbol table a
  little: libwireshark's 524K symbols open in 0.54s and 438 MB, from 0.47s and 389 MB.
  Closes #95.

- **A long name is cut wherever it prints.** One string names every function that
  shares it, a class name comes back in each of its members and a library url in each
  of its classes, and nothing cut a name, so a long one cost the output its length at
  every one of them: on the clean fixture, making `build` 20,000 characters long added
  1.8M characters each to `functions` and `classes`, 2M to a tier 1 export and 3.6M to
  `symbols -j`. Names from the snapshot, ELF symbol names, `--sigs` names and library
  urls are cut where they print now, `jadart.program()` included: past 200 characters
  as printed, a name ends in `\... (N chars)`, N its length as written, which no name
  can spell, since a backslash in a name always prints as the start of an escape. That
  spelling is the one `decompile`, `disasm`, `xrefs`, `hook` and `symbols -f` take
  back, and a `--sigs` name keeps its `~` after the cut. `functions`, `classes`,
  `libraries`, `selectors`, `symbols` in every format, `decompile`, `disasm`, `xrefs`,
  `hook` and an export print as much for a 20,000 character name as for a 40,000 one,
  but for `strings.txt`, which prints each string once and whole; an export names a
  file after what is left of a cut url, without the mark. `symbols -j` keeps names as
  written: `name`, `owner` and `library` are cut at 200 characters, `qualified` is the
  cut owner and name joined, and a record with a field cut gives its whole length
  under `cut`. A cut name there is not one `hook` or `disasm` can find; its `va` is.
  `cut` is a new key, so the format version stays 1. `signatures` leaves a function
  whose name is longer than 200 characters out of the library, as it does one holding
  a line break; it writes the same library from both fixtures and the 3.12.2 build as
  before. `FillResult.names` escapes a string once, not once per ref on it. The longest
  name in the fixtures, the two CTF apps in ctfbench and the corpus is 165 characters,
  so exports at tiers 1 to 3 (1 and 2 for arm32), `functions`, `classes`, `libraries`,
  `selectors`, `decompile`, `hook` and the `-j` of `functions`, `classes`, `libraries`
  and `symbols` are byte for byte the same on both fixtures, those CTF apps and the
  2.19.6, 3.12.2 and two arm32 corpus builds. The `symbols` table and the IDA, Ghidra
  and radare2 scripts cut a qualified name at 200 already; the cut gains its backslash
  there, on 5 names of the clean fixture and 8 of the 2.19.6 build. Closes #94.

- **A crafted pool cannot make the const lists cost a product.** Nothing bounds how
  many pool slots name one object, or how many refs share one RO data string, and the
  const list paths paid for each again: an Array was resolved once per slot naming it,
  in `constants` and in the labels that every command naming pool entries builds,
  `quoted()` escaped all of a long string before cutting it to 200, and the fill decoded
  a RO data string once per ref on it, and once per string over bytes that strings
  overlapping it had decoded already. On stand-in pools, 3,000 slots reaching one 3,000
  element list took 0.34s to label and printed 62 MB from `constants` (123 MB with
  `-j`), and 3,000 lists of one 20,000 character string made 60 MB of labels and of
  `constants`; 3,000 refs on one such string in RO data made a 60 MB fill, and a 33 KB
  image of strings 16 bytes apart, each running to its end, filled 34M characters and
  127 MB of `constants`. Each Array and string is now resolved, decoded and quoted once,
  `quoted()` reads no further than its cut, the fill refuses RO data strings that come
  to more characters than the file has bytes, which only overlapping ones can (the 13
  arm32 corpus builds use 15% of that), and `constants` prints each thing once: a slot
  reaching a list already listed says `same as 0x...`, and a string whose escaped text
  runs past 200 characters is whole where it first appears and `same as 0x...[i]` where
  it comes back; `-j` says both with `same_as`. The same pools label in under 0.01s,
  list in under 1 MB, and fill in 0.3 MB. `constants`, its
  `-j` and exports at tiers 1 to 3 (1 and 2 for the corpus builds) are byte for byte the
  same on both fixtures, the two CTF apps in ctfbench and the 3.12.2 and two arm32
  corpus builds: none names an Array from two slots or holds a list string over 25
  characters. Closes #91.

- **A string in a const list label is cut at 200 like any literal.** `const[N]{...}`
  printed its string elements whole, where the same string in its own slot is cut, so
  one long string cost its length at every slot and use site naming the list. Closes
  #92.

- **`constants` quotes a list's string elements.** `constants` and `export`'s
  `constants.txt` printed them bare, joined by `, `, so a crafted list could not be read
  back: `["a, b"]` read as two elements, `"0x10"` as the int 0x10, and `""` as a gap.
  They print as the `const[N]{...}` label prints them now, in quotes with a quote inside
  escaped, and whole. Of the 39 lists in the fixtures, the two CTF apps in ctfbench and
  the 3.12.2 and two arm32 corpus builds, the 18 that hold a string change by their
  quotes alone and the rest not at all; none of them was ambiguous before. Closes #88.

- **A quote in a string literal does not end it.** A literal printed between double quotes
  kept a `"` in it raw, so on its line the literal ended early and what followed read as
  code: a string `a" ; isAdmin = true; x = "b` lifted to three statements, and the clean
  fixture's ASCII table read as `"... !"` and then code. The quote is `\"` now wherever a
  literal is quoted, a pool label at every tier and a const list element, and
  `xrefs string` and `strings -g` take it as typed or as printed. A literal whose
  escaped text runs past 200 characters is cut at the end of an escape; 6 cuts in the
  pools of both fixtures, the two CTF apps in ctfbench and arm32-2.19.6 left half of one.
  Over their exports at tiers 1 to 3 (1 and 2 for arm32), 669 lines change: 477 by the
  escape alone, and 192 are long literals whose cut moved. Nothing else does. The arm64
  disasm samples the tests pin move by 6 and 2 lines, all such notes, and are
  regenerated. Closes #83.

- **A function nested too deeply to structure prints its rows.** `structure` and the
  renderers recurse once for each level of nesting, so a range of 500 conditionals
  nested in each other, which only a crafted binary holds, ran out of Python's stack:
  `export -t 2`, `decompile` and `lift` raised RecursionError and exited 3, a bug in
  jadart. Such a function now prints its instructions at their addresses, under
  `// nested too deeply to structure`, and the rest of the output goes on; cfgcheck
  counts it apart. Nothing in the fixtures or the corpus nests that deep, and their
  output is unchanged. Closes #81.

- **A function cut short says where it goes on.** The instruction cut stops a long
  function after 4,000 instructions. A conditional there whose target is earlier had its
  not-taken arm recorded nowhere, so `mov; cmp; b.gt #0x0` printed as a loop with no way
  out, `while (true) { }` at tier 3 and an `if` with an empty arm inside one at tier 2,
  and a last instruction that falls through ended the body with nothing said. A branch into the part left out printed as `goto sub_0x...`,
  which names another function, though the address is inside this one: 2,679 lines in
  the 46 cut ranges of the corpus's 26 builds. Each now reads
  `goto 0x...;  // TRUNCATED: past the instruction cut`, the address as `disasm` prints
  it, and cfgcheck checks the fallthrough past the cut is printed. No range of the
  fixtures is cut, so their output is unchanged; on the corpus, `export -t 2` adds one
  such line, to `ColorScheme.fromSeed` in five arm32 builds, and changes no other. Closes
  #70.

- **A branch's condition reads the compare arm32 puts further back.** The condition was
  read from the instruction right before the branch, and on arm32 that is often not the
  compare: 8,606 of arm32-2.19.6's tier 2 conditions printed as `? op ?`. It now reads a
  double compared with `vcmp.f64` then `vmrs`, the 64-bit equality `cmp; cmpeq` as
  `a == b && c == d` (and `bne` as its negation), the Smi tag test `asrs rD, rS, #1; blo`
  as `(rS & 1) == 0`, and a second branch on the same compare, which starts a block of its
  own, from its one predecessor when that falls into it on a branch that sets no flags. A
  floating-point `vs` is the NaN test it is, `isNaN(d0) || isNaN(d1)`, where it printed
  `d0 vs d1`. A condition with `&&` or `||` negates as a whole, `a != b || c != d`, where
  flipping its first operator alone gave `a != b && c == d`, and a negated `!(c)` is `c`.
  On arm32-2.19.6's `export -t 2` 48 condition lines hold a `?` where 8,606 did, and on
  the clean fixture 31 at tier 2 and 57 at tier 3 where 105 and 131 did. Only condition
  lines change, 8,558 on arm32-2.19.6, 291 and 245 on the clean fixture at tiers 2 and 3;
  the obfuscated fixture's export is unchanged. Part of #70.

- **Tier 2 prints the code no edge reaches.** It placed only the blocks the entry reaches,
  so a block that only an exception edge, a jump through a register or a second entry
  leads to was in no statement, and nothing in the output said so: in 1.2.0, 8,580 of the
  clean fixture's 457,622 instructions, many of them catch entries that open with
  `sub x15, x29, #imm` right after a `ret` or a `b`. `decompile -t 2` and `export -t 2`
  now place every block, the unreached ones after everything else. A section that no block
  branches into, including the code after a trap that #57 places, follows a note,
  `// reached by no edge in this graph`, that lists what it can be: a catch entry, another
  entry point, a jump through a register, or dead code. An unreached tangle too deeply
  nested to structure is counted in a note instead, so that placing it cannot turn a
  crafted binary into a crash (#81 is the same limit on reachable code). Every decoded
  instruction of the clean fixture and arm32-2.19.6 is now in tier 2. The export only
  gains lines: 7,305 with 221 notes on the clean fixture, 2,964 with 70 on the obfuscated
  one, 2,001 with 56 on arm32-2.19.6. Tier 3 is unchanged, since `strip_boilerplate`
  leaves the stack check's slow path unreached on purpose. Closes #67.

- **Literals, two header fields and container listings print escaped too.** #74 escaped
  names; string literals went through `printable()`, which escaped C0 controls, DEL,
  surrogates and NEL/LS/PS and let C1 controls and format characters through, so a literal
  holding U+202E reversed the line it was printed on. On the clean fixture `strings.txt`
  carried 150 raw C1 characters, three bidi embedding characters, two soft hyphens and two
  no-break spaces. `printable()` now escapes what a name does (`fill._hides`): `\xNN`
  below 0x100, `\uNNNN`, and `\UNNNNNNNN` past the BMP, where `\u` would read ambiguously;
  a string that needs no escape is returned without a walk over it. `info` escapes the
  header's `features`, and its version hash, which `--lenient` prints unvetted. A
  container's member paths in `assets.txt` and in `summary.txt`'s "worth a look", its ABI
  directories in `container.txt` and the NOTICES package names in `dependencies.txt` are
  escaped like names. A pool label is the string as printed, so these strings print
  escaped in `disasm`, `decompile`, `xrefs` and the pool listings as well; on the clean,
  obfuscated and arm32-2.19.6 binaries, across `functions`, `classes`, `libraries`,
  `selectors`, `symbols`, `strings`, `info`, `constants` and `export -t 2`, that is 54
  lines, each the old line with only the new escapes. `xrefs string`, `strings -g` and
  `libraries -g` take a pattern as typed or as printed. An emoji built with U+200D or
  U+FE0F shows those as escapes. A signature library hashes pool labels, so one built
  before this may miss a function whose first instructions load such a string; on both
  fixtures the libraries come out identical. Closes #78.

- **Names from the binary print escaped, and read back that way.** Function, class,
  field and library names come out of the same strings as literals, so a crafted snapshot
  can put an escape sequence, a carriage return, a bidi override or a zero width space in
  one, and so can a hand-written `--sigs` library or the ELF symbol table. Literals were
  escaped with `printable()`; names reached every text surface raw, so a terminal ran the
  escape sequence and an agent read the bytes. Every name is now escaped the way `symbols`
  and `hook` already escaped theirs (`fill.visible`, moved from `interop`), as a `\u`
  escape, and the escaped spelling is what `decompile`, `xrefs`, `disasm`, `lift`, `hook`
  and `symbols -f` take back. `-j` carries the escaped names too, and so do the names the
  Python API returns (`program()`, `selectors()`, `decompile()`); `program().strings`
  stays the raw literals. `symbols -j` and the hook and symbol scripts keep a name as
  written, as they did, and escape it where they print it. A name the compiler wrote
  needs no escape and costs an `isprintable()` and a regex search, and the output of
  `functions`, `classes`, `libraries`, `selectors`, `strings`, `symbols` and `export -t 2`
  on both fixtures and arm32-2.19.6 is byte-identical to before. Closes #74.

- **The fence check reads `.MD` and `.markdown` files, and a heading after a quote in a
  list.** `--tracked` asked git for `*.md`, which it matches case sensitively, so
  `Guide.MD` and `notes.markdown`, which GitHub renders, were never checked; it asks for
  both extensions in any case now. And a quote marker after a list marker (`- > # x`)
  under HTML was not read as the heading line it is, which holds what the HTML above it
  left open; it is refused now, as `- # x` was. The docs in the repository still pass.
  Part of #48.

- **The fence check reads HTML anywhere in a line, and an element left open to the end.**
  It checked HTML only on a line opening with `<`, so `# <br> <table><tr><td>` put the
  rest of the page inside a heading and `* [<b>]` left a bold element open over it. No
  HTML may stand in a line of Markdown now, outside a code span, an autolink or an escape.
  Code spans are read a line at a time, which is how a renderer reads them when no earlier
  line of the paragraph leaves a run of backticks to pair with a later one and no link's
  destination, title or reference label takes one first, so `<` markup in a code span
  after either is refused, and a table row is read cell by cell too. YAML front matter is
  read as Markdown, since markdown-it and cmark render it. A top-level table, row, cell,
  div or p left open to the end of the file held the rest of the page and was not
  reported. Each now ends with its own end tag, in the order they opened, read with one
  stack of open elements, which a `<div></div>` in a list cannot pop for one left open at
  the top. An end tag closes one opened on an earlier line only where it is sure to be
  HTML, on the first line of a block at column 0 or in a block a block tag opens, since
  `    </div>` after a blank line or `-     </div>` after a paragraph is code.
  Three code spans in EVAL.md and FINDINGS.md that went on to a second line now fit on
  one, the issue template's title says `VERSION` where it said `<version>`, and the docs
  pass. Closes #48.

- **A signature library survives a crafted reference, and its lines are read to a bound.**
  `save()` wrote each name raw after a tab, so a name holding a line break split its entry
  and `load()` refused the library it had just written, and a name ending in `\r` came
  back without it. Names come from the reference binary, so only a crafted one has such a
  name: `build()` now leaves that function unsigned, and a `# from` source path, which is
  only shown, has its line breaks spelled out, as well as any byte that is not UTF-8,
  which raised an untyped error from `save()`. And after a valid header a line with no
  newline was read whole, so `--sigs <(printf '# jadart-signatures-1\n'; cat /dev/zero)`
  read until memory ran out; a line longer than 1 MiB is now refused with its path and
  number, an input error, in 0.15 s for that command. A library built from the clean
  fixture is byte-identical to before. Closes #49.

- **`xrefs` says which matching entries no code loads, instead of dropping them.** #22
  listed only the pool entries with a direct load, so `xrefs FILE string e` counted 1,113
  of the 1,444 entries 1.1.0 reported, with nothing said about the 331 left out, and
  `ifAbsent`, which matches 5 entries none of them loaded directly, answered "nothing
  matching 'ifAbsent' was referenced" and exited 1. No direct load is not no reference: a
  closure or a value built at runtime can reach the entry. The listing still keeps to the
  entries with loads; the text output then says how many matched with none, `-j` lists
  them under `"unloaded"`, and a pattern or pool offset that matches only such entries
  lists them, says so and exits 0, as 1.1.0 did; its `-j` is `"ok": true` with
  `"count": 0`, where 1.2.0 gave `"ok": false`. With `--class` nothing changes, and no
  `"unloaded"` is reported. A miss on an explicit `string` or `pool` kind no longer says
  it looked for a function, which only the 1.1.0 form does. Closes #62.

- **The call graph counts arm32's register calls.** An indirect call site was counted on
  `mn == "blr"`, arm64's name, so arm32's `blx rN` never counted: `functions -j` gave
  `"indirect": 0` for every function of all 13 arm32 corpus builds, and the graph's opaque
  site count was 0, which reads as every indirect call resolved. The call is read off the
  instruction word now (`branches.indirect_call`), as #44 did for direct calls, and the
  word test agrees with capstone on every `blr` of both fixtures and every `blx rN` of the
  13 arm32 builds. arm32-2.19.6's graph holds 6,332 indirect sites in 2,322 ranges, all
  opaque, since only arm64's dispatch is attributed to a selector; the 200 functions
  `functions -j` lists there by default carry 308 of them. Both arm64 fixtures are
  unchanged, at 5,370 indirect sites on the clean one. Closes #54.

- **A conditional branch at the 4,000-instruction cut keeps its taken edge.** When the
  last instruction decoded was a conditional branch whose target lay past the cut,
  `build_cfg` recorded the target neither as a successor nor as the block's exit, so tier
  2 printed an `if` with both arms empty, as if the branch went nowhere. It is the block's
  exit now, and prints as `if (cond) { goto sub_0x...; }`. One range is cut this way in
  the corpus: dart:core's top-level `_createTables` on arm32-3.6.2, 23,680 bytes, which
  `export` does not render, so no export changes. `tools/cfgcheck.py` reported it as the
  one edge violation of that build; it now also checks every branch target capstone reads
  against the graph, which flags that range and nothing else on main's graph across both
  fixtures and the 13 arm32 builds, and 0 now. Closes #58.

- **Tier 2 prints every label a goto names again.** Since 1.2.0 a branch out of the
  function printed `goto sub_0x...` by rebinding the name of `render`'s own label printer,
  so every `L_0x...:` after it in the same body printed nothing while the goto naming it
  stayed: 17 such gotos in the clean fixture's `export -t 2` and 4 on arm32-2.19.6, none
  now. On top of the trap fix below, which already removed one of the 17, the only lines
  that change are the 16 and the 4 labels put back. Closes #66.

- **Tier 2 stops at a trap.** `build_cfg` ended a block only at a branch or a return, so a
  `brk` (arm64) or `bkpt` (arm32) inside a range had an edge to the instruction after it,
  and tier 2 printed the code there as what runs next: 939 `brk` on the clean fixture and
  519 `bkpt` on arm32-2.19.6. Dart puts one after a call that does not return, so that
  code is reached, when at all, by a branch from somewhere else or by an exception. The
  clean fixture's `export -t 2` printed a `goto` straight after a trap 497 times, and
  arm32-2.19.6's 155. A trap now ends its block with no successor (`cfg.TRAPS`: `brk`,
  `hlt`, `udf`, `bkpt`, and capstone's arm32 `trap`). The code after one is still printed,
  as its own labelled section, because it can be a catch entry, which only an exception
  edge leads to: placing only what the entry reaches would have dropped 182 instructions
  in 12 sections of the clean fixture, 5 of them opening with the stack reset a catch
  entry starts with. On both fixtures and arm32-2.19.6, tier 2 prints every instruction it
  printed before and no other. `tools/cfgcheck.py` now reads traps off the instruction
  word, and finds the 939 and the 519 on the old graph and none now. This changes
  `decompile -t 2` and `export -t 2` on arm64 as well as arm32: 87 files of the clean
  fixture's export and 47 of arm32-2.19.6's. Tier 3 keeps the old graph and its output is
  unchanged: with the rule, the concurrent modification guard in `forEach` printed as a
  field compared with itself, a frame slot read back as the field it was loaded from.
  Tier 3 now names such a slot across a call (#64, above), and still keeps the old
  graph, because the edge past a trap also hides weaknesses in its walk that the rule
  would expose. Closes #57.

## 1.2.0 - 2026-10-03

Upgrading from 1.1.0. The `--json` shape is unchanged and only gains fields, but some
values a script may hold on to are different now:

- Every printed address is a virtual address, `_kDartIsolateSnapshotInstructions` plus the
  pc_offset, where 1.1.0 printed `.text+0x..`.
- A bare number given as an address is read as a virtual address when it lands inside the
  image. `.text+`, `isolate+` and `+` keep the pc_offset reading.
- A range with no name is labelled `sub_0x<va>`, where it was `sub_0x<pc_offset>`.
- A bug in jadart exits 3, where it exited 2 as though the input were bad.
- `verify` prints two lines when every gate passes; `-v` prints the table.
- A selector name that rested on a tied vote is no longer printed.
- `xrefs` on a string or a pool entry lists only the entries some code loads directly.
  1.1.0 also listed the matching ones with no direct load, under "no direct loads found":
  on the clean fixture `xrefs FILE e -j` counted 1,444 and counts 1,113, and a pattern
  only such entries match, such as `ifAbsent`, exits 1 where it exited 0. On arm32 the
  same query exits 1 with the reason. A pattern spelled `string`, `pool` or `function` is
  read as the kind now, and exits 2 without a pattern.
- From Python, a path that does not exist raises `InputError`, a `JadartError`, where
  1.1.0 let `FileNotFoundError` through, so code catching `OSError` there has to catch
  `jadart.JadartError`. A crafted file raises a `JadartError` too, not a builtin.
- `--json` names a container's member in `"file"` (`app.apk!lib/arm64-v8a/libapp.so`)
  where 1.1.0 gave a temp path that was already deleted.

### Added

- **`jadart symbols`: the names, at addresses other tools can use.** Every code range with
  its virtual address, file offset, size and the address calls actually enter at, as a
  table, as JSON, or as a script for radare2, Ghidra or IDA that names all of them inside
  the tool. It shares the address model the rest of the release moved to: every address is
  `_kDartIsolateSnapshotInstructions` plus the pc_offset, so a rebased load lines up on its
  own. Verified against the same binary loaded normally, at
  `-B 0x7000000000` in radare2, and imported into Ghidra with `-loader-imagebase`.
  - A script applies nothing to the wrong binary. It resolves the anchor, checks its size
    and then the first bytes of three known functions, and stops on any mismatch: the
    clean fixture's script against the obfuscated build stops at the size, and against a
    copy with one byte flipped inside a checked function it stops at the bytes.
  - Ranges get the bounds the snapshot records, which an analyser cannot work out, because
    a Dart range often ends in a call to a stub that does not return and analysis carries
    on into the next function. On the clean fixture's 8194 ranges, radare2 6.0.9 left to
    itself (`aaa`) finds 6707 of the starts, runs 652 functions past their end and never
    finds 1487; with the script it finds all 8194 and runs none past its end. 65 bodies
    come back shorter than the range, where radare2 ends at a return it can see: the range
    is still flagged from its start, so no code is attributed to the wrong function. That
    holds on a fresh session, after a full `aaa`, and when the script is applied twice.
    Ghidra gives 8194 of 8194 with the exact recorded body, with and without auto analysis,
    and 11051 of 11051 on an iOS dylib; IDA the same against a model of its API.
  - Functions whose Code has a monomorphic entry get a second label where calls land. Such
    a range opens on the switchable-call miss handler, so a label at the range start is on
    code normal calls never execute; the entry is `kPolymorphicEntryOffsetAOT` bytes in (24
    on arm64). 78 ranges on the clean fixture, 83 on iOS, and every one of them carries the
    miss handler's `br x16` at +4, which is what makes the claim checkable.
  - Names on a command line are reduced to `[A-Za-z0-9_]` plus the address, so they are
    unique and cannot be read as a pipe, a redirect or a backtick by the tool consuming
    them. The Dart name as written travels as base64, and invisible characters (bidi
    overrides, zero width, newlines) are escaped to `\uXXXX`.
- **`jadart hook`: a Frida script on the right address, reading the right registers.**
  Android arm64, observation only: `onEnter` and `onLeave` log and nothing is written to
  the process. It waits for `libapp.so` through `Process.attachModuleObserver`, resolves
  the anchor as an export, checks the bytes, and attaches at the entry calls enter at.
  - It reads arguments where the release and the function kind actually put them. From
    Dart 3.4 the fixed parameters of most functions arrive in `x1, x2, x3, x5, x6, x7`;
    before 3.4, and for closures, tear-offs, `dyn:` forwarders, dispatchers, method
    extractors, FFI trampolines, field initializers and irregexp functions in every
    release, they are on the Dart stack with the **last** argument at `[x15+0]`. The
    snapshot hash pins one Dart minor and the Function kind is in the snapshot, so the
    script picks the source rather than guessing, and prints the stack slots either way,
    because whether the global type flow analysis kept one function on the stack is not
    recorded in the snapshot.
  - Values print raw with both readings where the snapshot cannot settle it: an even word
    is shown as a Smi and as an unboxed int, `x22` is named as null, and an odd word is
    named as an object only when it lies in the compressed heap (upper half matching `x28`)
    and its header's class id is one the snapshot has a class for. Class ids come from the
    snapshot's own Class objects plus the epoch's table for the VM's predefined ones.
  - The entry and the bytes it checks have to lie inside the instructions image, and the
    entry inside its own range. Those offsets come from the snapshot, so a crafted one can
    put them anywhere: a Code flagged as having a monomorphic entry but only 8 bytes long
    sends the entry past the end of the image, where the byte slice is empty and the
    script's comparison of no bytes against no bytes passes, which would attach to a live
    process at an address nothing verified. Both bounds are refused with the reason.
  - A code range that starts outside the instructions image gets no address, and how many
    were dropped is said rather than left to read as a binary with fewer functions. When
    every range is outside, that is refused instead of reported as an empty answer.
  - Ambiguity is refused, not guessed: a bare name matching several ranges lists the
    candidates with their addresses and libraries (59% of named ranges share a name), and
    an address has to be a range start or its entry. Anything but Android arm64 is refused
    with the reason.
  - Tested against a running app: hooking a small CTF build on an emulator logged the
    receiver in `x1`, the submitted string in `x2` as `_OneByteString`, and the verdict
    function returning a `Bool`. For comparison, blutter's template reads every argument
    from `x15 + 8*i`, which on Dart 3 holds none of the register-passed ones and whose
    index 0 is the last stack argument rather than the first; its hook address is a
    `0xdeadbeef` placeholder and its first line throws until hand-edited.
- What was run against the real tool, and what was not. The radare2 script was applied in
  radare2 6.0.9 and the Ghidra script imported and run headless under Ghidra 12.1.4
  (PyGhidra). IDA was not available, so its script was checked against a model of
  `ida_funcs`/`ida_name`/`ida_bytes` that enforces IDA's own rules (no overlapping
  functions, `get_func` containment, `get_next_func` ordering) over the real file bytes.
  The script itself says so in its header. That verifies the logic, not IDA's behaviour.
- What is measured here and what is not. The address model is checked on 58 ELF builds and
  an iOS dylib, 546,037 ranges, with no disagreement. The monomorphic entry offset is
  measured on arm64 (2.19.6, 3.0.6, 3.2.6, 3.12.2) and arm32 (3.4.4); the x64 and riscv
  entries in `AOT_ENTRY_OFFSET` are read from the SDK and not measured, because no corpus
  binary targets them, so `entry_va` on those targets is the SDK's number rather than one
  this code has seen. That a range with no Code object has no monomorphic entry rests on
  the obfuscated arm64 fixture, the only obfuscated build here. The register convention
  was confirmed by a def-use scan over every range of 3.3.4, 3.4.4 and 3.12.2, and the
  class-id shift and width by disassembling the real prologues.
- **`xrefs` takes the kind to look for.** `jadart xrefs FILE KIND PATTERN`, with `KIND`
  one of `string`, `pool` or `function`, so a pattern that is both a string in the pool
  and a function name, such as `Future.` on the clean fixture, answers the question asked.
  `--exact` matches a pool string whole rather than as a substring, and for a string or a
  pool entry `--class NAME` keeps only the references from code owned by that class. The
  1.1.0 form, `xrefs FILE PATTERN`, still works and says which kind it took
  (`// resolved as string`). An unknown kind is an input error, exit 2. A pool entry no
  code loads directly is no longer listed; see the list above. (#22)
- **Exit code 3 means a bug in jadart, not in the file.** Sixteen handlers caught every
  exception and reported it as a problem with the input, so pointing a command at
  `libflutter.so` printed a symbol name and exited 2. They catch `JadartError` only now;
  anything else exits 3, names the exception type, and points at `JADART_DEBUG=1` for the
  traceback. Under `-j` it is still one JSON document, with `"internal": true`.
- **An agent skill that installs with one copy.** `skills/flutter-reverse-engineering/`
  holds `SKILL.md` in the layout agent runtimes look for, and the README says how to wire
  it into Claude Code or any other runtime. A test checks its frontmatter, because a skill
  whose name does not match its directory is never offered to the agent.

### Changed

- **Addresses are virtual addresses, not `.text+0x..`.** Every address Jadart printed was
  an offset into the isolate instructions image, labelled as though it were an offset into
  `.text`. The two start at different places, because `.text` also holds the VM
  instructions image in front of the isolate one, so the label named code somewhere else
  entirely: 0x16a80 out on the clean fixture, and a different amount per build (0x5980 on
  2.19.6, 0x6dc0 on arm32-3.11.5, 0x15f80 on x86_64, 0xc000 on iOS). Anyone pasting one
  into IDA, Ghidra, radare2 or Frida landed inside a different function, and nothing in the
  output offered an address that did work.
  - `functions`, `disasm`, `lift`, `decompile`, `xrefs`, `ffi` and `export` now print the
    virtual address, which is the value of `_kDartIsolateSnapshotInstructions` plus the
    pc_offset. Verified on 58 ELF builds and an iOS dylib against the container's own
    section headers, and against radare2 and Ghidra on the fixtures.
  - `disasm` also rebases the addresses inside a listing and the target of a branch or an
    `adr`, which capstone renders as a pc_offset (80 `adr` on the clean fixture). Every
    address inside the pipeline stays a pc_offset, which is what the object pool, the call
    graph and the lifter are keyed on. In `-j` the `operands` string is left exactly as
    capstone rendered it, so a consumer that parsed it before reads the same thing, and the
    rebased address is a new `target_va` beside it.
  - `functions` prints the rule above the table, and `info` gained an `[addresses]` block
    with the anchor symbol, its address and its file offset. `info -j` carries the same as
    an `anchor` object plus `address_rule`, so a caller holding a pc_offset can do the
    arithmetic without knowing where to look.
  - Every `-j` record that has a `pc_offset` now has the `va` for it as well.
  - A number typed as an address is read as a virtual address when it lands inside the
    image, which is the form now printed, so anything jadart prints can be pasted back and
    reach what it named. `disasm` prints `0x13ef44` inside `FormatException.`, and the
    pc_offset reading returned `sub_0x13ee74` for it; 2506 of the clean fixture's addresses
    sit in the window where the two readings overlap. `.text+`, `isolate+` and `+` still
    mean the pc_offset, for anything written against the older output, and `va+` forces the
    address reading.
- **`jadart functions` is twice as fast, and draws the same graph.** Building the call
  graph ran every code range through capstone and parsed the operand text back into
  numbers, about 0.73 s of the 0.89 s the command took on the clean fixture. A `bl` is
  one fixed opcode with its target in the low 26 bits, so direct edges now come off the
  raw instruction words, found with byte slicing and a regex in about 10 ms for the whole
  image. Capstone still reads the ranges that need operand text, and only those: a `blr`
  in a range that also loads from the dispatch table, since that is the only kind of
  `blr` the dispatch detector can name, and a pool load that could name a function,
  including the two instruction far form. A range decoded for dispatch alone stops at its
  last `blr`. That leaves 17 to 20% of the ranges and 28 to 34% of the instructions for
  capstone across the corpus, and the median `functions` run goes from 0.905 s to 0.458 s
  with peak memory unchanged; `xrefs` on a function name takes the same path. Pool loads
  are read with `_word_load` and `_word_add_pp`, the decoders `xrefs` gained in #27, so
  there is one reading of a pool access rather than two; both agree with capstone's own
  text on every one of the 7,755,621 instructions in the corpus, and a test holds that
  on the fixtures. The graph was compared field by field, list order included, against
  the full decode on sixteen arm64 binaries from Dart 2.19.6 to 3.12.2, with virtual
  sites on and off and with no snapshot names, and every one matches. It is exact because
  capstone decodes every word of every range on all of them, so the words read here are
  the words it would have printed. That premise is about real code. On crafted input it
  can fail: capstone stops at the first word it cannot decode and drops everything after
  it without saying so, while the word reader carries on, so a `bl` placed after a junk
  word now appears in the graph where it used to vanish. A range that still goes to
  capstone keeps the old stopping point. The silent stop itself predates this and is
  filed as #29. An arm32 image keeps the full sweep; the report said
  arm32 raises instead, but capstone's arm backend decodes it, and its graph is unchanged.
  The benchmark baseline was retaken with this, and it is also the first to record #27:
  `xrefs` on a string went from 0.666 s to 0.158 s there. Closes #17.
- **A container is read in place, and nothing is written to disk.** Pointing any command
  at an APK or IPA used to copy the snapshot member into a `jadart-` temp directory, read
  the copy back, and remove the directory from an `atexit` hook. Since Android Gradle
  Plugin 3.6 a release APK stores native libraries uncompressed so the loader can map them,
  so `libapp.so` now comes straight out of the central directory: 1 ms for 4.2 MB, and a
  container that does deflate its libraries still works because zipfile inflates into
  memory just the same. Three things follow. A killed process leaves nothing behind, where
  before every SIGKILL leaked a full copy of someone's app into the temp directory, because
  `atexit` does not run; there was a fortnight old orphan in the temp directory here when
  this was written. No command asks for a temp file at all now, so nothing depends on
  finding a writable one. And `verify` reads the member once rather than twice, because the
  bytes are read once and handed to both readers instead of each opening the file for
  itself. The process wide cache that stopped one APK being unpacked three times is gone
  with the unpacking: a second call re-reads the member for about a millisecond, against
  the seventy the parse behind it takes, and holds no state between calls in exchange.
  `jadart.source` holds the new reader; `export.resolve_input` and `export.resolve_cached`
  are gone, both implementation under `jadart.*`. Closes #18.
- **A container member is inflated under a bound, not after one.** The size a zip declares
  for a member was checked before reading it, and then `ZipExtFile.read()` with no
  argument asked zlib for up to a gigabyte before truncating the result to that declared
  size, so the check was consulted only after the memory had been spent. A 199 KB archive
  declaring a four byte member and holding a 200 MB deflate stream reached 422 MB of
  resident memory. The member is now read a megabyte at a time and never past the size it
  declared, so the same archive reaches 22 MB and fails on its own bad CRC, which is the
  right answer for an archive that lies about a member. A test measures the peak against a
  control container of the same shape holding nothing, and fails on the unbounded read.
- **`--json` reports the file it actually read.** `jadart -j info app.apk` used to put the
  temp path in `"file"`, which named a directory that no longer existed by the time the
  caller read the document. It now names the container and the member it picked, as
  `app.apk!lib/arm64-v8a/libapp.so`. A binary named directly, or found inside a directory
  the user named, still reports its own path, so the field stays openable wherever a file
  exists to open. A path that does not exist now says "no such file or directory" from
  every entry point; the CLI and the library used to answer that with two different
  sentences.
- **`xrefs` on a string or a pool entry reads the instruction words.** It found pool loads
  by disassembling every code range; it now reads the near `ldr` off `x27` and the far
  `add` off `x27` from the raw words, and drops the base when a later word writes that
  register. Output is identical on every pool entry of both fixtures, and the `xrefs`
  workload went from 1.32 s to 0.35 s on that change's own measurement. On arm32 it
  refuses with the reason: 1.1.0 looked for `x27` there too, which arm32 code never uses,
  and answered "no direct loads found" for strings the code does load. Closes #16.
- **`verify` says it once.** A pass printed 22 lines; it prints the tally and the verdict
  now, `-v` prints every gate, and a failure always prints in full and names the gate.
- **The repository.** CI is off, and `./check.sh` runs what CI ran: the suite, the
  acceptance gates on both fixtures, the measured claims and an install with no capstone,
  with `--full` adding the CFG checks, the determinism diff across two hash seeds and the
  benchmark. `tools/bench.py --check` holds every guarded workload to a committed baseline
  (#23). Pull requests need the maintainer's review (#21).

### Fixed

- **A function with no name is labelled by its address, and the label reads back.** An
  anonymous range printed as `sub_0x<pc_offset>` beside a column of virtual addresses, and
  no command accepted the label as input. Its number was the only handle a lifted body
  gave for the call, and pasted back it was read as an address: 799 of the clean fixture's
  2,254 such labels fell inside the image window and reached a different function, exit 0.
  The label is now `sub_0x<va>`, the address the rest of the output prints, or the
  pc_offset when the binary has no anchor symbol, and every command that takes a symbol
  reads it back: over all 2,254 anonymous ranges of the clean fixture and 7,987 of the obf
  one, the label and the number in it reach the range they name. This moves output bytes,
  and nothing else: the `name` column of `functions` and its `-j` `label` field, an
  unnamed call in a lifted body, a `goto` out of a function, the header of `disasm`,
  `lift` or `xrefs` and the `name` of `xrefs -j` for an anonymous range, and the functions
  `ffi` lists under a library. Named ranges, the `symbols` exports and every `pc_offset`
  and `va` field are unchanged. Closes #40.
- **Tier 2 ends an arm32 function where it returns.** The control-flow graph ended a block
  only at `b`, `ret`, `br`, `bx` and the conditional branches, so arm32's usual return,
  `pop {fp, pc}`, got an edge to whatever code followed it, and `decompile -t 2` and
  `export -t 2` rendered that code as if it ran after the return, in a quarter of the
  functions of every arm32 build. An indirect jump (`ldr pc, [r4, #3]`) and every
  conditional form (`popne`, `bxeq lr`, `ldrne pc, [sl, #imm]`) were missed the same way.
  Which instruction leaves the function is now read off its word (`branches.a32_exit`),
  which agrees with capstone on every one of the 131,382 such words in the 13 arm32 corpus
  builds: an unconditional one ends its block with no successor, a conditional one with an
  exit beside the fallthrough. A return prints `return;`, a conditional one `if (cond) {
  return; }`. `tools/cfgcheck.py` passed the wrong graph, because it compares the
  rendering against the graph it is handed; it now also judges the graph itself by
  capstone's reading of each word, which finds 3,434 violations on arm32-2.19.6 on the old
  graph and 0 now, and `check.sh --full` runs it on fixed arm32 words and on that build
  when present. arm64 output is unchanged. Closes #45.
- **`decompile`, `export` and `lift` print code addresses as virtual addresses.** Since
  #34 each method's header is a virtual address, and `disasm` rebases every branch, call
  and `adr` target, but the body under the header printed capstone's operand, a pc_offset:
  `bl #0x19ebf0` under `// 0x1ee6a8`. Inside the image window such a number is read back
  as a virtual address, so pasting it answered with a different function and exit 0, and
  another tool landed short by the anchor. Tier 1 did this for every call, every branch
  leaving the function and every `adr`, tier 2 for every call it does not name and every
  `adr`, and tier 3 for `adr`, in the text and `-j` forms. All three now print through the
  rebase `disasm` uses: `bl 0x2d5670`, `blne 0x355514`, `adr x10, 0x2d93f8`. Over `export`
  of both fixtures at every tier and of arm32-2.19.6 at tiers 1 and 2, the 83,897 such
  operands are rewritten, 0 remain, and every other line, block labels included, is
  unchanged. Closes #43.
- **The call graph draws arm32's conditional calls.** Its decoded walk, which every arm32
  range goes through, drew a direct edge only for a `bl`, so `blls`, `bleq` and `blne`,
  and any other spelling of a call such as `blgt` or `blx #imm`, were dropped without
  being counted: a quarter of arm32's direct edges. `functions` showed `in 0` for the
  stack-overflow stub that 5,310 functions call on arm32-2.19.6, and `xrefs function` said
  nothing called it. The walk now takes a call from the instruction word, as `disasm` has
  since #41. On all 13 arm32 corpus builds the graph holds every direct call
  `branches.row_kinds` finds, 25,527 edges on arm32-2.19.6 where it held 18,537; a call
  into the middle of a range, such as the write-barrier stub's per-register entries, still
  draws no edge, as a plain `bl` to such a target does on arm64. The graphs of both arm64
  fixtures are unchanged. Closes #44.
- **Tier 2 names arm32's conditional calls, as tier 1 does.** Since #41 a callee is found
  from the instruction word, which names `blls` to the stack-overflow stub and `bleq` to
  the null-error stubs, but only where `annotate` was handed the word's row kinds, and the
  tier 2 callers were not. They kept the mnemonic test (`bl` and `b` only), so `export -t
  2` of arm32-2.19.6 named 0 of the 8,375 conditional calls it prints, each a bare
  pc_offset inside the image window. It names 7,046 now, and arm32-3.11.5 7,234 of 8,724,
  each with the note `-t 1` gives the same call; the rest go into a stub past its first
  instruction, which no tier names. A conditional call keeps its condition (`blls ... ; ->
  stub ...`) rather than becoming a `call` that reads as unconditional. `annotate` now
  requires the row kinds, so no caller, tier 3 and the tools included, can fall back to
  the mnemonic test. arm64 output is unchanged: `export -t 2` and `-t 3` of both fixtures
  are byte-identical. Closes #42.
- **A branch into pc_offset 0 to 9 prints its target as an address.** capstone prints a
  target below 10 in decimal (`bl #8`) and the rest in hex (`bl #0xc`), and the check that
  a target read from the instruction word matches the operand looked only for a `#0x`
  number. So a branch, call or `adr` into the first ten bytes of the instructions image
  kept its pc_offset among virtual addresses in `disasm`, got `target_va: null` under
  `-j`, and since #41 lost its tier 1 callee name and block label. The check now reads the
  last number in either spelling, and the rebase keeps what comes before it (`tbz w0, #0,
  #4`). No compiled binary branches there, since pc_offset 0 is the image header, so on
  the fixtures and the arm32 corpus builds every row and every `export` file is unchanged;
  the case needs a crafted binary. Closes #46.
- **A bad `--sigs` file is a typed input error, exit 2.** A missing path, a directory, a
  file that is not a signature library, one that cannot be read, and a malformed line in
  one each escaped `signatures.load()` as a builtin exception (such as
  `FileNotFoundError`, `IsADirectoryError`, `PermissionError`, `ValueError`, `KeyError` or
  `UnicodeDecodeError`), which all nine commands that take `--sigs` reported as a bug in
  jadart: exit 3, a request to file an issue, and `"internal": true` under `-j`. Each is
  now an `InputError` naming the path, and for a bad line its number and what the line
  needs, so a script can tell a bad argument from a crash, as it already could for the
  binary next to it. The first line is read only as far as the header needs, so a file
  that does not start with it is refused at once: `--sigs /dev/zero` read without end
  before, and a large file with no newline was read whole. A library read through a pipe,
  from a process substitution or `/dev/stdin`, still loads. The file is read and written
  as UTF-8 rather than in the locale's encoding. Every line has to be what `jadart
  signatures` writes: the header exactly, a body line as a tag, 16 lowercase hex digits
  and a name, a count of at most 18 digits, and `\n` or `\r\n` line ends. Before, a header
  with spaces around it, `\r` line ends, uppercase or 17-digit hex, and a signed or padded
  count also loaded, and `int(h, 16)` took `+1` or `1_0`. A library `jadart signatures`
  wrote as UTF-8 loads to the same tables as before and saves back to the same bytes; one
  an earlier version wrote under another locale, such as the Windows default, with a
  non-ASCII character in it is refused as not UTF-8 and has to be rebuilt. Closes #38.
- **The skill file and the usage guide render as written again.** The `xrefs` examples
  that #22 added to `SKILL.md` and `docs/usage.md` opened a code block and never closed
  it. Under CommonMark the next fence closed it instead, and the fences after it were
  inverted: examples rendered as prose and prose as code. In `SKILL.md`, which coding
  agents read, that ran to the end of the file, the last 62 lines became one code block
  and 8 of its 13 headings stopped being headings; in `docs/usage.md` it ran until a fence
  with an info string realigned the pairing, and 3 of 11 headings were lost. One closing
  fence in each file puts every heading back, checked with markdown-it in CommonMark mode.
  Closes #39.
  - `check.sh` now runs `tools/fencecheck.py` over every `.md` file in the repository,
    including one not yet added. It walks the fences the way CommonMark pairs them rather
    than counting them, because a fence with an info string cannot close a block, so one
    standing where a closing fence was needed passes a count whenever the total stays
    even. It also reports that fence, which is what `docs/usage.md:291` was before this
    fix. Neither report knows which block lost its closing fence, so both list the blocks
    before it.
  - It checks a small dialect the docs already keep to, and refuses anything outside it
    rather than guess: three-backtick fences, opening at column 0 (a closing one may be
    indented, as CommonMark allows), not in a list, a quote or a footnote, not in HTML,
    and no byte order mark or NUL. A longer or a tilde fence could close a block that a
    missing fence left open and hide it. Any line opening with `<` starts HTML that runs
    to the next blank line, or for a comment block at column 0 to the line holding its
    `-->`, where no fence may stand. HTML other than a comment block starts after a blank
    line or a comment block, and it keeps to a short list of plain tags and attributes,
    closes every tag, quote and comment on its line, writes each closing tag as its name
    and spaces or tabs, leaves no inline or heading element open past it or holding a
    block tag, leaves no block open in a list, a quote or an indent, has no line
    CommonMark can read as a heading, holds none of Markdown's inline syntax (`*`, `_`,
    `~`, `[`, `]`, backslash, backtick) on any of its lines outside a comment block, holds
    no `<` inside a tag or a comment, and quotes any attribute value that is not a run of
    plain characters. A comment may run on only where it starts a new HTML block at column
    0, which every renderer reads to its first `-->`. Renderers disagree about which lines
    start an HTML block (GitHub's follows CommonMark 0.29, markdown-it the 0.31 tags) and
    where some end; a line that starts one is copied into the page as it is, where a
    comment, `<script>`, `<select>`, `<details>` or an open quote hides everything after
    it, and a line that opens with an inline tag and goes on past it is read as a
    paragraph, where CommonMark decides which `<` are tags and a character one reader
    takes as a space and another does not can move where a tag ends. HTML is checked on a
    line that opens with `<` and on the lines after it up to a blank line, or for a
    comment block up to the line holding its `-->`, not later in other lines.
  - Compared with markdown-it on 600,000 generated documents built from fence, list,
    quote, HTML, inline code and invisible-character lines: fencecheck passed 12,993 of
    them, and markdown-it leaves a block open in none. On the 2,031 generated documents in
    the dialect that it passes, deleting any one of their 2,769 closing fences made it
    fail every time. Of 180,000 more, built around HTML, attributes and comments and
    ending in a code block and a paragraph, it passed 15,857; of 600,000 single HTML lines
    built from tag fragments, quotes and invisible characters, 36,811; of 600,000 lines
    opening with an inline tag, 15,143; and of 300,000 tags whose attributes mix quotes,
    `>` and characters some readers take as spaces, 2,186. Parsed as a browser parses
    markdown-it's page, none lost the code block or the paragraph, and neither did any of
    150 of the documents rendered by GitHub. Of 400,000 lines opening with an inline,
    heading or block tag and followed by a heading, a paragraph and a code block, it
    passed 22,281, and of 200,000 paragraphs of two to five HTML and prose lines holding
    emphasis, link and code delimiters, 28,070; none of them left the heading, the
    paragraph or the code block inside an inline or heading element on markdown-it's page,
    nor did any of 100 of the lines rendered by GitHub. Of 120,000 documents mixing prose,
    comment blocks, lists, quotes, headings and HTML lines, it passed 24,313 that hold no
    HTML inside a Markdown heading line, and none of those wrapped, lost or moved a code
    block on markdown-it's page; of 240,000 more putting HTML lines in lists, quotes and
    indents among headings and prose, it passed 32,828, and none of the 31,590 of those
    that hold HTML only on lines the check reads left the rest inside a list, a quote, an
    inline or a heading element.
- **arm32 conditional branches print their target as an address.** Since addresses became
  virtual addresses, a branch target is rebased to match the column beside it, but which
  operands were branch targets was decided from the mnemonic: a list that knew arm64's
  `b.eq` and not arm32's `beq` or `blls`. On arm32 every conditional branch and every
  conditional call kept its pc_offset among virtual addresses with nothing marking it, and
  a pc_offset such as `#0x201e04` falls inside the image's address window, so pasting it
  back answered with the wrong function and exit 0. The print layer now reads the
  instruction word instead (`branches.py`, stdlib only): on both instruction sets the top
  byte fixes whether a word is a PC-relative branch or `adr`, and the immediate field gives
  its target. An operand is printed as an address only when that target is the number
  capstone printed and lies inside the image; otherwise it is left exactly as printed.
  Closes #37.
  - Relative branches left as pc_offsets, counted the way the issue counted them, with
    capstone's detail mode over every word of the image and `blr` excluded by operand kind:
    arm32-2.19.6 48,941 of 86,109 before and 0 after, arm32-3.11.5 45,461 of 84,351 before
    and 0 after, and 0 on both arm64 fixtures before and after.
  - The other two readers that decided from the mnemonic now read the word too, and the
    mnemonic path for block labels is gone rather than kept as a fallback. A conditional
    call names its callee, as `bl` always did: 9,554 more named calls over every range of
    arm32-2.19.6, such as `blls` to the stack-overflow stub. And tier 1 labels a
    conditional branch's target: over every range of arm32-2.19.6, 35,458 labels where
    there were 7,583, including both `blt` in `CertificateException`.
  - This changes arm32 output only. The text listing prints the address in place of the
    pc_offset, and tier 1 numbers its labels in address order, so a function that gains a
    label renumbers the ones after it: `CertificateException` prints `b L3` where it
    printed `b L1`. `disasm -j` only gains: over every range of arm32-2.19.6, 48,839 rows
    gain a `target_va` and 9,554 of those a callee note, and no other field of any row
    moves. On the arm64 fixtures `disasm` text and `-j` over every range, and all three
    `export` tiers, are byte-identical. Two new tests pin a hash of the `disasm` text and
    `-j` of every 32nd range of each fixture.
  - The top-byte tables were checked against capstone over all 2^32 words of each
    instruction set, each decoded at the bases 0x100000 and 0xa3c4000: every
    decodable word of a byte the tables name printed an address that moved with the base,
    and no word of any other byte did, 536,870,912 words on each set with no exception.
  - capstone is pinned below 6 in the `disasm` extra and in `requirements.txt`, because
    the tests pin listings recorded with the 5.0.9 wheel (whose `capstone.__version__`
    reads 5.0.7).
- **A word capstone cannot decode no longer hides the rest of a function.** capstone stops
  at such a word, and `disassemble_range` returned what it had decoded up to there, so
  everything after it was gone from `disasm`, `lift`, `decompile`, `export` and the call
  graph with nothing marking the cut. A range whose second word was junk read as a
  complete one-instruction function, which is the one kind of wrong answer this tool is
  built not to give. The word is now emitted as `.word 0x...` and decoding continues after
  it, which is what objdump does and what the lifter already did with an instruction it
  could not model. Both instruction sets here are fixed width, so stepping to the next
  word is exact rather than a resynchronisation guess.
  - This changes real output, on arm32. The issue expected no corpus binary to contain
    such a word, which holds for the arm64 fixtures: their output is byte-identical. It is
    not true of arm32. `0xe7100c13` appears once each in the 2.19.6, 3.0.6 and 3.1.5
    builds, in the middle of real code, and each was cutting its function short: 178
    instructions per binary come back, and the call graph finds the calls among them, so
    `_IntegerImplementation.~/` on arm32-2.19.6 gains a callee and a caller it always had.
    The other 24 corpus binaries are unchanged.
  - The cap every other path obeys still bounds the output, so a range of nothing but bad
    words cannot make the loop emit more rows than `MAX_INSNS`, and a tail shorter than one
    word is not reported as an instruction.

- **`export` works on every input the other commands take.** Pointing it at a directory
  exited 3, the code that says the defect is in this program rather than in the file, with
  `KeyError: 'resources'`. The summary decided whether to describe the container by reading
  `c["assets"] or c["resources"] or c["native"]`, and no version of `unpack` has ever
  returned the last two. A container with assets never noticed, because `or` stops at the
  first truthy value; anything with none of them reached the second key and raised. That
  is a directory, and also an APK carrying no `flutter_assets`, which the report did not
  mention. A bare `.so` was never affected, because the CLI passes no container for one at
  all, and the report was wrong to say so. The test is now `c["members"]`, which is the same one
  `container.py` uses to decide whether to write `container.txt`, so the summary block and
  the file it points the reader at agree rather than being gated on different things. Two
  tests: one exports from all four inputs and checks that the block and the file appear
  together or not at all, the other compares the keys the summary reads against the keys
  the container walk writes, because `or` will hide the next wrong name exactly as it hid
  this one. While fixing it: the summary named `assets/` on a container that carried none,
  which is a path that is never created, and `jadart export` has always guarded the same
  line on the terminal. It reads `1 member` rather than `1 members` now too, which only
  became reachable once a single member container stopped crashing. Closes #25.
- **G13 checks something now.** It sat in the Tier B table on every run, hardcoded to pass
  with zero checks, waiting for a "both snapshots present" case that `verify_file` never
  produced. It now parses the vm header alongside the isolate one and compares the vm
  snapshot's object count against the isolate snapshot's base object count, which the VM
  itself asserts at load. The two numbers come out of two separately parsed headers, so a
  header misparse on either side is what would make it fail. A container with no vm
  snapshot, such as a stripped binary found by the magic scan, gets a skip that says so.
  Closes #3.
- **The call graph says what it dropped.** A code range that failed to decode was skipped
  with `except Exception: continue`, so the function was simply absent from the graph and
  every count printed beside it looked complete. Those ranges are recorded by pc on
  `CallIndex.undecodable` now, and `functions` prints how many and which. The library
  attribution had the same shape: one failure blanked the library column for every
  function, indistinguishable from a snapshot that records none. It now says why, and only
  swallows a `JadartError`; a defect in this program propagates. `function_table` returns a
  third value, `notes`, carrying both. Closes #5.
- **The operand caches survive between lifts.** `use_target` snapshotted, cleared and
  restored the three operand parser caches on every `lift_function` call, so every
  function started cold and the memoisation the module spends paragraphs justifying never
  paid: over 400 functions the cache was empty when lifting finished. It now returns early
  when the target being bound is the one already bound, which is every arm64 lift. A real
  switch to arm32 still clears and restores, and `export` is byte-identical with and without
  the change. Uncached `canon()` calls over those 400 functions go from 7,771 to 1,187.
  Closes #4.
- **`Function::Kind` is a named table with a measured provenance.** The constructor,
  getter and setter labels, and the instance/static receiver witnesses, were three sets of
  bare numbers commented "for this epoch" and applied to all eighteen. They are now derived
  by name from `FOR_EACH_RAW_FUNCTION_KIND`, and that list was fetched from `raw_object.h`
  for every registered release, 2.19.0 through 3.12.2: all eighteen declare the same
  seventeen kinds in the same order, so the numbers are right everywhere the tool parses.
  A test pins the derived values, and the comment carries the two-line check to repeat
  when a newer release is registered. Closes #6.
- **Four places the decompiler stated something it had not established.**
  - Gate G4 could not fail: it passed whenever the alloc pass recorded any length, and
    nothing compared those lengths with what the fill pass read. It compares them one by
    one now, and a single altered length fails it.
  - A selector name was accepted on a tied vote, which `Counter.most_common` breaks by
    insertion order, so 46 of 246 accepted names on the clean fixture were a coin flip
    printed as a method name. A tie is a rejection now: 168 names where there were 209,
    and 28.7% of dispatch sites named where it was 40.2%. The rest print as `sel_0x<off>`.
  - A compare with a shifted operand dropped the shift, so `cmp w5, w16, lsl #1` read as
    `w5 != w16`, on 134 sites. It prints the shift, and a shift outside 0 to 63 prints a
    `?`.
  - A branch out of the function had no successor, so the body stopped there or ran into
    an unrelated block, and a conditional one inverted its condition. Both render
    `goto sub_0x...` now, in 967 of the 970 functions that had one.
- **A crafted file raises a `JadartError`, never a builtin exception.** It could reach a
  caller as `struct.error`, `KeyError`, `ValueError`, `OverflowError`, `RecursionError`,
  `BadZipFile` or `FileExistsError`, none of which the documented except clause names. The
  varint reader stops at ten groups, the widest the format encodes, where a 1.28 MB run
  took 57 s and now fails in 0.1 ms. `NOTICES.Z` is inflated under a 64 MB ceiling, where
  a 400 KB member reached 1.68 GB. `AssetManifest.bin` nesting stops at 64 levels. A zip
  failure is a `ContainerError`, and a missing symbol is the new `MissingSymbol`, a
  `ContainerError`, so absence is told apart from corruption. `ContainerError` and
  `InputError` moved to `jadart.errors` and are still importable from where they were.
  In 1,500 runs over 500 corrupted binaries through `header`, `program` and `verify`, no
  untyped exception escapes.
- **A fully stripped `.so` parses.** An ELF with no section headers failed with
  `list index out of range` before the magic scan meant for it could run. It is read
  through its `PT_LOAD` program headers now, which is what the loader uses.
- **`export` keeps every path inside the output directory on Windows too.** Library urls
  were split on `/` only, so `package:foo\..\..\evil` kept its `..` inside one component
  and escaped once Windows read the backslash. They split on both now, lose trailing dots
  and spaces, replace the characters Windows forbids and rename its reserved device names.
- **Output is UTF-8 whatever the console.** Text files are written as UTF-8 with `\n` line
  ends, and stdout is reconfigured the same way, where a cp1252 console stopped an
  `export` partway through and a recovered string could crash a print.

## 1.1.0 - 2026-09-06

### Added

- **Const lists come back with their elements.** The fill pass was already reading every
  element of every Array to stay in step with the stream and then discarding them, so a
  decompiled table lookup showed the arithmetic over `pool_0xb970[i]` with nothing saying
  what was in it. For const DATA (a keystream, an S-box, a table of magic constants)
  that is the half that matters. `jadart constants` and `jadart.constants()` return them,
  `export` writes `constants.txt`, and a lifted body labels a long table `const[47] @0xb9b0`
  rather than spelling it at every use site. Short lists still print in full. Resolution is
  all-or-nothing per list: an element that is neither an int nor a string refuses the whole
  list, because a table printed with holes invites the reader to read the holes as zeroes.
- **`JadartError`**, the base every input failure now derives from. `except
  jadart.JadartError` skips a file this library cannot process without naming nine classes
  or matching on messages. `ContainerError`, `TruncatedSnapshot`, `AllocError`, `FillError`
  and `UnsupportedArch` are exported for the first time.

- **Field names, where the snapshot still carries them.** `jadart/fields.py` recovers the
  instance-field layout out of the surviving `Field` objects: each one records
  `Smi::New(Field::TargetOffsetOf(field))`, its byte offset in compressed words
  (`app_snapshot.cc:2238`), and the Smi's value is written in the Mint cluster's alloc
  pass (`:5365`), which `clusters.py` now keeps. `this.field_0x8` renders as
  `this.balance` where the receiver's class declares a field at 8, and stays an offset
  everywhere else. Tier 0 gains the layout: `distance;  // @0x58 unboxed`.
- Three Tier-A gates for it. G12 puts every recovered offset inside its owner's declared
  `instance_size`; G14 compares it against the displacement the field's implicit getter
  actually compiled to; G15 compares the unboxed-fields bitmap against the register width
  that getter used. All three are cross-checks between two things the toolchain wrote
  independently, and all three report 0 disagreements on 33 corpus binaries and 44 apps.

### Fixed

- **`jadart.decompile()` invented a receiver.** It passed `receiver={"x1": "this"}`
  unconditionally, where x1 holds the receiver in an instance method and something else
  entirely in a static one. `program.receiver_for()` exists to decide that and was wired
  into the CLI, `export` and `program`, every caller but the public one. Measured on the
  corpus binary: 403 functions and 1,534 lines where the library API printed a `this` the
  CLI correctly omits. A guess presented as a fact, in the most public surface there is.
- **Untyped exceptions escaped the library.** A truncated snapshot surfaced as
  `struct.error` and an unrecognised file as a bare `ValueError`, neither of which any
  documented `except` clause names, so a batch scan over a directory of APKs died on the
  first bad file however carefully it was written. Every container failure now leaves
  `open_container` as `ContainerError`. Note for anyone catching the old types: these are
  no longer `ValueError`.
- **The package did not import on the Python it claims to support.** `signatures.py` used
  PEP 604 `str | None` without `from __future__ import annotations`, so `export`,
  `decompile`, `functions`, `lift`, `xrefs` and `signatures` all failed on 3.9, the
  declared floor.
- **CI ran 180 of 188 tests and reported success.** The `if __name__ == "__main__"` block
  reads `globals()` when it runs, and it sat mid-file, so the eight tests defined below it
  were invisible to `python tests/test_core.py`, the entire field-layout suite. CI runs
  pytest now, and a test keeps the block at EOF.
- **A silent-wrongness guard that could not fail.**
  `test_bool_singletons_are_the_only_null_offsets_used` asserted against a hand-duplicated
  `_NULL_CONSTS` that nothing in `jadart/` read. Swapping `true` and `false` in the table
  the lifter does read inverted every recovered boolean and left the suite green; verified
  by mutation, before and after. It now pins the live table by value and direction.
- **Width changes rendered as the value they do not produce.** `sxtb x0, w1` printed
  `x1`: for 0xff the machine holds -1 and the output read 255. `sbfx` with a zero lsb
  zero-extended through `& mask`, which is precisely the sign it exists to carry. And
  `lsr` and `asr` both rendered `>>`, though Dart's `>>` is arithmetic and `>>>` is
  logical, so a logical shift printed as a sign-propagating one at 308 sites in the clean
  build. All four are exact now: the unsigned forms mask, the signed ones are a shift
  pair, and the two right shifts are told apart. This was drift away from the rule the
  same file applies to `ror`, `sbfiz` and `udiv`, all of which decline rather than
  approximate.
- Cross-target cache contamination. `use_target` saved, cleared and restored
  `_CANON_CACHE` but not `_MEM_CACHE` or `_DEFUSE_CACHE`, which store `canon()` results
  keyed on the operand string alone, so whichever target parsed a string first answered for
  both. Gated off today by `LIFTABLE_ARCHS`, armed the day arm32 lifting lands.
- `clusters.routing` keyed its cache on `id(table)` alone, which a runtime-built table
  could collide with after being freed. The entry holds the table now and the lookup
  checks it.
- `signatures.py` imported `_resolve` out of the package root, inverting the layering and
  pulling APK extraction and a process-lifetime cache into the analysis layer invisibly.
  It lives in `export.py` as `resolve_cached` now, and both callers import downward.
- `MissingDisassembler` no longer discards the capstone import error, which told users who
  had installed capstone to install capstone.
- `tools/measure.py` looked for extra binaries under one contributor's home directory.
  It reads `JADART_EXTRA_BINARIES` instead.
- Documentation reconciled against the code: the README claimed both "fifteen epochs" and
  "one supported epoch today"; five places claimed `8/8` Tier-A gates when there are 12
  defined and 9 to 11 applicable per target; the test count was stale in four files.

- `tools/appsweep.py --verify` matched the literal string `Tier A: 8/8`, so it reported 0
  of 48 apps passing from the moment a ninth gate existed. It now requires every applicable
  Tier-A gate to pass, whatever the count.

### Changed

- The documented limit "field names are gone from the format and are not coming back" was
  wrong and is corrected in README.md, HOW-IT-WORKS.md and EVAL.md. It came from observing
  that the offset-to-field table is tree-shaken, which is true, and generalising to every
  `Field` object, which is not: 245 of the corpus binary's 420 are instance fields with
  their offsets intact, and 36,555 of 59,160 across the 44 cached apps.

## 1.0.0 - 2026-08-17

First release under a version that describes what is here. `0.1.0` had stopped being true
some time ago: fifteen format epochs, 8 of 8 applicable Tier-A gates on all 33 binaries in
the checkout, 156 tests, and a command surface that had not changed shape in weeks.

The number covers the interface, not the reach. Tier 3 still models arm64 register roles
only, most field names are gone from the format (see Unreleased for the minority that
are not), and `jadart.*`
submodules remain implementation. What 1.0.0 says is that the commands, their exit codes,
the `--json` shape and the package re-exports are a contract.

### Added

- `jadart ffi`, the native boundary on one page: shared-object names in the ObjectPool,
  the functions that read them, and the symbol literals that reach a call site there.
  Built for apps whose interesting code is not in Dart at all. Classification is on the
  filename shape and the report says so; a binary with no such literal is refused with the
  reason rather than given an empty table.
- CI now runs `tools/cfgcheck.py` on both committed fixtures, and checks that an export is
  byte-identical under two different `PYTHONHASHSEED` values. A rendered edge the CFG does
  not have is the worst defect this tool can ship, and a hash-order dependency has shipped
  here once already; neither had anything watching it between releases.

- **Real apps, as evidence.** `tools/appsweep.py` probes F-Droid for Flutter apps by
  range-reading each APK's zip central directory, then range-fetches just `libapp.so` out
  of the hits: one request per probe, two per fetch, so 26-180 MB of APK costs 6-24 MB of
  transfer. 700 probes found 174 Flutter apps in about eight minutes. 48 of them are now
  swept: 44 pass all eight Tier-A gates, 13 of the 15 epochs are exercised by third-party
  code, and cfgcheck finds no edge violation in any of the 37 that lift.

### Fixed

Defects of one kind: a value printed with confidence that the machine does not hold.

- **A cluster no real app could do without.** `LibraryPrefixCid`, `import ... deferred
  as`, had no fill grammar, because flubench is one app we wrote and it never used a
  deferred import. FluffyChat 1.29 died on it at cluster #1080 of 1090. Four lines, once
  the kind was right.
- **Every snapshot was reported as the wrong kind.** `Snapshot::Kind` is kFull, kFullCore,
  kFullJIT, kFullAOT, then kModule in 3.12 with kNone below it; the table omitted
  kFullCore, so every value from 1 up shifted and kind 3, what every Flutter release
  snapshot is, printed as `kModule` on all fifteen epochs. It also hid the missing
  grammar: LibraryPrefix serialises `name` and `imports` under kFullAOT but is UNREACHABLE
  under kModule, so the label made the cluster look impossible to derive. A test had pinned
  the wrong answer, which is what made it durable.

- **A call no longer leaves behind the values it destroyed.** `_CALL_CLOBBERS` has said
  what a call takes with it since liveness needed the answer, and the value map ignored it,
  resetting the return register and nothing else. Anything known about x1-x14 or d0-d30
  walked through the call and was printed on the far side. Worst spelling: a register the
  map does not describe falls back to the receiver alias, so x1 after a call printed
  `this`. dart:collection's `_CompactLinkedHashBase.forEach` compares `_data` re-read after
  the callback against the copy taken before it, and both sides rendered as
  `this.field_0x10`, a concurrent-modification guard shown as a comparison that cannot
  fail.
- **A `goto` target no longer speaks for the path it did not come by.** `structure` emits a
  `goto` exactly where it could not express an edge, so a goto target is a join the walk
  does not know it is standing on. `ArgumentError.value` printed an optional argument on a
  path where the register holds null. Which registers are in dispute is decided by the
  dominator relation, not guessed.
- **An expression no longer outlives the register it reads.** `_pin` had written the
  invariant down and was wired to one writer. `Duration.toString` assigned x1 and then read
  `x1.field_0x8` off the value x1 had before, with both lines on the page.

Each has a test that fails without its fix. The cost is paid in bare machine registers,
which is the honest direction: on the corpus binary they go 27.9% to 28.2% while
byte-offset fields fall 28.9% to 27.8%.

## Before 1.0.0

Ninety-odd commits from 2026-07-15, in the git log with the measurement that motivated each
one. The shape of it: the snapshot format first and byte-exactly, then names, then the
three lifter tiers, then the acceptance gates that keep a wrong grammar from passing
quietly, then structuring the control flow and the oracles (`semdiff`, `cfgcheck`,
`irfuzz`) that score it against real source and real emulation.
