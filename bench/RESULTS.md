# Track A results, phase 1 (2026-12-15)

Rules: RULES.md. They were drafted before any number, but not all fixed then: five
changes followed the first numbers, all on 2026-12-15 (phantom counting, the mutation
check, defined events only, call arguments, and the changes after a review of the
review), each logged with its reason at the bottom of RULES.md. Every column is printed
as measured, including the ones Jadart loses.

## Read this first: track A favours Jadart by construction

The planted programs come from the generator Jadart's own lifter is fuzzed on
(`gen.py` here, copied from Jadart's fuzzing setup). Jadart has been tuned against
exactly this distribution, and the rivals have not, so track A favours Jadart by
construction.
It checks that the oracle and the adapters work; it is not a fair contest on its own.
Track B (real functions of real apps, not generated ones) is what removes that bias, and
no claim of "better" should rest on track A alone.

## Tools

| tool | version |
|---|---|
| Jadart | v1.5.0, release commit 95e7985 (the annotated tag object is 95907ad) |
| AOTopsy | 1.6.0 |
| dae | 0.1.17, dae-macOS-arm64 |
| flutterdec | 0.1.0-alpha.4, internal backend |
| flutterdec + Blutter | 0.1.0-alpha.4, Blutter backend (Blutter 4a60ac6), on an APK; added 2026-12-22, run on Linux |
| disasm | baseline: the planted instructions, run under the same interpreter |

README.md gives each rival's source, sha256 and exact command; every rival ran through
the no-network wrapper rivals/run.sh. run_tools.sh holds every command, flutterdec's
variants included. flutterdec's adapter `adapter_template.py` (from caverav/flutterdec
v0.1.0-alpha.4, 35,988 bytes, sha256
df904bfbefddd26a5a15f153d562902f188b190340bf0168445dde86ad636862) installed with no
network.

## Seeds and inputs

- Fixture: a copy of flubench/artifacts/clean/lib/arm64-v8a/libapp.so (the original is
  never written).
- `plant.py gen 20261215 500 DIR`: 1100 programs generated, 500 planted over real bodies.
  The 500 are recorded in programs/seed_20261215.json.gz; `plant.py replay` plants them
  again without the generator.
- Environments: `random.Random(pid*1000+17)`, 8 per program. Bootstrap: 2000 program
  resamples, seed 7. Mutation: `random.Random(11*100003+pid)`. Hand-check sample: seed 5.
- Scoring: `score.py DIR --level M` and `--level S`, each again with `--all-sites`, and
  the mutation run `score.py DIR --level M --mutate 0.1 --tools disasm`.

## Main table: 880 defined event sites over 500 programs (RULES.md change 3)

c/w/u/m/ph = correct, wrong, unknown, missing, phantom. Level M runs raw register lines;
level S marks them unknown. Both flutterdec rows are `--function-scope all` (see the note
below).

Level M:

| tool | bodies | c/w/u/m/ph | precision [95% CI] | recall [95% CI] |
|---|---|---|---|---|
| disasm | 500 | 880/0/0/0/0 | 1.000 [1.000,1.000] | 1.000 [1.000,1.000] |
| Jadart | 500 | 877/2/1/0/1 | 0.997 [0.992,1.000] | 0.997 [0.992,1.000] |
| AOTopsy | 500 | 434/53/393/0/15 | 0.865 [0.828,0.899] | 0.493 [0.454,0.534] |
| dae | 500 | 498/95/78/209/26 | 0.805 [0.769,0.839] | 0.566 [0.528,0.606] |
| flutterdec | 156 | 141/10/38/691/9 | 0.881 [0.828,0.932] | 0.160 [0.128,0.193] |
| flutterdec + Blutter | 281 | 252/15/59/554/12 | 0.903 [0.860,0.943] | 0.286 [0.250,0.323] |

Level S: only dae changes (329/37/320/194/26, precision 0.839 [0.797,0.881], recall
0.374 [0.342,0.408]). Jadart, AOTopsy and both flutterdec rows print no raw register line
that decides a site, so their S rows equal their M rows; the baseline is not scored at S.

## Every site: all 1,025 event sites (change 3 not applied)

Level M:

| tool | c/w/u/m/ph | precision [95% CI] | recall [95% CI] |
|---|---|---|---|
| disasm | 782/0/243/0/0 | 1.000 [1.000,1.000] | 0.763 [0.726,0.800] |
| Jadart | 781/3/241/0/1 | 0.995 [0.990,0.999] | 0.762 [0.725,0.800] |
| AOTopsy | 401/59/564/1/15 | 0.844 [0.807,0.879] | 0.391 [0.358,0.430] |
| dae | 464/121/188/252/26 | 0.759 [0.720,0.798] | 0.453 [0.417,0.492] |
| flutterdec | 130/13/64/818/9 | 0.855 [0.794,0.915] | 0.127 [0.101,0.154] |
| flutterdec + Blutter | 230/18/114/663/12 | 0.885 [0.839,0.930] | 0.224 [0.195,0.254] |

Level S: again only dae changes (322/40/428/235/26, precision 0.830 [0.785,0.873],
recall 0.314 [0.285,0.345]).

Why change 3 was made: the hand check found `wrong` returns where the CPU returned a
register the call stub had overwritten (0xdead... values). No text can be right at such a
site, so change 3 keeps only the 880 sites whose value the disassembly baseline itself
reproduces. The baseline gets only 0.763 recall on all 1,025, which is the size of that
effect. **Change 3 lifts Jadart's recall more than the rivals'**: Jadart +0.235 (0.762 to
0.997), dae +0.113, AOTopsy +0.102, flutterdec +0.033, with Blutter +0.062 (level M).
Jadart sits almost exactly on the baseline, so it gains everything the baseline gains.
Both tables are printed so the reader can judge; the order of the tools is the same in
both.

## Call arguments (a separate column, not in the headline)

79 instances (a defined call whose preceding instruction writes x1 and whose x1 the
baseline knows). Defined the same way for every tool at each level: at S an argument
counts only if the text prints it; at M a call that prints no argument passes the
register x1 as it stands at the call (RULES.md change 5).

| tool | M c/w/u/m | M recall | S c/w/u/m | S recall |
|---|---|---|---|---|
| disasm | 79/0/0/0 | 1.000 | 79/0/0/0 | 1.000 |
| Jadart | 73/4/2/0 | 0.924 | 72/0/0/7 | 0.911 |
| AOTopsy | 46/3/30/0 | 0.582 | 46/3/30/0 | 0.582 |
| dae | 51/7/4/17 | 0.646 | 0/0/5/74 | 0.000 |
| flutterdec | 16/0/1/62 | 0.203 | 16/0/1/62 | 0.203 |
| flutterdec + Blutter | 27/1/6/45 | 0.342 | 27/1/6/45 | 0.342 |

Jadart's 7 calls printed as `clone(...)` with no argument become 1 correct, 4 wrong and
2 unknown at M. dae prints every call as `Matrix4_clone()` and leaves arguments in
registers, which only M reads.

## Programs with no loop (72 of 500)

428 of the 500 programs use the generator's one loop idiom (a backward branch over an
`and xN, xM, #3` countdown), so the main table is mostly a loop table. The 72 programs
with no backward branch, 126 sites (880 rule), level M:

| tool | c/w/u/m | precision [95% CI] | recall [95% CI] |
|---|---|---|---|
| disasm | 126/0/0/0 | 1.000 | 1.000 |
| Jadart | 126/0/0/0 | 1.000 [1.000,1.000] | 1.000 [1.000,1.000] |
| AOTopsy | 111/14/1/0 | 0.888 [0.824,0.942] | 0.881 [0.818,0.935] |
| dae | 108/5/1/12 | 0.956 [0.906,0.992] | 0.857 [0.775,0.924] |
| flutterdec | 30/1/0/95 | 0.968 [0.893,1.000] | 0.238 [0.138,0.345] |
| flutterdec + Blutter | 55/0/0/71 | 1.000 [1.000,1.000] | 0.437 [0.310,0.560] |

At S dae falls to 70/1/44/11 (precision 0.986, recall 0.556). On all 1,025 sites (150 in
these programs) recall is Jadart 0.793, AOTopsy 0.713, dae 0.687, flutterdec 0.193 and
0.347 with Blutter, with the baseline at 0.787. Without loops, AOTopsy and dae come much
closer to Jadart on recall, and Jadart's recall is not separated from AOTopsy's on all
sites (CIs overlap).

## flutterdec

The first row is `--function-scope all`, which its README documents (lines 240 to 246).
Its default scope decompiles nothing on this library (`Error: no functions matched
--function-scope app-unknown. try --function-scope all`). `--function-scope all` writes
1681 files and exits non-zero on its own quality gate ("placeholder if-count exceeded
threshold"); run_tools.sh also relaxes the gates (`--max-placeholder-ifs 999999
--max-unresolved-cf 999999 --max-indirect-call-ratio 1.0 --min-disassembly-ratio 0.0`),
which adds no bodies and changes only the exit status.

Recall over the bodies it printed: 141/280 (0.504; 130/330 on all sites). Of its 691
missing sites, 600 are in the 344 programs it printed no body for, and none of those 344
functions starts any of its 1681 functions: their addresses appear only as call targets
or inside a neighbour's assembly. Its internal backend never finds them. The other 91
missing sites are inside bodies it printed.

### With the Blutter backend

flutterdec's README says its internal backend recovers no function names and its Blutter
backend exact ones, so the first row was not the most it can do (#599). The second row is
the same options with `--adapter-backend blutter`, on the planted library packed into an
APK with the engine it belongs to (`apk.py`; README.md has the versions, sources and
command). Blutter reads both planted libraries: it lists the same 4,018 functions in
`asm/` as on the untouched fixture. Its own analysis, which flutterdec does not read,
reports an error on one planted body of seed 20261215 and goes on.

It is the better row. It prints a body for 281 of the 500 planted functions against 156,
and recall goes from 0.160 to 0.286 (0.138 to 0.286 on seed 777), with the intervals
apart. The precision intervals overlap.

The planted hosts are the same 500 functions on both seeds, so the ids found are the same
too: 0, 1, 38, 50-56, 66, 67, 69-71, 74-78, 81-100, 102, 104, 107, 108, 110, 111,
114-116, 118-122, 126, 127, 129-139, 145, 146, 148, 149, 151, 155, 157-162, 164, 165,
167, 170-187, 190-198, 201-214, 216-227, 256, 262-268, 285, 297-303, 305-314, 317-351,
353, 356, 357, 359, 361, 368-379, 382-387, 390, 392, 393, 398-401, 403, 404, 407, 416,
421, 430-434, 437-442, 445-448, 450, 451, 453-456, 461-476, 478-482, 490-496, 498.

- The 219 it has no body for are the 219 planted in libraries with a `dart:` address.
  Blutter finds those functions, and its IDA script names all 219. It leaves such
  libraries out of `asm/`, and `asm/` is where flutterdec's adapter takes its functions
  from. Most are Dart's own code (dart:core, dart:ui, dart:typed_data), which someone
  reading an app may not ask for. 28 are not: `dart:mixin_deduplication` is where the
  compiler puts mixin classes, Flutter's here. These 219 hold 354 of the 554 missing
  sites. Over the 281 it printed, recall is 252/526 (0.479).
- 97 of the 281 are among the internal backend's 156. On those the two print the same
  text, apart from the names and unused `tmp` declarations, so what the second row gains
  is functions and not better bodies. The other 59 of the 156 are in `dart:` libraries.
- With its default scope and gates it prints 333 functions, 29 of them planted, and exits
  non-zero on its gate for placeholder ifs: 35/1/3/841/0, precision 0.972 [0.903,1.000],
  recall 0.040 [0.023,0.061] (seed 777: 22/0/7/869/1, 0.957 and 0.024). The default scope
  leaves out `package:flutter`, where 261 of the 281 are.
- None of this changes a body: an APK with the app's manifest and the engine's Java code
  in it, the engine library before it is stripped, Blutter's `--no-analysis`, or
  `--adapter-backend auto`. The APK with the internal backend gives the first row's
  bodies, so the gain is Blutter's.
- Not tried: its third backend, r2flutter, which its README says reads the names from the
  instruction table and which `auto` tries first. It is another download, and it may find
  functions Blutter's dump leaves out.

## Second seed (777)

The same pipeline on a second generator seed, 777 (500 planted programs, 898 defined
sites, level M only). Generated and run during that review
(`plant.py gen 777 500`, then the same commands); the tables above are seed 20261215.

| tool | bodies | c/w/u/m/ph | precision [95% CI] | recall [95% CI] |
|---|---|---|---|---|
| disasm | 500 | 898/0/0/0/0 | 1.000 [1.000,1.000] | 1.000 [1.000,1.000] |
| Jadart | 500 | 894/3/1/0/0 | 0.997 [0.991,1.000] | 0.996 [0.990,1.000] |
| AOTopsy | 500 | 440/38/416/4/13 | 0.896 [0.866,0.925] | 0.490 [0.451,0.535] |
| dae | 500 | 490/91/65/252/25 | 0.809 [0.771,0.846] | 0.546 [0.507,0.588] |
| flutterdec | 156 | 124/3/33/738/6 | 0.932 [0.874,0.984] | 0.138 [0.108,0.171] |
| flutterdec + Blutter | 281 | 257/12/76/553/16 | 0.902 [0.856,0.942] | 0.286 [0.247,0.324] |

The last row was also scored at level S, where it is the same.

## The rivals on Linux

Every rival row but the ones with Blutter was made with a macOS arm64 binary. On
2026-12-22 AOTopsy, dae and flutterdec were built for Linux x86_64 from the same tags and
run on both replayed seeds through the Linux side of `rivals/run.sh`. Every count,
interval and argument column recorded above came out the same: 880 and 1,025 sites at M
and S, the programs with no loop, and seed 777. No recorded row was replaced.

## AOTopsy sensitivities (not the headline)

- Reading AOTopsy's `while (C) { if (C) {` as `while (true) {` (a guess at the countdown
  loops it prints without the countdown): 521 correct, 74 wrong, precision 0.805, recall
  0.592 at 880 sites, level M. Recall rises, precision falls; Jadart stays ahead on both.
- Resolving AOTopsy's host-named fields (such as `hashCode_f79f8`) to offsets would add at
  most 12 correct sites.

## Headline (RULES.md: "ahead on both" needs both intervals wholly above)

- Jadart is ahead of every rival on both, at M and S, on 880 sites and on all 1,025
  sites, and on seed 777.
- No rival is ahead of another rival on both, on either seed. The single-measure
  separations do not hold across seeds: AOTopsy's precision lies above dae's on all sites
  (0.807 > 0.798) and on seed 777 (0.866 > 0.846) but not at 880 on seed 20261215;
  flutterdec's precision lies above dae's only on seed 777, and with Blutter on both at
  level M (0.860 > 0.839, 0.856 > 0.846) but not at S; AOTopsy's recall lies above
  dae's only at level S (0.454 > 0.408), which seed 777 did not measure. The one stable
  rival ordering is that flutterdec has the lowest recall, with either backend.
- Programs with no loop, 880 rule: Jadart is ahead of AOTopsy and dae on both; against
  flutterdec, with either backend, only recall separates (its precision interval reaches
  1.000). On all sites Jadart's recall (0.718 lower bound) is not separated from
  AOTopsy's (0.791 upper) or dae's (0.765 upper).

## Where Jadart loses

`dart format -o none` parse rate of the extracted bodies (`fmt.py DIR`, each body
wrapped in `class C { ... }`):

| tool | bodies | parse | share |
|---|---|---|---|
| Jadart | 500 | 0 | 0.000 |
| Jadart, `export --dart` | 500 | 500 | 1.000 |
| AOTopsy | 500 | 488 | 0.976 |
| dae | 500 | 500 | 1.000 |
| flutterdec | 156 | 143 | 0.917 |

Jadart's text is not Dart: `clone(...)` argument placeholders and statement labels such
as `L_0x584:` before a closing brace fail the parser in every body.

The `--dart` row was added after the scored run. It is the same text respelled
(`clone(unknownArgs)`, `L_0x584:;`, `goto(#L_0x584);`), and `run_tools.sh jadart_dart`
with `score.py --tools jadart,jadart_dart` scores it through the reverse map,
`jadart.dartspell.unspell`: on seed 20261215 the two rows are equal site for site at
both levels, 877 of 880 correct.

Wall time for the whole library (run_tools.sh, one job at a time on a shared machine),
single runs:

| tool | all cores (8 jobs) | one thread |
|---|---|---|
| Jadart | 4.127 s | 24.682 s |
| AOTopsy | 6.692 s | 7.630 s |
| dae | 0.248 s | 0.252 s |
| flutterdec | 3.932 s | 3.942 s |

flutterdec with Blutter was timed on another machine, the Linux one, where it took 12.9 s
(all cores) and flutterdec's first row 6.1 s; its parse rate was not measured.

On one thread Jadart is the slowest by a factor of 3 over AOTopsy and about 100 over dae.

## Validation

1. disasm baseline precision at M: 1.000 (stop condition met).
2. 10% mutation of the baseline's decided sites: 86 sites mutated, wrong rate
   86/880 = 9.77% (target 10% within 2 points).
3. Hand check (RULES.md: 30 events read in full against the planted program, the tool's
   text and the CPU value; 90% must hold). Sheets: handcheck.py prints them.

| rival | wrong | missing | unknown |
|---|---|---|---|
| AOTopsy | 30/30 hold (redone) | none left at 880 sites | 30/30 agree (redone) |
| dae | 30/30 hold | 30/30 hold | 30/30 hold |
| flutterdec | 10/10 hold (all that exist) | 30/30 hold | 30/30 hold |
| flutterdec + Blutter | 15/15 hold (all that exist) | 30/30 hold, of the 200 inside printed bodies | 30/30 hold |

What was found: dae and AOTopsy drop loop countdowns, return from a stale register, and
return before a call or reload; dae falls off the end of a function after an empty
if-branch and loops in `while (true)` with no exit; flutterdec invents calls, returns
`null` or a parameter, and has no body for most functions. Every `unknown` traced to the
tool's own text (a loop with no exit, a register read after a call clobbered it, a bare
`break;` outside a loop), with two exceptions in the AOTopsy adapter found later: it
stripped the omitted-code marker and ran `_block_N()` as a call (fixes 5 and 6 below).

**The AOTopsy `wrong` check was wrong the first time.** A review of the adapters found
that 14 of the 30 `wrong` sites passed earlier were runs that fell into code AOTopsy
prints after the marker `// --- code omitted by the structured walk, shown verbatim ---`
and its `// orphan block N` lines, code AOTopsy says its structured walk could not place.
The earlier check missed it because the sheet printed the adapter's output with comments
already stripped, so the marker was invisible and the dead orphan code read as live code.
The sheet now prints the tool's raw text. After the orphan fix the 30 were redone from
scratch, reading the CPU value, the inputs, both paths and the raw text each time: 29
held. The one that did not (program 291) returned `_block_42()`, a block AOTopsy outlines
after the function's closing brace whose body jumps to the enclosing function's labels;
the adapter ran it as a call and scored the stub's return value. That is now unknown too
(3 bodies use it), every tool was rescored, and a fresh sample of 30 held 30/30. What the
30 show: AOTopsy drops a reload or an assignment and returns the stale register (for
example `return x25;` where the CPU computed `x25 = x6 & 3`), drops loop countdowns, and
in its text `x0` means the value x0 had on entry, not the call result (program 429
confirms this reading; letting a call set x0 changes 2 AOTopsy sites and fixes none of the
53). The AOTopsy `unknown` sheet was redone on the current adapter with comments kept. Its
393 unknown sites: 310 where the run falls off the structured text into the omitted-code
marker, 63 over the step budget, 10 on a branch on an unknown value (5 of them named
fields), 8 with an unknown value, 2 at `_block_N()`. Of the 30 read, 24 are the marker (in
19 the run had just left a `while ((X & 3) == 0)` loop the CPU counts down), 5 the budget
and 1 a named field; a reader agrees each is unknown under RULES.md (the code that runs
next is code AOTopsy says it left out; the budget loops print no countdown). AOTopsy has
no `missing` site left at 880 (1 on all 1,025), so that sheet is empty.

## Adapter fixes made during the hand check (every tool rescored after each)

1. AOTopsy and dae header regexes accept `$` and empty names (AOTopsy 462 to 500 bodies,
   dae 481 to 500).
2. flutterdec: trailing-text strip fixed; `valueN` read as register xN.
3. dae: `CODE_REG` is x24 (plus NULL x22, PP x27, THR x26, HEAP x28).
4. dae: `gotoLabel(0xA);` now jumps to the line tagged `// 0xA` instead of aborting
   (program 104 returned the CPU's value once followed). 21 jumps resolve; 146 target a
   loop head dae left out of its text and stay unknown ("jump to undefined label").
5. AOTopsy (after the review): the omitted-code marker and every `// orphan block N`
   stop the run as unknown (AOTopsy says that code was not placed). The adapter used to
   strip them as
   comments, so runs fell into dead code. 880 sites: wrong 95 to 54, precision 0.764 to
   0.861.
6. AOTopsy: a `_block_N()` call is unknown (see the hand check). Wrong 54 to 53.

## Fairness notes

- AOTopsy renders some loops as `while (cond) { ... }` without the countdown the CPU
  executes. Under literal semantics that loop never ends; the run is stopped at the budget
  and the events count unknown, not missing, the reading kinder to AOTopsy (a reader
  might infer the countdown). This costs AOTopsy recall, not precision; see the
  sensitivity section for the `while (true)` reading.
- AOTopsy's named fields other than `type_arguments_field` count unknown.
- dae prints no call arguments and bare returns (hence levels M and S).
- Events whose value or path depends on a register the call stub overwrote are dropped for
  every tool (RULES.md change 3); 880 event sites remain (1025 before the change).
