# Track A results, phase 1 (2026-12-15)

Rules: RULES.md. They were drafted before any number, but not all fixed then: five
changes followed the first numbers, all on 2026-12-15 (phantom counting, the mutation
check, defined events only, call arguments, and the changes after a review of the
review), each logged with its reason at the bottom of RULES.md. A sixth followed on
2026-12-22: what track B taught about reading dae's and AOTopsy's text was applied here
too (#600). It raises both a little and moves no other tool. Where it moved a number the
old one stands beside the new. Every column is printed as measured, including the ones
Jadart loses.

## Read this first: track A favours Jadart by construction

The planted programs come from the generator Jadart's own lifter is fuzzed on
(`gen.py` here, copied from Jadart's fuzzing setup). Jadart has been tuned against
exactly this distribution, and the rivals have not, so track A favours Jadart by
construction.
It checks that the oracle and the adapters work; it is not a fair contest on its own.
Track B (real functions of real apps, not generated ones) is what removes that bias, and
no claim of "better" should rest on track A alone. Its results are in the second half of
this file, "Track B results".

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
| AOTopsy | 500 | 446/53/381/0/15 | 0.868 [0.833,0.901] | 0.507 [0.467,0.548] |
| AOTopsy, before change 6 | 500 | 434/53/393/0/15 | 0.865 [0.828,0.899] | 0.493 [0.454,0.534] |
| dae | 500 | 500/93/77/210/26 | 0.808 [0.772,0.842] | 0.568 [0.529,0.608] |
| dae, before change 6 | 500 | 498/95/78/209/26 | 0.805 [0.769,0.839] | 0.566 [0.528,0.606] |
| flutterdec | 156 | 141/10/38/691/9 | 0.881 [0.828,0.932] | 0.160 [0.128,0.193] |
| flutterdec + Blutter | 281 | 252/15/59/554/12 | 0.903 [0.860,0.943] | 0.286 [0.250,0.323] |

Level S: only dae changes: 330/36/319/195/26, precision 0.842 [0.800,0.884], recall 0.375
[0.343,0.409] (before change 6: 329/37/320/194/26, 0.839 [0.797,0.881] and 0.374
[0.342,0.408]). Jadart, AOTopsy and both flutterdec rows print no raw register line
that decides a site, so their S rows equal their M rows; the baseline is not scored at S.

## Every site: all 1,025 event sites (change 3 not applied)

Level M:

| tool | c/w/u/m/ph | precision [95% CI] | recall [95% CI] |
|---|---|---|---|
| disasm | 782/0/243/0/0 | 1.000 [1.000,1.000] | 0.763 [0.726,0.800] |
| Jadart | 781/3/241/0/1 | 0.995 [0.990,0.999] | 0.762 [0.725,0.800] |
| AOTopsy | 412/59/553/1/15 | 0.848 [0.812,0.883] | 0.402 [0.368,0.441] |
| AOTopsy, before change 6 | 401/59/564/1/15 | 0.844 [0.807,0.879] | 0.391 [0.358,0.430] |
| dae | 465/119/188/253/26 | 0.762 [0.724,0.802] | 0.454 [0.418,0.493] |
| dae, before change 6 | 464/121/188/252/26 | 0.759 [0.720,0.798] | 0.453 [0.417,0.492] |
| flutterdec | 130/13/64/818/9 | 0.855 [0.794,0.915] | 0.127 [0.101,0.154] |
| flutterdec + Blutter | 230/18/114/663/12 | 0.885 [0.839,0.930] | 0.224 [0.195,0.254] |

Level S: again only dae changes: 323/39/427/236/26, precision 0.832 [0.788,0.875], recall
0.315 [0.287,0.346] (before change 6: 322/40/428/235/26, 0.830 [0.785,0.873] and 0.314
[0.285,0.345]).

Why change 3 was made: the hand check found `wrong` returns where the CPU returned a
register the call stub had overwritten (0xdead... values). No text can be right at such a
site, so change 3 keeps only the 880 sites whose value the disassembly baseline itself
reproduces. The baseline gets only 0.763 recall on all 1,025, which is the size of that
effect. **Change 3 lifts Jadart's recall more than the rivals'**: Jadart +0.235 (0.762 to
0.997), dae +0.115, AOTopsy +0.105, flutterdec +0.033, with Blutter +0.062 (level M).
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

Change 6 moves nothing in this table.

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
| dae | 110/3/1/12 | 0.973 [0.940,1.000] | 0.873 [0.797,0.937] |
| dae, before change 6 | 108/5/1/12 | 0.956 [0.906,0.992] | 0.857 [0.775,0.924] |
| flutterdec | 30/1/0/95 | 0.968 [0.893,1.000] | 0.238 [0.138,0.345] |
| flutterdec + Blutter | 55/0/0/71 | 1.000 [1.000,1.000] | 0.437 [0.310,0.560] |

At S dae falls to 71/0/44/11 (precision 1.000, recall 0.563; before change 6 70/1/44/11,
0.986 and 0.556). On all 1,025 sites (150 in these programs) recall is Jadart 0.793,
AOTopsy 0.713, dae 0.693 (before change 6 0.687), flutterdec 0.193 and 0.347 with Blutter,
with the baseline at 0.787. Without loops, AOTopsy and dae come much closer to Jadart on
recall, and Jadart's recall is not separated from either's on all sites (CIs overlap).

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
sites). Generated and run during that review (`plant.py gen 777 500`, then the same
commands); the tables above are seed 20261215. Level M:

| tool | bodies | c/w/u/m/ph | precision [95% CI] | recall [95% CI] |
|---|---|---|---|---|
| disasm | 500 | 898/0/0/0/0 | 1.000 [1.000,1.000] | 1.000 [1.000,1.000] |
| Jadart | 500 | 894/3/1/0/0 | 0.997 [0.991,1.000] | 0.996 [0.990,1.000] |
| AOTopsy | 500 | 452/39/403/4/13 | 0.897 [0.866,0.927] | 0.503 [0.464,0.549] |
| AOTopsy, before change 6 | 500 | 440/38/416/4/13 | 0.896 [0.866,0.925] | 0.490 [0.451,0.535] |
| dae | 500 | 493/90/60/255/24 | 0.812 [0.775,0.849] | 0.549 [0.510,0.591] |
| dae, before change 6 | 500 | 490/91/65/252/25 | 0.809 [0.771,0.846] | 0.546 [0.507,0.588] |
| flutterdec | 156 | 124/3/33/738/6 | 0.932 [0.874,0.984] | 0.138 [0.108,0.171] |
| flutterdec + Blutter | 281 | 257/12/76/553/16 | 0.902 [0.856,0.942] | 0.286 [0.247,0.324] |

Level S was scored later, on 2026-12-22. Again only dae changes: 321/45/298/234/24,
precision 0.823 [0.779,0.871], recall 0.357 [0.321,0.393] (read as before change 6:
320/45/302/231/25, 0.821 [0.775,0.869] and 0.356 [0.320,0.392]).

## The rivals on Linux

Every rival row but the ones with Blutter was made with a macOS arm64 binary. On
2026-12-22 AOTopsy, dae and flutterdec were built for Linux x86_64 from the same tags and
run on both replayed seeds through the Linux side of `rivals/run.sh`. Every count,
interval and argument column recorded above came out the same: 880 and 1,025 sites at M
and S, the programs with no loop, and seed 777. No recorded row was replaced. Change 6
was made after that, on the outputs of these Linux runs.

## AOTopsy sensitivities (not the headline)

- Reading AOTopsy's `while (C) { if (C) {` as `while (true) {` (a guess at the countdown
  loops it prints without the countdown): 537 correct, 75 wrong, precision 0.809, recall
  0.610 at 880 sites, level M (before change 6: 521, 74, 0.805 and 0.592). Recall rises,
  precision falls; Jadart stays ahead on both.
- This list also said that putting AOTopsy's host-named fields (such as `hashCode_f79f8`)
  back to offsets would add at most 12 correct sites. Change 6 does it for every named
  field, and it adds 12.

## Headline (RULES.md: "ahead on both" needs both intervals wholly above)

- Jadart is ahead of every rival on both, at M and S, on 880 sites and on all 1,025
  sites, and on seed 777.
- No rival is ahead of another rival on both, on either seed or level. On one measure
  these hold on both seeds:
  - flutterdec has the lowest recall, with either backend. Only with Blutter at level S on
    seed 777 do the intervals touch (0.324 upper, dae's 0.321 lower).
  - AOTopsy's recall lies above dae's at level S (0.467 > 0.409, and 0.464 > 0.393 on seed
    777). It was not claimed for both before, as seed 777 had not been scored at S.
  - At level M and not at S, dae's precision lies below that of flutterdec with Blutter
    (0.860 > 0.842, 0.856 > 0.849) and, on all sites, below AOTopsy's (0.812 > 0.802,
    0.839 > 0.792).

  AOTopsy's precision over dae's at 880 (0.866 > 0.849) and flutterdec's own backend's
  (0.874 > 0.849) hold only on seed 777.
- Programs with no loop, 880 rule: Jadart is ahead of AOTopsy on both. Against dae, and
  against flutterdec with either backend, only recall separates, for their precision
  intervals reach 1.000. **Before change 6 this line said Jadart was ahead of dae on both
  here; read in the order of the code, dae has 3 wrong sites and not 5, and that no longer
  holds.** On all sites Jadart's recall (0.718 lower bound) is not separated from
  AOTopsy's (0.791 upper) or dae's (0.772 upper).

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
no `missing` site left at 880 (1 on all 1,025), so that sheet is empty. After change 6 it
has 381 unknown sites: 309 at the marker, 64 over the budget, 4 on a branch on an unknown
value, 2 with an unknown value and 2 at `_block_N()`.

**After change 6** the wrong sites of dae were drawn anew (30 of the 93, seed 105) and
read up to the line where its text first leaves the CPU's path or sets another value:
**30/30 hold**. The 30 of the first check had missed the reader's fault, for it made only
2 of the 95. So every run of register lines was checked as well: 6,642 runs in the 1,000
texts of both seeds, each stepped beside the instructions its lines are tagged with. As
printed, 243 runs leave another value in a register than the code does; in the order of
the code 25 do, and there the fault is dae's: in 23 it left out a write that a later line
reads, and in 2 (programs 131 and 463) it folded in the wrong one. In one place the text
can be read two ways (program 159: `if (x23 != 0)` tests the x23 from before the `x23 = 3`
above it); it is read as printed. AOTopsy's 53 wrong sites are the same ones as before. On
seed 777 it has one more, in program 391: it stores `arg0 ^ arg4` in every turn of a loop
where the code works the value out anew each time.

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
7. dae (RULES.md change 6): a run of register writes is read in the order of the code, by
   the address on each line, and not as printed. 880 sites: wrong 95 to 93 (program 343).
8. dae: a jump to an instruction that prints nothing goes on to the next line that is
   printed, but not past a branch. 5 jumps in 4 programs of seed 777, none in 20261215.
9. AOTopsy: a field printed by name is read at its offset. Correct 434 to 446. A call it
   folded into a store gets back the name later lines use, which moves no site.

## Fairness notes

- AOTopsy renders some loops as `while (cond) { ... }` without the countdown the CPU
  executes. Under literal semantics that loop never ends; the run is stopped at the budget
  and the events count unknown, not missing, the reading kinder to AOTopsy (a reader
  might infer the countdown). This costs AOTopsy recall, not precision; see the
  sensitivity section for the `while (true)` reading.
- AOTopsy's named fields count unknown where the name leaves more than one place, or none
  (change 6; before it, all but `type_arguments_field` did).
- dae prints no call arguments and bare returns (hence levels M and S).
- Events whose value or path depends on a register the call stub overwrote are dropped for
  every tool (RULES.md change 3); 880 event sites remain (1025 before the change).

# Track B results (2026-12-22)

Rules: RULES.md, from "Track B: real functions of real apps" on. The rule for the apps,
the 12 apps, the 600 functions and the way a real body is run were each committed before
a tool's text of any of them was read. The rule, the apps and the functions have not
changed since. What did change after the first scores is how the tools' texts are read,
and two faults of the CPU's side were mended. Both sets of scores are below.

## Read this first: what track B is biased towards

- **It is made by Jadart's authors.** The function list and the class layouts are read by
  Jadart's loader, and the readers were written by people who know Jadart's text best. A
  fault in the reading of a rival is the likeliest unfairness, so it was looked for and
  measured (see the audit).
- **The functions are not the ones Jadart was tuned on**, and neither are the apps. No
  Jadart row here holds a fix that came from one of them.
- **The apps are open source ones from F-Droid**, 12 of them, with their names in the
  snapshot, on releases all four tools support (Dart 2.19.6 to 3.12.2, arm64). An
  obfuscated app, a newer release or another architecture is not measured.
- **The functions have 48 to 1024 bytes** and belong to the app or its packages, not to
  the SDK or to Flutter. In longer ones every tool does worse, Jadart as well.
- **It scores what a text says happens and nothing else.** Good names, types, short
  text and speed count for nothing here. Unknown costs recall and not precision, which is
  kind to a tool that says it does not know.

## Main table: 3,197 event sites in 575 functions of 12 apps

c/w/u/m/ph = correct, wrong, unknown, missing, phantom. "Whole" counts the functions with
every event right and no phantom. The intervals are over apps, which is what a claim about
another app rests on.

Level M:

| tool | bodies | c/w/u/m/ph | precision [95% CI] | recall [95% CI] | whole |
|---|---|---|---|---|---|
| disasm | 575 | 3197/0/0/0/0 | 1.000 [1.000,1.000] | 1.000 [1.000,1.000] | 575 |
| Jadart 7a63879 | 575 | 3155/0/42/0/0 | 1.000 [1.000,1.000] | 0.987 [0.978,0.995] | 563 |
| Jadart 2f1bb69 | 575 | 3155/0/42/0/0 | 1.000 [1.000,1.000] | 0.987 [0.978,0.995] | 563 |
| AOTopsy 1.6.0 | 575 | 2569/105/359/164/182 | 0.900 [0.866,0.937] | 0.804 [0.767,0.839] | 365 |
| dae 0.1.17 | 575 | 2851/68/137/141/193 | 0.916 [0.875,0.952] | 0.892 [0.862,0.921] | 445 |
| flutterdec 0.1.0-alpha.4 | 119 | 265/36/204/2692/47 | 0.761 [0.594,0.938] | 0.083 [0.068,0.097] | 25 |

7a63879 is the commit this work began on; main has the same code as 0908807. 2f1bb69 is a
later main with the fixes made since, none of them from these functions. It prints 14 of
the 575 bodies in another way and no label differs. An interval of [1.000,1.000] means
that no wrong event was found in 3,155, not that there can be none: at that count a rate
of one in a thousand would show none about one time in 23.

Over functions the intervals are: Jadart recall [0.973,0.996]; AOTopsy precision
[0.865,0.929], recall [0.765,0.839]; dae [0.890,0.941] and [0.866,0.916]; flutterdec
[0.632,0.888] and [0.062,0.105].

Level S, where a value only a raw register line gives is unknown: Jadart
3146/0/51/0/0, recall 0.984 [0.975,0.993], for both commits; dae 2377/48/652/120/193,
precision 0.908 [0.861,0.948], recall 0.744 [0.713,0.769], for its returns name no value.
AOTopsy and flutterdec have the same rows as at M.

**Headline.** By RULES.md's test, both intervals over apps wholly above, Jadart is ahead
of AOTopsy, dae and flutterdec on precision and on recall, at both levels. dae is ahead of
AOTopsy on recall at M and not on precision; AOTopsy's recall at S is over dae's, with
intervals that touch.

### By app

Precision / recall at level M, in the order of apps.json.

| app | Dart | run | sites | Jadart | AOTopsy | dae | flutterdec |
|---|---|---|---|---|---|---|---|
| krillefear.funwithkanji | 2.19.6 | 49 | 263 | 1.000 / 0.970 | 0.978 / 0.833 | 0.977 / 0.954 | 0.852 / 0.087 |
| io.gitlab.jrock902.cypherleaf | 3.12.2 | 46 | 229 | 1.000 / 0.996 | 0.953 / 0.886 | 0.982 / 0.952 | 0.944 / 0.074 |
| space.irex.mobile | 3.2.6 | 50 | 329 | 1.000 / 0.997 | 0.915 / 0.690 | 0.945 / 0.891 | 1.000 / 0.094 |
| org.tutorlanguage.app | 3.12.2 | 46 | 231 | 1.000 / 0.996 | 0.914 / 0.784 | 0.764 / 0.857 | 1.000 / 0.121 |
| com.jithware.brethap | 3.11.5 | 47 | 285 | 1.000 / 0.989 | 0.941 / 0.835 | 0.950 / 0.930 | 0.923 / 0.042 |
| org.digiagriapp | 3.11.5 | 48 | 237 | 1.000 / 0.996 | 0.939 / 0.776 | 0.964 / 0.916 | 0.897 / 0.110 |
| de.jepfa.personaltasklogger | 3.9.2 | 50 | 276 | 1.000 / 0.975 | 0.814 / 0.728 | 0.790 / 0.775 | 0.839 / 0.094 |
| com.gpa.calculator.gpa_calculator | 3.9.2 | 48 | 388 | 1.000 / 0.959 | 0.816 / 0.825 | 0.944 / 0.876 | 0.400 / 0.093 |
| com.impostormx.org | 3.10.9 | 48 | 258 | 1.000 / 0.992 | 0.889 / 0.806 | 0.906 / 0.891 | 0.676 / 0.097 |
| com.edertech.dj_edertech | 3.3.4 | 50 | 268 | 1.000 / 0.993 | 0.807 / 0.750 | 0.889 / 0.925 | 0.875 / 0.052 |
| me.ahmetcetinkaya.whph | 3.8.1 | 43 | 163 | 1.000 / 1.000 | 0.974 / 0.908 | 0.951 / 0.957 | 0.944 / 0.104 |
| org.proninyaroslav.libretrack | 3.6.2 | 50 | 270 | 1.000 / 1.000 | 0.956 / 0.885 | 0.953 / 0.819 | 1.000 / 0.037 |

### By event

Correct of all sites at level M. The argument column is no part of the headline.

| | sites | Jadart | AOTopsy | dae | flutterdec |
|---|---|---|---|---|---|
| store | 1390 | 1377 | 1092 | 1224 | 65 |
| call | 1148 | 1132 | 990 | 1073 | 155 |
| return | 561 | 552 | 431 | 480 | 35 |
| throw | 98 | 94 | 56 | 74 | 10 |
| arguments, right/wrong of 477 calls | | 442/0 | 367/19 | 364/73 | 83/0 |

## Where Jadart is not better, and what it loses

- **42 sites are unknown in Jadart's text**, in 12 functions. 38 of them, in ten
  functions, come from one gap: a value is read back from a frame slot as
  `(FP - 8).field_0x0` and no line of the text shows the write to that slot. docs/usage.md
  documents that form of the read. It is the main reason Jadart leaves a value unknown,
  and one such read at a branch loses everything behind it (16 sites in function 371).
- The other 4, in functions 40 and 496, are at `FP[...]`, an argument by its place from
  the end. Neither the text nor the docs give the scale of that index, so it is unknown.
- At **35 of the 42** a rival has the right value: dae at 31, AOTopsy at 16. In function
  371 dae is right nearly throughout and Jadart has nothing.
- **19 calls are printed as `f(...)`**, with no argument, though the code sets some.
- **No wrong value was found.** The first scoring said there were 11 and 12 phantoms, in
  12 functions. Each was a fault of the scorer.
- **It is the slowest.** On one machine that other work shared Jadart took 68 to 364
  seconds an app, AOTopsy 47 to 180, flutterdec 17 to 48 and dae 3 to 16, but for the two
  apps where it writes 4.6 GB. This was no timing run.

What the rivals lose, from the events read in the audit:

- **dae** drops the first write of a register in a block when it takes it for folded,
  while a later line still reads the register: this is the first fault in 91 functions. It
  prints `cmp x2, x0, asr #1` as `x2 == x0`, unsigned branches as signed ones, jumps to
  blocks it never prints, and a block two branches share inside one of them only.
- **AOTopsy** goes on calling a register by its argument's name after the body has set it
  anew, loses `sbfx`, `csel` and `sdiv`, returns a box where the code returns the number
  in it. Most of its 359 unknown sites are values or branches on a name it never sets, or
  lie behind its own marker that code is left out. Two are the reader's rule: a type
  argument printed with a bracket too many cannot be read and ends the run (function 476).
- **flutterdec** prints no body for 456 of the 575 functions, for it finds the starts of
  functions by itself. In the ones it prints, `true` and `false` are `0x20` and `0x30` and
  double registers are never set.

Part of the wrong and phantom events of dae come from negative numbers in unsigned tests.
An app may seldom have such numbers there; the made-up states do.

## How many functions could be run

575 of the 600. The other 25 are not run for any tool, for a reason in the binary alone:

| why | functions |
|---|---|
| two entries: another function's miss handler comes before the body | 11 |
| the body calls a C function | 6 |
| the body calls a stub the loader has no name for (`async`, the app on Dart 3.8.1) | 5 |
| the body calls a runtime entry of the thread | 3 |

The runs reach 81% of the instructions of the 575. An event on a path none of the 8 states
took is not scored.

## The first scores, and what changed

| tool | first (a421e91) c/w/u/m/ph | P | R | final c/w/u/m/ph | P | R |
|---|---|---|---|---|---|---|
| Jadart 7a63879 | 3109/11/66/11/12 | 0.993 | 0.972 | 3155/0/42/0/0 | 1.000 | 0.987 |
| AOTopsy | 2017/127/866/187/223 | 0.852 | 0.631 | 2569/105/359/164/182 | 0.900 | 0.804 |
| dae | 2633/88/322/154/186 | 0.906 | 0.824 | 2851/68/137/141/193 | 0.916 | 0.892 |
| flutterdec | 267/66/160/2704/79 | 0.648 | 0.084 | 265/36/204/2692/47 | 0.761 | 0.083 |

The tools' outputs are the same in both. The readers changed: they had been written on a
fixture of one Dart release, and the apps have nine. Every change is listed in RULES.md,
"Changes to track B after the first number"; 1 to 6 came first (AOTopsy to 0.848/0.783,
dae to 0.907/0.876, Jadart to its final row), 7 to 10 out of the audit. Two of them
concern the truth and not a reader. AOTopsy gained 552 correct sites by them, dae 218,
Jadart 46, and flutterdec lost 2 correct and 62 wrong and phantom ones. So the first table
was unfair to the rivals and is not to be quoted.

Track A was scored again with what its readers share with these: dae's lines in the order
of the code and its jumps, and AOTopsy's named fields. It had counted both too low, dae by
0.002 of recall and AOTopsy by 0.014 (RULES.md, change 6 of track A). The code that orders
dae's lines is now one for both tracks; with it every row here comes out the same.

## Audit of the readers

RULES.md, "Audit of the readers", says how. A scorer fault is an event whose label is the
reader's doing and not the text's.

| tool | wrong and phantom events read | faults in the last sample | missing and unknown read | faults |
|---|---|---|---|---|
| AOTopsy | 87 | 2 of 60 (3.3%), seed 102 | 40, seed 201 | 1 (2.5%) |
| dae | 120, and 148 functions | 0 of 60, seed 103 | 40, seed 201 | 0 |
| flutterdec | 105 | 0 of 60, seed 102 | 40, seed 201 | 0 |
| Jadart | all there are, 0 | none | all 42 | 0 |

- The first column counts every sample. The one with seed 101 was read in part, for
  AOTopsy (27 events, 3 faults) and flutterdec (45, 3 faults). For dae every function that
  was not whole was read instead, up to where its text first leaves the CPU's path.
- dae's second sample, seed 102, was first counted as 2 faults in 60. A later look found
  two more in it, boxes counted as wrong for the number they hold (change 10). That made
  it 4 of 60, so a third was drawn.
- The faults found in the last samples are mended as well. The rates are those before.
- The same people wrote the readers and read the samples. A reader from outside would be
  the better judge, and the sheet for it is one command (README.md).

## Validation

- **Baseline**: 1.000 at levels M and S on all 575 functions.
- **Mutation** (seed 11): 10% of the baseline's right events altered gives 10.2% wrong,
  327 of 3,197, within the 2 points allowed. No other label appears.
- **Hand check**: 30 events drawn at random over all four tools and all labels, seed 600,
  each read against the disassembly and the CPU's path: **30 of 30 hold**. The draw had 8
  events of Jadart, 8 of AOTopsy, 4 of dae and 10 of flutterdec; 20 correct, 8 missing and
  2 unknown. It held no wrong one, which the audit covers. Seven of the missing ones are
  functions flutterdec has no body for, checked in its output folder.

      python3 bench/track_b/sheet.py APPS OUTS 30 600

- **A text that runs off its end** makes no return. Read as a return instead, dae would
  score 0.911 and 0.892, flutterdec 0.742 and 0.083, and AOTopsy the same.

## Not checked

- Code the 8 states of a function do not reach, and the 25 functions not run.
- Whether the made-up states are ones the app would ever be in.
- Obfuscated apps, Dart 3.13 and later, x86_64, and flutterdec's Blutter backend, which
  needs a Blutter built for each release.
