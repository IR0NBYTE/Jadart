# Benchmark results

Track A scores Jadart on generated programs planted in a real library. Track B scores it
on 600 functions of 12 published apps. [RULES.md](RULES.md) says how a text is run and
how a site is labelled.

In every table c/w/u/m/ph = correct, wrong, unknown, missing, phantom. Level M runs the
raw register lines a text leaves; level S marks them unknown. `disasm` is the baseline:
the instructions themselves, run under the same interpreter. Every column is printed as
it was measured.

# Track A (2026-12-15)

Jadart v1.5.0, release commit 95e7985 (the annotated tag object is 95907ad).

## Defined sites: 880 in 500 programs

Level M:

| row | bodies | c/w/u/m/ph | precision [95% CI] | recall [95% CI] |
|---|---|---|---|---|
| disasm | 500 | 880/0/0/0/0 | 1.000 [1.000,1.000] | 1.000 [1.000,1.000] |
| Jadart | 500 | 877/2/1/0/1 | 0.997 [0.992,1.000] | 0.997 [0.992,1.000] |

Jadart prints no raw register line that decides a site, so its S row equals its M row.
The baseline is not scored at S.

## All 1,025 sites

Level M, and Jadart's row is the same at S:

| row | c/w/u/m/ph | precision [95% CI] | recall [95% CI] |
|---|---|---|---|
| disasm | 782/0/243/0/0 | 1.000 [1.000,1.000] | 0.763 [0.726,0.800] |
| Jadart | 781/3/241/0/1 | 0.995 [0.990,0.999] | 0.762 [0.725,0.800] |

The main table leaves out the 145 sites where the CPU returns a register the call stub
overwrote: no text can be right there, and the baseline itself does not reproduce them
(RULES.md, change 3). That rule lifts Jadart's recall by 0.235, from 0.762 to 0.997.
Jadart sits almost on the baseline, so it gains what the baseline gains.

## Call arguments

A separate column, not in precision or recall. 79 instances: a defined call whose
preceding instruction writes x1 and whose x1 the baseline knows. At S an argument counts
only if the text prints it; at M a call that prints no argument passes the register x1
as it stands at the call (RULES.md, change 5).

| row | M c/w/u/m | M recall | S c/w/u/m | S recall |
|---|---|---|---|---|
| disasm | 79/0/0/0 | 1.000 | 79/0/0/0 | 1.000 |
| Jadart | 73/4/2/0 | 0.924 | 72/0/0/7 | 0.911 |

Jadart's 7 calls printed as `clone(...)` with no argument become 1 correct, 4 wrong and
2 unknown at M.

## Programs with no loop (72 of 500)

428 of the 500 programs use the generator's one loop idiom (a backward branch over an
`and xN, xM, #3` countdown), so the main table is mostly a loop table. The 72 programs
with no backward branch have 126 defined sites. Level M:

| row | c/w/u/m | precision [95% CI] | recall [95% CI] |
|---|---|---|---|
| disasm | 126/0/0/0 | 1.000 | 1.000 |
| Jadart | 126/0/0/0 | 1.000 [1.000,1.000] | 1.000 [1.000,1.000] |

On all sites of these programs (150) Jadart's recall is 0.793, lower bound 0.718, with
the baseline at 0.787.

## Second seed (777)

The same commands on generator seed 777: 500 planted programs, 898 defined sites. Level
M, and Jadart's row is the same at S:

| row | bodies | c/w/u/m/ph | precision [95% CI] | recall [95% CI] |
|---|---|---|---|---|
| disasm | 500 | 898/0/0/0/0 | 1.000 [1.000,1.000] | 1.000 [1.000,1.000] |
| Jadart | 500 | 894/3/1/0/0 | 0.997 [0.991,1.000] | 0.996 [0.990,1.000] |

## Where Jadart does badly

`dart format -o none` parse rate of the extracted bodies (`fmt.py DIR`, each body
wrapped in `class C { ... }`):

| text | bodies | parse | share |
|---|---|---|---|
| Jadart | 500 | 0 | 0.000 |
| Jadart, `export --dart` | 500 | 500 | 1.000 |

Jadart's default text is not Dart: `clone(...)` argument placeholders and statement
labels such as `L_0x584:` before a closing brace fail the parser in every body.

The `--dart` row was added after the scored run. It is the same text respelled
(`clone(unknownArgs)`, `L_0x584:;`, `goto(#L_0x584);`). `run_tools.sh jadart_dart` with
`score.py --tools jadart,jadart_dart` scores it through the reverse map,
`jadart.dartspell.unspell`: on seed 20261215 the two rows are equal site for site at
both levels, 877 of 880 correct.

Wall time for the whole library (`run_tools.sh`, one job at a time on a shared machine),
single runs: 4.127 s on all cores (8 jobs), 24.682 s on one thread.

## Bias

Track A favours Jadart. The planted programs come from the generator Jadart's own lifter
is fuzzed on (`gen.py`), Jadart has been tuned against this distribution, and the
benchmark is made by Jadart's authors. So track A checks that the oracle and the adapter
work and that Jadart holds on the kind of code it was tuned on. It does not say how
Jadart does on real code: track B is there for that, and no claim about Jadart should
rest on track A alone.

## Method

- Fixture: a copy of tests/fixtures/clean/lib/arm64-v8a/libapp.so (the original is
  never written).
- `plant.py gen 20261215 500 DIR`: 1100 programs generated, 500 planted over real
  bodies. The 500 are recorded in programs/seed_20261215.json.gz; `plant.py replay`
  plants them again without the generator.
- Environments: `random.Random(pid*1000+17)`, 8 per program. Bootstrap: 2000 program
  resamples, seed 7. Mutation: `random.Random(11*100003+pid)`. Hand-check sample: seed 5.
- Scoring: `score.py DIR --level M` and `--level S`, each again with `--all-sites`, and
  the mutation run `score.py DIR --level M --mutate 0.1 --tools disasm`.
- `run_tools.sh` holds the export commands.
- The rules were drafted before any number. Six changes followed the first numbers; they
  are listed in RULES.md, "Changes after the first number". The sixth moves no row here.

Validation:

1. The baseline's precision at M is 1.000 (stop condition met).
2. 10% mutation of the baseline's decided sites: 86 sites mutated, wrong rate
   86/880 = 9.77% (target 10% within 2 points).
3. Hand check: no count is recorded for Jadart's 2 wrong sites. `handcheck.py` prints
   the sheet for them.

# Track B (2026-12-22)

## 3,197 event sites in 575 functions of 12 apps

"Whole" counts the functions with every event right and no phantom. The intervals are
over apps, which is what a claim about another app rests on.

Level M:

| row | bodies | c/w/u/m/ph | precision [95% CI] | recall [95% CI] | whole |
|---|---|---|---|---|---|
| disasm | 575 | 3197/0/0/0/0 | 1.000 [1.000,1.000] | 1.000 [1.000,1.000] | 575 |
| Jadart 7a63879 | 575 | 3155/0/42/0/0 | 1.000 [1.000,1.000] | 0.987 [0.978,0.995] | 563 |
| Jadart 2f1bb69 | 575 | 3155/0/42/0/0 | 1.000 [1.000,1.000] | 0.987 [0.978,0.995] | 563 |

7a63879 is the commit this work began on; main has the same code as 0908807. 2f1bb69 is
a later main with the fixes made since, none of them from these functions. It prints 14
of the 575 bodies in another way and no label differs.

An interval of [1.000,1.000] means that no wrong event was found in 3,155, not that
there can be none: at that count a rate of one in a thousand would show none about one
time in 23. Over functions the interval of Jadart's recall is [0.973,0.996].

Level S, where a value only a raw register line gives is unknown: Jadart 3146/0/51/0/0,
recall 0.984 [0.975,0.993], for both commits.

## By app

Jadart's precision and recall at level M, in the order of apps.json.

| app | Dart | run | sites | precision / recall |
|---|---|---|---|---|
| krillefear.funwithkanji | 2.19.6 | 49 | 263 | 1.000 / 0.970 |
| io.gitlab.jrock902.cypherleaf | 3.12.2 | 46 | 229 | 1.000 / 0.996 |
| space.irex.mobile | 3.2.6 | 50 | 329 | 1.000 / 0.997 |
| org.tutorlanguage.app | 3.12.2 | 46 | 231 | 1.000 / 0.996 |
| com.jithware.brethap | 3.11.5 | 47 | 285 | 1.000 / 0.989 |
| org.digiagriapp | 3.11.5 | 48 | 237 | 1.000 / 0.996 |
| de.jepfa.personaltasklogger | 3.9.2 | 50 | 276 | 1.000 / 0.975 |
| com.gpa.calculator.gpa_calculator | 3.9.2 | 48 | 388 | 1.000 / 0.959 |
| com.impostormx.org | 3.10.9 | 48 | 258 | 1.000 / 0.992 |
| com.edertech.dj_edertech | 3.3.4 | 50 | 268 | 1.000 / 0.993 |
| me.ahmetcetinkaya.whph | 3.8.1 | 43 | 163 | 1.000 / 1.000 |
| org.proninyaroslav.libretrack | 3.6.2 | 50 | 270 | 1.000 / 1.000 |

## By event

Correct of all sites at level M. The argument column is no part of precision or recall.

| | sites | Jadart |
|---|---|---|
| store | 1390 | 1377 |
| call | 1148 | 1132 |
| return | 561 | 552 |
| throw | 98 | 94 |
| arguments, right/wrong of 477 calls | | 442/0 |

## What Jadart loses

- 42 sites are unknown in Jadart's text, in 12 functions. 38 of them, in ten functions,
  come from one gap: a value is read back from a frame slot as `(FP - 8).field_0x0` and
  no line of the text shows the write to that slot. It is the main reason Jadart leaves
  a value unknown, and one such read at a branch loses everything behind it (16 sites in
  function 371).
- The other 4, in functions 40 and 496, are at `FP[...]`, an argument by its place from
  the end. Neither the text nor the docs give the scale of that index, so it is unknown.
- 19 calls are printed as `f(...)`, with no argument, though the code sets some.
- No wrong value was found.
- Time: on one machine that other work shared, Jadart took 68 to 364 seconds an app.
  This was no timing run.

## Functions that could not be run

575 of the 600 were run. The other 25 are not, for a reason in the binary alone:

| why | functions |
|---|---|
| two entries: another function's miss handler comes before the body | 11 |
| the body calls a C function | 6 |
| the body calls a stub the loader has no name for (`async`, the app on Dart 3.8.1) | 5 |
| the body calls a runtime entry of the thread | 3 |

The runs reach 81% of the instructions of the 575. An event on a path none of the 8
states took is not scored.

## Bias

Track B is made by Jadart's authors: the function list and the class layouts are read
by Jadart's loader, and the readers were written by people who know Jadart's text best,
so a reading may be too kind to it. The apps and the functions are not ones Jadart was
tuned on, and no Jadart row holds a fix that came from one of them. They are 12 open
source apps from F-Droid with their names in the snapshot, on Dart 2.19.6 to 3.12.2 and
arm64, and functions of 48 to 1024 bytes that belong to the app or its packages; an
obfuscated app, a newer release, another architecture and longer functions, where Jadart
does worse, are not measured. Only what a text says happens is scored: names, types,
short text and speed count for nothing, and an unknown costs recall and not precision,
which is kind to a text that says it does not know.

## Method

The rule for the apps, the 12 apps, the 600 functions and the way a real body is run
were each committed before a text of any of them was read, and have not changed since.

How the texts are read did change after the first scores, and two faults of the CPU's
side were mended (RULES.md, "Changes to track B after the first number"). The readers
had been written on a fixture of one Dart release, and the apps have nine. Jadart's
output is the same in both rows:

| Jadart 7a63879 | c/w/u/m/ph | precision | recall |
|---|---|---|---|
| first (a421e91) | 3109/11/66/11/12 | 0.993 | 0.972 |
| final | 3155/0/42/0/0 | 1.000 | 0.987 |

The 11 wrong sites and 12 phantoms of the first row were each a fault of the scorer.

Every event of Jadart's that is not correct was read by hand (RULES.md, "Audit of the
readers"): there is no wrong one and no phantom, and the 42 unknown ones were read with
0 scorer faults. The same people wrote the readers and read the events. A reader from
outside would be the better judge, and the sheet for it is one command (README.md).

Validation:

- Baseline: 1.000 at levels M and S on all 575 functions.
- Mutation (seed 11): 10% of the baseline's right events altered gives 10.2% wrong, 327
  of 3,197, within the 2 points allowed. No other label appears.
- Hand check: 8 events of Jadart's, drawn at random with seed 600, were each read
  against the disassembly and the CPU's path, and 8 of 8 hold. That is fewer than the 30
  RULES.md asks for. This draws 30:

      python3 bench/track_b/sheet.py APPS OUTS 30 600

- A text that runs off its end makes no return.

## Not checked

- Code the 8 states of a function do not reach, and the 25 functions not run.
- Whether the made-up states are ones the app would ever be in.
- Obfuscated apps, Dart 3.13 and later, and x86_64.
