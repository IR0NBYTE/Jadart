# What a lift costs, and where the time went

`lift` of every code range of the clean fixture takes 3.26 times the CPU it took on
1.1.0. This page says which changes made it so, what each one bought, where the time goes
now, and what could still be had (#596).

In short:

- A lift takes **0.91 of the CPU it took on 1.5.0**, so it is 1.10 times as fast.
- **The speed of 1.1.0 is not back.** It is still 3.26 times away.
- Most of the growth came between 1.2.0 and 1.3.0, a factor of 2.92. Twelve changes that
  cost 3% or more make up 2.17 of it.
- Each of the twelve corrects a value or a name that was printed wrong. Without any one of
  them the wrong text comes back.

Jadart is also the slowest of the four tools the open benchmark compares, on one thread
and on real apps. The numbers are in [bench/RESULTS.md](../bench/RESULTS.md).

## How this was measured

- Machine: an Intel Xeon at 2.10 GHz with 4 cores, shared with other work. Python 3.13.18,
  capstone 5.0.7. The README's speed table is from an Apple M4 Max, so its seconds and the
  ones here do not compare.
- Input: the clean fixture, 8,194 code ranges, the same file for every version. "Obf" is
  the obfuscated fixture, 8,188 ranges.
- Work: the loop of `tools/bench.py lift`, each version with its own. Loading the file is
  not counted.
- Every version runs in a process of its own. Each lifts the same 16 ranges and then
  waits for the others, so a busy moment hits all of them alike.
- Time is CPU time, never wall time. A cost is the CPU of all ranges after the change
  divided by the CPU before it.
- "Now" is commit 767034a, after 1.5.0.

## The releases

Five runs of all versions in turn. Seconds are the median.

| version | CPU, clean | against 1.1.0 | against the one before |
|---|---|---|---|
| 1.1.0 | 13.4 s | 1 | |
| 1.2.0 | 12.3 s | 0.917 (0.914 to 0.921) | 0.917 |
| 1.3.0 | 36.0 s | 2.68 (2.66 to 2.70) | 2.92 (2.90 to 2.93) |
| 1.4.0 | 43.9 s | 3.28 (3.26 to 3.32) | 1.23 (1.22 to 1.23) |
| 1.5.0 | 47.9 s | 3.57 (3.55 to 3.60) | 1.09 (1.08 to 1.09) |
| now | 43.6 s | 3.26 (3.24 to 3.27) | 0.912 (0.907 to 0.918) |

On the obfuscated fixture, now is 0.915 of 1.5.0 (0.907 to 0.924) and 3.20 of 1.1.0 (3.18
to 3.21).

The whole process, loading included, was timed too, five times each in turn. Now is 0.92
of 1.5.0 (0.88 to 0.96) and 3.31 of 1.1.0 (3.13 to 3.47). Its spread is wider, as
the processes ran one after the other.

An M4 Max measured 5.75 s on 1.1.0 and 23.73 s on 1.5.0, a factor of 4.1. Here the same
two are 3.57 apart. The factor depends on the machine and on the Python.

Lifting x86_64 (#650) shares the lifter with arm64. It costs an arm64 lift 0.7% on the
clean fixture (0.1 to 1.2%) and 0.6% on the obfuscated one (-0.3 to 1.9%).

## The changes that cost 3% or more

Between 1.1.0 and now, 296 commits on `main` touch a module a lift runs. Each was compared
with the one before it on a quarter of the ranges. The 94 that came out highest were run
again on half of them, and those near 3% or over on every range, two or three times. A
commit that changes no code came out at 1.000 over four runs (0.997 to 1.002).

"Changed" is how many of the 8,194 functions print differently after the change.

| change | cost | runs | changed | in |
|---|---|---|---|---|
| #203 | 1.176 | 1.162 to 1.188 | 475 | 1.3.0 |
| #136 | 1.134 | 1.126 to 1.139 | 1,854 | 1.3.0 |
| #167 | 1.078 | 1.072 to 1.086 | 132 | 1.3.0 |
| #206 | 1.069 | 1.065 to 1.074 | 2,662 | 1.3.0 |
| #166 | 1.064 | 1.061 to 1.066 | 14 | 1.3.0 |
| #193 | 1.060 | 1.052 to 1.066 | 170 | 1.3.0 |
| #126 | 1.048 | 1.041 to 1.054 | 769 | 1.3.0 |
| #241 | 1.046 | 1.044 to 1.046 | 3,106 | 1.4.0 |
| #339 | 1.038 | 1.038 to 1.039 | 31 | 1.4.0 |
| #158 | 1.038 | 1.033 to 1.044 | 42 | 1.3.0 |
| #216 | 1.038 | 1.036 to 1.041 | 377 | 1.3.0 |
| #192 | 1.036 | 1.033 to 1.039 | 481 | 1.3.0 |
| #132 | 1.035 | 1.030 to 1.041 | 7 | 1.3.0 |
| #133 | 1.031 | 1.023 to 1.043 | 146 | 1.3.0 |

What each one bought:

- **#203**: a name is no longer read after the block that declares it has closed. Such
  reads went from 1,488 to 171. It costs most because which names need it is known only
  from the printed body, so a body that has one is walked again.
- **#136**: a field put on the stack before a call prints as it was before the call. It
  printed as a fresh read, which the call may have changed.
- **#167**: a stack slot is followed when the frame or stack pointer moves in the middle
  of a function. A slot read after such a move printed what was stored somewhere else.
- **#206**: a reload from the stack whose value is not known gets a name of its own. It
  printed as the argument the function came in with.
- **#166**: a store changes every stack slot it writes a byte of, and a call changes the
  link register. Both printed the old value.
- **#193** and **#192**: a value is given a name before a register inside it changes, by a
  move or a sum (#193) and by a load (#192). The text read the new register.
- **#126**: the same before a line that is kept as an instruction, and no name is read on
  a path that never set it.
- **#241**: 76 stubs of the Dart runtime have names, and a block ends at a call that never
  returns. Calls printed with unknown arguments fell from 9,196 to 5,139.
- **#339**: `.tags`, the header of an object, prints only where the base is an object.
- **#158**: a call's result in a floating point register is named wherever it is read, and
  not only by the next instruction.
- **#216**: a register a call destroyed no longer reads as the argument it held.
- **#132**: the target of a `goto` reads the values the jump leaves, not the ones from
  before the loop wrote its names back.
- **#133**: a function returns the integer result unless its code or its callers show that
  it returns a double.

The other changes are each under 3%. From 1.4.0 to 1.5.0 a lift grew by 9% with none over
it.

Six changes made a lift cheaper by 3% or more: #13 (0.903), #647 (0.905), #635 (0.929),
#349 (0.934), #487 (0.940) and #469 (0.943). The last two were made for the text, and
change 410 and 1,069 functions. #635 and #647 are the work of #596 and change none.
Multiplied they come to 0.84, and the other changes since 1.5.0 took part of it back,
which leaves the 0.912 above.

## Where the time goes

A stack sample over a lift of every range, sorted by pass. Seconds are the share of the
samples times the CPU in the first table. A share is good to about half a point.

| pass | 1.1.0 | 1.5.0 | now |
|---|---|---|---|
| decode and annotate the range | 1.3 s, 9% | 1.8 s, 4% | 1.2 s, 3% |
| read callers and callees | 1.9 s, 14% | 6.0 s, 12% | 4.6 s, 11% |
| blocks, loops and `if`s | 2.1 s, 15% | 3.7 s, 8% | 3.7 s, 8% |
| where SP and FP are | none | 2.2 s, 5% | 2.7 s, 6% |
| first walk: the rows | 3.5 s, 26% | 11.9 s, 25% | 11.1 s, 25% |
| first walk: liveness | 1.4 s, 10% | 1.9 s, 4% | 2.2 s, 5% |
| first walk: joins, loops, names | 2.7 s, 20% | 10.7 s, 22% | 10.1 s, 23% |
| walks after the first | none | 6.1 s, 13% | 4.6 s, 11% |
| names moved, dead lines dropped | 0.3 s, 2% | 3.1 s, 7% | 2.8 s, 6% |
| the rest | 0.3 s, 2% | 0.5 s, 1% | 0.5 s, 1% |

Every pass grew but decoding. The rows and the joins take three to four times what they
took, and three passes are new or nearly so. There is no hot spot: when #647 was made, no
line of the lifter was over 1.5% of the time.

## What the checks cost

Measured for #647, on the code of that change: the share of a lift each part takes, and
how many of 1,025 functions, every eighth of the fixture, print differently without it.

| part | share | functions changed without it |
|---|---|---|
| walking the rows | 28% | all |
| liveness, with what each call takes | 11.7% | not measured |
| walking again once joins and loops are known | about 11% | not measured |
| where SP and FP are | 5.1% | 30 |
| names moved above their block | 3.2% | not measured |
| a name before a store | 2.0% | 75 |
| computed addresses (#341) | 2.0% | 15 |
| joined tests (#592) | 1.8% | 14 |
| stale register names (#187) | 1.8% | 8 |
| slot names (#64) | 1.7% | 189 |
| calls with two results (#502) | 1.4% | 1 |
| the return register | 1.2% | 31 |
| copies at a tail (#425) | 1.1% | 49 |
| element offsets (#308) | 0.8% | 66 |

## Why 1.1.0's speed is not back

**The checks that can be taken out are not where most of it is.** The ten parts above with
a count add up to 19% of a lift. Without all ten a lift would still take about 2.6 times
1.1.0's, and every one of them changes what is printed.

**No walk can be spared.** 337 of the 8,194 functions are walked more than once, because
what a join or a loop needs is known only from the walk before. Over both fixtures that is
725 more walks, counted at #648. 4 of them end in the text of the walk before. The other
721 change it. Leaving out the 4 would gain nothing.

**What was done twice is mostly gone.** #635 and #647 took it out. Two smaller ideas were
tried after them and dropped. Sharing the decoded rows of a function's callers gained
nothing that could be measured. A shorter pass for SP and FP gained half a percent.

## What another shape could buy

The lifter keeps text for each register and pastes it where the register is read. So it
finds out late which names it needs, and walks again. A lifter that first builds a graph
of values would know that before it prints.

Such a graph is in the tree, in `ir.py`, `lower.py` and `ssa.py`. No command uses it.
Building it for every fourth function takes 6.5% of what lifting them takes. It
prints nothing, and it marks the instructions it does not know.

An estimate, not a measurement: the later walks and the moved names are 17% of a lift. If
all of it went and only the graph came in its place, a lift would take about 0.9 of what
it takes now. The rows, the joins and the callers would still have to be read with the
same care. So speed alone is no reason for that rewrite.

Most of the rest cannot be had without giving up a check. On 1.3.0 the twelve changes
above were more than half of a lift, and each is a rule about when a value may be printed.
A lifter with the same rules in a faster language was not measured.
