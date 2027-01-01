# Comparing two builds: `diff`

`jadart diff OLD NEW` pairs the functions of two builds of one app and sorts each pair by
what it can prove. Addresses and pool offsets move whenever one function grows, so the
code is compared with those taken out: a call is the function it reaches, a pool load is
what the slot holds. arm64 only. Use it to see what an update changed, and to carry names
from a build that has them onto one that does not.

The two committed fixtures are a clean and an obfuscated build of one source, which is the
sharpest demonstration:

```
C=tests/fixtures/clean/lib/arm64-v8a/libapp.so
G=tests/fixtures/obf/lib/arm64-v8a/libapp.so
```

## The categories

```
$ jadart diff $C $G -a -n 5
// matched 7505  unchanged 5061  unchanged by position 1554  changed 47  undecided 843  removed 65  added 61  ...
// matched by name 301, shape 5722, callsite 1366, owner 116
// changed in code 0, call 0, pool 47, static 0
// undecided in call 422, pool 372, static 49
// dispatch table: 29190 entries, 27417 hold the same function, 2 another, 1771 not shown either way ...
// strings: 6227 removed, 3262 added  (first removed "#action#initializer", added "ADb")
```

Read the summary line first, then the category you care about:

- **unchanged**: a proof. Every word is the same and every operand that moves is shown
  equal: a call by its partner, a pool slot by its content, a static by its partner.
- **unchanged by position**: the same instructions resting on a class or field identified
  only by its class id or offset (the row's `basis` says which). Between two builds of one
  source this is as good as unchanged; between two **versions** of an app it is not,
  because a new Dart or Flutter release renumbers class ids and offsets. The output spells
  this out.
- **changed**: a difference that was read, with a reason: `code` (different instructions),
  `call`, `pool` or `static` (same instructions reaching another function, constant or
  static). Read the `code` rows first; across two releases many `code` rows are only
  renumbered class ids.
- **undecided**: the same instructions with something in them that could be shown neither
  the same nor different. Treat as unknown, not as unchanged.
- **removed / added**: no partner in the other build. A **look-alike** group is identical
  code nothing tells apart: do not pair those by hand from their order.

The dispatch-table line is its own comparison: a virtual call is matched by the table
offset it carries, not by what the table holds, so an otherwise-unchanged caller can still
reach different code through an entry that differs. The `strings` line summarises literals
added and removed.

## Carry names across builds: where did a function go?

`--only unchanged` and `--only position`, with `-f`, answer "where did this named function
land in the stripped/obfuscated build":

```
$ jadart diff $C $G --only unchanged -f benchCheckSecret -j
... "unchanged":[{"basis":["proof"],"matched_by":"shape",
  "old":{"name":"benchCheckSecret","pc_offset":754484,"va":2026932,"size":76},
  "new":{"name":"sub_0x159098","pc_offset":665112,"va":1413272,"size":76}}] ...
```

`benchCheckSecret` in the clean build is proven to be `sub_0x159098` in the obfuscated one
(the same address `functions --uses` found in [obfuscated.md](obfuscated.md)). `--only
unchanged` is proof; `--only position` is the weaker "same instructions resting on a
class/field by number", good within one source, not across app versions.

## Take what you worked out to the next build: `notes --port`

Names and comments you gave one build (`jadart rename`, `jadart note`) belong to its
bytes. `jadart notes OLD --port NEW` carries over the ones `diff` proves and lists the
rest:

```
$ jadart rename $C benchCheckSecret checkSecret
// 0x1eedb4 is checkSecret^ now; the binary calls it benchCheckSecret
$ jadart rename $C benchRunAll runAll
// 0x1ee830 is runAll^ now; the binary calls it benchRunAll
$ jadart notes $C --port $G
// 1 entry carried over, 0 there before, 1 left; ...
function  0x1ee830       runAll^: unchanged only by position (class id); look at 0x158b2c
```

A function goes over when it is `unchanged`, and so do the comments on its instructions.
What is left is work for you: read the function at the address given beside the old one
(`jadart lift` on each), and give the name only when what your note says still holds. A
name is a claim about the build it is given to. A comment with a number in it gets a line
that says which build the number is of: do not look that address up in the new one.

## Flags that keep the output readable

- `-a`, `--app` lists only functions outside `dart:` and `package:flutter`; a new Flutter
  release changes thousands of framework functions, so without `--app` the lists open with
  them. The first line then says how many each list leaves out.
- `-f STR` narrows by a name in either build; `--only LIST` picks one group
  (`changed`, `undecided`, `added`, `removed`, `unchanged`, `position`, `lookalike`);
  `-n N` bounds each list (`0` for all).
- `--body` prints a tier-3 diff of the first five changed functions (needs capstone);
  narrow with `-f` first so you diff the functions you mean.

## Two cautions

`unchanged by position` across two app **versions** is not proof: class ids shift. And the
VM snapshots of two builds differ, so an object only one holds is never shown equal: a
function touching such an object lands in `undecided`, which the notes explain. When you
report a diff, quote the summary counts and the specific rows, and say which category each
claim rests on; an `undecided` is not a "no change".
