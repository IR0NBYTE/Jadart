# Following one question through the binary

Most real questions are "what decides X?": what checks the licence, what builds this
request, what runs when this button is tapped. Working backwards from something visible is
almost always faster than reading the class tree top down. The chain is: a **string** you
can see, the **code that loads it** (`xrefs`), and that function with its **callers** and
the **decision** they make (`context`). `lift`, `selectors`, `constants` and the call
graph fill the gaps between.

```
F=tests/fixtures/clean/lib/arm64-v8a/libapp.so
```

## Start from a string

```
$ jadart strings $F -g FLUBENCH
grep 'FLUBENCH': 2 hits
  FLUBENCH{async_marker}:
  FLUBENCH{str_literal_compare}
```

`-g` takes the text as typed. Where no string has it, it is read as a regular expression
and the answer says so: `-i -g 'login|token'`. Without `-i` case counts, and a search that
finds nothing says how much there is in another case. `--exact` on `xrefs` later matches
the whole pool entry. `-p` prints one string per line for piping, with any line-breaking
or text-reordering character escaped. Without `-g` you get an overview of the string pool,
which on a real app is tens of thousands of lines, so always filter.

## Find the code that loads it

```
$ jadart xrefs $F string "FLUBENCH{str_literal_compare}"
// pool_0x9760  "FLUBENCH{str_literal_compare}"
    0x1eedb4       76 bytes  ::.benchCheckSecret
```

One function loads it, `benchCheckSecret`. The string sits in object pool slot `0x9760`;
`xrefs ... pool 0x9760` gives the same from the slot side and takes a slot any body
printed as `pool_0x9760`. A string can match and show **no** loader: a closure or a value
built at runtime can still reach it, so "no direct load" is evidence, not proof. The count
of such unloaded matches ends the output, and `-j` lists them under `unloaded`.

## Read the function and its callers together: `context`

```
$ jadart context $F benchWithdraw
// benchWithdraw(a1)  0x1eebac  (36 bytes)
//   BenchAccount.benchWithdraw  package:flubench_corpus/constructs.dart
  if (a1 > this.field_0x8) {
    return false;
  } else {
    this.field_0x8 -= a1;
    return true;
  }
// called by
  0x1ee830  benchRunAll  (428 bytes, 29 lines)
      10: var t4 = a0.field_0x8;
      18: var t9 = new BenchAccount();
      20: var t10 = BenchAccount#benchWithdraw(t9, (t4.toSigned(32) >> 1) ~/ 2);
// lines that set the fields of `this` it uses
      19: t9.field_0x8 = t4.toSigned(32) >> 1;
```

One answer, and three questions are settled: what it does (compares its argument with the
field at offset 8 and subtracts it), who calls it and with what (half of `t4`), and what
was put into that field (`t4`). Without `context` that is an `xrefs` and a `lift` of each
function around it. It also has the bodies of the closures the function makes, a line on
each helper it calls with the whole body of a short one, what its virtual calls can reach,
and the strings and lists its body cuts. Start here for any function you have a name or an
address for, and read the lines with [reading-output.md](reading-output.md).

- The number before a quoted line is the one `lift` gives it, so
  `jadart lift $F 0x1ee830 --lines 15:25` prints what is around it.
- `5 calls` beside a caller says that more lines call than the ones quoted, and `takes it
  as a value` that it hands the function on, to be called by somebody else.
- **made in** stands in a closure's answer for its callers. **An object of its class is
  made in** stands there for a method nothing calls by name, such as `build`: the
  framework calls it, and where the object is made is where to read on.
- **virtual calls that may land here** may, and need not. Where an offset is shared by
  several names, such a call may be of another function. A line at the top says where
  there may be more, or where the binary does not say.
- What does not fit in 8,000 characters is counted at the end, with the command for it.
  Nothing is left out without a word. Give `--budget 16000` for a large function.
- What you have settled goes into a name and a note at once (`jadart rename`, `jadart
  note`, [SKILL.md](../SKILL.md)). Every later answer has them where the function is
  called, here too: `drain^(t9, ...)`.

For the callers alone, `xrefs $F function NAME`. It lists virtual calls apart from direct
ones, and its brackets say what such a call proves: `one of 48 implementations of build`
is a call of `build` whose receiver decides, `an offset 2 names share` may be a call of
something else, and `every one of them lands here` is as good as a direct call. `not known
which virtual calls may land here` is not "none": quote it as it stands.

For the shape of a neighbourhood rather than one hop, ask for a graph instead of chaining
`xrefs`:

```
jadart xrefs $F function benchRunAll --graph --depth 2 -j   # nodes, edges, kinds
jadart xrefs $F function benchRunAll --graph --dot | dot -Tsvg > calls.svg
jadart disasm $F benchRunAll --graph -j                     # the lifter's own blocks
```

An edge of kind `virtual` is a call that **may** land there, not one that does. One of
kind `shared` may also be a call of a method with another name.

## A long function: the outline first

A `build` or a parser can be 500 lines, and half of them or more are moves, sums and
closing braces. `--outline` keeps the conditions, the loops, the calls, the strings and
the returns, each with its number, and says how many lines it left out between them. Find
the part you came for, then print it whole:

```
$ jadart lift $F TextPainter.paint --outline
  3    if (t0 != NULL) {
  4      var t1 = _TextPainterLayoutCacheWithOffset@44105366#get:paintOffset(t0);
  ...
  8          if ((this.field_0xc >> 4) & 1 == 0) {
     ... 2 lines
 11            if (this.field_0x10 != NULL) {
$ jadart lift $F TextPainter.paint --lines 8:11
        if ((this.field_0xc >> 4) & 1 == 0) {
          var t3 = t0.field_0x8;
          var t4 = t3.field_0x8;
          if (this.field_0x10 != NULL) {
```

A value in a kept line can come from a line that was left out, as `t0` does here. So
quote from the whole lines and not from the outline.

## When the call is virtual: `selectors`

A body often shows `t1.sel_0x4def(...)` or `dispatch(...)`: a virtual call whose selector
has no recovered name. `selectors` lists what it can reach, taking the spelling as
printed, a recovered name, or the whole call:

```
$ jadart selectors $F sel_m0xe6c
// sel_m0xe6c: selector_offset=404, call-site imm=-3692, no name recovered
// functions of 2 names may be here: ...
  get:length  (19 functions)
    0x2959e0       80 bytes  ListQueue.get:length  dart:collection  for 1 class
    ...
  perform  (3 functions)
    0x296acc      116 bytes  _DelayedData@5048458.perform  dart:async  for 1 class
    ...
// 840 classes have a function at this offset; 94 of them run one listed here
// 515 run one that fits another offset, so it is most likely not this call's
// 231 run one nothing explains ...
// 142 calls in 108 functions go through it; `jadart xrefs FILE function sel_m0xe6c` lists them
```

Read it as three buckets. **Listed** functions fit this offset and are reachable; this is
more than any one call reaches, because two selectors can share an offset and the receiver
type rules most out. **Fits another offset** means the cell most likely belongs to a
different selector. **Unexplained** cells are what the snapshot cannot place (many on an
obfuscated build). `--class NAME` narrows to what one receiver type runs:
`selectors $F sel_m0xe6c --class List`. On an obfuscated build `selectors` recovers far
fewer names; that is expected.

## When the secret is derived: `constants`

A plaintext secret is a `strings` hit. When `strings` is empty, the constants are still
there. `constants` prints every const list in the pool with its elements; read the lengths
and offsets first, then pull one with `constants $F @0xOFFSET`. The lengths are the tell:

- **64 words** starting `0x428a2f98, 0x71374491, ...` is SHA-256's round-constant table; a
  nearby **8 words** is often an embedded digest to compare against.
- **256 bytes** is a substitution table (an S-box or a permutation).
- **an odd length matching no known algorithm** is usually the app's own data: a
  keystream, a lookup table, an encoded payload.

Then find the code that reads the interesting slot and lift it:

```
jadart xrefs $F pool 0x<offset>      # the function(s) that load it
jadart lift $F <that function>       # the arithmetic around it
```

A recovered loop shows the multiplier, addend, mask and shift of a keystream generator
directly (see the `benchDecodeFlag` reading in [reading-output.md](reading-output.md),
where the XOR key `66` falls straight out). Combine the constants with the recovered
arithmetic and reproduce the computation offline. None of it requires running the app.

## Inventory, when you do not have a string to start from

```
$ jadart functions $F -f bench
address           size  calls    in   vin  name
0x1ee7b8           120      6     1     -  benchFetchToken
0x1ee830           428     17     1     -  benchRunAll
...
```

`in` is direct callers, `vin` the functions with a virtual call that may land on it: `-`
is none, `2+` two and maybe more, `?` not known, as for most of an obfuscated build.
`-s callers` sorts by how heavily a function is called (stubs and hot helpers rise to the
top); `-s size`, `-s name`, `-s addr` also. `-l URL` groups by library, `-v` adds the
owning library, `--named`/`--anonymous`/`--called`/`--virtual` filter. On an obfuscated
build, finding a function by what it *does* rather than its name is `functions --uses`;
see [obfuscated.md](obfuscated.md).
