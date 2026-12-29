# Following one question through the binary

Most real questions are "what decides X?": what checks the licence, what builds this
request, what runs when this button is tapped. Working backwards from something visible is
almost always faster than reading the class tree top down. The chain is: a **string** you
can see, the **code that loads it** (`xrefs`), its **callers** (`xrefs`/`functions`), and
the **decision** they make (`lift`). `selectors`, `constants` and the call graph fill the
gaps between.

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

`-g` matches as typed, not as a regex. `--exact` on `xrefs` later matches the whole pool
entry. `-p` prints one string per line for piping, with any line-breaking or
text-reordering character escaped. Without `-g` you get an overview of the string pool,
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

## Walk to the callers, then read the decision

```
$ jadart xrefs $F function benchWithdraw
// benchWithdraw  0x1eebac
  1 direct call site
    0x1ee830       428 bytes  ::.benchRunAll
```

Direct call sites and virtual call sites are listed apart; a virtual site shows how many
implementations the selector has. Then `lift` the function that decides, and read it with
[reading-output.md](reading-output.md). For the shape of a neighbourhood rather than one
hop, ask for a graph instead of chaining `xrefs`:

```
jadart xrefs $F function benchRunAll --graph --depth 2 -j   # nodes, edges, kinds
jadart xrefs $F function benchRunAll --graph --dot | dot -Tsvg > calls.svg
jadart disasm $F benchRunAll --graph -j                     # the lifter's own blocks
```

An edge of kind `virtual` is a call that **may** land there, not one that does.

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
// 488 run one that fits another offset, so it is most likely not this call's
// 258 run one nothing explains ...
// 141 calls in 107 functions go through it; `jadart xrefs FILE function sel_m0xe6c` lists them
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

`in` is direct callers, `vin` virtual call sites that could reach it. `-s callers` sorts
by how heavily a function is called (stubs and hot helpers rise to the top); `-s size`,
`-s name`, `-s addr` also. `-l URL` groups by library, `-v` adds the owning library,
`--named`/`--anonymous`/`--called`/`--virtual` filter. On an obfuscated build, finding a
function by what it *does* rather than its name is `functions --uses`; see
[obfuscated.md](obfuscated.md).
