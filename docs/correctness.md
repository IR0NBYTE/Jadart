# How the output is checked

Two things can be wrong: the parse of the snapshot, and the code the lifter prints. Each
has its own checks. This page lists them, what they were run on, and what they do not
cover.

## The parse: `jadart verify`

A snapshot read with the wrong grammar does not fail. The first pass still reads the
right number of objects in cases that were seen in practice: an arm32 build read with the
arm64 grammar walked 437 clusters and landed on the stated object count. So a clean parse
is not evidence.

`verify` compares values the snapshot states twice, in places written by different code.
Tier A gates decide; a failure exits 1.

| gate | compares |
|---|---|
| G3 | the class ids of the Class alloc pass with the ids the fill pass reads |
| G4 | each String's length in the alloc pass with the length the fill pass reads |
| G4b | on uncompressed targets: string objects in the data image, in order and tagged |
| G5 | every reference id lies inside the object count |
| G6 | each instance cluster's object size with the size its Class declares |
| G7 | each Function's code index with its slot in the instructions table |
| G8 | the header's instructions table length with the table itself (skipped on Dart 2.13, whose header states none) |
| G10 | the shape of each canonical set |
| G11 | the dispatch table starts at its anchor and ends at the end of the stream |
| G12 | each field offset lies inside its class's instance size |
| G14 | each field offset with the displacement its own getter was compiled to |
| G15 | each field's unboxed bit with the register width that getter uses |
| G16 | Dart 3.13 on: the stub roots with the references the Code fill names |
| G17 | Dart 3.13 on: the lengths of sized objects in both passes |

G4 and G4b are a pair: a compressed build keeps its strings in the stream and an
uncompressed one in the data image, so exactly one applies. Which gates run depends on
the target, 9 to 11 of them through Dart 3.12.

Tier B (G2, G9, G13) reports checks that can pass on a wrong parse. They are printed and
never decide.

Each gate is tested for the error it is meant to catch: the suite breaks a correct parse
in a way that mimics a real grammar mistake (a renumbered class id, a shifted field
list, a miscounted header field) and requires that gate to fail.

### What "supported" means

A Dart release counts as supported when every Tier A gate passes on three independently
built binaries of it, one of them built with `--obfuscate`. Some entries rest on fewer;
[support.md](support.md) names them.

### What it was run on

- Every applicable Tier A gate passes on all 33 binaries in this checkout's corpus:
  one build of the test app per format entry from Dart 2.19.6 to 3.12.2, a 32-bit build
  of thirteen of them, the clean and obfuscated fixtures, three other apps and an iOS
  dylib. `python3 tools/measure.py` prints the table for the binaries on disk, and
  `--check` fails if this page disagrees with it. Only the four fixtures are committed;
  `tools/build_corpus.py` builds the rest.
- `tools/appsweep.py` fetched `libapp.so` from 48 published open source apps. 44 passed
  every gate. Four were refused for an unregistered version hash; three of those have
  since been identified and registered. The sweep found one missing cluster grammar
  (`LibraryPrefix`, for deferred imports), now added.
- Malformed input (truncated, partly overwritten, empty, header only) is refused with
  exit code 2 and a message.

A relabelled snapshot shows the limit of the gates. The 3.12.2 fixture given the 2.19.6
hash is refused at the first cluster that does not fit. Given the 3.10 hash it parses
and passes, because the two releases share a grammar for the clusters this app uses. The
version is read from the file, and nothing else in the bytes contradicts it.

## The code

| check | compares | in CI |
|---|---|---|
| `tools/cfgcheck.py` | every edge the structured output shows with the CFG | yes |
| `tools/cfgcheck.py --spelling` | where each `break L;` goes with its `goto L;` | no |
| `tools/regcheck.py` | each register printed bare with the rows that may have set it | yes |
| determinism | the output under two values of `PYTHONHASHSEED` | yes |
| `tools/irfuzz.py` | printed values with an emulated CPU, on generated code | short run |
| `tools/pbfuzz.py` | printed bodies with an emulated CPU, on generated code | short run |
| `tools/fncheck.py` | whole functions of a real binary with an emulated CPU | no |
| `tools/semdiff.py` | the lift of the test app with its Dart source | no |

The two fuzzers need `unicorn` (`pip install '.[cpu]'`). CI runs them with fixed seeds and
few programs, so run them longer, with other seeds, before a release. `semdiff` needs the
corpus, which CI does not have.

- `irfuzz` assembles generated code, runs it on an emulated arm64 with random register
  values, and evaluates the text Jadart printed for it with the same values. It has
  modes for straight-line code, whole control flow graphs (`--cfg`), memory (`--mem`,
  `--cfgmem`), the index of an element access (`--index`) and scalar floating point
  (`--fp`). `--x64` does the same for x86_64.
- `pbfuzz --index` adds element accesses to its programs and reads `a[i]` as the
  bytes of element `i`. Both index checks give a sign-extended index register an even
  value, as a tagged Smi is: that the compiler extends no other index this way is
  read from its source and is not something the emulator can show.
- `semdiff` holds the lift of the test app to nine checks written from its Dart source,
  on every build in the corpus. arm64 passes 9 of 9 on every release. arm32 does not,
  which is why `lift` refuses arm32.
- `fncheck` runs the bytes of real functions, one whole function at a time, and
  interprets the text Jadart printed for it over the same memory. It compares every
  store outside the frame, every call with the arguments the text prints, and the
  value returned. A call is not run: it hands back a seeded value and rewrites fields
  of the objects in play. An element `a[i]` is held to the access of the machine's
  that index i reaches, and sums and tests of doubles are computed as the CPU
  computes them. A double pushed as an argument, as every one is before Dart 3.4, is
  scored where the text's value is known to be a double and counted apart where it
  is not. A literal double handed on as an object, and a const the text prints by
  what it holds, are held to the slot of the pool that prints them. A run that
  reaches a line kept as an instruction is counted undecided, apart from one that
  disagreed.
- `regcheck` runs nothing. A bare `x3` says the value the function came in with, or
  what a line printed as an instruction wrote. For each one printed, in every function,
  it works out which rows may have written the register last, by a pass over the code
  that shares nothing with the walk that printed it, and reports a register whose writer
  the text does not show. The others find such a line only where a run gets there. It
  reads no `tN`, and it says nothing about a value it cannot place.
- Each oracle is itself tested: a known defect is put back and the oracle must report
  it.

`bench/` is a separate scored benchmark of the same kind, with its own rules and
results ([bench/README.md](../bench/README.md)).

### What these do not cover

- **Irreducible loops.** A loop with two entries is lifted with a value only one entry
  justifies. The Dart compiler does not emit such loops and none was found in any binary
  read, so the generators do not produce them.
- **Calls.** The fuzzers generate no calls: what a call returns and what it changes in
  memory are not claims the lifter makes. `fncheck` checks which call is made and
  with which arguments, and reports a field that is read before a call and printed
  as a read after it.
- **A field store against an element read of another object.** The two are treated as
  disjoint.
- **Frame slots with no one value.** A reload prints the value stored to the slot where
  every way to it leaves the same one, round a loop and out of it too. Where they do
  not, or where the text of that value would say something else by then, it prints the
  read of the frame, `(FP - 8).field_0x0`, and the line that filled the slot may not be
  printed. The output is less readable there, not wrong.
- **arm32 at tier 3**, which is refused.
- **Dart 2.13 to 2.17 at tier 3**, which is refused: their object header and the way
  a class id is loaded are not the ones the lifter reads, and they compile an async
  function another way. Dart 2.18 is read at tier 3 on arm64 and refused on x86_64.
- **Dart 3.13 and 3.14 in CI.** The committed fixtures are Dart 3.12. CI covers the newer
  format with a hand-written snapshot, not a real one.

## Reproduce

```bash
python3 -m pytest tests -q                       # the suite
jadart verify tests/fixtures/clean/lib/arm64-v8a/libapp.so
python3 tools/cfgcheck.py tests/fixtures/clean/lib/arm64-v8a/libapp.so
python3 tools/measure.py                         # the tables above, from what is on disk
./check.sh --full                                # everything CI runs, and the timings
```
