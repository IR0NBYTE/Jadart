# Adding a Dart release or a target

## When a new Dart release ships

`tools/tagwatch.py` runs weekly in CI and fails when a released Dart tag has a version
hash that `versions.py` does not know. Until the release is added, Jadart refuses its
snapshots by design.

**1. Compute the hash and generate the table.**

```bash
python3 tools/sdk_source.py --tag 3.11.5 --hash   # the hash that release produces
python3 tools/gen_epoch.py --tag 3.11.5           # an Epoch entry, grammars empty
```

`sdk_source.py` fetches the few source files it needs for a tag, about 2.5 MB, with no
clone and no VM build. `gen_epoch.py` reads the class id table from that source, and the
tag layout: which header fields `Deserializer::ReadCluster` decodes for the class id, the
canonical flag and the immutable flag, and where `raw_object.h` puts them. Where it cannot
read one it prints no layout and says so. The entry it prints has `grammars=frozenset()`,
so the release is identified and still refused. One hash often covers a whole minor line,
but not always: 3.12.0 and 3.12.2 differ.

**2. Compare the format sources with the previous release.** Three rules, each learned
from a release that was read wrong at first:

- Read `to_snapshot(kFullAOT)` in `raw_object.h`, not the GC's field range.
- Resolve `DART_PRECOMPILED_RUNTIME` and `PRODUCT` first, or JIT-only code looks like a
  change.
- A renumbered enum or a repacked bitfield leaves every length unchanged. Compare
  values, not only byte counts.

The gates do not catch such a change. Dart 3.15 removed one function kind, which
renumbers three others and makes the kind field of `Function.kind_tag` four bits wide
where it was five. Read with the 3.14 settings, 78 builds passed every Tier A gate
while some fifty functions in each were taken for record field getters and the static
bit was not found. `gen_epoch.py` prints `function_kinds` where a release's list is not
`versions.FUNCTION_KINDS`; the Epoch carries it and the fill pass maps it. The other
bits jadart decodes (`program.static_bit`, the Class and Field flags, a FunctionType's
parameter counts) are held to the source of three small programs by
`tools/engine_corpus.py`, step 3.

[../snapshot-format.md](../snapshot-format.md#what-changed-between-releases) lists every
change so far.

**3. Build binaries of the release.**

```bash
python3 tools/build_corpus.py --plan           # which hashes are covered, which built
python3 tools/build_corpus.py --build 3.38.9   # by Flutter version; add --obfuscate
```

The support rule asks for three independent builds, one with `--obfuscate`.

`build_corpus.py` needs the Flutter SDK and the Android toolchain. Without them,
`tools/engine_corpus.py` builds the three programs in `tests/fixtures/programs` with
the release's own `gen_snapshot` for Android arm32, arm64 and x86_64 and runs the gates
on each. It needs a Linux x64 machine, the network and about 900 MB of temporary disk:

```bash
python3 tools/engine_corpus.py 3.50.4          # by Flutter version, stable or beta
python3 tools/engine_corpus.py --registered    # one release per registered entry
```

Its programs are plain Dart with `dart:ui`, not Flutter apps, so a published app is
still the better witness where there is one (`tools/appsweep.py`).

It also holds each build to the source of its program, which the gates cannot do: a
gate compares two things the snapshot says, and a renumbered enum or a narrowed
bitfield leaves them in agreement. The tool knows what each program declares (the kind
of every function, static or not, `async` or `sync*`, the parameters of each closure,
which classes are abstract, implemented or const, the literals in the pool) and prints
`gates pass, N readings differ from the source` where jadart reads something else.
Do not register a release that prints it. What the programs do not declare is not
covered: optional and named parameters, a record getter, an FFI trampoline, a dynamic
invocation forwarder, a late or const field.

**4. Fill `grammars` and prove it.** Start from the closest release, run `jadart verify`
on each binary, and fix the readers until every Tier A gate passes. Then run
`tools/semdiff.py` for tier 3.

**5. Add the rest.** The generated tables (`tools/gen_objstore.py`,
`tools/gen_thread_slots.py`, `tools/gen_field_bits.py`,
`tools/gen_descriptor_bits.py`), a test that pins the release,
the row in
[../support.md](../support.md), and a changelog line.

A hash from a build that is not a stable release is placed with
`python3 tools/sdk_source.py --identify <hash>`. It looks in the recorded table of every
stable and beta tag, then hashes any tag newer than the table, and with
`--flutter <version>` the Dart revision that Flutter release pins. `--tags` tries the
tags given instead.

A tag that is recorded and not read also goes in `versions._NOT_READ`, so that the
refusal names it, and comes out of it when it is registered; a test holds that table to
`tools/tagwatch_hashes.json`.

## Adding a target

Four quantities follow the target and are carried by `versions.Arch`:
`compressed_word_size`, `object_alignment_log2`, `instance_header_words` and
`read32_per_word`. A fifth is in `disasm._string_header_size`: a String's characters
start after a header rounded up to a word.

- **Decoding** is chosen in `disasm._DECODERS`.
- **Tier 3** needs the register roles and the frame, return and call forms in
  `expr.Target`, and then evidence: the target joins `LIFTABLE_ARCHS` only when
  `tools/semdiff.py` passes on it. arm32 has its roles written and scores 5 to 7 of 9,
  so it is not in the set. What is missing is the boxing path: on a 32-bit build an
  `int` beyond 31 bits is a heap object, and arithmetic goes through an overflow test,
  an allocation stub and a call.
- Every `lift_function` call has to pass `arch=`. The default is arm64, and a call that
  forgets it lifts another target with the wrong roles. A test checks every call site.
- **A container** follows `macho.py`. Mach-O symbols have no size, so an image's extent
  runs to the end of its section or to the next `_kDart*` symbol in it. "Up to the next
  symbol" would cut the instructions image at its first function.
