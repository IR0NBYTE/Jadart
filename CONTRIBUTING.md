# Contributing to Jadart

Most work here is one of two kinds: format work (a new Dart release, a new target) and
decompiler work (better output from the same bytes). Bug reports are welcome too: include
the version hash that `jadart info` prints and the exact command.

## Set up

Python 3.9 or later. The core has no dependency; disassembly needs capstone, and the
tests that check printed text against an emulated CPU need unicorn.

```bash
git clone https://github.com/IR0NBYTE/Jadart.git
cd Jadart
python3 -m pip install -e '.[disasm,test,cpu]'
python3 -m pytest tests -q -n 4
```

The suite runs on the fixtures in `tests/fixtures/`, so no Flutter install is needed.
Tests that need the larger corpus skip without it. Two variables add binaries of your
own:

- `JADART_REALAPP_LIB=/path/to/libapp.so` for the tests of names from an ELF symbol
  table. Any unstripped build will do.
- `JADART_EXTRA_BINARIES`, a colon-separated list of paths, for the optional iOS and
  x86_64 tests.

`./check.sh` runs what CI runs: the suite with and without capstone, `jadart verify` on
the fixtures, the numbers the docs state, and the Markdown code fences. `./check.sh
--full` adds the control flow check, the determinism check and the timings. Run it
before you open a pull request.

## Rules for a change

**No fallback for an unknown format.** If the release, the architecture or the pointer
model is not one that has been tested, raise and stop. A snapshot read with the wrong
grammar gives a believable, wrong object graph, and someone will act on it. A change
that adds a fallback will not be merged.

**A clean parse is not evidence.** A release or target counts as supported when every
Tier A gate of `jadart verify` passes on three independently built binaries, one of them
built with `--obfuscate`. [docs/correctness.md](docs/correctness.md) describes the
gates. For format work, paste the `verify` output for each binary in the pull request.

**Print what is known.** Where a value, a name or an argument list cannot be recovered,
the output says so in the forms [docs/output.md](docs/output.md) lists. A change that
makes output more readable has to show it is still right, with `tools/irfuzz.py`,
`tools/pbfuzz.py` or a test against the Dart source of the test app.

**Typed errors.** Raise a `JadartError` subclass. An `IndexError` or a traceback reaching
the user is a bug.

## Code

- `jadart/` uses the standard library only, with capstone as the one optional
  dependency. Nothing in it uses the network or runs a program other than itself.
  Scripts in `tools/` may fetch over HTTP.
- Cite the source for anything taken from the Dart VM: file and line in `dart-lang/sdk`,
  such as `app_snapshot.cc:9391`. Keep citations when you move code.
- A comment says why the code is the way it is. If the code is clear, write none.
- Lines of 90 columns at most, ASCII only.
- New behaviour comes with a test. A test that pins a bug should fail without the fix.

## Speed

`./check.sh --full` compares timings with `bench/speed/baseline.json` and fails when one
grows past 1.5 times its baseline. The baseline was taken on one machine. If only that
step fails on yours, take a baseline on `main` and compare against it:

```bash
python3 tools/bench.py --baseline --file /tmp/main.json    # on main
BENCH_BASELINE=/tmp/main.json ./check.sh --full            # on your branch
```

A change that is meant to alter the timings retakes the committed baseline with
`python3 tools/bench.py --baseline` and updates the table in `docs/performance.md` with
the block `python3 tools/measure.py` prints.

## Where to start

- **A new Dart release.** [docs/dev/new-dart-version.md](docs/dev/new-dart-version.md)
  has the steps. An issue titled "unknown format epoch" with a version hash is the usual
  start.
- **arm32 at tier 3.** Tiers 1 and 2 read `armeabi-v7a`. The lifter refuses it because
  its output does not pass `tools/semdiff.py` yet.
- **Dart changes on the way.** [docs/whats-coming.md](docs/whats-coming.md).

[docs/dev/architecture.md](docs/dev/architecture.md) says where things are. For anything
larger than a few days of work, open an issue first.

## Pull requests

1. Branch from `main`. One fix or one feature per pull request.
2. `./check.sh` passes.
3. Say what changed and why, with the measurement if the change is about output or
   speed.
4. Add a line to `CHANGELOG.md` under `Unreleased` if a user would notice the change.

Contributions are under the MIT licence, as the project is.
