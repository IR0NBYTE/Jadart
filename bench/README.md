# Open benchmark: Jadart scored by running its output

Jadart decompiles a copy of the clean fixture library over whose real function bodies
generated arm64 programs have been planted. The text it prints for each planted function
is run under a small interpreter, and every heap store, call and returned value is
compared with what the CPU (unicorn) does with the same instructions. A baseline, the
disassembly run by the same interpreter, shows what the harness itself can reach. RULES.md
says how a text is read and how a site is labelled; RESULTS.md has the numbers, the bias
section first.

That is track A, and it favours Jadart by construction: the programs come from the
generator Jadart's lifter is fuzzed on. Track B (`track_b/`) scores Jadart in the same way
on 600 real functions of 12 released apps, with nothing planted. Both tracks are made by
Jadart's own authors. Read RESULTS.md before quoting any number.

## Files

| file | what it does |
|---|---|
| gen.py, asm.py | the program generator and its assembler (clang, arm64 Mach-O) |
| plant.py | plants programs in a copy of the fixture; `replay` needs no clang |
| core.py, ir.py | the expression parser, the interpreter, the CPU trace, site labels |
| score.py | scores the texts of a planted folder; bootstrap intervals |
| adapters/ | how a printed body is found and read |
| calibrate.py | prints the text of the calibration plants |
| handcheck.py, fmt.py | the hand-check sheets and the `dart format` parse rate |
| run_tools.sh | the exact export commands, timed |
| rerun_jadart.sh | Jadart and the baseline on every seed |
| programs/ | the planted programs of each seed in seeds.txt |
| samples/ | a few bodies of recorded output, for the tests that run on CI |
| track_b/ | track B: its apps, its functions and its scorer (below) |

## Rerun track A

    python3 -m pip install capstone unicorn
    bench/rerun_jadart.sh

It plants the recorded programs of each seed, exports the planted library with this
checkout's Jadart, and prints the Jadart and baseline rows at levels M and S. No clang and
no network is needed. RESULTS.md has the rows of Jadart 1.5.0 and of commit 5034d2d; a
later Jadart may move them. A reader fits the text of its own commit: when Jadart's text
gets a new form, `adapters/jadart.py` and `track_b/text.py` have to learn it, or right
text counts as unknown. The tests in
`tests/test_bench.py` run the harness on ten programs in a few seconds.

## Track B

| file in track_b/ | what it does |
|---|---|
| pool.py, pool.json.gz | the Flutter apps of F-Droid, with what the choice needs of each |
| choose.py, apps.json | takes the 12 apps by the rule, and downloads them |
| draw.py, drawn.json | draws the 50 functions of each app |
| snap.py | what a snapshot states: names, constants, class layouts, call targets |
| world.py, machine.py | the made-up entry states, and the CPU stepping a real body in them |
| text.py, spell.py | runs a text in the same states; how a text spells things |
| real.py | the scorer, with the intervals and the mutation check |
| sheet.py | draws events at random and prints what a hand check needs |
| record.py | records the CPU's runs for the tests that run on CI |

No app is in this repository. apps.json has the version, licence, source and sha256 of
each. To repeat the run, in a new folder W given as an absolute path:

    python3 -m pip install capstone unicorn
    python3 bench/track_b/choose.py fetch "$W/apps"
    for app in $(ls "$W/apps"); do
      bench/run_tools.sh jadart "$W/apps/$app/libapp.so" "$W/outs/jadart/$app" all
    done
    python3 bench/track_b/real.py "$W/apps" "$W/outs" --level M
    python3 bench/track_b/real.py "$W/apps" "$W/outs" --level S
    python3 bench/track_b/real.py "$W/apps" "$W/outs" --mutate 0.1 --tools disasm
    python3 bench/track_b/sheet.py "$W/apps" "$W/outs" 30 600

`choose.py apps` and `draw.py` make apps.json and drawn.json again, byte for byte. Set
`JADART_FW` to another checkout to export with that Jadart. The apps
are untrusted files: Jadart reads them and nothing runs them.

The export takes 1 to 6 minutes an app on 4 cores of a Linux x86_64 machine that other
work shared.

## Seeds

seeds.txt lists them: 20261215 (the main tables) and 777 (the second seed table).
`plant.py gen SEED 500 DIR` regenerates a seed from scratch on macOS (it assembles with
the host clang); its planted.json equals the recorded programs/seed_SEED.json.gz.
`plant.py replay programs/seed_SEED.json.gz DIR` plants the recorded programs again on any
machine, each at the pc, size and callee its row records. It checks that a range of that
size and name still starts there, names the first row where none does or that is
malformed, and writes the recorded rows as planted.json, so a loader change elsewhere in
the image does not move it.
