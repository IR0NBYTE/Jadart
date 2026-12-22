# Open benchmark: Flutter decompilers scored by running their output

Each tool decompiles a copy of the clean fixture library over whose real function bodies
generated arm64 programs have been planted. The text a tool prints for each planted
function is run under a small interpreter, and every heap store, call and returned value
is compared with what the CPU (unicorn) does with the same instructions. RULES.md says
how a text is read and how a site is labelled; RESULTS.md has the numbers, the bias
section first.

Track A (this folder) favours Jadart by construction: the programs come from the
generator Jadart's lifter is fuzzed on. Read RESULTS.md before quoting any number.

## Files

| file | what it does |
|---|---|
| gen.py, asm.py | the program generator and its assembler (clang, arm64 Mach-O) |
| plant.py | plants programs in a copy of the fixture; `replay` needs no clang |
| core.py, ir.py | the expression parser, the interpreter, the CPU trace, site labels |
| score.py | scores tools on a planted folder; bootstrap intervals |
| adapters/ | how each tool's text is found and read |
| calibrate.py | prints each tool's text for the calibration plants |
| handcheck.py, fmt.py | the hand-check sheets and the `dart format` parse rate |
| run_tools.sh | the exact command for every tool |
| rerun_jadart.sh | Jadart and the baseline on every seed, no rival needed |
| programs/ | the planted programs of each seed in seeds.txt |
| samples/ | a few bodies of each tool's recorded output, for the tests that run on CI |
| rivals/ | the no-network wrapper the rivals run through |

## Rerun Jadart alone

    python3 -m pip install capstone unicorn
    bench/rerun_jadart.sh

It plants the recorded programs of each seed, exports the planted library with this
checkout's Jadart, and prints the Jadart and baseline rows at levels M and S. No clang,
no network and no rival is needed. RESULTS.md was made with Jadart 1.5.0, and the commit
that adds bench/ gives the same rows exactly; a later Jadart may move them. Four tests in
`framework/tests/test_core.py` (`test_the_benchmark_...`) run the harness on ten
programs in a few seconds.

## Rivals

No rival binary is in this repository. Put each one under `bench/rivals/` (or point
`RIVALS` at another folder) as below, then run, for example:

    W=$PWD/bench/work/s_777
    bench/run_tools.sh aotopsy "$W/libapp.so" "$W/out_aotopsy" all

run_tools.sh starts every rival through `rivals/run.sh`, which runs it under the macOS
`sandbox-exec` profile `rivals/nonet.sb` (network denied) from an empty working folder
that is removed afterwards. Score with `score.py DIR --level M` once every `out_TOOL`
folder is in place.

### AOTopsy 1.6.0

- Source: https://github.com/BroNils/aotopsy, tag v1.6.0, commit
  01011df108eaf5a0c1757cf5842115f9fb8b6303.
- Built with Go 1.25.4 on macOS arm64: `go build -o aotopsy ./cmd/aotopsy/`.
- Place: `rivals/aotopsy-1.6.0/aotopsy`. The binary scored had sha256
  3f49f29594c581b29fb5bcb2fac03475dab80c00efb97e2cbb820df71687c5af; a Go build is not
  always byte for byte the same, so check the version line and the tag instead.
- Command: `rivals/run.sh rivals/aotopsy-1.6.0/aotopsy export-dart -lib LIB -out
  OUT/dart -max 0`.

### dae 0.1.17

- Source: https://github.com/ejfkdev/dae, release v0.1.17, asset `dae-macOS-arm64`.
- Place: `rivals/dae-0.1.17/dae-macOS-arm64`, sha256
  e43af191203472d1d1877083026b13df8f7cd1d8bc2430033ac60d0cf70fc449.
- Command: `rivals/run.sh rivals/dae-0.1.17/dae-macOS-arm64 decompile LIB -o OUT`.

### flutterdec 0.1.0-alpha.4

- Source: https://github.com/caverav/flutterdec, release v0.1.0-alpha.4, macOS arm64
  binary `flutterdec`.
- Place: `rivals/flutterdec-alpha.4/flutterdec`, sha256
  0b22bad450a84e919974f1e9ecbf5c4357319b28711cf97fad620e8d1981542c.
- Its Dart adapter: `adapter_template.py` from the same release, 35,988 bytes, sha256
  df904bfbefddd26a5a15f153d562902f188b190340bf0168445dde86ad636862, installed with
  flutterdec's own adapter install from `rivals/fd-home`, so that it lands in
  `rivals/fd-home/adapters/`. For the scored run that install needed no network; if
  yours does, run that one step alone, outside the wrapper.
- Command (the scored row):

      rivals/run.sh /bin/sh -c "cd rivals/fd-home &&
        rivals/flutterdec-alpha.4/flutterdec decompile LIB -o OUT \
        --adapter-backend internal --function-scope all --emit-asm \
        --max-placeholder-ifs 999999 --max-unresolved-cf 999999 \
        --max-indirect-call-ratio 1.0 --min-disassembly-ratio 0.0"

  run_tools.sh also has its default scope and `--function-scope all` alone
  (`flutterdec_default`, `flutterdec_scope`); RESULTS.md says why the row uses the
  relaxed gates.

## Seeds

seeds.txt lists them: 20261215 (the main tables) and 777 (the second seed table).
`plant.py gen SEED 500 DIR` regenerates a seed from scratch on macOS (it assembles with
the host clang); its planted.json equals the recorded programs/seed_SEED.json.gz.
`plant.py replay programs/seed_SEED.json.gz DIR` plants the recorded programs again on any
machine, each at the pc, size and callee its row records. It checks that a range of that
size and name still starts there, names the first row where none does or that is
malformed, and writes the recorded rows as planted.json, so a loader change elsewhere in
the image does not move it.
