# Open benchmark: Flutter decompilers scored by running their output

Each tool decompiles a copy of the clean fixture library over whose real function bodies
generated arm64 programs have been planted. The text a tool prints for each planted
function is run under a small interpreter, and every heap store, call and returned value
is compared with what the CPU (unicorn) does with the same instructions. RULES.md says
how a text is read and how a site is labelled; RESULTS.md has the numbers, the bias
section first.

That is track A, and it favours Jadart by construction: the programs come from the
generator Jadart's lifter is fuzzed on. Track B (`track_b/`) scores the same tools in the
same way on 600 real functions of 12 released apps, with nothing planted. Read RESULTS.md
before quoting any number.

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
| track_b/ | track B: its apps, its functions and its scorer (below) |
| rivals/ | the no-network wrapper the rivals run through |
| apk.py | packs a planted library into an APK, for flutterdec's Blutter backend |

## Rerun Jadart alone

    python3 -m pip install capstone unicorn
    bench/rerun_jadart.sh

It plants the recorded programs of each seed, exports the planted library with this
checkout's Jadart, and prints the Jadart and baseline rows at levels M and S. No clang,
no network and no rival is needed. RESULTS.md was made with Jadart 1.5.0, and the commit
that adds bench/ gives the same rows exactly; a later Jadart may move them. Four tests in
`framework/tests/test_core.py` (`test_the_benchmark_...`) run the harness on ten
programs in a few seconds.

## Track B

| file in track_b/ | what it does |
|---|---|
| pool.py, pool.json.gz | the Flutter apps of F-Droid, with what the choice needs of each |
| choose.py, apps.json | takes the 12 apps by the rule, and downloads them |
| draw.py, drawn.json | draws the 50 functions of each app |
| snap.py | what a snapshot states: names, constants, class layouts, call targets |
| world.py, machine.py | the made-up entry states, and the CPU stepping a real body in them |
| text.py, spell.py | runs a tool's text in the same states; how each tool spells things |
| real.py | the scorer, with the intervals and the mutation check |
| sheet.py | draws events at random and prints what a hand check needs |
| record.py | records the CPU's runs for the tests that run on CI |

No app is in this repository. apps.json has the version, licence, source and sha256 of
each. To repeat the run, in a new folder W given as an absolute path:

    python3 -m pip install capstone unicorn
    python3 bench/track_b/choose.py fetch "$W/apps"
    for app in $(ls "$W/apps"); do
      for tool in jadart aotopsy dae flutterdec; do
        bench/run_tools.sh $tool "$W/apps/$app/libapp.so" "$W/outs/$tool/$app" all
      done
    done
    python3 bench/track_b/real.py "$W/apps" "$W/outs" --level M
    python3 bench/track_b/real.py "$W/apps" "$W/outs" --level S
    python3 bench/track_b/real.py "$W/apps" "$W/outs" --mutate 0.1 --tools disasm
    python3 bench/track_b/sheet.py "$W/apps" "$W/outs" 30 600

`choose.py apps` and `draw.py` make apps.json and drawn.json again, byte for byte. Set
`JADART_FW` to the `framework/` of another checkout to export with that Jadart. The apps
are untrusted files: the tools read them and nothing runs them.

- **Time**, on 4 cores of a Linux x86_64 machine that other work shared: Jadart 1 to 6
  minutes an app, AOTopsy 1 to 3, flutterdec 17 to 48 seconds, dae 3 to 16 seconds but for
  two apps. `real.py` with all tools takes 9 minutes.
- **dae** writes one library of `com.edertech.dj_edertech` and `space.irex.mobile`,
  `package:characters`, as 4.6 GB of text. Leave 10 GB of disk for the two and run dae
  alone: beside other programs it was killed once for lack of memory.
- **flutterdec** stops with `adapter not installed for hash` until its adapter is
  installed for the snapshot hash of each app, `dart_hash` in apps.json. In the
  `rivals/fd-home` described below, once per hash and with no network:

      rivals/run.sh /bin/sh -c "cd rivals/fd-home &&
        rivals/flutterdec-alpha.4/flutterdec adapter install --dart-hash HASH"

  with absolute paths, as run.sh starts in a folder of its own.

## Rivals

No rival binary is in this repository. Put each one under `bench/rivals/` (or point
`RIVALS` at another folder) as below, then run, for example:

    W=$PWD/bench/work/s_777
    bench/run_tools.sh aotopsy "$W/libapp.so" "$W/out_aotopsy" all

run_tools.sh starts every rival through `rivals/run.sh`, which runs it with no network
from an empty working folder that is removed afterwards. On macOS that is the
`sandbox-exec` profile `rivals/nonet.sb`. On Linux it is a network namespace of its own
(`unshare -r -n`, or `unshare -n` for root), whose one interface is a loopback that is
down. Where neither can be made it runs nothing and exits 126: some distributions allow
a plain user no such namespace, and there it takes root. A Unix socket that is a file
can still be reached from the Linux namespace. Score with `score.py DIR --level M` once
every `out_TOOL` folder is in place.

The binaries scored first were macOS arm64 ones. On Linux x86_64 the three rivals below,
built from the same tags with no change, print text that scores the same, count for count
and interval for interval, on both seeds (RESULTS.md, "The rivals on Linux").

### AOTopsy 1.6.0

- Source: https://github.com/BroNils/aotopsy, tag v1.6.0, commit
  01011df108eaf5a0c1757cf5842115f9fb8b6303.
- Built with Go 1.25.4 on macOS arm64: `go build -o aotopsy ./cmd/aotopsy/`.
- Place: `rivals/aotopsy-1.6.0/aotopsy`. The binary scored had sha256
  3f49f29594c581b29fb5bcb2fac03475dab80c00efb97e2cbb820df71687c5af; a Go build is not
  always byte for byte the same, so check the version line and the tag instead.
- Linux x86_64: the same Go and the same command, sha256
  2b4de8ca58f7758afa36b4a60dad2fbaac98d5c2e9f032d33ead7a2ffb3c166e.
- Command: `rivals/run.sh rivals/aotopsy-1.6.0/aotopsy export-dart -lib LIB -out
  OUT/dart -max 0`.

### dae 0.1.17

- Source: https://github.com/ejfkdev/dae, release v0.1.17, asset `dae-macOS-arm64`.
- Place: `rivals/dae-0.1.17/dae-macOS-arm64`, sha256
  e43af191203472d1d1877083026b13df8f7cd1d8bc2430033ac60d0cf70fc449.
- Linux x86_64: built from tag v0.1.17, commit 5d3b8d2a24531cbe3a33def34298034afe68aa51,
  with cargo 1.97.0, `DAE_VERSION=v0.1.17 cargo build --release --locked`. Place:
  `rivals/dae-0.1.17/dae-Linux-x64`, which run_tools.sh picks on Linux, sha256
  573053f83e932b564e8f5b6cfde01a441c226c63573c0172e7d7be738fdea742.
- Command: `rivals/run.sh rivals/dae-0.1.17/dae-macOS-arm64 decompile LIB -o OUT`.

### flutterdec 0.1.0-alpha.4

- Source: https://github.com/caverav/flutterdec, release v0.1.0-alpha.4, macOS arm64
  binary `flutterdec`.
- Place: `rivals/flutterdec-alpha.4/flutterdec`, sha256
  0b22bad450a84e919974f1e9ecbf5c4357319b28711cf97fad620e8d1981542c.
- Linux x86_64: built from the same tag, commit 75b48eecbc3951062b77a3612001e2ff2dcdc8f2,
  with cargo 1.97.0, `cargo build --locked -p flutterdec-cli --release`, sha256
  f7d93f0d3be4c76d4ee71324284d66da4b782d320df2c1c90469faf71ba46aa0.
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

### flutterdec with its Blutter backend

The second flutterdec row, `flutterdec_blutter` in run_tools.sh, was made on Linux
x86_64. The binary, the adapter and `rivals/fd-home` are the ones above. The backend runs
Blutter on the input, and Blutter wants a whole APK, or a folder with both libraries, so
`apk.py` packs LIB with the engine library that belongs to it. On the bare libapp.so
Blutter stops with `Cannot find libapp file`.

- Blutter: https://github.com/worawit/blutter, commit
  4a60ac648bf448c5a7596437243bcd0b9376fdf0. Place: `rivals/blutter-4a60ac6/`, the whole
  checkout, which is built where it stands.
  - It needs Python with `pyelftools` and `requests` (0.33 and 2.34.2 here; point
    `BLUTTER_PYTHON` at one if `python3` lacks them), and git, cmake, ninja, g++ 13 or
    later, libicu-dev and libcapstone-dev (13.3.0, 74.2 and 4.0.2 here).
  - `python3 dartvm_fetch_build.py 3.12.2 android arm64
    ace654289f5abc240509fc941453ebc5`, in that folder, clones the Dart runtime of the
    fixture's version (tag 3.12.2 of https://github.com/dart-lang/sdk, commit
    d684a576a6aa954ae107a03b2b4e1d61c3bebe93) and builds it. The clone is the one step
    that needs a network.
  - The first run of `blutter.py` builds Blutter itself, so do it once before anything
    is timed. It needs no network: `rivals/run.sh python3
    rivals/blutter-4a60ac6/blutter.py LIBDIR OUT`, with absolute paths and both
    libraries in LIBDIR. `bin/blutter_dartvm3.12.2_android_arm64` had sha256
    ca3707e155ed1c96efb8863e7f38135f74d753f31be40fd451f0be15474719c5.
- libflutter.so: the release engine of Flutter 3.44.4, which the fixture was built with,
  engine a10d8ac38de835021c8d2f920dbf50a920ccc030, from the archive Flutter's own Gradle
  build takes it from:
  `https://storage.googleapis.com/download.flutter.io/io/flutter/arm64_v8a_release/1.0.0-ENGINE/arm64_v8a_release-1.0.0-ENGINE.jar`,
  sha256 509f736690e81d6fa98aa7709b211bc6ffceecd28a0f8b49e6076901083e674c. The
  `lib/arm64-v8a/libflutter.so` in it has sha256
  40d2edca3365dd3dbce3b315c79696bca0267a9bc0ac9ab2eea5d9401b6b0c7f. An Android release
  build strips it, and so did this one: `llvm-strip --strip-unneeded` (LLVM 18.1.3) gives
  bc65ea22533619373528334ecab818f8220f2f1136cd09c44fb141d7377f93b2. The bodies are the
  same with the library as it comes. Place: `rivals/libflutter-3.44.4/libflutter.so`.
- Command, on the APK that apk.py makes of LIB (its docstring says what is in it):

      rivals/run.sh /bin/sh -c "TMPDIR=\$PWD; export TMPDIR; cd rivals/fd-home &&
        FLUTTERDEC_BLUTTER_CMD='python3 rivals/blutter-4a60ac6/blutter.py' \
        rivals/flutterdec-alpha.4/flutterdec decompile LIB.apk -o OUT \
        --adapter-backend blutter --function-scope all --emit-asm \
        --max-placeholder-ifs 999999 --max-unresolved-cf 999999 \
        --max-indirect-call-ratio 1.0 --min-disassembly-ratio 0.0"

  `FLUTTERDEC_BLUTTER_CMD` is the form flutterdec's README gives. `TMPDIR` is set because
  its adapter leaves Blutter's dump in the temporary folder. `--emit-asm` is needed here:
  a file is named after its function, and the disassembly has the address.
  `flutterdec_blutter_default` leaves the scope and the gates as they are.

## Seeds

seeds.txt lists them: 20261215 (the main tables) and 777 (the second seed table).
`plant.py gen SEED 500 DIR` regenerates a seed from scratch on macOS (it assembles with
the host clang); its planted.json equals the recorded programs/seed_SEED.json.gz.
`plant.py replay programs/seed_SEED.json.gz DIR` plants the recorded programs again on any
machine, each at the pc, size and callee its row records. It checks that a range of that
size and name still starts there, names the first row where none does or that is
malformed, and writes the recorded rows as planted.json, so a loader change elsewhere in
the image does not move it.
