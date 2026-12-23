# Recorded output of each tool, for the tests that run on CI

What each tool printed for a few planted programs, so that a test can read it with the
adapters in `bench/adapters/` where there is no rival binary and no unicorn
(`test_the_benchmark_reads_...` in `framework/tests/test_core.py`).

Nothing here is written by hand. Each file is the tool's own output with whole lines cut:
the bodies kept are complete and unchanged, everything between them is gone. dae's
`raw disassembly` blocks, and the `asm/` files of flutterdec_blutter/, which the adapters
read for the entry address alone, keep their first two instructions.

All of it comes from seed 20261215 (`bench/programs/seed_20261215.json.gz`), planted and
decompiled with the commands in `bench/README.md`:

| folder | tool | planted ids |
|---|---|---|
| aotopsy/ | AOTopsy 1.6.0 | 58, 64, 65, 100, 193, 246, 291, 394 |
| dae/ | dae 0.1.17 | 49, 100, 178, 217, 229, 343 |
| flutterdec/ | flutterdec 0.1.0-alpha.4, the scored row's options | 53, 88, 100, 146 |
| flutterdec_blutter/ | flutterdec 0.1.0-alpha.4 with its Blutter backend | 94, 100, 217, 361 |
| jadart/ | Jadart 1.5.0 | 94, 361 |
| jadart_dart/ | Jadart at commit 830ab2a, `export --dart` | 361 |

The rival binaries are the ones whose sha256 `bench/README.md` gives.

Two bodies are not planted, and are the fixture's own functions in the same runs:
AOTopsy's `mapToString_dcdf0`, which has a brace inside a string, and `pop` at 0x2f2824
in jadart_dart/, whose header says `async`.

`cpu.json` holds what the CPU did with each of these programs: for each id, one list of
events for each of the eight entry states, as `score.cpu_cache` returns them under
unicorn. With it `score.score_tool` labels every site without a CPU. A body whose text
holds a raw instruction line would still need one, and none of these does.

## track_b/

The same for track B: eight functions of the repository's own fixture,
`flubench/artifacts/clean/lib/arm64-v8a/libapp.so` (Dart 3.12.2), so nothing of the
twelve apps is here. `rows.json` lists them as `functions.json` lists the 600. Each tool's
folder holds its own text of these eight, whole lines cut around them: Jadart 0908807,
AOTopsy 1.6.0, dae 0.1.17 and flutterdec 0.1.0-alpha.4 with its internal backend.

`cpu.json.gz` is what the CPU did in the entry states of each function. With it the
tests score all four tools without unicorn. It is written by

    python bench/track_b/record.py APPS bench/samples/track_b/rows.json \
        bench/samples/track_b/cpu.json.gz

where `APPS/fixture/libapp.so` is that fixture. A change of `machine.py` or `world.py`
that alters what is drawn needs it written anew, and
`test_track_b_steps_real_functions_on_the_cpu` says so where unicorn is installed.
