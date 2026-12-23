# Recorded output, for the tests that run on CI

What Jadart printed for a few planted programs, so that a test can read it with the
adapters in `bench/adapters/` where there is no unicorn
(`test_the_benchmark_reads_jadarts_recorded_text` in `framework/tests/test_core.py`).

Nothing here is written by hand. Each file is Jadart's own output with whole lines cut:
the bodies kept are complete and unchanged, everything between them is gone.

All of it comes from seed 20261215 (`bench/programs/seed_20261215.json.gz`), planted and
decompiled with the commands in `bench/README.md`:

| folder | output of | planted ids |
|---|---|---|
| jadart/ | Jadart 1.5.0 | 94, 361 |
| jadart_dart/ | Jadart at commit 830ab2a, `export --dart` | 361 |

One body is not planted, and is the fixture's own function in the same run: `pop` at
0x2f2824 in jadart_dart/, whose header says `async`.

`cpu.json` holds what the CPU did with each of these programs: for each id, one list of
events for each of the eight entry states, as `score.cpu_cache` returns them under
unicorn. With it `score.score_tool` labels every site without a CPU. A body whose text
holds a raw instruction line would still need one, and none of these does.

## track_b/

The same for track B: eight functions of the repository's own fixture,
`flubench/artifacts/clean/lib/arm64-v8a/libapp.so` (Dart 3.12.2), so nothing of the
twelve apps is here. `rows.json` lists them as `drawn.json` lists the 600.
`jadart/` holds Jadart's text of these eight at commit 0908807, whole lines cut around
them.

`cpu.json.gz` is what the CPU did in the entry states of each function. With it the
tests score that text without unicorn. It is written by

    python bench/track_b/record.py APPS bench/samples/track_b/rows.json \
        bench/samples/track_b/cpu.json.gz

where `APPS/fixture/libapp.so` is that fixture. A change of `machine.py` or `world.py`
that alters what is drawn needs it written anew, and
`test_track_b_steps_real_functions_on_the_cpu` says so where unicorn is installed.
