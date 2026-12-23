"""The benchmark harness in bench/."""
import contextlib
import functools
import json
import os
import sys

import pytest

import jadart

from helpers import (
    CLEAN, _capstone_available, _dart_tokens_left, _skip, _unicorn_available,
)


# The open benchmark (bench/): its harness on ten recorded programs, eight with loops and
# the first two with none, 16 event sites, scored with Jadart and the disassembly
# baseline. bench/RULES.md says what the labels mean.
_BENCH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bench")
_BENCH_PROGRAMS = os.path.join(_BENCH, "programs", "seed_20261215.json.gz")
_BENCH_IDS = (0, 1, 2, 3, 4, 5, 6, 7, 17, 28)


@functools.lru_cache(maxsize=None)
def _bench_loaded():
    import gzip
    import json
    sys.path.insert(0, _BENCH)
    try:
        import score
    finally:
        sys.path.remove(_BENCH)
    with gzip.open(_BENCH_PROGRAMS, "rt") as f:
        rows = [r for r in json.load(f) if r["id"] in _BENCH_IDS]
    return score, rows, score.cpu_cache(rows)[0]


def _bench():
    """The harness, the ten programs and their CPU trace. The trace runs the CPU, so
    every test of the benchmark needs unicorn and capstone, and skips without them."""
    if not _unicorn_available() or not _capstone_available():
        _skip("the open benchmark runs the CPU, which needs unicorn and capstone")
    return _bench_loaded()


def test_the_benchmark_scores_the_disassembly_baseline_exact():
    score, rows, cache = _bench()
    t = score.totals(score.score_tool("disasm", rows, {}, "M", cache))
    assert t["total"] == 16
    assert (t["correct"], t["wrong"], t["unknown"], t["missing"], t["phantom"]) == \
        (t["total"], 0, 0, 0, 0)


def test_the_benchmark_calls_a_mutated_baseline_wrong():
    # Change a correct instruction's result: the harness must call that site wrong.
    score, rows, cache = _bench()
    t = score.totals(score.score_tool("disasm", rows, {}, "M", cache, mutate=1.0))
    assert t["wrong"] == t["total"] == 16


def test_the_benchmark_counts_a_body_never_printed_as_missing():
    score, rows, cache = _bench()
    t = score.totals(score.score_tool("jadart", rows, {}, "M", cache))
    assert t["missing"] == t["total"] > 0


def test_a_replay_plants_each_recorded_row_at_its_own_host(tmp_path, monkeypatch):
    """`plant.py replay` worked the hosts out again, every named range of 400 bytes or
    more and then every Nth, and stopped on an assert when they differed from the
    recorded ones: a loader change that adds or drops one range anywhere moved every
    host after it, and no recorded seed could be scored (#598). It plants each row at
    the pc, size and callee the row records now, checks that host is still there, and
    writes the recorded rows back as planted.json. No unicorn and no clang."""
    import gzip
    import importlib
    import json
    sys.path.insert(0, _BENCH)
    try:
        plant = importlib.import_module("plant")
    finally:
        sys.path.remove(_BENCH)
    fixture = open(plant.FIXTURE, "rb").read()

    def replayed(rows, out):
        plant.replay(rows, str(out))
        return (json.load(open(out / "planted.json")), (out / "libapp.so").read_bytes())

    for seed in ("seed_20261215", "seed_777"):
        rows = json.load(gzip.open(os.path.join(_BENCH, "programs", seed + ".json.gz"),
                                   "rt"))
        got, lib = replayed(rows, tmp_path / seed)
        assert got == rows, seed
        # the fixture's bytes change inside the hosts and nowhere else, and each host
        # holds its program and then brk to its end
        base = rows[0]["text_file_offset"]
        hosts = sorted((base + r["pc"], base + r["pc"] + r["size"], r) for r in rows)
        at = 0
        for a, b, r in hosts:
            assert lib[at:a] == fixture[at:a], (seed, r["id"])
            n = len(bytes.fromhex(r["code"]))
            assert lib[a + n:b] == plant.BRK * ((b - a - n) // 4), (seed, r["id"])
            assert lib[a:a + n] != fixture[a:a + n], (seed, r["id"])
            at = b
        assert lib[at:] == fixture[at:] and len(lib) == len(fixture)

    # A loader that drops the first named range of 400 bytes or more after the first
    # host, one no row uses: the hosts worked out again would all move after it, and
    # the replay does not.
    used = {r["pc"] for r in rows} | {r["callee"] for r in rows}
    real = plant.load_instructions

    def fewer(path):
        image, fr, hdr = real(path)
        named = {ref for ref, nr, _o, _k in fr.functions if fr.names.get(nr)}
        _pc, drop = min((cr.pc_offset, ref) for ref, cr in image.code_ranges.items()
                        if ref in named and cr.size >= 400
                        and min(used) < cr.pc_offset and cr.pc_offset not in used)
        image.code_ranges = {ref: cr for ref, cr in image.code_ranges.items()
                             if ref != drop}
        return image, fr, hdr

    monkeypatch.setattr(plant, "load_instructions", fewer)
    assert replayed(rows, tmp_path / "fewer") == (got, lib)
    monkeypatch.undo()

    # A row whose host is not what it says is named, and nothing is written.
    bad = [dict(r) for r in rows]
    bad[3]["size"] += 4
    out = tmp_path / "bad"
    out.mkdir()
    with pytest.raises(plant.ReplayError) as e:
        plant.replay(bad, str(out))
    assert str(e.value).startswith(f"row 3: {rows[3]['name']!r} at {rows[3]['pc']:#x}, ")
    assert "the range there is" in str(e.value) and not os.listdir(out)
    bad = [dict(r) for r in rows]
    bad[7]["callee"] += 4
    with pytest.raises(plant.ReplayError) as e:
        plant.replay(bad, str(out))
    assert str(e.value).startswith("row 7: ") and "callee" in str(e.value)

    # A malformed file is named too, and makes no folder: a row planted twice, code that
    # is not whole words, a row without a field, no rows at all.
    out = tmp_path / "malformed"
    twice = rows + [dict(rows[5], id=len(rows))]
    part = [dict(r) for r in rows]
    part[2]["code"] = part[2]["code"][:-2]
    lost = [dict(r) for r in rows]
    del lost[4]["callee"]
    for bad, said in ((twice, f"row {len(rows)}: "), (part, "row 2: "),
                      (lost, "row 4 of the file has no callee"), ([], "no rows")):
        with pytest.raises(plant.ReplayError) as e:
            plant.replay(bad, str(out))
        assert str(e.value).startswith(said), str(e.value)
        assert not out.exists()


def test_the_benchmark_scores_jadart_on_its_planted_programs(tmp_path):
    score, rows, cache = _bench()
    import subprocess
    out = tmp_path / "s"
    fw = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
    p = subprocess.run([sys.executable, os.path.join(_BENCH, "plant.py"), "replay",
                        _BENCH_PROGRAMS, str(out)], capture_output=True, text=True,
                       env=dict(os.environ, JADART_FW=fw))
    assert p.returncode == 0, p.stderr
    texts = {}
    for r in rows:
        (fn,) = jadart.decompile(str(out / "libapp.so"), hex(r["pc"] + score.TEXT_VA))
        texts[r["id"]] = "\n".join(["f() {"] + fn["body"] + ["}"])
    t = score.totals(score.score_tool("jadart", rows, texts, "M", cache))
    assert t["missing"] == 0
    assert t["wrong"] == 0 and t["phantom"] == 0
    assert t["correct"] >= 0.9 * t["total"]


def test_the_benchmark_scores_the_dart_spelling_as_the_default_text(tmp_path):
    """The scorer reads `--dart` text through `unspell`, with the parser it has for the
    default text, so the two spellings of a body can only score the same."""
    if not _unicorn_available() or not _capstone_available():
        _skip("  SKIP test_the_benchmark_scores_the_dart_spelling_as_the_default_text "
              "(the score is taken on the CPU: no unicorn or no capstone)")
    score, rows, cache = _bench()
    import subprocess
    from jadart import dartspell
    out = tmp_path / "s"
    fw = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
    p = subprocess.run([sys.executable, os.path.join(_BENCH, "plant.py"), "replay",
                        _BENCH_PROGRAMS, str(out)], capture_output=True, text=True,
                       env=dict(os.environ, JADART_FW=fw))
    assert p.returncode == 0, p.stderr
    texts, dart = {}, {}
    for r in rows:
        (fn,) = jadart.decompile(str(out / "libapp.so"), hex(r["pc"] + score.TEXT_VA))
        # A body under its header, indented as export prints one.
        lines = ["f() {  // 0x0, 4 bytes", *("  " + ln for ln in fn["body"]), "}"]
        texts[r["id"]] = "\n".join(lines)
        dart[r["id"]] = "\n".join(dartspell.spell(lines))
        assert not _dart_tokens_left(dart[r["id"]].split("\n"))
        assert dartspell.unspell_body(dartspell.spell_body(fn["body"])) == fn["body"]
    assert dart != texts
    sys.path.insert(0, _BENCH)
    try:
        a = score.score_tool("jadart", rows, texts, "M", cache)
        b = score.score_tool("jadart_dart", rows, dart, "M", cache)
    finally:
        sys.path.remove(_BENCH)
    assert a == b and score.totals(a)["correct"] > 0


# What Jadart printed for a few planted programs, and what the CPU did with them
# (bench/samples/README.md), so its adapter is read where there is no unicorn (#597).
_SAMPLES = os.path.join(_BENCH, "samples")


@contextlib.contextmanager
def _bench_without_a_cpu():
    """The scorer, imported with stand-ins for unicorn and capstone whether they are
    installed or not, so that a run here is the run CI makes. Every module it brings in
    is taken out again: the tests above import the same names for the real CPU."""
    from unittest import mock
    ours = ("adapters", "capstone", "core", "ir", "score", "unicorn")

    def loaded():
        return [n for n in sys.modules if n.split(".")[0] in ours]

    path, kept = sys.path[:], {n: sys.modules.pop(n) for n in loaded()}
    sys.modules.update(unicorn=mock.MagicMock(), capstone=mock.MagicMock())
    sys.path.insert(0, _BENCH)
    try:
        import score
        yield score
    finally:
        for n in loaded():
            del sys.modules[n]
        sys.modules.update(kept)
        sys.path[:] = path


def _read_a_sample(score, tool, root=None, extra=()):
    """The bodies the adapter finds in a sample, given every program of the seed
    and the bodies of `extra` ({id: pc}), and the label of each site of the planted ones:
    {id: text}, {id: "site label, ..."}."""
    import gzip
    with gzip.open(_BENCH_PROGRAMS, "rt") as f:
        rows = json.load(f)
    texts = score.TOOLS[tool](root or os.path.join(_SAMPLES, tool),
                              rows + [dict(id=i, pc=pc) for i, pc in extra], score.TEXT_VA)
    with open(os.path.join(_SAMPLES, "cpu.json")) as f:
        cpu = json.load(f)
    rows = [r for r in rows if r["id"] in texts]
    cache = {r["id"]: (score.ir.envs(r["id"]), cpu[str(r["id"])], {}) for r in rows}
    per = score.score_tool(tool, rows, texts, "M", cache)
    assert all(p["phantom"] == 0 and p["status"] == "ok" for p in per.values())
    return texts, {i: ", ".join(f"{s} {v}" for s, v in sorted(p["labels"].items()))
                   for i, p in per.items()}


def test_the_benchmark_reads_jadarts_recorded_text():
    """Jadart's own two spellings, read by the same extractor: the default one, a pair's
    second result as `.$1` (361), and `--dart`, where the header of a body that awaits
    says `async` (#597)."""
    with _bench_without_a_cpu() as score:
        call = "call/36 correct, call/76 correct, ret correct"
        _texts, sites = _read_a_sample(score, "jadart")
        assert sites == {
            94: "ret correct, store/24 correct, store/28 correct, store/32 correct",
            361: call}
        texts, sites = _read_a_sample(score, "jadart_dart",
                                      extra=[("pop", 0x2f2824 - score.TEXT_VA)])
        assert sites == {361: call}
        assert set(texts) == {361, "pop"}
        assert texts["pop"].startswith("  pop() async {")
        assert texts["pop"].endswith("\n    return NULL;\n  }")


# Track B of the open benchmark (bench/track_b/): real functions of real apps. No app is
# in the repository, so the tests read eight functions of the FluBench fixture, as each
# tool printed them (bench/samples/track_b/), and the CPU's runs of them, recorded.
_TRACK_B = os.path.join(_BENCH, "track_b")
_TRACK_B_SAMPLES = os.path.join(_SAMPLES, "track_b")


@contextlib.contextmanager
def _track_b(unicorn=False):
    """The modules of track B, with a stand-in for unicorn unless the CPU is to run, and
    all of them taken out again: they are called `text`, `world` and `draw`."""
    from unittest import mock
    if not _capstone_available():
        _skip("track B decodes the functions, which needs capstone")
    ours = {"adapters", "core", "ir", "score", "unicorn"} \
        | {n[:-3] for n in os.listdir(_TRACK_B) if n.endswith(".py")}

    def loaded():
        return [n for n in sys.modules if n.split(".")[0] in ours]

    path, kept = sys.path[:], {n: sys.modules.pop(n) for n in loaded()}
    if not unicorn:
        sys.modules.update({"unicorn": mock.MagicMock(),
                            "unicorn.arm64_const": mock.MagicMock()})
    sys.path.insert(0, _TRACK_B)
    try:
        import real
        yield real
    finally:
        for n in loaded():
            del sys.modules[n]
        sys.modules.update(kept)
        sys.path[:] = path


def _track_b_samples(real, tmp_path, recorded=True):
    """(rows, the folder the app is in, the recorded runs by id). With `recorded` the
    scorer is given those runs in place of the CPU's."""
    import gzip
    import shutil
    import record
    with open(os.path.join(_TRACK_B_SAMPLES, "rows.json")) as f:
        rows = json.load(f)
    with gzip.open(os.path.join(_TRACK_B_SAMPLES, "cpu.json.gz"), "rt") as f:
        kept = json.load(f)
    os.makedirs(tmp_path / "fixture")
    shutil.copy(CLEAN, tmp_path / "fixture" / "libapp.so")
    if recorded:
        of = {r["pc"]: kept[str(r["id"])] for r in rows}
        real.machine.runs = lambda app, body, _package: (
            record.load(app, body, of[body.pc]), [])
    return rows, str(tmp_path), kept


def _short(result):
    """The labels of one function in the order of its code: "store correct, ret wrong"."""
    def at(site):
        kind, pc = site.split("/")
        return (1, 0) if kind in ("ret", "throw") else (0, int(pc))
    return ", ".join(f"{s.split('/')[0]} {result['labels'][s]}"
                     for s in sorted(result["labels"], key=at))


def test_track_b_takes_its_apps_by_the_rule_and_draws_fifty_functions_of_each():
    """The apps and functions were fixed before a tool was run on one, and a change here
    would be a new benchmark: apps.json is what choose.py takes from the recorded pool,
    and the draw is 50 functions of 48 to 1024 bytes in each, no code of the SDK or of
    the framework (#600)."""
    with _track_b():
        import choose
        import draw
        with open(os.path.join(_TRACK_B, "apps.json")) as f:
            apps = json.load(f)
        taken, out = choose.choose(choose.pool()["apps"])
        assert [dict(a, libapp_sha256=b["libapp_sha256"]) for a, b in zip(taken, apps)] \
            == apps and len(apps) == choose.APPS == 12
        assert len(out) == len(choose.pool()["apps"]) - 12
        for a in apps:
            assert a["licence"] in choose.LICENCES and a["version"] and a["source"], a
            assert len(a["sha256"]) == len(a["libapp_sha256"]) == 64, a
        with open(os.path.join(_TRACK_B, "drawn.json")) as f:
            rows = json.load(f)
        assert [r["id"] for r in rows] == list(range(600))
        for a in apps:
            mine = [r for r in rows if r["app"] == a["package"]]
            assert len({r["pc"] for r in mine}) == draw.PER_APP == 50, a["package"]
        for r in rows:
            assert draw.SIZE[0] <= r["size"] <= draw.SIZE[1], r
            assert not r["library"].startswith(("dart:", "package:flutter/")), r


def test_track_b_draws_the_same_functions_again(tmp_path):
    """The draw is by a seed over the functions in address order, so whoever has the app
    gets the same ones. Here on the fixture, whose own functions are the app's (#600)."""
    with _track_b() as real:
        import draw
        rows, apps, _kept = _track_b_samples(real, tmp_path)
        app = real.snap.load(os.path.join(apps, "fixture", "libapp.so"))
        assert set(app.table) == set(app.starts)
        got = draw.candidates(app)
        assert got == sorted(got) and len(got) > 100
        assert draw.draw(app, "fixture", 5) == draw.draw(app, "fixture", 5)
        assert draw.draw(app, "fixture", 5) != draw.draw(app, "another", 5)
        assert all(app.names[r["pc"]] == r["name"] and app.starts[r["pc"]] == r["size"]
                   for r in rows)


def test_track_b_scores_what_was_printed_for_real_functions(tmp_path):
    """Jadart's own text of eight functions of the fixture, against the CPU's recorded
    runs, and the figures a page of results is made of: the shares of the right sites,
    and an interval over functions, here with two of the labels made wrong (#600)."""
    with _track_b() as real:
        rows, apps, _kept = _track_b_samples(real, tmp_path)
        per, why, _ = real.score(rows, apps, _TRACK_B_SAMPLES, ["jadart"])
        assert why == {} and list(per) == ["jadart"]
        per = per["jadart"]
        assert {i: _short(p) for i, p in per.items()} == {
            94: "call correct, ret correct",
            98: "store correct, store correct, ret correct",
            103: "call correct, store correct, call correct, ret correct",
            111: "call correct, ret correct",
            162: "store correct, store correct, ret correct",
            286: "store correct, ret correct",
            1087: "call correct, call correct, ret correct",
            1120: "call correct, throw correct"}
        assert all(p["phantom"] == 0 for p in per.values())
        t = real.totals(per)
        assert (t["correct"], t["wrong"], t["total"]) == (21, 0, 21)
        for i in (111, 1087):
            last = list(per[i]["labels"])[-1]
            per[i] = dict(per[i], labels={**per[i]["labels"], last: "wrong"})
            assert _short(per[i]).endswith("ret wrong")
        t = real.totals(per)
        assert (t["correct"], t["wrong"], t["total"]) == (19, 2, 21)
        assert t["precision"] == t["recall"] == 19 / 21
        (lo, hi), _r = real.bootstrap(per, lambda i: i)
        assert lo < 19 / 21 < hi == 1.0
        assert real.bootstrap(per, lambda i: "one app")[0] == (19 / 21,) * 2


def test_track_b_tells_a_wrong_text_from_a_missing_and_an_unknown_one(tmp_path):
    """One right body, changed by hand in each way a text can be off. A value that is not
    there is unknown, a line that is not there is missing, and a line too many is a
    phantom: none of them is taken for another (#600)."""
    with _track_b() as real:
        rows, apps, _kept = _track_b_samples(real, tmp_path)
        [(app, rows)] = real.load(rows, apps)
        texts = real.spell.BODIES["jadart"](
            os.path.join(_TRACK_B_SAMPLES, "jadart", "fixture"), rows, app.va)

        def read(i, old, new):
            row = next(r for r in rows if r["id"] == i)
            body = real.machine.Body(app, row["pc"])
            runs = real.machine.runs(app, body, "fixture")[0]
            text = texts[i]
            assert text.count(old) == 1, (i, old)
            got = real.run_tool("jadart", body, runs, text.replace(old, new), "M")
            labels, phantom, _args, _d = real.label(app, runs, got)
            return _short(dict(labels={f"{a}/{b}": v for (a, b), v in labels.items()})), \
                len(phantom)

        fine = "store correct, store correct, ret correct"
        line = "    t0.field_0xc = a1;\n"
        assert read(98, line, line) == (fine, 0)
        assert read(98, line, "") == ("store correct, store missing, ret correct", 0)
        assert read(98, line, line.replace("a1", "t0")) \
            == ("store correct, store wrong, ret correct", 0)
        assert read(98, line, line.replace("a1", "nowhere")) \
            == ("store correct, store unknown, ret correct", 0)
        assert read(98, line, line + "    a1.field_0x14 = t0;\n") == (fine, 1)
        assert read(98, "return t0;", "return a1;") \
            == ("store correct, store correct, ret wrong", 0)
        # A branch on a value the text never gives ends the run: the rest is unknown.
        assert read(98, line, "    if (nowhere) {\n      return NULL;\n    }\n" + line) \
            == ("store correct, store unknown, ret unknown", 0)
        # One wrong number, and a branch told another way, which is no fault at all.
        assert read(162, " / 2.0;\n    var t1", " / 4.0;\n    var t1") \
            == ("store wrong, store correct, ret correct", 0)
        assert read(103, "    } else {\n", "    } else if (true) {\n")[0] \
            == "call correct, store correct, call correct, ret correct"


def test_track_b_pairs_the_events_of_a_text_with_the_most_that_are_right():
    """A text may miss an event and add another. The pairing keeps the order, has as many
    right pairs as can be, and then as many pairs (#600)."""
    with _track_b() as real:
        def cpu(to):
            return ("call", to, to, {})

        def says(to):
            return ("call", to, [], 0)

        assert real.align(None, [cpu(1), cpu(2), cpu(3)], [says(1), says(3)]) \
            == ([("correct", 0), None, ("correct", 1)], [])
        assert real.align(None, [cpu(1), cpu(2)], [says(9), says(1), says(2)]) \
            == ([("correct", 1), ("correct", 2)], [0])
        assert real.align(None, [cpu(1), cpu(2)], [says(1), says(None)]) \
            == ([("correct", 0), ("unknown", 1)], [])
        assert real.align(None, [cpu(1), ("throw", 8)], [says(2)]) \
            == ([("wrong", 0), None], [])


def test_track_b_reads_on_past_two_slashes_in_a_string():
    """`"https://x"` was cut at its `//`, the brace behind it was not counted, and the body
    ended early or ran into the next one. Jadart lost by it (#600)."""
    with _track_b():
        from adapters.extract import _block
        text = ['  f() {', '    if (a.startsWith("http://")) {', "      g('{');",
                '    } // }', '    return 1;', '  }', '  h() {', '  }']
        assert _block(text, 0) == "\n".join(text[:6])


def test_track_b_steps_real_functions_on_the_cpu(tmp_path):
    """The truth of track B, run and not recorded: the CPU does today what the samples
    say it did, the disassembly read as a text gives every event, and one event in ten
    made wrong is found wrong and nothing else is (#600)."""
    if not _unicorn_available():
        _skip("track B runs the functions on the CPU, which needs unicorn")
    with _track_b(unicorn=True) as real:
        import record
        import sheet
        rows, apps, kept = _track_b_samples(real, tmp_path, recorded=False)
        [(app, _rows)] = real.load(rows, apps)
        for r in rows:
            body = real.machine.Body(app, r["pc"])
            now = real.machine.runs(app, body, "fixture")[0]
            then = record.load(app, body, kept[str(r["id"])])
            assert [t.events for _w, t in now] == [t.events for _w, t in then], r["name"]
        per, why, all_ = real.score(rows, apps, _TRACK_B_SAMPLES, ["disasm", "jadart"],
                                    keep=True)
        assert why == {}
        assert all(set(p["labels"].values()) == {"correct"} and not p["phantom"]
                   for t in per for p in per[t].values())
        cut = real.score(rows, apps, _TRACK_B_SAMPLES, ["disasm"], mutate=0.5)[0]["disasm"]
        made = sum(p["nmut"] for p in cut.values())
        assert made and made == sum(v == "wrong" for p in cut.values()
                                    for v in p["labels"].values())
        # The hand check draws the same events for whoever repeats it.
        drawn = [x[:4] for x in sheet.draw(per, all_, 6, 3)[0]]
        assert drawn == [x[:4] for x in sheet.draw(per, all_, 6, 3)[0]]
        assert drawn != [x[:4] for x in sheet.draw(per, all_, 6, 4)[0]]


def test_the_benchmark_ends_a_body_at_its_own_brace(tmp_path):
    """A brace in a comment or a string opens and closes nothing. Each case is a line put
    after a `return` of a recorded body, and the body is still found whole (#597)."""
    part = os.path.join("sources", "flutter", "src", "widgets", "framework.dart")
    with open(os.path.join(_SAMPLES, "jadart", part)) as f:
        text = f.read()
    at = "          return clone(x0).$1;\n"
    assert text.count(at) == 1
    out = tmp_path / part
    out.parent.mkdir(parents=True)
    with _bench_without_a_cpu() as score:
        whole = _read_a_sample(score, "jadart")[0][361]
        assert whole.count(at) == 1 and whole.endswith("\n  }")
        for line in ("// }", "// {", 'f("}");', "f('}');", "f('{');",
                     r'f("\"}");', r"f('\'}');"):
            more = at + f"          {line}\n"
            out.write_text(text.replace(at, more))
            found, _ = _read_a_sample(score, "jadart", root=str(tmp_path))
            assert list(found) == [361], line
            assert found[361] == whole.replace(at, more), line
