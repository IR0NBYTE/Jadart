"""The benchmark harness in bench/."""
import contextlib
import functools
import itertools
import json
import os
import shutil
import sys
import types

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


def _track_b_samples(real, tmp_path, recorded=True, samples=_TRACK_B_SAMPLES):
    """(rows, the folder the app is in, the recorded runs by id). With `recorded` the
    scorer is given those runs in place of the CPU's."""
    import gzip
    import shutil
    import record
    with open(os.path.join(samples, "rows.json")) as f:
        rows = json.load(f)
    with gzip.open(os.path.join(samples, "cpu.json.gz"), "rt") as f:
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


# Twelve functions of the fixture as Jadart prints them since it names classes, static
# fields and stubs, counts an index in elements and writes a type or a closure by value.
_TRACK_B_NAMES = os.path.join(_TRACK_B_SAMPLES, "names")


@contextlib.contextmanager
def _names_reader(tmp_path):
    """read(id, old, new): the labels of one of those functions with `old` changed to
    `new` in its text, and its phantoms. read(id) is the text as it was printed."""
    with _track_b() as real:
        rows, apps, _kept = _track_b_samples(real, tmp_path, samples=_TRACK_B_NAMES)
        [(app, rows)] = real.load(rows, apps)
        texts = real.spell.BODIES["jadart"](
            os.path.join(_TRACK_B_NAMES, "jadart", "fixture"), rows, app.va)

        def read(i, old="", new=""):
            text = texts[i]
            assert not old or text.count(old) == 1, (i, old)
            body = real.machine.Body(app, i)
            runs = real.machine.runs(app, body, "fixture")[0]
            got = real.run_tool("jadart", body, runs, text.replace(old, new), "M")
            labels, phantom, _args, _d = real.label(app, runs, got)
            return _short(dict(labels={f"{a}/{b}": v for (a, b), v in labels.items()})), \
                len(phantom)
        yield read


def test_track_b_takes_a_callee_only_with_its_own_class(tmp_path):
    """`Class#name(`, with the library before it where two classes share a name, an
    operator, a getter and an extension's getter. With another class or name it is not
    a function the body calls, and the call is unknown and not right."""
    with _names_reader(tmp_path) as read:
        fine, lost = ("call correct, ret correct", 0), ("call unknown, ret unknown", 0)
        for i, old, new in ((1217924, "Element#", "Widget#"),
                            (212292, "flutter.TextStyle#", "ui.TextStyle#"),
                            (185140, "#[](", "#[]=("),
                            (545268, "#get:mounted", "#set:mounted")):
            assert read(i) == fine, i
            assert read(i, old, new) == lost, i
        assert read(643648) == fine
        assert read(643648, "|get#last", "|get#first")[0].startswith("call unknown")


def test_track_b_takes_a_call_by_name_only_with_the_name_it_looks_up(tmp_path):
    """`x.dyn:m()` is right where the code hands `m` to the lookup, which this body does
    from a pool slot it reaches with two additions."""
    with _names_reader(tmp_path) as read:
        assert read(848620) == ("call correct, ret correct", 0)
        assert read(848620, "dyn:toJson", "dyn:toString") \
            == ("call unknown, ret unknown", 0)


def test_track_b_takes_a_register_for_a_place_in_the_pool_only_until_it_is_written(
        tmp_path):
    """`add x16, x27, #0xb, lsl #12` makes x16 one, `add x16, x4, w7, sxtw #1` ends it. A
    slot the body does not load would lend its constants and names to the text."""
    with _track_b() as real:
        _rows, apps, _kept = _track_b_samples(real, tmp_path)
        app = real.snap.load(os.path.join(apps, "fixture", "libapp.so"))
        body = real.machine.Body(app, 163588)
        assert {0xb0f8, 0xb100, 0xb108, 0xb110} <= body.slots <= set(app.pool)


def test_track_b_ends_a_body_where_its_catch_entries_begin(tmp_path):
    """Nothing runs into a handler. A body that lost its `return` returns nothing, though
    the handler printed after it has the right one."""
    entry = "    // catch entry of try 0; catches every exception; covers nothing\n"
    with _names_reader(tmp_path) as read:
        fine = "store correct, ret correct", 0
        old, new = "    return NULL;\n  }", "    return NULL;\n" + entry + \
            "    L_0x1:\n    this.field_0x8 = e0;\n    return NULL;\n  }"
        assert read(1823672, old, new) == fine
        assert read(1823672, old, entry + "    return NULL;\n  }") \
            == ("store correct, ret missing", 0)


def test_track_b_reads_a_static_field_off_the_word_the_code_reads(tmp_path):
    """`Class.field@key` is the word of that field's number in the thread's table. Another
    field is another word, and a name that is no field has no value."""
    with _names_reader(tmp_path) as read:
        name = "OverlayPortalController._wallTime@153319124"
        assert read(441828) == ("store correct, ret correct", 0)
        assert read(441828, f"t1 = {name}", "t1 = FlutterError.presentError") \
            == ("store wrong, ret wrong", 0)
        assert read(441828, f"t1 = {name}", "t1 = OverlayPortalController.nothing") \
            == ("store unknown, ret unknown", 0)
        assert read(441828, f"    {name} = ", "    FlutterError.presentError = ") \
            == ("store missing, ret correct", 1)


def test_track_b_reads_an_index_as_a_number_of_elements(tmp_path):
    """`x[t1 / 8]` is where t1 / 8 elements of 8 bytes end, with nothing rounded. Another
    index is another address, and is not moved to the one the CPU used."""
    with _names_reader(tmp_path) as read:
        assert read(1823672) == ("store correct, ret correct", 0)
        for other in ("t1 / 8 + 1", "t1 / 4", "t1"):
            assert read(1823672, "[t1 / 8]", f"[{other}]") \
                == ("store missing, ret correct", 1), other
        # Where element 0 of a list of 32 bit words is follows from the length the code
        # reads. An index that is off by the two elements between a List and typed data
        # was right, for the reader took the start from the constant in it.
        assert read(1656056)[0].split(", ")[0] == "ret correct"
        for other in ("t2 + 2", "2 + t2", "t2 + 1", "t2 - 2"):
            assert read(1656056, "[t2]", f"[{other}]")[0].split(", ")[0] \
                != "ret correct", other


def test_track_b_reads_a_slot_as_an_integer_only_where_it_is_equal_to_one():
    """`x.field == 5` is Dart's five, whatever way five is written: `1 + 4` was the word.
    Arithmetic on the field and an ordering have the word, which is ten."""
    with _track_b():
        import text
        run, slot = text.Run.__new__(text.Run), text.Slot(10)
        slot.sure = True
        run.w = types.SimpleNamespace(objs={}, app=types.SimpleNamespace(objects={}))
        run.ev_ = lambda n: slot if n == ("name", "x") else n[1] if n[0] == "num" \
            else run.e_un(*n[1:]) if n[0] == "un" else run.e_bin(*n[1:])
        for said, right in (("x == 5", True), ("x == 10", False), ("x == 1 + 4", True),
                            ("x == 5 + 5", False), ("5 + 5 != x", True),
                            ("x == -(-5)", True), ("x - 10 == 0", True),
                            ("x - 5 == 0", False), ("x < 11", True), ("x < 6", False)):
            assert run.ev_(text.parse(said)) is right, said


def test_track_b_reads_a_late_field_only_by_its_own_name(tmp_path):
    """The stub is handed a Field, which the text names: another name is another value."""
    with _track_b() as real:
        import text
        _rows, apps, _kept = _track_b_samples(real, tmp_path)
        app = real.snap.load(os.path.join(apps, "fixture", "libapp.so"))
        run = text.Run.__new__(text.Run)
        run.app, run.b = app, real.machine.Body(app, 441828)
        name = "OverlayPortalController._wallTime@153319124"
        assert run.loads_field(text.parse(name))
        assert run.loads_field(text.parse("t1"))           # not said, so not wrong
        assert not run.loads_field(text.parse("FlutterError.presentError"))
        run.b = real.machine.Body(app, 1444340)            # loads no Field
        assert run.loads_field(text.parse(name))


def test_track_b_reads_both_halves_of_a_record(tmp_path):
    """`return (a, b);` is x0 and x1. A second half that is not what x1 holds is wrong,
    and a record of three is none that two registers hold."""
    with _names_reader(tmp_path) as read:
        for said, how in (("(t1, 5)", "wrong"), ("(5, t1)", "wrong"),
                          ("(t1, t1.nothing.at)", "unknown"), ("(t1, 5, 6)", "unknown"),
                          ("((t1, 5), 6)", "unknown")):
            assert read(1444340, "return t1;", f"return {said};")[0] == f"ret {how}", said
    with _track_b() as real:
        import text
        word = lambda n: dict(raw=n, size=8, fp=False, smi=False, box=None)
        cpu = ("ret", -1, [word(7)], word(9))
        world = types.SimpleNamespace(objs={}, app=types.SimpleNamespace(objects={}))
        for said, how in (((7, 9), "correct"), ((7, 8), "wrong"), ((8, 9), "wrong"),
                          ((7, None), "unknown"), ((8, None), "wrong")):
            assert real.judge(world, cpu, ("ret", text.Pair(said), 0)) == how, said
        assert real.judge(world, cpu, ("ret", 7, 0)) == "correct"


def test_track_b_reads_constants_by_what_they_say(tmp_path):
    """An integer, a closure by its function, a type by its class."""
    with _names_reader(tmp_path) as read:
        assert read(1444340) == ("ret correct", 0)
        assert read(1444340, "== 5", "== 10")[0] == "ret wrong"
        assert read(205044) == ("ret correct", 0)
        assert read(205044, "&dumpErrorToConsole", "&presentError") == ("ret wrong", 0)
        labels, phantom = read(1087368)
        assert set(labels.replace(",", "").split()[1::2]) == {"correct"} and not phantom
        labels, _ = read(1087368, "_AnyTapGestureRecognizer@191005443", "Object")
        assert labels.startswith("store wrong, store correct")


def test_track_b_tells_a_constant_that_holds_true_from_one_that_holds_false(tmp_path):
    """`const Endian{field_0x8: true}` names one of two constants that differ in nothing
    but that field. With either taken for both, neither was found."""
    with _track_b() as real:
        import text
        _rows, apps, _kept = _track_b_samples(real, tmp_path)
        app = real.snap.load(os.path.join(apps, "fixture", "libapp.so"))
        [ref] = [r for r, o in app.objects.items()
                 if o[0] == "instance" and app.cids.get(o[1]) == "TickerModeData"]
        read = text.Run.__new__(text.Run)
        read.app = app
        read.d = types.SimpleNamespace(attr=lambda f: (int(f[6:], 16) - 1,))
        for a, b in itertools.product(("true", "false"), repeat=2):
            said = ("const", "TickerModeData",
                    (("field_0x8", ("name", a)), ("field_0xc", ("name", b))))
            assert read.fits(ref, said) is ((a, b) == ("true", "false")), (a, b)
        for dart, true, false in (("2.13.4", 9, 10), ("3.1.5", 10, 11), ("3.4.4", 11, 12),
                                  ("3.12.2", 10, 11), ("3.13.0", 3, 2)):
            assert real.snap.bool_refs(dart) == {true: "true", false: "false"}, dart
        assert real.snap.bool_refs("4.0.0") == {}      # its list was not read


def test_track_b_takes_a_slot_the_code_untags_for_a_smi(tmp_path):
    """`String.get:first` loads the length as 32 bits and untags it: `sbfx x1, x0, #1,
    #0x1f`. That word is a Smi and no raw one, so a text that says `== 1` for the word 2
    is right."""
    if not _unicorn_available():
        _skip("track B runs the functions on the CPU, which needs unicorn")
    with _track_b(unicorn=True) as real:
        os.makedirs(tmp_path / "fixture")
        shutil.copy(CLEAN, tmp_path / "fixture" / "libapp.so")
        app = real.snap.load(str(tmp_path / "fixture" / "libapp.so"))
        body = real.machine.Body(app, 0x7852c)
        assert body.ins[0x78548].op == "w0, [x2, #7]"
        runs, _stops = real.machine.runs(app, body, "fixture")
        read = [t.kinds[at] for _w, t in runs for at in t.kinds
                if at >> 32 == 5 and at & 0xF == 8]
        assert len(read) == len(runs) and set(read) == {"c"}


def test_track_b_tells_types_apart():
    """What `const Type{"..."}` spells, against what the snapshot states."""
    with _track_b():
        import text
        [said] = text.types_in("Map<String, List<int?>>")
        assert said == ("Map", False, (("String", False, None),
                                       ("List", False, (("int", True, None),))))
        assert text.same_type(said, said)
        for other in ("Map<String, List<int>>", "Map<String, List<int?>>?",
                      "Map<int, List<int?>>", "Map<String>", "Set<String, List<int?>>"):
            assert not text.same_type(said, text.types_in(other)[0]), other
        # Through Dart 3.0 the vector of a type begins with its superclasses' own, which
        # a text leaves out: a class takes the last ones, as many as it has names for.
        import snap
        held = types.SimpleNamespace(
            type_args_flat=True, class_type_args={7: (90, 3), 8: (1, 1), 9: (None, 3)},
            objects={50: ("TypeArgumentsCid", (3,), (0, 21, 22, 23)),
                     90: ("TypeParametersCid", (), (91, 1, 1, 1))}, arrays={91: (31, 32)})
        assert [snap.App._own(held, of, 50) for of in (7, 8, 9)] == [2, 0, 3]
        held.type_args_flat = False
        assert [snap.App._own(held, of, 50) for of in (7, 8, 9)] == [3, 3, 3]


def test_track_b_leaves_a_statement_by_its_label(tmp_path):
    """`L: if (..) {` with `break L;` in it. A label that is not there ends the run."""
    with _names_reader(tmp_path) as read:
        fine = ("throw correct, store correct, ret correct", 0)
        got = read(1580416)
        assert sorted(got[0].split(", ")) == sorted(fine[0].split(", ")) and got[1] == 0
        assert "unknown" in read(1580416, "break L_0x181dc8;", "break L_0x1;")[0]


def test_track_b_reads_the_float_helpers_and_the_number_in_a_box(tmp_path):
    with _track_b() as real:
        import text
        rows, apps, _kept = _track_b_samples(real, tmp_path)
        [(app, rows)] = real.load(rows, apps)
        whole = real.spell.BODIES["jadart"](
            os.path.join(_TRACK_B_SAMPLES, "jadart", "fixture"), rows, app.va)[162]
        body = real.machine.Body(app, 364744)
        runs = real.machine.runs(app, body, "fixture")[0]
        at = "    var t2 = new Offset();\n"
        for line, want in (("if (isInfinite(1.5)) {", "correct"),
                           ("if (isFinite(1.5)) {", "missing"),
                           ("if (float32(0.5) != 0.5) {", "correct"),
                           ("if (float32(0.1) != 0.1) {", "missing")):
            more = f"    {line}\n      return this;\n    }}\n"
            assert whole.count(at) == 1
            got = real.run_tool("jadart", body, runs, whole.replace(at, more + at), "M")
            labels = real.label(app, runs, got)[0]
            stores = [v for (k, _pc), v in labels.items() if k == "store"]
            assert stores == [want] * 2, line
        # One box, and the number in it is what the text must have right.
        cpu = dict(raw=0x501, size=8, fp=False, smi=False,
                   box=("double", text.bits(2.0)))
        for held, right in ((2.0, True), (3.0, False)):
            box = text.Box(0x501)
            box.held = held
            assert text.same(None, cpu, box) is right


def test_the_benchmark_reads_labels_records_and_the_class_of_a_callee(tmp_path):
    """Track A: `L: while (true) {` left by `break L;`, a record of two registers, of
    which the first is x0, and `Matrix4#clone(`. Another class is another function."""
    part = os.path.join("sources", "flutter", "src", "widgets", "framework.dart")
    with open(os.path.join(_SAMPLES, "jadart", part)) as f:
        text = f.read()
    out = tmp_path / part
    out.parent.mkdir(parents=True)

    with _bench_without_a_cpu() as score:
        def read(*changes):
            new = text
            for old, to in changes:
                assert new.count(old) == 1, old
                new = new.replace(old, to)
            out.write_text(new)
            return _read_a_sample(score, "jadart", root=str(tmp_path))[1][361]

        fine = "call/36 correct, call/76 correct, ret correct"
        loop = ("    while (true) {\n", "    L_0x9: while (true) {\n")
        assert read() == fine
        assert read(loop, ("== 0) break;", "== 0) break L_0x9;")) == fine
        last = "      t9 -= 1;\n"
        assert read(loop, (last, last + "      continue L_0x9;\n")) == fine
        assert read(("return clone(x0).$1;", "return (clone(x0).$1, 7);")) == fine
        assert read(("return clone(x0).$1;", "return (7, clone(x0).$1);")) \
            == fine.replace("ret correct", "ret wrong")
        call = "clone(t5)"
        assert read((call, "Matrix4#clone(t5)")) == fine
        assert "wrong" in read((call, "Vector3#clone(t5)"))


def test_track_b_steps_real_functions_on_the_cpu(tmp_path):
    """The truth of track B, run and not recorded: the CPU does today what the samples
    say it did, the disassembly read as a text gives every event, and one event in ten
    made wrong is found wrong and nothing else is (#600)."""
    if not _unicorn_available():
        _skip("track B runs the functions on the CPU, which needs unicorn")
    with _track_b(unicorn=True) as real:
        import gzip
        import record
        import sheet
        with gzip.open(os.path.join(_TRACK_B_NAMES, "cpu.json.gz"), "rt") as f:
            names = json.load(f)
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
        for r in json.load(open(os.path.join(_TRACK_B_NAMES, "rows.json"))):
            body = real.machine.Body(app, r["pc"])
            now = real.machine.runs(app, body, "fixture")[0]
            then = record.load(app, body, names[str(r["id"])])
            assert [t.events for _w, t in now] == [t.events for _w, t in then], r["name"]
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
