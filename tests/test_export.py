"""The `export` command and its worker processes."""
import os
import re
import sys

import pytest

import jadart

from helpers import (
    CLEAN, CLEAN_X64, OBF, _capstone_available, _exported, _needs_capstone, _skip,
)


def test_library_url_maps_to_a_path_like_its_package():
    # One file per library, in a tree that mirrors the program's own packages.
    from jadart.export import library_path
    assert library_path("package:myapp/main.dart") == os.path.join("myapp", "main.dart")
    assert library_path("package:flutter/src/widgets/framework.dart") == os.path.join(
        "flutter", "src", "widgets", "framework.dart")
    assert library_path("dart:core") == os.path.join("dart", "core.dart")
    assert library_path("Shd") == "Shd.dart"          # obfuscated token
    # a url must never escape the output directory
    p = library_path("package:../../etc/passwd")
    assert ".." not in p.split(os.sep) and not os.path.isabs(p)


def test_export_writes_a_browsable_tree():
    if not _capstone_available():
        _skip("  SKIP test_export_writes_a_browsable_tree (no capstone)")
    import tempfile
    from jadart.export import export
    with tempfile.TemporaryDirectory() as out:
        stats = export(CLEAN, out, tier=3)
        assert stats["libraries"] > 100 and stats["classes"] > 500
        assert stats["methods"] > 1000
        for name in ("strings.txt", "pool.txt", "summary.txt"):
            assert os.path.exists(os.path.join(out, name)), name
        # the app's own library lands at its package path, and carries real bodies
        own = os.path.join(out, "sources", "flubench_corpus", "constructs.dart")
        assert os.path.exists(own), os.listdir(os.path.join(out, "sources"))
        body = open(own).read()
        assert "// lib: package:flubench_corpus/constructs.dart" in body
        assert "class BenchAccount" in body
        assert "this.field_0x8 -= a1;" in body, "method bodies should be lifted"
        # and a `ret` asks the function's callers which register comes back (#115):
        # getAsTranslation's own code cannot say, its callers read x0, not the d0 that
        # the path to its `return null` last compared.
        mu = open(os.path.join(out, "sources", "flutter", "src", "painting",
                               "matrix_utils.dart")).read()
        got = re.search(r"getAsTranslation\([^)]*\) \{[^\n]*\n(.*?)\n  \}", mu, re.S)
        assert got and "return d0;" not in got.group(1), got and got.group(1)
        assert re.search(r"return t\d+;", got.group(1)), got.group(1)
        # dart: libraries land under dart/. Which ones survive depends on what the app
        # uses and what tree-shaking kept, so assert the mapping, not a specific library.
        dartdir = os.path.join(out, "sources", "dart")
        assert os.path.isdir(dartdir) and os.listdir(dartdir)
        # summary states the limits rather than implying completeness
        summary = open(os.path.join(out, "summary.txt")).read()
        assert "field names" in summary and "AOT" in summary


# Both run in a process of their own: pytest's workers have a thread running, and with
# one there is no forking.
_SPREAD_JOBS = r"""import gc, os, sys, time
from jadart.workers import spread
me = os.getpid()
pieces = [[n, n + 100] for n in range(40)]

def work(piece):
    n = piece[0]
    if os.getpid() == me:
        raise AssertionError("ran in the parent")
    if n == 7:
        raise ValueError(n)
    if n == 11:
        os._exit(3)
    time.sleep(0.02 if n % 3 == 0 else 0)
    return ["\udc80" * 70000 + str(v) for v in piece]

want = [None if n in (7, 11) else "\udc80" * 70000 + str(v)
        for n, p in enumerate(pieces) for v in p]
for jobs in (1, 2, 5):
    got = list(spread(work, pieces, jobs))
    if jobs == 1:                   # the one worker is gone at piece 11
        assert got == want[:22] + [None] * 58
    else:
        assert got == want

def gone():
    try:
        os.waitpid(-1, os.WNOHANG)
    except ChildProcessError:
        return True

# Left early, at an error of the caller's say, it leaves no process behind.
half = spread(work, pieces, 3)
assert next(half) == want[0]
half.close()
assert gone()
# None to be had: everything is the caller's.
def none():
    raise OSError(35, "no more processes")
fork, os.fork = os.fork, none
assert list(spread(work, pieces, 3)) == [None] * 80
os.fork = fork
# Out of descriptors, it makes do with the workers it has, down to none.
pipe, left = os.pipe, [0]

def few():
    left[0] -= 1
    if left[0] < 0:
        raise OSError(24, "too many open files")
    return pipe()

os.pipe = few
for pipes, all_there in ((3, want), (1, [None] * 80), (0, [None] * 80)):
    left[0] = pipes
    assert list(spread(work, pieces, 5)) == all_there, pipes
    assert gone()
os.pipe = pipe
# The pieces are taken in the order given and answered in their own. One the order
# leaves out is the caller's, as is one whose worker died, and more workers than
# there are pieces change nothing.
told, tell = os.pipe()

def telling(piece):
    os.write(tell, bytes([piece[0]]))
    if piece[0] == 11:
        os._exit(3)
    return [-v for v in piece]

order = [38, 5, 39, 0, 11] + [n for n in range(1, 38) if n not in (5, 11, 17)]
want = [None if n in (11, 17) else -v for n, p in enumerate(pieces) for v in p]
for jobs in (2, 50):
    assert list(spread(telling, pieces, jobs, order)) == want, jobs
    assert sorted(os.read(told, 99)) == sorted(order)
    assert gone()
# One worker takes them as they are ordered, and this one is gone at the fifth.
assert list(spread(telling, pieces, 1, order)) == [
    -v if n in (38, 5, 39, 0) else None for n, p in enumerate(pieces) for v in p]
assert list(os.read(told, 99)) == order[:5]
assert gc.get_freeze_count() == 0
print("ok")
"""


_EXPORT_JOBS = r"""import os, sys
from jadart import expr
from jadart.errors import InputError
from jadart.export import export
so, out = sys.argv[1:]
forks, fork = [], os.fork

def counted():
    forks.append(fork())
    return forks[-1]

def tree(name, jobs, started=None, **how):
    del forks[:]
    top = os.path.join(out, name)
    err = None
    try:
        export(so, top, jobs=jobs, **(how or {"max_methods": 1}))
    except InputError as e:
        err = str(e)
    got = {}
    for d, _dirs, files in os.walk(top):
        for f in files:
            with open(os.path.join(d, f), "rb") as fh:
                got[os.path.relpath(os.path.join(d, f), top)] = fh.read()
    if started is None:
        started = jobs if jobs > 1 else 0
    assert len(forks) == started, (jobs, forks)
    return got, err

os.fork = counted
lift, bodies = expr.lift_function, []

def noting(ann, *a, **kw):
    bodies.append(ann[0][0])
    return lift(ann, *a, **kw)

expr.lift_function = noting
one = tree("a", 1)
assert one[1] is None
for jobs in (2, 4, 16):
    # 16 are more than most machines have CPUs for. The number asked for is the
    # number started where each has 16 KB of code to lift, as here: 450 KB in all.
    got = tree(f"b{jobs}", jobs)
    assert got == one, [k for k in one[0] if got[0].get(k) != one[0][k]][:5]

# With less code than that for each, fewer are started: 4 of the 8 asked for, for the
# 70 KB of the app's own libraries. More would not shorten the export, whose longest
# run of code is one class: the others would wait for the worker that has it.
few = tree("i", 1, app_only=True, tier=1)
assert few[1] is None and len(few[0]) > 9
assert tree("j", 8, 4, app_only=True, tier=1) == few

# The stack a body has in a worker is the one it has without, down to the last call:
# with this little of it some bodies print flat.
expr.lift_function = lift
limit = sys.getrecursionlimit()
sys.setrecursionlimit(80)
low = tree("c", 1)
assert low[1] is None and low[0] != one[0]
assert tree("d", 3) == low
sys.setrecursionlimit(limit)

# An error out of a body is the one there is without workers, with the same files
# written before it and none after.
bad = bodies[len(bodies) // 2]

def failing(ann, *a, **kw):
    if ann[0][0] == bad:
        raise InputError("this one does not lift")
    return lift(ann, *a, **kw)

expr.lift_function = failing
seen = tree("e", 1)
assert seen[1] == "this one does not lift"
assert 0 < len(seen[0]) < len(one[0]) - 9
assert tree("f", 3) == seen

# So is an error out of a table the first body builds, which the workers are handed
# ready: it is that body's to report, and is not met before the workers start.
from jadart import callgraph
expr.lift_function = lift

def unnamed(image, fr):
    raise InputError("no callee has a name")

callgraph.callee_names = unnamed
seen = tree("g", 1)
assert seen[1] == "no callee has a name" and len(seen[0]) < 9
assert tree("h", 3) == seen
print("ok")
"""


def _run_forking(code, *args):
    if not hasattr(os, "fork"):
        _skip("  SKIP no fork on this platform")
    import subprocess
    top = os.path.join(os.path.dirname(__file__), "..")
    # These programs count the forks and watch which process lifts. The native
    # engine's processes are forks too, and it lifts: it stands back here, and
    # tests/test_native.py holds workers and engine together.
    out = subprocess.run([sys.executable, "-W", "error", "-c", code, *args],
                         env=dict(os.environ, PYTHONPATH=top, JADART_NATIVE="0"),
                         capture_output=True, text=True, timeout=600)
    assert out.returncode == 0 and out.stdout == "ok\n", out.stderr[-2000:]


def test_workers_answer_in_order_and_leave_the_rest_to_the_caller():
    # A worker that fails at a piece, or dies in it, costs that piece alone, and no
    # process outlives the job.
    _run_forking(_SPREAD_JOBS)


def test_export_writes_the_same_tree_whatever_the_number_of_processes(tmp_path):
    if not _capstone_available():
        _skip("  SKIP test_export_writes_the_same_tree_... (no capstone)")
    _run_forking(_EXPORT_JOBS, CLEAN, str(tmp_path))


def test_the_number_of_workers_follows_the_cpus_and_the_memory(monkeypatch, tmp_path):
    if not hasattr(os, "fork"):
        _skip("  SKIP no fork on this platform")
    import resource
    from jadart import workers
    held = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    held *= 1 if sys.platform == "darwin" else 1024
    pages = {"SC_PAGE_SIZE": 4096}
    monkeypatch.setattr(workers.os, "sysconf", pages.__getitem__)
    monkeypatch.setattr(workers, "_LIMITS", ())
    monkeypatch.setattr(workers, "_QUOTAS", ())
    # Every CPU up to 64 gets a worker: eight were the most, and half of a machine of
    # 16 stood idle through an export. Memory bounds them as before, down to one.
    for cpus, room, jobs in ((4, 999, 4), (16, 999, 16), (64, 999, 64), (96, 999, 64),
                             (64, 3.5, 3), (8, 3.5, 3), (8, 0.5, 1), (64, 0.5, 1)):
        monkeypatch.setattr(workers, "cpus", lambda cpus=cpus: cpus)
        pages["SC_PHYS_PAGES"] = int(held * 4 * room) // 4096
        assert workers.automatic() == jobs, (cpus, room)
    monkeypatch.setattr(workers, "cpus", lambda: 8)
    # In a container the machine's memory is not what there is to take.
    pages["SC_PHYS_PAGES"] = int(held * 4 * 99) // 4096
    limit = tmp_path / "memory.max"
    monkeypatch.setattr(workers, "_LIMITS", (str(tmp_path / "absent"), str(limit)))
    for said, jobs in ((str(int(held * 4 * 3.5)), 3), ("max\n", 8), ("", 8)):
        limit.write_text(said)
        assert workers.automatic() == jobs, said


def test_the_number_of_workers_follows_the_cpu_time_of_a_container(monkeypatch,
                                                                   tmp_path):
    """A container given the time of two CPUs on a machine of 32 is still listed all 32
    to run on, and nothing read its quota: an export there started a process for each
    CPU listed, each with its own copy of the tables, to do the work of two."""
    if not hasattr(os, "fork"):
        _skip("  SKIP no fork on this platform")
    from jadart import workers
    monkeypatch.setattr(workers.os, "sysconf", {"SC_PAGE_SIZE": 4096,
                                                "SC_PHYS_PAGES": 1 << 40}.__getitem__)
    monkeypatch.setattr(workers, "_LIMITS", ())
    monkeypatch.setattr(workers, "cpus", lambda: 32)
    one, quota, period = (tmp_path / name for name in ("cpu.max", "quota", "period"))
    absent = str(tmp_path / "absent")
    # Control groups 2: the quota and its period in one file.
    monkeypatch.setattr(workers, "_QUOTAS", ((absent,), (str(one),)))
    for said, jobs in (("200000 100000\n", 2), ("max 100000\n", 32), ("150000 100000", 2),
                       ("50000 100000", 1), ("6400000 100000", 32), ("", 32),
                       ("x y", 32), ("100000", 32), ("0 100000", 32), ("100000 0", 32)):
        one.write_text(said)
        assert workers.automatic() == jobs, said
    # Control groups 1: one file for each, and -1 for no quota.
    monkeypatch.setattr(workers, "_QUOTAS", ((absent,), (str(quota), str(period))))
    for said, jobs in (("400000", 4), ("-1", 32), ("250000", 3), ("", 32)):
        quota.write_text(said + "\n")
        period.write_text("100000\n")
        assert workers.automatic() == jobs, said
    period.unlink()
    assert workers.automatic() == 32
    # The memory still bounds what the quota allows.
    period.write_text("100000\n")
    quota.write_text("3200000\n")
    import resource
    held = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    held *= 1 if sys.platform == "darwin" else 1024
    limit = tmp_path / "memory.max"
    limit.write_text(str(int(held * 4 * 5.5)))
    monkeypatch.setattr(workers, "_LIMITS", (str(limit),))
    assert workers.automatic() == 5


def test_the_work_of_an_export_is_cut_into_runs_that_get_shorter():
    """The runs held about the same amount of code each and went out in the order of
    the files. The last ones taken were so as long as any, and an export ended when
    the worker that had the longest of them did: 0.4 to 0.7 s after the work of all
    would have on 16 CPUs, by the times of three exports replayed."""
    from jadart.export import _pieces
    ks = list(range(60000))
    sizes = [40] * 60000
    pieces, order = _pieces(ks, sizes, 256, 16)
    assert [k for p in pieces for k in p] == ks and len(pieces) == 256
    held = _held(pieces, sizes)
    mean = sum(held) / 256
    assert 1.45 < held[0] / mean < 1.55 and 0.04 < held[-1] / mean < 0.1
    assert held == sorted(held, reverse=True) and min(held) > 0
    # In the order of the files, which here is longest first.
    assert order == list(range(256))
    # A class with the code of many runs is the end of a run, which 16 workers take
    # first, and the runs after it share what is left as the ones before it did.
    sizes[30000] = 40 * 3000
    pieces, order = _pieces(ks, sizes, 256, 16)
    assert [k for p in pieces for k in p] == ks and len(pieces) == 256
    held = _held(pieces, sizes)
    at = next(j for j, p in enumerate(pieces) if 30000 in p)
    assert order[0] == at and pieces[at][-1] == 30000
    assert order[1:] == [j for j in range(256) if j != at]
    assert len(pieces[at + 1]) > 100 and held[at + 1] > held[at + 2] > held[-1] > 0
    # Fewer items than runs: each with code ends one, and no run is empty.
    assert _pieces(list("abcd"), [5, 1, 0, 3], 256, 2) == (
        [["a"], ["b"], ["c", "d"]], [0, 2, 1])
    assert _pieces(list("abcd"), [5, 1, 0, 3], 2, 2) == (
        [["a", "b"], ["c", "d"]], [0, 1])
    assert _pieces(list("abcd"), [5, 1, 0, 3], 1, 2) == ([list("abcd")], [0])
    assert _pieces(list("abc"), [5, 0, 0], 256, 2) == ([list("abc")], [0])
    assert _pieces(list("ab"), [0, 0], 256, 2) == ([["a", "b"]], [0])
    assert _pieces([], [], 256, 2) == ([[]], [0])
    # The same cut on every machine: whole numbers, however much code there is.
    big = [1 << 40] * 1000
    assert [len(p) for p in _pieces(list(range(1000)), big, 256, 4)[0]] == [
        len(p) for p in _pieces(list(range(1000)), [1] * 1000, 256, 4)[0]]


def _held(pieces, sizes):
    at, held = 0, []
    for p in pieces:
        held.append(sum(sizes[at:at + len(p)]))
        at += len(p)
    return held


def _taken(held, jobs, order):
    """(when the last run is done, when run 0 is) with `jobs` workers that take the
    runs in `order`, each when it is done with its own, a byte taking as long in one
    run as in another."""
    free, done = [0] * jobs, {}
    for j in order:
        k = free.index(min(free))
        free[k] += held[j]
        done[j] = free[k]
    return max(free), done[0]


def test_the_runs_of_an_export_go_out_in_the_order_of_the_files_but_for_the_long_ones():
    """Handed out longest first, the runs that end with a long class all went out
    before the first run of the first file, which holds the mean and a half and no
    more. With 4 processes the first file of a 6 MB library was written after 57 s of
    104 where 1.6.0 had written it after 29 s of 116, and the first process held every
    answer that came before. The export ended no sooner for it than it does with the
    long runs moved up only as far as they have to be."""
    import random
    from jadart.export import _order, _pieces
    ks = list(range(60000))
    sizes = [40] * 60000
    # Runs that only get shorter are in the order of the files for any workers.
    for jobs in (2, 4, 16, 64, 300):
        assert _pieces(ks, sizes, 256, jobs)[1] == list(range(256)), jobs
    # A class with the code of many runs, among the last files. It is taken at the
    # last place that leaves the other workers twice the code to be busy with while
    # it is done, and first where no place does. The other runs stay as they are.
    sizes[57000] = 40 * 3000
    places = {}
    for jobs in (2, 4, 8, 16, 64):
        pieces, order = _pieces(ks, sizes, 256, jobs)
        held = _held(pieces, sizes)
        at = next(j for j, p in enumerate(pieces) if 57000 in p)
        assert [j for j in order if j != at] == [j for j in range(256) if j != at]
        places[jobs] = place = order.index(at)
        behind = sum(held[j] for j in order[place + 1:])
        need = 2 * (jobs - 1) * held[at]
        assert behind - held[order[place + 1]] < need
        assert behind >= need or not place
        # The export then ends when it would with the longest run first, and in the
        # order of the files it ended later: by a tenth with 4, by 65% with 16.
        longest = sorted(range(256), key=lambda j: -held[j])
        end = _taken(held, jobs, order)[0]
        assert end <= 1.001 * _taken(held, jobs, longest)[0]
        assert jobs < 4 or _taken(held, jobs, list(range(256)))[0] > 1.09 * end
    assert at == 202 and places == {2: 184, 4: 130, 8: 48, 16: 0, 64: 0}
    # Forty long classes all over the files, four tenths of the code. Longest first,
    # the first run was done when half of all the work was. It is the first one taken
    # here for up to 16 workers, and the export ends as early.
    sizes = [40] * 60000
    for k in range(700, 60000, 1500):
        sizes[k] = 40 * 1000
    for jobs in (2, 4, 8, 16, 32, 64):
        pieces, order = _pieces(ks, sizes, 256, jobs)
        held = _held(pieces, sizes)
        longest = sorted(range(256), key=lambda j: -held[j])
        (end, first), (was, late) = (_taken(held, jobs, o) for o in (order, longest))
        assert end <= 1.001 * was and first <= late
        if jobs <= 16:
            assert order[0] == 0 and first == held[0] and late > 0.48 * was
    # The rule, for any runs: twice the code that keeps the other workers busy stands
    # behind a run, or no run before it is shorter.
    rng = random.Random(7)
    for _n in range(300):
        held = [rng.choice((0, 1, rng.randrange(1, 5000), rng.randrange(1, 200000)))
                for _r in range(rng.choice((1, 2, 3, 7, 40, 256)))]
        jobs = rng.choice((1, 2, 3, 4, 8, 16, 64))
        order = _order(held, jobs)
        assert sorted(order) == list(range(len(held)))
        behind, before = sum(held), []
        for j in order:
            behind -= held[j]
            assert (2 * (jobs - 1) * held[j] <= behind
                    or all(held[q] >= held[j] for q in before)), (held, jobs, j)
            before.append(j)
        assert jobs > 1 or order == list(range(len(held)))


def test_an_export_cuts_and_orders_its_runs_for_the_workers_it_starts(monkeypatch):
    """The order depends on how many workers take the runs: the number that is
    started, which is the number asked for only where there is code for as many."""
    from jadart import workers
    from jadart.export import _JOB_CODE, _pieces, _rendered
    seen = []

    def spread(work, pieces, jobs, order=None):
        seen.append((pieces, jobs, order))
        return iter([None for p in pieces for _k in p])

    monkeypatch.setattr(workers, "spread", spread)
    monkeypatch.setattr(workers, "can_fork", lambda: True)
    ks = list(range(400))
    sizes = [_JOB_CODE // 40] * 400
    sizes[390] = _JOB_CODE
    for asked, started in ((2, 2), (4, 4), (8, 8), (64, 10)):
        del seen[:]
        assert list(_rendered(None, ks, sizes.__getitem__, asked)) == [None] * 400
        (pieces, jobs, order), = seen
        assert jobs == started and (pieces, order) == _pieces(ks, sizes, 256, started)
        assert order != list(range(len(pieces))) and sorted(order) == sorted(set(order))
    assert order[0] == next(j for j, p in enumerate(pieces) if 390 in p)


def test_nothing_forks_while_a_thread_runs():
    _run_forking("""if 1:
        import _thread, threading
        from jadart.workers import can_fork
        assert can_fork()
        for start in (_thread.start_new_thread,
                      lambda f, a: threading.Thread(target=f, args=a).start()):
            up, go = threading.Event(), threading.Event()
            start(lambda: (up.set(), go.wait()), ())
            up.wait()
            assert not can_fork()
            go.set()
            while _thread._count():
                pass
        print("ok")
        """)


def test_export_takes_a_number_of_processes_from_one(capsys):
    from jadart import cli
    for bad in ("0", "-2", "x"):
        try:
            cli.main(["export", CLEAN, "--jobs", bad])
        except SystemExit as e:
            assert e.code == 2
        else:
            raise AssertionError(bad)
        assert "not a number of processes" in capsys.readouterr().err


def test_summary_counts_the_bodies_it_cut(tmp_path):
    """summary.txt said `code N of M bytes printed (99.x%)` and nothing of where the
    rest was: in the bodies cut at MAX_INSNS, which only a search for TRUNCATED found."""
    _needs_capstone()
    from jadart.disasm import MAX_INSNS
    from jadart.export import export
    stats = export(CLEAN, str(tmp_path / "one"), tier=1)
    bodies, _empty, _texts = _exported(tmp_path / "one")
    cut = [b for b in bodies.values() if b[3]]
    assert stats["cut_bodies"] == len(cut) == 1
    summary = (tmp_path / "one" / "summary.txt").read_text()
    assert (f"            1 of them cut at {MAX_INSNS} instructions and marked "
            f"`TRUNCATED`\n") in summary
    assert stats["bytes_printed"] == stats["bytes_total"] - 4 * cut[0][3]
    # The same from worker processes, and no such line where nothing is cut.
    more = export(CLEAN, str(tmp_path / "two"), tier=1, jobs=2)
    assert more["cut_bodies"] == 1
    assert (tmp_path / "two" / "summary.txt").read_text() == summary
    none = export(OBF, str(tmp_path / "obf"), tier=1)
    assert none["cut_bodies"] == 0
    assert "TRUNCATED" not in (tmp_path / "obf" / "summary.txt").read_text()


def test_export_accepts_an_apk():
    # The user gives the APK and does not have to find libapp.so in it first.
    import tempfile, zipfile
    from jadart.source import open_source
    from jadart.errors import InputError
    with tempfile.TemporaryDirectory() as tmp:
        apk = os.path.join(tmp, "fake.apk")
        with zipfile.ZipFile(apk, "w") as z:
            z.writestr("lib/x86_64/libapp.so", b"x86")
            z.writestr("lib/arm64-v8a/libapp.so", b"arm64")   # must win
            z.writestr("AndroidManifest.xml", b"")
        got = open_source(apk)
        assert got.data == b"arm64", "arm64 should be preferred"
        # the label says the container AND the member, because on an apk neither one
        # alone tells the reader which of four ABIs was read
        assert got.member == "lib/arm64-v8a/libapp.so"
        assert got.label == apk + "!lib/arm64-v8a/libapp.so"

        # a plain binary is its own answer and carries no member
        direct = open_source(CLEAN)
        assert direct.member is None and direct.label == CLEAN
        with open(CLEAN, "rb") as fh:
            assert direct.data == fh.read()

        # a zip with no snapshot in it says so
        other = os.path.join(tmp, "other.zip")
        with zipfile.ZipFile(other, "w") as z:
            z.writestr("readme.txt", b"hi")
        try:
            open_source(other)
            assert False, "should reject a zip with no snapshot"
        except InputError as e:
            assert "Flutter" in str(e)


def test_a_crafted_pool_lists_each_list_and_long_string_once():
    """`constants` printed every slot's list whole, so one Array named from every slot, or
    one long string named from every element, printed slots times elements times its
    length: 60 MB from 3,000 one-element lists of one 20,000 character string (#91).

    A slot reaching a list already listed says `same as` and the offset that listed it,
    and a string over 200 characters is whole once and `same as 0x10[1]`, where it is
    whole, when it comes back. `-j` says the same with `same_as`, and constants.txt is
    the listing."""
    import contextlib
    import io
    import json
    import tempfile
    from types import SimpleNamespace
    from unittest import mock
    from jadart import cli, disasm

    long_ = "L" * 20000
    fr = SimpleNamespace(pool=[("ref", 1), ("ref", 1), ("ref", 2), ("ref", 3)],
                         arrays={1: (10, 11), 2: (11, 12, 11), 3: (12,)},
                         smi_values={10: 7}, strings={11: long_, 12: "short"},
                         functions=[], names={})
    loaded = (SimpleNamespace(arch=None), fr, None)

    def run(*flags):
        buf = io.StringIO()
        with mock.patch.object(disasm, "load_instructions", lambda _p: loaded), \
                contextlib.redirect_stdout(buf):
            assert cli.main(["constants", CLEAN, *flags]) == 0
        return buf.getvalue()

    text = run()
    assert text == (f'0x10\t[2]\t0x7, "{long_}"\n'
                    "0x18\t[2]\tsame as 0x10\n"
                    '0x20\t[3]\tsame as 0x10[1], "short", same as 0x10[1]\n'
                    '0x28\t[1]\t"short"\n'), text[:400]
    again = {"same_as": 0x10, "index": 1}
    assert json.loads(run("-j"))["constants"] == [
        {"offset": 0x10, "length": 2, "elements": [7, long_]},
        {"offset": 0x18, "length": 2, "same_as": 0x10},
        {"offset": 0x20, "length": 3, "elements": [again, "short", again]},
        {"offset": 0x28, "length": 1, "elements": ["short"]}]

    if not _capstone_available():
        _skip("  SKIP the constants.txt half (no capstone)")
    from jadart.export import export
    lists = disasm.const_lists(fr)
    with tempfile.TemporaryDirectory() as out, \
            mock.patch.object(disasm, "const_lists", lambda *_: lists):
        export(CLEAN, out, tier=1)
        assert open(os.path.join(out, "constants.txt"), encoding="utf-8").read() == text


def test_export_takes_every_input_the_other_commands_take():
    # `export` accepts whatever the rest of the CLI accepts, and on two of them it used to
    # exit 3, the code that says the defect is in this program. A directory reaches
    # `unpack`, which returns a container holding nothing, and the summary then read two
    # keys of it that do not exist; an apk carrying no flutter_assets reached the same line
    # for the same reason, because it is only reached when the asset count is zero. A bare
    # .so was never affected, since the CLI passes no container for one at all, and it is
    # here to keep it that way.
    _needs_capstone()
    import subprocess
    import tempfile
    import zipfile
    with open(CLEAN, "rb") as fh:
        raw = fh.read()
    root = os.path.dirname(os.path.dirname(os.path.dirname(CLEAN)))
    with tempfile.TemporaryDirectory() as tmp:
        bare = os.path.join(tmp, "bare.apk")
        with zipfile.ZipFile(bare, "w") as z:
            z.writestr("lib/arm64-v8a/libapp.so", raw)      # no flutter_assets at all
            z.writestr("AndroidManifest.xml", b"")
        full = os.path.join(tmp, "full.apk")
        with zipfile.ZipFile(full, "w") as z:
            z.writestr("lib/arm64-v8a/libapp.so", raw)
            z.writestr("assets/flutter_assets/AssetManifest.json", b'{"a.png":["a.png"]}')
            z.writestr("assets/flutter_assets/a.png", b"\x89PNG\r\n\x1a\n")

        env = dict(os.environ, PYTHONPATH=os.path.dirname(os.path.dirname(__file__)))
        for label, target in (("directory", root), ("bare .so", CLEAN),
                              ("apk, no assets", bare), ("apk, with assets", full)):
            # only a real container has members, and only members earn the block
            expect_container = label.startswith("apk")
            out = os.path.join(tmp, "out", label.replace(", ", "_").replace(" ", "_"))
            p = subprocess.run([sys.executable, "-m", "jadart", "export", target, "-o", out, "-q"],
                               capture_output=True, env=env)
            assert p.returncode == 0, (label, p.stderr[-500:])
            summary = open(os.path.join(out, "summary.txt")).read()
            said = any(ln.startswith("Container:") for ln in summary.splitlines())
            wrote = os.path.exists(os.path.join(out, "container.txt"))
            # the summary block is what points the reader at container.txt, so the two
            # have to agree: describing a file nobody wrote is the same defect backwards
            assert said == wrote == expect_container, (label, said, wrote, expect_container)


def test_export_reads_only_keys_the_container_walk_writes():
    # The crash above was one key name, and nothing would have caught a second one: the
    # summary reads the stats dict by hand, and `or` short-circuits past a bad name for as
    # long as an earlier key happens to be truthy. So the two halves are compared directly.
    # unpack returns ONE shape for every input, which is the property that makes this a
    # fair comparison; the test states that first.
    import re
    import tempfile
    import zipfile
    from jadart.container import unpack
    shapes = {}
    with tempfile.TemporaryDirectory() as tmp:
        empty = os.path.join(tmp, "empty.zip")
        zipfile.ZipFile(empty, "w").close()
        for label, target in (("directory", os.path.dirname(os.path.dirname(os.path.dirname(CLEAN)))),
                              ("bare .so", CLEAN), ("missing", os.path.join(tmp, "nope")),
                              ("empty zip", empty)):
            shapes[label] = tuple(sorted(unpack(target, os.path.join(tmp, "o", label))))
        assert len(set(shapes.values())) == 1, f"unpack returns more than one shape: {shapes}"

    written = set(next(iter(shapes.values())))
    src = os.path.join(os.path.dirname(__file__), "..", "jadart", "export.py")
    with open(src) as fh:
        read = set(re.findall(r"""\bc\[['"]([a-z_]+)['"]\]""", fh.read()))
    assert not (read - written), (
        f"export.py reads container keys unpack never writes: {sorted(read - written)}")


def test_export_gives_every_library_a_file_of_its_own(tmp_path, monkeypatch):
    # A library url is text out of the snapshot, and export wrote each one where its url
    # said. Two could be one file: obfuscation names libraries `Ahd` and `ahd`, one file
    # on macOS and Windows, and the obfuscated fixture lost 99 of its 307 libraries to
    # that without a word. One could need for a file what another needs as a directory,
    # which ended the export with exit 3, and so did a url nested past what the OS takes
    # in one path. An output directory it cannot write was exit 3 as well (#96).
    import contextlib
    import errno
    import importlib
    import io
    import json
    import unicodedata
    from jadart import cli
    # the modules, not the API functions the package exports under the same names
    ex = importlib.import_module("jadart.export")
    program = importlib.import_module("jadart.program")

    up = ex.unique_paths
    j = os.path.join
    # a file where another library needs a directory gives way, whatever the order
    for rels in ([j("zz", "foo.dart"), j("zz", "foo.dart", "bar.dart")],
                 [j("zz", "foo.dart", "bar.dart"), j("zz", "foo.dart")]):
        bar = j("zz", "foo.dart", "bar.dart")
        assert up(rels) == {j("zz", "foo.dart"): j("zz", "foo~2.dart"), bar: bar}
    # and one where a library deeper down needs a directory, not only the next one down
    assert up([j("zz", "foo.dart"), j("zz", "foo.dart", "x", "y.dart")])[
        j("zz", "foo.dart")] == j("zz", "foo~2.dart")
    # so does one that differs from a directory only in case
    got = up([j("zz", "Foo.dart"), j("zz", "foo.dart", "x.dart")])
    assert got[j("zz", "Foo.dart")] == j("zz", "Foo~2.dart")
    got = up([j("zz", "foo.dart"), j("zz", "FOO.dart", "x.dart")])
    assert got[j("zz", "foo.dart")] == j("zz", "foo~2.dart")
    # case and composition: the first in sorted order keeps its name, and a new name is
    # never one a library has already
    assert up(["Ahd.dart", "ahd.dart"]) == {"Ahd.dart": "Ahd.dart",
                                            "ahd.dart": "ahd~2.dart"}
    assert up(["a.dart", "A.dart", "a~2.dart"]) == {
        "A.dart": "A.dart", "a.dart": "a~3.dart", "a~2.dart": "a~2.dart"}
    nfc, nfd = "caf\u00e9.dart", "cafe\u0301.dart"
    assert unicodedata.normalize("NFC", nfd) == nfc
    assert sorted(up([nfc, nfd]).values()) == sorted([nfd, "caf\u00e9~2.dart"])
    assert up(["x"]) == {"x": "x"} and up(["x", "X"])["x"] == "x~2"
    # Composed, these two fold apart; APFS holds them one file, as the canonical caseless
    # match does.
    greek = ["\u0391\u0342\u0345.dart", "\u0391\u0342\u0399.dart"]
    # and two orders of one pair of marks are one name too, which only the inner NFD sees
    marks = ["\u0391\u0345\u0342.dart", "\u0391\u0342\u0345.dart"]
    assert up(marks)[marks[0]] == "\u0391\u0345\u0342~2.dart"
    assert up(greek) == {greek[0]: greek[0], greek[1]: "\u0391\u0342\u0399~2.dart"}
    # nor a directory another library needs
    got = up([j("zz", "Foo.dart"), j("zz", "foo.dart"), j("zz", "foo~2.dart", "x.dart")])
    assert got[j("zz", "foo.dart")] == j("zz", "foo~3.dart")
    # Every case spelling of one name: each gets a file, and the numbering counts on
    # rather than trying every number again for each, which was quadratic.
    import itertools
    cases = [(c, c.upper()) for c in "abcdefghijkl"]
    spell = ["".join(c) + ".dart" for c in itertools.product(*cases)]
    folds = []
    real_fold = ex._fold
    monkeypatch.setattr(ex, "_fold", lambda r: folds.append(r) or real_fold(r))
    got = up(spell)
    monkeypatch.undo()
    assert len({real_fold(p) for p in got.values()}) == len(spell) == 4096
    assert len(folds) < 8 * len(spell), f"{len(folds)} folds for {len(spell)} paths"

    # One component is cut to 120 bytes of UTF-8 on a character, a path to 400 bytes by
    # its deepest directories, and a lone surrogate, which no filesystem names a file
    # with, is replaced like any other character a filename cannot hold.
    # (100 characters, under the cap, but 400 bytes)
    wide = ex.library_path("package:zz/" + "\U0001d538" * 100)
    head, name = wide.split(os.sep)
    assert head == "zz" and 115 < len(name.encode()) < 120
    # a cut that ends on a dot loses it, as Windows would
    assert ex.library_path("package:zz/" + "a" * 119 + ".b" * 20) == j("zz", "a" * 119)
    dirs = [f"d{i:02d}" + "x" * 27 for i in range(40)]
    deep = ex.library_path("package:" + "/".join(dirs) + "/x.dart")
    parts = deep.split(os.sep)
    assert 400 - 31 < len(deep.encode()) <= 400 and parts[-1] == "x.dart"
    assert parts[:-1] == dirs[:len(parts) - 1]
    assert ex.library_path("package:zz/a\ud800b") == j("zz", "a_b.dart")
    # A Windows device name is still caught where the cut leaves one bare, as a file or
    # as a directory; a file's own name that comes to nothing is `unnamed.dart`, not the
    # directory above it; and a path goes no more than 16 directories down.
    assert ex.library_path("package:zz/nul" + " " * 117 + "x" * 10) == j("zz", "_nul")
    assert ex.library_path("package:aux" + " " * 120 + "x/y") == j("_aux", "y.dart")
    for dev in ("com0", "lpt0", "com\u00b9", "lpt\u00b3"):
        assert ex.library_path("package:zz/" + dev) == j("zz", "_" + dev + ".dart")
    assert ex.library_path("package:zz/" + "." * 130 + "x") == j("zz", "unnamed.dart")
    assert ex.library_path("package:" + "d/" * 40 + "x").count(os.sep) == 16

    # An output directory on a drive or a share that is not there, where dirname of its
    # root is the root itself, forever
    with monkeypatch.context() as m:
        m.setattr(ex.os.path, "lexists", lambda p: False)
        with pytest.raises(jadart.InputError) as e:
            ex._check_outdir(str(tmp_path / "gone" / "out"))
        assert "does not exist" in str(e.value)

    _needs_capstone()                     # from here on the fixture is read and lifted
    # The same through `export`, with library urls of the clean fixture renamed to these.
    crafted = {"_unattributed": "named so",
               "package:zz/foo": "foo", "package:zz/foo.dart/bar": "bar",
               "package:zz/Case": "Case", "package:zz/case": "case",
               "package:" + "d/" * 600 + "deep": "deep",
               "package:zz/" + "\U0001d538" * 100: "wide"}
    real_libraries = program.Program.libraries

    def libraries(self):
        libs = real_libraries(self)
        mine = sorted(u for u in libs if u.startswith("package:") and "flutter" not in u)
        assert len(mine) > len(crafted)
        for old, new in zip(mine, crafted):
            libs[new] = libs.pop(old)
        # and one more left out, so its classes have no library
        del libs[mine[len(crafted)]]
        return libs

    monkeypatch.setattr(program.Program, "libraries", libraries)

    def run(out, *more):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli.main(["export", CLEAN, "-t", "1", "-q", "-o", str(out), "-j", *more])
        return rc, json.loads(buf.getvalue())

    out = tmp_path / "out"
    rc, doc = run(out)
    assert rc == 0, doc
    files = doc["files"]
    on_disk = [os.path.relpath(j(d, f), out / "sources")
               for d, _, fs in os.walk(out / "sources") for f in fs]
    assert sorted(on_disk) == sorted(files)
    of_libraries = [f for f in files if not f.startswith("_ranges" + os.sep)]
    assert len(of_libraries) == doc["libraries"] < len(files)
    assert len({ex._fold(f) for f in files}) == len(files)
    assert doc["renamed"] == {j("zz", "foo.dart"): j("zz", "foo~2.dart"),
                              j("zz", "case.dart"): j("zz", "case~2.dart")}
    for want, rel in doc["renamed"].items():
        head = (out / "sources" / rel).read_text().split("\n")[1]
        assert head == "// lib: package:zz/" + want[3:-5], head
    summary = (out / "summary.txt").read_text()
    assert "renamed     2 library files" in summary
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = cli.main(["export", CLEAN, "-t", "1", "-q", "-o", str(tmp_path / "t")])
    assert rc == 0
    assert "2 renamed so that each has a file of its own" in buf.getvalue()
    # A library named `_unattributed` keeps its classes, and the classes with no library
    # go beside it, where the summary says.
    assert "went to sources/_unattributed_2.dart" in summary
    named_so = (out / "sources" / "_unattributed.dart").read_text().split("\n")[1]
    assert named_so == "// lib: _unattributed"
    assert (out / "sources" / "_unattributed_2.dart").read_text().split("\n")[1] == (
        "// lib: _unattributed~2")
    # `-a` writes the app's own libraries only, and says so rather than naming a file
    rc, doc = run(tmp_path / "app", "-a")
    summary = (tmp_path / "app" / "summary.txt").read_text()
    assert rc == 0, doc
    assert "had no library and are left out with the framework (-a)" in summary
    assert not (tmp_path / "app" / "sources" / "_unattributed_2.dart").exists()
    assert f"{j('zz', 'case.dart')} -> {j('zz', 'case~2.dart')}" in summary

    # An output directory that cannot be one is refused before the binary is read, and
    # one that cannot be written is the same InputError when it is found.
    from jadart import disasm
    loaded = []
    real_load = disasm.load_instructions
    monkeypatch.setattr(disasm, "load_instructions",
                        lambda *a, **k: loaded.append(a) or real_load(*a, **k))
    a_file = tmp_path / "a_file"
    a_file.write_text("x")
    for bad, why in ((a_file, "is not a directory"),
                     (a_file / "x" / "y", "a_file is not")):
        loaded.clear()
        rc, doc = run(bad)
        assert rc == 2 and doc["type"] == "InputError" and why in doc["error"], doc
        assert doc["error"].startswith(f"{bad}: ") and loaded == [], doc
    if os.geteuid() != 0:
        ro = tmp_path / "ro"
        ro.mkdir()
        ro.chmod(0o555)
        try:
            rc, doc = run(ro / "out")
        finally:
            ro.chmod(0o755)
        assert rc == 2 and "Permission denied" in doc["error"], doc
    # a write that fails part way, a full disk say
    real_open = open

    def full(path, mode="r", *a, **k):
        if "w" in mode and str(path).endswith("pool.txt"):
            raise OSError(errno.ENOSPC, "No space left on device", str(path))
        return real_open(path, mode, *a, **k)

    monkeypatch.setattr(ex, "open", full, raising=False)
    rc, doc = run(tmp_path / "full")
    assert rc == 2 and "No space left on device" in doc["error"], doc
    assert doc["error"].startswith(f"{tmp_path / 'full'}: "), doc


def test_a_second_export_into_one_directory_is_refused_unless_it_replaces(tmp_path):
    """The writers only add files, so a second export into one directory kept the
    first one's beside its own: 304 files of the clean build next to the obfuscated
    tree, readable names included, and nothing to say which run wrote which (#595).
    Such a directory is now refused before the binary is read, and `--replace` takes
    the earlier export away, what an export writes and nothing else the directory
    holds, so it ends up as a fresh one would."""
    _needs_capstone()
    import contextlib
    import io
    import json
    from jadart import cli

    def run(out, *more):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli.main(["export", CLEAN, "-t", "1", "-q", "-o", str(out), "-j", *more])
        return rc, json.loads(buf.getvalue())

    def tree(d):
        return sorted(os.path.relpath(os.path.join(r, f), d)
                      for r, _, fs in os.walk(d) for f in fs)

    out = tmp_path / "out"
    out.mkdir()
    (out / "notes.md").write_text("mine")              # the user's, not the export's
    assert run(out)[0] == 0
    first = tree(out)
    # what an earlier build left that this one would not write, a range by address
    stale = out / "sources" / "_ranges" / "0x1.dart"
    stale.write_text("// the first build")

    rc, doc = run(out)
    assert rc == 2 and doc["type"] == "InputError", doc
    assert doc["error"].startswith(f"{out}: already holds an export"), doc
    assert "--replace" in doc["error"], doc
    assert stale.exists() and tree(out) == sorted(first + [os.path.relpath(stale, out)])

    # an input that cannot be read costs nothing, even with --replace
    with contextlib.redirect_stdout(io.StringIO()):
        rc = cli.main(["export", str(out / "notes.md"), "-t", "1", "-q", "-o", str(out),
                       "--replace"])
    assert rc != 0 and stale.exists()
    # nor does one read after the binary: a signature file that is not one
    with contextlib.redirect_stdout(io.StringIO()):
        rc = cli.main(["export", CLEAN, "-t", "1", "-q", "-o", str(out), "--replace",
                       "--sigs", str(out / "notes.md")])
    assert rc != 0 and stale.exists() and tree(out) == sorted(
        first + [os.path.relpath(stale, out)])

    rc, doc = run(out, "--replace")
    assert rc == 0, doc
    assert not stale.exists() and (out / "notes.md").read_text() == "mine"
    assert tree(out) == first


def test_a_directory_holding_what_no_export_wrote_is_refused_even_to_replace(tmp_path):
    """`--replace` removes what an earlier export wrote (#595), and an export is known by
    the summary.txt it writes. A directory that holds `assets/` or a summary.txt of its
    own, a Flutter project say, is someone else's: it is refused with and without
    `--replace`, before the binary is read, and nothing in it is touched."""
    import contextlib
    import io
    import json
    from jadart import cli
    out = tmp_path / "app"
    (out / "assets").mkdir(parents=True)
    (out / "assets" / "logo.png").write_bytes(b"png")
    (out / "summary.txt").write_text("what this app does\n")

    def tree():
        return sorted((p.relative_to(out).as_posix(), p.is_file() and p.read_bytes())
                      for p in out.rglob("*"))

    before = tree()
    for more in ((), ("--replace",)):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli.main(["export", CLEAN, "-t", "1", "-q", "-o", str(out), "-j", *more])
        doc = json.loads(buf.getvalue())
        assert rc == 2 and doc["type"] == "InputError", (more, doc)
        assert doc["error"] == (f"{out}: holds assets, summary.txt but no summary.txt of "
                                "an export, so jadart cannot tell they are its own; give "
                                "another directory with -o"), doc
        assert tree() == before, more


def test_every_lift_hands_the_return_resolver_the_snapshot(monkeypatch, tmp_path):
    """`jadart.decompile`, `lift`, `ffi`, `export` and `decompile_class` each build a
    return resolver of their own, and each has to hand it the snapshot: the callees
    of one that did not would be read with no names (#509)."""
    _needs_capstone()
    from jadart import cli, expr
    from jadart.export import export
    from jadart.program import decompile_class

    class Seen(BaseException):
        pass

    def spy(image, fr=None):
        raise Seen(hasattr(fr, "functions"))
    monkeypatch.setattr(expr, "make_return_resolver", spy)
    # `ffi` lifts the functions that name a shared object, and this build names none.
    monkeypatch.setattr(cli, "_soname_re", lambda: re.compile(""))
    for ask in (lambda: jadart.decompile(CLEAN, "benchWithdraw"),
                lambda: cli.main(["lift", CLEAN, "benchWithdraw"]),
                lambda: cli.main(["ffi", CLEAN]),
                lambda: export(CLEAN, str(tmp_path), tier=3),
                lambda: decompile_class(CLEAN, "BenchAccount")):
        with pytest.raises(Seen) as seen:
            ask()
        assert seen.value.args == (True,)


def test_export_prints_a_thread_slot_jump_as_the_tail_call_it_is():
    """`export` lifts each method of a class with the binary's Thread slots, so the miss
    handler at a monomorphic entry reads `return SwitchableCallMiss(...);` (#588) in
    the tree it writes, as it does in `lift`. Run on one class, Offset, by giving
    `export` a program of that class alone: the path is the real one, the tree is one
    file (#365)."""
    _needs_capstone()
    import importlib, shutil, tempfile
    program = importlib.import_module("jadart.program")
    export = importlib.import_module("jadart.export")
    real = program.build_program

    class OneClass:
        def __init__(self, prog):
            self._prog = prog
            self.classes = [k for k in prog.classes if k.name == "Offset"][:1]

        def __getattr__(self, name):
            return getattr(self._prog, name)

        def libraries(self):
            return {"package:one/one.dart": self.classes}
    out = tempfile.mkdtemp()
    program.build_program = lambda *a, **kw: OneClass(real(*a, **kw))
    try:
        # of the app alone, which leaves out the code of every class not in the program
        stats = export.export(CLEAN, os.path.join(out, "tree"), app_only=True)
        src = os.path.join(out, "tree", "sources")
        text = "".join(open(os.path.join(d, f)).read()
                       for d, _s, fs in os.walk(src) for f in fs)
    finally:
        program.build_program = real
        shutil.rmtree(out)
    assert stats["classes"] == 1, stats
    assert text.count("return SwitchableCallMiss(...);") == 6, text                # #588
    assert "THR.field_0x258" not in text


def test_export_prints_every_code_range_once_and_counts_what_it_printed(tmp_path):
    """`export` stopped at 200 methods a class and left out each function behind a
    PatchClass and each range with no Function: 1.7% of the obfuscated fixture's code was
    printed, and summary.txt counted methods that were nowhere in the tree."""
    _needs_capstone()
    from jadart.disasm import load_instructions, va_of
    from jadart.export import _FILE_RANGES, export
    for so, share in ((CLEAN, 0.99), (OBF, 1), (CLEAN_X64, 0.99)):
        if not os.path.exists(so):
            continue
        out = tmp_path / str(share) / os.path.basename(os.path.dirname(so))
        stats = export(so, str(out), tier=1)
        image, _fr, _hdr = load_instructions(so)
        table = {va_of(image, cr.pc_offset): cr.size for cr in image.all_ranges}
        bodies, empty, texts = _exported(out)
        assert {at: b[2] for at, b in bodies.items()} == table
        ranges = {at: b for at, b in bodies.items() if b[0].startswith("_ranges/")}
        assert stats["ranges"] == len(ranges)
        assert stats["methods"] == len(bodies) - len(ranges) + empty
        assert (stats["bodies"], stats["no_code"]) == (len(bodies), empty)
        assert stats["bytes_total"] == sum(table.values())
        if so != CLEAN_X64:
            assert stats["bytes_printed"] == sum(b[2] - 4 * b[3] for b in bodies.values())
        assert share <= stats["bytes_printed"] / stats["bytes_total"] <= 1
        assert (stats["percent"] == 100) is (
            stats["bytes_printed"] == stats["bytes_total"])
        summary = (out / "summary.txt").read_text()
        assert f"methods     {stats['methods']} in the files" in summary
        assert f"ranges      {len(ranges)} more" in summary
        assert f"bodies      {len(bodies)} printed; the other {empty} are" in summary
        assert (f"code        {stats['bytes_printed']} of {stats['bytes_total']} "
                in summary)
        # By address, a few hundred to a file, each file named after its first.
        files = sorted(r for r in texts if r.startswith("_ranges/0x"))
        order = [at for at, b in ranges.items() if b[0] != "_ranges/stubs.dart"]
        by_file = [[at for at in order if ranges[at][0] == f] for f in files]
        assert sum(by_file, []) == sorted(order)
        assert all(0 < len(run) <= _FILE_RANGES for run in by_file)
        assert [int(f[8:-5], 16) for f in files] == [run[0] for run in by_file]


def test_export_prints_a_range_as_lift_does_and_says_what_it_is(tmp_path, capsys):
    """A body outside a class is the one `lift` prints at its address, under the name it
    has there, and the comment over it is what the snapshot records: the function a
    closure is written in, the class an allocation stub is for."""
    _needs_capstone()
    from unittest import mock
    from jadart import cli, expr
    from jadart.disasm import load_instructions, va_of
    from jadart.export import export
    real = expr.lift_function
    for so, wanted in (
            (CLEAN, {"<anonymous closure>": "in _rootHandleError@5048458",
                     "_startMicrotaskLoop@5048458":
                         "tear-off of _startMicrotaskLoop@5048458",
                     "_iso_stub_ReturnAsyncNotFutureStub": None,
                     "RotationTransition": "allocation stub of RotationTransition"}),
            (OBF, {"sub": None})):
        out = tmp_path / os.path.basename(os.path.dirname(os.path.dirname(
            os.path.dirname(so))))
        image, fr, _hdr = load_instructions(so)
        pcs = {}
        export(so, str(out), tier=1)
        bodies, _empty, texts = _exported(out)
        for name, note in wanted.items():
            for at, (rel, nm, size, _cut) in sorted(bodies.items()):
                lines = texts[rel].split("\n")
                if name == "sub":
                    hit = rel.startswith("_ranges/0x") and size > 400
                elif note and note.startswith("allocation"):
                    hit = rel.startswith("_ranges/") and f"// {note}" in lines
                else:
                    hit = nm == name
                if not hit:
                    continue
                above = [lines[i - 1] for i, ln in enumerate(lines)
                         if f"  // 0x{at:x}, {size} bytes" in ln][0]
                if note is None or above == f"// {note}":
                    pcs[at] = note
                    break
            else:
                raise AssertionError(f"{name}: no body under // {note}")
        # Lifting a whole fixture takes half a minute of CPU, so only these are.
        keep = {at - va_of(image, 0) for at in pcs}
        with mock.patch.object(expr, "lift_function", lambda ann, *a, **kw: real(
                ann, *a, **kw) if ann[0][0] in keep else []):
            export(so, str(out), tier=3, replace=True)
        _bodies, _empty, texts = _exported(out)
        for at in pcs:
            assert cli.main(["lift", so, hex(at)]) == 0
            head, *lifted = capsys.readouterr().out.rstrip("\n").split("\n")
            name, params, size = re.match(
                r"// (.*)(\(.*\))  0x[0-9a-f]+  \((\d+) bytes\)$", head).groups()
            want = [f"{name}{params} {{  // 0x{at:x}, {size} bytes", *lifted, "}"]
            assert "\n".join(want) in texts[bodies[at][0]], head


def test_the_users_own_paths_are_written_and_printed_escaped(tmp_path):
    """A file name can hold a newline and an escape code. summary.txt took the source
    path raw: a newline in it added lines that read as the export's own, and moved
    the `epoch` line from second place, after which `--replace` refused the directory
    as not an export's. container.txt, the report on stdout, the line that names the
    archive and the refusals took the paths raw too."""
    import zipfile
    from helpers import _fresh
    if os.name == "nt":
        _skip("a Windows file name cannot hold a newline or an escape code")
    _needs_capstone()
    apk = str(tmp_path / "b\nsource evil\x1b[2J.apk")
    with open(CLEAN, "rb") as fh, zipfile.ZipFile(apk, "w") as z:
        z.writestr("lib/arm64-v8a/libapp.so", fh.read())
    out = str(tmp_path / "o\nu\x1b[2Jt")
    argv = ["export", apk, "-o", out, "--app", "-t", "1", "--jobs", "1"]
    shown_apk = "b\\u000asource evil\\u001b[2J.apk"
    shown_out = str(tmp_path) + "/o\\u000au\\u001b[2Jt"

    def clean(text):
        return "\x1b" not in text and "\nsource evil" not in text and "\nu" not in text

    rc, stdout, stderr = _fresh(argv)
    assert rc == 0 and clean(stdout) and clean(stderr)
    assert stderr.splitlines()[0] == f"// lib/arm64-v8a/libapp.so from {shown_apk}"
    assert f" to {shown_out}/" in stdout and f"  {shown_out}/summary.txt  " in stdout
    with open(os.path.join(out, "summary.txt"), encoding="utf-8") as fh:
        summary = fh.read()
    assert summary.splitlines()[0] == f"source      {tmp_path}/{shown_apk}"
    assert summary.splitlines()[1].startswith("epoch ") and clean(summary)
    with open(os.path.join(out, "container.txt"), encoding="utf-8") as fh:
        assert fh.readline().startswith(shown_apk + ": 1 members")
    # The refusal of a second export names the directory the same way, and the
    # summary still proves the directory is an export's, so it can be replaced.
    rc, stdout, stderr = _fresh(argv)
    assert rc == 2 and clean(stderr)
    assert stderr.splitlines()[1].startswith(
        f"jadart: {shown_out}: already holds an export")
    assert _fresh(argv + ["--replace"])[0] == 0
    rc, stdout, stderr = _fresh(["export", apk, "-o", apk + "/x"])
    assert rc == 2 and clean(stderr) and stderr.rstrip().endswith(
        f"{shown_apk} is not a directory")
    # A path with nothing to escape is written as it is, a backslash included.
    from jadart.export import _shown
    for path in ("/home/u/my app (1)/a.apk", "C:\\Users\\x\\a.apk",
                 "\u00e9/\u65e5\u672c.apk"):
        assert _shown(path) == path


def test_export_says_what_a_limit_on_methods_left_out(tmp_path):
    """`max_methods` cuts a class only where a caller passes it, and then the class and
    summary.txt say how many methods it left out."""
    _needs_capstone()
    from jadart.export import export
    whole = export(CLEAN, str(tmp_path / "whole"), tier=1)
    cut = export(CLEAN, str(tmp_path / "cut"), tier=1, max_methods=3)
    _bodies, _empty, texts = _exported(tmp_path / "cut")
    said = [int(n) for t in texts.values()
            for n in re.findall(r"^  // (\d+) more methods left out: max_methods is 3$",
                                t, re.M)]
    assert whole["cut_methods"] == 0 and len(said) > 100
    assert sum(said) == cut["cut_methods"] == whole["methods"] - cut["methods"]
    assert cut["ranges"] == whole["ranges"]         # not moved there
    for name, n in (("cut", sum(said)), ("whole", 0)):
        summary = (tmp_path / name / "summary.txt").read_text()
        assert (f"            {n} more left out: max_methods is 3" in summary) is (n > 0)


def test_export_cuts_no_body_that_nothing_else_prints(tmp_path):
    """One range of a large app is 901,452 bytes, 6.6% of its code, and the cut at
    MAX_INSNS left out all but 16,000 of them. A class's method is cut as before, with the
    cut said; the same function with no Function in the obfuscated build is whole."""
    _needs_capstone()
    from jadart.disasm import MAX_INSNS
    from jadart.export import export
    for so, cut in ((CLEAN, 19160 // 4 - MAX_INSNS), (OBF, 0)):
        export(so, str(tmp_path / str(cut)), tier=1)
        bodies, _empty, _texts = _exported(tmp_path / str(cut))
        assert [b[3] for b in bodies.values() if b[2] == 19160] == [cut], so


def test_export_of_the_app_alone_leaves_out_what_has_no_known_library(tmp_path):
    """`-a` keeps the functions and the allocation stubs of the app's libraries. A range
    whose library is not known may be the framework's, so it is counted in summary.txt
    and not printed."""
    _needs_capstone()
    from jadart.disasm import load_instructions
    from jadart.export import export, is_framework
    stats = export(CLEAN, str(tmp_path), tier=1, app_only=True)
    bodies, empty, texts = _exported(tmp_path)
    for rel, text in texts.items():
        for url in re.findall(r"^// lib: (.*)$", text, re.M):
            assert not is_framework(url), rel
    image, fr, _hdr = load_instructions(CLEAN)
    library = {r: fr.library_urls.get(lib, "") for r, lib in fr.class_library.items()}
    names = {fr.names.get(nr) for r, nr, _cid, _s in fr.classes
             if not is_framework(library.get(r) or "dart:")}
    kept = [t for rel, t in texts.items() if rel.startswith("_ranges/")]
    stubs = re.findall(r"^// allocation stub of (.*)$", "\n".join(kept), re.M)
    assert len(stubs) == stats["ranges"] > 0 and set(stubs) <= names
    assert stats["methods"] == len(bodies) - len(stubs) + empty
    n, size = stats["ranges_left_out"], stats["bytes_left_out"]
    assert 0 < n < len(image.all_ranges) and size > 0
    assert (f"            {n} more left out, {size} bytes: no library is known for them "
            f"(-a)") in (tmp_path / "summary.txt").read_text()


def test_export_of_the_app_alone_prints_its_mixin_application_functions(
        tmp_path, monkeypatch):
    """`-a` leaves out dart:mixin_deduplication, and with it the one class that lists
    these functions, so each is printed beside the library its script names. The app of
    the fixture has none, so Flutter counts as the app here."""
    _needs_capstone()
    import importlib
    from jadart import callgraph as cg
    from jadart.disasm import addr_label, load_instructions
    ex = importlib.import_module("jadart.export")       # the package's name is the function
    monkeypatch.setattr(ex, "is_framework", lambda url: url.startswith("dart:"))
    image, fr, _hdr = load_instructions(CLEAN)
    library = {r: fr.library_urls.get(lib, "") for r, lib in fr.class_library.items()}
    scripts, want = cg.script_libraries(fr), {}
    for ref, _nr, ow, _kt in fr.functions:
        cr, url = image.code_ranges.get(ref), scripts.get(cg.function_script(fr, ow))
        if cr and url and library.get(ow) == cg.MIXIN_DEDUP and not ex.is_framework(url):
            want[addr_label(image, cr.pc_offset)] = url
    assert len(want) > 50
    ex.export(CLEAN, str(tmp_path), tier=1, app_only=True)
    _bodies, _empty, texts = _exported(tmp_path)
    of = {at: text for text in texts.values()
          for at in re.findall(r"\{  // ([^,\n]+), \d+ bytes", text)}
    assert not want.keys() - of.keys()
    for at, url in want.items():
        assert f"// lib: {url}\n" in of[at], (at, url)


def test_export_with_dart_is_of_tier_3_only(tmp_path, capsys):
    from jadart import cli
    out = tmp_path / "out"
    assert cli.main(["export", CLEAN, "--dart", "-t", "2", "-q", "-o", str(out)]) == 2
    assert "--dart spells tier 3" in capsys.readouterr().err
    assert not out.exists()


_EXPORT_SPREAD = r"""import os, sys
from jadart import callgraph, expr, held, rawslots
from jadart.export import export
so, out = sys.argv[1:]
lift, here = expr.lift_function, []

def noting(ann, *a, **kw):
    here.append(ann[0][0])
    return lift(ann, *a, **kw)

expr.lift_function = noting
# The tables of the whole program that the first body lifted builds. Each says here
# which process built it, in a file the workers write to as well.
built = os.open(out + ".built", os.O_WRONLY | os.O_CREAT | os.O_APPEND)

def telling(holder, name):
    build = getattr(holder, name)

    def told(*a, **kw):
        os.write(built, f"{name} {os.getpid()}\n".encode())
        return build(*a, **kw)

    setattr(holder, name, told)

tables = ((callgraph, "callee_names"), (expr, "_bl_sites"), (held, "_same_text"),
          (rawslots.SlotKinds, "_by_class"),
          (sys.modules["jadart.program"], "_double_supertypes"))
for holder, name in tables:
    telling(holder, name)
export(so, out, max_methods=1, jobs=3)
lifted = 0
for d, _dirs, files in os.walk(os.path.join(out, "sources")):
    for f in files:
        with open(os.path.join(d, f)) as fh:
            lifted += fh.read().count("\n")
assert lifted > 10000, lifted
assert here == [], len(here)
# Every one of them was built before the workers started, by this process alone:
# each worker built its own, and held its own copy.
with open(out + ".built") as fh:
    by = [line.split() for line in fh]
assert {name for name, _pid in by} == {name for _holder, name in tables}, by
assert {pid for _name, pid in by} == {str(os.getpid())}, by
print("ok")
"""


def test_an_export_that_was_stopped_can_be_replaced(tmp_path):
    """Only the summary, written last, said a tree was an export's. An export stopped
    by Ctrl-C or a full disk so left a directory that a second run refused, with
    `--replace` too, and told the user to give another."""
    _needs_capstone()
    from jadart.errors import InputError
    from jadart.export import UNFINISHED, export
    out = str(tmp_path / "out")

    def stop(done, total, rel):
        if done == 2:
            raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        export(CLEAN, out, app_only=True, progress=stop)
    with open(os.path.join(out, "summary.txt"), encoding="utf-8") as fh:
        lines = fh.read().splitlines()
    assert lines[0].startswith("source ") and lines[1].startswith("epoch ")
    assert lines[2:] == [UNFINISHED]
    # Not written over unasked, and called what it is.
    with pytest.raises(InputError, match="already holds an unfinished export"):
        export(CLEAN, out, app_only=True)
    stats = export(CLEAN, out, app_only=True, replace=True)
    with open(os.path.join(out, "summary.txt"), encoding="utf-8") as fh:
        text = fh.read()
    assert "unfinished" not in text and f"libraries   {stats['libraries']}\n" in text
    with pytest.raises(InputError, match="already holds an export "):
        export(CLEAN, out, app_only=True)
    # A tree with no summary at all is still not jadart's to remove.
    mine = tmp_path / "mine"
    (mine / "sources").mkdir(parents=True)
    (mine / "sources" / "keep.txt").write_text("the user's")
    with pytest.raises(InputError, match="no summary.txt of an export"):
        export(CLEAN, str(mine), app_only=True, replace=True)
    assert (mine / "sources" / "keep.txt").read_text() == "the user's"


def test_guard_a_parallel_export_leaves_the_lifting_to_its_workers(tmp_path):
    # bench --check no longer judges the time of `export` (#603), and `lift` holds
    # the work it spreads only body by body. What is left is the spreading: a worker
    # that answers nothing hands its piece back to the parent, which lifts it alone,
    # writes the same tree and is only slower. So the parent here lifts no body.
    #
    # And the workers build no table of the whole program: what the first lift builds
    # is built before they start. Each built its own, a second of its time on an
    # 18 MB library, and kept a copy of it.
    if not _capstone_available():
        _skip("  SKIP test_guard_a_parallel_export_... (no capstone)")
    _run_forking(_EXPORT_SPREAD, CLEAN, str(tmp_path / "out"))


_EXPORT_BOUND = r"""import os, sys
from jadart import expr
from jadart.export import export
exporting = sys.modules["jadart.export"]
so, out = sys.argv[1:]
use, lift, cut = expr.use_target, expr.lift_function, exporting._pieces
told = os.open(out + ".told", os.O_WRONLY | os.O_CREAT | os.O_APPEND)
runs = []

def binding(tgt):
    # A target bound where another was: the lifter empties its memos here, of what
    # every operand it has met reads as.
    if tgt is not expr._T:
        os.write(told, f"{os.getpid()} bound\n".encode())
    return use(tgt)

def lifting(ann, *a, **kw):
    os.write(told, f"{os.getpid()} body\n".encode())
    return lift(ann, *a, **kw)

def cutting(*a):
    got = cut(*a)
    runs.append(len(got[0]))
    return got

expr.use_target, expr.lift_function, exporting._pieces = binding, lifting, cutting

def said():
    # by process: (bodies lifted, bindings between the first of them and the last)
    by = {}
    with open(out + ".told") as fh:
        for line in fh:
            pid, what = line.split()
            by.setdefault(int(pid), []).append(what)
    os.truncate(out + ".told", 0)
    for pid, seen in by.items():
        n = seen.count("body")
        first = seen.index("body") if n else 0
        last = len(seen) - seen[::-1].index("body") if n else 0
        by[pid] = n, seen[first:last].count("bound")
    return by

def tree(d):
    got = {}
    for at, _dirs, files in os.walk(d):
        for f in files:
            with open(os.path.join(at, f), "rb") as fh:
                got[os.path.relpath(os.path.join(at, f), d)] = fh.read()
    return got

# One process: bound once for the bodies of a file, not at each body.
stats = export(so, out + "1", app_only=True, jobs=1)
(bodies, bound), = said().values()
assert bodies > 3 * len(stats["files"]) > 0, (bodies, len(stats["files"]))
assert bound < len(stats["files"]), (bound, len(stats["files"]))
# Workers: each binds once for a run of bodies at most, and the parent lifts none.
export(so, out + "2", app_only=True, jobs=2)
by = said()
assert by.pop(os.getpid(), (0, 0))[0] == 0 and len(by) == 2, by
assert sum(n for n, _b in by.values()) == bodies > 3 * runs[0] > 0, (by, runs)
assert all(b <= runs[0] for _n, b in by.values()), (by, runs)
assert tree(out + "1") == tree(out + "2")
print("ok")
"""


def test_an_export_binds_the_lifters_tables_for_a_run_of_bodies(tmp_path):
    # x86_64 is not the target the lifter starts with, so each lift bound its tables
    # for itself and emptied, at its end, the memos of what its operands read as:
    # nothing learned from one body served the next, 4 to 8% of the time of an export.
    if not _capstone_available():
        _skip("  SKIP test_an_export_binds_the_lifters_tables_... (no capstone)")
    _run_forking(_EXPORT_BOUND, CLEAN_X64, str(tmp_path / "out"))


_EXPORT_PARTS = r"""import os, sys
from jadart import expr
from jadart.export import export
import jadart.workers as workers
exporting = sys.modules["jadart.export"]
so, out = sys.argv[1:]
cut, seen = exporting._pieces, []

def cutting(ks, sizes, *more):
    seen.append(list(zip(ks, sizes)))
    return cut(ks, sizes, *more)

exporting._pieces = cutting
told = os.open(out + ".told", os.O_WRONLY | os.O_CREAT | os.O_APPEND)
lift = expr.lift_function

def lifting(ann, *a, **kw):
    os.write(told, f"{os.getpid()}\n".encode())
    return lift(ann, *a, **kw)

def lifted():
    # how many bodies each process lifted since the last call
    by = {}
    with open(out + ".told") as fh:
        for line in fh:
            by[int(line)] = by.get(int(line), 0) + 1
    os.truncate(out + ".told", 0)
    return by

def tree(name, jobs, **how):
    top = os.path.join(out, name)
    export(so, top, jobs=jobs, app_only=True, **how)
    got = {}
    for d, _dirs, files in os.walk(top):
        for f in files:
            with open(os.path.join(d, f), "rb") as fh:
                got[os.path.relpath(os.path.join(d, f), top)] = fh.read()
    return got

def differ(a, b):
    return [k for k in sorted(set(a) | set(b)) if a.get(k) != b.get(k)][:5]

# The app's two longest classes hold 12 KB of code each, more than a class may have
# to go to one worker whole: each goes out as two runs of its methods, and no item of
# the work holds more than 8 KB then. With room for 16 KB none is cut.
Part = exporting._Part
one = tree("a", 1)
assert not seen                                 # one process cuts nothing
assert tree("b", 4) == one
parts = [(k, n) for k, n in seen[-1] if isinstance(k, Part)]
assert [(k.k.name, k.lo, k.hi) for k, _n in parts] == [
    ("HctSolver", 0, 5), ("HctSolver", 5, 13), ("Matrix4", 0, 24), ("Matrix4", 24, 36)]
assert max(n for _k, n in seen[-1]) == 8184 < exporting._CLASS_CODE == 8 << 10
exporting._CLASS_CODE = 16 << 10
assert tree("b2", 4) == one
assert not any(isinstance(k, Part) for k, _n in seen[-1])
assert max(n for _k, n in seen[-1]) == 12216

# Cut much shorter, most classes are in parts: the text of each is its parts' in
# order, at every tier, with the methods past max_methods left out and counted, and
# in the spelling of --dart, which is not made line by line.
exporting._CLASS_CODE = 300
for name, how in (("c", {}), ("d", {"max_methods": 5}), ("e", {"tier": 1}),
                  ("f", {"tier": 2})):
    want = one if not how else tree(name + "1", 1, **how)
    got = tree(name, 3, **how)
    assert got == want, (how, differ(got, want))
    assert sum(isinstance(k, Part) for k, _n in seen[-1]) > 50, how
spelled = tree("g1", 1, dart=True)
assert spelled != one and tree("g", 3, dart=True) == spelled

# A part no worker gave an answer for is printed by the first process, alone.
expr.lift_function = lifting
real = workers.spread

def losing(work, pieces, jobs, order=None):
    for n, got in enumerate(real(work, pieces, jobs, order)):
        yield got if n % 7 else None

workers.spread = losing
assert tree("h", 3) == one
by = lifted()
mine = by.pop(os.getpid())
assert len(by) == 3 and 0 < mine < sum(by.values()) / 3, (mine, by)
workers.spread = real

# Where the speller would not be between two bodies at the end of a part, the part
# has no answer and the class is printed whole by the first process.
apart, asked = exporting._apart, []

def never(lines, spans, pad):
    # not for the part a class begins with
    asked.append(apart(lines, spans, pad))
    return asked[-1] and not lines[0].startswith("class ")

exporting._apart = never
assert tree("i", 3, dart=True) == spelled
by = lifted()
assert by.pop(os.getpid()) > 0 and len(by) == 3, by
# Asked in this process too, of each first part before the class was printed whole,
# and nothing in this library stands in the way.
assert asked and all(asked)
exporting._apart = apart

# A body is printed at one depth in a worker and in the first process, in a part as
# in a whole class: with this little stack some bodies print flat.
expr.lift_function = lift
sys.setrecursionlimit(80)
low = tree("j1", 1)
assert low != one and tree("j", 3) == low
print("ok")
"""


def test_export_cuts_a_long_class_into_runs_of_its_methods(tmp_path):
    # A class was one piece of an export's work whatever its size. With 16 workers
    # the `-a` export of three apps of four ended when the worker with the slowest
    # class did, 0.2 to 0.5 s after a sixteenth of the work would have been done.
    if not _capstone_available():
        _skip("  SKIP test_export_cuts_a_long_class_... (no capstone)")
    _run_forking(_EXPORT_PARTS, CLEAN, str(tmp_path / "out"))


def test_a_part_of_a_class_is_spelled_alone_only_between_two_bodies():
    """`--dart` spells the lines of a class in one walk, which is in a body from a
    header to the brace under it. A part of a class is spelled by itself where that
    walk is between two bodies at each end of it: where every body export printed is
    one for the walk, and nothing else is."""
    from jadart.export import _apart
    head = "  f(a0) {  // 0x1000, 8 bytes"
    lines = ["class A {", "  x;   // @0x8", "", "  g();  // no code (inlined)",
             head, "    return a0;", "  }", "  h();  // no code (inlined)"]
    assert _apart(lines, [(5, 6)], "  ")
    assert _apart(lines[:4], [], "  ")
    # a line of the body that reads as its end
    assert not _apart(lines[:5] + ["  }"] + lines[5:], [(5, 7)], "  ")
    # a header the walk does not take for one, or takes at another depth
    assert not _apart(lines[:4] + ["  f(a0) {"] + lines[5:], [(5, 6)], "  ")
    assert not _apart(lines[:4] + [" " + head] + lines[5:], [(5, 6)], "  ")
    # a name that reads as a header, where export printed no body
    assert not _apart(lines + ["  k() {  // 0x2000, 4 bytes();  // no code"], [(5, 6)],
                      "  ")
    assert not _apart(["  k() {  // 0x2000, 4 bytes;   // @0x10"] + lines[4:],
                      [(2, 3)], "  ")


def test_export_prints_a_method_behind_a_patch_class_inside_its_class(tmp_path):
    """Function.owner is a Class or a PatchClass. A method behind a PatchClass was
    printed beside its class under `// class StackTrace`, and the class was empty."""
    _needs_capstone()
    from jadart.export import export
    export(CLEAN, str(tmp_path), tier=1)
    core = (tmp_path / "sources" / "dart" / "core.dart").read_text()
    assert re.search(r"^class StackTrace \{\n  current\(\) \{  // 0x[0-9a-f]+, ",
                     core, re.M)
    assert "// class StackTrace\n" not in core
    # A closure behind a PatchClass keeps the comment that names its function, which
    # a row inside a class does not have, so it stays beside the class.
    assert re.search(r"^// class Isolate, in _spawnCommon@\d+\n<anonymous closure>\(",
                     (tmp_path / "sources/dart/isolate.dart").read_text(), re.M)
    # A deduplicated mixin application's method stays in the file of the script it
    # was written in, under the name of its class, and is printed nowhere else.
    head = re.compile(r"^addStatusListener\(\) \{  // (0x[0-9a-f]+), ", re.M)
    text = (tmp_path / "sources/flutter/src/animation/animations.dart").read_text()
    at = [m.group(1) for m in head.finditer(text)]
    assert at and "// class _MixinApplication" in text
    seen = {}
    for folder, _dirs, files in os.walk(tmp_path / "sources"):
        for name in files:
            with open(os.path.join(folder, name), encoding="utf-8") as f:
                for m in re.finditer(r"\) \{  // (0x[0-9a-f]+), \d+ bytes", f.read()):
                    seen[m.group(1)] = seen.get(m.group(1), 0) + 1
    assert all(seen[a] == 1 for a in at)
    assert len(seen) > 8000 and max(seen.values()) == 1
