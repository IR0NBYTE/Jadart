"""`export --index`: index.txt, one line for each function of the tree."""
import json
import os
import re
import subprocess
import sys

import pytest

import jadart
from jadart import treeindex

from helpers import CLEAN, OBF, _fresh, _needs_capstone

COLUMNS = ("address", "at", "lines", "name", "size", "callers", "virtual", "callees",
           "behavior", "strings")

_EXPORTS = """
import importlib, json, os, sys
exporting = importlib.import_module("jadart.export")

def tree(top):
    got = {}
    for d, _ds, fs in os.walk(top):
        for f in fs:
            with open(os.path.join(d, f), "rb") as fh:
                got[os.path.relpath(os.path.join(d, f), top)] = fh.read()
    return got

lib, top, how = sys.argv[1], sys.argv[2], json.loads(sys.argv[3])
# Classes go out in parts of a few methods, so that a line of a part is counted on from
# the parts before it.
exporting._CLASS_CODE = 300
plain = os.path.join(top, "plain")
exporting.export(lib, plain, jobs=4, **how)
for jobs in (1, 4):
    stats = exporting.export(lib, os.path.join(top, str(jobs)), jobs=jobs, index=True,
                             **how)
one, four, without = (tree(os.path.join(top, x)) for x in ("1", "4", "plain"))
assert one == four, [k for k in one if one[k] != four.get(k)][:5]
index, summary = one.pop("index.txt"), one.pop("summary.txt").decode()
said = f"index       {stats['indexed']} functions, a line for each, in index.txt\\n"
assert index.count(b"\\n") == stats["indexed"] + 1 and said in summary
# The option adds that file and that line, and changes nothing else.
assert summary.replace(said, "") == without.pop("summary.txt").decode()
assert one == without
print("ok")
"""


def _index(out) -> list:
    """The rows of an index.txt, as dicts of COLUMNS."""
    with open(os.path.join(out, "index.txt"), encoding="utf-8", newline="") as fh:
        head, *lines = fh.read().split("\n")
    assert head == treeindex.HEAD and lines.pop() == ""
    for ln in lines:
        assert ln.count("\t") == len(COLUMNS) - 1 and ln.isprintable() or not re.search(
            r"[\x00-\x08\x0a-\x1f\x7f]", ln), ln
    return [dict(zip(COLUMNS, ln.split("\t"))) for ln in lines]


def _check(out) -> int:
    """Every row of the index against the tree beside it: the line it names begins the
    function, as many lines as it says are its text, and its strings are in them. Every
    function of the tree has a row. Returns how many rows have code."""
    files, seen, bodies = {}, {}, 0
    for r in _index(out):
        file, _, line = r["at"].rpartition(":")
        if file not in files:
            with open(os.path.join(out, *file.split("/")), encoding="utf-8") as fh:
                files[file] = fh.read().split("\n")
        first, n = int(line) - 1, int(r["lines"])
        text = files[file][first:first + n]
        assert len(text) == n and not seen.setdefault(file, set()) & {first}, r
        seen[file].add(first)
        if r["address"] == "-":
            assert n == 1 and "();  // " in text[0] and r["size"] == "no code", r
            continue
        bodies += 1
        assert f" {{  // {r['address']}, {r['size']} bytes" in text[0], (r, text[0])
        pad = text[0][:len(text[0]) - len(text[0].lstrip())]
        assert text[-1] == pad + "}" and pad + "}" not in text[1:-1], r
        said = re.sub(r" ?\+\d+$", "", r["strings"])
        for s in re.findall(r'"(?:[^"\\]|\\.)*"', said):
            whole = "\n".join(text)
            assert s in whole or s.endswith('..."') and s[:-4] in whole, (r, s)
    for file, lines in files.items():
        for i, ln in enumerate(lines):
            if re.search(r" \{  // (isolate\+)?0x[0-9a-f]+, \d+ bytes", ln):
                assert i in seen[file], (file, ln)
    return bodies


@pytest.mark.parametrize("lib, how, least", [
    (CLEAN, {"app_only": True}, 12), (CLEAN, {"app_only": True, "dart": True}, 12),
    (CLEAN, {"app_only": True, "tier": 2}, 12), (CLEAN, {"tier": 1}, 8000),
    (CLEAN, {"tier": 1, "max_methods": 3}, 4000), (OBF, {"tier": 1}, 7000)],
    ids=["app", "dart", "tier 2", "all", "some methods", "obfuscated"])
def test_each_line_says_where_its_function_is(tmp_path, lib, how, least):
    """Whatever the options and the number of processes. The tree is the one an export
    without `--index` writes."""
    _needs_capstone()
    top = os.path.dirname(os.path.dirname(os.path.abspath(jadart.__file__)))
    out = subprocess.run([sys.executable, "-W", "error", "-c", _EXPORTS, lib,
                          str(tmp_path), json.dumps(how)], capture_output=True, text=True,
                         env=dict(os.environ, PYTHONPATH=top), timeout=900)
    assert out.returncode == 0 and out.stdout == "ok\n", out.stderr[-2000:]
    assert _check(tmp_path / "1") >= least


@pytest.fixture(scope="module")
def app(tmp_path_factory):
    """The app's own code of the clean build, exported by the command."""
    _needs_capstone()
    out = tmp_path_factory.mktemp("index") / "out"
    rc, text, _err = _fresh(["export", CLEAN, "-a", "-q", "--index", "-o", str(out)])
    assert rc == 0 and re.search(r"/index\.txt +\d+ functions, one a line", text), text
    return out, {r["name"]: r for r in _index(out)}


def test_the_counts_are_the_ones_the_commands_give(app):
    """Callers and callees as `functions` counts them, behaviours as `behavior` lists the
    function under them."""
    _out, rows = app
    table = {f"0x{f['va']:x}": f for f in json.loads(
        _fresh(["functions", CLEAN, "-n", "0", "-j"])[1])["functions"]}
    lists = {}
    for cat in json.loads(_fresh(["behavior", CLEAN, "-j"])[1])["categories"]:
        for call in cat["calls"]:
            for c in call["callers"]:
                if c["kind"] != "virtual":
                    lists.setdefault(f"0x{c['va']:x}", set()).add(cat["id"])
    assert lists
    said = 0
    for r in rows.values():
        if r["address"] == "-":
            assert (r["callers"], r["virtual"], r["callees"]) == ("-",) * 3
            continue
        f = table[r["address"]]
        assert (r["callers"], r["callees"], r["size"]) == tuple(map(str, (
            f["callers"], f["callees"], f["size"]))), r
        want = lists.get(r["address"], set())
        assert set(filter("-".__ne__, r["behavior"].split(","))) == want, r
        said += bool(want)
    assert said and rows["benchDecodeFlag"]["behavior"] == "encoding"
    assert rows["benchRunAll"]["callees"] == "17"


def test_who_may_call_it_is_counted_by_the_selectors_it_fits(app):
    """As `context` names them and the `vin` of `functions` counts them, for each row: a
    number, `N+` where more may be, and `?` where it is not known."""
    _out, rows = app
    for name, n in (("_FluBenchPageState@310063981.build", 1),
                    ("FluBenchPage.createState", 1), ("benchRunAll", 0)):
        doc = json.loads(_fresh(["context", CLEAN, rows[name]["address"], "-j"])[1])
        assert sum(one["count"] for one in doc["virtual_callers"]) == n, name
        assert rows[name]["virtual"] == str(n), rows[name]
    table = {f"0x{f['va']:x}": f for f in json.loads(
        _fresh(["functions", CLEAN, "-n", "0", "-j"])[1])["functions"]}
    more = 0
    for r in rows.values():
        f = table.get(r["address"])
        if f is not None:
            plus = f["virtual_callers_shared"] or not f["virtual_callers_complete"]
            assert r["virtual"] == f"{f['virtual_callers']}{'+' if plus else ''}", r
            more += bool(plus)
    assert more


def test_the_row_the_docs_show_is_in_the_index(app):
    """An agent reads the columns off the example, so it has to be a row of this build."""
    _out, rows = app
    top = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
    for name in ("docs/usage.md", "skills/flutter-reverse-engineering/reference/"
                                  "scripting.md"):
        with open(os.path.join(top, name), encoding="utf-8") as fh:
            (shown,) = [ln.rstrip("\n").split("\t") for ln in fh
                        if re.match(r"0x[0-9a-f]+\t", ln)]
        assert dict(zip(COLUMNS, shown)) == rows[shown[3]], name


def test_a_name_says_what_the_function_is(app):
    """A method with its class, a closure with the function it is written in, and a
    tear-off apart from the method whose name it has."""
    _out, rows = app
    state = "_FluBenchPageState@310063981"
    assert {"BenchAccount.benchWithdraw", f"{state}.build", f"{state}._run@310063981",
            f"{state}._run@310063981 (tear-off)", "FluBenchApp.build",
            f"{state}.<anonymous closure> in _run@310063981",
            "<anonymous closure> in benchMakeAdder"} <= set(rows)
    assert rows["FluBenchApp.build"]["strings"] == '"FluBench"'


def test_what_a_reader_wrote_is_no_string_of_the_binary(app, tmp_path):
    """A comment over a body can have a word in quotes, and the row of the function has
    the strings of the binary alone. A name that was given stands before the one the
    binary has, and the lines of a comment are counted where the functions are."""
    _out, rows = app
    notes, secret = str(tmp_path / "n.jsonl"), rows["benchCheckSecret"]
    for argv in (["rename", CLEAN, "benchCheckSecret", "checkPin"],
                 ["note", CLEAN, "benchCheckSecret", 'the "PIN" of "page 2"\nand "more"'],
                 ["note", CLEAN, "0x1eedbc", '"here"'],
                 ["rename", CLEAN, "0x1eec70", "onAdd"]):
        rc, _text, err = _fresh([*argv, "--notes", notes])
        assert rc == 0, err
    out = tmp_path / "out"
    rc, _text, err = _fresh(["export", CLEAN, "-a", "-q", "--index", "-o", str(out),
                             "--notes", notes])
    assert rc == 0 and _check(out) >= 12, err
    named = {r["address"]: r for r in _index(out) if r["address"] != "-"}
    for r in rows.values():
        now = named.get(r["address"], r)
        assert [now[k] for k in COLUMNS if k not in ("at", "lines", "name")] == [
            r[k] for k in COLUMNS if k not in ("at", "lines", "name")], (r, now)
    now = named[secret["address"]]
    assert now["name"] == "checkPin^ (benchCheckSecret)"
    assert now["strings"] == secret["strings"] == '"FLUBENCH{str_literal_compare}"'
    # Its name in the binary and the three lines of the reader.
    assert int(now["lines"]) == int(secret["lines"]) + 4
    assert "onAdd^ (<anonymous closure> in benchMakeAdder)" in {
        r["name"] for r in named.values()}


def test_the_strings_of_a_line_are_bounded_and_counted():
    """A row is what grep prints, so no function fills an answer with its strings. A
    literal is cut at no escape, and what is left out is counted."""
    lines = [f'  t{i} = f("s{i}", "", "s{i}");' for i in range(200)]
    got, more = treeindex.strings_in(lines)
    assert got == [f'"s{i}"' for i in range(len(got))] and len(got) + more == 200
    assert len(" ".join(got)) <= 240 < len(" ".join(got)) + 6
    for n in range(60, 90):
        (one,), more = treeindex.strings_in(['x("' + "a" * n + "\\\\" * 20 + '");'])
        assert not more and len(one) <= 80, one
        assert re.fullmatch(r'"(?:[^"\\]|\\.)*"', one), one
    assert treeindex.strings_in(["  return t1;"]) == ([], 0)


def test_only_an_index_of_an_export_is_replaced(app, tmp_path):
    """An export without `--index` leaves none, and an index.txt of the user's own beside
    the tree is nothing an export wrote."""
    from jadart.export import _previous_export
    out, _rows = app
    assert "index.txt" in _previous_export(str(out))
    assert _previous_export(str(out))[-1] == "summary.txt"
    (tmp_path / "index.txt").write_text("my own notes\n")
    assert _previous_export(str(tmp_path)) == []
    (tmp_path / "index.txt").write_bytes(b"\xff\xfe\x00")
    assert _previous_export(str(tmp_path)) == []


def test_what_could_not_be_counted_is_not_zero():
    """With no call graph `0` would say that nothing calls a function."""
    row = {"address": "0x10", "file": "sources/a.dart", "line": 3, "lines": 2,
           "name": "f", "size": 8, "callers": None, "virtual_callers": None,
           "callees": None, "behavior": [], "strings": [], "more_strings": 0}
    assert treeindex.text([row])[1] == "0x10\tsources/a.dart:3\t2\tf\t8\t?\t?\t?\t-\t-"
