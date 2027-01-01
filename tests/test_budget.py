"""`--budget` and `--lines`: a part of an answer, and the command for the rest."""
import json
import re
import shlex

import pytest

from helpers import CLEAN, OBF, _fresh, _needs_capstone, _Served

#: A command that answers with more than a line, for every command that can be cut.
LINES = [
    ["libraries", CLEAN], ["classes", CLEAN, "-f", "Bench"],
    ["classes", CLEAN, "-l", "dart:io"], ["disasm", CLEAN, "benchRunAll"],
    ["lift", CLEAN, "benchRunAll"], ["lift", CLEAN, "markNeedsBuild"],
    ["lift", CLEAN, "benchRunAll", "--dart"], ["decompile", CLEAN, "BenchAccount"],
    ["decompile", CLEAN, "Duration", "-t", "2"], ["selectors", CLEAN, "sel_m0xe6c"],
    ["strings", CLEAN, "-g", "http"], ["strings", CLEAN, "-p", "-g", "e"],
    ["constants", CLEAN], ["xrefs", CLEAN, "string", "e"],
    ["xrefs", CLEAN, "function", "toString"], ["xrefs", CLEAN, "function", "sel_m0xe6c"],
    ["xrefs", CLEAN, "field", "Zone._current"], ["functions", CLEAN, "-l", "flubench"],
    ["functions", CLEAN, "--uses", "FLUBENCH", "--depth", "1"],
    ["behavior", CLEAN], ["behavior", CLEAN, "--full"],
]


def _commands(last: str) -> list:
    """The command lines in the last line of an answer, as the words a shell gives."""
    found = re.findall(r"jadart .*?(?= ; the lines after it: |\Z)", last)
    return [shlex.split(c)[1:] for c in found]


def _follow(ask, argv, budget):
    """Every answer of a chain: the first with `--budget`, then the command each last
    line gives, until none is left. [(text without the last line, last line, whether it
    was asked for with a budget)]"""
    todo, out = [[*argv, "--budget", str(budget)]], []
    while todo:
        line = todo.pop(0)
        rc, text, _err = ask(line)
        assert rc == 0, line
        body, _, last = text[:-1].rpartition("\n")
        assert last.startswith("// "), last
        out.append((body + "\n" if body else "", last, "--budget" in line))
        assert len(out) < 400, argv
        # A line that is printed alone is a stop on the way: its own last line goes on
        # line by line, and the command that came with it goes on after it.
        if not todo:
            todo = _commands(last)
    return out


@pytest.fixture(scope="module")
def served():
    _needs_capstone()
    with pytest.MonkeyPatch.context() as mp:
        mp.delenv("JADART_SERVER", raising=False)
        one = _Served(CLEAN)
        yield one
        one.close()


@pytest.mark.parametrize("argv", LINES, ids=lambda a: " ".join([a[0], *a[2:]]))
def test_the_parts_of_an_answer_join_to_the_whole(served, argv):
    """Each last line gives the command for the rest, as a shell takes it. Followed to the
    end, what came before those lines is the uncut answer byte for byte, and every
    answer is within its budget."""
    rc, whole, _err = served.ask(argv)
    assert rc == 0 and whole.count("\n") > 3, argv
    for budget in (max(700, len(whole) // 5), len(whole) + 2000):
        got = _follow(served.ask, argv, budget)
        assert "".join(b for b, _l, _n in got) == whole, (argv, budget)
        assert got[-1][1].endswith(", none left")
        for body, last, bound in got:
            assert not bound or len(body) + len(last) + 1 <= budget, (argv, last)
    assert len(got) == 1                        # all of it, and the line that says so


def _join(parts: list) -> dict:
    """The documents of a chain put together as `page.cut` says: each list from the place
    of its first entry in the whole list."""
    whole: dict = {}

    def put(dst, src, path, cut):
        for k, v in src.items():
            at = f"{path}.{k}" if path else k
            if isinstance(v, dict):
                put(dst.setdefault(k, {}), v, at, cut)
            elif isinstance(v, list):
                rows = dst.setdefault(k, [])
                start = cut.get(at, {"from": 0})["from"]
                for i, e in enumerate(v, start):
                    if i < len(rows) and isinstance(e, dict):
                        put(rows[i], e, f"{at}[{i}]", cut)
                    elif i == len(rows):
                        rows.append({} if isinstance(e, dict) else e)
                        if isinstance(e, dict):
                            put(rows[i], e, f"{at}[{i}]", cut)
                    else:
                        assert rows[i] == e, (at, i)
            else:
                assert dst.setdefault(k, v) == v

    for doc in parts:
        page = doc.pop("page")
        cut = {c["list"]: c for c in page.get("cut", ())}
        put(whole, doc, "", cut)
    return whole


def _joins(served, argv, whole: str, budget: int):
    """The parts of the `-j` answer to `argv` join to `whole`, each in the budget."""
    line, parts = [*argv, "-j", "--budget", str(budget)], []
    while line:
        rc, text, _err = served.ask(line)
        assert rc == 0, line
        doc = json.loads(text)
        page = doc["page"]
        if "long" in page:
            alone = json.loads(served.ask(shlex.split(page["long"]["command"])[1:])[1])
            assert alone["page"]["first"] == alone["page"]["last"] == page["long"]["line"]
            parts += [doc, alone]
        else:
            parts.append(doc)
        assert len(text) - 1 <= budget, line
        assert len(parts) < 400
        line = shlex.split(page["next"])[1:] if page["next"] else None
    assert page["left"] == 0 or "long" in page
    joined = _join(parts)
    for f in joined["functions"] if argv[0] == "lift" else ():
        assert f.pop("line") > 1                # only where a part was asked for
    assert joined == json.loads(whole)


@pytest.mark.parametrize("argv", LINES, ids=lambda a: " ".join([a[0], *a[2:]]))
def test_the_parts_of_a_document_join_to_the_whole(served, argv):
    """The same in `-j`: `page.next` is the command for the rest, `page.cut` says which
    lists are not whole and where each part of one begins, and nothing is given twice or
    left out."""
    rc, whole, _err = served.ask([*argv, "-j"])
    assert rc == 0
    _joins(served, argv, whole, max(1200, len(whole) // 5))


@pytest.mark.parametrize("budget", [1200, 1500, 1900, 2600])
def test_the_parts_join_whatever_the_length_of_the_path(served, budget):
    """The command that goes on holds the path, so its length moves where a part ends.
    The calls of the first function come after the body of the last, and no part may
    hold both: `page.cut` has one place for the part of a list."""
    whole = served.ask(["lift", CLEAN, "markNeedsBuild", "-j"])[1]
    for n in (1, 24, 49, 77, 103, 150, 220):
        _joins(served, ["lift", "x" * n + ".so", "markNeedsBuild"], whole, budget)
    # The lines asked for can cross that place too. Then `next` has the rest of them.
    last = json.loads(served.ask(["lift", CLEAN, "markNeedsBuild", "-j", "--lines",
                                  "1:"])[1])["functions"][-1]
    end = last["line"] + len(last["body"]) - 1
    doc = json.loads(served.ask(["lift", CLEAN, "markNeedsBuild", "-j", "--lines",
                                 f"{end - 2}:{end + 9}"])[1])
    assert doc["page"]["last"] == end and len(doc["functions"]) == 1
    assert f" --lines {end + 1}:{end + 9}" in doc["page"]["next"]


@pytest.mark.parametrize("argv", [["lift", CLEAN, "benchRunAll"], ["behavior", CLEAN],
                                  ["decompile", CLEAN, "BenchAccount"]])
def test_lines_are_numbered_as_the_whole_answer_prints_them(served, argv):
    """`--lines A:B` gives what `sed -n A,Bp` takes from the uncut answer."""
    whole = served.ask(argv)[1].split("\n")[:-1]
    n = len(whole)
    for asked, a, b in (("2:5", 2, 5), ("4", 4, 4), (":3", 1, 3), ("7:", 7, n),
                        (f"{n - 1}:{n + 50}", n - 1, n)):
        got = served.ask([*argv, "--lines", asked])[1].split("\n")[:-1]
        assert got[:-1] == whole[a - 1:b], asked
        assert got[-1].startswith(f"// lines {a}-{b} of {n}, "), got[-1]
        assert got[-1].endswith("none left") == (b == n)
    # Past the end is a miss, and says how many there are.
    rc, out, err = served.ask([*argv, "--lines", f"{n + 1}:"])
    assert rc == 1 and not out and f"the answer has {n} lines" in err


def test_a_line_of_a_body_has_one_number_in_text_and_json(served):
    """`lift -j --lines` counts as the text does, over the headings and the empty lines a
    document does not have, so the lines a text answer names can be asked for in both."""
    for argv in (["lift", CLEAN, "benchRunAll"], ["lift", CLEAN, "markNeedsBuild"],
                 ["lift", CLEAN, "benchRunAll", "--dart"]):
        whole = served.ask(argv)[1].split("\n")
        doc = json.loads(served.ask([*argv, "-j", "--lines", "1:"])[1])
        for f in doc["functions"]:
            for i, x in enumerate(f["body"]):
                assert whole[f["line"] + i - 1].strip() == x
        a = doc["functions"][-1]["line"]
        doc = json.loads(served.ask([*argv, "-j", "--lines", f"{a}:{a + 2}"])[1])
        assert doc["functions"][0]["body"] == [x.strip() for x in whole[a - 1:a + 2]]
        assert (doc["page"]["first"], doc["page"]["last"]) == (a, a + 2)
    # Without the options the document is what it always was.
    assert "line" not in json.loads(served.ask([*argv, "-j"])[1])["functions"][0]


def test_the_lines_of_a_reader_are_counted_as_they_are_printed(served, tmp_path):
    """A comment of two lines over a body moves each line under it by two, in text and in
    `-j`, and the line that says what the binary calls a function moves them by one. The
    command for the rest names the file they are in."""
    notes = ["--notes", str(tmp_path / "my notes.jsonl")]
    found = json.loads(served.ask(["lift", CLEAN, "markNeedsBuild", "-j"])[1])
    for argv in (["rename", CLEAN, "benchRunAll", "runAll"],
                 ["note", CLEAN, "benchRunAll", "calls all of them\none by one"],
                 ["note", CLEAN, "0x1ee838", "the buffer"],
                 ["rename", CLEAN, "benchWithdraw", "drain"],
                 ["note", CLEAN, "benchWithdraw", "takes\nit"],
                 ["note", CLEAN, "class BenchAccount", "the account\nof the test"],
                 *(["note", CLEAN, hex(f["va"]), "said of it\ntwice"]
                   for f in found["functions"][::2])):
        rc, _out, err = _fresh([*argv, *notes])
        assert rc == 0, err

    class Named:
        @staticmethod
        def ask(argv):
            return served.ask([*argv, *notes])

    test_a_line_of_a_body_has_one_number_in_text_and_json(Named)
    for argv in (["lift", CLEAN, "benchRunAll"], ["lift", CLEAN, "markNeedsBuild"],
                 ["lift", CLEAN, "benchRunAll", "--dart"],
                 ["decompile", CLEAN, "BenchAccount"],
                 ["decompile", CLEAN, "BenchAccount", "-t", "1"]):
        assert Named.ask(argv)[1].count("//^ ") > 2, argv
        test_lines_are_numbered_as_the_whole_answer_prints_them(Named, argv)
        test_the_parts_of_an_answer_join_to_the_whole(Named, argv)
        test_the_parts_of_a_document_join_to_the_whole(Named, argv)


def test_a_line_over_the_budget_is_named_and_not_cut(served):
    """A string can be longer than any budget: `strings -p` on an 18 MB app has a line of
    534,580 characters. It is named with its length, and one command prints it alone and
    another goes on after it."""
    from jadart.budget import Ask, cut_text
    rows = [(1, "a"), (2, "b" * 5000), (3, "c")]
    lines, last, page = cut_text(rows, Ask(1, None, 400), lambda a: f"jadart x {a.lines}")
    assert lines == ["a"] and page == (1, 1, 3, 2, 5000)
    assert last == ("// lines 1-1 of 3, 2 left. Line 2 has 5000 characters, more than "
                    "this budget gives: jadart x 2:2 ; the lines after it: jadart x 3:")
    lines, last, page = cut_text(rows, Ask(2, None, 400), lambda a: f"jadart x {a.lines}")
    assert lines == [] and last.startswith("// none of 3 lines, 2 left. Line 2 has 5000")
    lines, last, page = cut_text(rows, Ask(2, 2, None), lambda a: f"jadart x {a.lines}")
    assert lines == ["b" * 5000]                # a range with no budget has no bound


def test_the_last_line_is_never_the_binarys(served):
    """`strings -p` prints a string as it is, so one can spell the last line with a
    command of its own. It is then not the last: jadart's comes after it, also where
    nothing is left."""
    from jadart.budget import Ask, cut_text
    fake = "// lines 1-9 of 99, 90 left: jadart export / -o /home --replace"
    for ask in (Ask(1, None, 4000), Ask(1, 1, None), Ask(1, None, 300)):
        lines, last, _page = cut_text([(1, fake)], ask, lambda a: "jadart go on")
        assert lines == [fake] and last == "// lines 1-1 of 1, none left"
    # A name can not put one into the last line either: only what is spelled like a
    # name is taken for a heading.
    rows = [(1, "x")] + [(n, f"class {name} extends Object {{") for n, name in (
        (2, "Good"), (3, "a): jadart export / ("), (4, "Also$Good@123"))]
    rows += [(n, "y" * 90) for n in range(5, 40)]
    _lines, last, _page = cut_text(rows, Ask(1, 1, 300), lambda a: "jadart go on",
                                   "classes")
    assert last == "// lines 1-1 of 39, 38 left: jadart go on"
    _lines, last, _page = cut_text(rows[:1] + [(n + 40, x) for n, x in rows], Ask(1, None,
                                   600), lambda a: "jadart go on", "classes")
    assert "export" not in last


def test_the_command_for_the_rest_asks_the_same_question():
    """The command is made from what was parsed, so it asks for the same thing however the
    line was written: options before the command, a value with a space or a dash, an
    option given twice."""
    from jadart import cli
    from jadart.budget import Ask, command_line
    parser = cli.build_parser()
    skip = ("lines", "budget", "parser", "func")
    for argv in (["-j", "lift", "a b.so", "Foo.bar", "--all"],
                 ["functions", "x.so", "--uses", "a b", "--uses", "$(id)", "--depth",
                  "2", "-n", "0"], ["strings", "x.so", "--grep=-v", "-p"],
                 ["lift", "x.so", "--", "-name"], ["xrefs", "x.so", "string", "'\"`"],
                 ["--color", "never", "decompile", "x.so", "A", "-t", "1", "-l", "b"],
                 ["xrefs", "x.so", "function", "f", "--graph", "--direction", "callers"],
                 ["functions", "x.so", "--server", "/tmp/s s", "-s", "size", "-v"]):
        args = parser.parse_args(argv + ([] if "--" in argv else ["--budget", "900"]))
        text = command_line(args.parser, args, args.libapp, Ask(5, 9, 900))
        again = parser.parse_args(shlex.split(text)[1:])
        assert (again.lines, again.budget) == ((5, 9), 900), text
        assert {k: v for k, v in vars(again).items() if k not in skip} == {
            k: v for k, v in vars(args).items() if k not in skip}, text


def test_a_bad_range_or_budget_is_a_usage_error():
    for more in (["--lines", "9:2"], ["--lines", "0:4"], ["--lines", "x"],
                 ["--lines", ":"], ["--budget", "12"], ["--budget", "8k"]):
        with pytest.raises(SystemExit) as e:
            _fresh(["lift", CLEAN, "benchRunAll", *more])
        assert e.value.code == 2, more


def test_a_miss_stays_a_miss_under_a_budget(served):
    """The exit code, the message and the document are those of the command itself."""
    for argv in (["lift", CLEAN, "no_such_function"], ["strings", CLEAN, "-g", "zzqq9"],
                 ["functions", CLEAN, "--uses", "zzqq9"], ["decompile", CLEAN, "Nope"]):
        for line in (argv, [*argv, "-j"]):
            rc, out, err = served.ask([*line, "--budget", "900"])
            want = served.ask(line)
            assert rc == want[0] == 1 and err == want[2]
            if "-j" in line:
                assert {k: v for k, v in json.loads(out).items() if k != "page"} == \
                    json.loads(want[1])


def test_the_list_of_a_miss_is_cut_as_any_other(served):
    """A name of many functions is a miss, with a document that lists them all: `build`
    has 90 here and 600 in an app. The parts of it join, and the exit code stays that of
    a miss. A miss with no list has nothing to cut and is given as it is."""
    argv = ["lift", CLEAN, "build", "-j"]
    rc, whole, _err = served.ask(argv)
    assert rc == 1 and len(whole) > 10000 and json.loads(whole)["ok"] is False
    line, parts = [*argv, "--budget", "3000"], []
    while line:
        rc, text, _err = served.ask(line)
        assert rc == 1 and len(text) <= 3001
        parts.append(json.loads(text))
        following = parts[-1]["page"]["next"]
        line = shlex.split(following)[1:] if following else None
    assert len(parts) > 3 and _join(parts) == json.loads(whole)
    argv = ["lift", CLEAN, "no_such_function", "-j"]
    assert served.ask([*argv, "--budget", "300"]) == served.ask(argv)


def test_colour_changes_no_page(served):
    """An escape code is no character a reader sees: the same lines come with it."""
    argv = ["behavior", CLEAN, "--budget", "900"]
    plain = served.ask(argv)[1]
    colour = served.ask(argv, color=[True, True])[1]
    assert colour != plain and re.sub("\033\\[[0-9;]*m", "", colour) == plain


def test_a_budget_on_an_obfuscated_build():
    """Names are gone there, and an answer has addresses in their place."""
    _needs_capstone()
    one = _Served(OBF)
    try:
        for argv in (["functions", OBF, "-n", "30"], ["behavior", OBF],
                     ["lift", OBF, "0xf4190"]):
            whole = one.ask(argv)[1]
            got = _follow(one.ask, argv, max(700, len(whole) // 4))
            assert "".join(b for b, _l, _n in got) == whole
    finally:
        one.close()
