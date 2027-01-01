"""What a search takes: text first, a regular expression where nothing has it as typed,
and what a search that found nothing says (#792)."""
import json
import os
import re

import pytest

from helpers import CLEAN, OBF, _fresh, _needs_capstone

from jadart.pattern import expression, having

BOTH = "Withdraw|Secret"


def _lines(*argv):
    rc, out, err = _fresh(argv)
    assert rc == 0, (argv, err)
    return out.splitlines()


def _doc(*argv):
    return json.loads(_fresh(["-j", *argv])[1])


def _strings():
    from jadart.snapshot import walk_isolate
    return walk_isolate(CLEAN, full=True)["strings"]


def test_a_pattern_is_text_and_an_expression_only_where_no_text_has_it():
    def found(rows, pattern, fold=False):
        return having(rows, pattern, lambda row: (row,), fold)
    rows = ["a|b", "a", "b", "x.y", "xzy", "[]", "A"]
    assert found(rows, "a|b") == (["a|b"], False)
    assert found(rows, "x.y") == (["x.y"], False)
    assert found(rows, "[]") == (["[]"], False)
    assert found(rows[1:], "a|b") == (["a", "b"], True)
    assert found(rows[1:], "a|b", fold=True) == (["a", "b", "A"], True)
    assert found(["xzy", "q"], "x.y") == (["xzy"], True)
    assert found(["login", "log in"], "^log ?in$") == (["login", "log in"], True)
    # No expression, a broken one, and one that every text would fit.
    for pattern in ("ab", "", "(a", "[a", "*", "a**", "a|", ".*", "x*", "^", "(?", "\\"):
        assert expression(pattern) is None, pattern
        assert found(["q"], pattern) == ((["q"], False) if not pattern else ([], False))


#: Searches of each command, and how to read the names off its answer.
SEARCHES = [
    (("strings", "-g"), "strings", str),
    (("functions", "-n", "0", "-f"), "functions", lambda f: f["pc_offset"]),
    (("symbols", "-n", "0", "-f"), "functions", lambda s: s["pc_offset"]),
    (("xrefs", "string"), "entries", lambda e: e["pool_offset"]),
    (("functions", "-n", "0", "--uses"), "functions", lambda f: f["pc_offset"]),
]


@pytest.mark.parametrize("argv,key,of", SEARCHES, ids=[" ".join(s[0]) for s in SEARCHES])
def test_alternatives_find_what_each_finds_alone(argv, key, of):
    """`a|b` is what two searches find, and the answer says how it was read."""
    if argv[0] in ("functions", "symbols", "xrefs"):
        _needs_capstone()
    one, two = (("Overflow", "FLUBENCH") if "string" in argv or "--uses" in argv
                else ("Withdraw", "CheckSecret"))

    def ask(text, *more):
        command = [argv[0], CLEAN, *argv[1:], text, *more]
        return json.loads(_fresh(["-j", *command])[1]), _fresh(command)[1]
    docs = [ask(text)[0] for text in (one, two)]
    assert all(doc["ok"] and "read_as" not in doc for doc in docs)
    alone = [{of(x) for x in doc[key]} for doc in docs]
    both, text = ask(f"{one}|{two}")
    assert alone[0] and alone[1] and {of(x) for x in both[key]} == alone[0] | alone[1]
    assert both["read_as"] == "regular expression"
    assert "read as a regular expression" in text
    assert "regular expression" not in ask(one)[1]


def test_alternatives_in_the_names_of_classes_and_libraries():
    doc = _doc("classes", CLEAN, "-f", "^BenchAccount$|^FluBenchApp$")
    assert [k["name"] for k in doc["classes"]] == ["FluBenchApp", "BenchAccount"] or \
        {k["name"] for k in doc["classes"]} == {"FluBenchApp", "BenchAccount"}
    assert doc["read_as"] == "regular expression"
    text = _lines("classes", CLEAN, "-f", "^BenchAccount$|^FluBenchApp$")
    assert [ln for ln in text if ln.startswith("class ")] == [
        "class BenchAccount {", "class FluBenchApp extends StatelessWidget {"]
    assert "// 2 match the filter, read as a regular expression" in "\n".join(text)
    doc = _doc("libraries", CLEAN, "-g", "flubench.*main|/equality")
    assert {x["url"] for x in doc["libraries"]} == {
        "package:flubench_corpus/main.dart", "package:collection/src/equality.dart"}
    assert "read as a regular expression" in _lines(
        "libraries", CLEAN, "-g", "flubench.*main|/equality")[0]
    assert _fresh(["libraries", CLEAN, "-g", "nope|neither"])[0] == 1


def test_guard_a_text_that_is_there_finds_what_it_did():
    """Names and literals are full of what an expression is spelled with."""
    strings = _strings()
    from jadart.fill import printable
    for text in ("[]", "get:", "==", "_Uint8ArrayView@", ").", "?", "$", "(", "*", "[]=",
                 ".", "\\n", "FLUBENCH{", "Withdraw"):
        want = sorted({s for s in strings if text in s or text in printable(s)})
        doc = _doc("strings", CLEAN, "-g", text)
        assert doc["strings"] == want and "read_as" not in doc, text
        assert _fresh(["strings", CLEAN, "-g", text])[0] == (0 if want else 1), text


def test_a_pattern_that_is_nowhere_is_still_a_miss():
    for argv in (["strings", CLEAN, "-g", "zzqq|qqzz"], ["strings", CLEAN, "-g", "(zzqq"],
                 ["libraries", CLEAN, "-g", "zzqq|qqzz"],
                 ["xrefs", CLEAN, "string", "zzqq|qqzz"]):
        if argv[0] == "xrefs":
            _needs_capstone()
        rc, out, err = _fresh(argv)
        assert rc == 1 and "regular expression" not in out + err, argv


def test_a_search_says_what_is_there_in_another_case():
    """`0 hits` for `withdraw` reads as if an app with `benchWithdraw` had none."""
    text = _fresh(["strings", CLEAN, "-g", "withdraw"])
    assert text[0] == 1 and "0 hits, 1 in another case (-i)" in text[1]
    assert _doc("strings", CLEAN, "-g", "withdraw")["in_another_case"] == 1
    rc, out, err = _fresh(["strings", CLEAN, "-p", "-g", "withdraw"])
    assert (rc, out) == (1, "") and "1 in another case (-i)" in err
    assert "1 in another case (-i)" in "\n".join(
        _lines("classes", CLEAN, "-f", "benchaccount"))
    assert "in another case (-i)" in _fresh(["libraries", CLEAN, "-g", "FLUBENCH"])[2]
    # Nothing to say where there is none, and none of it where something is found.
    assert "another case" not in _fresh(["strings", CLEAN, "-g", "zzqq"])[1]
    assert "another case" not in _fresh(["strings", CLEAN, "-g", "Withdraw"])[1]


def test_the_flag_for_case_goes_where_grep_takes_it():
    """Two of ten recorded sessions typed `-g -i TEXT` and were refused."""
    want = _fresh(["strings", CLEAN, "-i", "-g", "withdraw"])
    assert want[0] == 0 and "  benchWithdraw" in want[1]
    for argv in (["-g", "-i", "withdraw"], ["--grep", "--ignore-case", "withdraw"],
                 ["-g", "withdraw", "-i"]):
        assert _fresh(["strings", CLEAN, *argv]) == want, argv
    text = _fresh(["classes", CLEAN, "-f", "-i", "benchaccount"])[1]
    assert text.count("\nclass ") == 1 and "class BenchAccount {" in text
    assert "flubench_corpus" in _fresh(["libraries", CLEAN, "-g", "-i", "FLUBENCH"])[1]
    # These two never told case apart, and take the flag.
    for command in ("functions", "symbols"):
        if command == "functions":
            _needs_capstone()
        assert _fresh([command, CLEAN, "-f", "-i", "WITHDRAW"]) == _fresh(
            [command, CLEAN, "-f", "WITHDRAW"]), command
    # A text that begins with a dash is given with a `=`, as before.
    assert _fresh(["strings", CLEAN, "--grep=-i"])[0] in (0, 1)


def test_a_library_filter_lists_the_classes_of_that_library():
    """`-l` kept every class that shared a name with one of them, and every library has a
    `::`: the two files of the app came with the top level of three hundred others."""
    text = _lines("classes", CLEAN, "-v", "-l", "flubench_corpus")
    where = [ln.split("// ")[1] for ln in text if ln.startswith("class ")]
    assert len(where) == 6 and all("flubench_corpus" in url for url in where)
    doc = _doc("classes", CLEAN, "-l", "flubench_corpus")
    assert doc["count"] == 6 and {k["library"] for k in doc["classes"]} == {
        "package:flubench_corpus/main.dart", "package:flubench_corpus/constructs.dart"}


def test_a_source_file_is_found_from_a_search_for_its_name():
    for command in ("classes", "functions"):
        if command == "functions":
            _needs_capstone()
        text = _fresh([command, CLEAN, "-f", "constructs.dart"])[1]
        assert "0 match the filter" in text and "(-l constructs.dart)" in text, command
    assert "`decompile FILE constructs.dart`" in _fresh(
        ["xrefs", CLEAN, "file", "constructs.dart"])[2]


def test_decompile_prints_a_source_file_as_an_export_writes_it(tmp_path):
    _needs_capstone()
    out = str(tmp_path / "out")
    assert _fresh(["export", CLEAN, "-a", "-q", "-o", out])[0] == 0
    for asked, rel in (("package:flubench_corpus/main.dart", "flubench_corpus/main.dart"),
                       ("constructs.dart", "flubench_corpus/constructs.dart"),
                       ("lib/constructs.dart", "flubench_corpus/constructs.dart"),
                       ("collection/src/equality.dart", "collection/src/equality.dart")):
        rc, text, err = _fresh(["decompile", CLEAN, asked])
        assert rc == 0, (asked, err)
        with open(os.path.join(out, "sources", *rel.split("/")), encoding="utf-8") as fh:
            want = fh.read()

        def body(t):
            """Below the first line, which says what wrote it, and the one way of saying
            that a function has no code."""
            t = re.sub(r"// no code \([^)]*\)", "// no code", t)
            return t.split("\n", 1)[1].strip()
        assert body(text) == body(want), asked
        assert _doc("decompile", CLEAN, asked)["lines"] == text.splitlines()


def test_decompile_of_a_name_several_files_end_in_lists_them():
    _needs_capstone()
    rc, out, err = _fresh(["decompile", CLEAN, "binding.dart"])
    assert (rc, out) == (1, "") and "package:flutter/src/widgets/binding.dart" in err
    doc = _doc("decompile", CLEAN, "binding.dart")
    assert not doc["ok"] and len(doc["matches"]) > 2
    assert _fresh(["decompile", CLEAN, "widgets/binding.dart", "--lines", ":3"])[0] == 0
    rc, _out, err = _fresh(["decompile", CLEAN, "no_such.dart"])
    assert rc == 1 and "and no source file" in err
    # An obfuscated build has words for urls, and a class is asked for first.
    assert _fresh(["decompile", OBF, "no_such.dart"])[0] == 1


def test_the_number_of_a_selector_is_enough():
    """A body prints `.sel_m0xfff(...)`, and the number was typed alone."""
    _needs_capstone()
    want = _fresh(["selectors", CLEAN, "sel_m0xfff"])
    assert want[0] == 0
    for asked in ("0xfff", "m0xfff"):
        rc, out, _err = _fresh(["selectors", CLEAN, asked])
        assert rc == 0 and want[1].strip() in out, asked
    assert _fresh(["selectors", CLEAN, "0xfffffff"])[0] == 1
