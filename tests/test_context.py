"""`jadart context`: one function and what a reader needs beside its body."""
import json
import re
import shlex

import pytest

from helpers import CLEAN, OBF, _fresh, _needs_capstone, _Served

CLEAN_X64 = CLEAN.replace("/clean/", "/clean-x64/").replace("arm64-v8a", "x86_64")

#: Functions of every kind on the build they are from: a closure, one that makes closures,
#: an async one, a constructor, a getter, a body several functions share, one with many
#: callers, a long one, one of the framework.
FUNCTIONS = {
    CLEAN: ["_FluBenchPageState._run", "benchRunAll", "benchWithdraw",
            "benchFetchToken", "benchDecodeFlag", "0x1eee7c", "0x1ee3e4",
            "FluBenchApp.build", "createState", "TextPainter.paint",
            "RawKeyEvent.dataFromWeb", "_AppBarState.build", "main", "Navigator.of",
            "Duration.toString"],
    CLEAN_X64: ["_FluBenchPageState._run", "benchRunAll", "benchWithdraw",
                "FluBenchApp.build",
                "Navigator.of", "0x242a20"],
    OBF: ["0xf4190", "0x24bab0"],
}
PARTS = ("made_in", "callers", "makers", "closures", "callees", "setters", "virtual",
         "data", "virtual_callers")


@pytest.fixture(scope="module")
def ask():
    """A function: the command line -> (exit code, stdout, stderr), each binary read
    once."""
    _needs_capstone()
    with pytest.MonkeyPatch.context() as mp:
        mp.delenv("JADART_SERVER", raising=False)
        open_on = {}

        def one(argv):
            lib = argv[1]
            if open_on.get("lib") != lib:
                if open_on:
                    open_on["served"].close()
                open_on.update(lib=lib, served=_Served(lib))
            return open_on["served"].ask(argv)
        yield one
        if open_on:
            open_on["served"].close()


def _doc(ask, lib, fn, *more):
    rc, out, _err = ask(["context", lib, fn, "-j", *more])
    doc = json.loads(out)
    assert (rc, doc["ok"]) == (0, True), (fn, out[:300])
    return doc


def _asked(command, lib, notes="NOTES"):
    """The words of a command an answer names, as `ask` takes them. A path too long for
    the budget is FILE there, and how long it is depends on where the tests are. That of
    the notes is NOTES then."""
    program, *words = shlex.split(command)
    assert program == "jadart", command
    return [{"FILE": lib, "NOTES": notes}.get(w, w) for w in words]


def _known(ask, lib):
    """The functions of FUNCTIONS that name one function of `lib`."""
    out = []
    for fn in FUNCTIONS[lib]:
        rc, text, _err = ask(["lift", lib, fn])
        if rc == 0 and len(re.findall(r"^// .*bytes\)$", text, re.M)) == 1:
            out.append(fn)
    return out


@pytest.fixture(scope="module")
def given(ask, tmp_path_factory):
    """A function: a binary -> (the options that name a file with a name for most of what
    the answers on it speak of, and comments; what each name stands for; the names that
    must be in an answer)."""
    from test_notes import _give_many
    made = {}

    def one(lib):
        if lib not in made:
            text = []
            for fn in _known(ask, lib):
                doc = _doc(ask, lib, fn, "--budget", "0")
                # As an export prints a class and its functions, which is what is read.
                body = "\n  ".join(doc["body"])
                klass = doc["function"]["qualified"].rpartition(".")[0]
                text += [f"class {klass or '::'} {{\n  {body}\n}}", json.dumps(doc), *(
                    f"{{  // 0x{one['va']:x}, 1 bytes" for one in _records(doc))]
            path = str(tmp_path_factory.mktemp("notes") / "n.jsonl")
            spelled, sure = _give_many(lib, path, "\n".join(text))
            made[lib] = ["--notes", path], spelled, sure
        return made[lib]
    return one


def _records(doc):
    """Every object in a document that names a function."""
    for x in doc.values() if isinstance(doc, dict) else doc:
        if isinstance(x, (dict, list)):
            yield from _records(x)
    if isinstance(doc, dict) and "va" in doc and "size" in doc:
        yield doc


#: Each test of a whole answer is run without a name given and with names for most things.
WITH = pytest.mark.parametrize("named", [False, True], ids=["plain", "named"])


@WITH
@pytest.mark.parametrize("lib", FUNCTIONS, ids=["arm64", "x64", "obfuscated"])
def test_every_quoted_line_is_the_line_lift_prints_there(ask, given, lib, named):
    """The body is `lift`'s, and each line of another function that is quoted is the one
    `lift` prints for that function under the same number, so that `lift --lines` goes
    on from it. A body that is given whole is that function's. What a reader gave stands
    in all of them, and his lines are counted."""
    more = given(lib)[0] if named else []
    ask = _with(ask, more)
    known, quoted, bodies = _known(ask, lib), 0, 0
    assert len(known) >= len(FUNCTIONS[lib]) * 2 // 3, known
    lifted = {}

    def lines(one):
        at = hex(one["va"])
        if at not in lifted:
            lifted[at] = [ln.strip() for ln in ask(["lift", lib, at])[1].split("\n")]
        return lifted[at]

    for fn in known:
        doc = _doc(ask, lib, fn, "--budget", "0")
        mine = doc["function"]
        first = mine["line"] - 1
        assert lines(mine)[first:first + mine["lines"]] == doc["body"], fn
        for part in PARTS:
            for one in doc[part]:
                for at in one.get("at", ()):
                    if isinstance(at, dict):
                        assert lines(one)[at["line"] - 1] == at["text"], (fn, part, one)
                        quoted += 1
                if "body" in one:
                    body = lines(one)
                    assert "\n".join(one["body"]) in "\n".join(body), (fn, one["as"])
                    bodies += 1
                if part == "closures" and "inside" not in one:
                    for n in one["at"]:     # a method, used as a value, by its own name
                        line = lines(mine)[n - 1]
                        assert one["as"] in line or one.get("given", "?") in line, (
                            fn, one)
                assert not named or one.get("note") is None or "\n" in one["note"]
    assert quoted > 8 and (bodies > 3 or lib == OBF)


def _with(ask, more):
    return lambda argv: ask([*argv, *more])


@WITH
@pytest.mark.parametrize("lib", FUNCTIONS, ids=["arm64", "x64", "obfuscated"])
def test_an_answer_keeps_its_budget_and_names_what_it_leaves_out(ask, given, lib, named):
    """At most the characters asked for, in text and in `-j`, no line cut, and every
    thing that is not there counted under its part with a command. Where the list has no
    room for the address of each, it ends with the command for the whole answer, and how
    long that is. The names and the lines of a reader are part of what is counted."""
    short, more = 0, given(lib)[0] if named else []
    file, ask = " ".join([lib, *more]), _with(ask, more)
    for fn in _known(ask, lib):
        full = _doc(ask, lib, fn, "--budget", "0")
        text = ask(["context", lib, fn, "--budget", "0"])[1]
        size, whole = len(text), set(text.split("\n"))
        body = {ln.strip() for ln in full["body"]}
        # A function that is given whole there may be a line here.
        begun = {re.split(r"  \d+ bytes", ln)[0] for ln in whole}
        # And what a reader wrote of it stands over its body there, and under it here.
        said = {ln.strip() for ln in whole if ln.startswith("    //^ ")}
        for budget in (1000, 2000, 4000, 8000):
            rc, text, _err = ask(["context", lib, fn, "--budget", str(budget)])
            assert rc == 0 and len(text) <= budget, (fn, budget, len(text))
            shown, _, rest = text.partition("\n// not shown, and the command for it\n")
            for ln in shown.split("\n"):
                assert (ln in whole or ln.startswith("// outline: ")
                        or re.split(r"  \d+ bytes", ln)[0] in begun - whole
                        or ln.startswith("      ") and ln.strip() in said
                        or re.match(r" +\.\.\. \d+ lines?$", ln)
                        or re.match(r" *\d+  ", ln) and re.sub(
                            r"^ *\d+  ", "", ln).strip() in body), (fn, budget, ln)
            rest = list(filter(None, rest.split("\n")))
            unnamed = [ln for ln in rest if re.match(r"//   \d+ of ", ln) and (
                not ln.endswith(")") or re.search(r" and \d+ more\)$", ln))]
            last = (f"//   the whole answer, {size} characters: jadart context {file} "
                    f"0x{full['function']['va']:x} --budget 0")
            # The path of this file is long. Where there is no room for it, each command
            # has FILE in its place, and NOTES in that of the file of names.
            assert unnamed == [] or rest.pop() in (last if lib in text else last.replace(
                file, "FILE --notes NOTES" if named else "FILE"),), (fn, budget, rest)
            short += bool(unnamed)
            for ln in rest:
                assert re.match(r"//   \d+ (of `.*`|lines of the body): jadart ", ln), ln
            rc, out, _err = ask(["context", lib, fn, "-j", "--budget", str(budget)])
            doc = json.loads(out)
            # What the function is and what is left take up to 2,000 by themselves.
            assert rc == 0 and len(out) - 1 <= max(budget, 2000), (fn, budget, len(out))
            left = {x["part"]: x for x in doc["left"]}
            assert ("whole" in doc) == any(
                x["count"] > len(x["first"]) for x in doc["left"] if x["part"] != "body")
            if "whole" in doc:
                command = _asked(doc["whole"]["command"], lib, *more[1:])
                assert command[0] == "context" and len(json.dumps(
                    json.loads(ask(command)[1]), separators=(",", ":"),
                    ensure_ascii=True)) == doc["whole"]["characters"], (fn, budget)
            for part in PARTS:
                gone = len(full[part]) - len(doc[part])
                assert gone == 0 or left[part]["count"] >= gone, (fn, budget, part)
                assert part not in left or left[part]["command"].startswith("jadart ")
            assert (doc["form"] == "whole") == ("body" in doc) == ("body" not in left)
    assert short or lib == OBF


@pytest.mark.parametrize("lib", FUNCTIONS, ids=["arm64", "x64", "obfuscated"])
def test_what_is_found_is_the_same_whatever_a_thing_is_called(ask, given, lib):
    """Calls and stores are found in the text of bodies, by name. So the whole answer with
    a name for most things, each name turned back, is the answer without them: the same
    callers, closures, fields and counts, the same lines in the same place."""
    from test_notes import _GAVE
    more, spelled, sure = given(lib)
    seen = set()

    def back(x, key=""):
        if isinstance(x, dict):             # there are lines of a reader over the others
            return {k: back(v, k) for k, v in x.items()
                    if k not in ("given", "note", "line_notes", "line")}
        if isinstance(x, list):
            return len(x) if key == "at" and x and isinstance(x[0], int) else [
                back(v, key) for v in x]
        if not isinstance(x, str):
            return x
        seen.update(name[:-1] for _new, name in _GAVE.findall(x))
        return _GAVE.sub(lambda m: (m.group(1) or "") + spelled[m.group(2)[:-1]][
            2 if key == "calls" else 1 if m.group(1) else 0], x.replace(
            " ".join(["", *more]), ""))

    for fn in _known(ask, lib):
        plain = _doc(ask, lib, fn, "--budget", "0")
        named = _doc(ask, lib, fn, "--budget", "0", *more)
        assert back(named) == back(plain), fn
        for one in _records(named):
            seen.add(one.get("given", "^")[:-1])
        for part in ("virtual", "data", "fields", "virtual_callers"):
            seen.update(one.get("given", "^")[:-1] for one in named[part])
    # And none was left out without a word.
    assert sure <= seen and len(sure) > 10, (len(sure), sure - seen)


def test_an_answer_says_what_a_reader_gave(ask, tmp_path):
    """In the heading, in the body, in a line that is quoted, in the line about a function
    it calls and over that function's body. The name the binary has is still there."""
    path = str(tmp_path / "n.jsonl")
    for argv in (["rename", CLEAN, "benchWithdraw", "drain"],
                 ["note", CLEAN, "benchWithdraw", "takes what is there\nand no more"],
                 ["note", CLEAN, "0x1eebb8", "not with `>=`"],
                 ["rename", CLEAN, "BenchAccount.field_0x8", "cents"],
                 ["rename", CLEAN, "benchRunAll", "runAll"]):
        rc, _out, err = _fresh([*argv, "--notes", path])
        assert rc == 0, err
    text = ask(["context", CLEAN, "drain", "--notes", path])[1]
    assert text == ask(["context", CLEAN, "0x1eebac", "--notes", path])[1]
    assert text.split("\n")[:7] == [
        "// drain^(a1)  0x1eebac  (36 bytes)",
        "//   BenchAccount.benchWithdraw  package:flubench_corpus/constructs.dart",
        "//^ takes what is there", "//^ and no more", "//^ 0x1eebb8: not with `>=`",
        "  if (a1 > this.cents^) {", "    return false;"]
    assert "\n  0x1ee830  runAll^ (benchRunAll)  (428 bytes, 29 lines)\n" in text
    assert re.search(r"\n +\d+: var t10 = drain\^\(t9, ", text)
    text = ask(["context", CLEAN, "runAll^", "--notes", path])[1]
    assert ("\n  0x1eebac  drain^(a1)  36 bytes, 6 lines; the binary calls it "
            "BenchAccount#benchWithdraw:\n    //^ takes what is there\n    //^ and no "
            "more\n    //^ 0x1eebb8: not with `>=`\n      if (a1 > this.cents^) {\n"
            ) in text
    # Where there is no room for its body, the line about it has what was written of it.
    assert any("\n  0x1eebac  drain^(a1)  36 bytes, 6 lines; the binary calls it "
               "BenchAccount#benchWithdraw; returns false or true\n      //^ takes what "
               "is there\n      //^ and no more\n  0x" in ask(
                   ["context", CLEAN, "runAll", "--notes", path, "--budget", str(n)])[1]
               for n in range(2000, 3600, 100))


def test_what_a_reader_wrote_keeps_to_its_part_of_the_budget(ask, tmp_path):
    """A note can have 2,000 characters, and every instruction can have one. The body and
    what calls it have their room all the same: what a third of the budget does not hold
    is counted, each note whole or not at all, and one command prints all of them."""
    path, at = str(tmp_path / "n.jsonl"), 0x1ee830
    (tmp_path / "in.jsonl").write_text("".join(json.dumps(e) + "\n" for e in [
        {"fn": hex(at), "note": "why " * 400}, *(
            {"fn": hex(at), "at": hex(at + 4 * i), "note": f"step {i} " + "x" * 90}
            for i in range(1, 61))]))
    rc, _out, err = _fresh(["notes", CLEAN, "--import", str(tmp_path / "in.jsonl"),
                            "--notes", path])
    assert rc == 0, err
    argv, fits = ["context", CLEAN, hex(at), "--notes", path], set()
    for budget in (1000, 2500, 8000, 0):
        text = ask([*argv, "--budget", str(budget)])[1]
        said = re.findall(r"^//\^ (?:(?:why )+why|0x\w+: step \d+ x{90})$", text, re.M)
        left = re.search(r"^//   (\d+) notes of a reader: (.*)$", text, re.M)
        assert len(said) + (int(left.group(1)) if left else 0) == 61, budget
        doc = json.loads(ask([*argv, "-j", "--budget", str(budget)])[1])
        mine = doc["function"]
        gone = sum(x["count"] for x in doc["left"] if x["part"] == "reader_notes")
        assert ("note" in mine) + len(mine.get("line_notes", ())) + gone == 61
        fits.add((len(said), left is None, "called by" in text))
        if budget:
            assert len(text) <= budget
            rc, out, _err = _fresh(_asked(left.group(2), CLEAN, path))
            assert rc == 0 and out.count("//^ ") == 61
    assert (61, True, True) in fits and len(fits) == 4, fits


@WITH
def test_the_commands_for_what_is_left_run(ask, given, named):
    """What an answer has no room for is one command away: each command it names for a
    part, with an address or an offset it names in the place of the capital word. The
    numbers of lines in it count what a reader wrote, so it names their file."""
    ran, more = set(), given(CLEAN)[0] if named else []
    for fn, budget in (("benchRunAll", 2000), ("0x1ee3e4", 2000), ("Navigator.of", 1500),
                       ("_AppBarState.build", 4000), ("TextPainter.paint", 1000)):
        _rc, text, _err = ask(["context", CLEAN, fn, "--budget", str(budget), *more])
        for ln in text.partition("// not shown")[2].split("\n")[1:-1]:
            command = _asked(ln.partition(": ")[2].partition("  (")[0], CLEAN, *more[1:])
            assert not named or "--lines" not in command or more[1] in command, command
            command = [{"A:B": "40:44"}.get(w, w) for w in command]
            if command[-1] in ("ADDRESS", "OFFSET", "SELECTOR"):
                first = re.search(r"  \(.*?(0x[0-9a-f]+|sel_\w+)", ln)
                if first is None:           # no room for the names, or a name alone
                    continue
                command[-1] = first.group(1)
            rc, out, err = ask(command)
            assert rc == 0 and out, (command, err)
            ran.add((command[0], "--lines" in command))
    assert {("lift", True), ("lift", False), ("xrefs", False)} <= ran, ran


def test_a_closure_has_what_it_is_made_with(ask):
    """A closure reads the variables of the function it is written in out of a context,
    `a0.field_0x18.field_0x14`. The lines that fill those slots say what they are, and
    the line that makes it says where it goes."""
    made, = _doc(ask, CLEAN, "0x1eee7c", "--budget", "0")["made_in"]
    assert made["name"].startswith("_FluBenchPageState")
    text = [x["text"] for x in made["at"]]
    assert "t0.field_0x10 = this;" in text
    assert any(re.fullmatch(r"var t\d+ = benchRunAll\(t\d+\);", ln) for ln in text)
    assert any("setState(this, new Closure(sub_0x1eee7c, t0))" in ln for ln in text)
    # What the closure does not read is not there.
    assert not any("InitAsync" in ln or "_getCurrentMicros" in ln for ln in text)
    head = ask(["context", CLEAN, "0x1eee7c"])[1].split("\n")[1]
    assert "<anonymous closure> in _run" in head and "extends State<FluBenchPage>" in head


@pytest.mark.parametrize("lib", [CLEAN, CLEAN_X64], ids=["arm64", "x64"])
def test_a_method_used_as_a_value_is_followed(ask, lib):
    """`onPressed: _run` makes a tear-off, a function of its own that only calls `_run`.
    It is no caller. What makes it is, and there the method stands for it. Both have one
    name, and the method is meant by it."""
    doc = _doc(ask, lib, "_FluBenchPageState._run", "--budget", "0")
    assert doc["function"]["behavior"] == [] and doc["function"]["lines"] > 5
    caller, = doc["callers"]
    assert caller["name"].endswith(".build") and caller["tear_off"] is True
    text = [x["text"] for x in caller["at"]]
    assert any("new Closure(_run@" in ln for ln in text)
    assert any("new FilledButton()" in ln for ln in text), text
    doc = _doc(ask, lib, hex(caller["va"]), "--budget", "0")
    run, = [c for c in doc["closures"] if c["as"].startswith("_run@")]
    assert run["tear_off"] is True and any("benchFetchToken" in ln for ln in run["body"])
    text = ask(["context", lib, hex(caller["va"]), "--budget", "0"])[1]
    assert re.search(r"  0x\w+  _run@\d+\(\)  \d+ bytes, \d+ lines; line \d+ takes it "
                     r"as a value:", text)


def test_a_state_is_followed_to_what_makes_its_widget(ask):
    """The framework calls `build`, and it makes the State. Where the widget is made says
    where the page opens, also where the widget is a constant, which no code makes."""
    doc = _doc(ask, CLEAN, "0x1ee3e4", "--budget", "0")
    assert doc["callers"] == [] and doc["instance"] == {
        "class": "FluBenchPage", "widget": True}
    maker = next(m for m in doc["makers"] if m["name"] == "FluBenchApp.build")
    assert "t1.field_0x14 = const FluBenchPage{field_0x8: null};" in [
        x["text"] for x in maker["at"]]
    # Nothing in the app calls `runApp`'s argument by name either.
    text = ask(["context", CLEAN, "FluBenchApp.build", "--budget", "0"])[1]
    assert "\n// nothing calls it by name; an object of its class FluBenchApp is" in text


@pytest.mark.parametrize("lib", [CLEAN, CLEAN_X64], ids=["arm64", "x64"])
def test_who_may_reach_a_method_by_a_virtual_call(ask, lib):
    """Only through a selector that `selectors` lists the method for, and they are the
    functions `xrefs` finds the calls of that selector in. Flutter's source says who it
    is here: StatefulElement builds its state, and its constructor makes that. Of the
    others this checks what is said, and not how many selectors there are."""
    for fn, by in (("_FluBenchPageState.build", "StatefulElement.build"),
                   ("FluBenchPage.createState", "StatefulElement."),
                   ("TextTheme.get:hashCode", None),
                   ("CompoundAnimation.get:status", None),
                   ("_RenderLayoutBuilder.computeDryLayout", None)):
        doc = _doc(ask, lib, fn, "--budget", "0")
        text = ask(["context", lib, fn, "--budget", "0"])[1]
        assert doc["virtual_callers"] or by is None, fn
        assert doc["counts"]["virtual_callers"] == len(doc["virtual_callers"]), fn
        for one in doc["virtual_callers"]:
            asked = one["spelled"]
            (sel,) = json.loads(ask(["selectors", lib, asked, "-j"])[1])["matches"]
            assert doc["function"]["va"] in {f["va"] for f in sel["functions"]}, fn
            assert 1 <= one["names"] <= len({f["name"] for f in sel["functions"]}), one
            hits = json.loads(ask(["xrefs", lib, "function", asked, "-j"])[1])
            calls = {f["va"] for f in hits["called_by"]}
            assert one["count"] == len(calls), (fn, one)
            named = {f["va"]: f["name"] for f in one["callers"]}
            assert named and set(named) <= calls, (fn, one)
            assert by is None or list(named.values()) == [by], (fn, one)
            line = next(ln for ln in text[text.index("// virtual calls that may land"):
                                          ].split("\n") if f"({asked})" in ln
                        or ln.startswith(f"  {asked}"))
            assert (f"shared by {one['names']} names" in line) == (one["names"] > 1), line


def test_a_shared_offset_is_said_to_be_one():
    """The functions at an offset of the dispatch table can have more than one name, and
    a call there may be of another method."""
    from jadart import context as c
    one = {"selector": "build", "spelled": "sel_0x10", "names": 1, "count": 3, "near": 1,
           "callers": [{"name": "A.b", "va": 16, "pc_offset": 0}]}
    assert c._through_line(one) == (
        "  build (sel_0x10): A.b 0x10 in its own package, and 2 others")
    assert c._through_line({**one, "names": 3, "count": 1}) == (
        "  build (sel_0x10), an offset shared by 3 names: A.b 0x10 in its own package")
    # Of callers that are not known to be of its package the rest are counted.
    assert c._through_line({**one, "near": 0, "count": 30, "selector": "sel_0x10"}) == (
        "  sel_0x10: A.b 0x10 and 29 more")
    assert c._some(["a", "b", "c"], 2) == "a, b and 1 more"
    assert c._some(["a", "b"], 2) == c._some(["a", "b"], 5, 2) == "a, b"


def test_a_session_finds_the_virtual_callers_a_command_finds(monkeypatch):
    """A command reads the functions that can hold the number of a selector, and a
    session has the whole graph, which stops at MAX_INSNS of a long function."""
    from jadart import keep
    from jadart.callgraph import callers_by_immediate, callers_through
    from jadart.disasm import MAX_INSNS, load_instructions
    _needs_capstone()
    monkeypatch.setattr(keep, "_live", None)
    image, fr, _hdr = load_instructions(CLEAN)
    every = callers_by_immediate(image, fr)
    assert len(every) > 300 and callers_through(image, fr, set(every)) == every
    long = {cr.pc_offset for cr in image.all_ranges if cr.size > 4 * MAX_INSNS}
    assert long & set().union(*every.values())
    assert callers_through(image, fr, ()) == {}


def _gathered(monkeypatch, lib, vas) -> list:
    """(the range, what `gather` has of it) for each address, in this process."""
    from jadart import context as c, keep
    from jadart.disasm import load_instructions, va_of
    from jadart.source import open_source
    _needs_capstone()
    monkeypatch.setattr(keep, "_live", None)
    monkeypatch.setenv("JADART_CACHE", "0")
    image, fr, hdr = load_instructions(open_source(lib))
    return [(cr, c.gather(image, fr, hdr, cr, "f"), image) for cr in image.all_ranges
            if va_of(image, cr.pc_offset) in vas]


def test_an_answer_fits_whatever_the_length_of_the_path(monkeypatch):
    """Each command of an answer repeats the path. Where it does not fit it is FILE."""
    from jadart import context as c
    for _cr, parts, _image in _gathered(monkeypatch, CLEAN, (
            0x1ee3e4, 0x19dfb8, 0x1ee830, 0x1efcd8)):
        for n in (3, 40, 77, 110, 180, 240):
            for budget in (1000, 2000, 4000, 8000):
                got = c.answer(parts, budget, "x" * n)
                assert got["size"] <= budget, (parts["function"]["va"], n, budget)
                assert got["size"] == sum(len(ln) + 1 for ln in got["lines"])
                # The name is there where there is room for it.
                assert n > 77 or budget < 2000 or not any(
                    "jadart context FILE" in ln for ln in got["lines"]), (n, budget)
                doc = len(c._encode(c.document(parts, budget, "x" * n)))
                assert doc <= max(budget, 2000), (parts["function"]["va"], n, budget, doc)


def test_an_answer_says_what_its_lines_do_not_show(monkeypatch):
    """How often a function calls where not every line is there, that one takes this one
    as a value and does not call it, which it did not read, and what a slot with no value
    is. With no bound nothing is left out but what is over MOST, and that is counted."""
    from jadart import context as c
    said = {}
    for _cr, parts, _image in _gathered(monkeypatch, CLEAN, (
            0x13b760, 0x1c3d60, 0x13811c, 0x20f750, 0x142680, 0x1c2428)):
        text = "\n".join(c.answer(parts, 0, "F")["lines"])
        said[parts["function"]["va"]] = text
        for part, word in (("callers", "call"), ("makers", "makes"), ("setters", "such")):
            for one in parts[part]:
                line = c._site_lines(part, one, parts["function"])[0]
                more = one.get("count", 0) > one.get("quoted", 0)
                assert ("not read" in line) == ("lines" not in one), line
                if "lines" in one and not one.get("tear_off") and one.get("quoted"):
                    assert (f"{one['count']} {word}" in line or f"{word} {one['count']}"
                            in line) == more, line
        for x in c.answer(parts, 0, "F")["left"]:
            assert x["part"] in c.MOST and parts["counts"][x["part"]] > c.MOST[x["part"]]
    assert "StringBuffer.writeCharCode  (524 bytes, 53 lines, 2 calls)" in said[0x13b760]
    assert ", takes it as a value)" in said[0x1c3d60]
    assert " lines, sets field_0x8)" in said[0x13811c]
    assert " bytes, may set one, not read)" in said[0x20f750]
    assert "\n  pool_0x838: runtime entry\n  pool_0x840: Type object" in said[0x142680]
    assert ", not read)" in said[0x1c2428]


@pytest.mark.parametrize("lib, va, far", [(CLEAN, 0x1eebac, 0x40),
                                         (CLEAN_X64, 0x2427cc, 0x40)],
                         ids=["arm64", "x64"])
def test_what_may_store_to_a_field_is_read_off_the_code(monkeypatch, lib, va, far):
    """`this.field_0x8 -= a1` stores at 7 off a tagged pointer."""
    from jadart import context as c
    ((cr, parts, image),) = _gathered(monkeypatch, lib, (va,))
    assert any("this.field_0x8 -= a1" in ln for ln in parts["body"])
    assert c._may_store(image, cr, {8}) and not c._may_store(image, cr, {far})


def test_a_name_in_a_binary_starts_no_line_of_its_own(monkeypatch):
    """A name or a library url can hold a newline and a heading like the ones here."""
    from jadart import context as c, keep
    from jadart.disasm import load_instructions, va_of
    _needs_capstone()
    monkeypatch.setattr(keep, "_live", None)
    monkeypatch.setenv("JADART_CACHE", "0")
    image, fr, hdr = load_instructions(CLEAN)
    bad = "x\n// called by\n  0x1  main\t\x1b[31m\u202e"
    for ref, text in list(fr.names.strings.items()):
        if text in ("benchWithdraw", "benchRunAll", "BenchAccount", "int"):
            fr.names.strings[ref] = bad + text
    for ref, url in list(fr.library_urls.items()):
        if url.startswith("package:flubench"):
            fr.library_urls[ref] = bad + url
    said = 0
    for cr in image.all_ranges:
        if va_of(image, cr.pc_offset) not in (0x1eebac, 0x1ee830, 0x23b720):
            continue
        parts = c.gather(image, fr, hdr, cr, "main")
        lines = c.answer(parts, 0, "libapp.so")["lines"]
        assert not [ln for ln in lines if "\n" in ln or "\x1b" in ln or "\t" in ln
                    or "\u202e" in ln]
        said += sum("\\u000a// called by\\u000a" in ln for ln in lines)
        assert sum(ln == "// called by" for ln in lines) <= 1
    assert said > 6


def test_a_number_with_no_type_is_given_as_it_is(ask):
    """A slot of the pool can hold 64 bits that code compares as an integer. `xrefs`
    gives them in hexadecimal and says what they are as a double, and so does this."""
    doc = _doc(ask, CLEAN_X64, "TextPainter.paint", "--budget", "0")
    (one,) = [x for x in doc["data"] if x["pool"] == 0x470f]
    said = ask(["xrefs", CLEAN_X64, "pool", "0x470f"])[1]
    assert one["value"].startswith("0xffe0000000000000 (") and one["value"] in said


def test_the_fields_of_this_come_with_what_is_put_into_them(ask):
    """`this.field_0x8` says nothing. The line that sets it does, and it is where the
    object is made when the constructor was compiled into that."""
    doc = _doc(ask, CLEAN, "benchWithdraw", "--budget", "0")
    field, = doc["fields"]
    assert (field["field"], field["offset"], field["reads"], field["writes"]) == (
        "field_0x8", 8, 1, 1)
    setter, = doc["setters"]
    assert setter["name"] == "benchRunAll" and setter["sets"] == ["field_0x8"]
    assert any(re.fullmatch(r"t\d+\.field_0x8 = .*;", x["text"]) for x in setter["at"])
    assert any("new BenchAccount()" in x["text"] for x in setter["at"])
    # The constructor and `dispose` put null into this one. `layout` says what it is.
    doc = _doc(ask, CLEAN, "TextPainter.paint", "--budget", "0")
    said = {x["text"] for s in doc["setters"] for x in s["at"]}
    assert "var t21 = new _TextPainterLayoutCacheWithOffset@44105366();" in said
    assert "this.field_0x8 = t21;" in said
    assert doc["counts"]["setters"] >= len(doc["setters"])


def test_a_stub_that_checks_a_type_is_named_by_the_type(ask):
    """`sub_0x..(...)` after a load is the check of a cast, and the VM gives such a stub
    its type for an owner. Its body is no help, the type is."""
    # Their source casts what a map holds: `data['alwaysUse24HourFormat']! as bool`,
    # `json.decode(jsonData) as Map<String, Object?>`, `message['key'] as String?`.
    for fn, types in (("PlatformDispatcher._updateUserSettingsData",
                       {"Map<String, Object?>", "bool"}),
                      ("RawKeyEvent.dataFromWeb", {"String?", "int?"})):
        doc = _doc(ask, CLEAN, fn, "--budget", "0")
        assert types <= {c["type"] for c in doc["type_checks"]}, doc["type_checks"]
        for c in doc["type_checks"]:
            assert not any(x["as"] == c["as"] for x in doc["callees"]), c
            assert c["as"] in "\n".join(doc["body"]), c
        head = ask(["context", CLEAN, fn])[1].split("\n")
        said, = [ln for ln in head if ln.startswith("//   type checks: ")]
        assert all(f" for {t}" in said for t in types), said


def test_a_name_of_several_functions_and_one_of_none(ask):
    """Which one was meant is not guessed: the list, inside the budget, and the exit code
    of a miss."""
    rc, out, err = ask(["context", CLEAN, "build"])
    assert (rc, out) == (1, "") and "names" in err and "give Class.name" in err
    assert "--all" not in err                   # which it does not take
    rc, out, _err = ask(["context", CLEAN, "build", "-j", "--budget", "1000"])
    doc = json.loads(out)
    assert rc == 1 and doc["ok"] is False and len(out) <= 1001
    assert doc["matches"] and doc["more"] + len(doc["matches"]) == doc["count"]
    rc, out, err = ask(["context", CLEAN, "no_such_function"])
    assert (rc, out) == (1, "") and "no function named 'no_such_function'" in err
    rc, out, _err = ask(["context", CLEAN, "no_such_function", "-j"])
    assert rc == 1 and json.loads(out)["ok"] is False


def test_what_is_no_budget_is_a_usage_error():
    for bad in ("999", "-1", "many", "8e3", ""):
        with pytest.raises(SystemExit) as e:
            _fresh(["context", CLEAN, "main", "--budget", bad])
        assert e.value.code == 2, bad


def test_a_long_function_is_given_as_its_outline(ask):
    """A body that does not fit is outlined, with the number of each line, and where that
    does not fit either its start is there and the command for the rest."""
    fn = "TextPainter.paint"
    assert _doc(ask, CLEAN, fn, "--budget", "0")["function"]["lines"] > 25
    full = ask(["lift", CLEAN, fn])[1].split("\n")
    forms = set()
    for budget in range(1000, 9000, 500):
        doc = _doc(ask, CLEAN, fn, "--budget", str(budget))
        forms.add(doc["form"])
        if doc["form"] == "whole":
            continue
        at = doc["function"]["line"]
        for e in doc["outline"]:
            assert e["line"] == at
            if "text" in e:
                assert full[at - 1].strip() == e["text"]
            at += e.get("skipped", 1)
        body = next(x for x in doc["left"] if x["part"] == "body")
        if doc["form"] == "start":
            assert body["command"].endswith(f" --lines {at}: --outline")
            rc, out, _err = ask(_asked(body["command"], CLEAN))
            assert rc == 0 and re.match(rf" *({at}  |\.\.\. \d+ line)", out), out[:80]
        else:
            assert at == doc["function"]["line"] + doc["function"]["lines"]
    assert "start" in forms and "whole" in forms


def test_what_a_string_holds_is_not_read_as_code():
    """The lines of a body are searched for the calls and stores that answer. A string
    out of the binary can spell any of them."""
    from jadart import context as c
    lines = ['var t1 = f("g(1); new Closure(sub_0x10, t0)");', "g(t1);",
             'this.field_0x8 = "this.field_0xc = 1;";']
    assert c._calling(lines, "g", 1) == [1]
    assert c._calling(lines, "g", 2) == []      # not what the graph counted: no guess
    assert c._naming([c._code(ln) for ln in lines], ["sub_0x10"]) == []
    assert c._stores(lines, "C", True) == [(2, "field_0x8", False)]
    assert c._around(lines, [1]) == {0, 1}
    # A name that ends another one, or stands behind a class, is another function.
    assert c._calling(["B#g(1);", "xg(1);", "g(1);"], "g", 1) == [2]


def test_a_string_is_cut_at_no_escape():
    """The first characters of a long string end before a backslash, which would take the
    closing quote for its own."""
    from jadart.context import _STRING_CUT, _short
    for n in range(_STRING_CUT - 8, _STRING_CUT + 4):
        literal = '"' + "a" * n + "\\\\" * 12 + '"'
        got = _short(literal)
        assert len(got) <= _STRING_CUT and re.fullmatch(r'"(?:[^"\\]|\\.)*"', got), got


def test_a_session_and_a_cache_give_the_same_context(ask, tmp_path, monkeypatch):
    """The tables it shares with `lift` are kept in a session and written to a cache, and
    it must leave nothing in them (cache.py writes them as they are)."""
    argv = ["context", CLEAN, "_FluBenchPageState._run"]
    first = ask(argv)
    assert ask(argv) == first and first[0] == 0
    monkeypatch.setenv("JADART_CACHE_DIR", str(tmp_path))
    monkeypatch.delenv("JADART_CACHE", raising=False)
    lifted = ask(["lift", CLEAN, "benchRunAll"])
    ask(["info", OBF])                          # closes the session on CLEAN
    for _ in range(2):
        assert _fresh(argv) == first
        assert _fresh(["lift", CLEAN, "benchRunAll"]) == lifted
