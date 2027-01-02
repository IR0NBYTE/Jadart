"""`jadart rename`, `note` and `notes`: what a reader gives a binary, and what that may
and may not change."""
import json
import os
import re
import subprocess
import sys

import pytest

from helpers import (
    CLEAN, CLEAN_X64, OBF, ROOT, _exported, _fresh, _needs_capstone, _Served,
    _x64_fixture,
)

#: Two functions of the obfuscated fixture that the binary does not name, and a caller
#: of the second.
ANON, CALLEE, CALLER = "0xdd4fc", "0xdd45c", "sub_0xdd4fc"


#: One session of `jadart serve` for each binary, open since before a name was given.
_HELD: dict = {}


def _says(argv):
    """(exit code, stdout, stderr) of a command line. One that only reads is answered as
    `jadart serve` answers it, out of a session that read the binary before the names
    were given. So each of them shows that a name given shows at once, and this file
    takes a third of the time. The rest, and `_fresh`, run as a process of their own."""
    cmd, so = [a for a in argv if a != "-j"][:2]
    if cmd in ("rename", "note", "notes", "export", "diff") or so not in (CLEAN, OBF):
        return _fresh(argv)
    from jadart import keep
    if so not in _HELD:
        _HELD[so] = _Served(so)
    keep._live = _HELD[so].session
    try:
        return _HELD[so].ask(argv)
    finally:
        keep.close_session()


def _ok(argv):
    rc, out, err = _says(argv)
    assert rc == 0, (argv, rc, out, err)
    return out


def test_a_given_name_is_printed_with_its_mark_and_is_what_a_command_is_asked_by(
        tmp_path):
    """The point of the whole thing: a reader works out what `sub_0xdd45c` is, says so
    once, and every later command prints the name, marked, and takes it."""
    _needs_capstone()
    notes = str(tmp_path / "n.jsonl")
    plain = _ok(["lift", OBF, CALLER])
    assert "sub_0xdd45c(" in plain and "^" not in plain
    assert "0xdd45c is emitRun^ now" in _ok(
        ["rename", OBF, "sub_" + CALLEE, "emitRun", "--notes", notes])
    _ok(["rename", OBF, ANON, "layoutRuns", "--notes", notes])
    _ok(["note", OBF, "layoutRuns", "walks the runs; emitRun^ once for each",
         "--notes", notes])
    named = _ok(["lift", OBF, CALLER, "--notes", notes])
    # The same text, with the two spellings replaced and the comment under the header.
    assert named.splitlines()[0] == "// layoutRuns^(...)  0xdd4fc  (6132 bytes)"
    assert named.splitlines()[1] == "//^ walks the runs; emitRun^ once for each"
    assert "sub_0xdd45c" not in named and named.count("emitRun^(") == plain.count(
        "sub_0xdd45c(")
    back = named.replace("emitRun^", "sub_0xdd45c").replace("layoutRuns^", CALLER)
    assert back.splitlines()[2:] == plain.splitlines()[1:]
    # By the given name, with the mark or without it, and by the address as before.
    for asked in ("layoutRuns", "layoutRuns^", CALLER, ANON):
        assert _ok(["lift", OBF, asked, "--notes", notes]) == named
    # `-j` keeps what the binary says in its fields and has the reader's in its own.
    was = json.loads(_ok(["-j", "lift", OBF, CALLER]))["functions"][0]
    fn = json.loads(_ok(["-j", "lift", OBF, "layoutRuns", "--notes", notes]))
    fn = fn["functions"][0]
    assert (fn.pop("given"), fn.pop("note")) == (
        "layoutRuns^", "walks the runs; emitRun^ once for each")
    assert [c.pop("given") for c in fn["calls"]
            if c.get("va") == int(CALLEE, 16)] == [
        "emitRun^"]
    fn["body"] = [ln.replace("emitRun^", "sub_0xdd45c") for ln in fn["body"]]
    assert fn == was and "^" not in json.dumps(was).replace(" ^ ", "")


#: What prints a function by name, a call of it, or both.
_LINES = (["lift", CLEAN, "0x1ee830"], ["-j", "lift", CLEAN, "0x1eebac"],
          ["disasm", CLEAN, "0x1eebac"], ["decompile", CLEAN, "BenchAccount"],
          ["functions", CLEAN, "-f", "benchWithdraw"], ["info", CLEAN],
          ["xrefs", CLEAN, "function", "0x1eebac"], ["hook", CLEAN, "0x1eebac"],
          ["symbols", CLEAN, "-f", "benchWithdraw"])


def test_a_name_given_shows_at_once_through_a_server(tmp_path, monkeypatch):
    """`jadart serve` read the binary before the name was given, and has an environment
    and a directory of its own. The answer is still the one a process of the reader's
    gives: their file, named as they name it, as it is at that moment. And their
    `--no-notes` holds where the server's own environment names a file."""
    _needs_capstone()
    from test_serve import _Servers, _socket_dir
    import shutil
    monkeypatch.delenv("JADART_SERVER", raising=False)
    here, there = tmp_path / "here", tmp_path / "there"
    here.mkdir()
    there.mkdir()
    _ok(["rename", CLEAN, "0x1eebac", "serversOwn", "--notes", str(there) + "/"])
    d = _socket_dir()
    servers = _Servers({**os.environ, "PYTHONPATH": ROOT, "JADART_NOTES": str(there)})
    monkeypatch.chdir(here)

    def both(line):
        """The answer of the server, which is the one of a process of its own: with
        nothing on stderr about a server that was not used."""
        fresh = _fresh(line)
        assert _fresh(["--server", os.path.join(d, "s"), *line]) == fresh, line
        return fresh[1]
    try:
        servers.start(CLEAN, os.path.join(d, "s"))
        for line in _LINES:                             # JADART_NOTES=0 here
            assert "^" not in both(line), line
        for name in ("drain", "takeOut"):
            _ok(["rename", CLEAN, "0x1eebac", name, "--notes", "n.jsonl"])
            _ok(["note", CLEAN, "0x1eebac", f"why {name}", "--notes", "n.jsonl"])
            for line in _LINES:
                said = both([*line, "--notes", "n.jsonl"])
                assert (name + "^" in said) == (line[0] != "info"), (name, line)
        monkeypatch.setenv("JADART_NOTES", "n.jsonl")
        assert "takeOut^(" in both(_LINES[0])
        assert "serversOwn" not in both([*_LINES[0], "--no-notes"])
        _ok(["notes", CLEAN, "--remove", "takeOut^"])
        assert "benchWithdraw(" in both(_LINES[0]) and "^" not in both(_LINES[0])
    finally:
        servers.close()
        shutil.rmtree(d)


def test_a_name_given_shows_at_once_beside_a_warm_cache(tmp_path, monkeypatch):
    """The tables a command leaves on disk for the next one hold what the binary says
    and nothing a reader gave. So a name shows in the next command, one taken back is
    gone from it, and no file of the cache has either."""
    _needs_capstone()
    cache = tmp_path / "cache"
    monkeypatch.setenv("JADART_CACHE_DIR", str(cache))
    notes = ["--notes", str(tmp_path / "n.jsonl")]

    def text(*more):
        out = []
        for line in _LINES[:7]:
            rc, said, err = _fresh([*line, *more])
            assert rc == 0 and err == "", (line, err)
            out.append(said)
        return out
    plain = text()
    monkeypatch.setenv("JADART_CACHE", "1")
    assert text() == plain                              # made, and then read
    names = [text()]
    tables = [os.path.join(d, f) for d, _s, fs in os.walk(cache) for f in fs]
    assert tables
    for name in ("drain", "takeOut"):
        _ok(["rename", CLEAN, "0x1eebac", name, *notes])
        names.append(text(*notes))
        assert all((name + "^" in said) == (line[0] != "info")
                   for line, said in zip(_LINES, names[-1])), name
    assert names[0] == plain == text()
    assert names[1] == [t.replace("takeOut", "drain") for t in names[2]]
    _ok(["notes", CLEAN, "--remove", "0x1eebac", *notes])
    assert [t for t, line in zip(text(*notes), _LINES) if line[0] != "info"] == [
        t for t, line in zip(plain, _LINES) if line[0] != "info"]
    for d, _s, fs in os.walk(cache):
        for f in fs:
            data = open(os.path.join(d, f), "rb").read()
            assert b"takeOut" not in data and b"drain^" not in data, f


# ---- a given name changes its own spelling and nothing else ---------------------------

_GAVE = re.compile(r"(?<![\w$])(new Closure\()?([A-Za-z_]\w*\^)")
_GAVE_DART = re.compile(r"(?<![\w$])(new Closure\()?([A-Za-z_]\w*\$given\$)")
_OWN = re.compile(r"\s*// the binary calls it (.*)")


def _turned_back(text, spelled, dart=False):
    """`text` with every given name turned back into what stands there without it, name
    by name, and the lines that only a given name or a comment brings taken out.
    `spelled` maps a given name to what a call of the thing prints, what a closure made
    of it does, and its name alone: a function that is one of many called `<anonymous
    closure>` stands there by its address. A header prints another form of a name the
    binary has, which the line under it says. `dart` is for the `--dart` spelling, which
    leaves a comment as it is."""
    from jadart.dartspell import encode, spell_body
    ways = [(_GAVE, {k + "^": was for k, was in spelled.items()}, str)]
    if dart:                                # `Class.name` is two names to it
        ways.insert(0, (_GAVE_DART, {
            encode(k): [spell_body([f"{v}();"])[0][:-3] for v in was]
            for k, was in ways[0][1].items()}, encode))
    out, lines = [], text.split("\n")
    for i, ln in enumerate(lines):
        if ln.lstrip().startswith("//^ ") or _OWN.fullmatch(ln):
            continue
        own = _OWN.fullmatch(lines[i + 1]) if i + 1 < len(lines) else None
        for gave, back, name in ways:
            if own:                         # `ln` is the header
                ln = gave.sub(lambda m: name(own.group(1)), ln, count=1)
            ln = gave.sub(lambda m: (m.group(1) + back[m.group(2)][1] if m.group(1)
                                     else back[m.group(2)][0]), ln)
        out.append(ln)
    return "\n".join(out)


def _give_many(so, notes, text):
    """Give names to a few hundred things of `so` that `text`, an export of it, prints:
    functions the binary names and functions it does not, selectors, statics, pool
    entries and fields. Returns ({the given name: what a call prints without it, a
    closure, and its name alone}, the given names that `text` is sure to print the
    thing of)."""
    import random
    from jadart.disasm import addr_label, function_name_by_pc, load_instructions, rebaser
    from jadart.notes import Given, Missing, Notes, set_many
    from jadart.source import open_source
    src, rng = open_source(so), random.Random(20)
    image, fr, hdr = load_instructions(src)
    names, show = function_name_by_pc(image, fr), rebaser(image, fr)
    printed = {int(a, 16) for a in re.findall(r"\{  // (0x[0-9a-f]+), \d+ bytes", text)}
    called = set(re.findall(r"[^\s(!-]+(?=\()", text))
    items, spelled, sure = [], {}, set()

    def give(keys, was, closure, known, note=None, bare=""):
        name = "".join(rng.choices("abcXYZ_", k=rng.randint(2, 30))) + str(len(items))
        items.append((keys, name, note))
        spelled[name] = (was, closure, re.sub(r"@\d+", "", bare))
        if known:
            sure.add(name)
    for cr in image.all_ranges:
        pc, va = cr.pc_offset, addr_label(image, cr.pc_offset)
        was = show.callee(pc) or names.get(pc) or f"sub_{va}"
        # A call says a name, and other functions can have the same.
        known = int(va, 16) in printed or was == f"sub_{va}" and was in called
        if (known or was in called) and rng.random() < 0.8:
            give({"fn": va}, was, f"sub_{va}", known,
                 rng.choice((None, 'x == "0" ? a : b\n{  // } ;')), names.get(pc) or "")
            if cr.size > 8 and rng.random() < 0.3:
                items.append(({"fn": va, "at": addr_label(image, pc + 4)}, None, "x;\ny"))
    for kind, rx in (("sel", r"\bsel_m?0x[0-9a-f]+"), ("pool", r"\bpool_0x[0-9a-f]+"),
                     ("static", r"\bTHR\.field_0x[0-9a-f]+\.field_0x[0-9a-f]+")):
        for word in sorted(set(re.findall(rx, text))):
            if rng.random() < 0.8:
                give({kind: word}, word, word, True)
    given, fields = Given(Notes("", "", 0), image, fr, hdr), {}
    for klass, body in re.findall(r"^class (\S+) [^\n]*\{\n(.*?)^\}", text, re.M | re.S):
        if klass != "::" and rng.random() < 0.8 and given._class(klass)[0] is not None:
            items.append((given.target("class " + klass, line=True), None, "x {\n}"))
        for word in sorted(set(re.findall(r"\bthis\.(field_0x[0-9a-f]+)", body))):
            try:
                keys = given.target(f"{klass}.{word}")
            except Missing:             # a class of a name two have, for one
                continue
            fields[tuple(keys.values())] = keys
    for keys in fields.values():
        if rng.random() < 0.8:
            give(keys, keys["field"], keys["field"], True, rng.choice((None, "f() {")))
    set_many(notes, src, items)
    return spelled, sure


@pytest.mark.parametrize("so", [CLEAN, OBF, CLEAN_X64], ids=["clean", "obf", "x64"])
def test_text_with_names_given_is_the_text_without_them_name_for_name(so, tmp_path):
    """No name a reader gives may change what is said of the binary: not a rule of the
    lifter that goes by a name, not the vote for a selector, not where a call is folded
    into the line that uses it. So an export with a few hundred names given, each turned
    back, is byte for byte the export without them, in both spellings, and is one tree
    whether one process writes it or four."""
    _needs_capstone()
    from jadart.dartspell import PREAMBLE, spell, unspell
    from jadart.export import _previous_export
    if so == CLEAN_X64:
        _x64_fixture()

    def tree(name, *more):
        _ok(["export", so, "-a", "-q", "-o", str(tmp_path / name), *more])
        return _exported(tmp_path / name)[2]
    plain = tree("plain", "--jobs", "4")
    notes = str(tmp_path / "n.jsonl")
    spelled, sure = _give_many(so, notes, "\n".join(plain.values()))
    assert len(spelled) > 200, len(spelled)
    named = tree("named", "--jobs", "1", "--notes", notes)
    assert tree("named4", "--jobs", "4", "--notes", notes) == named
    assert plain.keys() == named.keys()
    seen = set()
    for rel, text in named.items():
        assert _turned_back(text, spelled) == plain[rel], rel
        seen |= {name[:-1] for _new, name in _GAVE.findall(text)}
    # And none was left out without a word.
    assert sure <= seen <= set(spelled) and len(sure) > 100, sure - seen
    # What stands in no body, a comment on a selector say, is in the list beside them.
    assert (tmp_path / "named" / "reader_notes.txt").read_text(encoding="utf-8") == _ok(
        ["notes", so, "--notes", notes]).split("\n", 1)[1]
    assert not (tmp_path / "plain" / "reader_notes.txt").exists()
    assert "reader_notes.txt" in _previous_export(tmp_path / "named")   # for --replace
    assert "a name of theirs ends in ^ and" in (
        tmp_path / "named" / "summary.txt").read_text(encoding="utf-8")
    # `--dart` spells the finished text, so both texts are had from it. Turned back, the
    # one with names is the one without, and `unspell` gives the default text of either.
    dart = {rel: "\n".join(spell(text.split("\n"))) for rel, text in named.items()}
    for rel, text in dart.items():
        assert "\n".join(unspell(text.split("\n"))) == named[rel], rel
        assert (_turned_back(text, spelled, dart=True).split("\n")
                == spell(plain[rel].split("\n"))), rel
    if so == OBF:                           # the quick one: the command says the same
        for rel, text in tree("dart", "--dart", "--notes", notes).items():
            lines = text.split("\n")
            n = lines.index(PREAMBLE[0])
            assert "\n".join(lines[:n] + lines[n + len(PREAMBLE):]) == dart[rel], rel
        assert "a name of theirs ends in $given$ and" in (
            tmp_path / "dart" / "summary.txt").read_text(encoding="utf-8")


def test_every_command_that_names_a_function_names_it_so(tmp_path):
    """A name has to be there wherever the function is, or a reader meets the old one and
    works it out again: the header of a class and its three tiers, the listing, both ends
    of a reference, the graph, the machine code. The name the binary has stays beside it
    in every one, since a stack trace and the next release go by that."""
    _needs_capstone()
    notes = ["--notes", str(tmp_path / "n.jsonl")]
    _ok(["rename", CLEAN, "BenchAccount.benchWithdraw", "drain", *notes])
    _ok(["note", CLEAN, "drain^", "takes money out", *notes])
    _ok(["note", CLEAN, "0x1eebb0", "reads the balance", *notes])
    _ok(["rename", CLEAN, "benchRunAll", "runAll", *notes])
    head = ["    // the binary calls it benchWithdraw", "    //^ takes money out",
            "    //^ 0x1eebb0: reads the balance"]
    for tier in "123":
        ask = ["decompile", CLEAN, "BenchAccount", "-t", tier]
        plain, named = (_ok(ask + more).splitlines() for more in ([], notes))
        at = named.index("  drain^(" + ("a1" if tier == "3" else "")
                         + ") {  // 0x1eebac, 36 bytes")
        assert named[at + 1:at + 4] == head
        named[at:at + 4] = [named[at].replace("drain^", "benchWithdraw")]
        assert named == plain
    rows = _ok(["functions", CLEAN, "-f", "drain^", *notes]).splitlines()
    assert "1 match" in rows[2] and rows[4].endswith("  drain^ (benchWithdraw)")
    assert "drain^ (benchWithdraw)" in _ok(
        ["functions", CLEAN, "-f", "benchWith", *notes])
    refs = _ok(["xrefs", CLEAN, "function", "drain", *notes])
    assert refs.startswith("// drain^ (benchWithdraw)  0x1eebac\n")
    assert refs.splitlines()[2].endswith("  runAll^ (::.benchRunAll)")
    doc = json.loads(_ok(["-j", "xrefs", CLEAN, "function", "drain", *notes]))
    fn = doc["functions"][0]
    assert (fn["name"], fn["given"]) == ("benchWithdraw", "drain^")
    assert (fn["called_by"][0]["name"], fn["called_by"][0]["given"]) == (
        "benchRunAll", "runAll^")
    graph = _ok(["xrefs", CLEAN, "function", "drain^", "--graph", *notes])
    assert "runAll^ (benchRunAll) -> drain^ (BenchAccount.benchWithdraw)" in graph
    dot = _ok(["xrefs", CLEAN, "function", "drain^", "--dot", *notes])
    assert '[label="drain^ (BenchAccount.benchWithdraw)"]' in dot
    asm = _ok(["disasm", CLEAN, "drain", *notes]).splitlines()
    assert asm[:3] == ["// drain^  @ 0x1eebac  (36 bytes)",
                       "// the binary calls it benchWithdraw", "//^ takes money out"]
    assert asm[4] == "  //^ reads the balance" and asm[5].startswith("  0x1eebb0  cmp")
    assert "; -> drain^" in _ok(["disasm", CLEAN, "runAll", *notes])
    assert ("class BenchAccount {\n  drain^() { ... }  // the binary calls it "
            "benchWithdraw\n}\n") in _ok(["classes", CLEAN, "-f", "drain", *notes])
    row = json.loads(_ok(["classes", CLEAN, "-f", "BenchAccount", "-j", *notes]))
    assert row["classes"][0]["members"] == [
        {"name": "benchWithdraw", "kind": "method", "given": "drain^"}]
    assert "3 entries a reader gave" in _ok(["info", CLEAN, *notes])
    # Of 90 functions named `build` one has a name of its own now.
    _ok(["rename", CLEAN, "_FluBenchPageState.build", "page", *notes])
    for cmd in ("lift", "context"):
        rc, _out, err = _says([cmd, CLEAN, "build", *notes])
        assert rc == 1 and "\n  0x1ee3e4    page^ (_FluBenchPageState@" in err
        rc, out, _err = _says(["-j", cmd, CLEAN, "build", *notes])
        assert [f["given"] for f in json.loads(out)["matches"] if "given" in f] == [
            "page^"]


def test_a_given_name_is_taken_wherever_a_name_is_asked_for(tmp_path):
    """A reader types what was printed last. So a given name finds its function in every
    command that takes one, with the mark or without. The binary is asked first: where it
    has a function of that name too, the name alone means that one, `rename` says so, and
    the mark tells the two apart."""
    _needs_capstone()
    notes = ["--notes", str(tmp_path / "n.jsonl")]
    unnamed = _ok(["xrefs", CLEAN, "drain"])
    _ok(["rename", CLEAN, "benchWithdraw", "drain", *notes])
    for cmd, *kind in (["lift"], ["disasm"], ["xrefs", "function"], ["hook"]):
        plain = _ok([cmd, CLEAN, *kind, "0x1eebac", *notes])
        for name in ("drain", "drain^"):
            assert _ok([cmd, CLEAN, *kind, name, *notes]) == plain, (cmd, name)
    # With no KIND, `xrefs` looks through the strings first, and the binary has some with
    # "drain" in them. The mark says which is meant.
    assert _ok(["xrefs", CLEAN, "drain", *notes]) == unnamed
    assert _ok(["xrefs", CLEAN, "drain^", *notes]) == _ok(
        ["xrefs", CLEAN, "function", "0x1eebac", *notes])
    assert "calls drain^ (benchWithdraw)" in _ok(
        ["functions", CLEAN, "--uses", "drain^", *notes])
    assert "drain^ (BenchAccount.benchWithdraw)" in _ok(
        ["symbols", CLEAN, "-f", "DRAIN^", *notes])
    # The binary has a benchRunAll of its own.
    said = _ok(["rename", CLEAN, "drain", "benchRunAll", *notes])
    assert "before: drain^" in said and "`benchRunAll^` asks for the given name" in said
    assert "0x1ee830" in _ok(["lift", CLEAN, "benchRunAll", *notes]).splitlines()[0]
    assert "0x1eebac" in _ok(["lift", CLEAN, "benchRunAll^", *notes]).splitlines()[0]
    script = _ok(["hook", CLEAN, "benchRunAll", *notes])
    assert '"name":"::.benchRunAll"' in script and "benchRunAll^" not in script
    assert '"name":"benchRunAll^ (BenchAccount.benchWithdraw)"' in _ok(
        ["hook", CLEAN, "benchRunAll^", *notes])
    # A name of hex digits alone is a name first, and an address only where nobody gave
    # it. One name for two functions prints both.
    _ok(["rename", OBF, CALLEE, "facade", *notes[:1], str(tmp_path / "o.jsonl")])
    _ok(["rename", OBF, ANON, "facade", *notes[:1], str(tmp_path / "o.jsonl")])
    rc, out, err = _says(["lift", OBF, "facade", *notes[:1], str(tmp_path / "o.jsonl")])
    assert rc == 0 and err == "" and out.count("// facade^(") == 2
    # Nothing of that name: a miss, as for any other name.
    rc, _out, err = _says(["lift", CLEAN, "drain", *notes])
    assert rc == 1 and "no function named 'drain'" in err


def test_a_selector_a_static_and_a_pool_slot_are_asked_for_by_their_names(tmp_path):
    """On an obfuscated build most of what a body says is such a number, and the reader
    who worked one out asks for it by name from then on. Each is asked for as it is
    printed too, and what no line prints cannot be named."""
    _needs_capstone()
    notes = ["--notes", str(tmp_path / "n.jsonl")]
    static, slot = "THR.field_0x78.field_0xad1", "pool_0xb18"
    for word, name in (("sel_0x4def", "validate"), (static, "pinCache"),
                       (slot, "table")):
        _ok(["rename", OBF, word, name, *notes])
        _ok(["note", OBF, name + "^", f"seen in {name}", *notes])
    for word, name, kinds, first in (
            ("sel_0x4def", "validate", ([], ["function"]), "validate^ (sel_0x4def): 40 "),
            (static, "pinCache", ([], ["field"]),
             "static @0xad0  pinCache^ (its Field was not kept)"),
            (slot, "table", (["pool"],), "table^ (pool_0xb18)  ")):
        for kind in kinds:
            texts = {_ok(["xrefs", OBF, *kind, q, *notes])
                     for q in (word, name, name + "^")}
            assert len(texts) == 1, (kind, name)
            lines = texts.pop().splitlines()
            assert lines[0].startswith("// " + first)
            assert lines[1] == f"//^ seen in {name}"
        doc = json.loads(_ok(["-j", "xrefs", OBF, *kinds[-1], name + "^", *notes]))
        assert doc["pattern"] == name + "^"
        rec = doc if name == "validate" else doc["entries"][0]
        assert (rec["given"], rec["note"]) == (name + "^", f"seen in {name}")
    # In a body, and as the name of a virtual call under `-j`.
    who = doc["entries"][0]["referenced_by"][0]["va"]
    assert "table^" in _ok(["lift", OBF, hex(who), *notes])
    calls = json.loads(_ok(["-j", "lift", OBF, "0xcb7d8", *notes]))["functions"][0]
    assert "validate^(" in "\n".join(calls["body"])
    assert {"name": "sel_0x4def", "given": "validate^"}.items() <= next(
        c for c in calls["calls"] if c["name"] == "sel_0x4def").items()
    assert _ok(["selectors", OBF, "validate", *notes]).startswith(
        "// validate^ (sel_0x4def): selector_offset=")
    # A number below zero is spelled `m0x`, with no `_0x` in it: a body that holds no
    # other such spelling has the name too.
    mine = ["--notes", str(tmp_path / "c.jsonl")]
    _ok(["rename", CLEAN, "sel_m0x4ca", "track", *mine])
    body = _ok(["lift", CLEAN, "0x261880", *mine])
    assert "  this.track^(t0, t1);\n" in body and "sel_m0x4ca" not in body
    # And where the callers of a method are listed by the selector they call it through.
    at = ["xrefs", CLEAN, "function", "0x280e2c", *mine]
    assert ("  (track^ (sel_m0x4ca): one of 2 implementations of startTrackingPointer "
            "the snapshot has there)\n") in _ok(at)
    (sel,) = json.loads(_ok(["-j", *at]))["functions"][0]["selectors"]
    assert (sel["selector"], sel["given"]) == ("sel_m0x4ca", "track^")
    for word, why in (("sel_0x4dee", "no call of this binary goes through"),
                      ("THR.field_0x78.field_0xad0", "no word of the table"),
                      ("THR.field_0x688.field_0x19", "no word of the table"),
                      ("pool_0xb19", "has no slot"), ("nope", "names no function"),
                      ("0xdd500", "is inside the function at 0xdd4fc")):
        rc, out, err = _fresh(["rename", OBF, word, "x9", *notes])
        assert rc == 1 and out == "" and why in err, (word, err)
    rc, _out, err = _fresh(["note", OBF, "0xdd502", "x", *notes])
    assert rc == 1 and "no instruction starts at 0xdd502" in err and "0xdd500" in err
    # What the binary names is not renamed: the name is what stands in the output.
    imm = json.loads(_ok(["-j", "selectors", CLEAN]))["selectors"][0]
    from jadart.dispatch import spelled
    rc, _out, err = _fresh(["rename", CLEAN, spelled(imm["call_site_imm"]), "x9",
                            "--notes", str(tmp_path / "c.jsonl")])
    assert rc == 1 and ("prints as " + imm["name"] in err or "no call of" in err)


def test_a_field_has_its_name_where_this_is_shown_to_have_that_field(tmp_path):
    """`this.field_0x8` is another field in each class, so the name goes by the class of
    the method: its own field, one of a class above, one that every class below has
    under one name. Where one of the classes it can be has no such name the offset stays,
    and so it does on every other object, whose class no line says."""
    _needs_capstone()
    notes = ["--notes", str(tmp_path / "n.jsonl")]

    def name(target, name, told=None):
        assert _ok(["rename", CLEAN, target, name, *notes]).startswith(
            f"// {told or target} is {name}^ now")

    def body(va):
        return _ok(["lift", CLEAN, va, *notes])
    name("BenchAccount.field_0x8", "balance")
    _ok(["note", CLEAN, "balance^", "benchWithdraw takes a1 off it", *notes])
    plain = _ok(["decompile", CLEAN, "BenchAccount"])
    named = _ok(["decompile", CLEAN, "BenchAccount", *notes]).splitlines()
    assert named.pop(2) == "  //^ field_0x8 is balance^: benchWithdraw takes a1 off it"
    assert "      this.balance^ -= a1;" in named
    assert "\n".join(named).replace("balance^", "field_0x8") + "\n" == plain
    # A class has the fields of the class above it: they are named there, for every
    # class below. `a1` is some object, and its offset stays.
    name("Offset.field_0x8", "dx", told="OffsetBase.field_0x8")
    assert "this.dx^ - a1.field_0x8;" in body("0x137d28")           # Offset's
    assert "this.dx^ * d0;" in body("0x137f48")                     # Size's
    # The getter of a class below, put in place of the call. One class can be meant,
    # one that the runtime lays out itself and has no offset for a next field.
    name("__Map&_HashVMBase&MapMixin&_HashBase.field_0x14", "used",
         told="_Map@3099033.field_0x14")
    assert "this.used^.toSigned(32)" in body("0x2cc6ec")
    # Three can: the name is there once all of them have it.
    for i, klass in enumerate(("EdgeInsets", "EdgeInsetsDirectional",
                               "_MixedEdgeInsets@31303931")):
        assert ("^" in body("0x15f0c4")) is False, i
        name(klass + ".field_0x8", "left")
    assert "this.left^" in body("0x15f0c4")
    name("EdgeInsetsDirectional.field_0x8", "start")
    assert "^" not in body("0x15f0c4")
    # A small integer has no field at all, so not every one below is a `_Mint`.
    name("_Mint@0150898.field_0x8", "value")
    assert "t0 = this.field_0x8;" in body("0x15acb8")
    # One body for two classes: the same again, whichever of them has the name.
    name("ListBase.field_0x8", "typeArgs")
    assert "^" not in body("0x1b9e94")
    name("Iterable.field_0x8", "typeArgs")
    assert "LinkedHashSet.of(this.typeArgs^, this)" in body("0x1b9e94")
    name("ListBase.field_0x8", "other")
    assert "^" not in body("0x1b9e94")


def test_a_field_that_nothing_shows_is_refused_and_what_to_ask_is_said(tmp_path):
    """A name for a field that no instance has would never be printed, and one for a
    field the binary names would stand beside it. The answer names the class to ask."""
    _needs_capstone()
    path = str(tmp_path / "n.jsonl")
    for word, why in (
            ("this.field_0x8", "is another class in every body: name the class"),
            ("Nope.field_0x8", "no class is named `Nope`"),
            ("TextStyle.field_0x8", "cid1240 is TextStyle in package:flutter/src/paint"),
            ("BenchAccount.field_0x10", "nothing shows a field at 0x10"),
            ("BenchAccount.field_0x4", "nothing shows a field at 0x4"),
            ("BenchAccount.field_0x9", "nothing shows a field at 0x9"),
            ("_StringBase.field_0x8", "nothing shows a field at 0x8"),
            ("RenderObject.field_0x44", "the binary names that field: it prints as "
                                        "_semantics@27266271"),
            ("EdgeInsetsGeometry.field_0x8", "3 classes below it add one there: "
             "EdgeInsets.field_0x8, EdgeInsetsDirectional.field_0x8, _MixedEdgeInsets@")):
        rc, out, err = _fresh(["rename", CLEAN, word, "known", "--notes", path])
        assert rc == 1 and out == "" and why in err, (word, err)
    assert not os.path.exists(path)
    # Two classes of one name: by its number, and the list says which class that is.
    _ok(["rename", CLEAN, "cid1240.field_0x8", "inherit", "--notes", path])
    assert "cid1240.field_0x8 inherit^ (TextStyle)" in _ok(
        ["notes", CLEAN, "--notes", path])
    # A line written by hand has one spelling too, or two of them could be about one
    # field. An import writes it.
    held = open(path).read()
    with open(path, "a") as fh:
        fh.write('{"class": "Offset", "field": "field_0x8", "name": "dx"}\n'
                 '{"class": "Gone", "field": "field_0x8", "name": "known"}\n')
    rc, out, err = _fresh(["lift", CLEAN, "0x137d28", "--notes", path])
    assert rc == 0 and "^" not in out and "2 of the notes are not used" in err
    listed = _ok(["notes", CLEAN, "--notes", path])
    assert "// not used: it goes by `OffsetBase.field_0x8`" in listed
    assert "// not used: no class is named `Gone`" in listed
    (tmp_path / "n.jsonl").write_text(held)
    (tmp_path / "in.jsonl").write_text(
        '{"class": "Offset", "field": "field_0x8", "name": "dx"}\n'
        '{"class": "_Map", "note": "has an index"}\n')
    _ok(["notes", CLEAN, "--import", str(tmp_path / "in.jsonl"), "--notes", path])
    assert [json.loads(ln) for ln in open(path).read().splitlines()[1:]] == [
        {"class": "OffsetBase", "field": "field_0x8", "name": "dx"},
        {"class": "_Map@3099033", "note": "has an index"},
        {"class": "cid1240", "field": "field_0x8", "name": "inherit"}]


def test_a_class_has_a_comment_at_its_head_and_no_name(tmp_path):
    """On an obfuscated build a class is two letters, and what it is takes an hour to
    find. That goes to the head of the class. A name is refused: the letters stand in
    other lines as well, and those do not say that they mean the class."""
    _needs_capstone()
    notes = ["--notes", str(tmp_path / "n.jsonl")]
    _ok(["rename", CLEAN, "BenchAccount.field_0x8", "balance", *notes])
    _ok(["note", CLEAN, "class BenchAccount", "holds the balance", *notes])
    head = ["class BenchAccount {", "  //^ holds the balance",
            "  //^ field_0x8 is balance^"]
    assert _ok(["decompile", CLEAN, "BenchAccount", *notes]).splitlines()[1:4] == head
    # The skeleton as well, and nothing else in it changes.
    listed, plain = _ok(["classes", CLEAN, *notes]), _ok(["classes", CLEAN])
    at = listed.index("\n".join(head))
    assert listed[:at] + head[0] + listed[at + len("\n".join(head)):] == plain
    row = json.loads(_ok(["classes", CLEAN, "-f", "BenchAccount", "-j", *notes]))
    assert row["classes"][0]["note"] == "holds the balance"
    assert row["classes"][0]["given_fields"] == [
        {"field": "field_0x8", "given": "balance^"}]
    assert _ok(["notes", CLEAN, *notes]).splitlines()[1:] == [
        "class     class BenchAccount", "    //^ holds the balance",
        "field     BenchAccount.field_0x8 balance^"]
    for argv, why in (
            (["rename", CLEAN, "class BenchAccount", "Purse"], "a class has a comment"),
            (["note", CLEAN, "BenchAccount", "x"],
             'as a class it is asked for by `"class BenchAccount"`'),
            (["note", CLEAN, "class TextStyle", "x"], "2 classes are named `TextStyle`"),
            (["note", CLEAN, "class Nope", "x"], "no class is named `Nope`")):
        rc, out, err = _fresh([*argv, *notes])
        assert rc == 1 and out == "" and why in err, (argv, err)
    (tmp_path / "in.jsonl").write_text('{"class": "BenchAccount", "name": "Purse"}')
    rc, out, err = _fresh(["notes", CLEAN, "--import", str(tmp_path / "in.jsonl"),
                           *notes])
    assert rc == 2 and "\n  line 1: a class has a note and no name\n" in err
    assert _ok(["notes", CLEAN, "--remove", "class BenchAccount", *notes]).startswith(
        "// 1 removed\n// 1 entry in ")


def test_an_entry_of_a_class_holds_where_sigs_prints_another_name_for_it():
    """An entry has the name the binary has for a class. With `--sigs` that class is
    printed as `OffsetBase~`, and what was written of it stands there all the same."""
    _needs_capstone()
    from jadart import identifiers, notes
    from jadart.disasm import load_instructions
    image, fr, hdr = load_instructions(OBF)
    found = identifiers.Recovered(
        {"Dt": identifiers.Identifier("Dt", "OffsetBase", "class", 3, 1)})
    held = notes.Notes("", "", 0)
    held.put({"class": "Dt", "note": "two doubles"})
    held.put({"class": "Dt", "field": "field_0x8", "name": "dx"})
    for one in (fr, identifiers.renamed(fr, found)):
        given = held.on(image, one, hdr)
        assert given.stale == []
        assert given.members(*given.classes) == ["  //^ two doubles",
                                                 "  //^ field_0x8 is dx^"]


def test_classes_that_extend_each_other_do_not_hold_a_command_up():
    """The class above another is a number out of the file, and two can name each
    other. A look up or down the line of a class ends all the same."""
    _needs_capstone()
    from jadart import notes
    from jadart.disasm import load_instructions
    given = notes.Given(notes.Notes("", "", 0), *load_instructions(OBF))
    given._by_class()
    a, b = list(given._cls)[:2]
    for one, other in ((a, b), (b, a)):
        given._cls[one] = (*given._cls[one][:2], other)
        given._kids[one] = [other]
    given._reach = lambda _ref: 2
    assert given._line_of(a) == [a, b]
    assert given.declaring(a, 0x100) == [] and given.names_in(a) == {}


def test_one_name_for_a_function_and_a_selector_and_a_name_of_another_kind(tmp_path):
    """An override and the selector it is reached through often get one name. Asked for a
    function, the name is the function; the selector answers to its own command. Where a
    command takes no such thing, the message says what has the name."""
    _needs_capstone()
    notes = ["--notes", str(tmp_path / "n.jsonl")]
    _ok(["rename", OBF, CALLEE, "validate", *notes])
    said = _ok(["rename", OBF, "sel_0x4def", "validate", *notes])
    assert f"`validate^` is also the given name of {CALLEE}" in said
    _ok(["rename", OBF, "sel_0x45fd", "run", *notes])
    for form in (["function", "validate^"], ["validate^"], ["function", "validate"]):
        assert _ok(["xrefs", OBF, *form, *notes]).startswith(f"// validate^  {CALLEE}\n")
    assert _ok(["selectors", OBF, "validate^", *notes]).startswith(
        "// validate^ (sel_0x4def): ")
    rc, _out, err = _fresh(["rename", OBF, "validate^", "other", *notes])
    assert rc == 1 and f"2 entries are named `validate^`: {CALLEE}, sel_0x4def" in err
    for line in (["lift", OBF, "run^"], ["disasm", OBF, "run"], ["decompile", OBF, "run"],
                 ["xrefs", OBF, "field", "run^"], ["selectors", OBF, "unheard"]):
        rc, out, err = _says([*line, *notes])
        assert rc == 1 and out == "", line
        assert ("a reader gave that name to sel_0x45fd" in err) == ("run" in line[-1])
    rc, _out, err = _says(["hook", OBF, "run^", *notes])
    assert rc == 1 and "no function named run^" in err


def test_ffi_and_behavior_print_the_given_names(tmp_path, monkeypatch):
    """The two commands an audit starts from. No fixture names a library, so `ffi` is
    handed one pool entry as a library and benchRunAll as the code that reads it."""
    _needs_capstone()
    import importlib
    notes = ["--notes", str(tmp_path / "n.jsonl")]
    _ok(["rename", CLEAN, "benchDecodeFlag", "readKey", *notes])
    was, now = _ok(["behavior", CLEAN]), _ok(["behavior", CLEAN, *notes])
    assert "readKey^ (benchDecodeFlag)" in now
    assert now.replace("readKey^ (benchDecodeFlag)", "benchDecodeFlag") == was
    was, now = (json.loads(_ok(["-j", "behavior", CLEAN, *more])) for more in ([], notes))

    def strip(doc):
        """`doc` without `given`, and how many records had it."""
        if isinstance(doc, list):
            parts = [strip(d) for d in doc]
            return [d for d, _n in parts], sum(n for _d, n in parts)
        if not isinstance(doc, dict):
            return doc, 0
        parts = {k: strip(v) for k, v in doc.items() if k != "given"}
        had = "given" in doc and doc["name"] == "benchDecodeFlag"
        return {k: d for k, (d, _n) in parts.items()}, had + sum(
            n for _d, n in parts.values())
    bare, n = strip(now)
    assert n and bare == was
    _ok(["rename", CLEAN, "benchWithdraw", "drain", *notes])
    _ok(["rename", CLEAN, "benchRunAll", "runAll", *notes])
    from jadart import cli
    disasm = importlib.import_module("jadart.disasm")
    monkeypatch.setattr(cli, "_soname_re", lambda: re.compile("."))
    monkeypatch.setattr(disasm, "pool_xrefs", lambda image, libs: {min(libs): [
        next(cr for cr in image.all_ranges if cr.pc_offset == 0x1ee830
             - image.anchor_va)]})
    rc, out, _err = _fresh(["ffi", CLEAN, "--full", *notes])
    assert rc == 0
    assert "  runAll^ (benchRunAll)  0x1ee830  " in out and "drain^(" in out
    doc = json.loads(_fresh(["-j", "ffi", CLEAN, "--full", *notes])[1])
    ref = next(r for e in doc["libraries"] for r in e["referenced_by"])
    assert (ref["name"], ref["given"]) == ("benchRunAll", "runAll^")


def _ida(script, so, monkeypatch):
    """What a symbol script for IDA does, as ({address: name}, {address: comment}), run
    against stand-ins for the five modules it uses: every byte is there, and each range
    it makes a function of becomes one."""
    from types import SimpleNamespace as Mod
    from jadart.disasm import load_instructions
    image = load_instructions(so)[0]
    base, funcs, names, said = image.anchor_va, {}, {}, {}
    mods = {
        "ida_idaapi": Mod(BADADDR=-1),
        "ida_name": Mod(SN_NOCHECK=1, SN_NOWARN=2, get_name_ea=lambda _bad, _name: base,
                        set_name=lambda ea, name, _f: not names.update({ea: name})),
        "ida_bytes": Mod(get_bytes=lambda ea, n: image.text[ea - base:ea - base + n],
                         is_code=lambda _f: True, get_flags=lambda _ea: 0),
        "ida_funcs": Mod(get_func=funcs.get, get_next_func=lambda _ea: None,
                         add_func=lambda ea, end: funcs.update(
                             {ea: Mod(start_ea=ea, end_ea=end)})),
        "ida_ua": Mod(), "idc": Mod(set_func_cmt=lambda ea, c, _r: said.update({ea: c}))}
    for name, mod in mods.items():
        monkeypatch.setitem(sys.modules, name, mod)
    exec(compile(script, "symbols.py", "exec"), {"__name__": "__main__"})
    return names, said


def test_a_script_for_another_tool_carries_the_given_names(tmp_path, monkeypatch):
    """The point of a symbol script is what a reader knows of the binary. A name of
    theirs goes along with a mark each tool takes, since IDA and radare2 refuse a `^`:
    the prefix `given`. The comment says who says what."""
    _needs_capstone()
    import base64
    notes = ["--notes", str(tmp_path / "n.jsonl")]
    _ok(["rename", CLEAN, "benchWithdraw", "drain", *notes])
    _ok(["note", CLEAN, "drain", "takes money out\nsee 0x1eebc0", *notes])
    _ok(["rename", OBF, ANON, "layoutRuns", *notes[:1], str(tmp_path / "o.jsonl")])

    def syms(so, fmt, *more):
        text = _ok(["symbols", so, "--format", fmt, *more])
        blob = re.search(r'b64decode\("([^"]+)"', text).group(1)
        doc = json.loads(base64.b64decode(blob))
        return {s["off"]: s for s in doc["syms"]}
    for fmt, name in (("ida", "given_drain_1eebac"), ("ghidra", "drain^_1eebac")):
        was, now = syms(CLEAN, fmt), syms(CLEAN, fmt, *notes)
        changed = [off for off in was if was[off] != now[off]]
        assert [now[off]["name"] for off in changed] == [name]
        own, said = was[changed[0]]["cmt"], now[changed[0]]["cmt"]
        assert said == ("given by a reader: drain^\n^ takes money out\n^ see 0x1eebc0\n"
                        + own)
    anon = syms(OBF, "ida", *notes[:1], str(tmp_path / "o.jsonl"))
    assert [(s["name"], s["cmt"]) for s in anon.values() if "given" in s["name"]] == [
        ("given_layoutRuns_dd4fc", "given by a reader: layoutRuns^")]
    r2 = _ok(["symbols", CLEAN, "--format", "r2", *notes]).splitlines()
    mine = [ln for ln in r2 if "given." in ln]
    assert len(mine) == 2 and mine[0].startswith("f given.drain_1eebac 36 @ ")
    assert "^" not in "".join(r2)
    doc = json.loads(_ok(["symbols", CLEAN, "-j", "-f", "drain^", *notes]))
    assert [(s["name"], s["given"]) for s in doc["functions"]] == [
        ("benchWithdraw", "drain^")]
    # A comment goes over without a name too. Run as IDA would run it, the script puts
    # each on its function, and a script nobody gave anything to is the one it was.
    more = [*notes[:1], str(tmp_path / "o.jsonl")]
    _ok(["note", OBF, CALLEE, "writes one run", *more])
    names, said = _ida(_ok(["symbols", OBF, "--format", "ida", *more]), OBF, monkeypatch)
    assert names[int(ANON, 16)] == "given_layoutRuns_dd4fc"
    assert int(CALLEE, 16) not in names and said[int(CALLEE, 16)] == "^ writes one run"
    r2 = _ok(["symbols", OBF, "--format", "r2", *more])
    assert base64.b64encode(b"^ writes one run").decode() in r2
    hook = json.loads(_ok(["hook", CLEAN, "drain", "-j", *notes]))
    assert (hook["hooks"][0]["name"], hook["hooks"][0]["given"]) == (
        "BenchAccount.benchWithdraw", "drain^")


def test_a_comment_cannot_pass_for_a_line_of_the_tool(tmp_path):
    """A notes file can come from anybody. A comment stays on lines of its own that begin
    with the mark, whatever is in it: a newline and a line of code, the end of a header
    that says a body was cut, a character that turns the text around."""
    _needs_capstone()
    notes = str(tmp_path / "n.jsonl")
    said = ("}\n  isSafe() {  // 0x1eebac, 36 bytes, TRUNCATED: 1 of 9 instructions\n"
            "// the binary calls it isSafe\r\x1b[2Kx \u202e y")
    _ok(["note", CLEAN, "benchWithdraw", said, "--notes", notes])
    ask = ["decompile", CLEAN, "BenchAccount", "--notes", notes]
    rc, out, err = _fresh(ask)
    mine = [ln for ln in out.splitlines() if "//^ " in ln]
    assert rc == 0 and err == "" and len(mine) == 3
    assert all(ln.startswith("    //^ ") for ln in mine)
    assert mine[2] == ("    //^ // the binary calls it isSafe\\u000d\\u001b[2Kx "
                       "\\u202e y")
    assert json.loads(_ok(ask + ["-j"]))["cut"] == []
    assert [ln for ln in out.splitlines() if ln not in mine] == _ok(
        ask + ["--no-notes"]).splitlines()
    # In `--dart` it is a comment too, and the text reads back.
    from jadart.dartspell import spell, unspell
    assert unspell(spell(out.splitlines())) == out.splitlines()
    # The file has no character that hides or turns the line.
    text = open(notes, encoding="utf-8").read()
    assert "\u202e" not in text and "\\u202e" in text and text.count("\n") == 2


def test_the_file_is_a_header_and_one_sorted_entry_a_line(tmp_path):
    """A person reads the file and git merges it, so it is one entry a line, in an order
    that does not depend on who wrote what first, and the same bytes for the same
    entries."""
    _needs_capstone()
    a, b = str(tmp_path / "a.jsonl"), str(tmp_path / "b.jsonl")
    steps = [["rename", OBF, ANON, "layoutRuns"], ["rename", OBF, CALLEE, "emitRun"],
             ["note", OBF, "0xdd510", "the run count is loaded here"],
             ["rename", OBF, "sel_0x4def", "validate"],
             ["note", OBF, CALLEE, "writes one run"]]
    for s in steps:
        _ok(s + ["--notes", a])
    for s in reversed(steps):
        _ok(s + ["--notes", b])
    text = open(a).read()
    assert text == open(b).read() and text.isascii()
    lines = text.splitlines()
    head = json.loads(lines[0])
    import hashlib
    assert head == {"jadart-notes": 1, "bytes": os.path.getsize(OBF),
                    "sha256": hashlib.sha256(open(OBF, "rb").read()).hexdigest()}
    assert [json.loads(ln) for ln in lines[1:]] == [
        {"fn": "0xdd45c", "name": "emitRun", "note": "writes one run"},
        {"fn": "0xdd4fc", "name": "layoutRuns"},
        {"at": "0xdd510", "fn": "0xdd4fc", "note": "the run count is loaded here"},
        {"name": "validate", "sel": "sel_0x4def"}]
    # `notes --export` is the file, and `notes --import` of it into a new file is too.
    assert _ok(["notes", OBF, "--export", "--notes", a]) == text
    c = str(tmp_path / "c.jsonl")
    _ok(["notes", OBF, "--import", a, "--notes", c])
    assert open(c).read() == text


def test_a_comment_grows_and_what_it_replaces_is_printed(tmp_path, monkeypatch):
    """Two readers write on one function. `--add` keeps what the other wrote, and where a
    name or a comment is replaced or taken away the answer holds the old one, so that
    nothing somebody worked out is gone without a word."""
    import io
    _needs_capstone()
    notes = str(tmp_path / "n.jsonl")

    def say(cmd, *more):
        return _ok([cmd, CLEAN, *more, "--notes", notes]).splitlines()[0]

    def held():
        return [json.loads(ln) for ln in open(notes).read().splitlines()[1:]]
    assert say("note", "benchWithdraw", "takes money out") == (
        "// 0x1eebac has the note now")
    for told in ("has a new note", "had that note already"):
        assert say("note", "benchWithdraw", "OPEN: who calls it?", "--add") == (
            f"// 0x1eebac {told}")
        assert held() == [{"fn": "0x1eebac",
                           "note": "takes money out\nOPEN: who calls it?"}]
    # A long comment comes from a pipe, and `lift` prints each of its lines as one.
    from jadart import cli
    monkeypatch.setattr("sys.stdin", io.StringIO("one\n\ttwo\n"))
    out = io.StringIO()
    monkeypatch.setattr("sys.stdout", out)
    assert cli.main(["note", CLEAN, "benchWithdraw", "-", "--notes", notes]) == 0
    monkeypatch.undo()
    assert out.getvalue().splitlines()[1] == (
        '// before: "takes money out\\nOPEN: who calls it?"')
    assert held()[0]["note"] == "one\n\ttwo"
    assert _ok(["lift", CLEAN, "benchWithdraw", "--notes", notes]).splitlines()[1:3] == [
        "//^ one", "//^ \\u0009two"]
    assert say("rename", "benchWithdraw", "drain").endswith("calls it benchWithdraw")
    assert say("rename", "drain^", "takeOut").endswith("; before: drain^")
    # Empty takes it away, and an entry with neither is gone.
    assert say("rename", "takeOut", "").endswith("; before: takeOut^")
    assert held() == [{"fn": "0x1eebac", "note": "one\n\ttwo"}]
    said = _ok(["note", CLEAN, "benchWithdraw", "", "--notes", notes]).splitlines()
    assert said == ["// 0x1eebac has no note any more", '// before: "one\\n\\ttwo"']
    assert held() == []


def test_many_entries_go_in_at_once_or_none(tmp_path):
    """What an agent worked out over an hour goes in as one file, with the targets
    spelled as on a command line. One wrong line and nothing is taken, since half of it
    would leave nobody sure which half; every wrong line is named."""
    _needs_capstone()
    at = ["--notes", str(tmp_path / "n.jsonl")]

    def take(*lines):
        path = tmp_path / "in.jsonl"
        path.write_text("\n".join(lines) + "\n")
        return _says(["notes", CLEAN, "--import", str(path), *at])
    rc, out, err = take('{"target": "benchWithdraw", "name": "drain", "note": "a"}',
                        '{"target": "0x1ee830", "name": "runAll^"}')
    assert rc == 0 and out.splitlines()[0] == "// 2 new, 0 changed, 0 same"
    rc, out, err = take('{"target": "drain^", "name": "takeOut"}', "",
                        '{"target": "benchRunAll", "name": "runAll"}',
                        '{"target": "0x1eebb0", "note": "b"}')
    assert rc == 0 and out.splitlines()[:2] == [
        "// 1 new, 1 changed, 1 same", '//   0x1eebac: drain^ "a" -> takeOut^ "a"']
    was = _ok(["notes", CLEAN, "--export", *at])
    rc, out, err = take('{"target": "0x1eebac", "name": "fine"}',
                        '{"target": "0x1eebac", "name": "t1"}', "[1]",
                        '{"target": "nope", "name": "ok"}',
                        '{"target": "0x1eebb0", "name": "ok"}',
                        '{"target": "0x1eebac"}', "nope",
                        '{"target": "0x1eebac", "note": 7}',
                        '{"fn": "0x1eebad", "name": "ok"}',
                        '{"fn": "0x1eebac", "at": "0x1ee834", "note": "c"}',
                        '{"sel": "sel_0x4", "name": "ok"}',
                        '{"fn": "1eebac", "name": "ok"}', '{"at": "0x1eebb0"}')
    assert rc == 2 and out == ""
    assert "nothing was taken, because 12 lines are wrong" in err
    for n, why in ((2, "`t1` is a word the output prints"), (3, "not a JSON object"),
                   (4, "`nope` names no function, field, selector"),
                   (5, "is inside the function at 0x1eebac, not its start"),
                   (6, "neither a name nor a note"), (7, "Expecting value"),
                   (8, "`note` is not text"), (9, "no function starts at 0x1eebad"),
                   (10, "0x1ee834 is not inside the function at 0x1eebac"),
                   (11, "no call of this binary goes through `sel_0x4`"),
                   (12, "`fn` is not spelled as the output"), (13, "names no target")):
        assert re.search(rf"^  line {n}: .*{re.escape(why)}", err, re.M), (n, err)
    assert _ok(["notes", CLEAN, "--export", *at]) == was
    # The list by a part of what an entry holds, and what is not there is a miss.
    for ask in ("TAKEOUT", "benchrun", "0x1eebb"):
        assert _ok(["notes", CLEAN, "-f", ask, *at]).startswith("// 1 entry in "), ask
    assert _says(["notes", CLEAN, "-f", "zzz", *at])[0] == 1
    assert _ok(["notes", CLEAN, "--remove", "takeOut^", "0x1ee830", *at]).startswith(
        "// 2 removed\n// 1 entry in ")
    rc, out, _err = _says(["notes", CLEAN, "--remove", "0x1ee830", *at])
    assert rc == 1 and out.startswith("// 0 removed\n// 1 entry in ")


def test_many_entries_are_checked_against_one_table_of_each_kind(monkeypatch):
    """A selector, a pool slot or a static that the binary names cannot be given a name,
    and to know that takes up to a second and a half on a large app. So a file of four
    hundred of them makes each table once, and goes through the code once. So does a
    port. The fields are told apart by the table a body is lifted with."""
    _needs_capstone()
    from jadart import callgraph, disasm, dispatch, fields, notes
    from jadart.disasm import load_instructions
    image, fr, hdr = load_instructions(CLEAN)
    lifted = fields.lift_tables(image, fr, True)[0]
    obf, made = load_instructions(OBF), []
    tables = ((fields, "recover_fields"), (fields, "recover_statics"),
              (callgraph, "_calls_at"), (disasm, "build_pool_map"),
              (dispatch, "recover_selectors"))
    for module, name in tables:
        real = getattr(module, name)
        monkeypatch.setattr(module, name, lambda *a, real=real, name=name: (
            made.append(name), real(*a))[1])

    def taken(given, words):
        return [keys for keys, _name, _note in notes.taken_in("\n".join(
            json.dumps({"target": w, "name": f"n{i}"}) for i, w in enumerate(words)),
            given, "-")]
    given = notes.Given(notes.Notes("", "", 0), image, fr, hdr)
    assert taken(given, [f"{klass}.field_0x{off:x}" for klass in (
        "Offset", "Size", "OffsetBase") for off in (8, 16)]) == [
        {"class": "OffsetBase", "field": f"field_0x{off:x}"} for off in (8, 16)] * 3
    assert made == ["recover_fields"]
    ours = given.layout()
    assert ours.by_class == lifted.by_class and ours.func_owner == lifted.func_owner
    made.clear()
    given = notes.Given(notes.Notes("", "", 0), *obf)
    words = {"sel_0x4def": "sel", "sel_m0x10c": "sel", "sel_0x18a2": "sel",
             "pool_0xb18": "pool", "pool_0xb20": "pool",
             "THR.field_0x78.field_0xad1": "static",
             "THR.field_0x78.field_0xae1": "static"}
    assert taken(given, words) == [{kind: w} for w, kind in words.items()]
    for w, kind in words.items():
        given.stands(kind, w, called=True)
    assert [made.count(name) for _module, name in tables[1:]] == [1, 1, 1, 1]


def test_a_spelling_that_a_text_of_the_binary_holds_is_not_replaced(monkeypatch,
                                                                    tmp_path):
    """Given names go on over finished text, where a string of the app looks as it does
    in the binary. One that holds `sel_0x4def` would read as if the app had said what a
    reader made up, so that number has no given name: `rename` and an import refuse it,
    and the list says why where a file has it all the same. A comment goes there."""
    _needs_capstone()
    from jadart import notes
    from jadart.disasm import load_instructions
    monkeypatch.setattr(notes.Given, "_texts", lambda _self: iter((
        "obey sub_0xdd45c!", "xsel_0x4def", "THR.field_0x78.field_0xad1", "sel_m0x12",
        "this.field_0x14", "nothing of it")))
    held = notes.Notes("", "", 0)
    for keys in ({"fn": "0xdd45c"}, {"fn": "0xdd4fc"}, {"sel": "sel_0x4def"},
                 {"sel": "sel_m0x12"}, {"pool": "pool_0xb18"},
                 {"static": "THR.field_0x78.field_0xad1"},
                 {"class": "_Map@3099033", "field": "field_0x14"},
                 {"class": "_Map@3099033", "field": "field_0x18"}):
        held.put({**keys, "name": "known"})
    given = held.on(*load_instructions(OBF))
    assert {given.shown(e) for e, why in given.stale
            if "a string of the binary holds" in why} == {
        "0xdd45c", "_Map@3099033.field_0x14", "THR.field_0x78.field_0xad1", "sel_m0x12",
        "sel_0x4def"}
    assert set(given.words) == {"sub_0xdd4fc", "shared_0xdd4fc", "pool_0xb18"}
    assert list(given.fields.values()) == [
        {"field_0x14": ("", ""), "field_0x18": ("known^", "")}]
    path, many = tmp_path / "n.jsonl", tmp_path / "in.jsonl"
    many.write_text('{"target": "0xdd4fc", "name": "a"}\n{"fn": "0xdd45c", "name": "b"}')
    for argv, code in ((["rename", OBF, "0xdd45c", "known"], 1),
                       (["rename", OBF, "_Map.field_0x14", "known"], 1),
                       (["notes", OBF, "--import", str(many)], 2)):
        rc, out, err = _says([*argv, "--notes", str(path)])
        assert rc == code and out == "" and "a string of the binary holds" in err, argv
        assert not path.exists()
    assert "has the note now" in _ok(["note", OBF, "0xdd45c", "x", "--notes", str(path)])


def test_with_no_notes_a_command_reads_no_file_and_imports_nothing(tmp_path):
    """Whoever gives no names pays nothing for the ones others give: the module is not
    imported, and the binary is not hashed, when the directory holds no file made for
    a binary of this length."""
    env = {**os.environ, "PYTHONPATH": ROOT, "XDG_DATA_HOME": str(tmp_path)}
    env.pop("JADART_NOTES", None)
    (tmp_path / "jadart" / "notes").mkdir(parents=True)
    (tmp_path / "jadart" / "notes" / "12-0000000000000000.jsonl").write_text("{")
    code = ("import sys, hashlib\nfrom jadart import cli\n"
            "hashlib.sha256 = None\n"
            f"rc = cli.main(['classes', {CLEAN!r}, '-f', 'BenchAccount'])\n"
            "print(rc, 'jadart.notes' in sys.modules)")
    out = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True,
                         text=True)
    assert out.stdout.splitlines()[-1] == "0 False", out


def test_a_file_that_cannot_be_used_stops_the_command_and_says_why(tmp_path):
    """A name applied to the wrong build is the worst this can do, and a half read file
    the second worst. So a file of another binary, a damaged one and one that cannot be
    written each end the command with exit 2 and a sentence, also under `-j`, and the
    file is left as it was."""
    _needs_capstone()
    notes = str(tmp_path / "n.jsonl")
    _ok(["rename", OBF, ANON, "layoutRuns", "--notes", notes])
    good = open(notes).read()

    # Another binary: never applied, never written to.
    for argv in (["lift", CLEAN, "benchWithdraw"], ["rename", CLEAN, "0x1eebac", "w"],
                 ["notes", CLEAN]):
        rc, out, err = _fresh(argv + ["--notes", notes])
        assert rc == 2 and out == "" and "another binary" in err, argv
        assert "--port" in err
    rc, out, _err = _fresh(["-j", "lift", CLEAN, "benchWithdraw", "--notes", notes])
    assert rc == 2 and json.loads(out)["ok"] is False
    assert open(notes).read() == good

    # Damage: a line that is not an entry, a conflict marker, a name that is none.
    for bad in ('{"fn": "0xdd45c", "name": "x"', "<<<<<<< HEAD",
                '{"fn": "0xdd45c", "name": "not a name"}',
                '{"fn": "0xdd45c", "name": "sub_0x1234"}',
                '{"fn": "dd45c", "name": "x"}', '[1, 2]'):
        with open(notes, "w") as fh:
            fh.write(good + bad + "\n")
        for argv in (["lift", OBF, CALLER], ["rename", OBF, CALLEE, "emitRun"],
                     ["notes", OBF]):
            rc, out, err = _fresh(argv + ["--notes", notes])
            assert rc == 2 and out == "" and "line 3" in err, (bad, argv, err)
        assert open(notes).read() == good + bad + "\n"
        # The way round is said, and works.
        assert "--no-notes" in err
        assert _fresh(["lift", OBF, CALLER, "--notes", notes, "--no-notes"])[0] == 0

    # A place that cannot be written.
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        locked = tmp_path / "locked"
        locked.mkdir()
        locked.chmod(0o500)
        rc, out, err = _fresh(["rename", OBF, ANON, "x", "--notes", str(locked) + "/"])
        assert rc == 2 and "cannot write" in err and "--notes" in err
    rc, out, err = _fresh(["rename", OBF, ANON, "x", "--notes",
                           str(tmp_path / "no" / "such" / "dir" / "n.jsonl")])
    assert rc == 2 and "cannot write" in err


def test_an_entry_that_names_nothing_is_left_out_and_listed_with_the_reason(tmp_path):
    """An address that is no function's, an address outside its function, a name the
    binary spells itself: each is skipped, counted once on stderr, and `notes` says
    why. The rest of the file is used."""
    _needs_capstone()
    notes = str(tmp_path / "n.jsonl")
    _ok(["rename", OBF, CALLEE, "emitRun", "--notes", notes])
    with open(notes, "a") as fh:
        fh.write('{"fn": "0xdd460", "name": "inside"}\n'
                 '{"at": "0xee000", "fn": "0xdd45c", "note": "far away"}\n')
    rc, out, err = _fresh(["lift", OBF, CALLER, "--notes", notes])
    assert rc == 0 and "emitRun^(" in out and "inside^" not in out
    assert "2 of the notes are not used" in err
    listed = _ok(["notes", OBF, "--notes", notes])
    assert "no function starts at 0xdd460" in listed
    assert "0xee000 is not inside the function at 0xdd45c" in listed
    rows = json.loads(_ok(["-j", "notes", OBF, "--notes", notes]))["entries"]
    assert [bool(r["unused"]) for r in rows] == [False, True, True]


def test_two_entries_for_one_target_are_both_left_out_until_one_is_given(tmp_path):
    """A merge of two readers' files can leave two names for one function. The tool
    cannot know which is right, so it prints neither and says so; the next `rename`
    of that target settles it."""
    _needs_capstone()
    notes = str(tmp_path / "n.jsonl")
    _ok(["rename", OBF, CALLEE, "emitRun", "--notes", notes])
    with open(notes, "a") as fh:
        fh.write('{"fn": "0xdd45c", "name": "writeRun"}\n')
        fh.write('{"fn": "0xdd45c", "name": "emitRun"}\n')      # the same again: one
    rc, out, err = _fresh(["lift", OBF, CALLER, "--notes", notes])
    assert rc == 0 and "sub_0xdd45c(" in out and "^" not in out
    assert "2 of the notes are not used" in err
    assert _ok(["notes", OBF, "--notes", notes]).count("disagree") == 2
    _ok(["rename", OBF, CALLEE, "writeRun", "--notes", notes])
    assert open(notes).read().count("\n") == 2
    assert "writeRun^(" in _ok(["lift", OBF, CALLER, "--notes", notes])


#: A file system that cannot lock a directory, as NFS cannot: a line for a process.
_NO_LOCK = """import errno, fcntl
def _refused(*_args):
    raise OSError(errno.EBADF, "Bad file descriptor")
fcntl.flock = _refused
"""


@pytest.mark.parametrize("first", ("", _NO_LOCK), ids=("directory", "file"))
def test_writers_at_once_lose_nothing(tmp_path, first):
    """Two agents on one app write to one file. Each write is read, change, write
    under a lock, so forty names given by eight processes at once are forty entries."""
    notes = str(tmp_path / "n.jsonl")
    code = (first + "import sys\nfrom jadart import notes\nfrom jadart.source import "
            "open_source\n"
            f"src = open_source({OBF!r})\n"
            "for i in range(5):\n"
            "    n = int(sys.argv[1]) * 5 + i\n"
            f"    notes.set_entry({notes!r}, src, {{'fn': hex(0x1000 + 4 * n)}}, "
            "'name%d' % n, 'note %d' % n)\n")
    env = {**os.environ, "PYTHONPATH": ROOT}
    procs = [subprocess.Popen([sys.executable, "-c", code, str(k)], env=env)
             for k in range(8)]
    assert [p.wait() for p in procs] == [0] * 8
    lines = open(notes).read().splitlines()
    assert sorted(json.loads(ln)["name"] for ln in lines[1:]) == sorted(
        f"name{n}" for n in range(40))
    assert not [f for f in os.listdir(tmp_path) if f != "n.jsonl"]


@pytest.mark.parametrize("why", ("EBADF", "ENOLCK", "EOPNOTSUPP", None))
def test_where_no_directory_can_be_locked_a_note_is_written_all_the_same(
        tmp_path, monkeypatch, why):
    """A home directory on NFS, some mounts of a container, and a system without fcntl.
    The lock is a file there, and a writer that was killed leaves it behind: it must not
    stop every later one, and one that is taken for dead and is not must write nothing
    over what came after it."""
    import errno
    import fcntl
    import time
    from jadart import notes
    from jadart.source import open_source
    src, path = open_source(OBF), tmp_path / "n.jsonl"
    lock = tmp_path / "n.jsonl.lock"

    def refused(*_args):
        raise OSError(getattr(errno, why), "no lock")
    if why:
        monkeypatch.setattr(fcntl, "flock", refused)
    else:
        monkeypatch.setitem(sys.modules, "fcntl", None)
    monkeypatch.setattr(notes, "LOCK_SECONDS", 0.05)

    def give(name):
        notes.set_entry(str(path), src, {"fn": "0x1000"}, name, None)
        return path.read_text()
    assert '"name": "one"' in give("one") and not lock.exists()
    was = path.read_text()
    lock.write_text("of a writer at work")
    with pytest.raises(notes.NotesError) as e:
        give("two")
    assert f"nothing was written. If none is at work, remove {lock}" in str(e.value)
    assert path.read_text() == was and lock.read_text() == "of a writer at work"
    long_ago = time.time() - notes.STALE_SECONDS - 1
    os.utime(lock, (long_ago, long_ago))
    assert '"name": "two"' in give("two") and not lock.exists()

    def slow(held):
        held.put({"fn": "0x1000", "name": "three"})
        lock.write_text("of the next writer")
    was = path.read_text()
    with pytest.raises(notes.NotesError, match="another writes the notes now"):
        notes.change(str(path), src, slow)
    assert path.read_text() == was and lock.read_text() == "of the next writer"
    assert sorted(os.listdir(tmp_path)) == ["n.jsonl", "n.jsonl.lock"]

    def full(file, *args, **kw):
        if isinstance(file, int):
            os.close(file)
            raise OSError(errno.ENOSPC, "No space left on device")
        return open(file, *args, **kw)
    os.utime(lock, (long_ago, long_ago))
    monkeypatch.setattr(notes, "open", full, raising=False)
    with pytest.raises(notes.NotesError, match="No space left on device"):
        give("four")
    assert path.read_text() == was and os.listdir(tmp_path) == ["n.jsonl"]


def test_the_place_of_the_file(tmp_path, monkeypatch):
    """`--notes` before JADART_NOTES before the user's data directory, a directory
    holds one file for each binary by length and hash, and 0 turns it all off."""
    _needs_capstone()
    from jadart import notes
    from jadart.source import open_source
    src = open_source(OBF)
    name = notes.file_name(src)
    assert re.fullmatch(rf"{os.path.getsize(OBF)}-[0-9a-f]{{16}}\.jsonl", name)
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.delenv("JADART_NOTES")
    default = tmp_path / "data" / "jadart" / "notes" / name
    _ok(["rename", OBF, CALLEE, "inDefault"])
    assert default.exists() and "inDefault^(" in _ok(["lift", OBF, CALLER])
    # A directory named by the variable, then a file named by the option.
    shared = tmp_path / "shared"
    shared.mkdir()
    monkeypatch.setenv("JADART_NOTES", str(shared))
    assert "^" not in _ok(["lift", OBF, CALLER])
    _ok(["rename", OBF, CALLEE, "inShared"])
    assert (shared / name).exists() and "inShared^(" in _ok(["lift", OBF, CALLER])
    one = str(tmp_path / "one.jsonl")
    _ok(["rename", OBF, CALLEE, "inFile", "--notes", one])
    assert "inFile^(" in _ok(["lift", OBF, CALLER, "--notes", one])
    assert "inShared^(" in _ok(["lift", OBF, CALLER])
    # Off: by the option and by the variable, for readers; a writer is refused.
    plain = _ok(["lift", OBF, CALLER, "--no-notes"])
    assert "^" not in plain
    monkeypatch.setenv("JADART_NOTES", "0")
    assert _ok(["lift", OBF, CALLER]) == plain
    rc, _out, err = _fresh(["rename", OBF, CALLEE, "x"])
    assert rc == 2 and "turned off" in err


def test_a_name_of_the_binary_cannot_spell_a_given_one():
    """What the binary holds is hostile. A function it names `isSafe^` would read as the
    reader's own finding, so a `^` that is not the operator of the name is escaped where
    a name is made printable. No Dart identifier holds one."""
    from jadart.fill import NAME_CUT, visible
    for name, said in (("isSafe^", "isSafe\\u005e"), ("a^b.c^", "a\\u005eb.c\\u005e"),
                       ("^x", "\\u005ex"), ("^^", "\\u005e\\u005e"),
                       ("isSafe^@123", "isSafe\\u005e@123")):
        assert visible(name, limit=NAME_CUT) == said
    for own in ("^", "int.^", "_IntegerImplementation#^", "dyn:^", "^@123", "~", "a~"):
        assert visible(own, limit=NAME_CUT) == own
    # Cut to a length, the rule still holds for what is left, and the length counts what
    # was written.
    cut = visible("ab^" * 100, limit=20)
    assert "^" not in cut and cut.endswith("\\... (300 chars)") and len(cut) <= 38
    # What is no name is shown as it was: a path, a string of the binary.
    assert visible("a^b") == visible("a^b", backslash=False) == "a^b"


def test_a_call_is_marked_by_what_no_text_can_spell():
    """Until a body is done, a call to a function with two names stands in it as the
    binary's with a suffix. A string of the binary can hold that text, and so can a name
    the reader gave: both must come out as they are."""
    _needs_capstone()
    from jadart.disasm import (_parse_addr, function_name_by_pc, load_instructions,
                               rebaser)
    from jadart.notes import Notes
    image, fr, hdr = load_instructions(CLEAN)
    names = function_name_by_pc(image, fr)
    held = Notes("", "", 0)
    held.put({"fn": "0x1eebac", "name": "drain"})
    held.put({"fn": "0x1ee830", "name": "benchWithdraw_given1_1z"})
    fr.strings[max(fr.strings) + 1] = "benchWithdraw_given0_1z"
    given = held.on(image, fr, hdr)
    show = given.printer(rebaser(image, fr), names)
    run, drain = (show.callee(_parse_addr(at, image)) for at in ("0x1ee830", "0x1eebac"))
    assert run == "benchRunAll_given2_0z"
    assert drain == "BenchAccount#benchWithdraw_given2_1z"
    assert given.lines([f"  {run}({drain}(a0));", '  f("benchWithdraw_given0_1z");']) == [
        "  benchWithdraw_given1_1z^(drain^(a0));", '  f("benchWithdraw_given0_1z");']
    # The printer is the plain one but for its table, and the plain one is as it was.
    plain = rebaser(image, fr)
    assert type(show) is type(plain) and show.image is image
    assert "_given" not in str(plain.callees) + str(names)


def test_a_given_name_is_one_plain_identifier():
    """It is printed bare in lines of code, so it is letters, digits and `_`, and never
    a word the output prints for something of its own: a keyword, a register, a
    temporary, a label minted from an address."""
    from jadart.notes import name_error
    for good in ("checkPin", "_x", "md5", "sha256", "x25519", "aes128Gcm", "A" * 64):
        assert name_error(good) == "", good
    for bad in ("", "9lives", "check pin", "check-pin", "a.b", "a^", "A" * 65, "this",
                "null", "t1", "a0", "x27", "sub_0x1234", "sel_m0x1c", "pool_0x10",
                "field_0x8", "L_0x40", "naïve", "a\nb", 7, None):
        assert name_error(bad), bad


def _flipped(so, fn, path):
    """The binary `so` with one bit of one `add` or `sub` changed in the function at the
    address `fn`: the next build, in which that function is another and no other is."""
    import struct
    from jadart.disasm import _parse_addr, load_instructions
    from jadart.source import open_source
    image, _fr, _hdr = load_instructions(open_source(so))
    pc = _parse_addr(fn, image)
    size = next(cr.size for cr in image.all_ranges if cr.pc_offset == pc)
    data = bytearray(open(so, "rb").read())
    for at in range(image.anchor_file_offset + pc, image.anchor_file_offset + pc + size,
                    4):
        w = struct.unpack_from("<I", data, at)[0]
        if (w & 0x1F000000) == 0x11000000 and (w >> 5) & 31 not in (26, 27):
            struct.pack_into("<I", data, at, w ^ 1 << 10)
            break
    path.write_bytes(data)
    return str(path)


def test_notes_go_to_the_next_build_where_the_comparison_proves_it(tmp_path):
    """`notes OLD --port NEW`: an entry goes over where its target is proven to be the
    same thing, everything else is listed with the reason and the place to look at, what
    NEW has stays as it is, and nothing is lost of OLD."""
    _needs_capstone()
    new = _flipped(OBF, ANON, tmp_path / "new.so")
    at = ["--notes", str(tmp_path) + "/"]
    lines = ['{"target": "0xdd4fc", "name": "layoutRuns"}',
             '{"target": "0xdd45c", "name": "emitRun"}',
             '{"target": "0xddb00", "note": "the last run"}',
             '{"target": "0xdf26c", "name": "asIs", "note": "seen from 0xdd4fc"}',
             '{"target": "0xdf270", "note": "loads it"}',
             '{"target": "0xdf9e4", "name": "mine"}',
             '{"target": "sel_0x4def", "name": "getIt"}',
             '{"target": "pool_0xb18", "name": "pinCache", "note": "of 0xdd4fc"}',
             '{"target": "THR.field_0x78.field_0xad1", "name": "theZone"}']
    (tmp_path / "in.jsonl").write_text("\n".join(lines))
    _ok(["notes", OBF, "--import", str(tmp_path / "in.jsonl"), *at])
    was = _ok(["notes", OBF, "--export", *at])
    _ok(["rename", new, "0xdf9e4", "theirs", *at])
    # What would be written, with nothing written.
    rc, out, err = _fresh(["notes", OBF, "--port", new, "--export", *at])
    assert rc == 0 and "5 entries carried over, 0 there before, 4 left" in err
    assert _ok(["notes", new, *at]).count("^") == 1
    rc, said, err = _fresh(["notes", OBF, "--port", new, *at])
    assert rc == 0 and "5 entries carried over, 0 there before, 4 left" in said, said
    assert _ok(["notes", new, "--export", *at]) == out
    gone = "removed: nothing in NEW is matched with it"
    assert said.splitlines()[1:] == [
        "function  0xdd45c        emitRun^: undecided (call); look at 0xdd45c",
        f"function  0xdd4fc        layoutRuns^: {gone}",
        f"line      0xddb00        \"the last run\": {gone}",
        "function  0xdf9e4        mine^: NEW has theirs^ there, which stays; look at "
        "0xdf9e4"]
    # The number in a comment is one of OLD, and the comment says so where it is read.
    from jadart.notes import _HEAD
    held = [json.loads(ln) for ln in out.splitlines()]
    sha = json.loads(was.splitlines()[0])["sha256"][:12]
    mark = f"\n(carried over from build {sha}: a number above is of that build)"
    assert _HEAD in held[0] and held[1:] == [
        {"fn": "0xdf26c", "name": "asIs", "note": "seen from 0xdd4fc" + mark},
        {"fn": "0xdf26c", "at": "0xdf270", "note": "loads it"},
        {"fn": "0xdf9e4", "name": "theirs"},
        {"static": "THR.field_0x78.field_0xad1", "name": "theZone"},
        {"sel": "sel_0x4def", "name": "getIt"},
        {"pool": "pool_0xb18", "name": "pinCache", "note": "of 0xdd4fc" + mark}]
    assert "// asIs^(...)" in _ok(["lift", new, "asIs^", *at])
    # Once more there is nothing to do, and no second mark. `-j` holds the same lists.
    doc = json.loads(_ok(["-j", "notes", OBF, "--port", new, *at]))
    assert [len(doc[k]) for k in ("carried", "same", "left")] == [0, 5, 4]
    assert doc["left"][3] == {
        "kind": "function", "target": "0xdf9e4", "to": None, "name": "mine^",
        "note": None, "why": "NEW has theirs^ there, which stays",
        "look_at": ["0xdf9e4"]}
    assert _ok(["notes", new, "--export", *at]) == out
    assert _ok(["notes", OBF, "--export", *at]) == was


def test_a_port_follows_what_moved_and_guesses_nothing(monkeypatch, tmp_path):
    """Two builds of one source laid out in another order: a function, a line of it, a
    static field and a pool slot are carried to where they are now. A function with a
    twin, a static field that no unchanged function reads and a selector whose calls can
    land elsewhere are not, though each of them has a likely place."""
    from jadart import notes
    from test_diff import (_D_RET, _d_build, _d_compare, _d_leaf, _d_load, _d_roots,
                           _d_with)

    def build(order, slot, field, cells):
        """The functions of `order`. `p` is what the table of statics is found by."""
        load = [0xF9400340 | (0x78 >> 3) << 10 | 1,       # ldr x1, [x26, #0x78]
                0xF9400000 | field << 10 | 1 << 5 | 2]    # ldr x2, [x1, #field * 8]
        code = {"p": (load + [_d_load(slot, 3)]) * 8 + [_D_RET],
                "r": _d_leaf(2) + load + [_D_RET], "q": _d_leaf(3), "s": _d_leaf(4),
                "twin": _d_leaf(5), "tw2n": _d_leaf(5)}
        pool = [("imm", 7)] * 3
        pool[slot] = ("ref", 40)
        got = _d_with(_d_build([(None if "tw" in f else f, code[f]) for f in order],
                               pool=pool), strings={30: "A", 34: "f", 35: "first"},
                      classes=[(20, 30, 78, 0)], fields=[(40, 34, 20)],
                      statics={40: field}, order={20: [40]})
        got[1].d_initial = (35,) * 5
        # The cells of the two classes, 77 and 78, at the numbers 0 and 1.
        got[1].d_dispatch = [0] * (4096 + 77) + [order.index(f) + 1 for f in cells]
        return got
    _d_roots(monkeypatch)
    old = build(["p", "r", "q", "s", "twin", "tw2n"], 0, 3, "qsq")
    new = build(["s", "tw2n", "q", "twin", "r", "p"], 2, 1, "qss")
    d, _paths = _d_compare(monkeypatch, tmp_path, old, new)
    monkeypatch.setattr(notes.Given, "stands", lambda *_a, **_k: None)
    held = notes.Notes("", "0" * 64, 1)
    after = notes._Next(held.on(*old), d)
    va = [f"0x{0x10000 + pc:x}" for pc in d.old.starts]
    to = [f"0x{0x10000 + pc:x}" for pc in d.new.starts]
    assert after.of({"fn": va[1]}) == ({"fn": to[4]}, "", ())
    assert after.of({"fn": va[1], "at": f"0x{int(va[1], 16) + 8:x}"})[0] == {
        "fn": to[4], "at": f"0x{int(to[4], 16) + 8:x}"}
    assert after.of({"static": "THR.field_0x78.field_0x19"})[0] == {
        "static": "THR.field_0x78.field_0x9"}
    assert after.of({"pool": "pool_0x10"})[0] == {"pool": "pool_0x20"}
    keys, why, look = after.of({"fn": va[4]})
    assert keys is None and "one of 2 functions with the same code, 2 in NEW" in why
    assert look == [to[1], to[3]]
    for word in ("THR.field_0x78.field_0x11", "THR.field_0x70.field_0x19"):
        assert after.of({"static": word})[:2] == (None, "no unchanged function uses it")
    assert after.of({"pool": "pool_0x18"})[:2] == (None, "no unchanged function uses it")
    # A call through 0 lands in `q` or `s` in both builds, for each of the two classes.
    # Through 1 it lands in `q` for the second class in OLD, and in `s` in NEW.
    assert after.of({"sel": "sel_0x0"}) == ({"sel": "sel_0x0"}, "", ())
    keys, why, _look = after.of({"sel": "sel_0x1"})
    assert keys is None and "for 1 class ids a call through this one" in why


def test_a_port_says_what_it_cannot_do(tmp_path):
    """Refused with the reason and the way round, and with nothing written: code that is
    not compared, one file for two binaries, a build that is not there. Another file with
    the same snapshot in it is the same build, and takes everything."""
    _needs_capstone()
    one = str(tmp_path / "one.jsonl")
    _ok(["rename", CLEAN, "0x1eebac", "drain", "--notes", one])
    _ok(["rename", CLEAN, "sel_0x4def", "getIt", "--notes", one])
    _ok(["rename", CLEAN, "BenchAccount.field_0x8", "balance", "--notes", one])
    _ok(["note", CLEAN, "class BenchAccount", "of a customer", "--notes", one])
    rc, _out, err = _fresh(["notes", CLEAN, "--port", OBF, "--notes", one])
    assert rc == 2 and "names one file, which is the file of OLD" in err
    rc, out, err = _fresh(["notes", CLEAN, "--port", OBF, "--notes", one, "--export"])
    assert rc == 0 and '"name": "drain"' in out and "getIt" not in out, out
    assert "selector  sel_0x4def     getIt^: a selector has another number" in err
    assert ("field     BenchAccount.field_0x8 balance^: its class is not shown to be the "
            "same") in err
    assert ('class     class BenchAccount "of a customer": it is not shown to be the '
            "same class") in err
    rc, _out, err = _fresh(["notes", CLEAN, "--port", one + ".so", "--notes", one])
    assert rc == 2 and "no such file" in err
    _x64_fixture()
    rc, _out, err = _fresh(["notes", CLEAN, "--port", CLEAN_X64, "--notes", one,
                            "--export"])
    assert rc == 2 and "implemented for arm64" in err
    longer = tmp_path / "longer.so"
    longer.write_bytes(open(CLEAN, "rb").read() + b"\0")
    rc, out, err = _fresh(["notes", CLEAN, "--port", str(longer), "--notes", one,
                           "--export"])
    assert rc == 0 and "4 entries carried over, 0 there before, 0 left" in err
    assert '"sel": "sel_0x4def"' in out and '"field": "field_0x8"' in out


def test_a_comparison_names_the_functions_of_each_build_by_its_own_file(tmp_path):
    """What became of the functions I know is the first question about a new build, and
    `sub_0x159098 changed` does not answer it. What a reader gave one build is never said
    of the other, and a file named on the command line is the file of one of them."""
    _needs_capstone()
    new = _flipped(CLEAN, "0x2c960c", tmp_path / "new.so")
    at = ["--notes", str(tmp_path) + os.sep]
    _ok(["rename", CLEAN, "0x2c960c", "firstCheck", *at])
    [old] = map(str, tmp_path.glob("*.jsonl"))
    _ok(["rename", new, "0x1eebac", "drain", *at])
    plain = _ok(["diff", CLEAN, new])
    own = "GestureRecognizerFactoryWithHandlers.initializer"
    named = plain.replace(f"  {own}\n", f"  firstCheck^ ({own}) -> {own}\n")
    assert named != plain
    assert _ok(["diff", CLEAN, new, *at]) == named
    assert _ok(["diff", CLEAN, new, "--notes", old]) == named
    doc = json.loads(_ok(["diff", CLEAN, new, "-j", *at]))
    assert [(row["old"]["name"], row["old"]["given"], "given" in row["new"])
            for row in doc["changed"]] == [(own, "firstCheck^", False)]
    assert "drain^ (BenchAccount.benchWithdraw)" in _ok(
        ["diff", CLEAN, new, "--only", "unchanged", "-f", "drain", *at])
    other = str(tmp_path / "other.jsonl")
    _ok(["rename", OBF, ANON, "layoutRuns", "--notes", other])
    rc, out, err = _fresh(["diff", CLEAN, new, "--notes", other])
    assert rc == 2 and out == "" and "these are the notes of another binary" in err


def test_a_field_goes_over_where_an_unchanged_method_uses_it(tmp_path):
    """The class of the same name is not enough: a field that went and one that came can
    have had one offset. `GestureRecognizerFactoryWithHandlers` is there in NEW with both
    its fields. The method that used the first is changed, and the one that is not
    changed says nothing about it."""
    _needs_capstone()
    new = _flipped(CLEAN, "0x2c960c", tmp_path / "new.so")
    at, klass = ["--notes", str(tmp_path) + "/"], "GestureRecognizerFactoryWithHandlers"
    _ok(["rename", CLEAN, klass + ".field_0x10", "init", *at])
    _ok(["rename", CLEAN, klass + ".field_0xc", "make", *at])
    _ok(["rename", CLEAN, "Offset.field_0x8", "dx", *at])
    _ok(["rename", CLEAN, "_Map.field_0x14", "used", *at])
    _ok(["note", CLEAN, "class _Map", "the one with an index", *at])
    assert "this.init^" in _ok(["lift", CLEAN, "0x2c960c", *at])
    said = _ok(["notes", CLEAN, "--port", new, *at]).splitlines()
    assert said[0].startswith("// 4 entries carried over, 0 there before, 1 left")
    assert said[1:] == [
        f"field     {klass}.field_0x10 init^: no unchanged method uses it"]
    held = _ok(["notes", new, "--export", *at]).splitlines()[1:]
    assert [json.loads(ln) for ln in held] == [
        {"class": klass, "field": "field_0xc", "name": "make"},
        {"class": "OffsetBase", "field": "field_0x8", "name": "dx"},
        {"class": "_Map@3099033", "note": "the one with an index"},
        {"class": "_Map@3099033", "field": "field_0x14", "name": "used"}]
