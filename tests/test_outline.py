"""`--outline`: the lines of a body that say what it does, and a count of the others."""
import json
import re
import shlex

import pytest

from helpers import CLEAN, OBF, _fresh, _needs_capstone, _Served

CLEAN_X64 = CLEAN.replace("/clean/", "/clean-x64/").replace("arm64-v8a", "x86_64")

#: Lines as `lift` prints them, and what each holds that a reader looks for.
KEPT = [
    "if (t1 > this.field_0x8) {", "} else {", "} else if (t1 == null) {",
    "while (true) {", "do {", "} while (t1 < t2);", "switch (t1) {", "case 3:",
    "return t1;", "return;", "throw t13;", "break;", "continue;", "goto L_0x40;",
    "L_0x6773c:", "try {", "} catch (e) {", "await t3;", "",
    "benchRunAll(t1);", "var t2 = benchRunAll(t1);", "this.field_0x8 = f(t1);",
    "var t7 = new Pointer();", "t4.call(t1);", "var t1 = t0[t2](t3);",
    "var t2 = <int>[](t1);", 't1.field_0x8 = "tap run";', 'var t1 = "a = b;";',
    "t1 = sel_m0xe6c(t2);", "x1 = t3;  // value unknown", "// a note",
    "some line of a shape that is new", "t1 = t2", "fallthrough;",
    # The members whose name is no word: an operator, and a constructor with no name.
    "var t12 = Offset#+(a2, t11);", "var t1 = t2.==(t3);", "var t1 = _Double#*(t2, t3);",
    "var t1 = Offset#unary-(t2);", "t1 = Uint8List#[](t2, t3);", "Map#[]=(t1, t2, t3);",
    "var t1 = t2.~/(t3);", "var t1 = State.(t0);", "var t1 = X@123.(t0, t1);",
    "var t1 = t2.<=(t3) & 1;", "var t10 = BooleanExpressionOperators|&(t5, t9);",
    "var t44 = t43.dyn:+(t35);", "var t4 = t3.dyn:~();",
    # A wait, a choice, and what the binary says in words: a constant and a static field.
    "var t1 = await t0;", "t1 = t2 == null ? t3 : 0;", "t1.field_0x8 = await t2;",
    "t0.field_0xc = const WhitespaceCharPredicate{};",
    "t22.field_0x10 = Axis.horizontal;",
    "t1 = PathProviderPlatform._instance@413436587;", "t2 = _Private@12.field;",
    "t8 = debugPrint;", "t3 = _sequence@567113086;", "counter = t1 + 1;",
    # A name that a reader gave has a `^` after it, and one from a reference build a `~`.
    "var t2 = t1.validate^(a1);", "var t2 = t1.padLeft~(a1, t0);", "drain^(t1);",
    "var t2 = t1.validate$given$(a1);", "t1 = t2.==~(t3);", "t1 = t2.verify^(a1) & 1;",
    "var t1 = token^;", "t1.field_0x8 = config^;", "//^ what a reader says of it",
]
DROPPED = [
    "}", "  }", "var t3;", "var t1 = t0.field_0x8;", "this.field_0x8 = NULL;",
    "t1 = (t2 + 3) * t4;", "var t1 = a1.toSigned(32) >> 1;", "t1 += 1;", "t1 <<= 2;",
    "t0 = ((t0 & 0xffffffff) * 31 + t1).toUnsigned(32) & 0xffffffff;",
    "var t5 = this.field_0x14[t1 + (t2 >> 1)];", "t1.field_0x8 = !(t2 == t3);",
    "FP[(t1 >> 1) + 2] = t3;", 't1 = "";', "t1 = -(t2);", "t1 >>>= 3;",
    "var t1 = FP.field_0x18;", "THR.field_0x788 = THR.field_0x588;", "t1 = SP.x;",
    "t4 = (t3.tags >> 12) & 0xfffff;", "t1.field_0x8 = pool_0x12b58;", "t1 = 1.5e-7;",
    "t1 = t2.length;", "var t3 = a1;", "t1 = (~(t2 & 0xff)).toUnsigned(32) | (t3 & 1);",
    "t9 = double.nan;", "var d0_unknown;", "t1.field_0x8 = xmm0;", "t1 = rax + r12;",
    "t38.endValue = 100;", "t1 = st0;",
    # The `~` and the `^` of arithmetic, and a field a reader named, as one with a name.
    "t1 = ~(t2);", "t1 = a1 ^ (t2 + 1);", "t1 = t2 ^ (~(t3 >> 1));", "t1 ^= t2;",
    "t1 = t2[~(a1)];", "t1 = -(~(t2));", "this.cents^ = t1;", "t1 = this.cents^;",
]


def test_the_rule_keeps_what_says_something():
    """A line goes only when it is a brace, a declaration or an assignment that calls
    nothing, chooses nothing and names nothing. A shape or a word the rule does not know
    stays."""
    from jadart.outline import dropped
    assert [s for s in KEPT if dropped("    " + s)] == []
    assert [s for s in DROPPED if not dropped("    " + s)] == []


def test_a_string_is_no_code():
    """A string can hold any text, so what is inside one decides nothing, and a line that
    holds one stays."""
    from jadart.outline import dropped
    assert not dropped(r't1 = "}";') and not dropped(r't1 = "\\";')
    assert not dropped(r't1 = "a\"b";') and not dropped('t1 = "not closed;')


@pytest.fixture(scope="module", params=[CLEAN, CLEAN_X64, OBF],
                ids=["arm64", "x64", "obfuscated"])
def bodies(request):
    """What a session answers on one build, and the largest functions of it."""
    _needs_capstone()
    with pytest.MonkeyPatch.context() as mp:
        mp.delenv("JADART_SERVER", raising=False)
        one = _Served(request.param)
        rc, out, _err = one.ask(["functions", request.param, "-s", "size", "-n", "40"])
        assert rc == 0
        found = re.findall(r"^(0x[0-9a-f]+) ", out, re.M)
        yield one.ask, request.param, found[3::6]
        one.close()


def _rows(text: str) -> list:
    """(first line, last line, text or None) of each row an outline prints."""
    out, at = [], None
    for ln in text.split("\n")[:-2]:
        skip = re.fullmatch(r" +\.\.\. (\d+) lines?", ln)
        n = int(ln.split(None, 1)[0]) if skip is None else at + 1
        last = n if skip is None else at + int(skip.group(1))
        out.append((n, last, None if skip else ln))
        at = last
    return out


def test_every_line_is_there_or_counted(bodies):
    """The numbers are the ones `--lines` takes, each line that is shown is the one
    `lift` prints there, and the counts say where the others were."""
    ask, lib, addresses = bodies
    assert len(addresses) > 4
    dropped_lines = 0
    for at in addresses:
        whole = ask(["lift", lib, at])[1].split("\n")[:-1]
        rc, text, _err = ask(["lift", lib, at, "--outline"])
        assert rc == 0 and text.endswith(", none left\n")
        rows, n = _rows(text), 1
        for first, last, shown in rows:
            assert first == n, (at, first, n)
            n = last + 1
            if shown is not None:
                wide = max(3, len(str(len(whole))))
                assert shown == f"{first:>{wide}}  {whole[first - 1]}".rstrip(), at
                continue
            dropped_lines += last - first + 1
            for ln in whole[first - 1:last]:
                # Said another way than the rule says it.
                bare = re.sub(r"\.to(Signed|Unsigned)\(32\)", "", ln)
                assert '"' not in bare.replace('""', ""), ln
                assert not re.search(r"\b(if|while|return|throw|goto|new|else|await|"
                                     r"const)\b| \? ", bare), ln
                assert not re.search(r"[A-Za-z_]\w*(@\d+)?[.#]?[^\s\w()]*\(", re.sub(
                    r"\[[^\]]*\]|\b[atx]\d+\b", "", bare)), (at, ln)
        assert n == len(whole) + 1, at
    assert dropped_lines > 100


def test_an_outline_is_cut_and_goes_on(bodies):
    """`--budget` cuts an outline as it cuts any answer: whole rows, the command for the
    rest, and all parts together are the outline. In `-j` too."""
    ask, lib, addresses = bodies
    at = addresses[0]
    whole = ask(["lift", lib, at, "--outline"])[1].split("\n")[:-2]
    argv, got = ["lift", lib, at, "--outline", "--budget", "1500"], []
    while argv:
        rc, text, _err = ask(argv)
        assert rc == 0 and len(text) <= 1500 or len(text.split("\n")) == 3
        *lines, last, _end = text.split("\n")
        got += lines
        command = re.search(r": jadart (.*)$", last)
        argv = shlex.split(command.group(1)) if command else None
        assert len(got) <= len(whole), last
    assert got == whole

    full = json.loads(ask(["lift", lib, at, "--outline", "-j"])[1])["functions"][0]
    argv, rows = ["lift", lib, at, "--outline", "-j", "--budget", "2500"], []
    while argv:
        doc = json.loads(ask(argv)[1])
        for f in doc["functions"]:
            rows += f.get("outline", [])
        argv = doc["page"]["next"] and shlex.split(doc["page"]["next"])[1:]
        assert len(rows) <= len(full["outline"])
    assert rows == full["outline"] and "body" not in full
    text = {r[0]: r[2] for r in _rows("\n".join([*whole, "", ""]))}
    for e in rows:
        assert ("skipped" in e) == (text[e["line"]] is None)
        assert "skipped" in e or text[e["line"]].endswith(e["text"])


def test_a_range_of_an_outline_has_the_numbers_of_the_whole(bodies):
    """`--lines A:B` says which lines of the answer, not which rows of the outline, and a
    run of dropped lines is counted only as far as the range goes."""
    ask, lib, addresses = bodies
    at = addresses[0]
    total = len(ask(["lift", lib, at])[1].split("\n")) - 1
    for a, b in ((1, 9), (20, 41), (total - 5, total)):
        rc, text, _err = ask(["lift", lib, at, "--outline", "--lines", f"{a}:{b}"])
        rows = text.split("\n")[:-2]
        n = a
        for ln in rows:
            skip = re.fullmatch(r" +\.\.\. (\d+) lines?", ln)
            if skip is None:
                assert int(ln.split(None, 1)[0]) == n
            n += int(skip.group(1)) if skip else 1
        assert rc == 0 and n == b + 1, (a, b, text)


def test_decompile_has_an_outline_and_a_miss_stays_one(bodies):
    ask, lib, _addresses = bodies
    if lib == CLEAN:
        rc, text, _err = ask(["decompile", lib, "BenchAccount", "--outline"])
        assert rc == 0 and "return false;" in text and "... " in text
        rows = json.loads(ask(["decompile", lib, "BenchAccount", "--outline", "-j"])[1])
        assert "lines" not in rows and [e for e in rows["outline"] if "skipped" in e]
    plain = ask(["lift", lib, "no_such_function"])
    assert ask(["lift", lib, "no_such_function", "--outline"]) == plain
    plain = ask(["lift", lib, "no_such_function", "-j"])
    assert ask(["lift", lib, "no_such_function", "--outline", "-j"]) == plain
    for command in ("disasm", "functions", "context"):
        with pytest.raises(SystemExit) as e:
            _fresh([command, lib, "main", "--outline"])
        assert e.value.code == 2
