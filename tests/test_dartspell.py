"""The --dart spelling of tier 3."""
import json
import os
import re

from helpers import (
    CLEAN, CLEAN_X64, OBF, _ROW_REG, _dart_tokens_left, _exported, _lift_485,
    _needs_capstone, _skip, _x64_fixture,
)


def test_x64_exports_at_tier_three_the_same_whatever_the_processes(tmp_path):
    """`export` writes an x86_64 app at tier 3, the same files with one process and with
    two, and `--dart` respells the same bodies, a kept x86_64 instruction in quotes:
    `dartspell.unspell` gives the default text back (#589)."""
    _needs_capstone()
    from jadart import dartspell
    _x64_fixture()
    (default, dart), _stats, _top = _dart_trees(tmp_path, CLEAN_X64, app_only=True)
    pre = list(dartspell.PREAMBLE)
    assert default.keys() == dart.keys() and len(dart) > 15
    for rel, lines in dart.items():
        n = lines.index(pre[0])
        assert dartspell.unspell(lines[:n] + lines[n + len(pre):]) == default[rel], rel
        assert not _dart_tokens_left(lines), (rel, _dart_tokens_left(lines)[:3])
    own = "\n".join(default["flubench_corpus/constructs.dart"])
    assert '==("FLUBENCH{str_literal_compare}")' in own, own[:400]
    assert not _ROW_REG.search(own), _ROW_REG.search(own)
    from jadart.export import export
    export(CLEAN_X64, str(tmp_path / "two"), app_only=True, jobs=2)
    two = _exported(tmp_path / "two")[2]
    assert {rel: text.split("\n") for rel, text in two.items()} == default
    # An instruction kept as it is, and a register of it, in a body of their own.
    kept = ["  movmskpd eax, xmm1   // xmm1 holds 0.0", "  return rax & 1;"]
    said = dartspell.spell_body(kept)
    assert said[0].strip().startswith("asm(") and dartspell.unspell_body(said) == kept


# ---- the --dart print mode (dartspell) -------------------------------------------------

#: One of each spelling tier 3 prints that the Dart parser refuses, as an export writes
#: it, and beside it what `--dart` prints instead.
_DART_SPELLINGS = (r"""class _Map@3099033 extends __Map&_HashVMBase&MapMixin@3099033 {
  _index@3099033;   // @0x8
  unknown;

  []=(a1, a2) {  // 0x2cb234, 144 bytes
    if (a1 u< this._index@3099033.length) {
      []=(this._index@3099033, a1, a2);
    }
    var t0 = get:iterator(...);
    t0.[](?);
    return -(t0, ?) u>= (a2 + 1) ? true : false;
  }
  get:length();  // no code (inlined, abstract, or no range)
}

// class Foo, in <anonymous closure>
<anonymous closure>(a0, ...) {  // 0x1aac90, 80 bytes
  var t1 = await send(NULL, const Codec{field_0x8: "a$b\U0001f600", f: ?});
  x0 = const[200] @0x60d8{0x1e, 0x2, ...}[a0 & 0xff];
  _Error@0150898.(new Closure(#tearoff#x, this), <TypeArguments>);
  unknown(asm, t1.unknown);
  if (a0 != NULL) {
    goto L_0x248;
  }
  goto 0x228e54;  // TRUNCATED: past the instruction cut
  L_0x248:
  csel x2, x16, x2, ls   // x16 holds "$"
  return dyn:+(a0);
  L_0x24c:
}""", r"""class _Map$3099033 extends __Map$and$_HashVMBase$and$MapMixin$3099033 {
  var _index$3099033;   // @0x8
  var unknown$n$;

  $indexset$(a1, a2) {  // 0x2cb234, 144 bytes
    if (ult(a1, this._index$3099033.length)) {
      $indexset$(this._index$3099033, a1, a2);
    }
    var t0 = get$_iterator(unknownArgs);
    t0.$index$(unknown);
    return uge($sub$(t0, unknown), (a2 + 1)) ? true : false;
  }
  external get$_length();  // no code (inlined, abstract, or no range)
}

// class Foo, in <anonymous closure>
$anonymous_closure$(a0, unknownArgs) async {  // 0x1aac90, 80 bytes
  var t1 = await send(NULL, const Codec(field_0x8: "a\$b\u{01f600}", f: unknown));
  x0 = constList(200, 0x60d8, [0x1e, 0x2, ...more])[a0 & 0xff];
  _Error$0150898.new(new Closure($h$tearoff$h$x, this), $lt$TypeArguments$gt$);
  unknown$n$(asm$n$, t1.unknown);
  if (a0 != NULL) {
    goto(#L_0x248);
  }
  goto(0x228e54);  // TRUNCATED: past the instruction cut
  L_0x248:;
  asm("csel x2, x16, x2, ls");   // x16 holds "$"
  return dyn$_$add$(a0);
  L_0x24c:;
}""")


def test_the_dart_spelling_of_each_thing_dart_cannot_say_reads_back():
    """Tier 3 printed 0 of 500 planted bodies the Dart parser takes, and 19% of the
    clean fixture's: `f(...)`, `name@123`, `a u< b`, `get:x`, `goto L;`, a label before
    `}`, a raw instruction and `?` are not Dart. `--dart` respells each, and `unspell`
    gives the default text back, so the two never part."""
    from jadart import dartspell
    default, dart = (t.split("\n") for t in _DART_SPELLINGS)
    assert dartspell.spell(default) == dart
    assert dartspell.unspell(dart) == default
    assert not _dart_tokens_left(dart)
    # Text that already reads like this mode's own is kept apart from it.
    own = ["f() {  // 0x0, 4 bytes", "  x = const C(more) + goto(1) + y.new(unknown);",
           '  asm("a");', "}"]
    assert dartspell.spell(own)[1:3] == [
        "  x = const C$n$(more$n$) + goto$n$(1) + y.new$n$(unknown$n$);",
        '  asm$n$("a");']
    assert dartspell.unspell(dartspell.spell(own)) == own
    # An obfuscated build names a class `if`: a name wherever the printer puts no
    # keyword, and the statement keeps its own spelling.
    kw = ["class if extends hf {", "  do(a1) {  // 0x10, 8 bytes",
          "    if (a1 is in) {", "      return new if();", "    }",
          "    var t1 = const if{f: 1} + const if(2) + is(a1) + x.for;", "  }", "}"]
    assert dartspell.spell(kw) == [
        "class if$n$ extends hf {", "  do$n$(a1) {  // 0x10, 8 bytes",
        "    if (a1 is$n$ in$n$) {", "      return new if$n$();", "    }",
        "    var t1 = const if$n$(f: 1) + const if$n$$n$(2) + is$n$(a1) + x.for$n$;",
        "  }", "}"]
    assert dartspell.unspell(dartspell.spell(kw)) == kw
    # Every unknown is still a word to count, and none became an empty argument list.
    text = "\n".join(dart)
    assert text.count("unknownArgs") == "\n".join(default).count("...") - 1 == 2
    assert text.count("...more") == 1 and text.count('asm("') == 1
    assert len(re.findall(r"(?<![\w$.])unknown(?![\w$])", text)) == 3
    # The words of the mode are declared in what every file begins with.
    declared = "\n".join(dartspell.PREAMBLE)
    for word in dartspell.HELPERS:
        assert re.search(rf"\b{word}\b[(;= ]", declared), word
    assert all(ln.isascii() and len(ln) <= 90 for ln in dartspell.PREAMBLE)


def test_a_name_becomes_one_dart_identifier_and_reads_back():
    """A name of the binary is any text. The code that makes it an identifier has to
    read back whatever it is, a name spelled like the code itself included."""
    import random
    from jadart.dartspell import HELPERS, _RESERVED, decode, encode
    names = ["a", "_x@12", "get:x", "a$b", "==", "[]=", "<anonymous closure>", "new",
             "9lives", "", "a@b", "x:1", "na\u00efve", "$n$", "a$x41$", "dyn:+", "$1",
             "a$$b", "\\... (12 chars)", "_A&B&C@7", "X|get#y", "unary-", "$_", "$",
             *HELPERS, *sorted(_RESERVED)]
    rng = random.Random(5)
    alphabet = "ab_$@:#|&<>=+-[] .x41n09\u00e9"
    names += ["".join(rng.choice(alphabet) for _ in range(rng.randrange(1, 9)))
              for _ in range(3000)]
    seen = {}
    for name in names:
        ident = encode(name)
        assert re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*", ident), (name, ident)
        assert ident not in HELPERS and ident not in _RESERVED, (name, ident)
        assert decode(ident) == name, (name, ident)
        assert seen.setdefault(ident, name) == name, (name, seen[ident], ident)
    assert encode("_list@4220832") == "_list$4220832"
    assert encode("get:iterator") == "get$_iterator"
    # A plain identifier is left alone, and so is one the code did not make.
    assert encode("field_0x8") == "field_0x8" and decode("a$zz") == "a$zz"


def test_the_mark_after_a_name_is_part_of_the_name():
    """A name ends in `~` where a signature library inferred it, and in `^` where a
    reader gave it. `new Offset~();` was printed as it stood, which no Dart parser takes.
    An operator is no mark: it has a space before it, or begins what it is applied to."""
    from jadart import dartspell
    for line, said in (
            ("  var t2 = new Offset~();", "  var t2 = new Offset$sig$();"),
            ("  t1 = const _RootZone~@5048458{};",
             "  t1 = const _RootZone$sig$$5048458();"),
            ("  t1 = const Border~{field_0x8: Brightness~.light};",
             "  t1 = const Border$sig$(field_0x8: Brightness$sig$.light);"),
            ("  t0.padLeft~(checkPin^(a1 ~/ 2), ~a2);",
             "  t0.padLeft$sig$(checkPin$given$(a1 ~/ 2), ~a2);"),
            ("  Offset~#scale~(t0 ^ t1, new Closure(run^, this));",
             "  Offset$sig$$h$scale$sig$(t0 ^ t1, new Closure(run$given$, this));"),
            ("  t1 = ~/(a0, 2) + _Smi#~(a1);",
             "  t1 = $tdiv$(a0, 2) + _Smi$h$$not$(a1);")):
        assert dartspell.spell_body([line]) == [said]
        assert dartspell.unspell_body([said]) == [line]
        assert not _dart_tokens_left([said])
    assert _dart_tokens_left(["  var t2 = new Offset~();"])


def _dart_trees(tmp_path, so, **how):
    """An export of `so` in the default spelling and one with `dart`: {file: lines}
    of each, and the two stats."""
    from jadart.export import export
    trees, stats = [], []
    for dart in (False, True):
        out = tmp_path / ("dart" if dart else "default")
        stats.append(export(so, str(out), dart=dart, **how))
        trees.append({rel: text.split("\n") for rel, text in _exported(out)[2].items()})
    return trees, stats, tmp_path


def _kept_by_body(tree, w) -> dict:
    """{"lines", "bodies"} of a --dart tree that call the helper `w` as a statement,
    counted from the bodies under each header, apart from export's own count."""
    from jadart import dartspell
    out = {"lines": 0, "bodies": 0}
    for lines in tree.values():
        pad = None
        for ln in lines:
            m = dartspell._DART_HEADER.match(ln) if pad is None else None
            if m:
                pad, hit = m.group(1), False
            elif pad is not None and ln == pad + "}":
                out["bodies"] += hit
                pad = None
            elif pad is not None and re.match(rf'\s*{w}\("', ln):
                out["lines"] += 1
                hit = True
    return out


def _kept_said(said, w) -> dict:
    """The counts summary.txt prints for the helper `w`."""
    m = re.search(rf"^ {{12}}{w}\(\.\.\.\) (\d+) lines?(?: in (\d+) bod(?:y|ies))?: ",
                  said, re.M)
    assert m, (w, said[:600])
    return {"lines": int(m[1]), "bodies": int(m[2] or 0)}


def test_a_kept_line_is_told_by_its_tokens_from_one_that_only_reads_like_it():
    """summary.txt counts the lines of a --dart export that call `asm` or `verbatim`
    (#602). A string that holds the text of a call, or a name of the binary spelled
    like a helper, is not one."""
    from jadart import dartspell
    assert dartspell.kept('    asm("ldr x0, [x1]");') == "asm"
    assert dartspell.kept('  verbatim("x = [...a];");  // why') == "verbatim"
    assert dartspell.kept('  if (verbatim("x0 == [...a] ")) {') == "verbatim"
    assert dartspell.kept('  } verbatim(" x = [...a];");') == "verbatim"
    for line in ('  x0 = "asm(";', '  return asm$n$(x0);', '  x0.verbatim$n$ (x1);',
                 "  // asm(", "  t0 = a1.sel_m0x628(unknownArgs);", ""):
        assert dartspell.kept(line) is None, line
    assert dartspell.kept(dartspell.spell_body(["  x = [...a];"])[0]) == "verbatim"
    assert dartspell.kept(dartspell.spell_body(["  ldr x0, [x1]"])[0]) == "asm"
    assert dartspell.kept(dartspell.spell_body(["  return x0;"])[0]) is None


def test_export_with_dart_is_the_default_tree_respelled(tmp_path):
    _needs_capstone()
    from jadart import dartspell
    (default, dart), (s0, s1), top = _dart_trees(tmp_path, CLEAN, app_only=True)
    assert default.keys() == dart.keys() and len(dart) > 1
    held = s1.pop("kept")                     # what only --dart has (#602)
    assert "kept" not in s0 and s0 == s1
    pre = list(dartspell.PREAMBLE)
    for rel, lines in dart.items():
        n = lines.index(pre[0])
        assert lines[n:n + len(pre)] == pre and lines[n + len(pre)] == "", rel
        assert all(ln.startswith("// ") for ln in lines[:n]), rel
        assert dartspell.unspell(lines[:n] + lines[n + len(pre):]) == default[rel], rel
        assert not any(ln in pre for ln in default[rel]), rel
        assert not _dart_tokens_left(lines), (rel, _dart_tokens_left(lines)[:3])
    own = "\n".join(dart["flubench_corpus/constructs.dart"])
    assert "(unknownArgs)" in own and "(...)" not in own
    # What is not source is the same file, and summary.txt says which spelling it is.
    for name in ("strings.txt", "pool.txt", "selectors.txt", "constants.txt"):
        same = [(top / tree / name).read_bytes() for tree in ("default", "dart")]
        assert same[0] == same[1], name
    said = (top / "dart" / "summary.txt").read_text()
    assert "spelling    --dart: spelled to parse as Dart" in said
    assert "every body parses" not in said      # nothing an export did not check
    assert "render as (unknownArgs)" in said
    assert "--dart" not in (top / "default" / "summary.txt").read_text()
    # and how much of it is kept as text, which is what a grep of the tree finds (#602)
    for w in dartspell.KEPT:
        found = [ln for t in dart.values() for ln in t
                 if ln not in pre and dartspell.kept(ln) == w]
        assert held[w]["lines"] == len(found), (w, held[w], len(found))
        assert held[w]["lines"] == sum(f'{w}("' in ln for t in dart.values() for ln in t)
        assert _kept_by_body(dart, w) == held[w] == _kept_said(said, w), w
    assert held["verbatim"] == {"lines": 0, "bodies": 0}


def test_the_dart_spelling_reads_back_for_every_body_of_the_fixtures(tmp_path):
    """The reverse map is what lets the CPU scorer keep one parser, so it has to hold
    for every body printed, not for a sample."""
    _needs_capstone()
    from jadart import dartspell
    from jadart.export import export
    for so in (CLEAN, OBF):
        out = tmp_path / os.path.basename(os.path.dirname(os.path.dirname(
            os.path.dirname(so))))
        stats = export(so, str(out), tier=3)
        bodies = 0
        for rel, text in _exported(out)[2].items():
            lines = text.split("\n")
            dart = dartspell.spell(lines)
            assert dartspell.unspell(dart) == lines, rel
            left = _dart_tokens_left(dart)
            assert not left, (rel, left[:3])
            bodies += sum(bool(dartspell._DART_HEADER.match(ln)) for ln in dart)
            # No line of a fixture is kept whole, and a build that is not obfuscated
            # has no name spelled like a keyword: a `$n$` there would be a keyword the
            # printer writes in a shape this mode does not know.
            said = "\n".join(dart)
            assert "verbatim(" not in said, rel
            assert so == OBF or "$n$" not in said, rel
        assert bodies == stats["bodies"] > 5000, (so, bodies)


def test_export_with_dart_parses(tmp_path):
    """Every file `export --dart` writes goes through the Dart parser. It needs dart on
    the path, and skips where there is none."""
    import shutil
    import subprocess
    _needs_capstone()
    dart = shutil.which("dart")
    if dart is None:
        _skip("  SKIP test_export_with_dart_parses (no dart on the path)")
    from jadart.export import export
    # The app's own code is enough to see the default refused. What must parse is every
    # body: 33 of the 330 files did not while `&f`, a closure's function, had no spelling.
    for name, how in (("default", {"app_only": True}),
                      ("dart", {"dart": True, "jobs": 4})):
        export(CLEAN, str(tmp_path / name), **how)
        p = subprocess.run([dart, "format", "-o", "none",
                            str(tmp_path / name / "sources")],
                           capture_output=True, text=True, timeout=600)
        refused = set(re.findall(r"^line \d+, column \d+ of (\S+\.dart):",
                                 p.stdout + p.stderr, re.M))
        if name == "dart":
            assert not refused and p.returncode == 0, (p.stdout + p.stderr)[-2000:]
        else:
            assert refused, "the default spelling parses now: is this mode still needed?"
    # The names an obfuscated build has, spelled like the words Dart reserves.
    from jadart import dartspell
    body = ["f(a1) {  // 0x0, 4 bytes", *("  " + ln for ln in _DART_KEYWORD_NAMES), "}"]
    (tmp_path / "names.dart").write_text(
        "\n".join([*dartspell.PREAMBLE, *dartspell.spell(body)]))
    (tmp_path / "kept.dart").write_text(            # lines kept whole, braces as code
        "\n".join([*dartspell.PREAMBLE, *dartspell.spell(_DART_KEPT_BLOCKS)]))
    for name in ("names.dart", "kept.dart"):
        p = subprocess.run([dart, "format", "-o", "none", str(tmp_path / name)],
                           capture_output=True, text=True, timeout=600)
        assert p.returncode == 0, (name, (p.stdout + p.stderr)[-2000:])


def test_lift_with_dart_prints_a_function_the_default_reads_back_from(capsys):
    _needs_capstone()
    from jadart import cli, dartspell
    assert cli.main(["lift", CLEAN, "benchWithdraw"]) == 0
    default = capsys.readouterr().out.split("\n")
    assert cli.main(["lift", CLEAN, "benchWithdraw", "--dart"]) == 0
    dart = capsys.readouterr().out.split("\n")
    pre = list(dartspell.PREAMBLE)
    assert dart[:len(pre)] == pre
    fn = [ln for ln in dart[len(pre):] if ln]
    assert dartspell._DART_HEADER.match(fn[0]) and fn[-1] == "}", fn[:1]
    back = dartspell.unspell(fn)
    assert back[1:-1] == [ln for ln in default[1:] if ln]
    assert cli.main(["lift", CLEAN, "benchWithdraw", "--dart", "-j"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["functions"][0]["dart"] is True
    assert doc["functions"][0]["body"] == [ln.strip() for ln in fn[1:-1]]
    assert cli.main(["lift", CLEAN, "benchWithdraw", "-j"]) == 0
    plain = json.loads(capsys.readouterr().out)["functions"][0]
    assert dartspell.unspell_body(doc["functions"][0]["body"]) == plain["body"]
    assert "dart" not in plain


#: Lines an obfuscated build can print: a name spelled like a word Dart reserves, in
#: each place a name stands. Beside each, what `--dart` prints.
_DART_KEYWORD_NAMES = {
    "f(const Closure{function: &in}, &_a@12, t1 & t2);":
        "f(const Closure(function: $and$in$n$), $and$_a$12, t1 & t2);",
    "if (t0.as(a1) u< t1) {": "if (ult(t0.as(a1), t1)) {",
    "}": "}",
    "if (in.field_0x8 u< t1) return C.(a) u< b;":
        "if (ult(in$n$.field_0x8, t1)) return ult(C.new(a), b);",
    "var t2 = as(a1) u>= 4 ? a1.as u< t1 : return.x u> 2;":
        "var t2 = uge(as(a1), 4) ? ult(a1.as, t1) : ugt(return$n$.x, 2);",
    "var t3 = await f(a) u<= const C{f: 1};":
        "var t3 = ule(await f(a), const C(f: 1));",
    "var t4 = new if(a) u< for + await + new.x + var(1) + this.null;":
        "var t4 = ult(new if$n$(a), for$n$ + await$n$ + new$n$.x + var$n$(1) "
        "+ this.null$n$);",
    "return new Closure(if, ...);": "return new Closure(if$n$, unknownArgs);",
    r"throw foo\u202ebar(a1) u< do;": "throw ult(foo$x5c$u202ebar(a1), do$n$);",
}


def test_a_name_spelled_like_a_keyword_stays_whole_beside_an_unsigned_compare():
    """`t0.as(a1) u< t1` came out `t0.asult((a1), t1)` and did not read back: the scan
    for the left operand of the compare stopped at any word spelled like a keyword,
    and a name can be spelled like one. Only a keyword in the shape the printer writes
    it ends an operand; every other word is a name, and is part of it."""
    from jadart import dartspell
    default = ["f(a1) {  // 0x0, 4 bytes", *("  " + ln for ln in _DART_KEYWORD_NAMES),
               "}"]
    dart = dartspell.spell(default)
    assert [ln.strip() for ln in dart[1:-1]] == list(_DART_KEYWORD_NAMES.values())
    assert dartspell.unspell(dart) == default
    assert not _dart_tokens_left(dart)
    # The keywords keep their own spelling where the printer writes them.
    own = ["f() async {  // 0x0, 4 bytes", "  while (true) {", "    if (a) break;",
           "    var t1 = await g(new C(), const D(f: 1));", "  } else {", "    rethrow;",
           "  }", "  if (b) continue;", "  throw new E(a);", "  return;", "}"]
    assert dartspell.spell(dartspell.unspell(own)) == own
    assert not re.search(r"\$n\$", "\n".join(own))


def _dart_statements(count):
    """Statements in the printer's grammar, over names that include every word Dart
    reserves that fits, the words of the `--dart` mode and what its name code writes."""
    import random
    rng = random.Random(20261216)
    names = ("t0 a1 this THR if in is do for new as await case var const return throw "
             "else while break unknown unknownArgs goto ult uge asm more constList "
             "verbatim _x@12 get:len a$b $n$ if$n$ C$n$ dyn:+ A&B@3 #t#x NULL true "
             "null == [] $1").split() + ["<anonymous closure>"]
    ops = "+ - * ~/ << >> & | ^ == != < >= u< u<= u> u>= && || ??".split()

    def name():
        return rng.choice(names)

    def args(depth):
        r = rng.random()
        if r < .2:
            return "..."
        got = [expr(depth + 2) for _ in range(rng.randrange(3))]
        return ", ".join(got + ["..."] if r < .3 else got)

    def atom(depth):
        r = rng.random()
        if r < .28:
            return name()
        if r < .36:
            return "?"
        if r < .42:
            return rng.choice(("0x1f", "12", '"s$x"', '"a u< b ..."'))
        if r < .54:
            return f"{name()}({args(depth)})"
        if r < .64:
            return f"{atom(depth + 1)}.{name()}"
        if r < .72:
            return f"{atom(depth + 1)}.{name()}({args(depth)})"
        if r < .77:
            return f"{atom(depth + 1)}[{expr(depth + 1)}]"
        if r < .82:
            return f"new {name()}({args(depth)})"
        if r < .87:
            return f"const {name()}{{f: {expr(depth + 2)}, ...}}"
        if r < .90:
            return f"const {name()}{{...}}"
        if r < .94:
            return f"const[9] @0x60d8{{{expr(depth + 2)}, ...}}"
        if r < .96:
            return f"{name()}.({args(depth)})"
        return f"({expr(depth + 1)})"

    def side(depth):
        e = expr(depth + 1)
        return f"({e})" if " " in e and rng.random() < .5 else e

    def expr(depth=0):
        r = rng.random()
        if depth > 3 or r < .35:
            return atom(depth)
        if r < .80:
            return f"{side(depth)} {rng.choice(ops)} {side(depth)}"
        if r < .88:
            return f"{side(depth)} ? {side(depth)} : {side(depth)}"
        return f"{rng.choice('!-')}{atom(depth + 1)}"

    forms = ("if ({}) {{", "var t1 = {};", "return {};", "t0.field_0x8 = {};",
             "if ({}) break;", "throw {};", "var t1 = await {};", "{};")
    return [rng.choice(forms).format(expr()) for _ in range(count)]


def test_generated_statements_read_back_through_the_dart_spelling():
    """The reverse map over text nobody chose: 4,000 statements whose names are the
    words most likely to be mistaken, in every place a name stands. One in sixty of
    them did not read back while a name spelled like a keyword ended an operand."""
    from jadart import dartspell
    bad = []
    for text in _dart_statements(4000):
        default = ["f(a1) {  // 0x0, 4 bytes", "  " + text, "}"]
        dart = dartspell.spell(default)
        if dartspell.unspell(dart) != default or re.search(
                r"\b(?:if|in|is|do|for|new|as|await|case|var|const)u[lg][te]\(", dart[1]):
            bad.append((text, dart[1]))
    assert not bad, (len(bad), bad[:3])


def test_a_break_to_a_label_is_dart_as_it_is_printed():
    """`L_0x40: if (c) {`, `break L_0x40;` and `continue L_0x40;` are Dart already.
    The label made the word after it a name, `if$n$`, and the jump a name too."""
    from jadart import dartspell
    for line, dart in (
            ("  L_0x40: if (a u< b) {", "  L_0x40: if (ult(a, b)) {"),
            ("  L_0x40: while (true) {", "  L_0x40: while (true) {"),
            ("    break L_0x40;", "    break L_0x40;"),
            ("    continue L_0x40;   // a note", "    continue L_0x40;   // a note")):
        assert dartspell._spell_line(line) == dart, dartspell._spell_line(line)
        assert dartspell._unspell_line(dart) == line


def test_a_constant_cut_for_length_is_not_counted_as_an_unknown():
    """`const C{...}` is a constant the binary holds whole and the printer cut, and it
    came out `const C(unknownArgs)`, the word for an argument list that was never
    recovered: fourteen lines of each fixture counted as unknowns that are not. What
    is known and not printed is `more`, in an object as in a list."""
    from jadart import dartspell
    default = ["f(a1) {  // 0x0, 4 bytes",
               "  var t1 = g(const _Defaults@103{...}, t0, ...);",
               "  var t2 = const C{f: 1, g: const D{...}, ...}.more(...);",
               "  var t3 = const[200] @0x60d8{0x30, more, ...};", "}"]
    dart = dartspell.spell(default)
    assert dart[1:-1] == [
        "  var t1 = g(const _Defaults$103(more), t0, unknownArgs);",
        "  var t2 = const C(f: 1, g: const D(more), more).more(unknownArgs);",
        "  var t3 = constList(200, 0x60d8, [0x30, more$n$, ...more]);"]
    assert dartspell.unspell(dart) == default
    text = "\n".join(dart)
    assert text.count("unknownArgs") == 2 == "\n".join(default).count("...)")
    assert re.search(r"\bmore\b", "\n".join(dartspell.PREAMBLE))


def test_a_line_with_no_spelling_is_kept_whole_and_reads_back():
    """`x = [...a];` came out `x = [unknownArgsa];`, one word of two, and read back as
    that. The printer writes no such line, but the reverse map is promised for what
    `spell` returns, so `spell` checks each line it returns and keeps whole the line
    that would not read back. An empty constant list and a part of what a call
    returned, `t11.$1`, are lines the printer does write, and have their spelling."""
    from jadart import dartspell
    default = ["f(a1) {  // 0x0, 4 bytes", "  x = [...a];", "  L_1:;",
               '  y = "a\\$b" + ?x;  // why', "  x = const[0]{};",
               "  var t12 = t11.$1 + $1 + verbatim(a1);", "}"]
    dart = dartspell.spell(default)
    assert dart[1:-1] == [
        '  verbatim("x = [...a];");', '  verbatim("L_1:;");',
        '  verbatim("y = \\"a\\\\\\$b\\" + ?x;");  // why', "  x = constList(0, []);",
        "  var t12 = t11.$1 + $$1 + verbatim$n$(a1);"]
    assert dartspell.unspell(dart) == default
    assert not _dart_tokens_left(dart)


#: A body whose lines have no spelling and open or close a block: each is kept whole,
#: and its brace has to stay code for the braces of the body to pair.
_DART_KEPT_BLOCKS = ("f(x0, x1) {  // 0x100, 40 bytes",
                     "  if (x0 == [...a]) {",
                     "    return x0;",
                     "  } else if (x1 == [...a]) {  // why",
                     '    x = "a\\$b" + [...a];',
                     "  } else {",
                     "    while (x0 [...a]) {",
                     "      x0 = x1;",
                     "    } x = [...a];",
                     "  }",
                     "  return x1;",
                     "}")


def test_a_kept_line_that_opens_or_closes_a_block_keeps_its_brace_as_code():
    """A kept line went into `verbatim("...")` whole, braces and all, so the `{` of
    `if (x0 == [...a]) {` was inside the string and its `}` outside, and the Dart
    parser refused the file (#601). The brace stays code now, the braces of every
    body pair, and the text still reads back as printed."""
    from jadart import dartspell
    default = list(_DART_KEPT_BLOCKS)
    dart = dartspell.spell(default)
    assert dart[1] == '  if (verbatim("if (x0 == [...a]) ")) {', dart[1]
    assert dart[3] == ('  } if (verbatim(" else if (x1 == [...a]) ")) {  // why'), dart[3]
    assert dart[8] == '    } verbatim(" x = [...a];");', dart[8]
    assert dartspell.unspell(dart) == default
    assert not _dart_tokens_left(dart)

    def depth(lines):
        n = 0
        for ln in lines:
            code = dartspell._split(ln)[0]
            toks = [t for k, t in dartspell._tokens(code, dartspell._DART) if k != "str"]
            for t in toks:
                n += (t == "{") - (t == "}")
                assert n >= 0, ln
        return n
    assert depth(default) == 0 and depth(dart) == 0
    for ln in dart[1:-1]:                   # no brace left inside a kept string
        for k, t in dartspell._tokens(dartspell._split(ln)[0], dartspell._DART):
            assert not (k == "str" and t.rstrip('"').endswith("{")), ln


def test_a_zeroed_register_stores_zero_under_every_spelling():
    # `movi v0.2d, #0` and `eor v0.16b, v0.16b, v0.16b` zero all 128 bits, and the lifter
    # read only d0 as 0.0: the q0 store after printed `= q0;` (#591).
    from jadart import dartspell
    for zero in ("movi v0.2d, #0", "eor v0.16b, v0.16b, v0.16b", "movi d0, #0"):
        out = _lift_485(f"{zero}\nstur q0, [x20, #7]\nret\n")
        assert out == ["x20.field16_0x8 = 0;", "return 0.0;"], (zero, out)
        assert dartspell.unspell_body(dartspell.spell_body(out)) == out


def test_a_line_the_dart_spelling_falls_back_on_is_counted_once_in_its_body(
        tmp_path, monkeypatch):
    """Neither fixture sends a line through `verbatim`, so the count summary.txt keeps
    for it is only seen at zero there (#602). One line forced through the fallback is
    one line in one body, and says so in the singular."""
    _needs_capstone()
    from jadart import dartspell
    from jadart.export import export
    real, hit = dartspell._respelled, []

    def once(line):
        if not hit and line.lstrip().startswith("return "):
            hit.append(line)
            return "// not what it was"         # reads back as something else
        return real(line)
    monkeypatch.setattr(dartspell, "_respelled", once)
    out = tmp_path / "dart"
    stats = export(CLEAN, str(out), app_only=True, dart=True, jobs=1)
    assert len(hit) == 1
    tree = {rel: text.split("\n") for rel, text in _exported(out)[2].items()}
    said = (out / "summary.txt").read_text()
    assert stats["kept"]["verbatim"] == {"lines": 1, "bodies": 1}
    assert "            verbatim(...) 1 line in 1 body: " in said
    for w in dartspell.KEPT:
        assert _kept_by_body(tree, w) == stats["kept"][w] == _kept_said(said, w), w
