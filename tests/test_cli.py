"""The command line: listing commands, options, JSON output, refusals."""
import json
import os
import re
import struct
import types

import pytest

import jadart
from jadart.snapshot import parse_blob

from helpers import (
    CLEAN, OBF, _ahead_486, _capstone_available, _fresh, _lift_json, _merged_elf,
    _merged_macho, _needs_capstone, _skip,
)


def test_classes_carry_their_library():
    # Telling application code from framework code has to come from the snapshot itself.
    # Every Class records the library it was declared in, so this needs no reference binary,
    # no locally built comparison app, and no hardcoded list of framework packages, all of
    # which break on a different Flutter version or a different set of dependencies.
    from jadart.program import recover_program
    prog = recover_program(CLEAN)
    libs = prog.libraries()
    assert len(libs) > 100, f"only {len(libs)} libraries resolved"
    assert any(u.startswith("dart:") for u in libs)
    assert any(u.startswith("package:flutter") for u in libs)
    # the corpus app's own package, found without comparing against anything
    own = [u for u in libs if u.startswith("package:flubench_corpus")]
    assert own, f"the app's own library was not found among {len(libs)}"
    names = {k.name for u in own for k in libs[u]}
    assert "BenchAccount" in names
    assert [k for k in prog.classes if k.name == "BenchAccount"][0].library.startswith(
        "package:flubench_corpus")


def test_a_listing_says_whose_each_line_is():
    rc, out, _err = _fresh(["libraries", CLEAN, "--packages"])
    rows = out.split("\n")
    assert rc == 0 and rows[0].startswith("// 323 libraries in 26 packages")
    assert rows[1] == "// package:flubench_corpus/ declares main, so it is the app's own"
    assert rows[4].split() == ["6", "2", "package:flubench_corpus/"]
    assert rows[5].split() == ["1430", "281", "package:flutter/"]
    doc = json.loads(_fresh(["-j", "libraries", CLEAN, "--packages", "-a"])[1])
    assert doc["count"] == 4 and doc["packages"][0] == {
        "package": "package:flubench_corpus/", "libraries": 2, "classes": 6, "app": True}
    assert not any(p["app"] for p in doc["packages"][1:])
    # none of the libraries kept declares main: it says so, and marks none
    out = _fresh(["libraries", CLEAN, "--packages", "-g", "dart:"])[1]
    assert "none is known as the app's own" in out
    # the library column of `symbols` and `classes`
    plain, wide = (_fresh(["symbols", CLEAN, "-f", "benchWithdraw", *v])[1].rstrip("\n")
                   for v in ([], ["-v"]))
    assert wide == plain + "   package:flubench_corpus/constructs.dart"
    plain, wide = (_fresh(["classes", CLEAN, "-f", "BenchAccount", *v])[1]
                   for v in ([], ["-v"]))
    assert wide == plain.replace("BenchAccount {", "BenchAccount {  // package:"
                                                   "flubench_corpus/constructs.dart")
    # `xrefs string` in any case
    assert _fresh(["xrefs", CLEAN, "string", "flubench{ASYNC"])[0] == 1
    rc, out, _err = _fresh(["xrefs", CLEAN, "string", "flubench{ASYNC", "-i"])
    assert rc == 0 and '"FLUBENCH{async_marker}:"' in out and "benchFetchToken" in out
    for bad in (["function", "main", "-i"], ["string", "x", "-i", "--exact"]):
        rc, _out, err = _fresh(["xrefs", CLEAN, *bad])
        assert rc == 2 and "--ignore-case is only valid" in err
    # an obfuscated build renames the library and keeps `main`
    assert "// rid declares main" in _fresh(["libraries", OBF, "--packages"])[1]


def test_lift_and_disasm_by_address_name_the_range_as_functions_does():
    """`lift` and `disasm` asked for a range by its address printed `sub_0x1e9c18` where
    `functions` lists it as `build`, and the two commands disagreed on one range (#406).
    They now take the name from callgraph.range_names, as `functions` and `xrefs` do, in
    the text header and in the `-j` name, and keep `sub_0x...` for a range with none."""
    _needs_capstone()
    import io
    import json
    import contextlib
    from jadart import cli

    def run(*argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            rc = cli.main([*argv])
        assert rc == 0, argv
        return out.getvalue()

    for addr, name in (("0x1e9c18", "build"), ("0x13f034", "_parse@0150898"),
                       ("0x136b08", "sub_0x136b08")):
        head = [ln for ln in run("lift", CLEAN, addr).splitlines()
                if ln.startswith("// ")]
        assert head[0].startswith(f"// {name}("), head[0]
        head = [ln for ln in run("disasm", CLEAN, addr).splitlines()
                if ln.startswith("// ")]
        assert head[0].startswith(f"// {name}  @ {addr}"), head[0]
        for cmd in ("lift", "disasm"):
            doc = json.loads(run(cmd, CLEAN, addr, "-j"))
            assert [f["name"] for f in doc["functions"]] == [name], (
                cmd, doc["functions"])


def test_json_output_is_one_parseable_document():
    # `-j` is what makes this composable with everything else a reverse engineer already
    # runs. One object per invocation, never a stream, so a caller can json.load it whole.
    import json
    import io
    import contextlib
    from jadart import cli

    for argv in (["info", CLEAN, "-j"],
                 ["verify", CLEAN, "-j"],
                 ["classes", CLEAN, "-f", "BenchAccount", "-j"],
                 ["strings", CLEAN, "-g", "FLUBENCH", "-j"]):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli.main(argv)
        doc = json.loads(buf.getvalue())          # raises if anything else leaked to stdout
        assert doc["ok"] is True, argv
        assert rc == 0, argv

    # a failure is JSON too, with the same exit code, so a script never reads stderr
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = cli.main(["lift", CLEAN, "no_such_symbol_anywhere", "-j"])
    doc = json.loads(buf.getvalue())
    assert doc["ok"] is False and doc["count"] == 0

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = cli.main(["info", __file__, "-j"])   # a .py file is not a snapshot
    doc = json.loads(buf.getvalue())
    assert doc["ok"] is False and doc["exit"] == rc and doc["type"]


def test_json_output_is_compact_off_a_terminal_and_indented_on_one():
    # An agent reads -j through a pipe and pays for every byte. Two-space indentation was
    # a quarter of `lift -j`, so a pipe gets the compact form; a person at a terminal still
    # gets it indented. The value is the same either way.
    import contextlib
    import io
    import json
    from jadart import cli

    class Tty(io.StringIO):
        def isatty(self):
            return True

    for argv in (["info", CLEAN, "-j"],                       # success
                 ["classes", CLEAN, "-f", "BenchAccount", "-j"],
                 ["lift", CLEAN, "no_such_symbol_anywhere", "-j"],   # a miss
                 ["info", __file__, "-j"]):                   # bad input, _json_error
        pipe, tty = io.StringIO(), Tty()
        with contextlib.redirect_stdout(pipe):
            rc_pipe = cli.main(argv)
        with contextlib.redirect_stdout(tty):
            rc_tty = cli.main(argv)
        assert rc_pipe == rc_tty, argv
        text = pipe.getvalue()
        assert text.endswith("\n") and text.count("\n") == 1, (argv, text[:200])
        doc = json.loads(text)
        assert text == json.dumps(doc, separators=(",", ":"), default=str) + "\n", argv
        assert json.loads(tty.getvalue()) == doc, argv
        assert "\n  \"" in tty.getvalue(), argv


def _crafted_constants(*argv):
    """(exit code, stdout, stderr) of `constants` over a crafted pool: 0x10 holds a long
    string, 0x18 shares 0x10's list, 0x20 names the long string twice."""
    import contextlib
    import io
    from types import SimpleNamespace
    from unittest import mock
    from jadart import cli, disasm

    fr = SimpleNamespace(pool=[("ref", 1), ("ref", 1), ("ref", 2), ("ref", 3)],
                         arrays={1: (10, 11), 2: (11, 12, 11), 3: (12,)},
                         smi_values={10: 7}, strings={11: "L" * 300, 12: "short"},
                         functions=[], names={})
    loaded = (SimpleNamespace(arch=None), fr, None)
    out, err = io.StringIO(), io.StringIO()
    with mock.patch.object(disasm, "load_instructions", lambda _p: loaded), \
            contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = cli.main(list(argv))
        except SystemExit as e:
            rc = e.code
    return rc, out.getvalue(), err.getvalue()


def test_constants_prints_the_one_list_a_body_names():
    """A body names one table, `const[47] @0xb9b0{...}`, and `constants` printed every
    table in the binary to show it: 173,012 bytes on FluffyChat for one lookup (#357).
    `constants <libapp.so> 0xb9b0`, or `@0xb9b0` as the body spells it, prints that one.

    Listed alone, it is whole: a slot sharing another's list, or a long string listed
    earlier in the full dump, is spelled out, never sent to a line this run left out."""
    import json
    long_ = "L" * 300
    rc, out, _ = _crafted_constants("constants", CLEAN, "0x18")
    assert (rc, out) == (0, f'0x18\t[2]\t0x7, "{long_}"\n'), (rc, out[:200])
    rc, out, _ = _crafted_constants("constants", CLEAN, "@0x20")
    assert (rc, out) == (0, f'0x20\t[3]\t"{long_}", "short", same as 0x20[0]\n'), \
        (rc, out[:200])
    rc, out, _ = _crafted_constants("constants", CLEAN, "@0x28", "-j")
    assert rc == 0, out
    assert json.loads(out) == {"ok": True, "count": 1, "constants": [
        {"offset": 0x28, "length": 1, "elements": ["short"]}]}
    # No offset is the whole listing, as before.
    rc, out, _ = _crafted_constants("constants", CLEAN)
    assert rc == 0 and out.count("\n") == 4 and "same as 0x10\n" in out, out[:200]


def test_constants_at_an_offset_that_is_no_list_is_a_miss():
    """An offset no const list sits at exits 1 and says so, and prints nothing on stdout:
    not the list before it, not the one after (#357). `-j` says it as `"ok": false` with
    the same exit, and an offset that is not a number is a usage error."""
    import json
    for off in ("0x11", "@0x1c", "0x30"):
        rc, out, err = _crafted_constants("constants", CLEAN, off)
        assert (rc, out) == (1, ""), (off, rc, out)
        assert "no const list at pool offset" in err, (off, err)
    rc, out, _ = _crafted_constants("constants", CLEAN, "0x11", "-j")
    assert rc == 1
    assert json.loads(out) == {"ok": False, "offset": 0x11, "count": 0, "constants": [],
                               "error": "no const list at pool offset 0x11"}
    rc, out, err = _crafted_constants("constants", CLEAN, "@b9b0")
    assert (rc, out) == (2, "") and "invalid pool offset" in err, (rc, out, err)


def test_strings_grep_says_when_it_lists_fewer_hits_than_it_counted():
    """`strings -g get` said "826 hits" and listed 40 with no word that the rest was
    left out, so the list read as all of them."""
    from helpers import _fresh
    rc, out, _err = _fresh(["strings", CLEAN, "-g", "get"])
    head, _, listed = out.partition("grep 'get': ")
    hits = int(listed.split()[0])
    rows = listed.splitlines()[1:]
    assert rc == 0 and hits > 40 and len(rows) == 41
    assert rows[-1].strip().startswith(f"... {hits - 40} more (-p prints every one")
    rc, plain, _err = _fresh(["strings", CLEAN, "-g", "get", "-p"])
    assert len(plain.splitlines()) == hits
    # A list that is whole says nothing more.
    rc, out, _err = _fresh(["strings", CLEAN, "-g", "FLUBENCH"])
    assert out.rstrip().endswith("FLUBENCH{str_literal_compare}") and "more (" not in out


def test_json_and_text_agree_on_exit_codes():
    # `jadart -j verify` printed "ok": false on a failed gate and exited 0, so a script
    # branching on $? saw success where a human reading the same run saw failure.
    import io
    import contextlib
    from jadart import cli

    class Args:
        libapp = CLEAN
        json = False
        symbol = "definitely_not_a_function_name"

    for as_json in (False, True):
        Args.json = as_json
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
            rc = cli.cmd_lift(Args())
        assert rc == cli.EXIT_MISS, f"json={as_json}: a miss must exit {cli.EXIT_MISS}"
        if as_json:
            import json
            assert json.loads(buf.getvalue())["ok"] is False


def test_strings_grep_prints_its_hits_and_not_the_overview():
    """`strings -g http` printed the cluster counts and a sample of forty names first,
    fifty lines that are the same whatever is searched for, and the hits under them."""
    from helpers import _fresh
    rc, out, _err = _fresh(["strings", CLEAN, "-g", "FLUBENCH"])
    lines = out.splitlines()
    assert rc == 0 and lines[0].startswith("epoch ") and lines[1] == ""
    assert lines[2:] == ["grep 'FLUBENCH': 2 hits", "  FLUBENCH{async_marker}:",
                         "  FLUBENCH{str_literal_compare}"]
    # Without a pattern the overview is what is asked for.
    rc, out, _err = _fresh(["strings", CLEAN])
    assert "top clusters by object count:" in out and "identifier-like names" in out
    assert len(out.splitlines()) > 50 and "grep '" not in out


def test_strings_grep_with_no_hit_is_a_miss():
    """`strings -g zzz` printed "0 hits" and exited 0, so a script could not tell a
    string that is there from one that is not. Every other search that finds nothing
    exits 1, and so does grep. The text is as it was, and `-j` is still `ok`: the
    command ran, as `libraries -g` with no match says too."""
    from helpers import _fresh
    rc, out, err = _fresh(["strings", CLEAN, "-g", "no such string qq"])
    assert rc == 1 and "grep 'no such string qq': 0 hits" in out and err == "", (out, err)
    rc, out, err = _fresh(["strings", CLEAN, "-g", "no such string qq", "-p"])
    assert (rc, out, err) == (1, "", "")
    rc, out, _err = _fresh(["strings", CLEAN, "-g", "no such string qq", "-j"])
    doc = json.loads(out)
    assert rc == 1 and (doc["ok"], doc["count"], doc["strings"]) == (True, 0, []), doc
    for argv in (["-g", "FLUBENCH"], ["-g", "FLUBENCH", "-p"], ["-g", "FLUBENCH", "-j"],
                 []):
        assert _fresh(["strings", CLEAN, *argv])[0] == 0, argv


def test_chain_future_names_the_answer_of_its_subtype_test():
    """_chainFuture in the clean build calls a subtype test cache stub and tests its
    answer in x7; the name it tests is the call's (#490)."""
    _needs_capstone()
    if not os.path.exists(CLEAN):
        _skip("  SKIP test_chain_future_names_the_answer_of_its_subtype_test (no fixture)")
    from jadart.cli import main
    import io
    import contextlib
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        assert main(["lift", CLEAN, "0x20058"]) == 0
    body = [ln.strip() for ln in buf.getvalue().splitlines()]
    at = body.index("var t0 = Subtype3TestCache(...);")
    # (a name for the value its two arms leave may be declared in between)
    assert "if (t0 != NULL) {" in body[at + 1:at + 3] and "var t0;" not in body


def test_a_bad_sigs_file_is_a_typed_input_error_on_the_cli(tmp_path, capsys):
    """functions and symbols with a bad --sigs exit 2 with the path in the message, and
    -j prints a typed document, not the internal-error one that asks for a bug report."""
    import json
    from jadart import cli
    if not os.path.exists(CLEAN):
        _skip("  SKIP test_a_bad_sigs_file_is_a_typed_input_error_on_the_cli "
              "(no clean fixture)")
    hosts = tmp_path / "hosts"
    hosts.write_text("127.0.0.1 localhost\n")
    bad = tmp_path / "bad.sig"
    bad.write_text("# jadart-signatures-1\nb\tnothex\tx\n")
    for sigs in (str(tmp_path / "missing.sig"), str(tmp_path), str(hosts), str(bad)):
        for command in ("functions", "symbols"):
            assert cli.main([command, CLEAN, "--sigs", sigs]) == 2, (command, sigs)
            err = capsys.readouterr().err
            assert sigs in err and "internal error" not in err, err
            assert cli.main([command, CLEAN, "-j", "--sigs", sigs]) == 2
            doc = json.loads(capsys.readouterr().out)
            assert doc["ok"] is False and "internal" not in doc, doc
            assert sigs in doc["error"], doc


def test_info_exposes_the_anchor_so_a_caller_can_do_the_arithmetic():
    """`info -j` carries the anchor symbol, its address and the rule, so a consumer that
    only has a pc_offset can work out the address itself."""
    import io
    import json as _json
    import contextlib
    from jadart import cli
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = cli.main(["info", CLEAN, "-j"])
    assert rc == cli.EXIT_OK
    doc = _json.loads(buf.getvalue())
    a = doc["anchor"]
    assert a["symbol"] == "_kDartIsolateSnapshotInstructions"
    assert a["va"] == 0x136A80 and a["file_offset"] == 0x136A80
    assert a["container"] == "elf"
    assert "anchor.va + pc_offset" in doc["address_rule"]


def test_a_string_is_found_as_typed_and_as_printed():
    """A literal is printed escaped, so `xrefs string` and `strings -g` take a pattern as
    printed or as the raw characters alike. The clean fixture's U+202B is printed as
    `\\u202b`: after #78 xrefs matched only that spelling and `strings -g` only the raw
    character."""
    import io
    import json
    import contextlib
    from jadart import cli
    if not os.path.exists(CLEAN):
        _skip("  SKIP test_a_string_is_found_as_typed_and_as_printed (no fixture)")

    def run(*argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            rc = cli.main(list(argv))
        return rc, out.getvalue()
    for pattern in ("\u202b", "\\u202b"):
        for exact in ((), ("--exact",)):
            rc, out = run("xrefs", CLEAN, "string", pattern, "-j", *exact)
            doc = json.loads(out)
            offsets = [e["pool_offset"] for e in doc["entries"] + doc.get("unloaded", [])]
            assert rc == 0 and 0x3878 in offsets, (ascii(pattern), exact, doc)
        rc, out = run("strings", CLEAN, "-p", "-g", pattern)
        assert rc == 0 and "\\u202b" in out.splitlines(), (ascii(pattern), out[:200])
        rc, out = run("strings", CLEAN, "-g", pattern)        # the default view too
        assert rc == 0 and "  \\u202b" in out.splitlines(), (ascii(pattern), out[-300:])


def test_functions_printed_for_one_name_say_whose_each_is():
    """`lift F hash` printed two functions under the headings `// hash(...)` and
    `// hash(a1)`: nothing said which was Object.hash. Where a name prints several,
    each heading is followed by its class and library. One function is as before."""
    _needs_capstone()
    from helpers import _fresh
    want = [("0x224384", "//   Object.hash  dart:core"),
            ("0x231a8c", "//   MapEquality.hash  package:collection/src/equality.dart")]
    for cmd in ("lift", "disasm"):
        rc, out, _err = _fresh([cmd, CLEAN, "hash"])
        lines = out.splitlines()
        heads = [i for i, ln in enumerate(lines) if ln.startswith("// hash")]
        assert rc == 0 and len(heads) == 2
        for i, (addr, under) in zip(heads, want):
            assert addr in lines[i] and lines[i + 1] == under, (cmd, lines[i:i + 2])
        for one in ("benchWithdraw", "Object.hash", "0x224384"):
            rc, out, _err = _fresh([cmd, CLEAN, one])
            assert rc == 0 and "\n//   " not in out, (cmd, one)


def test_info_prints_the_header_fields_escaped(monkeypatch, capsys):
    """`info` printed the snapshot header's features, and under --lenient its version
    hash, as the file had them, so a crafted header put an escape sequence on the
    terminal of a strict, supported binary (#78)."""
    import unicodedata
    from jadart import cli, snapshot
    real = snapshot.parse_libapp_with_anchor

    def crafted(*a, **k):
        snaps, anchor = real(*a, **k)
        for h in snaps.values():
            h.features = "\x1b[31m\u202e " + h.features
        return snaps, anchor
    monkeypatch.setattr(snapshot, "parse_libapp_with_anchor", crafted)
    assert cli.main(["info", CLEAN]) == 0
    out = capsys.readouterr().out
    assert not [c for c in out if unicodedata.category(c)[0] == "C" and c not in "\n\t"]
    assert "features        \\u001b[31m\\u202e " in out, out


def test_copywith_on_the_clean_fixture_untags_its_named_argument_index_signed():
    """#285 as reported: the named-argument walk at 0x5d10 on the clean fixture adds one
    Smi to the index with `add w2, w5, #2` and untags it with `sbfx x5, x2, #1, #0x1f`,
    and `lift` printed `((x2 << 1) + 2).toUnsigned(32) >> 1`. Through the library API and
    `lift`, each of the six reads the low half signed."""
    _needs_capstone()
    import contextlib
    import io
    from jadart import cli
    body = [ln.strip() for ln in jadart.decompile(CLEAN, "0x5d10")[0]["body"]]
    assert "t2 = ((t0 << 1) + 2).toSigned(32) >> 1;" in body, body
    assert sum(".toSigned(32) >> 1;" in ln for ln in body) == 6, body
    assert not [ln for ln in body if ".toUnsigned(32) >> 1" in ln], body
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        assert cli.main(["lift", CLEAN, "0x5d10"]) == 0
    assert "t2 = ((t0 << 1) + 2).toSigned(32) >> 1;" in out.getvalue(), out.getvalue()


def test_xrefs_says_when_a_string_is_in_the_snapshot_and_not_in_the_pool():
    """`strings -g` lists every string of the snapshot and `xrefs string` reads the
    pool. For a string of the first kind only, xrefs said "nothing matching", which
    reads as if the string were not there at all."""
    import json
    from helpers import _fresh
    name = "AbstractClassInstantiationError._create@2408521"
    assert name in _fresh(["strings", CLEAN, "-p", "-g", name])[1].splitlines()
    rc, out, err = _fresh(["xrefs", CLEAN, "string", name])
    assert rc == 1 and out == "" and err == (
        f"jadart: nothing matching '{name}': no ObjectPool entry holds it. `strings "
        "-g` lists 1 string of the snapshot that matches, but none is a pool entry, "
        "so no code loads one by itself: such a string is a name, or part of another "
        "object such as a constant\n")
    doc = json.loads(_fresh(["-j", "xrefs", CLEAN, "string", name])[1])
    assert doc["ok"] is False and doc["in_snapshot"] == 1
    assert json.loads(_fresh(["-j", "xrefs", CLEAN, "string", name[:8], "--exact"])[1]
                      ).get("in_snapshot") is None
    # A string that is nowhere gets the short answer, and one in the pool its users.
    rc, out, err = _fresh(["xrefs", CLEAN, "string", "zzqqzzqq"])
    assert rc == 1 and err == ("jadart: nothing matching 'zzqqzzqq': no ObjectPool "
                               "entry holds it\n")
    assert "in_snapshot" not in _fresh(["-j", "xrefs", CLEAN, "string", "zzqqzzqq"])[1]
    assert _fresh(["xrefs", CLEAN, "string", "str_literal_compare"])[0] == 0


def test_lift_json_lists_each_callee_with_its_kind_address_and_count():
    """An agent reading `lift -j` had to grep `body` for calls and strings, and could not
    tell a call through a selector from one to an address. Each function now carries
    `calls`, one entry per callee in order of first appearance, taken from what the
    lifter resolved while printing: a direct call and an allocation with the range they
    go to, a stub, a tail branch, a virtual call by its selector and no address, and a
    call through a value by the expression it calls. A call printed `(...)` counts."""
    _needs_capstone()
    f = _lift_json("benchFetchToken")
    # The stub that starts the async function prints as a call by name, a stub; the
    # await and the return through its stub print as neither and are not calls (#462).
    assert [(c["name"], c["kind"]) for c in f["calls"]] == [
        ("InitAsync", "stub"), ("Future.delayed", "direct"), ("List", "alloc"),
        ("_interpolate@0150898", "direct")], f["calls"]
    # one address, the one every command takes back, and a count only past one
    assert f["calls"][1] == {"name": "Future.delayed", "kind": "direct",
                             "va": 0x1c15ec}, f["calls"][1]
    assert f["strings"] == [{"text": '"FLUBENCH{async_marker}:"', "pool": "0x96f8"}]
    # a call printed with its arguments cut, `Positioned.directional(...)`
    f = _lift_json("0x23e510")
    assert ('return Positioned.directional(...);   // x1 holds const TypeArguments{'
            '"StackParentData"}') in f["body"]
    assert ("Positioned.directional", "direct") in [(c["name"], c["kind"])
                                                     for c in f["calls"]]
    # a virtual call: the selector as printed and no address; a throw stub
    f = _lift_json("0x280d70")
    assert f["calls"] == [{"name": "build", "kind": "virtual"},
                          {"name": "NullCastError", "kind": "stub",
                           "va": 0x2d5d00}], f["calls"]
    # a call through a value: the expression, no address
    f = _lift_json("0x284a18")
    assert f["calls"] == [{"name": "this.field_0x10.field_0x20",
                           "kind": "indirect"}], f["calls"]
    # a thrown error built by a direct call, and the String it reads
    f = _lift_json("0x23e4dc")
    assert [(c["name"], c["kind"]) for c in f["calls"]] == [
        ("FlutterError.", "direct"), ("throw", "stub")], f["calls"]
    [s] = f["strings"]
    assert s["pool"] == "0xf470" and s["text"].startswith('"Widgets that mix ')
    assert s["text"] in "\n".join(f["body"])
    # a tail branch to another range, by the name the body prints for it (#359)
    f = _lift_json("0x29d64c")
    assert f["body"] == ["return Resume(...);"], f["body"]
    assert f["calls"] == [{"name": "Resume", "kind": "tail",
                           "va": 0x2d32a8}], f["calls"]
    # a class's allocation stub: the class, and the shared stub it allocates through
    f = _lift_json("0x137250")
    assert f["body"] == ["return new Matrix4();"], f["body"]
    assert f["calls"] == [{"name": "Matrix4", "kind": "alloc",
                           "va": 0x2d43e4}], f["calls"]
    # neither: both fields are there, empty
    f = _lift_json("benchWithdraw")
    assert f["calls"] == [] and f["strings"] == []


def test_a_pool_slot_that_holds_a_const_instance_prints_it():
    """`DiagnosticsNode.message` stored `pool_0x2318` and `pool_0x2138`, an instance of
    `_NoDefaultValue` and the `DiagnosticLevel` enum's `info`, both stated by the
    snapshot. A slot loaded into an x register prints the instance now: an enum value by
    the `_name` it holds, any other instance as its class and its fields (#363)."""
    _needs_capstone()
    from jadart.cli import main
    import io
    import contextlib
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        assert main(["lift", CLEAN, "DiagnosticsNode.message"]) == 0
    assert buf.getvalue().splitlines()[1:7] == [
        "  var t0 = new DiagnosticsProperty();",
        "  t0.field_0x24 = const _NoDefaultValue@19198569{};",
        "  t0.field_0x14 = false;",
        "  t0.field_0x1c = true;",
        "  t0.field_0x28 = DiagnosticLevel.info;",
        "  return t0;"]


def test_the_clean_fixture_closures_name_their_function_and_context():
    # benchMakeAdder returns `(int x) => base + x`: an anonymous closure, the range
    # right after it, over the context that holds `base`. `_run` hands setState one.
    _needs_capstone()
    import io
    import contextlib
    from jadart import cli

    def run(*argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            assert cli.main([*argv]) == 0, argv
        return out.getvalue()
    body = run("lift", CLEAN, "benchMakeAdder")
    m = re.search(r"return new Closure\((sub_0x[0-9a-f]+), (t\d+)\);", body)
    assert m, body
    assert f"var {m.group(2)} = new Context();" in body, body
    inner = run("lift", CLEAN, m.group(1))
    assert inner.startswith("// <anonymous closure>("), m.group(1)
    assert re.search(r"setState\(this, new Closure\(sub_0x[0-9a-f]+, t\d+\)\);",
                     run("lift", CLEAN, "_run")), run("lift", CLEAN, "_run")


def test_the_clean_fixture_awaits_and_returns_in_its_async_functions():
    """`benchFetchToken` is `await Future.delayed(...)` and a return of an interpolated
    string, and `_run` awaits it and returns null. Both printed three calls to
    `sub_0x...` and a `goto` (#462)."""
    _needs_capstone()
    import io
    import contextlib
    from jadart import cli

    def run(*argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            assert cli.main([*argv]) == 0, argv
        return out.getvalue()
    body = run("lift", CLEAN, "benchFetchToken")
    lines = [ln.strip() for ln in body.splitlines() if ln.strip()]
    assert "InitAsync(...);" in lines, body
    assert any(re.fullmatch(r"await Future\.delayed\(.*\);", ln) for ln in lines), body
    assert re.fullmatch(r"return _StringBase@\d+\._interpolate@\d+\(t\d+\);",
                        lines[-1]), body
    assert "sub_0x" not in body and "goto" not in body, body
    body = run("lift", CLEAN, "_run")
    mine = body[body.index("benchRunAll"):]
    m = re.search(r"var (t\d+) = benchFetchToken\(t\d+\);\n\s*var (t\d+) = await \1;\n"
                  r"\s*t\d+\.field_0x18 = \2;\n", mine)
    assert m, body
    assert "return NULL;" in mine[m.end():].split("\n\n")[0], body


# -- four kinds of input refused by name (docs/whats-coming.md) ----------------------


def _header_463(kind: int, rest: bytes) -> bytes:
    """A snapshot header: magic, length, `kind`, then `rest` at offset 20, padded."""
    body = (struct.pack("<I", 0xDCDCF5F5) + bytes(16) + rest).ljust(96, b"\x00")
    return body[:4] + struct.pack("<qq", len(body), kind) + body[20:]


#: A module snapshot header (module_snapshot.cc:2162-2190): kind 3, then the varint 0x81
#: for format version 1 where an AOT header has its hash, then the CPU name and a NUL.
_MODULE_463 = _header_463(3, b"\x81arm64\x00\x01\x02\x03")


def _arm64e_macho_463() -> bytes:
    """The minimal merged Mach-O with its cpusubtype patched to arm64e."""
    out = bytearray(_merged_macho(_header_463(3, b"\x01arm64\x00")))
    struct.pack_into("<I", out, 8, 0x80000002)
    return bytes(out)


def _inputs_463(tmp_path):
    """name -> (path, the words its refusal must carry), one crafted file per kind."""
    feat = _header_463(3, b"ace654289f5abc240509fc941453ebc5"
                       b"product arm64e ios no-compressed-pointers\x00" + b"\x81" * 5)
    made = {
        "module": (_merged_macho(_MODULE_463), "a Dart module snapshot"),
        "arm64e-features": (_merged_elf(feat), "an arm64e build"),
        "arm64e-macho": (_arm64e_macho_463(), "an arm64e build"),
        "bytecode": (b"3CBD" + struct.pack("<I", 4) + bytes(24), "a Dart bytecode file"),
        "windows": (b"MZ\x90\x00" + bytes(60), "a Windows PE file"),
    }
    out = {}
    for name, (data, words) in made.items():
        p = tmp_path / f"{name}.bin"
        p.write_bytes(data)
        out[name] = (str(p), words)
    return out


def test_four_kinds_jadart_does_not_read_are_refused_by_name(tmp_path):
    """Each was refused before with a message about something else: an unknown format
    epoch whose hash was stream bytes, a features string that names no architecture, and
    an unrecognised container. Each now says what the file is and where to read more."""
    from jadart.errors import NotReadYet
    for name, (path, words) in _inputs_463(tmp_path).items():
        with pytest.raises(NotReadYet) as caught:
            jadart.header(path)
        msg = str(caught.value)
        assert msg.startswith("this is " + words), (name, msg)
        assert "does not read" in msg and "docs/whats-coming.md" in msg, (name, msg)
        assert "\n" not in msg, (name, msg)
        # Still an InputError, and a ContainerError as the two container cases were.
        assert isinstance(caught.value, (jadart.InputError, jadart.ContainerError))


def test_a_module_header_is_refused_before_a_lenient_parse_reads_it():
    """A parse that is not strict took the module's format version and CPU name as a
    version hash and returned a header. The refusal comes first, either way."""
    from jadart.errors import NotReadYet
    for strict in (True, False):
        with pytest.raises(NotReadYet, match="module snapshot"):
            parse_blob(_MODULE_463, "isolate", strict=strict)
    with pytest.raises(NotReadYet, match="arm64e"):
        parse_blob(_header_463(3, b"x" * 32 + b"product arm64e ios\x00" + b"\x81" * 5),
                   "isolate", strict=False)


def test_the_refusals_by_name_read_the_same_on_every_command(tmp_path, capsys):
    for as_json in (False, True):
        _refusals_on_every_command_463(tmp_path, capsys, as_json)


def _refusals_on_every_command_463(tmp_path, capsys, as_json):
    import json
    from jadart import cli
    commands = [["info"], ["libraries"], ["classes"], ["functions"], ["strings"],
                ["lift", "f"], ["disasm", "f"], ["decompile", "C"], ["xrefs", "f"],
                ["verify"]]
    for name, (path, words) in _inputs_463(tmp_path).items():
        said = set()
        for cmd in commands:
            rc = cli.main([cmd[0], *(["-j"] if as_json else []), path, *cmd[1:]])
            out, err = capsys.readouterr()
            assert rc == 2, (name, cmd, rc, out, err)
            if as_json:
                doc = json.loads(out)
                assert set(doc) == {"ok", "error", "type", "exit"}, doc
                assert (doc["ok"], doc["type"], doc["exit"]) == (False, "NotReadYet", 2)
                said.add(doc["error"])
            else:
                assert out == "" and err.count("\n") == 1, (name, cmd, err)
                assert "Traceback" not in err
                said.add(err.split("jadart: ", 1)[1].strip())
        assert len(said) == 1, (name, said)
        msg = said.pop()
        assert msg.startswith("this is " + words) and "docs/whats-coming.md" in msg, msg


def test_a_refusal_prints_the_users_path_escaped(tmp_path):
    """A file name can hold a newline or an escape code. `jadart info` on such a name
    printed it raw in "no such file or directory": the refusal became two lines, and
    the escape code reached the terminal. A path is shown as every name is, with
    `\\uXXXX` for what would not show, and a backslash stays one. With `-j` the
    document carries the same text."""
    import shutil
    from helpers import _fresh
    bad = "ev\x1b[2Jil\nna\\me"
    shown = "ev\\u001b[2Jil\\u000ana\\me"
    missing = str(tmp_path / (bad + ".so"))
    cases = [(["info", missing], "no such file or directory"),
             (["strings", missing], "no such file or directory"),
             (["lift", missing, "f"], "no such file or directory"),
             (["hook", missing, "f"], "no such file or directory"),
             (["verify", missing], "no such file or directory"),
             (["diff", CLEAN, missing], "no such file or directory"),
             (["diff", missing, CLEAN], "no such file or directory"),
             (["lift", CLEAN, "benchRunAll", "--sigs", missing],
              "no such file or directory"),
             (["signatures", CLEAN, "-o", str(tmp_path / bad / "x.sig")],
              "cannot write the library there")]
    try:
        junk = tmp_path / (bad + ".bin")
        junk.write_bytes(b"not a snapshot " * 64)
        folder = tmp_path / (bad + ".dir")
        folder.mkdir()
        copy = str(tmp_path / (bad + ".copy.so"))
        shutil.copy(CLEAN, copy)
    except OSError:
        copy = None             # a file system that takes no such name: Windows
    else:
        # A file that is no snapshot is refused by what it holds, without its name.
        cases += [(["info", str(junk)], None), (["strings", str(junk)], None),
                  (["info", str(folder)], "no libapp.so or App binary"),
                  (["signatures", str(junk), "-o", str(tmp_path / "o.sig")], None)]
    for argv, words in cases:
        for as_json in (False, True):
            rc, out, err = _fresh(argv + (["-j"] if as_json else []))
            assert rc == 2, (argv, rc, out, err)
            if as_json:
                said = json.loads(out)["error"]
            else:
                assert out == "", (argv, out)
                said = err
                assert err.count("\n") == 1 or argv[0] == "signatures", (argv, err)
            assert "\x1b" not in said and "il\nna" not in said, (argv, said)
            assert words is None or shown in said and words in said, (argv, said)
    if copy is not None:
        # The lines that name the file a command did read.
        for argv in (["diff", copy, copy], ["verify", copy],
                     ["signatures", copy, "-o", str(tmp_path / "o.sig")]):
            rc, out, err = _fresh(argv)
            # `signatures` reads code. Without the disassembler it names the file it
            # was reading and stops.
            assert rc == 0 or argv[0] == "signatures" and "capstone" in err, (argv, err)
            assert "\x1b" not in out + err and "il\nna" not in out + err, (argv, out)
            assert shown in out + err, (argv, out, err)


def test_remove_view_insets_boxes_its_double_as_new_double_on_both_paths():
    """`removeViewInsets` on the clean fixture boxes a double in line, and printed
    `(t1 - 15).tags = 0x3e19c;   // 127182 if Smi` and `dmb ishst` where the slow
    path beside it prints `new double()`. That path saves d1 round the stub's call, so
    the field is stored the value d1 was made as. `lift` hands the lifter the
    release's cid table with the allocation stubs (fields.recover_allocations), so
    class id 62 is `double`, both paths say so, and the field stored after the join is
    off the one name they both write (#360)."""
    _needs_capstone()
    import contextlib
    import io
    from jadart import cli
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        assert cli.main(["lift", CLEAN, "removeViewInsets"]) == 0
    body = [ln.strip() for ln in out.getvalue().splitlines()]
    at = body.index("THR.field_0x60 += 16;") + 1
    made = re.fullmatch(r"var (t\d+) = new double\(\);", body[at])
    assert made, body
    end = body.index("} else {")
    join = [ln.split(" = ")[0] for ln in body[at:end]
            if ln.endswith(f" = {made.group(1)};")]
    assert len(join) == 1, body
    assert re.fullmatch(r"var t\d+ = new double\(\);", body[end + 1]), body
    assert (f"{join[0]}.field_0x8 = 0.0.max(this.field_0x2c.field_0x20 - "
            "t0.field_0x20);") in body, body
    assert not [ln for ln in body if ".tags" in ln or "dmb" in ln], body


def test_call_perform_layout_declares_its_loop_name_where_it_is_set():
    """`_callPerformLayout` on the clean fixture printed `var t3;` at the top and
    `t3 = a2;` before its loop (#486): the second walk took the first walk's names
    declared ahead by name, and the first walk's `t3` was the second's `t4`."""
    _needs_capstone()
    body = _lift_json("_callPerformLayout")["body"]
    assert "var t3 = a2;" in body and "t3" not in _ahead_486(body), body
    assert "t4" in _ahead_486(body), body


def test_a_throw_of_a_value_made_once_prints_the_value():
    """Where the throw prints at the branch to it (#424), the value thrown is made once
    and read once, so it is inlined: `throw noElement();` (#486). Declared ahead by the
    first walk's set, taken by name in the second, it was `t92 = noElement();` and
    `throw t92;` in 14 ranges of each fixture, since a name declared ahead is never
    inlined."""
    _needs_capstone()
    body = _lift_json("isolate+0x7498c")["body"]
    thrown = "throw IterableElementError.noElement();"      # a static function's class
    at = [i for i, ln in enumerate(body) if ln.strip() == thrown]
    assert at and not [ln for ln in body if re.fullmatch(
        r"\s*(var )?t\d+ = (IterableElementError\.)?noElement\(\);", ln)], body


def test_a_mistyped_command_is_called_that_with_the_nearest_ones(tmp_path, monkeypatch):
    """`jadart clases libapp.so` was read as the older form, `jadart <file> --flag`, and
    answered with that form's usage, which names no command."""
    from helpers import _fresh
    monkeypatch.chdir(tmp_path)
    for word, near in (("clases", "classes"), ("lifft", "lift"), ("xref", "xrefs"),
                       ("Info", "info"), ("decompil", "decompile")):
        rc, out, err = _fresh([word, CLEAN])
        assert rc == 2 and out == "", (word, rc, out)
        assert err.startswith(f"jadart: unknown command '{word}'; did you mean {near}")
        assert err.count("\n") == 1 and "--tier0" not in err, err
    rc, out, err = _fresh(["zzzzqq", CLEAN])
    assert rc == 2 and "unknown command 'zzzzqq'; the commands are behavior, " in err
    rc, out, err = _fresh(["clases", "-j", CLEAN])
    doc = json.loads(out)
    assert rc == 2 and err == "" and doc["ok"] is False and doc["exit"] == 2
    assert doc["type"] == "UsageError"
    assert "did you mean classes" in doc["error"]
    # The older form still runs: a path, and a bare word that is a file here. A path
    # that is not there is reported as that file.
    rc, out, err = _fresh([CLEAN, "--tier0", "--filter", "BenchAccount"])
    assert rc == 0 and "class BenchAccount {" in out
    os.symlink(CLEAN, tmp_path / "clases")
    rc, out, err = _fresh(["clases"])
    assert rc == 0 and "[isolate] snapshot" in out, err
    rc, out, err = _fresh(["missing.so", "--tier0"])
    assert rc == 2 and err == "jadart: missing.so: no such file or directory\n"
    rc, out, err = _fresh(["lib/missing", "--tier0"])
    assert rc == 2 and err == "jadart: lib/missing: no such file or directory\n"


def test_a_command_line_refused_with_json_asked_for_is_a_json_document():
    """`-j` promises that a failure is JSON too, so a script never reads stderr. A line
    the parser refused printed its usage on stderr and nothing on stdout."""
    import contextlib
    import io
    from jadart import cli

    def run(argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                rc = cli.main(list(argv))
            except SystemExit as e:
                rc = e.code
        return rc, out.getvalue(), err.getvalue()

    for argv, said in (
            (["-j", "info", CLEAN, "extra"], "unrecognized arguments: extra"),
            (["info", "--json"], "required: <libapp.so>"),
            (["-j", "nosuchcommand", CLEAN], "invalid choice: 'nosuchcommand'"),
            (["-j"], "required: <command>"),
            (["lift", CLEAN, "-j"], "jadart lift: the following arguments are required"),
            (["export", CLEAN, "-j", "--jobs", "0"], "--jobs"),
            (["-j", "--color", "blue", "info", CLEAN], "--color"),
            ([CLEAN, "-j", "--tier0"], "unrecognized arguments: -j")):
        rc, out, err = run(argv)
        doc = json.loads(out)
        assert rc == cli.EXIT_USAGE and err == "", (argv, rc, err)
        assert doc["ok"] is False and doc["exit"] == rc and doc["type"] == "UsageError"
        assert said in doc["error"], (argv, doc)
    # Without -j the refusal is argparse's own, on stderr. A `-j` after `--` is a name
    # to look up and asks for nothing.
    rc, out, err = run(["info", CLEAN, "extra"])
    assert rc == cli.EXIT_USAGE and out == "" and "usage: jadart" in err
    assert "error: unrecognized arguments: extra" in err
    rc, out, err = run(["lift", CLEAN, "--", "-j"])
    assert rc == cli.EXIT_MISS and out == "" and "no function named '-j'" in err
    # A line the parser takes is answered as before, and the next one starts afresh.
    rc, out, err = run(["-j", "info", CLEAN])
    assert rc == 0 and json.loads(out)["ok"] is True and err == ""
    rc, out, err = run(["info", CLEAN, "extra"])
    assert out == "" and "usage: jadart" in err


def test_a_machine_a_command_does_not_read_is_exit_2_from_every_command(monkeypatch):
    """One refusal, one exit code. `decompile` caught UnsupportedArch itself and left
    with 2, while `lift`, `disasm`, `xrefs` and `diff` let it reach `_run`, which left
    with 1: the code for a name that is not in the binary, which a script answers by
    asking for another name. Every command says 2 now, in text and in the document,
    and 1 is still what a name nothing goes by gives."""
    _needs_capstone()
    import contextlib
    import dataclasses
    import io
    from jadart import cli, disasm
    real, arch = disasm.load_instructions, ["mips"]

    def other(src, *a, **k):
        loaded = real(src, *a, **k)
        object.__setattr__(loaded[0], "arch",
                           dataclasses.replace(loaded[0].arch, name=arch[0]))
        return loaded

    def run(*argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.main(list(argv))
        return rc, out.getvalue(), err.getvalue()
    monkeypatch.setattr(disasm, "load_instructions", other)
    name = "benchFetchToken"
    for argv in (("lift", CLEAN, name), ("disasm", CLEAN, name), ("xrefs", CLEAN, name),
                 ("diff", CLEAN, CLEAN), ("decompile", CLEAN, "BenchAccount")):
        rc, out, err = run(*argv)
        assert rc == cli.EXIT_USAGE == 2, (argv[0], rc, err)
        assert out == "" and "this snapshot is mips" in err, (argv[0], err)
        assert "Traceback" not in err and "internal error" not in err, (argv[0], err)
        rc, out, _err = run(*argv, "-j")
        doc = json.loads(out)
        assert rc == 2 and doc["exit"] == 2 and doc["ok"] is False, (argv[0], doc)
        assert doc["type"] == "UnsupportedArch", (argv[0], doc)
    # arm32 decodes and is not lifted: the tier 3 commands refuse it with the same code.
    arch[0] = "arm"
    for argv in (("lift", CLEAN, name), ("decompile", CLEAN, "BenchAccount")):
        rc, _out, err = run(*argv)
        assert rc == 2 and "this snapshot is arm." in err, (argv[0], rc, err)
    monkeypatch.setattr(disasm, "load_instructions", real)
    for argv in (("lift", CLEAN, "noSuchName_xyz"), ("disasm", CLEAN, "noSuchName_xyz")):
        assert run(*argv)[0] == cli.EXIT_MISS == 1, argv[0]


def test_output_with_no_room_is_reported_as_that_and_not_as_a_bug(monkeypatch):
    """`jadart classes lib > file` on a full disk said "internal error ... This is a bug
    in jadart" and left with 3, and with `-j` it left a traceback: the handler wrote
    its JSON to the same full stdout. It is one line on stderr and the code of a refused
    run."""
    import contextlib
    import errno
    import io
    from jadart import cli

    class Full(io.StringIO):
        """A stdout with no room: at each write, or only when it is flushed."""
        def __init__(self, at_flush=False, code=errno.ENOSPC):
            super().__init__()
            self.at_flush, self.code = at_flush, code

        def write(self, s):
            if self.at_flush:
                return len(s)
            raise OSError(self.code, os.strerror(self.code))

        def flush(self):
            if self.at_flush:
                raise OSError(self.code, os.strerror(self.code))

    def run(argv, out):
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.main(list(argv))
        return rc, err.getvalue()

    for argv in (["info", CLEAN], ["-j", "info", CLEAN], ["-j", "info", CLEAN + ".no"],
                 ["-j", "lift", CLEAN, "noSuchFunction"]):
        for out in (Full(), Full(at_flush=True), Full(code=errno.EFBIG)):
            rc, err = run(argv, out)
            assert rc == cli.EXIT_USAGE, (argv, rc, err)
            assert err.count("\n") == 1 and err.startswith(
                "jadart: cannot write the output: "), (argv, err)
    # Any other failure of the system inside a command is still jadart's own to answer
    # for, and a run with room is as it was.
    rc, err = run(["info", CLEAN], Full(code=errno.EBADF))
    assert rc == cli.EXIT_INTERNAL and "internal error: OSError" in err, err
    rc, err = run(["info", CLEAN], io.StringIO())
    assert (rc, err) == (0, "")


def test_a_refusal_written_as_json_to_a_full_stdout_is_one_line_too():
    """The parser's own answers, a line refused under `-j` and `--version`, were
    written before the handler for a full stdout was entered, and ended in a
    traceback."""
    import contextlib
    import errno
    import io
    from jadart import cli

    class Full(io.StringIO):
        def write(self, s):
            raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))

    for argv in (["-j", "nosuchcommand", "x"], ["-j", "info"], ["clases", "-j", CLEAN],
                 ["-j", "info", CLEAN, "extra"], ["--version"]):
        err = io.StringIO()
        with contextlib.redirect_stdout(Full()), contextlib.redirect_stderr(err):
            rc = cli.main(list(argv))
        assert rc == cli.EXIT_USAGE, (argv, rc)
        assert err.getvalue().count("\n") == 1 and err.getvalue().startswith(
            "jadart: cannot write the output: "), (argv, err.getvalue())
    # With room, the refusal still leaves as the parser's own exit.
    out = io.StringIO()
    with contextlib.redirect_stdout(out), pytest.raises(SystemExit) as e:
        cli.main(["-j", "info"])
    assert e.value.code == cli.EXIT_USAGE and json.loads(out.getvalue())["ok"] is False


def _ranges(name):
    from jadart.disasm import load_instructions, named_ranges
    image, fr, _hdr = load_instructions(CLEAN)
    return [(nm, image.anchor_va + cr.pc_offset)
            for nm, cr in named_ranges(image, fr, name)]


def test_a_word_of_two_dashes_is_a_name(monkeypatch):
    """`lift FILE -- --` ended in an internal error on Python 3.9, whose argparse takes a
    `--` from the words of each argument and not from the line once. A later one is made
    to do so here. A name no function has is a miss, and a word is never dropped: without
    its name `selectors` lists them all, and `hook` goes on with the names it has left."""
    import argparse
    from jadart.cli import build_parser
    values = argparse.ArgumentParser._get_values

    def taken(self, action, words):
        words = list(words)
        if action.nargs not in (argparse.PARSER, argparse.REMAINDER) and "--" in words:
            words.remove("--")
        return values(self, action, words)
    monkeypatch.setattr(argparse.ArgumentParser, "_get_values", taken)
    for argv, said in (
            (["lift", CLEAN, "--", "--"], "no function named '--'"),
            (["disasm", "--", CLEAN, "--"], "no function named '--'"),
            (["decompile", CLEAN, "--", "--"], "no class named '--'"),
            (["selectors", CLEAN, "--", "--"], "no selector named '--'"),
            (["hook", CLEAN, "--", "--", "benchRunAll"], "no function named --")):
        rc, out, err = _ask(*argv)
        assert rc == 1 and not out and said in err, (argv, rc, out, err)
    args, rest = build_parser().parse_known_args(["info", CLEAN, "--", "--", "x", "--"])
    assert args.libapp == CLEAN and rest == ["--", "x", "--"]


def test_a_name_of_thousands_of_parts_is_turned_down_at_once():
    """`Class.name` is cut at each of its dots, and each cut was held against every
    function: 5,000 parts took 15 s."""
    import time
    from jadart.disasm import load_instructions, named_ranges
    image, fr, _hdr = load_instructions(CLEAN)
    named_ranges(image, fr, "Nobody.here")      # the tables every lookup reads
    began = time.process_time()
    for name in (".".join("x" * 5000), "List." * 5000, "_State@1." * 5000):
        assert named_ranges(image, fr, name) == []
    assert time.process_time() - began < 3


def test_a_function_is_found_by_class_and_name():
    """`xrefs` prints a caller as `Class.name`, and docs/usage.md says a function may be
    given that way. constructs.dart declares `benchWithdraw` in `BenchAccount` and
    `benchRunAll` at the top level, which `xrefs` prints as `::.benchRunAll`."""
    _needs_capstone()
    one = _ranges("benchWithdraw")
    assert one == [("benchWithdraw", 0x1eebac)]
    assert _ranges("BenchAccount.benchWithdraw") == one
    assert _ranges("::.benchRunAll") == _ranges("benchRunAll") != []
    # the class is matched whole, and the function has to be that class's
    assert _ranges("Bench.benchWithdraw") == []
    assert _ranges("BenchAccount.bench") == []
    assert _ranges("FormatException.benchWithdraw") == []
    # a constructor's name holds its class: with the class doubled, as xrefs prints it
    ctor = _ranges("FormatException.")
    assert len(ctor) == 1 and _ranges("FormatException.FormatException.") == ctor


def test_a_private_name_needs_no_library_key():
    """main.dart declares `_FluBenchPageState` with a `build`. Its name in the binary
    ends in a key, `@310063981`, that nobody types. Of the 90 functions called `build`
    the class picks one."""
    _needs_capstone()
    full = _ranges("_FluBenchPageState@310063981.build")
    assert full == [("build", 0x1ee3e4)]
    assert _ranges("_FluBenchPageState.build") == full
    # a key that is given has to be the right one
    assert _ranges("_FluBenchPageState@1.build") == []
    # the key may be left out in the middle of a function's own name too
    grow = _ranges("_growToNextCapacity@0150898")
    assert len(grow) == 1 and _ranges("_GrowableList._growToNextCapacity") == grow


def test_a_name_many_functions_carry_is_answered_with_the_list(capsys):
    """`lift FILE build` printed 90 bodies. It lists the 90 with their addresses and
    exits as a miss does; `--all` prints them, and a name with few matches still prints
    every one."""
    _needs_capstone()
    from jadart.cli import main, MANY_MATCHES
    assert main(["lift", CLEAN, "build"]) == 1
    out, err = capsys.readouterr()
    assert out == ""
    assert "'build' names 90 functions" in err and "--all" in err
    assert "0x1ee3e4    _FluBenchPageState@310063981.build  " \
           "package:flubench_corpus/main.dart" in err
    assert main(["-j", "disasm", CLEAN, "build"]) == 1
    doc = json.loads(capsys.readouterr().out)
    assert doc["ok"] is False and doc["count"] == 90 and doc["functions"] == []
    assert {"va": 0x1ee3e4, "pc_offset": 0x1ee3e4 - 0x136a80,
            "name": "_FluBenchPageState@310063981.build",
            "library": "package:flubench_corpus/main.dart"} in doc["matches"]
    assert main(["-j", "disasm", CLEAN, "build", "--all"]) == 0
    assert json.loads(capsys.readouterr().out)["count"] == 90
    # `_run` is three functions, under the bound: printed as before
    assert len(_ranges("_run")) == 3 <= MANY_MATCHES
    assert main(["-j", "lift", CLEAN, "_run"]) == 0
    assert json.loads(capsys.readouterr().out)["count"] == 3
    # one function by its class
    assert main(["lift", CLEAN, "_FluBenchPageState.build"]) == 0
    assert capsys.readouterr().out.startswith("// build()  0x1ee3e4  (488 bytes)")


def test_decompile_takes_a_private_class_without_its_key(capsys):
    _needs_capstone()
    from jadart.cli import main
    assert main(["decompile", CLEAN, "_FluBenchPageState", "-t", "1"]) == 0
    assert "class _FluBenchPageState@310063981 extends State {" in capsys.readouterr().out
    # three private classes of three libraries share this name: none is picked for you
    assert main(["decompile", CLEAN, "_UnspecifiedTextScaler"]) == 1
    err = capsys.readouterr().err
    assert "names 3 classes" in err and "_UnspecifiedTextScaler@151282825" in err
    assert main(["decompile", CLEAN, "_UnspecifiedTextScaler@151282825", "-t", "1"]) == 0
    capsys.readouterr()
    assert main(["decompile", CLEAN, "_NoSuchClass"]) == 1


def _stdout_of(*argv):
    import contextlib
    import io
    from jadart import cli
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        rc = cli.main([*argv])
    return rc, out.getvalue()


def test_tier_3_calls_a_shared_body_by_no_one_functions_name():
    """In Flutter's page_transitions_theme.dart `onAnimationStatusChange` sets
    `controller.allowSnapshotting = useSnapshot` on the way forward and back. The body
    of `useSnapshot` is also `_RestorationScopeState.restorationId`, which owns the
    Code, so tier 3 printed `get:restorationId(this)` there."""
    _needs_capstone()
    rc, text = _stdout_of("lift", CLEAN, "0x1cec10")
    assert rc == 0 and "onAnimationStatusChange(" in text.splitlines()[0], text
    assert re.search(r"var (t\d+) = shared_0x1cecb4\(this\);", text), text
    assert "restorationId" not in text, text
    rc, text = _stdout_of("lift", CLEAN, "get:useSnapshot")
    at = text.index("// shared_0x1cecb4()  0x1cecb4  (40 bytes)\n")
    head, _, body = text[at:].split("\n\n")[0].partition("\n")[2].partition("\n")
    assert head == ("// shared by 2 functions: "
                    "_RestorationScopeState@63384654.get:restorationId, "
                    "_ZoomExitTransitionState@91490068.get:useSnapshot"), text
    # Both classes are a State, and `State._widget` is at one offset in both, so the
    # receiver's field keeps its name.
    assert "return this._widget@20042623.field_0x10;" in body, text
    doc = _lift_json("0x1cecb4")
    assert doc["name"] == "shared_0x1cecb4" and len(doc["shared_by"]) == 2, doc


def test_a_body_of_unrelated_classes_names_no_field_of_one():
    """A guard. Three implicit setters are one body: `FragmentProgram._samplerCount`,
    `_Closure._context` and `_Future._resultOrListeners`, each at offset 0x18 of an
    unrelated class. The stored field has no one name, and the header no one class."""
    _needs_capstone()
    rc, text = _stdout_of("lift", CLEAN, "set:_resultOrListeners@5048458")
    lines = text.splitlines()
    assert rc == 0 and lines[0].startswith("// shared_0x1570fc("), text
    assert lines[1].startswith("// shared by 3 functions: FragmentProgram.set:"), text
    body = "\n".join(lines[2:])
    assert ".field_0x18 = " in body, text
    for name in ("_samplerCount", "_context", "_resultOrListeners"):
        assert name not in body, text


def test_decompile_keeps_a_shared_body_under_each_of_its_classes():
    """Inside a class's listing the body is that class's function, so it keeps the
    name and the field names of the class, and the comment says it is not its alone.
    The class that does not own the Code printed `useSnapshot();  // no code (inlined,
    abstract, or no range)`, and none of the three is so: the comment now gives the
    address of its body."""
    _needs_capstone()
    rc, text = _stdout_of("decompile", CLEAN, "_RestorationScopeState@63384654")
    assert rc == 0, text
    at = text.index("  restorationId() {  // 0x1cecb4, 40 bytes, the code of 2 functions")
    assert "this._widget@20042623" in text[at:].split("\n  }")[0], text
    rc, text = _stdout_of("decompile", CLEAN, "_ZoomExitTransitionState@91490068")
    assert rc == 0, text
    assert ("  useSnapshot();  // no code (of its own: the body at 0x1cecb4, with "
            "other functions)\n" in text), text


# --- `selectors FILE SELECTOR` -------------------------------------------------------


def _ask(*argv):
    import contextlib
    import io
    from jadart import cli
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = cli.main([str(a) for a in argv])
    return rc, out.getvalue(), err.getvalue()


def test_a_call_with_no_name_is_answered_with_what_it_can_reach():
    """`sel_m0xe6c` was printed by 136 calls of the test app, and no command took it."""
    from jadart.dispatch import spelled
    rc, text, err = _ask("selectors", CLEAN, "sel_m0xe6c")
    assert (rc, err) == (0, "")
    lines = text.splitlines()
    assert lines[0] == ("// sel_m0xe6c: selector_offset=404, call-site imm=-3692, "
                        "no name recovered")
    # The names that share the offset, and a function under each with its class,
    # library and address.
    assert any(ln.startswith("  get:length  (") for ln in lines)
    assert any(ln.startswith("  perform  (") for ln in lines)
    assert re.search(r"^    0x[0-9a-f]+ +\d+ bytes  ListQueue\.get:length  "
                     r"dart:collection  for 1 class$", text, re.M), text
    # It says that the list is more than one call can reach, and what it leaves out.
    assert "functions of 2 names may be here" in text
    assert re.search(r"[\d,]+ run one nothing explains", text)
    # The whole call as a line prints it, and the document.
    assert _ask("selectors", CLEAN, "t1.sel_m0xe6c(a1)")[1] == text
    rc, out, err = _ask("-j", "selectors", CLEAN, "sel_m0xe6c")
    doc = json.loads(out)
    assert (rc, doc["ok"], doc["count"], doc["selector"]) == (0, True, 1, "sel_m0xe6c")
    (one,) = doc["matches"]
    assert one["selector"] == spelled(one["call_site_imm"]) and one["name"] is None
    assert {"get:length", "perform"} == {f["name"] for f in one["functions"]}
    cells = one["cells"]
    assert cells["filled"] == (cells["listed"] + cells["fit_another_offset"]
                               + cells["unexplained"])
    assert sum(len(f["fit_another_offset"]) for f in one["other_code"]) == cells[
        "fit_another_offset"]
    assert sum(len(f["unexplained"]) for f in one["other_code"]) == cells["unexplained"]


def test_a_selector_with_a_name_is_found_by_it():
    rc, text, _err = _ask("selectors", CLEAN, "toString")
    assert rc == 0 and "no name recovered" not in text
    assert "BenchAccount" not in text and ".toString  dart:core  for " in text
    # A name with no call through it says that it may be a chance fit.
    if _capstone_available():
        rc, text, _err = _ask("selectors", CLEAN, "createElement")
        assert rc == 0 and "no call goes through it" in text
        assert "may be reached through sel_0x1103" in " ".join(text.split())


def test_a_selector_query_says_what_one_class_runs():
    rc, text, _err = _ask("selectors", CLEAN, "sel_m0xe6c", "--class", "_HashMap")
    assert rc == 0
    rows = [ln for ln in text.splitlines() if not ln.startswith("//")]
    assert len(rows) == 1 and "  _HashMap@4220832.get:length  for " in rows[0], text
    rc, out, _err = _ask("-j", "selectors", CLEAN, "sel_m0xe6c", "--class",
                         "_HashMap")
    (one,) = json.loads(out)["matches"]
    assert (one["receiver"], [r["explained"] for r in one["runs"]]) == (
        "_HashMap", [True])
    assert "other_code" not in one


def test_guard_a_cell_that_fits_another_offset_is_not_said_to_be_run():
    """The cell a class has at an offset can belong to another selector, whose name the
    snapshot does say. An object of that class is most likely never called through this
    one, so what is in the cell is not printed as what it runs."""
    rc, out, _err = _ask("-j", "selectors", CLEAN, "sel_m0xe6c", "--class", "RenderBox")
    runs = json.loads(out)["matches"][0]["runs"]
    away = [r for r in runs if r["fit_another_offset"]]
    assert rc == 0 and away and not any(r["explained"] for r in away)
    text = _ask("selectors", CLEAN, "sel_m0xe6c", "--class", "RenderBox")[1]
    assert "the cell fits another offset" in " ".join(text.split())
    shown = {ln.split()[0] for ln in text.splitlines() if ln.startswith("    0x")}
    assert shown == {hex(r["va"]) for r in runs if not r["fit_another_offset"]}


def test_a_selector_query_follows_an_interface_and_a_mixin():
    """The class a receiver is known by is often an interface. No class extends `List`,
    and `--class List` said that no object has a function there."""
    rc, out, _err = _ask("-j", "selectors", CLEAN, "sel_m0xe6c", "--class", "List")
    runs = json.loads(out)["matches"][0]["runs"]
    under = {c for r in runs for c in r["classes"]}
    assert rc == 0 and {"_GrowableList@0150898", "_List@0150898"} <= under
    assert "_HashMap@4220832" not in under


def test_guard_a_selector_lists_no_function_that_has_none():
    """A constructor can have the code of a function in the table, and was listed as one
    a call lands on: 1,518 of the 3,367 offsets of the test app had one."""
    from jadart.disasm import load_instructions
    from jadart.dispatch import landings, recover_selectors
    from jadart.program import _FUNCTION_KINDS
    image, fr, hdr = load_instructions(CLEAN)
    kind = {r: _FUNCTION_KINDS[k & 0x1F] for r, _n, _o, k in fr.functions}
    reach = recover_selectors(image, fr, hdr).reach
    got = {kind[r] for one in landings(image, fr, hdr, sorted(reach)[::25] + [-0xdfb])
           for sel in one.selectors for r, _pc, _cs in sel}
    assert "RegularFunction" in got and "GetterFunction" in got
    assert not got & {"Constructor", "FieldInitializer", "ImplicitStaticGetter",
                      "FfiTrampoline", "ClosureFunction", "ImplicitClosureFunction"}
    assert not any(kind[r] == "Constructor" for sels in reach.values()
                   for one in sels for r, _pc in one)


def test_a_cell_below_a_function_of_the_selector_is_the_selectors():
    """Every object answers toString. The cell of _TypeError holds code that also fits
    another offset, and was said to be most likely never called through this one."""
    rc, text, _err = _ask("selectors", CLEAN, "toString", "--class", "_TypeError")
    rows = [ln for ln in text.splitlines() if ln.startswith("    0x")]
    assert rc == 0 and "fits another offset" not in " ".join(text.split())
    assert len(rows) == 1 and "(or one with the same code)" in rows[0]


def test_the_calls_of_a_selector_are_read_to_the_end_of_a_long_function():
    """They stopped at instruction 4,000 with no word of it: 170 of the 209 calls a
    function of 19,160 bytes makes were counted."""
    _needs_capstone()
    from jadart.callgraph import selector_sites
    from jadart.disasm import MAX_INSNS, load_instructions
    image, _fr, _hdr = load_instructions(OBF)
    found, bad = selector_sites(image, 0x18a2)
    [(pc, at)] = [f for f in found.items() if len(f[1]) > 100]
    assert len(at) == 209 and not bad and at[-1] > pc + 4 * MAX_INSNS


def test_a_target_whose_virtual_calls_are_not_read_is_refused_and_not_empty():
    from unittest import mock
    from jadart.callgraph import selector_sites
    from jadart.disasm import UnsupportedArch
    image = types.SimpleNamespace(arch=types.SimpleNamespace(name="arm"))
    with mock.patch("jadart.callgraph.require_decoder", return_value="arm"):
        with pytest.raises(UnsupportedArch, match="virtual calls of arm are not read"):
            selector_sites(image, 5)


def test_a_selector_query_ends_with_the_exit_code_of_any_other():
    for argv, want, says in (
            (["sel_zz"], 2, "spells no selector"), ([""], 2, "spells no selector"),
            (["--class", "Uri"], 2, "--class needs the SELECTOR"),
            (["no_such_name"], 1, "no selector named 'no_such_name'"),
            (["sel_m0xe6c", "--class", "Nope"], 1, "class 'Nope' was not found")):
        rc, out, err = _ask("selectors", CLEAN, *argv)
        assert (rc, out) == (want, "") and says in err, (argv, rc, out, err)
        rc, out, err = _ask("-j", "selectors", CLEAN, *argv)
        doc = json.loads(out)
        assert (rc, doc["ok"], err) == (want, False, "") and says in doc["error"], argv
    if _capstone_available():
        rc, _out, err = _ask("selectors", CLEAN, "sel_0x99999")
        assert rc == 1 and "no call of this binary goes through" in err


def test_without_a_disassembler_a_selector_query_says_its_calls_are_not_read():
    from unittest import mock
    from jadart import callgraph
    from jadart.disasm import MissingDisassembler
    with mock.patch.object(callgraph, "selector_sites",
                           side_effect=MissingDisassembler("no capstone")):
        rc, text, _err = _ask("selectors", CLEAN, "sel_m0xe6c")
        doc = json.loads(_ask("-j", "selectors", CLEAN, "sel_m0xe6c")[1])
    assert rc == 0 and "ListQueue.get:length" in text
    assert "its calls are not read: no capstone" in text
    assert doc["matches"][0]["call_sites"] is None


def test_xrefs_of_a_selector_with_no_name_lists_its_calls():
    """It ended with `no function goes by that name or address`."""
    _needs_capstone()
    from jadart.callgraph import selector_sites
    from jadart.disasm import load_instructions, va_of
    image, _fr, _hdr = load_instructions(CLEAN)
    want = {va_of(image, a) for at in selector_sites(image, 0x4def)[0].values()
            for a in at}
    for argv in (["function", "sel_0x4def"], ["sel_0x4def"]):
        rc, text, _err = _ask("xrefs", CLEAN, *argv)
        assert rc == 0 and "`jadart selectors FILE sel_0x4def` lists what" in text
        doc = json.loads(_ask("-j", "xrefs", CLEAN, *argv)[1])
        assert (doc["ok"], doc["kind"], doc["call_sites"]) == (
            True, "selector", len(want))
        assert {va for r in doc["called_by"] for va in r["sites"]} == want
        assert text.count("\n    0x") == doc["count"]
    assert _ask("xrefs", CLEAN, "function", "sel_0x99999")[0] == 1


def test_the_selector_query_reads_every_fixture_kind():
    """x86_64 has its table start 16 cells in, not 4,096, and an obfuscated build has few
    names and takes a signature file."""
    _needs_capstone()
    x64 = CLEAN.replace("clean/", "clean-x64/").replace("arm64-v8a", "x86_64")
    doc = json.loads(_ask("-j", "selectors", x64, "sel_0x276e")[1])
    (one,) = doc["matches"]
    assert one["selector_offset"] == 0x276e + 16 and one["call_sites"] == 247
    # A site is an address of the binary, where the call is, and no row of a listing.
    from jadart.disasm import load_instructions
    image = load_instructions(x64)[0]
    doc = json.loads(_ask("-j", "xrefs", x64, "function", "sel_0x276e")[1])
    sites = [va - image.anchor_va for r in doc["called_by"] for va in r["sites"]]
    assert len(set(sites)) == 247 and {image.text[at:at + 2] for at in sites} <= {
        b"\xff\x94", b"\xff\x54"}
    rc, text, _err = _ask("selectors", OBF, "sel_m0xe6c")
    assert rc == 0 and "137 calls in 104 functions go through it" in text


def test_a_selector_query_takes_names_from_a_signature_file(tmp_path):
    """The code a cell holds has no name in an obfuscated build, and a reference may."""
    _needs_capstone()
    from helpers import OBF
    sig = tmp_path / "ref.sig"
    assert _ask("signatures", CLEAN, "-o", sig, "-q")[0] == 0
    asked = ["-j", "selectors", OBF, "sel_m0xe6c"]
    plain, named = ({f["pc_offset"]: f["name"] for f in json.loads(
        _ask(*asked, *more)[1])["matches"][0]["other_code"]}
        for more in ([], ["--sigs", sig]))
    assert plain.keys() == named.keys() and "close~" not in plain.values()
    assert "close~" in named.values()


def test_the_listing_of_selectors_is_as_it_was():
    rc, text, _err = _ask("selectors", CLEAN)
    assert rc == 0 and re.search(r"^  toString +selector_offset=\d+", text, re.M)
    doc = json.loads(_ask("-j", "selectors", CLEAN)[1])
    assert doc["ok"] and "toString" in {m["name"] for m in doc["selectors"]}


# --- `functions --uses TEXT` ---------------------------------------------------------


def _using(lib, *texts, depth=0, more=()):
    argv = [a for t in texts for a in ("--uses", t)]
    rc, out, err = _ask("-j", "functions", lib, *argv, "--depth", depth, *more)
    assert err == ""
    return rc, json.loads(out)


#: What a reader of an obfuscated build would ask, the texts that ask it, and the
#: functions of tests/fixtures/app that are the answer, the nearest first.
_QUESTIONS = [
    ("which function decodes base64 into text?",
     ("multiple of four", "utf-8"), 3, ["benchDecodeFlag"]),
    ("which one checks the secret and decodes the flag?",
     ("FLUBENCH{str", "multiple of four"), 4, ["benchRunAll"]),
    ("which code makes the token, and which asks for it?",
     ("async_marker",), 1, ["benchFetchToken", "_run@310063981"]),
]


@pytest.mark.parametrize("texts, depth, names", [q[1:] for q in _QUESTIONS],
                         ids=[q[0] for q in _QUESTIONS])
def test_a_function_of_an_obfuscated_build_is_found_by_what_it_uses(texts, depth, names):
    """The clean build names the answer. The obfuscated one is the same program, so its
    answers are as many, and have the same size and calls and none of the names."""
    _needs_capstone()
    from helpers import OBF
    seen = []
    for lib in (CLEAN, OBF, CLEAN.replace("clean/", "clean-x64/").replace(
            "arm64-v8a", "x86_64")):
        rc, doc = _using(lib, *texts, depth=depth)
        assert rc == 0
        seen.append(doc["functions"])
    clean, obf, x64 = seen
    assert [f["name"] for f in clean] == names
    assert {f["name"] for f in x64} >= {names[0]}
    assert [(f["size"], f["callees"]) for f in obf] == [
        (f["size"], f["callees"]) for f in clean]
    assert not any(f["name"] for f in obf)


def test_the_uses_of_a_function_are_instructions_it_has():
    """At depth 0, against `xrefs`: the functions that load a matching string, and the
    direct callers of a function so named. Further away, each step is one of the
    callees of the function before it."""
    _needs_capstone()
    from jadart.callgraph import build_index
    from jadart.disasm import load_instructions, va_of
    doc = json.loads(_ask("-j", "xrefs", CLEAN, "string", "FLUBENCH{", "--exact")[1])
    assert not doc["ok"]                        # it is part of a string and never whole
    doc = json.loads(_ask("-j", "xrefs", CLEAN, "string", "FLUBENCH{")[1])
    want = {r["va"] for e in doc["entries"] for r in e["referenced_by"]}
    got = {f["va"] for f in _using(CLEAN, "flubench{")[1]["functions"]}
    assert got == want and len(want) == 2
    (one,) = _using(CLEAN, "benchWithdraw")[1]["functions"]
    assert (one["name"], one["uses"][0][0]["kind"]) == ("benchRunAll", "calls")
    image, fr, _hdr = load_instructions(CLEAN)
    idx = build_index(image, fr)
    below = {va_of(image, a): {va_of(image, b) for b in bs}
             for a, bs in idx.callees.items()}
    texts = {va_of(image, r) for r in idx.pool_refs}
    for f in _using(CLEAN, "multiple of four", depth=3)[1]["functions"]:
        at = f["va"]
        for step in f["uses"][0][0]["through"]:
            assert step in below[at] or step in texts
            at = step


def test_guard_a_virtual_call_gives_a_function_no_use():
    """benchRunAll writes through `StringBuffer`, and what it calls through the table is
    not known to be one function. The line above the list says so."""
    _needs_capstone()
    from types import SimpleNamespace as NS
    from unittest import mock
    from jadart import callgraph as C
    from jadart import disasm
    idx = C.CallIndex(callers={20: [10, 30]}, callees={10: [20], 30: [20]},
                      pool={(30, 20)}, pool_refs={20: [(40, 44)]},
                      sites={50: [(52, 7)]}, sel_targets={7: {20}})
    assert idx.virtual_callers([20]) == {20: {7: {50: [52]}}}
    with mock.patch.object(C, "_graph", return_value=idx), \
            mock.patch.object(disasm, "build_pool_map",
                              return_value=NS(held=None, get=lambda off: None)), \
            mock.patch.object(disasm, "pool_xrefs", return_value={}), \
            mock.patch.object(C, "range_names",
                              return_value={20: ("decode", "snapshot")}):
        got, count = C.users(NS(arch=None), NS(pool=[]), ["DECODE"])
    # 30 is in the graph by the name of a slot, 50 by its selector.
    assert {pc: us[0][0].kind for pc, us in got.items()} == {
        10: "calls", 40: "refers to"}
    assert count == [2]
    assert "is not followed" in _ask("functions", CLEAN, "--uses", "FLUBENCH{")[1]


def test_functions_by_use_ends_with_the_exit_code_of_any_other():
    for argv, says in ((["--depth", "2"], "needs --uses"), (["--uses", ""], "a text"),
                       (["--uses", "a", "--depth", "-1"], "0 or more")):
        rc, out, err = _ask("functions", CLEAN, *argv)
        assert (rc, out) == (2, "") and says in err, argv
        assert json.loads(_ask("-j", "functions", CLEAN, *argv)[1])["ok"] is False
    _needs_capstone()
    rc, out, err = _ask("functions", CLEAN, "--uses", "no such text")
    assert (rc, out) == (1, "") and "no function loads a string" in err
    rc, doc = _using(CLEAN, "FLUBENCH{str", "async_marker")
    assert rc == 1 and doc["functions"] == [] and not doc["ok"]
    assert "'FLUBENCH{str' 1, 'async_marker' 1" in doc["error"]
    rc, doc = _using(CLEAN, "async_marker", more=["-f", "zzz"])
    assert rc == 1 and "none of them passes" in doc["error"]


def test_the_uses_print_under_each_function_the_nearest_first():
    _needs_capstone()
    rc, text, _err = _ask("functions", CLEAN, "--uses", "async_marker", "--depth", "1")
    rows = text.splitlines()[-4:]
    assert rc == 0 and rows[0].endswith("  benchFetchToken")
    assert rows[1].startswith('    loads "FLUBENCH{async_marker}:"  pool_0x')
    assert rows[2].endswith("  _run@310063981")
    assert rows[3].startswith("    through benchFetchToken: loads ")
    # A label is spelled as it can be printed, once.
    assert '    loads "\\n"  pool_0x' in _ask("functions", CLEAN, "--uses", "\\n")[1]
    # A constant's numbers are looked for as `lift` prints them.
    key = "LogicalKeyboardKey{field_0x8: 0x100000104}"
    rc, text, _err = _ask("functions", CLEAN, "--uses", key)
    assert rc == 0 and f"    loads const {key}  pool_0x" in text, text
