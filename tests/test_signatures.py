"""Signatures: naming library code from a reference build."""
import os
import re
import sys

import pytest

import jadart

from helpers import (
    CLEAN, _KEPT_509, OBF, _POOL_PP, _annotate_pp, _capstone_available, _graph_cli,
    _graph_json, _needs_capstone, _parse_dot, _skip,
)


# --- signature matching (Function ID for Dart AOT) ---------------------------


def test_signature_hash_is_stable_across_processes():
    """The whole file format rests on this. Python salts hash() for strings per process,
    so using it would make a library written today miss every entry when read back."""
    from jadart.signatures import _h
    assert _h(("ldr x0, [PP]", "ret")) == 0xCCC2235666C79006, "FNV-1a drifted"
    assert _h(("a",)) != _h(("b",))


def test_signature_library_round_trips():
    import tempfile
    from jadart.signatures import Library, save, load
    lib = Library(by_ctx={1: "a"}, by_pooled={2: "b"}, by_body={3: "c"},
                  sources=[("ref.so", "3.12.2", 7)], dropped=4)
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "x.sig")
        save(lib, p)
        back = load(p)
    assert back.by_ctx == {1: "a"} and back.by_pooled == {2: "b"}
    assert back.by_body == {3: "c"} and back.sources == [("ref.so", "3.12.2", 7)]


def test_signature_library_rejects_a_foreign_file():
    import tempfile
    from jadart.errors import InputError
    from jadart.signatures import load
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "x.sig")
        open(p, "w").write("not a signature file\n")
        try:
            load(p)
        except InputError as e:
            assert "not a jadart signature file" in str(e) and p in str(e)
            return
        assert False, "loaded a file that is not a signature library"


def test_signature_load_names_the_path_and_line_of_a_bad_file(tmp_path):
    """A `--sigs` path is user input. A missing, unreadable or malformed file once
    escaped load() as a builtin such as FileNotFoundError, IsADirectoryError,
    PermissionError, ValueError, KeyError or UnicodeDecodeError, which the CLI reports as
    a bug in jadart (#38). Each is an InputError now, naming the path and, for a bad line,
    its number."""
    from jadart.errors import InputError
    from jadart.signatures import load
    head = "# jadart-signatures-1\n"
    good = "c\t0000000000000001\ta\n"
    late = (head + good * 400).encode() + b"b\t0000000000000002\t\xff\n"  # past 8 KB
    cases = {
        "missing": (None, "no such file or directory"),
        "folder": ("dir", "is a directory"),
        "hosts.txt": ("127.0.0.1 localhost\n", "not a jadart signature file"),
        "empty.sig": ("", "not a jadart signature file"),
        "spaced.sig": ("# jadart-signatures-1 \n" + good, "not a jadart signature file"),
        "tag.sig": (head + good + "x\t0000000000000002\tb\n", ":3: not a signature line"),
        "hex.sig": (head + "b\tzz00000000000002\tb\n", ":2: not a signature line"),
        "plus.sig": (head + "b\t+000000000000002\tb\n", ":2: not a signature line"),
        "hex15.sig": (head + "b\t000000000000002\tb\n", ":2: not a signature line"),
        "short.sig": (head + "b\t0000000000000002\n", ":2: not a signature line"),
        "from.sig": (head + "# from\t3.12.2\tseven\tref.so\n", ":2: a '# from' line"),
        "bigfrom.sig": (head + "# from\t3.12.2\t" + "9" * 5000 + "\tref.so\n",
                        ":2: a '# from' line"),   # int() refuses more than 4300 digits
        "nocount.sig": (head + "# from\t3.12.2\t\tref.so\n", ":2: a '# from' line"),
        "crlf.sig": ((head + good + "x\t0000000000000002\tb\n").replace("\n", "\r\n"),
                     ":3: not a signature line"),
        "binary.sig": (head.encode() + b"b\t0000000000000002\t\xff\xfe\n",
                       ":2: not UTF-8 text"),
        "late.sig": (late, ":402: not UTF-8 text"),
    }
    for name, (body, why) in cases.items():
        p = tmp_path / name
        if body == "dir":
            p.mkdir()
        elif isinstance(body, bytes):
            p.write_bytes(body)
        elif body is not None:
            p.write_text(body)
        try:
            load(str(p))
        except InputError as e:
            assert str(p) in str(e) and why in str(e), (name, str(e))
        else:
            assert False, f"{name}: loaded"
    if hasattr(os, "symlink"):                 # errors other than a missing file
        loop = tmp_path / "loop.sig"
        os.symlink(loop, loop)
        (tmp_path / "file").write_text("x")
        for bad in (loop, tmp_path / "file" / "x.sig"):
            try:
                load(str(bad))
            except InputError as e:
                assert str(bad) in str(e) and "cannot read this file" in str(e), str(e)
            else:
                assert False, f"{bad}: loaded"
    locked = tmp_path / "locked.sig"
    locked.write_text(head + good)
    os.chmod(locked, 0)
    try:
        if not os.access(locked, os.R_OK):     # root reads it anyway
            try:
                load(str(locked))
            except InputError as e:
                assert str(locked) in str(e) and "cannot read this file" in str(e), str(e)
            else:
                assert False, "read a file with no read permission"
    finally:
        os.chmod(locked, 0o600)

    ok = tmp_path / "ok.sig"                   # comments, blank lines, CRLF, odd names
    ok.write_bytes((head + "# a comment\n\n" + good + "p\t00000000000000ff\tb c\td\n"
                    + "b\t0000000000000003\t\n").replace("\n", "\r\n").encode())
    lib = load(str(ok))
    assert lib.by_ctx == {1: "a"} and lib.by_pooled == {0xff: "b c\td"}
    assert lib.by_body == {3: ""}      # save() writes base_name('@1'), which is empty


def test_signature_load_reads_a_pipe_and_refuses_an_endless_file(tmp_path):
    """A library read through a pipe (`--sigs <(zcat lib.sig.gz)`) loads as it did. A
    file that is not a library is refused from its first line, so /dev/zero, which has
    no line end, no longer keeps load() reading. Both run so that a regression fails
    rather than hangs: the pipe has a writer, and /dev/zero runs under a timeout."""
    import subprocess
    import threading
    from jadart.signatures import load
    if not hasattr(os, "mkfifo") or not os.path.exists("/dev/zero"):
        _skip("  SKIP test_signature_load_reads_a_pipe_and_refuses_an_endless_file "
              "(no FIFOs or /dev/zero here)")
    fifo = tmp_path / "pipe.sig"
    os.mkfifo(fifo)

    def write():
        with open(fifo, "w") as w:
            w.write("# jadart-signatures-1\nb\t0000000000000007\tfrom_a_pipe\n")
    writer = threading.Thread(target=write, daemon=True)
    writer.start()
    assert load(str(fifo)).by_body == {7: "from_a_pipe"}
    writer.join(5)
    framework = os.path.join(os.path.dirname(__file__), "..")
    # the child's memory is capped where the platform enforces it, so a regression that
    # reads /dev/zero whole fails on the cap or the timeout rather than filling the host
    r = subprocess.run([sys.executable, "-c", "try:\n    import resource\n"
                        "    resource.setrlimit(resource.RLIMIT_AS, (1 << 31, 1 << 31))\n"
                        "except (ImportError, ValueError, OSError):\n    pass\n"
                        "from jadart.signatures import load\n"
                        "try:\n    load('/dev/zero')\nexcept Exception as e:\n"
                        "    print(type(e).__name__, e)"],
                       cwd=framework, capture_output=True, text=True, timeout=10)
    assert r.stdout.startswith("InputError /dev/zero: not a jadart signature file"), r


def test_signature_load_bounds_a_line_after_the_header(tmp_path):
    """A line after a valid header was read whole, so one with no newline, as in
    `<(printf '# jadart-signatures-1\\n'; cat /dev/zero)`, was read until memory ran out.
    Lines are read to a bound and a longer one is refused with its number (#49)."""
    from jadart.errors import InputError
    from jadart.signatures import MAX_LINE, load
    long = tmp_path / "long.sig"
    long.write_bytes(b"# jadart-signatures-1\nb\t0000000000000007\tok\n"
                     + b"a" * (4 * MAX_LINE))
    try:
        load(str(long))
    except InputError as e:
        assert f"{long}:3: a line longer than {MAX_LINE} bytes" in str(e), e
    else:
        raise AssertionError("a line four times the bound loaded")
    fits = tmp_path / "fits.sig"
    fits.write_bytes(b"# jadart-signatures-1\nb\t0000000000000007\t"
                     + b"n" * (MAX_LINE - 40) + b"\n")
    assert len(load(str(fits)).by_body[7]) == MAX_LINE - 40


def test_a_line_break_in_a_name_or_source_does_not_break_the_library(tmp_path):
    """save() writes each name raw after a tab, so a name holding a line break split its
    entry and load() refused the library it had just written, and a name ending in `\\r`
    came back without it. Names come from the reference binary, so build() leaves such a
    function unsigned; a source path, which is only shown, is spelled out (#49)."""
    from jadart.signatures import Library, is_signable, load, save
    assert is_signable("plain") and is_signable("a\tb")
    assert not is_signable("two\nlines") and not is_signable("ends\r")
    lib = Library(by_body={7: "kept"}, sources=[("ref\n.so", "3.12.2", 1),
                                                 ("ref\udcff.so", "3.12.2", 1)])
    path = tmp_path / "lib.sig"
    save(lib, str(path))
    back = load(str(path))
    assert back.by_body == {7: "kept"}, back.by_body
    assert back.sources == [("ref\\n.so", "3.12.2", 1),
                            ("ref\\udcff.so", "3.12.2", 1)], back.sources


def test_signature_library_is_utf8_whatever_the_locale(tmp_path):
    """save() and load() used the locale's encoding. Under a Latin-1 locale a name with
    a character Latin-1 lacks could not be saved, and a library written under another
    locale read back wrong. Both are UTF-8 now."""
    import subprocess
    code = ("import locale, sys\n"
            "from jadart.signatures import Library, save, load\n"
            "if '8859' not in locale.getpreferredencoding(False):\n"
            "    print('no latin-1 locale'); sys.exit()\n"
            "p = sys.argv[1]\n"
            "save(Library(by_body={5: 'name_\\u540d'}), p)\n"
            "assert load(p).by_body == {5: 'name_\\u540d'}\n"
            "assert open(p, 'rb').read().endswith('\\u540d\\n'.encode('utf-8'))\n"
            "print('ok')\n")
    env = dict(os.environ, LC_ALL="en_US.ISO8859-1", PYTHONUTF8="0")
    env.pop("PYTHONIOENCODING", None)
    framework = os.path.join(os.path.dirname(__file__), "..")
    r = subprocess.run([sys.executable, "-c", code, str(tmp_path / "x.sig")],
                       cwd=framework, env=env, capture_output=True, text=True, timeout=60)
    if r.stdout.strip() == "no latin-1 locale":
        _skip("  SKIP test_signature_library_is_utf8_whatever_the_locale "
              "(no latin-1 locale)")
    assert r.stdout.strip() == "ok", r


def test_a_reference_does_not_witness_the_classes_of_its_own_app():
    """Two apps started from one template hold the same instructions for a root widget
    that each named itself: with a template app as the reference, the root widget of
    another app was printed as `MyApp~` (two functions agreed, the layout was the same).
    A reference therefore names only what is not its own code."""
    from types import SimpleNamespace
    from jadart.diff import Side
    from jadart.identifiers import CLASS, _own_code, reference
    side = Side(CLEAN)
    names = {w[2][0] for rec in reference(side).records for w in rec.witnesses
             if w[1] == CLASS}
    own = {name for ref, (lib, name) in side._class.items()
           if lib.startswith("package:flubench_corpus/")}
    assert {"FluBenchApp", "FluBenchPage"} <= own
    assert not names & own
    assert {"AppLifecycleState", "WidgetsApp"} <= names and len(names) >= 500
    test = _own_code(side)
    assert test("package:flubench_corpus/main.dart")
    assert not test("package:provider/provider.dart") and not test("dart:core")
    # No `main` in one library: only the Dart and Flutter libraries are not its own.
    bare = SimpleNamespace(fr=SimpleNamespace(functions=[], strings={},
                                              library_urls={}, class_library={}),
                           _class={})
    test = _own_code(bare)
    assert test("package:provider/provider.dart") and test("")
    assert not test("dart:ui") and not test("package:flutter/src/widgets/app.dart")


def test_signature_ambiguous_shapes_are_dropped():
    """Two functions with one shape name nothing. Keeping the first one seen would be a
    coin flip presented as an answer, which is the failure mode this whole design is
    built to avoid."""
    from jadart.signatures import _index
    keep, dropped = _index([(1, "a"), (1, "b"), (2, "c"), (2, "c")])
    assert keep == {2: "c"}, keep
    assert dropped == 1


def test_signature_matched_names_are_marked():
    """A matched name is an inference from another binary. Renderers must be able to tell
    it from a name this binary actually carries, and a recovered name always wins."""
    from jadart.signatures import merge, Match, MARK
    merged, added = merge({0x10: "realName"},
                          {0x10: Match("other", "context", 20),
                           0x20: Match("guessed", "context", 20)})
    assert merged[0x10] == "realName", "a matched name overwrote a recovered one"
    assert merged[0x20] == "guessed" + MARK
    assert added == 1


def test_signature_names_obfuscated_code_from_a_reference():
    """The point of the feature: the obfuscated build carries almost no names, and a
    reference build of the same source supplies them by shape."""
    if not _capstone_available():
        _skip("  SKIP test_signature_names_obfuscated_code_from_a_reference (no capstone)")
    from jadart.disasm import load_instructions, function_name_by_pc
    from jadart import signatures as S

    lib = S.build([CLEAN])
    assert len(lib) > 1000, f"only {len(lib)} shapes from the reference"

    image, fr, _ = load_instructions(OBF)
    own = function_name_by_pc(image, fr)
    matched = S.match(image, fr, lib)
    assert len(own) < 0.10 * len(image.all_ranges), "obf build was not actually obfuscated"
    assert len(matched) > 10 * len(own), (
        f"matching added little: {len(matched)} matched vs {len(own)} recovered")


def test_signature_precision_on_a_binary_with_ground_truth():
    """Precision has to be measured where the answers are known for EVERY function.

    Not on the obfuscated build: the only names that survive obfuscation are the
    generated `dyn:` forwarders, so scoring there samples one unrepresentative corner
    and reads as a 60% tool. Matching a named binary against a library built from it
    catches a normalisation or hashing bug, which is what this test is for. Matching
    across applications is a separate measurement.
    """
    if not _capstone_available():
        _skip("  SKIP test_signature_precision_on_a_binary_with_ground_truth (no capstone)")
    from jadart.disasm import load_instructions, function_name_by_pc
    from jadart import signatures as S

    lib = S.build([CLEAN])
    image, fr, _ = load_instructions(CLEAN)
    # A library names a body several functions share after the function that owns its
    # Code, where the listing prints `shared_0x...`, so that is the name to compare.
    names = function_name_by_pc(image, fr, owned=True)
    matched = S.match(image, fr, lib)
    checkable = [(m, names[pc]) for pc, m in matched.items() if pc in names]
    assert len(checkable) > 1000, f"only {len(checkable)} checkable matches"
    wrong = [(m.name, t) for m, t in checkable if S.base_name(t) != m.name]
    assert not wrong, f"{len(wrong)} self-matches disagree, e.g. {wrong[:3]}"


def test_signature_generated_forwarders_are_excluded():
    """`dyn:+` and `dyn:-` come off one template and collide even inside a single
    reference build, so they name nothing and must never enter a library."""
    from jadart.signatures import is_signable
    assert not is_signable("dyn:+") and not is_signable("dyn:get:length")
    assert is_signable("padLeft") and is_signable("_toPow2String")


def test_signature_native_thunks_are_never_signed():
    """dart:core wraps many different natives in one identical thunk whose only
    distinguishing operand is a pool slot the runtime patches to null. Signing those
    invents names."""
    if not _capstone_available():
        _skip("  SKIP test_signature_native_thunks_are_never_signed (no capstone)")
    from jadart.signatures import normalise, _NATIVE_KINDS
    dis = [(0, "stp", "x29, x30, [x15, #-0x10]!"), (4, "mov", "x29, x15"),
           (8, "ldr", "x5, [x27, #0xf18]"), (12, "blr", "x30")]
    _b, _p, _s, _c, thunk = normalise(dis, {}, {0xf18: "native"})
    assert thunk, "a native thunk was not recognised"
    _b, _p, _s, _c, thunk = normalise(dis, {}, {0xf18: "ref"})
    assert not thunk
    assert "native" in _NATIVE_KINDS


def test_a_signature_library_name_is_escaped_once_where_it_prints(tmp_path):
    """A `--sigs` library is a file anyone can write, and a name from one prints beside
    the binary's own names. It loads as written and is escaped where it is printed, like
    a name from the binary, so it is escaped exactly once: loading escaped it as well,
    and symbols and hook, which escape what they print, showed it twice (#74)."""
    from jadart.signatures import MARK, Match, load, merge
    lib = tmp_path / "lib.sig"
    lib.write_bytes("# jadart-signatures-1\n"
                    "b\t0000000000000007\tfoo\x1b[31m\u202e\n"
                    "b\t0000000000000008\tbar\\x\n".encode())
    names = load(str(lib)).by_body
    assert names == {7: "foo\x1b[31m\u202e", 8: "bar\\x"}, names
    merged, added = merge({}, {pc: Match(nm, "shape", 20) for pc, nm in names.items()})
    assert added == 2 and merged == {7: "foo\\u001b[31m\\u202e" + MARK,
                                     8: "bar\\\\x" + MARK}, merged


def test_a_long_name_from_the_symbol_table_or_a_signature_prints_cut():
    """Names that do not come through `FillResult.names` are cut where they print as
    well: an ELF symbol name as a call target or a selector, a `--sigs` name, and the
    names in `symbols -j`, which stay as written and say what was cut (#94)."""
    import dataclasses
    from types import SimpleNamespace
    from jadart import dispatch
    from jadart.disasm import function_name_by_pc, named_ranges
    from jadart.fillwalk import FillResult
    from jadart.interop import CodeSymbol
    from jadart.signatures import MARK, Match, is_signable, merge
    L = 20000
    cr = SimpleNamespace(pc_offset=0x10, size=8)
    image = SimpleNamespace(symbol_names={0x10: "Owner." + "s" * L}, code_ranges={},
                            all_ranges=[cr], pcs=[0x10], first_code=1)
    fr = FillResult(strings={}, functions=[], fields=[], classes=[], types={}, codes=[],
                    pool=[], end_pos=0)
    shown = "Owner." + "s" * 194 + f"\\... ({L + 6} chars)"
    assert function_name_by_pc(image, fr) == {0x10: shown}
    assert named_ranges(image, fr, shown) == [(shown, cr)]        # read back as printed
    assert dispatch._slot_names(fr, image) == {0: "s" * 200 + f"\\... ({L} chars)"}
    merged, _ = merge({}, {0x20: Match("m" * L, "shape", 20)})
    assert merged == {0x20: "m" * 200 + f"\\... ({L} chars)" + MARK}
    # and a library written from a binary leaves a function with such a name unsigned
    assert is_signable("m" * 200) and not is_signable("m" * 201)
    sym = CodeSymbol(pc_offset=0, size=8, va=0x1000, file_offset=0x1000,
                     entry_offset=None, name="run", origin="snapshot", owner="O" * L,
                     library="package:a/b.dart", kind="RegularFunction", static=False)
    js = sym.as_json()
    assert (js["name"], js["owner"], js["qualified"]) == ("run", "O" * 200,
                                                          "O" * 200 + ".run"), js
    assert js["cut"] == {"owner": L, "qualified": L + 4}, js["cut"]
    short = dataclasses.replace(sym, owner="O").as_json()
    assert "cut" not in short and short["qualified"] == "O.run"

    from jadart import hooks
    from jadart.errors import InputError
    from jadart.interop import _comment, ghidra_name
    sig = dataclasses.replace(sym, name="m" * L + MARK, owner="", origin="signature",
                              entry_offset=0)
    marked = "m" * 200 + f"\\... ({L} chars)" + MARK       # cut, and still inferred
    assert _comment(sig).splitlines()[0] == "Dart: " + marked
    assert ghidra_name(sig) == f"{marked}_{sig.va:x}"
    assert hooks.select([sig], [marked]) == ([sig], [])
    twin = dataclasses.replace(sig, pc_offset=0x1000, va=0x2000)
    _, (both,) = hooks.select([sig, twin], [marked])      # ambiguous: both listed
    assert both.count(marked) == 2, both
    _, (inside,) = hooks.select([sig], [hex(sig.va + 4)])
    assert f"it is inside {marked} at" in inside, inside
    image = SimpleNamespace(text=bytes(64))
    hdr = SimpleNamespace(epoch=SimpleNamespace(dart="3.12.2"))
    assert hooks.plan(image, hdr, fr, [sig])[0]["name"] == marked
    with pytest.raises(InputError, match=re.escape(marked)):
        hooks.plan(image, hdr, fr, [dataclasses.replace(sig, entry_offset=None)])


def test_the_superclass_of_a_recovered_class_is_recovered_where_layouts_agree():
    """One release compiles one class hierarchy, so above a recovered class the
    reference's hierarchy is the app's. The layouts of both classes have to agree,
    and a class that is not recovered gives nothing."""
    from jadart.identifiers import (CLASS, SUPER, Reference, _superclasses, decide)
    found = _votes(("ab", CLASS, "Widget", 0, 1), ("ab", CLASS, "Widget", 0, 2),
                   ("zz", CLASS, "Key", 0, 3))
    mine = {"ab": ("L1", "cd", "L0"), "cd": ("L0", "ef", "LX"), "zz": ("L5", "qq", "L4")}
    ref = Reference(supers={"Widget": ("L1", "DiagnosticableTree", "L0"),
                            "DiagnosticableTree": ("L0", "Object", "L9"),
                            "Key": ("L5", "Object", "L4")})
    for _ in range(4):
        names, _dropped = decide(found, identity=True)
        if not _superclasses(found, names, mine, [(0, ref)]):
            break
    names, _dropped = decide(found)
    # `cd` is above `ab`. `ef` is not taken: the layout above `cd` differs. `qq` is
    # not: `zz` has one witness and is not recovered.
    assert sorted(names) == ["ab", "cd"]
    got = names["cd"]
    assert (got.recovered, got.kind, got.evidence) == (
        "DiagnosticableTree", CLASS, (SUPER,))
    assert names["ab"].evidence == ("operand",)
    other = Reference(supers={"Widget": ("L2", "DiagnosticableTree", "L0")})
    again = {"ab": dict(found["ab"])}
    assert _superclasses(again, decide(again, identity=True)[0], mine,
                         [(0, other)]) == 0


def test_stub_witnesses_and_superclasses_go_through_the_file(tmp_path):
    from jadart.identifiers import CLASS, STUB, Record, Reference, read_line
    from jadart.signatures import Library, load, save
    rec = Record((b"\x01" * 8, None, None), ((0, CLASS, ("Widget", "0a0b0c0d")),
                                             (0, STUB, ("Element", "01020304"))))
    ref = Reference(version="aa", records=[rec],
                    supers={"Widget": ("0a0b0c0d", "DiagnosticableTree", "0000ffff")})
    path = str(tmp_path / "a.sig")
    save(Library(sources=[("ref.so", "3.12.2", 7)], identifiers=[ref]), path)
    back = load(path).identifiers
    assert len(back) == 1 and back[0].records == [rec] and back[0].supers == ref.supers
    refs = [Reference()]
    for bad in ("# class\tA\t00\tB", "# class\tA b\t00\tB\t00",
                "# class\tA\t00\tB:C\t00"):
        assert read_line(bad, refs) is False and refs[0].supers == {}, bad
    assert read_line("# class\tA\t00\tB\t00", []) is False


def test_a_reference_gives_no_superclass_of_a_mixin_application_or_its_own_class():
    """An anonymous mixin application is `_X&Y&Z`. The compiler merges equal ones
    under the name it met first, which differs between programs: one published app's
    `_RenderA&RenderBox&ContainerRenderObjectMixin` was another's `_RenderB&...`."""
    from jadart.diff import Side
    from jadart.identifiers import reference
    side = Side(CLEAN)
    supers = reference(side).supers
    assert len(supers) >= 500
    assert supers["StatelessWidget"][1] == "Widget"
    assert not any("&" in name or "&" in sup for name, (_l, sup, _s) in supers.items())
    assert any("&" in name for _lib, name in side._class.values())
    assert "FluBenchApp" not in supers


def test_stubs_and_superclasses_recover_more_and_none_wrong(_clean_sig):
    from jadart.disasm import load_instructions
    found = _symbols(OBF, "--sigs", _clean_sig)["identifiers"]
    _i, clean, _h = load_instructions(CLEAN)
    _i, obf, _h = load_instructions(OBF)
    at = re.compile(r"@\d+")
    by_cid = {cid: at.sub("", clean.strings.get(nr, ""))
              for _r, nr, cid, _s in clean.classes}
    truth = {at.sub("", obf.strings.get(nr, "")): by_cid.get(cid)
             for _r, nr, cid, _s in obf.classes}
    classes = [i for i in found if i["kind"] == "class"]
    assert [i for i in classes if truth.get(i["name"]) != i["recovered"]] == []
    only_stub = [i for i in classes if i["evidence"] == ["stub"]]
    only_super = [i for i in classes if i["evidence"] == ["superclass"]]
    assert len(only_stub) >= 20 and len(only_super) >= 20
    assert all(i["evidence"] for i in found)
    assert {e for i in found for e in i["evidence"]} == {
        "operand", "stub", "superclass", "argument"}


def test_a_long_name_prints_the_same_however_long_it_is(monkeypatch, tmp_path):
    """One string names every function that shares it, a class name comes back in each
    of its members and a library url in each of its classes, so a long one printed whole
    made the output that count times its length: making `build` 20,000 characters long
    added 1.8M characters to `functions` on the clean fixture. Names are cut where they
    print now, so every command prints as much for a 20,000 character name as for a
    40,000 one, and takes the cut spelling back (#94). Both keep every length the cut
    marker states, `Owner.name` included, at five digits."""
    _needs_capstone()
    import io
    import importlib
    import contextlib
    from jadart import cli, fillwalk, signatures
    from jadart.disasm import function_name_by_pc
    program_module = importlib.import_module("jadart.program")
    real = fillwalk.walk_fill
    grow = {"build": "d", "BenchAccount": "t", "benchWithdraw": "w"}
    length = [0]

    def crafted(*a, **k):
        fr = real(*a, **k)
        for ref, s in list(fr.strings.items()):
            if s in grow:
                fr.strings[ref] = s + grow[s] * length[0]
        for ref, u in list(fr.library_urls.items()):
            if u.startswith("package:flubench"):
                fr.library_urls[ref] = u + "u" * length[0]
        return fr

    def matched(image, fr, _lib):    # a --sigs name for ranges the binary leaves unnamed
        named, nm = function_name_by_pc(image, fr), "sig" + "g" * length[0]
        return {cr.pc_offset: signatures.Match(nm, "shape", 20)
                for cr in image.all_ranges[:400] if cr.pc_offset not in named}
    monkeypatch.setattr(fillwalk, "walk_fill", crafted)
    monkeypatch.setattr(program_module, "walk_fill", crafted)
    monkeypatch.setattr(signatures, "match", matched)
    lib = tmp_path / "empty.sig"                 # loads, and `matched` names the ranges
    lib.write_text("# jadart-signatures-1\n")

    def run(*argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.main([str(a) for a in argv])
        assert rc == 0, (argv[:2], rc, err.getvalue()[:300])
        return out.getvalue() + err.getvalue()

    def printed(base, n):            # how `base` grown by n characters prints
        return base + grow[base] * (200 - len(base)) + f"\\... ({len(base) + n} chars)"

    def qualified(n):                # BenchAccount.benchWithdraw, both grown, as printed
        return "BenchAccount" + "t" * 188 + f"\\... ({26 + 2 * n} chars)"

    sizes = {}
    for n in (20000, 40000):
        length[0] = n
        sig = "sig" + "g" * 197 + f"\\... ({3 + n} chars)~"     # cut, and still marked
        texts = {
            "functions": run("functions", CLEAN, "-n", "0", "--sigs", lib),
            "classes": run("classes", CLEAN),
            "libraries": run("libraries", CLEAN),
            "selectors": run("selectors", CLEAN),
            "symbols": run("symbols", CLEAN, "-n", "0"),
            "symbols -j": run("-j", "symbols", CLEAN, "-n", "0"),
            "symbols ida": run("symbols", CLEAN, "--format", "ida"),
            "symbols ghidra": run("symbols", CLEAN, "--format", "ghidra"),
            "symbols r2": run("symbols", CLEAN, "--format", "r2"),
            "symbols sigs": run("symbols", CLEAN, "-n", "0", "--sigs", lib),
            "symbols -f": run("symbols", CLEAN, "-f", qualified(n)),
            "symbols -f sig": run("symbols", CLEAN, "-f", sig, "--sigs", lib),
            "decompile": run("decompile", CLEAN, printed("BenchAccount", n),
                             "--sigs", lib),
            "disasm": run("disasm", CLEAN, printed("benchWithdraw", n)),
            "xrefs": run("xrefs", CLEAN, "function", printed("benchWithdraw", n)),
            "hook": run("hook", CLEAN, printed("benchWithdraw", n)),
        }
        assert printed("benchWithdraw", n) in texts["decompile"]
        assert printed("build", n) in texts["functions"]
        assert qualified(n) in texts["symbols -f"] and sig in texts["symbols -f sig"]
        assert sig in texts["functions"] and sig in texts["symbols sigs"]
        out = tmp_path / f"out{n}"
        run("export", CLEAN, "-t", "1", "-q", "-o", out)
        for dp, _, fs in os.walk(out):
            for f in fs:
                if f != "strings.txt":           # each string once, whole, as it was read
                    p = os.path.join(dp, f)      # a cut url names it without the mark
                    texts[os.path.relpath(p, out)] = open(p, encoding="utf-8").read()
        sizes[n] = {k: len(v) for k, v in texts.items()}
    grew = {k: (v, sizes[40000].get(k)) for k, v in sizes[20000].items()
            if sizes[40000].get(k) != v}
    assert not grew and len(sizes[20000]) == len(sizes[40000]), grew


def test_an_output_path_signatures_cannot_write_is_an_input_error(tmp_path, monkeypatch):
    # `signatures -o` into a missing directory, onto a directory, under a file or into a
    # directory it may not write raised the OSError from open(), and the CLI called that
    # a bug in jadart with exit 3 (#97). A path is user input: exit 2, naming it.
    import contextlib
    import errno
    import io
    import json
    import shutil
    from jadart import cli
    from jadart import signatures as sig

    built = []

    def build(refs, progress=None):
        built.append(refs)
        lib = sig.Library(sources=[("ref.so", "3.12.2", 1)])
        lib.by_body[0x1234] = "foo"
        return lib

    monkeypatch.setattr(sig, "build", build)
    ref = tmp_path / "ref.so"
    shutil.copy(CLEAN, ref)

    def run(out):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli.main(["signatures", str(ref), "-o", str(out), "-j"])
        return rc, json.loads(buf.getvalue())

    a_file = tmp_path / "a_file"
    a_file.write_text("x")
    a_dir = tmp_path / "a_dir"
    a_dir.mkdir()
    # Seen before the build, which reads every reference first and takes a while, and
    # the reference itself is not a place to write the library to.
    for out, why in ((tmp_path / "nodir" / "x.sig", "nodir: No such file or directory"),
                     (a_file / "x.sig", "a_file is not a directory"),
                     (a_dir, "is a directory"),
                     (ref, "is one of the references")):
        built.clear()
        rc, doc = run(out)
        assert rc == 2 and doc["type"] == "InputError", (out, rc, doc)
        assert doc["error"].startswith(f"{out}: ") and why in doc["error"], doc
        assert built == [], f"built before refusing {out}"
    assert ref.read_bytes() == open(CLEAN, "rb").read()
    # and nor is the binary inside a reference given as a directory
    tree = tmp_path / "tree"
    (tree / "lib" / "arm64-v8a").mkdir(parents=True)
    inside = tree / "lib" / "arm64-v8a" / "libapp.so"
    shutil.copy(CLEAN, inside)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        assert cli.main(["signatures", str(tree), "-o", str(inside), "-j"]) == 2
    assert "is one of the references" in json.loads(buf.getvalue())["error"]
    assert inside.read_bytes() == open(CLEAN, "rb").read()
    built.clear()
    rc, doc = run("")
    assert rc == 2 and doc["error"].startswith("-o is empty") and built == [], doc

    # Not seen until the file is opened, and the same typed failure then: a name too
    # long for the filesystem, and, unless this runs as root, a directory read only.
    long_name = tmp_path / ("n" * 300 + ".sig")
    rc, doc = run(long_name)
    assert rc == 2 and doc["error"].startswith(f"{long_name}: ") and built, doc
    if os.geteuid() != 0:
        ro = tmp_path / "ro"
        ro.mkdir()
        ro.chmod(0o555)
        try:
            rc, doc = run(ro / "x.sig")
        finally:
            ro.chmod(0o755)
        assert rc == 2 and doc["type"] == "InputError", doc
        assert doc["error"].startswith(f"{ro / 'x.sig'}: "), doc
        assert "Permission denied" in doc["error"] and built, doc
        assert not (ro / "x.sig").exists()

    # A write that fails part way, a full disk say, leaves no library cut short behind,
    # since one would load as a smaller library with nothing to say so.
    real_open = open
    hook = {}

    class Full:
        def __init__(self, f):
            self.f, self.n = f, 0

        def fileno(self):
            return self.f.fileno()

        def write(self, text):
            self.n += 1
            if self.n > 1:
                if "before" in hook:
                    hook["before"]()
                raise hook.get("raise", OSError(errno.ENOSPC, "No space left on device"))
            return self.f.write(text)

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            self.f.close()

    def full_open(path, mode="r", *a, **k):
        f = real_open(path, mode, *a, **k)
        return Full(f) if "w" in mode else f

    monkeypatch.setattr(sig, "open", full_open, raising=False)
    out = tmp_path / "full.sig"
    rc, doc = run(out)
    assert rc == 2 and "No space left on device" in doc["error"], doc
    assert doc["error"].startswith(f"{out}: ") and not out.exists(), doc
    # Behind a link the file is emptied, which load() refuses, and the link stays.
    target = tmp_path / "target.sig"
    target.write_text("old")
    link = tmp_path / "link.sig"
    link.symlink_to(target)
    rc, doc = run(link)
    assert rc == 2 and link.is_symlink() and target.read_bytes() == b"", doc
    with pytest.raises(jadart.InputError):
        sig.load(str(link))
    a, b = tmp_path / "a.sig", tmp_path / "b.sig"
    a.write_text("old")
    os.link(a, b)
    rc, doc = run(a)
    assert rc == 2 and not a.exists() and b.read_bytes() == b"", doc
    # A file put at the path while the library was being written is not ours to remove;
    # ours, wherever it went, is emptied.
    out = tmp_path / "swapped.sig"

    def swap():
        os.rename(out, tmp_path / "ours.sig")
        out.write_text("theirs")

    hook["before"] = swap
    rc, doc = run(out)
    assert rc == 2 and out.read_text() == "theirs", doc
    assert (tmp_path / "ours.sig").read_bytes() == b""
    # A pipe is no file of ours either, though the descriptor is the path's own.
    if hasattr(os, "mkfifo"):
        fifo = tmp_path / "fifo"
        os.mkfifo(fifo)
        fd = os.open(fifo, os.O_RDWR)         # both ends, so opening it does not block
        try:
            sig._discard(fd, str(fifo))
        finally:
            os.close(fd)
        assert fifo.exists()
    # and Ctrl-C part way is undone the same way, and still a Ctrl-C
    hook.clear()
    hook["raise"] = KeyboardInterrupt()
    out = tmp_path / "interrupted.sig"
    with pytest.raises(KeyboardInterrupt):
        sig.save(build([]), str(out))
    assert not out.exists()
    monkeypatch.undo()

    # A path that can be written is, and reads back, a bare name in the current
    # directory included.
    monkeypatch.setattr(sig, "build", build)
    monkeypatch.chdir(tmp_path)
    for out in (tmp_path / "ok.sig", "bare.sig"):
        rc, doc = run(out)
        assert rc == 0 and doc["ok"], doc
        assert sig.load(str(out)).by_body == {0x1234: "foo"}


def test_disasm_graph_is_the_lifters_block_graph():
    """`disasm --graph` of benchComputeChecksum: one edge for every successor of every
    block in the graph tier 3 builds, the blocks cover every instruction `disasm` lists
    exactly once, the loop's back edge and the two arms of its conditionals are there,
    and `--dot` is the same graph."""
    _needs_capstone()
    from jadart.branches import row_kinds
    from jadart.disasm import (load_instructions, named_ranges, disassemble_range,
                               annotate, build_pool_map, monomorphic_entry, cut_end,
                               va_of)
    from jadart.signatures import names_with_signatures
    from jadart.expr import tier3_graph
    g = _graph_json("disasm", CLEAN, "benchComputeChecksum", "--graph")
    (fn,) = g["functions"]
    image, fr, _h = load_instructions(CLEAN)
    (_nm, cr), = named_ranges(image, fr, "benchComputeChecksum")
    dis = disassemble_range(image, cr)
    pc_to_name, _ = names_with_signatures(image, fr, None)
    ann = annotate(dis, pc_to_name, build_pool_map(fr, image.arch),
                   kinds=row_kinds(image, dis))
    t3 = tier3_graph(ann, cut_end(cr, dis), monomorphic_entry(image, cr))
    want = sorted((va_of(image, a), va_of(image, s)) for a, b in t3.blocks.items()
                  for s in b.succ)
    assert sorted((e["from"], e["to"]) for e in fn["edges"]) == want
    assert len(fn["edges"]) == sum(len(b.succ) for b in t3.blocks.values())
    rows = [i["va"] for i in _graph_json("disasm", CLEAN,
                                          "benchComputeChecksum")["functions"][0][
                                              "instructions"]]
    covered = [a for b in fn["blocks"] for a in range(b["start"], b["end"], 4)]
    assert sorted(covered) == rows and len(set(covered)) == len(covered)
    assert sum(b["instructions"] for b in fn["blocks"]) == len(rows)
    kinds = {e["kind"] for e in fn["edges"]}
    assert {"taken", "fall", "jump"} <= kinds, kinds
    assert any(e["kind"] == "jump" and e["to"] < e["from"] for e in fn["edges"])
    assert fn["entry"] == fn["blocks"][0]["start"] == fn["va"]
    (title, nodes, edges), = _parse_dot(
        _graph_cli("disasm", CLEAN, "benchComputeChecksum", "--dot")[0])
    assert title == "benchComputeChecksum"
    assert set(nodes) == {f"0x{b['start']:x}" for b in fn["blocks"]}
    assert sorted((a, b, at["class"]) for a, b, at in edges) == sorted(
        (f"0x{e['from']:x}", f"0x{e['to']:x}", e["kind"]) for e in fn["edges"])
    text = _graph_cli("disasm", CLEAN, "benchComputeChecksum", "--graph")[0]
    assert f"{len(fn['blocks'])} blocks, {len(fn['edges'])} edges" in text


def test_a_barrier_s_call_into_the_wrappers_stub_is_known_by_where_it_lands():
    """The write barrier wrappers stub has an entry for each register and a name at
    the first alone, so most barriers call an address no note names: 50,363 of the
    74,785 in the nine binaries. `function_name_by_pc` hands the stub's range on
    beside the names, `signatures.merge` keeps it, `annotate` marks each call that
    lands inside the stub past its first entry, and the strip takes the mark for the
    stub's name. A call with no mark is one to a function and prints (#509)."""
    from jadart import disasm, signatures
    from jadart.expr import lift_function
    rows = [(0x1000, "mov", "x12, #7"), (0x1004, "tst", "x16, x28, lsr #32"),
            (0x1008, "b.eq", "#0x1010"), (0x100c, "bl", "#0x9020"),
            (0x1010, "stur", "x12, [x20, #0x17]"), (0x1014, "ret", "")]
    kinds = [(None, None)] * 6
    kinds[2], kinds[3] = ("cjump", 0x1010), ("call", 0x9020)
    names = disasm.Names({0x9000: "_iso_stub_WriteBarrierWrappersStub", 0x9100: "foo"})
    assert names.wrappers == (0, 0)

    def lift(names):
        ann = disasm.annotate(rows, names, None, kinds=kinds)
        return ann, [ln.strip() for ln in lift_function(ann)]
    ann, body = lift(names)
    assert not ann.barrier and "var t1 = sub_0x9020(...);" in body, body
    names.wrappers = (0x9000, 0x9100)
    ann, body = lift(names)
    assert ann.barrier == {0x100c} and ann[3][3] == "" and body == _KEPT_509, body
    # The range is open at both ends: its first entry has the name, and its end is
    # the next function's first row, named or not.
    del names[0x9100]
    for at in (0x9000, 0x9100):
        kinds[3] = ("call", at)
        assert not disasm.annotate(rows, names, None, kinds=kinds).barrier
    merged, _n = signatures.merge(names, {})
    assert merged.wrappers == (0x9000, 0x9100) and merged == names

    class Range:
        def __init__(self, pc_offset, size):
            self.pc_offset, self.size = pc_offset, size

    class Image:
        all_ranges = [Range(0x8000, 0x40), Range(0x9000, 0x100)]
        symbol_names = {0x9000: "_iso_stub_WriteBarrierWrappersStub", 0x8000: "foo"}
        code_ranges, data = {}, b""

    class Snapshot:
        names, functions, end_pos = {}, [], 0
    found = disasm.function_name_by_pc(Image(), Snapshot())
    assert found.wrappers == (0x9000, 0x9100) and found[0x8000] == "foo", found


def test_the_thread_offsets_go_from_the_image_to_the_strip():
    """`function_name_by_pc` hands on the Thread offsets of the image's release
    beside the names, `signatures.merge` keeps them and `annotate` puts them on the
    rows the strip reads. With no release, a release with no row, another target or
    no pointer model there are none, and nothing the table keys is cut (#509)."""
    from types import SimpleNamespace as NS
    from jadart import disasm, signatures, versions
    from jadart.vmstubs import THREAD_SLOTS, thread_slots
    epoch = next(e for e in versions._EPOCHS.values() if e.dart == "3.12.2")

    class Snapshot:
        names, functions, end_pos = {}, [], 0
    image = NS(all_ranges=[], symbol_names={}, code_ranges={}, data=b"", epoch=epoch,
               arch=NS(name="arm64", compressed=True))
    found = disasm.function_name_by_pc(image, Snapshot())
    got = found.thread_slots
    assert (got.so_nofpu, got.so_fpu, got.top) == (0x240, 0x248, 0x60), vars(got)
    assert got.mint[2] == epoch.cid_table.get("MintCid") == 61, got.mint
    assert got.mint_header(0x3d19c) and not got.mint_header(0x4d19c)
    merged, _n = signatures.merge(found, {})
    assert merged.thread_slots is got
    rows = [(0x1000, "ret", "")]
    assert disasm.annotate(rows, merged, None, kinds=[(None, None)]).thread_slots is got
    assert disasm.annotate(rows, {}, None, kinds=[(None, None)]).thread_slots is None
    image.arch = NS(name="arm64", compressed=False)
    assert thread_slots(image).so_nofpu == 0x238
    for arch in (NS(name="arm", compressed=True), NS(name="arm64", compressed=None)):
        image.arch = arch
        assert thread_slots(image) is None, arch
    image.arch = NS(name="arm64", compressed=True)
    for e in (None, NS(dart="1.0.0"), NS(dart=None)):
        image.epoch = e
        assert thread_slots(image) is None, e
    # Every release the profiles know has a row. Through 2.18 the class id is the upper
    # 16 bits of the header (raw_object.h:127-130 at 2.13.4, :169-172 at 2.18.6). From
    # 2.19 to 3.3 the header is not read.
    for e in versions.known_epochs():
        assert e.dart in THREAD_SLOTS, e.dart
        image.epoch = e
        slots = thread_slots(image)
        old = tuple(map(int, e.dart.split(".")[:2])) <= (2, 18)
        read = old or e.tag.packing == "objectheader"
        assert (slots.mint is not None) == read, e.dart
        if old:
            assert slots.mint == (16, 16, e.cid_table.get("MintCid")), e.dart


def test_a_load_off_pp_keeps_its_pool_note():
    """The other side of the load whose offset spells `x27`: one whose base is x27
    still names its slot, whatever its offset holds and whatever register it writes,
    and in signatures.normalise too, which read the pool the same way (it took
    `ldr x5, [x26, #0x270]` for a load of a native's slot and left the range out of
    every library as a thunk). A load whose index is a register names no slot."""
    from jadart.expr import lift_function
    from jadart.signatures import normalise
    for op, want in (("x0, [x27, #0x270]", '""'), ("x0, [x27, #0x27f8]", '"far"'),
                     ("w0, [x27, #0x278]", '"seven"'), ("x4, [x27, #0x60]", '"sixty"')):
        ann = _annotate_pp([("ldr", op), ("ret", "")])
        assert ann[0][3] == "  ; = " + want, (op, ann)
    ann = _annotate_pp([("ldr", "x0, [x27, #0x270]"), ("ret", "")])
    assert [ln.strip() for ln in lift_function(ann, _POOL_PP)] == ['return "";']
    assert not _annotate_pp([("ldr", "x0, [x27, x1, lsl #3]")])[0][3]

    def refs(rows, kinds=None):
        dis = [(4 * i, mn, op) for i, (mn, op) in enumerate(rows)]
        _b, pooled, _s, _c, thunk = normalise(dis, _POOL_PP, kinds or {})
        return [p.split(" |", 1)[1] for p in pooled if " |" in p], thunk
    assert refs([("ldr", "x4, [x27, #0x270]")]) == (['""'], False)
    assert refs([("ldr", "x4, [x26, #0x270]")]) == ([], False)
    assert refs([("ldr", "x27, [x26, #0x60]")]) == ([], False)
    assert refs([("add", "x1, x27, #8, lsl #12"), ("ldr", "x0, [x1, #0x270]")]) == (
        ['"farhi"'], False)
    thunk = [("ldr", "x5, [x26, #0x270]"), ("blr", "x30")]
    assert refs(thunk, {0x270: "native"}) == ([], False)
    assert refs([("ldr", "x5, [x27, #0x270]")], {0x270: "native"})[1]


# --- identifiers of an obfuscated build, from the references' witnesses ------------


def _votes(*sites):
    """found, as identifiers.votes() fills it, from (target name, kind, reference
    name, reference k, target range) rows."""
    found = {}
    for x, kind, y, k, j in sites:
        how = "operand" if kind == "class" else kind
        found.setdefault(x, {}).setdefault((kind, y), set()).add((k, j, how))
    return found


def test_an_identifier_needs_two_functions_that_agree_and_none_that_does_not():
    """The rule that decides what is printed. One witness is likely and not shown."""
    from jadart.identifiers import ARGUMENT, CLASS, decide
    names, dropped = decide(_votes(
        ("ab", CLASS, "Widget", 0, 10), ("ab", CLASS, "Widget", 0, 11),
        # one function, seen by two references: still one function
        ("cd", CLASS, "Element", 0, 20), ("cd", CLASS, "Element", 1, 20),
        # two functions agree and a third names another class
        ("ef", CLASS, "State", 0, 30), ("ef", CLASS, "State", 0, 31),
        ("ef", CLASS, "Key", 1, 32),
        ("gh", ARGUMENT, "child", 0, 40), ("gh", ARGUMENT, "child", 1, 41),
        # never renamed: nothing was recovered
        ("main", CLASS, "main", 0, 50), ("main", CLASS, "main", 0, 51),
    ))
    assert sorted(names) == ["ab", "gh"] and dropped == 1
    got = names["gh"]
    assert (got.recovered, got.kind, got.witnesses, got.references) == (
        "child", ARGUMENT, 2, 2)
    assert names["ab"].references == 1


def test_two_identifiers_recovered_as_one_name_are_both_dropped():
    """The obfuscator's map is one to one (precompiler.cc:3853 RenameImpl), so one of
    the two is wrong and nothing says which."""
    from jadart.identifiers import CLASS, decide
    names, dropped = decide(_votes(
        ("ab", CLASS, "Widget", 0, 1), ("ab", CLASS, "Widget", 0, 2),
        ("cd", CLASS, "Widget", 0, 3), ("cd", CLASS, "Widget", 0, 4),
        ("ef", CLASS, "Key", 0, 5), ("ef", CLASS, "Key", 0, 6)))
    assert sorted(names) == ["ef"] and dropped == 2


def test_a_reference_of_another_release_names_no_identifier():
    from jadart.identifiers import Reference, refusal
    ref = Reference(version="aa", flutter="3.44.4")
    assert refusal("aa", "3.44.4", ref) is None
    assert refusal("aa", "", ref) is None             # not known: Dart decides
    assert "another Dart release" in refusal("bb", "3.44.4", ref)
    assert "Flutter 3.44.4 and this app of 3.44.5" in refusal("aa", "3.44.5", ref)
    assert refusal("aa", "3.44.5", Reference(version="aa")) is None


def test_witness_lines_round_trip_and_a_bad_one_names_nothing(tmp_path):
    from jadart.identifiers import ARGUMENT, CLASS, Record, Reference, read_line
    from jadart.signatures import Library, load, save
    rec = Record((b"\x01" * 8, None, b"\x02" * 8),
                 ((0, CLASS, ("_State&A&B", "0a0b0c0d")),
                  (3, ARGUMENT, ("", "child", "key"))))
    lib = Library(by_body={3: "c"}, sources=[("ref.so", "3.12.2", 7)],
                  identifiers=[Reference(version="aa", flutter="3.44.4",
                                         records=[rec])])
    path = str(tmp_path / "a.sig")
    save(lib, path)
    back = load(path)
    assert back.by_body == {3: "c"}
    assert [(r.version, r.flutter, r.records) for r in back.identifiers] == [
        ("aa", "3.44.4", [rec])]
    # The lines start with `#`, so a file with them is one the format before read.
    text = open(path).read()
    assert text.startswith("# jadart-signatures-1\n") and "\n# id\t" in text
    refs = [Reference()]
    for bad in ("# id\tzz\t-\t-\t0=c:A:00",              # not a digest
                "# id\t-\t-\t" + "01" * 8 + "\t0=c:A",    # no layout
                "# id\t-\t-\t" + "01" * 8 + "\t0=a:a b",  # a space in a name
                "# id\t-\t-\t" + "01" * 8 + "\tx=c:A:00",
                "# id\t-\t-\t" + "01" * 8):               # no witness
        assert read_line(bad, refs) is False and refs[0].records == [], bad
    assert read_line("# id\t-\t-\t" + "01" * 8 + "\t0=c:A:00", []) is False


@pytest.fixture(scope="module")


def _clean_sig(tmp_path_factory):
    _needs_capstone()
    from jadart.signatures import build, save
    path = str(tmp_path_factory.mktemp("sig") / "clean.sig")
    save(build([CLEAN]), path)
    return path


def _symbols(*argv):
    import io
    import json
    from contextlib import redirect_stdout
    from jadart import cli
    buf = io.StringIO()
    with redirect_stdout(buf):
        assert cli.main(["symbols", "-j", "-n", "0", *argv]) == 0
    return json.loads(buf.getvalue())


def test_identifiers_of_the_obfuscated_build_are_recovered_and_marked(_clean_sig):
    """The clean build of the same source is the reference, so each recovered name can
    be checked: the two builds number their classes alike."""
    from jadart.disasm import load_instructions
    doc = _symbols(OBF, "--sigs", _clean_sig)
    found = doc["identifiers"]
    assert len(found) >= 100
    assert all(i["witnesses"] >= 2 and i["references"] == 1 and i["origin"] ==
               "identifier" and i["name"] != i["recovered"] for i in found)
    assert {i["kind"] for i in found} == {"class", "argument"}
    assert any("identifiers recovered from reference builds (1)" in n
               for n in doc["notes"])
    _i, clean, _h = load_instructions(CLEAN)
    _i, obf, _h = load_instructions(OBF)
    at = re.compile(r"@\d+")
    truth = {}
    by_cid = {cid: at.sub("", clean.strings.get(nr, ""))
              for _r, nr, cid, _s in clean.classes}
    for _r, nr, cid, _s in obf.classes:
        truth[at.sub("", obf.strings.get(nr, ""))] = by_cid.get(cid)
    classes = [i for i in found if i["kind"] == "class"]
    assert len(classes) >= 60
    wrong = [i for i in classes if truth.get(i["name"]) != i["recovered"]]
    assert wrong == []
    # Where a recovered identifier names a class of a function, the symbol shows it
    # with the mark, and nothing without --sigs has the mark.
    marked = [f for f in doc["functions"] if "~" in f.get("owner", "")]
    assert marked
    plain = _symbols(OBF)
    assert plain["identifiers"] == []
    assert not any("~" in f.get("owner", "") + f.get("name", "")
                   for f in plain["functions"])


def test_a_string_is_never_renamed_and_the_read_result_is_not_changed(_clean_sig):
    """A literal can have the letters of an identifier and is the same String object,
    so only the objects that carry a name get the recovered one."""
    from jadart.disasm import load_instructions
    from jadart.identifiers import FRESH
    from jadart.signatures import with_identifiers
    image, fr, hdr = load_instructions(OBF)
    before = (dict(fr.strings), list(fr.classes), list(fr.functions), dict(fr.arrays))
    out = with_identifiers(OBF, image, fr, hdr, _clean_sig)
    assert (fr.strings, fr.classes, fr.functions, fr.arrays) == before
    assert all(out.strings[r] == s for r, s in fr.strings.items())
    fresh = [r for r in out.strings if r >= FRESH]
    assert fresh and all("~" in out.strings[r] for r in fresh)
    assert not any(r >= FRESH for r in fr.strings)
    swapped = [(a, b) for a, b in zip(fr.classes, out.classes) if a != b]
    assert swapped and all(a[0] == b[0] and a[2:] == b[2:] and b[1] >= FRESH
                           for a, b in swapped)


def test_no_identifier_from_a_reference_of_another_release_unless_forced(
        _clean_sig, tmp_path):
    other = str(tmp_path / "other.sig")
    text = open(_clean_sig).read()
    build = re.search(r"^# build\t([0-9a-f]+)\t", text, re.M)
    assert build, "the reference states its version hash"
    with open(other, "w") as f:
        f.write(text.replace(build.group(0), "# build\t" + "0" * 32 + "\t", 1))
    doc = _symbols(OBF, "--sigs", other)
    assert doc["identifiers"] == []
    assert any("reference builds (1) named no identifier because of their release "
               "(it is of another Dart release); --sigs-any-release uses them" in n
               for n in doc["notes"])
    assert not any("~" in f.get("owner", "") for f in doc["functions"])
    forced = _symbols(OBF, "--sigs", other, "--sigs-any-release")
    assert len(forced["identifiers"]) >= 100


def test_a_build_with_its_names_gets_no_identifier_and_gives_the_witnesses(_clean_sig):
    """The feature is for a build the obfuscator ran on. On any other the names are the
    binary's own, and an obfuscated build is no reference."""
    from jadart.identifiers import reference
    from jadart.diff import Side
    doc = _symbols(CLEAN, "--sigs", _clean_sig)
    assert doc["identifiers"] == []
    assert not any("~" in f.get("owner", "") for f in doc["functions"])
    assert reference(Side(OBF)).records == []


def test_the_obfuscator_is_proven_by_a_renamed_url_of_a_library_or_a_script():
    """One test of obfuscation for diff, info and --sigs. A program whose only library
    holds an entry point pragma keeps every library url from Dart 2.17 on, and was read
    as a build with names: `--sigs` then recovered nothing and said nothing. Its
    scripts are renamed all the same."""
    import copy
    from types import SimpleNamespace
    from jadart import engine
    from jadart.diff import Side
    from jadart.disasm import load_instructions
    from jadart.fillwalk import obfuscated
    from jadart.source import open_source
    root = os.path.join(os.path.dirname(__file__), "fixtures")
    for name, ran in (("clean", False), ("clean-x64", False), ("obf", True),
                      ("obf-x64", True)):
        (path,) = [os.path.join(d, "libapp.so")
                   for d, _dirs, files in os.walk(os.path.join(root, name))
                   if "libapp.so" in files]
        loaded = load_instructions(path)
        assert obfuscated(loaded[1]) is ran, name
        # `info` reads without the vm snapshot and has to say the same
        assert engine.obfuscated(open_source(path)) is ran, name
    image, fr, hdr = load_instructions(OBF)
    kept = copy.copy(fr)
    kept.library_urls = {ref: u if ":" in u else "package:app/" + u + ".dart"
                         for ref, u in fr.library_urls.items()}
    assert all(":" in u for u in kept.library_urls.values() if u)
    assert obfuscated(kept) is True
    assert Side(OBF, loaded=(image, kept, hdr)).obfuscated is True

    def build(libraries, scripts):
        return SimpleNamespace(library_urls=dict(enumerate(libraries)),
                               script_urls=dict(enumerate(scripts)))
    named = ["dart:core", "package:a/b.dart", "file:///x/ui.dart", "", "dart._internal"]
    assert obfuscated(build(named, ["dart:core/uri.dart", "package:a/b.dart"])) is False
    assert obfuscated(build(named, [])) is False
    assert obfuscated(build(named, ["dart:core", "XW"])) is True
    assert obfuscated(build(named + ["Bgd"], [])) is True
    # not a renamed word: a library with no url is listed under its dotted name
    assert obfuscated(build(["dart.io", "a b", "x-y", "_ab"], ["dart._vm"])) is False


def test_a_build_that_kept_its_library_urls_still_gets_its_identifiers(_clean_sig):
    import copy
    from jadart import identifiers
    from jadart.disasm import load_instructions
    from jadart.signatures import load
    image, fr, hdr = load_instructions(OBF)
    kept = copy.copy(fr)
    kept.library_urls = {ref: u if ":" in u else "package:app/" + u + ".dart"
                         for ref, u in fr.library_urls.items()}
    out = identifiers.apply(OBF, image, kept, hdr, load(_clean_sig).identifiers)
    assert len(out.recovered.names) >= 100 and out.recovered.skipped == ""


def test_a_build_with_names_is_told_that_no_identifier_was_looked_for(_clean_sig):
    import io
    from contextlib import redirect_stdout
    from jadart import cli
    said = ("no identifier was looked for: the obfuscator did not run on this build, "
            "so its names are its own")
    doc = _symbols(CLEAN, "--sigs", _clean_sig)
    assert doc["identifiers"] == [] and doc["identifiers_skipped"] == said
    assert any(said in n for n in doc["notes"])
    buf = io.StringIO()
    with redirect_stdout(buf):
        assert cli.main(["symbols", CLEAN, "--sigs", _clean_sig, "--identifiers"]) == 0
    assert "// " + said in buf.getvalue()
    assert _symbols(OBF, "--sigs", _clean_sig)["identifiers_skipped"] is None
    assert _symbols(CLEAN)["identifiers_skipped"] is None


def _run(*argv):
    import io
    from contextlib import redirect_stderr, redirect_stdout
    from jadart import cli
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main(list(argv))
    return code, out.getvalue(), err.getvalue()


def test_a_recovered_name_is_asked_for_as_printed_unmarked_or_as_the_binary_has_it():
    from types import SimpleNamespace
    from jadart.identifiers import Identifier, Recovered, spellings
    found = Recovered(names={
        "Xy": Identifier("Xy", "State", "class", 3, 1),
        "_kb": Identifier("_kb", "_Completer", "class", 2, 1),
        "ha": Identifier("ha", "alignment", "argument", 2, 1)})
    fr = SimpleNamespace(recovered=found)
    assert spellings(fr, "State~") == ["State~"]
    assert spellings(fr, "State") == ["State", "State~"]
    assert spellings(fr, "Xy") == ["Xy", "State~"]
    assert spellings(fr, "Xy.build") == ["Xy.build", "State~.build"]
    assert spellings(fr, "State.build")[-1] == "State~.build"
    assert spellings(fr, "_kb@123.complete")[-1] == "_Completer~@123.complete"
    assert spellings(fr, "_Completer.complete")[-1] == "_Completer~.complete"
    # one part as the binary has it and one recovered and unmarked
    assert "State~.alignment~" in spellings(fr, "Xy.alignment")
    # not a part of a longer name, and an address is left alone
    assert spellings(fr, "StateMachine") == ["StateMachine"]
    assert spellings(fr, "0x1eebac") == ["0x1eebac"]
    # a build with nothing recovered: the name as typed, nothing else
    assert spellings(SimpleNamespace(), "Xy") == ["Xy"]
    assert spellings(SimpleNamespace(recovered=Recovered()), "State") == ["State"]


def test_every_command_prints_and_finds_a_recovered_class_the_same_way(_clean_sig):
    """`decompile --sigs` printed a class under the name the obfuscator gave it and
    did not find it under the recovered one, `classes` took no `--sigs`, and no
    command found `State` for `State~` or took the obfuscated name back."""
    import json
    doc = _symbols(OBF, "--sigs", _clean_sig)
    classes = {i["name"]: i["recovered"] for i in doc["identifiers"]
               if i["kind"] == "class"}
    assert len(classes) >= 100
    # a recovered class with a method of its own that has code
    back = {v + "~": k for k, v in classes.items()}
    owned = {}
    for f in doc["functions"]:
        # an obfuscated build keeps the record of few functions: one that it kept
        if (f.get("owner") in back and f.get("origin") == "snapshot"
                and f.get("kind") in ("RegularFunction", "GetterFunction")):
            owned.setdefault(f["owner"], f["name"])
    marked, method = sorted(owned.items())[0]
    plain, obf = marked[:-1], back[marked]

    texts = []
    for asked in (marked, plain, obf):
        code, out, err = _run("decompile", OBF, asked, "-t", "2", "--sigs", _clean_sig)
        assert code == 0, (asked, err)
        assert f"\nclass {marked}" in out, asked
        texts.append(out)
    assert texts[0] == texts[1] == texts[2]
    code, out, _err = _run("decompile", OBF, plain, "-t", "2", "-j", "--sigs",
                           _clean_sig)
    assert code == 0 and json.loads(out)["ok"] is True
    # without the reference the obfuscated name is the only one there is
    assert _run("decompile", OBF, obf, "-t", "1")[0] == 0
    assert _run("decompile", OBF, marked, "-t", "1")[0] != 0

    for command in (("disasm", OBF), ("lift", OBF), ("xrefs", OBF, "function")):
        seen = []
        for cls in (marked, plain, obf):
            code, out, err = _run(*command, f"{cls}.{method}", "--sigs", _clean_sig)
            assert code == 0, (command, cls, err)
            seen.append(out)
        assert seen[0] == seen[1] == seen[2], command

    code, out, _err = _run("classes", OBF, "--sigs", _clean_sig, "-f", marked)
    assert code == 0 and f"class {marked}" in out and "identifiers recovered" in out
    for asked in (plain, obf):
        again = _run("classes", OBF, "--sigs", _clean_sig, "-f", asked)
        assert again[0] == 0 and f"class {marked}" in again[1], asked
    code, out, _err = _run("classes", OBF, "-j", "--sigs", _clean_sig, "-f", marked)
    assert marked in {k["name"] for k in json.loads(out)["classes"]}
    # a build with names is asked as before
    assert _run("classes", CLEAN, "--sigs", _clean_sig, "-f", "MyApp")[0] == 0


def test_two_classes_recovered_as_one_name_are_listed_and_none_is_chosen(
        _clean_sig, monkeypatch):
    import json
    program = sys.modules["jadart.program"]
    real = program.classes_named

    def two(prog, class_name, fr=None):
        got = real(prog, class_name, fr)
        if got and got[0].name.endswith("~"):
            from dataclasses import replace
            return [got[0], replace(got[0], ref=got[0].ref + 1, library="Bgd")]
        return got
    doc = _symbols(OBF, "--sigs", _clean_sig)
    name = next(i["recovered"] for i in doc["identifiers"] if i["kind"] == "class")
    monkeypatch.setattr(program, "classes_named", two)
    code, out, err = _run("decompile", OBF, name, "-t", "2", "--sigs", _clean_sig)
    assert code != 0 and "class " not in out
    assert f"is the recovered name of 2 classes, and none is chosen: {name}~ in " in err
    assert f"{name}~ in Bgd" in err
    code, out, _err = _run("decompile", OBF, name, "-t", "2", "-j", "--sigs",
                           _clean_sig)
    got = json.loads(out)
    assert code != 0 and got["ok"] is False and len(got["matches"]) == 2
    assert got["lines"] == []
    assert len(got["libraries"]) == 2 and "Bgd" in got["libraries"]
    # the way out is the one two classes of one name have on any build: the library
    code, out, err = _run("decompile", OBF, name, "-t", "2", "--sigs", _clean_sig,
                          "-l", "Bgd")
    assert code == 0 and f"\nclass {name}~" in out, err
