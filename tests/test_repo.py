"""The repository as a whole: exit codes, the version, the public API, imports."""
import os
import re
import sys
import unittest

import jadart

from helpers import CLEAN, ROOT, _capstone_available, _skip


def test_the_lifted_output_does_not_depend_on_the_hash_seed():
    # Python randomises string hashing per process, so iterating a SET of register names
    # is a different order in every run. The lifter invalidates a set of registers after a
    # loop, and that write inserts into the register map, whose insertion order decides
    # the order temporaries are minted in: two runs over the same binary numbered the same
    # variables differently and `bench.py --digest`, which exists to compare checkouts for
    # equivalence, could not tell a real change from a reshuffle. Two subprocesses, because
    # the seed is fixed for the life of one.
    if not _capstone_available():
        _skip("  SKIP test_the_lifted_output_does_not_depend_on_the_hash_seed")
    import subprocess
    prog = (
        "import hashlib,sys;"
        "sys.path.insert(0, %r);" % os.path.join(os.path.dirname(__file__), "..") +
        "from jadart.disasm import load_instructions, disassemble_range, annotate,"
        " build_pool_map, function_name_by_pc;"
        "from jadart.expr import lift_function, make_arity_resolver;"
        "from jadart.branches import row_kinds;"
        "image, fr, hdr = load_instructions(%r);" % CLEAN +
        "p2n = function_name_by_pc(image, fr); pm = build_pool_map(fr);"
        "ar = make_arity_resolver(image); h = hashlib.sha256();"
        "[h.update(('\\n'.join(lift_function(annotate(d, p2n, pm, kinds=row_kinds(image, d)),"
        " pm, arity=ar))).encode())"
        " for d in (disassemble_range(image, cr) for cr in list(image.all_ranges)[::5]) if d];"
        "print(h.hexdigest())")
    digests = set()
    for seed in ("1", "424242"):
        env = dict(os.environ, PYTHONHASHSEED=seed)
        out = subprocess.run([sys.executable, "-c", prog], env=env,
                             capture_output=True, text=True)
        assert out.returncode == 0, out.stderr[-2000:]
        digests.add(out.stdout.strip())
    assert len(digests) == 1, f"the lift is not reproducible: {digests}"


def test_documented_exit_codes_are_the_ones_the_cli_returns():
    # The skill told agents a failure exits 2, but a miss exits 1, so an agent branching
    # on 2 read a miss as success. The skill, the README and `--help` carry one sentence,
    # and what it names for success, a miss, bad input and a bug must be what main()
    # returns.
    import contextlib
    import io
    import re
    import jadart.snapshot as snapshot
    from jadart import cli

    def sentence(text):
        flat = " ".join(text.split())
        m = re.search(r"Exit code is `0` on success.*?when interrupted\.", flat)
        assert m, "no exit-code sentence"
        return m.group(0)

    root = os.path.join(os.path.dirname(__file__), "..")
    docs = {name: open(os.path.join(root, name), encoding="utf-8").read()
            for name in ("README.md", "skills/flutter-reverse-engineering/SKILL.md")}
    docs["--help"] = cli._EXAMPLES
    said = {name: sentence(text) for name, text in docs.items()}
    assert len(set(said.values())) == 1, said
    text = said["README.md"]
    codes = {int(c): text.find(f"`{c}`") for c in re.findall(r"`(\d+)`", text)}
    assert sorted(codes) == [0, 1, 2, 3, 130], text

    def meaning(code):
        nxt = [p for p in codes.values() if p > codes[code]]
        return text[codes[code]:min(nxt) if nxt else len(text)]

    assert "success" in meaning(cli.EXIT_OK)
    assert "nothing in the binary matched" in meaning(cli.EXIT_MISS)
    assert "will not parse" in meaning(cli.EXIT_USAGE)
    assert "bug" in meaning(cli.EXIT_INTERNAL)
    assert "interrupted" in meaning(130)

    def run(argv):
        with contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()):
            return cli.main(argv)

    assert run(["info", CLEAN]) == 0
    assert run(["lift", CLEAN, "no_such_symbol_anywhere"]) == 1
    assert run(["info", __file__]) == 2               # a .py file is not a snapshot
    real = snapshot.parse_libapp_with_anchor

    def broken(*a, **k):
        raise RuntimeError("planted")
    snapshot.parse_libapp_with_anchor = broken
    try:
        assert run(["info", CLEAN]) == 3
    finally:
        snapshot.parse_libapp_with_anchor = real


def test_every_public_entry_point_raises_only_jadart_errors():
    """The one promise the package docstring makes: `except jadart.JadartError` is enough.

    It was not. A missing path raised FileNotFoundError from os.stat, a file that was not
    a Flutter binary raised a bare ValueError or a KeyError from deep in the container
    reader, and none of those are named by any documented except clause, so a batch scan
    over a directory of APKs died on the first bad file however carefully it was written.
    """
    import tempfile
    bad = []
    with tempfile.NamedTemporaryFile(suffix=".so", delete=False) as f:
        f.write(b"\x7fELF" + b"\x00" * 200)
        elf_path = f.name
    outdir = tempfile.mkdtemp()
    cases = [
        ("header", lambda p: jadart.header(p)),
        ("program", lambda p: jadart.program(p)),
        ("verify", lambda p: jadart.verify(p)),
        ("strings", lambda p: jadart.strings(p)),
        ("constants", lambda p: jadart.constants(p)),
        ("decompile", lambda p: jadart.decompile(p, "Foo")),
        ("export", lambda p: jadart.export(p, outdir)),
    ]
    try:
        for label, fn in cases:
            for what, path in (("missing path", "/nonexistent/nope.so"),
                               ("not a Flutter binary", elf_path)):
                try:
                    fn(path)
                except jadart.JadartError:
                    pass
                except Exception as exc:            # noqa: BLE001 - that IS the assertion
                    bad.append(f"{label}({what}) raised {type(exc).__name__}")
    finally:
        os.unlink(elf_path)
    assert not bad, "these escape `except jadart.JadartError`: " + "; ".join(bad)


def test_the_version_is_declared_once_and_the_changelog_agrees():
    # One source of truth for the number, and a record of what it means. pyproject reads
    # __version__ dynamically so those two cannot drift; the CHANGELOG is hand-written and
    # can, which is exactly how a release goes out describing the one before it.
    import jadart
    import re as _re
    v = jadart.__version__
    assert _re.fullmatch(r"\d+\.\d+\.\d+", v), v

    pyproject = open(os.path.join(os.path.dirname(__file__), "..", "pyproject.toml")).read()
    assert 'version = { attr = "jadart.__version__" }' in pyproject, (
        "the version must stay dynamic; two literals drift and the first person to notice "
        "is whoever files a bug against the wrong release")
    # The project page links back to the repository, the issue tracker and the changelog.
    # A URL that 404s is worse than no metadata, so every one of them names the real repo.
    live = [ln for ln in pyproject.splitlines() if not ln.lstrip().startswith("#")]
    assert "[project.urls]" in live, live
    for ln in live:
        if "github.com" in ln:
            assert "github.com/IR0NBYTE/Jadart" in ln, ln

    changelog = open(os.path.join(ROOT, "CHANGELOG.md")).read()
    assert changelog.startswith("# Changelog"), changelog[:80]
    first = _re.search(r"^## (\d+\.\d+\.\d+)", changelog, _re.M)
    assert first, "the changelog has no released version heading"
    assert first.group(1) == v, (
        f"__version__ is {v} and the newest CHANGELOG entry is {first.group(1)}")

    # `--version` is the one thing a user runs to answer "which build is this?", and CI
    # runs it from outside the source tree, so it has to carry the real number.
    import io
    import contextlib
    from jadart import cli
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        try:
            cli.main(["--version"])
        except SystemExit:
            pass
    assert v in buf.getvalue(), buf.getvalue()


def test_library_api_is_usable_without_the_cli():
    # The CLI is one caller and the library is the other. Frida-shaped expectation: people
    # import this far more than they run it, so the surface has to be real and documented.
    import jadart

    for name in ("header", "program", "verify", "export", "decompile", "strings",
                 "selectors"):
        assert name in jadart.__all__ and callable(getattr(jadart, name))

    # the typed failures are part of the surface: catch those, do not match on messages
    for exc in ("UnknownEpoch", "UnsupportedTarget", "InputError", "MissingDisassembler"):
        assert issubclass(getattr(jadart, exc), Exception), exc

    hdr = jadart.header(CLEAN)["isolate"]
    assert hdr.epoch.dart and hdr.arch.word_size == 8
    prog = jadart.program(CLEAN)
    assert any(k.name == "BenchAccount" for k in prog.classes)
    assert jadart.verify(CLEAN).supported


def test_every_lift_call_site_passes_the_target():
    """A forgotten `arch=` disables the Tier 3 gate silently, and silence is the problem.

    `lift_function` defaults to the arm64 assumption every caller had before the parameter
    existed, so a call site that omits it does not fail, it lifts arm32 through arm64's
    register roles and prints confident nonsense. That is not hypothetical: semdiff was
    written before the parameter, kept lifting arm32, and went from cleanly skipping 13
    binaries to reporting 5 failed source checks on each of them. It was caught because
    those checks had ground truth. A call site without ground truth would just be wrong.

    So the invariant is checked where it can be checked cheaply: at every call site.
    """
    import glob
    root = os.path.join(os.path.dirname(__file__), "..")
    missing = []
    for path in glob.glob(os.path.join(root, "*/*.py")):
        if os.path.basename(os.path.dirname(path)) == "tests":
            continue
        src = open(path).read()
        for m in re.finditer(r"\blift_function\(", src):
            if src[:m.start()].rstrip().endswith("def"):
                continue                               # the definition itself
            depth, i = 0, m.end() - 1
            while i < len(src):                        # the matching close paren
                depth += (src[i] == "(") - (src[i] == ")")
                if depth == 0:
                    break
                i += 1
            if "arch=" not in src[m.end():i]:
                line = src[:m.start()].count("\n") + 1
                missing.append(f"{os.path.relpath(path, root)}:{line}")
            # ...and the monomorphic entry, or the tools print the generic note where
            # `lift` prints the one the snapshot proves, and measure another output (#266)
            if "mono=" not in src[m.end():i]:
                line = src[:m.start()].count("\n") + 1
                missing.append(f"{os.path.relpath(path, root)}:{line} (mono=)")
    assert not missing, "lift_function called without arch=: " + ", ".join(missing)


def test_the_skill_file_names_only_commands_that_exist():
    """SKILL.md tells an agent which command answers which question. An agent follows it
    literally, so a name that has drifted is worse than no file at all: it sends the reader
    somewhere that does not exist and the failure looks like the tool being broken.

    The same drift already happened to the prose in this repo, where the README claimed
    both "fifteen epochs" and "one supported epoch today". Documentation that is not
    checked goes stale; this is the check."""
    import os
    import re as _re

    root = os.path.join(os.path.dirname(__file__), "..")
    skill = os.path.join(root, "skills", "flutter-reverse-engineering", "SKILL.md")
    if not os.path.exists(skill):
        _skip("  SKIP test_the_skill_file_names_only_commands_that_exist (no SKILL.md)")
    text = open(skill).read()

    # The frontmatter is what makes the file loadable at all: an agent runtime reads
    # `name` and `description` to decide whether the skill applies, and the directory has
    # to be named for the skill or it will not be found. A file with drifted frontmatter
    # is not a skill, it is a markdown document nobody will ever see.
    assert text.startswith("---\n"), "SKILL.md must open with YAML frontmatter"
    fm = text.split("---", 2)[1]
    name = _re.search(r"^name:\s*(\S+)\s*$", fm, _re.M)
    desc = _re.search(r"^description:\s*(\S.*)$", fm, _re.M)
    assert name, "frontmatter has no `name:`"
    assert desc, "frontmatter has no `description:`"
    assert name.group(1) == os.path.basename(os.path.dirname(skill)), (
        f"skill is named {name.group(1)!r} but sits in "
        f"{os.path.basename(os.path.dirname(skill))!r}; the two have to match")
    assert len(desc.group(1)) > 60, (
        "the description is what a runtime matches on; one line of detail is the "
        "difference between the skill firing and never being offered")

    from jadart.cli import build_parser
    parser = build_parser()
    known = set()
    for action in parser._actions:
        if hasattr(action, "choices") and action.choices:
            known |= {c for c in action.choices}
    assert known, "could not read the command list off the parser"

    named = set(_re.findall(r"`jadart (\w+)", text)) | set(
        _re.findall(r"^jadart (\w+)", text, _re.M))
    named -= {"install"}
    assert named, "SKILL.md names no commands, so it cannot be routing anything"
    unknown = sorted(named - known)
    assert not unknown, (
        f"SKILL.md sends an agent to commands that do not exist: {unknown}. "
        f"Known commands: {sorted(known)}")


def test_fencecheck_tracked_covers_the_docs_check_sh_names():
    """check.sh runs `fencecheck.py --tracked`, so the files it reads are the ones #39
    asks for: README, CONTRIBUTING, CHANGELOG, the docs and the skill file."""
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    from fencecheck import tracked
    import shutil
    root = os.path.join(os.path.dirname(__file__), "..")
    with open(os.path.join(root, "check.sh")) as f:
        step = r'^step "[^"]*" "\$PY" tools/fencecheck\.py --tracked$'
        assert re.search(step, f.read(), re.M), "check.sh no longer runs the fence check"
    if not os.path.exists(os.path.join(root, ".git")) or shutil.which("git") is None:
        _skip("  SKIP test_fencecheck_tracked_covers_the_docs_check_sh_names "
              "(not a git checkout, or no git)")
    listed = {os.path.relpath(p, root) for p in tracked()}
    assert {"skills/flutter-reverse-engineering/SKILL.md", "docs/usage.md", "README.md",
            "CONTRIBUTING.md", "CHANGELOG.md"} <= listed, sorted(listed)


def test_measure_readme_block_needs_the_markers_and_forgives_trailing_space():
    # The speed table of docs/performance.md is checked against the baseline by measure.py
    # --check on the fast path of check.sh, so what counts as a disagreement is pinned: no
    # markers is one, a changed row is one, a trailing space on a line is not.
    import tempfile
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    import bench
    import measure
    if not os.path.exists(bench.BASELINE):
        raise unittest.SkipTest("no committed baseline")
    block = measure.perf_block()
    assert block.startswith("| workload |")
    with tempfile.TemporaryDirectory() as d:
        readme = os.path.join(d, "README.md")
        with open(readme, "w") as f:
            f.write("# x\n\nno block here\n")
        assert "no <!-- bench:start -->" in measure.check_perf_block(readme)[0]
        with open(readme, "w") as f:
            f.write("# x\n\n<!-- bench:start -->\n" + block.replace("\n", "  \n", 1)
                    + "\n<!-- bench:end -->\n")
        assert measure.check_perf_block(readme) == []
        with open(readme, "w") as f:
            f.write("# x\n\n<!-- bench:start -->\n" + block + "\n| `fake` | x | 1.00 s | 1 MB |"
                    + "\n<!-- bench:end -->\n")
        assert "disagrees" in measure.check_perf_block(readme)[0]


def test_info_does_not_import_the_disassembler():
    """`info` reports the anchor without importing capstone.

    Reading the anchor through disasm.py pulled capstone in, which costs about 8 MB of RSS
    and took `info` from 26 MB to 34 MB and 0.04s to 0.06s, over the benchmark's limits.
    The command exists to be fast and small, and it does not disassemble anything."""
    import subprocess
    code = (
        "import sys, resource; sys.path.insert(0, '.');\n"
        "from jadart import cli;\n"
        "rc = cli.main(['info', %r]);\n"
        "print('capstone' in sys.modules, 'jadart.disasm' in sys.modules)" % CLEAN
    )
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                       cwd=os.path.join(ROOT))
    assert r.returncode == 0, r.stderr
    last = r.stdout.strip().splitlines()[-1]
    assert last == "False False", f"info imported the disassembler: {last}\n{r.stdout}"
    assert "_kDartIsolateSnapshotInstructions" in r.stdout


def test_no_module_needs_python_3_10_to_import():
    """The package claims Python 3.9. `int | None` in an annotation is evaluated when its
    class or function is defined, and 3.9 cannot evaluate it, unless the module defers
    annotations with `from __future__ import annotations`. #59 put `va: int | None` in
    callgraph.py, which had no such import, and every command that builds the call graph
    exited 3 on 3.9 while the suite here, on a newer Python, passed. This reads the source, so it
    fails on any Python. feature_version also refuses newer syntax such as `match`."""
    import ast
    import glob
    root = os.path.join(os.path.dirname(__file__), "..")
    bad = []
    for path in sorted(glob.glob(os.path.join(root, "jadart", "*.py"))
                       + glob.glob(os.path.join(root, "tools", "*.py"))):
        tree = ast.parse(open(path, encoding="utf-8").read(), feature_version=(3, 9))
        deferred = any(isinstance(n, ast.ImportFrom) and n.module == "__future__"
                       and any(a.name == "annotations" for a in n.names)
                       for n in tree.body)
        if deferred:
            continue
        nodes = list(ast.walk(tree))
        notes = [n.annotation for n in nodes if isinstance(n, (ast.AnnAssign, ast.arg))]
        notes += [n.returns for n in nodes
                  if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
        for note in notes:
            if note is not None and any(isinstance(x, ast.BinOp)
                                        and isinstance(x.op, ast.BitOr)
                                        for x in ast.walk(note)):
                bad.append(f"{os.path.basename(path)}:{note.lineno}")
    assert not bad, f"PEP 604 annotations without the __future__ import: {bad}"
