"""The repository as a whole: exit codes, the version, the public API, imports."""
import collections
import os
import re
import sys
import tempfile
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


def _skills(root):
    """Every skill directory: a folder under skills/ that holds a SKILL.md."""
    import glob
    return sorted(os.path.dirname(p)
                  for p in glob.glob(os.path.join(root, "skills", "*", "SKILL.md")))


def _markdown_under(skill_dir):
    """SKILL.md and every reference markdown file of one skill."""
    import glob
    return sorted(glob.glob(os.path.join(skill_dir, "**", "*.md"), recursive=True))


def _parser_commands_and_options():
    """The subcommand names and every option string the CLI parser defines."""
    from jadart.cli import build_parser
    parser = build_parser()
    commands, options = set(), set()
    for action in parser._actions:
        options |= set(action.option_strings)
        choices = getattr(action, "choices", None)
        if isinstance(choices, dict):                       # the subparsers action
            for name, sub in choices.items():
                commands.add(name)
                for sub_action in getattr(sub, "_actions", []):
                    options |= set(sub_action.option_strings)
    return commands, options


def _jadart_flags(text):
    """Flags written as arguments to `jadart` in TEXT.

    Only tokens on a line (or a pipeline segment) that invokes `jadart` count, so the
    `-U`/`-l` of a `frida` example or the `-Tsvg` of a `dot` pipe are not mistaken for a
    jadart flag. A dash must follow a non-word, non-dash character, so a mid-word hyphen
    ("byte-exact") is never read as a flag. `jadart` has to appear as a command word
    (followed by a space), so the path `~/.jadart/app.sock` in a `mkdir` line is not read
    as an invocation."""
    flags = set()
    for line in text.splitlines():
        for segment in line.split("|"):
            if not re.search(r"(?:^|[\s`$(])jadart\s", segment):
                continue
            flags |= set(re.findall(r"(?<![\w-])(--?[A-Za-z][A-Za-z0-9-]*)", segment))
    return flags


def test_every_skill_has_valid_frontmatter_and_names_only_real_commands():
    """Each skill routes an agent to commands and flags, and an agent follows it
    literally, so a name or flag that has drifted is worse than no file: it sends the
    reader somewhere that does not exist and the failure looks like the tool being broken.
    This generalises over every skill under skills/*/SKILL.md and every reference file
    beside it, commands and flags alike.

    The same drift already happened to the prose in this repo, where the README claimed
    both "fifteen epochs" and "one supported epoch today". Documentation that is not
    checked goes stale; this is the check."""
    root = os.path.join(os.path.dirname(__file__), "..")
    skills = _skills(root)
    assert skills, "no skills found under skills/*/SKILL.md"
    commands, options = _parser_commands_and_options()
    assert commands and options, "could not read the command list off the parser"

    for skill_dir in skills:
        folder = os.path.basename(skill_dir)
        text = open(os.path.join(skill_dir, "SKILL.md"), encoding="utf-8").read()
        # The frontmatter makes the file loadable: a runtime reads `name` and
        # `description` to decide whether the skill applies, and the directory has to be
        # named for the skill or it will not be found.
        assert text.startswith("---\n"), f"{folder}/SKILL.md must open with frontmatter"
        fm = text.split("---", 2)[1]
        name = re.search(r"^name:\s*(\S+)\s*$", fm, re.M)
        desc = re.search(r"^description:\s*(\S.*)$", fm, re.M)
        assert name, f"{folder}: frontmatter has no `name:`"
        assert desc, f"{folder}: frontmatter has no `description:`"
        assert name.group(1) == folder, (
            f"skill is named {name.group(1)!r} but sits in {folder!r}; they must match")
        assert len(desc.group(1)) > 60, (
            f"{folder}: the description is what a runtime matches on; one line of detail "
            "is the difference between the skill firing and never being offered")

        named, used_flags = set(), set()
        for md in _markdown_under(skill_dir):
            body = open(md, encoding="utf-8").read()
            named |= set(re.findall(r"`jadart (\w+)", body)) | set(
                re.findall(r"^jadart (\w+)", body, re.M))
            used_flags |= _jadart_flags(body)
        named -= {"install"}
        assert named, f"{folder} names no commands, so it cannot be routing anything"
        unknown_cmds = sorted(named - commands)
        assert not unknown_cmds, (
            f"{folder} sends an agent to commands that do not exist: {unknown_cmds}. "
            f"Known: {sorted(commands)}")
        unknown_flags = sorted(used_flags - options)
        assert not unknown_flags, (
            f"{folder} names jadart flags that do not exist: {unknown_flags}. "
            f"Known: {sorted(options)}")


def test_every_relative_link_in_a_skill_resolves():
    """A skill that links to a reference file or a doc is only as good as the link: a
    broken relative link strands the reader mid-analysis, so every one has to point at a
    file that exists."""
    root = os.path.join(os.path.dirname(__file__), "..")
    broken = []
    for skill_dir in _skills(root):
        for md in _markdown_under(skill_dir):
            here = os.path.dirname(md)
            body = open(md, encoding="utf-8").read()
            for m in re.finditer(r"\[[^\]]+\]\(([^)]+)\)", body):
                target = m.group(1)
                if target.startswith(("http://", "https://", "mailto:", "#")):
                    continue
                path = target.split("#", 1)[0]
                if not os.path.exists(os.path.normpath(os.path.join(here, path))):
                    broken.append(f"{os.path.relpath(md, root)} -> {target}")
    assert not broken, "relative links that do not resolve: " + "; ".join(broken)


def _skill_examples():
    """(file, command, the lines shown under it) for each `$ jadart` example of the
    skills, with the `F=...` a file sets filled in."""
    for skill_dir in _skills(ROOT):
        for md in _markdown_under(skill_dir):
            text = open(md, encoding="utf-8").read()
            names = dict(re.findall(r"^([A-Z])=(\S+)$", text, re.M))
            for block in re.findall(r"^```\w*\n(.*?)^```", text, re.M | re.S):
                for part in re.split(r"^(?=\$ )", block, flags=re.M):
                    if part.startswith("$ jadart "):
                        cmd, _nl, shown = part.partition("\n")
                        cmd = re.sub(r"\$([A-Z])\b", lambda m: names[m[1]],
                                     cmd[len("$ jadart "):])
                        yield os.path.basename(md), cmd, shown


def test_every_example_of_a_skill_prints_what_it_shows():
    """An agent reads an example as what the tool prints, and quotes it. So each
    `$ jadart` example runs on the committed fixtures, and every line shown under it has
    to be in the output, spaces aside, with `...` standing for what an example leaves out.
    Without capstone that holds for the commands that read no instruction."""
    import contextlib
    import io
    import shlex
    from unittest import mock
    from jadart import cli

    def flat(s):
        return re.sub(r"\s+", " ", s).strip()

    cs, seen = _capstone_available(), collections.Counter()
    with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {
            "JADART_CACHE_DIR": tmp}):
        for md, cmd, shown in _skill_examples():
            # A name one file gives (`jadart rename`) is there for the rest of that file.
            os.environ["JADART_NOTES"] = os.path.join(tmp, md, "")
            os.makedirs(os.environ["JADART_NOTES"], exist_ok=True)
            argv = shlex.split(cmd.split(" | ")[0])
            if not cs and argv[0] not in ("info", "libraries", "classes", "strings"):
                continue                # what it prints rests on the instructions
            if "export" in argv:
                continue                # a whole tree on disk: test_export_* read it
            argv = [os.path.join(ROOT, a) if a.startswith("tests/") else a for a in argv]
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                cli.main(argv)
            got = flat(out.getvalue())
            for line in shown.splitlines():
                for piece in map(flat, line.replace(" ...", "...").split("...")):
                    assert piece in got, f"{md}: `{cmd}` no longer prints {piece!r}"
            seen[md] += 1
    assert sum(seen.values()) >= (15 if cs else 4), seen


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
