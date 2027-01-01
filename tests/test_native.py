"""The native engine is optional: without it nothing changes, and with one that gives
functions up, dies, or is replaced in the middle, an export writes the same tree."""
import os
import subprocess
import sys
from types import SimpleNamespace

import pytest

from helpers import _capstone_available, _skip

WIRING = os.path.join(os.path.dirname(os.path.abspath(__file__)), "native", "wiring.py")


def _wiring(*args):
    done = subprocess.run([sys.executable, "-W", "ignore", WIRING, *args],
                          capture_output=True, text=True, timeout=900)
    text = (done.stdout + done.stderr).strip()
    assert done.returncode == 0, text[-3000:]
    return [line[:3] for line in text.split("\n")], text


def test_the_engine_is_switched_off_by_the_environment(monkeypatch):
    from jadart import native
    monkeypatch.setenv("JADART_NATIVE_LIB", __file__)       # a file that is there
    for word in ("0", "off", "no", "OFF", " false "):
        monkeypatch.setenv("JADART_NATIVE", word)
        assert native.find() is None
    monkeypatch.setenv("JADART_NATIVE", "1")
    assert native.find() == __file__
    # The library the environment names is the one, or there is none.
    monkeypatch.setenv("JADART_NATIVE_LIB", __file__ + ".absent")
    assert native.find() is None


def test_a_word_in_the_environment_that_is_no_number_stops_nothing():
    # The module is read by every export, engine or none: a word it does not take as
    # a number is the default, not an error.
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    show = "from jadart.native import lifts; print(lifts.RECYCLE >> 20, lifts.WAIT)"
    for words, want in ((("abc", "1.5"), "512 60"), (("0x10", "-3"), "512 60"),
                        (("0", ""), "512 60"), ((" 64", "7"), "64 7")):
        env = dict(os.environ, JADART_NATIVE_RECYCLE_MB=words[0],
                   JADART_NATIVE_WAIT_S=words[1])
        done = subprocess.run([sys.executable, "-c", show], capture_output=True,
                              text=True, timeout=120, cwd=root, env=env)
        assert done.stdout.strip() == want, (words, done.stdout, done.stderr[-2000:])


def test_the_engine_s_processes_share_a_quarter_of_the_memory(monkeypatch):
    # One beside each worker, and the engine gives nothing back while it runs: 512 MB
    # for each of 16 is half of a machine with 16 GB. Never so little that a process is
    # started for every other function, and what the user says is what is taken.
    from jadart import workers
    from jadart.native import lifts
    monkeypatch.delenv("JADART_NATIVE_RECYCLE_MB", raising=False)
    monkeypatch.setattr(workers, "automatic", lambda: 32)
    gb, mb = 1 << 30, 1 << 20
    for have, jobs, room in ((16 * gb, 1, 512), (16 * gb, 4, 512), (16 * gb, 16, 256),
                             (16 * gb, None, 128), (8 * gb, 16, 128), (2 * gb, 16, 64),
                             (gb, 64, 64)):
        monkeypatch.setattr(workers, "memory", lambda have=have: have)
        assert lifts._room(jobs) == room * mb, (have // gb, jobs)
    monkeypatch.setenv("JADART_NATIVE_RECYCLE_MB", "900")
    monkeypatch.setattr(lifts, "RECYCLE", 900 * mb)
    assert lifts._room(64) == 900 * mb

    def unsaid():
        raise ValueError("unrecognized configuration name")

    monkeypatch.delenv("JADART_NATIVE_RECYCLE_MB")
    monkeypatch.setattr(lifts, "RECYCLE", 512 * mb)
    monkeypatch.setattr(workers, "memory", unsaid)
    assert lifts._room(64) == 512 * mb


class _Enough(BaseException):
    """Ends an export where the test has what it came for."""


def test_no_table_of_the_program_is_left_for_the_engine_to_build(monkeypatch, tmp_path):
    # Each process of the engine starts from the tables it is handed, and there are many
    # in an export of a large app. A table one of them has to build is built in all of
    # them: two were, 0.35 s and 95 MB each time in an app of 18 MB. So a lift finds none
    # missing once `ready` has asked, and those a class leaves out of its state, which is
    # what the cache on disk keeps, are handed on.
    if not _capstone_available():
        _skip("  SKIP test_no_table_of_the_program_is_left_for_the_engine_to_build "
              "(no capstone)")
    from jadart import export
    from jadart.native import glue, lifts
    held_by_export = []

    def start(image, fr, *tables):
        held_by_export.append(glue.Tables(image, *tables[:-1]))
        raise _Enough

    monkeypatch.setattr(lifts, "start", start)
    monkeypatch.setenv("JADART_CACHE", "0")
    lib = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "clean",
                       "lib", "arm64-v8a", "libapp.so")
    with pytest.raises(_Enough):
        export(lib, str(tmp_path / "out"))
    t, = held_by_export
    glue.ready(t)
    image, held = t.image, t.pool.held
    parts = (image, held, held._kinds, t.entry, t.selectors, t.layout)
    assert None not in parts

    def missing():
        return [(type(part).__name__, name) for part in parts
                for name, value in vars(part).items() if value is None]

    before = missing()
    for cr in [cr for cr in image.all_ranges if cr.size][5::50]:
        glue.lift(t, cr)
    assert missing() == before
    for part, empty in ((image, ()), (held, ("_memo", "_texts"))):
        given = part.handed()
        assert not any(given[name] for name in empty)
        assert all(value is vars(part)[name] for name, value in given.items()
                   if name not in empty)
        assert given.keys() == vars(part).keys()


def test_the_build_takes_only_the_levels_that_keep_the_text():
    # `-O fast` lets the compiler print other floats than Python's. Said before a
    # compiler is looked for.
    from jadart.native import build
    for level in ("fast", "g", "z", "4", ""):
        with pytest.raises(build.BuildError, match="no level"):
            build.build(opt="-O" + level)
        with pytest.raises(SystemExit):
            build.main(["-O", level])


def test_the_build_says_where_it_has_no_runtime(monkeypatch, tmp_path, capsys):
    # One line, and not the errors of a compiler, on a system the runtime is not
    # written for.
    from jadart.native import build
    monkeypatch.setattr(sys, "platform", "darwin")
    assert build.main(["--out", str(tmp_path / "lib.so")]) == 1
    said = capsys.readouterr()
    assert "written for Linux so far, and this is darwin" in said.err
    assert said.err.count("\n") == 1 and not said.out and not os.listdir(str(tmp_path))
    # Nor three minutes of compiling for a Python that could not use the library.
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(sys, "implementation", SimpleNamespace(name="pypy"))
    assert build.main(["--out", str(tmp_path / "lib.so")]) == 1
    said = capsys.readouterr()
    assert "it follows CPython, and this is pypy" in said.err
    assert said.err.count("\n") == 1 and not said.out and not os.listdir(str(tmp_path))


def test_the_build_says_before_it_starts_where_it_cannot_write(monkeypatch, tmp_path,
                                                               capsys):
    # The compiler takes minutes, and only then is there something to write.
    from jadart.native import build
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(build, "compiler", lambda: "no compiler is started")
    assert build.main(["--out", str(tmp_path / "none" / "lib.so")]) == 1
    monkeypatch.setattr(os, "access", lambda *a, **kw: False)
    assert build.main(["--out", str(tmp_path / "lib.so")]) == 1
    said = capsys.readouterr().err.splitlines()
    assert ["nothing can be written in " in line for line in said] == [True, True], said


def test_the_build_says_which_copy_of_the_package_it_builds_for(monkeypatch, tmp_path,
                                                                capsys):
    # `python -m jadart.native.build` in a checkout builds for the checkout, and the
    # command that pip installed finds no engine.
    from jadart.native import build
    monkeypatch.setattr(build, "build", lambda *a, **kw: "a library")
    monkeypatch.setattr(sys, "path", [str(tmp_path)])
    assert build._installed() == [] and build.main([]) == 0
    assert capsys.readouterr().out == "built a library\n"
    other = tmp_path / "jadart"
    other.mkdir()
    (other / "__init__.py").write_text("")
    info = tmp_path / "jadart-9.9.dist-info"
    info.mkdir()
    (info / "METADATA").write_text("Metadata-Version: 2.1\nName: jadart\nVersion: 9.9\n")
    assert build._installed() == [str(other)] and build.main([]) == 0
    note, last = capsys.readouterr().out.splitlines()
    assert note.startswith("note: ") and str(other) in note and last == "built a library"
    assert build.main(["--out", str(tmp_path / "lib.so")]) == 0
    assert capsys.readouterr().out == "built a library\n"


def test_a_file_that_is_no_engine_is_not_loaded(monkeypatch, tmp_path):
    # Not sealed for this source: refused before any of it is loaded or run.
    from jadart import native
    from jadart.native import lifts
    lib = tmp_path / "libjadart_native.so"
    lib.write_bytes(b"\x7fELF not really")
    with pytest.raises(RuntimeError, match="not loaded"):
        native.Engine(str(lib))
    monkeypatch.setenv("JADART_NATIVE_LIB", str(lib))
    monkeypatch.delenv("JADART_NATIVE", raising=False)
    monkeypatch.setattr(lifts, "_engine", None)
    assert "not loaded" in lifts._load()


def test_a_library_cut_short_and_sealed_as_it_is_is_not_loaded(tmp_path):
    # The seal says that the file is as it was sealed. The system's loader maps what the
    # header names, and the process dies of what is not there: no export could go on.
    from jadart import native
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "fixtures", "clean-x64", "lib", "x86_64", "libapp.so"),
              "rb") as f:
        whole = f.read()
    lib = str(tmp_path / "lib.so")
    said = []
    for size in (len(whole), len(whole) - 1, len(whole) // 2, 300000, 64, 40):
        with open(lib, "wb") as f:
            f.write(whole[:size])
        native.seal(lib)
        said.append(native.unsealed(lib))
    early = "the file ends before its own header says it does"
    assert said == [None, early, early, early, early, None]     # 40: no header either


def test_an_export_is_the_same_whatever_the_engine_does():
    if not _capstone_available():
        _skip("  SKIP test_an_export_is_the_same_whatever_the_engine_does (no capstone)")
    if not hasattr(os, "fork"):
        _skip("  SKIP test_an_export_is_the_same_whatever_the_engine_does (no fork)")
    marks, text = _wiring()
    assert marks == ["ok "] * 15, text


def test_with_the_engine_built_here_an_export_is_the_same():
    from jadart import native
    if not _capstone_available() or native.find() is None:
        if os.environ.get("JADART_NATIVE_TESTS") == "1":
            raise AssertionError("JADART_NATIVE_TESTS=1 and no engine is built here")
        _skip("  SKIP test_with_the_engine_built_here_an_export_is_the_same "
              "(no engine: python -m jadart.native.build)")
    marks, text = _wiring("real")
    assert marks == ["ok "] * 8, text
