"""The native engine against Python on small programs (tests/native).

The engine of these tests is built from the modules of tests/native/jdt by the
translator and the runtime that build Jadart's own, so what they hold is the
translation and the runtime themselves: each function is called in Python and in the
engine, and the two must give the same value, or the engine must give the call up
where the case allows it (tests/native/cases.py says which).

They need a C++ compiler and about a minute, so they run where JADART_NATIVE_TESTS=1
asks for them, as the `native` job of CI does. Each part runs in a process of its
own: a fault of the engine is a failed test, not the end of the run.
"""
import os
import subprocess
import sys

import pytest

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "native")
#: One of the programs asks whether a text `is` a literal, on purpose, and Python warns
#: of it when it reads the file.
pytestmark = pytest.mark.filterwarnings("ignore::SyntaxWarning")


@pytest.fixture(scope="session")
def engine(tmp_path_factory):
    """The engine of the tests, built once for the run and for every worker of it."""
    if os.environ.get("JADART_NATIVE_TESTS") != "1":
        pytest.skip("the engine's own tests run under JADART_NATIVE_TESTS=1")
    import fcntl
    from jadart.native import build
    sys.path.insert(0, HERE)
    from cases import MODULES
    root = tmp_path_factory.getbasetemp()
    if os.environ.get("PYTEST_XDIST_WORKER"):
        root = root.parent                  # one folder for the workers of a run
    lib = str(root / "jadart-native-tests" / "libjdt.so")
    os.makedirs(os.path.dirname(lib), exist_ok=True)
    with open(lib + ".lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)    # the first worker builds, the others wait
        if not os.path.exists(lib + ".seal"):
            build.build(lib, "-O1", modules=MODULES, root=HERE)
    return lib


def _built(folder, level):
    """Another engine of the tests, in `folder`."""
    from jadart.native import build
    from cases import MODULES
    lib = str(folder / "libjdt.so")
    build.build(lib, level, modules=MODULES, root=HERE)
    return lib


def _run(script, engine, timeout):
    done = subprocess.run([sys.executable, "-W", "ignore", os.path.join(HERE, script),
                           engine], capture_output=True, text=True, timeout=timeout)
    tail = "\n".join((done.stdout + done.stderr).strip().split("\n")[-40:])
    assert done.returncode == 0, tail
    return tail


def test_the_engine_answers_as_python_or_gives_the_call_up(engine):
    tail = _run("cases.py", engine, 900)
    # Every call is counted, and none came out another way than Python's.
    last = tail.split("\n")[-1]
    assert " calls, 0 not the same, " in last, tail
    assert int(last.split()[0]) > 15000, last


def test_two_builds_of_one_source_are_the_same_bytes(engine, tmp_path):
    # Whoever builds again can compare, and a library carries no folder of the
    # machine it was built on.
    import jadart.native
    with open(engine, "rb") as f:
        first = f.read()
    with open(_built(tmp_path, "-O1"), "rb") as f:
        assert f.read() == first
    for folder in (str(tmp_path), os.path.dirname(engine), os.getcwd(),
                   os.path.dirname(jadart.native.__file__)):
        assert os.path.realpath(folder).encode() not in first, folder


def test_an_engine_built_without_optimisation_answers_the_same(engine, tmp_path):
    # Nothing may hold only because a compiler drops what the source does not
    # need: at level 0 every read that is written is made.
    tail = _run("cases.py", _built(tmp_path, "-O0"), 900)
    assert " calls, 0 not the same, " in tail.split("\n")[-1], tail


def test_a_file_that_is_not_the_engine_sealed_is_never_loaded(engine):
    assert _run("seals.py", engine, 300).endswith("0 cases not as wanted")


def test_the_engine_starts_on_a_small_stack_or_says_why_not(engine):
    assert _run("stacks.py", engine, 300).endswith("0 starts died")
