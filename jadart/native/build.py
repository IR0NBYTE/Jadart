"""Build the native engine: python -m jadart.native.build [--out LIB] [-O LEVEL] [-j N]

Translates the modules of the lifter to C++ (translate.py), compiles them with the
runtime (rt/) and links one shared library, sealed for this exact source
(`jadart.native.seal`). The library is written beside this package unless --out says
otherwise, which is where `jadart.native.find` looks for it.

It needs Linux and a C++20 compiler (g++ 13 and clang++ 18 were tried; CXX names another)
and nothing else. The largest file takes about two minutes and 1.5 GB. Where there is
neither, nothing is lost: Jadart runs in Python as it always did.
"""
from __future__ import annotations

import contextlib
import os
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

#: The modules the engine is made of: everything `lift_function` reaches, and the one
#: function `export` enters it at.
MODULES = (
    "jadart.cfg", "jadart.expr", "jadart.disasm", "jadart.branches", "jadart.fields",
    "jadart.fillwalk", "jadart.stream", "jadart.held", "jadart.vmstubs",
    "jadart.objstore", "jadart.program", "jadart.rawslots", "jadart.x64lift",
    "jadart.dispatch", "jadart.handlers", "jadart.versions", "jadart.cidtables",
    "jadart.keep", "jadart.errors", "jadart.fill", "jadart.callgraph", "jadart.hooks",
    "jadart.behavior", "jadart.identifiers", "jadart.native.glue",
)
#: -ffp-contract=off: no fused multiply-add, whatever the CPU. A compiler for arm64
#: contracts by default, and a float would then differ in its last bit from CPython's.
FLAGS = ("-std=c++20", "-g1", "-fPIC", "-fno-plt", "-fvisibility=hidden",
         "-fno-semantic-interposition", "-ffp-contract=off")
#: The levels of optimisation an engine may be built at: the ones tried against
#: Python. Not `fast`: it lets the compiler take a float for finite and its zero for
#: unsigned, and Python's are not. -fno-fast-math comes after the level for the same
#: reason, whatever else is asked.
LEVELS = ("0", "1", "2", "3", "s")
#: The level of the program and of the runtime where none is asked for. Nearly all the
#: time of a lift is spent in the runtime, and -O2 on the program, which is one large
#: file, takes the compiler twice as long for no gain that could be measured.
PROGRAM, RUNTIME = "-O1", "-O2"
EXACT = ("-fno-fast-math",)
#: The generated file names every local and label it might need.
QUIET = ("-Wno-unused-variable", "-Wno-unused-label", "-Wno-unused-but-set-variable",
         "-Wno-unused-function", "-Wno-unused-value", "-Wno-array-bounds")
LINK = ("-Wl,-z,defs", "-lpthread", "-ldl", "-lrt")
NAME = "libjadart_native.so"


class BuildError(Exception):
    """The engine was not built; the text says at which step."""


def compiler():
    """The C++ compiler to use, or None where there is none."""
    for name in (os.environ.get("CXX"), "g++", "clang++", "c++"):
        if name and shutil.which(name):
            return name
    return None


@contextlib.contextmanager
def _alone(folder):
    """One build at a time puts its library and its seal in place: two that took
    turns file by file would leave the library of one under the seal of the other,
    which no loader takes."""
    fd = None
    try:
        import fcntl
        fd = os.open(folder, os.O_RDONLY)
        fcntl.flock(fd, fcntl.LOCK_EX)
    except (ImportError, OSError):
        pass                            # no such lock here: as it was
    try:
        yield
    finally:
        if fd is not None:
            os.close(fd)


def _run(cmd, what, cwd=None):
    got = subprocess.run(cmd, capture_output=True, text=True, cwd=cwd)
    if got.returncode != 0:
        raise BuildError("%s failed:\n%s" % (what, (got.stderr or got.stdout)[-4000:]))


def build(out=None, opt=None, jobs=None, modules=MODULES, root=None, work=None,
          say=None):
    """Build the engine for `modules` and answer the path of the library.

    `opt` is the level everything is compiled at, PROGRAM and RUNTIME where it is not
    given.
    `root` is where the modules are found when they are not Jadart's own (the tests
    translate small programs of their own); `work` is a folder to keep the objects in,
    a temporary one otherwise. `say(text)` is told each step and its time."""
    here = os.path.dirname(os.path.abspath(__file__))
    out = os.path.abspath(out or os.path.join(here, NAME))
    for word in (opt or "").split():
        if word.startswith("-O") and word[2:] not in LEVELS:
            raise BuildError("no level %s: one of %s" % (word, ", ".join(LEVELS)))
    if not sys.platform.startswith("linux"):
        raise BuildError("the runtime is written for Linux so far, and this is %s. "
                         "Jadart lifts in Python here, to the same text" % sys.platform)
    from . import unfit
    why = unfit()
    if why:
        raise BuildError("no use here: %s. Jadart lifts in Python here, to the same text"
                         % why)
    cxx = compiler()
    if cxx is None:
        raise BuildError("no C++ compiler found (g++, clang++ or the one CXX names)")
    folder = os.path.dirname(out)
    if not os.path.isdir(folder) or not os.access(folder, os.W_OK | os.X_OK):
        # Said now, and not when the compiler is done, minutes later.
        raise BuildError("nothing can be written in %s. --out FILE builds elsewhere, and "
                         "an export takes the engine JADART_NATIVE_LIB=FILE names"
                         % folder)
    say = say or (lambda text: None)
    jobs = jobs or os.cpu_count() or 1
    tmp = None
    if work is None:
        work = tmp = tempfile.mkdtemp(prefix="jadart-native-")
    try:
        os.makedirs(work, exist_ok=True)
        work = os.path.realpath(work)       # as a compiler started there names it
        t0 = time.time()
        from . import translate
        if root is not None:
            from pathlib import Path
            translate.ROOT = Path(root)
        gen = os.path.join(work, "gen")
        os.makedirs(gen, exist_ok=True)
        try:
            prog = translate.Program(list(modules))
            refused = prog.write(gen, None)
        except SystemExit as e:             # the translator's own way to stop
            raise BuildError("the translation stopped: %s" % e) from None
        say("translated %d functions, %d left to Python, in %.0f s"
            % (len(prog.funcs), len(refused), time.time() - t0))
        rt = os.path.join(here, "rt")
        sources = [os.path.join(rt, n) for n in sorted(os.listdir(rt))
                   if n.endswith(".cpp")]
        # The largest first, so that it has a core to itself from the start.
        sources = [os.path.join(gen, "jadart_gen.cpp"),
                   os.path.join(gen, "jadart_rx.cpp")] + sources
        # The compilers run in the folder of the work, and write its name and the
        # package's as the same two words wherever those are: two builds of one
        # source are the same bytes, and a library carries no folder of whoever
        # built it. The longer name last, which is the one a compiler takes.
        named = ["-ffile-prefix-map=%s=%s" % pair for pair in sorted(
            ((work, "build"), (here, "jadart/native")), key=lambda pair: len(pair[0]))]
        rest = [*EXACT, *named, "-I", rt, "-I", gen, "-Wall", *QUIET, "-c"]

        def one(src):
            t = time.time()
            name = os.path.basename(src)
            obj = os.path.join(work, name[:-4] + ".o")
            level = opt or (PROGRAM if name == "jadart_gen.cpp" else RUNTIME)
            _run([cxx, *FLAGS, *level.split(), *rest, src, "-o", obj],
                 "compiling " + name, work)
            return obj, time.time() - t

        t0 = time.time()
        with ThreadPoolExecutor(max_workers=jobs) as pool:
            objs = [obj for obj, _ in pool.map(one, sources)]
        say("compiled %d files in %.0f s" % (len(objs), time.time() - t0))
        new = "%s.%d.new" % (out, os.getpid())      # nobody else's
        _run([cxx, "-shared", "-o", new, *objs, *LINK], "linking", work)
        from . import seal
        with _alone(folder):
            os.replace(new, out)
            seal(out)
        return out
    finally:
        if tmp is not None:
            shutil.rmtree(tmp, ignore_errors=True)


def _installed():
    """The folders of the jadart installed for this Python where that is another copy
    than this one. `python -m` takes the package of the folder it is run in first: run
    in a checkout, this builds for the checkout, and the installed command goes on in
    Python without a word."""
    mine = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    found = []
    try:
        from importlib import metadata
        for dist in metadata.distributions(name="jadart"):
            at = str(dist.locate_file("jadart"))
            if os.path.isfile(os.path.join(at, "__init__.py")) and at not in found \
                    and not os.path.samefile(at, mine):
                found.append(at)
    except Exception:                   # only a word to the user hangs on it
        pass
    return found


def main(argv=None):
    import argparse
    # Not the module's own words: python -OO leaves a module none.
    ap = argparse.ArgumentParser(
        prog="python -m jadart.native.build",
        description="Translate the modules of the lifter to C++, compile them with "
                    "the runtime and link one shared library, sealed for this exact "
                    "source.")
    ap.add_argument("--out", help="the library to write (default: beside the package)")
    ap.add_argument("-O", dest="opt", default=None, choices=LEVELS,
                    help="optimisation level (default: 1 for the translated program, "
                         "2 for the runtime, where the time goes)")
    ap.add_argument("-j", dest="jobs", type=int, default=None,
                    help="compilers at once (default: one a core)")
    a = ap.parse_args(argv)
    for at in _installed() if a.out is None else ():
        print("note: this builds for the jadart in %s. The installed one is another "
              "copy, in %s: run the command in another folder to build for that one"
              % (os.path.dirname(os.path.dirname(os.path.abspath(__file__))), at),
              flush=True)
    try:
        path = build(a.out, a.opt and "-O" + a.opt, a.jobs,
                     say=lambda text: print(text, flush=True))
    except BuildError as e:
        print("jadart: the native engine was not built: %s" % e, file=sys.stderr)
        return 1
    print("built %s" % path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
