"""wiring.py [real]: exports through native/lifts.py that must be the export of Python.

The clean fixture's own libraries are exported with a stand-in for the engine that
gives functions up, dies, is gone when asked, does not answer in time, answers what
is no body and is replaced every few functions, alone and under worker processes,
and each tree must be the tree Python writes by itself. The engine's process must
hold nothing of its asker's, and end by itself where the asker was killed.

With `real` the same is asked of the engine built for this checkout, which must
also have answered nearly every function: as it is, with the cache on disk open as
the command line opens it, and not at all once a table of the program was replaced
under it.

One line a case, `ok` or `BAD` first; the exit status is 1 if a case is bad. It is a
script and not a test because the engine runs in forked processes, and a process
with threads, as a worker of pytest-xdist is, starts none (workers.can_fork).
"""
import contextlib
import importlib
import io
import os
import pickle
import signal
import stat
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..", "..")
sys.path[:0] = [HERE, ROOT]
os.environ["JADART_CACHE"] = "0"

from jadart import keep  # noqa: E402
from jadart.native import OK, REFUSED, glue, lifts  # noqa: E402

ex = importlib.import_module("jadart.export")   # the package has a function of that name

CLEAN = os.path.join(ROOT, "tests/fixtures/clean/lib/arm64-v8a/libapp.so")


class _Lib:
    def __init__(self):
        self.allocated = 0

    def jd_allocated(self):
        return self.allocated


#: Answers that are no body: another value, another tuple, and the five parts of a
#: body with something else where a text or a number belongs.
JUNK = ("no body", (1, 2, 3), (3, 0, None, "", [1, 2, 3]), (3, 0, None, "", ["a", None]),
        (3, 0, None, b"", ["a"]), (3.0, 0, None, "", ["a"]), (3, 0, "", "", ["a"]),
        (3, 0, None, "", ("a",)), [3, 0, None, "", ["a"]], (True, 0, None, "", ["a"]))


def _null(fd):
    """Whether the descriptor is the null device."""
    try:
        return os.fstat(fd).st_rdev == os.stat(os.devnull).st_rdev
    except OSError:
        return False


def _score():
    """How early the system ends this process where memory runs out, on Linux: 1000 is
    before any other."""
    try:
        with open("/proc/self/oom_score_adj") as f:
            return [f.read().strip()]
    except OSError:
        return []


class StandIn:
    """What lifts.py asks of an engine, answered by Python in the engine's process.
    `refuse`, `die`, `junk`, `gone` and `slow` say, by the number of a function,
    whether it is given up, kills the process, is answered with something that is no
    body, is the last before the process ends by itself, or is not answered at all.
    `fail` says, by the count of the questions of a process, which of them fails in
    the asking process itself. Each answer counts as `grows` bytes allocated. With
    `log`, a line is written there for each question: the process that asked, the
    one that answers, and what of its asker's that one holds: the pipe `held`, if
    it is still one there, the standard descriptors that are not the null device,
    and its place among the processes the system ends when memory runs out, where
    that is not the first."""

    broken = None

    def __init__(self, refuse=None, die=None, junk=None, gone=None, slow=None,
                 fail=None, grows=0, log=None, held=None):
        never = lambda k: False                                     # noqa: E731
        self.lib = _Lib()
        self.refuse, self.die, self.junk = refuse or never, die or never, junk or never
        self.gone, self.slow, self.fail = gone or never, slow or never, fail or never
        self.grows, self.log, self.held = grows, log, held
        self.kept = None
        self.asked = 0

    def keep(self, tables):
        self.kept = tables
        return {}

    def export(self, name):
        assert name == "jadart.native.glue:body", name
        return 0

    def changed(self):
        return None

    def levels(self, frames):
        self.asked += 1
        if self.fail(self.asked):
            raise RuntimeError("no levels")
        return 100

    def ask(self, i, args, levels):
        k = args[1].pc_offset // 4
        if self.log:
            holds = [str(fd) for fd in (0, 1, 2) if not _null(fd)]
            try:
                if self.held is not None and stat.S_ISFIFO(os.fstat(self.held).st_mode):
                    holds.append("pipe")
            except OSError:
                pass
            holds += ["score " + s for s in _score() if s != "1000"]
            with open(self.log, "a") as f:
                f.write("%d %d %s\n" % (os.getppid(), os.getpid(), ",".join(holds)))
        if self.die(k):
            os.kill(os.getpid(), signal.SIGKILL)
        if self.slow(k):
            time.sleep(3600)
        if self.gone(k):
            # Ended a moment after this answer: the next question finds nobody
            # there to read it, or is never answered.
            threading.Thread(target=lambda: (time.sleep(0.0005), os._exit(0)),
                             daemon=True).start()
        if self.refuse(k):
            return REFUSED, b"asked to"
        self.lib.allocated += self.grows
        if self.junk(k):
            return OK, pickle.dumps(JUNK[k % len(JUNK)])
        return OK, pickle.dumps(glue.body(*args))

    def read(self, data):
        return pickle.loads(data)


def tree(out):
    got = {}
    for folder, _dirs, files in os.walk(out):
        for name in files:
            path = os.path.join(folder, name)
            with open(path, "rb") as f:
                got[os.path.relpath(path, out)] = f.read()
    return got


def exported(tmp, name, engine, jobs=1, progress=None, notes=None):
    """(the tree, the Lifts) of an export with `engine` where the engine of this
    process would be: a stand-in, the text of why there is none, or None for the
    engine built here."""
    lifts._engine = engine
    out = os.path.join(tmp, name)
    ex.export(CLEAN, out, tier=3, app_only=True, jobs=jobs, progress=progress,
              notes=notes)
    return tree(out), lifts.last


def given():
    """Names a reader gave to every function of the clean build (notes.py)."""
    from jadart.disasm import addr_label, load_instructions
    from jadart.notes import Notes
    image = load_instructions(CLEAN)[0]
    notes = Notes("", "", 0)
    for k, cr in enumerate(cr for cr in image.all_ranges if cr.size):
        notes.put({"fn": addr_label(image, cr.pc_offset), "name": "mine%d" % k})
    return notes


def main(argv):
    bad = 0

    def case(name, ok, text):
        nonlocal bad
        bad += not ok
        print("%s %-8s %s" % ("ok " if ok else "BAD", name, text))

    with tempfile.TemporaryDirectory() as tmp:
        want, did = exported(tmp, "python", "off for the test")
        case("python", did.off == "off for the test" and not did.answered
             and any(b"this.field_0x8 -= a1;" in text for text in want.values()),
             "%d files" % len(want))
        if argv[:1] == ["real"]:
            def mostly(did):
                return not did.off and did.answered > 20 * max(did.given_up, 1)

            def told(did):
                return "off: %s, answered %d, given up %d %s" % (
                    did.off, did.answered, did.given_up, sorted(did.why.items())[:6])

            got, did = exported(tmp, "real", None)
            case("real", got == want and mostly(did), told(did))

            # A call to a function with a name of the binary's and a given one is
            # marked by the Printer the engine is handed, as it is by Python's.
            names = given()
            ours, _did = exported(tmp, "given_py", "off for the test", notes=names)
            got, did = exported(tmp, "given", None, notes=names)
            case("given", got == ours != want and mostly(did), told(did))

            # The command line opens the cache on disk for every command. It is
            # the asker's: the engine answers as much with it as without.
            os.environ["JADART_CACHE_DIR"] = os.path.join(tmp, "cache")
            del os.environ["JADART_CACHE"]
            with open(CLEAN, "rb") as f:
                keep.open_disk(f.read())
            try:
                got, did = exported(tmp, "cached", None)
            finally:
                keep.close_disk(write=False)
                os.environ["JADART_CACHE"] = "0"
            case("cached", got == want and mostly(did), told(did))

            # A table of the program replaced by its like after the engine took
            # it: the engine has the old one, so Python lifts; put back, the
            # engine is asked again.
            engine = lifts._engine
            i, table = next((i, v) for i, v in sorted(engine._sent.items())
                            if type(v) is dict and engine.manifest["state"][i][0] == "g")
            _g, modname, name = engine.manifest["state"][i][:3]
            module = sys.modules[modname]
            setattr(module, name, dict(table))
            try:
                got, did = exported(tmp, "changed", None)
            finally:
                setattr(module, name, table)
            case("changed", got == want and "not what it was" in (did.off or "")
                 and not did.answered, "%s.%s: off: %s" % (modname, name, did.off))
            got, did = exported(tmp, "again", None)
            case("again", got == want and mostly(did), told(did))

            # An entry of a table changed in place: Python's text changes with it,
            # and the export is Python's until it is put back.
            from jadart import expr
            sign = expr._SHIFT_SYM["lsl"]
            expr._SHIFT_SYM["lsl"] = "<<<"
            try:
                got, did = exported(tmp, "inplace", None)
                other, _did = exported(tmp, "inplace_py", "off for the test")
            finally:
                expr._SHIFT_SYM["lsl"] = sign
            case("in place", got == other and got != want
                 and "does not hold" in (did.off or "") and not did.answered,
                 "off: %s" % did.off)

            # Under workers each asks an engine's process of its own.
            ex._JOB_CODE = 1            # small as it is, share it out
            log = os.path.join(tmp, "asked.log")
            body = lifts.Lifts._body

            def noted(self, *args):
                got = body(self, *args)
                with open(log, "a") as f:
                    f.write("%d %d\n" % (os.getpid(), got is not None))
                return got

            lifts.Lifts._body = noted
            try:
                got, did = exported(tmp, "workers", None, jobs=3)
            finally:
                lifts.Lifts._body = body
            with open(log) as f:
                rows = [line.split() for line in f]
            askers = {int(pid) for pid, answered in rows if answered == "1"}
            case("workers", got == want and not did.off and len(askers) > 1
                 and os.getpid() not in askers
                 and sum(answered == "1" for _pid, answered in rows) > 0.9 * len(rows),
                 "%d processes asked, %d of %d bodies answered"
                 % (len(askers), sum(a == "1" for _p, a in rows), len(rows)))

            # The word that switches the engine off is read before every image.
            os.environ["JADART_NATIVE"] = "0"
            try:
                got, did = exported(tmp, "word", None)
            finally:
                del os.environ["JADART_NATIVE"]
            case("word", got == want and did.off == "switched off", "off: %s" % did.off)
            return 1 if bad else 0

        # A program that took SIGPIPE back from Python is not ended by a question
        # nobody is there to read: the write fails, as it does in any other.
        signal.signal(signal.SIGPIPE, signal.SIG_DFL)
        r, w = os.pipe()
        os.close(r)
        try:
            lifts._send(w, b"anybody?")
            said = "no error"
        except OSError as e:
            said = type(e).__name__
        os.close(w)
        case("send", said == "BrokenPipeError", said)

        # Given up now and then, killed now and then, gone before the next question
        # now and then, an answer that is no body now and then, a question that fails
        # before it is asked now and then, and a new process every few functions.
        # Small functions of one size stand in rows, so several die in a row: that
        # is not to switch this one off (the next case is the one that is).
        lifts.RECYCLE, most, few = 4, lifts.MOST_DEAD, lifts.MOST_GIVEN_UP
        lifts.MOST_DEAD = lifts.MOST_GIVEN_UP = 1 << 30
        got, did = exported(tmp, "rough", StandIn(
            refuse=lambda k: k % 5 == 2, die=lambda k: k % 7 == 1,
            junk=lambda k: k % 11 == 3, gone=lambda k: k % 6 == 4,
            fail=lambda n: n % 9 == 8, grows=1))
        case("rough", got == want and not did.off and did.answered > 50
             and all(did.why.get(w, 0) > 5 for w in (
                 "asked to", "its process died", "an answer that is no body",
                 "RuntimeError: no levels")),
             "%s tree, off: %s, answered %d, given up %d: %s"
             % ("the same" if got == want else "ANOTHER", did.off, did.answered,
                did.given_up, sorted(did.why.items())))
        signal.signal(signal.SIGPIPE, signal.SIG_IGN)
        lifts.MOST_DEAD, lifts.MOST_GIVEN_UP = most, few

        # Names a reader gave go on over what the engine answers (notes.py). A call to a
        # function that has one and a name of the binary's too is marked by the Printer
        # the engine is handed.
        names = given()
        ours, _did = exported(tmp, "given_py", "off for the test", notes=names)
        got, did = exported(tmp, "given", StandIn(), notes=names)
        case("given", got == ours != want and did.answered > 50 and not did.given_up
             and not any(b"_given0_" in text for text in got.values()),
             "answered %d" % did.answered)

        # One that dies every time is left alone after a few, and Python lifts it all.
        got, did = exported(tmp, "dead", StandIn(die=lambda k: True))
        case("dead", got == want and "died" in (did.off or "") and not did.answered,
             "off: %s" % did.off)

        # So is one that gives up whatever it is asked, or answers nothing right.
        got, did = exported(tmp, "refuses", StandIn(refuse=lambda k: True))
        case("refuses", got == want and "gave up" in (did.off or "")
             and did.given_up == lifts.MOST_GIVEN_UP, "off: %s" % did.off)
        got, did = exported(tmp, "junk", StandIn(junk=lambda k: True))
        case("junk", got == want and "gave up" in (did.off or "") and not did.answered
             and did.why == {"an answer that is no body": lifts.MOST_GIVEN_UP},
             "off: %s, %s" % (did.off, did.why))

        # The engine's process holds nothing of its asker's but its two pipes: not
        # a pipe the asker had open when it forked, not the output of the run.
        log = os.path.join(tmp, "holds.log")
        r, w = os.pipe()
        got, did = exported(tmp, "holds", StandIn(log=log, held=w))
        os.close(r)
        os.close(w)
        with open(log) as f:
            holds = {line.split(" ", 2)[2].strip() for line in f}
        case("holds", got == want and holds == {""} and did.answered > 50,
             "held by the engine's process: %s" % sorted(holds))

        # Where the second pipe cannot be made, the first is let go of.
        made, pipe = [], os.pipe

        def pipes():
            if made:
                raise OSError(24, "Too many open files")
            made.extend(pipe())
            return tuple(made)

        os.pipe = pipes
        try:
            got, did = exported(tmp, "pipes", StandIn())
        finally:
            os.pipe = pipe
        left = []
        for fd in made:
            try:
                left += [fd] if stat.S_ISFIFO(os.fstat(fd).st_mode) else []
            except OSError:
                pass
        case("pipes", got == want and "no descriptors" in (did.off or "")
             and len(made) == 2 and not left, "off: %s, left open: %s" % (did.off, left))

        # One that does not answer in time is ended, and Python lifts the function.
        lifts.WAIT, lifts.WAIT_A_BYTE = 1, 0
        got, did = exported(tmp, "late", StandIn(slow=lambda k: k % 89 == 5))
        late = did.why.get("no answer in time", 0)
        case("late", got == want and late >= 2 and did.answered > 50,
             "answered %d, %d not in time" % (did.answered, late))

        # An asker killed while its engine is at a lift that does not end: the
        # engine's process is nobody's to end, and ends by itself.
        log = os.path.join(tmp, "orphan.log")
        asker = os.fork()
        if asker == 0:
            try:
                exported(tmp, "orphan", StandIn(slow=lambda k: True, log=log))
            finally:
                os._exit(0)
        line, began = "", time.monotonic()
        while not line.endswith("\n") and time.monotonic() - began < 60:
            time.sleep(0.01)
            if os.path.exists(log):
                with open(log) as f:
                    line = f.readline()
        os.kill(asker, signal.SIGKILL)
        os.waitpid(asker, 0)
        orphan, began = int(line.split()[1]) if line else 0, time.monotonic()

        def lives(pid):
            try:
                with open("/proc/%d/stat" % pid) as f:
                    return f.read().rsplit(")", 1)[1].split()[0] != "Z"
            except (OSError, IndexError):
                return False

        while orphan and lives(orphan) and time.monotonic() - began < 8:
            time.sleep(0.05)
        took = time.monotonic() - began
        if orphan and lives(orphan):
            os.kill(orphan, signal.SIGKILL)
        case("orphan", bool(orphan) and took < 8,
             "the engine's process %s after its asker was killed"
             % ("ended %.1f s" % took if took < 8 else "was still there 8 s"))
        lifts.WAIT = 600

        # In a process with a thread nothing is forked: the engine is off before the
        # tables are handed over, and the export is Python's.
        stop = threading.Event()
        other = threading.Thread(target=stop.wait)
        other.start()
        try:
            engine = StandIn()
            got, did = exported(tmp, "threads", engine)
        finally:
            stop.set()
            other.join()
        case("threads", got == want and "cannot fork" in (did.off or "")
             and engine.kept is None, "off: %s" % did.off)

        # A package that came without its native part exports all the same.
        native = sys.modules["jadart.native"]
        sys.modules["jadart.native.lifts"] = None
        del native.lifts
        try:
            got, _did = exported(tmp, "absent", "not asked")
        finally:
            sys.modules["jadart.native.lifts"] = native.lifts = lifts
        case("absent", got == want, "%d files" % len(got))

        # A library that is there and is no engine for this source: whoever asked
        # for progress is told on stderr, once in a process. Not a word without
        # progress (the command's -q), nor where there is no library at all. A
        # stderr that is closed, or that nobody reads, stops nothing, and nothing
        # of it goes to stdout.
        class Gone(io.StringIO):
            def write(self, text):
                raise BrokenPipeError(32, "Broken pipe")

        fake = os.path.join(tmp, "libjadart_native.so")
        with open(fake, "wb") as f:
            f.write(b"\x7fELF and no engine")
        said = []
        for name, lib, progress, err in (
                ("told", fake, lambda *a: None, io.StringIO()),
                ("again", fake, lambda *a: None, io.StringIO()),
                ("quiet", fake, None, io.StringIO()),
                ("none", fake + ".absent", lambda *a: None, io.StringIO()),
                ("unread", fake, lambda *a: None, Gone()),
                ("closed", fake, lambda *a: None, None)):
            os.environ["JADART_NATIVE_LIB"] = lib
            lifts._found = False
            if name != "again":
                lifts._said.clear()
            out = io.StringIO()
            with contextlib.redirect_stderr(err), contextlib.redirect_stdout(out):
                got, did = exported(tmp, name, None, progress=progress)
            said.append((got == want and bool(did.off) and not out.getvalue(),
                         err.getvalue() if err else ""))
        del os.environ["JADART_NATIVE_LIB"]
        line = said[0][1]
        case("told", all(same for same, _text in said)
             and line.startswith("// native engine not used: ")
             and line.endswith("python -m jadart.native.build\n")
             and line.count("\n") == 1
             and not any(text for _same, text in said[1:]),
             line.strip() or "nothing said")

        # Under workers each asks a process of its own.
        ex._JOB_CODE = 1                # small as it is, share it out
        log = os.path.join(tmp, "asked")
        engine = StandIn(refuse=lambda k: k % 5 == 2, die=lambda k: k % 9 == 1,
                         log=log)
        got, did = exported(tmp, "workers", engine, jobs=3)
        with open(log) as f:
            askers = {int(line.split()[0]) for line in f}
        case("workers", got == want and len(askers) > 1 and os.getpid() not in askers,
             "%d processes asked" % len(askers))

        # The calls of the image by callee are read at the first question
        # (expr.make_return_resolver), in a way the engine does not follow: they
        # are there when the tables are kept.
        of = engine.kept.returns
        sites = of.__closure__[of.__code__.co_freevars.index("sites")].cell_contents
        case("tables", bool(sites) and len(sites[0]) > 100,
             "%d callees with their call sites" % (len(sites[0]) if sites else 0))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
