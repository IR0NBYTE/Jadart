"""The bodies of an export, lifted by the engine.

`start` is called once the tables of an image are built, in the process that will
fork the workers. It always answers a `Lifts`; one that is `off` where there is no
engine for this run (none built here, switched off with JADART_NATIVE=0, built from
another source, no fork). `Lifts.body` gives what `glue.body` gives, or None where
the engine did not answer: the caller reads and lifts that function in Python, as it
does a piece no worker answered (workers.py).

The engine never runs in the process that asks. It runs in a child forked from it, one
function at a time over two pipes, so a crash of the engine takes neither the export
nor a worker down. A child is used until it has given one function up or has taken its
share of memory, and the next lift starts a fresh fork: what a call that was given up
left behind in the engine is never read again, and the engine, which frees nothing
while it runs, stays bounded.
"""
from __future__ import annotations

import gc
import os
import select
import signal
import struct
import time


def _number(name, default):
    """The whole number above zero that the environment gives under `name` in plain
    digits, else `default`: a word there that is no such number must not stop an
    export. The runtime reads its own (rt_core.cpp, megabytes) the same way."""
    word = (os.environ.get(name) or "").strip(" \t")
    if word.isascii() and word.isdigit() and len(word) <= 9 and int(word) > 0:
        return int(word)
    return default


#: A child that has allocated this much ends, and the next lift starts another. Where
#: the environment does not say how much, it is less on a machine with little memory for
#: the processes of the run (`_room`), but not less than LEAST_ROOM.
RECYCLE = _number("JADART_NATIVE_RECYCLE_MB", 512) << 20
LEAST_ROOM = 64 << 20
#: After this many children in a row that died without an answer, the engine is left
#: alone for the rest of the run.
MOST_DEAD = 4
#: An engine that has given up this many functions, and more than it answered, is
#: left alone as well: each one costs its process and is lifted in Python besides.
MOST_GIVEN_UP = 32
#: The tables of every image a process exports stay in the engine. Past this much the
#: next image is lifted in Python.
MOST_KEPT = 2 << 30
#: An answer is waited for this many seconds, and WAIT_A_BYTE more for each byte of
#: the code. The engine is far quicker than that: one that takes longer is taken for
#: hung, its process is ended, and Python lifts the function.
WAIT = _number("JADART_NATIVE_WAIT_S", 60)
WAIT_A_BYTE = 0.002

#: pc_offset, size and owner_ref of the code range, the function's ref, the most
#: instructions, the levels the asker has left, the depth of the body, alone or not.
_ASK = struct.Struct("<qqqqqqiB")
_HEAD = struct.Struct("<BQ")            # how it went, the bytes of the answer
_LAST = 0x80                            # with how it went: the child ends after this one

#: The engine of this process once it was looked for, or the text of why there is none.
_engine = None
#: The Lifts `start` answered last: for a test to see what the engine did.
last = None
#: Whether a library was found for this process, whatever became of it, and the
#: reasons already left for the user in a Lifts.refused: each is said once.
_found = False
_said = set()
#: What mends a library that does not fit its sources.
AGAIN = "to build it again: python -m jadart.native.build"


def _ready(fd, seconds):
    """Whether `fd` has something to read, or has ended, within `seconds`."""
    seconds = min(seconds, 1 << 20)     # poll counts in thousandths, in 31 bits
    if hasattr(select, "poll"):         # no limit on the number of the descriptor
        poll = select.poll()
        poll.register(fd, select.POLLIN)
        return bool(poll.poll(max(0.0, seconds) * 1000))
    return bool(select.select([fd], [], [], max(0.0, seconds))[0])


def _read(fd, n, until=None):
    """`n` bytes from the pipe, or None where it ended first, or where the moment
    `until` (of time.monotonic) came first."""
    got = bytearray()
    while len(got) < n:
        if until is not None and not _ready(fd, until - time.monotonic()):
            return None
        data = os.read(fd, n - len(got))
        if not data:
            return None
        got += data
    return bytes(got)


def _write(fd, data):
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view):]


def _send(fd, data):
    """Write the whole of `data` to a process that may be gone: an OSError then, also
    in a program that took SIGPIPE back from Python, which the write would end. The
    signal is held for the write, and the one that came of it is taken, not
    delivered."""
    if not hasattr(signal, "pthread_sigmask"):
        return _write(fd, data)
    held = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGPIPE})
    try:
        _write(fd, data)
    finally:
        if signal.SIGPIPE not in held:
            if signal.SIGPIPE in signal.sigpending():
                signal.sigwait({signal.SIGPIPE})
            signal.pthread_sigmask(signal.SIG_SETMASK, held)


def _settle():
    """Have Python open every decoder it has before the engine takes the program's
    state. The engine opens none itself and takes the state once: an image of
    another instruction set, later in this process, would find no decoder there and
    be given up function by function."""
    from .. import disasm
    for name in disasm._DECODERS:
        try:
            disasm._decoder(name)
        except Exception:           # no capstone, or one built without this set
            pass


def _load():
    """The Engine of this process, or the text of why it has none. Looked for once."""
    global _engine, _found
    if _engine is None:
        try:
            from . import find, load
            path = find()
            if path:
                _found = True
                _settle()
                _engine = load(path)
            else:
                _engine = "no engine built here, or switched off"
        except Exception as e:      # whatever stops it: the export goes on in Python
            _engine = "%s: %s" % (type(e).__name__, e)
    return _engine


def _alone(mine):
    """In the engine's process: let go of everything it was born holding but the two
    pipes `mine`. Among the rest is the pipe on which a worker answers the main
    process, which has to end when the worker dies and not when the lift its engine
    was at is over, and the output of the run, which nothing here writes to: the
    three standard descriptors go to the null device."""
    try:
        fds = [int(name) for name in os.listdir("/proc/self/fd")]
    except (OSError, ValueError):
        try:
            fds = range(3, min(os.sysconf("SC_OPEN_MAX"), 1 << 16))
        except (OSError, ValueError):
            fds = range(3, 1024)
    for fd in fds:
        if fd > 2 and fd not in mine:
            try:
                os.close(fd)
            except OSError:
                pass
    try:
        null = os.open(os.devnull, os.O_RDWR)
    except OSError:
        return
    for fd in (0, 1, 2):
        if null != fd:
            os.dup2(null, fd)
    if null > 2:
        os.close(null)


def _first_to_go():
    """In the engine's process: where the system runs out of memory it ends a process,
    the largest as a rule, and may take the export for it. This one says it is the one
    to take: Python lifts what it was at."""
    try:
        fd = os.open("/proc/self/oom_score_adj", os.O_WRONLY)
    except OSError:                     # not Linux
        return
    try:
        os.write(fd, b"1000")
    except OSError:
        pass
    finally:
        os.close(fd)


def _own_limit():
    """Whether the engine's process can end itself by the alarm: the signal is given
    its first meaning back, which is to end the process."""
    try:
        signal.signal(signal.SIGALRM, signal.SIG_DFL)
        signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGALRM})
        signal.setitimer(signal.ITIMER_REAL, 0)
    except (AttributeError, ValueError, OSError):
        return False
    return True


def _room(jobs):
    """How much a child may take before the next lift starts another, in a run of `jobs`
    workers with a child each, None for as many as suit the machine: RECYCLE, or less
    where all of them would come to more than a quarter of the memory, which is what the
    workers may take (workers.automatic). A child starts with nothing worked out, so
    with less room an export takes more time: a tenth to a quarter more with half."""
    if _number("JADART_NATIVE_RECYCLE_MB", 0):
        return RECYCLE                  # the user's own word
    try:
        from ..workers import automatic, memory
        share = memory() // 4 // max(1, jobs or automatic())
    except (ImportError, OSError, ValueError, AttributeError):
        return RECYCLE
    return min(RECYCLE, max(share, LEAST_ROOM))


class Lifts:
    """The lifts of one image by the engine (module docstring)."""

    def __init__(self, off=None):
        self.engine = self.tables = None
        #: How much a child takes before it is replaced.
        self.room = RECYCLE
        #: Why the engine is not asked, or None while it is.
        self.off = off
        #: Why an engine that is there is not used for this image, as a line for
        #: the user, where this process has not said so yet; else None.
        self.refused = None
        self.pid = self.owner = self.ask = self.got = None
        self.dead = 0
        #: How many bodies the engine answered and how many it did not, in this
        #: process, and the latter by what the engine said of each.
        self.answered = self.given_up = 0
        self.why = {}

    def body(self, cr, ref, lone, most, depth):
        """What export's render prints of the code at `cr` (glue.body), or None where
        Python has to work it out."""
        if self.off:
            return None
        try:
            return self._body(cr, ref, lone, most, depth)
        except Exception as e:      # whatever stops it: the export goes on in Python
            self._end(kill=True)
            return self._none("%s: %s" % (type(e).__name__, e))

    def _body(self, cr, ref, lone, most, depth):
        from . import OK, _frames
        eng = self.engine
        levels = eng.levels(_frames())
        if not levels:
            return None                 # too deep already: Python says what that prints
        if self.owner != os.getpid() or self.pid is None:
            self._start()
            if self.off:
                return None
        ask = _ASK.pack(cr.pc_offset, cr.size, cr.owner_ref, ref, most, levels, depth,
                        bool(lone))
        until = time.monotonic() + WAIT + WAIT_A_BYTE * cr.size
        head = data = None
        try:
            _send(self.ask, ask)
            head = _read(self.got, _HEAD.size, until)
            if head is not None:
                data = _read(self.got, _HEAD.unpack(head)[1], until)
        except OSError:
            data = None
        if data is None:
            # The child is gone: a crash of the engine, or something killed it. Or it
            # is still at it long after it should have answered.
            late = time.monotonic() >= until
            self._end(kill=True)
            self.dead += 1
            if self.dead >= MOST_DEAD:
                self.off = "the engine's process died %d times in a row" % self.dead
            return self._none("no answer in time" if late else "its process died")
        self.dead = 0
        status = head[0]
        if status & _LAST:
            self._end()
        if status & ~_LAST != OK:
            return self._none(data.decode("utf-8", "replace"))
        try:
            got = eng.read(data)
        except Exception:
            got = ""                    # an answer Python does not read: given up
        if got is None:
            return None                 # no code there: the caller says so its way
        if not (type(got) is tuple and len(got) == 5 and type(got[0]) is int
                and type(got[1]) is int and (got[2] is None or type(got[2]) is int)
                and type(got[3]) is str and type(got[4]) is list
                and all(type(line) is str for line in got[4])):
            # Not what glue.body answers. The engine is not trusted after it.
            self._end(kill=True)
            return self._none("an answer that is no body")
        self.answered += 1
        return got

    def _none(self, why):
        self.given_up += 1
        if why in self.why or len(self.why) < 64:
            self.why[why] = self.why.get(why, 0) + 1
        if self.given_up >= MOST_GIVEN_UP and self.given_up > self.answered \
                and not self.off:
            self._end(kill=True)
            self.off = "the engine gave up %d functions and answered %d" % (
                self.given_up, self.answered)
        return None

    def _start(self):
        from ..workers import can_fork
        self._end(kill=self.owner == os.getpid())
        if not can_fork():
            self.off = "this process cannot fork"
            return
        try:
            ask_r, ask_w = os.pipe()
        except OSError:
            self.off = "no descriptors for the engine's process"
            return
        try:
            got_r, got_w = os.pipe()
        except OSError:
            os.close(ask_r)
            os.close(ask_w)
            self.off = "no descriptors for the engine's process"
            return
        try:
            pid = os.fork()
        except OSError:
            for fd in (ask_r, ask_w, got_r, got_w):
                os.close(fd)
            self.off = "no room for the engine's process"
            return
        if pid == 0:
            try:
                os.close(ask_w)
                os.close(got_r)
                self._serve(ask_r, got_w)
            finally:
                os._exit(0)
        os.close(ask_r)
        os.close(got_w)
        self.pid, self.owner, self.ask, self.got = pid, os.getpid(), ask_w, got_r

    def _serve(self, asks, out):
        """The engine's process: lift what is asked until a function is given up, the
        space is used or the asker is gone. It never returns (workers._worker)."""
        from ..disasm import CodeRange
        from . import OK
        # A Ctrl-C reaches every process of the terminal, and the asker reports it.
        signal.signal(signal.SIGINT, signal.SIG_DFL)
        # Nothing of the asker's is this process's to finish or to close: what the
        # collector would find to end here was the asker's when it forked.
        gc.disable()
        _alone((asks, out))
        _first_to_go()
        timed = _own_limit()
        eng = self.engine
        entry = eng.export("jadart.native.glue:body")
        start = eng.lib.jd_allocated()
        while True:
            ask = _read(asks, _ASK.size)
            if ask is None:
                break
            pc, size, owner, ref, most, levels, depth, lone = _ASK.unpack(ask)
            if timed:
                # The asker ends a lift that takes this long, if it is still there
                # to do it. A second later the process ends by itself: one whose
                # asker was killed is nobody's to end.
                signal.setitimer(signal.ITIMER_REAL,
                                 WAIT + WAIT_A_BYTE * max(size, 0) + 1)
            status, data = eng.ask(entry, (self.tables, CodeRange(pc, size, owner), ref,
                                           bool(lone), most, depth), levels)
            if timed:
                signal.setitimer(signal.ITIMER_REAL, 0)
            last = status != OK or eng.lib.jd_allocated() - start > self.room
            _write(out, _HEAD.pack(status | (_LAST if last else 0), len(data)) + data)
            if last:
                break

    def _end(self, kill=False):
        """Let go of the child: one that said it ends, one that died, or, with `kill`,
        one that is not to be asked again. A child of the process this one was forked
        from is only forgotten."""
        mine = self.owner == os.getpid() and self.pid is not None
        for fd in (self.ask, self.got):
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
        if mine:
            # Ended already, or reaped by the caller's own doing (the number may be
            # another process's by now): then there is nobody to end or to wait for.
            try:
                gone = os.waitpid(self.pid, os.WNOHANG)[0] != 0
            except OSError:
                gone = True
            if kill and not gone:
                try:
                    os.kill(self.pid, signal.SIGKILL)
                except OSError:
                    pass
            if not gone:
                try:
                    os.waitpid(self.pid, 0)
                except OSError:
                    pass
        self.pid = self.owner = self.ask = self.got = None

    def close(self):
        """End the engine's process. The Lifts can still be asked: it starts another."""
        self._end(kill=True)

    def _refuse(self, again=False):
        """Leave in `refused` why the engine that is there is not used, for whoever
        speaks to the user (export): what `off` says, without the class of an error
        and the words every error of the loader begins with, and with what mends a
        library that does not fit its sources where `again` says it is one. Each
        reason is left once in a process."""
        text = self.off
        for lead, put in (("RuntimeError: ", ""),
                          ("the native engine is not loaded: ", ""),
                          ("the native engine ", "it ")):
            if text.startswith(lead):
                text = put + text[len(lead):]
        if again and not text.startswith("the program "):
            text += "; " + AGAIN
        if text not in _said:
            _said.add(text)
            self.refused = text


def start(image, fr, names, pool, arity, entry, returns, selectors, layout, allocs,
          casts, thread, show=None, jobs=None):
    """A Lifts for the tables of one image, as `export` holds them, for `jobs` workers.
    It is off, with the reason in `.off`, where the engine is not to be had for this
    image."""
    global last
    lifts = last = Lifts()
    try:
        from ..workers import can_fork
        from . import switched_off
        # The word is read before every image: a program may set it between two.
        if switched_off():
            lifts.off = "switched off"
            return lifts
        if not can_fork():
            # As for the workers: a process with threads forks none. Said before the
            # engine is loaded, which the thread that does it then owns, and before
            # the tables are handed over, which takes a second or two.
            lifts.off = "this process cannot fork"
            return lifts
    except Exception as e:              # whatever stops it: the export goes on in Python
        lifts.off = "%s: %s" % (type(e).__name__, e)
        return lifts
    engine = _load()
    if isinstance(engine, str):
        lifts.off = engine
        if _found:
            from . import unfit
            lifts._refuse(again=not unfit())
        return lifts
    try:
        from ..disasm import rebaser
        from . import glue
        if engine.broken:
            raise RuntimeError(engine.broken)
        why = engine.changed()
        if why:
            # Not the program the engine was made from, or not as it was given it
            # (native/check.py): this image is Python's, the next is asked again.
            raise RuntimeError("the program is not as the engine has it: " + why)
        if engine.lib.jd_allocated() > MOST_KEPT:
            raise RuntimeError("the engine holds the tables of too many images")
        tables = glue.Tables(image, names, pool, arity, entry, returns, selectors,
                             layout, allocs, casts, thread, show or rebaser(image, fr))
        glue.ready(tables)
        engine.keep(tables)
    except Exception as e:              # whatever stops it: the export goes on in Python
        lifts.off = "%s: %s" % (type(e).__name__, e)
        lifts._refuse()
        return lifts
    lifts.engine, lifts.tables, lifts.room = engine, tables, _room(jobs)
    return lifts
