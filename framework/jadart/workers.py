"""One long job shared among processes, with the answers in the order of the work.

Lifting is Python from end to end, so threads take turns and only processes run at once.
A worker here is a fork: it starts with everything the parent has read, where a fresh
process would read the binary again. Little of the memory stays shared for long, as
CPython counts references in the objects themselves: a worker comes to hold about two
thirds of what the parent does, which is what `automatic` allows for. Where there is no
fork (Windows), or another thread is running, which a fork would leave holding its locks
for ever, the caller does the work itself.

A worker only ever saves time. One that fails at a piece of work, or dies, leaves the
piece to the caller, who does it in its own process and meets there whatever the worker
met: the same error, at the same point, as if there had been no worker.
"""
from __future__ import annotations

import _thread
import gc
import os
import pickle
import selectors
import signal
import struct
import sys
import threading

#: How many pieces the work may be cut in. A piece is handed out as one byte of a pipe
#: all the workers read, which the smallest pipe a system gives holds without a reader.
MAX_PIECES = 256

#: As many workers as are started unasked. Ten were 6 to 11% faster than eight, for a
#: fifth more memory.
MAX_JOBS = 8

#: Where Linux says how much memory a container may take, control groups 2 and 1.
_LIMITS = ("/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes")

_SIZE = struct.Struct("<Q")


def cpus() -> int:
    """How many CPUs this process may run on."""
    try:
        return len(os.sched_getaffinity(0))
    except AttributeError:                      # macOS
        return os.cpu_count() or 1


def _allowed(have: int) -> int:
    """`have`, or the memory limit of the container this runs in where that is less. The
    machine's own size is what a container sees, whatever it was given of it."""
    for name in _LIMITS:
        try:
            with open(name, encoding="ascii") as fh:
                have = min(have, int(fh.read()))
        except (OSError, ValueError):           # no such file, or `max` for no limit
            pass
    return have


def automatic() -> int:
    """How many workers to start when nobody said: one per CPU up to MAX_JOBS, and no
    more than would take a quarter of the machine's memory at what this process holds."""
    jobs = min(cpus(), MAX_JOBS)
    try:
        import resource
        held = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        if sys.platform != "darwin":            # in KB but for macOS
            held <<= 10
        have = _allowed(os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE"))
    except (ImportError, ValueError, OSError, AttributeError):
        return jobs
    return max(1, min(jobs, have // 4 // max(held, 1)))


def can_fork() -> bool:
    # `threading` does not know of a thread started below it, as pytest-xdist's is.
    below = getattr(_thread, "_count", int)()       # all but the main thread
    return hasattr(os, "fork") and threading.active_count() == 1 and not below


def spread(work, pieces: list, jobs: int):
    """Yield the answer for each item of each of `pieces`, a list of lists of items, in
    order: what `work(piece)` gave, a list as long as the piece, worked out in one of
    `jobs` forked processes. An item is None where no worker gave its answer, and is the
    caller's to work out. Close it to stop the workers early."""
    try:
        asks, ask = os.pipe()
    except OSError:                             # out of descriptors
        yield from [None] * sum(map(len, pieces))
        return
    os.write(ask, bytes(range(len(pieces))))
    os.close(ask)                               # so a worker that finds it empty is done
    pids, inbox = {}, {}                        # by the descriptor its answers come on
    sel = selectors.DefaultSelector()
    done: dict = {}

    def leave(fd):
        sel.unregister(fd)
        os.close(fd)
        del inbox[fd]
        try:
            os.waitpid(pids.pop(fd), 0)
        except ChildProcessError:               # the caller has children reaped for it
            pass

    # A collection in a worker would write to every object there is, and so copy all of
    # what the parent read. Set aside, they are not looked at.
    gc.collect()
    gc.freeze()
    try:
        for _ in range(jobs):
            try:
                r, w = os.pipe()
            except OSError:                     # no descriptors for one more
                break
            try:
                pid = os.fork()
            except OSError:                     # no room for one more
                os.close(r)
                os.close(w)
                break
            if pid == 0:
                _worker(work, pieces, asks, w, [r, *inbox])
            os.close(w)
            pids[r], inbox[r] = pid, bytearray()
            sel.register(r, selectors.EVENT_READ)
        for n, piece in enumerate(pieces):
            while n not in done and inbox:
                for key, _ in sel.select():
                    data = os.read(key.fd, 1 << 20)
                    if not data:
                        leave(key.fd)
                        continue
                    buf = inbox[key.fd]
                    buf += data
                    while len(buf) >= 8 and len(buf) >= 8 + _SIZE.unpack_from(buf)[0]:
                        end = 8 + _SIZE.unpack_from(buf)[0]
                        at, got = pickle.loads(bytes(buf[8:end]))
                        done[at] = got
                        del buf[:end]
            got = done.pop(n, None)
            yield from [None] * len(piece) if got is None else got
    finally:
        for pid in pids.values():
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        for fd in list(inbox):
            leave(fd)
        sel.close()
        os.close(asks)
        gc.unfreeze()


def _worker(work, pieces, asks, w, others) -> None:
    """A forked process: answer pieces until none is left, and end without returning,
    so that nothing of the parent's is run, flushed or cleaned up twice."""
    try:
        # A Ctrl-C reaches every process of the terminal, and the parent reports it.
        signal.signal(signal.SIGINT, signal.SIG_DFL)
        # The reading ends of the workers before this one. Held open, they would keep
        # those writing to a parent that is gone.
        for fd in others:
            os.close(fd)
        with open(w, "wb") as out:
            while True:
                b = os.read(asks, 1)
                if not b:
                    break
                try:
                    got = work(pieces[b[0]])
                except Exception:
                    got = None                  # the parent's to do, and to fail at
                data = pickle.dumps((b[0], got), pickle.HIGHEST_PROTOCOL)
                out.write(_SIZE.pack(len(data)))
                out.write(data)
                out.flush()
    finally:
        os._exit(0)
