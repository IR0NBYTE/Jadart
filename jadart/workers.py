"""Shares one long job among processes and gives the answers in the order of the work.

Lifting is all Python, so threads would take turns and only processes run at once. A
worker is a fork: it starts with everything the parent has read, where a fresh process
would read the binary again. Little of that memory stays shared for long, because CPython
counts references in the objects themselves, and `automatic` allows for that. Where there
is no fork (Windows) or another thread is running, whose locks a fork would leave held for
ever, the caller does the work itself.

A worker that fails at a piece of work, or dies, leaves the piece to the caller. The
caller does it in its own process and meets the same error at the same point as if there
had been no worker.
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

#: The most pieces the work may be cut into. A piece is one byte in a pipe all the workers
#: read, and the smallest pipe a system gives holds this many without a reader.
MAX_PIECES = 256

#: The most workers started unasked: four pieces each. All but a fiftieth of the CPU
#: time of an export is the workers', so each CPU up to here shortens it. With more,
#: the pieces are too few to even out, and the longest one decides when the export
#: ends (docs/performance.md).
MAX_JOBS = MAX_PIECES // 4

#: Where Linux says how much memory a container may take: control groups 2, then 1.
_LIMITS = ("/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes")

#: Where it says how much CPU time: control groups 2 in one file, `quota period` with
#: `max` for no limit, then 1 in two, with -1 for none.
_QUOTAS = (("/sys/fs/cgroup/cpu.max",),
           ("/sys/fs/cgroup/cpu/cpu.cfs_quota_us",
            "/sys/fs/cgroup/cpu/cpu.cfs_period_us"))

_SIZE = struct.Struct("<Q")


def cpus() -> int:
    """How many CPUs this process may run on. On macOS that is every core, the
    efficiency cores with the rest: a worker on a slow core takes fewer pieces from the
    queue, and the pieces handed out last are small (export._pieces)."""
    try:
        return len(os.sched_getaffinity(0))
    except AttributeError:                      # macOS
        return os.cpu_count() or 1


def _quota(have: int) -> int:
    """`have`, or the CPUs that the CPU time the container this runs in may take comes
    to, rounded up, where that is less. A container given the time of two CPUs on a
    machine of 32 is still listed all 32 to run on, and 32 workers there would take
    the memory of 32 to do the work of two."""
    for names in _QUOTAS:
        try:
            words = []
            for name in names:
                with open(name, encoding="ascii") as fh:
                    words += fh.read().split()
            quota, period = int(words[0]), int(words[1])
        except (OSError, ValueError, IndexError):   # no such file, or `max`
            continue
        if quota > 0 and period > 0:
            have = min(have, -(-quota // period))
    return have


def _allowed(have: int) -> int:
    """`have`, or the memory limit of the container this runs in where that is less.
    Inside a container the system reports the whole machine's memory."""
    for name in _LIMITS:
        try:
            with open(name, encoding="ascii") as fh:
                have = min(have, int(fh.read()))
        except (OSError, ValueError):           # no such file, or `max` for no limit
            pass
    return have


def memory() -> int:
    """The bytes of memory there are: the machine's, or the container's where that is
    less. Where the system does not say, an OSError, ValueError or AttributeError."""
    return _allowed(os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE"))


def automatic() -> int:
    """How many workers to start when nobody said: one per CPU up to MAX_JOBS, and no
    more than fit in a quarter of the machine's memory if each holds what this process
    does. At least one.

    A worker comes to hold less than that, and not much less: at the end of an export
    the memory of its own was 58% to 67% of what the parent held at the fork with four
    workers, and 78% with two (docs/performance.md)."""
    jobs = _quota(min(cpus(), MAX_JOBS))
    try:
        import resource
        held = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        if sys.platform != "darwin":            # in KB but for macOS
            held <<= 10
        have = memory()
    except (ImportError, ValueError, OSError, AttributeError):
        return jobs
    return max(1, min(jobs, have // 4 // max(held, 1)))


def can_fork() -> bool:
    # `threading` does not know of a thread started through `_thread`, as pytest-xdist's
    # is.
    below = getattr(_thread, "_count", int)()       # all but the main thread
    return hasattr(os, "fork") and threading.active_count() == 1 and not below


def spread(work, pieces: list, jobs: int, order=None):
    """Yield the answer for each item of each of `pieces`, a list of lists of items, in
    order. `work(piece)` runs in one of `jobs` forked processes and gives a list as long
    as the piece.

    `order` is the order the workers take the pieces in, as indexes into `pieces`: the
    order they are in where it is not given. The answers come in the order of `pieces`
    whatever it is, and a piece it leaves out is the caller's.

    An item is None where no worker gave its answer, and is the caller's to work out.
    Close the generator to stop the workers early."""
    try:
        asks, ask = os.pipe()
    except OSError:                             # out of descriptors
        yield from [None] * sum(map(len, pieces))
        return
    os.write(ask, bytes(range(len(pieces)) if order is None else order))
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

    # A collection in a worker would write to every object the parent read, and so copy
    # them all. Frozen objects are not looked at.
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
    """A forked process: answer pieces until none is left. It ends without returning,
    so that nothing of the parent's is run, flushed or cleaned up twice."""
    try:
        # A Ctrl-C reaches every process of the terminal, and the parent reports it.
        signal.signal(signal.SIGINT, signal.SIG_DFL)
        # The reading ends of the workers before this one. Held open, they would keep
        # those workers writing to a parent that is gone.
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
