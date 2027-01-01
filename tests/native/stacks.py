"""stacks.py LIB: the engine starts on a small stack or says why it does not.

The engine measures the stack it is started on and takes its depth from it. A stack
too small for one call must be a RuntimeError at the start, never the end of the
process. Tried on main threads from 256 KB to 8 MB and on threads from 256 KB to
4 MB, each in a process of its own. Prints a line a case and the count of starts
that died; the exit status is 1 if there is one.
"""
import os
import subprocess
import sys
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "..", "..")]

from jadart import native  # noqa: E402

MAIN_KB = (256, 384, 512, 768, 1024, 1280, 1536, 2048, 4096, 8192)
THREAD_KB = (256, 512, 1024, 1536, 2048, 4096)


def go(lib):
    try:
        eng = native.Engine(lib, check_source=False)
    except RuntimeError as e:
        print("refused: %s" % e)
        return
    status, got = eng.call("jdt.crit:t_sum", (0,))
    deep = eng.call("jdt.deep:d_data_eq", (300, 0))
    print("started, deepest %d, stack left %d KB, a call: %s %r, a deep one: %s"
          % (eng.deepest, eng.lib.jd_stack_left() >> 10, status, got, deep[0]))


def one(lib, kb, thread):
    """The last line a start printed, in a process with that much stack."""
    def small():
        import resource
        resource.setrlimit(resource.RLIMIT_STACK, (kb << 10, kb << 10))
    cmd = [sys.executable, "-W", "ignore", os.path.abspath(__file__), lib,
           "thread" if thread else "main", str(kb)]
    done = subprocess.run(cmd, capture_output=True, text=True,
                          preexec_fn=None if thread else small)
    lines = (done.stdout + done.stderr).strip().split("\n")
    return done.returncode, lines[-1]


def main(argv):
    lib = argv[0]
    if len(argv) > 1:
        if argv[1] == "thread":
            threading.stack_size(int(argv[2]) << 10)
            t = threading.Thread(target=go, args=(lib,))
            t.start()
            t.join()
        else:
            go(lib)
        return 0
    bad = 0
    for thread, sizes in ((False, MAIN_KB), (True, THREAD_KB)):
        for kb in sizes:
            code, line = one(lib, kb, thread)
            if not line.startswith(("started", "refused")):
                bad += 1
                line = "DIED (%d): %s" % (code, line)
            print("%s %dK: %s" % ("thread" if thread else "main", kb, line[:150]))
    print("%d starts died" % bad)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
