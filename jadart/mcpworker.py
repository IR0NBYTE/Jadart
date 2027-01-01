"""The processes that do the work of `jadart mcp`.

The server itself never opens a binary. It starts one worker for each, which holds it as
`jadart serve` does (keep.py) and answers one command line at a time. A command line goes
through the parser, the dispatcher and the printers `jadart` itself uses (cli._run), so
what a tool gives is what a shell would have shown.

A worker is a process, not a thread, for three reasons. One that hangs, or that a damaged
binary takes down, is ended and started again while the server goes on. The server
answers a ping while a worker builds its tables. And a worker is never stopped in the
middle of a command and then asked another: tables half built would stay in its session,
and the next answer could be wrong.

A command that reads two files, or writes, gets a worker without a file, which answers it
as a shell would and ends.

The two talk over the worker's stdin and stdout. A command is one line of JSON. An answer
is one line of JSON, which says how long the text is, and then the text. The end of stdin
is the end of the worker, in the middle of a command as well, so no worker outlives the
server, however the server ends.
"""
from __future__ import annotations

import json
import os
import queue
import subprocess
import sys
import threading

#: The longest text of one command, in characters. A listing of every function of the
#: largest app tried is 3 MB. A command that goes on is stopped here, and the answer
#: says so.
MAX_TEXT = 1 << 26

#: What a worker runs. `python -c` puts the current directory on the module path, where a
#: json.py of someone else's can lie, so the path is the server's own before anything is
#: imported.
_START = ("import sys; sys.path[:] = sys.argv.pop().split('\\n'); "
          "from jadart.mcpworker import work; work()")

#: How many calls deeper cli._ask_server stands in a process of its own than `work` does
#: in this one. It is where a client of `jadart serve` measures its `room`.
_DEEPER = 3


# ------------------------------------------------------------------ the worker's side

class _Full(BrokenPipeError):
    """A command wrote more than MAX_TEXT. cli._run lets a broken pipe through, as it
    is how a reader that has had enough ends a command."""


def _tap(fd: int, chunks: list, left: list):
    from .serve import _Tap

    class Tap(_Tap):
        def write(self, s) -> int:
            left[0] -= len(s)
            if left[0] < 0:
                raise _Full()
            return super().write(s)
    return Tap(fd, chunks, False)


def _listen(asked) -> None:
    for line in sys.stdin.buffer:
        asked.put(line)
    _end()                            # the server is gone: so is the reason to go on


def _end() -> None:
    """End this process, in the middle of whatever it does, and those it started."""
    if hasattr(os, "killpg") and os.getpgrp() == os.getpid():
        import signal
        os.killpg(0, signal.SIGKILL)
    os._exit(0)


def _stand_by() -> None:
    """Go on in a child process. This one listens for the end of stdin and waits.

    `export` shares its work among processes it forks, and forks none where a thread
    runs (workers.can_fork), so the process it runs in cannot be the one that listens."""
    asked: queue.SimpleQueue = queue.SimpleQueue()
    child = os.fork() if hasattr(os, "fork") else -1
    if child:
        threading.Thread(target=_listen, args=(asked,), daemon=True).start()
    if child > 0:
        code = os.waitstatus_to_exitcode(os.waitpid(child, 0)[1])
        if code < 0:
            # The server hears of it once nobody holds the pipe, so those the child
            # started end with it.
            os.killpg(0, -code)
        os._exit(code)


#: Where the line of a command may hold a text. In any other option it can name a file or
#: a socket, as in --sigs and --server, and the server sends none of those: it is a
#: client's word. An option not known here is refused with them.
_TEXTS = frozenset((
    "command", "libapp", "color", "class_name", "direction", "filter", "format", "grep",
    "kind_or_pattern", "klass", "library", "offset", "pattern", "selector", "sort",
    "symbol", "targets", "uses"))


def _checked(line):
    """A parsed command line about the file held. Raises InputError where it has a text
    in an option that is not in _TEXTS."""
    from .errors import InputError
    for name, value in vars(line).items():
        values = value if isinstance(value, (list, tuple, set)) else (value,)
        if name not in _TEXTS and any(isinstance(v, str) for v in values):
            raise InputError(f"--{name.replace('_', '-')} can name a file or a socket, "
                             f"and none is opened for a client")
    return line


def _run(argv: list, parser, src, room: int) -> tuple:
    """(what the server is told, the text) of one command line."""
    from . import cli
    from .errors import InputError
    chunks: list = []
    left = [MAX_TEXT]
    saved = sys.stdout, sys.stderr
    sys.stdout, sys.stderr = _tap(1, chunks, left), _tap(2, chunks, left)
    try:
        cli._JSON[0] = cli._asks_json(argv)
        line = parser.parse_args(argv)
        if src is not None:
            _checked(line)
        elif getattr(line, "libapp", None):       # a line of the server's own (`export`)
            from .source import open_source
            src = open_source(line.libapp)
        line.color = "never"
        # Which member of an APK is read is said once, by `info`.
        code = cli._run_with(line, src, (False, False), room,
                             say_member=argv[0] == "info")
    except SystemExit as e:           # the parser refused the line, or it was --help
        code = e.code or 0
    except _Full:
        code = 0
    except InputError as e:
        code = cli._fail(e)
    except Exception:                 # JADART_DEBUG: the traceback was asked for
        import traceback
        left[0] = MAX_TEXT
        traceback.print_exc()
        code = cli.EXIT_INTERNAL
    finally:
        sys.stdout, sys.stderr = saved
    text, err = "", []
    for fd, parts in chunks:
        start = len(text)
        text += "".join(parts).encode("utf-8", "backslashreplace").decode("utf-8")
        if fd == 2:
            err.append((start, len(text)))
    return {"exit": code, "full": left[0] < 0, "err": err}, text


def work() -> None:
    """The worker. Its first line of stdin names the file to hold, and each later one is
    a command line. Where it names none, there is one command, which reads its own."""
    import signal
    signal.signal(signal.SIGINT, signal.SIG_IGN)       # Ctrl-C is the server's to take
    out = os.fdopen(os.dup(1), "wb")
    os.dup2(2, 1)                     # a stray print must not land among the answers

    def tell(head: dict, text: str = "") -> None:
        body = text.encode("utf-8")
        out.write(json.dumps({**head, "bytes": len(body)}).encode("ascii") + b"\n")
        out.write(body)
        out.flush()

    path = json.loads(sys.stdin.buffer.readline() or b"0")
    if path == 0:
        os._exit(0)                   # the server ended before it said
    if path is None:
        tell({"ready": True})
        argv = json.loads(sys.stdin.buffer.readline() or b"0")
        if argv:
            _stand_by()
            from . import cli
            from .serve import headroom
            tell(*_run(argv, cli.build_parser(), None, headroom() - _DEEPER))
        os._exit(0)
    asked: queue.SimpleQueue = queue.SimpleQueue()
    threading.Thread(target=_listen, args=(asked,), daemon=True).start()
    from . import cli, keep
    from .errors import InputError
    from .fill import printable
    from .serve import headroom
    from .source import open_source
    try:
        src = open_source(path)
    except InputError as e:
        tell({"ready": False}, printable(str(e)))
        os._exit(0)                   # not `return`: _listen holds stdin, and an
                                      # interpreter that shuts down wants it back
    keep.open_session(src.data)
    tell({"ready": True})
    parser, room = cli.build_parser(), headroom() - _DEEPER
    while True:
        tell(*_run(json.loads(asked.get()), parser, src, room))


# ------------------------------------------------------------------ the server's side

class Worker:
    """A worker, as the server sees it. `replies` gets a (head, text) for each command
    sent, in order, and None when the process has ended."""

    def __init__(self, path, cwd=None):
        """Start one on the file `path`, read from the directory `cwd`, or on none, for
        one command that reads its own. Raises OSError where the process cannot be
        started."""
        home = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        paths = [home] + [p for p in sys.path if p and p != home]
        env = dict(os.environ, JADART_CACHE="0")       # a server leaves nothing on disk
        notes = env.get("JADART_NOTES")
        if notes:
            # A path in it is from where the server was started, not from `cwd`.
            from .notes import turned_off
            if not turned_off(notes):
                env["JADART_NOTES"] = os.path.join(os.getcwd(), notes)
        self.process = subprocess.Popen(
            [sys.executable, "-c", _START, "\n".join(paths)], cwd=cwd,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            start_new_session=True,   # a group of its own, which `end` can end whole
            env=env,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        self.replies: queue.SimpleQueue = queue.SimpleQueue()
        self.over = False
        threading.Thread(target=self._read, daemon=True).start()
        self.send(path)

    def _read(self) -> None:
        pipe = self.process.stdout
        try:
            for line in pipe:
                head = json.loads(line)
                body = pipe.read(head["bytes"])
                if len(body) < head["bytes"]:
                    break
                self.replies.put((head, body.decode("utf-8")))
        except (OSError, ValueError):
            pass                      # it was ended while it wrote
        self.process.wait()
        self.over = True
        self.replies.put(None)

    def send(self, what) -> None:
        try:
            self.process.stdin.write(json.dumps(what).encode("ascii") + b"\n")
            self.process.stdin.flush()
        except (OSError, ValueError):
            pass                      # it has ended: `replies` says so

    def kill(self) -> None:
        """End the process, with those it started, without a wait."""
        if self.over:
            return
        try:
            import signal
            os.killpg(self.process.pid, signal.SIGKILL)
        except (AttributeError, OSError):              # no groups here, or it has ended
            self.process.kill()

    def end(self) -> None:
        self.kill()
        self.process.wait()

    def why_ended(self) -> str:
        code = self.process.wait()
        if code >= 0:
            return f"exit code {code}"
        import signal
        try:
            return signal.Signals(-code).name
        except ValueError:
            return f"signal {-code}"
