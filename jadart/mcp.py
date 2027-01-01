"""`jadart mcp`: answers an agent's questions over the Model Context Protocol.

The client starts this process, writes one JSON message a line to its stdin and reads one
JSON message a line from its stdout. Nothing else reaches that stdout: the descriptor is
taken aside at the start and descriptor 1 is pointed at stderr.

The main thread reads the messages and never waits for work, so a ping, a list or a
cancel is answered at once. A tool call gets a thread of its own. It asks the worker of
its file (mcpworker.py) for one command line after another and waits for its turn and for
the text, and while it waits it sees that it was cancelled, that it has taken too long, or
that the client should hear it is still at work.

The text of every command is kept, up to a limit, so the next page of an answer, or the
same question again, costs nothing. It is dropped when the file changes: size, times and
inode are compared at each question.

A question that was cancelled leaves its command running. It is mostly tables that the
next question needs, and a client that gave up often asks again, so what it prints is kept
as well. Only when another question has waited for it for GRACE seconds is the worker
ended and started again.

What the tools are is in mcptools.py, and which files they may be asked about in
mcpfiles.py.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import queue
import re
import shlex
import sys
import threading
import time
from collections import OrderedDict, deque

from . import __version__
from .errors import InputError
from .fill import printable
from .mcpfiles import App, Files, noted
from .mcptools import (COMMON, INSTRUCTIONS, MAX_PAGE, PAGE, PROMPTS, TOOLS, WARM, Refused,
                       Said, pages)
from .mcpworker import MAX_TEXT, Worker
from .pattern import alternatives

#: The revisions of the protocol that open with a handshake, oldest first, and the one
#: where each request says which revision it is in.
HANDSHAKE = ("2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25")
STATELESS = "2026-07-28"

#: The longest message read, in bytes. A question is a few hundred.
MAX_LINE = 1 << 20
#: The longest argument of a tool, in characters. A name is compared with every name
#: there is, part by part. The longest of twelve apps has 216.
MAX_WORD = 4000
#: How many characters of earlier answers are kept, over all files.
MAX_KEPT = 1 << 26
#: How many tool calls may be in work at once.
MAX_CALLS = 64
#: Where a line of a listing is cut. The longest string in the apps tried is 534,580
#: characters.
WIDE = 300
#: How often a waiting call looks up, in seconds, how often it tells a client that asked
#: for progress that it is still at work, and how long a cancelled command may keep
#: others waiting.
TICK, BEAT, GRACE = 0.25, 5.0, 15.0
#: How long a client has to be quiet about a file, in seconds, before anything is built
#: ahead for it. A script asks again at once, and an agent thinks for longer.
PAUSE = 1.0

#: The error codes of JSON-RPC, and two of the protocol: a resource that is not there, up
#: to the last revision with a handshake, and a revision not spoken here, since.
_PARSE, _REQUEST, _METHOD, _PARAMS = -32700, -32600, -32601, -32602
_NO_RESOURCE, _NO_REVISION = -32002, -32022

#: What a request and a result say of themselves in `_meta` since STATELESS.
_META = "io.modelcontextprotocol/"
#: How long a client may keep a list, in milliseconds. None changes while this runs, but
#: the next start can be of a newer jadart.
_KEEP = 300_000


class _Bad(Exception):
    """A message answered with a protocol error: its code, its text and its data."""

    def __init__(self, code: int, text: str, data=None):
        super().__init__(text)
        self.code, self.data = code, data


class _Gone(Exception):
    """The client no longer wants the answer."""


# ------------------------------------------------------------------ work on one file

class _Call:
    """A tool call in work. `tick` is what it runs while it waits."""

    def __init__(self, server, rid=None, token=None, revision=HANDSHAKE[0]):
        self.server, self.rid, self.token = server, rid, token
        self.revision = revision
        self.gone = False
        self.began = self.told = time.monotonic()

    def tick(self, doing: str) -> None:
        now = time.monotonic()
        if self.gone:
            raise _Gone()
        if now - self.began > self.server.seconds:
            raise Refused(f"no answer in {self.server.seconds:g} s ({doing}), so it was "
                          f"given up. Ask for less, or start the server with a longer "
                          f"--timeout.")
        if self.token is not None and now - self.told >= BEAT:
            self.told = now
            self.server.progress(self, now - self.began, doing)


class _Held:
    """One file and the worker that has it loaded, if it has one. Its worker answers one
    command at a time, in the order asked.

    The worker is the business of the call whose turn it is, which is the first of
    `queue`. All others end it through `end_idle`, and never while a call waits for it."""

    def __init__(self, server, app: App, stamp: tuple):
        self.server, self.app, self.stamp = server, app, stamp
        self.worker = None
        self.warmed = self.dropped = False
        #: The command whose answer nobody took: (argv, since when).
        self.owed = None
        self.queue: deque = deque()
        self.moved = threading.Condition()
        #: How many calls of the client are at work on this file, and when one last came
        #: or was answered.
        self.busy, self.used = 0, time.monotonic()

    def ask(self, argv: tuple, line: str, call) -> tuple:
        """(text, exit code, where stderr is in it) of a command line about this file."""
        key = argv, noted()           # taken before the command reads the notes
        got = self.server.kept(self, key)
        if got is None:
            with self._turn(call):
                got = (self.server.kept(self, key) or self._owed(key, line, call)
                       or self._run(key, line, call))
            self.server.keep(self, key, got)
        return got

    @contextlib.contextmanager
    def _turn(self, call):
        me = object()
        with self.moved:
            self.queue.append(me)
        try:
            while True:
                with self.moved:
                    if self.moved.wait_for(lambda: self.queue[0] is me, TICK):
                        break
                call.tick("waiting for an earlier question")
            yield
        finally:
            with self.moved:
                self.queue.remove(me)
                self.moved.notify_all()
            if self.dropped:
                self.end_idle()

    def _owed(self, key, line, call):
        """Take the answer of a command that was given up, so that the worker is free.
        Returns it where `key` asks the same."""
        if self.owed is None:
            return None
        what, since = self.owed
        replies = self.worker.replies
        while True:
            try:
                got = self._took(what[0], replies.get(timeout=TICK))
                self.server.keep(self, what, got)
                return got if what == key else None
            except queue.Empty:
                pass
            except Refused:
                return None           # the worker ended: a new one answers
            if what != key and time.monotonic() - since > GRACE:
                self.end()
                return None
            try:
                call.tick(line)
            except Refused:           # out of time, as in _run
                self.end()
                raise

    def _run(self, key, line, call) -> tuple:
        argv = key[0]
        if self.worker and self.worker.over:
            self.end()                # it ended while nobody asked: no answer is lost
        if self.worker is None:
            self._start(call)
        self.worker.send(argv)
        replies = self.worker.replies
        self.owed = key, time.monotonic()
        while True:
            try:
                return self._took(argv, replies.get(timeout=TICK))
            except queue.Empty:
                pass
            try:
                call.tick(line)
            except _Gone:
                self.owed = key, time.monotonic()
                raise
            except Refused:           # out of time: the worker is not to be trusted with
                self.end()            # the next question either
                raise

    def _start(self, call) -> None:
        self.server.make_room(self)
        try:
            self.worker = Worker(self.app.path, self.app.cwd)
        except OSError as e:
            raise Refused(f"cannot start a process to read the file: {e}") from None
        replies = self.worker.replies
        while True:
            try:
                reply = replies.get(timeout=TICK)
                break
            except queue.Empty:
                pass
            try:
                call.tick("reading the file")
            except BaseException:
                self.end()            # it has said nothing yet: nothing is lost
                raise
        if reply is None or not reply[0]["ready"]:
            how = self.end()
            raise Refused(reply[1] if reply else
                          f"the process reading the file ended ({how})")
        try:
            if self.app.path and self.app.stamp() != self.stamp:
                raise Refused(f"{printable(self.app.name)} changed on disk while it was "
                              f"read. Ask again.")
        except (Refused, InputError):
            self.end()                # an answer is of one file, not of two
            raise

    def _took(self, argv, reply) -> tuple:
        """What the worker answered. Raises Refused where it ended instead."""
        self.owed = None
        if reply is None:
            how = self.end()
            if how == "SIGKILL":      # nothing here sent it
                how += ", as the system ends one that takes too much memory"
            raise Refused(f"the process reading the file ended ({how}) while it ran "
                          f"`{argv[0]}`. The next question starts another; if this one "
                          f"ends it again, ask for less.")
        head, text = reply
        if head["full"]:
            text += f"\n[stopped here: the command printed more than {MAX_TEXT:,} "\
                    f"characters]\n"
        if head["exit"] == 3:
            self.end()                # what failed inside may have left half a table
        return text, head["exit"], tuple(map(tuple, head["err"]))

    def end(self) -> str:
        """End the worker. Returns how it ended."""
        worker, self.worker, self.owed = self.worker, None, None
        if worker is None:
            return "ended"
        worker.end()
        return worker.why_ended()

    def end_idle(self) -> None:
        """End the worker unless a call has it or waits for it."""
        with self.moved:
            if not self.queue:
                self.end()

    def drop(self) -> None:
        """End the worker once it has answered what it was asked: the file changed."""
        self.dropped = True           # first: a call that ends now looks at it
        self.end_idle()

    @contextlib.contextmanager
    def at_work(self):
        """Around a call of the client: nothing is built ahead meanwhile."""
        with self.moved:
            self.busy += 1
        try:
            yield
        finally:
            with self.moved:
                self.busy -= 1
                self.used = time.monotonic()

    def warm(self) -> None:
        """Build, while the client thinks, what most next questions need. A command that
        has begun is not stopped, so a question may wait for the end of one. The answer
        of a cancelled question is left to the client: it is not to be ended for this."""
        for command, words, opts in WARM:
            while self.busy or self.owed or time.monotonic() - self.used < PAUSE:
                time.sleep(TICK)
            if self.dropped or self.worker is None:     # another file needed the room
                return
            with contextlib.suppress(Refused, InputError):
                self.ask(*self.line(command, words, opts), _Call(self.server))

    def line(self, command: str, words, opts) -> tuple:
        """A command line about this file: as the worker is sent it, and as a reader is
        shown it.

        The words come last and behind `--`. They are the client's, or out of the
        binary, and one that starts with a dash would else be read as an option, which
        can name a file."""
        argv = (command, *opts, "--", self.app.path, *words)
        return argv, _typed(command, self.app.name, *words, *opts)


class _Alone(_Held):
    """What runs a command that reads its files itself (`diff`), or writes (`export`):
    one at a time, each in a process that ends with it."""

    def __init__(self, server):
        super().__init__(server, App("", None), ())

    def run(self, cwd, argv: tuple, line: str, call) -> tuple:
        with self._turn(call):
            self.app = App("", None, cwd)
            try:
                return self._run((argv, None), line, call)
            finally:
                self.end()


def _typed(*words) -> str:
    """A command line as it would be typed, with nothing in it that would not show."""
    return " ".join(["jadart", *(shlex.quote(printable(w)[:200]) for w in words)])


# ------------------------------------------------------------------ the page

def page(said: Said, a: dict, narrow: bool = False) -> tuple:
    """The part of an answer the client gets: a line that says which part it is, the
    lines, and where there are more, a line that says how many and how to go on. With it,
    whether that is all of the answer.

    The first line is always ours, whatever the binary holds, and a line is never cut
    without saying so."""
    lines = said.text.split("\n")
    if not lines[-1]:
        lines.pop()
    what = "line" if len(lines) == 1 else "lines"
    find, among = a.get("grep"), ""
    if find:
        every = len(lines)
        for texts in ([find], alternatives(find)):
            kept = [f"{n}: {x}" for n, x in enumerate(lines, 1)
                    if any(t.lower() in x.lower() for t in texts)]
            if kept or not texts:
                break
        named = " or ".join(repr(printable(t)[:80]) for t in texts or [find])
        among = f" with {named[:400]} in, of {every:,}"
        lines = kept
        what = "line" if len(lines) == 1 else "lines"
    if narrow:
        lines = [x if len(x) <= WIDE else
                 f"{x[:WIDE]} [... {len(x) - WIDE:,} more characters]" for x in lines]
    mark = hashlib.sha256("\n".join(lines).encode("utf-8", "replace")).hexdigest()[:6]
    first, col = _start_of(a.get("cursor"), mark, len(lines))
    left = max(200, min(a.get("max_chars", PAGE), MAX_PAGE))
    out, at = [], first
    while at < len(lines):
        x = lines[at][col:]
        if len(x) >= left:
            if out:
                break                 # it begins the next page
            out.append(x[:left])      # longer than a page by itself: cut inside
            col += left
            break
        out.append(x)
        left -= len(x) + 1
        at, col = at + 1, 0
    where = f"{len(lines):,} {what}{among}"
    more = len(lines) - at
    if first or more:
        where = f"{first + 1:,}-{at + (col > 0):,} of {where}"
    if more:
        cursor = f"{at + 1}+{col}.{mark}" if col else f"{at + 1}.{mark}"
        where += f'; more with cursor "{cursor}"'
        left = f"{more - (col > 0):,} more line{'s' * (more - (col > 0) != 1)}"
        if col:
            left = f"the rest of this line and {left}"
        out.append(f"[{left}: the same call with cursor \"{cursor}\"]")
    part = f", {said.part}" if said.part else ""
    line = said.line if len(said.line) <= 1000 else said.line[:1000] + " [...]"
    return ("\n".join([f"$ {line}{part}   [{where}]", *out]),
            not (first or more or find))


def _start_of(cursor, mark: str, n: int) -> tuple:
    """(line, column) a cursor stands for, from 0."""
    if cursor is None:
        return 0, 0
    m = re.fullmatch(r"\s*(\d{1,9})(?:\+(\d{1,9}))?(?:\.([0-9a-f]{6}))?\s*", cursor)
    if not m:
        raise Refused(f"{cursor[:80]!r} is no cursor: give the one the last line of a "
                      f"cut answer shows, or a line number")
    line, col, its = m.groups()
    if its not in (None, mark):
        raise Refused("that cursor is of another answer: the other arguments must be "
                      "those of the call it came from, and the file the same. Leave the "
                      "cursor out to begin again.")
    if n and not 1 <= int(line) <= n:
        raise Refused(f"there is no line {line}: the answer has {n:,}")
    return int(line) - 1 if n else 0, int(col or 0)


# ------------------------------------------------------------------ the arguments

def _given(tool, args: dict) -> dict:
    """The arguments of a call, checked against what the tool takes. A number or a yes
    typed as text is taken, and an empty text is one left out: clients send both."""
    takes, out = {**tool.takes, **COMMON}, {}
    for name, value in args.items():
        if name not in takes:
            raise Refused(f"{tool.name} takes no {str(name)[:80]!r}. It takes: "
                          f"{', '.join(takes)}.")
        if value is None or value == "":
            continue
        if isinstance(value, str) and len(value) > MAX_WORD:
            raise Refused(f"{name} is longer than {MAX_WORD:,} characters: give a part "
                          f"of it")
        kind = takes[name]["type"]
        if kind == "string" and type(value) in (int, float):
            value = str(value)
        elif kind == "integer" and isinstance(value, str) and value.strip().isdecimal():
            value = int(value[:18])
        elif kind == "integer" and type(value) is float and value.is_integer():
            value = int(value)
        elif kind == "boolean" and value in ("true", "false"):
            value = value == "true"
        if type(value) is not {"string": str, "integer": int, "boolean": bool}[kind]:
            its = {list: "an array", dict: "an object"}.get(type(value)) or repr(value)
            raise Refused(f"{name} is to be of type {kind}, not {its[:80]}")
        if value not in takes[name].get("enum", (value,)):
            raise Refused(f"{name} is one of {', '.join(takes[name]['enum'])}, not "
                          f"{value[:80]!r}")
        out[name] = value
    for name in tool.needs:
        if name not in out:
            raise Refused(f"{tool.name} needs {name}: {takes[name]['description']}")
    return out


class _Ask:
    """What a tool is given to run command lines with (mcptools.py)."""

    def __init__(self, server, helds: list, call: _Call):
        self.server, self.helds, self.call = server, helds, call
        self.held = held = helds[0]
        self.name = printable(held.app.name)
        #: How a client may write the file, where a command line has it.
        self.names = {held.app.name, held.app.path, os.path.basename(held.app.path)}
        self.writes = False

    def _said(self, argv, line) -> Said:
        text, code, err = self.held.ask(argv, line, self.call)
        return Said(text, code, line, err=err)

    def __call__(self, command: str, *words, opts=()) -> Said:
        return self._said(*self.held.line(command, words, opts))

    def typed(self, words: list) -> Said:
        """A command line with options of the client's. The worker refuses those that
        can name a file (mcpworker._TEXTS)."""
        if words == ["--help"]:
            return self._said(("--help",), "jadart --help")
        app = self.held.app
        return self._said((words[0], app.path, *words[1:]),
                          _typed(words[0], app.name, *words[1:]))

    def apart(self, command: str, *words, opts=()) -> Said:
        """A command that reads its files itself, in a process of its own."""
        apps = [h.app for h in self.helds]
        cwd, paths = apps[0].cwd, [app.path for app in apps]
        if any(app.cwd != cwd for app in apps):
            cwd = None
            paths = [os.path.abspath(os.path.join(app.cwd or "", app.path))
                     for app in apps]
        argv = (command, *opts, "--", *paths, *words)
        line = _typed(command, *(app.name for app in apps), *words, *opts)
        key = (argv, noted(), *(h.stamp for h in self.helds[1:]))
        got = self.server.kept(self.held, key)
        if got is None:
            got = self.server.alone.run(cwd, argv, line, self.call)
            if not self.writes:
                self.server.keep(self.held, key, got)
        text, code, err = got
        return Said(text, code, line, err=err)

    def new(self, name: str) -> str:
        """The path under --out of a file or directory that is not there yet."""
        self.writes = True
        return self.server.files.new(name)


# ------------------------------------------------------------------ the server

class Server:
    def __init__(self, files: Files, out: int, seconds: float, most_open: int):
        self.files, self.out = files, out
        self.seconds, self.most_open = seconds, most_open
        self.tools = {t.name: t for t in TOOLS
                      if (files.out or not t.writes)
                      and (files.several or t.files == ("file",))}
        self.pages = pages()
        self.revision = None          # of the last handshake
        self.seen = ""                # of the last request that said or had one
        self.calls: dict = {}         # id -> _Call, for the ones in work
        self.listens: dict = {}       # id -> revision, for a client that waits for news
        self.owing = 0                # answers still to be written
        self.held: dict = {}          # App -> _Held
        self.alone = _Alone(self)
        self.texts: OrderedDict = OrderedDict()
        self.size = 0
        self.lock = threading.RLock()
        self.writing = threading.Lock()

    # -- what is kept

    def kept(self, held: _Held, argv: tuple):
        with self.lock:
            got = self.texts.get((held, argv))
            if got is not None:
                self.texts.move_to_end((held, argv))
            return got

    def keep(self, held: _Held, argv: tuple, got: tuple) -> None:
        if got[1] == 3:
            return                    # a bug, or no memory: the next try may do better
        with self.lock:
            if held.dropped or (held, argv) in self.texts:
                return
            self.size += len(got[0])
            self.texts[held, argv] = got
            while self.size > MAX_KEPT and len(self.texts) > 1:
                self.size -= len(self.texts.popitem(last=False)[1][0])

    def make_room(self, new: _Held) -> None:
        """End the workers used longest ago until one more may start. One that is at
        work is left to finish."""
        with self.lock:
            idle = sorted((h for h in self.held.values() if h.worker and h is not new),
                          key=lambda h: h.used)
            for h in idle[:max(0, len(idle) + 1 - self.most_open)]:
                h.end_idle()

    def hold(self, app: App) -> tuple:
        """(the _Held of a file, whether the file changed since it was last asked
        about)."""
        stamp = app.stamp()
        with self.lock:
            old = self.held.get(app)
            if old and old.stamp == stamp:
                old.used = time.monotonic()
                return old, False
            if old:
                old.drop()
                for key in [k for k in self.texts if k[0] is old]:
                    self.size -= len(self.texts.pop(key)[0])
            self.held[app] = new = _Held(self, app, stamp)
            return new, old is not None

    # -- messages

    def run(self, source: int) -> int:
        """Answer what comes in on the descriptor `source` until it ends."""
        try:
            for line in _lines(source):
                if line is None:
                    self._write(self._wrong(None, _Bad(
                        _REQUEST, f"a message of over {MAX_LINE:,} bytes was not read")))
                elif line.strip():
                    self._take(line)
            # The client asks nothing more. What it did ask is answered as long as it
            # reads, so requests can come from a file; a client that is gone reads not.
            while self.owing and not _unread(self.out):
                time.sleep(TICK / 5)
            for rid in list(self.listens):
                self._write(self._result(rid, self._news(rid), self.listens[rid]))
            return 0
        finally:
            self._end_workers()

    def _end_workers(self, wait: bool = True) -> None:
        for call in list(self.calls.values()):
            call.gone = True          # what it says of its worker's end is not the cause
        for h in [self.alone, *self.held.values()]:
            worker = h.worker
            if worker:
                worker.end() if wait else worker.kill()

    def _write(self, message) -> None:
        """Send one message, or nothing for None: a call that was cancelled."""
        if message is None:
            return
        raw = memoryview(json.dumps(message, separators=(",", ":")).encode("ascii")
                         + b"\n")
        with self.writing:
            try:
                while raw:
                    raw = raw[os.write(self.out, raw):]
            except OSError:
                # The client closed its end. The main thread may wait on a stdin that
                # is still open, so the process ends here.
                self._end_workers(wait=False)
                os._exit(0)

    def _take(self, raw: bytes) -> None:
        try:
            message = json.loads(raw.decode("utf-8"), parse_constant=_no_number,
                                 parse_int=_int, parse_float=_float)
        except (ValueError, RecursionError):
            return self._write(self._wrong(None, _Bad(_PARSE, "the line is not JSON")))
        if isinstance(message, list):
            return self._batch(message)
        answer = self._one(message, self._write)
        if answer is not _LATER:
            self._write(answer)

    def _batch(self, messages: list) -> None:
        """An array of messages, which only the 2025-03-26 revision has. The answers go
        back in one array when all are there."""
        if self.revision != "2025-03-26" or not messages:
            why = ("an empty batch" if not messages else "this revision of the "
                   "protocol has no batches: send one message a line")
            return self._write(self._wrong(None, _Bad(_REQUEST, why)))
        answers: list = []
        waits = [1]
        lock = threading.Lock()

        def add(answer) -> None:
            with lock:
                if answer is not None:
                    answers.append(answer)
                waits[0] -= 1
                done = not waits[0]
            if done and answers:
                self._write(answers)
        for message in messages:
            with lock:
                waits[0] += 1
            if isinstance(message, dict) and message.get("method") == "initialize":
                add(self._wrong(message.get("id"), _Bad(
                    _REQUEST, "initialize cannot be part of a batch")))
                continue
            answer = self._one(message, add)
            if answer is not _LATER:
                add(answer)
        add(None)

    def _one(self, message, later):
        """The answer to one message: a message, None where there is none, or _LATER
        where `later` is called with it (with None if the call was cancelled)."""
        rid = message.get("id") if isinstance(message, dict) else None
        if type(rid) not in (str, int, float):
            rid = None
        try:
            if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
                raise _Bad(_REQUEST, 'not a JSON-RPC 2.0 message ("jsonrpc": "2.0")')
            method, params = message.get("method"), message.get("params")
            if not isinstance(method, str):
                if "result" in message or "error" in message:
                    return None       # an answer: this server asks nothing
                raise _Bad(_REQUEST, "the message has no method")
            if "id" not in message:
                self._notice(method, params)
                return None
            if rid is None:
                raise _Bad(_REQUEST, "an id is a string or a number")
            if params is None:
                params = {}
            if not isinstance(params, dict):
                raise _Bad(_PARAMS, "params is to be an object")
            return self._request(method, params, rid, later)
        except _Bad as e:
            return self._wrong(rid, e)

    def _notice(self, method: str, params) -> None:
        """A notification. It gets no answer, whatever is wrong with it."""
        if method == "notifications/cancelled" and isinstance(params, dict):
            rid = params.get("requestId")
            if type(rid) not in (str, int, float):
                return
            with self.lock:
                call = self.calls.get(rid)
                if call:
                    call.gone = True
                self.listens.pop(rid, None)

    def _revision_of(self, params: dict) -> str:
        """The revision a request is in: the one it names, or that of the handshake. A
        client of STATELESS names it in each request and shakes no hands."""
        meta = params.get("_meta")
        meta = meta if isinstance(meta, dict) else {}
        asked = meta.get(_META + "protocolVersion")
        if asked is None:
            if self.revision is None:
                raise _Bad(_PARAMS, f"say which revision of the protocol you speak: "
                                    f"send initialize first, or give each request "
                                    f"_meta[\"{_META}protocolVersion\"]")
            return self.revision
        if asked not in (STATELESS, *HANDSHAKE):
            raise _Bad(_NO_REVISION, "Unsupported protocol version", {
                "supported": [STATELESS, *reversed(HANDSHAKE)],
                "requested": str(asked)[:80]})
        if asked == STATELESS and not isinstance(
                meta.get(_META + "clientCapabilities"), dict):
            raise _Bad(_PARAMS, f"_meta[\"{_META}clientCapabilities\"] is missing")
        return asked

    def _request(self, method: str, params: dict, rid, later):
        if method == "initialize":
            return self._result(rid, self._initialize(params), self.revision)
        named = isinstance(params.get("_meta"), dict) and (
            _META + "protocolVersion" in params["_meta"])
        if method == "ping" and not named:
            return self._result(rid, {}, self.revision or HANDSHAKE[0])
        self.seen = revision = self._revision_of(params)
        if method == "tools/call":
            return self._call(params, rid, revision, later)
        if method == "prompts/get":
            return self._result(rid, self._prompt(params), revision)
        if revision == STATELESS and method == "subscriptions/listen":
            return self._listen(rid, revision)
        lists = {
            "tools/list": lambda: {"tools": [self._tool(t, revision)
                                             for t in self.tools.values()]},
            "prompts/list": lambda: {"prompts": [self._asked(p, revision)
                                                 for p in PROMPTS]},
            "resources/list": lambda: {"resources": self._resources(revision)},
            "resources/templates/list": lambda: {"resourceTemplates": []},
            "resources/read": lambda: self._read(params, revision),
        }
        if revision == STATELESS:
            lists["server/discover"] = lambda: {
                "supportedVersions": [STATELESS, *reversed(HANDSHAKE)],
                "capabilities": _OFFERS, "instructions": INSTRUCTIONS}
        if method not in lists:
            raise _Bad(_METHOD, f"no method {method[:80]!r} here")
        if params.get("cursor") is not None:
            raise _Bad(_PARAMS, "the list has one page: no cursor belongs to it")
        out = lists[method]()
        if revision == STATELESS:
            out.update(ttlMs=_KEEP, cacheScope="public")
        return self._result(rid, out, revision)

    def _initialize(self, params: dict) -> dict:
        asked = params.get("protocolVersion")
        if not isinstance(asked, str):
            raise _Bad(_PARAMS, "initialize needs protocolVersion")
        self.seen = self.revision = asked if asked in HANDSHAKE else HANDSHAKE[-1]
        return {"protocolVersion": self.revision, "capabilities": _OFFERS,
                "serverInfo": self._about(self.revision), "instructions": INSTRUCTIONS}

    def _about(self, revision: str) -> dict:
        about = {"name": "jadart", "version": __version__}
        if revision >= "2025-06-18":
            about["title"] = "Jadart"
        if revision >= "2025-11-25":
            about["description"] = "Decompiles Flutter apps, and leaves a gap a gap"
            about["websiteUrl"] = "https://github.com/IR0NBYTE/Jadart"
        return about

    def _result(self, rid, result: dict, revision: str) -> dict:
        if revision == STATELESS:
            result = {"resultType": "complete", **result, "_meta": {
                **result.get("_meta", {}), _META + "serverInfo": self._about(revision)}}
        return {"jsonrpc": "2.0", "id": rid, "result": result}

    def _tool(self, t, revision: str) -> dict:
        """A tool as a revision of the protocol describes one."""
        takes = {**t.takes, **COMMON}
        if not self.files.several or t.files != ("file",):
            del takes["file"]
        out = {"name": t.name, "description": t.about,
               "inputSchema": {"type": "object", "properties": takes,
                               "required": list(t.needs),
                               "additionalProperties": False}}
        if revision >= "2025-03-26":
            out["annotations"] = {"title": t.title, "readOnlyHint": not t.writes,
                                  "openWorldHint": False}
            if t.writes:              # what is there is never written over
                out["annotations"].update(destructiveHint=False, idempotentHint=False)
        if revision >= "2025-06-18":
            out["title"] = t.title
        return out

    def _asked(self, p, revision: str) -> dict:
        """A prompt, as a revision of the protocol describes one."""
        out = {"name": p.name, "description": p.about, "arguments": [
            {"name": name, "description": about, "required": must}
            for name, about, must in p.takes if name != "file" or self.files.several]}
        if revision >= "2025-06-18":
            out["title"] = p.title
        return out

    def _prompt(self, params: dict) -> dict:
        name, given = params.get("name"), params.get("arguments") or {}
        p = next((p for p in PROMPTS if p.name == name), None)
        if p is None:
            raise _Bad(_PARAMS, f"no prompt {str(name)[:80]!r}: the prompts are "
                                f"{', '.join(p.name for p in PROMPTS)}")
        takes = {name: must for name, _about, must in p.takes}
        if not isinstance(given, dict) or not all(
                k in takes and isinstance(v, str) for k, v in given.items()):
            raise _Bad(_PARAMS, f"arguments is to be an object of texts, of "
                                f"{', '.join(takes)}")
        for name, must in takes.items():
            if must and not given.get(name, "").strip():
                raise _Bad(_PARAMS, f"the prompt {p.name} needs {name}")
        return {"description": p.about, "messages": [
            {"role": "user", "content": {"type": "text", "text": p.text(given)}}]}

    def _resources(self, revision: str) -> list:
        out = []
        for uri, (title, about, text) in self.pages.items():
            page = {"uri": uri, "name": uri.rsplit("/", 1)[1], "description": about,
                    "mimeType": "text/markdown", "size": len(text.encode("utf-8"))}
            if revision >= "2025-06-18":
                page["title"] = title
            out.append(page)
        return out

    def _read(self, params: dict, revision: str) -> dict:
        uri = params.get("uri")
        if not isinstance(uri, str) or uri not in self.pages:
            raise _Bad(_PARAMS if revision == STATELESS or not isinstance(uri, str) else
                       _NO_RESOURCE, "Resource not found: resources/list names them",
                       {"uri": str(uri)[:300]})
        return {"contents": [{"uri": uri, "mimeType": "text/markdown",
                              "text": self.pages[uri][2]}]}

    def _news(self, rid) -> dict:
        return {"_meta": {_META + "subscriptionId": rid}}

    def _listen(self, rid, revision: str):
        """A client that wants to hear of changes. None of the lists here changes, so it
        is told that there will be no news, and the request stays open."""
        with self.lock:
            if rid in self.calls or rid in self.listens or len(self.listens) >= MAX_CALLS:
                raise _Bad(_REQUEST, "a request with this id, or too many, are open")
            self.listens[rid] = revision
        self._write({"jsonrpc": "2.0",
                     "method": "notifications/subscriptions/acknowledged",
                     "params": {**self._news(rid), "notifications": {}}})
        return _LATER

    # -- a tool call

    def _call(self, params: dict, rid, revision: str, later):
        tool, args = self.tools.get(str(params.get("name"))), params.get("arguments")
        if tool is None:
            raise _Bad(_PARAMS, f"no tool {str(params.get('name'))[:80]!r}: the tools "
                                f"are {', '.join(self.tools)}")
        if args is None:
            args = {}
        if not isinstance(args, dict):
            raise _Bad(_PARAMS, "arguments is to be an object")
        meta = params.get("_meta")
        token = meta.get("progressToken") if isinstance(meta, dict) else None
        call = _Call(self, rid, token if type(token) in (str, int, float) else None,
                     revision)
        with self.lock:
            if rid in self.calls or rid in self.listens:
                raise _Bad(_REQUEST, "a request with this id is still in work")
            if len(self.calls) >= MAX_CALLS:
                return self._result(rid, _said(f"{MAX_CALLS} questions are in work: wait "
                                               f"for an answer first", True), revision)
            self.calls[rid] = call
            self.owing += 1

        def work():
            got = self._run_tool(call, tool, args)
            with self.lock:
                del self.calls[rid]
            later(None if got is None or call.gone else
                  self._result(rid, got, revision))
            with self.lock:
                self.owing -= 1
        threading.Thread(target=work, daemon=True).start()
        return _LATER

    def _run_tool(self, call: _Call, tool, args: dict):
        """The result of a tool call, or None where the client left."""
        try:
            a = _given(tool, args)
            if tool.lists and self.files.several and "file" not in a:
                return _said(page(Said(self.files.listing(), 0, "the apps here: give one "
                                       "as `file`"), a)[0], False)
            helds, changed = [], []
            for name in tool.files:
                held, new = self.hold(self.files.find(a.pop(name, None)))
                helds.append(held)
                if new:
                    changed.append(f"[{printable(held.app.name)} changed on disk since "
                                   f"the last answer and was read again: earlier answers "
                                   f"may no longer hold]\n")
            with helds[0].at_work():
                said = tool.run(_Ask(self, helds, call), a)
            text, whole = page(said, a, tool.narrow)
            if changed:
                first, _nl, rest = text.partition("\n")
                text = f"{first}\n{''.join(changed)}{rest}"
            if not helds[0].warmed and helds[0].worker:
                helds[0].warmed = True
                threading.Thread(target=helds[0].warm, daemon=True).start()
            got = _said(text, said.exit > 1 or said.exit == 1 and not tool.finds)
            if said.json and whole and call.revision >= "2025-06-18":
                with contextlib.suppress(ValueError):
                    got["structuredContent"] = json.loads(said.stdout())
            return got
        except _Gone:
            return None
        except (Refused, InputError) as e:
            text = str(e)             # short, but for what the client sent or many apps
            if len(text) > PAGE:
                text = f"{text[:PAGE]} [... {len(text) - PAGE:,} more characters]"
            return _said(text, True)
        except Exception as e:        # a bug here must not leave the client waiting
            import traceback
            traceback.print_exc()
            return _said(f"internal error: {type(e).__name__}: "
                         f"{printable(str(e))[:1000]}\nThis is a bug in jadart, not a "
                         f"problem with the file.", True)

    def progress(self, call: _Call, seconds: float, doing: str) -> None:
        params = {"progressToken": call.token, "progress": round(seconds, 1)}
        if call.revision >= "2025-03-26":
            params["message"] = f"{seconds:.0f} s: {doing}"
        self._write({"jsonrpc": "2.0", "method": "notifications/progress",
                     "params": params})

    def _wrong(self, rid, e: _Bad) -> dict:
        error = {"code": e.code, "message": str(e)}
        if e.data is not None:
            error["data"] = e.data
        out = {"jsonrpc": "2.0", "id": rid, "error": error}
        if rid is None and self.seen >= "2025-11-25":
            del out["id"]             # since this revision there is no null id
        return out


#: What the server has: none of it changes while it runs, so nothing is announced.
_OFFERS: dict = {"tools": {}, "resources": {}, "prompts": {}}

#: Stands for an answer that comes when the work is done.
_LATER = object()


def _said(text: str, wrong: bool) -> dict:
    out: dict = {"content": [{"type": "text", "text": text}]}
    if wrong:
        out["isError"] = True
    return out


def _no_number(name: str):
    raise ValueError(f"{name} is not JSON")


def _float(text: str) -> float:
    value = float(text)
    if value in (float("inf"), float("-inf")):
        raise ValueError(f"{text[:40]} is out of range")
    return value


def _int(digits: str) -> int:
    if len(digits) > 40:
        raise ValueError("a number of over 40 digits")
    return int(digits)


def _lines(source: int):
    """Each line that comes in on a descriptor, or None for one of over MAX_LINE bytes,
    of which nothing is held."""
    have, skip = bytearray(), False
    while True:
        try:
            chunk = os.read(source, 1 << 16)
        except OSError:               # stdin is closed, or its terminal is gone
            chunk = b""
        if not chunk:
            if have or skip:          # the last line of a file need not end in a newline
                yield None if skip else bytes(have)
            return
        *done, rest = chunk.split(b"\n")
        for part in done:
            have += part
            yield None if skip or len(have) > MAX_LINE else bytes(have)
            have, skip = bytearray(), False
        have += rest
        if len(have) > MAX_LINE:
            have, skip = bytearray(), True


def _unread(out: int) -> bool:
    """Whether the other end of the pipe `out` is closed, where the platform can say."""
    import select
    if not hasattr(select, "poll"):
        return False
    poll = select.poll()
    poll.register(out, select.POLLOUT)
    return any(got & (select.POLLERR | select.POLLHUP | select.POLLNVAL)
               for _fd, got in poll.poll(0))


def serve(paths, root=None, out=None, seconds: float = 300.0,
          most_open: int = 2) -> int:
    """Answer a client on stdin and stdout until it leaves. Returns the exit code."""
    files = Files(paths, root, out)
    if os.isatty(0):
        print("jadart: this command talks to an agent's client over stdin and stdout, "
              "one JSON message a line; Ctrl-D ends it", file=sys.stderr)
    try:
        wire = os.dup(1)
        os.dup2(2, 1)                 # so that a stray print is no message
    except OSError as e:
        raise InputError(f"stdout, where the answers go, or stderr is closed: "
                         f"{e.strerror}") from None
    return Server(files, wire, seconds, most_open).run(0)
