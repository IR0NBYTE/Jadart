"""What `jadart serve` keeps between two commands on one binary.

Most of a command's time goes to work that does not depend on the question: the snapshot
walk, the pool map, the dispatch table, the field and cast tables. `jadart serve` opens a
Session on the bytes it read, and a function marked `kept` then runs once and returns the
same result to every later call that asks the same question about the same binary. Outside
a session `kept` calls the function and keeps nothing.

A result never leaves the process. Nothing is written to disk and nothing is read back, so
no crafted or stale file can stand in for an answer.

Only a result that no caller changes may be kept (tests/test_serve.py compares a kept
answer with a fresh one, command by command). A table a caller does write to is built
inside one kept function per way it is finished: fields.lift_tables takes `accessors`
because `lift` folds accessor names into the field layout and `decompile` does not.

A call is answered from the session only when every argument is one of
  the Source the session was opened on (by its bytes, whatever path named them),
  an object a kept function of this session returned (by identity),
  None, a bool, an int, or an Arch (by value).

With any other argument (a path, a signature library, a dict built for one call) the call
runs as usual and is not kept, so a session grows by one entry per kept function and flag,
never per request.
"""
from __future__ import annotations

import functools

from .source import Source
from .versions import Arch

_BY_VALUE = (type(None), bool, int, Arch)

#: The open session, or None in every process that is not `jadart serve`.
_live = None


class Session:
    """One binary's kept results. `data` is the snapshot bytes it answers about."""
    __slots__ = ("data", "memo", "own")

    def __init__(self, data: bytes):
        self.data = data
        self.memo: dict = {}
        #: id -> object, for every result handed out. Holding the object is what makes
        #: its id a name: an id is reused once its object is gone.
        self.own: dict = {}

    def _key(self, fn, args, kw):
        key = [fn]
        for name, v in [(None, a) for a in args] + sorted(kw.items()):
            if isinstance(v, _BY_VALUE):
                part = (type(v), v)
            elif isinstance(v, Source):
                if v.data is not self.data:
                    return None
                part = Source
            elif self.own.get(id(v)) is v:
                part = id(v)
            else:
                return None
            key.append((name, part))
        return tuple(key)

    def _adopt(self, out) -> None:
        for o in out if type(out) is tuple else (out,):
            if not isinstance(o, _BY_VALUE):
                self.own[id(o)] = o


def open_session(data: bytes) -> Session:
    """Start keeping results for the snapshot bytes `data`, and for nothing else."""
    global _live
    _live = Session(data)
    return _live


def in_session() -> bool:
    """Whether a session is open, so that work done for this call is kept for later
    ones."""
    return _live is not None


def close_session() -> None:
    global _live
    _live = None


def kept(fn):
    """Mark `fn` as work a session does once. Outside a session it is `fn`."""
    @functools.wraps(fn)
    def call(*args, **kw):
        s = _live
        if s is None:
            return fn(*args, **kw)
        key = s._key(fn, args, kw)
        if key is None:
            return fn(*args, **kw)
        if key in s.memo:
            return s.memo[key]
        out = fn(*args, **kw)
        s.memo[key] = out
        s._adopt(out)
        return out
    return call
