"""What `jadart serve` keeps between two commands on one binary.

Most of a command's time goes to work that does not depend on the question: the snapshot
walk, the pool map, the dispatch table, the field and cast tables. `jadart serve` opens a
Session on the bytes it read, and a function marked `kept` then runs once and returns the
same result to every later call that asks the same question about the same binary. Outside
a session `kept` calls the function and keeps nothing.

A session's results never leave the process. Outside a session, a command reads the same
results from the cache on disk and writes the ones it built when it ends (cache.py, which
says what keeps a crafted or stale file from standing in for an answer). The rules below
hold for both, and so does the first of them: a result is written as it is when the
command ends, so what a class works out lazily and keys by id() it leaves out of its
state (`__getstate__`).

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

from .cache import Miss as _Miss
from .source import Source
from .versions import Arch

_BY_VALUE = (type(None), bool, int, Arch)

#: The open session, or None in every process that is not `jadart serve`.
_live = None

#: What this command reads from disk and leaves there (cache.Store), or None.
_disk = None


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

    def once(self, fn, args, kw):
        """fn(*args, **kw), called at most once for each question that can be kept."""
        key = self._key(fn, args, kw)
        if key is None:
            return fn(*args, **kw)
        if key in self.memo:
            return self.memo[key]
        out = fn(*args, **kw)
        self.memo[key] = out
        self._adopt(out)
        return out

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


def open_disk(data: bytes) -> None:
    """Read this command's tables for the binary `data` from the cache, where there is
    one, and note the ones it builds. Not in a session, which keeps them in memory."""
    global _disk
    if _live is None:
        from .cache import open_store
        _disk = open_store(data)


def close_disk(write: bool = True, detach: bool = False) -> None:
    """End what open_disk began, and write the tables this command built: in a fork
    that outlives the command where `detach` is set (cache.Store.flush)."""
    global _disk
    d, _disk = _disk, None
    if d is not None and write:
        d.flush(detach)


def settled(members):
    """A set of `members`, or a frozenset where that is what they are in, whose order is
    a function of the members alone: each put in, in sorted order, to an empty set.

    A set lists its members in an order that depends on how it was filled, and for
    numbers that order is the same in every run, so code can lean on it unseen. A kept
    table read back from disk is filled anew (cache.py). Built this way it lists its
    members the same there as here, and the cache refuses a table holding a set that
    was not."""
    return (frozenset if type(members) is frozenset else set)(sorted(members))


def kept(fn):
    """Mark `fn` as work a session does once. Outside a session it is `fn`."""
    @functools.wraps(fn)
    def call(*args, **kw):
        s = _live
        if s is None:
            d = _disk
            if d is None:
                return fn(*args, **kw)
            key = d.key(fn, args, kw)
            if key is None:
                return fn(*args, **kw)
            if key in d.memo:
                return d.memo[key]
            try:
                out = d.load(key)
            except _Miss:
                mark = d.mark()
                out = fn(*args, **kw)
                d.built(key, out, mark)
            d.memo[key] = out
            d.adopt(key, out)
            return out
        return s.once(fn, args, kw)
    return call


def in_memory(fn):
    """As `kept`, for a table that is built sooner than it is read back from disk: a
    session holds it, and the cache does not."""
    @functools.wraps(fn)
    def call(*args, **kw):
        return fn(*args, **kw) if _live is None else _live.once(fn, args, kw)
    return call
