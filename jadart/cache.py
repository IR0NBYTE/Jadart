"""What one command leaves on disk for the next one on the same binary.

Most of a command's time goes to tables that depend on the binary alone (keep.py). A
Store writes each such table under the user's cache directory when the command ends, and
the next command on the same bytes reads it back where it would build it.

Never a stale answer. A table is found only under
  a 256-bit hash of the snapshot binary's bytes,
  a fingerprint of this program: every source file of the package, the interpreter, and
  the capstone that is installed, and
  the function and the arguments it was called with (keep.py's rules).
Any change to one of them is another name, and the old files are dropped when the size
bound is reached. A file also carries a hash of its payload together with its full
name, so a torn, edited or renamed file reads as no file.

Never another user's data. The payload is a pickle, and loading a pickle somebody else
wrote can run their code. So:
  the cache directory and the binary's directory in it must be real directories that
  this user owns and no one else can write to; they are made with mode 0700;
  a file is opened without following a link, and must be a regular file this user owns
  that no one else can write to; it is made with mode 0600;
  the unpickler builds only the classes named in _CLASSES, plain data holders of this
  package and of the standard library. It calls nothing else, whatever the file says.
Where the system cannot say who owns a file (Windows) there is no cache.

Never half an answer. A file that names objects of an earlier file records that file's
hash, and reads as no file beside any other: two commands at once may each write the
earlier table. What building a table left to be said, the reason a vm snapshot was
refused, is written with it and said again by the command that reads it (Store.built).
tests/test_cache.py holds every kept function to leaving nothing else behind.

Never in the way. Every failure to read or write is a miss: a read-only home, a full
disk, a file that will not load. Files are written under a temporary name and renamed,
so a killed process leaves at most a temporary file, which the next bound check removes.
The whole cache stays under MAX_BYTES (JADART_CACHE_MB), least recently used binary
first out, and nothing is counted or removed that this module did not name
(_bound). One command at a time writes a binary's tables (Store._lock), and the process
that does so after its command has ended stops after WRITE_SECONDS. No directory is
made in one that another user owns (_may_make). JADART_CACHE=0 or `--no-cache` turns
it off, and JADART_CACHE_DIR moves it.
"""
from __future__ import annotations

import gc
from array import array
import hashlib
import io
import os
import pickle
import re
import stat
import sys

#: Bytes the cache may hold before the binaries used longest ago are dropped.
MAX_BYTES = 1 << 30

_MAGIC = b"jadart-cache-2\n"
_LOCK = "writer.lock"
#: The names this module gives what it makes, and the only ones it ever counts or
#: removes: a binary's directory, and in it a table, a table half written, the lock.
_OUR_DIR = re.compile(r"[0-9a-f]{32}-[0-9a-f]{16}")
_OUR_FILE = re.compile(r"[0-9a-f]{32}\.tbl(\.[0-9]+\.tmp)?|writer\.lock")
#: How a table is opened to be read: through no link, and without waiting where a pipe
#: stands in its place.
_READ = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
         | getattr(os, "O_CLOEXEC", 0))
#: A process that outlives its command to write gives up after this long, and a lock
#: older than _STALE_SECONDS belongs to one that was killed.
WRITE_SECONDS = 300
_STALE_SECONDS = 900


class _Late(BaseException):
    """The writer's time is up. Not an Exception: no table's `except` may swallow it."""


def _late(_signum, _frame):
    raise _Late()
_OFF = ("0", "off", "no", "false")

#: The only globals a cache file may name, each a class that holds data and runs nothing
#: of the file's choosing when built. tests/test_cache.py checks that every table of the
#: fixtures is written with these alone, and that anything else is refused.
_CLASSES = frozenset({
    ("builtins", "set"), ("builtins", "frozenset"), ("builtins", "bytearray"),
    ("collections", "defaultdict"), ("collections", "OrderedDict"),
    ("collections", "Counter"), ("builtins", "list"), ("builtins", "dict"),
    ("array", "array"),
    ("jadart.callgraph", "CallIndex"), ("jadart.callgraph", "Func"),
    ("jadart.cidtables", "CidTable"), ("jadart.clusters", "Cluster"),
    ("jadart.disasm", "CodeRange"), ("jadart.disasm", "InstrImage"),
    ("jadart.disasm", "Names"), ("jadart.disasm", "PoolMap"),
    ("jadart.dispatch", "Selectors"),
    ("jadart.fields", "AllocLayout"), ("jadart.fields", "AllocSite"),
    ("jadart.fields", "CastClass"), ("jadart.fields", "CastLayout"),
    ("jadart.fields", "FieldInfo"), ("jadart.fields", "FieldLayout"),
    ("jadart.fields", "StaticLayout"),
    ("jadart.handlers", "CodeHandlers"), ("jadart.handlers", "Handler"),
    ("jadart.handlers", "HandlerTable"),
    ("jadart.fillwalk", "Doubles"), ("jadart.fillwalk", "FillResult"),
    ("jadart.fillwalk", "Instances"), ("jadart.fillwalk", "Objects"),
    ("jadart.fillwalk", "_Names"), ("jadart.held", "Holdings"),
    ("jadart.objstore", "RootLayout"), ("jadart.program", "EntryNames"),
    ("jadart.program", "Klass"), ("jadart.program", "Member"),
    ("jadart.program", "Program"), ("jadart.snapshot", "SnapshotHeader"),
    ("jadart.versions", "Arch"), ("jadart.versions", "Epoch"),
    ("jadart.versions", "TagLayout"), ("jadart.vmstubs", "ThreadSlots"),
})


def _digest(data: bytes = b""):
    """A 256-bit BLAKE2b: as hard to collide as SHA-256, at half the time on the tens of
    megabytes every command hashes."""
    return hashlib.blake2b(data, digest_size=32)


#: The types whose objects are their value and no more: a copy in a second file is as
#: good as the first. Every other object written is one object to every table that holds
#: it (Store._save).
_PLAIN = frozenset({int, str, float, bool, type(None), tuple, complex})

#: An int this large as a key is an address in the process that made it, an id(): no
#: offset, ref, class id or address in a snapshot reaches it (source.MAX_SNAPSHOT_BYTES),
#: and CPython's objects all lie above it on a 64-bit system.
_ADDRESS = 1 << 32


def _array_state(a):
    # By the class and not by array's own reconstructor, which is a function.
    return array, (a.typecode, a.tobytes())


def _sound(parts: list, copies: list) -> None:
    """Raise Miss unless what was written means the same to the process that reads it.

    `parts` are the objects written and `copies` what reading them back gave, in the
    same order. Two things in a table would not survive:
      a key or a member that is an id(). The object it named is not in the next
      process, and another may have its address there (a memo keyed so once printed a
      wrong name while this was built);
      a set whose order depends on how it was filled. A set is read back as
      `set(sorted(members))`, so one that was not built that way may list its members
      in another order here than there (keep.settled builds one that does).
    A class that keeps such a memo leaves it out of its state (`__getstate__`), and
    this is what refuses the table of one that forgets."""
    for o, c in zip(parts, copies):
        if isinstance(o, dict):
            keys = o
        elif isinstance(o, (set, frozenset)):
            if list(o) != list(c):
                raise Miss("a set that was not built from its members in order")
            keys = o
        else:
            continue
        for k in keys:
            if k.__class__ is int:
                if k >= _ADDRESS:
                    raise Miss("a key that is an address")
            elif k.__class__ is tuple:
                for i in k:
                    if i.__class__ is int and i >= _ADDRESS:
                        raise Miss("a key that is an address")


def _registry() -> dict:
    """{id: (object, its name in a cache file)} for each release of versions.py and its
    class id table. A release is one object, compared by identity, so a file names it
    and never holds a copy."""
    from .versions import _EPOCHS
    out = {}
    for key, e in _EPOCHS.items():
        out.setdefault(id(e), (e, ("epoch", key)))
        out.setdefault(id(e.cid_table), (e.cid_table, ("cids", key)))
    return out


class Miss(Exception):
    """The cache has no answer: the caller works it out."""


def _fingerprint() -> str:
    """A name for this program as it runs now: the bytes of every file of the package,
    source or data, the interpreter's version, and which capstone would be imported."""
    h = _digest()
    here = os.path.dirname(os.path.abspath(__file__))
    for name in sorted(os.listdir(here)):
        path = os.path.join(here, name)
        if os.path.isfile(path) and not name.endswith((".pyc", ".pyo")):
            with open(path, "rb") as fh:
                data = fh.read()
            h.update(b"%s %d\n" % (name.encode(), len(data)))
            h.update(data)
    h.update(repr((sys.version, sys.implementation.cache_tag, sys.byteorder,
                   pickle.HIGHEST_PROTOCOL)).encode())
    # The decoder's version changes what a table built from decoded rows holds. Its
    # files are named and sized, not imported: half the commands never need it.
    try:
        from importlib.util import find_spec
        spec = find_spec("capstone")
        root = os.path.dirname(spec.origin) if spec and spec.origin else None
    except (ImportError, ValueError):
        root = None
    if root:
        for sub in ("", "lib"):
            try:
                for e in sorted(os.scandir(os.path.join(root, sub)),
                                key=lambda e: e.name):
                    if e.is_file():
                        st = e.stat()
                        h.update(repr((sub, e.name, st.st_size,
                                       st.st_mtime_ns)).encode())
            except OSError:
                pass
    return h.hexdigest()


def root_dir() -> str | None:
    """Where the cache is, or None when it is turned off or has no place."""
    if os.environ.get("JADART_CACHE", "").strip().lower() in _OFF:
        return None
    # Without owners there is no telling whose file it is, and where an id() fits in 32
    # bits _sound cannot tell one from an offset.
    if (not hasattr(os, "geteuid") or not hasattr(os, "O_NOFOLLOW")
            or sys.maxsize <= _ADDRESS):
        return None
    d = os.environ.get("JADART_CACHE_DIR")
    if d:
        # A directory of its own in the one named, which may hold other things.
        return os.path.join(os.path.abspath(d), "jadart")
    base = os.environ.get("XDG_CACHE_HOME")
    if not base or not os.path.isabs(base):
        home = os.path.expanduser("~")
        if not os.path.isabs(home):
            return None
        base = os.path.join(home, ".cache")
    return os.path.join(base, "jadart")


def _mine(st, kind) -> bool:
    """Whether what `st` describes is of the kind wanted, this user's, and writable by
    nobody else."""
    return kind(st.st_mode) and st.st_uid == os.geteuid() and not st.st_mode & 0o022


def _may_make(path: str) -> bool:
    """Whether making `path` and the directories above it that are missing leaves
    nothing of this user's in a directory of somebody else's. Under sudo with the
    caller's HOME this user is root, and a root-owned ~/.cache would lock the caller's
    other programs out of it. A place the user named (JADART_CACHE_DIR) is theirs to
    choose."""
    if os.environ.get("JADART_CACHE_DIR"):
        return True
    at = os.path.dirname(path)
    while True:
        try:
            return os.stat(at).st_uid == os.geteuid()
        except OSError:
            up = os.path.dirname(at)
            if up == at:
                return False
            at = up


def _own_dir(path: str, make: bool) -> bool:
    """Whether `path` is a directory only this user can write to. `make` creates it."""
    try:
        st = os.lstat(path)
    except OSError:
        if not make or not _may_make(path):
            return False
        try:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            os.mkdir(path, 0o700)
            st = os.lstat(path)
        except OSError:
            return False
    return _mine(st, stat.S_ISDIR)


class _Loader(pickle.Unpickler):
    def __init__(self, fh, store):
        super().__init__(fh)
        self._store = store
        self._sets: dict = {}

    def find_class(self, module, name):
        if (module, name) not in _CLASSES:
            raise Miss(f"{module}.{name} is not a class a cache file may hold")
        got = super().find_class(module, name)
        if not isinstance(got, type):
            raise Miss(f"{module}.{name} is not a class")
        return got

    def persistent_load(self, pid):
        # A set or frozenset of this file, first met: (is a set, number, members).
        if type(pid) is tuple and len(pid) == 3 and type(pid[2]) is list:
            got = self._sets[pid[1]] = (set if pid[0] is True else frozenset)(pid[2])
            return got
        if type(pid) is int:
            return self._sets[pid]
        return self._store._other(pid)


class Store:
    """The cache of one binary for one command. `data` is the snapshot binary's bytes."""

    def __init__(self, data: bytes, root: str):
        self.data = data
        self.memo: dict = {}            # key -> result, as keep.Session keeps them
        #: id -> (result, the key of the call that returned it, which item of a tuple):
        #: what a result is called when it is an argument of a later call.
        self.names: dict = {}
        #: id -> (object, (key, n), turn): the file that holds the object, and where in
        #: it. A file written later names the object so and holds no copy.
        self.own: dict = {}
        self.needs: dict = {}           # key -> the keys of the results it was given
        self.turn: dict = {}            # key -> when it was first met, in order
        self._reading: set = set()
        self.stored: set = set()        # the keys that have a file
        self._parts: dict = {}          # key -> the objects its file holds, in order
        self._unlisted: list = []       # the keys read whose parts `own` lacks so far
        self.todo: list = []            # (key, result) worked out here, to write
        self.seals: dict = {}           # key -> the seal of its file, read or written
        self.said: dict = {}            # key -> what building it left to be said
        self.root = root
        self._dir = None                # the binary's directory, once checked
        self._sha = None
        self.pid = os.getpid()
        self.hits = self.misses = 0

    # -- names -----------------------------------------------------------------------

    def key(self, fn, args, kw):
        """The name of the call `fn(*args, **kw)`, or None for one that is not kept
        (keep.Session._key has the rules; here an object is named by the call that
        made it, since an id means nothing to the next process)."""
        from .keep import _BY_VALUE
        from .source import Source
        key, made = [f"{fn.__module__}.{fn.__qualname__}"], set()
        for name, v in [(None, a) for a in args] + sorted(kw.items()):
            if isinstance(v, _BY_VALUE):
                part = f"{type(v).__name__}:{v!r}"
            elif isinstance(v, Source):
                if v.data is not self.data:
                    return None
                part = "<source>"
            else:
                mine = self.names.get(id(v))
                if mine is None or mine[0] is not v:
                    return None
                part = f"<{mine[1]}#{mine[2]}>"
                made.add(mine[1])
            key.append(f"{name}={part}")
        key = "\x1f".join(key)
        self.needs.setdefault(key, made)
        return key

    def mark(self):
        """What to hand to `built` after the call that is about to run."""
        m = sys.modules.get("jadart.baseobjects")
        return m._refused if m is not None else None

    def built(self, key: str, out, mark) -> None:
        """Note the result `out` of the call named `key`, which ran since `mark`, to
        be written. A call that refused the vm snapshot left the reason for the
        command to print (baseobjects.refusal): it is written with the table, and
        said again by a command that reads the table and so never meets the fault."""
        m = sys.modules.get("jadart.baseobjects")
        if m is not None and m._refused is not mark and m._refused[0] is self.data:
            self.said[key] = m._refused[1]
        self.todo.append((key, out))

    def adopt(self, key: str, out) -> None:
        from .keep import _BY_VALUE
        turn = self.turn.setdefault(key, len(self.turn))
        for i, o in enumerate(out) if type(out) is tuple else ((-1, out),):
            if not isinstance(o, _BY_VALUE):
                self.names.setdefault(id(o), (o, key, i))
                self.own.setdefault(id(o), (o, (key, -2 - i), turn))

    # -- files -----------------------------------------------------------------------

    def _home(self, make: bool) -> str | None:
        """The directory of this binary under this program, or None."""
        if self._dir is None:
            if not _own_dir(self.root, make):
                return None
            if self._sha is None:
                self._sha = _digest(self.data).hexdigest()
                self._tool = _fingerprint()
            d = os.path.join(self.root, f"{self._sha[:32]}-{self._tool[:16]}")
            if not _own_dir(d, make):
                return None
            try:
                os.utime(d)             # used now: the last to go when room is needed
            except OSError:
                pass
            self._dir = d
        return self._dir

    def _file(self, key: str) -> str:
        return os.path.join(self._dir,
                            _digest(key.encode()).hexdigest()[:32] + ".tbl")

    def _seal(self, key: str, payload) -> bytes:
        h = _digest()
        for part in (self._sha, self._tool, key):
            h.update(part.encode() + b"\0")
        h.update(payload)
        return h.digest()

    def load(self, key: str):
        """The result kept under `key`. Raises Miss."""
        try:
            return self._load(key)
        except Miss:
            self.misses += 1
            raise
        except Exception as e:          # whatever a damaged file does is a miss
            self.misses += 1
            raise Miss(str(e)) from None

    def _load(self, key: str):
        if self._home(False) is None:
            raise Miss("no cache directory")
        try:
            fd = os.open(self._file(key), _READ)
        except OSError:
            raise Miss("no file") from None
        with open(fd, "rb") as fh:
            if not _mine(os.fstat(fd), stat.S_ISREG):
                raise Miss("not this user's file")
            blob = fh.read()
        start = len(_MAGIC) + 32
        if not blob.startswith(_MAGIC):
            raise Miss("not a cache file")
        payload = memoryview(blob)[start:]
        seal_read = bytes(blob[len(_MAGIC):start])
        if self._seal(key, payload) != seal_read:
            raise Miss("the file is not what was written under this name")
        del payload
        body = io.BytesIO(blob)         # over the bytes read, which it does not copy
        del blob
        body.seek(start)
        # A table is millions of objects and no garbage: looking for cycles while it is
        # built is a third of the time it takes, and afterwards it is set aside from
        # every later collection.
        on = gc.isenabled()
        gc.disable()
        try:
            head = _Loader(body, None).load()
            if (type(head) is not tuple or len(head) != 2 or type(head[0]) is not dict
                    or type(head[1]) is not str):
                raise Miss("not a cache file's head")
            # The files this one names objects of must be the very files its writer
            # had: two commands at once each number the parts of a table they both
            # built, and nothing says they number them alike.
            for dep, seal in head[0].items():
                if type(dep) is not str or type(seal) is not bytes:
                    raise Miss("not a cache file's head")
                if dep not in self.memo:
                    self._other((dep, -1))
                if self.seals.get(dep) != seal:
                    raise Miss("built on another writer's file")
            got = _Loader(body, self).load()
            gc.freeze()
        finally:
            if on:
                gc.enable()
        del body
        if type(got) is not tuple or len(got) != 2 or type(got[1]) is not list:
            raise Miss("not a table and its parts")
        out, parts = got
        if head[1]:
            from .baseobjects import refuse
            refuse(self.data, head[1])
        self.seals[key] = seal_read
        # A later table names the objects of this one that it holds, so that each
        # is one object in this process as it was in the one that built them.
        self.turn.setdefault(key, len(self.turn))
        self._parts[key] = parts
        self._unlisted.append(key)
        self.hits += 1
        self.stored.add(key)
        return out

    def _other(self, pid):
        """The object a cache file names in place of holding it: the snapshot's bytes,
        or a result of another kept call, read from its own file if need be."""
        if pid == "data":
            return self.data
        if type(pid) is tuple and len(pid) == 2 and pid[0] in ("epoch", "cids"):
            from .versions import _EPOCHS
            e = _EPOCHS.get(pid[1]) if type(pid[1]) is str else None
            if e is None:
                raise Miss("a release this program does not have")
            return e if pid[0] == "epoch" else e.cid_table
        if (type(pid) is not tuple or len(pid) != 2 or type(pid[0]) is not str
                or type(pid[1]) is not int):
            raise Miss("a reference that names nothing")
        key, i = pid
        if key not in self.memo:
            if key in self._reading:
                raise Miss("two files that hold each other")
            self._reading.add(key)
            try:
                out = self._load(key)
            finally:
                self._reading.discard(key)
            self.memo[key] = out
            self.adopt(key, out)
        out = self.memo[key]
        if i == -1:
            return out
        # below -1 an item of the result, a tuple; from 0 one of the file's parts
        if i < 0 and type(out) is tuple and -2 - i < len(out):
            return out[-2 - i]
        parts = self._parts.get(key, ())
        if not 0 <= i < len(parts):
            raise Miss("a reference that names nothing")
        return parts[i]

    def flush(self, detach: bool = False) -> None:
        """Write what this command worked out. Called once, when its output is done.

        With `detach` a fork writes it, so that the command ends when its answer is
        out: the files are for the next command, and this one's user does not wait
        for them. JADART_CACHE=wait writes before the command ends, as does a system
        without fork."""
        todo, self.todo = self.todo, []
        todo = [(key, out) for key, out in todo
                if not isinstance(out, type(_limit))
                and self.needs.get(key, set()) <= self.stored | {k for k, _o in todo}]
        if (not todo or os.getpid() != self.pid or self._home(True) is None
                or not self._lock()):
            return
        if detach and os.environ.get("JADART_CACHE", "").strip().lower() != "wait":
            from .workers import can_fork
            if can_fork():
                try:
                    sys.stdout.flush()
                    sys.stderr.flush()
                    pid = os.fork()
                except (OSError, ValueError):
                    pid = None
                if pid == 0:
                    try:
                        # Nothing of the command's is held open: a pipe it wrote to
                        # closes when the command ends, not when this does.
                        null = os.open(os.devnull, os.O_RDWR)
                        for fd in (0, 1, 2):
                            os.dup2(null, fd)
                        self.pid = os.getpid()
                        # Nobody waits for it, so it yields to whoever is waited for,
                        # and it does not go on for ever on a machine that is stuck.
                        try:
                            import signal
                            signal.signal(signal.SIGALRM, _late)
                            signal.alarm(WRITE_SECONDS)
                            os.nice(10)
                        except (ImportError, AttributeError, OSError, ValueError):
                            todo = []   # no limit to be had: give the lock back
                        self._flush(todo)
                    except BaseException:
                        pass
                    finally:
                        os._exit(0)
                if pid:
                    return
        self._flush(todo)

    def _lock(self) -> bool:
        """Become the one command that writes this binary's tables just now, or say
        that another is. Twenty commands started together on a new binary all build
        the same tables, and one copy on disk is enough: the rest write nothing, and
        what only they built is written by whichever command builds it next.

        The lock is for the load, not for safety. Two writers, as after a stale lock
        that both remove, leave files that each read back whole or not at all."""
        import time
        path = os.path.join(self._dir, _LOCK)
        for _again in (0, 1):
            try:
                os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                                 | os.O_NOFOLLOW, 0o600))
                return True
            except FileExistsError:
                try:
                    if time.time() - os.lstat(path).st_mtime <= _STALE_SECONDS:
                        return False
                    os.unlink(path)
                except OSError:
                    pass
            except OSError:
                return False
        return False

    def _flush(self, todo) -> None:
        """Write `todo` and give the lock back. The caller holds it."""
        try:
            for key, out in todo:
                try:
                    self._save(key, out)
                except Exception:       # unwritable, unpicklable, no room: not kept
                    pass
            _bound(self.root, self._dir)
        finally:
            try:
                os.unlink(os.path.join(self._dir, _LOCK))
            except OSError:
                pass

    def _save(self, key: str, out) -> bool:
        if isinstance(out, type(_limit)):
            raise Miss("a function is not data")    # the two resolvers of expr.py
        buf = io.BytesIO()
        p = pickle.Pickler(buf, pickle.HIGHEST_PROTOCOL)
        own, turn, stored = self.own, self.turn[key], self.stored
        if not self.needs.get(key, set()) <= stored:
            # Built from a result that is in no file, a resolver's function: whatever
            # of that result it holds would be a copy in the next process.
            raise Miss("built from a result that has no file")
        # The parts of the files read are listed only now, by a command that writes:
        # one that reads alone has no use for them.
        while self._unlisted:
            k = self._unlisted.pop()
            for n, o in enumerate(self._parts[k]):
                mine = own.get(id(o))
                if mine is None or mine[0] is not o or mine[2] > self.turn[k]:
                    own[id(o)] = (o, (k, n), self.turn[k])
        # Asked for every object written, so the common answer is one or two lookups.
        # An object a table before this one holds is named; one this table holds first
        # is written, whichever call returned it.
        named = {i for i, mine in own.items() if mine[2] < turn}
        named.add(id(self.data))
        fixed = _registry()
        named.update(fixed)
        parts: list = []                # every object of `out` that is one by identity
        seen = {id(parts): -1}

        deps: dict = {}                 # the files it names objects of, and their seals

        def other(o):
            if o is self.data:
                return "data"
            if id(o) in fixed:
                return fixed[id(o)][1]
            mine = own[id(o)]
            if mine[0] is not o:
                return None
            if mine[1][0] not in stored:
                raise Miss("holds a result that has no file")
            deps[mine[1][0]] = self.seals[mine[1][0]]
            return mine[1]

        def persistent_id(o, named=named, seen=seen, plain=_PLAIN, id=id, type=type):
            t = type(o)
            if t in plain:              # nine in ten, and a copy of one is as good
                return None
            i = id(o)
            if i in named:
                return other(o)
            n = seen.get(i)
            if n is None:
                seen[i] = n = len(parts)
                parts.append(o)
                if t is set or t is frozenset:
                    # Its members in order, and not as its table happens to hold
                    # them: the set read back is `set(sorted(members))` whatever this
                    # one went through (_sound). Members with no order are refused.
                    return (t is set, n, sorted(o))
            elif t is set or t is frozenset:
                return n                # the same set again
            return None
        p.persistent_id = persistent_id
        p.dispatch_table = {array: _array_state}
        p.dump((out, parts))
        for dep in self.needs.get(key, ()):
            deps[dep] = self.seals[dep]
        head = pickle.dumps((dict(sorted(deps.items())), self.said.get(key, "")),
                            pickle.HIGHEST_PROTOCOL)
        payload = head + buf.getvalue()
        if len(payload) > _limit() // 4:
            return False
        was = {id(o): own.get(id(o)) for o in parts}
        for n, o in enumerate(parts):
            mine = own.get(id(o))
            if mine is None or mine[0] is not o or mine[2] > turn:
                own[id(o)] = (o, (key, n), turn)
        self._parts[key] = parts
        try:
            # Only what reads back is written: a table holding a class _CLASSES does
            # not name would otherwise be written by every command and read by none.
            body = io.BytesIO(payload)
            body.seek(len(head))
            got = _Loader(body, self).load()
            _sound(parts, got[1])
            del got
            self._write(key, payload)
        except BaseException:
            for i, mine in was.items():
                if mine is None:
                    own.pop(i, None)
                else:
                    own[i] = mine
            del self._parts[key]
            self.seals.pop(key, None)
            raise
        self.stored.add(key)
        return True

    def _write(self, key: str, payload: bytes) -> None:
        path = self._file(key)
        seal = self.seals[key] = self._seal(key, payload)
        try:
            # Another command wrote the same bytes meanwhile: its file will do, and
            # the files built on it stay good. Every byte is compared, since a
            # damaged file keeps its seal.
            with open(os.open(path, _READ), "rb") as fh:
                st = os.fstat(fh.fileno())
                if (_mine(st, stat.S_ISREG)
                        and st.st_size == len(_MAGIC) + 32 + len(payload)
                        and fh.read(len(_MAGIC) + 32) == _MAGIC + seal
                        and fh.read() == payload):
                    return
        except OSError:
            pass
        tmp = f"{path}.{os.getpid()}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                     | getattr(os, "O_CLOEXEC", 0), 0o600)
        try:
            with open(fd, "wb") as fh:
                fh.write(_MAGIC)
                fh.write(seal)
                fh.write(payload)
            os.replace(tmp, path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise


def _limit() -> int:
    try:
        return max(0, int(float(os.environ["JADART_CACHE_MB"]) * (1 << 20)))
    except (KeyError, ValueError, OverflowError):
        return MAX_BYTES


def _bound(root: str, keep: str) -> None:
    """Drop the binaries used longest ago until the cache is under its bound, and every
    temporary file a killed process left. `keep`, the one in use, goes last.

    Only what this module made is counted or removed: a directory named as _home
    names one, and in it the files named as _write and _lock name theirs. The root
    can be a directory the user chose, and whatever else is in it is theirs. A
    directory is removed once it is empty, and left where something else is in it."""
    import time
    dirs, total = [], 0
    try:
        for d in os.scandir(root):
            if (not _OUR_DIR.fullmatch(d.name) or not d.is_dir(follow_symlinks=False)
                    or not _mine(d.stat(follow_symlinks=False), stat.S_ISDIR)):
                continue
            size = 0
            for f in _ours(d.path):
                st = f.stat(follow_symlinks=False)
                if f.name.endswith(".tmp") and time.time() - st.st_mtime > 3600:
                    os.unlink(f.path)
                else:
                    size += st.st_size
            dirs.append((d.path == keep, d.stat(follow_symlinks=False).st_mtime,
                         d.path, size))
            total += size
        limit = _limit()
        for _kept, _when, path, size in sorted(dirs):
            if total <= limit:
                break
            for f in _ours(path):
                os.unlink(f.path)
            total -= size
            try:
                os.rmdir(path)
            except OSError:             # something of the user's is in it
                pass
    except OSError:
        pass


def _ours(path: str) -> list:
    """The entries of the directory `path` that are files this module wrote."""
    return [f for f in os.scandir(path)
            if _OUR_FILE.fullmatch(f.name) and f.is_file(follow_symlinks=False)]


def open_store(data: bytes):
    """A Store for the binary `data`, or None where there is no cache."""
    root = root_dir()
    return Store(data, root) if root else None
