"""The tables one command leaves on disk for the next (jadart/cache.py)."""
import os
import pickle
import stat
import sys
import threading

import pytest

from helpers import CLEAN, OBF, _fresh, _needs_capstone
from test_serve import _serve_lines

pytestmark = pytest.mark.skipif(not hasattr(os, "geteuid"),
                                reason="no cache where files have no owner")


@pytest.fixture
def cache(tmp_path, monkeypatch):
    """The cache on, in a directory of this test's own: the cache's root, which is
    `jadart` in the directory named."""
    d = tmp_path / "cache"
    monkeypatch.setenv("JADART_CACHE", "1")
    monkeypatch.setenv("JADART_CACHE_DIR", str(d))
    d = d / "jadart"
    monkeypatch.delenv("JADART_CACHE_MB", raising=False)
    monkeypatch.delenv("JADART_SERVER", raising=False)
    return d


def _files(d):
    return sorted(p for p in d.rglob("*") if p.is_file())


def _check_cached_is_fresh(lines, cache, monkeypatch):
    monkeypatch.setenv("JADART_CACHE", "0")
    fresh = [_fresh(argv) for argv in lines]
    assert not cache.exists()
    monkeypatch.setenv("JADART_CACHE", "1")
    # Three times: the first writes each table, the others read them, the last backwards
    # so that each command meets tables other commands left.
    for order in (range(len(lines)), range(len(lines)), reversed(range(len(lines)))):
        for i in order:
            assert _fresh(lines[i]) == fresh[i], lines[i]
    assert len(_files(cache)) >= 5
    assert {rc for rc, _o, _e in fresh} == {0, 1}


def test_a_command_answers_from_the_cache_as_it_does_without_on_clean(
        cache, monkeypatch):
    """Every command `jadart serve` answers, on the clean fixture: exit code, stdout and
    stderr with the tables read from disk are what they are with them built."""
    _needs_capstone()
    _check_cached_is_fresh(
        _serve_lines(CLEAN, "benchWithdraw", "BenchAccount", "bench"), cache, monkeypatch)


def test_a_command_answers_from_the_cache_as_it_does_without_on_obf(cache, monkeypatch):
    _needs_capstone()
    _check_cached_is_fresh(_serve_lines(OBF, "0xf4190", "AE", "flutter"), cache,
                           monkeypatch)


def test_the_tables_one_command_wrote_serve_every_other(cache, monkeypatch, tmp_path):
    """Each command in turn writes a cache of its own, and every command then answers
    from a copy of that cache alone: a table means the same to a command that did not
    build it, whichever the other tables it meets are read from or built."""
    _needs_capstone()
    import shutil
    lines = [["classes", CLEAN, "-f", "BenchAccount"], ["strings", CLEAN, "-g", "bench"],
             ["functions", CLEAN, "-f", "benchWithdraw"],
             ["lift", CLEAN, "benchWithdraw"], ["context", CLEAN, "benchRunAll"],
             ["decompile", CLEAN, "BenchAccount"], ["selectors", CLEAN],
             ["xrefs", CLEAN, "function", "benchWithdraw"],
             ["xrefs", CLEAN, "string", "bench"],
             ["-j", "disasm", CLEAN, "benchWithdraw"]]
    monkeypatch.setenv("JADART_CACHE", "0")
    fresh = [_fresh(argv) for argv in lines]
    monkeypatch.setenv("JADART_CACHE", "1")
    for w, writer in enumerate(lines):
        mine = tmp_path / f"w{w}"
        monkeypatch.setenv("JADART_CACHE_DIR", str(mine))
        assert _fresh(writer) == fresh[w]
        for r, reader in enumerate(lines):
            copy = tmp_path / "copy"
            shutil.copytree(mine, copy)
            os.chmod(copy, 0o700)
            monkeypatch.setenv("JADART_CACHE_DIR", str(copy))
            assert _fresh(reader) == fresh[r], (writer[:1] + writer[2:], reader)
            shutil.rmtree(copy)


def test_the_writer_and_the_reader_may_differ_in_hash_seed(cache):
    """Processes of their own, as a user's commands are: one seed builds the tables,
    two others read them, and each prints what a process with no cache does."""
    _needs_capstone()
    import subprocess
    root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")

    def run(argv, seed, mode):
        env = {**os.environ, "JADART_CACHE": mode, "JADART_CACHE_DIR": str(cache),
               "PYTHONPATH": root, "PYTHONHASHSEED": str(seed)}
        p = subprocess.run([sys.executable, "-m", "jadart", *argv], env=env,
                           capture_output=True)
        return p.returncode, p.stdout, p.stderr
    lines = [["lift", CLEAN, "benchWithdraw"], ["decompile", OBF, "AE"],
             ["functions", CLEAN, "-n", "30", "-s", "callers"],
             ["xrefs", CLEAN, "function", "benchWithdraw"], ["selectors", CLEAN]]
    for argv in lines:
        want = run(argv, 1, "0")
        assert want[0] == 0 and want[1]
        assert run(argv, 2, "wait") == want
        assert run(argv, 3, "wait") == want
        assert run(argv, 4, "wait") == want


def _calls(monkeypatch, name="walk_fill"):
    """Count the snapshot walks from here on."""
    from jadart import fillwalk
    n, real = [0], getattr(fillwalk, name)

    def counted(*a, **k):
        n[0] += 1
        return real(*a, **k)
    monkeypatch.setattr(fillwalk, name, counted)
    return n


def test_the_second_command_does_not_walk_the_snapshot(cache, monkeypatch):
    """The point of it, counted and not timed: the walk, the pool map and the selector
    map are read back, and each kept table is one private file under one private
    directory named after the binary and the program."""
    _needs_capstone()
    from jadart import dispatch
    walks = _calls(monkeypatch)
    maps = [0]
    real = dispatch.build_selector_map
    monkeypatch.setattr(dispatch, "build_selector_map",
                        lambda *a, **k: maps.__setitem__(0, maps[0] + 1) or real(*a, **k))
    first = _fresh(["lift", CLEAN, "benchWithdraw"])
    assert walks[0] >= 1 and maps[0] == 1
    walks[0] = 0
    assert _fresh(["lift", CLEAN, "benchWithdraw"]) == first
    assert _fresh(["decompile", CLEAN, "BenchAccount"])[0] == 0
    assert walks[0] == 0 and maps[0] == 1
    (home,) = list(cache.iterdir())
    assert stat.S_IMODE(cache.stat().st_mode) == 0o700
    assert stat.S_IMODE(home.stat().st_mode) == 0o700
    files = _files(cache)
    assert files and all(f.parent == home and f.suffix == ".tbl" and
                         stat.S_IMODE(f.stat().st_mode) == 0o600 for f in files)


def test_another_binary_or_another_program_is_another_name(cache, monkeypatch, tmp_path):
    """Never a stale answer: one changed byte of the binary, or one of the program's own
    source, and nothing kept is read."""
    from jadart import cache as C
    assert _fresh(["classes", CLEAN, "-f", "BenchAccount"])[0] == 0
    walks = _calls(monkeypatch)
    assert _fresh(["classes", CLEAN, "-f", "BenchAccount"])[0] == 0
    assert walks[0] == 0
    # the same snapshot with a byte appended after the ELF: other bytes, another name
    other = tmp_path / "libapp.so"
    other.write_bytes(open(CLEAN, "rb").read() + b"\0")
    assert _fresh(["classes", str(other), "-f", "BenchAccount"])[0] == 0
    assert walks[0] >= 1 and len(list(cache.iterdir())) == 2
    walks[0] = 0
    real = C._fingerprint
    monkeypatch.setattr(C, "_fingerprint", lambda: real()[::-1])
    assert _fresh(["classes", CLEAN, "-f", "BenchAccount"])[0] == 0
    assert walks[0] >= 1 and len(list(cache.iterdir())) == 3


def test_the_fingerprint_follows_the_source_and_the_interpreter(monkeypatch, tmp_path):
    import shutil
    from jadart import cache as C
    was = C._fingerprint()
    assert was == C._fingerprint()
    copy = tmp_path / "jadart"
    shutil.copytree(os.path.dirname(C.__file__), copy,
                    ignore=shutil.ignore_patterns("__pycache__"))
    monkeypatch.setattr(C, "__file__", str(copy / "cache.py"))
    assert C._fingerprint() == was
    with open(copy / "expr.py", "a") as fh:
        fh.write("\n")
    changed = C._fingerprint()
    assert changed != was
    monkeypatch.setattr(sys, "version", sys.version + "x")
    assert C._fingerprint() != changed


def _one_store(cache):
    """A Store on the clean fixture with one small table written, and its file."""
    from jadart import keep
    from jadart.source import open_source
    from jadart.snapshot import walk_isolate
    src = open_source(CLEAN)

    def ask():
        keep.open_disk(src.data)
        try:
            store = keep._disk
            got = walk_isolate(src)
            return store, got
        finally:
            keep.close_disk()
    store, got = ask()
    assert store.misses == 1 and store.hits == 0
    (path,) = _files(cache)
    return ask, path, got


def test_a_file_that_is_not_what_was_written_is_not_read(cache):
    """A flipped byte, a cut file, a file moved under another table's name and a file
    that is not a cache file at all each read as no file, and the answer is built."""
    ask, path, got = _one_store(cache)
    good = path.read_bytes()
    store, again = ask()
    assert store.hits == 1 and again["strings"] == got["strings"]
    for bad in (good[:-1] + bytes([good[-1] ^ 1]), good[:len(good) // 2], b"",
                b"junk" * 100, good[:20] + bytes([good[20] ^ 1]) + good[21:]):
        path.write_bytes(bad)
        os.chmod(path, 0o600)
        store, again = ask()
        assert store.hits == 0 and again["strings"] == got["strings"]
        assert path.read_bytes() == good            # and written afresh
    moved = path.with_name("0" * 32 + ".tbl")
    os.replace(path, moved)
    from jadart import cache as C
    real = C.Store._file
    C.Store._file = lambda self, key: str(moved)
    try:
        store, _ = ask()
        assert store.hits == 1                      # its own name is in the seal ...
        C.Store._seal, seal = (lambda self, key, payload: seal(
            self, key + "x", payload)), C.Store._seal
        try:
            store, _ = ask()
            assert store.hits == 0                  # ... so under another it is no file
        finally:
            C.Store._seal = seal
    finally:
        C.Store._file = real


class _Planted:
    """What a hostile cache file would hold: a call of the file's choosing."""

    def __reduce__(self):
        return (os.mkdir, (_Planted.where,))


class _PlantedByClass:
    def __reduce__(self):
        import zipfile
        return zipfile.ZipFile, (_Planted.where, "w")


def test_a_cache_file_can_build_data_and_nothing_else(cache, tmp_path):
    """A file sealed as this program seals its own, holding a pickle that calls
    os.mkdir: the loader refuses the name before anything is called. So does a pickle
    naming a function of this package, and one naming a class that is not on the
    list: making a zipfile.ZipFile makes a file. Each as the file's head and as its
    table."""
    from jadart import cache as C, cli
    ask, path, got = _one_store(cache)
    key = [None]
    real = C.Store._load

    def load(self, k):
        key[0] = k
        return real(self, k)
    C.Store._load = load
    try:
        store, _ = ask()
        _Planted.where = str(tmp_path / "made")
        import array
        head = pickle.dumps(({}, ""), 5)
        evils = (pickle.dumps(_Planted(), 5), pickle.dumps(cli.main, 5),
                 pickle.dumps(pickle.loads, 5), pickle.dumps(eval, 5),
                 pickle.dumps(_PlantedByClass(), 5),
                 pickle.dumps(array.array("I", [1]), 5),    # by a function of array
                 pickle.dumps((os.system, []), 5), pickle.dumps(({}, 3), 5))
        for evil in evils + tuple(head + e for e in evils):
            store._home(False)
            path.write_bytes(C._MAGIC + store._seal(key[0], evil) + evil)
            os.chmod(path, 0o600)
            store, again = ask()
            assert store.hits == 0 and store.misses == 1
            assert again["strings"] == got["strings"]
            assert not os.path.exists(_Planted.where)
    finally:
        C.Store._load = real
    for module, name in C._CLASSES:
        __import__(module)
        thing = getattr(sys.modules[module], name)
        assert isinstance(thing, type), (module, name)     # a class, never a function


def test_a_file_or_directory_another_user_could_write_is_not_read(cache):
    """Loading a pickle someone else wrote runs their code, so nothing is read through a
    link, from a file others can write to, or under a directory others can write to. A
    file of another owner is refused the same way (the st_uid check), which a test
    cannot set up without being root."""
    ask, path, got = _one_store(cache)
    assert ask()[0].hits == 1
    os.chmod(path, 0o660)
    assert ask()[0].hits == 0
    os.chmod(path, 0o600)
    assert ask()[0].hits == 1
    real = path.with_name("real")
    os.replace(path, real)
    os.symlink(real, path)
    store, again = ask()
    assert store.hits == 0 and again["strings"] == got["strings"]
    # the link is replaced by a file, not written through
    assert not path.is_symlink() and real.exists()
    # a pipe there is not read either, and nobody waits for the other end of it
    path.unlink()
    os.mkfifo(path)
    done = threading.Event()
    asked = []
    threading.Thread(target=lambda: (asked.append(ask()[0].hits), done.set()),
                     daemon=True).start()
    assert done.wait(60) and asked == [0], "a pipe in the cache held the command"
    assert path.is_file()
    for d in (path.parent, cache):
        os.chmod(d, 0o777)
        assert ask()[0].hits == 0
        os.chmod(d, 0o700)
        assert ask()[0].hits == 1
    # a link where the cache directory should be: not followed, and nothing is written
    elsewhere = cache.with_name("elsewhere")
    os.replace(cache, elsewhere)
    os.symlink(elsewhere, cache)
    before = _files(elsewhere)
    assert ask()[0].hits == 0 and _files(elsewhere) == before


def test_the_cache_can_be_turned_off_and_a_failed_command_leaves_nothing(
        cache, monkeypatch):
    for off in ("0", "off", "no", "false", "OFF"):
        monkeypatch.setenv("JADART_CACHE", off)
        assert _fresh(["classes", CLEAN, "-f", "BenchAccount"])[0] == 0
    monkeypatch.setenv("JADART_CACHE", "1")
    assert _fresh(["--no-cache", "classes", CLEAN, "-f", "BenchAccount"])[0] == 0
    assert _fresh(["classes", CLEAN, "-f", "BenchAccount", "--no-cache"])[0] == 0
    assert not cache.exists()
    # an answer's tables are kept; those of a command that failed are not
    assert _fresh(["classes", CLEAN, "-f", "BenchAccount"])[0] == 0
    n = len(_files(cache))
    assert n >= 1
    from jadart import cli
    monkeypatch.setattr(cli, "cmd_strings", lambda args: 1 // 0)
    assert _fresh(["strings", CLEAN])[0] == 3
    assert len(_files(cache)) == n


def test_a_place_that_cannot_be_written_costs_nothing_but_the_cache(
        cache, monkeypatch, tmp_path):
    """A read-only home, or a file where the directory should be: the command answers
    as it does with no cache."""
    want = _fresh(["--no-cache", "classes", CLEAN, "-f", "BenchAccount"])
    blocker = tmp_path / "file"
    blocker.write_text("x")
    for where in (blocker, blocker / "below", "/proc/no/such/place"):
        monkeypatch.setenv("JADART_CACHE_DIR", str(where))
        assert _fresh(["classes", CLEAN, "-f", "BenchAccount"]) == want
    assert blocker.read_text() == "x"
    # a relative XDG_CACHE_HOME is not a place (the XDG specification says to ignore it)
    from jadart import cache as C
    monkeypatch.delenv("JADART_CACHE_DIR")
    monkeypatch.setenv("XDG_CACHE_HOME", "relative")
    assert os.path.isabs(C.root_dir()) and "relative" not in C.root_dir()
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    assert C.root_dir() == str(tmp_path / "jadart")


def test_the_cache_stays_under_its_bound(cache, monkeypatch, tmp_path):
    """The binaries used longest ago go first, the one in use last, and a temporary
    file a killed process left goes with them."""
    libs, homes = [], []
    for i in range(3):
        lib = tmp_path / f"lib{i}.so"
        lib.write_bytes(open(CLEAN, "rb").read() + bytes(i + 1))
        libs.append(str(lib))
        assert _fresh(["classes", libs[i], "-f", "BenchAccount"])[0] == 0
        homes += [d for d in cache.iterdir() if d not in homes]
    assert len(homes) == 3
    size = sum(f.stat().st_size for f in _files(cache))
    stale = homes[2] / ("0" * 32 + ".tbl.1.tmp")
    stale.write_bytes(b"x")
    os.utime(stale, (1, 1))
    for i, d in enumerate(homes):                   # each a minute older than the next
        t = d.stat().st_mtime - 60 * (3 - i)
        os.utime(d, (t, t))
    # room for two of the three and a little, and a command on the first, the oldest
    monkeypatch.setenv("JADART_CACHE_MB", str(size * 0.9 / (1 << 20)))
    assert _fresh(["strings", libs[0], "-g", "bench"])[0] == 0
    # the second went: the first is older, and is the one in use
    assert sorted(cache.iterdir()) == sorted([homes[0], homes[2]])
    assert not stale.exists()
    assert sum(f.stat().st_size for f in _files(cache)) <= size * 0.9
    walks = _calls(monkeypatch)
    assert _fresh(["classes", libs[0], "-f", "BenchAccount"])[0] == 0
    assert walks[0] == 0                            # the one in use was kept
    # no room at all: nothing is left, and nothing breaks
    monkeypatch.setenv("JADART_CACHE_MB", "0")
    assert _fresh(["classes", libs[1], "-f", "BenchAccount"])[0] == 0
    assert _files(cache) == []


def test_the_bound_removes_nothing_this_program_did_not_make(tmp_path, monkeypatch):
    """JADART_CACHE_DIR may name a directory that holds other things, and the default
    root is not ours alone either. Over the bound, every directory in the root was
    emptied of its files, oldest first, and a `.tmp` an hour old went from any of
    them even below the bound: a user's own files. Now only a directory named as a
    binary's is looked at, in it only files named as a table, a table half written
    or the lock, and a directory goes only when that leaves it empty."""
    import time
    from jadart import cache as C
    old = time.time() - 7200

    def aged(p, data=b"mine"):
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        os.utime(p, (old, old))
        return p
    for where in ("named", "default"):
        base = tmp_path / where
        if where == "named":
            monkeypatch.setenv("JADART_CACHE_DIR", str(base))
            root = base / "jadart"
        else:
            monkeypatch.delenv("JADART_CACHE_DIR")
            monkeypatch.setenv("XDG_CACHE_HOME", str(base))
            root = base / "jadart"
        monkeypatch.setenv("JADART_CACHE", "1")
        monkeypatch.setenv("JADART_CACHE_MB", "900")
        assert _fresh(["classes", CLEAN, "-f", "BenchAccount"])[0] == 0
        (home,) = [d for d in root.iterdir()]
        tables = _files(home)
        assert tables and C._OUR_DIR.fullmatch(home.name)
        like_ours = "0" * 32 + "-" + "1" * 16          # named as a binary's directory
        outside = aged(tmp_path / where / "elsewhere" / "kept.txt")
        os.symlink(outside.parent, root / ("2" * 32 + "-" + "3" * 16))
        os.symlink(outside.parent, root / "link")
        foreign = [
            aged(root / "notes.txt", b"x" * 4096), aged(root / "old.tmp"),
            aged(root / "photos" / "a.jpg", b"y" * 4096),
            aged(root / "photos" / "b.tmp"), aged(root / "photos" / "deep" / "c.tbl"),
            aged(root / like_ours / "report.pdf"), aged(root / like_ours / "x.tmp"),
            aged(root / like_ours / ("4" * 32 + ".tbl.bak")),
            aged(home / "mine.txt"), aged(home / "mine.tmp"),
            aged(home / ("5" * 31 + ".tbl")), aged(base / "above.tmp"), outside,
        ]
        for d in (root / "photos", root / like_ours):
            os.utime(d, (old, old))
        half = aged(home / ("6" * 32 + ".tbl.77.tmp"))  # ours, and a killed writer's
        monkeypatch.setenv("JADART_CACHE_MB", "0.0001")
        assert _fresh(["strings", CLEAN, "-g", "bench"])[0] == 0
        for f in foreign:
            assert f.exists() and f.read_bytes() in (b"mine", b"x" * 4096, b"y" * 4096), f
        assert not half.exists()
        assert not [t for t in tables if t.exists()]    # our own tables went
        assert home.exists()                            # not empty: a file of theirs
        assert (root / "link").is_symlink()
        assert (root / ("2" * 32 + "-" + "3" * 16)).is_symlink()


def test_an_odd_place_for_the_cache_leaves_nothing_outside_it(tmp_path, monkeypatch):
    """JADART_CACHE_DIR empty, `.`, relative, a file, a link to a directory, a link
    to nothing: the command answers the same, and what
    it makes is a `jadart` directory in the place named and nothing beside it."""
    from jadart import cache as C
    monkeypatch.setenv("JADART_CACHE", "0")
    want = _fresh(["classes", CLEAN, "-f", "BenchAccount"])
    monkeypatch.setenv("JADART_CACHE", "1")
    monkeypatch.delenv("XDG_CACHE_HOME", raising=False)
    home, work, real = tmp_path / "home", tmp_path / "work", tmp_path / "real"
    for d in (home, work, real):
        d.mkdir()
    (work / "file").write_text("x")
    os.symlink(real, work / "link")
    os.symlink(tmp_path / "nowhere", work / "dangling")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.chdir(work)

    def everything():
        return sorted(str(p.relative_to(tmp_path)) for p in tmp_path.rglob("*")
                      if "jadart" not in p.relative_to(tmp_path).parts)
    before = everything()
    made = {"": home / ".cache" / "jadart", ".": work / "jadart",
            "rel/place": work / "rel" / "place" / "jadart", "file": None,
            "file/below": None, "link": real / "jadart", "dangling": None,
            "link/../.": work / "jadart"}
    for value, where in made.items():
        monkeypatch.setenv("JADART_CACHE_DIR", value)
        assert _fresh(["classes", CLEAN, "-f", "BenchAccount"]) == want, value
        if where is not None:
            assert [f for f in _files(where) if f.suffix == ".tbl"], value
            assert stat.S_IMODE(where.stat().st_mode) == 0o700
    assert (work / "file").read_text() == "x"
    assert not (tmp_path / "nowhere").exists()
    # beside the directories named `jadart`, only the directories leading to one
    assert set(everything()) - set(before) == {"home/.cache", "work/rel",
                                               "work/rel/place"}
    monkeypatch.setenv("JADART_CACHE_DIR", "/")
    assert C.root_dir() == "/jadart"                    # named, so theirs to choose


def test_a_server_keeps_in_memory_and_does_not_touch_the_cache(cache, monkeypatch):
    """`jadart serve` builds each table once and keeps it in memory. It neither writes
    the cache nor reads it, empty or full, and answers as a command with no cache."""
    _needs_capstone()
    from helpers import _Served
    lines = [["classes", CLEAN, "-f", "BenchAccount"], ["lift", CLEAN, "benchWithdraw"],
             ["functions", CLEAN, "-n", "5"]]
    want = [_fresh(["--no-cache", *argv]) for argv in lines]

    def served_answers():
        served = _Served(CLEAN)
        try:
            return [served.ask(argv) for argv in lines]
        finally:
            served.close()
    assert served_answers() == want
    assert not cache.exists()                           # empty: nothing written
    assert [_fresh(argv) for argv in lines] == want
    files = {f: f.stat().st_mtime_ns for f in _files(cache)}
    assert files
    for f in files:                                     # full: nothing read
        f.write_bytes(b"not a table")
        os.utime(f, ns=(files[f], files[f]))
    walks = _calls(monkeypatch)
    assert served_answers() == want and walks[0] >= 1
    assert {f: f.stat().st_mtime_ns for f in _files(cache)} == files
    assert all(f.read_bytes() == b"not a table" for f in files)


def test_every_table_a_command_keeps_is_one_the_cache_may_hold(cache, monkeypatch):
    """A table that held a class _CLASSES does not name would be built by every
    command. The two resolvers are functions over the image and are never written;
    EntryNames holds one of them."""
    _needs_capstone()
    from jadart import cache as C
    failed = {}
    real = C.Store._save

    def save(self, key, out):
        try:
            return real(self, key, out)
        except Exception as e:
            failed[key.split("\x1f")[0]] = e
            raise
    monkeypatch.setattr(C.Store, "_save", save)
    for argv in _serve_lines(CLEAN, "benchWithdraw", "BenchAccount", "bench"):
        _fresh(argv)
    assert set(failed) <= {"jadart.expr.make_arity_resolver",
                           "jadart.expr.make_return_resolver",
                           "jadart.program.entry_names"}, failed


#: The kept functions whose result is never written, and why.
_NOT_WRITTEN = {
    # each returns a function, or an object that holds one
    "jadart.expr.make_arity_resolver", "jadart.expr.make_return_resolver",
    "jadart.program.entry_names",
}


def test_no_table_is_refused_but_the_ones_that_hold_a_function(cache, monkeypatch,
                                                              tmp_path):
    """A table the writer refuses is built by every command again, and nothing says
    so: a new class, or an answer hung on an image after it was returned
    (disasm.shared_bodies did), turns the cache off for that table unseen. Every
    command here, on every fixture, must write every table it built except the
    resolvers, whose results are functions."""
    _needs_capstone()
    from jadart import cache as C
    refused: dict = {}
    built: set = set()
    real = C.Store.flush

    def flush(self, detach=False):
        todo = [key for key, _out in self.todo]
        real(self, detach)
        for key in todo:
            fn = key.split("\x1f")[0]
            built.add(fn)
            if key not in self.stored and fn not in _NOT_WRITTEN:
                refused.setdefault(fn, key)
    monkeypatch.setattr(C.Store, "flush", flush)
    here = os.path.dirname(CLEAN.split("/clean/")[0] + "/")
    libs = [CLEAN, OBF] + [p for p in (
        os.path.join(here, "clean-x64", "lib", "x86_64", "libapp.so"),
        os.path.join(here, "obf-x64", "lib", "x86_64", "libapp.so"))
        if os.path.exists(p)]
    sig = str(tmp_path / "ref.sig")
    monkeypatch.setenv("JADART_CACHE", "0")
    assert _fresh(["signatures", CLEAN, "-o", sig])[0] == 0
    monkeypatch.setenv("JADART_CACHE", "1")
    for n, lib in enumerate(libs):
        monkeypatch.setenv("JADART_CACHE_DIR", str(cache / str(n)))
        for argv in (["lift", lib, "0x1000"], ["decompile", lib, "Object"],
                     ["functions", lib, "-n", "3"], ["classes", lib, "-f", "A"],
                     ["selectors", lib], ["xrefs", lib, "string", "a"],
                     ["xrefs", lib, "function", "0x1000"], ["verify", lib],
                     ["strings", lib, "-g", "a"], ["constants", lib],
                     ["symbols", lib, "-n", "3"], ["behavior", lib], ["ffi", lib],
                     ["disasm", lib, "0x1000"], ["hook", lib, "0x1000"],
                     ["decompile", lib, "Object", "-l", "dart:core"],
                     ["diff", lib, lib, "--app", "-n", "3"],
                     ["functions", lib, "-n", "3", "--sigs", sig],
                     ["lift", lib, "0x1000", "--sigs", sig],
                     ["symbols", lib, "-n", "3", "--sigs", sig, "--identifiers"]):
            _fresh(argv)
    assert not refused, "\n".join(sorted(refused.values()))
    assert len(built - _NOT_WRITTEN) >= 10
    assert "jadart.disasm.function_name_by_pc" in built     # its marker sat on a class
    assert _files(cache)


def test_a_table_that_would_not_mean_the_same_when_read_back_is_not_written(cache):
    """What the cache refuses to write, so that no class has to remember: a dict or a
    set keyed by id(), which names nothing in the next process (a memo of that kind
    once printed wrong names), a set that was not built from its members in order,
    which could list them otherwise when read back, a set of things with no order, and
    a function."""
    from jadart import cache as C, keep
    from jadart.source import open_source
    src = open_source(CLEAN)

    def kept_as(make):
        keep.open_disk(src.data)
        try:
            store = keep._disk
            fn = keep.kept(make)
            got = fn(src)
            assert fn(src) is got               # kept for the command, whatever follows
        finally:
            keep.close_disk()
        keep.open_disk(src.data)
        try:
            again = keep._disk
            back = fn(src)
            return again.hits == 1, got, back
        finally:
            keep.close_disk()

    thing = "a string"

    def plain(_src):
        return {"names": ["a", "b"], 7: (1, 2), "set": keep.settled({3, 1, 2}),
                "big value": 1 << 60, "frozen": keep.settled(frozenset("cab"))}

    def id_key(_src):
        return {"memo": {id(thing): thing}}

    def id_pair_key(_src):
        return {"memo": {(id(thing), 0): thing}}

    def id_member(_src):
        return {"seen": keep.settled({id(thing)})}

    def unsettled(_src):
        s = set(range(0, 80, 8))                # 0 and 8 and 16 meet in a small table
        for n in range(0, 64, 8):
            s.discard(n)
        s.update(range(0, 64, 8))
        assert list(s) != list(set(sorted(s)))
        return {"targets": s}

    def unordered(_src):
        return {"mixed": {1, "one"}}

    def function(_src):
        return lambda pc: pc

    hit, got, back = kept_as(plain)
    assert hit and back == got and back is not got
    assert [type(v) for v in back.values()] == [type(v) for v in got.values()]
    assert list(back["set"]) == list(got["set"]) == list(set(sorted({1, 2, 3})))
    for make in (id_key, id_pair_key, id_member, unsettled, unordered, function):
        hit, got, back = kept_as(make)
        assert not hit, make.__name__
    assert len(_files(cache)) == 1


def test_one_object_in_two_tables_is_one_object_when_both_are_read_back(cache):
    """A table that holds an object of an earlier table names it and holds no copy: a
    lookup by identity finds it in the next process as it did in this one."""
    from jadart import keep
    from jadart.disasm import CodeRange
    from jadart.source import open_source
    src = open_source(CLEAN)

    def first(_src):
        return [CodeRange(4 * i, 4, i) for i in range(5)], {"k": [1]}

    def second(ranges, shared):
        return {"picked": ranges[3], "all": ranges, "shared": shared["k"]}
    first, second = keep.kept(first), keep.kept(second)

    def ask():
        keep.open_disk(src.data)
        try:
            ranges, shared = first(src)
            got = second(ranges, shared)
            return keep._disk.hits, ranges, shared, got
        finally:
            keep.close_disk()
    assert ask()[0] == 0
    hits, ranges, shared, got = ask()
    assert hits == 2
    assert got["picked"] is ranges[3] and got["all"] is ranges
    assert got["shared"] is shared["k"]


def test_a_release_is_named_and_not_copied(cache):
    """An Epoch is one object of versions.py, compared by identity with its class id
    table. A header read back holds that object."""
    from jadart import keep
    from jadart.snapshot import walk_isolate
    from jadart.source import open_source
    from jadart.versions import known_epochs
    src = open_source(CLEAN)
    for _ in range(2):
        keep.open_disk(src.data)
        try:
            hdr = walk_isolate(src)["header"]
            hits = keep._disk.hits
        finally:
            keep.close_disk()
        assert any(hdr.epoch is e for e in known_epochs())
    assert hits == 1


def _ask_classes():
    return _fresh(["classes", CLEAN, "-f", "BenchAccount"])


def test_a_file_of_another_owner_is_not_read(cache, monkeypatch):
    want = _ask_classes()
    walks = _calls(monkeypatch)
    assert _ask_classes() == want and walks[0] == 0
    mine = os.geteuid()
    monkeypatch.setattr(os, "geteuid", lambda: mine + 1)
    before = _files(cache)
    assert _ask_classes() == want and walks[0] >= 1
    assert _files(cache) == before              # and nothing is written beside them


def test_a_full_disk_and_a_write_that_fails_halfway_cost_only_the_cache(
        cache, monkeypatch):
    import errno
    want = _fresh(["--no-cache", "classes", CLEAN, "-f", "BenchAccount"])
    real = os.replace

    def full(*a, **k):
        raise OSError(errno.ENOSPC, "No space left on device")
    monkeypatch.setattr(os, "replace", full)
    assert _ask_classes() == want
    assert _files(cache) == []                  # the temporary file is taken away
    monkeypatch.setattr(os, "replace", real)
    real_open = os.open

    def no_room(path, flags, mode=0o777, **k):
        if str(path).endswith(".tmp"):
            raise OSError(errno.ENOSPC, "No space left on device")
        return real_open(path, flags, mode, **k)
    monkeypatch.setattr(os, "open", no_room)
    assert _ask_classes() == want and _files(cache) == []
    monkeypatch.setattr(os, "open", real_open)
    walks = _calls(monkeypatch)
    assert _ask_classes() == want and _ask_classes() == want
    assert walks[0] == 1 and _files(cache)


def test_no_home_and_no_cache_directory_cost_only_the_cache(cache, monkeypatch, tmp_path):
    want = _fresh(["--no-cache", "classes", CLEAN, "-f", "BenchAccount"])
    monkeypatch.delenv("JADART_CACHE_DIR")
    monkeypatch.delenv("XDG_CACHE_HOME", raising=False)
    for home in (str(tmp_path / "no" / "such" / "home"), "", "relative/home"):
        monkeypatch.setenv("HOME", home)
        assert _ask_classes() == want
    assert not (tmp_path / "no").exists() or _files(tmp_path / "no")
    assert not os.path.exists("relative")


def test_a_file_of_another_format_is_not_read(cache, monkeypatch):
    """A later Jadart may write another format under the same name of file: the first
    line says which, and any other is no file."""
    from jadart import cache as C
    want = _ask_classes()
    (path,) = _files(cache)
    blob = path.read_bytes()
    assert blob.startswith(C._MAGIC)
    path.write_bytes(b"jadart-cache-0\n" + blob[len(C._MAGIC):])
    os.chmod(path, 0o600)
    walks = _calls(monkeypatch)
    assert _ask_classes() == want and walks[0] == 1
    assert path.read_bytes() == blob


def _process(argv, cache, mode="1"):
    import subprocess
    root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
    env = {**os.environ, "JADART_CACHE": mode, "JADART_CACHE_DIR": str(cache),
           "PYTHONPATH": root}
    return subprocess.Popen([sys.executable, "-m", "jadart", *argv], env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def test_two_commands_writing_at_once_leave_whole_files(cache):
    """Six processes build and write the same tables together. Each file is written
    under a name of its writer's own and renamed, so whichever lands last is whole, and
    the command after them reads it."""
    argv = ["classes", CLEAN, "-f", "BenchAccount"]
    want = _fresh(["--no-cache", *argv])
    procs = [_process(argv, cache, "wait") for _ in range(6)]
    for p in procs:
        out, err = p.communicate()
        assert (p.returncode, out.decode(), err.decode()) == want
    files = _files(cache)
    assert files and all(f.suffix == ".tbl" for f in files)
    p = _process(argv, cache, "wait")
    out, err = p.communicate()
    assert (p.returncode, out.decode(), err.decode()) == want
    assert [f.stat().st_mtime_ns for f in _files(cache)] == [
        f.stat().st_mtime_ns for f in files]            # read, and not written again


def test_a_command_of_its_own_ends_before_its_tables_are_written(cache):
    """The files are for the next command, so a process does not make its user wait
    for them: a fork that holds none of its streams writes them. JADART_CACHE=wait
    writes before the process ends."""
    import time
    argv = ["classes", CLEAN, "-f", "BenchAccount"]
    p = _process(argv, cache / "waited", "wait")
    out, _err = p.communicate()
    assert p.returncode == 0 and _files(cache / "waited")
    p = _process(argv, cache / "forked")
    assert p.communicate()[0] == out and p.returncode == 0  # the pipes closed: no wait
    end = time.monotonic() + 60
    while time.monotonic() < end and not (
            (cache / "forked").exists() and _files(cache / "forked")
            and not [f for f in _files(cache / "forked") if f.suffix != ".tbl"]):
        time.sleep(0.05)
    assert [f.name for f in _files(cache / "forked")] == [
        f.name for f in _files(cache / "waited")]


def test_the_library_and_a_command_told_not_to_write_nothing(cache, monkeypatch):
    """Only a command of the command line opens the cache. A caller of the library
    functions, which is what a test or a script is, reads and writes none."""
    import jadart
    from jadart.disasm import load_instructions
    from jadart.program import recover_program
    assert recover_program(CLEAN).classes and load_instructions(CLEAN)[0].text
    assert jadart.parse_libapp(CLEAN)
    assert not cache.exists()
    assert _fresh(["--no-cache", "classes", CLEAN, "-f", "BenchAccount"])[0] == 0
    assert not cache.exists()


# --- what a table's builder read and said besides its arguments ------------------------

def test_what_the_builder_of_a_table_said_is_said_by_its_reader(cache, monkeypatch,
                                                                tmp_path):
    """A file whose vm snapshot is refused is read without it, and the command says so
    once on stderr and in `-j` (#364). The reason is found while a kept table is built,
    so a command that read the table said nothing: it is written with the table."""
    _needs_capstone()
    from helpers import _vm_snapshot_of, _with_vm_snapshot
    with open(CLEAN, "rb") as f:
        d = f.read()
    _, blob = _vm_snapshot_of(d)
    b = bytearray(blob)
    b[-2:] = b[-4:-2]                                  # the last stub named twice
    bad = _with_vm_snapshot(tmp_path, d, b)
    lines = [["classes", bad, "-f", "BenchAccount"],
             ["-j", "classes", bad, "-f", "Bench"],
             ["lift", bad, "benchWithdraw"], ["verify", bad], ["-j", "verify", bad],
             ["functions", bad, "-n", "3"], ["strings", bad, "-g", "bench"],
             ["decompile", bad, "BenchAccount"]]
    monkeypatch.setenv("JADART_CACHE", "0")
    fresh = [_fresh(argv) for argv in lines]
    assert sum("vm snapshot is not read" in err for _rc, _out, err in fresh) >= 5
    monkeypatch.setenv("JADART_CACHE", "1")
    for _pass in range(2):
        for argv, want in zip(lines, fresh):
            assert _fresh(argv) == want, argv
    # read in the other order, each table by a command that did not build it
    for argv, want in reversed(list(zip(lines, fresh))):
        assert _fresh(argv) == want, argv


def _module_state() -> dict:
    """Every global of every module of the package: which object it is, and how many
    items it has where it holds some."""
    out = {}
    for name, mod in list(sys.modules.items()):
        if name == "jadart" or name.startswith("jadart."):
            for k, v in list(vars(mod).items()):
                n = len(v) if isinstance(v, (dict, list, set, bytearray)) else None
                out[name, k] = (id(v), n)
    return out


#: The globals a kept function may leave changed, and why that is no answer lost.
_MAY_CHANGE = {
    # the reason a vm snapshot was refused: written with the table (Store.built)
    ("jadart.baseobjects", "_refused"),
    # a count nothing reads
    ("jadart.dispatch", "LAST_AMBIGUOUS"),
    # the decoder, made at first use: a function of the capstone installed, which is
    # in the cache's fingerprint
    ("jadart.disasm", "_MD"), ("jadart.disasm", "_HAVE_LITE"),
    # memos of a pure function of their key: text of a word, parsed operand text, a
    # target's registers. A reader fills them again as it asks.
    ("jadart.disasm", "_A64_TEXT"), ("jadart.disasm", "_A64_BRANCH"),
    ("jadart.clusters", "_ROUTING_CACHE"),              # by a release's cid table
    ("jadart.expr", "_CANON_CACHE"), ("jadart.expr", "_IMM_CACHE"),
    ("jadart.expr", "_MEM_CACHE"), ("jadart.expr", "_SPLIT_CACHE"),
    ("jadart.expr", "_STUB_KILL"),
    ("jadart.expr", "_DEFUSE_CACHE"), ("jadart.expr", "_AF_ROW_CACHE"),
    ("jadart.expr", "_LR_REG"), ("jadart.expr", "_FRAME_REGS"),
    # one copy of equal values, for memory
    ("jadart.expr", "_REGSET_INTERN"), ("jadart.expr", "_DEFUSE_INTERN"),
    # The bit that stands for a register in a mask, given out as registers are met.
    # A mask in a table would mean other registers to a reader, so no table may hold
    # one: test_a_table_holds_no_register_mask writes under another numbering.
    ("jadart.expr", "_REG_BIT"), ("jadart.expr", "_BIT_REG"),
    ("jadart.expr", "_SPELLED_BIT"),
}


def test_the_pool_map_is_written_alike_whatever_the_command_asked_it():
    """What a slot holds is worked out when a line asks, and the answers are kept on the
    pool map. Written with it they made the file depend on the command, and a set among
    them, in the order the pool filled it, had the writer refuse the pool map of a large
    app: each `lift` that printed a type by its value built it again."""
    from jadart.disasm import build_pool_map, load_instructions, pool_byte_offset
    image, fr, _hdr = load_instructions(CLEAN)
    held = build_pool_map(fr, image.arch).held
    was = held.__getstate__()
    said = [held.lift_object(off) or held.lift_value(off) for off in
            (pool_byte_offset(i, image.arch) for i in range(len(fr.pool)))]
    assert any(t and t.startswith("const Type{") for t in said)
    assert held.__getstate__() == was


def test_a_kept_table_leaves_nothing_behind_but_its_result(cache, monkeypatch):
    """A command that reads a table from the cache runs none of the code that built it.
    So whatever that code leaves in a module global, a count or a note or a memo that
    later code reads, is lost to that command. Each kept call of each command is
    checked here to leave every global of the package as it found it; the ones in
    _MAY_CHANGE are carried or unread."""
    _needs_capstone()
    from jadart import cache as C
    changed: dict = {}
    real_mark, real_built = C.Store.mark, C.Store.built

    def mark(self):
        return real_mark(self), _module_state()

    def built(self, key, out, marks):
        after = _module_state()
        for at, was in marks[1].items():
            if at in after and after[at] != was and at not in _MAY_CHANGE:
                changed.setdefault(at, key.split("\x1f")[0])
        real_built(self, key, out, marks[0])
    monkeypatch.setattr(C.Store, "mark", mark)
    monkeypatch.setattr(C.Store, "built", built)
    X64 = CLEAN.replace("clean", "clean-x64").replace("arm64-v8a", "x86_64")
    for lib in (CLEAN, OBF, X64):
        if not os.path.exists(lib):
            continue
        for argv in (["lift", lib, "0x1000"], ["functions", lib, "-n", "3"],
                     ["classes", lib, "-f", "A"], ["selectors", lib],
                     ["xrefs", lib, "string", "a"], ["verify", lib],
                     ["strings", lib, "-g", "a"], ["constants", lib]):
            _fresh(argv)
    assert not changed, "\n".join(map(str, sorted(changed.items())))


def test_a_table_holds_no_register_mask(cache):
    """expr.py numbers a register's bit in a mask when it first meets the register, so
    a mask means something in its own process alone. The tables here are written by
    processes that numbered seven registers nobody has first and the common ones in
    another order, and read by processes that did not: each prints what it prints
    with no cache."""
    _needs_capstone()
    import subprocess
    root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
    other = ("import sys, jadart.expr as E\n"
             "for r in ['zz%d' % i for i in range(7)] + ['x28', 'x27', 'sp', 'x15',"
             " 'x0', 'd3', 'lr', 'fp', 'x1', 'x5', 'rax', 'r13']:\n"
             "    E._reg_bit(r)\n"
             "from jadart.cli import main\n"
             "sys.exit(main(sys.argv[1:]))\n")

    def run(argv, mode, how):
        env = {**os.environ, "JADART_CACHE": mode, "JADART_CACHE_DIR": str(cache),
               "PYTHONPATH": root}
        p = subprocess.run([sys.executable, *how, *argv], env=env, capture_output=True)
        return p.returncode, p.stdout, p.stderr
    X64 = CLEAN.replace("clean", "clean-x64").replace("arm64-v8a", "x86_64")
    for lib in (CLEAN, X64):
        if not os.path.exists(lib):
            continue
        lines = [["lift", lib, "benchWithdraw"], ["functions", lib, "-n", "20"],
                 ["decompile", lib, "BenchAccount"], ["selectors", lib]]
        want = [run(argv, "0", ["-m", "jadart"]) for argv in lines]
        assert all(w[0] == 0 and w[1] for w in want)
        assert [run(argv, "wait", ["-c", other]) for argv in lines] == want
        assert _files(cache)
        assert [run(argv, "wait", ["-m", "jadart"]) for argv in lines] == want


def test_a_table_does_not_depend_on_a_flag_or_the_environment(cache, monkeypatch,
                                                              tmp_path):
    """A table is named by the binary and the call's arguments. A flag or a variable
    of the environment that changed what a kept function returns would be an answer
    from another setting. Each command is written under one setting and read under
    another, both ways, and prints what it prints there with no cache."""
    _needs_capstone()
    import shutil
    settings = [
        ({}, []),
        ({"NO_COLOR": "1", "TERM": "dumb"}, ["--color", "never"]),
        ({"JADART_DEBUG": "1", "COLUMNS": "40"}, ["--color", "always"]),
        ({"PYTHONHASHSEED": "5", "LC_ALL": "C", "JADART_CACHE_MB": "900"},
         ["-j"]),
    ]

    def lines(rest):
        return [[*rest, "lift", CLEAN, "benchWithdraw"],
                [*rest, "decompile", CLEAN, "BenchAccount"],
                [*rest, "functions", CLEAN, "-n", "5", "-s", "callers"],
                [*rest, "classes", CLEAN, "-f", "BenchAccount"],
                [*rest, "info", CLEAN], [*rest, "info", CLEAN, "--lenient"],
                [*rest, "xrefs", CLEAN, "string", "bench"]]

    def run(i, mode, where):
        env, flags = settings[i]
        with monkeypatch.context() as m:
            for k, v in env.items():
                m.setenv(k, v)
            m.setenv("JADART_CACHE", mode)
            m.setenv("JADART_CACHE_DIR", str(where))
            return [_fresh(argv) for argv in lines(flags)]
    fresh = [run(i, "0", cache) for i in range(len(settings))]
    for w in range(len(settings)):
        mine = tmp_path / f"w{w}"
        assert run(w, "1", mine) == fresh[w]
        for r in range(len(settings)):
            copy = tmp_path / "copy"
            shutil.copytree(mine, copy)
            os.chmod(copy, 0o700)
            assert run(r, "1", copy) == fresh[r], (w, r)
            shutil.rmtree(copy)


def test_a_release_nobody_vetted_is_refused_from_the_cache_as_without(cache,
                                                                      monkeypatch,
                                                                      tmp_path):
    """`info --lenient` prints the header of a release this program does not know, and
    every other command refuses the file. Neither leaves the other a table."""
    from jadart.snapshot import parse_libapp
    with open(CLEAN, "rb") as f:
        d = f.read()
    known = parse_libapp(CLEAN)["isolate"].version_hash.encode()
    path = tmp_path / "libapp.so"
    path.write_bytes(d.replace(known, b"0" * 32))
    lines = [["info", str(path), "--lenient"], ["info", str(path)],
             ["classes", str(path)], ["lift", str(path), "0x1000"],
             ["-j", "info", str(path), "--lenient"]]
    monkeypatch.setenv("JADART_CACHE", "0")
    fresh = [_fresh(argv) for argv in lines]
    assert fresh[0][0] == 0 and fresh[1][0] != 0 and fresh[2][0] != 0
    monkeypatch.setenv("JADART_CACHE", "1")
    for _pass in range(2):
        for argv, want in list(zip(lines, fresh)) + list(zip(lines, fresh))[::-1]:
            assert _fresh(argv) == want, argv
    assert not cache.exists() or not _files(cache)


# --- many commands at once, and whose directory it is -----------------------------------

def test_one_command_writes_and_the_others_started_with_it_do_not(cache, monkeypatch):
    """Twenty commands started together on a new binary each build the same tables.
    One holds the binary's lock and writes; a command that finds the lock held writes
    nothing and answers as ever. A lock left by a killed writer is taken over once it
    is old, and a writer gives its lock back."""
    import time
    from jadart import cache as C
    want = _fresh(["--no-cache", "classes", CLEAN, "-f", "BenchAccount"])
    assert _ask_classes() == want
    (table,) = _files(cache)
    lock = table.with_name(C._LOCK)
    table.unlink()
    lock.write_bytes(b"")
    assert _ask_classes() == want
    assert _files(cache) == [lock]                      # held: nothing written
    old = time.time() - C._STALE_SECONDS - 5
    os.utime(lock, (old, old))
    assert _ask_classes() == want
    assert _files(cache) == [table]             # stale: taken, written, given back
    # and a lock that is a link is not followed
    table.unlink()
    target = cache / "elsewhere"
    target.write_bytes(b"x")
    os.symlink(target, lock)
    assert _ask_classes() == want
    assert target.read_bytes() == b"x"


def test_a_writer_that_outlives_its_command_has_a_time_limit(cache):
    """The fork that writes the tables is waited for by nobody, so it must not stay
    for ever on a machine that is stuck: after WRITE_SECONDS it stops where it is,
    leaving no half file and no lock."""
    import subprocess
    import time
    root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
    stuck = ("import os, sys, time\n"
             "from jadart import cache as C\n"
             "C.WRITE_SECONDS = 1\n"
             "real = C.Store._write\n"
             "def slow(self, key, payload):\n"
             "    open(self._file(key) + '.0.tmp', 'wb').close()\n"
             "    try:\n"
             "        time.sleep(60)\n"
             "    finally:\n"
             "        os.unlink(self._file(key) + '.0.tmp')\n"
             "    real(self, key, payload)\n"
             "C.Store._write = slow\n"
             "from jadart import cli\n"
             "sys.exit(cli.main())\n")
    env = {**os.environ, "JADART_CACHE": "1", "JADART_CACHE_DIR": str(cache),
           "PYTHONPATH": root}
    began = time.monotonic()
    p = subprocess.run([sys.executable, "-c", stuck, "classes", CLEAN, "-f",
                        "BenchAccount"], env=env, capture_output=True)
    assert p.returncode == 0 and p.stdout
    took = time.monotonic() - began
    seen = set()
    end = time.monotonic() + 30
    while time.monotonic() < end:
        names = {f.suffix for f in _files(cache)} if cache.exists() else set()
        seen |= names
        if seen and not names:
            break
        time.sleep(0.02)
    # It held the lock, wrote no table (each write is a minute long here), and left
    # neither the lock nor the half file it may have begun.
    assert ".lock" in seen and ".tbl" not in seen and not _files(cache)
    assert time.monotonic() - began < took + 30         # and not after the minute


def test_nothing_is_made_in_a_directory_of_another_user(cache, monkeypatch, tmp_path):
    """Run as root under sudo with the caller's HOME, the first command made a
    root-owned ~/.cache, which the caller's other programs could then not write to.
    The cache's directories are made only below one this user owns."""
    from jadart import cache as C
    want = _fresh(["--no-cache", "classes", CLEAN, "-f", "BenchAccount"])
    monkeypatch.delenv("JADART_CACHE_DIR")
    monkeypatch.delenv("XDG_CACHE_HOME", raising=False)
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    real = os.geteuid()
    monkeypatch.setattr(os, "geteuid", lambda: real + 1)    # sudo: another user's home
    assert _ask_classes() == want
    assert list(home.iterdir()) == []
    (home / ".cache").mkdir()
    assert _ask_classes() == want
    assert list((home / ".cache").iterdir()) == []
    monkeypatch.setattr(os, "geteuid", lambda: real)        # the user themselves
    assert _ask_classes() == want
    assert _files(home / ".cache" / "jadart")
    assert stat.S_IMODE(os.stat(home / ".cache" / "jadart").st_mode) == 0o700
    # a place the user names is theirs to choose, wherever it is
    monkeypatch.setenv("JADART_CACHE_DIR", str(tmp_path / "a" / "b"))
    assert C._may_make(str(tmp_path / "a" / "b"))


def test_a_table_built_on_another_writer_s_file_is_not_read(cache):
    """A table names the objects of an earlier table by their place in its file. Two
    commands at once may each write that earlier table, and nothing makes them number
    its objects alike. So a file records which very file it was built on, and with any
    other in its place it is no file."""
    from jadart import keep
    from jadart.disasm import CodeRange
    from jadart.source import open_source
    src = open_source(CLEAN)

    def first(_src):
        return [CodeRange(4 * i, 4, i) for i in range(5)]

    def second(ranges):
        return {"picked": ranges[3]}
    first, second = keep.kept(first), keep.kept(second)

    def ask():
        keep.open_disk(src.data)
        try:
            ranges = first(src)
            got = second(ranges)
            return keep._disk, ranges, got
        finally:
            keep.close_disk()
    store = ask()[0]
    k1, k2 = list(store.memo)
    store, ranges, got = ask()
    assert store.hits == 2 and got["picked"] is ranges[3]
    # another writer's file of the first table: whole, sealed, and not the same bytes
    path = store._file(k1)
    with open(path, "rb") as f:
        blob = f.read()
    os.unlink(path)
    store._write(k1, blob[len(b"jadart-cache-2\n") + 32:] + b"\0")
    store, ranges, got = ask()
    assert (store.hits, store.misses) == (1, 1) and got["picked"] is ranges[3]
    store, ranges, got = ask()
    assert store.hits == 2 and got["picked"] is ranges[3]  # and written on the new one
