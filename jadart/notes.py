"""The names and comments a reader gives a binary: `jadart rename`, `note` and `notes`.

A reader, a person or an agent, works out that `sub_0x30ac68` checks the PIN. That is
written to a file here, and every command prints it from then on, in this session and
the next, for this reader and for any other who reads the same file.

Never taken for what the binary says. A given name ends in `^` wherever it is printed,
`checkPin^`, and a line a reader wrote begins `//^ `. No name of the binary spells the
first (fill.visible escapes a `^` that is not the operator), and a comment the tool
makes has a space after its `//`. `~` stays the mark of a name inferred from a reference
build.

Never part of a fact. The lifter decides by name what a callee is, a selector is voted
for by name, a behaviour is found by name. So no table the analysis reads ever holds a
given name. A name goes on where text is made, in one of three ways:

  over the finished lines (`Given.lines`), in place of a spelling the tool minted itself
  and that names one thing: `sub_0x30ac68`, `sel_0x49df`, `pool_0x2d0`, a static field
  the snapshot kept no name for. A spelling that any string of the binary holds is never
  replaced, so what is replaced is never text of the binary;

  a function the binary does name is printed with a suffix after its name in the lines
  the lifter makes (`Given.printer`), which says which function it is, and the given name
  then takes the place of both. Every rule of the lifter still goes by the name the
  binary has;

  in a header, or the row of a listing, where the address is known (`Given.label`). The
  name the binary has stands behind the given one, and `-j` keeps it in its own field.

tests/test_notes.py gives a few hundred names, turns each back, and compares the bytes.

Never another build's. The file states the SHA-256 and the length of the binary it is
for, and is read for no other. `jadart notes OLD --port NEW` carries entries over to
the functions `jadart diff` proves unchanged, and lists the rest.

Never half a file, never a lost write. The file is JSON Lines: a header, then one
entry a line, sorted, so that git merges two readers' work line by line. A writer
takes a lock, reads the file, changes it, writes a temporary file and renames it. A
reader takes no lock: it sees the file before the write or after it. A line that is
not an entry stops every command with the file and the line named (`--no-notes` is the
way round), and no command rewrites such a file. Two different entries for one target,
which a merge can leave, are both left out, and `rename` or `note` settles it.

Where the file is: `--notes PATH`, else JADART_NOTES, else the user's data directory
(`default_dir`). PATH is the file, or a directory with one file for each binary, named
by the length and the hash (`file_name`). The default is by hash and not beside the
binary because the same libapp.so is unpacked again and again into new folders, and is
read out of an APK that is one file: the bytes are what a reader's work belongs to.
"""
from __future__ import annotations

import json
import os
import re

from .errors import InputError

#: What ends a given name wherever it is printed.
MARK = "^"
#: What begins a line a reader wrote.
SAID = "//^ "
VERSION = 1
_HEAD = "jadart-notes"
#: The bounds of one entry and of a file. A notes file can come from anybody.
NAME_MAX, NOTE_MAX, FILE_MAX = 64, 2000, 16 << 20
#: How long a writer waits for the one before it, and how old the lock file of one that
#: was killed has to be (_Lock). A writer takes the time of one file read and written.
LOCK_SECONDS, STALE_SECONDS = 10.0, 300.0
_OFF = ("0", "off", "no", "false")

_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
#: A word the output spells for something of its own: a keyword, a register or a
#: temporary, a label minted from an address. A given name is none of them, so that
#: `rename FILE sub_0x30ac68 ...` always means the address.
_OWN = re.compile(
    r"(?:this|null|NULL|true|false|var|new|const|await|return|throw|if|else|while"
    r"|break|continue|rethrow|goto|asm|verbatim|class|extends|THR|PP|FP|SP|LR"
    r"|(?:[tavexwdqs]|st)\d{1,2}|cid\d+"
    r"|(?:sub|shared|pool|runtime|L)_0x[0-9a-f]+|sel_m?0x[0-9a-f]+"
    r"|field\d*_0x[0-9a-f]+)\Z")

#: The kinds of entry in the order a file lists them, each with the keys that name its
#: target. An entry is of the first kind whose keys it has.
KINDS = (("line", ("fn", "at")), ("fn", ("fn",)), ("field", ("class", "field")),
         ("class", ("class",)), ("static", ("static",)), ("sel", ("sel",)),
         ("pool", ("pool",)))
_RANK = {"fn": 0, "line": 0, "class": 1, "field": 1, "static": 2, "sel": 3, "pool": 4,
         "?": 9}
WORDS = {"fn": "function", "line": "line", "class": "class", "field": "field",
         "static": "static", "sel": "selector", "pool": "pool", "?": "unknown"}
#: The kinds that have a comment and no name. The name of a class stands in the names of
#: its functions, behind `new` and in casts, and no line says that the word is the class.
_NAMELESS = {"line": "a line", "class": "a class"}
_ADDR = re.compile(r"(?:isolate\+)?0x[0-9a-f]+\Z")
_SHAPES = {
    "fn": _ADDR, "at": _ADDR,
    "class": re.compile(r"[^\n]{1,300}\Z"),
    "field": re.compile(r"field_0x[0-9a-f]+\Z"),
    "static": re.compile(r"THR\.field_0x[0-9a-f]+\.field_0x[0-9a-f]+\Z"),
    "sel": re.compile(r"sel_m?0x[0-9a-f]+\Z"),
    "pool": re.compile(r"pool_0x[0-9a-f]+\Z"),
}

#: A spelling the tool mints for one thing that has no name. One with a mark after it is
#: a name of that spelling, inferred from a reference build.
_MINTED = re.compile(
    r"(?<![\w$])(?:(?:sub|shared|pool)_0x[0-9a-f]+|sel_m?0x[0-9a-f]+"
    r"|THR\.field_0x[0-9a-f]+\.field_0x[0-9a-f]+)(?![\w$~^])")
#: A field of the receiver that has no name. Which one it is depends on the class.
_THIS = re.compile(r"(?<![\w$.])this\.(field_0x[0-9a-f]+)(?![\w$~^])")
#: The same spellings wherever a text of the binary holds one, inside a word too.
_HELD = re.compile(r"(?:sub|shared|pool)_0x[0-9a-f]+|sel_m?0x[0-9a-f]+"
                   r"|THR\.field_0x[0-9a-f]+\.field_0x[0-9a-f]+"
                   r"|this\.field_0x[0-9a-f]+")
_LABEL = re.compile(r"(?:sub|shared)_0x[0-9a-f]+\Z")


class NotesError(InputError):
    """A notes file that cannot be used, or a change to one that cannot be made."""


class OtherBinary(NotesError):
    """A notes file that is of another binary."""


class Missing(InputError):
    """A target that names nothing in this binary, or more than one thing."""


def _some(words: list) -> str:
    """`words` as a list in a sentence, six of them at most."""
    more = f" and {len(words) - 6} more" if len(words) > 6 else ""
    return ", ".join(words[:6]) + more


def name_error(name) -> str:
    """Why `name` is not a name a reader can give, or "" when it is one."""
    if not isinstance(name, str) or not _NAME.match(name):
        return ("a given name is one identifier: letters, digits and `_`, not "
                "beginning with a digit")
    if len(name) > NAME_MAX:
        return f"a given name is at most {NAME_MAX} characters"
    if _OWN.match(name):
        return (f"`{name}` is a word the output prints for something of its own, so "
                "it would be read as that")
    return ""


def behind(given: str, name: str) -> str:
    """A given name, and behind it the name the binary has where it has one."""
    return given if not name or _LABEL.match(name) else f"{given} ({name})"


def unmarked(text: str) -> str:
    """A given name as it is kept: without the mark it is printed with."""
    t = text.strip()
    return t[:-len(MARK)] if t.endswith(MARK) else t


# ---- where the file is ------------------------------------------------------------

#: The bytes `digest` was last asked about, and its answer.
_HASHED: list = [None, ""]


def digest(src) -> str:
    """The SHA-256 of the binary's bytes. It is worked out once for the bytes a process
    holds: a command asks twice, and a server holds one binary for every request."""
    if _HASHED[0] is not src.data:
        import hashlib
        _HASHED[:] = src.data, hashlib.sha256(src.data).hexdigest()
    return _HASHED[1]


def default_dir():
    """The directory notes are kept in when none is named: the user's data directory,
    as the XDG base directory rules name it. None where there is no home."""
    base = os.environ.get("XDG_DATA_HOME")
    if not base or not os.path.isabs(base):
        home = os.path.expanduser("~")
        if not os.path.isabs(home):
            return None
        base = os.path.join(home, ".local", "share")
    return os.path.join(base, "jadart", "notes")


def file_name(src) -> str:
    """The name of a binary's file in a directory of notes. The length comes first, so
    that a command on a binary with no notes finds that out from the names alone and
    never hashes it (cli._notes_file)."""
    return f"{len(src.data)}-{digest(src)[:16]}.jsonl"


def turned_off(named: str) -> bool:
    """Whether a value of JADART_NOTES is no path, and says that there are no notes."""
    return named.strip().lower() in _OFF


def place(args, src) -> str:
    """The file a command writes this binary's notes to. Raises NotesError where there
    is none: notes are turned off, or there is no directory to keep them in."""
    named = getattr(args, "notes", None) or os.environ.get("JADART_NOTES") or ""
    if getattr(args, "no_notes", False) or turned_off(named):
        raise NotesError("notes are turned off (--no-notes or JADART_NOTES=0), so "
                         "there is no file to write to")
    if named and not (os.path.isdir(named) or named.endswith(("/", os.sep))):
        return os.path.abspath(named)
    where = os.path.abspath(named) if named else default_dir()
    if where is None:
        raise NotesError("there is no home directory to keep notes in; name a file "
                         "with --notes or JADART_NOTES")
    return os.path.join(where, file_name(src))


# ---- the file ---------------------------------------------------------------------

def kind_of(entry: dict) -> str:
    for kind, keys in KINDS:
        if all(k in entry for k in keys):
            return kind
    return "?"


def key_of(entry: dict) -> tuple:
    """What an entry is about: two entries with one key are about one thing. It is
    also where the entry stands in the file."""
    kind = kind_of(entry)
    if kind == "?":
        return (_RANK[kind], kind, 0, 0, _line(entry))
    keys = dict(KINDS)[kind]

    def number(v):
        m = re.search(r"0x([0-9a-f]+)\Z", v)
        return int(m.group(1), 16) if m else 0
    first = entry["class"] if keys[0] == "class" else number(entry[keys[0]])
    second = number(entry[keys[1]]) if len(keys) > 1 else -1
    return (_RANK[kind], keys[0], first, second, "|".join(str(entry[k]) for k in keys))


def _line(entry: dict) -> str:
    """One entry as its line of the file: keys in order, so that the same entry is the
    same bytes whoever writes it. Text stays as it was written, whatever its script,
    but for a character that shows as nothing or reorders its neighbours, which a
    person who reads a diff of the file has to see (fill._hides)."""
    text = json.dumps(entry, sort_keys=True, ensure_ascii=False)
    if text.isascii() and text.isprintable():
        return text
    from .fill import _hides
    return "".join(json.dumps(ch)[1:-1] if _hides(ch) else ch for ch in text)


def _wrong(obj) -> str:
    """Why `obj`, read from a line, is no entry, or ""."""
    if not isinstance(obj, dict):
        return "not a JSON object"
    kind = kind_of(obj)
    for k in dict(KINDS).get(kind, ()):
        if not isinstance(obj[k], str) or not _SHAPES[k].match(obj[k]):
            return f"`{k}` is not spelled as the output spells it"
    if "name" in obj:
        why = name_error(obj["name"])
        if why or kind in _NAMELESS:
            return why or f"{_NAMELESS[kind]} has a note and no name"
    note = obj.get("note", "")
    if not isinstance(note, str) or len(note) > NOTE_MAX:
        return f"`note` is not text of at most {NOTE_MAX} characters"
    return ""


def _checked(obj, n: int, path: str) -> dict:
    """The entry line `n` of the file holds, or NotesError saying why it holds none."""
    why = _wrong(obj)
    if why:
        from .fill import shown_path
        raise NotesError(f"{shown_path(path)}: line {n} is not an entry: {why}. "
                         "Correct the line, or pass --no-notes to read without "
                         "the file")
    return obj


class Notes:
    """What one file holds for one binary. `entries` maps a key to its entry, for the
    keys the file has once. `clash` maps a key to the different entries the file has
    for it: none of them is used."""

    def __init__(self, path: str, sha: str, size: int):
        self.path, self.sha, self.size = path, sha, size
        self.entries: dict = {}
        self.clash: dict = {}
        self.exists = False
        self.unused = 0         # how many entries the last `on` could not use

    def __len__(self) -> int:
        return len(self.entries) + sum(map(len, self.clash.values()))

    def put(self, entry: dict) -> None:
        key = key_of(entry)
        if key in self.clash:
            if entry not in self.clash[key]:
                self.clash[key].append(entry)
        elif key in self.entries and self.entries[key] != entry:
            self.clash[key] = [self.entries.pop(key), entry]
        else:
            self.entries[key] = entry

    def lines(self) -> list:
        """The file: the header, then every entry in order, clashing ones included."""
        every = list(self.entries.items())
        for key, several in self.clash.items():
            every.extend((key, e) for e in several)
        body = sorted((key, _line(e)) for key, e in every)
        head = json.dumps({_HEAD: VERSION, "bytes": self.size, "sha256": self.sha},
                          sort_keys=True)
        return [head] + [ln for _key, ln in body]

    def holder(self, text: str) -> str:
        """What to add to a message that nothing goes by the name `text`: what a reader
        gave it to, which the command does not take, or ""."""
        name = unmarked(text)
        had = [Given.shown(e) for _key, e in sorted(self.entries.items())
               if e.get("name") == name]
        return f"; a reader gave that name to {_some(had)}" if had else ""

    def on(self, image, fr, hdr=None) -> "Given":
        """These notes checked against the binary that was read."""
        given = Given(self, image, fr, hdr)
        self.unused = len(given.stale) + sum(map(len, self.clash.values()))
        return given


def read(path: str, src) -> Notes:
    """The notes of the binary `src` in the file `path`. A file that is not there holds
    none. Raises NotesError for a file of another binary, a damaged one, or one that
    cannot be read."""
    from .fill import shown_path
    out = Notes(path, digest(src), len(src.data))
    try:
        with open(path, "rb") as fh:
            raw = fh.read(FILE_MAX + 1)
    except FileNotFoundError:
        return out
    except OSError as e:
        raise NotesError(f"{shown_path(path)}: cannot read the notes "
                         f"({e.strerror or e})") from None
    if len(raw) > FILE_MAX:
        raise NotesError(f"{shown_path(path)}: more than {FILE_MAX >> 20} MB, which "
                         "is not a notes file")
    out.exists = True
    head = None
    for n, text in enumerate(raw.split(b"\n"), 1):
        if not text.strip():
            continue
        try:
            obj = json.loads(text.decode("utf-8"))
        except (ValueError, RecursionError):
            obj = None
        if head is None:
            head = obj
            if not isinstance(obj, dict) or type(obj.get(_HEAD)) is not int:
                raise NotesError(f"{shown_path(path)}: line {n} is not the header of "
                                 "a notes file")
            if obj[_HEAD] > VERSION:
                raise NotesError(f"{shown_path(path)}: written by a newer jadart "
                                 f"(format {obj[_HEAD]}); this one reads {VERSION}")
            if obj.get("sha256") != out.sha:
                raise OtherBinary(
                    f"{shown_path(path)}: these are the notes of another binary "
                    f"(sha256 {str(obj.get('sha256'))[:16]}..., this one is "
                    f"{out.sha[:16]}...). `jadart notes OLD --port NEW` carries "
                    "notes over to a new build")
            continue
        out.put(_checked(obj, n, path))
    if head is None:
        raise NotesError(f"{shown_path(path)}: an empty file, not a notes file. "
                         "Remove it, or name another with --notes")
    return out


class _Lock:
    """One writer at a time for the files of a directory. The lock is on the directory
    itself where the system can lock one, so nothing is left behind, and it ends with
    the process that holds it. Elsewhere it is a file beside the notes: where there is no
    fcntl, and on a file system that locks nothing, or only what is open for writing, as
    NFS does.

    A writer that was killed leaves that file behind. One that is STALE_SECONDS old is
    taken away by the next writer, so each asks before it writes whether the lock is
    still its own (`held`)."""

    def __init__(self, path: str):
        self.dir, self.file = os.path.dirname(path), path + ".lock"
        self.fd = self.word = None

    def __enter__(self):
        import time
        from .fill import shown_path
        end = time.monotonic() + LOCK_SECONDS
        try:
            import fcntl                # noqa: F401
            self.fd = os.open(self.dir, os.O_RDONLY)
        except (ImportError, OSError):
            pass
        while not self._take():
            if time.monotonic() > end:
                left = ("" if self.fd is not None else
                        f". If none is at work, remove {shown_path(self.file)}")
                self.close()
                raise NotesError("another command has been writing these notes for "
                                 f"{LOCK_SECONDS:g} seconds; nothing was written{left}")
            time.sleep(0.005)
        return self

    def _take(self) -> bool:
        """Take the lock, or say that another writer has it."""
        import time
        if self.fd is not None:
            import fcntl
            try:
                fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return True
            except BlockingIOError:
                return False
            except OSError:             # no directory can be locked here
                self.close()
        try:
            fd = os.open(self.file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            try:
                if time.time() - os.stat(self.file).st_mtime > STALE_SECONDS:
                    os.unlink(self.file)
            except OSError:
                pass                    # gone: its writer is done
            return False
        self.word = f"{os.getpid()} {os.urandom(8).hex()}"
        try:
            with open(fd, "w") as fh:
                fh.write(self.word)
        except OSError:                 # a full disk: nobody holds the lock
            os.unlink(self.file)
            raise
        return True

    def held(self) -> bool:
        """Whether the lock is still this writer's."""
        if self.word is None:
            return True
        try:
            with open(self.file) as fh:
                return fh.read() == self.word
        except OSError:
            return False

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None

    def __exit__(self, *exc):
        if self.word is not None and self.held():
            try:
                os.unlink(self.file)
            except OSError:
                pass
        self.close()


def change(path: str, src, edit):
    """Read the file, hand its Notes to `edit`, and write what `edit` left, as one
    step no other writer can come between. Returns what `edit` returned. Nothing is
    written when `edit` raises, or when the file cannot be read as notes.

    A link is followed, so that a file kept in a repository and linked from elsewhere
    is the one that changes, and a file that is there keeps its permissions."""
    import stat
    import tempfile
    from .fill import shown_path
    real = os.path.realpath(path)
    where = os.path.dirname(real)
    try:
        if where == os.path.realpath(default_dir() or "."):
            os.makedirs(where, mode=0o700, exist_ok=True)
        with _Lock(real) as lock:
            notes = read(path, src)
            was = notes.lines()
            out = edit(notes)
            if notes.lines() == was:
                return out              # nothing changed, so there is nothing to write
            text = "\n".join(notes.lines()) + "\n"
            fd, tmp = tempfile.mkstemp(prefix=".", suffix=".tmp", dir=where)
            try:
                with open(fd, "w", encoding="utf-8", newline="\n") as fh:
                    fh.write(text)
                    fh.flush()
                    os.fsync(fh.fileno())
                if notes.exists:
                    os.chmod(tmp, stat.S_IMODE(os.stat(real).st_mode))
                if not lock.held():
                    raise NotesError("this command took so long that another writes the "
                                     "notes now; nothing was written")
                os.replace(tmp, real)
            except BaseException:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
                raise
            return out
    except NotesError:
        raise
    except OSError as e:
        raise NotesError(
            f"cannot write the notes to {shown_path(path)} ({e.strerror or e}). "
            "Name a file that can be written with --notes or JADART_NOTES") from None


# ---- the notes of a binary that was read ----------------------------------------------

class Given:
    """The notes of a binary, checked against what was read out of it.

    `names` maps the pc of a function to its given name with the mark, `said` to its
    comment, and `at` to the comments on its lines, each (pc, text). `words` maps a
    spelling the tool mints to the given name that prints in its place. `fields` maps
    the ref of a class to {`field_0x8`: (its given name or "", its comment)}, and
    `classes` to its comment. `stale` lists (entry, why) for every entry that names
    nothing in this binary: none is used."""

    def __init__(self, notes: Notes, image, fr, hdr=None):
        from .disasm import _parse_addr, addr_label, sub_label
        from .identifiers import spellings
        self.notes, self.image, self.fr, self.hdr = notes, image, fr, hdr
        self.names: dict = {}
        self.said: dict = {}
        self.at: dict = {}
        self.stale: list = []
        self.words: dict = {}
        self.fields: dict = {}
        self.classes: dict = {}
        self.notes_on: dict = {}      # sel, pool or static spelling -> its comment
        self._by_name: dict = {}      # a given name -> the entries that have it
        self._made: dict = {}         # tables made once, with what they were made from
        self._refs = self._cls = self._kids = None      # see `_by_class`
        self._names: dict = {}        # what `names_in` found
        self.ranges_at = {cr.pc_offset: cr for cr in image.all_ranges}
        held = None

        def taken(word):
            nonlocal held
            if held is None:
                held = self._held()
            return any(w.startswith(word) for w in held)
        for key in sorted(notes.entries):
            e = notes.entries[key]
            kind, name = kind_of(e), e.get("name")
            if kind in ("fn", "line"):
                pc = _parse_addr(e["fn"], image)
                cr = self.ranges_at.get(pc)
                if cr is None or addr_label(image, pc) != e["fn"]:
                    self.stale.append((e, f"no function starts at {e['fn']}"))
                    continue
                if kind == "line":
                    at = _parse_addr(e["at"], image)
                    if at is None or not pc < at < pc + (cr.size or 1):
                        self.stale.append((e, f"{e['at']} is not inside the "
                                              f"function at {e['fn']}"))
                    elif e.get("note"):
                        self.at.setdefault(pc, []).append((at, e["note"]))
                    continue
                if e.get("note"):
                    self.said[pc] = e["note"]
                word = sub_label(image, pc)
                words = (word, "shared" + word[3:])
            elif kind in ("sel", "pool", "static"):
                if e.get("note"):
                    self.notes_on[e[kind]] = e["note"]
                words = (e[kind],)
            elif kind in ("class", "field"):
                ref, why = self._class(e["class"])
                if ref is not None and kind == "field":
                    ref, why = self.declared(ref, int(e["field"][8:], 16))
                if ref is not None:         # one spelling, so that no two clash unseen
                    own = self._called(ref)
                    if own not in spellings(fr, e["class"]):
                        why = f"it goes by `{self.shown({**e, 'class': own})}`"
                if why:
                    self.stale.append((e, why))
                    continue
                if kind == "class":
                    self.classes[ref] = e.get("note") or ""
                    continue
                words = ("this." + e["field"],)
                self.fields.setdefault(ref, {})[e["field"]] = (
                    name + MARK if name and not taken(words[0]) else "",
                    e.get("note") or "")
            else:
                self.stale.append((e, "a kind of entry this jadart does not know"))
                continue
            if not name:
                continue
            if any(map(taken, words)):
                self.stale.append((e, "a string of the binary holds the text "
                                      f"`{words[0]}`, so a line could not tell the two "
                                      "apart"))
                continue
            self._by_name.setdefault(name, []).append(e)
            if kind != "field":
                self.words.update((w, name + MARK) for w in words)
            if kind == "fn":
                self.names[pc] = name + MARK

    def _held(self) -> set:
        """Every spelling of `_HELD` that a string of the binary holds. Where a line
        prints one of these, it may be printing that string. A text the output cut can
        end inside one, so a spelling counts as held where one only begins with it."""
        out = set()
        for s in self._texts():
            if "0x" in s:
                out.update(_HELD.findall(s))
        return out

    def _texts(self):
        """Every text of the binary that a line can print."""
        yield from self.fr.strings.values()
        yield from (getattr(self.image, "symbol_names", None) or {}).values()

    def _by_class(self) -> dict:
        """The refs of the classes by the name the output prints for one, and by its
        number, `cid761`. Fills `_cls` as well, the ref of a class -> (its name, its
        number, the ref of the class it extends or None), and `_kids`, the classes that
        extend it."""
        if self._refs is None:
            fr = self.fr
            by_cid = {cid & 0xFFFFFFFF: ref for ref, _name, cid, _sup in fr.classes}
            self._cls = {ref: (fr.names.get(name, ""), cid & 0xFFFFFFFF,
                               by_cid.get(fr.types.get(sup, -1) & 0xFFFFFFFF))
                         for ref, name, cid, sup in fr.classes}
            self._refs, self._kids = {}, {}
            for ref, (name, _cid, up) in self._cls.items():
                self._refs.setdefault(name, []).append(ref)
                self._kids.setdefault(up, []).append(ref)
            self._refs.update((f"cid{cid}", [ref]) for cid, ref in by_cid.items())
        return self._refs

    def _class(self, text: str) -> tuple:
        """(the ref of the class called `text`, "") or (None, why there is none). A
        private name may leave its library key out, as everywhere."""
        from .disasm import same_name
        from .fill import NAME_CUT, visible
        from .identifiers import spellings
        fr, refs = self.fr, self._by_class()
        got = next((refs[t] for t in spellings(fr, text) if t in refs), None)
        if got is None:
            got = [r for name, rs in refs.items() if same_name(text, name) for r in rs]
        if len(got) == 1:
            return got[0], ""
        if not got:
            return None, f"no class is named `{text}`"
        urls = [visible(fr.library_urls.get(fr.class_library.get(ref)) or "no library",
                        limit=NAME_CUT) for ref in got]
        each = [f"cid{self._cls[ref][1]} is {self._cls[ref][0]} in {url}"
                for ref, url in zip(got, urls)]
        return None, (f"{len(got)} classes are named `{text}`: {_some(each)}. Name one "
                      "by its number")

    def class_name(self, text: str) -> str:
        """The name the binary has for the class called `text`, `cid761` say, or ""."""
        ref, _why = self._class(text)
        return self._cls[ref][0] if ref is not None else ""

    def _called(self, ref) -> str:
        """What a target calls the class `ref`: its name, or its number where it has no
        name or shares it with another class."""
        alone = self._by_class()
        name, cid, _up = self._cls[ref]
        return name if name and alone[name] == [ref] else f"cid{cid}"

    def _line_of(self, ref) -> list:
        """The class `ref` and the classes above it, nearest first."""
        self._by_class()
        out: list = []
        while ref is not None and ref not in out:
            out.append(ref)
            ref = self._cls[ref][2]
        return out

    def _reach(self, ref) -> int:
        """How many words of an instance of the class `ref` its fields and those of the
        classes above it take. A class that the runtime lays out itself, `_Map` say, has
        no offset for a next field: there it is the size of the instance, which is 0
        where each instance has another one, a list or a string."""
        size, following = self.fr.class_sizes.get(self._cls[ref][1], (0, 0))
        return following if following > 0 else size

    def declaring(self, ref, off: int) -> list:
        """The classes that the field at `off` of an instance of `ref` can be a field
        of. A class puts its fields after those of the class above it, so it is the
        topmost class of the line that reaches so far. A method can read further than
        its own class goes, where the compiler put the getter of a class below in place
        of a call: then it is one of the classes below that add a field there, or whose
        size is not known."""
        arch = self.image.arch
        word, rest = divmod(off, arch.compressed_word_size)
        if rest or word < arch.instance_header_words:
            return []
        has = [c for c in self._line_of(ref) if word < self._reach(c)]
        if has:
            return has[-1:]
        out, todo, seen = [], [ref], {ref}
        while todo:
            for c in self._kids.get(todo.pop(), ()):
                if c not in seen:
                    seen.add(c)
                    (todo if 0 < self._reach(c) <= word else out).append(c)
        return out

    def declared(self, ref, off: int) -> tuple:
        """(the class the field at `off` of an instance of `ref` is a field of, "") or
        (None, why it is not shown to be one class)."""
        own = [c for c in self.declaring(ref, off) if self._reach(c) > 0]
        if len(own) == 1:
            return own[0], ""
        name = self._cls[ref][0] or self._called(ref)
        if not own:
            return None, f"nothing shows a field at 0x{off:x} in an instance of `{name}`"
        each = _some([f"{self._called(c)}.field_0x{off:x}" for c in own])
        return None, (f"`{name}` has no field at 0x{off:x} itself, and {len(own)} "
                      f"classes below it add one there: {each}")

    def names_in(self, ref) -> dict:
        """{`field_0x8`: its given name} for an instance of the class `ref`: every name
        that all the classes the field can be of have for it."""
        got = self._names.get(ref)
        if got is None:
            if None not in self._names:         # every offset that has an entry
                self._names[None] = {w for of in self.fields.values() for w in of}
            got = self._names[ref] = {}
            for word in self._names[None]:
                said = {self.fields.get(c, {}).get(word, ("",))[0]
                        for c in self.declaring(ref, int(word[8:], 16))}
                if len(said) == 1 and "" not in said:
                    got[word] = said.pop()
        return got

    # -- text -------------------------------------------------------------------------

    def text(self, text: str) -> str:
        """`text` with each minted spelling that has a given name replaced by it."""
        words = self.words
        if not words or "0x" not in text:
            return text
        return _MINTED.sub(lambda m: words.get(m.group(), m.group()), text)

    def lines(self, lines, fields=None) -> list:
        """The lines of a body with the given names in place, for a lift that had the
        `printer`. `fields` is what `receiver` says of its `this`. A line holds no
        newline, so the body is one search."""
        if not (self.words or fields) or not lines:
            return lines
        text = "\n".join(lines)
        if "_given" in text and "printer" in self._made:
            own, mark = self._made["printer"][3:]
            for k in {int(k) for k in mark.findall(text)}:
                text = text.replace(*own[k])
        if fields:
            text = _THIS.sub(lambda m: "this." + fields.get(m.group(1), m.group(1)),
                             text)
        return self.text(text).split("\n")

    def without(self, lines):
        """`lines`, which a lift that had the `printer` made, as it makes them without:
        for a command that searches a body, so that it finds what it finds when nothing
        has a given name. What the lift kept beside the lines stays there."""
        if "printer" in self._made:
            mark = self._made["printer"][4]
            lines[:] = [mark.sub("", ln) if "_given" in ln else ln for ln in lines]
        return lines

    def receiver(self, layout, ref, member: bool = False) -> dict:
        """{`field_0x8`: its given name} for the `this` of the Function `ref`. Its class
        is the one the lifter goes by for a name of the binary's own
        (FieldLayout.for_function, and for_member with `member`): a body that functions
        of several classes share has the names that hold for all of them. A field of
        another object keeps its offset, because no line says of which class it is."""
        if not self.fields or layout is None:
            return {}
        owner = layout.func_owner.get(ref)
        if owner is None and member:
            owner = layout.member_owner.get(ref)
        classes = (layout.sharers.get(ref, ()) if owner is None and not member
                   else (owner,))
        maps = [self.names_in(c) if c is not None else {} for c in classes]
        return {word: name for word, name in (maps[0] if maps else {}).items()
                if all(m.get(word) == name for m in maps)}

    def _fields_of(self, ref) -> list:
        """(`field_0x8`, (its given name or "", its comment)) of the class `ref`, by
        offset."""
        return sorted(self.fields.get(ref, {}).items(), key=lambda f: int(f[0][8:], 16))

    def members(self, ref) -> list:
        """The lines under the head of the class `ref`: what a reader wrote of it, and
        the fields a reader named or wrote of, by offset."""
        out = self.comment(self.classes[ref], "  ") if self.classes.get(ref) else []
        for word, (name, note) in self._fields_of(ref):
            out += self.comment(word + (f" is {name}" if name else "")
                                + (f": {note}" if note else ""), "  ")
        return out

    def label(self, pc: int, name: str = "") -> str:
        """What a row of a listing calls the function at `pc`: `name`, or where it has
        a given name that one, with the name the binary has behind it."""
        got = self.names.get(pc)
        return name if got is None else behind(got, name)

    def head(self, pc: int, name: str) -> str:
        """What the header of a body calls the function at `pc`."""
        return self.names.get(pc, name)

    def under(self, pc: int, name: str = "", pad: str = "", lines: bool = True) -> list:
        """The comment lines under the header of the function at `pc`: the name the
        binary has, where a given one stands in its place, then what a reader wrote of
        the function and, with `lines`, of its instructions, those with their
        address."""
        out = []
        if pc in self.names and name and not _LABEL.match(name):
            out.append(f"{pad}// the binary calls it {name}")
        if pc in self.said:
            out += self.comment(self.said[pc], pad)
        for at, text in self.lines_of(pc) if lines else ():
            out += self.comment(f"{at}: {text}", pad)
        return out

    def lines_of(self, pc: int) -> list:
        """(address as it is printed, text) of each comment on an instruction of the
        function at `pc`."""
        from .disasm import addr_label
        return [(addr_label(self.image, at), text)
                for at, text in sorted(self.at.get(pc, ()))]

    def beside(self, pc: int) -> dict:
        """An instruction of the function at `pc` -> the lines over it in a listing."""
        out = {}
        for at, text in self.at.get(pc, ()):
            out.setdefault(at, []).extend(self.comment(text))
        return out

    @staticmethod
    def comment(text: str, pad: str = "") -> list:
        """A note as the lines it prints as."""
        from .fill import visible
        return [f"{pad}{SAID}{visible(part, backslash=False)}".rstrip()
                for part in text.split("\n")]

    def printer(self, show, pc_to_name):
        """`show`, the Printer handed to a lift, for a binary with given names: a call to
        a function that has one and a name of the binary's too is printed with a suffix
        after the latter, and `lines` puts the given name in the place of both.
        `pc_to_name` is what the lift goes by.

        The lifter asks a Printer for nothing but the text of a call
        (expr.Lifter._callee), so its rules go by what they went by before. A few read
        the text of the line back, whether a call may be folded into the next line among
        them, and take the callee's name character by character. So what stands there
        until the body is done has the shape of the binary's name: the same text, with
        word characters put after its last word.

        It is a Printer like `show` with another table and no more, so a lift that is
        handed the table alone, in another process or another language, does the same."""
        import copy
        if not self.names:
            return show
        callees = show.callees or None      # an empty one is made for each Printer
        had = self._made.get("printer")
        if had is None or had[0] is not callees or had[1] is not pc_to_name:
            n = 0                       # no text a line can hold may spell a suffix
            while any(f"_given{n}_" in s for texts in (self._texts(), self.names.values())
                      for s in texts):
                n += 1
            table, own = dict(callees or {}), []
            for pc, name in self.names.items():
                m = re.match(r"(.*\w)(\W*)\Z",
                             show.callee(pc) or pc_to_name.get(pc) or "", re.S)
                if m and not _LABEL.match(m.group()):
                    table[pc] = f"{m.group(1)}_given{n}_{len(own)}z{m.group(2)}"
                    own.append((table[pc], name))
            had = self._made["printer"] = (callees, pc_to_name, table, own,
                                           re.compile(rf"_given{n}_(\d+)z"))
        out = copy.copy(show)
        out.callees = had[2]
        return out

    def listed(self, pc_to_name):
        """The names a listing of instructions prints beside them (disasm.annotate),
        with the given ones in place. For tiers 1 and 2 and `disasm`, where that is all
        a name does. The lifter reads those comments, so tier 3 never gets this."""
        import copy
        if not self.names:
            return pc_to_name
        had = self._made.get("listed")
        if had is None or had[0] is not pc_to_name:
            merged = copy.copy(pc_to_name)      # and what a disasm.Names holds beside
            merged.update(self.names)
            had = self._made["listed"] = (pc_to_name, merged)
        return had[1]

    def record(self, pc: int, whole: bool = False) -> dict:
        """What a `-j` record says a reader gave the function at `pc`: `given`, its name
        with the mark, and with `whole` what was written of it and of its lines. Every
        field beside these says what the binary does."""
        out = {}
        if pc in self.names:
            out["given"] = self.names[pc]
        if whole and pc in self.said:
            out["note"] = self.said[pc]
        if whole and pc in self.at:
            from .disasm import va_of
            out["line_notes"] = [{"va": va_of(self.image, at), "pc_offset": at,
                                  "note": text} for at, text in sorted(self.at[pc])]
        return out

    def record_of(self, ref) -> dict:
        """`record` for the code of the Function `ref`."""
        cr = self.image.code_ranges.get(ref)
        return self.record(cr.pc_offset) if cr is not None else {}

    def symbols(self, syms: list) -> list:
        """interop.code_symbols with what a reader gave in each of them."""
        for s in syms:
            s.given = self.names.get(s.pc_offset, "")
            s.note = self.said.get(s.pc_offset, "")
        return syms

    def reads(self, reads: dict) -> dict:
        """disasm.body_reads for `lift -j`, with `given` in each call of what has a
        given name. The binary's name stays where it is."""
        from .disasm import va_of
        by_va = {va_of(self.image, pc): name for pc, name in self.names.items()}
        for c in reads["calls"]:
            name = (by_va.get(c["va"]) if "va" in c else self.names.get(c["pc_offset"])
                    if "pc_offset" in c else self.words.get(c["name"]))
            if name:
                c["given"] = name
        return reads

    def into(self, doc) -> None:
        """Put `record` into every record of a `-j` document that names a function."""
        for part in doc.values() if isinstance(doc, dict) else doc:
            if isinstance(part, (dict, list, tuple)):
                self.into(part)
        if isinstance(doc, dict) and "name" in doc and "pc_offset" in doc:
            doc.update(self.record(doc["pc_offset"]))

    def class_record(self, ref) -> dict:
        """`record` for the class `ref`, with a row for each of its fields that a reader
        named or wrote of."""
        rows = [{"field": word, **({"given": name} if name else {}),
                 **({"note": note} if note else {})}
                for word, (name, note) in self._fields_of(ref)]
        return {**({"note": self.classes[ref]} if self.classes.get(ref) else {}),
                **({"given_fields": rows} if rows else {})}

    def record_word(self, word: str) -> dict:
        """`record` for a selector, a static or a pool entry, by the spelling the output
        prints for one that has no name."""
        return {**({"given": self.words[word]} if word in self.words else {}),
                **({"note": self.notes_on[word]} if word in self.notes_on else {})}

    # -- targets ------------------------------------------------------------------------

    def ranges(self, text: str) -> list:
        """The (name, CodeRange) pairs of the functions a reader named `text`, with the
        mark or without, as disasm.named_ranges gives them for a name of the binary."""
        from .disasm import _parse_addr, named_ranges
        out = []
        for e in self._by_name.get(unmarked(text), ()):
            if kind_of(e) == "fn":
                pc = _parse_addr(e["fn"], self.image)
                got = named_ranges(self.image, self.fr, hex_label(e["fn"]))
                out.append((got[0][0] if got else "", self.ranges_at[pc]))
        return out

    def find(self, text: str) -> list:
        """disasm.named_ranges for what a command line asks for. The binary is asked
        first: a name of its own is never hidden behind a given one. With the mark,
        `checkPin^`, the given names are asked first. A given name of hex digits alone,
        `facade`, comes before the number it would also spell."""
        from .disasm import bare_hex, named_ranges
        t = text.strip()
        mine = self.ranges(t)
        if mine and t.endswith(MARK):
            return mine
        got = named_ranges(self.image, self.fr, text)
        if mine and (not got or bare_hex(t) is not None and len(got) == 1
                     and got[0][0] != t):
            return mine
        return got

    def has(self, text: str) -> bool:
        """Whether a reader gave anything the name `text`, with the mark or without."""
        return unmarked(text) in self._by_name

    def spelled(self, text: str, kinds=("sel", "pool", "static")) -> str:
        """`text`, or where it is the given name of one selector, pool entry or static,
        the spelling that names it."""
        hits = [e for e in self._by_name.get(unmarked(text), ())
                if kind_of(e) in kinds]
        return hits[0][kind_of(hits[0])] if len(hits) == 1 else text

    def target(self, text: str, line: bool = False) -> dict:
        """The keys of the entry for what `text` names, as a command line spells it.
        Raises Missing. `line` allows an address inside a function."""
        from .disasm import _parse_addr, addr_label, named_ranges
        t = text.strip()
        image = self.image
        if t.endswith(MARK) or t in self._by_name and not named_ranges(image, self.fr, t):
            return self._given_target(unmarked(t))
        for kind in ("sel", "pool", "static"):
            if _SHAPES[kind].match(t):
                self.stands(kind, t)
                return {kind: t}
        if t.startswith("class "):          # as its head is printed
            ref, why = self._class(t[6:].strip())
            if ref is None or not line:
                raise Missing(why or "a class has a comment (`jadart note`) and no "
                                     "given name")
            return {"class": self._called(ref)}
        klass, dot, field = t.rpartition(".")
        if dot and _SHAPES["field"].match(field):
            ref, why = self._class(klass)
            if ref is None:
                raise Missing("`this` is another class in every body: name the class"
                              if klass == "this" else why)
            return self.field_keys(ref, int(field[8:], 16))
        pc = _parse_addr(t, image)
        if pc is not None:
            start = pc if pc in self.ranges_at else max(
                (p for p in self.ranges_at if p < pc), default=None)
            if start is None or not pc < start + (self.ranges_at[start].size or 1):
                raise Missing(f"no function holds the address {t}")
            fn = addr_label(image, start)
            if pc == start:
                return {"fn": fn}
            if not line:
                raise Missing(f"{t} is inside the function at {fn}, not its start, "
                              "and a name goes on a function")
            # The address of a row of `disasm`, where the comment is printed.
            from .disasm import disassemble_range, every_insn
            cr = self.ranges_at[start]
            rows = [a for a, *_ in disassemble_range(image, cr, every_insn(cr)) or ()]
            if pc not in rows:
                near = max((a for a in rows if a < pc), default=start)
                raise Missing(f"no instruction starts at {t}; the one before it is at "
                              f"{addr_label(image, near)}")
            return {"fn": fn, "at": addr_label(image, pc)}
        pcs = sorted({cr.pc_offset for _nm, cr in named_ranges(image, self.fr, t)})
        if len(pcs) == 1:
            return {"fn": addr_label(image, pcs[0])}
        if pcs:
            raise Missing(f"{len(pcs)} functions are named `{t}`: "
                          + _some([addr_label(image, p) for p in pcs])
                          + ". Name one by its address")
        is_class = self._class(t)[0] is not None
        raise Missing(f"`{t}` names no function, field, selector, static or pool entry "
                      "of this binary"
                      + (f"; as a class it is asked for by `\"class {t}\"`" if is_class
                         else ""))

    def _once(self, what: str, make):
        """The table `what` of the binary, as `make` gives it. Made once: a file of many
        entries asks for it at each of them, and one can take a second."""
        if what not in self._made:
            self._made[what] = make()
        return self._made[what]

    def layout(self):
        """What the binary says of the fields of each class (fields.FieldLayout), the
        first of the tables `lift` goes by (fields.lift_tables)."""
        from .fields import recover_accessors, recover_fields
        image, fr = self.image, self.fr

        def make():
            got = recover_fields(fr, getattr(image, "arch", None)).unshare(image, fr)
            got.add_accessor_names(recover_accessors(image, fr, got))
            return got
        return self._once("layout", make)

    def called(self, words) -> dict:
        """{immediate: whether a call goes through it}, for each selector of `words` at
        least. All that are asked for together are looked for in one pass."""
        from .callgraph import selectors_called
        from .dispatch import spelled_in
        known = self._once("called", dict)
        new = {spelled_in(w)[0] for w in words} - known.keys()
        if new:
            got = selectors_called(self.image, new)
            known.update((imm, imm in got) for imm in new)
        return known

    def field_keys(self, ref, off: int) -> dict:
        """The keys for the field at `off` of the class `ref`, under the class that
        declares it: every class below that one has it at the same place. Raises
        Missing where there is none, or where the binary names it."""
        own, why = self.declared(ref, off)
        if own is None:
            raise Missing(why)
        named = self.layout().for_class(own).get(off)
        if named:
            raise Missing(f"the binary names that field: it prints as {named}")
        return {"class": self._called(own), "field": f"field_0x{off:x}"}

    def _given_target(self, name: str) -> dict:
        had = self._by_name.get(name, ())
        if not had:
            raise Missing(f"nothing was given the name `{name}{MARK}`")
        if len(had) > 1:
            raise Missing(f"{len(had)} entries are named `{name}{MARK}`: "
                          + _some(list(map(self.shown, had))))
        return {k: had[0][k] for k in dict(KINDS)[kind_of(had[0])]}

    def stands(self, kind: str, text: str, called: bool = False) -> None:
        """Raise Missing where no line of this binary's output prints `text`, a
        selector, a pool slot or a static by its number: there is none, or it has a
        name and that is printed. A name given to it would never be seen. `called`
        says that calls go through the selector, which takes a scan of the code to
        find out."""
        number = int(re.search(r"0x([0-9a-f]+)\Z", text).group(1), 16)
        image, fr, named = self.image, self.fr, None
        if kind == "sel":
            from .dispatch import recover_selectors, spelled_in
            imm = spelled_in(text)[0]
            if not called and not self.called([text])[imm]:
                raise Missing(f"no call of this binary goes through `{text}`")
            named = self._once("selectors",
                               lambda: recover_selectors(image, fr, self.hdr)).get(imm)
        elif kind == "pool":
            from .disasm import build_pool_map
            pool = self._once("pool", lambda: build_pool_map(
                fr, getattr(image, "arch", None), image))
            held = getattr(pool, "held", None)
            named = pool.get(number)
            if named is None and (held is None or held.text(number) is None):
                raise Missing(f"the object pool has no slot `{text}`")
        else:
            from .fields import recover_statics
            statics = self._once("statics", lambda: recover_statics(image, fr))
            table = int(text.split("_0x")[1].split(".")[0], 16)
            if statics.table is None or table != statics.table or number % 8 != 1:
                raise Missing(f"`{text}` is no word of the table of static fields")
            named = statics.names.get(number >> 3)
        if named is not None:
            from .fill import NAME_CUT, visible
            raise Missing(f"the binary names `{text}`: it prints as "
                          + visible(named, backslash=False, limit=NAME_CUT))

    def own_name(self, keys: dict) -> str:
        """The name the binary has for the function an entry is about, or ""."""
        from .callgraph import range_names
        from .disasm import _parse_addr
        if "fn" not in keys:
            return ""
        pc = _parse_addr(keys["fn"], self.image)
        return range_names(self.image, self.fr).get(pc, ("",))[0]

    def check(self, keys: dict, name) -> list:
        """What to tell a reader who gives `name` to what `keys` names: that the binary
        uses it already, or that something else was given it. Neither is refused. Two
        overrides of one method may well have one name, and the mark tells a given name
        from the binary's. Raises Missing where no line could print the name."""
        from .disasm import named_ranges
        if not name or name_error(name):
            return []
        for why in unusable(self, [(keys, name)]).values():
            raise Missing(why)
        if "field" in keys:
            return []                   # fields of two classes may well have one name
        out = []
        n = len(named_ranges(self.image, self.fr, name))
        if n:
            out.append(f"the binary has {n} function{'' if n == 1 else 's'} for "
                       f"`{name}` as well: `{name}{MARK}` asks for the given name")
        others = [self.shown(e) for e in self._by_name.get(name, ())
                  if key_of(e) != key_of(keys)]
        if others:
            out.append(f"`{name}{MARK}` is also the given name of {_some(others)}")
        return out

    @staticmethod
    def shown(entry: dict) -> str:
        """How a listing names the target of `entry`: as a command line takes it."""
        kind = kind_of(entry)
        if kind in ("class", "field"):
            from .fill import visible
            return visible(f"class {entry['class']}" if kind == "class" else
                           f"{entry['class']}.{entry['field']}", backslash=False)
        return "?" if kind == "?" else entry["at" if kind == "line" else kind]


def hex_label(fn: str) -> str:
    """The address of an entry as a command line takes it without a doubt: behind
    `sub_`, which is never read as a decimal number or as an offset."""
    return fn if fn.startswith("isolate+") else "sub_" + fn


# ---- what the commands do -------------------------------------------------------------

def set_entry(path: str, src, keys: dict, name=None, note=None, add=False) -> tuple:
    """Give what `keys` names a name, a note, or both; None leaves one as it is and ""
    takes it away. With `add` the note goes under the one that is there. Returns (the
    entry before or None, the entry after or None). An entry left with neither is
    removed, and so are the entries that clashed with it."""
    if name:
        why = name_error(name)
        if why:
            raise NotesError(f"not a name: {why}")

    def edit(notes: Notes):
        key = key_of(keys)
        notes.clash.pop(key, None)
        before = notes.entries.pop(key, None)
        after = dict(before or keys)
        said = note
        if add and note and after.get("note") and note not in after["note"].split("\n"):
            said = after["note"] + "\n" + note
        elif add and note:
            said = after.get("note") or note
        if said is not None and len(said) > NOTE_MAX:
            raise NotesError(f"a note is at most {NOTE_MAX} characters; this one "
                             f"would have {len(said)}")
        for k, v in (("name", name), ("note", said)):
            if v:
                after[k] = v
            elif v is not None:
                after.pop(k, None)
        if not after.get("name") and not after.get("note"):
            return before, None
        notes.entries[key] = after
        return before, after
    return change(path, src, edit)


def after(given: Given, keys: dict, before, now) -> dict:
    """What `rename` and `note` say of the entry they wrote, as the fields of `-j`."""
    now = now or {}
    return {"target": given.shown(keys), "kind": WORDS[kind_of(keys)],
            "name": now["name"] + MARK if now.get("name") else None,
            "binary_name": given.own_name(keys) or None,
            "note": now.get("note"), "before": before}


def told(row: dict, noted: bool) -> list:
    """`after` as lines, for `rename` or with `noted` for `note`. What an entry held
    before is printed, so that nothing a reader wrote is lost without a word."""
    had, at = row["before"] or {}, row["target"]
    if noted:
        was, now = had.get("note"), row["note"]
        what = ("has the note now" if now and not was else
                "has a new note" if now and now != was else
                "had that note already" if now else
                "has no note any more" if was else "had no note")
        out = [f"{at} {what}"]
        if was and now != was and not (now or "").startswith(was + "\n"):
            out.append(f"before: {json.dumps(was, ensure_ascii=True)}")
        return out
    was, own = had.get("name"), row["binary_name"]
    if row["name"]:
        out = f"{at} is {row['name']} now"
    else:
        out = f"{at} has no given name any more" if was else f"{at} had no given name"
    if own:
        out += f"; the binary calls it {own}"
    if was and was + MARK != row["name"]:
        out += f"; before: {was}{MARK}"
    return [out]


def put_short(entry: dict) -> str:
    """An entry's name and note on one line, for a list of changes."""
    note = entry.get("note") or ""
    note = json.dumps(note if len(note) <= 80 else note[:77] + "...") if note else ""
    return " ".join(x for x in (entry["name"] + MARK if entry.get("name") else "",
                                note) if x) or "nothing"


def row_lines(row: dict) -> list:
    """A row of `listing` as the lines `jadart notes` prints."""
    name, own = row["name"] or "", row["binary_name"]
    if row["kind"] == WORDS["line"]:
        name = f"in {own or row['function']}"
    elif own:
        name = f"{name} ({own})" if name else own
    out = [f"{row['kind']:<9} {row['target']:<14} {name}".rstrip()]
    if row["note"]:
        out += Given.comment(row["note"], "    ")
    if row["unused"]:
        out.append(f"    // not used: {row['unused']}")
    return out


def holds(row: dict, text: str) -> bool:
    """Whether a row of `listing` has `text` in it, in any case of letters. The address
    of a function finds the comments on its lines too."""
    return any(text.lower() in (row.get(k) or "").lower()
               for k in ("target", "name", "binary_name", "note", "function"))


def remove(path: str, src, keys: list) -> list:
    """Take the entries for each of `keys` out of the file. Returns the ones that were
    there."""
    def edit(notes: Notes):
        gone = []
        for k in keys:
            key = key_of(k)
            gone.extend(notes.clash.pop(key, ()))
            if key in notes.entries:
                gone.append(notes.entries.pop(key))
        return gone
    return change(path, src, edit)


def listing(given: Given) -> list:
    """One row for each entry of the file, in its order: a dict with the kind, the
    target as a command line takes it, the function a line is in, the name with its
    mark, the name the binary has for the function, the note, and why the entry is not
    used where it is not."""
    from .callgraph import range_names
    from .disasm import _parse_addr
    why = {id(e): w for e, w in given.stale}
    names = range_names(given.image, given.fr)
    rows = []
    every = [(key, e, "") for key, e in given.notes.entries.items()]
    for key, several in given.notes.clash.items():
        every.extend((key, e, f"{len(several)} entries disagree on this target; "
                              "`jadart rename` or `note` settles it")
                     for e in several)
    for _key, e, clash in sorted(every, key=lambda r: (r[0], _line(r[1]))):
        kind = kind_of(e)
        own = names.get(_parse_addr(e["fn"], given.image),
                        ("",))[0] if kind in ("fn", "line") else ""
        if kind in ("class", "field") and e["class"].startswith("cid"):
            own = given.class_name(e["class"])
        rows.append({"kind": WORDS[kind], "target": given.shown(e),
                     **({"function": e["fn"]} if kind == "line" else {}),
                     "name": e["name"] + MARK if e.get("name") else None,
                     "binary_name": own or None,
                     "note": e.get("note") or None,
                     "unused": clash or why.get(id(e)) or None})
    return rows


def unusable(given: Given, items) -> dict:
    """Why no command could use an entry, by `key_of`, for each of the (keys, name, ...)
    of `items` where that is so: what `Given` would say of it once it is in the file."""
    trial = Notes("", "", 0)
    for keys, name, *_ in items:
        entry = trial.entries.setdefault(key_of(keys), dict(keys))
        if name:
            entry["name"] = name
    checked = Given(trial, given.image, given.fr, given.hdr)
    return {key_of(e): why for e, why in checked.stale}


def taken_in(text: str, given: Given, origin: str) -> list:
    """The (keys, name, note) of every entry `text` holds, for `notes --import`.

    A line is an entry as a notes file holds it, or `{"target": ..., "name": ...,
    "note": ...}` with the target as a command line spells it. The header of a notes
    file is taken where it is of this binary and refused where it is of another.
    Every line is read before anything is written: NotesError lists all that are
    wrong, and then none is taken. A line that no command could use is wrong."""
    out, wrong = {}, []                 # by the number of the line
    given.called(re.findall(r'"(sel_m?0x[0-9a-f]+)"', text))
    for n, raw in enumerate(text.split("\n"), 1):
        if not raw.strip():
            continue
        try:
            obj = json.loads(raw)
            if not isinstance(obj, dict):
                raise ValueError("not a JSON object")
            if _HEAD in obj:
                if obj.get("sha256") != given.notes.sha:
                    raise ValueError("the notes of another binary; `jadart notes OLD "
                                     "--port NEW` carries them to a new build")
                continue
            obj = {k: v for k, v in obj.items() if v is not None}
            if isinstance(obj.get("name"), str):
                obj["name"] = unmarked(obj["name"])
            name, note, kind = obj.get("name"), obj.get("note"), kind_of(obj)
            if "target" in obj:
                if not isinstance(obj["target"], str):
                    raise ValueError("`target` is not text")
                keys = given.target(obj["target"], line=not name)
            else:
                why = "names no target" if kind == "?" else _wrong(obj)
                if why:
                    raise ValueError(why)
                keys = {k: obj[k] for k in dict(KINDS)[kind]}
                if kind not in ("fn", "line"):      # `unusable` answers for those
                    keys = given.target(given.shown(keys), line=True)
            why = _wrong({**obj, **keys})
            if why or not (name or note):
                raise ValueError(why or "neither a name nor a note")
            out[n] = keys, name, note
        except (ValueError, RecursionError, InputError) as e:
            wrong.append((n, e))
    unfit = unusable(given, out.values())
    wrong += [(n, unfit[key_of(item[0])]) for n, item in out.items()
              if key_of(item[0]) in unfit]
    if wrong:
        from .fill import shown_path
        wrong = [f"line {n}: {why}" for n, why in sorted(wrong, key=lambda w: w[0])]
        more = f"\n  ... and {len(wrong) - 20} more" if len(wrong) > 20 else ""
        raise NotesError(f"{shown_path(origin)}: nothing was taken, because "
                         f"{len(wrong)} line{'s are' if len(wrong) > 1 else ' is'} "
                         "wrong:\n  " + "\n  ".join(wrong[:20]) + more)
    return list(out.values())


def set_many(path: str, src, items: list) -> tuple:
    """Write every (keys, name, note) of `items` in one step. A name or a note that is
    there already is replaced. Returns (how many entries are new, changed, the same,
    [(entry before, entry after) of the changed ones])."""
    def edit(notes: Notes):
        count, changed = {"new": 0, "changed": 0, "same": 0}, []
        for keys, name, note in items:
            key = key_of(keys)
            notes.clash.pop(key, None)
            before = notes.entries.get(key)
            after = dict(before or keys)
            if name:
                after["name"] = name
            if note:
                after["note"] = note
            notes.entries[key] = after
            if before is not None and before != after:
                changed.append((before, after))
            count["new" if before is None else
                  "same" if before == after else "changed"] += 1
        return count, changed
    return change(path, src, edit)


# ---- the next build -------------------------------------------------------------------

#: The line put under a comment that is carried to another build and has a number in it.
#: An address, a selector and a pool slot are each of one build, and the comment will be
#: read among those of the new one.
_FROM = "(carried over from build {}: a number above is of that build)"
_WAS_FROM = re.compile(r"\(carried over from build [0-9a-f]{12}: .*\)\Z")
#: The most functions of NEW named for one entry that is left.
LOOK_MAX = 6


class _Next:
    """Where a thing of OLD is in NEW, by what `jadart diff` proved of the two and by
    nothing else. An answer is (the keys that name it in NEW or None, why there are none,
    the functions of NEW to look at)."""

    def __init__(self, given: Given, d):
        self.given, self.d = given, d
        self.proven = set(d.unchanged)
        self._uses = self._cells = self._methods = None
        self.there = Given(Notes("", "", 0), d.new.image, d.new.fr, d.new.hdr)
        #: OLD's index of a function that is not unchanged -> (why, indexes in NEW)
        self.left = {i: ("removed: nothing in NEW is matched with it", ())
                     for i in d.removed}
        for word, rows in (("changed", d.changed), ("undecided", d.undecided),
                           ("unchanged only by position", d.by_position)):
            for i, j, reasons, _w in rows:
                self.left[i] = f"{word} ({', '.join(reasons)})", (j,)
        for mine, theirs in d.groups:
            for i in mine:
                self.left[i] = (f"one of {len(mine)} functions with the same code, "
                                f"{len(theirs)} in NEW, and nothing says which is "
                                "which"), theirs[:LOOK_MAX]

    def of(self, e: dict) -> tuple:
        kind = kind_of(e)
        if kind in ("fn", "line"):
            return self.function(e)
        if kind in ("class", "field"):
            return self.field(e) if kind == "field" else self.klass(e)
        try:
            self.given.stands(kind, e[kind], called=True)
        except Missing as no:
            return None, f"not used in OLD: {no}", ()
        if self.d.identical:
            return {kind: e[kind]}, "", ()
        return self.selector(e["sel"]) if kind == "sel" else self.used(kind, e[kind])

    def klass(self, e: dict) -> tuple:
        """The class NEW has for one of OLD, where it is shown to be the same."""
        d, (ref, why) = self.d, self.given._class(e["class"])
        if ref is None:
            return None, f"not used in OLD: {why}", ()
        if d.identical:
            return {"class": e["class"]}, "", ()
        if ref not in d.cmap or ref in d.cplace:
            return None, "it is not shown to be the same class", ()
        return {"class": self.there._called(d.cmap[ref])}, "", ()

    def field(self, e: dict) -> tuple:
        """A field of a class: the one at the same offset, where the class is shown to
        be the same and an unchanged method uses that field of its `this`. The class
        alone is not enough: a field that went and one that came can have had one
        offset."""
        d, given, off = self.d, self.given, int(e["field"][8:], 16)
        ref, why = given._class(e["class"])
        try:
            if ref is None:
                raise Missing(why)
            keys = given.field_keys(ref, off)
        except Missing as no:
            return None, f"not used in OLD: {no}", ()
        if d.identical:
            return keys, "", ()
        if ref not in d.cmap or ref in d.cplace:
            return None, "its class is not shown to be the same", ()
        if self._methods is None:
            from .diff import Bodies
            was, now = given.layout().func_owner, self.there.layout().func_owner
            self._methods, self._said = {}, {}
            for i in d.unchanged:
                pair = (was.get(d.old.image.all_ranges[i].owner_ref),
                        now.get(d.new.image.all_ranges[d.pair_old[i]].owner_ref))
                if None not in pair:
                    self._methods.setdefault(pair, []).append(i)
            self._bodies = Bodies(d.old)
        there = self.there
        for (mine, theirs), several in sorted(self._methods.items(),
                                              key=lambda m: m[0][0] != ref):
            if (given.declaring(mine, off) != [ref]
                    or there.declaring(theirs, off) != [d.cmap[ref]]):
                continue
            for i in several:
                if i not in self._said:
                    self._said[i] = set(_THIS.findall("\n".join(self._bodies.lines(i))))
                if e["field"] in self._said[i]:
                    try:
                        return there.field_keys(d.cmap[ref], off), "", ()
                    except Missing as no:
                        return None, f"in NEW: {no}", ()
        return None, "no unchanged method uses it", ()

    def function(self, e: dict) -> tuple:
        """A function that is unchanged, or the same instruction of it."""
        from .disasm import _parse_addr, addr_label
        old, new = self.d.old, self.d.new
        pc = _parse_addr(e["fn"], old.image)
        i = old.index[pc]
        if i not in self.proven:
            why, js = self.left[i]
            return None, why, [addr_label(new.image, new.starts[j]) for j in js]
        to = new.starts[self.d.pair_old[i]]
        keys = {"fn": addr_label(new.image, to)}
        if "at" in e:
            at = _parse_addr(e["at"], old.image)
            keys["at"] = addr_label(new.image, to + at - pc)
        return keys, "", ()

    def used(self, kind: str, word: str) -> tuple:
        """A static field or a pool slot: the one the unchanged functions of NEW use where
        those of OLD use this one. That the two are one thing is part of what shows such a
        function unchanged (Diff.prove)."""
        from . import diff
        from .disasm import pool_byte_offset
        d = self.d
        if self._uses is None:
            self._uses = {}
            for i in d.unchanged:
                for (k, a, _w), (_k, b, _v) in zip(d.old.ops(i),
                                                   d.new.ops(d.pair_old[i])):
                    if k != diff._CALL:
                        self._uses.setdefault((k, a), set()).add(b)
        first = pool_byte_offset(0, d.old.image.arch)
        step = pool_byte_offset(1, d.old.image.arch) - first
        numbers = [int(h, 16) for h in re.findall("0x([0-9a-f]+)", word)]
        # Where the thread keeps the static fields, as the comparison read it.
        table = [side.static_offset or d.table for side in (d.old, d.new)]
        if kind == "pool":
            at = diff._SLOT, (numbers[0] - first) // step
        else:
            at = diff._STATIC, numbers[1] >> 3 if numbers[0] == table[0] else -1
        got = sorted(self._uses.get(at, ()))
        if len(got) != 1:
            return None, ("no unchanged function uses it" if not got else
                          f"unchanged functions have {len(got)} different ones in its "
                          "place"), ()
        if kind == "pool":
            return {kind: f"pool_0x{first + step * got[0]:x}"}, "", ()
        return {kind: f"THR.field_0x{table[1]:x}.field_0x{got[0] * 8 + 1:x}"}, "", ()

    def selector(self, word: str) -> tuple:
        """A selector: the same number, where a call through it does the same in both
        builds for every class. The call reads one cell of the dispatch table for each
        class id, so each of those cells has to hold the same function in both builds, or
        nothing in both. That an unchanged function calls through the number is no
        proof: another selector can have it in NEW."""
        from . import diff
        from .dispatch import origin_element, spelled_in
        d = self.d
        if self._cells is None:
            self._cells = [side.table_ranges() for side in (d.old, d.new)]
        a, b = self._cells
        at = spelled_in(word)[0] + origin_element(d.old.image)
        apart = 0
        for cid in {*d.old._cid, *d.new._cid}:
            x, y = [t[cid + at] if 0 <= cid + at < len(t) else None for t in (a, b)]
            if x is None or y is None:
                apart += x is not y
            elif x < 0 or y < 0:
                apart += 1
            else:
                same, dep = d._range_eq(x, y)
                apart += not (same == diff._SAME and (dep < 0 or dep in self.proven))
        if apart or not a:
            return None, ("a selector has another number in another build, and for "
                          f"{apart} class ids a call through this one is not shown to "
                          "do the same"), ()
        return {"sel": word}, "", ()


def port(args, given: Given) -> dict:
    """`jadart notes OLD --port NEW`: carry what a reader gave OLD, the binary `given` is
    for, over to the next build of the app.

    An entry goes over where `jadart diff` proves its target to be the same in both
    (_Next). A pair that is only likely is no proof, and one name on code that changed is
    only likely. That entry is left, with the reason and the functions of NEW to look at.
    What NEW has already is never replaced, and with `--export` nothing is written.

    Returns NEW's `file`, its `lines` as they are then, and three lists of rows:
    `carried`, `same` for what was there before, and `left`."""
    from . import diff
    old = diff.Side(args.libapp, loaded=(given.image, given.fr, given.hdr))
    new = diff.Side(args.port)
    sha, path = given.notes.sha, place(args, new.src)
    if path == given.notes.path and digest(new.src) != sha:
        if not args.export:
            raise NotesError(
                "--notes or JADART_NOTES names one file, which is the file of OLD. Name "
                "a directory, which has a file for each binary, or write NEW's file to "
                "stdout with --export")
        path = ""
    after = _Next(given, diff.Diff(old, new, identical=diff._same_bytes(old, new)))
    unused = {id(e): f"not used in OLD: {why}" for e, why in given.stale}
    every = [(key, _line(e), e) for key, e in given.notes.entries.items()]
    for key, several in given.notes.clash.items():
        for e in several:
            unused[id(e)] = f"{len(several)} entries of OLD disagree on it"
            every.append((key, _line(e), e))
    rows, trial = [], Notes(path, digest(new.src), len(new.src.data))
    for _key, _text, e in sorted(every, key=lambda r: r[:2]):
        keys, why, look = (None, unused[id(e)], ()) if id(e) in unused else after.of(e)
        entry, note = {**e, **(keys or {})}, e.get("note") or ""
        if "0x" in note and trial.sha != sha and not _WAS_FROM.match(
                note.split("\n")[-1]):
            entry["note"] = note + "\n" + _FROM.format(sha[:12])
        if keys and len(entry.get("note", "")) > NOTE_MAX:
            keys, why = None, ("the comment has no room left for the line that says "
                               "which build its numbers are of")
        if keys:
            trial.put(entry)
        rows.append(({"kind": WORDS[kind_of(e)], "target": given.shown(e),
                      "to": given.shown(entry) if keys else None,
                      "name": e["name"] + MARK if e.get("name") else None,
                      "note": note or None, "why": why or None, "look_at": list(look)},
                     entry))
    there = trial.on(new.image, new.fr, new.hdr)
    unfit = {key_of(e): why for e, why in there.stale}
    for row, entry in rows:
        if not row["to"]:
            continue
        kind, key = kind_of(entry), key_of(entry)
        try:
            if key in trial.clash:
                raise Missing("two entries of OLD lead there")
            if key in unfit:
                raise Missing(unfit[key])
            if kind in ("static", "sel", "pool"):
                there.stands(kind, entry[kind], called=True)
        except Missing as no:
            row.update(why=f"{row['to']} in NEW: {no}", to=None)

    def edit(notes: Notes) -> dict:
        got: dict = {"carried": [], "same": [], "left": []}
        for row, entry in rows:
            key = key_of(entry)
            had = notes.entries.get(key, {})
            if row["to"] and (key in notes.clash or any(
                    k in had and k in entry and had[k] != entry[k]
                    for k in ("name", "note"))):
                has = "entries that disagree" if key in notes.clash else put_short(had)
                row = {**row, "to": None, "look_at": [row["to"]],
                       "why": f"NEW has {has} there, which stays"}
            part = ("left" if not row["to"] else
                    "same" if had == {**entry, **had} else "carried")
            if part == "carried":
                notes.entries[key] = {**entry, **had}
            got[part].append(row)
        return {"file": path or None, **got, "lines": notes.lines()}
    if args.export:
        return edit(read(path, new.src) if path else Notes("", trial.sha, trial.size))
    return change(path, new.src, edit)


def left_line(row: dict) -> str:
    """A row of `port` that was not carried, as `jadart notes` prints it."""
    what = put_short({"name": unmarked(row["name"] or ""), "note": row["note"]})
    look = ", ".join(row["look_at"])
    return (f"{row['kind']:<9} {row['target']:<14} {what}: {row['why']}"
            + (f"; look at {look}" if look else ""))
