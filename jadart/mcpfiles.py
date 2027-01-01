"""The files a client of `jadart mcp` may ask about, and where it may write.

It may ask about those named on the command line and, with --root, about any app under one
directory. What counts is where a name leads once every link and `..` is followed, not how
it is written, and an app is only read where all of what jadart would open for it lies
inside: the library picked in a directory, and the engine beside it.

It may write under --out alone, and only what is not there yet.
"""
from __future__ import annotations

import os
import re
import stat
from typing import NamedTuple, Optional

from .engine import engine_name
from .errors import InputError
from .fill import printable, shown_path
from .mcptools import Refused
from .source import binary_path

#: What a file under --root ends in for it to be listed. Any other can still be named.
ENDS = (".apk", ".ipa", ".aab", ".apks", ".apkm", ".xapk")
#: How many entries of --root are looked at for that list, and how many apps it holds.
MAX_SEEN, MAX_LISTED = 20_000, 500


def noted() -> tuple:
    """What changes when a reader gives something a name or a note (notes.py): the file
    of notes, or the files of the directory that has one for each binary. The worker reads
    the notes for each command, and the text of a command is kept. The directory alone
    does not show it: an editor writes in place, and a file there can be a link."""
    from .notes import default_dir
    where = os.environ.get("JADART_NOTES") or default_dir() or ""

    def seen(path):
        try:
            st = os.stat(path)
        except (OSError, ValueError):
            return None
        return st.st_ino, st.st_size, st.st_mtime_ns
    try:
        return tuple((name, seen(os.path.join(where, name)))
                     for name in sorted(os.listdir(where)) if name.endswith(".jsonl"))
    except (OSError, ValueError):     # one file, or nothing yet
        return (seen(where),)


class App(NamedTuple):
    """A file the client may ask about: its name in answers, the path its commands are
    given, and the directory that path starts from."""
    name: str
    path: str
    cwd: Optional[str] = None

    def stamp(self) -> tuple:
        """What changes when the file is written or replaced. Raises InputError."""
        path = os.path.join(self.cwd or "", self.path)
        try:
            st = os.stat(binary_path(path) or path)
        except (OSError, ValueError) as e:
            raise InputError(f"{shown_path(self.name)}: cannot be read "
                             f"({getattr(e, 'strerror', None) or e})") from None
        if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
            raise InputError(f"{shown_path(self.name)}: not a file")   # a pipe, a device
        return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


class Files:
    """The files a client may ask about, and no other."""

    def __init__(self, paths, root=None, out=None):
        if not paths and not root:
            raise InputError("name the app to answer about: jadart mcp app.apk")
        for option, where in (("--root", root), ("--out", out)):
            if where and not os.path.isdir(where):
                raise InputError(f"{option} {shown_path(where)}: no such directory")
        self.root = os.path.realpath(root) if root else None
        self.out = os.path.realpath(out) if out else None
        ends = [os.path.basename(os.path.normpath(p)) for p in paths]
        self.apps = [App(end if ends.count(end) == 1 else p, _no_option(p))
                     for p, end in zip(paths, ends)]
        for app in self.apps:
            app.stamp()

    @property
    def several(self) -> bool:
        """Whether a client has to say which file it means."""
        return len(self.apps) > 1 or self.root is not None

    def find(self, name) -> App:
        """The file a client means by `name`, None for the only one."""
        if name is None and not self.several:
            return self.apps[0]
        if name is None:
            raise Refused("Which file? Give `file` as one of these.\n" + self.listing())
        for app in self.apps:
            if name in (app.name, app.path, os.path.abspath(app.path)):
                return app
        if self.root:
            return self._inside(name)
        raise Refused(f"There is no file {name!r} here. Give `file` as one of these.\n"
                      + self.listing())

    def _inside(self, name: str) -> App:
        """A file under --root."""
        try:
            path = os.path.realpath(os.path.join(self.root, name))
            reads = [path, binary_path(path) or path]
            reads.append(engine_name(reads[1].replace(os.sep, "/")) or path)
            if not all(_within(os.path.realpath(p), self.root) for p in reads):
                raise Refused(f"{name!r} leads out of the directory this server may read "
                              f"(--root). Give a path under it, as overview lists them.")
        except (OSError, ValueError) as e:
            raise Refused(f"{name!r} is not a path: {e}") from None
        path = os.path.relpath(path, self.root)
        return App(path.replace(os.sep, "/"), _no_option(path), self.root)

    def listing(self) -> str:
        """The names a client can give, a line each."""
        lines = [printable(app.name) for app in self.apps]
        if self.root:
            found, whole = _apps_under(self.root)
            lines += [f"{printable(name)}   {size:,} bytes"
                      for name, size in found[:MAX_LISTED]]
            if len(found) > MAX_LISTED or not whole:
                seen = "" if whole else f" in the first {MAX_SEEN:,} entries looked at"
                lines.append(f"[there are more: {len(found):,} were found{seen}; any "
                             f"other can be given by its path too]")
            elif not found:
                lines.append(f"[no file under --root ends in {', '.join(ENDS)} or is a "
                             f"libapp.so or an App.framework/App]")
        return "\n".join(lines) + "\n"

    def new(self, name: str) -> str:
        """The path for a file or directory of that name under --out."""
        if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}", name):
            raise Refused(f"{name[:120]!r}: a name to write to is one word of letters, "
                          f"digits, dots, dashes and underscores, not a path")
        path = os.path.join(self.out, name)
        if os.path.lexists(path):
            raise Refused(f"{name} is there already, and nothing is written over: give "
                          f"another name")
        return path


def _no_option(path: str) -> str:
    """`path`, spelled so that no command line reads it as an option."""
    return os.path.join(os.curdir, path) if path.startswith("-") else path


def _within(path: str, top: str) -> bool:
    return path == top or path.startswith(os.path.join(top, ""))


def _apps_under(top: str) -> tuple:
    """(name, size) of each app under a directory, and whether all of it was looked at.
    No link is followed."""
    found: list = []
    seen, todo = 0, [top]
    while todo:
        try:
            with os.scandir(todo.pop()) as entries:
                for e in entries:
                    seen += 1
                    if seen > MAX_SEEN:
                        return sorted(found), False
                    if e.is_dir(follow_symlinks=False):
                        todo.append(e.path)
                    elif e.is_file(follow_symlinks=False) and (
                            e.name.lower().endswith(ENDS) or e.name == "libapp.so"
                            or e.path.endswith(os.path.join("App.framework", "App"))):
                        found.append((os.path.relpath(e.path, top).replace(os.sep, "/"),
                                      e.stat(follow_symlinks=False).st_size))
        except OSError:
            continue                  # not readable, or gone meanwhile
    return sorted(found), True
