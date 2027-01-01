"""`--budget` and `--lines`: the part of an answer that was asked for, and what is left.

`behavior` on an 18 MB app prints 470,000 characters, and one body can be 5,000 lines. A
reader that pays for each character it reads asks for the first part with `--budget N`,
or with `--lines A:B` for the lines it knows it wants. This is one mechanism for every
command: the command makes its whole answer as it always does, and what it printed, or
its `-j` document, is cut here (cli._cut_answer). So no part is worked out a second way,
and the parts joined are the whole, byte for byte.

A cut answer keeps to these rules:

  Whole lines. A line that does not fit is left for the next answer. One that fits no
  answer of that budget is named with its length, and with the command that prints it.

  The numbers are those of the whole answer. Line 120 is the 120th line the command
  prints without these options.

  The last line is always jadart's: which lines these are, how many are left and the
  command that goes on, or that none is left. A string out of a binary can spell such a
  line, and it is then not the last one.

In a `-j` document the entries of its lists stand for the lines, and `page` says what the
last line says. An entry that fits no answer is cut inside its own lists, so the callers
of one function can be read in parts, and `page.cut` names each list that is not whole.
"""
from __future__ import annotations

import json
import re
from bisect import bisect_left, bisect_right
from typing import NamedTuple

from .errors import JadartError

#: The least a budget may be. The last line, with the command that goes on, is 100 to 250
#: characters by itself.
LEAST = 300

#: The part of a budget that may go to the headings which are further on, as one in N.
_FURTHER = 8

#: The longest heading that is named there.
_HEAD_CUT = 60

#: The lines of an answer that head a part of it, for the commands that have parts: a
#: category of `behavior`, a method of `decompile`, a class, a function of several. A
#: name out of the binary is taken only where it is spelled like a name, since it stands
#: in the line that also holds a command to run.
_NAME = r"((?:[\w$@.#&:~=<>\[\]+*/%|^-]|<anonymous closure>)+)"
_AT = r"(?:isolate\+)?0x[0-9a-f]+"
_HEADS = {
    "behavior": re.compile(r"(\w[\w ,]*?)   \S"),
    "decompile": re.compile(r"  " + _NAME + r"\(.*\) \{  // " + _AT + ", "),
    "classes": re.compile(r"(?:abstract )?class " + _NAME + r"\b.*\{"),
    "lift": re.compile(r"// " + _NAME + r"\(.*\)  " + _AT + r"  \(\d+ bytes"),
    "disasm": re.compile(r"// " + _NAME + r"  @ " + _AT + r"  \(\d+ bytes"),
    "xrefs": re.compile(r"// " + _NAME + "  " + _AT + r"\Z"),
}

#: The lists of a document that belong to the entry they are in and are given with it.
#: The entries of every other list, at any depth, are what a page counts.
_WHOLE = frozenset("notes shared_by uses sites through elements reasons basis "
                   "fit_another_offset unexplained".split())

#: The escape codes of a coloured answer, which no reader sees and no budget counts.
COLOUR = re.compile("\033\\[[0-9;]*m")

_encode = json.JSONEncoder(separators=(",", ":"), default=str).encode


class NoSuchLines(JadartError):
    """`--lines` starts after the last line of the answer."""


class Ask(NamedTuple):
    """What was asked for: the lines `first` to `last`, None for the end, and at most
    `budget` characters, None for no bound."""
    first: int = 1
    last: int | None = None
    budget: int | None = None

    @property
    def lines(self) -> str:
        """The range as `--lines` takes it, "" for the whole answer."""
        if self.first == 1 and self.last is None:
            return ""
        return f"{self.first}:{'' if self.last is None else self.last}"


class Page(NamedTuple):
    """What an answer holds: the lines `first` to `last` of `total`. `left` counts the
    ones after them. `long` is the length of the next line where that line fits no
    answer of the budget, and 0 where it does."""
    first: int
    last: int
    total: int
    left: int
    long: int = 0


def parse_lines(text: str) -> tuple:
    """`A:B`, `A:`, `:B` or `A` as (first, last), with None for the end. Raises
    ValueError for anything else, and for a range that holds no line."""
    m = re.fullmatch(r"(\d{0,9})(:?)(\d{0,9})", text.strip())
    if m is None or not (m.group(1) or m.group(3)):
        raise ValueError(text)
    first = int(m.group(1) or 1)
    last = int(m.group(3)) if m.group(3) else None if m.group(2) else first
    if first < 1 or last is not None and last < first:
        raise ValueError(text)
    return first, last


def go_on(ask: Ask, page: Page) -> list:
    """What to ask for after `page`, as a list of Ask: nothing where no line is left, and
    else the lines after it. Where the next line fits no answer of the budget, that line
    alone with no budget, and then the lines after it."""
    at = page.last + 1
    if page.left <= 0:
        return []
    if page.long:
        rest = [Ask(at + 1, ask.last, ask.budget)] if page.left > 1 and (
            ask.last is None or at < ask.last) else []
        return [Ask(at, at)] + rest
    if ask.last is not None and page.last >= ask.last:
        # All that was asked for is there. What goes on is as much again.
        return [Ask(at, at + ask.last - ask.first, ask.budget)]
    return [Ask(at, ask.last, ask.budget)]


def last_line(page: Page, commands: list, further: str = "") -> str:
    """The line under a cut answer. `commands` are the command lines for what `go_on`
    gives, and `further` names the headings that are still to come."""
    given = (f"lines {page.first}-{page.last} of {page.total}"
             if page.last >= page.first else f"none of {page.total} lines")
    if not page.left:
        return f"// {given}, none left"
    out = f"// {given}, {page.left} left{further}"
    if not page.long:
        return f"{out}: {commands[0]}"
    after = f" ; the lines after it: {commands[1]}" if len(commands) > 1 else ""
    return (f"{out}. Line {page.last + 1} has {page.long} characters, more than this "
            f"budget gives: {commands[0]}{after}")


# ------------------------------------------------------------------ an answer as text

def cut_text(rows: list, ask: Ask, command, what: str = "") -> tuple:
    """(the lines given, the last line under them, the Page) of `rows`, which are the
    whole answer: (number, text) for each line, where the number is that of the last line
    it stands for. `command(ask)` is the command line for a part, and `what` the name of
    the command, whose headings are named where they are left (_HEADS).

    The characters of a line are the ones a reader sees and its newline. With a budget
    the lines and the last line together are at most that many, unless the last line
    alone is more."""
    numbers = [n for n, _x in rows]
    total = numbers[-1] if numbers else 0
    if ask.first > max(total, 1):
        raise NoSuchLines(f"the answer has {total} lines, and --lines starts at "
                          f"{ask.first}")
    sizes = [len(COLOUR.sub("", x)) + 1 for _n, x in rows]
    i = bisect_left(numbers, ask.first)
    end = len(rows) if ask.last is None else bisect_right(numbers, ask.last)

    def page(j, long=0):
        last = numbers[j - 1] if j > i else ask.first - 1
        return Page(ask.first, last, total, total - last, long)

    def line(j, further="", long=0):
        p = page(j, long)
        return last_line(p, [command(a) for a in go_on(ask, p)], further)

    j, further, long = end, "", 0
    if ask.budget is not None and sum(sizes[i:end]) + len(line(end)) + 1 > ask.budget:
        heads = _heads(rows, what)
        # What the last line takes at most: its numbers at their widest, and the part of
        # the budget its headings may have.
        widest = len(last_line(Page(total, total, total, total),
                               [command(Ask(total, ask.last, ask.budget))])) + 1
        names = min(ask.budget // _FURTHER, sum(len(h) + 9 for _n, h in heads))
        room, used, j = ask.budget - widest - names, 0, i
        while j < end and used + sizes[j] <= room:
            used += sizes[j]
            j += 1
        if j < end and sizes[j] > ask.budget - widest:
            long = sizes[j] - 1
            if j > i and used + len(line(j, long=long)) + 1 > ask.budget:
                long = 0                # there is no room to say so: the next answer does
        further = _further(heads, page(j).last,
                           min(names, ask.budget - used - len(line(j, long=long)) - 1))
    return [x for _n, x in rows[i:j]], line(j, further, long), page(j, long)


def _heads(rows, what: str) -> list:
    """(number, name) of each line that heads a part of the answer."""
    head = _HEADS.get(what)
    out = []
    for n, x in rows if head is not None else ():
        m = head.match(COLOUR.sub("", x))
        if m and len(m.group(1)) <= _HEAD_CUT:
            out.append((n, m.group(1)))
    return out


def _further(heads: list, after: int, room: int) -> str:
    """` (storage 567, clipboard 3110)`: the headings after the line `after`, each with
    its line, as many as `room` characters hold, or "" where that is none. A name that
    comes again right after itself is not repeated."""
    todo = [(n, name) for n, name in heads if n > after]
    parts, was = [], None
    size = len(" (, and 99999 more)")
    for n, name in todo:
        part = f"{n}" if name == was else f"{name} {n}"
        if size + len(part) + 2 > room:
            break
        parts.append(part)
        size += len(part) + 2
        was = name
    if not parts:
        return ""
    more = len(todo) - len(parts)
    return " (" + ", ".join(parts) + (f", and {more} more)" if more else ")")


# ------------------------------------------------------------------ an answer as `-j`

def _lists(value: dict, path: tuple):
    """(path, list) of each list in `value` whose entries a page counts, also where it is
    in an object inside `value`, and none that is inside an entry."""
    for k, x in value.items():
        if isinstance(x, list) and k not in _WHOLE:
            yield path + (k,), x
        elif isinstance(x, dict):
            yield from _lists(x, path + (k,))


def _bare(value: dict) -> dict:
    """`value` with each of the lists of `_lists` empty."""
    return {k: [] if isinstance(x, list) and k not in _WHOLE
            else _bare(x) if isinstance(x, dict) else x for k, x in value.items()}


class _Entry:
    """An entry that holds lists of its own: the rows from `start` up to `end` are in it.
    `head` is how many characters it takes without them."""
    __slots__ = ("value", "start", "end", "_head")

    def __init__(self, value, start):
        self.value, self.start, self.end, self._head = value, start, start, None

    @property
    def head(self) -> int:
        if self._head is None:
            self._head = len(_encode(_bare(self.value))) + 1
        return self._head


def _document_rows(doc: dict) -> tuple:
    """(rows, whether they have the numbers of lines) of a document. A row is an entry
    that holds no other: (its number, its path in the document, the entry, the entries it
    is in, outermost first).

    A line of a body has the number it has in the text, which `lift -j` gives as `line`,
    and a row of an outline carries its own. Where there are such, the other entries come
    after the last line. Else the numbers count the rows."""
    rows = []

    def walk(value, path, chain):
        for at, entries in _lists(value, path):
            first = value.get("line") if at[-1] == "body" else None
            for i, e in enumerate(entries):
                here = at + (i,)
                if isinstance(e, dict) and any(x for _p, x in _lists(e, here)):
                    entry = _Entry(e, len(rows))
                    walk(e, here, chain + (entry,))
                    entry.end = len(rows)
                    continue
                n = None if first is None else first + i
                if at[-1] == "outline":
                    n = e["line"] + e.get("skipped", 1) - 1
                rows.append((n, here, e, chain))

    walk(doc, (), ())
    lines = [r for r in rows if r[0] is not None]
    if not lines:
        return [(n, *r[1:]) for n, r in enumerate(rows, 1)], False
    # Two on: the text ends in an empty line, which no entry stands for.
    others = [r for r in rows if r[0] is None]
    return lines + [(n, *r[1:]) for n, r in enumerate(others, lines[-1][0] + 2)], True


def has_rows(doc: dict) -> bool:
    """Whether a document has a list with something in it for a page to count."""
    return any(x for _p, x in _lists(doc, ()))


def head_of_list(doc: dict, name: str, budget: int) -> None:
    """Cut the list `name` of `doc` to the entries with which the document is at most
    `budget` characters, and count the rest as `more`. It is for a list that is not what
    was asked for: the functions a name could mean."""
    entries = doc[name]
    room = budget - len(_encode({**doc, name: []})) - len(',"more":99999')
    for n, e in enumerate(entries):
        room -= len(_encode(e)) + 1
        if room < 0:
            doc[name], doc["more"] = entries[:n], len(entries) - n
            return


def _fitting(rows, i: int, end: int, room: int) -> int:
    """The `j` for which the entries i to j-1 are as many as `room` characters hold."""
    used, j, inside = 0, i, ()
    while j < end:
        _n, _path, e, chain = rows[j]
        used += len(_encode(e)) + 1
        used += sum(c.head for c in chain if not any(c is x for x in inside))
        if used > room:
            break
        j, inside = j + 1, chain
    return j


def _whole_entries(rows, i: int, j: int, room: int) -> int:
    """`j` moved back to where no entry is cut in two that would fit an answer whole. One
    that would not is cut inside, by the same rule for the entries in it."""
    if not i < j < len(rows):
        return j
    before = rows[j - 1][3]
    for c in rows[j][3]:
        if not any(c is x for x in before):
            break                       # it starts at j, so nothing is cut in two
        if c.start > i and _fitting(rows, c.start, c.end, room) == c.end:
            return c.start
    return j


def _in_order(rows, i: int, end: int) -> int:
    """`end` moved back to where the entries from i on stop following each other in some
    list, for `cut` says where the part of a list begins and no more. The calls of every
    function come after the lines of every body, so a part that begins in the body of
    the last function ends before the calls of the first."""
    last, there = {}, set()
    for j in range(i, end):
        path = rows[j][1]
        for n, step in enumerate(path):
            if isinstance(step, int) and path[:n + 1] not in there:
                if step != last.get(path[:n], step - 1) + 1:
                    return j
                last[path[:n]] = step
                there.add(path[:n + 1])
    return end


def _build(doc: dict, paths) -> tuple:
    """(the document with only the entries at `paths`, the lists of it that are not
    whole). An entry that holds one of them is there with the rest of its fields, and
    each list has the place of its first entry in the whole list."""
    out = _bare(doc)
    made, starts = {(): (doc, out)}, {}
    for path in paths:
        src, dst = doc, out
        at = ()
        for step in path:
            at += (step,)
            if at in made:
                src, dst = made[at]
                continue
            src = src[step]
            if isinstance(step, int):
                new = _bare(src) if isinstance(src, dict) else src
                dst.append(new)
                starts.setdefault(at[:-1], step)
                dst = new
            else:
                dst = dst[step]
            made[at] = src, dst
    cut = []
    for at, (src, dst) in made.items():
        if not isinstance(src, dict) or at and not isinstance(at[-1], int):
            continue
        given = dict(_lists(dst, at))
        for p, entries in _lists(src, at):
            if len(given[p]) != len(entries):
                cut.append({"list": _spelled(p), "from": starts.get(p, 0),
                            "given": len(given[p]), "of": len(entries)})
    return out, cut


def _spelled(path) -> str:
    """`functions[0].body` for the path of a list in the whole document."""
    out = ""
    for step in path:
        out += f"[{step}]" if isinstance(step, int) else f".{step}" if out else step
    return out


def cut_document(doc: dict, ask: Ask, command) -> dict:
    """`doc` with the entries `ask` asks for, and `page`: `first`, `last`, `total` and
    `left` as in Page, `next` the command line that goes on (None where nothing is left),
    `cut` the lists that are not whole here, and `long` for an entry that fits no answer
    of the budget. The document is at most that many characters as a pipe gets it, unless
    its other fields alone are more."""
    rows, lined = _document_rows(doc)
    numbers = [r[0] for r in rows]
    total = numbers[-1] if numbers else 0
    if ask.first > max(total, 1):
        raise NoSuchLines(f"the answer has {total} entries, and --lines starts at "
                          f"{ask.first}")
    i = bisect_left(numbers, ask.first)
    end = len(rows) if ask.last is None else bisect_right(numbers, ask.last)
    stop = _in_order(rows, i, end) if lined else end

    def build(j, room=None):
        last = numbers[j - 1] if j > i else ask.first - 1
        if ask.last is not None and j == end:
            last = max(last, min(ask.last, total))
        long = 0
        if room is not None and j < end and _fitting(rows, j, j + 1, room) == j:
            long = len(_encode(rows[j][2]))
        page = Page(ask.first, last, total, len(rows) - j, long)
        out, cut = _build(doc, [r[1] for r in rows[i:j]])
        lines = [command(a) for a in go_on(ask, page)]
        said = {"first": page.first, "last": page.last, "total": total,
                "left": page.left, "next": lines[-1] if lines else None}
        if long:
            said["long"] = {"line": rows[j][0], "characters": long, "command": lines[0]}
            if len(lines) == 1:
                said["next"] = None
        if cut:
            said["cut"] = cut
        out["page"] = said
        return out

    if ask.budget is None:
        return build(stop)
    base = len(_encode(_bare(doc)))
    if _fitting(rows, i, stop, ask.budget - base) == stop:
        out = build(stop)
        if len(_encode(out)) <= ask.budget:
            return out
    room = most = ask.budget - base - len(_encode(build(i)["page"]))
    while True:
        j = _fitting(rows, i, stop, room)
        if not lined:
            j = _whole_entries(rows, i, j, most)
        out = build(j, most)
        over = len(_encode(out)) - ask.budget
        if over <= 0 or j <= i:
            return out
        room -= over


# ------------------------------------------------------------------ the command line

def shell_word(value) -> str:
    """`value` as one word of a command line, quoted where a shell needs it. One that
    cannot be shown as it is could not be copied either, and is `'?'`."""
    import shlex
    from .fill import shown_path
    text = str(value)
    return shlex.quote(text) if shown_path(text) == text else "'?'"


def command_line(parser, args, file: str, ask: Ask) -> str:
    """The command line that asks what `args` asks, and of its answer the part `ask`, as
    a shell takes it. `parser` is the parser of the command, whose options say how each
    value of `args` is written, and `file` what the reader gave as the file."""
    given = {**vars(args), "libapp": file, "lines": ask.lines or None,
             "budget": ask.budget}
    names, options = [], []
    for a in parser._actions:
        value = given.get(a.dest)
        if value is None or value is False or value == a.default:
            continue
        values = value if isinstance(value, list) else [value]
        if not a.option_strings:
            names += values
            continue
        opt = a.option_strings[0]
        for v in values if a.nargs != 0 else ():
            # A value that starts with a dash would be read as an option by itself.
            joined = str(v).startswith("-")
            long = next((o for o in a.option_strings if o.startswith("--")), opt)
            options += [f"{long}={shell_word(v)}"] if joined else [opt, shell_word(v)]
        if a.nargs == 0:
            options.append(opt)
    words = [shell_word(v) for v in names]
    if any(str(v).startswith("-") for v in names):
        return " ".join(["jadart", args.command, *options, "--", *words])
    return " ".join(["jadart", args.command, *words, *options])
