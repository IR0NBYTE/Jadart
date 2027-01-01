"""`lift --outline`: what a long function does, without its arithmetic.

A body of 2,000 lines is mostly moves: a value copied to a temporary, a field stored, a
width conversion, a closing brace. What a reader looks for first is in the other lines:
the conditions, the loops, the calls with their arguments, the strings, the returns and
the jumps. `outline` keeps those, each under its line number in what `lift` prints for
the same name, so that `lift --lines A:B` shows the part that matters whole.

It must not lie by leaving out, so the rule names what is dropped and keeps everything
else: a line that is only a closing brace, a declaration, or an assignment that calls
nothing, chooses nothing and names nothing. What it may hold are temporaries, arguments,
registers, slots, numbers and members of those. Any other word keeps it: a string, a
constant object, a static field, for `Axis.horizontal` says as much as "OK", and `await`.
A line of a shape this does not know stays too. Every run of dropped lines shows as its
count, in the place where the lines were.
"""
from __future__ import annotations

import re

from . import budget

#: A double-quoted literal as tier 3 prints one (fill.quoted): a quote inside it is
#: written after a backslash, so a literal ends at the first quote with none before it.
_LITERAL = re.compile(r'"(?:[^"\\]|\\.)*"')

#: A width conversion as the lifter spells one, `.toSigned(32)`: arithmetic, though it
#: reads as a call (expr.py, `_sext` and `_U32`).
_WIDTH = re.compile(r"\.to(?:Signed|Unsigned)\(\d+\)")

#: Something called: a name, an index or a type argument list with `(` right after it, or
#: a member whose name is no word: `Offset#+(a, b)`, `t1.==(t2)`, `_Double#unary-(t3)`,
#: `Vectors|+(a, b)` of an extension, `t1.dyn:+(t2)`, and `State.(t0)`, a constructor
#: without a name. A name has its mark after it, `validate^(a1)` where a reader gave it
#: and `Offset~(a1)` where a reference build did. `if (`, `while (` and a bracketed
#: operand have a space or an operator before it, as the `~(` and the `^ (` of a sum do.
_CALL = re.compile(r"[\w$@>\]][\^~]?\(|[#.|:](?:unary)?[^\w\s(]*\(")

#: A word that is no member of what is before it, and the words of a move or a sum: `t1`,
#: `a2`, `x3`, `xmm0`, `rax`, `FP`, `pool_0x58`, `field_0x8`, `d0_unknown`.
_WORD = re.compile(r"(?<![\w$.@])[A-Za-z_$][\w$]*")
_PLAIN = re.compile(r"(?:[a-z]{1,3}\d+(?:_unknown)?|[re][a-z]{2}|(?:pool|field\d*)_0x"
                    r"[0-9a-f]+|FP|SP|PP|THR|NULL|null|true|false|this|var|double)\Z")

#: `var t3;`
_DECLARED = re.compile(r"var [\w$@~]+;\Z")

#: An assignment: something, an assignment operator between two spaces, something, `;`.
#: A comparison has no space right after its first `=` or none of these before its
#: last, so `a == b`, `a <= b` and `a != b` are not one.
_ASSIGNED = re.compile(r"(?:var )?\S.*? (?:[-+*/%&|^~]|<<|>>>?)?= .*;\Z")

#: What a statement that is not an assignment starts with.
_KEYWORD = re.compile(r"(?:return|throw|rethrow|goto|break|continue|if|while|do|for|"
                      r"switch|case|default|try|else|await|yield|assert)\b")


def dropped(line: str) -> bool:
    """Whether the outline leaves `line` out: a closing brace alone, a declaration, or
    an assignment that only moves or computes a value and has no comment after it."""
    s = line.strip()
    if s == "}":
        return True
    if any(m.group(0) != '""' for m in _LITERAL.finditer(s)):
        return False            # a string, the empty one aside: `x = "";` says little
    plain = _LITERAL.sub('""', s)
    if "//" in plain or _KEYWORD.match(plain) or '"' in plain.replace('""', ""):
        return False
    if _DECLARED.match(plain):
        return True
    if not _ASSIGNED.match(plain):
        return False
    return (" ? " not in plain and not _CALL.search(_WIDTH.sub("", plain))
            and all(map(_PLAIN.match, _WORD.findall(plain))))


def outline(lines, first: int = 1) -> list:
    """The rows of an outline of `lines`, whose first line has the number `first`:
    (number, line) for a line that is kept and (None, count) for a run of dropped
    lines, in order. The numbers and the counts together cover every line once."""
    rows, run = [], 0
    for n, line in enumerate(lines, first):
        if dropped(line):
            run += 1
            continue
        if run:
            rows.append((None, run))
            run = 0
        rows.append((n, line))
    if run:
        rows.append((None, run))
    return rows


def kept(rows) -> int:
    """How many lines the rows of an outline show."""
    return sum(1 for n, _x in rows if n is not None)


def render(rows, width: int = 0) -> list:
    """The rows of an outline as text: each kept line after its number, and `... N
    lines` where lines were dropped. `width` is how wide the number column is, at least
    as wide as the largest number."""
    last = max((n for n, _x in rows if n is not None), default=0)
    width = max(width, len(str(last)), 3)
    out = []
    for n, x in rows:
        if n is None:
            out.append(f"{'':>{width}}  ... {x} line{'' if x == 1 else 's'}")
        else:
            out.append(f"{n:>{width}}  {x}".rstrip())
    return out


def as_entries(rows, first: int = 1) -> list:
    """The rows of an outline for a `-j` document: {"line", "text"} for a line that is
    kept, and {"line", "skipped"} for a run of dropped lines, whose first line has that
    number. `first` is the number of the first line of what was outlined."""
    out, at = [], first
    for n, x in rows:
        out.append({"line": at, "skipped": x} if n is None
                   else {"line": n, "text": x.strip()})
        at += x if n is None else 1
    return out


def _split(lines: list, first: int, last) -> list:
    """The rows of an outline of `lines`, with no run of dropped lines over the borders
    of the part from the line `first` to the line `last`, None for the end."""
    a = min(first - 1, len(lines))
    b = len(lines) if last is None else max(a, min(last, len(lines)))
    return (outline(lines[:a], 1) + outline(lines[a:b], a + 1)
            + outline(lines[b:], b + 1))


def outline_text(lines: list, first: int = 1, last: int | None = None) -> list:
    """What `budget.cut_text` cuts for `--outline`: (the number of the last line it
    stands for, its text) for each row of the outline of an answer."""
    rows = _split([budget.COLOUR.sub("", ln) for ln in lines], first, last)
    out, at = [], 0
    for (n, x), text in zip(rows, render(rows, len(str(len(lines))))):
        at += x if n is None else 1
        out.append((at, text))
    return out


def outline_document(doc: dict, first: int = 1, last: int | None = None) -> dict:
    """A document of `lift` or `decompile` with `outline` in the place of each `body`, or
    of the `lines` of a class, its rows as `as_entries` gives them."""
    def of(lines, start):
        return as_entries(_split([""] * (start - 1) + list(lines), first, last), 1)

    out = {}
    for k, v in doc.items():
        if k == "lines":
            out["outline"] = of(v, 1)
        elif k == "functions":
            out[k] = [{("outline" if j == "body" else j):
                       [e for e in of(x, f["line"]) if e["line"] >= f["line"]]
                       if j == "body" else x for j, x in f.items()} for f in v]
        else:
            out[k] = v
    return out
