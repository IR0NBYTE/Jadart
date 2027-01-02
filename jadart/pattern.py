"""What a reader types to look for something, and what has it.

A PATTERN is text: what has it in it as it was typed is found. Whoever is used to grep
types `login|sign.?in` first, which no text has in it, and "0 hits" would say that the
app has nothing of the kind. So where nothing has a pattern as typed, and it is spelled
like a regular expression, it is read as one, and the answer says so (#792).
"""
from __future__ import annotations

import re

#: What an answer says of a pattern that was not found as typed.
READ_AS = "regular expression"
_SPECIAL = re.compile(r"[\\|*+?^$\[({]|\.")


def expression(pattern: str, fold: bool = False):
    """`pattern` as a regular expression, or None: it has nothing of one in it, it is a
    broken one, or a text with nothing in it fits it, and so would every other."""
    if not _SPECIAL.search(pattern):
        return None
    try:
        rx = re.compile(pattern, re.IGNORECASE if fold else 0)
    except (re.error, OverflowError, RecursionError):
        return None
    return None if rx.search("") else rx


def having(rows, pattern: str, texts, fold: bool = False) -> tuple:
    """(the rows with `pattern` in one of their `texts(row)`, whether it had to be read
    as a regular expression for that). `fold` does not tell upper from lower case."""
    rows = list(rows)
    want = pattern.lower() if fold else pattern
    got = [r for r in rows
           if any(want in (t.lower() if fold else t) for t in texts(r))]
    if got:
        return got, False
    rx = expression(pattern, fold)
    if rx is not None:
        got = [r for r in rows if any(rx.search(t) for t in texts(r))]
    return got, bool(got)


def alternatives(text: str) -> list:
    """The texts of `login|auth`, or none where it is one text. This is as much of a
    pattern as `jadart mcp` reads: it looks through its answers in the process that
    talks to the client, and nothing bounds the time a regular expression takes."""
    parts = [part for part in text.split("|") if part.strip()]
    return parts if len(parts) > 1 else []


def in_another_case(rows, pattern: str, texts) -> int:
    """How many of `rows`, none of which has `pattern` in it, have it where upper and
    lower case are one: what a search that found nothing says."""
    return len(having(rows, pattern, texts, fold=True)[0])


__all__ = ["READ_AS", "alternatives", "expression", "having", "in_another_case"]
