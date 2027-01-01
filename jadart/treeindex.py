"""`export --index`: index.txt, one line for each function an export prints.

A tree of 100 MB is searched, not read. A search over it answers with lines of bodies,
and what function each is in, who calls that and what else it does takes more searches.
Here each function is one line with those answers, and with the file and the line where
its body starts.

Nothing here is found out anew. Where a function is in the tree is what the writer of the
tree counted, the callers and callees are the ones `functions` counts, the behaviours are
those `behavior` lists the function under, and the strings are in the lines of its body.
The functions that may call it through the dispatch table are counted as `context` does:
those with a call at an offset where `selectors` lists the function.
"""
from __future__ import annotations

import re

#: The first line of the file, which says what the columns are and that jadart wrote it.
HEAD = ("# jadart index: address, file:line, lines, function, bytes, callers, may call "
        "it (dispatch table), callees, behaviour, strings")

#: The columns between tabs. A row is grepped, and what grep prints is a whole line, so
#: the strings of a function take at most so many characters, and each of them so many.
#: What is left out is counted (`+3`).
_ROOM, _STRING_CUT = 240, 80

_LITERAL = re.compile(r'"(?:[^"\\]|\\.)*"')
#: What begins a line that a reader wrote (notes.SAID).
_SAID = "//^ "


def strings_in(lines) -> tuple:
    """(the string literals in the lines of a body, once each in their order, as many as
    a row has room for, and how many more there are). A word in quotes in a line that a
    reader wrote is no string of the binary."""
    found = dict.fromkeys(s for ln in lines if '"' in ln
                          and not ln.lstrip().startswith(_SAID)
                          for s in _LITERAL.findall(ln))
    found.pop('""', None)
    out, room = [], _ROOM
    for s in map(_short, found):
        room -= len(s) + 1
        if room < 0:
            break
        out.append(s)
    return out, len(found) - len(out)


def _short(literal: str) -> str:
    """A literal whole, or its first characters and `..."`, cut at no escape."""
    if len(literal) <= _STRING_CUT:
        return literal
    head = literal[:_STRING_CUT - 4]
    return head[:len(head.rstrip("\\"))] + '..."'


def is_index(path: str) -> bool:
    """Whether the file at `path` is an index of an export, by its first words. A user
    may keep an index.txt of another kind beside a tree."""
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.readline(len(HEAD) + 2).startswith(HEAD[:14])
    except OSError:
        return False


def _namer(fr):
    """A function from a function ref to its name as `functions` prints one, with its
    class, and for a closure with the functions it is written in. A tear-off has the name
    of its method, so it says what it is."""
    from .behavior import qualified
    from .callgraph import owner_class
    from .program import _KIND_INDEX
    classes = {ref: fr.names.get(nr, "") for ref, nr, _cid, _s in fr.classes}
    known = {ref: (fr.names.get(nr, ""), ow, kt & 0x1F) for ref, nr, ow, kt in
             fr.functions}
    tear_off = _KIND_INDEX["ImplicitClosureFunction"]

    def name(ref) -> str:
        if ref not in known or not known[ref][0]:
            return ""
        nm, ow, kind = known[ref]
        out, seen = qualified(classes.get(owner_class(fr, ow), ""), nm), {ref}
        if kind == tear_off:
            return out + " (tear-off)"
        while True:
            ref = fr.closure_parent.get(fr.func_data.get(ref))
            if ref not in known or ref in seen or not known[ref][0]:
                return out
            seen.add(ref)
            out += f" in {known[ref][0]}"
    return name


def behaviours(image, fr, rows) -> dict:
    """pc -> the ids of the categories `behavior` lists the function there under, as one
    that calls or refers to code of the category. `rows` are function_table's. A call
    through the dispatch table may land elsewhere and is not counted."""
    from .behavior import load, report
    from .callgraph import call_sites, range_classes
    from .disasm import va_of
    doc = report(rows, range_classes(image, fr), lambda pcs: call_sites(image, fr, pcs),
                 load(), lambda pc: va_of(image, pc))
    out: dict = {}
    for cat in doc["categories"]:
        for call in cat["calls"]:
            for c in call["callers"]:
                if c["kind"] != "virtual":
                    out.setdefault(c["pc_offset"], {})[cat["id"]] = None
    return {pc: list(ids) for pc, ids in out.items()}


def _may_call(image, fr, hdr) -> dict | None:
    """pc -> how many functions have a call through the dispatch table that may land
    there, or None for an image of which no graph has those calls (x86_64)."""
    from .callgraph import callers_by_immediate
    from .disasm import require_decoder
    from .dispatch import offsets_of
    if require_decoder(image) != "arm64":
        return None
    every = callers_by_immediate(image, fr)
    return {pc: len(set().union(*(every.get(imm, ()) for imm in imms)))
            for pc, imms in offsets_of(image, fr, hdr).items()}


def gather(image, fr, hdr, placed, sigs=None, given=None) -> list:
    """The index as plain dicts, one for each function of `placed`, in its order: what
    export.export printed, as (file, line, lines, function ref, name, CodeRange or None,
    note, strings, how many more strings). `given` is what a reader gave the binary
    (notes.Given): a name of theirs stands before the one the binary has.

    The counts are None where there is no code to count for, or no call graph."""
    from .callgraph import function_table
    from .disasm import addr_label
    table, error, _notes = function_table(image, fr, hdr, sigs=sigs)
    by_pc = {} if error else {f.pc_offset: f for f in table}
    does = {} if error else behaviours(image, fr, table)
    may = None if error else _may_call(image, fr, hdr)
    name = _namer(fr)
    out = []
    for file, line, lines, ref, shown, cr, note, strings, more in placed:
        f = by_pc.get(cr.pc_offset) if cr is not None else None
        called = name(ref) or shown + (f" ({note})" if note else "")
        if given and cr is not None:
            called = given.label(cr.pc_offset, called)
        out.append({
            "address": addr_label(image, cr.pc_offset) if cr is not None else None,
            "file": file, "line": line, "lines": lines, "name": called,
            "size": cr.size if cr is not None else 0,
            "callers": f and f.callers, "callees": f and f.callees,
            "virtual_callers": None if may is None or cr is None
            else may.get(cr.pc_offset, 0),
            "behavior": does.get(cr.pc_offset, []) if cr is not None else [],
            "strings": strings, "more_strings": more})
    return out


def text(rows) -> list:
    """The lines of index.txt for the rows `gather` returned. `-` is for what a function
    does not have, and `?` for what could not be counted."""
    out = [HEAD]
    for r in rows:
        code = r["address"] is not None
        counts = [("?" if r[k] is None else str(r[k])) if code else "-"
                  for k in ("callers", "virtual_callers", "callees")]
        said = " ".join(r["strings"]) + (f" +{r['more_strings']}" if r["more_strings"]
                                         else "")
        out.append("\t".join([
            r["address"] or "-", f"{r['file']}:{r['line']}", str(r["lines"]), r["name"],
            str(r["size"]) if code else "no code", *counts,
            ",".join(r["behavior"]) or "-", said.strip() or "-"]))
    return out
