"""The text of the canonical String cluster, and how a string or a name from the binary is
escaped for output (`printable`, `quoted`, `visible`).

A snapshot runs alloc for all clusters, then fill for all clusters in the same order.
Through Dart 3.12 the canonical String cluster is the first, so its characters open the
fill section and can be read without the rest of the fill. They are the interned
identifiers: class, method, field and type names, which an --obfuscate build lacks. From
3.13 other clusters come first and fillwalk.py reads the strings. On an
uncompressed-pointer target the characters are in the RO data image.

String fill grammar (app_snapshot.cc:7081-7134): per string, the `encoded` length varint
again (encoded>>1 = code-unit length, encoded&1 = is-two-byte), then the raw code units:
one Latin-1 byte per unit for OneByteString, two little-endian bytes per unit for
TwoByteString. The hash is computed, not stored.
"""
from __future__ import annotations

import re
import unicodedata

from . import cids as C
from .stream import ReadStream
from .clusters import Cluster


def read_string_cluster_fill(st: ReadStream, cluster: Cluster) -> list[str]:
    """Read one String cluster's fill body. `st` must be positioned at the start of
    this cluster's fill section. Returns the recovered strings in ref-id order."""
    if cluster.name != "StringCid":
        raise ValueError(f"not a String cluster: {cluster.name}")
    out: list[str] = []
    for _ in range(cluster.count):
        enc = st.read_unsigned()
        length, two_byte = enc >> 1, (enc & 1)
        if two_byte:
            raw = st.read_bytes(length * 2)
            out.append(raw.decode("utf-16-le", "surrogatepass"))
        else:
            raw = st.read_bytes(length)
            out.append(raw.decode("latin-1"))
    return out


def recover_canonical_strings(st: ReadStream, clusters: list[Cluster],
                              epoch=None, arch=None) -> list[str]:
    """The text of the first (canonical) String cluster, after a completed alloc walk
    (`st` at the fill-section start). Returns [] if the first cluster is not String.

    On an uncompressed-pointer target that cluster is still named StringCid but is read
    through RODataDeserializationCluster: its ReadFill is empty and the characters are
    in the data image. So the pattern has to be checked as well as the name, or the
    stream reader takes bytes that belong to the next cluster."""
    from .clusters import RODATA
    if not clusters or clusters[0].name != "StringCid":
        return []
    if clusters[0].pattern == RODATA:
        if epoch is None:
            return []
        from .fillwalk import _rodata_strings
        out: dict = {}
        _rodata_strings(st.data, clusters[0], out, epoch.cid_table, arch, epoch=epoch)
        return [out[k] for k in sorted(out)]
    return read_string_cluster_fill(st, clusters[0])


def printable(s: str) -> str:
    """One recovered string, safe to put on a line of output.

    Dart string literals are arbitrary text, with newlines, tabs, NULs and lone surrogates
    from UTF-16 pairs. Escaping keeps one string on one line and keeps the output text:
    grep silently skips a file it takes for binary.

    It escapes what `_hides` names: every control character, C1 included, every format
    character such as a bidi override or a zero width space, separators other than the
    space, and the blank-rendering letters in `_BLANKS` (#78). An emoji built with U+200D
    or U+FE0F shows those as escapes too. Newline, carriage return, tab and backslash get
    their two-character escapes. Any other character is written as a backslash and x with
    two hex digits below 0x100, u with four, and U with eight past the BMP, where a u
    escape would read ambiguously.
    """
    if s.isprintable() and "\\" not in s and not _ODD.search(s):
        return s
    out = []
    for ch in s:
        if ch == "\\":
            out.append("\\\\")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif _hides(ch):
            o = ord(ch)
            out.append(f"\\x{o:02x}" if o < 256 else
                       f"\\u{o:04x}" if o <= 0xFFFF else f"\\U{o:08x}")
        else:
            out.append(ch)
    return "".join(out)


def quoted(s: str, limit: int = 0) -> str:
    """One recovered string as a literal between double quotes: printable(), with each
    double quote written after a backslash so that a quote in the string cannot end the
    literal early. Printed raw, a string holding `a" ; isAdmin = true; x = "b` reads as
    code the binary does not hold (#83).

    With a `limit`, a longer body is cut to at most `limit - 3` characters and `...`.
    The cut is at the end of an escape, never inside one, so it cannot leave a
    backslash that takes the closing quote or half of a hex escape. Only the first
    `limit + 1` characters are read: an escape is never shorter than its character, so
    past them the body is long already. A crafted pool can name one long string from
    every slot, so escaping all of it each time would be too slow (#91)."""
    body = printable(s[:limit + 1] if limit else s).replace('"', '\\"')
    if not limit or len(body) <= limit:
        return f'"{body}"'
    out, n = [], 0
    for ch in s:
        piece = printable(ch).replace('"', '\\"')
        if n + len(piece) > limit - 3:
            break
        out.append(piece)
        n += len(piece)
    return '"' + "".join(out) + '..."'


#: Code points that are not in a C* or Z* category but still render as nothing, so a name
#: carrying them looks like a different name. Unicode calls most of these
#: Default_Ignorable_Code_Point; HANGUL FILLER and HALFWIDTH HANGUL FILLER are letters by
#: category, and BRAILLE PATTERN BLANK is a symbol, which is exactly why they get through
#: a category test. The variation selectors and the Mongolian range are here for the same
#: reason. A combining solidus is not blank but stacks onto its neighbour, so it goes too.
_BLANKS = frozenset(
    "\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u3164\u2800\ufeff\uffa0\u0338"
    + "".join(chr(c) for c in range(0x180B, 0x180F))
    + "".join(chr(c) for c in range(0x200B, 0x2010))
    + "".join(chr(c) for c in range(0x2060, 0x2070))
    + "".join(chr(c) for c in range(0xFE00, 0xFE10))
    + "".join(chr(c) for c in range(0xFFF0, 0xFFF9))
)
#: Longest name printed whole, counted as printed. Real names reach 165 characters, a
#: mixin application class (`__ConstMap&_HashVMImmutableBase&MapMixin&...`), and more
#: mixins make longer ones. A limit is needed because one string can name any number of
#: slots, calls and members, each of which prints it (#94).
NAME_CUT = 200
#: The mark visible() ends a cut name with. Its backslash starts no escape, so the run of
#: backslashes it ends is odd: escaped ones, in pairs, and then its own.
_CUT = re.compile(r"(?<!\\)((?:\\\\)*)\\\.\.\. \(\d+ chars\)\Z")
#: What visible() escapes that str.isprintable() lets through.
_ODD = re.compile("[" + re.escape("".join(sorted(_BLANKS))) + "]")
#: A `^` in a name that is not the operator of that name, `^`, `int.^`, `_Smi#^`,
#: `dyn:^`. A name a reader gave ends in `^` where it is printed (notes.MARK), so none
#: of the binary's may.
_CARET = re.compile(r"(?<=[^.#:|&])\^|\^(?=[^.#:|&@])")


def _hides(ch: str) -> bool:
    """Whether `ch` renders as nothing or changes how its neighbours render: a control or
    format character, a surrogate, an unassigned or private code point, a line or
    paragraph separator, a space other than U+0020, or one of `_BLANKS`. What
    isprintable() refuses, plus `_BLANKS`."""
    cat = unicodedata.category(ch)
    return (cat[0] == "C" or cat in ("Zl", "Zp") or (cat == "Zs" and ch != " ")
            or ch in _BLANKS)


def shown_path(path) -> str:
    """A path the user gave, as a message or a file shows it: a character that would
    break the line, or hide or reorder text, is written as \\uXXXX (`visible`). A name
    on disk can hold a newline or an escape code. A backslash stays one, so that a
    Windows path reads as it was typed, and escaping twice changes nothing."""
    return visible(str(path), backslash=False)


def visible(text: str, backslash: bool = True, limit: int = 0) -> str:
    """`text` with every character that renders as nothing, or changes how its neighbours
    render (`_hides`), written as a backslash escape, `u` and four hex digits or `U` and
    eight. A name holding U+202E shows reversed in a disassembler, and one padded with
    U+3164 looks like a shorter name, so either can pass for another one.

    Names from the binary reach output through this, and string literals through
    printable(), which escapes the same characters but spells some of them shorter, a
    newline as `n` and a low code point as `x` and two digits (#74). A backslash is
    escaped too, so the result reads back unambiguously, unless `backslash` is False, for
    text that may already be the output of this function.

    With a `limit`, text longer than that once escaped is cut, at the end of an escape, to
    at most `limit` characters, and a backslash with `... (N chars)` follows, N its length
    as written. With `backslash`, every other backslash in the result starts a `u` or `U`
    escape or a doubled backslash, so no name can spell the marker. Only the first `limit
    + 1` characters are read. A name is printed with NAME_CUT wherever it is named (#94),
    so what comes with a limit is a name, and a `^` in it is escaped as well where it is
    not the operator (`_CARET`). No Dart identifier holds one.

    isprintable() refuses exactly categories C* and Z* but the space, so a name that
    needs no escape is returned after that test, a regex search and a look for a
    backslash."""
    if limit:
        start = text[:limit + 1]
        if "^" in start and _CARET.search(start):
            odd = {m.start() for m in _CARET.finditer(start)}
            pieces = ["\\u005e" if i in odd else visible(ch, backslash)
                      for i, ch in enumerate(start)]
            head = "".join(pieces)
        else:
            pieces, head = None, visible(start, backslash)
        if len(head) <= limit:
            return head
        if len(head) == len(start):          # longer than the limit, and no escapes
            return head[:limit] + f"\\... ({len(text)} chars)"
        out, n = [], 0
        for piece in pieces or (visible(ch, backslash) for ch in start):
            if n + len(piece) > limit:
                break
            out.append(piece)
            n += len(piece)
        return "".join(out) + f"\\... ({len(text)} chars)"
    if text.isprintable() and not _ODD.search(text) and not (backslash and "\\" in text):
        return text
    out = []
    for ch in text:
        if _hides(ch) or (backslash and ch == "\\"):
            out.append("\\\\" if ch == "\\" else
                       f"\\u{ord(ch):04x}" if ord(ch) <= 0xFFFF else f"\\U{ord(ch):08x}")
        else:
            out.append(ch)
    return "".join(out)


def uncut(text: str) -> str:
    """`text`, as visible() prints a name, without the mark of a cut if it has one.
    Used where a file is named after a long library url (#94). A name that spells the
    mark has its backslash escaped, so it is left as it is."""
    return _CUT.sub(r"\1", text, count=1)
