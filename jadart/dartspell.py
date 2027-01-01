"""The `--dart` print mode: the printed text, respelled so that the Dart parser takes it.

Tier 3 prints pseudo-Dart, and a few of its spellings are not Dart: `f(...)` for an
argument list that was not recovered, `name@123` for a private name, `a u< b` for an
unsigned compare, `get:x` and `==` for callees, `goto L;`, a label before `}`, an
instruction the lifter does not model printed as its own line, `?` for a value that was
not recovered, `const C{f: v}` for a constant object. `spell` rewrites those, token by
token, and `unspell` turns the result back into the text it was given, character for
character. Nothing is lifted twice: the default text stays the one source, and whatever
parses it (a scorer, a diff of two exports) reads a `--dart` file through `unspell`.

What the text means does not change. Every unknown stays a word a reader can count:
`unknown`, `unknownArgs`, `asm("...")`. What a constant holds and the printer cut for
length, `const C{...}`, is `more`: the binary knows it, so it is not counted as an
unknown. A jump is `goto(#L_0x248);`, which Dart reads as a call that never returns, since
Dart has no jump. One that Dart has a statement for is printed as that already, `break
L_0x248;` out of the statement that carries the label, and is left as it is. The result
parses as Dart but is not a program: names are not resolved, and `dart analyze` still
reports them.

A name the parser would refuse becomes an identifier, by a code that reads back without a
table of the names seen:

    $1234        @1234, the key of a private name     _list@4220832  ->  _list$4220832
    $_           :                                    get:iterator   ->  get$_iterator
    $$           $                                    a$b            ->  a$$b
    $word$       what `_CODES` lists for the word     ==             ->  $eq$
                 `&f`, the function of a closure      &lerp          ->  $and$lerp
    $given$      ^, the mark after a name a reader gave    checkPin^  ->  checkPin$given$
    $sig$        ~, the mark after a name `--sigs` inferred  padLeft~  ->  padLeft$sig$
    $x2c$        any other character, by code point
    $n$          nothing: it keeps a name of the binary apart from a word of this mode
                 (`unknown$n$`), or from a number (`$n$0abc`)
"""
import re

#: The words this mode adds. A name of the binary spelled like one gets `$n$`.
HELPERS = ("goto", "ult", "ule", "ugt", "uge", "asm", "unknown", "unknownArgs",
           "constList", "more", "verbatim")
_UNSIGNED = {"u<": "ult", "u<=": "ule", "u>": "ugt", "u>=": "uge"}
_SIGNED = {v: k for k, v in _UNSIGNED.items()}

#: What every file of a `--dart` export begins with, after its own comment lines.
PREAMBLE = (
    "// Printed with --dart: spelled to parse as Dart, and not a program. The words",
    "// below spell what Dart cannot say; `jadart.dartspell.unspell` gives the default",
    "// text back. `_list$4220832` is the name `_list@4220832`, `get$_x` is `get:x`.",
    "Never goto(Object target) => throw target;  // a jump, to #label or an address",
    "bool ult(a, b) => throw 0;                  // a u< b, the unsigned compare",
    "bool ule(a, b) => throw 0;                  // a u<= b",
    "bool ugt(a, b) => throw 0;                  // a u> b",
    "bool uge(a, b) => throw 0;                  // a u>= b",
    "dynamic asm(String line) => null;           // an instruction not modelled",
    "dynamic unknown;                            // a value not recovered",
    "dynamic unknownArgs;                        // an argument list not recovered",
    "dynamic constList(int n, a, [b]) => null;   // const[n]{...}: n constants",
    "const more = [];                            // what a constant holds, not printed",
    "dynamic verbatim(String line) => null;      // a line with no spelling, as printed",
)

#: Words Dart reserves, and `await`, which it reserves in a body printed `async`. A
#: name of the binary spelled like one gets `$n$`.
_RESERVED = frozenset(
    "assert await break case catch class const continue default do else enum extends "
    "false final finally for if in is new null rethrow return super switch this throw "
    "true try var void while with".split())
#: The reserved words that mean the same in the printed text as in Dart. One is a name
#: only where no value can stand: a member, a class, a callee.
_LITERALS = frozenset(("this", "null", "true", "false"))

_CODES = {
    "<anonymous closure>": "anonymous_closure",
    "[]=": "indexset", "[]": "index", "==": "eq", "<=": "le", ">=": "ge", "<<": "shl",
    ">>>": "ushr", ">>": "shr", "~/": "tdiv", "+": "add", "-": "sub", "*": "mul",
    "/": "div", "%": "mod", "<": "lt", ">": "gt", "&": "and", "|": "or", "^": "xor",
    "~": "not", "!": "bang", "#": "h", " ": "sp", ".": "dot", "@": "at", "=": "set",
    ",": "comma", "?": "q",
}
#: The mark that ends a name which was not read out of the binary: one a reader gave
#: (notes.MARK) and one inferred from a reference build (signatures.MARK). A mark stands
#: after a letter at the end of a name, or of the class before `#`, and has a word of
#: its own: the operator's (`xor`, `not`) would read as part of what the binary says.
_MARKS = {"^": "given", "~": "sig"}
_WORDS = {v: k for k, v in _CODES.items()}
_WORDS.update((v, k) for k, v in _MARKS.items())
_LONGEST = sorted(_CODES, key=len, reverse=True)
_PLAIN = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")
_IDENT = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*\Z")


def encode(name: str) -> str:
    """`name` as one Dart identifier. `decode` reads it back, whatever the name."""
    out, i, n = [], 0, len(name)
    while i < n:
        ch = name[i]
        if ch in _PLAIN:
            out.append(ch)
        elif ch == "$":
            out.append("$$")
        elif ch == "@" and i + 1 < n and name[i + 1] in "0123456789":
            out.append("$")
        elif ch == ":":
            out.append("$_")
        elif (ch in _MARKS and i and name[i - 1] in _PLAIN
              and name[i + 1:i + 2] in ("", "#", ".", "@")):
            out.append(f"${_MARKS[ch]}$")
        else:
            for key in _LONGEST:
                if name.startswith(key, i):
                    out.append(f"${_CODES[key]}$")
                    i += len(key) - 1
                    break
            else:
                out.append(f"$x{ord(ch):x}$")
        i += 1
    text = "".join(out)
    if not text or text[0] in "0123456789" or text in HELPERS or text in _RESERVED:
        # Before the name where it would begin with a digit, after it otherwise, so
        # that a reader still sees the name first.
        text = "$n$" + text if text[:1].isdigit() or not text else text + "$n$"
    return text


def decode(ident: str) -> str:
    """The name `encode` made `ident` from. An identifier it did not make, one whose
    `$` begins no code, comes back as it is."""
    out, i, n = [], 0, len(ident)
    while i < n:
        ch = ident[i]
        if ch != "$":
            out.append(ch)
            i += 1
            continue
        nxt = ident[i + 1:i + 2]
        if nxt == "$":
            out.append("$")
            i += 2
        elif nxt and nxt in "0123456789":
            out.append("@")
            i += 1
        elif nxt == "_":
            out.append(":")
            i += 2
        else:
            end = ident.find("$", i + 1)
            word = ident[i + 1:end] if end > 0 else ""
            if word == "n":
                pass
            elif word in _WORDS:
                out.append(_WORDS[word])
            elif re.fullmatch(r"x[0-9a-f]+", word) and int(word[1:], 16) < 0x110000:
                out.append(chr(int(word[1:], 16)))
            else:
                return ident
            i = end + 1
    return "".join(out)


# ---- tokens ---------------------------------------------------------------------------

_OPS = (">>>=", "<<=", ">>=", ">>>", "...", "[]=", "&&", "||", "==", "!=", "<=", ">=",
        "<<", ">>", "~/", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "??", "=>",
        "++", "--", "[]")
#: What fill.printable writes for a character of a name that would not show: `\\u202e`.
_ESC = r"\\(?:x[0-9a-f]{2}|u[0-9a-f]{4}|U[0-9a-f]{8}|[\\nrt])"
_NAME_HEAD = rf"[^\W\d]|[$#]|[^\x00-\x7f]|{_ESC}"
_NAME_CHAR = rf"(?:[\w$]|[^\x00-\x7f]|{_ESC})"
#: The mark after a name (`_MARKS`), which is part of the name. An operator is printed
#: with a space on both sides and a prefix `~` after one, so neither follows a letter.
_NAME_MARK = r"(?:(?<=[A-Za-z0-9_])[\^~](?![\w$=/^~]))?"
#: One token of the default text. A name takes its `@key`, and the `:`, `#`, `|` and `&`
#: that join its parts with no space: `get:iterator`, `_State&TickerProviderStateMixin`,
#: and `Class#name`, the callee that is an instance function (`_Double#unary-`).
#: The operators of an expression are printed with a space on both sides, so they are not
#: taken. A name also takes any character past ASCII and any escape, since no operator is
#: spelled with one.
_TOKEN = re.compile(
    r"(?P<ws>[ \t]+)"
    r'|(?P<str>"(?:[^"\\]|\\.)*")'
    r"|(?P<angle><[^\W\d][\w$]*(?: [\w$]+)*>)"
    r"|(?P<num>0[xX][0-9a-fA-F]+|\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)"
    r"|(?P<uop>u[<>]=?(?= ))"
    rf"|(?P<name>unary-(?=\()|(?:{_NAME_HEAD}){_NAME_CHAR}*{_NAME_MARK}"
    rf"(?:@\d+|[:#|&@](?=[\w$#]){_NAME_CHAR}*{_NAME_MARK}"
    r"|[:|#](?:\[\]=?|[-+*/%<>=~&|^]+)(?=[(@])|(?<=#unary)-(?=\()"
    r"|\\\.\.\. \(\d+ chars\))*)"
    r"|(?P<op>" + "|".join(re.escape(o) for o in _OPS) + r"|.)", re.S)
#: A token of the respelled text: Dart's own.
_DART = re.compile(
    r"(?P<ws>[ \t]+)"
    r'|(?P<str>"(?:[^"\\]|\\.)*")'
    r"|(?P<num>0[xX][0-9a-fA-F]+|\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)"
    r"|(?P<name>[A-Za-z_$][A-Za-z0-9_$]*)"
    r"|(?P<op>" + "|".join(re.escape(o) for o in _OPS) + r"|.)", re.S)

#: The keywords the printer writes. Each is a keyword only in the shape the printer gives
#: it (`_keyword`). The printer writes no `is`, `as`, `in`, `do`, `for` or `case`, so
#: those letters are always a name of the binary, and an obfuscated build has such names.
_KEYWORDS = frozenset("return throw await var new const else if while break continue "
                      "rethrow".split())
#: The keywords that begin an operand. The others end the operand to their left.
_PREFIX = frozenset(("await", "new", "const"))
_NEW, _CONST = ["kw", "new"], ["kw", "const"]
_ASSIGNS = frozenset(("=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>=",
                      ">>>="))
#: `t8.$1`: a part of what a call returned. Dart reads it as the field of a record, which
#: is the same thing, so it is not respelled.
_PART = re.compile(r"\$\d+\Z")
#: An operator a function can be named after, so `[]=(a, b, c)` is a call.
_NAMED_OPS = frozenset(_CODES) - {"<anonymous closure>", " ", ".", "#", "@", ",", "?",
                                  "!", "="}
#: Where the operand of a compare ends, at the depth the compare is at.
_STOPS = frozenset((",", ";", "=", "==", "!=", "&&", "||", "?", ":", "??", "+=", "-=",
                    "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>=", ">>>=", "<", ">",
                    "<=", ">=", "=>"))
_OPEN, _CLOSE = "([{", ")]}"


def _tokens(code: str, rx=_TOKEN) -> list:
    """[kind, text] for each token of `code`."""
    return [[m.lastgroup, m.group()] for m in rx.finditer(code)]


def _split(line: str) -> tuple:
    """(code, the rest) of a line: the rest is the spaces before its `//` and the
    comment. A `//` inside a string literal begins no comment."""
    i, n = 0, len(line)
    while i < n:
        ch = line[i]
        if ch == '"':
            m = re.compile(r'"(?:[^"\\]|\\.)*"').match(line, i)
            i = m.end() if m else i + 1
        elif ch == "/" and line.startswith("//", i):
            code = line[:i].rstrip(" ")
            return code, line[len(code):]
        else:
            i += 1
    code = line.rstrip(" ")
    return code, line[len(code):]


def _string(tok: str) -> str:
    """A printed string literal as Dart reads the same characters: `$` would begin an
    interpolation, and Dart spells `\\U0001f600` as `\\u{01f600}`, six digits at most."""
    out, i = [], 0
    while i < len(tok):
        ch = tok[i]
        if ch == "\\" and i + 1 < len(tok):
            if tok[i + 1] == "U" and re.match(r"00[0-9a-fA-F]{6}", tok[i + 2:i + 10]):
                out.append("\\u{" + tok[i + 4:i + 10] + "}")
                i += 10
                continue
            out.append(tok[i:i + 2])
            i += 2
            continue
        out.append("\\$" if ch == "$" else ch)
        i += 1
    return "".join(out)


def _unstring(tok: str) -> str:
    out, i = [], 0
    while i < len(tok):
        ch = tok[i]
        if ch == "\\" and i + 1 < len(tok):
            m = re.match(r"u\{([0-9a-fA-F]{6})\}", tok[i + 1:i + 10])
            if m:
                out.append("\\U00" + m.group(1))
                i += 10
            elif tok[i + 1] == "$":
                out.append("$")
                i += 2
            else:
                out.append(tok[i:i + 2])
                i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _match(toks: list, i: int) -> int:
    """The index of the bracket that closes the one at `i`, or -1."""
    depth = 0
    for j in range(i, len(toks)):
        if toks[j][0] == "op":
            if toks[j][1] in _OPEN:
                depth += 1
            elif toks[j][1] in _CLOSE:
                depth -= 1
                if depth == 0:
                    return j
    return -1


def _comma(toks: list, i: int, end: int) -> int:
    """The first comma between the bracket at `i` and its close at `end`, at their
    depth, or -1."""
    depth = 0
    for j in range(i + 1, end):
        if toks[j][0] == "op":
            if toks[j][1] in _OPEN:
                depth += 1
            elif toks[j][1] in _CLOSE:
                depth -= 1
            elif toks[j][1] == "," and depth == 0:
                return j
    return -1


def _unsigned(toks: list) -> list:
    """`a u< b` as `ult(a, b)`.

    An operand runs to the nearest token that binds looser than a compare, at the depth
    of the compare, as in Dart. A keyword ends the left one (`return a u< b`).
    `_spell_code` has tagged which words are keywords: a name spelled like one,
    `t0.as(a1) u< t1`, is part of the operand."""
    while True:
        at = next((i for i, t in enumerate(toks) if t[0] == "uop"), -1)
        if at < 0:
            return toks
        lo, depth = at - 1, 0
        while lo >= 0:
            kind, text = toks[lo]
            if kind == "op" and text in _CLOSE:
                depth += 1
            elif kind == "op" and text in _OPEN:
                if depth == 0:
                    break
                depth -= 1
            elif depth == 0 and (kind == "op" and text in _STOPS or kind == "uop"
                                 or kind == "kw" and text not in _PREFIX):
                break
            lo -= 1
        hi, depth = at + 1, 0
        while hi < len(toks):
            kind, text = toks[hi]
            if kind == "op" and text in _OPEN:
                depth += 1
            elif kind == "op" and text in _CLOSE:
                if depth == 0:
                    break
                depth -= 1
            elif depth == 0 and (kind == "op" and text in _STOPS or kind == "uop"):
                break
            hi += 1
        left, right = toks[lo + 1:at], toks[at + 1:hi]
        lead = [t for t in left[:1] if t[0] == "ws"]
        tail = [t for t in right[-1:] if t[0] == "ws"]
        left, right = left[len(lead):], right[:len(right) - len(tail)]
        if not (left and right and left[-1] == ["ws", " "] and right[0] == ["ws", " "]):
            toks[at][0] = "op"                  # not the shape printed: left as it is
            continue
        toks[lo + 1:hi] = (lead + [["name", _UNSIGNED[toks[at][1]]], ["op", "("]]
                           + left[:-1] + [["op", ","]] + right + [["op", ")"]] + tail)


def _signed(toks: list) -> list:
    """`ult(a, b)` back to `a u< b`, the innermost first."""
    for i in range(len(toks) - 2, -1, -1):
        if (toks[i][0] == "name" and toks[i][1] in _SIGNED and toks[i + 1] == ["op", "("]
                and not (i and toks[i - 1] == ["op", "."])):
            end = _match(toks, i + 1)
            mid = _comma(toks, i + 1, end) if end > 0 else -1
            if mid > 0 and toks[mid + 1] == ["ws", " "]:
                op = ["uop", _SIGNED[toks[i][1]]]
                toks[i:end + 1] = toks[i + 2:mid] + [["ws", " "], op] + toks[mid + 1:end]
    return toks


def _elided(toks: list, i: int, end: int) -> list:
    """Where the constant in the brackets from `i` to `end` is cut: the index of each
    `...` at their depth. What is cut is known to the binary and only not printed, so
    it is not spelled as an unknown."""
    at, depth = [], 0
    for k in range(i + 1, end):
        if toks[k][0] == "op" and toks[k][1] in _OPEN:
            depth += 1
        elif toks[k][0] == "op" and toks[k][1] in _CLOSE:
            depth -= 1
        elif toks[k] == ["op", "..."] and depth == 0:
            at.append(k)
    return at


def _const_lists(toks: list) -> list:
    """`const[4]{a, b}` as `constList(4, [a, b])`, and `const[200] @0x60d8{a, ...}`, a
    list of the pool printed in part, as `constList(200, 0x60d8, [a, ...more])`."""
    i = 0
    while i + 4 < len(toks):
        if not (toks[i] == ["name", "const"] and toks[i + 1] == ["op", "["]
                and toks[i + 2][0] == "num" and toks[i + 3] == ["op", "]"]):
            i += 1
            continue
        j, where = i + 4, []
        if (toks[j:j + 2] == [["ws", " "], ["op", "@"]] and j + 2 < len(toks)
                and toks[j + 2][0] == "num"):
            where, j = [toks[j + 2], ["op", ","], ["ws", " "]], j + 3
        end = _match(toks, j) if j < len(toks) and toks[j] == ["op", "{"] else -1
        if end < 0:
            i += 1
            continue
        for k in _elided(toks, j, end):
            toks[k] = ["raw", "...more"]
        toks[end:end + 1] = [["op", "]"], ["op", ")"]]
        toks[i:j + 1] = [["raw", "constList"], ["op", "("], toks[i + 2], ["op", ","],
                         ["ws", " "], *where, ["op", "["]]
        i += 1
    return toks


def _unconst_lists(toks: list) -> list:
    for i in range(len(toks) - 6, -1, -1):
        if not (toks[i] == ["name", "constList"] and toks[i + 1] == ["op", "("]
                and toks[i + 2][0] == "num" and toks[i + 3] == ["op", ","]
                and toks[i + 4] == ["ws", " "]) or i and toks[i - 1] == ["op", "."]:
            continue
        j, where = i + 5, []
        if toks[j][0] == "num" and toks[j + 1:j + 3] == [["op", ","], ["ws", " "]]:
            where, j = [["ws", " "], ["op", "@"], toks[j]], j + 3
        if toks[j:j + 1] == [["op", "[]"]]:      # `constList(0, [])`: no constant in it
            toks[j:j + 1] = [["op", "["], ["op", "]"]]
        end = _match(toks, j) if j < len(toks) and toks[j] == ["op", "["] else -1
        if end < 0 or toks[end + 1:end + 2] != [["op", ")"]]:
            continue
        toks[end:end + 2] = [["op", "}"]]
        for k in range(end - 1, j, -1):
            if toks[k] == ["name", "more"] and toks[k - 1] == ["op", "..."]:
                del toks[k]
                toks[k - 1] = ["raw", "..."]
        toks[i:j + 1] = [["raw", "const"], ["op", "["], toks[i + 2], ["op", "]"], *where,
                         ["op", "{"]]
    return toks


def _begins(toks: list, j: int) -> bool:
    """Whether the token at `j` begins an operand. An operator does when no space
    follows it, `-x` and `==(a, b)`: the printer puts a space after a binary one."""
    if j >= len(toks):
        return False
    kind, text = toks[j]
    if kind != "op":
        return kind != "uop"
    if text in ("(", "[", "?", "..."):
        return True
    return (text not in (")", "]", "}", ",", ";", ":", ".")
            and j + 1 < len(toks) and toks[j + 1][0] != "ws")


def _keyword(toks: list, i: int, out: list, operand: bool) -> bool:
    """Whether the word at `i` is a keyword.

    It is one only in the shape the printer writes it in: `if (`, `} else {`, `break;`,
    `var t1`, `return x;`, `await x`, `new C(`. The same letters anywhere else are a
    name of the binary."""
    text = toks[i][1]
    nxt = toks[i + 1] if i + 1 < len(toks) else None
    then = toks[i + 2] if i + 2 < len(toks) else None
    spaced = nxt is not None and nxt[0] == "ws" and then is not None
    back = out[-2] if len(out) >= 2 and out[-1][0] == "ws" else None
    # Where a statement begins: at the start of the line, after `if (c)`, after `} else`.
    stmt = all(k == "ws" for k, _t in out) or back in (["op", ")"], ["kw", "else"])
    if text in ("if", "while"):
        return stmt and spaced and then == ["op", "("]
    if text == "else":
        return back == ["op", "}"] and spaced
    if text in ("break", "continue", "rethrow"):
        return stmt and nxt == ["op", ";"]
    if text == "var":
        return stmt and spaced and then[0] in ("name", "angle")
    if text in ("return", "throw"):
        return stmt and (nxt == ["op", ";"] or spaced and not (
            then[0] == "op" and then[1] in _ASSIGNS))
    if operand or not spaced:               # await, new, const: they begin an operand
        return False
    return _begins(toks, i + 2) if text == "await" else then[0] in ("name", "angle")


def _spell_code(code: str) -> str:
    """One line of code of a body, or the parameters of a header, respelled. A keyword
    is tagged `kw` for `_unsigned`, and every other word is a name."""
    toks = _const_lists(_tokens(code))
    out, operand = [], False                # operand: the last token ended an operand
    for i, (kind, text) in enumerate(toks):
        prev = out[-1] if out else None
        after = toks[i + 1] if i + 1 < len(toks) else None
        member = prev == ["op", "."]
        if kind == "ws":
            out.append([kind, text])
            continue
        if kind == "str":
            text = _string(text)
        elif kind == "angle":
            kind, text = "name", encode(text)
        elif kind == "elided":
            kind, text = "name", "more"
        elif kind == "name":
            if text in _KEYWORDS and not member and _keyword(toks, i, out, operand):
                out.append(["kw", text])
                operand = False
                continue
            # A literal word is a name too where no value can stand: a member, the class
            # after `new` or `const`, a callee.
            back = out[-2] if len(out) >= 2 and prev[0] == "ws" else None
            named = member or after == ["op", "("] or back in (_NEW, _CONST)
            operand = True
            if member and _PART.match(text):
                pass
            elif (not _IDENT.match(text) or "$" in text
                    or text in _RESERVED and (named or text not in _LITERALS)
                    # A member spelled like a word of this mode, `x.unknown`, is not one.
                    or text in HELPERS and not member):
                text = encode(text)
            out.append(["name", text])
            continue
        elif kind == "op":
            if text == "?" and not operand:
                out.append(["name", "unknown"])
                operand = True
                continue
            if text == "&" and not operand and after and after[0] in ("name", "angle"):
                out.append(["name", encode(text)])  # `&lerp`, a closure's function: one
                continue                            # identifier with the name after it
            if text == "...":
                out.append(["name", "unknownArgs"])
                operand = True
                continue
            if text == "(" and member:
                out.append(["name", "new"])         # `C.(a)`: the unnamed constructor
            elif text == "(" and _literal(out):
                out[-1][1] += "$n$"                 # `const C(a)` is not this mode's
            elif after == ["op", "("] and text in _NAMED_OPS and (
                    not operand or member) and (
                    text not in ("-", "~") or _call(toks, i + 1)):
                out.append(["name", encode(text)])
                operand = True
                continue
            elif text == "{" and _literal(out):
                end = _match(toks, i)
                if end > 0:
                    toks[end] = ["op", ")"]
                    text = "("
                    for k in _elided(toks, i, end):
                        toks[k] = ["elided", "..."]
            operand = text in (")", "]", "}")
            out.append([kind, text])
            continue
        operand = kind != "uop"                 # a string, a number, a word of this mode
        out.append([kind, text])
    return "".join(t for _k, t in _unsigned(out))


def _call(toks: list, i: int) -> bool:
    """Whether the brackets at `i` hold an argument list: more than one argument, or
    `...`. `-(a)` reads as a negation either way, so it stays one."""
    end = _match(toks, i)
    inside = [t for t in toks[i + 1:end] if t[0] != "ws"]
    return end > 0 and (_comma(toks, i, end) > 0 or inside == [["op", "..."]])


def _literal(out: list) -> bool:
    """Whether the `{` about to be written opens a constant object: `const C{`."""
    return (len(out) >= 3 and out[-1][0] == "name" and out[-2][0] == "ws"
            and out[-3] == _CONST)


def _kept(name: str) -> bool:
    """Whether `name` carries the `$n$` that keeps `const C(a)` of the default text
    apart from this mode's `const C(f: v)`: one more than the name's own spelling."""
    return name.endswith("$n$") and encode(decode(name)) != name


def _unspell_code(code: str) -> str:
    toks = _unconst_lists(_signed(_tokens(code, _DART)))
    out = []
    for i, (kind, text) in enumerate(toks):
        member = bool(out) and out[-1] == ["op", "."]
        if kind == "str":
            text = _unstring(text)
        elif kind == "name":
            if text == "new" and member and toks[i + 1:i + 2] == [["op", "("]]:
                continue
            if member and _PART.match(text):
                pass
            elif not member and text in _KEYWORDS:
                kind = "kw"                 # a name spelled like one came with `$n$`
            elif not member and text == "unknown":
                text = "?"
            elif not member and text in ("unknownArgs", "more"):
                text = "..."
            elif "$" in text:
                text = decode(text)
        elif kind == "op" and text == "(" and _literal(out) and not _kept(toks[i - 1][1]):
            end = _match(toks, i)
            if end > 0:
                toks[end] = ["op", "}"]
                text = "{"
        out.append([kind, text])
    return "".join(t for _k, t in out)


# ---- lines ----------------------------------------------------------------------------

_HEADER = re.compile(r"^(\s*)(\S.*?)\(([^()]*)\) \{(  // .*, \d+ bytes.*)$")
_DART_HEADER = re.compile(
    r"^(\s*)([A-Za-z_$][A-Za-z0-9_$]*)\(([^()]*)\)( async)? \{(  // .*, \d+ bytes.*)$")
_NO_CODE = re.compile(r"^(\s*)(\S.*)\(\);(  // no code .*)$")
_DART_NO_CODE = re.compile(
    r"^(\s*)external ([A-Za-z_$][A-Za-z0-9_$]*)\(\);(  // no code .*)$")
_CLASS = re.compile(r"^class (.+?)(?: extends (.+))? \{$")
_FIELD = re.compile(r"^(  )((?!//)\S.*?);((?:   // (?:@0x[0-9a-f]+|static\b).*)?)$")
_DART_FIELD = re.compile(
    r"^(  )var ([A-Za-z_$][A-Za-z0-9_$]*);((?:   // (?:@0x[0-9a-f]+|static\b).*)?)$")
_GOTO = re.compile(r"^(\s*)goto (\S.*);$")
_DART_GOTO = re.compile(r"^(\s*)goto\((#?)(\S.*)\);$")
_ASM = re.compile(r'^(\s*)(asm|verbatim)\("((?:[^"\\]|\\.)*)"\);$')
_LABEL = re.compile(r"^(\s*)(\S+):$")
#: A statement that carries a label, and a jump Dart has a statement for
#: (`expr.label_breaks`). Both are Dart as they are printed.
_LABELLED = re.compile(r"^(\s*)(L_0x[0-9a-f]+: )(\S.*)$")
_LEAVE = re.compile(r"^\s*(break|continue) L_0x[0-9a-f]+;$")


#: The helpers a line calls when it is kept as text: `asm` for an instruction the lifter
#: does not model, `verbatim` for a line with no spelling. Both parse, and neither means
#: anything to a Dart tool, so summary.txt says how many lines of each there are (#602).
KEPT = ("asm", "verbatim")


def kept(line: str):
    """The one of KEPT that a line of `spell`'s output calls, or None.

    Read from the line's tokens, so a string that holds `asm(` is not a call. A name of
    the binary spelled like a helper has `$n$` and is not one either."""
    code = _split(line)[0]
    if "asm(" not in code and "verbatim(" not in code:
        return None
    toks = [t for k, t in _tokens(code, _DART) if k != "ws"]
    for i in range(len(toks) - 1):
        if toks[i] in KEPT and toks[i + 1] == "(":
            return toks[i]
    return None


def _awaits(line: str) -> bool:
    """Whether a line of a body awaits, which makes the function `async` to Dart."""
    return any(t == ["name", "await"] for t in _tokens(_split(line)[0], _DART))


def _escaped(text: str) -> str:
    """`text` as the inside of a Dart string literal; `_unescaped` reverses it."""
    return text.replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$")


def _unescaped(text: str) -> str:
    return re.sub(r"\\(.)", r"\1", text)


def _quoted(pad: str, word: str, code: str, rest: str) -> str:
    """A line kept whole: its text as the one argument of `word`."""
    return f'{pad}{word}("{_escaped(code[len(pad):])}");{rest}'


#: The two shapes of a kept line with a brace. One opens a block, `if (verbatim("..."))
#: {`, after the `}` of the block before it when it closes one too (`} else ... {`). The
#: other only closes one, `} verbatim("...");`. The string holds the line between the
#: braces exactly, spaces included, so it reads back byte for byte.
_KEPT_OPEN = re.compile(r'^(\s*)(\} )?if \(verbatim\("((?:[^"\\]|\\.)*)"\)\) \{$')
_KEPT_CLOSE = re.compile(r'^(\s*)\} verbatim\("((?:[^"\\]|\\.)*)"\);$')


def _kept_whole(code: str, rest: str) -> str:
    """`code` with no spelling, as `verbatim("...")`.

    A brace that opens or closes a block stays code, outside the string. Quoted with
    the rest of the line, the `{` of `if (x0 == [...a]) {` would leave its `}` with
    nothing to pair with, and the Dart parser would refuse the whole file (#601). `if
    (...)` around the call opens a block whatever the line opened, and `} if` is two
    statements, so a kept `} else if (...) {` parses as well."""
    pad = code[:len(code) - len(code.lstrip())]
    text = code[len(pad):]
    closes, opens = text.startswith("}"), text.endswith("{")
    if opens:
        inner = _escaped(text[1 if closes else 0:-1])
        return pad + ("} " if closes else "") + f'if (verbatim("{inner}")) ' + "{" + rest
    if closes:
        return pad + "} " + f'verbatim("{_escaped(text[1:])}");' + rest
    return _quoted(pad, "verbatim", code, rest)


def _spell_line(line: str) -> str:
    """One line of a body, respelled.

    What it returns always reads back as `line`, because that is checked here. A line
    whose spelling would not, text the printer does not write (`x = [...a];`), is kept
    whole as `verbatim("...")`."""
    dart = _respelled(line)
    if _unspell_line(dart) == line:
        return dart
    return _kept_whole(*_split(line))


def _respelled(line: str) -> str:
    code, rest = _split(line)
    if not code.strip():
        return line
    m = _LABEL.match(code)
    if m and not m.group(2).startswith(('"', "?")):
        return f"{m.group(1)}{encode(m.group(2))}:;{rest}"
    if _LEAVE.match(code):
        return line
    m = _LABELLED.match(code)
    if m:
        return m.group(1) + m.group(2) + _respelled(m.group(1) + m.group(3)
                                                    )[len(m.group(1)):] + rest
    m = _GOTO.match(code)
    if m:
        to = m.group(2)
        if re.fullmatch(r"0[xX][0-9a-fA-F]+|\d+", to):
            return f"{m.group(1)}goto({to});{rest}"
        return f"{m.group(1)}goto(#{encode(to)});{rest}"
    if code[-1] not in ";{}":
        # An instruction the lifter does not model, printed as its own line.
        return _quoted(code[:len(code) - len(code.lstrip())], "asm", code, rest)
    return _spell_code(code) + rest


def _unspell_line(line: str) -> str:
    code, rest = _split(line)
    if not code.strip():
        return line
    if _LEAVE.match(code):
        return line
    m = _LABELLED.match(code)
    if m:
        return m.group(1) + m.group(2) + _unspell_line(m.group(1) + m.group(3)
                                                       )[len(m.group(1)):] + rest
    m = _DART_GOTO.match(code)
    if m:
        to = m.group(3)
        return f"{m.group(1)}goto {decode(to) if m.group(2) else to};{rest}"
    m = _ASM.match(code)
    if m:
        return f"{m.group(1)}{_unescaped(m.group(3))}{rest}"
    m = _KEPT_OPEN.match(code)
    if m:
        closes = "}" if m.group(2) else ""
        return m.group(1) + closes + _unescaped(m.group(3)) + "{" + rest
    m = _KEPT_CLOSE.match(code)
    if m:
        return m.group(1) + "}" + _unescaped(m.group(2)) + rest
    m = re.match(r"^(\s*)([A-Za-z_$][A-Za-z0-9_$]*):;$", code)
    if m:
        return f"{m.group(1)}{decode(m.group(2))}:{rest}"
    return _unspell_code(code) + rest


def _walk(lines, header, no_code, field, cls, body, head, plain) -> list:
    """The walk `spell` and `unspell` share, over a class, its fields, the functions,
    and the lines of each function up to the brace under its header. The patterns and
    the callbacks give the direction."""
    out, pad, at, in_class = [], None, -1, False
    for line in lines:
        if pad is not None:
            if line == pad + "}":
                out[at] = head(out[at], out[at + 1:])
                pad = None
                out.append(line)
            else:
                out.append(body(line))
            continue
        m = header.match(line)
        if m:
            pad, at = m.group(1), len(out)
            out.append(line)
            continue
        m = no_code.match(line)
        if m:
            out.append(plain("no_code", m))
            continue
        m = cls.match(line)
        if m:
            in_class = True
            out.append(plain("class", m))
            continue
        if line == "}":
            in_class = False
        m = field.match(line) if in_class else None
        out.append(plain("field", m) if m else line)
    if pad is not None:                         # a body with no closing brace
        out[at] = head(out[at], out[at + 1:])
    return out


def parameters(params: str) -> str:
    """The parameters of a header, `a1, a2, ...`, respelled."""
    return _spell_code(params)


def spell_body(lines) -> list:
    """The lines of one body with no header over them, indented or not, respelled: the
    `body` of `lift -j`. `unspell_body` is its inverse."""
    return [_spell_line(ln) for ln in lines]


def unspell_body(lines) -> list:
    """The default lines `spell_body` was given."""
    return [_unspell_line(ln) for ln in lines]


def spell(lines) -> list:
    """The lines of printed text, a body under its header or a whole file of an export, as
    text the Dart parser takes. `unspell` is its inverse.

    A body runs from its header to the brace at the header's own indent, as export and
    lift print it."""
    def head(line, body):
        m = _HEADER.match(line)
        params = _spell_code(m.group(3))
        does_await = any(_awaits(ln) for ln in body)
        return (f"{m.group(1)}{encode(m.group(2))}({params})"
                f"{' async' if does_await else ''} {{{m.group(4)}")

    def plain(kind, m):
        if kind == "no_code":
            return f"{m.group(1)}external {encode(m.group(2))}();{m.group(3)}"
        if kind == "field":
            return f"{m.group(1)}var {encode(m.group(2))};{m.group(3)}"
        ext = f" extends {encode(m.group(2))}" if m.group(2) is not None else ""
        return f"class {encode(m.group(1))}{ext} {{"
    return _walk(lines, _HEADER, _NO_CODE, _FIELD, _CLASS, _spell_line, head, plain)


def unspell(lines) -> list:
    """The default text `spell` was given, from what it returned."""
    def head(line, _body):
        m = _DART_HEADER.match(line)
        params = _unspell_code(m.group(3))
        return f"{m.group(1)}{decode(m.group(2))}({params}) {{{m.group(5)}"

    def plain(kind, m):
        if kind == "no_code":
            return f"{m.group(1)}{decode(m.group(2))}();{m.group(3)}"
        if kind == "field":
            return f"{m.group(1)}{decode(m.group(2))};{m.group(3)}"
        ext = f" extends {decode(m.group(2))}" if m.group(2) is not None else ""
        return f"class {decode(m.group(1))}{ext} {{"
    return _walk(lines, _DART_HEADER, _DART_NO_CODE, _DART_FIELD, _CLASS, _unspell_line,
                 head, plain)
