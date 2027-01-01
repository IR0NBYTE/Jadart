"""Fixed regular expressions written out as C++ matchers.

The engine's interpreter of patterns (rt/rt_re.cpp) finds out at every step what the
pattern is. Nearly every pattern of the package is a constant of the source, so this
module reads such a pattern once, with `re`'s own parser, and writes a C++ function
that matches that pattern and nothing else: literals compared where they stand, a class
as one load from a table, a repeat of one class as a loop.

    pairs = collect(texts)          # the constant patterns of some module sources
    pairs += collect_live(modules)  # and the ones the loaded modules hold compiled
    text = generate(pairs)          # one C++ include, `rt_re_gen.inc`
    write(folder, pairs)            # or: the include and the file that hands it over

A matcher answers what `re` answers for match, search, fullmatch and each step of
finditer: the span of the match and of every group, and lastindex. A pattern this
module has no proof for gets no matcher and stays with the interpreter (`taken` says
which, and why not). What a matcher does:

THE ORDER. `re` tries things in a fixed order and takes the first way that works: the
alternatives of `|` from the left, a greedy repeat from the longest, a lazy one from
the shortest. The code keeps that order by construction. Each piece of a pattern is
compiled together with what follows it (its continuation, a function of the position),
and a piece with more than one way calls the continuation once for each, in the order
of `re`, until one call says yes.

A REPEAT THAT GIVES NOTHING BACK. A greedy repeat of one class normally tries what
follows at its longest reach, then one character back, and so on. Every position it
would go back to holds a character of the class (the repeat took it). So where what
follows cannot begin at such a character, only the longest reach can work, and the
loop is all there is (`_Unit._step_back`). "Cannot begin" is worked out by `_Unit.first`
as a set of characters, on the side of caution: a set too large only costs calls.

GROUPS. A group's span is written when the match passes its ends, and lastindex with
its end. A way that fails must leave no trace: `re` forgets what it wrote, and a later
back reference or the answer itself would read it. So a function that returns "no"
has put every span and lastindex back as they were when it was called: each mark it
wrote is taken back on its way out (`_Unit.body`). One thing is over before it can
fail: the body of a lookahead or lookbehind, which is done once it has matched. What
it wrote is taken back by the lookaround itself when the rest fails (`_Unit.look`).

WHAT IS LEFT OUT, and so stays with the interpreter: IGNORECASE and LOCALE, bytes
patterns, flags set inside the pattern for a part of it, conditional groups, atomic
groups and possessive repeats, and what Python versions answer differently: `\\B` (on
an empty string, from 3.14), and a group whose span `re` did not always put back
after a way failed before 3.11. That takes a group written a second time, or by a
way that is not a match: so a group inside a repeat of more than once, inside a
negative lookaround or inside a lazy repeat has no matcher (`_Reader.seq` says where
the versions part). A group anywhere else is written once on the way to a match.

The C++ needs four things of whoever includes it: RX_HI_WORD(c), RX_HI_DIGIT(c),
RX_HI_SPACE(c) for the classes of a character above 255, and RX_DEEP(), called at each
turn of a repeated group so that a deep recursion can be given up.
"""
from __future__ import annotations

import ast
import re

try:                                    # Python 3.11 and later
    from re import _constants as _sc
    from re import _parser as _sp
except ImportError:                     # pragma: no cover
    import sre_constants as _sc
    import sre_parse as _sp

__all__ = ["collect", "collect_live", "generate", "taken", "write"]

_ALL = (1 << 256) - 1
_FLAGS_TAKEN = int(re.UNICODE | re.MULTILINE | re.DOTALL | re.ASCII | re.VERBOSE)


class _NotTaken(Exception):
    """The pattern has a construct this module does not write a matcher for."""


def _mask(chars) -> int:
    m = 0
    for c in chars:
        m |= 1 << c
    return m


_A_DIGIT = _mask(range(48, 58))
_A_SPACE = _mask(b" \t\n\r\f\v")
_A_WORD = _A_DIGIT | _mask(range(65, 91)) | _mask(range(97, 123)) | 1 << 95
_U_DIGIT = _mask(c for c in range(256) if chr(c).isdecimal())
_U_SPACE = _mask(c for c in range(256) if chr(c).isspace())
_U_WORD = _mask(c for c in range(256) if chr(c).isalnum() or c == 95)

# category -> (members below 256, test above 255) for a str pattern, then under ASCII.
# "1" stands for every character above 255, "" for none.
_CATS = {
    _sc.CATEGORY_DIGIT: ((_U_DIGIT, "D"), (_A_DIGIT, "")),
    _sc.CATEGORY_NOT_DIGIT: ((_ALL ^ _U_DIGIT, "!D"), (_ALL ^ _A_DIGIT, "1")),
    _sc.CATEGORY_SPACE: ((_U_SPACE, "S"), (_A_SPACE, "")),
    _sc.CATEGORY_NOT_SPACE: ((_ALL ^ _U_SPACE, "!S"), (_ALL ^ _A_SPACE, "1")),
    _sc.CATEGORY_WORD: ((_U_WORD, "W"), (_A_WORD, "")),
    _sc.CATEGORY_NOT_WORD: ((_ALL ^ _U_WORD, "!W"), (_ALL ^ _A_WORD, "1")),
}
_HI_TEST = {"W": "RX_HI_WORD(c)", "!W": "!RX_HI_WORD(c)", "D": "RX_HI_DIGIT(c)",
            "!D": "!RX_HI_DIGIT(c)", "S": "RX_HI_SPACE(c)", "!S": "!RX_HI_SPACE(c)"}


class _Set:
    """One character's worth of a pattern: which characters it takes.

    `low` has bit c set for a character c below 256 that is taken. A character above
    255 is taken when `neg` differs from "it is in one of `ranges` or passes one of
    the tests of `cats`".
    """
    __slots__ = ("low", "neg", "ranges", "cats")

    def __init__(self, low, neg=False, ranges=(), cats=()):
        if "1" in cats:                 # everything above 255, before `neg`
            ranges, cats = ((256, 0x10FFFF),), ()
        self.low = low
        self.neg = neg
        self.ranges = tuple(sorted(set(ranges)))
        self.cats = tuple(sorted(set(cats)))

    @property
    def key(self):
        return (self.low, self.neg, self.ranges, self.cats)

    def high(self):
        """True or False when every or no character above 255 is taken, else None."""
        if self.cats:
            return None
        if not self.ranges:
            return self.neg
        if self.ranges == ((256, 0x10FFFF),):
            return not self.neg
        return None

    def high_expr(self) -> str:
        const = self.high()
        if const is not None:
            return "true" if const else "false"
        parts = ["(c >= %du && c <= %du)" % r for r in self.ranges]
        parts += [_HI_TEST[t] for t in self.cats]
        return ("!(%s)" if self.neg else "(%s)") % " || ".join(parts)

    def words_only(self) -> bool:
        """Every character of the set is a word character (for a str pattern)."""
        if self.low & ~_U_WORD:
            return False
        return self.high() is False or (
            not self.neg and not self.ranges and set(self.cats) <= {"D", "W"})

    def no_words(self) -> bool:
        return not self.low & _U_WORD and (self.high() is False or (
            not self.neg and not self.ranges and self.cats == ("!W",)))


def _run(low: int):
    """(first, last) when the characters of `low` are one unbroken run, else None."""
    if not low:
        return None
    first = (low & -low).bit_length() - 1
    last = low.bit_length() - 1
    return (first, last) if low == ((1 << (last + 1)) - 1) ^ ((1 << first) - 1) else None


# ---------------------------------------------------------------------------- reading

def _flags_of(tree) -> int:
    state = getattr(tree, "state", None) or tree.pattern
    return state.flags


class _Reader:
    """`re`'s parse tree as the few kinds of item the writer knows.

    An item is a tuple: ("set", _Set), ("at", kind), ("mark", index), ("alt", [seq..]),
    ("rep", lo, hi, greedy, seq) with hi None for no limit, ("look", ahead, negative,
    seq, width), ("ref", group), ("fail",). A sequence is a list of items. A group is
    two marks around its body, 2g before and 2g+1 after, as its span is kept.
    """

    def __init__(self, flags: int):
        self.ascii = bool(flags & re.ASCII)
        self.multiline = bool(flags & re.MULTILINE)
        self.dotall = bool(flags & re.DOTALL)
        self.repeats = 0                # repeats of more than once around the item read

    def cat(self, which):
        return _CATS[which][1 if self.ascii else 0]

    def char_class(self, items) -> _Set:
        low, ranges, cats, neg = 0, [], [], False
        for op, av in items:
            if op is _sc.NEGATE:
                neg = True
            elif op is _sc.LITERAL:
                if av < 256:
                    low |= 1 << av
                else:
                    ranges.append((av, av))
            elif op is _sc.RANGE:
                a, b = av
                low |= _mask(range(a, min(b, 255) + 1))
                if b > 255:
                    ranges.append((max(a, 256), b))
            elif op is _sc.CATEGORY:
                m, test = self.cat(av)
                low |= m
                if test:
                    cats.append(test)
            else:
                raise _NotTaken("a class item %s" % op)
        return _Set(low ^ _ALL if neg else low, neg, ranges, cats)

    def seq(self, sub, in_negative=False) -> list:
        out = []
        for op, av in sub:
            if op is _sc.LITERAL:
                out.append(("set", self.char_class([(op, av)])))
            elif op is _sc.NOT_LITERAL:
                out.append(("set", self.char_class([(_sc.NEGATE, None),
                                                    (_sc.LITERAL, av)])))
            elif op is _sc.ANY:
                out.append(("set", _Set(_ALL if self.dotall else _ALL ^ 1 << 10,
                                        False, ((256, 0x10FFFF),))))
            elif op is _sc.IN:
                out.append(("set", self.char_class(av)))
            elif op is _sc.AT:
                out.append(("at", self.at(av)))
            elif op is _sc.SUBPATTERN:
                group, add, drop, body = av
                if add or drop:
                    raise _NotTaken("flags for a part of the pattern")
                if group is None:
                    out.extend(self.seq(body, in_negative))
                elif in_negative:
                    # Before 3.11 the group kept what the lookaround's body wrote
                    # although the body did not match.
                    raise _NotTaken("a group inside a negative lookaround")
                elif self.repeats:
                    # A later round writes the span again. Where a way fails after
                    # that, `re` before 3.11 puts back the count of the groups set
                    # but not always the span an earlier round wrote: a back reference
                    # reads the later one, a lookahead that is over leaves it in the
                    # answer. From 3.11 on the earlier span is back.
                    raise _NotTaken("a group inside a repeat")
                else:
                    out.append(("mark", 2 * group))
                    out.extend(self.seq(body, in_negative))
                    out.append(("mark", 2 * group + 1))
            elif op is _sc.BRANCH:
                out.append(("alt", [self.seq(a, in_negative) for a in av[1]]))
            elif op in (_sc.MAX_REPEAT, _sc.MIN_REPEAT):
                lo, hi, body = av
                greedy = op is _sc.MAX_REPEAT
                self.repeats += hi > 1
                body = self.seq(body, in_negative)
                self.repeats -= hi > 1
                hi = None if hi == _sc.MAXREPEAT else hi
                if hi == 0:
                    continue            # matches nothing, and its groups stay unset
                if not greedy and _marks(body):
                    # `(a)??`: kept out with the lazy repeats of more than once, whose
                    # groups a round tried after the rest failed left set before 3.11.
                    raise _NotTaken("a group inside a lazy repeat")
                if len(body) == 1 and body[0][0] == "set":
                    out.append(("rep", lo, hi, greedy, body))
                elif (lo, hi) == (1, 1):
                    out.extend(body)
                elif (lo, hi) == (0, 1):
                    # Once or not at all is a choice of two ways, in the repeat's order.
                    out.append(("alt", [body, []] if greedy else [[], body]))
                else:
                    out.append(("rep", lo, hi, greedy, body))
            elif op in (_sc.ASSERT, _sc.ASSERT_NOT):
                direction, body = av
                negative = op is _sc.ASSERT_NOT
                width = 0
                if direction < 0:
                    width, most = body.getwidth()
                    if width != most:   # the parser refuses it too
                        raise _NotTaken("a lookbehind of no fixed width")
                out.append(("look", direction > 0, negative,
                            self.seq(body, in_negative or negative), width))
            elif op is _sc.GROUPREF:
                out.append(("ref", av))
            elif op is _sc.FAILURE:
                out.append(("fail",))
            else:
                raise _NotTaken(str(op).lower())
        return out

    def at(self, av) -> str:
        if av is _sc.AT_BEGINNING:
            return "bol_m" if self.multiline else "bos"
        if av is _sc.AT_BEGINNING_STRING:
            return "bos"
        if av is _sc.AT_END:
            return "eol_m" if self.multiline else "eol"
        if av is _sc.AT_END_STRING:
            return "eos"
        if av is _sc.AT_BOUNDARY:
            return "wb"
        raise _NotTaken(str(av).lower())


def _read(pattern, flags):
    """(sequence, groups, flags of the compiled pattern), or _NotTaken."""
    if not isinstance(pattern, str):
        raise _NotTaken("a bytes pattern")
    try:
        compiled = re.compile(pattern, flags)
        tree = _sp.parse(pattern, flags)
    except (re.error, RecursionError, OverflowError) as exc:
        raise _NotTaken("re does not compile it: %s" % exc)
    final = int(compiled.flags)
    if final & ~_FLAGS_TAKEN or _flags_of(tree) & ~_FLAGS_TAKEN:
        raise _NotTaken("flags %d" % final)
    return _Reader(final).seq(tree), compiled.groups, final


def _marks(seq) -> list:
    """The marks written somewhere inside `seq`."""
    out = set()
    for it in seq:
        if it[0] == "mark":
            out.add(it[1])
        elif it[0] == "alt":
            for a in it[1]:
                out.update(_marks(a))
        elif it[0] == "rep":
            out.update(_marks(it[4]))
        elif it[0] == "look":
            out.update(_marks(it[3]))
    return sorted(out)


def _least(seq) -> int:
    """The fewest characters a match of `seq` takes."""
    n = 0
    for it in seq:
        if it[0] == "set":
            n += 1
        elif it[0] == "alt":
            n += min(_least(a) for a in it[1])
        elif it[0] == "rep":
            n += it[1] * _least(it[4])
    return n


# ---------------------------------------------------------------------------- writing

_EVERY = (_ALL, True, True)             # may start anywhere, and at the end of the text
_NEVER = (0, False, False)


def _either(a, b):
    return (a[0] | b[0], a[1] or b[1], a[2] or b[2])


def _both(a, b):
    return (a[0] & b[0], a[1] and b[1], a[2] and b[2])


class _Then:
    """What follows a piece: a function of the position that says whether the rest of
    the pattern matches from there. `kind` is "match" (the pattern is over), "pass"
    (a lookaround's body is over), "fn" (the items of `seq` from `at` on, then `then`)
    or "turn" (the turning point of a repeated group)."""
    __slots__ = ("kind", "name", "seq", "at", "then", "first")

    def __init__(self, kind, name, seq=None, at=0, then=None, first=_EVERY):
        self.kind = kind
        self.name = name
        self.seq = seq
        self.at = at
        self.then = then
        self.first = first

    def call(self, pos: str) -> str:
        return "true" if self.kind == "pass" else "%s(%s)" % (self.name, pos)


class _Unit:
    """The C++ of one pattern: a struct with one function for each continuation.

    What was worked out for a sequence is kept under the sequence itself (its `id`),
    not its value: every sequence is a list of the tree in `seq`, which lives as long
    as the unit, and two lists that look alike may stand before different things."""

    def __init__(self, writer, index: int, seq: list, groups: int):
        self.w = writer
        self.index = index
        self.seq = seq
        self.groups = groups
        self.fns = []                   # (name, lines), in the order they are named
        self.made = {}
        self.firsts = {}
        self.repeats = 0
        self.temps = 0
        self.match = _Then("match", "fin")
        self.passed = _Then("pass", "")

    # -- where what follows may start ------------------------------------------------

    def first(self, seq, i, after):
        """(characters below 256, any above 255, the end of the text): where a match
        of `seq[i:]` followed by something that starts as `after` says may start. Too
        large is safe: it is used to skip tries that cannot work."""
        if i == len(seq):
            return after
        key = (id(seq), i, after)
        got = self.firsts.get(key)
        if got is None:
            got = self.firsts[key] = self._first(seq, i, after)
        return got

    def _first(self, seq, i, after):
        it = seq[i]
        kind = it[0]
        if kind == "set":
            return (it[1].low, it[1].high() is not False, False)
        if kind == "fail":
            return _NEVER
        rest = self.first(seq, i + 1, after)
        if kind == "at":
            if it[1] in ("eol", "eol_m"):       # before a newline, or at the end
                return _both(rest, (1 << 10, False, True))
            if it[1] == "eos":
                return _both(rest, (0, False, True))
            return rest
        if kind == "alt":
            got = _NEVER
            for a in it[1]:
                got = _either(got, self.first(a, 0, rest))
            return got
        if kind == "rep":
            # The body is followed by itself or by the rest.
            once = self.first(it[4], 0, _NEVER)
            body = self.first(it[4], 0, _either(once, rest))
            return body if it[1] else _either(body, rest)
        if kind == "look":
            if it[1] and not it[2]:             # (?=..): both must start here
                return _both(rest, self.first(it[3], 0, _EVERY))
            return rest
        if kind == "ref":
            return _EVERY                       # the group may have matched nothing
        return rest                             # a mark

    def starts_at_boundary(self, seq, i, then) -> bool:
        while i < len(seq) and seq[i][0] == "mark":
            i += 1
        if i < len(seq):
            return seq[i] == ("at", "wb")
        return then.kind == "fn" and self.starts_at_boundary(then.seq, then.at, then.then)

    def only_marks(self, seq, i, then) -> bool:
        return then.kind in ("match", "pass") and all(
            it[0] == "mark" for it in seq[i:])

    # -- pieces ------------------------------------------------------------------------

    def then(self, seq, i, after: _Then) -> _Then:
        """The continuation that matches `seq[i:]` and then `after`."""
        if i == len(seq):
            return after
        key = (id(seq), i, id(after))
        got = self.made.get(key)
        if got is None:
            got = self.made[key] = _Then("fn", "f%d" % len(self.made), seq, i, after,
                                         self.first(seq, i, after.first))
            slot = len(self.fns)
            self.fns.append(None)
            self.fns[slot] = (got.name, self.body(seq, i, after))
        return got

    def temp(self) -> str:
        self.temps += 1
        return "t%d" % self.temps

    def _saved(self, seq):
        """(lines before, lines after) that put the spans written inside `seq` back
        as they were."""
        marks = _marks(seq)
        if not marks:
            return [], []
        t = self.temp()
        before = ["int64_t %s_%d = cap[%d];" % (t, m, m) for m in marks]
        after = ["cap[%d] = %s_%d;" % (m, t, m) for m in marks]
        if any(m & 1 for m in marks):           # the end of a group sets lastindex
            before.append("int64_t %s_li = li;" % t)
            after.append("li = %s_li;" % t)
        return before, after

    def body(self, seq, i, after: _Then) -> list:
        """The lines of the function for `seq[i:]` and then `after`. `p` is the
        position. The function returns whether the rest of the pattern matched, and
        when it did not, every span and lastindex is as it was at the call: a mark
        written here is taken back on the way out (the labels at the end)."""
        out, undo, names = [], [], []

        def fail() -> str:
            return "goto F%d;" % len(undo) if undo else "return false;"

        def leave(call: str) -> list:
            if not undo or call == "true":
                return ["return %s;" % call]
            return ["if (%s) return true;" % call, fail()]

        n = len(seq)
        over = False
        while i < n and not over:
            it = seq[i]
            kind = it[0]
            if kind == "set":
                j = i
                while j < n and seq[j][0] == "set":
                    j += 1
                tests = ["end - p < %d" % (j - i)]
                for k in range(i, j):
                    c = "s[p + %d]" % (k - i) if k > i else "s[p]"
                    tests.append(self.w.test(seq[k][1], c, False))
                out.append("if (%s) %s" % (" || ".join(tests), fail()))
                out.append("p += %d;" % (j - i))
                i = j
                continue
            if kind == "mark":
                k, m = len(undo) + 1, it[1]
                names.append("o%d" % k)
                out.append("o%d = cap[%d]; cap[%d] = p;" % (k, m, m))
                undo.append("cap[%d] = o%d;" % (m, k))
                if m & 1:                       # the end of a group sets lastindex
                    names.append("q%d" % k)
                    out.append("q%d = li; li = %d;" % (k, m >> 1))
                    undo[-1] += " li = q%d;" % k
            elif kind == "at":
                out.append("if (!(%s)) %s" % (self.at(it[1]), fail()))
            elif kind == "fail":
                out.append(fail())
                over = True
            elif kind == "ref":
                a, b = 2 * it[1], 2 * it[1] + 1
                f = fail()
                out += ["{",
                        "    int64_t a = cap[%d], n = cap[%d] - a;" % (a, b),
                        "    if (a < 0 || n < 0 || end - p < n) %s" % f,
                        "    for (int64_t k = 0; k < n; k++)",
                        "        if (s[a + k] != s[p + k]) %s" % f,
                        "    p += n;",
                        "}"]
            elif kind == "look":
                lines, goes_on = self.look(seq, i, after, fail())
                out += lines
                over = not goes_on
            elif kind == "alt":
                rest = self.then(seq, i + 1, after)
                out += ["if (%s) return true;" % self.then(a, 0, rest).call("p")
                        for a in it[1]]
                out.append(fail())
                over = True
            elif len(it[4]) == 1 and it[4][0][0] == "set":
                lines, goes_on = self.one_class(seq, i, after, fail(), leave)
                out += lines
                over = not goes_on
            else:
                lines, goes_on = self.group_repeat(seq, i, after, fail())
                out += lines
                over = not goes_on
            i += 1
        if not over:
            call = after.call("p")
            out.append("if (%s) return true;" % call if undo and call != "true"
                       else "return %s;" % call)
        if undo:
            out.insert(0, "int64_t %s;" % ", ".join(names))
            gone_to = "\n".join(out)
            for k in range(len(undo), 0, -1):
                label = "F%d: " % k if "goto F%d;" % k in gone_to else ""
                out.append(label + undo[k - 1])
            out.append("return false;")
        return out

    def at(self, kind: str) -> str:
        if kind == "bos":
            return "p == 0"
        if kind == "bol_m":
            return "p == 0 || s[p - 1] == 10"
        if kind == "eos":
            return "p == end"
        if kind == "eol":
            return "p == end || (p + 1 == end && s[p] == 10)"
        if kind == "eol_m":
            return "p == end || s[p] == 10"
        word = self.w.word_set
        return "end != 0 && (p > 0 && %s) != (p < end && %s)" % (
            self.w.test(word, "s[p - 1]"), self.w.test(word, "s[p]"))

    def look(self, seq, i, after: _Then, fail: str):
        """A lookaround. Returns (lines, whether the function goes on)."""
        _kind, ahead, negative, body, width = seq[i]
        fn = self.then(body, 0, self.passed)
        holds = fn.call("p") if ahead else "p >= %d && %s" % (
            width, fn.call("p - %d" % width))
        if negative:                            # no group inside: the reader saw to it
            return ["if (%s) %s" % (holds, fail)], True
        before, undo = self._saved(body)
        if not before:
            return ["if (!(%s)) %s" % (holds, fail)], True
        # The body is over once it has matched: nothing in it is there any more to
        # take its groups back when what follows fails. So this does.
        rest = self.then(seq, i + 1, after)
        return (["{"] + ["    " + ln for ln in before]
                + ["    if (%s && %s) return true;" % (holds, rest.call("p"))]
                + ["    " + ln for ln in undo] + ["    " + fail, "}"]), False

    def _step_back(self, cls: _Set, lo, seq, i, after: _Then):
        """What a greedy repeat of `cls` can skip when it gives characters back.

        A position it goes back to holds a character of the class, and so does the
        one before it, unless it is the repeat's own start. Returns (between, start):
        whether what follows can match at a position between the start and the longest
        reach, and at the start itself when the repeat may match nothing there.
        """
        low, high, _end = self.first(seq, i + 1, after.first)
        apart = not low & cls.low and not (high and cls.high() is not False)
        between = not apart
        if between and not self.w.ascii and self.starts_at_boundary(seq, i + 1, after):
            # \b between two characters that are both word characters, or neither.
            between = not (cls.words_only() or cls.no_words())
        return between, (not apart if lo == 0 else False)

    def one_class(self, seq, i, after: _Then, fail: str, leave):
        """A repeat of one class. Returns (lines, whether the function goes on)."""
        _kind, lo, hi, greedy, body = seq[i]
        cls = body[0][1]
        here = self.w.test(cls, "s[q]")
        low, high, at_end = self.first(seq, i + 1, after.first)
        guard = ""
        if (low, high) != (_ALL, True):
            # Only where what follows can start is it worth a call.
            starts = self.w.test(_Set(low, False, ((256, 0x10FFFF),) if high else ()),
                                 "s[q]")
            guard = "(q < end ? %s : %s) && " % (starts, "true" if at_end else "false")
        out = ["{"]
        if not greedy:
            rest = self.then(seq, i + 1, after)
            out.append("    int64_t q = p;")
            if lo:
                out += ["    if (end - p < %d) %s" % (lo, fail),
                        "    for (; q < p + %d; q++) if (!(%s)) %s" % (lo, here, fail)]
            stop = "" if hi is None else "q - p >= %d || " % hi
            out += ["    for (;; q++) {",
                    "        if (%s%s) return true;" % (guard, rest.call("q")),
                    "        if (%sq >= end || !(%s)) %s" % (stop, here, fail),
                    "    }",
                    "}"]
            return out, False
        if hi is None:
            out.append("    int64_t q = p, lim = end;")
        else:
            out.append("    int64_t q = p, lim = end - p > %d ? p + %d : end;" % (hi, hi))
        out.append("    while (q < lim && %s) q++;" % here)
        if lo:
            out.append("    if (q - p < %d) %s" % (lo, fail))
        between, start = (False, False) if lo == hi or self.only_marks(
            seq, i + 1, after) else self._step_back(cls, lo, seq, i, after)
        if not between and not start:
            # Nothing shorter can work: see A REPEAT THAT GIVES NOTHING BACK.
            out += ["    p = q;", "}"]
            return out, True
        rest = self.then(seq, i + 1, after)
        if not between:
            out.append("    if (q != p && %s%s) return true;" % (guard, rest.call("q")))
            out += ["    " + ln for ln in leave(rest.call("p"))] + ["}"]
            return out, False
        out += ["    for (;; q--) {",
                "        if (%s%s) return true;" % (guard, rest.call("q")),
                "        if (q == p + %d) %s" % (lo, fail),
                "    }",
                "}"]
        return out, False

    def _one_way(self, body):
        """The lines of a function that matches `body` at `q` the only way there is
        and returns where it ends, or -1; None when the body is not that plain: runs
        of single characters, and choices among such runs that start on different
        characters, so that at most one of them can match anywhere."""
        out = []
        i, n = 0, len(body)
        while i < n:
            kind = body[i][0]
            if kind == "set":
                j = i
                while j < n and body[j][0] == "set":
                    j += 1
                out.append("if (%s) return -1;" % self._run_fails(body[i:j]))
                out.append("q += %d;" % (j - i))
                i = j
                continue
            if kind != "alt":
                return None
            taken, taken_high = 0, False
            for k, way in enumerate(body[i][1]):
                if not way or any(it[0] != "set" for it in way):
                    return None
                lead = way[0][1]
                high = lead.high() is not False
                if lead.low & taken or (high and taken_high):
                    return None                 # two ways may start alike
                taken |= lead.low
                taken_high = taken_high or high
                out.append("%sif (!(%s)) q += %d;" % ("else " if k else "",
                                                     self._run_fails(way), len(way)))
            out.append("else return -1;")
            i += 1
        return out + ["return q;"] if out else None

    def _run_fails(self, sets) -> str:
        tests = ["end - q < %d" % len(sets)]
        for k, it in enumerate(sets):
            tests.append(self.w.test(it[1], "s[q + %d]" % k if k else "s[q]", False))
        return " || ".join(tests)

    def group_repeat(self, seq, i, after: _Then, fail: str):
        """A repeat of more than one class. Returns (lines, whether the function
        goes on). No group is written in its rounds: the reader saw to it."""
        _kind, lo, hi, greedy, body = seq[i]
        assert not _marks(body)
        n = self.repeats
        once = self.first(body, 0, _NEVER)
        low, high, _end = self.first(seq, i + 1, after.first)
        one_way = self._one_way(body) if greedy and _least(body) else None
        if one_way and not once[0] & low and not (once[1] and high):
            # Each round can match one way only, and what follows cannot begin where
            # a round begins: so the rounds are a loop, with nothing to come back to.
            # (A place a round began at holds a character a round begins with.)
            self.repeats += 1
            self.fns.append(("b%d" % n, one_way))
            stop = "" if hi is None else "n < %d && " % hi
            out = ["{",
                   "    int64_t n = 0;",
                   "    for (int64_t q; %s(q = b%d(p)) >= 0; n++) p = q;" % (stop, n)]
            if lo:
                out.append("    if (n < %d) %s" % (lo, fail))
            return out + ["}"], True
        # As `re` does it: at each turn either one more round of the body or the
        # rest, by the repeat's kind. `c` counts the rounds done less one and `l` is
        # where the last optional round began: a round that would begin there again
        # has matched nothing and is not tried.
        self.repeats += 1
        rest = self.then(seq, i + 1, after)
        c, last = "c%d" % n, "l%d" % n
        turn = _Then("turn", "u%d" % n, first=_either(once, rest.first))
        slot = len(self.fns)
        self.fns.append(None)
        round_ = self.then(body, 0, turn)
        more = ["%s = c;" % c, "int64_t ol = %s;" % last, "%s = p;" % last,
                "if (%s) return true;" % round_.call("p"),
                "%s = ol;" % last, "%s = c - 1;" % c]
        fn = ["RX_DEEP();", "int64_t c = %s + 1;" % c]
        if lo:
            fn += ["if (c < %d) {" % lo,
                   "    %s = c;" % c,
                   "    if (%s) return true;" % round_.call("p"),
                   "    %s = c - 1;" % c,
                   "    return false;",
                   "}"]
        may = "p != %s" % last if hi is None else "c < %d && p != %s" % (hi, last)
        if greedy:
            fn += ["if (%s) {" % may] + ["    " + ln for ln in more] + ["}"]
            fn.append("return %s;" % rest.call("p"))
        else:
            fn.append("if (%s) return true;" % rest.call("p"))
            fn.append("if (!(%s)) return false;" % may)
            fn += more + ["return false;"]
        self.fns[slot] = (turn.name, fn)
        return ["{",
                "    int64_t oc = %s, ol = %s;" % (c, last),
                "    %s = -1; %s = -1;" % (c, last),
                "    if (%s) return true;" % turn.call("p"),
                "    %s = oc; %s = ol;" % (c, last),
                "    " + fail,
                "}"], False

    # -- the whole ---------------------------------------------------------------------

    def text(self) -> list:
        top = self.then(self.seq, 0, self.match)
        name = "Rx%d" % self.index
        ncap = 2 * self.groups + 2
        out = ["template <class C> struct %s {" % name,
               "    const C* s; int64_t end, ban, li; int mode; int64_t cap[%d];" % ncap]
        loops = [k for k in range(self.repeats) if not any(
            fname == "b%d" % k for fname, _lines in self.fns)]
        if loops:
            out.append("    int64_t %s;" % ", ".join("c%d, l%d" % (k, k) for k in loops))
        out += ["    bool fin(int64_t p) {",
                "        if (((mode & 2) && p != end) || p == ban) return false;",
                "        cap[1] = p;",
                "        return true;",
                "    }"]
        for fname, lines in self.fns:
            out.append("    %s %s(int64_t %s) {" % (
                "int64_t" if fname[0] == "b" else "bool", fname,
                "q" if fname[0] == "b" else "p"))
            out += ["        " + ln for ln in lines]
            out.append("    }")
        out.append("};")
        # The entry: one attempt, or one at each place from `at` on. A function that
        # fails leaves the spans as it found them, so they are cleared once.
        out += ["template <class C> static int rx%d(const C* s, int64_t end, int64_t at, "
                "int mode," % self.index,
                "        int64_t* caps, int64_t* lastindex) {",
                "    %s<C> m;" % name,
                "    m.s = s; m.end = end; m.mode = mode; m.ban = (mode & 4) ? at : -1;",
                "    m.li = -1;"]
        if ncap > 2:
            out.append("    for (int k = 2; k < %d; k++) m.cap[k] = -1;" % ncap)
        if loops:
            out.append("    %s" % " ".join("m.c%d = m.l%d = -1;" % (k, k) for k in loops))
        out.append("    for (int64_t p = at;; p++) {")
        least = _least(self.seq)
        if least:
            out.append("        if (end - p < %d) return 0;" % least)
        lead = [it for it in self.seq if it[0] != "mark"][:1]
        anchored = lead == [("at", "bos")]
        if anchored:
            out.append("        if (p != 0) return 0;")
        low, high, at_end = self.first(self.seq, 0, _EVERY)
        if (low, high) != (_ALL, True) and not anchored:
            # A search goes straight to the next place a match can start at.
            starts = _Set(low, False, ((256, 0x10FFFF),) if high else ())
            walk = "while (p < end && %s) p++;" % self.w.test(starts, "s[p]", False)
            one = _run(low)
            out.append("        if (mode & 1) {")
            if one and one[0] == one[1]:
                # One character alone, in a text of bytes: the library finds it.
                out += ["            if (sizeof(C) == 1) {",
                        "                const void* f = p < end ? memchr(s + p, %d, "
                        "(size_t)(end - p)) : 0;" % one[0],
                        "                p = f ? (const C*)f - s : end;",
                        "            } else {",
                        "                " + walk,
                        "            }"]
            else:
                out.append("            " + walk)
            if not at_end:
                out.append("            if (p >= end) return 0;")
            out.append("        }")
        out += ["        if (m.%s(p)) {" % (top.name if top.kind == "fn" else "fin"),
                "            caps[0] = p; caps[1] = m.cap[1];"]
        if ncap > 2:
            out.append("            for (int k = 2; k < %d; k++) caps[k] = m.cap[k];"
                       % ncap)
        out += ["            *lastindex = m.li;",
                "            return 1;",
                "        }",
                "        if (!(mode & 1) || p >= end) return 0;",
                "    }",
                "}"]
        return out


class _Writer:
    """The include: the tables of the classes, the matchers, the list of patterns."""

    def __init__(self):
        self.sets = {}                  # key of a _Set -> name of its test
        self.set_lines = []
        self.tables = []                # lists of 256 bytes, eight classes each
        self.bits = 0                   # how many classes the tables hold
        self.ascii = False
        self.word_set = None

    def test(self, cls: _Set, c: str, want=True) -> str:
        """C++ that says whether the character `c` is (or, for `want` False, is not)
        in the class."""
        high = cls.high()
        # One run of characters below 256, or all but one run: a compare says it, and
        # says no (or yes) by itself for a character above 255.
        run = _run(cls.low) if high is False else _run(_ALL ^ cls.low) if high else None
        if run:
            return self._compare(c, run, (high is False) == want)
        name = self.sets.get(cls.key)
        if name is None:
            k = len(self.sets)
            name = self.sets[cls.key] = "rxc%d" % k
            self.set_lines.append(
                "template <class C> static inline bool %s(C c) { return c < 256 ? "
                "%s : %s; }" % (name, self._low(cls.low), cls.high_expr()))
        return "%s%s(%s)" % ("" if want else "!", name, c)

    @staticmethod
    def _compare(c: str, run, inside: bool) -> str:
        if run[0] == run[1]:
            return "%s %s %d" % (c, "==" if inside else "!=", run[0])
        return "(uint32_t)%s - %du %s %du" % (c, run[0], "<=" if inside else ">",
                                              run[1] - run[0])

    def _low(self, low: int) -> str:
        """C++ for "the character c, below 256, is in `low`": a compare, or a bit of
        a table that holds eight classes."""
        if low in (0, _ALL):
            return "true" if low else "false"
        for run, inside in ((_run(low), True), (_run(_ALL ^ low), False)):
            if run:
                return "(%s)" % self._compare("c", run, inside)
        k = self.bits
        self.bits += 1
        if k % 8 == 0:
            self.tables.append([0] * 256)
        for ch in range(256):
            if low >> ch & 1:
                self.tables[-1][ch] |= 1 << (k % 8)
        return "(rxt%d[c] & %d) != 0" % (k // 8, 1 << (k % 8))

    def unit(self, index, seq, groups, flags) -> list:
        self.ascii = bool(flags & re.ASCII)
        low, test = _CATS[_sc.CATEGORY_WORD][1 if self.ascii else 0]
        self.word_set = _Set(low, False, (), (test,) if test else ())
        return _Unit(self, index, seq, groups).text()


def _check_classes():
    """The classes this module worked out for a character below 256 are `re`'s."""
    for src, uni, asc in ((r"\d", _U_DIGIT, _A_DIGIT), (r"\s", _U_SPACE, _A_SPACE),
                          (r"\w", _U_WORD, _A_WORD)):
        for flags, want in ((0, uni), (re.ASCII, asc)):
            p = re.compile(src, flags)
            if _mask(c for c in range(256) if p.match(chr(c))) != want:
                raise AssertionError("the class %s is not what re says" % src)


def _c_array(values) -> str:
    return ", ".join(str(v) for v in values)


def _shown(pattern) -> str:
    """The pattern for a C++ comment of one line: a backslash at the end of a line
    would take the next line into the comment."""
    text = ascii(pattern)
    return text if len(text) <= 150 else text[:150].rstrip("\\") + " ..."


_TYPES = """#ifndef RX_GEN_TYPES
#define RX_GEN_TYPES
typedef int (*RxFn8)(const uint8_t* s, int64_t end, int64_t at, int mode, int64_t* caps,
                     int64_t* lastindex);
typedef int (*RxFn32)(const uint32_t* s, int64_t end, int64_t at, int mode, int64_t* caps,
                      int64_t* lastindex);
struct RxGen {
    const uint8_t* pat8; const uint32_t* pat32;     // the pattern's characters: one of
    uint32_t len; bool is_bytes;                    // the two
    int64_t flags;                                  // Pattern.flags
    uint32_t ngroups;
    RxFn8 on8; RxFn32 on32;
};
#endif"""


def _units(pairs):
    """(pattern, flags of the compiled pattern, groups, sequence or None, why not)
    for each different pattern of `pairs`, in their order."""
    seen = set()
    for pattern, flags in pairs:
        try:
            seq, groups, final = _read(pattern, flags)
            why = ""
        except _NotTaken as exc:
            seq, groups, why = None, 0, str(exc)
            try:
                final = int(re.compile(pattern, flags).flags)
            except Exception:
                final = int(flags)
        key = (pattern, final)
        if key not in seen:
            seen.add(key)
            yield pattern, final, groups, seq, why


def taken(pairs) -> list:
    """(pattern, flags, reason) for each pattern of `pairs`: the reason is "" where
    `generate` writes a matcher, else why it does not."""
    return [(p, f, why) for p, f, _g, _seq, why in _units(pairs)]


def generate(pairs) -> str:
    """The text of the include for the (pattern, flags) pairs given, as they are
    passed to `re.compile`. See the module's text for what the C++ expects."""
    _check_classes()
    w = _Writer()
    bodies, rows, left = [], [], []
    for pattern, final, groups, seq, why in _units(pairs):
        if seq is None:
            left.append("// not taken (%s): %s" % (why, _shown(pattern)))
            continue
        k = len(rows)
        try:
            lines = w.unit(k, seq, groups, final)
        except RecursionError:
            left.append("// not taken (nested too deep): %s" % _shown(pattern))
            continue
        codes = [ord(ch) for ch in pattern]
        wide = any(c > 255 for c in codes)
        bodies.append("// %s" % _shown(pattern))
        bodies.append("static const %s rxp%d[] = {%s};" % (
            "uint32_t" if wide else "uint8_t", k, _c_array(codes or [0])))
        bodies += lines
        rows.append(
            "    {%s, %s, %d, false, %d, %d, &rx%d<uint8_t>, &rx%d<uint32_t>}," % (
                "0" if wide else "rxp%d" % k, "rxp%d" % k if wide else "0", len(codes),
                final, groups, k, k))
    out = ["// Written by jadart/native/regexgen.py: the matchers of fixed patterns.",
           "// Not to be edited: change the generator.", _TYPES]
    out += left
    for k, table in enumerate(w.tables):
        out.append("static const uint8_t rxt%d[256] = {%s};" % (k, _c_array(table)))
    out += w.set_lines + bodies
    out.append("static const RxGen rx_gen[] = {")
    out += rows or ["    {0, 0, 0, false, 0, 0, 0, 0},"]
    out += ["};", "static const uint32_t rx_gen_n = %d;" % len(rows), ""]
    return "\n".join(out)


#: The file of a program around the include. The table is handed over when the
#: library is loaded, so before the program compiles its first pattern: a pattern
#: compiled earlier would stay with the interpreter (rt_re.cpp looks once, in compile).
_PROGRAM = """// Written by jadart/native/regexgen.py: the matchers of the program's fixed
// patterns, handed to the runtime when the library is loaded.
#include "rt_rx.h"
namespace rt {
#include "rt_re_gen.inc"
static struct RxHandOver {
    RxHandOver() { re_matchers(rx_gen, rx_gen_n); }
} rx_hand_over;
}  // namespace rt
"""


def write(folder, pairs) -> list:
    """Write the two files a program of the engine compiles for its patterns into
    `folder` (a pathlib.Path): `rt_re_gen.inc`, and `jadart_rx.cpp` around it, to be
    compiled with the runtime's headers and linked with the program. Returns
    `taken(pairs)`."""
    (folder / "rt_re_gen.inc").write_text(generate(pairs))
    (folder / "jadart_rx.cpp").write_text(_PROGRAM)
    return taken(pairs)


# ---------------------------------------------------------------------------- finding

_RE_CALLS = {"compile": 1, "match": 2, "search": 2, "fullmatch": 2, "findall": 2,
             "finditer": 2, "split": 3, "sub": 4, "subn": 4}


class _Finder(ast.NodeVisitor):
    """The patterns a module passes to `re` as constants, with their flags. A name
    stands for its value where the module binds it once, at its top, to a constant."""

    def __init__(self, tree):
        self.names = {}
        self.found = []
        self.local = []
        counts = {}
        for node in tree.body:
            for target in getattr(node, "targets", ()):
                if isinstance(target, ast.Name):
                    counts[target.id] = counts.get(target.id, 0) + 1
        for node in tree.body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1:
                target = node.targets[0]
                if isinstance(target, ast.Name) and counts[target.id] == 1:
                    value = self.value(node.value)
                    if value is not None:
                        self.names[target.id] = value
        self.visit(tree)

    def value(self, node):
        """The constant `node` stands for, or None."""
        if isinstance(node, ast.Constant):
            v = node.value
            return v if isinstance(v, (str, bytes, int)) and v is not True \
                and v is not False else None
        if isinstance(node, ast.Name):
            if any(node.id in names for names in self.local):
                return None
            return self.names.get(node.id)
        if isinstance(node, ast.Attribute):
            if isinstance(node.value, ast.Name) and node.value.id == "re":
                flag = getattr(re, node.attr, None)
                return int(flag) if isinstance(flag, re.RegexFlag) else None
            return None
        if isinstance(node, ast.BinOp):
            a, b = self.value(node.left), self.value(node.right)
            if a is None or b is None:
                return None
            if isinstance(node.op, ast.Add) and type(a) is type(b) and \
                    not isinstance(a, int):
                return a + b
            if isinstance(node.op, ast.BitOr) and isinstance(a, int) and \
                    isinstance(b, int):
                return a | b
            return None
        if isinstance(node, ast.JoinedStr):
            parts = []
            for piece in node.values:
                if isinstance(piece, ast.FormattedValue):
                    if piece.conversion != -1 or piece.format_spec is not None:
                        return None
                    v = self.value(piece.value)
                    if not isinstance(v, (str, int)):
                        return None
                    parts.append(str(v))
                else:
                    parts.append(piece.value)
            return "".join(parts)
        if isinstance(node, ast.Call) and not node.keywords and len(node.args) == 1:
            f = node.func
            if isinstance(f, ast.Attribute) and f.attr == "escape" and \
                    isinstance(f.value, ast.Name) and f.value.id == "re":
                v = self.value(node.args[0])
                return re.escape(v) if isinstance(v, (str, bytes)) else None
        return None

    def scope(self, node):
        names = {a.arg for a in ast.walk(node.args) if isinstance(a, ast.arg)}
        for sub in ast.walk(node):
            if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Store):
                names.add(sub.id)
        self.local.append(names)
        self.generic_visit(node)
        self.local.pop()

    visit_FunctionDef = visit_AsyncFunctionDef = visit_Lambda = scope

    def visit_Call(self, node):
        f = node.func
        if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) and \
                f.value.id == "re" and f.attr in _RE_CALLS and node.args:
            flags = 0
            at = _RE_CALLS[f.attr]
            if len(node.args) > at:
                flags = self.value(node.args[at])
            for kw in node.keywords:
                if kw.arg == "flags":
                    flags = self.value(kw.value)
            pattern = self.value(node.args[0])
            if isinstance(pattern, (str, bytes)) and isinstance(flags, int):
                self.found.append((pattern, flags))
        self.generic_visit(node)


def collect(texts) -> list:
    """The (pattern, flags) pairs the module sources `texts` hand to `re` as
    constants, each once, in the order they are met. A pattern put together while the
    program runs is not found, and gets no matcher."""
    out, seen = [], set()
    for text in texts:
        for pair in _Finder(ast.parse(text)).found:
            if pair not in seen:
                seen.add(pair)
                out.append(pair)
    return out


def collect_live(modules) -> list:
    """The (pattern, flags) pairs of the patterns that sit compiled in the globals of
    the loaded modules given, also inside a tuple, list, set or dict there. These are
    the ones a module puts together while it is loaded (a join of names, a call), which
    `collect` cannot read off the source. Should such a pattern come out as another
    text when the program runs, no matcher is found for it and nothing is lost."""
    out, seen = [], set()

    def look(value, depth):
        if isinstance(value, re.Pattern):
            pair = (value.pattern, int(value.flags))
            if pair not in seen:
                seen.add(pair)
                out.append(pair)
        elif depth and isinstance(value, dict):
            for inner in value.values():
                look(inner, depth - 1)
        elif depth and isinstance(value, (tuple, list, set, frozenset)):
            for inner in value:
                look(inner, depth - 1)

    for module in modules:
        for name in sorted(vars(module)):
            look(vars(module)[name], 2)
    return out
