"""The matchers jadart/native/regexgen.py writes for fixed patterns answer what `re`
answers: the span of the match and of every group, and lastindex, for match, search,
fullmatch and each step of finditer.

The generated C++ is compiled alone, with a small driver that stands in for the
engine's runtime, and called on the same texts as `re`. The tests that need a C++
compiler are skipped where there is none; the others read the generated text."""
from __future__ import annotations

import ctypes
import itertools
import random
import re
import shutil
import subprocess
import sys
import types
from pathlib import Path

import pytest

from jadart.native import regexgen

CXX = shutil.which("g++") or shutil.which("c++") or shutil.which("clang++")
needs_cxx = pytest.mark.skipif(CXX is None, reason="no C++ compiler here")

#: The runtime's side, for the tests: the classes of a character above 255 from
#: tables Python fills (up to U+2FFF: the tests stay below), and a depth of stack
#: past which a repeated group is given up, as the engine gives a call up.
_DRIVER = r"""
#include <stdint.h>
#include <stddef.h>
#include <string.h>
static const uint8_t* g_word; static const uint8_t* g_digit;
static const uint8_t* g_space;
static char* g_low;
struct GiveUp {};
static bool bit(const uint8_t* t, uint32_t c) {
    if (c >= 0x3000) throw GiveUp();
    return (t[c >> 3] >> (c & 7)) & 1;
}
#define RX_HI_WORD(c) bit(g_word, c)
#define RX_HI_DIGIT(c) bit(g_digit, c)
#define RX_HI_SPACE(c) bit(g_space, c)
#define RX_DEEP() do { \
        if ((char*)__builtin_frame_address(0) < g_low) throw GiveUp(); } while (0)
#include "rt_re_gen.inc"
extern "C" {
void rx_tables(const uint8_t* w, const uint8_t* d, const uint8_t* sp) {
    g_word = w; g_digit = d; g_space = sp;
}
uint32_t rx_count() { return rx_gen_n; }
int rx_run(uint32_t i, int wide, const void* s, int64_t end, int64_t at, int mode,
           int64_t* caps, int64_t* lastindex) {
    char here;
    g_low = &here - (1 << 20);
    try {
        return wide ? rx_gen[i].on32((const uint32_t*)s, end, at, mode, caps, lastindex)
                    : rx_gen[i].on8((const uint8_t*)s, end, at, mode, caps, lastindex);
    } catch (GiveUp&) { return -1; }
}
}
"""


def _bitmap(holds) -> bytes:
    bits = bytearray(0x3000 // 8)
    for c in range(0x3000):
        if holds(chr(c)):
            bits[c >> 3] |= 1 << (c & 7)
    return bytes(bits)


class _Matchers:
    """The matchers of some (pattern, flags) pairs, compiled and loaded."""

    def __init__(self, pairs, folder):
        text = regexgen.generate(pairs)
        (folder / "rt_re_gen.inc").write_text(text)
        (folder / "driver.cpp").write_text(_DRIVER)
        lib = folder / "librx.so"
        done = subprocess.run(
            [CXX, "-std=c++17", "-O0", "-fPIC", "-shared", "-Wall", "-Werror",
             "-Wno-unused-function", "-Wno-unused-variable", "-Wno-type-limits",
             "-Wno-tautological-compare", "-I", str(folder), str(folder / "driver.cpp"),
             "-o", str(lib)], capture_output=True, text=True)
        assert done.returncode == 0, done.stderr[:4000]
        self.text = text
        self.dll = ctypes.CDLL(str(lib))
        self.dll.rx_run.argtypes = [
            ctypes.c_uint32, ctypes.c_int, ctypes.c_char_p, ctypes.c_int64,
            ctypes.c_int64, ctypes.c_int, ctypes.POINTER(ctypes.c_int64),
            ctypes.POINTER(ctypes.c_int64)]
        self.tables = (_bitmap(lambda ch: ch.isalnum() or ch == "_"),
                       _bitmap(str.isdecimal), _bitmap(str.isspace))
        self.dll.rx_tables.argtypes = [ctypes.c_char_p] * 3
        self.dll.rx_tables(*self.tables)
        took = [(p, f) for p, f, why in regexgen.taken(pairs) if not why]
        assert self.dll.rx_count() == len(took)
        self.index = {key: k for k, key in enumerate(took)}
        self.caps = (ctypes.c_int64 * 256)()
        self.last = ctypes.c_int64()

    def number(self, pattern, flags=0):
        """The row of a pattern, or None when no matcher was written for it."""
        return self.index.get((pattern, int(re.compile(pattern, flags).flags)))

    def run(self, k, compiled, s, pos, endpos, mode):
        """None, "given up", or (the spans of the match and the groups, lastindex)."""
        wide = any(ord(ch) > 255 for ch in s)
        data = s.encode("utf-32-le") if wide else s.encode("latin-1")
        r = self.dll.rx_run(k, wide, data, endpos, pos, mode, self.caps, self.last)
        if r <= 0:
            return "given up" if r else None
        return ([(self.caps[2 * g], self.caps[2 * g + 1])
                 for g in range(compiled.groups + 1)], self.last.value)

    def finditer(self, k, compiled, s, pos, endpos):
        """Every match from `pos` on, as `re` scans: on from the end of the last one,
        and not empty there when the last one was."""
        at, moved, out = pos, False, []
        while at <= endpos:
            got = self.run(k, compiled, s, at, endpos, 1 | (4 if moved else 0))
            if got is None:
                break
            out.append(got)
            if got == "given up":
                break
            start, stop = got[0][0]
            moved = stop == start
            at = stop
        return out

    def differences(self, pattern, flags, s, pos=0, endpos=None):
        """Where the matcher of a pattern and `re` differ on one text: a list."""
        compiled = re.compile(pattern, flags)
        k = self.number(pattern, flags)
        assert k is not None, "no matcher for %r" % pattern
        endpos = len(s) if endpos is None else endpos
        bad = []
        for name, mode in (("match", 0), ("search", 1), ("fullmatch", 2)):
            want = _seen(getattr(compiled, name)(s, pos, endpos))
            got = self.run(k, compiled, s, pos, endpos, mode)
            if got != want:
                bad.append((name, pattern, flags, s, pos, endpos, want, got))
        want = [_seen(m) for m in compiled.finditer(s, pos, endpos)]
        got = self.finditer(k, compiled, s, pos, endpos)
        if got != want:
            bad.append(("finditer", pattern, flags, s, pos, endpos, want, got))
        return bad


def _seen(m):
    if m is None:
        return None
    return ([m.span(g) for g in range(m.re.groups + 1)],
            -1 if m.lastindex is None else m.lastindex)


X, M, S, A = re.VERBOSE, re.MULTILINE, re.DOTALL, re.ASCII

#: (pattern, flags, texts): one line for each thing a matcher has to get right.
_CASES = [
    # literals, classes, the empty pattern
    ("abc", 0, ["abc", "xabcabc", "ab", ""]),
    ("", 0, ["", "ab"]),
    ("[a-c]x|[^a-c]y", 0, ["bx", "zy", "by", "zx\nay"]),
    (".", 0, ["\n", "a\n"]),
    (".", S, ["\n", "a\n"]),
    ("a b  # one\n c", X, ["abc", "a b c"]),
    (r"a{,}", 0, ["a{,}", "aaa", ""]),
    (r"x{2}y{0}z{1}", 0, ["xxz", "xxyz", "xz"]),
    # the order of alternatives, and the empty one
    ("a|ab", 0, ["ab", "b"]),
    ("(?:a|ab)c", 0, ["abc", "ac"]),
    ("a|", 0, ["baa", ""]),
    ("(a|ab)(c|bcd)(d*)", 0, ["abcd"]),
    # ends of the text and of lines
    ("a$", 0, ["a", "a\n", "a\n\n", "ba\n"]),
    (r"a\Z", 0, ["a", "a\n"]),
    ("^b$", M, ["a\nb\nc", "b", "ab\n"]),
    ("^a", 0, ["a", "ba", "b\na"]),
    (r"\Aa", M, ["a", "b\na"]),
    ("$", 0, ["", "\n", "a\n"]),
    ("$", M, ["a\nb\n"]),
    # word boundaries: both ends, Latin-1 letters, an empty text
    (r"\b", 0, ["", "a", "ab cd", "\xe9", " \xd7 "]),
    (r"\b\w+\b", 0, ["\xb5\xaa\xb2 \xd7\xf7 _x9", "a-b"]),
    (r"\bx\b", 0, ["x", "ax", "x1", " x ", "\xe9x", "x\u0416", "-x-"]),
    (r"\b\w+\b", A, ["\xe9a\xe9 b", "a_1"]),
    (r"\w+\b.", 0, ["ab cd", "ab", "a\xe9-"]),
    (r"\W+\b\w", 0, ["  a", "--", " \u0416"]),
    # classes of characters above 255
    (r"\w+", 0, ["\u0416\u0443\u043a x", "\u0663a", "\u2003"]),
    (r"\d+", 0, ["12\u0663\u0664x", "\xb2"]),
    (r"\s+", 0, [" \x85\xa0\u2003x", "\x1c\x1f"]),
    (r"\S+|\D+", 0, ["\u2003\u0663", "a\u0663"]),
    ("[\u0400-\u04ff]+", 0, ["\u0416\u0443\u043a", "abc", "a\u0416"]),
    ("[^\u0400-\u04ffa]+", 0, ["\u0416b\u0443", "aab"]),
    ("[a\u0416]b", 0, ["ab", "\u0416b", "bb"]),
    ("\u0416+", 0, ["\u0416\u0416a", "aa"]),
    # repeats of one class: what they give back, and what they need not
    ("[ab]+b", 0, ["aab", "abab", "aa", "b"]),
    ("[a-z]*a", 0, ["banana", "bbb"]),
    (r"\d+\d", 0, ["123", "1"]),
    (r"[a-z]+\d", 0, ["abc1", "abc", "ab1c2"]),
    ("a*?b", 0, ["aaab", "aaa"]),
    ("a+?", 0, ["aaa"]),
    ("a{2,3}", 0, ["a", "aa", "aaaa"]),
    ("a{2,3}?a", 0, ["aa", "aaa", "aaaaa"]),
    ("a??a", 0, ["a", "aa"]),
    (r"[^,]*,\s*\S+\s*$", 0, ["a, b ", "a,b,c", ",x\n"]),
    (r"\s*(\w+)\s*=", 0, ["  ab = 1", "ab 1"]),
    (r"-?\d+(?:\.\d+)?", 0, ["-12.5", "3.", "-"]),
    (r"x*", 0, ["baac", "xxaxx"]),
    # repeats of more than one class, and a round that matches nothing
    ("(?:ab)*c", 0, ["ababc", "abac", "c"]),
    ("(?:ab|cd)*e", 0, ["abcdabe", "abce", "e"]),
    ("(?:a|ab)*b", 0, ["aabb", "ab", "abab"]),
    ("(?:a|b)*c", 0, ["abac", "c", "ab"]),
    ("(?:a*)*", 0, ["aa", "b"]),
    ("(?:a*)+", 0, ["aa", "b"]),
    ("(?:a|)+", 0, ["aa", "b"]),
    ("((?:a|)+)(b?)", 0, ["aa", "b", "ab"]),
    ("(?:a*)*b", 0, ["aab", "aa"]),
    ("(?:a+|b+)*c", 0, ["aabbac", "aabba"]),
    ("(?:ab){2,}", 0, ["ab", "abab", "ababab"]),
    ("(?:ab){1,2}?b", 0, ["abb", "ababb", "abab"]),
    ("(?:a|b)*?c", 0, ["abc", "ab"]),
    ("(?:ab?)+?b", 0, ["abab", "aab"]),
    ("(?:a|ab){2}(?:b|ab){1,2}c", 0, ["aabbc", "abaabc", "aabc", "ababbabc"]),
    ("(?:x(?:a|ab)*y)*z", 0, ["xayxabyz", "xaabyxyz", "xabz"]),
    ("(a)(b)?", 0, ["a", "ab"]),
    ("((?:ab)*)(a?)", 0, ["ababa", "a", ""]),
    ("((?:a|ab)+)(b*)", 0, ["aabb", "abab"]),
    # lookaround, and the groups it leaves or takes back
    ("(?=(a))a", 0, ["a", "b"]),
    ("(?=(a)|b).", 0, ["a", "b", "c"]),
    ("(?:(?=(a))ab|a)c", 0, ["ac", "abc"]),
    ("(?=(a+))a*b", 0, ["aab", "aa"]),
    ("(?<=a)b", 0, ["ab", "b", "bab"]),
    ("(?<!a)b", 0, ["ab", "b", "bab"]),
    ("(?!ab)a", 0, ["ab", "ac", "aab"]),
    ("(?<=(a))b|(.)", 0, ["ab", "b"]),
    (r"(?=(\w+))\1:", 0, ["ab:", "ab"]),
    ("a(?=b|$)", 0, ["a", "ab", "ac"]),
    # references to a group
    (r"(a+)\1", 0, ["aaaa", "aaa", "a"]),
    (r"(a)?\1", 0, ["", "aa", "b"]),
    (r"(a|)\1b", 0, ["aab", "b", "ab"]),
    (r"(?:(a)|b)\1", 0, ["aa", "b", "ba"]),
    (r"((a)|b)(?:x\2|y)*", 0, ["axaya", "bxy", "ay"]),
    # a way that fails takes back what it wrote
    ("(?:(?=(a))ab|a(c))", 0, ["ac", "ab", "abac"]),
    ("(?:(a)b|ac)", 0, ["ac"]),
    ("(?:(a)|(b))c|(.)", 0, ["ad", "bd", "ac"]),
    ("(a)?b|(a)(a)", 0, ["aa", "ab"]),
    ("(?:(a)x)?(a)", 0, ["a"]),
    ("(a(b)?)c|a(b)", 0, ["ab", "abc"]),
    ("(?:(a)(b)c|(a)b)d|(ab)", 0, ["abd", "ab", "abcd"]),
    ("(?=(a)(b)?)a(?:c|(b)d)|(.)", 0, ["abc", "abd", "ac"]),
    ("(a)(?:b(c)d|b(c))?e|(abc)", 0, ["abc", "abce", "abcde"]),
    ("(a)|(b)", 0, ["b", "a"]),
]


def _random_patterns(seed, count):
    """Patterns dense in groups, repeats of more than one class, lookaround and
    references. `groups` says whether a group may be written where the piece stands:
    not inside a repeat of more than once, where no matcher is written for it."""
    r = random.Random(seed)

    def atom(depth, groups):
        k = r.randrange(16 if depth < 3 else 6)
        if k < 4:
            return r.choice(("a", "b", "[ab]", "[^a]", ".", r"\w", "a", "b"))
        if k == 4:
            return r.choice(("^", "$", r"\b", r"\Z", ""))
        if k == 5:
            return r.choice((r"\1", r"\2"))
        if k < 9:
            return ("(" if groups else "(?:") + alt(depth + 1, groups) + ")"
        if k < 11:
            return "(?:" + alt(depth + 1, groups) + ")"
        if k == 11:
            inside = ("a", "b", "ab", "[ab]", "a|b", "", "(a)", "(?:a|(b))")
            return r.choice(("(?=", "(?!", "(?<=", "(?<!")) + r.choice(
                inside if groups else inside[:6]) + ")"
        times = r.choice(("*", "+", "?", "{2}", "{1,2}", "{2,}", "*?", "+?", "??",
                          "{1,2}?"))
        return atom(depth + 1, groups and times == "?") + times

    def seq(depth, groups):
        return "".join(atom(depth, groups) for _ in range(r.randrange(1, 4)))

    def alt(depth, groups):
        return "|".join(seq(depth, groups) for _ in range(r.choice((1, 1, 1, 2, 3))))

    out = []
    while len(out) < count:
        pattern = alt(0, True)
        try:
            re.compile(pattern)
        except re.error:
            continue
        out.append((pattern, 0))
    return out


_RANDOM = _random_patterns(20260101, 220)
_SMALL = ["".join(t) for n in range(6) for t in itertools.product("ab", repeat=n)]
_LONG = [('"(?:[^"\\\\]|\\\\.)*"', 0), ("(?:ab|cd)*e", 0), ("(?:a|ab)*c", 0)]


@pytest.fixture(scope="module")
def matchers(tmp_path_factory):
    pairs = [(p, f) for p, f, _texts in _CASES] + _RANDOM + _LONG
    return _Matchers(pairs, tmp_path_factory.mktemp("regexgen"))


@needs_cxx
def test_each_construct_matches_as_re_does(matchers):
    bad = []
    for pattern, flags, texts in _CASES:
        for s in texts:
            bad += matchers.differences(pattern, flags, s)
            for pos in range(len(s) + 1):
                for endpos in range(pos, len(s) + 1):
                    bad += matchers.differences(pattern, flags, s, pos, endpos)
    assert not bad, bad[:3]


@needs_cxx
def test_random_patterns_match_as_re_does_on_every_short_text(matchers):
    """Patterns of groups, repeats, alternatives, lookaround and references, on every
    text of a and b up to five letters: the spans of all groups and lastindex."""
    took = [(p, f) for p, f in _RANDOM if matchers.number(p, f) is not None]
    assert len(took) > 150
    bad, matched, grouped = [], 0, 0
    for pattern, flags in took:
        compiled = re.compile(pattern, flags)
        for s in _SMALL:
            found = compiled.search(s)
            matched += found is not None
            grouped += found is not None and found.lastindex is not None
            bad += matchers.differences(pattern, flags, s)
            bad += matchers.differences(pattern, flags, s, len(s) // 2)
            bad += matchers.differences(pattern, flags, s, min(1, len(s)),
                                        len(s) - len(s) // 3)
    assert not bad, bad[:3]
    # The test is about something: most texts match, and many matches fill a group.
    assert matched > 5000 and grouped > 1000


def _from_the_start(matchers, pattern, s):
    """(the matcher's answer, `re`'s) for a match at the start of a long text and for
    a match of all of it. (A search from every place of it would take minutes.)"""
    compiled = re.compile(pattern)
    k = matchers.number(pattern)
    return [(matchers.run(k, compiled, s, 0, len(s), mode), _seen(method(s)))
            for mode, method in ((0, compiled.match), (2, compiled.fullmatch))]


@needs_cxx
def test_a_long_text_is_matched_in_a_loop_or_given_up_not_run_out_of_stack(matchers):
    """A repeated group whose rounds can match one way only is a loop: a string
    literal of 300,000 characters is matched. A repeat that has to remember every
    round asks RX_DEEP at each, and the runtime's answer ends the match."""
    literal = '"' + "a\\\"b" * 75000 + '"'
    pairs = "abcd" * 75000 + "e"
    for pattern, s in ((_LONG[0][0], literal), (_LONG[0][0], literal[:-1] + "\\"),
                       (_LONG[0][0], literal + "x"), ("(?:ab|cd)*e", pairs),
                       ("(?:ab|cd)*e", pairs[:-1]), ("(?:ab|cd)*e", pairs + "e")):
        for got, want in _from_the_start(matchers, pattern, s):
            assert got == want, (pattern, len(s), got, want)
    assert _from_the_start(matchers, _LONG[0][0], literal)[0][1] == ([(0, 300002)], -1)
    deep = "ab" * 200000 + "c"
    (got, want), _full = _from_the_start(matchers, "(?:a|ab)*c", deep)
    assert got == "given up" and want == ([(0, 400001)], -1)


def _matcher_text(pattern):
    """The C++ written for one pattern alone: its struct and its entry."""
    text = regexgen.generate([(pattern, 0)])
    return text[text.index("template <class C> struct Rx0"):]


def test_a_repeat_gives_nothing_back_only_where_what_follows_cannot_start_there():
    """`[a-z]+\\d`: a digit cannot start where the repeat took a letter, so the loop is
    all there is. `[a-z]+z` has to try the shorter reaches, from the longest down."""
    assert "q--" not in _matcher_text(r"[a-z]+\d")
    assert "q--" in _matcher_text("[a-z]+z")
    # Between two word characters there is no boundary.
    assert "q--" not in _matcher_text(r"\w+\b")
    assert "q--" in _matcher_text(r"[\w-]+\b")
    # What follows may be empty at the end of the pattern: the longest reach is the
    # match, and nothing is given back either.
    assert "q--" not in _matcher_text("x[a-z]*")
    assert "q--" in _matcher_text("x[a-z]*(?:z|)y")


def test_the_rounds_of_a_group_are_a_loop_only_where_each_can_go_one_way():
    one_way = _matcher_text("(?:ab|cd)*e")
    assert "b0(p)" in one_way and "RX_DEEP" not in one_way
    # Two ways that start alike, a rest that starts as a round does, a round with a
    # repeat of its own.
    for pattern in ("(?:ab|a)*e", "(?:ab|cd)*a", "(?:ab|cd)*", "(?:a*b)*c"):
        assert "RX_DEEP" in _matcher_text(pattern), pattern


@pytest.mark.parametrize("pattern, flags, why", [
    ("abc", re.IGNORECASE, "flags"),
    ("(?i)abc", 0, "flags"),
    (b"abc", 0, "a bytes pattern"),
    ("a(?i:b)c", 0, "flags for a part of the pattern"),
    ("(a)?(?(1)b|c)", 0, "groupref_exists"),
    (r"a\Bb", 0, "at_non_boundary"),
    ("(?!(a))b", 0, "a group inside a negative lookaround"),
    ("(?<!(a))b", 0, "a group inside a negative lookaround"),
    ("(a)??b", 0, "a group inside a lazy repeat"),
    ("(?:(a)|b)*?c", 0, "a group inside a repeat"),
    ("(a)*", 0, "a group inside a repeat"),
    ("(?:x(a)?)+", 0, "a group inside a repeat"),
    ("(?:(?:(a)b)?c){1,2}", 0, "a group inside a repeat"),
    ("a(", 0, "re does not compile it"),
])
def test_what_has_no_proof_is_left_to_the_interpreter(pattern, flags, why):
    (got,) = regexgen.taken([(pattern, flags)])
    assert got[0] == pattern and got[2].startswith(why), got
    text = regexgen.generate([(pattern, flags)])
    assert "static const uint32_t rx_gen_n = 0;" in text
    assert "// not taken (" in text


#: (pattern, text, the span of group 1 of a match at the start under Python 3.9 and
#: 3.10, the same from 3.11 on); None where there is no match. Before 3.11 a way that
#: failed could leave a span behind.
_BY_VERSION = [
    # a back reference reads it
    (r"(?:(a+)a?\1+){2}", "aaaa", None, (2, 3)),
    (r"(?:((?=aa)a|b)a(?:\1)*?){2}", "aaaba", None, (3, 4)),
    (r"(?:(b|a*)b*(?=\1)){2}(?!c)", "bc", None, (0, 0)),
    # a lookahead that is over leaves it in the answer
    ("(?:x*(?=(a)|(x))xa)+", "xaxxa", (4, 5), (-1, -1)),
    ("(?:x*(?=(a)|(x))xa){2}", "xaxxa", (4, 5), (-1, -1)),
    ("(?:x*?(?=(x)|(a))a)+", "xaxxa", (3, 4), (-1, -1)),
    # and so does a negative lookaround whose body did not match
    ("(?!(a)b)a", "ac", (0, 1), (-1, -1)),
]


@pytest.mark.parametrize("pattern, text, before, since", _BY_VERSION)
def test_what_python_versions_answer_differently_has_no_matcher(pattern, text, before,
                                                                 since):
    found = re.match(pattern, text)
    want = since if sys.version_info >= (3, 11) else before
    assert (found and found.span(1)) == want
    (got,) = regexgen.taken([(pattern, 0)])
    assert got[2] in ("a group inside a repeat", "a group inside a negative lookaround")


def test_a_pattern_is_written_once_under_the_flags_re_gives_it():
    pairs = [("a+", 0), ("a+", re.UNICODE), ("a+", re.MULTILINE), ("(?m)a+", 0)]
    assert [(p, f, why) for p, f, why in regexgen.taken(pairs)] == [
        ("a+", 32, ""), ("a+", 40, ""), ("(?m)a+", 40, "")]
    text = regexgen.generate(pairs)
    assert "static const uint32_t rx_gen_n = 3;" in text
    assert text == regexgen.generate(pairs)
    assert "{rxp0, 0, 2, false, 32, 0, &rx0<uint8_t>, &rx0<uint32_t>}," in text
    # A pattern with a character above 255 is kept as 32-bit characters.
    wide = regexgen.generate([("\u0416(x)", 0)])
    assert "static const uint32_t rxp0[] = {1046, 40, 120, 41};" in wide
    assert "{0, rxp0, 4, false, 32, 1, &rx0<uint8_t>, &rx0<uint32_t>}," in wide


def test_no_line_of_the_text_ends_in_a_backslash():
    """A pattern is shown in a comment of one line, cut when it is long: a backslash
    left at the cut would take the next line of C++ into the comment."""
    pattern = "a" * 147 + "\\\\" * 20
    text = regexgen.generate([(pattern, 0), ("b\\\\", 0)])
    assert not [line for line in text.split("\n") if line.endswith("\\")]
    assert "rx_gen_n = 2;" in text


def test_the_classes_of_a_character_below_256_are_those_of_re():
    regexgen._check_classes()
    word = regexgen._U_WORD
    assert all(word >> ord(ch) & 1 for ch in "az09_\xe9\xb5\xaa\xb2\xbc")
    assert not any(word >> ord(ch) & 1 for ch in "\xd7\xf7 -\xa0")
    assert regexgen._A_WORD == sum(1 << c for c in range(128)
                                   if chr(c).isalnum() or c == 95)


_SOURCE = r'''
import re
_NAME = r"[a-z]+"
_TWICE = "a"
_TWICE = "b"
_FLAGS = re.M | re.S
_RE = re.compile(_NAME + r"\d")
_F = re.compile(rf"\b{_NAME}\b|" + re.escape("a.b"), _FLAGS)
_LATER = re.compile(_TWICE)


def f(s, _NAME, t):
    re.match(_NAME, s)                  # a parameter, not the name above
    local = "x+"
    re.search(local, s)
    re.sub(r"\s+", " ", s)
    re.findall("a|b", s, flags=re.X)
    re.split(r",", s, 1)
    re.fullmatch(b"\\x00+", t)
    return re.compile("%s" % s)
'''


def test_collect_finds_the_patterns_a_source_hands_to_re_as_constants():
    assert regexgen.collect([_SOURCE, _SOURCE]) == [
        (r"[a-z]+\d", 0),
        (r"\b[a-z]+\b|a\.b", int(re.M | re.S)),
        (r"\s+", 0),
        ("a|b", int(re.X)),
        (",", 0),
        (b"\\x00+", 0),
    ]


def test_collect_live_finds_the_patterns_loaded_modules_hold_compiled():
    module = types.ModuleType("m")
    module.B = re.compile("|".join(sorted({"sxtw", "lsl"})))
    module.A = {"k": (re.compile("a", re.M), re.compile(b"b"))}
    module.C = [[[re.compile("one level too deep")]]]
    module.D = module.B
    other = types.ModuleType("n")
    other.E = re.compile("a", re.M)
    assert regexgen.collect_live([module, other]) == [
        ("a", 40), (b"b", 0), ("lsl|sxtw", 32)]


@needs_cxx
def test_the_file_of_a_program_compiles_with_the_headers_of_the_runtime(tmp_path):
    # jadart_rx.cpp is what a program of the engine compiles: the include inside the
    # runtime's namespace, with the runtime's own four hooks and its RxGen, and the
    # call that hands the table over. A matcher that used a name the runtime does not
    # give, or a table of another shape, stops the compiler here.
    took = regexgen.write(tmp_path, [(r"(\w+)\s*=\s*(\d+)$", 0), (r"\bfoo\b", re.M),
                                     ("(?i)left", 0)])
    assert [why for _p, _f, why in took] == ["", "", "flags 34"]
    text = (tmp_path / "jadart_rx.cpp").read_text()
    assert '#include "rt_rx.h"' in text and "re_matchers(rx_gen, rx_gen_n)" in text
    rt = Path(regexgen.__file__).parent / "rt"
    done = subprocess.run(
        [CXX, "-std=c++20", "-fsyntax-only", "-Wall", "-Werror", "-Wno-unused-function",
         "-Wno-unused-variable", "-I", str(rt), str(tmp_path / "jadart_rx.cpp")],
        capture_output=True, text=True)
    assert done.returncode == 0, done.stderr[:4000]
