// Regular expressions as Python's `re` reads and matches them.
//
// A pattern is parsed here, at run time, because some are built at run time. The
// matcher backtracks in the order sre does: alternatives left to right, greedy repeats
// longest first, a repeat that matched nothing not tried again at the same place, and
// a lookaround matched once. What sre has and this does not (conditionals, atomic
// groups, possessive repeats, named characters, LOCALE) is refused, as is any pattern
// sre would reject: Python then raises its own error.
#include "rt_int.h"
#include "rt_rx.h"
#include <alloca.h>
#include <stdio.h>
#include <stdlib.h>

namespace rt {

enum { RE_I = 2, RE_L = 4, RE_M = 8, RE_S = 16, RE_U = 32, RE_X = 64, RE_A = 256 };

enum Op : uint8_t {
    N_CHAR, N_CHAR_IC, N_ANY, N_ANY_ALL, N_SET, N_BOL, N_BOL_M, N_EOL, N_EOL_M, N_BOS,
    N_EOS, N_WORDB, N_NWORDB, N_SAVE, N_ALT, N_REP, N_REP1, N_UNTIL, N_LOOK, N_BEHIND,
    N_BACKREF, N_MATCH, N_SUCCEED, N_FAIL
};

enum { HI_DIGIT = 1, HI_WORD = 2, HI_SPACE = 4, HI_NDIGIT = 8, HI_NWORD = 16,
       HI_NSPACE = 32, HI_ALL = 64 };

struct CSet {
    uint64_t bits[4];
    bool neg, ic;
    uint8_t hi;                 // which classes take a character above 255
    uint32_t nranges, rcap;
    uint32_t* ranges;           // pairs, for characters above 255
};

struct Node {
    uint8_t op;
    bool greedy, neg, ic;
    uint32_t c;                 // the character, the save slot, the group, the repeat id
    int64_t min, max;           // repeats; `min` is the width of a lookbehind
    Node* next;
    Node* sub;                  // a repeat's body, a lookaround's pattern
    Node** alts; uint32_t nalts;
    CSet* set;
    Node* unit;                 // N_REP1: the one-character matcher repeated
    Node* rep;                  // N_UNTIL: its repeat
};

struct Regex {
    Obj h;
    Val pattern;
    int64_t flags;
    uint32_t ngroups, nreps;
    Node* prog;
    Val names;                  // group name -> number, or 0
    Val index_names;            // tuple: group number -> name or None
    bool is_bytes, ascii, anchored, can_be_empty;
    bool any_ic;                // the whole or a part of it disregards case
    uint64_t first[4];          // the characters a match can start with (below 256)
    bool first_hi;              // or one above 255
    Val prefix;                 // a literal every match starts with, or 0
    const RxGen* gen;           // the matcher written for this pattern, or 0
};

struct Match {
    Obj h;                      // aux: groups
    Val re, string;
    Val given;                  // the subject as it came: of a subclass of str, maybe
    int64_t pos, endpos;
    int64_t lastindex;
    int64_t caps[2];
};

// ------------------------------------------------------------------ parsing

struct Ast {
    enum T : uint8_t { LIT, ANY, SET, SEQ, ALT, GROUP, NCGROUP, REP, BOL, EOL, BOS, EOS,
                       WORDB, NWORDB, LOOK, BEHIND, BACKREF, EMPTY } t;
    uint32_t c;
    bool greedy, neg;
    int64_t min, max;
    int64_t flags;              // the flags in force where this was read
    CSet* set;
    Ast** kids; uint32_t nkids;
};

struct Parser {
    Val src; uint32_t i, n;
    int64_t flags;
    bool is_bytes;
    uint32_t ngroups;
    Val names;
    Val index_names_list;
    uint32_t open_groups[64]; uint32_t nopen;
    bool closed[1024];
    uint32_t nest;              // groups open around the one being read
    uint32_t neg_looks;         // negative lookarounds among them
    bool seen_ic;               // some part is matched without regard to case
    bool mixed_ascii;  // some part has another of ASCII and Unicode than the whole
    bool old_differs;  // Python before 3.11 fills this pattern's groups otherwise

    RT_NORETURN void bad(const char* why) {
        static RT_TLS char m[160];
        snprintf(m, sizeof m, "a regular expression the engine does not take (%s)", why);
        refuse(m);
    }
    uint32_t peek() { return i < n ? chr(i) : 0; }
    uint32_t chr(uint32_t k) { return is_bytes ? ((Bytes*)src)->d[k] : ch_at(src, k); }
    bool more() { return i < n; }
    Ast* mk(Ast::T t) {
        Ast* a = (Ast*)alloc_raw(sizeof(Ast));
        memset(a, 0, sizeof *a);
        a->t = t; a->flags = flags;
        return a;
    }
    void add_kid(Ast* a, Ast* k) {
        if ((a->nkids & (a->nkids - 1)) == 0) {         // 0, 1, 2, 4, 8...: no room left
            uint32_t cap = a->nkids ? a->nkids * 2 : 1;
            Ast** nk = (Ast**)alloc_raw((size_t)cap * sizeof(Ast*));
            if (a->nkids) cpy(nk, a->kids, (size_t)a->nkids * sizeof(Ast*));
            a->kids = nk;
        }
        a->kids[a->nkids++] = k;
    }
    void skip_verbose() {
        if (!(flags & RE_X)) return;
        while (more()) {
            uint32_t c = peek();
            if (c == ' ' || (c >= 9 && c <= 13)) { i++; continue; }
            if (c == '#') { while (more() && peek() != '\n') i++; continue; }
            break;
        }
    }
    bool ascii_mode() const { return is_bytes || (flags & RE_A); }
    bool cls_digit(uint32_t c) {
        return ascii_mode() ? (c >= '0' && c <= '9') : re_is_digit(c);
    }
    bool cls_word(uint32_t c) {
        if (ascii_mode())
            return c == '_' || (c >= '0' && c <= '9')
                   || ((c | 32) >= 'a' && (c | 32) <= 'z');
        return re_is_word(c);
    }
    bool cls_space(uint32_t c) {
        if (ascii_mode()) return c == ' ' || (c >= 9 && c <= 13);
        return re_is_space(c);
    }
    CSet* new_set() {
        CSet* s = (CSet*)alloc_raw(sizeof(CSet));
        memset(s, 0, sizeof *s);
        return s;
    }
    void set_add(CSet* s, uint32_t c) {
        if (c < 256) s->bits[c >> 6] |= (uint64_t)1 << (c & 63);
        else set_range_hi(s, c, c);
    }
    void set_range_hi(CSet* s, uint32_t lo, uint32_t hi) {
        if (s->nranges == s->rcap) {
            // Each is tried in turn at every character: a long list is given up.
            if (s->nranges >= 256) bad("a set of very many characters above 255");
            uint32_t cap = s->rcap ? s->rcap * 2 : 4;
            uint32_t* r = (uint32_t*)alloc_raw((size_t)cap * 8);
            if (s->nranges) cpy(r, s->ranges, (size_t)s->nranges * 8);
            s->ranges = r; s->rcap = cap;
        }
        s->ranges[s->nranges * 2] = lo; s->ranges[s->nranges * 2 + 1] = hi;
        s->nranges++;
    }
    void set_range(CSet* s, uint32_t lo, uint32_t hi) {
        for (uint32_t c = lo; c <= hi && c < 256; c++)
            s->bits[c >> 6] |= (uint64_t)1 << (c & 63);
        if (hi >= 256) set_range_hi(s, lo < 256 ? 256 : lo, hi);
    }
    // \d \w \s and their negations into a set.
    void set_class(CSet* s, uint32_t k) {
        bool negc = k == 'D' || k == 'W' || k == 'S';
        uint32_t base = k | 32;
        for (uint32_t c = 0; c < 256; c++) {
            bool in = base == 'd'   ? cls_digit(c)
                      : base == 'w' ? cls_word(c)
                                    : cls_space(c);
            if (in != negc) s->bits[c >> 6] |= (uint64_t)1 << (c & 63);
        }
        if (ascii_mode()) { if (negc) s->hi |= HI_ALL; }
        else
            s->hi |= base == 'd'   ? (negc ? HI_NDIGIT : HI_DIGIT)
                     : base == 'w' ? (negc ? HI_NWORD : HI_WORD)
                                   : (negc ? HI_NSPACE : HI_SPACE);
    }
    int hexval(uint32_t c) {
        if (c >= '0' && c <= '9') return (int)c - '0';
        if ((c | 32) >= 'a' && (c | 32) <= 'f') return (int)(c | 32) - 'a' + 10;
        return -1;
    }
    uint32_t hex_n(int k) {
        uint32_t v = 0;
        for (int j = 0; j < k; j++) {
            int h = more() ? hexval(peek()) : -1;
            if (h < 0) bad("incomplete escape");
            v = v * 16 + (uint32_t)h;
            i++;
        }
        return v;
    }
    // After a backslash: a literal character, or 0x80000000 | class letter, or (outside
    // a set) 0x40000000 | anchor letter, or 0x20000000 | group for a back reference.
    uint32_t escape(bool in_set) {
        if (!more()) bad("bad escape (end of pattern)");
        uint32_t c = chr(i++);
        switch (c) {
        case 'a': return 7;
        case 'f': return 12;
        case 'n': return 10;
        case 'r': return 13;
        case 't': return 9;
        case 'v': return 11;
        case '\\': return '\\';
        case 'x': return hex_n(2);
        case 'u': if (is_bytes) bad("bad escape \\u"); return hex_n(4);
        case 'U': {
            if (is_bytes) bad("bad escape \\U");
            uint32_t v = hex_n(8);
            if (v > 0x10ffff) bad("bad escape \\U");
            return v;
        }
        case 'N': bad("a named character");
        case 'd':
        case 'D':
        case 'w':
        case 'W':
        case 's':
        case 'S': return 0x80000000u | c;
        case 'b': if (in_set) return 8; return 0x40000000u | c;
        case 'A': case 'B': case 'Z':
            if (in_set) bad("bad escape in a set");
            return 0x40000000u | c;
        case '0': {
            uint32_t v = 0;
            for (int j = 0; j < 2 && more() && peek() >= '0' && peek() <= '7'; j++)
                v = v * 8 + (chr(i++) - '0');
            return v;
        }
        default: break;
        }
        if (c >= '1' && c <= '9') {
            if (in_set) {
                // In a set a digit escape is octal, and needs three digits or fails.
                uint32_t v = c - '0';
                if (c > '7') bad("bad escape in a set");
                int k = 1;
                while (k < 3 && more() && peek() >= '0' && peek() <= '7') {
                    v = v * 8 + (chr(i++) - '0');
                    k++;
                }
                if (k < 2) bad("bad escape in a set");
                if (v > 0377) bad("octal escape out of range");
                return v;
            }
            uint32_t g = c - '0';
            if (more() && peek() >= '0' && peek() <= '9') {
                uint32_t d2 = peek();
                if (c <= '7' && d2 <= '7' && i + 1 < n && chr(i + 1) >= '0'
                    && chr(i + 1) <= '7') {
                    uint32_t v = (c - '0') * 64 + (d2 - '0') * 8 + (chr(i + 1) - '0');
                    i += 2;
                    if (v > 0377) bad("octal escape out of range");
                    return v;
                }
                g = g * 10 + (d2 - '0');
                i++;
            }
            if (g > ngroups) bad("invalid group reference");
            if (g < 1024 && !closed[g]) bad("cannot refer to an open group");
            return 0x20000000u | g;
        }
        if (c < 128 && (((c | 32) >= 'a' && (c | 32) <= 'z') || (c >= '0' && c <= '9')))
            bad("bad escape");
        return c;
    }

    Ast* parse_set() {
        Ast* a = mk(Ast::SET);
        CSet* s = new_set();
        a->set = s;
        if (more() && peek() == '^') { s->neg = true; i++; }
        bool first = true;
        for (;;) {
            if (!more()) bad("unterminated character set");
            uint32_t c = chr(i++);
            if (c == ']' && !first) break;
            first = false;
            uint32_t lo;
            if (c == '\\') {
                lo = escape(true);
                if (lo & 0x80000000u) {
                    if (more() && peek() == '-' && i + 1 < n && chr(i + 1) != ']')
                        bad("bad character range");
                    set_class(s, lo & 0xff);
                    continue;
                }
            } else lo = c;
            if (more() && peek() == '-' && i + 1 < n && chr(i + 1) != ']') {
                i++;
                uint32_t hc = chr(i++);
                uint32_t hi;
                if (hc == '\\') {
                    hi = escape(true);
                    if (hi & 0x80000000u) bad("bad character range");
                } else hi = hc;
                if (hi < lo) bad("bad character range");
                set_range(s, lo, hi);
            } else set_add(s, lo);
        }
        if (flags & RE_I) {
            s->ic = true;
            for (uint32_t c = 0; c < 256; c++) {
                if (!(s->bits[c >> 6] >> (c & 63) & 1)) continue;
                uint32_t o = c;
                if (c < 128) { if ((c | 32) >= 'a' && (c | 32) <= 'z') o = c ^ 32; }
                else if (!ascii_mode()) {
                    if (c == 0xb5 || c == 0xdf || c == 0xff)
                        bad("a case-blind set with a letter whose other case is above "
                            "255");
                    if (c >= 0xc0 && c != 0xd7 && c != 0xf7) o = c ^ 32;
                }
                s->bits[o >> 6] |= (uint64_t)1 << (o & 63);
            }
            if (s->nranges) bad("a case-blind set with a character above 255");
            // K and S have a second lower-case form above 255 (the Kelvin sign, the
            // long s): a str above 255 never reaches such a set, see `in_set`.
        }
        return a;
    }

    Ast* parse_atom() {
        uint32_t c = chr(i++);
        switch (c) {
        case '.': { Ast* a = mk(Ast::ANY); return a; }
        case '^': return mk(Ast::BOL);
        case '$': return mk(Ast::EOL);
        case '[': return parse_set();
        case '(': return parse_group();
        case '\\': {
            uint32_t e = escape(false);
            if (e & 0x80000000u) {
                Ast* a = mk(Ast::SET);
                a->set = new_set();
                set_class(a->set, e & 0xff);
                return a;
            }
            if (e & 0x40000000u) {
                uint32_t k = e & 0xff;
                return mk(k == 'A'   ? Ast::BOS
                          : k == 'Z' ? Ast::EOS
                          : k == 'b' ? Ast::WORDB
                                     : Ast::NWORDB);
            }
            if (e & 0x20000000u) {
                Ast* a = mk(Ast::BACKREF);
                a->c = e & 0xffff;
                return a;
            }
            Ast* a = mk(Ast::LIT);
            a->c = e;
            return a;
        }
        case '*': case '+': case '?': bad("nothing to repeat");
        case '{': {
            // A count here has nothing before it to repeat; anything else is a brace.
            int64_t lo, hi;
            uint32_t save = --i;
            if (parse_braces(&lo, &hi)) bad("nothing to repeat");
            i = save + 1;
            break;
        }
        default: break;
        }
        Ast* a = mk(Ast::LIT);
        a->c = c;
        return a;
    }

    void group_name(char close, char* out, size_t cap) {
        size_t k = 0;
        while (more() && peek() != (uint32_t)close) {
            uint32_t c = chr(i++);
            if (c >= 128 || k + 1 >= cap) bad("a group name the engine does not take");
            out[k++] = (char)c;
        }
        if (!more()) bad("missing group name end");
        i++;
        out[k] = 0;
        if (!k) bad("missing group name");
        for (size_t j = 0; j < k; j++) {
            char c = out[j];
            bool digit = c >= '0' && c <= '9';
            if (!(c == '_' || ((c | 32) >= 'a' && (c | 32) <= 'z') || (digit && j)))
                bad("bad character in group name");
        }
    }

    Ast* parse_group() {
        int64_t saved = flags;
        bool capture = true;
        Ast* a = 0;
        char name[128];
        name[0] = 0;
        // Python reads a pattern with functions that call themselves, two or three
        // frames a level, and runs out of them where this would not.
        if (++nest > 60) bad("groups nested too deep");
        if (T.depth + 12 + 3 * (int)nest > T.max_depth) too_deep();
        struct Leave {
            Parser* p; bool neg;
            ~Leave() { p->nest--; if (neg) p->neg_looks--; }
        } leave{this, false};
        if (more() && peek() == '?') {
            i++;
            if (!more()) bad("unexpected end of pattern");
            uint32_t c = chr(i++);
            if (c == ':') capture = false;
            else if (c == 'P') {
                if (!more()) bad("unexpected end of pattern");
                uint32_t d = chr(i++);
                if (d == '<') group_name('>', name, sizeof name);
                else if (d == '=') {
                    group_name(')', name, sizeof name);
                    Val g = names ? dict_find(D(names), str_c(name)) : 0;
                    if (!g) bad("unknown group name");
                    if (!closed[as_i(g)]) bad("cannot refer to an open group");
                    Ast* r = mk(Ast::BACKREF);
                    r->c = (uint32_t)as_i(g);
                    return r;
                } else bad("unknown extension ?P");
            } else if (c == '=' || c == '!') {
                a = mk(Ast::LOOK);
                a->neg = c == '!';
                capture = false;
                if (a->neg) { neg_looks++; leave.neg = true; }
            } else if (c == '<') {
                if (!more()) bad("unexpected end of pattern");
                uint32_t d = chr(i++);
                if (d != '=' && d != '!') bad("unknown extension ?<");
                a = mk(Ast::BEHIND);
                a->neg = d == '!';
                capture = false;
                if (a->neg) { neg_looks++; leave.neg = true; }
            } else if (c == '#') {
                while (more() && peek() != ')') i++;
                if (!more()) bad("missing ), unterminated comment");
                i++;
                return mk(Ast::EMPTY);
            } else if (c == '(' ) bad("a conditional group");
            else if (c == '>') bad("an atomic group");
            else {
                // Flags: (?aiLmsux) for the whole pattern, (?i-s:...) for a group.
                int64_t on = 0, off = 0;
                bool minus = false;
                i--;
                for (;;) {
                    if (!more()) bad("missing flag end");
                    uint32_t f = chr(i++);
                    if (f == ')' || f == ':') {
                        if (f == ')') {
                            if (minus || off) bad("bad inline flags");
                            bad("inline flags in the middle of a pattern");
                        }
                        break;
                    }
                    if (f == '-') {
                        if (minus) bad("bad inline flags");
                        minus = true;
                        continue;
                    }
                    int64_t bit = f == 'i'   ? RE_I
                                  : f == 'm' ? RE_M
                                  : f == 's' ? RE_S
                                  : f == 'x' ? RE_X
                                  : f == 'a' ? RE_A
                                  : f == 'u' ? RE_U
                                  : f == 'L' ? RE_L
                                             : 0;
                    if (!bit) bad("unknown flag");
                    if (bit == RE_L) bad("the LOCALE flag");
                    if (minus) {
                        if (bit == RE_A || bit == RE_U)
                            bad("bad inline flags: cannot turn off flags 'a', 'u'");
                        off |= bit;
                    } else on |= bit;
                }
                if (minus && !off) bad("missing flag");
                if (on & off) bad("bad inline flags: flag turned on and off");
                if ((on & RE_A) && (on & RE_U))
                    bad("bad inline flags: 'a' and 'u' are incompatible");
                if ((on & RE_U) && is_bytes)
                    bad("bad inline flags: 'u' with a bytes pattern");
                // `u` inside a pattern under ASCII brings the Unicode classes back,
                // and `a` takes them away. (The parser keeps no flag for Unicode: it
                // is ASCII being off.)
                // Under re.ASCII, sre's search looks for where a match may start
                // with the tables of the whole pattern, and misses what this part
                // would take.
                if ((on & RE_U) && (flags & RE_A))
                    refuse("a part under (?u:) of a pattern under re.ASCII");
                if ((on & RE_A) && !is_bytes && !(flags & RE_A)) mixed_ascii = true;
                if (on & RE_U) { on &= ~(int64_t)RE_U; off |= RE_A; }
                if ((on & RE_A) && is_bytes) on &= ~(int64_t)RE_A;
                flags = (flags | on) & ~off;
                if (on & RE_I) seen_ic = true;
                capture = false;
            }
        }
        uint32_t gid = 0;
        if (capture) {
            gid = ++ngroups;
            if (gid >= 1000) bad("too many groups");
            if (neg_looks) old_differs = true;
            closed[gid] = false;
            if (name[0]) {
                if (!names) names = dict_new();
                Val nm = str_c(name);
                if (dict_find(D(names), nm)) bad("redefinition of group name");
                dict_set(D(names), nm, mk_int(gid));
            }
        }
        Ast* body = parse_alt();
        if (!more() || chr(i) != ')') bad("missing ), unterminated subpattern");
        i++;
        flags = saved;
        if (capture) {
            closed[gid] = true;
            Ast* g = mk(Ast::GROUP);
            g->c = gid;
            add_kid(g, body);
            return g;
        }
        if (a) { add_kid(a, body); return a; }
        Ast* g = mk(Ast::NCGROUP);
        add_kid(g, body);
        return g;
    }

    bool parse_braces(int64_t* lo, int64_t* hi) {
        // At '{': a repeat only if it reads {m}, {m,}, {,n} or {m,n}.
        uint32_t j = i + 1;
        int64_t a = -1, b = -1;
        bool comma = false;
        if (j < n && chr(j) >= '0' && chr(j) <= '9') {
            a = 0;
            while (j < n && chr(j) >= '0' && chr(j) <= '9') {
                a = a * 10 + (chr(j++) - '0');
                if (a > 0x7fffffff) bad("the repetition number is too large");
            }
        }
        if (j < n && chr(j) == ',') {
            comma = true; j++;
            if (j < n && chr(j) >= '0' && chr(j) <= '9') {
                b = 0;
                while (j < n && chr(j) >= '0' && chr(j) <= '9') {
                    b = b * 10 + (chr(j++) - '0');
                    if (b > 0x7fffffff) bad("the repetition number is too large");
                }
            }
        }
        if (j >= n || chr(j) != '}') return false;
        if (a < 0 && !comma) return false;      // "{}" is two characters
        *lo = a < 0 ? 0 : a;
        *hi = comma ? (b < 0 ? INT64_MAX : b) : a;
        if (*hi < *lo) bad("min repeat greater than max repeat");
        i = j + 1;
        return true;
    }

    static bool has_group(const Ast* a) {
        if (a->t == Ast::GROUP) return true;
        for (uint32_t k = 0; k < a->nkids; k++) if (has_group(a->kids[k])) return true;
        return false;
    }

    Ast* parse_seq() {
        Ast* seq = mk(Ast::SEQ);
        for (;;) {
            skip_verbose();
            if (!more()) break;
            uint32_t c = peek();
            if (c == '|' || c == ')') break;
            Ast* atom = parse_atom();
            skip_verbose();
            if (more()) {
                uint32_t q = peek();
                int64_t lo = -1, hi = -1;
                if (q == '*') { lo = 0; hi = INT64_MAX; i++; }
                else if (q == '+') { lo = 1; hi = INT64_MAX; i++; }
                else if (q == '?') { lo = 0; hi = 1; i++; }
                else if (q == '{') { if (!parse_braces(&lo, &hi)) lo = -1; }
                if (lo >= 0) {
                    if (atom->t == Ast::BOL || atom->t == Ast::EOL || atom->t == Ast::BOS
                        || atom->t == Ast::EOS || atom->t == Ast::WORDB
                        || atom->t == Ast::NWORDB || atom->t == Ast::EMPTY)
                        bad("nothing to repeat");
                    Ast* r = mk(Ast::REP);
                    r->min = lo; r->max = hi; r->greedy = true;
                    // sre before 3.11 does not put a group's marks back after the tail
                    // of a repeat failed: whatever reads them later reads otherwise.
                    if (hi > 1 && has_group(atom)) old_differs = true;
                    if (more() && peek() == '?') {
                        r->greedy = false; i++;
                        if (has_group(atom)) old_differs = true;
                    }
                    else if (more() && peek() == '+') bad("a possessive repeat");
                    add_kid(r, atom);
                    atom = r;
                    skip_verbose();
                    if (more()) {
                        uint32_t q2 = peek();
                        int64_t x, y;
                        uint32_t save = i;
                        if (q2 == '*' || q2 == '+' || q2 == '?'
                            || (q2 == '{' && parse_braces(&x, &y)))
                            bad("multiple repeat");
                        i = save;
                    }
                }
            }
            add_kid(seq, atom);
        }
        return seq;
    }

    Ast* parse_alt() {
        Ast* first = parse_seq();
        if (!more() || peek() != '|') return first;
        Ast* alt = mk(Ast::ALT);
        add_kid(alt, first);
        while (more() && peek() == '|') {
            i++;
            add_kid(alt, parse_seq());
        }
        return alt;
    }
};

// The fewest and the most characters an Ast can match; -1 for no bound.
static void width(const Ast* a, int64_t* lo, int64_t* hi) {
    switch (a->t) {
    case Ast::LIT: case Ast::ANY: case Ast::SET: *lo = *hi = 1; return;
    case Ast::SEQ: {
        int64_t l = 0, h = 0;
        for (uint32_t k = 0; k < a->nkids; k++) {
            int64_t x, y;
            width(a->kids[k], &x, &y);
            l += x;
            h = (h < 0 || y < 0) ? -1 : h + y;
        }
        *lo = l; *hi = h;
        return;
    }
    case Ast::ALT: {
        int64_t l = INT64_MAX, h = 0;
        for (uint32_t k = 0; k < a->nkids; k++) {
            int64_t x, y;
            width(a->kids[k], &x, &y);
            if (x < l) l = x;
            h = (h < 0 || y < 0) ? -1 : (y > h ? y : h);
        }
        *lo = l; *hi = h;
        return;
    }
    case Ast::GROUP: case Ast::NCGROUP: width(a->kids[0], lo, hi); return;
    case Ast::REP: {
        int64_t x, y;
        width(a->kids[0], &x, &y);
        *lo = x * a->min;
        if (*lo > ((int64_t)1 << 40)) *lo = (int64_t)1 << 40;
        *hi = (y < 0 || a->max == INT64_MAX) ? (y == 0 ? 0 : -1) : y * a->max;
        return;
    }
    case Ast::BACKREF: *lo = 0; *hi = -1; return;
    default: *lo = *hi = 0; return;
    }
}

struct Compiler {
    uint32_t nreps = 0;
    bool is_bytes; bool ascii;
    Node* mk(uint8_t op, Node* next) {
        Node* n = (Node*)alloc_raw(sizeof(Node));
        memset(n, 0, sizeof *n);
        n->op = op; n->next = next;
        return n;
    }
    bool is_unit(const Ast* a) {
        if (a->t == Ast::LIT || a->t == Ast::ANY || a->t == Ast::SET) return true;
        if (a->t == Ast::NCGROUP) return is_unit(a->kids[0]);
        if (a->t == Ast::SEQ && a->nkids == 1) return is_unit(a->kids[0]);
        return false;
    }
    Node* comp(const Ast* a, Node* next) {
        switch (a->t) {
        case Ast::EMPTY: return next;
        case Ast::LIT: {
            bool ic = false;
            uint32_t c = a->c;
            if (a->flags & RE_I) {
                if (c < 128) ic = (c | 32) >= 'a' && (c | 32) <= 'z';
                else if (!is_bytes && !(a->flags & RE_A)) {
                    if (c > 255) refuse("a case-blind match of a character above 255");
                    uint32_t l = re_lower(c);
                    ic = l != c || (c >= 0xdf && c != 0xf7);
                }
                // k and s also stand for the Kelvin sign and the long s, both above
                // 255: a str above 255 never reaches a case-blind pattern, see `run`.
            }
            Node* n = mk(ic ? N_CHAR_IC : N_CHAR, next);
            n->c = ic ? (c < 128 ? (c | 32) : re_lower(c)) : c;
            return n;
        }
        case Ast::ANY: return mk((a->flags & RE_S) ? N_ANY_ALL : N_ANY, next);
        case Ast::SET: { Node* n = mk(N_SET, next); n->set = a->set; return n; }
        case Ast::SEQ: {
            Node* n = next;
            for (uint32_t k = a->nkids; k-- > 0;) n = comp(a->kids[k], n);
            return n;
        }
        case Ast::ALT: {
            Node* n = mk(N_ALT, next);
            n->nalts = a->nkids;
            n->alts = (Node**)alloc_raw((size_t)a->nkids * sizeof(Node*));
            for (uint32_t k = 0; k < a->nkids; k++) n->alts[k] = comp(a->kids[k], next);
            return n;
        }
        case Ast::GROUP: {
            Node* close = mk(N_SAVE, next);
            close->c = a->c * 2 + 1;
            Node* open = mk(N_SAVE, comp(a->kids[0], close));
            open->c = a->c * 2;
            return open;
        }
        case Ast::NCGROUP: return comp(a->kids[0], next);
        case Ast::REP: {
            const Ast* body = a->kids[0];
            if (a->max == 0)
                return next;  // x{0}: matches nothing, and no group in it is set
            if (is_unit(body)) {
                Node* n = mk(N_REP1, next);
                n->unit = comp(body, 0);
                n->min = a->min; n->max = a->max; n->greedy = a->greedy;
                return n;
            }
            Node* r = mk(N_REP, next);
            r->c = nreps++;
            r->min = a->min; r->max = a->max; r->greedy = a->greedy;
            Node* until = mk(N_UNTIL, 0);
            until->rep = r;
            r->sub = comp(body, until);
            return r;
        }
        case Ast::BOL: return mk((a->flags & RE_M) ? N_BOL_M : N_BOL, next);
        case Ast::EOL: return mk((a->flags & RE_M) ? N_EOL_M : N_EOL, next);
        case Ast::BOS: return mk(N_BOS, next);
        case Ast::EOS: return mk(N_EOS, next);
        case Ast::WORDB: case Ast::NWORDB: {
            Node* n = mk(a->t == Ast::WORDB ? N_WORDB : N_NWORDB, next);
            n->ic = is_bytes || (a->flags & RE_A);        // ASCII word characters only
            return n;
        }
        case Ast::LOOK: {
            Node* n = mk(N_LOOK, next);
            n->neg = a->neg;
            n->sub = comp(a->kids[0], mk(N_SUCCEED, 0));
            return n;
        }
        case Ast::BEHIND: {
            int64_t lo, hi;
            width(a->kids[0], &lo, &hi);
            if (lo != hi)
                refuse("a regular expression the engine does not take (look-behind "
                       "requires fixed-width pattern)");
            Node* n = mk(N_BEHIND, next);
            n->neg = a->neg; n->min = lo;
            n->sub = comp(a->kids[0], mk(N_SUCCEED, 0));
            return n;
        }
        case Ast::BACKREF: {
            Node* n = mk(N_BACKREF, next);
            n->c = a->c;
            n->ic = (a->flags & RE_I) != 0;
            return n;
        }
        }
        refuse("a regular expression the engine does not take");
    }
};

// What a match of the chain at `n` can start with. False if it may start with anything
// or match nothing at all.
static bool first_of(const Node* n, uint64_t* bits, bool* hi, int depth) {
    if (depth > 40) return false;
    for (; n; n = n->next) {
        switch (n->op) {
        case N_CHAR:
            if (n->c < 256) bits[n->c >> 6] |= (uint64_t)1 << (n->c & 63);
            else *hi = true;
            return true;
        case N_CHAR_IC: {
            uint32_t c = n->c, u = c < 128 ? c ^ 32 : (c >= 0xe0 ? c - 32 : c);
            bits[c >> 6] |= (uint64_t)1 << (c & 63);
            bits[u >> 6] |= (uint64_t)1 << (u & 63);
            *hi = true;
            return true;
        }
        case N_SET:
            if (n->set->neg) return false;
            for (int k = 0; k < 4; k++) bits[k] |= n->set->bits[k];
            if (n->set->hi || n->set->nranges) *hi = true;
            return true;
        case N_ANY: case N_ANY_ALL: return false;
        case N_SAVE:
        case N_BOL:
        case N_BOL_M:
        case N_BOS:
        case N_WORDB:
        case N_NWORDB: continue;
        case N_LOOK: case N_BEHIND: continue;
        case N_ALT:
            for (uint32_t k = 0; k < n->nalts; k++)
                if (!first_of(n->alts[k], bits, hi, depth + 1)) return false;
            return true;
        case N_REP1:
            if (!first_of(n->unit, bits, hi, depth + 1)) return false;
            if (n->min > 0) return true;
            continue;
        case N_REP:
            if (!first_of(n->sub, bits, hi, depth + 1)) return false;
            if (n->min > 0) return true;
            continue;
        case N_UNTIL: n = n->rep; continue;        // on to what follows the repeat
        default: return false;
        }
    }
    return false;
}

static Val g_re_cache = 0;
static uint64_t g_re_kept = 0;      // characters of the patterns kept for good
// The version of the Python that loaded the engine (sys.hexversion); 0: not told.
void re_python(uint32_t hexversion) { g_py_version = hexversion; }

// A program brings matchers written for its fixed patterns (regexgen.py). A pattern
// compiled here that is one of them, character for character and of the same kind and
// flags, is matched by its own function from then on; every other one by `run`.
static const RxGen* g_rx = 0;
static uint32_t g_rx_n = 0;
// JADART_RX_CHECK, read when the matchers are handed over. 1: every call a matcher
// answers is put to the interpreter as well, and the call is given up where the two
// differ. 2: the process stops there (for tests). Anything else: the matcher alone.
static int g_rx_check = 0;
static uint64_t g_rx_stat[2];   // under it: attempts checked, attempts with no matcher
void re_matchers(const RxGen* table, uint32_t n) {
    g_rx = table; g_rx_n = n;
    const char* check = getenv("JADART_RX_CHECK");
    bool level = check && (check[0] == '1' || check[0] == '2') && !check[1];
    g_rx_check = level ? check[0] - '0' : 0;
}

static const RxGen* rx_find(const Regex* re) {
    uint32_t n = O(re->pattern)->aux;
    for (uint32_t k = 0; k < g_rx_n; k++) {
        const RxGen& g = g_rx[k];
        if (g.len != n || g.flags != re->flags || g.is_bytes != re->is_bytes) continue;
        uint32_t i = 0;
        if (re->is_bytes) {
            while (i < n && ((Bytes*)re->pattern)->d[i] == g.pat8[i]) i++;
        } else {
            while (i < n && ch_at(re->pattern, i) == (g.pat32 ? g.pat32[i] : g.pat8[i]))
                i++;
        }
        if (i == n) return &g;
    }
    return 0;
}

static Val compile(Val pattern, Val flagsv) {
    bool is_bytes = is_kind(pattern, K_BYTES);
    int64_t flags = flagsv ? to_i64(flagsv, "flags") : 0;
    if (flags & RE_L) refuse("the LOCALE flag");
    if (flags & ~(int64_t)(RE_I | RE_M | RE_S | RE_U | RE_X | RE_A))
        refuse("a regular expression flag the engine does not have");
    if ((flags & RE_A) && (flags & RE_U)) refuse("the ASCII and UNICODE flags together");
    if ((flags & RE_U) && is_bytes) refuse("the UNICODE flag with a bytes pattern");
    // What the parse leaves behind is as long as the pattern, several times over.
    if (O(pattern)->aux > 20000) refuse("a very long regular expression");
    if (T.depth + 12 > T.max_depth) too_deep();
    Parser* p = (Parser*)alloc_raw(sizeof(Parser));
    memset(p, 0, sizeof *p);
    p->src = pattern;
    p->n = O(pattern)->aux;
    p->flags = flags & ~(int64_t)RE_U;
    p->is_bytes = is_bytes;
    // Flags for the whole pattern, at its very start.
    while (p->i + 2 < p->n && p->chr(p->i) == '(' && p->chr(p->i + 1) == '?') {
        uint32_t j = p->i + 2;
        int64_t on = 0;
        while (j < p->n) {
            uint32_t f = p->chr(j);
            int64_t bit = f == 'i'   ? RE_I
                          : f == 'm' ? RE_M
                          : f == 's' ? RE_S
                          : f == 'x' ? RE_X
                          : f == 'a' ? RE_A
                          : f == 'u' ? RE_U
                                     : 0;
            if (!bit) break;
            on |= bit;
            j++;
        }
        if (j >= p->n || p->chr(j) != ')' || j == p->i + 2) break;
        p->flags |= on & ~(int64_t)RE_U;
        flags |= on;
        p->i = j + 1;
    }
    if ((flags & RE_A) && (flags & RE_U)) refuse("the ASCII and UNICODE flags together");
    if ((flags & RE_U) && is_bytes) refuse("the UNICODE flag with a bytes pattern");
    if (is_bytes) p->flags &= ~(int64_t)RE_A;
    Ast* ast = p->parse_alt();
    if (p->more()) p->bad("unbalanced parenthesis");
    // Python 3.9 and 3.10 leave other marks than later ones do in a group inside a
    // negative lookaround, in one inside a lazy repeat, and in one inside a repeat
    // of more than once.
    if (p->old_differs && g_py_version < 0x030B0000)
        refuse("a regular expression whose groups Python before 3.11 fills otherwise");
    // The matcher folds case one way for the whole pattern.
    if (p->mixed_ascii && ((p->flags & RE_I) || p->seen_ic))
        refuse("a case-blind regular expression with parts in ASCII and parts not");
    Compiler c;
    c.is_bytes = is_bytes; c.ascii = (p->flags & RE_A) != 0;
    Node* prog = c.comp(ast, c.mk(N_MATCH, 0));
    Regex* re = (Regex*)alloc(sizeof(Regex));
    hdr(&re->h, K_REGEX, K_REGEX, 0);
    re->pattern = pattern;
    re->flags =
        is_bytes ? (flags & ~(int64_t)RE_U) : (flags | ((flags & RE_A) ? 0 : RE_U));
    re->ngroups = p->ngroups; re->nreps = c.nreps;
    re->prog = prog;
    re->names = p->names;
    re->index_names = 0;
    re->is_bytes = is_bytes; re->ascii = c.ascii;
    re->any_ic = (p->flags & RE_I) || p->seen_ic;
    int64_t lo, hi;
    width(ast, &lo, &hi);
    re->can_be_empty = lo == 0;
    memset(re->first, 0, sizeof re->first);
    re->first_hi = false;
    bool have_first = first_of(prog, re->first, &re->first_hi, 0);
    if (!have_first || re->can_be_empty) {
        memset(re->first, 0xff, sizeof re->first);
        re->first_hi = true;
    }
    // Anchored: nothing but group marks before a ^ (not MULTILINE) or \A.
    const Node* f = prog;
    while (f && f->op == N_SAVE) f = f->next;
    re->anchored = f && (f->op == N_BOL || f->op == N_BOS);
    // A literal the match must start with.
    re->prefix = 0;
    {
        char buf[64];
        size_t k = 0;
        const Node* q = prog;
        while (q && k < sizeof buf) {
            if (q->op == N_SAVE) { q = q->next; continue; }
            if (q->op == N_CHAR && q->c < 256) {
                buf[k++] = (char)q->c;
                q = q->next;
                continue;
            }
            break;
        }
        if (k >= 2) re->prefix = bytes_new((const uint8_t*)buf, k);
    }
    re->gen = rx_find(re);
    return (Val)re;
}

// The compiled pattern for (pattern, flags): one object for each, as `re` keeps one
// in its cache, so that two of the same text are the same object here too. (Python
// forgets its oldest after 512; here the first 4096 stay and later ones are made
// afresh each time, equal and not the same.)
Val re_cached(Val pattern, Val flagsv) {
    if (is_kind(pattern, K_REGEX)) {
        if (flagsv && flagsv != mk_int(0))
            raise_msg(E_ValueError,
                      "cannot process flags argument with a compiled pattern");
        return pattern;
    }
    if (is_kind(pattern, K_STRSUB)) pattern = unwrap(pattern);
    if (!is_kind(pattern, K_BYTES) && !is_kind(pattern, K_STR))
        raise_msg(E_TypeError, "first argument must be string or compiled pattern");
    if (flagsv && !is_int(flagsv)) flagsv = mk_int(to_i64(flagsv, "flags"));
    Val key = (!flagsv || flagsv == mk_int(0)) ? pattern : tuple2(pattern, flagsv);
    if (!g_re_cache) { enter_perm(); g_re_cache = dict_new(); leave_perm(); }
    Val r = dict_find(D(g_re_cache), key);
    if (r) return r;
    if (D(g_re_cache)->used >= 4096 || g_re_kept + O(pattern)->aux > ((uint64_t)1 << 20))
        return compile(pattern, flagsv);
    g_re_kept += O(pattern)->aux;
    // The compiled program lives with whoever holds it: here, for good.
    enter_perm();
    try {
        if (is_kind(pattern, K_STR)) pattern = intern(pattern);
        else if (is_kind(pattern, K_BYTES))
            pattern = bytes_new(((Bytes*)pattern)->d, O(pattern)->aux);
        Val k2 = (!flagsv || flagsv == mk_int(0)) ? pattern : tuple2(pattern, flagsv);
        r = compile(pattern, flagsv);
        dict_set(D(g_re_cache), k2, r);
    } catch (...) {
        leave_perm();
        throw;
    }
    leave_perm();
    return r;
}

Val re_compile(Val pattern, Val flagsv) { return re_cached(pattern, flagsv); }

// Two compiled patterns are equal when their text, kind and flags are.
bool re_eq(Val a, Val b) {
    Regex* x = (Regex*)a; Regex* y = (Regex*)b;
    return x->is_bytes == y->is_bytes && x->flags == y->flags
           && eq(x->pattern, y->pattern);
}
int64_t re_hash(Val v) {
    Regex* x = (Regex*)v;
    int64_t h = hash(x->pattern) ^ (x->flags * 1000003);
    return h == -1 ? -2 : h;
}

Val re_escape(Val sv) {
    bool by = is_kind(sv, K_BYTES);
    if (!by && !is_kind(sv, K_STR))
        raise_msg(E_TypeError, "re.escape wants a str or bytes");
    static const char special[] = "()[]{}?*+-|^$\\.&~# \t\n\r\v\f";
    uint32_t n = O(sv)->aux;
    if (by) {
        uint8_t* o = (uint8_t*)alloc_raw((size_t)n * 2 + 1);
        size_t k = 0;
        for (uint32_t i = 0; i < n; i++) {
            uint8_t c = ((Bytes*)sv)->d[i];
            if (c && strchr(special, c)) o[k++] = '\\';
            o[k++] = c;
        }
        return bytes_new(o, k);
    }
    Buf out;
    bool any = false;
    for (uint32_t i = 0; i < n; i++) {
        uint32_t c = ch_at(sv, i);
        if (c && c < 128 && strchr(special, (int)c)) { out.ch('\\'); any = true; }
        out.ch(c);
    }
    if (!any) return sv;
    return out.done();
}

// ------------------------------------------------------------------ matching

struct RepState { int64_t count, last; };

struct M {
    const uint8_t* s8; const uint32_t* s32; bool wide;
    int64_t beg, end, start;
    int64_t* caps;
    int64_t lastindex;
    RepState* reps;
    bool must_advance, match_all, ascii;
    int depth;
    int64_t steps;
    const RxGen* gen;           // the pattern's own matcher for this kind of text, or 0
};

static RT_INLINE uint32_t sat(const M& m, int64_t p) {
    return m.wide ? m.s32[p] : m.s8[p];
}

static bool in_set(const CSet* s, uint32_t c) {
    bool in;
    if (c < 256) in = s->bits[c >> 6] >> (c & 63) & 1;
    else {
        if (s->ic) refuse("a case-blind match of a character above 255");
        in = (s->hi & HI_ALL) != 0;
        for (uint32_t k = 0; !in && k < s->nranges; k++)
            in = c >= s->ranges[k * 2] && c <= s->ranges[k * 2 + 1];
        if (!in && (s->hi & ~HI_ALL)) {
            if ((s->hi & HI_SPACE) && re_is_space(c)) in = true;
            else if ((s->hi & HI_NSPACE) && !re_is_space(c)) in = true;
            else if ((s->hi & HI_DIGIT) && re_is_digit(c)) in = true;
            else if ((s->hi & HI_NDIGIT) && !re_is_digit(c)) in = true;
            else if ((s->hi & HI_WORD) && re_is_word(c)) in = true;
            else if ((s->hi & HI_NWORD) && !re_is_word(c)) in = true;
        }
    }
    return in != s->neg;
}

// Lower case for a case-blind compare: ASCII only for bytes and under re.ASCII.
static RT_INLINE uint32_t fold(uint32_t c, bool ascii) {
    if (c < 128) return (c >= 'A' && c <= 'Z') ? c + 32 : c;
    return ascii ? c : re_lower(c);
}

static RT_INLINE bool unit_match(const Node* u, uint32_t c, bool ascii) {
    switch (u->op) {
    case N_CHAR: return c == u->c;
    case N_CHAR_IC: return fold(c, ascii) == u->c;
    case N_ANY: return c != '\n';
    case N_ANY_ALL: return true;
    default: return in_set(u->set, c);
    }
}

static bool word_at(const M& m, int64_t p, bool ascii) {
    uint32_t c = sat(m, p);
    if (ascii)
        return c == '_' || (c >= '0' && c <= '9') || ((c | 32) >= 'a' && (c | 32) <= 'z');
    return re_is_word(c);
}

static bool run(M& m, const Node* n, int64_t p);

static bool until(M& m, const Node* rep, int64_t p) {
    RepState& r = m.reps[rep->c];
    int64_t c = r.count;
    if (c < rep->min) {
        r.count = c + 1;
        if (run(m, rep->sub, p)) return true;
        r.count = c;
        return false;
    }
    if (rep->greedy) {
        if (c < rep->max && p != r.last) {
            int64_t ol = r.last;
            r.count = c + 1; r.last = p;
            if (run(m, rep->sub, p)) return true;
            r.count = c; r.last = ol;
        }
        return run(m, rep->next, p);
    }
    RepState keep = r;
    if (run(m, rep->next, p)) return true;
    r = keep;
    if (c >= rep->max || p == r.last) return false;
    int64_t ol = r.last;
    r.count = c + 1; r.last = p;
    if (run(m, rep->sub, p)) return true;
    r.count = c; r.last = ol;
    return false;
}

struct Deeper {
    M& m;
    Deeper(M& m_) : m(m_) {
        if (++m.depth > 3000) refuse("a regular expression match nested too deep");
        if ((char*)__builtin_frame_address(0) < T.stack_limit) stack_overflow();
    }
    ~Deeper() { m.depth--; }
};

static bool run(M& m, const Node* n, int64_t p) {
    Deeper guard(m);
    if (++m.steps > 50000000) refuse("a regular expression match that takes too long");
    for (;;) {
        switch (n->op) {
        case N_CHAR:
            if (p < m.end && sat(m, p) == n->c) { p++; n = n->next; continue; }
            return false;
        case N_CHAR_IC:
            if (p < m.end && fold(sat(m, p), m.ascii) == n->c) {
                p++;
                n = n->next;
                continue;
            }
            return false;
        case N_ANY:
            if (p < m.end && sat(m, p) != '\n') { p++; n = n->next; continue; }
            return false;
        case N_ANY_ALL:
            if (p < m.end) { p++; n = n->next; continue; }
            return false;
        case N_SET:
            if (p < m.end && in_set(n->set, sat(m, p))) { p++; n = n->next; continue; }
            return false;
        case N_BOL: case N_BOS:
            if (p == m.beg) { n = n->next; continue; }
            return false;
        case N_BOL_M:
            if (p == m.beg || sat(m, p - 1) == '\n') { n = n->next; continue; }
            return false;
        case N_EOL:
            if (p == m.end || (p + 1 == m.end && sat(m, p) == '\n')) {
                n = n->next;
                continue;
            }
            return false;
        case N_EOL_M:
            if (p == m.end || sat(m, p) == '\n') { n = n->next; continue; }
            return false;
        case N_EOS:
            if (p == m.end) { n = n->next; continue; }
            return false;
        case N_WORDB: case N_NWORDB: {
            if (m.beg == m.end) {
                // No boundary and, up to Python 3.13, no non-boundary either; 3.14
                // finds the second.
                if (n->op == N_NWORDB) refuse("\\B on an empty subject");
                return false;
            }
            bool before = p > m.beg && word_at(m, p - 1, n->ic);
            bool after = p < m.end && word_at(m, p, n->ic);
            if ((before != after) == (n->op == N_WORDB)) { n = n->next; continue; }
            return false;
        }
        case N_SAVE: {
            int64_t old = m.caps[n->c], oldli = m.lastindex;
            m.caps[n->c] = p;
            if (n->c & 1) m.lastindex = n->c >> 1;
            if (run(m, n->next, p)) return true;
            m.caps[n->c] = old;
            m.lastindex = oldli;
            return false;
        }
        case N_ALT:
            for (uint32_t k = 0; k + 1 < n->nalts; k++)
                if (run(m, n->alts[k], p)) return true;
            n = n->alts[n->nalts - 1];
            continue;
        case N_REP1: {
            int64_t lim = m.end;
            if (n->max < lim - p) lim = p + n->max;
            int64_t q = p;
            const Node* u = n->unit;
            if (u->op == N_SET && !m.wide) {
                const CSet* s = u->set;
                while (q < lim) {
                    uint32_t c = m.s8[q];
                    if ((bool)(s->bits[c >> 6] >> (c & 63) & 1) == s->neg) break;
                    q++;
                }
            } else {
                while (q < lim && unit_match(u, sat(m, q), m.ascii)) q++;
            }
            if (q - p < n->min) return false;
            const Node* nx = n->next;
            if (n->greedy) {
                int64_t low = p + n->min;
                if (nx->op == N_CHAR) {
                    // Only where the next literal stands can the rest match.
                    for (;; q--) {
                        if (q < m.end && sat(m, q) == nx->c && run(m, nx, q)) return true;
                        if (q == low) return false;
                    }
                }
                for (;; q--) {
                    if (q == low) { p = q; n = nx; break; }
                    if (run(m, nx, q)) return true;
                }
                continue;
            }
            for (int64_t t = p + n->min; t < q; t++) if (run(m, nx, t)) return true;
            p = q; n = nx;
            continue;
        }
        case N_REP: {
            RepState old = m.reps[n->c];
            m.reps[n->c].count = 0; m.reps[n->c].last = -1;
            if (until(m, n, p)) return true;
            m.reps[n->c] = old;
            return false;
        }
        case N_UNTIL: return until(m, n->rep, p);
        case N_LOOK: case N_BEHIND: {
            int64_t at = p;
            if (n->op == N_BEHIND) {
                at = p - n->min;
                if (at < m.beg) {
                    if (n->neg) { n = n->next; continue; }
                    return false;
                }
            }
            // The groups a lookaround sets stay set if it holds and the rest matches.
            uint32_t ncap = 0;
            int64_t* saved = 0;
            int64_t oldli = m.lastindex;
            {
                // caps[-1] holds the count (see new_caps).
                ncap = (uint32_t)m.caps[-1];
                // On the stack while it is small: a pattern of hundreds of groups
                // under a repeat would fill the stack with these.
                saved = ncap <= 32 ? (int64_t*)alloca((size_t)ncap * 8)
                                   : (int64_t*)alloc_raw((size_t)ncap * 8);
                cpy(saved, m.caps, (size_t)ncap * 8);
            }
            bool was_all = m.match_all, was_adv = m.must_advance;
            m.match_all = false; m.must_advance = false;
            bool ok = run(m, n->sub, at);
            m.match_all = was_all; m.must_advance = was_adv;
            if (ok == n->neg) {
                cpy(m.caps, saved, (size_t)ncap * 8);
                m.lastindex = oldli;
                return false;
            }
            if (n->neg) { cpy(m.caps, saved, (size_t)ncap * 8); m.lastindex = oldli; }
            if (run(m, n->next, p)) return true;
            cpy(m.caps, saved, (size_t)ncap * 8);
            m.lastindex = oldli;
            return false;
        }
        case N_BACKREF: {
            int64_t a = m.caps[n->c * 2], b = m.caps[n->c * 2 + 1];
            if (a < 0 || b < 0) return false;
            int64_t k = b - a;
            if (m.end - p < k) return false;
            for (int64_t j = 0; j < k; j++) {
                uint32_t x = sat(m, a + j), y = sat(m, p + j);
                if (x != y && !(n->ic && fold(x, m.ascii) == fold(y, m.ascii)))
                    return false;
            }
            p += k; n = n->next;
            continue;
        }
        case N_MATCH:
            if (m.match_all && p != m.end) return false;
            if (m.must_advance && p == m.start) return false;
            m.caps[1] = p;
            return true;
        case N_SUCCEED: return true;
        default: return false;
        }
    }
}

struct Subject {
    Val s; const uint8_t* s8; const uint32_t* s32; bool wide; int64_t n;
    Val given;
};

static void subject(Regex* re, Val s, Subject* sub) {
    sub->given = s;
    if (re->is_bytes) {
        if (!is_kind(s, K_BYTES)) {
            if (is_kind(s, K_STR))
                raise_msg(E_TypeError,
                          "cannot use a bytes pattern on a string-like object");
            refuse("a bytes pattern on something that is not bytes");
        }
        sub->s = s;
        sub->s8 = ((Bytes*)s)->d;
        sub->s32 = 0;
        sub->wide = false;
        sub->n = O(s)->aux;
        return;
    }
    if (is_kind(s, K_STRSUB)) s = unwrap(s);
    if (!is_kind(s, K_STR)) {
        if (is_kind(s, K_BYTES))
            raise_msg(E_TypeError, "cannot use a string pattern on a bytes-like object");
        raise_msg(E_TypeError, "expected string or bytes-like object");
    }
    sub->s = s; sub->wide = is_wide(s); sub->n = slen(s);
    sub->s8 = (const uint8_t*)S(s)->d; sub->s32 = (const uint32_t*)S(s)->d;
    // A case-blind pattern folds K and S onto characters above 255 as well.
    if (sub->wide && re->any_ic)
        refuse("a case-blind match on a str with a character above 255");
}

static int64_t* new_caps(uint32_t ngroups) {
    uint32_t n = (ngroups + 1) * 2;
    int64_t* c = (int64_t*)alloc_raw(((size_t)n + 1) * 8);
    c[0] = n;
    return c + 1;
}

// One attempt at `at`, or a search from it, by the interpreter. Fills m.caps on success.
static bool interpret(Regex* re, M& m, int64_t at, bool search) {
    uint32_t ncap = (re->ngroups + 1) * 2;
    for (int64_t p = at;; p++) {
        if (search) {
            // Skip to where a match can start.
            if (re->prefix && !m.wide && !m.must_advance) {
                uint32_t k = O(re->prefix)->aux;
                if (m.end - p < k) return false;
                const void* f =
                    memmem(m.s8 + p, (size_t)(m.end - p), ((Bytes*)re->prefix)->d, k);
                if (!f) return false;
                p = (const uint8_t*)f - m.s8;
            } else if (!re->can_be_empty) {
                while (p < m.end) {
                    uint32_t c = sat(m, p);
                    if (c < 256 ? (re->first[c >> 6] >> (c & 63) & 1) : re->first_hi)
                        break;
                    p++;
                }
                if (p >= m.end) return false;
            }
        }
        for (uint32_t k = 0; k < ncap; k++) m.caps[k] = -1;
        m.lastindex = -1;
        for (uint32_t k = 0; k < re->nreps; k++) {
            m.reps[k].count = 0;
            m.reps[k].last = -1;
        }
        m.start = at;
        m.caps[0] = p;
        bool adv = m.must_advance;
        if (p != at) m.must_advance = false;
        bool ok = run(m, re->prog, p);
        m.must_advance = adv;
        if (ok) { m.caps[0] = p; return true; }
        if (!search || p >= m.end) return false;
        if (re->anchored) return false;
        m.must_advance = false;
    }
}

// JADART_RX_CHECK: the pattern, with what is not plain ASCII as its number.
RT_NORETURN RT_COLD static void rx_differs(const Regex* re) {
    static RT_TLS char msg[240];
    int n = snprintf(msg, sizeof msg,
                     "a written matcher and the interpreter differ (flags %lld): ",
                     (long long)re->flags);
    uint32_t len = O(re->pattern)->aux;
    for (uint32_t i = 0; i < len && n < (int)sizeof msg - 16; i++) {
        uint32_t c = re->is_bytes ? ((Bytes*)re->pattern)->d[i] : ch_at(re->pattern, i);
        if (c >= 32 && c < 127) msg[n++] = (char)c;
        else n += snprintf(msg + n, 14, "\\u{%x}", (unsigned)c);
    }
    msg[n] = 0;
    if (g_rx_check == 2) {
        fprintf(stderr, "jadart: %s\n", msg);
        abort();
    }
    refuse(msg);
}

// JADART_RX_CHECK: the matcher's answer into spans of its own, then the interpreter's
// on the same call, which is the one that counts. They have to agree on whether there
// is a match, on every span and on lastindex.
static bool rx_checked(Regex* re, M& m, int64_t at, bool search, int mode) {
    uint32_t ncap = (re->ngroups + 1) * 2;
    int64_t* got = ncap <= 64 ? (int64_t*)alloca((size_t)ncap * 8)
                              : (int64_t*)alloc_raw((size_t)ncap * 8);
    int64_t lastindex = -1;
    bool found = m.wide ? m.gen->on32(m.s32, m.end, at, mode, got, &lastindex) != 0
                        : m.gen->on8(m.s8, m.end, at, mode, got, &lastindex) != 0;
    bool want = interpret(re, m, at, search);
    bool same = found == want;
    if (same && found) {
        same = lastindex == m.lastindex;
        for (uint32_t k = 0; same && k < ncap; k++) same = got[k] == m.caps[k];
    }
    if (!same) rx_differs(re);
    g_rx_stat[0]++;
    return want;
}

// One attempt at `at`, or a search from it. Fills m.caps on success. A pattern with a
// matcher of its own for this kind of text is answered by it: the spans and lastindex
// `interpret` would leave. (`at` is within the text: match_impl and scan see to it.)
static bool attempt(Regex* re, M& m, int64_t at, bool search) {
    if (!m.gen) {
        if (RT_UNLIKELY(g_rx_check)) g_rx_stat[1]++;
        return interpret(re, m, at, search);
    }
    int mode = (search ? 1 : 0) | (m.match_all ? 2 : 0) | (m.must_advance ? 4 : 0);
    if (RT_UNLIKELY(g_rx_check)) return rx_checked(re, m, at, search, mode);
    return m.wide ? m.gen->on32(m.s32, m.end, at, mode, m.caps, &m.lastindex) != 0
                  : m.gen->on8(m.s8, m.end, at, mode, m.caps, &m.lastindex) != 0;
}

// `room` is where the spans go when they fit (their count, then two for each group and
// the whole): a match that fails then leaves nothing in the arena.
enum { CAPS_ROOM = 36 };
static void init_m(Regex* re, const Subject& sub, M* m, int64_t endpos, int64_t* room) {
    m->s8 = sub.s8; m->s32 = sub.s32; m->wide = sub.wide;
    m->beg = 0; m->end = endpos;
    uint32_t ncap = (re->ngroups + 1) * 2;
    if (ncap < CAPS_ROOM) { room[0] = ncap; m->caps = room + 1; }
    else m->caps = new_caps(re->ngroups);
    m->gen = re->gen && (sub.wide ? re->gen->on32 != 0 : re->gen->on8 != 0) ? re->gen : 0;
    // The pattern's own matcher counts the rounds of its repeats itself.
    m->reps = re->nreps && (!m->gen || g_rx_check)
        ? (RepState*)alloc_raw((size_t)re->nreps * sizeof(RepState)) : 0;
    m->must_advance = false; m->match_all = false; m->ascii = re->ascii;
    m->depth = 0; m->steps = 0;
    m->lastindex = -1;
}

static Val new_match(Regex* re, const Subject& sub, const M& m, int64_t pos,
                     int64_t endpos) {
    uint32_t ncap = (re->ngroups + 1) * 2;
    Match* mo = (Match*)alloc(sizeof(Match) + ((size_t)ncap - 2) * 8);
    hdr(&mo->h, K_MATCH, K_MATCH, re->ngroups);
    mo->re = (Val)re; mo->string = sub.s; mo->pos = pos; mo->endpos = endpos;
    mo->given = sub.given;
    mo->lastindex = m.lastindex;
    cpy(mo->caps, m.caps, (size_t)ncap * 8);
    return (Val)mo;
}

static Regex* as_re(Val v) {
    if (!is_kind(v, K_REGEX)) v = re_cached(v, 0);
    return (Regex*)v;
}

static void span_args(const Subject& sub, Val posv, Val endv, int64_t* pos,
                      int64_t* endpos) {
    // None is no number here: Python says TypeError to it, as to_i64 does.
    int64_t p = posv ? to_i64(posv, "pos") : 0;
    int64_t e = endv ? to_i64(endv, "endpos") : sub.n;
    if (p < 0) p = 0;
    if (p > sub.n) p = sub.n;
    if (e < 0) e = 0;
    if (e > sub.n) e = sub.n;
    *pos = p; *endpos = e;
}

static Val match_impl(Val rev, Val s, Val posv, Val endv,
                      int mode) {  // 0 match 1 search 2 full
    Regex* re = as_re(rev);
    Subject sub;
    subject(re, s, &sub);
    int64_t pos, endpos;
    span_args(sub, posv, endv, &pos, &endpos);
    // sre then matches what can be empty and fails the rest.
    if (pos > endpos) refuse("a match that starts past its end");
    M m;
    int64_t room[CAPS_ROOM];
    init_m(re, sub, &m, endpos, room);
    m.match_all = mode == 2;
    if (!attempt(re, m, pos, mode == 1)) return vNone;
    return new_match(re, sub, m, pos, endpos);
}

Val re_match(Val re, Val s, Val pos, Val endpos) {
    return match_impl(re, s, pos, endpos, 0);
}
Val re_search(Val re, Val s, Val pos, Val endpos) {
    return match_impl(re, s, pos, endpos, 1);
}
Val re_fullmatch(Val re, Val s, Val pos, Val endpos) {
    return match_impl(re, s, pos, endpos, 2);
}

static Val piece(const Subject& sub, int64_t a, int64_t b) {
    if (a < 0 || b < 0) return 0;
    if (O(sub.s)->kind == K_BYTES) return bytes_new(sub.s8 + a, (size_t)(b - a));
    return str_slice(sub.s, a, b);
}

// Every match from `pos` on, as sre scans: the next search starts where the last
// match ended, and may not be empty there if the last one was.
template <class F>
static void scan(Regex* re, const Subject& sub, int64_t pos, int64_t endpos, F f) {
    M m;
    int64_t room[CAPS_ROOM];
    init_m(re, sub, &m, endpos, room);
    int64_t at = pos;
    bool adv = false;
    while (at <= endpos) {
        m.must_advance = adv;
        m.steps = 0;
        if (!attempt(re, m, at, true)) break;
        if (!f(m)) break;
        int64_t e = m.caps[1];
        adv = e == m.caps[0];
        at = e;
    }
}

Val re_findall(Val rev, Val s, Val posv, Val endv) {
    Regex* re = as_re(rev);
    Subject sub;
    subject(re, s, &sub);
    int64_t pos, endpos;
    span_args(sub, posv, endv, &pos, &endpos);
    Val out = list_new(4);
    Val empty = re->is_bytes ? g_empty_bytes : g_empty_str;
    scan(re, sub, pos, endpos, [&](M& m) {
        if (re->ngroups == 0) list_push(out, piece(sub, m.caps[0], m.caps[1]));
        else if (re->ngroups == 1) {
            Val g = piece(sub, m.caps[2], m.caps[3]);
            list_push(out, g ? g : empty);
        } else {
            Val t = tuple_new(re->ngroups);
            for (uint32_t k = 0; k < re->ngroups; k++) {
                Val g = piece(sub, m.caps[2 + k * 2], m.caps[3 + k * 2]);
                TU(t)->d[k] = g ? g : empty;
            }
            list_push(out, t);
        }
        return true;
    });
    return out;
}

Val re_finditer(Val rev, Val s, Val posv, Val endv) {
    Regex* re = as_re(rev);
    Subject sub;
    subject(re, s, &sub);
    int64_t pos, endpos;
    span_args(sub, posv, endv, &pos, &endpos);
    Val out = list_new(4);
    scan(re, sub, pos, endpos, [&](M& m) {
        list_push(out, new_match(re, sub, m, pos, endpos));
        return true;
    });
    return iter_obj(out);
}

// The replacement text of `sub`, read as sre reads it: (literal, group) pieces.
struct Tmpl { Val* lits; int32_t* groups; uint32_t n; };

static void parse_template(Regex* re, Val repl, Tmpl* t) {
    bool by = re->is_bytes;
    uint32_t n = O(repl)->aux;
    auto chr = [&](uint32_t i) -> uint32_t {
        return by ? ((Bytes*)repl)->d[i] : ch_at(repl, i);
    };
    uint32_t cap = 8;
    t->lits = (Val*)alloc_raw(cap * 8);
    t->groups = (int32_t*)alloc_raw(cap * 4);
    t->n = 0;
    Buf cur;
    size_t bn = 0;
    uint8_t* bbuf = by ? (uint8_t*)alloc_raw(n + 1) : 0;
    auto put = [&](uint32_t c) { if (by) bbuf[bn++] = (uint8_t)c; else cur.ch(c); };
    auto flush = [&](int32_t group) {
        if (t->n == cap) {
            Val* nl = (Val*)alloc_raw((size_t)cap * 2 * 8);
            int32_t* ng = (int32_t*)alloc_raw((size_t)cap * 2 * 4);
            cpy(nl, t->lits, (size_t)cap * 8); cpy(ng, t->groups, (size_t)cap * 4);
            t->lits = nl; t->groups = ng; cap *= 2;
        }
        t->lits[t->n] = by ? bytes_new(bbuf, bn) : cur.done();
        t->groups[t->n] = group;
        t->n++;
        bn = 0;
        cur = Buf();
    };
    for (uint32_t i = 0; i < n; i++) {
        uint32_t c = chr(i);
        if (c != '\\') { put(c); continue; }
        if (++i >= n) refuse("a replacement that ends in a backslash");
        c = chr(i);
        if (c == 'g') {
            if (i + 1 >= n || chr(i + 1) != '<')
                refuse("a bad group reference in a replacement");
            uint32_t j = i + 2;
            char name[128];
            size_t k = 0;
            while (j < n && chr(j) != '>') {
                if (chr(j) >= 128 || k + 1 >= sizeof name)
                    refuse("a bad group reference in a replacement");
                name[k++] = (char)chr(j++);
            }
            if (j >= n || !k) refuse("a bad group reference in a replacement");
            name[k] = 0;
            int64_t g = -1;
            bool digits = true;
            for (size_t x = 0; x < k; x++)
                if (name[x] < '0' || name[x] > '9') digits = false;
            if (digits) g = atol(name);
            else {
                Val gv = re->names ? dict_find(D(re->names), str_c(name)) : 0;
                if (!gv) refuse("an unknown group name in a replacement");
                g = as_i(gv);
            }
            if (g > re->ngroups) refuse("an invalid group reference in a replacement");
            flush((int32_t)g);
            i = j;
        } else if (c == '0') {
            uint32_t v = 0;
            int k = 0;
            while (k < 2 && i + 1 < n && chr(i + 1) >= '0' && chr(i + 1) <= '7') {
                v = v * 8 + (chr(++i) - '0');
                k++;
            }
            put(v);
        } else if (c >= '1' && c <= '9') {
            uint32_t g = c - '0';
            bool octal = false;
            if (i + 1 < n && chr(i + 1) >= '0' && chr(i + 1) <= '9') {
                uint32_t d2 = chr(i + 1);
                if (c <= '7' && d2 <= '7' && i + 2 < n && chr(i + 2) >= '0'
                    && chr(i + 2) <= '7') {
                    uint32_t v = (c - '0') * 64 + (d2 - '0') * 8 + (chr(i + 2) - '0');
                    if (v > 0377) refuse("an octal escape out of range in a replacement");
                    put(v);
                    i += 2;
                    octal = true;
                } else {
                    g = g * 10 + (d2 - '0');
                    i++;
                }
            }
            if (!octal) {
                if (g > re->ngroups)
                    refuse("an invalid group reference in a replacement");
                flush((int32_t)g);
            }
        } else {
            switch (c) {
            case 'a': put(7); break;
            case 'b': put(8); break;
            case 'f': put(12); break;
            case 'n': put(10); break;
            case 'r': put(13); break;
            case 't': put(9); break;
            case 'v': put(11); break;
            case '\\': put('\\'); break;
            default:
                if (c < 128 && ((c | 32) >= 'a' && (c | 32) <= 'z'))
                    refuse("a bad escape in a replacement");
                put('\\'); put(c);
            }
        }
    }
    flush(-1);
}

static Val sub_impl(Val rev, Val repl, Val s, Val countv, bool want_n) {
    Regex* re = as_re(rev);
    Subject sub;
    subject(re, s, &sub);
    int64_t count = countv ? to_i64(countv, "count") : 0;
    if (count < 0) count = 0;  // as sre: a negative count replaces nothing... see below
    if (is_int(repl) || is_kind(repl, K_NONE) || is_kind(repl, K_BOOL)
        || is_kind(repl, K_FLOAT) || is_kind(repl, K_BIG))
        raise_msg(E_TypeError, "a replacement that is neither text nor a function");
    bool callable =
        O(repl)->kind != K_STR && O(repl)->kind != K_BYTES && O(repl)->kind != K_STRSUB;
    Tmpl t;
    t.n = 0;
    bool literal = false;
    Val lit = 0;
    if (!callable) {
        if (is_kind(repl, K_STRSUB)) repl = unwrap(repl);
        if (re->is_bytes != is_kind(repl, K_BYTES))
            raise_msg(E_TypeError, "the replacement and the pattern differ in kind");
        bool has_bs = false;
        for (uint32_t i = 0; i < O(repl)->aux && !has_bs; i++)
            has_bs = (re->is_bytes ? ((Bytes*)repl)->d[i] : ch_at(repl, i)) == '\\';
        if (!has_bs) { literal = true; lit = repl; }
        else parse_template(re, repl, &t);
    }
    Val parts = list_new(8);
    int64_t i = 0, done = 0;
    bool by = re->is_bytes;
    Val empty = by ? g_empty_bytes : g_empty_str;
    if (countv && to_i64(countv, "count") < 0) {
        // sre runs its loop only while `!count || n < count`: a negative count never.
        return want_n ? tuple2(s, mk_int(0)) : s;
    }
    scan(re, sub, 0, sub.n, [&](M& m) {
        int64_t b = m.caps[0], e = m.caps[1];
        if (i < b) list_push(parts, piece(sub, i, b));
        if (callable) {
            Val mo = new_match(re, sub, m, 0, sub.n);
            Val r = back1(repl, mo);
            if (is_kind(r, K_STRSUB)) r = unwrap(r);
            if (r != vNone) {       // None stands for nothing, as in sre
                if (by ? !is_kind(r, K_BYTES) : !is_kind(r, K_STR))
                    raise_msg(E_TypeError,
                              "expected str instance from the replacement function");
                list_push(parts, r);
            }
        } else if (literal) list_push(parts, lit);
        else {
            for (uint32_t k = 0; k < t.n; k++) {
                if (O(t.lits[k])->aux) list_push(parts, t.lits[k]);
                int32_t g = t.groups[k];
                if (g >= 0) {
                    Val gv = piece(sub, m.caps[g * 2], m.caps[g * 2 + 1]);
                    if (gv) list_push(parts, gv);
                }
            }
        }
        i = e;
        done++;
        return !(count && done >= count);
    });
    if (done == 0) return want_n ? tuple2(sub.s, mk_int(0)) : sub.s;
    if (i < sub.n) list_push(parts, piece(sub, i, sub.n));
    Val r = m_join(empty, parts);
    return want_n ? tuple2(r, mk_int(done)) : r;
}

Val re_sub(Val re, Val repl, Val s, Val count) {
    return sub_impl(re, repl, s, count, false);
}
Val re_subn(Val re, Val repl, Val s, Val count) {
    return sub_impl(re, repl, s, count, true);
}

Val re_split(Val rev, Val s, Val maxv) {
    Regex* re = as_re(rev);
    Subject sub;
    subject(re, s, &sub);
    int64_t maxsplit = maxv ? to_i64(maxv, "maxsplit") : 0;
    Val out = list_new(4);
    if (maxsplit < 0) { list_push(out, sub.s); return out; }
    int64_t last = 0, done = 0;
    scan(re, sub, 0, sub.n, [&](M& m) {
        list_push(out, piece(sub, last, m.caps[0]));
        for (uint32_t k = 1; k <= re->ngroups; k++) {
            Val g = piece(sub, m.caps[k * 2], m.caps[k * 2 + 1]);
            list_push(out, g ? g : vNone);
        }
        last = m.caps[1];
        done++;
        return !(maxsplit && done >= maxsplit);
    });
    list_push(out, piece(sub, last, sub.n));
    return out;
}

// ------------------------------------------------------------------ match objects

static int64_t group_index(Match* mo, Val g) {
    if (is_int(g) || is_kind(g, K_BOOL) || is_kind(g, K_INTSUB)) {
        int64_t i = to_i64(g, "group");
        if (i < 0 || i > (int64_t)O((Val)mo)->aux)
            raise_msg(E_IndexError, "no such group");
        return i;
    }
    Regex* re = (Regex*)mo->re;
    if (is_kind(g, K_STR) && re->names) {
        Val v = dict_find(D(re->names), g);
        if (v) return as_i(v);
    }
    raise_msg(E_IndexError, "no such group");
}

static Val group_text(Match* mo, int64_t i, Val dflt) {
    int64_t a = mo->caps[i * 2], b = mo->caps[i * 2 + 1];
    if (a < 0 || b < 0) return dflt;
    if (O(mo->string)->kind == K_BYTES)
        return bytes_new(((Bytes*)mo->string)->d + a, (size_t)(b - a));
    return str_slice(mo->string, a, b);
}

static Match* as_match(Val v, uint32_t attr) {
    if (!is_kind(v, K_MATCH)) raise_attr(v, attr);
    return (Match*)v;
}

Val match_group(Val m, Val g) {
    Match* mo = as_match(m, A_group);
    return group_text(mo, group_index(mo, g), vNone);
}
Val match_groupn(Val m, const Val* g, int n) {
    Match* mo = as_match(m, A_group);
    if (n == 0) return group_text(mo, 0, vNone);
    if (n == 1) return match_group(m, g[0]);
    Val t = tuple_new((uint32_t)n);
    for (int i = 0; i < n; i++)
        TU(t)->d[i] = group_text(mo, group_index(mo, g[i]), vNone);
    return t;
}
Val match_groups(Val m, Val dflt) {
    Match* mo = as_match(m, A_groups);
    uint32_t n = O(m)->aux;
    Val t = tuple_new(n);
    for (uint32_t i = 0; i < n; i++)
        TU(t)->d[i] = group_text(mo, i + 1, dflt ? dflt : vNone);
    return n ? t : g_empty_tuple;
}
Val match_start(Val m, Val g) {
    Match* mo = as_match(m, A_start);
    return mk_int(mo->caps[group_index(mo, g ? g : mk_int(0)) * 2]);
}
Val match_end(Val m, Val g) {
    Match* mo = as_match(m, A_end);
    return mk_int(mo->caps[group_index(mo, g ? g : mk_int(0)) * 2 + 1]);
}
Val match_span(Val m, Val g) {
    Match* mo = as_match(m, A_span);
    int64_t i = group_index(mo, g ? g : mk_int(0));
    return tuple2(mk_int(mo->caps[i * 2]), mk_int(mo->caps[i * 2 + 1]));
}
Val match_getitem(Val m, Val g) { return match_group(m, g); }

Val m_group(Val self) {
    if (RT_LIKELY(is_kind(self, K_MATCH))) return group_text((Match*)self, 0, vNone);
    USER0(A_group);
    raise_attr(self, A_group);
}
Val m_group(Val self, Val g) {
    if (RT_LIKELY(is_kind(self, K_MATCH))) return match_group(self, g);
    USER1(A_group, g);
    raise_attr(self, A_group);
}
Val m_group(Val self, Val g, Val g2) {
    USER2(A_group, g, g2);
    Val v[2] = {g, g2};
    return match_groupn(self, v, 2);
}
Val m_group(Val self, Val g, Val g2, Val g3) {
    USER3(A_group, g, g2, g3);
    Val v[3] = {g, g2, g3};
    return match_groupn(self, v, 3);
}
Val m_groups(Val self) { USER0(A_groups); return match_groups(self, 0); }
Val m_groups(Val self, Val d) { USER1(A_groups, d); return match_groups(self, d); }
Val m_start(Val self) { USER0(A_start); return match_start(self, 0); }
Val m_start(Val self, Val g) { USER1(A_start, g); return match_start(self, g); }
Val m_end(Val self) { USER0(A_end); return match_end(self, 0); }
Val m_end(Val self, Val g) { USER1(A_end, g); return match_end(self, g); }
Val m_span(Val self) { USER0(A_span); return match_span(self, 0); }
Val m_span(Val self, Val g) { USER1(A_span, g); return match_span(self, g); }

static Val need_re(Val self, uint32_t attr) {
    if (!is_kind(self, K_REGEX)) raise_attr(self, attr);
    return self;
}
Val m_match(Val self, Val s) {
    if (RT_LIKELY(is_kind(self, K_REGEX))) return match_impl(self, s, 0, 0, 0);
    USER1(A_match, s);
    raise_attr(self, A_match);
}
Val m_match(Val self, Val s, Val p) {
    USER2(A_match, s, p);
    return match_impl(need_re(self, A_match), s, p, 0, 0);
}
Val m_match(Val self, Val s, Val p, Val e) {
    USER3(A_match, s, p, e);
    return match_impl(need_re(self, A_match), s, p, e, 0);
}
Val m_search(Val self, Val s) {
    if (RT_LIKELY(is_kind(self, K_REGEX))) return match_impl(self, s, 0, 0, 1);
    USER1(A_search, s);
    raise_attr(self, A_search);
}
Val m_search(Val self, Val s, Val p) {
    USER2(A_search, s, p);
    return match_impl(need_re(self, A_search), s, p, 0, 1);
}
Val m_search(Val self, Val s, Val p, Val e) {
    USER3(A_search, s, p, e);
    return match_impl(need_re(self, A_search), s, p, e, 1);
}
Val m_fullmatch(Val self, Val s) {
    USER1(A_fullmatch, s);
    return match_impl(need_re(self, A_fullmatch), s, 0, 0, 2);
}
Val m_fullmatch(Val self, Val s, Val p) {
    USER2(A_fullmatch, s, p);
    return match_impl(need_re(self, A_fullmatch), s, p, 0, 2);
}
Val m_fullmatch(Val self, Val s, Val p, Val e) {
    USER3(A_fullmatch, s, p, e);
    return match_impl(need_re(self, A_fullmatch), s, p, e, 2);
}
Val m_findall(Val self, Val s) {
    USER1(A_findall, s);
    return re_findall(need_re(self, A_findall), s, 0, 0);
}
Val m_findall(Val self, Val s, Val p) {
    USER2(A_findall, s, p);
    return re_findall(need_re(self, A_findall), s, p, 0);
}
Val m_findall(Val self, Val s, Val p, Val e) {
    USER3(A_findall, s, p, e);
    return re_findall(need_re(self, A_findall), s, p, e);
}
Val m_finditer(Val self, Val s) {
    USER1(A_finditer, s);
    return re_finditer(need_re(self, A_finditer), s, 0, 0);
}
Val m_finditer(Val self, Val s, Val p) {
    USER2(A_finditer, s, p);
    return re_finditer(need_re(self, A_finditer), s, p, 0);
}
Val m_sub(Val self, Val repl, Val s) {
    USER2(A_sub, repl, s);
    return re_sub(need_re(self, A_sub), repl, s, 0);
}
Val m_sub(Val self, Val repl, Val s, Val c) {
    USER3(A_sub, repl, s, c);
    return re_sub(need_re(self, A_sub), repl, s, c);
}
Val m_subn(Val self, Val repl, Val s) {
    USER2(A_subn, repl, s);
    return re_subn(need_re(self, A_subn), repl, s, 0);
}
Val m_subn(Val self, Val repl, Val s, Val c) {
    USER3(A_subn, repl, s, c);
    return re_subn(need_re(self, A_subn), repl, s, c);
}
Val m_finditer(Val self, Val s, Val p, Val e) {
    USER3(A_finditer, s, p, e);
    return re_finditer(need_re(self, A_finditer), s, p, e);
}

Val re_attr(Val o, uint32_t attr) {
    if (O(o)->kind == K_REGEX) {
        Regex* re = (Regex*)o;
        if (attr == A_pattern) return re->pattern;
        if (attr == A_flags) return mk_int(re->flags);
        if (attr == A_groups) return mk_int(re->ngroups);
        return 0;
    }
    Match* mo = (Match*)o;
    switch (attr) {
    case A_string: return mo->given;
    case A_re: return mo->re;
    case A_pos: return mk_int(mo->pos);
    case A_endpos: return mk_int(mo->endpos);
    case A_lastindex: return mo->lastindex < 0 ? vNone : mk_int(mo->lastindex);
    case A_lastgroup: {
        if (mo->lastindex < 0) return vNone;
        Regex* re = (Regex*)mo->re;
        if (!re->names) return vNone;
        Dict* d = D(re->names);
        for (uint32_t i = 0; i < d->n; i++)
            if (d->e[i].k && d->e[i].v == mk_int(mo->lastindex)) return d->e[i].k;
        return vNone;
    }
    default: return 0;
    }
}

}  // namespace rt

// JADART_RX_CHECK: how many attempts a written matcher answered with the interpreter
// beside it (which 0), and how many the interpreter answered alone (which 1).
#pragma GCC visibility push(default)
extern "C" uint64_t jd_rx_stat(int which) { return rt::g_rx_stat[which & 1]; }
#pragma GCC visibility pop
