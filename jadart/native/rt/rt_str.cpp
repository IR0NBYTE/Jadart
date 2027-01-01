// str and bytes: their methods, repr, str(), format() and the % operator.
//
// Characters above 255 are carried and compared. Of their class and case the runtime
// knows what the running Python told it (jd_chars): which are \w, \d and \s, and what
// each becomes under lower() and upper(). Unicode's tables change with the version of
// Python, so none are written here; a method that needs what was not told refuses.
#include "rt_int.h"
#include <math.h>

namespace rt {

// ------------------------------------------------------------------ character classes

// One byte for each character: CC_KNOWN where Python told, and then what it said.
enum : uint8_t { CC_WORD = 1, CC_DECIMAL = 2, CC_SPACE = 4, CC_LOWER_MANY = 8,
                 CC_UPPER_MANY = 16, CC_KNOWN = 128 };
static const uint32_t CC_END = 0x110000;
static uint8_t* g_cc = 0;
struct CaseEnt { uint32_t c, to; };
static CaseEnt* g_case[2] = {0, 0};         // lower, upper: sorted by c
static uint32_t g_ncase[2] = {0, 0}, g_capcase[2] = {0, 0};
static bool g_case_bad = false;

static RT_INLINE uint32_t rd32(const uint8_t* p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16)
           | ((uint32_t)p[3] << 24);
}

// What Python says of the characters first .. first + n - 1, all above 255: a byte of
// CC_* each, and the one character each becomes under lower() and under upper(), four
// bytes each with the low byte first. Told in rising order. False where it cannot be
// kept; the runtime then knows nothing of these characters, which is safe.
bool chars_told(uint32_t first, uint32_t n, const uint8_t* cls, const uint8_t* lower,
                const uint8_t* upper) {
    if (first < 256 || first > CC_END || n > CC_END - first) return false;
    if (!g_cc) g_cc = (uint8_t*)calloc(CC_END, 1);
    if (!g_cc) return false;
    const uint8_t* to[2] = {lower, upper};
    for (int k = 0; k < 2; k++) {
        for (uint32_t i = 0; i < n; i++) {
            uint32_t c = first + i, t = rd32(to[k] + (size_t)i * 4);
            if (t == c) continue;
            if (g_ncase[k] && g_case[k][g_ncase[k] - 1].c >= c) g_case_bad = true;
            if (g_ncase[k] == g_capcase[k]) {
                uint32_t cap = g_capcase[k] ? g_capcase[k] * 2 : 2048;
                CaseEnt* more =
                    (CaseEnt*)realloc(g_case[k], (size_t)cap * sizeof(CaseEnt));
                if (!more) { g_case_bad = true; return false; }
                g_case[k] = more; g_capcase[k] = cap;
            }
            g_case[k][g_ncase[k]++] = CaseEnt{c, t};
        }
    }
    for (uint32_t i = 0; i < n; i++) g_cc[first + i] = (uint8_t)(cls[i] | CC_KNOWN);
    return true;
}

static RT_INLINE bool c_space(uint32_t c) {
    if (c < 128) return c == ' ' || (c >= 9 && c <= 13) || (c >= 28 && c <= 31);
    if (c > 255 && g_cc && c < CC_END && (g_cc[c] & CC_KNOWN)) return g_cc[c] & CC_SPACE;
    return c == 0x85 || c == 0xa0 || c == 0x1680 || (c >= 0x2000 && c <= 0x200a)
        || c == 0x2028 || c == 0x2029 || c == 0x202f || c == 0x205f || c == 0x3000;
}
RT_NORETURN static void no_tables(const char* what) {
    static RT_TLS char m[100];
    snprintf(m, sizeof m, "%s of a character above 255", what);
    refuse(m);
}
// What Python said of a character above 255, or the call is given up.
static RT_INLINE uint8_t c_told(uint32_t c, const char* what) {
    if (!g_cc || c >= CC_END || !(g_cc[c] & CC_KNOWN)) no_tables(what);
    return g_cc[c];
}
// What a character above 255 becomes under lower() (up false) or upper().
static uint32_t c_case(uint32_t c, bool up) {
    uint8_t told = c_told(c, up ? "upper" : "lower");
    if (g_case_bad) no_tables(up ? "upper" : "lower");
    if (told & (up ? CC_UPPER_MANY : CC_LOWER_MANY))
        refuse(up ? "upper of a character that becomes several"
                  : "lower of a character that becomes several");
    // The capital sigma becomes one of two letters by what stands around it.
    if (!up && c == 0x3a3) refuse("lower of a capital sigma");
    const CaseEnt* e = g_case[up];
    uint32_t lo = 0, hi = g_ncase[up];
    while (lo < hi) {
        uint32_t mid = (lo + hi) >> 1;
        if (e[mid].c < c) lo = mid + 1; else hi = mid;
    }
    return lo < g_ncase[up] && e[lo].c == c ? e[lo].to : c;
}
static bool c_alpha(uint32_t c, const char* what) {
    if (c < 128) return (c | 32) >= 'a' && (c | 32) <= 'z';
    if (c > 255) no_tables(what);
    return c == 0xaa || c == 0xb5 || c == 0xba || (c >= 0xc0 && c != 0xd7 && c != 0xf7);
}
static bool c_decimal(uint32_t c, const char* what) {
    if (c < 128) return c >= '0' && c <= '9';
    if (c > 255) return c_told(c, what) & CC_DECIMAL;
    return false;
}
static bool c_digit(uint32_t c, const char* what) {
    if (c < 128) return c >= '0' && c <= '9';
    if (c > 255) no_tables(what);
    return c == 0xb2 || c == 0xb3 || c == 0xb9;
}
static bool c_alnum(uint32_t c, const char* what) {
    if (c < 128) return ((c | 32) >= 'a' && (c | 32) <= 'z') || (c >= '0' && c <= '9');
    if (c > 255) return c_told(c, what) & CC_WORD;      // \w is alphanumeric or '_'
    return c_alpha(c, what) || c_digit(c, what) || (c >= 0xbc && c <= 0xbe);
}
static bool c_upper(uint32_t c, const char* what) {
    if (c < 128) return c >= 'A' && c <= 'Z';
    if (c > 255) no_tables(what);
    return c >= 0xc0 && c <= 0xde && c != 0xd7;
}
static bool c_lower(uint32_t c, const char* what) {
    if (c < 128) return c >= 'a' && c <= 'z';
    if (c > 255) no_tables(what);
    return c == 0xaa || c == 0xb5 || c == 0xba || (c >= 0xdf && c != 0xf7);
}
static bool c_printable(uint32_t c) {
    if (c < 128) return c >= 32 && c != 127;
    if (c > 255) no_tables("repr");
    return c > 0xa0 && c != 0xad;
}
// The classes a regular expression asks for (rt_re.cpp).
bool re_is_word(uint32_t c) { return c == '_' || c_alnum(c, "\\w"); }
bool re_is_digit(uint32_t c) { return c_decimal(c, "\\d"); }
bool re_is_space(uint32_t c) { return c_space(c); }
uint32_t re_lower(uint32_t c) {
    if (c < 128) return c >= 'A' && c <= 'Z' ? c + 32 : c;
    if (c > 255) no_tables("a case-blind match");
    if (c == 0xb5 || c == 0xdf || c == 0xff) no_tables("a case-blind match");
    return c_upper(c, "") ? c + 32 : c;
}

static Val text(Val v, const char* what) {      // the str of a str or of its subclass
    if (!is_int(v)) {
        if (O(v)->kind == K_STR) return v;
        if (O(v)->kind == K_STRSUB) return ((StrSub*)v)->v;
    }
    raise_msg(E_TypeError, what);
}
static RT_INLINE bool is_bytes(Val v) { return is_kind(v, K_BYTES); }
static RT_INLINE const uint8_t* np(Val s) { return (const uint8_t*)S(s)->d; }

// A new value of the kind of `like` (str or bytes) from Latin-1 bytes.
static Val same_kind(Val like, const uint8_t* p, size_t n) {
    return is_bytes(like) ? bytes_new(p, n) : str_new((const char*)p, n);
}
static Val sub_of(Val s, int64_t a, int64_t b) {
    if (is_bytes(s)) return bytes_new(((Bytes*)s)->d + a, (size_t)(b > a ? b - a : 0));
    return str_slice(s, a, b);
}
static RT_INLINE uint32_t at(Val s, uint32_t i) {
    return is_bytes(s) ? ((Bytes*)s)->d[i] : ch_at(s, i);
}
static RT_INLINE bool narrow(Val s) { return is_bytes(s) || !is_wide(s); }

// str or bytes, the same kind for the two sides.
static Val operand(Val self, Val v, const char* what) {
    if (is_bytes(self)) {
        if (is_bytes(v)) return v;
        if (is_kind(v, K_BYTEARRAY)) refuse("a bytearray as an operand");
        raise_msg(E_TypeError, what);
    }
    return text(v, what);
}

static bool match_at(Val s, int64_t i, Val sub) {       // sub fits at i: caller checked
    uint32_t m = slen(sub);
    if (narrow(s) && narrow(sub)) return memcmp(np(s) + i, np(sub), m) == 0;
    for (uint32_t j = 0; j < m; j++)
        if (at(s, (uint32_t)i + j) != at(sub, j)) return false;
    return true;
}

static int64_t find_in(Val s, Val sub, int64_t lo, int64_t hi, bool reverse) {
    int64_t m = slen(sub);
    if (hi - lo < m) return -1;
    if (m == 0) return reverse ? hi : lo;
    if (!reverse) {
        if (narrow(s) && narrow(sub)) {
            const uint8_t* h = np(s);
            const uint8_t* nd = np(sub);
            if (m == 1) {
                const void* p = memchr(h + lo, nd[0], (size_t)(hi - lo));
                return p ? (const uint8_t*)p - h : -1;
            }
            if (hi - lo <= 64) {
                // A short text: looked through here, where memmem would still be
                // getting ready.
                const uint8_t* last = h + hi - m;
                uint8_t c0 = nd[0], c1 = nd[1];
                for (const uint8_t* p = h + lo; p <= last; p++) {
                    if (p[0] != c0 || p[1] != c1) continue;
                    int64_t j = 2;
                    while (j < m && p[j] == nd[j]) j++;
                    if (j == m) return p - h;
                }
                return -1;
            }
            const void* p = memmem(h + lo, (size_t)(hi - lo), nd, (size_t)m);
            return p ? (const uint8_t*)p - h : -1;
        }
        for (int64_t i = lo; i + m <= hi; i++) if (match_at(s, i, sub)) return i;
        return -1;
    }
    for (int64_t i = hi - m; i >= lo; i--) if (match_at(s, i, sub)) return i;
    return -1;
}

static void bounds(Val s, Val start, Val end, int64_t* a, int64_t* b) {
    slice_bounds(start, end, slen(s), a, b);
}

Val str_find_raw(Val s, Val sub, int64_t lo, int64_t hi, bool reverse) {
#ifdef RT_COUNT
    COUNT(find);
    if (slen(sub) <= 1) COUNT(find_needle_1);
    else if (slen(sub) <= 7) COUNT(find_needle_7);
    else COUNT(find_needle_long);
    if (slen(s) <= 15) COUNT(find_hay_15); else COUNT(find_hay_long);
#endif
    return mk_int(find_in(s, sub, lo, hi, reverse));
}

// ------------------------------------------------------------------ strip, split, join

static Val strip_impl(Val self, Val chars, int mode) {      // 1 left, 2 right, 3 both
    Val s = is_bytes(self) ? self : text(self, "strip of something that is not a str");
    int64_t a = 0, b = slen(s);
    if (!chars || chars == vNone) {
        bool by = is_bytes(s);
        auto sp = [by](uint32_t c) {
            return by ? (c == ' ' || (c >= 9 && c <= 13)) : c_space(c);
        };
        if (mode & 1) while (a < b && sp(at(s, (uint32_t)a))) a++;
        if (mode & 2) while (b > a && sp(at(s, (uint32_t)b - 1))) b--;
    } else {
        Val cs = operand(s, chars, "strip arg must be None or str");
        uint32_t m = slen(cs);
        auto in = [&](uint32_t c) {
            for (uint32_t j = 0; j < m; j++) if (at(cs, j) == c) return true;
            return false;
        };
        if (mode & 1) while (a < b && in(at(s, (uint32_t)a))) a++;
        if (mode & 2) while (b > a && in(at(s, (uint32_t)b - 1))) b--;
    }
    if (a == 0 && b == slen(s)) return s;
    return sub_of(s, a, b);
}

Val m_strip(Val self) { USER0(A_strip); return strip_impl(self, 0, 3); }
Val m_strip(Val self, Val c) { USER1(A_strip, c); return strip_impl(self, c, 3); }
Val m_lstrip(Val self) { USER0(A_lstrip); return strip_impl(self, 0, 1); }
Val m_lstrip(Val self, Val c) { USER1(A_lstrip, c); return strip_impl(self, c, 1); }
Val m_rstrip(Val self) { USER0(A_rstrip); return strip_impl(self, 0, 2); }
Val m_rstrip(Val self, Val c) { USER1(A_rstrip, c); return strip_impl(self, c, 2); }

static Val split_impl(Val self, Val sepv, Val maxv, bool right) {
    Val s = is_bytes(self) ? self : text(self, "split of something that is not a str");
    // None is no number here: Python says TypeError to it, as to_i64 does.
    int64_t maxsplit = maxv ? to_i64(maxv, "maxsplit") : -1;
    if (maxsplit < 0) maxsplit = INT64_MAX;
    Val out = list_new(4);
    int64_t n = slen(s);
    bool by = is_bytes(s);
    if (!sepv || sepv == vNone) {
        auto sp = [by](uint32_t c) {
            return by ? (c == ' ' || (c >= 9 && c <= 13)) : c_space(c);
        };
        if (!right) {
            int64_t i = 0;
            while (true) {
                while (i < n && sp(at(s, (uint32_t)i))) i++;
                if (i >= n) break;
                if (maxsplit-- <= 0) {
                    int64_t e = n;
                    if (by) { list_push(out, sub_of(s, i, e)); break; }
                    list_push(out, sub_of(s, i, e));
                    break;
                }
                int64_t j = i;
                while (j < n && !sp(at(s, (uint32_t)j))) j++;
                list_push(out, sub_of(s, i, j));
                i = j;
            }
            return out;
        }
        int64_t i = n;
        while (true) {
            while (i > 0 && sp(at(s, (uint32_t)i - 1))) i--;
            if (i <= 0) break;
            if (maxsplit-- <= 0) { list_push(out, sub_of(s, 0, i)); break; }
            int64_t j = i;
            while (j > 0 && !sp(at(s, (uint32_t)j - 1))) j--;
            list_push(out, sub_of(s, j, i));
            i = j;
        }
        List* l = L(out);
        for (uint32_t x = 0, y = l->len; x + 1 < y; x++, y--) {
            Val t = l->d[x]; l->d[x] = l->d[y - 1]; l->d[y - 1] = t;
        }
        return out;
    }
    Val sep = operand(s, sepv, "must be str or None");
    int64_t m = slen(sep);
    if (m == 0) raise_msg(E_ValueError, "empty separator");
    if (!right) {
        int64_t i = 0;
        while (maxsplit-- > 0) {
            int64_t j = find_in(s, sep, i, n, false);
            if (j < 0) break;
            list_push(out, sub_of(s, i, j));
            i = j + m;
        }
        if (i == 0 && L(out)->len == 0 && !by) list_push(out, s);
        else list_push(out, sub_of(s, i, n));
        return out;
    }
    int64_t e = n;
    while (maxsplit-- > 0) {
        int64_t j = find_in(s, sep, 0, e, true);
        if (j < 0) break;
        list_push(out, sub_of(s, j + m, e));
        e = j;
    }
    list_push(out, sub_of(s, 0, e));
    List* l = L(out);
    for (uint32_t x = 0, y = l->len; x + 1 < y; x++, y--) {
        Val t = l->d[x]; l->d[x] = l->d[y - 1]; l->d[y - 1] = t;
    }
    return out;
}

Val m_split(Val self) { USER0(A_split); return split_impl(self, 0, 0, false); }
Val m_split(Val self, Val sep) {
    USER1(A_split, sep);
    if (is_kind(self, K_REGEX)) return re_split(self, sep, 0);
    return split_impl(self, sep, 0, false);
}
Val m_split(Val self, Val sep, Val mx) {
    USER2(A_split, sep, mx);
    if (is_kind(self, K_REGEX)) return re_split(self, sep, mx);
    return split_impl(self, sep, mx, false);
}
Val m_rsplit(Val self) { USER0(A_rsplit); return split_impl(self, 0, 0, true); }
Val m_rsplit(Val self, Val sep) {
    USER1(A_rsplit, sep);
    return split_impl(self, sep, 0, true);
}
Val m_rsplit(Val self, Val sep, Val mx) {
    USER2(A_rsplit, sep, mx);
    return split_impl(self, sep, mx, true);
}

Val m_splitlines(Val self) {
    USER0(A_splitlines);
    Val s = text(self, "splitlines of something that is not a str");
    Val out = list_new(4);
    int64_t n = slen(s), i = 0;
    auto brk = [](uint32_t c) {
        return c == '\n' || c == '\r' || c == 0x0b || c == 0x0c || c == 0x1c || c == 0x1d
            || c == 0x1e || c == 0x85 || c == 0x2028 || c == 0x2029;
    };
    while (i < n) {
        int64_t j = i;
        while (j < n && !brk(ch_at(s, (uint32_t)j))) j++;
        list_push(out, str_slice(s, i, j));
        if (j < n) {
            if (ch_at(s, (uint32_t)j) == '\r' && j + 1 < n
                && ch_at(s, (uint32_t)j + 1) == '\n')
                j++;
            j++;
        }
        i = j;
    }
    return out;
}

Val m_join(Val self, Val it) {
    USER1(A_join, it);
    if (is_bytes(self)) {
        Val l = (is_kind(it, K_LIST) || is_kind(it, K_TUPLE)) ? it : list_from(it);
        const Val* d = O(l)->kind == K_LIST ? L(l)->d : TU(l)->d;
        uint32_t cnt = O(l)->kind == K_LIST ? L(l)->len : O(l)->aux;
        size_t total = 0;
        for (uint32_t i = 0; i < cnt; i++) {
            if (!is_bytes(d[i]))
                raise_msg(E_TypeError, "sequence item: expected a bytes-like object");
            total += O(d[i])->aux;
        }
        total += (size_t)O(self)->aux * (cnt ? cnt - 1 : 0);
        Val r = bytes_new(0, total);
        uint8_t* o = ((Bytes*)r)->d;
        for (uint32_t i = 0; i < cnt; i++) {
            if (i) { cpy(o, ((Bytes*)self)->d, O(self)->aux); o += O(self)->aux; }
            cpy(o, ((Bytes*)d[i])->d, O(d[i])->aux);
            o += O(d[i])->aux;
        }
        return r;
    }
    Val sep = text(self, "join of something that is not a str");
    Val l = it;
    if (is_int(it)
        || !((O(it)->kind == K_LIST && !(O(it)->flags & F_OVR))
             || O(it)->kind == K_TUPLE))
        l = list_from(it);
    const Val* d = O(l)->kind == K_LIST ? L(l)->d : TU(l)->d;
    uint32_t cnt = O(l)->kind == K_LIST ? L(l)->len : O(l)->aux;
    if (cnt == 0) return g_empty_str;
    size_t total = 0;
    bool wide = is_wide(sep);
    for (uint32_t i = 0; i < cnt; i++) {
        Val x = d[i];
        if (RT_UNLIKELY(is_int(x) || O(x)->kind != K_STR)) {
            if (is_int(x) || O(x)->kind != K_STRSUB)
                raise_msg(E_TypeError, "sequence item: expected str instance");
            // An instance of a subclass of str joins as the text it holds: go on
            // over a copy of the items with those texts in their places.
            Val* u = (Val*)alloc_raw((size_t)cnt * 8);
            for (uint32_t j = 0; j < cnt; j++) {
                Val y = d[j];
                if (!is_int(y) && O(y)->kind == K_STRSUB) y = ((StrSub*)y)->v;
                u[j] = y;
            }
            d = u;
            x = d[i];
        }
        total += slen(x);
        wide |= is_wide(x);
    }
    if (cnt == 1) return d[0];
    uint32_t m = slen(sep);
    total += (size_t)m * (cnt - 1);
    if (!wide) {
        Val r = str_alloc(total, false);
        char* o = S(r)->d;
        for (uint32_t i = 0; i < cnt; i++) {
            if (i && m) { cpy(o, S(sep)->d, m); o += m; }
            uint32_t k = slen(d[i]);
            cpy(o, S(d[i])->d, k);
            o += k;
        }
        if (total == 0) return g_empty_str;
        if (total == 1) return g_chr[(uint8_t)S(r)->d[0]];
        return r;
    }
    Val r = str_alloc(total, true);
    uint32_t* w = (uint32_t*)S(r)->d;
    for (uint32_t i = 0; i < cnt; i++) {
        if (i) for (uint32_t j = 0; j < m; j++) *w++ = ch_at(sep, j);
        uint32_t k = slen(d[i]);
        for (uint32_t j = 0; j < k; j++) *w++ = ch_at(d[i], j);
    }
    return r;
}

// ------------------------------------------------------------------ search

static bool affix1(Val s, Val p, int64_t a, int64_t b, bool end) {
    int64_t m = slen(p);
    if (b - a < m) return false;
    return match_at(s, end ? b - m : a, p);
}

static Val affix(Val self, Val p, Val start, Val endv, bool end) {
    Val s =
        is_bytes(self) ? self : text(self, "startswith of something that is not a str");
    int64_t a, b;
    bounds(s, start, endv, &a, &b);
    // A start past the end matches nothing, not even the empty prefix. What is asked
    // for is looked at all the same, as Python looks: it may be no text.
    bool past = false;
    if (start && start != vNone) {
        if (!is_int(start) && O(start)->kind == K_BIG) past = !(O(start)->flags & F_NEG);
        else past = to_i64(start, "") > (int64_t)slen(s);
    }
    if (is_kind(p, K_TUPLE)) {
        for (uint32_t i = 0; i < O(p)->aux; i++) {
            Val x = operand(s, TU(p)->d[i], "tuple for startswith must only contain str");
            if (!past && affix1(s, x, a, b, end)) return vTrue;
        }
        return vFalse;
    }
    Val x = operand(s, p, "startswith first arg must be str or a tuple of str");
    return mk_bool(!past && affix1(s, x, a, b, end));
}

Val m_startswith(Val self, Val p) {
    if (RT_LIKELY(is_str(self) && is_str(p) && !is_wide(self) && !is_wide(p))) {
        uint32_t m = slen(p);
        return mk_bool(m <= slen(self) && memcmp(S(self)->d, S(p)->d, m) == 0);
    }
    USER1(A_startswith, p);
    return affix(self, p, 0, 0, false);
}
Val m_startswith(Val self, Val p, Val a) {
    USER2(A_startswith, p, a);
    return affix(self, p, a, 0, false);
}
Val m_startswith(Val self, Val p, Val a, Val b) {
    USER3(A_startswith, p, a, b);
    return affix(self, p, a, b, false);
}
Val m_endswith(Val self, Val p) {
    if (RT_LIKELY(is_str(self) && is_str(p) && !is_wide(self) && !is_wide(p))) {
        uint32_t m = slen(p), n = slen(self);
        return mk_bool(m <= n && memcmp(S(self)->d + n - m, S(p)->d, m) == 0);
    }
    USER1(A_endswith, p);
    return affix(self, p, 0, 0, true);
}
Val m_endswith(Val self, Val p, Val a) {
    USER2(A_endswith, p, a);
    return affix(self, p, a, 0, true);
}
Val m_endswith(Val self, Val p, Val a, Val b) {
    USER3(A_endswith, p, a, b);
    return affix(self, p, a, b, true);
}

static int64_t find_m(Val self, Val sub, Val start, Val end, bool reverse) {
    Val s = is_bytes(self) ? self : text(self, "find of something that is not a str");
    Val x;
    if (is_bytes(s) && is_int(sub)) {
        if (as_i(sub) < 0 || as_i(sub) > 255)
            raise_msg(E_ValueError, "byte must be in range(0, 256)");
        uint8_t c = (uint8_t)as_i(sub);
        x = bytes_new(&c, 1);
    } else x = operand(s, sub, "must be str");
    int64_t a, b;
    bounds(s, start, end, &a, &b);
    if (start && start != vNone && to_i64(start, "") > (int64_t)slen(s)) return -1;
    return find_in(s, x, a, b, reverse);
}

Val m_find(Val self, Val sub) {
    USER1(A_find, sub);
    return mk_int(find_m(self, sub, 0, 0, false));
}
Val m_find(Val self, Val sub, Val a) {
    USER2(A_find, sub, a);
    return mk_int(find_m(self, sub, a, 0, false));
}
Val m_find(Val self, Val sub, Val a, Val b) {
    USER3(A_find, sub, a, b);
    return mk_int(find_m(self, sub, a, b, false));
}
Val m_rfind(Val self, Val sub) {
    USER1(A_rfind, sub);
    return mk_int(find_m(self, sub, 0, 0, true));
}
Val m_rfind(Val self, Val sub, Val a) {
    USER2(A_rfind, sub, a);
    return mk_int(find_m(self, sub, a, 0, true));
}
Val m_rfind(Val self, Val sub, Val a, Val b) {
    USER3(A_rfind, sub, a, b);
    return mk_int(find_m(self, sub, a, b, true));
}
Val m_rindex(Val self, Val sub) {
    USER1(A_rindex, sub);
    int64_t i = find_m(self, sub, 0, 0, true);
    if (i < 0) raise_msg(E_ValueError, "substring not found");
    return mk_int(i);
}
Val str_index(Val self, Val sub, Val a, Val b) {
    int64_t i = find_m(self, sub, a, b, false);
    if (i < 0) raise_msg(E_ValueError, "substring not found");
    return mk_int(i);
}
Val str_count(Val self, Val sub) {
    Val s = is_bytes(self) ? self : text(self, "count");
    Val x = operand(s, sub, "must be str");
    int64_t n = slen(s), m = slen(x), c = 0, i = 0;
    if (m == 0) return mk_int(n + 1);
    while ((i = find_in(s, x, i, n, false)) >= 0) { c++; i += m; }
    return mk_int(c);
}

static Val replace_impl(Val self, Val av, Val bv, Val countv) {
    Val s = is_bytes(self) ? self : text(self, "replace of something that is not a str");
    Val a = operand(s, av, "replace() argument 1 must be str");
    Val b = operand(s, bv, "replace() argument 2 must be str");
    int64_t count = countv ? to_i64(countv, "count") : -1;
    if (count < 0) count = INT64_MAX;
    int64_t n = slen(s), m = slen(a);
    if (m == 0) {
        if (slen(b) == 0 || count == 0) return s;
        if (is_bytes(s)) refuse("bytes.replace of an empty pattern");
        Buf out;
        int64_t i = 0;
        for (; i < n && count > 0; i++, count--) {
            out.add(b);
            out.ch(ch_at(s, (uint32_t)i));
        }
        if (count > 0) out.add(b);
        else for (; i < n; i++) out.ch(ch_at(s, (uint32_t)i));
        return out.done();
    }
    int64_t j = find_in(s, a, 0, n, false);
    if (j < 0 || count == 0) return s;
    if (is_bytes(s)) {
        size_t cap = 64, k = 0;
        uint8_t* o = (uint8_t*)malloc(cap);
        auto put = [&](const uint8_t* p, size_t len) {
            if (k + len > cap) {
                while (k + len > cap) cap *= 2;
                o = (uint8_t*)realloc(o, cap);
            }
            cpy(o + k, p, len);
            k += len;
        };
        int64_t i = 0;
        while (j >= 0 && count-- > 0) {
            put(np(s) + i, (size_t)(j - i));
            put(np(b), slen(b));
            i = j + m;
            j = find_in(s, a, i, n, false);
        }
        put(np(s) + i, (size_t)(n - i));
        Val r = bytes_new(o, k);
        free(o);
        return r;
    }
    Buf out;
    int64_t i = 0;
    while (j >= 0 && count-- > 0) {
        if (!is_wide(s)) out.add(S(s)->d + i, (size_t)(j - i));
        else for (int64_t x = i; x < j; x++) out.ch(ch_at(s, (uint32_t)x));
        out.add(b);
        i = j + m;
        j = find_in(s, a, i, n, false);
    }
    if (!is_wide(s)) out.add(S(s)->d + i, (size_t)(n - i));
    else for (int64_t x = i; x < n; x++) out.ch(ch_at(s, (uint32_t)x));
    return out.done();
}

Val m_replace(Val self, Val a, Val b) {
    USER2(A_replace, a, b);
    return replace_impl(self, a, b, 0);
}
Val m_replace(Val self, Val a, Val b, Val c) {
    USER3(A_replace, a, b, c);
    return replace_impl(self, a, b, c);
}

static Val partition_impl(Val self, Val sepv, bool right) {
    Val s =
        is_bytes(self) ? self : text(self, "partition of something that is not a str");
    Val sep = operand(s, sepv, "must be str");
    int64_t n = slen(s), m = slen(sep);
    if (m == 0) raise_msg(E_ValueError, "empty separator");
    int64_t j = find_in(s, sep, 0, n, right);
    Val e = is_bytes(s) ? g_empty_bytes : g_empty_str;
    // Python hands back the very objects it was given: the text itself where the
    // separator is not in it, and the separator where it is, of a subclass or not.
    if (j < 0) return right ? tuple3(e, e, self) : tuple3(self, e, e);
    return tuple3(sub_of(s, 0, j), sepv, sub_of(s, j + m, n));
}
Val m_partition(Val self, Val sep) {
    USER1(A_partition, sep);
    return partition_impl(self, sep, false);
}
Val m_rpartition(Val self, Val sep) {
    USER1(A_rpartition, sep);
    return partition_impl(self, sep, true);
}

Val m_removeprefix(Val self, Val p) {
    USER1(A_removeprefix, p);
    Val s = is_bytes(self) ? self : text(self, "removeprefix");
    Val x = operand(s, p, "must be str");
    if (affix1(s, x, 0, slen(s), false) ) return sub_of(s, slen(x), slen(s));
    return s;
}
Val m_removesuffix(Val self, Val p) {
    USER1(A_removesuffix, p);
    Val s = is_bytes(self) ? self : text(self, "removesuffix");
    Val x = operand(s, p, "must be str");
    if (slen(x) && affix1(s, x, 0, slen(s), true)) return sub_of(s, 0, slen(s) - slen(x));
    return s;
}

// ------------------------------------------------------------------ case and classes

static Val map_case(Val self, bool up) {
    if (is_bytes(self)) {
        Val r = bytes_new(((Bytes*)self)->d, O(self)->aux);
        uint8_t* d = ((Bytes*)r)->d;
        for (uint32_t i = 0; i < O(r)->aux; i++) {
            if (up && d[i] >= 'a' && d[i] <= 'z') d[i] -= 32;
            if (!up && d[i] >= 'A' && d[i] <= 'Z') d[i] += 32;
        }
        return r;
    }
    Val s = text(self, "lower of something that is not a str");
    uint32_t n = slen(s);
    if (is_wide(s)) {
        const uint32_t* w = (const uint32_t*)S(s)->d;
        Val r = str_alloc(n, true);
        uint32_t* o = (uint32_t*)S(r)->d;
        for (uint32_t j = 0; j < n; j++) {
            uint32_t c = w[j];
            if (c > 255) c = c_case(c, up);
            else if (c < 128) {
                if (up && c >= 'a' && c <= 'z') c -= 32;
                else if (!up && c >= 'A' && c <= 'Z') c += 32;
            } else if (up) {
                if (c == 0xb5 || c == 0xdf || c == 0xff) no_tables("upper");
                if (c >= 0xe0 && c != 0xf7) c -= 32;
            } else if (c >= 0xc0 && c <= 0xde && c != 0xd7) c += 32;
            o[j] = c;
        }
        return str_finish(r);
    }
    const uint8_t* p = np(s);
    uint32_t i = 0;
    for (; i < n; i++) {
        uint8_t c = p[i];
        if (c >= 128) {
            if (up ? (c == 0xb5 || c == 0xdf || c == 0xff) : false) no_tables("upper");
            if (up ? c_lower(c, "") && c != 0xaa && c != 0xba : c_upper(c, "")) break;
        } else if (up ? (c >= 'a' && c <= 'z') : (c >= 'A' && c <= 'Z')) break;
    }
    if (i == n && n > 1) {
        // Nothing to change: CPython still builds a new str, and so does this.
    }
    Val r = str_alloc(n, false);
    char* o = S(r)->d;
    for (uint32_t j = 0; j < n; j++) {
        uint8_t c = p[j];
        if (c < 128) {
            if (up && c >= 'a' && c <= 'z') c -= 32;
            else if (!up && c >= 'A' && c <= 'Z') c += 32;
        } else if (up) {
            if (c == 0xb5 || c == 0xdf || c == 0xff) no_tables("upper");
            if (c >= 0xe0 && c != 0xf7) c -= 32;
        } else if (c >= 0xc0 && c <= 0xde && c != 0xd7) c += 32;
        o[j] = (char)c;
    }
    if (n == 0) return g_empty_str;
    if (n == 1) return g_chr[(uint8_t)o[0]];
    return r;
}
Val m_lower(Val self) { USER0(A_lower); return map_case(self, false); }
Val m_upper(Val self) { USER0(A_upper); return map_case(self, true); }

Val m_capitalize(Val self) {
    USER0(A_capitalize);
    Val s = text(self, "capitalize");
    uint32_t n = slen(s);
    if (n == 0) return s;
    // The first character takes its title case, which upper() is only below 256.
    if (is_wide(s)) no_tables("capitalize");
    Val lo = map_case(s, false);
    Val first = map_case(str_slice(s, 0, 1), true);
    return str_concat(first, str_slice(lo, 1, n));
}

Val m_title(Val self) {
    USER0(A_title);
    Val s = text(self, "title");
    if (is_wide(s)) no_tables("title");
    uint32_t n = slen(s);
    Buf out;
    bool prev = false;
    for (uint32_t i = 0; i < n; i++) {
        uint32_t c = ch_at(s, i);
        if (c >= 128) no_tables("title");
        bool cased = (c | 32) >= 'a' && (c | 32) <= 'z';
        if (cased) c = prev ? (c | 32) : (c & ~32u);
        out.ch(c);
        prev = cased;
    }
    return out.done();
}

template <class F> static Val all_chars(Val self, F f, bool need_cased = false) {
    Val s =
        is_bytes(self) ? self : text(self, "a str method on something that is not a str");
    uint32_t n = slen(s);
    if (n == 0) return vFalse;
    // A byte is of a class only as an ASCII character.
    bool by = is_bytes(s);
    for (uint32_t i = 0; i < n; i++) {
        uint32_t c = at(s, i);
        if (by && c >= 128) return vFalse;
        if (!f(c)) return vFalse;
    }
    return vTrue;
}
Val m_isdigit(Val self) {
    USER0(A_isdigit);
    return all_chars(self, [](uint32_t c) { return c_digit(c, "isdigit"); });
}
Val m_isdecimal(Val self) {
    USER0(A_isdecimal);
    return all_chars(self, [](uint32_t c) { return c_decimal(c, "isdecimal"); });
}
Val m_isalpha(Val self) {
    USER0(A_isalpha);
    return all_chars(self, [](uint32_t c) { return c_alpha(c, "isalpha"); });
}
Val m_isalnum(Val self) {
    USER0(A_isalnum);
    return all_chars(self, [](uint32_t c) { return c_alnum(c, "isalnum"); });
}
Val m_isspace(Val self) {
    USER0(A_isspace);
    if (is_bytes(self))         // without the four separators a str counts as space
        return all_chars(self,
                         [](uint32_t c) { return c == ' ' || (c >= 9 && c <= 13); });
    return all_chars(self, [](uint32_t c) { return c_space(c); });
}
Val m_isprintable(Val self) {
    USER0(A_isprintable);
    Val s = text(self, "isprintable of something that is not a str");
    // Above U+00FF the answer follows the Unicode tables of each Python.
    if (is_wide(s)) no_tables("isprintable");
    const uint8_t* p = np(s);
    for (uint32_t i = 0; i < slen(s); i++) {
        uint8_t c = p[i];
        // Categories C* and Z* but the space: the controls, the no-break space, the
        // soft hyphen.
        if (c < 0x20 || (c >= 0x7f && c <= 0xa0) || c == 0xad) return vFalse;
    }
    return vTrue;
}
Val m_isascii(Val self) {
    USER0(A_isascii);
    Val s = is_bytes(self) ? self : text(self, "isascii");
    for (uint32_t i = 0; i < slen(s); i++) if (at(s, i) >= 128) return vFalse;
    return vTrue;
}
static Val cased(Val self, bool up) {
    Val s = is_bytes(self) ? self : text(self, "isupper");
    bool any = false;
    bool by = is_bytes(s);
    for (uint32_t i = 0; i < slen(s); i++) {
        uint32_t c = at(s, i);
        if (by && c >= 128) continue;           // no case but ASCII's in bytes
        if (up ? c_lower(c, "isupper") : c_upper(c, "islower")) return vFalse;
        if (up ? c_upper(c, "isupper") : c_lower(c, "islower")) any = true;
    }
    return mk_bool(any);
}
Val m_isupper(Val self) { USER0(A_isupper); return cased(self, true); }
Val m_islower(Val self) { USER0(A_islower); return cased(self, false); }
Val m_isidentifier(Val self) {
    USER0(A_isidentifier);
    Val s = text(self, "isidentifier");
    uint32_t n = slen(s);
    if (n == 0) return vFalse;
    for (uint32_t i = 0; i < n; i++) {
        uint32_t c = ch_at(s, i);
        if (c >= 128) no_tables("isidentifier");
        bool ok = c == '_' || ((c | 32) >= 'a' && (c | 32) <= 'z')
                  || (i && c >= '0' && c <= '9');
        if (!ok) return vFalse;
    }
    return vTrue;
}

// mode: 0 left-justify, 1 right, 2 zfill
static Val pad(Val self, Val wv, Val fillv, int mode) {
    Val s = text(self, "ljust of something that is not a str");
    int64_t w = to_i64(wv, "width"), n = slen(s);
    if (w <= n) return s;
    uint32_t fill = ' ';
    if (mode == 2) fill = '0';
    else if (fillv) {
        Val f = text(fillv, "the fill character must be a str");
        if (slen(f) != 1)
            raise_msg(E_TypeError,
                      "The fill character must be exactly one character long");
        fill = ch_at(f, 0);
    }
    Buf out;
    int64_t k = w - n;
    if (mode == 0) { out.add(s); while (k--) out.ch(fill); }
    else if (mode == 1) { while (k--) out.ch(fill); out.add(s); }
    else {
        uint32_t c0 = n ? ch_at(s, 0) : 0;
        int64_t from = 0;
        if (c0 == '+' || c0 == '-') { out.ch(c0); from = 1; }
        while (k--) out.ch('0');
        for (int64_t i = from; i < n; i++) out.ch(ch_at(s, (uint32_t)i));
    }
    return out.done();
}
Val m_ljust(Val self, Val w) { USER1(A_ljust, w); return pad(self, w, 0, 0); }
Val m_ljust(Val self, Val w, Val f) { USER2(A_ljust, w, f); return pad(self, w, f, 0); }
Val m_rjust(Val self, Val w) { USER1(A_rjust, w); return pad(self, w, 0, 1); }
Val m_rjust(Val self, Val w, Val f) { USER2(A_rjust, w, f); return pad(self, w, f, 1); }
Val m_zfill(Val self, Val w) { USER1(A_zfill, w); return pad(self, w, 0, 2); }

Val str_mul(Val sv, Val nv) {
    Val s = text(sv, "can't multiply");
    int64_t n = to_i64(nv, "can't multiply sequence by non-int");
    uint32_t m = slen(s);
    if (n <= 0 || m == 0) return g_empty_str;
    if (n == 1) return s;
    if ((uint64_t)m * (uint64_t)n > 0x7fffffff) refuse("a str too long");
    if (!is_wide(s)) {
        Val r = str_alloc((size_t)m * n, false);
        if (m == 1) memset(S(r)->d, S(s)->d[0], (size_t)n);
        else for (int64_t i = 0; i < n; i++) cpy(S(r)->d + i * m, S(s)->d, m);
        return r;
    }
    Val r = str_alloc((size_t)m * n, true);
    for (int64_t i = 0; i < n; i++) cpy(S(r)->d + i * m * 4, S(s)->d, (size_t)m * 4);
    return r;
}

// ------------------------------------------------------------------ bytes <-> str

static int codec(Val enc) {         // 0 utf-8, 1 ascii, 2 latin-1
    if (!enc) return 0;
    Val e = text(enc, "encoding must be a str");
    const char* z = cstr(e);
    char low[32];
    size_t k = 0;
    for (; z[k] && k < 31; k++)
        low[k] = (z[k] >= 'A' && z[k] <= 'Z') ? z[k] + 32 : (z[k] == '_' ? '-' : z[k]);
    low[k] = 0;
    if (!strcmp(low, "utf-8") || !strcmp(low, "utf8")) return 0;
    if (!strcmp(low, "ascii") || !strcmp(low, "us-ascii")) return 1;
    if (!strcmp(low, "latin-1") || !strcmp(low, "latin1") || !strcmp(low, "iso-8859-1"))
        return 2;
    refuse("a codec the engine does not have");
}

static Val encode_impl(Val self, Val enc, Val errors) {
    Val s = text(self, "encode of something that is not a str");
    int cd = codec(enc);
    int em = 0;     // 0 strict, 1 surrogatepass
    if (errors) {
        const char* z = cstr(text(errors, "errors must be a str"));
        if (!strcmp(z, "strict")) em = 0;
        else if (!strcmp(z, "surrogatepass")) em = 1;
        else refuse("an error handler the engine does not have");
    }
    uint32_t n = slen(s);
    if (!is_wide(s)) {
        const uint8_t* p = np(s);
        bool ascii = true;
        for (uint32_t i = 0; i < n; i++) if (p[i] >= 128) { ascii = false; break; }
        if (ascii || cd == 2) return bytes_new(p, n);
        if (cd == 1)
            raise_msg(E_UnicodeEncodeError, "'ascii' codec can't encode character");
        Val r = bytes_new(0, (size_t)n * 2);
        uint8_t* o = ((Bytes*)r)->d;
        size_t k = 0;
        for (uint32_t i = 0; i < n; i++) {
            if (p[i] < 128) o[k++] = p[i];
            else { o[k++] = 0xc0 | (p[i] >> 6); o[k++] = 0x80 | (p[i] & 0x3f); }
        }
        return bytes_new(o, k);
    }
    if (cd != 0) raise_msg(E_UnicodeEncodeError, "codec can't encode character");
    uint8_t* o = (uint8_t*)alloc_raw((size_t)n * 4);
    size_t k = 0;
    for (uint32_t i = 0; i < n; i++) {
        uint32_t c = ch_at(s, i);
        if (c < 0x80) o[k++] = (uint8_t)c;
        else if (c < 0x800) { o[k++] = 0xc0 | (c >> 6); o[k++] = 0x80 | (c & 0x3f); }
        else if (c < 0x10000) {
            if (c >= 0xd800 && c < 0xe000 && em != 1)
                raise_msg(E_UnicodeEncodeError,
                          "'utf-8' codec can't encode character: surrogates not allowed");
            o[k++] = 0xe0 | (c >> 12);
            o[k++] = 0x80 | ((c >> 6) & 0x3f);
            o[k++] = 0x80 | (c & 0x3f);
        } else {
            o[k++] = 0xf0 | (c >> 18); o[k++] = 0x80 | ((c >> 12) & 0x3f);
            o[k++] = 0x80 | ((c >> 6) & 0x3f); o[k++] = 0x80 | (c & 0x3f);
        }
    }
    return bytes_new(o, k);
}
Val m_encode(Val self) { USER0(A_encode); return encode_impl(self, 0, 0); }
Val m_encode(Val self, Val e) { USER1(A_encode, e); return encode_impl(self, e, 0); }
Val m_encode(Val self, Val e, Val er) {
    USER2(A_encode, e, er);
    return encode_impl(self, e, er);
}

// Strict UTF-8 as CPython decodes it; `em` 1 replaces what is not UTF-8 by U+FFFD the
// way CPython does (one for each maximal ill-formed run), 2 drops it.
static Val utf8_decode(const uint8_t* u, size_t n, int em) {
    bool ascii = true;
    for (size_t i = 0; i < n; i++) if (u[i] >= 0x80) { ascii = false; break; }
    if (ascii) return str_new((const char*)u, n);
    uint32_t* w = (uint32_t*)alloc_raw(n * 4 + 4);
    size_t k = 0;
    for (size_t i = 0; i < n;) {
        uint32_t c = u[i];
        if (c < 0x80) { w[k++] = c; i++; continue; }
        size_t need = 0, bad = 1;
        uint32_t cp = 0;
        if (c >= 0xc2 && c <= 0xdf) { need = 1; cp = c & 0x1f; }
        else if (c >= 0xe0 && c <= 0xef) { need = 2; cp = c & 0x0f; }
        else if (c >= 0xf0 && c <= 0xf4) { need = 3; cp = c & 0x07; }
        bool ok = need != 0;
        size_t j = 1;
        for (; ok && j <= need; j++) {
            if (i + j >= n) { ok = false; break; }
            uint32_t x = u[i + j];
            uint32_t lo = 0x80, hi = 0xbf;
            if (j == 1) {
                if (c == 0xe0) lo = 0xa0;
                else if (c == 0xed) hi = 0x9f;
                else if (c == 0xf0) lo = 0x90;
                else if (c == 0xf4) hi = 0x8f;
            }
            if (x < lo || x > hi) { ok = false; break; }
            cp = cp << 6 | (x & 0x3f);
        }
        if (ok) { w[k++] = cp; i += need + 1; continue; }
        bad = need ? j : 1;
        if (em == 0) raise_msg(E_UnicodeDecodeError, "'utf-8' codec can't decode bytes");
        if (em == 1) w[k++] = 0xfffd;
        i += bad;
    }
    return str_wide(w, k);
}

static Val decode_impl(Val self, Val enc, Val errors) {
    const uint8_t* p; size_t n;
    if (is_bytes(self)) { p = ((Bytes*)self)->d; n = O(self)->aux; }
    else refuse("decode of something that is not bytes");
    int cd = codec(enc);
    int em = 0;
    if (errors) {
        const char* z = cstr(text(errors, "errors must be a str"));
        if (!strcmp(z, "strict")) em = 0;
        else if (!strcmp(z, "replace")) em = 1;
        else if (!strcmp(z, "ignore")) em = 2;
        else refuse("an error handler the engine does not have");
    }
    if (cd == 2) return str_new((const char*)p, n);
    if (cd == 1) {
        for (size_t i = 0; i < n; i++) if (p[i] >= 128) {
                if (em == 0)
                    raise_msg(E_UnicodeDecodeError, "'ascii' codec can't decode byte");
                refuse("ascii decoding with replacement");
        }
        return str_new((const char*)p, n);
    }
    return utf8_decode(p, n, em);
}
Val m_decode(Val self) { USER0(A_decode); return decode_impl(self, 0, 0); }
Val m_decode(Val self, Val e) { USER1(A_decode, e); return decode_impl(self, e, 0); }
Val m_decode(Val self, Val e, Val er) {
    USER2(A_decode, e, er);
    return decode_impl(self, e, er);
}

Val bytes_hex(Val b) {
    uint32_t n = O(b)->aux;
    Val r = str_alloc((size_t)n * 2, false);
    static const char dg[] = "0123456789abcdef";
    for (uint32_t i = 0; i < n; i++) {
        S(r)->d[i * 2] = dg[((Bytes*)b)->d[i] >> 4];
        S(r)->d[i * 2 + 1] = dg[((Bytes*)b)->d[i] & 15];
    }
    if (n == 0) return g_empty_str;
    return r;
}

Val bytes_fromhex(Val sv) {
    Val s = text(sv, "fromhex() argument must be str");
    uint32_t n = slen(s);
    uint8_t* o = (uint8_t*)alloc_raw(n / 2 + 1);
    size_t k = 0;
    auto hx = [](uint32_t c) -> int {
        if (c >= '0' && c <= '9') return (int)c - '0';
        if ((c | 32) >= 'a' && (c | 32) <= 'f') return (int)(c | 32) - 'a' + 10;
        return -1;
    };
    for (uint32_t i = 0; i < n;) {
        uint32_t c = ch_at(s, i);
        if (c == ' ' || (c >= 9 && c <= 13)) { i++; continue; }
        int a = hx(c), b = i + 1 < n ? hx(ch_at(s, i + 1)) : -1;
        if (a < 0 || b < 0)
            raise_msg(E_ValueError, "non-hexadecimal number found in fromhex() arg");
        o[k++] = (uint8_t)(a << 4 | b);
        i += 2;
    }
    return bytes_new(o, k);
}

// ------------------------------------------------------------------ repr and str

static void repr_str(Buf& out, Val s, bool ascii_only) {
    uint32_t n = slen(s);
    bool sq = false, dq = false;
    for (uint32_t i = 0; i < n; i++) {
        uint32_t c = ch_at(s, i);
        if (c == '\'') sq = true; else if (c == '"') dq = true;
    }
    uint32_t q = (sq && !dq) ? '"' : '\'';
    out.ch(q);
    char t[16];
    for (uint32_t i = 0; i < n; i++) {
        uint32_t c = ch_at(s, i);
        if (c == q || c == '\\') { out.ch('\\'); out.ch(c); }
        else if (c == '\t') out.addz("\\t");
        else if (c == '\n') out.addz("\\n");
        else if (c == '\r') out.addz("\\r");
        else if (c < 32 || c == 127) { snprintf(t, sizeof t, "\\x%02x", c); out.addz(t); }
        else if (c < 127) out.ch(c);
        else if (!ascii_only && c_printable(c)) out.ch(c);
        else if (c < 256) { snprintf(t, sizeof t, "\\x%02x", c); out.addz(t); }
        else if (c < 0x10000) { snprintf(t, sizeof t, "\\u%04x", c); out.addz(t); }
        else { snprintf(t, sizeof t, "\\U%08x", c); out.addz(t); }
    }
    out.ch(q);
}

static void repr_bytes(Buf& out, Val b) {
    uint32_t n = O(b)->aux;
    const uint8_t* p = ((Bytes*)b)->d;
    bool sq = false, dq = false;
    for (uint32_t i = 0; i < n; i++) {
        if (p[i] == '\'') sq = true;
        else if (p[i] == '"') dq = true;
    }
    char q = (sq && !dq) ? '"' : '\'';
    out.ch('b'); out.ch((uint8_t)q);
    char t[8];
    for (uint32_t i = 0; i < n; i++) {
        uint8_t c = p[i];
        if (c == q || c == '\\') { out.ch('\\'); out.ch(c); }
        else if (c == '\t') out.addz("\\t");
        else if (c == '\n') out.addz("\\n");
        else if (c == '\r') out.addz("\\r");
        else if (c < 32 || c >= 127) { snprintf(t, sizeof t, "\\x%02x", c); out.addz(t); }
        else out.ch(c);
    }
    out.ch((uint8_t)q);
}

// The shortest text that reads back as the same double, as Python writes it.
static void float_repr(Buf& out, double v) {
    if (v != v) { out.addz("nan"); return; }
    if (isinf(v)) { out.addz(v < 0 ? "-inf" : "inf"); return; }
    bool negv = signbit(v);
    double a = fabs(v);
    char t[48];
    char digits[24];
    int nd = 0, ex = 0;
    for (int p = 1; p <= 17; p++) {
        // The nearest decimal of p digits, as printf rounds it: d.ddde[+-]xx.
        snprintf(t, sizeof t, "%.*e", p - 1, a);
        nd = 0;
        const char* c = t;
        for (; *c && *c != 'e'; c++) if (*c != '.') digits[nd++] = *c;
        ex = atoi(c + 1);
        double back = strtod(t, 0);
        if (back == a) break;
        // The decimal of p digits on the other side of the value is the only other
        // one that may read back: at a power of two the doubles below lie twice as
        // close as those above, and the nearest decimal can fall outside where the
        // next one falls inside. Python takes the shortest that reads back, and of
        // two of a length the nearer, which is the one tried first.
        int64_t m = 0, top = 1;
        for (int i = 0; i < nd; i++) { m = m * 10 + (digits[i] - '0'); top *= 10; }
        int ex2 = ex;
        if (back < a) { if (++m == top) { m = top / 10; ex2++; } }
        else if (--m < top / 10) { m = top - 1; ex2--; }
        snprintf(t, sizeof t, "%llde%d", (long long)m, ex2 - (p - 1));
        if (strtod(t, 0) == a) {
            nd = snprintf(digits, sizeof digits, "%lld", (long long)m);
            ex = ex2;
            break;
        }
    }
    while (nd > 1 && digits[nd - 1] == '0') nd--;
    if (negv) out.ch('-');
    if (ex < -4 || ex >= 16) {
        out.ch((uint8_t)digits[0]);
        if (nd > 1) { out.ch('.'); out.add(digits + 1, (size_t)nd - 1); }
        char e[16];
        snprintf(e, sizeof e, "e%c%02d", ex < 0 ? '-' : '+', ex < 0 ? -ex : ex);
        out.addz(e);
        return;
    }
    if (ex < 0) {
        out.addz("0.");
        for (int i = 0; i < -ex - 1; i++) out.ch('0');
        out.add(digits, (size_t)nd);
        return;
    }
    for (int i = 0; i <= ex; i++) out.ch(i < nd ? (uint8_t)digits[i] : '0');
    out.ch('.');
    if (nd > ex + 1) out.add(digits + ex + 1, (size_t)(nd - ex - 1));
    else out.ch('0');
}

// A level of repr is a level to CPython (PyObject_Repr): rt.h, Frame.
typedef Frame ReprDepth;

static void repr_into(Buf& out, Val v);

static void repr_seq(Buf& out, const Val* d, uint32_t n, const char* open,
                     const char* close) {
    out.addz(open);
    for (uint32_t i = 0; i < n; i++) {
        if (i) out.addz(", ");
        repr_into(out, d[i]);
    }
    out.addz(close);
}

static void repr_set_body(Buf& out, Set* s) {
    out.ch('{');
    bool first = true;
    for (uint64_t i = 0; i <= s->mask; i++) {
        Val k = s->t[i].k;
        if (!k || k == (Val)&o_dummy) continue;
        if (!first) out.addz(", ");
        first = false;
        repr_into(out, k);
    }
    out.ch('}');
}

static void repr_into(Buf& out, Val v) {
    if (is_int(v)) { out.add(int_to_str(v, 10, false, false)); return; }
    ReprDepth guard;
    Obj* o = O(v);
    const ClassInfo* ci = o->tid >= TID_USER ? g_cls[o->tid] : 0;
    if (ci && ci->sm[SM_REPR]) {
        Val r = slot_call(ci->sm[SM_REPR], 0, &v, 1, 0);
        out.add(text(r, "__repr__ returned non-string"));
        return;
    }
    if (ci && (ci->cflags & CF_NAMEDTUPLE)) {
        Frame body;         // the __repr__ the class was given is a function in Python
        out.addz(ci->name);
        out.ch('(');
        for (uint32_t i = 0; i < ci->nfields; i++) {
            if (i) out.addz(", ");
            out.addz(g_attr_names[ci->fields[i]]);
            out.ch('=');
            repr_into(out, TU(v)->d[i]);
        }
        out.ch(')');
        return;
    }
    if (ci && (ci->cflags & CF_REPR_FIELDS)) {
        // The __repr__ dataclasses wrote: the fields that ask to be shown.
        Frame body;
        out.addz(ci->name);
        out.ch('(');
        for (uint32_t i = 0; i < ci->nrepr; i++) {
            if (i) out.addz(", ");
            out.addz(g_attr_names[ci->repr_fields[i]]);
            out.ch('=');
            repr_into(out, getattr(v, ci->repr_fields[i]));
        }
        out.ch(')');
        return;
    }
    switch (o->kind) {
    case K_NONE: out.addz("None"); return;
    case K_BOOL: out.addz(o->aux ? "True" : "False"); return;
    case K_BIG: out.add(int_to_str(v, 10, false, false)); return;
    case K_INTSUB: repr_into(out, ((IntSub*)v)->v); return;
    case K_STRSUB: repr_str(out, ((StrSub*)v)->v, false); return;
    case K_FLOAT: float_repr(out, ((Float*)v)->v); return;
    case K_STR: repr_str(out, v, false); return;
    case K_BYTES: repr_bytes(out, v); return;
    case K_TUPLE:           // a subclass too: tuple's own __repr__ names no class
        if (o->aux == 1) {
            out.ch('(');
            repr_into(out, TU(v)->d[0]);
            out.addz(",)");
            return;
        }
        repr_seq(out, TU(v)->d, o->aux, "(", ")");
        return;
    case K_LIST: repr_seq(out, L(v)->d, L(v)->len, "[", "]"); return;
    case K_DICT: {
        Dict* d = D(v);
        if (o->tid >= E_END && o->tid < TID_USER)
            refuse("the repr of a defaultdict or a Counter");
        out.ch('{');
        bool first = true;
        for (uint32_t i = 0; i < d->n; i++) {
            if (!d->e[i].k) continue;
            if (!first) out.addz(", ");
            first = false;
            repr_into(out, d->e[i].k);
            out.addz(": ");
            repr_into(out, d->e[i].v);
        }
        out.ch('}');
        return;
    }
    case K_SET: {
        Set* s = SE(v);
        if (o->flags & F_FROZEN) {
            if (!s->used) { out.addz("frozenset()"); return; }
            out.addz("frozenset(");
            repr_set_body(out, s);
            out.ch(')');
            return;
        }
        if (!s->used) { out.addz("set()"); return; }
        repr_set_body(out, s);
        return;
    }
    case K_RANGE: {
        Range* r = (Range*)v;
        char t[100];
        if (r->step == 1)
            snprintf(t, sizeof t, "range(%lld, %lld)", (long long)r->start,
                     (long long)r->stop);
        else
            snprintf(t, sizeof t, "range(%lld, %lld, %lld)", (long long)r->start,
                     (long long)r->stop, (long long)r->step);
        out.addz(t);
        return;
    }
    case K_CLASS: {
        const ClassInfo* c = g_cls[o->aux];
        out.addz("<class '");
        if (c->module && strcmp(c->module, "builtins")) {
            out.addz(c->module);
            out.ch('.');
        }
        out.addz(c->name);
        out.addz("'>");
        return;
    }
    case K_ELLIPSIS: out.addz("Ellipsis"); return;
    case K_NOTIMPL: out.addz("NotImplemented"); return;
    case K_INST:
        if (g_cls[o->tid] && (g_cls[o->tid]->cflags & CF_EXC)) {
            if (o->aux == WORDED) worded();
            Val args = ((Inst*)v)->s[0];
            out.addz(g_cls[o->tid]->name);
            if (args && O(args)->aux == 1) {
                out.ch('(');
                repr_into(out, TU(args)->d[0]);
                out.ch(')');
            } else if (args) repr_seq(out, TU(args)->d, O(args)->aux, "(", ")");
            else out.addz("()");
            return;
        }
        break;
    default: break;
    }
    refuse("the repr of an object that shows its address");
}

Val repr(Val v) {
    if (is_str(v) && !is_wide(v) && slen(v) < 64) {
        // The common case: a short plain string in single quotes.
        const uint8_t* p = np(v);
        uint32_t n = slen(v);
        bool plain = true;
        for (uint32_t i = 0; i < n; i++)
            if (p[i] < 32 || p[i] >= 127 || p[i] == '\'' || p[i] == '\\') {
                plain = false;
                break;
            }
        if (plain) {
            Val r = str_alloc((size_t)n + 2, false);
            S(r)->d[0] = '\''; cpy(S(r)->d + 1, p, n); S(r)->d[n + 1] = '\'';
            return r;
        }
    }
    Buf out;
    repr_into(out, v);
    return out.done();
}

Val ascii_(Val v) {
    Val r = repr(v);
    bool plain = true;
    for (uint32_t i = 0; i < slen(r); i++)
        if (ch_at(r, i) >= 127) {
            plain = false;
            break;
        }
    if (plain) return r;
    if (!is_str(v)) refuse("ascii() of a container with a character above 126");
    Buf out;
    repr_str(out, v, true);
    return out.done();
}

Val to_str(Val v) {
    if (is_int(v)) return int_to_str(v, 10, false, false);
    Obj* o = O(v);
    if (o->kind == K_STR) return v;
    const ClassInfo* ci = o->tid >= TID_USER ? g_cls[o->tid] : 0;
    if (ci && ci->sm[SM_STR]) {
        Val r = slot_call(ci->sm[SM_STR], 0, &v, 1, 0);
        return text(r, "__str__ returned non-string");
    }
    switch (o->kind) {
    case K_STRSUB: return ((StrSub*)v)->v;
    case K_NONE: return str_c("None");
    case K_BOOL: return str_c(o->aux ? "True" : "False");
    case K_INST:
        if (g_cls[o->tid] && (g_cls[o->tid]->cflags & CF_EXC)) {
            // BaseException.__str__: its arguments, whatever __repr__ the class has.
            if (o->aux == WORDED) worded();
            Val args = ((Inst*)v)->s[0];
            if (!args || O(args)->aux == 0) return g_empty_str;
            if (O(args)->aux == 1) {
                if (issubclass_tid(o->tid, E_KeyError)) return repr(TU(args)->d[0]);
                return to_str(TU(args)->d[0]);
            }
            return repr(args);
        }
        break;
    default: break;
    }
    return repr(v);
}

// ------------------------------------------------------------------ format

struct Spec {
    uint32_t fill = ' '; char align = 0, sign = 0, type = 0, group = 0;
    bool alt = false;
    bool zero = false;          // the 0 before the width chose '=': no alignment given
    int64_t width = -1, prec = -1;
};

static void parse_spec(Val sv, Spec* sp) {
    uint32_t n = slen(sv), i = 0;
    auto is_al = [](uint32_t c) { return c == '<' || c == '>' || c == '=' || c == '^'; };
    bool fill_given = false;
    if (n >= 2 && is_al(ch_at(sv, 1))) {
        sp->fill = ch_at(sv, 0); sp->align = (char)ch_at(sv, 1); i = 2;
        fill_given = true;
    } else if (n >= 1 && is_al(ch_at(sv, 0))) { sp->align = (char)ch_at(sv, 0); i = 1; }
    if (i < n && (ch_at(sv, i) == '+' || ch_at(sv, i) == '-' || ch_at(sv, i) == ' '))
        sp->sign = (char)ch_at(sv, i++);
    if (i < n && ch_at(sv, i) == 'z') refuse("the z format option");
    if (i < n && ch_at(sv, i) == '#') { sp->alt = true; i++; }
    // A 0 before the width fills with zeros wherever no fill was given, and puts
    // them after the sign where no alignment was given either.
    if (!fill_given && i < n && ch_at(sv, i) == '0') {
        sp->fill = '0'; i++;
        if (!sp->align) { sp->align = '='; sp->zero = true; }
    }
    if (i < n && ch_at(sv, i) >= '0' && ch_at(sv, i) <= '9') {
        int64_t w = 0;
        while (i < n && ch_at(sv, i) >= '0' && ch_at(sv, i) <= '9') {
            w = w * 10 + (ch_at(sv, i++) - '0');
            if (w > 100000000) refuse("a format width too large");
        }
        sp->width = w;
    }
    if (i < n && (ch_at(sv, i) == ',' || ch_at(sv, i) == '_'))
        sp->group = (char)ch_at(sv, i++);
    if (i < n && ch_at(sv, i) == '.') {
        i++;
        if (!(i < n && ch_at(sv, i) >= '0' && ch_at(sv, i) <= '9'))
            raise_msg(E_ValueError, "Format specifier missing precision");
        int64_t p = 0;
        while (i < n && ch_at(sv, i) >= '0' && ch_at(sv, i) <= '9') {
            p = p * 10 + (ch_at(sv, i++) - '0');
            if (p > 100000000) refuse("a format precision too large");
        }
        sp->prec = p;
    }
    if (i < n) {
        if (ch_at(sv, i) > 127) raise_msg(E_ValueError, "Invalid format specifier");
        sp->type = (char)ch_at(sv, i++);
    }
    if (i < n) raise_msg(E_ValueError, "Invalid format specifier");
    // What follows the locale, and the separators of 3.14 after the point: not here.
    if (sp->type == 'n') refuse("the n format type");
    if (sp->group && sp->fill == '0' && sp->align == '=')
        refuse("zero padding with digit grouping");
}

static Val pad_field(const Spec& sp, Val body, uint32_t nprefix, char dflt_align) {
    int64_t n = slen(body);
    if (sp.width <= n) return body;
    int64_t k = sp.width - n;
    char al = sp.align ? sp.align : dflt_align;
    Buf out;
    if (al == '<') { out.add(body); while (k--) out.ch(sp.fill); }
    else if (al == '>') { while (k--) out.ch(sp.fill); out.add(body); }
    else if (al == '^') {
        int64_t l = k / 2, r = k - l;
        while (l--) out.ch(sp.fill);
        out.add(body);
        while (r--) out.ch(sp.fill);
    } else {
        for (uint32_t i = 0; i < nprefix; i++) out.ch(ch_at(body, i));
        while (k--) out.ch(sp.fill);
        for (uint32_t i = nprefix; i < n; i++) out.ch(ch_at(body, i));
    }
    return out.done();
}

static Val group_digits(const char* dg, size_t n, char sep, int every) {
    Buf out;
    for (size_t i = 0; i < n; i++) {
        if (i && (n - i) % every == 0) out.ch((uint8_t)sep);
        out.ch((uint8_t)dg[i]);
    }
    return out.done();
}

static Val format_int(Val v, const Spec& sp) {
    char ty = sp.type ? sp.type : 'd';
    if (sp.prec >= 0)
        raise_msg(E_ValueError, "Precision not allowed in integer format specifier");
    Val x = unwrap(v);
    if (ty == 'c') {
        if (sp.sign || sp.alt || sp.group)
            refuse("a sign, # or grouping with the c format type");
        int64_t c = to_i64(x, "%c");
        if (c < 0 || c > 0x10ffff)
            raise_msg(E_OverflowError, "%c arg not in range(0x110000)");
        uint32_t u = (uint32_t)c;
        return pad_field(sp, str_wide(&u, 1), 0, '>');      // a number's field, to Python
    }
    int base = ty == 'd' || ty == 'n'   ? 10
               : ty == 'x' || ty == 'X' ? 16
               : ty == 'o'              ? 8
               : ty == 'b'              ? 2
                                        : 0;
    if (!base) raise_msg(E_ValueError, "Unknown format code for object of type 'int'");
    bool negv = is_int(x) ? as_i(x) < 0 : (O(x)->flags & F_NEG) != 0;
    Val mag = int_to_str(negv ? neg(x) : x, base, false, ty == 'X');
    Buf out;
    if (negv) out.ch('-');
    else if (sp.sign == '+') out.ch('+');
    else if (sp.sign == ' ') out.ch(' ');
    if (sp.alt && base != 10) { out.ch('0'); out.ch((uint8_t)ty); }
    uint32_t nprefix = (uint32_t)out.n;
    if (sp.group) {
        if (sp.group == ',' && base != 10)
            raise_msg(E_ValueError, "Cannot specify ',' with this format code");
        mag = group_digits(S(mag)->d, slen(mag), sp.group, base == 10 ? 3 : 4);
    }
    out.add(mag);
    return pad_field(sp, out.done(), nprefix, '>');
}

static Val format_float(double d, const Spec& sp) {
    char ty = sp.type;
    Buf out;
    bool negv = signbit(d);
    double a = fabs(d);
    char t[512];
    if (ty && !(ty == 'f' || ty == 'F' || ty == 'e' || ty == 'E' || ty == 'g' || ty == 'G'
                || ty == '%'))
        raise_msg(E_ValueError, "Unknown format code for object of type 'float'");
    if (sp.alt) refuse("the # option of a float format");
    if (a != a || isinf(a)) {
        const char* w = a != a ? "nan" : "inf";
        if (ty == 'F' || ty == 'E' || ty == 'G') w = a != a ? "NAN" : "INF";
        snprintf(t, sizeof t, "%s%s", w, ty == '%' ? "%" : "");
        if (a != a) negv = false;
    } else if (!ty) {
        if (sp.prec >= 0) refuse("a float format with a precision and no type");
        Buf r;
        float_repr(r, a);
        Val rs = r.done();
        snprintf(t, sizeof t, "%s", cstr(rs));
    } else if (ty == 'f' || ty == 'F' || ty == 'e' || ty == 'E' || ty == 'g' || ty == 'G'
               || ty == '%') {
        int64_t p = sp.prec >= 0 ? sp.prec : 6;
        if (p > 300) refuse("a float precision too large");
        if (ty == '%') {
            a *= 100;
            snprintf(t, sizeof t - 1, "%.*f", (int)p, a);
            strcat(t, "%");
        } else {
            char f[8] = {'%', '.', '*', ty, 0};
            if ((ty == 'g' || ty == 'G') && p == 0) p = 1;
            snprintf(t, sizeof t, f, (int)p, a);
            if (ty == 'f' && a >= 1e200) refuse("a float too large to print in full");
        }
    } else raise_msg(E_ValueError, "Unknown format code for object of type 'float'");
    if (negv) out.ch('-');
    else if (sp.sign == '+') out.ch('+');
    else if (sp.sign == ' ') out.ch(' ');
    uint32_t nprefix = (uint32_t)out.n;
    if (sp.group) {
        const char* dot = t;
        while (*dot >= '0' && *dot <= '9') dot++;
        out.add(group_digits(t, (size_t)(dot - t), sp.group, 3));
        out.addz(dot);
    } else out.addz(t);
    return pad_field(sp, out.done(), nprefix, '>');
}

Val format(Val v, Val specv) {
    Val spec = text(specv, "format spec must be a str");
    if (slen(spec) == 0) return to_str(v);
    if (!is_int(v) && O(v)->tid >= TID_USER) {
        const FuncInfo* f = find_method(O(v)->tid, A___format__);
        if (f) {
            Val av[2] = {v, spec};
            return text(slot_call(f, 0, av, 2, 0), "__format__ must return a str");
        }
    }
    Spec sp;
    parse_spec(spec, &sp);
    Val x = v;
    if (!is_int(x) && (O(x)->kind == K_INTSUB || O(x)->kind == K_STRSUB)) x = unwrap(x);
    if (is_int(x) || O(x)->kind == K_BIG || O(x)->kind == K_BOOL) {
        char ty = sp.type;
        if (ty == 'f' || ty == 'F' || ty == 'e' || ty == 'E' || ty == 'g' || ty == 'G'
            || ty == '%')
            return format_float(to_double(x), sp);
        if (ty == 's')
            raise_msg(E_ValueError, "Unknown format code 's' for object of type 'int'");
        return format_int((!is_int(x) && O(x)->kind == K_BOOL) ? mk_int(O(x)->aux) : x,
                          sp);
    }
    if (O(x)->kind == K_FLOAT) return format_float(((Float*)x)->v, sp);
    if (O(x)->kind == K_STR) {
        if (sp.type && sp.type != 's')
            raise_msg(E_ValueError, "Unknown format code for object of type 'str'");
        if (sp.sign)
            raise_msg(E_ValueError, "Sign not allowed in string format specifier");
        if (sp.alt)
            raise_msg(E_ValueError,
                      "Alternate form (#) not allowed in string format specifier");
        // The 0 alone: zeros after the text from 3.10 on, an error before.
        if (sp.zero && g_py_version >= 0x030A0000) sp.align = '<';
        if (sp.align == '=')
            raise_msg(E_ValueError,
                      "'=' alignment not allowed in string format specifier");
        if (sp.group) raise_msg(E_ValueError, "Cannot specify ',' with 's'.");
        Val body = x;
        if (sp.prec >= 0 && sp.prec < (int64_t)slen(x)) body = str_slice(x, 0, sp.prec);
        return pad_field(sp, body, 0, '<');
    }
    raise_msg(E_TypeError, "unsupported format string passed to __format__");
}

Val format_c(Val v, const char* spec) { return format(v, str_c(spec)); }
Val b_format(Val v) { return format(v, g_empty_str); }
Val b_format(Val v, Val spec) { return format(v, spec); }

// fmt % args
Val str_mod(Val fmtv, Val args) {
    if (is_bytes(fmtv)) refuse("bytes % args");
    Val fmt = text(fmtv, "% of something that is not a str");
    uint32_t n = slen(fmt);
    const Val* av; uint32_t na;
    Val one = args;
    // A tuple of any class is the arguments: a NamedTuple too.
    bool tuple = !is_int(args) && O(args)->kind == K_TUPLE;
    if (tuple) { av = TU(args)->d; na = O(args)->aux; }
    else { av = &one; na = 1; }
    bool mapping = !tuple && is_kind(args, K_DICT);
    uint32_t ai = 0;
    bool used_any = false;
    bool converted = false;         // a % was met
    Buf out;
    for (uint32_t i = 0; i < n; i++) {
        uint32_t c = ch_at(fmt, i);
        if (c != '%') { out.ch(c); continue; }
        converted = true;
        if (++i >= n) raise_msg(E_ValueError, "incomplete format");
        // Two in a row are one percent sign. After a key, a flag or a width, a
        // percent sign is a conversion Python does not have.
        if (ch_at(fmt, i) == '%') { out.ch('%'); continue; }
        Val arg = 0;
        if (ch_at(fmt, i) == '(') {
            if (!mapping) raise_msg(E_TypeError, "format requires a mapping");
            uint32_t j = i + 1;
            int depth = 1;
            while (j < n && depth) {
                if (ch_at(fmt, j) == '(') depth++;
                else if (ch_at(fmt, j) == ')') depth--;
                j++;
            }
            if (depth) raise_msg(E_ValueError, "incomplete format key");
            arg = getitem(args, str_slice(fmt, i + 1, j - 1));
            i = j;
            used_any = true;
        }
        Spec sp;
        sp.align = '>';
        for (; i < n; i++) {
            uint32_t f = ch_at(fmt, i);
            if (f == '-') sp.align = '<';
            else if (f == '+') sp.sign = '+';
            else if (f == ' ') { if (sp.sign != '+') sp.sign = ' '; }
            else if (f == '#') sp.alt = true;
            else if (f == '0') sp.zero = true;
            else break;
        }
        auto next_arg = [&]() -> Val {
            if (ai >= na)
                raise_msg(E_TypeError, "not enough arguments for format string");
            used_any = true;
            return av[ai++];
        };
        if (i < n && ch_at(fmt, i) == '*') {
            sp.width = to_i64(next_arg(), "* wants int");
            i++;
            if (sp.width < 0) { sp.align = '<'; sp.width = -sp.width; }
            if (sp.width > 100000000) refuse("a format width too large");
        } else if (i < n && ch_at(fmt, i) >= '0' && ch_at(fmt, i) <= '9') {
            int64_t w = 0;
            while (i < n && ch_at(fmt, i) >= '0' && ch_at(fmt, i) <= '9') {
                w = w * 10 + (ch_at(fmt, i++) - '0');
                if (w > 100000000) refuse("a format width too large");
            }
            sp.width = w;
        }
        if (i < n && ch_at(fmt, i) == '.') {
            i++;
            int64_t p = 0;
            if (i < n && ch_at(fmt, i) == '*') {
                p = to_i64(next_arg(), "* wants int"); i++;
                if (p < 0) p = 0;  // as Python: a negative one is none at all
            } else while (i < n && ch_at(fmt, i) >= '0' && ch_at(fmt, i) <= '9') {
                p = p * 10 + (ch_at(fmt, i++) - '0');
                if (p > 100000000) refuse("a format precision too large");
            }
            sp.prec = p;
        }
        while (i < n
               && (ch_at(fmt, i) == 'l' || ch_at(fmt, i) == 'h' || ch_at(fmt, i) == 'L'))
            i++;
        if (i >= n) raise_msg(E_ValueError, "incomplete format");
        uint32_t ty = ch_at(fmt, i);
        if (!arg) arg = next_arg();
        Val body;
        uint32_t nprefix = 0;
        bool numeric = false;
        switch (ty) {
        case 's': case 'r': case 'a':
            body = ty == 's' ? to_str(arg) : ty == 'r' ? repr(arg) : ascii_(arg);
            if (sp.prec >= 0 && sp.prec < (int64_t)slen(body))
                body = str_slice(body, 0, sp.prec);
            break;
        case 'c':
            if (is_intlike(arg)) {
                int64_t cp = to_i64(arg, "%c");
                if (cp < 0 || cp > 0x10ffff)
                    raise_msg(E_OverflowError, "%c arg not in range(0x110000)");
                uint32_t u = (uint32_t)cp;
                body = str_wide(&u, 1);
            } else {
                body = text(arg, "%c requires int or char");
                if (slen(body) != 1) raise_msg(E_TypeError, "%c requires int or char");
            }
            break;
        case 'd': case 'i': case 'u': case 'x': case 'X': case 'o': {
            Val x = arg;
            if (!is_intlike(x)) {
                if (is_kind(x, K_FLOAT) && (ty == 'd' || ty == 'i' || ty == 'u'))
                    x = b_int(x);
                else raise_msg(E_TypeError, "%d format: a real number is required");
            }
            x = unwrap(x);
            int base = ty == 'x' || ty == 'X' ? 16 : ty == 'o' ? 8 : 10;
            bool negv = is_int(x) ? as_i(x) < 0 : (O(x)->flags & F_NEG) != 0;
            Val mag = int_to_str(negv ? neg(x) : x, base, false, ty == 'X');
            Buf b;
            if (negv) b.ch('-');
            else if (sp.sign == '+') b.ch('+');
            else if (sp.sign == ' ') b.ch(' ');
            if (sp.alt && base != 10) { b.ch('0'); b.ch(ty); }
            nprefix = (uint32_t)b.n;
            if (sp.prec > (int64_t)slen(mag))
                for (int64_t z = sp.prec - slen(mag); z > 0; z--) b.ch('0');
            b.add(mag);
            body = b.done();
            numeric = true;
            break;
        }
        case 'f': case 'F': case 'e': case 'E': case 'g': case 'G': {
            Spec fs;
            fs.type = (char)ty; fs.prec = sp.prec; fs.sign = sp.sign; fs.alt = sp.alt;
            double d = to_double(arg);
            body = format_float(d, fs);
            nprefix = (signbit(d) || sp.sign == '+' || sp.sign == ' ') ? 1 : 0;
            numeric = true;
            break;
        }
        default:
            raise_msg(E_ValueError, "unsupported format character");
        }
        Spec ps;
        ps.width = sp.width;
        ps.align = sp.align;
        if (sp.zero && numeric && sp.align != '<') { ps.align = '='; ps.fill = '0'; }
        out.add(pad_field(ps, body, nprefix, '>'));
    }
    if (!mapping && ai < na && !(na == 1 && !tuple && !used_any && false))
        raise_msg(E_TypeError, "not all arguments converted during string formatting");
    // Text with nothing to convert comes back as the object it is, of a subclass of
    // str as well (an empty one comes back as the one empty str).
    if (!converted && n && fmtv != fmt) return fmtv;
    return out.done();
}

// "...{}...".format(args, name=value): the plain forms only. The last of `av` are
// the values of `kwnames`.
static Val str_format(Val self, const Val* av, int n, Val kwnames) {
    Val s = text(self, "format of something that is not a str");
    uint32_t len_ = slen(s);
    int nk = kwnames ? (int)O(kwnames)->aux : 0, np = n - nk;
    Buf out;
    int auto_i = 0, numbering = 0;      // 1: fields counted, 2: fields numbered
    for (uint32_t i = 0; i < len_; i++) {
        uint32_t c = ch_at(s, i);
        if (c == '{') {
            if (i + 1 < len_ && ch_at(s, i + 1) == '{') { out.ch('{'); i++; continue; }
            uint32_t j = i + 1;
            while (j < len_ && ch_at(s, j) != '}') {
                if (ch_at(s, j) == '{' || ch_at(s, j) == '[' || ch_at(s, j) == '.')
                    refuse("a nested or attribute field in str.format");
                j++;
            }
            if (j >= len_)
                raise_msg(E_ValueError, "Single '{' encountered in format string");
            // field: [index][!conv][:spec]
            uint32_t k = i + 1, e = k;
            while (e < j && ch_at(s, e) != '!' && ch_at(s, e) != ':') e++;
            bool digits = e > k;
            for (uint32_t q = k; q < e; q++)
                if (ch_at(s, q) < '0' || ch_at(s, q) > '9') { digits = false; break; }
            Val v = 0;
            if (e == k || digits) {
                int idx = 0;
                if (e == k) {
                    if (numbering == 2)
                        raise_msg(E_ValueError, "cannot switch from manual field "
                                  "specification to automatic field numbering");
                    numbering = 1;
                    idx = auto_i++;
                } else {
                    if (numbering == 1)
                        raise_msg(E_ValueError, "cannot switch from automatic field "
                                  "numbering to manual field specification");
                    numbering = 2;
                    if (e - k > 8) refuse("a field number of many digits in str.format");
                    for (uint32_t q = k; q < e; q++)
                        idx = idx * 10 + (int)(ch_at(s, q) - '0');
                }
                if (idx >= np)
                    raise_msg(E_IndexError,
                              "Replacement index out of range for positional args tuple");
                v = av[idx];
            } else {
                // A field by name is one of the named arguments, or KeyError.
                Val name = str_slice(s, k, e);
                for (int q = 0; q < nk && !v; q++)
                    if (eq(TU(kwnames)->d[q], name)) v = av[np + q];
                if (!v) raise(exc_new(E_KeyError, &name, 1));
            }
            k = e;
            if (k < j && ch_at(s, k) == '!') {
                uint32_t cv = k + 1 < j ? ch_at(s, k + 1) : 0;
                v = cv == 'r'   ? repr(v)
                    : cv == 's' ? to_str(v)
                    : cv == 'a' ? ascii_(v)
                                : 0;
                if (!v) raise_msg(E_ValueError, "Unknown conversion specifier");
                k += 2;
            }
            Val spec = g_empty_str;
            if (k < j && ch_at(s, k) == ':') spec = str_slice(s, k + 1, j);
            else if (k < j)
                raise_msg(E_ValueError, "expected ':' after conversion specifier");
            out.add(format(v, spec));
            i = j;
        } else if (c == '}') {
            if (i + 1 < len_ && ch_at(s, i + 1) == '}') { out.ch('}'); i++; continue; }
            raise_msg(E_ValueError, "Single '}' encountered in format string");
        } else out.ch(c);
    }
    return out.done();
}
Val str_format_named(Val self, const Val* argv, int n, Val kwnames) {
    return str_format(self, argv, n, kwnames);
}
Val m_format(Val self, Val a) { USER1(A_format, a); return str_format(self, &a, 1, 0); }
Val m_format(Val self, Val a, Val b) {
    USER2(A_format, a, b);
    Val v[2] = {a, b};
    return str_format(self, v, 2, 0);
}
Val m_format(Val self, Val a, Val b, Val c) {
    USER3(A_format, a, b, c);
    Val v[3] = {a, b, c};
    return str_format(self, v, 3, 0);
}

// str.translate with a dict of code points, as str.maketrans builds it.
Val m_translate(Val self, Val table) {
    USER1(A_translate, table);
    Val s = text(self, "translate of something that is not a str");
    if (!is_kind(table, K_DICT)) refuse("str.translate with a table that is not a dict");
    Buf out;
    for (uint32_t i = 0; i < slen(s); i++) {
        uint32_t c = ch_at(s, i);
        Val r = dict_find(D(table), mk_int(c));
        if (!r) out.ch(c);
        else if (r == vNone) continue;
        else if (is_int(r)) out.ch((uint32_t)as_i(r));
        else out.add(text(r, "character mapping must return integer, None or str"));
    }
    return out.done();
}

Val str_maketrans(Val a, Val b) {
    Val d = dict_new();
    if (!b) {
        if (!is_kind(a, K_DICT))
            raise_msg(E_TypeError,
                      "if you give only one argument to maketrans it must be a dict");
        Dict* s = D(a);
        for (uint32_t i = 0; i < s->n; i++) {
            if (!s->e[i].k) continue;
            Val k = s->e[i].k;
            if (!is_int(k)) {
                k = text(k, "keys in translate table must be strings or integers");
                if (slen(k) != 1)
                    raise_msg(E_ValueError,
                              "string keys in translate table must be of length 1");
                k = mk_int(ch_at(k, 0));
            }
            dict_set(D(d), k, s->e[i].v);
        }
        return d;
    }
    Val x = text(a, "maketrans"), y = text(b, "maketrans");
    if (slen(x) != slen(y))
        raise_msg(E_ValueError,
                  "the first two maketrans arguments must have equal length");
    for (uint32_t i = 0; i < slen(x); i++)
        dict_set(D(d), mk_int(ch_at(x, i)), mk_int(ch_at(y, i)));
    return d;
}

}  // namespace rt
