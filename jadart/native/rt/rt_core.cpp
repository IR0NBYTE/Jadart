// Memory, errors, strings, tuples and lists.
#include "rt_int.h"
#include <locale.h>
#include <pthread.h>
#include <sys/mman.h>
#ifdef __APPLE__
#include <xlocale.h>
#endif

namespace rt {

RT_TLS Thread T;
Obj o_none = {K_NONE, K_NONE, F_PERM, 0};
Obj o_true = {K_BOOL, K_BOOL, F_PERM, 1};
Obj o_false = {K_BOOL, K_BOOL, F_PERM, 0};
Obj o_notimpl = {K_NOTIMPL, K_NOTIMPL, F_PERM, 0};
Obj o_ellipsis = {K_ELLIPSIS, K_ELLIPSIS, F_PERM, 0};
Obj o_dummy = {K_DUMMY, K_DUMMY, F_PERM, 0};
Val g_chr[256];
Val g_empty_str, g_empty_tuple, g_empty_bytes;
bool g_ready = false;

// ------------------------------------------------------------------ memory
//
// A lift allocates by moving a pointer through one reserved range and frees nothing.
// What must outlast every lift is allocated in chunks that are never given back
// (`enter_perm`). The range is address space only: it is opened for reading and
// writing a step at a time as the pointer reaches it, so a system that counts what
// a process may write (no overcommit) counts what was used and not the range, and
// one that has no room for the whole range gives a smaller one.

static const size_t RESERVE = (size_t)1 << 35;          // address space, not memory
static const size_t RESERVE_LEAST = (size_t)1 << 31;
static const size_t OPEN_STEP = (size_t)64 << 20;
static size_t g_arena_max = (size_t)3 << 29;            // 1.5 GB a lift, then refuse
static bool g_huge = true;
static RT_TLS char* t_open = 0;         // the range can be written up to here
static RT_TLS char* t_lift_lim = 0;     // where the lift at work has to stop
static const size_t PERM_CHUNK = (size_t)1 << 20;
static char* g_perm_cur = 0;
static char* g_perm_lim = 0;
static RT_TLS char* t_save_cur = 0;
static RT_TLS char* t_save_lim = 0;
static RT_TLS int t_perm_depth = 0;
static RT_TLS bool t_inited = false;
uint64_t g_perm_bytes = 0;

static void set_lim() { T.lim = t_open < t_lift_lim ? t_open : t_lift_lim; }

// Open the range up to `end` at least. False where the system has no memory for it.
static bool open_to(char* end) {
    if (end <= t_open) return true;
    size_t step = ((size_t)(end - t_open) + OPEN_STEP - 1) & ~(OPEN_STEP - 1);
    if (step > (size_t)(T.cap - t_open)) step = (size_t)(T.cap - t_open);
    if (mprotect(t_open, step, PROT_READ | PROT_WRITE) != 0) return false;
#ifdef MADV_HUGEPAGE
    // Everything here is written once, front to back: large pages save most of the
    // faults. Advice only; where the system does not take it nothing changes.
    if (g_huge) madvise(t_open, step, MADV_HUGEPAGE);
#endif
    t_open += step;
    return true;
}

// False where this thread cannot have an arena: the engine is then not for it, and
// every entry says so instead of running.
const char* g_no_thread = "no address space for the engine";

// The low end of this thread's stack, where the system tells it.
static char* g_stack_lo = 0;
int64_t stack_left() {
    char here;
    return g_stack_lo && g_stack_lo < &here ? (int64_t)(&here - g_stack_lo) : -1;
}

static locale_t g_c_locale = (locale_t)0;
static thread_local locale_t t_callers = (locale_t)0;

bool locale_init() {
    if (!g_c_locale) g_c_locale = newlocale(LC_ALL_MASK, "C", (locale_t)0);
    return g_c_locale != (locale_t)0;
}
InC::InC() { was = (void*)uselocale(g_c_locale); t_callers = (locale_t)was; }
InC::~InC() { uselocale((locale_t)was); }
Outside::Outside() { was = (void*)uselocale(t_callers); }
Outside::~Outside() { uselocale((locale_t)was); }

// The megabytes a word of the environment names: a whole number above zero in plain
// digits, spaces around it or none, or 0 (lifts._number reads the same way).
static size_t megabytes(const char* e) {
    size_t v = 0;
    int digits = 0;
    if (!e) return 0;
    while (*e == ' ' || *e == '\t') e++;
    for (; *e >= '0' && *e <= '9'; e++) {
        if (++digits > 9) return 0;
        v = v * 10 + (size_t)(*e - '0');
    }
    while (*e == ' ' || *e == '\t') e++;
    return *e ? 0 : v;
}

bool thread_init() {
    if (t_inited) return true;
    // The stack this thread runs on: under a megabyte of it left is not enough for
    // the frames of the generated code, and the engine is not for this thread.
    pthread_attr_t at;
    void* lo = 0; size_t sz = 0;
    if (pthread_getattr_np(pthread_self(), &at) == 0) {
        pthread_attr_getstack(&at, &lo, &sz);
        pthread_attr_destroy(&at);
    }
    char here;
    if (lo && (char*)lo < &here) g_stack_lo = (char*)lo;
    if (lo && (char*)lo < &here && (size_t)(&here - (char*)lo) < ((size_t)1 << 20)) {
        g_no_thread = "too little stack on this thread for the engine";
        return false;
    }
    const char* e = getenv("JADART_NATIVE_MEM_MB");
    if (megabytes(e)) g_arena_max = megabytes(e) << 20;
    e = getenv("JADART_NATIVE_HUGE");
    if (e && e[0] == '0') g_huge = false;
    void* p = MAP_FAILED;
    size_t got = RESERVE;
    for (; got >= RESERVE_LEAST; got >>= 1) {
        p = mmap(0, got, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
        if (p != MAP_FAILED) break;
    }
    if (p == MAP_FAILED) return false;
    t_inited = true;
    T.base = T.cur = t_open = (char*)p;
    T.cap = T.base + got;
    t_lift_lim = T.base + (g_arena_max < got ? g_arena_max : got);
    set_lim();
    T.depth = 0;
    T.max_depth = 400;
    // For measuring only: map this much of the arena now, so that the first use of a
    // page is not counted against whatever runs first.
    const char* pt = getenv("JADART_NATIVE_PRETOUCH_MB");
    if (megabytes(pt)) {
        size_t n = megabytes(pt) << 20;
        if (n > got) n = got;
        if (open_to(T.base + n))
            for (size_t i = 0; i < n; i += 4096) T.base[i] = 0;
        set_lim();
    }
    T.perm = false;
    // Less room for the runtime's own frames, which check nothing.
    if (lo && (char*)lo < &here)
        T.stack_limit = (char*)lo + ((size_t)384 << 10);
    else
        T.stack_limit = &here - ((size_t)6 << 20);
    return true;
}

void* alloc_slow(size_t n) {
    if (t_perm_depth) {
        if (n > PERM_CHUNK / 4) {
            g_perm_bytes += n;
            void* p = malloc(n);
            if (!p) refuse("out of memory");
            return p;
        }
        char* c = (char*)malloc(PERM_CHUNK);
        if (!c) refuse("out of memory");
        g_perm_bytes += PERM_CHUNK;
        T.cur = c + n;
        T.lim = c + PERM_CHUNK;
        return c;
    }
    if (n > (size_t)(t_lift_lim - T.cur))
        refuse("a lift needs more memory than the engine may take");
    char* p = T.cur;
    if (!open_to(p + n)) refuse("out of memory");
    set_lim();
    T.cur = p + n;
    return p;
}

void enter_perm() {
    if (t_perm_depth++ == 0) {
        t_save_cur = T.cur; t_save_lim = T.lim;
        T.cur = g_perm_cur; T.lim = g_perm_lim;
        T.newflags = F_PERM;
        T.perm = true;
    }
}

void leave_perm() {
    if (--t_perm_depth == 0) {
        g_perm_cur = T.cur; g_perm_lim = T.lim;
        T.cur = t_save_cur; T.lim = t_save_lim;
        T.newflags = 0;
        T.perm = false;
    }
}

// Nothing is given back between calls (what a call leaves in the lasting tables may
// point at what it made), so the limit of one call is counted from where it starts.
void lift_room() {
    if (t_perm_depth) return;
    size_t room = (size_t)(T.cap - T.cur);
    t_lift_lim = T.cur + (g_arena_max < room ? g_arena_max : room);
    set_lim();
}

void* alloc_raw(size_t bytes) {
    size_t w = (bytes + 7) >> 3;
    Raw* r = (Raw*)alloc(8 + w * 8);
    hdr(&r->h, K_RAW, K_RAW, (uint32_t)w);
    return r->d;
}

// ------------------------------------------------------------------ errors

void refuse(const char* why) {
    if (!T.refused) T.refused = why;
    throw Refuse{why};
}
void dirty() { T.dirty = true; }
void raise(Val exc) { throw PyExc{exc}; }

// The words of the last exception that raise_msg made, for whoever debugs.
RT_TLS char t_worded[200];

void raise_msg(int tid, const char* msg) {
    if (tid == E_TypeError || tid == E_NameError || tid == E_UnboundLocalError) {
        // Nothing in the source catches these, so one raised here is a fault of the
        // translation: the function is given up, not answered wrongly.
        size_t n = strlen(msg);
        char* m = (char*)malloc(n + 32);
        snprintf(m, n + 32, "error %d: %s", tid, msg);
        refuse(m);
    }
    // The words are the runtime's own and may not be CPython's (they differ between
    // its versions too), so they are for whoever debugs the engine: the program may
    // catch the exception by its class and may not read it (WORDED).
    // They are kept beside the exception and not in it: `e.args` then finds nothing
    // where it reads, and asks (getattr_opt).
    snprintf(t_worded, sizeof t_worded, "%s", msg);
    Val e = exc_new(tid, 0, 0);
    ((Inst*)e)->s[0] = 0;
    O(e)->aux = WORDED;
    raise(e);
}

void raise_key(Val key) { raise(exc_new(E_KeyError, &key, 1)); }

void raise_unbound(const char* name) {
    char m[200];
    snprintf(m, sizeof m, "local variable '%s' read before it was assigned", name);
    raise_msg(E_UnboundLocalError, m);
}

void raise_stop(Val value) {
    if (value && value != vNone) raise(exc_new(E_StopIteration, &value, 1));
    raise(exc_new(E_StopIteration, 0, 0));
}

void too_deep() {
    // CPython would raise RecursionError somewhere near here, and where exactly
    // depends on the interpreter: Python lifts this function.
    refuse("recursion deeper than the engine follows");
}

void stack_overflow() { refuse("out of stack"); }

// ------------------------------------------------------------------ strings

static uint64_t fnv(const uint8_t* p, size_t n) {
    uint64_t h = 0xcbf29ce484222325ull;
    for (size_t i = 0; i < n; i++) { h ^= p[i]; h *= 0x100000001b3ull; }
    h ^= h >> 29;
    // Never 0 (not worked out yet) and never -1 (a set's mark for a deleted entry).
    if (h == 0 || h == (uint64_t)-1) h = 0x9e3779b97f4a7c15ull;
    return h;
}

uint64_t str_hash(Val s) {
    Str* p = S(s);
    if (p->hash) { COUNT(str_hash_had); return p->hash; }
    // The empty text hashes to 0 in CPython under every seed, so a set that holds it
    // among numbers has one order there, and must have the same here.
    if (slen(s) == 0) return 0;
#ifdef RT_COUNT
    if (slen(s) <= 7) COUNT(str_hash_7); else if (slen(s) <= 15) COUNT(str_hash_15);
    else COUNT(str_hash_long);
    COUNT_N(str_hash_bytes, slen(s));
#endif
    uint64_t h;
    if (is_wide(s)) {
        // As the narrow string of the same characters would hash, were there one.
        const uint32_t* w = (const uint32_t*)p->d;
        h = 0xcbf29ce484222325ull;
        for (uint32_t i = 0; i < slen(s); i++) {
            h ^= w[i] & 0xff; h *= 0x100000001b3ull;
            h ^= w[i] >> 8; h *= 0x100000001b3ull;
        }
        h ^= h >> 29;
        if (h == 0 || h == (uint64_t)-1) h = 0x9e3779b97f4a7c15ull;
    } else {
        h = fnv((const uint8_t*)p->d, slen(s));
    }
    p->hash = h;
    return h;
}

Val str_alloc(size_t n, bool wide) {
    if (n > 0x7fffffff) refuse("a str too long");
#ifdef RT_COUNT
    if (n <= 7) COUNT(str_new_7); else if (n <= 15) COUNT(str_new_15);
    else if (n <= 31) COUNT(str_new_31); else COUNT(str_new_long);
    COUNT_N(str_new_bytes, n);
#endif
    size_t bytes = wide ? n * 4 : n + 1;
    Str* s = (Str*)alloc(16 + round8(bytes));
    hdr(&s->h, K_STR, K_STR, (uint32_t)n);
    if (wide) s->h.flags |= F_WIDE; else s->d[n] = 0;
    s->hash = 0;
    return (Val)s;
}

Val str_new(const char* p, size_t n) {
    if (n == 0) return g_empty_str;
    if (n == 1) return g_chr[(uint8_t)p[0]];
    Val s = str_alloc(n, false);
    cpy(S(s)->d, p, n);
    return s;
}

Val str_c(const char* z) { return str_new(z, strlen(z)); }

Val str_wide(const uint32_t* p, size_t n) {
    bool wide = false;
    for (size_t i = 0; i < n; i++) if (p[i] > 255) { wide = true; break; }
    if (!wide) {
        if (n == 0) return g_empty_str;
        if (n == 1) return g_chr[p[0]];
        Val s = str_alloc(n, false);
        for (size_t i = 0; i < n; i++) S(s)->d[i] = (char)p[i];
        return s;
    }
    Val s = str_alloc(n, true);
    cpy(S(s)->d, p, n * 4);
    return s;
}

Val str_finish(Val s) {
    if (!is_wide(s)) return s;
    const uint32_t* w = (const uint32_t*)S(s)->d;
    return str_wide(w, slen(s)) ;
}

// UTF-8 as Python's "surrogatepass" reads it: a lone surrogate is a character.
// The same text in an object of its own, whatever `s` is.
Val str_fresh(Val s) {
    Val t = str_alloc(slen(s), is_wide(s));
    cpy(S(t)->d, S(s)->d, is_wide(s) ? (size_t)slen(s) * 4 : slen(s));
    return t;
}

Val str_from_utf8(const char* p, size_t n) {
    bool ascii = true;
    for (size_t i = 0; i < n; i++) if ((uint8_t)p[i] >= 0x80) { ascii = false; break; }
    if (ascii) return str_new(p, n);
    uint32_t* w = (uint32_t*)alloc_raw(n * 4);
    size_t k = 0;
    const uint8_t* u = (const uint8_t*)p;
    for (size_t i = 0; i < n;) {
        uint32_t c = u[i];
        if (c < 0x80) {
            w[k++] = c;
            i++;
        } else if (c < 0xe0 && i + 1 < n) {
            w[k++] = (c & 0x1f) << 6 | (u[i + 1] & 0x3f);
            i += 2;
        } else if (c < 0xf0 && i + 2 < n) {
            w[k++] = (c & 0x0f) << 12 | (u[i + 1] & 0x3f) << 6 | (u[i + 2] & 0x3f);
            i += 3;
        } else if (i + 3 < n) {
            w[k++] = (c & 0x07) << 18 | (u[i + 1] & 0x3f) << 12 | (u[i + 2] & 0x3f) << 6
                     | (u[i + 3] & 0x3f);
            i += 4;
        } else refuse("bad UTF-8 handed to the engine");
    }
    return str_wide(w, k);
}

bool str_eq(Val a, Val b) {
    COUNT(str_eq);
    if (a == b) { COUNT(str_eq_same); return true; }
    uint32_t n = slen(a);
    if (n != slen(b)) { COUNT(str_eq_len); return false; }
    uint8_t fa = O(a)->flags, fb = O(b)->flags;
    if ((fa & fb & F_INTERNED)) { COUNT(str_eq_interned); return false; }
    if ((fa ^ fb) & F_WIDE) return false;       // one has a character above 255
    uint64_t ha = S(a)->hash, hb = S(b)->hash;
    if (ha && hb && ha != hb) { COUNT(str_eq_hash); return false; }
#ifndef RT_COUNT
    if (!(fa & F_WIDE)) return str_same_bytes(a, b, n);
#endif
#ifdef RT_COUNT
    if (n <= 7) COUNT(str_eq_cmp_7); else if (n <= 15) COUNT(str_eq_cmp_15);
    else COUNT(str_eq_cmp_long);
#endif
    return memcmp(S(a)->d, S(b)->d, (fa & F_WIDE) ? (size_t)n * 4 : n) == 0;
}

bool str_eq_slow(Val a, Val lit) {
    if (is_int(a)) return false;
    if (O(a)->kind == K_STR) return str_eq(a, lit);
    if (O(a)->kind == K_STRSUB) return str_eq(((StrSub*)a)->v, lit);
    return eq_slow(a, lit);
}

bool str_ne_slow(Val a, Val lit) {
    if (is_int(a)) return true;
    if (O(a)->kind == K_STR) return !str_eq(a, lit);
    if (O(a)->kind == K_STRSUB) return !str_eq(((StrSub*)a)->v, lit);
    return ne_slow(a, lit);
}

int str_cmp(Val a, Val b) {
    uint32_t na = slen(a), nb = slen(b), n = na < nb ? na : nb;
    if (!is_wide(a) && !is_wide(b)) {
        int c = memcmp(S(a)->d, S(b)->d, n);
        if (c) return c < 0 ? -1 : 1;
    } else {
        for (uint32_t i = 0; i < n; i++) {
            uint32_t x = ch_at(a, i), y = ch_at(b, i);
            if (x != y) return x < y ? -1 : 1;
        }
    }
    return na < nb ? -1 : na > nb ? 1 : 0;
}

Val str_slice(Val s, int64_t lo, int64_t hi) {
    if (hi <= lo) return g_empty_str;
    if (lo == 0 && hi == slen(s) && O(s)->kind == K_STR) return s;
    if (!is_wide(s)) return str_new(S(s)->d + lo, hi - lo);
    return str_wide((const uint32_t*)S(s)->d + lo, hi - lo);
}

Val str_concat(Val a, Val b) {
    uint32_t na = slen(a), nb = slen(b);
    if (na == 0) return b;
    if (nb == 0) return a;
    bool wa = is_wide(a), wb = is_wide(b);
    if (!wa && !wb) {
        Val s = str_alloc((size_t)na + nb, false);
        cpy(S(s)->d, S(a)->d, na);
        cpy(S(s)->d + na, S(b)->d, nb);
        return s;
    }
    Val s = str_alloc((size_t)na + nb, true);
    uint32_t* w = (uint32_t*)S(s)->d;
    for (uint32_t i = 0; i < na; i++) w[i] = ch_at(a, i);
    for (uint32_t i = 0; i < nb; i++) w[na + i] = ch_at(b, i);
    return s;
}

Val concat_n(const Val* p, int n) {
    size_t total = 0;
    bool wide = false;
    for (int i = 0; i < n; i++) {
        Val v = p[i];
        if (RT_UNLIKELY(!is_str(v))) refuse("concat_n: not a str");
        total += slen(v);
        wide |= is_wide(v);
    }
    if (total == 0) return g_empty_str;
    if (!wide) {
        if (total == 1) {
            // Not the part itself: Python makes a str of its own here, and the part
            // may be one whose identity counts.
            for (int i = 0; i < n; i++)
                if (slen(p[i])) return g_chr[(uint8_t)S(p[i])->d[0]];
        }
        Val s = str_alloc(total, false);
        char* d = S(s)->d;
        for (int i = 0; i < n; i++) {
            uint32_t k = slen(p[i]);
            cpy(d, S(p[i])->d, k);
            d += k;
        }
        return s;
    }
    Val s = str_alloc(total, true);
    uint32_t* w = (uint32_t*)S(s)->d;
    for (int i = 0; i < n; i++) {
        uint32_t k = slen(p[i]);
        for (uint32_t j = 0; j < k; j++) *w++ = ch_at(p[i], j);
    }
    return s;
}

// The intern table: open addressing over lasting strings. `intern` gives the one copy
// of a text, so two interned strings are equal exactly when they are one object.
static Val* g_itab = 0;
static uint32_t g_imask = 0, g_icount = 0;

uint32_t intern_count() { return g_icount; }

static void itab_grow() {
    uint32_t nm = g_imask ? g_imask * 2 + 1 : 4095;
    Val* nt = (Val*)calloc((size_t)nm + 1, sizeof(Val));
    for (uint32_t i = 0; g_itab && i <= g_imask; i++) {
        Val s = g_itab[i];
        if (!s) continue;
        uint32_t j = (uint32_t)str_hash(s) & nm;
        while (nt[j]) j = (j + 1) & nm;
        nt[j] = s;
    }
    free(g_itab);
    g_itab = nt; g_imask = nm;
}

uint32_t g_py_version = 0;

Val intern(Val s) {
    if (is_int(s)) refuse("intern of a non-str");
    if (O(s)->kind == K_STRSUB) s = ((StrSub*)s)->v;
    if (O(s)->kind != K_STR) refuse("intern of a non-str");
    if (O(s)->flags & F_INTERNED) { COUNT(intern_was); return s; }
#ifdef RT_COUNT
    if (slen(s) <= 7) COUNT(intern_7); else if (slen(s) <= 15) COUNT(intern_15);
    else COUNT(intern_long);
#endif
    if ((g_icount + 1) * 2 > g_imask) itab_grow();
    uint64_t h = str_hash(s);
    uint32_t j = (uint32_t)h & g_imask;
    while (g_itab[j]) {
        Val t = g_itab[j];
        if (S(t)->hash == h && slen(t) == slen(s)
            && !((O(t)->flags ^ O(s)->flags) & F_WIDE)
            && memcmp(S(t)->d, S(s)->d, is_wide(s) ? (size_t)slen(s) * 4 : slen(s)) == 0)
            return t;
        j = (j + 1) & g_imask;
    }
    Val t = s;
    // A copy where `s` will not last, or is some one object of Python's: the one the
    // table hands out for this text must be nobody's.
    if (!(O(s)->flags & F_PERM) || (O(s)->flags & F_ID)) {
        enter_perm();
        t = str_alloc(slen(s), is_wide(s));
        cpy(S(t)->d, S(s)->d, is_wide(s) ? (size_t)slen(s) * 4 : slen(s));
        S(t)->hash = h;
        leave_perm();
    }
    O(t)->flags |= F_INTERNED;
    g_itab[j] = t;
    g_icount++;
    COUNT(intern_new);
    return t;
}

Val intern_c(const char* utf8, size_t n) {
    enter_perm();
    Val s = str_from_utf8(utf8, n);
    leave_perm();
    return intern(s);
}

const char* cstr(Val v) {
    if (is_int(v)) {
        char* b = (char*)alloc(32);
        snprintf(b, 32, "%lld", (long long)as_i(v));
        return b;
    }
    if (O(v)->kind == K_STRSUB) v = ((StrSub*)v)->v;
    if (O(v)->kind != K_STR) return type_name(v);
    uint32_t n = slen(v);
    char* b = (char*)alloc(round8((size_t)n * 4 + 1));
    char* q = b;
    for (uint32_t i = 0; i < n; i++) {
        uint32_t c = ch_at(v, i);
        if (c < 0x80) *q++ = (char)c;
        else if (c < 0x800) {
            *q++ = (char)(0xc0 | c >> 6);
            *q++ = (char)(0x80 | (c & 0x3f));
        } else if (c < 0x10000) {
            *q++ = (char)(0xe0 | c >> 12); *q++ = (char)(0x80 | ((c >> 6) & 0x3f));
            *q++ = (char)(0x80 | (c & 0x3f));
        } else {
            *q++ = (char)(0xf0 | c >> 18); *q++ = (char)(0x80 | ((c >> 12) & 0x3f));
            *q++ = (char)(0x80 | ((c >> 6) & 0x3f)); *q++ = (char)(0x80 | (c & 0x3f));
        }
    }
    *q = 0;
    return b;
}

void Buf::room(size_t more) {
    if (n + more <= cap) return;
    size_t nc = cap ? cap * 2 : 64;
    while (nc < n + more) nc *= 2;
    if (wide) {
        uint32_t* nw = (uint32_t*)alloc_raw(nc * 4);
        if (n) cpy(nw, w, n * 4);
        w = nw;
    } else {
        char* np = (char*)alloc_raw(nc);
        if (n) cpy(np, p, n);
        p = np;
    }
    cap = nc;
}

void Buf::widen() {
    if (wide) return;
    uint32_t* nw = (uint32_t*)alloc_raw((cap ? cap : 64) * 4);
    for (size_t i = 0; i < n; i++) nw[i] = (uint8_t)p[i];
    if (!cap) cap = 64;
    w = nw; wide = true;
}

void Buf::ch(uint32_t c) {
    if (c > 255 && !wide) widen();
    room(1);
    if (wide) w[n++] = c; else p[n++] = (char)c;
}

void Buf::add(const char* s, size_t k) {
    room(k);
    if (wide) { for (size_t i = 0; i < k; i++) w[n + i] = (uint8_t)s[i]; }
    else cpy(p + n, s, k);
    n += k;
}

void Buf::add(Val s) {
    if (!is_str(s)) s = to_str(s);
    uint32_t k = slen(s);
    if (is_wide(s)) {
        widen();
        room(k);
        cpy(w + n, S(s)->d, (size_t)k * 4);
        n += k;
    } else add(S(s)->d, k);
}

Val Buf::done() { return wide ? str_wide(w, n) : str_new(p, n); }

// ------------------------------------------------------------------ bytes, tuples, lists

Val bytes_new(const uint8_t* p, size_t n) {
    if (n == 0 && g_empty_bytes) return g_empty_bytes;
    if (n > 0x7fffffff) refuse("bytes too long");
    Bytes* b = (Bytes*)alloc(16 + round8(n + 1));
    hdr(&b->h, K_BYTES, K_BYTES, (uint32_t)n);
    b->hash = 0;
    if (n && p) cpy(b->d, p, n);
    b->d[n] = 0;
    return (Val)b;
}

Val tuple_new(uint32_t n) {
    if (n == 0 && g_empty_tuple) return g_empty_tuple;
    Tuple* t = (Tuple*)alloc(8 + (size_t)(n ? n : 1) * 8);
    hdr(&t->h, K_TUPLE, K_TUPLE, n);
    return (Val)t;
}

Val tuple_of(const Val* p, uint32_t n) {
    COUNT(tuple_of); COUNT_N(tuple_of_items, n);
    Val t = tuple_new(n);
    if (n) cpy(TU(t)->d, p, (size_t)n * 8);
    return t;
}

Val list_new(uint32_t cap) {
    List* l = (List*)alloc(sizeof(List));
    hdr(&l->h, K_LIST, K_LIST, 0);
    l->len = 0; l->cap = cap;
    l->d = cap ? (Val*)alloc_raw((size_t)cap * 8) : 0;
    return (Val)l;
}

Val list_of(const Val* p, uint32_t n) {
    Val l = list_new(n);
    if (n) cpy(L(l)->d, p, (size_t)n * 8);
    L(l)->len = n;
    return l;
}

void list_grow(List* l) {
    uint32_t nc = l->cap ? l->cap + (l->cap >> 1) + 4 : 4;
    bool perm = l->h.flags & F_PERM;
    if (perm) enter_perm();
    Val* nd = (Val*)alloc_raw((size_t)nc * 8);
    if (perm) leave_perm();
    if (l->len) cpy(nd, l->d, (size_t)l->len * 8);
    l->d = nd; l->cap = nc;
}

Val float_new(double d) {
    Float* f = (Float*)alloc(16);
    hdr(&f->h, K_FLOAT, K_FLOAT, 0);
    f->v = d;
    return (Val)f;
}

Val cell_new(Val v) {
    Cell* c = (Cell*)alloc(16);
    hdr(&c->h, K_CELL, K_CELL, 0);
    c->v = v;
    return (Val)c;
}

Val range_new(int64_t a, int64_t b, int64_t c) {
    Range* r = (Range*)alloc(sizeof(Range));
    hdr(&r->h, K_RANGE, K_RANGE, 0);
    r->start = a; r->stop = b; r->step = c;
    return (Val)r;
}

Val slice_new(Val a, Val b, Val c) {
    Slice* s = (Slice*)alloc(sizeof(Slice));
    hdr(&s->h, K_SLICE, K_SLICE, 0);
    s->a = a ? a : vNone; s->b = b ? b : vNone; s->c = c ? c : vNone;
    return (Val)s;
}

Val func_new(const FuncInfo* fi, Val defaults, const Val* cells, uint32_t n) {
    Func* f = (Func*)alloc(sizeof(Func) + (n ? n - 1 : 0) * 8);
    hdr(&f->h, K_FUNC, K_FUNC, n);
    f->fi = fi; f->defaults = defaults; f->attrs = 0;
    f->c[0] = 0;
    for (uint32_t i = 0; i < n; i++) f->c[i] = cells[i];
    return (Val)f;
}

Val bound_new(Val self, Val func) {
    Bound* b = (Bound*)alloc(sizeof(Bound));
    hdr(&b->h, K_BOUND, K_BOUND, 0);
    b->self = self; b->func = func;
    return (Val)b;
}

void core_init() {
    enter_perm();
    g_empty_str = str_alloc(0, false);
    for (int i = 0; i < 256; i++) {
        Val s = str_alloc(1, false);
        S(s)->d[0] = (char)i;
        g_chr[i] = s;
    }
    g_empty_tuple = 0;
    g_empty_tuple = tuple_new(0);
    g_empty_bytes = 0;
    g_empty_bytes = bytes_new(0, 0);
    leave_perm();
    g_empty_str = intern(g_empty_str);
    for (int i = 0; i < 256; i++) g_chr[i] = intern(g_chr[i]);
}

}  // namespace rt
