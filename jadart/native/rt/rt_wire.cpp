// The flat byte interface: values in and out as bytes, and the C entry points that
// Python reaches through ctypes. Nothing here is CPython's API, so one binary serves
// every Python version.
//
// A value on the wire is a tag byte and its payload; every heap value is numbered as
// it is met, and a later mention of the same object is a back reference, so sharing
// and identity survive the crossing in both directions.
#include "rt_int.h"
#include <pthread.h>
#include <time.h>

namespace rt {

struct Out {
    uint8_t* p; size_t n, cap;
    Val* keys; uint32_t* vals; uint32_t mask, count;    // object -> its number
    void put(uint8_t b) { if (n == cap) grow(1); p[n++] = b; }
    void grow(size_t more) {
        size_t nc = cap ? cap * 2 : 4096;
        while (nc < n + more) nc *= 2;
        p = (uint8_t*)realloc(p, nc);
        if (!p) refuse("out of memory");
        cap = nc;
    }
    void bytes(const void* b, size_t k) {
        if (n + k > cap) grow(k);
        cpy(p + n, b, k);
        n += k;
    }
    void varint(uint64_t v) {
        while (v >= 0x80) {
            put((uint8_t)(v | 0x80));
            v >>= 7;
        }
        put((uint8_t)v);
    }
    // The number of `v` if it was written before, else -1 after numbering it.
    int64_t seen(Val v) {
        if (count * 2 >= mask) {
            uint32_t nm = mask ? mask * 2 + 1 : 1023;
            Val* nk = (Val*)calloc((size_t)nm + 1, sizeof(Val));
            uint32_t* nv = (uint32_t*)malloc(((size_t)nm + 1) * 4);
            for (uint32_t i = 0; mask && i <= mask; i++) {
                if (!keys[i]) continue;
                uint32_t s = (uint32_t)((keys[i] * 0x9E3779B97F4A7C15ull) >> 40) & nm;
                while (nk[s]) s = (s + 1) & nm;
                nk[s] = keys[i]; nv[s] = vals[i];
            }
            free(keys); free(vals);
            keys = nk; vals = nv; mask = nm;
        }
        uint32_t s = (uint32_t)((v * 0x9E3779B97F4A7C15ull) >> 40) & mask;
        while (keys[s]) {
            if (keys[s] == v) return vals[s];
            s = (s + 1) & mask;
        }
        keys[s] = v; vals[s] = count++;
        return -1;
    }
};

static void enc(Out& o, Val v);

// What the engine keeps for good (jd_keep), by the number each value got as it was
// read. A later call names one by that number, in either direction, so that one
// object of Python is one object here whenever it comes by.
struct In;
static Val* g_kidx_keys = 0; static uint32_t* g_kidx_vals = 0;
static uint32_t g_kidx_mask = 0, g_kidx_count = 0;
static RT_INLINE uint32_t kidx_slot(Val v) {
    return (uint32_t)((v * 0x9E3779B97F4A7C15ull) >> 36);
}
static void kidx_put(Val v, uint32_t number) {
    if ((g_kidx_count + 1) * 2 > g_kidx_mask) {
        uint32_t nm = g_kidx_mask ? g_kidx_mask * 2 + 1 : 4095;
        Val* nk = (Val*)calloc((size_t)nm + 1, sizeof(Val));
        uint32_t* nv = (uint32_t*)malloc(((size_t)nm + 1) * 4);
        if (!nk || !nv) refuse("out of memory");
        for (uint32_t i = 0; g_kidx_mask && i <= g_kidx_mask; i++) {
            if (!g_kidx_keys[i]) continue;
            uint32_t s = kidx_slot(g_kidx_keys[i]) & nm;
            while (nk[s]) s = (s + 1) & nm;
            nk[s] = g_kidx_keys[i]; nv[s] = g_kidx_vals[i];
        }
        free(g_kidx_keys); free(g_kidx_vals);
        g_kidx_keys = nk; g_kidx_vals = nv; g_kidx_mask = nm;
    }
    uint32_t s = kidx_slot(v) & g_kidx_mask;
    while (g_kidx_keys[s]) {
        if (g_kidx_keys[s] == v) return;        // the first number stands
        s = (s + 1) & g_kidx_mask;
    }
    g_kidx_keys[s] = v; g_kidx_vals[s] = number;
    g_kidx_count++;
}
static int64_t kidx_get(Val v) {
    if (!g_kidx_mask) return -1;
    uint32_t s = kidx_slot(v) & g_kidx_mask;
    while (g_kidx_keys[s]) {
        if (g_kidx_keys[s] == v) return g_kidx_vals[s];
        s = (s + 1) & g_kidx_mask;
    }
    return -1;
}

static void enc_slots(Out& o, Val v, const ClassInfo* c, uint32_t first_off) {
    // Every slot of the layout, the bases' first: by offset.
    uint32_t n = (c->size - first_off) / 8;
    o.varint(n);
    for (uint32_t i = 0; i < n; i++) {
        Val x = *(Val*)((char*)v + first_off + i * 8);
        if (!x) o.put('U'); else enc(o, x);
    }
}

static void enc_str(Out& o, Val s) {
    uint32_t n = slen(s);
    if (!is_wide(s)) {
        const uint8_t* p = (const uint8_t*)S(s)->d;
        size_t extra = 0;
        for (uint32_t i = 0; i < n; i++) extra += p[i] >> 7;
        o.varint(n + extra);
        if (!extra) { o.bytes(p, n); return; }
        for (uint32_t i = 0; i < n; i++) {
            if (p[i] < 128) o.put(p[i]);
            else { o.put(0xc0 | (p[i] >> 6)); o.put(0x80 | (p[i] & 0x3f)); }
        }
        return;
    }
    size_t total = 0;
    for (uint32_t i = 0; i < n; i++) {
        uint32_t c = ch_at(s, i);
        total += c < 0x80 ? 1 : c < 0x800 ? 2 : c < 0x10000 ? 3 : 4;
    }
    o.varint(total);
    for (uint32_t i = 0; i < n; i++) {
        uint32_t c = ch_at(s, i);
        if (c < 0x80) o.put((uint8_t)c);
        else if (c < 0x800) {
            o.put(0xc0 | (c >> 6));
            o.put(0x80 | (c & 0x3f));
        } else if (c < 0x10000) {
            o.put(0xe0 | (c >> 12));
            o.put(0x80 | ((c >> 6) & 0x3f));
            o.put(0x80 | (c & 0x3f));
        } else {
            o.put(0xf0 | (c >> 18)); o.put(0x80 | ((c >> 12) & 0x3f));
            o.put(0x80 | ((c >> 6) & 0x3f)); o.put(0x80 | (c & 0x3f));
        }
    }
}

static void enc(Out& o, Val v) {
    if (is_int(v)) {
        int64_t x = as_i(v);
        o.put('i');
        o.varint(((uint64_t)x << 1) ^ (uint64_t)(x >> 63));
        return;
    }
    Obj* h = O(v);
    switch (h->kind) {
    case K_NONE: o.put('N'); return;
    case K_BOOL: o.put(h->aux ? 'T' : 'F'); return;
    default: break;
    }
    if ((char*)__builtin_frame_address(0) < T.stack_limit) stack_overflow();
    if (h->flags & F_PERM) {
        int64_t k = kidx_get(v);
        if (k >= 0) { o.put('k'); o.varint((uint64_t)k); return; }
    }
    int64_t back = o.seen(v);
    if (back >= 0) { o.put('r'); o.varint((uint64_t)back); return; }
    const ClassInfo* c = h->tid >= TID_USER ? g_cls[h->tid] : 0;
    if (c) { o.put('O'); o.varint(h->tid); }
    switch (h->kind) {
    case K_BIG: {
        Val s = int_to_str(v, 10, false, false);
        o.put('I'); o.varint(slen(s)); o.bytes(S(s)->d, slen(s));
        return;
    }
    case K_FLOAT: o.put('f'); o.bytes(&((Float*)v)->v, 8); return;
    case K_STR: o.put('s'); enc_str(o, v); return;
    case K_BYTES: o.put('b'); o.varint(h->aux); o.bytes(((Bytes*)v)->d, h->aux); return;
    case K_TUPLE:
        o.put('t'); o.varint(h->aux);
        for (uint32_t i = 0; i < h->aux; i++) enc(o, TU(v)->d[i]);
        if (c && c->kind == K_TUPLE && c->size) {
            // The attributes of a tuple's subclass stand ahead of it.
            uint32_t n = c->size / 8;
            o.varint(n);
            for (uint32_t i = 0; i < n; i++) {
                Val x = *(Val*)((char*)v - 8 * (i + 1));
                if (!x) o.put('U'); else enc(o, x);
            }
        }
        return;
    case K_LIST:
        o.put('l'); o.varint(L(v)->len);
        for (uint32_t i = 0; i < L(v)->len; i++) enc(o, L(v)->d[i]);
        if (c) enc_slots(o, v, c, sizeof(List));
        return;
    case K_DICT: {
        Dict* d = D(v);
        if (h->tid == TID_DEFAULTDICT) { o.put('j'); enc(o, ((DefDict*)v)->factory); }
        else o.put(h->tid == TID_COUNTER ? 'n' : 'd');
        o.varint(d->used);
        for (uint32_t i = 0; i < d->n; i++) {
            if (!d->e[i].k) continue;
            enc(o, d->e[i].k); enc(o, d->e[i].v);
        }
        if (c) enc_slots(o, v, c, sizeof(Dict));
        return;
    }
    case K_SET: {
        // The elements in the order the table holds them, which is the order a loop
        // over the set takes: the reader checks it against CPython's where it counts.
        // With its table and the hash of each member: the reader makes a set of the
        // members and, where it hashes them all to the same numbers, wants its own
        // table to be this one.
        Set* st = SE(v);
        o.put('X');
        o.put((h->flags & F_FROZEN) ? 1 : 0);
        o.varint(st->mask);
        o.varint(st->fill);
        o.varint(st->fill);
        o.varint(st->finger);
        uint32_t seen = 0;
        for (uint64_t i = 0; i <= st->mask; i++) {
            Val k = st->t[i].k;
            if (!k) continue;
            seen++;
            o.varint(i);
            if (k == (Val)&o_dummy) { o.put('D'); continue; }
            enc(o, k);
            int64_t kh = st->t[i].h;
            o.bytes(&kh, 8);
        }
        if (seen != st->fill) refuse("a set whose table does not count as it holds");
        return;
    }
    case K_INST:
        if (!c) {
            if (g_cls[h->tid] && (g_cls[h->tid]->cflags & CF_EXC)) {
                o.put('E'); o.varint(h->tid);
                enc(o, ((Inst*)v)->s[0] ? ((Inst*)v)->s[0] : g_empty_tuple);
                return;
            }
            refuse("an object the engine cannot hand back");
        }
        o.put('o');
        enc_slots(o, v, c, 8);
        return;
    case K_INTSUB: case K_STRSUB:
        o.put('w');
        enc(o, ((IntSub*)v)->v);
        enc_slots(o, v, c, 16);
        return;
    case K_CLASS: o.put('C'); o.varint(h->aux); return;
    case K_FUNC: {
        const FuncInfo* fi = ((Func*)v)->fi;
        for (uint32_t i = 0; i < g_prog->nexports; i++)
            if (g_prog->exports[i] == fi) { o.put('G'); o.varint(i); return; }
        refuse("a function the engine cannot hand back");
    }
    case K_RANGE: {
        Range* r = (Range*)v;
        o.put('g');
        enc(o, mk_int(r->start)); enc(o, mk_int(r->stop)); enc(o, mk_int(r->step));
        return;
    }
    default: break;
    }
    refuse("a value the engine cannot hand back");
}

struct In {
    const uint8_t* p; const uint8_t* end;
    Val* memo; uint32_t nmemo, cap;
    uint8_t get() { if (p >= end) refuse("truncated input"); return *p++; }
    uint64_t varint() {
        uint64_t v = 0;
        for (int sh = 0;; sh += 7) {
            uint8_t b = get();
            v |= (uint64_t)(b & 0x7f) << sh;
            if (!(b & 0x80)) return v;
            if (sh > 56) refuse("bad input");
        }
    }
    uint32_t reserve() {
        if (nmemo == cap) {
            cap = cap ? cap * 2 : 1024;
            memo = (Val*)realloc(memo, (size_t)cap * sizeof(Val));
            if (!memo) refuse("out of memory");
        }
        memo[nmemo] = 0;
        return nmemo++;
    }
    void need(size_t k) { if ((size_t)(end - p) < k) refuse("truncated input"); }
};

static Val dec(In& in);
static In g_keep_in;        // its memo is what the engine keeps, by number

static void dec_slots(In& in, Val v, const ClassInfo* c, uint32_t first_off) {
    uint32_t n = (uint32_t)in.varint();
    if (n != (c->size - first_off) / 8)
        refuse("an object whose layout the engine and Python do not share");
    for (uint32_t i = 0; i < n; i++) {
        if (in.p < in.end && *in.p == 'U') { in.p++; continue; }
        Val x = dec(in);
        *(Val*)((char*)v + first_off + i * 8) = x;
    }
}

static Val dec_obj(In& in, uint8_t tag, int tid) {
    if ((char*)__builtin_frame_address(0) < T.stack_limit) stack_overflow();
    const ClassInfo* c = tid ? g_cls[tid] : 0;
    if (tid && (!c || (tid < TID_USER && tid != 39)))
        refuse("an instance of a class the engine does not have");
    switch (tag) {
    case 'I': {
        uint32_t n = (uint32_t)in.varint();
        in.need(n);
        Val s = str_new((const char*)in.p, n);
        in.p += n;
        uint32_t slot = in.reserve();
        return in.memo[slot] = int_parse(s, 10);
    }
    case 'f': {
        in.need(8);
        double d;
        cpy(&d, in.p, 8);
        in.p += 8;
        uint32_t slot = in.reserve();
        return in.memo[slot] = float_new(d);
    }
    case 's': {
        uint32_t n = (uint32_t)in.varint();
        in.need(n);
        Val s = str_from_utf8((const char*)in.p, n);
        in.p += n;
        // Among the tables the engine keeps, a str of Python's is this one str and
        // no other: what asks whether two of them are one object is answered as
        // Python answers it. Elsewhere short names are what dicts are keyed by: one
        // object for each text.
        if (&in == &g_keep_in) {
            // (Not the one object the engine itself has for an empty str or a single
            // character.)
            if (slen(s) <= 1) s = str_fresh(s);
            O(s)->flags |= F_ID;
        } else if (n <= 40) s = intern(s);
        uint32_t slot = in.reserve();
        return in.memo[slot] = s;
    }
    case 'b': {
        uint32_t n = (uint32_t)in.varint();
        in.need(n);
        Val b = bytes_new(in.p, n);
        in.p += n;
        uint32_t slot = in.reserve();
        return in.memo[slot] = b;
    }
    case 't': {
        uint32_t n = (uint32_t)in.varint();
        uint32_t slot = in.reserve();
        Val t;
        uint32_t ahead = 0;
        if (!tid && &in == &g_keep_in) {
            // Among the tables the engine keeps, this one tuple of Python's and no
            // other (the empty one too, of which Python has one).
            Tuple* e = (Tuple*)alloc(8 + 8 * (size_t)(n ? n : 1));
            hdr(&e->h, K_TUPLE, K_TUPLE, n);
            e->h.flags |= F_ID;
            t = (Val)e;
        } else if (!tid) t = n == 0 ? g_empty_tuple : tuple_new(n);
        else {
            // One of its own, with room ahead of it for what its class keeps there.
            if (c->kind != K_TUPLE) refuse("bad input: a tuple of a class that is none");
            ahead = c->size;
            char* p = (char*)alloc(ahead + 8 + 8 * (size_t)(n ? n : 1));
            memset(p, 0, ahead);
            Tuple* e = (Tuple*)(p + ahead);
            hdr(&e->h, K_TUPLE, K_TUPLE, n);
            t = (Val)e;
            O(t)->tid = (uint16_t)tid;
            if (c->ovr) O(t)->flags |= F_OVR;
        }
        in.memo[slot] = t;
        for (uint32_t i = 0; i < n; i++) TU(t)->d[i] = mk_int(0);
        for (uint32_t i = 0; i < n; i++) TU(t)->d[i] = dec(in);
        if (ahead) {
            if (in.varint() != ahead / 8)
                refuse("an object whose layout the engine and Python do not share");
            for (uint32_t i = 0; i < ahead / 8; i++) {
                if (in.p < in.end && *in.p == 'U') { in.p++; continue; }
                Val x = dec(in);
                *(Val*)((char*)t - 8 * (i + 1)) = x;
            }
        }
        return t;
    }
    case 'l': {
        uint32_t n = (uint32_t)in.varint();
        uint32_t slot = in.reserve();
        Val l = tid ? inst_new(tid) : list_new(n);
        in.memo[slot] = l;
        for (uint32_t i = 0; i < n; i++) list_push(l, dec(in));
        if (tid) dec_slots(in, l, c, sizeof(List));
        return l;
    }
    case 'd': {
        uint32_t n = (uint32_t)in.varint();
        uint32_t slot = in.reserve();
        Val d = tid ? inst_new(tid) : dict_new();
        in.memo[slot] = d;
        for (uint32_t i = 0; i < n; i++) {
            Val k = dec(in);
            Val v = dec(in);
            dict_set(D(d), k, v);
        }
        if (tid) dec_slots(in, d, c, sizeof(Dict));
        return d;
    }
    case 'j': case 'n': {
        // A defaultdict (what makes its values first) or a Counter.
        uint32_t slot = in.reserve();
        Val d = tag == 'j' ? defaultdict_new(vNone) : counter_new(0);
        in.memo[slot] = d;
        if (tag == 'j') {
            Val f = dec(in);
            if (f != vNone && b_callable(f) != vTrue) refuse("bad input: a defaultdict");
            ((DefDict*)d)->factory = f;
        }
        uint32_t n = (uint32_t)in.varint();
        for (uint32_t i = 0; i < n; i++) {
            Val k = dec(in);
            Val v = dec(in);
            dict_set(D(d), k, v);
        }
        return d;
    }
    case 'S': case 'Z': {
        uint32_t n = (uint32_t)in.varint();
        uint32_t slot = in.reserve();
        Val s = set_new(tag == 'Z');
        if (tag == 'Z' && &in == &g_keep_in) O(s)->flags |= F_FID;
        in.memo[slot] = s;
        for (uint32_t i = 0; i < n; i++) {
            Val k = dec(in);
            set_add_h(SE(s), k, hash(k));
        }
        return s;
    }
    case 'X': {
        // A set as CPython holds it: the table's size and every slot.
        bool frozen = in.get() != 0;
        uint64_t mask = in.varint();
        uint32_t fill = (uint32_t)in.varint(), cnt = (uint32_t)in.varint();
        uint64_t finger = in.varint();
        if (mask < 7 || (mask & (mask + 1)) || mask > ((uint64_t)1 << 26) || cnt > mask)
            refuse("bad input");
        uint32_t slot = in.reserve();
        Val sv = set_new(frozen);
        if (frozen && &in == &g_keep_in) O(sv)->flags |= F_FID;
        in.memo[slot] = sv;
        Set* s = SE(sv);
        if (fill != cnt) refuse("bad input");
        // Every member comes with the hash Python has for it. Where the engine has
        // the same for each, the table is CPython's and is followed slot by slot.
        // Where it has another for one (text, hashed with the seed of the run),
        // the set is in no order a program can hang on, and its members are put in
        // as they come.
        uint64_t* at = (uint64_t*)alloc_raw((size_t)cnt * 16 + 8);
        Val* keys = (Val*)(at + cnt);
        bool same = true;
        for (uint32_t i = 0; i < cnt; i++) {
            at[i] = in.varint();
            if (at[i] > mask) refuse("bad input");
            if (in.p < in.end && *in.p == 'D') { in.p++; keys[i] = 0; continue; }
            keys[i] = dec(in);
            int64_t theirs = 0;
            for (int b = 0; b < 8; b++)
                theirs |= (int64_t)((uint64_t)in.get() << (8 * b));
            if (same && hash(keys[i]) != theirs) same = false;
        }
        if (!same) {
            for (uint32_t i = 0; i < cnt; i++)
                if (keys[i]) set_add_h(s, keys[i], hash(keys[i]));
            return sv;
        }
        if (mask > 7) set_resize(s, (int64_t)mask);
        if (s->mask != mask) refuse("a set table of a size the engine does not make");
        uint32_t used = 0;
        for (uint32_t i = 0; i < cnt; i++) {
            if (s->t[at[i]].k) refuse("bad input");
            if (!keys[i]) {
                s->t[at[i]].k = (Val)&o_dummy; s->t[at[i]].h = -1;
                continue;
            }
            s->t[at[i]].k = keys[i]; s->t[at[i]].h = hash(keys[i]);
            used++;
        }
        s->fill = fill; s->used = used; s->finger = (uint32_t)finger;
        for (uint64_t i = 0; i <= mask; i++) {
            SEnt* e = &s->t[i];
            if (e->k && e->k != (Val)&o_dummy && set_find(s, e->k, e->h) != e)
                refuse("a set whose table the engine cannot follow");
        }
        return sv;
    }
    case 'o': {
        if (!c || c->kind != K_INST || (c->cflags & CF_EXC))
            refuse("an instance of a class the engine does not have");
        uint32_t slot = in.reserve();
        Val o = inst_new(tid);
        in.memo[slot] = o;
        dec_slots(in, o, c, 8);
        return o;
    }
    case 'w': {
        if (!c || (c->kind != K_INTSUB && c->kind != K_STRSUB)) refuse("bad input: 'w'");
        uint32_t slot = in.reserve();
        Val o = inst_new(tid);
        in.memo[slot] = o;
        ((IntSub*)o)->v = dec(in);
        dec_slots(in, o, c, 16);
        return o;
    }
    case 'g': {
        uint32_t slot = in.reserve();
        Val a = dec(in), b = dec(in), st = dec(in);
        return in.memo[slot] = range_new(as_i(a), as_i(b), as_i(st));
    }
    case 'C': {
        uint32_t t = (uint32_t)in.varint();
        if (t >= NTID || !g_cls[t]) refuse("a class the engine does not have");
        uint32_t slot = in.reserve();
        return in.memo[slot] = class_obj((int)t);
    }
    case 'G': {
        uint32_t i = (uint32_t)in.varint();
        if (i >= g_prog->nexports) refuse("a function the engine does not have");
        const FuncInfo* fi = g_prog->exports[i];
        if (fi->flags & FI_CLOSURE) refuse("a nested function handed to the engine");
        uint32_t slot = in.reserve();
        if (!fi->obj) {
            enter_perm();
            const_cast<FuncInfo*>(fi)->obj = func_new(fi, 0, 0, 0);
            leave_perm();
        }
        return in.memo[slot] = fi->obj;
    }
    case 'A': case 'H': {
        uint32_t slot = in.reserve();
        Val k = dec(in);
        return in.memo[slot] = tag == 'A' ? attrgetter_new(k) : itemgetter_new(k);
    }
    case 'B': {
        uint32_t slot = in.reserve();
        Val name = dec(in);
        if (!is_kind(name, K_STR)) refuse("bad input");
        int id = builtin_id(cstr(name));
        if (id < 0) refuse("a builtin the engine does not have");
        return in.memo[slot] = builtin_obj(id);
    }
    case 'M': {
        uint32_t slot = in.reserve();
        Val owner = dec(in);
        Val name = dec(in);
        if (!is_kind(name, K_STR)) refuse("bad input");
        return in.memo[slot] = getattr_dyn(owner, name, 0);
    }
    case 'E': {
        uint32_t t = (uint32_t)in.varint();
        uint32_t slot = in.reserve();
        Val args = dec(in);
        if (!is_kind(args, K_TUPLE) || t >= NTID || !g_cls[t]) refuse("bad input");
        return in.memo[slot] = exc_made((int)t, TU(args)->d, (int)O(args)->aux);
    }
    case 'P': {
        uint32_t slot = in.reserve();
        Val pat = dec(in);
        Val fl = dec(in);
        return in.memo[slot] = re_compile(pat, fl);
    }
    case 'c': {
        // A function made while the program ran: which code, then its defaults, the
        // cells it closes over and what was set on it.
        uint32_t ix = (uint32_t)in.varint(), ncells = (uint32_t)in.varint();
        if (ix >= g_prog->nfuncs || ncells > 4096) refuse("bad input: a function");
        const FuncInfo* fi = g_prog->funcs[ix];
        uint32_t slot = in.reserve();
        Val* none = (Val*)alloc_raw(((size_t)ncells + 1) * 8);
        memset(none, 0, ((size_t)ncells + 1) * 8);
        Val f = func_new(fi, 0, none, ncells);
        in.memo[slot] = f;
        uint32_t nd = (uint32_t)in.varint();
        if (nd) {
            if (nd != (uint32_t)fi->ndefaults + fi->nkwonly)
                refuse("a function whose defaults the engine and Python do not share");
            Val t = tuple_new(nd);
            for (uint32_t i = 0; i < nd; i++) TU(t)->d[i] = 0;
            ((Func*)f)->defaults = t;
            for (uint32_t i = 0; i < nd; i++) {
                if (in.p < in.end && *in.p == 'U') { in.p++; continue; }
                TU(t)->d[i] = dec(in);
            }
        }
        for (uint32_t i = 0; i < ncells; i++) {
            Val cell = dec(in);
            if (!is_kind(cell, K_CELL)) refuse("bad input: a cell");
            ((Func*)f)->c[i] = cell;
        }
        if (in.p < in.end && *in.p == 'U') in.p++;
        else {
            Val a = dec(in);
            if (!is_kind(a, K_DICT)) refuse("bad input: the attributes of a function");
            ((Func*)f)->attrs = a;
        }
        return f;
    }
    case 'h': {
        // A function of the program with something set on it.
        uint32_t i = (uint32_t)in.varint();
        if (i >= g_prog->nexports) refuse("a function the engine does not have");
        const FuncInfo* fi = g_prog->exports[i];
        if (fi->flags & FI_CLOSURE) refuse("a nested function handed to the engine");
        uint32_t slot = in.reserve();
        if (!fi->obj) {
            enter_perm();
            const_cast<FuncInfo*>(fi)->obj = func_new(fi, 0, 0, 0);
            leave_perm();
        }
        in.memo[slot] = fi->obj;
        Val a = dec(in);
        if (!is_kind(a, K_DICT)) refuse("bad input: the attributes of a function");
        barrier(fi->obj);
        ((Func*)fi->obj)->attrs = a;
        return fi->obj;
    }
    case 'm': {
        uint32_t slot = in.reserve();
        Val self = dec(in);
        Val fn = dec(in);
        if (!is_kind(fn, K_FUNC)) refuse("bad input: a method");
        return in.memo[slot] = bound_new(self, fn);
    }
    case 'e': {
        uint32_t slot = in.reserve();
        Val cell = cell_new(0);
        in.memo[slot] = cell;
        if (in.p < in.end && *in.p == 'U') in.p++;
        else ((Cell*)cell)->v = dec(in);
        return cell;
    }
    case 'a': {
        // array.array: its type code, the size of an item, and the items as they lie.
        uint8_t code = in.get();
        uint32_t isz = (uint32_t)in.varint();
        uint64_t nbytes = in.varint();
        in.need(nbytes);
        if (!isz || nbytes % isz) refuse("bad input: an array");
        uint32_t slot = in.reserve();
        Val a = array_from_raw(code, in.p, nbytes / isz);
        if (((Array*)a)->isz != isz)
            refuse("an array whose items are of another size here");
        in.p += nbytes;
        return in.memo[slot] = a;
    }
    case 'v': {
        // A memoryview: its format, the bytes under it, where it starts and its length.
        uint8_t code = in.get();
        uint32_t isz = (uint32_t)in.varint();
        uint32_t slot = in.reserve();
        Val base = dec(in);
        uint64_t off = in.varint(), count = in.varint();
        Val a = array_view(base, code, off, count);
        if (((Array*)a)->isz != isz)
            refuse("a memoryview whose items are of another size here");
        return in.memo[slot] = a;
    }
    case 'u': {
        uint32_t slot = in.reserve();
        Val fmt = dec(in);
        return in.memo[slot] = struct_new(fmt);
    }
    case 'y': {
        uint64_t handle = in.varint();
        uint32_t slot = in.reserve();
        return in.memo[slot] = cs_new(handle);
    }
    case 'q': {
        uint32_t slot = in.reserve();
        return in.memo[slot] = carried_new();
    }
    case 'p': {
        // functools.partial: what it calls, the arguments it holds, its keywords.
        uint32_t slot = in.reserve();
        Val p = partial_make();
        in.memo[slot] = p;
        Val fn = dec(in);
        Val args = dec(in);
        Val kw = 0;
        if (in.p < in.end && *in.p == 'U') in.p++;
        else kw = dec(in);
        if (!is_kind(args, K_TUPLE) || (kw && !is_kind(kw, K_DICT))
            || is_kind(fn, K_PARTIAL))
            refuse("bad input: a partial");
        partial_fill(p, fn, args, kw);
        return p;
    }
    default: break;
    }
    refuse("bad input: an unknown tag");
}

static Val dec(In& in) {
    uint8_t tag = in.get();
    switch (tag) {
    case 'N': return vNone;
    case 'T': return vTrue;
    case 'F': return vFalse;
    case 'i': {
        uint64_t u = in.varint();
        return mk_int((int64_t)(u >> 1) ^ -(int64_t)(u & 1));
    }
    case 'r': {
        uint64_t i = in.varint();
        if (i >= in.nmemo || !in.memo[i]) refuse("bad input: a reference to nothing");
        return in.memo[i];
    }
    case 'k': {
        uint64_t i = in.varint();
        if (i >= g_keep_in.nmemo || !g_keep_in.memo[i])
            refuse("bad input: a kept value that is not there");
        return g_keep_in.memo[i];
    }
    case 'O': {
        int tid = (int)in.varint();
        // A class of the program, or a bare object(): a mark with no parts.
        if ((tid < TID_USER && tid != 39) || tid >= NTID) refuse("bad input: a class id");
        return dec_obj(in, in.get(), tid);
    }
    default: return dec_obj(in, tag, 0);
    }
}

// ------------------------------------------------------------------ entry points

static RT_TLS char t_error[512];
static RT_TLS Out t_out;
static RT_TLS In t_in;
static bool g_started = false;
// What the program keeps between calls is shared and nothing locks it, and ctypes
// lets other threads run during a call: the engine belongs to the thread that
// started it, and to the one that goes on from it after a fork.
static pthread_t g_owner;

static void set_error(const char* what) {
    snprintf(t_error, sizeof t_error, "%s", what ? what : "?");
}

static void out_reset() {
    t_out.n = 0;
    t_out.count = 0;
    if (t_out.mask) memset(t_out.keys, 0, ((size_t)t_out.mask + 1) * sizeof(Val));
}

static Val decode(const uint8_t* p, size_t n) {
    t_in.p = p; t_in.end = p + n; t_in.nmemo = 0;
    return dec(t_in);
}

static void exc_text(Val e) {
    Buf b;
    b.addz(g_cls[O(e)->tid] ? g_cls[O(e)->tid]->name : "Exception");
    b.addz(": ");
    try { b.add(to_str(e)); } catch (...) { b.addz("?"); }
    set_error(cstr(b.done()));
}

bool thread_init();

}  // namespace rt

using namespace rt;

// The first thing of every entry that runs anything: a thread the system gives no
// arena cannot use the engine, and is told so.
#define NEED_THREAD(status)                                                              \
    do {                                                                                 \
        if (g_started && !pthread_equal(pthread_self(), g_owner)) {                      \
            set_error("the engine is used from the thread that started it, and this is " \
                      "another");                                                        \
            return status;                                                               \
        }                                                                                \
        if (!thread_init()) {                                                            \
            set_error(g_no_thread);                                                      \
            return status;                                                               \
        }                                                                                \
    } while (0)

#pragma GCC visibility push(default)
extern "C" {

extern const rt::Program jd_program;

// 0 when the engine is ready. Anything else: it cannot be used in this process.
int jd_init(void) {
    if (g_started) return g_ready && pthread_equal(pthread_self(), g_owner) ? 0 : 1;
    g_started = true;
    g_owner = pthread_self();
    if (!locale_init()) { set_error("no C locale to be had"); return 1; }
    InC in_c_;
    try {
        register_program(&jd_program);
        enter_perm();
        jd_program.init();
        leave_perm();
        T.depth = 0;
        g_ready = true;
        return 0;
    } catch (Refuse& r) {
        set_error(r.why);
    } catch (PyExc& e) {
        exc_text(e.v);
    } catch (...) {
        set_error("an unknown failure at start-up");
    }
    return 1;
}

const char* jd_error(void) { return t_error; }

int jd_export(const char* name) {
    for (uint32_t i = 0; i < jd_program.nexports; i++)
        if (!strcmp(jd_program.export_names[i], name)) return (int)i;
    return -1;
}

int jd_nexports(void) { return (int)jd_program.nexports; }
const char* jd_export_name(int i) { return jd_program.export_names[i]; }

// How many levels (rt.h: Frame) the calls that follow may go.
void jd_set_depth(int max_depth) {
    if (g_started && pthread_equal(pthread_self(), g_owner) && thread_init())
        T.max_depth = max_depth;
}

// For the loader, which may not walk deep on a stack that will not hold it: the
// bytes of this thread's stack that are left; -1 where the system does not tell, 0
// where the engine is not for this thread at all.
int64_t jd_stack_left(void) {
    if (!g_started || !pthread_equal(pthread_self(), g_owner)) return 0;
    if (!thread_init()) return 0;
    return stack_left();
}

// The stack that must be left at a call for Python to go as deep as the loader saw
// it go: a call from deeper down is given up. 0: no such demand.
static int64_t g_stack_need = 0;
void jd_stack_need(int64_t bytes) {
    if (g_started && pthread_equal(pthread_self(), g_owner)) g_stack_need = bytes;
}
#define NEED_STACK(status)                                                               \
    do {                                                                                 \
        int64_t left_ = g_stack_need ? stack_left() : -1;                                \
        if (left_ >= 0 && left_ < g_stack_need) {                                        \
            set_error("less of the stack is left than Python may need where the engine " \
                      "goes deep");                                                      \
            return status;                                                               \
        }                                                                                \
    } while (0)

// Call export `fn` with the wire tuple `args` (and the wire dict `kwargs`, if any).
// 0: the result is at *out. 1: Python would have raised; jd_error names the exception.
// 2: the engine gives this call up; jd_error says why. The bytes at *out stay valid
// until this thread's next call.
int jd_call(int fn, const uint8_t* args, size_t nargs, const uint8_t** out,
            size_t* nout) {
    if (!g_ready || fn < 0 || (uint32_t)fn >= jd_program.nexports) {
        set_error("no such function");
        return 2;
    }
    NEED_THREAD(2);
    InC in_c_;
    NEED_STACK(2);
    if (T.dirty) { set_error("the engine stopped after a failed clean-up"); return 3; }
    int depth = T.depth;
    T.refused = 0;
    lift_room();
    try {
        Val a = decode(args, nargs);
        if (!is_kind(a, K_TUPLE)) refuse("bad input: the arguments are not a tuple");
        const FuncInfo* fi = jd_program.exports[fn];
        Val r = call_info(fi, 0, TU(a)->d, (int)O(a)->aux, 0);
        if (T.refused) refuse(T.refused);       // one that something swallowed
        out_reset();
        enc(t_out, r);
        *out = t_out.p; *nout = t_out.n;
        T.depth = depth;
        return 0;
    } catch (Refuse& r) {
        set_error(r.why);
        T.depth = depth;
        return 2;
    } catch (PyExc& e) {
        exc_text(e.v);
        T.depth = depth;
        return 1;
    } catch (...) {
        set_error("an unknown failure");
        T.depth = depth;
        return 2;
    }
}

// For measuring: `blob` holds samples, each a length (4 bytes, little end first) and
// the wire form of one tuple of arguments. Every sample is decoded afresh and called
// in each of `repeat` rounds, the decoding outside the clock. *out is, for each sample
// of the last round, a status byte, a length and either the wire form of (result,
// arguments afterwards) or the text of what went wrong; *ns is the quickest round's
// time inside the calls.
static uint8_t* g_frame = 0;
static size_t g_frame_n = 0, g_frame_cap = 0;
static void frame_put(const void* p, size_t n) {
    if (g_frame_n + n > g_frame_cap) {
        g_frame_cap = (g_frame_n + n) * 2 + 4096;
        uint8_t* more = (uint8_t*)realloc(g_frame, g_frame_cap);
        if (!more) { g_frame_cap = 0; g_frame_n = 0; refuse("out of memory"); }
        g_frame = more;
    }
    cpy(g_frame + g_frame_n, p, n);
    g_frame_n += n;
}

int jd_replay(int fn, const uint8_t* blob, size_t nblob, int repeat, const uint8_t** out,
              size_t* nout, int64_t* ns) {
    if (!g_ready || fn < 0 || (uint32_t)fn >= jd_program.nexports) {
        set_error("no such function");
        return 2;
    }
    NEED_THREAD(2);
    InC in_c_;
    NEED_STACK(2);
    const FuncInfo* fi = jd_program.exports[fn];
    int64_t best = -1;
    try {
        g_frame_n = 0;
        for (int round = 0; round < repeat; round++) {
            bool last = round == repeat - 1;
            T.depth = 0;
            // Decode every sample first.
            Val samples = list_new(64);
            for (size_t at = 0; at + 4 <= nblob;) {
                uint32_t len;
                cpy(&len, blob + at, 4);
                at += 4;
                if (at + len > nblob) refuse("bad input: a sample runs past the end");
                Val a = decode(blob + at, len);
                if (!is_kind(a, K_TUPLE)) refuse("bad input: a sample is not a tuple");
                list_push(samples, a);
                at += len;
            }
            uint32_t n = L(samples)->len;
            Val results = list_new(n);
            uint8_t* status = (uint8_t*)calloc(n + 1, 1);
            struct timespec t0, t1;
            clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t0);
            for (uint32_t i = 0; i < n; i++) {
                Val a = L(samples)->d[i];
                Val r = vNone;
                T.refused = 0;
                try {
                    r = call_info(fi, 0, TU(a)->d, (int)O(a)->aux, 0);
                    if (T.refused) refuse(T.refused);
                } catch (Refuse& rf) {
                    status[i] = 2; T.depth = 0;
                    r = str_c(rf.why);
                } catch (PyExc& e) {
                    status[i] = 1; T.depth = 0;
                    r = str_c(g_cls[O(e.v)->tid] ? g_cls[O(e.v)->tid]->name
                                                 : "Exception");
                }
                list_push(results, r);
            }
            clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t1);
            int64_t took =
                (t1.tv_sec - t0.tv_sec) * 1000000000ll + (t1.tv_nsec - t0.tv_nsec);
            if (best < 0 || took < best) best = took;
            if (last) {
                for (uint32_t i = 0; i < n; i++) {
                    uint8_t st = status[i];
                    out_reset();
                    Val r = L(results)->d[i];
                    try {
                        if (st) {
                            Val t = to_str(r);
                            t_out.n = 0;
                            const char* c = cstr(t);
                            size_t cl = strlen(c);
                            frame_put(&st, 1);
                            uint32_t l32 = (uint32_t)cl;
                            frame_put(&l32, 4);
                            frame_put(c, cl);
                            continue;
                        }
                        enc(t_out, tuple2(r, L(samples)->d[i]));
                    } catch (Refuse& rf) {
                        st = 3;
                        size_t cl = strlen(rf.why);
                        frame_put(&st, 1);
                        uint32_t l32 = (uint32_t)cl;
                        frame_put(&l32, 4);
                        frame_put(rf.why, cl);
                        continue;
                    }
                    frame_put(&st, 1);
                    uint32_t l32 = (uint32_t)t_out.n;
                    frame_put(&l32, 4);
                    frame_put(t_out.p, t_out.n);
                }
            }
            free(status);
        }
        *out = g_frame; *nout = g_frame_n; *ns = best;
        return 0;
    } catch (Refuse& r) {
        set_error(r.why);
        return 2;
    } catch (PyExc& e) {
        exc_text(e.v);
        return 1;
    } catch (...) {
        set_error("an unknown failure");
        return 2;
    }
}

uint64_t jd_allocated(void) { return T.allocated + (uint64_t)(T.cur - T.base); }

// The values the program's globals, class attributes and defaults hold in the running
// Python: a wire list with one item for each state slot, 'U' where Python could not
// say. They last for the life of the process.
int jd_state(const uint8_t* blob, size_t n) {
    if (!g_ready) { set_error("not started"); return 2; }
    NEED_THREAD(2);
    InC in_c_;
    enter_perm();
    int status = 0;
    // Read as what the engine keeps is, and numbered with it: a table that holds an
    // object of the state names it by its number, and so holds that very object.
    In& in = g_keep_in;
    uint32_t before = in.nmemo;
    try {
        in.p = blob; in.end = blob + n;
        if (in.get() != 'l') refuse("bad state: not a list");
        in.reserve();
        uint64_t cnt = in.varint();
        if (cnt != jd_program.nglobals) refuse("the state does not fit this engine");
        for (uint64_t i = 0; i < cnt; i++) {
            if (in.p < in.end && *in.p == 'U') {
                in.p++;
                jd_program.globals[i] = 0;
                continue;
            }
            jd_program.globals[i] = dec(in);
        }
        if (in.p != in.end) refuse("bad state: more than its list");
        for (uint32_t i = before; i < in.nmemo; i++)
            if (in.memo[i]) kidx_put(in.memo[i], i);
        if (jd_program.after_state) jd_program.after_state();
    } catch (Refuse& r) {
        set_error(r.why);
        status = 2;
    } catch (PyExc& e) {
        exc_text(e.v);
        status = 1;
    } catch (...) {
        set_error("an unknown failure");
        status = 2;
    }
    if (status) for (uint32_t i = before; i < in.nmemo; i++) in.memo[i] = 0;
    leave_perm();
    T.depth = 0;
    T.refused = 0;
    return status;
}

// Read `blob` into what the engine keeps for good: the tables of an image, which
// every later call may name by the numbers its values got here. Several calls go on
// from where the last one stopped numbering.
int jd_keep(const uint8_t* blob, size_t n) {
    if (!g_ready) { set_error("not started"); return 2; }
    NEED_THREAD(2);
    InC in_c_;
    enter_perm();
    int status = 0;
    uint32_t before = g_keep_in.nmemo;
    try {
        g_keep_in.p = blob; g_keep_in.end = blob + n;
        dec(g_keep_in);
        if (g_keep_in.p != g_keep_in.end) refuse("bad input: more than one value");
        for (uint32_t i = before; i < g_keep_in.nmemo; i++)
            if (g_keep_in.memo[i]) kidx_put(g_keep_in.memo[i], i);
    } catch (Refuse& r) {
        set_error(r.why);
        status = 2;
    } catch (PyExc& e) {
        exc_text(e.v);
        status = 1;
    } catch (...) {
        set_error("an unknown failure");
        status = 2;
    }
    if (status) {
        // Nothing of a blob that failed may be named later.
        for (uint32_t i = before; i < g_keep_in.nmemo; i++) g_keep_in.memo[i] = 0;
    }
    leave_perm();
    T.depth = 0;
    T.refused = 0;
    return status;
}

// How many values the engine keeps, which is the number the next one gets.
uint64_t jd_kept(void) { return g_keep_in.nmemo; }

const char* jd_manifest(void) { return jd_program.manifest; }

// The Python that loaded the engine, as sys.hexversion: a few answers of the library
// differ between versions, and the engine gives the ones of this Python or refuses.
void jd_python(unsigned hexversion) { re_python(hexversion); }

// hash(None) in the running Python: before 3.12 it differs from process to process.
void jd_hash_none(int64_t h) { hash_none_told(h); }

// What the running Python knows of the characters first .. first + n - 1 (above 255):
// see chars_told in rt_str.cpp. 0 when taken.
int jd_chars(unsigned first, unsigned n, const uint8_t* cls, const uint8_t* lower,
             const uint8_t* upper) {
    return chars_told(first, n, cls, lower, upper) ? 0 : 1;
}

// Which attribute names a type of the running Python has: `row` is a kind, or a
// class id; `names` are separated by newlines. See py_may_have.
void jd_py_has(int row, const char* names) {
    uint32_t ids[4096];
    uint32_t n = 0;
    for (const char* p = names; *p;) {
        const char* e = strchr(p, '\n');
        size_t k = e ? (size_t)(e - p) : strlen(p);
        Val name = intern_c(p, k);
        uint32_t id = attr_id(name);
        if (id && n < 4096) ids[n++] = id;
        if (!id) py_more_add(row, name);
        p += k + (e ? 1 : 0);
    }
    py_has_set(row, ids, n);
}

// capstone's cs_disasm, cs_free and cs_errno as the binding of the running Python
// holds them, and where a cs_insn keeps what a row is made of: its size, then the
// offsets of address, size, mnemonic (and its length) and op_str (and its length).
void jd_capstone(void* disasm, void* free_, void* errno_, const size_t* layout) {
    capstone_set(disasm, free_, errno_, layout);
}

}  // extern "C"
#pragma GCC visibility pop
