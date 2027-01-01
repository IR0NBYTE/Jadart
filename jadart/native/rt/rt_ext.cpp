// Generators and context managers, modules handed on as values, struct, array and the
// instruction decoder.
#include "rt_int.h"

namespace rt {

// ------------------------------------------------------------------ generators
//
// A generator's body is a coroutine of the generated code (rt.h). It runs only while
// somebody asks for its next value, on the asker's stack, and counts as one frame
// while it does, as Python's does.

// What is thrown into a waiting generator when the engine gives its function up: not
// a value. Its finally clauses run and nothing else of it does.
static const Val REFUSE_MARK = 8;

void* co_alloc(size_t n) {
    // The frame wants 16 bytes of alignment and the arena gives 8.
    char* p = (char*)alloc(round8(n) + 8);
    return (void*)(((uintptr_t)p + 15) & ~(uintptr_t)15);
}

void co_thrown(CoPromise* p) {
    Val e = p->thrown;
    p->thrown = 0;
    if (e == REFUSE_MARK) throw Refuse{T.refused ? T.refused : "given up"};
    throw PyExc{e};
}

Val gen_new(Co c) {
    Gen* g = (Gen*)alloc(sizeof(Gen));
    hdr(&g->h, K_GEN, K_GEN, 0);
    g->co = c.h.address();
    g->state = GEN_NEW;
    return (Val)g;
}

// iter() of the first iterable is taken when the generator expression is made, the
// rest when it first runs.
Val gen_src(Val first) { return iter_obj(first); }

struct Depth {      // a frame that is counted and not checked: it was there before
    Depth() { ++T.depth; }
    ~Depth() { --T.depth; }
};

// Run the body to its next yield. 0: it finished.
static Val gen_run(Gen* g) {
    std::coroutine_handle<CoPromise> h =
        std::coroutine_handle<CoPromise>::from_address(g->co);
    g->state = GEN_RUNS;
    try {
        h.resume();
    } catch (PyExc& e) {
        g->state = GEN_DONE;
        // PEP 479 turns this one into a RuntimeError; nothing of the source does it.
        if (exc_is(e.v, E_StopIteration))
            refuse("StopIteration out of a generator's body");
        throw;
    } catch (...) {
        g->state = GEN_DONE;
        throw;
    }
    if (h.done()) { g->state = GEN_DONE; return 0; }
    g->state = GEN_WAITS;
    return h.promise().cur;
}

Val gen_next(Val gv) {
    Gen* g = (Gen*)gv;
    if (g->state == GEN_DONE) return 0;
    if (g->state == GEN_RUNS) raise_msg(E_ValueError, "generator already executing");
    Frame fr;
    return gen_run(g);
}

Val gen_result(Val) { return 0; }       // `return v` in a generator is not translated

// Raise `exc` where the generator waits. how: 0 it finished, 1 it yielded again
// (the value is returned); what it lets out comes out of here.
Val gen_throw_in(Val gv, Val exc, int* how) {
    Gen* g = (Gen*)gv;
    if (g->state == GEN_RUNS) raise_msg(E_ValueError, "generator already executing");
    if (g->state != GEN_WAITS) {
        // Not started, or over: the exception comes straight back, and it is over.
        g->state = GEN_DONE;
        if (exc == REFUSE_MARK) throw Refuse{T.refused ? T.refused : "given up"};
        throw PyExc{exc};
    }
    std::coroutine_handle<CoPromise>::from_address(g->co).promise().thrown = exc;
    Depth d;
    Val v = gen_run(g);
    *how = g->state == GEN_DONE ? 0 : 1;
    return v;
}

Val gen_throw(Val g, Val exc) {
    int how = 0;
    Val v = gen_throw_in(g, exc, &how);
    if (!how) raise_stop(0);
    return v;
}

static Val gen_close(Val gv) {
    Gen* g = (Gen*)gv;
    if (g->state == GEN_RUNS) raise_msg(E_ValueError, "generator already executing");
    if (g->state != GEN_WAITS) { g->state = GEN_DONE; return vNone; }
    Val ex = exc_new(E_GeneratorExit, 0, 0);
    int how = 0;
    try {
        gen_throw_in(gv, ex, &how);
    } catch (PyExc& e) {
        if (e.v == ex) return vNone;
        throw;
    }
    if (how) refuse("a generator that yields when it is closed");
    return vNone;
}

// ------------------------------------------------------------------ context managers
//
// The two the lifter uses: a @contextmanager function's generator, and
// contextlib.nullcontext. Both are kept in the shape of a weak reference.

static Val weak_like(uint32_t what, Val o) {
    Weak* w = (Weak*)alloc(sizeof(Weak));
    hdr(&w->h, K_WEAK, K_WEAK, what);
    w->o = o;
    return (Val)w;
}

Val ctx_from_gen(Val gen) { return weak_like(CTX_GEN, gen); }
Val nullcontext_new(Val v) { return weak_like(CTX_NULL, v ? v : vNone); }

static uint32_t ctx_kind(Val mgr) {
    if (!is_kind(mgr, K_WEAK) || (O(mgr)->aux != CTX_GEN && O(mgr)->aux != CTX_NULL))
        refuse("a context manager that is neither a @contextmanager nor a nullcontext");
    return O(mgr)->aux;
}

Val ctx_enter(Val mgr) {
    if (ctx_kind(mgr) == CTX_NULL) return ((Weak*)mgr)->o;
    Val v = gen_next(((Weak*)mgr)->o);
    if (!v) refuse("a @contextmanager function that does not yield");
    return v;
}

void ctx_exit(Val mgr) {
    if (ctx_kind(mgr) == CTX_NULL) return;
    Gen* g = (Gen*)((Weak*)mgr)->o;
    if (g->state != GEN_WAITS) refuse("a context manager left twice");
    Depth d;
    if (gen_run(g)) refuse("a @contextmanager function that yields twice");
}

// As contextlib's __exit__: the exception is raised at the yield. The generator ends:
// swallowed. It lets the same exception out: not swallowed, and the caller raises it
// again. It lets another out: that one goes on from here.
bool ctx_exit_exc(Val mgr, Val exc) {
    if (ctx_kind(mgr) == CTX_NULL) return false;
    Val gv = ((Weak*)mgr)->o;
    if (((Gen*)gv)->state != GEN_WAITS) refuse("a context manager left twice");
    if (exc_is(exc, E_StopIteration)) refuse("StopIteration through a with statement");
    int how = 0;
    try {
        gen_throw_in(gv, exc, &how);
    } catch (PyExc& e) {
        if (e.v == exc) return false;
        throw;
    }
    if (how) refuse("a @contextmanager function that yields twice");
    return true;
}

// The function is given up while inside the with: the manager's finally clauses run,
// so that what they put back is put back and the engine can go on with the next
// function. Whatever fails here is caught by the generated code and ends the engine.
void ctx_exit_refuse(Val mgr) {
    if (!is_kind(mgr, K_WEAK) || O(mgr)->aux != CTX_GEN) return;
    Val gv = ((Weak*)mgr)->o;
    if (((Gen*)gv)->state != GEN_WAITS) return;
    int how = 0;
    try {
        gen_throw_in(gv, REFUSE_MARK, &how);
    } catch (Refuse&) {
        return;
    }
    // It went on as if nothing had been thrown: what it did since is not Python's.
    dirty();
}

Val m_close(Val self) {
    USER0(A_close);
    if (is_kind(self, K_GEN)) return gen_close(self);
    raise_attr(self, A_close);
}
Val m___enter__(Val self) {
    USER0(A___enter__);
    return ctx_enter(self);
}
Val m___exit__(Val self, Val a, Val b, Val c) {
    USER3(A___exit__, a, b, c);
    if (a != vNone || b != vNone || c != vNone)
        refuse("__exit__ called with an exception");
    ctx_exit(self);
    return vFalse;
}

// ------------------------------------------------------------------ generator takers

bool takes_items(Val o, int what) {
    if (is_int(o)) return false;
    Obj* x = O(o);
    switch (what) {
    case 1: return x->tid == K_STR && x->kind == K_STR;
    case 2: return x->tid == K_LIST && x->kind == K_LIST;
    default:
        return (x->tid == K_SET && x->kind == K_SET && !(x->flags & F_FROZEN))
            || (x->tid == K_DICT && x->kind == K_DICT);
    }
}

void take_item(Val o, Val item) {
    switch (O(o)->kind) {
    case K_LIST: list_push(o, item); return;
    case K_SET: set_add(o, item); return;
    default: {
        // dict.update from pairs: each a sequence of two.
        Val k, v;
        if (is_kind(item, K_TUPLE) && O(item)->aux == 2) {
            k = TU(item)->d[0];
            v = TU(item)->d[1];
        } else if (is_kind(item, K_LIST) && L(item)->len == 2) {
            k = L(item)->d[0];
            v = L(item)->d[1];
        } else refuse("dict.update with an item that is no pair");
        dict_set(D(o), k, v);
    }
    }
}

// ------------------------------------------------------------------ small things

bool refuse_b(const char* why) { refuse(why); }

Val module_obj(ModInfo* m) {
    if (!m->obj) {
        enter_perm();
        ModObj* o = (ModObj*)alloc(sizeof(ModObj));
        hdr(&o->h, K_MODULE, K_MODULE, 0);
        o->mi = m;
        leave_perm();
        m->obj = (Val)o;
    }
    return m->obj;
}

// functools.wraps(wrapped)(f): `f` takes what was set on `wrapped` and remembers it.
// Its name, qualified name, module and doc become `wrapped`'s, which the engine does
// not keep: reading one of those off `f` gives the function up (getattr_opt).
Val func_wraps(Val f, Val wrapped) {
    if (!is_kind(f, K_FUNC) || !is_kind(wrapped, K_FUNC))
        refuse("functools.wraps of something that is no plain function");
    Func* fo = (Func*)f;
    Func* w = (Func*)wrapped;
    barrier(f);
    fo->attrs = dict_new();
    if (w->attrs) {
        Dict* d = D(w->attrs);
        for (uint32_t i = 0; i < d->n; i++)
            if (d->e[i].k) dict_set(D(fo->attrs), d->e[i].k, d->e[i].v);
    }
    dict_set(D(fo->attrs), attr_name(A___wrapped__), wrapped);
    return f;
}

static Val from_u64(uint64_t u) {
    if (u <= (uint64_t)INT_MAX_) return mk_int((int64_t)u);
    uint32_t d[2] = {(uint32_t)u, (uint32_t)(u >> 32)};
    return big_new(false, d, 2);
}
static Val from_i64(int64_t x) {
    if (fits(x)) return mk_int(x);
    uint64_t u = x < 0 ? (uint64_t)0 - (uint64_t)x : (uint64_t)x;
    uint32_t d[2] = {(uint32_t)u, (uint32_t)(u >> 32)};
    return big_new(x < 0, d, 2);
}
// An int as its sign and magnitude, where the magnitude fits 64 bits.
static bool int_mag(Val v, bool* neg, uint64_t* mag) {
    v = unwrap(v);
    if (!is_int(v)) {
        if (is_kind(v, K_BOOL)) v = mk_int(O(v)->aux);
        else if (is_kind(v, K_BIG)) {
            if (O(v)->aux > 2) { *neg = O(v)->flags & F_NEG; *mag = 0; return false; }
            Big* b = (Big*)v;
            *neg = O(v)->flags & F_NEG;
            *mag = O(v)->aux == 2 ? ((uint64_t)b->d[1] << 32 | b->d[0]) : b->d[0];
            return true;
        } else refuse("an int was expected");
    }
    int64_t x = as_i(v);
    *neg = x < 0;
    *mag = x < 0 ? (uint64_t)0 - (uint64_t)x : (uint64_t)x;
    return true;
}
// The low `size` bytes of an int in range for them, or false.
static bool int_bits(Val v, int size, bool is_signed, uint64_t* out) {
    bool neg; uint64_t mag;
    if (!int_mag(v, &neg, &mag)) return false;
    int bits = size * 8;
    if (is_signed) {
        uint64_t lim = (uint64_t)1 << (bits - 1);
        if (neg ? mag > lim : mag >= lim) return false;
        *out = neg ? (uint64_t)0 - mag : mag;
    } else {
        if (neg && mag) return false;
        if (bits < 64 && mag >> bits) return false;
        *out = mag;
    }
    return true;
}

// ------------------------------------------------------------------ struct
//
// The standard layouts (`<`, `>`, `!`, `=`): fixed sizes and no padding. The native
// one depends on the machine's C compiler and is given up.

struct Fmt {
    const char* p; const char* e;
    bool big;
    char code; int64_t count;       // the item at hand
    Fmt(Val f) {
        f = unwrap(f);
        if (!is_str(f) || is_wide(f)) refuse("a struct format that is no plain str");
        p = S(f)->d; e = p + slen(f);
        big = false;
        if (p == e) return;
        switch (*p) {
        case '<': case '=': p++; break;
        case '>': case '!': big = true; p++; break;
        default: refuse("a struct format in the machine's own layout");
        }
    }
    bool next() {
        while (p < e && (*p == ' ' || (*p >= 9 && *p <= 13))) p++;
        if (p >= e) return false;
        count = 1;
        if (*p >= '0' && *p <= '9') {
            count = 0;
            while (p < e && *p >= '0' && *p <= '9') {
                count = count * 10 + (*p++ - '0');
                if (count > ((int64_t)1 << 31))
                    refuse("a struct format with a huge count");
            }
            if (p >= e) refuse("a struct format that ends in a count");
        }
        code = *p++;
        return true;
    }
    int size() const {
        switch (code) {
        case 'x': case 'c': case 'b': case 'B': case '?': case 's': return 1;
        case 'h': case 'H': return 2;
        case 'i': case 'I': case 'l': case 'L': case 'f': return 4;
        case 'q': case 'Q': case 'd': return 8;
        default: refuse("a struct format code the engine does not read");
        }
    }
};

static void fmt_measure(Val fmt, int64_t* size, int64_t* items) {
    Fmt f(fmt);
    int64_t sz = 0, n = 0;
    while (f.next()) {
        sz += (int64_t)f.size() * f.count;
        if (f.code == 's') n++;
        else if (f.code != 'x') n += f.count;
        if (sz > ((int64_t)1 << 40)) refuse("a struct format of a huge size");
    }
    *size = sz; *items = n;
}

static uint64_t rd(const uint8_t* p, int size, bool big) {
    uint64_t v = 0;
    if (big) for (int i = 0; i < size; i++) v = v << 8 | p[i];
    else for (int i = size; i-- > 0;) v = v << 8 | p[i];
    return v;
}
static void wr(uint8_t* p, int size, bool big, uint64_t v) {
    if (big) for (int i = size; i-- > 0;) { p[i] = (uint8_t)v; v >>= 8; }
    else for (int i = 0; i < size; i++) { p[i] = (uint8_t)v; v >>= 8; }
}

static void buf_of(Val b, const uint8_t** p, int64_t* n) {
    if (is_kind(b, K_BYTES)) { *p = ((Bytes*)b)->d; *n = O(b)->aux; return; }
    if (is_kind(b, K_ARRAY) && ((Array*)b)->isz == 1) {
        *p = (const uint8_t*)((Array*)b)->d; *n = ((Array*)b)->len; return;
    }
    refuse("a buffer that is not bytes");
}

static Val unpack_at(Val fmt, const uint8_t* p, int64_t items) {
    if (items > 0x7fffffff) refuse("a struct format of too many items");
    Val out = tuple_new((uint32_t)items);
    Val* d = TU(out)->d;
    Fmt f(fmt);
    while (f.next()) {
        int sz = f.size();
        if (f.code == 'x') { p += f.count; continue; }
        if (f.code == 's') {
            *d++ = bytes_new(p, (size_t)f.count);
            p += f.count;
            continue;
        }
        for (int64_t i = 0; i < f.count; i++, p += sz) {
            uint64_t u = rd(p, sz, f.big);
            switch (f.code) {
            case 'c': *d++ = bytes_new(p, 1); break;
            case '?': *d++ = mk_bool(u != 0); break;
            case 'B': case 'H': case 'I': case 'L': *d++ = mk_int((int64_t)u); break;
            case 'Q': *d++ = from_u64(u); break;
            case 'b': *d++ = mk_int((int8_t)u); break;
            case 'h': *d++ = mk_int((int16_t)u); break;
            case 'i': case 'l': *d++ = mk_int((int32_t)u); break;
            case 'q': *d++ = from_i64((int64_t)u); break;
            case 'f': {
                uint32_t w = (uint32_t)u;
                float x;
                cpy(&x, &w, 4);
                *d++ = float_new(x);
                break;
            }
            default: { double x; cpy(&x, &u, 8); *d++ = float_new(x); }
            }
        }
    }
    return out;
}

Val struct_unpack_from(Val fmt, Val buf, Val off) {
    int64_t size, items, n;
    const uint8_t* p;
    fmt_measure(fmt, &size, &items);
    buf_of(buf, &p, &n);
    int64_t o = off ? to_i64(off, "offset") : 0;
    if (o < 0) {
        if (o + n < 0) raise_msg(E_StructError, "offset out of range for the buffer");
        o += n;
    }
    if (n - o < size) raise_msg(E_StructError, "unpack_from requires a larger buffer");
    return unpack_at(fmt, p + o, items);
}

Val struct_unpack(Val fmt, Val buf) {
    int64_t size, items, n;
    const uint8_t* p;
    fmt_measure(fmt, &size, &items);
    buf_of(buf, &p, &n);
    if (n != size)
        raise_msg(E_StructError, "unpack requires a buffer of the format's size");
    return unpack_at(fmt, p, items);
}

Val struct_calcsize(Val fmt) {
    int64_t size, items;
    fmt_measure(fmt, &size, &items);
    return mk_int(size);
}

Val struct_pack(Val fmt, const Val* argv, int n) {
    int64_t size, items;
    fmt_measure(fmt, &size, &items);
    if (items != n) raise_msg(E_StructError, "pack expected another number of items");
    Val out = bytes_new(0, (size_t)size);
    uint8_t* p = ((Bytes*)out)->d;
    memset(p, 0, (size_t)size);
    Fmt f(fmt);
    while (f.next()) {
        int sz = f.size();
        if (f.code == 'x') { p += f.count; continue; }
        if (f.code == 's') {
            Val b = *argv++;
            if (!is_kind(b, K_BYTES))
                refuse("struct.pack of 's' with something that is not bytes");
            size_t k = O(b)->aux < (uint64_t)f.count ? O(b)->aux : (size_t)f.count;
            cpy(p, ((Bytes*)b)->d, k);
            p += f.count;
            continue;
        }
        for (int64_t i = 0; i < f.count; i++, p += sz) {
            Val v = *argv++;
            uint64_t u = 0;
            switch (f.code) {
            case 'c':
                if (!is_kind(v, K_BYTES) || O(v)->aux != 1)
                    refuse("struct.pack of 'c' with no single byte");
                u = ((Bytes*)v)->d[0];
                break;
            case '?': u = truthy(v); break;
            case 'f': case 'd': {
                Val w = unwrap(v);
                if (!is_int(w) && !is_kind(w, K_FLOAT) && !is_kind(w, K_BOOL))
                    refuse("struct.pack of a float code with no plain number");
                double x = to_double(w);
                if (f.code == 'f') {
                    float y = (float)x;
                    if (__builtin_isinf(y) && !__builtin_isinf(x))
                        raise_msg(E_OverflowError,
                                  "float too large to pack with f format");
                    uint32_t w32; cpy(&w32, &y, 4); u = w32;
                } else cpy(&u, &x, 8);
                break;
            }
            default: {
                Val w = unwrap(v);
                if (!is_int(w) && !is_kind(w, K_BIG) && !is_kind(w, K_BOOL))
                    refuse("struct.pack of an int code with something that is no int");
                bool is_signed = f.code >= 'a';     // lower case: b h i l q
                if (!int_bits(w, sz, is_signed, &u))
                    raise_msg(E_StructError, "argument out of range");
            }
            }
            wr(p, sz, f.big, u);
        }
    }
    return out;
}

Val struct_new(Val fmt) {
    int64_t size, items;
    fmt_measure(fmt, &size, &items);
    StructObj* s = (StructObj*)alloc(sizeof(StructObj));
    hdr(&s->h, K_STRUCT, K_STRUCT, 0);
    s->fmt = unwrap(fmt);
    s->size = size;
    return (Val)s;
}

int64_t struct_size(Val s) { return ((StructObj*)s)->size; }

static Val sfmt(Val self, uint32_t attr) {
    if (!is_kind(self, K_STRUCT)) raise_attr(self, attr);
    return ((StructObj*)self)->fmt;
}
Val m_unpack_from(Val self, Val buf) {
    USER1(A_unpack_from, buf);
    return struct_unpack_from(sfmt(self, A_unpack_from), buf, 0);
}
Val m_unpack_from(Val self, Val buf, Val off) {
    USER2(A_unpack_from, buf, off);
    return struct_unpack_from(sfmt(self, A_unpack_from), buf, off);
}
Val m_unpack(Val self, Val buf) {
    USER1(A_unpack, buf);
    return struct_unpack(sfmt(self, A_unpack), buf);
}
Val m_pack(Val self, Val a) {
    USER1(A_pack, a);
    return struct_pack(sfmt(self, A_pack), &a, 1);
}
Val m_pack(Val self, Val a, Val b) {
    USER2(A_pack, a, b);
    Val v[2] = {a, b};
    return struct_pack(sfmt(self, A_pack), v, 2);
}
Val m_pack(Val self, Val a, Val b, Val c) {
    USER3(A_pack, a, b, c);
    Val v[3] = {a, b, c};
    return struct_pack(sfmt(self, A_pack), v, 3);
}
Val m_pack(Val self, Val a, Val b, Val c, Val d) {
    {
        Val r_;
        Val av_[4] = {a, b, c, d};
        if (user_dispatch(self, A_pack, av_, 4, &r_)) return r_;
    }
    Val v[4] = {a, b, c, d};
    return struct_pack(sfmt(self, A_pack), v, 4);
}

// ------------------------------------------------------------------ array
//
// array.array of the integer type codes, and a read-only view of bytes as one of
// them (memoryview(b).cast("I")).

static int code_size(uint32_t c, bool* is_signed) {
    *is_signed = c >= 'a';
    switch (c) {
    case 'b': case 'B': return 1;
    case 'h': case 'H': return 2;
    case 'i': case 'I': return 4;
    case 'l': case 'L': case 'q': case 'Q': return 8;
    default: refuse("an array of a type code the engine does not keep");
    }
}

static Array* arr_alloc(uint32_t code, uint32_t cap) {
    bool sg;
    int isz = code_size(code, &sg);
    Array* a = (Array*)alloc(sizeof(Array));
    hdr(&a->h, K_ARRAY, K_ARRAY, code);
    a->len = 0;
    a->cap = cap;
    a->isz = (uint8_t)isz;
    a->sign = sg;
    a->view = 0;
    a->pad = 0;
    a->pad2 = 0; a->base = 0;
    a->d = cap ? (char*)alloc_raw((size_t)cap * isz) : 0;
    return a;
}

Val array_get(Val av, int64_t i) {
    Array* a = (Array*)av;
    const uint8_t* p = (const uint8_t*)a->d + (size_t)i * a->isz;
    uint64_t u = 0;
    cpy(&u, p, a->isz);
    if (a->sign) {
        int sh = 64 - a->isz * 8;
        return from_i64((int64_t)(u << sh) >> sh);
    }
    return from_u64(u);
}

void array_push(Val av, Val v) {
    Array* a = (Array*)av;
    if (a->view) raise_msg(E_AttributeError, "a memoryview has no append");
    Val w = unwrap(v);
    if (!is_int(w) && !is_kind(w, K_BIG) && !is_kind(w, K_BOOL))
        refuse("an array item that is no int");
    uint64_t u;
    if (!int_bits(w, a->isz, a->sign, &u))
        raise_msg(E_OverflowError, "array item out of range");
    if (a->len == a->cap) {
        uint32_t cap = a->cap ? a->cap * 2 : 8;
        if (cap > 0x3fffffff) refuse("an array too long");
        char* d = (char*)alloc_raw((size_t)cap * a->isz);
        if (a->len) cpy(d, a->d, (size_t)a->len * a->isz);
        barrier(av);
        a->d = d; a->cap = cap;
    }
    cpy(a->d + (size_t)a->len * a->isz, &u, a->isz);
    a->len++;
}

Val array_new(Val typecode, Val init) {
    Val tc = unwrap(typecode);
    if (!is_str(tc) || slen(tc) != 1)
        refuse("an array type code that is no single character");
    Array* a = arr_alloc(ch_at(tc, 0), 0);
    Val av = (Val)a;
    if (!init) return av;
    if (is_kind(init, K_BYTES)) {
        uint32_t n = O(init)->aux;
        if (n % a->isz)
            raise_msg(E_ValueError, "bytes length not a multiple of item size");
        a->cap = a->len = n / a->isz;
        if (n) { a->d = (char*)alloc_raw(n); cpy(a->d, ((Bytes*)init)->d, n); }
        return av;
    }
    if (is_kind(init, K_STR) || is_kind(init, K_STRSUB))
        refuse("an array made from a str");
    Iter it;
    iter_init(&it, init);
    for (Val v; (v = iter_next(&it));) array_push(av, v);
    return av;
}

// memoryview(o): of bytes only, one byte an item.
Val memoryview_new(Val o) {
    if (!is_kind(o, K_BYTES)) refuse("a memoryview of something that is not bytes");
    Array* a = (Array*)alloc(sizeof(Array));
    hdr(&a->h, K_ARRAY, K_ARRAY, 'B');
    a->len = a->cap = O(o)->aux;
    a->isz = 1;
    a->sign = 0;
    a->view = 1;
    a->pad = 0;
    a->pad2 = 0;
    a->d = (char*)((Bytes*)o)->d; a->base = o;
    return (Val)a;
}

// What the wire makes of a memoryview: `n` items of `code` from byte `off` of `base`.
Val array_view(Val base, uint32_t code, uint64_t off, uint64_t n) {
    if (!is_kind(base, K_BYTES)) refuse("a memoryview of something that is not bytes");
    bool sg;
    int isz = code_size(code, &sg);
    if (off > O(base)->aux || n > (O(base)->aux - off) / isz)
        refuse("a memoryview past its bytes");
    Array* a = (Array*)alloc(sizeof(Array));
    hdr(&a->h, K_ARRAY, K_ARRAY, code);
    a->len = a->cap = (uint32_t)n;
    a->isz = (uint8_t)isz;
    a->sign = sg;
    a->view = 1;
    a->pad = 0;
    a->pad2 = 0;
    a->d = (char*)((Bytes*)base)->d + off; a->base = base;
    return (Val)a;
}

// An array from the wire: `n` items of `code`, copied from `p`.
Val array_from_raw(uint32_t code, const uint8_t* p, uint64_t n) {
    if (n > 0x3fffffff) refuse("an array too long");
    Array* a = arr_alloc(code, (uint32_t)n);
    a->len = (uint32_t)n;
    if (n) cpy(a->d, p, (size_t)n * a->isz);
    return (Val)a;
}

Val array_item(Val av, Val k) {
    Array* a = (Array*)av;
    if (is_kind(k, K_SLICE)) {
        Slice* s = (Slice*)k;
        if (s->c && s->c != vNone && to_i64(s->c, "slice step") != 1)
            refuse("a slice of an array with a step");
        int64_t lo, hi;
        slice_bounds(s->a, s->b, a->len, &lo, &hi);
        if (hi < lo) hi = lo;
        Array* r = (Array*)alloc(sizeof(Array));
        *r = *a;
        r->h.flags = T.newflags;
        r->len = r->cap = (uint32_t)(hi - lo);
        if (a->view) {
            r->d = a->d + (size_t)lo * a->isz;
        } else {
            r->d = r->len ? (char*)alloc_raw((size_t)r->len * a->isz) : 0;
            if (r->len) cpy(r->d, a->d + (size_t)lo * a->isz, (size_t)r->len * a->isz);
        }
        return (Val)r;
    }
    return array_get(av, index_of(k, a->len, a->view ? "index" : "array"));
}

Val m_tobytes(Val self) {
    USER0(A_tobytes);
    if (!is_kind(self, K_ARRAY)) raise_attr(self, A_tobytes);
    Array* a = (Array*)self;
    return bytes_new((const uint8_t*)a->d, (size_t)a->len * a->isz);
}
Val m_tolist(Val self) {
    USER0(A_tolist);
    if (!is_kind(self, K_ARRAY)) raise_attr(self, A_tolist);
    Array* a = (Array*)self;
    Val l = list_new(a->len);
    for (uint32_t i = 0; i < a->len; i++) list_push(l, array_get(self, i));
    return l;
}

// ------------------------------------------------------------------ the decoder
//
// capstone, through the addresses of its C functions that Python's binding holds
// (jd_capstone). A Cs object of Python's is its handle here; disasm_lite decodes at
// once and hands back an iterator over the rows, each as Python's binding makes it.

typedef size_t (*cs_disasm_fn)(size_t, const uint8_t*, size_t, uint64_t, size_t, void**);
typedef void (*cs_free_fn)(void*, size_t);
typedef int (*cs_errno_fn)(size_t);
static cs_disasm_fn g_cs_disasm = 0;
static cs_free_fn g_cs_free = 0;
static cs_errno_fn g_cs_errno = 0;
static size_t g_insn_size = 0, g_off_addr = 0, g_off_size = 0, g_off_mn = 0, g_off_op = 0;
static size_t g_len_mn = 0, g_len_op = 0;

void capstone_set(void* disasm, void* free_, void* errno_, const size_t* layout) {
    g_cs_disasm = (cs_disasm_fn)disasm;
    g_cs_free = (cs_free_fn)free_;
    g_cs_errno = (cs_errno_fn)errno_;
    g_insn_size = layout[0]; g_off_addr = layout[1]; g_off_size = layout[2];
    g_off_mn = layout[3];
    g_len_mn = layout[4];
    g_off_op = layout[5];
    g_len_op = layout[6];
}

Val dc_field_new(Val name) { return weak_like(DC_FIELD, name); }

Val carried_new() {
    Weak* w = (Weak*)alloc(sizeof(Weak));
    hdr(&w->h, K_WEAK, K_WEAK, CARRIED);
    w->o = 0;
    return (Val)w;
}

Val cs_new(uint64_t handle) {
    Weak* w = (Weak*)alloc(sizeof(Weak));
    hdr(&w->h, K_WEAK, K_WEAK, CS_HANDLE);
    w->o = (Val)handle;
    return (Val)w;
}

static Val cs_text(const char* p, size_t cap) {
    size_t n = strnlen(p, cap);
    for (size_t i = 0; i < n; i++)
        if ((uint8_t)p[i] >= 128)
            refuse("the decoder printed a character that is not ASCII");
    return str_new(p, n);
}

static Val disasm_lite(Val self, Val code, Val offset, Val count) {
    if (!is_kind(self, K_WEAK) || O(self)->aux != CS_HANDLE)
        raise_attr(self, A_disasm_lite);
    if (!g_cs_disasm) refuse("the decoder was not handed to the engine");
    if (!is_kind(code, K_BYTES)) refuse("code to decode that is not bytes");
    uint64_t off = (uint64_t)to_i64(offset, "offset");
    size_t cnt = count ? (size_t)to_i64(count, "count") : 0;
    size_t handle = (size_t)((Weak*)self)->o;
    void* insn = 0;
    size_t n;
    {
        Outside as_the_process_prints;
        n = g_cs_disasm(handle, ((Bytes*)code)->d, O(code)->aux, off, cnt, &insn);
    }
    if (!n) {
        if (g_cs_errno(handle)) refuse("the decoder reports an error");
        return iter_obj(g_empty_tuple);
    }
    if (n > 0x3fffffff) { g_cs_free(insn, n); refuse("too many rows from the decoder"); }
    Val out;
    try {
        out = list_new((uint32_t)n);
        const char* p = (const char*)insn;
        for (size_t i = 0; i < n; i++, p += g_insn_size) {
            uint64_t addr; uint16_t size;
            cpy(&addr, p + g_off_addr, 8);
            cpy(&size, p + g_off_size, 2);
            Val a = from_u64(addr);
            Val mn = cs_text(p + g_off_mn, g_len_mn);
            Val op = cs_text(p + g_off_op, g_len_op);
            list_push(out, tuple4(a, mk_int(size), mn, op));
        }
    } catch (...) {
        g_cs_free(insn, n);
        throw;
    }
    g_cs_free(insn, n);
    return iter_obj(out);
}

Val m_disasm_lite(Val self, Val code, Val offset) {
    USER2(A_disasm_lite, code, offset);
    return disasm_lite(self, code, offset, 0);
}
Val m_disasm_lite(Val self, Val code, Val offset, Val count) {
    USER3(A_disasm_lite, code, offset, count);
    return disasm_lite(self, code, offset, count);
}

}  // namespace rt
