// The augmented assignments, `is`, and the pieces not written yet: each of those gives
// its function up, so nothing is answered wrongly for the lack of it.
#include "rt_int.h"

namespace rt {

#ifdef RT_COUNT
uint64_t g_count[C_N];
static const char* const g_count_names[C_N] = {
#define X(n) #n,
    RT_COUNTS(X)
#undef X
};
// Bytes asked for, by the address that asked.
struct Site { void* from; uint64_t bytes, calls; };
static Site g_sites[1 << 16];
void* alloc_counted(size_t n, void* from) {
    uint32_t j = (uint32_t)(((uintptr_t)from * 0x9E3779B97F4A7C15ull) >> 48);
    while (g_sites[j].from && g_sites[j].from != from) j = (j + 1) & 0xffff;
    g_sites[j].from = from; g_sites[j].bytes += n; g_sites[j].calls++;
    char* p = T.cur;
    if (RT_UNLIKELY(n > (size_t)(T.lim - p))) return alloc_slow(n);
    T.cur = p + n;
    return p;
}
#endif

static bool is_set(Val v) { return is_kind(v, K_SET); }

Val iadd_slow(Val a, Val b) {
    if (is_kind(a, K_LIST)) { list_extend(a, b); return a; }
    return add(a, b);
}
Val imul_slow(Val a, Val b) {
    if (is_kind(a, K_LIST)) refuse("a list repeated in place");
    return mul(a, b);
}
Val ior_slow(Val a, Val b) {
    if (!is_int(a) && O(a)->tid >= TID_USER) {
        // The class's own __ior__, as Python asks it before anything else.
        const FuncInfo* f = find_method(O(a)->tid, A___ior__);
        if (f) {
            Val av[2] = {a, b};
            Val r = slot_call(f, 0, av, 2, 0);
            if (r == vNotImpl) refuse("an __ior__ that answers NotImplemented");
            return r;
        }
    }
    if (is_set(a) && !(O(a)->flags & F_FROZEN)) {
        if (!is_set(b))
            raise_msg(E_TypeError,
                      "unsupported operand for |=: a set and something else");
        set_inplace(a, b, '|');
        return a;
    }
    if (is_kind(a, K_DICT)) {
        if (O(a)->flags & F_OVR) refuse("|= on a dict subclass with hooks");
        if (O(a)->tid == TID_COUNTER) refuse("|= on a Counter");
        dict_update(a, b);
        return a;
    }
    return or_(a, b);
}
Val isub_slow(Val a, Val b) {
    if (is_set(a) && !(O(a)->flags & F_FROZEN)) {
        if (!is_set(b))
            raise_msg(E_TypeError,
                      "unsupported operand for -=: a set and something else");
        set_inplace(a, b, '-');
        return a;
    }
    return sub(a, b);
}
Val iand_slow(Val a, Val b) {
    if (is_set(a) && !(O(a)->flags & F_FROZEN)) {
        if (!is_set(b))
            raise_msg(E_TypeError,
                      "unsupported operand for &=: a set and something else");
        set_inplace(a, b, '&');
        return a;
    }
    return and_(a, b);
}
Val ixor_slow(Val a, Val b) {
    if (is_set(a) && !(O(a)->flags & F_FROZEN)) {
        if (!is_set(b))
            raise_msg(E_TypeError,
                      "unsupported operand for ^=: a set and something else");
        set_inplace(a, b, '^');
        return a;
    }
    return xor_(a, b);
}

// Reached only where one side is a small int or both are of a kind CPython may share
// or copy as it likes.
bool is_slow(Val a, Val b) {
    if (!((a | b) & 1)) {
        if (O(a)->kind == K_WEAK && O(b)->kind == K_WEAK) {
            // Python keeps one Field for a field a subclass inherits and another for
            // one it writes again: which, the engine does not know.
            if (O(a)->aux == DC_FIELD || O(b)->aux == DC_FIELD)
                refuse("`is` between two fields of a dataclass");
            return a == b;
        }
        // Each one object in Python too: it came with the tables of an image, or
        // what made it here makes a new object there.
        if (has_id(O(a)) && has_id(O(b))) return a == b;
        // A set that can change and an instance of a class of the program are made
        // one at a time, here as there: one object or two, for certain.
        Obj* x = O(a); Obj* y = O(b);
        if ((x->kind == K_SET && !(x->flags & F_FROZEN)) || x->tid >= TID_USER ||
            (y->kind == K_SET && !(y->flags & F_FROZEN)) || y->tid >= TID_USER)
            return a == b;
    }
    if (a == b) {
        if (is_int(a)) {
            int64_t i = as_i(a);
            if (i >= -5 && i <= 256) return true;       // CPython keeps one of each
            refuse("`is` between two equal ints");
        }
        refuse("`is` between two values that are one object here");
    }
    if (is_int(a) || is_int(b)) {
        // A small int and something that is not that int: two objects for certain (a
        // big is never a small's value). The other may be a small int as well, so
        // nothing is read off it.
        return false;
    }
    if (O(a)->kind != O(b)->kind || O(a)->tid != O(b)->tid) return false;
    if (!eq(a, b)) return false;
    refuse("`is` between two equal values");
}

Val fn_val(const FuncInfo* fi) {
    if (!fi->obj) {
        if (fi->flags & FI_CLOSURE) refuse("a nested function without its cells");
        enter_perm();
        const_cast<FuncInfo*>(fi)->obj = func_new(fi, 0, 0, 0);
        leave_perm();
    }
    return fi->obj;
}

Val attrgetter_new(Val name) {
    name = unwrap(name);
    if (!is_str(name)) raise_msg(E_TypeError, "attribute name must be a string");
    Val dot = intern_c(".", 1);
    if (contains(name, dot)) refuse("an attrgetter through several objects");
    Weak* w = (Weak*)alloc(sizeof(Weak));
    hdr(&w->h, K_WEAK, K_WEAK, GET_ATTR);
    w->o = intern(name);
    return (Val)w;
}
Val itemgetter_new(Val k) {
    Weak* w = (Weak*)alloc(sizeof(Weak));
    hdr(&w->h, K_WEAK, K_WEAK, GET_ITEM);
    w->o = k;
    return (Val)w;
}

void iter_range(Iter* it, Val a, Val b, Val step) {
    if (!(a & b & step & 1)) {
        a = unwrap(a); b = unwrap(b); step = unwrap(step);
        if (!is_int(a) || !is_int(b) || !is_int(step)) {
            // bools count as ints; anything else is not a range the engine walks
            if (is_kind(a, K_BOOL)) a = mk_int(O(a)->aux);
            if (is_kind(b, K_BOOL)) b = mk_int(O(b)->aux);
            if (is_kind(step, K_BOOL)) step = mk_int(O(step)->aux);
            if (!is_int(a) || !is_int(b) || !is_int(step)) {
                if (is_kind(a, K_BIG) || is_kind(b, K_BIG) || is_kind(step, K_BIG))
                    refuse("a range over ints wider than a word");
                raise_msg(E_TypeError, "range() of something that is not an int");
            }
        }
    }
    if (step == mk_int(0)) raise_msg(E_ValueError, "range() arg 3 must not be zero");
    it->o = 0; it->kind = IT_RANGE; it->ver = 0; it->aux = 0;
    it->i = as_i(a); it->n = as_i(b); it->step = as_i(step);
}

// BASE.__new__(cls, ...): the bare instance of `cls` its builtin base would make.
Val base_new(Val cls, const Val* argv, int n) {
    if (!is_kind(cls, K_CLASS))
        raise_msg(E_TypeError, "__new__ of something that is not a class");
    int tid = (int)O(cls)->aux;
    const ClassInfo* c = g_cls[tid];
    if (!c || tid < TID_USER) refuse("__new__ of a builtin class by name");
    switch (c->kind) {
    case K_INST:
        if (c->cflags & CF_EXC) {
            Val o = inst_new(tid);
            ((Inst*)o)->s[0] = tuple_of(argv, (uint32_t)n);
            return o;
        }
        return inst_new(tid);
    case K_DICT: case K_LIST:
        return inst_new(tid);
    case K_STRSUB: {
        if (n != 1) refuse("str.__new__ with these arguments");
        Val v = unwrap(argv[0]);
        if (!is_kind(v, K_STR)) v = to_str(argv[0]);
        Val o = inst_new(tid);
        ((StrSub*)o)->v = v;
        return o;
    }
    case K_INTSUB: {
        if (n != 1) refuse("int.__new__ with these arguments");
        Val v = unwrap(argv[0]);
        if (!is_int(v) && !is_kind(v, K_BIG)) v = b_int(argv[0]);
        Val o = inst_new(tid);
        ((IntSub*)o)->v = v;
        return o;
    }
    case K_TUPLE: {
        if (n != 1) refuse("tuple.__new__ with these arguments");
        Val src = argv[0];
        Val t;
        if (is_kind(src, K_TUPLE)) t = tuple_of(TU(src)->d, O(src)->aux);
        else {
            Val l = list_from(src);
            t = tuple_of(L(l)->d, L(l)->len);
        }
        if (t == g_empty_tuple || c->size) {
            // A tuple of its own; where the class has attributes, they stand ahead
            // of it and start unset.
            uint32_t len = O(t)->aux;
            char* p = (char*)alloc(c->size + 8 + 8 * (size_t)(len ? len : 1));
            memset(p, 0, c->size);
            Tuple* e = (Tuple*)(p + c->size);
            hdr(&e->h, K_TUPLE, K_TUPLE, len);
            for (uint32_t i = 0; i < len; i++) e->d[i] = TU(t)->d[i];
            t = (Val)e;
        }
        O(t)->tid = (uint16_t)tid;
        if (c->ovr) O(t)->flags |= F_OVR;
        return t;
    }
    }
    refuse("__new__ of a class the engine does not lay out");
}

}  // namespace rt

// For measuring: write the counts of an engine built with -DRT_COUNT to `path`, a name
// and a number a line, then "site ADDRESS BYTES CALLS" for every place that allocated
// (the address counted from where the library is loaded). 1 where there are none.
#include <dlfcn.h>
extern "C" __attribute__((visibility("default"))) int jd_count_dump(const char* path) {
#ifdef RT_COUNT
    FILE* f = fopen(path, "w");
    if (!f) return 1;
    for (int i = 0; i < rt::C_N; i++)
        fprintf(f, "%s %llu\n", rt::g_count_names[i], (unsigned long long)rt::g_count[i]);
    Dl_info di;
    uintptr_t base = dladdr((void*)&jd_count_dump, &di) ? (uintptr_t)di.dli_fbase : 0;
    for (int j = 0; j < (1 << 16); j++)
        if (rt::g_sites[j].from)
            fprintf(f, "site %llx %llu %llu\n",
                    (unsigned long long)((uintptr_t)rt::g_sites[j].from - base),
                    (unsigned long long)rt::g_sites[j].bytes,
                    (unsigned long long)rt::g_sites[j].calls);
    return fclose(f) != 0;
#else
    (void)path;
    return 1;
#endif
}
