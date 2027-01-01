// Classes, attributes, calls, exceptions, subscripts and iteration.
#include "rt_int.h"

namespace rt {

const ClassInfo* g_cls[NTID];
int16_t g_rows[4096 * NTID];
static const uint32_t MAX_ATTR = 4096;
uint32_t g_nattr = 0;
const char* const* g_attr_names = 0;
Val* g_attr_strs = 0;
const Program* g_prog = 0;
static Val g_classobj[NTID];
RT_TLS bool t_force_base = false;

// ------------------------------------------------------------------ builtin classes

static ClassInfo g_builtin_cls[NTID];
static const SlotDesc g_exc_slots[] = {{A_args, 8}};

static void builtin_class(int tid, const char* name, int base, uint8_t kind, uint8_t cf) {
    ClassInfo* c = &g_builtin_cls[tid];
    c->name = name; c->tid = (uint16_t)tid; c->base = (uint16_t)base; c->kind = kind;
    c->cflags = cf; c->module = "builtins";
    const char* dot = strrchr(name, '.');
    if (dot) {
        // Named here with its module. Python says the module only where it is one
        // of these; of the others the engine does not answer.
        c->name = dot + 1;
        size_t n = (size_t)(dot - name);
        c->module = n == 11 && !memcmp(name, "collections", n) ? "collections"
                  : n == 2 && !memcmp(name, "re", n) ? "re" : 0;
    }
    if (cf & CF_EXC) {
        c->nslots = 1; c->size = 16; c->slots = g_exc_slots; c->nslot_descs = 1;
    }
    g_cls[tid] = c;
}

enum { TID_TYPE = 37, TID_FROZENSET = 38, TID_OBJECT = 39 };

static void builtin_classes() {
    builtin_class(K_INT, "int", 0, K_INT, 0);
    builtin_class(K_NONE, "NoneType", 0, K_NONE, 0);
    builtin_class(K_BOOL, "bool", 0, K_BOOL, 0);
    builtin_class(K_BIG, "int", 0, K_BIG, 0);
    builtin_class(K_FLOAT, "float", 0, K_FLOAT, 0);
    builtin_class(K_STR, "str", 0, K_STR, 0);
    builtin_class(K_BYTES, "bytes", 0, K_BYTES, 0);
    builtin_class(K_TUPLE, "tuple", 0, K_TUPLE, 0);
    builtin_class(K_LIST, "list", 0, K_LIST, 0);
    builtin_class(K_DICT, "dict", 0, K_DICT, 0);
    builtin_class(K_SET, "set", 0, K_SET, 0);
    builtin_class(K_FUNC, "function", 0, K_FUNC, 0);
    builtin_class(K_BOUND, "method", 0, K_BOUND, 0);
    builtin_class(K_CLASS, "type", 0, K_CLASS, 0);
    builtin_class(K_CELL, "cell", 0, K_CELL, 0);
    builtin_class(K_RANGE, "range", 0, K_RANGE, 0);
    builtin_class(K_SLICE, "slice", 0, K_SLICE, 0);
    builtin_class(K_REGEX, "re.Pattern", 0, K_REGEX, 0);
    builtin_class(K_MATCH, "re.Match", 0, K_MATCH, 0);
    builtin_class(K_GEN, "generator", 0, K_GEN, 0);
    builtin_class(K_BUILTIN, "builtin_function_or_method", 0, K_BUILTIN, 0);
    builtin_class(K_NOTIMPL, "NotImplementedType", 0, K_NOTIMPL, 0);
    builtin_class(K_ELLIPSIS, "ellipsis", 0, K_ELLIPSIS, 0);
    builtin_class(K_BYTEARRAY, "bytearray", 0, K_BYTEARRAY, 0);
    builtin_class(K_DEQUE, "collections.deque", 0, K_DEQUE, 0);
    builtin_class(K_PARTIAL, "functools.partial", 0, K_PARTIAL, 0);
    builtin_class(K_RAW, "raw", 0, K_RAW, 0);
    builtin_class(K_ITER, "iterator", 0, K_ITER, 0);
    builtin_class(K_VIEW, "dict_view", 0, K_VIEW, 0);
    builtin_class(K_STRUCT, "struct.Struct", 0, K_STRUCT, 0);
    builtin_class(K_ARRAY, "array.array", 0, K_ARRAY, 0);
    builtin_class(K_MEMO, "functools._lru_cache_wrapper", 0, K_MEMO, 0);
    builtin_class(K_WEAK, "weakref.ReferenceType", 0, K_WEAK, 0);
    builtin_class(TID_TYPE, "type", 0, K_CLASS, 0);
    builtin_class(TID_FROZENSET, "frozenset", 0, K_SET, 0);
    builtin_class(TID_OBJECT, "object", 0, K_INST, 0);
    g_builtin_cls[TID_OBJECT].size = 8;
    builtin_class(TID_DEFAULTDICT, "collections.defaultdict", K_DICT, K_DICT, 0);
    builtin_class(TID_COUNTER, "collections.Counter", K_DICT, K_DICT, 0);
    static const struct { int tid; const char* name; int base; } excs[] = {
        {E_BaseException, "BaseException", 0},
        {E_Exception, "Exception", E_BaseException},
        {E_TypeError, "TypeError", E_Exception},
        {E_ValueError, "ValueError", E_Exception},
        {E_LookupError, "LookupError", E_Exception},
        {E_KeyError, "KeyError", E_LookupError},
        {E_IndexError, "IndexError", E_LookupError},
        {E_AttributeError, "AttributeError", E_Exception},
        {E_StopIteration, "StopIteration", E_Exception},
        {E_RuntimeError, "RuntimeError", E_Exception},
        {E_RecursionError, "RecursionError", E_RuntimeError},
        {E_AssertionError, "AssertionError", E_Exception},
        {E_NotImplementedError, "NotImplementedError", E_RuntimeError},
        {E_ArithmeticError, "ArithmeticError", E_Exception},
        {E_OverflowError, "OverflowError", E_ArithmeticError},
        {E_ZeroDivisionError, "ZeroDivisionError", E_ArithmeticError},
        {E_NameError, "NameError", E_Exception},
        {E_UnboundLocalError, "UnboundLocalError", E_NameError},
        {E_OSError, "OSError", E_Exception},
        {E_UnicodeError, "UnicodeError", E_ValueError},
        {E_StructError, "error", E_Exception},
        {E_MemoryError, "MemoryError", E_Exception},
        {E_GeneratorExit, "GeneratorExit", E_BaseException},
        {E_KeyboardInterrupt, "KeyboardInterrupt", E_BaseException},
        {E_UnicodeDecodeError, "UnicodeDecodeError", E_UnicodeError},
        {E_UnicodeEncodeError, "UnicodeEncodeError", E_UnicodeError},
    };
    for (auto& e : excs) builtin_class(e.tid, e.name, e.base, K_INST, CF_EXC);
}

bool issubclass_tid(int tid, int base) {
    if (base == TID_OBJECT) return true;
    for (int guard = 0; tid && guard < 64; guard++) {
        if (tid == base) return true;
        const ClassInfo* c = g_cls[tid];
        if (!c) return false;
        tid = c->base;
    }
    return false;
}

bool is_exc_class_tid(int tid) {
    const ClassInfo* c = g_cls[tid];
    return c && (c->cflags & CF_EXC);
}

Val class_obj(int tid) {
    if (tid == K_BIG) tid = K_INT;
    if (!g_classobj[tid]) {
        enter_perm();
        Class* c = (Class*)alloc(8);
        hdr(&c->h, K_CLASS, K_CLASS, (uint32_t)tid);
        leave_perm();
        g_classobj[tid] = (Val)c;
    }
    return g_classobj[tid];
}

static bool wrapped(Val v) {
    return !is_int(v) && O(v)->kind == K_FUNC && (((Func*)v)->fi->flags & FI_WRAPPED);
}

Val type_of(Val v) {
    if (is_int(v)) return class_obj(K_INT);
    Obj* o = O(v);
    if (wrapped(v)) refuse("the type of a function under functools.lru_cache");
    switch (o->kind) {
    case K_ITER:
    case K_VIEW:
    case K_WEAK:
    case K_MEMO:
    case K_RAW:
    case K_MODULE:
    case K_DUMMY:
    case K_PARTIAL:
        // One kind here stands for several types of Python.
        refuse("the type of an object whose type the engine does not keep");
    case K_ARRAY:
        if (((Array*)v)->view)
            refuse("the type of an object whose type the engine does not keep");
        break;
    case K_BOUND:
        // A method of a builtin is a builtin_function_or_method to Python, or a
        // method-wrapper, or a method_descriptor's: not the one type it is here.
        if (is_int(((Bound*)v)->func)) refuse("the type of a method of a builtin");
        break;
    default: break;
    }
    if (o->kind == K_SET && o->tid == K_SET && (o->flags & F_FROZEN))
        return class_obj(TID_FROZENSET);
    return class_obj(o->tid);
}

const char* type_name(Val v) {
    if (is_int(v)) return "int";
    if (wrapped(v)) refuse("the type of a function under functools.lru_cache");
    if (O(v)->kind == K_BOUND && is_int(((Bound*)v)->func))
        refuse("the type of a method of a builtin");
    const ClassInfo* c = g_cls[O(v)->tid];
    if (O(v)->kind == K_SET && O(v)->tid == K_SET && (O(v)->flags & F_FROZEN))
        return "frozenset";
    return c ? c->name : "object";
}

// Whether an instance of class `tid` (or the builtin kind it is) is an instance of
// the class `cls`, a class id that may be a builtin's.
static bool inst_of(Val o, int cls) {
    if (cls == TID_OBJECT) return true;
    if (is_int(o)) return cls == K_INT;
    Obj* x = O(o);
    if (cls >= E_BaseException) return issubclass_tid(x->tid, cls);
    bool is;
    switch (cls) {
    case K_INT:
    case K_BIG: is = x->kind == K_BIG || x->kind == K_BOOL || x->kind == K_INTSUB; break;
    case K_BOOL: is = x->kind == K_BOOL; break;
    case K_STR: is = x->kind == K_STR || x->kind == K_STRSUB; break;
    case K_SET: is = x->kind == K_SET && !(x->flags & F_FROZEN); break;
    case TID_FROZENSET: is = x->kind == K_SET && (x->flags & F_FROZEN); break;
    case TID_TYPE: case K_CLASS: is = x->kind == K_CLASS; break;
    default: is = x->kind == cls;
    }
    // What the engine only carries may be of any type of Python's but the program's.
    if (!is && x->kind == K_WEAK && x->aux >= CTX_GEN)
        refuse("whether an object the engine only carries is of a builtin type");
    return is;
}

bool isinstance_tid(Val o, int tid) { return inst_of(o, tid); }

bool isinstance_(Val o, Val cls) {
    if (is_kind(cls, K_CLASS)) return inst_of(o, (int)O(cls)->aux);
    if (is_kind(cls, K_TUPLE)) {
        Frame level;
        for (uint32_t i = 0; i < O(cls)->aux; i++)
            if (isinstance_(o, TU(cls)->d[i])) return true;
        return false;
    }
    raise_msg(E_TypeError, "isinstance() arg 2 must be a type or a tuple of types");
}

// ------------------------------------------------------------------ registration

static const ClassAttr* class_attr_in(const ClassInfo* c, uint32_t attr) {
    // The attributes of one class are sorted by id.
    uint32_t lo = 0, hi = c->nattrs;
    while (lo < hi) {
        uint32_t mid = (lo + hi) / 2;
        if (c->attrs[mid].attr < attr) lo = mid + 1; else hi = mid;
    }
    return lo < c->nattrs && c->attrs[lo].attr == attr ? &c->attrs[lo] : 0;
}

const ClassAttr* find_class_attr(int tid, uint32_t attr, int* where) {
    for (int guard = 0; tid && guard < 64; guard++) {
        const ClassInfo* c = g_cls[tid];
        if (!c) return 0;
        const ClassAttr* a = class_attr_in(c, attr);
        if (a) { if (where) *where = tid; return a; }
        tid = c->base;
    }
    return 0;
}

const FuncInfo* find_method(int tid, uint32_t attr) {
    const ClassAttr* a = find_class_attr(tid, attr, 0);
    bool fn = a && (a->kind == CA_METHOD || a->kind == CA_STATIC
                    || a->kind == CA_CLASSMETHOD);
    return fn ? a->fi : 0;
}

static const uint32_t g_sm_attr[SM_COUNT] = {
    A___init__, A___new__, A___getitem__, A___setitem__, A___delitem__, A___missing__,
    A___contains__, A___eq__, A___hash__, A___len__, A___iter__, A___next__, A___bool__,
    A___repr__, A___str__, A___call__, A___lt__, A___le__, A___gt__, A___ge__,
    A___enter__, A___exit__, A___getattr__, A___setattr__, A___ne__, A___post_init__};

static struct { Val key; uint32_t id; }* g_attr_map = 0;
static uint32_t g_attr_mask = 0;

uint32_t attr_id(Val name) {
    if (is_kind(name, K_STRSUB)) name = unwrap(name);
    if (!is_str(name)) raise_msg(E_TypeError, "attribute name must be string");
    name = intern(name);
    uint32_t j = (uint32_t)str_hash(name) & g_attr_mask;
    while (g_attr_map[j].key) {
        if (g_attr_map[j].key == name) return g_attr_map[j].id;
        j = (j + 1) & g_attr_mask;
    }
    return 0;
}

Val attr_name(uint32_t attr) { return g_attr_strs[attr]; }

void core_init();
bool thread_init();
void lib_init();

// Whatever stops the start is a refusal: the process goes on without the engine.
void register_program(const Program* p) {
    if (!thread_init()) refuse(g_no_thread);
    if (p->nattr > MAX_ATTR) refuse("too many attribute names for the engine");
    core_init();
    builtin_classes();
    g_prog = p;
    g_nattr = p->nattr;
    g_attr_names = p->attr_names;
    g_attr_strs = (Val*)calloc(p->nattr + 1, sizeof(Val));
    g_attr_mask = 1;
    while (g_attr_mask < p->nattr * 2) g_attr_mask <<= 1;
    g_attr_map = (decltype(g_attr_map))calloc(g_attr_mask, sizeof(*g_attr_map));
    if (!g_attr_strs || !g_attr_map) refuse("out of memory");
    g_attr_mask--;
    for (uint32_t i = 1; i < p->nattr; i++) {
        Val s = intern_c(p->attr_names[i], strlen(p->attr_names[i]));
        g_attr_strs[i] = s;
        uint32_t j = (uint32_t)str_hash(s) & g_attr_mask;
        while (g_attr_map[j].key) j = (j + 1) & g_attr_mask;
        g_attr_map[j].key = s; g_attr_map[j].id = i;
    }
    for (uint32_t i = 0; i < p->nfuncs; i++) {
        FuncInfo* fi = p->funcs[i];
        int nn = fi->npos + fi->nkwonly;
        fi->names = (Val*)calloc((size_t)nn + 1, sizeof(Val));
        if (!fi->names) refuse("out of memory");
        for (int k = 0; k < nn; k++)
            fi->names[k] = intern_c(fi->cnames[k], strlen(fi->cnames[k]));
    }
    for (uint32_t i = 0; i < p->nclasses; i++) g_cls[p->classes[i]->tid] = p->classes[i];
    // The rows: for each class, its own slots and those of its bases.
    for (int tid = 1; tid < NTID; tid++) {
        const ClassInfo* c = g_cls[tid];
        if (!c) continue;
        int t = tid;
        for (int guard = 0; t && guard < 64; guard++) {
            const ClassInfo* b = g_cls[t];
            if (!b) break;
            for (uint32_t k = 0; k < b->nslot_descs; k++)
                if (!g_rows[b->slots[k].attr * NTID + tid])
                    g_rows[b->slots[k].attr * NTID + tid] = b->slots[k].off;
            t = b->base;
        }
        ClassInfo* w = const_cast<ClassInfo*>(c);
        for (int k = 0; k < SM_COUNT; k++) w->sm[k] = find_method(tid, g_sm_attr[k]);
        // What the class was given when it was made stands before a method that a
        // base of it wrote by hand.
        if (c->cflags & (CF_EQ_FIELDS | CF_MAPPING)) w->sm[SM_EQ] = 0;
        if (c->cflags & (CF_HASH_NONE | CF_HASH_FIELDS)) w->sm[SM_HASH] = 0;
        if (c->cflags & CF_REPR_FIELDS) w->sm[SM_REPR] = 0;
        w->obj = class_obj(tid);
    }
    lib_init();
}

// ------------------------------------------------------------------ instances

Val inst_new(int tid) {
    const ClassInfo* c = g_cls[tid];
    if (!c) refuse("an instance of an unknown class");
    switch (c->kind) {
    case K_INST: {
        Inst* o = (Inst*)alloc(c->size);
        hdr(&o->h, (uint16_t)tid, K_INST, 0);
        memset(o->s, 0, c->size - 8);
        if (c->ovr) o->h.flags |= F_OVR;
        if (c->sm[SM_EQ] || (c->cflags & CF_MAPPING)) o->h.flags |= F_SELFEQ;
        return (Val)o;
    }
    case K_DICT: {
        Dict* d = (Dict*)alloc(c->size);
        memset(d, 0, c->size);
        hdr(&d->h, (uint16_t)tid, K_DICT, 0);
        if (c->ovr) d->h.flags |= F_OVR;
        return (Val)d;
    }
    case K_LIST: {
        List* l = (List*)alloc(c->size);
        memset(l, 0, c->size);
        hdr(&l->h, (uint16_t)tid, K_LIST, 0);
        if (c->ovr) l->h.flags |= F_OVR;
        return (Val)l;
    }
    case K_SET: {
        Val s = set_new(false);
        if (c->size > sizeof(Set)) refuse("a set subclass with attributes");
        O(s)->tid = (uint16_t)tid;
        if (c->ovr) O(s)->flags |= F_OVR;
        return s;
    }
    case K_INTSUB: case K_STRSUB: {
        IntSub* o = (IntSub*)alloc(c->size);
        memset(o, 0, c->size);
        hdr(&o->h, (uint16_t)tid, c->kind, 0);
        o->v = c->kind == K_INTSUB ? mk_int(0) : g_empty_str;
        return (Val)o;
    }
    default:
        refuse("an instance of a class the engine does not lay out");
    }
}

static Val func_obj(const FuncInfo* fi) {
    if (!fi->obj) {
        enter_perm();
        const_cast<FuncInfo*>(fi)->obj = func_new(fi, 0, 0, 0);
        leave_perm();
    }
    return fi->obj;
}

// ------------------------------------------------------------------ attributes

Val builtin_getattr(Val o, uint32_t attr);      // rt_lib.cpp

Val class_attr(int tid, uint32_t attr) {
    const ClassAttr* a = find_class_attr(tid, attr, 0);
    if (!a) return 0;
    if (a->kind == CA_VALUE) return *a->value;
    return func_obj(a->fi);
}

// Which attribute names each builtin type has in the Python that loaded the engine
// (jd_builtin_attrs). Where the engine finds none and Python has one, the engine is
// what lacks it: the answer is to give up, never AttributeError.
static uint8_t* g_py_has[NTID];
static const char NOT_HAD[] =
    "an attribute of a builtin type that the engine does not have";

// The names Python's type has that the program never writes as an attribute: a
// class patched after it was made (Cls.f = g where the translator does not look) has
// them, and so has every type for what `object` gives it.
static Val* g_py_more[NTID];
static uint32_t g_py_more_n[NTID];

void py_more_add(int row, Val name) {
    if (row < 0 || row >= NTID) return;
    uint32_t n = g_py_more_n[row];
    if (n == 0 || (n >= 16 && !(n & (n - 1)))) {        // full at 16, 32, 64, ...
        Val* more = (Val*)realloc(g_py_more[row], (size_t)(n ? 2 * n : 16) * sizeof(Val));
        if (!more) refuse("out of memory");
        g_py_more[row] = more;
    }
    g_py_more[row][g_py_more_n[row]++] = name;
}

static bool py_has_more(int row, Val name) {
    for (uint32_t i = 0; i < g_py_more_n[row]; i++)
        if (g_py_more[row][i] == name) return true;
    return false;
}

void refuse_kw_method(uint32_t attr) {
    static RT_TLS char m[160];
    snprintf(m, sizeof m, "a builtin method called with keywords through a value: %.60s",
             attr && attr < g_nattr ? g_attr_names[attr] : "?");
    refuse(m);
}

void py_has_set(int row, const uint32_t* attrs, uint32_t n) {
    if (row < 0 || row >= NTID) return;
    if (!g_py_has[row]) g_py_has[row] = (uint8_t*)calloc(MAX_ATTR / 8 + 1, 1);
    for (uint32_t i = 0; i < n; i++)
        if (attrs[i] < MAX_ATTR)
            g_py_has[row][attrs[i] >> 3] |= (uint8_t)(1 << (attrs[i] & 7));
}

bool py_may_have(Val o, uint32_t attr) {
    int row;
    if (is_int(o)) row = K_INT;
    else {
        Obj* x = O(o);
        // A name the engine keeps a place for on this object is absent when the
        // place is empty.
        if (attr < MAX_ATTR && g_rows[attr * NTID + x->tid]) return false;
        if (wrapped(o)) return true;        // the wrapper's own, which the engine has not
        if (x->tid >= E_BaseException) row = x->tid;    // an exception, or a class's own
        else switch (x->kind) {
        case K_BIG: row = K_INT; break;
        case K_SET: row = (x->flags & F_FROZEN) ? 38 : K_SET; break;
        case K_CLASS: {
            // What the class has, or what every class has.
            const uint8_t* own = x->aux < NTID ? g_py_has[x->aux] : 0;
            const uint8_t* all = g_py_has[K_CLASS];
            if (!own || !all || attr >= MAX_ATTR) return true;
            return ((own[attr >> 3] | all[attr >> 3]) >> (attr & 7)) & 1;
        }
        case K_ITER: case K_VIEW: case K_WEAK: case K_MEMO: case K_RAW: case K_MODULE:
        case K_PARTIAL: case K_DUMMY:
            return true;            // several Python types in one kind: not known
        default: row = x->kind;
        }
    }
    const uint8_t* bits = g_py_has[row];
    if (!bits) return true;
    return attr < MAX_ATTR && (bits[attr >> 3] >> (attr & 7)) & 1;
}

Val getattr_opt(Val o, uint32_t attr) {
    if (is_int(o)) return builtin_getattr(o, attr);
    Obj* x = O(o);
    uint16_t tid = x->tid;
    if (tid >= TID_USER || (x->kind == K_INST && tid >= E_BaseException)) {
        int16_t off = g_rows[attr * NTID + tid];
        if (off) {
            Val v = *(Val*)((char*)o + off);
            if (v) return v;
            // The args of an exception that the runtime worded are not CPython's.
            if (attr == A_args && x->kind == K_INST && tid < TID_USER) worded();
        }
        const ClassAttr* a = find_class_attr(tid, attr, 0);
        if (a) {
            switch (a->kind) {
            case CA_VALUE: {
                // What was set on the instance itself hides a plain value of the class.
                int16_t xo = g_rows[A___jd_extra__ * NTID + tid];
                if (xo) {
                    Val d = *(Val*)((char*)o + xo);
                    Val own = d ? dict_find(D(d), attr_name(attr)) : 0;
                    if (own) return own;
                }
                Val v = *a->value;
                // A function kept as a class attribute binds like a method.
                if (v && is_kind(v, K_FUNC)) return bound_new(o, v);
                return v;
            }
            case CA_METHOD: return bound_new(o, func_obj(a->fi));
            case CA_STATIC: return func_obj(a->fi);
            case CA_CLASSMETHOD: return bound_new(class_obj(tid), func_obj(a->fi));
            case CA_PROPERTY: return slot_call(a->fi, 0, &o, 1, 0);
            case CA_CACHED: {
                // functools.cached_property: the answer goes where an attribute of
                // that name would be, and is found there from then on.
                if (!off) refuse("a cached property with no place for its answer");
                Val v = slot_call(a->fi, 0, &o, 1, 0);
                barrier(o);
                *(Val*)((char*)o + off) = v;
                return v;
            }
            }
        }
        int16_t xo = g_rows[A___jd_extra__ * NTID + tid];
        if (xo) {
            Val d = *(Val*)((char*)o + xo);
            if (d) {
                Val v = dict_find(D(d), attr_name(attr));
                if (v) return v;
            }
        }
        if (attr == A___class__) return class_obj(tid);
        if (attr == A___dict__) refuse("__dict__ of an instance");
        const ClassInfo* c = g_cls[tid];
        if (attr == A___dataclass_fields__ && (c->cflags & CF_DATACLASS))
            return dc_fields_dict(tid);
        if (c->sm[SM_GETATTR]) {
            Val av[2] = {o, attr_name(attr)};
            return slot_call(c->sm[SM_GETATTR], 0, av, 2, 0);
        }
        if (x->kind == K_INST) {
            if (py_may_have(o, attr)) refuse(NOT_HAD);
            return 0;
        }
        return builtin_getattr(o, attr);
    }
    if (x->kind == K_FUNC) {
        Func* f = (Func*)x;
        if (f->attrs) {
            Val v = dict_find(D(f->attrs), attr_name(attr));
            if (v) return v;
        }
        // Under functools.wraps its name and doc are the wrapped function's.
        if (f->attrs && dict_find(D(f->attrs), attr_name(A___wrapped__)))
            refuse("an attribute of a function under functools.wraps");
        if (f->fi->flags & FI_WRAPPED)
            refuse("an attribute of a function under functools.lru_cache");
        return builtin_getattr(o, attr);
    }
    if (x->kind == K_MODULE) {
        const ModInfo* m = ((ModObj*)x)->mi;
        uint32_t lo = 0, hi = m->n;
        while (lo < hi) {
            uint32_t mid = (lo + hi) / 2;
            if (m->ents[mid].attr < attr) lo = mid + 1; else hi = mid;
        }
        if (lo < m->n && m->ents[lo].attr == attr) {
            const ModEnt* e = &m->ents[lo];
            if (e->kind == ME_FUNC) return fn_val((const FuncInfo*)e->p);
            if (e->kind == ME_CLASS) return class_obj((int)(intptr_t)e->p);
            Val v = *(Val*)e->p;
            if (!v) refuse("a value of a module that the engine was not given");
            return v;
        }
        refuse("a name of a module handed on as a value that the engine does not list");
    }
    if (x->kind == K_CLASS) {
        int ct = (int)x->aux;
        if (attr == A___name__ || attr == A___qualname__) return str_c(g_cls[ct]->name);
        if (attr == A___module__) {
            if (!g_cls[ct]->module)
                refuse("the module of a type the engine does not place");
            return str_c(g_cls[ct]->module);
        }
        if (attr == A___dataclass_fields__ && ct >= TID_USER
            && (g_cls[ct]->cflags & CF_DATACLASS))
            return dc_fields_dict(ct);
        const ClassAttr* a = find_class_attr(ct, attr, 0);
        if (a) {
            if (a->kind == CA_VALUE) return *a->value;
            if (a->kind == CA_CLASSMETHOD) return bound_new(o, func_obj(a->fi));
            if (a->kind == CA_PROPERTY || a->kind == CA_CACHED)
                refuse("a property read off its class");
            return func_obj(a->fi);
        }
        if (attr == A___dict__) refuse("__dict__ of a class");
        return builtin_getattr(o, attr);
    }
    return builtin_getattr(o, attr);
}

// Python words it otherwise for a class ("type object 'A' has ...") and for a
// module: those are raised without the words, and reading them gives up.
static void attr_words(Val o) {
    int k = kind_of(o);
    if (k == K_CLASS || k == K_MODULE)
        raise_msg(E_AttributeError, "a class or a module has no such attribute");
}

void raise_attr(Val o, uint32_t attr) {
    if (py_may_have(o, attr)) refuse(NOT_HAD);
    attr_words(o);
    Buf m;
    m.addz("'"); m.addz(type_name(o)); m.addz("' object has no attribute '");
    m.addz(attr < g_nattr ? g_attr_names[attr] : "?"); m.addz("'");
    Val s = m.done();
    raise(exc_new(E_AttributeError, &s, 1));
}

Val getattr_slow(Val o, uint32_t attr) {
    Val v = getattr_opt(o, attr);
    if (!v) raise_attr(o, attr);
    return v;
}

// hasattr() and getattr() with a default take an AttributeError, whoever raised it (a
// __getattr__ or a property of the program), for "there is none".
Val getattr_soft(Val o, uint32_t attr) {
    try {
        return getattr_opt(o, attr);
    } catch (PyExc& e) {
        if (exc_is(e.v, E_AttributeError)) return 0;
        throw;
    }
}

bool hasattr_(Val o, uint32_t attr) { return getattr_soft(o, attr) != 0; }

Val getattr_dyn(Val o, Val name, Val dflt) {
    uint32_t a = attr_id(name);
    // A name the program never writes: the engine has no table that says who has it.
    if (!a) {
        // A name the program never writes as an attribute. An instance of one of its
        // plain classes has nothing by it: every name its class has in the Python
        // that runs was told at the start (py_more_add), and what an instance is
        // given has a place by a number or stands in its dict of extras.
        Val nm = intern(name);
        if (!is_int(o) && O(o)->kind == K_INST && O(o)->tid >= TID_USER
            && !is_exc_class_tid(O(o)->tid) && !py_has_more(O(o)->tid, nm)
            && g_py_has[O(o)->tid]) {
            uint16_t tid = O(o)->tid;
            int16_t xo = g_rows[A___jd_extra__ * NTID + tid];
            if (xo && *(Val*)((char*)o + xo)) {
                Val own = dict_find(D(*(Val*)((char*)o + xo)), nm);
                if (own) return own;
            }
            const ClassInfo* c = g_cls[tid];
            if (c->sm[SM_GETATTR]) {
                Val av[2] = {o, nm};
                if (!dflt) return slot_call(c->sm[SM_GETATTR], 0, av, 2, 0);
                try {
                    return slot_call(c->sm[SM_GETATTR], 0, av, 2, 0);
                } catch (PyExc& e) {
                    if (exc_is(e.v, E_AttributeError)) return dflt;
                    throw;
                }
            }
            if (dflt) return dflt;
            Buf m;
            m.addz("'"); m.addz(type_name(o)); m.addz("' object has no attribute '");
            m.add(nm); m.addz("'");
            Val s = m.done();
            raise(exc_new(E_AttributeError, &s, 1));
        }
        // A function has what was set on it, and beside that only names that start
        // with two underscores.
        if (!is_int(o) && O(o)->kind == K_FUNC) {
            Func* f = (Func*)o;
            const char* s = cstr(nm);
            if (!(s[0] == '_' && s[1] == '_') && !(f->fi->flags & FI_WRAPPED)
                && !(f->attrs && dict_find(D(f->attrs), attr_name(A___wrapped__)))) {
                Val v = f->attrs ? dict_find(D(f->attrs), nm) : 0;
                if (v) return v;
                if (dflt) return dflt;
                Buf m;
                m.addz("'function' object has no attribute '"); m.add(nm); m.addz("'");
                Val w = m.done();
                raise(exc_new(E_AttributeError, &w, 1));
            }
        }
        static RT_TLS char m[160];
        snprintf(m, sizeof m, "an attribute by a name the program does not write: %.60s",
                 cstr(name));
        refuse(m);
    }
    Val v = dflt ? getattr_soft(o, a) : getattr_opt(o, a);
    if (v) return v;
    if (dflt) return dflt;
    attr_words(o);
    Buf m;
    m.addz("'"); m.addz(type_name(o)); m.addz("' object has no attribute '");
    m.add(name); m.addz("'");
    Val s = m.done();
    raise(exc_new(E_AttributeError, &s, 1));
}

// Where instances of the class have a __dict__ in Python: what no slot is for goes
// to a dict of the instance's own. It hides a plain value the class has under that
// name (getattr_opt, callmkw); a method or a property of that name gives up, since
// the one would be hidden and the other would take the store.
static bool extra_set(Val o, uint32_t attr, Val v) {
    uint16_t tid = O(o)->tid;
    int16_t xo = g_rows[A___jd_extra__ * NTID + tid];
    if (!xo) return false;
    const ClassAttr* ca = find_class_attr(tid, attr, 0);
    if (ca && ca->kind != CA_VALUE) {
        static RT_TLS char m[160];
        snprintf(m, sizeof m,
                 "an attribute set on an instance that its class has too: %s.%s",
                 type_name(o), cstr(attr_name(attr)));
        refuse(m);
    }
    Val* d = (Val*)((char*)o + xo);
    if (!*d) { barrier(o); *d = dict_new(); }
    dict_set(D(*d), attr_name(attr), v);
    return true;
}

void setattr_slow(Val o, uint32_t attr, Val v) {
    if (is_int(o)) raise_msg(E_AttributeError, "an int has no attribute to set");
    Obj* x = O(o);
    uint16_t tid = x->tid;
    if (x->kind == K_CLASS) {
        const ClassAttr* a = find_class_attr((int)x->aux, attr, 0);
        if (a && a->kind == CA_VALUE) { global_store(a->value, v); return; }
        refuse("a class attribute set that the class does not declare");
    }
    if (tid >= TID_USER || (x->kind == K_INST && tid >= E_BaseException)) {
        const ClassInfo* c = g_cls[tid];
        // dataclasses.FrozenInstanceError, which the engine does not have: no code
        // that works gets here.
        if (c->cflags & CF_FROZEN)
            refuse("an assignment to a field of a frozen dataclass");
        if (c->sm[SM_SETATTR]) {
            Val av[3] = {o, attr_name(attr), v};
            slot_call(c->sm[SM_SETATTR], 0, av, 3, 0);
            return;
        }
        int16_t off = g_rows[attr * NTID + tid];
        if (off) {
            if (c->cflags & CF_NAMEDTUPLE)
                raise_msg(E_AttributeError, "can't set attribute");
            barrier(o);
            *(Val*)((char*)o + off) = v;
            return;
        }
        const ClassAttr* a = find_class_attr(tid, attr, 0);
        if (a && a->kind == CA_PROPERTY) refuse("a property with a setter");
        if (extra_set(o, attr, v)) return;
        refuse("an attribute the class has no slot for");
    }
    if (x->kind == K_FUNC) {
        // `of.args = args`: a function holds what is set on it.
        Func* f = (Func*)x;
        if (!f->attrs) { barrier(o); f->attrs = dict_new(); }
        dict_set(D(f->attrs), attr_name(attr), v);
        return;
    }
    refuse("an attribute set on an object of a builtin type");
}

// object.__setattr__(o, name, v): past a frozen dataclass's own refusal.
void setattr_raw(Val o, uint32_t attr, Val v) {
    if (!is_int(o)) {
        int16_t off = g_rows[attr * NTID + O(o)->tid];
        if (off) { barrier(o); *(Val*)((char*)o + off) = v; return; }
        if (O(o)->tid >= TID_USER && extra_set(o, attr, v)) return;
    }
    refuse("object.__setattr__ of an attribute the class has no slot for");
}

void setattr_dyn(Val o, Val name, Val v) {
    uint32_t a = attr_id(name);
    if (!a) refuse("setattr of a name the program never spells");
    setattr(o, a, v);
}

void delattr_(Val o, uint32_t attr) {
    if (!is_int(o) && O(o)->tid >= TID_USER) {
        // dataclasses.FrozenInstanceError, which the engine does not have.
        if (g_cls[O(o)->tid]->cflags & CF_FROZEN)
            refuse("del of a field of a frozen dataclass");
        if (O(o)->kind == K_TUPLE) raise_msg(E_AttributeError, "can't delete attribute");
    }
    if (!is_int(o)) {
        int16_t off = g_rows[attr * NTID + O(o)->tid];
        if (off && *(Val*)((char*)o + off)) {
            barrier(o);
            *(Val*)((char*)o + off) = 0;
            return;
        }
        int16_t xo = g_rows[A___jd_extra__ * NTID + O(o)->tid];
        if (xo && *(Val*)((char*)o + xo)) {
            Val d = *(Val*)((char*)o + xo);
            if (dict_pop(D(d), attr_name(attr))) return;
        }
    }
    raise_attr(o, attr);
}

// ------------------------------------------------------------------ calls

Val invoke(const FuncInfo* fi, Val fobj, const Val* a, int n) {
    void* f = fi->fn;
    typedef Val V;
    if (fi->flags & FI_CLOSURE) {
        V s = fobj;
        switch (n) {
        case 0: return ((V(*)(V))f)(s);
        case 1: return ((V(*)(V, V))f)(s, a[0]);
        case 2: return ((V(*)(V, V, V))f)(s, a[0], a[1]);
        case 3: return ((V(*)(V, V, V, V))f)(s, a[0], a[1], a[2]);
        case 4: return ((V(*)(V, V, V, V, V))f)(s, a[0], a[1], a[2], a[3]);
        case 5: return ((V(*)(V, V, V, V, V, V))f)(s, a[0], a[1], a[2], a[3], a[4]);
        case 6:
            return ((V(*)(V, V, V, V, V, V, V))f)(s, a[0], a[1], a[2], a[3], a[4], a[5]);
        case 7:
            return ((V(*)(V, V, V, V, V, V, V, V))f)(s, a[0], a[1], a[2], a[3], a[4],
                                                     a[5], a[6]);
        case 8:
            return ((V(*)(V, V, V, V, V, V, V, V, V))f)(s, a[0], a[1], a[2], a[3], a[4],
                                                        a[5], a[6], a[7]);
        case 9:
            return ((V(*)(V, V, V, V, V, V, V, V, V, V))f)(s, a[0], a[1], a[2], a[3],
                                                           a[4], a[5], a[6], a[7], a[8]);
        case 10:
            return ((V(*)(V, V, V, V, V, V, V, V, V, V, V))f)(
                s, a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9]);
        case 11:
            return ((V(*)(V, V, V, V, V, V, V, V, V, V, V, V))f)(
                s, a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10]);
        case 12:
            return ((V(*)(V, V, V, V, V, V, V, V, V, V, V, V, V))f)(
                s, a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10],
                a[11]);
        }
        refuse("a call of a nested function with more than 12 parameters");
    }
    switch (n) {
    case 0: return ((V(*)())f)();
    case 1: return ((V(*)(V))f)(a[0]);
    case 2: return ((V(*)(V, V))f)(a[0], a[1]);
    case 3: return ((V(*)(V, V, V))f)(a[0], a[1], a[2]);
    case 4: return ((V(*)(V, V, V, V))f)(a[0], a[1], a[2], a[3]);
    case 5: return ((V(*)(V, V, V, V, V))f)(a[0], a[1], a[2], a[3], a[4]);
    case 6: return ((V(*)(V, V, V, V, V, V))f)(a[0], a[1], a[2], a[3], a[4], a[5]);
    case 7:
        return ((V(*)(V, V, V, V, V, V, V))f)(a[0], a[1], a[2], a[3], a[4], a[5], a[6]);
    case 8:
        return ((V(*)(V, V, V, V, V, V, V, V))f)(a[0], a[1], a[2], a[3], a[4], a[5], a[6],
                                                 a[7]);
    case 9:
        return ((V(*)(V, V, V, V, V, V, V, V, V))f)(a[0], a[1], a[2], a[3], a[4], a[5],
                                                    a[6], a[7], a[8]);
    case 10:
        return ((V(*)(V, V, V, V, V, V, V, V, V, V))f)(a[0], a[1], a[2], a[3], a[4], a[5],
                                                       a[6], a[7], a[8], a[9]);
    case 11:
        return ((V(*)(V, V, V, V, V, V, V, V, V, V, V))f)(
            a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10]);
    case 12:
        return ((V(*)(V, V, V, V, V, V, V, V, V, V, V, V))f)(
            a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10], a[11]);
    case 13:
        return ((V(*)(V, V, V, V, V, V, V, V, V, V, V, V, V))f)(
            a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10], a[11],
            a[12]);
    case 14:
        return ((V(*)(V, V, V, V, V, V, V, V, V, V, V, V, V, V))f)(
            a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10], a[11],
            a[12], a[13]);
    case 15:
        return ((V(*)(V, V, V, V, V, V, V, V, V, V, V, V, V, V, V))f)(
            a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10], a[11],
            a[12], a[13], a[14]);
    case 16:
        return ((V(*)(V, V, V, V, V, V, V, V, V, V, V, V, V, V, V, V))f)(
            a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10], a[11],
            a[12], a[13], a[14], a[15]);
    case 17:
        return ((V(*)(V, V, V, V, V, V, V, V, V, V, V, V, V, V, V, V, V))f)(
            a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10], a[11],
            a[12], a[13], a[14], a[15], a[16]);
    case 18:
        return ((V(*)(V, V, V, V, V, V, V, V, V, V, V, V, V, V, V, V, V, V))f)(
            a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10], a[11],
            a[12], a[13], a[14], a[15], a[16], a[17]);
    case 19:
        return ((V(*)(V, V, V, V, V, V, V, V, V, V, V, V, V, V, V, V, V, V, V))f)(
            a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10], a[11],
            a[12], a[13], a[14], a[15], a[16], a[17], a[18]);
    case 20:
        return ((V(*)(V, V, V, V, V, V, V, V, V, V, V, V, V, V, V, V, V, V, V, V))f)(
            a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10], a[11],
            a[12], a[13], a[14], a[15], a[16], a[17], a[18], a[19]);
    case 21:
        return ((V(*)(V, V, V, V, V, V, V, V, V, V, V, V, V, V, V, V, V, V, V, V, V))f)(
            a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10], a[11],
            a[12], a[13], a[14], a[15], a[16], a[17], a[18], a[19], a[20]);
    case 22:
        return ((V(*)(V, V, V, V, V, V, V, V, V, V, V, V, V, V, V, V, V, V, V, V, V,
                      V))f)(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9],
                            a[10], a[11], a[12], a[13], a[14], a[15], a[16], a[17], a[18],
                            a[19], a[20], a[21]);
    case 23:
        return ((V(*)(V, V, V, V, V, V, V, V, V, V, V, V, V, V, V, V, V, V, V, V, V, V,
                      V))f)(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9],
                            a[10], a[11], a[12], a[13], a[14], a[15], a[16], a[17], a[18],
                            a[19], a[20], a[21], a[22]);
    case 24:
        return ((V(*)(V, V, V, V, V, V, V, V, V, V, V, V, V, V, V, V, V, V, V, V, V, V, V,
                      V))f)(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9],
                            a[10], a[11], a[12], a[13], a[14], a[15], a[16], a[17], a[18],
                            a[19], a[20], a[21], a[22], a[23]);
    }
    refuse("a call of a function with more than 24 parameters");
}

RT_NORETURN static void bad_call(const FuncInfo* fi, const char* what) {
    char m[300];
    snprintf(m, sizeof m, "%s() %s", fi->name, what);
    raise_msg(E_TypeError, m);
}

// Bind the arguments of a call to the parameters of `fi`, as Python does, and call it.
// The last len(kwnames) of argv are the keyword arguments.
Val call_info(const FuncInfo* fi, Val fobj, const Val* argv, int n, Val kwnames) {
    int npos = fi->npos, nk = kwnames ? (int)O(kwnames)->aux : 0, np = n - nk;
    bool va = fi->flags & FI_VARARGS, kw = fi->flags & FI_KWARGS;
    if (!nk && np == npos && !va && !kw && !fi->nkwonly)
        return invoke(fi, fobj, argv, np);
    int total = npos + va + fi->nkwonly + kw;
    Val a[32];
    if (total > 32) refuse("a function with more than 32 parameters");
    for (int i = 0; i < total; i++) a[i] = 0;
    for (int i = 0; i < np && i < npos; i++) a[i] = argv[i];
    if (np > npos) {
        if (!va) bad_call(fi, "takes fewer positional arguments than it was given");
        a[npos] = tuple_of(argv + npos, (uint32_t)(np - npos));
    } else if (va) a[npos] = g_empty_tuple;
    Val extra = 0;
    for (int j = 0; j < nk; j++) {
        Val name = TU(kwnames)->d[j];
        int p = -1, nn = npos + fi->nkwonly;
        for (int i = 0; i < nn; i++) if (fi->names[i] == name) { p = i; break; }
        if (p < 0)
            for (int i = 0; i < nn; i++)
                if (eq(fi->names[i], name)) {
                    p = i;
                    break;
                }
        if (p < 0) {
            if (!kw) bad_call(fi, "got an unexpected keyword argument");
            if (!extra) extra = dict_new();
            dict_set(D(extra), name, argv[np + j]);
            continue;
        }
        int sl = p < npos ? p : p + va;
        if (a[sl]) bad_call(fi, "got multiple values for an argument");
        a[sl] = argv[np + j];
    }
    const Val* dflt = fi->defaults;
    if (fobj && is_kind(fobj, K_FUNC) && ((Func*)fobj)->defaults)
        dflt = TU(((Func*)fobj)->defaults)->d;
    for (int i = 0; i < npos; i++) {
        if (a[i]) continue;
        int di = i - (npos - fi->ndefaults);
        if (di < 0 || !dflt || !dflt[di]) {
            if (fi->flags & FI_OPT0) continue;      // the function fills it in itself
            bad_call(fi, "missing a required positional argument");
        }
        a[i] = dflt[di];
    }
    for (int k = 0; k < fi->nkwonly; k++) {
        int sl = npos + va + k;
        if (a[sl]) continue;
        Val dv = dflt ? dflt[fi->ndefaults + k] : 0;
        if (!dv) {
            if (fi->flags & FI_OPT0) continue;
            bad_call(fi, "missing a required keyword-only argument");
        }
        a[sl] = dv;
    }
    if (kw) a[total - 1] = extra ? extra : dict_new();
    return invoke(fi, fobj, a, total);
}

Val call_builtin_type(int tid, const Val* argv, int n, Val kwnames);     // rt_lib.cpp
Val partial_call(Val p, const Val* argv, int n, Val kwnames);
Val native_call(Val f, const Val* argv, int n, Val kwnames);

Val new_instance(int tid, const Val* argv, int n, Val kwnames) {
    const ClassInfo* c = g_cls[tid];
    if (!c) refuse("a call of an unknown class");
    if (tid < TID_USER && !(c->cflags & CF_EXC))
        return call_builtin_type(tid, argv, n, kwnames);
    Val av[34];
    if (n > 32) refuse("a constructor with more than 32 arguments");
    Val o;
    if (c->sm[SM_NEW]) {
        av[0] = class_obj(tid);
        for (int i = 0; i < n; i++) av[i + 1] = argv[i];
        o = slot_call(c->sm[SM_NEW], 0, av, n + 1, kwnames);
        if (is_int(o) || !issubclass_tid(O(o)->tid, tid)) return o;
        if (!c->sm[SM_INIT]) {
            // The base's own __init__ is all there is: nothing for an object, a str,
            // an int or a tuple, and a dict or a list would take the arguments again.
            if (c->kind == K_DICT || c->kind == K_LIST || c->kind == K_SET)
                refuse("__new__ on a container class without __init__");
            return o;
        }
    } else if (c->kind == K_TUPLE) {
        if (kwnames || n > 1) refuse("a tuple subclass made with several arguments");
        Val src = n ? tuple_from(argv[0]) : g_empty_tuple;
        o = tuple_of(TU(src)->d, O(src)->aux);
        if (O(src)->aux == 0) {
            // The empty tuple is shared, and this one has a class of its own.
            Tuple* t = (Tuple*)alloc(16);
            hdr(&t->h, K_TUPLE, K_TUPLE, 0);
            o = (Val)t;
        }
        O(o)->tid = (uint16_t)tid;
        return o;
    } else {
        o = inst_new(tid);
        if (c->cflags & CF_EXC) {
            int np = n - (kwnames ? (int)O(kwnames)->aux : 0);
            exc_made_check(tid, np);
            // Without an __init__ of the program's, a keyword is a TypeError, or,
            // for a few classes and Pythons, an attribute.
            if (np != n && !c->sm[SM_INIT])
                refuse("an exception made with keywords");
            ((Inst*)o)->s[0] = tuple_of(argv, (uint32_t)np);
        }
    }
    if (c->sm[SM_INIT]) {
        av[0] = o;
        for (int i = 0; i < n; i++) av[i + 1] = argv[i];
        slot_call(c->sm[SM_INIT], 0, av, n + 1, kwnames);
        return o;
    }
    if (c->cflags & CF_EXC) return o;
    if (n == 0) return o;
    switch (c->kind) {
    case K_DICT: {
        int nk = kwnames ? (int)O(kwnames)->aux : 0;
        if (n - nk > 1) raise_msg(E_TypeError, "dict expected at most 1 argument");
        if (n - nk == 1) dict_update(o, argv[0]);
        for (int j = 0; j < nk; j++) dict_set(D(o), TU(kwnames)->d[j], argv[n - nk + j]);
        return o;
    }
    case K_LIST:
        if (n != 1 || kwnames) raise_msg(E_TypeError, "list expected at most 1 argument");
        list_extend(o, argv[0]);
        return o;
    case K_SET:
        if (n != 1 || kwnames) raise_msg(E_TypeError, "set expected at most 1 argument");
        set_update(o, argv[0]);
        return o;
    case K_INTSUB:
        if (n != 1 || kwnames) refuse("an int subclass made with several arguments");
        ((IntSub*)o)->v = unwrap(b_int(argv[0]));
        return o;
    case K_STRSUB:
        if (n != 1 || kwnames) refuse("a str subclass made with several arguments");
        ((StrSub*)o)->v = unwrap(to_str(argv[0]));
        return o;
    }
    raise_msg(E_TypeError, "this class takes no arguments");
}

Val callkw(Val f, const Val* argv, int n, Val kwnames) {
    if (is_int(f)) raise_msg(E_TypeError, "'int' object is not callable");
    Obj* x = O(f);
    switch (x->kind) {
    case K_FUNC: return call_info(((Func*)f)->fi, f, argv, n, kwnames);
    case K_BOUND: {
        Bound* b = (Bound*)f;
        if (is_int(b->func))
            return call_builtin_method(b->self, (uint32_t)as_i(b->func), argv, n,
                                       kwnames);
        Val av[34];
        if (n > 32) refuse("a method call with more than 32 arguments");
        av[0] = b->self;
        for (int i = 0; i < n; i++) av[i + 1] = argv[i];
        if (is_kind(b->func, K_FUNC))
            return call_info(((Func*)b->func)->fi, b->func, av, n + 1, kwnames);
        return callkw(b->func, av, n + 1, kwnames);
    }
    case K_CLASS: return new_instance((int)x->aux, argv, n, kwnames);
    case K_BUILTIN: return native_call(f, argv, n, kwnames);
    case K_PARTIAL: return partial_call(f, argv, n, kwnames);
    case K_MEMO: case K_WEAK: return native_call(f, argv, n, kwnames);
    default: break;
    }
    if (x->tid >= TID_USER) {
        const ClassInfo* c = g_cls[x->tid];
        if (c->sm[SM_CALL]) {
            Val av[34];
            if (n > 32) refuse("a call with more than 32 arguments");
            av[0] = f;
            for (int i = 0; i < n; i++) av[i + 1] = argv[i];
            return slot_call(c->sm[SM_CALL], 0, av, n + 1, kwnames);
        }
    }
    raise_msg(E_TypeError, "object is not callable");
}

Val calln(Val f, const Val* argv, int n) {
    if (RT_LIKELY(is_kind(f, K_FUNC))) return call_info(((Func*)f)->fi, f, argv, n, 0);
    return callkw(f, argv, n, 0);
}
Val call0(Val f) { return calln(f, 0, 0); }
Val call1(Val f, Val a) { return calln(f, &a, 1); }
Val call2(Val f, Val a, Val b) { Val v[2] = {a, b}; return calln(f, v, 2); }
Val call3(Val f, Val a, Val b, Val c) { Val v[3] = {a, b, c}; return calln(f, v, 3); }

// f(*args, **kwargs)
Val call_star(Val f, Val args, Val kwargs) {
    Val t = args ? tuple_from(args) : g_empty_tuple;
    uint32_t n = O(t)->aux, nk = kwargs ? D(kwargs)->used : 0;
    Val few[64];
    Val* av = few;
    if (n + nk > 64) {
        // frozenset().union(*sets_of_a_block): whatever takes any number takes these.
        if ((uint64_t)n + nk > ((uint64_t)1 << 24))
            refuse("a call with millions of arguments");
        av = (Val*)alloc_raw((size_t)(n + nk) * 8);
    }
    cpy(av, TU(t)->d, (size_t)n * 8);
    Val names = 0;
    if (nk) {
        names = tuple_new(nk);
        Dict* d = D(kwargs);
        uint32_t j = 0;
        for (uint32_t i = 0; i < d->n; i++) {
            if (!d->e[i].k) continue;
            TU(names)->d[j] = intern(d->e[i].k);
            av[n + j] = d->e[i].v;
            j++;
        }
    }
    return callkw(f, av, (int)(n + nk), names);
}

// o.attr(args) where nothing is known of `o`.
Val callmkw(Val o, uint32_t attr, const Val* argv, int n, Val kwnames) {
    if (!is_int(o)) {
        Obj* x = O(o);
        uint16_t tid = x->tid;
        if (tid >= TID_USER || (x->kind == K_INST && tid >= E_BaseException)) {
            Val av[34];
            if (n > 32) refuse("a method call with more than 32 arguments");
            const ClassAttr* a = find_class_attr(tid, attr, 0);
            // An instance attribute hides a method of the class only where the class
            // has both, and then the instance's wins.
            int16_t off = g_rows[attr * NTID + tid];
            if (off) {
                Val v = *(Val*)((char*)o + off);
                if (v) return callkw(v, argv, n, kwnames);
            }
            if (a) {
                switch (a->kind) {
                case CA_METHOD:
                    av[0] = o;
                    for (int i = 0; i < n; i++) av[i + 1] = argv[i];
                    return call_info(a->fi, 0, av, n + 1, kwnames);
                case CA_STATIC: return call_info(a->fi, 0, argv, n, kwnames);
                case CA_CLASSMETHOD:
                    av[0] = class_obj(tid);
                    for (int i = 0; i < n; i++) av[i + 1] = argv[i];
                    return call_info(a->fi, 0, av, n + 1, kwnames);
                case CA_PROPERTY:
                    return callkw(call_info(a->fi, 0, &o, 1, 0), argv, n, kwnames);
                case CA_CACHED: return callkw(getattr_slow(o, attr), argv, n, kwnames);
                case CA_VALUE: {
                    int16_t xo = g_rows[A___jd_extra__ * NTID + tid];
                    if (xo && *(Val*)((char*)o + xo)) {
                        Val own = dict_find(D(*(Val*)((char*)o + xo)), attr_name(attr));
                        if (own) return callkw(own, argv, n, kwnames);
                    }
                    Val v = *a->value;
                    if (v && is_kind(v, K_FUNC)) {
                        av[0] = o;
                        for (int i = 0; i < n; i++) av[i + 1] = argv[i];
                        return callkw(v, av, n + 1, kwnames);
                    }
                    return callkw(v, argv, n, kwnames);
                }
                }
            }
            const ClassInfo* c = g_cls[tid];
            int16_t xo = g_rows[A___jd_extra__ * NTID + tid];
            if (xo && *(Val*)((char*)o + xo)) {
                // Something callable that was set on the instance from outside.
                Val v = dict_find(D(*(Val*)((char*)o + xo)), attr_name(attr));
                if (v) return callkw(v, argv, n, kwnames);
            }
            if (c->sm[SM_GETATTR]) return callkw(getattr_slow(o, attr), argv, n, kwnames);
            if (x->kind == K_INST) {
                if ((c->cflags & CF_EXC) && attr == A_with_traceback) return o;
                raise_attr(o, attr);
            }
            return call_builtin_method(o, attr, argv, n, kwnames);
        }
        if (x->kind == K_FUNC || x->kind == K_MODULE) {
            // `of.args(pc)`, `E.field_of(x)`: what the attribute holds is called.
            return callkw(getattr_slow(o, attr), argv, n, kwnames);
        }
        if (x->kind == K_CLASS) {
            int ct = (int)x->aux;
            const ClassAttr* a = find_class_attr(ct, attr, 0);
            if (a) {
                if (a->kind == CA_VALUE) return callkw(*a->value, argv, n, kwnames);
                if (a->kind == CA_CLASSMETHOD) {
                    Val av[34];
                    if (n > 32) refuse("a method call with more than 32 arguments");
                    av[0] = o;
                    for (int i = 0; i < n; i++) av[i + 1] = argv[i];
                    return call_info(a->fi, 0, av, n + 1, kwnames);
                }
                return call_info(a->fi, 0, argv, n, kwnames);
            }
            // A method of a builtin type named off the type: dict.fromkeys, str.join.
            Val cm[34];
            cm[0] = o;
            if (n > 32) refuse("a method call with more than 32 arguments");
            for (int i = 0; i < n; i++) cm[i + 1] = argv[i];
            Val r = call_builtin(-(int)attr, cm, n + 1, kwnames);
            if (r) return r;
            if (n < 1) raise_attr(o, attr);
            if (kwnames && O(kwnames)->aux)
                refuse("a method of a builtin class called with named arguments");
            return type_call(ct, argv[0], attr, argv + 1, n - 1);
        }
    }
    return call_builtin_method(o, attr, argv, n, kwnames);
}

Val callmn(Val o, uint32_t attr, const Val* argv, int n) {
    return callmkw(o, attr, argv, n, 0);
}
Val callm0(Val o, uint32_t attr) { return callmkw(o, attr, 0, 0, 0); }
Val callm1(Val o, uint32_t attr, Val a) { return callmkw(o, attr, &a, 1, 0); }
Val callm2(Val o, uint32_t attr, Val a, Val b) {
    Val v[2] = {a, b};
    return callmkw(o, attr, v, 2, 0);
}
Val callm3(Val o, uint32_t attr, Val a, Val b, Val c) {
    Val v[3] = {a, b, c};
    return callmkw(o, attr, v, 3, 0);
}

// super().attr(args) inside a method of class `cls`, or BUILTIN.attr(self, args) with
// cls 0: the next definition after `cls`, which may be the builtin base's own.
Val super_call(int cls, Val self, uint32_t attr, const Val* argv, int n) {
    int t = cls ? g_cls[cls]->base : 0;
    Val av[34];
    if (n > 32) refuse("a super call with more than 32 arguments");
    if (t) {
        const ClassAttr* a = find_class_attr(t, attr, 0);
        if (a && (a->kind == CA_METHOD)) {
            av[0] = self;
            for (int i = 0; i < n; i++) av[i + 1] = argv[i];
            return call_info(a->fi, 0, av, n + 1, 0);
        }
        if (a) refuse("super() of something that is not a plain method");
    }
    // A number in the word has no header to read.
    if (is_int(self)) return call_builtin_method(self, attr, argv, n, 0);
    Obj* x = O(self);
    const ClassInfo* c = g_cls[x->tid];
    if (attr == A___init__) {
        if (c && (c->cflags & CF_EXC)) {
            barrier(self);
            ((Inst*)self)->s[0] = tuple_of(argv, (uint32_t)n);
            return vNone;
        }
        switch (x->kind) {
        case K_DICT:
            if (n > 1) raise_msg(E_TypeError, "dict expected at most 1 argument");
            if (n) dict_update(self, argv[0]);
            return vNone;
        case K_LIST:
            if (n > 1) raise_msg(E_TypeError, "list expected at most 1 argument");
            L(self)->len = 0;
            if (n) list_extend(self, argv[0]);
            return vNone;
        case K_SET:
            if (x->flags & F_FROZEN) {
                // frozenset has no __init__ of its own: it is object's, which takes
                // what __new__ took and does nothing with it. A class over it that
                // has its own __init__ gets TypeError from Python instead.
                if (n && x->tid >= TID_USER)
                    refuse("__init__ of a class over frozenset with arguments");
                return vNone;
            }
            if (n > 1) raise_msg(E_TypeError, "set expected at most 1 argument");
            set_clear((Set*)self);          // as set.__init__ does: emptied, then filled
            if (n) set_update(self, argv[0]);
            return vNone;
        case K_INST:
            if (n) raise_msg(E_TypeError, "object.__init__() takes exactly one argument");
            return vNone;
        default:
            return vNone;
        }
    }
    if (attr == A___setattr__ && n == 2) {
        uint32_t a = attr_id(argv[0]);
        if (!a) refuse("object.__setattr__ of a name the program never spells");
        void setattr_raw(Val o, uint32_t attr, Val v);
        setattr_raw(self, a, argv[1]);
        return vNone;
    }
    if (x->flags & F_OVR) t_force_base = true;
    return call_builtin_method(self, attr, argv, n, 0);
}

void refuse_kw_recv() {
    refuse("named arguments of a builtin method, for a value of another kind");
}

// Whether `v` is a value of the builtin class `tid`, or of a class of the program
// over it: what a method taken off that class may be called on.
static bool of_builtin(Val v, int tid) {
    int kind = tid;
    if (tid >= TID_USER) kind = g_cls[tid]->kind;
    else if (tid == 38) kind = K_SET;
    if (is_int(v)) return kind == K_INT;
    const Obj* x = O(v);
    switch (kind) {
    case K_INT: return x->kind == K_BIG || x->kind == K_BOOL || x->kind == K_INTSUB;
    case K_STR: return x->kind == K_STR || x->kind == K_STRSUB;
    case K_SET: return x->kind == K_SET && !(x->flags & F_FROZEN) == (tid != 38);
    case K_BOOL: case K_FLOAT: case K_BYTES: case K_TUPLE: case K_LIST: case K_DICT:
    case K_BYTEARRAY: case K_RANGE:
        return x->kind == kind;
    default: return false;      // object, type, an instance of the program's own
    }
}

// BUILTIN.attr(self, args): the builtin's own method, on a value of that builtin.
// A special method called so answers by rules of its own (NotImplemented for a value
// of another type, an object by where it is): only the ones that do what the
// operation does are followed.
Val type_call(int tid, Val self, uint32_t attr, const Val* argv, int n) {
    switch (attr) {
    case A___getitem__: case A___setitem__: case A___delitem__: case A___contains__:
    case A___len__: case A___iter__: case A___init__:
        break;
    default: {
        const char* name = attr < g_nattr ? g_attr_names[attr] : "__";
        if (name[0] == '_' && name[1] == '_')
            refuse("a special method called through a builtin class");
        // The ones that take no value of the class first (codegen.CLASS_METHODS).
        if (!strcmp(name, "fromkeys") || !strcmp(name, "from_bytes")
            || !strcmp(name, "fromhex") || !strcmp(name, "maketrans"))
            refuse("a class method of a builtin class called in a way not followed");
    }
    }
    if (tid < 0 || tid >= NTID || !g_cls[tid] || !of_builtin(self, tid))
        refuse("a method of a builtin class called on a value that is not of it");
    return super_call(0, self, attr, argv, n);
}

// ------------------------------------------------------------------ exceptions

Val exc_new(int tid, const Val* args, int n) {
    Val e = inst_new(tid);
    ((Inst*)e)->s[0] = tuple_of(args, (uint32_t)n);
    return e;
}

// An exception the program makes. Most classes keep their arguments and no more. An
// OSError with two or more reads an errno in them, takes the class that goes with
// it and words itself; the Unicode errors take five of fixed types and word
// themselves too.
void exc_made_check(int tid, int n) {
    if (n >= 2 && issubclass_tid(tid, E_OSError))
        refuse("an OSError made with an errno");
    if (issubclass_tid(tid, E_UnicodeDecodeError)
        || issubclass_tid(tid, E_UnicodeEncodeError))
        refuse("a Unicode error made by the program");
}

Val exc_made(int tid, const Val* args, int n) {
    exc_made_check(tid, n);
    return exc_new(tid, args, n);
}

void worded() { refuse("the message of an exception that the engine worded"); }

Val exc_args(Val exc) {
    if (O(exc)->aux == WORDED || !((Inst*)exc)->s[0]) worded();
    return ((Inst*)exc)->s[0];
}

bool exc_is(Val exc, int tid) { return issubclass_tid(O(exc)->tid, tid); }

bool exc_is_any(Val exc, Val cls) {
    if (is_kind(cls, K_CLASS)) return issubclass_tid(O(exc)->tid, (int)O(cls)->aux);
    if (is_kind(cls, K_TUPLE)) {
        for (uint32_t i = 0; i < O(cls)->aux; i++)
            if (exc_is_any(exc, TU(cls)->d[i])) return true;
        return false;
    }
    raise_msg(E_TypeError, "catching classes that do not inherit from BaseException");
}

void raise_cls(Val x) {
    if (is_kind(x, K_CLASS)) {
        if (!is_exc_class_tid((int)O(x)->aux))
            raise_msg(E_TypeError, "exceptions must derive from BaseException");
        raise(new_instance((int)O(x)->aux, 0, 0, 0));
    }
    if (is_int(x) || !is_exc_class_tid(O(x)->tid))
        raise_msg(E_TypeError, "exceptions must derive from BaseException");
    raise(x);
}

// ------------------------------------------------------------------ user operators

static const int g_cmp_sm[6] = {SM_LT, SM_LE, SM_EQ, SM_NE, SM_GT, SM_GE};
static const int g_cmp_swap[6] = {4, 5, 2, 3, 0, 1};

static Val fields_eq(Val a, Val b) {
    // The __eq__ a dataclass is given is a function in Python, called as any other.
    Frame level, body;
    if (a == b) return vTrue;
    if (is_int(b) || O(a)->tid != O(b)->tid) return vNotImpl;
    const ClassInfo* c = g_cls[O(a)->tid];
    for (uint32_t i = 0; i < c->ncmp; i++) {
        Val x = getattr(a, c->cmp_fields[i]), y = getattr(b, c->cmp_fields[i]);
        if (x == y) {
            // One object in both: equal, but for a NaN, where the Pythons before 3.13
            // (a tuple of the fields) and from it (field by field) do not agree.
            if (is_kind(x, K_FLOAT) && ((Float*)x)->v != ((Float*)x)->v)
                refuse("a NaN in a dataclass compared");
            // From 3.13 the fields are compared one by one with ==, which asks a
            // class with an __eq__ of its own even of one object; before, as two
            // tuples, which look at the identity first.
            if (g_py_version >= 0x030D0000 && !is_int(x) && eq_asks_self(x) && !eq(x, y))
                return vFalse;
            continue;
        }
        if (!eq(x, y)) return vFalse;
    }
    return vTrue;
}

// The answer of whichever side defines the comparison, or 0 if neither does. As
// Python asks: the right side first where its class is a subclass of the left's and
// not the same, then the left, then the right.
Val user_richcmp(Val a, Val b, int op) {
    int first = 0;
    if (!is_int(a) && !is_int(b) && O(a)->tid >= TID_USER && O(b)->tid >= TID_USER
        && O(a)->tid != O(b)->tid && issubclass_tid(O(b)->tid, O(a)->tid))
        first = 1;
    for (int turn = 0; turn < 2; turn++) {
        int side = turn ^ first;
        Val x = side ? b : a, y = side ? a : b;
        int o = side ? g_cmp_swap[op] : op;
        if (is_int(x) || O(x)->tid < TID_USER) continue;
        const ClassInfo* c = g_cls[O(x)->tid];
        const FuncInfo* f = c->sm[g_cmp_sm[o]];
        Val r = vNotImpl;
        if (f) {
            Val av[2] = {x, y};
            r = slot_call(f, 0, av, 2, 0);
        } else if (o == 2 && (c->cflags & CF_EQ_FIELDS)) {
            r = fields_eq(x, y);
        } else if ((o == 2 || o == 3) && (c->cflags & CF_MAPPING)) {
            refuse("== of a Mapping of the program, which compares what the two hold");
        } else if (o == 3 && (c->sm[SM_EQ] || (c->cflags & CF_EQ_FIELDS))) {
            Val av[2] = {x, y};
            r = c->sm[SM_EQ] ? slot_call(c->sm[SM_EQ], 0, av, 2, 0) : fields_eq(x, y);
            if (r != vNotImpl) r = mk_bool(!truthy(r));
        }
        if (r != vNotImpl) return r;
    }
    if (op == 3) return mk_bool(a != b);
    return 0;
}

Val binop_user(Val a, Val b, uint32_t attr, const char* sym) {
    if (!is_int(a) && O(a)->tid >= TID_USER) {
        const FuncInfo* f = find_method(O(a)->tid, attr);
        if (f) {
            Val av[2] = {a, b};
            Val r = slot_call(f, 0, av, 2, 0);
            if (r != vNotImpl) return r;
        }
    }
    char m[80];
    snprintf(m, sizeof m, "unsupported operand types for %s", sym);
    raise_msg(E_TypeError, m);
}

// ------------------------------------------------------------------ subscripts


static RT_INLINE bool ovr(Val self, int sm) {
    if (RT_LIKELY(!(O(self)->flags & F_OVR))) return false;
    if (t_force_base) { t_force_base = false; return false; }
    return g_cls[O(self)->tid]->sm[sm] != 0;
}

int64_t index_of(Val v, int64_t n, const char* what) {
    int64_t i = to_i64(v, "indices must be integers");
    if (i < 0) i += n;
    if (i < 0 || i >= n) {
        char m[80];
        snprintf(m, sizeof m, "%s index out of range", what);
        raise_msg(E_IndexError, m);
    }
    return i;
}

void slice_bounds(Val lo, Val hi, int64_t n, int64_t* a, int64_t* b) {
    int64_t x = 0, y = n;
    if (lo && lo != vNone) {
        if (!is_int(lo) && O(lo)->kind == K_BIG) x = (O(lo)->flags & F_NEG) ? 0 : n;
        else x = to_i64(lo, "slice indices must be integers");
        if (x < 0) { x += n; if (x < 0) x = 0; }
        else if (x > n) x = n;
    }
    if (hi && hi != vNone) {
        if (!is_int(hi) && O(hi)->kind == K_BIG) y = (O(hi)->flags & F_NEG) ? 0 : n;
        else y = to_i64(hi, "slice indices must be integers");
        if (y < 0) { y += n; if (y < 0) y = 0; }
        else if (y > n) y = n;
    }
    *a = x; *b = y;
}

// The indices a slice with a step visits: start, count.
static void step_bounds(Val lo, Val hi, int64_t step, int64_t n, int64_t* start,
                        int64_t* cnt) {
    if (step == 0) raise_msg(E_ValueError, "slice step cannot be zero");
    int64_t a, b;
    if (step > 0) {
        slice_bounds(lo, hi, n, &a, &b);
        *start = a; *cnt = b > a ? (b - a + step - 1) / step : 0;
        return;
    }
    a = n - 1; b = -1;
    if (lo && lo != vNone) {
        a = to_i64(lo, "slice indices must be integers");
        if (a < 0) { a += n; if (a < 0) a = -1; }
        else if (a >= n) a = n - 1;
    }
    if (hi && hi != vNone) {
        b = to_i64(hi, "slice indices must be integers");
        if (b < 0) { b += n; if (b < 0) b = -1; }
        else if (b >= n) b = n - 1;
    }
    *start = a; *cnt = a > b ? (a - b + (-step) - 1) / (-step) : 0;
}

// One bound of slice(lo, hi, step).indices(n), as CPython clamps it.
static int64_t slice_index(Val v, int64_t dflt, int64_t lower, int64_t upper, int64_t n) {
    if (!v || v == vNone) return dflt;
    int64_t i = to_i64(v, "slice indices must be integers");
    if (i < 0) {
        i += n;
        return i < lower ? lower : i;
    }
    return i > upper ? upper : i;
}

// A slice of a range is the range of the items it names: the start and the stop that
// the clamped indices stand for, and the two steps multiplied.
static Val range_slice(Val o, Val lo, Val hi, int64_t step) {
    Range* r = (Range*)o;
    if (step == 0) raise_msg(E_ValueError, "slice step cannot be zero");
    int64_t n = len_slow(o);
    int64_t lower = step > 0 ? 0 : -1, upper = step > 0 ? n : n - 1;
    int64_t a = slice_index(lo, step > 0 ? lower : upper, lower, upper, n);
    int64_t b = slice_index(hi, step > 0 ? upper : lower, lower, upper, n);
    int64_t s1, s2, start, stop, st;
    if (__builtin_mul_overflow(a, r->step, &s1)
        || __builtin_add_overflow(r->start, s1, &start)
        || __builtin_mul_overflow(b, r->step, &s2)
        || __builtin_add_overflow(r->start, s2, &stop)
        || __builtin_mul_overflow(step, r->step, &st) || !fits(start) || !fits(stop)
        || !fits(st))
        refuse("a slice of a range whose numbers do not fit a word");
    return range_new(start, stop, st);
}

Val getslice(Val o, Val lo, Val hi, Val stepv) {
    if (is_int(o)) raise_msg(E_TypeError, "'int' object is not subscriptable");
    if (O(o)->kind == K_STRSUB) o = unwrap(o);
    Obj* x = O(o);
    int64_t step = stepv && stepv != vNone ? to_i64(stepv, "slice step") : 1;
    if (x->kind == K_RANGE && x->tid == K_RANGE) return range_slice(o, lo, hi, step);
    int64_t n = len(o), a, b;
    if (step == 1) {
        slice_bounds(lo, hi, n, &a, &b);
        if (b < a) b = a;
        switch (x->kind) {
        case K_STR: return str_slice(o, a, b);
        case K_LIST: return list_of(L(o)->d + a, (uint32_t)(b - a));
        case K_TUPLE:
            if (a == 0 && b == n && x->tid == K_TUPLE) return o;
            return tuple_of(TU(o)->d + a, (uint32_t)(b - a));
        case K_BYTES: return bytes_new(((Bytes*)o)->d + a, (size_t)(b - a));
        default: break;
        }
    }
    if (x->kind == K_STR || x->kind == K_LIST || x->kind == K_TUPLE
        || x->kind == K_BYTES) {
        int64_t start, cnt;
        step_bounds(lo, hi, step, n, &start, &cnt);
        if (x->kind == K_LIST || x->kind == K_TUPLE) {
            const Val* src = x->kind == K_LIST ? L(o)->d : TU(o)->d;
            Val r =
                x->kind == K_LIST ? list_new((uint32_t)cnt) : tuple_new((uint32_t)cnt);
            Val* dst = x->kind == K_LIST ? L(r)->d : TU(r)->d;
            for (int64_t i = 0; i < cnt; i++) dst[i] = src[start + i * step];
            if (x->kind == K_LIST) L(r)->len = (uint32_t)cnt;
            return r;
        }
        if (x->kind == K_STR) {
            Buf out;
            for (int64_t i = 0; i < cnt; i++)
                out.ch(ch_at(o, (uint32_t)(start + i * step)));
            return out.done();
        }
        Val r = bytes_new(0, (size_t)cnt);
        for (int64_t i = 0; i < cnt; i++)
            ((Bytes*)r)->d[i] = ((Bytes*)o)->d[start + i * step];
        return r;
    }
    return getitem_slow(o, slice_new(lo, hi, stepv));
}

Val lib_getitem(Val o, Val k);          // rt_lib.cpp: the rarer kinds
void lib_setitem(Val o, Val k, Val v);
int64_t lib_len(Val o);
bool lib_contains(Val o, Val item, bool* known);

Val getitem_slow(Val o, Val k) {
    COUNT(getitem_slow);
    if (is_int(o)) raise_msg(E_TypeError, "'int' object is not subscriptable");
    Obj* x = O(o);
    if (ovr(o, SM_GETITEM)) {
        Val av[2] = {o, k};
        return slot_call(g_cls[x->tid]->sm[SM_GETITEM], 0, av, 2, 0);
    }
    switch (x->kind) {
    case K_DICT: {
        Val v = dict_find(D(o), k);
        if (v) return v;
        if (x->tid >= TID_USER && g_cls[x->tid]->sm[SM_MISSING]) {
            Val av[2] = {o, k};
            return slot_call(g_cls[x->tid]->sm[SM_MISSING], 0, av, 2, 0);
        }
        if (x->tid == TID_DEFAULTDICT) return defdict_missing(o, k);
        if (x->tid == TID_COUNTER) return mk_int(0);    // and the key stays absent
        raise_key(k);
    }
    case K_LIST:
        if (is_kind(k, K_SLICE))
            return getslice(o, ((Slice*)k)->a, ((Slice*)k)->b, ((Slice*)k)->c);
        return L(o)->d[index_of(k, L(o)->len, "list")];
    case K_TUPLE:
        if (is_kind(k, K_SLICE))
            return getslice(o, ((Slice*)k)->a, ((Slice*)k)->b, ((Slice*)k)->c);
        return TU(o)->d[index_of(k, x->aux, "tuple")];
    case K_STRSUB:
        return getitem_slow(unwrap(o), k);
    case K_STR: {
        if (is_kind(k, K_SLICE))
            return getslice(o, ((Slice*)k)->a, ((Slice*)k)->b, ((Slice*)k)->c);
        int64_t i = index_of(k, x->aux, "string");
        uint32_t c = ch_at(o, (uint32_t)i);
        return c < 256 ? g_chr[c] : str_wide(&c, 1);
    }
    case K_BYTES:
        if (is_kind(k, K_SLICE))
            return getslice(o, ((Slice*)k)->a, ((Slice*)k)->b, ((Slice*)k)->c);
        return mk_int(((Bytes*)o)->d[index_of(k, x->aux, "index")]);
    case K_RANGE: {
        if (is_kind(k, K_SLICE))
            return getslice(o, ((Slice*)k)->a, ((Slice*)k)->b, ((Slice*)k)->c);
        Range* r = (Range*)o;
        int64_t n = len_slow(o);
        return mk_int(r->start + index_of(k, n, "range object") * r->step);
    }
    case K_INST:
        if (x->tid >= TID_USER && g_cls[x->tid]->sm[SM_GETITEM]) {
            Val av[2] = {o, k};
            return slot_call(g_cls[x->tid]->sm[SM_GETITEM], 0, av, 2, 0);
        }
        raise_msg(E_TypeError, "object is not subscriptable");
    default:
        return lib_getitem(o, k);
    }
}

static void list_set_slice(Val o, Val lo, Val hi, Val v) {
    List* l = L(o);
    int64_t a, b;
    slice_bounds(lo, hi, l->len, &a, &b);
    if (b < a) b = a;
    Val src = v ? (is_kind(v, K_LIST) && v != o ? v : list_from(v)) : 0;
    uint32_t m = src ? L(src)->len : 0;
    int64_t nl = (int64_t)l->len - (b - a) + m;
    if (nl > 0x7fffffff) refuse("a list too long");
    barrier(o);
    while ((int64_t)l->cap < nl) list_grow(l);
    mov(l->d + a + m, l->d + b, (size_t)(l->len - b) * 8);
    if (m) cpy(l->d + a, L(src)->d, (size_t)m * 8);
    l->len = (uint32_t)nl;
}

void setslice(Val o, Val lo, Val hi, Val stepv, Val v) {
    if (stepv && stepv != vNone && to_i64(stepv, "slice step") != 1)
        refuse("assignment to a slice with a step");
    if (is_kind(o, K_LIST) && !ovr(o, SM_SETITEM)) {
        list_set_slice(o, lo, hi, v);
        return;
    }
    setitem_slow(o, slice_new(lo, hi, stepv), v);
}

void delslice(Val o, Val lo, Val hi, Val stepv) {
    if (stepv && stepv != vNone && to_i64(stepv, "slice step") != 1)
        refuse("deletion of a slice with a step");
    if (is_kind(o, K_LIST) && !ovr(o, SM_DELITEM)) {
        list_set_slice(o, lo, hi, 0);
        return;
    }
    delitem(o, slice_new(lo, hi, stepv));
}

void setitem_slow(Val o, Val k, Val v) {
    if (is_int(o))
        raise_msg(E_TypeError, "'int' object does not support item assignment");
    Obj* x = O(o);
    if (ovr(o, SM_SETITEM)) {
        Val av[3] = {o, k, v};
        slot_call(g_cls[x->tid]->sm[SM_SETITEM], 0, av, 3, 0);
        return;
    }
    switch (x->kind) {
    case K_DICT: dict_set(D(o), k, v); return;
    case K_LIST:
        if (is_kind(k, K_SLICE)) {
            Slice* s = (Slice*)k;
            if (s->c != vNone && to_i64(s->c, "slice step") != 1)
                refuse("assignment to a slice with a step");
            list_set_slice(o, s->a, s->b, v);
            return;
        }
        barrier(o);
        L(o)->d[index_of(k, L(o)->len, "list assignment")] = v;
        return;
    case K_INST:
        if (x->tid >= TID_USER && g_cls[x->tid]->sm[SM_SETITEM]) {
            Val av[3] = {o, k, v};
            slot_call(g_cls[x->tid]->sm[SM_SETITEM], 0, av, 3, 0);
            return;
        }
        raise_msg(E_TypeError, "object does not support item assignment");
    default:
        lib_setitem(o, k, v);
    }
}

void delitem(Val o, Val k) {
    if (is_int(o)) raise_msg(E_TypeError, "'int' object does not support item deletion");
    Obj* x = O(o);
    if (ovr(o, SM_DELITEM)) {
        Val av[2] = {o, k};
        slot_call(g_cls[x->tid]->sm[SM_DELITEM], 0, av, 2, 0);
        return;
    }
    switch (x->kind) {
    case K_DICT:
        // A Counter lets a key it does not have be deleted.
        if (!dict_del(D(o), k) && x->tid != TID_COUNTER) raise_key(k);
        return;
    case K_LIST: {
        if (is_kind(k, K_SLICE)) {
            Slice* s = (Slice*)k;
            if (s->c != vNone && to_i64(s->c, "slice step") != 1)
                refuse("deletion of a slice with a step");
            list_set_slice(o, s->a, s->b, 0);
            return;
        }
        List* l = L(o);
        int64_t i = index_of(k, l->len, "list assignment");
        barrier(o);
        mov(l->d + i, l->d + i + 1, (size_t)(l->len - i - 1) * 8);
        l->len--;
        return;
    }
    case K_INST:
        if (x->tid >= TID_USER && g_cls[x->tid]->sm[SM_DELITEM]) {
            Val av[2] = {o, k};
            slot_call(g_cls[x->tid]->sm[SM_DELITEM], 0, av, 2, 0);
            return;
        }
    default: break;
    }
    raise_msg(E_TypeError, "object does not support item deletion");
}

int64_t len_slow(Val o) {
    if (is_int(o)) raise_msg(E_TypeError, "object of type 'int' has no len()");
    Obj* x = O(o);
    if (x->tid >= TID_USER) {
        const ClassInfo* c = g_cls[x->tid];
        if (c->sm[SM_LEN] && !(t_force_base && (t_force_base = false, true))) {
            int64_t n = to_i64(slot_call(c->sm[SM_LEN], 0, &o, 1, 0), "__len__");
            if (n < 0) raise_msg(E_ValueError, "__len__() should return >= 0");
            return n;
        }
    }
    switch (x->kind) {
    case K_STR: case K_TUPLE: case K_BYTES: return x->aux;
    case K_LIST: return L(o)->len;
    case K_DICT: return D(o)->used;
    case K_SET: return SE(o)->used;
    case K_STRSUB: return slen(unwrap(o));
    case K_RANGE: {
        Range* r = (Range*)o;
        if (r->step > 0)
            return r->stop > r->start ? (r->stop - r->start + r->step - 1) / r->step : 0;
        return r->start > r->stop ? (r->start - r->stop - r->step - 1) / (-r->step) : 0;
    }
    case K_VIEW: return D(((View*)o)->d)->used;
    default: return lib_len(o);
    }
}

Val str_find_raw(Val s, Val sub, int64_t lo, int64_t hi, bool reverse);     // rt_str.cpp

static RT_NOINLINE bool tuple_has(Val c, Val item) {
    const Val* d = TU(c)->d;
    uint32_t n = O(c)->aux;
    for (uint32_t i = 0; i < n; i++) if (item_eq(d[i], item)) return true;
    return false;
}

static RT_NOINLINE bool str_has(Val c, Val item) {
    return str_find_raw(c, item, 0, slen(c), false) != mk_int(-1);
}

static bool contains_other(Val c, Val item);

// A tuple and a str are asked from here, before anything is set up for the rest.
bool contains_slow(Val c, Val item) {
#ifndef RT_COUNT
    if (!is_int(c) && !(O(c)->flags & F_OVR)) {
        if (O(c)->kind == K_TUPLE) return tuple_has(c, item);
        if (O(c)->kind == K_STR && is_str(item)) return str_has(c, item);
    }
#endif
    return contains_other(c, item);
}

static RT_NOINLINE bool contains_other(Val c, Val item) {
    if (is_int(c)) raise_msg(E_TypeError, "argument of type 'int' is not iterable");
    Obj* x = O(c);
    if (ovr(c, SM_CONTAINS)) {
        Val av[2] = {c, item};
        return truthy(slot_call(g_cls[x->tid]->sm[SM_CONTAINS], 0, av, 2, 0));
    }
#ifdef RT_COUNT
    {
        bool perm = x->flags & F_PERM, str = is_str(item);
        switch (x->kind) {
        case K_DICT:
            if (perm) { COUNT(in_dict_const); COUNT_N(in_dict_const_str, str); }
            else { COUNT(in_dict_made); COUNT_N(in_dict_made_str, str); }
            break;
        case K_SET:
            if (perm) { COUNT(in_set_const); COUNT_N(in_set_const_str, str); }
            else { COUNT(in_set_made); COUNT_N(in_set_made_str, str); }
            break;
        case K_STR: COUNT(in_str); break;
        case K_LIST: COUNT(in_list); COUNT_N(in_list_items, L(c)->len); break;
        case K_TUPLE:
            if (perm) {
                COUNT(in_tuple_const); COUNT_N(in_tuple_const_items, x->aux);
                COUNT_N(in_tuple_const_str, str);
                for (uint32_t i = 0; i < x->aux; i++) {
                    if (TU(c)->d[i] == item) { COUNT(in_tuple_const_hit); break; }
                    COUNT(in_tuple_const_eq);
                }
            } else { COUNT(in_tuple_made); COUNT_N(in_tuple_made_items, x->aux); }
            break;
        default: COUNT(in_other);
        }
    }
#endif
    switch (x->kind) {
    case K_DICT: return dict_find(D(c), item) != 0;
    case K_SET: return set_has(SE(c), item);
    case K_STRSUB: return contains(unwrap(c), item);
    case K_STR: {
        Val it = is_str(item) ? item : unwrap(item);
        if (!is_str(it))
            raise_msg(E_TypeError, "'in <string>' requires string as left operand");
        return str_find_raw(c, it, 0, slen(c), false) != mk_int(-1);
    }
    case K_LIST: {
        List* l = L(c);
        for (uint32_t i = 0; i < l->len; i++)
            if (item_eq(l->d[i], item)) return true;
        return false;
    }
    case K_TUPLE: {
        Val* d = TU(c)->d;
        for (uint32_t i = 0; i < x->aux; i++)
            if (item_eq(d[i], item)) return true;
        return false;
    }
    case K_BYTES: {
        // A byte by its number, or a run of bytes anywhere inside.
        const uint8_t* h = ((Bytes*)c)->d;
        uint32_t hn = x->aux;
        if (is_int(item) || O(item)->kind == K_BOOL) {
            int64_t v = to_i64(item, "");
            if (v < 0 || v >= 256)
                raise_msg(E_ValueError, "byte must be in range(0, 256)");
            return hn && memchr(h, (int)v, hn) != 0;
        }
        if (O(item)->kind != K_BYTES)
            refuse("in bytes, of something that is neither a small int nor bytes");
        const uint8_t* nd = ((Bytes*)item)->d;
        uint32_t nn = O(item)->aux;
        if (nn > hn) return false;
        for (uint32_t i = 0; i + nn <= hn; i++)
            if (memcmp(h + i, nd, nn) == 0) return true;
        return false;
    }
    case K_RANGE: {
        if (!is_intlike(item)) return false;
        Range* r = (Range*)c;
        int64_t v = to_i64(item, "");
        if (r->step > 0 ? (v < r->start || v >= r->stop) : (v > r->start || v <= r->stop))
            return false;
        return (v - r->start) % r->step == 0;
    }
    case K_VIEW: {
        View* w = (View*)c;
        Dict* d = D(w->d);
        if (x->aux == 0) return dict_find_ix(d, item, hash(item)) >= 0;
        if (x->aux == 2) {
            if (!is_kind(item, K_TUPLE) || O(item)->aux != 2) return false;
            Val v = dict_find(d, TU(item)->d[0]);
            return v && (v == TU(item)->d[1] || eq(v, TU(item)->d[1]));
        }
        for (uint32_t i = 0; i < d->n; i++)
            if (d->e[i].k && (d->e[i].v == item || eq(d->e[i].v, item))) return true;
        return false;
    }
    case K_INST:
        if (x->tid >= TID_USER && g_cls[x->tid]->sm[SM_CONTAINS]) {
            Val av[2] = {c, item};
            return truthy(slot_call(g_cls[x->tid]->sm[SM_CONTAINS], 0, av, 2, 0));
        }
        break;
    default: {
        bool known = false;
        bool r = lib_contains(c, item, &known);
        if (known) return r;
    }
    }
    Iter it;
    iter_init(&it, c);
    Val v;
    while ((v = iter_next(&it))) if (v == item || eq(v, item)) return true;
    return false;
}

Val view_new(Val d, int mode) {
    View* v = (View*)alloc(sizeof(View));
    hdr(&v->h, K_VIEW, K_VIEW, (uint32_t)mode);
    v->d = d;
    return (Val)v;
}

Val view_as_set(Val v) {
    View* w = (View*)v;
    Val s = set_new(false);
    Iter it;
    iter_init(&it, v);
    Val k;
    while ((k = iter_next(&it))) set_add(s, k);
    (void)w;
    return s;
}

// ------------------------------------------------------------------ iteration

bool lib_iter_init(Iter* it, Val o);        // rt_lib.cpp: the rarer kinds
Val lib_iter_next(Iter* it);

void iter_init(Iter* it, Val o) {
    it->o = o; it->i = 0; it->n = 0; it->step = 1; it->ver = 0; it->aux = 0;
    if (is_int(o)) raise_msg(E_TypeError, "'int' object is not iterable");
    Obj* x = O(o);
    if (RT_UNLIKELY(x->flags & F_OVR) && g_cls[x->tid]->sm[SM_ITER]) goto user;
    switch (x->kind) {
    case K_LIST: it->kind = IT_LIST; return;
    case K_TUPLE: it->kind = IT_TUPLE; it->n = x->aux; return;
    case K_STR: it->kind = IT_STR; it->n = x->aux; return;
    case K_STRSUB: it->o = unwrap(o); it->kind = IT_STR; it->n = slen(it->o); return;
    case K_RANGE: {
        Range* r = (Range*)o;
        it->kind = IT_RANGE; it->i = r->start; it->n = r->stop; it->step = r->step;
        return;
    }
    case K_DICT: it->kind = IT_DICT_KEYS; it->ver = D(o)->ver; it->n = D(o)->used; return;
    case K_SET: it->kind = IT_SET; it->ver = SE(o)->ver; it->n = SE(o)->used; return;
    case K_BYTES: it->kind = IT_BYTES; it->n = x->aux; return;
    case K_GEN: it->kind = IT_GEN; return;
    case K_ITER: it->kind = IT_OBJ; return;
    case K_VIEW: {
        Val d = ((View*)o)->d;
        it->o = d; it->ver = D(d)->ver; it->n = D(d)->used;
        it->kind = x->aux == 0   ? IT_DICT_KEYS
                   : x->aux == 1 ? IT_DICT_VALUES
                                 : IT_DICT_ITEMS;
        return;
    }
    case K_INST: break;
    default:
        if (lib_iter_init(it, o)) return;
    }
user:
    if (x->tid >= TID_USER) {
        const ClassInfo* c = g_cls[x->tid];
        if (c->sm[SM_ITER]) {
            Val r = slot_call(c->sm[SM_ITER], 0, &o, 1, 0);
            if (r == o) {
                if (!c->sm[SM_NEXT])
                    raise_msg(E_TypeError, "iter() returned a non-iterator");
                it->kind = IT_OTHER; it->o = o;
                return;
            }
            iter_init(it, r);
            return;
        }
        if (c->sm[SM_NEXT]) { it->kind = IT_OTHER; return; }
        if (c->sm[SM_GETITEM]) refuse("iteration through __getitem__");
    }
    raise_msg(E_TypeError, "object is not iterable");
}

void iter_init_items(Iter* it, Val o) {
    if (is_plain(o, K_DICT)) {
        it->o = o; it->i = 0; it->step = 1; it->aux = 0;
        it->kind = IT_DICT_ITEMS; it->ver = D(o)->ver; it->n = D(o)->used;
        return;
    }
    iter_init(it, m_items(o));
}

RT_NORETURN static void changed(Iter* it, const char* what, uint32_t used) {
    if ((int64_t)used != it->n) {
        char m[80];
        snprintf(m, sizeof m, "%s changed size during iteration", what);
        raise_msg(E_RuntimeError, m);
    }
    // The same size with other keys: CPython goes on over whatever its table holds,
    // which is not ours to copy.
    refuse("a dict or set was changed while it was walked");
}

// The next member of a set, the next key or value of a dict: two that call nothing
// and so keep nothing, since most loops that come here are over those.
static RT_NOINLINE Val iter_next_set(Iter* it) {
    Set* s = SE(it->o);
    if (RT_UNLIKELY(s->ver != it->ver)) changed(it, "Set", s->used);
    const SEnt* t = s->t;
    uint64_t i = (uint64_t)it->i, mask = s->mask;
    while (i <= mask) {
        Val k = t[i++].k;
        if (k && k != (Val)&o_dummy) { it->i = (int64_t)i; return k; }
    }
    it->i = (int64_t)i;
    return 0;
}

static RT_NOINLINE Val iter_next_dict(Iter* it) {
    Dict* d = D(it->o);
    if (RT_UNLIKELY(d->ver != it->ver)) changed(it, "dictionary", d->used);
    const DEnt* e = d->e;
    uint64_t i = (uint64_t)it->i, n = d->n;
    bool keys = it->kind == IT_DICT_KEYS;
    while (i < n) {
        const DEnt* x = &e[i++];
        if (x->k) { it->i = (int64_t)i; return keys ? x->k : x->v; }
    }
    it->i = (int64_t)i;
    return 0;
}

static Val iter_next_other(Iter* it);

Val iter_next_slow(Iter* it) {
    if (it->kind == IT_SET) return iter_next_set(it);
    if (it->kind == IT_DICT_KEYS || it->kind == IT_DICT_VALUES) return iter_next_dict(it);
    return iter_next_other(it);
}

static Val iter_next_other(Iter* it) {
    switch (it->kind) {
    case IT_LIST: case IT_DONE: return 0;
    case IT_TUPLE: case IT_RANGE: return 0;
    case IT_STR:
        if (it->i < it->n) {
            uint32_t c = ch_at(it->o, (uint32_t)it->i++);
            return c < 256 ? g_chr[c] : str_wide(&c, 1);
        }
        return 0;
    case IT_DICT_KEYS: case IT_DICT_VALUES: case IT_DICT_ITEMS: {
        Dict* d = D(it->o);
        if (d->ver != it->ver) changed(it, "dictionary", d->used);
        while ((uint64_t)it->i < d->n) {
            DEnt* e = &d->e[it->i++];
            if (!e->k) continue;
            if (it->kind == IT_DICT_KEYS) return e->k;
            if (it->kind == IT_DICT_VALUES) return e->v;
            return tuple2(e->k, e->v);
        }
        return 0;
    }
    case IT_SET: {
        Set* s = SE(it->o);
        if (s->ver != it->ver) changed(it, "Set", s->used);
        while ((uint64_t)it->i <= s->mask) {
            SEnt* e = &s->t[it->i++];
            if (e->k && e->k != (Val)&o_dummy) return e->k;
        }
        return 0;
    }
    case IT_BYTES:
        if (it->i < it->n) return mk_int(((Bytes*)it->o)->d[it->i++]);
        return 0;
    case IT_GEN: return gen_next(it->o);
    case IT_OBJ: {
        IterObj* io = (IterObj*)it->o;
        return io->fn ? io->fn(io) : iter_next(&io->it);
    }
    case IT_OTHER: {
        // An object of the program with __next__: StopIteration ends it.
        const ClassInfo* c = g_cls[O(it->o)->tid];
        int depth = T.depth;
        try {
            return slot_call(c->sm[SM_NEXT], 0, &it->o, 1, 0);
        } catch (PyExc& e) {
            T.depth = depth;
            if (exc_is(e.v, E_StopIteration)) return 0;
            throw;
        }
    }
    default: return lib_iter_next(it);
    }
}

bool iter_next2_slow(Iter* it, Val* a, Val* b) {
    if (it->kind == IT_DICT_ITEMS) {
        Dict* d = D(it->o);
        if (d->ver != it->ver) changed(it, "dictionary", d->used);
        while ((uint64_t)it->i < d->n) {
            DEnt* e = &d->e[it->i++];
            if (e->k) { *a = e->k; *b = e->v; return true; }
        }
        return false;
    }
    Val v = iter_next(it);
    if (!v) return false;
    Val out[2];
    unpack(v, out, 2);
    *a = out[0]; *b = out[1];
    return true;
}

Val iter_wrap(const Iter& it) {
    IterObj* io = (IterObj*)alloc(sizeof(IterObj));
    hdr(&io->h, K_ITER, K_ITER, 0);
    io->it = it; io->fn = 0; io->a = io->b = io->c = 0; io->x = 0;
    return (Val)io;
}

Val iter_obj(Val o) {
    if (!is_int(o) && (O(o)->kind == K_ITER || O(o)->kind == K_GEN)) return o;
    Iter it;
    iter_init(&it, o);
    if (it.kind == IT_OTHER) return o;      // its own iterator
    return iter_wrap(it);
}

Val next_(Val itv, Val dflt) {
    if (is_int(itv)) raise_msg(E_TypeError, "'int' object is not an iterator");
    Val v;
    if (O(itv)->kind == K_ITER) {
        IterObj* io = (IterObj*)itv;
        v = io->fn ? io->fn(io) : iter_next(&io->it);
    } else if (O(itv)->kind == K_GEN) {
        v = gen_next(itv);
    } else if (O(itv)->tid >= TID_USER && g_cls[O(itv)->tid]->sm[SM_NEXT]) {
        if (!dflt) return slot_call(g_cls[O(itv)->tid]->sm[SM_NEXT], 0, &itv, 1, 0);
        Iter it;
        it.o = itv; it.kind = IT_OTHER;
        v = iter_next_slow(&it);
    } else {
        raise_msg(E_TypeError, "object is not an iterator");
    }
    if (v) return v;
    if (dflt) return dflt;
    raise_stop(O(itv)->kind == K_GEN ? gen_result(itv) : 0);
}

void unpack_slow(Val o, Val* out, int n) {
    if (!is_int(o)) {
        Obj* x = O(o);
        if (x->kind == K_TUPLE && (int)x->aux == n) {
            for (int i = 0; i < n; i++) out[i] = TU(o)->d[i];
            return;
        }
        if (x->kind == K_LIST && (int)L(o)->len == n && !(x->flags & F_OVR)) {
            for (int i = 0; i < n; i++) out[i] = L(o)->d[i];
            return;
        }
    }
    Iter it;
    iter_init(&it, o);
    for (int i = 0; i < n; i++) {
        Val v = iter_next(&it);
        if (!v) {
            char m[80];
            snprintf(m, sizeof m, "not enough values to unpack (expected %d, got %d)", n,
                     i);
            raise_msg(E_ValueError, m);
        }
        out[i] = v;
    }
    if (iter_next(&it)) {
        char m[80];
        snprintf(m, sizeof m, "too many values to unpack (expected %d)", n);
        raise_msg(E_ValueError, m);
    }
}

// a, *b, c = o: out[before] gets the list of what is between.
void unpack_star(Val o, Val* out, int before, int after) {
    Val l = list_from(o);
    int64_t n = L(l)->len;
    if (n < before + after) {
        char m[100];
        snprintf(m, sizeof m,
                 "not enough values to unpack (expected at least %d, got %d)",
                 before + after, (int)n);
        raise_msg(E_ValueError, m);
    }
    for (int i = 0; i < before; i++) out[i] = L(l)->d[i];
    out[before] = list_of(L(l)->d + before, (uint32_t)(n - before - after));
    for (int i = 0; i < after; i++) out[before + 1 + i] = L(l)->d[n - after + i];
}

Val list_from(Val it) {
    if (!is_int(it)) {
        Obj* x = O(it);
        if (x->kind == K_LIST && !(x->flags & F_OVR))
            return list_of(L(it)->d, L(it)->len);
        if (x->kind == K_TUPLE) return list_of(TU(it)->d, x->aux);
    }
    Val l = list_new(8);
    Iter iter;
    iter_init(&iter, it);
    Val v;
    while ((v = iter_next(&iter))) list_push(l, v);
    return l;
}

Val tuple_from(Val it) {
    if (!is_int(it)) {
        Obj* x = O(it);
        if (x->kind == K_TUPLE && x->tid == K_TUPLE) return it;
        if (x->kind == K_TUPLE) return tuple_of(TU(it)->d, x->aux);
        if (x->kind == K_LIST && !(x->flags & F_OVR))
            return tuple_of(L(it)->d, L(it)->len);
    }
    Val l = list_from(it);
    return tuple_of(L(l)->d, L(l)->len);
}

Val list_concat(Val a, Val b) {
    uint32_t na = L(a)->len, nb = L(b)->len;
    Val r = list_new(na + nb);
    if (na) cpy(L(r)->d, L(a)->d, (size_t)na * 8);
    if (nb) cpy(L(r)->d + na, L(b)->d, (size_t)nb * 8);
    L(r)->len = na + nb;
    return r;
}

void list_extend(Val lv, Val it) {
    List* l = L(lv);
    barrier(lv);
    if (!is_int(it) && (O(it)->kind == K_LIST || O(it)->kind == K_TUPLE)
        && !(O(it)->flags & F_OVR)) {
        const Val* src = O(it)->kind == K_LIST ? L(it)->d : TU(it)->d;
        uint32_t m = O(it)->kind == K_LIST ? L(it)->len : O(it)->aux;
        while (l->cap < l->len + m) list_grow(l);
        if (m) mov(l->d + l->len, O(it)->kind == K_LIST ? L(it)->d : src, (size_t)m * 8);
        l->len += m;
        return;
    }
    Iter iter;
    iter_init(&iter, it);
    Val v;
    while ((v = iter_next(&iter))) {
        if (l->len == l->cap) list_grow(l);
        l->d[l->len++] = v;
    }
}

Val list_pop_at(Val lv, int64_t i) {
    List* l = L(lv);
    barrier(lv);
    Val v = l->d[i];
    mov(l->d + i, l->d + i + 1, (size_t)(l->len - i - 1) * 8);
    l->len--;
    return v;
}

// ------------------------------------------------------------------ the write barrier
//
// A lasting object that is written during a lift may come to hold an object of the
// lift's arena. It is listed, and `evacuate` moves what it holds before the arena goes.

static Obj** g_rem = 0;
static uint32_t g_nrem = 0, g_caprem = 0;
static Val** g_gst = 0;
static uint32_t g_ngst = 0, g_capgst = 0;

void barrier_slow(Obj* o) {
    if (T.perm || (o->flags & F_REM)) return;
    o->flags |= F_REM;
    if (g_nrem == g_caprem) {
        g_caprem = g_caprem ? g_caprem * 2 : 256;
        g_rem = (Obj**)realloc(g_rem, (size_t)g_caprem * sizeof(Obj*));
    }
    g_rem[g_nrem++] = o;
}

void global_store(Val* g, Val v) {
    *g = v;
    if (T.perm) return;
    if (g_ngst == g_capgst) {
        g_capgst = g_capgst ? g_capgst * 2 : 64;
        g_gst = (Val**)realloc(g_gst, (size_t)g_capgst * sizeof(Val*));
    }
    g_gst[g_ngst++] = g;
}

void rem_lists(Obj*** rem, uint32_t* nrem, Val*** gst, uint32_t* ngst) {
    *rem = g_rem; *nrem = g_nrem; *gst = g_gst; *ngst = g_ngst;
}

void rem_clear() { g_nrem = 0; g_ngst = 0; }

}  // namespace rt
