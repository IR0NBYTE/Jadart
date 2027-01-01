// The runtime under the code `translate.py` generates from Jadart's own Python source.
//
// A value is one 64-bit word: a small int inline (bit 0 set, 63 bits of value), or a
// pointer to a heap object whose first word is its header. Nothing here is CPython's:
// no reference counts, no object dicts, no interpreter. What the generated code cannot
// do exactly as CPython would, it refuses (`refuse`), and the caller lifts that
// function in Python.
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <coroutine>

#define RT_LIKELY(x) __builtin_expect(!!(x), 1)
#define RT_UNLIKELY(x) __builtin_expect(!!(x), 0)
#define RT_INLINE inline __attribute__((always_inline))
#define RT_COLD __attribute__((cold, noinline))
#define RT_NOINLINE __attribute__((noinline))
#define RT_NORETURN __attribute__((noreturn))

namespace rt {

typedef uint64_t Val;

// ---------------------------------------------------------------- object headers

enum Kind : uint8_t {
    K_INT = 0,          // not a heap kind: what kind_of answers for a small int
    K_NONE, K_BOOL, K_BIG, K_FLOAT, K_STR, K_BYTES, K_TUPLE, K_LIST, K_DICT, K_SET,
    K_INST, K_FUNC, K_BOUND, K_CLASS, K_CELL, K_RANGE, K_SLICE, K_REGEX, K_MATCH, K_GEN,
    K_BUILTIN, K_NOTIMPL, K_ELLIPSIS, K_BYTEARRAY, K_DEQUE, K_PARTIAL, K_RAW, K_ITER,
    K_INTSUB, K_STRSUB, K_MODULE, K_VIEW, K_STRUCT, K_ARRAY, K_MEMO, K_WEAK, K_DUMMY,
    K_COUNT
};

enum : uint8_t {
    F_PERM = 1,         // outlives a lift: never in the arena that a lift drops
    F_REM = 2,          // in the list of lasting objects written during this lift
    F_INTERNED = 4,     // str: the one copy of its text in the intern table
    F_OVR = 8,          // an instance of a class that overrides a container hook
    F_WIDE = 16,        // str: four bytes a character (some character is above 255)
    F_SELFEQ = 16,      // instance: its class has an __eq__ of its own, which is asked
                        // even of an object and itself
    F_FROZEN = 32,      // set: a frozenset
    F_ID = 32,          // str, tuple: one object of Python's and this one object
                        // here, so that `is` and id() answer here what they answer
                        // there
    F_NEG = 64,         // big int: negative
    F_FID = 64,         // frozenset: as F_ID
    F_FWD = 128,        // moved to the lasting space: the second word says where
};

struct Obj {
    uint16_t tid;       // the exact type: a Kind for a builtin, a class id above TID_USER
    uint8_t kind;       // how it is laid out
    uint8_t flags;
    uint32_t aux;       // per kind: a length mostly
};

const int TID_USER = 72;        // class ids start here
const int NTID = 512;           // and end here

struct Str { Obj h; uint64_t hash; char d[8]; };            // aux = length in characters
struct Bytes { Obj h; uint64_t hash; uint8_t d[8]; };       // aux = length
struct Tuple { Obj h; Val d[1]; };                          // aux = length
struct Raw { Obj h; uint64_t d[1]; };                       // aux = payload words
struct List { Obj h; uint32_t len, cap; Val* d; };
struct DEnt { Val k, v; };
struct Dict {
    Obj h;
    uint32_t used;      // live entries
    uint32_t n;         // entries written, the deleted among them
    uint32_t cap;       // room for entries
    uint32_t mask;      // index slots - 1, or 0 where the dict is small and is scanned
    DEnt* e;
    uint32_t* hs;       // the low 32 bits of each entry's hash
    int32_t* idx;
    uint32_t ver;       // counts changes of the key set, for iterators
    uint32_t wm;        // entries below this were scanned by the last evacuation
};
struct SEnt { Val k; int64_t h; };
struct Set {
    Obj h;
    uint32_t fill, used;
    uint64_t mask;
    SEnt* t;
    int64_t fhash;      // a frozenset's hash once asked, else -1
    uint32_t ver;
    uint32_t finger;
    SEnt small[8];
};
struct Inst { Obj h; Val s[1]; };
struct Float { Obj h; double v; };
struct Big { Obj h; uint32_t d[2]; };                       // aux = limbs, least first
struct Cell { Obj h; Val v; };
struct Range { Obj h; int64_t start, stop, step; };
struct Slice { Obj h; Val a, b, c; };
struct FuncInfo;
// aux = cells; attrs: a dict of what was set on it (`of.args = ...`), or 0
struct Func { Obj h; const FuncInfo* fi; Val defaults; Val attrs; Val c[1]; };
struct Bound { Obj h; Val self; Val func; };        // func: a Func, or a builtin's id
struct Class { Obj h; };                            // aux = the class's tid
struct IntSub { Obj h; Val v; Val s[1]; };          // an instance of a subclass of int
struct StrSub { Obj h; Val v; Val s[1]; };          // an instance of a subclass of str

// ---------------------------------------------------------------- static program data

enum : uint8_t {
    FI_VARARGS = 1,
    FI_KWARGS = 2,
    FI_CLOSURE = 4,
    FI_GEN = 8,
    FI_METHOD = 16,
    FI_OPT0 = 32,  // a parameter not given and with no default is passed as 0
    // Under functools.lru_cache: to Python the value is no function but
    // the cache's wrapper, of another type and with other attributes.
    FI_WRAPPED = 64
};

struct FuncInfo {
    const char* name;
    void* fn;               // Val fn([Func*,] positional..., [tuple,] kwonly..., [dict])
    uint16_t npos;
    uint16_t nkwonly;
    uint16_t ndefaults;     // of the last positional parameters
    uint8_t flags;
    uint16_t cls;           // a method: the class whose instances it takes first
    const char* const* cnames;  // npos + nkwonly parameter names
    Val* names;             // the same, interned at start
    // ndefaults positional, then nkwonly (0: required); module level
    const Val* defaults;
    Val obj;                // the lasting function object, for a function with no cells
};

enum : uint8_t { CA_METHOD = 1, CA_STATIC, CA_PROPERTY, CA_VALUE, CA_CLASSMETHOD,
                 CA_CACHED };       // functools.cached_property: worked out once
struct ClassAttr { uint32_t attr; uint8_t kind; const FuncInfo* fi; Val* value; };
// off: bytes from the object's header; below zero for a tuple subclass, whose
// attributes stand ahead of it.
struct SlotDesc { uint32_t attr; int16_t off; };

// A module handed on as a value (`helper(ops, E)`): what its names stand for.
enum : uint8_t { ME_FUNC = 1, ME_CLASS, ME_VAR };
struct ModEnt { uint32_t attr; uint8_t kind; void* p; };
struct ModInfo { const char* name; const ModEnt* ents; uint32_t n; Val obj; };
Val module_obj(ModInfo* m);

enum { SM_INIT, SM_NEW, SM_GETITEM, SM_SETITEM, SM_DELITEM, SM_MISSING, SM_CONTAINS,
       SM_EQ, SM_HASH, SM_LEN, SM_ITER, SM_NEXT, SM_BOOL, SM_REPR, SM_STR, SM_CALL,
       SM_LT, SM_LE, SM_GT, SM_GE, SM_ENTER, SM_EXIT, SM_GETATTR, SM_SETATTR, SM_NE,
       SM_POST_INIT, SM_COUNT };

// What the translator found a class to be given when Python makes it (translate.py,
// Cls.given): these stand before a method a base wrote by hand.
enum : uint16_t { CF_FROZEN = 1, CF_EXC = 2, CF_DATACLASS = 4, CF_NAMEDTUPLE = 8,
                  CF_HASH_NONE = 16,        // __hash__ is None: not hashable
                  CF_EQ_FIELDS = 32,        // the __eq__ dataclasses writes
                  CF_MAPPING = 64,          // the __eq__ of collections.abc.Mapping
                  // a dataclass with a ClassVar: __dataclass_fields__ lists more than
                  // its fields
                  CF_PSEUDO = 128,
                  CF_HASH_FIELDS = 256,     // the __hash__ dataclasses writes
                  CF_REPR_FIELDS = 512 };   // the __repr__ dataclasses writes

struct ClassInfo {
    const char* name;
    uint16_t tid, base;         // base: a class id, or 0 for object
    uint8_t kind;               // K_INST, or the builtin kind it subclasses
    uint16_t cflags;
    uint16_t nslots;
    uint32_t size;              // bytes of an instance (0: variable, by kind)
    const SlotDesc* slots; uint32_t nslot_descs;
    const ClassAttr* attrs; uint32_t nattrs;
    const uint32_t* fields; uint32_t nfields;       // dataclass / NamedTuple field attrs
    const uint32_t* cmp_fields; uint32_t ncmp;      // the fields __eq__ and __hash__ read
    const uint32_t* repr_fields; uint32_t nrepr;    // the fields __repr__ shows
    const char* module;
    const FuncInfo* sm[SM_COUNT];                   // filled at start, through the bases
    Val obj;                                        // the class object
    uint8_t ovr;                                    // instances carry F_OVR
};

extern const ClassInfo* g_cls[NTID];
extern int16_t g_rows[];            // [attribute][tid] -> byte offset of the slot, or 0
extern uint32_t g_nattr;
extern const char* const* g_attr_names;
extern Val* g_attr_strs;            // the interned str of each attribute name

// ---------------------------------------------------------------- singletons

extern Obj o_none, o_true, o_false, o_notimpl, o_ellipsis, o_dummy;
extern Val g_chr[256];              // the one-character strings below 256
extern Val g_empty_str, g_empty_tuple, g_empty_bytes;

#define vNone ((rt::Val)&rt::o_none)
#define vTrue ((rt::Val)&rt::o_true)
#define vFalse ((rt::Val)&rt::o_false)
#define vNotImpl ((rt::Val)&rt::o_notimpl)

RT_INLINE bool is_int(Val v) { return v & 1; }
RT_INLINE Val mk_int(int64_t i) { return ((uint64_t)i << 1) | 1; }
RT_INLINE int64_t as_i(Val v) { return (int64_t)v >> 1; }
RT_INLINE Obj* O(Val v) { return (Obj*)v; }
RT_INLINE uint8_t kind_of(Val v) { return is_int(v) ? (uint8_t)K_INT : O(v)->kind; }
RT_INLINE uint16_t tid_of(Val v) { return is_int(v) ? (uint16_t)K_INT : O(v)->tid; }
RT_INLINE bool is_kind(Val v, uint8_t k) { return !is_int(v) && O(v)->kind == k; }
// Exactly the builtin type, with none of its container hooks overridden.
RT_INLINE bool is_plain(Val v, uint8_t k) {
    return !is_int(v) && O(v)->kind == k && !(O(v)->flags & F_OVR);
}
RT_INLINE Val mk_bool(bool b) { return b ? vTrue : vFalse; }
const int64_t INT_MAX_ = ((int64_t)1 << 62) - 1, INT_MIN_ = -((int64_t)1 << 62);
RT_INLINE bool fits(int64_t i) { return i >= INT_MIN_ && i <= INT_MAX_; }

// ---------------------------------------------------------------- errors

struct PyExc { Val v; };            // a Python exception in flight
struct Refuse { const char* why; }; // the engine gives this function up

RT_NORETURN RT_COLD void refuse(const char* why);
RT_NORETURN RT_COLD void raise(Val exc);
RT_NORETURN RT_COLD void raise_cls(Val cls_or_exc);
RT_NORETURN RT_COLD void raise_msg(int tid, const char* msg);
RT_NORETURN RT_COLD void raise_key(Val key);
RT_NORETURN RT_COLD void raise_unbound(const char* name);
RT_NORETURN RT_COLD void raise_attr(Val o, uint32_t attr);
RT_NORETURN RT_COLD void raise_stop(Val value);
bool exc_is(Val exc, int tid);
bool exc_is_any(Val exc, Val cls_or_tuple);
Val exc_new(int tid, const Val* args, int n);
Val exc_made(int tid, const Val* args, int n);
Val exc_args(Val exc);

// The builtin exception classes; the translator knows these numbers.
enum { E_BaseException = 40, E_Exception, E_TypeError, E_ValueError, E_KeyError,
       E_IndexError, E_AttributeError, E_StopIteration, E_RuntimeError,
       E_RecursionError, E_AssertionError, E_NotImplementedError, E_OverflowError,
       E_ZeroDivisionError, E_LookupError, E_ArithmeticError, E_NameError,
       E_UnboundLocalError, E_OSError, E_UnicodeError, E_StructError, E_MemoryError,
       E_GeneratorExit, E_KeyboardInterrupt, E_UnicodeDecodeError,
       E_UnicodeEncodeError, E_END };
// Two dicts of the library with a class of their own, between the exceptions and the
// program's classes.
enum { TID_DEFAULTDICT = 66, TID_COUNTER = 67 };
static_assert((int)E_END == (int)TID_DEFAULTDICT && TID_COUNTER < TID_USER,
              "the class ids");

// ---------------------------------------------------------------- per thread state

struct Thread {
    char* cur; char* lim;           // the arena a lift allocates from
    char* stack_limit;              // the lowest address a frame may reach
    int depth, max_depth;           // Python frames, as CPython would count them
    char* base; char* cap;          // the whole arena
    bool perm;                      // allocate lasting objects (start-up, loading)
    uint8_t newflags;               // the flags of an object made now: F_PERM or none
    uint64_t allocated;
    const char* refused;            // why the call under way was given up, if it was
    bool dirty;                     // a clean-up failed while giving up: trust nothing
};
// One engine a process, and the processes side by side: the state is plain global
// data, which a function reaches without asking for its thread's copy.
#ifndef RT_TLS
#define RT_TLS
#endif
extern RT_TLS Thread T;

void* alloc_slow(size_t n);
#ifdef RT_COUNT
// For measuring: every allocation is noted against the place that asked for it.
void* alloc_counted(size_t n, void* from);
__attribute__((noinline)) inline void* alloc(size_t n) {
    return alloc_counted(n, __builtin_return_address(0));
}
#else
RT_INLINE void* alloc(size_t n) {       // n is a multiple of 8
    char* p = T.cur;
    if (RT_UNLIKELY(n > (size_t)(T.lim - p))) return alloc_slow(n);
    T.cur = p + n;
    return p;
}
#endif
RT_INLINE void hdr(Obj* o, uint16_t tid, uint8_t kind, uint32_t aux) {
    o->tid = tid; o->kind = kind; o->flags = T.newflags; o->aux = aux;
}
RT_NORETURN RT_COLD void too_deep();
RT_NORETURN RT_COLD void stack_overflow();
void barrier_slow(Obj* o);
RT_INLINE void barrier(Val o) {
    if (RT_UNLIKELY(O(o)->flags & F_PERM)) barrier_slow(O(o));
}
void global_store(Val* g, Val v);

// How deep the engine goes. CPython stops a recursion by a count of its own: Python
// frames and, differently in each version, the builtins under way and the levels of
// its walks over nested data. The lifter prints a body flat where that count runs
// out, so the text depends on it, and the engine cannot count as each CPython does.
// It counts levels: one for every generated function, for every comprehension (a
// frame of its own until Python 3.12) and two for a generator expression a builtin
// reads; one for every call the runtime makes of what the program gave it, besides
// the callee's own (rt_int.h: slot_call); one for every level of a walk over data
// that CPython guards (==, <, repr); two for a method a dataclass is given. Whatever
// lies between two of these costs CPython at most three units of its limit in the
// version that counts the most, so the caller allows a third of what Python has
// left, less a margin (jadart/native/__init__.py), and past that the call is given
// up and never answered: Python lifts the function and stops where it stops.
struct Frame {
    RT_INLINE Frame() {
        if (RT_UNLIKELY(++T.depth > T.max_depth)) too_deep();
        if (RT_UNLIKELY((char*)__builtin_frame_address(0) < T.stack_limit))
            stack_overflow();
    }
    RT_INLINE ~Frame() { --T.depth; }
};
#define I_(x) ((rt::Val)(((uint64_t)(int64_t)(x) << 1) | 1))
RT_INLINE Val chk(Val v, const char* name) {
    if (RT_UNLIKELY(!v)) raise_unbound(name);
    return v;
}
// A finally clause or a context manager's exit failed while a call was being given
// up: what it was to put back is not put back, and the engine stops for good.
void dirty();

// ---------------------------------------------------------------- construction

Val str_new(const char* p, size_t n);                   // Latin-1 bytes
Val str_from_utf8(const char* p, size_t n);
Val str_wide(const uint32_t* p, size_t n);
Val str_c(const char* z);
Val intern(Val s);
Val intern_c(const char* utf8, size_t n);
Val bytes_new(const uint8_t* p, size_t n);
Val tuple_new(uint32_t n);                              // items to be filled
Val tuple_of(const Val* p, uint32_t n);
Val list_new(uint32_t cap);
Val list_of(const Val* p, uint32_t n);
Val dict_new();
Val set_new(bool frozen);
Val float_new(double d);
Val cell_new(Val v);
Val func_new(const FuncInfo* fi, Val defaults, const Val* cells, uint32_t n);
Val bound_new(Val self, Val func);
Val inst_new(int tid);
Val range_new(int64_t a, int64_t b, int64_t c);
Val slice_new(Val a, Val b, Val c);
Val big_from_str(const char* digits, int base);         // for constants

RT_INLINE Val tuple1(Val a) { Val t = tuple_new(1); ((Tuple*)t)->d[0] = a; return t; }
// A tuple made by a display that Python cannot fold into a constant: one object each
// time it runs, there as here, so `is` and id() have an answer (F_ID).
RT_INLINE Val idt(Val t) { ((Obj*)t)->flags |= F_ID; return t; }
RT_INLINE Val tuple2(Val a, Val b) {
    Val t = tuple_new(2); ((Tuple*)t)->d[0] = a; ((Tuple*)t)->d[1] = b; return t;
}
RT_INLINE Val tuple3(Val a, Val b, Val c) {
    Val t = tuple_new(3); Val* d = ((Tuple*)t)->d; d[0] = a; d[1] = b; d[2] = c; return t;
}
RT_INLINE Val tuple4(Val a, Val b, Val c, Val e) {
    Val t = tuple_new(4); Val* d = ((Tuple*)t)->d;
    d[0] = a; d[1] = b; d[2] = c; d[3] = e; return t;
}

// ---------------------------------------------------------------- numbers

Val add_slow(Val, Val); Val sub_slow(Val, Val); Val mul_slow(Val, Val);
Val floordiv(Val, Val); Val mod(Val, Val); Val truediv(Val, Val); Val pow_(Val, Val);
Val lshift_slow(Val, Val); Val rshift_slow(Val, Val);
Val and_slow(Val, Val); Val or_slow(Val, Val); Val xor_slow(Val, Val);
Val neg_slow(Val); Val invert_slow(Val); Val pos(Val); Val abs_(Val);
Val divmod_(Val, Val);
// The augmented assignments that change a list, a set or a dict in place.
Val iadd_slow(Val, Val); Val ior_slow(Val, Val); Val isub_slow(Val, Val);
Val iand_slow(Val, Val); Val ixor_slow(Val, Val); Val imul_slow(Val, Val);

RT_INLINE Val add(Val a, Val b) {
    if (RT_LIKELY(a & b & 1)) {
        int64_t r;
        if (RT_LIKELY(!__builtin_add_overflow((int64_t)a, (int64_t)(b - 1), &r)))
            return (Val)r;
    }
    return add_slow(a, b);
}
RT_INLINE Val sub(Val a, Val b) {
    if (RT_LIKELY(a & b & 1)) {
        int64_t r;
        if (RT_LIKELY(!__builtin_sub_overflow((int64_t)a, (int64_t)(b - 1), &r)))
            return (Val)r;
    }
    return sub_slow(a, b);
}
RT_INLINE Val mul(Val a, Val b) {
    if (RT_LIKELY(a & b & 1)) {
        int64_t r;
        if (RT_LIKELY(!__builtin_mul_overflow((int64_t)(a - 1), as_i(b), &r)))
            return (Val)(r + 1);
    }
    return mul_slow(a, b);
}
RT_INLINE Val and_(Val a, Val b) {
    return RT_LIKELY(a & b & 1) ? (a & b) : and_slow(a, b);
}
RT_INLINE Val or_(Val a, Val b) { return RT_LIKELY(a & b & 1) ? (a | b) : or_slow(a, b); }
RT_INLINE Val xor_(Val a, Val b) {
    return RT_LIKELY(a & b & 1) ? ((a ^ b) | 1) : xor_slow(a, b);
}
RT_INLINE Val lshift(Val a, Val b) {
    if (RT_LIKELY(a & b & 1)) {
        uint64_t n = (uint64_t)as_i(b);
        int64_t x = as_i(a);
        if (n < 62) {
            int64_t r = (int64_t)((uint64_t)x << n);
            if ((r >> n) == x && fits(r)) return mk_int(r);
        }
    }
    return lshift_slow(a, b);
}
RT_INLINE Val rshift(Val a, Val b) {
    if (RT_LIKELY(a & b & 1)) {
        uint64_t n = (uint64_t)as_i(b);
        if (n < 63) return mk_int(as_i(a) >> n);
    }
    return rshift_slow(a, b);
}
RT_INLINE Val iadd(Val a, Val b) {
    if (RT_LIKELY(a & b & 1)) {
        int64_t r;
        if (RT_LIKELY(!__builtin_add_overflow((int64_t)a, (int64_t)(b - 1), &r)))
            return (Val)r;
    }
    return iadd_slow(a, b);
}
RT_INLINE Val isub(Val a, Val b) {
    return RT_LIKELY(a & b & 1) ? sub(a, b) : isub_slow(a, b);
}
RT_INLINE Val imul(Val a, Val b) {
    return RT_LIKELY(a & b & 1) ? mul(a, b) : imul_slow(a, b);
}
RT_INLINE Val ior(Val a, Val b) {
    return RT_LIKELY(a & b & 1) ? (a | b) : ior_slow(a, b);
}
RT_INLINE Val iand(Val a, Val b) {
    return RT_LIKELY(a & b & 1) ? (a & b) : iand_slow(a, b);
}
RT_INLINE Val ixor(Val a, Val b) {
    return RT_LIKELY(a & b & 1) ? ((a ^ b) | 1) : ixor_slow(a, b);
}
RT_INLINE Val neg(Val a) {
    if (RT_LIKELY(is_int(a)) && a != mk_int(INT_MIN_)) return mk_int(-as_i(a));
    return neg_slow(a);
}
RT_INLINE Val invert(Val a) {
    return RT_LIKELY(is_int(a)) ? (a ^ ~(uint64_t)1) : invert_slow(a);
}

// ---------------------------------------------------------------- comparison, truth

bool eq_slow(Val, Val);
bool lt_slow(Val, Val);         // a < b
bool le_slow(Val, Val);
bool truthy_slow(Val);
int64_t hash_slow(Val);
Val richcmp(Val a, Val b, int op);      // 0 lt 1 le 2 eq 3 ne 4 gt 5 ge: the value

// `a == b` as the operator: one object is equal to itself but where its type says
// otherwise (a NaN, a class with an __eq__ of its own). Where Python looks at the
// identity first (in a container), the caller does.
RT_INLINE bool eq_asks_self(Val a) {
    uint8_t k = O(a)->kind;
    return k == K_FLOAT || (k == K_INST && (O(a)->flags & F_SELFEQ));
}
RT_INLINE bool eq(Val a, Val b) {
    if (a == b) return RT_LIKELY(is_int(a) || !eq_asks_self(a)) || eq_slow(a, b);
    if (a & b & 1) return false;
    return eq_slow(a, b);
}
// `a != b`: not `==` turned round where a class has a __ne__ of its own.
bool ne_slow(Val a, Val b);
RT_INLINE bool ne(Val a, Val b) {
    if (RT_LIKELY(a & b & 1)) return a != b;
    return ne_slow(a, b);
}
RT_INLINE bool lt(Val a, Val b) {
    return RT_LIKELY(a & b & 1) ? (int64_t)a < (int64_t)b : lt_slow(a, b);
}
RT_INLINE bool le(Val a, Val b) {
    return RT_LIKELY(a & b & 1) ? (int64_t)a <= (int64_t)b : le_slow(a, b);
}
RT_INLINE bool gt(Val a, Val b) { return lt(b, a); }
RT_INLINE bool ge(Val a, Val b) { return le(b, a); }
RT_INLINE bool truthy(Val v) {
    if (v == vTrue) return true;
    if (v == vFalse || v == vNone) return false;
    if (is_int(v)) return v != mk_int(0);
    // A str or a tuple of Python's own, by its length (the type is the kind there).
    if (O(v)->tid == K_STR || O(v)->tid == K_TUPLE) return O(v)->aux != 0;
    return truthy_slow(v);
}
// `a is b`. Objects with an identity compare by address. Two equal values of a type
// CPython may share or keep apart as it likes (str, int, tuple...) have no answer the
// engine can stand behind, and are refused.
bool is_slow(Val a, Val b);
const uint64_t VALUE_KINDS = (1ull << K_INT) | (1ull << K_BIG) | (1ull << K_FLOAT)
                             | (1ull << K_STR) | (1ull << K_BYTES) | (1ull << K_TUPLE)
                             | (1ull << K_SET) | (1ull << K_WEAK);
RT_INLINE bool is_(Val a, Val b) {
    if (RT_LIKELY(!((a | b) & 1))) {
        if (RT_LIKELY(!((VALUE_KINDS >> O(a)->kind) & (VALUE_KINDS >> O(b)->kind) & 1)))
            return a == b;
    }
    return is_slow(a, b);
}
// `x == "lit"` where the literal is interned. Two interned strs with one text are one
// object, and no two of different lengths are equal: most questions end here.
bool str_eq_slow(Val a, Val lit);
bool str_ne_slow(Val a, Val lit);
bool str_eq(Val a, Val b);              // two strs, by their text
RT_INLINE bool eq_lit(Val a, Val lit) {
    if (a == lit) return true;
    if (RT_LIKELY(!is_int(a)) && RT_LIKELY(O(a)->kind == K_STR)) {
        if ((O(a)->flags & F_INTERNED) || O(a)->aux != O(lit)->aux) return false;
        return str_eq(a, lit);
    }
    return str_eq_slow(a, lit);
}
RT_INLINE bool ne_lit(Val a, Val lit) {
    if (a == lit) return false;
    if (RT_LIKELY(!is_int(a)) && RT_LIKELY(O(a)->kind == K_STR)) {
        if ((O(a)->flags & F_INTERNED) || O(a)->aux != O(lit)->aux) return true;
        return !str_eq(a, lit);
    }
    return str_ne_slow(a, lit);
}

// ---------------------------------------------------------------- attributes, calls

Val getattr_slow(Val o, uint32_t attr);
void setattr_slow(Val o, uint32_t attr, Val v);
Val getattr_opt(Val o, uint32_t attr);              // 0 where there is none
Val getattr_soft(Val o, uint32_t attr);             // and where AttributeError is raised
Val getattr_dyn(Val o, Val name, Val dflt);         // getattr(o, name[, default])
void setattr_dyn(Val o, Val name, Val v);
bool hasattr_(Val o, uint32_t attr);
void delattr_(Val o, uint32_t attr);
Val class_attr(int tid, uint32_t attr);             // through the bases, 0 if none

RT_INLINE Val getattr(Val o, uint32_t a) {
    if (RT_LIKELY(!(o & 1))) {
        int16_t off = g_rows[a * NTID + O(o)->tid];
        if (RT_LIKELY(off)) {
            Val v = *(Val*)((char*)o + off);
            if (RT_LIKELY(v)) return v;
        }
    }
    return getattr_slow(o, a);
}
RT_INLINE void setattr(Val o, uint32_t a, Val v) {
    if (RT_LIKELY(!(o & 1))) {
        int16_t off = g_rows[a * NTID + O(o)->tid];
        // (The fields of a NamedTuple have rows too, and are not to be set.)
        if (RT_LIKELY(off) && !(O(o)->flags & (F_PERM | F_OVR))
            && O(o)->kind != K_TUPLE) {
            *(Val*)((char*)o + off) = v;
            return;
        }
    }
    setattr_slow(o, a, v);
}
// A slot of an object whose class the translator knows.
RT_INLINE Val& slot(Val o, uint16_t off) { return *(Val*)((char*)o + off); }
RT_INLINE void slot_set(Val o, uint16_t off, Val v) {
    barrier(o);
    *(Val*)((char*)o + off) = v;
}

Val fn_val(const FuncInfo* fi);          // a function with no cells as a value
Val func_wraps(Val f, Val wrapped);      // `f` under functools.wraps(wrapped)
RT_NORETURN RT_COLD bool refuse_b(const char* why);
// An instance of a class whose ids run from lo to hi (itself and its subclasses).
RT_INLINE bool isa(Val o, unsigned lo, unsigned hi) {
    return !is_int(o) && (unsigned)(O(o)->tid - lo) <= hi - lo;
}
RT_INLINE Val fdefault(Val f, int i) { return ((Tuple*)((Func*)f)->defaults)->d[i]; }
RT_INLINE void cell_set(Val c, Val v) { barrier(c); ((Cell*)c)->v = v; }
void setattr_raw(Val o, uint32_t attr, Val v);      // object.__setattr__(o, attr, v)
Val base_new(Val cls, const Val* argv, int n);      // BASE.__new__(cls, ...)
Val call0(Val f);
Val call1(Val f, Val a);
Val call2(Val f, Val a, Val b);
Val call3(Val f, Val a, Val b, Val c);
Val calln(Val f, const Val* argv, int n);
Val callkw(Val f, const Val* argv, int n, Val kwnames);
Val call_star(Val f, Val args, Val kwargs);
Val callm0(Val o, uint32_t attr);
Val callm1(Val o, uint32_t attr, Val a);
Val callm2(Val o, uint32_t attr, Val a, Val b);
Val callm3(Val o, uint32_t attr, Val a, Val b, Val c);
Val callmn(Val o, uint32_t attr, const Val* argv, int n);
Val callmkw(Val o, uint32_t attr, const Val* argv, int n, Val kwnames);
Val call_info(const FuncInfo* fi, Val self_func, const Val* argv, int n, Val kwnames);
Val new_instance(int tid, const Val* argv, int n, Val kwnames);
Val super_call(int tid_after, Val self, uint32_t attr, const Val* argv, int n);
// BUILTIN.attr(self, args), by the class's number: its own method, on a value of it.
Val type_call(int tid, Val self, uint32_t attr, const Val* argv, int n);
RT_NORETURN RT_COLD void refuse_kw_recv();
// The receiver of a builtin method some of whose arguments the call names. The names
// were bound where the program was translated, as the kinds in `kinds` (a bit each)
// take them: what a value of another kind takes by those names is not known there.
RT_INLINE Val kw_recv(Val o, uint64_t kinds) {
    if (RT_UNLIKELY(!((kinds >> kind_of(o)) & 1))) refuse_kw_recv();
    return o;
}
bool isinstance_(Val o, Val cls_or_tuple);
RT_INLINE bool is_tid(Val o, int tid) { return !is_int(o) && O(o)->tid == tid; }
bool isinstance_tid(Val o, int tid);
bool issubclass_tid(int tid, int base);
Val type_of(Val o);
Val class_obj(int tid);

// ---------------------------------------------------------------- containers

int64_t len_slow(Val o);
RT_INLINE int64_t len(Val o) {
    if (!is_int(o) && !(O(o)->flags & F_OVR)) {
        switch (O(o)->kind) {
        case K_STR: case K_TUPLE: case K_BYTES: return O(o)->aux;
        case K_LIST: return ((List*)o)->len;
        case K_DICT: return ((Dict*)o)->used;
        case K_SET: return ((Set*)o)->used;
        }
    }
    return len_slow(o);
}
Val getitem_slow(Val o, Val k);
void setitem_slow(Val o, Val k, Val v);
void delitem(Val o, Val k);
Val dict_find(Dict* d, Val k);                      // the value, or 0
RT_INLINE Val getitem(Val o, Val k) {
    if (RT_LIKELY(!is_int(o))) {
        uint8_t kd = O(o)->kind;
        if (kd == K_LIST && is_int(k)) {
            List* l = (List*)o;
            uint64_t i = (uint64_t)as_i(k);
            if (RT_LIKELY(i < l->len)) return l->d[i];
        } else if (kd == K_TUPLE && is_int(k)) {
            uint64_t i = (uint64_t)as_i(k);
            if (RT_LIKELY(i < O(o)->aux)) return ((Tuple*)o)->d[i];
        } else if (kd == K_DICT && !(O(o)->flags & F_OVR)) {
            Val v = dict_find((Dict*)o, k);
            if (RT_LIKELY(v)) return v;
        }
    }
    return getitem_slow(o, k);
}
void dict_set(Dict* d, Val k, Val v);
RT_INLINE void setitem(Val o, Val k, Val v) {
    if (RT_LIKELY(!is_int(o))) {
        uint8_t kd = O(o)->kind;
        if (kd == K_LIST && is_int(k) && !(O(o)->flags & (F_PERM | F_OVR))) {
            List* l = (List*)o;
            uint64_t i = (uint64_t)as_i(k);
            if (RT_LIKELY(i < l->len)) { l->d[i] = v; return; }
        } else if (kd == K_DICT && !(O(o)->flags & F_OVR)) {
            dict_set((Dict*)o, k, v);
            return;
        }
    }
    setitem_slow(o, k, v);
}
Val getslice(Val o, Val lo, Val hi, Val step);      // 0 for an absent bound
void setslice(Val o, Val lo, Val hi, Val step, Val v);
void delslice(Val o, Val lo, Val hi, Val step);
bool contains_slow(Val container, Val item);
bool set_has(Set* s, Val item);
// `item in container`: a set or a dict of Python's own is asked without more ado.
RT_INLINE bool contains(Val c, Val item) {
#ifndef RT_COUNT
    if (RT_LIKELY(!is_int(c)) && !(O(c)->flags & F_OVR)) {
        uint8_t kd = O(c)->kind;
        if (kd == K_SET) return set_has((Set*)c, item);
        if (kd == K_DICT) return dict_find((Dict*)c, item) != 0;
    }
#endif
    return contains_slow(c, item);
}

void list_grow(List* l);
RT_INLINE void list_push(Val lv, Val v) {           // lv: any list, no hook checked
    List* l = (List*)lv;
    barrier(lv);
    if (RT_UNLIKELY(l->len == l->cap)) list_grow(l);
    l->d[l->len++] = v;
}
void dict_set_new(Val d, Val k, Val v);             // dict displays and comprehensions
void set_add(Val s, Val k);
bool dict_del(Dict* d, Val k);
Val dict_copy(Val d);
void dict_update(Val d, Val other);
void dict_update_map(Val d, Val other);                // {**other}: a mapping only
void kw_merge(Val kwargs, Val other);                  // f(**other)
void kw_put(Val kwargs, Val name, Val v);              // f(**other, name=v)
void set_update(Val s, Val it);
Val set_from(Val it, bool frozen);
Val frozenset_of(Val it);               // frozenset(it), or frozenset() with 0
Val set_display(const Val* p, uint32_t n, bool all_const);
Val list_from(Val it);
Val tuple_from(Val it);
Val dict_from(Val it);
Val list_concat(Val a, Val b);
void list_extend(Val l, Val it);
Val dict_merge_new(Val a, Val b);                   // {**a, **b}, a | b

// ---------------------------------------------------------------- iteration

enum : uint32_t { IT_LIST, IT_TUPLE, IT_STR, IT_RANGE, IT_DICT_KEYS, IT_DICT_VALUES,
                  IT_DICT_ITEMS, IT_SET, IT_BYTES, IT_GEN, IT_OBJ, IT_ENUM, IT_ZIP,
                  IT_REV_LIST, IT_MAP, IT_DONE, IT_OTHER,
                  IT_ARRAY, IT_DEQUE };
struct Iter {
    Val o; int64_t i, n, step; uint32_t kind, ver; Val aux;
};
void iter_init(Iter* it, Val o);
void iter_range(Iter* it, Val a, Val b, Val step);  // `for i in range(a, b, step)`
void iter_init_items(Iter* it, Val o);              // `for k, v in o.items()`
Val iter_next_slow(Iter* it);
bool iter_next2_slow(Iter* it, Val* a, Val* b);
// The next item, or 0 when there is none.
RT_INLINE Val iter_next(Iter* it) {
    switch (it->kind) {
    case IT_LIST: {
        List* l = (List*)it->o;
        if ((uint64_t)it->i < l->len) return l->d[it->i++];
        it->kind = IT_DONE;
        return 0;
    }
    case IT_TUPLE:
        if (it->i < it->n) return ((Tuple*)it->o)->d[it->i++];
        return 0;
    case IT_RANGE:
        if (it->step > 0 ? it->i < it->n : it->i > it->n) {
            Val v = mk_int(it->i);
            it->i += it->step;
            return v;
        }
        return 0;
    case IT_STR:
        if (it->i < it->n && !(O(it->o)->flags & F_WIDE))
            return g_chr[(uint8_t)((Str*)it->o)->d[it->i++]];
        break;
    }
    return iter_next_slow(it);
}
// The next pair of a dict's items (or of any iterable of pairs), without the tuple.
RT_INLINE bool iter_next2(Iter* it, Val* a, Val* b) {
    if (it->kind == IT_DICT_ITEMS) {
        Dict* d = (Dict*)it->o;
        if (RT_LIKELY(d->ver == it->ver)) {
            while ((uint64_t)it->i < d->n) {
                DEnt* e = &d->e[it->i++];
                if (e->k) { *a = e->k; *b = e->v; return true; }
            }
            return false;
        }
    }
    return iter_next2_slow(it, a, b);
}
Val iter_obj(Val o);                    // iter(o) as a value
Val next_(Val it, Val dflt);            // next(it[, default]); dflt 0: raise
void unpack_slow(Val o, Val* out, int n);
// a, b = o: a tuple of as many items is taken apart where it stands.
RT_INLINE void unpack(Val o, Val* out, int n) {
    if (RT_LIKELY(!is_int(o)) && RT_LIKELY(O(o)->kind == K_TUPLE)
        && (int)O(o)->aux == n) {
        const Val* d = ((Tuple*)o)->d;
        for (int i = 0; i < n; i++) out[i] = d[i];
        return;
    }
    unpack_slow(o, out, n);
}
void unpack_star(Val o, Val* out, int before, int after);   // a, *b, c = o

// ---------------------------------------------------------------- strings

Val str_concat(Val a, Val b);
Val concat_n(const Val* p, int n);      // every part a str already
Val to_str(Val v);                      // str(v)
Val repr(Val v);
Val format(Val v, Val spec);            // format(v, spec): spec a str
Val format_c(Val v, const char* spec);
Val str_mod(Val fmt, Val args);         // fmt % args
Val str_mul(Val s, Val n);
Val ascii_(Val v);

// ---------------------------------------------------------------- generated start-up

struct Program {
    FuncInfo* const* funcs; uint32_t nfuncs;
    const ClassInfo* const* classes; uint32_t nclasses;
    const char* const* attr_names; uint32_t nattr;
    void (*init)();                     // runs the modules, in import order
    const FuncInfo* const* exports; const char* const* export_names; uint32_t nexports;
    Val* globals; uint32_t nglobals;    // the state slots: what Python is asked for
    void (*after_state)();              // once the state is in
    const char* manifest;               // what the loader needs to know, as JSON
};
void register_program(const Program* p);

// ---------------------------------------------------------------- generators
//
// The body of a generator is a C++ coroutine: its locals live in a frame of the
// arena and `co_yield` hands a value to whoever asked for the next one. Nothing of the
// body runs before the first `next`, as in Python.
void* co_alloc(size_t n);
struct CoPromise;
RT_COLD void co_thrown(CoPromise* p);
struct Co;
struct CoPromise {
    Val cur = 0;        // what the body yielded last
    Val thrown = 0;     // an exception to raise where it waits (a context manager's exit)
    // Its own constructor: without one the promise is made from the coroutine's
    // arguments, member by member.
    CoPromise() noexcept {}
    Co get_return_object();
    std::suspend_always initial_suspend() noexcept { return {}; }
    std::suspend_always final_suspend() noexcept { return {}; }
    void return_void() noexcept {}
    void unhandled_exception() { throw; }
    struct Wait {
        CoPromise* p;
        bool await_ready() const noexcept { return false; }
        void await_suspend(std::coroutine_handle<>) const noexcept {}
        void await_resume() const { if (RT_UNLIKELY(p->thrown)) co_thrown(p); }
    };
    Wait yield_value(Val v) noexcept { cur = v; return Wait{this}; }
    static void* operator new(size_t n) { return co_alloc(n); }
    static void operator delete(void*) noexcept {}
};
struct Co {
    typedef CoPromise promise_type;
    std::coroutine_handle<CoPromise> h;
};
inline Co CoPromise::get_return_object() {
    return Co{std::coroutine_handle<CoPromise>::from_promise(*this)};
}
Val gen_new(Co c);
Val gen_src(Val first);  // the first iterable of a generator expression, as it holds it
// A generator expression given to str.join (1), list.extend (2) or set/dict.update
// (3): whether `o` is the builtin that takes the items as the engine writes them out.
bool takes_items(Val o, int what);
void take_item(Val o, Val item);

}  // namespace rt

#include "rt_lib.h"
