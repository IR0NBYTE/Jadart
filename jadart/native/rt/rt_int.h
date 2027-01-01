// What the runtime's own files share and the generated code does not see.
#pragma once
#include "rt.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace rt {

// The ids of the names in rt_names.h, from 1.
enum {
    A_NONE = 0,
#define X(n) A_##n,
#include "rt_names.h"
#undef X
    A_BUILTIN_END
};

RT_INLINE Str* S(Val v) { return (Str*)v; }
RT_INLINE Tuple* TU(Val v) { return (Tuple*)v; }
RT_INLINE List* L(Val v) { return (List*)v; }
RT_INLINE Dict* D(Val v) { return (Dict*)v; }
RT_INLINE Set* SE(Val v) { return (Set*)v; }
RT_INLINE bool is_str(Val v) { return is_kind(v, K_STR); }
RT_INLINE bool is_wide(Val v) { return O(v)->flags & F_WIDE; }
RT_INLINE uint32_t slen(Val v) { return O(v)->aux; }
RT_INLINE uint32_t ch_at(Val s, uint32_t i) {
    return is_wide(s) ? ((const uint32_t*)S(s)->d)[i] : (uint8_t)S(s)->d[i];
}
RT_INLINE size_t round8(size_t n) { return (n + 7) & ~(size_t)7; }
// memcpy and memmove take the compiler's word that neither pointer is null, also for
// no bytes at all, and a list or a buffer with nothing in it has no storage yet.
RT_INLINE void cpy(void* to, const void* from, size_t n) { if (n) memcpy(to, from, n); }
RT_INLINE void mov(void* to, const void* from, size_t n) { if (n) memmove(to, from, n); }

// The engine prints and reads its numbers as C does, whatever locale the process has
// chosen: Python's own repr, str, formats and float() do not look at it either, and
// printf and strtod do. InC is that for the time of one call into the engine.
// Outside gives the caller's locale back around a call out of it: the decoder is the
// process's own, and prints an operand as it does for Python.
bool locale_init();
struct InC { void* was; InC(); ~InC(); };
struct Outside { void* was; Outside(); ~Outside(); };

void* alloc_raw(size_t bytes);              // a K_RAW block; returns its payload
Val unwrap(Val v);                          // the int or str inside a subclass instance
int64_t hash(Val v);
int64_t hash_int(int64_t x);
uint64_t str_hash(Val s);
bool str_eq(Val a, Val b);
int str_cmp(Val a, Val b);
Val str_slice(Val s, int64_t lo, int64_t hi);
Val str_alloc(size_t n, bool wide);         // characters to be filled; hash unset
Val str_finish(Val s);                      // a wide str that needs no width is narrowed
const char* cstr(Val v);                    // a str as UTF-8 in the arena, for messages
const char* type_name(Val v);
int64_t to_i64(Val v, const char* what);    // a small int, a bool, or refuse
bool is_intlike(Val v);
bool hash_known(Val x);                     // whether hash(x) is the same in every run
double to_double(Val v);
int64_t index_of(Val v, int64_t n, const char* what);   // a sequence index, checked
void slice_bounds(Val lo, Val hi, int64_t n, int64_t* a, int64_t* b);
Val int_to_str(Val v, int base, bool prefix, bool upper);
Val big_new(bool neg, const uint32_t* d, uint32_t n);   // normalises to a small int
bool is_true_int(Val v);                    // int but not bool

// A text under construction.
struct Buf {
    char* p; size_t n, cap; uint32_t* w; bool wide;
    Buf() : p(0), n(0), cap(0), w(0), wide(false) {}
    void room(size_t more);
    void widen();
    void ch(uint32_t c);
    void add(const char* s, size_t k);
    void addz(const char* z) { add(z, strlen(z)); }
    void add(Val s);
    Val done();
};

// Hashing as CPython does it, where a set's order depends on it.
const uint64_t HASH_MOD = ((uint64_t)1 << 61) - 1;

// The hash of a small int, or of a str that has been asked for it before: what most
// keys are. False where hash() has to be called.
RT_INLINE bool hash_quick(Val k, int64_t* h) {
    if (is_int(k)) {
        int64_t x = as_i(k);
        if (RT_UNLIKELY(x <= -(int64_t)HASH_MOD || x >= (int64_t)HASH_MOD)) return false;
        *h = x == -1 ? -2 : x;
        return true;
    }
    if (O(k)->kind == K_STR && S(k)->hash) { *h = (int64_t)S(k)->hash; return true; }
    return false;
}

// Whether two strs of one length hold one text, eight bytes at a time. Neither is
// wide. The room of a str ends on a multiple of eight bytes past its last character
// (str_alloc), so the last load stays inside it, and what is past the end is masked.
RT_INLINE bool str_same_bytes(Val a, Val b, uint32_t n) {
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    const char* p = S(a)->d;
    const char* q = S(b)->d;
    uint32_t i = 0;
    uint64_t x, y;
    for (; i + 8 <= n; i += 8) {
        memcpy(&x, p + i, 8); memcpy(&y, q + i, 8);
        if (x != y) return false;
    }
    if (n & 7) {
        memcpy(&x, p + i, 8); memcpy(&y, q + i, 8);
        return ((x ^ y) << (64 - 8 * (n & 7))) == 0;
    }
    return true;
#else
    return memcmp(S(a)->d, S(b)->d, n) == 0;
#endif
}

// Two keys that are not one object and are both strs of Python's own: 1 equal, 0 not,
// -1 where this does not say (another kind, a wide str) and eq() is to be asked.
RT_INLINE int key_strs(Val a, Val b) {
    if ((a | b) & 1) return -1;
    if (O(a)->kind != K_STR || O(b)->kind != K_STR) return -1;
    uint8_t fa = O(a)->flags, fb = O(b)->flags;
    if ((fa | fb) & F_WIDE) return -1;
    if (O(a)->aux != O(b)->aux || (fa & fb & F_INTERNED)) return 0;
    return str_same_bytes(a, b, O(a)->aux);
}
// `a == b` as a container asks it of an item and what is looked for.
RT_INLINE bool item_eq(Val a, Val b) {
    if (a == b) return true;
    int r = key_strs(a, b);
    return r < 0 ? eq(a, b) : r;
}
int64_t tuple_hash(const Val* p, uint32_t n);
int64_t hash_double(double v, Val self);

// dict and set (rt_dict.cpp)
int64_t dict_find_ix(Dict* d, Val k, int64_t h);
void dict_clear(Dict* d);
Val dict_pop(Dict* d, Val k);                   // 0 if absent
Val dict_new_sized(uint32_t n);
SEnt* set_find(Set* s, Val k, int64_t h);       // the entry, or 0
void set_add_h(Set* s, Val k, int64_t h);
bool set_discard(Set* s, Val k);
void set_clear(Set* s);
Val set_copy(Val s, bool frozen);
// Whether `is` and id() have an answer for the object: Python has one object for it
// and the engine this one.
RT_INLINE bool has_id(const Obj* x) {
    if (x->tid >= TID_USER) return false;       // asked for the builtin kinds only
    if (x->kind == K_STR || x->kind == K_TUPLE) return x->flags & F_ID;
    if (x->kind == K_SET) return (x->flags & F_FROZEN) && (x->flags & F_FID);
    return false;
}
void set_merge(Set* s, Set* other);
Val set_op(Val a, Val b, int op);               // '&' '|' '-' '^'
bool set_issubset(Set* a, Set* b);
Val set_pop(Set* s);
void set_resize(Set* s, int64_t minused);

// calls and classes
const FuncInfo* find_method(int tid, uint32_t attr);
const ClassAttr* find_class_attr(int tid, uint32_t attr, int* where);
extern const char* g_no_thread;                 // why this thread has no engine
int64_t stack_left();                           // bytes of stack below here, or -1

// Counts for whoever measures the engine: compiled in with -DRT_COUNT only, written
// by jd_count_dump. The names say what is counted.
#ifdef RT_COUNT
#define RT_COUNTS(X)                                                                    \
    X(in_tuple_const)                                                                   \
    X(in_tuple_const_items) X(in_tuple_const_str) X(in_tuple_const_hit) X(              \
        in_tuple_const_eq) X(in_tuple_made) X(in_tuple_made_items) X(in_set_const)      \
        X(in_set_const_str) X(in_set_made) X(in_set_made_str) X(in_dict_const) X(       \
            in_dict_const_str) X(in_dict_made) X(in_dict_made_str) X(in_str) X(in_list) \
            X(in_list_items) X(in_other) X(str_new_7) X(str_new_15) X(str_new_31)       \
                X(str_new_long) X(str_new_bytes) X(str_hash_had) X(str_hash_7)          \
                    X(str_hash_15) X(str_hash_long) X(str_hash_bytes) X(intern_was) X(  \
                        intern_7) X(intern_15) X(intern_long) X(intern_new) X(str_eq)   \
                        X(str_eq_same) X(str_eq_len) X(str_eq_interned) X(str_eq_hash)  \
                            X(str_eq_cmp_7) X(str_eq_cmp_15) X(str_eq_cmp_long) X(find) \
                                X(find_needle_1) X(find_needle_7) X(find_needle_long)   \
                                    X(find_hay_15) X(find_hay_long) X(dict_find)        \
                                        X(dict_find_small) X(dict_find_str)             \
                                            X(dict_find_int) X(dict_find_tuple)         \
                                                X(dict_find_other) X(dict_find_const)   \
                                                    X(getitem_slow) X(set_display)      \
                                                        X(tuple_of) X(tuple_of_items)
enum {
#define X(n) C_##n,
    RT_COUNTS(X)
#undef X
    C_N
};
extern uint64_t g_count[C_N];
#define COUNT(n) (g_count[C_##n]++)
#define COUNT_N(n, k) (g_count[C_##n] += (uint64_t)(k))
#else
#define COUNT(n) ((void)0)
#define COUNT_N(n, k) ((void)0)
#endif
Val invoke(const FuncInfo* fi, Val fobj, const Val* a, int total);
// A call the runtime makes of what the program gave it: a method a class has for an
// operator or a builtin (__eq__, __str__, __hash__, __init__, a property), a key
// function, the function of a map. To CPython the builtin under way and the protocol
// are units of its count besides the callee's frame, so such a call is a level of its
// own (rt.h: Frame). A call the program writes itself does not come this way.
RT_INLINE Val slot_call(const FuncInfo* fi, Val fobj, const Val* argv, int n,
                        Val kwnames) {
    Frame level;
    return call_info(fi, fobj, argv, n, kwnames);
}
RT_INLINE Val back0(Val f) { Frame level; return call0(f); }
RT_INLINE Val back1(Val f, Val a) { Frame level; return call1(f, a); }
RT_INLINE Val back2(Val f, Val a, Val b) { Frame level; return call2(f, a, b); }
uint32_t attr_id(Val name);                     // 0 if the program has no such name
Val attr_name(uint32_t attr);
bool is_exc_class_tid(int tid);
void sort_vals(Val* a, int64_t n, Val key, bool reverse);
Val list_pop_at(Val l, int64_t i);
void iter_init_obj(Iter* it, Val o);
Val iter_wrap(const Iter& it);                  // a heap iterator over the same state

// generators
Val gen_next(Val g);                            // 0 at the end
Val gen_throw(Val g, Val exc);
Val gen_result(Val g);

struct View { Obj h; Val d; };      // aux: 0 keys, 1 values, 2 items
// A lazy iterator as a value: `fn` yields the next item (0 at the end), or `it` does.
struct IterObj { Obj h; Iter it; Val (*fn)(IterObj*); Val a, b, c; int64_t x; };
Val view_new(Val d, int mode);
Val view_as_set(Val v);
extern RT_TLS bool t_force_base;      // the next builtin method skips an override
bool user_dispatch_slow(Val self, uint32_t attr, const Val* av, int n, Val* r);
RT_INLINE bool user_dispatch(Val self, uint32_t attr, const Val* av, int n, Val* r) {
    if (RT_LIKELY(is_int(self) || (!(O(self)->flags & F_OVR) && O(self)->kind != K_INST)))
        return false;
    return user_dispatch_slow(self, attr, av, n, r);
}
#define USER0(A) { Val r_; if (user_dispatch(self, A, 0, 0, &r_)) return r_; }
#define USER1(A, a) \
    { Val r_; Val av_[1] = {a}; if (user_dispatch(self, A, av_, 1, &r_)) return r_; }
#define USER2(A, a, b) \
    { Val r_; Val av_[2] = {a, b}; if (user_dispatch(self, A, av_, 2, &r_)) return r_; }
#define USER3(A, a, b, c)                                   \
    {                                                       \
        Val r_;                                             \
        Val av_[3] = {a, b, c};                             \
        if (user_dispatch(self, A, av_, 3, &r_)) return r_; \
    }
Val int_parse(Val s, int base);
Val set_method(Val a, Val b, int op);
void set_inplace(Val a, Val b, int op);
bool set_isdisjoint(Val a, Val b);
Val str_find_raw(Val s, Val sub, int64_t lo, int64_t hi, bool reverse);
Val str_index(Val self, Val sub, Val a, Val b);
Val str_count(Val self, Val sub);
Val bytes_hex(Val b);
void setattr_raw(Val o, uint32_t attr, Val v);
bool dict_eq(Val a, Val b);
Val user_richcmp(Val a, Val b, int op);
bool chars_told(uint32_t first, uint32_t n, const uint8_t* cls, const uint8_t* lower,
                const uint8_t* upper);
Val int_i64(int64_t x);                 // any 64-bit number as an int
void hash_none_told(int64_t h);
bool re_is_word(uint32_t c);
bool re_is_digit(uint32_t c);
bool re_is_space(uint32_t c);
uint32_t re_lower(uint32_t c);

// start-up and the two spaces
void enter_perm();
void leave_perm();
void evacuate();                                // move what lasting objects now hold
extern bool g_ready;
extern const Program* g_prog;
uint32_t intern_count();

// operator.attrgetter and itemgetter are kept in the shape of a weak reference, one
// field each: aux says which it is, 0 for the reference itself.
struct Weak { Obj h; Val o; };
// aux 3: what a @contextmanager function returns (o: its generator); 4:
// contextlib.nullcontext (o: what it enters with); 5: capstone's Cs (o: its handle, a
// machine word and no value).
enum { GET_ATTR = 1, GET_ITEM = 2, CTX_GEN = 3, CTX_NULL = 4, CS_HANDLE = 5,
       // 6: something Python holds that the engine only carries from place to place
       // (a module, an open file): whatever is asked of it, the function is given up.
       CARRIED = 6,
       // 7: a dataclasses.Field (o: the field's name). Its name is all the engine
       // answers of it.
       DC_FIELD = 7 };
Val carried_new();
Val str_fresh(Val s);                   // the same text in an object of its own
Val dc_field_new(Val name);
Val dc_fields_dict(int tid);            // a dataclass's __dataclass_fields__
// collections.defaultdict: a dict and what makes the value of a key it lacks.
struct DefDict { Dict d; Val factory; };
Val defdict_missing(Val d, Val key);
void counter_update(Val c, Val other);
extern uint32_t g_py_version;           // sys.hexversion of the Python that loaded us
Val partial_make();                     // an empty functools.partial, for the wire
void partial_fill(Val p, Val func, Val args, Val kw);
void lift_room();           // a call may allocate up to the limit from here on
// Whether `v` stands for an object of Python whose own answers the engine does not
// have (a context manager, a decoder, something carried).
RT_INLINE bool is_foreign(Val v) {
    return !is_int(v) && O(v)->kind == K_WEAK && O(v)->aux >= CTX_GEN;
}
// A generator: `co` is its coroutine's frame.
struct Gen { Obj h; void* co; uint64_t state; };
enum { GEN_NEW = 0, GEN_WAITS, GEN_RUNS, GEN_DONE };
struct ModObj { Obj h; ModInfo* mi; };
// array.array, and a memoryview of bytes (view: nothing is written through it, and
// `d` points into `base`). aux is the type code's character.
struct Array { Obj h; uint32_t len, cap; uint8_t isz, sign, view, pad; uint32_t pad2;
               char* d; Val base; };
// struct.Struct: the format, and what it comes to.
struct StructObj { Obj h; Val fmt; int64_t size; };
Val array_get(Val a, int64_t i);
// aux of an exception instance: its message is the runtime's wording.
enum { WORDED = 1 };
RT_NORETURN RT_COLD void worded();
void array_push(Val a, Val v);
Val array_view(Val base, uint32_t code, uint64_t off, uint64_t n);
Val array_from_raw(uint32_t code, const uint8_t* p, uint64_t n);
Val cs_new(uint64_t handle);
void capstone_set(void* disasm, void* free_, void* errno_, const size_t* layout);
bool py_may_have(Val o, uint32_t attr);     // Python's type has the name; unknown counts
bool re_eq(Val a, Val b);                   // two compiled patterns
int64_t re_hash(Val v);
void re_python(uint32_t hexversion);        // which Python the patterns must agree with
void py_has_set(int row, const uint32_t* attrs, uint32_t n);
void py_more_add(int row, Val name);        // a name of Python's type with no number here
RT_NORETURN RT_COLD void refuse_kw_method(uint32_t attr);
void exc_made_check(int tid, int n);        // refuses what CPython makes its own way
Val gen_throw_in(Val g, Val exc, int* how);

}  // namespace rt
