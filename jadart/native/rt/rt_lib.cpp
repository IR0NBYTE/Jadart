// The builtin functions, the methods of the builtin containers, and the modules of the
// standard library that the lifter leans on: functools, bisect, heapq, itertools, copy.
#include "rt_int.h"
#include <math.h>

namespace rt {

struct Partial { Obj h; Val func; Val args; Val kw; };
struct Builtin { Obj h; };                  // aux: the builtin's number

bool user_dispatch_slow(Val self, uint32_t attr, const Val* av, int n, Val* r) {
    Obj* o = O(self);
    if (o->kind == K_INST) {
        if (o->tid < TID_USER && !(g_cls[o->tid] && (g_cls[o->tid]->cflags & CF_EXC)))
            raise_attr(self, attr);
        *r = callmkw(self, attr, av, n, 0);
        return true;
    }
    if (t_force_base) { t_force_base = false; return false; }
    if (!find_class_attr(o->tid, attr, 0)) return false;
    *r = callmkw(self, attr, av, n, 0);
    return true;
}

RT_NORETURN static void no_method(Val self, uint32_t attr) { raise_attr(self, attr); }

static RT_INLINE uint8_t kd(Val v) { return is_int(v) ? (uint8_t)K_INT : O(v)->kind; }

// ------------------------------------------------------------------ dict methods

Val m_get(Val self, Val k) {
    if (RT_LIKELY(is_plain(self, K_DICT))) {
        Val v = dict_find(D(self), k);
        return v ? v : vNone;
    }
    USER1(A_get, k);
    if (kd(self) != K_DICT) no_method(self, A_get);
    Val v = dict_find(D(self), k);
    return v ? v : vNone;
}
Val m_get(Val self, Val k, Val d) {
    if (RT_LIKELY(is_plain(self, K_DICT))) {
        Val v = dict_find(D(self), k);
        return v ? v : d;
    }
    USER2(A_get, k, d);
    if (kd(self) != K_DICT) no_method(self, A_get);
    Val v = dict_find(D(self), k);
    return v ? v : d;
}
Val m_items(Val self) {
    USER0(A_items);
    if (kd(self) != K_DICT) no_method(self, A_items);
    return view_new(self, 2);
}
Val m_keys(Val self) {
    USER0(A_keys);
    if (kd(self) != K_DICT) no_method(self, A_keys);
    return view_new(self, 0);
}
Val m_values(Val self) {
    USER0(A_values);
    if (kd(self) != K_DICT) no_method(self, A_values);
    return view_new(self, 1);
}
Val m_setdefault(Val self, Val k, Val d) {
    USER2(A_setdefault, k, d);
    if (kd(self) != K_DICT) no_method(self, A_setdefault);
    Val v = dict_find(D(self), k);
    if (v) return v;
    dict_set(D(self), k, d);
    return d;
}
Val m_setdefault(Val self, Val k) { return m_setdefault(self, k, vNone); }
Val m_popitem(Val self) {
    USER0(A_popitem);
    if (kd(self) != K_DICT) no_method(self, A_popitem);
    Dict* d = D(self);
    if (!d->used) {
        Val m = str_c("popitem(): dictionary is empty");
        raise(exc_new(E_KeyError, &m, 1));
    }
    uint32_t i = d->n;
    while (!d->e[i - 1].k) i--;
    Val k = d->e[i - 1].k, v = d->e[i - 1].v;
    dict_del(d, k);
    return tuple2(k, v);
}
Val m_update(Val self, Val other) {
    USER1(A_update, other);
    if (kd(self) == K_DICT) {
        if (O(self)->tid == TID_COUNTER) counter_update(self, other);
        else dict_update(self, other);
        return vNone;
    }
    if (kd(self) == K_SET && !(O(self)->flags & F_FROZEN)) {
        set_update(self, other);
        return vNone;
    }
    no_method(self, A_update);
}
Val m_update(Val self) {
    USER0(A_update);
    if (kd(self) == K_DICT || (kd(self) == K_SET && !(O(self)->flags & F_FROZEN)))
        return vNone;
    no_method(self, A_update);
}
Val dict_fromkeys(Val it, Val v) {
    Val d = dict_new();
    Iter i;
    iter_init(&i, it);
    Val k;
    while ((k = iter_next(&i))) dict_set(D(d), k, v ? v : vNone);
    return d;
}

// ------------------------------------------------------------------ shared by containers

Val deque_method(Val self, uint32_t attr, const Val* av, int n);    // below

Val m_pop(Val self) {
    USER0(A_pop);
    switch (kd(self)) {
    case K_LIST: {
        List* l = L(self);
        if (!l->len) raise_msg(E_IndexError, "pop from empty list");
        barrier(self);
        return l->d[--l->len];
    }
    case K_SET:
        if (O(self)->flags & F_FROZEN) break;
        return set_pop(SE(self));
    case K_DEQUE: return deque_method(self, A_pop, 0, 0);
    default: break;
    }
    no_method(self, A_pop);
}
Val m_pop(Val self, Val k) {
    USER1(A_pop, k);
    switch (kd(self)) {
    case K_DICT: {
        Val v = dict_pop(D(self), k);
        if (!v) raise_key(k);
        return v;
    }
    case K_LIST: {
        List* l = L(self);
        if (!l->len) raise_msg(E_IndexError, "pop from empty list");
        int64_t i = to_i64(k, "pop index");
        if (i < 0) i += l->len;
        if (i < 0 || i >= l->len) raise_msg(E_IndexError, "pop index out of range");
        return list_pop_at(self, i);
    }
    default: break;
    }
    no_method(self, A_pop);
}
Val m_pop(Val self, Val k, Val d) {
    USER2(A_pop, k, d);
    if (kd(self) != K_DICT) no_method(self, A_pop);
    Val v = dict_pop(D(self), k);
    return v ? v : d;
}
Val m_clear(Val self) {
    USER0(A_clear);
    switch (kd(self)) {
    case K_DICT: dict_clear(D(self)); return vNone;
    case K_LIST: barrier(self); L(self)->len = 0; return vNone;
    case K_SET:
        if (O(self)->flags & F_FROZEN) break;
        set_clear(SE(self));
        return vNone;
    case K_DEQUE: return deque_method(self, A_clear, 0, 0);
    default: break;
    }
    no_method(self, A_clear);
}
Val copy_copy(Val x);
// A defaultdict or a Counter again, with what `x` holds.
static Val coll_copy(Val x) {
    Val r = O(x)->tid == TID_COUNTER ? counter_new(0)
                                     : defaultdict_new(((DefDict*)x)->factory);
    dict_update(r, x);
    return r;
}
Val m_copy(Val self) {
    USER0(A_copy);
    switch (kd(self)) {
    case K_DICT:
        if (O(self)->tid >= E_END && O(self)->tid < TID_USER) return coll_copy(self);
        return dict_copy(self);
    case K_LIST: return list_of(L(self)->d, L(self)->len);
    case K_SET:
        if ((O(self)->flags & F_FROZEN) && O(self)->tid == K_SET) return self;
        return set_copy(self, O(self)->flags & F_FROZEN);
    default: break;
    }
    no_method(self, A_copy);
}

// ------------------------------------------------------------------ list methods

Val m_append(Val self, Val v) {
    if (RT_LIKELY(is_plain(self, K_LIST))) { list_push(self, v); return vNone; }
    USER1(A_append, v);
    if (kd(self) == K_LIST) { list_push(self, v); return vNone; }
    if (kd(self) == K_DEQUE) return deque_method(self, A_append, &v, 1);
    if (kd(self) == K_ARRAY) { array_push(self, v); return vNone; }
    no_method(self, A_append);
}
Val m_extend(Val self, Val it) {
    USER1(A_extend, it);
    if (kd(self) == K_LIST) { list_extend(self, it); return vNone; }
    if (kd(self) == K_DEQUE) return deque_method(self, A_extend, &it, 1);
    no_method(self, A_extend);
}
Val m_insert(Val self, Val iv, Val v) {
    USER2(A_insert, iv, v);
    if (kd(self) != K_LIST) no_method(self, A_insert);
    List* l = L(self);
    int64_t i = to_i64(iv, "insert index");
    if (i < 0) { i += l->len; if (i < 0) i = 0; }
    if (i > l->len) i = l->len;
    barrier(self);
    if (l->len == l->cap) list_grow(l);
    mov(l->d + i + 1, l->d + i, (size_t)(l->len - i) * 8);
    l->d[i] = v;
    l->len++;
    return vNone;
}
Val m_remove(Val self, Val v) {
    USER1(A_remove, v);
    if (kd(self) == K_LIST) {
        List* l = L(self);
        for (uint32_t i = 0; i < l->len; i++)
            if (l->d[i] == v || eq(l->d[i], v)) { list_pop_at(self, i); return vNone; }
        raise_msg(E_ValueError, "list.remove(x): x not in list");
    }
    if (kd(self) == K_SET && !(O(self)->flags & F_FROZEN)) {
        if (!set_discard(SE(self), v)) raise_key(v);
        return vNone;
    }
    no_method(self, A_remove);
}
static Val seq_index(Val self, Val v, Val start, Val stop) {
    const Val* d; int64_t n;
    if (kd(self) == K_LIST) { d = L(self)->d; n = L(self)->len; }
    else if (kd(self) == K_TUPLE) { d = TU(self)->d; n = O(self)->aux; }
    else if (kd(self) == K_STR || kd(self) == K_STRSUB || kd(self) == K_BYTES)
        return str_index(self, v, start, stop);
    else no_method(self, A_index);
    // Unlike a slice, these take no None for an end.
    if (start == vNone || stop == vNone)
        raise_msg(E_TypeError,
                  "slice indices must be integers or have an __index__ method");
    int64_t a, b;
    slice_bounds(start, stop, n, &a, &b);
    for (int64_t i = a; i < b && i < (kd(self) == K_LIST ? (int64_t)L(self)->len : n);
         i++) {
        if (kd(self) == K_LIST) d = L(self)->d;
        if (d[i] == v || eq(d[i], v)) return mk_int(i);
    }
    raise_msg(E_ValueError, "x not in list");
}
Val m_index(Val self, Val v) { USER1(A_index, v); return seq_index(self, v, 0, 0); }
Val m_index(Val self, Val v, Val a) {
    USER2(A_index, v, a);
    return seq_index(self, v, a, 0);
}
Val m_index(Val self, Val v, Val a, Val b) {
    USER3(A_index, v, a, b);
    return seq_index(self, v, a, b);
}
Val m_count(Val self, Val v) {
    USER1(A_count, v);
    const Val* d; int64_t n;
    if (kd(self) == K_LIST) { d = L(self)->d; n = L(self)->len; }
    else if (kd(self) == K_TUPLE) { d = TU(self)->d; n = O(self)->aux; }
    else if (kd(self) == K_STR || kd(self) == K_STRSUB || kd(self) == K_BYTES)
        return str_count(self, v);
    else no_method(self, A_count);
    int64_t c = 0;
    // An __eq__ may change the list: as Python, its length is read each time.
    for (int64_t i = 0; i < (kd(self) == K_LIST ? (int64_t)L(self)->len : n); i++) {
        if (kd(self) == K_LIST) d = L(self)->d;
        if (d[i] == v || eq(d[i], v)) c++;
    }
    return mk_int(c);
}
Val m_reverse(Val self) {
    USER0(A_reverse);
    if (kd(self) != K_LIST) no_method(self, A_reverse);
    List* l = L(self);
    barrier(self);
    for (uint32_t i = 0, j = l->len; i + 1 < j; i++, j--) {
        Val t = l->d[i]; l->d[i] = l->d[j - 1]; l->d[j - 1] = t;
    }
    return vNone;
}

// A stable merge sort. With consistent comparisons its result is the one any stable
// sort gives, CPython's among them.
static bool lt_by(Val a, Val b, bool reverse) { return reverse ? lt(b, a) : lt(a, b); }

static void merge_sort(Val* a, Val* k, Val* ta, Val* tk, int64_t n, bool reverse) {
    if (n <= 12) {
        for (int64_t i = 1; i < n; i++) {
            Val x = a[i], kx = k[i];
            int64_t j = i;
            while (j > 0 && lt_by(kx, k[j - 1], reverse)) {
                a[j] = a[j - 1];
                k[j] = k[j - 1];
                j--;
            }
            a[j] = x; k[j] = kx;
        }
        return;
    }
    int64_t m = n / 2;
    merge_sort(a, k, ta, tk, m, reverse);
    merge_sort(a + m, k + m, ta, tk, n - m, reverse);
    if (!lt_by(k[m], k[m - 1], reverse)) return;
    cpy(ta, a, (size_t)m * 8);
    cpy(tk, k, (size_t)m * 8);
    int64_t i = 0, j = m, o = 0;
    while (i < m && j < n) {
        if (lt_by(k[j], tk[i], reverse)) { a[o] = a[j]; k[o] = k[j]; j++; }
        else { a[o] = ta[i]; k[o] = tk[i]; i++; }
        o++;
    }
    while (i < m) { a[o] = ta[i]; k[o] = tk[i]; i++; o++; }
}

// Whether `<` puts values like `k` in one order whatever is compared with what: not
// so for a NaN, which is below and above nothing, nor for sets, where it asks for a
// subset. With such keys the result depends on which pairs a sort looks at, and this
// sort is not CPython's.
static void sortable(Val k) {
    if (is_int(k)) return;
    switch (O(k)->kind) {
    case K_FLOAT:
        if (((Float*)k)->v != ((Float*)k)->v) refuse("a sort with a NaN among the keys");
        return;
    case K_SET: refuse("a sort of sets, which are in no one order");
    case K_TUPLE: {
        Frame level;
        for (uint32_t i = 0; i < O(k)->aux; i++) sortable(TU(k)->d[i]);
        return;
    }
    case K_LIST: {
        Frame level;
        for (uint32_t i = 0; i < L(k)->len; i++) sortable(L(k)->d[i]);
        return;
    }
    default: return;
    }
}

void sort_vals(Val* a, int64_t n, Val key, bool reverse) {
    if (n < 2) {
        if (n == 1 && key && key != vNone) back1(key, a[0]);
        return;
    }
    Val* buf = (Val*)alloc_raw((size_t)n * 8 * 3);
    Val* keys = buf; Val* ta = buf + n; Val* tk = buf + 2 * n;
    if (key && key != vNone) for (int64_t i = 0; i < n; i++) keys[i] = back1(key, a[i]);
    else cpy(keys, a, (size_t)n * 8);
    for (int64_t i = 0; i < n; i++)
        if (!is_int(keys[i]) && O(keys[i])->kind != K_STR) sortable(keys[i]);
    merge_sort(a, keys, ta, tk, n, reverse);
}

// reverse= of sort and sorted: from Python 3.12 any value, by its truth; before, a
// number alone, and TypeError to anything else.
static bool reversed_arg(Val reverse) {
    if (!reverse) return false;
    if (g_py_version < 0x030C0000) {
        bool small = is_int(reverse) && as_i(reverse) >= INT32_MIN
                     && as_i(reverse) <= INT32_MAX;
        if (!small && (is_int(reverse) || O(reverse)->kind != K_BOOL))
            refuse("reverse= that is no small number, before Python 3.12");
    }
    return truthy(reverse);
}
static Val list_sort(Val self, Val key, Val reverse) {
    if (kd(self) != K_LIST) no_method(self, A_sort);
    List* l = L(self);
    barrier(self);
    // CPython empties the list while it sorts; a key function that looks at it sees
    // that, and this does not copy it.
    uint32_t n = l->len;
    Val* d = l->d;
    sort_vals(d, n, key, reversed_arg(reverse));
    if (l->d != d || l->len != n) raise_msg(E_ValueError, "list modified during sort");
    return vNone;
}
Val m_sort(Val self) { USER0(A_sort); return list_sort(self, 0, 0); }
Val m_sort(Val self, Val key) { USER1(A_sort, key); return list_sort(self, key, 0); }
Val m_sort(Val self, Val key, Val rev) {
    USER2(A_sort, key, rev);
    return list_sort(self, key, rev);
}

// ------------------------------------------------------------------ set methods

static void need_set(Val self, uint32_t attr, bool mut) {
    if (kd(self) != K_SET || (mut && (O(self)->flags & F_FROZEN))) no_method(self, attr);
}
Val m_add(Val self, Val v) {
    if (RT_LIKELY(is_plain(self, K_SET) && !(O(self)->flags & F_FROZEN))) {
        set_add(self, v);
        return vNone;
    }
    USER1(A_add, v);
    need_set(self, A_add, true);
    set_add(self, v);
    return vNone;
}
Val m_discard(Val self, Val v) {
    USER1(A_discard, v);
    need_set(self, A_discard, true);
    set_discard(SE(self), v);
    return vNone;
}
Val m_union(Val self) {
    USER0(A_union);
    need_set(self, A_union, false);
    Val r = set_copy(self, O(self)->flags & F_FROZEN);      // a new object in Python
    if (O(r)->flags & F_FROZEN) O(r)->flags |= F_FID;
    return r;
}
Val m_union(Val self, Val a) {
    USER1(A_union, a);
    need_set(self, A_union, false);
    return set_method(self, a, '|');
}
Val m_union(Val self, Val a, Val b) {
    USER2(A_union, a, b);
    need_set(self, A_union, false);
    Val r = set_method(self, a, '|');
    if (b != self) set_update(r, b);        // as CPython: the set itself is passed over
    return r;
}
Val m_union_n(Val self, const Val* argv, int n) {
    { Val r_; if (user_dispatch(self, A_union, argv, n, &r_)) return r_; }
    need_set(self, A_union, false);
    Val r = set_copy(self, O(self)->flags & F_FROZEN);
    for (int i = 0; i < n; i++) if (argv[i] != self) set_update(r, argv[i]);
    if (O(r)->flags & F_FROZEN) O(r)->flags |= F_FID;
    return r;
}
Val m_update_n(Val self, const Val* argv, int n) {
    { Val r_; if (user_dispatch(self, A_update, argv, n, &r_)) return r_; }
    if (kd(self) == K_DICT) raise_msg(E_TypeError, "update expected at most 1 argument");
    need_set(self, A_update, true);
    for (int i = 0; i < n; i++) set_update(self, argv[i]);
    return vNone;
}
Val m_intersection(Val self, Val a) {
    USER1(A_intersection, a);
    need_set(self, A_intersection, false);
    return set_method(self, a, '&');
}
Val m_intersection(Val self, Val a, Val b) {
    USER2(A_intersection, a, b);
    need_set(self, A_intersection, false);
    return set_method(set_method(self, a, '&'), b, '&');
}
Val m_difference(Val self, Val a) {
    USER1(A_difference, a);
    need_set(self, A_difference, false);
    return set_method(self, a, '-');
}
Val m_difference(Val self, Val a, Val b) {
    USER2(A_difference, a, b);
    need_set(self, A_difference, false);
    // As CPython: a new set of what the first leaves, then the rest taken out of it.
    Val r = set_method(self, a, '-');
    uint8_t fl = O(r)->flags;
    O(r)->flags &= ~F_FROZEN;
    set_inplace(r, b, '-');
    O(r)->flags = fl;
    return r;
}
Val m_symmetric_difference(Val self, Val a) {
    USER1(A_symmetric_difference, a);
    need_set(self, A_symmetric_difference, false);
    return set_method(self, a, '^');
}
Val m_isdisjoint(Val self, Val a) {
    USER1(A_isdisjoint, a);
    if (kd(self) == K_VIEW && O(self)->aux != 1) {
        // The keys or the items of a dict: each member of the other is looked up, in
        // its order (dictviews_isdisjoint). Where the other is a set Python may walk
        // the shorter of the two, and the answer is the same.
        if (self == a) return mk_bool(len_slow(self) == 0);
        Iter it;
        iter_init(&it, a);
        Val v;
        while ((v = iter_next(&it))) if (contains(self, v)) return vFalse;
        return vTrue;
    }
    need_set(self, A_isdisjoint, false);
    return mk_bool(set_isdisjoint(self, a));
}
Val m_issubset(Val self, Val a) {
    USER1(A_issubset, a);
    need_set(self, A_issubset, false);
    Val o = kd(a) == K_SET ? a : set_from(a, false);
    return mk_bool(set_issubset(SE(self), SE(o)));
}
Val m_issuperset(Val self, Val a) {
    USER1(A_issuperset, a);
    need_set(self, A_issuperset, false);
    Val o = kd(a) == K_SET ? a : set_from(a, false);
    return mk_bool(set_issubset(SE(o), SE(self)));
}
Val m_intersection_update(Val self, Val a) {
    USER1(A_intersection_update, a);
    need_set(self, A_intersection_update, true);
    set_inplace(self, a, '&');
    return vNone;
}
Val m_difference_update(Val self, Val a) {
    USER1(A_difference_update, a);
    need_set(self, A_difference_update, true);
    set_inplace(self, a, '-');
    return vNone;
}
Val m_symmetric_difference_update(Val self, Val a) {
    USER1(A_symmetric_difference_update, a);
    need_set(self, A_symmetric_difference_update, true);
    set_inplace(self, a, '^');
    return vNone;
}

// ------------------------------------------------------------------ int methods

Val m_bit_length(Val self) {
    USER0(A_bit_length);
    Val x = unwrap(self);
    if (is_int(x)) {
        int64_t v = as_i(x);
        uint64_t u = v < 0 ? (uint64_t)0 - (uint64_t)v : (uint64_t)v;
        return mk_int(u ? 64 - __builtin_clzll(u) : 0);
    }
    if (kd(x) != K_BIG) no_method(self, A_bit_length);
    Big* b = (Big*)x;
    uint32_t n = O(x)->aux;
    return mk_int((int64_t)(n - 1) * 32 + (32 - __builtin_clz(b->d[n - 1])));
}
Val m_bit_count(Val self) {
    USER0(A_bit_count);
    // Python 3.9 has none: no_method says so where the Python that runs lacks it.
    if (g_py_version < 0x030A0000) no_method(self, A_bit_count);
    Val x = unwrap(self);
    if (is_int(x)) {
        int64_t v = as_i(x);
        return mk_int(
            __builtin_popcountll(v < 0 ? (uint64_t)0 - (uint64_t)v : (uint64_t)v));
    }
    if (kd(x) != K_BIG) no_method(self, A_bit_count);
    int64_t c = 0;
    for (uint32_t i = 0; i < O(x)->aux; i++) c += __builtin_popcount(((Big*)x)->d[i]);
    return mk_int(c);
}
static bool order_little(Val order) {
    // Left out, it is "big" from Python 3.11 and an error before.
    if (!order) refuse("a byte order left out");
    if (!is_kind(order, K_STR)) raise_msg(E_TypeError, "byteorder must be a str");
    if (eq(order, str_c("little"))) return true;
    if (eq(order, str_c("big"))) return false;
    raise_msg(E_ValueError, "byteorder must be either 'little' or 'big'");
}
Val m_to_bytes(Val self, Val length, Val order, Val is_signed) {
    USER3(A_to_bytes, length, order, is_signed);
    Val x = unwrap(self);
    int64_t n = to_i64(length, "length");
    bool little = order_little(order), sg = is_signed && truthy(is_signed);
    if (!is_int(x)) refuse("to_bytes of a big int");
    int64_t v = as_i(x);
    if (n < 0) raise_msg(E_ValueError, "length argument must be non-negative");
    if (v < 0 && !sg)
        raise_msg(E_OverflowError, "can't convert negative int to unsigned");
    if (n > 4096) refuse("to_bytes of a great length");
    Val r = bytes_new(0, (size_t)n);
    uint8_t* d = ((Bytes*)r)->d;
    int64_t t = v;
    for (int64_t i = 0; i < n; i++) { d[little ? i : n - 1 - i] = (uint8_t)t; t >>= 8; }
    // No bytes at all hold 0, and before Python 3.13 a signed -1 as well.
    bool fits_ = sg ? (t == 0 || t == -1)
                      && (n == 0 ? v == 0 || (v == -1 && g_py_version < 0x030D0000)
                                 : (((d[little ? n - 1 : 0] & 0x80) != 0) == (v < 0)))
                    : t == 0;
    if (!fits_) raise_msg(E_OverflowError, "int too big to convert");
    return r;
}
Val m_to_bytes(Val self, Val length, Val order) {
    return m_to_bytes(self, length, order, vFalse);
}

Val int_from_bytes(Val b, Val order, Val is_signed) {
    if (kd(b) != K_BYTES) refuse("int.from_bytes of something that is not bytes");
    bool little = order_little(order), sg = is_signed && truthy(is_signed);
    uint32_t n = O(b)->aux;
    const uint8_t* d = ((Bytes*)b)->d;
    if (n <= 7) {
        uint64_t u = 0;
        for (uint32_t i = 0; i < n; i++) u = u << 8 | d[little ? n - 1 - i : i];
        int64_t v = (int64_t)u;
        if (sg && n && (u >> (n * 8 - 1))) v -= (int64_t)1 << (n * 8);
        return mk_int(v);
    }
    uint32_t nl = (n + 3) / 4 + 1;
    uint32_t* limbs = (uint32_t*)alloc_raw((size_t)nl * 4);
    memset(limbs, 0, (size_t)nl * 4);
    for (uint32_t i = 0; i < n; i++) {
        uint8_t c = d[little ? i : n - 1 - i];
        limbs[i / 4] |= (uint32_t)c << ((i % 4) * 8);
    }
    bool negv = sg && (d[little ? n - 1 : 0] & 0x80);
    if (negv) {
        // Two's complement over n bytes.
        for (uint32_t i = n; i < nl * 4; i++)
            limbs[i / 4] |= (uint32_t)0xff << ((i % 4) * 8);
        uint64_t c = 1;
        for (uint32_t i = 0; i < nl; i++) {
            c += (uint32_t)~limbs[i];
            limbs[i] = (uint32_t)c;
            c >>= 32;
        }
    }
    return big_new(negv, limbs, nl);
}

Val m_hex(Val self) {
    USER0(A_hex);
    if (kd(self) == K_BYTES) return bytes_hex(self);
    if (kd(self) == K_FLOAT) refuse("float.hex");
    no_method(self, A_hex);
}

// ------------------------------------------------------------------ dunders by name

Val m___contains__(Val self, Val k) {
    USER1(A___contains__, k);
    return mk_bool(contains(self, k));
}
Val m___getitem__(Val self, Val k) {
    if (!is_int(self) && !t_force_base) {
        if (O(self)->tid >= TID_USER) {
            const ClassInfo* c = g_cls[O(self)->tid];
            if (c->sm[SM_GETITEM]) {
                Val av[2] = {self, k};
                return slot_call(c->sm[SM_GETITEM], 0, av, 2, 0);
            }
        }
        // A key that a dict holds, also a dict that makes what it does not hold
        // (a memo by its __missing__): found here.
        if (O(self)->kind == K_DICT) {
            Val v = dict_find(D(self), k);
            if (v) return v;
        }
    }
    return getitem_slow(self, k);
}
Val m___setitem__(Val self, Val k, Val v) { setitem_slow(self, k, v); return vNone; }
Val m___delitem__(Val self, Val k) { delitem(self, k); return vNone; }
Val m___len__(Val self) { return mk_int(len_slow(self)); }
// Which builtin values the __eq__ of a builtin answers True or False for, as ==
// does: two of one family. For any other pair it answers NotImplemented, or by a
// rule of its own (a float takes an int, an int no float).
static int eq_family(Val v) {
    if (is_int(v)) return 1;
    if (O(v)->tid >= TID_USER) return 0;
    switch (O(v)->kind) {
    case K_BIG: case K_BOOL: return 1;
    case K_STR: return 2;
    case K_BYTES: return 3;
    case K_TUPLE: return 4;
    case K_LIST: return 5;
    case K_DICT: return O(v)->tid == K_DICT ? 6 : 0;
    case K_SET: return 7;
    case K_FLOAT: return 8;
    default: return 0;
    }
}
Val m___eq__(Val self, Val o) {
    if (!is_int(self) && O(self)->tid >= TID_USER) {
        Val r = user_richcmp(self, o, 2);
        if (r) return r;
        return self == o ? vTrue : vNotImpl;
    }
    int f = eq_family(self);
    if (!f || f != eq_family(o)) refuse("__eq__ by its name between two kinds of value");
    return mk_bool(eq(self, o));
}
Val m___hash__(Val self) { return int_i64(hash(self)); }
Val m___iter__(Val self) { return iter_obj(self); }
Val m___next__(Val self) { return next_(self, 0); }
Val m___repr__(Val self) { return repr(self); }
Val m___str__(Val self) { return to_str(self); }

// ------------------------------------------------------------------ builtin functions

Val b_len(Val o) { return mk_int(len(o)); }
Val b_abs(Val x) { return abs_(x); }
Val b_bool(Val x) { return mk_bool(truthy(x)); }
Val b_int(Val x) {
    if (is_int(x)) return x;
    switch (O(x)->kind) {
    case K_BIG: return x;
    case K_BOOL: return mk_int(O(x)->aux);
    case K_INTSUB: return ((IntSub*)x)->v;
    case K_FLOAT: {
        double d = ((Float*)x)->v;
        if (d != d) raise_msg(E_ValueError, "cannot convert float NaN to integer");
        if (isinf(d))
            raise_msg(E_OverflowError, "cannot convert float infinity to integer");
        d = trunc(d);
        if (fabs(d) >= 4.0e18) refuse("int() of a float past 63 bits");
        return mk_int((int64_t)d);
    }
    case K_STR: case K_STRSUB: return int_parse(x, 10);
    case K_BYTES: refuse("int() of bytes");
    default: raise_msg(E_TypeError, "int() argument must be a string or a real number");
    }
}
Val b_int(Val x, Val base) {
    if (!base) return b_int(x);
    int64_t b = to_i64(base, "int() base must be an integer");
    if (b != 0 && (b < 2 || b > 36))
        raise_msg(E_ValueError, "int() base must be >= 2 and <= 36, or 0");
    return int_parse(x, (int)b);
}
Val b_float(Val x) {
    if (is_kind(x, K_FLOAT)) return x;
    if (is_intlike(x)) return float_new(to_double(x));
    if (is_kind(x, K_STR)) {
        // Digits and blanks of other scripts count for Python: not read here.
        if (O(x)->flags & F_WIDE) refuse("float() of a text with a character above 255");
        const char* p = cstr(x);
        uint32_t i = 0, j = slen(x);
        auto blank = [](char c) { return c == ' ' || (c >= 9 && c <= 13); };
        while (i < j && blank(p[i])) i++;
        while (j > i && blank(p[j - 1])) j--;
        {
            // The infinities and the NaN by name, in any case, with a sign or none.
            uint32_t k = i;
            bool neg = false;
            if (k < j && (p[k] == '+' || p[k] == '-')) neg = p[k++] == '-';
            auto word = [&](const char* w) {
                size_t n = strlen(w);
                if (j - k != n) return false;
                for (size_t q = 0; q < n; q++)
                    if ((p[k + q] | 0x20) != w[q]) return false;
                return true;
            };
            if (word("inf") || word("infinity"))
                return float_new(neg ? -__builtin_inf() : __builtin_inf());
            if (word("nan"))
                return float_new(neg ? -__builtin_nan("") : __builtin_nan(""));
        }
        // strtod reads more spellings than float() does, and float() some that strtod
        // does not: 1_000, and the blanks of a text that is not all ASCII. What is
        // left is a plain decimal or an error.
        char buf[400];
        if (j - i >= sizeof buf) refuse("float() of a very long text");
        for (uint32_t k = 0; k < slen(x); k++)
            if ((uint8_t)p[k] >= 128 || p[k] == '_')
                refuse("float() of a text that is not a plain decimal");
        for (uint32_t k = i; k < j; k++) {
            char c = p[k];
            if (!((c >= '0' && c <= '9') || c == '.' || c == '-' || c == '+' || c == 'e'
                  || c == 'E'))
                raise_msg(E_ValueError, "could not convert string to float");
            buf[k - i] = c;
        }
        buf[j - i] = 0;
        char* e;
        double d = strtod(buf, &e);
        if (e == buf || *e) raise_msg(E_ValueError, "could not convert string to float");
        return float_new(d);
    }
    raise_msg(E_TypeError, "float() argument must be a string or a real number");
}
Val b_str(Val x) { return to_str(x); }
Val b_repr(Val x) { return repr(x); }
static Val based(Val x, int base, const char* what) {
    if (!is_intlike(x)) raise_msg(E_TypeError, what);
    return int_to_str(x, base, true, false);
}
Val b_hex(Val x) { return based(x, 16, "'hex' wants an integer"); }
Val b_bin(Val x) { return based(x, 2, "'bin' wants an integer"); }
Val b_oct(Val x) { return based(x, 8, "'oct' wants an integer"); }
Val b_ord(Val c) {
    if (is_kind(c, K_STR) && slen(c) == 1) return mk_int(ch_at(c, 0));
    if (is_kind(c, K_BYTES) && O(c)->aux == 1) return mk_int(((Bytes*)c)->d[0]);
    raise_msg(E_TypeError, "ord() expected a character");
}
Val b_chr(Val i) {
    int64_t c = to_i64(i, "chr() wants an integer");
    if (c < 0 || c > 0x10ffff) {
        if ((c < -0x80000000ll || c > 0x7fffffffll) && g_py_version < 0x030D0000)
            raise_msg(E_OverflowError, "chr() of a number that is no C int");
        raise_msg(E_ValueError, "chr() arg not in range(0x110000)");
    }
    if (c < 256) return g_chr[c];
    uint32_t u = (uint32_t)c;
    return str_wide(&u, 1);
}
Val b_hash(Val x) {
    if (!hash_known(x))
        refuse(
            "hash() of text or of an object, which no two runs of Python answer alike");
    return int_i64(hash(x));
}
Val b_id(Val x) {
    if (is_int(x)) {
        if (as_i(x) >= -5 && as_i(x) <= 256) return mk_int(0x100000 + as_i(x) * 32);
        refuse("id() of an int");
    }
    switch (O(x)->kind) {
    case K_STR: case K_BYTES: case K_TUPLE: case K_FLOAT: case K_BIG:
        // CPython may share such a value where this keeps two, or keep two where this
        // shares one: its address says nothing the engine can stand behind.
        if (has_id(O(x))) break;
        if (O(x)->tid < TID_USER) refuse("id() of a value without identity");
        break;
    case K_WEAK:
        if (O(x)->aux == DC_FIELD) refuse("id() of a field of a dataclass");
        break;
    case K_SET:
        if ((O(x)->flags & F_FROZEN) && O(x)->tid < TID_USER && !has_id(O(x)))
            refuse("id() of a value without identity");
        break;
    default: break;
    }
    // No address of Python's is this high: a number made here never meets one that
    // came in a table.
    return mk_int((int64_t)(x >> 3) | ((int64_t)1 << 60));
}
Val b_type(Val x) { return type_of(x); }
Val b_callable(Val x) {
    if (is_int(x)) return vFalse;
    switch (O(x)->kind) {
    case K_FUNC: case K_BOUND: case K_CLASS: case K_BUILTIN: case K_PARTIAL: case K_MEMO:
        return vTrue;
    case K_WEAK:
        if (O(x)->aux >= CTX_GEN)
            refuse("whether an object the engine only carries can be called");
        return vTrue;
    default: break;
    }
    return mk_bool(O(x)->tid >= TID_USER && g_cls[O(x)->tid]->sm[SM_CALL]);
}
Val b_tuple(Val it) { return it ? tuple_from(it) : g_empty_tuple; }
Val b_list(Val it) { return it ? list_from(it) : list_new(0); }
Val b_set(Val it) { return set_from(it, false); }
Val b_frozenset(Val it) { return frozenset_of(it); }
Val b_dict(Val it) { return it ? dict_from(it) : dict_new(); }
Val b_bytes(Val x) {
    if (!x) return g_empty_bytes;
    if (is_kind(x, K_BYTES)) return x;
    if (is_intlike(x)) {
        int64_t n = to_i64(x, "bytes");
        if (n < 0) raise_msg(E_ValueError, "negative count");
        Val r = bytes_new(0, (size_t)n);
        memset(((Bytes*)r)->d, 0, (size_t)n);
        return r;
    }
    if (is_kind(x, K_STR)) raise_msg(E_TypeError, "string argument without an encoding");
    Val l = list_from(x);
    Val r = bytes_new(0, L(l)->len);
    for (uint32_t i = 0; i < L(l)->len; i++) {
        int64_t c = to_i64(L(l)->d[i], "bytes item");
        if (c < 0 || c > 255) raise_msg(E_ValueError, "bytes must be in range(0, 256)");
        ((Bytes*)r)->d[i] = (uint8_t)c;
    }
    return r;
}
Val b_sorted(Val it, Val key, Val reverse) {
    Val l = list_from(it);
    sort_vals(L(l)->d, L(l)->len, key, reversed_arg(reverse));
    return l;
}

static Val new_iter(Val (*fn)(IterObj*)) {
    IterObj* io = (IterObj*)alloc(sizeof(IterObj));
    hdr(&io->h, K_ITER, K_ITER, 0);
    memset(&io->it, 0, sizeof io->it);
    io->it.kind = IT_DONE;
    io->fn = fn; io->a = io->b = io->c = 0; io->x = 0;
    return (Val)io;
}
static IterObj* IO(Val v) { return (IterObj*)v; }
static Val sub_next(Val itv) {             // the next of an iterator value, 0 at its end
    if (O(itv)->kind == K_ITER) {
        IterObj* io = IO(itv);
        return io->fn ? io->fn(io) : iter_next(&io->it);
    }
    if (O(itv)->kind == K_GEN) return gen_next(itv);
    Iter it;
    it.o = itv; it.kind = IT_OTHER;
    return iter_next_slow(&it);
}

static Val rev_next(IterObj* io) {
    if (io->x < 0) return 0;
    Val o = io->a;
    int64_t i = io->x--;
    switch (O(o)->kind) {
    case K_LIST: if (i >= L(o)->len) { io->x = -1; return 0; } return L(o)->d[i];
    case K_TUPLE: return TU(o)->d[i];
    case K_STR: {
        uint32_t c = ch_at(o, (uint32_t)i);
        return c < 256 ? g_chr[c] : str_wide(&c, 1);
    }
    default: return mk_int(((Range*)o)->start + i * ((Range*)o)->step);
    }
}
Val b_reversed(Val x) {
    if (is_int(x)) raise_msg(E_TypeError, "argument to reversed() must be a sequence");
    if (O(x)->tid >= TID_USER && find_method(O(x)->tid, A___reversed__)) {
        Frame level;
        return callm0(x, A___reversed__);
    }
    switch (O(x)->kind) {
    case K_LIST: case K_TUPLE: case K_STR: case K_RANGE: {
        Val r = new_iter(rev_next);
        IO(r)->a = x;
        IO(r)->x = len_slow(x) - 1;
        return r;
    }
    case K_DICT: case K_VIEW: {
        // The keys, values or items as they stand now, last first.
        Val l = list_from(x);
        m_reverse(l);
        return iter_obj(l);
    }
    default: break;
    }
    raise_msg(E_TypeError, "argument to reversed() must be a sequence");
}
static Val enum_next(IterObj* io) {
    Val v = sub_next(io->a);
    if (!v) return 0;
    Val i = io->b;
    io->b = add(i, mk_int(1));
    return tuple2(i, v);
}
Val b_enumerate(Val it, Val start) {
    Val from = mk_int(0);
    if (start) {
        // Python counts in a machine word from the number start stands for: a bool
        // or an int of a subclass comes out as a plain int.
        if (!is_intlike(start))
            raise_msg(E_TypeError, "enumerate() wants an int to start from");
        Val x = unwrap(start);
        if (!is_int(x) && O(x)->kind == K_BOOL) x = mk_int(O(x)->aux);
        if (!is_int(x)) refuse("enumerate() from a long int");
        from = x;
    }
    Val r = new_iter(enum_next);
    IO(r)->a = iter_obj(it);
    IO(r)->b = from;
    return r;
}
static Val zip_next(IterObj* io) {
    Val srcs = io->a;
    uint32_t n = O(srcs)->aux;
    if (io->x) return 0;
    Val t = tuple_new(n);
    for (uint32_t i = 0; i < n; i++) {
        // Asked again after its end, Python's zip asks its first iterator again, and
        // so on: nothing is remembered of the end.
        Val v = sub_next(TU(srcs)->d[i]);
        if (!v) return 0;
        TU(t)->d[i] = v;
    }
    return t;
}
Val b_zip_n(const Val* p, int n) {
    Val r = new_iter(zip_next);
    Val t = tuple_new((uint32_t)n);
    for (int i = 0; i < n; i++) TU(t)->d[i] = iter_obj(p[i]);
    IO(r)->a = t;
    if (n == 0) IO(r)->x = 1;
    return r;
}
Val b_zip(Val a) { return b_zip_n(&a, 1); }
Val b_zip(Val a, Val b) { Val v[2] = {a, b}; return b_zip_n(v, 2); }
Val b_zip(Val a, Val b, Val c) { Val v[3] = {a, b, c}; return b_zip_n(v, 3); }
static Val map_next(IterObj* io) {
    Val v = sub_next(io->a);
    if (!v) return 0;
    if (io->c) {
        Val w = sub_next(io->c);
        if (!w) return 0;
        return back2(io->b, v, w);
    }
    return back1(io->b, v);
}
Val b_map(Val f, Val a) {
    Val r = new_iter(map_next);
    IO(r)->a = iter_obj(a); IO(r)->b = f;
    return r;
}
Val b_map(Val f, Val a, Val b) {
    Val r = b_map(f, a);
    IO(r)->c = iter_obj(b);
    return r;
}
static Val filter_next(IterObj* io) {
    Val v;
    while ((v = sub_next(io->a))) {
        bool keep = io->b == vNone ? truthy(v) : truthy(back1(io->b, v));
        if (keep != (bool)io->x) return v;
    }
    return 0;
}
Val b_filter(Val f, Val it) {
    Val r = new_iter(filter_next);
    IO(r)->a = iter_obj(it); IO(r)->b = f;
    return r;
}
Val it_filterfalse(Val f, Val it) {
    Val r = b_filter(f, it);
    IO(r)->x = 1;
    return r;
}
// Before 3.10 a range keeps a bool, or an instance of a class over int, as it was
// given, and shows it: range(True) is range(0, True) there.
static int64_t range_arg(Val a) {
    if (g_py_version < 0x030A0000 && !is_int(a)
        && (O(a)->kind == K_BOOL || O(a)->kind == K_INTSUB))
        refuse("range() of a bool or of a class over int before Python 3.10");
    return to_i64(a, "range() wants integers");
}
Val b_range(Val a) { return range_new(0, range_arg(a), 1); }
Val b_range(Val a, Val b) {
    int64_t lo = range_arg(a);
    return range_new(lo, range_arg(b), 1);
}
Val b_range(Val a, Val b, Val c) {
    int64_t st = range_arg(c);
    if (st == 0) raise_msg(E_ValueError, "range() arg 3 must not be zero");
    int64_t lo = range_arg(a);
    return range_new(lo, range_arg(b), st);
}
Val b_iter(Val o) { return iter_obj(o); }
Val b_next(Val it) { return next_(it, 0); }
Val b_next(Val it, Val dflt) { return next_(it, dflt); }
Val b_sum(Val it, Val start) {
    Val acc = start ? start : mk_int(0);
    if (is_kind(acc, K_STR)) raise_msg(E_TypeError, "sum() can't sum strings");
    if (is_kind(acc, K_BYTES) || is_kind(acc, K_BYTEARRAY))
        raise_msg(E_TypeError, "sum() can't sum bytes");
    // From 3.12 Python adds floats with a correction carried along: not done here.
    bool corrected = g_py_version >= 0x030C0000;
    Iter i;
    iter_init(&i, it);
    Val v;
    while ((v = iter_next(&i))) {
        if (corrected && is_kind(acc, K_FLOAT) && is_kind(v, K_FLOAT))
            refuse("sum() of floats, which Python adds with a correction from 3.12 on");
        acc = add(acc, v);
    }
    return acc;
}
Val b_sum(Val it) { return b_sum(it, 0); }

static Val extreme(Val it, Val key, Val dflt, bool want_max) {
    Iter i;
    iter_init(&i, it);
    Val best = 0, bk = 0, v;
    bool keyed = key && key != vNone;
    while ((v = iter_next(&i))) {
        Val k = keyed ? back1(key, v) : v;
        if (!best || (want_max ? lt(bk, k) : lt(k, bk))) { best = v; bk = k; }
    }
    if (!best) {
        if (dflt) return dflt;
        raise_msg(E_ValueError, want_max ? "max() iterable argument is empty"
                                         : "min() iterable argument is empty");
    }
    return best;
}
Val b_min_kd(Val it, Val key, Val dflt) { return extreme(it, key, dflt, false); }
Val b_max_kd(Val it, Val key, Val dflt) { return extreme(it, key, dflt, true); }
Val b_min(Val it) { return extreme(it, 0, 0, false); }
Val b_max(Val it) { return extreme(it, 0, 0, true); }
Val b_min_n(const Val* p, int n, Val key) {
    bool keyed = key && key != vNone;
    Val best = p[0], bk = keyed ? back1(key, p[0]) : p[0];
    for (int i = 1; i < n; i++) {
        Val k = keyed ? back1(key, p[i]) : p[i];
        if (lt(k, bk)) { best = p[i]; bk = k; }
    }
    return best;
}
Val b_max_n(const Val* p, int n, Val key) {
    bool keyed = key && key != vNone;
    Val best = p[0], bk = keyed ? back1(key, p[0]) : p[0];
    for (int i = 1; i < n; i++) {
        Val k = keyed ? back1(key, p[i]) : p[i];
        if (lt(bk, k)) { best = p[i]; bk = k; }
    }
    return best;
}
Val b_min(Val a, Val b) { return lt(b, a) ? b : a; }
Val b_max(Val a, Val b) { return lt(a, b) ? b : a; }
Val b_min(Val a, Val b, Val c) { Val v[3] = {a, b, c}; return b_min_n(v, 3, 0); }
Val b_max(Val a, Val b, Val c) { Val v[3] = {a, b, c}; return b_max_n(v, 3, 0); }
Val b_any(Val it) {
    Iter i;
    iter_init(&i, it);
    Val v;
    while ((v = iter_next(&i))) if (truthy(v)) return vTrue;
    return vFalse;
}
Val b_all(Val it) {
    Iter i;
    iter_init(&i, it);
    Val v;
    while ((v = iter_next(&i))) if (!truthy(v)) return vFalse;
    return vTrue;
}
Val b_divmod(Val a, Val b) { return divmod_(a, b); }
Val b_pow(Val a, Val b) { return pow_(a, b); }
Val b_round(Val x) {
    if (is_intlike(x)) return unwrap(x);
    if (is_kind(x, K_FLOAT)) {
        double d = ((Float*)x)->v;
        if (d != d) raise_msg(E_ValueError, "cannot convert float NaN to integer");
        if (isinf(d))
            raise_msg(E_OverflowError, "cannot convert float infinity to integer");
        double r = nearbyint(d);        // to even, as the default rounding mode has it
        if (fabs(r) >= 4.0e18) refuse("round() of a float past 63 bits");
        return mk_int((int64_t)r);
    }
    raise_msg(E_TypeError, "type doesn't define __round__ method");
}
Val b_round(Val x, Val nd) {
    if (!nd || nd == vNone) return b_round(x);
    if (is_intlike(x) && to_i64(nd, "ndigits") >= 0) return unwrap(x);
    refuse("round() to a number of digits");
}
Val b_isinstance(Val o, Val cls) { return mk_bool(isinstance_(o, cls)); }
Val b_issubclass(Val c, Val cls) {
    if (!is_kind(c, K_CLASS))
        raise_msg(E_TypeError, "issubclass() arg 1 must be a class");
    if (is_kind(cls, K_TUPLE)) {
        Frame level;
        for (uint32_t i = 0; i < O(cls)->aux; i++)
            if (truthy(b_issubclass(c, TU(cls)->d[i]))) return vTrue;
        return vFalse;
    }
    if (!is_kind(cls, K_CLASS))
        raise_msg(E_TypeError, "issubclass() arg 2 must be a class");
    int a = (int)O(c)->aux, b = (int)O(cls)->aux;
    if (a == b) return vTrue;
    if (b == K_INT && a == K_BOOL) return vTrue;
    if (b < TID_USER && g_cls[a]
        && g_cls[a]->kind
               == (b == K_INT   ? K_INTSUB
                   : b == K_STR ? K_STRSUB
                                : b)
        && a >= TID_USER && b != K_INST)
        return vTrue;
    return mk_bool(issubclass_tid(a, b));
}
Val b_getattr(Val o, Val name) { return getattr_dyn(o, name, 0); }
Val b_getattr(Val o, Val name, Val dflt) { return getattr_dyn(o, name, dflt); }
Val b_setattr(Val o, Val name, Val v) { setattr_dyn(o, name, v); return vNone; }
Val b_hasattr(Val o, Val name) {
    uint32_t a = attr_id(name);
    if (!a) refuse("an attribute by a name the program does not write");
    return mk_bool(hasattr_(o, a));
}
Val b_intern(Val s) {
    if (!is_kind(s, K_STR)) raise_msg(E_TypeError, "intern() argument must be str");
    return intern(s);
}
Val b_object() { return inst_new(39); }
Val b_vars(Val o) { refuse("vars()"); }

// ------------------------------------------------------------------ functools

Val fn_partial(const Val* argv, int n, Val kwnames) {
    int nk = kwnames ? (int)O(kwnames)->aux : 0, np = n - nk;
    if (np < 1) raise_msg(E_TypeError, "partial() takes at least 1 argument");
    Partial* p = (Partial*)alloc(sizeof(Partial));
    hdr(&p->h, K_PARTIAL, K_PARTIAL, 0);
    p->func = argv[0];
    p->args = tuple_of(argv + 1, (uint32_t)(np - 1));
    p->kw = 0;
    if (nk) {
        p->kw = dict_new();
        for (int j = 0; j < nk; j++) dict_set(D(p->kw), TU(kwnames)->d[j], argv[np + j]);
    }
    if (is_kind(p->func, K_PARTIAL)) refuse("a partial of a partial");
    return (Val)p;
}

Val partial_make() {
    Partial* p = (Partial*)alloc(sizeof(Partial));
    hdr(&p->h, K_PARTIAL, K_PARTIAL, 0);
    p->func = vNone; p->args = g_empty_tuple; p->kw = 0;
    return (Val)p;
}
void partial_fill(Val pv, Val func, Val args, Val kw) {
    Partial* p = (Partial*)pv;
    p->func = func; p->args = args; p->kw = kw;
}

Val partial_call(Val pv, const Val* argv, int n, Val kwnames) {
    Frame level;            // the partial is a call of its own to CPython
    Partial* p = (Partial*)pv;
    uint32_t na = O(p->args)->aux;
    int nk = kwnames ? (int)O(kwnames)->aux : 0, np = n - nk;
    uint32_t pk = p->kw ? D(p->kw)->used : 0;
    if (na + n + pk > 60) refuse("a partial call with more than 60 arguments");
    Val av[64];
    cpy(av, TU(p->args)->d, (size_t)na * 8);
    cpy(av + na, argv, (size_t)np * 8);
    if (!pk) {
        cpy(av + na + np, argv + np, (size_t)nk * 8);
        return callkw(p->func, av, (int)na + n, kwnames);
    }
    // The partial's own keywords first, a call's keyword of the same name replacing it.
    Val merged = dict_copy(p->kw);
    for (int j = 0; j < nk; j++) dict_set(D(merged), TU(kwnames)->d[j], argv[np + j]);
    Dict* d = D(merged);
    Val names = tuple_new(d->used);
    uint32_t j = 0;
    for (uint32_t i = 0; i < d->n; i++) {
        if (!d->e[i].k) continue;
        TU(names)->d[j] = intern(d->e[i].k);
        av[na + np + j] = d->e[i].v;
        j++;
    }
    return callkw(p->func, av, (int)(na + np + j), names);
}

// lru_cache. The key is functools' own: the lone argument where it is exactly an int or
// a str, the tuple of the arguments otherwise. Entries live in a table of their own,
// in the order they were last used; a bounded cache drops the one used longest ago.
struct MEnt { Val key, val; int64_t h; int32_t prev, next; };
struct Memo {
    Obj h;
    int64_t maxsize;            // -1: no bound
    MEnt* e; int32_t* idx;
    uint32_t n, cap, mask, used;
    int32_t head, tail, free_;  // least and most recently used; the free list
    uint64_t hits, misses;
};

Val memo_new(int64_t maxsize) {
    enter_perm();
    Memo* m = (Memo*)alloc(sizeof(Memo));
    hdr(&m->h, K_MEMO, K_MEMO, 0);
    leave_perm();
    m->maxsize = maxsize;
    m->e = 0; m->idx = 0; m->n = m->cap = m->mask = m->used = 0;
    m->head = m->tail = m->free_ = -1;
    m->hits = m->misses = 0;
    return (Val)m;
}

Val memo_key1(Val a) {
    if (is_int(a)) return a;
    uint8_t k = O(a)->kind;
    if ((k == K_STR || k == K_BIG) && O(a)->tid < TID_USER) return a;
    return tuple1(a);
}

static RT_INLINE uint32_t mslot(int64_t h) {
    return (uint32_t)(((uint64_t)h * 0x9E3779B97F4A7C15ull) >> 32);
}

static void memo_touch(Memo* m, int32_t i) {
    if (m->maxsize < 0 || m->tail == i) return;
    MEnt* e = &m->e[i];
    if (e->prev >= 0) m->e[e->prev].next = e->next; else m->head = e->next;
    if (e->next >= 0) m->e[e->next].prev = e->prev;
    e->prev = m->tail; e->next = -1;
    m->e[m->tail].next = i;
    m->tail = i;
}

static void memo_rehash(Memo* m, uint32_t cap) {
    uint32_t sz = 16;
    while (sz < cap * 2) sz <<= 1;
    m->e = (MEnt*)realloc(m->e, (size_t)cap * sizeof(MEnt));
    free(m->idx);
    m->idx = (int32_t*)malloc((size_t)sz * 4);
    if (!m->e || !m->idx) refuse("out of memory");
    memset(m->idx, 0xff, (size_t)sz * 4);
    m->mask = sz - 1; m->cap = cap;
    for (uint32_t i = 0; i < m->n; i++) {
        if (!m->e[i].key) continue;
        uint32_t s = mslot(m->e[i].h) & m->mask;
        while (m->idx[s] >= 0) s = (s + 1) & m->mask;
        m->idx[s] = (int32_t)i;
    }
}

static int32_t memo_find(Memo* m, Val key, int64_t h) {
    if (!m->mask) return -1;
    uint32_t s = mslot(h) & m->mask;
    for (;;) {
        int32_t j = m->idx[s];
        if (j == -1) return -1;
        if (j >= 0 && m->e[j].h == h && item_eq(m->e[j].key, key)) return j;
        s = (s + 1) & m->mask;
    }
}

Val memo_get(Val mv, Val key) {
    Memo* m = (Memo*)mv;
    int32_t i = memo_find(m, key, hash(key));
    if (i < 0) { m->misses++; return 0; }
    m->hits++;
    memo_touch(m, i);
    return m->e[i].val;
}

static void memo_unindex(Memo* m, int32_t i) {
    uint32_t s = mslot(m->e[i].h) & m->mask;
    while (m->idx[s] != i) s = (s + 1) & m->mask;
    m->idx[s] = -2;
}

void memo_put(Val mv, Val key, Val v) {
    Memo* m = (Memo*)mv;
    if (m->maxsize == 0) return;
    int64_t h = hash(key);
    // The call that computed `v` may have filled the same key itself (recursion).
    int32_t have = memo_find(m, key, h);
    if (have >= 0) return;
    int32_t i;
    if (m->maxsize > 0 && (int64_t)m->used >= m->maxsize) {
        i = m->head;                    // the one used longest ago makes room
        memo_unindex(m, i);
        m->head = m->e[i].next;
        if (m->head >= 0) m->e[m->head].prev = -1; else m->tail = -1;
        m->used--;
    } else if (m->free_ >= 0) {
        i = m->free_;
        m->free_ = m->e[i].next;
    } else {
        if (m->n == m->cap) memo_rehash(m, m->cap ? m->cap * 2 : 16);
        i = (int32_t)m->n++;
    }
    MEnt* e = &m->e[i];
    e->key = key; e->val = v; e->h = h;
    e->prev = m->tail; e->next = -1;
    if (m->tail >= 0) m->e[m->tail].next = i; else m->head = i;
    m->tail = i;
    m->used++;
    uint32_t s = mslot(h) & m->mask;
    while (m->idx[s] >= 0) s = (s + 1) & m->mask;
    m->idx[s] = i;
    // Deleted marks only pile up in a bounded cache: rebuild the index now and then.
    if (m->maxsize > 0 && (++m->h.aux & 0xfff) == 0) memo_rehash(m, m->cap);
}

void memo_clear(Val mv) {
    Memo* m = (Memo*)mv;
    if (m->idx) memset(m->idx, 0xff, ((size_t)m->mask + 1) * 4);
    m->n = m->used = 0;
    m->head = m->tail = m->free_ = -1;
    m->hits = m->misses = 0;
}
Val m_cache_clear(Val self) {
    USER0(A_cache_clear);
    if (kd(self) != K_MEMO) no_method(self, A_cache_clear);
    memo_clear(self);
    return vNone;
}
// What the collector needs of a memo: its live entries.
void memo_entries(Val mv, MEnt** e, uint32_t* n) {
    *e = ((Memo*)mv)->e;
    *n = ((Memo*)mv)->n;
}

// ------------------------------------------------------------------ bisect, heapq

static void bis_bounds(Val a, Val lo, Val hi, Val key, int64_t* l, int64_t* h) {
    if (key && g_py_version < 0x030A0000) refuse("bisect with a key before Python 3.10");
    // What is read by a place in a row. Python asks whether it is one before it
    // reads (from 3.12 on) or as it reads: a dict or a set never is.
    switch (kind_of(a)) {
    case K_LIST: case K_TUPLE: case K_RANGE: case K_ARRAY: case K_STR: case K_BYTES:
    case K_DEQUE:
        break;
    default: refuse("bisect in something that is no list");
    }
    *l = lo ? to_i64(lo, "lo") : 0;
    if (*l < 0) raise_msg(E_ValueError, "lo must be non-negative");
    *h = hi && hi != vNone ? to_i64(hi, "hi") : len(a);
    // The module in C reads -1 as a hi left out, the one in Python as it stands.
    if (hi && hi != vNone && *h == -1) refuse("bisect with a hi of -1");
}
Val bisect_right(Val a, Val x, Val lo, Val hi, Val key) {
    int64_t l, h;
    bis_bounds(a, lo, hi, key, &l, &h);
    bool keyed = key && key != vNone;
    while (l < h) {
        int64_t mid = (l + h) / 2;
        Val item = getitem(a, mk_int(mid));
        if (lt(x, keyed ? back1(key, item) : item)) h = mid; else l = mid + 1;
    }
    return mk_int(l);
}
Val bisect_left(Val a, Val x, Val lo, Val hi, Val key) {
    int64_t l, h;
    bis_bounds(a, lo, hi, key, &l, &h);
    bool keyed = key && key != vNone;
    while (l < h) {
        int64_t mid = (l + h) / 2;
        Val item = getitem(a, mk_int(mid));
        if (lt(keyed ? back1(key, item) : item, x)) l = mid + 1; else h = mid;
    }
    return mk_int(l);
}
Val bisect_insort(Val a, Val x, Val lo, Val hi, Val key) {
    Val kx = key && key != vNone ? back1(key, x) : x;
    Val i = bisect_right(a, kx, lo, hi, key);
    return m_insert(a, i, x);
}

static void sift_down(List* l, int64_t start, int64_t pos) {
    Val item = l->d[pos];
    while (pos > start) {
        int64_t parent = (pos - 1) >> 1;
        Val p = l->d[parent];
        if (!lt(item, p)) break;
        l->d[pos] = p;
        pos = parent;
    }
    l->d[pos] = item;
}
static void sift_up(List* l, int64_t pos) {
    int64_t end = l->len, start = pos;
    Val item = l->d[pos];
    int64_t child = 2 * pos + 1;
    while (child < end) {
        int64_t right = child + 1;
        if (right < end && !lt(l->d[child], l->d[right])) child = right;
        l->d[pos] = l->d[child];
        pos = child;
        child = 2 * pos + 1;
    }
    l->d[pos] = item;
    sift_down(l, start, pos);
}
static List* heap_list(Val h) {
    if (!is_plain(h, K_LIST)) raise_msg(E_TypeError, "heap argument must be a list");
    barrier(h);
    return L(h);
}
Val heap_push(Val h, Val x) {
    List* l = heap_list(h);
    list_push(h, x);
    sift_down(l, 0, l->len - 1);
    return vNone;
}
Val heap_pop(Val h) {
    List* l = heap_list(h);
    if (!l->len) raise_msg(E_IndexError, "index out of range");
    Val last = l->d[--l->len];
    if (!l->len) return last;
    Val r = l->d[0];
    l->d[0] = last;
    sift_up(l, 0);
    return r;
}
Val heap_heapify(Val h) {
    List* l = heap_list(h);
    for (int64_t i = (int64_t)l->len / 2 - 1; i >= 0; i--) sift_up(l, i);
    return vNone;
}
Val heap_replace(Val h, Val x) {
    List* l = heap_list(h);
    if (!l->len) raise_msg(E_IndexError, "index out of range");
    Val r = l->d[0];
    l->d[0] = x;
    sift_up(l, 0);
    return r;
}

// ------------------------------------------------------------------ itertools

static Val chain_next(IterObj* io) {
    for (;;) {
        if (io->b) {
            Val v = sub_next(io->b);
            if (v) return v;
            io->b = 0;
        }
        Val nxt = sub_next(io->a);
        if (!nxt) return 0;
        io->b = iter_obj(nxt);
    }
}
Val it_chain_from_iterable(Val it) {
    Val r = new_iter(chain_next);
    IO(r)->a = iter_obj(it);
    return r;
}
Val it_chain(const Val* argv, int n) {
    return it_chain_from_iterable(tuple_of(argv, (uint32_t)n));
}
static Val repeat_next(IterObj* io) {
    if (io->x == 0) return 0;
    if (io->x > 0) io->x--;
    return io->a;
}
Val it_repeat(Val x, Val n) {
    Val r = new_iter(repeat_next);
    IO(r)->a = x;
    IO(r)->x = n ? to_i64(n, "repeat count") : -1;
    if (n && IO(r)->x < 0) IO(r)->x = 0;
    return r;
}
static Val compress_next(IterObj* io) {
    for (;;) {
        Val v = sub_next(io->a);
        if (!v) return 0;
        Val s = sub_next(io->b);
        if (!s) return 0;
        if (truthy(s)) return v;
    }
}
Val it_compress(Val a, Val b) {
    Val r = new_iter(compress_next);
    IO(r)->a = iter_obj(a); IO(r)->b = iter_obj(b);
    return r;
}

// itertools.islice. `cnt` items were taken from the iterator under it, the next to
// hand on is number `next`, and none at `stop` or after (-1: no stop).
struct ISlice { IterObj io; int64_t next, stop, step, cnt; };
static Val islice_next(IterObj* io) {
    // As islice_next of itertoolsmodule.c takes them: once the stop is reached,
    // nothing more is asked of the iterator under it.
    ISlice* s = (ISlice*)io;
    Val it = io->a;
    if (!it) return 0;
    while (s->cnt < s->next) {
        if (!sub_next(it)) { io->a = 0; return 0; }
        s->cnt++;
    }
    if (s->stop != -1 && s->cnt >= s->stop) { io->a = 0; return 0; }
    Val v = sub_next(it);
    if (!v) { io->a = 0; return 0; }
    s->cnt++;
    int64_t old = s->next;
    s->next = (int64_t)((uint64_t)s->next + (uint64_t)s->step);
    if (s->next < old || (s->stop != -1 && s->next > s->stop)) s->next = s->stop;
    return v;
}
// A count given to islice: false where Python finds no index in it.
static bool islice_count(Val v, int64_t* out) {
    v = unwrap(v);
    if (is_int(v)) { *out = as_i(v); return true; }
    if (O(v)->kind == K_BOOL) { *out = O(v)->aux; return true; }
    if (O(v)->kind == K_BIG) refuse("islice with a count past 2**62");
    if (O(v)->kind == K_INST)
        refuse("islice with a count that is an object of the program");
    return false;
}
Val it_islice(Val it, Val a, Val b, Val c) {
    static const char STOP[] = "Stop argument for islice() must be None or an integer: "
                               "0 <= x <= sys.maxsize.";
    static const char BOTH[] = "Indices for islice() must be None or an integer: "
                               "0 <= x <= sys.maxsize.";
    int64_t start = 0, stop = -1, step = 1;
    if (!b && !c) {
        if (a != vNone && (!islice_count(a, &stop) || stop == -1))
            raise_msg(E_ValueError, STOP);
    } else {
        if (a != vNone && !islice_count(a, &start)) start = -1;
        if (b && b != vNone && (!islice_count(b, &stop) || stop == -1))
            raise_msg(E_ValueError, STOP);
    }
    if (start < 0 || stop < -1) raise_msg(E_ValueError, BOTH);
    if (c && c != vNone && !islice_count(c, &step)) step = -1;
    if (step < 1)
        raise_msg(E_ValueError, "Step for islice() must be a positive integer or None.");
    Val under = iter_obj(it);
    ISlice* s = (ISlice*)alloc(sizeof(ISlice));
    hdr(&s->io.h, K_ITER, K_ITER, 0);
    memset(&s->io.it, 0, sizeof s->io.it);
    s->io.it.kind = IT_DONE;
    s->io.fn = islice_next; s->io.a = under; s->io.b = s->io.c = 0; s->io.x = 0;
    s->next = start; s->stop = stop; s->step = step; s->cnt = 0;
    return (Val)s;
}

// ------------------------------------------------------------------ collections

Val defaultdict_new(Val factory) {
    if (!factory) factory = vNone;
    if (factory != vNone && b_callable(factory) != vTrue)
        raise_msg(E_TypeError, "first argument must be callable or None");
    DefDict* d = (DefDict*)alloc(sizeof(DefDict));
    memset(d, 0, sizeof(DefDict));
    hdr(&d->d.h, TID_DEFAULTDICT, K_DICT, 0);
    d->factory = factory;
    return (Val)d;
}
Val defdict_missing(Val d, Val key) {
    Val f = ((DefDict*)d)->factory;
    if (f == vNone) raise_key(key);
    Val v = back0(f);
    dict_set(D(d), key, v);
    return v;
}
Val counter_new(Val it) {
    Dict* d = (Dict*)alloc(sizeof(Dict));
    memset(d, 0, sizeof(Dict));
    hdr(&d->h, TID_COUNTER, K_DICT, 0);
    if (it && it != vNone) counter_update((Val)d, it);
    return (Val)d;
}
// Counter.update: the counts of a mapping are added, the items of anything else
// are counted.
void counter_update(Val c, Val other) {
    if (other == vNone) return;
    Dict* d = D(c);
    if (is_kind(other, K_DICT)) {
        if (!d->used) { dict_update(c, other); return; }
        Dict* s = D(other);
        for (uint32_t i = 0; i < s->n; i++) {
            if (!s->e[i].k) continue;
            Val k = s->e[i].k, v = s->e[i].v;
            Val old = dict_find(d, k);
            dict_set(d, k, add(v, old ? old : mk_int(0)));
        }
        return;
    }
    switch (kd(other)) {
    case K_LIST:
    case K_TUPLE:
    case K_SET:
    case K_STR:
    case K_BYTES:
    case K_ITER:
    case K_GEN:
    case K_VIEW: case K_RANGE:
        break;
    default:
        // An object of the program may be a mapping to Python, by a base the engine
        // does not follow.
        refuse("Counter.update with something that may be a mapping");
    }
    Iter it;
    iter_init(&it, other);
    Val k;
    while ((k = iter_next(&it))) {
        Val old = dict_find(d, k);
        dict_set(d, k, add(old ? old : mk_int(0), mk_int(1)));
    }
}
Val m_most_common(Val self, Val n) {
    if (kd(self) != K_DICT || O(self)->tid != TID_COUNTER) no_method(self, A_most_common);
    // sorted(self.items(), key=itemgetter(1), reverse=True), and its first n: what
    // heapq.nlargest is documented to equal.
    Val items = list_from(view_new(self, 2));
    sort_vals(L(items)->d, L(items)->len, itemgetter_new(mk_int(1)), true);
    if (!n || n == vNone) return items;
    int64_t k;
    if (is_int(n)) k = as_i(n);
    else if (O(n)->kind == K_BOOL) k = O(n)->aux;
    else refuse("most_common with a count that is no int");
    if (k <= 0) return list_new(0);
    if ((uint64_t)k >= L(items)->len) return items;
    return list_of(L(items)->d, (uint32_t)k);
}
Val m_most_common(Val self) { return m_most_common(self, 0); }

// ------------------------------------------------------------------ copy

Val copy_copy(Val x) {
    if (is_int(x)) return x;
    Obj* o = O(x);
    const ClassInfo* c = o->tid >= TID_USER ? g_cls[o->tid] : 0;
    if (c) {
        // Python copies an object as it would pickle it and read it back: through
        // whatever its class says of its state, and an exception by making it anew.
        static const char* const hooks[] = {
            "__copy__", "__reduce_ex__", "__reduce__", "__getstate__", "__setstate__",
            "__getnewargs__", "__getnewargs_ex__", 0};
        for (int i = 0; hooks[i]; i++)
            if (find_method(o->tid, attr_id(str_c(hooks[i]))))
                refuse("copy.copy of an object whose class says how it is copied");
        if (c->cflags & CF_EXC) refuse("copy.copy of an exception");
        // What the instance was given beside its slots is a dict of its own in the
        // copy too (Python updates the new __dict__ from the old one).
        int16_t xo = g_rows[A___jd_extra__ * NTID + o->tid];
        switch (o->kind) {
        case K_INST: {
            Val r = inst_new(o->tid);
            cpy(((Inst*)r)->s, ((Inst*)x)->s, c->size - 8);
            if (xo && *(Val*)((char*)r + xo))
                *(Val*)((char*)r + xo) = dict_copy(*(Val*)((char*)r + xo));
            return r;
        }
        case K_TUPLE: return x;
        case K_LIST: case K_DICT: {
            // As pickle would make it: a new instance with no __init__, what the old
            // one's __dict__ holds, then each item appended, or stored under its key.
            // A class with its own __new__, append, __iter__, items or __setitem__
            // is asked there, in an order not followed here.
            if (c->ovr || find_method(o->tid, A___new__))
                refuse("copy.copy of a container whose class has its own way in");
            size_t head = o->kind == K_LIST ? sizeof(List) : sizeof(Dict);
            Val r = inst_new(o->tid);
            cpy((char*)r + head, (char*)x + head, c->size - head);
            if (xo && *(Val*)((char*)r + xo))
                *(Val*)((char*)r + xo) = dict_copy(*(Val*)((char*)r + xo));
            if (o->kind == K_LIST) list_extend(r, x);
            else dict_update(r, x);
            return r;
        }
        default: refuse("copy.copy of an instance of a set subclass");
        }
    }
    switch (o->kind) {
    case K_LIST: return list_of(L(x)->d, L(x)->len);
    case K_DICT:
        if (o->tid >= E_END) return coll_copy(x);
        return dict_copy(x);
    case K_SET: return (o->flags & F_FROZEN) ? x : set_copy(x, false);
    case K_NONE:
    case K_BOOL:
    case K_BIG:
    case K_FLOAT:
    case K_STR:
    case K_BYTES:
    case K_TUPLE:
    case K_FUNC: case K_CLASS: case K_RANGE: case K_BUILTIN:
        return x;
    default: refuse("copy.copy of this kind of object");
    }
}
Val copy_deepcopy(Val x) { refuse("copy.deepcopy"); }

// dataclasses.replace(o, name=value, ...): the class called with every field.
Val dc_replace(Val o, const Val* vals, const uint32_t* attrs, int n) {
    if (is_int(o) || O(o)->tid < TID_USER || !(g_cls[O(o)->tid]->cflags & CF_DATACLASS))
        raise_msg(E_TypeError, "replace() should be called on dataclass instances");
    const ClassInfo* c = g_cls[O(o)->tid];
    if (c->nfields > 60) refuse("a dataclass with more than 60 fields");
    Val av[64];
    Val names = tuple_new(c->nfields);
    for (uint32_t i = 0; i < c->nfields; i++) {
        TU(names)->d[i] = attr_name(c->fields[i]);
        Val v = 0;
        for (int j = 0; j < n; j++) if (attrs[j] == c->fields[i]) v = vals[j];
        av[i] = v ? v : getattr(o, c->fields[i]);
    }
    for (int j = 0; j < n; j++) {
        bool known = false;
        for (uint32_t i = 0; i < c->nfields; i++)
            if (attrs[j] == c->fields[i]) known = true;
        if (!known)
            raise_msg(E_TypeError, "replace() got an unexpected keyword argument");
    }
    return new_instance(O(o)->tid, av, (int)c->nfields, names);
}

// A dataclass's __dataclass_fields__: one dict for each class, made when it is first
// asked for, its fields by name. Of a Field the engine has the name and no more.
static Val g_dc_fields[NTID];
Val dc_fields_dict(int tid) {
    const ClassInfo* c = g_cls[tid];
    if (c->cflags & CF_PSEUDO) refuse("the fields of a dataclass with a ClassVar");
    if (!g_dc_fields[tid]) {
        enter_perm();
        Val d = dict_new();
        for (uint32_t i = 0; i < c->nfields; i++) {
            Val name = attr_name(c->fields[i]);
            dict_set(D(d), name, dc_field_new(name));
        }
        leave_perm();
        g_dc_fields[tid] = d;
    }
    return g_dc_fields[tid];
}
Val dc_fields_tuple(Val o) {
    int tid = -1;
    if (!is_int(o)) {
        if (O(o)->kind == K_CLASS) tid = (int)O(o)->aux;
        else tid = O(o)->tid;
    }
    if (tid < TID_USER || !(g_cls[tid]->cflags & CF_DATACLASS))
        raise_msg(E_TypeError, "must be called with a dataclass type or instance");
    return b_tuple(view_new(dc_fields_dict(tid), 1));
}

Val weakref_new(Val o) {
    Weak* w = (Weak*)alloc(sizeof(Weak));
    hdr(&w->h, K_WEAK, K_WEAK, 0);
    w->o = o;
    return (Val)w;
}

// ------------------------------------------------------------------ deque (the plain
// uses)

Val deque_new(Val it, Val maxlen) {
    if (maxlen && maxlen != vNone) refuse("a deque with a maxlen");
    Val l = it ? list_from(it) : list_new(8);
    // A deque is a list here: popleft moves the rest, which the short ones bear.
    Val d = list_of(L(l)->d, L(l)->len);
    O(d)->kind = K_DEQUE; O(d)->tid = K_DEQUE;
    return d;
}
Val deque_method(Val self, uint32_t attr, const Val* av, int n) {
    List* l = L(self);
    barrier(self);
    // Every change is counted, for the ones that read it while it changes
    // (lib_iter_next). All of these are changes to CPython's count as well.
    l->h.aux++;
    switch (attr) {
    case A_append:
        if (l->len == l->cap) list_grow(l);
        l->d[l->len++] = av[0];
        return vNone;
    case A_appendleft:
        if (l->len == l->cap) list_grow(l);
        mov(l->d + 1, l->d, (size_t)l->len * 8);
        l->d[0] = av[0];
        l->len++;
        return vNone;
    case A_pop:
        if (!l->len) raise_msg(E_IndexError, "pop from an empty deque");
        return l->d[--l->len];
    case A_popleft: {
        if (!l->len) raise_msg(E_IndexError, "pop from an empty deque");
        Val v = l->d[0];
        mov(l->d, l->d + 1, (size_t)(l->len - 1) * 8);
        l->len--;
        return v;
    }
    case A_extend: {
        Iter it;
        iter_init(&it, av[0]);
        Val v;
        while ((v = iter_next(&it))) {
            if (l->len == l->cap) list_grow(l);
            l->d[l->len++] = v;
        }
        return vNone;
    }
    case A_clear: l->len = 0; return vNone;
    }
    refuse("a deque method the engine does not have");
}
Val m_popleft(Val self) {
    USER0(A_popleft);
    if (kd(self) != K_DEQUE) no_method(self, A_popleft);
    return deque_method(self, A_popleft, 0, 0);
}
Val m_appendleft(Val self, Val v) {
    USER1(A_appendleft, v);
    if (kd(self) != K_DEQUE) no_method(self, A_appendleft);
    return deque_method(self, A_appendleft, &v, 1);
}

// ------------------------------------------------------------------ the rarer kinds

Val array_item(Val a, Val k);
int64_t struct_size(Val s);

Val lib_getitem(Val o, Val k) {
    switch (O(o)->kind) {
    case K_ARRAY: return array_item(o, k);
    case K_DEQUE: return L(o)->d[index_of(k, L(o)->len, "deque")];
    case K_MATCH: return match_getitem(o, k);
    case K_CLASS: refuse("a subscripted class");
    default: break;
    }
    raise_msg(E_TypeError, "object is not subscriptable");
}
void lib_setitem(Val o, Val k, Val v) {
    if (O(o)->kind == K_DEQUE) {
        barrier(o);
        L(o)->d[index_of(k, L(o)->len, "deque")] = v;
        return;
    }
    raise_msg(E_TypeError, "object does not support item assignment");
}
int64_t lib_len(Val o) {
    if (O(o)->kind == K_DEQUE) return L(o)->len;
    if (O(o)->kind == K_ARRAY) return ((Array*)o)->len;
    raise_msg(E_TypeError, "object has no len()");
}
bool lib_contains(Val o, Val item, bool* known) { *known = false; return false; }
bool lib_iter_init(Iter* it, Val o) {
    if (O(o)->kind == K_DEQUE) {
        it->kind = IT_DEQUE; it->i = 0; it->n = L(o)->len; it->ver = O(o)->aux;
        return true;
    }
    if (O(o)->kind == K_ARRAY) { it->kind = IT_ARRAY; it->i = 0; return true; }
    return false;
}
Val lib_iter_next(Iter* it) {
    if (it->kind == IT_DEQUE) {
        // As CPython's: a deque changed since the reading began ends it with an
        // error, also where nothing was left to read.
        if (O(it->o)->aux != it->ver)
            raise_msg(E_RuntimeError, "deque mutated during iteration");
        if (it->i < it->n) return L(it->o)->d[it->i++];
        return 0;
    }
    if (it->kind == IT_ARRAY) {             // by index, as Python's does
        if (it->i < (int64_t)((Array*)it->o)->len) return array_get(it->o, it->i++);
        return 0;
    }
    return 0;
}

// The attributes of builtin objects, and their methods as values.
Val re_attr(Val o, uint32_t attr);     // rt_re.cpp
bool kind_has_method(uint8_t kind, bool frozen, uint32_t attr);     // rt_dispatch.inc

Val builtin_getattr(Val o, uint32_t attr) {
    uint8_t k = kd(o);
    switch (k) {
    case K_REGEX: case K_MATCH: {
        Val v = re_attr(o, attr);
        if (v) return v;
        break;
    }
    case K_RANGE:
        if (attr == A_start) return mk_int(((Range*)o)->start);
        if (attr == A_stop) return mk_int(((Range*)o)->stop);
        if (attr == A_step) return mk_int(((Range*)o)->step);
        break;
    case K_SLICE:
        if (attr == A_start) return ((Slice*)o)->a;
        if (attr == A_stop) return ((Slice*)o)->b;
        if (attr == A_step) return ((Slice*)o)->c;
        break;
    case K_FUNC:
        if (attr == A___name__ || attr == A___qualname__)
            return str_c(((Func*)o)->fi->name);
        if (attr == A___doc__ || attr == A___module__)
            refuse("an attribute of a function");
        break;
    case K_BOUND:
        if (attr == A___self__) return ((Bound*)o)->self;
        if (attr == A___func__ && !is_int(((Bound*)o)->func)) return ((Bound*)o)->func;
        break;
    case K_PARTIAL:
        if (attr == A_func) return ((Partial*)o)->func;
        if (attr == A_args) return ((Partial*)o)->args;
        if (attr == A_keywords) return ((Partial*)o)->kw ? ((Partial*)o)->kw : dict_new();
        break;
    case K_WEAK:
        if (O(o)->aux == DC_FIELD && attr == A_name) return ((Weak*)o)->o;
        break;
    case K_DICT:
        if (O(o)->tid == TID_DEFAULTDICT && attr == A_default_factory)
            return ((DefDict*)o)->factory;
        break;
    case K_INT: case K_BIG: case K_BOOL: case K_INTSUB:
        if (attr == A_real || attr == A_numerator) return unwrap(o);
        if (attr == A_imag) return mk_int(0);
        if (attr == A_denominator) return mk_int(1);
        break;
    default: break;
    }
    if (attr == A___class__) return type_of(o);
    if (k == K_INTSUB) k = K_INT;
    if (k == K_STRSUB) k = K_STR;
    if (k == K_BIG || k == K_BOOL) k = K_INT;
    if (kind_has_method(k, k == K_SET && (O(o)->flags & F_FROZEN), attr)) {
        // One that the Python that runs has not got yet (int.bit_count before 3.10).
        if (!py_may_have(o, attr)) return 0;
        return bound_new(o, mk_int(attr));
    }
    if (py_may_have(o, attr))
        refuse("an attribute of a builtin type that the engine does not have");
    return 0;
}

// The arguments of a call that names some of them, in the order of `names`: those by
// position first, `most` of them at the most, then the named ones. 0 for one not
// given. False where the call is not one the signature takes.
static bool bind_named(const Val* argv, int n, Val kwnames, const char* const* names,
                       int nnames, int most, Val* out) {
    int nk = kwnames ? (int)O(kwnames)->aux : 0, np = n - nk;
    if (np > most || np > nnames) return false;
    for (int i = 0; i < nnames; i++) out[i] = i < np ? argv[i] : 0;
    for (int j = 0; j < nk; j++) {
        const char* k = cstr(TU(kwnames)->d[j]);
        int i = 0;
        while (i < nnames && strcmp(names[i], k)) i++;
        if (i == nnames || out[i]) return false;
        out[i] = argv[np + j];
    }
    return true;
}

Val native_call(Val f, const Val* argv, int n, Val kwnames) {
    switch (O(f)->kind) {
    case K_BUILTIN: return call_builtin((int)O(f)->aux, argv, n, kwnames);
    case K_WEAK:
        if (O(f)->aux == GET_ATTR || O(f)->aux == GET_ITEM) {
            if (n != 1 || kwnames) raise_msg(E_TypeError, "a getter takes one argument");
            return O(f)->aux == GET_ATTR ? getattr_dyn(argv[0], ((Weak*)f)->o, 0)
                                         : getitem(argv[0], ((Weak*)f)->o);
        }
        if (O(f)->aux) break;       // a context manager, a decoder: not called
        if (n) raise_msg(E_TypeError, "a weak reference takes no arguments");
        return ((Weak*)f)->o;
    default: break;
    }
    refuse("a call of an object the engine cannot call");
}

static Val g_builtin_objs[512];
Val builtin_obj(int id) {
    if (id < 0 || id >= 512) refuse("no such builtin");
    if (!g_builtin_objs[id]) {
        enter_perm();
        Builtin* b = (Builtin*)alloc(sizeof(Builtin));
        hdr(&b->h, K_BUILTIN, K_BUILTIN, (uint32_t)id);
        leave_perm();
        g_builtin_objs[id] = (Val)b;
    }
    return g_builtin_objs[id];
}

// A builtin type called as a function: int(x), list(it), str(x)...
Val call_builtin_type(int tid, const Val* argv, int n, Val kwnames) {
    if (kwnames && O(kwnames)->aux) {
        if (tid == K_DICT) {
            int nk = (int)O(kwnames)->aux, np = n - nk;
            if (np > 1) raise_msg(E_TypeError, "dict expected at most 1 argument");
            Val d = np ? dict_from(argv[0]) : dict_new();
            for (int j = 0; j < nk; j++) dict_set(D(d), TU(kwnames)->d[j], argv[np + j]);
            return d;
        }
        refuse("a builtin type called with keywords");
    }
    // How many arguments each is followed with: fewer or more is an error to Python,
    // or a form of the call that is not written here (str(b, encoding)).
    int least = 0, most = 1;
    switch (tid) {
    case K_INT: case K_BIG: most = 2; break;
    case K_RANGE: case K_SLICE: least = 1; most = 3; break;
    case 37: case K_CLASS: least = 1; break;
    case 39: most = 0; break;
    default: break;
    }
    if (n < least || n > most)
        refuse("a builtin class called with a number of arguments that is not followed");
    Val a = n > 0 ? argv[0] : 0;
    switch (tid) {
    case K_INT: case K_BIG:
        if (n == 0) return mk_int(0);
        return n == 1 ? b_int(a) : b_int(a, argv[1]);
    case K_BOOL: return n ? b_bool(a) : vFalse;
    case K_FLOAT: return n ? b_float(a) : float_new(0.0);
    case K_STR: return n ? to_str(a) : g_empty_str;
    case K_BYTES: return b_bytes(a);
    case K_TUPLE: return b_tuple(a);
    case K_LIST: return b_list(a);
    case K_DICT: return b_dict(a);
    case K_SET: return set_from(a, false);
    case TID_DEFAULTDICT:
        if (n > 1) refuse("a defaultdict made with what it holds");
        return defaultdict_new(a);
    case TID_COUNTER:
        if (n > 1) raise_msg(E_TypeError, "Counter expected at most 1 argument");
        return counter_new(a);
    case 38: return frozenset_of(a);
    case 39: return b_object();
    case K_RANGE:
        return n == 1   ? b_range(a)
               : n == 2 ? b_range(a, argv[1])
                        : b_range(a, argv[1], argv[2]);
    case 37: case K_CLASS:
        if (n == 1) return type_of(a);
        break;
    case K_SLICE:
        return slice_new(n > 1 ? a : vNone, n > 1 ? argv[1] : (n ? a : vNone),
                         n > 2 ? argv[2] : vNone);
    default: break;
    }
    refuse("a builtin type the engine cannot construct");
}

void lib_init() {}

}  // namespace rt

#include "rt_dispatch.inc"
