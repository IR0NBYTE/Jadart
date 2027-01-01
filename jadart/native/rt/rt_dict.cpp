// dict and set.
//
// A dict keeps its entries in the order they were put in and finds them through an
// index of entry numbers; a dict of eight entries or fewer has no index and is scanned.
//
// A set is CPython's own table, slot for slot: the same sizes, the same probes, the same
// hashes for ints, tuples of ints and None, and so the same order when it is listed. The
// lifter leans on that order for sets of numbers without saying so (keep.settled), and a
// set here must list them as CPython does.
#include "rt_int.h"

namespace rt {

static const int32_t IX_EMPTY = -1, IX_DUMMY = -2;
// aux: bit 0, some key is neither an interned str nor a small int; above it, how many
// index slots were marked deleted since the index was built.
enum { D_MIXED = 1 };

static RT_INLINE bool key_is_id(Val k) {
    return is_int(k) || (O(k)->kind == K_STR && (O(k)->flags & F_INTERNED));
}

static RT_INLINE uint32_t mix(int64_t h) {
    return (uint32_t)(((uint64_t)h * 0x9E3779B97F4A7C15ull) >> 32);
}

// The index is probed from the low 32 bits of the hash, which is what an entry keeps.
static RT_INLINE uint32_t index_hash(uint32_t h32) { return mix((int64_t)h32); }

Val dict_new() {
    Dict* d = (Dict*)alloc(sizeof(Dict));
    hdr(&d->h, K_DICT, K_DICT, 0);
    d->used = d->n = d->cap = d->mask = 0;
    d->e = 0; d->hs = 0; d->idx = 0; d->ver = 0; d->wm = 0;
    return (Val)d;
}

static void dict_alloc(Dict* d, uint32_t cap, DEnt** e, uint32_t** hs, int32_t** idx,
                       uint32_t* mask) {
    bool perm = d->h.flags & F_PERM;
    if (perm) enter_perm();
    char* p = (char*)alloc_raw((size_t)cap * 20);
    *e = (DEnt*)p;
    *hs = (uint32_t*)(p + (size_t)cap * 16);
    *mask = 0; *idx = 0;
    if (cap > 8) {
        uint32_t sz = 16;
        while (sz < cap * 2) sz <<= 1;
        *idx = (int32_t*)alloc_raw((size_t)sz * 4);
        memset(*idx, 0xff, (size_t)sz * 4);
        *mask = sz - 1;
    }
    if (perm) leave_perm();
}

static void dict_resize(Dict* d, uint32_t cap) {
    DEnt* e; uint32_t* hs; int32_t* idx; uint32_t mask;
    if (cap > 0x3fffffff) refuse("a dict too large");
    dict_alloc(d, cap, &e, &hs, &idx, &mask);
    uint32_t j = 0;
    for (uint32_t i = 0; i < d->n; i++) {
        if (!d->e[i].k) continue;
        e[j] = d->e[i]; hs[j] = d->hs[i];
        if (mask) {
            uint32_t s = index_hash(hs[j]) & mask;
            while (idx[s] != IX_EMPTY) s = (s + 1) & mask;
            idx[s] = (int32_t)j;
        }
        j++;
    }
    d->e = e; d->hs = hs; d->idx = idx; d->mask = mask; d->cap = cap; d->n = j;
    d->wm = 0;
    d->h.aux &= D_MIXED;
}

Val dict_new_sized(uint32_t n) {
    Val d = dict_new();
    if (n) dict_resize(D(d), n < 8 ? 8 : n);
    return d;
}

static void dict_grow(Dict* d) {
    uint32_t cap = d->cap;
    if (cap == 0) cap = 8;
    else if ((uint64_t)d->used * 3 >= (uint64_t)cap * 2) cap *= 2;
    dict_resize(d, cap);
}

// The entry number of `k`, or -1. `slot` gets its place in the index where there is one.
static int64_t find(Dict* d, Val k, int64_t h, uint32_t* slot) {
    uint32_t h32 = (uint32_t)h;
    DEnt* e = d->e;
    if (d->mask == 0) {
        uint32_t n = d->n;
        for (uint32_t i = 0; i < n; i++) if (e[i].k == k) return i;
        if (!(d->h.aux & D_MIXED) && key_is_id(k)) return -1;
        uint32_t* hs = d->hs;
        for (uint32_t i = 0; i < n; i++)
            if (hs[i] == h32 && e[i].k && item_eq(e[i].k, k)) return i;
        return -1;
    }
    uint32_t mask = d->mask, s = index_hash(h32) & mask;
    for (;;) {
        int32_t j = d->idx[s];
        if (j == IX_EMPTY) return -1;
        if (j >= 0 && (e[j].k == k || (d->hs[j] == h32 && item_eq(e[j].k, k)))) {
            if (slot) *slot = s;
            return j;
        }
        s = (s + 1) & mask;
    }
}

int64_t dict_find_ix(Dict* d, Val k, int64_t h) { return find(d, k, h, 0); }

// What dict_find leaves: a key whose hash takes a call,
static RT_NOINLINE Val dict_find_any(Dict* d, Val k) {
    int64_t ix = find(d, k, hash(k), 0);
    return ix < 0 ? 0 : d->e[ix].v;
}
// a small dict none of whose keys is the object looked for,
static RT_NOINLINE Val dict_scan_more(Dict* d, Val k) {
    int64_t h;
    if (!hash_quick(k, &h)) h = hash(k);
    uint32_t h32 = (uint32_t)h, n = d->n;
    for (uint32_t i = 0; i < n; i++)
        if (d->hs[i] == h32 && d->e[i].k && item_eq(d->e[i].k, k)) return d->e[i].v;
    return 0;
}
// and the walk through the index from the slot where a key of the same hash is met.
static RT_NOINLINE Val dict_probe_more(Dict* d, Val k, uint32_t h32, uint32_t s) {
    uint32_t mask = d->mask;
    for (;;) {
        int32_t j = d->idx[s];
        if (j == IX_EMPTY) return 0;
        if (j >= 0 && (d->e[j].k == k || (d->hs[j] == h32 && item_eq(d->e[j].k, k))))
            return d->e[j].v;
        s = (s + 1) & mask;
    }
}

// The value of a key, or 0. Most keys are small ints and strs whose hash is known,
// and most are found as the very object that was put in, or not at all: those are
// answered here, in a function that calls nothing and so keeps nothing.
Val dict_find(Dict* d, Val k) {
#ifdef RT_COUNT
    COUNT(dict_find);
    if (d->mask == 0) COUNT(dict_find_small);
    if (d->h.flags & F_PERM) COUNT(dict_find_const);
    if (is_int(k)) COUNT(dict_find_int);
    else if (O(k)->kind == K_STR) COUNT(dict_find_str);
    else if (O(k)->kind == K_TUPLE) COUNT(dict_find_tuple);
    else COUNT(dict_find_other);
#endif
    const DEnt* e = d->e;
    if (d->mask == 0) {
        uint32_t n = d->n;
        for (uint32_t i = 0; i < n; i++) if (e[i].k == k) return e[i].v;
        // Where every key is a small int or an interned str, and so is what is
        // looked for, equal keys are one object.
        if (n == 0 || (!(d->h.aux & D_MIXED) && key_is_id(k))) return 0;
        return dict_scan_more(d, k);
    }
    int64_t h;
    if (!hash_quick(k, &h)) return dict_find_any(d, k);
    uint32_t h32 = (uint32_t)h, mask = d->mask, s = index_hash(h32) & mask;
    const int32_t* idx = d->idx;
    const uint32_t* hs = d->hs;
    for (;;) {
        int32_t j = idx[s];
        if (j == IX_EMPTY) return 0;
        if (j >= 0) {
            if (e[j].k == k) return e[j].v;
            if (hs[j] == h32 && ((d->h.aux & D_MIXED) || !key_is_id(k)))
                return dict_probe_more(d, k, h32, s);
        }
        s = (s + 1) & mask;
    }
}

void dict_set(Dict* d, Val k, Val v) {
    barrier((Val)d);
    int64_t h = hash(k);
    int64_t ix = find(d, k, h, 0);
    if (ix >= 0) {
        d->e[ix].v = v;
        if ((uint32_t)ix < d->wm) d->wm = (uint32_t)ix;
        return;
    }
    if (d->n == d->cap) dict_grow(d);
    else if (d->mask
             && ((uint64_t)d->n + (d->h.aux >> 1)) * 3 >= ((uint64_t)d->mask + 1) * 2)
        dict_resize(d, d->cap);         // too few empty index slots left to stop a probe
    uint32_t j = d->n++;
    d->e[j].k = k; d->e[j].v = v;
    d->hs[j] = (uint32_t)h;
    d->used++; d->ver++;
    if (!key_is_id(k)) d->h.aux |= D_MIXED;
    if (d->mask) {
        uint32_t mask = d->mask, s = index_hash((uint32_t)h) & mask;
        while (d->idx[s] >= 0) s = (s + 1) & mask;
        // A deleted slot is taken only where nothing empty was passed before it,
        // which here is always: the probe stops at the first slot that is not live.
        d->idx[s] = (int32_t)j;
    }
}

void dict_set_new(Val d, Val k, Val v) { dict_set(D(d), k, v); }

bool dict_del(Dict* d, Val k) {
    barrier((Val)d);
    uint32_t slot = 0;
    int64_t ix = find(d, k, hash(k), &slot);
    if (ix < 0) return false;
    d->e[ix].k = 0; d->e[ix].v = 0; d->hs[ix] = 0;
    d->used--; d->ver++;
    if (d->mask) { d->idx[slot] = IX_DUMMY; d->h.aux += 2; }
    while (d->n && !d->e[d->n - 1].k) {
        // The tail is given back, so that popitem and a refill stay cheap. Its index
        // slots are already marked deleted.
        d->n--;
    }
    if (d->wm > d->n) d->wm = d->n;
    return true;
}

Val dict_pop(Dict* d, Val k) {
    uint32_t slot = 0;
    int64_t ix = find(d, k, hash(k), &slot);
    if (ix < 0) return 0;
    barrier((Val)d);
    Val v = d->e[ix].v;
    d->e[ix].k = 0; d->e[ix].v = 0; d->hs[ix] = 0;
    d->used--; d->ver++;
    if (d->mask) { d->idx[slot] = IX_DUMMY; d->h.aux += 2; }
    while (d->n && !d->e[d->n - 1].k) d->n--;
    if (d->wm > d->n) d->wm = d->n;
    return v;
}

void dict_clear(Dict* d) {
    barrier((Val)d);
    d->used = d->n = d->cap = d->mask = 0;
    d->e = 0; d->hs = 0; d->idx = 0; d->wm = 0;
    d->h.aux &= ~(uint32_t)D_MIXED;
    d->ver++;
}

// A copy with the same keys in the same order, of the plain type.
Val dict_copy(Val src) {
    Dict* s = D(src);
    Val nd = dict_new();
    Dict* d = D(nd);
    if (!s->used) return nd;
    uint32_t cap = s->used < 8 ? 8 : s->used + (s->used >> 3);
    DEnt* e; uint32_t* hs; int32_t* idx; uint32_t mask;
    dict_alloc(d, cap, &e, &hs, &idx, &mask);
    uint32_t j = 0;
    if (s->used == s->n) {
        cpy(e, s->e, (size_t)s->n * 16);
        cpy(hs, s->hs, (size_t)s->n * 4);
        j = s->n;
    } else {
        for (uint32_t i = 0; i < s->n; i++) {
            if (!s->e[i].k) continue;
            e[j] = s->e[i]; hs[j] = s->hs[i]; j++;
        }
    }
    if (mask) {
        for (uint32_t i = 0; i < j; i++) {
            uint32_t sl = index_hash(hs[i]) & mask;
            while (idx[sl] != IX_EMPTY) sl = (sl + 1) & mask;
            idx[sl] = (int32_t)i;
        }
    }
    d->e = e; d->hs = hs; d->idx = idx; d->mask = mask; d->cap = cap;
    d->n = d->used = j;
    d->h.aux |= s->h.aux & D_MIXED;
    return nd;
}

bool dict_eq(Val a, Val b) {
    Dict* x = D(a); Dict* y = D(b);
    if (x->used != y->used) return false;
    for (uint32_t i = 0; i < x->n; i++) {
        if (!x->e[i].k) continue;
        Val v = dict_find(y, x->e[i].k);
        if (!v || (v != x->e[i].v && !eq(v, x->e[i].v))) return false;
    }
    return true;
}

void dict_update(Val dv, Val other) {
    Dict* d = D(dv);
    if (is_kind(other, K_DICT)) {
        Dict* s = D(other);
        if ((O(dv)->flags & F_OVR) || (O(other)->flags & F_OVR)) {
            // A subclass with its own __setitem__ is filled by plain insertion all the
            // same: dict.update never calls an override.
        }
        for (uint32_t i = 0; i < s->n; i++)
            if (s->e[i].k) dict_set(d, s->e[i].k, s->e[i].v);
        return;
    }
    Iter it;
    iter_init(&it, other);
    Val a, b;
    if (!is_int(other) && O(other)->tid >= TID_USER
        && find_method(O(other)->tid, A_keys)) {
        Frame level;
        Val keys = callm0(other, A_keys);
        iter_init(&it, keys);
        while ((a = iter_next(&it))) dict_set(d, a, getitem(other, a));
        return;
    }
    while (iter_next2(&it, &a, &b)) dict_set(d, a, b);
}

// {**x} and f(**x) take what has keys(), where dict.update takes pairs as well.
static bool keyed(Val other) {
    if (is_kind(other, K_DICT)) return true;
    return !is_int(other) && O(other)->tid >= TID_USER
           && find_method(O(other)->tid, A_keys);
}

void dict_update_map(Val dv, Val other) {
    if (!keyed(other)) raise_msg(E_TypeError, "object is not a mapping");
    dict_update(dv, other);
}

void kw_put(Val kwargs, Val name, Val v) {
    if (is_int(name) || O(name)->kind != K_STR)
        raise_msg(E_TypeError, "keywords must be strings");
    if (dict_find(D(kwargs), name))
        raise_msg(E_TypeError, "got multiple values for keyword argument");
    dict_set(D(kwargs), name, v);
}

void kw_merge(Val kwargs, Val other) {
    // What is not a plain dict is asked for its keys and then for each value, with
    // calls of the program in between: not followed.
    if (!is_kind(other, K_DICT) || O(other)->tid >= TID_USER)
        refuse("** of something that is no plain dict");
    Dict* s = D(other);
    for (uint32_t i = 0; i < s->n; i++)
        if (s->e[i].k) kw_put(kwargs, s->e[i].k, s->e[i].v);
}

Val dict_merge_new(Val a, Val b) {
    Val d = dict_copy(a);
    dict_update(d, b);
    return d;
}

Val dict_from(Val it) {
    if (is_kind(it, K_DICT)) return dict_copy(it);
    Val d = dict_new();
    dict_update(d, it);
    return d;
}

// ------------------------------------------------------------------ set

static const int LINEAR_PROBES = 9, PERTURB_SHIFT = 5;
#define DUMMY ((Val)&o_dummy)

Val set_new(bool frozen) {
    Set* s = (Set*)alloc(sizeof(Set));
    hdr(&s->h, K_SET, K_SET, 0);
    if (frozen) s->h.flags |= F_FROZEN;
    s->fill = s->used = 0; s->mask = 7; s->t = s->small; s->fhash = -1;
    s->ver = 0; s->finger = 0;
    memset(s->small, 0, sizeof s->small);
    return (Val)s;
}

static void insert_clean(SEnt* table, uint64_t mask, Val key, int64_t h) {
    uint64_t perturb = (uint64_t)h;
    uint64_t i = (uint64_t)h & mask;
    for (;;) {
        SEnt* e = &table[i];
        if (!e->k) { e->k = key; e->h = h; return; }
        if (i + LINEAR_PROBES <= mask) {
            for (int j = 0; j < LINEAR_PROBES; j++) {
                e++;
                if (!e->k) { e->k = key; e->h = h; return; }
            }
        }
        perturb >>= PERTURB_SHIFT;
        i = (i * 5 + 1 + perturb) & mask;
    }
}

void set_resize(Set* s, int64_t minused) {
    uint64_t newsize = 8;
    while (newsize <= (uint64_t)minused) newsize <<= 1;
    if (newsize > ((uint64_t)1 << 30)) refuse("a set too large");
    SEnt* old = s->t;
    uint64_t oldmask = s->mask;
    SEnt copy[8];
    SEnt* nt;
    if (newsize == 8) {
        nt = s->small;
        if (nt == old) {
            if (s->fill == s->used) return;
            cpy(copy, old, sizeof copy);
            old = copy;
        }
    } else {
        bool perm = s->h.flags & F_PERM;
        if (perm) enter_perm();
        nt = (SEnt*)alloc_raw(newsize * sizeof(SEnt));
        if (perm) leave_perm();
    }
    memset(nt, 0, newsize * sizeof(SEnt));
    s->mask = newsize - 1;
    s->t = nt;
    s->fill = s->used;
    for (uint64_t i = 0; i <= oldmask; i++) {
        SEnt* e = &old[i];
        if (e->k && e->k != DUMMY) insert_clean(nt, s->mask, e->k, e->h);
    }
}

static RT_INLINE bool key_eq(Val a, Val b) { return item_eq(a, b); }

SEnt* set_find(Set* s, Val key, int64_t h) {
    uint64_t perturb = (uint64_t)h, mask = s->mask;
    uint64_t i = (uint64_t)h & mask;
    for (;;) {
        SEnt* e = &s->t[i];
        int probes = (i + LINEAR_PROBES <= mask) ? LINEAR_PROBES : 0;
        do {
            if (e->h == 0 && !e->k) return 0;
            if (e->h == h && e->k != DUMMY && key_eq(e->k, key)) return e;
            e++;
        } while (probes--);
        perturb >>= PERTURB_SHIFT;
        i = (i * 5 + 1 + perturb) & mask;
    }
}

static RT_NOINLINE bool set_has_any(Set* s, Val key) {
    return set_find(s, key, hash(key)) != 0;
}
static RT_NOINLINE bool set_has_more(Set* s, Val key, int64_t h) {
    return set_find(s, key, h) != 0;
}

// Whether a set holds a key. Where the key is a small int or a str whose hash is
// known, and the slot it belongs in holds the very object or nothing, that is the
// answer, with no call; set_find() walks on from there otherwise.
bool set_has(Set* s, Val key) {
    int64_t h;
    if (!hash_quick(key, &h)) return set_has_any(s, key);
    const SEnt* e = &s->t[(uint64_t)h & s->mask];
    if (e->k == key) return true;
    if (e->h == 0 && !e->k) return false;
    return set_has_more(s, key, h);
}

void set_add_h(Set* s, Val key, int64_t h) {
    uint64_t perturb = (uint64_t)h, mask = s->mask;
    uint64_t i = (uint64_t)h & mask;
    SEnt* freeslot = 0;
    SEnt* e;
    for (;;) {
        e = &s->t[i];
        int probes = (i + LINEAR_PROBES <= mask) ? LINEAR_PROBES : 0;
        do {
            if (e->h == 0 && !e->k) goto unused;
            if (e->h == h) {
                if (e->k != DUMMY && key_eq(e->k, key)) return;
            } else if (e->h == -1 && e->k == DUMMY) {
                freeslot = e;
            }
            e++;
        } while (probes--);
        perturb >>= PERTURB_SHIFT;
        i = (i * 5 + 1 + perturb) & mask;
    }
unused:
    s->ver++;
    // Python 3.9 walks past the slots members have left and takes the first one
    // never used; from 3.10 the last one left on the way is taken again.
    if (freeslot && g_py_version >= 0x030A0000) {
        s->used++;
        freeslot->k = key; freeslot->h = h;
        return;
    }
    s->fill++; s->used++;
    e->k = key; e->h = h;
    if ((uint64_t)s->fill * 5 < mask * 3) return;
    set_resize(s, s->used > 50000 ? (int64_t)s->used * 2 : (int64_t)s->used * 4);
}

void set_add(Val sv, Val k) {
    barrier(sv);
    set_add_h(SE(sv), k, hash(k));
}

bool set_discard(Set* s, Val k) {
    SEnt* e = set_find(s, k, hash(k));
    if (!e) return false;
    barrier((Val)s);
    e->k = DUMMY; e->h = -1;
    s->used--; s->ver++;
    return true;
}

static bool set_discard_h(Set* s, Val k, int64_t h) {
    SEnt* e = set_find(s, k, h);
    if (!e) return false;
    e->k = DUMMY; e->h = -1;
    s->used--; s->ver++;
    return true;
}

void set_clear(Set* s) {
    barrier((Val)s);
    memset(s->small, 0, sizeof s->small);
    s->fill = s->used = 0; s->mask = 7; s->t = s->small; s->fhash = -1;
    s->ver++;
}

void set_merge(Set* so, Set* other) {
    if (other == so || other->used == 0) return;
    if (((uint64_t)so->fill + other->used) * 5 >= so->mask * 3)
        set_resize(so, ((int64_t)so->used + other->used) * 2);
    so->ver++;
    if (so->fill == 0 && so->mask == other->mask && other->fill == other->used) {
        for (uint64_t i = 0; i <= other->mask; i++) {
            if (other->t[i].k) so->t[i] = other->t[i];
        }
        so->fill = other->fill; so->used = other->used;
        return;
    }
    if (so->fill == 0) {
        so->fill = other->used; so->used = other->used;
        for (uint64_t i = 0; i <= other->mask; i++) {
            SEnt* e = &other->t[i];
            if (e->k && e->k != DUMMY) insert_clean(so->t, so->mask, e->k, e->h);
        }
        return;
    }
    for (uint64_t i = 0; i <= other->mask; i++) {
        SEnt* e = &other->t[i];
        if (e->k && e->k != DUMMY) set_add_h(so, e->k, e->h);
    }
}

void set_update(Val sv, Val it) {
    Set* so = SE(sv);
    barrier(sv);
    if (!is_int(it) && O(it)->kind == K_SET) { set_merge(so, SE(it)); return; }
    if (is_plain(it, K_DICT) && O(it)->tid == K_DICT) {
        Dict* d = D(it);
        if (((uint64_t)so->fill + d->used) * 5 >= so->mask * 3)
            set_resize(so, ((int64_t)so->used + d->used) * 2);
        for (uint32_t i = 0; i < d->n; i++)
            if (d->e[i].k) set_add_h(so, d->e[i].k, hash(d->e[i].k));
        return;
    }
    Iter iter;
    iter_init(&iter, it);
    Val k;
    while ((k = iter_next(&iter))) set_add_h(so, k, hash(k));
}

Val set_from(Val it, bool frozen) {
    if (frozen && it && !is_int(it) && O(it)->kind == K_SET && O(it)->tid == K_SET
        && (O(it)->flags & F_FROZEN))
        return it;
    Val s = set_new(frozen);
    if (it) set_update(s, it);
    return s;
}

// A frozenset that Python makes anew wherever this code runs: one object there for
// this one here (F_FID), so `is` and id() have an answer.
static RT_INLINE Val fresh(Val s) {
    if (O(s)->flags & F_FROZEN) O(s)->flags |= F_FID;
    return s;
}

// frozenset(it) as a call. A frozenset comes back itself; anything else gives a new
// object, but that Python 3.9 has one empty frozenset for all such calls.
Val frozenset_of(Val it) {
    Val s = set_from(it, true);
    if (s != it && (g_py_version >= 0x030A0000 || SE(s)->used)) O(s)->flags |= F_FID;
    return s;
}

Val set_copy(Val src, bool frozen) {
    Val s = set_new(frozen);
    set_merge(SE(s), SE(src));
    return s;
}

// A set display. Three or more elements that are all constants are, in CPython, a
// frozenset constant merged into an empty set, which sizes the table otherwise than
// adding them one by one does.
Val set_display(const Val* p, uint32_t n, bool all_const) {
    COUNT(set_display);
    Val s = set_new(false);
    if (all_const && n >= 3) {
        Val fs = set_new(true);
        for (uint32_t i = 0; i < n; i++) set_add_h(SE(fs), p[i], hash(p[i]));
        set_merge(SE(s), SE(fs));
        return s;
    }
    for (uint32_t i = 0; i < n; i++) set_add_h(SE(s), p[i], hash(p[i]));
    return s;
}

bool set_issubset(Set* a, Set* b) {
    if (a->used > b->used) return false;
    for (uint64_t i = 0; i <= a->mask; i++) {
        SEnt* e = &a->t[i];
        if (e->k && e->k != DUMMY && !set_find(b, e->k, e->h)) return false;
    }
    return true;
}

Val set_pop(Set* s) {
    if (s->used == 0) {
        Val m = str_c("pop from an empty set");
        raise(exc_new(E_KeyError, &m, 1));
    }
    barrier((Val)s);
    SEnt* e = s->t + (s->finger & s->mask);
    SEnt* limit = s->t + s->mask;
    while (!e->k || e->k == DUMMY) {
        e++;
        if (e > limit) e = s->t;
    }
    Val k = e->k;
    e->k = DUMMY; e->h = -1;
    s->used--; s->ver++;
    s->finger = (uint32_t)(e - s->t + 1);
    return k;
}

static bool as_set_ok(Val v) { return !is_int(v) && O(v)->kind == K_SET; }

static Val intersection(Val a, Val b, bool frozen) {
    Set* so = SE(a);
    if (a == b) return set_copy(a, frozen);
    Val r = set_new(frozen);
    if (as_set_ok(b)) {
        Set* other = SE(b);
        if (other->used > so->used) { Set* t = so; so = other; other = t; }
        for (uint64_t i = 0; i <= other->mask; i++) {
            SEnt* e = &other->t[i];
            if (e->k && e->k != DUMMY && set_find(so, e->k, e->h))
                set_add_h(SE(r), e->k, e->h);
        }
        return r;
    }
    Iter it;
    iter_init(&it, b);
    Val k;
    while ((k = iter_next(&it))) {
        int64_t h = hash(k);
        if (set_find(so, k, h)) set_add_h(SE(r), k, h);
    }
    return r;
}

static void difference_update(Set* so, Val b) {
    if ((Val)so == b) { set_clear(so); return; }
    if (as_set_ok(b)) {
        Set* other = SE(b);
        if ((other->used >> 3) > so->used) other = SE(intersection((Val)so, b, false));
        for (uint64_t i = 0; i <= other->mask; i++) {
            SEnt* e = &other->t[i];
            if (e->k && e->k != DUMMY) set_discard_h(so, e->k, e->h);
        }
    } else {
        Iter it;
        iter_init(&it, b);
        Val k;
        while ((k = iter_next(&it))) set_discard_h(so, k, hash(k));
    }
    if ((uint64_t)(so->fill - so->used) <= so->mask / 4) return;
    set_resize(so, so->used > 50000 ? (int64_t)so->used * 2 : (int64_t)so->used * 4);
}

static Val difference(Val a, Val b, bool frozen) {
    Set* so = SE(a);
    int64_t other_size;
    bool isdict = is_kind(b, K_DICT) && O(b)->tid == K_DICT;
    if (as_set_ok(b)) other_size = SE(b)->used;
    else if (isdict) other_size = D(b)->used;
    else {
        Val r = set_copy(a, frozen);
        difference_update(SE(r), b);
        return r;
    }
    if ((so->used >> 2) > other_size) {
        Val r = set_copy(a, frozen);
        difference_update(SE(r), b);
        return r;
    }
    Val r = set_new(frozen);
    for (uint64_t i = 0; i <= so->mask; i++) {
        SEnt* e = &so->t[i];
        if (!e->k || e->k == DUMMY) continue;
        bool in = isdict ? dict_find_ix(D(b), e->k, e->h) >= 0
                         : set_find(SE(b), e->k, e->h) != 0;
        if (!in) set_add_h(SE(r), e->k, e->h);
    }
    return r;
}

static void symdiff_update(Set* so, Val b) {
    if (is_kind(b, K_DICT) && O(b)->tid == K_DICT) {
        Dict* d = D(b);
        for (uint32_t i = 0; i < d->n; i++) {
            if (!d->e[i].k) continue;
            int64_t h = hash(d->e[i].k);
            if (!set_discard_h(so, d->e[i].k, h)) set_add_h(so, d->e[i].k, h);
        }
        return;
    }
    Set* other = as_set_ok(b) ? SE(b) : SE(set_from(b, false));
    if (other == so) { set_clear(so); return; }
    for (uint64_t i = 0; i <= other->mask; i++) {
        SEnt* e = &other->t[i];
        if (!e->k || e->k == DUMMY) continue;
        if (!set_discard_h(so, e->k, e->h)) set_add_h(so, e->k, e->h);
    }
}

static Val intersection(Val a, Val b, bool frozen);
static void difference_update(Set* so, Val b);

// A keys or an items view: the two that have the operators of a set.
static RT_INLINE bool set_view(Val v) { return is_kind(v, K_VIEW) && O(v)->aux != 1; }

// dictviews_to_set: the keys of a plain dict are read off the dict itself, with one
// resize at the start; anything else is added an item at a time.
static Val views_to_set(Val x) {
    Val s = set_new(false);
    if (is_kind(x, K_VIEW) && O(x)->aux == 0) {
        Val d = ((View*)x)->d;
        if (is_plain(d, K_DICT) && O(d)->tid == K_DICT) { set_update(s, d); return s; }
    }
    set_update(s, x);
    return s;
}

// The operators of a dict view, which also run for `set OP view` (dictobject.c:
// dictviews_sub, dictviews_or, dictviews_xor, _PyDictView_Intersect). The table of the
// result is built step for step as CPython builds it, so its order is CPython's.
static Val view_op(Val a, Val b, int op) {
    if (!set_view(a)) {
        // The view is on the right: CPython comes here when the left side has no
        // such operator of its own or leaves it to the view.
        bool ok = !is_int(a) && (O(a)->kind == K_SET || O(a)->kind == K_VIEW ||
                                 (O(a)->tid == O(a)->kind &&
                                  (O(a)->kind == K_LIST || O(a)->kind == K_TUPLE ||
                                   O(a)->kind == K_DICT)));
        if (!ok) refuse("a dict view's operator after something of another kind");
    }
    switch (op) {
    case '-': {
        Val r = views_to_set(a);
        difference_update(SE(r), b);
        return r;
    }
    case '|': {
        Val r = views_to_set(a);
        set_update(r, b);
        return r;
    }
    case '&': {
        Val self = a, other = b;
        if (!set_view(self)) { self = b; other = a; }
        int64_t len_self = D(((View*)self)->d)->used;
        // A set at least as large does the work itself.
        if (is_kind(other, K_SET) && O(other)->tid == K_SET
            && !(O(other)->flags & F_FROZEN) && len_self <= (int64_t)SE(other)->used)
            return intersection(other, self, false);
        if (set_view(other) && (int64_t)D(((View*)other)->d)->used > len_self) {
            Val t = other; other = self; self = t;
        }
        Val r = set_new(false);
        Iter it;
        iter_init(&it, other);
        Val k;
        while ((k = iter_next(&it))) if (contains(self, k)) set_add(r, k);
        return r;
    }
    default: {
        // Two items views have a way of their own from Python 3.10 on.
        if (is_kind(a, K_VIEW) && O(a)->aux == 2 && is_kind(b, K_VIEW) && O(b)->aux == 2)
            refuse("items ^ items of two dicts");
        Val r = views_to_set(a);
        symdiff_update(SE(r), b);
        return r;
    }
    }
}

// a OP b for sets, frozensets and dict views. Between sets the result takes the left
// side's type; with a view on either side it is a set.
Val set_op(Val a, Val b, int op) {
    if (set_view(a) || set_view(b)) return view_op(a, b, op);
    if (is_kind(a, K_VIEW) || is_kind(b, K_VIEW))
        refuse("an operator between the values of a dict and something else");
    if (!as_set_ok(a))
        raise_msg(E_TypeError, "unsupported operand types for a set operator");
    if (!as_set_ok(b))
        raise_msg(E_TypeError, "unsupported operand types for a set operator");
    bool frozen = O(a)->flags & F_FROZEN;
    // Each of the four makes a new object in Python, whatever the operands.
    switch (op) {
    case '|': {
        Val r = set_copy(a, frozen);
        if (a != b) set_merge(SE(r), SE(b));
        return fresh(r);
    }
    case '&': return fresh(intersection(a, b, frozen));
    case '-': return fresh(difference(a, b, frozen));
    default: {
        Val r = set_copy(b, frozen);
        symdiff_update(SE(r), a);
        return fresh(r);
    }
    }
}

// The methods take any iterable for the other side.
Val set_method(Val a, Val b, int op) {
    bool frozen = O(a)->flags & F_FROZEN;
    switch (op) {
    case '|': {
        Val r = set_copy(a, frozen);
        if (a != b) set_update(r, b);
        return fresh(r);
    }
    case '&': return fresh(intersection(a, b, frozen));
    case '-': return fresh(difference(a, b, frozen));
    default: {
        Val r = set_from(b, frozen);
        if (r == b) r = set_copy(b, frozen);
        symdiff_update(SE(r), a);
        return fresh(r);
    }
    }
}

void set_inplace(Val a, Val b, int op) {
    Set* so = SE(a);
    barrier(a);
    switch (op) {
    case '|': set_update(a, b); break;
    case '&': {
        Val t = intersection(a, b, false);
        Set* r = SE(t);
        // The body of the result becomes this set's, as set_swap_bodies does.
        so->fill = r->fill; so->used = r->used; so->mask = r->mask;
        if (r->t == r->small) {
            cpy(so->small, r->small, sizeof so->small);
            so->t = so->small;
        } else so->t = r->t;
        so->ver++;
        break;
    }
    case '-': difference_update(so, b); break;
    default: symdiff_update(so, b); break;
    }
}

bool set_isdisjoint(Val a, Val b) {
    Set* so = SE(a);
    if (a == b) return so->used == 0;
    if (as_set_ok(b)) {
        Set* other = SE(b);
        if (other->used > so->used) { Set* t = so; so = other; other = t; }
        for (uint64_t i = 0; i <= other->mask; i++) {
            SEnt* e = &other->t[i];
            if (e->k && e->k != DUMMY && set_find(so, e->k, e->h)) return false;
        }
        return true;
    }
    Iter it;
    iter_init(&it, b);
    Val k;
    while ((k = iter_next(&it))) if (set_find(so, k, hash(k))) return false;
    return true;
}

}  // namespace rt
