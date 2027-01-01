// Written by gen_dispatch.py from rt_lib.h: do not edit.
namespace rt {

const char* const g_builtin_names[] = {
    "abs",
    "all",
    "any",
    "bin",
    "bool",
    "bytearray",
    "bytes",
    "callable",
    "chr",
    "dict",
    "divmod",
    "enumerate",
    "filter",
    "float",
    "format",
    "frozenset",
    "getattr",
    "hasattr",
    "hash",
    "hex",
    "id",
    "int",
    "intern",
    "isinstance",
    "issubclass",
    "iter",
    "len",
    "list",
    "map",
    "max",
    "max_kd",
    "min",
    "min_kd",
    "next",
    "object",
    "oct",
    "ord",
    "pow",
    "range",
    "repr",
    "reversed",
    "round",
    "set",
    "setattr",
    "sorted",
    "str",
    "sum",
    "tuple",
    "type",
    "vars",
    "zip",
    "copy.copy",
    "heapq.heapify",
    "heapq.heappop",
    "heapq.heappush",
    "re.compile",
    "re.escape",
    "sys.intern",
};
const int g_nbuiltins = 58;

int builtin_id(const char* name) {
    for (int i = 0; i < g_nbuiltins; i++)
        if (!strcmp(g_builtin_names[i], name)) return i;
    return -1;
}

Val call_builtin_kw(int id, const Val* argv, int n, Val kwnames);
Val call_type_method(uint32_t attr, const Val* argv, int n, Val kwnames);

Val call_builtin(int id, const Val* argv, int n, Val kwnames) {
    if (id < 0) return call_type_method((uint32_t)-id, argv, n, kwnames);
    if (kwnames && O(kwnames)->aux) return call_builtin_kw(id, argv, n, kwnames);
    switch (id) {
    case 0:
        if (n == 1) return b_abs(argv[0]);
        break;
    case 1:
        if (n == 1) return b_all(argv[0]);
        break;
    case 2:
        if (n == 1) return b_any(argv[0]);
        break;
    case 3:
        if (n == 1) return b_bin(argv[0]);
        break;
    case 4:
        if (n == 1) return b_bool(argv[0]);
        break;
    case 5:
        if (n == 1) return b_bytearray(argv[0]);
        break;
    case 6:
        if (n == 1) return b_bytes(argv[0]);
        break;
    case 7:
        if (n == 1) return b_callable(argv[0]);
        break;
    case 8:
        if (n == 1) return b_chr(argv[0]);
        break;
    case 9:
        if (n == 1) return b_dict(argv[0]);
        break;
    case 10:
        if (n == 2) return b_divmod(argv[0], argv[1]);
        break;
    case 11:
        if (n == 2) return b_enumerate(argv[0], argv[1]);
        break;
    case 12:
        if (n == 2) return b_filter(argv[0], argv[1]);
        break;
    case 13:
        if (n == 1) return b_float(argv[0]);
        break;
    case 14:
        if (n == 1) return b_format(argv[0]);
        if (n == 2) return b_format(argv[0], argv[1]);
        break;
    case 15:
        if (n == 1) return b_frozenset(argv[0]);
        break;
    case 16:
        if (n == 2) return b_getattr(argv[0], argv[1]);
        if (n == 3) return b_getattr(argv[0], argv[1], argv[2]);
        break;
    case 17:
        if (n == 2) return b_hasattr(argv[0], argv[1]);
        break;
    case 18:
        if (n == 1) return b_hash(argv[0]);
        break;
    case 19:
        if (n == 1) return b_hex(argv[0]);
        break;
    case 20:
        if (n == 1) return b_id(argv[0]);
        break;
    case 21:
        if (n == 1) return b_int(argv[0]);
        if (n == 2) return b_int(argv[0], argv[1]);
        break;
    case 22:
        if (n == 1) return b_intern(argv[0]);
        break;
    case 23:
        if (n == 2) return b_isinstance(argv[0], argv[1]);
        break;
    case 24:
        if (n == 2) return b_issubclass(argv[0], argv[1]);
        break;
    case 25:
        if (n == 1) return b_iter(argv[0]);
        break;
    case 26:
        if (n == 1) return b_len(argv[0]);
        break;
    case 27:
        if (n == 1) return b_list(argv[0]);
        break;
    case 28:
        if (n == 2) return b_map(argv[0], argv[1]);
        if (n == 3) return b_map(argv[0], argv[1], argv[2]);
        break;
    case 29:
        if (n == 1) return b_max(argv[0]);
        if (n == 2) return b_max(argv[0], argv[1]);
        if (n == 3) return b_max(argv[0], argv[1], argv[2]);
        if (n > 3) return b_max_n(argv, n, 0);
        break;
    case 30:
        if (n == 3) return b_max_kd(argv[0], argv[1], argv[2]);
        break;
    case 31:
        if (n == 1) return b_min(argv[0]);
        if (n == 2) return b_min(argv[0], argv[1]);
        if (n == 3) return b_min(argv[0], argv[1], argv[2]);
        if (n > 3) return b_min_n(argv, n, 0);
        break;
    case 32:
        if (n == 3) return b_min_kd(argv[0], argv[1], argv[2]);
        break;
    case 33:
        if (n == 1) return b_next(argv[0]);
        if (n == 2) return b_next(argv[0], argv[1]);
        break;
    case 34:
        if (n == 0) return b_object();
        break;
    case 35:
        if (n == 1) return b_oct(argv[0]);
        break;
    case 36:
        if (n == 1) return b_ord(argv[0]);
        break;
    case 37:
        if (n == 2) return b_pow(argv[0], argv[1]);
        break;
    case 38:
        if (n == 1) return b_range(argv[0]);
        if (n == 2) return b_range(argv[0], argv[1]);
        if (n == 3) return b_range(argv[0], argv[1], argv[2]);
        break;
    case 39:
        if (n == 1) return b_repr(argv[0]);
        break;
    case 40:
        if (n == 1) return b_reversed(argv[0]);
        break;
    case 41:
        if (n == 1) return b_round(argv[0]);
        if (n == 2) return b_round(argv[0], argv[1]);
        break;
    case 42:
        if (n == 1) return b_set(argv[0]);
        break;
    case 43:
        if (n == 3) return b_setattr(argv[0], argv[1], argv[2]);
        break;
    case 44:
        if (n == 3) return b_sorted(argv[0], argv[1], argv[2]);
        break;
    case 45:
        if (n == 1) return b_str(argv[0]);
        break;
    case 46:
        if (n == 1) return b_sum(argv[0]);
        if (n == 2) return b_sum(argv[0], argv[1]);
        break;
    case 47:
        if (n == 1) return b_tuple(argv[0]);
        break;
    case 48:
        if (n == 1) return b_type(argv[0]);
        break;
    case 49:
        if (n == 1) return b_vars(argv[0]);
        break;
    case 50:
        if (n == 1) return b_zip(argv[0]);
        if (n == 2) return b_zip(argv[0], argv[1]);
        if (n == 3) return b_zip(argv[0], argv[1], argv[2]);
        return b_zip_n(argv, n);
        break;
    case 51:
        if (n == 1) return copy_copy(argv[0]);
        break;
    case 52:
        if (n == 1) return heap_heapify(argv[0]);
        break;
    case 53:
        if (n == 1) return heap_pop(argv[0]);
        break;
    case 54:
        if (n == 2) return heap_push(argv[0], argv[1]);
        break;
    case 55:
        if (n == 1) return re_compile(argv[0], 0);
        if (n == 2) return re_compile(argv[0], argv[1]);
        break;
    case 56:
        if (n == 1) return re_escape(argv[0]);
        break;
    case 57:
        if (n == 1) return b_intern(argv[0]);
        break;
    }
    raise_msg(E_TypeError, "a builtin called with the wrong number of arguments");
}

// The named arguments of a call, after the `np` given by position: every
// one of them must be a name the builtin takes there (bind_named).
Val call_builtin_kw(int id, const Val* argv, int n, Val kwnames) {
    int nk = (int)O(kwnames)->aux, np = n - nk;
    const char* name = g_builtin_names[id];
    static const char* const KEY_REVERSE[] = {"key", "reverse"};
    static const char* const KEY_DEFAULT[] = {"key", "default"};
    static const char* const START[] = {"start"};
    static const char* const BASE[] = {"base"};
    Val a[2];
    const Val* named = argv + np;
    if (!strcmp(name, "sorted") && np == 1
            && bind_named(named, nk, kwnames, KEY_REVERSE, 2, 0, a))
        return b_sorted(argv[0], a[0], a[1]);
    if (!strcmp(name, "min") && np == 1
            && bind_named(named, nk, kwnames, KEY_DEFAULT, 2, 0, a))
        return b_min_kd(argv[0], a[0], a[1]);
    if (!strcmp(name, "max") && np == 1
            && bind_named(named, nk, kwnames, KEY_DEFAULT, 2, 0, a))
        return b_max_kd(argv[0], a[0], a[1]);
    if (!strcmp(name, "min") && np > 1
            && bind_named(named, nk, kwnames, KEY_DEFAULT, 1, 0, a))
        return b_min_n(argv, np, a[0]);
    if (!strcmp(name, "max") && np > 1
            && bind_named(named, nk, kwnames, KEY_DEFAULT, 1, 0, a))
        return b_max_n(argv, np, a[0]);
    if (!strcmp(name, "enumerate") && np == 1
            && bind_named(named, nk, kwnames, START, 1, 0, a))
        return b_enumerate(argv[0], a[0]);
    if (!strcmp(name, "int") && np == 1
            && bind_named(named, nk, kwnames, BASE, 1, 0, a))
        return b_int(argv[0], a[0]);
    if (!strcmp(name, "sum") && np == 1
            && bind_named(named, nk, kwnames, START, 1, 0, a))
        return b_sum(argv[0], a[0]);
    refuse("a builtin called with keywords through a value");
}

// TYPE.name(args): the few functions that hang off a builtin type. 0 where
// `name` is a plain method, whose first argument is then its `self`.
Val call_type_method(uint32_t attr, const Val* argv, int n, Val kwnames) {
    int tid = (int)O(argv[0])->aux;
    if (tid == K_INT && attr == A_from_bytes) {
        // The byte order has a default only from Python 3.11: left out,
        // the call is not followed.
        static const char* const NAMES[] = {"bytes", "byteorder", "signed"};
        Val a[3];
        if (!bind_named(argv + 1, n - 1, kwnames, NAMES, 3, 2, a)
                || !a[0] || !a[1])
            refuse("int.from_bytes with these arguments");
        return int_from_bytes(a[0], a[1], a[2]);
    }
    if (kwnames && O(kwnames)->aux) return 0;
    if (tid == K_DICT && attr == A_fromkeys && (n == 2 || n == 3))
        return dict_fromkeys(argv[1], n == 3 ? argv[2] : 0);
    return 0;
}

Val call_builtin_method(Val self, uint32_t attr, const Val* argv, int n, Val kwnames) {
    if (kwnames && O(kwnames)->aux) {
        Val a[4];
        uint64_t kind = 1ULL << kind_of(self);
        if (attr == A_sort && (kind & ((1ULL << K_LIST)))) {
            static const char* const NAMES[] = {"key", "reverse"};
            if (bind_named(argv, n, kwnames, NAMES, 2, 0, a))
                return m_sort(self, a[0], a[1]);
        }
        if (attr == A_split && (kind & ((1ULL << K_STR) | (1ULL << K_STRSUB) | (1ULL << K_BYTES) | (1ULL << K_BYTEARRAY)))) {
            static const char* const NAMES[] = {"sep", "maxsplit"};
            if (bind_named(argv, n, kwnames, NAMES, 2, 2, a))
                return m_split(self, a[0], a[1]);
        }
        if (attr == A_rsplit && (kind & ((1ULL << K_STR) | (1ULL << K_STRSUB) | (1ULL << K_BYTES) | (1ULL << K_BYTEARRAY)))) {
            static const char* const NAMES[] = {"sep", "maxsplit"};
            if (bind_named(argv, n, kwnames, NAMES, 2, 2, a))
                return m_rsplit(self, a[0], a[1]);
        }
        // The names str.format takes are the fields of its text.
        if (attr == A_format && (kind & ((1ULL << K_STR) | (1ULL << K_STRSUB))))
            return str_format_named(self, argv, n, kwnames);
        refuse_kw_method(attr);
    }
    switch (attr) {
    case A_get:
        if (n == 1) return m_get(self, argv[0]);
        if (n == 2) return m_get(self, argv[0], argv[1]);
        break;
    case A_items:
        if (n == 0) return m_items(self);
        break;
    case A_keys:
        if (n == 0) return m_keys(self);
        break;
    case A_values:
        if (n == 0) return m_values(self);
        break;
    case A_pop:
        if (n == 0) return m_pop(self);
        if (n == 1) return m_pop(self, argv[0]);
        if (n == 2) return m_pop(self, argv[0], argv[1]);
        break;
    case A_update:
        if (n == 0) return m_update(self);
        if (n == 1) return m_update(self, argv[0]);
        return m_update_n(self, argv, n);
    case A_setdefault:
        if (n == 1) return m_setdefault(self, argv[0]);
        if (n == 2) return m_setdefault(self, argv[0], argv[1]);
        break;
    case A_clear:
        if (n == 0) return m_clear(self);
        break;
    case A_copy:
        if (n == 0) return m_copy(self);
        break;
    case A_popitem:
        if (n == 0) return m_popitem(self);
        break;
    case A_append:
        if (n == 1) return m_append(self, argv[0]);
        break;
    case A_extend:
        if (n == 1) return m_extend(self, argv[0]);
        break;
    case A_insert:
        if (n == 2) return m_insert(self, argv[0], argv[1]);
        break;
    case A_remove:
        if (n == 1) return m_remove(self, argv[0]);
        break;
    case A_index:
        if (n == 1) return m_index(self, argv[0]);
        if (n == 2) return m_index(self, argv[0], argv[1]);
        if (n == 3) return m_index(self, argv[0], argv[1], argv[2]);
        break;
    case A_count:
        if (n == 1) return m_count(self, argv[0]);
        break;
    case A_sort:
        if (n == 0) return m_sort(self);
        break;
    case A_reverse:
        if (n == 0) return m_reverse(self);
        break;
    case A_add:
        if (n == 1) return m_add(self, argv[0]);
        break;
    case A_discard:
        if (n == 1) return m_discard(self, argv[0]);
        break;
    case A_union:
        if (n == 0) return m_union(self);
        if (n == 1) return m_union(self, argv[0]);
        if (n == 2) return m_union(self, argv[0], argv[1]);
        return m_union_n(self, argv, n);
    case A_intersection:
        if (n == 1) return m_intersection(self, argv[0]);
        if (n == 2) return m_intersection(self, argv[0], argv[1]);
        break;
    case A_difference:
        if (n == 1) return m_difference(self, argv[0]);
        if (n == 2) return m_difference(self, argv[0], argv[1]);
        break;
    case A_isdisjoint:
        if (n == 1) return m_isdisjoint(self, argv[0]);
        break;
    case A_issubset:
        if (n == 1) return m_issubset(self, argv[0]);
        break;
    case A_issuperset:
        if (n == 1) return m_issuperset(self, argv[0]);
        break;
    case A_symmetric_difference:
        if (n == 1) return m_symmetric_difference(self, argv[0]);
        break;
    case A_intersection_update:
        if (n == 1) return m_intersection_update(self, argv[0]);
        break;
    case A_difference_update:
        if (n == 1) return m_difference_update(self, argv[0]);
        break;
    case A_symmetric_difference_update:
        if (n == 1) return m_symmetric_difference_update(self, argv[0]);
        break;
    case A_strip:
        if (n == 0) return m_strip(self);
        if (n == 1) return m_strip(self, argv[0]);
        break;
    case A_lstrip:
        if (n == 0) return m_lstrip(self);
        if (n == 1) return m_lstrip(self, argv[0]);
        break;
    case A_rstrip:
        if (n == 0) return m_rstrip(self);
        if (n == 1) return m_rstrip(self, argv[0]);
        break;
    case A_split:
        if (n == 0) return m_split(self);
        if (n == 1) return m_split(self, argv[0]);
        if (n == 2) return m_split(self, argv[0], argv[1]);
        break;
    case A_rsplit:
        if (n == 0) return m_rsplit(self);
        if (n == 1) return m_rsplit(self, argv[0]);
        if (n == 2) return m_rsplit(self, argv[0], argv[1]);
        break;
    case A_join:
        if (n == 1) return m_join(self, argv[0]);
        break;
    case A_startswith:
        if (n == 1) return m_startswith(self, argv[0]);
        if (n == 2) return m_startswith(self, argv[0], argv[1]);
        if (n == 3) return m_startswith(self, argv[0], argv[1], argv[2]);
        break;
    case A_endswith:
        if (n == 1) return m_endswith(self, argv[0]);
        if (n == 2) return m_endswith(self, argv[0], argv[1]);
        if (n == 3) return m_endswith(self, argv[0], argv[1], argv[2]);
        break;
    case A_find:
        if (n == 1) return m_find(self, argv[0]);
        if (n == 2) return m_find(self, argv[0], argv[1]);
        if (n == 3) return m_find(self, argv[0], argv[1], argv[2]);
        break;
    case A_rfind:
        if (n == 1) return m_rfind(self, argv[0]);
        if (n == 2) return m_rfind(self, argv[0], argv[1]);
        if (n == 3) return m_rfind(self, argv[0], argv[1], argv[2]);
        break;
    case A_rindex:
        if (n == 1) return m_rindex(self, argv[0]);
        break;
    case A_replace:
        if (n == 2) return m_replace(self, argv[0], argv[1]);
        if (n == 3) return m_replace(self, argv[0], argv[1], argv[2]);
        break;
    case A_lower:
        if (n == 0) return m_lower(self);
        break;
    case A_upper:
        if (n == 0) return m_upper(self);
        break;
    case A_partition:
        if (n == 1) return m_partition(self, argv[0]);
        break;
    case A_rpartition:
        if (n == 1) return m_rpartition(self, argv[0]);
        break;
    case A_isdigit:
        if (n == 0) return m_isdigit(self);
        break;
    case A_isalpha:
        if (n == 0) return m_isalpha(self);
        break;
    case A_isalnum:
        if (n == 0) return m_isalnum(self);
        break;
    case A_isidentifier:
        if (n == 0) return m_isidentifier(self);
        break;
    case A_isspace:
        if (n == 0) return m_isspace(self);
        break;
    case A_isupper:
        if (n == 0) return m_isupper(self);
        break;
    case A_islower:
        if (n == 0) return m_islower(self);
        break;
    case A_isdecimal:
        if (n == 0) return m_isdecimal(self);
        break;
    case A_isascii:
        if (n == 0) return m_isascii(self);
        break;
    case A_removeprefix:
        if (n == 1) return m_removeprefix(self, argv[0]);
        break;
    case A_removesuffix:
        if (n == 1) return m_removesuffix(self, argv[0]);
        break;
    case A_translate:
        if (n == 1) return m_translate(self, argv[0]);
        break;
    case A_format:
        if (n == 1) return m_format(self, argv[0]);
        if (n == 2) return m_format(self, argv[0], argv[1]);
        if (n == 3) return m_format(self, argv[0], argv[1], argv[2]);
        break;
    case A_encode:
        if (n == 0) return m_encode(self);
        if (n == 1) return m_encode(self, argv[0]);
        if (n == 2) return m_encode(self, argv[0], argv[1]);
        break;
    case A_decode:
        if (n == 0) return m_decode(self);
        if (n == 1) return m_decode(self, argv[0]);
        if (n == 2) return m_decode(self, argv[0], argv[1]);
        break;
    case A_zfill:
        if (n == 1) return m_zfill(self, argv[0]);
        break;
    case A_ljust:
        if (n == 1) return m_ljust(self, argv[0]);
        if (n == 2) return m_ljust(self, argv[0], argv[1]);
        break;
    case A_rjust:
        if (n == 1) return m_rjust(self, argv[0]);
        if (n == 2) return m_rjust(self, argv[0], argv[1]);
        break;
    case A_splitlines:
        if (n == 0) return m_splitlines(self);
        break;
    case A_title:
        if (n == 0) return m_title(self);
        break;
    case A_capitalize:
        if (n == 0) return m_capitalize(self);
        break;
    case A_hex:
        if (n == 0) return m_hex(self);
        break;
    case A_bit_length:
        if (n == 0) return m_bit_length(self);
        break;
    case A_to_bytes:
        if (n == 2) return m_to_bytes(self, argv[0], argv[1]);
        break;
    case A_bit_count:
        if (n == 0) return m_bit_count(self);
        break;
    case A_match:
        if (n == 1) return m_match(self, argv[0]);
        if (n == 2) return m_match(self, argv[0], argv[1]);
        if (n == 3) return m_match(self, argv[0], argv[1], argv[2]);
        break;
    case A_search:
        if (n == 1) return m_search(self, argv[0]);
        if (n == 2) return m_search(self, argv[0], argv[1]);
        if (n == 3) return m_search(self, argv[0], argv[1], argv[2]);
        break;
    case A_fullmatch:
        if (n == 1) return m_fullmatch(self, argv[0]);
        if (n == 2) return m_fullmatch(self, argv[0], argv[1]);
        if (n == 3) return m_fullmatch(self, argv[0], argv[1], argv[2]);
        break;
    case A_findall:
        if (n == 1) return m_findall(self, argv[0]);
        if (n == 2) return m_findall(self, argv[0], argv[1]);
        if (n == 3) return m_findall(self, argv[0], argv[1], argv[2]);
        break;
    case A_finditer:
        if (n == 1) return m_finditer(self, argv[0]);
        if (n == 2) return m_finditer(self, argv[0], argv[1]);
        if (n == 3) return m_finditer(self, argv[0], argv[1], argv[2]);
        break;
    case A_sub:
        if (n == 2) return m_sub(self, argv[0], argv[1]);
        if (n == 3) return m_sub(self, argv[0], argv[1], argv[2]);
        break;
    case A_subn:
        if (n == 2) return m_subn(self, argv[0], argv[1]);
        if (n == 3) return m_subn(self, argv[0], argv[1], argv[2]);
        break;
    case A_group:
        if (n == 0) return m_group(self);
        if (n == 1) return m_group(self, argv[0]);
        if (n == 2) return m_group(self, argv[0], argv[1]);
        if (n == 3) return m_group(self, argv[0], argv[1], argv[2]);
        break;
    case A_groups:
        if (n == 0) return m_groups(self);
        if (n == 1) return m_groups(self, argv[0]);
        break;
    case A_start:
        if (n == 0) return m_start(self);
        if (n == 1) return m_start(self, argv[0]);
        break;
    case A_end:
        if (n == 0) return m_end(self);
        if (n == 1) return m_end(self, argv[0]);
        break;
    case A_span:
        if (n == 0) return m_span(self);
        if (n == 1) return m_span(self, argv[0]);
        break;
    case A_popleft:
        if (n == 0) return m_popleft(self);
        break;
    case A_appendleft:
        if (n == 1) return m_appendleft(self, argv[0]);
        break;
    case A_close:
        if (n == 0) return m_close(self);
        break;
    case A_unpack:
        if (n == 1) return m_unpack(self, argv[0]);
        break;
    case A_unpack_from:
        if (n == 1) return m_unpack_from(self, argv[0]);
        if (n == 2) return m_unpack_from(self, argv[0], argv[1]);
        break;
    case A_pack:
        if (n == 1) return m_pack(self, argv[0]);
        if (n == 2) return m_pack(self, argv[0], argv[1]);
        if (n == 3) return m_pack(self, argv[0], argv[1], argv[2]);
        if (n == 4) return m_pack(self, argv[0], argv[1], argv[2], argv[3]);
        break;
    case A_tobytes:
        if (n == 0) return m_tobytes(self);
        break;
    case A_tolist:
        if (n == 0) return m_tolist(self);
        break;
    case A_most_common:
        if (n == 0) return m_most_common(self);
        if (n == 1) return m_most_common(self, argv[0]);
        break;
    case A_cache_clear:
        if (n == 0) return m_cache_clear(self);
        break;
    case A___getitem__:
        if (n == 1) return m___getitem__(self, argv[0]);
        break;
    case A___setitem__:
        if (n == 2) return m___setitem__(self, argv[0], argv[1]);
        break;
    case A___delitem__:
        if (n == 1) return m___delitem__(self, argv[0]);
        break;
    case A___contains__:
        if (n == 1) return m___contains__(self, argv[0]);
        break;
    case A___eq__:
        if (n == 1) return m___eq__(self, argv[0]);
        break;
    case A___hash__:
        if (n == 0) return m___hash__(self);
        break;
    case A___len__:
        if (n == 0) return m___len__(self);
        break;
    case A___iter__:
        if (n == 0) return m___iter__(self);
        break;
    case A___next__:
        if (n == 0) return m___next__(self);
        break;
    case A___repr__:
        if (n == 0) return m___repr__(self);
        break;
    case A___str__:
        if (n == 0) return m___str__(self);
        break;
    case A___enter__:
        if (n == 0) return m___enter__(self);
        break;
    case A___exit__:
        if (n == 3) return m___exit__(self, argv[0], argv[1], argv[2]);
        break;
    case A__replace:
        if (n == 0) return m__replace(self);
        break;
    case A__asdict:
        if (n == 0) return m__asdict(self);
        break;
    case A_disasm_lite:
        if (n == 2) return m_disasm_lite(self, argv[0], argv[1]);
        if (n == 3) return m_disasm_lite(self, argv[0], argv[1], argv[2]);
        break;
    case A_isprintable:
        if (n == 0) return m_isprintable(self);
        break;
    default: raise_attr(self, attr);
    }
    raise_msg(E_TypeError, "a builtin method called with the wrong number of arguments");
}

bool kind_has_method(uint8_t kind, bool frozen, uint32_t attr) {
    switch (kind) {
    case K_DICT:
        switch (attr) {
        case A_get: case A_items: case A_keys: case A_values: case A_pop: case A_update:
        case A_setdefault: case A_clear: case A_copy: case A_popitem: case A___getitem__: case A___setitem__:
        case A___delitem__: case A___contains__: case A___len__: case A___iter__: case A___eq__: case A___repr__:
            return true;
        default: return false;
        }
    case K_LIST:
        switch (attr) {
        case A_append: case A_extend: case A_insert: case A_remove: case A_index: case A_count:
        case A_sort: case A_reverse: case A_pop: case A_clear: case A_copy: case A___getitem__:
        case A___setitem__: case A___delitem__: case A___contains__: case A___len__: case A___iter__: case A___eq__:
        case A___repr__:
            return true;
        default: return false;
        }
    case K_SET:
        if (frozen) switch (attr) {
            case A_copy: case A_union: case A_intersection: case A_difference: case A_isdisjoint: case A_issubset: case A_issuperset: case A_symmetric_difference: case A___contains__: case A___len__: case A___iter__: case A___eq__: case A___hash__: case A___repr__: return true;
            default: return false;
        }
        switch (attr) {
        case A_copy: case A_union: case A_intersection: case A_difference: case A_isdisjoint: case A_issubset:
        case A_issuperset: case A_symmetric_difference: case A___contains__: case A___len__: case A___iter__: case A___eq__:
        case A___hash__: case A___repr__: case A_add: case A_discard: case A_remove: case A_pop:
        case A_clear: case A_update: case A_intersection_update: case A_difference_update: case A_symmetric_difference_update:
            return true;
        default: return false;
        }
    case K_STR:
        switch (attr) {
        case A_strip: case A_lstrip: case A_rstrip: case A_split: case A_rsplit: case A_join:
        case A_startswith: case A_endswith: case A_find: case A_rfind: case A_index: case A_rindex:
        case A_count: case A_replace: case A_lower: case A_upper: case A_partition: case A_rpartition:
        case A_isdigit: case A_isalpha: case A_isalnum: case A_isidentifier: case A_isspace: case A_isupper:
        case A_islower: case A_isdecimal: case A_isascii: case A_removeprefix: case A_removesuffix: case A_translate:
        case A_format: case A_encode: case A_zfill: case A_ljust: case A_rjust: case A_splitlines:
        case A_title: case A_capitalize: case A_isprintable: case A___getitem__: case A___contains__: case A___len__:
        case A___iter__: case A___eq__: case A___hash__: case A___repr__: case A___str__:
            return true;
        default: return false;
        }
    case K_BYTES:
        switch (attr) {
        case A_strip: case A_lstrip: case A_rstrip: case A_split: case A_rsplit: case A_join:
        case A_startswith: case A_endswith: case A_find: case A_rfind: case A_index: case A_count:
        case A_replace: case A_lower: case A_upper: case A_partition: case A_rpartition: case A_decode:
        case A_hex: case A_removeprefix: case A_removesuffix: case A___getitem__: case A___contains__: case A___len__:
        case A___iter__: case A___eq__: case A___hash__: case A___repr__:
            return true;
        default: return false;
        }
    case K_TUPLE:
        switch (attr) {
        case A_index: case A_count: case A___getitem__: case A___contains__: case A___len__: case A___iter__:
        case A___eq__: case A___hash__: case A___repr__:
            return true;
        default: return false;
        }
    case K_INT:
        switch (attr) {
        case A_bit_length: case A_bit_count: case A_to_bytes: case A___eq__: case A___hash__: case A___repr__:
        case A___str__:
            return true;
        default: return false;
        }
    case K_REGEX:
        switch (attr) {
        case A_match: case A_search: case A_fullmatch: case A_findall: case A_finditer: case A_sub:
        case A_subn: case A_split:
            return true;
        default: return false;
        }
    case K_MATCH:
        switch (attr) {
        case A_group: case A_groups: case A_start: case A_end: case A_span: case A___getitem__:
            return true;
        default: return false;
        }
    case K_DEQUE:
        switch (attr) {
        case A_append: case A_appendleft: case A_pop: case A_popleft: case A_extend: case A_clear:
        case A___len__: case A___iter__: case A___getitem__:
            return true;
        default: return false;
        }
    case K_GEN:
        switch (attr) {
        case A_close: case A___iter__: case A___next__:
            return true;
        default: return false;
        }
    case K_STRUCT:
        switch (attr) {
        case A_unpack: case A_unpack_from: case A_pack:
            return true;
        default: return false;
        }
    case K_ARRAY:
        switch (attr) {
        case A_append: case A_tobytes: case A_tolist: case A___getitem__: case A___len__: case A___iter__:
            return true;
        default: return false;
        }
    case K_WEAK:
        switch (attr) {
        case A_disasm_lite:
            return true;
        default: return false;
        }
    case K_ITER:
        switch (attr) {
        case A___iter__: case A___next__:
            return true;
        default: return false;
        }
    case K_MEMO:
        switch (attr) {
        case A_cache_clear:
            return true;
        default: return false;
        }
    case K_FLOAT:
        switch (attr) {
        case A___eq__: case A___hash__: case A___repr__: case A___str__:
            return true;
        default: return false;
        }
    default: return false;
    }
}

}  // namespace rt
