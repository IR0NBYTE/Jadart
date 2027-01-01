// The builtin functions and methods the generated code calls by name.
//
// `Val m_NAME(Val self, ...)` is the method NAME of whatever builtin type `self` is, and
// falls back to the method of a class of the program. `gen_dispatch.py` reads these
// declarations to build the table that answers a call through a bound method or by a
// name only known at run time, so each is on one line and takes only `Val`s.
#pragma once

namespace rt {

// ---- builtin functions
Val b_len(Val o);
Val b_abs(Val x);
Val b_bool(Val x);
Val b_int(Val x);
Val b_int(Val x, Val base);
Val b_float(Val x);
Val b_str(Val x);
Val b_repr(Val x);
Val b_hex(Val x);
Val b_bin(Val x);
Val b_oct(Val x);
Val b_ord(Val c);
Val b_chr(Val i);
Val b_hash(Val x);
Val b_id(Val x);
Val b_type(Val x);
Val b_callable(Val x);
Val b_tuple(Val it);
Val b_list(Val it);
Val b_set(Val it);
Val b_frozenset(Val it);
Val b_dict(Val it);
Val b_bytes(Val x);
Val b_bytearray(Val x);
Val b_sorted(Val it, Val key, Val reverse);
Val b_reversed(Val x);
Val b_enumerate(Val it, Val start);
Val b_zip(Val a, Val b);
Val b_zip(Val a, Val b, Val c);
Val b_zip(Val a);
Val b_zip_n(const Val* p, int n);
Val b_map(Val f, Val a);
Val b_map(Val f, Val a, Val b);
Val b_filter(Val f, Val it);
Val b_range(Val a);
Val b_range(Val a, Val b);
Val b_range(Val a, Val b, Val c);
Val b_iter(Val o);
Val b_next(Val it);
Val b_next(Val it, Val dflt);
Val b_sum(Val it);
Val b_sum(Val it, Val start);
Val b_min(Val it);
Val b_min(Val a, Val b);
Val b_min(Val a, Val b, Val c);
Val b_max(Val it);
Val b_max(Val a, Val b);
Val b_max(Val a, Val b, Val c);
Val b_min_kd(Val it, Val key, Val dflt);        // key and dflt: 0 where not given
Val b_max_kd(Val it, Val key, Val dflt);
Val b_min_n(const Val* p, int n, Val key);
Val b_max_n(const Val* p, int n, Val key);
Val b_any(Val it);
Val b_all(Val it);
Val b_divmod(Val a, Val b);
Val b_pow(Val a, Val b);
Val b_round(Val x);
Val b_round(Val x, Val nd);
Val b_isinstance(Val o, Val cls);
Val b_issubclass(Val c, Val cls);
Val b_getattr(Val o, Val name);
Val b_getattr(Val o, Val name, Val dflt);
Val b_setattr(Val o, Val name, Val v);
Val b_hasattr(Val o, Val name);
Val b_intern(Val s);
Val b_object();
Val b_vars(Val o);

// ---- library functions
Val fn_partial(const Val* argv, int n, Val kwnames);
Val it_chain(const Val* argv, int n);
Val it_chain_from_iterable(Val it);
Val it_repeat(Val x, Val n);
Val it_filterfalse(Val f, Val it);
Val it_compress(Val a, Val b);
Val it_islice(Val it, Val a, Val b, Val c);
Val it_count(Val a, Val b);
Val it_accumulate(Val it);
Val it_product(Val a, Val b);
Val it_zip_longest(Val a, Val b, Val fill);
Val it_takewhile(Val f, Val it);
Val it_groupby(Val it, Val key);
Val bisect_left(Val a, Val x, Val lo, Val hi, Val key);     // 0 where not given
Val bisect_right(Val a, Val x, Val lo, Val hi, Val key);
Val bisect_insort(Val a, Val x, Val lo, Val hi, Val key);
Val heap_push(Val h, Val x);
Val heap_pop(Val h);
Val heap_heapify(Val h);
Val heap_replace(Val h, Val x);
Val copy_copy(Val x);
Val copy_deepcopy(Val x);
Val struct_unpack_from(Val fmt, Val buf, Val off);
Val struct_unpack(Val fmt, Val buf);
Val struct_pack(Val fmt, const Val* argv, int n);
Val struct_calcsize(Val fmt);
Val struct_new(Val fmt);
Val deque_new(Val it, Val maxlen);
Val counter_new(Val it);
Val defaultdict_new(Val factory);
Val attrgetter_new(Val name);
Val itemgetter_new(Val k);
Val weakref_new(Val o);
Val dc_replace(Val o, const Val* vals, const uint32_t* attrs, int n);
Val dc_fields_tuple(Val o);
Val nullcontext_new(Val v);
Val memo_new(int64_t maxsize);                  // lru_cache: -1 for no bound
Val memo_get(Val m, Val key);                   // 0 on a miss
void memo_put(Val m, Val key, Val v);
Val memo_get2(Val m, Val a, Val b);
void memo_put2(Val m, Val a, Val b, Val v);
Val memo_get3(Val m, Val a, Val b, Val c);
void memo_put3(Val m, Val a, Val b, Val c, Val v);
Val memo_key1(Val a);                           // the key functools makes of one argument
void memo_clear(Val m);
Val array_new(Val typecode, Val init);
Val memoryview_new(Val o);
Val int_from_bytes(Val b, Val order, Val is_signed);
Val str_maketrans(Val a, Val b);
Val b_format(Val v);
Val b_format(Val v, Val spec);
Val bytes_fromhex(Val s);
Val dict_fromkeys(Val it, Val v);

// ---- regular expressions (rt_re.cpp)
Val re_compile(Val pattern, Val flags);
Val re_escape(Val s);
Val re_match(Val re, Val s, Val pos, Val endpos);           // a Match, or None
Val re_search(Val re, Val s, Val pos, Val endpos);
Val re_fullmatch(Val re, Val s, Val pos, Val endpos);
Val re_findall(Val re, Val s, Val pos, Val endpos);
Val re_finditer(Val re, Val s, Val pos, Val endpos);
Val re_sub(Val re, Val repl, Val s, Val count);
Val re_subn(Val re, Val repl, Val s, Val count);
Val re_split(Val re, Val s, Val maxsplit);
Val re_cached(Val pattern, Val flags);          // re.match(pattern, ...) and the like
Val match_group(Val m, Val g);
Val match_groupn(Val m, const Val* g, int n);
Val match_groups(Val m, Val dflt);
Val match_start(Val m, Val g);
Val match_end(Val m, Val g);
Val match_span(Val m, Val g);
Val match_getitem(Val m, Val g);

// ---- context managers and generators (rt_co.cpp)
Val ctx_enter(Val mgr);
void ctx_exit(Val mgr);                         // left normally
bool ctx_exit_exc(Val mgr, Val exc);            // left by `exc`: whether it is swallowed
void ctx_exit_refuse(Val mgr);                  // left because the engine gives up
Val ctx_from_gen(Val gen);                      // what a @contextmanager call returns

// ---- methods of builtin types
Val m_get(Val self, Val k);
Val m_get(Val self, Val k, Val d);
Val m_items(Val self);
Val m_keys(Val self);
Val m_values(Val self);
Val m_pop(Val self);
Val m_pop(Val self, Val k);
Val m_pop(Val self, Val k, Val d);
Val m_update(Val self, Val other);
Val m_update(Val self);
Val m_setdefault(Val self, Val k);
Val m_setdefault(Val self, Val k, Val d);
Val m_clear(Val self);
Val m_copy(Val self);
Val m_popitem(Val self);
Val m_append(Val self, Val v);
Val m_extend(Val self, Val it);
Val m_insert(Val self, Val i, Val v);
Val m_remove(Val self, Val v);
Val m_index(Val self, Val v);
Val m_index(Val self, Val v, Val start);
Val m_index(Val self, Val v, Val start, Val stop);
Val m_count(Val self, Val v);
Val m_sort(Val self);
Val m_sort(Val self, Val key);
Val m_sort(Val self, Val key, Val reverse);
Val m_reverse(Val self);
Val m_add(Val self, Val v);
Val m_discard(Val self, Val v);
Val m_union(Val self);
Val m_union(Val self, Val a);
Val m_union(Val self, Val a, Val b);
Val m_intersection(Val self, Val a);
Val m_intersection(Val self, Val a, Val b);
Val m_difference(Val self, Val a);
Val m_difference(Val self, Val a, Val b);
Val m_symmetric_difference(Val self, Val a);
Val m_isdisjoint(Val self, Val a);
Val m_issubset(Val self, Val a);
Val m_issuperset(Val self, Val a);
Val m_intersection_update(Val self, Val a);
Val m_difference_update(Val self, Val a);
Val m_symmetric_difference_update(Val self, Val a);
Val m_strip(Val self);
Val m_strip(Val self, Val chars);
Val m_lstrip(Val self);
Val m_lstrip(Val self, Val chars);
Val m_rstrip(Val self);
Val m_rstrip(Val self, Val chars);
Val m_split(Val self);
Val m_split(Val self, Val sep);
Val m_split(Val self, Val sep, Val maxsplit);
Val m_rsplit(Val self);
Val m_rsplit(Val self, Val sep);
Val m_rsplit(Val self, Val sep, Val maxsplit);
Val m_join(Val self, Val it);
Val m_startswith(Val self, Val p);
Val m_startswith(Val self, Val p, Val start);
Val m_startswith(Val self, Val p, Val start, Val end);
Val m_endswith(Val self, Val p);
Val m_endswith(Val self, Val p, Val start);
Val m_endswith(Val self, Val p, Val start, Val end);
Val m_find(Val self, Val sub);
Val m_find(Val self, Val sub, Val start);
Val m_find(Val self, Val sub, Val start, Val end);
Val m_rfind(Val self, Val sub);
Val m_rfind(Val self, Val sub, Val start);
Val m_rfind(Val self, Val sub, Val start, Val end);
Val m_rindex(Val self, Val sub);
Val m_replace(Val self, Val a, Val b);
Val m_replace(Val self, Val a, Val b, Val count);
Val m_lower(Val self);
Val m_upper(Val self);
Val m_partition(Val self, Val sep);
Val m_rpartition(Val self, Val sep);
Val m_isdigit(Val self);
Val m_isalpha(Val self);
Val m_isalnum(Val self);
Val m_isidentifier(Val self);
Val m_isspace(Val self);
Val m_isupper(Val self);
Val m_islower(Val self);
Val m_isdecimal(Val self);
Val m_isascii(Val self);
Val m_union_n(Val self, const Val* argv, int n);
Val m_update_n(Val self, const Val* argv, int n);
Val m_isprintable(Val self);
Val m_removeprefix(Val self, Val p);
Val m_removesuffix(Val self, Val p);
Val m_translate(Val self, Val table);
Val m_encode(Val self);
Val m_encode(Val self, Val enc);
Val m_encode(Val self, Val enc, Val errors);
Val m_decode(Val self);
Val m_decode(Val self, Val enc);
Val m_decode(Val self, Val enc, Val errors);
Val m_zfill(Val self, Val w);
Val m_ljust(Val self, Val w);
Val m_ljust(Val self, Val w, Val fill);
Val m_rjust(Val self, Val w);
Val m_rjust(Val self, Val w, Val fill);
Val m_splitlines(Val self);
Val m_title(Val self);
Val m_capitalize(Val self);
Val m_hex(Val self);
Val m_bit_length(Val self);
Val m_bit_count(Val self);
Val m_to_bytes(Val self, Val length, Val order);
Val m_to_bytes(Val self, Val length, Val order, Val is_signed);
Val m_match(Val self, Val s);
Val m_match(Val self, Val s, Val pos);
Val m_match(Val self, Val s, Val pos, Val endpos);
Val m_search(Val self, Val s);
Val m_search(Val self, Val s, Val pos);
Val m_search(Val self, Val s, Val pos, Val endpos);
Val m_fullmatch(Val self, Val s);
Val m_fullmatch(Val self, Val s, Val pos);
Val m_fullmatch(Val self, Val s, Val pos, Val endpos);
Val m_findall(Val self, Val s);
Val m_findall(Val self, Val s, Val pos);
Val m_findall(Val self, Val s, Val pos, Val endpos);
Val m_finditer(Val self, Val s);
Val m_finditer(Val self, Val s, Val pos);
Val m_finditer(Val self, Val s, Val pos, Val endpos);
Val m_sub(Val self, Val repl, Val s);
Val m_sub(Val self, Val repl, Val s, Val count);
Val m_subn(Val self, Val repl, Val s);
Val m_subn(Val self, Val repl, Val s, Val count);
Val m_group(Val self);
Val m_group(Val self, Val g);
Val m_group(Val self, Val g, Val g2);
Val m_group(Val self, Val g, Val g2, Val g3);
Val m_groups(Val self);
Val m_groups(Val self, Val dflt);
Val m_start(Val self);
Val m_start(Val self, Val g);
Val m_end(Val self);
Val m_end(Val self, Val g);
Val m_span(Val self);
Val m_span(Val self, Val g);
Val m_popleft(Val self);
Val m_appendleft(Val self, Val v);
Val m_close(Val self);
Val m_unpack_from(Val self, Val buf);
Val m_unpack_from(Val self, Val buf, Val off);
Val m_unpack(Val self, Val buf);
Val m_disasm_lite(Val self, Val code, Val offset);
Val m_disasm_lite(Val self, Val code, Val offset, Val count);
Val m_pack(Val self, Val a);
Val m_pack(Val self, Val a, Val b);
Val m_pack(Val self, Val a, Val b, Val c);
Val m_pack(Val self, Val a, Val b, Val c, Val d);
Val m_tobytes(Val self);
Val m_tolist(Val self);
Val m_cache_clear(Val self);
Val m_most_common(Val self);
Val m_most_common(Val self, Val n);
Val str_format_named(Val self, const Val* argv, int n, Val kwnames);
Val m_format(Val self, Val a);
Val m_format(Val self, Val a, Val b);
Val m_format(Val self, Val a, Val b, Val c);
Val m__replace(Val self);
Val m__asdict(Val self);
Val m___contains__(Val self, Val k);
Val m___getitem__(Val self, Val k);
Val m___setitem__(Val self, Val k, Val v);
Val m___delitem__(Val self, Val k);
Val m___len__(Val self);
Val m___eq__(Val self, Val o);
Val m___hash__(Val self);
Val m___iter__(Val self);
Val m___next__(Val self);
Val m___repr__(Val self);
Val m___str__(Val self);
Val m___enter__(Val self);
Val m___exit__(Val self, Val a, Val b, Val c);

// The generic doors: a builtin by its number, a builtin method by its attribute.
Val call_builtin(int id, const Val* argv, int n, Val kwnames);
Val call_builtin_method(Val self, uint32_t attr, const Val* argv, int n, Val kwnames);
Val builtin_obj(int id);            // the function object of builtin `id`
int builtin_id(const char* name);   // -1 if there is none
extern const char* const g_builtin_names[];
extern const int g_nbuiltins;

}  // namespace rt
