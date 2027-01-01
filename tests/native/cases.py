"""cases.py LIB [NAME...]: call the small programs of jdt/ in Python and in the engine
built from them (LIB), and compare the two down to types, order and sharing.

A function is called with each row of ARGS under its name, or once with nothing. Its
name says what is wanted of the engine:

    t_*  the same value, or the same class of exception
    x_*  the same, or the call given up: never another answer
    r_*  the call given up
    d_*  under the recursion limit a program starts with: the same value, or given up;
         never an answer where Python stopped with RecursionError
    k_*  as t_*, with the tables the engine keeps as the first argument (jdt/kept.py)

Before the calls, `changes` makes of the running program another one than the engine
was made from, one way at a time, and the loader must find each (native/check.py).

Prints each difference and one line of counts; the exit status is 1 if any call came
out wrong. tests/test_native_cases.py builds the engine and runs this file.
"""
import copy as _copy
import functools
import importlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "..", "..")]
sys.setrecursionlimit(10000)

from jadart import native  # noqa: E402
from same import deep_eq  # noqa: E402

#: The modules the engine of the tests is built from, in the order they are loaded.
MODULES = ("jdt.basic", "jdt.vlike", "jdt.fuzz", "jdt.helper", "jdt.more", "jdt.kept",
           "jdt.deep", "jdt.crit", "jdt.cls", "jdt.args", "jdt.prog")

ARGS = {"t_misc": [(10, ["apple", "bob", "banana", "kiwi"]), (3, []), (0, ["ab"])],
        "t_sets": [(seed, 60 + seed % 7 * 40) for seed in range(1, 301)] +
                  [(seed, 200, only) for only in range(8, 36) for seed in range(1, 13)],
        "t_dicts": [(seed, 50 + seed % 5 * 30) for seed in range(1, 101)]}


def _walked(seed):
    """A set with a history: grown, thinned and grown again."""
    import random
    r = random.Random(seed)
    kind = seed % 3
    def el():
        if kind == 0:
            return r.randrange(60)
        if kind == 1:
            return 16384 + 4 * r.randrange(3000)
        return r.choice([r.randrange(50), (r.randrange(4), r.randrange(4)),
                         -r.randrange(9)])
    s = set()
    for _ in range(r.randrange(1, 80)):
        s.add(el())
    for x in list(s):
        if r.random() < 0.4:
            s.discard(x)
    if r.random() < 0.5:
        for _ in range(r.randrange(30)):
            s.add(el())
    if r.random() < 0.3 and s:
        s.pop()
    fs = frozenset(el() for _ in range(r.randrange(20)))
    return (s, fs, [el() for _ in range(r.randrange(6))])


ARGS["t_order"] = [_walked(seed) for seed in range(400)]
ARGS["t_renamed_new"] = [(0,), (3,), (9,)]
ARGS["t_views"] = [importlib.import_module("jdt.more").view_case(seed, 2 + seed % 23 * 3)
                   for seed in range(1, 401)]
ARGS["t_hash_values"] = [(k,) for k in range(40)]
_EDGES = [0, 3, 30, 60, 90, 100, 110, 150, 160, 200, 240, 246, 250, 290, 300, 305, 310,
          320, 325, 330, 333, 334, 340, 400, 490, 496, 498, 500, 660, 900, 985, 990, 996,
          1000, 1100, 3000]
for _name in dir(importlib.import_module("jdt.deep")):
    if _name.startswith("d_"):
        ARGS[_name] = [(n,) for n in _EDGES]
for _name in ("d_data_eq", "d_data_lt", "d_data_repr"):
    ARGS[_name] = [(n, kind) for n in _EDGES + [9000, 20000] for kind in (0, 1, 2)
                   if not (_name == "d_data_lt" and kind == 2)]
for _name in ("d_data_hash", "d_data_key", "d_data_setin"):
    ARGS[_name] = [(n,) for n in _EDGES + [9000, 20000]]
ARGS["d_data_return"] = [(n,) for n in (0, 3, 150, 300, 330, 340, 400, 500, 900)]


def deep_case(eng, name, fn, args):
    """One call under the limit a program starts with, beside Python's own. Answers ""
    where the two agree, a text where they do not, and (what Python did,) where the
    engine gave the call up."""
    sys.setrecursionlimit(1000)
    try:
        try:
            want = ("ok", fn(*args))
        except RecursionError:
            want = ("deep",)
        try:
            status, got = eng.call(name, args)
        except RecursionError:
            return "the call itself raised RecursionError"
    finally:
        sys.setrecursionlimit(100000)
    try:
        if status == native.REFUSED:
            return (want[0],)
        if status != native.OK:
            return "the engine raised %s" % got
        if want[0] == "deep":
            return "Python stopped, the engine answered"
        try:
            return deep_eq(want[1], got) or ""
        except RecursionError:
            return "" if want[1] == got else "another answer"
    finally:
        sys.setrecursionlimit(10000)
ARGS["r_set_display_consts"] = [(1,)]
_crit = importlib.import_module("jdt.crit")
ARGS["t_float_repr"] = [(lo, lo + 60) for lo in range(0, len(_crit._FLOATS), 60)]
ARGS["t_float_divmod"] = [(i, op) for i in range(len(_crit._FDIV)) for op in (0, 1, 2)]
ARGS["t_pow"] = [(i,) for i in range(len(_crit._POW))]
ARGS["x_format"] = [(i, j) for i in range(len(_crit._FVALS))
                    for j in range(len(_crit._SPECS))]
ARGS["t_format_used"] = [(i, j) for i in range(len(_crit._FVALS_USED))
                         for j in range(len(_crit._SPECS_USED))]
ARGS["t_percent"] = [(i,) for i in range(len(_crit._PCT))]
ARGS["t_bytes_in"] = [(i,) for i in range(len(_crit._BIN))]
ARGS["t_maketrans"] = [(i,) for i in range(len(_crit._TRANS))]
ARGS["t_maketrans2"] = [(i,) for i in range(4)]
ARGS["t_to_bytes"] = [(i,) for i in range(len(_crit._TB))]
ARGS["t_bytes_is"] = [(i,) for i in range(len(_crit._BIS))]
ARGS["t_bytes_case"] = ARGS["t_bytes_is"]
ARGS["t_range_eq"] = [(i, j) for i in range(len(_crit._RANGES))
                      for j in range(len(_crit._RANGES))]
ARGS["t_int_base"] = [(i,) for i in range(12)]
ARGS["t_hash_fixed"] = [(i,) for i in range(len(_crit._HASHED))]
ARGS["r_hash_text"] = [(i,) for i in range(6)]
ARGS["x_hash_nan"] = [(0,), (1,)]
ARGS["r_hash_object"] = [(i,) for i in range(4)]
ARGS["t_hash_own"] = [(k,) for k in range(5)]
ARGS["t_bound_keys"] = [(1,)]
ARGS["t_sum"] = [(k,) for k in range(10)]
ARGS["x_sum_floats"] = [(k,) for k in range(4)]
ARGS["t_empty_text"] = [_crit.empty_case(seed) for seed in range(1, 2001)]
ARGS["t_empty_pairs"] = [(i, j) for i in range(len(_crit._POOL))
                         for j in range(len(_crit._POOL))]
ARGS["t_special"] = [(k,) for k in range(len(_crit._SPECIAL))]
ARGS["t_isinstance_nested"] = [(n,) for n in (0, 1, 5, 50, 100, 200, 300)]
ARGS["x_isinstance_deep"] = [(n,) for n in (400, 900, 5000, 200000)]
ARGS["x_pow_odd"] = [(i,) for i in range(len(_crit._POW_ODD))]
ARGS["x_special_odd"] = [(0,), (1,), (2,)]
ARGS["x_special_bool"] = [(0,), (1,), (2,)]
ARGS["x_percent_odd"] = [(i,) for i in range(4)]
for _name, _n in (("t_hasattr", 6), ("t_hasattr_raises", 3), ("t_dc_repr", 5),
                  ("t_dc_eq", 4), ("t_dc_hash", 2), ("x_dc_hash", 2),
                  ("x_dc_unhashable", 3),
                  ("x_eq_no_hash", 2), ("t_frozen", 2), ("x_frozen_set", 2),
                  ("t_tuple_sub", 3), ("x_tuple_sub", 2), ("t_nt_set", 2),
                  ("t_str_sub", 6), ("t_int_sub", 2), ("x_int_sub", 2), ("t_ior", 3),
                  ("t_mapping_cls", 2), ("x_mapping", 8), ("x_not_called", 9),
                  ("x_sort_odd", 6), ("t_sort_plain", 4), ("t_one_item", 2),
                  ("x_one_item", 2), ("x_over_builtin", 4)):
    ARGS[_name] = [(k,) for k in range(_n)]
_cls = importlib.import_module("jdt.cls")
ARGS["t_set_in"] = [(_copy.copy(s),) for s in _cls._WIRE_SETS]
ARGS["t_set_in_more"] = [(_copy.copy(s), k) for s in _cls._WIRE_SETS
                         if type(s) is set for k in (0, 1, 3, 7, 20)]
ARGS["x_set_out"] = [(_copy.copy(s), k) for s in _cls._WIRE_SETS
                     if type(s) is set for k in (0, 2, 9)]
ARGS["x_set_out_made"] = [(n, d) for n in (0, 1, 2, 3, 5, 8, 13, 30) for d in (1, 2, 3)]
_SLICED = ((0, 10, 1), (5, 50, 3), (20, -7, -2), (0, 0, 1), (3, 4, 7))
ARGS["t_range_slice"] = [(a, b, c, lo, hi, st)
                         for a, b, c in _SLICED
                         for lo in (None, 0, 2, -3, 40, -40)
                         for hi in (None, 0, 5, -1, 60, -60)
                         for st in (None, 1, 2, -1, -3)]
ARGS["x_args_worded"] = [(0, "x"), (0, "1.5"), (1, 5), (1, 2), (2, "q"), (2, "7"),
                         (3, -1), (3, 65), (4, 9), (4, 1)]
ARGS["t_chr_kind"] = [(v,) for v in (65, 0x10ffff, 0x110000, -1, 2 ** 31 - 1, 2 ** 31,
                                     2 ** 40, -2 ** 31, -2 ** 31 - 1)]
_B3 = b"\x01\x02\x83"
ARGS["t_from_bytes"] = [(k,) for k in range(5)]
for _name in ("x_fb_default", "x_fb_signed_only", "x_fb_pos_signed"):
    ARGS[_name] = [(_B3,), (b"",), (b"\xff" * 9,)]
ARGS["x_fb_value"] = [(k, _B3) for k in range(7)]
ARGS["t_tb_forms"] = [(k, n) for k in range(7) for n in (258, 0, 65535)]
for _name in ("x_tb_pos_signed", "x_tb_class_short", "x_int_add", "x_int_eq",
              "x_int_hash", "x_object_repr", "x_object_eq"):
    ARGS[_name] = [(258,), (5,), (-3,)]
ARGS["x_tb_value"] = [(k, n) for k in range(3) for n in (258, 5)]
ARGS["x_str_eq"] = [(0,), (1,)]
ARGS["t_class_plain"] = [(k,) for k in range(8)]
ARGS["x_class_wrong"] = [(k,) for k in range(6)]
ARGS["x_class_value"] = [(k,) for k in range(7)]
ARGS["t_eq_named"] = [(k,) for k in range(4)]
ARGS["x_eq_kinds"] = [(k,) for k in range(6)]
ARGS["t_bisect"] = [(k, x) for k in range(6) for x in (0, 3, 4, 13, 20)]
ARGS["x_bisect_odd"] = [(k, x) for k in range(5) for x in (0, 3, 20)]
ARGS["x_bisect_key_pos"] = [(3,)]
_DQ = ([0, 5, 6, 0, 6, 0], [], [1], [4, 1, 7, 0])
ARGS["t_deque"] = [(k, list(xs)) for k in range(4) for xs in _DQ]
ARGS["x_deque_changed"] = [(k, list(xs)) for k in range(5) for xs in _DQ]
ARGS["x_zip3"] = [([1, 2], [3], [4, 5, 6])]
ARGS["x_counter_kw"] = [([1, 2, 1],)]
ARGS["x_defdict_kw"] = [("default_factory",), ("x",)]
ARGS["x_heap_kw"] = [([3, 1, 2],)]
ARGS["x_str_object"] = [(5,), ("a",)]
ARGS["x_sum_kw"] = [([1, 2],)]
ARGS["t_sort_named"] = [(k, [3, 1, 2, 9, 4]) for k in range(5)]
ARGS["x_sort_pos"] = [([3, 1, 2],)]
ARGS["x_sort_pos_named"] = [([3, 1, 2],)]
ARGS["x_sort_value"] = [(k, [3, 1, 2]) for k in range(7)]
ARGS["t_split_named"] = [(k,) for k in range(3)]
ARGS["x_split_twice"] = [("a,b;c",)]
ARGS["x_split_pattern"] = [(k, "a,b,c") for k in range(4)]
ARGS["x_split_value"] = [(k, "a,b;c") for k in range(3)]
ARGS["x_none_number"] = [(k,) for k in range(13)]
ARGS["t_none_allowed"] = [(k,) for k in range(4)]
ARGS["x_fromkeys_three"] = [({1: 2},), ([3],)]
ARGS["x_fromkeys_value"] = [(k, d) for k in range(4) for d in ({1: 2}, [3, 4])]
ARGS["t_fromkeys"] = [({1: 2},), ([3, 4],)]
ARGS["t_class_called"] = [(k,) for k in range(8)]
ARGS["t_copy_container"] = [(258,), (0,)]
ARGS["x_oserror"] = [(k,) for k in range(7)]
ARGS["t_oserror_plain"] = [(2,), (258,)]
ARGS["x_unicode_error"] = [(k,) for k in range(6)]
ARGS["t_unicode_caught"] = [(0,), (1,)]
ARGS["x_exc_kw"] = [(k,) for k in range(9)]
ARGS["x_exc_kw_direct"] = [(1,)]
ARGS["x_range_bool"] = [(k,) for k in range(5)]
ARGS["x_copy_own"] = [(258,)]
ARGS["x_need_left_out"] = [(258, k) for k in range(9)]
ARGS["x_need_builtin"] = [(258, k) for k in range(6)]
ARGS["t_need_given"] = [(258,), (6,)]
ARGS["x_sub_named"] = [(258,)]
ARGS["t_set_init"] = [(258, k) for k in range(4)]
ARGS["t_frozenset_init"] = [(258, 0), (258, 1)]
ARGS["x_set_init_two"] = [(258,)]
ARGS["t_format_named"] = [("x3", k) for k in range(4)]
ARGS["x_format_wrong"] = [("x3", k) for k in range(7)]
ARGS["t_named_at_run"] = [(7, "add"), (7, "mul_"), (7, "zz"), (7, "")]
ARGS["t_named_absent"] = [(7, "add"), (7, "zz"), (7, "mul_")]
ARGS["x_named_dunder"] = [(7, "class"), (7, "zz"), (7, "doc")]
ARGS["t_fwd"] = [(3, "pair"), (3, "zz_none"), (3, "takes")]
ARGS["x_fwd_missing"] = [(3, "zz_none"), (3, "pair")]
ARGS["t_kw_stars"] = [(258,), (0,)]
ARGS["x_kw_twice"] = [(258, k) for k in range(8)]
ARGS["x_dict_two"] = [(258,)]
ARGS["x_dict_two_star"] = [(258, k) for k in range(3)]
ARGS["t_dict_star"] = [(258, 0)]
ARGS["x_class_attr_words"] = [(k,) for k in range(3)]
ARGS["t_class_attr_caught"] = [(0,), (1,)]
ARGS["x_partial_kw"] = [(1, 3)]
ARGS["x_counter_fromkeys"] = [("ab",)]
ARGS["x_class_called"] = [(k,) for k in range(15)]
ARGS["t_bytes_find"] = [(0,)]
ARGS["x_bytes_find"] = [(k,) for k in range(4)]
ARGS["x_bisect_unordered"] = [(k, x) for k in range(5) for x in (0, 1, 6)]
ARGS["t_bisect_rows"] = [(0,), (3,), (4,), (9,)]
ARGS["x_bit_count"] = [(13,), (-7,), (2 ** 70,)]
ARGS["t_affix"] = [(k,) for k in range(3)]
ARGS["x_affix_type"] = [(k,) for k in range(5)]
ARGS["x_fromhex_kw"] = [("00ff",)]
ARGS["x_maketrans_kw"] = [("ab", "xy")]
ARGS["x_fromhex_unknown"] = [(k,) for k in range(3)]
_more = importlib.import_module("jdt.more")
ARGS["t_int_text"] = [(i, b) for i in range(len(_more._INT_TEXT))
                      for b in (-1, 0, 2, 8, 10, 16, 36)]
ARGS["t_int_wide"] = [(i, b) for i in range(len(_more._INT_WIDE))
                      for b in (-1, 0, 10, 16)]
ARGS["x_int_digit"] = [(i,) for i in range(len(_more._INT_DIGIT))]
ARGS["r_int_long"] = [(1,)]
ARGS["r_int_long_text"] = [(1,)]
ARGS["t_int_long_ok"] = [(1,)]
ARGS["r_memo_clear"] = [(1,)]
ARGS["r_memo_attr"] = [(1,)]
ARGS["t_set_display_member"] = [(3,), (4,)]
ARGS["t_none_in_sets"] = [(k,) for k in range(40)]
ARGS["r_views_items_xor"] = [(1,)]
ARGS["x_wide_case"] = [(k,) for k in range(0, 3499, 2)]
ARGS["t_wide_class"] = [(k,) for k in range(41)]
ARGS["r_wide_private_plane"] = [(5,)]
ARGS["r_wide_unassigned_plane"] = [(7,)]
ARGS["t_bytes_classes"] = [(k,) for k in range(7)]
ARGS["x_renamed_half"] = [(4,)]
for _name in ("t_stored_on_function", "t_second_name", "x_second_name_never",
              "x_second_name_always", "x_second_name_tried", "x_second_name_looped",
              "t_names_of_the_module", "t_method_type", "t_tables"):
    ARGS[_name] = [(258,), (3,)]
ARGS["x_method_type_builtin"] = [(k,) for k in range(4)]
# For the k_* tests, after the kept tables themselves: a value, or what to make of them.
KARGS = {"k_arg": [(lambda t: t.box, lambda t: (t.box, t.loop))]}
KARGS["x_same"] = [(i, j) for i in range(len(importlib.import_module("jdt.kept")._SAME))
                   for j in range(4)]
KARGS["x_same_t"] = [(i, j)
                     for i in range(len(importlib.import_module("jdt.kept")._SAME_T))
                     for j in range(3)]
KARGS["x_same_d"] = KARGS["x_same_t"]
KARGS["x_same_f"] = [(i, j)
                     for i in range(len(importlib.import_module("jdt.kept")._SAME_F))
                     for j in range(6)]


def changes(eng):
    """Make of the running program another one than the engine was made from, one
    way at a time: Engine.changed must say so each time, and say nothing before and
    once the thing is put back. Nor may it say anything of what the program does
    to itself as it runs. Answers (how many ways were tried, how many of them came
    out wrong)."""
    first = eng.changed()
    if first is not None:
        print("CHANGED where nothing was: %s" % first)
        return 1, 1
    prog = importlib.import_module("jdt.prog")
    named = prog._Named
    gone = object()
    k = vars(named)["k"]

    def attr(owner, name, value):
        """(do, undo) of a name of `owner` bound to `value`, or taken away."""
        old = vars(owner).get(name, gone)

        def put(v):
            if v is gone:
                delattr(owner, name)
            else:
                setattr(owner, name, v)
        return (lambda: put(value)), (lambda: put(old))

    def item(table, key, value):
        old = table[key]
        return (lambda: table.__setitem__(key, value)), \
            (lambda: table.__setitem__(key, old))

    ways = [
        ("a function bound to another", attr(prog, "_plain", prog._tagged)),
        ("a function taken away", attr(prog, "_plain", gone)),
        ("a function under a wrapper", attr(
            prog, "_plain", functools.wraps(prog._plain)(lambda x: x))),
        ("a cached function without its cache", attr(
            prog, "_remembered", prog._remembered.__wrapped__)),
        ("a class bound to another", attr(prog, "_Named", prog._Never)),
        ("a method replaced", attr(named, "f", k)),
        ("a second name taken away", attr(named, "g", gone)),
        ("a second name pointed elsewhere", attr(named, "g", k)),
        ("a function of the module given to a class", attr(named, "h", prog._plain)),
        ("a static method where the body has a method", attr(
            named, "k", staticmethod(k))),
        ("something stored on a function", attr(prog._plain, "note", 1)),
        ("something stored on a method", attr(vars(named)["f"], "note", 1)),
        ("another value stored on a function", attr(prog._tagged, "count", 4)),
        ("less stored on a function", attr(prog._tagged, "extra", gone)),
        ("a setting changed", attr(prog, "LIMIT", 41)),
        ("a setting that became another kind of number", attr(prog, "LIMIT", 40.0)),
        ("a value of a class changed", attr(named, "SIZE", 5)),
        ("a module's name bound to something else", attr(prog, "sys", None)),
        ("a function of another module replaced here", attr(
            prog, "twice", lambda v: v)),
        ("a function of a library replaced here", attr(
            prog, "calcsize", lambda f: 8)),
        ("a table bound to its like", attr(prog, "SHIFTS", dict(prog.SHIFTS))),
        ("an entry of a table changed", item(prog.SHIFTS, "lsl", "<<<")),
        ("a word more in a set", (lambda: prog.WORDS.add("gamma"),
                                  lambda: prog.WORDS.discard("gamma"))),
        ("a list inside a table changed", (lambda: prog.DEEP["a"].append(3),
                                           lambda: prog.DEEP["a"].pop())),
        ("a list of a table replaced", item(prog.ROWS, "a", [1, 2])),
        ("an entry of a table handed on", item(prog.ORDER, "b", "hs")),
        ("an entry of a table the program binds again", item(prog.PICKED, "x", 3)),
        ("a default replaced", (
            lambda: setattr(prog._stepped, "__defaults__", (8,)),
            lambda: setattr(prog._stepped, "__defaults__", (7,)))),
    ]
    bad = 0
    for what, (do, undo) in ways:
        do()
        said = eng.changed()
        undo()
        after = eng.changed()
        if said is None or after is not None:
            bad += 1
            print("CHANGE %s: said %r, and %r once it was put back"
                  % (what, said, after))
        elif os.environ.get("SHOW_GIVEN"):
            print("  %s: %s" % (what, said))
    # What the program does to itself as it runs, and a number that says the same
    # from another object, are no change.
    quiet = [("the program filled a table of its own", (
                  lambda: [prog.t_tables(n) for n in range(40)], lambda: None)),
             ("a number bound to its like", attr(prog, "BIG", int("5000"))),
             ("a text bound to its like", attr(
                 prog._tagged, "extra", "".join(["on the ", "function"])))]
    for what, (do, undo) in quiet:
        do()
        said = eng.changed()
        undo()
        if said is not None:
            bad += 1
            print("CHANGE %s: said %r" % (what, said))
    return len(ways) + len(quiet), bad


#: Names a locale that writes a comma for the decimal point may have here.
COMMA = ("de_DE.UTF-8", "de_DE.utf8", "fr_FR.UTF-8", "fr_FR.utf8", "es_ES.UTF-8",
         "it_IT.UTF-8", "pt_BR.UTF-8", "ru_RU.UTF-8", "nl_NL.UTF-8", "de_DE", "fr_FR")


def comma(eng):
    """The calls that print and read floats, again in a process whose locale writes
    a comma for the decimal point, as a program that uses Jadart may have set it:
    Python's own text does not change with it, nor may the engine's. Answers (how
    many calls, how many came out wrong), or None where no such locale is to be
    had on this system."""
    import locale
    was = locale.setlocale(locale.LC_NUMERIC)
    for name in COMMA:
        try:
            locale.setlocale(locale.LC_NUMERIC, name)
        except locale.Error:
            continue
        if locale.localeconv()["decimal_point"] == ",":
            break
    else:
        locale.setlocale(locale.LC_NUMERIC, was)
        return None
    total = bad = 0
    try:
        mod = importlib.import_module("jdt.crit")
        for name in ("t_float_repr", "t_float_divmod", "t_pow", "t_format_used",
                     "t_percent", "t_special", "t_sum"):
            fn = getattr(mod, name)
            for args in ARGS[name]:
                total += 1
                try:
                    want = ("ok", fn(*args))
                except Exception as e:
                    want = ("exc", type(e).__name__)
                status, got = eng.call("jdt.crit:" + name, args)
                if status == native.OK:
                    r = deep_eq(want[1], got) if want[0] == "ok" else "Python raised"
                elif status == native.RAISED:
                    r = "" if want[0] == "exc" and got.startswith(want[1]) else \
                        "the engine raised %s" % got
                else:
                    r = "given up: %s" % got
                if r:
                    bad += 1
                    if bad < 10:
                        print("COMMA %s%r: %s" % (name, args, r[:200]))
    finally:
        locale.setlocale(locale.LC_NUMERIC, was)
    return total, bad


def main(argv):
    eng = native.Engine(argv[0])
    argv = argv[1:]
    if eng.missing:
        for i, why in sorted(eng.missing.items()):
            print("  state not given: %s: %s" % (eng.manifest["state"][i], why))
    bad = total = gave_up = shown = 0
    if not argv:
        total, bad = changes(eng)
        under = comma(eng)
        if under is None:
            print("  no locale with a decimal comma here: floats under one not tried")
        else:
            total, bad = total + under[0], bad + under[1]
            print("  under a locale with a decimal comma: %d calls, %d not the same"
                  % under)
    byop = {}
    deep = {}
    edge = {}
    answered = {}
    for modname in eng.manifest["modules"]:
        mod = importlib.import_module(modname)
        root = None
        if hasattr(mod, "make"):
            # Tables the engine keeps: handed over once, then the first argument.
            root = mod.make()
            carried = eng.keep(root)
            print("  %s: kept %d values, carried %s"
                  % (modname, len(eng.schema.kept), carried))
        for name in sorted(vars(mod)):
            if name[:2] not in ("t_", "r_", "k_", "x_", "d_"):
                continue
            if argv and name not in argv:
                continue
            if (root is None) != (name[:2] == "t_" or not hasattr(mod, "make")):
                continue
            fn = getattr(mod, name)
            arglist = ARGS.get(name, [()])
            if root is not None:
                arglist = [(root,) + tuple(a(root) if callable(a) else a for a in args)
                           for args in KARGS.get(name, [()])]
            for args in arglist:
                total += 1
                if name.startswith("d_"):
                    r = deep_case(eng, modname + ":" + name, fn, args)
                    if isinstance(r, tuple):
                        gave_up += 1
                        deep[r[0]] = deep.get(r[0], 0) + 1
                        if r[0] == "deep":
                            first = edge.get(name)
                            edge[name] = args if first is None else min(first, args)
                    elif not r:
                        answered[name] = max(answered.get(name, args), args)
                    else:
                        bad += 1
                        if bad < 60:
                            print("DIFF %s%r: %s" % (name, args, r[:200]))
                    continue
                status, got = eng.call(modname + ":" + name, args)
                if name.startswith("k_back") and status == native.OK:
                    # What the engine keeps comes back as the object it was.
                    want = fn(*args)
                    flat = lambda v: v if isinstance(v, (list, tuple)) else [v]
                    if len(flat(got)) != len(flat(want)) or any(
                            a is not b and not isinstance(a, (tuple, int))
                            for a, b in zip(flat(got), flat(want))):
                        bad += 1
                        print("NOT THE SAME OBJECT %s: %.200r" % (name, got))
                    continue
                if name.startswith("r_"):
                    fn(*args)
                    # What the engine cannot do as Python does, it must give up.
                    if status != native.REFUSED:
                        bad += 1
                        print("NOT REFUSED %s%r: %s %.200r" % (name, args, status, got))
                    continue
                try:
                    want = ("ok", fn(*args))
                except Exception as e:
                    want = ("exc", type(e).__name__, e.args)
                if status == native.OK:
                    r = None
                    if want[0] != "ok":
                        r = "Python raised %r, the engine answered %.200r" % (want, got)
                    else:
                        r = deep_eq(want[1], got)
                    if r:
                        bad += 1
                        shown += 1
                        if shown < 80:
                            print("DIFF %s%r: %s" % (name, args, r[:300]))
                        if len(args) == 3 and isinstance(args[2], int):
                            byop[args[2]] = byop.get(args[2], 0) + 1
                elif status == native.RAISED:
                    if want[0] != "exc" or not got.startswith(want[1]):
                        bad += 1
                        print("DIFF %s%r: the engine raised %s, Python %.200r"
                              % (name, args, got, want))
                elif name.startswith("x_"):
                    # A question the engine may give up, and must not answer wrong.
                    gave_up += 1
                    if os.environ.get("SHOW_GIVEN"):
                        print("given up %s%r: %s"
                              % (name, args if root is None else args[1:], got))
                else:
                    bad += 1
                    print("REFUSED %s%r: %s" % (name, args, got))
    if deep:
        print("deep calls given up: %d where Python stopped, %d where it answered"
              % (deep.get("deep", 0), deep.get("ok", 0)))
        if os.environ.get("SHOW_GIVEN"):
            for name, args in sorted(answered.items()):
                print("  %-16s the engine answers to %r, Python stops from %r"
                      % (name, args, edge.get(name)))
    if byop:
        print("set walks that differ, by the one operation allowed:",
              sorted(byop.items()))
    print("%d calls, %d not the same, %d given up where that is allowed"
          % (total, bad, gave_up))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
