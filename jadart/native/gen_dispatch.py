"""Write the runtime's table of builtins from the declarations in rt/rt_lib.h.

A builtin function or method called by a name the translator can see is called
directly. One reached through a value (`key=len`, `d.get` kept in a variable, a method
named off its type) goes through two switches, which this writes, with the list of what
exists for the translator to read (`avail.json`).

    python -m jadart.native.gen_dispatch
"""
from __future__ import annotations

import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
RT = HERE / "rt"

# Library functions that may be passed around as values, by the name the source uses.
LIB = {
    "re.escape": ("re_escape", 1),
    "re.compile": ("re_compile", 2),
    "copy.copy": ("copy_copy", 1),
    "heapq.heappush": ("heap_push", 2),
    "heapq.heappop": ("heap_pop", 1),
    "heapq.heapify": ("heap_heapify", 1),
    "sys.intern": ("b_intern", 1),
}

# The methods each builtin kind answers to, for `getattr` and a method kept as a value.
DICT = ("get items keys values pop update setdefault clear copy popitem __getitem__ "
        "__setitem__ __delitem__ __contains__ __len__ __iter__ __eq__ __repr__")
LIST = ("append extend insert remove index count sort reverse pop clear copy "
        "__getitem__ __setitem__ __delitem__ __contains__ __len__ __iter__ __eq__ "
        "__repr__")
FROZEN = ("copy union intersection difference isdisjoint issubset issuperset "
          "symmetric_difference __contains__ __len__ __iter__ __eq__ __hash__ __repr__")
SET = FROZEN + (" add discard remove pop clear update intersection_update "
                "difference_update symmetric_difference_update")
STR = ("strip lstrip rstrip split rsplit join startswith endswith find rfind index "
       "rindex count replace lower upper partition rpartition isdigit isalpha isalnum "
       "isidentifier isspace isupper islower isdecimal isascii removeprefix "
       "removesuffix translate format encode zfill ljust rjust splitlines title "
       "capitalize isprintable __getitem__ __contains__ __len__ __iter__ __eq__ "
       "__hash__ __repr__ __str__")
BYTES = ("strip lstrip rstrip split rsplit join startswith endswith find rfind index "
         "count replace lower upper partition rpartition decode hex removeprefix "
         "removesuffix __getitem__ __contains__ __len__ __iter__ __eq__ __hash__ "
         "__repr__")
#: Methods that take any number of arguments: past the arities declared one by one,
#: `m_NAME_n(self, argv, n)` answers.
MANY = ("union", "update")
#: The builtin methods whose arguments a call may name, each as its signature in
#: Python writes it (a name before "/" is given by position alone, one after "*" by
#: name alone), then the kinds of value the names belong to: another kind with a
#: method of that name takes other names, or none. Last, how many of the parameters
#: the runtime's method cannot do without (to_bytes has defaults from 3.11 on only).
METHOD_SIGS = {
    "sort": (("*", "key", "reverse"), ("K_LIST",), 0),
    "split": (("sep", "maxsplit"), ("K_STR", "K_STRSUB", "K_BYTES", "K_BYTEARRAY"), 0),
    "rsplit": (("sep", "maxsplit"), ("K_STR", "K_STRSUB", "K_BYTES", "K_BYTEARRAY"), 0),
    "sub": (("repl", "string", "count"), ("K_REGEX",), 2),
    "subn": (("repl", "string", "count"), ("K_REGEX",), 2),
    "encode": (("encoding", "errors"), ("K_STR", "K_STRSUB"), 0),
    "decode": (("encoding", "errors"), ("K_BYTES", "K_BYTEARRAY"), 0),
    "to_bytes": (("length", "byteorder", "*", "signed"),
                 ("K_INT", "K_BIG", "K_BOOL", "K_INTSUB"), 2),
}
#: The ones of them a call through a value may name arguments of.
NAMED_THROUGH_A_VALUE = ("sort", "split", "rsplit")


def plain(params) -> list:
    """The names of a signature, its marks left out."""
    return [p for p in params if p not in ("/", "*")]


def by_position(params) -> int:
    """How many of the arguments of a signature a call may give by position."""
    names = [p for p in params if p != "/"]
    return names.index("*") if "*" in names else len(names)


def bind(params, pos: list, kw: dict):
    """The arguments of a call in the order of the names of `params`, None for one
    not given: `pos` by position and `kw` by name. A text that says why, where the
    call is not one the signature takes."""
    names = plain(params)
    named_from = params.index("/") if "/" in params else 0
    if len(pos) > by_position(params):
        return "more arguments by position than the call takes"
    slots = list(pos) + [None] * (len(names) - len(pos))
    for k, v in kw.items():
        if k not in names[named_from:]:
            return "a keyword the call does not take"
        if slots[names.index(k)] is not None:
            return "an argument given twice"
        slots[names.index(k)] = v
    return slots


def kinds_mask(kinds) -> str:
    return " | ".join("(1ULL << rt::%s)" % k for k in kinds)
KINDS = {
    "K_DICT": DICT, "K_LIST": LIST, "K_SET": SET, "K_STR": STR, "K_BYTES": BYTES,
    "K_TUPLE": "index count __getitem__ __contains__ __len__ __iter__ __eq__ __hash__ "
               "__repr__",
    "K_INT": "bit_length bit_count to_bytes __eq__ __hash__ __repr__ __str__",
    "K_REGEX": "match search fullmatch findall finditer sub subn split",
    "K_MATCH": "group groups start end span __getitem__",
    "K_DEQUE": "append appendleft pop popleft extend clear __len__ __iter__ "
               "__getitem__",
    "K_GEN": "close __iter__ __next__",
    "K_STRUCT": "unpack unpack_from pack",
    "K_ARRAY": "append tobytes tolist __getitem__ __len__ __iter__",
    "K_WEAK": "disasm_lite",
    "K_ITER": "__iter__ __next__",
    "K_MEMO": "cache_clear",
    "K_FLOAT": "__eq__ __hash__ __repr__ __str__",
}


def declarations() -> tuple[dict[str, list[int]], dict[str, list[int]]]:
    """The arities declared for each builtin function and each method."""
    funcs: dict[str, list[int]] = {}
    meths: dict[str, list[int]] = {}
    for line in (RT / "rt_lib.h").read_text().splitlines():
        m = re.match(r"Val ([bm])_(\w+)\((.*)\);", line.strip())
        if not m:
            continue
        kind, name, params = m.groups()
        parts = [p.strip() for p in params.split(",")] if params.strip() else []
        if any(not p.startswith("Val ") for p in parts):
            continue                    # takes an array: called only by name
        if kind == "b":
            funcs.setdefault(name, []).append(len(parts))
        elif parts and parts[0] == "Val self":
            meths.setdefault(name, []).append(len(parts) - 1)
    return funcs, meths


def names() -> list[str]:
    text = (RT / "rt_names.h").read_text()
    body = text.split("// BEGIN NAMES")[1].split("// END NAMES")[0]
    return re.findall(r"X\((\w+)\)", body)


def args(n: int, first: int = 0) -> str:
    return ", ".join(f"argv[{i}]" for i in range(first, first + n))


def main() -> None:
    funcs, meths = declarations()
    attr_names = names()
    out = ["// Written by gen_dispatch.py from rt_lib.h: do not edit.",
           "namespace rt {", ""]
    ids = sorted(funcs) + sorted(LIB)
    out.append("const char* const g_builtin_names[] = {")
    out += [f'    "{n}",' for n in ids]
    out += ["};", f"const int g_nbuiltins = {len(ids)};", ""]
    out += ["int builtin_id(const char* name) {",
            "    for (int i = 0; i < g_nbuiltins; i++)",
            "        if (!strcmp(g_builtin_names[i], name)) return i;",
            "    return -1;", "}", ""]
    out += ["Val call_builtin_kw(int id, const Val* argv, int n, Val kwnames);",
            "Val call_type_method(uint32_t attr, const Val* argv, int n, Val kwnames);",
            "",
            "Val call_builtin(int id, const Val* argv, int n, Val kwnames) {",
            "    if (id < 0) return call_type_method((uint32_t)-id, argv, n, kwnames);",
            "    if (kwnames && O(kwnames)->aux) return call_builtin_kw(id, argv, n, "
            "kwnames);",
            "    switch (id) {"]
    for i, name in enumerate(ids):
        out.append(f"    case {i}:")
        if name in funcs:
            for n in sorted(set(funcs[name])):
                out.append(f"        if (n == {n}) return b_{name}({args(n)});")
            if name in ("min", "max"):
                out.append(f"        if (n > 3) return b_{name}_n(argv, n, 0);")
            if name == "zip":
                out.append("        return b_zip_n(argv, n);")
        else:
            cname, n = LIB[name]
            for k in range(1, n + 1):
                pad = ", 0" * (n - k)
                if k < n and name != "re.compile":
                    continue
                out.append(f"        if (n == {k}) return {cname}({args(k)}{pad});")
        out.append("        break;")
    out += ["    }",
            '    raise_msg(E_TypeError, "a builtin called with the wrong number of '
            'arguments");', "}", ""]
    out += ["// The named arguments of a call, after the `np` given by position: every",
            "// one of them must be a name the builtin takes there (bind_named).",
            "Val call_builtin_kw(int id, const Val* argv, int n, Val kwnames) {",
            "    int nk = (int)O(kwnames)->aux, np = n - nk;",
            "    const char* name = g_builtin_names[id];",
            '    static const char* const KEY_REVERSE[] = {"key", "reverse"};',
            '    static const char* const KEY_DEFAULT[] = {"key", "default"};',
            '    static const char* const START[] = {"start"};',
            '    static const char* const BASE[] = {"base"};',
            "    Val a[2];",
            "    const Val* named = argv + np;",
            '    if (!strcmp(name, "sorted") && np == 1',
            "            && bind_named(named, nk, kwnames, KEY_REVERSE, 2, 0, a))",
            "        return b_sorted(argv[0], a[0], a[1]);",
            '    if (!strcmp(name, "min") && np == 1',
            "            && bind_named(named, nk, kwnames, KEY_DEFAULT, 2, 0, a))",
            "        return b_min_kd(argv[0], a[0], a[1]);",
            '    if (!strcmp(name, "max") && np == 1',
            "            && bind_named(named, nk, kwnames, KEY_DEFAULT, 2, 0, a))",
            "        return b_max_kd(argv[0], a[0], a[1]);",
            '    if (!strcmp(name, "min") && np > 1',
            "            && bind_named(named, nk, kwnames, KEY_DEFAULT, 1, 0, a))",
            "        return b_min_n(argv, np, a[0]);",
            '    if (!strcmp(name, "max") && np > 1',
            "            && bind_named(named, nk, kwnames, KEY_DEFAULT, 1, 0, a))",
            "        return b_max_n(argv, np, a[0]);",
            '    if (!strcmp(name, "enumerate") && np == 1',
            "            && bind_named(named, nk, kwnames, START, 1, 0, a))",
            "        return b_enumerate(argv[0], a[0]);",
            '    if (!strcmp(name, "int") && np == 1',
            "            && bind_named(named, nk, kwnames, BASE, 1, 0, a))",
            "        return b_int(argv[0], a[0]);",
            '    if (!strcmp(name, "sum") && np == 1',
            "            && bind_named(named, nk, kwnames, START, 1, 0, a))",
            "        return b_sum(argv[0], a[0]);",
            '    refuse("a builtin called with keywords through a value");', "}", ""]
    out += ["// TYPE.name(args): the few functions that hang off a builtin type. 0 where",
            "// `name` is a plain method, whose first argument is then its `self`.",
            "Val call_type_method(uint32_t attr, const Val* argv, int n, Val kwnames) {",
            "    int tid = (int)O(argv[0])->aux;",
            "    if (tid == K_INT && attr == A_from_bytes) {",
            "        // The byte order has a default only from Python 3.11: left out,",
            "        // the call is not followed.",
            '        static const char* const NAMES[] = '
            '{"bytes", "byteorder", "signed"};',
            "        Val a[3];",
            "        if (!bind_named(argv + 1, n - 1, kwnames, NAMES, 3, 2, a)",
            "                || !a[0] || !a[1])",
            '            refuse("int.from_bytes with these arguments");',
            "        return int_from_bytes(a[0], a[1], a[2]);",
            "    }",
            "    if (kwnames && O(kwnames)->aux) return 0;",
            "    if (tid == K_DICT && attr == A_fromkeys && (n == 2 || n == 3))",
            "        return dict_fromkeys(argv[1], n == 3 ? argv[2] : 0);",
            "    return 0;", "}", ""]
    out += ["Val call_builtin_method(Val self, uint32_t attr, const Val* argv, int n, "
            "Val kwnames) {",
            "    if (kwnames && O(kwnames)->aux) {",
            "        Val a[4];",
            "        uint64_t kind = 1ULL << kind_of(self);"]
    for name in NAMED_THROUGH_A_VALUE:
        params, kinds, need = METHOD_SIGS[name]
        if need:
            raise SystemExit(f"{name}: an argument it needs is not checked here")
        took = plain(params)
        if len(took) not in meths[name]:
            raise SystemExit(f"{name}: no m_{name} that takes all of {took}")
        mask = kinds_mask(kinds).replace("rt::", "")
        out += [f"        if (attr == A_{name} && (kind & ({mask}))) {{",
                "            static const char* const NAMES[] = {%s};"
                % ", ".join('"%s"' % p for p in took),
                f"            if (bind_named(argv, n, kwnames, NAMES, {len(took)}, "
                f"{by_position(params)}, a))",
                f"                return m_{name}(self, "
                + ", ".join(f"a[{i}]" for i in range(len(took))) + ");",
                "        }"]
    out += ["        // The names str.format takes are the fields of its text.",
            "        if (attr == A_format "
            "&& (kind & ((1ULL << K_STR) | (1ULL << K_STRSUB))))",
            "            return str_format_named(self, argv, n, kwnames);",
            '        refuse_kw_method(attr);',
            "    }",
            "    switch (attr) {"]
    for name in attr_names:
        if name not in meths:
            continue
        out.append(f"    case A_{name}:")
        most = by_position(METHOD_SIGS[name][0]) if name in METHOD_SIGS else 99
        for n in sorted(set(meths[name])):
            if n > most:
                continue                # the rest are given by name alone
            call = f"m_{name}(self{', ' if n else ''}{args(n)})"
            out.append(f"        if (n == {n}) return {call};")
        if name in MANY:
            out.append(f"        return m_{name}_n(self, argv, n);")
        else:
            out.append("        break;")
    out += ["    default: raise_attr(self, attr);", "    }",
            '    raise_msg(E_TypeError, "a builtin method called with the wrong number '
            'of arguments");', "}", ""]
    out += ["bool kind_has_method(uint8_t kind, bool frozen, uint32_t attr) {",
            "    switch (kind) {"]
    for kind, text in KINDS.items():
        words = text.split()
        missing = [w for w in words if w not in attr_names]
        if missing:
            raise SystemExit(f"{kind}: not in rt_names.h: {missing}")
        out.append(f"    case {kind}:")
        if kind == "K_SET":
            frozen = FROZEN.split()
            out.append("        if (frozen) switch (attr) {")
            out.append("            " + " ".join(f"case A_{w}:" for w in frozen)
                       + " return true;")
            out.append("            default: return false;")
            out.append("        }")
        out.append("        switch (attr) {")
        for i in range(0, len(words), 6):
            out.append("        " + " ".join(f"case A_{w}:" for w in words[i:i + 6]))
        out.append("            return true;")
        out.append("        default: return false;")
        out.append("        }")
    out += ["    default: return false;", "    }", "}", "", "}  // namespace rt", ""]
    (RT / "rt_dispatch.inc").write_text("\n".join(out))
    avail = {"functions": {n: sorted(set(a)) for n, a in funcs.items()},
             "methods": {n: sorted(set(a)) for n, a in meths.items()},
             "builtin_ids": {n: i for i, n in enumerate(ids)},
             "names": attr_names}
    (HERE / "avail.json").write_text(json.dumps(avail, indent=1, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
