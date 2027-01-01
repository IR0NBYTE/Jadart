"""The body of one Python function as C++, for translate.py.

Every Python value is a `Val`. An expression is written so that C++ evaluates it in
Python's order: whatever can have an effect, or can be changed by one, is put in a
temporary of its own first, and only names that nothing can rebind meanwhile and
constants are used in place (`Atom`).
"""
from __future__ import annotations

import ast
from contextlib import contextmanager

from .gen_dispatch import METHOD_SIGS, bind, by_position, kinds_mask
from .translate import BUILTIN_TYPES, EXC_NAMES, NeedClosure, Unsupported, c_ident


def never_const(e):
    """Whether no Python folds the expression into a constant: what a display holds
    then is built each time it runs, a new object. Said only where that is certain:
    what is left out is treated as possibly one object for all runs."""
    if isinstance(e, ast.Name):
        return e.id != "__debug__"
    if isinstance(e, (ast.Attribute, ast.Call, ast.List, ast.Dict, ast.Set, ast.ListComp,
                      ast.SetComp, ast.DictComp, ast.GeneratorExp, ast.Lambda)):
        return True
    if isinstance(e, ast.Subscript):
        return never_const(e.value)
    if isinstance(e, ast.UnaryOp):
        return never_const(e.operand)
    if isinstance(e, ast.BinOp):
        return never_const(e.left) or never_const(e.right)
    if isinstance(e, ast.Tuple):
        return not any(isinstance(x, ast.Starred) for x in e.elts) and \
            any(map(never_const, e.elts))
    return False


class Atom(str):
    """A C++ expression with no effect that no later statement changes."""


class Bool(str):
    """A C++ expression of type bool."""


class Num(str):
    """A C++ expression of type int64_t that fits a small int."""


BINOPS = {ast.Add: "add", ast.Sub: "sub", ast.Mult: "mul", ast.Div: "truediv",
          ast.FloorDiv: "floordiv", ast.Mod: "mod", ast.Pow: "pow_",
          ast.LShift: "lshift", ast.RShift: "rshift", ast.BitOr: "or_",
          ast.BitXor: "xor_", ast.BitAnd: "and_"}
AUGOPS = {ast.Add: "iadd", ast.Sub: "isub", ast.Mult: "imul", ast.BitOr: "ior",
          ast.BitAnd: "iand", ast.BitXor: "ixor"}
CMPOPS = {ast.Eq: "eq", ast.NotEq: "ne", ast.Lt: "lt", ast.LtE: "le", ast.Gt: "gt",
          ast.GtE: "ge"}
NATIVE_CMP = {ast.Eq: "==", ast.NotEq: "!=", ast.Lt: "<", ast.LtE: "<=", ast.Gt: ">",
              ast.GtE: ">="}

# Builtins with one C++ function per number of arguments: name -> rt function.
SIMPLE_BUILTINS = {
    "abs": "b_abs", "hex": "b_hex", "bin": "b_bin", "oct": "b_oct", "ord": "b_ord",
    "chr": "b_chr", "hash": "b_hash", "id": "b_id", "callable": "b_callable",
    "bytes": "b_bytes", "bytearray": "b_bytearray", "reversed": "b_reversed",
    "zip": "b_zip", "map": "b_map", "filter": "b_filter", "range": "b_range",
    "iter": "b_iter", "divmod": "b_divmod", "pow": "b_pow", "round": "b_round",
    "float": "b_float", "any": "b_any", "all": "b_all", "sum": "b_sum",
    "issubclass": "b_issubclass", "format": "b_format",
}

# Library functions: name -> (rt function, parameter names, how many are required).
# A parameter not given is passed as 0.
# The library functions called by their names: the runtime's function, the signature
# as Python has it (gen_dispatch.bind: by position alone before "/", by name alone
# after "*"), and how many of its arguments a call must give. A keyword that Counter
# or defaultdict is given is a key of what they make, so they take none here.
LIB_CALLS = {
    "re.compile": ("re_compile", ("pattern", "flags"), 1),
    "re.escape": ("re_escape", ("pattern",), 1),
    "bisect.bisect_right": ("bisect_right", ("a", "x", "lo", "hi", "*", "key"), 2),
    "bisect.bisect": ("bisect_right", ("a", "x", "lo", "hi", "*", "key"), 2),
    "bisect.bisect_left": ("bisect_left", ("a", "x", "lo", "hi", "*", "key"), 2),
    "bisect.insort": ("bisect_insort", ("a", "x", "lo", "hi", "*", "key"), 2),
    "bisect.insort_right": ("bisect_insort", ("a", "x", "lo", "hi", "*", "key"), 2),
    "heapq.heappush": ("heap_push", ("heap", "item", "/"), 2),
    "heapq.heappop": ("heap_pop", ("heap", "/"), 1),
    "heapq.heapify": ("heap_heapify", ("heap", "/"), 1),
    "heapq.heapreplace": ("heap_replace", ("heap", "item", "/"), 2),
    "copy.copy": ("copy_copy", ("x",), 1),
    "copy.deepcopy": ("copy_deepcopy", ("x",), 1),
    "itertools.chain.from_iterable": ("it_chain_from_iterable", ("iterable", "/"), 1),
    "itertools.repeat": ("it_repeat", ("object", "times"), 1),
    "itertools.islice": ("it_islice", ("iterable", "a", "b", "c", "/"), 2),
    "itertools.count": ("it_count", ("start", "step"), 0),
    "itertools.accumulate": ("it_accumulate", ("iterable",), 1),
    "itertools.product": ("it_product", ("a", "b", "/"), 2),
    "itertools.takewhile": ("it_takewhile", ("predicate", "iterable", "/"), 2),
    "itertools.groupby": ("it_groupby", ("iterable", "key"), 1),
    "itertools.compress": ("it_compress", ("data", "selectors"), 2),
    "itertools.filterfalse": ("it_filterfalse", ("predicate", "iterable", "/"), 2),
    "itertools.zip_longest": ("it_zip_longest", ("a", "b", "/", "*", "fillvalue"), 2),
    "struct.unpack_from": ("struct_unpack_from", ("format", "/", "buffer", "offset"), 2),
    "struct.unpack": ("struct_unpack", ("format", "buffer", "/"), 2),
    "struct.calcsize": ("struct_calcsize", ("format", "/"), 1),
    "struct.Struct": ("struct_new", ("format",), 1),
    "array.array": ("array_new", ("typecode", "initializer", "/"), 1),
    "collections.deque": ("deque_new", ("iterable", "maxlen"), 0),
    "collections.Counter": ("counter_new", ("iterable", "/"), 0),
    "collections.defaultdict": ("defaultdict_new", ("default_factory", "/"), 0),
    "operator.attrgetter": ("attrgetter_new", ("attr", "/"), 1),
    "operator.itemgetter": ("itemgetter_new", ("item", "/"), 1),
    "weakref.ref": ("weakref_new", ("object", "/"), 1),
    "dataclasses.fields": ("dc_fields_tuple", ("class_or_instance",), 1),
    "contextlib.nullcontext": ("nullcontext_new", ("enter_result",), 0),
    "sys.intern": ("b_intern", ("string", "/"), 1),
}
RE_FLAGS = {"re.I", "re.IGNORECASE", "re.M", "re.MULTILINE", "re.S", "re.DOTALL", "re.X",
            "re.VERBOSE", "re.A", "re.ASCII", "re.U", "re.UNICODE"}
RE_FUNCS = {"match": ("re_match", 2), "search": ("re_search", 2),
            "fullmatch": ("re_fullmatch", 2), "findall": ("re_findall", 2),
            "finditer": ("re_finditer", 2)}
LIB_VALUES = {"re.I": 2, "re.IGNORECASE": 2, "re.M": 8, "re.MULTILINE": 8, "re.S": 16,
              "re.DOTALL": 16, "re.X": 64, "re.VERBOSE": 64, "re.A": 256,
              "re.ASCII": 256, "re.U": 32, "re.UNICODE": 32,
              "sys.maxsize": (1 << 63) - 1}

# The special methods a call through a builtin class may name (dict.__getitem__(d, k)):
# the ones that do what the operation does. What the others answer when called so is
# their own (NotImplemented for a value of another type, an object by where it is).
PLAIN_SPECIALS = {"__getitem__", "__setitem__", "__delitem__", "__contains__", "__len__",
                  "__iter__", "__init__"}
# The methods of builtin classes that take no value of the class first.
CLASS_METHODS = {"fromkeys", "from_bytes", "fromhex", "maketrans"}


# Methods that take an iterable whole, so a generator expression can be a list first.
#: The methods that take the items of a generator expression in a way the engine
#: writes out: the number says which to the runtime (takes_items).
GEN_EATERS = {"join": 1, "extend": 2, "update": 3}


RAN_AHEAD = '"an exception where a generator expression was run ahead"'


def is_const(node, value):
    return isinstance(node, ast.Constant) and node.value is value


def const_str(node):
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


def ends_flow(stmts):
    """Whether control never runs off the end of `stmts`."""
    if not stmts:
        return False
    last = stmts[-1]
    if isinstance(last, (ast.Return, ast.Raise, ast.Continue, ast.Break)):
        return True
    if isinstance(last, ast.If):
        return ends_flow(last.body) and ends_flow(last.orelse)
    return False


class FuncGen:
    def __init__(self, prog, func):
        self.p, self.f, self.mod = prog, func, func.mod
        self.out = []
        self.ind = 1
        self.nt = 0
        self.assigned = set()
        self.flag_nodes = set()     # id of each flag of re that is the flags of a call
        self.comps = []             # {name: C variable} of the comprehensions around
        self.loops = []             # [flag set by `break` or None, depth of self.fins]
        self.fins = []              # the try/finally and with blocks around
        self.catch = []             # the C++ exception variables around
        self.self_name = None
        self.cls = None
        f = func
        g = f
        while g is not None and g.cls is None:
            g = g.parent
        self.owner = g.cls if g is not None else None       # for super()
        self.owner_func = g
        if f.cls is not None and f.pos and f.deco in ("plain", "property") and f.cls.ok:
            if not self._rebinds(f.pos[0]):
                self.self_name, self.cls = f.pos[0], f.cls
        self._walrus = None
        self._renames = None
        self.gen = False            # writing the body of a generator
        ov, chain, g = {}, [], func
        while g is not None:
            chain.append(g)
            g = g.parent
        for g in reversed(chain):
            ov.update(g.local_imports)
        prog.overlay, prog.overlay_mod = ov, func.mod

    # -- output

    def line(self, text):
        self.out.append("    " * self.ind + text)

    def temp(self, prefix="t"):
        self.nt += 1
        return "%s%d" % (prefix, self.nt)

    @contextmanager
    def capture(self):
        saved, self.out = self.out, []
        got = self.out
        try:
            yield got
        finally:
            self.out = saved

    @contextmanager
    def block(self, head=None, tail="}"):
        if head is not None:
            self.line(head)
        self.ind += 1
        try:
            yield
        finally:
            self.ind -= 1
            if tail:
                self.line(tail)

    def bad(self, node, what):
        raise Unsupported("%s (line %d)" % (what, getattr(node, "lineno", 0)))

    def _rebinds(self, name):
        body = [self.f.node.body] if self.f.is_lambda else self.f.node.body
        for st in body:
            for n in ast.walk(st):
                if isinstance(n, ast.Name) and n.id == name and \
                        not isinstance(n.ctx, ast.Load):
                    return True
        return name in self.f.scope.cells

    # -- names

    def where(self, name):
        for d in reversed(self.comps):
            if name in d:
                return "comp", d[name]
        s = self.f.scope
        if name in s.bound:
            if name in s.cells:
                return "cell", "c_" + c_ident(name)
            return "local", "v_" + c_ident(name)
        if name in s.free:
            return "free", s.free.index(name)
        return "global", name

    def load(self, name, node=None):
        kind, x = self.where(name)
        if kind == "comp":
            return Atom(x)
        if kind == "local":
            if name in self.assigned:
                return Atom(x)
            return 'rt::chk(%s, "%s")' % (x, name)
        if kind == "cell":
            return 'rt::chk(CELL(%s), "%s")' % (x, name)
        if kind == "free":
            return 'rt::chk(CELL(fr_[%d]), "%s")' % (x, name)
        return self.global_value(name, node)

    def store(self, name, value):
        kind, x = self.where(name)
        if kind in ("comp", "local"):
            self.line("%s = %s;" % (x, value))
            if kind == "local":
                self.assigned.add(name)
        elif kind == "cell":
            self.line("rt::cell_set(%s, %s);" % (x, value))
        elif kind == "free":
            self.line("rt::cell_set(fr_[%d], %s);" % (x, value))
        else:
            if name not in self.f.scope.globals:
                self.bad(None, "a store to a name that is not local: " + name)
            self.line("rt::global_store(&%s, %s);" % (self.gvar(self.mod, name), value))

    def gvar(self, mod, name):
        return "G_[%d]" % self.p.gslot(mod, name)

    def gload(self, mod, name, shown):
        """The value of the global `name` of `mod`; the function is given up where
        the engine was given none."""
        slot = self.p.gslot(mod, name)
        self.p.gread.add(slot)
        return 'rt::chk(G_[%d], "%s")' % (slot, shown)

    def global_value(self, name, node=None):
        r = self.p.gres(self.mod, name)
        k = r[0]
        if k == "func":
            return self.func_value(r[1])
        if k == "class":
            return Atom("CLS(%d)" % r[1].tid)
        if k == "var":
            return self.gload(r[1], r[2], name)
        if k == "builtin":
            return self.builtin_value(name)
        if k == "lib":
            return self.lib_value(r[1], node)
        if k == "mod":
            # A module handed on as a value: its names are looked up as they are read.
            self.p.mod_values.add(r[1])
            return Atom("rt::module_obj(&MOD_%s)" % r[1].short)
        raise Unsupported("the module %s as a value" % name)

    def func_value(self, f):
        if f.closure or f.parent is not None:
            raise Unsupported("a nested function by its global name")
        return Atom("rt::fn_val(&%s)" % f.fi)

    def builtin_value(self, name):
        if name in BUILTIN_TYPES:
            return Atom("CLS(%s)" % BUILTIN_TYPES[name])
        if name in EXC_NAMES:
            return Atom("CLS(rt::E_%s)" % name)
        if name == "NotImplemented":
            return Atom("vNotImpl")
        i = self.p.avail["builtin_ids"].get(name)
        if i is None:
            raise Unsupported("the builtin %s as a value" % name)
        return Atom("rt::builtin_obj(%d)" % i)

    def lib_value(self, qual, node=None):
        if qual in RE_FLAGS and (node is None or id(node) not in self.flag_nodes):
            # Python prints one as re.IGNORECASE and the number here would print as 2.
            raise Unsupported("a flag of re where it is not the flags of a call")
        if qual in LIB_VALUES:
            return Atom(self.p.const(LIB_VALUES[qual]))
        if qual == "struct.error":
            return Atom("CLS(rt::E_StructError)")
        if qual == "collections.defaultdict":
            return Atom("CLS(rt::TID_DEFAULTDICT)")
        if qual == "collections.Counter":
            return Atom("CLS(rt::TID_COUNTER)")
        i = self.p.avail["builtin_ids"].get(qual)
        if i is None:
            raise Unsupported("%s as a value" % qual)
        return Atom("rt::builtin_obj(%d)" % i)

    def lib_name(self, node):
        """`re.compile` for the expression that names it, or None."""
        if isinstance(node, ast.Name):
            if self.where(node.id)[0] != "global":
                return None
            r = self.p.gres(self.mod, node.id)
            if r[0] in ("lib", "libmod"):
                return r[1]
            return None
        if isinstance(node, ast.Attribute):
            base = self.lib_name(node.value)
            if base is not None:
                return base + "." + node.attr
        return None

    # -- expressions

    def expr(self, node):
        m = getattr(self, "e_" + type(node).__name__, None)
        if m is None:
            self.bad(node, "an expression of kind " + type(node).__name__)
        return m(node)

    def value(self, node):
        """A C++ expression of type Val, to be used at once."""
        return self.as_val(self.expr(node))

    @staticmethod
    def as_val(e):
        if isinstance(e, Bool):
            return "rt::mk_bool(%s)" % e
        if isinstance(e, Num):
            return "rt::mk_int(%s)" % e
        return e

    def atom(self, node):
        return self.hold(self.value(node))

    def hold(self, e):
        e = self.as_val(e)
        if isinstance(e, Atom):
            return e
        t = self.temp()
        self.line("Val %s = %s;" % (t, e))
        return Atom(t)

    def walrus_in(self, nodes):
        out = set()
        if not self.has_walrus():
            return out
        for n in nodes:
            for x in ast.walk(n):
                if isinstance(x, ast.NamedExpr):
                    out.add(x.target.id)
        return out

    def has_walrus(self):
        if self._walrus is None:
            body = [self.f.node.body] if self.f.is_lambda else self.f.node.body
            self._walrus = any(isinstance(x, ast.NamedExpr)
                               for st in body for x in ast.walk(st))
        return self._walrus

    def atoms(self, nodes):
        """The operands `nodes`, each evaluated once and in order."""
        out = []
        for i, n in enumerate(nodes):
            a = self.atom(n)
            if isinstance(n, ast.Name) and i + 1 < len(nodes) and \
                    n.id in self.walrus_in(nodes[i + 1:]):
                t = self.temp()
                self.line("Val %s = %s;" % (t, a))
                a = Atom(t)
            out.append(a)
        return out

    def cond(self, node):
        """A C++ expression of type bool, to be used at once."""
        e = self.expr(node)
        if isinstance(e, Bool):
            return e
        if isinstance(e, Num):
            return Bool("(%s) != 0" % e)
        if e == "vNone" or e == "vFalse":
            return Bool("false")
        if e == "vTrue":
            return Bool("true")
        return Bool("rt::truthy(%s)" % e)

    def array(self, items):
        """A C++ expression for an array of the atoms `items`, and its length."""
        if not items:
            return "(const Val*)0", 0
        return "ARR(%s)" % ", ".join(items), len(items)

    def e_Constant(self, node):
        return Atom(self.p.const(node.value))

    def e_Name(self, node):
        return self.load(node.id, node)

    def e_NamedExpr(self, node):
        a = self.atom(node.value)
        self.store(node.target.id, a)
        return a

    def e_Attribute(self, node):
        qual = self.lib_name(node)
        if qual is not None:
            return self.lib_value(qual, node)
        if isinstance(node.value, ast.Name) and self.where(node.value.id)[0] == "global":
            r = self.p.gres(self.mod, node.value.id)
            if r[0] == "mod":
                return self.other_module(r[1], node.attr)
            if r[0] == "class":
                return self.class_member(r[1], node.attr)
        o = self.atom(node.value)
        return "rt::getattr(%s, %s)" % (o, self.p.A(node.attr))

    def other_module(self, mod, name):
        r = self.p.gres(mod, name)
        if r[0] == "func":
            return self.func_value(r[1])
        if r[0] == "class":
            return Atom("CLS(%d)" % r[1].tid)
        if r[0] == "var":
            return self.gload(r[1], r[2], name)
        raise Unsupported("%s.%s as a value" % (mod.name, name))

    def class_member(self, c, name):
        for k in c.mro():
            if name in k.values:
                return 'rt::chk(G_[%d], "%s")' % (k.values[name], name)
            if name in k.statics:
                return self.func_value(k.statics[name])
            if name in k.methods:
                return self.func_value(k.methods[name])
        return "rt::getattr(CLS(%d), %s)" % (c.tid, self.p.A(name))

    def e_BinOp(self, node):
        op = BINOPS.get(type(node.op))
        if op is None:
            self.bad(node, "an operator")
        a, b = self.atoms([node.left, node.right])
        return "rt::%s(%s, %s)" % (op, a, b)

    def e_UnaryOp(self, node):
        if isinstance(node.op, ast.Not):
            return Bool("!(%s)" % self.cond(node.operand))
        if isinstance(node.op, ast.USub) and isinstance(node.operand, ast.Constant) \
                and type(node.operand.value) in (int, float):
            return Atom(self.p.const(-node.operand.value))
        a = self.atom(node.operand)
        fn = {ast.USub: "neg", ast.Invert: "invert", ast.UAdd: "pos"}[type(node.op)]
        return "rt::%s(%s)" % (fn, a)

    def e_BoolOp(self, node):
        # As a value: the first operand that decides.
        t = self.temp()
        self.line("Val %s;" % t)
        is_and = isinstance(node.op, ast.And)
        depth = 0
        for i, v in enumerate(node.values):
            self.line("%s = %s;" % (t, self.value(v)))
            if i + 1 < len(node.values):
                self.line("if (%srt::truthy(%s)) {" % ("" if is_and else "!", t))
                self.ind += 1
                depth += 1
        for _ in range(depth):
            self.ind -= 1
            self.line("}")
        return Atom(t)

    def cond_BoolOp(self, node):
        is_and = isinstance(node.op, ast.And)
        parts = []
        for v in node.values:
            with self.capture() as buf:
                c = self.cond(v)
            parts.append((buf, c))
        self.out.extend(parts[0][0])
        if all(not buf for buf, _ in parts[1:]):
            return Bool("(" + (" && " if is_and else " || ").join(
                "(%s)" % c for _, c in parts) + ")")
        b = self.temp("b")
        self.line("bool %s = %s;" % (b, parts[0][1]))
        for buf, c in parts[1:]:
            self.line("if (%s%s) {" % ("" if is_and else "!", b))
            self.out.extend("    " + x for x in buf)
            self.line("    %s = %s;" % (b, c))
            self.line("}")
        return Bool(b)

    def e_IfExp(self, node):
        t = self.temp()
        self.line("Val %s;" % t)
        with self.block("if (%s) {" % self.cond(node.test), ""):
            self.line("%s = %s;" % (t, self.value(node.body)))
        with self.block("} else {"):
            self.line("%s = %s;" % (t, self.value(node.orelse)))
        return Atom(t)

    def e_Compare(self, node):
        if len(node.ops) == 1:
            return self.compare(node.left, node.ops[0], node.comparators[0])
        # a < b < c: each operand once, and no further than the first failure.
        b = self.temp("b")
        left = self.atom(node.left)
        self.line("bool %s = true;" % b)
        depth = 0
        for i, (op, right) in enumerate(zip(node.ops, node.comparators)):
            r = self.atom(right)
            self.line("%s = %s;" % (b, self.compare_atoms(left, op, r, None, right)))
            left = r
            if i + 1 < len(node.ops):
                self.line("if (%s) {" % b)
                self.ind += 1
                depth += 1
        for _ in range(depth):
            self.ind -= 1
            self.line("}")
        return Bool(b)

    def compare(self, left, op, right):
        if isinstance(op, (ast.Is, ast.IsNot)):
            for x, y in ((left, right), (right, left)):
                if isinstance(y, ast.Constant) and (y.value is None or y.value is True
                                                    or y.value is False
                                                    or y.value is Ellipsis):
                    a = self.atom(x)
                    return Bool("%s %s %s" % (a, "==" if isinstance(op, ast.Is)
                                              else "!=", self.p.const(y.value)))
        if type(op) in NATIVE_CMP:
            # len(x) against a small number, without a boxed int.
            for x, y, flip in ((left, right, False), (right, left, True)):
                if isinstance(y, ast.Constant) and type(y.value) is int and \
                        abs(y.value) < (1 << 31) and self.is_len(x):
                    sym = NATIVE_CMP[type(op)]
                    if flip:
                        sym = {"<": ">", "<=": ">=", ">": "<", ">=": "<="}.get(sym, sym)
                    return Bool("%s %s %d" % (self.expr(x), sym, y.value))
        if isinstance(op, (ast.In, ast.NotIn)) and isinstance(right, ast.Set):
            right._jd_member = True     # only asked what it holds: no order shows
        a, b = self.atoms([left, right])
        return self.compare_atoms(a, op, b, left, right)

    def is_len(self, node):
        return (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                and node.func.id == "len" and len(node.args) == 1
                and not node.keywords and self.is_builtin("len"))

    def compare_atoms(self, a, op, b, left, right):
        t = type(op)
        if t in CMPOPS:
            if t in (ast.Eq, ast.NotEq):
                for x, y, lit in ((a, b, right), (b, a, left)):
                    if lit is not None and const_str(lit):
                        return Bool("rt::%s_lit(%s, %s)"
                                    % ("eq" if t is ast.Eq else "ne", x, y))
            return Bool("rt::%s(%s, %s)" % (CMPOPS[t], a, b))
        if t is ast.In:
            return Bool("rt::contains(%s, %s)" % (b, a))
        if t is ast.NotIn:
            return Bool("!rt::contains(%s, %s)" % (b, a))
        if t is ast.Is:
            return Bool("rt::is_(%s, %s)" % (a, b))
        return Bool("!rt::is_(%s, %s)" % (a, b))

    def e_Subscript(self, node):
        o = self.atom(node.value)
        s = node.slice
        if isinstance(s, ast.Slice):
            lo, hi, step = self.slice_parts(s)
            return "rt::getslice(%s, %s, %s, %s)" % (o, lo, hi, step)
        k = self.atom(s)
        return "rt::getitem(%s, %s)" % (o, k)

    def slice_parts(self, s):
        out = []
        for part in (s.lower, s.upper, s.step):
            out.append("0" if part is None else self.atom(part))
        return out

    def e_Slice(self, node):
        lo, hi, step = self.slice_parts(node)
        return "rt::slice_new(%s, %s, %s)" % tuple(x if x != "0" else "vNone"
                                                   for x in (lo, hi, step))

    def sequence(self, elts):
        """The atoms of a display, or None if one of its items is starred."""
        if any(isinstance(e, ast.Starred) for e in elts):
            return None
        return self.atoms(elts)

    def starred_list(self, elts):
        t = self.temp()
        self.line("Val %s = rt::list_new(%d);" % (t, len(elts)))
        for e in elts:
            if isinstance(e, ast.Starred):
                self.line("rt::list_extend(%s, %s);" % (t, self.whole(e.value)))
            else:
                self.line("rt::list_push(%s, %s);" % (t, self.atom(e)))
        return Atom(t)

    def whole(self, node):
        """An iterable that is taken whole at once: a generator expression there is a
        list of its items."""
        if isinstance(node, ast.GeneratorExp):
            return self.gen_list(node)
        return self.atom(node)

    def e_Tuple(self, node):
        if not node.elts:
            return Atom("rt::g_empty_tuple")
        items = self.sequence(node.elts)
        if items is None:
            return "rt::tuple_from(%s)" % self.starred_list(node.elts)
        if len(items) <= 4:
            made = "rt::tuple%d(%s)" % (len(items), ", ".join(items))
        else:
            made = "rt::tuple_of(%s, %d)" % self.array(items)
        return "rt::idt(%s)" % made if any(map(never_const, node.elts)) else made

    def e_List(self, node):
        items = self.sequence(node.elts)
        if items is None:
            return self.starred_list(node.elts)
        if not items:
            return "rt::list_new(0)"
        return "rt::list_of(%s, %d)" % self.array(items)

    def e_Set(self, node):
        if any(isinstance(e, ast.Starred) for e in node.elts):
            # As CPython builds it: the items before the first star, each added in
            # turn, then every later one added or, under a star, merged in whole (a
            # set or a dict under a star sizes the table once, as set.update does).
            first = [isinstance(e, ast.Starred) for e in node.elts].index(True)
            lead = self.atoms(node.elts[:first])
            t = self.temp()
            self.line("Val %s = rt::set_new(false);" % t)
            for a in lead:
                self.line("rt::set_add(%s, %s);" % (t, a))
            for e in node.elts[first:]:
                if isinstance(e, ast.Starred):
                    self.line("rt::set_update(%s, %s);" % (t, self.whole(e.value)))
                else:
                    self.line("rt::set_add(%s, %s);" % (t, self.atom(e)))
            return Atom(t)
        items = self.sequence(node.elts)
        const = all(isinstance(e, ast.Constant) for e in node.elts)
        if const and len(node.elts) >= 3 and not getattr(node, "_jd_member", False) and \
                not all(type(e.value) is str for e in node.elts):
            # CPython keeps such a display as a constant, and how that constant's
            # table came about differs with the version and with whether the module
            # was compiled now or read from its cache. Texts have no order to keep.
            self.bad(node, "a set display of constants that are not all text")
        arr, n = self.array(items)
        return "rt::set_display(%s, %d, %s)" % (arr, n, "true" if const else "false")

    def e_Dict(self, node):
        t = self.temp()
        self.line("Val %s = rt::dict_new();" % t)
        for k, v in zip(node.keys, node.values):
            if k is None:
                self.line("rt::dict_update_map(%s, %s);" % (t, self.atom(v)))
            else:
                a, b = self.atoms([k, v])
                self.line("rt::dict_set_new(%s, %s, %s);" % (t, a, b))
        return Atom(t)

    def e_JoinedStr(self, node):
        parts = []
        for v in node.values:
            if isinstance(v, ast.Constant):
                if v.value:
                    parts.append(Atom(self.p.const(v.value)))
                continue
            parts.append(self.formatted(v))
        if not parts:
            return Atom(self.p.const(""))
        if len(parts) == 1:
            return parts[0]
        # (Not str_concat for two: that hands back one part where the other is empty,
        # and Python makes a new str of two parts whatever they are.)
        return "rt::concat_n(%s, %d)" % self.array(parts)

    def formatted(self, v):
        a = self.atom(v.value)
        conv = {-1: None, 115: "rt::to_str", 114: "rt::repr", 97: "rt::ascii_"}[
            v.conversion]
        spec = v.format_spec
        if spec is None:
            return self.hold("%s(%s)" % (conv or "rt::to_str", a))
        if conv is not None:
            a = self.hold("%s(%s)" % (conv, a))
        if all(isinstance(x, ast.Constant) for x in spec.values):
            text = "".join(x.value for x in spec.values)
            return self.hold("rt::format(%s, %s)" % (a, self.p.const(text)))
        return self.hold("rt::format(%s, %s)" % (a, self.atom(spec)))

    def e_FormattedValue(self, node):
        return self.formatted(node)

    def e_Starred(self, node):
        self.bad(node, "a starred expression here")

    def e_Lambda(self, node):
        return self.make_function(self.p.func_of[id(node)])

    def make_function(self, g, fresh=False):
        """The function object of the nested function `g`, made here. `fresh`: an
        object of its own, as each `def` makes one that attributes can be set on."""
        defaults = "0"
        if g.defaults or any(d is not None for d in g.kw_defaults):
            items = self.atoms(g.defaults)
            for d in g.kw_defaults:
                items.append("0" if d is None else self.atom(d))
            defaults = self.hold("rt::tuple_of(%s, %d)" % self.array(items))
        cells = []
        for name in g.scope.free:
            kind, x = self.where(name)
            if kind == "cell":
                cells.append(x)
            elif kind == "free":
                cells.append("fr_[%d]" % x)
            else:
                self.bad(g.node, "a comprehension variable captured by a function")
        if not cells and defaults == "0" and not fresh:
            return Atom("rt::fn_val(&%s)" % g.fi)
        arr, n = self.array(cells)
        return "rt::func_new(&%s, %s, %s, %d)" % (g.fi, defaults, arr, n)

    # -- comprehensions

    def comp_loops(self, node, body, frames=1, first=None):
        """The loops of a comprehension around what `body` writes for one item.
        `first`: its first iterable, where the caller had to read it earlier."""
        gens = node.generators
        if first is None:
            first = self.atom(gens[0].iter)
        names = {}
        self.nt += 1
        for name in sorted(node._jd_targets):
            names[name] = "v_%s_%d" % (c_ident(name), self.nt)
        self.line("{")
        self.ind += 1
        if frames == 1:
            self.line("rt::Frame cf_;")
        else:
            self.line("rt::Frame cf_, cg_;")
        if names:
            self.line("Val %s;" % ", ".join("%s = 0" % v for v in names.values()))
        self.comps.append(names)
        depth = 0
        for i, g in enumerate(gens):
            if g.is_async:
                self.bad(node, "an async comprehension")
            src = first if i == 0 else self.atom(g.iter)
            it = self.temp("it")
            item = self.temp("x")
            self.line("rt::Iter %s; rt::iter_init(&%s, %s);" % (it, it, src))
            self.line("for (;;) {")
            self.ind += 1
            depth += 1
            self.line("Val %s = rt::iter_next(&%s); if (!%s) break;" % (item, it, item))
            self.assign(g.target, Atom(item))
            for c in g.ifs:
                self.line("if (!(%s)) continue;" % self.cond(c))
        body()
        for _ in range(depth):
            self.ind -= 1
            self.line("}")
        self.comps.pop()
        self.ind -= 1
        self.line("}")

    def e_ListComp(self, node):
        t = self.temp()
        self.line("Val %s = rt::list_new(0);" % t)
        self.comp_loops(node, lambda: self.line(
            "rt::list_push(%s, %s);" % (t, self.atom(node.elt))))
        return Atom(t)

    def e_SetComp(self, node):
        t = self.temp()
        self.line("Val %s = rt::set_new(false);" % t)
        self.comp_loops(node, lambda: self.line(
            "rt::set_add(%s, %s);" % (t, self.atom(node.elt))))
        return Atom(t)

    def e_DictComp(self, node):
        t = self.temp()
        self.line("Val %s = rt::dict_new();" % t)

        def body():
            k, v = self.atoms([node.key, node.value])
            self.line("rt::dict_set_new(%s, %s, %s);" % (t, k, v))

        self.comp_loops(node, body)
        return Atom(t)

    def e_GeneratorExp(self, node, first=None):
        fn = getattr(node, "_jd_gen", None)
        if fn is None:
            raise NeedClosure(node)
        g = self.p.func_of[id(fn)]
        if first is None:
            first = self.atom(node.generators[0].iter)
        it = self.hold("rt::gen_src(%s)" % first)
        if g.closure:
            fo = self.hold(self.make_function(g))
            return "%s(%s, %s)" % (g.cname, fo, it)
        return "%s(%s)" % (g.cname, it)

    def e_Yield(self, node):
        self.bad(node, "a yield whose value is used")

    e_YieldFrom = e_Yield

    def check_yields(self):
        """A generator the engine can run: one that is never left waiting inside a
        try or a with, whose clean-up Python runs when the generator is dropped. A
        context manager's is resumed by the `with` that entered it, so its try may
        hold the yield; no handler or finally may."""
        ctx = self.f.deco == "ctxmgr"

        def walk(stmts, guarded, handler):
            for st in stmts:
                if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    continue
                own = [st]
                if isinstance(st, (ast.Try, ast.With, ast.For, ast.While, ast.If)):
                    # only the parts that are not blocks of statements
                    own = []
                    for name, v in ast.iter_fields(st):
                        if name in ("body", "orelse", "finalbody", "handlers"):
                            continue
                        own.extend(v if isinstance(v, list) else [v])
                for part in own:
                    if not isinstance(part, ast.AST):
                        continue
                    for n in ast.walk(part):
                        if isinstance(n, (ast.Yield, ast.YieldFrom)):
                            if handler:
                                self.bad(n, "a yield inside an except or finally clause")
                            if guarded and not ctx:
                                self.bad(n, "a yield inside try or with")
                            if ctx and isinstance(n, ast.YieldFrom):
                                self.bad(n, "yield from in a context manager")
                if isinstance(st, ast.Try):
                    walk(st.body, True, handler)
                    walk(st.orelse, True, handler)
                    for h in st.handlers:
                        walk(h.body, guarded, True)
                    walk(st.finalbody, guarded, True)
                elif isinstance(st, ast.With):
                    walk(st.body, True, handler)
                elif isinstance(st, (ast.For, ast.While, ast.If)):
                    walk(st.body, guarded, handler)
                    walk(st.orelse, guarded, handler)

        walk(self.f.node.body, False, False)

    def gen_list(self, node, first=None, guard=False):
        """The items of a generator expression, in a list. `guard`: for a taker that
        reads the items one by one and can fail on one; an exception here would
        then not say which of the two Python meets first, so it gives up."""
        t = self.temp()
        self.line("Val %s = rt::list_new(0);" % t)
        if guard:
            self.line("try {")
            self.ind += 1
        self.comp_loops(node, lambda: self.line(
            "rt::list_push(%s, %s);" % (t, self.atom(node.elt))), frames=2,
            first=first)
        if guard:
            self.ind -= 1
            self.line("} catch (rt::PyExc&) { rt::refuse(%s); }" % RAN_AHEAD)
        return Atom(t)

    def gen_any(self, node, want):
        """any() or all() of a generator expression: it stops at the first that
        decides."""
        b = self.temp("b")
        label = self.temp("done")
        self.line("bool %s = %s;" % (b, "false" if want else "true"))

        def body():
            c = self.cond(node.elt)
            self.line("if (%s(%s)) { %s = %s; goto %s; }" % (
                "" if want else "!", c, b, "true" if want else "false", label))

        self.comp_loops(node, body, frames=2)
        self.line("%s: ;" % label)
        return Bool(b)

    # -- calls

    def is_builtin(self, name):
        return self.where(name)[0] == "global" and \
            self.p.gres(self.mod, name)[0] == "builtin"

    def renames(self):
        """The locals that only rename a global function: `put = _SETATTR` once, as a
        statement of the body, and then nothing but calls of `put` after it. The call
        is the global's, and the local never exists. So for `object.__new__`, and
        for several such names given at once: `new, put = object.__new__, _SETATTR`.
        Answers {the local: (the node it renames, its statement)}."""
        got = self._renames
        if got is not None:
            return got
        got = self._renames = {}
        f = self.f
        if f.is_lambda:
            return got
        s = f.scope

        def source(v):
            return isinstance(v, ast.Name) or (
                isinstance(v, ast.Attribute) and isinstance(v.value, ast.Name) and
                v.value.id == "object" and v.attr == "__new__")

        cands = {}
        several = []
        for st in f.node.body:
            if not isinstance(st, ast.Assign) or len(st.targets) != 1:
                continue
            t, v = st.targets[0], st.value
            if isinstance(t, ast.Name) and source(v):
                cands.setdefault(t.id, []).append((st, v))
            elif isinstance(t, ast.Tuple) and isinstance(v, ast.Tuple) and \
                    len(t.elts) == len(v.elts) and \
                    all(isinstance(e, ast.Name) for e in t.elts) and \
                    all(source(e) for e in v.elts) and \
                    len({e.id for e in t.elts}) == len(t.elts):
                several.append(st)
                for a, b in zip(t.elts, v.elts):
                    cands.setdefault(a.id, []).append((st, b))
        if not cands:
            return got
        stores, loads, called = {}, {}, set()
        for n in ast.walk(f.node):
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and \
                    not any(isinstance(a, ast.Starred) for a in n.args) and \
                    not any(k.arg is None for k in n.keywords):
                called.add(id(n.func))
            elif isinstance(n, ast.Name) and n.id in cands:
                if isinstance(n.ctx, ast.Load):
                    loads.setdefault(n.id, []).append(n)
                else:
                    stores[n.id] = stores.get(n.id, 0) + 1
        for name, sts in cands.items():
            st, v = sts[0]
            if len(sts) != 1 or stores.get(name) != 1 or name in s.cells or \
                    name not in s.bound or name in f.pos or name in f.kwonly or \
                    name in (f.vararg, f.kwarg) or name in s.globals or \
                    name in s.nonlocals:
                continue
            src = v.id if isinstance(v, ast.Name) else "object"
            if src in s.bound or src in s.free:
                continue
            r = self.p.gres(self.mod, src)
            if isinstance(v, ast.Attribute):
                if r[0] != "builtin":
                    continue
            elif not (r[0] in ("func", "class", "builtin", "lib") or
                      (r[0] == "var" and self.p.alias(self.mod, src) is not None)):
                continue
            end = (st.end_lineno, st.end_col_offset)
            if all(id(n) in called and (n.lineno, n.col_offset) >= end
                   for n in loads.get(name, ())):
                got[name] = (v, st)
        for st in several:
            # All the names of one statement, or the statement stays as it is.
            names = [e.id for e in st.targets[0].elts]
            if not all(got.get(n, (None, None))[1] is st for n in names):
                for n in names:
                    if got.get(n, (None, None))[1] is st:
                        del got[n]
        return got

    def e_Call(self, node):
        fn = node.func
        star = any(isinstance(a, ast.Starred) for a in node.args) or \
            any(k.arg is None for k in node.keywords)
        got = None
        if isinstance(fn, ast.Name) and fn.id in self.renames() and \
                not any(fn.id in d for d in self.comps):
            src = self.renames()[fn.id][0]
            if isinstance(src, ast.Name):
                new = ast.Name(src.id, ast.Load())
            else:
                new = ast.Attribute(ast.copy_location(ast.Name("object", ast.Load()), fn),
                                    "__new__", ast.Load())
            fn = ast.copy_location(new, fn)
            node = ast.copy_location(ast.Call(fn, node.args, node.keywords), node)
        if isinstance(fn, ast.Name):
            kind, x = self.where(fn.id)
            if kind == "global":
                r = self.p.gres(self.mod, fn.id)
                if r[0] == "func" and not star:
                    got = self.call_static(r[1], None, node.args, node.keywords, node)
                elif r[0] == "class" and not star:
                    got = self.call_class(r[1], node)
                elif r[0] == "builtin" and not star:
                    got = self.call_builtin(fn.id, node)
                elif r[0] == "lib" and not star:
                    got = self.call_lib(r[1], node)
                elif r[0] == "var" and not star:
                    al = self.p.alias(self.mod, fn.id)
                    if al is not None:
                        got = self.call_alias(al, node)
            elif not star:
                g = self.nested_def(fn.id)
                if g is not None:
                    fo = self.atom(fn)
                    got = self.call_static(g, fo, node.args, node.keywords, node)
        elif isinstance(fn, ast.Attribute) and not star:
            got = self.call_attr(node)
        if got is not None:
            return got
        if star and not node.keywords and isinstance(fn, ast.Attribute) and \
                isinstance(fn.value, ast.Call) and isinstance(fn.value.func, ast.Name) \
                and fn.value.func.id == "super" and self.is_builtin("super") and \
                not fn.value.args:
            return self.call_super(fn.attr, node, star=True)
        if star and not node.keywords and self.lib_name(fn) == "itertools.chain":
            return "rt::it_chain_from_iterable(%s)" % self.star_args(node)[0]
        if star and not node.keywords and self.lib_name(fn) == "struct.pack" and \
                node.args and not isinstance(node.args[0], ast.Starred):
            fmt = self.atom(node.args[0])
            rest = ast.copy_location(ast.Call(fn, node.args[1:], []), node)
            t = self.star_args(rest)[0]
            return "rt::struct_pack(%s, ((rt::Tuple*)%s)->d, (int)rt::len(%s))" % (
                fmt, t, t)
        return self.call_generic(node)

    def nested_def(self, name):
        """The nested function a local name stands for, if a `def` here or in a
        function around binds it and nothing else does."""
        if any(name in d for d in self.comps):
            return None
        f = self.f
        while f is not None:
            if name in f.scope.bound:
                break
            if name not in f.scope.free:
                return None
            f = f.parent
        if f is None:
            return None
        found = None
        for g in f.nested:
            if not g.is_lambda and g.name == name:
                if found is not None:
                    return None
                found = g
        if found is None or not found.static_ok:
            return None
        # One binding only: the def itself.
        body = f.node.body if not f.is_lambda else []
        count = 0
        for st in body:
            for n in ast.walk(st):
                if isinstance(n, ast.Name) and n.id == name and \
                        not isinstance(n.ctx, ast.Load):
                    count += 1
        if count or name in f.pos or name in f.kwonly or name in (f.vararg, f.kwarg):
            return None
        for g in self.all_nested(f):
            if name in g.scope.nonlocals:
                return None
        return found

    def all_nested(self, f):
        for g in f.nested:
            yield g
            yield from self.all_nested(g)

    def call_args(self, node):
        """The atoms of a call's positional and keyword arguments, in order."""
        pos = self.atoms(node.args)
        kw = {}
        vals = self.atoms([k.value for k in node.keywords])
        for k, v in zip(node.keywords, vals):
            if k.arg in kw:
                self.bad(node, "a keyword given twice")
            kw[k.arg] = v
        return pos, kw

    def bind(self, f, pos, kw, fobj, node):
        """The C++ arguments of a direct call of `f`."""
        npos = len(f.pos)
        slots = list(pos[:npos]) + [None] * (npos - len(pos))
        extra = list(pos[npos:])
        if extra and not f.vararg:
            self.bad(node, "more arguments than %s takes" % f.name)
        kwo, kwextra = {}, []
        for name, a in kw.items():
            if name in f.pos:
                i = f.pos.index(name)
                if slots[i] is not None:
                    self.bad(node, "an argument given twice")
                slots[i] = a
            elif name in f.kwonly:
                kwo[name] = a
            elif f.kwarg:
                kwextra.append((name, a))
            else:
                self.bad(node, "a keyword %s does not take" % f.name)
        nd = len(f.defaults)
        for i in range(npos):
            if slots[i] is None:
                di = i - (npos - nd)
                if di < 0:
                    if f.opt0:
                        slots[i] = "0"
                        continue
                    self.bad(node, "an argument of %s is missing" % f.name)
                slots[i] = self.default_ref(f, di, fobj)
        out = slots
        if f.vararg:
            if extra:
                out.append(self.hold("rt::tuple_of(%s, %d)" % self.array(extra)))
            else:
                out.append("rt::g_empty_tuple")
        for j, name in enumerate(f.kwonly):
            if name in kwo:
                out.append(kwo[name])
            elif f.kw_defaults[j] is not None:
                out.append(self.default_ref(f, nd + j, fobj))
            else:
                self.bad(node, "a keyword argument of %s is missing" % f.name)
        if f.kwarg:
            d = self.temp()
            self.line("Val %s = rt::dict_new();" % d)
            for name, a in kwextra:
                self.line("rt::dict_set_new(%s, %s, %s);" % (d, self.p.const(name), a))
            out.append(d)
        return out

    def default_ref(self, f, i, fobj):
        if f.generated is not None:
            return f.gen_defaults[i]
        if f.parent is not None or f.closure:
            if fobj is None:
                raise Unsupported("a default of a nested function")
            return "rt::fdefault(%s, %d)" % (fobj, i)
        return "DF(G_[%d])" % (f.state_defaults + i)

    def call_static(self, f, fobj, args, keywords, node, first=None):
        if f.deco == "cache":
            if keywords:
                return None
            pos = ([first] if first is not None else []) + self.atoms(args)
            name = self.p.memo_wrapper(f, len(pos))
            return "%s(%s)" % (name, ", ".join(pos))
        if f.deco not in ("plain", "static", "classmethod", "property", "ctxmgr"):
            return None
        pos = self.atoms(args)
        kw = {}
        vals = self.atoms([k.value for k in keywords])
        for k, v in zip(keywords, vals):
            kw[k.arg] = v
        if first is not None:
            pos = [first] + pos
        bound = self.bind(f, pos, kw, fobj, node)
        if f.closure:
            if fobj is None:
                raise Unsupported("a nested function called from outside")
            bound = [fobj] + bound
        return "%s(%s)" % (f.cname, ", ".join(bound))

    def generic_args(self, node, first=None):
        """(argv, n, kwnames) for a call through the runtime's binding."""
        pos, kw = self.call_args(node)
        if first is not None:
            pos = [first] + pos
        items = pos + list(kw.values())
        arr, n = self.array(items)
        names = "0"
        if kw:
            names = self.p.const(tuple(kw))
        return arr, n, names, pos, kw

    def call_generic(self, node):
        f = self.atom(node.func)
        star = any(isinstance(a, ast.Starred) for a in node.args) or \
            any(k.arg is None for k in node.keywords)
        if star:
            args, kwargs = self.star_args(node)
            return "rt::call_star(%s, %s, %s)" % (f, args, kwargs)
        arr, n, names, pos, kw = self.generic_args(node)
        if not kw:
            if n <= 3:
                return "rt::call%d(%s)" % (n, ", ".join([f] + pos))
            return "rt::calln(%s, %s, %d)" % (f, arr, n)
        return "rt::callkw(%s, %s, %d, %s)" % (f, arr, n, names)

    def star_args(self, node):
        if len(node.args) == 1 and isinstance(node.args[0], ast.Starred):
            args = self.hold("rt::tuple_from(%s)" % self.whole(node.args[0].value))
        elif node.args:
            args = self.hold("rt::tuple_from(%s)" % self.starred_list(node.args))
        else:
            args = "rt::g_empty_tuple"
        kwargs = "0"
        if node.keywords:
            kwargs = self.temp()
            self.line("Val %s = rt::dict_new();" % kwargs)
            for k in node.keywords:
                a = self.atom(k.value)
                # A name given twice is an error to Python, whichever way it came.
                if k.arg is None:
                    self.line("rt::kw_merge(%s, %s);" % (kwargs, a))
                else:
                    self.line("rt::kw_put(%s, %s, %s);" % (
                        kwargs, self.p.const(k.arg), a))
        return args, kwargs

    def call_alias(self, al, node):
        """A call through a global that was given an attribute once:
        `canon = _CACHE.__getitem__`, `_SETATTR = object.__setattr__`."""
        mod, value = al
        if self.p._is_object_setattr(mod, value):
            return self.object_setattr(node)
        if isinstance(value, ast.Attribute) and isinstance(value.value, ast.Name):
            base = value.value.id
            r = self.p.gres(mod, base)
            if r[0] == "var" and self.p.alias(mod, base) is not None and \
                    not node.keywords:
                # A method of one object that is never replaced.
                name = value.attr
                arities = self.p.avail["methods"].get(name)
                if arities and len(node.args) in arities:
                    o = self.hold(self.gload(r[1], r[2], base))
                    args = self.atoms(node.args)
                    return "rt::m_%s(%s)" % (name, ", ".join([o] + args))
        return None

    def object_setattr(self, node):
        if len(node.args) != 3 or node.keywords or not const_str(node.args[1]):
            return None
        o, _, v = self.atoms(node.args)
        self.line("rt::setattr_raw(%s, %s, %s);" % (
            o, self.p.A(node.args[1].value), v))
        return Atom("vNone")

    def call_class(self, c, node):
        if self.p.is_exc(c):
            if c.has_dunder("__init__") or c.has_dunder("__new__") or node.keywords:
                return self.new_instance(c, node)
            arr, n = self.array(self.atoms(node.args))
            return "rt::exc_made(%d, %s, %d)" % (c.tid, arr, n)
        if c.has_dunder("__new__"):
            return self.new_instance(c, node)
        if c.namedtuple:
            init = self.p.namedtuple_new(c)
            pos, kw = self.call_args(node)
            return "%s(%s)" % (init.cname, ", ".join(
                self.bind(init, ["0"] + pos, kw, None, node)))
        if c.kind != "K_INST":
            return self.new_instance(c, node)
        init = self.p.init_of(c)
        if init is None:
            if node.args or node.keywords:
                self.bad(node, "arguments for a class without __init__")
            return "rt::inst_new(%d)" % c.tid
        if not init.static_ok or init.deco != "plain":
            return self.new_instance(c, node)
        pos, kw = self.call_args(node)
        o = self.temp()
        self.line("Val %s = rt::inst_new(%d);" % (o, c.tid))
        bound = self.bind(init, [o] + pos, kw, None, node)
        self.line("%s(%s);" % (init.cname, ", ".join(bound)))
        return Atom(o)

    def new_instance(self, c, node):
        arr, n, names, pos, kw = self.generic_args(node)
        return "rt::new_instance(%d, %s, %d, %s)" % (c.tid, arr, n, names)

    def flags_here(self, node, at):
        """Mark the flags of a call of `re`: its argument number `at`, or `flags=`."""
        arg = None
        if len(node.args) > at and not any(isinstance(a, ast.Starred)
                                           for a in node.args[:at + 1]):
            arg = node.args[at]
        for k in node.keywords:
            if k.arg == "flags":
                arg = k.value
        todo = [arg] if arg is not None else []
        while todo:
            x = todo.pop()
            if isinstance(x, ast.BinOp) and isinstance(x.op, ast.BitOr):
                todo += [x.left, x.right]
            elif self.lib_name(x) in RE_FLAGS:
                self.flag_nodes.add(id(x))

    def call_lib(self, qual, node):
        if qual.startswith("re."):
            at = {"re.compile": 1, "re.sub": 4, "re.subn": 4, "re.split": 3}.get(qual, 2)
            self.flags_here(node, at)
        if qual in LIB_CALLS:
            fn, params, need = LIB_CALLS[qual]
            return "rt::%s(%s)" % (fn, ", ".join(self.lib_bind(params, need, node)))
        mod, _, name = qual.rpartition(".")
        if mod == "re" and name in RE_FUNCS:
            a = self.lib_bind(("pattern", "string", "flags"), 2, node)
            return "rt::%s(rt::re_cached(%s, %s), %s, 0, 0)" % (
                RE_FUNCS[name][0], a[0], a[2], a[1])
        if qual in ("re.sub", "re.subn"):
            a = self.lib_bind(("pattern", "repl", "string", "count", "flags"), 3, node)
            return "rt::re_%s(rt::re_cached(%s, %s), %s, %s, %s)" % (
                name, a[0], a[4], a[1], a[2], a[3])
        if qual == "re.split":
            a = self.lib_bind(("pattern", "string", "maxsplit", "flags"), 2, node)
            return "rt::re_split(rt::re_cached(%s, %s), %s, %s)" % (
                a[0], a[3], a[1], a[2])
        if qual == "functools.partial":
            arr, n, names, pos, kw = self.generic_args(node)
            return "rt::fn_partial(%s, %d, %s)" % (arr, n, names)
        if qual == "itertools.chain" and not node.keywords:
            return "rt::it_chain(%s, %d)" % self.array(self.atoms(node.args))
        if qual == "struct.pack" and not node.keywords and node.args:
            a = self.atoms(node.args)
            return "rt::struct_pack(%s, %s, %d)" % ((a[0],) + self.array(a[1:]))
        if qual == "dataclasses.replace" and len(node.args) == 1 and \
                all(k.arg for k in node.keywords):
            o = self.atom(node.args[0])
            vals = self.atoms([k.value for k in node.keywords])
            if not vals:
                return "rt::dc_replace(%s, 0, 0, 0)" % o
            return "rt::dc_replace(%s, %s, UARR(%s), %d)" % (
                o, self.array(vals)[0],
                ", ".join(self.p.A(k.arg) for k in node.keywords), len(vals))
        if qual == "typing.cast" and len(node.args) == 2:
            self.atom(node.args[0])
            return self.value(node.args[1])
        self.bad(node, "a call of " + qual)

    def lib_bind(self, params, need, node):
        """Arguments by position for a library function whose signature is `params`
        (gen_dispatch.bind); one not given is 0."""
        pos = self.atoms(node.args)
        vals = self.atoms([k.value for k in node.keywords])
        slots = bind(params, pos, dict(zip([k.arg for k in node.keywords], vals)))
        if isinstance(slots, str):
            self.bad(node, slots + ", of a library function")
        if any(s is None for s in slots[:need]):
            self.bad(node, "an argument of a library function is missing")
        return [s if s is not None else "0" for s in slots]

    def call_builtin(self, name, node):
        args, kws = node.args, node.keywords
        n = len(args)
        gen = n >= 1 and isinstance(args[0], ast.GeneratorExp)
        if name == "len" and n == 1 and not kws:
            return Num("rt::len(%s)" % self.atom(args[0]))
        if name == "isinstance" and n == 2 and not kws:
            return self.isinstance(args[0], args[1])
        if name in ("any", "all") and gen and n == 1 and not kws:
            return self.gen_any(args[0], name == "any")
        if name in ("list", "tuple", "set", "frozenset", "sorted", "sum", "min", "max",
                    "dict") and gen and not (name in ("min", "max") and kws):
            # As Python: the first iterable, the other arguments, then the items.
            # list, tuple and sorted take them all before anything else happens. The
            # others read one at a time, which shows only where one fails.
            src = self.atom(args[0].generators[0].iter)
            rest = [self.atom(a) for a in args[1:]]
            kw = self.kw_atoms(kws, node)
            guard = name not in ("list", "tuple", "sorted")
            items = self.gen_list(args[0], src, guard=guard)
            e = self.builtin_of_items(name, items, rest, kw, node)
            if guard:
                t = self.temp()
                self.line("Val %s;" % t)
                self.line("try { %s = %s; } catch (rt::PyExc&) { rt::refuse(%s); }"
                          % (t, e, RAN_AHEAD))
                return Atom(t)
            return e
        if name == "str" and not kws:
            if n == 0:
                return Atom(self.p.const(""))
            if n == 1:
                return "rt::to_str(%s)" % self.atom(args[0])
        if name == "repr" and n == 1 and not kws:
            return "rt::repr(%s)" % self.atom(args[0])
        if name == "bool" and n == 1 and not kws:
            return Bool(self.cond(args[0]))
        if name == "int" and not kws:
            if n == 0:
                return Atom("I_(0)")
            if n <= 2:
                return "rt::b_int(%s)" % ", ".join(self.atoms(args))
        if name in ("list", "tuple", "set", "frozenset", "dict") and not kws:
            if n == 0:
                return {"list": "rt::list_new(0)", "tuple": Atom("rt::g_empty_tuple"),
                        "set": "rt::set_new(false)", "frozenset": "rt::frozenset_of(0)",
                        "dict": "rt::dict_new()"}[name]
            if n == 1:
                a = self.atom(args[0])
                return {"list": "rt::list_from(%s)", "tuple": "rt::tuple_from(%s)",
                        "set": "rt::set_from(%s, false)",
                        "frozenset": "rt::frozenset_of(%s)",
                        "dict": "rt::dict_from(%s)"}[name] % a
        if name == "dict" and n == 0 and all(k.arg for k in kws):
            t = self.temp()
            self.line("Val %s = rt::dict_new();" % t)
            for k in kws:
                self.line("rt::dict_set_new(%s, %s, %s);" % (
                    t, self.p.const(k.arg), self.atom(k.value)))
            return Atom(t)
        if name in ("sorted", "min", "max", "sum") and n >= 1:
            first = self.atom(args[0])
            rest = [self.atom(a) for a in args[1:]]
            return self.builtin_of_items(name, first, rest, self.kw_atoms(kws, node),
                                         node)
        if name == "enumerate" and 1 <= n <= 2:
            a = self.lib_bind(("iterable", "start"), 1, node)
            return "rt::b_enumerate(%s, %s)" % tuple(a)
        if name == "next" and 1 <= n <= 2 and not kws:
            if gen:
                return self.next_of_gen(args[0], args[1] if n == 2 else None)
            a = self.atoms(args)
            return "rt::next_(%s, %s)" % (a[0], a[1] if n == 2 else "0")
        if name == "getattr" and 2 <= n <= 3 and not kws:
            if const_str(args[1]):
                attr = self.p.A(args[1].value)
                if n == 2:
                    return "rt::getattr(%s, %s)" % (self.atom(args[0]), attr)
                o, _, d = self.atoms(args)
                t = self.temp()
                self.line("Val %s = rt::getattr_soft(%s, %s);" % (t, o, attr))
                self.line("if (!%s) %s = %s;" % (t, t, d))
                return Atom(t)
            a = self.atoms(args)
            return "rt::getattr_dyn(%s, %s, %s)" % (a[0], a[1], a[2] if n == 3 else "0")
        if name == "hasattr" and n == 2 and not kws:
            if const_str(args[1]):
                return Bool("rt::hasattr_(%s, %s)" % (self.atom(args[0]),
                                                       self.p.A(args[1].value)))
            a = self.atoms(args)
            return "rt::b_hasattr(%s, %s)" % tuple(a)
        if name == "setattr" and n == 3 and not kws:
            o, k, v = self.atoms(args)
            if const_str(args[1]):
                self.line("rt::setattr(%s, %s, %s);" % (o, self.p.A(args[1].value), v))
            else:
                self.line("rt::setattr_dyn(%s, %s, %s);" % (o, k, v))
            return Atom("vNone")
        if name == "type" and n == 1 and not kws:
            return "rt::type_of(%s)" % self.atom(args[0])
        if name == "object" and n == 0 and not kws:
            return "rt::b_object()"
        if name == "super":
            self.bad(node, "super() outside a call of a method")
        if name in EXC_NAMES and not kws:
            arr, cnt = self.array(self.atoms(args))
            return "rt::exc_made(rt::E_%s, %s, %d)" % (name, arr, cnt)
        if name == "zip" and not kws:
            return "rt::b_zip_n(%s, %d)" % self.array(self.atoms(args))
        fn = SIMPLE_BUILTINS.get(name)
        if fn is not None and not kws and n in self.p.avail["functions"].get(name, ()):
            e = "rt::%s(%s)" % (fn, ", ".join(self.atoms(args)))
            if name in ("any", "all", "callable"):
                return Bool("%s == vTrue" % self.hold(e))
            return e
        self.bad(node, "a call of the builtin " + name)

    def kw_atoms(self, kws, node):
        kw = {}
        for k in kws:
            if k.arg is None:
                self.bad(node, "** in a builtin call")
            kw[k.arg] = self.atom(k.value)
        return kw

    def builtin_of_items(self, name, items, rest, kw, node):
        if name == "sorted":
            if rest or set(kw) - {"key", "reverse"}:
                self.bad(node, "sorted() with these arguments")
            return "rt::b_sorted(%s, %s, %s)" % (items, kw.get("key", "0"),
                                                 kw.get("reverse", "0"))
        if name in ("min", "max"):
            if set(kw) - {"key", "default"}:
                self.bad(node, "min() or max() with these arguments")
            if not rest:
                if kw:
                    return "rt::b_%s_kd(%s, %s, %s)" % (name, items, kw.get("key", "0"),
                                                         kw.get("default", "0"))
                return "rt::b_%s(%s)" % (name, items)
            if "default" in kw:
                self.bad(node, "min() of several values with a default")
            if kw or len(rest) > 2:
                return "rt::b_%s_n(%s, %d, %s)" % ((name,) + self.array([items] + rest)
                                                   + (kw.get("key", "0"),))
            return "rt::b_%s(%s)" % (name, ", ".join([items] + rest))
        if name == "sum":
            if kw or len(rest) > 1:
                self.bad(node, "sum() with these arguments")
            return "rt::b_sum(%s)" % ", ".join([items] + rest)
        if rest or kw:
            self.bad(node, "%s() with these arguments" % name)
        return {"list": Atom(items), "tuple": "rt::tuple_from(%s)" % items,
                "set": "rt::set_from(%s, false)" % items,
                "frozenset": "rt::frozenset_of(%s)" % items,
                "dict": "rt::dict_from(%s)" % items}[name]

    def next_of_gen(self, gen, default):
        """next(<generator expression>[, default]): the first item, if any."""
        src = self.atom(gen.generators[0].iter)
        d = self.atom(default) if default is not None else None
        t = self.temp()
        label = self.temp("done")
        self.line("Val %s = 0;" % t)

        def body():
            self.line("%s = %s; goto %s;" % (t, self.value(gen.elt), label))

        self.comp_loops(gen, body, frames=2, first=src)
        self.line("%s: ;" % label)
        if d is None:
            self.line("if (!%s) rt::raise_stop(0);" % t)
        else:
            self.line("if (!%s) %s = %s;" % (t, t, d))
        return Atom(t)

    def isinstance(self, obj, klass):
        o = self.atom(obj)
        tests = self.class_tests(o, klass)
        if tests is None:
            k = self.atom(klass)
            return Bool("rt::isinstance_(%s, %s)" % (o, k))
        if len(tests) == 1:
            return Bool(tests[0])
        return Bool("(" + " || ".join(tests) + ")")

    def class_tests(self, o, klass):
        """C++ tests for `isinstance(o, klass)`, where the source names the classes."""
        if isinstance(klass, ast.Tuple):
            out = []
            for e in klass.elts:
                got = self.class_tests(o, e)
                if got is None:
                    return None
                out.extend(got)
            return out
        if not isinstance(klass, ast.Name) or self.where(klass.id)[0] != "global":
            return None
        r = self.p.gres(self.mod, klass.id)
        if r[0] == "class":
            c = r[1]
            return ["rt::isa(%s, %d, %d)" % (o, c.lo, c.hi)]
        if r[0] == "builtin":
            if klass.id in BUILTIN_TYPES:
                return ["rt::isinstance_tid(%s, %s)" % (o, BUILTIN_TYPES[klass.id])]
            if klass.id in EXC_NAMES:
                return ["rt::isinstance_tid(%s, rt::E_%s)" % (o, klass.id)]
        return None

    # -- method calls

    def call_attr(self, node):
        fn = node.func
        name = fn.attr
        obj = fn.value
        qual = self.lib_name(fn)
        if qual is not None:
            return self.call_lib(qual, node)
        if isinstance(obj, ast.Name) and self.where(obj.id)[0] == "global":
            r = self.p.gres(self.mod, obj.id)
            if r[0] == "mod":
                r2 = self.p.gres(r[1], name)
                if r2[0] == "func":
                    return self.call_static(r2[1], None, node.args, node.keywords, node)
                if r2[0] == "class":
                    return self.call_class(r2[1], node)
                return None
            if r[0] == "class":
                return self.call_on_class(r[1], name, node)
            if r[0] == "builtin" and obj.id in BUILTIN_TYPES:
                return self.call_on_builtin_type(obj.id, name, node)
        if isinstance(obj, ast.Call) and isinstance(obj.func, ast.Name) and \
                obj.func.id == "super" and self.is_builtin("super") and not obj.args:
            return self.call_super(name, node)
        if len(node.args) == 1 and isinstance(node.args[0], ast.GeneratorExp) and \
                not node.keywords and name in GEN_EATERS:
            # str.join makes a list of the items first; list.extend, set.update and
            # dict.update take them one by one, each in place before the next is
            # worked out. Anything else gets a generator.
            gen = node.args[0]
            o = self.atom(obj)
            src = self.atom(gen.generators[0].iter)
            t = self.temp()
            self.line("Val %s = vNone;" % t)
            self.line("if (rt::takes_items(%s, %d)) {" % (o, GEN_EATERS[name]))
            self.ind += 1
            if name == "join":
                self.line("%s = rt::m_join(%s, %s);" % (t, o, self.gen_list(gen, src)))
            else:
                self.comp_loops(gen, lambda: self.line(
                    "rt::take_item(%s, %s);" % (o, self.atom(gen.elt))), frames=2,
                    first=src)
            self.ind -= 1
            self.line("} else {")
            self.ind += 1
            g = self.hold(self.e_GeneratorExp(gen, first=src))
            self.line("%s = rt::m_%s(%s, %s);" % (t, name, o, g))
            self.ind -= 1
            self.line("}")
            return Atom(t)
        hint = None
        if isinstance(obj, ast.Name) and obj.id == self.self_name:
            hint = self.cls
        target = self.method_target(hint, name)
        o = self.atom(obj)
        arr, n, names, pos, kw = self.generic_args(node)
        fallback = self.method_fallback(o, name, arr, n, names, pos, kw)
        if target is not None:
            c, m = target
            try:
                with self.capture() as buf:
                    if m.deco == "cache":
                        raise Unsupported("a cached method")
                    first = [o] if m.deco == "plain" else []
                    bound = self.bind(m, first + pos, kw, None, node)
                if not buf:
                    return "(RT_LIKELY(rt::isa(%s, %d, %d)) ? %s(%s) : %s)" % (
                        o, c.lo, c.hi, m.cname, ", ".join(bound), fallback)
            except Unsupported:
                pass
        return fallback

    def method_fallback(self, o, name, arr, n, names, pos, kw):
        arities = self.p.avail["methods"].get(name)
        sig = METHOD_SIGS.get(name)
        if arities:
            args = None
            if not kw:
                # Past what the builtin takes by position the call is left to the
                # run: a class of the program may still take it.
                if len(pos) in arities and (sig is None
                                            or len(pos) <= by_position(sig[0])):
                    args = pos
            elif sig is not None and not self.p.method_names.get(name) \
                    and not self.p.name_clash(name, None):
                # The names are the builtin's, of the kinds that have them: the
                # receiver is held to those (kw_recv).
                slots = bind(sig[0], pos, kw)
                # One the method cannot do without, left out: Python raises, or has a
                # default the runtime has not. Left to the run, which gives it up.
                if not isinstance(slots, str) and None not in slots[:sig[2]]:
                    while slots and slots[-1] is None:
                        slots.pop()
                    if len(slots) in arities:
                        args = [s if s is not None else "0" for s in slots]
                        o = "rt::kw_recv(%s, %s)" % (o, kinds_mask(sig[1]))
            if args is not None:
                return "rt::m_%s(%s)" % (name, ", ".join([o] + args))
        attr = self.p.A(name)
        if not kw:
            if n <= 3:
                return "rt::callm%d(%s)" % (n, ", ".join([o, attr] + pos))
            return "rt::callmn(%s, %s, %s, %d)" % (o, attr, arr, n)
        return "rt::callmkw(%s, %s, %s, %d, %s)" % (o, attr, arr, n, names)

    def method_target(self, hint, name):
        """The class and method a call of `.name` reaches for certain when the
        receiver is of that class (or below it), or None."""
        p = self.p
        if hint is not None:
            c = hint
            owner, m = c.find(name)
            if m is None:
                for k in c.mro():
                    if name in k.statics:
                        owner, m = k, k.statics[name]
                        break
                if m is None:
                    return None
            if not m.static_ok:
                return None
            for sub in list(c.subclasses()) + [c]:
                if sub is not c and (name in sub.methods or name in sub.statics
                                     or name in sub.props or name in sub.values
                                     or name in sub.classmethods):
                    return None
                if any(name == s for s, _ in sub.layout):
                    return None
            return c, m
        defs = p.method_names.get(name)
        if not defs or len(defs) != 1:
            return None
        c = defs[0]
        m = c.methods[name]
        if not m.static_ok or not c.ok:
            return None
        if p.name_clash(name, c):
            return None
        return c, m

    def call_on_class(self, c, name, node):
        for k in c.mro():
            if name in k.methods:
                return self.call_static(k.methods[name], None, node.args,
                                        node.keywords, node)
            if name in k.statics:
                return self.call_static(k.statics[name], None, node.args,
                                        node.keywords, node)
            if name in k.classmethods:
                return self.call_static(k.classmethods[name], None, node.args,
                                        node.keywords, node, first="CLS(%d)" % c.tid)
        return None

    def call_on_builtin_type(self, tname, name, node):
        if tname == "object" and name == "__setattr__":
            return self.object_setattr(node)
        if name == "__new__" and not node.keywords and node.args:
            a = self.atoms(node.args)
            return "rt::base_new(%s, %s, %d)" % ((a[0],) + self.array(a[1:]))
        if tname == "dict" and name == "fromkeys" and not node.keywords \
                and 1 <= len(node.args) <= 2:
            a = self.atoms(node.args)
            return "rt::dict_fromkeys(%s, %s)" % (a[0], a[1] if len(a) > 1 else "vNone")
        if tname == "int" and name == "from_bytes":
            # The byte order has a default only from Python 3.11.
            a = self.lib_bind(("bytes", "byteorder", "*", "signed"), 2, node)
            return "rt::int_from_bytes(%s, %s, %s)" % tuple(a)
        if tname == "str" and name == "maketrans" and len(node.args) == 2 \
                and not node.keywords:
            return "rt::str_maketrans(%s, %s)" % tuple(self.atoms(node.args))
        if tname == "str" and name == "maketrans" and len(node.args) == 1 \
                and not node.keywords:
            return "rt::str_maketrans(%s, 0)" % self.atom(node.args[0])
        if tname == "bytes" and name == "fromhex" and len(node.args) == 1 \
                and not node.keywords:
            return "rt::bytes_fromhex(%s)" % self.atom(node.args[0])
        if name in CLASS_METHODS:
            # Its first argument is no value of the class to call the method on.
            self.bad(node, "a class method of a builtin class with these arguments")
        if node.keywords or not node.args:
            return None
        if tname in ("object", "type") or (name.startswith("__")
                                           and name not in PLAIN_SPECIALS):
            self.bad(node, "a special method called through a builtin class")
        a = self.atoms(node.args)
        arr, n = self.array(a[1:])
        return "rt::type_call(%s, %s, %s, %s, %d)" % (
            BUILTIN_TYPES[tname], a[0], self.p.A(name), arr, n)

    def call_super(self, name, node, star=False):
        c, g = self.owner, self.owner_func
        if c is None or not g.pos:
            self.bad(node, "super() outside a method")
        if self.f is not g and g.pos[0] not in self.f.scope.free:
            self.bad(node, "super() in a nested function")
        me = self.atom(ast.Name(id=g.pos[0], ctx=ast.Load()))
        if star:
            # super().pop(k, *rest), to the builtin base only.
            if name == "__new__" or (c.base is not None and
                                     c.base.find(name)[1] is not None):
                self.bad(node, "super() with * to a method of the program")
            t = self.star_args(node)[0]
            return "rt::super_call(%d, %s, %s, ((rt::Tuple*)%s)->d, (int)rt::len(%s))" % (
                c.tid, me, self.p.A(name), t, t)
        if name == "__new__":
            if c.base is not None and c.base.has_dunder("__new__"):
                self.bad(node, "super().__new__ to a class of the program")
            if node.keywords or not node.args:
                self.bad(node, "super().__new__ with these arguments")
            a = self.atoms(node.args)
            return "rt::base_new(%s, %s, %d)" % ((a[0],) + self.array(a[1:]))
        if c.base is not None:
            owner, m = c.base.find(name)
            if m is not None:
                if not m.static_ok:
                    self.bad(node, "super() to a method the translator does not take")
                return self.call_static(m, None, node.args, node.keywords, node,
                                        first=me)
            if name == "__init__" and c.base.dataclass is not None:
                self.bad(node, "super().__init__ to a dataclass")
        if node.keywords:
            self.bad(node, "super() with keywords to a builtin")
        arr, n = self.array(self.atoms(node.args))
        return "rt::super_call(%d, %s, %s, %s, %d)" % (c.tid, me, self.p.A(name), arr, n)

    # -- assignment

    def assign(self, target, a):
        """Store the atom `a` in `target`."""
        if isinstance(target, ast.Name):
            self.store(target.id, a)
        elif isinstance(target, ast.Attribute):
            o = self.atom(target.value)
            self.line("rt::setattr(%s, %s, %s);" % (o, self.p.A(target.attr), a))
        elif isinstance(target, ast.Subscript):
            o = self.atom(target.value)
            if isinstance(target.slice, ast.Slice):
                lo, hi, step = self.slice_parts(target.slice)
                self.line("rt::setslice(%s, %s, %s, %s, %s);" % (o, lo, hi, step, a))
            else:
                k = self.atom(target.slice)
                self.line("rt::setitem(%s, %s, %s);" % (o, k, a))
        elif isinstance(target, (ast.Tuple, ast.List)):
            self.unpack(target, a)
        else:
            self.bad(target, "an assignment target")

    def unpack(self, target, a):
        elts = target.elts
        star = [i for i, e in enumerate(elts) if isinstance(e, ast.Starred)]
        arr = self.temp("u")
        self.line("Val %s[%d];" % (arr, len(elts)))
        if not star:
            self.line("rt::unpack(%s, %s, %d);" % (a, arr, len(elts)))
        elif len(star) == 1:
            self.line("rt::unpack_star(%s, %s, %d, %d);" % (
                a, arr, star[0], len(elts) - star[0] - 1))
        else:
            self.bad(target, "two starred targets")
        for i, e in enumerate(elts):
            if isinstance(e, ast.Starred):
                e = e.value
            self.assign(e, Atom("%s[%d]" % (arr, i)))

    # -- statements

    def stmts(self, body):
        for st in body:
            m = getattr(self, "s_" + type(st).__name__, None)
            if m is None:
                self.bad(st, "a statement of kind " + type(st).__name__)
            m(st)

    def s_Expr(self, st):
        v = st.value
        if isinstance(v, ast.Constant):
            return
        if isinstance(v, ast.Yield):
            self.line("co_yield %s;" % ("vNone" if v.value is None
                                         else self.atom(v.value)))
            return
        if isinstance(v, ast.YieldFrom):
            it, x = self.temp("it"), self.temp("x")
            self.line("rt::Iter %s; rt::iter_init(&%s, %s);"
                      % (it, it, self.atom(v.value)))
            self.line("for (;;) { Val %s = rt::iter_next(&%s); if (!%s) break; "
                      "co_yield %s; }" % (x, it, x, x))
            return
        e = self.expr(v)
        if not isinstance(e, Atom):
            self.line("(void)%s;" % e if not isinstance(e, (Bool, Num))
                      else "(void)(%s);" % e)

    def s_Pass(self, st):
        pass

    def s_Assign(self, st):
        if len(st.targets) == 1:
            t = st.targets[0]
            v = st.value
            if isinstance(t, ast.Name):
                if self.renames().get(t.id, (None, None))[1] is st:
                    return                      # a name for a global function
                self.store(t.id, self.value(v))
                return
            if isinstance(t, ast.Tuple) and t.elts and \
                    all(isinstance(e, ast.Name) and
                        self.renames().get(e.id, (None, None))[1] is st for e in t.elts):
                return                          # names for global functions
            if isinstance(t, (ast.Tuple, ast.List)) and isinstance(v, ast.Tuple) and \
                    len(t.elts) == len(v.elts) and \
                    not any(isinstance(e, ast.Starred) for e in t.elts + v.elts):
                # a, b = x, y without the tuple.
                vals = []
                for a in self.atoms(v.elts):
                    tmp = self.temp()
                    self.line("Val %s = %s;" % (tmp, a))
                    vals.append(Atom(tmp))
                for e, a in zip(t.elts, vals):
                    self.assign(e, a)
                return
        if isinstance(st.value, ast.GeneratorExp) and \
                all(isinstance(t, (ast.Tuple, ast.List)) for t in st.targets):
            a = self.gen_list(st.value)         # unpacked at once
        else:
            a = self.atom(st.value)
        for t in st.targets:
            self.assign(t, a)

    def s_AnnAssign(self, st):
        if st.value is not None:
            self.assign(st.target, self.atom(st.value))

    def s_AugAssign(self, st):
        op = AUGOPS.get(type(st.op))
        plain = BINOPS.get(type(st.op))
        if plain is None:
            self.bad(st, "an operator")
        fn = "rt::" + (op or plain)
        t = st.target
        if isinstance(t, ast.Name):
            cur = self.hold(self.load(t.id, t))
            v = self.atom(st.value)
            if t.id in self.walrus_in([st.value]):
                self.bad(st, "a walrus on the name being changed")
            self.store(t.id, "%s(%s, %s)" % (fn, cur, v))
        elif isinstance(t, ast.Attribute):
            o = self.atom(t.value)
            attr = self.p.A(t.attr)
            cur = self.hold("rt::getattr(%s, %s)" % (o, attr))
            v = self.atom(st.value)
            self.line("rt::setattr(%s, %s, %s(%s, %s));" % (o, attr, fn, cur, v))
        elif isinstance(t, ast.Subscript) and not isinstance(t.slice, ast.Slice):
            o = self.atom(t.value)
            k = self.atom(t.slice)
            cur = self.hold("rt::getitem(%s, %s)" % (o, k))
            v = self.atom(st.value)
            self.line("rt::setitem(%s, %s, %s(%s, %s));" % (o, k, fn, cur, v))
        else:
            self.bad(st, "an augmented assignment to this target")

    def s_Delete(self, st):
        for t in st.targets:
            if isinstance(t, ast.Name):
                kind, x = self.where(t.id)
                if kind != "local":
                    self.bad(st, "del of a name that is not a plain local")
                self.line("(void)%s;" % self.load(t.id, t))
                self.line("%s = 0;" % x)
                self.assigned.discard(t.id)
            elif isinstance(t, ast.Subscript):
                o = self.atom(t.value)
                if isinstance(t.slice, ast.Slice):
                    lo, hi, step = self.slice_parts(t.slice)
                    self.line("rt::delslice(%s, %s, %s, %s);" % (o, lo, hi, step))
                else:
                    self.line("rt::delitem(%s, %s);" % (o, self.atom(t.slice)))
            elif isinstance(t, ast.Attribute):
                o = self.atom(t.value)
                self.line("rt::delattr_(%s, %s);" % (o, self.p.A(t.attr)))
            else:
                self.bad(st, "del of this target")

    def s_Return(self, st):
        v = "vNone" if st.value is None else self.value(st.value)
        if self.fins:
            f = self.fins[-1]
            self.line("{ %s = %s; %s = 1; goto %s; }" % (f["ret"], v, f["act"],
                                                         f["label"]))
        elif self.gen:
            # What a generator returns only `yield from` could read.
            self.line("{ (void)%s; co_return; }" % v)
        else:
            self.line("return %s;" % v)

    def leave_loop(self, word):
        loop = self.loops[-1]
        if word == "break" and loop[0]:
            self.line("%s = true;" % loop[0])
        if len(self.fins) > loop[1]:
            f = self.fins[-1]
            self.line("{ %s = %d; goto %s; }" % (f["act"], 2 if word == "break" else 3,
                                                 f["label"]))
        else:
            self.line(word + ";")

    def s_Break(self, st):
        self.leave_loop("break")

    def s_Continue(self, st):
        self.leave_loop("continue")

    def s_If(self, st):
        before = set(self.assigned)
        with self.block("if (%s) {" % self.cond(st.test), ""):
            self.stmts(st.body)
        after_body = None if ends_flow(st.body) else self.assigned
        self.assigned = set(before)
        if st.orelse:
            with self.block("} else {"):
                self.stmts(st.orelse)
            after_else = None if ends_flow(st.orelse) else self.assigned
        else:
            self.line("}")
            after_else = before
        if after_body is None and after_else is None:
            self.assigned = before
        elif after_body is None:
            self.assigned = after_else
        elif after_else is None:
            self.assigned = after_body
        else:
            self.assigned = after_body & after_else

    def loop_body(self, st, head_lines):
        """The body of a loop inside `for (;;)`, and its else clause."""
        before = set(self.assigned)
        flag = None
        if st.orelse:
            flag = self.temp("brk")
            self.line("bool %s = false;" % flag)
        self.line("for (;;) {")
        self.ind += 1
        head_lines()
        self.loops.append([flag, len(self.fins)])
        self.stmts(st.body)
        self.loops.pop()
        self.ind -= 1
        self.line("}")
        self.assigned = before
        if st.orelse:
            with self.block("if (!%s) {" % flag):
                self.stmts(st.orelse)
            self.assigned = before

    def s_While(self, st):
        def head():
            if not is_const(st.test, True):
                with self.capture() as buf:
                    c = self.cond(st.test)
                self.out.extend(buf)
                self.line("if (!(%s)) break;" % c)

        self.loop_body(st, head)

    def s_For(self, st):
        it = st.iter
        self.line("{")
        self.ind += 1
        call = it if isinstance(it, ast.Call) and not it.keywords else None
        fname = call.func.id if call is not None and isinstance(call.func, ast.Name) \
            and self.is_builtin(call.func.id) else None
        t = st.target
        pair = isinstance(t, (ast.Tuple, ast.List)) and len(t.elts) == 2 and \
            not any(isinstance(e, ast.Starred) for e in t.elts)
        if fname == "range" and 1 <= len(call.args) <= 3:
            a = self.atoms(call.args)
            if len(a) == 1:
                a = ["I_(0)", a[0], "I_(1)"]
            elif len(a) == 2:
                a = a + ["I_(1)"]
            x = self.temp("it")
            item = self.temp("x")
            self.line("rt::Iter %s; rt::iter_range(&%s, %s);" % (x, x, ", ".join(a)))

            def head():
                self.line("Val %s = rt::iter_next(&%s); if (!%s) break;" % (
                    item, x, item))
                self.assign(t, Atom(item))
        elif fname == "enumerate" and len(call.args) == 1 and pair and \
                not isinstance(call.args[0], ast.GeneratorExp):
            src = self.atom(call.args[0])
            x = self.temp("it")
            item = self.temp("x")
            n = self.temp("n")
            self.line("rt::Iter %s; rt::iter_init(&%s, %s); int64_t %s = 0;" % (
                x, x, src, n))

            def head():
                self.line("Val %s = rt::iter_next(&%s); if (!%s) break;" % (
                    item, x, item))
                self.assign(t.elts[0], Atom("rt::mk_int(%s++)" % n))
                self.assign(t.elts[1], Atom(item))
        elif fname == "zip" and len(call.args) == 2 and pair:
            s1, s2 = self.atoms(call.args)
            x1, x2 = self.temp("it"), self.temp("it")
            i1, i2 = self.temp("x"), self.temp("x")
            self.line("rt::Iter %s, %s; rt::iter_init(&%s, %s); rt::iter_init(&%s, %s);"
                      % (x1, x2, x1, s1, x2, s2))

            def head():
                self.line("Val %s = rt::iter_next(&%s); if (!%s) break;" % (i1, x1, i1))
                self.line("Val %s = rt::iter_next(&%s); if (!%s) break;" % (i2, x2, i2))
                self.assign(t.elts[0], Atom(i1))
                self.assign(t.elts[1], Atom(i2))
        elif call is not None and isinstance(call.func, ast.Attribute) and \
                call.func.attr == "items" and not call.args and pair:
            src = self.atom(call.func.value)
            x = self.temp("it")
            k, v = self.temp("x"), self.temp("x")
            self.line("rt::Iter %s; rt::iter_init_items(&%s, %s);" % (x, x, src))

            def head():
                self.line("Val %s, %s; if (!rt::iter_next2(&%s, &%s, &%s)) break;" % (
                    k, v, x, k, v))
                self.assign(t.elts[0], Atom(k))
                self.assign(t.elts[1], Atom(v))
        else:
            if isinstance(it, ast.GeneratorExp):
                src = self.gen_list(it)
            else:
                src = self.atom(it)
            x = self.temp("it")
            item = self.temp("x")
            self.line("rt::Iter %s; rt::iter_init(&%s, %s);" % (x, x, src))

            def head():
                self.line("Val %s = rt::iter_next(&%s); if (!%s) break;" % (
                    item, x, item))
                self.assign(t, Atom(item))

        self.loop_body(st, head)
        self.ind -= 1
        self.line("}")

    def s_Raise(self, st):
        if st.exc is None:
            if not self.catch:
                self.bad(st, "a bare raise outside a handler")
            self.line("throw;")
            return
        if st.cause is not None and not is_const(st.cause, None):
            self.atom(st.cause)
        e = st.exc
        if isinstance(e, ast.Name) and self.where(e.id)[0] == "global":
            r = self.p.gres(self.mod, e.id)
            if r[0] == "builtin" and e.id in EXC_NAMES:
                self.line("rt::raise(rt::exc_new(rt::E_%s, 0, 0));" % e.id)
                return
        self.line("rt::raise_cls(%s);" % self.atom(e))

    def s_Assert(self, st):
        with self.capture() as buf:
            c = self.cond(st.test)
        self.out.extend(buf)
        with self.block("if (!(%s)) {" % c):
            if st.msg is not None:
                m = self.atom(st.msg)
                self.line("rt::raise(rt::exc_new(rt::E_AssertionError, ARR(%s), 1));"
                          % m)
            else:
                self.line("rt::raise(rt::exc_new(rt::E_AssertionError, 0, 0));")

    def s_Global(self, st):
        pass

    def s_Nonlocal(self, st):
        pass

    def s_FunctionDef(self, st):
        g = self.p.func_of[id(st)]
        if st.decorator_list:
            # functools.wraps(f) alone: the function itself, with f's name and
            # __wrapped__, which the runtime keeps aside.
            d = st.decorator_list[0]
            if len(st.decorator_list) != 1 or not isinstance(d, ast.Call) or \
                    self.lib_name(d.func) != "functools.wraps" or len(d.args) != 1 \
                    or d.keywords:
                self.bad(st, "a decorated nested function")
            w = self.atom(d.args[0])
            fo = self.hold(self.make_function(g))
            self.store(st.name, "rt::func_wraps(%s, %s)" % (fo, w))
            return
        self.store(st.name, self.make_function(g, fresh=True))

    def s_ClassDef(self, st):
        self.bad(st, "a class inside a function")

    def imported_here(self, name):
        return name in self.p.overlay and self.where(name)[0] == "global"

    def s_Import(self, st):
        for a in st.names:
            if not self.imported_here(a.asname or a.name.split(".")[0]):
                self.bad(st, "an import inside a function")

    def s_ImportFrom(self, st):
        src = self.p._relative(self.mod, st)
        mod = self.p.mods.get(src)
        for a in st.names:
            if self.imported_here(a.asname or a.name):
                continue
            if mod is None:
                self.bad(st, "an import of a module inside a function")
            r = self.p.gres(mod, a.name)
            if r[0] == "func":
                v = self.func_value(r[1])
            elif r[0] == "class":
                v = "CLS(%d)" % r[1].tid
            elif r[0] == "var":
                v = self.gload(r[1], r[2], a.name)
            else:
                self.bad(st, "an import of this kind inside a function")
            self.store(a.asname or a.name, v)

    # -- try, with

    def match_exc(self, var, typ):
        """A C++ test: is the exception `var` one the handler `typ` takes?"""
        if typ is None:
            return "true"
        if isinstance(typ, ast.Tuple):
            return "(" + " || ".join(self.match_exc(var, e) for e in typ.elts) + ")"
        if isinstance(typ, ast.Name) and self.where(typ.id)[0] == "global":
            r = self.p.gres(self.mod, typ.id)
            if r[0] == "builtin" and typ.id in EXC_NAMES:
                return "rt::exc_is(%s.v, rt::E_%s)" % (var, typ.id)
            if r[0] == "class" and self.p.is_exc(r[1]):
                return "rt::exc_is(%s.v, %d)" % (var, r[1].tid)
        qual = self.lib_name(typ)
        if qual == "struct.error":
            return "rt::exc_is(%s.v, rt::E_StructError)" % var
        try:
            with self.capture() as buf:
                a = self.atom(typ)
        except Unsupported:
            buf = [""]
        if buf:
            return 'rt::refuse_b("an except clause for a class the engine cannot name")'
        return "rt::exc_is_any(%s.v, %s)" % (var, a)

    def protected(self, body_fn, final_fn, st):
        """`body_fn` in a C++ try whose every way out runs `final_fn(how)` once;
        how: "exc" for a Python exception, "refuse", "normal".

        What `final_fn` writes is what puts a state back (a finally clause, a context
        manager's exit). If the engine gives up in the middle of that, the state is
        half put back and nothing after it can be trusted: the engine is marked dirty
        and Python does all the rest."""
        self.nt += 1
        k = self.nt
        f = {"label": "fin%d" % k, "act": "act%d" % k, "ret": "ret%d" % k}
        self.line("{")
        self.ind += 1
        self.line("int %s = 0; Val %s = 0;" % (f["act"], f["ret"]))
        self.line("try {")
        self.ind += 1
        self.fins.append(f)
        body_fn()
        self.fins.pop()
        self.ind -= 1
        e = "e%d" % k
        self.line("} catch (rt::PyExc& %s) {" % e)
        self.ind += 1
        self.catch.append(e)
        self.line("try {")
        self.ind += 1
        final_fn("exc", e)
        self.ind -= 1
        self.line("} catch (rt::Refuse&) { rt::dirty(); throw; }")
        self.catch.pop()
        self.ind -= 1
        self.line("} catch (rt::Refuse&) {")
        self.ind += 1
        self.line("try {")
        self.ind += 1
        final_fn("refuse", None)
        self.ind -= 1
        self.line("} catch (...) { rt::dirty(); }")
        self.line("throw;")
        self.ind -= 1
        self.line("}")
        self.line("%s: ;" % f["label"])
        self.line("try {")
        self.ind += 1
        final_fn("normal", None)
        self.ind -= 1
        self.line("} catch (rt::Refuse&) { rt::dirty(); throw; }")
        # What the body was doing when it left: carry it on.
        if self.fins:
            outer = self.fins[-1]
            self.line("if (%s == 1) { %s = %s; %s = 1; goto %s; }" % (
                f["act"], outer["ret"], f["ret"], outer["act"], outer["label"]))
        else:
            self.line("if (%s == 1) %s;" % (
                f["act"], "co_return" if self.gen else "return " + f["ret"]))
        if self.loops:
            loop = self.loops[-1]
            if len(self.fins) > loop[1]:
                outer = self.fins[-1]
                self.line("if (%s > 1) { %s = %s; goto %s; }" % (
                    f["act"], outer["act"], f["act"], outer["label"]))
            else:
                self.line("if (%s == 2) break;" % f["act"])
                self.line("if (%s == 3) continue;" % f["act"])
        self.ind -= 1
        self.line("}")

    def no_jumps(self, stmts, what):
        for st in stmts:
            for n in ast.walk(st):
                if isinstance(n, (ast.Return, ast.Break, ast.Continue)):
                    self.bad(n, "return, break or continue in " + what)

    def s_Try(self, st):
        before = set(self.assigned)
        if st.finalbody:
            self.no_jumps(st.finalbody, "a finally clause")

            def body():
                self.try_except(st, before)

            def final(how, e):
                saved = set(self.assigned)
                self.assigned = set(before)
                self.stmts(st.finalbody)
                if how == "exc":
                    self.line("throw;")
                if how != "normal":
                    self.assigned = saved
                else:
                    self.assigned = saved | self.assigned

            self.protected(body, final, st)
        else:
            self.try_except(st, before)

    def try_except(self, st, before):
        if not st.handlers:
            self.stmts(st.body)
            return
        ok = None
        if st.orelse:
            ok = self.temp("ok")
            self.line("bool %s = false;" % ok)
        self.line("try {")
        self.ind += 1
        self.stmts(st.body)
        if ok:
            self.line("%s = true;" % ok)
        self.ind -= 1
        after = [] if ends_flow(st.body) and not st.orelse else [set(self.assigned)]
        e = self.temp("e")
        self.line("} catch (rt::PyExc& %s) {" % e)
        self.ind += 1
        self.catch.append(e)
        first = True
        for h in st.handlers:
            self.assigned = set(before)
            test = self.match_exc(e, h.type)
            self.line("%sif (%s) {" % ("" if first else "} else ", test))
            first = False
            self.ind += 1
            if h.name:
                self.store(h.name, "%s.v" % e)
            self.stmts(h.body)
            if h.name and self.where(h.name)[0] == "local" and not ends_flow(h.body):
                self.line("%s = 0;" % self.where(h.name)[1])
                self.assigned.discard(h.name)
            if not ends_flow(h.body):
                after.append(set(self.assigned))
            self.ind -= 1
        self.line("} else throw;")
        self.catch.pop()
        self.ind -= 1
        self.line("}")
        if st.orelse:
            self.assigned = after[0] if after else set(before)
            with self.block("if (%s) {" % ok):
                self.stmts(st.orelse)
            if after:
                after[0] = set(self.assigned)
        if after:
            out = after[0]
            for a in after[1:]:
                out = out & a
            self.assigned = out
        else:
            self.assigned = set(before)

    def s_With(self, st):
        self.with_items(st, 0)

    def with_items(self, st, i):
        if i == len(st.items):
            self.stmts(st.body)
            return
        item = st.items[i]
        mgr = self.atom(item.context_expr)
        got = self.hold("rt::ctx_enter(%s)" % mgr)
        if item.optional_vars is not None:
            self.assign(item.optional_vars, got)
        before = set(self.assigned)
        flag = self.temp("b")
        self.line("bool %s = false;" % flag)

        def body():
            self.with_items(st, i + 1)

        def final(how, e):
            if how == "exc":
                self.line("%s = true;" % flag)
                self.line("if (!rt::ctx_exit_exc(%s, %s.v)) throw;" % (mgr, e))
            elif how == "refuse":
                self.line("rt::ctx_exit_refuse(%s);" % mgr)
            else:
                self.line("if (!%s) rt::ctx_exit(%s);" % (flag, mgr))

        self.protected(body, final, st)
        self.assigned = before

    # -- the whole function

    def function(self):
        f = self.f
        s = f.scope
        if f.refused:
            raise Unsupported(f.refused)
        if s.has_yield:
            self.gen = True
            self.check_yields()
        elif f.deco == "ctxmgr":
            raise Unsupported("a context manager that is no generator")
        if s.has_class:
            raise Unsupported("a class inside a function")
        if s.comp_captured:
            raise Unsupported("a comprehension variable captured by a function")
        if s.star_import:
            raise Unsupported("import *")
        params = []
        names = f.pos + ([f.vararg] if f.vararg else []) + f.kwonly + \
            ([f.kwarg] if f.kwarg else [])
        for name in names:
            if name in s.cells:
                params.append("Val p_%s" % c_ident(name))
            else:
                params.append("Val v_%s" % c_ident(name))
                self.assigned.add(name)
        if f.closure:
            params.insert(0, "Val fo_")
        if not self.gen:
            self.line("rt::Frame fr0_;")
        if f.closure:
            self.line("Val* fr_ = ((rt::Func*)fo_)->c;")
        local = sorted(n for n in s.bound if n not in names and n not in s.cells)
        if local:
            for i in range(0, len(local), 8):
                self.line("Val %s;" % ", ".join("v_%s = 0" % c_ident(n)
                                               for n in local[i:i + 8]))
        for name in sorted(s.cells):
            init = "p_" + c_ident(name) if name in names else "0"
            self.line("Val c_%s = rt::cell_new(%s);" % (c_ident(name), init))
        if f.is_lambda:
            self.line("return %s;" % self.value(f.node.body))
        else:
            self.stmts(f.node.body)
            if not ends_flow(f.node.body):
                self.line("co_return;" if self.gen else "return vNone;")
        if self.gen:
            # The body is a coroutine; the function makes the generator and runs
            # nothing of it, as Python does.
            body = "\n".join(["static rt::Co g%s(%s) {" % (f.cname, ", ".join(params))]
                             + self.out + ["}"])
            made = "rt::gen_new(g%s(%s))" % (
                f.cname, ", ".join(p.split()[1] for p in params))
            if f.deco == "ctxmgr":
                made = "rt::ctx_from_gen(%s)" % made
            return "%s\nstatic Val %s(%s) {\n    return %s;\n}" % (
                body, f.cname, ", ".join(params), made)
        head = "static Val %s(%s) {" % (f.cname, ", ".join(params))
        return "\n".join([head] + self.out + ["}"])


def _cond(self, node):
    """`cond` with the operators that have a cheaper form as a test."""
    if isinstance(node, ast.BoolOp):
        return self.cond_BoolOp(node)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        return Bool("!(%s)" % self.cond(node.operand))
    if isinstance(node, ast.IfExp):
        with self.capture() as b1:
            c1 = self.cond(node.body)
        with self.capture() as b2:
            c2 = self.cond(node.orelse)
        if not b1 and not b2:
            return Bool("((%s) ? (%s) : (%s))" % (self.cond(node.test), c1, c2))
    return FuncGen._plain_cond(self, node)


FuncGen._plain_cond = FuncGen.cond
FuncGen.cond = _cond
