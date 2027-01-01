"""Jadart's own Python source into C++ for the native engine.

The Python modules stay the only place where the lifter's rules are written. This reads
them (`ast`), works out what the source says for certain about each name (a function
defined once, a class and its layout, a method no subclass overrides) and writes one C++
function for each Python function, over the runtime in `rt/`. Nothing of a module's top
level is translated: the values its globals, class attributes and default arguments
hold are read off the running Python when the engine is loaded (`state` in the
manifest), so they are what Python computed, whatever its version.

What the translator does not take, it does not guess at: the function gets a body that
gives the call up (`rt::refuse`), and Python lifts whatever reaches it.

    python -m jadart.native.translate --out DIR jadart.cfg jadart.expr ...
"""
from __future__ import annotations

import ast
import json
import sys
from pathlib import Path

from .wire import source_digest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent           # the folder that holds the jadart package


class Unsupported(Exception):
    """A construct the translator does not take: its function is left to Python."""


def c_ident(text: str) -> str:
    """`text` as part of a C identifier."""
    out = []
    for ch in text:
        if ch.isalnum() and ch.isascii():
            out.append(ch)
        elif ch == "_":
            out.append("_")
        elif ch == ".":
            out.append("__")
        else:
            out.append("_%x_" % ord(ch))
    return "".join(out)


def c_string(data: bytes) -> str:
    """`data` as a C string literal."""
    out = []
    for b in data:
        if b == 0x22 or b == 0x5c:
            out.append("\\" + chr(b))
        elif 0x20 <= b < 0x7f and b != 0x3f:        # no `?`: trigraphs
            out.append(chr(b))
        else:
            out.append("\\%03o" % b)
    return '"' + "".join(out) + '"'


# ------------------------------------------------------------------ scopes

class Scope:
    """What one function binds and uses, as Python's compiler would see it. A
    comprehension is not a scope of its own here: its loops are written into the
    function that holds it, and its variables are renamed."""

    def __init__(self):
        self.bound = set()          # params and names assigned here
        self.uses = set()           # names read or written here (not a comprehension's)
        self.globals = set()
        self.nonlocals = set()
        self.children = []          # (node, the comprehension variables in sight)
        self.has_class = False
        self.has_yield = False
        self.comp_captured = False  # a nested function reads a comprehension variable
        self.free = []              # names of enclosing functions, in order
        self.cells = set()          # names bound here that a nested function uses
        self.star_import = False
        self.imports = {}           # name -> [(import statement, alias)]
        self.plain = set()          # names bound by anything but an import


class _Scoper(ast.NodeVisitor):
    def __init__(self, scope):
        self.s = scope
        self.comp = []              # the sets of targets of the comprehensions around

    def in_comp(self, name):
        return any(name in c for c in self.comp)

    def visit_Name(self, node):
        if self.in_comp(node.id):
            return
        self.s.uses.add(node.id)
        if not isinstance(node.ctx, ast.Load):
            self.s.bound.add(node.id)
            self.s.plain.add(node.id)

    def visit_NamedExpr(self, node):
        # Binds in the function, also from inside a comprehension.
        self.s.uses.add(node.target.id)
        self.s.bound.add(node.target.id)
        self.s.plain.add(node.target.id)
        self.visit(node.value)

    def visit_Global(self, node):
        self.s.globals.update(node.names)

    def visit_Nonlocal(self, node):
        self.s.nonlocals.update(node.names)

    def _function(self, node):
        a = node.args
        for d in a.defaults + [d for d in a.kw_defaults if d is not None]:
            self.visit(d)
        seen = set().union(*self.comp) if self.comp else set()
        self.s.children.append((node, seen))

    def visit_FunctionDef(self, node):
        for d in node.decorator_list:
            self.visit(d)
        self.s.bound.add(node.name)
        self.s.plain.add(node.name)
        self.s.uses.add(node.name)
        self._function(node)

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Lambda(self, node):
        self._function(node)

    def visit_ClassDef(self, node):
        self.s.has_class = True
        self.s.bound.add(node.name)
        self.s.plain.add(node.name)

    def visit_Yield(self, node):
        self.s.has_yield = True
        self.generic_visit(node)

    visit_YieldFrom = visit_Yield

    def visit_ExceptHandler(self, node):
        if node.name:
            self.s.bound.add(node.name)
            self.s.plain.add(node.name)
            self.s.uses.add(node.name)
        self.generic_visit(node)

    def _import(self, node):
        for a in node.names:
            if a.name == "*":
                self.s.star_import = True
                continue
            name = a.asname or a.name.split(".")[0]
            self.s.bound.add(name)
            self.s.uses.add(name)
            self.s.imports.setdefault(name, []).append((node, a))

    visit_Import = _import
    visit_ImportFrom = _import

    def _comp(self, node, parts):
        gens = node.generators
        self.visit(gens[0].iter)            # read in the scope around
        targets = set()
        for g in gens:
            for n in ast.walk(g.target):
                if isinstance(n, ast.Name):
                    targets.add(n.id)
        node._jd_targets = targets
        self.comp.append(targets)
        for i, g in enumerate(gens):
            if i:
                self.visit(g.iter)
            for c in g.ifs:
                self.visit(c)
        for p in parts:
            self.visit(p)
        self.comp.pop()

    def visit_ListComp(self, node):
        self._comp(node, [node.elt])

    visit_SetComp = visit_ListComp

    def visit_GeneratorExp(self, node):
        fn = getattr(node, "_jd_gen", None)
        if fn is None:
            self._comp(node, [node.elt])
            return
        # Kept as a value: a function of its own, given its first iterable.
        self.visit(node.generators[0].iter)
        seen = set().union(*self.comp) if self.comp else set()
        self.s.children.append((fn, seen))

    def visit_DictComp(self, node):
        self._comp(node, [node.key, node.value])


def lambda_print(f):
    """[parameter names as co_varnames begins, the sorted names co_names holds] of
    a lambda, or None where its code may hold other names than its text shows."""
    node = f.node
    if not isinstance(node, ast.Lambda):
        return None
    params = f.pos + f.kwonly + ([f.vararg] if f.vararg else []) \
        + ([f.kwarg] if f.kwarg else [])
    local = set(params) | set(f.scope.free)
    names = set()
    for n in ast.walk(node.body):
        if isinstance(n, (ast.Lambda, ast.ListComp, ast.SetComp, ast.DictComp,
                          ast.GeneratorExp, ast.NamedExpr, ast.Yield, ast.YieldFrom,
                          ast.Await)):
            return None
        if isinstance(n, ast.Name):
            if n.id == "__debug__":
                return None
            if n.id not in local:
                names.add(n.id)
        elif isinstance(n, ast.Attribute):
            names.add(n.attr)
    return [params, sorted(names)]


class NeedClosure(Exception):
    """A generator expression has to be a generator of its own: `node`."""

    def __init__(self, node):
        Exception.__init__(self, "a generator expression kept as a value")
        self.node = node


def genexp_function(node):
    """The generator function a generator expression stands for, as the compiler
    makes one: its first iterable comes in as the argument."""
    body = ast.Expr(ast.Yield(node.elt))
    gens = node.generators
    for i in range(len(gens) - 1, -1, -1):
        g = gens[i]
        for c in reversed(g.ifs):
            body = ast.If(test=c, body=[body], orelse=[])
        it = ast.Name("it0_", ast.Load()) if i == 0 else g.iter
        body = ast.For(target=g.target, iter=it, body=[body], orelse=[])
    args = ast.arguments(posonlyargs=[], args=[ast.arg(arg="it0_", annotation=None)],
                         vararg=None, kwonlyargs=[], kw_defaults=[], kwarg=None,
                         defaults=[])
    fn = ast.FunctionDef(name="genexpr", args=args, body=[body], decorator_list=[],
                         returns=None, type_comment=None)
    if sys.version_info >= (3, 12):
        fn.type_params = []
    ast.copy_location(fn, node)
    ast.fix_missing_locations(fn)
    return fn


def scope_of(node) -> Scope:
    """The scope of the function or lambda `node`, its nested functions not entered."""
    s = Scope()
    a = node.args
    for p in a.posonlyargs + a.args + a.kwonlyargs:
        s.bound.add(p.arg)
    if a.vararg:
        s.bound.add(a.vararg.arg)
    if a.kwarg:
        s.bound.add(a.kwarg.arg)
    s.plain |= s.bound
    v = _Scoper(s)
    if isinstance(node, ast.Lambda):
        v.visit(node.body)
    else:
        for st in node.body:
            v.visit(st)
    s.bound -= s.globals
    s.bound -= s.nonlocals
    return s


MAPPING_MIXIN = '''
def get(self, key, default=None):
    try:
        return self[key]
    except KeyError:
        return default

def __contains__(self, key):
    try:
        self[key]
    except KeyError:
        return False
    else:
        return True
'''


def _import_leads(fnode, name, sites):
    """Whether the first import of `name` in the function `fnode` runs before every
    use of the name: the uses all stand after it, in its block or inside that."""
    first = min((n for n, _a in sites), key=lambda n: (n.lineno, n.col_offset))

    def find(stmts):
        for i, st in enumerate(stmts):
            if st is first:
                return stmts[i + 1:]
            for field in ("body", "orelse", "finalbody"):
                got = find(getattr(st, field, None) or [])
                if got is not None:
                    return got
            for h in getattr(st, "handlers", None) or []:
                got = find(h.body)
                if got is not None:
                    return got
        return None

    if isinstance(fnode, ast.Lambda):
        return False
    rest = find(fnode.body)
    if rest is None:
        return False
    inside = set()
    for st in rest:
        for n in ast.walk(st):
            if isinstance(n, ast.Name) and n.id == name:
                inside.add(id(n))
    for n in ast.walk(fnode):
        if isinstance(n, ast.Name) and n.id == name and id(n) not in inside:
            return False
    return True


# ------------------------------------------------------------------ the program

class Func:
    """One function, method, nested function or lambda of the source."""

    def __init__(self, prog, mod, node, parent, cls, qualname):
        self.prog, self.mod, self.node = prog, mod, node
        self.parent, self.cls, self.qualname = parent, cls, qualname
        self.is_lambda = isinstance(node, ast.Lambda)
        self.name = "<lambda>" if self.is_lambda else node.name
        a = node.args
        self.pos = [p.arg for p in a.posonlyargs + a.args]
        self.defaults = list(a.defaults)
        self.vararg = a.vararg.arg if a.vararg else None
        self.kwonly = [p.arg for p in a.kwonlyargs]
        self.kw_defaults = list(a.kw_defaults)
        self.kwarg = a.kwarg.arg if a.kwarg else None
        self.nested = []
        self.rescope()
        self.deco = "plain"
        self.cache_size = None      # for deco "cache": the bound, or -1
        self.static_ok = True       # the name stands for this function and no wrapper
        self.refused = None
        self.export = -1
        self.state_defaults = -1    # index of its first default in the state table
        self.generated = None       # a C++ body written by the translator itself
        self.opt0 = False
        prog.nfunc += 1
        self.cname = "f%d_%s" % (prog.nfunc, c_ident(qualname.replace("<", "")
                                                      .replace(">", ""))[-60:])
        self.fi = "fi_" + self.cname[1:]

    def rescope(self):
        self.scope = s = scope_of(self.node)
        # A name that only imports bind here, the first of them ahead of every use,
        # stands for what it imports and is no variable (expr.py imports cfg's
        # helpers inside the functions that use them).
        self.local_imports = {}
        for name, sites in s.imports.items():
            if name in s.plain or name in s.globals or name in s.nonlocals:
                continue
            what = self.prog.import_what(self.mod, sites)
            if what is not None and _import_leads(self.node, name, sites):
                self.local_imports[name] = what
                s.bound.discard(name)

    @property
    def closure(self):
        return bool(self.scope.free)

    @property
    def line(self):
        # As a code object counts it: from the first decorator.
        decos = getattr(self.node, "decorator_list", None) or ()
        return min([self.node.lineno] + [d.lineno for d in decos])

    def nparams(self):
        return (len(self.pos) + (1 if self.vararg else 0) + len(self.kwonly)
                + (1 if self.kwarg else 0))


class Field:
    def __init__(self, name):
        self.name = name
        self.default = None         # "value", "factory" or None
        self.factory_node = None
        self.init = self.compare = self.repr = True
        self.state = -1


class Cls:
    """A class of the source and the layout of its instances."""

    def __init__(self, mod, node):
        self.mod, self.node, self.name = mod, node, node.name
        self.base = None            # a Cls
        self.builtin = None         # "dict", "list", "str", "int", "tuple", "exc"
        self.exc_base = None        # the builtin exception's name
        self.kind = "K_INST"
        self.dataclass = None       # the decorator's keywords, when there is one
        self.namedtuple = False
        self.fields = []            # own dataclass or NamedTuple fields
        self.pseudo = False         # a ClassVar among its annotations
        self.slots_decl = None
        self.own_slots = []
        self.methods = {}           # name -> Func, the plain methods
        self.statics = {}
        self.classmethods = {}
        self.props = {}
        self.cached = {}            # functools.cached_property: name -> Func
        self.mapping = False        # collections.abc.Mapping stands behind it
        self.values = {}            # name -> index in the state table
        self.children = []
        self.tid = self.lo = self.hi = 0
        self.ok = True
        self.why = ""
        self.layout = []            # (name, offset), the bases' first

    def mro(self):
        c = self
        while c is not None:
            yield c
            c = c.base

    def find(self, name):
        """The class of this one's line that defines method `name`, and the method."""
        for c in self.mro():
            if name in c.methods:
                return c, c.methods[name]
        return None, None

    def all_fields(self):
        out = []
        for c in reversed(list(self.mro())):
            for f in c.fields:
                for i, g in enumerate(out):
                    if g.name == f.name:
                        out[i] = f
                        break
                else:
                    out.append(f)
        return out

    def subclasses(self):
        for c in self.children:
            yield c
            yield from c.subclasses()

    def has_dunder(self, name):
        return any(name in c.methods for c in self.mro())

    def given(self):
        """Where Python finds __eq__, __hash__ and __repr__ for this class, each one
        of ("own", cls) for a method `cls` writes, ("fields", cls) for the one
        dataclasses writes from the fields of `cls`, ("mapping",) for the __eq__ of
        collections.abc.Mapping, ("none",) for a __hash__ that is None, or None
        where the builtin base or object answers. The first class of the line with
        a say has it, as in an attribute lookup; a class that writes __eq__ and no
        __hash__ has __hash__ = None, and a dataclass sets what its options say
        unless the class body wrote the method itself."""
        eq = hash_ = repr_ = None
        for k in self.mro():
            own_eq, own_hash = "__eq__" in k.methods, "__hash__" in k.methods
            dc = k.dataclass
            if eq is None:
                if own_eq:
                    eq = ("own", k)
                elif dc is not None and dc["eq"]:
                    eq = ("fields", k)
            if hash_ is None:
                if own_hash:
                    hash_ = ("own", k)
                elif dc is not None and dc["eq"]:
                    hash_ = ("fields", k) if dc["frozen"] else ("none",)
                elif own_eq:
                    hash_ = ("none",)
            if repr_ is None:
                if "__repr__" in k.methods:
                    repr_ = ("own", k)
                elif dc is not None and dc["repr"]:
                    repr_ = ("fields", k)
            if k.mapping:
                # Mapping is next in the line: its __eq__, and so no __hash__.
                eq = eq or ("mapping",)
                hash_ = hash_ or ("none",)
        return eq, hash_, repr_


class Mod:
    def __init__(self, name, path):
        self.name = name
        self.short = c_ident(name.split(".", 1)[1] if "." in name else name)
        self.path = path
        data = path.read_bytes()
        self.sha = source_digest(data)
        self.text = data.decode("utf-8")
        self.tree = ast.parse(data, str(path))
        self.binds = {}             # name -> [(kind, what, at the top level)]
        self.rebound = set()
        self.future_annotations = False
        self.gindex = {}            # name -> index in the state table


BASE_KIND = {"dict": "K_DICT", "list": "K_LIST", "str": "K_STRSUB", "int": "K_INTSUB",
             "tuple": "K_TUPLE"}
BASE_SIZE = {"K_INST": 8, "K_DICT": 56, "K_LIST": 24, "K_STRSUB": 16, "K_INTSUB": 16}
#: The slot of a class whose instances have a __dict__: what no slot is for.
EXTRA = "__jd_extra__"
#: Globals the engine is given as None whatever the program holds there: state of
#: the process that asks, in which the engine has no part. jadart.keep: the session
#: and the cache on disk. With neither, a kept function is the function (keep.kept),
#: which is what the engine's process then runs; the answers are the asker's to keep.
ASKERS = (("jadart.keep", "_live"), ("jadart.keep", "_disk"))
#: Methods that change the list, dict, set or deque they are called on.
MUTATING = frozenset("""append extend insert remove pop clear sort reverse add discard
    update setdefault popitem intersection_update difference_update
    symmetric_difference_update appendleft extendleft popleft rotate move_to_end
    subtract __setitem__ __delitem__""".split())
#: Builtins that only look at what they are given, builtins that keep nothing of it
#: but its items, and methods of another value that read an argument that way.
LOOKING = frozenset("len bool id type isinstance issubclass hash repr str".split())
READING = frozenset("""sorted tuple list set frozenset dict any all sum min max
    enumerate zip iter reversed bytes map filter""".split())
READING_METHODS = frozenset("""join startswith endswith isdisjoint issubset issuperset
    union intersection difference symmetric_difference update extend""".split())


def _touch(node, parent, builtin):
    """What the use `node` of a table does to the table (Program._touches): "" where
    it only looks, "E" where it takes items out, "X" where it hands the table itself
    on, "R" where it binds the name again, "M" where it changes the table in place.
    What is not known to be less is "X"."""
    if isinstance(parent, ast.AugAssign) and parent.target is node:
        return "M"                              # in place, for a list or a set
    if not isinstance(getattr(node, "ctx", None), ast.Load):
        return "R"                              # bound again, or deleted
    if isinstance(parent, ast.Subscript) and parent.value is node:
        return "E" if isinstance(parent.ctx, ast.Load) else "M"
    if isinstance(parent, ast.Attribute) and parent.value is node:
        if parent.attr in MUTATING or not isinstance(parent.ctx, ast.Load):
            return "M"
        return "E"
    if isinstance(parent, ast.AugAssign):
        return "E"
    if isinstance(parent, (ast.Compare, ast.UnaryOp, ast.Expr)):
        return ""
    if isinstance(parent, (ast.If, ast.While, ast.IfExp, ast.Assert)) and \
            parent.test is node:
        return ""
    if isinstance(parent, (ast.For, ast.AsyncFor, ast.comprehension)) and \
            parent.iter is node:
        return "E"
    if isinstance(parent, (ast.Starred, ast.BinOp, ast.JoinedStr, ast.FormattedValue)):
        return "E"
    if isinstance(parent, ast.Call):
        if parent.func is node:
            return ""
        if any(a is node for a in parent.args):
            fn = parent.func
            if isinstance(fn, ast.Name) and builtin(fn.id):
                if fn.id in LOOKING:
                    return ""
                if fn.id in READING:
                    return "E"
            if isinstance(fn, ast.Attribute) and fn.attr in READING_METHODS:
                return "E"
    return "X"


EXC_NAMES = ("BaseException Exception TypeError ValueError KeyError IndexError "
             "AttributeError StopIteration RuntimeError RecursionError AssertionError "
             "NotImplementedError OverflowError ZeroDivisionError LookupError "
             "ArithmeticError NameError UnboundLocalError OSError UnicodeError "
             "UnicodeDecodeError UnicodeEncodeError").split()

BUILTIN_TYPES = {"int": "rt::K_INT", "str": "rt::K_STR", "bytes": "rt::K_BYTES",
                 "tuple": "rt::K_TUPLE", "list": "rt::K_LIST", "dict": "rt::K_DICT",
                 "set": "rt::K_SET", "frozenset": "38", "float": "rt::K_FLOAT",
                 "bool": "rt::K_BOOL", "object": "39", "type": "37",
                 "bytearray": "rt::K_BYTEARRAY", "range": "rt::K_RANGE"}

# The hooks a subclass of a builtin container can define without changing what the
# container's own operations do.
NOT_OVERRIDES = {"__missing__", "__init__", "__new__", "__post_init__", "__slots__",
                 "__init_subclass__", "__class_getitem__"}

# The special methods the engine calls where Python does: of a class of the program's
# own, and of one over a builtin (there, the ones the lifter's classes are known by).
# A class that defines any other would have it left out without a word, so the engine
# does not take such a class at all, and whatever makes an object of it is Python's.
CALLED = frozenset("""__init__ __new__ __post_init__ __getitem__ __setitem__ __delitem__
    __contains__ __eq__ __ne__ __hash__ __len__ __iter__ __next__ __bool__ __repr__
    __str__ __call__ __enter__ __exit__ __getattr__ __ior__""".split())
CALLED_OVER = {
    "K_DICT": frozenset(("__init__", "__missing__", "__setitem__", "__delitem__",
                         "__getitem__", "__ior__")),
    "K_LIST": frozenset(("__init__",)),
    "K_TUPLE": frozenset(("__new__", "__init__")),
    "K_INTSUB": frozenset(("__new__", "__init__")),
    "K_STRSUB": frozenset(("__new__", "__init__")),
}
# Asked by pickle and copy alone, which are Python's, or read when the class is made.
PASSIVE = frozenset("""__getstate__ __setstate__ __getnewargs__ __getnewargs_ex__
    __reduce__ __reduce_ex__ __copy__ __deepcopy__ __slots__ __doc__ __module__
    __qualname__ __match_args__ __annotations__ __init_subclass__
    __class_getitem__""".split())


def _special(name):
    return name.startswith("__") and name.endswith("__") and len(name) > 4


def _target_names(node):
    for n in ast.walk(node):
        if isinstance(n, ast.Name) and not isinstance(n.ctx, ast.Load):
            yield n.id


class Program:
    def __init__(self, names, only=None):
        self.mods = {}
        self.overlay = {}           # what the function being written imports itself
        self.mod_values = set()     # the modules some function hands on as values
        self.overlay_mod = None
        self.nfunc = 0
        self.funcs = []             # every Func, in source order
        self.func_of = {}           # id(ast node) -> Func
        self.classes = []
        self.cls_of = {}            # id(ast node) -> Cls
        self.state = []             # the manifest's `state`
        self.gread = set()          # the rows of it some function reads as a global
        self.default_lambdas = {}   # index of a default's state row -> its lambda
        self.lambda_rows = []       # (first state row, how many, the lambda they are of)
        self.consts = []            # C++ statements that build the constants
        self.const_ix = {}
        self.attrs = {}             # attribute name -> id
        self.attr_names = [""]
        self.only = only
        self.method_names = {}      # name -> [Cls] that define it
        self.stray = {}             # attributes stored that no class lays out
        self.notes = []
        self.memos = []             # (C name, bound) of the caches
        avail = json.loads((HERE / "avail.json").read_text())
        self.avail = avail
        for n in avail["names"]:
            self.attr(n)
        self.nbuiltin_attr = len(self.attr_names)
        for name in names:
            path = ROOT.joinpath(*name.split(".")).with_suffix(".py")
            self.mods[name] = Mod(name, path)
        for m in self.mods.values():
            self._binds(m)
        for m in self.mods.values():
            self._collect(m)
        self._class_bases()
        self._slots()
        self._layout()
        self._resolve_scopes()
        self._state_tables()

    # -- names

    def attr(self, name):
        i = self.attrs.get(name)
        if i is None:
            i = self.attrs[name] = len(self.attr_names)
            self.attr_names.append(name)
        return i

    def A(self, name):
        self.attr(name)
        return "A_" + c_ident(name)

    def note(self, text):
        self.notes.append(text)

    # -- module level bindings

    def _relative(self, mod, node):
        if not node.level:
            return node.module or ""
        base = mod.name.split(".")[:-node.level]
        return ".".join(base + ([node.module] if node.module else []))

    def _binds(self, mod):
        def bind(name, kind, what, top):
            mod.binds.setdefault(name, []).append((kind, what, top))

        def walk(stmts, top):
            for s in stmts:
                if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    bind(s.name, "func", s, top)
                elif isinstance(s, ast.ClassDef):
                    bind(s.name, "class", s, top)
                elif isinstance(s, ast.Import):
                    for a in s.names:
                        if a.asname:
                            bind(a.asname, "import", ("mod", a.name), top)
                        else:
                            first = a.name.split(".")[0]
                            bind(first, "import", ("mod", first), top)
                elif isinstance(s, ast.ImportFrom):
                    src = self._relative(mod, s)
                    if src == "__future__":
                        mod.future_annotations |= any(a.name == "annotations"
                                                      for a in s.names)
                        continue
                    for a in s.names:
                        bind(a.asname or a.name, "import", ("from", src, a.name), top)
                else:
                    if isinstance(s, ast.AnnAssign) and s.value is None:
                        continue
                    for part in ast.iter_child_nodes(s):
                        if isinstance(part, ast.expr):
                            for n in _target_names(part):
                                bind(n, "value", s, top)
                    if isinstance(s, (ast.With, ast.AsyncWith)):
                        for it in s.items:
                            if it.optional_vars is not None:
                                for n in _target_names(it.optional_vars):
                                    bind(n, "value", s, False)
                    for name in ("body", "orelse", "finalbody"):
                        walk(getattr(s, name, None) or [], False)
                    for h in getattr(s, "handlers", None) or []:
                        if h.name:
                            bind(h.name, "value", h, False)
                        walk(h.body, False)

        walk(mod.tree.body, True)
        # A function that assigns a global makes it a variable for good.
        for node in ast.walk(mod.tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                declared = set()
                for n in ast.walk(node):
                    if isinstance(n, ast.Global):
                        declared.update(n.names)
                if declared:
                    for n in ast.walk(node):
                        if (isinstance(n, ast.Name) and n.id in declared
                                and not isinstance(n.ctx, ast.Load)):
                            mod.rebound.add(n.id)
                        elif (isinstance(n, (ast.FunctionDef, ast.ClassDef))
                              and n.name in declared and n is not node):
                            mod.rebound.add(n.name)

    def import_what(self, mod, sites):
        """What the import statements `sites` bind one name to, as `_binds` writes it,
        or None where they do not all bind the same."""
        got = set()
        for node, a in sites:
            if isinstance(node, ast.Import):
                got.add(("mod", a.name if a.asname else a.name.split(".")[0]))
            else:
                got.add(("from", self._relative(mod, node), a.name))
        return got.pop() if len(got) == 1 else None

    def _import_res(self, what, var):
        if what[0] == "mod":
            m2 = self.mods.get(what[1])
            return ("mod", m2) if m2 is not None else ("libmod", what[1])
        _, src, attr = what
        m2 = self.mods.get(src)
        if m2 is None:
            sub = self.mods.get(src + "." + attr)
            if sub is not None:
                return ("mod", sub)
            if src.split(".")[0] == "jadart":
                return var          # a module of the package left to Python
            return ("lib", src + "." + attr)
        r = self.gres(m2, attr)
        if r[0] in ("func", "class", "mod", "libmod", "lib"):
            return r
        if var is None and r[0] == "var" and attr not in m2.rebound:
            return r                # read where it lives, when it is used
        return var

    def gres(self, mod, name):
        """What the global `name` of `mod` is, as far as the source says for certain:
        ("func", Func), ("class", Cls), ("mod", Mod), ("libmod", name), ("lib", name),
        ("var", Mod, name) for a value only the running program knows, ("builtin",
        name)."""
        if mod is self.overlay_mod and name in self.overlay:
            r = self._import_res(self.overlay[name], None)
            if r is None:
                raise Unsupported("an import inside a function of what only the "
                                  "running program knows")
            return r
        b = mod.binds.get(name)
        if not b:
            return ("builtin", name)
        var = ("var", mod, name)
        if len(b) != 1 or name in mod.rebound:
            return var
        kind, what, top = b[0]
        if not top:
            return var
        if kind == "func":
            f = self.func_of.get(id(what))
            return ("func", f) if f is not None and f.static_ok else var
        if kind == "class":
            c = self.cls_of.get(id(what))
            return ("class", c) if c is not None and c.ok else var
        if kind == "import":
            return self._import_res(what, var)
        return var

    def alias(self, mod, name):
        """The expression a global was given, where it was given once at the top level
        by a plain assignment: `canon = _CACHE.__getitem__`."""
        if mod is self.overlay_mod and name in self.overlay:
            what = self.overlay[name]
            if what[0] == "from" and what[1] in self.mods:
                return self.alias(self.mods[what[1]], what[2])
            return None
        b = mod.binds.get(name)
        if not b or len(b) != 1 or name in mod.rebound:
            return None
        kind, what, top = b[0]
        if kind == "import" and what[0] == "from":
            m2 = self.mods.get(what[1])
            if m2 is not None:
                got = self.alias(m2, what[2])
                return got
            return None
        if kind != "value" or not top or not isinstance(what, ast.Assign):
            return None
        if len(what.targets) != 1 or not isinstance(what.targets[0], ast.Name):
            return None
        return (mod, what.value)

    # -- functions and classes

    def _deco(self, mod, f, decorators, in_class):
        for d in decorators:
            name = self._dotted(mod, d.func if isinstance(d, ast.Call) else d)
            if name in ("staticmethod", "classmethod", "property") and in_class:
                if f.deco != "plain":
                    f.deco, f.static_ok = "unknown", False
                else:
                    f.deco = name if name != "staticmethod" else "static"
            elif name == "functools.cached_property" and in_class and \
                    f.deco == "plain" and not isinstance(d, ast.Call):
                f.deco = "cachedprop"
            elif name == "contextlib.contextmanager" and not in_class and \
                    f.deco == "plain" and not isinstance(d, ast.Call):
                f.deco = "ctxmgr"
            elif name in ("functools.cache", "functools.lru_cache"):
                size = -1 if name == "functools.cache" else 128
                if isinstance(d, ast.Call):
                    args = list(d.args) + [k.value for k in d.keywords
                                           if k.arg == "maxsize"]
                    if any(k.arg not in ("maxsize",) for k in d.keywords):
                        f.deco, f.static_ok = "unknown", False
                        continue
                    if args:
                        v = self.const_int(mod, args[0])
                        if v == "?":
                            f.deco, f.static_ok = "unknown", False
                            continue
                        size = -1 if v is None else v
                if f.deco != "plain" or in_class:
                    f.deco, f.static_ok = "unknown", False
                else:
                    f.deco, f.cache_size = "cache", size
            else:
                f.deco, f.static_ok = "unknown", False

    def const_int(self, mod, node, depth=0):
        """The int (or None) the expression is at the top level of `mod`, "?" where
        the source does not say."""
        if isinstance(node, ast.Constant):
            v = node.value
            return v if v is None or type(v) is int else "?"
        if isinstance(node, ast.Name) and depth < 8:
            b = mod.binds.get(node.id)
            if b and len(b) == 1 and node.id not in mod.rebound and b[0][2] and \
                    b[0][0] == "value" and isinstance(b[0][1], ast.Assign) and \
                    len(b[0][1].targets) == 1 and \
                    isinstance(b[0][1].targets[0], ast.Name):
                return self.const_int(mod, b[0][1].value, depth + 1)
            return "?"
        if isinstance(node, ast.BinOp) and depth < 8:
            a = self.const_int(mod, node.left, depth + 1)
            b = self.const_int(mod, node.right, depth + 1)
            if type(a) is int and type(b) is int:
                if isinstance(node.op, ast.LShift) and 0 <= b < 64:
                    return a << b
                if isinstance(node.op, ast.Mult):
                    return a * b
                if isinstance(node.op, ast.Add):
                    return a + b
                if isinstance(node.op, ast.Sub):
                    return a - b
        return "?"

    def _dotted(self, mod, node):
        """`functools.cache` for the expression that names it, however imported."""
        if isinstance(node, ast.Name):
            r = self.gres_raw(mod, node.id)
            if r[0] == "lib":
                return r[1]
            if r[0] == "builtin":
                return r[1]
            return None
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            r = self.gres_raw(mod, node.value.id)
            if r[0] == "libmod":
                return r[1] + "." + node.attr
        return None

    def gres_raw(self, mod, name):
        """gres before the functions are known: imports and builtins only."""
        b = mod.binds.get(name)
        if not b:
            return ("builtin", name)
        if len(b) == 1 and b[0][0] == "import" and b[0][2]:
            what = b[0][1]
            if what[0] == "mod":
                return ("libmod", what[1]) if what[1] not in self.mods else ("mod",)
            if what[1] not in self.mods and what[1].split(".")[0] != "jadart":
                return ("lib", what[1] + "." + what[2])
        return ("other",)

    def _add_func(self, mod, node, parent, cls, qualname):
        f = Func(self, mod, node, parent, cls, qualname)
        self.funcs.append(f)
        self.func_of[id(node)] = f
        for child, seen in f.scope.children:
            name = "<lambda>" if isinstance(child, ast.Lambda) else child.name
            g = self._add_func(mod, child, f, None, qualname + ".<locals>." + name)
            g.comp_seen = seen
            if not isinstance(child, ast.Lambda) and child.decorator_list:
                g.deco, g.static_ok = "unknown", False
            f.nested.append(g)
        return f

    def _collect(self, mod):
        def lambdas(node, qual):
            """The lambdas of an expression at module or class level."""
            stack = [node]
            while stack:
                n = stack.pop()
                if isinstance(n, ast.Lambda):
                    self._add_func(mod, n, None, None, qual + "<lambda>")
                    continue
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    continue
                stack.extend(reversed(list(ast.iter_child_nodes(n))))

        def walk(stmts, top):
            for s in stmts:
                if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    f = self._add_func(mod, s, None, None, s.name)
                    self._deco(mod, f, s.decorator_list, False)
                    if isinstance(s, ast.AsyncFunctionDef):
                        f.refused = "an async function"
                    for d in s.args.defaults + [k for k in s.args.kw_defaults if k]:
                        lambdas(d, "")
                elif isinstance(s, ast.ClassDef):
                    self._class(mod, s, top)
                else:
                    lambdas(s, "")
                    for name in ("body", "orelse", "finalbody"):
                        walk(getattr(s, name, None) or [], False)
                    for h in getattr(s, "handlers", None) or []:
                        walk(h.body, False)

        walk(mod.tree.body, True)
        self._class_stores(mod)

    def _class_stores(self, mod):
        """`Cls.name = Cls.other`, a statement of the module itself, gives the method
        `other` one more name. Any other store to an attribute of a class of the
        module, at its level, makes of the class something its body does not say: it
        is left to Python. So is one that stands under a condition (in an if, a
        loop, a try, a with, a match): whether it runs is not the source's to say."""
        own = {c.name: c for c in self.classes if c.mod is mod}
        stack = [(s, True) for s in mod.tree.body]
        while stack:
            s, certain = stack.pop()
            if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            for part in ("body", "orelse", "finalbody"):
                stack.extend((x, False) for x in getattr(s, part, None) or [])
            for h in (getattr(s, "handlers", None) or []) + \
                    (getattr(s, "cases", None) or []):
                stack.extend((x, False) for x in h.body)
            if isinstance(s, (ast.Assign, ast.Delete)):
                targets = s.targets
            elif isinstance(s, (ast.AugAssign, ast.AnnAssign)):
                targets = [s.target]
            else:
                continue
            for a in [n for t in targets for n in ast.walk(t)]:
                if not (isinstance(a, ast.Attribute) and isinstance(a.value, ast.Name)
                        and a.value.id in own):
                    continue
                c = own[a.value.id]
                v = s.value if isinstance(s, ast.Assign) and targets == [a] else None
                src = None
                if isinstance(v, ast.Attribute) and isinstance(v.value, ast.Name) \
                        and v.value.id in own:
                    src = own[v.value.id].methods.get(v.attr)
                had = (c.methods, c.statics, c.classmethods, c.props, c.cached, c.values)
                if src is None or not certain or any(a.attr in d for d in had):
                    c.ok, c.why = False, "an attribute stored on it outside its body"
                else:
                    c.methods[a.attr] = src

    def _class(self, mod, node, top):
        c = Cls(mod, node)
        self.cls_of[id(node)] = c
        self.classes.append(c)
        if not top:
            c.ok, c.why = False, "not at the top level of its module"
        for d in node.decorator_list:
            name = self._dotted(mod, d.func if isinstance(d, ast.Call) else d)
            if name == "dataclasses.dataclass":
                c.dataclass = {"frozen": False, "eq": True, "order": False,
                               "init": True, "repr": True, "unsafe_hash": False,
                               "slots": False}
                if isinstance(d, ast.Call):
                    for k in d.keywords:
                        if k.arg in c.dataclass and isinstance(k.value, ast.Constant):
                            c.dataclass[k.arg] = bool(k.value.value)
                        else:
                            c.ok, c.why = False, "a dataclass option not understood"
                if c.dataclass["order"] or c.dataclass["unsafe_hash"]:
                    c.ok, c.why = False, "an ordered or unsafe_hash dataclass"
            else:
                c.ok, c.why = False, "a class decorator"
        if node.keywords:
            c.ok, c.why = False, "class keywords"
        for s in node.body:
            if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)):
                f = self._add_func(mod, s, None, c, c.name + "." + s.name)
                self._deco(mod, f, s.decorator_list, True)
                if f.deco == "plain":
                    c.methods[s.name] = f
                elif f.deco == "static":
                    c.statics[s.name] = f
                elif f.deco == "classmethod":
                    c.classmethods[s.name] = f
                elif f.deco == "property":
                    c.props[s.name] = f
                elif f.deco == "cachedprop":
                    c.cached[s.name] = f
                    c.own_slots.append(s.name)
                else:
                    c.values[s.name] = -1       # whatever the decorator made of it
            elif isinstance(s, ast.AnnAssign) and isinstance(s.target, ast.Name):
                self._field(mod, c, s)
            elif isinstance(s, ast.Assign):
                for t in s.targets:
                    for n in _target_names(t):
                        if n == "__slots__":
                            c.slots_decl = self._slot_names(s.value)
                            if c.slots_decl is None:
                                c.ok, c.why = False, "__slots__ not a plain list"
                        else:
                            c.values[n] = -1
                for n in ast.walk(s.value):
                    if isinstance(n, ast.Lambda):
                        self._add_func(mod, n, None, None, c.name + ".<lambda>")
            elif isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant):
                pass
            elif isinstance(s, ast.Pass):
                pass
            else:
                c.ok, c.why = False, "a statement in the class body"
        if "__setattr__" in c.methods or "__getattribute__" in c.methods:
            c.ok, c.why = False, "its own __setattr__ or __getattribute__"
        if "__del__" in c.methods:
            c.ok, c.why = False, "__del__"

    def _mapping_mixin(self, c):
        """The methods collections.abc.Mapping gives a class that has __getitem__,
        __iter__ and __len__, as _collections_abc.py writes them. The views and the
        comparison are left out: a call of one gives the function up."""
        tree = ast.parse(MAPPING_MIXIN)
        for s in tree.body:
            if s.name in c.methods:
                continue
            ast.increment_lineno(s, c.node.lineno)
            f = self._add_func(c.mod, s, None, c, c.name + "." + s.name)
            f.mixin = True
            c.methods[s.name] = f

    @staticmethod
    def _slot_names(node):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return [node.value]
        if isinstance(node, (ast.Tuple, ast.List)):
            out = []
            for e in node.elts:
                if not (isinstance(e, ast.Constant) and isinstance(e.value, str)):
                    return None
                out.append(e.value)
            return out
        return None

    def _field(self, mod, c, s):
        ann = s.annotation
        text = ast.unparse(ann) if not isinstance(ann, ast.Constant) else str(ann.value)
        if "InitVar" in text:
            c.ok, c.why = False, "a field that is an InitVar"
        if "ClassVar" in text:
            # Not a field, though dataclasses lists it in __dataclass_fields__.
            c.pseudo = True
            if s.value is not None:
                c.values[s.target.id] = -1
            return
        f = Field(s.target.id)
        v = s.value
        if v is not None:
            f.default = "value"
            if isinstance(v, ast.Call) and self._dotted(mod, v.func) == \
                    "dataclasses.field":
                f.default = None
                for k in v.keywords:
                    if k.arg == "default":
                        f.default = "value"
                    elif k.arg == "default_factory":
                        f.default = "factory"
                        f.factory_node = k.value
                    elif k.arg in ("init", "compare", "repr") and \
                            isinstance(k.value, ast.Constant):
                        setattr(f, k.arg, bool(k.value.value))
                    elif k.arg == "hash" and isinstance(k.value, ast.Constant) \
                            and k.value.value is None:
                        pass
                    else:
                        c.ok, c.why = False, "a field option not understood"
                for n in ast.walk(v):
                    if isinstance(n, ast.Lambda):
                        self._add_func(mod, n, None, None, c.name + ".<lambda>")
        c.fields.append(f)

    def _class_bases(self):
        for c in self.classes:
            bases = c.node.bases
            if len(bases) > 1:
                c.ok, c.why = False, "several bases"
                continue
            if not bases:
                continue
            b = bases[0]
            if isinstance(b, ast.Name):
                r = self.gres(c.mod, b.id)
            else:
                r = ("other",)
                name = self._dotted(c.mod, b)
                if name:
                    r = ("lib", name)
            if r[0] == "class":
                c.base = r[1]
                r[1].children.append(c)
            elif r[0] == "builtin" and r[1] in BASE_KIND:
                c.builtin = r[1]
            elif r[0] == "builtin" and r[1] in EXC_NAMES:
                c.builtin, c.exc_base = "exc", r[1]
            elif r[0] == "builtin" and r[1] == "object":
                pass
            elif r[0] == "lib" and r[1] == "typing.NamedTuple":
                c.namedtuple, c.builtin = True, "tuple"
            elif r[0] == "lib" and r[1] == "collections.abc.Mapping":
                c.mapping = True
                self._mapping_mixin(c)
            else:
                c.ok, c.why = False, "a base the engine does not have"
        # A class is no better than its base.
        changed = True
        while changed:
            changed = False
            for c in self.classes:
                if c.ok and c.base is not None and not c.base.ok:
                    c.ok, c.why, changed = False, "its base is not taken", True
        for c in self.classes:
            root = list(c.mro())[-1]
            if root.builtin == "exc":
                c.kind = "K_INST"
            elif root.builtin:
                c.kind = BASE_KIND[root.builtin]
            if c.base is not None and c.base.namedtuple:
                c.ok, c.why = False, "a subclass of a NamedTuple"
            if c.dataclass is not None and c.kind != "K_INST":
                c.ok, c.why = False, "a dataclass over a builtin"
            if not c.namedtuple and c.dataclass is None:
                # The annotations of a plain class are not fields.
                for f in c.fields:
                    if f.default is not None:
                        c.values[f.name] = -1
                c.fields = []
            if c.kind == "K_TUPLE" and not c.namedtuple and c.slots_decl:
                c.ok, c.why = False, "a tuple subclass with attributes"
            why = self._uncalled_hook(c)
            if c.ok and why:
                c.ok, c.why = False, why
            eq, hash_, _repr = c.given()
            if hash_ is not None and hash_[0] == "fields" and eq != hash_:
                # dataclasses hashes the fields all the same.
                c.ok, c.why = False, "a frozen dataclass with an __eq__ of its own"
            for name in list(c.methods):
                self.method_names.setdefault(name, []).append(c)
        changed = True
        while changed:
            changed = False
            for c in self.classes:
                if c.ok and c.base is not None and not c.base.ok:
                    c.ok, c.why, changed = False, "its base is not taken", True
        for c in self.classes:
            if not c.ok:
                self.note("class %s.%s is left to Python: %s"
                          % (c.mod.name, c.name, c.why))
                for group in (c.methods, c.statics, c.classmethods, c.props):
                    for f in group.values():
                        f.static_ok = False

    def _uncalled_hook(self, c):
        """Why the engine would not call a special method of `c` as Python does, or
        None: one it does not know, or one that is no plain method (an alias, a
        property, a decorated function), which the engine's tables of methods do not
        hold."""
        allowed = CALLED if c.kind == "K_INST" else CALLED_OVER.get(c.kind, frozenset())
        for n in sorted(c.methods):
            if _special(n) and n not in allowed and n not in PASSIVE:
                return "a special method the engine does not call: " + n
        for group in (c.statics, c.classmethods, c.props, c.cached, c.values):
            for n in sorted(group):
                if _special(n) and n not in PASSIVE:
                    return "a special method that is no plain function: " + n
        return None

    def root_of(self, c):
        return list(c.mro())[-1]

    def is_exc(self, c):
        return self.root_of(c).builtin == "exc"

    # -- which attributes each class holds

    def _slots(self):
        """Every attribute an instance can hold is one the source assigns somewhere:
        through `self` in a method, or by name on a value of unknown class."""
        setattr_names = set()
        for mod in self.mods.values():
            for name in mod.binds:
                got = self.alias(mod, name)
                if got is not None and self._is_object_setattr(got[0], got[1]):
                    setattr_names.add((mod.name, name))
        self.setattr_aliases = setattr_names
        loose = {}
        for f in self.funcs:
            c = f.cls
            body = [f.node.body] if f.is_lambda else f.node.body
            made = set()        # in __new__: the names given the new instance
            if c is not None and f.name == "__new__":
                for st in body:
                    for n in ast.walk(st):
                        if isinstance(n, ast.Assign) and len(n.targets) == 1 and \
                                isinstance(n.targets[0], ast.Name) and \
                                isinstance(n.value, ast.Call) and \
                                isinstance(n.value.func, ast.Attribute) and \
                                n.value.func.attr == "__new__":
                            made.add(n.targets[0].id)
            for st in body:
                for n in ast.walk(st):
                    target = None
                    if isinstance(n, ast.Attribute) and not isinstance(n.ctx, ast.Load):
                        target = (n.value, n.attr)
                    elif isinstance(n, ast.Call) and len(n.args) == 3 and \
                            isinstance(n.args[1], ast.Constant) and \
                            isinstance(n.args[1].value, str) and \
                            self._is_setattr_call(f.mod, n.func):
                        target = (n.args[0], n.args[1].value)
                    if target is None:
                        continue
                    obj, attr = target
                    owner = None
                    if isinstance(obj, ast.Name) and obj.id in made:
                        owner = c
                    g = f
                    while g is not None and owner is None:
                        if (g.cls is not None and g.pos and isinstance(obj, ast.Name)
                                and obj.id == g.pos[0] and g.deco in ("plain", "property")
                                and (g is f or obj.id not in f.scope.bound)):
                            owner = g.cls
                        g = g.parent
                    if owner is not None and not (
                            owner.namedtuple or
                            (owner.base is not None and owner.base.namedtuple)):
                        if attr not in owner.own_slots:
                            owner.own_slots.append(attr)
                    else:
                        loose.setdefault(attr, (f.mod.name, n.lineno))
        for c in self.classes:
            declared = list(c.slots_decl or [])
            if c.dataclass is not None:
                declared = [f.name for f in c.fields] + declared
            c.own_slots = declared + [s for s in c.own_slots if s not in declared]
            if self.is_exc(c) and "args" in c.own_slots:
                c.own_slots.remove("args")
        known = set()
        for c in self.classes:
            known.update(c.own_slots)
            known.update(f.name for f in c.fields)
        for attr, where in sorted(loose.items()):
            if attr not in known:
                self.stray[attr] = where

    def _is_object_setattr(self, mod, node):
        return (isinstance(node, ast.Attribute) and node.attr == "__setattr__"
                and isinstance(node.value, ast.Name) and node.value.id == "object"
                and "object" not in mod.binds)

    def _is_setattr_call(self, mod, func):
        if isinstance(func, ast.Name):
            if func.id == "setattr" and "setattr" not in mod.binds:
                return True
            got = self.alias(mod, func.id)
            return got is not None and self._is_object_setattr(got[0], got[1])
        return self._is_object_setattr(mod, func)

    def _layout(self):
        roots = [c for c in self.classes if c.base is None]
        tid = 72                    # rt.h: TID_USER
        order = []

        def number(c):
            nonlocal tid
            c.tid = c.lo = tid
            tid += 1
            order.append(c)
            for k in c.children:
                number(k)
            c.hi = tid - 1

        for c in roots:
            number(c)
        if tid > 512:
            raise SystemExit("too many classes for the runtime's tables")
        self.classes = order
        for c in order:
            if c.kind == "K_TUPLE" and (c.namedtuple or
                                        (c.base is not None and c.base.namedtuple)):
                c.layout = [(f.name, 8 + 8 * i) for i, f in enumerate(c.all_fields())]
                continue
            if c.kind == "K_TUPLE":
                # A tuple with attributes: they stand ahead of the object, so that the
                # items keep their place whatever their number.
                names = []
                for k in reversed(list(c.mro())):
                    for s in k.own_slots:
                        if s not in names:
                            names.append(s)
                c.layout = [(n, -8 * (i + 1)) for i, n in enumerate(names)]
                continue
            names = []
            for k in reversed(list(c.mro())):
                for s in k.own_slots:
                    if s not in names:
                        names.append(s)
            off = BASE_SIZE[c.kind]
            if self.is_exc(c):
                names = ["args"] + names
            c.layout = [(n, off + 8 * i) for i, n in enumerate(names)]
            # An attribute an instance holds hides the plain method of that name, as
            # its __dict__ does in Python: the runtime looks at the instance first
            # (getattr_opt, callmkw) and no call of that name is bound ahead
            # (method_target, name_clash). A special method is looked up on the class
            # alone, and a wrapped one may be anything.
            for n in names:
                m = c.find(n)[1]
                if m is not None and (m.deco != "plain" or n.startswith("__")):
                    c.ok, c.why = False, "an attribute that hides a method: " + n
            # Where instances have a __dict__ in Python, what is stored on one from
            # outside its class goes to a dict of its own, in a slot no source name
            # can reach.
            if c.kind in BASE_SIZE and all(k.slots_decl is None for k in c.mro()):
                c.layout.append((EXTRA, off + 8 * len(names)))

    def size_of(self, c):
        if c.kind == "K_TUPLE":
            return 0 if c.namedtuple else 8 * len(c.layout)     # what stands ahead
        return BASE_SIZE[c.kind] + 8 * len(c.layout)

    def offset(self, c, name):
        for n, off in c.layout:
            if n == name:
                return off
        return 0

    # -- closures

    def _resolve_scopes(self):
        def resolve(f, around):
            """`around`: the bound sets of the functions `f` is nested in, nearest
            last."""
            s = f.scope
            free = []
            wanted = set(s.uses) | set(s.nonlocals)
            for g in f.nested:
                resolve(g, around + [s.bound])
                for n in g.scope.free:
                    wanted.add(n)
                    if n in s.bound:
                        s.cells.add(n)
                if getattr(g, "comp_seen", None) and \
                        (set(g.scope.uses) - g.scope.bound) & g.comp_seen:
                    s.comp_captured = True
            for n in sorted(wanted):
                if n in s.bound or n in s.globals:
                    continue
                if any(n in b for b in around):
                    free.append(n)
            s.free = free

        for f in self.funcs:
            if f.parent is None:
                resolve(f, [])

    # -- the state read off the running Python

    def _state_tables(self):
        # A module's global gets its place when the first function reads it (gslot).
        for c in self.classes:
            if c.dataclass is None and not c.namedtuple:
                # Annotations with a value in a plain class: class attributes.
                for f in c.fields:
                    if f.default is not None:
                        c.values[f.name] = -1
                c.fields = []
            for f in c.fields:
                if f.default is not None:
                    f.state = len(self.state)
                    kind = "n" if c.namedtuple else "f"
                    self.state.append([kind, c.mod.name, c.name, f.name, f.default])
                    if kind == "f" and f.default == "value":
                        # A dataclass keeps such a default on the class, where an
                        # instance that never stored the field reads it.
                        c.values[f.name] = f.state
            for name in sorted(c.values):
                if c.values[name] < 0:
                    c.values[name] = len(self.state)
                    self.state.append(["c", c.mod.name, c.name, name])
        for f in self.funcs:
            if f.parent is not None or f.closure:
                continue
            n = len(f.defaults) + len(f.kwonly)
            if not n:
                continue
            f.state_defaults = len(self.state)
            if f.is_lambda:
                self.lambda_rows.append((len(self.state), n, f))
            for i in range(len(f.defaults)):
                if getattr(f, "mixin", False):
                    # Written here from the standard library's text: its defaults
                    # are the ones of the function it was copied from.
                    self.state.append(["d", "_collections_abc", "Mapping." + f.name,
                                       i, -1])
                    continue
                self._lambda_default(f.defaults[i])
                self.state.append(["d", f.mod.name, f.qualname, i, f.line])
            for name, d in zip(f.kwonly, f.kw_defaults):
                self._lambda_default(d)
                self.state.append(["k", f.mod.name, f.qualname, name, f.line,
                                   d is not None])

    def _lambda_default(self, node):
        """A default that is a lambda written in the header is that lambda, whatever
        else shares its line: the state row that comes next says which."""
        g = self.func_of.get(id(node)) if isinstance(node, ast.Lambda) else None
        if g is not None:
            self.default_lambdas[len(self.state)] = g

    def gslot(self, mod, name):
        """The state slot of the global `name` of `mod`."""
        i = mod.gindex.get(name)
        if i is None:
            if name not in mod.binds and name not in mod.rebound:
                raise Unsupported("the global %s of %s has no place" % (name, mod.name))
            i = mod.gindex[name] = len(self.state)
            self.state.append(["g", mod.name, name])
        return i

    # -- constants

    def const(self, value):
        """The C++ expression of a constant of the source."""
        if value is None:
            return "vNone"
        if value is True:
            return "vTrue"
        if value is False:
            return "vFalse"
        if value is Ellipsis:
            return "vEllipsis"
        if isinstance(value, int) and -(1 << 61) <= value < (1 << 61):
            if value > -(1 << 61):
                return "I_(%d)" % value
            return "I_(%dLL - 1)" % (value + 1)
        key = self._const_key(value)
        i = self.const_ix.get(key)
        if i is not None:
            return "K_[%d]" % i
        if isinstance(value, int):
            if value < 0:
                init = 'rt::neg(rt::big_from_str("%d", 10))' % -value
            else:
                init = 'rt::big_from_str("%d", 10)' % value
        elif isinstance(value, str):
            data = value.encode("utf-8", "surrogatepass")
            init = "rt::intern_c(%s, %d)" % (c_string(data), len(data))
        elif isinstance(value, bytes):
            init = "rt::bytes_new((const uint8_t*)%s, %d)" % (c_string(value), len(value))
        elif isinstance(value, float):
            if value != value:
                init = "rt::float_new(__builtin_nan(\"\"))"
            elif value in (float("inf"), float("-inf")):
                init = "rt::float_new(%s__builtin_inf())" % ("-" if value < 0 else "")
            else:
                init = "rt::float_new(%s)" % value.hex()
        elif isinstance(value, tuple):
            parts = [self.const(v) for v in value]
            if not parts:
                init = "rt::g_empty_tuple"
            else:
                init = "rt::tuple_of(ARR(%s), %d)" % (", ".join(parts),
                                                                 len(parts))
        elif isinstance(value, frozenset):
            parts = [self.const(v) for v in sorted(value, key=repr)]
            init = "rt::set_from(rt::tuple_of(ARR(%s), %d), true)" % (
                ", ".join(parts), len(parts))
        else:
            raise Unsupported("a constant of type %s" % type(value).__name__)
        i = self.const_ix[key] = len(self.consts)
        self.consts.append(init)
        return "K_[%d]" % i

    def _const_key(self, value):
        if isinstance(value, tuple):
            return ("tuple",) + tuple(self._const_key(v) for v in value)
        if isinstance(value, frozenset):
            return ("frozenset", tuple(sorted(repr(self._const_key(v))
                                             for v in value)))
        if isinstance(value, float):
            return ("float", value.hex())
        return (type(value).__name__, value)

    # -- functions the translator writes itself

    def name_clash(self, name, c):
        """Whether `.name` on some value could be something else than the method
        `name` of class `c`: an attribute, a property, a class value of any class."""
        if name in self.stray:
            return True
        for k in self.classes:
            if any(name == s for s, _ in k.layout) and k.kind != "K_TUPLE":
                return True
            if name in k.values or name in k.props or name in k.statics or \
                    name in k.classmethods:
                return True
            if k.kind == "K_TUPLE" and any(name == s for s, _ in k.layout):
                return True
        return False

    def init_of(self, c):
        """The __init__ a call of class `c` runs: written in the source, or the one a
        dataclass gets."""
        for k in c.mro():
            if "__init__" in k.methods:
                return k.methods["__init__"]
            if k.dataclass is not None and k.dataclass["init"]:
                return self.dataclass_init(k)
        return None

    def dataclass_init(self, c):
        got = getattr(c, "_init", None)
        if got is not None:
            return got
        g = GenFunc(self, c, "__init__")
        fields = c.all_fields()
        g.pos = ["self"] + [f.name for f in fields if f.init]
        body = ["    rt::Frame fr0_;",
                "    if (!rt::isa(v_self, %d, %d)) rt::refuse(\"__init__ on a value "
                "of another class\");" % (c.lo, c.hi)]
        seen_default = False
        for f in fields:
            v = "v_" + c_ident(f.name)
            if f.init:
                if f.default is None:
                    if seen_default:
                        raise Unsupported("a field without a default after one with")
                    g.gen_defaults_all.append(None)
                elif f.default == "value":
                    seen_default = True
                    g.gen_defaults_all.append("DF(G_[%d])" % f.state)
                else:
                    seen_default = True
                    g.gen_defaults_all.append("0")
                    body.append("    if (!%s) %s = %s;" % (v, v, self._factory(f)))
            else:
                if f.default == "value":
                    body.append("    Val %s = DF(G_[%d]);" % (v, f.state))
                elif f.default == "factory":
                    body.append("    Val %s = %s;" % (v, self._factory(f)))
                else:
                    continue
            body.append("    rt::slot_set(v_self, %d, %s);" % (self.offset(c, f.name), v))
        if any("__post_init__" in k.methods
               for k in list(c.mro()) + list(c.subclasses())):
            body.append("    rt::callm0(v_self, %s);" % self.A("__post_init__"))
        body.append("    return vNone;")
        g.finish(body)
        c._init = g
        return g

    def _factory(self, f):
        n = f.factory_node
        if isinstance(n, ast.Name) and n.id in ("list", "dict", "set"):
            return {"list": "rt::list_new(0)", "dict": "rt::dict_new()",
                    "set": "rt::set_new(false)"}[n.id]
        return "rt::call0(DF(G_[%d]))" % f.state

    def namedtuple_new(self, c):
        got = getattr(c, "_init", None)
        if got is not None:
            return got
        g = GenFunc(self, c, "__new__")
        fields = c.all_fields()
        g.pos = ["cls"] + [f.name for f in fields]
        for f in fields:
            g.gen_defaults_all.append(None if f.default is None
                                      else "DF(G_[%d])" % f.state)
        items = ", ".join("v_" + c_ident(f.name) for f in fields)
        g.finish(["    return NT_(ARR(%s), %d, %d);" % (items, len(fields), c.tid)])
        c._init = g
        return g

    def memo_wrapper(self, f, n):
        """The name of the cached form of `f` for a call with `n` positional
        arguments."""
        if not hasattr(f, "memo_ix"):
            f.memo_ix = len(self.memos)
            f.memo_shapes = set()
            self.memos.append(f)
        if n > len(f.pos) or n < len(f.pos) - len(f.defaults) or f.vararg or \
                f.kwonly or f.kwarg:
            raise Unsupported("a cached function called in a form not taken")
        f.memo_shapes.add(n)
        return "mw%d_%s" % (n, f.cname)

    def genexp_closure(self, f, node):
        """Make the generator expression `node` of `f` a nested generator function,
        which is what it is where it is kept as a value."""
        for n in ast.walk(node):
            if isinstance(n, ast.NamedExpr):
                raise Unsupported("a := inside a generator expression kept as a value")
        fn = genexp_function(node)
        node._jd_gen = fn
        f.rescope()
        for child, seen in f.scope.children:
            if id(child) not in self.func_of:
                g = self._add_func(f.mod, child, f, None,
                                   f.qualname + ".<locals>.<genexpr>")
                g.comp_seen = seen
                f.nested.append(g)
        self._resolve_scopes()

    # -- output

    def write(self, outdir, only=None):
        from .codegen import FuncGen

        bodies = []
        refused = {}
        for f in self.funcs:
            reason = None
            if only is not None and not only(f):
                reason = "left out of this build"
            else:
                for _again in range(64):
                    try:
                        bodies.append(FuncGen(self, f).function())
                    except NeedClosure as e:
                        try:
                            self.genexp_closure(f, e.node)
                        except Unsupported as e2:
                            reason = str(e2)
                            break
                        continue
                    except Unsupported as e:
                        reason = str(e)
                    except RecursionError:
                        reason = "an expression nested too deep for the translator"
                    break
                else:
                    reason = "too many generator expressions kept as values"
            if reason is not None:
                refused[f.mod.name + ":" + f.qualname] = reason
                f.refused = reason
                params = ["Val"] * f.nparams()
                if f.closure:
                    params.insert(0, "Val")
                msg = "%s.%s: %s" % (f.mod.name, f.qualname, reason)
                bodies.append("static Val %s(%s) {\n    rt::refuse(%s);\n}" % (
                    f.cname, ", ".join(params), c_string(msg.encode())))
        for c in self.classes:
            # What a class makes of its fields, whether or not a call was seen.
            if not c.ok:
                continue
            if c.namedtuple:
                self.namedtuple_new(c)
            elif c.dataclass is not None and c.dataclass["init"] and \
                    "__init__" not in c.methods:
                self.dataclass_init(c)
        gens = [g for g in GenFunc.made(self)]
        # What a module handed on as a value can be asked for: its functions, classes
        # and values whose names the program reads as attributes anywhere.
        self.overlay = {}
        mod_tables = []
        for m in sorted(self.mod_values, key=lambda m: m.name):
            ents = []
            # In the order of the names' numbers: the runtime finds one by halving.
            for name in sorted((n for n in m.binds if n in self.attrs), key=self.attr):
                r = self.gres(m, name)
                if r[0] == "func" and r[1].parent is None and not r[1].closure:
                    ents.append("{%s, rt::ME_FUNC, &%s}" % (self.A(name), r[1].fi))
                elif r[0] == "class":
                    ents.append("{%s, rt::ME_CLASS, (void*)(intptr_t)%d}" % (
                        self.A(name), r[1].tid))
                elif r[0] == "var":
                    slot = self.gslot(r[1], r[2])
                    self.gread.add(slot)
                    ents.append("{%s, rt::ME_VAR, &G_[%d]}" % (self.A(name), slot))
            mod_tables.append((m, ents))
        out = []
        w = out.append
        w("// Written by jadart.native.translate from the Python source. Not to be")
        w("// edited: change the Python, or the translator, and build again.")
        w('#include "rt.h"')
        w("#include <initializer_list>")
        w("using rt::Val;")
        w("#define CELL(c) (((rt::Cell*)(c))->v)")
        w("#define CLS(t) (rt::class_obj(t))")
        w("#define ARR(...) (std::initializer_list<Val>{__VA_ARGS__}.begin())")
        w("#define UARR(...) (std::initializer_list<uint32_t>{__VA_ARGS__}.begin())")
        w("#define DF(x) (rt::chk((x), \"a default value\"))")
        w("#define vEllipsis ((rt::Val)&rt::o_ellipsis)")
        w("static inline Val NT_(const Val* p, uint32_t n, uint16_t tid) {")
        w("    Val t = rt::tuple_new(n);")
        w("    for (uint32_t i = 0; i < n; i++) ((rt::Tuple*)t)->d[i] = p[i];")
        w("    ((rt::Obj*)t)->tid = tid;")
        w("    return t;")
        w("}")
        w("@ATTRS@")
        for m, _ents in mod_tables:
            w("extern rt::ModInfo MOD_%s;" % m.short)
        w("static Val K_[%d];" % max(1, len(self.consts)))
        w("static Val G_[%d];" % max(1, len(self.state)))
        w("static Val M_[%d];" % max(1, len(self.memos)))
        # Forward declarations.
        for f in self.funcs + gens:
            n = f.nparams() + (1 if f.closure else 0)
            w("static Val %s(%s);" % (f.cname, ", ".join(["Val"] * n)))
        for f in self.memos:
            for n in sorted(f.memo_shapes):
                w("static Val mw%d_%s(%s);" % (n, f.cname, ", ".join(["Val"] * n)))
            w("static Val ad_%s(Val);" % f.cname)
        # The functions' descriptions.
        infos = []
        exports = []
        for f in self.funcs + gens:
            names = f.pos + f.kwonly
            w("static const char* const PN_%s[] = {%s};" % (
                f.cname, ", ".join(c_string(n.encode()) for n in names) or "0"))
            flags = []
            if f.vararg:
                flags.append("rt::FI_VARARGS")
            if f.kwarg:
                flags.append("rt::FI_KWARGS")
            if f.closure:
                flags.append("rt::FI_CLOSURE")
            if f.opt0:
                flags.append("rt::FI_OPT0")
            defaults = "0"
            if f.generated is not None:
                if f.ndefaults():
                    defaults = "GD_%s" % f.cname
                    w("static Val GD_%s[%d];" % (f.cname, f.ndefaults()))
            elif f.state_defaults >= 0:
                defaults = "&G_[%d]" % f.state_defaults
            raw = "fi_" + f.cname[1:]
            if getattr(f, "memo_ix", None) is not None:
                raw = "fir_" + f.cname[1:]
                w("static rt::FuncInfo %s = {%s, (void*)ad_%s, 0, 0, 0, "
                  "rt::FI_VARARGS | rt::FI_WRAPPED, 0, PN_%s, 0, 0, 0};" % (
                      f.fi, c_string(f.name.encode()), f.cname, f.cname))
                infos.append(f.fi)
            w("static rt::FuncInfo %s = {%s, (void*)%s, %d, %d, %d, %s, 0, PN_%s, "
              "0, %s, 0};" % (raw, c_string(f.name.encode()), f.cname, len(f.pos),
                              len(f.kwonly), f.ndefaults(),
                              " | ".join(flags) or "0", f.cname, defaults))
            f.info_ix = len(infos)
            infos.append(raw)
            if f.generated is None and not f.closure and f.parent is None:
                f.export = len(exports)
                exports.append(f)
        out.extend(bodies)
        for g in gens:
            out.append(g.generated)
        for f in self.memos:
            self._memo_code(f, w)
        self._class_tables(w)
        # Start-up.
        for m, ents in mod_tables:
            w("static const rt::ModEnt ME_%s[] = {%s};" % (
                m.short, ", ".join(ents) or "{0, 0, 0}"))
            w("rt::ModInfo MOD_%s = {%s, ME_%s, %d, 0};" % (
                m.short, c_string(m.name.encode()), m.short, len(ents)))
        w("static void init_() {")
        for i, init in enumerate(self.consts):
            w("    K_[%d] = %s;" % (i, init))
        for f in self.memos:
            w("    M_[%d] = rt::memo_new(%d);" % (f.memo_ix, f.cache_size))
        w("}")
        w("static void after_state_() {")
        for g in gens:
            k = 0
            for d in g.gen_defaults_all:
                if d is None:
                    continue
                if d.startswith("DF("):
                    w("    GD_%s[%d] = %s;" % (g.cname, k, d[3:-1]))
                k += 1
        w("}")
        w("static rt::FuncInfo* const FUNCS_[] = {%s};" % ", ".join(
            "&" + x for x in infos))
        w("static const rt::ClassInfo* const CLASSES_[] = {%s};" % (", ".join(
            "&ci_%d" % c.tid for c in self.classes if c.ok) or "0"))
        w("static const char* const ATTRS_[] = {%s};" % ", ".join(
            c_string(n.encode()) for n in self.attr_names))
        w("static const rt::FuncInfo* const EXPORTS_[] = {%s};" % (", ".join(
            "&" + f.fi for f in exports) or "0"))
        w("static const char* const EXPORT_NAMES_[] = {%s};" % (", ".join(
            c_string((f.mod.name + ":" + f.qualname).encode()) for f in exports)
            or "0"))
        manifest = self.manifest(exports, refused)
        text = json.dumps(manifest, separators=(",", ":")).encode()
        w("static const char MANIFEST_[] =")
        for i in range(0, len(text), 2000):
            w("    " + c_string(text[i:i + 2000]))
        w("    ;")
        w('extern "C" { extern const rt::Program jd_program = {')
        w("    FUNCS_, %d, CLASSES_, %d, ATTRS_, %d, init_," % (
            len(infos), sum(1 for c in self.classes if c.ok), len(self.attr_names)))
        w("    EXPORTS_, EXPORT_NAMES_, %d, G_, %d, after_state_, MANIFEST_};" % (
            len(exports), len(self.state)))
        w("}")
        outdir = Path(outdir)
        outdir.mkdir(parents=True, exist_ok=True)
        enum = ["enum : uint32_t {"]
        for i, name in enumerate(self.attr_names):
            if i:
                enum.append("    A_%s = %d," % (c_ident(name), i))
        enum.append("};")
        out[out.index("@ATTRS@")] = "\n".join(enum)
        (outdir / "jadart_gen.cpp").write_text("\n".join(out) + "\n")
        (outdir / "manifest.json").write_text(json.dumps(manifest, indent=1))
        self.matchers(outdir)
        return refused

    def matchers(self, outdir):
        """The program's fixed patterns as matchers of their own, next to the program
        (regexgen.py). A pattern a module puts together while it is loaded is read
        off the loaded module; where a module does not load here, or the pattern comes
        out otherwise when the program runs, the interpreter of rt_re.cpp has it."""
        import importlib
        from . import regexgen
        pairs = regexgen.collect([m.text for m in self.mods.values()])
        live = []
        for name in self.mods:
            try:
                live.append(importlib.import_module(name))
            except Exception as err:
                self.notes.append("%s is not loaded for its patterns: %s" % (name, err))
        seen = set(pairs)
        pairs += [p for p in regexgen.collect_live(live) if p not in seen]
        got = regexgen.write(outdir, pairs)
        self.notes.append("%d patterns, %d with a matcher of their own" % (
            len(got), sum(1 for _p, _f, why in got if not why)))

    def _memo_code(self, f, w):
        m = "M_[%d]" % f.memo_ix
        for n in sorted(f.memo_shapes):
            params = ["a%d" % i for i in range(n)]
            w("static Val mw%d_%s(%s) {" % (n, f.cname,
                                           ", ".join("Val " + p for p in params)))
            w("    rt::Frame fr0_;")
            if n == 0:
                w("    Val key = rt::g_empty_tuple;")
            elif n == 1:
                w("    Val key = rt::memo_key1(a0);")
            else:
                w("    Val key = rt::tuple_of(ARR(%s), %d);" % (", ".join(params), n))
            w("    Val r = rt::memo_get(%s, key);" % m)
            w("    if (r) return r;")
            full = list(params)
            for i in range(n, len(f.pos)):
                di = i - (len(f.pos) - len(f.defaults))
                full.append("DF(G_[%d])" % (f.state_defaults + di))
            w("    r = %s(%s);" % (f.cname, ", ".join(full)))
            w("    rt::memo_put(%s, key, r);" % m)
            w("    return r;")
            w("}")
        # Reached through the function as a value: the arguments as they were given.
        w("static Val ad_%s(Val args) {" % f.cname)
        w("    rt::Frame fr0_;")
        w("    rt::Tuple* t = (rt::Tuple*)args;")
        w("    uint32_t n = t->h.aux;")
        w("    Val key = n == 1 ? rt::memo_key1(t->d[0]) : args;")
        w("    Val r = rt::memo_get(%s, key);" % m)
        w("    if (r) return r;")
        w("    r = rt::call_info(&fir_%s, 0, t->d, (int)n, 0);" % f.cname[1:])
        w("    rt::memo_put(%s, key, r);" % m)
        w("    return r;")
        w("}")

    def _class_tables(self, w):
        for c in self.classes:
            if not c.ok:
                continue
            t = c.tid
            w("static const rt::SlotDesc SL_%d[] = {%s};" % (t, ", ".join(
                "{%s, %d}" % (self.A(n), off) for n, off in c.layout) or "{0, 0}"))
            attrs = []
            for name, f in c.methods.items():
                attrs.append((self.attr(name), "rt::CA_METHOD", "&" + f.fi, "0"))
            for name, f in c.statics.items():
                attrs.append((self.attr(name), "rt::CA_STATIC", "&" + f.fi, "0"))
            for name, f in c.classmethods.items():
                attrs.append((self.attr(name), "rt::CA_CLASSMETHOD", "&" + f.fi, "0"))
            for name, f in c.props.items():
                attrs.append((self.attr(name), "rt::CA_PROPERTY", "&" + f.fi, "0"))
            for name, f in c.cached.items():
                attrs.append((self.attr(name), "rt::CA_CACHED", "&" + f.fi, "0"))
            for name, ix in c.values.items():
                attrs.append((self.attr(name), "rt::CA_VALUE", "0", "&G_[%d]" % ix))
            init = getattr(c, "_init", None)
            if init is None and c.dataclass is not None and c.dataclass["init"] \
                    and "__init__" not in c.methods:
                init = self.dataclass_init(c)
            if init is None and c.namedtuple:
                init = self.namedtuple_new(c)
            if init is not None and init.name not in c.methods:
                kind = "rt::CA_STATIC" if init.name == "__new__" else "rt::CA_METHOD"
                attrs.append((self.attr(init.name), kind, "&" + init.fi, "0"))
            attrs.sort()
            w("static const rt::ClassAttr CA_%d[] = {%s};" % (t, ", ".join(
                "{%d, %s, %s, %s}" % a for a in attrs) or "{0, 0, 0, 0}"))
            fields = c.all_fields() if (c.dataclass is not None or c.namedtuple or
                                        any(k.dataclass is not None for k in c.mro())) \
                else []
            w("static const uint32_t FD_%d[] = {%s};" % (t, ", ".join(
                self.A(f.name) for f in fields) or "0"))
            eq, hash_, repr_ = c.given()
            cmp_fields = [f for f in eq[1].all_fields() if f.compare] \
                if eq is not None and eq[0] == "fields" else []
            w("static const uint32_t CM_%d[] = {%s};" % (t, ", ".join(
                self.A(f.name) for f in cmp_fields) or "0"))
            repr_fields = [f for f in repr_[1].all_fields() if f.repr] \
                if repr_ is not None and repr_[0] == "fields" else []
            w("static const uint32_t RP_%d[] = {%s};" % (t, ", ".join(
                self.A(f.name) for f in repr_fields) or "0"))
            flags = []
            dc = next((k.dataclass for k in c.mro() if k.dataclass is not None), None)
            if self.is_exc(c):
                flags.append("rt::CF_EXC")
            if c.namedtuple:
                flags.append("rt::CF_NAMEDTUPLE")
            if dc is not None:
                flags.append("rt::CF_DATACLASS")
                if any(k.pseudo for k in c.mro()):
                    flags.append("rt::CF_PSEUDO")
                if dc["frozen"]:
                    flags.append("rt::CF_FROZEN")
            if eq is not None and eq[0] == "fields":
                flags.append("rt::CF_EQ_FIELDS")
            if eq == ("mapping",):
                flags.append("rt::CF_MAPPING")
            if hash_ == ("none",):
                flags.append("rt::CF_HASH_NONE")
            if hash_ is not None and hash_[0] == "fields":
                flags.append("rt::CF_HASH_FIELDS")
            if repr_ is not None and repr_[0] == "fields":
                flags.append("rt::CF_REPR_FIELDS")
            ovr = 0
            if c.kind != "K_INST":
                names = set()
                for k in c.mro():
                    names.update(k.methods)
                builtin = set(self.attr_names[1:self.nbuiltin_attr])
                if any((n in builtin or _special(n)) and n not in NOT_OVERRIDES
                       and n not in PASSIVE for n in names):
                    ovr = 1
            elif dc is not None and dc["frozen"]:
                ovr = 1
            base = c.base.tid if c.base is not None else (
                "rt::E_" + c.exc_base if c.exc_base else 0)
            w("static rt::ClassInfo ci_%d = {%s, %d, %s, rt::%s, %s, %d, %d, SL_%d, %d,"
              " CA_%d, %d, FD_%d, %d, CM_%d, %d, RP_%d, %d, %s, {}, 0, %d};" % (
                  t, c_string(c.name.encode()), t, base, c.kind,
                  " | ".join(flags) or "0", len(c.layout), self.size_of(c), t,
                  len(c.layout), t, len(attrs), t, len(fields), t, len(cmp_fields),
                  t, len(repr_fields), c_string(c.mod.name.encode()), ovr))

    def _twins(self, exports):
        """Lambdas that share a module and a first line, which is all the running
        Python says of a code object's place: each with the names of its parameters
        and the global and attribute names of its body, where those tell them
        apart."""
        groups = {}
        for f in exports:
            groups.setdefault((f.mod.name, f.name, f.line), []).append(("f", f.export, f))
        k = 0
        for f in self.funcs:
            if f.generated is None and (f.closure or f.parent is not None) \
                    and getattr(f, "info_ix", None) is not None:
                groups.setdefault((f.mod.name, f.name, f.line), []).append(("n", k, f))
                k += 1
        out = []
        for (mod, name, line), members in sorted(groups.items()):
            if len(members) < 2:
                continue
            prints = [lambda_print(f) for _, _, f in members]
            if None in prints or len(set(map(repr, prints))) != len(prints):
                continue
            for (kind, ix, _f), (params, names) in zip(members, prints):
                out.append([kind, ix, mod, name, line, params, names])
        return out

    def _touches(self):
        """For each row of the state that is a global or a value of a class: what the
        program's own functions do with it beyond looking, as _touch says of each
        use. The table a row without "M" held when the engine took it holds the
        same as long as the process lives, unless something outside the program
        changes it; the loader then finds that (check.py). Where the row has "E" or
        "X" a table inside it may have gone to a function that changes it, and only
        the row's own items are held. A use the source does not let tell apart
        counts for every row it could mean: an attribute by its name alone,
        whatever it is read off."""
        flags = {}
        by_attr = {}
        for i, row in enumerate(self.state):
            if row[0] in "cf":
                by_attr.setdefault(row[3], []).append(i)
        scopes = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
        comps = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)

        def is_global(node, name, up):
            """Whether `name`, used at `node`, is the module's and is used when the
            program runs, not while its modules are being read."""
            inside = False
            while id(node) in up:
                node = up[id(node)]
                if isinstance(node, comps) and any(
                        isinstance(t, ast.Name) and t.id == name
                        for g in node.generators for t in ast.walk(g.target)):
                    return False
                if isinstance(node, scopes):
                    f = self.func_of.get(id(node))
                    if f is None:
                        return True             # not one the engine has: no saying
                    inside = True
                    if name in f.scope.globals:
                        return True
                    if name in f.scope.bound:
                        return False
            return inside

        for mod in self.mods.values():
            up = {}
            for node in ast.walk(mod.tree):
                for child in ast.iter_child_nodes(node):
                    up[id(child)] = node

            def builtin(name, mod=mod):
                return self.gres(mod, name)[0] == "builtin"

            for node in ast.walk(mod.tree):
                rows = ()
                if isinstance(node, ast.Name):
                    if not is_global(node, node.id, up):
                        continue
                    r = self.gres(mod, node.id)
                    if r[0] == "var" and r[2] in r[1].gindex:
                        rows = [r[1].gindex[r[2]]]
                elif isinstance(node, ast.Attribute):
                    rows = list(by_attr.get(node.attr, ()))
                    base = node.value
                    if isinstance(base, ast.Name) and is_global(base, base.id, up):
                        r = self.gres(mod, base.id)
                        if r[0] == "mod" and node.attr in r[1].gindex:
                            rows.append(r[1].gindex[node.attr])
                    if rows and not is_global(node, "", up):
                        continue                # while the module is read
                if rows:
                    what = _touch(node, up.get(id(node)), builtin)
                    for i in rows:
                        flags[i] = flags.get(i, "") + what
        return flags

    def _bound(self):
        """What each name of a module stands for, where the source says so for
        certain and the generated code relies on it: rows for the loader to hold the
        running program against (check.py)."""
        rows = []
        for m in sorted(self.mods.values(), key=lambda m: m.name):
            for name in sorted(m.binds):
                r = self.gres(m, name)
                what = r[1] if len(r) > 1 else None
                if r[0] == "func":
                    if what.mod is m and what.name == name:
                        kind = "def" if what.deco == "plain" else what.deco
                        rows.append([m.name, name, kind, what.line])
                    else:
                        rows.append([m.name, name, "is", what.mod.name, what.name])
                elif r[0] == "class":
                    if what.mod is m and what.name == name:
                        rows.append([m.name, name, "class"])
                    else:
                        rows.append([m.name, name, "is", what.mod.name, what.name])
                elif r[0] == "mod":
                    rows.append([m.name, name, "module", what.name])
                elif r[0] == "libmod":
                    rows.append([m.name, name, "module", what])
                elif r[0] == "lib":
                    rows.append([m.name, name, "lib", what])
        return rows

    def _shapes(self):
        """For each class the engine has: the functions its body gives it, by the
        name each stands under and the definition it is, and the other names the
        translator knows of the class."""
        rows = []
        for c in self.classes:
            if not c.ok:
                continue
            defs = {}
            groups = (("def", c.methods), ("static", c.statics),
                      ("classmethod", c.classmethods), ("property", c.props),
                      ("cachedprop", c.cached))
            for kind, group in groups:
                for name, f in group.items():
                    # What the translator wrote itself is Python's own to make.
                    if f.generated is None and not getattr(f, "mixin", False):
                        defs[name] = [kind, f.mod.name, f.name, f.line]
            known = set(c.values) | {f.name for f in c.fields}
            for _kind, group in groups:
                known.update(group)
            rows.append([c.mod.name, c.name, defs, sorted(known - set(defs))])
        return rows

    def manifest(self, exports, refused):
        touches = self._touches()
        for first, n, g in self.lambda_rows:
            if g.export >= 0:
                for row in self.state[first:first + n]:
                    if row[2] == "<lambda>":
                        row[2] = "<lambda>#%d" % g.export
        for i, g in self.default_lambdas.items():
            if g.export >= 0:
                row = self.state[i]
                want = 5 if row[0] == "d" else 6
                if len(row) == want:
                    row.extend([g.export, g.line])
        classes = []
        for c in self.classes:
            if not c.ok:
                continue
            classes.append({"tid": c.tid, "module": c.mod.name, "name": c.name,
                            "kind": c.kind, "slots": [n for n, _ in c.layout],
                            "exc": self.is_exc(c), "namedtuple": c.namedtuple,
                            # A tuple with attributes: how many stand ahead of it.
                            "ahead": self.size_of(c) // 8 if c.kind == "K_TUPLE"
                            else 0})
        return {
            "version": 1,
            "modules": {m.name: m.sha for m in self.mods.values()},
            "classes": classes,
            "state": self.state,
            # The rows of the state that the engine is given as None, and the
            # globals among them that no function reads.
            "askers": [list(a) for a in ASKERS if a[0] in self.mods],
            "unread": [i for i, row in enumerate(self.state)
                       if row[0] == "g" and i not in self.gread],
            # The tables nothing in the program changes in place, and those it
            # takes items out of or hands on (_touches).
            "settled": [i for i, row in enumerate(self.state) if row[0] in "gcf"
                        and "M" not in touches.get(i, "")],
            "items": sorted(i for i, what in touches.items()
                            if "E" in what or "X" in what),
            "bound": self._bound(),
            "shapes": self._shapes(),
            "funcs": [[f.mod.name, f.qualname, f.line] for f in exports],
            # The functions made while the program runs (nested ones and lambdas):
            # where in the engine's table, the code they are by module, name and
            # first line, the names their cells stand for in the engine's order, the
            # keyword-only parameters, and how many defaults by position.
            "nested": [[f.info_ix, f.mod.name, f.name, f.line, list(f.scope.free),
                        list(f.kwonly), len(f.defaults)]
                       for f in self.funcs
                       if f.generated is None and (f.closure or f.parent is not None)
                       and getattr(f, "info_ix", None) is not None],
            "twins": self._twins(exports),
            "builtins": sorted(self.avail["builtin_ids"]),
            "refused": refused,
            "notes": self.notes,
            "stray": {k: list(v) for k, v in self.stray.items()},
        }


class GenFunc:
    """A function the translator writes itself: what a dataclass or a NamedTuple
    makes of its fields."""

    def __init__(self, prog, cls, name):
        self.prog, self.cls, self.name = prog, cls, name
        self.mod = cls.mod
        self.qualname = cls.name + "." + name
        prog.nfunc += 1
        self.cname = "f%d_%s_%s" % (prog.nfunc, c_ident(cls.name), c_ident(name))
        self.fi = "fi_" + self.cname[1:]
        self.pos = []
        self.defaults = []
        self.vararg = self.kwarg = None
        self.kwonly = []
        self.kw_defaults = []
        self.closure = False
        self.parent = None
        self.deco = "plain"
        self.static_ok = True
        self.opt0 = False
        self.generated = ""
        self.gen_defaults_all = []      # one for each parameter after the first
        self.gen_defaults = []
        self.state_defaults = -1
        self.export = -1
        self.refused = None
        prog.__dict__.setdefault("_gens", []).append(self)

    def finish(self, body):
        first = next((i for i, d in enumerate(self.gen_defaults_all) if d is not None),
                     len(self.gen_defaults_all))
        self.gen_defaults = self.gen_defaults_all[first:]
        self.defaults = [None] * len(self.gen_defaults)
        self.opt0 = any(d == "0" for d in self.gen_defaults)
        params = ", ".join("Val v_" + c_ident(p) for p in self.pos)
        self.generated = "\n".join(["static Val %s(%s) {" % (self.cname, params)]
                                   + body + ["}"])

    def ndefaults(self):
        return len(self.gen_defaults)

    def nparams(self):
        return len(self.pos)

    @staticmethod
    def made(prog):
        return prog.__dict__.get("_gens", [])


def _ndefaults(self):
    return len(self.defaults)


Func.ndefaults = _ndefaults


def main(argv):
    out = "."
    names = []
    funcs = None
    i = 0
    while i < len(argv):
        if argv[i] == "--out":
            out = argv[i + 1]
            i += 2
        elif argv[i] == "--funcs":
            funcs = set(argv[i + 1].split(","))
            i += 2
        else:
            names.append(argv[i])
            i += 1
    prog = Program(names)
    only = None
    if funcs is not None:
        def only(f):
            g = f
            while g.parent is not None:
                g = g.parent
            return g.qualname in funcs or g.mod.name + ":" + g.qualname in funcs \
                or g.mod.name in funcs
    refused = prog.write(out, only)
    total = len(prog.funcs)
    print("%d functions, %d left to Python" % (total, len(refused)))
    why = {}
    for k, v in refused.items():
        key = v.split(" (line")[0]
        why.setdefault(key, []).append(k)
    for key, names in sorted(why.items(), key=lambda kv: -len(kv[1])):
        print("  %4d  %s   e.g. %s" % (len(names), key, names[0]))
    for n in prog.notes:
        print("  note: " + n)
    if prog.stray:
        print("  attributes no class lays out: " + ", ".join(sorted(prog.stray)))


if __name__ == "__main__":
    # Under -m this file is `__main__`, and codegen imports it a second time by its
    # own name: run that one, so there is one Unsupported and not two.
    from jadart.native import translate as _self
    _self.main(sys.argv[1:])
