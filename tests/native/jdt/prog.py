"""What a module does to its functions and classes once it has defined them, and what a
running program can do to them later.

The engine reads the definitions. Of the rest it is told when it is loaded (what is
stored on a function), or it leaves the class to Python (a second name that only may
have been given), or the loader finds it out and says so (cases.py: changes).
"""
import functools
import sys
from struct import calcsize

from .helper import twice

LIMIT = 40                              # a setting the functions below read
BIG = 5000
SHIFTS = {"lsl": "<<", "lsr": ">>"}     # tables the functions read
WORDS = {"alpha", "beta"}
DEEP = {"a": [1, 2], "b": [3]}          # looked at, nothing taken out of it
ROWS = {"a": [1, 2], "b": [3]}          # its lists are taken out
_SEEN = {}                              # filled by the function that reads it
ORDER = {"b": "lo", "a": "hi"}          # handed to a function that reads it
PICKED = {"x": 1}                       # bound again by a function, and put back


def _tagged(x):
    return x + 1


_tagged.extra = "on the function"
_tagged.count = 3
_tagged.table = {"a": (1, 2), "b": [3]}


def _plain(x):
    return x - 1


@functools.lru_cache(maxsize=None)
def _remembered(x):
    return x * 2


class _Named:
    SIZE = 4

    def __init__(self, n):
        self.n = n

    def f(self):
        return ("f", self.n)

    def k(self, x=1):
        return ("k", self.n, x)


_Named.g = _Named.f                     # a second name, given for certain


class _Never:
    def __init__(self, n):
        self.n = n

    def f(self):
        return ("f", self.n)


if sys.version_info >= (99, 0):         # does not run
    _Never.g = _Never.f


class _Always:
    def __init__(self, n):
        self.n = n

    def f(self):
        return ("f", self.n)


if sys.version_info >= (3, 0):          # runs, which the source does not say
    _Always.g = _Always.f


class _Tried:
    def __init__(self, n):
        self.n = n

    def f(self):
        return ("f", self.n)


try:
    import no_such_module_of_this_name
    _Tried.g = _Tried.f
except ImportError:
    pass


class _Looped:
    def __init__(self, n):
        self.n = n

    def f(self):
        return ("f", self.n)


for _none in ():
    _Looped.g = _Looped.f


def t_stored_on_function(n):
    """What the module stored on its function as it was imported is there."""
    return (getattr(_tagged, "extra", "dflt"), hasattr(_tagged, "extra"),
            [getattr(_tagged, k, None) for k in ("extra", "count", "nope")],
            getattr(_tagged, "extra", None) or "nothing",
            (hasattr(_tagged, "count"), getattr(_tagged, "count", -1) + n),
            getattr(_tagged, "extra"), _tagged.extra, _tagged.table["a"], _tagged(n),
            hasattr(_plain, "extra"), getattr(_plain, "count", n))


def t_second_name(n):
    o = _Named(n)
    return (o.g(), o.f(), hasattr(o, "g"), _Named.g is _Named.f, o.k(n))


def x_second_name_never(n):
    """Given under a condition that does not hold: there is no such name."""
    o = _Never(n)
    return (hasattr(o, "g"), getattr(o, "g", None) is None, o.f())


def x_second_name_always(n):
    """Given under a condition that holds: there is one."""
    o = _Always(n)
    return (o.g(), hasattr(o, "g"), _Always.g is _Always.f)


def x_second_name_tried(n):
    o = _Tried(n)
    return (hasattr(o, "g"), getattr(o, "g", None) is None, o.f())


def x_second_name_looped(n):
    o = _Looped(n)
    return (hasattr(o, "g"), getattr(o, "g", None) is None, o.f())


def t_method_type(n):
    """A method of the program and a function of it have one type each."""
    o = _Named(n)
    return (type(o.f).__name__, type(_plain).__name__, type(o.k) is type(o.f))


def x_method_type_builtin(k):
    """A method of a builtin has one of several types, by how the builtin has it."""
    o = [1, 2]
    m = (getattr(o, "__len__"), o.append, "".join, {}.get)[k]
    return type(m).__name__


def _memo(n):
    got = _SEEN.get(n)
    if got is None:
        got = _SEEN[n] = n * 3
    return got


def _stepped(x, step=7):
    return x + step


def _means(table, key):
    return table[key]


def _picked_twice(n):
    global PICKED
    was = PICKED
    PICKED = {"x": n}
    got = PICKED["x"] + was["x"]
    PICKED = was
    return got


def t_tables(n):
    """Settings of the module: a number, tables of several shapes, a default."""
    key = "lsl" if n % 2 else "lsr"
    return (SHIFTS[key], "alpha" in WORDS, "gamma" in WORDS, "a" in DEEP, len(DEEP),
            n < BIG, _memo(n), _memo(n), _stepped(n), sum(ROWS["a"]),
            _means(ORDER, "b"), _picked_twice(n), PICKED["x"])


def t_names_of_the_module(n):
    """Names the module binds once and for certain, each another kind."""
    return (n < LIMIT, _Named.SIZE + n, twice(n), calcsize("<q") + n, _plain(n),
            _remembered(n), sys.maxsize > n)
