"""A hash-consed value DAG, and an evaluator for it.

Tier 3 lifts with text: each register maps to a string, and reading a register pastes it.
A value used twice doubles the text, so a chain of pure combines grows as 2^n, and
`MAX_INLINE_CHARS` can only cut it by length. Text cannot say how many places read a
value. This graph can, and `explicit` uses that count to decide which values get a name
and which are inlined.

Three rules hold across the module:

  * Width is part of the intern key. Compressed builds do Smi arithmetic in 32-bit
    registers, so two nodes that differ only in width are not the same value and must
    not intern together. jadart's `canon()` folds `w` to `x` and loses that.
  * Nodes are evaluable. `evaluate()` lets the graph be checked against an arm64
    emulator on random inputs (tools/irfuzz.py).
  * Effects are not in the DAG. A DAG has no notion of "before", so loads, stores and
    calls stay in an ordered statement list and a store is never moved past a load.
"""
from __future__ import annotations

from dataclasses import dataclass, field


def mask(width: int) -> int:
    return (1 << width) - 1


def sext(value: int, width: int) -> int:
    """Interpret the low `width` bits of `value` as signed."""
    v = value & mask(width)
    return v - (1 << width) if v >> (width - 1) else v


# --------------------------------------------------------------------------
# Nodes
# --------------------------------------------------------------------------

@dataclass(frozen=True, eq=False)
class Node:
    """One value. Immutable and interned, so `a is b` means `a` and `b` are the same
    value.

    `eq=False` must stay. A frozen dataclass derives __hash__ and __eq__ from the field
    tuple, and `args` holds Nodes, so hashing one node would hash its entire subtree,
    which is exponential on shared chains. Interning makes identity the correct
    comparison.
    """
    op: str                 # "const" | "reg" | a binary/unary operator | "ext"
    width: int              # 32 or 64; part of identity, never inferred later
    args: tuple = ()        # child Nodes
    imm: object = None      # const value, register name, or extension kind

    def __repr__(self):     # short, for test failures
        if self.op == "const":
            return f"#{self.imm:#x}:{self.width}"
        if self.op == "reg":
            return f"{self.imm}:{self.width}"
        return f"({self.op} {' '.join(map(repr, self.args))}):{self.width}"


#: Pure integer operators, and how to evaluate one. Every result is masked to the node's
#: width by `evaluate`, so these only have to be right about the value.
_BIN = {
    "+":   lambda a, b, w: a + b,
    "-":   lambda a, b, w: a - b,
    "*":   lambda a, b, w: a * b,
    "&":   lambda a, b, w: a & b,
    "|":   lambda a, b, w: a | b,
    "^":   lambda a, b, w: a ^ b,
    "<<":  lambda a, b, w: a << (b & (w - 1)),
    ">>":  lambda a, b, w: (a & mask(w)) >> (b & (w - 1)),          # logical
    ">>s": lambda a, b, w: sext(a, w) >> (b & (w - 1)),             # arithmetic
    "ror": lambda a, b, w: ((a & mask(w)) >> (b & (w - 1)))
                           | (a << (w - (b & (w - 1)))),
}

_UN = {
    "~": lambda a, w: ~a,
    "neg": lambda a, w: -a,
}

#: Width changes are explicit nodes, never implied by context, so that an operand's width
#: is not lost.
_EXT = ("zext", "sext", "trunc")


class Graph:
    """The interning table for one function.

    Hash-consing gives copy propagation and common-subexpression elimination by
    construction.
    """

    def __init__(self):
        self._intern: dict = {}
        self.uses: dict = {}        # Node -> how many places read it

    def _mk(self, op, width, args=(), imm=None) -> Node:
        # Key on the children's ids and not on the children: a key containing Nodes would
        # depend on how they hash (see `Node`). The intern table owns a reference to every
        # node, so the ids stay valid for the graph's lifetime.
        key = (op, width, tuple(id(a) for a in args), imm)
        n = self._intern.get(key)
        if n is None:
            n = Node(op=op, width=width, args=args, imm=imm)
            self._intern[key] = n
            self.uses[n] = 0
        for a in args:
            self.uses[a] = self.uses.get(a, 0) + 1
        return n

    # constructors
    def const(self, value: int, width: int = 64) -> Node:
        return self._mk("const", width, (), value & mask(width))

    def reg(self, name: str, width: int = 64) -> Node:
        return self._mk("reg", width, (), name)

    def binop(self, op: str, a: Node, b: Node, width: int = None) -> Node:
        if op not in _BIN:
            raise ValueError(f"unknown binary op {op!r}")
        w = width or a.width
        # Folding at construction keeps the intern table free of duplicates that differ
        # only by how far constant propagation had got.
        if a.op == "const" and b.op == "const":
            return self.const(_BIN[op](a.imm, b.imm, w), w)
        return self._mk(op, w, (a, b))

    def unop(self, op: str, a: Node, width: int = None) -> Node:
        if op not in _UN:
            raise ValueError(f"unknown unary op {op!r}")
        w = width or a.width
        if a.op == "const":
            return self.const(_UN[op](a.imm, w), w)
        return self._mk(op, w, (a,))

    def ext(self, kind: str, a: Node, to_width: int) -> Node:
        if kind not in _EXT:
            raise ValueError(f"unknown extension {kind!r}")
        if a.width == to_width and kind != "sext":
            return a
        return self._mk("ext", to_width, (a,), kind)


class Phi:
    """A value that depends on which edge reached its block.

    It is not a Node and is not interned. Every other value is frozen at construction, but
    SSA discovers a phi's operands as it finds predecessors, and a loop header's back edge
    is only resolvable after the loop body has been walked. So a phi is mutable while it
    is being built and settles once its block is sealed.

    `expr._merge` has no such value: it keeps only the registers both arms agree on and
    drops the rest to a bare register name.
    """
    __slots__ = ("block", "width", "preds", "args", "sealed")

    def __init__(self, block, width):
        self.block = block
        self.width = width
        self.preds = []
        self.args = []
        self.sealed = False

    def add(self, pred, value):
        self.preds.append(pred)
        self.args.append(value)

    @property
    def op(self):
        return "phi"

    @property
    def imm(self):
        return self.block

    def trivial(self):
        """The operand this phi collapses to, or None.

        A phi whose operands are all the same value (ignoring itself, which happens on a
        loop back edge) is not a choice. Left in, it would make the printer name a
        variable the source never had.
        """
        seen = None
        for a in self.args:
            if a is self:
                continue
            if seen is None:
                seen = a
            elif a is not seen:
                return None
        return seen

    def __repr__(self):
        return f"phi@{self.block:#x}({len(self.args)})"


def evaluate(node, env: dict, memo: dict = None, taken: dict = None) -> int:
    """The value of `node` given `env` mapping register name -> integer. A register not in
    `env` reads as 0.

    tools/irfuzz.py runs the same block under an arm64 emulator and compares, so a wrong
    construction rule fails a bit-exact test.

    `taken` maps a block address to the predecessor that reached it on the run being
    checked, which resolves a phi. It comes from the emulator's own trace. Raises KeyError
    for a phi whose block has no such entry, and ValueError for a phi with no operands or
    an operator it does not know.
    """
    if memo is None:
        memo = {}
    hit = memo.get(id(node))
    if hit is not None:
        return hit
    if isinstance(node, Phi):
        if not node.args:
            raise ValueError(f"phi at {node.block:#x} has no operands")
        pred = (taken or {}).get(node.block)
        if pred is None or pred not in node.preds:
            # Refuse rather than pick an arm: a phi has no value without the edge that was
            # taken, and an invented one would make the check against the emulator
            # worthless.
            raise KeyError(f"no incoming edge recorded for block {node.block:#x}")
        v = evaluate(node.args[node.preds.index(pred)], env, memo, taken)
        memo[id(node)] = v
        return v
    w = node.width
    if node.op == "const":
        v = node.imm & mask(w)
    elif node.op == "reg":
        v = env.get(node.imm, 0) & mask(w)
    elif node.op == "ext":
        src = evaluate(node.args[0], env, memo, taken)
        sw = node.args[0].width
        if node.imm == "sext":
            v = sext(src, sw) & mask(w)
        else:                       # zext and trunc are both a mask at this width
            v = src & mask(w)
    elif node.op in _UN:
        v = _UN[node.op](evaluate(node.args[0], env, memo, taken), w) & mask(w)
    elif node.op in _BIN:
        a = evaluate(node.args[0], env, memo, taken)
        b = evaluate(node.args[1], env, memo, taken)
        # `>>s` reads its left operand as signed at width `w`, `>>` and `ror` as unsigned.
        v = _BIN[node.op](a, b, w) & mask(w)
    else:
        raise ValueError(f"cannot evaluate {node.op!r}")
    memo[id(node)] = v
    return v


# --------------------------------------------------------------------------
# Printing: inline a value, or give it a name
# --------------------------------------------------------------------------

#: The thresholds are Ghidra's defaults (architecture.cc). Three or more readers always
#: make a named local, and exactly two readers make one when duplicating the expression
#: would exceed two terms.
MAX_IMPLIED_REF = 2
MAX_TERM_DUPLICATION = 2


def term_count(node: Node, cap: int = 8, memo: dict = None) -> int:
    """How many operator terms rendering `node` inline would duplicate, capped at `cap`.

    Counts the expression as it would be printed, so a shared subterm counts once per
    appearance.

    The cap bounds the work. The printed size of a shared chain is exponential in its
    depth, so computing it exactly would take as long as printing it. Only the comparison
    against MAX_TERM_DUPLICATION matters, so the count saturates at `cap` and the
    saturated value is memoised.
    """
    if memo is None:
        memo = {}
    hit = memo.get(node)
    if hit is not None:
        return hit
    if node.op in ("const", "reg"):
        return 0
    n = 1
    for a in node.args:
        n += term_count(a, cap, memo)
        if n >= cap:
            n = cap
            break
    memo[node] = n
    return n


def explicit(node: Node, graph: Graph, roots: frozenset = frozenset()) -> bool:
    """Whether this value gets a name instead of being pasted into its reader. A value in
    `roots` always does, and a constant or a register otherwise never does.
    """
    if node in roots:
        return True
    if node.op in ("const", "reg"):
        return False            # atoms are always cheaper inline
    uses = graph.uses.get(node, 0)
    if uses > MAX_IMPLIED_REF:
        return True
    if uses == MAX_IMPLIED_REF and term_count(node) > MAX_TERM_DUPLICATION:
        return True
    return False


def render(node: Node, graph: Graph, names: dict, roots: frozenset = frozenset()) -> str:
    """Render one value, inlining what should be inlined and naming what should not."""
    if node in names:
        return names[node]
    if node.op == "const":
        v = node.imm
        return hex(v) if v > 9 else str(v)
    if node.op == "reg":
        return str(node.imm)
    if node.op == "ext":
        inner = render(node.args[0], graph, names, roots)
        return inner if node.imm == "zext" else f"{node.imm}({inner})"
    if node.op in _UN:
        return f"{node.op}{render(node.args[0], graph, names, roots)}"
    a = render(node.args[0], graph, names, roots)
    b = render(node.args[1], graph, names, roots)
    op = ">>" if node.op == ">>s" else node.op
    return f"({a} {op} {b})"


def schedule(values, graph: Graph, roots: frozenset = frozenset()) -> tuple:
    """(lines, names) for a list of result values.

    Every node `explicit` picks gets a `var tN` binding emitted before its first reader,
    in dependency order. The rest is inlined.
    """
    names: dict = {}
    lines: list = []
    counter = [0]
    seen = set()

    def walk(n: Node):
        if n in seen or n in names:
            return
        seen.add(n)
        for a in n.args:
            walk(a)
        if explicit(n, graph, roots) and n.op not in ("const", "reg"):
            text = render(n, graph, names, roots)
            names[n] = f"t{counter[0]}"
            counter[0] += 1
            lines.append(f"var {names[n]} = {text};")

    for v in values:
        walk(v)
    return lines, names
