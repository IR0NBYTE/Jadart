"""SSA construction over jadart's existing basic blocks.

`expr._merge` keeps only the registers both arms of a branch agree on and drops the rest
to a bare register name. A phi is the value it drops.

The algorithm is Braun et al., "Simple and Efficient Construction of SSA Form" (CC 2013).
It builds SSA on demand while lowering, which fits a lifter that already walks blocks and
threads a register map.

A loop header's back edge comes from a block that has not been lowered yet, so its phi
cannot be completed when the header is first visited. A block is sealed once all its
predecessors are known. A read in an unsealed block gets an incomplete phi, and sealing
fills the operands in. A mistake here does not crash: it silently drops the loop-carried
value.

No CPU oracle covers this path. tools/irfuzz.py fuzzes `lower_block`, one basic block at a
time, and never calls `lower_function`, so a wrong join or seal that still gives a
well-formed graph would not be caught there. test_ssa_handles_a_loop_back_edge checks that
a loop's phi has both operands after sealing. Nothing here feeds user-facing output.
"""
from __future__ import annotations

from .ir import Graph, Phi
from .lower import Lowering, RESERVED, _reg, _split, lower_one


class SSA:
    """Braun-style on-demand SSA over a {addr: Block} CFG."""

    def __init__(self, graph: Graph, preds: dict):
        self.g = graph
        self.preds = preds                 # block addr -> [pred addrs]
        self.defs: dict = {}               # (block, reg) -> value
        self.sealed: set = set()
        self.incomplete: dict = {}         # block -> {reg: Phi}
        self.phis: list = []

    # the two operations the lowering needs
    def write(self, block, reg, value):
        self.defs[(block, reg)] = value

    def read(self, block, reg, width=64):
        v = self.defs.get((block, reg))
        if v is not None:
            return v
        return self._read_recursive(block, reg, width)

    def _read_recursive(self, block, reg, width):
        if block not in self.sealed:
            # The block may gain predecessors later, so promise a value now and fill the
            # operands in at seal time. Without this a loop-carried value is lost.
            phi = Phi(block, width)
            self.incomplete.setdefault(block, {})[reg] = phi
            self.phis.append(phi)
            val = phi
        else:
            ps = self.preds.get(block, [])
            if len(ps) == 1:
                val = self.read(ps[0], reg, width)
            elif not ps:
                val = self.g.reg(reg, 64)          # function entry: an incoming value
            else:
                phi = Phi(block, width)
                self.phis.append(phi)
                # Write the phi before filling it, or a loop reaches this same read again
                # and recurses forever.
                self.defs[(block, reg)] = phi
                self._add_operands(phi, block, reg, width)
                val = self._maybe_trivial(phi)
        self.defs[(block, reg)] = val
        return val

    def _add_operands(self, phi, block, reg, width):
        for p in self.preds.get(block, []):
            phi.add(p, self.read(p, reg, width))
        phi.sealed = True

    def _maybe_trivial(self, phi):
        """Collapse a phi that is not a choice, and return the value that stands for it.

        Without this every loop-carried register becomes a named variable even when the
        loop does not change it."""
        same = phi.trivial()
        if same is None:
            return phi
        for key, v in list(self.defs.items()):
            if v is phi:
                self.defs[key] = same
        return same

    def seal(self, block):
        if block in self.sealed:
            return
        self.sealed.add(block)
        for reg, phi in self.incomplete.pop(block, {}).items():
            self._add_operands(phi, block, reg, phi.width)
            resolved = self._maybe_trivial(phi)
            self.defs[(block, reg)] = resolved


def _preds_of(blocks: dict) -> dict:
    out = {a: [] for a in blocks}
    for a, b in blocks.items():
        for s in (b.succ or ()):
            if s in out:
                out[s].append(a)
    return out


def lower_function(blocks: dict, entry: int, graph: Graph = None):
    """Lower a whole CFG into one DAG with phis at the joins.

    Returns (ssa, lowerings, order). `lowerings[addr]` records what was modelled in each
    block and what went opaque.
    """
    g = graph or Graph()
    preds = _preds_of(blocks)
    ssa = SSA(g, preds)

    # Depth-first preorder from the entry, the last successor first. A join can come
    # before one of its predecessors here, as a loop header does. Such a block is lowered
    # unsealed, with incomplete phis, and sealed after the walk.
    order, seen, stack = [], set(), [entry]
    while stack:
        b = stack.pop()
        if b in seen or b not in blocks:
            continue
        seen.add(b)
        order.append(b)
        for s in (blocks[b].succ or ()):
            stack.append(s)

    lowerings = {}
    for addr in order:
        if all(p in seen and p in lowerings for p in preds.get(addr, [])):
            ssa.seal(addr)
        lo = Lowering(g)
        for ins in blocks[addr].insns:
            lower_one(lo, ins, ssa=ssa, block=addr)
        lowerings[addr] = lo

    for addr in order:                     # anything a back edge left open
        ssa.seal(addr)
    return ssa, lowerings, order
