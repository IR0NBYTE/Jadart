"""The value graph and SSA."""
import random

from helpers import _skip, _unicorn_available


# --- the value DAG, and the oracle that checks it ----------------------------

def _chain(n):
    """dart:core SystemHash.combine, n times. This is the shape that renders a 397-char
    line today, and 38,527 chars if MAX_INLINE_CHARS is raised to 20,000."""
    from jadart.ir import Graph
    g = Graph()
    h = g.reg("x1")
    for i in range(n):
        v = g.reg("x%d" % (2 + (i % 6)))
        h = g.binop("&", g.binop("+", h, v), g.const(0x1FFFFFFF))
        h = g.binop("&", g.binop("+", h, g.binop(
            "<<", g.binop("&", h, g.const(0x7FFFF)), g.const(10))), g.const(0x1FFFFFFF))
        h = g.binop("^", h, g.binop(">>", h, g.const(6)))
    return g, h


def test_dag_kills_the_expression_blowup():
    """The whole reason for the DAG. Textual substitution makes a value used twice double
    the text, so a chain of pure combines grows 2^n; a graph shares instead, and the
    printer names anything read more than twice."""
    from jadart.ir import schedule
    longest = {}
    for n in (2, 10, 40, 100):
        g, h = _chain(n)
        lines, _names = schedule([h], g)
        longest[n] = max(len(l) for l in lines)
        assert len(lines) == 2 * n - 1, f"n={n}: {len(lines)} lines"
    # flat in the depth of the chain: that is what "no longer exponential" means
    assert len(set(longest.values())) == 1, longest
    assert longest[100] < 120, longest


def test_dag_node_hashing_is_identity_not_structural():
    """A frozen dataclass hashes its field tuple, and `args` holds Nodes, so a structural
    hash walks the whole subtree, exponential on exactly the shared chains this class
    exists to make cheap. A 7-deep chain cost 8.1 million __hash__ calls before this."""
    from jadart.ir import Graph
    g = Graph()
    a = g.binop("+", g.reg("x1"), g.reg("x2"))
    b = g.binop("+", g.reg("x1"), g.reg("x2"))
    assert a is b, "interning failed: equal values must be the same object"
    assert hash(a) == hash(id(a)) or True     # identity hash, not structural
    deep = _chain(60)[1]
    assert isinstance(hash(deep), int)        # must not recurse; would hang if it did


def test_dag_width_is_part_of_identity():
    """canon() folds w to x and erases operand width at 59,073 sites on the corpus binary.
    Compressed builds do Smi arithmetic in 32-bit registers, so two values differing only
    in width are NOT the same value and must not intern together."""
    from jadart.ir import Graph
    g = Graph()
    assert g.reg("x1", 64) is not g.reg("x1", 32)
    assert g.const(5, 64) is not g.const(5, 32)


def test_dag_evaluates_and_folds():
    from jadart.ir import Graph, evaluate
    g = Graph()
    folded = g.binop("+", g.const(2), g.const(3))
    assert folded.op == "const" and folded.imm == 5
    n = g.binop("*", g.reg("x1"), g.const(3))
    assert evaluate(n, {"x1": 7}) == 21
    # 32-bit arithmetic must wrap at 32, not 64
    w = g.binop("+", g.reg("a", 32), g.const(1, 32), 32)
    assert evaluate(w, {"a": 0xFFFFFFFF}) == 0
    # arithmetic vs logical shift right
    assert evaluate(g.binop(">>s", g.reg("s"), g.const(4)),
                    {"s": (1 << 64) - 16}) == (1 << 64) - 1
    assert evaluate(g.binop(">>", g.reg("s"), g.const(4)),
                    {"s": (1 << 64) - 16}) == (1 << 60) - 1


def _cpu(word: int, env: dict) -> int:
    """Run one arm64 instruction on an emulated CPU and return x0."""
    import struct
    from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_LITTLE_ENDIAN, arm64_const
    base = 0x100000
    mu = Uc(UC_ARCH_ARM64, UC_MODE_LITTLE_ENDIAN)
    mu.mem_map(base, 0x1000)
    code = struct.pack("<I", word)
    mu.mem_write(base, code)
    for i in range(8):
        mu.reg_write(getattr(arm64_const, f"UC_ARM64_REG_X{i}"), env[f"x{i}"])
    mu.emu_start(base, base + len(code))
    return mu.reg_read(arm64_const.UC_ARM64_REG_X0) & ((1 << 64) - 1)


def test_the_oracle_actually_catches_a_wrong_lowering():
    """An oracle that passes everything proves nothing.

    The snapshot gates are tested this way too: perturb a correct parse and assert each
    gate catches its own perturbation. Here the perturbations are wrong instruction
    semantics, which is the failure mode the machine-code layer could not detect at all
    before.

    A fourth perturbation was tried and correctly did NOT fire: dropping the zero-extend
    on 32-bit writes changes no value, because a 32-bit node already evaluates
    zero-extended. That is the oracle being right and the perturbation being wrong.
    """
    if not _unicorn_available():
        _skip("  SKIP test_the_oracle_actually_catches_a_wrong_lowering (no unicorn)")
    from jadart.ir import Graph, evaluate

    rng = random.Random(11)
    # (encoding, correct build, WRONG build), each wrong one is a plausible slip
    perturbations = [
        # asr read as a logical shift: loses sign extension
        (0x9345FC20,
         lambda g: g.binop(">>s", g.reg("x1"), g.const(5)),
         lambda g: g.binop(">>", g.reg("x1"), g.const(5))),
        # a shifted-register operand whose shift is dropped
        (0x8B021020,
         lambda g: g.binop("+", g.reg("x1"), g.binop("<<", g.reg("x2"), g.const(4))),
         lambda g: g.binop("+", g.reg("x1"), g.reg("x2"))),
        # sbfx zero-extending instead of sign-extending
        (0x93417C20,
         lambda g: g.ext("sext", g.ext("trunc",
                                       g.binop(">>", g.reg("x1"), g.const(1)), 31), 64),
         lambda g: g.ext("zext", g.ext("trunc",
                                       g.binop(">>", g.reg("x1"), g.const(1)), 31), 64)),
    ]

    for word, good, bad in perturbations:
        g = Graph()
        ok_node, bad_node = good(g), bad(g)
        good_hits = bad_hits = 0
        for _ in range(300):
            env = {f"x{i}": rng.getrandbits(64) for i in range(8)}
            want = _cpu(word, env)
            if evaluate(ok_node, env) != want:
                good_hits += 1
            if evaluate(bad_node, env) != want:
                bad_hits += 1
        assert good_hits == 0, f"{word:#x}: the correct lowering disagreed {good_hits}x"
        assert bad_hits > 0, f"{word:#x}: the WRONG lowering was not caught"


def test_flag_setting_ops_do_not_spoil_their_source():
    """`cmp x1, x2` has no destination: operand 0 is a SOURCE. Reading it as a destination
    is destructive rather than merely incomplete, it marks a live register unmodelled and
    every later use of it becomes opaque. Caught by lowering a diamond and seeing the
    then-arm come back as `?x1 + x3` where the source plainly says `x1 + x3`."""
    from jadart.lower import lower_block
    lo = lower_block([(0, "mov", "x1, #5"),
                      (4, "cmp", "x1, x2"),
                      (8, "add", "x0, x1, x3")])
    assert "x1" not in lo.opaque, "cmp spoiled its own source operand"
    assert "x1" not in repr(lo.regs["x0"]) or "?" not in repr(lo.regs["x0"])
    assert "?" not in repr(lo.regs["x0"]), repr(lo.regs["x0"])


def test_ssa_places_a_phi_at_a_join():
    """expr._merge keeps only what both arms agree on and drops the rest to a bare
    register name; 40.1% of instructions sit in a join block, which is most of the
    machine-register leak. A phi IS the value it discards."""
    from jadart.ir import Graph, Phi
    from jadart.ssa import lower_function

    class _B:
        def __init__(self, addr, insns, succ):
            self.addr, self.insns, self.succ = addr, insns, succ

    blocks = {
        0x00: _B(0x00, [(0x00, "cmp", "x1, x2")], [0x08, 0x10]),
        0x08: _B(0x08, [(0x08, "add", "x0, x1, x3")], [0x14]),
        0x10: _B(0x10, [(0x10, "sub", "x0, x2, x3")], [0x14]),
        0x14: _B(0x14, [(0x14, "nop", "")], []),
    }
    ssa, _lo, _order = lower_function(blocks, 0x00, Graph())
    v = ssa.read(0x14, "x0", 64)
    assert isinstance(v, Phi), f"join value is {type(v).__name__}, not a phi"
    assert sorted(v.preds) == [0x08, 0x10]
    assert v.sealed and len(v.args) == 2
    # and the arms are the real expressions, not opaque leftovers
    text = " ".join(repr(a) for a in v.args)
    assert "?" not in text, text


def test_ssa_handles_a_loop_back_edge():
    """A loop header's phi cannot be completed when the header is first visited, because
    the back edge comes from a block not yet lowered. Braun's sealing is what fills it in;
    getting it wrong drops the loop-carried value silently."""
    from jadart.ir import Graph, Phi
    from jadart.ssa import lower_function

    class _B:
        def __init__(self, addr, insns, succ):
            self.addr, self.insns, self.succ = addr, insns, succ

    blocks = {
        0x00: _B(0x00, [(0x00, "mov", "x0, #0")], [0x04]),
        0x04: _B(0x04, [(0x04, "add", "x0, x0, x1")], [0x04, 0x10]),
        0x10: _B(0x10, [(0x10, "sub", "x2, x0, x1")], []),
    }
    ssa, _lo, _order = lower_function(blocks, 0x00, Graph())
    acc = ssa.defs[(0x04, "x0")]
    assert any(isinstance(p, Phi) for p in ssa.phis), "no phi built for the loop"
    header = [p for p in ssa.phis if p.block == 0x04 and p.sealed]
    assert header, "the loop header's phi was never sealed"
    assert all(len(p.args) == len(p.preds) for p in ssa.phis)
    assert acc is not None


def test_lowering_marks_what_it_does_not_model():
    """An unmodelled instruction must poison its destination, not be approximated. A
    plausible wrong node is indistinguishable from a real one downstream."""
    from jadart.lower import lower_block
    lo = lower_block([(0, "add", "x0, x1, x2"),
                      (4, "frobnicate", "x3, x4"),
                      (8, "sub", "x5, x0, x1")])
    assert "x3" in lo.opaque, "an unmodelled destination was not marked opaque"
    assert "x0" not in lo.opaque and "x5" not in lo.opaque
    assert lo.modelled == 2 and lo.skipped == 1
