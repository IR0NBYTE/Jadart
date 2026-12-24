#!/usr/bin/env python3
"""Whole functions of a real binary: the printed tier 3 text against an emulated CPU.

`tools/irfuzz.py` scores generated code and `tools/pbfuzz.py` one block of it. Neither
runs what `lift_function` prints for a real function from its first line to its return,
so a decision made over the whole body (a fold across a join, a name kept over a call,
a test joined to the one before it) is checked by no execution. This tool does that.

One run takes one function and one seed:

  * THE MACHINE. The function's own bytes run in unicorn from its entry. Memory is a
    pseudo-random image made on demand from the seed, in which a field holds a small
    Smi or a pointer to one of a few objects, so that two registers often hold the
    same object and a store through one is seen through the other. A call is not run:
    the registers and the outgoing words are recorded, the result register gets a
    seeded value, every register a call may destroy gets garbage, and a call that may
    run Dart code rewrites fields of those objects.
  * THE TEXT. The lines `lift_function` printed are parsed and interpreted over the
    same image: a bare register is the value the function came in with, `tN` is what
    the text last assigned it, a call takes the same seeded result.

WHAT IS COMPARED: every store outside the frame (address, width, value), every call
(which one, and each argument the text prints against the register or the outgoing
word the lifter read it from), and how the run ends (the value returned, or the throw).
Stores are compared as the bytes each side wrote between two calls, since the text may
print two stores to different addresses in either order.

THREE OUTCOMES, counted apart, as pbfuzz counts them. AGREED: the text ran to its end
and nothing differed. DISAGREED: the text made a claim the machine contradicts.
UNDECIDED: this tool could not read a line, the text declined (`x4_unknown`, `?`, a
line kept as an instruction), or the machine left what is modelled. An undecided run
says nothing about the lifter. A value the text does not state is OPAQUE: a store or
an argument of it is not scored, and a test of it makes the run undecided.

WHAT THE TEXT LEAVES OPEN, and how it is read here:

  * `.field_0x8` is eight bytes or four (docs/output.md). The width is the one the
    machine used at that address in this run, else the only width the function's rows
    use at that offset, else the run is undecided.
  * A four byte field read stands for the word and for the pointer decompressed from
    it. Its upper half is unknown here: `==` on it compares 32 bits, a store or an
    argument of it is scored in 32 bits, and a signed test of it is undecided.
  * A Smi a register holds tagged prints as the value it tags where it is stored,
    passed or returned (`V.smi`). An argument is held to the reading the lifter took.
    A store and a return do not say which they are, so there the tagged word agrees
    too and is counted apart, "as a Smi": a value wrong by exactly that shift in a
    store or a return is not reported.
  * A double prints as a word does: `a.field_0x28 -= b.field_0x28` may be an `fsub`.
    A value is a double here where it came from one: a d register the function came
    in with, a field every row loads into a d register, a literal with a point, or
    what an operation on doubles made. Sums, products, tests, `isNaN`, `isInfinite`,
    `isFinite`, `float32`, `.toDouble()` and `.toInt()` of those are computed as the
    CPU computes them and a store of one is scored. A NaN result is opaque, an
    argument and a result in a d register are not scored, and a double beside a
    word is undecided. A frame word every row loads into a d register is a double
    too. Before Dart 3.4 every argument is pushed, an unboxed double among them:
    a word a d register pushed is scored where the text's value is a double, and
    counted apart, "arguments that are doubles", where it is not known to be one.
  * A literal double is the raw double where the rows store a d register. Stored
    from a w register, or handed on in an x register or a pushed word, it is a
    reference to the pool's box of it: the machine's word must be a slot of the
    pool whose object is a Double of that value.
  * `const X{...}`, a const Closure, a Type and a TypeArguments are printed only
    where one object of the pool has that text, so each is read as the slot that
    prints it. One no slot prints is undecided.
  * `a[i]` is element i (docs/output.md), and states neither the element's width nor
    where element 0 is. Both are the machine's: the access is the one of this run
    that index i reaches at a width and a data offset the function's rows use. An
    index that reaches no access of the machine's is a disagreement, two that fit
    are undecided, and so is an index the image gave a pointer for where the
    compiler proves a Smi.
  * The text prints no spill. A read of a frame slot is what the machine last wrote
    there before the call the text is past, or what the text itself stored later.
  * `new X()` is a call of an allocation stub, and also an allocation the rows make
    inline. The second is no call of the machine's: the run is undecided.

WHICH CALL IS WHICH. The text carries no address, so the k-th call the text makes is
held against the k-th call the machine makes, and the name the lifter printed for that
call site has to end the callee the text spells. The lifter is watched as it lifts to
learn, for each call site, the name it printed and where it read each argument from.
That is the only thing taken from the lifter beside its text.

WHAT IT CANNOT SEE. A run is undecided at `await`, at a line kept as an instruction
other than a jump through a register, at an element of the pool or one that may be a
double, at a conversion that rounds another way than towards zero, and where an
integer needs a Mint: `strip_boilerplate` cuts that
half of a box, so the text makes no claim about an integer of more than 31 bits. A
call's effect is a model: fields of the few objects of the image change, nothing else.
The names a snapshot gives fields and selectors are left out of the lift, since
`x.name` would not say whether it is a load or a call. x86_64 is not run.

Usage:
  python tools/fncheck.py libapp.so --step 10 --trials 4
  python tools/fncheck.py libapp.so --only 0x13d154 -v
Exit code 1 if any run disagreed.
"""
import argparse
import collections
import math
import os
import random
import re
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

M64 = (1 << 64) - 1
M32 = (1 << 32) - 1
HEAP = 7 << 32
STACK = 0x60000000
STKSZ = 0x8000
RETAT = 0x50000000
THR = HEAP + 0x40000000
PP = HEAP + 0x50000000
DTAB = HEAP + 0x60000000
NULLP = HEAP + 0x200001
TRUE, FALSE = NULLP + 0x20, NULLP + 0x30
OBJ = [HEAP + 0x100000 + 0x100 * i + 1 for i in range(6)]
#: Every register Dart code may hold a value in, less the ones with a role. Compiled
#: Dart saves none of them, so a call to it may destroy each
#: (constants_arm64.h:550-551, kDartAvailableCpuRegs).
DESTROYED = [i for i in range(26) if i not in (15, 18, 21, 22)]
ARG_REGS = ("x1", "x2", "x3", "x5", "x6", "x7")
#: How far the machine runs before the run is given up.
BUDGET = 20000
STEPS = 200000


class Undecided(Exception):
    """This run says nothing: the tool or the text does not state enough."""


class Bad(Exception):
    """The text made a claim the machine contradicts."""


def _mix(seed, a):
    x = (seed * 0x9E3779B97F4A7C15 + a * 0xBF58476D1CE4E5B9
         + 0x632BE59BD9B4E019) & M64
    x ^= x >> 31
    x = (x * 0x94D049BB133111EB) & M64
    x ^= x >> 29
    return (x >> 16) & M32


class Image:
    """The cells a run starts from, by address, and what was written since."""

    def __init__(self, seed):
        self.seed, self.w, self.pages, self.code = seed, {}, {}, None

    def cell8(self, at):
        if THR + 0x30 <= at < THR + 0x50:
            return 0            # the stack limit of each release: never reached
        h = _mix(self.seed, at)
        if h & 3 == 0:
            return ((h >> 8) & 0xff) << 1
        return OBJ[h % 6] if h & 8 else HEAP + 0x100000 + ((h >> 4) & 0xff8) + 1

    def cell4(self, at):
        h = _mix(self.seed, at)
        if h & 3 == 0:
            return ((h >> 8) & 0x3f) << 1
        if h & 3 == 1:
            return OBJ[(h >> 4) % 6] & M32
        if h & 3 == 2:
            return (NULLP, TRUE, FALSE, NULLP)[(h >> 4) & 3] & M32
        return 0x100000 + ((h >> 4) & 0xff8) + 1

    def page(self, base):
        p = self.pages.get(base)
        if p is not None:
            return p
        code = self.code
        if code is not None and code[0] <= base < code[0] + len(code[1]):
            p = code[1][base - code[0]:base - code[0] + 0x1000]
        elif (THR <= base < THR + 0x10000 or PP <= base < PP + 0x100000
              or STACK <= base < STACK + STKSZ or DTAB <= base < DTAB + 0x100000):
            p = struct.pack("<512Q", *[self.cell8(base + 8 * i) for i in range(512)])
        else:
            p = struct.pack("<1024I", *[self.cell4(base + 4 * i) for i in range(1024)])
        self.pages[base] = p
        return p

    def load(self, a, size):
        """The bytes at `a` as a number, or None where one of them is not known."""
        out = 0
        for i in range(size):
            b = self.w.get(a + i, -1)
            if b is None:
                return None
            if b < 0:
                b = self.page((a + i) & ~0xfff)[(a + i) & 0xfff]
            out |= b << (8 * i)
        return out

    def store(self, a, size, v, known=None):
        """`known` is how many low bytes of `v` are stated; the rest are unknown."""
        known = size if known is None else known
        for i in range(size):
            self.w[a + i] = (v >> (8 * i)) & 0xff if i < known else None

    def clobber(self, k):
        """What the k-th call may do to the heap: new words in fields of the objects
        the run uses."""
        out = []
        for i, o in enumerate(OBJ):
            for off in range(3, 0x40, 4):
                h = _mix(self.seed ^ 0x5bd1e995, (k << 16) + (i << 8) + off)
                if h & 1:
                    out.append((o + off, self.cell4(h)))
        return out


def call_result(seed, k):
    """The two words the k-th call hands back."""
    r = random.Random(seed * 1000003 + k)

    def pick():
        p = r.random()
        if p < 0.4:
            return r.choice(OBJ)
        if p < 0.65:
            return r.choice((NULLP, TRUE, FALSE))
        return r.randrange(0, 64) << 1
    return pick(), pick()


# -- the lifter, watched ------------------------------------------------------

class Watch:
    """What the lifter printed at each call site: the name, and where it read each
    argument of the list it printed. It wraps methods of `jadart.expr` for the length
    of one lift and puts them back, so nothing else in the process sees it."""

    def __init__(self, expr):
        self.expr = expr
        self.sites = {}
        self.graph = None
        self.lifter = None
        self.saved = None

    def __exit__(self, *exc):
        lifter_cls = self.expr.Lifter
        for name, was in self.saved.items():
            setattr(self.expr if name == "tier3_graph" else lifter_cls, name, was)
        self.saved = None

    def __enter__(self):
        expr, watch = self.expr, self
        lifter_cls = expr.Lifter
        self.sites, self.graph = {}, None
        self.saved = {name: lifter_cls.__dict__[name] for name in (
            "__init__", "_call_args", "_indirect_args", "_stc_result", "_list_text")}
        self.saved["tier3_graph"] = expr.tier3_graph

        class Called(list):
            def __init__(self, owner):
                super().__init__()
                self.owner = owner

            def append(self, item):
                watch.note(self.owner, name=item[0], kind=item[1])
                super().append(item)

        init = lifter_cls.__init__

        def __init__(self, *a, **k):
            init(self, *a, **k)
            self.called = Called(self)
            watch.lifter = self
        lifter_cls.__init__ = __init__

        direct = lifter_cls._call_args

        def _call_args(self, target, st, pushed, plan):
            watch.vals = None
            text = direct(self, target, st, pushed, plan)
            if text != "..." and watch.vals is not None:
                watch.note(self, args=watch.where(st, pushed, watch.vals), recv=None)
            return text
        lifter_cls._call_args = _call_args

        indirect = lifter_cls._indirect_args

        def _indirect_args(self, st, pushed, plan, recv):
            watch.vals = None
            base, text = indirect(self, st, pushed, plan, recv)
            at = recv
            if isinstance(recv, int) and pushed:
                at = ("s", recv)
            elif isinstance(recv, str):
                at = ("r", recv)
            args = None
            if text is not None and watch.vals is not None:
                args = watch.where(st, pushed, watch.vals)
            watch.note(self, args=args, recv=at if base is not None else None)
            return base, text
        lifter_cls._indirect_args = _indirect_args

        answers = lifter_cls._stc_result

        def _stc_result(self, tgt):
            res = answers(self, tgt)
            if res is not None:
                watch.note(self, res=res)
            return res
        lifter_cls._stc_result = _stc_result

        spell = lifter_cls._list_text

        def _list_text(vals, names):
            watch.vals = list(vals)
            return spell(vals, names)
        lifter_cls._list_text = staticmethod(_list_text)

        graph = expr.tier3_graph

        def tier3_graph(*a, **k):
            watch.graph = graph(*a, **k)
            watch.sites = {}
            return watch.graph
        expr.tier3_graph = tier3_graph
        return self

    def note(self, lifter, **what):
        at = getattr(lifter, "_here", None)
        if at is not None:
            self.sites.setdefault(at, {}).update(what)

    @staticmethod
    def where(st, pushed, vals):
        """For each value of a printed list, the register or the outgoing word the
        lifter read it from, or None where that is not seen."""
        out = []
        n = len(pushed) if pushed else 0
        for v in vals:
            loc = None
            for j in range(n):
                if pushed[j] is v:
                    loc = ("s", 8 * (n - 1 - j))
                    break
            if loc is None:
                for r in ARG_REGS:
                    held = st.reg.get(r)
                    if held is v or held is None and v.text == r:
                        loc = ("r", r)
                        break
            out.append(loc and loc + (bool(v.smi),))
        return out

    def by_row(self):
        """The sites by the address of the machine's row: a copied block's rows have
        addresses of their own (`_copy_tails`)."""
        origin = getattr(self.graph, "origin", None) or {}
        out = {}
        for at, rec in self.sites.items():
            if "name" in rec:
                out.setdefault(origin.get(at, at), []).append(rec)
        return out


# -- the machine --------------------------------------------------------------

#: Where a double decides a branch or is turned into a word. The text spells a double
#: as it spells a word, so past one of these it cannot be followed.
def row_doubles(ann):
    """The calls whose result the rows read out of d0: {address: True or None}.

    The text names what a call hands back and does not say which register held it.
    The rows do: the first row past the call to touch d0 reads it, and none before
    it reads the x0 the call left. Where a branch or another call comes first the
    answer is None, not known."""
    out, rows = {}, list(ann)
    for i, r in enumerate(rows):
        if r[1] not in ("bl", "blr"):
            continue
        x0_gone = False
        for a, mn, op, *_ in rows[i + 1:]:
            if mn in ("bl", "blr", "ret", "br", "b") or mn.startswith(
                    ("b.", "cb", "tb")):
                if re.search(r"\b[dvq]0\b", op) is None:
                    out[r[0]] = None
                break
            first, _, rest = op.partition(",")
            write = mn not in ("str", "stur", "stp", "fcmp", "cmp", "tst")
            read = rest if write else op
            if re.search(r"\b[dvq]0\b", read):
                out[r[0]] = True
                break
            if write and re.search(r"\b[dvq]0\b", first):
                break
            if not x0_gone and re.search(r"\b[xw]0\b", read):
                break                       # the result is the one in x0
            x0_gone = x0_gone or write and re.search(r"\b[xw]0\b", first) is not None
    return out


def row_elems(ann):
    """(the (displacement, width) pairs an element's access is made with, whether an
    element may be a double, the pairs of every other access) in this body: what
    `a[i]` can mean there. An element's access is one off an address an `add` with
    a shifted or extended register made, or the register-offset form, whose
    displacement is 0. A register is taken as one address over the whole body, which
    it need not be: where two fit, the run is undecided."""
    pairs, plain, fp, made, low = set(), set(), False, set(), {}
    for row in ann:
        m = _MEMOP.search(row[2])
        if m is not None and row[1].startswith(("ldr", "ldur", "str", "stur")):
            # Element 0 is at the lowest displacement the rows use off an address:
            # an access further on is `a[i + 1]`.
            at = int(m.group(2), 0)
            low[m.group(1)] = min(low.get(m.group(1), at), at)
    for row in ann:
        mn, op = row[1], row[2]
        ops = [o.strip() for o in op.split(",")]
        if mn == "add" and len(ops) >= 4:
            made.add(ops[0])
        if not mn.startswith(("ldr", "ldur", "str", "stur")):
            continue
        width = _WIDTH.get(mn, {"b": 1, "h": 2}.get(mn[-1], 4 if ops[0][:1] == "w"
                                                    else 8))
        m = _MEMOP.search(op)
        if m is not None and m.group(1) not in ("x15", "x26", "x27", "x29", "sp"):
            if ops[0][:1] in "xw":
                plain.add((int(m.group(2), 0), width))
        if m is not None and m.group(1) in made:
            at = low[m.group(1)]
        elif m is None and (re.search(r"\[\w+, [xw]\d+", op)
                            or (bare := re.search(r"\[(\w+)\]", op)) and (
                                bare.group(1) in made)):
            at = 0                  # `[xB, xI]`, and `[xD]` off an element's address
        else:
            continue
        if ops[0][:1] not in "xw":
            fp = True
        else:
            pairs.add((at, width))
    return tuple(sorted(pairs)), fp, tuple(sorted(plain - pairs))


#: Conversions the text spells as a call (`floor`, `ceil`, `round`) or keeps raw.
_FP_ROUNDS = frozenset({"fcvtzu", "fcvtms", "fcvtmu", "fcvtps", "fcvtpu", "fcvtns",
                        "fcvtas", "fcvtau"})
_MEMOP = re.compile(r"\[(\w+), #(-?0x[0-9a-f]+|-?\d+)\]")
_WIDTH = {"ldrb": 1, "ldurb": 1, "ldrsb": 1, "ldursb": 1, "ldrh": 2, "ldurh": 2,
          "ldrsh": 2, "ldursh": 2, "ldrsw": 4, "ldursw": 4}


def row_widths(ann):
    """The widths the function's loads use at each displacement off a register that
    has no role: what `.field_0xN` can mean in this body."""
    out = collections.defaultdict(set)
    for row in ann:
        mn, op = row[1], row[2]
        if not mn.startswith(("ldr", "ldur", "ldp")):
            continue
        m = _MEMOP.search(op)
        if m is None or m.group(1) in ("x15", "x26", "x27", "x29", "sp"):
            continue
        first = op.split(",")[0].strip()
        width = _WIDTH.get(mn, 4 if first.startswith("w") else 8)
        disp = int(m.group(2), 0)
        if first[0] == "d" and mn in ("ldr", "ldur"):
            width = "d"             # a double
        elif first[0] not in "wx":
            width = "fp"            # a single or a vector: no number this tool has
        out[disp].add(width)
        if mn == "ldp" and width not in ("fp", "d"):
            out[disp + width].add(width)
    return out


def row_frame_doubles(ann):
    """The displacements off x29 that every load of the function reads into a d
    register: a frame word that can only be a double, as `row_widths` has it for a
    field. An unboxed double argument is one, `ldr d0, [fp, #16]`."""
    seen = collections.defaultdict(set)
    for row in ann:
        mn, op = row[1], row[2]
        m = _MEMOP.search(op) if mn in ("ldr", "ldur", "ldp") else None
        if m is None or m.group(1) != "x29":
            continue
        first, disp = op.split(",")[0].strip(), int(m.group(2), 0)
        seen[disp].add(first[0] == "d" and mn != "ldp")
        if mn == "ldp":
            seen[disp + 8].add(False)
    return frozenset(d for d, kinds in seen.items() if kinds == {True})


class Machine:
    """One function's bytes in unicorn, and the trace of a run."""

    def __init__(self, image, cr, ann, sites, entry, expr, held=None):
        import unicorn
        from unicorn import arm64_const as c
        self.uc_mod, self.c = unicorn, c
        # A call of a C function of the runtime: `str TMP, [THR, #vm_tag]; blr TMP`
        # (LeafRuntimeScope::Call, assembler_arm64.cc:1841-1857). C code gives x19 to
        # x28 back, and compiled code keeps a value in x19 across such a call.
        rows = list(ann)
        self.leaf = {r[0] for prev, r in zip(rows, rows[1:])
                     if r[1] == "blr" and prev[1] == "str"
                     and prev[2].split(",")[0].strip() == r[2].strip()
                     and "[x26," in prev[2]}
        # A double the rows load from the pool prints as the literal it is, so the
        # image holds the snapshot's word there and not a seeded one.
        self.pool_doubles = {}
        far = {}
        for r in ann:
            # `add x17, x27, #0xb, lsl #12; ldr d0, [x17, #0xc50]` past 0x8000
            m = re.fullmatch(r"(x\d+), x27, #(0x[0-9a-f]+|\d+)(, lsl #12)?", r[2])
            if r[1] == "add" and m:
                far = {m.group(1): int(m.group(2), 0) << (12 if m.group(3) else 0)}
                continue
            m = re.fullmatch(r"d\d+, \[(x\d+)(?:, #(0x[0-9a-f]+|\d+))?\]", r[2])
            base = 0 if m and m.group(1) == "x27" else far.get(m.group(1)) if m else None
            far = {}
            if base is None or held is None or r[1] != "ldr":
                continue
            off = base + int(m.group(2) or "0", 0)      # `[x17]` is the slot itself
            idx = held.index(off)
            if idx is not None and held.fr.pool[idx][0] == "imm":
                self.pool_doubles[off] = held.fr.pool[idx][1] & M64
        self.lo, self.hi = cr.pc_offset, cr.pc_offset + cr.size
        self.code = bytes(image.text[self.lo:self.hi])
        self.rows = {r[0]: r for r in ann}
        # Rows that write the result of a double, `fadd d0, ...` or `mov v0.16b, ...`,
        # and rows that write x0. A `ret` after the first kind hands back a double.
        self.into0 = {}
        for r in ann:
            first = r[2].split(",")[0].strip().split(".")[0]
            if r[1].startswith(("st", "cmp", "fcmp", "b", "tb", "cb")):
                continue
            if first in ("d0", "v0", "q0", "s0"):
                self.into0[r[0]] = True
            elif first in ("x0", "w0"):
                self.into0[r[0]] = False
        self.sites, self.entry, self.expr = sites, entry, expr
        self.xr = [getattr(c, f"UC_ARM64_REG_X{i}") for i in range(29)] + [
            c.UC_ARM64_REG_X29, c.UC_ARM64_REG_X30]

    def run(self, seed):
        """(entry registers, image, segments, facts). A segment is (stores, end): the
        stores outside the frame up to a call or to the end of the run."""
        u, c, xr, expr = self.uc_mod, self.c, self.xr, self.expr
        rng = random.Random(seed)
        img = Image(seed)
        uc = u.Uc(u.UC_ARCH_ARM64, u.UC_MODE_ARM)
        base = self.lo & ~0xfff
        size = ((self.hi + 0xfff) & ~0xfff) - base
        uc.mem_map(base, size)
        uc.mem_write(self.lo, self.code)
        img.code = (base, bytes(uc.mem_read(base, size)))
        uc.mem_map(RETAT, 0x1000)
        mapped = set()

        def need(a):
            p = a & ~0xfff
            if p in mapped or base <= p < base + size or p == RETAT:
                return True
            if p >> 48:
                return False
            uc.mem_map(p, 0x1000)
            uc.mem_write(p, img.page(p))
            mapped.add(p)
            return True

        def pick():
            if rng.random() < 0.55:
                return rng.choice(OBJ)
            if rng.random() < 0.15:
                return NULLP
            if rng.random() < 0.7:
                return rng.randrange(0, 64) << 1
            return HEAP + 0x100000 + rng.randrange(0, 0x200) * 8 + 1

        regs = {f"x{i}": pick() for i in range(31)}
        sp = STACK + STKSZ // 2
        regs.update(x15=sp, x22=NULLP, x26=THR, x27=PP, x28=HEAP >> 32,
                    x29=sp + 0x80, x30=RETAT, x21=DTAB, x18=0)
        for i in range(31):
            uc.reg_write(xr[i], regs[f"x{i}"])
        g = random.Random(seed * 31 + 7)
        some = (0.0, -0.0, 1.0, -1.0, 0.5, 2.0, 3.0, 255.0, 1e9, -2.5, 1e300, 5e-324,
                float("inf"), float("-inf"), float("nan"), 4294967296.0, 9.3e18)
        for i in range(32):
            bits = (g.getrandbits(64) if g.random() < 0.2
                    else D.of(g.choice(some)).bits)
            regs[f"d{i}"] = bits
            uc.reg_write(c.UC_ARM64_REG_D0 + i, bits)
        uc.reg_write(c.UC_ARM64_REG_SP, STACK + STKSZ - 0x100)
        segs, stores = [], []
        st = {"n": 0, "end": None, "fp": None, "last": None, "calls": 0,
              "double": False}
        frame, reads = collections.defaultdict(list), collections.defaultdict(set)
        # Which bytes of the stack a d or q register wrote last, and for each call
        # the outgoing words that are such bytes: before Dart 3.4 every argument is
        # pushed, an unboxed double among them.
        fpu, fp_words = {}, {}

        def close(end):
            segs.append((list(stores), end))
            stores.clear()

        def stop(end):
            st["end"] = end
            close(end)
            uc.emu_stop()

        def on_unmapped(uc, access, addr, sz, value, ud):
            return need(addr) and need(addr + sz - 1)

        def on_write(uc, access, addr, sz, value, ud):
            if STACK <= addr < STACK + STKSZ:
                row = self.rows.get(st["last"], (0, "", "", ""))
                for i in range(sz):
                    frame[addr + i].append((len(segs), (value >> (8 * i)) & 0xff))
                    fpu[addr + i] = row[2][:1] not in ("x", "w")
            else:
                # A store of a d or q register is of a double, which the text spells
                # as it spells a word: there, but not scored.
                row = self.rows.get(st["last"], (0, "", "", ""))
                # "fp" for a store from a d or an s register, which is as true as True.
                known = "fp" if row[2][:1] in ("d", "s") else row[2][:1] in ("x", "w")
                stores.append((addr, sz, value & ((1 << (8 * sz)) - 1), known))

        def on_read(uc, access, addr, sz, value, ud):
            reads[addr].add(sz)

        def call(addr, tail):
            k = st["calls"]
            st["calls"] += 1
            sp = uc.reg_read(xr[15])
            words = bytes(uc.mem_read(sp, 8 * 32))
            fp_words[k] = frozenset(o for o in range(0, 8 * 32, 8) if fpu.get(sp + o))
            now = [uc.reg_read(r) for r in xr]
            row = self.rows.get(addr, (addr, "", "", ""))
            name = row[3].split("-> ", 1)[1].strip() if "-> " in row[3] else ""
            stub = expr._stub_of(row[3]) if row[1] == "bl" else None
            # A stub the lifter knows to run nothing of the program leaves the heap
            # as it is (`_runs_dart`); any other call may write any field.
            dart = stub is None or expr._runs_dart(name)
            close(("call", addr, now, words, k, dart, tail))
            st["double"] = False    # the callee's result, which the text names whole
            return k, dart

        def on_code(uc, addr, sz, ud):
            st["n"] += 1
            if st["n"] > BUDGET:
                return stop(("und", "the machine ran past its budget"))
            if addr == RETAT:
                return stop(("ret", uc.reg_read(xr[0]), uc.reg_read(xr[1]),
                             st["double"]))
            if not self.lo <= addr < self.hi:
                # The lifter notes a jump out of the function at the jump or at the
                # row before it, where the walk stood when it printed the call.
                last = st["last"]
                at = next((a for a in (last, last - 4) if any(
                    r.get("kind") in ("tail", "alloc") for r in self.sites.get(a, ())
                )), None) if last is not None else None
                if at is not None and self.rows[last][1] in ("b", "br"):
                    k, _ = call(at, True)
                    return stop(("ret",) + call_result(seed, k))
                if last is not None and self.rows[last][1] == "br":
                    return stop(("jump", addr))
                return stop(("und", "the machine left the function"))
            st["last"] = addr
            if addr in self.into0:
                st["double"] = self.into0[addr]
            row = self.rows.get(addr)
            if row is None:
                return stop(("und", "an address that is no row"))
            mn, op = row[1], row[2]
            if st["fp"] is None and mn == "mov" and op.replace(" ", "") == "x29,x15":
                st["fp"] = uc.reg_read(xr[15])
            if mn in ("bl", "blr"):
                if addr not in self.sites:
                    stub = expr._stub_of(row[3]) if mn == "bl" else None
                    if mn == "bl" and "_iso_stub_AllocateMint" in row[3]:
                        # The slow half of a box. `strip_boilerplate` cuts it and
                        # the text names the integer, so an integer of more than 31
                        # bits is an input the text makes no claim about. Compiled
                        # code past the box may also read the result as the Smi its
                        # types say it is (`add x23, x4, w2, sxtw #1`).
                        return stop(("und", "an integer that needs a Mint"))
                    if stub is None or stub[0] != "suppress":
                        return stop(("und", "a call the text does not print"))
                    # The shared stubs give the registers back but for the ones
                    # `_call_forgets` lists (stub_code_compiler_arm64.cc,
                    # GenerateSharedStub); the instance stays in x0.
                    g = random.Random(seed * 7919 + addr)
                    for r in sorted(expr._call_forgets(mn, row[3]) - {"x0"}):
                        if r[0] == "x":
                            uc.reg_write(xr[int(r[1:])], g.getrandbits(64))
                    st["skip"] = addr + 4
                    return uc.emu_stop()
                k, dart = call(addr, False)
                g = random.Random(seed * 7919 + addr)
                for i in DESTROYED:
                    word = g.getrandbits(64)
                    if i < 19 or addr not in self.leaf:
                        uc.reg_write(xr[i], word)
                uc.reg_write(xr[30], g.getrandbits(64))
                a, b = call_result(seed, k)
                # A subtype test cache stub answers in a register of its own
                # (TypeTestABI::kSubtypeTestCacheResultReg), which the lifter names.
                res = next((r["res"] for r in self.sites[addr] if r.get("res")), "x0")
                uc.reg_write(xr[int(res[1:])], a)
                if res == "x0":
                    uc.reg_write(xr[1], b)
                    # A callee that returns a double returns it in d0, and the text
                    # names the result whole: the same bits, so a store of it agrees.
                    uc.reg_write(c.UC_ARM64_REG_D0, a)
                if dart:
                    for at, v in img.clobber(k):
                        need(at)
                        uc.mem_write(at, struct.pack("<I", v))
                uc.reg_write(c.UC_ARM64_REG_NZCV, g.getrandbits(4) << 28)
                st["skip"] = addr + 4
                return uc.emu_stop()
            if mn in ("brk", "udf"):
                return stop(("trap", addr))
            if mn in _FP_ROUNDS or mn in ("fmov", "umov") and (
                    op[:1] in "xw" and re.search(r"\b[dsv]\d", op)):
                return stop(("und", "a double rounded to an integer or made a word"))

        uc.hook_add(u.UC_HOOK_MEM_UNMAPPED, on_unmapped)
        uc.hook_add(u.UC_HOOK_MEM_WRITE, on_write)
        uc.hook_add(u.UC_HOOK_MEM_READ, on_read)
        uc.hook_add(u.UC_HOOK_CODE, on_code)
        for p in range(STACK, STACK + STKSZ, 0x1000):
            need(p)
        for off, word in self.pool_doubles.items():
            need(PP + off)
            need(PP + off + 7)
            uc.mem_write(PP + off, struct.pack("<Q", word))
            for a in range(PP + off, PP + off + 8):
                page = bytearray(img.page(a & ~0xfff))
                page[a & 0xfff] = (word >> (8 * (a - PP - off))) & 0xff
                img.pages[a & ~0xfff] = bytes(page)
        pc = self.entry
        try:
            while st["end"] is None:
                st.pop("skip", None)
                uc.emu_start(pc, 0)
                if "skip" in st:
                    pc = st["skip"]
                elif st["end"] is None:
                    stop(("und", "the machine stopped"))
        except u.UcError as e:
            if st["end"] is None:
                st["end"] = ("und", f"the machine faulted: {e}")
                close(st["end"])
        fp = st["fp"] if st["fp"] is not None else regs["x29"]
        return regs, img, segs, {"fp": fp, "frame": frame, "reads": reads,
                                 "framed": st["fp"] is not None,
                                 "fp_words": fp_words}


# -- the text -----------------------------------------------------------------

class W:
    """A word whose upper half is not stated: a four byte field, read. `at` is the
    address it is when it is used as one, the pointer decompressed from it, which an
    offset added to it moves without wrapping at 32 bits."""
    __slots__ = ("lo", "at")

    def __init__(self, lo, at=None):
        self.lo = lo & M32
        self.at = (HEAP | self.lo) if at is None else at & M64

    def __repr__(self):
        return f"W({self.lo:#x})"


class Pair:
    """What a call handed back, in two registers."""
    __slots__ = ("a", "b")

    def __init__(self, a, b):
        self.a, self.b = a, b

    def __repr__(self):
        return f"Pair({self.a:#x}, {self.b:#x})"


class D:
    """A double, by its 64 bits. The text spells one as it spells a word, so a value
    is a double here only where it came from one: a d register the function came in
    with, a field every row loads into a d register, a literal with a point, or what
    an operation on doubles made."""
    __slots__ = ("bits", "lit")

    def __init__(self, bits, lit=False):
        self.bits = bits & M64
        # A literal of the text. As an object it is the pool's box of that double.
        self.lit = lit

    @classmethod
    def of(cls, x):
        return cls(struct.unpack("<Q", struct.pack("<d", x))[0])

    @property
    def f(self):
        return struct.unpack("<d", struct.pack("<Q", self.bits))[0]

    @property
    def nan(self):
        return self.bits & 0x7ff0000000000000 == 0x7ff0000000000000 and (
            self.bits & 0xfffffffffffff != 0)

    def __repr__(self):
        return f"D({self.f!r})"


def _fp(op, a, b):
    """`a op b` on two doubles as the CPU computes it, or OPAQUE where the result is a
    NaN, whose bits this tool does not predict."""
    x, y = a.f, b.f
    try:
        r = {"+": lambda: x + y, "-": lambda: x - y, "*": lambda: x * y,
             "/": lambda: x / y}[op]()
    except ZeroDivisionError:
        if x == 0 or x != x:
            return OPAQUE
        neg = (a.bits ^ b.bits) >> 63
        r = float("-inf") if neg else float("inf")
    return OPAQUE if r != r else D.of(r)


class Opaque:
    def __repr__(self):
        return "OPAQUE"


OPAQUE = Opaque()

_TOKEN = re.compile(r"""\s*(?:
    (?P<num>0x[0-9a-fA-F]+|\d+\.\d+(?:e[-+]?\d+)?|\d+)
  | (?P<str>"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')
  | (?P<op>\.\.\.|>>>=?|<<=?|>>=?|u<=|u>=|u<(?![\w=])|u>(?![\w=])|<=|>=|==|!=|&&|\|\|
        |~/|\[\]=|\[\]|[-+*&|^]=|[-+*/%&|^~!<>()\[\],.?:=;{}])
  | (?P<id>unary-|[A-Za-z_$][\w$@]*(?:[:|&][A-Za-z_$][\w$@]*)*)
  )""", re.X)

#: Dart's levels, as `expr.py` prints by them: the bitwise operators bind tighter than
#: a comparison.
_LEVEL = {"*": 50, "~/": 50, "/": 50, "%": 50, "+": 45, "-": 45, "<<": 40, ">>": 40,
          ">>>": 40, "&": 35, "^": 30, "|": 25, "<": 20, "<=": 20, ">": 20, ">=": 20,
          "u<": 20, "u<=": 20, "u>": 20, "u>=": 20, "==": 20, "!=": 20, "&&": 10,
          "||": 8}
_PURE = {"toSigned", "toUnsigned"}
#: What the lifter prints for an instruction on doubles (`fabs`, `fmax`, `scvtf`). Not
#: calls, and their values are no words.
_ON_DOUBLES = {"toDouble", "toInt", "abs", "sqrt", "max", "min"}
#: What the lifter prints for a test of a double, and for a round trip through single
#: precision (docs/output.md).
_DOUBLE_TESTS = {"isNaN", "isInfinite", "isFinite", "float32"}
_OPERATORS = frozenset({"-", "+", "*", "/", "~/", "%", "==", "<", "<=", ">", ">=", "&",
                        "|", "^", "<<", ">>", ">>>", "[]", "[]=", "~"})
_FIELD = re.compile(r"field(\d*)_(0x[0-9a-fA-F]+)$")
_ROOTS = ("FP", "SP", "THR")


def tokens(text):
    out, pos = [], 0
    text = text.replace("(dynamic call)", "dynamic_call")
    while pos < len(text):
        if not text[pos:].strip():
            break
        m = _TOKEN.match(text, pos)
        if m is None:
            raise Undecided("a line this tool cannot read")
        kind = m.lastgroup
        out.append((kind, m.group(kind), m.start(kind)))
        pos = m.end()
    out.append(("end", "", len(text)))
    return out, text


class Parser:
    """One expression of the printed text, as nested tuples."""

    def __init__(self, toks, text, i=0):
        self.t, self.text, self.i = toks, text, i

    def peek(self):
        return self.t[self.i][1] if self.t[self.i][0] != "str" else '"'

    def kind(self):
        return self.t[self.i][0]

    def take(self, want=None):
        tok = self.t[self.i]
        if want is not None and (tok[0] == "str" or tok[1] != want):
            raise Undecided("a line this tool cannot read")
        self.i += 1
        return tok

    def expr(self, floor=0):
        left = self.unary()
        while True:
            op = self.peek() if self.kind() == "op" else None
            if op == "?" and floor <= 5:
                self.take()
                a = self.expr(6)
                self.take(":")
                left = ("tern", left, a, self.expr(5))
                continue
            lvl = _LEVEL.get(op)
            if lvl is None or lvl < floor:
                return left
            self.take()
            left = ("bin", op, left, self.expr(lvl + 1))

    def named_operator(self):
        """`-(a, b)` and `==(a, b)`: a call of the function an operator is, which
        prints under the operator's own name."""
        if self.kind() != "op" or self.peek() not in _OPERATORS:
            return False
        nxt = self.t[self.i + 1]
        if nxt[0] != "op" or nxt[1] != "(":
            return False
        depth, j = 0, self.i + 1
        while self.t[j][0] != "end":
            if self.t[j][0] == "op":
                depth += self.t[j][1] == "("
                depth -= self.t[j][1] == ")"
                if depth == 0:
                    return False
                if depth == 1 and self.t[j][1] == ",":
                    return True
            j += 1
        return False

    def unary(self):
        if self.named_operator():
            name = self.take()[1]
            return ("call", name, None, self.args())
        if self.kind() == "op" and self.peek() in ("-", "~", "!"):
            op = self.take()[1]
            return ("un", op, self.unary())
        return self.postfix()

    def args(self):
        """The list after `(`: the values, or None where it holds `...`."""
        self.take("(")
        out, known = [], True
        while not (self.kind() == "op" and self.peek() == ")"):
            if self.kind() == "op" and self.peek() == "...":
                self.take()
                known = False
            else:
                nxt = self.t[self.i + 1]
                if self.kind() == "id" and nxt[0] == "op" and nxt[1] == ":":
                    self.i += 2             # a named argument: `name: value`
                out.append(self.expr())
            if self.kind() == "op" and self.peek() == ",":
                self.take()
        self.take(")")
        return out if known else None

    def postfix(self):
        start = self.t[self.i][2]
        e = self.primary()
        while self.kind() == "op":
            op = self.peek()
            if op == ".":
                self.take()
                name = ""
                if self.kind() in ("id", "num") or self.peek() in ("[]", "[]=", "=="):
                    name = self.take()[1]
                if self.kind() == "op" and self.peek() == "(":
                    end = self.t[self.i][2]
                    args = self.args()
                    if name in _PURE:
                        e = ("pure", name, e, args)
                    elif name in _ON_DOUBLES:
                        e = ("fp", name, [e] + (args or []))
                    else:
                        e = ("call", self.text[start:end], e, args)
                elif name:
                    e = ("attr", e, name)
                else:
                    raise Undecided("a line this tool cannot read")
            elif op == "(" and e[0] == "id" and e[1] in _DOUBLE_TESTS:
                e = ("fp", e[1], self.args())
            elif op == "(":
                end = self.t[self.i][2]
                e = ("call", self.text[start:end], None, self.args())
            elif op == "[":
                self.take()
                idx = self.expr()
                self.take("]")
                e = ("idx", e, idx)
            else:
                break
        return e

    def primary(self):
        kind, text, _ = self.take()
        if kind == "num":
            if "." in text:
                try:
                    return ("float", float(text))
                except ValueError:
                    return ("opaque",)
            return ("num", int(text, 0))
        if kind == "str":
            return ("opaque",)
        if kind == "id":
            if text == "new":
                e = self.postfix()
                if e[0] != "call":
                    raise Undecided("a line this tool cannot read")
                return ("call", "new " + e[1]) + e[2:]
            if text in ("await", "const", "is", "as"):
                raise Undecided(f"`{text}`, which this tool does not model")
            return ("id", text)
        if text == "?":
            return ("opaque",)
        if text == "(":
            e = self.expr()
            if self.kind() == "op" and self.peek() == ",":
                items = [e]
                while self.peek() == ",":
                    self.take()
                    items.append(self.expr())
                e = ("rec", items)
            self.take(")")
            return e
        raise Undecided("a line this tool cannot read")


def _comment(line):
    """`line` without its `//` note. A quote inside a string is skipped."""
    quote, i = None, 0
    while i < len(line):
        ch = line[i]
        if quote:
            if ch == "\\":
                i += 1
            elif ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
        elif line.startswith("//", i):
            return line[:i]
        i += 1
    return line


_JUMP = re.compile(r"br (x\d+)\s+// (.+)$")
_LABEL = re.compile(r"(L_0x[0-9a-f]+):$")
_GOTO = re.compile(r"goto (L_0x[0-9a-f]+);$")
_LABELLED = re.compile(r"(L_0x[0-9a-f]+): (\S.*)$")
_LEAVE = re.compile(r"(break|continue) (L_0x[0-9a-f]+);$")
_VAR = re.compile(r"var ([A-Za-z_$][\w$]*)(?: = (.+))?;$")
_ASSIGN = re.compile(r"(.+?) (>>>|<<|>>|[-+*&|^])?= (.+);$")


def _const_end(ln, i):
    """Where the `const Name{...}` that starts at `i` ends, or None."""
    m = re.compile(r"const [\w$@.]+\{").match(ln, i)
    if m is None:
        return None
    depth, j, n = 1, m.end(), len(ln)
    while j < n and depth:
        c = ln[j]
        if c == '"':
            j += 1
            while j < n and ln[j] != '"':
                j += 2 if ln[j] == "\\" else 1
        elif c in "{}":
            depth += 1 if c == "{" else -1
        j += 1
    return j if not depth else None


def pool_spelled(ln, said):
    """`ln` with each text that one slot of the pool prints (`said`: {text: offsets})
    spelled as that slot, `pool_0x...`. Tier 3 prints a const object, a const
    Closure, a Type or a TypeArguments by what it holds only where one object of the
    pool has that text (held.py, lift_object and lift_value), so the text names the
    slot. One no slot prints stays, and its line is undecided."""
    out, i = [], 0
    while True:
        j = ln.find("const ", i)
        if j < 0 or (j and (ln[j - 1].isalnum() or ln[j - 1] in "_$")):
            if j < 0:
                break
            out.append(ln[i:j + 6])
            i = j + 6
            continue
        end = _const_end(ln, j)
        offs = said.get(ln[j:end]) if end else None
        if not offs or len(offs) != 1:
            out.append(ln[i:j + 6])
            i = j + 6
            continue
        out.append(ln[i:j] + f"pool_0x{offs[0]:x}")
        i = end
    return "".join(out) + ln[i:]


class Program:
    """The printed lines, with where each brace closes."""

    def __init__(self, lines, said=None):
        # What follows the body is code no edge reaches, printed under a note; the
        # run is of the body.
        for i, ln in enumerate(lines):
            if ln.strip().startswith("// reached by no edge"):
                lines = lines[:i]
                break
        self.src = [_comment(ln).strip() for ln in lines]
        if said:
            self.src = [pool_spelled(ln, said) if "const " in ln else ln
                        for ln in self.src]
        # `L: while (true) {`: the statement a `break L;` or `continue L;` names
        self.named = {}
        for i, ln in enumerate(self.src):
            m = _LABELLED.match(ln)
            if m:
                self.named[m.group(1)] = i
                self.src[i] = m.group(2)
        # `br x16   // x16 holds THR.field_0x280` is a jump out of the function the
        # lifter kept as the instruction, with where it goes in the note.
        self.jumps = {}
        for i, ln in enumerate(lines):
            m = _JUMP.match(ln.strip())
            if m:
                held = re.search(rf"\b{m.group(1)} holds ((?:(?!, [a-z]\d+ holds ).)+)",
                                 m.group(2))
                if held:
                    self.jumps[i] = held.group(1).strip()
        self.close, self.open, self.loop = {}, {}, {}
        self.labels, self.parsed = {}, {}
        stack, loops = [], []
        for i, s in enumerate(self.src):
            m = _LABEL.match(s)
            if m:
                self.labels[m.group(1)] = i
            self.loop[i] = loops[-1] if loops else None
            if s.startswith("}"):
                if not stack:
                    raise Undecided("braces that do not pair")
                j = stack.pop()
                self.close[j], self.open[i] = i, j
                if loops and loops[-1] == j:
                    loops.pop()
                    self.loop[i] = j
            if s.endswith("{"):
                stack.append(i)
                if s.startswith(("while ", "do ")):
                    loops.append(i)
        if stack:
            raise Undecided("braces that do not pair")

    def chain_end(self, i):
        """The line that ends the `if` chain a `} else` line `i` belongs to."""
        while self.src[i].endswith("{"):
            i = self.close[i]
        return i

    def stmt(self, i):
        got = self.parsed.get(i)
        if got is None:
            if i in self.jumps:
                got = ("jump", self._expr(self.jumps[i]))
            else:
                got = self._stmt(self.src[i])
            self.parsed[i] = got
        return got

    def _expr(self, text):
        toks, text = tokens(text)
        p = Parser(toks, text)
        e = p.expr()
        if p.kind() != "end":
            raise Undecided("a line this tool cannot read")
        return e

    def _cond(self, s, lead):
        """(the test, what follows its closing bracket) of `lead (test) rest`."""
        toks, text = tokens(s[len(lead):])
        p = Parser(toks, text)
        p.take("(")
        e = p.expr()
        p.take(")")
        return e, text[p.t[p.i][2]:].strip()

    def _stmt(self, s):
        if not s or _LABEL.match(s):
            return ("skip",)
        if s == "}":
            return ("close",)
        if s == "} else {":
            return ("else",)
        if s.startswith("} else if "):
            e, rest = self._cond(s, "} else if ")
            if rest != "{":
                raise Undecided("a line this tool cannot read")
            return ("elif", e)
        if s.startswith("if "):
            e, rest = self._cond(s, "if ")
            return ("if", e) if rest == "{" else ("ifone", e, self._stmt(rest))
        if s == "while (true) {":
            return ("loop",)
        if s in ("break;", "continue;", "rethrow;", "return;"):
            return (s[:-1],)
        m = _GOTO.match(s)
        if m:
            return ("goto", m.group(1))
        m = _LEAVE.match(s)
        if m:
            return ("leave" if m.group(1) == "break" else "again", m.group(2))
        if not s.endswith(";"):
            raise Undecided("a line kept as an instruction")
        if s.startswith("return "):
            return ("return", self._expr(s[7:-1]))
        if s.startswith("throw "):
            return ("throw", self._expr(s[6:-1]))
        m = _VAR.match(s)
        if m:
            return ("set", ("id", m.group(1)), None,
                    self._expr(m.group(2)) if m.group(2) else None)
        m = _ASSIGN.match(s)
        if m and not m.group(1).endswith(("=", "!", "<", ">")):
            try:
                return ("set", self._expr(m.group(1)), m.group(2), self._expr(m.group(3)))
            except Undecided:
                pass
        return ("do", self._expr(s[:-1]))


def _signed(v):
    return v - (1 << 64) if v >> 63 else v


class Text:
    """The printed body, interpreted against the machine's trace."""

    def __init__(self, prog, regs, img, segs, facts, sites, widths, seed):
        self.p, self.regs, self.segs = prog, dict(regs), segs
        self.img = Image(seed)
        self.img.pages, self.img.code = img.pages, img.code
        self.facts, self.sites, self.widths, self.seed = facts, sites, widths, seed
        self.t = {}
        self.si = 0                 # the segment the text is in
        self.mine = []              # its stores there: (addr, size, value)
        self.used = set()
        self.path = collections.deque(maxlen=16)    # the last lines run
        self.fown = {}              # its stores to the frame: byte -> (segment, value)
        self.scored = collections.Counter()
        self.elem_ats, self.elem_fp, self.elem_plain = facts.get(
            "elems", ((), False, ()))
        self.in_index = 0
        self.maybe = set()          # results of calls the rows may read as doubles
        # {bits: pool offsets} of the pool's boxed doubles, or None where not known
        self.boxes = facts.get("boxes")
        self.owner = {}             # a byte the text stored: its object's address

    # values
    def full(self, v, why):
        if isinstance(v, int) and not isinstance(v, bool):
            return v
        if v is OPAQUE:
            raise Undecided(f"{why} of a value the text does not state")
        if isinstance(v, W):
            raise Undecided(f"{why} of a word whose upper half is not stated")
        raise Undecided(f"{why} of a {type(v).__name__}")

    def low(self, v, why):
        if isinstance(v, W):
            return v.lo
        if isinstance(v, Pair):
            return v.a & M32
        return self.full(v, why) & M32

    def word(self, v):
        """`v` as a call's first result register."""
        return v.a if isinstance(v, Pair) else v

    def address(self, v):
        v = self.word(v)
        if isinstance(v, W):
            return v.at
        return self.full(v, "an address")

    def truth(self, v):
        """A test. A value used as one is a Dart bool, which the machine tests by
        the bit that tells the two apart (`tbnz w0, #4`) or against `true`; a word
        that is neither says nothing."""
        if isinstance(v, bool):
            return v
        v = self.word(v)
        if isinstance(v, W):
            v = HEAP | v.lo
        if v == TRUE:
            return True
        if v == FALSE:
            return False
        raise Undecided("a test of a word that is no bool")

    def load(self, addr, size):
        addr &= M64
        if STACK <= addr < STACK + STKSZ:
            return self.slot(addr, size)
        if addr >> 48:
            raise Undecided("a read far outside the image")
        v = self.img.load(addr, size)
        if v is None:
            return OPAQUE
        return v

    def slot(self, addr, size):
        """A read of the frame. The text prints no spill, so a slot holds what the
        machine last wrote there before the segment the text is in, or what the text
        itself stored if that is later. A slot the machine writes in this very
        segment may be read before the write or after it: that is opaque."""
        out = 0
        for i in range(size):
            a = addr + i
            when, b = -1, self.img.page(a & ~0xfff)[a & 0xfff]
            for seg, val in self.facts["frame"].get(a, ()):
                if seg > self.si:
                    break
                when, b = seg, val
            own = self.fown.get(a)
            if own is not None and own[0] >= when:
                b = own[1]
            elif when == self.si:
                return OPAQUE
            if b is None:
                return OPAQUE
            out |= b << (8 * i)
        return out

    def width(self, addr, off, stated, root):
        if stated:
            return int(stated)
        if root:
            return 8
        seen = self.facts["reads"].get(addr)
        if seen and len(seen) == 1:
            return next(iter(seen))
        static = self.widths.get(off - 1, ())
        if len(static) == 1:
            return next(iter(static))
        raise Undecided("a field read whose width the text does not state")

    def place(self, e, held=None):
        """(address, stated width, whether off the frame or the thread, offset) of
        `x.field`. `held` is the base where the caller has evaluated it: a base is
        evaluated once, since it may hold a call."""
        _, base, name = e
        root = base
        while root[0] == "bin" and root[1] in ("+", "-"):
            root = root[2]
        rooted = root[0] == "id" and root[1] in _ROOTS
        b = self.address(self.ev(base) if held is None else held)
        if name == "tags":
            return (b - 1) & M64, "8", rooted, 0
        m = _FIELD.match(name)
        if m is None:
            raise Undecided("a member this tool does not model")
        off = int(m.group(2), 16)
        return (b + off - (0 if rooted else 1)) & M64, m.group(1), rooted, off

    def element(self, e, seen):
        """(address, width) of `a[i]`, or None where a side of it is opaque.

        `a[i]` is element i of the data `a` holds (docs/output.md): i strides of the
        access's width past element 0. The text states neither the width nor where
        element 0 is: at the base itself for the frame and for an address the code
        computed, past a header for an object. Both are taken from the machine: the
        access is the one of this run (`seen`, {address: widths}) that some width and
        some data offset the function's rows use put at index i. An index that is
        wrong puts it where the machine made no access, which is a disagreement. Two
        accesses that fit leave it open."""
        _, base, idx = e
        root = base
        while root[0] == "bin" and root[1] in ("+", "-"):
            root = root[2]
        bv = self.ev(base)
        by = 1
        if idx[0] == "bin" and idx[1] == "/" and idx[3][0] == "num":
            # `x1[x2 / 8]` is exact: an access `x2` bytes in where its width is 8.
            idx, by = idx[2], idx[3][1]
        self.in_index += 1
        try:
            iv = self.word(self.ev(idx))
        finally:
            self.in_index -= 1
        if self.word(bv) is OPAQUE or iv is OPAQUE or isinstance(iv, bool):
            return None
        if root[0] == "id" and (root[1] == "PP" or root[1].startswith("pool_")):
            raise Undecided("an element of the pool, which counts bytes")
        b = self.address(bv)
        i = _signed(self.full(iv, "an index"))
        if root[0] == "id" and root[1] in ("FP", "SP"):
            if i * 8 % by:
                raise Undecided("an index that is no whole element")
            return (b + 8 * i // by) & M64, 8
        hits = set()
        # An array the rows fill at fixed displacements prints `a[0]`, `a[1]` too:
        # those are tried where no access off an element's address fits.
        tries = (self.elem_ats, self.elem_plain)
        if base[0] == "bin":
            # An address the code computed: element 0 is there, at any width used.
            tries = ({(0, w) for at, w in self.elem_ats + self.elem_plain},)
        for pairs in tries:
            for at, w in pairs:
                if i * w % by:
                    continue
                a = (b + at + i * w // by) & M64
                if w in seen.get(a, ()):
                    hits.add((a, w))
            if hits:
                break
        if not hits:
            end = self.segs[-1][1]
            if end[0] == "und":
                raise Undecided(end[1])     # the machine did not get to the access
            raise Bad(f"the element {i} of {b:#x}: the machine makes no access that "
                      f"an index of {i} reaches")
        if len(hits) > 1:
            raise Undecided("an element that two accesses of the machine's fit")
        return hits.pop()

    def on_doubles(self, name, vals):
        """What the lifter prints for an instruction on doubles, on the values."""
        if any(v is OPAQUE for v in vals):
            return OPAQUE
        if name == "toDouble":
            # scvtf of a signed 64-bit integer, to nearest even as Python converts.
            return D.of(float(_signed(self.full(vals[0], "a conversion"))))
        if not all(isinstance(v, D) for v in vals):
            raise Undecided(f"`{name}` of a value that is no double here")
        a = vals[0]
        if name == "isNaN":
            return any(v.nan for v in vals)
        if name == "isInfinite":
            return a.bits & (M64 >> 1) == 0x7ff0000000000000
        if name == "isFinite":
            return a.bits & 0x7ff0000000000000 != 0x7ff0000000000000
        if name == "abs":
            return D(a.bits & (M64 >> 1))
        if a.nan:
            return OPAQUE
        if name == "toInt":
            # fcvtzs: towards zero, and the ends of the range where it does not fit.
            x = a.f
            if x in (float("inf"), float("-inf")) or abs(x) >= 2.0 ** 63:
                return (1 << 63) - 1 if x > 0 else 1 << 63
            return int(x) & M64
        if name == "sqrt":
            return OPAQUE if a.f < 0 else D.of(math.sqrt(a.f))
        if name == "float32":
            try:
                return D.of(struct.unpack("<f", struct.pack("<f", a.f))[0])
            except OverflowError:
                return D.of(float("-inf") if a.f < 0 else float("inf"))
        raise Undecided(f"`{name}` on doubles, which this tool does not model")

    def ident(self, name):
        if name in self.t:
            v = self.t[name]
            if v is None:
                raise Undecided("a name read before the text assigned it")
            return v
        if name == "NULL":
            return NULLP
        if name == "true":
            return TRUE
        if name == "false":
            return FALSE
        if name == "FP":
            if not self.facts["framed"]:
                raise Undecided("FP in a function that sets up no frame")
            return self.facts["fp"]
        if name == "THR":
            return THR
        if name.startswith("pool_0x"):
            try:
                return self.load(PP + int(name[5:], 16), 8)
            except ValueError:
                return OPAQUE
        m = re.fullmatch(r"d(\d+)", name)
        if m and int(m.group(1)) < 32:
            bits = self.regs.get(name)
            return OPAQUE if bits is None else D(bits)
        m = re.fullmatch(r"([xw])(\d+)", name)
        if m and int(m.group(2)) < 31:
            v = self.regs.get("x" + m.group(2))
            if m.group(1) == "w" and v is not OPAQUE:
                return self.low(v, "a w register")
            return v
        return OPAQUE

    def ev(self, e):
        k = e[0]
        if k in ("num", "value"):
            return e[1]
        if k == "opaque":
            return OPAQUE
        if k == "id":
            return self.ident(e[1])
        if k == "attr":
            if e[2] in ("$1", "$2"):
                v = self.ev(e[1])
                if not isinstance(v, Pair):
                    raise Undecided("a record field of what is no call's result")
                return v.a if e[2] == "$1" else v.b
            if e[2] != "tags" and not _FIELD.match(e[2]):
                return OPAQUE       # a constant by its name, `BoxShape.rectangle`
            held = self.word(self.ev(e[1]))
            if held is OPAQUE:
                return OPAQUE
            addr, stated, rooted, off = self.place(e, held)
            ws = () if rooted else self.widths.get(off - 1, ())
            if "fp" in ws:
                return OPAQUE
            if "d" in ws:
                # Every row that loads this offset loads a double, or it is open.
                v = self.load(addr, 8) if set(ws) == {"d"} else OPAQUE
                return v if v is OPAQUE else D(v)
            size = self.width(addr, off, stated, rooted)
            if size > 8:
                raise Undecided("a read of more than eight bytes")
            if any(self.owner.get(addr + i, addr - off) != addr - off
                   for i in range(size)):
                # Bytes the text stored as a field of another object: the image put
                # two objects on top of each other, which a heap does not.
                raise Undecided("two objects of the image overlap")
            v = self.load(addr, size)
            if v is not OPAQUE and size == 4 and not stated:
                return W(v)
            if (v is not OPAQUE and rooted and size == 8 and self.facts["framed"]
                    and addr - self.facts["fp"] in self.facts.get("fdoubles", ())):
                return D(v)         # a frame word every row loads as a double
            return v
        if k == "un":
            v = self.ev(e[2])
            if e[1] == "!":
                return not self.truth(v)
            v = self.word(v)
            if v is OPAQUE:
                return OPAQUE
            if isinstance(v, D) and e[1] == "-":
                return D(v.bits ^ (1 << 63), v.lit)     # fneg, or the literal `-1.0`
            if e[1] == "-" and v in self.maybe:
                raise Undecided("the negative of a result that may be a double")
            if isinstance(v, W):
                return W(-v.lo if e[1] == "-" else ~v.lo)
            v = self.full(v, "an operand")
            return (-v if e[1] == "-" else ~v) & M64
        if k == "bin":
            return self.binary(e[1], e[2], e[3])
        if k == "tern":
            return self.ev(e[2] if self.truth(self.ev(e[1])) else e[3])
        if k == "pure":
            v = self.word(self.ev(e[2]))
            if v is OPAQUE:
                return OPAQUE
            n = self.full(self.ev(e[3][0]), "a width") if e[3] else 0
            if not 0 < n <= 64 or (isinstance(v, W) and n > 32):
                raise Undecided("a width this tool does not model")
            v = (v.lo if isinstance(v, W) else self.full(v, "an operand"))
            v &= (1 << n) - 1
            if e[1] == "toSigned" and v >> (n - 1):
                v -= 1 << n
            return v & M64
        if k == "call":
            return self.call(e)
        if k == "float":
            return D(D.of(e[1]).bits, True)
        if k == "fp":
            return self.on_doubles(e[1], [self.word(self.ev(x)) for x in e[2]])
        if k == "idx":
            if self.elem_fp:
                # An element that may be a double or a single. Both sides are still
                # evaluated, for the calls in them.
                self.ev(e[1])
                self.ev(e[2])
                return OPAQUE
            got = self.element(e, self.facts["reads"])
            if got is None:
                return OPAQUE
            addr, size = got
            v = self.load(addr, size)
            self.scored["element reads"] += 1
            if v is not OPAQUE and size == 4:
                return W(v)
            return v
        if k == "rec":
            if len(e[1]) != 2:
                raise Undecided("a record of more than two fields")
            a, b = (self.word(self.ev(x)) for x in e[1])
            if a is OPAQUE or b is OPAQUE or isinstance(a, W) or isinstance(b, W):
                return OPAQUE
            return Pair(a, b)
        raise Undecided(f"an expression this tool does not model ({k})")

    def binary(self, op, ea, eb):
        if op in ("&&", "||"):
            a = self.truth(self.ev(ea))
            if a == (op == "||"):
                return a
            return self.truth(self.ev(eb))
        a, b = self.word(self.ev(ea)), self.word(self.ev(eb))
        if isinstance(a, bool) or isinstance(b, bool):
            raise Undecided("arithmetic on a test")
        if (a is OPAQUE or b is OPAQUE) and _LEVEL[op] != 20:
            return OPAQUE
        if isinstance(a, D) or isinstance(b, D):
            if not (isinstance(a, D) and isinstance(b, D)):
                if a is OPAQUE or b is OPAQUE:
                    raise Undecided("a test of a value the text does not state")
                raise Undecided("a double beside a word")
            if op in ("+", "-", "*", "/"):
                self.scored["operations on doubles"] += 1
                return _fp(op, a, b)
            x, y = a.f, b.f
            rel = {"==": x == y, "!=": x != y, "<": x < y, "<=": x <= y,
                   ">": x > y, ">=": x >= y}
            if op not in rel:
                raise Undecided(f"the operator {op} on doubles")
            self.scored["tests of doubles"] += 1
            return rel[op]
        half = isinstance(a, W) or isinstance(b, W)
        if op in ("==", "!="):
            if half:
                eq = self.low(a, "a test") == self.low(b, "a test")
            else:
                a, b = self.full(a, "a test"), self.full(b, "a test")
                eq = a == b
                if not eq and a & M32 == b & M32 and a > M32 and b > M32:
                    # `==` of two references is `cmp w1, w2` where the lifter knows
                    # both are in the heap (`_heap_ref`), and the text does not say
                    # which width it is. A real heap gives both one upper half; this
                    # image gave them two, so the two readings part.
                    raise Undecided("a test of two words that differ above bit 31")
            return eq == (op == "==")
        if op in ("+", "-", "*", "&", "|", "^", "<<"):
            if half:
                x, y = self.low(a, "an operand"), self.low(b, "an operand")
                small = (not isinstance(a, W) and a <= M32
                         or not isinstance(b, W) and b <= M32)
                if op == "&" and small:
                    return x & y
            else:
                x, y = a, b
                self.full(a, "an operand")
                self.full(b, "an operand")
            if op == "<<":
                if not 0 <= y < 64:
                    raise Undecided("a shift by more than the width")
                r = x << y
            else:
                r = {"+": x + y, "-": x - y, "*": x * y, "&": x & y, "|": x | y,
                     "^": x ^ y}[op]
            if half and op in ("+", "-") and not (isinstance(a, W) and isinstance(b, W)):
                # the offset whole, not its low half: a negative one moves it down
                if isinstance(a, W):
                    return W(r, a.at + b if op == "+" else a.at - b)
                if op == "+":
                    return W(r, b.at + a)
            return W(r) if half else r & M64
        a, b = self.full(a, "an operand"), self.full(b, "an operand")
        if op in ("<", "<=", ">", ">="):
            a, b = _signed(a), _signed(b)
        if op in ("<", "u<"):
            return a < b
        if op in ("<=", "u<="):
            return a <= b
        if op in (">", "u>"):
            return a > b
        if op in (">=", "u>="):
            return a >= b
        if op in (">>", ">>>"):
            if not 0 <= b < 64:
                raise Undecided("a shift by more than the width")
            if self.in_index and b == 1 and a & 1:
                # The index of an element untags a Smi, which the compiler proves of
                # the value (expr._smi_index). This image put a pointer there.
                raise Undecided("an index the image gave no Smi for")
            return ((_signed(a) if op == ">>" else a) >> b) & M64
        if op == "~/":
            a, b = _signed(a), _signed(b)
            if b == 0:
                raise Undecided("a division by zero")
            q = abs(a) // abs(b)
            return (q if (a < 0) == (b < 0) else -q) & M64
        raise Undecided(f"the operator {op}")

    # the machine's trace
    def end(self):
        return self.segs[self.si][1]

    def flush(self):
        """Hold the stores the text made in this segment against the machine's."""
        stores, end = self.segs[self.si]
        if end[0] == "und":
            raise Undecided(end[1])
        want, got = {}, {}
        for addr, size, val, known in stores:
            for i in range(size):
                want[addr + i] = (val >> (8 * i)) & 0xff if known else None
        for addr, size, val, known in self.mine:
            for i in range(size):
                got[addr + i] = (val >> (8 * i)) & 0xff if i < known else None
        # A store of a Smi prints the value it tags (`V.smi`), and the text does not
        # say which stores are those: the tagged word agrees too, counted apart.
        smis = set()
        for addr, size, val, known in self.mine:
            tagged = (val << 1) & ((1 << (8 * min(known, 4))) - 1)
            there = [want.get(addr + i) for i in range(4)]
            if known < 4 or None in there:
                continue
            if all(there[i] == (tagged >> (8 * i)) & 0xff for i in range(4)):
                smis.update(range(addr, addr + size))
        self.mine = []
        self.used = set()
        for a in sorted(set(want) | set(got)):
            if a not in got:
                raise Bad(f"the machine stores at {a:#x} and the text does not")
            if a not in want:
                raise Bad(f"the text stores at {a:#x} and the machine does not")
            if got[a] is None or want[a] is None:
                self.scored["store bytes not stated"] += 1
            elif got[a] != want[a] and a in smis:
                self.scored["store bytes, as a Smi"] += 1
            elif got[a] != want[a]:
                raise Bad(f"the store at {a:#x}: the machine wrote {want[a]:#x}, "
                          f"the text {got[a]:#x}")
            else:
                self.scored["store bytes"] += 1

    def store(self, e, v):
        if e[0] == "idx":
            if self.elem_fp:
                raise Undecided("a store to an element that may be a double")
            wrote = collections.defaultdict(set)
            for i, (a, sz, _val, _known) in enumerate(self.segs[self.si][0]):
                if i not in self.used:
                    wrote[a].add(sz)
            for a in self.facts["frame"]:
                wrote[a & ~7].add(8)
            got = self.element(e, wrote)
            if got is None:
                raise Undecided("a store to an element the text does not place")
            (addr, stated), rooted = got, False
            self.scored["element stores"] += 1
        else:
            addr, stated, rooted, off = self.place(e)
            if not rooted:
                for i in range(8):
                    self.owner[addr + i] = addr - off
        size = int(stated) if stated else None
        theirs = how = None
        # The width is the machine's own at this address: `.field_0x8 = v` does not
        # say whether four bytes are written or eight.
        for i, (a, sz, val, known) in enumerate(self.segs[self.si][0]):
            if a == addr and i not in self.used and size in (None, sz):
                self.used.add(i)
                size, theirs, how = sz, val if known else None, known
                break
        if size is None:
            size = 8 if rooted else 4
        v = self.word(v)
        if isinstance(v, D) and size == 4 and how is True:
            # Four bytes from a w register: a reference to the box of a double,
            # which the text prints as the double the box holds (`.f = 18.0`). The
            # word must be a slot of the pool that holds a Double of that value.
            if self.boxes is not None and v.lit:
                if theirs not in {w & M32 for w in self.boxed(v)}:
                    raise Bad(f"the store at {addr:#x}: the machine wrote "
                              f"{theirs:#x}, which is not the pool's box of {v.f!r}")
                v = theirs
            else:
                v = OPAQUE
            self.scored["doubles stored by reference"] += 1
        if isinstance(v, D):
            # Four bytes of a double are the single it rounds to (`str s0`).
            v = (v.bits if size == 8 else OPAQUE if v.nan else struct.unpack(
                "<I", struct.pack("<f", self.on_doubles("float32", [v]).f))[0])
        if v is OPAQUE or isinstance(v, bool):
            val, known = 0, 0
        elif isinstance(v, W):
            val, known = v.lo, min(size, 4)
        else:
            val, known = v, size
        if STACK <= addr < STACK + STKSZ:
            for i in range(size):
                self.fown[addr + i] = (self.si, (val >> (8 * i)) & 0xff
                                       if i < known else None)
            return
        self.mine.append((addr, size, val, known))
        low = (1 << (8 * min(size, 4))) - 1
        if known and theirs is not None and theirs != val and (
                (val << 1) & low == theirs & low):
            # A Smi stored by the value it tags (`flush` counts it): a read of the
            # field from here on reads the tagged word the machine put there.
            val = theirs
        self.img.store(addr, size, val, known)

    def boxed(self, v):
        """The words that are a reference to the pool's box of the literal `v`: what
        the image holds in each slot whose object is a Double of that value."""
        return {self.load(PP + off, 8) for off in self.boxes.get(v.bits, ())}

    def same(self, mine, theirs, what, at=None, smi=None):
        """Hold a value the text hands on against the machine's word. `smi` is whether
        the lifter printed the Dart value of a Smi the register holds tagged (`V.smi`),
        where it was seen: the text does not say, so where it was not seen either
        reading agrees, and the tagged one is counted apart."""
        mine = self.word(mine)
        if isinstance(mine, D) and mine.lit and self.boxes is not None and (
                theirs in self.boxed(mine) or what != "the value returned"):
            # A literal handed on in an x register or a pushed word is the box of the
            # pool that holds it. A function may also hand one back raw in d0.
            if theirs not in self.boxed(mine):
                where = f" at {at:#x}" if at is not None else ""
                raise Bad(f"{what}{where}: the machine has {theirs:#x}, which is not "
                          f"the pool's box of {mine.f!r}")
            self.scored[what] += 1
            return
        if mine is OPAQUE or isinstance(mine, D):
            # A double is handed on in a d register, which is not held here.
            self.scored[what + " not stated"] += 1
            return
        if isinstance(mine, W):
            ok = mine.lo == theirs & M32 and not smi
        else:
            mine = self.full(mine, what)
            ok = mine == theirs and not smi
            if not ok and smi is not False and (mine << 1) & M32 == theirs & M32:
                self.scored[what + ", as a Smi"] += 1
                return
        if not ok:
            shown = mine if isinstance(mine, W) else hex(mine)
            where = f" at {at:#x}" if at is not None else ""
            raise Bad(f"{what}{where}: the machine has {theirs:#x}, the text {shown}")
        self.scored[what] += 1

    def call(self, e):
        _, span, base, args = e
        vals = None if args is None else [self.ev(a) for a in args]
        recv = self.ev(base) if base is not None and base[0] != "id" else None
        return self.called(span, vals, recv)

    def called(self, span, vals, recv=None):
        end = self.end()
        recs = self.sites.get(end[1], ()) if end[0] == "call" else ()
        # The lifter's name for a call through a const is the const's text, which
        # the lines here spell as its slot.
        said = self.facts.get("said") or {}
        rec = next((r for r in recs if span.endswith(
            pool_spelled(r["name"], said) if "const " in r["name"] else r["name"])),
            None)
        if rec is None and span.startswith("new ") and end[0] != "und":
            # `new X()` is also how an allocation the rows make inline prints, and
            # that is no call of the machine's.
            raise Undecided("an allocation the rows make inline")
        self.flush()
        if end[0] != "call":
            raise Bad(f"the text calls {span} where the machine ends in {end[0]}")
        _, at, regs, words, k, dart, tail = end
        if rec is None:
            names = ", ".join(sorted(r["name"] for r in recs))
            raise Bad(f"the text calls {span} where the machine calls {names} "
                      f"at {at:#x}")
        self.scored["calls"] += 1

        def held(loc):
            if loc[0] == "r":
                return regs[int(loc[1][1:])]
            return struct.unpack_from("<Q", words, loc[1])[0]

        if rec.get("kind") == "stub" and rec["name"] == "throw" and vals:
            # ThrowABI::kExceptionReg is R0 (constants_arm64.h).
            self.same(vals[0], regs[0], "the value thrown", at)
        locs = rec.get("args")
        doubles = self.facts.get("fp_words", {}).get(k, ())
        if vals is not None and locs is not None and len(locs) == len(vals):
            for i, (v, loc) in enumerate(zip(vals, locs)):
                if loc is None or loc[0] == "s" and loc[1] + 8 > len(words):
                    self.scored["arguments not placed"] += 1
                elif loc[0] == "s" and loc[1] in doubles:
                    # Pushed from a d register, so a double. It is scored where
                    # the text's value is known to be one, and counted apart where
                    # the text spells it as it spells a word.
                    v = self.word(v)
                    if not isinstance(v, D):
                        self.scored["arguments that are doubles"] += 1
                    elif v.bits != held(loc):
                        raise Bad(f"argument {i} of the call at {at:#x}, a double: "
                                  f"the machine has {held(loc):#x}, the text "
                                  f"{v.bits:#x}")
                    else:
                        self.scored[f"argument {i} of the call"] += 1
                else:
                    self.same(v, held(loc), f"argument {i} of the call", at, loc[2])
        elif vals:
            self.scored["arguments not placed"] += len(vals)
        if recv is not None and rec.get("recv") and rec["recv"][0] == "r":
            self.same(recv, held(rec["recv"]), "the receiver", at)
        self.si += 1
        if dart:
            for a, v in self.img.clobber(k):
                self.img.store(a, 4, v)
        a, b = call_result(self.seed, k)
        dbl = self.facts.get("dcalls", {}).get(at, False)
        if dbl:
            a = D(a)                # the rows read this result out of d0
        elif dbl is None:
            self.maybe.add(a)
        return Pair(a, b)

    def assign(self, target, op, value):
        v = self.ev(value) if value is not None else None
        if op is not None:
            v = self.binary(op, target, ("value", v))
        if target[0] == "id":
            name = target[1]
            m = re.fullmatch(r"x(\d+)", name)
            if m and name not in self.t:
                self.regs[name] = self.word(v)
            else:
                self.t[name] = v
        elif target[0] == "attr":
            self.store(target, v)
        elif target[0] == "idx":
            self.store(target, v)
        else:
            raise Undecided("a store this tool does not model")

    def run(self):
        """Interpret to the end. Raises Bad or Undecided; returns what was scored."""
        p, i, steps = self.p, 0, 0
        n = len(p.src)
        while True:
            steps += 1
            if steps > STEPS:
                raise Undecided("the text ran past its budget")
            if i >= n:
                raise Undecided("the text ran off its last line")
            self.path.append(i)
            s = p.stmt(i)
            k = s[0]
            if k == "ifone":
                if not self.truth(self.ev(s[1])):
                    i += 1
                    continue
                s = s[2]
                k = s[0]
            if k in ("skip", "loop"):
                i += 1
            elif k == "if":
                if self.truth(self.ev(s[1])):
                    i += 1
                else:
                    i = self.arm(p.close[i])
            elif k in ("else", "elif"):
                i = p.chain_end(i) + 1          # the arm above ran: leave the chain
            elif k == "close":
                j = p.open[i]
                i = j if p.stmt(j)[0] == "loop" else i + 1
            elif k == "break":
                if p.loop[i] is None:
                    raise Undecided("a break outside a loop")
                i = p.close[p.loop[i]] + 1
            elif k == "continue":
                if p.loop[i] is None:
                    raise Undecided("a continue outside a loop")
                i = p.loop[i]
            elif k in ("leave", "again"):
                j = p.named.get(s[1])
                # Dart: the jump has to stand in the statement the label is on, and
                # `continue` names a loop.
                if j is None or not j < i < p.chain_end(j) or (
                        k == "again" and p.stmt(j)[0] != "loop"):
                    raise Bad(f"`{s[0]}` names {s[1]}, which no statement around "
                              "it carries")
                i = p.chain_end(j) + 1 if k == "leave" else j
            elif k == "goto":
                if s[1] not in p.labels:
                    raise Undecided("a goto to a label that is not printed")
                i = p.labels[s[1]]
            elif k == "set":
                self.assign(s[1], s[2], s[3])
                i += 1
            elif k == "do":
                self.ev(s[1])
                i += 1
            elif k == "return":
                return self.returns(self.ev(s[1]) if len(s) > 1 else None)
            elif k == "throw":
                if s[1][0] == "call":
                    self.ev(s[1])
                else:
                    self.called("throw", [self.ev(s[1])])
                return self.scored
            elif k == "jump":
                self.flush()
                end = self.end()
                if end[0] != "jump":
                    raise Bad(f"the text jumps away where the machine ends in {end[0]}")
                self.same(self.ev(s[1]), end[1], "where a jump through a register goes")
                return self.scored
            elif k == "rethrow":
                self.called("rethrow", None)
                return self.scored
            else:
                raise Undecided(f"a statement this tool does not model ({k})")

    def arm(self, j):
        """Where a failed test goes: into the `else`, the next test, or past the `}`."""
        s = self.p.stmt(j)
        while s[0] == "elif":
            if self.truth(self.ev(s[1])):
                return j + 1
            j = self.p.close[j]
            s = self.p.stmt(j)
        return j + 1

    def returns(self, v):
        self.flush()
        end = self.end()
        if end[0] != "ret":
            raise Bad(f"the text returns where the machine ends in {end[0]}")
        if v is None:
            return self.scored
        if self.facts.get("returns_double") or (len(end) > 3 and end[3]):
            # The result is in d0, and the text spells a double as it spells a word.
            self.scored["the value returned not stated"] += 1
            return self.scored
        if isinstance(v, Pair):
            # One name for both registers: scored where the machine's second is
            # the same call's, and not scored otherwise, since a function that
            # returns one value leaves x1 as it happens to be.
            self.same(v.a, end[1], "the value returned")
        else:
            self.same(v, end[1], "the value returned")
        return self.scored



# -- one binary ---------------------------------------------------------------

class Binary:
    """A loaded binary and what a lift of one of its functions needs."""

    def said(self):
        """({text: pool offsets}, {bits: pool offsets}): what tier 3 prints for a
        slot of the pool by the object it holds, and the slots that hold a boxed
        double, by its bits."""
        if self._said is None:
            from jadart.disasm import _pool_shape
            held = getattr(self.pool_map, "held", None)
            texts, boxes = collections.defaultdict(list), collections.defaultdict(list)
            if held is not None:
                start, size, tag = _pool_shape(held.arch)
                doubles = getattr(held.fr, "doubles", {})
                for q, (kind, val) in enumerate(held.fr.pool):
                    off = start + q * size - tag
                    if kind != "ref":
                        continue
                    if val in doubles:
                        boxes[doubles[val] & M64].append(off)
                        continue
                    text = held.lift_object(off) or held.lift_value(off)
                    if text is not None:
                        texts[text].append(off)
            self._said = dict(texts), dict(boxes)
        return self._said

    def __init__(self, path, names=True):
        from jadart import expr
        from jadart.branches import row_kinds
        from jadart.disasm import (annotate, build_pool_map, disassemble_range,
                                   function_name_by_pc, load_instructions,
                                   monomorphic_entry)
        self.expr = expr
        self.watch = Watch(expr)
        self.image, self.fr, _ = load_instructions(path)
        self.arch = getattr(self.image, "arch", None)
        name = getattr(self.arch, "name", self.arch)
        if name not in (None, "arm64"):
            raise SystemExit(f"fncheck runs arm64 only, and this is {name}")
        self.pc_to_name = function_name_by_pc(self.image, self.fr)
        self.pool_map = build_pool_map(self.fr, self.arch)
        self.arity = expr.make_arity_resolver(self.image)
        self.returns = expr.make_return_resolver(self.image, self.fr)
        self._said = None
        self._dis, self._ann = disassemble_range, annotate
        self._kinds, self._mono = row_kinds, monomorphic_entry

    def ranges(self):
        return list(self.image.all_ranges)

    def lift(self, cr):
        """(rows, lines, call sites by row, entry) or None where there is no body."""
        dis = self._dis(self.image, cr)
        if not dis:
            return None
        ann = self._ann(dis, self.pc_to_name, self.pool_map,
                        kinds=self._kinds(self.image, dis))
        with self.watch:
            lines = self.expr.lift_function(
                ann, self.pool_map, arity=self.arity, returns=self.returns,
                arch=self.arch, mono=self._mono(self.image, cr))
        g = self.watch.graph
        if g is None:
            return None
        return ann, list(lines), self.watch.by_row(), g.entry


def check(binary, cr, trials, seed, lifted=None):
    """One function: a list of (outcome, detail, scored) per trial, the outcome one of
    "agreed", "undecided", "disagreed". None where the function has no body."""
    got = lifted or binary.lift(cr)
    if got is None:
        return None
    ann, lines, sites, entry = got
    out = []
    try:
        prog = Program(lines, binary.said()[0])
    except Undecided as e:
        return [("undecided", str(e), {})] * trials
    widths, elems, dcalls = row_widths(ann), row_elems(ann), row_doubles(ann)
    fdoubles = row_frame_doubles(ann)
    mach = Machine(binary.image, cr, ann, sites, entry, binary.expr,
                   getattr(binary.pool_map, "held", None))
    returns = binary.returns
    in_d0 = returns(cr.pc_offset) == "d0" or returns.code_d0(cr.pc_offset)
    for t in range(trials):
        s = seed * 1000003 + cr.pc_offset * 131 + t
        regs, img, segs, facts = mach.run(s)
        facts["returns_double"] = in_d0
        facts["elems"] = elems
        facts["dcalls"] = dcalls
        facts["fdoubles"] = fdoubles
        facts["said"], facts["boxes"] = binary.said()
        text = Text(prog, regs, img, segs, facts, sites, widths, s)
        try:
            scored = text.run()
            out.append(("agreed", "", dict(scored)))
        except Undecided as e:
            out.append(("undecided", str(e), dict(text.scored), list(text.path)))
        except Bad as e:
            out.append(("disagreed", str(e), dict(text.scored), list(text.path)))
        except RecursionError:
            out.append(("undecided", "an expression nested too deeply", {}))
    return out


def sweep(path, step=1, trials=4, seed=1, only=(), verbose=False, out=sys.stdout,
          start=0):
    binary = Binary(path)
    runs, fns, why = collections.Counter(), collections.Counter(), collections.Counter()
    scored, bad = collections.Counter(), []
    ranges = binary.ranges()
    ranges = ([c for c in ranges if c.pc_offset in only] if only else ranges[start::step])
    for cr in ranges:
        try:
            res = check(binary, cr, trials, seed)
        except binary.expr.TooDeep:
            res = None
        if res is None:
            continue
        fns["functions"] += 1
        kinds = collections.Counter(r[0] for r in res)
        runs.update(kinds)
        for kind, detail, sc, *_ in res:
            scored.update(sc)
            if kind == "undecided":
                why[re.sub(r"0x[0-9a-f]+", "N", detail)[:70]] += 1
        if kinds["disagreed"]:
            fns["with a run that disagreed"] += 1
            first = next(r for r in res if r[0] == "disagreed")
            bad.append((cr.pc_offset, kinds["disagreed"], first[1]))
        elif kinds["agreed"]:
            fns["with a run that agreed"] += 1
        else:
            fns["undecided in every run"] += 1
        if verbose:
            for t, r in enumerate(res):
                print(f"  {cr.pc_offset:#x} trial {t}: {r[0]} {r[1]}", file=out)
    print(f"{path}", file=out)
    print(f"  functions: {dict(fns)}", file=out)
    print(f"  runs: agreed {runs['agreed']}, undecided {runs['undecided']}, "
          f"disagreed {runs['disagreed']}", file=out)
    print(f"  scored: {dict(scored)}", file=out)
    for reason, n in why.most_common(15 if not verbose else 40):
        print(f"  undecided {n:6d}  {reason}", file=out)
    for pc, n, detail in bad:
        print(f"  DISAGREED {pc:#x} in {n} of {trials} runs: {detail}", file=out)
    return {"functions": fns, "runs": runs, "why": why, "bad": bad, "scored": scored}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("binary")
    ap.add_argument("--step", type=int, default=1, help="every Nth function")
    ap.add_argument("--start", type=int, default=0, help="the first function taken")
    ap.add_argument("--trials", type=int, default=4, help="runs for each function")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--only", nargs="*", default=(), help="code offsets, 0x13d154")
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args()
    try:
        import unicorn  # noqa: F401
    except ImportError:
        print("fncheck needs unicorn: pip install 'jadart[cpu]'", file=sys.stderr)
        return 2
    res = sweep(a.binary, a.step, a.trials, a.seed,
                {int(x, 16) for x in a.only}, a.verbose, start=a.start)
    return 1 if res["bad"] else 0


if __name__ == "__main__":
    sys.exit(main())
