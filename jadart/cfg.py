"""Tier 2: control-flow reconstruction (jadart).

Builds a control-flow graph from a function's annotated disassembly and structures
it into if/else and while constructs, so a method body reads as nested pseudo-Dart
instead of a flat labelled listing. This tier stops at the CONTROL-FLOW skeleton,
with best-effort conditions plus the calls and string constants the Tier 1 annotator
already resolved. Expression reconstruction (recovering `balance -= amount` from
sub/stur) is Tier 3 and lives in expr.py. Irreducible regions fall back to `goto Ln`
(honest, never wrong).

CFG terminators: b, b.<cond>, cbz/cbnz/tbz/tbnz, ret, br, bx, and on arm32 every other
instruction that writes PC without being a call, read off its word (branches.exits).
On x86_64: jmp, the conditional jumps (j<cc>, jrcxz and loop), ret and the far returns,
each with or without a prefix (`bnd jmp`). Calls (bl/blr/call) fall through.
Structuring uses forward dominators (loop back edges) + post-dominators (if merge
points), both via the Cooper-Harvey-Kennedy iterative algorithm.
"""
from __future__ import annotations

import bisect
import functools
import itertools
import re
from collections import Counter
from operator import attrgetter
from dataclasses import dataclass, field

_COND_TERMS = ("cbz", "cbnz", "tbz", "tbnz")

#: The arm condition codes, exactly. arm64 spells a conditional branch `b.gt` and arm32
#: spells it `bgt`, so the second form has to be recognised by an exact suffix match and
#: not by "starts with b": `bl` is a CALL, and `bic`, `bfc` and `bx` are not branches at
#: all. Matching loosely would turn a call into a conditional edge, which cfgcheck would
#: then confirm as a control-flow claim the code does not make.
_CCS = frozenset({"eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc",
                  "hi", "ls", "ge", "lt", "gt", "le"})


#: x86_64's conditional jumps, as capstone spells them, by the arm condition code that
#: names the same test after a compare: `jb` is unsigned below, arm's `lo`. Which test it
#: is after anything else depends on what set the flags, and `_x64_cond` reads that. `jp`
#: and `jnp` read the parity flag, which arm has no code for: after `comisd` it says one
#: side is NaN, and they get names of their own (#448).
_X64_CC = {"je": "eq", "jne": "ne", "jl": "lt", "jge": "ge", "jle": "le", "jg": "gt",
           "jb": "lo", "jae": "hs", "jbe": "ls", "ja": "hi", "js": "mi", "jns": "pl",
           "jo": "vs", "jno": "vc", "jp": "p", "jnp": "np"}


#: x86_64's jumps that test the count register, and the jump that names the flag two of
#: them test beside it: `loope` goes on while rcx, lowered by one, is not 0 and ZF is
#: set. The Dart compiler is not known to write any of them (#589).
_X64_COUNT = {"jrcxz": "", "jecxz": "", "loop": "", "loope": "je", "loopne": "jne"}


def _bare(mn: str) -> str:
    """`mn` without the prefixes capstone prints in front of it: `jmp` for `bnd jmp` and
    for `bnd notrack jmp`, `ret` for `repz ret`. None of them changes what the row does
    to the flow, and read whole, `bnd jmp` was no jump and ran on into the code after it.
    No arm mnemonic has a space in it (#589)."""
    return mn[mn.rfind(" ") + 1:]


@functools.cache                    # mnemonics are few, and every pass asks (#596)
def cond_of(mn: str) -> str:
    """The condition code a conditional branch carries, or "" if it is not one."""
    if mn in _X64_CC:
        return _X64_CC[mn]
    if mn.startswith("b.") and mn[2:] in _CCS:
        return mn[2:]
    if len(mn) == 3 and mn[0] == "b" and mn[1:] in _CCS:
        return mn[1:]
    return ""


@functools.cache
def _is_cond(mn: str) -> bool:
    return bool(cond_of(mn)) or mn in _COND_TERMS or mn in _X64_COUNT


#: Instructions that trap and never continue at the next one: `brk`, `hlt` and `udf` on
#: arm64, `bkpt`, `udf` and `trap` on arm32 (capstone's name for the UDF word 0xe7ffdefe).
#: Dart emits `brk #0` (`bkpt #0` on arm32) after a call that does not return, so the
#: code after one is reached, when at all, by a branch from somewhere else. None of them
#: takes a condition, so the mnemonic is the whole test. x86_64's are `int3`, which Dart
#: emits where arm64 emits `brk #0`, `ud2` and `hlt` (#448), and `ud0` and `ud1`, which
#: trap as `ud2` does (#589).
TRAPS = frozenset({"brk", "hlt", "udf", "bkpt", "trap", "int3", "ud2", "ud0", "ud1"})

#: Instructions that leave the function for an address they do not name: `ret`, arm's
#: `br` and `bx`, and x86_64's far returns, returns from an interrupt or a system call,
#: and far jump, `ljmp`. Only `ret` prints as `return`: the others put back more than
#: the address, and stay as they are (#589).
_LEAVES = frozenset({"ret", "br", "bx", "retf", "retfq", "iret", "iretd", "iretq",
                     "sysret", "sysretq", "sysexit", "sysexitq", "ljmp"})


@functools.cache
def _is_term(mn: str) -> bool:
    # `bx` is arm32's return (`bx lr`) and also its indirect branch, which is the same
    # pair of roles arm64 splits between `ret` and `br`. x86_64's `jmp` is both `b` and
    # `br`, told apart by its operand (`_jumps`).
    return mn in _LEAVES or mn in ("b", "jmp") or _is_cond(mn)


def _jumps(mn: str, op: str) -> bool:
    """Whether the row is an unconditional jump to an address it names: arm's `b`, or
    x86_64's `jmp` with a number for its operand (#448)."""
    return mn == "b" or (mn == "jmp" and _target(op) is not None)


def _target(op: str):
    if "#" not in op:
        # x86_64 prints a branch target bare, `je 0x1f40`, or `je 8` for one below 10, and
        # nothing else is a bare number in a branch's operand: `jmp rax` has none (#448).
        t = op.strip()
        return int(t, 16) if re.fullmatch(r"0x[0-9a-f]+|\d", t) else None
    t = op.rsplit("#", 1)[1].strip().rstrip("]!")
    try:
        return int(t, 16) if t.startswith("0x") else int(t)
    except ValueError:
        return None


#: exit_target for an exit that names no address: a return, or an indirect jump.
EXIT_RETURN, EXIT_INDIRECT = -2, -3


@dataclass
class Block:
    addr: int
    insns: list                 # (addr, mn, op, note)
    succ: list = field(default_factory=list)   # successor block addrs, ordered
    term: str = ""              # terminator mnemonic
    cond: str = ""              # readable branch condition (for cond terminators)
    #: Where a branch out of this function goes, when it has one. A `b` or a conditional
    #: whose target is outside [lo, hi) has no successor block to point at, and dropping
    #: it left the reader with a body that simply stopped, or ran on into whatever block
    #: the structurer happened to place next: 997 such sites on the clean fixture.
    #: Recording the address lets the renderer say `goto sub_0x...` instead of nothing,
    #: or the name `disasm` gives that address where it gives one (`exit_names`).
    exit_target: int = -1
    #: "return" or "jump" when the last instruction leaves the function some other way
    #: than a direct branch: arm32's `pop {fp, pc}` or `ldr pc, [r4, #3]`, say. cexit
    #: when it does so only under a condition, and otherwise falls through to succ.
    exit: str = ""
    cexit: bool = False
    #: The instruction cut (disasm.MAX_INSNS) stops a long function before its end (#70).
    #: past_cut: exit_target lies in the part left undecoded, inside this function, so it
    #: is an address there and not another function's `sub_0x...`. cut_next: where this
    #: block falls through to past the cut, or -1; the not-taken arm of a conditional at
    #: the cut was recorded nowhere, and a backward one printed as `while (true) { }`.
    past_cut: bool = False
    cut_next: int = -1
    #: True when nothing runs past this block's last instruction although it is neither a
    #: branch nor a return: a trap, or a call to a stub that throws (`ends` in build_cfg).
    #: It has no successor, and `structure` steps from it to the block after it, because
    #: that code can be a catch entry which only an exception edge leads to.
    ends_path: bool = False
    #: True for a stack check's slow path that is the call to the stub and the branch
    #: back and nothing else, which the caller cut off from its check (tier 3's
    #: strip_boilerplate). The step past a trap does not land on it: no catch entry
    #: starts there, and placed, it printed as a label holding a goto back (#423).
    idle: bool = False
    #: Where the row after the last one starts, on x86_64, whose rows are of any length;
    #: -1 where that is the last one's address plus 4 (#448).
    next_at: int = -1


#: How an unsigned comparison is spelled: the signed operator with this in front of it,
#: `x1 u< x2`, as Binary Ninja's HLIL writes it. Dart has no unsigned comparison, so
#: there is no Dart spelling to borrow as `>>>` was for the unsigned shift, and the
#: signed operator is a different predicate whenever exactly one side has its top bit
#: set: `x1 < x2` passes the negative index that a bounds check, `cmp x1, x2; b.hs`,
#: rejects. Every unsigned operator printed is built here and nowhere else.
_UNSIGNED = "u"


def _unsigned(rel: str) -> str:
    return _UNSIGNED + rel


_NEG = {"==": "!=", "!=": "==", "<": ">=", ">=": "<", "<=": ">", ">": "<="}
_NEG.update({_unsigned(a): _unsigned(b) for a, b in list(_NEG.items()) if a[0] in "<>"})


def _balanced(text: str) -> bool:
    depth = 0
    for ch in text:
        depth += (ch == "(") - (ch == ")")
        if depth < 0:
            return False
    return depth == 0


#: A floating-point register as cfg names a compare's operand.
_FP_REG = re.compile(r"\b(?:[dsh](?:3[01]|[12]\d|\d)|xmm(?:1[0-5]|\d))\b")


def negate_cond(cond: str) -> str:
    """Negate a condition (then-branch is the fallthrough = branch not taken).

    `a == b && c == d`, the `cmp; cmpeq` arm32 tests a 64-bit value with, negates to
    `a != b || c != d`. Flipping only the first operator printed `a != b && c == d`, and
    2,821 of the 2,827 such conditions in arm32-2.19.6's tier 2 read that way (#70). Only
    an operator outside every parenthesis is the condition's own: the one inside
    `(x >> 1)` or a call belongs to an operand."""
    if isinstance(cond, Joined):
        return cond.negated()
    if cond.startswith("!(") and cond.endswith(")") and _balanced(cond[2:-1]):
        return cond[2:-1]
    for op, dual in ((" && ", " || "), (" || ", " && ")):
        if op in cond:
            sides = cond.split(op)
            # a quote may hold the `&&` or `||`, in a string literal tier 3 substituted
            quoted = '"' in cond or "'" in cond
            if dual in cond or quoted or not all(map(_balanced, sides)):
                return f"!({cond})"
            sides = [negate_cond(s) for s in sides]
            if any(s.startswith("!(") for s in sides):
                return f"!({cond})"
            return dual.join(sides)
    parts, depth = cond.split(" "), 0
    for i, tok in enumerate(parts):
        if depth == 0 and tok in _NEG:
            if tok not in ("==", "!=") and _FP_REG.search(cond):
                # Two doubles are unordered when either is NaN, and then every ordering
                # is false: `d0 >= d1` is not "not `d0 < d1`" (#402).
                return f"!({cond})"
            parts[i] = _NEG[tok]
            return " ".join(parts)
        depth += tok.count("(") - tok.count(")")
    return f"!({cond})"


class Joined(str):
    """A condition two branches decide between them: `left`, then the rows of block `at`,
    then `right`, joined by `op`, `" || "` or `" && "`, and read left to right, as Dart
    reads one, so `right` is asked only where `left` did not settle it (#425).

    `left` is spelled from the flags of the block before the `if`, and `right` from the
    flags of `at`, whose rows are a compare and no more (`short_circuits`). Either side
    can be a Joined itself, a chain of three tests or more. `out` is the block both
    sides lead to where `left` settles it, reached from there without the rows of `at`
    (#592). As a str it is the whole condition at register level, which is what tier 2
    and a test read."""

    def __new__(cls, op, left, at, right, out=None):
        self = super().__new__(cls, op.join((_side(left, op), _side(right, op))))
        self.op, self.left, self.at, self.right, self.out = op, left, at, right, out
        return self

    def negated(self):
        """De Morgan's: `!(a || b)` is `!a && !b`, with each block where it was."""
        dual = " && " if self.op == " || " else " || "
        return Joined(dual, negate_cond(self.left), self.at, negate_cond(self.right),
                      self.out)

    def blocks(self) -> list:
        """The blocks whose rows the condition holds, in the order they run."""
        # A walk, not a recursion: a fold of carried rows joins a run of a thousand
        # tests into one condition this deep, and it is read where a RecursionError
        # was already caught (#425).
        out, todo = [], [self]
        while todo:
            c = todo.pop()
            if not isinstance(c, Joined):
                out.append(c)
                continue
            todo += [c.right] if isinstance(c.right, Joined) else []
            todo.append(c.at)
            todo += [c.left] if isinstance(c.left, Joined) else []
        return out


def _side(cond, op) -> str:
    """`cond` as one side of a condition joined by `op`: in parentheses where it has an
    operator of the other kind outside every parenthesis, which would bind it apart."""
    other = " && " if op == " || " else " || "
    if other in cond and not (cond.startswith("!(") and cond.endswith(")")
                              and _balanced(cond[2:-1])):
        return f"({cond})"
    return cond


def _tok(t: str) -> str:
    """One operand as it should read in a condition. arm64 writes immediates as `#4`, and
    spells the constant zero as a register, which is not how a comparison against zero
    should read."""
    t = t.strip()
    if t in ("xzr", "wzr"):
        return "0"
    return t[1:] if t.startswith("#") else t


def _int(t: str):
    """`#0x1c` / `4` -> int, else None."""
    t = t.strip().lstrip("#").strip()
    try:
        return int(t, 16) if t.lower().startswith(("0x", "-0x")) else int(t)
    except ValueError:
        return None


#: Relational spelling for each condition code after an integer compare. hs, lo, hi and
#: ls read the carry: they compare the operands as unsigned, and printed with the signed
#: operators they were a different test (24 of 40 random entry states of `cmp x5, x6;
#: cset x0, lo` against a CPU, #371).
_REL = {"eq": "==", "ne": "!=", "lt": "<", "le": "<=", "gt": ">", "ge": ">=",
        "mi": "<", "pl": ">="}
_CARRY = {"cc": "<", "lo": "<", "cs": ">=", "hs": ">=", "ls": "<=", "hi": ">"}
#: After `fcmp`: each condition as an ordering of the two values, and whether it is
#: that ordering's negation, the conditions that also hold when one is NaN (#402).
_FP_REL = {"eq": ("==", False), "ne": ("!=", False),
           "mi": ("<", False), "lo": ("<", False), "cc": ("<", False),
           "pl": ("<", True), "hs": ("<", True), "cs": ("<", True),
           "ls": ("<=", False), "hi": ("<=", True),
           "ge": (">=", False), "lt": (">=", True),
           "gt": (">", False), "le": (">", True)}
_REL.update({cc: _unsigned(rel) for cc, rel in _CARRY.items()})

#: Flag sources that set C and V to constants rather than computing them: the logical
#: operations. After one of them only Z (eq/ne) and N (mi/pl) carry information, and a
#: carry-based branch means something the operands cannot express, `b.hi` after `tst`
#: is unconditionally FALSE, not `(a & b) > 0`. Measured on the corpus binary, the
#: compiler only ever emits eq/ne there, so this guard costs nothing and closes the hole.
_LOGICAL_FLAGS = ("tst", "ands", "bics")
_Z_N_ONLY = frozenset({"eq", "ne", "mi", "pl"})


def _cond_for(ctx, mn, op, tier2=False, ecx=False) -> str:
    """The condition of a branch, given the instructions before it on its one path.

    _cond_text reads the instruction right before the branch. On arm32 the compare is
    often a step further back, or is two compares (#70), and these are read here:
    `vcmp.f64; vmrs APSR_nzcv, fpscr` compares two doubles like `fcmp`, `cmp a, b;
    cmpeq c, d; beq` is `a == b && c == d` (and `bne` its negation), and `asrs rD, rS,
    #n` leaves the bit it shifted out in C and the shifted value in N and Z.

    `ecx` is whether an x86_64 `loop` or `jrcxz` reads ecx and not rcx (`_x64_count`)."""
    if mn in _X64_COUNT:
        return _x64_count(ctx, mn, "ecx" if ecx or mn == "jecxz" else "rcx")
    if mn in _X64_CC:
        return _x64_cond(ctx, mn)
    cc = cond_of(mn)
    last = ctx[-1] if ctx else None
    if last is None:
        return _cond_text(None, mn, op)
    _a, lm, lo_, _n = last
    if lm == "vmrs" and len(ctx) >= 2 and ctx[-2][1].startswith(("vcmp", "vcmpe")):
        a2, _m, vo, n2 = ctx[-2]
        return _cond_text((a2, "fcmp", vo, n2), mn, op)
    if lm == "cmpeq" and len(ctx) >= 2 and ctx[-2][1] == "cmp" and cc in ("eq", "ne"):
        one = _cond_text(ctx[-2], "b" + cc, "")
        two = _cond_text((last[0], "cmp", lo_, last[3]), "b" + cc, "")
        if "?" in one or "?" in two:
            return "?"
        return f"{one} && {two}" if cc == "eq" else f"{one} || {two}"
    if lm == "asrs":
        parts = [_tok(p) for p in lo_.split(",")]
        n = _int(parts[2]) if len(parts) == 3 else None
        # `asrs r0, r0, #1` overwrites its source, so a condition naming r0 would name
        # the shifted value rather than the one the flags came from; 2 of 1,316.
        if n is not None and n > 0 and parts[0] != parts[1]:
            src = parts[1]
            if cc in ("cc", "lo", "cs", "hs"):
                bit = f"{src} & 1" if n == 1 else f"({src} >> {n - 1}) & 1"
                return f"({bit}) {'==' if cc in ('cc', 'lo') else '!='} 0"
            if cc in _REL and cc in ("eq", "ne", "mi", "pl"):
                return f"({src} >> {n}) {_REL[cc]} 0"
    return _cond_text(last, mn, op, tier2)


def _cond_text(prev_cmp, mn, op, tier2=False) -> str:
    """Best-effort condition for a conditional terminator, from the preceding flag-setting
    instruction and the branch. Approximate (registers, not source names).

    Only `cmp` and `fcmp` compare their two operands against each other. The others set
    the flags from a computed value and are therefore comparisons against zero, `tst`
    ands, `cmn` adds. Treating them all as `cmp` turned `tst x1, x2; b.eq` into `x1 != x2`
    when it means `(x1 & x2) == 0`: not a near miss but the wrong predicate over the wrong
    values.

    `tier2` is set where the text is printed as it is. Tier 3 reads a 32-bit signed
    condition after an add from the sum it spells (`expr._cond32`); tier 2 prints that
    sum, which reads as the sign of the wrapped sum, and so spells it as at 64 bits
    (`_sum_order`).
    """
    cc = cond_of(mn)
    if mn in ("cbz", "cbnz"):
        reg = op.split(",")[0].strip()
        return f"{reg} == 0" if mn == "cbz" else f"{reg} != 0"
    if mn in ("tbz", "tbnz"):
        # `tbz xN, #b, #target` tests ONE bit of xN. Rendering it as `bit(<the whole
        # operand string>)` put the branch target inside what read as a function call, so
        # the printed predicate named a value that is not an input to it at all. The
        # test itself is exact and has a Dart spelling.
        parts = [p.strip() for p in op.split(",")]
        bit = _int(parts[1]) if len(parts) >= 2 else None
        if bit is None:
            return f"? {'==' if mn == 'tbz' else '!='} ?"
        reg = parts[0]
        lhs = f"{reg} & 1" if bit == 0 else f"({reg} >> {bit}) & 1"
        return f"{lhs} == 0" if mn == "tbz" else f"{lhs} != 0"
    # mi/pl are "result negative"/"not negative"; against a zero right-hand side that is
    # exactly < and >=. After a compare the difference is that left side
    # (`_difference_sign`).
    rel = _REL.get(cc, cc)
    lhs = rhs = "?"
    if prev_cmp:
        _a, pm, po, _n = prev_cmp
        parts = [_tok(p) for p in po.split(",")]
        if pm in ("fcmp", "fcmpe") and cc in ("vs", "vc") and len(parts) >= 2:
            # V after a floating-point compare is "unordered": one side is NaN. Printed
            # as `d0 vs d1` it named no predicate at all (#70).
            nan = (f"isNaN({parts[0]})" if parts[1] in ("0", "0.0", parts[0]) else
                   f"isNaN({parts[0]}) || isNaN({parts[1]})")
            return nan if cc == "vs" else f"!({nan})"
        if cc in ("vs", "vc"):
            # After an integer compare or add V is the signed overflow of it, which no
            # operator spells: `cmp x5, x6; b.vs` printed `x5 vs x6`, a test that reads
            # as an order and holds on none of its values (#401). Declined.
            return "?"
        if pm in ("fcmp", "fcmpe") and len(parts) >= 2:
            # `fcmp` sets NZCV to 1000 for less, 0110 for equal, 0010 for greater and
            # 0011 for unordered, a NaN on either side. Each condition holds for one,
            # two or three of the four: the ones that hold on unordered are the
            # negation of an ordering, which a NaN makes false. `d0 >= d1` for pl, hs
            # and ge printed the same test three times where pl and hs also hold on NaN
            # and ge does not; lt printed `d0 < d1`, false on NaN where the CPU takes
            # the branch (#402).
            if cc not in _FP_REL:
                return "?"
            op_, neg = _FP_REL[cc]
            text = f"{parts[0]} {op_} {parts[1]}"
            return f"!({text})" if neg else text
        elif pm == "cmp" and len(parts) >= 2:
            lhs = parts[0]
            rhs = parts[1] if len(parts) == 2 else _shifted(parts[1:])
            if rhs is None:
                return "?"
            lhs, rhs = _difference_sign(cc, lhs, rhs)
        elif pm in ("subs", "negs") and len(parts) >= 3:
            # `subs xD, xA, xB` sets exactly the flags `cmp xA, xB` sets; xD is the
            # destination, and reading it as the left operand compared the wrong register
            # entirely. Naming the two sources is both exact and shorter than the
            # `(xA - xB) rel 0` form it replaces.
            rhs2 = parts[2] if len(parts) == 3 else _shifted(parts[2:])
            if rhs2 is None:
                return "?"
            lhs, rhs = _difference_sign(cc, parts[1], rhs2)
        elif pm == "cmn" and len(parts) >= 2:
            # The third operand shifts or extends the second, as it does for `cmp`:
            # `cmn x5, w6, sxtw` printed `(x5 + x6)`, the register whole (#369).
            b = parts[1] if len(parts) == 2 else _shifted(parts[1:])
            if b is None:
                return "?"
            lhs, rhs = _sum_order(cc, parts[0], b, tier2)
            if lhs == "?":
                return f"? {rel} ?"
            if cc in _CARRY:
                # ...and with it spelled the carry is the carry out of that sum, as
                # after `adds`. It printed `?` while the sum left the shift out.
                if cc in ("hi", "ls"):
                    return _carry_above(cc, parts[0], b)
                rel, rhs = _carry_out(cc, parts[0], b)
        elif pm == "adds" and len(parts) >= 3:
            b = parts[2] if len(parts) == 3 else _shifted(parts[2:])
            if b is None:
                return "?"
            lhs, rhs = _sum_order(cc, parts[1], b, tier2)
            if lhs == "?":
                return f"? {rel} ?"
            if cc in _CARRY:
                if cc in ("hi", "ls"):
                    return _carry_above(cc, parts[1], b)
                rel, rhs = _carry_out(cc, parts[1], b)
        elif pm in _LOGICAL_FLAGS and cc in _Z_N_ONLY:
            a, b = (parts[0], parts[1]) if pm == "tst" else (
                (parts[1], parts[2]) if len(parts) >= 3 else (parts[0], parts[-1]))
            # `tst x5, x6, lsl #3` tests x5 against x6 << 3, as `cmp` compares against
            # it: the shift was dropped, and `(x5 & x6) == 0` is another test (#373).
            tail = parts[2:] if pm == "tst" else parts[3:]
            if tail:
                b = _shifted([b] + tail)
                if b is None:
                    return "?"
            lhs, rhs = f"({a} & {'~' if pm == 'bics' else ''}{b})", "0"
    return f"{lhs} {rel} {rhs}"


def _difference_sign(cc, a, b):
    """`(lhs, rhs)` for condition `cc` after `a - b`, the compared operands otherwise.

    mi and pl read N, the sign of the difference as it wrapped at 64 bits, which is not
    the order of the two operands when the subtraction overflows: `cmp x5, x6; b.mi`
    printed `x5 < x6`, false for x5 = 0x8000000000000000 and x6 = 1 where N is clear
    (3 of 40 entry states against a CPU, #399). Dart's ints wrap at 64 bits as the
    machine does, so `(x5 - x6) < 0` is the flag. Against zero nothing overflows."""
    if cc in ("mi", "pl") and _int(b) != 0:
        return f"({a} - {b})", "0"
    return a, b


def _sum_order(cc, a, b, tier2=False):
    """`(lhs, rhs)` for condition `cc` after the flags of `a + b`, `?` when unspelled.

    lt, ge, gt and le read N and V together: the sign of the sum taken without wrapping,
    which is the order of a against -b. Printed as `(x5 + x6) < 0` they read the sign of
    the wrapped sum, false for x5 = 0x7fffffffffffffff and x6 = 1 where the CPU takes lt's
    fall through (60 of 72 such programs against a CPU, #400). With a constant k the test
    is `a < -k`, exact since -k fits. With a register, -b overflows at the most negative
    value and no short spelling is exact, so it is declined. At 32 bits tier 3 reads the
    sum as the sign of a sum of sign-extended halves, which cannot overflow, and keeps it.
    Tier 2 printed the same `(w5 + w6) < 0` for lt and for mi, which differ where the
    32-bit add overflows (#438), and spells it as at 64 bits: -k fits in 32 bits too."""
    if cc not in ("lt", "ge", "gt", "le") or (a.startswith("w") and not tier2):
        return f"({a} + {b})", "0"
    k = _int(b)
    if k is None:
        return "?", "?"
    return a, str(-k)


def _carry_out(cc, a, b):
    """`(rel, rhs)` for the carry condition `cc` after `a + b`, the sum on the left.

    After an add the carry is the carry out of it, and the sum wrapped exactly when it
    is below either operand, read unsigned: hs is that, lo its negation. `(x5 + x6) >=
    0` for hs was the sign of the sum, another flag (15 of 40 entry states against a
    CPU, #371). The operand named is the constant where there is one and the first
    otherwise, which in an allocation's `adds x1, x0, x2` is the top it loaded and not
    the size it computed. hi and ls also read Z, two tests of the sum in one condition,
    and `_carry_above` spells them."""
    return _unsigned(_NEG[_CARRY[cc]]), b if _int(b) is not None else a


def _carry_above(cc, a, b):
    """hi or ls after the flags of `a + b`, `?` where there is no exact short spelling.

    hi is the carry out with a sum that is not zero, and printed `? u<= ?` (#419). The
    carry of a + k is set when a is above ~k, so with k not zero hi holds when a is
    above ~k + 1, which is -k at the operand's width: `cmn w1, #5; b.hi` is `w1 u> -5`.
    With k zero nothing carries and hi never holds, `a u> -1`. Against a register the
    sum is zero also where b is, which needs a test of its own: declined."""
    k = _int(b)
    if k is None:
        return f"? {_REL[cc]} ?"
    return f"{a} {_REL[cc]} {-k if k else -1}"


#: What may run between an x86_64 compare and its jump without writing a flag: the moves,
#: `lea`, `push`, `pop`, the SSE moves and `nop`. Almost every other instruction writes
#: some flag, `inc` and `dec` all but the carry, a shift by `cl` none when `cl` is 0. So
#: anything not listed stands between the jump and the compare before it, and the
#: condition is `?` (#448).
_X64_KEEPS_FLAGS = frozenset({
    "mov", "movabs", "movzx", "movsx", "movsxd", "lea", "push", "pop", "nop",
    "movsd", "movss", "movq", "movd", "movaps", "movapd", "movups", "movupd",
    "movdqa", "movdqu"})

#: Each x86_64 integer register name by the 64-bit register it is part of, so that a write
#: to `ecx` is seen to change what `rcx` held (#448).
_X64_FAMILY = {}
for _f in "abcd":
    _X64_FAMILY.update(dict.fromkeys(
        ("r" + _f + "x", "e" + _f + "x", _f + "x", _f + "l", _f + "h"), "r" + _f + "x"))
for _f in ("si", "di", "sp", "bp"):
    _X64_FAMILY.update(dict.fromkeys(("r" + _f, "e" + _f, _f, _f + "l"), "r" + _f))
for _f in map(str, range(8, 16)):
    _X64_FAMILY.update(dict.fromkeys(("r" + _f, "r" + _f + "d", "r" + _f + "w",
                                      "r" + _f + "b"), "r" + _f))
#: ...and how many bits of it each name is, but for `ah` to `dh`, which hold bits 8 to 15.
_X64_BITS = {r: 64 if r[0] == "r" and r[-1] not in "dwb" else
             32 if r[0] == "e" or r[-1] == "d" else
             8 if r[-1] in "lb" else 16 for r in _X64_FAMILY if r[-1] != "h"}
_X64_WORD = re.compile(r"\b[a-z][a-z0-9]*\b")
_X64_SIZE = re.compile(r"^(?:byte|word|dword|qword|xmmword|ymmword|tbyte) ptr ")
_X64_PTR_BITS = {"byte": 8, "word": 16, "dword": 32}
#: The conditions that read the two sides of a compare as signed.
_CC_SIGNED_ORDER = frozenset({"lt", "ge", "le", "gt", "mi", "pl"})
_X64_FP_CMP = frozenset({"comisd", "ucomisd", "comiss", "ucomiss"})
#: After `test`, `and`, `or` and `xor` the overflow and carry flags are clear, so the
#: signed orders and `jbe`/`ja` read the result alone, against zero.
_X64_LOGICAL_REL = {"eq": "==", "ne": "!=", "mi": "<", "pl": ">=", "lt": "<",
                    "ge": ">=", "le": "<=", "gt": ">", "ls": "==", "hi": "!="}


def _x64_regs(text: str) -> set:
    """The registers `text` names, each as its 64-bit register; xmm registers as named,
    and fs and gs, which move the address `fs:[0x28]` names. The other segment registers
    move none in 64-bit code."""
    return {_X64_FAMILY.get(t, t) for t in _X64_WORD.findall(text)
            if t in _X64_FAMILY or t.startswith("xmm") or t in ("fs", "gs")}


def _x64_writes(m, o) -> tuple:
    """(registers, whether memory) a row of _X64_KEEPS_FLAGS writes: what its first
    operand names, and what its text does not show. Those were compared with the writes
    capstone lists and with the ones a CPU emulator makes, over the encodings of each.

    `push` and `pop` move rsp. `movsd` is two instructions: the SSE move, and with memory
    on both sides the string move, which steps rdi and rsi past what it copied. Behind an
    F2 it counts rcx down as well, and capstone prints it with no prefix, so rcx is taken
    as written. A long `nop` has an operand and writes nothing."""
    dst, _sep, src = o.partition(",")
    if m == "nop":
        return set(), False
    if m in ("push", "pop"):
        to = _x64_regs(dst) if m == "pop" and "[" not in dst else set()
        return to | {"rsp"}, m == "push" or "[" in dst
    if "[" not in dst:
        return _x64_regs(dst), False
    return {"rdi", "rsi", "rcx"} if "[" in src else set(), True


def _x64_count(ctx, mn, reg) -> str:
    """The condition of an x86_64 jump on the count register `reg` (#589).

    `jrcxz` tests it as it is. `loop` takes one off it first, goes on while it is not 0,
    and writes no flag, so it reads `--rcx != 0`: the row is not printed, and a condition
    without the decrement would lose the write. `loope` and `loopne` ask for ZF as well,
    which the last compare left: `--rcx != 0 && rax == rdx`. A compare that names rcx read
    it before the decrement, and past the `--rcx` its name is the new value: `?`."""
    if mn in ("jrcxz", "jecxz"):
        return f"{reg} == 0"
    left = f"--{reg} != 0"
    if not _X64_COUNT[mn]:
        return left
    zf = _x64_cond(ctx, _X64_COUNT[mn])
    if "rcx" in _x64_regs(zf):
        zf = "?"
    return f"{left} && {_side(zf, ' && ')}"


def _x64_cond(ctx, mn) -> str:
    """The condition of x86_64 jump `mn`, given the rows before it on its one path (#448).

    The flags come from the last row before the jump that writes them, so the rows that
    do not (_X64_KEEPS_FLAGS) are stepped over, and so are jumps this path fell through:
    a block that is a jump alone reads the compare before the one ahead of it, as on
    arm32 (`_conditions_from_the_block_before`). Past the fall through of a `jp` neither
    side of a `comisd` is NaN, which is how the compiler tests a double before `je`. A
    row stepped over that writes a register the compare names, or memory where it reads
    memory, changed what the condition would name: `?`. A `loop` stepped over writes rcx
    (#589)."""
    cc = _X64_CC[mn]
    ordered, regs, mem = False, set(), False
    for k in range(len(ctx) - 1, -1, -1):
        _a, m, o, _n = ctx[k]
        jump = _bare(m)
        if jump in _X64_CC or jump in _X64_COUNT:
            ordered = ordered or jump == "jp"
            if jump.startswith("loop"):
                regs.add("rcx")
            continue
        if m not in _X64_KEEPS_FLAGS:
            if (mem and "[" in o) or (regs & _x64_regs(o)):
                return "?"
            if m in ("sar", "shr"):
                return _x64_shifted_out(ctx[k - 1] if k else None, o, cc, regs)
            return _x64_flags_from(m, o, cc, ordered)
        to, stores = _x64_writes(m, o)
        regs |= to
        mem = mem or stores
    return "?"


def _x64_shifted_out(before, o, cc, regs) -> str:
    """The carry after `sar r, n` or `shr r, n`: bit n-1 of what r held, which is how
    Dart tests a Smi's tag, `movsxd rbx, edx; sar rbx, 1; jae` for arm64's `tbz w2, #0`.
    The shift wrote over r, so the bit is named only where the row before copied r from
    a register that holds it still at the jump: not one of `regs`, written since, and not
    a bit past the width copied, which a `movsx` fills with the sign and a `movzx` with 0.
    `?` otherwise, and after a shift by `cl` or by 0, which may write no flag (#448)."""
    parts = [p.strip() for p in o.split(",")]
    n = _int(parts[1]) if len(parts) == 2 else None
    if n is None or cc not in ("lo", "hs") or before is None:
        return "?"
    _a, m, bo, _n = before
    to, _sep, src = (p.strip() for p in bo.partition(","))
    if (m not in ("mov", "movsxd", "movsx", "movzx")
            or not all(r in _X64_BITS for r in (to, src, parts[0]))
            or _X64_FAMILY[to] != _X64_FAMILY[parts[0]]
            or _X64_FAMILY[src] in regs | {_X64_FAMILY[to]}
            or not 1 <= n <= min(_X64_BITS[src], _X64_BITS[parts[0]] - 1)):
        return "?"
    lhs = f"{src} & 1" if n == 1 else f"({src} >> {n - 1}) & 1"
    return f"{lhs} {'!=' if cc == 'lo' else '=='} 0"


def _x64_flags_from(m, o, cc, ordered) -> str:
    """Condition `cc` after x86_64 row `m o` set the flags, `?` where it is not spelled.

    `cmp a, b` subtracts b from a, as arm's `cmp` does, and reads the same way. `sub`,
    `add`, `and`, `or` and `xor` write their result over `a`, so the condition can name
    only that result: `a == 0` after `sub` is exact, `a < b` would name the difference.
    After `add` the carry, `jb`, is a carry out, the sum below what was added (as
    `_carry_out` spells it for arm's `adds`), where after a compare it is a borrow.
    `comisd` sets the flags as an unsigned compare would, and a NaN on either side sets
    all three it writes, so `jb`, `jbe` and `je` also hold on NaN and print as the
    negation of an ordering, or as the ordering past a `jp` (`_FP_REL` for arm64)."""
    parts = [p.strip() for p in o.split(", ")]
    if len(parts) != 2:
        return "?"
    if any(p in _X64_FAMILY or p.startswith("xmm") for p in parts):
        # a register gives the width, which the memory operand repeats (`qword ptr`)
        parts = [_X64_SIZE.sub("", p) for p in parts]
    a, b = parts
    if m == "cmp":
        if cc not in _REL:
            return "?"              # overflow and parity: no operator spells them
        if cc in _CC_SIGNED_ORDER and (k := _int(b)) is not None:
            # capstone prints the literal as the operand's width holds it, so -200 is
            # `0xffffff38` beside `ecx`, and a signed order would read it as above all.
            w = (_X64_BITS.get(a, 8) if a in _X64_FAMILY
                 else _X64_PTR_BITS.get(a.split(" ", 1)[0], 64))
            if k >> (w - 1) == 1:
                b = str(k - (1 << w))
        lhs, rhs = _difference_sign(cc, a, b)
        return f"{lhs} {_REL[cc]} {rhs}"
    if m in _X64_FP_CMP:
        nan = f"isNaN({a})" if a == b else f"isNaN({a}) || isNaN({b})"
        if cc in ("p", "np"):
            return nan if cc == "p" else f"!({nan})"
        if cc in ("hs", "hi"):
            return f"{a} {'>=' if cc == 'hs' else '>'} {b}"
        if cc in ("lo", "ls"):
            rel = "<" if cc == "lo" else "<="
            return f"{a} {rel} {b}" if ordered else f"!({a} {_NEG[rel]} {b})"
        if cc in ("eq", "ne"):
            if ordered:
                return f"{a} {_REL[cc]} {b}"
            eq = f"{a} == {b} || {nan}"
            return eq if cc == "eq" else f"!({eq})"
        return "?"
    if m in ("test", "and", "or", "xor"):
        v = a if m != "test" or a == b else f"({a} & {b})"
        rel = _X64_LOGICAL_REL.get(cc)
        return f"{v} {rel} 0" if rel else "?"
    if m in ("sub", "add"):
        if cc in ("eq", "ne", "mi", "pl"):
            return f"{a} {_REL[cc]} 0"
        if m == "add" and cc in ("lo", "hs") and not _x64_regs(a) & _x64_regs(b):
            return f"{a} {_unsigned('<' if cc == 'lo' else '>=')} {b}"
    return "?"


#: `cmp x0, x1, lsl #3` compares x0 against x1<<3, and dropping the third operand made
#: the rendered predicate name the wrong value: 134 sites on the clean fixture. Rendering
#: it keeps the comparison true to the instruction; a modifier with no spelling here
#: returns None so the caller falls back to `?` rather than printing a half-read compare.
_CFG_SHIFT = {"lsl": "<<", "lsr": ">>>", "asr": ">>"}


def _shifted(parts):
    """`['x1', 'lsl #3']` -> `x1 << 3`. None when the modifier is not a plain shift."""
    if len(parts) < 2:
        return parts[0] if parts else "?"
    tail = parts[1].strip().lower().split()
    if len(tail) == 2 and tail[0] in _CFG_SHIFT:
        amt = tail[1].lstrip("#")
        try:
            n = int(amt, 0)
        except ValueError:
            return None
        # An arm64 shift amount is 0..63. Anything else is not an encoding capstone can
        # produce, so it means the operand was not what it looked like; print nothing
        # rather than a shift that cannot happen.
        if not 0 <= n < 64:
            return None
        amt = str(n)
        # Parenthesised: `x9 + x10 << 1` re-parses as `(x9 + x10) << 1` in Dart, which
        # is not what the machine did.
        return f"({parts[0]} {_CFG_SHIFT[tail[0]]} {amt})"
    return None


def build_cfg(dis, exits=None, traps=TRAPS, cut_end=None,
              ends=frozenset(), tier2=False, conds=True) -> tuple[dict, int]:
    """Return ({addr: Block}, entry_addr) for a function's disasm
    (list of (addr, mn, op, note)).

    `exits` is branches.exits for the same rows: on arm32 the instructions that leave the
    function without being a call or a direct branch. Without it only `ret`, `br` and
    `bx` do, and arm32's usual return, `pop {fp, pc}`, ran on into the code after it in a
    quarter of its functions (#45).

    `traps` are the mnemonics that end a block with no successor (#57).

    `ends` are the ADDRESSES of instructions nothing runs past although the mnemonic does
    not say so, which in practice means a `bl` to a runtime stub that throws. Only the
    caller knows which callee cannot return (expr._ends_path), so it has to say. Without
    it such a block falls through and the structurer renders a path the machine never
    takes: `nextFocus` is three one-instruction blocks, each a `bl` to the null-cast-error
    stub, and the last printed as `throw NullCastError(); goto L_0x12c928;`, a jump out of
    a throw (#234).

    `cut_end` is where the range ends when the instruction cut stopped `dis` short of it
    (disasm.cut_end), else None. A target from the end of `dis` up to it is inside this
    function, in code not decoded, and so is the fallthrough of the last instruction
    (Block.past_cut, Block.cut_next).

    `tier2` spells the conditions to be printed as they are (`_cond_text`), and `conds`
    is False for a caller that reads the graph alone and none of them (#596)."""
    if not dis:
        return {}, 0
    exits = exits or {}
    addrs = [d[0] for d in dis]
    # x86_64 rows are of any length, and the rows say where the last one ends (#448)
    end_of_rows = getattr(dis, "end", None)
    lo, hi = addrs[0], addrs[-1] + 4 if end_of_rows is None else end_of_rows
    step = None if end_of_rows is None else dict(zip(addrs, addrs[1:] + [hi]))
    ecx = getattr(dis, "ecx", frozenset())
    cut = cut_end if cut_end is not None and cut_end > hi else None
    leaders = {lo}
    for i, (a, mn, op, _n) in enumerate(dis):
        if " " in mn:                       # not a call a row: arm has no prefix (#346)
            mn = _bare(mn)
        if _is_term(mn) or mn in traps or a in exits or a in ends:
            if i + 1 < len(dis):
                leaders.add(dis[i + 1][0])
            if mn == "b" or mn == "jmp" or _is_cond(mn):    # `jmp rax` has no target
                t = _target(op)
                if t is not None and lo <= t < hi:
                    leaders.add(t)
    leaders = sorted(leaders)
    blocks = {}
    for li, la in enumerate(leaders):
        end = leaders[li + 1] if li + 1 < len(leaders) else hi
        # `dis` is address-ordered, so a block is a contiguous slice. Scanning to the end
        # of the function for every leader made this insns x blocks, about two million
        # iterations on a 4000-instruction function, for a slice bisect finds directly.
        insns = dis[bisect.bisect_left(addrs, la):bisect.bisect_left(addrs, end)]
        blk = Block(addr=la, insns=insns, next_at=-1 if step is None else end)
        if insns:
            a, mn, op, _n = insns[-1]
            blk.term = mn = _bare(mn) if " " in mn else mn
            ex = exits.get(a)
            if ex is not None:
                cc, is_return = ex
                blk.exit = "return" if is_return else "jump"
                if cc:
                    # Leaves only when the condition holds, so it also falls through.
                    blk.cexit = True
                    blk.cond = _cond_for(insns[:-1], "b" + cc, op, tier2)
                    blk.succ = [end] if end < hi else []
                else:
                    blk.succ = []
            # `bx` covers both of arm32's uses of it: `bx lr` returns and `bx rN` is
            # an indirect branch. Either way the successor is not in this function.
            elif mn in _LEAVES:
                blk.succ = []
            elif mn in traps or a in ends:
                # A trap ends its block with no successor. Falling through drew an edge
                # into the code after it, and tier 2 printed that code as running next:
                # 939 `brk` on the clean fixture sat mid-range (#57). A call that cannot
                # return is the same edge wearing a `bl`: the compiler puts no trap after
                # one it has nothing to fall into (#234).
                blk.succ = []
                blk.ends_path = True
            elif mn == "b" or mn == "jmp":
                t = _target(op)         # None for x86_64's `jmp rax` (#448)
                if t is not None and lo <= t < hi:
                    blk.succ = [t]
                else:
                    # Leaves the function. No successor, but it does NOT fall through
                    # either, and the terminator has to be rendered or the trail ends
                    # silently. `exit_target` is what gets printed.
                    blk.succ = []
                    blk.exit_target = t if t is not None else -1
                    blk.past_cut = cut is not None and t is not None and hi <= t < cut
            elif _is_cond(mn):
                t = _target(op)
                ft = end if end < hi else None
                if conds:
                    blk.cond = _cond_for(insns[:-1], mn, op, tier2, a in ecx)
                blk.succ = []
                if t is not None and lo <= t < hi:
                    blk.succ.append(t)      # taken
                else:
                    # The taken arm leaves the function. succ would then hold only the
                    # fallthrough, and emit_cond reads succ[0] as the TAKEN arm, so the
                    # rendered `if` ran its body exactly when the branch was NOT taken.
                    # With no fallthrough either, at the MAX_INSNS cut, the target was
                    # recorded nowhere and the `if` printed with both arms empty (#58).
                    blk.exit_target = t if t is not None else -1
                    blk.past_cut = cut is not None and t is not None and hi <= t < cut
                if ft is not None:
                    blk.succ.append(ft)     # fallthrough
            else:
                blk.succ = [end] if end < hi else []
            # The last decoded instruction, when it can fall through, falls into the part
            # the cut left out. One that ends a path never does, trap or throw: there is
            # nothing for it to fall into, inside the function or past the cut (#234).
            if cut is not None and end == hi and not blk.ends_path and (
                    _is_cond(mn) or blk.cexit or not (
                        mn in _LEAVES or mn in ("b", "jmp") or mn in TRAPS
                        or blk.exit)):
                blk.cut_next = hi
        blocks[la] = blk
    if conds:
        _conditions_from_the_block_before(blocks, tier2=tier2, step=step, ecx=ecx)
    return blocks, lo


def _conditions_from_the_block_before(blocks, stop=frozenset(), tier2=False,
                                      step=None, ecx=frozenset()) -> None:
    """A branch alone in its block reads the flags its one predecessor left.

    `cmp r0, r1; blt X; bgt Y` is two branches on one compare, and the second starts a
    block of its own, so it had no compare in front of it and printed `? > ?`: 4,344
    conditions of arm32-2.19.6 (#70). When the block has a single predecessor that falls
    into it and that ends in a conditional branch or exit, which set no flags, the
    flags are that block's, so its instructions are the context; a chain of such blocks
    is followed up, a few steps at most. Not up past a block of `stop`, an entry the
    callers come in at as well, with flags no edge of the graph brings (#278).

    `step` is each row's next address, given for x86_64, whose rows are of any length.
    There the rows before the jump in its own block may be ones that write no flag, and
    the jumps the path fell through are kept in the context: `_x64_cond` steps over them
    and reads past a `jp` that neither side of a `comisd` is NaN (#448). `ecx` is the
    rows that count in ecx (Rows.ecx, #589)."""
    preds = {}
    for a, b in blocks.items():
        for s in b.succ:
            preds.setdefault(s, []).append(a)
    for a, blk in blocks.items():
        if not blk.cond or "?" not in blk.cond or blk.cexit:
            continue
        head = blk.insns[:-1]
        if head and (step is None or any(r[1] not in _X64_KEEPS_FLAGS for r in head)):
            continue
        at, ctx = a, list(head)
        for _ in range(8):
            if at in stop:
                break
            p = preds.get(at, [])
            if len(p) != 1:
                break
            pb = blocks[p[0]]
            if not pb.insns or (pb.insns[-1][0] + 4 if step is None
                                else step.get(pb.insns[-1][0])) != at:
                break                                   # not the block falling into it
            if not (_is_cond(pb.term) or pb.cexit):
                break                       # its last instruction may set flags
            if step is not None:
                ctx = pb.insns + ctx
                if len(pb.insns) > 1:
                    break
            else:
                ctx = pb.insns[:-1]
                if ctx:
                    break
            at = p[0]
        if ctx != list(head):
            last, mn, op, _n = blk.insns[-1]
            mn = _bare(mn) if " " in mn else mn
            cond = _cond_for(ctx, mn, op, tier2, last in ecx)
            if "?" not in cond:
                blk.cond = cond


def _idoms(blocks, entry, succ):
    """(idom, order): the immediate dominator of each block the entry reaches over the
    graph `succ` gives, the entry its own, and those blocks in the order a depth-first
    walk from the entry first comes to them.

    Lengauer and Tarjan's algorithm, with path compression and no balancing, as LLVM's
    Semi-NCA computes semidominators (GenericDomTreeConstruction.h). It was the
    Cooper-Harvey-Kennedy iteration, which meets the predecessors of a block by walking
    each up the tree it has so far: N checks that branch to one trap after the `ret`
    walked the trap's N predecessors up a chain N deep, 529,042 lines for 500 of them
    (#319). Semi-NCA's last step can walk that far too where a block's walk parent lies
    deep below its semidominator, so the idoms come out of the buckets instead, which
    costs one `_eval` per block. Iterative throughout, as a chain is as deep as it is
    long."""
    # The depth-first walk the order always came from, now with the parent each block
    # was first reached from: a block taken off the stack was pushed by the block whose
    # walk it is in, so the parents make a depth-first spanning tree.
    order, parent = [], []
    num, stack = {}, [(entry, -1)]
    while stack:
        n, p = stack.pop()
        if n in num or n not in blocks:
            continue
        num[n] = len(order)
        order.append(n)
        parent.append(p)
        for s in succ(n):
            if s in blocks:
                stack.append((s, num[n]))
    k = len(order)
    preds = [[] for _ in range(k)]
    for v, n in enumerate(order):
        for s in succ(n):
            w = num.get(s)
            if w is not None:
                preds[w].append(v)
    # Blocks are their walk numbers from here on. `semi[w]` is w's semidominator,
    # `up` the forest of blocks linked so far, and `label[v]` the block of least
    # semidominator on the compressed path above v.
    semi, label, up = list(range(k)), list(range(k)), [-1] * k
    dom, bucket = [0] * k, [[] for _ in range(k)]

    def _eval(v):
        # The block of least semidominator on the path from v up to the root of its
        # tree in `up`, the root left out, pointing each block on it at that root.
        if up[v] < 0:
            return v
        path, x = [], v
        while up[up[x]] >= 0:
            path.append(x)
            x = up[x]
        for y in reversed(path):
            a = up[y]
            if semi[label[a]] < semi[label[y]]:
                label[y] = label[a]
            up[y] = up[a]
        return label[v]

    for w in range(k - 1, 0, -1):
        for v in preds[w]:
            u = _eval(v)
            if semi[u] < semi[w]:
                semi[w] = semi[u]
        bucket[semi[w]].append(w)
        p = parent[w]
        up[w] = p
        for v in bucket[p]:
            u = _eval(v)
            dom[v] = u if semi[u] < semi[v] else p
        bucket[p] = []
    idom = {entry: entry}
    for w in range(1, k):
        if dom[w] != semi[w]:
            dom[w] = dom[dom[w]]
        idom[order[w]] = order[dom[w]]
    return idom, order


def _rpo(blocks, entry, succ) -> dict:
    """Reverse postorder index per block: a real topological order for the forward edges.

    `_idoms` builds its own DFS preorder, which is fine for the dominator iteration it
    feeds but is NOT a topological order, a node can appear in it before a predecessor.
    The follow-node search below propagates FORWARD along edges and needs to see a node
    only after everything that can reach it without a back edge, so it gets a proper one.
    """
    post, seen, stack = [], set(), [(entry, iter(succ(entry)))]
    seen.add(entry)
    while stack:
        node, it = stack[-1]
        for s in it:
            if s in blocks and s not in seen:
                seen.add(s)
                stack.append((s, iter(succ(s))))
                break
        else:
            post.append(node)
            stack.pop()
    return {n: i for i, n in enumerate(reversed(post))}


#: The note over a section no edge of the graph leads into. What it can be is a list, not
#: a guess: the graph has no exception edges, no targets for a jump through a register,
#: and no second entry, and dead code is possible too.
UNREACHED = ("reached by no edge in this graph: a catch entry, another entry point, a "
             "jump through a register, or dead code")


def _closure(blocks, roots, within) -> set:
    """The blocks of `within` that `roots` reach along the graph's edges, and `roots`."""
    seen, stack = set(), [r for r in roots if r in within]
    while stack:
        n = stack.pop()
        if n in seen:
            continue
        seen.add(n)
        stack.extend(s for s in blocks[n].succ if s in within and s not in seen)
    return seen


def cut_off(blocks, dead, cut) -> set:
    """The blocks of `dead`, the ones no edge from the entry reaches, that only an edge
    into `cut` leads to. One another block of `dead` leads to is not among them, nor is
    anything it leads to."""
    behind = _closure(blocks, set(cut) & dead, dead)
    return behind - _closure(blocks, dead - behind, dead) if behind else set()


def entry_reach(blocks, entry) -> set:
    """The blocks `structure` places before the orphans: what the entry reaches, and the
    code after a trap or a call that cannot return it reaches (#57, #234). The rest is
    what no edge leads into, which `orphans` places after it. Not a slow path the caller
    marked `idle`: after a `ret` it was left out, and after a throw it was placed
    (#423)."""
    reachable, stack = set(), [entry]
    while stack:
        n = stack.pop()
        if n in reachable or n not in blocks:
            continue
        reachable.add(n)
        blk = blocks[n]
        stack.extend(blk.succ)
        if blk.ends_path and blk.insns:
            nxt = blk.insns[-1][0] + 4 if blk.next_at == -1 else blk.next_at
            if not (nxt in blocks and blocks[nxt].idle):
                stack.append(nxt)
    return reachable


def checks_into(blocks, a, normal, placed) -> bool:
    """Whether the block at `a` has the shape MonomorphicCheckedEntryAOT emits: a check
    whose taken arm goes back into `placed`, the code above (the miss handler), and that
    falls into `normal` and nowhere else. Then `a` reaches nothing but its miss handler
    and `normal`, so `normal` and what it reaches are the body, and the check dominates
    none of it: the callers enter at `normal` too (#278)."""
    blk = blocks.get(a)
    return (blk is not None and normal in blocks and _is_cond(blk.term) and not blk.cexit
            and blk.exit_target < 0 and blk.cut_next < 0 and len(blk.succ) == 2
            and blk.succ[1] == normal and blk.succ[0] in placed)


def second_reach(blocks, placed, entries) -> frozenset:
    """The body of its own that the proven entries `entries` have: the blocks they reach
    along the graph's edges that `placed`, what the first instruction reaches, does not.
    Empty where one of them is not a block or is in `placed`. A Code with a monomorphic
    entry starts on the miss handler, so its whole body is here (#278). Not the code past
    a trap, which only the step entry_reach takes leads to: a catch entry there is
    reached by no edge from these entries either, and is a section like any other."""
    if not entries or any(e not in blocks or e in placed for e in entries):
        return frozenset()
    return frozenset(_closure(blocks, entries, set(blocks) - set(placed)))


def past_trap(blocks, entry, placed, cut) -> frozenset:
    """The blocks of `placed` that only the step past a trap or a call that cannot return
    brings in (entry_reach): no edge from the entry leads to them, nor one the caller cut
    (cut_off). Each is a section no edge leads into, as one after the body is, only
    `structure` places it among the body's sections, in address order. A block past a
    trap that an edge reaches is the body's, and so is a slow path laid out after a
    throw that an edge strip_boilerplate cut leads to, a stack check's or the one that
    boxes a Mint, through the blocks it cut off on the way (#157, #283)."""
    reach = _closure(blocks, [entry], set(blocks))
    loose = set(placed) - reach
    if not loose:
        return frozenset()
    return frozenset(loose - cut_off(blocks, set(blocks) - reach, cut))


def dominator_forest(blocks, entry, succ, roots=(), placed=frozenset()):
    """(idom, order, trees): `_idoms` from `entry`, then one tree from each of `roots`
    that `placed` leaves out, over the blocks no earlier tree took and no other root
    is, with [(root, its blocks)]. The first tree is what it was without the others.

    A block the entry reaches by no path is dominated by nothing, so a body behind a
    second entry had no loops and no joins a dominator could speak for (#278). Its
    own entry dominates it, and nothing else: the trees share no block, and an edge
    from one into another is a way in the second does not count. That is what a
    monomorphic entry needs, as the normal entry 16 bytes past it is entered by the
    callers too, so it roots a tree of its own rather than sit under the check."""
    idom, order = _idoms(blocks, entry, succ)
    trees = []
    for r in roots:
        if r not in blocks or r in idom or r in placed:
            continue
        within = {b for b in blocks if b not in placed and b not in idom
                  and (b == r or b not in roots)}
        got, more = _idoms(within, r, succ)
        idom.update(got)
        order.extend(more)
        trees.append((r, frozenset(more)))
    return idom, order, trees


def dom_numbers(idom):
    """(pre, end, kids) of the forest `idom` (dominator_forest), or None where it is not
    one: each block's place in a preorder of its tree, one count across every tree, the
    end of its subtree's run, and its children. `a` is above `b` exactly where
    pre[a] <= pre[b] < end[a], so a dominance question costs O(1) and not the walk up
    `idom` it was, which the lifter took 126,249 times for 500 loops in a row (#282).
    That is the test LLVM's DominatorTreeBase::dominates makes once updateDFSNumbers has
    run (GenericDomTree.h). Trees of different roots never overlap in it.

    A root is a block that is its own idom. A block whose idom is not in the map, or one
    on a cycle no root is on, makes it no forest: `_idoms` builds neither, as each idom
    comes before its block in the order it numbers, but a walk up `idom` stops at a
    block it saw before, and the numbers would not say what that walk does. Iterative,
    as 300 nested loops make a tree 599 deep."""
    kids, roots = {}, []
    for n, d in idom.items():
        if d == n:
            roots.append(n)
        elif d in idom:
            kids.setdefault(d, []).append(n)
        else:
            return None
    pre, seq = {}, []
    for r in roots:
        stack = [r]
        while stack:
            n = stack.pop()
            pre[n] = len(seq)
            seq.append(n)
            stack.extend(kids.get(n, ()))
    if len(seq) != len(idom):
        return None
    size = dict.fromkeys(seq, 1)
    for n in reversed(seq):
        if idom[n] != n:
            size[idom[n]] += size[n]
    return pre, {n: pre[n] + size[n] for n in seq}, kids


_SUCC = attrgetter("succ")


class LoopNest:
    """Natural-loop bodies, each the backward closure from its latches that stops at its
    header, built so that one holding another takes the inner one in whole (#332).

    N loops nested in each other have bodies of N, N - 1, ... blocks, and walking each
    one by itself walked about N * N / 2 blocks between them: 14 s of CPU at 2,000
    nested loops, 82% of it under `_render_loop`. Here the walk for an outer loop, at a
    block a body worked out before holds, adds that whole body at once and goes on from
    the blocks with an edge into it. That is the same set the plain walk gathers when
    the inner body is rooted, every block of it reached from its header inside it, and
    holds neither the outer header nor a block the outer walk would turn away: the
    plain walk takes the block it is at, so everything that reaches it, the inner header
    among them, and so every block the inner header reaches. A body counts as rooted
    (`good`) where its header is above every block of it in a dominator forest whose
    edges are the walk's: the part of a path from the root to a block after the header's
    last visit stays inside the body. One built where `num` is None, or that takes in a
    block the forest has nowhere or does not put under the header, is walked as before
    and never taken in whole. Asked inner loops first, as `prepare` does, each block is
    walked by the innermost rooted body holding it and by no other, the way a loop
    nesting forest is (Havlak 1997; LLVM's LoopInfo builds its loops bottom up too).

    `preds` maps a block to the blocks with an edge into it, `keep(header, n)` says
    whether the walk for `header` may take `n`, as each caller had it, and `num` is
    `dom_numbers` of that forest. `kids` and `own` say how each body was put together,
    for a question folded up the nest in the same way (Lifter._loop_live_in)."""

    def __init__(self, preds, keep, num):
        self.preds, self.keep = preds, keep
        self.pre, self.end = (num[0], num[1]) if num is not None else ({}, {})
        self.body: dict = {}
        self.front: dict = {}      # the blocks outside a rooted body with an edge into it
        self.kids: dict = {}       # the bodies a body took in whole, at the time
        self.own: dict = {}        # the blocks its walk took one at a time, header first
        self.by_id: dict = {}      # id() of a body -> its header, for Lifter._fold
        self.good: set = set()     # the rooted bodies
        self.clean: set = set()    # the rooted bodies none of whose parts overlap
        self._owner: dict = {}     # block -> a rooted body holding it
        self._up: dict = {}        # rooted body -> the rooted body that took it in

    def above(self, a, b) -> bool:
        """`a` is `b`, or above it, in the forest; False for a block in none."""
        pre = self.pre
        return a in pre and b in pre and pre[a] <= pre[b] < self.end[a]

    def _find(self, n):
        """The outermost rooted body found so far that holds `n`, or None."""
        r = self._owner.get(n)
        if r is None:
            return None
        up, path = self._up, []
        while r in up:
            path.append(r)
            r = up[r]
        for p in path:
            up[p] = r
        return r

    def closure(self, header, latches) -> frozenset:
        """{header} and every block `keep` lets in that reaches one of `latches` without
        passing `header`, over `preds`; the walk each caller had, taking rooted bodies
        in whole."""
        got = self.body.get(header)
        if got is not None:
            return got
        keep, preds, body, front = self.keep, self.preds, self.body, self.front
        nodes, own, kids, stack = {header}, [header], [], list(latches)
        clean = True
        while stack:
            n = stack.pop()
            if n in nodes or not keep(header, n):
                continue
            r = self._find(n)
            if r is not None and header not in body[r] and keep(header, r):
                inner = body[r]
                clean = clean and nodes.isdisjoint(inner)
                nodes |= inner
                kids.append(r)
                stack.extend(front[r])
                continue
            nodes.add(n)
            own.append(n)
            stack.extend(preds.get(n, ()))
        got = body[header] = frozenset(nodes)
        self.kids[header], self.own[header] = kids, own
        self.by_id[id(got)] = header
        above = self.above
        if all(above(header, n) for n in own) and all(above(header, r) for r in kids):
            self.good.add(header)
            if clean:
                self.clean.add(header)
            for n in own:
                self._owner.setdefault(n, header)
            for r in kids:
                self._up[r] = header
            front[header] = frozenset(itertools.chain(
                itertools.chain.from_iterable(map(preds.get, own, itertools.repeat(()))),
                *(front[r] for r in kids))) - got
        return got

    def prepare(self, headers, ask) -> None:
        """Ask `ask(h)` of each of `headers` the forest has, lowest in it first, so an
        inner loop's body is there for the outer one to take in."""
        pre = self.pre
        for h in sorted((h for h in headers if h in pre), key=pre.__getitem__,
                        reverse=True):
            ask(h)


def strong_components(nodes, succ) -> list:
    """The strongly connected pieces of the graph over `nodes` whose edges are `succ(n)`,
    those into `nodes` only, as lists, each before every piece it has an edge into.

    Tarjan's algorithm, iterative, as a chain of 8,000 loops is a walk that deep. A piece
    is complete when the walk leaves its first block, after every piece it reaches, so
    the order it completes them in, reversed, is a topological order of the pieces. Each
    block and edge is seen once (#289)."""
    index, low, on, stack, out = {}, {}, set(), [], []
    for root in nodes:
        if root in index:
            continue
        index[root] = low[root] = len(index)
        on.add(root)
        stack.append(root)
        work = [(root, iter(succ(root)))]
        while work:
            n, it = work[-1]
            for s in it:
                if s not in nodes:
                    continue
                if s not in index:
                    index[s] = low[s] = len(index)
                    on.add(s)
                    stack.append(s)
                    work.append((s, iter(succ(s))))
                    break
                if s in on:
                    low[n] = min(low[n], index[s])
            else:
                work.pop()
                if work:
                    m = work[-1][0]
                    low[m] = min(low[m], low[n])
                if low[n] == index[n]:
                    piece, x = [], None
                    while x != n:
                        x = stack.pop()
                        on.discard(x)
                        piece.append(x)
                    out.append(piece)
    out.reverse()
    return out


#: What a block may hold in front of its branch and still be a test and nothing else:
#: one compare that writes no register.
_TEST_ONLY = frozenset({"cmp", "cmn", "tst", "teq"})


def _two_way(blk) -> bool:
    """Whether `blk` ends in a branch with two ways on in this graph. One that leaves
    the function or runs past the cut on either arm has one, as does a conditional
    return."""
    return blk is not None and len(blk.succ) == 2


def _plain(blocks, by) -> bool:
    """Whether `by` and every test a fold joined into it hold a compare that writes no
    register and their branch, or the branch alone (`short_circuits`)."""
    inner = by.cond.blocks() if isinstance(by.cond, Joined) else []
    for blk in [by] + [blocks[b] for b in inner if b in blocks]:
        if len(blk.insns) > 2 or (len(blk.insns) == 2
                                  and blk.insns[0][1] not in _TEST_ONLY):
            return False
    return True


def short_circuits(blocks, entry, keep=frozenset(), carry=None) -> dict:
    """`blocks` with each test that only finishes the one before it folded into that one,
    as `a || b` or `a && b` (Joined), the graph `structure` takes with `joins` (#425).

    `if (a) goto S; if (b) goto S; T`, two tests with one way out in common, has no
    nesting of plain `if`s that reaches S and T without a goto or a copy, since S and T
    each have two ways in: the class check at isolate+0x189f4 on the clean fixture printed
    `if (cid != 0x87c) { if (cid != 0x87f) { goto L_0x18a14; } } return x0;`. Joined it
    is one test with two ways out, `if (cid == 0x87c || cid == 0x87f) return x0;`, and the
    tail is what the `if` falls through to. Cifuentes 1994 ch.6 builds compound
    conditions the same way, before the if-then-else regions, and Ghidra's ruleBlockOr
    collapses the same shape.

    The second test Y is folded into X only where X is its one way in, and its rows are
    a compare that writes no register and its branch, or the branch alone, which reads
    X's flags: then nothing runs between the two tests that the joined condition would
    move or hide, and Y is asked exactly when X did not go to S. Not where Y is the
    entry, an entry the caller has of its own or one an edge it cut led to (`keep`),
    each with a way in the graph does not hold, nor where an arm of either leaves the
    function, which gives it one way on. Y may go back to X: `do { ... } while (a || b)`.

    `carry(Y, out)`, where the caller gives it, may also let Y hold rows before its
    test: it says whether they are the caller's to step inside the condition, where Y's
    branch and `out` is the way out Y shares with X. In `a || b` the rows of `b` still
    run exactly where `a` did not hold, after it, as the machine runs them, so the only
    thing the fold changes is that `out` is reached from X without them: the caller
    answers yes only where nothing past `out` can see what they wrote (#425).

    A new dict: the folded X is a copy, and the blocks it holds are left out of it."""
    view = dict(blocks)
    preds = {}
    for a, b in blocks.items():
        for t in b.succ:
            preds.setdefault(t, []).append(a)
    # A branch alone reads the flags of the last test on the way to it. With more than
    # one way in the graph as given, the tests a fold joins set them on different ways,
    # and no one side spells it (#425).
    many = {t for t, ps in preds.items() if len(ps) > 1}
    todo = sorted(a for a, b in blocks.items() if _two_way(b))
    todo.reverse()
    while todo:
        x = todo.pop()
        bx = view.get(x)
        if x in keep or not _two_way(bx):
            continue
        for k in (1, 0):
            y, out = bx.succ[k], bx.succ[1 - k]
            by = view.get(y)
            if (y in keep or y == entry or preds.get(y) != [x] or not _two_way(by)
                    or out not in by.succ
                    or (y in many and len(by.insns) == 1
                        and by.insns[0][1].startswith("b."))):
                continue
            if not _plain(blocks, by) and (carry is None or not carry(by, out)):
                continue
            # X goes to `out` where `a` holds, to Y otherwise; Y goes to `out` where `b`
            # holds, to `on` otherwise. succ[0] is where the branch goes when taken.
            a = bx.cond if k == 1 else negate_cond(bx.cond)
            j = by.succ.index(out)
            on = by.succ[1 - j]
            b = by.cond if j == 0 else negate_cond(by.cond)
            nb = Block(**{f: getattr(bx, f) for f in bx.__dataclass_fields__})
            nb.cond, nb.succ = Joined(" || ", a, y, b, out), [out, on]
            view[x] = nb
            del view[y]
            preds[on] = [x if p == y else p for p in preds[on]]
            preds[out] = [p for p in preds[out] if p != y]
            # X may finish the test before it now, or take the next one in.
            todo.append(x)
            todo.extend(p for p in preds.get(x, ()) if p in view)
            break
    return view


def structure(blocks, entry, orphans: bool = False, cut=frozenset(), entries=(),
              rest: bool = False, joins: bool = False):
    """Return a list of statements. Each is one of:
      ('asm', block_addr)
      ('if', cond, then_stmts, else_stmts)   (else_stmts may be [])
      ('loop', header_addr, body_stmts)
      ('break',) / ('continue',)
      ('goto', addr)
      ('label', addr), and ('note', text) before a section nothing leads into

    `orphans` also places every block no edge reaches, each as its own section after a
    note. Tier 2 asks for it: 8,580 instructions of the clean fixture, many of them catch
    entries, were in no statement, and nothing said so (#67).

    `cut` is where the edges the caller took out of the graph led: tier 3's
    strip_boilerplate takes the branch to a stack check's slow path and the one into the
    slow path that boxes a Mint, on purpose. A block only those edges lead to is reached
    in the machine, so it is not one the note describes, and it stays out. One another
    unreached block leads to is still placed. Tier 3 left every orphan out for the sake
    of those, which dropped 1,219 blocks of the clean fixture without a word, the body
    behind each monomorphic entry and the catch entries after a `ret` or a `b` among
    them (#266).

    `entries` are entry points the caller has proof of that no edge reaches, in the
    order their sections go: a monomorphic entry and the normal entry its check falls
    into. What they reach and the entry does not is placed first among the orphans,
    from the first of them, and structured as a body: each roots a dominator tree of
    its own (dominator_forest), so its loops are loops and its conditionals meet where
    they do, not at a goto (#278).

    A section nested too deeply to structure ends the placing, and what is left is
    counted in a note that says `disasm` lists it. With `rest`, the caller prints those
    blocks itself, and ("rest", the blocks left, in the order they would have been
    placed) stands in place of the note: tier 3 prints their rows as they are (#284).

    Loops are reconstructed by structuring the natural-loop body through the same
    recursive if/else machinery (bounded to the loop's nodes), so a conditional inside
    a loop becomes a real if/else and the loop-exit test becomes `... break;`. The
    back edge to the header closes the loop; edges leaving the loop become `break`.
    Irreducible / unexpected escapes fall back to `goto` (honest, never wrong).

    `joins` structures the graph short_circuits folds, where a test that only finishes
    the one before it is part of that one's condition, a Joined: the rows of the blocks
    it holds are the condition's, and no statement of their own places them (#425).
    A function in place of True is short_circuits' `carry`.
    """
    whole = blocks
    if joins:
        # Asked here, with no call: most functions have no test with one way in that
        # shares a way out with the test before it, and ordinary code pays for each call.
        ins = {}
        for b in blocks.values():
            for t in b.succ:
                ins[t] = ins.get(t, 0) + 1
        # A `joins` the caller gives as a function is short_circuits' `carry`, and a
        # test with rows in front of it may be one to fold as well.
        carry = None if joins is True else joins
        most = 2 if carry is None else 1 << 30
        for b in blocks.values():
            if len(b.succ) == 2:
                y0, y1 = b.succ
                if any(y in blocks and ins.get(y) == 1 and len(blocks[y].succ) == 2
                       and len(blocks[y].insns) <= most and o in blocks[y].succ
                       for y, o in ((y1, y0), (y0, y1))):
                    blocks = short_circuits(blocks, entry,
                                            frozenset(cut) | frozenset(entries), carry)
                    break
    fsucc = lambda n: blocks[n].succ if n in blocks else []
    # virtual exit for post-dominators: reverse edges, connect all sinks
    sinks = [a for a, b in blocks.items() if not b.succ]
    VEXIT = -1
    vblocks = dict.fromkeys(list(blocks) + [VEXIT])
    rsucc = {a: [] for a in vblocks}
    for a, b in blocks.items():
        for s in b.succ:
            rsucc[s].append(a)
    for s in sinks:
        rsucc[VEXIT].append(s)
    pidom, _ = _idoms(vblocks, VEXIT, lambda n: rsucc.get(n, []))
    reachable = entry_reach(blocks, entry)
    second = second_reach(blocks, reachable, entries) if orphans else frozenset()
    idom, order, trees = dominator_forest(blocks, entry, fsucc,
                                          entries if second else (), reachable)
    # Never None: `_idoms` gives each block it numbers an idom it numbered before it, and
    # each further tree of the forest is over blocks no earlier one took, so every walk up
    # `idom` ends at a root and the forest is one (dom_numbers).
    num = dom_numbers(idom)
    rank = {n: i for i, n in enumerate(order)}
    rpo = _rpo(blocks, entry, fsucc)
    for root, nodes in trees:
        base = len(rpo)
        rpo.update((n, base + i) for n, i in _rpo(nodes, root, fsucc).items())

    preds = {a: [] for a in blocks}
    for a, b in blocks.items():
        for s in b.succ:
            if s in preds:
                preds[s].append(a)

    # loop headers: back edge n->h where h dominates n
    def dominates(a, b):
        # `a` is `b` or above it in its tree: O(1) from the numbering, where the walk
        # up `idom` it replaces took 18 million steps for 300 nested loops (#282)
        pre, end = num[0], num[1]
        return a == b or (a in pre and b in pre and pre[a] <= pre[b] < end[a])
    loop_header = {}
    for n in blocks:
        for s in blocks[n].succ:
            if s in rank and rank[s] <= rank.get(n, 1 << 30) and dominates(s, n):
                loop_header[s] = True

    def loop_nodes(header):
        """Natural-loop node set: the header, plus every block it DOMINATES that can
        reach a latch (back-edge source) without passing through the header.

        The dominance half is the half this asked of its latches and not of the body.
        A block the entry reaches by no path is dominated by nothing, so it answers the
        reaching half and no more, and the backward walk took it in: `loop_exit` then
        counted its edge out of the set as a vote, and with the votes tied the lowest
        address won, so the structurer printed a block no run enters as the one the loop
        falls out to (#237). LLVM says the same from the other end, that for a block not
        reachable from the entry the concept of a loop is undefined, since dominance is.

        The lifter's `_back_loop` keeps such a predecessor on purpose, because there the
        question is what the loop MAY write and a handler the graph has no edge into has
        to count. Here the question is where the loop goes, and that is a claim.

        A block the entry cannot reach is not the only thing the dominance half excludes.
        In a multi-entry cycle a body block reached from outside the loop is not dominated
        by the header either, so it leaves the set and its edges into the body become exit
        votes; the back edge then reads as a `goto` to the header below the loop, which is
        what this function already does with an irreducible loop and is written down
        rather than wrong.
        """
        # The latches are the header's predecessors that it dominates, and `preds` has
        # them. Asking every block whether it jumps to the header made N loops cost
        # N * N: 3.0 million lines for 1,000 loops in a row (#301). `preds` lists them
        # in the order of `blocks`, as that scan did, and a block with both edges on the
        # header twice, which the walk skips. Not that the order could matter: the walk
        # gathers one set from any order, and it is asked only what is in it and which
        # exit most of its edges take, the lowest address first.
        #
        # A frozenset, built once per header, inner loops first, each taking in the bodies
        # of the loops inside it whole (LoopNest): walked one by one, N nested loops
        # walked N * N / 2 blocks between them (#332). The callers only ask what is in it.
        nonlocal nest, walked
        latches = [n for n in preds[header] if dominates(header, n)]
        if nest is None:
            # Walked by itself, as every loop was, while the bodies walked come to no
            # more than twice the blocks: loops side by side or a few deep. Past
            # that they are nested deep and the nest is built, which only then saves
            # more than it keeps (#332).
            nodes, stack = {header}, latches
            while stack:
                n = stack.pop()
                if n in nodes:
                    continue
                nodes.add(n)
                for p in preds.get(n, ()):
                    if p not in nodes and dominates(header, p):
                        stack.append(p)
            walked += len(nodes)
            if walked <= 2 * len(blocks):
                return nodes
            nest = LoopNest(preds, dominates, num)
            nest.prepare(loop_header, loop_nodes)
            latches = [n for n in preds[header] if dominates(header, n)]
        return nest.closure(header, latches)

    nest, walked = None, 0

    def loop_exit(nodes):
        """Which block the loop is structured to fall out to.

        A loop can leave by several edges and only one target can sit after it; every
        other one becomes a `goto` to a swept-up section. So the choice is the one the
        most edges take, which is what makes the most of them read as `break`. Ties go to
        the lowest address, which keeps the pick deterministic and, on a compiler that
        lays blocks out in order, is the one the source fell out to."""
        # Counted by C loops over the edges, not a line per block: a loop holding N
        # nested ones counted its N * 2 blocks' edges one by one (#332).
        edges = itertools.chain.from_iterable(map(_SUCC, map(blocks.__getitem__, nodes)))
        votes = Counter(itertools.filterfalse(nodes.__contains__, edges))
        if not votes:
            return None
        most = max(votes.values())
        return min(itertools.compress(votes, map(most.__eq__, votes.values())))

    visited = set()
    loop_of = {}   # ctx -> node set, for the out-of-loop escape guard

    follow_memo = {}

    def meet(cur, here, succs):
        """`follow`'s answer read off the dominator tree (#342).

        The block the two-colour search stops at is a child of `cur` in that tree. Say its
        immediate dominator were another block d below `cur`: each arm's way to it goes
        through d, forward all the way, so d carries both bits, `cur` dominates it, and it
        comes first. And every block below one child carries that child's bits and no
        other: a forward way from an arm to it passes the child, and the depth-first walk
        the order comes from goes down from the child to it by forward edges alone. So the
        tags of the children are enough. Each is the bit of the arm it is, and the tags of
        the children its forward edges in come from below, found by where the source's
        number falls among the children's. They are taken in reverse postorder, as the
        search takes them, and the first with both is the answer.

        A child is asked once, by its one parent, and an edge once, so every call of a
        function together costs its blocks and edges, however far the joins are."""
        pre, kids = num[0], num[2].get(cur)
        if not kids:
            return None
        mine = {s: 1 << bit for bit, s in enumerate(succs)
                if rpo.get(s, -1) > here and idom.get(s) == cur}
        if len(mine) < 2:
            return None
        lo, hi = pre[cur], num[1][cur]
        firsts = sorted(map(pre.__getitem__, kids))
        tags = {}
        for c in sorted(kids, key=rpo.__getitem__):
            t, at = mine.get(c, 0), rpo[c]
            for p in preds[c]:
                if lo < pre.get(p, -1) < hi and rpo[p] < at:
                    t |= tags[firsts[bisect.bisect_right(firsts, pre[p]) - 1]]
            if t == 3:
                return c
            tags[pre[c]] = t
        return None

    def follow(cur):
        """Where the two arms of `cur` come back together, when the post-dominator says
        nothing. Cifuentes 1994 ch.6 calls this the follow node.

        The immediate post-dominator is the right answer whenever there IS one, but on
        the corpus binary 38.5% of conditionals post-dominate at the virtual exit, because
        each arm ends in its own `return` and the only thing they have in common is the
        exit itself. The arms were then walked one after the other with no stopping
        point, so whichever ran second arrived at the block they share, found it already
        emitted, and turned into a `goto`: 7,727 of the 9,916 gotos in the image.

        The search is a two-colour reachability: tag the taken successor with one bit and
        the fall-through with the other, push the tags forward in reverse postorder, and
        take the first block that carries both. Back edges are not followed, so a tag is
        only ever an under-approximation of what reaches a block, which is what makes a
        hit trustworthy: a block carrying both bits really is reachable from both arms.

        The candidate must also be DOMINATED by `cur`. Without that, a block reachable
        from somewhere else entirely could be pulled inside the conditional's region and
        made to look like its continuation.

        Choosing this node is safe whatever it is, which is worth stating plainly: an arm
        walked with `m` as its stop either ends AT m, or ends on a statement that visibly
        does not fall through (return, throw, break, goto). So `if (c) {A} else {B}` then
        m never claims a path that does not exist. What the choice affects is how much
        gets nested, not whether the result is honest."""
        if cur in follow_memo:
            return follow_memo[cur]
        follow_memo[cur] = None
        succs = blocks[cur].succ
        if len(succs) != 2 or succs[0] == succs[1] or cur not in rpo:
            return None
        # The search is not run block by block: `meet` reads its answer off the dominator
        # tree, passing none of the blocks between `cur` and the join. A scan forward in
        # reverse postorder passed every one, so N conditionals whose joins are N blocks
        # on cost N * N (#342).
        m = follow_memo[cur] = meet(cur, rpo[cur], succs)
        return m

    def merge_point(cur, ctx):
        """Post-dominator merge for a conditional, with the follow node as the fallback.
        Clamped to None when it escapes the current loop (so each arm runs to a
        break/back-edge instead of a bogus merge)."""
        m = pidom.get(cur)
        if m == VEXIT or m is None:
            m = follow(cur)
            if m is None:
                return None
        if ctx is not None and m not in loop_of[ctx]:
            return None
        return m

    def emit_cond(cur, stop, ctx, cont):
        blk = blocks[cur]
        if blk.cexit:
            # A conditional return or indirect jump: the `if` holds the exit, and the
            # fallthrough is what follows it.
            a, mn, op, _n = blk.insns[-1]
            leave = (("exit", EXIT_RETURN) if blk.exit == "return"
                     else ("exit", EXIT_INDIRECT, f"{mn} {op}".rstrip()))
            stmts = [("asm", cur), ("if", blk.cond, [leave], [])]
            if blk.cut_next >= 0:
                stmts.append(("cut", blk.cut_next))
            return stmts, blk.succ[0] if blk.succ else None
        if blk.exit_target >= 0:
            # The taken arm leaves the function, so succ holds only the fallthrough. Read
            # positionally that fallthrough looked like the TAKEN arm and the rendered
            # `if` ran its body exactly when the branch was not taken.
            ft = blk.succ[0] if blk.succ else None
            leave = ("cut" if blk.past_cut else "exit", blk.exit_target)
            stmts = [("asm", cur), ("if", blk.cond, [leave], [])]
            if blk.cut_next >= 0:
                stmts.append(("cut", blk.cut_next))
            return stmts, ft
        if blk.cut_next >= 0:
            # At the cut, the not-taken arm runs on past it, and the taken arm is succ[0].
            stmts = [("asm", cur),
                     ("if", negate_cond(blk.cond), [("cut", blk.cut_next)], [])]
            return stmts, blk.succ[0] if blk.succ else None
        taken = blk.succ[0] if len(blk.succ) >= 1 else None
        ft = blk.succ[1] if len(blk.succ) >= 2 else None
        merge = merge_point(cur, ctx)
        # What each arm falls through to. With a merge that is the merge; without one the
        # `if` claims nothing of its own and the arms fall through to whatever the
        # enclosing region falls through to.
        arm_cont = merge if merge is not None else cont
        sub_stop = stop | ({merge} if merge is not None else set())
        then_stmts = region(ft, sub_stop, ctx, arm_cont) if ft is not None else []
        else_stmts = region(taken, sub_stop, ctx, arm_cont) if taken is not None else []
        stmts = [("asm", cur)]
        # then = fallthrough (branch NOT taken). If that arm is empty, keep the branch
        # condition and put the non-empty (taken) arm in the `then`.
        if not then_stmts and else_stmts:
            stmts.append(("if", blk.cond, else_stmts, []))
        else:
            stmts.append(("if", negate_cond(blk.cond), then_stmts, else_stmts))
        return stmts, merge

    def build_loop(header):
        nodes = loop_nodes(header)
        ex = loop_exit(nodes)
        ctx = (header, ex)
        loop_of[ctx] = nodes
        visited.add(header)
        blk = blocks[header]
        # Running off the end of a loop body is the back edge, so that is what the body
        # falls through to. A header that leaves under a condition is a conditional too,
        # or its exit would be dropped and the loop read as having no way out.
        if _is_cond(blk.term) or blk.cexit:
            body, merge = emit_cond(header, set(), ctx, header)
            if merge is not None:
                body = body + region(merge, set(), ctx, header)
        else:
            nxt = blk.succ[0] if blk.succ else None
            body = [("asm", header)] + region(nxt, set(), ctx, header)
        return ("loop", header, body), ex

    def region(start, stop, ctx, cont):
        """Statements for the blocks from `start` up to `stop`.

        `cont` is the block the CALLER will place after this list, and it is what makes
        an empty arm honest. Stopping is not one situation but two: reaching the block
        that is about to be emitted next, where running off the end IS the edge, and
        reaching some outer boundary, where running off the end claims an edge to a block
        that is not there. Without the distinction an `if` whose arms both hit an outer
        boundary rendered as two empty arms, the renderer dropped it as vacuous, and the
        branch to the other successor left the output with nothing saying so.
        """
        out = []
        cur = start
        while cur is not None and cur in blocks:
            if ctx is not None:
                if cur == ctx[0]:           # back edge to loop header
                    # Only running off the END of the loop body is the back edge. Deeper
                    # in, with statements still to come after the enclosing `if`, control
                    # would fall into those instead, so the jump has to be written down.
                    if cont != ctx[0]:
                        out.append(("continue",))
                    break
                if cur == ctx[1]:           # loop exit
                    out.append(("break",))
                    break
            if cur in stop:
                if cur != cont:
                    out.append(("goto", cur))
                break
            if ctx is not None and cur not in loop_of[ctx]:
                out.append(("goto", cur))   # any other escape out of the loop
                break
            if cur in visited:
                out.append(("goto", cur))
                break
            visited.add(cur)
            blk = blocks[cur]
            if loop_header.get(cur) and (ctx is None or cur != ctx[0]):
                loopstmt, ex = build_loop(cur)
                out.append(loopstmt)
                cur = ex
                continue
            if _is_cond(blk.term) or blk.cexit:
                cstmts, merge = emit_cond(cur, stop, ctx, cont)
                out.extend(cstmts)
                cur = merge
                continue
            out.append(("asm", cur))
            if blk.exit_target >= 0 and not blk.succ:
                # A `b` leaving the function. Saying so is the whole point: without it the
                # body just stopped, or the walk continued into an unrelated block.
                out.append(("cut" if blk.past_cut else "exit", blk.exit_target))
                break
            if blk.cut_next >= 0:
                out.append(("cut", blk.cut_next))
                break
            cur = blk.succ[0] if blk.succ else None
        return out

    out = region(entry, set(), None, None)

    # Every block reachable from the entry has to end up somewhere. structure() places
    # blocks as it walks, and a block it arrived at a second time, a join, or an escape
    # out of a loop, turned into a `goto` that nobody ever emitted a body for. The
    # instructions in it left the output silently, and nothing in the text said so, because
    # the goto named a label no tier ever defined. Sweep up whatever is left, as labelled
    # sections, until nothing is.
    #
    # The code after a trap goes in the same way (#57), and so does the code after a call
    # that cannot return (`Block.ends_path`, #234). Nothing runs on past either, yet that
    # code can be a catch entry, which only an exception edge leads to, and the CFG does
    # not model those. Placing only what the entry reaches dropped 182 instructions in 12
    # sections of the clean fixture without a word, 5 of them opening with
    # `sub x15, x29, #imm`, the stack reset a catch entry starts with. So the walk also
    # steps from a reached block that ends a path to the block after it, which is exactly
    # the code the old edge out of it brought in. Ghidra and Hex-Rays drop that code
    # instead, and a stub misidentified as non-returning there hides real source; placing
    # it as its own section cannot.
    #
    # One walk and one pass in address order places blocks in the same order as taking the
    # lowest unplaced one again and again, since placing only ever adds to `visited`, and
    # in linear time: repeating it took 0.88 s on a crafted range of 4,000 `brk`.
    # Which of them a real edge reaches, so a section that only the step past a trap
    # brought in is marked as one nothing leads into.
    edged, stack = set(), [entry]
    while stack:
        n = stack.pop()
        if n in edged or n not in blocks:
            continue
        edged.add(n)
        stack.extend(blocks[n].succ)
    # What the entry or a trap reaches, then, after all of it, what nothing reaches, so
    # that asking for the orphans only ever adds sections at the end.
    tail = []
    if orphans:
        dead = set(blocks) - reachable
        tail = sorted(dead - cut_off(blocks, dead, cut))
        if second:
            # The body of its own goes first, from its first entry, and all of it, as
            # the entry's does. In address order a section below it that reached one
            # of its blocks first would structure that block from there instead.
            tail = ([e for e in entries if e in second]
                    + sorted(second - set(entries))
                    + [a for a in tail if a not in second])
    # The note says no edge leads into the section, so it goes only where none does: a
    # block another unreached section jumps to shows that `goto` in the output itself.
    # Nor over a slow path the step past a trap placed (#157): an edge the caller cut
    # leads into it, and the note would list everything it can be but that.
    targeted = {s for b in blocks.values() for s in b.succ} | set(cut)

    def guard(a):
        """The check at the first of `entries`, where its taken arm goes back into the
        code above and it falls into the next of them, the shape a monomorphic check has
        with its miss handler above it: `if (c) goto X;` with the body after it at the
        same depth, and not nested in the check's other arm. A goto does not fall
        through, so the two forms say the same, and in this one a name the body declares
        is in scope in the sections swept up after it, as it is in a body (#278)."""
        if (len(entries) < 2 or a != entries[0]
                or not checks_into(blocks, a, entries[1], reachable)):
            return None
        blk = blocks[a]
        visited.add(a)
        return ([("asm", a), ("if", blk.cond, [("goto", blk.succ[0])], [])]
                + region(blk.succ[1], set(), None, None))

    for a in sorted(reachable):
        if a not in visited:
            if a not in edged and a not in targeted:
                out.append(("note", UNREACHED))
            out.append(("label", a))
            out.extend(region(a, set(), None, None))
    for a in tail:
        if a in visited:
            continue
        # structure() recurses with the nesting, so a deep enough tangle of conditionals
        # nothing reaches would raise. Main never placed these at all, so rather than
        # turn a hostile binary into a crash here, the rest is counted and left to
        # `disasm`, which lists every instruction.
        before = set(visited)
        try:
            section = ((guard(a) if second else None)
                       or region(a, set(), None, None))
        except RecursionError:
            visited.clear()
            visited.update(before)
            left = [b for b in tail if b not in visited]
            # ...with the tests a fold joined into one of them, which the folded view
            # no longer holds and whose rows are the section's too (#425).
            left += [y for b in left if isinstance(blocks[b].cond, Joined)
                     for y in blocks[b].cond.blocks()]
            if rest:
                out.append(("rest", tuple(left)))
                break
            n = sum(len(whole[b].insns) for b in left)
            out.append(("note", f"{n} more instructions no edge in this graph "
                                "reaches are nested too deeply to structure; `disasm` "
                                "lists them"))
            break
        if a not in targeted:
            out.append(("note", UNREACHED))
        out.append(("label", a))
        out.extend(section)
    return out


def label_targets(stmts, acc=None) -> set:
    """Block addresses that need a label defined: every goto target and every swept-up
    section. A goto to a label that is never defined is not pseudo-code, it is a dead end."""
    acc = set() if acc is None else acc
    for s in stmts:
        if s[0] in ("goto", "label"):
            acc.add(s[1])
        elif s[0] == "if":
            label_targets(s[2], acc)
            label_targets(s[3], acc)
        elif s[0] == "loop":
            label_targets(s[2], acc)
    return acc


def _asm_lines(blk, indent, show):
    """Render a block's instructions as pseudo-statements, dropping the terminator
    branch (represented structurally) and rendering ret as `return`. `show` prints an
    operand; see render."""
    lines = []
    for k, (a, raw, op, note) in enumerate(blk.insns):
        last = (k == len(blk.insns) - 1)
        mn = _bare(raw) if " " in raw else raw
        if last and (_jumps(mn, op) or _is_cond(mn) or blk.cexit):
            continue                                   # branch is structural
        if mn == "ret" or (mn == "bx" and op.strip() == "lr") or (
                last and blk.exit == "return"):
            lines.append(f"{indent}return;{note}")
        elif mn in ("bl", "call") and note:
            lines.append(f"{indent}call{note.replace('  ; -> ', ' ')}();")
        else:
            lines.append(f"{indent}{raw} {show(a, op) if show is not None else op}{note}")
    return lines


#: The note over a function whose control flow nests too deeply to structure (#81).
TOO_DEEP = ("nested too deeply to structure; its instructions follow as they are, in "
            "address order")


def flat_rows(rows, pad, show) -> list:
    """`rows` as they are, each at its address, as `flat` prints them."""
    at = getattr(show, "address", None)
    out = []
    for a, mn, op, note in rows:
        where = at(a) if at is not None else f"0x{a:x}"
        shown = show(a, op) if show is not None else op
        out.append(f"{pad}{where}  {mn} {shown}".rstrip() + note)
    return out


def flat(rows, indent="  ", depth=1, *, show, cut_end=None) -> list:
    """`rows` as they are, each at its address, under a note saying why: what tier 2 and
    tier 3 print for a function `structure` cannot nest (#81). Cut at the instruction
    limit (`cut_end`), they end with the jump to where it goes on, so that the list does
    not read as the whole function."""
    pad = indent * depth
    out = [f"{pad}// {TOO_DEEP}"] + flat_rows(rows, pad, show)
    # x86_64 rows say where the last one ends, their lengths being any (#448)
    end = getattr(rows, "end", None)
    if cut_end is not None and rows and cut_end > (end or rows[-1][0] + 4):
        out.append(f"{pad}{cut_goto(end or max(r[0] for r in rows) + 4, show)}")
    return out


def render_function(rows, *, exits=None, cut_end=None, indent="  ", depth=1,
                    show) -> list:
    """Tier 2 for one function: its graph, structured with the code no edge reaches, as
    lines.

    `structure` and `render` recurse once for each level of nesting, so a range of a few
    hundred conditionals nested in each other, which only a crafted binary holds, ran out
    of Python's stack: 500 raised RecursionError, and `export -t 2` and `decompile -t 2`
    exited 3, a bug in jadart (#81). Such a function prints its rows instead (`flat`),
    and the rest of the output goes on."""
    blocks, entry = build_cfg(rows, exits=exits, cut_end=cut_end, tier2=True)
    try:
        return render(blocks, structure(blocks, entry, orphans=True), indent, depth,
                      show=show)
    except RecursionError:
        return flat(rows, indent, depth, show=show, cut_end=cut_end)


#: What a jump out of a function may print for its target in place of the address: a
#: plain dotted name in ASCII, which is what every stub's is, with the `@` of a private
#: name and the `~` of one a signature gave.
_JUMP_NAME = re.compile(r"[A-Za-z_$][A-Za-z0-9_$@.~]*\Z")
#: How such a name must not begin, because the printer writes these itself: a label
#: inside the function and a range with no name. The start is enough to turn a name
#: down, as `L_0x1018.a` reads as the label to anyone who stops at the dot.
_OWN_NAME = re.compile(r"(?:L|sub)_0x[0-9a-fA-F]")


def jump_name_ok(name: str) -> bool:
    """Whether `goto <name>;` says where a jump out of the function goes. A name comes
    out of the file, and one a stranger chose can read as something else on that line:
    a function named `L_0x1018` or `L_0x1018.a` as a jump to a label of this body,
    `sub_0x5000` as another address, one with a `;` or a space in it as more than a
    jump. Such a name is not printed there and the jump keeps the address (#359)."""
    return bool(_JUMP_NAME.match(name)) and not _OWN_NAME.match(name)


def exit_names(blocks) -> dict:
    """Where a block of `blocks` leaves the function to, address -> the name `disasm`
    prints for it. It is read off the note of the row that jumps there, which `annotate`
    writes only where a range starts at that address, so the jump prints the one name
    `disasm` prints beside it and both tiers print the same one. It printed
    `sub_0x...` beside a row that named the stub (#359). An address with no note, or
    with a name `jump_name_ok` turns down, is not in the map and keeps that spelling."""
    out = {}
    for blk in blocks.values():
        if blk.exit_target >= 0 and blk.insns:
            note = blk.insns[-1][3]
            if not isinstance(note, str) or "-> " not in note:
                continue
            name = note.split("-> ", 1)[1].strip()
            if jump_name_ok(name):
                out[blk.exit_target] = name
    return out


def cut_goto(addr: int, show) -> str:
    """The jump to `addr`, in the part of this function the instruction cut left out: an
    address inside it, and not the `sub_0x...` that names another function (#70)."""
    at = getattr(show, "address", None)
    return (f"goto {at(addr) if at is not None else f'0x{addr:x}'};"
            f"  // TRUNCATED: past the instruction cut")


def render(blocks, stmts, indent="  ", depth=1, labels=None, done=None, *, show,
           names=None) -> list:
    """The structured statements as lines. `show` prints an instruction's operand,
    rebaser(image) from disasm so that a code address reads as a virtual address, as in
    `disasm`; it is required, and None prints the operand as capstone did. Only the
    output is rebased: the blocks keep capstone's text, which their targets are read
    from."""
    if labels is None:
        labels, done = label_targets(stmts), set()
    if names is None:
        names = exit_names(blocks)      # once, and handed down to every nested call
    pad = indent * depth
    out = []

    def label(addr):
        """Define the label once, at whichever statement emits that block first."""
        if addr in labels and addr not in done:
            done.add(addr)
            out.append(f"{pad}L_0x{addr:x}:")

    for s in stmts:
        if s[0] == "asm":
            label(s[1])
            out.extend(_asm_lines(blocks[s[1]], pad, show))
        elif s[0] == "label":
            label(s[1])
        elif s[0] == "note":
            out.append(f"{pad}// {s[1]}")
        elif s[0] == "if":
            _, cond, then, els = s
            out.append(f"{pad}if ({cond}) {{")
            out.extend(render(blocks, then, indent, depth + 1, labels, done, show=show,
                              names=names))
            if els:
                out.append(f"{pad}}} else {{")
                out.extend(render(blocks, els, indent, depth + 1, labels, done,
                                  show=show, names=names))
            out.append(f"{pad}}}")
        elif s[0] == "loop":
            _, header, body = s
            label(header)
            out.append(f"{pad}while (true) {{")
            out.extend(render(blocks, body, indent, depth + 1, labels, done, show=show,
                              names=names))
            out.append(f"{pad}}}")
        elif s[0] == "break":
            out.append(f"{pad}break;")
        elif s[0] == "continue":
            out.append(f"{pad}continue;")
        elif s[0] == "goto":
            out.append(f"{pad}goto L_0x{s[1]:x};")
        elif s[0] == "cut":
            out.append(f"{pad}{cut_goto(s[1], show)}")
        elif s[0] == "exit":
            # Outside this function, so not a local label: name it the way the rest of the
            # output names an address it has no name for. A return or an indirect jump
            # names none, and says what it is instead.
            if s[1] == EXIT_RETURN:
                out.append(f"{pad}return;")
            elif s[1] == EXIT_INDIRECT:
                out.append(f"{pad}{s[2]}")
            elif s[1] < 0:
                out.append(f"{pad}goto <unresolved>;")
            else:
                # Not `label`: that is the function above, and rebinding it here made
                # every later `L_0x..:` in this body print nothing while its goto stayed
                # (#66).
                sub = getattr(show, "label", None)
                name = names.get(s[1]) or (
                    sub(s[1]) if sub is not None else f"sub_0x{s[1]:x}")
                out.append(f"{pad}goto {name};")
    return out
