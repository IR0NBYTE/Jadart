#!/usr/bin/env python3
"""Check that the structured statement tree describes the SAME control flow as the CFG.

"No block is emitted twice and none is dropped" is necessary and nowhere near sufficient:
a structuring pass can place every block exactly once and still claim an edge that does
not exist, which is the failure mode that matters. This reads the tree back as a program
and asks, for every block, where the RENDERING says control goes next, fall-through to
the next statement, into an arm, round a back edge, out through a break, along a goto,
and compares that set against the block's real successors and ways out, and, for an `if`,
which arm is the branch taken (#110).

    python3 tools/cfgcheck.py [BINARY]        # 0 violations is the contract
    python3 tools/cfgcheck.py --synthetic     # the exit check on fixed arm32 and x86_64
    python3 tools/cfgcheck.py --spelling [BINARY]   # `break L;` against `goto L;`

Reported separately:

  edge      a block whose rendered successors are not its real ones
  dropped   a reachable block that reaches no statement
  twice     a block emitted more than once
  exit      an instruction that leaves the function, always branches elsewhere or
            traps, which the tier 2 CFG lets control run on past

and for tier 3's graph (expr.tier3_graph), the same edge and twice checks, and

  dropped   a block no edge reaches, with code in it, that reaches no statement. Tier 3
            placed only what its entry reaches, and the body behind a monomorphic entry
            and every catch handler left the output with nothing in their place, while
            the tier 2 count above read 0 (#266)
  cut       the same, for a block only an edge strip_boilerplate took out leads to, which
            tier 3 leaves out on purpose and so does not fail on: the slow path that boxes
            a Mint, and, counted apart, a stack check's

A block of the body that such a section runs on into is printed again under it when it
leads nowhere (expr._ends_again), and the edge check reads that copy as the edge to it,
and flags one that leads on, or that does not leave the way the block does.

The first three compare the rendering against the CFG, so they pass a CFG that is wrong
and rendered faithfully: arm32's `pop {fp, pc}` once had an edge to the code after it in
a quarter of its functions, and every function read 0 violations (#45). The exit check
judges the CFG itself, by capstone's own reading of each word (which registers it writes,
whether it is a call), not by the rules build_cfg uses. Traps are read off the word's
encoding, since build_cfg reads them off capstone's mnemonic (#57).

On x86_64 the tier 3 checks read the graph of the rows the lifter reads (x64lift.py,
#589), and the tier 2 ones the rows as tier 2 renders them, with no strip_boilerplate,
which is arm's. The exit check reads each instruction's length from capstone, rows being
of any length (#448).
"""
from __future__ import annotations

import argparse
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

DEFAULT_LIB = os.path.join(ROOT, "tests/fixtures/clean/lib/arm64-v8a/libapp.so")


def _entry(stmts, cont, brk, cont_of_loop):
    """The first thing this statement list transfers control to: a block; `(kind,
    target)` for a branch out of the function (`exit`) or past the instruction cut
    (`cut`), which reach no block of this graph; or None, past the end of the body.
    Skipping those, as this did, read an arm that leaves as one that falls through to
    whatever followed it (#86), and reading them all as None let one stand in for
    another, or for an arm that leaves to somewhere else (#107)."""
    for s in stmts:
        k = s[0]
        if k in ("asm", "loop", "goto", "again"):
            return s[1]
        if k in ("exit", "cut"):
            return (k, s[1])
        if k == "break":
            return brk
        if k == "continue":
            return cont_of_loop
        if k == "if":                    # only ever preceded by its own `asm`
            return _entry(s[2], cont, brk, cont_of_loop) if s[2] else cont
    return cont


def _leaving(blk) -> set:
    """How `blk` leaves the graph, as _entry spells it: its branch elsewhere (into the
    part past the cut, or out of the function), its conditional return or indirect jump,
    and where it runs on past the cut."""
    from jadart.cfg import EXIT_INDIRECT, EXIT_RETURN
    out = set()
    if blk.cexit:
        out.add(("exit", EXIT_RETURN if blk.exit == "return" else EXIT_INDIRECT))
    elif blk.exit_target >= 0:
        out.add(("cut" if blk.past_cut else "exit", blk.exit_target))
    if blk.cut_next >= 0:
        out.add(("cut", blk.cut_next))
    return out


def _taken(blk) -> tuple:
    """(where `blk`'s branch goes when taken, where control goes when it is not), as
    _entry spells them. The structurer renders `if (blk.cond)` with the taken one in the
    then-arm and `if (negate_cond(blk.cond))` with the other, in every shape it emits."""
    from jadart.cfg import EXIT_INDIRECT, EXIT_RETURN
    past = ("cut", blk.cut_next) if blk.cut_next >= 0 else None
    if blk.cexit:
        taken = ("exit", EXIT_RETURN if blk.exit == "return" else EXIT_INDIRECT)
    elif blk.exit_target >= 0:
        taken = ("cut" if blk.past_cut else "exit", blk.exit_target)
    else:
        taken = blk.succ[0] if blk.succ else None
        return taken, past if past else (blk.succ[1] if len(blk.succ) > 1 else None)
    return taken, blk.succ[0] if blk.succ else past


def _joined_ways(blocks, head, cond):
    """(where control goes when `cond` holds, where when it does not) for a condition
    two tests or more decide (cfg.Joined, #425), read off the branches of `head` and of
    the blocks the condition holds, or None where those branches do not decide it so:
    a side that is not its block's condition or the negation, a test asked on a way its
    block's branch does not go, a block that does more than compare, or a way out that
    is not one block. `a || b` asks b where a is false, and holds where either does,
    and `a && b` asks b where a is true. A block may load and compute in front of its
    compare as well, rows tier 3 carries inside the condition (expr._carries, #425)."""
    from jadart.cfg import Joined, negate_cond
    from jadart.expr import _CARRIED, _CARRIED_TEST

    def compares(insns):
        """Whether `insns` are a branch, with carried rows and a compare before it."""
        body = insns[:-1]
        if body and body[-1][1] in _CARRIED_TEST | {"teq"}:
            body = body[:-1]
        elif body and insns[-1][1].startswith("b."):
            return False        # a `b.cond` alone after rows reads flags they set
        return all(r[1] in _CARRIED for r in body)

    def ways(c, at):
        if isinstance(c, Joined):
            left = ways(c.left, at)
            nxt = blocks.get(c.at)
            if left is None or nxt is None or not compares(nxt.insns):
                return None
            right = ways(c.right, c.at)
            if right is None:
                return None
            asks, settles = (left[1], left[0]) if c.op == " || " else left
            if asks != c.at or settles != (right[0] if c.op == " || " else right[1]):
                return None
            return right
        blk = blocks.get(at)
        if blk is None or blk.cexit or blk.exit_target >= 0 or len(blk.succ) != 2:
            return None
        if c == blk.cond:
            return blk.succ[0], blk.succ[1]
        if c == negate_cond(blk.cond):
            return blk.succ[1], blk.succ[0]
        return None
    return ways(cond, head)


def _spell(claims) -> list:
    """Blocks by address, then the ways out by address, as `exit 0x..`, `cut 0x..`,
    `exit return` or `exit indirect`, for a report."""
    from jadart.cfg import EXIT_INDIRECT, EXIT_RETURN
    named = {EXIT_RETURN: "return", EXIT_INDIRECT: "indirect"}
    blocks = sorted(c for c in claims if isinstance(c, int))
    ways = sorted((c for c in claims if isinstance(c, tuple)), key=lambda c: (c[1], c[0]))
    return blocks + [f"{k} {named.get(t, f'{t:#x}')}" for k, t in ways]


def check_function(blocks, stmts):
    """(edge violations, blocks the tree places) for one structured function."""
    from jadart.cfg import _is_cond, negate_cond, Joined
    bad, placed = [], []
    # Nothing follows the last decoded instruction, so an arm of its block that runs off
    # the end of the body is that block's fallthrough rather than an edge it lacks: the
    # code there is past the MAX_INSNS cut, or past the end of the range (#58).
    final = max((ins[0] for b in blocks.values() for ins in b.insns), default=None)

    def walk(seq, cont, brk, cont_of_loop):
        i = 0
        while i < len(seq):
            s = seq[i]
            k = s[0]
            if k == "asm":
                placed.append(s[1])
                blk = blocks[s[1]]
                if blk.cexit:
                    # Its raw instruction is not printed, so the `if` that follows has to
                    # hold the exit, or the conditional return is gone from the output.
                    nxt = seq[i + 1] if i + 1 < len(seq) else None
                    if not (nxt and nxt[0] == "if" and nxt[2] and nxt[2][0][0] == "exit"):
                        bad.append((s[1], ["no exit rendered"], sorted(blk.succ)))
                if blk.cut_next >= 0:
                    # Where it runs on past the instruction cut (#70): right after it, in
                    # the `if` after it, or after that `if`.
                    cut = ("cut", blk.cut_next)
                    after = seq[i + 1:i + 3]
                    if cut not in after and not (after and after[0][0] == "if"
                                                 and cut in after[0][2]):
                        bad.append((s[1], ["no cut rendered"], sorted(blk.succ)))
                if i + 1 < len(seq) and seq[i + 1][0] == "if":
                    _, _cond, then, els = seq[i + 1]
                    after = _entry(seq[i + 2:], cont, brk, cont_of_loop)
                    claimed = {_entry(then, after, brk, cont_of_loop),
                               _entry(els, after, brk, cont_of_loop)}
                    # The arms have to reach the block's successors, and leave exactly
                    # as it does: each way out it records, of that kind and to that
                    # address. Running off the end of the body (None) is only the last
                    # block's, past which there is nothing.
                    real = set(blk.succ) | _leaving(blk)
                    off_end = blk.insns[-1][0] == final
                    if isinstance(_cond, Joined):
                        # The tests after the first are the condition's: their rows are
                        # placed there, and the ways out are the ones the tests together
                        # take, the then-arm where the condition holds (#425).
                        placed.extend(_cond.blocks())
                        want = _joined_ways(blocks, s[1], _cond)
                        got = (_entry(then, after, brk, cont_of_loop),
                               _entry(els, after, brk, cont_of_loop))
                        if want is None or got != want:
                            why = "a joined condition its tests do not decide that way"
                            bad.append((s[1], [why], _spell(set(want or ()))))
                        walk(then, after, brk, cont_of_loop)
                        walk(els, after, brk, cont_of_loop)
                        i += 2
                        continue
                    if claimed - {None} != real or (None in claimed and not off_end):
                        bad.append((s[1], _spell(claimed - {None}), _spell(real)))
                    else:
                        # and the right arm for each: under its own condition the then-arm
                        # is the branch taken, under the negation the one not taken. The
                        # set alone passed an `if` whose arms were the other way round,
                        # which runs each arm exactly when it should not (#58, #110).
                        taken, other = _taken(blk)
                        got = (_entry(then, after, brk, cont_of_loop),
                               _entry(els, after, brk, cont_of_loop))
                        if _cond == blk.cond:
                            want = (taken, other)
                        elif _cond == negate_cond(blk.cond):
                            want = (other, taken)
                        else:
                            want = None
                        if taken != other and got != want:
                            # A block whose not-taken arm runs off the end of the body
                            # has nowhere to render it, which is a gap in the rendering,
                            # not a swap: say which.
                            why = ("runs off the end, and nothing says so"
                                   if other is None and want is not None
                                   else "arms the wrong way round")
                            bad.append((s[1], [why], _spell({taken} - {None})))
                    walk(then, after, brk, cont_of_loop)
                    walk(els, after, brk, cont_of_loop)
                    i += 2
                    continue
                nxt = _entry(seq[i + 1:], cont, brk, cont_of_loop)
                claimed = set() if not blk.succ else {nxt}
                if claimed - {None} != set(blk.succ):
                    bad.append((s[1], _spell(claimed - {None}), sorted(blk.succ)))
                if not blk.succ and _leaving(blk):
                    # A branch out and nothing else: what follows it has to say where it
                    # goes, and how. With no successor to compare, a `goto` back into the
                    # function there passed, and so did a `cut` for an `exit`.
                    nxt = seq[i + 1] if i + 1 < len(seq) else None
                    if not (nxt and nxt[0] in ("exit", "cut")
                            and (nxt[0], nxt[1]) in _leaving(blk)):
                        bad.append((s[1], ["no exit rendered"], []))
            elif k == "loop":
                after = _entry(seq[i + 1:], cont, brk, cont_of_loop)
                # falling off the end of a loop body is the back edge to its header
                walk(s[2], s[1], after, s[1])
            elif k == "again":
                # A block printed again where a section jumps to it (#266). Only one that
                # leads nowhere may be: copying one with a successor would print a path
                # into what follows it twice over. And it leaves as the block does.
                blk = blocks[s[1]]
                nxt = seq[i + 1] if i + 1 < len(seq) else None
                if blk.succ:
                    bad.append((s[1], ["printed again, and it leads on"],
                                sorted(blk.succ)))
                elif _leaving(blk) and not (nxt and nxt[0] in ("exit", "cut")
                                            and (nxt[0], nxt[1]) in _leaving(blk)):
                    bad.append((s[1], ["printed again with no exit"], []))
            i += 1

    walk(stmts, None, None, None)
    return bad, placed


def _pc_writes(image, cr):
    """{address: (conditional, direct target or None)} for every instruction of the range
    that writes PC without being a call, read by capstone in detail mode."""
    import capstone
    from jadart.disasm import MAX_INSNS
    if image.arch.name == "x64":
        return _x64_pc_writes(image, cr)[0]
    if image.arch.name == "arm":
        from capstone import arm
        md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
        always, pc_reg = (arm.ARM_CC_AL, arm.ARM_CC_INVALID), arm.ARM_REG_PC
    else:
        from capstone import arm64
        md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
        always = (arm64.ARM64_CC_AL, arm64.ARM64_CC_NV, arm64.ARM64_CC_INVALID)
        pc_reg = None
    md.detail = True
    end = min(len(image.text), cr.pc_offset + (cr.size or 512))
    out = {}
    for i in md.disasm(image.text[cr.pc_offset:end][:MAX_INSNS * 4], cr.pc_offset):
        if i.group(capstone.CS_GRP_CALL):
            continue
        if pc_reg is not None:
            writes = pc_reg in i.regs_access()[1]
        else:
            writes = i.group(capstone.CS_GRP_JUMP) or i.group(capstone.CS_GRP_RET)
        if not writes:
            continue
        cond = i.cc not in always or i.mnemonic in ("cbz", "cbnz", "tbz", "tbnz")
        direct = None
        if i.group(capstone.CS_GRP_BRANCH_RELATIVE) and i.operands:
            direct = i.operands[-1].imm
        out[i.address] = (cond, direct)
    return out


#: What may sit in front of an x86_64 opcode: the legacy prefixes and a REX byte.
_X64_PREFIXES = bytes((0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65, 0x66, 0x67, 0xF0, 0xF2, 0xF3,
                       *range(0x40, 0x50)))


def _x64_pc_writes(image, cr):
    """`_pc_writes` for x86_64, and {address: the address after it} for each instruction
    decoded, and the set of those that trap. A jump is conditional when it is neither
    `jmp` nor `ljmp`, by capstone's id, which no prefix changes: `bnd je`, `jrcxz` and
    `loop`, which capstone puts in no group of jumps, only among the relative branches.
    A far return or an `iretq` leaves as `ret` does (#589). A trap is read from its bytes
    past any prefix, `int3` (CC), `ud2`, `ud1` and `ud0` (0F 0B, 0F B9, 0F FF) and `hlt`
    (F4), not from capstone's mnemonic, which build_cfg reads (#448)."""
    import capstone
    from capstone import x86
    from jadart.disasm import MAX_INSNS
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    end = min(len(image.text), cr.pc_offset + (cr.size or 512))
    out, nxt, traps = {}, {}, set()
    for k, i in enumerate(md.disasm(image.text[cr.pc_offset:end], cr.pc_offset)):
        if k >= MAX_INSNS:
            break
        nxt[i.address] = i.address + i.size
        code = bytes(i.bytes).lstrip(_X64_PREFIXES)
        if code in (b"\xcc", b"\x0f\x0b", b"\xf4") or code[:2] in (b"\x0f\xb9",
                                                                 b"\x0f\xff"):
            traps.add(i.address)
        if i.group(capstone.CS_GRP_CALL):
            continue
        leaves = i.group(capstone.CS_GRP_RET) or i.group(capstone.CS_GRP_IRET)
        jumps = i.group(capstone.CS_GRP_JUMP) or i.group(capstone.CS_GRP_BRANCH_RELATIVE)
        if not (leaves or jumps):
            continue
        direct = None
        if i.group(capstone.CS_GRP_BRANCH_RELATIVE) and i.operands:
            direct = i.operands[-1].imm
        always = leaves or i.id in (x86.X86_INS_JMP, x86.X86_INS_LJMP)
        out[i.address] = (not always, direct)
    return out, nxt, traps


#: (mask, value) of the words that trap and never continue at the next one, by the
#: architecture reference rather than by capstone: BRK, HLT and UDF on arm64, BKPT and the
#: permanently undefined UDF on arm32 (both of which are unconditional, cond 0b1110).
_TRAP_WORDS = {
    "arm64": ((0xFFE0001F, 0xD4200000), (0xFFE0001F, 0xD4400000),
              (0xFFFF0000, 0x00000000)),
    "arm": ((0xFFF000F0, 0xE1200070), (0xFFF000F0, 0xE7F000F0)),
}


def _traps(image, cr):
    """The addresses in the range whose word traps, read from the encoding."""
    import struct
    from jadart.disasm import MAX_INSNS
    if image.arch.name == "x64":
        return _x64_pc_writes(image, cr)[2]
    pats = _TRAP_WORDS.get(image.arch.name, ())
    end = min(len(image.text), cr.pc_offset + (cr.size or 512),
              cr.pc_offset + MAX_INSNS * 4)
    return {a for a in range(cr.pc_offset, end - 3, 4)
            if any(struct.unpack_from("<I", image.text, a)[0] & m == v for m, v in pats)}


def exit_violations(image, cr, blocks):
    """Where the CFG lets control past an instruction that does not allow it: one that
    writes PC in the middle of a block, one that always leaves (a return, an indirect
    jump, a branch elsewhere) with the next instruction among its block's successors, and
    a conditional return or indirect jump whose block records no exit. A trap counts as
    an instruction that always leaves.

    And where it loses a branch: the target capstone reads has to be one of the block's
    successors when it lies in the decoded code, and the block's exit when it does not.
    A conditional at the MAX_INSNS cut with its target past the cut was neither (#58)."""
    where = {}
    for blk in blocks.values():
        for k, ins in enumerate(blk.insns):
            where[ins[0]] = (blk, k == len(blk.insns) - 1)
    if image.arch.name == "x64":
        leaves, step, traps = _x64_pc_writes(image, cr)
    else:
        leaves, step, traps = _pc_writes(image, cr), None, _traps(image, cr)
    lo = min(where) if where else 0
    hi = (max(where) + 4 if step is None else step.get(max(where))) if where else 0
    bad = []
    leaves.update({a: (False, None) for a in traps})
    for addr, (cond, direct) in leaves.items():
        if addr not in where:
            continue
        blk, last = where[addr]
        nxt = addr + 4 if step is None else step[addr]
        if not last:
            bad.append((addr, "mid-block"))
        elif not cond and nxt in blk.succ and direct != nxt:
            bad.append((addr, "falls through"))
        elif cond and direct is None and not blk.cexit:
            bad.append((addr, "no exit"))
        elif direct is not None and lo <= direct < hi and direct not in blk.succ:
            bad.append((addr, "taken edge missing"))
        elif direct is not None and not lo <= direct < hi and blk.exit_target != direct:
            bad.append((addr, "exit not recorded"))
    return bad


def _tier2_cfg(image, dis, pc_to_name, pool_map, with_exits=True, cut_end=None,
               traps=None):
    """The CFG tier 2 renders, as decompile and export build it. `traps` replaces
    build_cfg's, for the synthetic check to break it with."""
    from jadart.branches import exits, row_kinds
    from jadart.cfg import build_cfg, TRAPS
    from jadart.disasm import annotate
    ann = annotate(dis, pc_to_name, pool_map, kinds=row_kinds(image, dis))
    return build_cfg(ann, exits=exits(image, dis) if with_exits else None,
                     cut_end=cut_end, traps=TRAPS if traps is None else traps)[0]


def _with_code(blk) -> bool:
    """Whether tier 3 has anything of `blk` to print: a nop prints nothing and a `b` is
    structure, so a block of only those has nothing to drop."""
    return any(mn not in ("b", "nop") for (_a, mn, _o, _n) in blk.insns)


def tier3_left_out(g):
    """(blocks dropped, blocks cut off on purpose, stack check slow paths) of one
    function's Tier3Graph: the blocks with code that no edge reaches and no statement
    places, split by whether only an edge strip_boilerplate took out leads to them, and
    by whether that edge was a stack check's."""
    from jadart.cfg import cut_off, entry_reach
    placed = set()

    def walk(stmts):
        for s in stmts:
            # `again` too: a block that throws is printed where the goto to it stood,
            # and one only a section reaches then has no other place (#424)
            if s[0] in ("asm", "again"):
                placed.add(s[1])
            elif s[0] == "if":
                placed.update(getattr(s[1], "blocks", list)())    # a Joined's (#425)
                walk(s[2])
                walk(s[3])
            elif s[0] == "loop":
                walk(s[2])
            elif s[0] == "rest":
                # rows printed as they are, past a section too deep to structure (#284)
                placed.update(b for _note, group in s[1] for b, _rows, _cut in group)
    walk(g.stmts)
    dead = set(g.blocks) - entry_reach(g.blocks, g.entry)
    left = {b for b in dead - placed if _with_code(g.blocks[b])}
    off = cut_off(g.blocks, dead, g.cut)
    return left - off, (left & off) - g.slow, left & off & g.slow


def run(path):
    from jadart.cfg import build_cfg, structure
    from jadart.branches import exits, row_kinds
    from jadart.disasm import (load_instructions, disassemble_range, annotate,
                               build_pool_map, function_name_by_pc, cut_end,
                               monomorphic_entry)
    from jadart import x64lift
    from jadart.expr import X64, strip_boilerplate, tier3_graph, use_target

    image, fr, _hdr = load_instructions(path)
    pc_to_name, pool_map = function_name_by_pc(image, fr), build_pool_map(fr, getattr(image, "arch", None))
    n = edges = dropped = twice = badfn = deep = 0
    worst = None
    exit_bad, exit_first = 0, None
    t3 = dict(n=0, edges=0, twice=0, dropped=0, dropped_fns=0, cut=0, cut_fns=0,
              any_fns=0, slow=0, deep=0, first=None)
    for cr in image.all_ranges:
        dis = disassemble_range(image, cr)
        if not dis:
            continue
        end = cut_end(cr, dis)
        ex = exit_violations(image, cr, _tier2_cfg(image, dis, pc_to_name, pool_map,
                                                   cut_end=end))
        exit_bad += len(ex)
        if ex and exit_first is None:
            exit_first = ex[0]
        ann = annotate(dis, pc_to_name, pool_map, kinds=row_kinds(image, dis))
        x64 = image.arch.name == "x64"
        try:
            mono = monomorphic_entry(image, cr)
            if x64:
                with use_target(X64):
                    rows = x64lift.translate(ann, mono, end)
                    g = tier3_graph(rows, rows.forth(end), rows.at.get(mono))
            else:
                g = tier3_graph(ann, end, mono)
        except RecursionError:
            g = None
            t3["deep"] += 1     # lift_function prints such a range flat
        if g is not None:
            t3["n"] += 1
            bad3, placed3 = check_function(g.blocks, g.stmts)
            t3["edges"] += len(bad3)
            t3["twice"] += len(placed3) - len(set(placed3))
            lost, off, slow = tier3_left_out(g)
            t3["slow"] += len(slow)
            t3["dropped"] += len(lost)
            t3["dropped_fns"] += bool(lost)
            t3["cut"] += len(off)
            t3["cut_fns"] += bool(off)
            t3["any_fns"] += bool(lost or off)
            if (lost or bad3) and t3["first"] is None:
                t3["first"] = (cr.pc_offset, bad3[:3], sorted(lost)[:3])
        blocks, entry = build_cfg(ann if x64 else strip_boilerplate(ann),
                                  exits=exits(image, dis), cut_end=end)
        if not blocks:
            continue
        # with the sections tier 2 adds for what no edge reaches (#67)
        try:
            stmts = structure(blocks, entry, orphans=True)
        except RecursionError:
            deep += 1           # printed flat, which claims no edge (cfg.render_function)
            continue
        n += 1
        bad, placed = check_function(blocks, stmts)
        reach, stack = set(), [entry]
        while stack:
            b = stack.pop()
            if b in reach or b not in blocks:
                continue
            reach.add(b)
            stack.extend(blocks[b].succ)
        miss = reach - set(placed)
        dup = len(placed) - len(set(placed))
        if bad or miss or dup:
            badfn += 1
            if worst is None:
                worst = (cr.pc_offset, bad[:3], sorted(miss)[:3], dup)
        edges += len(bad)
        dropped += len(miss)
        twice += dup
    return n, badfn, edges, dropped, twice, worst, exit_bad, exit_first, deep, t3


#: arm32 words for --synthetic: each range ends at a return or an indirect jump that the
#: mnemonic test missed, conditional or not, and has code after it to run on into.
_A32_RANGES = (
    # cmp r0, #0; bne #0x10; mov r0, #1; pop {fp, pc}; mov r0, #2; pop {fp, pc}
    [0xE3500000, 0x1A000001, 0xE3A00001, 0xE8BD8800, 0xE3A00002, 0xE8BD8800],
    [0xE3500000, 0x012FFF1E, 0xE3A00001, 0xE12FFF1E],   # bxeq lr
    [0xE3500000, 0x18BD8800, 0xE3A00001, 0xE12FFF1E],   # popne {fp, pc}
    [0xE3A00001, 0xE49DF004, 0xE3A00002, 0xE12FFF1E],   # ldr pc, [sp], #4 (pop {pc})
    [0xE3A00001, 0xE8908000, 0xE3A00002, 0xE12FFF1E],   # ldm r0, {pc}
    [0xE3A00001, 0xE1A0F00E, 0xE3A00002, 0xE12FFF1E],   # mov pc, lr
    [0xE3500000, 0x159AF01C, 0xE3A00001, 0xE12FFF1E],   # ldrne pc, [sl, #0x1c]
)


#: x86_64 ranges for --synthetic, each with code past a way out that a CFG could run on
#: into: a trap read from its bytes, an indirect jump, and the ways out behind a
#: prefix or under a name of their own (#589).
_X64_RANGES = (
    # test edi, edi; je +7; mov eax, 1; ret; int3; mov eax, 2; ret
    bytes.fromhex("85ff7407b801000000c3cc" "b802000000c3"),
    # mov eax, 1; ud2; mov eax, 2; ret
    bytes.fromhex("b8010000000f0b" "b802000000c3"),
    # cmp rdi, rsi; jae +3; jmp rax; hlt; mov eax, 2; ret
    bytes.fromhex("4839f77303ffe0f4" "b802000000c3"),
    # jrcxz +2; repz ret; loop -6; bnd je +2; bnd ret; notrack jmp rax; retf; int3; ret
    bytes.fromhex("e302f3c3e2fa" "f27402f2c3" "3effe0" "cb" "ccc3"),
    # bnd jmp +1; int3; iretq; mov eax, 2; bnd int3; ret
    bytes.fromhex("f2eb01cc48cf" "b802000000" "f2cc" "c3"),
)


_JUMP = re.compile(r"^\s*(goto|break|continue) (L_0x[0-9a-f]+);")
_OWN_LABEL = re.compile(r"^\s*(L_0x[0-9a-f]+):$")
_ON_STATEMENT = re.compile(r"^(\s*)(L_0x[0-9a-f]+): (\S.*)$")


def jumps_read(lines):
    """(the lines with no label and each jump as the one word `jump`, where each jump
    goes), read as Dart reads them: `goto L;` goes on with the line after the line
    `L:`, `break L;` with the line after the brace that closes the statement labelled
    `L`, `continue L;` with the loop labelled `L`, which has to be a `while (true)`.
    A place is the number of the line in the first list, or None where the text does
    not say one: the label is missing, or stands on a statement the jump is not in."""
    plain, at, on, ends = [], {}, {}, {}
    for ln in lines:
        m = _OWN_LABEL.match(ln)
        if m:
            at.setdefault(m.group(1), len(plain))
            continue
        m = _ON_STATEMENT.match(ln)
        if m:
            on[m.group(2)] = (len(plain), m.group(1), m.group(3))
            ln = m.group(1) + m.group(3)
        plain.append(ln)
    for name, (k, pad, _text) in on.items():
        ends[name] = next((e for e in range(k + 1, len(plain)) if plain[e] == pad + "}"),
                          None)
    goes = []
    for k, ln in enumerate(plain):
        m = _JUMP.match(ln)
        if m is None:
            continue
        word, name = m.groups()
        where = None
        if word == "goto":
            where = at.get(name)
        elif name in on and ends[name] is not None and on[name][0] < k < ends[name]:
            if word == "break":
                where = ends[name] + 1
            elif on[name][2] == "while (true) {":
                where = on[name][0]
        goes.append(where)
        plain[k] = _JUMP.sub("jump;", ln)
    return plain, goes


def spelling(path, step=1):
    """How many jumps tier 3 prints as `break L;` or `continue L;`, and how many of
    them go anywhere but where the `goto L;` they replace went. Each function is lifted
    twice, with expr.label_breaks and without, and both texts are read by jumps_read:
    the lines have to be the same but for the labels, and every jump has to go on with
    the same line."""
    from jadart import expr
    from jadart.branches import row_kinds
    from jadart.disasm import (load_instructions, disassemble_range, annotate,
                               build_pool_map, function_name_by_pc, monomorphic_entry)
    image, fr, _hdr = load_instructions(path)
    arch = getattr(image, "arch", None)
    pc_to_name, pool_map = function_name_by_pc(image, fr), build_pool_map(fr, arch)
    out = dict(n=0, gotos=0, left=0, breaks=0, continues=0, bad=0, first=None)
    real = expr.label_breaks
    for cr in image.all_ranges[::step]:
        dis = disassemble_range(image, cr)
        if not dis:
            continue
        ann = annotate(dis, pc_to_name, pool_map, kinds=row_kinds(image, dis))
        both = []
        for spell in (lambda lines: lines, real):
            expr.label_breaks = spell
            try:
                both.append(list(expr.lift_function(
                    ann, pool_map, arch=arch, mono=monomorphic_entry(image, cr))))
            finally:
                expr.label_breaks = real
        old, new = (jumps_read(t) for t in both)
        out["n"] += 1
        out["gotos"] += len(old[1])
        words = [m.group(1) for m in map(_JUMP.match, both[1]) if m]
        out["left"] += words.count("goto")
        out["breaks"] += words.count("break")
        out["continues"] += words.count("continue")
        if old != new or None in new[1]:
            out["bad"] += 1
            if out["first"] is None:
                out["first"] = cr.pc_offset
    return out


def synthetic_x64():
    """(violations, violations with build_cfg told of no traps) over _X64_RANGES. As for
    `synthetic`: the first must be 0 and the second must not."""
    from jadart.disasm import InstrImage, CodeRange, disassemble_range
    from jadart import versions
    image = InstrImage(text=b"".join(_X64_RANGES), pcs=[0], first_code=0,
                       code_ranges={}, all_ranges=[], symbol_names={})
    image.arch = versions.Arch("x64", 8, True)
    image.anchor_va = None
    at = 0
    for r in _X64_RANGES:
        image.all_ranges.append(CodeRange(pc_offset=at, size=len(r), owner_ref=-1))
        at += len(r)
    found = [0, 0]
    for cr in image.all_ranges:
        dis = disassemble_range(image, cr)
        for i, traps in enumerate((None, frozenset())):
            found[i] += len(exit_violations(image, cr, _tier2_cfg(
                image, dis, {}, {}, cut_end=None, traps=traps)))
    return found


def synthetic():
    """(violations with the exits, violations without them) over _A32_RANGES. The first
    must be 0, and the second must not, or the check could not tell a wrong CFG apart."""
    import struct
    from jadart.disasm import InstrImage, CodeRange, disassemble_range
    words = [w for r in _A32_RANGES for w in r]
    image = InstrImage(text=b"".join(struct.pack("<I", w) for w in words), pcs=[0],
                       first_code=0, code_ranges={}, all_ranges=[], symbol_names={})
    image.arch = type("Arch", (), {"name": "arm", "compressed": False, "word_size": 4})()
    image.anchor_va = None
    at = 0
    for r in _A32_RANGES:
        image.all_ranges.append(CodeRange(pc_offset=at, size=4 * len(r), owner_ref=-1))
        at += 4 * len(r)
    found = [0, 0]
    for cr in image.all_ranges:
        dis = disassemble_range(image, cr)
        for i, with_exits in enumerate((True, False)):
            found[i] += len(exit_violations(image, cr,
                                            _tier2_cfg(image, dis, {}, {}, with_exits)))
    return found


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("lib", nargs="?", default=DEFAULT_LIB)
    ap.add_argument("--synthetic", action="store_true",
                    help="run the exit check on fixed arm32 and x86_64 code instead of "
                         "a binary")
    ap.add_argument("--spelling", action="store_true",
                    help="check the jumps tier 3 prints as `break L;` and "
                         "`continue L;` instead of the graphs")
    ap.add_argument("--step", type=int, default=1,
                    help="with --spelling, read every STEP-th function")
    a = ap.parse_args(argv)
    if a.spelling:
        r = spelling(a.lib, a.step)
        print(f"{r['n']} functions: {r['gotos']} jumps to a label, {r['breaks']} "
              f"printed as break, {r['continues']} as continue, {r['left']} as goto; "
              f"{r['bad']} functions where one goes somewhere else")
        if r["first"] is not None:
            print(f"  first at .text+0x{r['first']:x}")
        return 1 if r["bad"] else 0
    if a.synthetic:
        good, broken = synthetic()
        print(f"{len(_A32_RANGES)} synthetic arm32 ranges: {good} exit violations; "
              f"{broken} without the exits, which the check has to see")
        good64, broken64 = synthetic_x64()
        print(f"{len(_X64_RANGES)} synthetic x86_64 ranges: {good64} exit violations; "
              f"{broken64} without the traps, which the check has to see")
        return 0 if good == good64 == 0 and broken > 0 and broken64 > 0 else 1
    n, badfn, edges, dropped, twice, worst, exit_bad, exit_first, deep, t3 = run(a.lib)
    if deep:
        print(f"{deep} functions nest too deeply to structure and print flat")
    print(f"{n} functions: {edges} edge violations, {dropped} dropped blocks, "
          f"{twice} blocks emitted twice ({badfn} functions affected), "
          f"{exit_bad} exit violations")
    if exit_first:
        print(f"  first exit violation at isolate+0x{exit_first[0]:x}: {exit_first[1]}")
    if worst:
        off, bad, miss, dup = worst
        shown = lambda xs: [hex(x) if isinstance(x, int) else x for x in xs]
        print(f"  first at .text+0x{off:x}: "
              + "; ".join(f"0x{b:x} renders -> {shown(c)} but goes to "
                          f"{shown(r)}" for b, c, r in bad)
              + (f" dropped {[hex(x) for x in miss]}" if miss else "")
              + (f" {dup} duplicated" if dup else ""))
    if t3["deep"]:
        print(f"tier 3: {t3['deep']} functions nest too deeply to structure and print "
              f"flat")
    print(f"tier 3: {t3['n']} functions: {t3['edges']} edge violations, {t3['dropped']} "
          f"dropped blocks ({t3['dropped_fns']} functions), {t3['twice']} blocks emitted "
          f"twice")
    print(f"  {t3['dropped'] + t3['cut']} blocks with code in {t3['any_fns']} functions "
          f"no edge reaches and tier 3 leaves out, past {t3['slow']} stack check slow "
          f"paths: {t3['dropped']} dropped, and {t3['cut']} in {t3['cut_fns']} functions "
          f"only an edge strip_boilerplate took out leads to")
    if t3["first"]:
        off, bad, lost = t3["first"]
        print(f"  first at .text+0x{off:x}: "
              + "; ".join(f"0x{b:x} renders as {c} but goes to {r}" for b, c, r in bad)
              + (f" dropped {[hex(x) for x in lost]}" if lost else ""))
    return 1 if (edges or dropped or twice or exit_bad or t3["edges"] or t3["dropped"]
                 or t3["twice"]) else 0


if __name__ == "__main__":
    raise SystemExit(main())
