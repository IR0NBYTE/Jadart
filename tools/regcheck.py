#!/usr/bin/env python3
"""Every machine register tier 3 prints bare, against the rows that can have set it.

    python tools/regcheck.py LIBAPP... [--show N]

A bare `x3` in a printed body says one of two things (docs/output.md): the value the
function came in with, or what a line above that prints as an instruction wrote there. A
value the lifter lost has to print as `x3_unknown`. Where one prints bare instead, the
text states a value the machine does not have, and it reads as well as a right one.

`tools/irfuzz.py` and `tools/fncheck.py` find such a line by running the code, so they
find it where a run gets there and the seed tells the two values apart. This tool runs
nothing. It asks one question of every bare register in every function: which rows can
have written what is in it here?

HOW. While a function is lifted, each place that spells a register bare is recorded with
the row it was at. Then a forward pass over the same rows, sharing no code with the walk
that printed them, works out for every register and every word of the frame the set of
things that may have written it last:

  * the register the function came in with,
  * a row that is printed as an instruction, which tells the reader what it wrote,
  * any other row,
  * or not known: past a store this pass cannot place, or in code no row leads to.

A move, a save to the frame and its reload carry the set along, and so does what a slow
path saves round the call it makes. A bare `x3` is right where every member of its set is
x3 as it came in, a printed row's write of x3, or not known. Anything else is reported,
if the name reaches the printed text: the function is lifted once more with a mark in the
place of each name to see where it went.

`never` in a report means that no way to the line leaves the value it names, `some way`
that at least one does and another does not.

WHAT IT DOES NOT SAY. That a bare register is not reported does not make the line right:
the tool checks where a value comes from and not what is done with it. Values it does not
know are not reported, so it misses a fault that lies past one. It reads no `tN`.

Exits 1 when anything is reported.
"""
from __future__ import annotations

import argparse
import collections
import concurrent.futures
import dataclasses
import inspect
import os
import re
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from jadart import expr as E  # noqa: E402
from jadart.export import export  # noqa: E402

#: The member of a set that stands for a writer this pass does not know.
UNKNOWN = "?"
#: Rows that copy their source whole.
MOVES = frozenset(("mov", "fmov", "sxtw", "uxtw", "movaps", "movups", "movsxd",
                   "movapd", "movsd"))
_VIEW = re.compile(r"^v(\d+)\.(?:d|s|2d|16b|4s)(?:\[0\])?$")
_BARE = re.compile(r"(?:x|d)\d+$")
_WORD = re.compile(r"\b[wxdsqv]\d+\b")
_SHARED = re.compile(r"Shared(?:With|Without)FPURegsStub")


def whole(reg: str) -> str:
    """`reg` by the one spelling its register file has here: `w3` is x3, `q1` is d1."""
    reg = E.canon(_VIEW.sub(r"d\1", reg.strip()))
    return "d" + reg[1:] if reg[:1] in "qv" and reg[1:].isdigit() else reg


class Watch(E.Lifter):
    """A lifter that keeps each place it spelled a register bare: (row, register, name),
    where the row is ("end", block) for a name written on the way out of a block."""
    last = None                 # the lifter of the walk whose lines are printed
    marks: dict = {}            # place -> the mark to print there

    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.places: dict = {}
        self.inside = False
        Watch.last = self

    def _lift_block(self, *a, **k):
        self.inside = True
        try:
            return super()._lift_block(*a, **k)
        finally:
            self.inside = False

    def _place(self, at, reg, name):
        self.places.setdefault((at, reg, name))
        return Watch.marks.get((at, reg, name))

    def _leaf(self, reg, st):
        v = super()._leaf(reg, st)
        if v.prec == E.P_ATOM and _BARE.match(v.text):
            at = self._here if self.inside else ("end", st.src)
            mark = self._place(at, whole(reg), v.text)
            if mark:
                return dataclasses.replace(v, text=mark)
        return v

    def _join_write(self, addr, st, pad, src=None):
        out = super()._join_write(addr, st, pad, src)
        names = {n: r for (j, r), n in self._join_name.items() if j == addr}
        for i, line in enumerate(out):
            m = re.match(r"\s*(?:var )?(t\d+) = (\w+);", line)
            if m and m[1] in names and _BARE.match(m[2]):
                at = ("end", st.src if src is None else src)
                mark = self._place(at, names[m[1]], m[2])
                if mark:
                    out[i] = line.replace(f"= {m[2]};", f"= {mark};")
        return out


class Writers:
    """What may have written each register and frame word of one lifted function last."""

    def __init__(self, lifter):
        self.lifter, self.blocks = lifter, lifter.blocks
        self.shown = lifter._shown_rows
        #: {row, or ("end", block): the state there}, for the rows a place names.
        self.at: dict = {}
        self.settled = self._run()

    @staticmethod
    def of(state, reg) -> frozenset:
        """The set of `reg`, itself where nothing on the way has written it."""
        return state.get(reg) or frozenset((reg,))

    def _cell(self, at, mem):
        """The word of the frame a row addresses, as the lifter keys it, or None."""
        base, disp, index = mem[:3]
        if index is not None:
            return None
        try:
            return self.lifter._cell_of(E.canon(base), disp or 0, at)
        except (KeyError, TypeError, ValueError):
            return None

    def _step(self, st, at, mn, op, note):
        """Run one row over `st`."""
        if mn == "nop":                 # a check cut from the text, and what its stub writes
            for r in self.lifter.cut_writes.get(at, ()):
                st[r] = frozenset((f"{mn}@{at:x}:{r}",))
            return
        ops = E._split_ops(op)
        writes, reads = E._def_use(mn, op)
        if mn == "bl" and "_iso_stub_" in note:
            writes = E._stub_defs(note, writes)
            if _SHARED.search(note):    # saves every register but the one it answers in
                writes = {E._T.ret_int}
        shown = {whole(r) for r in E._mask_regs(self.shown.get(at, 0))}

        def put(reg, got):
            st[reg] = frozenset(("line:" + reg,)) if reg in shown else got

        # `v0.d[0]` has a bracket too, and is a register.
        mem = next((i for i, o in enumerate(ops) if o[:1] == "["), None)
        if mem is not None:
            addr = E._addr(ops)
            regs = [whole(o) for o in ops[:mem]]
            if addr is not None and self._access(st, at, mn, ops, addr[0], regs, put):
                return
        else:
            src = [r for r in map(whole, reads) if r not in E._SPECIAL]
            copy = mn in MOVES and len(ops) == 2 and whole(ops[1]) in src
            # One source read another way, `lsl`, `sxtw` or a sum with a constant, is
            # still told by its name.
            if copy or mn not in E._CALLS and len(src) == 1:
                got = self.of(st, whole(ops[1]) if copy else src[0])
                for r in map(whole, writes):
                    put(r, got)
                return
        # Told apart by register, as a call writes many and they are not one value.
        for r in map(whole, writes):
            put(r, frozenset((f"{mn}@{at:x}:{r}",)))

    def _access(self, st, at, mn, ops, mem, regs, put) -> bool:
        """Run a load or a store. Whether nothing is left to do for the row."""
        base, cell = E.canon(mem[0]), self._cell(at, mem)
        load, store = mn in E._LOADS, mn in E._STORES
        if cell is not None and (load or store):
            words = []
            for r, o in zip(regs, ops):
                words.append((r, cell))
                cell += E._access_width(mn, o)
            if store:
                got = [(c, self.of(st, r)) for r, c in words]
                st.update(got)
            else:
                got = [(r, st.get(c, frozenset((UNKNOWN,)))) for r, c in words]
                for r, tags in got:
                    put(r, tags)
            return True
        if load and E._T.roles.get(base) in ("FP", "SP"):
            for r in regs:              # a word of the frame at a place not known
                put(r, frozenset((UNKNOWN,)))
            return True
        # A number is boxed by a store at 7 and unboxed by a load there, and prints as the
        # number on both sides.
        if mem[2] is None and mem[1] == 7 and len(regs) == 1:
            box = self.of(st, base)
            if load:
                put(regs[0], box | {UNKNOWN})
                return True
            if store and base not in E._SPECIAL and any("@" in t for t in box):
                got = self.of(st, regs[0]) | {UNKNOWN}
                for k in [k for k, v in st.items() if v == box]:
                    st[k] = got
                return True
        return False

    def _through(self, b, st, note_at=()):
        """Run block `b` over `st`, keeping the state before each row of `note_at`."""
        rows, back = self.blocks[b].insns, {}
        for i, (at, mn, op, note) in enumerate(rows):
            if at in note_at:
                self.at[at] = dict(st)
            if mn == "bl":
                # What a slow path saves round the call it makes comes back at its pops.
                for k, regs in E._saved_round(rows, i).items():
                    back[k] = {r: self.of(st, r) for r in map(whole, regs)}
            self._step(st, at, mn, op, note)
            if i in back:
                st.update(back.pop(i))
        return st

    def _into(self, b, outs, entries):
        """The state at the start of block `b`: what each way in that has been run
        leaves, together."""
        states = [outs[p] for p in self.lifter._preds.get(b, ()) if p in outs]
        if b in entries:
            states.append({})
        elif not states:                # code nothing leads to: no register is known
            states.append({f"{f}{n}": frozenset((UNKNOWN,)) for f in "xd"
                           for n in range(32)})
        st = {}
        for k in set().union(*states):
            # A register a way in never wrote is itself there; a frame word is not known.
            alone = frozenset((k if isinstance(k, str) else UNKNOWN,))
            st[k] = frozenset().union(*(s.get(k) or alone for s in states))
        return st

    def _run(self) -> bool:
        """Work the sets out to a fixed point. False where none came in a fair time."""
        lifter, blocks = self.lifter, self.blocks
        slow = set(lifter.slow_paths) - {lifter.entry}
        entries = (set(lifter.roots) | {lifter.entry}) - slow
        work = collections.deque(sorted(b for b in blocks if b in entries or (
            not lifter._preds.get(b) and b not in slow)))
        queued, ins, outs = set(work), {}, {}
        left = 60 * len(blocks) + 200
        while work:
            left -= 1
            if not left:
                return False
            b = work.popleft()
            queued.discard(b)
            st = self._into(b, outs, entries)
            if b in outs and ins[b] == st:
                continue
            ins[b] = dict(st)
            st = self._through(b, st)
            if outs.get(b) != st:
                outs[b] = st
                for s in blocks[b].succ:
                    if s in blocks and s not in queued:
                        queued.add(s)
                        work.append(s)
        wanted = {place[0] for place in lifter.places}
        for b, st in ins.items():
            st = self._through(b, dict(st), wanted)
            if ("end", b) in wanted:
                self.at["end", b] = st
        return True


@dataclasses.dataclass
class Fault:
    """One bare register whose value is another's."""
    function: int
    at: object
    name: str
    writers: tuple
    kind: str
    line: str

    def __str__(self):
        at = f"the end of {self.at[1]}" if isinstance(self.at, tuple) else f"{self.at:#x}"
        return (f"{self.function:#x} at {at}: `{self.name}` holds "
                f"{', '.join(self.writers)} ({self.kind}): {self.line}")


class Check:
    """`_lift_function` with every body it returns checked."""

    def __init__(self):
        self.faults: list = []
        self.count: collections.Counter = collections.Counter()
        self.real = E._lift_function

    def __call__(self, ann, *a, **k):
        Watch.last = None
        lines = self.real(ann, *a, **k)
        lifter = Watch.last
        if lifter is None or not lifter.places:
            return lines
        self.count["functions"] += 1
        writers = Writers(lifter)
        if not writers.settled:
            self.count["not settled"] += 1
            return lines
        printed = {whole(w) for ln in lines for w in _WORD.findall(ln)}
        wrong = []
        for at, reg, name in lifter.places:
            if E._T.roles.get(reg) or E._T.roles.get(name) or at not in writers.at:
                continue
            self.count["reads"] += 1
            tags = writers.of(writers.at[at], reg)
            fine = tags & {name, "line:" + name, UNKNOWN}
            if fine != tags and name in printed:
                wrong.append(((at, reg, name), tags - fine,
                              "some way" if fine else "never"))
        if wrong:
            self._report(ann, a, k, wrong)
        return lines

    def _report(self, ann, a, k, wrong):
        """Lift the function again with a mark in the place of each of `wrong`, and keep
        those whose mark is printed."""
        call = inspect.signature(self.real).bind(ann, *a, **k)
        for hook in ("show", "rec"):    # both keep what they are given of the lines
            if hook in call.signature.parameters:
                call.arguments[hook] = None
        Watch.marks = {w[0]: f"zq{i}qz" for i, w in enumerate(wrong)}
        try:
            text = self.real(*call.args, **call.kwargs)
        finally:
            Watch.marks = {}
        for i, ((at, _reg, name), tags, kind) in enumerate(wrong):
            line = next((ln.strip() for ln in text if f"zq{i}qz" in ln), None)
            if line is not None:
                line = re.sub(r"zq(\d+)qz", lambda m: wrong[int(m[1])][0][2], line)
                self.faults.append(Fault(ann[0][0], at, name,
                                         tuple(sorted(map(str, tags))), kind, line))


def check(run) -> Check:
    """`run()` with every function it lifts checked."""
    got, lifter = Check(), E.Lifter
    E._lift_function, E.Lifter = got, Watch
    try:
        run()
    finally:
        E._lift_function, E.Lifter = got.real, lifter
    return got


def check_library(path: str) -> tuple:
    """(what was counted, the faults) over every function of the library at `path`."""
    out = tempfile.mkdtemp(prefix="regcheck-")
    try:
        got = check(lambda: export(path, out, jobs=1))
        return got.count, got.faults
    finally:
        shutil.rmtree(out, ignore_errors=True)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("libapp", nargs="+")
    ap.add_argument("--show", type=int, default=20, help="how many to print (20)")
    args = ap.parse_args(argv)
    bad = 0
    with concurrent.futures.ProcessPoolExecutor(min(
            len(args.libapp), os.cpu_count() or 1)) as pool:
        for path, (n, faults) in zip(args.libapp, pool.map(check_library, args.libapp)):
            print(f"{path}: {n['functions']} functions print a register bare, "
                  f"{n['reads']} reads, {len(faults)} wrong in "
                  f"{len({f.function for f in faults})} functions"
                  + (f", {n['not settled']} functions not settled" if n["not settled"]
                     else ""), flush=True)
            for f in faults[:args.show]:
                print("  " + str(f))
            bad += len(faults)
            if not n["reads"]:
                print("  nothing was checked")
                bad += 1
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
