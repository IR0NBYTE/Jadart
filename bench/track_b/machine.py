"""The truth of track B: one real body on the CPU (unicorn), one entry state at a time.

Every instruction of the body runs on the CPU. What leaves the body does not: a call is
answered from the World, as RULES.md's table says for its kind, and the run goes on after
it. The run yields the body's events, in the shape track A's have.

`runs(app, body, package)` gives the entry states a function is scored in."""
import functools
import re
import struct
import sys
import os

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
import core  # noqa: E402
from capstone import CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN, Cs  # noqa: E402
from capstone import arm64_const as C  # noqa: E402
from unicorn import (UC_ARCH_ARM64, UC_HOOK_MEM_READ,  # noqa: E402
                     UC_HOOK_MEM_UNMAPPED, UC_HOOK_MEM_WRITE,
                     UC_MODE_LITTLE_ENDIAN, Uc, UcError)
from unicorn import arm64_const as A  # noqa: E402
from world import (CONST, DISPATCH, END, FRESH, H, HEAP, M64, NULL, PAGE,  # noqa: E402
                   POOL, STACK, TEXT, THREAD, FALSE, TRUE, Memory, World)
from choose import SEED  # noqa: E402

NENV, TRIES, STEPS, REDRAWS = 8, 40, 6000, 60
XREG = [getattr(A, f"UC_ARM64_REG_X{i}") for i in range(31)]
DREG = [getattr(A, f"UC_ARM64_REG_D{i}") for i in range(32)]
#: Every register the Dart compiler allocates. None of them survives a call: Dart code
#: has no callee-saved register.
LOST = [i for i in range(31) if i not in (15, 18, 21, 22, 26, 27, 28, 29)]
_md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
_md.detail = True


class Unmodelled(Exception):
    """The path reached something the harness has no rule for."""


class Redraw(Exception):
    """A drawn value was used as a kind of value it is not: draw it again."""


def reg(i, r):
    n = i.reg_name(r)
    return core.canon({"fp": "x29", "lr": "x30"}.get(n, n))


class Ins:
    __slots__ = ("pc", "word", "mn", "op", "defs", "uses", "ops", "target", "mem", "wide")

    def __init__(self, i):
        self.pc, self.mn, self.op = i.address, i.mnemonic, i.op_str
        self.word = struct.unpack("<I", i.bytes)[0]
        d, u = core._def_use(i.mnemonic, i.op_str)
        self.defs, self.uses = set(d) - {"xzr"}, set(u) - {"xzr"}
        self.target = None
        self.ops = []
        self.mem = None
        for o in i.operands:
            if o.type == C.ARM64_OP_REG:
                self.ops.append(reg(i, o.reg))
            elif o.type == C.ARM64_OP_IMM:
                self.ops.append(o.imm)
                self.target = o.imm
            elif o.type == C.ARM64_OP_MEM:
                self.mem = (reg(i, o.mem.base), o.mem.index != 0,
                            o.mem.disp)
                self.ops.append("mem")
            else:
                self.ops.append(None)
        self.wide = self.op[:1] in "xdq"


class Body:
    """One function decoded: its instructions by address, and the constants it compares
    class ids and small integers with, which its worlds draw from more often."""

    def __init__(self, app, pc):
        with core.use_target(core.ARM64):
            self.ins = {i.address: Ins(i)
                        for i in _md.disasm(app.text[pc:pc + app.starts[pc]], pc)}
        self.app, self.pc, self.size = app, pc, app.starts[pc]
        self._refs = self._lines = None
        self.entry = app.entry.get(pc, pc)
        self.callees, back = {}, {}
        for i in self.ins.values():
            if i.mn == "bl":
                self.callees[i.target] = called(app, i.target)
                back[i.target] = back.get(i.target, False) or not self.noreturn(i.pc)
        #: What it calls and never comes back from: a trap follows every call.
        self.ends = {t for t, b in back.items() if not b}
        self.frame, self.room = self._frame()
        #: Whether it calls through the dispatch table (x21).
        self.mns = {i.mn for i in self.ins.values()}
        self.virtual = any(i.mem and i.mem[0] == "x21" for i in self.ins.values())
        self.hints, self.slots, self.offs = set(), set(), {}
        far = {}                             # register -> its place in the pool
        for i in self.ins.values():
            on = None
            if i.mn in ("cmp", "sub", "add") and isinstance(i.ops[-1], int):
                m = re.search(r"lsl #(\d+)$", i.op)
                v = i.ops[-1] << (int(m.group(1)) if m else 0)
                if i.mn == "add" and i.ops[1] in far:   # `add x16, x27, #5, lsl #12` and
                    on = far[i.ops[1]] + v              # `add x16, x16, #0x300`
                elif "x27" in i.op:
                    on = v
                elif i.mn != "add" and v > 40:
                    self.hints.add(v)
            if i.mem and i.mn.startswith("ld"):
                b, ix, d = i.mem
                if b == "x27" or (b in far and not ix):
                    at = d + (far[b] if b != "x27" else 0)
                    self.slots.add(at)
                    if i.mn == "ldp":
                        self.slots.add(at + 8)
            for d in i.defs:                 # what is written over is no such place
                far.pop(d, None)
            if on is not None:
                far[i.ops[0]] = on
            if i.mem and i.mem[0] not in ("x15", "x29", "x26", "x27"):
                self.offs.setdefault(i.mem[2], set()).add(access(i)[1])

    @functools.cached_property
    def forms(self):
        """{(off the frame?, displacement, bytes)} of its element accesses."""
        got, held = set(), {}
        for k in sorted(self.ins):
            i = self.ins[k]
            if i.mem and i.mem[1]:
                got.add((i.mem[0] == "x29", 0, access(i)[0]))
            elif i.mem and i.mem[0] in held:
                frame, more = held[i.mem[0]]
                got.add((frame, more + i.mem[2], access(i)[0]))
            on = None
            if i.mn == "add" and i.ops[1] in held and isinstance(i.ops[2], int):
                on = held[i.ops[1]][0], held[i.ops[1]][1] + i.ops[2]
            for d in i.defs:
                held.pop(d, None)
            if on:                          # `add x25, x25, #0xf` before the store
                held[i.ops[0]] = on
            m = re.match(r"(x\d+), (x\d+), [xw]\d+"
                         r"(?:, (?:lsl|sxtw|uxtw|sxtx)(?: #\d+)?)?$",
                         i.op) if i.mn == "add" and "x28" not in i.op else None
            if m:
                held[m.group(1)] = m.group(2) == "x29", 0
        return got

    def refs(self):
        """The constants the pool slots it loads hold, and those inside them."""
        if self._refs is None:
            self._refs, todo = [], [(self.app.pool[o][1], 0) for o in sorted(self.slots)
                                    if self.app.pool.get(o, "x")[0] == "ref"]
            seen = set()
            while todo:
                r, depth = todo.pop(0)
                if r in seen or r not in self.app.objects:
                    continue
                seen.add(r)
                self._refs.append(r)
                o = self.app.objects[r]
                if depth < 3 and o[0] in ("array", "instance"):
                    todo += [(x, depth + 1) for x in o[-1] if isinstance(x, int)]
        return self._refs

    @property
    def lines(self):
        """Its instructions by the text a tool leaves one in, addresses either way."""
        if self._lines is None:
            self._lines = {}
            for i in self.ins.values():
                s = f"{i.mn} {i.op}".strip()
                both = {s, re.sub(r"#(0x[0-9a-f]{3,})$", lambda m: hex(
                    int(m.group(1), 16) + self.app.va), s)}
                for x in both:
                    self._lines[re.sub(r"\s+", " ", x.replace("#", ""))] = i
        return self._lines

    def _frame(self):
        """(whether the body makes a frame, how far SP is below the entry's where the
        text of one starts: the frame and its locals, or 0 where a check comes first)."""
        rows = [self.ins[k] for k in sorted(self.ins) if k >= self.entry]
        made = [n for n, i in enumerate(rows)
                if i.mn == "stp" and i.op.startswith("x29, x30, [x15, #-0x10]!")]
        if not made or made[0] > 3:
            return bool(made), 0
        for i in rows[made[0]:made[0] + 4]:
            if i.mn == "sub" and i.op.startswith("x15, x15, #"):
                return True, 0x10 + i.ops[2]
        return True, 0x10

    @functools.cached_property
    def receiver(self):
        """The FP offset the receiver is read at, for a body that reads x1 nowhere before
        writing it and the stack above its frame: a field's initializer and `==`,
        `toString` and `hashCode` take it there in every release. Else None."""
        for k in sorted(self.ins):
            i = self.ins[k]
            if "x1" in i.uses:
                return None
            if "x1" in i.defs or i.mn in ("b", "bl", "blr", "ret", "br"):
                break
        return max((i.mem[2] for i in self.ins.values() if i.mem and i.mem[0] == "x29"
                    and not i.mem[1] and i.mem[2] >= 0x10), default=None)

    def noreturn(self, pc):
        """The call at `pc` does not come back: nothing, or a trap, is after it."""
        nxt = self.ins.get(pc + 4)
        return nxt is None or nxt.mn == "brk"


def access(i):
    """(bytes, kind) of one memory access: w is a 32 bit load of a register, which is
    how a compressed reference is read; sw one that extends the sign."""
    r = i.op.split(",")[0].strip()
    mn = i.mn
    if mn.endswith("sw"):
        return 4, "sw"
    if mn.endswith("b"):
        return 1, "sb" if "rs" in mn else "b"
    if mn.endswith("h"):
        return 2, "sh" if "rs" in mn else "h"
    return {"w": (4, "w"), "x": (8, "x"), "d": (8, "d"), "s": (4, "s"),
            "q": (16, "q")}.get(r[0], (8, "x"))


def alloc_key(name):
    """One key for each way the runtime makes a kind of object, whatever it is called."""
    m = re.match(r"(?:Allocate|Clone|Box)?"
                 r"(Closure|Context|SuspendState|Mint|Double)", name)
    if m:
        return ("new", "box" if m.group(1) in ("Mint", "Double") else m.group(1))
    name = re.sub(r"^Allocate|Stub$|\d*Named|Parameteri?zed", "", name)
    return ("new", re.sub(r"^Growable", "", re.sub(r"List$", "Array", name)) or "Array")


def stub_kind(name):
    """What a runtime stub does here: (kind, result register or key)."""
    if name.startswith(("StackOverflow", "DefaultTts", "DefaultNullableTts")) \
            or "TypeTest" in name or "WriteBarrier" in name \
            or name.startswith("Assert") or name.startswith("CheckIsolate"):
        return "nothing", None
    if name.startswith(("Throw", "ReThrow")) or "Error" in name:
        return "throw", None
    if name.startswith(("AllocateMint", "BoxMint")):
        return "allocate", "int"
    if name.startswith(("AllocateDouble", "BoxDouble")):
        return "allocate", "double"
    if name.startswith("Allocate") or name.startswith("CloneContext"):
        return "allocate", None
    if name.startswith("InstanceOf"):
        return "is", "x0"
    if re.match(r"Subtype\dTestCache", name):
        return "is", "x7"
    if name.startswith("Await"):
        return "value", ("await",)
    if name.startswith("InitLate") or name.startswith("InitInstance") \
            or name.startswith("InitStatic") or name.startswith("InitShared"):
        return "value", ("late",)
    if name.startswith("InstantiateType"):
        return "keeps", ("types",)
    if name.startswith("InitAsync"):
        return "nothing", None
    if name.startswith("Return"):
        return "return", None
    return "unmodelled", None


class Cpu:
    """The CPU over one run's Memory. `step` runs one instruction and leaves what it read
    and wrote in `reads` and `writes`. One emulator serves every run: what the last one
    mapped is taken away first."""
    uc = cur = None
    mapped, code = [], None
    wide = 8                               # bytes per register of the running access

    def __init__(self, body, regs, fregs, mem):
        self.body, self.mem, self.reads, self.writes = body, mem, [], []
        Cpu.cur = self
        if Cpu.uc is None:
            Cpu.uc = Uc(UC_ARCH_ARM64, UC_MODE_LITTLE_ENDIAN)
            Cpu.uc.hook_add(UC_HOOK_MEM_UNMAPPED, lambda *a: Cpu.cur._map(*a))
            Cpu.uc.hook_add(UC_HOOK_MEM_READ, lambda *a: Cpu.cur._read(*a))
            Cpu.uc.hook_add(UC_HOOK_MEM_WRITE, lambda *a: Cpu.cur._write(*a))
        uc = Cpu.uc
        for p in Cpu.mapped:
            uc.mem_unmap(p, PAGE)
        Cpu.mapped = []
        if Cpu.code is not body:
            if Cpu.code is not None:
                uc.mem_unmap(TEXT, 2 * PAGE)
            uc.mem_map(TEXT, 2 * PAGE)
            uc.mem_write(TEXT + body.pc % PAGE,
                         body.app.text[body.pc:body.pc + body.size])
            uc.ctl_remove_cache(TEXT, TEXT + 2 * PAGE)
            Cpu.code = body
        self.base = TEXT - (body.pc & ~(PAGE - 1))
        for i in range(31):
            uc.reg_write(XREG[i], regs.get(i, 0) & M64)
        for i in range(32):
            uc.reg_write(DREG[i], fregs.get(i, 0) & M64)
        uc.reg_write(A.UC_ARM64_REG_NZCV, 0)

    def _map(self, uc, _acc, at, size, _v, _d):
        for p in {at & ~(PAGE - 1), (at + size - 1) & ~(PAGE - 1)}:
            try:
                uc.mem_map(p & M64, PAGE)
                Cpu.mapped.append(p & M64)
            except UcError:
                pass
        return True

    def _read(self, uc, _acc, at, size, _v, _d):
        at &= M64
        self.reads.append((at, size))
        uc.mem_write(at, self.mem.read(at, size).to_bytes(size, "little"))

    def _write(self, uc, _acc, at, size, val, _d):
        self.writes.append((at & M64, size, val & (1 << 8 * size) - 1))

    def x(self, i):
        return self.uc.reg_read(XREG[i])

    def step(self, pc):
        """The pc after the instruction at `pc`."""
        self.reads, self.writes = [], []
        i = self.body.ins[pc]
        Cpu.wide = access(i)[0] if i.mem else 8
        try:
            self.uc.emu_start(self.base + pc, TEXT - 4, count=1)
        except UcError as e:
            raise Unmodelled(f"CPU fault: {e}")
        self.reads, self.writes = joined(self.reads), joined(self.writes)
        for at, size, val in self.writes:
            self.mem.write(at, size, val)
        return self.uc.reg_read(A.UC_ARM64_REG_PC) - self.base


def joined(done):
    """One access per register: the emulator reports a q register as two halves."""
    if len(done) not in (2, 4) or Cpu.wide != 16:
        return done
    out = []
    for a, b in zip(done[::2], done[1::2]):
        out.append((a[0], 16) + ((a[2] | b[2] << 64,) if len(a) == 3 else ()))
    return out


def observable(world, at):
    """Whether a write to `at` is an event: not to the frame, the thread or the pool,
    and not the payload of a number box, which is how a value is held, not what it is."""
    if STACK[0] <= at < STACK[1] or THREAD <= at < DISPATCH:
        return False
    if FRESH <= at < FRESH + 0x4000000:
        return (at & ~0x1FFF) + 1 not in world.box
    return True


def called(app, target):
    """What a direct call to `target` reaches: (kind, detail)."""
    if target in app.stubs:
        return stub_kind(app.stubs[target])[0], app.stubs[target]
    if target in app.allocates:
        return "allocate", target
    if target in app.type_tests:
        return "nothing", target
    for lo in (target, target - 24):          # past a monomorphic entry
        if lo in app.functions and app.entry.get(lo, lo) == target:
            return "call", lo
    for lo, name in app.stubs.items():        # one of the barrier's wrappers, by register
        if name.startswith("WriteBarrierWrappers") and lo <= target < lo + app.starts[lo]:
            return "nothing", name
    return "unmodelled", target


class Counter(dict):
    def next(self, key):
        n = self.get(key, 0)
        self[key] = n + 1
        return n


def indirect(app, world, body, i, src):
    """What `blr` calls, from where its register was loaded: `src` maps a register to the
    address its value came from. (kind, detail) as `called` gives."""
    reg = i.ops[0]
    at = src.get(reg)                           # the closure's, the table's, the pool's
    nxt = body.ins.get(i.pc + 4)
    if at is None:
        return "unmodelled", "a call through a computed register"
    if DISPATCH <= at < TEXT:
        return "dynamic", "dispatch table"
    if THREAD <= at < POOL:
        if nxt is not None and nxt.mn == "brk":
            return "throw", "runtime entry"
        return "unmodelled", "a runtime entry of the thread"
    five = src.get("x5")
    if five is not None and POOL <= five < DISPATCH and body.near(i.pc, "x5", 6):
        slot = world.app.pool.get(five - POOL, ("", None))
        if slot[0] in ("native", "empty", "imm"):
            return "unmodelled", "a native call"
        return "dynamic", "switchable call"
    if CONST <= at < FRESH:                     # the entry of a Code object of the pool
        ref = world.objs.get(at - 7)
        name = app.code_refs.get(ref)
        if name:
            return stub_kind(name)[0], name
        if reg != "x9":
            return "unmodelled", "a Code object of the pool"
    if reg == "x9":                             # the type test of the Type in x8
        return "nothing", "type test"
    if reg in ("x10", "x16", "x17"):
        return "unmodelled", "a C function"
    return "dynamic", "closure"


def near(self, pc, reg, n):
    """Whether one of the `n` instructions before `pc` writes `reg`."""
    return any(reg in self.ins[p].defs for p in range(pc - 4 * n, pc, 4)
               if p in self.ins)


Body.near = near


class Trace:
    """One body in one World on the CPU: `events`, or why there are none."""

    def __init__(self, body, world):
        self.b, self.w, self.app = body, world, body.app
        self.mem = Memory(world)
        self.typed = set()                 # the addresses it called a type test through
        self.cpu = Cpu(body, world.regs, world.fregs, self.mem)
        self.events, self.count = [], Counter()
        self.via = {}                      # register -> the address it was loaded from
        self.kinds = {}                    # address read -> kind of the access
        self.elems, self.held = {}, {}     # base -> {(displacement, bytes)} of elements
        self.path = []
        # where a register's (or a memory word's) value was drawn, and whether it is a
        # small integer the code has just tagged
        self.org = {f"x{i}": ("reg", i) for i in range(31)}
        self.org.update({f"d{i}": ("freg", i) for i in range(32)})
        self.src, self.smi = {}, {}
        self.morg, self.msmi, self.msrc = {}, {}, {}
        self.was = {}
        self.dfresh = False                # d0 written and not read since
        self.last, self.isfp = None, {}    # a call's key: whether its double was read
        self.recent, self.xset = None, True  # the last call's key, x0 written since

    # --- drawing a value again
    def redraw(self, org, what):
        import random
        w = self.w
        if org is None:
            return
        rng = random.Random(f"{w.seed}:again:{org}:{what}")
        v = w.kind(what, rng)
        if org[0] == "reg":
            if org[1] == 0 or org[1] > 7 or org[1] == 4:
                return
            w.regs[org[1]] = v
        elif org[0] == "mem":
            at, size = org[1:]
            if not drawn(at):
                return
            w.patch[at] = (v & (1 << 8 * size) - 1).to_bytes(size, "little")
            w.pages.clear()
        elif org[0] == "result":
            w.given[org[1:]] = v
        else:
            return
        raise Redraw

    def check(self, i):
        """Draw again what this instruction shows to be of another kind."""
        c = self.cpu
        if i.mn in ("tbz", "tbnz") and i.ops[1] == 4:
            v = c.x(int(i.ops[0][1:]))
            if v & 0xFFFFFFFF not in (TRUE & 0xFFFFFFFF, FALSE & 0xFFFFFFFF):
                self.redraw(self.org.get(i.ops[0]), "bool")
        if i.mn == "sbfiz" and i.ops[2:] == [1, 0x1F]:
            v = c.x(int(i.ops[1][1:]))         # an integer it makes a Smi of
            if v >= 1 << 30:
                self.redraw(self.org.get(i.ops[1]), "small")
        if i.mem and i.mem[0] not in ("x15", "x29", "x26", "x27", "x28", "x21", "x22"):
            base, ix, disp = i.mem
            v = c.x(int(base[1:]))
            if not disp & 1 and (v & 1 and not ix or not 1 << 32 <= v < TEXT):
                self.redraw(self.org.get(base), "address")
            if disp & 1 and base in self.held:   # an element: what it is an element of
                b, _s, o = self.held[base]
                if not b & 1 or b in (NULL, TRUE, FALSE) or b >> 32 != HEAP:
                    self.redraw(o, "pointer")
            if disp & 1 and disp != -1 and (not v & 1 or v in (NULL, TRUE, FALSE)
                                            or v >> 32 != HEAP):
                self.redraw(self.org.get(base), "pointer")
            if i.mn in ("ldr", "ldur") and drawn(v + disp) and not i.mem[1] \
                    and disp & 1 and disp != -1:
                size, k = access(i)
                at = v + disp & M64
                if size == 8 and at not in self.w.patch and at not in self.morg \
                        and not STATIC_LO <= at < CONST:
                    self.redraw(("mem", at, 8), "double" if k == "d" else "number")

    # --- following a value
    def follow(self, i):
        """After a step: the origins of what it wrote."""
        mn, org, smi, src = i.mn, self.org, self.smi, self.src
        self.elements(i)
        if i.mem and mn.startswith("ld"):
            regs = i.ops[:2] if mn.startswith("ldp") else i.ops[:1]
            size, k = access(i)
            for r, (at, _n) in zip(regs, self._reads(i, len(regs), size)):
                self.kinds.setdefault(at, k)
                org[r] = self.morg.get(at, ("mem", at, size))
                smi[r] = self.msmi.get(at, False)
                src[r], self.via[r] = self.msrc.get(at) or at, at
            for r in i.defs - set(regs):
                org[r] = src[r] = None
            return
        if i.mem and mn.startswith("st"):
            regs = i.ops[:2] if mn.startswith("stp") else i.ops[:1]
            size, k = access(i)
            for r, (at, _n, _v) in zip(regs, self._writes(len(regs), size)):
                self.kinds.setdefault(at, k)
                self.morg[at] = org.get(r)
                self.msmi[at] = smi.get(r, False)
                self.msrc[at] = src.get(r)
            return
        if mn == "mov" and isinstance(i.ops[1], str):
            d, s = i.ops
            org[d], smi[d], src[d] = org.get(s), smi.get(s, False), src.get(s)
            self.via[d] = self.via.get(s)
            return
        if mn == "add" and "x28, lsl #32" in i.op:
            d, s = i.ops[:2]
            for a in (src.get(s), self.via.get(s)):
                if self.kinds.get(a) == "w":   # a compressed reference, unpacked here
                    self.kinds[a] = "c"
            org[d], smi[d], src[d] = org.get(s), smi.get(s, False), src.get(s)
            return
        if mn == "sbfx" and i.ops[2:] == [1, 0x1F]:      # a Smi out of its slot, untagged
            for a in (src.get(i.ops[1]), self.via.get(i.ops[1])):
                if self.kinds.get(a) == "w":
                    self.kinds[a] = "c"
        for d in i.defs:
            org[d] = src[d] = self.via[d] = None
            smi[d] = (mn in ("sbfiz", "ubfiz") and i.ops[2] == 1) \
                or (mn == "lsl" and i.ops[2] == 1) \
                or (mn in ("mov", "movz", "movn") and isinstance(i.ops[1], int)) \
                or (mn == "movk" and smi.get(d, False)) \
                or (mn == "csel" and all(smi.get(r) for r in i.ops[1:3]))

    def elements(self, i):
        """Note an access through a base and a scaled index: `add x, base, i, lsl #s`
        with a displacement off x, or the index in the access itself."""
        if i.mem and i.mem[1]:
            if i.mem[0] in self.was:
                self.elems.setdefault(self.was[i.mem[0]], set()).add((0, access(i)[0]))
        elif i.mem and i.mem[0] in self.held:
            base, more, _o = self.held[i.mem[0]]
            self.elems.setdefault(base, set()).add((more + i.mem[2], access(i)[0]))
        got = None
        m = re.match(r"(x\d+), (x\d+), [xw]\d+(?:, (?:lsl|sxtw|uxtw|sxtx)(?: #(\d+))?)?$",
                     i.op) if i.mn == "add" else None
        if m and m[2] in self.was and "x28" not in i.op:
            got = self.was[m[2]], 0, self.org.get(m[2])
        elif i.mn == "add" and i.ops[1] in self.held and isinstance(i.ops[2], int):
            base, more, o = self.held[i.ops[1]]     # `add x25, x25, #0xf`, then a store
            got = base, more + i.ops[2], o
        for d in i.defs:
            self.held.pop(d, None)
        if got:
            self.held[i.ops[0]] = got

    def _reads(self, i, n, size):
        got = self.cpu.reads
        if len(got) == n:
            return got
        return [(got[0][0] + size * k, size) for k in range(n)] if got else []

    def _writes(self, n, size):
        got = self.cpu.writes
        if len(got) == n:
            return got
        return [(got[0][0] + size * k, size, 0) for k in range(n)] if got else []

    # --- the run
    def value(self, raw, size=8, fp=False, smi=False):
        """A value the body let out, with what it may be read as (see same())."""
        box = None
        if not fp and size >= 4:
            at = H | (raw & 0xFFFFFFFF)
            k = self.w.box.get(at)
            if k:
                box = (k, self.mem.read(at + 7, 8))
            else:
                o = self.app.objects.get(self.w.objs.get(at), ("", 0))
                if o[0] in ("int", "double"):
                    box = (o[0], o[1] & M64)
        return dict(raw=raw, size=size, fp=fp, smi=smi, box=box)

    def run(self):
        pc, steps, b, c = self.b.entry, 0, self.b, self.cpu
        while True:
            steps += 1
            if steps > STEPS:
                raise Unmodelled("more than %d steps" % STEPS)
            i = b.ins.get(pc)
            if i is None:
                raise Unmodelled("the path left the body")
            self.path.append(pc)
            mn = i.mn
            if mn == "bl":
                pc = self.call(i, *b.callees[i.target])
            elif mn in ("blr", "br"):
                if mn == "br":
                    raise Unmodelled("a jump through a register")
                pc = self.call(i, *indirect(self.app, self.w, b, i, self.src))
            elif mn == "b" and i.target not in b.ins:
                kind = called(self.app, i.target)[0]
                if kind != "return":
                    raise Unmodelled("a tail call to a stub")
                pc = None
                self.ret()
            elif mn == "ret":
                self.ret()
                pc = None
            elif mn in ("brk", "svc", "udf"):
                raise Unmodelled("a trap")
            elif re.search(r"\bsp\b", i.op):
                raise Unmodelled("a C function")
            else:
                self.check(i)
                self.was = {r: c.x(int(r[1:])) for r in i.uses if r[0] == "x"}
                nxt = c.step(pc)
                if self.last:                  # which result register it reads first
                    hit = self.live & i.uses
                    if hit:
                        self.isfp[self.last], self.last = "d0" in hit, None
                    self.live = self.live - i.defs
                if "d0" in i.uses:
                    self.dfresh = False
                self.xset = self.xset or "x0" in i.defs
                if "d0" in i.defs:
                    self.dfresh = True
                size, k = access(i) if i.mem else (0, "")
                regs = i.ops[:2] if mn.startswith("stp") else i.ops[:1]
                self.follow(i)
                if i.mem and mn.startswith("st"):
                    for at, sz, val in self.cpu.writes:
                        if observable(self.w, at):
                            r = regs[min(len(regs) - 1, (at - self.cpu.writes[0][0])
                                         // max(1, size))]
                            self.events.append(
                                ("store", pc, at, sz,
                                 self.value(val, sz, k in "ds",
                                            self.smi.get(r, False))))
                pc = nxt
            if pc is None:
                return self.events

    def ret(self):
        if self.last and self.live == {"d0"}:
            self.isfp[self.last] = True
        alts = [self.value(self.cpu.x(0), smi=self.smi.get("x0", False))]
        if self.dfresh or self.recent in self.isfp and self.isfp[self.recent] \
                and not self.xset:           # a call's double, handed on after a look
            alts.append(self.value(self.cpu.uc.reg_read(DREG[0]), fp=True))
        second = self.value(self.cpu.x(1), smi=self.smi.get("x1", False))
        self.events.append(("ret", -1, alts, second))      # x1: of a record in two

    def put(self, r, v, org=None):
        self.cpu.uc.reg_write((XREG if r[0] == "x" else DREG)[int(r[1:])], v & M64)
        self.org[r], self.src[r], self.smi[r] = org, None, False

    def lose(self, n):
        for r in LOST:
            self.put(f"x{r}", 0xDEAD000000000001 | (n & 0xFFFF) << 16 | r << 8)
        for r in range(32):
            self.put(f"d{r}", 0x7FF8DEAD00000000 | r)

    def call(self, i, kind, what):
        """Answer one call as RULES.md's table says; the pc the body goes on at."""
        c, w = self.cpu, self.w
        if what == "type test":
            self.typed.add(c.x(int(i.ops[0][1:])))
        end = self.b.noreturn(i.pc)
        if kind == "unmodelled":
            raise Unmodelled(what if isinstance(what, str) else
                             "a stub the loader has no name for")
        if kind == "return":
            raise Unmodelled("a call to a return stub")
        self.last = None
        if kind in ("call", "dynamic"):
            key = ("f", what) if kind == "call" else ("dynamic",)
            n = self.count.next(key)
            self.events.append(("call", i.pc, what if kind == "call" else None,
                                dict(raw=c.x(1), size=8, fp=False, box=None,
                                     smi=self.smi.get("x1", False))))
            self.lose(len(self.events))
            for part in ("x0", "x1", "d0", "d1"):
                self.put(part, w.result(key, n, part), ("result", key, n, part))
            self.dfresh = False
            self.last, self.live = (key, n), {"x0", "d0"}
            self.recent, self.xset = (key, n), False
            if end:                            # it does not come back
                return None
        if kind == "throw":
            self.events.append(("throw", i.pc))
            return None
        if kind == "allocate":
            box = stub_kind(what)[1] if isinstance(what, str) else None
            key = alloc_key(what) if isinstance(what, str) else ("new", what)
            at = w.allocate(key, self.count.next(key), box)
            if isinstance(what, str) and what.startswith("AllocateArray"):
                w.patch[at + 0xB] = (c.x(2) & 0xFFFFFFFF).to_bytes(4, "little")
                w.pages.pop(at & ~(PAGE - 1), None)
            self.put("x0", at)
        elif kind == "is":
            r = stub_kind(what)[1]
            self.put(r, w.result(("is",), self.count.next(("is",))))
        elif kind == "keeps":
            key = stub_kind(what)[1]
            self.put("x0", w.result(key, self.count.next(key)))
        elif kind == "value":
            key = stub_kind(what)[1]
            n = self.count.next(key)
            self.lose(n)
            self.put("x0", w.result(key, n), ("result", key, n, "x0"))
        return i.pc + 4


STATIC_LO = H | 0x02000000


def drawn(at):
    """Whether the word at `at` was drawn, and not stated by the snapshot."""
    return not (POOL <= at < TEXT or THREAD <= at < POOL or CONST <= at < FRESH
                or at >= TEXT and at < END)


def runs(app, body, package, n=NENV):
    """[(World, Trace)] for the first `n` entry states the CPU completes, and the reasons
    the others did not, in order."""
    out, why = [], []
    if body.entry != body.pc:
        return [], ["two entries: a call's miss handler comes before the body"]
    for k in range(TRIES):
        w = World(app, f"{SEED}:{package}:{body.pc:x}:{k}", sorted(body.hints))
        for _ in range(REDRAWS):
            t = Trace(body, w)
            w.fresh, w.box = {}, {}
            try:
                t.run()
            except Redraw:
                continue
            except Unmodelled as e:
                why.append(str(e))
                break
            out.append((w, t))
            break
        else:
            why.append("a value of no kind the code accepts")
        if len(out) == n:
            break
    return out, why
