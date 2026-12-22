"""How each tool spells a real body: track A's adapters (bench/adapters), and what real
code adds to them. A dialect here is made for one body and one text of it.

What is read off a text was settled on the fixture's own functions, none of them in the
draw, before any tool was run on an app; later changes are listed in RULES.md."""
import os
import re
import sys
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
from adapters import extract  # noqa: E402
from adapters.aotopsy import Aotopsy  # noqa: E402
from adapters.dae import Dae  # noqa: E402
from adapters.flutterdec import Flutterdec  # noqa: E402
from adapters.jadart import Jadart  # noqa: E402
from ir import Abort  # noqa: E402
from machine import Body, called  # noqa: E402
from text import extreme, plain, raw_of, unbits  # noqa: E402
from world import M64, POOL  # noqa: E402

STR = re.compile(r'"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'')


def uncomment(s):
    """(the line without its comments, the text of a trailing // one), strings kept."""
    out, i = [], 0
    while i < len(s):
        m = STR.match(s, i)
        if m:
            out.append(m.group())
            i = m.end()
        elif s.startswith("/*", i):
            j = s.find("*/", i + 2)
            i = len(s) if j < 0 else j + 2
        elif s.startswith("//", i):
            return "".join(out).strip(), s[i + 2:].strip()
        else:
            out.append(s[i])
            i += 1
    return "".join(out).strip(), ""


def shifted(s):
    """`X /* lsl #2 */` with the shift the comment says written out: `(X << 2)`."""
    while True:
        m = re.search(r"\s*/\* ?(lsl|sxtw|uxtw|sxtx|asr|lsr) ?#?(\d+)? ?\*/", s)
        if not m:
            return s
        j = m.start()
        i = back(s, j)
        x, n = s[i:j], int(m.group(2) or 0)
        if m.group(1) in ("sxtw", "uxtw"):
            x = f"__{m.group(1)}({x})"
        op = {"asr": ">>", "lsr": ">>>"}.get(m.group(1), "<<")
        s = f"{s[:i]}({x} {op} {n}){s[m.end():]}"


def back(s, j):
    """Where the operand that ends at `j` starts."""
    i, depth = j, 0
    while i > 0:
        c = s[i - 1]
        if c == ")":
            depth += 1
        elif c == "(":
            if not depth:
                break
            depth -= 1
        elif not depth and not (c.isalnum() or c in "_.$"):
            break
        i -= 1
    return i


def signed(s):
    """dae's `((X & mask) << n) /* signed */`, the sign extension it cannot spell."""
    while True:
        m = re.search(r"\s*/\* signed \*/", s)
        if not m:
            return s
        i = back(s, m.start())
        s = f"{s[:i]}__signed({s[i:m.start()]}){s[m.end():]}"


def vector(e):
    """A whole vector register is the double in it, and one XORed with itself is 0.0."""
    e = re.sub(r"\bv(\d+)_16b \^ v\1_16b\b|\(v(\d+)_16b\) \^ \(v\2_16b\)", "0.0", e)
    return re.sub(r"\bv(\d+)_16b\b", r"d\1", re.sub(r"\(0\.0\) \^ \(0\.0\)", "0.0", e))


def at_once(lines):
    """dae's text with a run of register writes put back in the order of the code. It
    folds a block's definitions into one another and prints what is left by the name of
    the register (docs/DECOMPILER.md, "Statement order does not follow address order");
    each line ends in its address. A register folded into a later line that way is the one
    from before a line between them that sets it anew: that value gets a name here."""
    out, run, last = [], [], ""

    def family(n):
        return f"[{'wx' if n[0] in 'wx' else 'ds'}]{n[1:]}" if n[1:].isdigit() else n

    def close():
        # The scratch register's constant, set twice, is printed once with the later
        # address. Where a line reads it that comes before that address but after it in
        # print, print order is right.
        at = [int(r[3], 16) for r in run]
        for k, (_s, n, e, _a) in enumerate(run):
            reads = [at[j] for j in range(k + 1, len(run))
                     if at[j] < at[k] and re.search(rf"\b{family(n)}\b", run[j][2])]
            if reads and n == "BARRIER" and re.fullmatch(r"-?\d\w*", e) and not any(
                        at[j] < min(reads) for j in range(len(run)) if run[j][1] == n):
                at[k] = min(reads) - 1
        run[:] = [run[k] for k in sorted(range(len(run)), key=lambda k: at[k])]
        save, body = {}, []                  # line of the run -> what is named before it
        for k, (s, n, e, a) in enumerate(run):
            for j in range(k):
                old = rf"\b{family(run[j][1])}\b"
                if re.search(old, e) and any(re.search(old, r[2]) and r[2] in e
                                             for r in run[:j + 1] if r[3] != a):
                    name = f"at_{j}"
                    save[j] = f"{s}var {name} = {run[j][1]}; // {run[j][3]}"
                    e = re.sub(old, name, e)
            body.append(f"{s}{n} = {e}; // {a}")
        for k, ln in enumerate(body):
            out.extend([save[k]] if k in save else [])
            out.append(ln)
        run.clear()

    for ln in lines:
        m = re.fullmatch(r"(\s*)([wxds]\d+|v\d+_16b|BARRIER|LR|SP|FP) = (.*?);"
                         r"(?: /\*.*\*/ )?\s*// (0x[0-9a-f]+)\s*", ln)
        if not m or run and last >= m.group(2):
            close()
        if m:
            last = m.group(2)
            run.append((m.group(1), vector(last), vector(m.group(3)), m.group(4)))
        else:
            out.append(ln)
    close()
    return out


def results(lines):
    """AOTopsy's text with the names it lost. It numbers the calls of a text t1, t2 and
    on; a call it folds into a store, `local_m8 = f();`, keeps its number in what comes
    after, `if (t1 == null)`, and is called t1 nowhere. It is here."""
    text = "\n".join(lines)
    lost = set(re.findall(r"\bt\d+\b", text)) - set(re.findall(r"\b(t\d+) = ", text))
    out, n = [], 0
    for ln in lines:
        m = re.fullmatch(r"(?:final )?(?:[\w<>, ?]+ )?(.+?) = ([^=].*\));", ln.strip())
        if not m or not re.search(r"[\w>]\(", m.group(2)) or m.group(2)[0] == "(":
            out.append(ln)
            continue
        k = re.fullmatch(r"t(\d+)", m.group(1))
        n = int(k.group(1)) if k else n + 1
        if not k and f"t{n}" in lost:
            out += [f"t{n} = {m.group(2)};", f"{m.group(1)} = t{n};"]
        else:
            out.append(ln)
    return out


class Real:
    """What the four spellings share. `registers`: the text names machine registers, so
    a call spoils them; elsewhere a name of a register is the value on entry."""
    registers = False
    asm = False
    untagged = False                # an offset off the frame or thread is printed plain

    def __init__(self, body, text):
        self.b, self.app = body, body.app
        self.start(text)

    def start(self, text):
        pass

    def name(self, run, n):
        return NotImplemented

    def set(self, run, n, val):
        return False

    def valued(self, n):
        return False

    def offsets(self, run, f):
        """The displacements a field printed by name may be at."""
        got = self.app.fields.get(f)
        if not got:
            got = self.app.bare.get(plain(f), ())
        return set(got)

    # Whether a stub's first argument is x0, which a stub that returns hands on.
    x0_shown = True
    # Whether `x.f` may stand for a getter called through the dispatch table.
    getters = True

    def target(self, body, name):
        """What a callee is where its name holds its address, else None."""
        return None

    def index(self, run, base, ix):
        return NotImplemented

    def index_at(self, run, base, ix):
        return NotImplemented

    def helper(self, run, name, args):
        return NotImplemented

    def method(self, run, base, name, args):
        return NotImplemented

    @staticmethod
    def low(run, v, signed=False):
        v = raw_of(run.ev_(v))
        if v is None:
            return None
        v &= 0xFFFFFFFF
        return v - (1 << 32) & M64 if signed and v >> 31 else v


class JadartB(Real, Jadart):
    untagged = True

    def start(self, text):
        head = text.split("\n", 1)[0]
        names = re.search(r"\((.*)\) (?:async )?\{", head)
        listed = [x.strip() for x in names.group(1).split(",") if x] if names else []
        slots = self.app.stacked.get(self.b.pc, {})
        self.slots = {n: o for o, n in slots.items()} \
            if listed == [n for o, n in sorted(slots.items(), reverse=True)
                          if n != "this"] and slots else {}
        if self.b.receiver is not None and not listed:
            self.slots.setdefault("this", self.b.receiver)

    def body_lines(self, text):
        out = []
        for ln in text.rstrip().split("\n")[1:-1]:
            s, note = uncomment(ln)
            s = re.sub(r"\.\$(\d+)", r".__r\1", s)
            if s and not s.endswith((";", "{", "}", ":")):
                s += "\0" + note             # a machine line: the note says what it reads
            out.append(s)
        return out

    def attr(self, f):
        return (-1, 8) if f == "tags" else super().attr(f)

    def name(self, run, n):
        if n in self.slots:
            return run.load(run.reg["x29"], self.slots[n], 8)
        m = re.fullmatch(r"pool_0x([0-9a-f]+)", n)
        return run.load(POOL, int(m.group(1), 16), 8) if m else NotImplemented

    def set(self, run, n, val):
        m = re.fullmatch(r"pool_0x([0-9a-f]+)", n)
        if m:
            run.store(POOL, int(m.group(1), 16), val, 8)
        return bool(m)

    def helper(self, run, name, args):
        if name == "isNaN" and len(args) == 1:
            v = run.ev_(args[0])
            v = unbits(raw_of(v)) if isinstance(v, int) else v
            return v != v if isinstance(v, float) else None
        m = re.fullmatch(r"(sub|runtime)_0x([0-9a-f]+)", name)
        if m and m.group(1) == "runtime":    # an entry of the thread that throws
            return run.invoke("throw", name, args)
        if m:
            return run.invoke(*called(self.app, int(m.group(2), 16) - self.app.va), args)
        return NotImplemented


class AotopsyB(Real, Aotopsy):
    ALIAS = dict(Aotopsy.ALIAS)
    ROLES = ("flag", "counter", "accumulator")
    x0_shown = False                         # its arguments begin at x1
    getters = False                          # it spells such a call dispatchCall(...)

    def body_lines(self, text):
        lines = text.rstrip().split("\n")[1:-1]
        out = []
        both = {n for t in self.b.callees if "|" in (n := self.app.names.get(t, ""))}
        # An argument by its place from the end, `add x1, x29, w0, sxtw #2`: the text
        # says SP for x29 there.
        counted = any(i.mn == "add" and re.match(r"x\d+, x29, w\d+, sxtw", i.op)
                      for i in self.b.ins.values())
        for ln in lines:
            st = ln.strip()
            if st.startswith(("// --- code omitted by the structured walk",
                              "// orphan block")):
                out.append("__abort;")
                continue
            s = uncomment(ln)[0]
            if counted:
                s = re.sub(r"\(SP(?= \+ \(argsDesc|\)\.f)", "(FP", s)
            # The first field of a new object, where the class has no name for it.
            s = re.sub(r"(?<=\))\.\.result = ", "..f7 = ", s)
            # SP for the word at SP: only `(SP)` and `(SP + n)` are the address.
            s = re.sub(r"(?<!\()\bSP\b|(?<=\()SP\b(?! [-+]|\)\.f)", "stack_sp", s)
            for n in both:                   # `E | m(` for the callee E|m
                s = s.replace(n.replace("|", " | ") + "(", n + "(")
            out.append("__abort;" if re.search(r"\b_block_\d+\(\)", s) else s)
        return results(out)

    def start(self, text):
        old = tuple(int(x) for x in self.app.dart.split(".")[:2])
        top, ft = (0x60, 0x88) if old < (3, 0) else (0x50, 0x68) if old < (3, 10) \
            else (0x60, 0x78)
        self.thread = {"top": top, "end": top + 8, "field_table_values": ft,
                       "shared_field_table_values": ft + 8}
        # The objects a thread holds, from AOTopsy's own table (vmtables/thrfields.go).
        null = 0x70 if old < (3, 5) else 0x78 if old < (3, 10) else 0x88
        self.thread.update(object_sentinel=null + 8,
                           empty_array=null + (0x20 if old >= (3, 11) else 0x18))
        # A name by its use stands for `argN` or `tN` (compare/ident_stats.go), and the
        # rename catches THR.top, too. Not yet set, it is the first argument that the
        # text does not name.
        self.thread.update(dict.fromkeys(self.ROLES, top))
        named = {int(n) for n in re.findall(r"\barg(\d)\b", text)}
        self.unnamed = f"arg{min(set(range(9)) - named)}"
        # It drops the library's key from a private name. Of the libraries that have a
        # `_x`, the one that has most of the text's private names is meant.
        private = set(re.findall(r"\._\w+", text))
        votes = Counter(k.split("@")[1] for k in self.app.fields
                        if "@" in k and "." + k.split("@")[0] in private).most_common(2)
        self.library = votes[0][0] if votes and (
            len(votes) < 2 or votes[0][1] > votes[1][1]) else None

    def attr(self, f):
        if f == "_tag":
            return -1, 8
        m = re.fullmatch(r"m(\d+)", f)
        return (-int(m.group(1)), None) if m else super().attr(f)

    def target(self, body, name):
        m = re.search(r"_([0-9a-f]+)$", name)
        if not m:
            return None
        pc = int(m.group(1), 16)             # an offset in the code, or an address
        for at in (pc, pc - self.app.va):
            if at in body.callees:
                return body.callees[at]
            if name.startswith("sub_") and any(i.target == at and at not in body.ins
                                               for i in body.ins.values()):
                return called(self.app, at)  # a jump out of the body
        return None

    def slot(self, run, n):
        """The frame offset of a local or outgoing slot, from its name."""
        m = re.fullmatch(r"local_(m?)(\d+)", n)
        if m:
            return run.reg["x29"], int(m.group(2)) * (-1 if m.group(1) else 1)
        m = re.fullmatch(r"stack_(?:sp|([pm])(\d+))", n)
        if m:
            return run.sp, int(m.group(2) or 0) * (-1 if m.group(1) == "m" else 1)
        return None

    def name(self, run, n):
        at = self.slot(run, n)
        if at:
            return run.load(*at, 8)
        if n in self.ROLES:
            return run.lookup(self.unnamed)
        if n == "sentinel":                  # a base object of every snapshot
            return run.constant(lambda r: run.app.objects[r] == ("base", 2)) or None
        if n.startswith("unresolved_") and "_Instance_" not in n:
            return None
        m = re.fullmatch(r"unresolved_Instance_(\d+)", n)
        if m:                                # a constant, of which the class id is told
            return run.constant(lambda r: run.app.objects[r][:2]
                                == ("instance", int(m.group(1)))) or None
        m = re.fullmatch(r"fparg(\d+)", n)
        return unbits(run.reg[f"d{m.group(1)}"]) if m else NotImplemented

    def set(self, run, n, val):
        at = self.slot(run, n)
        if at:
            run.store(*at, val, 8)
        return bool(at)

    def offsets(self, run, f):
        got = self.app.fields.get(f"{f}@{self.library}") or super().offsets(run, f)
        m = re.fullmatch(r"(\w+?)_([0-9a-f]{2,6})", f)
        if m and not got:
            # `height_2a270` is the field the accessor at that address touches: AOTopsy
            # takes the name from it where it touches one field only.
            pc = int(m.group(2), 16)
            if pc in self.app.starts:
                got = {d for d in Body(self.app, pc).offs if d >= 0}
                if len(got) > 1:
                    got -= {7}               # printed apart, as type_arguments_field
        return got

    def index(self, run, base, ix):
        if base == ("name", "pool") and ix[0] == "num":
            return run.load(POOL, 16 + 8 * ix[1], 8)
        return NotImplemented

    def helper(self, run, name, args):
        if name == "classId" and len(args) == 1:
            v = run.load(run.ev_(args[0]), -1, 8)
            return None if v is None else v >> 12 & 0xFFFFF
        if name == "bitField" and len(args) == 3:
            v, lo, n = (raw_of(run.ev_(a)) for a in args)
            return None if None in (v, lo, n) else v >> lo & (1 << n) - 1
        if name == "toDouble" and len(args) == 1:
            v = run.ev_(args[0])
            return v if isinstance(v, float) or v is None else run.number(v, "toDouble")
        if name == "dynamicCall" and args[:1] == [("name", "indirectTarget_x9")]:
            for a in args[1:]:
                run.ev_(a)
            return None                      # x9 is where a type test is called through
        if name == "dynamicCall" and args[:1] == [("name", "dispatchTarget")]:
            for a in args[1:]:               # x30 as loaded from a stub's Code: the stub
                run.ev_(a)                   # that fills in type arguments, no Dart call
            return run.invoke("keeps", "InstantiateTypeArguments", [])
        if name in ("dispatchCall", "dynamicCall") and args and args[-1][0] == "list":
            return run.invoke("dynamic", name, args[-1][1])
        return NotImplemented


class DaeB(Real, Dae):
    registers = True
    ALIAS = dict(Dae.ALIAS, BARRIER="x16")
    framed = False

    def body_lines(self, text):
        out = []
        seen = set()
        for ln in at_once(text.rstrip().split("\n")[1:-1]):
            m = re.search(r"// (0x[0-9a-f]+)\s*$", ln)
            if m and m.group(1) not in seen:
                seen.add(m.group(1))
                out.append(f"L_{m.group(1)}:")
            if re.match(r"\s*// frame: FP = SP", ln):
                out.append("__frame();")
            g = re.match(r"\s*// frame: (\w+), (\w+), mem\(SP(?:, (0x\w+|\d+))?\) ", ln)
            if g and g.group(1) != "FP":     # `stp x0, x3, [SP]`, a pair of arguments
                at = int(g.group(3) or "0", 0)
                out += [f"local_{at + 8 * k:x} = {r};" for k, r in
                        enumerate(g.groups()[:2]) if at + 8 * k < 0x10]
            ln = re.sub(r'"(?:[^"\\]|\\.)*" /\* pp\+(0x[0-9a-f]+) \*/', r"pool_\1", ln)
            ln = re.sub(r"^(\s*)[\w$]+\(\) /\* (0x[0-9a-f]+) \*/;", r"\1__at(\2);", ln)
            s = uncomment(signed(shifted(ln)))[0]
            if re.fullmatch(r"dynamic \w+;", s):
                continue
            s = re.sub(r"\bmemSet\(", "__st(", s)
            s = re.sub(r"\bmem\(", "__ld(", s)
            g = re.fullmatch(r"gotoLabel\((0x[0-9a-f]+)\);", s)
            out.append(f"goto L_{g.group(1)};" if g else
                       "__abort;" if s.startswith("gotoLabel(") else s)
        for k, s in enumerate(out):         # a jump to an instruction that prints nothing
            m = re.fullmatch(r"goto L_(0x[0-9a-f]+);", s)
            if m and m.group(1) not in seen:
                at = int(m.group(1), 16)
                if at - self.app.va in self.app.starts:
                    out[k] = "return;"      # a jump to the stub an async body ends in
                else:
                    ins = self.b.ins
                    while hex(at) not in seen and at - self.app.va in ins \
                            and not ins[at - self.app.va].target:
                        at += 4
                    if hex(at) in seen:
                        out[k] = f"goto L_{at:#x};"
        ends = any(i.mn == "b" and i.target not in self.b.ins
                   and called(self.app, i.target)[0] == "return"
                   for i in self.b.ins.values())
        return out + ["return;"] * ends     # an async body's jump to its stub, unprinted

    def name(self, run, n):
        m = re.fullmatch(r"w(\d+)", n)
        if m:
            v = raw_of(run.reg[f"x{m.group(1)}"])
            return None if v is None else v & 0xFFFFFFFF
        m = re.fullmatch(r"[ds](\d+)", n)
        if m:
            v = run.reg[f"d{m.group(1)}"]
            return None if v is None else unbits(v)
        m = re.fullmatch(r"local_(m?)([0-9a-f]+)", n)
        if m:                                # [FP, N], or [SP, N] before a frame
            base = run.reg["x29"] if self.framed or m.group(1) else run.sp
            return run.load(base, int(m.group(2), 16) * (-1 if m.group(1) else 1), 8)
        m = re.fullmatch(r"pool_0x([0-9a-f]+)", n)
        return run.load(POOL, int(m.group(1), 16), 8) if m else NotImplemented

    def set(self, run, n, val):
        m = re.fullmatch(r"w(\d+)", n)
        if m:
            v = raw_of(val)
            run.put(f"x{m.group(1)}", None if v is None else v & 0xFFFFFFFF)
            return True
        m = re.fullmatch(r"[ds](\d+)", n)
        if m:
            run.put(f"d{m.group(1)}", raw_of(val))
            return True
        m = re.fullmatch(r"local_m([0-9a-f]+)", n)
        if m:
            run.store(run.reg["x29"], -int(m.group(1), 16), val, 8)
            return True
        return False                         # local_N: [SP, N] or [FP, N], so a name

    def helper(self, run, name, args):
        if name == "__frame":
            self.framed = True
            return None
        if name == "__signed" and len(args) == 1:
            n, v = 0, args[0]
            if v[:2] == ("bin", "<<") and v[3][0] == "num":
                n, v = v[3][1], v[2]
            if v[:2] != ("bin", "&") or v[3][0] != "num":
                return None
            x, bits = raw_of(run.ev_(v[2])), v[3][1].bit_length()
            if x is None:
                return None
            x &= v[3][1]
            return (x - (1 << bits) if x >> bits - 1 else x) << n & M64
        if name in ("__ld", "__st"):
            base = run.ev_(args[0])
            more = args[1:] if name == "__ld" else args[1:-1]
            off = raw_of(run.ev_(more[0])) if more else 0
            off = None if off is None else off - (1 << 64) if off >> 63 else off
            if name == "__ld":
                return None if off is None else run.load(base, off)
            val = run.ev_(args[-1])
            width = None
            if args[-1][0] == "name":
                width = {"w": 4, "x": 8, "d": 8, "s": 4}.get(args[-1][1][0]) \
                    if re.fullmatch(r"[wxds]\d+", args[-1][1]) else None
            run.store(None if off is None else base, off or 0, val,
                      width if width == 8 or width is None else None)
            return None
        if name == "__at":
            return run.invoke(*called(self.app, args[0][1] - self.app.va), [])
        if name == "callIndirect":
            if args == [("name", "x9")]:
                return None                  # a type test, as for AOTopsy
            return run.invoke(*run.pointed(run.ev_(args[0])), [])
        m = re.fullmatch(r"sub_0x([0-9a-f]+)|\w+_0x([0-9a-f]{5,})", name)
        if m:
            return run.invoke(*called(self.app, int(m.group(1) or m.group(2), 16)
                                      - self.app.va), [])
        if name == "abort":
            raise Abort("a trap")
        if name in ("sxtw", "__sxtw", "__uxtw"):
            return self.low(run, args[0], name != "__uxtw")
        if name == "memRead2":
            b, off = run.ev_(args[0]), args[1][1]
            for k, r in enumerate(args[2:4]):
                run.assign(r, "", run.load(b, off + 8 * k, 8))
            return None
        if name in ("toFloat", "toDouble"):
            v = run.ev_(args[0])
            return v if isinstance(v, float) or v is None else run.number(v, "toDouble")
        if name == "toInt":
            v = run.ev_(args[0])
            return run.number(v, "toInt") if isinstance(v, float) else None
        if name in ("max", "min") and len(args) == 2:
            a, b = (run.ev_(x) for x in args)
            return extreme(name, a, b) if isinstance(a, float) else None
        if name in ("condFlag", "addr", "mulHigh", "subBorrow", "clz"):
            return None
        return NotImplemented


class FlutterdecB(Real, Flutterdec):
    def body_lines(self, text):
        out = []
        for ln in text.rstrip().split("\n")[1:-1]:
            s, note = uncomment(shifted(ln))
            m = re.match(r"target: (.+?), indirect via: indirectTarget(\d+)$", note)
            if m:
                go = "__test" if m.group(2) == "9" else "__ind"
                s = re.sub(r"\bindirectTarget\d+\(", f"{go}({m.group(1)}, ", s, count=1)
            # The stack check: SP against the thread's limit, printed as the slot at SP.
            s = re.sub(r"\b(?:sp(?:\[-?0x[0-9a-f]+\]|\[-?\d+\])?|stackSlot\w+)"
                       r" (<=|==) thread\.f(?:72|56)\b", "false", s)
            out.append(s)
        return out

    def reg_of(self, n):
        n2 = {"thread": "x26", "pool": "x27", "sp": "x29"}.get(n)
        return n2 or super().reg_of(n)

    def attr(self, f):
        return (-1, 8) if f == "_tag" else super().attr(f)

    def name(self, run, n):
        m = re.fullmatch(r"stackSlot(Neg)?0x([0-9a-f]+)", n)
        if m:
            off = int(m.group(2), 16) * (-1 if m.group(1) else 1)
            return run.load(run.reg["x29"], off, 8)
        return None if n == "flags" else NotImplemented

    def set(self, run, n, val):
        m = re.fullmatch(r"stackSlot(Neg)?0x([0-9a-f]+)", n)
        if m:
            off = int(m.group(2), 16) * (-1 if m.group(1) else 1)
            run.store(run.reg["x29"], off, val, 8)
        return bool(m)

    def index(self, run, base, ix):
        at = self.index_at(run, base, ix)
        return at if at is NotImplemented else run.load(at, 0, 8)

    def index_at(self, run, base, ix):
        if base[0] != "name" or base[1] not in ("poolOff", "sp"):
            return NotImplemented
        v = raw_of(run.ev_(ix))
        return None if v is None else \
            (POOL if base[1] == "poolOff" else run.reg["x29"]) + v & M64

    def helper(self, run, name, args):
        if name == "classId" and len(args) == 1:
            v = run.load(run.ev_(args[0]), -1, 8)
            return None if v is None else v >> 12 & 0xFFFFF
        if name == "bitField" and len(args) == 3:
            v, lo, n = (raw_of(run.ev_(a)) for a in args)
            return None if None in (v, lo, n) else v >> lo & (1 << n) - 1
        if name in ("__sxtw", "__uxtw"):
            return self.low(run, args[0], name == "__sxtw")
        if name == "__test":
            return None
        if name == "__ind":
            return run.invoke(*run.pointed(run.ev_(args[0])), args[1:])
        m = re.fullmatch(r"(?:sub_|fn_0x|tailCall_0x)([0-9a-f]+)", name)
        if m:
            got = run.invoke(*called(self.app, int(m.group(1), 16) - self.app.va), args)
            return got
        return NotImplemented


class DisasmB(Real, Jadart):
    """The baseline: no text at all, the body's own instructions."""
    registers = asm = True

    def reg_of(self, n):
        return None


def short_lines(path, most=1 << 20):
    """The lines of a file, each cut at a megabyte: dae writes 4.6 GB for one library of
    two apps (package:characters, breaks.dart), in single lines of nested expressions. No
    drawn function of those apps is in it, and no body scored has a line cut."""
    out = []
    with open(path, errors="replace") as f:
        while True:
            ln = f.readline(most)
            if not ln:
                return out
            rest = ln
            while len(rest) == most and not rest.endswith("\n"):
                rest = f.readline(most)
            out.append(ln.rstrip("\n"))


def dae_bodies(outdir, rows, va):
    """dae's bodies by the first address of the raw listing it prints right before each,
    else by the lowest address a line of the body is tagged with, which is a later one
    where the first instruction was folded away. (Track A pairs bodies with listings by
    name, and names that differ between the two, `dyn:+` and the like, lose theirs.)"""
    want = {p["pc"] + va: p["id"] for p in rows}
    got = {}
    for f in extract._files(outdir, ".dart"):
        lines = short_lines(f)
        for i, ln in enumerate(lines):
            if not re.match(r"^dynamic .*\) \{$", ln):
                continue
            j = i
            while j < len(lines) and lines[j] != "}":
                j += 1
            block = "\n".join(lines[i:j + 1])
            tags = [int(x, 16) for x in re.findall(r"// (0x[0-9a-f]+)\s*$", block, re.M)]
            k = i - 1
            while k > 0 and lines[k].startswith("//"):
                m = re.match(r"//  (0x[0-9a-f]+): ", lines[k])
                tags += [int(m.group(1), 16)] if m else []
                k -= 1
            if tags and min(tags) in want:
                got.setdefault(want[min(tags)], block)
    return got


DIALECTS = dict(jadart=JadartB, aotopsy=AotopsyB, dae=DaeB, flutterdec=FlutterdecB,
                disasm=DisasmB)
BODIES = dict(jadart=extract.jadart, aotopsy=extract.aotopsy, dae=dae_bodies,
              flutterdec=extract.flutterdec)
