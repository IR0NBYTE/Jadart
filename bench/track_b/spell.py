"""How a real body is spelled: track A's adapters (bench/adapters), and what real code
adds to them. A dialect here is made for one body and one text of it.

What is read off a text was settled on the fixture's own functions, none of them in the
draw, before Jadart was run on an app; later changes are listed in RULES.md."""
import math
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
from adapters import extract  # noqa: E402
from adapters.jadart import Jadart  # noqa: E402
from machine import called  # noqa: E402
from text import f32, plain, raw_of, unbits  # noqa: E402
from world import POOL  # noqa: E402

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


class Real:
    """What the two spellings share. `registers`: the text names machine registers, so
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

    def offsets(self, run, f):
        """The displacements a field printed by name may be at."""
        got = self.app.fields.get(f)
        if not got:
            got = self.app.bare.get(plain(f), ())
        return set(got)

    def helper(self, run, name, args):
        return NotImplemented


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
            if not s and note.startswith("catch entry of try "):
                s = "goto end_of_body;"      # only a throw enters a handler
            s = re.sub(r"\.\$(\d+)", r".__r\1", s)
            if s and not s.endswith((";", "{", "}", ":")):
                s += "\0" + note             # a machine line: the note says what it reads
            out.append(s)
        return out + ["end_of_body:"]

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
        if name in ("isNaN", "isInfinite", "isFinite", "float32") and len(args) == 1:
            v = run.ev_(args[0])
            v = unbits(raw_of(v)) if isinstance(v, int) else v
            if not isinstance(v, float):
                return None
            if name == "float32":            # to single precision and back
                return unbits(f32(v), 4)
            return {"isNaN": math.isnan, "isInfinite": math.isinf,
                    "isFinite": math.isfinite}[name](v)
        m = re.fullmatch(r"(sub|runtime)_0x([0-9a-f]+)", name)
        if m and m.group(1) == "runtime":    # an entry of the thread that throws
            return run.invoke("throw", name, args)
        if m:
            return run.invoke(*called(self.app, int(m.group(2), 16) - self.app.va), args)
        return NotImplemented


class DisasmB(Real, Jadart):
    """The baseline: no text at all, the body's own instructions."""
    registers = asm = True

    def reg_of(self, n):
        return None


DIALECTS = dict(jadart=JadartB, disasm=DisasmB)
BODIES = dict(jadart=extract.jadart)
