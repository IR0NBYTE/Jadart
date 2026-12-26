"""The spelling of Jadart's `export -t 3`: as the calibration plants showed it for v1.5.0
(plant.py calib, calibrate.py), and what it has gained since (RULES.md, change 7)."""
import re
from ir import Dialect, strip_comments


#: The class before the `#` of a callee. Every planted call goes to `clone` of `Matrix4`.
_OWNER = re.compile(r"(?<![\w$@#.])([^\W\d][\w$@&.]*)#(?=[^\W\d][\w$@]*\()")


class Jadart(Dialect):
    name = "jadart"
    callee = {"clone"}
    # x4 is the arguments descriptor and is never printed as an argument
    ALIAS = {"this": "x1", "a0": "x1", "a1": "x2", "a2": "x3", "a3": "x5", "a4": "x6", "a5": "x7",
             "SP": "x15", "FP": "x29", "LR": "x30", "THR": "x26", "PP": "x27", "HEAP": "x28",
             "NULL": "x22", "DISPATCH": "x21"}

    def body_lines(self, text):
        lines = text.rstrip().split("\n")[1:-1]          # header `NAME(...) {  // 0xVA` and the closing brace
        out = []
        for ln in lines:
            s = strip_comments(ln)
            s = re.sub(r"\.\$(\d+)", r".__r\1", s)
            # `Matrix4#clone(x)` is the direct call of an instance function with its
            # class in front (Jadart after 1.5.0). Of another class it is another
            # function, and keeps a name that is not the callee's.
            s = _OWNER.sub(lambda m: "" if m[1] == "Matrix4"
                           else re.sub(r"\W", "_", m[1]) + "__", s)
            out.append(s)
        return out

    def attr(self, f):
        m = re.fullmatch(r"field(\d*)_0x([0-9a-fA-F]+)", f)
        if m:
            return int(m.group(2), 16) - 1, (int(m.group(1)) if m.group(1) else None)
        m = re.fullmatch(r"__r(\d+)", f)
        if m:
            return ("ret", int(m.group(1)))
        return None


DIALECT = Jadart()
