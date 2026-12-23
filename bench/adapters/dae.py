"""dae 0.1.17 spelling, as the calibration plants
showed it (plant.py calib, calibrate.py)."""
import re
from adapters.lines import at_once
from ir import Dialect, strip_comments


class Dae(Dialect):
    name = "dae"
    callee = {"Matrix4_clone"}
    call_sets_x0 = True                         # `Matrix4_clone();` leaves its result in x0
    ALIAS = {"CODE_REG": "x24", "NULL": "x22", "PP": "x27", "SP": "x15", "FP": "x29", "LR": "x30", "THR": "x26",
             "HEAP": "x28"}

    def body_lines(self, text):
        out = []
        for ln in at_once(text.rstrip().split("\n")[1:-1]):
            m = re.search(r"// (0x[0-9a-f]+)\s*$", ln)
            if m:                                 # dae tags each line with its address; gotoLabel jumps to one
                out.append(f"L_{m.group(1)}:")
            s = strip_comments(ln)
            if re.fullmatch(r"dynamic \w+;", s):   # register declarations, not temporaries
                continue
            s = re.sub(r"\bmemSet\(", "__st(", s)
            s = re.sub(r"\bmem\(", "__ld(", s)
            g = re.fullmatch(r"gotoLabel\((0x[0-9a-f]+)\);", s)
            if g:
                s = f"goto L_{g.group(1)};"       # followed to the line tagged with that address
            elif s.startswith("gotoLabel("):
                s = "__abort;"
            out.append(s)
        return out


DIALECT = Dae()
