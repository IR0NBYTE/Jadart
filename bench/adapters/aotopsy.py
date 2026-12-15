"""AOTopsy 1.6.0 `export-dart` spelling, as the calibration plants
showed it (plant.py calib, calibrate.py)."""
import re
from ir import Dialect, strip_comments


class Aotopsy(Dialect):
    name = "aotopsy"
    callee = {"Matrix4.clone_588"}
    ALIAS = {"arg0": "x1", "arg1": "x2", "arg2": "x3", "argsDesc": "x4", "arg3": "x5", "arg4": "x6",
             "arg5": "x7", "null": "x22", "CODE": "x24", "PP": "x27", "HEAP_BITS": "x28",
             "THR": "x26", "SP": "x15", "FP": "x29", "LR": "x30"}

    def body_lines(self, text):
        lines = text.rstrip().split("\n")[1:-1]          # `dynamic NAME_<pc>() {` and the closing brace
        out = []
        for ln in lines:
            st = ln.strip()
            # Code AOTopsy says it left out of its structured walk is unknown.
            # Reaching the marker or an orphan block stops the run there.
            if st.startswith("// --- code omitted by the structured walk") or st.startswith("// orphan block"):
                out.append("__abort;")
                continue
            # `_block_N()` calls a block AOTopsy outlined after the function's closing brace; its
            # body jumps to labels of this function, so a literal run cannot follow it: unknown.
            if re.search(r"\b_block_\d+\(\)", re.sub(r"//.*", "", ln)):
                out.append("__abort;")
                continue
            out.append(strip_comments(ln))
        return out

    def attr(self, f):
        m = re.fullmatch(r"f(\d+)", f)
        if m:
            return int(m.group(1)), None
        if f == "type_arguments_field":
            return 7, None
        return None                             # a field named from metadata: no offset to check


DIALECT = Aotopsy()
