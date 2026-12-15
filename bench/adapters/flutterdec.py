"""flutterdec 0.1.0-alpha.4 (internal adapter) spelling, as the calibration plants
showed it (plant.py calib, calibrate.py)."""
import re
from ir import Dialect, strip_comments


class Flutterdec(Dialect):
    name = "flutterdec"
    callee = {"sub_137008"}
    ALIAS = {"receiver": "x0", "null": "x22"}

    def reg_of(self, n):
        m = re.fullmatch(r"(?:param|obj|reg|value)(\d+)", n)
        if m:
            return f"x{m.group(1)}"
        return super().reg_of(n)

    def body_lines(self, text):
        return [strip_comments(ln) for ln in text.rstrip().split("\n")[1:-1]]

    def attr(self, f):
        m = re.fullmatch(r"f(\d+)", f)
        return (int(m.group(1)), None) if m else None


DIALECT = Flutterdec()
