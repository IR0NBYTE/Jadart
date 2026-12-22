"""flutterdec with its Blutter backend (#599): the text is the one adapters/flutterdec.py
reads, but a function has the name Blutter gives it, so the callee is `clone`. Every `bl`
of a planted program goes to that one function, so no other `clone` can be meant."""
from adapters.flutterdec import Flutterdec


class FlutterdecBlutter(Flutterdec):
    name = "flutterdec_blutter"
    callee = {"clone"}


DIALECT = FlutterdecBlutter()
