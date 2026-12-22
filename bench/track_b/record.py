"""Keep what the CPU did, for a test on a machine without unicorn.

record.py APPS ROWS OUT.json.gz runs the functions of ROWS and writes, for each of their
entry states, what was drawn anew and what a text's interpreter asks of the CPU's run.
`load` gives them back as `machine.runs` returns them. Everything else of a state comes
from its seed and the snapshot again."""
import ast
import gzip
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

WORLD = ("patch", "given", "regs", "fregs", "fresh", "box", "where", "objs", "_top")
TRACE = ("events", "elems", "isfp", "kinds", "spots", "typed")


def dump(runs):
    """[(World, Trace)] as text: Python literals, for a key here is often a tuple."""
    return [[w.seed, {k: repr(w.__dict__[k]) for k in WORLD if k in w.__dict__},
             {k: repr(plain(getattr(t, k))) for k in TRACE}] for w, t in runs]


def plain(v):
    return dict(v) if isinstance(v, dict) else set(v) if isinstance(v, set) else list(v)


def load(app, body, kept):
    import machine
    import world
    out = []
    for seed, w, t in kept:
        state = world.World(app, seed, sorted(body.hints))
        trace = object.__new__(machine.Trace)
        for to, values in (state, w), (trace, t):
            for k, v in values.items():
                setattr(to, k, set() if v == "set()" else ast.literal_eval(v))
        trace.b, trace.w, trace.app = body, state, app
        out.append((state, trace))
    return out


def main(apps, rows, out):
    import machine
    import real
    kept = {}
    for app, mine in real.load(json.load(open(rows)), apps):
        for r in mine:
            kept[r["id"]] = dump(machine.runs(app, machine.Body(app, r["pc"]),
                                              r["app"])[0])
    with open(out, "wb") as f, gzip.GzipFile("", "wb", 9, f, 0) as z:
        z.write(json.dumps(kept, indent=0).encode())


if __name__ == "__main__":
    main(*sys.argv[1:])
