"""Draw events of track B at random and print what a person needs to check each by hand.

sheet.py APPS OUTS N SEED [--tools a,b] [--level M|S] [--labels wrong,phantom] [--rows F]

An event of the draw is one site of one tool, whatever its label, or one phantom
statement. The sheet gives the label, the body's disassembly with its callees' names, the
tool's text, and in the first entry state that gave the label what the CPU did and what
the text did there. Whether the label is right is for the reader to say."""
import argparse
import json
import os
import random

import real

LABELS = real.KINDS + ("phantom",)


def value(v):
    if isinstance(v, dict):
        return f"{v['raw']:#x} ({v['size']} bytes" + ", a double" * v["fp"] \
            + ", a Smi" * v["smi"] + (f", box {v['box']}" if v["box"] else "") + ")"
    return hex(v) if isinstance(v, int) and not isinstance(v, bool) else repr(v)


def told(e, app):
    """One event of the CPU or of a text, in words."""
    def callee(t):
        return "no callee told" if t is None else f"{t + app.va:#x} {app.names.get(t)}"
    if e is None:
        return "nothing"
    if e[0] == "store" and isinstance(e[-1], dict):
        return f"store at {e[2]:#x} of {value(e[4])}, pc {e[1] + app.va:#x}"
    if e[0] == "store":
        return f"store at {value(e[1])} of {value(e[3])}, line {e[4]}"
    if e[0] == "call" and isinstance(e[3], dict):
        return f"call of {callee(e[2])}, pc {e[1] + app.va:#x}"
    if e[0] == "call":
        return f"call of {callee(e[1])}, line {e[3]}"
    if e[0] == "ret" and isinstance(e[2], list):
        return "return " + " or ".join(map(value, e[2]))
    if e[0] == "ret":
        return "return " + value(e[1])
    return e[0]


def instances(app, runs, got):
    """Each (site, label) or (line, "phantom") of one text, with the first (run, CPU
    event, text's event) that gave it."""
    out = {}
    for k, (world, tr) in enumerate(runs):
        evs, stop = got[k] if got is not None else ([], None)
        pairs, extra = real.align(world, tr.events, evs)
        for e, o in zip(tr.events, pairs):
            lab = o[0] if o else "unknown" if stop else "missing"
            out.setdefault(((e[0], e[1]), lab), (k, e, evs[o[1]] if o else None))
        for u in extra:
            out.setdefault((("line", evs[u][-1]), "phantom"), (k, None, evs[u]))
    return out


def draw(per, kept, n, seed, labels=LABELS):
    """`n` of all the labelled events: [(tool, id, site, label, its first instance)]."""
    every = []
    for tool, i in sorted(kept):
        _r, app, _b, runs, _t, got, _d = kept[tool, i]
        final = per[tool][i]["labels"]
        for (site, lab), at in sorted(instances(app, runs, got).items(),
                                      key=lambda x: (str(x[0]))):
            if lab in labels and (lab == "phantom"
                                  or final[f"{site[0]}/{site[1]}"] == lab):
                every.append((tool, i, site, lab, at))
    random.Random(seed).shuffle(every)
    return every[:n], len(every)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("apps")
    ap.add_argument("outs")
    ap.add_argument("n", type=int)
    ap.add_argument("seed", type=int)
    ap.add_argument("--rows", default=os.path.join(real.HERE, "drawn.json"))
    ap.add_argument("--tools", default="jadart,aotopsy,dae,flutterdec")
    ap.add_argument("--level", default="M", choices=("M", "S"))
    ap.add_argument("--labels", default=",".join(LABELS))
    a = ap.parse_args()
    per, _why, kept = real.score(json.load(open(a.rows)), a.apps, a.outs,
                                 a.tools.split(","), a.level, keep=True)
    picked, of = draw(per, kept, a.n, a.seed, a.labels.split(","))
    print(f"{len(picked)} of {of} events, seed {a.seed}, level {a.level}")
    for n, (tool, i, site, lab, (k, e, te)) in enumerate(picked, 1):
        r, app, body, runs, tx, got, _d = kept[tool, i]
        print(f"\n===== {n}. {tool}, function {i}, {lab}: {r['app']} {r['name']} "
              f"at {r['pc'] + app.va:#x}, run {k}")
        print("CPU: ", told(e, app))
        print("text:", told(te, app), "| stopped:", got[k][1] if got else "no body")
        world, tr = runs[k]
        print("entry:", " ".join(f"{x}={world.regs[x]:#x}" for x in range(8)))
        print("CPU's events:", *(told(x, app) for x in tr.events), sep="\n  ")
        print("text's events:", *(told(x, app) for x in (got[k][0] if got else ())),
              sep="\n  ")
        for pc in sorted(body.ins):
            x = body.ins[pc]
            to = app.names.get(x.target) or app.stubs.get(x.target) if x.target else None
            print(f"  {pc + app.va:x}: {x.mn} {x.op}" + (f"   ; {to}" if to else ""))
        print(tx if tx is not None else "(no body printed)")


if __name__ == "__main__":
    main()
