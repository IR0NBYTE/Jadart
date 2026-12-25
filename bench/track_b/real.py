"""Score tools on the drawn functions by running their text (RULES.md, track B).

real.py APPS OUTS [--rows FILE] [--tools a,b] [--level M|S] [--mutate F] [--out FILE]
APPS/<package>/libapp.so are the apps (choose.py fetch), OUTS/<tool>/<package>/ is what
run_tools.sh wrote for each."""
import argparse
import json
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
import ir  # noqa: E402
import machine  # noqa: E402
import snap  # noqa: E402
import spell  # noqa: E402
import text  # noqa: E402
from ir import RANK, Undecidable  # noqa: E402

KINDS = ("correct", "wrong", "unknown", "missing")
EVENTS = ("store", "call", "ret", "throw")


def judge(world, c, t):
    """How the text's event `t` stands to the CPU's `c`: a label, or None where the two
    cannot be the same event."""
    if c[0] != t[0]:
        return None
    if c[0] == "store":
        if t[1] is not None and t[1] != c[2]:
            return None
        if t[1] is None or t[3] is None:
            return "unknown"
        return "correct" if text.same(world, c[4], t[3]) else "wrong"
    if c[0] == "call":
        if t[1] == "?":                  # a name that no callee of the body has
            return "unknown"
        if c[2] == t[1]:
            return "correct"
        return "unknown" if t[1] is None else "wrong"
    if c[0] == "ret":
        said = t[1] if isinstance(t[1], text.Pair) else (t[1],)
        got = [None if v is None else any(text.same(world, a, v) for a in alts)
               for v, alts in zip(said, (c[2], [c[3]]))]
        return "wrong" if False in got else "unknown" if None in got else "correct"
    return "correct"


def align(world, cpu, tool):
    """Pair the two event lists in order: as many correct pairs as can be, then as many
    pairs. [(label or None, tool index or None)] per CPU event, and the tool's others."""
    n, m = len(cpu), len(tool)
    out, lo = [None] * n, 0
    while lo < n and lo < m and judge(world, cpu[lo], tool[lo]) == "correct":
        out[lo] = "correct", lo
        lo += 1
    hi = 0
    while hi < n - lo and hi < m - lo \
            and judge(world, cpu[n - 1 - hi], tool[m - 1 - hi]) == "correct":
        out[n - 1 - hi] = "correct", m - 1 - hi
        hi += 1
    a, b = range(lo, n - hi), range(lo, m - hi)
    big = 1 << 20
    how = {}
    row = [0] * (len(b) + 1)
    table = [row]
    for i in reversed(a):
        new = [0] * (len(b) + 1)
        for y in range(len(b) - 1, -1, -1):
            lab = judge(world, cpu[i], tool[b[y]])
            best = max(row[y], new[y + 1])
            if lab:
                how[i, b[y]] = lab
                best = max(best, row[y + 1] + 1 + (big if lab == "correct" else 0))
            new[y] = best
        row = new
        table.append(row)
    table.reverse()
    x = y = 0
    while x < len(a) and y < len(b):
        lab = how.get((a[x], b[y]))
        gain = 1 + (big if lab == "correct" else 0)
        if lab and table[x][y] == table[x + 1][y + 1] + gain:
            out[a[x]] = lab, b[y]
            x, y = x + 1, y + 1
        elif table[x][y] == table[x + 1][y]:
            x += 1
        else:
            y += 1
    used = {o[1] for o in out if o}
    return out, [k for k in range(m) if k not in used]


def reads_x1(app, pc, memo={}):
    """Whether the function at `pc` reads x1 before it writes it, going straight down."""
    key = app.path, pc
    if key not in memo:
        memo[key] = False
        b = machine.Body(app, pc)
        at = b.entry
        while at in b.ins:
            i = b.ins[at]
            if "x1" in i.uses:
                memo[key] = True
            if "x1" in i.uses | i.defs or i.mn in ("b", "bl", "blr", "ret", "br"):
                break
            at += 4
    return memo[key]


def label(app, runs, tool_runs):
    """{site: label}, phantom statements, {site: argument label} and the wrong instances
    of one body. `tool_runs`: (events, why it stopped) per run, or None for no body."""
    labels, phantom, args, detail = {}, set(), {}, []

    def put(to, site, lab):
        if site not in to or RANK[lab] > RANK[to[site]]:
            to[site] = lab

    for k, (world, tr) in enumerate(runs):
        cpu = tr.events
        if tool_runs is None:
            outs, un, tev, stop = [None] * len(cpu), [], [], None
        else:
            tev, stop = tool_runs[k]
            outs, un = align(world, cpu, tev)
        phantom.update(tev[u][-1] for u in un)
        for e, o in zip(cpu, outs):
            lab = o[0] if o else "unknown" if stop else "missing"
            site = (e[0], e[1])
            put(labels, site, lab)
            if lab != "correct":
                detail.append((k, site, lab, e, tev[o[1]] if o else None))
            if e[0] == "call" and e[2] is not None and reads_x1(app, e[2]):
                vals = tev[o[1]][2] if o else None
                if not o or vals is None:
                    lab = "unknown" if lab == "unknown" and not o else "missing"
                elif any(v is not None and text.same(world, e[3], v) for v in vals):
                    lab = "correct"
                else:
                    lab = "unknown" if None in vals else "wrong"
                put(args, site, lab)
    return labels, phantom, args, detail


def compiled(dialect, body_text):
    """(ops, labels) of a text, or the reason it cannot be read at all."""
    try:
        return ir.compile_lines(dialect.body_lines(body_text)), None
    except Undecidable as e:
        return None, f"unreadable: {e}"


def run_tool(tool, body, runs, body_text, level, mutate=()):
    """[(events, why it stopped)] of one tool's text in each of the CPU's worlds, or None
    where the tool printed no body."""
    if body_text is None and tool != "disasm":
        return None
    d = spell.DIALECTS[tool](body, body_text or "")
    comp, why = (mutate, None) if tool == "disasm" else compiled(d, body_text)
    out = []
    for world, tr in runs:
        if why:
            out.append(([], why))
            continue
        keep = dict(world.fresh), dict(world.box)
        out.append(text.run_text(d, comp, body, world, tr, level))
        world.fresh, world.box = keep         # what one tool allocates another never sees
    return out


def mutated(pid, labels, fraction, seed=11):
    """The sites the mutation check alters in one body, of those the text has right."""
    rng = random.Random(seed * 100003 + pid)
    return {"ret" if s[0] == "ret" else s[1] for s in sorted(labels)
            if s[0] != "throw" and labels[s] == "correct" and rng.random() < fraction}


def totals(per, ids=None, kinds=EVENTS):
    c = dict.fromkeys(KINDS + ("phantom",), 0)
    for pid in per if ids is None else ids:
        for s, v in per[pid]["labels"].items():
            if s.split("/")[0] in kinds:
                c[v] += 1
        c["phantom"] += per[pid]["phantom"]
    c["total"] = sum(c[k] for k in KINDS)
    den = c["correct"] + c["wrong"] + c["phantom"]
    c["precision"] = c["correct"] / den if den else float("nan")
    c["recall"] = c["correct"] / c["total"] if c["total"] else float("nan")
    return c


def bootstrap(per, group, n=2000, seed=7):
    """95% intervals of precision and recall over resamples of the groups of `per`:
    `group` maps a function to its unit, itself or its app."""
    units = {}
    for pid in sorted(per):
        units.setdefault(group(pid), []).append(pid)
    keys = sorted(units)
    part = {k: totals(per, units[k]) for k in keys}
    rng, P, R = random.Random(seed), [], []
    for _ in range(n):
        c = w = ph = tot = 0
        for _k in keys:
            t = part[keys[rng.randrange(len(keys))]]
            c, w, ph, tot = (c + t["correct"], w + t["wrong"], ph + t["phantom"],
                             tot + t["total"])
        P.append(c / (c + w + ph) if c + w + ph else 0.0)
        R.append(c / tot if tot else 0.0)
    P.sort()
    R.sort()
    lo, hi = int(0.025 * n), int(0.975 * n) - 1
    return (P[lo], P[hi]), (R[lo], R[hi])


def load(rows, apps):
    """Yield (app, its rows) with each app's libapp.so read once."""
    for name in dict.fromkeys(r["app"] for r in rows):
        yield (snap.load(os.path.join(apps, name, "libapp.so")),
               [r for r in rows if r["app"] == name])


def score(rows, apps, outs, tools, level="M", mutate=0.0, keep=False):
    """{tool: {id: result}}, {id: why the CPU did not run it}, and with `keep` everything
    the hand check shows."""
    per, why, kept = {t: {} for t in tools}, {}, {}
    for app, mine in load(rows, apps):
        texts = {t: {} if t == "disasm" else
                 spell.BODIES[t](os.path.join(outs, t, mine[0]["app"]), mine, app.va)
                 for t in tools}
        for r in mine:
            body = machine.Body(app, r["pc"])
            runs, stops = machine.runs(app, body, r["app"])
            if not runs:
                why[r["id"]] = max(sorted(set(stops)), key=stops.count)
                continue
            cut = set()
            if mutate:
                cut = mutated(r["id"], label(app, runs, run_tool(
                    "disasm", body, runs, None, "M"))[0], mutate)
            for t in tools:
                got = run_tool(t, body, runs, texts[t].get(r["id"]), level, cut)
                labels, ph, args, detail = label(app, runs, got)
                per[t][r["id"]] = dict(
                    labels={f"{a}/{b}": v for (a, b), v in labels.items()},
                    args={f"{a}/{b}": v for (a, b), v in args.items()},
                    phantom=len(ph), nmut=len(cut), body=got is not None,
                    stops=sorted({s for _e, s in got or () if s}))
                if keep:
                    kept[t, r["id"]] = (r, app, body, runs, texts[t].get(r["id"]), got,
                                        detail)
    return per, why, kept


def line(name, t, more=""):
    return (f"{name:11s} total={t['total']} correct={t['correct']} wrong={t['wrong']} "
            f"unknown={t['unknown']} missing={t['missing']} phantom={t['phantom']} "
            f"P={t['precision']:.3f} R={t['recall']:.3f}{more}")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("apps")
    ap.add_argument("outs")
    ap.add_argument("--rows", default=os.path.join(HERE, "drawn.json"))
    ap.add_argument("--tools", default="disasm,jadart")
    ap.add_argument("--level", default="M", choices=("M", "S"))
    ap.add_argument("--mutate", type=float, default=0.0)
    ap.add_argument("--out")
    a = ap.parse_args()
    rows = json.load(open(a.rows))
    app_of = {r["id"]: r["app"] for r in rows}
    per, why, _k = score(rows, a.apps, a.outs, a.tools.split(","), a.level, a.mutate)
    print(f"{len(rows)} functions drawn, {len(rows) - len(why)} run")
    for w in sorted(set(why.values())):
        print(f"  not run, {w}: {[i for i in why if why[i] == w]}")
    out = dict(level=a.level, mutate=a.mutate, not_run=why, tools={})
    for tool, p in per.items():
        t = totals(p)
        t["functions"] = bootstrap(p, lambda i: i)
        t["apps"] = bootstrap(p, app_of.get)
        t["bodies"] = sum(x["body"] for x in p.values())
        t["whole"] = sum(x["body"] and not x["phantom"] and
                         set(x["labels"].values()) <= {"correct"} for x in p.values())
        t["args"] = {k: sum(v == k for x in p.values() for v in x["args"].values())
                     for k in KINDS}
        t["by_kind"] = {k: totals(p, kinds=(k,)) for k in EVENTS}
        t["by_app"] = {n: totals(p, [i for i in p if app_of[i] == n])
                       for n in dict.fromkeys(app_of.values())}
        out["tools"][tool] = dict(totals=t, per=p)
        if a.mutate:
            print(f"mutated sites {sum(x['nmut'] for x in p.values())}; wrong rate "
                  f"{t['wrong'] / (t['correct'] + t['wrong']):.4f}")

        def ci(k):
            return " ".join(f"[{lo:.3f},{hi:.3f}]" for lo, hi in t[k])
        print(line(tool, t, f" bodies={t['bodies']} whole={t['whole']}"))
        print(f"{'':11s} over functions P,R {ci('functions')}  over apps {ci('apps')}  "
              f"args c/w/u/m={'/'.join(str(t['args'][k]) for k in KINDS)}")
        print(f"{'':11s} " + "  ".join(
            f"{k} {v['correct']}/{v['wrong']}/{v['unknown']}/{v['missing']}"
            for k, v in t["by_kind"].items()), flush=True)
    if a.out:
        json.dump(out, open(a.out, "w"))


if __name__ == "__main__":
    main()
