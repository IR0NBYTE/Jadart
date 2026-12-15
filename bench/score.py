"""Score tools on a planted library by executing their text (RULES.md).

score.py WORKDIR [--tools a,b] [--level M|S] [--mutate FRACTION] [--out FILE]
WORKDIR holds planted.json and out_<tool>/ from run_tools.sh.
"""
import sys, os, json, random, argparse, importlib, re
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ir
from core import Undecidable, patch_calls
from adapters.extract import TOOLS

TEXT_VA = 0x136a80
KINDS = ("correct", "wrong", "unknown", "missing")


def words_of(dec, code):
    import struct
    w = {}
    for pc, (mn, op, uses, defs) in dec.items():
        key = re.sub(r"\s+", " ", f"{mn} {op}").strip()
        w[key] = (struct.unpack_from("<I", code, pc)[0], defs, uses, mn)
    return w


def score_tool(tool, rows, texts, level, cpu_cache, mutate=0.0, mseed=11):
    d = importlib.import_module(f"adapters.{tool}").DIALECT
    per = {}
    for r in rows:
        pid = r["id"]
        code = bytes.fromhex(r["code"])
        env_list, cpu_runs, dec = cpu_cache[pid]
        sites_reached = sorted({ir.site_of(e) for cev in cpu_runs if cev for e in cev if e[-1] == "defined"})
        mut = set()
        if mutate:
            # mutate only sites the unmutated baseline scores correct, so every mutation is decidable
            base = [ir.run_asm(code, dec, *env) if cev is not None else None
                    for env, cev in zip(env_list, cpu_runs)]
            blab = ir.label_program(cpu_runs, base, d.callee)[0]
            rng = random.Random(mseed * 100003 + pid)
            for s in sites_reached:
                if blab.get(s) == "correct" and rng.random() < mutate:
                    mut.add("ret" if s[0] == "ret" else s[1])
        tool_runs = None
        status = "ok"
        if d.asm:
            tool_runs = [ir.run_asm(code, dec, *env, mutate=mut) if cev is not None else None
                         for env, cev in zip(env_list, cpu_runs)]
        elif pid in texts:
            try:
                comp = ir.compile_lines(d.body_lines(texts[pid]))
            except Undecidable as e:
                comp, status = None, f"unreadable: {e}"
            words = words_of(dec, code)
            tool_runs = []
            for env, cev in zip(env_list, cpu_runs):
                if comp is None:
                    tool_runs.append(([], status))
                else:
                    tool_runs.append(ir.run_text(d, comp, *env, words, level))
        else:
            status = "no body"
        labels, phantom, detail = ir.label_program(cpu_runs, tool_runs, d.callee)
        args = ir.arg_labels(ir.label_program.every, ir.label_program.paired, dec)
        stops = [tr[1] for tr in (tool_runs or []) if tr and tr[1]]
        per[pid] = dict(labels={f"{'/'.join(map(str, k))}": v for k, v in labels.items()},
                        phantom=phantom, status=status,
                        args={f"{'/'.join(map(str, k))}": v for k, v in args.items()}, stops=stops[:1],
                        nmut=len(mut), wrong=[(k, list(s)) for k, s, e, o in detail][:8])
    return per


def has_loop(dec):
    """a backward branch: the generator's loop idiom"""
    for pc, (mn, op, uses, defs) in dec.items():
        if mn != "bl" and mn.startswith(("b", "cb", "tb")):
            m = re.search(r"#0x([0-9a-f]+)", op)
            if m and int(m.group(1), 16) - 0x100000 <= pc:
                return True
    return False


def totals(per, ids=None):
    c = dict.fromkeys(KINDS, 0)
    ph = 0
    for pid in (ids if ids is not None else per):
        p = per[pid]
        for v in p["labels"].values():
            c[v] += 1
        ph += p["phantom"]
    c["phantom"] = ph
    c["total"] = sum(c[k] for k in KINDS)
    den = c["correct"] + c["wrong"] + ph
    c["precision"] = c["correct"] / den if den else float("nan")
    c["recall"] = c["correct"] / c["total"] if c["total"] else float("nan")
    return c


def bootstrap(per, n=2000, seed=7):
    ids = sorted(per)
    rng = random.Random(seed)
    P, R = [], []
    for _ in range(n):
        s = [ids[rng.randrange(len(ids))] for _ in ids]
        t = totals(per, s)
        P.append(t["precision"]); R.append(t["recall"])
    P.sort(); R.sort()
    lo, hi = int(0.025 * n), int(0.975 * n) - 1
    return (P[lo], P[hi]), (R[lo], R[hi])


def cpu_cache(rows, all_sites=False):
    """Run every program on the CPU in its environments: {id: (envs, events, decoded)}."""
    trace = ir.CpuTrace()
    cache = {}
    out_all = [0, 0]
    for r in rows:
        code = bytes.fromhex(r["code"])
        el = ir.envs(r["id"])
        runs = [trace.run(patch_calls(code), *e) for e in el]
        dec = ir.decode(code)
        dev = ir.defined_events(code, dec, el, runs)
        if all_sites:
            dev = [None if row is None else [e[:-1] + ("defined",) for e in row] for row in dev]
        cache[r["id"]] = (el, dev, dec)
        out_all[0] += sum(len(x) for x in runs if x)
        out_all[1] += sum(1 for x in cache[r["id"]][1] if x for e in x if e[-1] == "defined")
    return cache, out_all


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("workdir")
    ap.add_argument("--tools", default="disasm,jadart,aotopsy,dae,flutterdec")
    ap.add_argument("--level", default="M")
    ap.add_argument("--mutate", type=float, default=0.0)
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--out")
    ap.add_argument("--all-sites", action="store_true", help="score all CPU event sites, not only defined ones (undo change 3)")
    a = ap.parse_args()
    rows = json.load(open(os.path.join(a.workdir, "planted.json")))
    if a.limit:
        rows = rows[:a.limit]
    cache, out_all = cpu_cache(rows, a.all_sites)
    nfail = sum(1 for v in cache.values() for x in v[1] if x is None)
    print(f"CPU event instances {out_all[0]}, defined {out_all[1]}")
    out = {"level": a.level, "mutate": a.mutate, "programs": len(rows), "cpu_failed_envs": nfail, "tools": {}}
    for tool in a.tools.split(","):
        texts = {} if tool == "disasm" else TOOLS[tool](os.path.join(a.workdir, f"out_{tool}"), rows, TEXT_VA)
        per = score_tool(tool, rows, texts, a.level, cache, a.mutate)
        t = totals(per)
        t["bodies"] = len(texts) if tool != "disasm" else len(rows)
        t["ci_precision"], t["ci_recall"] = bootstrap(per)
        nl = [r["id"] for r in rows if not has_loop(cache[r["id"]][2])]
        tl = totals(per, nl)
        tl["ci_precision"], tl["ci_recall"] = bootstrap({i: per[i] for i in nl})
        t["noloop"] = tl
        bod = [i for i in per if per[i]["status"] != "no body"]
        tb = totals(per, bod)
        t["over_bodies"] = dict(correct=tb["correct"], total=tb["total"])
        out["tools"][tool] = dict(totals=t, per=per)
        if a.mutate:
            nm = sum(p["nmut"] for p in per.values())
            print(f"mutated sites {nm}; wrong/(correct+wrong) = {t['wrong']}/{t['correct'] + t['wrong']} = "
                  f"{t['wrong'] / (t['correct'] + t['wrong']):.4f}")
        ac = dict.fromkeys(KINDS, 0)
        for p in per.values():
            for v in p["args"].values():
                ac[v] += 1
        t["args"] = ac
        print(f"{tool:11s} {a.level} bodies={t['bodies']:3d} total={t['total']} correct={t['correct']} "
              f"wrong={t['wrong']} unknown={t['unknown']} missing={t['missing']} phantom={t['phantom']} "
              f"P={t['precision']:.3f} [{t['ci_precision'][0]:.3f},{t['ci_precision'][1]:.3f}] "
              f"R={t['recall']:.3f} [{t['ci_recall'][0]:.3f},{t['ci_recall'][1]:.3f}] "
              f"args c/w/u/m={ac['correct']}/{ac['wrong']}/{ac['unknown']}/{ac['missing']}", flush=True)
        print(f"{'':11s} noloop({len(nl)} programs) total={tl['total']} c={tl['correct']} w={tl['wrong']} u={tl['unknown']} "
              f"m={tl['missing']} ph={tl['phantom']} P={tl['precision']:.3f} [{tl['ci_precision'][0]:.3f},{tl['ci_precision'][1]:.3f}] "
              f"R={tl['recall']:.3f} [{tl['ci_recall'][0]:.3f},{tl['ci_recall'][1]:.3f}]; "
              f"recall over printed bodies {tb['correct']}/{tb['total']}", flush=True)
    if a.out:
        json.dump(out, open(a.out, "w"))


if __name__ == "__main__":
    main()
