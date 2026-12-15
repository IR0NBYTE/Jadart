"""Sample sites of one label per tool and print a sheet for checking by hand against the planted program.

handcheck.py WORKDIR TOOL N SEED [LEVEL] [KIND]   KIND: wrong (default), missing or unknown
"""
import sys, os, json, random, importlib, subprocess
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ir, score
from core import patch_calls, Undecidable
from adapters.extract import TOOLS

wd, tool, n, seed = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
level = sys.argv[5] if len(sys.argv) > 5 else "M"
kind = sys.argv[6] if len(sys.argv) > 6 else "wrong"
rows = json.load(open(os.path.join(wd, "planted.json")))
d = importlib.import_module(f"adapters.{tool}").DIALECT
outdir = os.path.join(wd, f"out_{tool}")
texts = TOOLS[tool](outdir, rows, score.TEXT_VA)
trace = ir.CpuTrace()
cands = []
for r in rows:
    code = bytes.fromhex(r["code"])
    el = ir.envs(r["id"])
    cpu = [trace.run(patch_calls(code), *e) for e in el]
    dec = ir.decode(code)
    cpu = ir.defined_events(code, dec, el, cpu)
    comp, why = None, "no body"
    if r["id"] in texts:
        try:
            comp = ir.compile_lines(d.body_lines(texts[r["id"]]))
            why = None
        except Undecidable as e:
            why = f"unreadable: {e}"
    if comp is not None:
        runs = [ir.run_text(d, comp, *e, score.words_of(dec, code), level) if c is not None else None
                for e, c in zip(el, cpu)]
    elif why == "no body":
        runs = None
    else:
        runs = [([], why)] * len(el)
    labels, _ph, detail = ir.label_program(cpu, runs, d.callee)
    for s, lab in labels.items():
        if lab != kind:
            continue
        hit = [x for x in detail if x[1] == s]
        if hit:
            k, _s, e, t = hit[0]
        else:   # missing/unknown: the first instance that got this label
            k, _s, e, _o = next(x for x in ir.label_program.every if x[1] == s and x[3] == kind)
            t = None
        stop = why if runs is None else (runs[k][1] if runs[k] else None)
        cands.append((r, s, k, e, t, comp, dec, el[k], stop))
random.Random(seed).shuffle(cands)
code_of = {r["id"]: bytes.fromhex(r["code"]) for r in rows}
SHOWBODY = os.environ.get("SHOWBODY") == "1"


def squash(xs, keep=40):
    """Collapse runs of a repeated block so a loop prints once with a count."""
    out, i = [], 0
    while i < len(xs):
        for L in range(1, 9):
            blk = xs[i:i + L]
            n = 1
            while xs[i + n * L:i + (n + 1) * L] == blk:
                n += 1
            if n > 2:
                out.append("(" + " | ".join(blk) + f")x{n}")
                i += n * L
                break
        else:
            out.append(xs[i]); i += 1
    if len(out) > keep:
        out = out[:keep - 5] + ["..."] + out[-5:]
    return " ; ".join(out)
print(f"{tool}: {len(cands)} {kind} sites, showing {min(n, len(cands))}")
for no, (r, s, k, e, t, comp, dec, env, stop) in enumerate(cands[:n]):
    print(f"\n######## {no} program {r['id']} site {s} env {k} stop={stop!r}")
    print("CPU event:", e[0], f"pc={e[1]}" if e[1] >= 0 else "", dec[e[1]][:2] if e[1] >= 0 else "",
          "addr=%#x val=%#x" % (e[2], e[4]) if e[0] == "store" else (e[2] if e[0] == "call" else "x0=%#x" % e[2]))
    if t is not None:
        tv = t[3] if t[0] == "store" else t[1]
        print("tool event:", t[0], "addr=%#x" % t[1] if t[0] == "store" and t[1] is not None else "",
              ("val=%#x" % tv) if isinstance(tv, int) else tv, "from:", comp[0][t[-1]] if 0 <= t[-1] < len(comp[0]) else t[-1])
    regs = env[0]
    if os.environ.get("INPUTS") == "1": print("inputs:", " ".join(f"x{i}={regs[f'x{i}']:#x}" for i in (0, 1, 2, 3, 4, 5, 6, 19, 20, 23, 24, 25)))
    ins = {pc: f"{pc}:{mn} {op}".replace(", ", ",").replace("#0x1000", "@").replace("#0x100", "@").replace("x29,x30,", "")
           for pc, (mn, op, _u, _d) in dec.items()}
    if os.environ.get("PLANTED") == "1":
        print("--- planted  " + " ; ".join(ins[pc] for pc in sorted(ins) if not ins[pc].split(":")[1].startswith("brk")))
    if r["id"] not in texts:
        va = r["pc"] + score.TEXT_VA
        g = subprocess.run(["grep", "-rlic", f"{va:x}", outdir], capture_output=True, text=True).stdout.split()
        print(f"--- no body for va {va:#x} ({r['name']}); files naming it: {g[:3]}")
        continue
    cp = []
    ir.run_asm(code_of[r["id"]], dec, *env, path=cp)
    print("--- CPU path  " + squash([ins[pc] for pc in cp if pc > 4 and "x15" not in ins[pc]]))
    tp = []
    ir.run_text(d, comp, *env, score.words_of(dec, code_of[r["id"]]), level, path=tp) if comp else None
    print("--- tool path  " + squash(tp))
    if comp is None or SHOWBODY:
        # the tool's own text, comments kept: an adapter that strips a marker must not hide it here
        body = [x.rstrip() for x in texts[r["id"]].split("\n") if x.strip()]
        print("--- " + tool + " (raw text)\n" + "\n".join(body[:80]))
