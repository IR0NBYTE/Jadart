"""Share of extracted bodies that `dart format -o none` parses.
Each body is written as-is inside `class C { ... }` (so a method header and a top-level
function header are both legal), one file per body, then dart format runs once per tool.
A file counts as passing when dart format reports no parse error for it.
usage: fmt.py WORKDIR"""
import json, os, re, shutil, subprocess, sys
from adapters.extract import TOOLS
from score import TEXT_VA
wd = sys.argv[1]
rows = json.load(open(os.path.join(wd, "planted.json")))
for t in ["jadart", "jadart_dart", "aotopsy", "dae", "flutterdec"]:
    if not os.path.isdir(os.path.join(wd, "out_" + t)):
        continue
    texts = TOOLS[t](os.path.join(wd, "out_" + t), rows, TEXT_VA)
    d = os.path.join(wd, "fmt_" + t); shutil.rmtree(d, ignore_errors=True); os.makedirs(d)
    for k, v in texts.items():
        open(os.path.join(d, f"b{k}.dart"), "w").write("class C {\n" + v + "\n}\n")
    p = subprocess.run([os.environ.get("DART") or shutil.which("dart") or "dart", "format", "-o", "none", d], capture_output=True, text=True)
    bad = set(re.findall(r"^line \d+, column \d+ of \S*b(\d+)\.dart:", p.stdout + p.stderr, re.M))
    n = len(texts); ok = n - len(bad)
    print(f"{t:11s} bodies={n} pass={ok} share={ok/max(n,1):.3f} rc={p.returncode}")
    shutil.rmtree(d)
