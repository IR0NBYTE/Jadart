"""calibrate.py DIR: print every tool's text for every calibration plant (plant.py calib),
side by side, so that each adapter's spelling of registers, loads, stores and calls is
read off the tools' own output and not guessed. Writes DIR/calib_<tool>.txt."""
import sys, os, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from adapters import extract
d = sys.argv[1]
rows = json.load(open(os.path.join(d, "planted.json")))
TEXT_VA = rows[0]["text_file_offset"]
for tool, fn in extract.TOOLS.items():
    od = os.path.join(d, "out_" + tool)
    if tool != "disasm" and not os.path.isdir(od):
        continue
    got = fn(od, rows, TEXT_VA)
    with open(os.path.join(d, f"calib_{tool}.txt"), "w") as f:
        for p in rows:
            f.write(f"===== {p['label']}  pc={p['pc']:#x} va={p['pc'] + TEXT_VA:#x}\n--- planted:\n{p['src']}\n--- {tool}:\n")
            f.write((got.get(p["id"]) or "<NOT FOUND>") + "\n\n")
    print(f"{tool}: found {len(got)}/{len(rows)}")
