"""draw.py DIR: draw the functions of track B out of the apps choose.py left in DIR, by
the rule in RULES.md, and write drawn.json: one row per function with its app, address,
size and name. No tool is run."""
import json
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import snap  # noqa: E402
from choose import SEED  # noqa: E402

PER_APP = 50
SIZE = (48, 1024)


def candidates(app):
    """The function addresses the draw is over, in order."""
    return sorted(pc for pc in app.functions
                  if SIZE[0] <= app.starts[pc] <= SIZE[1]
                  and not app.library[pc].startswith(("dart:", "package:flutter/")))


def draw(app, package, n=PER_APP):
    return sorted(random.Random(f"{SEED}:{package}").sample(candidates(app), n))


def main():
    rows = []
    for a in json.load(open(os.path.join(HERE, "apps.json"))):
        app = snap.load(os.path.join(os.path.abspath(sys.argv[1]), a["package"],
                                     "libapp.so"))
        same = set(app.table) == set(app.starts)
        got = draw(app, a["package"])
        print(f"{a['package']}: {len(app.functions)} functions, {len(app.stubs)} stubs, "
              f"{len(candidates(app))} in the draw; {len(app.table)} table entries, "
              f"the starts {'agree' if same else 'DIFFER'}", flush=True)
        for pc in got:
            rows.append(dict(id=len(rows), app=a["package"], pc=pc, va=app.va + pc,
                             size=app.starts[pc], name=app.names.get(pc, ""),
                             library=app.library[pc]))
    json.dump(rows, open(os.path.join(HERE, "drawn.json"), "w"), indent=0)
    print(len(rows), "drawn")


if __name__ == "__main__":
    main()
