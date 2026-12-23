#!/usr/bin/env python3
"""Score Jadart's recovery of a libapp.so against FluBench ground truth.

Runs Jadart's recovery on the libapp.so. Scoring is recall: of the ground-truth
class/function/string symbols, how many appear anywhere in the recovered output.
This is intentionally generous (substring match), so nothing is under-credited for
a naming-format difference; false-positive analysis is a separate axis.

Usage:
  score.py --truth ground_truth.json --jadart-lib path/to/libapp.so --label clean
"""
import argparse
import json
import os
import sys


def load_jadart_corpus(lib_path):
    """Run jadart's version-robust alloc walk + string recovery on a libapp.so and
    return its recovered identifier pool as a corpus. Fail-loud: an unknown epoch or
    an alloc desync raises rather than silently returning a partial corpus."""
    fw = os.path.join(os.path.dirname(__file__), "..", "framework")
    sys.path.insert(0, os.path.abspath(fw))
    from jadart.snapshot import walk_isolate
    result = walk_isolate(lib_path)
    return "\n".join(result["strings"])


def recall(items, corpus):
    hit = [x for x in items if x in corpus]
    miss = [x for x in items if x not in corpus]
    pct = (100.0 * len(hit) / len(items)) if items else 0.0
    return {"total": len(items), "recovered": len(hit),
            "recall_pct": round(pct, 1), "missed": miss}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--truth", required=True)
    ap.add_argument("--jadart-lib", required=True, help="libapp.so to run Jadart on")
    ap.add_argument("--label", default="run")
    args = ap.parse_args()

    truth = json.load(open(args.truth))
    corpus = load_jadart_corpus(args.jadart_lib)
    if not corpus:
        sys.exit("no recovered output found")

    report = {
        "label": args.label,
        "backend": "jadart",
        "classes": recall(truth["classes"], corpus),
        "functions": recall(truth["functions"], corpus),
        "strings": recall(truth["strings"], corpus),
    }
    print(json.dumps(report, indent=2))

    # human line
    for k in ("classes", "functions", "strings"):
        r = report[k]
        print(f"  {args.label:10s} {k:10s} {r['recovered']}/{r['total']}"
              f"  ({r['recall_pct']}%)", file=sys.stderr)


if __name__ == "__main__":
    main()
