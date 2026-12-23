#!/usr/bin/env python3
"""Print the measured tables of the docs from the corpus on disk, or check them.

    python3 tools/measure.py                # markdown for the measured sections
    python3 tools/measure.py --check        # exit 1 if a doc disagrees with it

Checked: the binary count in docs/correctness.md, the speed table in
docs/performance.md, and any test count README.md or CONTRIBUTING.md states. A number
typed by hand goes stale, so these are generated here and compared. The script reads the
epoch registry and runs the same `jadart verify` a user would.
"""
from __future__ import annotations

import argparse
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
BASELINE = os.path.join(ROOT, "bench", "speed", "baseline.json")
CORRECTNESS = os.path.join(ROOT, "docs", "correctness.md")
PERFORMANCE = os.path.join(ROOT, "docs", "performance.md")


def binaries():
    """Every snapshot this checkout can verify, labelled by where it came from."""
    out = []
    corpus = os.path.join(ROOT, "tests", "corpus")
    if os.path.isdir(corpus):
        for d in sorted(os.listdir(corpus)):
            p = os.path.join(corpus, d, "libapp.so")
            if os.path.exists(p):
                out.append((("arm32 " if d.startswith("arm32") else "corpus ") + d, p))
    for label, rel in (("flubench clean", "tests/fixtures/clean/lib/arm64-v8a/libapp.so"),
                       ("flubench --obfuscate", "tests/fixtures/obf/lib/arm64-v8a/libapp.so")):
        p = os.path.join(ROOT, rel)
        if os.path.exists(p):
            out.append((label, p))
    # Optional extra binaries, from an env var rather than one person's home directory.
    # These paths were hardcoded to `~/My_MVPs/jadart_e2e/...`, which published a private
    # directory layout in a public repo and silently found nothing for everyone else.
    #   JADART_EXTRA_BINARIES=/path/to/re   (expects re/<name>/lib/arm64-v8a/libapp.so)
    root = os.environ.get("JADART_EXTRA_BINARIES", "")
    extra = ((("e2e counter", f"{root}/counter_lifecycle/lib/arm64-v8a/libapp.so"),
              ("e2e vault", f"{root}/vault_logic/lib/arm64-v8a/libapp.so"),
              ("e2e shapes", f"{root}/shapes_oop/lib/arm64-v8a/libapp.so"),
              ("iOS Mach-O", f"{root}/ios/vault_ios.dylib")) if root else ())
    for label, p in extra:
        p = os.path.expanduser(p)
        if os.path.exists(p):
            out.append((label, p))
    return out


def epoch_table() -> str:
    from jadart import versions
    rows = ["| Dart | snapshot hash | epoch | targets |",
            "|------|---------------|-------|---------|"]
    for h, ep in sorted(versions._EPOCHS.items(),
                        key=lambda kv: [int(p) for p in kv[1].dart.split(".") if p.isdigit()]):
        targets = ", ".join(f"{w * 8}-bit {'compressed' if c else 'uncompressed'}"
                            for w, c in sorted(ep.grammars)) or "identified only"
        rows.append(f"| {ep.dart} | `{h}` | {ep.name} | {targets} |")
    return "\n".join(rows)


def gate_table() -> str:
    """The gates as they run on one real binary, with their live check counts."""
    from jadart.verify import verify_file
    clean = os.path.join(ROOT, "tests/fixtures/clean/lib/arm64-v8a/libapp.so")
    if not os.path.exists(clean):
        return "_(no fixture available)_"
    rep = verify_file(clean)
    rows = ["| gate | tier | checks on the clean corpus | what it pins |",
            "|------|------|---------------------------|--------------|"]
    for g in rep.gates:
        note = g.detail or g.skipped or ""
        rows.append(f"| {g.gate} | {g.tier} | {g.checks if not g.skipped else '-'} | {note} |")
    return "\n".join(rows)


def results():
    """Run the gates over everything and return (rows, npass, ntotal)."""
    from jadart.verify import verify_file
    rows, npass = [], 0
    for label, path in binaries():
        try:
            rep = verify_file(path)
        except Exception as exc:
            rows.append((label, f"ERROR: {type(exc).__name__}", False))
            continue
        a = [g for g in rep.gates if g.tier == "A"]
        run = [g for g in a if not g.skipped]
        ok = all(g.passed for g in run) and rep.supported
        npass += ok
        skipped = ",".join(g.gate.split()[0] for g in a if g.skipped) or "-"
        rows.append((label, f"{sum(1 for g in run if g.passed)}/{len(run)} tier A"
                            f" (skipped: {skipped})", ok))
    return rows, npass, len(rows)


def perf_block(baseline_path: str = None) -> str:
    """The speed table of docs/performance.md, from the baseline ./check.sh --full guards.

    The prose lines are wrapped at the docs' width so the block pastes as is. Empty when
    the checkout has no baseline. A baseline that exists but does not load raises
    BaselineError."""
    import textwrap
    sys.path.insert(0, HERE)
    from bench import load_baseline, SPREAD, TIME_TOLERANCE, RSS_TOLERANCE
    path = baseline_path or BASELINE
    if not os.path.exists(path):
        return ""
    b = load_baseline(path)
    rows = ["| workload | what it does | median | peak RSS |",
            "|---|---|---|---|"]
    for name, w in b["workloads"].items():
        rows.append(f"| `{name}` | {w['doc']} | {w['median_s']:.2f} s | {w['peak_rss_mb']:.0f} MB |")
    m, fx = b["machine"], b["fixtures_mb"]
    rows += ["", textwrap.fill(
        f"Median of {b['repetitions']} fresh processes on the FluBench fixtures (clean "
        f"{fx['clean']} MB, obf {fx['obf']} MB), {m['cpu']}, Python {b['python']}, jadart "
        f"{b['jadart']}, taken {b['taken']} with `tools/bench.py --baseline`.", 90)]
    spread = " and ".join(f"`{n}`" for n in SPREAD)
    rows += ["", textwrap.fill(
        f"`./check.sh --full` reruns these against the same file and fails when a median "
        f"grows past {TIME_TOLERANCE}x its baseline or peak RSS past {RSS_TOLERANCE}x, so "
        f"the table cannot go stale quietly. The medians of {spread} are the exception: "
        f"they run one process per core and follow the machine's load, so `lift`, which "
        f"does the same work in one process, stands for them, with a test that the work "
        f"is still spread.", 90)]
    return "\n".join(rows)


def check_perf_block(doc_path: str = None, baseline_path: str = None) -> list:
    """The speed table of docs/performance.md against the baseline it comes from. Lines
    are compared after rstrip, so a trailing space is not a disagreement and a changed
    number is."""
    from bench import BaselineError
    readme = doc_path or PERFORMANCE
    try:
        want = perf_block(baseline_path)
    except BaselineError as exc:
        return [str(exc)]
    if not want or not os.path.exists(readme):
        return []
    with open(readme) as f:
        text = f.read()
    m = re.search(r"<!-- bench:start -->\n(.*?)\n<!-- bench:end -->", text, re.S)
    name = os.path.basename(readme)
    if not m:
        return [f"{name}: no <!-- bench:start --> block to hold the speed table"]
    have = [ln.rstrip() for ln in m.group(1).strip().splitlines()]
    if have != [ln.rstrip() for ln in want.strip().splitlines()]:
        return [f"{name}: the speed table disagrees with bench/speed/baseline.json; "
                f"run tools/measure.py and paste the block"]
    return []


def check_doc_test_counts() -> list:
    """Docs that state a test count, against the number of tests that exist. Nothing
    else keeps such a number right once someone adds a test."""
    import glob
    files = glob.glob(os.path.join(ROOT, "tests", "test_*.py"))
    if not files:
        return []
    actual = 0
    for path in files:
        with open(path) as f:
            actual += len(re.findall(r"^def (test_\w+)", f.read(), re.M))
    pats = (r"tests-(\d+)%20passing",
            r"tests-(\d+)-brightgreen",
            r"pytest tests[^\n#]*#\s*(\d+)\s+(?:tests|passing)")
    bad = []
    for rel in ("README.md", "CONTRIBUTING.md"):
        path = os.path.join(ROOT, rel)
        if not os.path.exists(path):
            continue
        with open(path) as f:
            text = f.read()
        for pat in pats:
            for m in re.finditer(pat, text):
                if int(m.group(1)) != actual:
                    bad.append(f"{rel}: claims {m.group(1)} tests, {actual} exist")
    return bad


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--check", action="store_true",
                    help="exit 1 if a documented number disagrees with what is on disk")
    args = ap.parse_args(argv)

    rows, npass, ntotal = results()

    if args.check:
        # Two questions. Does everything present pass? That is checkable anywhere. Does
        # the documented binary count match? That needs the whole corpus, and most of
        # it is not committed.
        failed = [label for label, _detail, ok in rows if not ok]
        if failed:
            print(f"{len(failed)} of {ntotal} binaries fail their gates: "
                  f"{', '.join(failed[:5])}")
            return 1

        # Checkable on any checkout: it needs the test file, not the corpus.
        stale = check_doc_test_counts() + check_perf_block()
        if stale:
            for s in stale:
                print(s)
            return 1

        path = CORRECTNESS
        text = ""
        if os.path.exists(path):
            with open(path) as f:
                text = f.read()
        claimed = re.search(r"all (\d+) binaries in this checkout", text)
        if not claimed:
            print("docs/correctness.md states no binary count to check against.")
            return 1
        claimed = int(claimed.group(1))
        if ntotal < claimed:
            print(f"partial checkout: {ntotal} of {claimed} binaries present, all pass. "
                  f"Build the rest with tools/build_corpus.py to check the headline.")
            return 0
        if ntotal != claimed:
            print(f"docs/correctness.md claims {claimed} binaries; {ntotal} are present "
                  f"and passing. "
                  f"Run tools/measure.py and update the measured sections.")
            return 1
        print(f"docs/correctness.md agrees: {ntotal} binaries, all passing.")
        return 0

    from jadart import versions
    print(f"## Supported epochs ({len(versions._EPOCHS)})\n")
    print(epoch_table())
    print(f"\n## The gates\n")
    print(gate_table())
    print("\nG4 and G4b are a complementary pair: exactly one runs per target, because a")
    print("compressed build keeps its strings in the stream and an uncompressed one keeps")
    print("them in the RO data image. Whichever applies, the alloc->fill boundary is pinned.")
    try:
        block = perf_block()
    except ValueError as exc:
        block = str(exc)
    if block:
        print("\n## Speed (docs/performance.md, between the bench markers)\n")
        print(block)
    print(f"\n## Results: {npass} of {ntotal} binaries pass every applicable Tier-A gate\n")
    print("| binary | result |")
    print("|--------|--------|")
    for label, detail, ok in rows:
        print(f"| {label} | {'PASS' if ok else 'FAIL'} - {detail} |")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
