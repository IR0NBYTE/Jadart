#!/usr/bin/env bash
# Everything that has to hold before a release, run locally.
#
# The same checks .github/workflows/tests.yml runs on every pull request and push to
# main, plus the benchmark, which needs a quiet machine. Run it before you push.
#
#   ./check.sh            the fast set, about a minute
#   ./check.sh --full     adds the CFG edge check, the determinism diff and the benchmark
#                         against its baseline, a few minutes
set -uo pipefail
cd "$(dirname "$0")"

PY=${PY:-$PWD/.venv/bin/python}
JADART=${JADART:-$PWD/.venv/bin/jadart}
FULL=0
[ "${1:-}" = "--full" ] && FULL=1

CLEAN=tests/fixtures/clean/lib/arm64-v8a/libapp.so
OBF=tests/fixtures/obf/lib/arm64-v8a/libapp.so
fail=0

step() {
  printf '\n== %s\n' "$1"; shift
  if "$@"; then return 0; fi
  echo "   FAILED"; fail=1
}

if [ ! -x "$PY" ]; then
  echo "No interpreter at $PY."
  echo "Set one up with:"
  echo "  python3 -m venv .venv && .venv/bin/pip install -e '.[disasm,test,cpu]'"
  exit 2
fi

# The suite is order-independent, so run it in parallel when pytest-xdist is installed
# (the test extra); this is wall-clock only. Fall back to serial if it is absent.
PAR=
if "$PY" -c 'import xdist' 2>/dev/null; then PAR="-n auto"; fi
step "test suite" "$PY" -m pytest tests -q -rs $PAR

# CI also runs the suite with no capstone installed, and every test that decodes an
# instruction has to skip there rather than fail. Run that here as well, or the first
# sign of a test that forgot to skip is a red CI run (#277).
step "the suite skips rather than errors without capstone" \
  env JADART_TEST_NO_CAPSTONE=1 "$PY" -m pytest tests -q $PAR

# Byte-exact, and the reason a wrong grammar is caught rather than guessed at. The exit
# code is the contract: 0 when every applicable Tier-A gate passed.
for f in "$CLEAN" "$OBF"; do
  step "acceptance gates: $(basename "$(dirname "$(dirname "$(dirname "$f")")")")" \
    "$JADART" verify "$f"
done

# The numbers the docs state, against what the tool reports.
step "measured claims still hold" "$PY" tools/measure.py --check

# One unclosed fence inverts the fences after it until something realigns them, and the
# file still looks right in an editor (#39). The skill file is read by agents, so the docs
# are on the release path too. It asks git for the files, so it needs a git checkout.
step "Markdown code fences close" "$PY" tools/fencecheck.py --tracked

# The package has to work without the disasm extra, or that claim is only true untested.
step "parses with no capstone" "$PY" - <<'PYEOF'
import sys
sys.modules["capstone"] = None
sys.path.insert(0, ".")
import jadart
n = len(jadart.strings("tests/fixtures/clean/lib/arm64-v8a/libapp.so"))
print(f"   {n} strings recovered with capstone blocked")
PYEOF

if [ "$FULL" = 1 ]; then
  # A rendered edge the CFG does not have is the worst defect this tool can ship: the
  # output stays plausible and says control goes somewhere it cannot.
  for f in "$CLEAN" "$OBF"; do
    step "no function claims an edge its CFG lacks" "$PY" tools/cfgcheck.py "$f"
  done
  # A bare register says the value the function came in with. One that some row wrote and
  # no line shows reads as well as a right one.
  step "every register printed bare is the one it names" \
    "$PY" tools/regcheck.py "$CLEAN" "$OBF"
  # That compares the rendering with the CFG, so it passes a wrong CFG rendered
  # faithfully: arm32's `pop {fp, pc}` ran on into the code after it in a quarter of its
  # functions and it read 0 (#45). Its exit check reads the words through capstone
  # instead, on fixed arm32 words always and on the issue's arm32 corpus build when it is
  # present (none is committed).
  step "arm32 returns end their block" "$PY" tools/cfgcheck.py --synthetic
  a32=tests/corpus/arm32-2.19.6/libapp.so
  if [ -e "$a32" ]; then
    step "no arm32 function runs on past a return" \
      "$PY" tools/cfgcheck.py "$a32"
  else
    printf '\n== no arm32 function runs on past a return\n   skipped: no %s\n' "$a32"
  fi

  # Python randomises string hashing per process, and a set iterated in hash order has
  # reached the output here before: two runs, two different names, about one run in five.
  step "same binary exports to the same bytes" bash -c '
    t=$(mktemp -d)
    for s in 1 424242; do
      PYTHONHASHSEED=$s '"$JADART"' export '"$CLEAN"' -o "$t/$s" -q >/dev/null || exit 1
    done
    diff -r "$t/1" "$t/424242" >/dev/null && echo "   identical across two hash seeds"'

  # The costs in README.md come from bench/speed/baseline.json, and this is what stops
  # a change from quietly making one workload slower. A change that is meant to move a
  # number retakes the baseline with tools/bench.py --baseline and says so. On another
  # machine, BENCH_BASELINE points this at one taken there, on main, before the change.
  step "no workload got slower than the baseline" "$PY" tools/bench.py --check \
    --file "${BENCH_BASELINE:-bench/speed/baseline.json}"
fi

echo
if [ "$fail" = 0 ]; then
  echo "all checks passed"
else
  echo "SOMETHING FAILED, see above"
fi
exit "$fail"
