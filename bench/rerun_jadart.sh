#!/bin/bash
# rerun_jadart.sh [WORKDIR]: Jadart and the disassembly baseline on every seed of
# seeds.txt, with no rival. For each seed: plant the recorded programs over a copy of the
# fixture, export the planted library with this checkout's Jadart, and score at levels M
# and S. Needs python3 with capstone and unicorn (PYTHON overrides it); no clang, no
# network. RESULTS.md was made with Jadart 1.5.0, and the commit that adds bench/ gives
# the same rows; a later Jadart may move them.
set -e
B=$(cd "$(dirname "$0")" && pwd)
PY=${PYTHON:-python3}
W=${1:-$B/work}
mkdir -p "$W" && W=$(cd "$W" && pwd)
for seed in $(grep -v '^#' "$B/seeds.txt"); do
  D=$W/s_$seed
  "$PY" "$B/plant.py" replay "$B/programs/seed_$seed.json.gz" "$D"
  PYTHON=$PY "$B/run_tools.sh" jadart "$D/libapp.so" "$D/out_jadart" all
  for level in M S; do
    echo "seed $seed level $level"
    (cd "$B" && "$PY" score.py "$D" --tools disasm,jadart --level $level \
      --out "$D/score_$level.json") | grep -v "^CPU event"
  done
  rm -rf "$D/out_jadart"
done
