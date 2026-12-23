#!/usr/bin/env bash
# FluBench Phase 0 harness: build the corpus, extract ground truth, run Jadart
# on clean and obfuscated libapp.so, and score name/string recall. PYTHON names the
# python3 to use, with capstone installed.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
FIX="$(cd "$HERE/../../tests/fixtures" && pwd)"
ART="$FIX"
PY="${PYTHON:-python3}"

echo "== 1. build corpus =="
bash "$FIX/build.sh"

echo "== 2. ground truth =="
"$PY" "$FIX/groundtruth.py" "$FIX/app/lib/constructs.dart" > "$ART/ground_truth.json"
"$PY" -c "import json;d=json.load(open('$ART/ground_truth.json'));print('  classes',len(d['classes']),'functions',len(d['functions']),'strings',len(d['strings']))"

echo "== 3. run Jadart and score (clean) =="
"$PY" "$HERE/score.py" --truth "$ART/ground_truth.json" \
  --jadart-lib "$ART/clean/lib/arm64-v8a/libapp.so" --label clean \
  > "$ART/score_clean.json"
echo "== 4. run Jadart and score (obfuscated) =="
"$PY" "$HERE/score.py" --truth "$ART/ground_truth.json" \
  --jadart-lib "$ART/obf/lib/arm64-v8a/libapp.so" --label obf \
  > "$ART/score_obf.json"

echo ""
echo "== scorecard (Dart $(cat "$ART/dart_version.txt"), backend jadart) =="
"$PY" - "$ART/score_clean.json" "$ART/score_obf.json" <<'PY'
import json, sys
rows = [json.load(open(p)) for p in sys.argv[1:]]
print(f"{'build':8} {'classes':>12} {'functions':>12} {'strings':>12}")
for r in rows:
    def c(k): return f"{r[k]['recovered']}/{r[k]['total']} ({r[k]['recall_pct']}%)"
    print(f"{r['label']:8} {c('classes'):>12} {c('functions'):>12} {c('strings'):>12}")
PY
