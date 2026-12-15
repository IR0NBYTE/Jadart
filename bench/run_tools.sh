#!/bin/bash
# run_tools.sh TOOL LIB OUTDIR THREADS: decompile the whole library LIB with one tool into
# OUTDIR and print the wall time. THREADS is 1 or all. These are the commands RESULTS.md
# quotes. LIB and OUTDIR must be absolute paths.
#
# Jadart runs from this checkout's framework/ (PYTHON, default python3). Each rival runs
# only through the no-network wrapper rivals/run.sh, from an empty working folder;
# RIVALS names the folder that holds the binaries as README.md lays it out.
set -e
TOOL=$1; LIB=$2; OUT=$3; THR=$4
B=$(cd "$(dirname "$0")" && pwd)
FW=${JADART_FW:-$B/../framework}
PY=${PYTHON:-python3}
R=${RIVALS:-$B/rivals}
rm -rf "$OUT"; mkdir -p "$(dirname "$OUT")"
if [ "$THR" = 1 ]; then export GOMAXPROCS=1 RAYON_NUM_THREADS=1; JJ=1; else JJ=8; fi
t0=$(perl -MTime::HiRes=time -e 'printf "%.3f", time')
case $TOOL in
  jadart)  (cd "$FW" && $PY -m jadart export "$LIB" -o "$OUT" -t 3 -q --jobs $JJ) ;;
  jadart_dart) (cd "$FW" && $PY -m jadart export "$LIB" -o "$OUT" -t 3 -q --jobs $JJ \
             --dart) ;;
  aotopsy) $B/rivals/run.sh $R/aotopsy-1.6.0/aotopsy export-dart -lib "$LIB" \
             -out "$OUT/dart" -max 0 ;;
  dae)     $B/rivals/run.sh $R/dae-0.1.17/dae-macOS-arm64 decompile "$LIB" -o "$OUT" ;;
  flutterdec) $B/rivals/run.sh /bin/sh -c "cd $R/fd-home &&
        $R/flutterdec-alpha.4/flutterdec decompile '$LIB' -o '$OUT' \
        --adapter-backend internal --function-scope all --emit-asm \
        --max-placeholder-ifs 999999 --max-unresolved-cf 999999 \
        --max-indirect-call-ratio 1.0 --min-disassembly-ratio 0.0" ;;
  flutterdec_scope) $B/rivals/run.sh /bin/sh -c "cd $R/fd-home &&
        $R/flutterdec-alpha.4/flutterdec decompile '$LIB' -o '$OUT' \
        --function-scope all" ;;
  flutterdec_default) $B/rivals/run.sh /bin/sh -c "cd $R/fd-home &&
        $R/flutterdec-alpha.4/flutterdec decompile '$LIB' -o '$OUT'" ;;
  *) echo "unknown tool $TOOL"; exit 2 ;;
esac
t1=$(perl -MTime::HiRes=time -e 'printf "%.3f", time')
echo "WALL $TOOL threads=$THR $(echo "$t1 - $t0" | bc) s"
