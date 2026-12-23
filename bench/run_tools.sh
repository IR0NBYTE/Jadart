#!/bin/bash
# run_tools.sh TOOL LIB OUTDIR THREADS: decompile the whole library LIB with Jadart into
# OUTDIR and print the wall time. TOOL is jadart, or jadart_dart for `export --dart`.
# THREADS is 1 or all. These are the commands RESULTS.md quotes. LIB and OUTDIR must be
# absolute paths.
#
# Jadart runs from this checkout's framework/, or from JADART_FW. PYTHON names the
# python3 to use.
set -e
TOOL=$1; LIB=$2; OUT=$3; THR=$4
B=$(cd "$(dirname "$0")" && pwd)
FW=${JADART_FW:-$B/../framework}
PY=${PYTHON:-python3}
rm -rf "$OUT"; mkdir -p "$(dirname "$OUT")"
if [ "$THR" = 1 ]; then JJ=1; else JJ=8; fi
t0=$(perl -MTime::HiRes=time -e 'printf "%.3f", time')
case $TOOL in
  jadart)  (cd "$FW" && $PY -m jadart export "$LIB" -o "$OUT" -t 3 -q --jobs $JJ) ;;
  jadart_dart) (cd "$FW" && $PY -m jadart export "$LIB" -o "$OUT" -t 3 -q --jobs $JJ \
             --dart) ;;
  *) echo "unknown tool $TOOL"; exit 2 ;;
esac
t1=$(perl -MTime::HiRes=time -e 'printf "%.3f", time')
echo "WALL $TOOL threads=$THR $(echo "$t1 - $t0" | bc) s"
