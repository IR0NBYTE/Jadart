#!/bin/bash
# run.sh BINARY ARGS...: a rival's binary with no network (macOS sandbox-exec, the
# profile beside this script), from an empty working folder removed afterwards.
# Output paths should be absolute.
H=$(cd "$(dirname "$0")" && pwd)
W=$(mktemp -d "${TMPDIR:-/tmp}/rival.XXXXXX") || exit 1
trap 'rm -rf "$W"' EXIT
cd "$W" && sandbox-exec -f "$H/nonet.sb" "$@"
