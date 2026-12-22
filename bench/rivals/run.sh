#!/bin/bash
# run.sh BINARY ARGS...: a rival's binary with no network, from an empty working folder
# removed afterwards. Output paths should be absolute.
#
# macOS: sandbox-exec with the profile beside this script. Linux: a network namespace of
# its own, whose only interface is a loopback that is down (unshare, from util-linux).
# Where neither can be had nothing is run at all, and the exit status is 126 (#599).
H=$(cd "$(dirname "$0")" && pwd)
W=$(mktemp -d "${TMPDIR:-/tmp}/rival.XXXXXX") || exit 1
trap 'rm -rf "$W"' EXIT

refuse() { echo "run.sh: $1; not running $2" >&2; exit 126; }

case $(uname -s) in
Darwin)
  cd "$W" && sandbox-exec -f "$H/nonet.sb" "$@" ;;
Linux)
  # With a user namespace of its own (-r) even root cannot step back into the network it
  # left. A machine that allows no such namespace may still let root make the other alone.
  if unshare -r -n true 2>/dev/null; then NS=(unshare -r -n)
  elif unshare -n true 2>/dev/null; then NS=(unshare -n)
  else refuse "no network namespace here (unshare -r -n and unshare -n both fail)" "$1"
  fi
  OUT=$(readlink /proc/self/ns/net) && [ -n "$OUT" ] ||
    refuse "cannot tell which network this is" "$1"
  # Said by the kernel from the inside, not taken from unshare's exit status.
  cd "$W" && "${NS[@]}" /bin/sh -c '
    IN=$(readlink /proc/self/ns/net)
    if [ -z "$IN" ] || [ "$IN" = "$0" ]; then
      echo "run.sh: still in the network of this machine; not running $1" >&2
      exit 126
    fi
    exec "$@"' "$OUT" "$@" ;;
*)
  refuse "no way to deny the network on $(uname -s)" "$1" ;;
esac
