#!/bin/sh
# Checks the TLA+ model with an already installed everystate. Downloads nothing.
#   EVERYSTATE=/path/to/everystate formal/check.sh   (default: everystate on PATH)
set -eu

EVERYSTATE=${EVERYSTATE:-everystate}
if ! command -v "$EVERYSTATE" > /dev/null 2>&1; then
  echo "everystate not found: install it or set EVERYSTATE to its path" >&2
  exit 2
fi
cd "$(dirname "$0")/tla"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Like TLC, everystate exits 0 when no error is found and 12 when an invariant is violated.
run() {
  name=$1 expected=$2 marker=$3
  status=0
  "$EVERYSTATE" -workers 1 -config "$name.cfg" LedgerIndependence.tla > "$work/$name.out" 2>&1 || status=$?
  if [ "$status" -ne "$expected" ] || ! grep -q "$marker" "$work/$name.out"; then
    echo "FAIL: $name.cfg exited $status, expected $expected with '$marker'"
    cat "$work/$name.out"
    exit 1
  fi
  echo "PASS: $name.cfg: $marker"
}

run Fixed 0 "No error has been found"
run Upstream 12 "Invariant Independence is violated"
run Witness 12 "Invariant NoDeepState is violated"
