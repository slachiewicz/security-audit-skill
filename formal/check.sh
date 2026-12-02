#!/bin/sh
# Checks the TLA+ model with an already installed TLC. Downloads nothing.
#   TLA2TOOLS=/path/to/tla2tools.jar formal/check.sh
set -eu

: "${TLA2TOOLS:?set TLA2TOOLS to the path of tla2tools.jar}"
cd "$(dirname "$0")/tla"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# TLC exits 0 when no error is found and 12 when an invariant is violated.
run() {
  name=$1 expected=$2 marker=$3
  status=0
  java -XX:+UseParallelGC -cp "$TLA2TOOLS" tlc2.TLC -workers 1 -metadir "$work/$name" \
    -config "$name.cfg" LedgerIndependence.tla > "$work/$name.out" 2>&1 || status=$?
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
