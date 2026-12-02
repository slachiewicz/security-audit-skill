#!/bin/sh
# Builds audit-tool for this machine into bin/audit-tool beside this script.
# Needs Go 1.27 or later. Downloads nothing. Run it again after every update
# of the skill; a run of the skill needs only the binary, not Go.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
export GOTOOLCHAIN=local GOFLAGS=-mod=readonly GOPROXY=off

if ! command -v go >/dev/null 2>&1; then
  echo "install.sh: Go 1.27 or later is required to build audit-tool" >&2
  exit 1
fi

# Refuse sources that no longer match the digest they ship with.
go -C "$here/audit-tool" test -count=1 -run '^TestSourceHash$' . >/dev/null || {
  echo "install.sh: audit-tool/SOURCE-HASH does not match the sources" >&2
  exit 1
}

mkdir -p "$here/bin"
go -C "$here/audit-tool" build -trimpath -o "$here/bin/audit-tool" .

want=$(cat "$here/audit-tool/SOURCE-HASH")
got=$("$here/bin/audit-tool" version)
if [ "$want" != "$got" ]; then
  echo "install.sh: built binary reports $got, expected $want" >&2
  exit 1
fi
echo "installed $here/bin/audit-tool ($got)"
