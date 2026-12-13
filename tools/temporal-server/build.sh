#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 1 ]]; then
  echo "Usage: $0 PREPARED_DIRECTORY" >&2
  exit 2
fi
source_dir=$(cd "$1" && pwd)
test -f "$source_dir/sources.json"
test -d "$source_dir/server/.git"
test -d "$source_dir/sdk/.git"
cd "$source_dir/server"
GOTOOLCHAIN=go1.26.12 CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
  go build -mod=readonly -trimpath -buildvcs=true \
  -ldflags '-s -w' \
  -o "$source_dir/temporal-server" ./cmd/server
shasum -a 256 "$source_dir/temporal-server" "$source_dir/sources.json"
