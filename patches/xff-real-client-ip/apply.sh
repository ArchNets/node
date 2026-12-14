#!/usr/bin/env bash
# Apply the real-client-IP patch to an xray-core checkout and run the tests.
#   bash apply.sh /path/to/xray-core
set -euo pipefail

REPO="${1:-}"
if [[ -z "$REPO" ]]; then
  echo "usage: bash apply.sh /path/to/xray-core" >&2
  exit 2
fi

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

python3 "$HERE/patch_headers.py" "$REPO"
cp "$HERE/xff_cdn_test.go" "$REPO/common/protocol/http/xff_cdn_test.go"

cd "$REPO"
gofmt -l common/protocol/http/ || true
go build ./common/protocol/http/
go test ./common/protocol/http/ -run 'XForwardedFor' -v
