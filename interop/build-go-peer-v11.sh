#!/usr/bin/env bash
# Copyright (c) marcschier. Licensed under the MIT License.

set -euo pipefail

revision=65061850e1c91a2cfe83c2dea748989a7e70c110
archive_sha=f0257d51156bcd1fbb0cb629f35d52539f4972c1d3b17c56408817a3b42b441a
if [[ $# != 1 || "$(GOTOOLCHAIN=local go env GOVERSION)" != go1.26.10 ]]; then
    echo "Usage: build-go-peer-v11.sh <output-binary> (Go 1.26.10 required)" >&2
    exit 2
fi

output="$(realpath -m "$1")"
work="$(mktemp -d)"
trap 'rm -f -- "$work/peer.tar.gz"; rm -rf -- "$work/source"; rmdir -- "$work"' EXIT
mkdir -p "$(dirname "$output")" "$work/source"
curl --fail --silent --show-error --location --max-time 60 \
    "https://codeload.github.com/fido-device-onboard/go-fdo/tar.gz/$revision" -o "$work/peer.tar.gz"
printf '%s  %s\n' "$archive_sha" "$work/peer.tar.gz" | sha256sum --check
tar --extract --gzip --file "$work/peer.tar.gz" --directory "$work/source" --strip-components=1
cd "$work/source"

export GOTOOLCHAIN=local CGO_ENABLED=0
GOWORK=off go work init
export GOWORK="$work/source/go.work"
go work use -r .
cd examples
# Fetch dependencies for the CLI, not every module in its workspace graph.
# Hosted runners have reported HTTP/2 stream resets from the Go module services.
GODEBUG="${GODEBUG:+$GODEBUG,}http2client=0" go list -mod=readonly -deps ./cmd >/dev/null
GODEBUG="${GODEBUG:+$GODEBUG,}http2client=0" go mod verify
GOPROXY=off go build -mod=readonly -trimpath -o "$output" ./cmd
