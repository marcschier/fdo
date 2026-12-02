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
scripts="$(realpath "$(dirname "${BASH_SOURCE[0]}")")"
work="$(mktemp -d)"
trap 'rm -f -- "$work/peer.tar.gz" "$work"/{windows-overlay,pss-overlay}.json "$work/pss-key.go"
      rm -rf -- "$work/source"; rmdir -- "$work"' EXIT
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
build_options=()
if [[ ${GOOS:-} == windows ]]; then
    # The upstream CLI's TPM driver is Linux-only. The Windows fixture uses no TPM.
    # Only the unused CLI helper is overlaid; the peer's protocol and crypto sources stay pinned.
    python3 -c 'import json, sys; json.dump({"Replace": {sys.argv[1]: sys.argv[2]}}, sys.stdout)' \
        "$PWD/cmd/tpm.go" "$scripts/go-peer-windows-tpm.go" > "$work/windows-overlay.json"
    build_options=(-overlay "$work/windows-overlay.json")
elif [[ ${FDO_GO_PSS_KEYS:-} == 1 ]]; then
    python3 - "$work" "$scripts/go-peer-pss-keys.go" <<'PY'
import json
import sys
from pathlib import Path

work = Path(sys.argv[1])
protocol = work / "source" / "protocol"
original = protocol / "key.go"
projected = work / "pss-key.go"
source = original.read_text()
anchor = "\tkey, err := x509.ParsePKIXPublicKey(der)"
if source.count(anchor) != 1:
    raise SystemExit("Expected one exact upstream SPKI parse call")
def fixture_parser(call):
    return (
        "\tif pub.Type == RsaPssKeyType {\n"
        f"\t\tkey, err := {call}\n"
        "\t\tif err != nil {\n\t\t\treturn err\n\t\t}\n"
        "\t\tpub.key = key\n\t\treturn nil\n\t}\n"
    )

cose_anchor = "func (pub *PublicKey) parseCose() error {\n"
if source.count(cose_anchor) != 1:
    raise SystemExit("Expected one exact upstream COSE key parse method")
source = source.replace(anchor, fixture_parser("parseFixturePssSPKI(der)") + anchor)
source = source.replace(cose_anchor, cose_anchor + fixture_parser("parseFixturePssCOSEKey(pub.Body)"))
projected.write_text(source)
mapping = {str(original): str(projected), str(protocol / "fixture_pss.go"): sys.argv[2]}
(work / "pss-overlay.json").write_text(json.dumps({"Replace": mapping}))
PY
    build_options=(-overlay "$work/pss-overlay.json")
fi
# Fetch dependencies for the CLI, not every module in its workspace graph.
# Hosted runners have reported HTTP/2 stream resets from the Go module services.
GODEBUG="${GODEBUG:+$GODEBUG,}http2client=0" go list "${build_options[@]}" -mod=readonly -deps ./cmd >/dev/null
GODEBUG="${GODEBUG:+$GODEBUG,}http2client=0" go mod verify
GOPROXY=off go build "${build_options[@]}" -mod=readonly -trimpath -o "$output" ./cmd
