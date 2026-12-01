#!/usr/bin/env bash
# Copyright (c) marcschier. Licensed under the MIT License.

set -euo pipefail

if [[ $# < 1 || $# > 2 ]]; then
    echo "Usage: run-go-peer.sh <artifact directory> [--fdo11-di|--fdo11-di-reverse|--fdo11-di-cose-reverse|--fdo11-to0|--fdo11-to0-reverse|--fdo11-to0-rsa-reverse|--fdo11-to0-rsa-chain-reverse|--fdo11-to1|--fdo11-to1-reverse|--fdo11-reuse|--fdo11-replace|--fdo11-replace-gcm256|--fdo11-replace-asym|--fdo11-replace-dh|--fdo11-replace-reverse|--fdo11-replace-mixed-reverse|--fdo11-replace-rsa-reverse]" >&2
    exit 2
fi
case "${2:-}" in
    ''|--fdo11-di|--fdo11-di-reverse|--fdo11-di-cose-reverse|--fdo11-to0|--fdo11-to0-reverse|--fdo11-to0-rsa-reverse|--fdo11-to0-rsa-chain-reverse|--fdo11-to1|--fdo11-to1-reverse|--fdo11-reuse|--fdo11-replace|--fdo11-replace-gcm256|--fdo11-replace-asym|--fdo11-replace-dh|--fdo11-replace-reverse|--fdo11-replace-mixed-reverse|--fdo11-replace-rsa-reverse) ;;
    *) echo "Unsupported peer fixture mode." >&2; exit 2 ;;
esac

inputs="$(realpath "$1")"
shift
scripts="$(realpath "$(dirname "${BASH_SOURCE[0]}")")"
if [[ ! -x "$inputs/fdo-go-peer" || ! -f "$inputs/probe/Fdo.PeerProbe.dll" ]]; then
    echo "The prepared peer or .NET probe is missing." >&2
    exit 2
fi

runtime=mcr.microsoft.com/dotnet/runtime@sha256:f4ee1b92a00425ca1fabc7fb25c9819a7a5ea0f36342e37e4998b582eb57b8c7
"${CONTAINER_ENGINE:-docker}" run --rm --platform linux/amd64 --network none --read-only \
    --cap-drop ALL --security-opt no-new-privileges --pids-limit 128 --memory 1g \
    --user 65534:65534 --tmpfs /scratch:rw,noexec,nosuid,nodev,size=64m,mode=1777 \
    --mount "type=bind,source=$inputs,target=/inputs,readonly" \
    --mount "type=bind,source=$scripts/peer-exchange.sh,target=/peer-exchange.sh,readonly" \
    --entrypoint /usr/bin/timeout "$runtime" --kill-after=5s 70s /bin/bash /peer-exchange.sh "$@"
