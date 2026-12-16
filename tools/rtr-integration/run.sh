#!/bin/sh
# Use the same local parser image as the router integration lab.
set -eu
if [ "$#" -ne 1 ]; then
    echo "Usage: $0 /path/to/rust-irrd" >&2
    exit 2
fi
dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
binary=$(realpath -- "$1")
test -f "$binary" && test -x "$binary" || {
    echo "Expected an executable Linux rust-irrd binary at $binary" >&2
    exit 1
}
exec docker run --rm --pull never --network none --read-only \
    --cap-drop ALL --security-opt no-new-privileges --user 65534:65534 \
    --cpus 1 --memory 380m --memory-swap 380m --pids-limit 64 \
    --tmpfs /tmp:rw,nosuid,nodev,noexec,mode=1777,size=64m \
    --mount "type=bind,src=$binary,dst=/registry,readonly" \
    --mount "type=bind,src=$dir/check.py,dst=/check.py,readonly" \
    rirrd-router-tools:local python3 -u /check.py
