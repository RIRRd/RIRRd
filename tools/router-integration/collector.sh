#!/bin/sh
# The only interface should be loopback. Do not expose the test BGP session.
set -eu
cd "$(dirname "$0")/../.."
exec docker run --rm --pull never --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges --user 65534:65534 --cpus 1 \
  --memory 380m --memory-swap 380m --pids-limit 64 --tmpfs /tmp:rw,nosuid,nodev,mode=1777,size=64m \
  -v "$PWD/target/release/rust-irrd:/registry:ro" \
  -v "$PWD/tools/router-integration/collector.py:/collector.py:ro" \
  rirrd-router-tools:local python3 /collector.py
