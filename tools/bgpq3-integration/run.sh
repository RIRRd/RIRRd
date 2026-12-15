#!/bin/sh
# Only the candidate, lab files and an authenticated Debian archive are mounted.
set -eu
if [ "$#" -ne 2 ]; then
    echo "Usage: $0 /path/to/rust-irrd /path/to/bgpq3_0.1.36.1-1_amd64.deb" >&2
    exit 2
fi
base=$(realpath "$(dirname "$0")")
daemon=$(realpath "$1")
package=$(realpath "$2")
test -f "$daemon" && test -x "$daemon" || { echo "Missing executable" >&2; exit 2; }
test -f "$package" || { echo "Missing package" >&2; exit 2; }
image=${RIRRD_BGPQ3_IMAGE:-rirrd-router-tools:local}
exec docker run --rm --pull=never --network=none --read-only \
    --user 65534:65534 --cap-drop=ALL --security-opt=no-new-privileges \
    --pids-limit=48 --ulimit nofile=256:256 --memory=256m --memory-swap=256m --cpus=0.5 \
    --tmpfs /tmp:rw,nosuid,nodev,noexec,size=64m,mode=1777 \
    --tmpfs /client:rw,nosuid,nodev,exec,size=4m,mode=0700,uid=65534,gid=65534 \
    --mount "type=bind,src=$base,dst=/lab,readonly" \
    --mount "type=bind,src=$daemon,dst=/rust-irrd,readonly" \
    --mount "type=bind,src=$package,dst=/fixture.deb,readonly" \
    --entrypoint /usr/bin/timeout "$image" \
    --kill-after=2s 45s python3 -I -B -u /lab/check.py
