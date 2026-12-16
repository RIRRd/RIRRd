#!/bin/sh
# This creates a disposable Exim fixture, never a host MTA or published port.
set -eu
base=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
binary=$(realpath -- "$1")
test -x "$binary"
image=$(docker build -q "$base")
identity() {
    docker run --rm --network none --cap-drop ALL --read-only --security-opt no-new-privileges "$image" id "$1"
}
uid=$(identity -u)
gid=$(identity -g)
test "$uid" -gt 0
test "$gid" -gt 0
docker run --rm --network none --read-only --security-opt no-new-privileges --cap-drop ALL \
    --memory 420m --pids-limit 48 --cpus=1 \
    --tmpfs "/scratch:uid=$uid,gid=$gid,size=96m,mode=0700,noexec,nosuid,nodev" \
    --mount "type=bind,source=$binary,target=/bin/candidate,readonly" \
    --mount "type=bind,source=$base/lab.conf,target=/fixture.conf,readonly" \
    --mount "type=bind,source=$base/case.py,target=/case.py,readonly" \
    "$image" python3 -IBu /case.py

# Reuse the same tested image. Neither test joins the host network.
sh "$base/relay/run.sh" "$binary" "$image"
