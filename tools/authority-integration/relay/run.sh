#!/bin/sh
# Require a prebuilt, trusted, local Exim test image. Never pull or publish.
set -eu
if [ "$#" -lt 2 ] || [ "$#" -gt 3 ]; then
    echo "Usage: $0 RUST_IRRD_BINARY LOCAL_IMAGE [--debian13-python]" >&2
    exit 2
fi
binary=$(realpath -- "$1")
test -x "$binary"
image=$(docker image inspect --format '{{.Id}}' "$2")
base=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
run() {
    docker run --rm --pull=never --network none --read-only --user Debian-exim \
        --security-opt no-new-privileges --cap-drop ALL --memory 256m --cpus=1 \
        --pids-limit 64 "$@"
}
uid=$(run --entrypoint id "$image" -u)
gid=$(run --entrypoint id "$image" -g)
test "$uid" -gt 0
test "$gid" -gt 0
case "${3-}" in
    '') set -- ;;
    --debian13-python)
        # Offline fallback for a matching, trusted Debian 13 Exim image
        # without Python. Expose only the interpreter and its system library.
        arch=$(dpkg-architecture -qDEB_HOST_MULTIARCH)
        set -- --mount 'type=bind,source=/usr/bin/python3.13,target=/usr/bin/python3,readonly' \
          --mount 'type=bind,source=/usr/lib/python3.13,target=/usr/lib/python3.13,readonly' \
          --mount "type=bind,source=/usr/lib/$arch/libexpat.so.1,target=/usr/lib/$arch/libexpat.so.1,readonly"
        ;;
    *) echo 'Unknown runtime option' >&2; exit 2 ;;
esac
run "$@" --tmpfs "/scratch:uid=$uid,gid=$gid,size=48m,mode=0700,noexec,nosuid,nodev" \
    --workdir /scratch --mount "type=bind,source=$base,target=/lab,readonly" \
    --mount "type=bind,source=$binary,target=/candidate,readonly" \
    --entrypoint /usr/bin/python3 "$image" -IBu /lab/case.py
