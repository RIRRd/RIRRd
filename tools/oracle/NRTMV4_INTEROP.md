# Consuming signed IRRd 4.5.6 publications

[check_nrtm4.py](check_nrtm4.py) runs the upstream publisher against an empty
PostgreSQL database. It passes the original signed notifications and compressed
files to the Rust CLI and compares the resulting public objects to IRRd's SQL
records. Each run generates new signing keys, session IDs and databases.

## Run the isolated check

Use Python 3.11+, Docker on Linux and an executable Linux `rust-irrd` compatible
with the Debian Bookworm reference image. The candidate must be readable and
executable by the unprivileged container user. Run from the repository root.

```sh
python3 -B tools/oracle/check_nrtm4.py \
  --binary target/release/rust-irrd \
  --image rirrd-456-check-reference:latest
```

The check expects the three images to be available locally. It performs no
builds or pulls. If preparing images on a separate connected machine, use the
[oracle's version pins](oracle_release.py) and the [Compose file](compose.yaml).

```sh
export IRRD_ORACLE_VERSION=4.5.6
export IRRD_ORACLE_REVISION=9ed2efcd952c34b60cacd4b24c0df06f60774e32
docker compose -p rirrd-456-check -f tools/oracle/compose.yaml build reference
docker compose -p rirrd-456-check -f tools/oracle/compose.yaml pull postgres redis
```

The runner checks the image labels and installed IRRd version. PostgreSQL,
Redis and the reference container share one Docker `--network none` namespace
with only loopback. No ports are published. All three containers have read-only
root filesystems, unprivileged users and a combined memory limit of 640 MiB.
The only host mounts are the read-only candidate binary and test script. Test
data and keys stay in tmpfs. Containers auto-remove on exit and have independent
timeouts. A successful run exits zero and prints six `PASS` lines.

## What the check proves

The test applies upstream migrations, writes synthetic `TEST` records through
IRRd's `DatabaseHandler` and calls `NRTM4ServerWriter` against the committed
journal. It checks each notification against the publisher's SQL session and
version, verifies its ES256 signature and hashes every referenced file.

| Publication | Signing key | Changes | Current objects |
| --- | --- | --- | --- |
| Session 1, v1 | A announces B | Snapshot with an aut-num, AS-set, IPv4 and IPv6 route | 4 |
| Session 1, v2 | A announces B | Rename the aut-num, add an aut-num and IPv4 route, remove the IPv6 route | 5 |
| Session 1, v3 | B | Change AS-set membership, add an IPv6 route, remove the first IPv4 route | 6 |
| Session 2, v1 | B | Reset the source and publish two new objects | 2 |

The candidate runs `source verify-nrtm4` and `source apply-nrtm4`. Each
accepted transition is checked in new processes using `source status`,
`database verify` and `export snapshot --public`. The persisted session and
version must match IRRd, both non-v4 serials must stay unset and the public
objects must match IRRd after parsing. Incremental updates, two-delta catch-up
and fresh bootstrap at v3 must yield byte-identical exports.

A wrong bootstrap key, altered signature, damaged second delta, older version,
retired signer and retired session must all be rejected. After the damaged
delta, the first snapshot must still be intact and the original signer must
still be usable. Repeating the current notification must apply zero records.

This checks file interoperability with the upstream publisher. It bypasses
update authentication, HTTP transport and scheduling. The separate
`scheduled_https_bootstraps_retries_rotates_and_resumes` test in
[mirror_v4.rs](../../src/mirror_v4.rs) exercises the scheduler over local HTTPS.

## Recorded run

Two consecutive runs on 15 December 2026 passed all six checks with fresh
sessions. Each generated four signed notifications, two gzip snapshots and two
gzip deltas containing seven journal operations in total.

- IRRd 4.5.6 revision `9ed2efcd952c34b60cacd4b24c0df06f60774e32`
- Reference image ID `sha256:22e1d6cb11b843c1bfbd454474cd040459e66626496020797eac7aba8a9453a7`
- Candidate SHA-256 `98179a5f8ee350b39b2a5c69fe40f0698d790f70cae8c0766788b049e9f1ed18`

For the opposite direction, see the [Rust publisher and IRRd consumer
check](../../docs/operations/NRTMV4_PUBLISHER.md#repeatable-verification).
