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

The `--rust-daemon` option runs [nrtm4_daemon_case.py](nrtm4_daemon_case.py)
against the [scheduled publication](../../docs/operations/NRTMV4_PUBLISHER.md#scheduled-publication)
of a running daemon. First IRRd's own `NRTM4ServerWriter`, `ROAImportRunner` and
`ScopeFilterUpdateRunner` publish a sequence of steps. The daemon publishes the
same sequence, and every version must hold the same records. IRRd's
`NRTM4Client` then follows changes, RPKI data and a key rotation in the running
daemon, 48 kills with changes waiting, and a source loaded again. A second
reader checks every notification and all its files in between.

One difference is deliberate and not part of the sequence: IRRd announces the
deletion of an object which was hidden already, and the daemon does not.

## NRTMv3 mirror and reload

The same lab and `--nrtm3-reload` run [nrtm3_reload_case.py](nrtm3_reload_case.py).
A running daemon mirrors IRRd over NRTMv3: IRRd's WHOIS server answers from its
journal, and the daemon reads the files of IRRd's export through
[`[imports.TEST]`](../../docs/operations/SCHEDULED_IMPORTS.md) `file://` URLs.
Objects and serial must equal IRRd's after each load, and stay as they were otherwise.

| Part | IRRd | Daemon |
| --- | --- | --- |
| Empty, no `base_serial` | Export, then adds, modifications, deletions | Loads the export once and follows |
| Stopped | Changes, journal expiry, more changes | Gets the range error, reloads once, follows later changes |
| Stopped | The same, with an older and then a truncated export published | `snapshot-outdated`, then `snapshot-rejected`, data and serial kept; recovers with the good export |
| Ahead | Source loaded again, serials start lower | Four failed polls, no download |

IRRd 4.5.6 answers a `-g` query which it cannot serve with these lines:

```text
%% ERROR: Serials <first wanted> - <oldest kept> do not exist
%% ERROR: Serials <newest> - <first wanted> do not exist
```

IRRd only expires entries which are at least two days old. The case therefore
moves the journal timestamps into the past and then calls IRRd's
`expire_journal`, the function behind `irrd_expire_journal`. The reload after
the serials restarted needs an hour of such answers and is not run here.

## Repeat the public RIPE test

Run this separately from the isolated oracle. Use a private empty directory
on a scratch volume with a generous reserve, a dedicated non-root account
and a trusted binary. This imports millions of objects. Do not reuse a
production configuration, database, signing key or listening service.
Limit the job's CPU, memory and I/O relative to the serving workload.
Monitor free space on both the database volume and temporary filesystem.
The full import and index scan can each take many minutes.

Review the [operator's NRTMv4 documentation](https://docs.db.ripe.net/RIPE-Database-Mirror/Near-Real-Time-Mirroring-v4/)
and independently validate the current RIPE P-256 public key. The qualification
used the [RIPE key distribution endpoint](https://ftp.ripe.net/ripe/dbase/nrtmv4/nrtmv4_public_key.txt).
Save the trusted key as `ripe-public.pem`. Never trust a replacement key
simply because a notification advertises it.

~~~sh
(
set -eu
umask 077
test -s ripe-public.pem
test ! -e trial.toml
test ! -e trial.redb
cat >trial.toml <<'TOML'
database = "trial.redb"
database_cache_mib = 1536
listen = "127.0.0.1:19633"
worker_threads = 2
max_blocking_threads = 4
max_connections = 8
io_timeout_seconds = 30
sources = ["RIPE"]
max_snapshot_bytes = 8589934592
TOML
rust-irrd --config trial.toml config check
url=https://nrtm.db.ripe.net/nrtmv4/RIPE/update-notification-file.jose
sync_ripe() {
    rust-irrd --config trial.toml source sync-nrtm4 --source RIPE \
        --notification-url "$url" --timeout-seconds 1200 "$@"
}
sync_ripe --public-key ripe-public.pem > bootstrap.json
rust-irrd --config trial.toml database verify > before.json
for run in 1 2 3; do
    sleep 85
    sync_ripe > "follow-$run.json"
done
rust-irrd --config trial.toml database verify > after.json
python3 - <<'PY'
import json
from pathlib import Path

def load(name):
    return json.loads(Path(name + ".json").read_text())

start = load("bootstrap")
steps = [load(f"follow-{n}") for n in (1, 2, 3)]
if start["source"] != "RIPE" or not start["replaced_snapshot"]:
    raise SystemExit("Missing RIPE bootstrap")
if min(load("before")["objects"], load("after")["objects"]) <= 0:
    raise SystemExit("Empty registry")
previous = start
for item in steps:
    if (item["source"] != start["source"] or
        item["session_id"] != start["session_id"] or
        item["replaced_snapshot"] or item["version"] < previous["version"]):
        raise SystemExit("Inspect session change, rebase or version regression")
    previous = item
if steps[-1]["version"] == steps[0]["version"] or not any(
    row["records"] for row in steps[1:]
):
    raise SystemExit("No later changes observed. Extend the follow window")
print("Verified signed incremental updates", start["version"], previous["version"])
PY
)
~~~

The first command downloads and applies the current chain. To reproduce
a specific point in time, retain the signed notification and its original
compressed files instead. Use `source verify-nrtm4` to check each file and
`source apply-nrtm4` with a repeated `--file` argument in version order.
Use the trusted key for bootstrap only. The follow requests exercise trust
persisted in the database. A quiet stream is inconclusive. A legitimately
changed session requires inspection and a fresh test window. Never force
the prior serial into a new session.

The [beta.6 measurements](../../docs/compatibility/BETA6_QUALIFICATION.md)
used a retained signed chain for the initial transaction and direct HTTPS
for catch-up, with a separate observer validating new notifications and
latest delta digests. Its large import cache was a temporary lab setting.
Size the cache and total memory limit separately.
