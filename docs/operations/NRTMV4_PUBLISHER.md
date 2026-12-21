# Publishing signed NRTMv4 files

`source publish-nrtm4` creates one local publication for one configured
source. It opens an existing offline redb and makes no outbound connections.
Use a dedicated offline copy or an independently maintained mirror. A running
daemon holds the database lock. No daemon task, HTTP route, automatic upload
or configuration change is enabled by this command.

Use a local authority with a committed publication serial or an unfiltered
NRTMv3 mirror with retained journal entries. Snapshot-only, class-filtered and
NRTMv4 client sources have no complete local change journal for this exporter.
A source's mode and name must stay fixed for its publication root.

## First publication

Create a dedicated empty root on a local filesystem that supports durable
atomic rename. Keep private keys, the database and configuration elsewhere.
The example assumes a fresh path and a Linux account dedicated to publishing.

```sh
umask 077
mkdir -m 0700 ./test-feed
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ./a.pem
openssl pkey -in ./a.pem -pubout -out ./a.pub
rust-irrd --config offline.toml source publish-nrtm4 \
  --source TEST --directory ./test-feed --private-key ./a.pem
```

Keep the unencrypted PKCS#8 PEM owner-only. The publisher rejects symlinks
and hard links for key files. On Unix, group or world writable publication
directories and group or world accessible signing keys are rejected. Restrict
write access to the publisher and protect the entire parent path.

Serve **only** `test-feed/public/` at a dedicated HTTPS location. Arrange
read access for your static server, for example with a read-only bind mount of
that subdirectory. Preserve gzip bytes verbatim and disable automatic content
encoding and decompression. Revalidate `update-notification-file.jose` on each
poll. It contains relative file names with SHA-256 hashes. Supply `a.pub` to
clients independently through a trusted channel.

Run the command after updates and while idle, for example every five minutes
on an offline mirror. Every successful invocation refreshes the signed
timestamp. Notifications expire after 24 hours. Unchanged sources keep the
same version. JSON output reports the source serial, NRTMv4 session and
version, new snapshot object count when generated, changes, advertised deltas
and retired or removed files. Monitor failures and notification age.

## Rotation and recovery

1. Generate a second P-256 key pair outside the root. Keep signing with
   `--private-key ./a.pem` and add `--next-public-key ./b.pub` to advertise
   the successor. Subsequent refreshes preserve this announcement.
2. Allow clients to fetch it before switching. Check their committed next key.
   Use `--withdraw-next-key` with the old signer to cancel before handover.
3. Switch to `--private-key ./b.pem`. Distribute `b.pub` independently to new
   clients. Retired keys cannot return, even when starting a new session.

The root holds a writer lock, a private checksummed `publisher.json` and
temporary files. Back up the whole publication tree consistently while idle.
Keep keys in separate private backups. The checksum detects accidental damage.
The publisher also verifies the checkpoint's original signature and every
active compressed file on each normal run.

The command streams a single consistent public view into private gzip files,
checks the signed transition, flushes the immutable data to storage and
atomically replaces the private checkpoint before replacing the public
notification. On Unix the files and destination directories are synced.
After an interruption rerun the same command. A saved checkpoint can finish
an interrupted notification replacement. A missing data file or hash
mismatch blocks normal publishing. Investigate the source, key and filesystem
before using `--new-session` to generate a replacement signed snapshot.

A journal gap or lost overlap starts a fresh session. Serial regression or
reuse with a conflicting journal entry fails closed. The cursor check compares
the last published journal entry and cannot detect every database substitution
with an identical entry. Use `--new-session` after a manual restore, rebase or
import that could reuse history. Retain the latest trusted publisher state.
If that state is lost or damaged, stop and recover a consistent backup before
resuming. A new session still requires an authorized signer.

## Bounds and retention

- The publisher streams public records and strips sensitive attributes using
  the shared public renderer. It publishes the complete registered source,
  independently of query-time ROV filters. Published records use the
  [NRTMv4 reader's source limits](../RUNBOOK.md#nrtmv4-verification-and-mirroring).
  The file budget is `max_snapshot_bytes`.
- A lagging snapshot refreshes after four hours by default. Set
  `--snapshot-interval-seconds` between 3600 and 86400 or request
  `--refresh-snapshot`. A fresh bootstrap has at most 63 deltas after its
  snapshot. The publisher refreshes earlier to keep its cumulative byte
  budget. A current snapshot is immutable.
- Deltas covered by a snapshot age out after 24 hours. At most 511 deltas
  are advertised to fit the remote client's file budget. The newest delta
  remains advertised because IRRd 4.5.6 can otherwise skip a newer snapshot
  when no delta is visible in the same session.
- An unreferenced data file gets at least another 24 hours after retirement
  for in-flight readers. Cleanup runs after successful notification replacement.
  Allow room for old snapshots, retained deltas and a staged replacement.

## Repeatable verification

```sh
cargo test --locked --bin rust-irrd nrtm4_publish
python3 -B tools/oracle/check_nrtm4.py --binary target/release/rust-irrd --rust-publisher
```

Use the [local oracle image prerequisites](../../tools/oracle/NRTMV4_INTEROP.md).
The second command mounts the additional read-only consumer fixture and runs
IRRd 4.5.6's unmodified `NRTM4Client` with PostgreSQL and Redis. It uses
`file://` in the isolated lab. This checks the file protocol independently of
HTTPS deployment, live peer scheduling and filesystem power-loss behavior.

On 16 December 2026, twelve Rust tests passed, including abrupt subprocess
exit before and after the private checkpoint. Eight downstream IRRd scenarios
passed with both an unfiltered mirror and a maintainer-authenticated local
authority. The lab verified redaction, replay, signature rotation, interrupted
publication recovery, rejection and rollback of a damaged second delta,
two-delta catch-up, fresh bootstrap, snapshot refresh, session rollover and
contact creation and deletion. It compared persisted SQL objects and trust
state after reopening the consumer. The reverse direction also passed all
six checks.
