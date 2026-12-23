# Publishing signed NRTMv4 files

There are two ways to publish a source as an NRTMv4 server:

- [From the running daemon](#scheduled-publication), on a timer, as IRRd does.
  Use this unless you have a reason not to.
- [With a command](#offline-publication), on a stopped or copied database.

Both write the same files. RIRRd does not serve them: any HTTPS server can.

## Scheduled publication

```toml
[nrtm4_publish.EXAMPLE]
directory = "/var/lib/rust-irrd/nrtm4/EXAMPLE"
private_key = "/etc/rust-irrd/nrtm4-example.pem"
next_private_key = "/etc/rust-irrd/nrtm4-example-next.pem"
```

| Key | IRRd setting | Meaning |
| --- | --- | --- |
| `directory` | `nrtm4_server_local_path` | Existing directory for this source alone. The files to serve are in `public/` inside it. |
| `private_key` | `nrtm4_server_private_key` | PEM file with the P-256 signing key, not the key itself. |
| `next_private_key` | `nrtm4_server_private_key_next` | PEM file of the next key. It may be absent: the next key is announced once the file exists. |
| `interval_seconds` | none, 60 in IRRd | Time between two publications, 60 to 43,200 seconds. The default is 60. |
| `snapshot_interval_seconds` | `nrtm4_server_snapshot_frequency` | Age at which a snapshot is replaced if there were changes, 3,600 to 86,400 seconds. The default is 14,400. |
| `min_free_bytes` | none | Free space a publication must leave on the file system, 1 MiB to 1 PiB. The default is 2 GiB. |

Nothing is published until a source is listed. Paths are absolute. The source
needs a complete journal: an authoritative source, or an NRTMv3 mirror without
a class filter or `allow_serial_gaps`. NRTMv4 mirrors and compact databases are
refused. `config check` and startup reject unusable directories and keys.
Changes to these settings apply on [`SIGHUP`](../RUNBOOK.md#signals), and the
session continues. Changes to the key files need no signal.

```sh
umask 077
mkdir -p /var/lib/rust-irrd/nrtm4/EXAMPLE
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out nrtm4-example.pem
openssl pkey -in nrtm4-example.pem -pubout -out nrtm4-example.pub
```

Give both to the account of the daemon. A key file must belong to root or to
the owner of the directory, have mode 0600 or 0400, have one hard link, not be
a symlink, and lie outside the publication directory. Give clients the public
key through a channel they trust, and the HTTPS address of
`public/update-notification-file.jose`. Serve `public/` only, without changing
the compression, and let caches revalidate the notification.

### What a delta contains

Every version follows from the durable journal. Its delta holds the journal
entries since the previous version in order. If nothing changed for readers,
there is no new version and only the signed time is renewed.

As in IRRd, objects which RIRRd hides from public queries are left out, by the
same [policy as in exports](SCHEDULED_EXPORTS.md#hidden-objects): origin
validation if `rpki_rov_filter` is on, scope, and route preference. Suspended
objects are not published. An object which becomes hidden is deleted in the
next delta, and added when it becomes visible again. IRRd does this through its
journal. RIRRd compares a private list of published keys with the present view.
Two details differ from IRRd:

- With `rpki_rov_filter` off, invalid routes are published. IRRd hides them
  once RPKI is enabled.
- IRRd announces the deletion of an object which was hidden already. RIRRd does
  not, because readers never had it.

While the filter is on and no current RPKI data is loaded, publication waits
and the existing files stay. Credentials are removed as in public answers.

### Sessions

A session continues over restarts and crashes. RIRRd starts a new one, with a
fresh snapshot which makes every client load the source again, if it cannot
prove that the next delta continues what clients have:

- the journal no longer holds the changes since the last publication: it keeps
  4,096 per source, so a very long stop or a very large batch ends a session;
- the source was loaded again, or the database was restored to an older or a
  different state;
- a published file, the private state or the list of keys is missing or
  damaged, or was restored or copied from elsewhere;
- hiding of objects was switched on or off for the source.

The log then has `NRTMv4 session could not continue; a new one was published`
with the reason. The state counts as copied when `publisher.json` is another
file than the daemon wrote. A `chown`, `chmod` or restore of that file
therefore costs one new session.

One case cannot be detected: an image of the whole disk, database and
publication directory together, is restored to an earlier time. Before starting
the daemon again, move the contents of the publication directory away. Its
first publication then starts a new session.

The state remembers up to 1,024 ended sessions. The daemon then starts this list
again, so its own publication never stops for it. RIRRd clients keep such a
list too, and one that followed 1,024 ended sessions refuses the next. Load the
source again there. `rirrd_nrtm4_server_ended_sessions` shows the count: if it
keeps growing, find the reason in the log.

RIRRd never replaces a notification which another key signed, and stops when
`public/` holds files it does not know. It reports the reason instead.

### Changing the key

1. Create the next key and move it to `next_private_key`. The following
   notification announces it. Removing or replacing the file withdraws it.
2. Wait until clients had time to read this, for example a week.
3. Rename the next key file over `private_key`. From the next publication on,
   it signs, and nothing is announced. No restart is needed.

A key which was not announced is refused, since clients could not follow, and
so is a key which was used before. Both keep the published files as they are.

### Failures and monitoring

A failed publication leaves the published files unchanged, logs `NRTMv4
publication failed; published files kept` and tries again at the next interval.
Clients refuse a notification older than 24 hours, so alert well before.

A snapshot that fails is tried again after 2 minutes, then after twice as long
each time, up to an hour. Meanwhile changes are published on schedule with the
last good snapshot. This has a limit: after 1,600 versions since that snapshot,
or once it and the deltas after it exceed `max_snapshot_bytes`, new clients
could no longer start, and nothing is published until a snapshot succeeds.
With changes every minute that is about 26 hours after the last snapshot, or 22
after the first failure with default settings. The log gives the versions left
as `versions_left`. Alert on `rirrd_nrtm4_server_snapshot_failures`. Without
any snapshot to continue from, as at the first publication or for a new
session, nothing can be published before one succeeds.

One object that the NRTMv4 profile does not allow also stops the publication.
The error names it.

- `/metrics` has `rirrd_nrtm4_server_notification_timestamp_seconds`,
  `rirrd_nrtm4_server_consecutive_failures`,
  `rirrd_nrtm4_server_snapshot_failures`, `rirrd_nrtm4_server_version`,
  `rirrd_nrtm4_server_snapshot_version` and `rirrd_nrtm4_server_serial`.
- `!J`, GraphQL `databaseStatus` and the [status page](MONITORING.md) report
  session, version, snapshot version and time as IRRd does. The status page
  adds the state and the kind of the last error.

### Capacity

Memory use does not depend on the size of the source. For all sources together,
one publication of changes and one snapshot can run at a time, each on its own
thread. Deltas appear first when a new snapshot is due, and a slow or failing
snapshot does not delay the changes of other sources. The changes of the same
source wait while its snapshot is written. A publication without changes reads
little. If objects can be hidden, a change of the RPKI data or of objects reads
the published keys and all routes, and with `route_object_preference` every
publication does.

Measured on 22 December 2026 with one source of 2 million synthetic `route`
objects (370 MiB of RPSL, database 2.0 GiB, `database_cache_mib = 256`), and
500,000 VRPs for the filter, on a shared host with low CPU priority:

| Publication | Without filter | With `rpki_rov_filter` |
| --- | --- | --- |
| First snapshot | 11.6 s | 25.3 s |
| Delta with one change | 0.01 s | 9.4 s |
| No change | 0.01 s | 0.01 s |
| Other RPKI data, 4,985 routes hidden or shown | none | 8.9 s |
| Peak private memory of the daemon | 240 MiB | 343 MiB |
| Snapshot file | 135 MiB | 135 MiB, and a 14 MiB key list written for each change |

The memory includes the database cache. The first publication after a snapshot
or a restart also checks the published files again, which took 0.8 s. The
database file did not grow, also not with 20 changes per second during the
snapshot. It can under heavier writes, because pages freed during a snapshot
are kept until it ends.

Recommended settings:

- Keep `interval_seconds = 60` without a filter. With one, use 300 for a source
  above about a million routes, or when `elapsed_seconds` in the log exceeds a
  tenth of the interval.
- Set `max_snapshot_bytes` to at least twice the uncompressed RPSL of the
  source. It bounds a snapshot with the deltas after it.
- Provide 10 times the size of a snapshot file for the directory, besides
  `min_free_bytes`. Replaced files stay 24 hours after the last notification
  that named them, which makes seven snapshots at the default frequency. With
  `snapshot_interval_seconds = 3600` provide 30 times.

The notification always names a set of files which exist and belong together,
and is replaced last. A publication that fails removes the files it added.

The packaged service can write below `/var/lib/rust-irrd` only, which a web
server cannot enter. Either bind-mount `public/` for it, or use a directory
elsewhere and add it to the unit:

```ini
[Service]
ReadWritePaths=/srv/nrtm4/EXAMPLE
```

### Moving between the command and the daemon

The daemon continues a directory of the command below. The command continues
one of the daemon while the daemon is stopped, except for a source with hidden
objects: the command publishes every object, so it needs `--new-session`. It
also needs that for a copied or restored directory, where the daemon starts a
new session by itself.
Files of IRRd cannot be continued. Start with an empty directory, and announce
the new address and key to clients.

## Offline publication

`source publish-nrtm4` creates one local publication for one configured
source. It opens an existing offline redb and makes no outbound connections.
Use a dedicated offline copy or an independently maintained mirror. A running
daemon holds the database lock. No daemon task, HTTP route, automatic upload
or configuration change is enabled by this command.

Use a local authority with a committed publication serial or an unfiltered
NRTMv3 mirror with retained journal entries. Snapshot-only, class-filtered and
NRTMv4 client sources have no complete local change journal for this exporter.
A source's mode and name must stay fixed for its publication root.

### First publication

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

### Rotation and recovery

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

### Bounds and retention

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
cargo test --locked --test nrtm4_publish
python3 -B tools/oracle/check_nrtm4.py --binary target/release/rust-irrd --rust-publisher
python3 -B tools/oracle/check_nrtm4.py --binary target/release/rust-irrd --rust-daemon
```

Use the [local oracle image prerequisites](../../tools/oracle/NRTMV4_INTEROP.md).
The third command mounts the additional read-only consumer fixture and runs
IRRd 4.5.6's unmodified `NRTM4Client` with PostgreSQL and Redis. It uses
`file://` in the isolated lab. This checks the file protocol independently of
HTTPS deployment, live peer scheduling and filesystem power-loss behavior.
The last one takes about four minutes. IRRd's own server publishes a sequence of
changes to objects, RPKI data and scope, the daemon has to write the same
records for it, and IRRd's client follows the daemon through 48 kills, a key
rotation and a source loaded again.

On 16 December 2026, twelve Rust tests passed, including abrupt subprocess
exit before and after the private checkpoint. Eight downstream IRRd scenarios
passed with both an unfiltered mirror and a maintainer-authenticated local
authority. The lab verified redaction, replay, signature rotation, interrupted
publication recovery, rejection and rollback of a damaged second delta,
two-delta catch-up, fresh bootstrap, snapshot refresh, session rollover and
contact creation and deletion. It compared persisted SQL objects and trust
state after reopening the consumer. The reverse direction also passed all
six checks.
