# Scheduled imports and automatic mirror reload

The running daemon can download and load snapshots itself. It is off until a
source is listed under `[imports]`:

- A source without a mirror is imported again on a timer.
- An NRTMv3 mirror is loaded when it has no data yet, and again when its
  upstream no longer has the changes after its serial.

```toml
[imports.EXAMPLE]
urls = ["https://irr.example.net/example.db.gz"]
interval_seconds = 3600

[nrtm3_sync.MIRROR]
endpoint = "nrtm.example.net:43"
interval_seconds = 60

[imports.MIRROR]
urls = ["https://irr.example.net/mirror.db.gz"]
serial_url = "https://irr.example.net/MIRROR.CURRENTSERIAL"
```

| Key | IRRd setting | Meaning |
| --- | --- | --- |
| `urls` | `import_source` | 1 to 64 `https://` or `file:///` URLs of plain or gzip-compressed RPSL. Together they are one complete snapshot. On Windows, `file:///C:/data/example.db`. |
| `allow_plaintext` | none | `true` also accepts `http://` and `ftp://` in `urls` and `serial_url`. The default is `false`. See [FTP and HTTP](#ftp-and-http). |
| `serial_url` | `import_serial_source` | File with the serial of the snapshot. Required for a mirror, refused for other sources. |
| `interval_seconds` | `import_timer` | Time between two imports, by default 3,600. For a mirror: shortest time between two reloads, by default 21,600. 1 to 604,800. |
| `timeout_seconds` | none | Time for downloading all files, 1 to 3,600. The default is 1,800. |
| `min_objects` | none | Refuse a snapshot with fewer objects. The default is 1. |
| `max_shrink_percent` | none | Refuse a snapshot which would lose more than this share of the present objects, 0 to 100. The default is 20. A loss of up to ten objects always passes. |
| `encoding` | none | `utf-8` (default) or `iso-8859-1`. A mirror uses the value in `nrtm3_sync`. |
| `object_class_filter` | `object_class_filter` | Keep only these classes. A mirror uses the value in `nrtm3_sync`. |

Changes to `[imports]` apply on
[`SIGHUP`](../RUNBOOK.md#signals), which stops a running import of a changed
source and keeps its present data. Authoritative sources and NRTMv4 mirrors cannot be listed.

`tools/convert_irrd_config.py` converts the IRRd settings.

## FTP and HTTP

Several registries publish their snapshots over FTP only. NRTMv3 itself has no
encryption either. To use such a server, allow it for that source:

```toml
[imports.ALTDB]
urls = ["ftp://ftp.radb.net/radb/dbase/altdb.db.gz"]
serial_url = "ftp://ftp.radb.net/radb/dbase/ALTDB.CURRENTSERIAL"
allow_plaintext = true
```

Neither the server nor the data is authenticated: anyone on the network path can
change them. Prefer HTTPS where the registry offers it. `min_objects` and
`max_shrink_percent` limit missing objects, not changed ones.

- FTP is anonymous, binary and passive (`EPSV`, then `PASV`). RIRRd connects
  only to the address it logged in to, on a port from 1024, so a firewall must
  allow outgoing connections to it.
- A file is accepted only after the server confirms the end of the transfer,
  and only with the size it announced.
- An FTP path is relative to the login directory. Credentials, `%` escapes and
  directories are refused.
- An HTTP server must send a length or a chunked body, so that a transfer cut
  short is noticed. It may redirect to HTTPS or within itself. A redirect from HTTPS
  to HTTP or FTP is always refused.

## Requirements

`[imports]` needs a [compact database](COMPACT_SNAPSHOTS.md). The daemon
does not start with another format: there, one large import would block every
other write for minutes. Convert an existing database with `database to-compact`.

If the database file is missing, the daemon creates one only when every source
is listed under `[imports]`. With any other source it does not start, because
the volume might not be mounted and that source would be served empty. Mount or
restore the database, or create it with `import snapshot --compact`.

The downloaded files and the comparison files are private, in
`DATABASE.imports/` beside the database, never in `TMPDIR`. Allow for the
compressed download plus about twice the uncompressed snapshot, and for the
growth of the database. An import stops before the free space falls below
`snapshot_control_reserve_bytes`. `max_snapshot_bytes` limits the uncompressed
snapshot.

Measured with 500,000 synthetic objects in the running daemon, with a 64 MiB
database cache and three clients sending queries:

| Import | Time | Peak memory of the daemon | Slowest query | Slowest other write |
| --- | --- | --- | --- | --- |
| First | 7 s | 208 MiB | 14 ms | 0.2 s |
| All objects changed | 9 s | 303 MiB | 12 ms | 0.2 s |
| 1% changed | 7 s | 293 MiB | 10 ms | 0.1 s |
| 180 objects changed | 6 s | 113 MiB | 7 ms | 1.1 s |

The daemon used 45 MiB before the second import. The offline `import snapshot
--compact` took 2 s and 203 MiB. Larger sources need more memory for sorting, up
to about 450 MiB on top of the cache; beyond that, sorting uses the disk.

## What an import does

1. It downloads the serial, then the files.
2. It parses the whole snapshot and compares it with the source. Queries and
   other writes continue.
3. It replaces the changed objects, the serial and the journal in one
   transaction. Queries see the old or the new source, never a mix.

One import runs at a time. Any failure, a restart or a crash leaves the old
data, serial and journal as they were. The next attempt starts from the
beginning.

After a failure the delay is 5 minutes. It doubles up to `interval_seconds`, and
is longer if the server sends `Retry-After`. Every attempt is recorded in
`DATABASE.imports/SOURCE.json` before its download starts, so a restart does not
repeat a download early. Delete that file to retry at once after a restart.

## When a mirror reloads

- **The upstream has dropped the changes we need.** The mirror reloads on the
  first such answer. Other errors, such as a refusal, never start a download.
- **Our serial is above the newest one of the upstream.** One host name can
  lead to several servers, and one of them can be late. The mirror therefore
  reloads only after at least three such polls in a row over at least an hour.
  This is the only case in which a lower serial is accepted.

A snapshot whose serial is not above ours is otherwise refused. Until a newer
one is published, the old data stays and polling continues.

RIRRd recognizes the range errors of IRRd, RIPE and RIRRd. A RIRRd upstream
names the missing serials only if it has an `[imports]` table itself.

`nrtm3_sync.SOURCE.base_serial` is not needed. If it is set and the source has
data but no serial, the mirror continues from it instead of importing.

## Downstream mirrors

A reload removes the journal of the source. An NRTMv3 client which asks for older
changes gets `%% ERROR: Serials 41 - 101 do not exist` and must load a new
snapshot. An NRTMv4 publication starts a new session. Event stream clients
are told to reload the source.

If the upstream restarts at a lower serial while the source is in `nrtm3_serve`
or `nrtm4_publish`, the daemon does not reload: a client could later continue at
an equal serial with other data. It reports the failure. Load the source by
hand, and have its mirrors reload.

## Monitoring

`/ui/mirrors.json` shows the state `importing` during an import and `snapshot`
for a source which is up to date without a mirror. After a failure `last_error`
is `snapshot-download`, `snapshot-outdated` or `snapshot-rejected`. A mirror
shows it until it reloads or its upstream recovers; after a restart of the
daemon, only from the next attempt. The log has
the full reason in `snapshot import failed; present data kept`.
