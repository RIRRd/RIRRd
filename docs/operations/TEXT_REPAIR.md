# Restore characters lost in an NRTMv3 journal

Some registries, RIPE among them, send their NRTMv3 journal in ISO-8859-1. It
has no `ł`, `ş` or Cyrillic letters, so the registry sends `?` in their place,
and a mirror stores `K?opotek`. The daily UTF-8 snapshot of the same registry has
the original. This job takes the lost characters from there:

```toml
[nrtm3_sync.RIPE]
endpoint = "whois.ripe.net:4444"
encoding = "iso-8859-1"
interval_seconds = 60

[text_repair.RIPE]
urls = ["https://ftp.ripe.net/ripe/dbase/ripe.db.utf8.gz"]
```

It is off unless a source is listed.

| Key | Meaning |
| --- | --- |
| `urls` | 1 to 64 `https://` or `file:///` URLs of plain or gzip-compressed RPSL in UTF-8. |
| `interval_seconds` | Time between two runs, 3,600 to 604,800. The default is 86,400, a day. |
| `timeout_seconds` | Time for downloading all files, 1 to 3,600. The default is 1,800. |

Changes apply on [`SIGHUP`](../RUNBOOK.md#signals).

## What it changes

An object takes the text of the snapshot only if both are the same character by
character, apart from positions where the mirror has `?` and the snapshot has a
character outside ISO-8859-1. `last-modified` is part of that comparison, so an
object which has changed since the snapshot stays as it is until the next one.
Objects without `last-modified` are never changed.

- No object is added or deleted, and the serial and the journal stay as they are.
- New and changed objects show `?` until a later snapshot has them.
- The snapshot must be complete: a damaged or interrupted file changes nothing.
- Records which RIRRd does not accept are skipped.

Objects are changed in groups of up to 32, and queries and mirrors continue
between them. One run changes at most 64 MiB of text; the next one does the rest.
Runs and [scheduled imports](SCHEDULED_IMPORTS.md) take turns, and a new mirror
loads its data first. A run needs space for the compressed download in
`DATABASE.imports/`, and stops before the free space falls below
`snapshot_control_reserve_bytes`. `max_snapshot_bytes` limits the
uncompressed snapshot.

The log has `text repaired from the UTF-8 snapshot` with the number of objects,
or `text repair failed` with the reason. After a failure the delay is 5 minutes and
doubles up to the interval. The last run is recorded in
`DATABASE.imports/SOURCE~text.json`, so a restart does not repeat the download.

## Limits

- The source needs `nrtm3_sync` with `encoding = "iso-8859-1"`.
- It cannot be in `nrtm3_serve` or `nrtm4_publish`. The change has no serial
  upstream, so clients of those would never receive it.
- Clients of the [event stream](EVENT_STREAM.md) are not told either. They see the
  restored text once they load the source again or the object changes.
- The NRTMv4 publication of RIPE is in UTF-8, but it replaces many `descr` and
  `remarks` values by `Dummified`. It is no substitute for this job.
