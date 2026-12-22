# Scheduled RPSL exports

The running daemon can write the files which downstream mirrors load before
they follow NRTMv3. The layout matches IRRd's periodic export. Nothing is
exported until a source is listed.

```toml
[exports.EXAMPLE]
destination = "/var/lib/rust-irrd/exports"
interval_seconds = 7200
```

| Key | IRRd setting | Meaning |
| --- | --- | --- |
| `destination` | `export_destination` | Existing directory for redacted exports. Files are mode 0644. |
| `destination_unfiltered` | `export_destination_unfiltered` | Existing directory for exports with the stored text, including password hashes. Files are mode 0640. |
| `interval_seconds` | `export_timer` | Time between two exports, 1 to 604,800 seconds. The default is 3,600. |

Each source needs at least one destination. Paths are absolute, and the daemon
does not create directories. `config check` and startup reject a missing
directory, and an unfiltered directory that is the same as, or below, any
filtered one. Changes need a restart.

## Files

- `example.db.gz`, with the source name in lower case: every object of the
  source as gzip-compressed UTF-8 RPSL, ending with `# EOF`.
- `EXAMPLE.CURRENTSERIAL`: the NRTMv3 serial of the snapshot the data was read
  from. A mirror that loads both files continues with `-g` from the next
  serial. A source without a serial gets no such file, and an old one is
  removed.

Both files come from one committed view. Later writes do not change an export
in progress. Each file is written beside its target, synced and renamed. The
data is replaced first. After a crash the serial can be older than the data,
which makes a mirror repeat some changes, but it is never newer. When a source
continues at a lower serial, the old serial file is removed before the data is
replaced.

The redacted variant removes what public WHOIS removes: complete `auth`
attributes, private key blocks and supplied `rpki-ov-state` fields. IRRd keeps
the `auth` lines with dummy hashes instead. Exports carry every stored object.
Unlike IRRd, they include routes that origin validation, the scope filter or
route preference hide from queries, as the NRTMv3 journal does. Publish from a
[public projection](PUBLIC_VIEWS.md) to leave those out. Suspended objects are
not exported.

Use the unfiltered variant only to move or duplicate a registry you operate.
Keep its directory private.

## Schedule and failures

Every source is exported once at startup and then at its interval. One export
runs at a time, on its own thread, so exports do not take query workers or
delay writes. An export that outlasts its interval waits for the next one.
Shutdown cancels a running export and leaves the previous files in place.

A failed export logs `RPSL export failed; retrying at the next interval` with
the reason, and the daemon keeps serving. A successful one logs
`RPSL export published` with the object count, serial and duration. Alert on
the age of `example.db.gz`.

WHOIS `!j` and `!J` (`serial_last_export`) and GraphQL `databaseStatus`
(`serialLastExport`) report the serial of the last export. With two
destinations it is that of the redacted one. After a restart the value is read
from `CURRENTSERIAL`, so keep that file in place.

## Capacity

Memory use does not depend on the size of the source. Leave room for a second
copy of the largest `.db.gz` file while it is being replaced. Do not let the
exports fill the file system that holds the database.

An export holds a read snapshot for as long as it runs. The database cannot
reuse pages freed in that time, so its file can grow under heavy writes. The
scan also passes through the database cache. Choose an interval well above
the logged duration on a large source.

## Packaged service

The packaged unit can only write below `/var/lib/rust-irrd`, which other
accounts cannot enter. To publish from another directory, create it for the
`rust-irrd` user and add a drop-in:

```ini
[Service]
ReadWritePaths=/srv/irr-exports
```

RIRRd does not serve the files. Use an HTTPS, FTP or rsync server.
