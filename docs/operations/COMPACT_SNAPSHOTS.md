# Serving a compact snapshot

A compact database holds one static source. It suits a lookup service that
publishes a complete snapshot at a time. Use the default writable database for
multiple registries, NRTM, accounts, submissions and reconciliation.

## Build and verify

Choose a new database path in `snapshot.toml` and replace `TEST` with the
source in the input. Keep the directory private. The file contains the full
RPSL text, including sensitive attributes.

~~~toml
database = "test-001.irr"
sources = ["TEST"]
listen = "127.0.0.1:8043"
http_listen = "127.0.0.1:8080"
max_snapshot_bytes = 134217728
~~~

~~~sh
rust-irrd --config snapshot.toml config check
rust-irrd --config snapshot.toml import snapshot --source TEST --file test.rpsl.gz --compact
rust-irrd --config snapshot.toml database verify
rust-irrd --config snapshot.toml database count --by-class
rust-irrd --config snapshot.toml server
~~~

The importer accepts plain or gzip input. It parses the source, builds and
sorts the indexes, compresses the rows and publishes one file. Duplicate keys,
malformed objects, exhausted budgets and an existing destination abort the
import. Run `database verify` before promotion. It parses the stored RPSL again
and checks every index. The checksum detects accidental corruption. Obtain
snapshots through a trusted channel and verify their provenance separately.

## Refresh safely

Build and verify a second file under a new name. Start a separate reader
on unused ports, test your queries and switch traffic when ready. Keep the
old instance available for rollback. Open readers keep their original view.
The daemon recognises the file format by its header and needs no input file
or writable sidecar. WHOIS, GraphQL, source status, history and snapshot export
remain available. To return to a writable deployment, export a private
snapshot and import it under a fresh database path without `--compact`.
Keep private exports away from the public web root. Use `--public` to redact
credentials when sharing an export.

## Capacity and limitations

The sorted tables are expanded into RAM on each startup. Their combined
row and byte storage is limited to 512 MiB. The builder accounts for reserved
capacity before duplicate inverse rows are merged. A separate 512 MiB file
limit and the configured snapshot input limit also apply. Compression buffers,
object parsing, the server and the OS need additional RAM. Verification can
hold two copies of the indexes. Measure peak memory and restart time with
your own input. The writable database cache setting does not cap these tables.

Only one snapshot-only source is supported. Write commands, mirror feeds,
authoritative services, online reconciliation and source preferences are
incompatible with this format. Independent RPKI commands remain available.
Use [the small-host guide](SMALL_HOSTS.md) for a continuously updated registry.
