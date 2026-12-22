# Compact registry storage

| Mode | Create with | Updates | Best fit |
| --- | --- | --- | --- |
| Standard | Plain `import snapshot` on a new path | All | Frequent random writes |
| Writable compact | `import snapshot --compact` or `database to-compact` | All | Multiple sources on a disk-constrained host |
| Read-only image | `import snapshot --compact-read-only` | Replace the file | One static source that fits in RAM |

**The meaning of `--compact` has changed.** Older versions used it for an
immutable image. Change scripts that build those images to use
`--compact-read-only`. Existing images remain readable. A writable compact
database requires a version of RIRRd that supports the new table layout.
Older binaries will reject its table types.

## Start a writable registry

Choose an unused path and keep the directory private. The registry contains
the original RPSL, including sensitive attributes. A small `registry.toml`
for two local input files looks like this.

~~~toml
database = "registry.redb"
sources = ["TEST", "EXAMPLE"]
listen = "127.0.0.1:8043"
http_listen = "127.0.0.1:8080"
max_snapshot_bytes = 134217728
~~~

~~~sh
rust-irrd --config registry.toml config check
rust-irrd --config registry.toml import snapshot --source TEST --file test.rpsl.gz --compact
rust-irrd --config registry.toml import snapshot --source EXAMPLE --file example.rpsl
rust-irrd --config registry.toml database verify
rust-irrd --config registry.toml database count --by-class
rust-irrd --config registry.toml database stats
rust-irrd --config registry.toml server
~~~

The first compact import publishes the file after a successful commit.
Later commands detect the format automatically. Passing `--compact` again
also checks that the target is a writable compact database. A normal
snapshot import **replaces** the named source. Use the configured mirror
or reconciliation procedure for a feed with an established serial.

The same [NRTMv3](../RUNBOOK.md#offline-nrtmv3-mirroring) and
[NRTMv4](../RUNBOOK.md#nrtmv4-verification-and-mirroring) commands work
with either writable format. Compact storage preserves the separation
between mirrored and authoritative sources. It does not enable write access
or grant permissions. Keep the existing maintainer credentials, account
database, access policies and private keys under their respective controls.

## Convert an existing database

1. Take a consistent backup or a closed copy. Keep the original and the
   matching external account and configuration files for rollback.
2. Point `offline.toml` at the closed copy. Run the commands below using
   a new destination. Set `candidate.toml` to the new database with matching
   sources and private test listeners. Keep automatic updates disabled
   while comparing the two snapshots.

~~~sh
rust-irrd --config offline.toml database verify
rust-irrd --config offline.toml database to-compact --file /srv/rirrd/candidate.redb
rust-irrd --config candidate.toml database verify
rust-irrd --config candidate.toml database count --by-class
rust-irrd --config candidate.toml database stats
~~~

3. Compare counts, source serials, trust state, representative queries and
   private exports. Test the new instance on separate ports. Catch up any
   changes since the backup and check that no source regresses before
   switching traffic. Avoid simultaneous authoritative writers. A rollback
   after new authoritative changes requires preserving those commits.

Conversion rebuilds indexes from each stored object, copies registry
metadata including journals, timestamps, suspensions and audit history,
and refuses to overwrite an existing output. External files such as the
account database stay separate. The new source count includes sources with
objects. Metadata for empty sources is retained.

## Space and performance

Writable storage groups sorted objects and indexes into source-local
compressed blocks. A change rewrites affected blocks and commits them with
the journal, timestamps and serials in the same redb transaction. Readers
retain their pinned view. Frequent random updates can cost more CPU than
the standard storage layout.

The process shares a 16 MiB cache of decoded compact blocks across query
workers. Hits require matching stored bytes and upper keys. For `!r…,o`
origin queries, each active object reader can retain up to 6 MiB of keys
and text lengths from validated blocks. A commit publishes a new reader.
Older readers release their entries when outstanding queries finish.
These budgets exclude allocator overhead, in-flight results and the redb
cache. Visibility checks still run against each request's snapshot.

For multi-source lookups, a compact reader can keep individual matches and
misses without retaining every decoded page it visits. Each reader budgets
512 KiB for object lookups and 3 MiB for origin lookups, with a maximum of
2,048 keys per table. An interrupted origin lookup never becomes a cached
complete result. New queries after a commit use a fresh reader.

Small TCP `!m` queries can return from an already decoded page if the first
selected source contains the exact class and key. The object reader keeps
up to 128 weak page references. This path preserves public redaction and
framing. Routes, filtered queries, objects over 4 KiB and missing entries
use the normal worker, which checks later sources in order when needed.

For a single source without visibility filters, a short TCP `!g` or `!6`
lookup can use an origin page that is already in memory. The reader
keeps at most 128 weak references. A key must fall strictly between the
first and last keys on the page, so an origin spanning two pages always
uses the normal lookup. A cache miss, a busy lock or a filtered view
also uses the normal worker.

GraphQL can do the same for small exact lookups, but only if
[`graphql_resident_lookups`](#resident-graphql-lookups) is set.

When writing a snapshot, the builder uses the previous block's compression
ratio to estimate how many rows fit below a page allocation boundary.
Existing blocks need no conversion. Disk savings apply to newly built
blocks and depend on the mix of objects and attributes.

Imports, conversions and verification sort one source at a time. The seven
sort buffers have a combined 448 MiB target before spilling. Allocator
capacity, merge buffers, compression, parsing, worker caches and the redb
cache add to memory usage. Use a private, writable, **disk-backed** `TMPDIR`
on Linux. Allow for the largest source's uncompressed index runs, the new
database and any exports. An interrupted process can leave a staging file.
Inspect its ownership and confirm that the operation ended before cleanup.

In `database stats`, `compact: true` identifies the writable format. Table
entry counts describe physical blocks in the compressed tables. Use
`database count --by-class` for objects. Compare allocated bytes and
apparent length separately since redb reserves room for future writes.
See the [benchmark instructions](../../tools/bench/README.md) and
[small-host guide](SMALL_HOSTS.md).

For snapshot-only feeds with at least 512 changes affecting one third or
more of the previous and incoming identities combined (counting each key
once), reconciliation builds replacement blocks before taking the write
lock. Allow scratch space for one extra compressed source and its sort runs.
The commit rechecks the source and leaves other feeds and their cursors
intact. NRTM repairs continue to use the incremental path.

## File size and upgrades

New writable compact files use 256 MiB allocation regions. Each region grows
as needed. Smaller allocator maps reduce the overhead of a small registry.
The database still reserves some free pages and can temporarily grow during
a transaction. Measure the closed file after a clean shutdown. The
`database compact --yes` report includes the final allocator write on close.

Existing writable files keep their original region size. To change it, use
`database repack --file /path/to/new.redb` on a closed copy. The command
verifies the rebuilt file, including a comparison of the logical contents.
Check source serials and the matching account files before a cutover.
Repacking copies all data and requires free space for a second file.

The initial file is a compressed empty redb database with no application
tables. The offline [generator](../../tools/storage/generate_empty_layout.py)
uses the pinned redb version to set the region size and checks the exact
uncompressed digest. Run it on Linux with the locked dependencies cached.
Only the generator enables the region setter. Normal builds use the standard
redb backend, locking, transactions and recovery.

## Serve a read-only image

Use a fresh database path in a configuration with only one static source.
For example, with a single source named TEST, run

~~~sh
rust-irrd --config snapshot.toml import snapshot --source TEST --file test.rpsl.gz --compact-read-only
rust-irrd --config snapshot.toml database verify
rust-irrd --config snapshot.toml server
~~~

Refresh by building and verifying a new file on a separate path. Static
images cannot accept submissions, mirror updates, source preferences or
reconciliation. To migrate an image, export a private snapshot and import
it into a fresh writable registry. Keep private exports away from the web
root and use `--public` to redact credentials when sharing an export.

The sorted tables are expanded into RAM on each startup. Their combined
row and byte storage is limited to 512 MiB. The builder accounts for reserved
capacity before duplicate inverse rows are merged. A separate 512 MiB file
limit and the configured snapshot input limit also apply. Compression buffers,
object parsing, the server and the OS need additional RAM. Verification can
hold two copies of the indexes. Measure peak memory and restart time with
your own input. The writable database cache setting does not cap these tables.

## Resident GraphQL lookups

`graphql_resident_lookups = true` lets a small GraphQL query for exact keys of
one class in one source finish on a runtime thread, without a query worker,
when all its objects are on decoded pages already in memory. It is off by
default and changes no result. Restart to change it.

A request uses a worker if it has variables, a named fragment, introspection,
more than 1 KiB or 96 names, more than 24 fields, more than 8 arguments on a
field, or inline fragments nested more than twice. So does a lookup that misses,
renders more than 16 KiB of text or 512 list values, or runs on a store with
visibility filters. A connection gets at most one such answer per turn; other
requests it has already sent use a worker.

It raises [throughput for clients on their own threads](../benchmarks/GRAPHQL_CONCURRENCY_2026_12_22.md),
and other connections pay for it. In a synthetic loopback test with
`worker_threads = 2`, the median time for an unrelated request was:

| Load | Setting off | Setting on |
| --- | ---: | ---: |
| 4 connections pipelining 16 lookups each | 0.17-0.26 ms | 0.56-1.3 ms |
| 32 connections, one lookup at a time | 0.53-0.64 ms | 1.1-1.2 ms |

Two runs each on a busy shared host. The p99 varied from 2 to 40 ms in both
settings, so it does not separate them. Leave the setting off if small, steady
latency matters more than GraphQL throughput. With `worker_threads = 1` all
these lookups share one thread.
