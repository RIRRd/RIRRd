# Operator runbook

[Home](../README.md) · [Release status](RELEASE_STATUS.md) · [API commands](operations/API_COMMANDS.md)

Run shell examples from the repository root.

- [Dashboard and router integration](#dashboard-and-router-integration)
- [Automated verification](#automated-verification)
- [Install on Linux](#install-on-linux)
- [Local evaluation](#local-evaluation)
- [Full database backup and restore](#full-database-backup-and-restore)
- [HTTP WHOIS](#http-whois)
- [GraphQL](#graphql)
- [Rolling back to 0.1.9](#rolling-back-to-019)
- [Index upgrades and source purge](#index-upgrades-and-source-purge)
- [Offline NRTMv3 mirroring](#offline-nrtmv3-mirroring)
- [NRTMv4 verification and mirroring](#nrtmv4-verification-and-mirroring)
- [Authoritative submissions](#authoritative-submissions)
- [Development checks](#development-checks)

## Dashboard and router integration

With `http_listen` configured, open `/ui/` on that loopback listener. The bundled
read-only dashboard queries the same local WHOIS/GraphQL APIs, shows source and
replication status, and displays optional `[node]` name/location/sponsor labels.
No Node process or external page assets are required. Missing freshness remains
unreported. Check each source's actual age. 0.1.10 provides a
[private authority and account UI](operations/AUTHORITY.md) on a
separate opt-in listener. The public community service hosts a read-only registry at irrd.tools.
Its node directory and submission service are deployed separately from the daemon.

Start with [the small-host profile](../examples/small-host/irrd.toml),
[small-host operation](operations/SMALL_HOSTS.md), and the
[tested BIRD/FRR guide](operations/ROUTER_INTEGRATION.md).

The console includes light and dark themes, source receipts and optional
validation views. Enable [native prefix lists](operations/NATIVE_PREFIX_LISTS.md)
for configuration previews and downloads. Check the
[release guide](RELEASE_STATUS.md) for current deployment boundaries.

## Automated verification

Every push/PR runs the core matrix, independent protocol/recovery contracts,
isolated website checks, source coverage and dependency audit. Reports include
individual JSON/JUnit outcomes and retained failure logs. Short RPSL/NRTMv3 fuzz
runs and container smoke checks also run per push/PR. Read [the testing guide](TESTING.md)
or inspect [the recorded verification page](https://rirrd.net/testing/).
The [4 November optimization checkpoint](benchmarks/OPTIMIZATION_2026_11_04.md)
records exact artifacts, constrained-host measurements and observed trade-offs.
The [5 November development review](compatibility/DEVELOPMENT_REVIEW_2026_11_05.md)
records query memory bounds, authorization/concurrency fixes, indexed API additions
and before/after measurements, including unchanged or lower normal-query rates.
The [full-catalog storage checkpoint](benchmarks/STORAGE_FULL_2026_11_05.md)
records a verified 28-to-20 GiB development database repack, preserving all
21 sources and 19 retained object classes.

```sh
python3 tools/testing/run.py --profile core --out /tmp/rirrd-core
python3 tools/testing/run.py --profile web --out /tmp/rirrd-web
```

[Core CI](https://github.com/RIRRd/RIRRd/actions/workflows/ci.yml) ·
[RPSL/NRTMv3 fuzzing](https://github.com/RIRRd/RIRRd/actions/workflows/fuzz.yml) ·
[Pinned upstream oracle](https://github.com/RIRRd/RIRRd/actions/workflows/upstream-oracle.yml)

## Install on Linux

[0.1.10 packages](https://github.com/RIRRd/RIRRd/releases/tag/v0.1.10) support Linux x86-64
and ARM64. See [installation and configuration](operations/GETTING_STARTED.md).
For 0.1.10, [authenticate the installer](releases/v0.1.10.md#download-and-verify)
before running it. It verifies provenance for the package and checksum manifest
against the release workflow and tag, then checks the package SHA-256 digest.
Use `--download-only` for inspection. Service startup is always explicit.

## Local evaluation

Install stable Rust with the platform's native linker and C compiler for the TLS dependency, then build and run:

```sh
cargo build --locked
cargo run --locked -- --config examples/irrd.toml config check
cargo run --locked -- --config examples/irrd.toml import snapshot --source EXAMPLE --file examples/example.rpsl
cargo run --locked -- --config examples/irrd.toml database verify
cargo run --locked -- --config examples/irrd.toml server
```

From another terminal, use a TCP client to send a query terminated by LF or CRLF. For example, with netcat:

```sh
printf '!mroute,192.0.2.0/24AS64496\n' | nc 127.0.0.1 4343
```

| WHOIS request | Behaviour |
|---|---|
| IPv4 or IPv6 address or CIDR | Exact and covering routes and address allocations, including IPv4 ranges that contain the whole query. |
| `-T <class-list>` | Restrict the RIPE object search on the same line to comma-separated classes before applying the result limit. |
| Other bare primary keys, `!m<class>,<key>` | Case-insensitive exact keys. `!m` returns the first result in source priority order and accepts legacy space or hyphen separators in route keys. |
| `!r<prefix>[,o|l|L|M]`, `-x`, `-l`, `-L`, `-M` | Exact routes, exact origins, nearest strict cover, all covers including exact, and strict descendants. |
| `!g<asn>`, `!6<asn>` | Distinct IPv4 and IPv6 prefixes for an origin. |
| `!o<maintainer>`, `-i <field> <value>` | Maintainer or supported inverse-attribute lookup. |
| `!i<set>[,1]`, `!a[4|6]<as-set>` | Direct or recursive members, or originating routes for an AS-set. |
| `!!`, `-k`, `!q` | Start a persistent connection or close it. Each session has a 30-second idle deadline by default. Use `!t<seconds>` to set it from 1 to 1,000 seconds, up to the configured ceiling. |
| `!s<source-list>`, `!s-lc`, `!e<set-list>`, `!e-lc` | Select and inspect query sources or recursive set exclusions for the current connection. `!s-*` and unknown sources leave the selection unchanged. |
| `-K` | Return only primary key attributes and set members for the RIPE search on the same line. |
| `-t <class>` | Attribute template for one RPSL class. |
| `-s <source-list>`, `-a`, `-V <client>` | RIPE-style source selection, source reset and client identification. |
| `-q sources` | List configured sources, retained NRTMv3 journal bounds and whether the peer may mirror each source. |
| `!v`, `!n<client>` | Report version or acknowledge client identification. |
| `!j<source-list>`, `!j-*` | Report retained journal availability and serial bounds, or unknown-source status. The serial of the last [scheduled export](operations/SCHEDULED_EXPORTS.md) follows when there is one. |
| `!J<source-list>`, `!J-*` | The same sources as indented JSON with authority, filter, journal and mirror fields. Values RIRRd does not record are null. |

Bare, route and inverse WHOIS lookups return up to 262,144 objects and 96 MiB of raw
text and identities by default, checked before copying database values. Set
`whois.max_objects` and `whois.max_object_bytes` to change these budgets. A reply
above either budget fails as a whole. GraphQL lookups keep a separate fixed
2 MiB budget.

All WHOIS replies together are bounded as well. A lookup reserves memory from
`whois.reply_memory_bytes` as its reply grows, needs twice
that for a moment to put the objects in order, and keeps the size of the reply until the client has
read the reply. Replies up to 256 KiB need no reservation. Several replies to one
address (or IPv6 /64) may hold a quarter of the pool, a single one may hold more,
and loopback clients share only the pool. HTTP WHOIS clients count as one address.
Replies with whole objects together hold at most three quarters of the pool, unless
there is only one. The rest stays free for set and origin replies (`!a`, `!i`, `!g`).
A large reply must be read within five minutes plus `io_timeout_seconds`. While other
replies hold more than a quarter of the pool, one above an eighth of it must be read
at 1 MiB per second on average, or its connection is closed.
At most four lookups that pass 4,096 objects collect at the same time, or a quarter
of `max_blocking_threads` if that is less, so small queries find a free worker.
While four broad lookups run at once, every other lookup stops at its 1,025th object
and answers that capacity is busy. Set and origin expansions are not counted here.
A lookup that does not fit answers `Large query capacity busy; retry later` at once
(HTTP status 503); one that could never fit answers `Too many results`. NRTMv3
replies to admitted mirrors are exempt.

Single-AS origin lookups and set-member queries allow up to 262,144 values and
16 MiB of unframed output. AS-set **prefix** expansion has a separate finite
budget of 4,000,000 distinct prefixes and 96 MiB, so large transit sets can return
complete routing lists. GraphQL aliases share these request-wide budgets.
Set traversal is bounded to 65,536 sets, 131,072 origins and depth 64; route
expansion scans at most 16,000,000 values and 256 MiB of indexed work. Member
expansion retains the smaller 2,000,000-value /64 MiB work budget. Indexed
indirect membership and set text remain bounded independently to 2,000,000 rows
and 64 MiB. Lookup extraction checks at most 262,144 tokens per set before
allocating member vectors. Prefixes and indirect members use indexes without
copying full RPSL records.

Only one query above 262,144 collected prefixes or 16 MiB of WHOIS objects may run at a time, across TCP,
HTTP and GraphQL. Its lease remains held through serialization and response
consumption, including slow readers; competing large queries receive an explicit
capacity error and no partial answer. Smaller queries retain their ordinary
concurrency. Absolute deadlines and cancellation stop index/traversal work.
Operators serving very large transit sets may need a longer finite
`io_timeout_seconds`; this does not change the result or memory limits.

Each WHOIS or GraphQL request reads one committed database snapshot. Mirror
updates can commit concurrently; recursive expansion and GraphQL aliases retain
the same view throughout a response. The read snapshot is released when query
calculation finishes, before a slow client consumes the prepared response.
Writer ordering and authoritative-update transactions remain serialized.

GraphQL resolver resource failures return `data: null` with a stable `extensions.code`:
`RIRRD_RESOURCE_LIMIT`, `RIRRD_CAPACITY`, or `RIRRD_QUERY_TIMEOUT`. Capacity
responses use HTTP 503 with `Retry-After: 1`; deadlines use HTTP 504. HTTP
admission or an outer timeout can reject before a GraphQL body is available. Query
validation and ordinary GraphQL errors retain their normal response behavior.
A source filter limits both set definitions and routes. To prefer one source's
set definition while including routes from other registries, pass the complete
source list in the desired priority order rather than selecting that source alone.

| Configuration | Purpose |
|---|---|
| `database` | redb file. A relative path is resolved against the TOML file's parent. |
| `database_cache_mib` | redb cache budget for daemon and offline commands; default 64 MiB, range 1–65536. This is not a total process-memory bound. |
| `worker_threads` | Optional Tokio runtime worker count, 1–64. Omit to use automatic CPU detection. |
| `graphql_resident_lookups` | Default `false`: every GraphQL request is parsed, validated, run and rendered on a query worker (`max_blocking_threads`). `true` answers small exact-key lookups on `worker_threads` when their objects are already in memory on compact storage. Changing it needs a restart. Read the [measured cost](operations/COMPACT_SNAPSHOTS.md#resident-graphql-lookups) first. |
| `max_blocking_threads` | Optional query-worker cap, 2–256. Omit for the runtime default. Repack, snapshot reconciliation, mirror polls, RPKI reloads and health probes run on their own threads and do not use these workers. |
| `sources` | Ordered allowlist for imports and WHOIS queries, with 1–256 distinct uppercase names. |
| `listen` | TCP socket address. The example binds IPv4 loopback on port 4343. |
| `http_listen` | Optional loopback HTTP address for GraphQL and HTTP WHOIS. |
| `http_max_connections` | Concurrent connections on the HTTP listener, 1–4096; default 256. Further connections wait in the accept queue. A request that is not received, or a response that is not read, within twice `io_timeout_seconds` plus 10 seconds is closed. The time a handler works on a complete request is not counted, so a submission waiting for the database writer still gets its report; idle keep-alive connections are not timed. |
| `max_connections` | Concurrent client limit, 1–4096. |
| `max_connections_per_ip` | Concurrent WHOIS limit per client, at most the global limit. A client is one IPv4 address or one IPv6 /64. When omitted, the limit is a quarter of `max_connections` (at least 1) and does not apply to loopback peers; an explicit value applies to every peer that is not exempt. A refused connection receives `%% ERROR: Too many connections` and is counted in `rirrd_whois_rejected_total`. |
| `log_level` | Optional `tracing` filter such as `warn` or `info,rust_irrd::whois=debug`; default `info`. A directive without `=` must be a level (`off`, `error`, `warn`, `info`, `debug` or `trace`), so a mistyped level is refused instead of silencing the log. The `RUST_LOG` environment variable takes precedence. |
| `connection_limit_exempt_ips` | Optional list of up to 256 exact IPv4 or IPv6 addresses exempt from the per-IP limit. The global limit still applies. |
| `io_timeout_seconds` | Deadline per WHOIS lookup, and the longest pause while a client reads a reply, 1–300 seconds. A WHOIS client that stops reading is dropped after this plus the time to read 256 KiB at `whois.min_write_bytes_per_second` (4 seconds by default). A complete WHOIS reply may take longer if the client averages at least that rate. HTTP requests and mirror connections use the same value. |
| `sources_default` | Sources and aliases, in order, for a WHOIS client that has not used `!s` or `-s`, and after `-a`. Each must be configured. Unset: every source in configured order, then the aliases. GraphQL queries without `sources` also use it, except `databaseStatus`. |
| name search | RIPE free text and GraphQL `textSearch` match `person` and `role` names from in-memory summaries of the compact database's inverse pages, at most 48 MiB, built on first use and refreshed only for rewritten pages. No setting and nothing on disk. Without a compact database at most 32,768 names are searched. |
| `compatibility.ipv4_only_route_set_members` | Leave IPv6 addresses and prefixes without a range operator out of `!i` replies and GraphQL `recursiveSetMembers`. Default false. |
| `compatibility.asdot_queries` | Accept ASDOT AS numbers in WHOIS queries. Default true; IRRd's default is false. |
| `whois.idle_timeout_seconds` | Wait for the next WHOIS line before closing the connection. Default 30. A written reply restarts the wait; commands without a reply, such as `!!`, do not. The wait never extends past `whois.session_seconds`. |
| `whois.max_idle_timeout_seconds` | Largest idle wait a client can request with `!t`, 1–1000 seconds. Default 1000. Larger requests are accepted and capped. |
| `whois.session_seconds` | Lifetime of one WHOIS connection, 1–86400 seconds; default 600. No query is read after it, pipelined or not. A query already running still gets its reply. After the lifetime, 5 seconds replace `io_timeout_seconds` in the limit on a client that stops reading it, and the minimum rate below still applies. |
| `whois.max_session_queries` | Lines served on one persistent WHOIS connection before an explicit error closes it. Default 1,000,000. |
| `whois.min_write_bytes_per_second` | Slowest average rate at which a client may read one WHOIS reply, 1 KiB–1 GiB. Default 64 KiB. The connection closes once a reply takes `io_timeout_seconds` plus its size divided by this rate. A reply above 256 KiB must also be read within five minutes plus `io_timeout_seconds`, because it holds shared memory: that is a higher rate for replies above about 19 MiB. |
| `whois.max_objects` | Objects in one TCP or HTTP WHOIS reply, 1–4,000,000. Default 262,144. |
| `whois.max_object_bytes` | Raw object text and identities in one WHOIS reply, 64 KiB–512 MiB. Default 96 MiB. The reply must also finish within `io_timeout_seconds` of lookup time. |
| `whois.reply_memory_bytes` | Memory shared by all WHOIS replies above 256 KiB until they are delivered, 16 MiB–64 GiB. Default 256 MiB, enough for one reply at both default budgets. Lower it on small hosts, and keep it above two and a half times `whois.max_object_bytes` for replies of that size. |
| `max_snapshot_bytes` | Uncompressed input byte limit, 1 byte–64 GiB. Authoritative submission records are limited to 64 KiB; mirror snapshot records can be up to 8 MiB. GraphQL object lookups have a separate 2 MiB materialization budget; WHOIS uses `whois.max_object_bytes`. |

When upgrading from 0.1.5 or earlier, check the idle limits. `io_timeout_seconds`
used to limit the idle wait as well:

- If it is below 30, an idle WHOIS client now keeps its connection slot longer, up to
  1,000 seconds with `!t` and never past `whois.session_seconds`. One client cannot
  hold every slot: the per-client limit defaults to a quarter of `max_connections`.
  Set `max_connections_per_ip` if loopback peers need a limit too, or lower
  `whois.max_idle_timeout_seconds`.
- If it is above 30, the idle wait drops to 30 seconds. Set
  `whois.idle_timeout_seconds` to the old value to keep it.

### Signals

`SIGTERM` and `SIGINT` stop accepting and drain open requests for at most twice
`io_timeout_seconds`, capped at 20 seconds. After that, or on a second signal,
the remaining connections are aborted. A mirror apply or snapshot
reconciliation that has started then has until 20 seconds after the first
signal to commit or roll back. One that is still running is cut off: its batch
is not committed, is fetched again after the restart, and the database may be
checked when it is next opened. Keep the supervisor's stop timeout above
25 seconds; the packaged unit uses 30.

`SIGHUP` (`systemctl reload rust-irrd`) reads the configuration file again and
validates all of it. These keys then apply without a restart:

| Keys | Effect |
| --- | --- |
| `nrtm3_sync`, `nrtm4_sync`, `imports`, `text_repair`, `exports`, `nrtm4_publish` | Starts, stops or replaces the workers whose settings changed |
| `sources`, `source_aliases`, `sources_default`, `http_sources`, `http_whois_sources` | New WHOIS sessions, and new requests over HTTP and GraphQL |
| `whois_access_list`, `status_access_list`, `event_stream_access_list`, `nrtm3_serve` | New sessions and requests; open event streams of refused clients are closed |
| `max_connections_per_ip`, `connection_limit_exempt_ips` | New WHOIS sessions; open ones count against the new limit |
| `http_public_policy` | `rate_per_second`, `burst`, `max_response_bytes` and `event_stream` |
| `log_level` | At once |

If the file is invalid, or any other key differs from the running
configuration, nothing is applied. The daemon keeps serving with its current
settings and logs the reason, or the keys that need a restart. Among those are
`authoritative_sources`, the listeners, the database, `[rpki]`, `[accounts]`
and `[whois]`. A changed `--rpki-config` file is reported as `--rpki-config`.
The file must also be one the daemon could start with. Export directories,
publication directories and key files are checked again, `[imports]` needs a
compact database, and a new NRTMv4 mirror needs a `public_key`.

- A worker whose settings did not change keeps running, with its connection,
  retry delay and status.
- A changed or removed worker finishes or rolls back its present work first. A
  mirror that waits for a slow peer, or a large commit, can take a while. Its
  replacement starts afterwards; queries, other sources and further signals do not wait.
  The log shows `worker stopping`, `worker stopped` and `worker started` with
  the source and the table.
- After several signals the last file applies.
- To replace `nrtm3_sync` of a source by `nrtm4_sync`, remove the first, reload,
  and add the second after the log shows `worker stopped`. Until then the old
  mirror could still commit an NRTMv3 serial, so the reload is refused.
- Removing a source from the configuration keeps its objects and serials in
  the database. They are served again when it is added back. A source added to
  `sources` without data is empty, and `/readyz` reports it, until it is
  loaded.
- Open WHOIS sessions keep the sources and access lists they started with, for
  at most `whois.session_seconds`.
- While `event_stream_access_list` is set, or once a client has used the event
  stream, a change of the sources visible over HTTP or of their order needs a
  restart: the stream
  numbers the changes of a fixed list.
- The read-only database format of `import snapshot --compact-read-only` is
  built for one source, so `sources` cannot change, and its other
  [restrictions](operations/COMPACT_SNAPSHOTS.md) still hold.

The signal handlers are installed before the database is opened, and a `SIGHUP`
received during startup is applied once the daemon serves.

`SIGUSR1` is logged and ignored. Logs are JSON on standard error, so there is no
file to reopen. Closing the terminal of a daemon started in the
foreground sends `SIGHUP`, which reloads and no longer stops it; use `SIGTERM`
or `SIGINT`.

The running daemon can also [import snapshots on a timer](operations/SCHEDULED_IMPORTS.md).

Import accepts local UTF-8 RPSL in plain text or gzip. Each successful import replaces the named source atomically. Empty, malformed, duplicate or wrong-source input fails the import. Stop the local daemon before running import, export or verification commands because redb takes exclusive process ownership of the database file. The verifier checks stored identities against both indexes.

To export one source, use a private directory and a new filename:

```sh
cargo run --locked -- --config examples/irrd.toml export snapshot --source EXAMPLE --file private/example.rpsl --include-sensitive
```

Export reads one committed view, writes raw objects to a temporary file, then publishes it without overwriting an existing file. You can import the snapshot into a new database configured for that source. This source-level round trip carries the stored RPSL, with blank object separators added as needed. Use the full database backup below when you need replication and recovery metadata.

The running daemon can also write compressed exports with a `CURRENTSERIAL` file on a timer. Unlike this command, they leave out objects hidden from public queries. See [scheduled exports](operations/SCHEDULED_EXPORTS.md).

Use the example on a trusted local machine. Keep database and snapshot files private because stored raw text can contain maintainer credentials. Public WHOIS rendering removes `auth` and supplied `rpki-ov-state` fields.
When RPKI is configured, a fresh validator view can append
a generated route status; it does not trust the supplied attribute.

## Full database backup and restore

Stop the daemon and use a private directory for the backup and restored database. The backup contains raw credential-bearing RPSL, indexes, journals, protected names and replication state. The archive includes a version and a SHA-256 checksum. Restore validates the archive and database before publishing the restored file. Both commands require a new destination.

```sh
rust-irrd --config /etc/rust-irrd/irrd.toml database backup --file private/registry.rirrd
rust-irrd --config private/recovery.toml database restore --file private/registry.rirrd
rust-irrd --config private/recovery.toml database verify
```

Set the recovery configuration's `database` to the new file path. Preserve the configuration and external policy files separately, and use a release compatible with the stored schema.

## Access lists and the status page

The lists take addresses and CIDR prefixes without host bits, 1 to 4,096
entries. IPv4-mapped peers and entries are compared as IPv4. IPv4 and IPv6 are
matched separately. They reload on `SIGHUP`. `event_stream_access_list` works
like the status list; see the [event stream](operations/EVENT_STREAM.md).

```toml
whois_access_list = ["127.0.0.1", "::1", "192.0.2.0/24", "2001:db8::/32"]
status_access_list = ["127.0.0.1", "::1"]
```

`whois_access_list` is IRRd's `server.whois.access_list`. Unset, every client
may connect. Otherwise an unlisted client receives `%% Access denied` and the
connection closes, before any query is read. The list also covers NRTMv3
requests, so include your mirrors, and local health checks which use WHOIS. It
does not cover HTTP, including `/v1/whois/`. Refusals are counted in
`rirrd_whois_rejected_total{reason="access_list"}`.

`GET /v1/status/` on the HTTP listener is IRRd's text status page: object
counts, serials, journal and mirror state for each HTTP-visible source, listed
by name, and the version. It names configured mirror peers. Unlike the WHOIS list, an unset
`status_access_list` denies everyone with HTTP 403. The page does not query
upstream servers.

The client is the connecting address. Only with `http_public_queries = true`,
a loopback proxy may name the client in one `X-RIRRd-Client` header, which it
must overwrite on every request. With public queries off, a request carrying
that header is refused. `X-Forwarded-For` and `Forwarded` are ignored. A proxy
which forwards `/v1/status/` without setting the header makes every visitor
look like loopback, so do not forward the path through such a proxy. To
publish the page, add GET `/v1/status/` to the proxy's allowed paths; the public
rate limit applies to it.

## Converting an IRRd configuration

`tools/convert_irrd_config.py` reads an IRRd 4.4 or 4.5 `irrd.yaml`. It needs
Python 3.11 or later and PyYAML (`python3-yaml` on Debian and Ubuntu).

```sh
python3 tools/convert_irrd_config.py /etc/irrd.yaml -o rirrd.toml
rust-irrd --config rirrd.toml config check
```

The report lists every setting as unsupported, needing manual action, different
in meaning, added by the converter, converted or not needed. It prints setting
names and no values. If any setting is unsupported, nothing is written and the
exit status is 1; review the list and repeat with `--allow-unsupported`. Status
2 means the input or output could not be used. Existing files are never
overwritten. A configured NRTMv4 client key is written beside the output.

The result is a configuration only. It points at an empty database, so import
your data before starting. If every source is in `[imports.SOURCE]`, the daemon
creates the database and loads them itself. Directories in `[exports.SOURCE]` must already exist,
or `config check` and startup fail. Check `--database` and `--rpki-export`, which set the
two paths the converter cannot take from IRRd.

## HTTP WHOIS

All private HTTP routes require one valid Host header naming `localhost` or the configured listener IP. Unexpected/missing/duplicate hosts and external absolute-form authorities return 400 before handling requests. IPv6 authorities use brackets. This complements the required loopback binding.

With `http_listen` enabled, send a URL-encoded WHOIS command in the `q` parameter to `GET /v1/whois/`. The endpoint returns plain text for matches and HTTP 204 for no result. NRTMv3 journal downloads require TCP and the configured peer ACL.

## GraphQL

Set `http_listen = "127.0.0.1:8080"` in TOML and send JSON by POST to
`/graphql/` with a `query` field. 0.1.10 supports the
[IRRd 4.5.6 query schema](compatibility/GRAPHQL_456.md), including
all 19 RPSL classes, resource and status filters, contact traversal and
bounded pages. `asnPrefixes` and `asSetPrefixes` return routing prefixes.
`recursiveSetMembers` expands sets and accepts an optional `rootSource` to
pin the root independently of nested source order. `databaseStatus` returns
source and replication metadata. This example reads a route by primary key.

```graphql
{
  rpslObjects(rpslPk: ["192.0.2.0/24AS64496"], objectClass: ["route"]) {
    rpslPk
    objectClass
    source
    objectText
    ... on RPSLRoute { origin }
  }
}
```

The optional [GraphQL journal](operations/GRAPHQL_JOURNAL.md) exposes
redacted history for selected authoritative sources on a direct, private
loopback listener. It is disabled by default.

## Rolling back to 0.1.9

0.1.9 reads the configuration and the database of 0.1.10 as they are. Releases
before it refuse to start with a configuration key or value they do not know.
0.1.7 does not accept `[text_repair.SOURCE]`, `allow_plaintext` in
`[imports.SOURCE]` or `http_partial_submissions`. 0.1.6 also refuses
`[imports.SOURCE]`, `[nrtm4_publish.SOURCE]`, `[password_hashers]`,
`[pgpkey_auth.SOURCE]` and a host name in `nrtm3_sync.SOURCE.endpoint`. 0.1.5 also refuses `[whois]`, `sources_default`,
`[exports.SOURCE]` and the access lists. Keep a copy of the file before adding
such keys. To roll back, install the older package and restore that copy with
it. A file without new keys works with both.

## Index upgrades and source purge

On opening an existing registry database, the server adds missing lookup indexes in one transaction. Back up the database before upgrading. To roll back the binary, restore a pre-upgrade copy before importing or purging sources.

Stop the daemon before purging a source. Use `source purge --source EXAMPLE --yes` with the same configuration to remove that source's objects and their index entries. A repeated purge succeeds. Remove the source from configuration separately if it should no longer be selectable. Purge is logical removal from the registry and database indexes.

Run `database compact --yes` with the daemon stopped to reclaim free storage where the database engine can do so. The command verifies application indexes and journal history before and after compaction and prints the before and after file lengths.

Use `database stats` to inspect offline table costs and `database repack --file NEW_PATH`
to build a separately verified, denser database while retaining the original.
See [storage maintenance](operations/STORAGE_MAINTENANCE.md) for disk accounting,
metadata preservation, limits and measured results.

## Offline NRTMv3 mirroring

Import the source's full snapshot first and record its published serial. Stop the daemon before applying a transcript or syncing with a peer. For a snapshot whose serial was 41, use one of the following:

```sh
rust-irrd source apply-nrtm3 --source EXAMPLE --base-serial 41 --file updates.nrtm
rust-irrd source sync-nrtm3 --source EXAMPLE --base-serial 41 --endpoint 127.0.0.1:8043
```

Subsequent updates use the committed serial automatically. Run `rust-irrd source status --source EXAMPLE` to read it. A full snapshot replacement or purge clears the recorded serial.

This client profile accepts finite, unfiltered version 3 responses with explicit contiguous serials. It commits object changes, indexes and the last serial together after validating the complete response. An upstream that omits serials, such as an IRRd source with synchronised serials or suppressed journal entries, needs `allow_serial_gaps = true` in its `[nrtm3_sync.SOURCE]` table. That profile accepts increasing serials with omissions, keeps every supported class and retains no downstream journal, so the source cannot also appear in `nrtm3_serve`. Changing the setting on an existing mirror requires a fresh snapshot. Remote sync uses plaintext TCP with an explicitly supplied peer address or host name and port. Use a trusted network or authenticated tunnel for replication traffic.

The registry retains up to 4,096 recently applied operations per source. To serve those records over WHOIS, list the trusted peer addresses or CIDR prefixes for each source, up to 256 entries:

```toml
[nrtm3_serve]
EXAMPLE = ["127.0.0.1", "::1", "192.0.2.0/24", "2001:db8::/48"]
```

A prefix must not have host bits set. IPv4 and IPv6 are matched separately, so public access needs both `0.0.0.0/0` and `::/0` written out.

Peers can request `-g EXAMPLE:3:42-LAST` or give an explicit end serial. Responses allow at most 1,024 operations and 4 MiB of raw object text per request. A `LAST` request with a larger backlog is answered with the first operations that fit, and the `%START` header names the last serial served; the mirror resumes after it on its next poll. An explicit range over either limit is refused. `-g EXAMPLE:1:42-LAST` returns the version 1 framing without per-operation serials, and any other version returns `%% ERROR: Invalid NRTM version`. The server checks the source-specific peer list independently of the connection's WHOIS source selection. Journal text uses the same credential redaction as public WHOIS. Snapshot replacement and source purge clear retained journal history.

Authoritative submissions add local operations in the same transaction as the registry change. `source status` reports their cursor as `local_serial`. A trusted snapshot replacement or purge creates a gap in the serial history so peers requesting across it must reload a snapshot. To bootstrap a peer, use `export snapshot --source EXAMPLE --public --file example.rpsl` and give the peer the `serial` reported by the command along with that file, or publish [scheduled exports](operations/SCHEDULED_EXPORTS.md).

After restoring an older whole database backup, keep mirroring disabled while rebuilding a previously published source. Reimport a trusted raw snapshot with `--authoritative-restore --serial-floor` set to the last serial published before recovery. The next snapshot carries a serial above that floor.

Enable scheduled NRTMv3 for an already imported non-authoritative source:

```toml
[nrtm3_sync.EXAMPLE]
endpoint = "127.0.0.1:8043"
interval_seconds = 300
base_serial = 41
```

`endpoint` is an address or a host name with a port. A name is looked up for every request, for at most five seconds, and its addresses are tried in order.

RIRRd can also load the first snapshot, and reload the mirror when the upstream has dropped the changes it needs. See [scheduled imports](operations/SCHEDULED_IMPORTS.md). It can also [restore characters](operations/TEXT_REPAIR.md) which an ISO-8859-1 journal lost.

The first update uses the snapshot's base serial. Subsequent attempts read the committed serial. The worker stages each response privately before acquiring the write gate, retries on the configured interval, and publishes only complete, valid transcripts. Each scheduled response is capped at 64 MiB. Each request has a deadline of `io_timeout_seconds`, at most 15 seconds, and one poll may spend four of them. A reply that is too large or too slow is narrowed to a finite serial range; the worker remembers the range that fitted, requests it directly on later polls and fetches the next batch at once, up to 256 batches before the interval applies again. A failed poll logs its full reason. `/ui/mirrors.json` reports only a fixed `last_error` category: `deadline`, `oversized`, `server-error`, `serial-gap`, `filter-changed`, `not-started` (no thread for the poll), `transport` or `invalid-response`.

## NRTMv4 verification and mirroring

Provide an independently obtained P-256 public key in SPKI PEM format, the compact ES256 notification, and optionally a local snapshot or delta:

```sh
rust-irrd source verify-nrtm4 --source EXAMPLE \
  --public-key peer.pem --notification update-notification-file.jose \
  --snapshot snapshot.json.gz
```

Use `--delta updates.json.gz --delta-version 42` to select a signed delta reference. Verification follows the pinned IRRd 4.5.4 profile and checks the signed metadata, timestamp, source, session, version, SHA-256 hash and JSON Text Sequence framing.

The signed RIPE and RIPE-NONAUTH feeds can carry RPSL objects up to 8 MiB,
including large RIPE-NONAUTH `aut-num` records. Other NRTMv4 sources and
authoritative submissions retain the 64 KiB object limit. Only RIPE permits
the filtered `poem` and `poetic-form` extensions.

Use a separate database when comparing a signed feed with an NRTMv3 mirror.
[NRTMv4 versions and NRTMv3 serials are independent](https://www.rfc-editor.org/rfc/rfc10063.html#section-2).
RIPE and RIPE-NONAUTH replace many `descr` and `remarks` values with
`Dummified` in the signed feed. A difference alone cannot establish a bad NRTMv3 update.
Keep the matching UTF-8 dump and its published serial for NRTMv3 verification.

To mirror from local files, stop the daemon and use `source apply-nrtm4`. Supply `--public-key` on the first application only. Repeat `--file` in the order required by the signed plan, starting with the snapshot if the plan requires one, then deltas in ascending version order:

```sh
rust-irrd source apply-nrtm4 --source EXAMPLE \
  --public-key peer.pem --notification update-notification-file.jose \
  --file snapshot.json.gz --file delta.json.gz
```

Objects, indexes and trust state commit together. Later applications use the persisted key and support an authenticated successor key and a new session snapshot. Old sessions and keys are rejected. Supply no files when the notification is already current. Source status shows the NRTMv4 session and version. Generic purge, snapshot replacement and NRTMv3 updates reject NRTMv4-managed sources to preserve their replay protection.

For a one-shot HTTPS sync, stop the daemon and run:

```sh
rust-irrd source sync-nrtm4 --source EXAMPLE --public-key peer.pem \
  --notification-url https://mirror.example.net/nrtm4/update-notification-file.jose
```

Set the URL to a trusted peer. TLS uses the WebPKI root set. The client rejects redirects and fetches only signed relative references on the same HTTPS origin, after authenticating the notification. A sync processes up to 4,096 referenced files within the configured byte limits and a 1,800-second default download budget. Use `--timeout-seconds` to set that budget. Subsequent syncs use the persisted signing key.

### Scheduled NRTMv4 client

To poll a trusted peer while serving an existing database, include `EXAMPLE` in `sources` and add this table to the daemon configuration.

```toml
[nrtm4_sync.EXAMPLE]
notification_url = "https://mirror.example.net/nrtm4/update-notification-file.jose"
public_key = "peer.pem"
interval_seconds = 300
timeout_seconds = 1800
max_files = 4096
```

- A source without committed NRTMv4 trust needs an independently obtained `public_key`. Relative paths resolve beside the TOML file. After the first successful sync, you can remove the `public_key` setting. Any file still configured must be readable at startup. Only the persisted signer and its authenticated successor are trusted for later updates. If the database does not exist yet, initialize it with the one-shot sync above before starting `server`.
- Use a non-authoritative source with no NRTMv3 receive or serving configuration and no committed NRTMv3 or local serial. Scheduled sources reject generic snapshot imports, online snapshot reconciliation and NRTMv3 updates. Up to 16 scheduled peers are supported across both protocols.
- The first poll runs as soon as a slot is available. The interval is 1–86,400 seconds. Failed polls retain the last committed source and retry with exponential backoff and jitter. The download budget defaults to 1,800 seconds and accepts 1–3,600 seconds. Within it, a request may take as long as data keeps arriving: it fails after `io_timeout_seconds` without any, 30 seconds at most. When the publisher answers that there are too many requests, the client waits and then spaces the rest, 125 ms apart at first and at most a second.
- One NRTMv4 poll at a time stages and verifies signed files outside the writer lock. `max_snapshot_bytes` independently bounds the combined compressed size and the combined decoded size. Verified downloads are appended to one private file per poll. `max_files` bounds the snapshot and delta files one signed plan may apply; it defaults to 4,096 and accepts 1–65,536. A day of one-minute deltas is 1,440 files. When a delta chain is longer than the limit and the signed snapshot is newer than the committed version, the poll restarts from that snapshot. Allow temporary space for the compressed files plus space for the database transaction. Shutdown cancels queued work and checks for cancellation between reads and records. In-flight network operations can wait for their timeout. A durable commit already in progress finishes before exit.
- `/ui/mirrors.json` exposes `nrtm4_session_id` and reports the committed version as `serial`. The `rirrd_mirror_*` metrics track progress, failures and retries. Check the session before comparing versions across a rollover.

To serve NRTMv4 yourself, let the daemon [publish a source on a
timer](operations/NRTMV4_PUBLISHER.md#scheduled-publication), or run the
[offline publisher](operations/NRTMV4_PUBLISHER.md#offline-publication). See
[public views](operations/PUBLIC_VIEWS.md) for query scope, route
preference and a separate distribution journal including RPKI-derived routes.

## Authoritative submissions

Set `authoritative_sources = ["EXAMPLE"]` alongside `sources` in TOML. Bootstrap operator-managed records and maintainers through a trusted snapshot using `import snapshot --authoritative-restore`. This flag explicitly permits full source replacement. The NRTMv3 client rejects authoritative sources.

Stop the server and run `rust-irrd update --source EXAMPLE --file changes.rpsl`. Pipe one password per line to standard input. Use `--delete` when every record in the file is a deletion. The supported write profile covers person, role, organisation, inetnum, inet6num, irt, key-cert, route, route6, AS-set, route-set, filter-set, peering-set, rtr-set, inet-rtr, aut-num, AS-block and domain creation, modification and deletion, and existing-maintainer changes. Operators bootstrap the first maintainer. AS-blocks can then be managed through authenticated updates. Domain objects require strong admin-c, tech-c and zone-c references and store delegation descriptions without changing DNS. New autonomous system records require authentication against the narrowest covering AS-block in the same source. Missing or equally specific overlapping AS-blocks cause creation to fail. Validation of aut-num identities and route origins rejects AS0, AS23456, AS65535 and AS4294967295 and accepts private-use ASNs. Authentication requires bounded `BCRYPT-PW` verification, or an older scheme enabled in `[password_hashers]`. An update requires a valid maintainer for both the existing and proposed record. A maintainer update also verifies the proposed credentials. Strong references are checked and can prevent deletion. New AS-, route-, filter-, peering- and router-sets require a leading ASN in their names. Creation also requires authentication against the same-source parent `aut-num` when it exists.

For a private installation, follow the [Linux authority runbook](operations/AUTHORITY.md).
It covers the [signed account editor](compatibility/ACCOUNT_PORTAL.md),
[Maildir and SMTP queues](compatibility/MAIL_INTAKE.md), suspension,
[operator provisioning](operations/AUTHORITATIVE_OVERRIDE.md) and
[review of legacy IRRd permissions](compatibility/ACCOUNT_MIGRATION.md).
Each extra service requires explicit configuration.

Operators can enable [key registration and revocation](compatibility/AUTHORITATIVE_KEY_CERT.md),
[detached signatures](compatibility/SIGNED_CLI_UPDATES.md),
[offline signed mail](compatibility/OFFLINE_SIGNED_MAIL.md) or
[local MFA and scoped API tokens](compatibility/LOCAL_ACCOUNTS.md).
Registration alone grants no write access. Follow the
[writer migration guide](compatibility/WRITER_MIGRATION.md) before
transferring permissions from another authority.

Route creation also checks the same-source parent when one exists. Exact or smallest enclosing address allocations take precedence over the closest strict covering route. Ambiguous equally specific parents reject creation. The authoritative parser requires unambiguous CIDR syntax and rejects default routes and unspecified host routes. It rejects AS0, AS23456, AS65535 and AS4294967295 as an origin, `aut-num` or `local-as`. The route attributes `inject`, `aggr-bndry`, `aggr-mtd`, `export-comps`, `components`, `geoidx` and `roa-uri` are stored as opaque text with IRRd's cardinality and have no effect on admission. A submitted `last-modified` line, and `rpki-ov-state` on a route, are dropped before validation and never stored, so an object fetched from WHOIS can be edited and sent back.

Configure `[authoritative_scope]` with `prefixes`, `asns` or both to reject overlapping routes and excluded origin ranges. Its `exempt_sources` applies only to scope. These policies apply to new and modified authoritative routes and leave existing and mirrored query results visible.

The old authoritative ROA-file admission settings are unsupported.
[Optional RPKI validation](operations/RPKI.md) leaves stored objects
and default query visibility unchanged. To enforce origin checks on route
writes, explicitly select sources with `authoritative_rpki_sources`. List
sources to exempt from origin validation in `rpki_excluded_sources`.

The submission applies atomically. Run `source history --source EXAMPLE` offline to read recent committed identities and actions. The history omits passwords, hashes and object bodies.

Maintainers moved from IRRd can hold `MD5-PW` or `CRYPT-PW` hashes. Both schemes are weak and off by default. `[password_hashers]` is IRRd's `auth.password_hashers` and applies to every authoritative source:

```toml
[password_hashers]
crypt-pw = "legacy"
md5-pw = "legacy"
```

- `disabled`, the default, never verifies a stored hash and refuses new ones.
- `legacy` verifies stored hashes. A submitted maintainer that contains one is refused, even if the hash is unchanged.
- `enabled` also accepts them in submitted maintainers.

IRRd's own defaults are `legacy` for `crypt-pw` and `enabled` for `md5-pw`. `BCRYPT-PW` is always enabled. As in IRRd, only the first eight bytes of a `CRYPT-PW` password count, and only seven bits of each, so anyone who learns or guesses those can authenticate. Accented and other non-ASCII characters add less than they seem to. Passwords longer than 72 bytes are refused for every scheme. `legacy_md5_sources` still lists single sources whose stored `MD5-PW` hashes verify.

To rotate a self-maintained record to bcrypt, supply the current password and the password matching the proposed bcrypt hash, or submit a placeholder as described below. Set the scheme back to `disabled` once migration is complete.

`auth: PGPKEY-` lines are refused in submitted maintainers and authorize nothing unless `[pgpkey_auth.SOURCE]` is set. See [signed updates](compatibility/SIGNED_CLI_UPDATES.md#use-the-pgpkey-lines-of-a-maintainer).

An existing maintainer can submit only `DummyValue` auth placeholders with one
distinct password. `BCRYPT-PW`, `MD5-PW` and `CRYPT-PW` placeholders are
accepted, as IRRd renders them. Public text from this server has no `auth`
line, so add the placeholder, and any `PGPKEY-` lines to keep, before resubmitting a fetched maintainer. After authenticating the stored maintainers, the
server replaces all placeholders with a fresh bcrypt hash at the library's
default cost (currently 12). Duplicate identical passwords count once. Multiple
distinct passwords, mixed real/dummy hashes and new-maintainer creation fail.
Replacement hashing shares the authentication work budget and occurs inside the
transaction before publication. The placeholder and plaintext password are never
stored. The normal CLI and HTTP paths have local and pinned-oracle coverage.

For local HTTP submission, set `http_authoritative_updates = true` alongside a loopback `http_listen`. Send JSON to `/v1/submit/` using POST to create or modify, or DELETE to remove. Use an `objects` list with one `object_text` per entry and a top-level `passwords` list. Each submission covers a single authoritative source. The server commits the batch and its audit records together. The [report](operations/AUTHORITY.md#http-submission-reports) names every object and never echoes rejected text or secrets. Free text on a continuation line may begin with `delete:`, `api-key:` or `suspension:`. A continuation that begins with `password:` or `override:` is still refused, as is any of the five as an attribute. Deleted contact and maintainer names are protected from reuse in their source.

## Development checks

See the [deployment examples](../deploy/README.md) for Docker Compose and native systemd setup and the [native packaging guide](../deploy/packages/README.md) for Debian and RPM builds on Linux x86-64 and ARM64. Linux CI defines container and package bootstrap, WHOIS and shutdown verification.

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
```

The [100,000-object Linux synthetic comparison](benchmarks/LINUX_SYNTHETIC_100K.md) records pinned-baseline import, query, memory and storage measurements. It is a bounded development checkpoint, separate from full parity and release qualification. The generator and validating load client are in [tools/bench](../tools/bench/README.md).
