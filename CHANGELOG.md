# Changelog

[Home](README.md) · [Signed downloads](https://github.com/RIRRd/RIRRd/releases/latest) · [Changes since 0.1.10](https://github.com/RIRRd/RIRRd/compare/v0.1.10...dev)

## [0.1.10](docs/releases/v0.1.10.md) · 25 December 2026

This release uses the same database and configuration as 0.1.9. Read the [upgrade notes](docs/releases/v0.1.10.md#upgrading) before switching.

- Repeated multi-source WHOIS origin queries can reuse a complete reply. GraphQL prefix queries use indexed reads and avoid duplicate prefix allocations.
- RPKI prefix pages retain only the first 100 more-specific routes while preserving source overlaps and truncation flags. The validator allocates its prefix buckets from the input counts.
- Idle NRTMv3 polls check the cursor and class filter together without taking the writer lock. A snapshot replacement during a poll cannot restore the old cursor.
- Partial HTTP submissions now reserve the first parsed object identity even when its schema check fails.
- Initial event stream downloads release the database snapshot before flushing the final buffer. Scheduled exports skip intervals missed during a long scan.

## [0.1.9](docs/releases/v0.1.9.md) · 24 December 2026

No new settings, and the database stays the same. Read the [upgrade notes](docs/releases/v0.1.9.md#upgrading) first.

- The console has an RPKI validator page. It checks one announcement, or shows everything registered for a prefix, an address or a network with its RPKI status, the ROAs behind each answer and the state of the publication. The address of a check can be shared.
- `/v1/rpki/validate` accepts a prefix or an address without an origin, and an origin without a prefix. A request with both answers as before. [RPKI over HTTP](docs/operations/API_COMMANDS.md#check-rpki-coverage-and-an-origin)
- The console shows registry answers as cards with links between objects. The RPSL text stays one click away.
- Queries for what covers an address, a prefix or an AS number search the index for blocks which exist, instead of trying every length in every source. They answer the same with much less work.
- An HTTP request waits up to 250 milliseconds for a free slot before it is refused with 503, so a short burst no longer fails.
- Browsers check the files of the console with an ETag instead of downloading them again, and the console asks for fresh numbers less often.
- The public HTTP limiter remembers 16,384 clients instead of 4,096.

## [0.1.8](docs/releases/v0.1.8.md) · 23 December 2026

New features are off until configured. Read the [upgrade notes](docs/releases/v0.1.8.md#upgrading) first.

- **Configuration** — `[imports.SOURCE]` accepts `ftp://` and `http://` URLs with `allow_plaintext = true`, for the many registries which publish in no other way. Off by default, because neither authenticates the server or the data. The configuration converter writes it. 0.1.7 refuses to start with the new key. [FTP and HTTP](docs/operations/SCHEDULED_IMPORTS.md#ftp-and-http)
- **Configuration** — `http_partial_submissions = true` lets `/v1/submit/` accept the valid objects of a submission and refuse only the others, each with a reason, as IRRd does. Off by default: one refused object still refuses the whole submission. [Partial submissions](docs/operations/AUTHORITY.md#accept-part-of-a-submission)
- **Configuration** — `[text_repair.SOURCE]` restores letters such as `ł` which RIPE and others send as `?` in their NRTMv3 journal. Once a day it compares the mirror with the UTF-8 snapshot of the registry, and changes only objects which are otherwise identical. Off by default. [Text repair](docs/operations/TEXT_REPAIR.md)
- A first NRTMv4 download of a large source no longer fails on a slower line. Before, the whole snapshot had to arrive within `io_timeout_seconds`, 30 seconds at most; now only silence of that length ends it. The download budget is 1,800 seconds by default instead of 600, and after a publisher asks for fewer requests the client no longer waits a full second before each remaining file.
- A reload refuses to replace an NRTMv4 mirror by an NRTMv3 mirror or an import. Before, it was accepted and the new worker then failed.
- The private dashboard no longer counts the objects of a source which a reload removed.

## [0.1.7](docs/releases/v0.1.7.md) · 23 December 2026

New features are off until configured. `SIGHUP` now applies changes which it refused before. Read the [upgrade notes](docs/releases/v0.1.7.md#upgrading) first.

### Configuration reload

- `SIGHUP` now applies changes to `nrtm3_sync`, `nrtm4_sync`, `imports`, `exports` and `nrtm4_publish` without a restart. Only workers whose settings changed are stopped and started; a stopped one finishes or rolls back its work first. Removing a source keeps its data. [Signals](docs/RUNBOOK.md#signals)
- `SIGHUP` also applies `sources`, `source_aliases`, `sources_default`, `http_sources` and `http_whois_sources` over WHOIS, HTTP and GraphQL. A change of the HTTP-visible sources needs a restart while the event stream is in use, and `authoritative_sources` always does.

### Maintainer authentication

- **Configuration** — `[password_hashers]` accepts IRRd's `CRYPT-PW` and `MD5-PW` hashes with the modes of `auth.password_hashers`: `disabled`, `legacy` or `enabled`. Both are disabled unless set, and `legacy_md5_sources` still works. The configuration converter carries the modes over; a scheme `irrd.yaml` leaves unset stays disabled, and the report says so. [Password schemes](docs/RUNBOOK.md#authoritative-submissions)
- **Configuration** — `[pgpkey_auth.SOURCE]` lets the `auth: PGPKEY-` lines of a maintainer authorize `signed-update` requests without a delegation, when that maintainer alone maintains the key-cert. Off by default. [PGPKEY lines](docs/compatibility/SIGNED_CLI_UPDATES.md#use-the-pgpkey-lines-of-a-maintainer)

### NRTM mirroring and export

- **Configuration** — `[imports.SOURCE]` lets the running daemon download and load snapshots over HTTPS or from local files, like IRRd's `import_source`, `import_serial_source` and `import_timer`. An NRTMv3 mirror with this table loads its first snapshot itself, and reloads when its upstream no longer has the changes it needs. A failed, incomplete or much smaller snapshot leaves the present data in place. It is off by default and needs a compact database. The configuration converter writes the table. [Scheduled imports](docs/operations/SCHEDULED_IMPORTS.md)
- **Configuration** — `nrtm3_sync.SOURCE.endpoint` and `source sync-nrtm3 --endpoint` accept host names. 0.1.6 refuses to start with one: use an address again before rolling back.
- **Configuration** — `[nrtm4_publish.SOURCE]` publishes a source over NRTMv4 from the running daemon every minute, like IRRd's `nrtm4_server_*` settings. It is off by default. Hidden objects are left out, and deleted or added when their visibility changes. A session survives restarts and crashes; when the history cannot be continued, a new session with a fresh snapshot starts. Renaming the next key file over the active one rotates the key without a restart. `!J`, GraphQL, the status page and metrics report the publication. The `source publish-nrtm4` command still works, with existing directories too. [Scheduled publication](docs/operations/NRTMV4_PUBLISHER.md#scheduled-publication)

## [0.1.6](docs/releases/v0.1.6.md) · 22 December 2026

Several defaults change. Read the [upgrade notes](docs/releases/v0.1.6.md#upgrading) first.

### WHOIS

- RIPE free text works like IRRd and GraphQL `textSearch`: an AS number also returns every containing `as-block`, and other text also matches `person` and `role` names, up to 4,096 contacts. Past that, an exact primary key still answers with a comment that name results are omitted. Name search needs a compact database once a registry holds more than 32,768 contacts.
- GraphQL `textSearch` uses the same per-page name summaries, so a name that matches little no longer fails on large registries.
- **Configuration** — `sources_default` sets which sources, in which order, answer a WHOIS client that has not used `!s` or `-s`; `-a` returns to it. Unset keeps the previous behaviour.
- **Configuration** — GraphQL now follows `sources_default` for queries without `sources` (not `databaseStatus`) and `ipv4_only_route_set_members` in `recursiveSetMembers`, as IRRd does. Unset, nothing changes.
- Route searches, `-i`, `!o` and free text list objects by address, then AS number, then primary key across all selected sources, as IRRd does. Before, they were grouped by source and in places ordered by class or as text. Clients that depend on the old order need a change.
- **Configuration** — `[compatibility]` `ipv4_only_route_set_members = true` leaves IPv6 prefixes out of `!i`. `asdot_queries = false` refuses ASDOT numbers; the default stays true, unlike IRRd.
- `!fno-rpki-filter`, `!fno-scope-filter` and `!fno-route-preference-filter` answer with IRRd's sentence instead of a bare `C`.
- Client names from `!n` and `-V` are logged at debug level, bounded and escaped.
- Bare WHOIS key lookups and RIPE-style errors use the same LF frame and blank-line terminator as other RIPE replies, so `-k` clients can find the end.
- Selecting an unknown source with `!s` returns IRRd's error text.
- WHOIS object queries such as `!o`, `!r…,M` and `-i origin` return up to 262,144 objects and 96 MiB instead of failing above 16 objects or 2 MiB. Set `whois.max_objects` and `whois.max_object_bytes` to change the budgets.
- WHOIS replies above 256 KiB, over TCP and HTTP, share `whois.reply_memory_bytes` (default 256 MiB) until they are delivered, and at most four lookups of more than 4,096 objects collect at once; while four do, others stop at 1,024 objects. A lookup that does not fit answers `Large query capacity busy; retry later`; other small replies are not affected. Replies with whole objects leave a quarter of that memory to set and origin replies. A large reply must be read within five minutes plus `io_timeout_seconds`, and a very large one faster while others need the memory. A slow WHOIS reader no longer blocks large set expansions for others.
- **Rolling back to 0.1.5 needs the 0.1.5 configuration file.** 0.1.5 refuses to start with a key it does not know, such as the `[whois]` table. Keep a copy of the file before adding new keys. [Rolling back](docs/RUNBOOK.md#rolling-back-to-019)
- WHOIS supports `-K` for key fields and set members, `-t <class>` for object templates and `!J` for JSON source status. `-t` replies and a bare `!J` match IRRd's exact output.
- WHOIS sessions wait 30 seconds for the next line by default and honour `!t` up to 1,000 seconds. `io_timeout_seconds` no longer limits idle time. The new `[whois]` table sets both values.
- When upgrading, check the WHOIS idle limits. With `io_timeout_seconds` below 30, idle clients now hold connection slots longer, within the per-client limit and session lifetime below: set `max_connections_per_ip` or lower `whois.max_idle_timeout_seconds`. With it above 30, the idle wait drops to 30 seconds: set `whois.idle_timeout_seconds` to keep the old wait. The packaged and example configurations set `max_connections_per_ip = 32`.
- Large WHOIS replies are no longer cut off after `io_timeout_seconds` while the client keeps reading at 64 KiB per second or more on average. Set `whois.min_write_bytes_per_second` to change this rate. WHOIS sessions use a 256 KiB send buffer, and a client that stops reading is dropped after `io_timeout_seconds` plus the time to read 256 KiB at that rate (4 seconds by default).
- Persistent WHOIS sessions serve 1,000,000 lines by default instead of 1,024 and end with an explicit error. Set `whois.max_session_queries` to change this.
- A WHOIS query that exceeds its deadline always receives `Query timed out` before the connection closes. These timeouts are no longer logged as errors.
- A `-T` class filter applies only to its own line, as in IRRd 4.5.6. This deliberately differs from IRRd 4.5.4, where a line with only `-T` filters the next query.
- WHOIS connections are limited per client by default: a quarter of `max_connections` for each IPv4 address or IPv6 /64, with loopback exempt unless `max_connections_per_ip` is set. A session reads no further query after `whois.session_seconds` (default 600), pipelined or not; a reply already under way is completed while the client keeps reading; one that stops reading is dropped after 5 seconds plus the time to read 256 KiB at `whois.min_write_bytes_per_second` (4 seconds by default). `!!` no longer restarts the idle timeout, and a refused connection receives `%% ERROR: Too many connections` and is counted in `rirrd_whois_rejected_total`.

### Access control, status page and migration

- **Configuration** — `whois_access_list` restricts TCP WHOIS to listed addresses and prefixes, like IRRd's `server.whois.access_list`. Unset, the listener stays open.
- `GET /v1/status/` returns IRRd's text status page. It is closed to everyone until `status_access_list` admits the client. [Access lists and the status page](docs/RUNBOOK.md#access-lists-and-the-status-page)
- **Configuration** — `event_stream_access_list` opens IRRd's event stream: `GET /v1/event-stream/initial/` downloads all objects, and the WebSocket `/v1/event-stream/` sends later changes. It is closed to everyone by default. Clients must download again after a daemon restart. [Event stream](docs/operations/EVENT_STREAM.md)
- The status page uses IRRd's table layout and blank lines, lists sources by name and adds IRRd's `NRTMv4 server` and `Last internal status update` lines. Scripts that match the earlier layout need a change.
- All three lists reload on `SIGHUP`.
- `tools/convert_irrd_config.py` converts `irrd.yaml` to RIRRd TOML and reports every setting, including the unsupported ones. IRRd export settings become `[exports.SOURCE]`; create the directories first. [Converting](docs/RUNBOOK.md#converting-an-irrd-configuration)

### Runtime, signals and reload

- `SIGHUP` reloads the configuration instead of being ignored. It validates the configuration file and applies `max_connections_per_ip`, `connection_limit_exempt_ips`, `nrtm3_serve`, the `http_public_policy` rates and the new `log_level` key, which refuses a mistyped level; an invalid file, a file the daemon could not start with, or a change to any other key, including the `[whois]` table, or to the `--rpki-config` file keeps the running settings. A `SIGHUP` during startup is applied once the daemon serves. `SIGUSR1` is still logged and ignored, and the packaged unit gains `ExecReload`. [Signals](docs/RUNBOOK.md#signals)
- Shutdown drains for at most 20 seconds, within which a started mirror apply or snapshot reconciliation may still commit, and a second signal ends it at once. The HTTP listener closes requests that stall while being received or answered, without timing a running handler, and limits connections with the new `http_max_connections` key (default 256).
- A full public HTTP rate-limit table no longer rejects every new client. Refilled entries are dropped and the remaining new clients share one bounded budget.
- Online repack, snapshot reconciliation, NRTMv3 mirror polls, RPKI reloads and health probes run on their own threads, so they no longer take query workers. `max_blocking_threads` now sizes query concurrency only and must be at least 2.
- A maintenance thread that cannot start no longer ends the daemon. The mirror poll, RPKI reload or snapshot request fails and is retried.

### NRTM mirroring and export

- The scheduled NRTMv4 client stages a signed plan in one private file and applies up to `max_files` snapshot and delta files (default 4,096, previously a fixed 512). A delta chain longer than the limit restarts from a newer signed snapshot.
- Scheduled NRTMv3 catch-up remembers the serial range that fitted, fetches the next batch at once and gives each request its own deadline. A reply that is too slow is narrowed like one that is too large.
- A failed NRTMv3 poll logs its reason, including the upstream's error line. `/ui/mirrors.json` adds a fixed `last_error` category.
- **Configuration** — `allow_serial_gaps = true` on an NRTMv3 mirror accepts upstreams that omit serials. Such a source keeps no downstream journal. The default stays strict.
- **Configuration** — `nrtm3_serve` entries can be CIDR prefixes as well as single addresses.
- **Configuration** — `[exports.SOURCE]` writes `source.db.gz` and `SOURCE.CURRENTSERIAL` from the running daemon on a timer, like IRRd's `export_destination` and `export_timer`. It is off by default. Credentials are removed unless `destination_unfiltered` is set. Objects hidden by the configured origin validation filter, scope or route preference are left out, and an export waits while that validation has no current data. `min_free_bytes` (default 2 GiB) stops an export before it uses the space reserve. `!j`, `!J`, GraphQL `serialLastExport` and the status page report the last exported serial. [Scheduled exports](docs/operations/SCHEDULED_EXPORTS.md)
- `-g SOURCE:1:…` returns NRTM version 1 framing, and other versions return `%% ERROR: Invalid NRTM version`.

### RPKI

- `rpki_excluded_sources` exempts sources from origin validation, like IRRd's `rpki_excluded`. Their routes stay visible and report `not_found`. [Query status](docs/compatibility/RPKI_QUERY_STATUS.md)
- Native validation keeps the longest permitted lifetime when several ROAs authorize the same payload, and each ASPA provider keeps the lifetime of its own object.
- A record expiry no longer interrupts RTR transfers. Transfer time scales with the table size, waiting routers get a longer queue and an error report instead of a disconnect, and the End of Data timers follow the publication age limit.
- Nearby RPKI record expiries share one rebuild and one RTR serial. Set `expiry_coalesce_seconds = 0` to remove each record at its exact deadline.
- RPKI status and metrics report rejected publication points and payloads outside trust anchor constraints, separately from repository synchronization.
- A running server accepts SLURM changes that hide many VRPs. Use `rpki refresh --accept-coverage-loss` to publish an intentional loss, such as after removing a trust anchor.
- The server decodes an RPKI export once per load and no longer repeats a rejected file on every reload interval, unless only the clock was the reason. New metrics count reload failures and give the reason.
- Authoritative updates are checked again, rather than rejected, when an unrelated RPKI change arrives during the submission.

### Authoritative updates and GraphQL

- GraphQL journal queries keep working after an operator override or a suspension on the same source. Suspension and reactivation entries report the origin `suspension`. [Journal access](docs/operations/GRAPHQL_JOURNAL.md)
- Authoritative submissions drop a supplied `last-modified` line, and `rpki-ov-state` on routes, instead of rejecting the object. An object fetched from WHOIS can be edited and sent back, or deleted as fetched with the operator override.
- HTTP submissions accept folded free text that begins with `delete:`, `api-key:` or `suspension:`. Continuations that begin with `password:` or `override:` are still refused.
- `/v1/submit/` reports name every object with its primary key, a fixed error category and a create, modify or delete type, and return the public text of accepted objects. Unparsable objects and mixed sources get a report instead of HTTP 400. Batches stay atomic. A rejected POST is typed only while the write slot is free. [Report format](docs/operations/AUTHORITY.md#http-submission-reports)
- Routes accept `inject`, `aggr-bndry`, `aggr-mtd`, `export-comps`, `components`, `geoidx` and `roa-uri` as opaque text. A test compares every class schema with the pinned IRRd attribute table.
- Maintainer updates accept `MD5-PW DummyValue` and `CRYPT-PW DummyValue` placeholders and replace them with one bcrypt hash.
- **Configuration** — `graphql_resident_lookups = true` answers small exact GraphQL lookups on compact storage without a query worker when their objects are already in memory. It is off by default, needs a restart and raises the median latency of other connections under load. [Conditions and measured cost](docs/operations/COMPACT_SNAPSHOTS.md#resident-graphql-lookups)
- GraphQL `databaseStatus` returns `objectClassFilter` for filtered mirrors and reports every configured source when `sources` is omitted.

## [0.1.5](docs/releases/v0.1.5.md) · 22 December 2026

- **Security:** a small GraphQL request without a login could stop the daemon or exhaust its memory. Upgrade servers that accept GraphQL from untrusted clients. [Details](docs/releases/v0.1.5.md)
- Small exact TCP WHOIS lookups (`!m`) can use a compact page already in memory. This saves a worker dispatch on eligible hits while preserving source order, visibility, redaction and response framing.
- Multi-source lookups can retain individual results to reduce memory use. New queries see a fresh view after a registry commit.
- Multi-source lookups of absent keys no longer expand a leaf in every source for each new key. Readers keep bounded per-leaf key digests that prove a key absent. On a synthetic 21-source registry this removes a slowdown found in an earlier 0.1.5 build, also confirmed on a copy of real registry data. [Measurements and limits](docs/benchmarks/NEGATIVE_CHURN_2026_12_21.md)
- Compact readers share decoded pages across workers. Origin-only prefix queries can reuse validated keys and lengths while checking visibility and response limits for each request.
- Writable compact imports group inverse attributes before sorting, limit buffer growth and adjust block sizes to fit the storage allocator. Existing databases remain readable and writable without conversion. [Storage and memory](docs/operations/COMPACT_SNAPSHOTS.md#space-and-performance)
- A failed `accept` on the WHOIS port or the snapshot control socket no longer stops the daemon. The listener logs resource errors and retries.
- `SIGHUP` and `SIGUSR1` no longer stop the daemon. Each is logged and ignored; configuration changes still need a restart. [Signals](docs/RUNBOOK.md#signals)
- `!a`, `!g` and other commands without a required parameter return IRRd's error text. bgpq4 uses the bare `!a` reply to choose server-side set expansion.
- The NRTMv3 server answers `-g SOURCE:3:N-LAST` with the first 1,024 operations or 4 MiB when the backlog is larger, naming the last serial served in the header. A mirror that fell behind within the retained journal can catch up in batches. Explicit ranges over the limit are still refused.
- GraphQL bounds the nesting, size, name length, fragment expansion, complexity, variables, introspection depth and field conflicts of a document before validating it, and returns at most 100 errors for a rejected document. Accepted queries keep their answers.
- The packaged systemd unit adds kernel, namespace, process visibility and executable-memory restrictions. [Native Linux with systemd](deploy/README.md#native-linux-with-systemd)
- The Dockerfile pins its Rust and Debian base images by digest, matching the native package builds.

## [0.1.4](docs/releases/v0.1.4.md) · 21 December 2026

- RPKI refresh and CLI status count validated records without building lookup indexes. Stable publisher failures skip retry preparation. Route status checks try the most specific covering prefix first while explanations retain their existing order.
- RPKI refreshes can retry a newly failing publisher even when another recovers. The collector checks both RRDP notifications and payloads before reporting success and can fall back to rsync immediately. The refresh command reports the two transports separately.
- Signed RIPE-NONAUTH snapshots and deltas now accept large aut-num objects under the existing RIPE import limit. Authoritative submission limits stay unchanged.
- Dense snapshot updates prepare compact blocks before locking the registry for writes. Other sources can keep following NRTM during preparation.
- New and repacked writable compact databases reserve less space for allocation maps. Offline compaction reports the actual closed file size.
- Writable snapshot imports fill gaps in partially occupied pages and share one timestamp per bulk load. Edits retain individual timestamps. Short index keys avoid heap allocations.
- [Writable compact storage](docs/operations/COMPACT_SNAPSHOTS.md) supports multiple sources, transactional NRTMv3 and NRTMv4 changes, reconciliation and authoritative submissions. Convert an offline copy with `database to-compact --file PATH`.
- **CLI change** — `import snapshot --compact` now creates a writable registry. Use `--compact-read-only` for the previous single-source image format. Existing images remain readable. Keep the original database for [rollback](docs/releases/v0.1.4.md#upgrading) because older versions cannot open the new writable format.

## [0.1.3](docs/releases/v0.1.3.md) · 20 December 2026

- Snapshot imports prepare lookup attributes alongside parsing and batch class counts in the same transaction. Index comparisons preserve existing string ordering without repeatedly decoding keys. The standalone benchmark uses the production reader again.
- Exact GraphQL lookups skip unused filters and concurrent requests can read cached documents in parallel.
- Small cached WHOIS set expansions can reply directly when the registry revision matches. Filtered requests and busy caches use the normal query worker.
- A temporary drop in RPKI repository coverage can trigger a bounded retry even when individual records are expiring. The validator checks how many authorizations will still be valid overall and for each trust anchor.
- The dashboard shows the next RPKI record expiry separately from the publication age limit and identifies locally verified archive restores.

## [0.1.2](docs/releases/v0.1.2.md) · 20 December 2026

- The installer rejects blank or missing download directories before attempting an installation. The [package guide](deploy/packages/README.md) covers all four Linux packages and first startup.
- RPKI keeps surviving provider authorizations when a shorter-lived ASPA expires. A fresh publication can recover from an empty prior view with local filters enabled.
- The status endpoint and Prometheus metrics distinguish the next record expiry from the publication age limit. Coverage metrics include synced and total repositories when available.
- Dashboard lookups accept bare AS numbers and leading double colons in IPv6 addresses. Changing a query clears previous output and cancels pending requests.

## [0.1.1](docs/releases/v0.1.1.md) · 16 December 2026

- Concurrent queries reuse the same immutable database and object table until the next registry commit.
- File imports overlap parsing with indexing and roll back incomplete input.
- Repository diagnostics recognise additional DNS errors from the validator and rsync.

- The Rust RPKI reader shares trust-anchor names and narrows lookups in large prefix tables. [Benchmark and methodology](docs/bench/RPKI_SNAPSHOT.md)
- New regression tests cover directory boundaries, expiry, malformed input and repository navigation.
- Chromium startup diagnostics now record the launch phase separately from dashboard checks.

## [0.1.0](docs/releases/v0.1.0.md) · 16 December 2026

- Generate prefix lists and AS paths in Rust with per-origin RPKI filtering for prefixes.
- Run the Linux repository validator or supply a trusted export. Native packages include rsync.
- Verify signed DEB and RPM downloads for x86-64 and ARM64 through the stable installer.

**Upgrading the validator?** Start with an empty cache directory. Keep the previous cache and export for rollback.
Read the [upgrade guide](docs/releases/v0.1.0.md#upgrading) and [deployment limits](docs/RELEASE_STATUS.md).

## Earlier releases

| Release notes | Highlights |
| --- | --- |
| [0.1.0-beta.6](docs/releases/v0.1.0-beta.6.md) | RPKI, private authority staging and signed downloads |
| [0.1.0-beta.5](docs/releases/v0.1.0-beta.5.md) | Mirroring correction and console updates |
| [0.1.0-beta.4](docs/releases/v0.1.0-beta.4.md) | Query bounds and authoritative compatibility |
| [0.1.0-beta.3](docs/releases/v0.1.0-beta.3.md) | Registry queries, storage and resource use |
| [0.1.0-beta.2](docs/releases/v0.1.0-beta.2.md) | Early beta changes and upgrade instructions |
| [0.1.0-beta.1](docs/releases/v0.1.0-beta.1.md) | Initial beta |
