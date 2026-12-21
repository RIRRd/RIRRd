# Changelog

[Home](README.md) · [Signed downloads](https://github.com/RIRRd/RIRRd/releases/latest) · [Changes since 0.1.5](https://github.com/RIRRd/RIRRd/compare/v0.1.5...dev)

## Unreleased

- A failed `accept` on the WHOIS port no longer stops the daemon. The listener retries, and the packaged systemd unit raises the open-file limit to 65,536.
- `!a`, `!g` and other commands without a parameter return IRRd's error text. bgpq4 uses the bare `!a` reply to choose server-side set expansion.
- Bare WHOIS key lookups and RIPE-style errors use the same LF frame and blank-line terminator as other RIPE replies, so `-k` clients can find the end.
- Selecting an unknown source with `!s` returns IRRd's error text.
- WHOIS object queries such as `!o`, `!r…,M` and `-i origin` return up to 262,144 objects and 96 MiB instead of failing above 16 objects or 2 MiB. Set `whois.max_objects` and `whois.max_object_bytes` to change the budgets.
- WHOIS supports `-K` for key fields and set members, `-t <class>` for object templates and `!J` for JSON source status. `-t` replies and a bare `!J` match IRRd's exact output.
- WHOIS sessions wait 30 seconds for the next line by default and honour `!t` up to 1,000 seconds. `io_timeout_seconds` no longer limits idle time. The new `[whois]` table sets both values.
- When upgrading, check the WHOIS idle limits. With `io_timeout_seconds` below 30, idle clients now hold connection slots longer: set `max_connections_per_ip` or lower `whois.max_idle_timeout_seconds`. With it above 30, the idle wait drops to 30 seconds: set `whois.idle_timeout_seconds` to keep the old wait. The packaged and example configurations now allow 32 connections per address.
- Large WHOIS replies are no longer cut off after `io_timeout_seconds` while the client keeps reading at 64 KiB per second or more on average. Set `whois.min_write_bytes_per_second` to change this rate.
- Persistent WHOIS sessions serve 1,000,000 lines by default instead of 1,024 and end with an explicit error. Set `whois.max_session_queries` to change this.
- A WHOIS query that exceeds its deadline always receives `Query timed out` before the connection closes. These timeouts are no longer logged as errors.
- A `-T` class filter applies only to its own line, as in later IRRd development. This deliberately differs from IRRd 4.5.4, where a line with only `-T` filters the next query.

## [0.1.5](docs/releases/v0.1.5.md) · 21 December 2026

- Small exact TCP WHOIS lookups (`!m`) can use a compact page already in memory. This saves a worker dispatch on eligible hits while preserving source order, visibility, redaction and response framing.
- Multi-source lookups can retain individual hits and misses to reduce memory use. New queries see a fresh view after a registry commit.
- Compact readers share decoded pages across workers. Origin-only prefix queries can reuse validated keys and lengths while checking visibility and response limits for each request.
- Writable compact imports group inverse attributes before sorting, limit buffer growth and adjust block sizes to fit the storage allocator. Existing databases remain readable and writable without conversion. [Storage and memory](docs/operations/COMPACT_SNAPSHOTS.md#space-and-performance)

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
