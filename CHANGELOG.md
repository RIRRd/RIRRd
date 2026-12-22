# Changelog

[Home](README.md) · [Signed downloads](https://github.com/RIRRd/RIRRd/releases/latest) · [Changes since 0.1.5](https://github.com/RIRRd/RIRRd/compare/v0.1.5...dev)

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
