# SurrealKV and redb: isolated IRR workload, 2026-12-15

Retain redb for the current daemon. SurrealKV is a credible candidate for a separate backend prototype: it improved durable mutation throughput and closed disk usage here, but increased harness process memory and slowed reads. This test does not justify replacing the production engine.

The new benchmark is original code under `tools/kv-bench/`, with an independent manifest and lock. No reference repository code was copied, and no serving redb file was read or changed. Raw public input remains private on the benchmark VM; the committed JSON contains receipts and metrics, not object bodies. Runtime dependencies and registry formats are unchanged.

## Versions and controls

- redb **2.6.3**, matching this checkout, with `Durability::Immediate` on every commit.
- SurrealKV **1.4.0**, the highest non-yanked stable release returned by crates.io on the test date and compatible with the host toolchain. Every commit explicitly uses `Durability::Immediate`; its default Eventual mode is not used.
- SurrealKV is tested without engine compression and with Zstd at every SST level. Version history, value-log separation and encryption are disabled. Read snapshots explicitly use `Mode::ReadOnly`.
- Each engine has a 64 MiB read/block cache; SurrealKV also has a 32 MiB memtable arena setting. This is not a total-memory limit: transaction buffers, values and the common correctness model consume additional memory.
- The virtual host has eight logical CPUs and about 31 GiB available RAM. Each job is limited to two CPU equivalents and 5 GiB including page cache, with no swap. Compilation uses two jobs. Runs are sequential; engine order rotates over three rounds on each filesystem.
- ext4 and the deployed `compress-force=zstd:3` Btrfs layout are tested separately. The Btrfs experiment has its own private subvolume; parent rollback snapshots do not share its data. Production maintenance and services are unchanged.
- RocksDB was not tested: there was no existing native RocksDB library on the host. A new bundled C++ build was deferred to keep this evaluation focused and bounded. These results establish no comparison with RocksDB or the reference daemon's end-to-end performance.

Primary API references: [SurrealKV 1.4.0](https://crates.io/crates/surrealkv/1.4.0), [SurrealKV durability](https://docs.rs/surrealkv/1.4.0/surrealkv/enum.Durability.html), [redb 2.6.3 durability](https://docs.rs/redb/2.6.3/redb/enum.Durability.html). Exact dependencies are in the separate Cargo.lock.

## Actual input and workload

The frozen corpus contains **60,000 unique objects**, from fresh official APNIC route/aut-num/route6, RIPE route, ARIN and RADB snapshots. It contains 30,000 IPv4 routes, 10,000 IPv6 routes, 14,458 aut-num and 5,542 as-set records. The corpus SHA-256 is `97464a3fd04ad789dd447e40a08a669186c9a72c62962af284e1cbfaa2d703dc`.

These are intentional whole-object prefix samples, not complete snapshots or a random population sample. Gzip reading stops at the sample count, so full-stream CRC is not claimed. RIPE's legacy split export is decoded as Latin1; other inputs use UTF8. RADB uses its official unauthenticated anonymous FTP export; its checksum identifies received data and is not publisher authentication. Receipts include URL, bytes, fetch time, available publisher timestamp and prefix checksum. No dataset is sourced from a live database.

A small benchmark normalizer extracts identities, origin, maintainer and IP prefix attributes. It is not the production RPSL parser. Both engines use identical byte keys and values in one ordered KV namespace: objects, exact-key index, origin index, maintainer inverse index, numeric prefix index and a serial marker. Object values include text and extracted metadata as JSON. Native redb's multi-table layout, complete RPSL semantics and whole-daemon overhead are not reproduced.

Each fresh engine run performs:

1. One atomic transaction containing all 60,000 objects and indexes, in the same deterministic shuffled order.
2. 100,000 point lookups (5% explicit misses) in short snapshots, followed by 4,000 bounded index ranges: 2,000 exact-key ranges and 2,000 numeric address-window ranges, including 1,499 IPv4 and 501 IPv6 queries, capped at 100 entries each. These address-window scans are not an implementation of every WHOIS covering-prefix policy.
3. 2,000 indexed updates in 100-object durable batches; 1,000 indexed deletes in 100-object batches; 100 single-object durable commits. Mutations also commit the serial marker. The original read snapshot remains pinned through these writes.
4. Full ordered key/value SHA-256 comparison against a BTreeMap oracle; old-snapshot stability, read-your-own-writes, hidden uncommitted writes and rollback checks.
5. Graceful close/reopen, another 100,000 lookups before warming the reopened engine cache, and a full state check. The OS page cache is intentionally retained to avoid disturbing production.
6. A helper acknowledges a synced object/index/serial commit, stages a different uncommitted transaction, and exits without destructors. Reopen must recover the acknowledged batch and omit the staged changes. This tests abrupt process exit, not power loss or corrupted media.

Index construction and expected-model preparation are outside timed commit phases. Full-state checks are outside the individual workload timings. Process memory includes the common loaded corpus, oracle, correctness scans and engine; it is not engine-only or daemon idle memory.

## Results

All **18 final runs passed** every correctness check. Every engine and round produced the same final logical SHA-256: `be939ce8690f8caba2d5c4336f6a2fccc88fcca0b28911bf30945482b23fddc1`. The JSON records the measured binary hash, corpus hash, all rounds, median/min/max and maintenance controls. Pilot runs with earlier harness settings are excluded.

Values below are three-round medians. Timings are milliseconds for the entire named workload; smaller is better. Memory is per-process Linux VmHWM, in MiB. This shared virtual host and three rounds support directional observations, not formal statistical confidence or universal speed ratios.

### ext4

| Workload | redb | SurrealKV | SurrealKV Zstd |
|---|---:|---:|---:|
| Atomic 60k load | 2103.81 | 2157.47 | 2009.56 |
| 100k warm points | 231.37 | 267.75 | 287.51 |
| 4k bounded ranges | 51.78 | 56.86 | 56.95 |
| 2k batch updates | 359.28 | 384.05 | 87.16 |
| 1k batch deletes | 138.49 | 40.10 | 38.27 |
| 100 single commits | 198.88 | 152.49 | 88.42 |
| Reopen | 2.03 | 27.43 | 17.60 |
| 100k post-reopen points | 229.54 | 269.78 | 299.39 |
| Process peak MiB | 279.75 | 541.25 | 545.32 |

### btrfs

| Workload | redb | SurrealKV | SurrealKV Zstd |
|---|---:|---:|---:|
| Atomic 60k load | 2472.79 | 1786.78 | 1819.80 |
| 100k warm points | 220.14 | 245.35 | 287.83 |
| 4k bounded ranges | 50.88 | 55.09 | 56.38 |
| 2k batch updates | 519.68 | 114.09 | 117.63 |
| 1k batch deletes | 206.61 | 41.17 | 44.34 |
| 100 single commits | 343.92 | 180.52 | 192.42 |
| Reopen | 5.43 | 12.89 | 8.26 |
| 100k post-reopen points | 223.15 | 252.70 | 277.71 |
| Process peak MiB | 281.02 | 547.42 | 547.78 |

SurrealKV without engine compression improved Btrfs load time by about 1.38x, indexed updates 4.55x, deletes 5.02x and single commits 1.91x. Redb's warm point and range workloads were about 1.11x and 1.08x faster. The SurrealKV harness process peak was about 1.95x redb's. Ext4 mutation results varied considerably; inspect min/max before extrapolating.

## Space and maintenance

The following are closed-engine file measurements after mutation/recovery. Ext4 uses allocated file blocks. Btrfs uses `compsize -b TOTAL Disk Usage`, which counts compressed data extents and excludes filesystem metadata and the preallocated loop-image reservation. `st_blocks` is retained in raw metrics but is not interpreted as compressed physical usage.

| Closed data measurement, MiB | redb | SurrealKV | SurrealKV Zstd |
|---|---:|---:|---:|
| ext4 | 176.61 | 52.00 | 6.92 |
| btrfs | 29.74 | 7.61 | 6.91 |

An additional native redb `Database::compact()` control was run offline on all six owned redb databases, with full logical hashes checked before and after. It reduced file length from257.51 MiB to127.05 MiB, taking roughly1.2–1.7 seconds. Ext4 allocated blocks fell to127.05 MiB. Btrfs compressed data grew from about29.74 MiB to41.42–49.36 MiB because in-place page relocation changed the compression layout. The raw records and indexes were unchanged.

This is why file length, allocated blocks and compressed data must be reported separately. No manual full SurrealKV compaction, redb repack, sequential-copy layout pass or production extent-recompression workflow was applied. These are short-run layouts, not proof of long-term disk amplification. Actual production redb recompression can change the comparison materially.

## Recommendation and remaining conditions

Keep the deployed redb backend. The SurrealKV result is promising for durable mutation-heavy use and compact disk representation, but a blind dependency swap would lose tested behavior. The harness measures storage primitives; it is not a feature-complete backend port.

Before an optional SurrealKV backend is considered for production, require:

- Full native Store parity: all object/index tables, source serials, journal retention, authoritative audits/protected names, prefix semantics, migration/backfill and consistent query views.
- Real largest-source atomic replacement/reconciliation inside the 5 GiB operating budget. SurrealKV buffers a transaction write set; the 60k sample does not establish feasibility for millions of records. Memtable/cache settings are not a transaction-memory bound.
- Sustained churn and long-reader tests that include compaction debt, not only a short workload; multi-source contention and rollback/error-path tests.
- Directory checkpoint/backup and recovery integration, migration/rollback procedures and the existing crash/Windows/Linux checks. The current raw-redb backup format cannot simply be reused for an LSM directory.
- Fault-injection or power-failure simulation beyond process exit, followed by all logical integrity checks.

The controls are repeatable using `tools/kv-bench/README.md`. Raw benchmark outputs are retained privately at `/var/tmp/rirrd-kv-ro-ext4-20261215` and `/srv/rirrd-storage/kv-bench-20261215/results`; corpus and provenance are at `/var/tmp/rirrd-public-bench-20261215/kv-corpus-final`. Only benchmark-owned paths were opened or modified.
