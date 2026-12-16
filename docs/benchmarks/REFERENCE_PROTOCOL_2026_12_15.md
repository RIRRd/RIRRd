# Synthetic protocol comparison with rust-irrd v0.1.0 — 15 December 2026

The development binary returned the expected complete answers on all five
workloads. TCP was faster in this fixture; GraphQL was slower. This is a small,
warmed, single-client comparison, not production capacity, full compatibility,
or a general ranking of the implementations.

## Artifacts and provenance

- Reference: official [paradoxnetworks/rust-irrd v0.1.0 release](https://github.com/paradoxnetworks/rust-irrd/releases/tag/v0.1.0),
  published 2026-12-15 09:39:47 UTC. Its annotated tag resolves to source commit
  `c0fec2337dc798093b5b9eb12c490111d1d4fcd1`.
- Archive `rust-irrd-0.1.0-linux-x86_64.tar.gz` SHA-256:
  `ca2eb883c05cf8072d8df590954d53a9de941c0724e5516ba6f074603d85d07b`.
  Both the published `SHA256SUMS` and GitHub release asset digest matched.
  This verifies the published artifact; it is not a reproducible-build proof.
- Extracted reference binary SHA-256:
  `582a9c1fdc65b0815cb5f504c68fe638de8b3477fe49194f42ae1d50132009cb`.
  It reports `rust-irrd 0.1.0` when run under the sandbox.
- RIRRd development binary SHA-256:
  `125a9e219c850f0c0ec91efd14081dd98c000cac21b9c7d0b237131b185b4ba0`.
  It reports `rust-irrd 0.1.0-beta.5`; this identifies the supplied development
  executable, not a benchmark of the tagged beta.5 release package.
- [Full results](REFERENCE_PROTOCOL_2026_12_15.json) and
  [standalone harness](../../tools/bench/reference_paths.py).

The generated fixture has 4,096 IPv4 routes, eight aut-num records and one
AS-set in one source. Each origin has 512 prefixes; the AS-set expands to all
4,096. Fixture SHA-256:
`4adc502f4964b3cc87c98537a11f8ffa1c2eaf08443ce386cdb64f690edb6f9d`.
There are no credentials, personal records or production database inputs.

## Controls and result checks

The host was Debian 13 x86-64, with eight visible Intel Xeon Platinum 8124M
virtual CPUs. One transient systemd service contained the harness and all child
processes: UID/GID 65534, `PrivateNetwork=yes`, `NoNewPrivileges=yes`,
`ProtectSystem=strict`, `ProtectHome=yes`, `PrivateDevices=yes`, nice 15,
`CPUQuota=200%`, `MemoryMax=4G`, `MemorySwapMax=0` and a 600-second wall limit.
The harness additionally requires that loopback is the only network interface.
All listeners use 127.0.0.1 and ephemeral ports. The reference imported from a
local fixture-only HTTP server; that server stopped before measured queries.
No external network was available to either executable. No installed units,
packages or serving data changed.

Both database cache budgets were 32 MiB, and both runtimes used two Tokio
workers. The reference retained its native 32 MiB set-expansion cache; RIRRd
retained its native query path. RPKI was disabled in both. Import used the same
fixture bytes, through each implementation's supported path; import time is
not compared. The reference uses RocksDB and RIRRd uses redb.

Each workload used 20 warm-up requests followed by 800 measured requests in
five alternating implementation-order rounds. Results below are medians of
round metrics, with one outstanding request at a time and persistent TCP/HTTP
connections. The driver's hashing and Python loop overhead are included in
wall throughput, so these figures do not estimate saturated server throughput.
All samples fit both implementations' ordinary result limits.

TCP A-frame byte counts and final C terminators are checked strictly. The
exact-object check retains every attribute and normalizes only RPSL value
alignment. Prefix sets are sorted for comparison, with duplicate prefixes
rejected and every expected prefix checked. GraphQL rejects errors, unexpected
response fields and incorrect field values. Checks run before timing, during
warm-up and after timing; the timed responses also have aggregate wire hashes.
Every round and implementation has the same semantic digest per workload.
Wire hashes preserve native serialization differences. The reference GraphQL
path is `/graphql`; RIRRd's path is `/graphql/`.

## Observations

| Workload | Reference q/s | RIRRd q/s | RIRRd change | Reference p95 ms | RIRRd p95 ms |
| --- | ---: | ---: | ---: | ---: | ---: |
| TCP exact aut-num | 12,381 | 13,928 | +12.5% | 0.098 | 0.084 |
| TCP origin, 512 prefixes | 2,707 | 5,011 | +85.1% | 0.380 | 0.193 |
| TCP AS-set, 4,096 prefixes | 410 | 1,545 | +276.9% | 2.468 | 0.535 |
| GraphQL exact aut-num | 5,341 | 3,613 | -32.4% | 0.202 | 0.324 |
| GraphQL origin, 512 prefixes | 1,691 | 1,469 | -13.1% | 0.652 | 0.738 |

The GraphQL gap remains actionable: exact-object throughput was about 32% lower
and origin-prefix throughput about 13% lower. This comparison does not isolate
which storage, GraphQL execution, admission or serialization costs explain it.
The small TCP exact difference is more exposed to host scheduling and Python
driver overhead than the larger prefix cases.

Observed process RSS ranged from 55.1–58.6 MiB for the reference and 12.1–14.1 MiB
for RIRRd after warm-up. These are process observations on a tiny dataset,
not memory requirements; they exclude filesystem cache and other cgroup memory.
The entire run peaked at 66.1 MiB cgroup memory and consumed 24.844 CPU seconds.
CPU-per-query samples use `/proc/PID/stat` ticks and are coarse for short cases.

After orderly shutdown, reference database-directory file lengths totaled
773,253 bytes; the RIRRd file length was 4,747,264 bytes. These small-store
logical lengths include different metadata/preallocation policies and are not
physical disk usage or full-catalog storage predictions. Raw `stat` block
counters are retained in the JSON only; they do not establish exclusive
physical ownership on compressed or shared filesystems.

This run does not exercise concurrent clients or writes, cold caches, IPv6,
large transit sets, RPKI refresh, mirroring throughput, failure recovery or
full-catalog memory/storage. Run those independently before making operational
claims.

## Reproduce

Download the pinned official archive and `SHA256SUMS` once, verify the archive
against the checksum above and the published list, and extract as an unprivileged
user. Preserve the release license and third-party notices. Copy the reference
executable, the RIRRd executable under test and the harness into a new private
scratch directory. Record both executable hashes. The harness refuses root and
refuses a namespace containing external interfaces.

On Debian, after preparing a new scratch directory owned by `nobody:nogroup`
(mode 0700), use the following transient sandbox. Substitute absolute paths to
the copied executables. This requires an operator with permission to create the
systemd sandbox; the benchmark itself runs unprivileged.

```sh
systemd-run --unit=rirrd-reference-bench --wait --pipe \
  -p User=nobody -p Group=nogroup -p PrivateNetwork=yes \
  -p NoNewPrivileges=yes -p ProtectSystem=strict -p ProtectHome=yes \
  -p PrivateDevices=yes -p ReadWritePaths=/var/tmp/rirrd-reference-bench \
  -p CPUQuota=200% -p MemoryMax=4G -p MemorySwapMax=0 -p Nice=15 \
  -p RuntimeMaxSec=600 -p WorkingDirectory=/var/tmp/rirrd-reference-bench \
  /usr/bin/python3 /var/tmp/rirrd-reference-bench/reference_paths.py \
  --reference /var/tmp/rirrd-reference-bench/reference \
  --candidate /var/tmp/rirrd-reference-bench/candidate \
  --work /var/tmp/rirrd-reference-bench --queries 800 --rounds 5 \
  --report /var/tmp/rirrd-reference-bench/result.json
```

The harness creates unique data subdirectories and stops every child it starts.
Retain the report and logs until reviewed. A changed binary, fixture, cache,
query shape or concurrency is a new experiment, not a continuation of these
numbers.

[Follow-up measurements for development build 73f87c2](DEV_RESULTS_2026_12_15.md)
