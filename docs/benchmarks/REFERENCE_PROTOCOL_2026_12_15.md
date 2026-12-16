# Synthetic RIRRd protocol measurements, 15 December 2026

The development build returned the expected complete answers on all five
workloads. These measurements describe a single client querying a warmed
registry. They do not establish production capacity or IRRd compatibility.

## Artifacts and provenance

The RIRRd development executable had SHA-256
`125a9e219c850f0c0ec91efd14081dd98c000cac21b9c7d0b237131b185b4ba0`.
Its version string was `rust-irrd 0.1.0-beta.5`. The test used a development
binary built from source. The tagged beta.5 package was outside this test.
See the [RIRRd records](REFERENCE_PROTOCOL_2026_12_15.json) and
[protocol harness](../../tools/bench/reference_paths.py).

The generated fixture has 4,096 IPv4 routes, eight aut-num records and one
AS-set in one source. Each origin has 512 prefixes. The AS-set expands to all
4,096. The fixture SHA-256 was
`4adc502f4964b3cc87c98537a11f8ffa1c2eaf08443ce386cdb64f690edb6f9d`.
There are no credentials, personal records or production database inputs.

## Controls and result checks

The host was Debian 13 x86-64, with eight visible Intel Xeon Platinum 8124M
virtual CPUs. A transient systemd service ran the harness as UID/GID 65534
with the restrictions shown in the [sandbox command](#reproduce). The
harness requires loopback as the only network interface. All listeners
use 127.0.0.1 and ephemeral ports. No installed units, packages or serving
data changed.

The RIRRd process used a 32 MiB redb cache and two Tokio workers. RPKI was
disabled. Timings exclude import. Each workload used 20 warm-up requests
followed by 800 measured requests per round for five rounds. The table shows
the median throughput and median p95 across those rounds. The client kept
one outstanding request at a time on persistent TCP and HTTP connections.
Wall throughput includes the driver's hashing and Python loop overhead.

The client checks TCP A-frame byte counts and final C terminators. The
exact-object check retains every attribute and normalizes only RPSL value
alignment. The client sorts prefix sets, rejects duplicate prefixes and
checks every expected prefix. It sends GraphQL requests to `/graphql/`
and rejects errors, unexpected response fields and incorrect field values.
The harness checks the answers during warm-up and verifies the last timed
response. It also hashes all timed responses. Semantic digests matched in
every round of each workload.

## Observations

| Workload | RIRRd queries/s | p95 ms |
| --- | ---: | ---: |
| TCP exact aut-num | 13,928 | 0.084 |
| TCP origin, 512 prefixes | 5,011 | 0.193 |
| TCP AS-set, 4,096 prefixes | 1,545 | 0.535 |
| GraphQL exact aut-num | 3,613 | 0.324 |
| GraphQL origin, 512 prefixes | 1,469 | 0.738 |

The process used 12.1–14.1 MiB RSS after warm-up on this small fixture.
RSS excludes filesystem cache and other cgroup memory. CPU-per-query samples
use `/proc/PID/stat` ticks and have coarse resolution for short cases.

After orderly shutdown, the RIRRd database file was 4,747,264 bytes long.
This logical size includes metadata and preallocation. The JSON also
records `stat` block counters. Neither measurement establishes exclusive
physical ownership on compressed or shared filesystems.

This run does not exercise concurrent clients or writes, cold caches, IPv6,
large transit sets, RPKI refresh, mirroring throughput, failure recovery or
full-catalog memory/storage. Run those independently before making operational
claims.

## Measurement records

The December 15 JSON files marked `source_report` are extracts. They retain
every RIRRd sample from those reports, including the candidate measurements
from separate runs. Use paired rounds only when computing the effect of a
change between builds. In the [identity results](../bench/graphql-identity-20261215.json),
`runs` holds the paired rounds and `additional_runs` holds the separate
candidate measurements. In the [worker results](GRAPHQL_WORKER_2026_12_15.json),
`worker-ab-cold` holds the paired test and `worker-reference` the separate
candidate samples.

Each extract includes the original report's Git commit and SHA-256 at the
same repository path. To verify the original in a clone with the beta.6
history, run the following from the repository root and compare the hash
with `source_report.sha256` in the extract.

```sh
report=docs/benchmarks/REFERENCE_PROTOCOL_2026_12_15.json
git show "3be04ad4860e6330c1df6143d97bc6c9e57a523a:$report" | sha256sum
```

## Reproduce

To run the same workload with two RIRRd builds, copy the earlier release as
`baseline`, the new build as `candidate` and `tools/bench/reference_paths.py`
into a new private scratch directory. Use `--native-reference` for the
earlier build. The harness creates a fresh redb database for each executable,
alternates the order each round and requires matching wire digests. Record
both executable hashes. It refuses root and any namespace with external
interfaces.

On Debian, use a scratch directory owned by `nobody:nogroup` (mode 0700)
and make both binaries executable by that user. The operator creating the
systemd sandbox needs permission to start transient services. The benchmark
itself runs unprivileged.

```sh
systemd-run --unit=rirrd-reference-bench --wait --pipe \
  -p User=nobody -p Group=nogroup -p PrivateNetwork=yes \
  -p NoNewPrivileges=yes -p ProtectSystem=strict -p ProtectHome=yes \
  -p PrivateDevices=yes -p ReadWritePaths=/var/tmp/rirrd-reference-bench \
  -p CPUQuota=200% -p MemoryMax=4G -p MemorySwapMax=0 -p Nice=15 \
  -p RuntimeMaxSec=600 -p WorkingDirectory=/var/tmp/rirrd-reference-bench \
  /usr/bin/python3 /var/tmp/rirrd-reference-bench/reference_paths.py \
  --native-reference --reference /var/tmp/rirrd-reference-bench/baseline \
  --candidate /var/tmp/rirrd-reference-bench/candidate \
  --work /var/tmp/rirrd-reference-bench --queries 800 --rounds 5 \
  --report /var/tmp/rirrd-reference-bench/result.json
```

The harness creates unique data subdirectories and stops every child it starts.
Retain the report and logs until reviewed. Record a new experiment when
changing binaries, fixtures, cache settings, query shape or concurrency.

[Follow-up measurements for development build 73f87c2](DEV_RESULTS_2026_12_15.md)
