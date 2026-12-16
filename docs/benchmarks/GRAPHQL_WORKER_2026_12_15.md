# GraphQL blocking-worker comparison — 15 December 2026

Executing each HTTP GraphQL operation on one blocking worker improved both
measured GraphQL workloads by about 28% relative to the previous RIRRd
build. The results describe warmed, synthetic data. Test release capacity
and IRRd compatibility separately.

## Change and safety boundary

Source commit `511fcdb654401d7893663cf46d92b77de9592564` changes only `src/graphql.rs`, based on
`5113d96e0c9bff9a5c22129da0b06c8d46b36617`.

Previously, a normal exact query made separate blocking-pool handoffs for its
snapshot and indexed lookup. Prefix queries made another handoff to materialize
scalar values. The HTTP operation now enters one blocking worker and uses the
same worker for those stages. Direct `Schema::execute` users keep their existing
async-to-blocking handoffs. A scoped thread-local guard is restored on normal
return, nested scopes and unwinding.

Parsing, schema validation, variables, directives, introspection and the normal
resolvers remain in use. There is no new query/result cache, hardcoded query
recognition or stored response. Cold database work remains off async workers.
The committed registry/RPKI view, source visibility, redaction, lookup permits,
query deadlines, completeness and aggregate result budgets remain in force.
HTTP response serialization still uses the ordinary response path.

## Validation

- All 26 focused GraphQL tests passed. This includes existing mutation/snapshot,
  RPKI generation/freshness, budget, typed-error and HTTP tests.
- New tests compare HTTP-worker execution with direct schema execution for cold
  literal queries, directives, prefix results, introspection, validation errors
  and malformed input. A scope test covers nested guards and unwinding.
- Release build, format/diff checks and strict all-target Clippy passed.
- The paired test passed all expected result and TCP framing checks
  across 50 samples (two RIRRd builds, five workloads, five rounds).
  Response digests matched across builds and rounds.

## Native before/after

The [synthetic protocol test](REFERENCE_PROTOCOL_2026_12_15.md) used one
source with 4,096 routes, eight aut-num objects and one AS-set. Both
RIRRd builds ran as UID 65534 with a loopback-only private network,
a two-CPU quota, a 4 GiB memory cap and nice 15. The runtime, database
cache settings and generated fixture were identical.

Each workload used 20 warm-up requests and 800 measured requests, in five
alternating-order rounds. The GraphQL requests carried a distinct comment on
every request to avoid syntax-cache reuse. The test measured fresh query
templates on warmed registry pages. Result contents stayed the same.

| Workload | Before q/s | After q/s | Change | Before p95 ms | After p95 ms |
| --- | ---: | ---: | ---: | ---: | ---: |
| Exact aut-num | 3,543 | 4,534 | +28.0% | 0.322 | 0.237 |
| 512-prefix origin | 1,405 | 1,800 | +28.1% | 0.820 | 0.558 |

The earlier executable had SHA-256
`125a9e219c850f0c0ec91efd14081dd98c000cac21b9c7d0b237131b185b4ba0`.
The optimized executable had SHA-256
`edf51fc3541937d8c119135670dc0b22b0a74bcab6a8a72922d738fb27bd9b75`.
It contains the production change at the source commit above. Subsequent
test-only edits were included in the test and Clippy checks.

## Reproduction and limits

The [RIRRd measurements](GRAPHQL_WORKER_2026_12_15.json) retain every
round, binary hashes, semantic and wire digests, response sizes, RSS
observations and CPU samples. In `worker-ab-cold`, `reference` identifies
the earlier RIRRd build. Both executables used separate private redb files.
The test adapter that appended a unique GraphQL comment to each request
and the logs remain with the operator. No serving database or installed
unit was used.

A separate five-round run with the ordinary query text recorded medians of
4,490 exact queries/s and 1,766 origin queries/s for the optimized build.
To repeat that workload, follow the [sandbox procedure](REFERENCE_PROTOCOL_2026_12_15.md#reproduce)
with the optimized executable as `--candidate`.

The driver is single-client Python over persistent loopback connections, with
hashing included in wall throughput. CPU-per-query uses coarse process ticks.
These runs do not establish concurrent-client throughput, cold page-cache
latency, multi-alias cold-I/O behavior, full-catalog memory, mirror/RPKI refresh
throughput or restart/recovery qualification. Test snapshot consistency
and deadline enforcement separately.
