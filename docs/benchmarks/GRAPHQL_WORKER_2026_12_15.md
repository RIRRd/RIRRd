# GraphQL blocking-worker comparison — 15 December 2026

Executing each HTTP GraphQL operation on one blocking worker improved both
measured GraphQL workloads by about 28%. It narrowed the reference gap, but did
not fully close it. These are development measurements on synthetic warmed data,
not release capacity or complete IRRd qualification.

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
- Both five-round benchmark runs passed all expected semantic and strict TCP
  framing checks: 100 workload samples in total. Native A/B response digests
  match across implementations and rounds.

## Native before/after

The same 4,105-object fixture and sandbox described in the
[reference comparison](REFERENCE_PROTOCOL_2026_12_15.md) were reused: one source,
4,096 routes, eight origins, one AS-set; UID 65534, loopback-only private network,
2 CPU quota, 4 GiB memory cap, nice 15. Each implementation retained its normal
limits. The runtime/database cache settings and generated fixture were equal.

Each workload used 20 warm-up requests and 800 measured requests, in five
alternating-order rounds. The GraphQL requests carried a distinct comment on
every request, forcing cold query text rather than syntax-cache reuse. Result
contents were unchanged. This tests cold *templates* on warmed registry pages;
it is not a cold disk-cache measurement.

| Workload | Before q/s | After q/s | Change | Before p95 ms | After p95 ms |
| --- | ---: | ---: | ---: | ---: | ---: |
| Exact aut-num | 3,543 | 4,534 | +28.0% | 0.322 | 0.237 |
| 512-prefix origin | 1,405 | 1,800 | +28.1% | 0.820 | 0.558 |

Before executable SHA-256:
`125a9e219c850f0c0ec91efd14081dd98c000cac21b9c7d0b237131b185b4ba0`.
After executable SHA-256:
`edf51fc3541937d8c119135670dc0b22b0a74bcab6a8a72922d738fb27bd9b75`.
The after executable contains the production change at the source commit above;
subsequent test-only edits were included in the test/Clippy checks.

## Fresh official-reference comparison

A second run used the same official rust-irrd v0.1.0 binary and verification
recorded in the prior comparison, with the optimized executable as candidate.
It used five alternating rounds of 800 requests with the ordinary harness query
text. Median exact-object throughput was 5,303 q/s for the reference and 4,490
for RIRRd: RIRRd still trailed by 15.3%. Median origin-prefix throughput was 1,826
versus 1,767 q/s, a remaining 3.3% gap; p95 was 0.562 versus 0.561 ms.

The reference's figures varied between runs, so use the contemporaneous paired
run rather than combining the best observations from different experiments.
The remaining exact-query difference requires separate profiling; this evidence
does not attribute it to a specific GraphQL or storage component.

## Reproduction and limits

[Raw reports](GRAPHQL_WORKER_2026_12_15.json) retain every round, both executable
hashes, semantic/wire digests, response sizes, RSS observations and CPU samples.
The report named `worker-ab-cold` uses the field label `reference` for the
pre-change **RIRRd** binary; `worker-reference` uses it for the official
**paradoxnetworks** binary. This distinction matters when reading the JSON.

To repeat the official comparison, use `tools/bench/reference_paths.py` with the
same sandbox command, fixture and verified reference archive from the preceding
report; supply the optimized executable as `--candidate`, with `--queries 800
--rounds 5`. Native A/B uses two native configurations with separate private
redb files and the same query/response checks, appending a unique GraphQL comment
per request. The native-mode adapter and complete logs are retained privately
with the operator's evidence; no serving database or installed unit was used.

The driver is single-client Python over persistent loopback connections, with
hashing included in wall throughput. CPU-per-query uses coarse process ticks.
These runs do not establish concurrent-client throughput, cold page-cache
latency, multi-alias cold-I/O behavior, full-catalog memory, mirror/RPKI refresh
throughput or restart/recovery qualification. The snapshot/deadline invariants
are tested separately; a performance result does not replace those checks.
