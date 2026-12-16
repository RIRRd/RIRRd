# GraphQL exact lookups, 15 December 2026

The release built from the Rust code in `16be8e3` projects object identities
for exact `rpslObjects` requests selecting only `rpslPk`, `source`,
`objectClass` and `__typename`. It checks the validated field names through
fragments and aliases. It reads the stored value and charges its complete
length against the same 2 MiB lookup budget, then copies just the identity.
The query still checks visibility under the request's pinned IRR and RPKI
view. Requests for text, status and typed attributes use the existing full
record path, as do inverse and status filters. Every request passes through
strict schema validation. No exact lookup results are cached.

## Release comparisons

`tools/bench/reference_paths.py --graphql-exact` creates a 4,113-object
synthetic TEST source, including eight small aut-num records and eight
aut-num records of roughly 55 KiB each. Each large record contains 512 remarks.
The first four workloads request key, class and source. The variable case
passes the small key as a GraphQL variable. The fragment requests an additional
typed `asName` field, so it exercises the full record path.

Each comparison used five alternating rounds, 20 warmups and 800 timed
queries per round per workload per binary, with a single loopback client.
Both RIRRd builds ran as an unprivileged user on a shared eight-vCPU Linux VM
in a private network namespace. Builds used the repository release profile.
Each of three passes compared `56dd3c9` with the release containing projection,
then repeated that test with the starting order reversed.

The [per-round data](graphql-identity-20261215.json) include binary and
fixture digests. The table shows medians from 30 paired rounds per
workload. These runs required identical wire digests. CPU time comes from
the process counters in `/proc` and has coarse resolution over short
intervals. The [measurement notes](../benchmarks/REFERENCE_PROTOCOL_2026_12_15.md#measurement-records)
describe the additional RIRRd samples in the JSON.

| Workload | Baseline QPS | Projection QPS | Change | p95 µs, baseline / projection | CPU µs per query, baseline / projection |
| --- | ---: | ---: | ---: | ---: | ---: |
| Small key | 4,147 | 4,070 | -1.9% | 318 / 309 | 125 / 125 |
| Eight small keys | 3,438 | 3,839 | +11.7% | 356 / 327 | 175 / 162 |
| Large record | 3,773 | 4,189 | +11.0% | 342 / 312 | 162 / 125 |
| Eight large records | 1,749 | 3,183 | +82.0% | 665 / 400 | 450 / 200 |
| Variable | 4,096 | 3,739 | -8.7% | 298 / 333 | 138 / 131 |
| Typed fragment | 4,099 | 4,317 | +5.3% | 310 / 305 | 138 / 138 |

Projection improved throughput on eight large records in all 30 paired
rounds. It reduced median server CPU time for this workload by
56% relative to the previous build. Single small keys were roughly even with
the previous build. The variable case lost 8.7% in median throughput and had
worse p95 latency despite lower measured CPU time. Only 12 of 30 paired native
rounds improved for variables. The mix of object sizes here is synthetic.
Other builds and imports on the VM affected timings, so the results do
not predict production capacity.

In a separate instrumented release on the earlier code, a single small key
typically took 3–4 µs in the store and 6–8 µs in validation. Scheduling the
blocking worker took 12–13 µs and waking the HTTP task took 18–20 µs. The
release keeps database I/O on that worker so the async executor can enforce
the request timeout during a cold read. Instrumentation was removed before
the comparisons.

Separate regression runs used the default fixture of 4,105 objects.
With `--graphql-only`, exact lookups went from 5,191 to 5,129 QPS and
origin queries from 2,205 to 2,353 QPS against the previous release.
Another run measured 4,323 QPS on small exact keys and 2,054 QPS for
a 512-prefix origin. On a separate 21-source
synthetic fixture, `tools/bench/protocol_paths.py` exercised a typed
query with changing keys and directives in three 500-request rounds.
Throughput went from 3,851 to 3,963 QPS with identical native response
digests for GraphQL, HTTP WHOIS and both TCP workloads.

## Reproduce

Inside an unprivileged network namespace with only loopback, use a writable
scratch directory (`BENCH`) and the absolute paths to two RIRRd release
binaries (`BEFORE` and `AFTER`). The loop runs the paired tests three times.
The harness creates a fresh database per binary on each invocation.

```sh
run_exact() {
    nice -n 15 python3 tools/bench/reference_paths.py --work "$BENCH" \
        --graphql-exact --queries 800 --rounds 5 "$@"
}
for round in 1 2 3; do
    run_exact --reference "$BEFORE" --candidate "$AFTER" --native-reference \
        --report "$BENCH/before-$round.json"
    run_exact --reference "$AFTER" --candidate "$BEFORE" --native-reference \
        --report "$BENCH/reverse-$round.json"
done
```
