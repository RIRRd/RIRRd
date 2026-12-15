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
Both programs ran as an unprivileged user on a shared eight-vCPU Linux VM
in a private network namespace. Builds used the repository release profile.
Each of three passes through the test matrix used the following comparisons.

* RIRRd `56dd3c9` against the release with projection.
* The `paradoxnetworks/rust-irrd` v0.1.0 Linux x86_64 binary against that
  same release.
* The native comparison again, swapping which binary ran first.

The [per-round data](graphql-identity-20261215.json) include binary and
fixture digests. Table values are medians of 30 native rounds or 15 peer
rounds per workload. Native comparisons required identical wire digests.
Peer comparisons checked complete semantic results, allowing row order to
differ for multiple keys. CPU time comes from the process counters in
`/proc` and has coarse resolution over short intervals.

| Comparison | Workload | Comparison QPS | Projection QPS | Change | p95 µs, comparison / projection | CPU µs per query, comparison / projection |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Before | Small key | 4,147 | 4,070 | -1.9% | 318 / 309 | 125 / 125 |
| Before | Eight small keys | 3,438 | 3,839 | +11.7% | 356 / 327 | 175 / 162 |
| Before | Large record | 3,773 | 4,189 | +11.0% | 342 / 312 | 162 / 125 |
| Before | Eight large records | 1,749 | 3,183 | +82.0% | 665 / 400 | 450 / 200 |
| Before | Variable | 4,096 | 3,739 | -8.7% | 298 / 333 | 138 / 131 |
| Before | Typed fragment | 4,099 | 4,317 | +5.3% | 310 / 305 | 138 / 138 |
| Peer | Small key | 4,761 | 3,670 | -22.9% | 303 / 336 | 112 / 125 |
| Peer | Eight small keys | 3,542 | 3,203 | -9.6% | 354 / 380 | 162 / 188 |
| Peer | Large record | 2,625 | 3,578 | +36.3% | 459 / 324 | 262 / 150 |
| Peer | Eight large records | 743 | 3,164 | +326.1% | 1,445 / 414 | 1,200 / 200 |
| Peer | Variable | 4,362 | 3,865 | -11.4% | 321 / 307 | 125 / 150 |
| Peer | Typed fragment | 4,355 | 3,722 | -14.5% | 310 / 353 | 125 / 138 |

Projection improved throughput on eight large records in all 30 native rounds
and all 15 peer rounds. It reduced median server CPU time for this workload by
56% relative to the previous build. Single small keys were roughly even with
the previous build. The variable case lost 8.7% in median throughput and had
worse p95 latency despite lower measured CPU time. Only 12 of 30 paired native
rounds improved for variables. The peer still served small keys faster. The
mix of object sizes here is synthetic. Other builds and imports on the VM
affected timings, so the results do not predict production capacity.

In a separate instrumented release on the earlier code, a single small key
typically took 3–4 µs in the store and 6–8 µs in validation. Scheduling the
blocking worker took 12–13 µs and waking the HTTP task took 18–20 µs. The
release keeps database I/O on that worker so the async executor can enforce
the request timeout during a cold read. Instrumentation was removed before
the comparisons.

Separate regression runs used the default fixture of 4,105 objects.
With `--graphql-only`, exact lookups went from 5,191 to 5,129 QPS and
origin queries from 2,205 to 2,353 QPS against the previous release. The
full peer run measured 4,991 versus 4,323 QPS on small exact keys and
1,558 versus 2,054 QPS for a 512-prefix origin. On a separate 21-source
synthetic fixture, `tools/bench/protocol_paths.py` exercised a typed
query with changing keys and directives in three 500-request rounds.
Throughput went from 3,851 to 3,963 QPS with identical native response
digests for GraphQL, HTTP WHOIS and both TCP workloads.

## Reproduce

Inside an unprivileged network namespace with only loopback, use a writable
scratch directory and release binaries. Repeat this sequence three times for
the round counts above. The harness creates a fresh database per binary on
each invocation.

```sh
run_exact() {
    nice -n 15 python3 tools/bench/reference_paths.py --work "$BENCH" \
        --graphql-exact --queries 800 --rounds 5 "$@"
}
for round in 1 2 3; do
    run_exact --reference "$BEFORE" --candidate "$AFTER" --native-reference \
        --report "$BENCH/before-$round.json"
    run_exact --reference "$UPSTREAM" --candidate "$AFTER" \
        --report "$BENCH/peer-$round.json"
    run_exact --reference "$AFTER" --candidate "$BEFORE" --native-reference \
        --report "$BENCH/reverse-$round.json"
done
```
