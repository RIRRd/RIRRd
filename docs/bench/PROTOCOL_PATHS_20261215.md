# Protocol path comparison, 2026-12-15

Compared our dev baseline `c1fe0c4` with independently written protocol changes.
Reference inspected: `paradoxnetworks/rust-irrd` commit `4a473e98d2eb18e6b7591c396af3873e48b5296c`, especially
`crates/irrd-web/src/lib.rs` (parsed document cache) and
`crates/irrd-whois/src/server.rs` (TCP_NODELAY and connection handling).
No reference code was copied.

The reference retains parsed documents globally using a cache weighted by query
text, and sets TCP_NODELAY on accepted WHOIS connections. This change uses a
schema-local FIFO of at most 64 documents, 128 KiB of retained query text and
4 KiB per eligible document. Literal-string/comment queries are not retained.
The cache shares only syntax; validation, operation selection, variables,
visibility, admission, cancellation and MVCC views remain per request. Cache
contention falls back to parsing. Existing depth and complexity limits apply to
hits. A cache never owns Store, QueryView, variables or resolved object data.

WHOIS physical source expansion now borrows membership keys, avoids redundant
source-list validation for a full physical selection, and reuses the expanded
immutable configuration only until a TCP session changes its selection. Alias
order, deduplication, empty aliases and hidden-source rejection remain intact.
Each data query still starts a fresh committed view. TCP_NODELAY prevents a
small complete reply waiting for acknowledgement of an earlier segment.

Origin/prefix and multi-object framing avoid an intermediate complete payload.
HTTP IRRd/LF envelopes reuse their owned allocation after strict byte-count and
trailer validation; ordinary CRLF responses retain the existing normalization.
The shared credential/owner-data redaction and all output limits are unchanged.

## Measured result

Private synthetic loopback databases, release binaries, nice 15, at most two
build jobs. 21 sources, 4,096 routes, eight multi-KiB maintainer records. Three
alternating A/B rounds, 500 timed requests per workload per binary, 20 warmups,
keepalive HTTP and persistent TCP. The harness checks complete response digests
across both binaries, not just status codes. No live database or serving unit was
opened or changed. Raw results and binary SHA256 identities are in
[protocol-paths-20261215.json](protocol-paths-20261215.json).

| Workload | Baseline median QPS | Candidate median QPS | Change | Baseline/candidate p50 ms |
| --- | ---: | ---: | ---: | ---: |
| Persistent TCP exact object | 11,733 | 12,383 | +5.5% | 0.0830 / 0.0773 |
| TCP origin, 4,096 prefixes | 492 | 488 | -0.9% | 1.8565 / 1.8755 |
| HTTP WHOIS, eight large objects | 1,979 | 2,125 | +7.4% | 0.3221 / 0.2883 |
| GraphQL variable template | 2,499 | 2,931 | +17.3% | 0.3990 / 0.3377 |

These are microbenchmarks on a shared development host, not production capacity
claims or a statistically isolated system comparison. Origin materialization
remains storage dominated and shows no throughput gain. CPU measurements use
coarse `/proc` ticks; the raw per-round measurements should be read with that
limit in mind. Allocation reuse is verified separately by framing tests.

Reproduce with independently built baseline/candidate binaries:

```sh
nice -n 15 python3 tools/bench/protocol_paths.py \
  --baseline /PRIVATE/baseline --candidate /PRIVATE/candidate \
  --queries 500 --rounds 3 --report /PRIVATE/protocol-paths.json
```

Focused tests cover schema cache bounds, revalidation with changed variables and
operation names, hidden sources, credential redaction, new committed data after
a cache hit, malformed framing, byte counts, empty aliases, TCP source changes
and concurrent committed mirror writes. Existing timeout, NRTM peer ACL and
aggregate result-budget tests are retained.
