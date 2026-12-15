# Public beta release checklist

This is the acceptance plan for the next build. A check requires a repeatable
test or an inspection of the release binary. An unchecked box can mean
coverage is incomplete even where the feature is implemented. See the
[IRRd feature matrix](compatibility/IRRD_FEATURE_MATRIX.md), the
[issue backlog](compatibility/IRRD_ISSUE_BACKLOG.md) and
[query semantics](compatibility/RPKI_QUERY_STATUS.md).

The two references cover different products. Compare upstream
[IRRd 4.5.4](https://github.com/irrdnet/irrd/tree/v4.5.4) for registry
semantics and the [standalone Rust mirror](https://github.com/paradoxnetworks/rust-irrd)
for deployment, routing tools, validation and operator workflows. Record
differences explicitly. A successful read-only beta does not qualify a node
to take authoritative updates or replace an existing validator unattended.

## Registry data and resilience

- [ ] Rebuild all 21 datasets from an empty dev store. Validate all 19 classes,
  journal bootstrap, observation timestamps, provenance and quarantine counts.
- [ ] Exercise bounded acquisition, retries, resume and reserve enforcement.
  Record measured scratch high water, database size and minimum free space.
- [ ] Verify all native indexes and source counts on a closed build, compare
  journal boundaries and independent snapshots, then probe every source
  over TCP, HTTP, indexed browsing and GraphQL.
- [ ] Switch dev under rollback protection. Check all live mirror cursors,
  scheduled snapshots and the integrity of any pinned archives independently.
- [ ] Prove production availability with continuous sampled reads and compare
  service identities and binaries across the exercise.
- [ ] Exercise export, restore, repack and interrupted update recovery.
- [ ] Check NRTMv3 client and downstream journal serving, access controls,
  serial gaps, source filters, backoff and source-specific errors.
- [ ] Test complete scheduled NRTMv4 signed bootstrap, deltas, key rollovers
  and recovery. Verify separate downstream NRTMv4 publication before claiming it.

## Query and routing contracts

- [ ] Run the pinned IRRd differential suite for both WHOIS transports,
  exact and inverse lookups, IP ranges, class filters, aliases, precedence,
  large expansions and deduplication. Record mismatches by query.
- [ ] Exercise GraphQL object types, aliases, status fields, limits, invalid
  input, source selection, deadlines and concurrent snapshot publication.
- [ ] Check GraphQL schema coverage against the upstream schema, including
  journal authorization, pagination and unresolved reference handling.
- [ ] Compare release latency and throughput with the previous build and
  the pinned Rust peer. Validate response equivalence before timing.
- [ ] Exercise real routing clients and test generated IPv4, IPv6, AS-set,
  prefix-list and AS-path output against independent parsers or tools.
- [ ] Verify route preference, scope exclusions, address-family handling
  and optional RPKI invalid-route suppression across every query surface.

## RPKI and routing visibility

- [ ] Validate from a cold repository cache and repeat from a warm cache.
  Check each trust anchor, RRDP, rsync recovery, export loading, timeouts,
  rejected objects, rollback protection and the five regional anchor totals.
- [ ] Check partial repository outcomes, actionable per-host failure categories,
  publication expiry, strict thresholds and recovery with no silent omissions.
- [ ] Exercise ROA and ASPA queries, max-length decisions, multi-origin
  results, invalid origins, no coverage, pagination and stale revisions.
- [ ] Decode the full RTR stream for versions 0, 1 and 2. Compare payload
  counts to the publication, check serial replies, updates and expiry.
- [ ] Qualify RTR interoperability with an independent client and review
  session reset, cache serials and router policies.
- [ ] Qualify observed BGP route ingestion, historical provenance, collector
  health and comparison with ROAs and ASPAs before presenting live BGP data.

## Authoritative service

- [ ] Check maintainer authentication, object and parent authorization,
  protected names, transactional multi-object writes, redaction and audit.
- [ ] Qualify key-cert authoring, OpenPGP-signed updates and notification
  delivery, with isolated fixtures and no external mail.
- [ ] Qualify account lifecycle, MFA, scoped API credentials, delegation,
  permission revocation and migration from an existing authoritative node.
- [ ] Document differences in RPSL acceptance, scope policy, rejected
  records, rollback and update channels before accepting untrusted writers.

## Operator and visitor experience

- [ ] Verify local liveness, readiness, bounded metrics, mirror failures,
  fresh RPKI counts, request limits and private-route isolation.
- [ ] Inspect the console, community directory and project site at desktop
  and phone sizes, including persisted dark and light themes, keyboard
  operation, focus visibility and storage-disabled browsing.
- [ ] Exercise discovery, WHOIS, GraphQL, source drill-down, RPKI status,
  result export, error recovery, charts and dashboard navigation.
- [ ] Preserve the independent self-hosted UI, public read-only policy,
  node selection and the private review queue. Publish no visitor data.
- [ ] Verify website builds against the exact core revision, validate the
  staging proxy and confirm that private files remain outside public assets.

## Release gates

- [ ] Pass formatting, Clippy, Rust tests, protocol tests, browser tests,
  malformed-input fuzzing, dependency audits and disclosure checks.
- [ ] Check CI on Linux x86-64, ARM64 and Windows. Verify deployment
  smoke tests, package installation and upgrade paths.
- [ ] Rehearse a rollback, retain the previous generation and record
  monitoring thresholds and a recovery procedure for operators.
- [ ] Review outstanding differences and incident evidence. Make an explicit
  go/no-go decision for read-only hosting and a separate decision for
  full authoritative replacement.
- [ ] Promote the reviewed revision, sign and publish release artifacts,
  verify hashes from the public release and smoke-test the production site.
