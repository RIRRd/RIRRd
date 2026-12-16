# Public beta release checklist

See [beta status](BETA_STATUS.md) for the published package and the current
read-only service. The dated results and checkboxes below record the
candidate assessments before publication. They retain the original totals.

Use this acceptance plan for the development branch. A check requires a repeatable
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

## Evidence and scope

The [dual-version comparison](../tools/oracle/README.md) checks both
[4.5.4](https://github.com/irrdnet/irrd/releases/tag/v4.5.4) and
[4.5.6](https://github.com/irrdnet/irrd/releases/tag/v4.5.6). The release
build of `3f16be2` passed 365 query, 160 alias and 76 large result checks
against 4.5.6. It also passed 48 commands on each of TCP and HTTP WHOIS,
256 allocation and incident response team case groups, and 85 HTTP
authorization cases. The harness tests stricter bounds for unsigned ASNs
and recursion depth, empty alias selection and different diagnostic wording.
These checks include deliberate differences. Expect null alias flags for
4.5.6 and errors from the older reference when it declares non-null flags.

On Linux, run `python3 tools/testing/run.py --profile core --out /tmp/rirrd-core`
and `--profile web` with a separate output directory. These exercise the
Rust suite, HTTP load, external protocol and browser contracts. See the
[router integration lab](../tools/router-integration/README.md) and
[real RTR clients](../tools/rtr-integration/README.md) for isolated BIRD
checks. Only synthetic routes are exchanged. These tests do not establish
operational coverage of a live BGP feed.

The public website release from 15 December was checked over HTTPS
against all 21 configured sources, including IPv4, IPv6 and recursive sets.
An independent browser run covered keyboard focus across refresh, mobile
menus, chart gaps, source drill-down and download integrity. Test listing
submissions use a disposable review queue. The hosted registry is read-only.

### December 16 candidate evidence

**44 of 45 checks passed for the supported beta.6 profiles.** Read the
[qualification report](compatibility/BETA6_QUALIFICATION.md) and
[measurements](compatibility/BETA6_QUALIFICATION.json) for versions,
test scope, deployment and rollback. At the time of this assessment, the
remaining step was a reviewed public release. The production engine stayed
on its existing version during the exercise.

The read-only candidate `913dd01` was deployed on dev. Tests covered
both directions of NRTMv4, the live RIPE publication, all 19 GraphQL
classes, a separate filtered publication, collector replay and RTR.
The validator reported incomplete repository coverage. A successful
listener test does not imply a complete RPKI view.

### December 16 private authority follow-up

The [development qualification](compatibility/AUTHORITY_QUALIFICATION.md)
covers a separately running TEST authority, the browser editor, independent
proofs, permission inventory, mail through Exim, suspension and restoration
against official IRRd. See the [private runbook](operations/AUTHORITY.md).
Synthetic users and isolated SMTP delivery left real permission transfer,
mail routing, degraded validator coverage and the public release decision
open. The hosted read-only mirror and the private writer are separate.

### December 15 candidate evidence

- The locked Linux binary built from `3f16be2` has SHA-256
  `98179a5f8ee350b39b2a5c69fe40f0698d790f70cae8c0766788b049e9f1ed18`.
  The combined run passed 340 Rust tests, 67 protocol cases, six HTTP load
  cases, 33 exporter cases and 22 browser cases. Three intentional skips
  cover subprocess helpers and a separate benchmark. Hosted checks passed
  253 operations tests and 36 site cases. The
  [cross-platform run](https://github.com/RIRRd/RIRRd/actions/runs/49647399883)
  for the same runtime passed on Linux x86-64, Linux ARM64 and Windows.
- The clean rebuild imported 14,101,035 records into a new store and reached
  14,103,418 after catch-up. It covered all 19 classes. Peak scratch use
  was 12.39 GiB with a 16 GiB limit. The importer quarantined 54 records
  with unsafe control bytes, two foreign placeholders and one record flagged
  for private key material. IDNIC used a fingerprint-checked recovery baseline
  at serial 1543 after an empty upstream response. NESTEGG is a retired,
  six-object archive at serial 49. Neither is a fresh full download.
- Native validation used five trust anchors. The cold run took 400 seconds
  and produced 1,048,207 VRPs and 4,663 ASPAs. The warm run took 231 seconds
  and produced 1,048,210 VRPs and 4,663 ASPAs. Both reported 122 of 127
  repositories synchronized. DNS, transport and timeout failures are
  presented explicitly. Test results do not certify complete global coverage.
- Real bgpq3 passed 40 cases. The bgpq4 comparison matched 126 accepted
  results and rejected the remaining 26 unsupported requests with HTTP 400.
  BIRD exercised BGP route changes and RTR versions 0, 1 and 2.
- In the five-round synthetic loopback comparison, eight large identities
  reached 3,774 queries/s against 1,646 on the earlier native build. The
  standalone Rust reference reached 799 versus 3,790 in its paired run.
  Small single-identity queries remained slower than that reference at
  5,110 versus 5,317 queries/s. These are single-client samples on a shared
  VM. See the [benchmark procedure](../tools/bench/README.md).

### December 15 hosted decision and measurements

**Read-only development beta approved for testing. Production engine
promotion was on hold on 15 December.** The clean store passed two full native
verification runs. The deployed development runtime matches the locked
binary above. The public sites were
tested against the unchanged production registry. The hosted dev daemon
reloaded an updated publication in place. Full RTR streams matched
806,935 IPv4 and 241,313 IPv6 VRPs in versions 0, 1 and 2, with 4,663
ASPAs in version 2. Each same-serial query returned no changes.

**Full authoritative replacement remains unqualified.** Do not advertise
complete IRRd parity, general signed mail support or signed downstream
publication. The plan required retaining the prior generation and confirming
the retired source policy before promotion. The production configuration
at the time attempted an incremental NESTEGG feed. Dev checked the archive.
Ten source acquisition receipts include unauthenticated transport. A digest
checks byte identity and cannot establish publisher identity on its own.

- The closed store used 28.00 GiB of logical space. The VM had a minimum
  26.24 GiB free on the root filesystem and 5.17 GiB free on the registry
  volume during the build. The 36 GiB volume had 22.4 GiB free after the
  switch, including the retained rollback generation. Storage optimization
  preserved the full file digest. No temporary 64 GiB staging area was used.
- All 21 receipt and object probes and all 14 journal cursors passed.
  Boundary checks covered ARIN, LACNIC, RIPE and RIPE-NONAUTH. Separate
  fresh snapshot comparisons covered ARIN and LACNIC. Each source answered
  via TCP WHOIS, HTTP WHOIS, indexed browsing and GraphQL on both tiers.
  An additional NESTEGG download matched the pinned decoded SHA-256.
- On the frozen store, three runs per binary gave median warmed GraphQL
  times of 236 to 197 microseconds for one identity, 373 to 240 for eight,
  233 to 205 with variables and 3,369 to 3,250 for AS13335 prefixes.
  All eleven HTTP and TCP result digests matched in each of six rounds.
  TCP `!gAS13335` regressed from 2.31 to 2.41 ms. Investigate before
  claiming an improvement across all queries.
- From 19:39:26 to 22:37:56 UTC on 15 December, all 715 paired production
  samples succeeded with the original process ID and unchanged executable.
  The local HTTP p95 was 1.59 ms with a 2.17 s maximum. Six responses took
  over 100 ms. TCP p95 was 6.19 ms to the initial data frame. These samples
  measure local service during the exercise, not continuous external uptime.
- A public asset rollout restored the previous sites when Chromium lost
  its page context. A bounded navigation fix passed regression tests, then
  the new rollout passed desktop and phone checks. The daemon rollback
  has separate tests and still needs a complete production rehearsal.

## Registry data and resilience

- [x] Rebuild all 21 datasets from an empty dev store. Validate all 19 classes,
  journal bootstrap, observation timestamps, provenance and quarantine counts.
- [x] Exercise bounded acquisition, retries, resume and reserve enforcement.
  Record measured scratch high water, database size and minimum free space.
- [x] Verify all native indexes and source counts on a closed build, compare
  journal boundaries and independent snapshots, then probe every source
  over TCP, HTTP, indexed browsing and GraphQL.
- [x] Switch dev under rollback protection. Check all live mirror cursors,
  scheduled snapshots and the integrity of any pinned archives independently.
- [x] Prove production availability with continuous sampled reads and compare
  service identities and binaries across the exercise.
- [x] Exercise export, restore, repack and interrupted update recovery.
- [x] Check NRTMv3 client and downstream journal serving, access controls,
  serial gaps, source filters, backoff and source-specific errors.
- [x] Test scheduled NRTMv4 signed bootstrap, deltas, key rotation and
  recovery against a local HTTPS peer with independent trust material.
- [x] Apply [signed publications from IRRd 4.5.6](../tools/oracle/NRTMV4_INTEROP.md)
  using the real PostgreSQL and Redis writer. Compare bootstrap with deltas,
  rotate keys, change sessions and prove damaged input leaves the old state.
- [x] Qualify a public upstream NRTMv4 feed over time.
- [x] Implement and qualify downstream NRTMv4 publication, file retention
  and crash recovery.

## Query and routing contracts

- [x] Run the pinned IRRd differential suite for both WHOIS transports,
  exact and inverse lookups, IP ranges, class filters, aliases, precedence,
  large expansions and deduplication. Record mismatches by query.
- [x] Exercise GraphQL object types, aliases, status fields, limits, invalid
  input, source selection, deadlines and concurrent snapshot publication.
- [x] Check the private [journal ACL](operations/GRAPHQL_JOURNAL.md), default
  denial, redaction, record limits, retained history and rebase handling.
- [x] Complete GraphQL schema comparison, pagination and unresolved
  reference tests for every class and argument.
- [x] Compare release latency and throughput with the previous build and
  the pinned Rust peer. Validate response equivalence before timing.
- [x] Exercise real routing clients and test generated IPv4, IPv6, AS-set,
  prefix-list and AS-path output against independent parsers or tools.
- [x] Exercise opt-in ROV filtering and diagnostics over WHOIS, GraphQL,
  object browsing and set expansion. Test source selection, freshness
  and rejection of invalid authenticated route updates independently.
- [x] Verify route preference and cross-source scope filtering, pseudo-source
  objects, suppression changes and journal transitions across all surfaces.

## RPKI and routing visibility

- [x] Validate from a cold repository cache and repeat from a warm cache.
  Check each trust anchor, RRDP, rsync recovery, export loading, timeouts,
  rejected objects, rollback protection and the five regional anchor totals.
- [x] Check partial repository outcomes, actionable per-host failure categories,
  publication expiry, strict thresholds and recovery with no silent omissions.
- [x] Exercise ROA and ASPA queries, max-length decisions, multi-origin
  results, invalid origins, no coverage, pagination and stale revisions.
- [x] Decode the full RTR stream for versions 0, 1 and 2. Compare payload
  counts to the publication, check serial replies, updates and expiry.
- [x] Qualify RTR interoperability with an independent client and review
  session reset, cache serials and router policies.
- [x] Check real BGP session negotiation, both address families, route
  removal on disconnect and ROA decisions with a loopback-only BIRD peer.
- [x] Qualify observed route provenance, history and provider relationship
  interpretation with a real collector before presenting live BGP data.

## Authoritative service

- [x] Check maintainer authentication, object and parent authorization,
  protected names, transactional multi-object writes, redaction and audit.
- [x] Check key-cert creation, modification, removal and rejection of
  secret keys, fingerprint changes on replacement and malformed public keys
  within the [supported v4 profile](compatibility/AUTHORITATIVE_KEY_CERT.md).
- [x] Qualify persistent key identity after deletion and revocation handling.
- [x] Exercise [detached OpenPGP CLI updates](compatibility/SIGNED_CLI_UPDATES.md)
  using GnuPG in both reference images, including tampering, missing
  delegations, stale serials and replay. Keep this a local opt-in.
- [x] Qualify signed mail, mail processing and notifications with isolated
  fixtures and no external mail.
- [x] Qualify account lifecycle, MFA, scoped API credentials, delegation,
  permission revocation and migration from an existing authoritative node.
- [x] Document differences in RPSL acceptance, scope policy, rejected
  records, rollback and update channels before accepting untrusted writers.

## Operator and visitor experience

- [x] Verify local liveness, readiness, bounded metrics, mirror failures,
  fresh RPKI counts, request limits and private-route isolation.
- [x] Inspect the console, community directory and project site at desktop
  and phone sizes, including persisted dark and light themes, keyboard
  operation, focus visibility and storage-disabled browsing.
- [x] Exercise discovery, WHOIS, GraphQL, source drill-down, RPKI status,
  result export, error recovery, charts and dashboard navigation.
- [x] Preserve the independent self-hosted UI, public read-only policy,
  node selection and the private review queue. Publish no visitor data.
- [x] Verify website builds against the exact core revision, validate the
  staging proxy and confirm that private files remain outside public assets.

## Release gates

- [x] Pass formatting, Clippy, Rust tests, protocol tests, browser tests,
  malformed-input fuzzing, dependency audits and disclosure checks.
- [x] Check CI on Linux x86-64, ARM64 and Windows. Verify deployment
  smoke tests for the reviewed branch.
- [x] Verify signed package installation and upgrades from the previous
  public release on clean hosts.
- [x] Rehearse static asset restoration, retain the prior development
  generation and document [alert thresholds](operations/MONITORING.md)
  and [source recovery](operations/SOURCE_RECOVERY.md).
- [x] Rehearse a complete daemon and database rollback on a production
  equivalent host before switching public traffic.
- [x] Review outstanding differences and incident evidence. Make an explicit
  go/no-go decision for read-only hosting and a separate decision for
  full authoritative replacement.
- [ ] Promote the reviewed revision, sign and publish release artifacts,
  verify hashes from the public release and smoke-test the production site.
