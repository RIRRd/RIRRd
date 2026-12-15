# IRRd 4 compatibility inventory

Current implementation, migration and test evidence: [development status](../STATUS.md).

> Release versus development: experimental embedded RPKI was removed in beta.2
> on 4 November 2026, and tagged beta.5 remains IRR-only. Development builds now
> have [optional RPKI validation, query status and RTR](../operations/RPKI.md).
> Earlier measurements and commands remain historical evidence; they do not
> qualify the new interface. Authoritative ROA-file admission remains unsupported.
> See [beta status](../BETA_STATUS.md) for release scope and current gaps.


The historical reference is **IRRd v4.5.4**, released 19 October 2026, at commit
`8e8080dab744a348b7d0e6efcb53f403301dd075`. On 3 November 2026, GitHub's
latest-release API, PyPI and the stable manual agreed on the version, and
`git ls-remote --tags` and the checked-out tag agreed on the commit. Pin the
oracle to this SHA and record the oracle configuration for every test run.
[Release](https://github.com/irrdnet/irrd/releases/tag/v4.5.4) ·
[Commit](https://github.com/irrdnet/irrd/commit/8e8080dab744a348b7d0e6efcb53f403301dd075) ·
[PyPI](https://pypi.org/project/irrd/4.5.4/) ·
[Manual](https://irrd.readthedocs.io/en/stable/)

The reference uses Python worker processes, PostgreSQL for durable state,
and Redis for query preloads and event signalling. The compatibility
contract covers observable interfaces and operator workflows. The Rust
implementation can use a different storage format and process model.
Upstream is BSD-2-Clause and its license file lists additional vendor
notices. The inventory uses upstream as a behaviour reference. Review the
license and preserve relevant notices before copying any code or fixtures.
[Architecture][arch] · [Storage][storage] · [License][lic]

**Status.** Open means compatibility evidence is pending. Partial means a
bounded subset works and has local evidence. Verified requires local tests,
oracle results or protocol interop evidence as appropriate. Release
extensions are tracked separately from upstream behaviour. Each row stays
open until the stated behaviour and safety checks are demonstrated.

## Current development

The [comparison matrix](../../tools/oracle/README.md) includes
[IRRd v4.5.6](https://github.com/irrdnet/irrd/releases/tag/v4.5.6) alongside
4.5.4. GraphQL `databaseStatus` now returns null for five inapplicable alias
flags, matching 4.5.6. In 4.5.4 those fields caused errors. Physical sources
still report explicit flags. Updates can opt into the new
`authoritative_rpki_sources` check. The retired file settings remain invalid.

Development-only RPKI support validates repositories or ingests trusted JSON,
publishes fresh origin/ASPA status and optional RTR, and pins one validator view
per request. [WHOIS/GraphQL status](RPKI_QUERY_STATUS.md) is report-only by default.
Operators may enable invalid-route suppression with session and GraphQL
diagnostic overrides. IRRd pseudo-source records, notifications and journal
transitions remain outside this query policy. See [operation and limits](../operations/RPKI.md).

Beta.5 adds a filtered RIPE NRTMv3 regression for `poem`/`poetic-form`: validate
framing, source and object structure, exclude the records through the configured
standard-class filter, and commit later routing updates and the final serial
atomically. Strict parsing continues to reject those nonstandard classes. This
fix does not broaden authoritative class support. See
[source recovery and test evidence](../operations/SOURCE_RECOVERY.md).

The [beta.4 qualification](BETA4_QUALIFICATION.md) records the exact candidate, passing CI,
full-data checks, deployed HTTPS regression and measured performance trade-offs.

Beta.4 adds authenticated `inetnum`, `inet6num` and `irt` updates, bringing the
bounded authoritative profile to 18 of the 19 retained classes. The shared
synthetic corpus and normal CLI/HTTP decisions are documented in
[allocation/IRT qualification](AUTHORITATIVE_ALLOCATIONS.md). Development builds
add [authenticated key-cert registration](AUTHORITATIVE_KEY_CERT.md), the
nineteenth class. [Detached CLI signatures](SIGNED_CLI_UPDATES.md) require
explicit delegation. PGP/MIME, inline signatures, accounts/tokens, mail and
remaining reference/lifecycle semantics are still open.

[Named source groups](../operations/SOURCE_ALIASES.md) preserve ordered physical
source precedence without granting a wider HTTP or update scope. Indexed GraphQL
filters now include `members`, `mpMembers`, `person`, `role` and `origin` as well
as the existing six reference filters. Bounded selectivity probes choose the
smallest index for intersections, avoiding failures caused solely by selecting a
broad maintainer index when another filter is selective. Query work, output and
cancellation limits remain finite. Pinned-oracle differences, including empty
aliases and normalized inverse matching, remain explicit in the fixture evidence.

The [two-source query comparison](QUERY_SOURCE_PARITY.md) adds reproducible
source-precedence, duplicate-identity, recursive/indirect AS-set, IPv4/IPv6 and
all-19-class checks against the pinned official daemon. Its 325 assertions include
two documented stricter input bounds; it does not claim identical error prose,
unbounded query capacity, policy filtering or complete live-dataset equivalence.
Matching source snapshots, serials, class scope and query settings are required
before comparing two deployments.

The additional [large-query corpus](QUERY_SOURCE_PARITY.md#large-query-regression-corpus)
reproduces 32 beta.3 limit failures on valid requests. The development build passes
all 59 reference/candidate complete-answer checks plus two candidate-only
aggregate-budget/recovery checks: 1,300 child sets, 5,200 origins and 15,600 root
prefixes, including source-safe indirect membership. The checkpoint records its
exact binary hash, memory and timing scope; this is not full parity or sustained
Internet-load qualification.

The 5 November development review adds bounded indexed GraphQL inverse filters,
WHOIS `!j` serial discovery, protected-name checks for dangling contact references,
and atomic deletion of an object with its referrers. Public lookup materialization
is bounded before copying database values. Queries now pin committed MVCC snapshots independently of mirror commits;
service writers retain asynchronous ordering. Deterministic tests exercise
commit visibility, GraphQL alias coherence and cancellation. See the
[review and measurements](DEVELOPMENT_REVIEW_2026_11_05.md). These corrections do
not close the remaining account, key-cert/OpenPGP, NRTMv4 server,
live-policy or production-qualification gaps. The beta.4 class additions below
supersede the earlier four-class limitation.


The [full-catalog checkpoint](../benchmarks/STORAGE_FULL_2026_11_05.md) records
activation of a verified 28-to-20 GiB development database: about 14 million
objects, all 21 sources, 19 retained classes and 14 incremental feeds.
Post-restart TCP/HTTP/GraphQL, redaction, framing and mirror polls passed.
This is storage preservation evidence, not full feature parity.

Offline table accounting and a schema-preserving new-file repack are described
in the [storage checkpoint](../benchmarks/STORAGE_2026_11_04.md). All application
rows, serials, journals, signed-client state and authoritative metadata are
preserved and hashed; unknown tables/savepoints are refused. The 19-class normal
CLI/TCP/HTTP/GraphQL test reopens a repacked database. The earlier synthetic
measurements are separate from the full-catalog validation above; neither
expands the remaining feature-parity claims.

The [4 November allocation/release checkpoint](../benchmarks/OPTIMIZATION_2026_11_04.md)
records smaller executables, bounded import/query allocation changes, complete
before/after repetitions and the snapshot-import timing trade-off. Runtime
`d1d91ca` passes the linked native, oracle, deployment, fuzz and router CI suites.
The final binary matches 45 TCP and 45 HTTP oracle cases; 274 local checks pass
with one optional skip. Protocol limits, credential redaction, data retention and
database format are preserved. This is evidence for those changes and exercised
behaviors, without extending the parity status of the remaining features.

See [development status](../STATUS.md) and the per-commit CI reports. Historical
host/operator checkpoints are maintained separately from the public daemon.

Full-class ingestion/query coverage is exercised for all 19 standard classes by
the restart smoke test, including bounded HTTP browsing, exact-key GraphQL and
public exports. Contacts with an empty display name retain their non-empty
`nic-hdl` identity and original text. The
[synthetic pinned parser check](../../tools/oracle/check_contact_names.py)
compares eight accepted/rejected cases in strict and mirror modes; it does not
establish complete contact/account or authentication parity.

## Full-class mirror evidence — 4 November 2026

Runtime `eaed8fb81f16b44ae069816ed27a83b6c3310b86` exercises all
19 standard classes through snapshot import, persistent storage, a real daemon
restart, typed TCP and HTTP WHOIS queries, bounded object-key browsing,
exact-key GraphQL and redacted public export in
[`full_standard_class_profile_is_queryable_after_restart`](../../tests/smoke.rs).
The synthetic pinned IRRd 4.5.4 oracle also checks eight blank-contact and
missing-identity cases in strict and mirror modes. Empty display names are
retained when their required NIC handle exists; this is distinct from accepting
a missing contact identity.

Initial incremental synchronization validates the actual stored class scope
with indexed seeks, including an empty baseline, similar class prefixes and
neighbouring source names. It does not rely on cached class totals. The same
invariant remains part of the complete logical database verifier. This removes
a scan of every source object from the first-sync write transaction while
retaining filter mismatch rejection.

Passing CI for that exact runtime:

- [Native Linux x86-64/ARM64 and Windows, strict Clippy, locked tests, coverage,
  browser checks and dependency audit](https://github.com/RIRRd/RIRRd/actions/runs/41873375424).
- [Pinned upstream parser, authorization, schema and protocol oracle](https://github.com/RIRRd/RIRRd/actions/runs/41873375308).
- [Deployment smoke](https://github.com/RIRRd/RIRRd/actions/runs/41873375247),
  [fuzz smoke](https://github.com/RIRRd/RIRRd/actions/runs/41873375416),
  [source publication hygiene](https://github.com/RIRRd/RIRRd/actions/runs/41873375263)
  and [router/browser integration](https://github.com/RIRRd/RIRRd/actions/runs/41873375262).

Local Linux validation passed format checking, strict Clippy, 179 Rust tests
(one optional test skipped), 56 protocol cases and 32 report cases. A fresh
official RustSec database at `965bf9ad083b58e6340d65829d85217b18be9290`
reported no vulnerable dependencies or advisory warnings. The full isolated
PostgreSQL/Redis oracle rerun passed the additional parser/schema/authentication
checks and the existing 25 TCP plus 25 HTTP comparisons. It sends no updates to
public registries.

These checks establish the exercised mirror and query behavior. They do not
establish full authoritative attribute/reference validation, account workflows,
OpenPGP or scoped-token authorization, notifications, NRTMv4 server scheduling,
event streams, complete query parity or sustained-load release qualification.
RPKI was outside the IRR-only scope for this recorded checkpoint. Current
development support is described above and does not change its test evidence.

## Scheduled mirror peer admission — 4 November 2026

Runtime `312be7ea2998df928db02e7b898f28877f99ce50` queues scheduled jobs
asynchronously before acquiring a blocking worker and allows at most two
simultaneous jobs per upstream endpoint. Multiple databases sharing a peer no
longer create one concurrent connection per source. Queued jobs cancel on
shutdown before connecting or changing a cursor.

The normal-daemon regression
`shared_mirror_peer_is_bounded_without_exhausting_query_workers` holds peer
replies for seven sources sharing an endpoint. An HTTP query completes with
only four blocking workers, then all seven feeds complete their idle polls.
Local format, strict Clippy and locked checks passed: 181 Rust cases, one
optional skip, 56 protocol cases and 32 report cases. The pinned oracle rerun
passed, and the unchanged dependency set has no reported RustSec advisories.

Passing CI for that commit: [native/core](https://github.com/RIRRd/RIRRd/actions/runs/41889077425),
[pinned upstream oracle](https://github.com/RIRRd/RIRRd/actions/runs/41889078119),
[deployment](https://github.com/RIRRd/RIRRd/actions/runs/41889077438),
[router/browser](https://github.com/RIRRd/RIRRd/actions/runs/41889077218),
[fuzz](https://github.com/RIRRd/RIRRd/actions/runs/41889077594) and
[publication hygiene](https://github.com/RIRRd/RIRRd/actions/runs/41889077915).
This establishes bounded peer admission and the exercised query/shutdown
behavior; it does not establish complete replication or sustained-load parity.

## Quiet primary-feed polling — 4 November 2026

Runtime `e16b0ce4103a33ce010b3a33522ce125640b348e` handles a RIPE-style
`%ERROR:401: invalid range` response as idle only when its complete numeric
available range ends at exactly the requested start minus one. Bounds must be
ordered, and only blank lines may follow. A cursor outside retention, a larger
gap, an access error, overflow or trailing transcript remains an error. This
adds an explicit peer-transport case without advancing the committed cursor or
changing RPSL parsing or storage.

TCP response cases, the normal CLI cursor-pinning/rollback test and the shared
peer daemon test exercise this behavior. Local strict checks passed 183 Rust
cases (one optional skip), 56 protocol cases and 32 reporting cases. The pinned
upstream oracle and fresh pinned RustSec audit passed as well.

Passing CI: [native/core](https://github.com/RIRRd/RIRRd/actions/runs/41891705220),
[pinned oracle](https://github.com/RIRRd/RIRRd/actions/runs/41891704789),
[deployment](https://github.com/RIRRd/RIRRd/actions/runs/41891704506),
[router/browser](https://github.com/RIRRd/RIRRd/actions/runs/41891704737),
[fuzz](https://github.com/RIRRd/RIRRd/actions/runs/41891704595) and
[publication hygiene](https://github.com/RIRRd/RIRRd/actions/runs/41891704734).
These are bounded transport regressions, not complete replication qualification.

## RPSL and storage

| Capability | Reference and specification | Rust implementation and compatibility target | Security requirement | Required evidence | Status |
| --- | --- | --- | --- | --- | --- |
| Parsing and rendering | [Parser][parser], [object definitions][objects], [RFC 2622][2622], [RFC 4012][4012] | Parse object boundaries, continuation by whitespace or plus, comments and blank lines, repeated attributes and encoding. Preserve source text and separately compute canonical fields. Match strict submission and tolerant mirror behaviour, including per-object diagnostics. | Bound object, line and attribute counts, avoid crashes and redact credentials from diagnostics. | Byte and parsed-field oracle cases for CRLF, folds, comments, unknown fields, encodings, duplicates, truncation and invalid records, plus property and fuzz runs. | Partial. Bounded UTF-8 parsing, identity normalization and public auth redaction have [local unit tests](../../src/rpsl.rs). Strict/tolerant field semantics and differential tests are pending. |
| Object classes and schema | [Pinned class mapping][objects], [RFC 2622][2622], [RFC 4012][4012], [RFC 2725][2725] | Cover all 19 classes, listed below. Define per-class attributes, keys, validation, multiplicity, normalization, searchability and strong versus weak references. | Enforce required and protected fields in authoritative changes. | Class-by-class oracle cases for valid records, missing fields, duplicates, wrong references and canonical serialization. | Partial. [Rust parser](../../src/rpsl.rs) recognizes all 19 classes and normalizes identity fields. Full attribute, multiplicity, reference and policy validation remain open. |
| Durable objects and indexes | [Storage design][storage], [models][models] | Atomic object, index and metadata changes, keyed by source, class and RPSL key. Index IP ranges, prefixes, ASN, origin, maintainers, references, inverse fields and set membership. Snapshot reads during write transactions. | Preserve committed data and roll back interrupted writes. Version and validate database format. | Reopen and kill tests, transaction race tests, indexed versus brute-force query comparison and large mixed workloads. | Partial. [Storage tests](../../src/storage.rs) cover committed reopen, integrity, failed replacement and reader snapshots. Current indexes support exact key and route-origin lookup. The primary-key index also supports exact IPv4 and IPv6 prefix ranges. Crash and scale qualification remain open. |
| Journal and source status | [Storage][storage], [models][models], [mirroring][mirroring] | Track source-level mirror and export serials, journal retention, global event order and NRTM state. Preserve origin and visibility metadata and publish only committed changes. | Prevent cross-source and pre-commit leakage, reject stale or inconsistent state. | Serial gap, expiry, rollback, restart and suppression-transition fixtures. | Partial. Local NRTMv3 serials persist transactionally with all index changes. Bounded NRTMv3 journal history and logical verification are implemented. Export serials and event state remain open. |

The pinned mapping covers these 19 classes.

| Family | Classes | Key and validation focus |
| --- | --- | --- |
| Autonomous systems | `as-block`, `aut-num`, `as-set` | ASN boundaries, ranges, hierarchical set names, policy attributes and implicit membership. |
| Routing and routing policy | `route`, `route6`, `route-set`, `rtr-set`, `filter-set`, `peering-set`, `inet-rtr` | Route keys include prefix and origin, prefix family and canonicalization, multiprotocol membership, policy and references. |
| Address and DNS registrations | `inetnum`, `inet6num`, `domain` | IPv4 ranges, IPv6 network, canonical labels and inverse lookups. |
| Ownership and contacts | `person`, `role`, `organisation`, `irt`, `mntner`, `key-cert` | Contact handles and typed references, maintainer auth and lifecycle, key fingerprints and certification data. |

The per-attribute authority is the field declaration and validators in the
pinned object definitions. The [machine-readable inventory](IRRD_4_5_4_RPSL_ATTRIBUTES.json) records 259
declarations, including types, multiplicity, keys and references. Compare
it against Rust declarations and separately exercise runtime validators
before marking the object schema verified.
[Object definitions][objects]

## Query interfaces

| Capability | Reference and specification | Rust implementation and compatibility target | Security requirement | Required evidence | Status |
| --- | --- | --- | --- | --- | --- |
| WHOIS transports and framing | [WHOIS manual][whois], [RFC 3912][3912] | TCP and HTTP `/v1/whois/`. Reproduce separate RIPE-style and IRRd-style response framing, empty and error cases, CRLF, byte lengths and TCP connection mode. | Bounded read, timeout, connections and responses. Apply access policies consistently. | Byte-level and connection transcript comparisons, including non-ASCII, truncation, pipelining and slow clients. | Partial. [TCP tests](../../tests/smoke.rs) cover one-shot exact, no entries, sanitized object and unsupported query. Persistent TCP sessions and per-source query state now have local coverage. Loopback HTTP WHOIS shares bounded query resolution and returns unframed text. NRTMv3 journal access is confined to TCP. Broader oracle framing coverage remains open. |
| IRRd command language | [WHOIS manual][whois] | Support `!!`, `!t`, `!a`, `!g`, `!6`, `!i`, `!j`, `!J`, `!m`, `!o`, `!n`, `!r`, `!s`, `!e`, `!v`, and the `!fno-*-filter` commands. Track source selection and recursion exclusions per connection. | Bound recursion, visited nodes and output. Redact authentication fields. | Oracle transcript for each command, each `!r` option, source priority, source aliases, state changes and filter controls. | Partial. Local tests cover exact keys, origins, covering and covered prefix lookups, inverse attributes, persistent source selection and bounded set expansion. The pinned TCP/HTTP oracle covers the documented corpus, including named source groups. Remaining commands and live policy controls stay open. |
| RIPE-style language | [WHOIS manual][whois] | Support `-l`, `-L`, `-M`, `-x`, `-i`, `-t`, `-q sources`, `-g`, `-k`, `-s`, `-a`, `-T`, `-K`, `-V` and free text. Match query precedence and response ordering. | Budget broad lookups, gate NRTM separately and filter sensitive content. | Golden queries for modifier combinations, ranges, class templates, malformed commands and mirror ACLs. | Open |
| Set and prefix resolution | [Query resolver][resolver], [RFC 2622][2622], [RFC 4012][4012] | Shared resolver for exact, covering and covered prefixes, origin queries, explicit and indirect set membership, source precedence and aliases. | Bound recursion and enforce per-query budgets across both APIs. | Directed cycles, duplicate memberships, cross-source aliases, IPv4/v6 boundaries, malformed ranges and ordering comparison. | Partial. Local storage and TCP tests cover bounded origin, exact, covering and covered prefix queries, and explicit and indirect set expansion. Full interoperability remains open. |
| GraphQL schema and results | [GraphQL manual][graphql], [pinned schema generator][schema], [GraphQL specification][gqlspec] | Match `rpslObjects`, `databaseStatus`, `asnPrefixes`, `asSetPrefixes` and `recursiveSetMembers`, including ASN/IP scalars, generated RPSL types, interfaces, contacts union, filters, `recordLimit`, relationship traversal, source/status fields and restricted journal resolution. | Cost limits include aliases and fragments. Enforce bounded depth, request size, output, time and concurrency. Restrict traces and journal data. | Canonicalized introspection diff and response/error cases, budget and ACL tests, batched resolver load tests. | Partial. [GraphQL tests](../../src/graphql.rs) cover bounded exact keys, configured-source/class filters, common and typed fields, redaction and alias cost. ASN prefixes, AS-set prefixes and recursive set members with source pinning have local tests. Database status exposes physical sources and query aliases, retained journal bounds and committed replication cursors. Eleven indexed inverse filters use bounded intersections with selectivity probes. Policy/router scalar fields have 32 field-type and four value-query comparisons against pinned IRRd in [the scale checkpoint](../benchmarks/LINUX_SYNTHETIC_100K.md). Additional filters, relationships and schema parity remain open. |
| GraphQL explorer | [HTTP routes][http], [v4.5.4 release notes][release] | Serve GraphiQL from `/graphql/` with local assets. | Content Security Policy and no external script dependency. | Browser query and CSP validation. | Open |

For `!m` exact lookups, the pinned manual describes the key as case
sensitive. The pinned query resolver delegates to the storage query,
which uppercases and trims keys. Route and route6 queries also remove
spaces and dashes from legacy composite keys. The
[differential harness](../benchmarks/METHODOLOGY.md#running-exact-key-whois-differential-checks)
includes cases for each behavior. [WHOIS manual][whois] ·
[Query resolver][resolver] · [Storage key query][pk-query]

## Mirroring, exports and event delivery

| Capability | Reference and specification | Rust implementation and compatibility target | Security requirement | Required evidence | Status |
| --- | --- | --- | --- | --- | --- |
| Full snapshots | [Mirroring manual][mirroring], [configuration][config] | Local and remote files, gzip, per-source class filters, expected source, optional serial import, full replacement and scheduler retry. Respect source priority and health. | Bound compressed and decompressed input. Protect local paths and remote URL resolution, redirects and timeouts. Publish source atomically. | Compare plain/gzip imports and rejection counts. Inject invalid source, malformed records, short transfer and interruption. | Partial. Local plain/gzip import and rollback are covered by [import](../../src/import.rs) and [smoke](../../tests/smoke.rs) tests. Remote fetch, scheduling and mirror serials remain open. |
| NRTMv3 client and server | [Mirroring manual][mirroring], [RIPE NCC NRTM protocol][ripe-nrtm] | Request and respond to `-g SOURCE:3:start-end`, enforce serial continuity, operation and object handling, and retain local/upstream serial mapping. Support full reload on gaps. | Mirror access controls, safe bounds and no journal secret exposure. | Bidirectional pinned-oracle interop with gap, ACL, rollover and reload cases. | Partial. Local and TCP client tests cover finite unfiltered contiguous transcripts, atomic serial updates, rollback and deadlines. A Rust-to-Rust test exercises retained ranges, source ACLs, redaction and no-update replies. Scheduled bounded sync is tested with a local TCP peer. RIPE source discovery reports retained serial bounds and the client ACL decision. Authoritative changes publish local operations, with separate serials and snapshot rebase barriers. Filtered gaps and upstream mirror interop remain open. |
| NRTMv4 client | [Mirroring manual][mirroring], [draft -07][nrtm07], [RFC 7464][7464], [RFC 7515][7515] | Verify signed update notification, check snapshot and delta digests, process JSON Text Sequences, apply session/version changes, key rotation and persistent rollback detection. | Verify before applying. Restrict remote retrieval and prevent replays, downgrade, key substitution and decompression bombs. | Oracle server interop, tamper, stale/future notification, restart, missing delta, rotation and replay tests. | Partial. Local ES256 verification checks signed metadata, file SHA-256, source/session/version and JSON sequence framing. Tamper, stale, wrong key and malformed input have local tests. Offline snapshot and delta application commits validated records and trust state atomically. Local tests cover stale replay, authenticated rollover and key rotation. One-shot HTTPS retrieval authenticates the notification before fetching same-origin references and shares the atomic apply path. The [scheduled client](../../src/mirror_v4.rs) shares this verification path. An isolated rustls HTTPS fixture checks a signed gzip snapshot, rejected corruption, multi-delta retry, signing key rotation and restart without the bootstrap file. Separate local tests cover cancellation. Live NRTMv4 interoperability remains open. |
| NRTMv4 server | [Mirroring manual][mirroring], [draft -07][nrtm07], [RFC 7464][7464], [RFC 7515][7515] | Publish signed notifications after versioned snapshot/delta files become durable. Match baseline profile and expiry windows. | Protect signing key, prevent path traversal, publish atomically and redact exports. | Oracle client interop and publication failure, rotation and stale-file tests. | Open |
| NRTMv4 IETF evolution | [IETF Datatracker][nrtm-current] | IRRd 4.5.4 documents draft -07. Datatracker returned revision -11 during research. Compare and test wire differences before enabling another profile. | Prevent cross-profile downgrade and ambiguous acceptance. | Track exact document version and capture bidirectional vectors for every supported profile. | Open |
| Bulk exports | [Mirroring manual][mirroring] | Scheduled compressed, per-source RPSL exports and companion serial state with public and restricted variants where applicable. | Keep unfiltered exports private and credentials out of public output. | Import exported files into both implementations and verify object counts, hashes and publication consistency. | Open |
| Event stream | [Event stream manual][event], [RFC 6455][6455] | Initial download at `/v1/event-stream/initial/` and WebSocket updates at `/v1/event-stream/`, using snapshot boundary and resumable global journal position. | ACL, sanitization, bounded buffers and slow-client handling. | Protocol transcript, reconnect, concurrent snapshot boundary, retention gap and ACL cases. | Open |

## Authoritative updates and route policy

| Capability | Reference and specification | Rust implementation and compatibility target | Security requirement | Required evidence | Status |
| --- | --- | --- | --- | --- | --- |
| Submission and reports | [Database changes manual][changes], [HTTP routes][http], [RFC 2725][2725] | Create/update/delete via HTTPS, CLI, web and inbound mail. Match validation, per-object outcomes and notification semantics for multi-object batches. Keep authoritative flags and separate source policy. | Explicit authorization on every object, safe dry-run semantics and no plaintext secrets in feedback. | Differential validation and multi-object cases for success, rejection, references between objects and transaction failure. | Partial. Atomic updates for 19 classes, including contacts, organisation, existing maintainers, aut-num, route/sets, inetnum, inet6num, irt and bounded [public key-cert](AUTHORITATIVE_KEY_CERT.md), through CLI and opt-in loopback HTTP. [Detached CLI signatures](SIGNED_CLI_UPDATES.md) cover a single record. PGP/MIME and inline signatures remain open. Local tests cover rollback, redacted reports and GraphQL visibility. |
| Maintainer authorization | [Database changes manual][changes], [object validation][validation], [RFC 2725][2725], [RFC 9580][9580] | Match old/new `mnt-by`, parent and route requirements, overrides, PGP signatures and key-certs, legacy password formats and their configured policy, API key scope and account authentication. | Bound total verification work and hash cost, including legacy stored hashes. Prevent cross-source authorization and strip credentials. | Permission matrix, known hashes, invalid signatures and UUIDs, source isolation and bounded-work tests from v4.5.4 security fixes. | Partial. Bounded bcrypt, old/new maintainer proofs and source isolation are tested locally. Route creation verifies the selected same-source parent and rejects ambiguity. AS-set and route-set creation requires a leading ASN and authenticates against a same-source parent when present. New aut-num creation requires the same-source covering AS-block maintainer and rejects ambiguous or missing allocations. AS-block allocation trust remains operator-configured. Signed offline requests bind one explicitly authorized maintainer to a full key fingerprint, journal registration and current serial. Broader authentication schemes remain open. |
| Protected names, references and suspension | [Object validation][validation], [suspension][suspension] | Validate strong and weak references. Protect deleted person, role and maintainer names. Support protected-name override, maintainer suspension and reactivation with status/journal handling. | Enforce operator-only controls and preserve audit history. | Oracle cases for attempted name takeover, in-use deletes, overrides and suspension/reactivation. | Partial. Strong-reference checks protect in-use contacts and maintainers in the supported classes. Deleted contact and maintainer names remain protected across reopen and purge. Suspension remains open. |
| Notifications and history | [Database changes manual][changes], [web UI][ui], [RFC 5322][5322] | Match submission result format, contact discovery, notification reason, auth redaction and source-scoped change history. | Validate and unfold email headers safely, scope historical access and bound deliveries. | Recipient, malformed mail, multi-address header, cross-source history and repeat-notification tests. | Partial. Offline bounded source-scoped audit history records committed actions and identities. Notifications remain open. |
| ROA ingestion and ROV | [RPKI integration][rpki], [RFC 6811][6811], [RFC 8481][8481], [RFC 9582][9582] | Periodically ingest validator JSON, atomically recompute valid/invalid/not-found and handle maxLength and ASN 0. Apply source exceptions, pseudo-source `RPKI`, `rpki-ov-state`, update checks and optional notifications. | Validate input and preserve last coherent dataset on fetch or parse failure. Reject a conflicting real `RPKI` source when enabled. | Compare overlaps, IP families, no covering ROA, AS mismatch, ASN 0, maxLength, exclusions, pseudo-objects and outage/recovery. | Partial, development only. Optional repository validation or trusted JSON ingestion, fresh WHOIS/GraphQL status, explicit indexed status filters, origin/ASPA APIs and RTR are implemented; see [operation](../operations/RPKI.md) and [query tests](RPKI_QUERY_STATUS.md). Tagged beta.5 remains IRR-only. No default suppression, pseudo-source objects, authoritative ROA admission, validation notifications or ROV journal transitions; `rpkiRovFilter` is false. Supplied derived metadata is redacted. Historical validator evidence does not qualify the new interface. |
| Scope filtering | [Scope filtering][scope] | Apply configured ASN and prefix exclusions with per-source opt-outs. Update status, normal query visibility and journal transitions. | Keep override permission explicit and avoid leaking suppressed data into default exports. | Boundary, source exception and filter change comparisons. | Partial. Indexed prefix and ASN exclusions enforce authoritative route admission. Query suppression and live filter transitions remain open. |
| Route preference and combined suppression | [Route preference][pref], [suppression overview][suppression] | Resolve conflicting route objects by configured source preferences and apply suppression consistently across query, export and journal surfaces. | Ensure consistent data version and prevent visible journal from diverging from visible objects. | Overlap/tie, preference changes, interaction with ROV/scope and source serial policy comparisons. | Open |

## Operator workflows and release gates

| Capability | Reference and specification | Rust implementation and compatibility target | Security requirement | Required evidence | Status |
| --- | --- | --- | --- | --- | --- |
| Configuration and service lifecycle | [Configuration][config], [architecture][arch] | Validate source defaults, aliases, mirror/auth options, listeners, ACLs, schedules and resource limits. Map compatible upstream configuration and report unsupported settings. | Validate before opening listeners or modifying state. Protect secrets and use least privilege. | Validation cases, lifecycle, reload and graceful shutdown tests and config migration report. | Partial. [Smoke test](../../tests/smoke.rs) verifies TOML configuration checking before state creation and starts the TCP service. Reload and upstream configuration migration remain open. |
| HTTP status, metrics and logging | [HTTP routes][http], [metrics manual][metrics] | Compatible status and source fields where used by integrations. Prometheus metrics, structured logs and separate readiness and liveness. | Enforce endpoint policy and avoid secrets or user-controlled labels of unbounded cardinality. | Schema and scrape cases, unhealthy storage and stale source cases, secret exposure checks. | Open |
| Web UI and account management | [Web UI manual][ui], [RFC 6238][6238], [WebAuthn][webauthn] | Provide account creation, login/reset, TOTP and WebAuthn, maintainer migration, permissions, tokens, object views and change log. Extend with operator source and health controls. | Strong sessions, CSRF, MFA replay protection, scoped change logs, restricted administrative routes and accessibility checks. | Browser journeys, replay/session/fixation tests, source isolation and accessibility audit. | Open |
| CLI maintenance | [Pinned CLI entry points][cli], [architecture][arch] | Provide safe lifecycle, config checks, load/update/export/status, force reload, journal maintenance, key generation and database integrity/maintenance commands. | Require explicit opt-in for destructive operations and restrict privileges. | Exit status, machine output, recovery, offline operation and secret redaction tests. | Partial. The [CLI](../../src/main.rs) provides server, config check, database verify and snapshot import. The [smoke test](../../tests/smoke.rs) exercises each. |
| Backup and migration | [Availability and migration][migration], [storage][storage] | Use supported exports and source metadata. Document differences in stored auth, journal and synchronization state. Provide consistent verified backup, atomic restore, side-by-side comparison and rollback. | Require private backup storage and verify provenance, format and data integrity before restoring. | Restore on clean instance, kill during restore, migration count/query comparison and rollback rehearsal. | Partial. Offline full database backup and verified no-clobber restore preserve objects, journals and replication metadata. Cross-version migration, interruption and rollback rehearsal remain open. |
| Management REST API | Project extension. Upstream compatibility routes are tracked above. | Versioned API, validation and OpenAPI, paginated source and object controls. | RBAC, audit, request IDs and rate limits. Default administrative access restricted. | Contract and negative authorization tests, OpenAPI validation and abuse tests. | Open |
| Deployment | [Deployment manual][deploy]. Native packaging and multi-architecture artefacts are project requirements. | Provide Linux x86_64/ARM64 builds, Debian/RPM, OCI image, Compose and systemd configuration, backup and migration docs. | Non-root, controlled secrets, reproducible builds, SBOM and security audit. | Clean-machine install, graceful stop, upgrade/rollback, package and multi-architecture verification. | Partial. Debian and RPM install and daemon smoke tests passed on native x86-64 and ARM64. The Debian package also passed supervised systemd startup and shutdown on both architectures. Signing and SBOM remain open. |
| Differential and performance qualification | [Pinned end-to-end tests][integration], [reference release][release] | Run both implementations on the same datasets and measured hardware under equivalent semantics and durability settings. Record resource use, latency distributions, throughput and variance. | Compare sanitized or public data, exercise abuse and failure modes and resolve high/critical vulnerabilities before release. | Results with exact configuration, dataset hashes, workloads, build and hardware details, reproducibility and long-run stability evidence. | Partial. The [100k synthetic checkpoint](../benchmarks/LINUX_SYNTHETIC_100K.md) records repeated imports, WHOIS/GraphQL latency and throughput, whole-stack idle PSS and allocated storage. Broader datasets, mixed/concurrent updates, open-loop saturation and sustained qualification remain open. |

[arch]: https://github.com/irrdnet/irrd/blob/v4.5.4/docs/development/architecture.rst
[storage]: https://github.com/irrdnet/irrd/blob/v4.5.4/docs/development/storage.rst
[lic]: https://github.com/irrdnet/irrd/blob/v4.5.4/LICENSE
[objects]: https://github.com/irrdnet/irrd/blob/v4.5.4/irrd/rpsl/rpsl_objects.py
[parser]: https://github.com/irrdnet/irrd/blob/v4.5.4/irrd/rpsl/parser.py
[models]: https://github.com/irrdnet/irrd/blob/v4.5.4/irrd/storage/models.py
[whois]: https://github.com/irrdnet/irrd/blob/v4.5.4/docs/users/queries/whois.rst
[resolver]: https://github.com/irrdnet/irrd/blob/v4.5.4/irrd/server/query_resolver.py
[pk-query]: https://github.com/irrdnet/irrd/blob/v4.5.4/irrd/storage/queries.py#L67-L74
[graphql]: https://github.com/irrdnet/irrd/blob/v4.5.4/docs/users/queries/graphql.rst
[schema]: https://github.com/irrdnet/irrd/blob/v4.5.4/irrd/server/graphql/schema_generator.py
[http]: https://github.com/irrdnet/irrd/blob/v4.5.4/irrd/server/http/app.py
[release]: https://github.com/irrdnet/irrd/blob/v4.5.4/docs/releases/4.5.4.rst
[mirroring]: https://github.com/irrdnet/irrd/blob/v4.5.4/docs/users/mirroring.rst
[config]: https://github.com/irrdnet/irrd/blob/v4.5.4/docs/admins/configuration.rst
[event]: https://github.com/irrdnet/irrd/blob/v4.5.4/docs/users/queries/event-stream.rst
[changes]: https://github.com/irrdnet/irrd/blob/v4.5.4/docs/users/database-changes.rst
[validation]: https://github.com/irrdnet/irrd/blob/v4.5.4/docs/admins/object-validation.rst
[suspension]: https://github.com/irrdnet/irrd/blob/v4.5.4/docs/admins/suspension.rst
[ui]: https://github.com/irrdnet/irrd/blob/v4.5.4/docs/admins/webui.rst
[rpki]: https://github.com/irrdnet/irrd/blob/v4.5.4/docs/admins/rpki.rst
[scope]: https://github.com/irrdnet/irrd/blob/v4.5.4/docs/admins/scopefilter.rst
[pref]: https://github.com/irrdnet/irrd/blob/v4.5.4/docs/admins/route-object-preference.rst
[suppression]: https://github.com/irrdnet/irrd/blob/v4.5.4/docs/admins/object-suppression.rst
[metrics]: https://github.com/irrdnet/irrd/blob/v4.5.4/docs/admins/prometheus-metrics.rst
[cli]: https://github.com/irrdnet/irrd/blob/v4.5.4/pyproject.toml#L93
[migration]: https://github.com/irrdnet/irrd/blob/v4.5.4/docs/admins/availability-and-migration.rst
[deploy]: https://github.com/irrdnet/irrd/blob/v4.5.4/docs/admins/deployment.rst
[integration]: https://github.com/irrdnet/irrd/tree/v4.5.4/irrd/integration_tests
[2622]: https://www.rfc-editor.org/rfc/rfc2622
[4012]: https://www.rfc-editor.org/rfc/rfc4012
[2725]: https://www.rfc-editor.org/rfc/rfc2725
[3912]: https://www.rfc-editor.org/rfc/rfc3912
[6811]: https://www.rfc-editor.org/rfc/rfc6811
[8481]: https://www.rfc-editor.org/rfc/rfc8481
[9582]: https://www.rfc-editor.org/rfc/rfc9582
[9580]: https://www.rfc-editor.org/rfc/rfc9580
[5322]: https://www.rfc-editor.org/rfc/rfc5322
[7464]: https://www.rfc-editor.org/rfc/rfc7464
[7515]: https://www.rfc-editor.org/rfc/rfc7515
[6455]: https://www.rfc-editor.org/rfc/rfc6455
[6238]: https://www.rfc-editor.org/rfc/rfc6238
[nrtm07]: https://datatracker.ietf.org/doc/draft-ietf-grow-nrtm-v4/07/
[nrtm-current]: https://datatracker.ietf.org/doc/draft-ietf-grow-nrtm-v4/
[ripe-nrtm]: https://docs.db.ripe.net/RIPE-Database-Mirror/Access-to-NRTM/
[gqlspec]: https://spec.graphql.org/
[webauthn]: https://www.w3.org/TR/webauthn-2/
