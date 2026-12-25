# Development status

[0.1.10](releases/v0.1.10.md) supports read-only public
evaluation and private authority staging. The compatibility suite checks
official IRRd 4.5.4 (baseline `8e8080dab744a348b7d0e6efcb53f403301dd075`)
and [4.5.6](compatibility/GRAPHQL_456.md). Full parity and production
qualification remain incomplete. See the [current public node profile](RELEASE_STATUS.md)
for the 14 NRTMv3 journals, six scheduled snapshots and one pinned archive.

The implemented profile includes transactional embedded storage, bounded WHOIS,
HTTP and GraphQL, AS-set traversal, authoritative maintainer checks, NRTMv3
journaling and mirroring, signed one-shot and scheduled NRTMv4 sync and publication, and
verified backup and restore.
See the feature matrix for class, authentication, query and mirroring gaps.
The [compatibility checklist](compatibility/COMPATIBILITY_CHECKLIST.md) lists each IRRd command and interface with its code, tests and remaining gap.
The multi-source [unseen-key lookup comparison](benchmarks/NEGATIVE_CHURN_2026_12_21.md)
covers a synthetic registry only. Real-data measurements are pending.
[`SIGHUP` applies changes](RUNBOOK.md#signals) to sources, mirrors, imports, exports, NRTMv4 publications, access lists and some limits. Other configuration changes need a restart.

Active changes go to `dev`. Main and release tags are kept stable. No packages
or releases are published from development. The self-hosted console remains
public and MIT licensed. Community/project websites and sponsored-node operations
are maintained in a separate private repository.

## Private authoritative staging

An [isolated Linux authority](operations/AUTHORITY.md) can run signed
account operations, grant-scoped edits, API writes, Maildir processing,
administrative overrides and suspension on one registry. Public mirrors
have none of these features enabled. Existing IRRd identities require
review and re-enrollment. Operators must provide the actual MTA, relay,
trusted account proofs and a matched recovery set.

## Optional RPKI

0.1.10 supports repository validation or trusted JSON export ingestion, optional
SLURM, route status and optional invalid-route suppression, origin/ASPA lookup APIs and an explicitly bound
RTR listener. Without configuration these features are disabled. A request pins
one validator generation with its registry view. Invalid routes remain visible
by default. Expired or unavailable validation does not become a `not_found`
result. An independent, opt-in `authoritative_rpki_sources` policy checks
new or changed routes against a current publication. Generate [synthetic routes and a separate public journal](operations/PUBLIC_VIEWS.md)
to distribute visibility changes. Retired raw file settings remain unsupported.
See [RPKI operation](operations/RPKI.md) and
[WHOIS/GraphQL semantics](compatibility/RPKI_QUERY_STATUS.md).

## Native public HTTP admission

Set `http_public_queries = true` on a loopback HTTP listener behind a trusted
reverse proxy. Disable HTTP authoritative updates. The proxy must overwrite
`X-RIRRd-Client` with its immediate client address. Allow only enabled
methods and paths. Basic queries use GET `/v1/whois/`, GET `/v1/irr/objects`
and POST `/graphql/`. With RPKI configured, allow GET `/v1/rpki/status`,
`/v1/rpki/validate`, `/v1/rpki/roas` and `/v1/rpki/aspa` if needed.
For [native prefix lists](operations/NATIVE_PREFIX_LISTS.md), restrict
GET to `/api/prefix-lists` and supported `/{vendor}/{mode}/{target}`
requests. Keep all other routes private, including `/ui/*`.
Local monitoring without the forwarded header is excluded from the public budget.

The default policy remains two requests/second with a 20-request burst, grouped by IPv4
address or IPv6 /64. Client state is bounded to 4,096 entries; admitted HTTP work
is bounded to 16 requests plus the existing per-interface query budgets. Full
admission returns 503 with Retry-After; per-client exhaustion returns 429. It
never queues rejected clients behind query work. Prefix responses are bounded to 128 MiB (96 MiB query output plus JSON framing),
with a separate 256 MiB aggregate buffer budget. A single shared heavy-query lease
limits expansions beyond 262,144 prefixes through their final output consumption;
ordinary member and object-query budgets remain smaller. Admission and byte permits remain
attached to prepared response bytes until transport consumes or drops them; slow
consumers cannot accumulate unbounded completed replies. Raw object query bounds
remain separate. A response exceeding the configured cap returns 422 without a
partial answer. [Finite operator tuning and load checks](operations/HTTP_LOAD_TESTING.md)
separate public fairness from isolated capacity testing.

`/ui/http-stats.json` exposes aggregate counters on loopback only. Successful
handler p95 excludes rejected requests and does not include TLS/network delivery.
`Server-Timing` and an anonymous request sequence help distinguish native query
latency from front-proxy and network delay. No query-result cache is introduced.

## Query and update hardening — beta.4

Named source groups expand in order and deduplicate physical sources. They are
query-only: aliases cannot authorize updates, identify a mirror, or widen HTTP
source visibility. See [configuration and exact behavior](operations/SOURCE_ALIASES.md).

Beta.6 supports indexed GraphQL object filters (`mntBy`, `memberOf`,
`mbrsByRef`, `adminC`, `techC`, `zoneC`, `members`, `mpMembers`, `person`,
`role`, `origin`) and WHOIS `!j` journal-range discovery.
Inverse predicates intersect in one committed snapshot before applying the result
limit. Bounded index probes select the smallest candidate set rather than the
filter with the fewest input values, and scans check cancellation/deadlines. There is a 4,096-candidate work ceiling; exceeding it fails the field rather
than returning an incomplete intersection. See [API commands](operations/API_COMMANDS.md).

Public object lookups check a raw-text/identity budget before allocating owned
records: 2 MiB for GraphQL and `whois.max_object_bytes` for WHOIS. This is per storage lookup, not a whole-process or GraphQL-request
memory ceiling. WHOIS replies above 256 KiB additionally share
`whois.reply_memory_bytes` (default 256 MiB) from collection until delivery, and
at most four lookups of more than 4,096 objects collect at once; others are told
to retry. Snapshot import can still retain 8 MiB records, and operator
exports preserve them. Authoritative submissions retain their 64 KiB record limit.
Set and object limits return explicit client errors without partial routing lists.

Each WHOIS request and complete GraphQL operation pins one committed database
snapshot. Mirror commits do not hold queries behind a global read lock, and all
GraphQL aliases see the same version. Mirroring and HTTP submissions acquire
their write-ordering guards asynchronously before scheduling mutations. Started
workers retain their snapshot or write guard after request cancellation; output
bodies retain only their memory/admission permits, not the database snapshot.
Deterministic regressions cover commit visibility, alias coherence and cancellation. Mirror fetching and applying,
repack, snapshot reconciliation and RPKI reloads run on dedicated threads, outside the query worker pool.

Authoritative contact creation now rejects handles already referenced by existing
objects, even without a deletion tombstone. Atomic deletion can remove an object
and all its referrers together; remaining or cross-source references still deny
the change. Beta.4 also adds authoritative `inetnum`, `inet6num` and `irt` validation and
authenticated workflows, checked through a shared upstream schema corpus and
normal CLI/HTTP entry points. These are specific authorization improvements, not
account or OpenPGP/key-cert parity. See [allocation/IRT evidence](compatibility/AUTHORITATIVE_ALLOCATIONS.md).

Verification groups already-sorted source/class counts without allocating group
keys per row. Public snapshot export sanitizes borrowed raw text instead of
cloning each entire object first. Neither change alters the on-disk schema or
removes data. The prior full-catalog repack remains the measured disk reduction.

## Release evidence

The [beta.4 qualification](compatibility/BETA4_QUALIFICATION.md) records the exact candidate, passing CI,
full-data checks, deployed HTTPS regression and measured performance trade-offs.

The [beta.5 release notes](releases/v0.1.0-beta.5.md) describe the source-recovery
patch and required publication gates. Beta.5 includes the filtered RIPE
NRTMv3 poetry-extension fix and improved large-count console formatting.
[Source recovery](operations/SOURCE_RECOVERY.md) separates public daemon fixes
from the separately maintained hosted snapshot scheduler. The [query qualification](compatibility/QUERY_SOURCE_PARITY.md)
records the prior MVCC and large-query checks with exact commits and CI evidence. Tests on dev add rate/refill boundaries, IPv6 grouping, bounded client
state, saturated-worker rejection, response-size/deadline handling and normal
CLI/HTTP query checks. Read actual per-commit CI results rather than treating a
green subset as full parity.

See the [beta.6 notes](releases/v0.1.0-beta.6.md) for the private authority,
GraphQL, policy, signing and collector profiles. The [checklist](PUBLIC_BETA_CHECKLIST.md)
records the evidence available at each test date. Browser account workflows
and local mail queues require a private authority, explicit configuration
and separate operator review. The public registry remains read-only.
