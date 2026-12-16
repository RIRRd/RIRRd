# RPKI query status and optional route suppression

This interface is available in development builds. Tagged beta.5 packages
predate it. See [RPKI configuration and operation](../operations/RPKI.md).

## Default reporting

With a current validator snapshot, WHOIS object replies append a generated
`rpki-ov-state` to route and route6 records. Stored input cannot forge the
annotation. The public renderer removes stored status, auth and private
attributes before generating the annotation. GraphQL exposes nullable
`rpkiStatus` on route types and keeps `objectText` as ordinary public RPSL.
The states are `valid`, `invalid` and `not_found`. With no configured
validator, GraphQL uses the IRRd default `not_found`. If a configured
validator has no current snapshot, route status is null in report-only
mode. WHOIS omits the annotation in either case. Report-only RPKI policy
leaves registrations discoverable.

## Opt-in suppression

Set the top-level `rpki_rov_filter = true` or pass `server --rpki-rov-filter`.
Both require validator settings from `[rpki]` or `--rpki-config`. Public queries
then exclude RPKI-invalid registrations before deduplication, result counts,
pagination, record-byte limits and closest-cover selection. Registrations with
no covering ROA remain eligible. `databaseStatus.rpkiRovFilter` reports the
policy for each physical source. This switch applies across permitted
physical sources. There is no per-source exemption for this query policy.

The policy covers TCP and HTTP WHOIS, keyset browsing, GraphQL object lookups,
origin lists, AS-set prefix expansion, indirect route-set members and route
records selected through prefix or inverse indexes. A literal prefix in a
route-set has no origin to validate. Names, AS membership, allocation objects
and other non-route data are unaffected. The optional
[native prefix-list generator](../operations/NATIVE_PREFIX_LISTS.md) applies
its own documented validation rules.

Each public request captures one registry generation and one current validator
snapshot for all aliases and nested reads. An in-flight request retains this
view across a reload. The next request observes the new publication. Filtered
requests bypass the shared set expansion cache, whose revisions track IRR
writes only. They share a ceiling of two million route checks, including
discarded candidates, in addition to the normal work and output budgets.

If the captured validator is missing or expired, filtered route lookups fail
with a WHOIS error or HTTP 503. GraphQL responses use
`RIRRD_RPKI_UNAVAILABLE` and discard all alias results. A request for an
unrelated object can still succeed. A failed refresh leaves any still-current
publication usable until expiry. Persistent data, export contents, journal
records, NRTM, source serials and the independent authoritative admission
policy are unchanged by this switch.

## Diagnostics

In a persistent TCP session, `!fno-rpki-filter` or its legacy alias
`!fno-rpki-mode-filter` disables suppression for subsequent database object
lookups on that connection. Origin and set commands `!g`, `!6`, `!a` and `!i`
always follow the configured policy. Reconnecting restores the default.
Stateless HTTP WHOIS rejects session overrides. The diagnostic command does
not expand source access or bypass credential redaction. See the
[IRRd WHOIS query contract](https://irrd.readthedocs.io/en/stable/users/queries/whois/).

An explicit GraphQL `rpkiStatus` selection such as
`rpslObjects(rpslPk:["192.0.2.0/24AS64496"], rpkiStatus:[invalid])` overrides
the normal state selection while preserving class, source and inverse predicates.
Empty lists return no rows. An explicit `not_found` also includes non-route
records. A single `valid` or `invalid` filter can stand alone under the
[bounded search rules](GRAPHQL_456.md). Other status queries need an
additional predicate or positive `recordLimit`. See the
[IRRd GraphQL query contract](https://irrd.readthedocs.io/en/stable/users/queries/graphql/).

```graphql
query Status($keys: [String!]) {
  rpslObjects(rpslPk: $keys) {
    rpslPk
    ... on RPSLRoute { rpkiStatus }
    ... on RPSLRoute6 { rpkiStatus }
  }
}
```

The extension `validateOrigin(prefix: IP!, asn: ASN!): OriginValidation` checks
an arbitrary canonical prefix/origin against the same pinned view. It returns
`prefix`, `asn`, `enabled` and nullable `status`. Invalid prefixes and out-of-range
ASNs are errors. `enabled:false,status:null` distinguishes unavailable validation
from a fresh `not_found` result. The request never fabricates a registry object.

```graphql
{ validateOrigin(prefix: "192.0.2.0/24", asn: 64496) {
    prefix asn enabled status
} }
```

Protocol tests cover IPv4/IPv6, all states, filtering before a one-record cap,
unavailable/stale data, schema/input bounds, forged annotation removal, no
default suppression, explicit filtering, connection isolation and validator refresh between
request capture and field execution. Validation algorithms, export freshness,
HTTP RPKI endpoints and RTR are implemented in the separate RPKI layer.
