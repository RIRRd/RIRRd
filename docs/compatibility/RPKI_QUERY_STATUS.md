# Report-only RPKI query status

This interface is available only in development builds; tagged beta.5 packages
predate it. See [RPKI configuration and operation](../operations/RPKI.md).

RPKI remains opt-in. A request captures one fresh validator snapshot together
with its registry view. No configured/fresh snapshot means unavailable status;
no persisted RPSL object, source membership, origin result or set expansion is
changed by status reporting. The default query path includes invalid records.
`databaseStatus.rpkiRovFilter` stays false because no default query filter is
active.

WHOIS object queries (including the HTTP WHOIS endpoint) append a generated
`rpki-ov-state` field to route/route6 records when a fresh view exists. Values
are `valid`, `invalid` or `not_found`. Stored input cannot forge this status:
the normal public renderer strips supplied `rpki-ov-state`, auth and private
attributes before annotation. NRTM transfer and stored/exported RPSL stay free
of the generated annotation. Prefix lists remain report-only and include
invalid routes.

GraphQL route and route6 types expose nullable `rpkiStatus: RPKIStatus` with
those three enum values. A disabled/stale validator returns null. `objectText`
remains the ordinary redacted public object text. Explicit
`rpslObjects(..., rpkiStatus:[invalid])` filters before `recordLimit`, while
preserving indexed source/class/inverse predicates and scan/materialization
limits. Status-only unbounded scans remain rejected. An empty status list
returns no rows; explicit status filters return no rows if validation is
unavailable or the records are not routes.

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
`prefix`, `asn`, `enabled` and nullable `status`; invalid prefixes and out-of-range
ASNs are errors. `enabled:false,status:null` distinguishes unavailable validation
from a fresh `not_found` result. The request never fabricates a registry object.

```graphql
{ validateOrigin(prefix: "192.0.2.0/24", asn: 64496) {
    prefix asn enabled status
} }
```

Protocol tests cover IPv4/IPv6, all states, filtering before a one-record cap,
unavailable/stale data, schema/input bounds, forged annotation removal, no
default suppression, replication isolation and validator refresh between
request capture and field execution. Validation algorithms, export freshness,
HTTP RPKI endpoints and RTR are implemented in the separate RPKI layer.
