# IRR API and command guide

The UK community registry at `irrd.tools` is experimental and read-only.
It serves IPv4 and IPv6 data from 21 sources. The node follows 14 NRTMv3
journals and checks seven snapshots, including the NESTEGG archive pinned
at serial 49. Inspect [source freshness](https://irrd.tools/dashboard/#sources)
and [RPKI coverage](https://irrd.tools/v1/rpki/status) independently.
Registry writes, administration and inbound mail updates are private
installation features.

Operators can probe [local health, readiness and Prometheus metrics](MONITORING.md)
on the native HTTP listener.

## IPv4 and IPv6 prefixes originated by an ASN

```sh
whois -h irrd.tools '!gAS3333'
whois -h irrd.tools '!6AS3333'
```

`!g` returns IPv4 prefixes and `!6` returns IPv6 prefixes. TCP responses use the
IRRd length framing. HTTP WHOIS returns the same payload without that framing.
The RIRRd `sources` HTTP parameter selects a source for this request:

```sh
curl --fail --get --data-urlencode 'sources=RIPE' --data-urlencode 'q=!gAS3333' https://irrd.tools/v1/whois/
curl --fail --get --data-urlencode 'sources=RIPE' --data-urlencode 'q=!6AS3333' https://irrd.tools/v1/whois/
```

## All ASNs in an AS-set, direct members, and prefix expansion

```sh
# Recursively expand nested sets into ASNs.
whois -h irrd.tools '!iAS-RIPENCC,1'
# Direct members can include nested set names.
whois -h irrd.tools '!iAS-RIPENCC'
# Resolve recursive AS-set membership to originated IPv4 or IPv6 prefixes.
whois -h irrd.tools '!a4AS-RIPENCC'
whois -h irrd.tools '!a6AS-RIPENCC'

curl --fail --get --data-urlencode 'sources=RIPE' --data-urlencode 'q=!iAS-RIPENCC,1' https://irrd.tools/v1/whois/
curl --fail --get --data-urlencode 'sources=RIPE' --data-urlencode 'q=!a4AS-RIPENCC' https://irrd.tools/v1/whois/
curl --fail --get --data-urlencode 'sources=RIPE' --data-urlencode 'q=!a6AS-RIPENCC' https://irrd.tools/v1/whois/
```

Results are deduplicated. Source order matters when the same set name occurs in
multiple sources. Use an explicit source or source list for repeatable results.
An operator can configure [ordered source aliases](SOURCE_ALIASES.md).
Check which aliases the node supports before using them.

RIRRd 0.1.10 limits traversal to depth 64, 65,536 set lookups and 131,072 origin
lookups. Single-origin prefix and member lists allow 262,144 items and
16 MiB. AS-set prefix lists allow 4 million distinct prefixes and 96 MiB.
Route expansion scans up to 16 million indexed values and 256 MiB. Member
expansion scans up to 2 million values and 64 MiB. Check the node version
before relying on those limits. An over-limit query fails. Keep the last
known good policy on failure. Full IRRd query parity remains incomplete.

## Inspect an object or exact route

```sh
whois -h irrd.tools AS3333
whois -h irrd.tools -- '-s RIPE -x 193.0.0.0/21'
curl --fail --get --data-urlencode 'q=-s RIPE AS-RIPENCC' https://irrd.tools/v1/whois/
```

All loaded sources, including ARIN, use the public WHOIS, GraphQL and bounded
browsing interfaces. Queries are for Internet routing operations; results come
from this local RIRRd database.

## Find routes and address allocations

A bare IPv4 or IPv6 address or network returns exact and covering routes
and allocations. An IPv4 range must contain the entire requested network.
Use `-T` before a RIPE query to select one or more comma-separated classes.
The filter applies to the search on the same line only. Explicit `-x`, `-l`, `-L` and `-M` searches return routes only.

```sh
whois -h irrd.tools 193.0.0.1
whois -h irrd.tools -- '-s RIPE -T route,route6 2001:67c:2e8::/48'
whois -h irrd.tools -- '-T inetnum 193.0.0.0/21'
curl --fail --get --data-urlencode 'q=-s RIPE -T route6 -i origin AS3333' https://irrd.tools/v1/whois/
```

Source and class filters apply before the object and byte limits, 262,144
objects and 96 MiB by default. If a query exceeds either limit, narrow it by
source or class. For lists
of prefixes by origin, use `!g` or `!6`.

## Structured GraphQL

```sh
curl --fail https://irrd.tools/graphql/ -H 'Content-Type: application/json' \
  --data '{"query":"{ asnPrefixes(asns:[3333],ipVersion:4,sources:[\"RIPE\"]) { asn prefixes } }"}'
curl --fail https://irrd.tools/graphql/ -H 'Content-Type: application/json' \
  --data '{"query":"{ recursiveSetMembers(setNames:[\"AS-RIPENCC\"],sources:[\"RIPE\"]) { rpslPk rootSource members } }"}'
curl --fail https://irrd.tools/graphql/ -H 'Content-Type: application/json' \
  --data '{"query":"{ asSetPrefixes(setNames:[\"AS-RIPENCC\"],ipVersion:6,sources:[\"RIPE\"]) { rpslPk prefixes } }"}'
```

Check both the HTTP status and GraphQL `errors` field. The
[API workbench](https://irrd.tools/dashboard/#api) introspects the actual schema.

## Browse object classes

Use an indexed GraphQL filter to find objects by maintainer. Replace
`EXAMPLE-MNT` with the name you want to query.

```sh
curl --fail https://irrd.tools/graphql/ -H 'Content-Type: application/json' \
  --data '{"query":"{ rpslObjects(mntBy:[\"EXAMPLE-MNT\"],sources:[\"RIPE\"],objectClass:[\"as-set\"],recordLimit:8) { rpslPk source objectText } }"}'
```

RIRRd 0.1.10 accepts `mntBy`, `memberOf`, `mbrsByRef`, `adminC`,
`techC`, `zoneC`, `members`, `mpMembers`, `person`, `role` and `origin`.
Values within a filter are alternatives. Different filters must all match.
Combine them with `rpslPk`, source, class, ASN, IP, text and status filters.
Reads share a single database snapshot. The default page has at most eight
objects. Request 1 through 128 with `recordLimit` and skip up to 2,048
visible results using `recordOffset`.

Intersections exceeding 4,096 candidates or the shared work budget fail as
a whole. Narrow the keys, sources or classes on a limit error. Empty filter
lists select nothing. A null value omits that filter. See the
[GraphQL query examples and compatibility report](../compatibility/GRAPHQL_456.md).

GraphQL object queries check a 2 MiB raw text/identity budget before copying
records. An oversized query returns a limit error, never a partial routing list.
Larger mirrored objects remain in storage and can be exported by the operator.
The key browsing endpoint below can list their identities without loading text.

```sh
curl --fail --get --data-urlencode 'source=RIPE' --data-urlencode 'class=as-set' \
  --data-urlencode 'limit=30' https://irrd.tools/v1/irr/objects
```

The response contains `keys` and `next_cursor`. Send that cursor as the `after`
parameter for the next page. Each page contains up to 100 keys and uses an
index seek. Changes can occur between pages. The public node retains all
19 [standard object classes](SOURCE_PROFILES.md), including contacts,
allocations, maintainers and public key certificates. Other nodes may
restrict which records they import.

Browse maintainer keys and inspect a selected record with a typed lookup.
Public output omits authentication fields.

```sh
curl --fail --get --data-urlencode 'source=RIPE' --data-urlencode 'class=mntner' \
  --data-urlencode 'limit=30' https://irrd.tools/v1/irr/objects
# Replace EXAMPLE-MNT with a returned key.
curl --fail --get --data-urlencode 'sources=RIPE' \
  --data-urlencode 'q=!mmntner,EXAMPLE-MNT' https://irrd.tools/v1/whois/
```

The same `!mCLASS,KEY` lookup selects person/role records by nic-hdl and keeps
route origins in composite keys. Browse is read-only and source-scoped.

## Live source and resource telemetry

```sh
curl --fail https://irrd.tools/dashboard/live.json
curl --fail https://irrd.tools/dashboard/history.json
```

These endpoints expose aggregate source health, object counts and observed
resource usage. They omit query contents and client identities. Gaps in
historical samples indicate missing measurements.

## Check RPKI coverage and an origin

```sh
curl -fsS 'https://irrd.tools/v1/rpki/status'
curl -fsS 'https://irrd.tools/v1/rpki/validate?prefix=1.0.0.0%2F24&asn=13335'
curl -fsS 'https://irrd.tools/v1/rpki/validate?prefix=1.0.0.0%2F24'
curl -fsS 'https://irrd.tools/v1/rpki/validate?asn=13335&status=invalid'
curl -fsS 'https://irrd.tools/v1/rpki/roas?asn=13335'
curl -fsS 'https://irrd.tools/v1/rpki/aspa?asn=13335'
```

Check `available`, `degraded`, `valid_until` and `unsynced_repositories`
before interpreting a result. An available but degraded view may lack
authorizations from unreachable publishers. `not_found` means the current
view has no covering authorization. The ASPA endpoint looks up a customer’s
providers. It does not validate an AS path.

`/v1/rpki/validate` answers three questions:

| Parameters | Answer |
| --- | --- |
| `prefix` and `asn` | `status` and `reason` of this announcement, with the ROAs in `covering` |
| `prefix` | `covering` ROAs, `registered` routes which cover it, and `more_specific` routes. An address counts as its /32 or /128 |
| `asn` | `registered` routes of this origin. `status` selects `valid`, `invalid` or `not_found` |

`registered` counts the routes of all public sources by status and lists up to
100. For an origin, continue with `offset` set to the previous `next_offset`
until it is null. These answers show invalid routes even where the operator
hides them from other queries. They return HTTP 503 without a current
validator view.

The ROA endpoint returns up to 100 records. To continue, send the same
`asn` and `revision` with `offset` set to the previous `next_offset`.
Stop on a null next offset. Restart from the first page on HTTP 409.

Public WHOIS and GraphQL report `rpki-ov-state` and `rpkiStatus` respectively
on routes when a current view is available. Invalid registrations remain
visible. Compare the same registered route through both interfaces.

```sh
curl --fail --get --data-urlencode 'sources=RIPE' \
  --data-urlencode 'q=!mroute,193.0.0.0/21AS3333' https://irrd.tools/v1/whois/
curl --fail https://irrd.tools/graphql/ -H 'Content-Type: application/json' \
  --data '{"query":"{ rpslObjects(sources:[\"RIPE\"],objectClass:[\"route\"],rpslPk:[\"193.0.0.0/21AS3333\"]) { rpslPk source ... on RPSLRoute { rpkiStatus } } }"}'
```

An unavailable validator leaves the WHOIS annotation absent and the
GraphQL field null under this policy. See [RPKI operation](RPKI.md)
and the [query contract](../compatibility/RPKI_QUERY_STATUS.md).

## Generate a prefix list

Check available sources and vendor formats first. Send the generation
request to the path `/{vendor}/{mode}/{target}` at the site root.

```sh
curl -fsS 'https://irrd.tools/api/prefix-lists'
curl -fsS 'https://irrd.tools/json/v4/AS3333?sources=RIPE&aggregate=false'
```

Public native lists exclude invalid origins. Unknown origins remain eligible.
If the validator view is unavailable or expires during generation, the
request fails with HTTP 503. Review [router examples](PUBLIC_ROUTER_QUERIES.md)
and [filtering limits](NATIVE_PREFIX_LISTS.md) before using a result.

Requests and results have bounded sizes, deadlines and shared rate limits.
Do not treat an HTTP error, timeout or rate limit as an empty routing policy.
