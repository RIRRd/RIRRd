# GraphQL comparison with IRRd 4.5.6

On 16 December 2026 the isolated candidate exposed every introspected type,
field and argument in the pinned [IRRd 4.5.6 schema][schema]. The
[JSON report](GRAPHQL_456.json) records both extra fields and known value
differences. These checks exercise a synthetic database. They do not measure
production capacity or cover every possible stored object.

| Check | Measured result |
| --- | --- |
| Schema before these changes, `3d0081f` | 4 types, 216 fields and 10 arguments absent |
| Schema after the changes | 36 upstream types, 513 fields and 40 arguments, zero missing or changed |
| 19 concrete RPSL classes | 426 matching field results, including 19 normalized `updated` timestamps |
| Paired queries | 71 matched, including ten scope or preference cases and eight expected errors |
| Journal access | 19 denied classes, one empty authorized history and two authorized changes |
| Page traversal | Three collections, including a suppressed-only result and an extra empty page at the end |

The [comparison client](../../tools/oracle/compare_graphql_parity.py)
introspects each named application type separately. It checks kinds, field
types including list/nullability wrappers, argument types and defaults,
interfaces, possible types, enum values and union membership. It ignores
descriptions, ordering, directives and introspection's own `__` types. Extra
candidate signatures are listed separately. The value corpus queries each
class using one known fixture key. It exercises all five upstream root fields
and the [upstream query filters][manual]. It retains duplicate rows when
comparing unordered SQL results. It also requires the native pages, in order,
to reconstruct the native result exactly on a fixed database.

## Query examples

Send these documents in the `query` member of JSON POST requests to `/graphql/`.
Use source names and keys available on the chosen service. These examples
assume the fixtures in the reproduction below.

```graphql
{
  rpslObjects(
    sources: ["DIFFERENTIAL", "QUERY-LOOKUP"]
    ipLessSpecificOneLevel: "192.0.2.0/25"
  ) {
    objectClass
    rpslPk
    source
  }
}
```

This returns the tied closest parents, the `192.0.2.0/24AS64496` route
and the `192.0.2.0 - 192.0.2.255` allocation. Exact matches are excluded.
`ipLessSpecific` includes exact matches, `ipMoreSpecific` selects strict
descendants and `ipAny` covers both directions. Partial overlap alone does
not qualify. `ipExact` compares both resource endpoints. Bare IP addresses
are single-host ranges.

```graphql
query Contacts($key: [String!]) {
  rpslObjects(sources: ["QUERY-LOOKUP"], rpslPk: $key) {
    ... on RPSLAutNum {
      adminCObjs {
        __typename
        ... on RPSLContact { nicHdl updated }
      }
      mntByObjs { rpslPk }
    }
  }
}
```

With variables `{"key":["AS64496"]}`, the contact is `OP1-EXAMPLE` and the
maintainer is `EXAMPLE-MNT`. Contact and maintainer links use the parent's
physical source. Nested set names can resolve across the permitted HTTP
source catalog. Unresolved references and weak ASN or router references
do not produce synthetic objects. The official `zoneCObjs` and
`mpMembersObjs` fields have no [4.5.6 resolver][resolvers] and return null
even when links exist. Use `resolvedZoneCObjs` or `resolvedMpMembersObjs`
for explicit traversal on RIRRd.

```graphql
{
  rpslObjects(
    sources: ["QUERY-SECOND"]
    mntBy: ["LOW-MNT"]
    routePreferenceStatus: [suppressed]
    scopeFilterStatus: [out_scope_prefix]
    recordLimit: 20
    recordOffset: 0
  ) {
    rpslPk
    ... on RPSLRoute { routePreferenceStatus }
  }
}
```

This diagnostic query selects `203.0.113.128/25AS64508`. It is both out of
scope and suppressed by a higher-priority overlapping route in `QUERY-FIRST`.
Neither override alone returns it. The independent `rpkiStatus` argument
applies the same principle to origin validation. All overrides retain the
HTTP source boundary and credential filtering. Explicit status selections
cannot request [journal history](../operations/GRAPHQL_JOURNAL.md).

## Search and resource limits

- `asn` accepts unsigned 32-bit numbers and decimal strings. It matches the
  first ASN of a resource, including an AS block's lower bound and a route's
  origin. `textSearch` with an AS number searches aut-nums and containing AS
  blocks. An IP or prefix searches covering resources. Other text matches
  complete primary keys and literal case-insensitive person/role name
  substrings. SQL wildcard expansion and ASDOT compatibility are disabled.
- Values within one argument are alternatives. Different arguments must
  all match. Empty lists select no rows. A null argument acts as omitted.
  A bare source, class, status or offset does not authorize a broad scan.
  Select a key, inverse predicate, ASN, IP, text, one of `valid` or `invalid`
  alone for `rpkiStatus`, or a positive `recordLimit`.
- Omitted or null `recordLimit` defaults to eight. An explicit limit accepts
  1 through 128. The `recordOffset` extension accepts 0 through 2,048 and
  skips deduplicated visible matches. IRRd has no equivalent offset.
  Each operation pins a single database and validator view. Separate page
  requests can observe intervening changes. For long key walks, use the
  [cursor-based object endpoint](../operations/API_COMMANDS.md#browse-object-classes).
- Intersections allow 4,096 candidates, 131,072 work units and 2 MiB of
  materialized records per lookup. Name searches scan at most 16 MiB of
  indexed names and inspect up to 4 MiB of matching contact records.
  IPv6 allocation descendants use a bounded canonical key range. Large
  or sparse scans can exceed these budgets even with a small requested
  page. Narrow the source, key, class or predicate when this happens.
- The operation permits 512 root objects and 8 MiB of root identity/text
  accounting, including repeated `objectText` selections. Descendants
  share 64 lookups, 1,024 keys, 256 rows and 2 MiB of accounting. Each
  link field accepts at most 256 distinct keys.
- Root and nested objects share an additional 131,072 input-line ceiling
  and a combined 65,536 attribute items and 8 MiB of attribute strings.
  The service charges repeated aliases and comma-separated members before
  allocating their GraphQL strings. A resource error discards all aliases.
  The existing 16 KiB request, depth eight and complexity 24 limits also
  apply.

## Object write times

`updated` is the local UTC time when this registry wrote the object. The
[IRRd writer][writer] samples the clock per object. The candidate records
Unix microseconds in the same transaction as the object and its indexes.
The wire value looks like `2026-12-16 11:02:03.040500+00:00`. Exact
seconds omit the fractional part. All queries in an operation read the
same pinned revision, including nested contacts. Selecting a different
set of fields or an alias has no effect on a row's time.

The comparison checks each server's own clock. Each of the 19 fixture
timestamps must fall within that source's import window, use IRRd's UTC
format and match a repeated exact lookup. On each server a nested contact
must have the same timestamp as its primary-key lookup. Each
authenticated modification must advance the contact time within the
measured submission interval and leave the maintainer unchanged. The
comparison ignores differences in absolute time between the two databases.

### Upgrading an existing registry

- Keep a verified, offline pre-upgrade backup. The optional redb table
  `object_updated_us_v1` uses the physical source, class and primary key.
  Opening or verifying a legacy database never creates or populates it.
  Older rows return null until a real write. An RPSL `last-modified`
  attribute, a journal serial and a file modification time cannot recover
  the original local write instant.
- Snapshot replacements stamp every inserted row. Reconciliation retains
  times for unchanged objects. Authenticated writes, NRTMv3 and NRTMv4
  apply changes transactionally. A delete removes the timestamp. Failed
  batches leave prior times intact. Cursor-only changes and validation
  reloads leave row times alone. A derived public registry timestamps
  changes to its own public rows.
- No bulk migration is needed. For a fully timestamped snapshot-only
  mirror, import the trusted full snapshot in a fresh offline generation
  with `import snapshot` and verify it before promotion. Those values
  reflect the reimport. Preserve the original database. Do not reset
  authoritative history or signed mirror state to fill nulls. Use the
  [source recovery guide](../operations/SOURCE_RECOVERY.md) for feeds
  that need a matching cursor or trusted bootstrap.
- `database verify` rejects malformed or orphaned timestamps.
  [Repacking](../operations/STORAGE_MAINTENANCE.md) copies and verifies
  existing values, including partially populated tables. Older writers
  cannot maintain this table and older repackers reject unknown tables.
  To roll back, restore the original backup and account for any subsequent
  writes before resuming updates.

A Linux test imported 100,000 alternating `TEST` route and route6 objects
for AS64496 into an empty database. The 50,000 IPv4 /24s started at
`10.0.0.0/24` and the 50,000 IPv6 /48s at `2001:db8::/48`, each in
ascending network order. `database stats` reported 2,315 leaf and 74
branch pages of 4,096 bytes for timestamps, or 9.33 MiB including free
space in those pages. Key lengths and insertion order affect this cost.
Measure the staged database before promotion.

## Remaining differences

A validator that was never configured reports ordinary route status
`not_found`. A configured validator with no current publication reports
null for routes in report-only mode. See
[RPKI query behavior](RPKI_QUERY_STATUS.md) for stale filtered requests.
The paired fixture has no validator publication, so non-empty valid and
invalid sets, expiry and reload use separate Rust tests.

The client compares logical RPSL attributes after normalizing padding,
member comma spacing and `local-as` syntax. Public text removes credentials.
Recognized password entries in `auth` return only fixed dummy strings.
Authorized journal entries check ascending serials, operations, origins,
identities, logical text and UTC time order. The clocks, fractional seconds
and the upstream-generated `last-modified` line differ. A denied journal
returns `data: null` with an error on RIRRd. IRRd returns a null journal
field and an error. The backend has no SQL trace, so `sqlTrace: true`
returns an error. False and omitted values select ordinary execution.

`databaseStatus` without `sources` reports every configured source.
`objectClassFilter` returns the class filter a mirror committed with its
cursor, in sorted order, and null without one. `serialLastExport`,
`nrtm4ServerSessionId`, `nrtm4ServerVersion`,
`nrtm4ServerLastUpdateNotificationFileUpdate`,
`nrtm4ServerLastSnapshotVersion`, `rpslDataUpdated` and `lastUpdate` are
always null: the registry stores no per-source commit time, and exports
and NRTMv4 publication keep their state outside it. Use the
[status endpoint](../operations/MONITORING.md) to alert on mirror age. The
paired run compares `source`, `source_type`, `scopefilterEnabled`,
`routePreference` and `authoritative` only.

## Reproduce on Linux

Use Python 3.11 or newer, local Docker Engine with Compose 2.26 or newer
and a checkout with the Rust toolchain. Prepare the pinned images once.

```sh
export IRRD_ORACLE_VERSION=4.5.6
export IRRD_ORACLE_REVISION=9ed2efcd952c34b60cacd4b24c0df06f60774e32
docker compose -p graphql-build -f tools/oracle/compose.yaml pull redis postgres
docker compose -p graphql-build -f tools/oracle/compose.yaml build reference
cargo build --locked -j2
python3 tools/oracle/run_graphql_parity.py \
  --reference-image graphql-build-reference:latest \
  --binary target/debug/rust-irrd --report /tmp/graphql-456.json
cargo test --locked -j2 graphql -- --test-threads=2
cargo test --locked -j2 object_times -- --test-threads=2
```

The [runner](../../tools/oracle/run_graphql_parity.py) checks reference
version and revision labels, creates a fresh internal bridge and publishes
no Docker ports. It loads five synthetic sources into independent databases.
The authoritative source permits journal reads from the test bridge gateway
on the reference and from direct loopback on the candidate. The runner
makes two fixture-only authenticated contact changes on each disposable
service, compares HTTP results and removes its own project and volumes.
It requires no production credentials, live registry data or public peers.

[writer]: https://github.com/irrdnet/irrd/blob/9ed2efcd952c34b60cacd4b24c0df06f60774e32/irrd/storage/database_handler.py#L297-L315
[schema]: https://github.com/irrdnet/irrd/blob/9ed2efcd952c34b60cacd4b24c0df06f60774e32/irrd/server/graphql/schema_generator.py
[resolvers]: https://github.com/irrdnet/irrd/blob/9ed2efcd952c34b60cacd4b24c0df06f60774e32/irrd/server/graphql/schema_builder.py
[manual]: https://irrd.readthedocs.io/en/stable/users/queries/graphql/

## Existing client regression checks

The previous inverse, organisation and policy clients returned matching
results against the same isolated oracle. That included 15 inverse queries,
four policy/router objects, an organisation and 52 type checks. The
reference requests used the oracle's configured loopback Host header on
the internal Docker address.

The [release comparison](GRAPHQL_456_BENCH.json) used
[registry_graphql.py](../../tools/bench/registry_graphql.py) and
[set_paths.py](../../tools/bench/set_paths.py) on loopback. Both local
servers loaded the DIFFERENTIAL and QUERY-LOOKUP fixtures plus ten
synthetic LARGE aut-nums, AS64497 through AS64506. The comparison used
development releases from before these changes and after integration of
the resource filters. The report identifies the binaries by SHA-256. Each
workload ran 12 rounds per binary with 400 timed requests per round,
one client and three rounds per process. The two binaries alternated
which ran first. All 76,800 timed responses matched their workload's
baseline bytes. The table gives median round times in microseconds.

| Query | Before | Integrated |
| --- | ---: | ---: |
| Exact key | 277 | 282 |
| Eight keys | 315 | 327 |
| Variable | 277 | 281 |
| Origin | 273 | 265 |
| `!gAS64496` | 83 | 85 |
| `!6AS64496` | 77 | 82 |
| `!iAS-ROOT,1` | 74 | 74 |
| `!aAS-ROOT` | 71 | 76 |

Most medians increased slightly, while the GraphQL origin median decreased.
The shared VM and small fixtures limit timing conclusions. These checks
establish identical client outputs for those workloads.
