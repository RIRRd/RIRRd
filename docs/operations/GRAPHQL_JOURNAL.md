# Private GraphQL journal access

This optional field returns locally recorded changes for an existing,
visible authoritative object. Keep it disabled on any HTTP service reached
through a proxy, port forward or tunnel. Every process that can reach the
trusted loopback listener directly can use the configured permissions.

## Enable a local source

The default `graphql_journal_sources = []` grants no access. Merge the
following root settings into the daemon configuration for an existing
authoritative registry and restart the private daemon. Keep the remainder of
the registry's required configuration in place.

```toml
sources = ["EXAMPLE"]
authoritative_sources = ["EXAMPLE"]
http_sources = ["EXAMPLE"]
http_listen = "127.0.0.1:8080"
http_public_queries = false
graphql_journal_sources = ["EXAMPLE"]
```

List each physical source once, exactly as configured. The daemon rejects
unknown, mirrored, aliased, duplicate or HTTP-hidden sources and refuses
to enable this feature with public HTTP admission or without a loopback
listener. This ACL is independent of TCP `nrtm3_serve` permissions and HTTP
submission access. Removing the option and restarting revokes all access.

The server checks the connected peer and denies journal requests bearing
proxy indicators such as `Forwarded`, `Via`, `X-Forwarded-*`, `X-Real-IP`
or `X-RIRRD-Client`. A local intermediary that strips these headers can
look like a direct client. Never publish this listener.

## Query an object's history

Send a JSON POST with this query to `/graphql/` on the private listener.

```graphql
{
  rpslObjects(sources: ["EXAMPLE"], rpslPk: ["EXAMPLE-MNT"]) {
    rpslPk
    journal {
      source
      objectClass
      rpslPk
      serialNrtm
      operation
      origin
      timestamp
      objectText
    }
  }
}
```

All selected sources must be allowed, including the default set if
`sources` is omitted. Source aliases and explicit `rpkiStatus` filters are
denied for journal queries. This prevents a diagnostic visibility override
from expanding access. GraphQL field aliases and fragments retain the same
checks and share the request budget.

The field follows [IRRd's journal query](https://irrd.readthedocs.io/en/stable/users/queries/graphql/#journal-queries)
and [4.5.6 schema](https://github.com/irrdnet/irrd/blob/9ed2efcd952c34b60cacd4b24c0df06f60774e32/irrd/server/graphql/schema_generator.py#L84-L93).
The list is ordered by ascending local serial. Operations are `add_or_update`
or `delete`. The origin is `auth_change`, or `suspension` for a
[suspended or reactivated](AUTHORITY.md) object as in
[IRRd's enum](https://github.com/irrdnet/irrd/blob/9ed2efcd952c34b60cacd4b24c0df06f60774e32/irrd/storage/models.py#L24-L42).
Operator override writes report `auth_change`. Timestamps are UTC strings
with one-second precision. The local ACL is narrower than
[IRRd's source ACL](https://github.com/irrdnet/irrd/blob/9ed2efcd952c34b60cacd4b24c0df06f60774e32/irrd/server/graphql/resolvers.py#L181-L199).
There is no journal-specific limit argument.

## Retention and limits

Only entries matching the current object's physical source, class and
canonical key are returned. A deleted or RPKI-suppressed parent has no
result row. A current object with no retained changes has an empty list.
The registry retains at most 4,096 local operations per source. A snapshot
replacement or purge clears that source's retained journal.

The existing mirror journal lacks the required timestamp, so mirrored
sources cannot supply this field. For local changes the journal and audit
rows commit together. The reader pairs their newest entries backwards,
checking serials, audit order, identities and actions. Audit sequence and
publication serial can differ after a rebase. Each request uses the same
pinned database and validator view as its parent objects. Historical text
is redacted again and checked against the stored identity before release.
This feature creates no database tables or persistent indexes.

Each operation can scan 4,096 journal rows and 16 MiB of journal and audit
data, materialize 128 entries and 512 KiB including identity and accounting
overhead, and return up to 2 MiB of serialized JSON across the entire operation.
Repeated journal selections and repeated text or key fields consume the
same allowances. Scans include unrelated rows from the selected source.
Ordinary GraphQL request, concurrency, timeout and complexity limits apply.

A denied journal request returns a GraphQL error with code
`RIRRD_JOURNAL_DENIED`. Budget errors use `RIRRD_RESOURCE_LIMIT`. Check
`errors` even on HTTP 200. Inconsistent metadata, serials outside GraphQL's
signed 32-bit range and over-budget queries fail without a partial history.
Narrow the requested sources and object keys if a budget is reached.
