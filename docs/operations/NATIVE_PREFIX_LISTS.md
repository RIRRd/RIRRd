# Native HTTP prefix lists and AS paths

RIRRd can produce candidate router configuration from the same local snapshot
used for IRR queries. RIRRd renders these formats directly in Rust and checks
its output against bgpq4 1.12. The daemon never invokes a generator executable, contacts a router or
changes its configuration. Review generated policy and retain a last-known-good
copy before making changes to a network.

For a public preview, inspect [the UK node’s capabilities](https://irrd.tools/api/prefix-lists)
and try the [read-only router examples](PUBLIC_ROUTER_QUERIES.md).
The public generator excludes invalid origins even though public WHOIS
and GraphQL report them.

## Enable on your own listener

The feature is off by default. Enable it for a server process with
`rust-irrd --config irrd.toml server --prefix-lists`. Alternatively, add this
section to a configuration that already defines `http_listen`.

```toml
[prefix_lists]
enabled = true
allow_source_override = true
match_parent = true
# sources = ["RIPE", "ARIN"]
```

Omitting `sources` selects the HTTP-visible sources named RPKI, RIPE, ARIN,
APNIC, AFRINIC or LACNIC, in the order configured on the HTTP interface.
`sources = []` selects all HTTP-visible physical sources. A nonempty list fixes
the default order. Unknown, hidden and duplicate configured sources fail startup.
Without any defaults a request must select sources. Disabling overrides requires
at least one default. The CLI flag enables generation and preserves the configured
source and refinement settings.

## Requests

`GET /api/prefix-lists` returns `{"enabled":false}` when disabled. When enabled,
the response includes vendors, default and available physical sources, override
and refinement settings, limits and RPKI availability. Generated responses carry
`Cache-Control: no-store`. The advertised response cache lifetime is zero.
Each request pins its own IRR and validator view. Existing revision-aware set
membership caching remains available.

Use `GET /{vendor}/{mode}/{target}`. For example, on a local listener at
port 8080, try the following read-only queries after importing RIPE data.

```sh
curl -fsS 'http://127.0.0.1:8080/api/prefix-lists'
curl -fsS 'http://127.0.0.1:8080/json/v4/AS3333?sources=RIPE'
curl -fsS 'http://127.0.0.1:8080/bird/v6/AS-RIPENCC?name=IRR_IN6&aggregate=false'
curl -fsS 'http://127.0.0.1:8080/cisco/as-path-in/AS-RIPENCC?asn=3333'
```

| Parameter | Accepted values |
| --- | --- |
| vendor | `arista`, `eos` (entries only), `juniper`, `bird`, `routeros6`, `routeros7`, `ios-xr`, `ext-acl`, `cisco`, `json`, `junos-prefix-list`, `junos-route-filter-list`, `nokia`, `nokia-mdcli`, `srlinux`, `huawei`, `huawei-xpl`, `openbgpd`, `openbgpd-prefix-set` |
| mode | `v4`, `v6`, `as-path-in` or `as-path-out` |
| target | An AS number such as `AS3333` or AS-set such as `AS123:AS-CUST`. An underscore may stand for a colon. Maximum 50 ASCII characters. |
| name | Optional 1–64 ASCII letters, digits, underscores, hyphens or dots. Defaults to `NN`. |
| sources | Comma-separated HTTP-visible physical sources. Selection follows the requested order. |
| aggregate | Prefix lists only. Defaults to true except for plain Junos prefix lists. Set to false to disable aggregation. |
| asn | AS paths only. Peer ASN, with optional AS prefix. Required for sets and otherwise defaults to the target AS. |

Plain Junos prefix lists support neither aggregation nor parent refinement.
Extended ACL prefix lists support IPv4 only. AS paths are unavailable for
Arista, EOS, RouterOS and SR Linux. BIRD and JSON support inbound AS paths
only. Invalid combinations, conflicting options and malformed names return
HTTP 400. A disabled source override returns 403.

## Filtering and limits

Prefix generation follows recursive AS-set membership in the selected sources,
including the server's existing indirect membership rules. Direct private,
documentation and AS_TRANS targets follow bgpq4's special-AS behavior.
For each route, the generator applies the configured authoritative scope
exclusions with their per-source exceptions. It excludes lengths beyond /24
for IPv4 and /48 for IPv6. When RPKI is configured, invalid origins are excluded
and unknown origins remain eligible. Routes from `rpki_excluded_sources` are
not validated. If the pinned validator is absent or
expires during generation, the request fails with HTTP 503. Filtering happens
before deduplication so that an eligible registration for the same prefix
survives rejection of another source or origin.

The `X-RIRRd-RPKI` response header reports `invalid-excluded`, `disabled`, or
`not-applicable` for AS paths. AS paths describe set membership and the peer
relationship. They do not assert that any route is RPKI-valid. Parent refinement
can permit more-specific prefixes through /24 or /48 even when no such route
was registered. Set `match_parent = false` to disable that behavior. Review
router-side origin validation separately.

Generation admits up to four workers. It shares the daemon's heavy-query lease
for large results and applies the existing set expansion and query deadlines.
The generator limits requests to 8 million index probes and rows, 524,288
unique prefixes and 64 MiB of rendered output. Budget failures return 422,
capacity exhaustion returns 503 and deadline expiration returns 504. No partial
list is returned. An empty EOS entries-only result is an error. Forwarded
requests also share the public HTTP rate, concurrency and output budgets. Keep
the HTTP listener on loopback and expose only the documented GET paths through
a trusted proxy that overwrites the client address header.

## Verification

The cross-platform Rust suite covers configuration, hidden sources, forwarded
requests, deadlines, scope exceptions, RPKI changes and matrix input checks.
Run `cargo test --locked prefix_lists` to select those tests.

For independent byte comparisons, run the Linux test harness as an unprivileged
user in an isolated network namespace with loopback only, using bgpq4 1.12.
It imports a synthetic fixture into a temporary database, starts its own
candidate daemon and directs the comparison executable to its temporary WHOIS
port. The harness checks the 19 vendor URLs in four modes with an AS and a
nested set. Prefix-specific vendor flags are omitted from AS-path comparisons.
For EOS only the declaration lines are removed from the reference output.

```sh
python3 tools/bench/check_prefix_lists.py --candidate "$CANDIDATE" \
  --bgpq4 "$BGPQ4" --work "$BENCH" --report "$BENCH/prefix-lists.json"
```
