# Publishing a filtered view

A mirror owns its upstream cursor. The same serial cannot represent two
different records on different servers. Use query-time filtering when
clients only query a registry. To distribute the resulting data to another
registry with its own change history, materialize a separate public view.

## Query rules

Place these optional tables in the input configuration. Without them the
query server retains its existing scope and preference behavior.

~~~toml
sources = ["LOCAL", "MIRROR", "ARCHIVE"]

[query_scope]
prefixes = ["203.0.113.128/25", "2001:db8::/48"]
asns = ["64499-64501"]
exempt_sources = ["ARCHIVE"]

[route_object_preference]
LOCAL = 100
MIRROR = 20
~~~

The scope filter suppresses any overlapping route or route6, including
a covering route. It also checks route origins and aut-num keys against
the inclusive ASN ranges. An exempt source bypasses only scope filtering.
Authoritative admission uses its own separate configuration.

A higher ranked source suppresses lower-ranked overlapping routes
regardless of origin. Equal ranks and missing ranks never suppress each
other. The overlap search uses all ranked sources in the pinned transaction
even if the client selected one source. A row can have several independent
reasons for suppression. The [GraphQL comparison](../compatibility/GRAPHQL_456.md)
covers individual overrides and paging. On a persistent local WHOIS session
use !fno-scope-filter, !fno-route-preference-filter or !fno-rpki-filter to
inspect an individual policy. Keep raw mirrors private when suppressed
records must never appear through an override, an export or a raw journal.

## Generating a distribution database

Work with a closed input or a private copy made from a consistent snapshot.
Stop the service opening the output before refreshing it. Create a
restricted directory and leave space for the database and its transaction.

~~~sh
umask 077
mkdir -p private
rust-irrd --config input.toml database project --file private/public.redb --include-rpki
rust-irrd --config public.toml database verify
rust-irrd --config public.toml export snapshot --source LOCAL --public --file private/local.rpsl
~~~

Use the same sources in public.toml, append RPKI if requested and set
database to the output file. Keep that configuration read-only with no
upstream downloads or authorizations. The input needs a current validated
export for --include-rpki or rpki_rov_filter. Reserve RPKI for generation.
The output holds publicly rendered RPSL, derived indexes and its own local
serials. Keep both database files private. Publish only redacted exports
and signed public files. Manage [NRTMv4 publication](NRTMV4_PUBLISHER.md)
against this distribution database.

Repeat the exact command after changing the input. Changing the input
database path, source order or synthetic source option requires a new
output and a new distribution session. The marker binds the projection
to the original catalog and path digest. Existing ordinary registries
and mismatched projections are refused. A refresh commits every source
and all its journal events together, or keeps the last committed view.
Monitor the refresh exit code and stop serving expired synthetic data if
the validated inputs cannot be renewed. The offline copy is static between
refreshes.

Every visibility loss records a DEL containing the prior public object.
Reappearance or changed public text records an ADD. A repeated generation
leaves the serial unchanged. The retained suffix holds at most 4,096 events
per source. A client that has fallen behind the suffix needs a new snapshot.
Redaction occurs before comparison. A private credential change that leaves
the public text unchanged generates no journal event. Keep raw cursor and
distribution serial distinct during rollback. Restore the last matching
output and publisher state together, or start a new session.

## Route objects derived from validation

The ROA-by-origin API at /v1/rpki/roas?asn=64496 returns each authorized
payload with its RPSL text and IRRd-style prefixASnumber/MLlength key,
trust anchor and expiration. Follow next_offset with the original revision.
A conflict means that the publication changed and pagination must restart.

The distribution database uses the ordinary IRR primary key of prefix
and origin. Multiple VRPs with that key share one route object with the
largest authorized max-length. Remarks retain every individual /ML key
and trust anchor. An authorization below that maximum is already included
in the union for the same origin. Use the original ROA rows for individual
payloads, including expiry. This difference matters for consumers expecting
one WHOIS row per distinct maximum length. GraphQL rpkiMaxLength on the
synthetic source reports the effective maximum.

## Reproducing the comparison

Run the Rust storage projection and preference tests. With the pinned
[IRRd images](../../tools/oracle/README.md), run the following for each
reference image.

~~~sh
cargo test --locked storage::projection
cargo test --locked storage::policy
python3 tools/oracle/check_projection.py --binary target/release/rust-irrd --image rirrd-456-check-reference:latest
~~~

The harness compares eight IPv4, IPv6 and exemption cases against IRRd's
actual validators and constructs an official pseudo-object. Additional
tests cover withdrawal, reappearance, redaction, multi-length VRPs,
changed origins, failed refreshes and retaining serials across repacks.
