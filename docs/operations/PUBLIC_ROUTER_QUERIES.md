# Use the public node with BIRD or FRR

The UK community node is available at **irrd.tools:43** over IPv4. It serves both IPv4 and IPv6 routing data.
These examples query the public service. You do not need to run a local daemon
or use a local loopback address to query it.

## Find IPv4 and IPv6 prefixes

```sh
# IPv4 originated by an ASN
whois -h irrd.tools '!gAS3333'
# IPv6 originated by an ASN
whois -h irrd.tools '!6AS3333'
# Every ASN in an AS-set, including nested membership
whois -h irrd.tools '!iAS-RIPENCC,1'
# IPv4 prefixes from the AS-set
whois -h irrd.tools '!a4AS-RIPENCC'
# IPv6 prefixes from the AS-set
whois -h irrd.tools '!a6AS-RIPENCC'
```

Use the [interactive query tool](https://irrd.tools/dashboard/#query) to choose an example, change
its source and copy an equivalent HTTP command. Prefix expansion has service
limits. A timeout, error or rate limit must not be treated as an empty route list.

## Preview native prefix lists and AS paths

Check the node’s capabilities, then request a filter directly over HTTPS.
The following examples limit the lookup to RIPE.

```sh
curl -fsS 'https://irrd.tools/api/prefix-lists'
curl -fsS 'https://irrd.tools/json/v4/AS3333?sources=RIPE&aggregate=false'
curl -fsS 'https://irrd.tools/bird/v6/AS-RIPENCC?name=IRR_IN6&sources=RIPE&aggregate=false'
curl -fsS 'https://irrd.tools/cisco/as-path-in/AS-RIPENCC?asn=3333&sources=RIPE'
```

The [native generator](NATIVE_PREFIX_LISTS.md) excludes invalid origins
before deduplication. Unknown origins remain eligible. The
`X-RIRRd-RPKI` header reports `invalid-excluded` on public prefix lists.
AS paths describe set membership and report `not-applicable`.

Check `match_parent` in the capabilities response. Parent refinement can
permit more-specific routes through /24 for IPv4 and /48 for IPv6 even
with `aggregate=false`. Review those ranges before using the output.

## Generate candidate BIRD prefix sets

Install `bgpq4` on your router-management host, then choose your actual peer ASN
or AS-set. The examples use RIPE NCC data for an observable public test.

```sh
bgpq4 -4 -b -h irrd.tools:43 -S RIPE -l IRR_IN4 AS-RIPENCC
bgpq4 -6 -b -h irrd.tools:43 -S RIPE -l IRR_IN6 AS-RIPENCC
```

Reference the generated definitions in your BIRD policy. Compare them with the
previous set and validate the complete candidate configuration with `bird -p -c`
before applying a reviewed configuration. Keep the last known good policy if a
query or validation step fails.

## Generate candidate FRR prefix lists

```sh
bgpq4 -4 -h irrd.tools:43 -S RIPE -l IRR_IN4 AS-RIPENCC
bgpq4 -6 -h irrd.tools:43 -S RIPE -l IRR_IN6 AS-RIPENCC
```

Attach the generated IPv4/IPv6 lists to your chosen inbound route-map. Use a
versioned candidate name, inspect additions and removals and validate against
your installed FRR version before changing an active policy. These commands
produce text; they do not modify the router.

## Keep router policy under your control

Local `bgpq4` uses WHOIS. Public WHOIS and GraphQL keep invalid routes
visible under the node’s report-only RPKI policy. Expect possible differences
from native HTTP prefix lists. Use independent origin validation on your
routers. Private deployments can configure [RPKI and RTR](RPKI.md).

Check [source health](https://irrd.tools/dashboard/#sources) and
[validator coverage](https://irrd.tools/v1/rpki/status) separately.
The UK registry follows 14 NRTMv3 journals and checks seven snapshots,
including the retired NESTEGG archive pinned at serial 49. Degraded RPKI
coverage can leave gaps in the data even when validation is available.
Native prefix requests fail with HTTP 503 when the validator view is unavailable.
Retain the last known good policy on errors or unexpected differences.

The registry is read-only and experimental. Full query and policy parity
remain incomplete. You can run your own instance without a community account.
