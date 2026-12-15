# Compare observed routes with RPKI

A standalone node can accept routes from an explicitly configured BGP
collector. The optional listener is passive and receive-only. It replies to
session setup and keepalives and can end a session. It never originates
UPDATEs, changes the host routing table or writes learned routes into the
registry. The independent [Rust BGP receiver](https://github.com/paradoxnetworks/rust-irrd/tree/4a473e98d2eb18e6b7591c396af3873e48b5296c/crates/irrd-bgp)
is pinned alongside the validator. No collector is configured by default.

## Local lab

Enable `http_listen` on loopback and add the following to the registry
configuration. Change the ASNs, router ID and endpoint to match your own
lab. Only connect a collector under your control.

~~~toml
[bgp]
listen = ["127.0.0.1:1179"]
local_as = 64498
router_id = "192.0.2.1"
hold_time = 90
max_prefixes = 10000
max_rib_mib = 32
blackhole_communities = ["64497:666"]

[[bgp.neighbors]]
name = "lab"
address = "127.0.0.1"
remote_as = 64497
~~~

Check the configuration before restarting. The collector must initiate the
session from the listed address and advertise the configured remote ASN.
This address check provides no cryptographic authentication. Bind to a
specific interface, restrict access at the host and use an isolated network
for remote collectors. There are at most 8 listeners and 32 neighbors.
Keep the HTTP listener and observation endpoints private.

Memory and prefix budgets apply to the learned table. Defaults are 384 MiB
estimated for the table and 1,500,000 prefixes per session. Leave separate
headroom for the daemon, sockets, registry and RPKI snapshots. Disconnecting
or restarting clears the affected routes. There is no persistent history.
The receiver excludes the standard blackhole community and any additional
configured values.

## Local checks

~~~sh
curl --fail http://127.0.0.1:8080/v1/bgp/status
curl --fail 'http://127.0.0.1:8080/v1/bgp/routes?asn=64496&limit=50'
curl --fail 'http://127.0.0.1:8080/v1/bgp/routes?prefix=192.0.2.0%2F24'
~~~

The second query selects an origin. The third selects one exact prefix.
Request 1 to 100 rows. Check `total` and `truncated` before using a result.
The local console also shows the session state and per-collector paths.
A route carries the AS sequence or set segments exactly as observed and
the origin validation status under a single current RPKI publication.
An unavailable snapshot or an ambiguous origin yields null status.

`listed_provider` asks one narrow question. Does the origin's current ASPA
list the adjacent ASN after origin prepends are removed? An AS set, missing
neighbor, missing authorization or unavailable publication gives null.
A negative result does not establish a leak or a bad path. The observed
neighbor can have a different relationship to the origin. Full ASPA path
verification requires additional path and direction information.

Monitor `rirrd_bgp_sessions`, `rirrd_bgp_established`, `rirrd_bgp_paths`
and `rirrd_bgp_estimated_bytes` via the [local metrics listener](MONITORING.md).
An idle session can mean that no peer has connected. A zero route count
cannot establish that the Internet has no route to a prefix.
