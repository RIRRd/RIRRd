# Optional origin validation and RTR

RPKI support is optional in 0.1.10. Without configuration the server does
no validation, opens no RTR socket and exposes no RPKI HTTP routes.
Beta.5 predates this interface.

## Check the public UK node

Use these read-only HTTPS endpoints to inspect the current publication
and validate one prefix and origin. The [API guide](API_COMMANDS.md)
also covers querying ROAs and ASPA providers.

```sh
curl -fsS 'https://irrd.tools/v1/rpki/status'
curl -fsS 'https://irrd.tools/v1/rpki/validate?prefix=1.0.0.0%2F24&asn=13335'
```

Leave out the origin or the prefix to see what this node holds:

```sh
curl -fsS 'https://irrd.tools/v1/rpki/validate?prefix=1.0.0.0%2F24'
curl -fsS 'https://irrd.tools/v1/rpki/validate?asn=13335&status=invalid'
```

A prefix or an address alone returns the ROAs which cover it, the registered
routes which cover it with their status, and more specific routes. A network
alone returns its registered routes in pages of 100, with totals for each
status. See the [API guide](API_COMMANDS.md#check-rpki-coverage-and-an-origin).
The [RPKI validator](https://irrd.tools/dashboard/#validation) page of the
console shows the same answers, and its address can be shared.

Inspect `available` and `degraded` together. A usable publication can
have incomplete coverage. Check `generated`, `valid_until`,
`unsynced_repositories` and `repository_health` for timing and publisher
failures. Interpret `not_found` within that view. Check
[registry freshness](https://irrd.tools/dashboard/#sources) separately.

Public WHOIS and GraphQL report origin status and keep invalid routes
visible. [Native prefix lists](NATIVE_PREFIX_LISTS.md) exclude invalid
origins, allow unknown origins and fail with HTTP 503 when the validator
view is unavailable or expires during generation. The public profile
provides no RTR listener or authoritative submissions.

## Configure your own server

A separate process validates repositories or downloads a trusted JSON export.
The IRR server reads that local publication. Mirror transactions, persisted
objects and advertised serials remain independent. Authoritative updates use
RPKI only on sources explicitly selected for admission checks.
Query status is report-only by default. To hide invalid registrations from
public query results, set `rpki_rov_filter = true` before any TOML section or
use `server --rpki-rov-filter`. Supply `[rpki]` or `--rpki-config` in either
case. Ensure a current publication is available first. Filtered route queries
fail when the validator is unavailable. Review the
[WHOIS and GraphQL diagnostic overrides](../compatibility/RPKI_QUERY_STATUS.md)
before enabling this option. List sources to exempt from all validation in
`rpki_excluded_sources`. Suppression is a result-selection policy, so
authorised diagnostics can still see invalid records.

## Choose an input

For native validation on Linux, provision the trusted RIR
TALs and matching constraints under a root-managed directory. Verify the trust
material and terms with the issuers. Use a dedicated empty cache. **The validator
prunes files in this cache.** Never point it at your IRR store or a shared folder.
Keep the writable publication directory private to the refresh account and grant
the reader access to the export. New exports are private files by default.

Add to the registry configuration, after all top-level keys,

```toml
[rpki]
export = "/var/lib/rirrd-rpki/export.json"
tal_dir = "/etc/rirrd-rpki/tals"
cache_dir = "/var/lib/rirrd-rpki/cache"
max_age_seconds = 10800
reload_seconds = 30
validator_parallel = 4
validator_timeout_seconds = 1800
# max_unsynced_repositories = 0
# expiry_coalesce_seconds = 10
# slurm = "/etc/rirrd-rpki/slurm.json"
# rtr_listen = "127.0.0.1:19323"
```

Alternatively put the same keys **without** the `[rpki]` header in an independent
file and pass `--rpki-config /etc/rirrd-rpki/rpki.toml` to the server and validation
commands. This preserves the configuration and digest of a managed IRR generation.
Use one configuration method at a time.

For an operator-supplied JSON file, omit `tal_dir` and `cache_dir`. Publish it
by atomic replacement on the same filesystem. For HTTPS downloads, set `roa_url`
instead of the two directories and run `rpki refresh`. Use the final HTTPS URL.
Proxy discovery, redirects and user information are disabled. Remote JSON must
come from a validator you trust. RIRRd verifies the HTTPS server certificate.
It relies on the JSON publisher to validate the underlying RPKI objects.

## Operate and monitor

```sh
rust-irrd --config /etc/rust-irrd/irrd.toml config check
rust-irrd --config /etc/rust-irrd/irrd.toml rpki refresh
rust-irrd --config /etc/rust-irrd/irrd.toml rpki status
rust-irrd --config /etc/rust-irrd/irrd.toml rpki validate 1.0.0.0/24 13335
rust-irrd --config /etc/rust-irrd/irrd.toml server
```

Run the refresh command under a timer, for example every 30 minutes, with separate
CPU, memory and wall-time limits. It never opens the IRR database. The server
monitors the local export and optional SLURM v1 file. File-only deployments use
their own publisher instead of the refresh command. Reload intervals are 1 to
3,600 seconds and the maximum age is 60 to 86,400 seconds. Default values are
60 and 86,400 seconds respectively. Set `expiry_coalesce_seconds` between 0 and
300 (default 10) to group nearby record expiries. Refresh is serialized per
export and cache.

Native refresh on Linux locks the cache directory itself. Use a local
filesystem that supports exclusive directory locks. Stop older validators
before upgrading. Version 0.1.10 can reuse a native cache from 0.1.0 or later.
For a first installation or migration from a beta, choose an empty dedicated
cache directory. The worker creates its repository subtree on first use.
Keep the previous cache and current export for rollback. Never create a
marker manually. Run a separate test refresh and check every
trust anchor and the publisher failures before switching the reader.

Install ca-certificates and /usr/bin/rsync on Linux. Each TAL can have a
matching .constraints file. The worker checks the entire ROA prefix against
the IP ranges and the ASPA customer against the ASN ranges. SLURM applies
after expiration filtering. The parent process owns the export and stops
stalled validation workers at the configured deadline. A failed pass leaves
the previous publication available until expiry.

Nonstandard ports and literal repository addresses are disabled by default.
If a publisher requires them, set `allow_nonstandard_authorities = true` only
in a dedicated validator service with enforced outbound restrictions, including
protection for loopback, private, link-local, metadata and local service addresses.
The option applies to discovery across all trust anchors. TLS and signed resource
validation remain mandatory.

- Native RRDP/rsync validation requires every configured trust anchor to produce
  VRPs. An unsynced repository can still leave incomplete coverage. Inspect
  `unsynced_repositories` and `degraded`. Null means the information is absent.
  Use `max_unsynced_repositories` for a hard ceiling on native runs. Zero
  requires complete synchronization. A strict deployment must start with a
  publication containing native health evidence.
- JSON exports require `metadata.generated` (Unix seconds) or UTC
  `metadata.buildtime`, and a nonempty usable `roas` array with `prefix`,
  `asn`, `ta` and `maxLength`. Expired payloads are removed. Future timestamps
  beyond five minutes are rejected. Input limits are 384 MiB for the export
  and 1 MiB for local SLURM.
- While there is a current snapshot, refresh rejects older data, a loss of
  more than 20% of total VRPs or more than half of a named trust anchor's
  VRPs. A change to the SLURM file alone never counts as a loss, because both
  the refresh and the running server compare under the new filters.
  Investigate the publisher before intentionally replacing a trust set. To
  publish one such loss, for example after removing a TAL, run
  `rpki refresh --accept-coverage-loss`. It records the replaced publication
  in `export.json.accepted-loss` beside the export, where the running server
  needs read access, and has no effect on later losses. Age, rollback and
  repository limits still apply.
  Check error logs and the export timestamp after a
  failed refresh. An unchanged successful timestamp can conceal repeated failures.
- When several ROAs authorize one payload, the native validator keeps the
  longest lifetime under a trust anchor allowed to sign it. ASPA providers
  keep the lifetime of their own objects.
- The server decodes a rejected file again when the file or the served view
  changes, and otherwise every five minutes. If only the clock was the reason,
  such as a record expiring during the load, it retries on the next reload
  interval on which the file can be valid. `rirrd_rpki_reload_failures_total`
  counts failed attempts. `rirrd_rpki_reload_rejected` is present with a
  `reason` of `coverage_loss`, `invalid` or `unreadable` until a reload succeeds.
- The server retains the last usable snapshot on reload failure. `valid_until`
  is the next expiry boundary. The separate `max_age_until` Unix timestamp
  is the latest time the current publication can be used. Monitor
  `rirrd_rpki_next_expiry_timestamp_seconds` and
  `rirrd_rpki_max_age_timestamp_seconds` for those two deadlines. The
  `rirrd_rpki_synced_repositories` and `rirrd_rpki_total_repositories`
  gauges are absent if the export lacks repository health data.
  Shortly before an individual record expires
  the daemon prepares a second view containing the surviving records. It also
  leaves out records due within the next `expiry_coalesce_seconds`, so a burst
  of expiries needs one rebuild and one RTR serial. Those records disappear up
  to that much early, which can change a route's status. Zero removes each one
  at its exact deadline. Both views share the parts of the index without an
  expired record. Readers switch at the deadline, even if the export
  on disk is damaged. A replacement publication cancels the old prepared view.
  Preparation never extends the export age limit. If preparation cannot finish
  in time (for example after a clock jump), validation can be unavailable
  during recomputation. Expired records are never used as a fallback.
  Without a fresh snapshot it closes synchronized RTR sessions, answers new
  RTR queries with No Data Available, omits generated WHOIS states and returns
  unavailable validation. IRR queries continue. Avoid
  interpreting stale, unavailable or partial coverage as a routing decision.

## Diagnose repository failures

Native refreshes record the final outcome for each repository, including trust
anchors. A failed RRDP transfer followed by successful rsync counts as synced.
Synced describes transport only. Objects from a synced
repository can still fail validation, for example with a stale manifest.
`rejected_points` counts such publication points and `outside_constraints`
counts payloads outside a trust anchor's constraints. Both appear in the
status output and as `rirrd_rpki_rejected_points` and
`rirrd_rpki_outside_constraints`. Some rejected points are normal, so alert
on an increase. A refresh also logs a warning when the count rises.

The refresh command also reports failed transport attempts in
`transport_failures`. Those counters include recovered transfers and can
differ from the final unsynced count.

Check `rpki status`, `/v1/rpki/status` or the expandable list in **Registry
explorer**. For a current native snapshot, `repository_health` contains
`total`, `synced`, up to 32 `failures` and the number `omitted`. Each failure
includes the repository hostname when available, the final method and a
best-effort category. The repository name can differ from the RRDP server.
The list omits full URLs, IP addresses and raw transport errors. The dashboard
shows the list only for incomplete runs. Older exports can lack these details.

Refresh publishes `rirrd_repository_health` and
`rirrd_unsynced_repositories` atomically with the payloads. A rejected refresh
leaves the published status unchanged. Inspect the validator journal for the
latest attempted synchronization and its warning summary.

- For `dns`, check the validator's resolver and the publisher's DNS records.
- For `network_unreachable`, `connection_refused` or `timeout`, check IPv4 and
  IPv6 routes, egress restrictions and publisher availability from the
  validator account. Publication points can resolve to private addresses.
  Restrict the validator's network access to public destinations and explicitly
  allow any required local resolver. Test DNS after applying these restrictions.
- For `tls`, check the publisher certificate, hostname and local clock.
  Keep TLS verification enabled.
- For `not_fetched`, check the run deadline and repository transport logs.
  For `other`, inspect the validator journal for the specific transfer error.

A failed sync can leave only previously cached material for validation. A cold
cache may have none. Keep expiry and validation checks enabled and investigate
recurring failures before relying on coverage.

### Isolate resolver changes to the validator

A final rsync DNS failure can follow a failed HTTPS lookup. Check the
validator journal for both publisher names. Compare their A and AAAA
answers from the validator network using two approved DNSSEC-validating
resolvers. Use the names in the published repository URIs. Keep private
destinations blocked, even when public DNS returns a private address.

For each approved resolver, set `RESOLVER` to its IP address and `PUBLISHER`
to the repository hostname. These requests query DNS only.

```sh
dig @"$RESOLVER" +dnssec +noall +comments +answer . SOA
dig @"$RESOLVER" +dnssec +noall +comments +answer dnssec-failed.org. A
dig @"$RESOLVER" +dnssec +noall +comments +answer "$PUBLISHER" A
dig @"$RESOLVER" +dnssec +noall +comments +answer "$PUBLISHER" AAAA
```

Look for an authenticated answer (`ad`) for the signed root and `SERVFAIL`
for the [deliberately invalid test zone](https://developers.google.com/speed/public-dns/docs/troubleshooting/domains).
Review any extended DNS errors. Failure across independent resolvers can
indicate an unreachable delegation or broken DNSSEC chain. Keep validation
enabled and report the failure to the publisher. A DNS change cannot repair
a refused connection, an unreachable route or a failed TLS handshake.

On Linux with systemd and glibc using `hosts: files dns`, a separate
one-shot refresh service can have its own [resolver file](https://man7.org/linux/man-pages/man5/resolv.conf.5.html).
Check the host's name-service configuration first. A local resolver daemon
or NSS module may handle lookups independently of this file. Use resolvers
available under the service's existing egress policy. Public resolvers can
observe the queried hostnames.

For example, if both public resolvers are approved locally, create a
root-owned file at `/etc/rirrd-rpki/resolv.conf` readable by the validator
and writable only by root.

```text
nameserver 9.9.9.9
nameserver 8.8.8.8
options timeout:3 attempts:2
```

Add this [read-only bind mount](https://man7.org/linux/man-pages/man5/systemd.exec.5.html)
in a drop-in for the dedicated refresh service. Leave the host resolver file,
registry service, outbound address restrictions, TLS checks and trust
anchors unchanged.

```ini
[Service]
BindReadOnlyPaths=/etc/rirrd-rpki/resolv.conf:/etc/resolv.conf
```

Before rollout, test a separate refresh with the same service account,
resource limits and network policy. Use an empty private cache and a separate
export path. Verify the affected repository is synchronized, all trust anchors
still contribute records and the expected authorizations pass `rpki validate`.
Check `repository_health` for remaining or new failures. A successful
notification download alone does not establish valid coverage.

After installing the drop-in, use `systemctl daemon-reload` and check the
next scheduled run. The registry consumes the new export on its normal
reload interval. To revert, remove only this drop-in, reload systemd and
verify the next run. Keep the service-specific resolver file until no
running refresh depends on it.

## Query

Use **Registry explorer** on the dashboard. Enter a prefix and origin for
covering authorizations, or leave the prefix blank to page through authorized prefixes and see the ASPA providers.

```sh
curl --fail http://127.0.0.1:8080/v1/rpki/status
curl --fail 'http://127.0.0.1:8080/v1/rpki/validate?prefix=1.0.0.0%2F24&asn=13335'
curl --fail 'http://127.0.0.1:8080/v1/rpki/roas?asn=13335'
curl --fail 'http://127.0.0.1:8080/v1/rpki/aspa?asn=13335'
```

The ROA browser returns up to 100 rows per page. Send the same ASN with the
returned `revision` and `offset` set to the prior `next_offset`. Stop on a null
next offset. HTTP 409 means the snapshot changed, so restart at page one.

Substitute your HTTP listener. Status includes totals and trust-anchor counts.
Validation returns `valid`, `invalid` or `not_found`, the reason, and up to
100 covering records. Invalid origin and excessive prefix length are distinct.
ASN zero cannot authorize an announcement. A missing ASPA returns null providers.
A sole provider of zero means the customer declares no providers. This is a
customer lookup, not AS-path verification. A configured but unavailable
publication yields `available: false` and HTTP 503 for validation and ASPA.

RTR is optional. Bind only on an explicit trusted address, restrict access and
keep the unencrypted transport off the public Internet. The server supplies
IPv4 and IPv6 VRPs in protocol versions 0, 1 and 2, and ASPAs in version 2.
Router keys and BGP session management are outside this interface.

A record that expires during a transfer is withdrawn in the next serial. The
transfer itself can finish until the publication reaches `max_age_until`, with
60 seconds plus one second for each 64 KiB of data. Four transfers run at
once. Other routers wait for up to 60 seconds and then receive No Data
Available on the open connection. In versions 1 and 2 the End of Data timers shrink with the
remaining publication age. The protocol minimum for Expire is 600 seconds, so a
router can keep payloads for up to ten minutes past the age limit. Closing the
session only prompts it to try another cache. Version 0 has no timers and uses
the router's own settings.

When packaging or updating the validator, export parser or RTR server, review
the pinned revisions in [Cargo.lock](../../Cargo.lock) and the
[third-party notices](../../THIRD_PARTY_NOTICES.md).

### Optional retry on a regression

For native validation only, set `retry_on_sync_regression = true` to allow
one extra validation pass if the unsynchronised count rises or a new host
fails. A host that recovers can otherwise hide a different outage. When both
lists contain every failed hostname, the collector compares failure counts
per host, including multiple repositories on one host. A change of error
category or transport alone does not trigger a retry. Truncated lists and
anonymous failures fall back to the total count. The setting defaults to
false. A missing or expired publication cannot trigger this retry.
The retry uses the lesser of 300 seconds and the remaining validation time
budget. It needs at least 90 seconds and a reserve of at least 120 seconds
on the prior publication. For slower readers the reserve grows to cover
a full reload interval plus five seconds. If individual records expire during that window,
RIRRd checks the remaining authorizations at the end of the reserve.
A retry requires at least 80% of current VRPs overall, at least half from
each existing trust anchor and a publication still within its maximum age.
Time spent projecting expiry comes out of the retry budget. The projection
is never served or merged into a new validation result.

This is a full network pass and increases upstream traffic. Use it only on
a schedule with adequate headroom. The second result must have all configured
trust anchors, no worker panic, no major per-anchor drop, at least as many
repositories and fewer unsynced outcomes. With complete lists the retry
must also avoid increasing the failure count on any host. The publisher still applies normal
age, count, rollback, SLURM and strict coverage checks to one complete
snapshot. If the retry fails those checks, the publisher reports
`retry = "rejected"` and checks the complete first pass against the same
rules. If both fail, the previous file stays in place. The CLI reports `first_pass_unsynced`, `retry`, the selected
publication and total elapsed time.

The refresh command also reports `transport_diagnostics`. Check
`recovered_via_rsync` for successful fallback and `failures` for the
separate RRDP and rsync outcomes on unresolved repositories. The CLI
limits this list to 32 entries and counts additional failures in `omitted`.
Only the final outcome is included in the public repository health data.
A cached validation result does not establish that a publisher is reachable.
An HTTP success code alone cannot establish RRDP success if the payload
fails to load. A failed snapshot with no usable copy permits rsync on this
pass and on immediate retries. The external refresh schedule stays unchanged.

## Optional authoritative route checks

For a source you operate, set both lists before any TOML sections.

```toml
authoritative_sources = ["EXAMPLE"]
authoritative_rpki_sources = ["EXAMPLE"]
```

Configure a validator publication with `[rpki]` or `--rpki-config`. The
second list defaults to empty and must be a subset of the first. This
policy applies to authenticated CLI and HTTP submissions. It does not
enable writers, change credentials or apply to restoration or mirroring.

On a selected source each new or modified route or route6 must be valid or
have no covering ROA. Invalid origin, excessive length or an unavailable or
expired publication rejects the entire submission before commit. If the view
changes during staging, every submitted route is checked again under the new
one. HTTP rejection stays generic. The
daemon uses its current in-memory view and rechecks before handing the
transaction to storage. The CLI reads the local export once per submission.
A degraded but fresh publication remains usable within the configured
`max_unsynced_repositories` threshold. Set that threshold to zero when
complete repository coverage is required.

Authorized withdrawals and updates without route upserts remain possible
during a validation outage. Later ROA changes do not delete existing routes,
alter journal history or send notifications. Validate a copy of the database
and provision a working refresh timer before enabling this on a writer.

## Dependency maintenance

Routinator 0.16.2 and the repository component of rpki 0.20.1 require
[chrono 0.4.46](https://rustsec.org/advisories/RUSTSEC-2026-0543.html).
Routinator also requires
[rustls-pemfile 2.2.0](https://rustsec.org/advisories/RUSTSEC-2025-0134.html).
Both advisories concern maintenance. Neither lists a patched version.
Their use is mandatory in the Linux validator dependency graph even with
default features off. The daemon's own HTTP and time handling use separate
dependencies.

Run `cargo tree --locked -i chrono` and `cargo tree --locked -i rustls-pemfile`
on Linux when updating the validator. CI runs the unfiltered Cargo audit,
archives its JSON, and reports these exact package versions. Additional
findings require review. When upstream removes a dependency, retire its
record in `tools/testing/advisories.py` and recheck cold and warm validation,
expiry handling and RTR publication before deployment.
