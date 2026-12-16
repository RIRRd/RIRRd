# Private authority qualification, 16 December 2026

The Linux dev host ran an isolated TEST authority from 838b345 with
SHA-256 a821fc0714ca07e03603f04f6895d815cffbb5578d344d2b44d05126516f57ed.
The public 21-source development and production registries remained
read-only on their existing binaries. This evidence applies to the named
candidate. Subsequent build and test harness corrections are subject to CI.

## Checks on the dev host

| Check | Result |
| --- | --- |
| Rust and command line | 419 passed. Two ignored crash helpers ran through parent tests. Nine additional offline large-set expansions passed on a separate inactive copy. |
| Protocols and tooling | 67 protocol, 6 HTTP load, 38 report exporter and 22 console browser cases passed. Formatting and strict all-target Clippy passed on Linux. |
| Site and service integration | 253 operations and 36 website tests passed. Both public mirrors answered all 21 source probes. The probes do not measure the age or completeness of each upstream dataset. |
| Official IRRd 4.5.4 and 4.5.6 | Each passed 85 HTTP authorization cases, 157 allocation/IRT schema cases, 256 allocation/IRT HTTP and query groups, 48 TCP WHOIS and 48 HTTP WHOIS comparisons. |
| GraphQL | IRRd 4.5.6 matched [426 field results](GRAPHQL_456.md) including all 19 object-class write times. Both authenticated edits and imported timestamps were measured against clock windows. |
| Accounts | Chromium and an external P-256 signer exercised invitation, verification, login, recovery, delegation, signed RPSL create, API write, restart, revocation and removal of inherited access. Both official validators exercised issued token UUIDs. |
| Permission review | Both releases used their own SQL models with four users and eight synthetic permissions. Six were held, two marked for review, three tokens marked for retirement. No secrets and no effective grants were transferred. |
| Mail | Both official handlers and Rust agreed on creation, rejected modification, quoted-printable and Base64 modifications, deletion and maintainer recipients. Isolated GnuPG checks covered signed MIME, tampering and replay. |
| SMTP | A network-isolated Exim 4.98.2 instance delivered a quoted-printable update through Maildir, then accepted the maintainer notice. The duplicate left one serial and one notification. No external destination participated. |
| Suspension | The real IRRd 4.5.6 SQL implementation and Rust published the same active keys through two suspensions and two reactivations. Counts were 2, 2, 3 and 1. Rust also rejected stale route policy and prevented independent owner reactivation. |
| Operations | Both signed NRTMv4 directions, BIRD ROV and RTR, 152 bgpq4 checks and all four lockfile audits passed. No vulnerability or warning appeared in the lockfile audits. |

## Installed private service

The [TEST service](../operations/AUTHORITY.md) ran as a dedicated
unprivileged account with three loopback listeners. A real login and mailbox
proof preceded a signed create. Mail modified the same person record.
Both notifications reached a local SMTP capture. A separate suspension proof
hid the maintainer and person at serial 4, including after shutdown. After
reactivation the service returned both at serial 6. The prior grant failed
to write. Redelivery of the earlier message left serial 6 unchanged.

A second restore in an isolated network and filesystem namespace used a
native database backup, the separate ACL and mail state. Repacking verified
logical equivalence. Login, WHOIS, revocation and replay protection still
worked. The private portal script, submission and suspension routes returned
404 on both public endpoints tested. No public writer or MX was configured.

## Follow-up regression checks

The following changes postdate the initial executable and counts above.

- A two-source fixture retired one authority while keeping the other.
  Prepared and new edits, delegation and token issuance failed for the
  retired source. Its serial stayed unchanged. The other source still
  accepted an authenticated edit. Invites survived a rejected enrollment
  without allowing challenge replay or removing attempt limits.
- Both reference mail parsers and GnuPG exercised PGP/MIME and inline
  cleartext updates. The new profile still requires the signed deployment
  context, current serial and an explicit key delegation. A real Exim
  fixture accepted two notices, delivered one and returned a delayed
  failure to a separate operator mailbox. Replay created no second notice.
- A private copy of the 1,048,458-record export used three individual
  expiries one second apart and a damaged file after initial load. For
  an unaffected origin the installed read-only dev executable returned
  65 unavailable results in 450 checks. The revised rotation code returned
  450 valid results in 450 checks, with all three withdrawals and no
  expired view observed. Peak resident memory was 537.8 and 538.2 MiB
  respectively. A separate regression covers two deadlines during a
  blocked file read. This exercise does not measure repository reachability.

## Conditions before accepting real traffic

- Inventory a closed copy of the actual authority. Confirm mappings,
  enrollment, MFA custodians, serial floors, protected names, revoked keys
  and review every rejected or held row. Rehearse rollback with that data.
- Configure a controlled MTA and a verified production sender. Test approved
  addresses, TLS policy, forwarding, bounces and ambiguous delivery before
  allowing external mail. No real mailbox was contacted here.
- Check validator coverage independently. At 12:02 UTC, 121 of 127 RPKI
  repositories synchronized. A successful test fixture does not resolve
  DNS failures, refused connections or unreachable repositories.
- Review differences from IRRd. The portal uses P-256 proofs and fresh
  enrollment. The signed profile uses explicit delegation and serials.
  The newer candidate also supports an inline cleartext profile. Compact
  notices differ from upstream message templates. A protected name cannot
  be reclaimed by override.
- Keep previous files with their matching executable. Verify published
  artifacts and release provenance before promotion. No public release
  or cutover is authorized by this report.
