# Beta.6 candidate qualification on 16 December 2026

**Suitable for a read-only beta after release review. Keep authoritative
deployments in private staging.** This run changed only the development
daemon. Public distribution, the production switch and credential migration
required separate decisions. Beta.5 was the latest package at the time of
the test. See [beta status](../BETA_STATUS.md) for the current release.

The Linux x86-64 executable installed on [dev](https://dev.rirrd.net/dashboard/)
was reproduced from [6614bd8](https://github.com/RIRRd/RIRRd/commit/6614bd82225bed526d80672488f9a0e3a9e35280).
Its SHA-256 is
`bb67c2a670914d4bac48e4a1e6b6cb477a6b01c7b46f61d98b435ab9108ac422`.
The [deployed revision](https://github.com/RIRRd/RIRRd/commit/913dd01b35a7af7cd23b2f8c7d7f8c54e1cdb3ea)
adds an installation example and a browser test fix. It has the same runtime
sources. The [machine-readable measurements](BETA6_QUALIFICATION.json) deliberately
omit registry records, user data, service paths and credentials.

## Development deployment and recovery

The host has 8 vCPUs, 31 GiB RAM and a 93 GiB root volume. This run used
a copy of the generation rebuilt from zero on 15 December. See the
[clean rebuild results](../PUBLIC_BETA_CHECKLIST.md#december-15-candidate-evidence)
for storage limits, quarantine, IDNIC recovery and the retired NESTEGG archive.

- Cold recovery of a copy taken while the daemon was running took about
  15.5 minutes. An initial short startup probe timed out. The isolated
  recovery completed under a longer deadline. A complete offline native
  verification then covered 14,103,330 objects in 21 sources and 19 classes.
- On the same hardware, the old daemon served the prepared copy, the candidate
  accepted an isolated extra record, and the old daemon restarted with a
  restored 30,068,502,528-byte backup. SHA-256 matched the original closed
  store, every source and class count matched, and the extra record was gone.
  Copy and hash verification took 116.76 seconds, excluding recovery, process
  startup and probes. A same-volume reflink is useful in this exercise.
  Keep an independent backup for disk loss.
- We observed a brief HTTP 502 when installing the first candidate at
  10:05 UTC. After a parser fix, the final install at 10:41:20 UTC used
  14,103,810 records. Three requests returned HTTP 502 over approximately
  four seconds. Plan a maintenance window or an independently warmed second
  listener for uninterrupted reads.
- One current key from **each source on both tiers** passed TCP WHOIS,
  HTTP WHOIS, GraphQL and indexed browsing. All 14 incremental dev sources
  were following. Six sources used refreshable snapshots. Dev checked the
  NESTEGG archive at serial 49. The production profile still had an obsolete
  incremental entry at the time. Promotion required keeping the archive policy.
- The production daemon kept its PID and executable hash. 554
  paired HTTP and TCP probes succeeded between 09:05:13 and 11:23:28 UTC.
  This is sampled availability. No production upgrade was attempted.

## Signed feeds and distribution

A separate [public RIPE exercise](../../tools/oracle/NRTMV4_INTEROP.md#repeat-the-public-ripe-test)
recorded 75 verified notifications from 09:05:00 to 10:37:00 UTC,
covering versions 967191 through 967282 in one session.
The independent observer checked the latest signed delta hash on each
advance. The candidate verified the retained snapshot at 966890
and all 301 consecutive deltas through version 967191. It counted
7,588,570 routing objects, 259 recognized RIPE poetry extensions excluded
from the routing schema, 1,415 delta objects and 463 deletes.
The importer retained 133 malformed lookup values in the original record
text and omitted those values from the inverse index. The bootstrap
transaction took about 70 minutes on the shared VM, including the commit.
It used a 16 GiB memory ceiling, a temporary import cache and about
13 GiB of file blocks for the isolated database.

An isolated store bootstrapped with the earlier `4046e37` reader, then
passed native verification with 7,589,128 objects. It caught up to
version 967307 over HTTPS. The installed candidate binary then
followed the same session without a new key or snapshot, returning versions
967309, 967311 and 967312. A final native scan verified
7,589,516 objects. This checks a finite window of a real publisher.
The hosted RIPE mirror keeps its existing transport.

The [independent IRRd lab](../../tools/oracle/NRTMV4_INTEROP.md) passed
14 checks in both directions with IRRd 4.5.6, PostgreSQL and Redis.
They included damaged files, original signed gzip objects, catch-up,
rotation, redacted exports, journal gaps and changed sessions. Native
tests cover retention, publication recovery and interrupted writes.
An [offline publisher](../operations/NRTMV4_PUBLISHER.md) needs private
state and a separately protected signing key. Publication remains opt-in.

The [public view](../operations/PUBLIC_VIEWS.md) tests ran against both
IRRd releases. Eight policy fixtures covered route preference, address
families, exemptions and scope. Visibility changes generated ADD at 1,
DEL at 2 and ADD at 3 on a separate journal. Tests covered WHOIS, GraphQL,
browsing and routing output. Projecting 1,048,273 validated ROAs into an
isolated store produced 1,047,378 distinct synthetic routes and one
ordinary fixture. A second run changed zero records and native verification
succeeded. One origin and prefix can have more than one maximum length.
Use the ROA API for each payload. The hosted profile does not add a
synthetic IRR source or rewrite upstream journal numbers.

## Queries, routing and validation

The [official comparison](https://github.com/RIRRd/RIRRd/actions/runs/49775434843)
ran against pinned [IRRd 4.5.4](https://github.com/irrdnet/irrd/releases/tag/v4.5.4)
and [4.5.6](https://github.com/irrdnet/irrd/releases/tag/v4.5.6).
The [runner](../../tools/oracle/README.md) includes positive and negative
cases and documented differences. The 4.5.6 run included 157 shared
allocation and IRT schemas, 256 HTTP and query groups and 85 authorization
cases.

- [GraphQL](GRAPHQL_456.md) matched 36 types, 513 fields and 40 arguments.
  The corpus exercised 71 paired queries, all 19 classes, three pagination
  comparisons, journal permissions and unresolved references. Of 426
  value comparisons, 407 matched. The 19 unavailable per-row `updated`
  timestamps return null. Traversal, resource and journal bounds differ.
- All eleven result hashes matched over six alternating runs on the frozen
  store. Median warmed GraphQL times in microseconds moved from 301 to 302
  for one identity, 360 to 366 for multiple identities, 319 to 308 for
  variables and 3,310 to 3,483 for an origin query. The large Cloudflare
  IPv4 set went from 331.3 to 319.6 ms. These final parser comparisons
  used the previous candidate on a busy shared host. See the
  [independent benchmark](GRAPHQL_456_BENCH.json).
- All 152 bgpq4 cases passed. Prefix-list tests covered 19 formats.
  Isolated BIRD clients verified both BGP address families, disconnect
  cleanup and RTR updates. The deployed browser showed a valid origin,
  reported incomplete coverage and paged from rows 1–100 to 101–200.
- The first run at 10:04:47 UTC included 1,048,273 VRPs and 4,664 ASPAs,
  with 121 of 127 repositories synchronized. The subsequent scheduled refresh
  was loaded without restarting the daemon. The 10:35:59 UTC export contained
  1,048,351 VRPs. Four expired at 10:36:44 UTC. We confirmed their individual
  expiration times in the input. The final candidate served 1,048,347 current
  VRPs and 4,665 ASPAs across five anchors, with 121 of 127 repositories
  synchronized. Dev RTR versions 0, 1 and 2 each
  returned 806,995 IPv4 and 241,352 IPv6 payloads. Version 2 also carried the ASPAs.
  All three same-serial queries returned no changes. HTTP and GraphQL agreed
  on valid, invalid origin, excessive prefix length, absent and IPv6 cases.
  At the next publication at 11:03:40 UTC the corrected daemon stayed up,
  advanced the RTR serial from 0 to 1 and served 1,048,410 VRPs and 4,665
  ASPAs. The API and all three RTR streams agreed. Coverage remained
  degraded at 121 of 127 repositories.
  Check [current status](https://dev.rirrd.net/v1/rpki/status) before use.
- A [RIPE RIS Live](https://ris-live.ripe.net/manual/) RRC00 capture
  included 75,000 updates from 90 peers. [Replay and verification](../operations/BGP_OBSERVATIONS.md)
  checked 189,546 announcements, 11,106 withdrawals including 4,483
  following observed announcements, and the decoded wire paths.
  The adjacent AS was listed for 12,441, unlisted for 1,203 and unknown
  for 175,902 announcements. Two 1,000-record windows were checked against
  a frozen validator generation. These results describe the capture and
  generation only. They cannot establish historical validity or commercial
  relationships. The hosted service does not claim a continuous live feed.

## Parser regression and retest

After an initial green run, another randomized input exposed a case in
which malformed private-key delimiters could hide an identity field in
redacted output. The parser now rejects a record if that redaction would
change its identity or leave an unstable public rendering. Regression tests
cover the original input pattern and contact, route and maintainer identities.
The exact failing input passed after the fix, followed by 1,770,717 RPSL and
1,402,661 NRTMv3 randomized inputs. The synthetic test delimiters were
subsequently constructed from a common label to avoid a false positive in
the publication scan. The release executable remained byte-identical.

## Private writer qualification

Isolated fixtures exercised [persistent key identity](AUTHORITATIVE_KEY_CERT.md)
through deletion, replacement and revocation. Both references verified
signed CLI requests and the [PGP/MIME profile](OFFLINE_SIGNED_MAIL.md).
Tests rejected tampering and replay and checked a local notification spool.
No mail left the lab.

A synthetic existing maintainer was linked to a [local operator](LOCAL_ACCOUNTS.md)
with password proof and a P-256 second factor. The suite exercised delegation,
scope, row changes, revocation and restart. Both reference validators checked
issued UUIDs and constraints. This verifies a private migration path.
Real account databases, pending web sessions and live credentials were
outside the exercise. See [migration and rejection handling](WRITER_MIGRATION.md).
Browser enrollment, unattended mailbox ingestion, automatic mail delivery
and full upstream account administration remain outside the supported profile.

## Packaging and remaining launch gate

- The [cross-platform run](https://github.com/RIRRd/RIRRd/actions/runs/49775434805)
  passed on x86-64 and ARM64 Linux and Windows. The Linux run on the VM
  passed 383 Rust tests, 67 protocol cases, six HTTP load cases, 38 exporter
  cases and 22 browser cases. Three routine skips covered two subprocess
  helpers and a separate large-set test. The latter ran on the full copy.
  After a browser navigation race was corrected, the 22 browser cases passed
  three consecutive runs. Hosted checks passed 253 operations and 36 site
  cases, including the install command for the currently published tag.
- The [native package lab](https://github.com/RIRRd/RIRRd/actions/runs/49775434831)
  used the same runtime sources at `6614bd8` on both Linux architectures.
  A separate x86-64 lab passed all 16 checks on isolated Debian 13 and
  Fedora 43. It exercised signed fresh installation, upgrades from public
  beta.5, tamper rejection, preserved configuration and ownership, real
  WHOIS sessions, downgrade and database restoration. The lab used disposable
  signing keys. The tests verified the unit file without starting a host
  system service.
- Follow the [release procedure](../../tools/release/README.md) for reviewed
  main, tag, public attestations, installation from downloaded assets and
  production smoke checks. Local signatures cannot satisfy this last gate.
  Keep production on the previous binary until that process and the archive
  transition are approved.
