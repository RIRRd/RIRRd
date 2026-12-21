# Historical public beta status

See the [current release](RELEASE_STATUS.md) for supported deployments.

[Download 0.1.0-beta.6](https://github.com/RIRRd/RIRRd/releases/tag/v0.1.0-beta.6).
Follow the [tag-pinned verification procedure](releases/v0.1.0-beta.6.md#installing-a-published-tag)
to check the installer, package and checksum manifest against the release
workflow and verify the package digest.

RIRRd is beta software for isolated evaluation and read-only public tests.
Full IRRd parity, security qualification and production readiness remain open.
See the [release checklist](PUBLIC_BETA_CHECKLIST.md) for dated test evidence.

## Available for evaluation

- Embedded transactional IRR storage and bounded TCP WHOIS, HTTP WHOIS and GraphQL.
- Ordered source selection and named source groups, IPv4/IPv6 origin queries,
  AS-set traversal and policy object browsing.
- NRTMv3 mirroring with atomic updates and source serial tracking.
- Snapshot import/export, verified backup/restore and bounded authoritative updates.
- Beta.6 extends the 18-class private update profile in beta.5 with bounded
  [key-cert registration](compatibility/AUTHORITATIVE_KEY_CERT.md) and opt-in
  [detached CLI signatures](compatibility/SIGNED_CLI_UPDATES.md).
- [Native prefix lists](operations/NATIVE_PREFIX_LISTS.md) and optional
  [RPKI validation](operations/RPKI.md) from repositories or a trusted export.
- Coherent query snapshots during mirror commits, finite large-result budgets and
  explicit failures instead of successful partial routing lists.
- Independent self-hosted console and separate community website at irrd.tools.
- Source, activity, resource graphs from observed data.

## Public UK node

[irrd.tools](https://irrd.tools/dashboard/) serves all 19 standard IRRd classes
across 21 sources. The registry offers read-only TCP WHOIS, HTTP WHOIS,
GraphQL, [prefix lists and RPKI queries](operations/API_COMMANDS.md).
Public submissions, mail updates, operator accounts and RTR are outside this
profile. Self-hosted packages do not include the hosted data.

| Update method | Sources |
|---|---|
| 14 NRTMv3 journals | ALTDB, ARIN, BBOI, BELL, CANARIE, IDNIC, LACNIC, NTTCOM, PANIX, RADB, REACH, RIPE, RIPE-NONAUTH, TC |
| Six refreshable snapshots | AFRINIC, APNIC, INTERNAL, JPIRR, LEVEL3, REGISTROBR |
| One pinned snapshot | NESTEGG, a retired six-object archive at serial 49 |

The seven snapshot checks include verifying the NESTEGG archive against
its pinned digest. Its serial stays fixed. Check the last successful
refresh, source age and errors on the dashboard for each source. Check
[validator coverage](https://irrd.tools/v1/rpki/status) independently.
A loaded source can have a failed refresh, and an available validator can
have incomplete repository coverage.

The 2026-11-17 activation verified 14,006,896 objects and their indexes.
That count describes the catalog at the time. Development tests use
independent storage and cursors.

Beta.5 fixed filtered RIPE NRTMv3 streams stopping at `poem`/`poetic-form`
records. They are validated and excluded by the configured standard-class filter
while the cursor advances. Other malformed records still fail atomically. See
[source refresh and recovery](operations/SOURCE_RECOVERY.md) for package scope,
operator safeguards and the distinction between a successful poll and fresh data.

## Known gaps

The [private authority](operations/AUTHORITY.md) supports signed browser
edits, scoped tokens, invitations, verified recovery, suspension, operator
bootstrap and bounded Maildir processing with a local SMTP worker. Legacy
accounts require separate enrollment. The signed mail profile uses explicit
delegations and supports both PGP/MIME and [inline cleartext
signatures](compatibility/OFFLINE_SIGNED_MAIL.md). Notifications use a
compact report with limited personal information. The [GraphQL comparison](compatibility/GRAPHQL_456.md)
covers local update times. Older rows remain null until a real write or
fresh import. Signed
[NRTMv4 publication](operations/NRTMV4_PUBLISHER.md) and
[distribution journal generation](operations/PUBLIC_VIEWS.md) run offline.
Schedule and serve those files separately. Check per-source age and RPKI
coverage when deciding whether to use a node.

The recorded 100,000-object benchmark uses historical tested commits, IRR-only
profiles and synthetic data. It does not establish current release capacity. Linux x86-64 and ARM64 checks must be assessed
at the commits and environments documented in the source repository.

## RPKI policy

Beta.6 adds optional repository validation, trusted JSON export ingestion,
configurable WHOIS and GraphQL status and filtering, HTTP validation queries
and RTR. These require explicit configuration. Beta.5 was IRR-only. The
experimental settings removed in beta.2 and old authoritative ROA-file
admission settings remain unsupported. Use the [current guide](operations/RPKI.md).

The public node uses report-only RPKI for WHOIS and GraphQL. Invalid routes
remain visible. The native HTTP prefix generator excludes invalid origins,
permits unknown origins and reports HTTP 503 if validation is unavailable.
Check coverage and review the generated policy before use.

Stored IRR objects, mirror serials and default route visibility remain independent
of validation. An operator can require a current publication for authoritative
route writes on selected sources using `authoritative_rpki_sources`. For queries,
`rpkiRovFilter` reports the configured policy on physical sources. Alias
flags are nullable as in IRRd 4.5.6.
Supplied `rpki-ov-state` attributes are stripped from public output and dropped
from submitted routes before validation, as in IRRd. A configured server generates WHOIS route
status from a fresh validator view, and supports explicit GraphQL status filters;
unavailable validation is distinct from `not_found`. See the
[query contract](compatibility/RPKI_QUERY_STATUS.md).

## Report a problem

Use [GitHub Issues](https://github.com/RIRRd/RIRRd/issues) for reproducible reports. Include the version, OS/architecture, a minimal synthetic configuration,
request/response, expected behavior, reproduction steps and relevant redacted
logs. Performance reports should state the dataset, concurrency and measurements.
Do not include private keys, credentials, real private contacts or runtime databases.

For a suspected vulnerability, follow SECURITY.md and GitHub private vulnerability
reporting when enabled. Do not publish a working secret or private security report
in a public issue. There is no invented security contact address.

## License and contributions

Project code is MIT licensed. Dependencies and imported registry data retain their
own licenses and provenance. RIRRd is built with AI assistance. Human and AI-assisted
contributions are welcome; every change needs review, reproducible tests and clear
provenance. Authorship is not a correctness or security guarantee.
