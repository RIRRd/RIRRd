# RIRRd public beta status

The latest published package is beta.5. See [beta.6](releases/v0.1.0-beta.6.md)
for the development build and [release gates](PUBLIC_BETA_CHECKLIST.md) for evidence.

RIRRd is beta software. It aims to reduce the resources needed for a self-hosted
Internet Routing Registry. This beta
is useful for isolated evaluation and read-only public tests; it is not a claim
of full IRRd parity, security qualification or production readiness.

## Available for evaluation

- Embedded transactional IRR storage and bounded TCP WHOIS, HTTP WHOIS and GraphQL.
- Ordered source selection and named source groups, IPv4/IPv6 origin queries,
  AS-set traversal and policy object browsing.
- NRTMv3 mirroring with atomic updates and source serial tracking.
- Snapshot import/export, verified backup/restore and bounded authoritative updates.
- Beta.5 has authenticated updates for 18 standard classes, including IPv4/IPv6
  allocations and IRT contacts. Development builds also support a bounded
  [public key-cert profile](compatibility/AUTHORITATIVE_KEY_CERT.md) and opt-in
  [detached CLI signatures](compatibility/SIGNED_CLI_UPDATES.md).
- Coherent query snapshots during mirror commits, finite large-result budgets and
  explicit failures instead of successful partial routing lists.
- Independent self-hosted console and separate community website at irrd.tools.
- Source, activity, resource graphs from observed data.

The public UK node now retains all 19 standard IRRd classes across 21 datasets.
Fifteen sources follow NRTMv3 every sixty seconds; six use daily snapshots.
The refreshed public catalog was activated on 2026-11-17 after verifying
14,006,896 objects and their indexes. Subsequent totals change with live updates.
This hosted dataset is separate from release packages and does not add
authoritative authentication/account parity. Development follows the
same source profile with independent storage and cursors, and tests unreleased
engine changes separately. See live telemetry for current counts, serials and
freshness. A source being loaded does not establish that its last check succeeded.

Beta.5 fixes filtered RIPE NRTMv3 streams stopping at `poem`/`poetic-form`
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

## Release scope and development RPKI

The tagged beta.5 release is IRR-only. Earlier experimental RPKI components were
removed in beta.2; beta.5 rejects their configuration. That release history does
not describe the current `dev` interface.

Development builds add optional repository validation, trusted JSON export
ingestion, configurable WHOIS/GraphQL status and filtering, origin-validation HTTP queries and
RTR. They are disabled without explicit configuration and are not in beta.5
packages. Follow the [current RPKI guide](operations/RPKI.md), rather than old
validator commands or authoritative ROA-file admission settings. Those admission
settings remain unsupported.

Stored IRR objects, mirror serials and default route visibility remain independent
of validation. An operator can require a current publication for authoritative
route writes on selected sources using `authoritative_rpki_sources`. For queries,
`rpkiRovFilter` reports the configured policy on physical sources. Alias
flags are nullable as in IRRd 4.5.6.
Supplied `rpki-ov-state` attributes are stripped from public output and rejected
in authoritative updates. A configured development build generates WHOIS route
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
