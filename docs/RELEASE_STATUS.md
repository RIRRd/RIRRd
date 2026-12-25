# RIRRd 0.1.10

[Install and verify the release](releases/v0.1.10.md#download-and-verify) or
[run a local registry](operations/GETTING_STARTED.md). The MIT licence applies
to the RIRRd source. Linux packages include the dependency notices.

## Public registry

The [community node](https://irrd.tools/) serves read-only TCP WHOIS, HTTP
WHOIS, GraphQL, a registry explorer and routing policy previews. Its 21
sources include 14 NRTMv3 journals and six scheduled snapshots. The remaining
source, NESTEGG, is an archive pinned at serial 49. Check [source freshness](https://irrd.tools/dashboard/#sources)
separately from listener health.

[Origin validation](operations/RPKI.md) runs independently of IRR imports.
WHOIS and GraphQL retain invalid registrations. The public prefix generator
excludes invalid origins. Check [publisher coverage](https://irrd.tools/v1/rpki/status)
before using results. A degraded view can omit a valid authorization. RTR,
account management and write endpoints stay off public listeners.

## Authoritative installations

Use a dedicated source and the [private deployment guide](operations/OPERATOR_PILOT.md).
An administrator verifies ownership and approves a public key before enrolment.
The [operator console](compatibility/ACCOUNT_PORTAL.md) and scoped tokens support
submissions against explicit maintainer grants. Approval, revocation and recovery
belong to the source operator. [Account reconciliation](compatibility/ACCOUNT_MIGRATION.md)
checks migration inputs without importing passwords or granting write access.
External email delivery is outside this release's tested deployment profile.

## Compatibility

The [feature matrix](compatibility/IRRD_FEATURE_MATRIX.md) documents the supported
IRRd behaviour. The [test guide](TESTING.md) covers official IRRd comparisons,
router interoperability and recovery. Use the [GraphQL comparison](compatibility/GRAPHQL_456.md)
when moving clients. RIRRd uses its own storage and configuration. Rehearse an
export, import, journal comparison, account reconciliation and restore with
your own data before moving a source.

## Upgrades

The [upgrade from 0.1.9](releases/v0.1.10.md#upgrading) keeps the same database
format. Versions before 0.1.4 cannot open [writable compact storage](operations/COMPACT_SNAPSHOTS.md).
Keep the original database and matching package for rollback.
The native validator accepts the 0.1.0 cache format. When migrating from a
[beta](BETA_STATUS.md), start with an empty cache directory. Retain the old
cache, export and configuration until the new deployment passes checks.
