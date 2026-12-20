<div align="center">

<img src="docs/assets/registry.svg" width="100%" alt="RIRRd · Internet Routing Registry in Rust">

[![Release](https://img.shields.io/github/v/release/RIRRd/RIRRd?color=087f72)](https://github.com/RIRRd/RIRRd/releases/latest)
[![Build and tests](https://github.com/RIRRd/RIRRd/actions/workflows/ci.yml/badge.svg?branch=dev)](https://github.com/RIRRd/RIRRd/actions/workflows/ci.yml?query=branch%3Adev)
[![IRRd compatibility](https://github.com/RIRRd/RIRRd/actions/workflows/upstream-oracle.yml/badge.svg?branch=dev)](https://github.com/RIRRd/RIRRd/actions/workflows/upstream-oracle.yml)
[![MIT licence](https://img.shields.io/badge/licence-MIT-5468a8)](LICENSE)

[**Install**](docs/operations/GETTING_STARTED.md) · [**Live dashboard**](https://irrd.tools/dashboard/) · [**Documentation**](docs/RUNBOOK.md) · [**Changelog**](CHANGELOG.md) · [**Website**](https://rirrd.net/)

</div>

Mirror routing registries, look up route origins and generate router filters from one daemon.
RIRRd embeds its database and web console. It runs without PostgreSQL or Redis.

## Try a lookup

Query the [public node](https://irrd.tools/) from your terminal. This returns the IPv4 prefixes registered for AS3333.

~~~sh
printf '!gAS3333\n' | nc irrd.tools 43
~~~

For a private instance, [verify the Linux packages](docs/releases/v0.1.3.md#download-and-verify)
for x86-64 or ARM64, or [run a local example](docs/RUNBOOK.md#local-evaluation) with Rust.

## Find your way

| I want to… | Start here |
| :--- | :--- |
| Look up objects | [WHOIS and GraphQL](docs/operations/API_COMMANDS.md) · [Query examples](docs/operations/PUBLIC_ROUTER_QUERIES.md) |
| Run a mirror | [Small hosts](docs/operations/SMALL_HOSTS.md) · [Compact snapshots](docs/operations/COMPACT_SNAPSHOTS.md) · [NRTMv3](docs/RUNBOOK.md#offline-nrtmv3-mirroring) · [NRTMv4](docs/RUNBOOK.md#nrtmv4-verification-and-mirroring) · [Monitoring](docs/operations/MONITORING.md) |
| Build routing policy | [Prefix lists](docs/operations/NATIVE_PREFIX_LISTS.md) · [BIRD and FRR](docs/operations/ROUTER_INTEGRATION.md) · [BGP observations](docs/operations/BGP_OBSERVATIONS.md) |
| Validate origins | [RPKI and RTR](docs/operations/RPKI.md) · [Publisher health](https://irrd.tools/v1/rpki/status) |
| Manage an authoritative source | [Operator setup](docs/operations/OPERATOR_PILOT.md) · [Accounts](docs/compatibility/ACCOUNT_PORTAL.md) · [Submissions](docs/RUNBOOK.md#authoritative-submissions) |
| Migrate from IRRd | [Compatibility matrix](docs/compatibility/IRRD_FEATURE_MATRIX.md) · [GraphQL comparison](docs/compatibility/GRAPHQL_456.md) · [Release limits](docs/RELEASE_STATUS.md) |

The public registry is read-only. Accounts and signed updates run on dedicated private installations.
Check [source freshness](https://irrd.tools/dashboard/#sources) and publisher coverage before applying generated policy.

## Development

Work lands on [dev](https://github.com/RIRRd/RIRRd/tree/dev). See [test instructions](docs/TESTING.md),
[RPKI measurements](docs/bench/RPKI_SNAPSHOT.md), [benchmarks](tools/bench/README.md) and [development status](docs/STATUS.md).

RIRRd is a community project by **Lostepic (AaranCloud)**, built with AI assistance.
Test it against your own data and policies. The [MIT licence](LICENSE) offers no warranty.

[Contribute](CONTRIBUTING.md) · [Report a bug](https://github.com/RIRRd/RIRRd/issues) · [Security](SECURITY.md) · [AI disclosure](docs/AI_DISCLOSURE.md) · [Dependency notices](THIRD_PARTY_NOTICES.md)
