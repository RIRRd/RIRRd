# Changelog

[Home](README.md) · [Signed downloads](https://github.com/RIRRd/RIRRd/releases/latest) · [Changes since 0.1.1](https://github.com/RIRRd/RIRRd/compare/v0.1.1...dev)

## [0.1.1](docs/releases/v0.1.1.md) · 16 December 2026

- Concurrent queries reuse the same immutable database and object table until the next registry commit.
- File imports overlap parsing with indexing and roll back incomplete input.
- Repository diagnostics recognise additional DNS errors from the validator and rsync.

- The Rust RPKI reader shares trust-anchor names and narrows lookups in large prefix tables. [Benchmark and methodology](docs/bench/RPKI_SNAPSHOT.md)
- New regression tests cover directory boundaries, expiry, malformed input and repository navigation.
- Chromium startup diagnostics now record the launch phase separately from dashboard checks.

## [0.1.0](docs/releases/v0.1.0.md) · 16 December 2026

- Generate prefix lists and AS paths in Rust with per-origin RPKI filtering for prefixes.
- Run the Linux repository validator or supply a trusted export. Native packages include rsync.
- Verify signed DEB and RPM downloads for x86-64 and ARM64 through the stable installer.

**Upgrading the validator?** Start with an empty cache directory. Keep the previous cache and export for rollback.
Read the [upgrade guide](docs/releases/v0.1.0.md#upgrading) and [deployment limits](docs/RELEASE_STATUS.md).

## Earlier releases

| Release notes | Highlights |
| --- | --- |
| [0.1.0-beta.6](docs/releases/v0.1.0-beta.6.md) | RPKI, private authority staging and signed downloads |
| [0.1.0-beta.5](docs/releases/v0.1.0-beta.5.md) | Mirroring correction and console updates |
| [0.1.0-beta.4](docs/releases/v0.1.0-beta.4.md) | Query bounds and authoritative compatibility |
| [0.1.0-beta.3](docs/releases/v0.1.0-beta.3.md) | Registry queries, storage and resource use |
| [0.1.0-beta.2](docs/releases/v0.1.0-beta.2.md) | Early beta changes and upgrade instructions |
| [0.1.0-beta.1](docs/releases/v0.1.0-beta.1.md) | Initial beta |
