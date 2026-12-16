# Private signed package rehearsal

Run this check on a native Linux x86-64 or ARM64 runner with Docker. It
compares the [published beta.6](https://github.com/RIRRd/RIRRd/releases/tag/v0.1.0-beta.6)
against the local candidate from `Cargo.toml`. Use a separate run on each architecture.
The driver chooses `amd64` and `x86_64` or `arm64` and `aarch64` from the host,
requests the matching Linux image platform and checks both package headers.

## Prepare the runner

Install the normal [build dependencies](../README.md) and provide Python 3.11+,
`apt-ftparchive` from `apt-utils`, GnuPG 2 with `gpgconf` and `gpg-agent`,
`rpmsign` and writable `/dev/shm`. Use a local Docker daemon. Build the candidate
archives into an otherwise empty directory.

```sh
cargo build --release --locked
bash deploy/packages/build.sh target/release/rust-irrd dist-rehearsal
```

Prepare the following clean images on each native runner, or load equivalent
prebuilt images from a trusted build environment. The preparation step needs
package repository access. The four installation containers run offline.

```sh
docker build -t rirrd-rehearsal-debian:13 - <<'DOCKER'
FROM debian:trixie-slim@sha256:f6b08b09a05725f9431502d3b5714f5c4576e82c1a84fa1debe0c24a7e0c3ec4
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates systemd util-linux sqv rsync
DOCKER

docker build -t rirrd-rehearsal-fedora:43 - <<'DOCKER'
FROM registry.fedoraproject.org/fedora:43@sha256:d3a43e7fcc63b7098ddcaa3356baabe5fd5f3001b1d84fafef9545d352871970
RUN dnf -y --setopt=install_weak_deps=False install systemd util-linux gnupg2 rsync && dnf clean all
DOCKER
```

For an offline Fedora install using the stock pinned image, omit
`--fedora-image` and supply `--fedora-deps DIRECTORY` containing the official
Fedora 43 RPMs for systemd, util-linux, rsync and their dependencies. The guest
imports the Fedora 43 public key from its base image and verifies the RPM
signatures before installation. No package-manager change is made on the host.

## Run the check

```sh
python3 -B deploy/packages/rehearsal/run.py \
  --packages dist-rehearsal \
  --debian-image rirrd-rehearsal-debian:13 \
  --fedora-image rirrd-rehearsal-fedora:43
```

By default the host downloads the public beta.6 release metadata, checksum
manifest, `provenance.sigstore.json` and two native packages over HTTPS. Use `--previous-dir DIRECTORY`
to supply those files offline. Save the response from the
[release API](https://api.github.com/repos/RIRRd/RIRRd/releases/tags/v0.1.0-beta.6)
as `release.json` and preserve the downloaded asset names.

The driver pins SHA-256 for the beta.6 manifest and provenance bundle,
checks the release channel, published filenames and server digests and
verifies both downloaded archives. The native package workflow also verifies
the GitHub attestations for the prior manifest and archives against tag
`v0.1.0-beta.6` and commit `3be04ad4860e6330c1df6143d97bc6c9e57a523a`
before entering the offline lab.

The local candidate gets
a disposable RSA-3072 OpenPGP identity in tmpfs, detached archive signatures,
a signed APT `InRelease` and an embedded signature on a private RPM copy.
The original candidate archives remain unchanged. The driver deletes the
signing home before launching any guest and never uploads artifacts.

## Expected result

Each distribution gets a fresh-install container and an independent upgrade
container. They share only read-only fixtures, use `--network none`, run
sequentially and exit after at most three minutes each. The check rejects
tampered bytes and an unknown signing key before installing with the trusted
test identity. Each install verifies ownership, private data permissions,
the systemd unit, disabled startup, configuration parsing and WHOIS on
loopback. It runs the daemon as its service user, sends SIGTERM and verifies
the registry after shutdown.

During upgrade the lab preserves a real operator configuration change, the
service UID/GID and exact offline database bytes. It imports an extra IPv6
route with the candidate, downgrades to the published beta.6 and verifies both
registrations with the old binary. Finally it restores the original database
copy and verifies the original single registration. A passing run exits zero
and prints a rollback confirmation for each package format.

The rehearsal qualifies OS package trust with a disposable identity. Public
release provenance, supervised systemd startup and production-size recovery
need separate checks. The 16 December 2026 development run from beta.5
to beta.6 passed in native x86-64 Debian 13 and Fedora 43 containers.
Repeat the full rehearsal with the candidate on each architecture.
