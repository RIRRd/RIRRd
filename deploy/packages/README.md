# Native Linux packages

These definitions build a Debian package and an RPM for an `x86_64` or
`aarch64` release binary. The default target is the packaging host architecture. Use a Debian 12 build environment
for the same glibc baseline as CI. The Linux packaging host needs Bash,
`dpkg-deb`, `readelf`, `rpmbuild`, Cargo, a C toolchain, CMake and Python 3.
Both Linux packages depend on `rsync` for native RPKI repository sync.
The installation checks run `rsync --version` as the daemon account.

```sh
cargo build --locked --release
bash deploy/packages/build.sh target/release/rust-irrd dist
```

The package builder checks the ELF architecture and uses the binary's
`x.y.z` version. The workflow builds on both native architectures, checks
package metadata and files, and installs in disposable Debian 12 and
Fedora 43 containers. It retains archives and SHA-256 checksums as short-lived
workflow artifacts. The containers verify the systemd unit, configuration and
state ownership, import a fixture as the service account, query the installed
binary and verify the database after SIGTERM. The RPM uses this direct-process
test in Fedora 43.

The workflow also installs the Debian archive on native Ubuntu 24.04 amd64
and ARM64 runners. On each host, it imports a fixture as the service account,
starts the packaged unit through systemd, queries the running daemon over
WHOIS, stops it through systemd and verifies the database.
[Workflow](../../.github/workflows/native-packages.yml) · [Package test runs](https://github.com/RIRRd/RIRRd/actions/workflows/native-packages.yml)

## Signed installation and rollback

The [private package rehearsal](rehearsal/README.md) verifies the previous
public release, signs disposable copies of the local candidate and exercises
fresh installs, upgrades and rollback in clean Debian and Fedora containers.
Run it on both native architectures before release.

## Explicit architecture and cross builds

`--arch amd64` and `--arch arm64` select package metadata and the required ELF
architecture explicitly. An ELF mismatch fails before any package is created.
Cross packaging needs the matching GNU cross `strip` tool and a way to run the
binary's `--version` command, such as QEMU with binfmt registration. It does not
convert a host executable into another architecture.

For an ARM64 development check on an x86-64 Debian host:

```sh
sudo apt install gcc-aarch64-linux-gnu libc6-dev-arm64-cross qemu-user qemu-user-binfmt rpm
rustup target add aarch64-unknown-linux-gnu
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUNNER='qemu-aarch64 -L /usr/aarch64-linux-gnu'
export QEMU_LD_PREFIX=/usr/aarch64-linux-gnu
cargo test --locked --release --target aarch64-unknown-linux-gnu --all-targets
cargo build --locked --release --target aarch64-unknown-linux-gnu
bash deploy/packages/build.sh --arch arm64 target/aarch64-unknown-linux-gnu/release/rust-irrd dist-arm64
```

Use the pinned baseline build environment and native CI for release qualification.
Emulated checks establish execution under QEMU, not native ARM64 performance.
The [upgraded VM evidence](../../docs/STATUS.md)
records both successful release-profile checks and an emulated debug timeout.

## Install and bootstrap

Complete the [verified download](../../docs/releases/v0.1.10.md#download-and-verify)
first. From the same directory, run **one** command for your system.
If you used a trusted checkout or built the package yourself, replace
`./packages/` with the directory containing your verified archive.

| System | Architecture (`uname -m`) | Command |
| --- | --- | --- |
| Debian / Ubuntu | `x86_64` | `sudo apt install ./packages/rust-irrd_0.1.10-1_amd64.deb` |
| Debian / Ubuntu | `aarch64` | `sudo apt install ./packages/rust-irrd_0.1.10-1_arm64.deb` |
| Fedora | `x86_64` | `sudo dnf install ./packages/rust-irrd-0.1.10-1.x86_64.rpm` |
| Fedora | `aarch64` | `sudo dnf install ./packages/rust-irrd-0.1.10-1.aarch64.rpm` |

Installation creates the `rust-irrd` system account and private state paths
under `/var/lib/rust-irrd`. The default configuration is
`/etc/rust-irrd/irrd.toml`, readable by the daemon's group, and binds WHOIS
to `127.0.0.1:4343`. GraphQL and HTTP submissions require explicit
configuration. Package installation and upgrade leave startup and restart
decisions to the operator. Existing operator configuration is preserved by
the package manager. The state remains after package removal.

### Test a fresh install

Use the unmodified package configuration on a system with systemd and
an empty database directory. This block imports the same one-route
`EXAMPLE` fixture as the package tests. No source checkout is needed.
For an existing registry, follow the [upgrade instructions](../../docs/releases/v0.1.10.md#upgrading)
instead.

```sh
(
set -eu
sudo -u rust-irrd sh -eu <<'BOOTSTRAP'
umask 077
cd /var/lib/rust-irrd
if test -e state/irrd.redb; then
  echo "A registry already exists. Skipping the example import." >&2
  exit 1
fi
config=/etc/rust-irrd/irrd.toml
/usr/bin/rust-irrd --config "$config" config check
fixture=$(mktemp state/bootstrap.XXXXXXXX)
trap 'rm -f -- "$fixture"' EXIT
cat > "$fixture" <<'RPSL'
route:          192.0.2.0/24
descr:          Documentation prefix
origin:         AS64496
mnt-by:         EXAMPLE-MNT
changed:        hostmaster@example.invalid 20260101
source:         EXAMPLE
RPSL
/usr/bin/rust-irrd --config "$config" import snapshot --source EXAMPLE --file "$fixture"
/usr/bin/rust-irrd --config "$config" database verify
BOOTSTRAP
sudo systemctl enable --now rust-irrd.service
)
```

With the `whois` client installed, check the local listener. The first
response should contain the route object with origin `AS64496`. The second
should list `192.0.2.0/24`.

```sh
whois -h 127.0.0.1 -p 4343 '!mroute,192.0.2.0/24AS64496'
whois -h 127.0.0.1 -p 4343 '!gAS64496'
```

Before importing your own sources, stop the service, edit the source list
and run `config check` again. See [source recovery](../../docs/operations/SOURCE_RECOVERY.md)
for snapshot and serial handling.

## Licensing

Project code is MIT-licensed. Debian and RPM archives include the MIT license
and project copyright notice; RPM metadata identifies MIT. The package workflow checks both
archives. A separate [tagged release workflow](../../tools/release/README.md)
attests and publishes the exact verified files. Third-party dependencies
retain their own licences.

## Packaging references

- Debian binary package archives and maintainer scripts. [dpkg-deb](https://manpages.debian.org/bookworm/dpkg/dpkg-deb.1.en.html) · [Debian Policy](https://www.debian.org/doc/debian-policy/ch-maintainerscripts.html)
- RPM metadata and binary packaging. [RPM spec](https://rpm.org/docs/latest/manual/spec.html)
- Declarative system account and filesystem permissions. [sysusers.d](https://manpages.debian.org/bookworm/systemd/sysusers.d.5.en.html) · [tmpfiles.d](https://www.freedesktop.org/software/systemd/man/latest/tmpfiles.d.html)

## Package versions and binary ABI

Version `0.1.10` produces Debian `0.1.10-1` and RPM `0.1.10-1`. The matching
Linux amd64 packages are `rust-irrd_0.1.10-1_amd64.deb` and
`rust-irrd-0.1.10-1.x86_64.rpm`. On arm64 the package suffixes are
`_arm64.deb` and `.aarch64.rpm`.

Semver `0.1.0-beta.1` becomes Debian `0.1.0~beta.1-1` and RPM
`0.1.0-0.1.beta.1`, sorting below the stable release. The Debian libc dependency
uses the actual ELF GLIBC symbol requirements, with a supported floor of 2.36.
A binary built on Debian 13 must not advertise compatibility with Debian 12 when
it needs newer symbols. The native CI builds inside the Debian 12 baseline.

Package builds require Cargo and Python 3 in addition to the native archive tools.
`tools/release/license-notices.py` collects locked, target-specific dependency
license texts into both archives; build dependencies are included for completeness.
Repeated texts are deduplicated. Inflector 0.11.4 omits a separate license file, so
its declared authors and BSD-2-Clause license are recorded with the explicitly
labeled SPDX reference text. No upstream copyright year is invented.
