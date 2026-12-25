# Self-host RIRRd

RIRRd is a Rust Internet Routing Registry daemon with embedded storage and a bundled
console. It runs independently of the community service at [irrd.tools](https://irrd.tools/).

Download [0.1.10 for Linux](https://github.com/RIRRd/RIRRd/releases/tag/v0.1.10).
Review the [release status](../RELEASE_STATUS.md) for the supported profile and
remaining gaps. The project is MIT licensed.

## Linux release packages

[0.1.10](https://github.com/RIRRd/RIRRd/releases/tag/v0.1.10)
provides x86-64 and ARM64 DEB and RPM packages. Follow the
[verified download procedure](../releases/v0.1.10.md#download-and-verify)
before executing `install.sh`. Use GitHub CLI and `provenance.sigstore.json`
to verify the installer against the release workflow and
`refs/tags/v0.1.10`. The installer verifies the attestations for
`SHA256SUMS` and the selected package, then compares the package SHA-256
digest. Stop if any check fails. Review the download before using your
system package manager to install it.

Older packages through beta.5 have checksums only. A checksum from the same
download location can detect corruption but cannot authenticate the publisher.
Beta.5 is IRR-only. Keep a copy of the previous package, settings,
credentials and a verified backup of the closed database before upgrading.

**Upgrading from 0.1.4 needs no reimport.** Check older scripts because
`import snapshot --compact` creates a writable database as of 0.1.4.
For an immutable single-source image, use
`--compact-read-only`. See the [storage and rollback notes](../releases/v0.1.10.md#upgrading).

### Download from a trusted source checkout

If you already have a trusted checkout of the **published tag**, you can
use its installer instead of downloading a script separately. Confirm the
tag and commit against your trusted release record first. Run the complete
block from the repository root. It stops on a different revision or a
modified installer. The download directory must be new.

~~~sh
(
set -eu
test "$(git rev-parse HEAD)" = "$(git rev-parse 'refs/tags/v0.1.10^{commit}')"
git diff --quiet HEAD -- tools/install.sh
cd tools
bash install.sh --version 0.1.10 --download-only "$HOME/rirrd-packages"
)
~~~

For a development branch without a published tag, build the local fixture
below. Keep downloaded archives outside your working tree when publishing
source changes.

Follow the [package installation and local WHOIS test](../../deploy/packages/README.md#install-and-bootstrap).
For the trusted checkout command above, use `"$HOME/rirrd-packages/"`
in place of `./packages/`. The example runs without a source checkout.
For your own data, configure `/etc/rust-irrd/irrd.toml` and run `config check`.
With the daemon stopped, import the snapshot and run `database verify` as
the `rust-irrd` service account. Start `rust-irrd.service` explicitly. Keep
HTTP on loopback behind your own proxy.

When migrating the [native RPKI validator](RPKI.md#operate-and-monitor)
from a beta, stop the previous validator and use a new empty cache
directory. [0.1.10 retains the 0.1.0 cache format](../releases/v0.1.10.md#upgrading).
Keep the old cache and export for rollback.

## Build and try a local fixture

On Linux, install Git, stable Rust, a C compiler/linker, CMake, pkg-config
and CA certificates. Install the `whois` client for the local test. Build
from the source checkout.

```sh
git clone --branch v0.1.10 --single-branch https://github.com/RIRRd/RIRRd.git
cd RIRRd
cargo build --locked --release
./target/release/rust-irrd --config examples/irrd.toml config check
./target/release/rust-irrd --config examples/irrd.toml import snapshot \
  --source EXAMPLE --file examples/example.rpsl
./target/release/rust-irrd --config examples/irrd.toml database verify
./target/release/rust-irrd --config examples/irrd.toml server
```

The daemon listens on local port 4343. In another terminal, look up the
route object and then the IPv4 prefixes originated by AS64496.

```sh
whois -h 127.0.0.1 -p 4343 '!mroute,192.0.2.0/24AS64496'
whois -h 127.0.0.1 -p 4343 '!gAS64496'
```

Both responses should include `192.0.2.0/24`. The example contains only
this IPv4 route. For IPv6 queries use the [public examples](PUBLIC_ROUTER_QUERIES.md).
To enable the bundled console, add `http_listen = "127.0.0.1:8080"` at the top
level of the example configuration, restart and open `http://127.0.0.1:8080/ui/`.
For a remote host use your own authenticated management tunnel. The native
HTTP listener deliberately binds loopback; public deployments use a reverse proxy.

## Keep a small deployment small

Choose the sources you need and set an explicit database cache budget. Start
with the source repository's `examples/small-host/irrd.toml`; it uses a bounded
cache and connection budget. Cache size is not a whole-process memory limit.
Measure import peaks, steady queries and mirror updates separately.

Stop the serving process before offline imports, exports, verification or
compaction: the database has exclusive process ownership. The in-process NRTMv3
scheduler can apply verified source updates without stopping query listeners.
Keep database files, mirror snapshots, and credentials outside Git. The package
does not download or schedule initial/daily snapshots automatically. Configure
its in-process NRTMv3 scheduler after importing a matching snapshot and serial;
monitor freshness and errors. For snapshot-only sources, provide your own
refresh automation as described in [source recovery](SOURCE_RECOVERY.md).

## Connect routing tools

Try [public queries, bgpq4 and native filter generation](PUBLIC_ROUTER_QUERIES.md)
against the read-only UK registry. Check [RPKI coverage](https://irrd.tools/v1/rpki/status)
separately from registry freshness. Public WHOIS and GraphQL keep invalid
registrations visible. The native prefix generator excludes invalid origins.

On your own server, enable [native prefix lists](NATIVE_PREFIX_LISTS.md)
and [RPKI validation](RPKI.md) explicitly. 0.1.10 supports local validation
or a trusted export. Configure RTR separately for your own clients.
