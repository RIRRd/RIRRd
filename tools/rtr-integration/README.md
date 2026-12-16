# Native RTR interoperability with BIRD

This lab starts one RIRRd server and an independent BIRD process with three
simultaneous RPKI-to-Router clients. It checks the validation tables that BIRD
actually imports and asks BIRD's own `roa_check` function to evaluate synthetic
prefixes. The fixture contains documentation prefixes and ASNs only.

## Run on Linux

Use a Linux daemon binary built for the container architecture and a local
`rirrd-router-tools:local` image from [the router lab](../router-integration/Dockerfile).
The test runner never pulls images. If needed, build the prerequisites separately
from the repository root.

```sh
cargo build --locked
docker build -t rirrd-router-tools:local tools/router-integration
```

Run the test from the repository root.

```sh
tools/rtr-integration/run.sh target/debug/rust-irrd
```

The runner mounts only the binary and the test script, both read-only. It
uses UID and GID 65534, drops all capabilities, disables privilege escalation,
and runs in a network-none container with a read-only root and a temporary
64 MiB filesystem. The limits are one CPU, 380 MiB of memory and 64 processes.
No ports are published. BIRD has only validation channels and a private
control socket. The lab uses loopback and has no kernel routing protocol,
BGP peers, real routes, public repositories or access to a registry store.

The synthetic clients poll every five seconds. This keeps the 12-second
expiry exercise independent of the one-minute Serial Notify limit in
[RFC 6810](https://www.rfc-editor.org/rfc/rfc6810#section-6.2) and
[RFC 8210](https://www.rfc-editor.org/rfc/rfc8210#section-8.2).
The production reader keeps the normal RTR intervals.

## What a pass means

1. BIRD establishes RTR versions 0, 1 and 2 separately and imports IPv4 and
   IPv6 authorizations. Version 2 also imports provider lists, including the
   zero-provider declaration.
2. Replacing the export changes the v4 prefix, v6 origin and maximum length,
   updates one provider list and withdraws another. All clients advance their
   serials while retaining their original session IDs.
3. A malformed replacement leaves the last good data available. When one
   authorization expires, BIRD loses that IPv4 authorization while retaining
   the IPv6 and provider records.
4. A fresh BIRD process resets all three clients against the same server and
   receives the surviving records.

The checks exercise valid, invalid-origin, excessive-length and unknown
answers. They cover RTR consumption of a local synthetic publication.
Repository signatures, public network performance and BGP path validation
are outside this test.

The runner was exercised with BIRD 2.17.5. It needs `bird` and `birdc` with
RTR version 2 and ASPA support. See the RPKI section of the
[BIRD 2.17 guide](https://bird.nic.cz/doc/bird-2.17.1.html) for channel options.
Allow about 20 seconds for the deliberate expiration and process restart.
