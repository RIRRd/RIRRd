# bgpq3 interoperability lab

Run the Debian 13 amd64 bgpq3 0.1.36.1-1 client against an isolated Linux
RIRRd executable. This lab uses a private 20-object database and no upstream
connections. All prefixes are documentation space. The numeric origins are
synthetic labels that can coincide with assigned ASNs. Never deploy the output.

## Run

Use an existing local Docker image with Debian 13, Python 3.11 or newer,
coreutils and dpkg-deb. The default is the project's
[router tools image](../router-integration/Dockerfile). Set
`RIRRD_BGPQ3_IMAGE` to select a different trusted local image. The launcher
never pulls or builds images.

Supply an amd64 Linux daemon and the pinned Debian package as readable files.
The container runs as UID 65534, so it also needs execute permission on the daemon.
The following commands use Debian 13's signed package index. The download runs
once before the isolated test and does not install anything.

```sh
package_dir=$(mktemp -d)
(cd "$package_dir" && apt-get download bgpq3:amd64=0.1.36.1-1)
tools/bgpq3-integration/run.sh target/release/rust-irrd \
  "$package_dir/bgpq3_0.1.36.1-1_amd64.deb"
```

The launcher checks the archive size and the SHA-256 pinned in
[check.py](check.py) before extracting the client into tmpfs. No package hooks
run. The package includes the upstream BSD license and third-party notices in
`/usr/share/doc/bgpq3/copyright`. No client binary is vendored here.

Docker supplies just the loopback interface, no host ports, a read-only root,
no capabilities, a 45-second deadline, half a CPU, 256 MiB of memory and a
48-process limit. The test imports the two local fixtures into tmpfs. It starts
the daemon with WHOIS only, checks the client exchanges, stops the daemon and
verifies the database still contains 20 objects. All writes disappear on exit.

## What passes

Each invocation uses a fresh client and a loopback relay that forwards bytes
unchanged. The test compares every request and every reply, including payload
byte counts, and checks the resulting ordered JSON or filter tokens. A passing
run prints the candidate digest, all 40 client arguments and captured queries,
and the final object count.

| Cases | Checks |
| --- | --- |
| 1 | An unknown source gets `F Invalid source selection` and a nonzero client exit. The next valid client must succeed. |
| 26 | Thirteen JSON cases in each address family cover default and disabled pipelining, direct ASN, recursive route sets, AS-set `EXCEPT`, depth one, maximum mask length, four-byte ASN, the alternate source, both sources together, missing set, missing origin and reserved ASN. |
| 8 | BIRD, OpenBGPD, Junos and IOS prefix output in both families. |
| 5 | JSON and BIRD ASN sets, a JSON four-byte ASN set and two IOS AS-path expressions. |

The expected session starts with `!!`, `!sEXAMPLE` (or the requested source
list) and `!nbgpq3 0.1.36.1`. Valid sessions end with `!q`. The fixture exercises
recursive `!iAS100:AS-DOCS,1`, nonrecursive `!iAS100:AS-DOCS` and
`!iAS100:AS-CHILD`, `!iRS-DOCS,1`, `!iAS-LAB32,1`, `!iAS-MISSING,1` and
`!iAS-RESERVED,1`. IPv4 origin queries use `!gas` and IPv6 uses `!6as` for
AS100, AS200, AS300 and AS65552. DECOY is configured first and deliberately
shadows the same AS-set and AS100 routes to expose source-selection errors.

This bgpq3 release silently skips AS64496 even when the daemon returns it.
The reserved-ASN cases require the `AS64496` response and verify that the client
then issues no origin query and emits an empty list. Missing objects return
`D`. Every positive case requires the expected nonempty result. The checks
cover generated text only. They do not apply filters or start routing sessions.
