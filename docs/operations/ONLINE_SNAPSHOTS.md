# Trusted online snapshot reconciliation

A running Unix daemon can optionally accept complete source snapshots through a
private Unix socket. This is intended for trusted operator refresh tools. Public
HTTP and WHOIS do not expose the control protocol.

Add these top-level configuration fields and validate with `config check`:

```toml
snapshot_control_socket = "/run/rust-irrd/snapshot.sock"
snapshot_control_reserve_bytes = 2147483648
```

The socket directory must be owned privately with mode 0700. The daemon creates
a mode-0600 socket and accepts only its own UID or root. A live existing socket
is preserved. Recovery removes an existing socket only when its private owner,
mode, inode and refused connection prove it is an abandoned local endpoint.
Existing regular files and symlinks are rejected.

Give the service a private disk-backed scratch directory through systemd:

```ini
[Service]
RuntimeDirectory=rust-irrd
RuntimeDirectoryMode=0700
StateDirectory=rust-irrd-snapshot-scratch
StateDirectoryMode=0700
Environment=TMPDIR=/var/lib/rust-irrd-snapshot-scratch
```

On distributions with tmpfs `/tmp`, use an actual disk filesystem for TMPDIR.
Snapshot payloads and the bounded identity index can be large; tmpfs memory is
charged to the service cgroup. Production units clean only owned `.tmp*` files
in this dedicated directory before a new daemon starts. Never point that cleanup
at a registry or general-purpose directory.

Submit a normalized complete source snapshot using the same configuration:

```sh
rust-irrd --config /etc/rust-irrd/irrd.toml source reconcile-snapshot \
  --source APNIC --file /private-staging/APNIC.rpsl --timeout-seconds 7200
```

The source must be configured, non-authoritative and absent from scheduled
NRTMv3 mirrors. Stored NRTMv3/filter or NRTMv4 state also prevents reconciliation.
The control transport stages bounded bytes, verifies their SHA256, and checks
free space on both the actual database filesystem and the scratch filesystem.
Parsing, duplicate detection, object/index changes and deletion of absent
identities complete in one durable transaction. Any pre-commit failure or
cancellation rolls back that source. Unchanged object text and indexes remain
unchanged; existing MVCC query views continue to read their committed snapshots.

The returned JSON contains `ok`, `source`, `sha256`, `objects`, `inserted`,
`modified`, `deleted` and `unchanged`. Replaying the same complete file is safe
when a committed reply was lost. A disconnected client can have an uncertain
commit result, so refresh metadata should be published only after a matching
successful response or an idempotent retry.

The transport enforces the configured snapshot byte limit and a maximum two-hour
operation deadline. Reconciliation additionally caps identity count at ten
million, aggregate identity bytes at 512 MiB and changed object text at 1 GiB.
These bounds fail atomically. The operator's acquisition workflow must establish
publisher provenance and full source/class coverage before submission. A valid
hash or successful parser alone cannot establish publication completeness.

For an offline snapshot-only source, `import snapshot --reconcile` uses the
same unchanged-record reconciliation. Ordinary `import snapshot` retains its
existing explicit replacement semantics. Large rebaselines and format changes
should be prepared and verified on an inactive registry with adequate space.
The production Python workflow and provider rules are maintained with the
website deployment tools in `tools/live-service/REFRESH.md`.

## Bounded offline same-serial mirror correction

A filtered NRTMv3 mirror can require a narrowly proven correction when its
snapshot at the committed serial omitted an operation. Stop the daemon and
preserve a rollback copy first. Independently prove the complete input snapshot,
exact cursor namespace and discrepancy; this is not a journal-gap recovery mode.

```sh
rust-irrd --config /etc/rust-irrd/irrd.toml import snapshot \
  --source SOURCE --file /private-staging/source.rpsl --reconcile \
  --repair-nrtm3-serial SERIAL --repair-max-changes 1 \
  --acknowledge-same-serial-repair
```

All flags are required together. The command opens an existing registry, derives
retained classes from the configured mirror, and requires an exact transactional
match of committed serial and pinned filter. Authoritative, NRTMv4 and downstream
journal sources are excluded. The serial and filter remain unchanged; inserted,
modified and deleted objects share the explicit budget of 1–4096 changes. Any
stale cursor, policy mismatch, invalid or incomplete input, or exceeded budget
rolls back the whole correction. The result reports mutation counts and the
unchanged `repaired_serial`. Verify the registry and expected object before
restarting. Routine online snapshot control continues to reject mirrored sources.
