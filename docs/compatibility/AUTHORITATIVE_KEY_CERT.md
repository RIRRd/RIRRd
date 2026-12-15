# Authoritative OpenPGP public keys

Development builds accept `key-cert` objects through the same local CLI and
opt-in loopback HTTP interfaces as other [authoritative submissions](../../README.md#authoritative-submissions).
The tagged beta.5 release predates this feature. Public query endpoints and
mirror imports do not acquire write access.

## Registering a key

Use the ASCII-armored export of one public key. Start the record with
`key-cert: PGPKEY-` followed by the final eight hexadecimal digits of its v4
fingerprint. Put one line of the export in each `certif:` field. Preserve the
blank separator as an empty `certif:` line. RPSL continuations and comma-separated
armor lines are also accepted. Include `mnt-by` and `source`. Optional `admin-c`
and `tech-c` must refer to existing or simultaneously submitted contacts in
the same source. The record may include `remarks`, `notify` and `changed`.

Authenticate creation against a proposed maintainer. Replacement requires a
valid maintainer of the previous record and of the proposed record. RIRRd
recomputes the full fingerprint from the stored public key and compares it to
the proposed primary key's fingerprint. Matching short IDs or supplied
`fingerpr` fields alone cannot authorize replacement. Changes such as an
additional certified user ID or encryption subkey retain the primary key.
Register a new primary under its own ID.

Deletion authenticates against a stored maintainer. A record with just the
key name and source suffices, including for expired keys or historical imports
that the current parser cannot read. If a certificate is supplied on deletion,
it must pass the same checks. Identity comparison against an existing key
applies while that record exists. There is no permanent reservation of a deleted
short ID. Use the full verified fingerprint for comparisons outside the registry.

## What the validator checks

- Expensive OpenPGP parsing and signature verification run after maintainer
  authentication. The batch can contain up to four key operations. Each record
  has the ordinary 64 KiB object limit before and after rendering.
- Each `certif` input contains one v4 armored public key of at most 16 KiB
  decoded. A supplied armor checksum must match. Compressed, partial-length,
  secret-key, unsupported, additional and silently discarded packets fail.
- The supported profile requires one to four signed UTF-8 user IDs, each at
  most 256 bytes, and allows up to four bound public subkeys. Each ID or subkey
  has exactly one v4 binding signature with SHA-256, SHA-384 or SHA-512.
  Revocations, third-party certifications, multiple historical bindings, photo
  attributes and v6 keys are outside this profile. A key exported with extra
  signatures may therefore be rejected even if GnuPG can import it.
- Supported primary algorithms are RSA (2048–4096 bits), ECDSA, legacy EdDSA
  and Ed25519. Subkeys may also use ECDH or X25519. The validator checks
  creation times, declared key and binding expiry, issuer consistency,
  cryptographic user certifications and subkey bindings. It rejects user IDs
  that could change RPSL framing or conceal text with direction controls.
- RIRRd writes `method: PGP`, one `owner` per verified user ID, the grouped
  40-digit `fingerpr` and normalized public armor. The same generated data
  reaches storage and the public journal. A failing record aborts the whole
  transaction, including audit history and serial changes.

A valid self-signature binds a user ID to the submitted key. It does not
establish the human owner's identity or prove the submitter holds the private
key. [Detached CLI signatures](SIGNED_CLI_UPDATES.md) require a separate operator
delegation. RIRRd does not authenticate unsigned requests by ID, fetch
revocations, maintain a keyring or accept private keys. The
service never invokes GnuPG. Do not submit private material or private contact
details. Registered fields can be publicly visible.

## Reference and tests

The [IRRd 4.5.4 key-cert implementation](https://github.com/irrdnet/irrd/blob/8e8080dab744a348b7d0e6efcb53f403301dd075/irrd/rpsl/rpsl_objects.py#L338-L434)
defines the short identity, generated metadata and one-key behavior. RIRRd
uses an in-process Rust [rPGP revision](https://github.com/rpgp/rpgp/tree/eb05aadd5744d8e633cdffa7c34293e7fb99a147)
with RustCrypto RSA 0.10. See the project's
[security history](https://github.com/rpgp/rpgp/blob/eb05aadd5744d8e633cdffa7c34293e7fb99a147/docs/SECURITY_STATUS.md).
Previous library audits do not cover this exact integration.

The [synthetic fixture](../../tests/fixtures/key-cert-public.json) contains
only public GnuPG exports. It includes an Ed25519 key before and after adding
a second identity and a cv25519 subkey, an independent RSA key and a one-day
expired key. No private fixture contents or keyrings are needed.

```sh
cargo test --locked key_cert
python3 tools/oracle/check_key_cert.py
```

The Python check reuses a previously built [oracle image](../../tools/oracle/README.md).
Set `IRRD_ORACLE_VERSION` to `4.5.4` or `4.5.6` and pass `--image` if the
selected image has a different name. The check runs in a network-isolated,
read-only container with an ephemeral GnuPG home. Both pinned releases accept
the same three public exports, generate the expected owners, method and
fingerprints and reject both incorrect names. This compares parser behavior.
Separate Rust tests cover CLI and HTTP authorization, transfer, deletion,
tampering, invalid packet lengths, secret packets, expiry and batch rollback.
