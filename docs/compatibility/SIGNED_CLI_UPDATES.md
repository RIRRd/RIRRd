# Detached OpenPGP signatures for offline changes

Beta.6 provides an opt-in `signed-update` command. It accepts one
RPSL record and one detached binary signature. Only a separately authorized
maintainer can use a registered key. The normal password-based `update` command,
HTTP handlers and public query interfaces are independent. A separate
[offline signed mail command](OFFLINE_SIGNED_MAIL.md) can reuse explicitly
mail-enabled delegations. Existing
databases need no migration and no additional storage tables.

[IRRd's e-mail submission workflow](https://irrd.readthedocs.io/en/v4.5.4/users/database-changes/#submitting-over-e-mail)
allows PGP/MIME and inline signatures with mixed authentication. RIRRd instead
defines this narrow offline request format. An upstream e-mail or a signed bare
RPSL record cannot be submitted to this command.

## Authorize a signing key

1. Register a [public key-cert](AUTHORITATIVE_KEY_CERT.md) using a normal
   password-authenticated update. Use a dedicated signing-capable v4 primary
   key and exactly one owning maintainer. Keep private keys on the signer's
   workstation.
2. Confirm the complete primary fingerprint with the maintainer independently.
   Immediately after committing the key as the only change, read `local_serial`
   from `rust-irrd source status --source EXAMPLE`. This is the key registration
   serial, distinct from the audit sequence or an upstream mirror serial.
3. Generate a fresh 128-bit context for this grant and installation. For example,
   run `openssl rand -hex 16 | tr 'a-f' 'A-F'`. Add a delegation to the local
   TOML configuration. Replace both placeholders and the example serial. Keep
   write access to configuration and the database limited to trusted operators.

```toml
[[signed_cli_delegations]]
source = "EXAMPLE"
maintainer = "EXAMPLE-MNT"
fingerprint = "<40 uppercase hex digits without spaces>"
context = "<32 random uppercase hex digits>"
key_serial = 45
```

A source must already be authoritative. The list defaults to empty and allows
at most 32 entries. Contexts must be unique. A source and fingerprint pair can
appear only once. Registration alone grants no signing authority. The grant
authorizes the named maintainer for ordinary objects in that source. A signed
operation cannot create, change or delete a `mntner` or `key-cert`.

## Use the PGPKEY lines of a maintainer

IRRd accepts a signature from any key named in `auth: PGPKEY-xxxxxxxx`. RIRRd
can do the same for the `signed-update` command, without a delegation for each
maintainer. This suits maintainers and key-certs restored from an IRRd export.
It is off by default. Add one table for each source, with a fresh context:

```toml
[pgpkey_auth.EXAMPLE]
context = "<32 random uppercase hex digits>"
```

The signer uses the request format below with `key-serial: 0`. A request is
accepted when, in the current registry:

- the maintainer it names lists `PGPKEY-` and the last eight digits of the
  signed fingerprint in `auth`;
- that key-cert is in the same source, matches the full fingerprint and passes
  the checks below; and
- that maintainer is the only `mnt-by` of the key-cert.

The last rule is stricter than IRRd. Eight digits can be matched by a different
key in minutes, so anyone else who maintains the key-cert could replace the key
behind them. Current serial, context, age and signature checks are the same as
for a delegation. IRRd accepts a bare signed e-mail, which can be replayed;
RIRRd does not, so signers must adopt this request format. Signed mail still
needs a delegation, and a signature cannot change a `mntner` or `key-cert`.

While the table is set, password-authenticated maintainer updates may contain
`auth: PGPKEY-` lines. Removing the line, the key-cert or the table revokes the
key at once. Replace the context after restoring an older database.

## Sign and apply

Read the current `local_serial` for the source before signing. In this example
the key was registered at 45 and the last committed change is 48. Create a
UTF-8 file named `request.txt` using the exact case, spaces, header order and
one blank separator shown below. Use LF line endings and a final LF. The
payload must fit both the 64 KiB authoritative record limit and the configured
snapshot byte limit. Do not compress the file.

```text
RIRRd-Signed-Update-v1
context: <same 32 uppercase hex digits>
source: EXAMPLE
maintainer: EXAMPLE-MNT
fingerprint: <same 40 uppercase hex digits>
key-serial: 45
action: upsert
serial: 48

route: 192.0.2.0/24
origin: AS64496
mnt-by: EXAMPLE-MNT
source: EXAMPLE
```

On the signing workstation, set `FINGERPRINT` to the full primary fingerprint
and create a detached binary signature. The final exclamation mark asks
GnuPG to select that exact primary key.

```sh
gpg --local-user "$FINGERPRINT"'!' --digest-algo SHA256 --detach-sign --output request.sig request.txt
```

On the registry host, stop the local server before direct database writes.
Apply the exact request with its signature.

```sh
rust-irrd signed-update --source EXAMPLE --file request.txt --signature request.sig
```

For deletion use `action: delete`, sign a fresh request with the new current
serial and pass `--delete` as well. A mismatch fails. The command never reads
stdin for credentials and never falls back to passwords. Invalid or stale
signatures and policy failures leave the journal and serial unchanged.

## Verification and replay protection

The supported signature contains one fixed-length binary OpenPGP v4 signature
packet of at most 1024 bytes using SHA-256, SHA-384 or SHA-512. The two hashed
subpackets must identify the full [issuer fingerprint](https://www.rfc-editor.org/rfc/rfc9580.html#section-5.2.3.35)
and creation time. An optional unhashed issuer key ID must agree. Signing
subkeys, embedded keys, additional packets, notation fields, armored signatures
and line-ending normalization are excluded. At verification time the signature
must be at most 300 seconds old, no earlier than the latest source change and
no later than the registry clock. Synchronize both clocks.

The writer checks the source serial, key registration journal entry and intervening
audit records in the same transaction that will commit the change. It verifies
the stored public key's bindings, signing flags, expiration, full fingerprint
and sole maintainer before checking the detached signature over **all file
bytes**. The normal authorization path still checks previous and proposed
owners, parent allocations, strong references, deleted names, scope and any
required RPKI admission. A single signature cannot satisfy two required,
different maintainers.

Every successful write advances the source serial. Resubmission and competing
requests for that same serial fail. If the registry has advanced, review the
new state and sign again. A failed request remains usable only while its
signature and serial are valid.

## Revocation and recovery

- Remove the delegation to revoke it. RIRRd does not poll OpenPGP revocation
  services. [Optional local primary revocation](AUTHORITATIVE_KEY_CERT.md#persistent-identity-and-local-primary-revocation) permanently retires a registered key. Never reuse a context after revocation or on a cloned installation.
- Updating or deleting the key or maintainer invalidates the grant, even if
  the original key is later registered again. An authoritative snapshot rebase
  clears the required journal anchor. Only registrations in the current
  4096-operation journal window qualify. After expiry or a legitimate change,
  authenticate a fresh key registration with the ordinary command and issue a
  new grant with its new serial and fresh context.
- **Before restoring an older whole database, remove all signing grants.**
  A backup can roll back both the journal and serial. Follow the
  [serial-floor recovery steps](../RUNBOOK.md#offline-nrtmv3-mirroring),
  register again and provision new contexts before re-enabling signed requests.
  The database alone cannot detect rollback of its own backup together with
  an old configuration. Do not run two independent writers with the same grant.

Run `cargo test --locked --test authoritative_allocations signed_cli` for
the lifecycle and rejection tests. They create ephemeral signing keys in the
test process and pass only public data and detached signatures to the registry.

For an independent signer, run the following after building the release binary
and the [pinned oracle image](../../tools/oracle/README.md).

```sh
python3 tools/oracle/check_signed_cli.py
```

Use `--binary` or `--image` for alternate local names. GnuPG generates and
uses a disposable Ed25519 key in a network-isolated container with a temporary
keyring. The check submits public key registration, signed route creation and
deletion to a temporary local database. It checks tampering, replay and the
final serial. This exercises the GnuPG signature format independently of the
Rust signing fixtures.
