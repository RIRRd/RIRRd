# Offline signed mail and notification reports

An authoritative node can process one PGP/MIME or inline OpenPGP message.
`mail-update` is a local operator command with no listening socket, SMTP client,
mailbox polling, automatic replies or delivery. It writes a private JSON batch
for operator review. No notification is sent. The feature is disabled by default.

## Setup

First complete [public key registration](AUTHORITATIVE_KEY_CERT.md) and
[signing delegation](SIGNED_CLI_UPDATES.md). Add two addresses to the applicable
`[[signed_cli_delegations]]` table in the trusted configuration.

```toml
mail_from = "signer@example.invalid"
mail_to = "updates@example.invalid"
```

Both addresses are required and must differ. The operator binds this sender
and destination to the source, maintainer, context, registration serial and
primary key. Use bare addresses with ASCII letters, digits and `._+-`.
Use a fresh signing context when changing a grant. Consider enrolling keys in
[local revocation protection](AUTHORITATIVE_KEY_CERT.md#persistent-identity-and-local-primary-revocation).

Stop the server before offline database writes. Use a dedicated private local
directory on a filesystem supporting hard links. On Unix, give the directory
owner-only access. Choose a directory outside the web root and restrict backups
of this directory because batches contain mail addresses.

```sh
mkdir -m 700 /var/lib/rirrd/mail-spool
rust-irrd mail-update --source EXAMPLE --file request.eml --spool /var/lib/rirrd/mail-spool
```

For deletion the signed action must be `delete` and the operator must also
supply `--delete`. No password is read. Any mismatch rejects the file. Signed
requests cannot manage keys or maintainers.

## Signed message formats

The parser implements a bounded subset of [RFC 5322](https://www.rfc-editor.org/rfc/rfc5322)
with [PGP/MIME](https://www.rfc-editor.org/rfc/rfc3156.html#section-5)
or [OpenPGP cleartext signatures](https://www.rfc-editor.org/rfc/rfc9580.html#section-7).
Use a maximum of 96 KiB for the complete message and 4 KiB for the outer
headers. Lines use printable 7-bit ASCII, CRLF separators, up to 998 characters
and no trailing whitespace. The first six envelope fields below are mandatory
along with a single content type. Only that content type can be folded,
using a space. Extra headers, extra parts, preambles and epilogues are rejected.
The signed body contains an exact copy of the sender, destination,
date, message ID and fixed subject before the ordinary signed CLI request.

### PGP/MIME

The multipart boundary uses 1 to 70 ASCII letters, digits or `._+-`.

```text
From: signer@example.invalid
To: updates@example.invalid
Date: Wed, 16 Dec 2026 09:00:00 +0000
Message-ID: <change-48@example.invalid>
Subject: RIRRd update
MIME-Version: 1.0
Content-Type: multipart/signed; protocol="application/pgp-signature";
 micalg=pgp-sha256; boundary="example-boundary"

--example-boundary
Content-Type: text/plain; charset=utf-8
Content-Transfer-Encoding: 7bit

RIRRd-Signed-Mail-v1
from: signer@example.invalid
to: updates@example.invalid
date: Wed, 16 Dec 2026 09:00:00 +0000
message-id: <change-48@example.invalid>
subject: RIRRd update

RIRRd-Signed-Update-v1
context: <32 uppercase hex digits>
source: EXAMPLE
maintainer: EXAMPLE-MNT
fingerprint: <40 uppercase hex digits>
key-serial: 45
action: upsert
serial: 48

route: 192.0.2.0/24
origin: AS64496
mnt-by: EXAMPLE-MNT
source: EXAMPLE

--example-boundary
Content-Type: application/pgp-signature
Content-Transfer-Encoding: 7bit

-----BEGIN PGP SIGNATURE-----

<signature armor>
-----END PGP SIGNATURE-----
--example-boundary--
```

Replace all placeholders and use the current date and current local serial.
Sign the **entire first MIME part**, including both content headers, their
separator and all body bytes through the CRLF after the final source line.
The next CRLF introduces the MIME boundary and is excluded. Use exactly the
part headers above. For the signing workstation, save that first part as
`entity.txt` with canonical CRLF endings and sign using the full primary
fingerprint.

```sh
gpg --local-user "$FINGERPRINT"'!' --digest-algo SHA256 --armor --textmode --detach-sign --output entity.asc entity.txt
```

Use the resulting armored signature as the second part with CRLF line endings,
no additional armor headers and a final CRLF after the closing MIME marker.
This multipart profile accepts canonical-text and binary SHA-256 v4 signatures.
The 1024-byte binary signature limit and 300-second signature age limit apply.
Sign after the latest local source change. The verified signature creation
time controls freshness. The date header alone cannot extend the acceptance
window. All normal update rules,
including serial replay protection, owner and parent approval, strong
references, scope and required RPKI validation, still apply.

### Inline cleartext signatures

Use the same delegated signing key, fixed subject and single signed request.
No extra option is needed. On the signing workstation, save the block from
`RIRRd-Signed-Mail-v1` through the final `source` line above as `request.txt`.
Include the two blank lines separating the signed envelope, request fields
and object. End the last line with one newline. Omit the MIME part headers
and boundaries from this file. Fill in the actual addresses, current date,
new message ID, deployment context, key fingerprint and serials before signing.

```sh
gpg --local-user "$FINGERPRINT"'!' --digest-algo SHA256 --clearsign --output request.asc request.txt
```

Use these outer headers with the exact values from the signed envelope.
Append the entire `request.asc` immediately after one empty separator line.
Use CRLF throughout `request.eml` for the offline command. A local Maildir
can also deliver LF lines. Keep the final newline after the signature.

```text
From: signer@example.invalid
To: updates@example.invalid
Date: Wed, 16 Dec 2026 09:00:00 +0000
Message-ID: <change-48@example.invalid>
Subject: RIRRd update
MIME-Version: 1.0
Content-Type: text/plain; charset=utf-8
Content-Transfer-Encoding: 7bit

-----BEGIN PGP SIGNED MESSAGE-----
Hash: SHA256

RIRRd-Signed-Mail-v1
<remainder of the signed envelope and request from request.asc>
-----BEGIN PGP SIGNATURE-----

<signature armor from request.asc>
-----END PGP SIGNATURE-----
```

Use a single printable ASCII body. The optional charset can be UTF-8 or
US-ASCII. Omit the transfer encoding or use `7bit`. Only one canonical-text
v4 signature with SHA-256 is accepted. The optional legacy `Hash: SHA256`
line confers no authority. RIRRd checks the digest algorithm, issuer fingerprint
and creation time inside the signature packet against the registered primary
key. The same size, 300-second freshness, serial and admission limits apply.

The verifier removes OpenPGP dash escaping, uses CRLF between cleartext lines
and excludes the line break introducing the signature. The resulting text
supplies both the verification input and the update. Trailing spaces, tabs,
unexpected armor headers, alternate encodings, nested blocks, unsigned text
and mixed password or administrative directives cause rejection. A signature
error cannot trigger a password retry. The signed `action` decides whether
Maildir intake submits a deletion. The offline command requires `--delete`
as well. No private key is needed on the registry.

## Notification selection and recovery

The selection follows the [official IRRd notification matrix](https://irrd.readthedocs.io/en/v4.5.4/users/database-changes/#authentication-and-notification-overview)
within this profile. Every batch names the verified submitter separately.
Additional addresses are deduplicated, with up to 64 other recipients.

| Outcome | Other recipients |
| --- | --- |
| Creation succeeds | Proposed maintainers' `mnt-nfy` |
| Modification or deletion succeeds | Stored object's `notify` and existing maintainers' `mnt-nfy` |
| Creation fails owner authorization | Proposed maintainers' `upd-to` |
| Creation fails parent authorization | Parent maintainers' `upd-to` |
| Modification or deletion fails authorization | Existing maintainers' `upd-to` |
| Verified request fails schema, reference or admission checks | None |

Packets with bad signatures, stale serials, undelegated addresses or malformed
framing produce no report. The same applies to requests that fail before
verification, including an unparseable object identity. Invalid stored
notification addresses fail the operation without writing a registry change.
No caller-controlled reply or forwarding headers are honored.

The batch contains a request digest, source, class, action, result, base serial
and addresses. It omits the submitted and previous RPSL, message headers,
signature and credentials. A SHA-256 digest of the signed entity names the
batch. Only `.json` files are published. A duplicate filename cannot overwrite
an earlier request. Treat a `.pending` file as unconfirmed. The command stages
and syncs it before committing the database and publishes the successful batch
after commit. These files and the database have separate durability boundaries.
If a crash or filesystem failure leaves a pending batch, compare the source
history and current serial to the signed request before resolving it. Never
send a pending report automatically or assume that rerunning a command will
roll back an already committed registry change. Operators control spool
retention and cleanup.

## Evidence and limits

Run `cargo test --locked --test authoritative_allocations signed_mail` and
`python3 tools/oracle/check_signed_cli.py` with a local release binary and
[oracle image](../../tools/oracle/README.md). The latter uses an isolated GnuPG
signer and a separate ephemeral public-only verification keyring. The official
IRRd 4.5.4 and 4.5.6 parsers verified the PGP/MIME and cleartext examples
with GnuPG and rejected a modified route in each format.
The Rust tests cover rejection, authorization, recipient selection, rollback
on spool failure, redaction and replay. This comparison covers the MIME and
signature layer. The signed request body uses RIRRd's explicit serial and
delegation format. The separate [Maildir worker](MAIL_INTAKE.md) supports
unattended submission and a [local SMTP worker](../operations/AUTHORITY.md).
The offline command excludes mixed authentication, arbitrary MIME encodings,
upstream e-mail report formatting and outbound delivery.
