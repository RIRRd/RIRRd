# Private operator portal

An authoritative node can expose an additional **loopback-only** control
plane. Its browser UI and API are absent from the WHOIS, public GraphQL and
dashboard listeners. Running the normal server command leaves it disabled.
Use a dedicated trusted operator host. An account can authorize changes to
real routing policy.

## Start a private instance

1. Provision a private registry, source and administrator as described in
   [Local operator accounts](LOCAL_ACCOUNTS.md). Initialize the account
   directory with the CLI before starting the service. Protect its backup
   alongside the registry. Never include it in a public snapshot.
2. Enable authoritative HTTP updates on a private loopback address, with
   public query mode off. Keep the account port separate. The following
   fragment assumes an existing database and source named TEST.

~~~toml
authoritative_sources = ["TEST"]
http_listen = "127.0.0.1:8080"
http_authoritative_updates = true

[accounts]
directory = "/var/lib/rirrd-private/accounts"
~~~

3. As the service user, create a private verification queue separate from
   the registry, incoming mail and account storage. Use trusted directories,
   local advisory locking and atomic file replacement. Restrict Windows ACLs
   equivalently if evaluating outside Linux.

~~~sh
umask 077
mkdir -m 700 /var/lib/rirrd-private/verification
rust-irrd --config /etc/rirrd-private/irrd.toml server \
  --account-listen 127.0.0.1:9480 \
  --account-outbox /var/lib/rirrd-private/verification
~~~

Open **http://127.0.0.1:9480/** directly from the trusted desktop. Use the exact
numeric host and port. Do not publish this listener, proxy it, forward it from
an untrusted host or share a browser profile with untrusted extensions.
Loopback HTTP has no TLS. Local applications on the same host are inside the
operator trust boundary.

A failed enrollment consumes the signed challenge. An unexpired invitation
can still be used with a fresh challenge after correcting the password or
choosing a unique key. Attempt limits apply across browser sessions.
Committing the account consumes the invitation.

## Retire a source

Before removing a source from the authoritative configuration, inventory its
delegations and revoke access that is no longer required. Existing links can
remain visible for review and revocation. While the source is absent, the
portal refuses to prepare or commit signed writes, delegate or issue tokens
for it. Recheck all retained grants before enabling the source again.

## Deliver verification codes

The portal writes short-lived messages to private files. It has no SMTP
client of its own. Configure the separate mail worker only after approving a
trusted loopback relay, its sender, recipients, logging and delivery policy.
Replace the reserved example sender with the relay's approved address.

~~~sh
rust-irrd mail-deliver --outbox /var/lib/rirrd-private/verification \
  --relay 127.0.0.1:2525 --from operators@example.invalid --interval 15
~~~

The worker can deliver actual mail. For a test, use the in-memory capture
exercise below. Never post a queue file or code in logs or support requests.
The queue contains plaintext one-time codes until expiry or delivery. Keep
the service user and directory private, exclude it from backups and monitor
queue age. Check uncertain delivery at the relay before retrying.

## Register and sign in

Choose one of two invitation methods. Both require an administrator's
password and fresh signature, the recipient's proof of key possession and
a new operator password. Both expire after 15 minutes. Cancellation, use
and server restart invalidate the invitation. New accounts have no grants
or tokens. A failed proof consumes the challenge. Prepare a new one to retry.

**Without email**, have the recipient generate their own P-256 key and
send only the public SPKI PEM. Verify their identity and compare the
SHA-256 fingerprint of the canonical public PEM over a separate trusted
channel. The administrator chooses **Operators → Invite by key**, enters
the verified name and key, checks the fingerprint and signs `invite_key`.
The recipient chooses **Join → Approved public key**, enters the same name
and public key, signs `enroll_key` with the matching private key and sets a
password. A different key or a mailbox code cannot complete this invitation.
This records no verified mailbox and needs no running delivery process.
Keep the private outbox directory configured. Store independent key backups.
Without a verified address, use the offline administrator reset procedure
for recovery. The sole administrator needs a separate recovery plan.

**With a configured relay**, the administrator can instead choose
**Operators → Invite operator**. The recipient selects **Join → Email code**
and supplies the invited name, a new public key, a signed enrollment proof,
the single-use code delivered to that address and a new password.

Keep the private key on a separate signer. Download the challenge and review
the instance, operator, revision and action. Sign the exact bytes, preserving
line endings and the final newline. Use ECDSA over SHA-256 with a DER
signature. For example, on the signing device run

~~~sh
openssl dgst -sha256 -sign operator-key.pem -out proof.der challenge.txt
~~~

Return only the signature. Do not upload a private key, certificate bundle,
armored signature or raw concatenated signature integers. Every challenge
expires after five minutes. Starting another operation replaces the pending
one. A failed completion consumes that challenge. Prepare a fresh one after
any concurrent account change or failed verification.

**Sign in** requires the operator's password and fresh signature. Session
proof rotates on login. The browser uses a host-only HttpOnly SameSite cookie
and an independent random anti-CSRF value in tab storage. Protected requests
require both, the exact Origin and JSON. Private responses are marked
no-store. Sign out explicitly when done. The portal expires sessions after
ten idle minutes or thirty minutes total. A restart discards every session.

## Submit a registry object

Choose **Edit object** on your own maintainer grant, select a permitted
operation and enter one complete RPSL record. No password, inline control
metadata or auth attribute belongs in the record. Use a separate maintainer
procedure for credentials. The request including its JSON representation
must fit 8 KiB. Select **Modify** or **Delete**, choose the object class, enter the exact
primary key and select **Load object**. A lookup requires the operator's
own active grant, matching operation and class, an unchanged maintainer
binding and a record maintained by that maintainer. The source comes from
the grant. The lookup does not serve credentials or key certificates.

A loaded object retains the source serial from the same read transaction.
Any intervening write to that source requires reloading and reviewing the
new record before signing. A delete uses the original text, with editing
disabled. A manually pasted edit has no earlier read version to compare.
Confirm the exact
object, operation, grant and source serial on the signing device.

The server rechecks the enrollment, parent grant, scope, maintainer binding,
current serial and registry policy. A concurrent registry change invalidates
a prepared signature. Refresh, inspect the latest object and prepare a new
challenge. A successful edit uses the same atomic audit, journal and
configured notification path as scoped HTTP writes. No bearer token is
created by the editor.

## Manage access and recover

- An administrator uses **Link maintainer** to select the owner, source,
  allowed object classes, operations and expiration. Supply the existing
  maintainer password as well as the operator proof. The portal reads the
  same database as the running writer. A changed maintainer, a source
  rebase or a link outside retained journal history requires a fresh link.
- A direct holder can **Delegate** a narrower grant. The receiving operator
  must already exist. Delegation is one level deep. Grant holders can
  **Issue token** for a subset of their authority for at most 90 days.
  Save the displayed UUID immediately in a secret manager. Only its digest
  and separate management identifier persist.
- **Tokens** allows immediate revocation. Revoking a parent removes its
  dependents. Newly issued tokens work on the private HTTP submission API.
  They cannot manage a maintainer, change a key certificate or sign in to
  the portal. Read the [account scope and renewal rules](LOCAL_ACCOUNTS.md).
- Existing CLI operators should set a verified recovery address under
  **Security**. A password recovery requires the original signing key and
  a second code sent only to the verified address. Use the same tab. The
  code expires with its five-minute challenge. Entering a new password
  removes the holder's grants, dependent delegations and tokens. Verify the
  replacement credentials before re-linking maintainers.
- For a lost signing key, verify the operator independently and use the
  administrator-signed CLI reset. A peer cannot reset the administrator.
  Safeguard the administrator's separate signing device and tested
  recovery material before onboarding users.
- CLI and browser operations share the account file and permission checks.
  A verified email and a session revocation marker can add optional fields
  to existing account records. Older strict readers may reject those files.
  Before downgrading, stop writers, preserve a consistent backup and
  reconcile any later revocations. Restoring old credentials can revive
  access. Revoke those credentials before allowing writes.

The process limits the portal to 16 accepted connections, a 15-second socket
lifetime, 16 KiB request bodies, one blocking operation, 64 sessions, 48
challenge starts per minute and 12 per operator per minute. Mail generation
is limited to 48 messages per hour and one per destination per minute.
Rate counters are local to the process. Review the server clock before use.

## Repeat the local browser check

On Linux with Chromium, OpenSSL, Python 3 and libxcrypt, use an unprivileged
disposable test environment. The browser helper disables Chromium sandboxing.
The fixture creates its own credentials and registry, binds only loopback,
captures email in memory and never reads an operator outbox.

~~~sh
python3 -B tools/check_account_portal.py \
  --binary target/release/rust-irrd --browser /usr/bin/chromium
~~~

The check exercises sign-in, host and origin rejection, CSRF, invitation,
mail handoff and duplicate suppression, delegation, real HTTP submissions,
immediate revocation, restart, password recovery and credential redaction.
Use the optional `--screenshots` argument with a new private directory to
inspect the synthetic layouts. The [IRRd token comparison](../../tools/oracle/check_account_tokens.py)
checks the upstream API credential profile independently. This portal has its
own authentication protocol and browser interface.


To exercise key invitations and signed changes on a disposable node without
any delivery process, run the following after building a release executable.

~~~sh
python3 -B tools/check_account_portal.py --key-only --binary target/release/rust-irrd
~~~

This covers password and key authentication, delegation, a scoped token,
a concurrent change, restart, edit, deletion, protected names and revocation.
