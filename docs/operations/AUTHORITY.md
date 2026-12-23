# Running a private authority on Linux

A write deployment owns one authoritative database, a separate account
directory, its Maildir and two private outboxes. Use separate listeners and
a separate service identity from public mirrors. Keep external SMTP and
public HTTP writes off during qualification. The public dashboard stays
read-only.

For a first human operator, follow the [separate private pilot](OPERATOR_PILOT.md)
with a fresh ACL, encrypted workstation signing key and either a key invitation or verified mailbox.

## Commission the TEST profile

1. Select a dedicated service account without a login shell. Check the
   [example unit](../../examples/authority/rirrd-authority-dev.service)
   and [configuration](../../examples/authority/irrd.toml). They bind only
   IPv4 loopback, use a synthetic TEST source and route no messages to
   the Internet. The unit enables password mail for a controlled test only.
   Provision a separate signing delegation before removing that exception.
2. Put the verified executable at the absolute path in the unit. Keep it
   and the unit root-owned. Under /etc create the specified private config
   directory, readable only by root and the service group. Give the service
   identity private read access to its two distinct single-link mode 0600
   bcrypt files. Use the [override procedure](AUTHORITATIVE_OVERRIDE.md)
   twice with independent randomly chosen secrets. The suspension proof and
   the ordinary operator proof confer different powers. Neither belongs
   in TOML, process arguments, logs, email or the tested maintainer.
3. In the unit's state directory create acl, verification, notices, inbox
   and the inbox subdirectories tmp, new and cur. Give the service account
   ownership of this state with mode 0700. Set umask 077 and use trusted
   local parent directories. Never point this service at a public generation.
4. As the service identity, load a private TEST export and verify it. Use
   [writer migration](../compatibility/WRITER_MIGRATION.md) for serial floors
   and [permission inventory](../compatibility/ACCOUNT_MIGRATION.md) before
   any real transfer. Initialize the first operator with an independently
   held signing key. Provide the password only through protected stdin.
   Run the following with the service account's environment.

~~~sh
bin=/usr/local/libexec/rirrd-authority-dev
conf=/etc/rirrd-authority-dev/irrd.toml
"$bin" --config "$conf" config check
"$bin" --config "$conf" import snapshot --source TEST --authoritative-restore --file "$SEED"
"$bin" --config "$conf" database verify
"$bin" --config "$conf" account init --user admin --public-key "$PUBLIC_KEY" < "$PASSWORD_FILE"
~~~

5. Install the unit, verify it with systemd-analyze, reload systemd and
   start the unit manually. Keep it disabled at boot until recovery and
   mail policy are approved. Confirm only 127.0.0.1 ports 19843 (WHOIS),
   19880 (registry HTTP) and 19881 (accounts) belong to this process.
   No public proxy should point to these ports. On a trusted development
   workstation, an SSH forward must preserve the exact browser origin.

~~~sh
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:19881:127.0.0.1:19881 "$DEV_SSH"
~~~

Open http://127.0.0.1:19881/ in a dedicated trusted browser profile.
Keep the P-256 private key on the signer. Follow the
[operator portal procedure](../compatibility/ACCOUNT_PORTAL.md) for proof,
verified email, enrollment and revocation. A mailbox code alone cannot reset
a password. Loss of the signing key requires a separately authorized reset.

## Suspension and restoration

Enable only with the separate --suspension-hash-file option. Use a direct
local client, application/json and no forwarded headers, browser cookies
or URL parameters. POST a JSON object to /v1/suspension/ with an override
string and an objects array. Each entry contains source, mntner and
request_type. The accepted actions are suspend and reactivate.
DELETE accepts the same explicit request body. Supply the secret in memory,
never in an argument. This example runs on the authority host.

~~~python
import getpass, http.client, json
body = {"override": getpass.getpass("Suspension proof "),
        "objects": [{"source": "TEST", "mntner": "LAB-MNT", "request_type": "suspend"}]}
client = http.client.HTTPConnection("127.0.0.1", 19880, timeout=20)
client.request("POST", "/v1/suspension/", json.dumps(body), {"Content-Type": "application/json"})
response = client.getresponse()
print(response.status, response.read().decode())
~~~

Check summary and per-maintainer changed, skipped and serial fields.
A single-source batch of up to 32 requests commits atomically. Invalid
credentials return HTTP 403. A conflicting operation returns HTTP 409.
The archive and a single request are bounded to 100,000 records and
128 MiB. A multi-operation batch can reach its scan budget sooner.
The archive contains sensitive originals and is excluded from public
exports. Keep a private full backup before changing state.

### HTTP submission reports

`/v1/submit/` answers HTTP 200 with IRRd's report shape. A batch covers
one source and is atomic, where IRRd decides each object separately: one
rejected object fails every line, and `successful` is all or nothing.
Each line carries `object_class`, `rpsl_pk` and one fixed `error_messages`
entry:

| Message | Meaning |
| --- | --- |
| `object failed syntax or schema validation` | This object's own text is unparsable or outside its class schema. |
| `all objects in a submission must use one source` | This object names a different source from the first. |
| `not applied: another object in this atomic submission was rejected` | This object passed the checks above. |
| `submission rejected` | Authorization, references, protected names, scope, RPKI, limits or an unwritable source. The cause is not disclosed. |

`type` is `create` or `modify` for a rejected POST, taken from the public
view, so `failed_create`, `failed_modify` and `failed_delete` sum to
`failed`. It is null for an unparsable object, mixed sources, an
unwritable source or a refused override, and for a rejected POST that
arrives while another submission holds the single write slot. As in IRRd
such objects are in no breakdown. `submitted_object_text` and `new_object_text` are set
only for accepted creates and modifies and use the public rendering, without
credentials. Rejected text is never echoed. `new_object_text` is null for
`key-cert`, whose generated attributes are added at commit. Malformed JSON,
an invalid credential shape, inline metadata and size limits return HTTP 400.

#### Accept part of a submission

With `http_partial_submissions = true`, `/v1/submit/` decides each object
separately, as IRRd does. The accepted objects are committed together in one
transaction, and the others are reported. It is off by default, needs
`http_authoritative_updates` and a restart, and does not apply to signed
e-mail or the command line.

An object is also refused if it needs one which was refused, such as a new
contact. Of two objects with the same identity only the first is considered,
also when it is refused itself. A deletion is refused if an object which still refers to it stays.
Objects of another source than the first are refused; IRRd accepts several
sources. An object which is identical to the stored one is recorded as a
change; IRRd skips it.

In this mode refused objects also report these reasons:

- `authorization failed, or the object to delete does not exist`
- `object still has strong references`
- `referenced maintainer does not exist`, `referenced contact does not exist`
- `new maintainers require operator provisioning`
- `no covering AS-block in this source`
- `parent object would be deleted by this submission`
- `duplicate authoritative object identity in submission`
- `route is outside the authoritative scope policy`
- `route conflicts with the authoritative RPKI policy`

Everything else stays `submission rejected`, such as a protected name. If the
cause does not belong to one object, such as an expired token or a key-cert
lifecycle error, the objects which are left are all refused. All tries at one
submission share the limits on password checks.

The authority preserves shared objects while another owner remains active.
Restoration uses the owners at suspension, skips occupied object identities
and reports them. Review every skip against your pre-change backup before
continuing. Restoring a route requires current scope and RPKI admission.
A failed check rolls back the whole batch. Restore each independently
suspended maintainer explicitly. An unshared dependent maintainer must
be suspended first. Suspended maintainer names, key certificate IDs and
both contact classes sharing a handle stay reserved. Resolve suspended
objects before replacing that source. Review the [upstream behavior](https://irrd.readthedocs.io/en/v4.5.4/admins/suspension/)
and run the paired suspension test for your candidate. The report is a
compact change summary. Do not assume upstream response text or error codes.

## Mail delivery and exception handling

Configure [Maildir intake](../compatibility/MAIL_INTAKE.md) separately from
outbound delivery. The daemon accepts complete messages in new after local
MTA routing. Use [PGP/MIME or inline cleartext signatures](../compatibility/OFFLINE_SIGNED_MAIL.md#signed-message-formats)
for untrusted transport. Both require explicit delegation and a signed
envelope. An unsigned From header grants no authority.
Protect unprocessed messages and account codes as secrets.

Run one supervised delivery worker per queue, as its owner, only after
validating the relay policy. The local MTA is responsible for authentication,
TLS on onward hops, DKIM, DSNs, routing and abuse controls. A loopback
acceptance confirms local custody only. Use a dedicated, monitored return
mailbox for the sender. Keep it separate from the update address. A delayed
delivery failure must go to the operator, who can reconcile it against the
relay log and receipt. Never resubmit the embedded original message.
The Exim fixture checks this by accepting two notifications, delivering one
and returning a delivery status report for a retired recipient.

For a controlled delivery test use

~~~sh
rust-irrd mail-deliver --once --outbox "$QUEUE" --from "$SENDER" --relay 127.0.0.1:2525
~~~

Omit --once for repeated scans. Use --interval 5 for short-lived verification
messages. Monitor the per-pass JSON counts, oldest queue file, free bytes
and inodes. A one-pass invocation exits unsuccessfully on held, deferred or
unreadable mail. Expired messages are discarded and counted. A fresh code
requires a new challenge.

| State | Operator action |
| --- | --- |
| accepted | Final 250 received. Keep the receipt until expiry. The worker removes the body. |
| pending | Temporary failure. Confirm relay health and let the worker retry with backoff. |
| rejected | Permanent SMTP failure. Inspect the trusted relay logs and correct policy or addressing. |
| uncertain | The relay may have accepted DATA. Reconcile by Message-ID with the relay before any retry. |
| unreadable | Preserve the queue, check ownership, links, envelope integrity and disk health. |

The receipt basename matches the queued message ID. Stop the resident worker
before a manual retry. Only after establishing that no copy was accepted,
run the one-pass command with --release and that one ID. Recheck the resulting
receipt before restarting the worker. Never delete receipts to force a retry.

## Verification and rollback

Run these on a disposable host with the pinned images from the upstream
workflow. The fixtures create their own databases, signing keys and private
mailboxes. They never use a configured production source or contact. The Exim test
builds a Debian container with the distribution MTA and no host installation.
It uses [appendfile Maildir delivery](https://www.exim.org/exim-html-current/doc/html/spec_html/ch-the_appendfile_transport.html)
and runs with only loopback networking. See the
[qualification results](../compatibility/AUTHORITY_QUALIFICATION.md).

~~~sh
cargo test --locked --test authoritative_allocations
cargo build --release --locked
bin=target/release/rust-irrd
python3 -B tools/check_authority_recovery.py --binary "$bin"
sh tools/authority-integration/run.sh "$bin"
python3 -B tools/check_account_portal.py --binary "$bin" --browser /usr/bin/chromium
python3 -B tools/oracle/check_nrtm4.py --suspension --binary "$bin" --image "$IRRD456_IMAGE"
python3 -B tools/oracle/check_mail_intake.py --binary "$bin" --image "$IRRD456_IMAGE"
python3 -B tools/oracle/check_account_migration.py --version 4.5.6 --image "$IRRD456_IMAGE"
~~~

Before cutover, freeze writes and mail delivery, preserve a coherent copy
of the registry, separate ACL, configuration, private mail state including
receipts, proofs and previous executable. Rehearse restore and native
verification in isolation. Verify journal continuity, account access,
revocations, public redaction and notification reconciliation. New stores
can contain optional write-time, suspension and mail tables that older
writers do not maintain. An older ACL reader may reject new records.
Roll back a complete matched set. Never put an older writer on the new
files or blindly replay mail after restoring a backup.
