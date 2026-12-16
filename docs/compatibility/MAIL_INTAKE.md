# Local Maildir intake and maintainer notifications

The server can accept messages from a dedicated local Maildir while continuing
to answer queries. Mail and HTTP submissions use the same authoritative
transaction, authentication budgets, parent checks, RPKI policy, journal and
audit history. The local MTA is responsible for SMTP reception and envelope
routing. RIRRd opens no inbound SMTP port. All mail processing is opt-in.

## Private setup

Choose one existing physical authoritative source. Give the registry service
owner a private Maildir and a separate notification outbox on a trusted local
filesystem. The example assumes the service owner runs these commands. Keep
both directories and all backups away from the web root and public exports.

~~~sh
umask 077
mkdir -m 700 /var/lib/rirrd/incoming /var/lib/rirrd/outgoing
mkdir -m 700 /var/lib/rirrd/incoming/new /var/lib/rirrd/incoming/cur /var/lib/rirrd/incoming/tmp
~~~

Configure the local MTA to accept only the intended envelope recipient for
this mailbox. It must deliver complete files with private permissions via an
atomic move from tmp to new. Keep tmp, new and cur on one filesystem. RIRRd
must be the sole consumer. On Unix the directories require mode 0700 and
regular files should be 0600. Do not share ownership with untrusted shell
users. On Windows configure equivalent ACLs.

First configure a [signed mail delegation](OFFLINE_SIGNED_MAIL.md) with a
registered key, a unique deployment context and the exact destination mailbox.
For a source named EXAMPLE with an existing authoritative registry, run the
following command.

~~~sh
rust-irrd --config private.toml server \
  --mail-source EXAMPLE \
  --mail-inbox /var/lib/rirrd/incoming \
  --mail-recipient updates@example.invalid \
  --mail-outbox /var/lib/rirrd/outgoing
~~~

A source without a matching signed delegation requires explicit
--mail-allow-passwords. This flag enables text/plain password submissions in
addition to any configured signed ones. Passing no mail options leaves the
existing server behavior unchanged.

For notifications on private HTTP updates alone, enable
http_authoritative_updates in the configuration and supply just
--mail-source EXAMPLE and --mail-outbox /var/lib/rirrd/outgoing. With intake
also enabled, the same source receives notices for either transport. The
existing HTTP endpoint supports passwords and [scoped tokens](LOCAL_ACCOUNTS.md).
No web submission endpoint is enabled by a mail flag.

The server stages private delivery files. It never connects to a relay itself.
Only an operator-started mail-deliver worker can hand those files to the
configured loopback MTA. The older mail-update CLI writes separate review
reports. Keep those reports in their own directory.

## Input profiles

Each file is one RFC 5322 message, limited to 96 KiB, 16 KiB of top-level
headers and 998 bytes per line. LF and CRLF transport lines are accepted.
Provide a single From, To, Date and Message-ID. The To address must match the
configured mailbox. The Message-ID must be an angle-bracketed address-style
identifier. Use a new unique ID for each independent submission. Common MTA
trace headers are ignored. Duplicate control headers, reply routing, bulk
automation, attachments and ambiguous MIME structures are refused.

**Signed mail** supports [PGP/MIME](OFFLINE_SIGNED_MAIL.md#pgpmime) and
[inline OpenPGP cleartext](OFFLINE_SIGNED_MAIL.md#inline-cleartext-signatures).
Each message binds the sender and recipient, date, message ID, subject,
action, source, serial, maintainer, deployment context, key fingerprint and
one RPSL object. Wait for each successful write before signing the next
request. A signature must be at least as recent as the latest source change.
The server verifies the signed action and signature creation time.
A bad signature cannot fall back to password authentication. The original
mail-update CLI continues to enforce its explicit action and offline spool.

**Password mail** follows the [IRRd database change format](https://github.com/irrdnet/irrd/blob/v4.5.4/docs/users/database-changes.rst)
for ordinary text/plain objects. Restrict this profile to a protected mail
path. Passwords travel in cleartext in the message body and may remain in MTA
queues or backups. Possession of the password proves maintainer access. It
does not verify the sender's email identity.

- Use UTF-8 or US-ASCII text. Supported transfer encodings are 7bit, 8bit,
  quoted-printable and Base64. Use a Date no older than 24 hours and no more
  than five minutes ahead.
- Place a password line at column one, with one password per line. Passwords
  apply across the whole message. Supply at most 20, each at most 72 UTF-8 bytes.
- Separate objects with a blank line. Create or modify by supplying the new
  complete record. For deletion include a delete line with a non-empty reason
  in that object's block.
- Supply up to 32 objects from one configured source. One invalid object rejects
  the entire message. Maintainer and key-cert changes, overrides, API keys,
  suspensions, mixed authentication and mixed sources are excluded.

For [MIME transfer encoding](https://www.rfc-editor.org/rfc/rfc2045#section-6),
the consumer decodes only the single text/plain entity and only once. Use at
most 76 ASCII characters per encoded line. Base64 uses the standard padded
alphabet with breaks between four-character groups. Quoted-printable supports
uppercase hexadecimal escapes and soft line breaks. Encode trailing spaces
and tabs, and keep hard line breaks literal. Invalid padding, hidden control
bytes, duplicate transfer headers and incomplete escapes reject the message.
The same size, character, source and authorization checks apply after decoding.
These encodings provide no confidentiality. Neither signed profile accepts
encoded outer bodies. The multipart profile retains its exact signed entity.
Inline signatures use the OpenPGP canonical text and reject trailing whitespace.
Both are available without enabling password mail.

Example body with two independent changes in one atomic submission. Replace
the placeholder through a protected sender and use existing authorized records.

~~~text
password: <maintainer-password>

person: Example Operator
address: Documentation Road
phone: +1 202 555 0100
e-mail: operator@example.invalid
nic-hdl: EXAMPLE1-EXAMPLE
mnt-by: EXAMPLE-MNT
source: EXAMPLE

person: Former Operator
nic-hdl: EXAMPLE2-EXAMPLE
source: EXAMPLE
delete: Contact retired
~~~

## Who receives a notice

| Outcome | Eligible contacts |
| --- | --- |
| Accepted | Previously stored mnt-nfy mailboxes of maintainers actually authenticated in the transaction. A verified signed sender can receive an acknowledgement too. |
| Modify or delete | A previous notify mailbox is also eligible if it matches the proved maintainer's old upd-to address or a locally confirmed --mail-verified-contact. Repeat the option for up to 64 addresses. |
| Failed maintainer proof | Prior owners' or a required parent's stored upd-to addresses. A new object's proposed owners cannot select recipients. |
| Invalid envelope, missing or invalid key, malformed request, unrecognized token, duplicate or other policy failure | No automated reply. |

The ordinary From, Reply-To and proposed notification fields never choose a
recipient. Verification, duplicate suppression and failed-authentication
alerts preserve the case of the mailbox name and compare only the domain
case-insensitively, following [SMTP section 2.4](https://www.rfc-editor.org/rfc/rfc5321#section-2.4).
For example, confirming Owner@example.invalid does not confirm
owner@example.invalid. Review pending notices before upgrading. Accepted notices
contain only the source, final local serial and counts of changes. Each batch
has at most 64 recipients. Failed-authentication alerts carry no submitted
object details. They are best effort, use at most eight stored recipients and
share one delivery ID per source, address and UTC hour. The worker does not
forward received messages, include passwords, quote object bodies or send
failure reports to an unverified sender.

## Recovery and monitoring

The server takes an exclusive advisory lock in the Maildir and checks for
work every two seconds. --mail-limit bounds files per cycle from 1 to 128,
with 32 as the default. Files move to cur before opening. A restart processes
cur before new. The consumer unlinks terminal inputs after acceptance, replay
detection or rejection. Protect raw files in tmp, new and cur as credentials.
Directory or storage problems can leave inputs in cur for a later attempt.
Check aggregate Mail intake cycle counts, deferred warnings, free space and
the age of files in cur. The daemon deliberately avoids logging message bodies,
private addresses, filenames or parser diagnostics.

A successful transaction stores a replay receipt and any pending notification
plan in the optional private redb table authoritative_mail_v1. It is absent
from ordinary read-only registries. Repacking and database verification cover
the table. A transaction failure rolls back the receipt and object changes
together. After restart the worker can finish enqueueing a committed batch
even if its input file is gone. Stable per-recipient delivery IDs allow an
interrupted partial handoff to resume. The relay worker handles ambiguous SMTP
acknowledgements separately.

Signed receipts bind the signed entity. Password receipts bind the source and
Message-ID. Redelivery with new trace headers is safe. A new Message-ID with
the same password is a new submission. Do not assume a plaintext message has a
cryptographic anti-replay guarantee. Outbox plans expire after 24 hours.
Delivery acknowledgements remove stored recipient data. Password and signed
replay markers remain for another 24 hours after the deadline. The table is
bounded to 16,384 rows across all sources. At capacity, pending input is
deferred and new HTTP changes that require the queue fail closed.

An authoritative rebase clears the source's pending database notices while
retaining live replay markers. It cannot recall files already staged for
delivery. Pause intake and delivery before restoring an older database or
replacing the outbox. Reconcile submitted files, queued deliveries and the
registry audit first. Restoring only one component may reintroduce old work.

## Reproduce the checks

~~~sh
cargo test --locked --test authoritative_allocations intake
cargo test --locked --bin rust-irrd replay_receipts
python3 -B tools/oracle/check_mail_intake.py --binary target/debug/rust-irrd \
  --image rirrd-456-check-reference:latest
~~~

The last command needs the local pinned IRRd image and the PostgreSQL and Redis
images used by the NRTMv4 oracle. Repeat with irrd-454-oracle-reference:latest
for 4.5.4. The worker shares only a disposable network namespace with loopback.
It runs the official email handler against migrated PostgreSQL tables, intercepts
its delivery calls, and submits the same synthetic messages through RIRRd's
Maildir. A non-forwarding SMTP capture checks the real mail-deliver handoff,
the maintainer recipients and duplicate suppression. The shared cases include
create, failed authentication on modification, quoted-printable and Base64
modifications, and delete. The Rust suite also covers PGP/MIME, inline cleartext
signatures, restart, rebase, repack and scoped HTTP tokens.
