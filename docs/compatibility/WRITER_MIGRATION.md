# Migrating an authoritative registry

Use a private staging registry first. The public community node is a
read-only service. None of the following steps enables public writing.

## Select the input path

| Input | Accepted data and checks | When a check fails |
| --- | --- | --- |
| Trusted snapshot | Structural RPSL, canonical source and identity, supported class and bounded object size. Optional mirror attributes can survive verbatim. | Abort the candidate, record source, class and a digest. Inspect rejected text privately. |
| Authenticated updates | Strict class, mandatory fields, attribute and relationship checks, maintainer authorization, reference and parent checks. Private key material is forbidden. | Reject the transaction. Confirm no journal or object change. |
| NRTMv3 | Contiguous stream, framing, source identity, cursor and class filter. A malformed required change cannot advance a cursor. | Preserve the committed database. Rebase through a matching snapshot when retention has expired. |
| NRTMv4 | Independent bootstrap key, timestamp, session, signed file hash, sequence, size and source checks. Large RIPE records use the mirror parsing profile. | Retain the last trusted state. Verify the published key and notification independently before recovery. |

The parser is a bounded implementation of the supported IRR profile.
Mirroring success does not establish that an object would pass a new
authoritative submission. Pinned IRRd may ignore malformed mirror rows
or normalize optional attributes differently. Compare object keys, sources,
values and the reason for each rejection. Expect canonical IPv6 and ASN
formatting, strict unsigned ASN bounds, bounded queries and null metadata
where a database timestamp is unavailable. Read the [class matrix](IRRD_FEATURE_MATRIX.md)
and [GraphQL observations](GRAPHQL_456.md) before changing clients.

RIPE's signed stream contains poetry classes outside the routing schema.
Those explicitly recognized RIPE extensions are checked and consumed in
sequence without publishing route objects. Other sources cannot use that
exception. The latest clean build quarantine is recorded separately in the
[release checklist](../PUBLIC_BETA_CHECKLIST.md). Never remove unknown
classes silently, invent serials, echo raw credentials to logs or promote
a generation with unexplained missing sources. Track archive timestamps
separately from mirror lag. Use [source recovery](../operations/SOURCE_RECOVERY.md)
for a failed feed or an interrupted snapshot.

## Check scope before importing credentials

Configure the intended authoritative source and a private listener. Keep
read policies, authoritative origin checks and redistribution policies
separate. An allowlisted source or a scope exemption does not confer
maintainer access. Test the nearest covering allocation or route, conflicting
parents, delegation, deletion, active references, protected names and
invalid origins. Only publish [filtered journals](../operations/PUBLIC_VIEWS.md)
from a separate distribution registry. Do not use a credential-redacted
public export to initialize a writable registry.

Class schemas follow the [pinned IRRd attribute table](IRRD_4_5_4_RPSL_ATTRIBUTES.json),
and a unit test compares them. One deliberate difference remains: `mnt-by`
is required on `aut-num` and `domain`, where IRRd lists it as optional,
because every later change is authorized through a maintainer. Add one
before migrating such objects if they must stay editable. Restored
`last-modified` lines stay in stored text until an object is next
written, when the submitted line is dropped.

## Transfer access

Start with the [private service runbook](../operations/AUTHORITY.md).
Run the [read-only permission inventory](ACCOUNT_MIGRATION.md) on a
protected SQL copy. Keep pending, disabled and orphaned permissions on
hold. Reconcile every row and retire the old API tokens at cutover.
The inventory itself cannot authorize an update.

1. Freeze source writes and record the last upstream serial. Retain a
   closed private export, verified database backup, configuration, binary
   and key fingerprints. Store account and signing state separately.
2. Restore a private authority using the documented snapshot restore
   acknowledgement. Compare source counts, primary keys, references and
   serial floors before accepting a change. Audit legacy MD5 and DES grants and
   replace them. Keep replacement passwords out of shell arguments.
3. Establish [local accounts](LOCAL_ACCOUNTS.md) using an existing
   maintainer proof. Enroll a separate signing factor. Restrict delegated
   actions, classes, source and validity. Issue fresh tokens. Existing
   sessions, web logins, private keys and SQL credentials are never imported.
4. Check [persistent key identity and revocation](AUTHORITATIVE_KEY_CERT.md),
   [detached signatures](SIGNED_CLI_UPDATES.md) and
   [signed mail](OFFLINE_SIGNED_MAIL.md) with isolated fixtures. Review
   the private notification batch. There is no implicit outbound delivery.
5. Exercise one allowed action and a denied action through each intended
   interface. Verify exact journal suffixes, public redaction, replay
   denial and immediate revocation. Confirm the previous maintainer grant
   cannot be used after changing its proof. Renew the local link after a
   rebase, maintainer change or loss of journal continuity.

## Abort and roll back

Disable entry points before restoring. Preserve failed state privately
for diagnosis. Reinstall the previous verified binary and configuration.
Restore the matching closed database and validate native indexes, serial
floors, source/class counts, WHOIS, GraphQL, RPKI freshness and RTR content.
Restore revocations and protected identities before any new submission.
Revoke tokens that might have survived only in an older backup and renew
signing contexts. Keep public writes disabled if any accepted change cannot
be accounted for. A rollback cannot undo already sent messages or external
mirror changes. Replay accepted updates through a reviewed recovery plan
and use a fresh downstream session if serial history has diverged.
