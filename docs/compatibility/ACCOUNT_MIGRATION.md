# Review IRRd accounts for private re-enrollment

Use [the inventory exporter](../../tools/account_migration.py) on an offline,
access-controlled PostgreSQL snapshot of IRRd 4.5.4 or 4.5.6. The output is
a **private review manifest**. It creates no account, permission, token, mail
or RPSL update. The old installation remains responsible for revocations.

## Capture a consistent inventory

1. Agree a change freeze and record the snapshot identity, release and
   authority sources. Back up the private registry and the operator state.
   Follow [writer migration](WRITER_MIGRATION.md) for the registry itself.
2. Restore to an isolated review environment. Provide the exporter with a
   dedicated read-only libpq service. Keep the service file and secret store
   outside the checkout. Use an owned mode 0700 output directory on a trusted
   local filesystem. Run in an isolated Python environment with psycopg2.
   Avoid putting connection strings or secrets in command arguments.
3. Grant only the needed columns from the six official tables in the public
   schema. See the example role in [the isolated test](../../tools/oracle/check_account_migration.py).
   The historical TOTP and migration fields are sensitive even when a query
   projects only their presence. Restrict the temporary reader to the offline
   snapshot and remove it when done.

~~~sh
umask 077
mkdir -m 700 /private/irrd-review
python3 -B tools/account_migration.py \
  --service irrd_review --release 4.5.6 \
  --output /private/irrd-review/review.json
~~~

The release is an operator declaration. Confirm it from the source
installation. Both supported versions use the same selected columns.
The exporter opens one repeatable-read, read-only transaction and rolls it
back. It checks row counts, limits individual SQL statements to 30 seconds
and refuses more than 50,000 combined account, maintainer, permission,
token and WebAuthn records, or a manifest larger than 32 MiB. An export
failure calls for review. Never infer that absent rows had no authority.

The new file is atomically published with mode 0600. Existing paths are
refused. Capture the printed SHA-256 and counts in the change record. The
default export omits display names and email addresses. Add
`--include-contacts` only when approved and use a different output path.
Oversized or nonprintable contact fields are omitted. Even the minimal
manifest contains private account identifiers and permission relationships.
Protect it, exclude it from public backups and remove it after reconciliation.

## Review and reconcile

| Inventory | Required decision |
| --- | --- |
| Users | Match each legacy user ID to one independently identified operator. An inactive account stays inactive pending review. Never copy override authority. |
| Mail | Neither schema provides independent proof that a mailbox is verified. Treat any address as an unverified lead and use a new invitation. |
| MFA | Count prior TOTP and WebAuthn registrations. Require a fresh P-256 signing key and password. Review any WebAuthn rows with no matching user. |
| Maintainers | Match source, class, key and object reference with the restored registry. Resolve pending migrations at the old authority. A mismatched reference blocks the link. |
| Permissions | Account for every permission, including missing relations. Legacy user management requires individual review. It does not create a destination administrator. |
| API tokens | Revoke every old token after coordinating cutover. The record ID identifies a management row. Email use, IP restrictions, disabled tokens and missing owners require explicit decisions before any replacement. |

Account for all legacy permissions as **held + reviewed candidates**.
Reconcile total WebAuthn registrations with the sum of per-user key counts
plus unlinked keys. Match active and inactive identities to the total user
count, record each hold and its owner, and reconcile every token record
against the old system's revocation evidence. A row can have several
blocking conditions. Check its linked user and maintainer even when the
permission lists only the first hold.

## Enroll and cut over

- Bootstrap a separate private administrator using
  [local accounts](LOCAL_ACCOUNTS.md). Preserve the prior installation and
  audit history until rollback has been exercised.
- Use the [operator portal](ACCOUNT_PORTAL.md) to invite each approved user
  by a new unique operator name. Verify receipt at the approved mailbox and
  the new signing key. Never use password hashes, TOTP values, WebAuthn
  credentials, migration codes or token values from the prior installation.
- For each approved source and maintainer, verify a current maintainer
  credential with the new administrator. Select one direct holder, then
  delegate explicit object classes, operations and shorter expiry as needed.
  If no supported proof is available, keep the link on hold and perform
  independent authoritative provisioning under local policy.
- Retire legacy sessions and MFA devices in the old system under the change
  plan. Confirm old API clients are disabled before handing out reviewed,
  time-limited replacements. Do not silently drop an old network or channel
  restriction. Keep the client disabled if the same controls cannot be met.
- Exercise allowed and denied updates on a disposable authority. Verify that
  revoking a token, removing its grant and replacing a maintainer invalidate
  the respective proof. Compare the new audit history with the signed-off
  mapping. Reconcile every difference before switching writers.
- If rolling back, isolate the new writer and reconcile changes since the
  snapshot. Restoring an old account file can restore revoked authority.
  Review credentials and unprocessed mail separately before allowing writes.

## Reproduce the model checks

Use the [pinned oracle images](../../tools/oracle/README.md) already built
locally. Pass the correct image for each version. Each run starts an empty
PostgreSQL instance with networking disabled and generates synthetic records
using the official SQLAlchemy models. The worker shares only that instance's
loopback network. No existing database can be supplied to the test.

~~~sh
python3 -B tools/oracle/check_account_migration.py \
  --version 4.5.4 --image irrd-454-oracle-reference:latest
python3 -B tools/oracle/check_account_migration.py \
  --version 4.5.6 --image rirrd-456-check-reference:latest
~~~

Both versions produced the same synthetic review. Four operators, three
maintainers, eight permissions, three API token rows and three WebAuthn
registrations yielded six permission holds, two review candidates, one
unlinked device and three tokens requiring revocation. Tests cover optional
contacts, private output permissions, no overwrite, symlink rejection and
credential exclusion. Source row identities and PostgreSQL row versions
remain unchanged. These checks qualify the inventory procedure only.
