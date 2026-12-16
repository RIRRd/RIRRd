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

## Compare the enrolled ACL with the approved mapping

Use `tools/account_migration.py reconcile` on a trusted offline supervisor
during a change freeze. It reads four private files and writes one new
private report. It has no database, network, signing key or credential
dependency. Keep each file mode 0600 in an owned mode 0700 directory
outside the checkout. Supply only the contact-free export, the approved
map, and the exact challenge and output of an administrator's successful
[CLI list action](LOCAL_ACCOUNTS.md#bootstrap-and-operator-proof).
Never supply the ACL file or the response to `issue_token`.

Prepare a JSON mapping with these exact fields. Empty collections use `[]`.
Have an independent reviewer approve the mapping and record its SHA-256
outside this directory before the final comparison.

| Field | Contents |
| --- | --- |
| `format` | `rirrd-permission-map-v1` |
| `review_sha256` | SHA-256 of the exact exported review file, lowercase hex |
| `instance` | Independently recorded destination instance ID from enrollment |
| `administrator` | Object with local `user` and `key_digest` for the separate administrator |
| `operators` | Array of objects with legacy `user_id`, local `user` and approved `key_digest` |
| `grants` | Array of expected list grant objects with `grant`, `user`, `source`, `maintainer`, `serial`, `parent`, `scope` and an additional `permission_id` from the review |
| `held_permissions` | Array of all remaining permission row IDs, including every hold |
| `tokens` | Array of expected list token records with `token_id`, `grant`, `scope` and an additional legacy `record_id` |
| `retired_tokens` | Array of every remaining legacy token record ID, with no replacement |

Verify operator fingerprints independently against the new public signing
keys. `key_digest` is unpadded base64url SHA-256 of canonical P-256 SPKI
public PEM with LF endings. Approve exact scopes, including `classes`,
`operations` and absolute Unix `expires`. Use the maintainer's migration
serial and the new random management IDs. Never derive the approved map
automatically from the final list under test.

Each old permission and token row must appear exactly once. A direct grant
has `parent: null` and can delegate, so it requires an eligible legacy
user-management permission. An updates-only owner must receive a child
grant. To represent independently approved administrator custody, use
`permission_id: null` on a direct administrator grant with an approved
child. A legacy user can never become the destination administrator through
this map. Token replacements require an enabled Web API credential without
email access or IP restrictions and a grant matching the exact creator and
maintainer IDs. Retire unsupported tokens and document revocation separately.

Capture a fresh `{"action":"list"}` challenge and successful output on the
supervisor. The CLI signs the request and consumes the challenge in its
normal authentication flow. The response itself is unsigned. Protect the
pair together. Run within five minutes with the independently approved
digest in `APPROVED_MAP_SHA256`.

~~~sh
python3 -I -B tools/account_migration.py reconcile \
  --review /private/irrd-review/review.json \
  --mapping /private/irrd-review/approved.json \
  --mapping-sha256 "$APPROVED_MAP_SHA256" \
  --challenge /private/irrd-review/list.challenge \
  --listing /private/irrd-review/list.json \
  --output /private/irrd-review/comparison-01.json
~~~

Exit 0 means the complete destination snapshot matched, including its
operator keys, grants and token metadata. Exit 2 with a `differences`
report identifies missing expected IDs, changed fields and unexpected
counts. A refused input produces no new report. Investigate differences,
repeat with a new capture and output name, and retain both report digests.

The comparison checks the challenge instance, administrator, time and
audit revision. It trusts the capture and cannot prove current registry
bindings, target authority configuration, old credential revocation or
future access. Independently verify those conditions at cutover, including
[maintainer changes and journal expiry](LOCAL_ACCOUNTS.md#submission-and-revocation).
A matching report can still include held permissions.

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
remain unchanged. The worker also compares eligible rows with a synthetic destination,
tests a cross-source mismatch and rejects replacing an IP-restricted token.

Run the [offline comparison tests](../../tools/testing/test_account_migration.py)
with `python3 -B tools/testing/test_account_migration.py -v`. On Linux set
`RIRRD_BINARY` to a trusted local binary to include a disposable offline
authority using OpenSSL and libxcrypt. This exercises signed enrollment,
delegation, token revocation and username reuse without opening a server.
