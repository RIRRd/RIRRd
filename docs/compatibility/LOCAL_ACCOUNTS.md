# Local operator accounts and scoped API tokens

This opt-in profile links an existing authoritative maintainer to a local
operator. It lets that operator delegate a smaller set of permissions, issue a
short-lived HTTP credential, and revoke it while the server is running. Default
configurations have no account store. The CLI alone adds no management routes.
Use the optional [private portal](ACCOUNT_PORTAL.md) for signed browser
actions, verified contact changes, invitations and recovery. Review
[prior IRRd account permissions](ACCOUNT_MIGRATION.md) before enrollment.

An operator authenticates every account action with two factors. One is a
password verified with bcrypt. The other is a fresh signature from their
separate P-256 signing key. Use a protected external signer. RIRRd accepts the
public key and a DER signature. A client holding an issued API token needs no
interactive second factor, so protect the token as a bearer secret.

## Trust boundary and configuration

Run administration under a trusted local supervisor. Anyone able to write the
account files, daemon configuration, binary or registry can bypass application
permissions. Individual operators can review and sign challenges on separate
devices. Do not grant them arbitrary shell or filesystem access as the daemon.
Deliver passwords to the trusted CLI by protected standard input. Never include
them in JSON, command lines or logs.

Initialize the registry and its authoritative source first. Install a private
local directory outside the checkout, export tree, web root and public backups.
On Unix give its service owner mode 0700 and use umask 077. Use an equivalent
restricted ACL on Windows. Parent directories must be trusted and stable. Use a
local filesystem supporting advisory locks and atomic renames.

Add the following settings to a **private** configuration with source TEST and
an existing database. Keep top-level settings before TOML tables. Relative
paths resolve against the configuration file.

~~~toml
authoritative_sources = ["TEST"]
http_listen = "127.0.0.1:8080"
http_authoritative_updates = true

[accounts]
directory = "/var/lib/rirrd-private/accounts"
~~~

Only the token submission step requires HTTP. Keep the loopback listener
isolated from reverse proxies, untrusted local processes and port forwarding.
The public query configuration prohibits authoritative HTTP updates. Standard
password and signed-update policies continue to operate independently.

## Bootstrap and operator proof

Use one administrator and a unique public P-256 SPKI PEM per operator. Each
identifier is 1–48 lowercase ASCII letters, digits, underscores or hyphens.
A new password must contain at least 15 characters and fit in 72 UTF-8 bytes.
Use a unique generated password. Supply one password per line via a pipe or
protected file descriptor. The examples use an already provisioned private
credential directory. Keep all output files private.

~~~sh
umask 077
rust-irrd --config private.toml account init \
  --user admin --public-key admin-public.pem < /run/credentials/admin-password
~~~

Initialization creates a new ACL exactly once. To inspect it, create a request,
ask for a challenge and review the exact account name, instance, operation,
scope and target in the challenge. Refuse unexpected changes. On the signing
device sign these exact bytes using ECDSA with SHA-256. Copy only proof.der
back to the supervisor.

~~~sh
printf '%s\n' '{"action":"list"}' > request.json
rust-irrd --config private.toml account challenge \
  --user admin --request request.json > challenge.txt

# On the separate signer
openssl dgst -sha256 -sign admin-private.pem -out proof.der challenge.txt

# On the supervisor
rust-irrd --config private.toml account apply \
  --user admin --request request.json --signature proof.der \
  < /run/credentials/admin-password
~~~

Repeat challenge, review, sign and apply for every operation. The challenge
contains a domain separator, random instance identifier, actor, ACL revision,
UTC issue time, random nonce and canonical JSON request. Every new challenge
supersedes that actor's previous challenge. It expires after five minutes. Any
successful state mutation invalidates earlier challenges. A proof attempt
consumes the challenge durably before checking either factor. Requests are
limited to 8 KiB, signatures to 128 bytes and initial public keys to 4 KiB.

## Actions

Every request has an action field and exactly the following additional fields.
The first stdin line for apply is always the actor's own password. When a
second line is indicated it belongs in the same protected input stream.

| Action | Additional JSON fields | Permission and second input line |
| --- | --- | --- |
| create_user | user, public_key | Administrator supplies a new operator password on line two. Encode the public PEM as a JSON string. |
| reset_user | user, public_key | Administrator supplies a fresh key and a new password on line two. Resets the enrollment, revokes old access and enables the user. |
| disable, enable, remove_user | user | Administrator. Disabling or removing a user permanently drops that user's grants and descendants. |
| change_password | none | The actor supplies their replacement password on line two. |
| change_key | public_key | The actor signs with their old key and supplies the replacement public PEM. |
| migrate | user, source, maintainer, scope | Administrator supplies the existing maintainer password on line two. Requires exclusive access to the registry. |
| delegate | grant, user, scope | The holder of a direct link may grant access to a different enabled operator. |
| issue_token | grant, scope | Only the named grant holder can issue a credential. Capture the one-time response in a secret manager. |
| revoke_token | token_id | The holder, parent grant owner or administrator can revoke a token. |
| revoke_grant | grant | The holder, parent grant owner or administrator can revoke the grant, children and all related tokens. |
| list | none | Return visible users, grants, token IDs and recent administrative changes. |

The administrator cannot be reset, removed or disabled through a peer
operation. Operators rotating either factor lose all their existing grants
and descendants. An administrator must arrange a fresh migration or delegation.
Changing a password or key does not disable the independent RPSL password.
Loss of the sole administrator's factors requires trusted local recovery.

### Link, narrow and issue

Stop the private service for migration so the CLI can open the existing
database. The action requires the configured authoritative source, an existing
maintainer, an enabled recipient, administrator MFA and proof of the
maintainer's own current password under that source's configured legacy policy.
Only one direct link per source and maintainer is allowed. The link adds an
authorization path and leaves existing RPSL, serials and database schema intact.

This command prepares a one-hour migration request. Sign and apply it using the
flow above, with the administrator and maintainer passwords on separate lines.

~~~sh
python3 - <<'PY' > request.json
import json, time
print(json.dumps({
    "action": "migrate", "user": "admin", "source": "TEST",
    "maintainer": "OWNER-MNT",
    "scope": {"classes": ["person", "route"], "operations": ["create", "modify"],
              "expires": int(time.time()) + 3600}
}))
PY
~~~

Use the returned grant ID in a delegate or issue_token request. A scope contains
nonempty classes and operations lists and an absolute UTC Unix expiry in
seconds. Supported operations are create, modify and delete. Credential classes
mntner and key-cert are always excluded. A child grant or token cannot extend
any parent right or expiry. Direct grants last at most 365 days and tokens at
most 90 days. Delegation is limited to one level.

The following request grants a pre-enrolled operator permission to create
person objects for ten minutes. Replace the argument with the actual grant ID.

~~~sh
python3 - 'GRANT_ID' <<'PY' > request.json
import json, sys, time
print(json.dumps({
    "action": "delegate", "grant": sys.argv[1], "user": "operator",
    "scope": {"classes": ["person"], "operations": ["create"],
              "expires": int(time.time()) + 600}
}))
PY
~~~

To obtain a credential, the recipient uses the child grant ID in an
issue_token action, omits the user field and sets an equal or narrower scope.
The private response contains a random management token_id and an independent
UUIDv4 api_key. Only a SHA-256 digest of the high-entropy API key is retained.
A lost response requires revocation and issuance of a new token.

## Submission and revocation

Send POST or DELETE to the existing loopback endpoint /v1/submit/ with the
usual objects array and exactly one canonical lowercase UUIDv4 string in the
top-level api_keys array. Never combine a token with a password or override.
Collections of tokens, inline credentials and token use over mail are excluded.
HTTP reports omit submitted bodies and secrets. Check summary.successful and
summary.failed even when the HTTP status is 200.

The writer checks the source, live maintainer link and every object's class
and actual operation inside its transaction. Existing-owner, proposed-owner,
allocation-parent, contact, protected-name, deletion, scope and RPKI admission
checks still apply. A single token proves one maintainer only. A batch requiring
additional maintainers fails atomically.

Revocation, suspension, listing and token issuance work while the server is
running. The server rereads the private ACL for each token request and holds a
shared lock through commit. Administration takes an exclusive lock. A busy
lock fails closed. Retry a failed administration command with a fresh challenge.
After a successful revocation, an in-flight write cannot use a stale cached
credential. Expired rights are rejected even before cleanup.

A link is bound to the exact maintainer record and its migration serial.
A maintainer write, even one restoring identical text, invalidates it.
Authoritative snapshot rebases and missing audit or journal history also
invalidate it. **After more than 4,096 source operations since migration**,
even unrelated changes, the previous link falls outside the retained journal.
Revoke the direct link and repeat migration before further token use. Listing
shows the anchor serial and configured expiry. It does not open the live
registry to prove a link is still current.

The private files are accounts-v1.json and accounts.lock. Never rotate or
unlink the lock while a process can use it. The file is capped at 1 MiB,
64 users, 256 grants, 256 tokens and the last 128 successful administrative
changes. History is tied to enrollment, including when a username is reused.
A reset starts a fresh enrollment. The administrator retains the bounded
history. Regular registry history remains separate and omits credentials.

Protect the ACL as carefully as the registry. Host-level rollback of either
file can undo security history. Disable token use before restoring a backup
or replacing a registry outside the normal snapshot command. Bootstrap a fresh
private directory, repeat migration, and issue new credentials. Do not restore
a stale ACL into a running service.

## Compatibility and tests

The [IRRd account manual](https://github.com/irrdnet/irrd/blob/v4.5.4/docs/admins/webui.rst)
and [HTTP update format](https://github.com/irrdnet/irrd/blob/v4.5.4/docs/users/database-changes.rst)
provide the reference for maintainer migration and token authentication.
This profile uses local operator approval and leaves out mail confirmation,
IRRD-INTERNAL-AUTH mutation, browser login, TOTP, WebAuthn and public sessions.
It has no general per-IP token rules because only the isolated local HTTP
transport is supported.

~~~sh
cargo test --locked --test authoritative_allocations accounts
cargo test --locked --bin rust-irrd accounts
python3 tools/oracle/check_account_tokens.py --binary target/debug/rust-irrd \
  --image irrd-454-oracle-reference:latest
~~~

Repeat the last command with a prebuilt official 4.5.6 oracle image. The
network-disabled worker uses OpenSSL to sign real CLI challenges, then loads
the resulting synthetic UUID into an in-memory two-table SQLite fixture. It
runs IRRd's submission parser and API-token lookup for matching and mismatched
maintainers, source, object class, transport and revocation. Rust integration
tests exercise the actual HTTP write transaction, hot revocation and restart.
The oracle covers that specific authentication contract. It makes no claim
of complete web UI or PostgreSQL compatibility.
