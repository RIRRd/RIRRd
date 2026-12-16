# Enroll a first operator on a private development node

Use a fresh operator profile for human access. The [pilot configuration](../../examples/operator-pilot/irrd.toml)
uses a private RIRRDDEV source with its own state, process and ports. Keep it
separate from the [synthetic TEST profile](AUTHORITY.md), mirrors, published
snapshots and every production authority. The example has no mail intake,
override, suspension, public HTTP or network mirror configuration.

| Resource | Pilot |
| --- | --- |
| Service identity and executable | `rirrd-pilot` and `/usr/local/libexec/rirrd-pilot` |
| Private configuration | `/etc/rirrd-pilot/irrd.toml` |
| Registry, permissions and queues | `/var/lib/rirrd-pilot/{registry.redb,acl,verification,notices}` |
| WHOIS, authoritative HTTP, accounts | `127.0.0.1` ports 19943, 19980 and 19981 respectively |

The [loopback unit](../../examples/operator-pilot/rirrd-pilot.service)
and [isolated Exim service](../../examples/operator-pilot/mail/README.md)
provide a private delivery path with separate queues and Maildirs.
See the [authenticated SMTP rehearsal](PILOT_SMTP.md) for a separate
submission relay with mandatory TLS, an explicit recipient list and
private delivery failure reports. Do not route the local fixture externally.

## Use accounts without mail

For a private deployment with mail deferred, keep the verification directory
private and leave delivery unconfigured. The existing administrator can sign in
and choose **Operators → Invite by key**. Use the [key invitation and object
editing guide](../compatibility/ACCOUNT_PORTAL.md#register-and-sign-in).
The recipient needs a separately trusted path to the private listener.
Do not share the owner's SSH identity, passwords or private signing key.
Skip address verification and message delivery in the walkthrough below.
A key invitation never marks an address as verified.

## Keep signing on a trusted workstation

Use a reviewed copy of [operator_signer.py](../../tools/operator_signer.py),
Python 3.11 or newer and a maintained `cryptography` package. Run
`python tools/check_operator_signer.py` to check the local environment with
disposable keys. The helper needs no OpenSSL executable or network connection.
A hardware or external signer supporting P-256, SHA-256 and DER signatures
can also follow the [account protocol](../compatibility/LOCAL_ACCOUNTS.md).

The following PowerShell example assumes the current directory is a trusted
checkout. Use a private, user-only directory outside synced storage. Restrict
the Windows ACL before creating the key. On Unix use a mode 0700 directory
and umask 077. The signer creates new files exclusively. Never commit keys,
challenges, proofs, passwords or verification codes.

~~~powershell
$Signer = (Resolve-Path .\tools\operator_signer.py).Path
$Vault = Join-Path $env:LOCALAPPDATA 'RIRRdOperator'
New-Item -ItemType Directory -Path $Vault
Get-Acl -LiteralPath $Vault | Format-List Owner,AccessToString
$Private = Join-Path $Vault 'initial.key'
$Public = Join-Path $Vault 'initial-public.pem'
python $Signer new --private $Private --public $Public
~~~

Use a randomly generated, independent key passphrase of at least 20 bytes.
Keep an encrypted offline backup and test that you can re-export the public
PEM with `public --private` and a fresh `--public` path. The helper writes
encrypted PKCS#8 and public SPKI PEM. Record the displayed digest to
authenticate the public key independently of its transfer. Transfer only
the public PEM to the supervisor. Never send the key passphrase, private
PEM or its backup to the authority, chat or a support ticket.

## Commission a new profile once

The supervisor needs a verified, root-owned executable, a root-owned config
readable by the service and trusted, private state directories. Allocate the
three unused loopback ports. Keep untrusted local processes away from the
authority. The ordinary HTTP update listener must be enabled on loopback
for the portal. Do not proxy or forward that update port.

**Stop here for an existing pilot.** Never import a new seed, initialize
another ACL, or replace the state to sign in again. The supervisor can check
the current instance and digest below without changing them.

For a new profile only, use an independently approved private seed for
RIRRDDEV. A self-referencing RIRRDDEV-MNT with a fresh, independently held
high-entropy credential and BCRYPT-PW cost 12 is sufficient. The seed must
contain an object. Do not import test credentials or routable registrations.
As the service identity on a trusted host, prior to starting the unit, run
the following with SEED pointing at that private file.

~~~sh
set -eu
umask 077
bin=/usr/local/libexec/rirrd-pilot
conf=/etc/rirrd-pilot/irrd.toml
state=/var/lib/rirrd-pilot
test ! -e "$state/registry.redb"
test ! -e "$state/acl/accounts-v1.json"
mkdir -m 700 "$state/acl" "$state/verification" "$state/notices"
"$bin" --config "$conf" config check
"$bin" --config "$conf" import snapshot --source RIRRDDEV --authoritative-restore --file "$SEED"
"$bin" --config "$conf" database verify
~~~

Initialize the administrator once with the independently checked public PEM.
Use a private, interactive operator terminal on the trusted host. Set
`OPERATOR` and `PUBLIC_KEY` to the chosen account name and path to the
public PEM. The account password needs at least 15 characters within 72
UTF-8 bytes. Choose a separate random password and store it in the operator's
password manager. This example pipes it directly to the CLI. It refuses
non-interactive fallback and uses no password file, argument or environment
variable.

~~~sh
python3 -I -c '
import getpass, subprocess, sys, warnings
warnings.simplefilter("error", getpass.GetPassWarning)
if not sys.stdin.isatty():
    raise SystemExit("Interactive operator terminal required")
password = getpass.getpass("New operator password ")
if password != getpass.getpass("Repeat operator password "):
    raise SystemExit("Passwords differ")
subprocess.run([sys.argv[1], "--config", sys.argv[2], "account", "init",
                "--user", sys.argv[3], "--public-key", sys.argv[4]],
               input=(password + "\n").encode(), check=True)
' "$bin" "$conf" "$OPERATOR" "$PUBLIC_KEY"
~~~

### Pin the identity independently

The supervisor can confirm the authority ID and public-key digest through
a trusted administrative channel. This reads only the local protected ACL
and emits three non-secret values. Never copy out the ACL.

~~~sh
python3 -I -c '
import base64, hashlib, json
with open("/var/lib/rirrd-pilot/acl/accounts-v1.json", "rb") as handle:
    state = json.load(handle)
name = state["admin"]
key = state["users"][name]["public_key"].encode()
print(state["instance"], name, base64.urlsafe_b64encode(hashlib.sha256(key).digest()).rstrip(b"=").decode())
'
~~~

Match the digest on the workstation. Record the instance and exact operator
name independently. A new instance ID, unexpected key digest or unexpected
administrator requires investigation. Never learn the expected ID from a
challenge you are about to sign.

Use the following arguments in the supervisor-managed private unit. Run
only one writer. Protect its ACL and database backups together. Exclude
the two outboxes, which can contain one-time codes or private notices.

~~~sh
/usr/local/libexec/rirrd-pilot --config /etc/rirrd-pilot/irrd.toml server \
  --account-listen 127.0.0.1:19981 --account-outbox /var/lib/rirrd-pilot/verification \
  --mail-source RIRRDDEV --mail-outbox /var/lib/rirrd-pilot/notices
~~~

Before requesting any code, have the supervisor verify the
[mail worker and approved relay policy](AUTHORITY.md#mail-delivery-and-exception-handling).
Require delivery only to intended mailboxes. Confirm that no test sink,
shared spool, universal redirect or unapproved recipient can receive a
real code. A queued message alone does not prove mailbox control.
Leave notifications and intake disabled where the deployment has no
approved delivery policy. Never read a code from the server to bypass
mailbox verification.

## Use the portal

From a trusted Windows desktop, use the verified SSH account for your
private forward. The same port at both ends preserves the exact browser
origin. The account needs access only to the forwarded listener.

~~~powershell
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:19981:127.0.0.1:19981 $PilotSsh
~~~

Use **http://127.0.0.1:19981/** in a dedicated trusted profile. Set
`$Actor` and `$Instance` from the trusted enrollment record in a second
terminal. Restore the PowerShell path variables above. Choose **Sign in**,
enter the exact name, and download the challenge to a fresh private file.
Use the actual download path, including any browser-added suffix.

~~~powershell
$Challenge = Join-Path $Vault 'challenge.txt'
$Proof = Join-Path $Vault ('proof-' + [guid]::NewGuid() + '.der')
python $Signer sign --private $Private "--instance=$Instance" "--actor=$Actor" --action login --challenge $Challenge --out $Proof
~~~

Read every field, especially targets, permissions, expiration and object
text. Confirm only an operation you initiated. The local key passphrase
unlocks the signer. Return only the DER proof and enter the account
password in the portal. Use a fresh challenge and proof path each time.
Proofs expire after five minutes and each completion attempt consumes the
challenge. The signer requires a synchronized clock and unmodified bytes.
Never resave a challenge in an editor.

| Portal step | Expected signer action | Result to check |
| --- | --- | --- |
| Security → Verify address | `address` | Use the code from the intended mailbox within five minutes. Sign in again and verify the address. |
| Operators → Invite operator | `invite` | Review the new operator and exact recipient. Give them the instance ID via a trusted channel. |
| Invite by key | `invite_key` | Independently verify the name and fingerprint. Approve only a fresh operator key. |
| Join with approved key | `enroll_key` | Sign with that key within 15 minutes. Set a password. Check for zero grants and no verified address. |
| Join with email | `enroll` | The invitee supplies their own fresh public key, signs with its matching private key and sets their own password. Use the invite code within 15 minutes. Confirm zero grants and tokens. |
| Security → Change key | `change_key` | Generate a separate new pair first. Supply the new public PEM to the portal and add `--replacement-public` with its local path when signing with the **old** key. |
| Security → Change password | `change_password` | Sign in afresh. Review revoked grants and reauthorize only after independent checks. |
| Recover password | `recover` | Both the current key and a code sent to the verified address are required. |
| Edit object | `publish` | Check create, modify or delete, the exact RPSL, grant and serial. A concurrent update requires fresh review. |

An invitation persists only in process memory and disappears on restart.
A rejected enrollment can retry with a fresh signed challenge before the
invitation expires. A successful password reset or factor rotation revokes
linked grants, descendants and tokens. Verify the new login and digest before
retiring the old encrypted backup. A lost signing key needs trusted offline
recovery. No ordinary operator can reset the sole administrator. Arrange
tested secure key backups before granting any maintainer rights.

### Test without sending external mail

Run `python3 tools/check_operator_signer.py --binary /path/to/rust-irrd`
in an isolated Linux test environment with Python, cryptography and libcrypt.
It uses a temporary synthetic registry, ephemeral ports, local SMTP capture
and reserved addresses. It checks the actual CLI, portal API, address
verification, enrollment, scoped publication, redacted notice and key
rotation. No installed configuration, account or external relay is needed.
