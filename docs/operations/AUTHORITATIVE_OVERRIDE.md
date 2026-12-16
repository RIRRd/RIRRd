# Bootstrap and recover a private authority

The optional operator credential permits local administrative writes to
`POST /v1/submit/` and `DELETE /v1/submit/`. It can create a first maintainer
and contact together or replace a lost maintainer password. It grants
authority over **every configured authoritative source** on this instance.
Use a dedicated private writer and remove the flag after recovery.

## Enable the private writer

Use an existing registry in a private directory with a verified backup.
These example settings belong in the root of the configuration.

```toml
sources = ["TEST"]
authoritative_sources = ["TEST"]
http_listen = "127.0.0.1:8050"
http_authoritative_updates = true
http_public_queries = false
```

Use a separate randomly generated operator password of 15 to 72 UTF-8
bytes with no control characters. Keep it independent of account, token,
suspension and maintainer credentials. The server reads one bcrypt hash
with cost 10 through 14 from a regular file at startup. Use a private
directory, a single file link and mode `0600` on Unix. Protect the file
with a service-account-only ACL on Windows. Never put a password in
arguments, URLs, logs or a repository.

This example uses Python 3 with the `bcrypt` package and prompts on a
local terminal. The script creates a new file and refuses to overwrite one.
Run it as the service account in its private directory.

```sh
umask 077
python3 - <<'PY'
from getpass import getpass
import bcrypt
secret = getpass("New operator password: ").encode()
if not 15 <= len(secret) <= 72 or secret != getpass("Confirm: ").encode():
    raise SystemExit("Check password length and confirmation")
with open("operator.bcrypt", "xb") as f:
    f.write(bcrypt.hashpw(secret, bcrypt.gensalt(rounds=12)) + b"\n")
PY
rust-irrd --config ./irrd.toml server \
  --authoritative-override-hash-file ./operator.bcrypt
```

Keep this route off every reverse proxy. A direct request needs a loopback
peer, a loopback or `localhost` Host header, an origin-form path without a
query and `Content-Type: application/json`. The server rejects forwarding,
browser origin, cookie and alternate authorization headers. A proxy that
strips identifying headers can resemble a local client.

## Create the initial pair

From a second local terminal, submit both objects in one request. Use a
fresh source with no conflicting names. The following client prompts for
two distinct credentials, generates a new bcrypt hash for the maintainer
and sends only the JSON body over loopback.

```python
import bcrypt
import http.client
import json
from getpass import getpass

operator = getpass("Operator password: ")
owner = getpass("New maintainer password: ")
if owner == operator or not 15 <= len(owner.encode()) <= 72 or owner != getpass("Confirm: "):
    raise SystemExit("Use a distinct maintainer password and check confirmation")
digest = bcrypt.hashpw(owner.encode(), bcrypt.gensalt(rounds=12)).decode()
contact = """person: Registry Operator
address: Example Road
phone: +1 202 555 0100
e-mail: operator@example.invalid
nic-hdl: CT1-TEST
mnt-by: TEST-MNT
source: TEST
"""
mntner = f"""mntner: TEST-MNT
admin-c: CT1-TEST
upd-to: operator@example.invalid
auth: BCRYPT-PW {digest}
mnt-by: TEST-MNT
source: TEST
"""
body = {"override": operator, "objects": [{"object_text": contact}, {"object_text": mntner}]}
conn = http.client.HTTPConnection("127.0.0.1", 8050, timeout=30)
conn.request("POST", "/v1/submit/", json.dumps(body), {"Content-Type": "application/json"})
reply = conn.getresponse()
if reply.status != 200:
    raise SystemExit(f"Writer returned HTTP {reply.status}")
summary = json.load(reply)["summary"]
conn.close()
if summary["successful_create"] != 2:
    raise SystemExit("Bootstrap rejected. Inspect the private writer logs.")
print("Both objects created")
```

The operator proof replaces the ordinary maintainer password checks only.
Supply complete valid objects even on DELETE. Each batch contains up to 32
objects from one physical authority. References, protected names, suspended
identities, parent requirements, route scope and configured origin validation
still apply. A failure rolls back the entire batch. Key certificates require
the ordinary authenticated or signed key-management procedures. The writer
rejects dummy passwords, hashes matching the operator password and mixed
password, token or inline claims. Mail and account actions cannot use this
proof. No operator secret becomes a maintainer credential.

Check the HTTP summary even after HTTP 200. A successful operator write
records `override-create`, `override-update` or `override-delete` in the
local audit. The public journal retains ordinary sanitized ADD and DEL
semantics. A maintainer rewrite invalidates linked token access even for
identical text. Recheck account grants after recovery.

Stop the private writer and inspect the offline registry.

```sh
rust-irrd --config ./irrd.toml database verify
rust-irrd --config ./irrd.toml source history --source TEST
```

Restart without `--authoritative-override-hash-file`. Verify an ordinary
maintainer-authenticated change and confirm an operator-only request fails.
Removing or changing the file by itself does not alter an active process.
