#!/usr/bin/env python3
"""Verify an issued RIRRd API token with pinned IRRd and an isolated OpenSSL signer."""

import argparse
import base64
import json
from pathlib import Path
import subprocess
import tempfile
import time


# No host mount, network, or persistent signer state. The only database in
# this worker is a temporary SQLite fixture for the two joined token tables.
WORKER = r"""
import base64, bcrypt, json, logging, signal, subprocess, sys, uuid, warnings
from importlib.metadata import version
from types import SimpleNamespace
import sqlalchemy as sa
from irrd.storage.models import AuthoritativeChangeOrigin
from irrd.updates.validators import AuthValidator
from irrd.utils.validators import RPSLChangeSubmission
from irrd.rpsl.rpsl_objects import RPSLMntner, RPSLPerson

signal.alarm(90)
logging.getLogger("irrd.updates.validators").setLevel(logging.WARNING)
def openssl(*args, data=b""):
    return subprocess.run(["openssl", *args], input=data, stdout=subprocess.PIPE,
                          check=True, timeout=10).stdout

path = "/tmp/operator.pem"
openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", path)
public_key = openssl("pkey", "-in", path, "-pubout").decode()
password_hash = bcrypt.hashpw(b"test maintainer", bcrypt.gensalt(rounds=4)).decode()
print(json.dumps([public_key, password_hash]), flush=True)
for _ in range(2):
    data = base64.b64decode(sys.stdin.readline(), validate=False)
    assert data.startswith(b"RIRRd-Account-v1\n")
    signature = openssl("dgst", "-sha256", "-sign", path, data=data)
    print(base64.b64encode(signature).decode(), flush=True)

submission = RPSLChangeSubmission(**json.loads(sys.stdin.readline()))
token = uuid.UUID(submission.api_keys[0])
assert token.version == 4 and str(token) == submission.api_keys[0]
warnings.filterwarnings("ignore", message=r"relationship .* conflicts with relationship", category=sa.exc.SAWarning)
with sa.create_engine("sqlite://").begin() as db:
    db.exec_driver_sql("CREATE TABLE auth_mntner(pk TEXT PRIMARY KEY, rpsl_mntner_source TEXT, rpsl_mntner_pk TEXT)")
    db.exec_driver_sql("CREATE TABLE auth_api_token(pk TEXT PRIMARY KEY, token TEXT, name TEXT, creator_id TEXT, "
                       "mntner_id TEXT, ip_restriction TEXT, enabled_webapi BOOLEAN, enabled_email BOOLEAN, "
                       "created DATETIME, updated DATETIME)")
    link = str(uuid.uuid4())
    db.exec_driver_sql("INSERT INTO auth_mntner VALUES (?, ?, ?)", (link, "TEST", "OWNER-MNT"))
    db.exec_driver_sql("INSERT INTO auth_api_token(pk,token,mntner_id,enabled_webapi,enabled_email) VALUES (?,?,?,1,0)",
                       (str(uuid.uuid4()), str(token), link))
    validator = AuthValidator(SimpleNamespace(_connection=db), origin=AuthoritativeChangeOrigin.webapi)
    validator.api_keys = submission.api_keys
    permitted = validator._api_key_match_for_mntner
    assert permitted(RPSLPerson(), "OWNER-MNT", "TEST")
    assert not permitted(RPSLPerson(), "PARENT-MNT", "TEST")
    assert not permitted(RPSLPerson(), "OWNER-MNT", "OTHER")
    assert not permitted(RPSLMntner(), "OWNER-MNT", "TEST")
    validator.origin = AuthoritativeChangeOrigin.email
    assert not permitted(RPSLPerson(), "OWNER-MNT", "TEST")
    validator.origin = AuthoritativeChangeOrigin.webapi
    db.exec_driver_sql("DELETE FROM auth_api_token")
    assert not permitted(RPSLPerson(), "OWNER-MNT", "TEST")
print("IRRd", version("irrd"), "checked issued UUID, maintainer, source, class, origin and revocation", flush=True)
"""


def exercise(binary, signer, root):
    public_key, password_hash = json.loads(signer.stdout.readline())
    config = root / "irrd.toml"
    config.write_text(
        'database = "registry.redb"\nsources = ["TEST"]\nauthoritative_sources = ["TEST"]\n'
        'listen = "127.0.0.1:0"\nmax_connections = 8\nio_timeout_seconds = 5\n'
        'max_snapshot_bytes = 65536\n[accounts]\ndirectory = "acl"\n'
    )
    (root / "acl").mkdir(mode=0o700)
    bootstrap = root / "bootstrap.rpsl"
    bootstrap.write_text(
        f"mntner: OWNER-MNT\nauth: BCRYPT-PW {password_hash}\nmnt-by: OWNER-MNT\nsource: TEST\n"
    )
    public = root / "public.pem"
    public.write_text(public_key)
    operator = b"isolated test operator\n"

    def run(*args, stdin=b""):
        return subprocess.run(
            [binary, "--config", config, *args], input=stdin,
            stdout=subprocess.PIPE, check=True, timeout=30,
        ).stdout

    run("import", "snapshot", "--source", "TEST", "--authoritative-restore", "--file", bootstrap)
    run("account", "init", "--user", "admin", "--public-key", public, stdin=operator)

    def apply(request, second=b""):
        action = root / "operation.json"
        action.write_text(json.dumps(request))
        args = ["--user", "admin", "--request", action]
        challenge = run("account", "challenge", *args)
        print(base64.b64encode(challenge).decode(), file=signer.stdin, flush=True)
        signature = root / "proof.der"
        signature.write_bytes(base64.b64decode(signer.stdout.readline()))
        result = run("account", "apply", *args, "--signature", signature, stdin=operator + second)
        return json.loads(result)

    scope = {"classes": ["person"], "operations": ["create"], "expires": int(time.time()) + 600}
    grant = apply({"action": "migrate", "user": "admin", "source": "TEST",
                   "maintainer": "OWNER-MNT", "scope": scope}, b"test maintainer\n")
    token = apply({"action": "issue_token", "grant": grant["grant"], "scope": scope})
    body = {"api_keys": [token["api_key"]],
            "objects": [{"object_text": "person: Synthetic Operator\nsource: TEST\n"}]}
    print(json.dumps(body), file=signer.stdin, flush=True)
    signer.stdin.close()
    message = signer.stdout.readline().strip()
    if signer.wait(timeout=20) or not message.startswith("IRRd "):
        raise RuntimeError("reference validator failed")
    print(message)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", default="irrd-454-oracle-reference:latest")
    parser.add_argument("--binary", default="target/release/rust-irrd", type=Path)
    args = parser.parse_args()
    command = [
        "docker", "run", "--rm", "--init", "-i", "--pull", "never",
        "--network", "none", "--cap-drop", "ALL", "--user", "irrd",
        "--security-opt", "no-new-privileges", "--read-only",
        "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=16m",
        "--pids-limit", "48", "--memory", "256m", "--cpus", "0.5",
        args.image, "python", "-B", "-c", WORKER,
    ]
    with tempfile.TemporaryDirectory() as folder, subprocess.Popen(
        command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
    ) as signer:
        exercise(args.binary.resolve(strict=True), signer, Path(folder))


if __name__ == "__main__":
    main()
