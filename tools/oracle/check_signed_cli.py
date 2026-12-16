#!/usr/bin/env python3
"""Exercise the offline CLI against an isolated, ephemeral GnuPG signer."""

import argparse
import base64
import json
import os
from pathlib import Path
import subprocess
import tempfile


# The registry never receives the signer's home directory. The worker exits
# when stdin closes or its one-minute lifetime is exceeded.
SIGNER = r"""
import base64, bcrypt, json, os, signal, subprocess, sys
signal.alarm(60)
os.environ["GNUPGHOME"] = "/tmp/gnupg"
os.mkdir("/tmp/gnupg", 0o700)

def gpg(*args, data=b""):
    return subprocess.run(
        ["gpg", "--batch", "--no-options", "--no-auto-key-locate", "--no-auto-key-retrieve", *args],
        input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True, timeout=15
    ).stdout

gpg("--generate-key", data=b'''%no-protection
Key-Type: eddsa
Key-Curve: ed25519
Key-Usage: sign cert
Name-Real: Synthetic Isolated Test
Name-Email: isolated@example.invalid
Expire-Date: 0
%commit
''')
fp = gpg("--with-colons", "--list-keys").decode().split("fpr:::::::::")[1].split(":")[0]
public = gpg("--armor", "--export", fp).decode()
fixture_hash = bcrypt.hashpw(b"synthetic owner", bcrypt.gensalt(rounds=4)).decode()
print(json.dumps([fp, public, fixture_hash, gpg("--version").splitlines()[0].decode()]), flush=True)
for line in sys.stdin:
    if line.strip() == "REVOKE":
        # GnuPG guards its generated public revocation certificate with a colon.
        with open(f"/tmp/gnupg/openpgp-revocs.d/{fp}.rev", "rb") as revocation:
            armor = revocation.read().split(b":-----BEGIN PGP PUBLIC KEY BLOCK-----", 1)[1]
        packet = gpg("--dearmor", data=b"-----BEGIN PGP PUBLIC KEY BLOCK-----" + armor)
        print(base64.b64encode(packet).decode(), flush=True)
        continue
    signature = gpg("--local-user", fp + "!", "--digest-algo", "SHA256", "--output", "-",
                    "--detach-sign", data=base64.b64decode(line))
    print(base64.b64encode(signature).decode(), flush=True)
"""


def exercise(binary, signer, root):
    fingerprint, armor, fixture_hash, version = json.loads(signer.stdout.readline())
    config = root / "irrd.toml"
    config.write_text(
        'database = "registry.redb"\nsources = ["TEST"]\nauthoritative_sources = ["TEST"]\n'
        'listen = "127.0.0.1:0"\nmax_connections = 8\nio_timeout_seconds = 5\n'
        'max_snapshot_bytes = 65536\nkey_lifecycle_sources = ["TEST"]\n'
    )

    def run(*args, stdin=b"", reject=None):
        output = subprocess.run(
            [binary, "--config", config, *args], input=stdin, capture_output=True, timeout=15
        )
        if reject is None:
            output.check_returncode()
        elif output.returncode == 0 or reject not in output.stderr:
            raise RuntimeError("missing expected rejection: " + reject.decode())
        return output.stdout

    bootstrap = root / "bootstrap.rpsl"
    bootstrap.write_text(
        "mntner: OWNER-MNT\nadmin-c: ADMIN-TEST\nupd-to: test@example.invalid\n"
        f"auth: BCRYPT-PW {fixture_hash}\nmnt-by: OWNER-MNT\nsource: TEST\n\n"
        "person: Test Administrator\naddress: Test Road\nphone: +1 202 555 0100\n"
        "e-mail: test@example.invalid\nnic-hdl: ADMIN-TEST\nmnt-by: OWNER-MNT\nsource: TEST\n"
    )
    run("import", "snapshot", "--source", "TEST", "--authoritative-restore", "--file", bootstrap)
    key = root / "public.rpsl"
    certif = "".join(f"certif: {line}\n" for line in armor.splitlines())
    key.write_text(
        f"key-cert: PGPKEY-{fingerprint[-8:]}\n{certif}mnt-by: OWNER-MNT\nsource: TEST\n"
    )
    run("update", "--source", "TEST", "--file", key, stdin=b"synthetic owner\n")
    context = os.urandom(16).hex().upper()
    config.write_text(
        config.read_text() + '[[signed_cli_delegations]]\nsource="TEST"\nmaintainer="OWNER-MNT"\n'
        f'context="{context}"\nfingerprint="{fingerprint}"\nkey_serial=1\n'
    )
    request = root / "request.txt"
    packet = root / "request.sig"
    for serial, action in [(1, "upsert"), (2, "delete")]:
        text = (
            f"RIRRd-Signed-Update-v1\ncontext: {context}\nsource: TEST\nmaintainer: OWNER-MNT\n"
            f"fingerprint: {fingerprint}\nkey-serial: 1\naction: {action}\nserial: {serial}\n\n"
            "route: 198.18.18.0/24\norigin: AS64496\nmnt-by: OWNER-MNT\nsource: TEST\n"
        ).encode()
        signer.stdin.write(base64.b64encode(text).decode() + "\n")
        signer.stdin.flush()
        packet.write_bytes(base64.b64decode(signer.stdout.readline()))
        command = ["signed-update", "--source", "TEST", "--file", request, "--signature", packet]
        if action == "delete":
            command.append("--delete")
        request.write_bytes(text.replace(b"AS64496", b"AS64497"))
        run(*command, stdin=b"synthetic owner\n", reject=b"invalid or stale signed CLI update")
        request.write_bytes(text)
        run(*command)
        run(*command, reject=b"current authoritative serial")
        print(f"{version} detached Ed25519 {action} accepted, tampering and replay rejected")
    status = json.loads(run("source", "status", "--source", "TEST"))
    if status["local_serial"] != 3:
        raise RuntimeError("unexpected final local serial")
    signer.stdin.write("REVOKE\n")
    signer.stdin.flush()
    revocation = base64.b64decode(signer.stdout.readline())
    packet.write_bytes(revocation[:-1] + bytes([revocation[-1] ^ 1]))
    command = ["update", "--source", "TEST", "--file", key, "--delete", "--revocation", packet]
    run(*command, stdin=b"synthetic owner\n", reject=b"invalid OpenPGP key revocation")
    packet.write_bytes(revocation)
    run(*command, stdin=b"synthetic owner\n")
    run("update", "--source", "TEST", "--file", key, stdin=b"synthetic owner\n", reject=b"has been revoked")
    print(f"{version} verified primary key revocation, rejected tampering and reuse")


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
        args.image, "python", "-B", "-c", SIGNER,
    ]
    with tempfile.TemporaryDirectory() as folder, subprocess.Popen(
        command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
    ) as signer:
        exercise(args.binary.resolve(strict=True), signer, Path(folder))
        signer.stdin.close()
        if signer.wait(timeout=10):
            raise RuntimeError("signer failed")


if __name__ == "__main__":
    main()
