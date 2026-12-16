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
import base64, bcrypt, json, logging, os, signal, subprocess, sys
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
    if line.startswith("SIGN-INLINE "):
        signed = gpg("--local-user", fp + "!", "--digest-algo", "SHA256", "--output", "-",
                     "--clearsign", data=base64.b64decode(line.split()[1]))
        print(base64.b64encode(signed).decode(), flush=True)
        continue
    if line.startswith("SIGN-MAIL "):
        signed = gpg("--local-user", fp + "!", "--digest-algo", "SHA256", "--output", "-",
                     "--armor", "--textmode", "--detach-sign", data=base64.b64decode(line.split()[1]))
        print(base64.b64encode(signed).decode(), flush=True)
        continue
    if line.startswith(("READ-MAIL ", "READ-INLINE ")):
        import contextlib
        from pathlib import Path
        from importlib.metadata import version
        from irrd.conf import config_init
        from irrd.utils.email import EmailParser
        from irrd.utils.pgp import get_gpg_instance
        inline = line.startswith("READ-INLINE ")
        with contextlib.redirect_stdout(sys.stderr):
            # Import only the public key to a separate, ephemeral IRRd keyring.
            config = Path("/tmp/reader/config.yaml")
            if not config.is_file():
                Path("/tmp/reader/gnupg").mkdir(parents=True, mode=0o700)
                config.write_text(Path("/etc/irrd.yaml").read_text().replace("/var/lib/irrd", "/tmp/reader"))
                config_init(str(config))
                # Keep the synthetic key identifier and GnuPG diagnostics out of CI logs.
                logging.getLogger("irrd.utils.pgp").setLevel(logging.ERROR)
                logging.getLogger("gnupg").setLevel(logging.ERROR)
                imported = get_gpg_instance().import_keys(public)
                assert imported.fingerprints == [fp], "public key import failed"
            raw = base64.b64decode(line.split()[1]).decode("ascii")
            parsed = EmailParser(raw)
            assert parsed.pgp_fingerprint == fp, "IRRd verification failed"
            assert parsed.message_from == "signer@example.invalid"
            assert parsed.message_subject == "RIRRd update"
            assert parsed.message_id == ("<test-4@example.invalid>" if inline else "<test-3@example.invalid>")
            assert "route: 198.18.18.0/24" in parsed.body
            assert ("action: delete" if inline else "action: upsert") in parsed.body
            assert "BEGIN PGP SIGNATURE" not in parsed.body
            assert not EmailParser(raw.replace("AS64496", "AS64497")).pgp_fingerprint
        kind = "cleartext" if inline else "MIME"
        print(f"IRRd {version('irrd')} verified {kind} body and sender metadata, rejected tampering", flush=True)
        continue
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
        "mntner: OWNER-MNT\nadmin-c: ADMIN-TEST\nupd-to: test@example.invalid\nmnt-nfy: notices@example.invalid\n"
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
        'mail_from="signer@example.invalid"\nmail_to="registry@example.invalid"\n'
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
    spool = root / "spool"
    spool.mkdir(mode=0o700)
    date = "Wed, 16 Dec 2026 09:00:00 +0000"
    signed = (
        "Content-Type: text/plain; charset=utf-8\nContent-Transfer-Encoding: 7bit\n\n"
        "RIRRd-Signed-Mail-v1\nfrom: signer@example.invalid\nto: registry@example.invalid\n"
        f"date: {date}\nmessage-id: <test-3@example.invalid>\nsubject: RIRRd update\n\n"
        f"RIRRd-Signed-Update-v1\ncontext: {context}\nsource: TEST\nmaintainer: OWNER-MNT\n"
        f"fingerprint: {fingerprint}\nkey-serial: 1\naction: upsert\nserial: 3\n\n"
        "route: 198.18.18.0/24\norigin: AS64496\nmnt-by: OWNER-MNT\nsource: TEST\n"
    ).replace("\n", "\r\n").encode()
    signer.stdin.write("SIGN-MAIL " + base64.b64encode(signed).decode() + "\n")
    signer.stdin.flush()
    signature = base64.b64decode(signer.stdout.readline()).decode().strip().replace("\n", "\r\n")
    message = (
        "From: signer@example.invalid\r\nTo: registry@example.invalid\r\n"
        f"Date: {date}\r\nMessage-ID: <test-3@example.invalid>\r\nSubject: RIRRd update\r\n"
        'MIME-Version: 1.0\r\nContent-Type: multipart/signed; protocol="application/pgp-signature";\r\n'
        ' micalg=pgp-sha256; boundary="irr-lab"\r\n\r\n--irr-lab\r\n'
        + signed.decode()
        + "\r\n--irr-lab\r\nContent-Type: application/pgp-signature\r\n"
        "Content-Transfer-Encoding: 7bit\r\n\r\n" + signature + "\r\n--irr-lab--\r\n"
    ).encode()
    signer.stdin.write("READ-MAIL " + base64.b64encode(message).decode() + "\n")
    signer.stdin.flush()
    comparison = signer.stdout.readline().strip()
    if not comparison.startswith("IRRd "):
        raise RuntimeError("upstream PGP/MIME comparison failed")
    print(comparison)
    command = ["mail-update", "--source", "TEST", "--file", request, "--spool", spool]
    request.write_bytes(message.replace(b"AS64496", b"AS64497"))
    run(*command, reject=b"invalid or stale signed CLI update")
    if any(spool.iterdir()):
        raise RuntimeError("unexpected mail for unverified request")
    request.write_bytes(message)
    run(*command)
    run(*command, reject=b"current authoritative serial")
    reports = list(spool.iterdir())
    if len(reports) != 1 or reports[0].suffix != ".json":
        raise RuntimeError("expected one committed mail batch")
    report = json.loads(reports[0].read_text())
    if report["notifications"] != ["notices@example.invalid"] or report["status"] != "accepted":
        raise RuntimeError("wrong notification routing")
    print("RIRRd accepted matching signed mail, rejected tampering and replay, spooled one report")
    # Sign the same explicit request profile without the inner MIME headers.
    # GnuPG handles the cleartext separator. Convert LF output to SMTP CRLF.
    clear = (signed.split(b"\r\n\r\n", 1)[1]
             .replace(b"test-3@", b"test-4@")
             .replace(b"serial: 3", b"serial: 4")
             .replace(b"action: upsert", b"action: delete")
             .replace(b"\r\n", b"\n"))
    signer.stdin.write("SIGN-INLINE " + base64.b64encode(clear).decode() + "\n")
    signer.stdin.flush()
    armor = base64.b64decode(signer.stdout.readline()).replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    headers = message.split(b"Content-Type:", 1)[0].replace(b"test-3@", b"test-4@")
    inline = headers + b"Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 7bit\r\n\r\n" + armor
    signer.stdin.write("READ-INLINE " + base64.b64encode(inline).decode() + "\n")
    signer.stdin.flush()
    comparison = signer.stdout.readline().strip()
    if not comparison.startswith("IRRd "):
        raise RuntimeError("upstream inline comparison failed")
    print(comparison)
    request.write_bytes(inline.replace(b"AS64496", b"AS64497"))
    run(*command, "--delete", reject=b"invalid or stale signed CLI update")
    request.write_bytes(inline)
    run(*command, reject=b"does not match an active delegation or action")
    run(*command, "--delete")
    run(*command, "--delete", reject=b"current authoritative serial")
    reports = [json.loads(path.read_text()) for path in spool.glob("*.json")]
    if (len(reports) != 2 or sorted(r["action"] for r in reports) != ["create", "delete"]
            or any(r["notifications"] != ["notices@example.invalid"] or r["status"] != "accepted"
                   for r in reports)):
        raise RuntimeError("unexpected inline notification routing")
    print("RIRRd accepted matching inline deletion, rejected tampering, action mismatch and replay")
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
