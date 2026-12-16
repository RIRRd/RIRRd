#!/usr/bin/env python3
"""Compare local Maildir changes with the official IRRd mail handler in a network-none lab."""
import argparse
import base64
from collections import Counter
from email.utils import formatdate
import json
import os
import quopri
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import warnings
import time
from unittest.mock import patch


def wait(condition, process):
    end = time.monotonic() + 12
    while not condition():
        if process.poll() is not None or time.monotonic() > end:
            raise RuntimeError("Maildir consumer did not complete a test message")
        time.sleep(.05)


def exercise(root, lab):
    import bcrypt
    import logging
    import sqlalchemy
    from loopback_mail_fixture import deliver

    lab.configure_irrd(root, {"authoritative": True, "keep_journal": True}, migrate=True)
    # The pinned passlib version emits a handled package-version warning
    # before successfully checking bcrypt. Never print message metadata.
    logging.getLogger("passlib.handlers.bcrypt").setLevel(logging.ERROR)
    logging.getLogger("irrd.updates").setLevel(logging.WARNING)
    warnings.filterwarnings("ignore", message="relationship .* conflicts with relationship",
                            category=sqlalchemy.exc.SAWarning)
    from irrd.storage.database_handler import DatabaseHandler
    from irrd.storage.models import JournalEntryOrigin
    from irrd.rpsl.rpsl_objects import rpsl_object_from_text
    from irrd.updates.email import handle_email_submission
    from irrd.utils import email

    credential = "temporary mail fixture password"
    hash_text = bcrypt.hashpw(credential.encode(), bcrypt.gensalt(rounds=4)).decode()
    notify = "owner-nfy@example.invalid"
    alert = "owner-upd@example.invalid"
    sender = "unverified@example.invalid"
    owner = (f"mntner: OWNER-MNT\nadmin-c: BOOT-TEST\nupd-to: {alert}\n"
             f"mnt-nfy: {notify}\nauth: BCRYPT-PW {hash_text}\nmnt-by: OWNER-MNT\nsource: TEST\n")
    person = ("person: Mail Test\naddress: Documentation Road\nphone: +1 202 555 0100\n"
              "e-mail: user@example.invalid\nnic-hdl: BOOT-TEST\nmnt-by: OWNER-MNT\nsource: TEST\n")
    db = DatabaseHandler()
    for row in [owner, person]:
        obj = rpsl_object_from_text(row, strict_validation=False)
        lab.same(obj.messages.errors(), [], "initial maintainer fixture")
        db.upsert_rpsl_object(origin=JournalEntryOrigin.auth_change, rpsl_object=obj)
    db.commit()
    db.close()
    config = root / "irrd.toml"
    config.write_text('database = "registry.redb"\nsources = ["TEST"]\nauthoritative_sources = ["TEST"]\n'
                      'listen = "127.0.0.1:0"\nmax_connections = 8\nio_timeout_seconds = 5\n'
                      'max_snapshot_bytes = 65536\nworker_threads = 2\nmax_blocking_threads = 4\n')
    bootstrap = root / "bootstrap"
    bootstrap.write_text(owner + "\n" + person)
    cli = [lab.BINARY, "--config", config]
    subprocess.run([*cli, "import", "snapshot", "--authoritative-restore", "--source", "TEST",
                    "--file", bootstrap], capture_output=True, timeout=12, check=True)
    mailbox = root / "inbox"
    outbox = root / "outbox"
    for path in [mailbox, mailbox / "cur", mailbox / "new", mailbox / "tmp", outbox]:
        path.mkdir(mode=0o700)
    updated = person.replace("BOOT-TEST", "MAIL-TEST")
    revised = updated.replace("Documentation Road", "Revised Road")
    final = revised.replace("Revised Road", "Final Road")
    cases = [
        ("successful_create", updated, credential, notify, "7bit"),
        ("failed_modify", revised, "wrong test password", alert, "7bit"),
        ("successful_modify", revised, credential, notify, "quoted-printable"),
        ("successful_modify", final, credential, notify, "base64"),
        ("successful_delete", final + "delete: fixture completed\n", credential, notify, "7bit"),
    ]
    expected = []
    server = [*cli, "server", "--mail-inbox", mailbox, "--mail-recipient", "updates@example.invalid",
              "--mail-source", "TEST", "--mail-allow-passwords", "--mail-outbox", outbox]
    with subprocess.Popen(server, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) as process:
        try:
            for number, (action, body, password, contact, encoding) in enumerate(cases):
                entity = f"{body}password: {password}\n"
                if encoding == "base64":
                    entity = base64.encodebytes(entity.encode()).decode()
                elif encoding == "quoted-printable":
                    entity = quopri.encodestring(entity.encode(), quotetabs=True).decode()
                text = (f"From: {sender}\nTo: updates@example.invalid\nDate: {formatdate(usegmt=True)}\n"
                        f"Subject: Update\nMessage-ID: <case-{number}@example.invalid>\n"
                        "MIME-Version: 1.0\nContent-Type: text/plain; charset=utf-8\n"
                        f"Content-Transfer-Encoding: {encoding}\n\n{entity}")
                # Only intercept final delivery. IRRd itself parses and authenticates
                # each message, performs SQL updates, and resolves all recipients.
                reference = []
                with patch.object(email, "send_email", side_effect=lambda to, *_: reference.append(to)):
                    result = handle_email_submission(text)
                if result is None:
                    raise RuntimeError("reference handler rejected fixture")
                summary = result.submitter_report_json()["summary"]
                lab.same(summary[action], 1, "IRRd " + action)
                lab.same(set(reference) - {sender}, {contact}, "IRRd maintainer recipients")
                expected.append(contact)
                tmp = mailbox / "tmp" / str(number)
                tmp.write_text(text)
                tmp.rename(mailbox / "new" / str(number))
                wait(lambda: len(list(outbox.glob("*.json"))) == len(expected), process)
                wait(lambda: not any((mailbox / "cur").iterdir()), process)
                if number == 0:
                    # Redelivery with an added MTA header still has the same ID.
                    tmp.write_text("Received: by local.example.invalid\n" + text)
                    tmp.rename(mailbox / "new" / "duplicate")
                    wait(lambda: not any((mailbox / "new").iterdir())
                         and not any((mailbox / "cur").iterdir()), process)
                print("PASS", encoding, action, "and maintainer notification")
        finally:
            process.terminate()
            _, logs = process.communicate(timeout=12)
    if credential.encode() in logs or sender.encode() in logs:
        raise RuntimeError("private message data in daemon logs")
    status = json.loads(subprocess.check_output([*cli, "source", "status", "--source", "TEST"], timeout=12))
    lab.same(status["local_serial"], 4, "committed changes excluding denial and replay")
    messages = deliver(Path(lab.BINARY), outbox)
    lab.same(Counter(str(m["To"]) for m in messages), Counter(expected), "SMTP recipients")
    for m in messages:
        if any(value in str(m) for value in [credential, sender, "Documentation Road", "Revised Road", "Final Road"]):
            raise RuntimeError("private message data in notification")
    lab.same(deliver(Path(lab.BINARY), outbox), [], "no SMTP redelivery after acknowledgement")
    print("PASS Maildir replay and loopback SMTP handoff with unverified submitter suppressed")


def run(candidate, image, version):
    import check_nrtm4 as lab
    postgres = [
        "/bin/sh", "-ec",
        "initdb -D /tmp/db -U publisher --locale=C --encoding=UTF8 --auth=trust --no-sync "
        "&& exec postgres -D /tmp/db -k /tmp -h 127.0.0.1 -p 55432 "
        "-c cluster_name=rirrd_disposable_nrtm4 "
        "-c shared_buffers=8MB -c max_connections=20 -c max_parallel_workers=0",
    ]
    redis = ["redis-server", "--bind", "127.0.0.1", "--port", "56379", "--save", "",
             "--appendonly", "no", "--dir", "/tmp", "--maxmemory", "16mb"]
    here = Path(__file__).resolve()
    mounts = [(candidate, lab.BINARY), (here, "/case.py"), (Path(lab.__file__).resolve(), "/lab.py"),
              (here.parents[1] / "loopback_mail_fixture.py", "/loopback_mail_fixture.py")]
    with lab.service("postgres", lab.POSTGRES, "none", 192, "/var/lib/postgresql", postgres) as db:
        namespace = "container:" + db
        with lab.service("redis", lab.REDIS_IMAGE, namespace, 64, "/data", redis):
            command = lab.container("irrd", namespace, 512)
            for file, dest in mounts:
                command.extend(["--mount", f"type=bind,src={file},dst={dest},readonly"])
            subprocess.run(command + [
                "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=96m,mode=1777", image, "--kill-after=2s",
                "90s", "python", "-I", "-B", "-u", "/case.py", "--inside", version,
            ], check=True, timeout=110)


def main():
    from oracle_release import RELEASES
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=Path("target/release/rust-irrd"))
    parser.add_argument("--image", default="rirrd-456-check-reference:latest")
    args = parser.parse_args()
    image, serialized = subprocess.check_output([
        "docker", "image", "inspect", "--format", "{{.Id}} {{json .Config.Labels}}", args.image,
    ], text=True, timeout=10).split(" ", 1)
    labels = json.loads(serialized)
    version = labels["org.opencontainers.image.version"]
    if version not in RELEASES or labels["org.opencontainers.image.revision"] != RELEASES[version][0]:
        raise SystemExit("unreviewed IRRd image")
    print("IRRd", version, RELEASES[version][0], flush=True)
    run(args.binary.resolve(strict=True), image, version)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--inside":
        if (Path(__file__).resolve() != Path("/case.py") or os.geteuid() == 0
                or [name for _, name in socket.if_nameindex()] != ["lo"]):
            raise SystemExit("isolated worker required")
        sys.path.insert(0, "/")
        import lab
        lab.VERSION = sys.argv[2]
        os.umask(0o077)
        lab.wait_for_services()
        with tempfile.TemporaryDirectory() as directory:
            exercise(Path(directory), lab)
    else:
        main()
