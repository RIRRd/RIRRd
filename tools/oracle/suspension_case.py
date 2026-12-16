"""Compare published sets with release IRRd after each authority transition."""
import json
import secrets
import socket
import subprocess
import time
import urllib.error
import urllib.request


def exercise(root, lab):
    import bcrypt
    from irrd.rpsl.rpsl_objects import rpsl_object_from_text
    from irrd.storage.database_handler import DatabaseHandler
    from irrd.storage.models import JournalEntryOrigin
    from irrd.storage.queries import RPSLDatabaseQuery
    from irrd.updates.suspension import suspend_for_mntner, reactivate_for_mntner

    lab.configure_irrd(root, {"authoritative": True, "keep_journal": True}, True)
    db = DatabaseHandler()
    secret = secrets.token_hex(24)
    pw = root / "private.hash"
    pw.write_text(bcrypt.hashpw(secret.encode(), bcrypt.gensalt(rounds=10)).decode())
    candidate = lab.Client(root, "authority")
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        addr = sock.getsockname()
    candidate.config.write_text(candidate.config.read_text() + f'''
authoritative_sources = ["TEST"]
http_authoritative_updates = true
http_listen = "127.0.0.1:{addr[1]}"
worker_threads = 2
''')
    texts = [
        "mntner: A-MNT\nmnt-by: A-MNT\nauth: PGPKEY-12345678",
        "mntner: B-MNT\nmnt-by: B-MNT\nauth: PGPKEY-12345678",
        "route: 192.0.2.0/24\norigin: AS64496\nmnt-by: A-MNT",
        "route: 198.51.100.0/24\norigin: AS64496\nmnt-by: A-MNT, B-MNT",
    ]
    fixture = [text + "\nsource: TEST\n" for text in texts]
    objects = [rpsl_object_from_text(text, strict_validation=False) for text in fixture]
    for obj in objects:
        lab.same(obj.messages.errors(), [], "fixture")
        db.upsert_rpsl_object(obj, JournalEntryOrigin.auth_change)
    db.commit()
    source = root / "seed.rpsl"
    source.write_text("\n".join(fixture))
    candidate.command("import", "snapshot", "--source", "TEST", "--file", source,
                      "--authoritative-restore")

    def compare():
        rows = db.execute_query(RPSLDatabaseQuery().sources(["TEST"]))
        expected = {row["rpsl_pk"] for row in rows}
        verified = candidate.command("database", "verify")
        lab.same(verified["objects"], len(expected), "database verification")
        if expected:
            candidate.export.unlink(missing_ok=True)
            candidate.command("export", "snapshot", "--source", "TEST", "--public",
                              "--file", candidate.export)
            observed = {rpsl_object_from_text(row, strict_validation=False).pk()
                        for row in candidate.export.read_text().strip().split("\n\n")}
            lab.same(observed, expected, "active primary keys")

    def submit(action, index, password):
        body = {"objects": [{"source": "TEST", "request_type": action,
                             "mntner": objects[index].pk()}], "override": password}
        req = urllib.request.Request(f"http://127.0.0.1:{addr[1]}/v1/suspension/",
                                     json.dumps(body).encode(), {"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=5) as response:
            result = json.load(response)
            lab.same(result["summary"]["successful"], 1, "accepted suspension")
            return result["objects"][0]["changed"]

    compare()
    for action, index in [("suspend", 0), ("suspend", 1), ("reactivate", 0), ("reactivate", 1)]:
        proc = subprocess.Popen([lab.BINARY, "--config", candidate.config, "server",
                                 "--suspension-hash-file", pw], stdout=subprocess.DEVNULL)
        try:
            for _ in range(100):
                try:
                    socket.create_connection(addr, timeout=.2).close()
                    break
                except OSError:
                    if proc.poll() is not None:
                        raise RuntimeError("authority exited")
                    time.sleep(.025)
            try:
                submit(action, index, secrets.token_hex(24))
                raise AssertionError("unprivileged suspension")
            except urllib.error.HTTPError as exc:
                lab.same(exc.code, 403, "credential rejection")
            if action == "suspend":
                changes = suspend_for_mntner(db, objects[index])
            else:
                changes, warnings = reactivate_for_mntner(db, objects[index])
            db.commit()
            changed = submit(action, index, secret)
            lab.same(changed, len(changes), action + " count")
        finally:
            proc.terminate()
            proc.wait(timeout=5)
        compare()
        print("IRRd suspension match", action, objects[index].pk(), changed)
    db.close()
