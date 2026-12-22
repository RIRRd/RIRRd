#!/usr/bin/env python3
"""Qualify Rust NRTMv4 file interoperability with the pinned IRRd 4.5.6 release."""

import argparse
from contextlib import contextmanager
from dataclasses import dataclass, replace
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

VERSION = "4.5.6"
SOURCE = "TEST"
BINARY = "/rust-irrd"


def same(observed, expected, label):
    if observed != expected:
        raise AssertionError(f"{label}: expected {expected!r}, got {observed!r}")


def canonical(text):
    from irrd.rpsl.rpsl_objects import rpsl_object_from_text

    obj = rpsl_object_from_text(text, strict_validation=False)
    same(obj.messages.errors(), [], "fixture parse errors")
    same(obj.source(), SOURCE, "fixture source")
    return (obj.rpsl_object_class, obj.pk()), obj.render_rpsl_text()


@dataclass
class Publication:
    notification: Path
    session: str
    version: int
    files: tuple[Path, ...]
    objects: dict

    @property
    def cursor(self):
        return {"session_id": self.session, "version": self.version}


DATABASE = "postgresql://publisher@127.0.0.1:55432/postgres"
REDIS = "redis://127.0.0.1:56379/0"


def keys(root, name):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    private = root / name
    public = root / (name + ".pub")
    private.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    public.write_bytes(key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
    ))
    return private, public


def configure_irrd(root, settings, migrate, extra=None):
    from irrd.conf import config_init, get_setting

    config = {"irrd": {
        "database_url": DATABASE,
        "redis_url": REDIS,
        "piddir": "/tmp",
        "email": {"from": "admin@example.invalid", "smtp": "127.0.0.1"},
        "auth": {"gnupg_keyring": "/tmp"},
        "rpki": {"roa_source": None},
        "server": {"http": {"url": "http://127.0.0.1:8080"}},
        "sources": {SOURCE: settings},
        **(extra or {}),
    }}
    path = root / "irrd.yaml"
    path.write_text(json.dumps(config))
    config_init(str(path))
    same(get_setting("database_url"), DATABASE, "disposable database")
    same(get_setting("redis_url"), REDIS, "disposable Redis")
    if migrate:
        # Refuse to run migrations or a source reset against any other DB.
        from sqlalchemy import create_engine
        engine = create_engine(DATABASE)
        with engine.connect() as connection:
            same(connection.exec_driver_sql("SHOW cluster_name").scalar_one(),
                 "rirrd_disposable_nrtm4", "private PostgreSQL fixture")
        engine.dispose()
        subprocess.run(["irrd_database_upgrade", "--config", path], check=True,
                       timeout=30, capture_output=True)
    path.unlink()


class Publisher:
    """Use the release migrations, SQL storage, journal and real publisher."""

    def __init__(self, directory, signer, successor):
        from irrd.storage.database_handler import DatabaseHandler

        self.directory = directory
        self.directory.mkdir()
        self.configure(signer, successor, migrate=True)
        self.db = DatabaseHandler()

    def configure(self, signer, successor, migrate=False):
        from irrd.utils.crypto import eckey_private_key_as_str

        settings = {
            "authoritative": True,
            "keep_journal": True,
            "nrtm4_server_local_path": str(self.directory),
            "nrtm4_server_private_key": eckey_private_key_as_str(signer),
        }
        if successor:
            settings["nrtm4_server_private_key_next"] = eckey_private_key_as_str(successor)
        configure_irrd(self.directory.parent, settings, migrate)

    def change(self, text, *, delete=False):
        from irrd.storage.models import JournalEntryOrigin
        from irrd.rpsl.rpsl_objects import rpsl_object_from_text

        obj = rpsl_object_from_text(text, strict_validation=False)
        same(obj.messages.errors(), [], "fixture input")
        same(obj.source(), SOURCE, "fixture source")
        if delete:
            self.db.delete_rpsl_object(JournalEntryOrigin.auth_change, rpsl_object=obj)
        else:
            self.db.upsert_rpsl_object(obj, JournalEntryOrigin.auth_change)

    def publish(self, name, signer, successor=None):
        from irrd.mirroring.nrtm4 import UPDATE_NOTIFICATION_FILENAME
        from irrd.mirroring.nrtm4.nrtm4_server import NRTM4ServerWriter
        from irrd.storage.queries import DatabaseStatusQuery, RPSLDatabaseQuery
        from irrd.utils.crypto import eckey_from_str, eckey_public_key_as_str, jws_deserialize

        self.db.commit()
        self.configure(signer, successor)
        NRTM4ServerWriter(SOURCE, self.db).run()
        status = next(self.db.execute_query(DatabaseStatusQuery().source(SOURCE)))
        query = RPSLDatabaseQuery(["object_text"]).sources([SOURCE])
        objects = dict(canonical(row["object_text"]) for row in self.db.execute_query(query))
        # Preserve the UNF exactly as published before the next run replaces it.
        notification = self.directory.parent / (name + ".jose")
        notification.write_bytes((self.directory / UPDATE_NOTIFICATION_FILENAME).read_bytes())
        key = eckey_from_str(eckey_public_key_as_str(signer))
        payload = json.loads(jws_deserialize(notification.read_bytes(), key).payload)
        same(payload["source"], SOURCE, "signed source")
        same(payload["version"], status["nrtm4_server_version"], "signed version")
        same(payload["session_id"], str(status["nrtm4_server_session_id"]), "signed session")
        same(payload.get("next_signing_key"),
             eckey_public_key_as_str(successor) if successor else None, "successor")
        files = []
        for ref in [payload["snapshot"], *payload["deltas"]]:
            filename = ref["url"]
            same(Path(filename).name, filename, "local signed filename")
            file = self.directory / filename
            same(hashlib.sha256(file.read_bytes()).hexdigest(), ref["hash"], "signed SHA-256")
            files.append(file)
        return Publication(notification, payload["session_id"], payload["version"],
                           tuple(files), objects)


class Client:
    def __init__(self, root, name):
        self.config = root / f"{name}.toml"
        self.config.write_text(f'''database = "{name}.redb"
sources = ["TEST"]
listen = "127.0.0.1:0"
max_connections = 4
io_timeout_seconds = 3
database_cache_mib = 8
max_snapshot_bytes = 65536
''')
        self.export = root / f"{name}.rpsl"

    def command(self, *args, reject=None, stdin=None):
        completed = subprocess.run(
            [BINARY, "--config", self.config, *args],
            capture_output=True, text=True, timeout=5, input=stdin,
        )
        if reject is not None:
            if completed.returncode <= 0 or reject not in completed.stderr:
                raise AssertionError(f"expected rejection {reject!r}, got {completed.stderr[:500]!r}")
            return None
        if completed.returncode:
            raise RuntimeError(f"Rust {args[:2]} failed: {completed.stderr[:500]}")
        return json.loads(completed.stdout)

    def verify(self, publication, key, index, adds, deletes):
        flags = ["--snapshot", publication.files[0]] if not index else [
            "--delta", publication.files[index], "--delta-version", str(index + 1)
        ]
        report = self.command("source", "verify-nrtm4", "--source", SOURCE,
                              "--public-key", key, "--notification", publication.notification, *flags)
        same(report["notification"]["version"], publication.version, "verification version")
        same(report["notification"]["session_id"], publication.session, "verification session")
        stats = report["file"]
        same((stats["version"], stats["objects"], stats["deletions"]),
             (index + 1, adds, deletes), "verified file")

    def apply(self, publication, files, *, key=None, records=0, replace=False, reject=None):
        args = ["source", "apply-nrtm4", "--source", SOURCE,
                "--notification", publication.notification]
        if key:
            args.extend(["--public-key", key])
        for file in files:
            args.extend(["--file", file])
        report = self.command(*args, reject=reject)
        if report is not None:
            same(report, {"source": SOURCE, **publication.cursor, "records": records,
                          "replaced_snapshot": replace}, "committed transition")
            self.check(publication)

    def check(self, publication):
        # These are fresh processes. Every check reopens the on-disk database.
        status = self.command("source", "status", "--source", SOURCE)
        same(status, {"source": SOURCE, "serial": None, "local_serial": None,
                      "nrtm4": publication.cursor}, "persisted cursor")
        verified = self.command("database", "verify")
        same(verified["objects"], len(publication.objects), "database verification")
        same(self.public_objects(len(publication.objects)), publication.objects, "public records")

    def public_objects(self, count):
        self.export.unlink(missing_ok=True)
        self.command("export", "snapshot", "--source", SOURCE, "--public", "--file", self.export)
        records = self.export.read_text().strip().split("\n\n")
        same(len(records), count, "public export count")
        return dict(canonical(record) for record in records)


def wait_for_services():
    import irrd

    same(irrd.__version__, VERSION, "installed IRRd")
    for port in [55432, 56379]:
        deadline = time.monotonic() + 12
        while True:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=2):
                    break
            except ConnectionRefusedError:
                if time.monotonic() >= deadline:
                    raise RuntimeError(f"isolated service unavailable on {port}")
                time.sleep(0.1)


def exercise(root):
    from irrd.utils.crypto import eckey_public_key_as_str
    from joserfc.jwk import ECKey

    first = ECKey.generate_key()
    second = ECKey.generate_key()
    a = root / "a.pem"
    b = root / "b.pem"
    a.write_text(eckey_public_key_as_str(first))
    b.write_text(eckey_public_key_as_str(second))

    def obj(text):
        return text + "\nsource: TEST\n"

    ipv4 = obj("route: 192.0.2.0/24\norigin: AS64496")
    ipv6 = obj("route6: 2001:db8:100::/48\norigin: AS64496")
    rows = Publisher(root / "published", first, second)
    for text in [
        obj("aut-num: AS64496\nas-name: LAB-ONE"), ipv4, ipv6,
        obj("as-set: AS64496:AS-LAB\nmembers: AS64496"),
    ]:
        rows.change(text)
    one = rows.publish("initial", first, second)
    rows.change(obj("aut-num: AS64496\nas-name: LAB-RENAMED"))
    rows.change(obj("aut-num: AS64497\nas-name: LAB-TWO"))
    rows.change(obj("route: 198.51.100.0/24\norigin: AS64497"))
    rows.change(ipv6, delete=True)
    two = rows.publish("next", first, second)
    rows.change(obj("as-set: AS64496:AS-LAB\nmembers: AS64496, AS64497"))
    rows.change(obj("route6: 2001:db8:200::/48\norigin: AS64497"))
    rows.change(ipv4, delete=True)
    three = rows.publish("rotated", second)
    same([x.version for x in [one, two, three]], [1, 2, 3], "IRRd versions")
    same(three.files[:2], two.files, "unchanged upstream file references")
    same(three.files[:1], one.files, "unchanged upstream snapshot")
    same(len(three.files), 3, "signed file count")
    snapshot, delta2, delta3 = three.files

    client = Client(root, "incremental")
    client.verify(one, a, 0, 4, 0)
    client.verify(two, a, 1, 3, 1)
    client.verify(three, b, 2, 2, 1)
    print(f"PASS IRRd {VERSION} ES256 notifications and original gzip snapshot + two deltas")
    client.apply(one, [snapshot], key=b, reject="signature verification failed")
    client.apply(one, [snapshot], key=a, records=4, replace=True)
    forged = root / "changed-signature.jose"
    signed, signature = three.notification.read_bytes().rsplit(b".", 1)
    forged.write_bytes(signed + b"." + (b"B" if signature[:1] == b"A" else b"A") + signature[1:])
    client.apply(replace(three, notification=forged), [delta2, delta3],
                 reject="signature verification failed")
    client.check(one)
    print("PASS wrong bootstrap key and altered signature refused")
    bad = root / "damaged.gz"
    damaged = bytearray(delta3.read_bytes())
    damaged[-1] ^= 1
    bad.write_bytes(damaged)
    client.apply(three, [delta2, bad], reject="hash does not match")
    client.check(one)
    print("PASS damaged final delta rejected, first snapshot and trust intact")
    client.apply(two, [delta2], records=4)
    client.apply(one, [snapshot], reject="older than committed state")
    client.check(two)
    client.apply(three, [delta3], records=3)
    client.apply(three, [])
    client.apply(two, [delta2], reject="signature verification failed")
    client.check(three)
    print("PASS add/modify/delete, old version refusal, key rotation, no-op and old signer refusal")

    catchup = Client(root, "catchup")
    catchup.apply(one, [snapshot], key=a, records=4, replace=True)
    catchup.apply(three, [delta2, delta3], records=7)
    fresh = Client(root, "fresh")
    fresh.apply(three, [snapshot, delta2, delta3], key=b, records=11, replace=True)
    same(client.export.read_bytes(), fresh.export.read_bytes(), "fresh bootstrap export")
    same(client.export.read_bytes(), catchup.export.read_bytes(), "catch-up export")
    print("PASS v1 to v3 catch-up and fresh bootstrap produce identical verified exports")

    # Real full-source re-import in this disposable, isolated database.
    rows.db.delete_all_rpsl_objects_with_journal(SOURCE)
    rows.db.commit()
    for text in [
        obj("aut-num: AS64498\nas-name: NEW-SESSION"),
        obj("route6: 2001:db8:300::/48\norigin: AS64498"),
    ]:
        rows.change(text)
    replacement = rows.publish("replacement", second)
    rows.db.close()
    same(replacement.version, 1, "replacement session version")
    if replacement.session == three.session:
        raise AssertionError("expected a new IRRd session")
    client.verify(replacement, b, 0, 2, 0)
    client.apply(replacement, replacement.files, records=2, replace=True)
    client.apply(three, three.files, reject="retired session")
    client.check(replacement)
    print("PASS signed session rollover v3 to v1, old objects removed and retired session rejected")


# Match the release oracle's two local image digests. None of these containers
# can route to the host, a Docker bridge or any external registry.
POSTGRES = "postgres:18.0-bookworm@sha256:3f55f8895c4ed50603e2fbdfc72fffeeaba3173321fee5cb825bbbeb30d9d854"
REDIS_IMAGE = "redis:8.2.3-bookworm@sha256:0908d9af26bf9b985e984a40a5eb82eed229b07a3317eee6843832c3cc3a9619"


def container(user, network, memory):
    return [
        "docker", "run", "--rm", "--init", "--pull=never", "--read-only",
        "--network", network, "--user", user, "--cap-drop=ALL",
        "--security-opt=no-new-privileges", "--entrypoint", "/usr/bin/timeout",
        "--pids-limit=48", f"--memory={memory}m", f"--memory-swap={memory}m",
        "--cpus=0.5",
    ]


@contextmanager
def service(user, image, network, memory, volume, command, lifetime=150):
    args = container(user, network, memory) + [
        "--detach", "--tmpfs", f"{volume}:rw,noexec,nosuid,nodev,size=4m,mode=1777",
        "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=128m,mode=1777",
        image, "--kill-after=3s", f"{lifetime}s", *command,
    ]
    identity = subprocess.check_output(args, timeout=15, text=True).strip()
    try:
        yield identity
    finally:
        # Only the newly created container ID is stopped. Each has --rm and
        # an independent lifetime bound in case the harness is interrupted.
        subprocess.run(["docker", "stop", "--time", "4", identity],
                       timeout=10, check=True, stdout=subprocess.DEVNULL)


def run_isolated(candidate, image, case=None, seconds=90, helpers=()):
    postgres = [
        "/bin/sh", "-ec",
        "initdb -D /tmp/db -U publisher --locale=C --encoding=UTF8 --auth=trust --no-sync "
        "&& exec postgres -D /tmp/db -k /tmp -h 127.0.0.1 -p 55432 "
        "-c cluster_name=rirrd_disposable_nrtm4 "
        "-c shared_buffers=8MB -c max_connections=20 -c max_parallel_workers=0",
    ]
    redis = [
        "redis-server", "--bind", "127.0.0.1", "--port", "56379", "--save", "",
        "--appendonly", "no", "--dir", "/tmp", "--maxmemory", "16mb",
    ]
    # Share only the private loopback device of the network-none DB container.
    with service("postgres", POSTGRES, "none", 192, "/var/lib/postgresql", postgres, seconds + 60) as db:
        namespace = "container:" + db
        with service("redis", REDIS_IMAGE, namespace, 64, "/data", redis, seconds + 60):
            extra = []
            if case:
                fixture = Path(__file__).resolve().with_name(case)
                extra = ["--mount", f"type=bind,src={fixture},dst=/consumer.py,readonly"]
            for name in helpers:  # Modules which the case loads by path.
                extra += ["--mount", f"type=bind,src={fixture.with_name(name)},dst=/{name},readonly"]
            subprocess.run(container("irrd", namespace, 384) + extra + [
                "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=64m,mode=1777",
                "--mount", f"type=bind,src={candidate},dst={BINARY},readonly",
                "--mount", f"type=bind,src={Path(__file__).resolve()},dst=/case.py,readonly",
                image, "--kill-after=2s", f"{seconds}s", "python", "-I", "-B", "-u", "/case.py",
                "--inside-consumer" if case else "--inside",
            ], check=True, timeout=seconds + 20)


def main():
    from oracle_release import RELEASES

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", default="rirrd-456-check-reference:latest")
    parser.add_argument("--binary", default="target/release/rust-irrd", type=Path)
    cases = parser.add_mutually_exclusive_group()
    cases.add_argument("--suspension", action="store_true", help="Compare authoritative suspension and restoration")
    cases.add_argument("--rust-publisher", action="store_true",
                        help="Consume Rust publications using IRRd's NRTM4Client")
    cases.add_argument("--rust-daemon", action="store_true",
                       help="Follow the scheduled publication of a running daemon with IRRd's NRTM4Client")
    cases.add_argument("--nrtm3-reload", action="store_true",
                       help="Mirror IRRd over NRTMv3 and reload from its exports after serial gaps")
    args = parser.parse_args()
    candidate = args.binary.resolve(strict=True)
    with candidate.open("rb") as binary:
        digest = hashlib.file_digest(binary, "sha256").hexdigest()
    image, serialized = subprocess.check_output([
        "docker", "image", "inspect", "--format", "{{.Id}} {{json .Config.Labels}}",
        args.image,
    ], text=True, timeout=10).split(" ", 1)
    labels = json.loads(serialized)
    same(labels["org.opencontainers.image.version"], VERSION, "image release")
    same(labels["org.opencontainers.image.revision"], RELEASES[VERSION][0], "image revision")
    print("IRRd", VERSION, RELEASES[VERSION][0], "image", image, flush=True)
    print("Candidate SHA-256", digest, flush=True)
    if args.rust_daemon:  # Some changes wait for the timer of a minute.
        run_isolated(candidate, image, "nrtm4_daemon_case.py", 480)
    elif args.nrtm3_reload:
        run_isolated(candidate, image, "nrtm3_reload_case.py", 240, ["nrtm4_daemon_case.py"])
    elif args.rust_publisher:
        run_isolated(candidate, image, "nrtm4_consumer.py")
    else:
        run_isolated(candidate, image, "suspension_case.py" if args.suspension else None)


if __name__ == "__main__":
    if sys.argv[1:] in (["--inside"], ["--inside-consumer"]):
        same(Path(__file__).resolve(), Path("/case.py"), "isolated test entrypoint")
        same([name for _, name in socket.if_nameindex()], ["lo"], "network isolation")
        if os.geteuid() == 0:
            raise SystemExit("unprivileged container required")
        os.umask(0o077)
        wait_for_services()
        with tempfile.TemporaryDirectory() as folder:
            if sys.argv[1] == "--inside-consumer":
                import runpy
                runpy.run_path("/consumer.py")["exercise"](Path(folder), sys.modules[__name__])
            else:
                exercise(Path(folder))
    else:
        main()
