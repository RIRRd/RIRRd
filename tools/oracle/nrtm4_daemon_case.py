"""Scheduled publication of a running daemon, read by the pinned IRRd.

Runs only inside check_nrtm4.py's disposable IRRd 4.5.6 lab. IRRd's own NRTMv4
server first publishes a sequence of changes to objects, validator data and
scope. The daemon then publishes the same sequence and has to write the same
records. IRRd's client follows it, also across kills, restarts, a key rotation
and a source loaded again.
"""

import datetime
import gzip
import hashlib
import json
import os
import random
import re
import signal
import socket
import socketserver
import subprocess
import threading
import time


def records(data):
    """Header and items of an NRTMv4 snapshot or delta."""
    items = [json.loads(item) for item in gzip.decompress(data).decode().split("\x1e") if item.strip()]
    return items[0], items[1:]


def named(lab, items):
    result = []
    for item in items:
        if item.get("action") == "delete":
            result.append(("delete", item["object_class"], item["primary_key"]))
        else:
            result.append((item.get("action", "snapshot"), *lab.canonical(item["object"])[0]))
    return sorted(result)


def obj(text):
    return text + "\nsource: TEST\n"


ROUTE = obj("route: 192.0.2.0/25\norigin: AS64496")
OTHER = obj("route: 192.0.2.128/25\norigin: AS64496")
ROUTE6 = obj("route6: 2001:db8:100::/48\norigin: AS64496")
SCOPED = obj("route: 198.51.100.0/24\norigin: AS64500")
HOLDER = obj("aut-num: AS64500\nas-name: LAB-SCOPED")
START = [
    ROUTE, OTHER, ROUTE6, SCOPED, HOLDER,
    obj("aut-num: AS64496\nas-name: LAB-ONE"),
    obj("mntner: LAB-MNT\nauth: MD5-PW hidden-fixture"),
]
FIRST = obj("as-set: AS64496:AS-LAB\nmembers: AS64496")
# Prefixes which another ASN is authorized for, ASNs out of scope, operations.
STEPS = [
    (["192.0.2.128/25"], [], [("ADD", FIRST)]),
    (["192.0.2.128/25"], [], [
        ("ADD", obj("aut-num: AS64496\nas-name: LAB-RENAMED")),
        ("ADD", obj("aut-num: AS64497\nas-name: LAB-TWO")),
        ("ADD", obj("aut-num: AS64497\nas-name: LAB-AGAIN")),
        ("DEL", ROUTE6),
    ]),
    # One becomes invalid, and the other visible.
    (["192.0.2.0/25"], [], []),
    # Hidden objects change next to a visible one.
    (["192.0.2.0/25"], [], [
        ("ADD", ROUTE.replace("origin", "remarks: hidden-change\norigin")),
        ("ADD", obj("route6: 2001:db8:200::/48\norigin: AS64497")),
    ]),
    # Only a hidden object changes: no version.
    (["192.0.2.0/25"], [], [("ADD", ROUTE)]),
    ([], ["64500"], []),
    ([], ["64500"], [("ADD", HOLDER.replace("SCOPED", "HIDDEN")), ("ADD", ROUTE6)]),
    ([], [], [("DEL", OTHER)]),
]
# IRRd announces that an object which is hidden already was deleted. The daemon
# does not, so these steps are IRRd's alone.
HIDDEN_DELETE = [(["192.0.2.0/25"], [], []), (["192.0.2.0/25"], [], [("DEL", ROUTE)])]


def write_roas(path, prefixes):
    path.write_text(json.dumps({
        "metadata": {"buildtime": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")},
        "roas": [{"asn": "AS64499", "prefix": prefix, "maxLength": int(prefix.split("/")[1]), "ta": "lab"}
                 for prefix in ["203.0.113.0/24", *prefixes]],
    }))


def reference(root, lab):
    """What IRRd's own server writes for each step."""
    from irrd.mirroring.mirror_runners_import import ROAImportRunner, ScopeFilterUpdateRunner
    from irrd.mirroring.nrtm4 import UPDATE_NOTIFICATION_FILENAME
    from irrd.mirroring.nrtm4.nrtm4_server import NRTM4ServerWriter
    from irrd.mirroring.nrtm_operation import NRTMOperation
    from irrd.storage.database_handler import DatabaseHandler
    from irrd.storage.models import DatabaseOperation
    from irrd.utils.crypto import eckey_private_key_as_str, jws_deserialize
    from joserfc.jwk import ECKey

    directory = root / "reference"
    directory.mkdir()
    roas = root / "reference.json"
    key = ECKey.generate_key()
    written, version = [], 0
    actions = {"ADD": DatabaseOperation.add_or_update, "DEL": DatabaseOperation.delete}
    for number, (invalid, scoped, operations) in enumerate(STEPS + HIDDEN_DELETE):
        write_roas(roas, invalid)
        lab.configure_irrd(root, {
            "authoritative": True,
            "keep_journal": True,
            "nrtm4_server_local_path": str(directory),
            "nrtm4_server_private_key": eckey_private_key_as_str(key),
        }, number == 0, {
            "rpki": {"roa_source": roas.as_uri(), "notify_invalid_enabled": False},
            **({"scopefilter": {"asns": scoped}} if scoped else {}),
        })
        if not number:
            operations = [("ADD", text) for text in START] + operations
        ROAImportRunner().run()
        ScopeFilterUpdateRunner().run()
        db = DatabaseHandler()
        try:
            for action, text in operations:
                done = NRTMOperation("TEST", actions[action], None, "lab", object_text=text,
                                     rpki_aware=True).save(db)
                lab.same(done, True, "reference operation")
            db.commit()
            NRTM4ServerWriter("TEST", db).run()
            db.commit()
        finally:
            db.close()
        compact = (directory / UPDATE_NOTIFICATION_FILENAME).read_bytes()
        payload = json.loads(jws_deserialize(compact, key).payload)
        if payload["version"] == version:
            written.append(None)
            continue
        lab.same(payload["version"], version + 1, "reference version")
        version += 1
        file = payload["deltas"][-1] if number else payload["snapshot"]
        written.append(named(lab, records((directory / file["url"]).read_bytes())[1]))

    db = DatabaseHandler()
    db.delete_all_rpsl_objects_with_journal("TEST")
    db.commit()
    db.close()
    withdrawn = [("delete", "route", "192.0.2.0/25AS64496")]
    lab.same(written[len(STEPS):], [withdrawn, withdrawn], "IRRd repeats the deletion of a hidden object")
    return written[:len(STEPS)]


class Upstream(socketserver.ThreadingTCPServer):
    """The part of an NRTMv3 server which the daemon's mirror asks for."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), Session)
        self.operations = []
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def text(self, first):
        last = len(self.operations)
        text = f"%START Version: 3 TEST:{first}-{last}\n\n"
        for serial in range(first, last + 1):
            action, record = self.operations[serial - 1]
            text += f"{action} {serial}\n\n{record}\n"
        return text + "%END TEST\n"


class Session(socketserver.StreamRequestHandler):
    def handle(self):
        asked = re.fullmatch(r"-g TEST:3:(\d+)-(\w+)\n", self.rfile.readline().decode())
        first = int(asked[1])
        text = "% Warning: there are no newer updates available\n"
        if first <= len(self.server.operations):
            text = self.server.text(first)
        self.wfile.write(text.encode())


class Watcher(threading.Thread):
    """Reads all the time, as the slowest or fastest client may."""

    def __init__(self, public, notification, keys):
        super().__init__(daemon=True)
        self.public, self.notification, self.keys = public, notification, keys
        self.ended, self.error, self.seen = threading.Event(), None, []

    def run(self):
        try:
            while not self.ended.wait(0.02):
                self.look()
        except BaseException as error:
            self.error = error

    def look(self):
        from irrd.utils.crypto import eckey_from_str, jws_deserialize
        from joserfc.errors import BadSignatureError

        if not self.notification.exists() and not self.seen:
            return
        compact = self.notification.read_bytes()
        if self.seen and self.seen[-1][0] == compact:
            return
        payload = None
        for key in self.keys:
            try:
                payload = json.loads(jws_deserialize(compact, eckey_from_str(key.read_text())).payload)
                break
            except (BadSignatureError, ValueError):
                pass
        assert payload, "notification without a valid signature"
        cursor = (payload["session_id"], payload["version"])
        if self.seen:
            before = self.seen[-1][1]
            assert cursor[0] != before[0] or cursor[1] >= before[1], "version went backwards"
            assert cursor[0] == before[0] or cursor[0] not in {old[1][0] for old in self.seen}
        versions = [delta["version"] for delta in payload["deltas"]]
        assert versions == list(range(versions[0], payload["version"] + 1)) if versions else True
        assert payload["snapshot"]["version"] + 1 >= min([*versions, payload["version"] + 1])
        for file in [payload["snapshot"], *payload["deltas"]]:
            data = (self.public / file["url"]).read_bytes()
            assert hashlib.sha256(data).hexdigest() == file["hash"], "file does not match"
            assert b"hidden-" not in gzip.decompress(data), "hidden text published"
        self.seen.append((compact, cursor))

    def check(self):
        if self.error:
            raise self.error


class Daemon:
    def __init__(self, root, lab, key, following, roas, endpoint):
        self.root, self.lab = root, lab
        self.producer = lab.Client(root, "daemon")
        self.base = self.producer.config.read_text()
        self.key, self.following, self.roas, self.endpoint = key, following, roas, endpoint
        self.feed = root / "daemon-feed"
        self.feed.mkdir()
        self.public = self.feed / "public"
        self.process = None
        self.log = root / "daemon.log"
        self.configure([])

    def configure(self, scoped):
        scope = f"[query_scope]\nasns = {json.dumps(scoped)}\n" if scoped else ""
        self.producer.config.write_text(f'''rpki_rov_filter = true
{self.base}
[rpki]
export = "{self.roas}"
reload_seconds = 1
{scope}[nrtm3_sync.TEST]
endpoint = "{self.endpoint}"
interval_seconds = 1
[nrtm4_publish.TEST]
directory = "{self.feed}"
private_key = "{self.key}"
next_private_key = "{self.following}"
min_free_bytes = 1048576
''')

    def start(self, wait=True):
        with self.log.open("wb") as log:
            self.process = subprocess.Popen(
                [self.lab.BINARY, "--config", self.producer.config, "server"],
                stdout=subprocess.DEVNULL, stderr=log,
                env={**os.environ, "RUST_LOG": "info,rust_irrd=debug"})
        if wait:
            self.logged("NRTMv4 publication updated", "NRTMv4 notification renewed",
                        "NRTMv4 publication failed")

    def logged(self, *wanted, count=1, seconds=80):
        """Wait until the running daemon has logged one of the messages."""
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            text = self.log.read_text()
            if sum(text.count(message) for message in wanted) >= count:
                assert "NRTMv4 publication failed" not in text, text[-2000:]
                return
            if self.process.poll() is not None:
                raise AssertionError(text[-2000:])
            time.sleep(0.05)
        raise AssertionError(f"not logged: {wanted}: {self.log.read_text()[-2000:]}")

    def stop(self, number=signal.SIGTERM):
        self.process.send_signal(number)
        self.process.wait(timeout=20)
        if number == signal.SIGTERM:
            self.lab.same(self.process.returncode, 0, "clean shutdown")
        self.process = None


def exercise(root, lab):
    import pydantic.main  # Load the upstream model base before IRRd imports its schemas.
    from irrd.mirroring.nrtm4 import UPDATE_NOTIFICATION_FILENAME
    from irrd.mirroring.nrtm4.nrtm4_client import NRTM4Client
    from irrd.storage.database_handler import DatabaseHandler
    from irrd.storage.queries import RPSLDatabaseQuery
    from irrd.utils.crypto import eckey_from_str, jws_deserialize

    same = lab.same
    expected = reference(root, lab)
    same([index for index, step in enumerate(expected) if step is None], [4],
         "IRRd steps without a version")
    print(f"PASS IRRd {lab.VERSION} publishes objects by visibility: {sum(map(len, filter(None, expected)))} records")

    first, first_public = lab.keys(root, "first")
    second, second_public = lab.keys(root, "second")
    following = root / "following"
    roas = root / "roas.json"
    write_roas(roas, STEPS[0][0])
    upstream = Upstream()
    daemon = Daemon(root, lab, first, following, roas, "127.0.0.1:%d" % upstream.server_address[1])
    notification = daemon.public / UPDATE_NOTIFICATION_FILENAME
    watcher = Watcher(daemon.public, notification, [first_public, second_public])
    current_key = [first_public]

    def payload():
        key = eckey_from_str(current_key[0].read_text())
        return json.loads(jws_deserialize(notification.read_bytes(), key).payload)

    def offline(operations):
        """Apply to the stopped registry, so that starting publishes them."""
        serial = len(upstream.operations) + 1
        upstream.operations += operations
        if operations:
            transcript = root / "transcript"
            transcript.write_text(upstream.text(serial))
            base = ["--base-serial", "0"] if serial == 1 else []
            daemon.producer.command("source", "apply-nrtm3", "--source", "TEST",
                                    "--file", transcript, *base)

    def load(objects):
        seed = root / "seed"
        seed.write_text("\n".join(objects))
        daemon.producer.command("import", "snapshot", "--source", "TEST", "--file", seed)
        upstream.operations.clear()

    def visible(invalid=(), scoped=()):
        """What the stopped registry holds, without the hidden objects."""
        export = root / "visible.rpsl"
        export.unlink(missing_ok=True)
        daemon.producer.command("export", "snapshot", "--source", "TEST", "--public", "--file", export)
        objects = dict(lab.canonical(text) for text in export.read_text().strip().split("\n\n"))
        out = tuple("AS" + asn for asn in scoped)
        return {
            (kind, key): text for (kind, key), text in objects.items()
            if not (kind == "route" and key.startswith(tuple(prefix + "AS" for prefix in invalid)))
            and not (kind in ("route", "route6", "aut-num") and out and key.endswith(out))
        }

    def consume(expected_objects, reload=False):
        db = DatabaseHandler()
        try:
            same(NRTM4Client("TEST", db).run_client(), reload, "IRRd snapshot load")
            db.commit()
            if reload:  # IRRd takes the deltas after a snapshot in its next run.
                same(NRTM4Client("TEST", db).run_client(), False, "IRRd second run")
                db.commit()
            status = NRTM4Client("TEST", db).last_status
            now = payload()
            same((str(status.session_id), status.version), (now["session_id"], now["version"]),
                 "IRRd cursor")
            same(status.current_key.strip(), current_key[0].read_text().strip(), "IRRd key")
            query = RPSLDatabaseQuery(["object_text"]).sources(["TEST"])
            objects = dict(lab.canonical(row["object_text"]) for row in db.execute_query(query))
            same(objects, expected_objects, "IRRd contents")
        finally:
            db.close()
        watcher.check()

    lab.configure_irrd(root, {
        "keep_journal": True,
        "nrtm4_client_notification_file_url": notification.as_uri(),
        "nrtm4_client_initial_public_key": first_public.read_text(),
    }, False)

    # The same steps, published by starting the daemon after each.
    load(START)
    watcher.start()
    version = 0
    for number, (invalid, scoped, operations) in enumerate(STEPS):
        write_roas(roas, invalid)
        daemon.configure(scoped)
        offline(operations)
        daemon.start()
        now = payload()
        version += expected[number] is not None
        same(now["version"], version, f"version of step {number}")
        if expected[number] is not None:
            file = now["deltas"][-1] if number else now["snapshot"]
            same(named(lab, records((daemon.public / file["url"]).read_bytes())[1]),
                 expected[number], f"records of step {number}")
        daemon.stop()
        consume(visible(invalid, scoped), reload=not number)
    print(f"PASS the daemon writes the same records in {version} versions, across {len(STEPS)} restarts")

    # Published by the timer: a change from the upstream, then one of visibility.
    daemon.start()
    session = payload()["session_id"]
    upstream.operations += [("ADD", OTHER), ("ADD", obj("aut-num: AS64498\nas-name: LAB-LIVE"))]
    daemon.logged("NRTMv4 publication updated", count=1)
    same(payload()["version"], version + 1, "live change")
    write_roas(roas, ["192.0.2.0/25"])
    # The next key is announced at the same time.
    following.write_bytes(second.read_bytes())
    following.chmod(0o600)
    daemon.logged("NRTMv4 publication updated", count=2)
    now = payload()
    same(now["version"], version + 2, "live validator data")
    same(now["next_signing_key"].strip(), second_public.read_text().strip(), "announced key")
    same(named(lab, records((daemon.public / now["deltas"][-1]["url"]).read_bytes())[1]),
         [("delete", "route", "192.0.2.0/25AS64496")], "live withdrawal")
    daemon.stop()
    consume(visible(["192.0.2.0/25"]))
    print("PASS changes, validator data and a next key reach IRRd from the running daemon")
    daemon.start()
    following.rename(first)
    upstream.operations.append(("DEL", OTHER))
    current_key[0] = second_public
    daemon.logged("NRTMv4 publication updated", count=1)
    now = payload()
    same((now["session_id"], now["version"]), (session, version + 3), "rotated publication")
    same(now.get("next_signing_key"), None, "no announced key")
    daemon.stop()
    write_roas(roas, [])
    daemon.start()
    daemon.stop()
    consume(visible())
    print("PASS IRRd follows a key rotated by one rename under the running daemon")

    # Killed at any moment, with changes waiting each time.
    choice = random.Random(20)
    finished, moment = 0, 0.4  # Moves to about when a publication ends.
    for number in range(48):
        offline([
            (choice.choice(["ADD", "ADD", "DEL"]), obj(
                f"route: 10.{choice.randrange(4)}.0.0/16\norigin: AS{64496 + choice.randrange(2)}\nremarks: {number}.{index}"))
            for index in range(choice.randrange(1, 40))
        ])
        before = notification.read_bytes()
        daemon.start(wait=False)
        time.sleep(moment * choice.uniform(0.8, 1))
        daemon.stop(signal.SIGKILL)
        published = notification.read_bytes() != before
        finished += published
        moment *= 0.85 if published else 1.15
        if number % 6 == 5:
            daemon.start()
            daemon.stop()
            consume(visible())
    same(payload()["session_id"], session, "session after kills")
    assert 8 <= finished <= 40, f"{finished} publications ended before the kill"
    print(f"PASS IRRd follows one session across 48 kills, {48 - finished} before the notification")

    # Another load: no journal explains it.
    load([obj("aut-num: AS64498\nas-name: NEW-SESSION")])
    offline([("ADD", obj("route6: 2001:db8:300::/48\norigin: AS64498"))])
    daemon.start()
    daemon.stop()
    now = payload()
    same(now["version"], 1, "version of the new session")
    assert now["session_id"] != session, "expected a new session"
    consume(visible(), reload=True)
    watcher.ended.set()
    watcher.join()
    watcher.check()
    same(len({cursor[0] for _, cursor in watcher.seen}), 2, "sessions seen")
    print(f"PASS a source loaded again starts a new session; {len(watcher.seen)} notifications were consistent when read")
