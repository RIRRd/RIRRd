"""A running daemon mirrors the pinned IRRd over NRTMv3 and reloads by itself.

Runs only inside check_nrtm4.py's disposable IRRd 4.5.6 lab. IRRd's own WHOIS
server answers the mirror's -g queries from IRRd's journal, its own expiry
removes history, and its own export writes the gzip snapshot and CURRENTSERIAL
files which the daemon reads through [imports.TEST].
"""

import datetime
import json
import multiprocessing
import runpy
import shutil
import socket
import time
import urllib.request

WHOIS, HTTP = 58043, 59080
IMPORTED, REFUSED = "snapshot imported", "snapshot import failed; present data kept"
POLL_FAILED = "scheduled NRTMv3 mirror failed; backing off"


def obj(text):
    return text + "\nsource: TEST\n"


ROUTE = obj("route: 192.0.2.0/24\norigin: AS64496")
ROUTE6 = obj("route6: 2001:db8:100::/48\norigin: AS64496")


def aut_num(asn, name):
    return obj(f"aut-num: AS{asn}\nas-name: {name}")


def until(probe, label, seconds=40):
    deadline = time.monotonic() + seconds
    while True:
        value = probe()
        if value:
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"timed out: {label}")
        time.sleep(0.05)


def whois_server():
    from irrd.server.whois.server import start_whois_server

    multiprocessing.set_start_method("fork", force=True)  # As IRRd's daemon runs it.
    start_whois_server(None, None)


def ask(query):
    with socket.create_connection(("127.0.0.1", WHOIS), timeout=5) as connection:
        connection.sendall(query.encode() + b"\n")
        return b"".join(iter(lambda: connection.recv(4096), b"")).decode()


def make_registry(lab, root):
    """IRRd's database: written like the NRTMv4 publisher's, read back by serial."""
    from irrd.mirroring.mirror_runners_export import SourceExportRunner
    from irrd.scripts.expire_journal import expire_journal
    from irrd.storage.database_handler import DatabaseHandler
    from irrd.storage.queries import DatabaseStatusQuery, RPSLDatabaseQuery
    from sqlalchemy import create_engine

    class Registry(lab.Publisher):
        def __init__(self):
            self.db = DatabaseHandler()
            self.export = root / "export"

        def apply(self, *added, deleted=()):
            for text in added:
                self.change(text)
            for text in deleted:
                self.change(text, delete=True)
            self.db.commit()

        def serial(self):
            self.db.commit()
            return next(self.db.execute_query(DatabaseStatusQuery().source("TEST")))["serial_newest_journal"]

        def objects(self):
            self.db.commit()
            query = RPSLDatabaseQuery(["object_text"]).sources(["TEST"])
            return dict(lab.canonical(row["object_text"]) for row in self.db.execute_query(query))

        def expire(self):
            """IRRd refuses to expire entries younger than two days, so age them first."""
            self.db.commit()
            engine = create_engine(lab.DATABASE)
            with engine.begin() as connection:
                connection.exec_driver_sql(
                    "UPDATE rpsl_database_journal SET timestamp = timestamp - interval '10 days'")
            engine.dispose()
            before = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=5)
            lab.same(expire_journal(True, before, "TEST"), 0, "IRRd journal expiry")

        def exported(self, name):
            """Run IRRd's export and keep a copy of its two files."""
            serial = self.serial()
            SourceExportRunner("TEST").run()
            files = root / name
            shutil.copytree(self.export, files)
            lab.same((files / "TEST.CURRENTSERIAL").read_text(), str(serial), "exported serial")
            return files

    return Registry()


def make_mirror(lab, daemon_case, root):
    """The daemon of the publication case, with its start, log and stop."""

    class Mirror(daemon_case["Daemon"]):
        def __init__(self):
            self.root, self.lab, self.process = root, lab, None
            self.log = root / "mirror.log"
            self.published = root / "published"
            self.published.mkdir()
            self.producer = lab.Client(root, "mirror")
            base = self.producer.config.read_text()
            self.producer.config.write_text(f'''{base}http_listen = "127.0.0.1:{HTTP}"
snapshot_control_reserve_bytes = 1048576
[nrtm3_sync.TEST]
endpoint = "127.0.0.1:{WHOIS}"
interval_seconds = 1
[imports.TEST]
urls = ["{(self.published / "test.db.gz").as_uri()}"]
serial_url = "{(self.published / "TEST.CURRENTSERIAL").as_uri()}"
interval_seconds = 2
''')

        def publish(self, files, *, truncated=False):
            """Replace each file by a rename, the data before its serial."""
            for name in ["test.db.gz", "TEST.CURRENTSERIAL"]:
                data = (files / name).read_bytes()
                if truncated and name.endswith(".gz"):
                    data = data[:len(data) // 2]
                (self.published / "new").write_bytes(data)
                (self.published / "new").rename(self.published / name)

        def status(self):
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            try:
                with opener.open(f"http://127.0.0.1:{HTTP}/ui/mirrors.json", timeout=3) as reply:
                    return json.load(reply)["sources"].get("TEST", {})
            except OSError:
                if self.process.poll() is not None:
                    raise AssertionError(self.log.read_text()[-2000:])
                return {}

        def follows(self, serial):
            def reached():
                status = self.status()
                return status.get("state") == "following" and status.get("serial") == serial

            until(reached, f"mirror at serial {serial}: {self.log.read_text()[-2000:]}")

        def refuses(self, category, serial):
            def refused():
                status = self.status()
                return status if status.get("last_error") == category else None

            status = until(refused, f"{category}: {self.log.read_text()[-2000:]}")
            lab.same((status["state"], status["serial"]), ("error", serial), "status after refusal")

        def count(self, message):
            return self.log.read_text().count(message)

        def holds(self, serial, objects):
            """What the stopped daemon left on disk."""
            status = self.producer.command("source", "status", "--source", "TEST")
            lab.same(status["serial"], serial, "mirror serial")
            lab.same(self.producer.public_objects(len(objects)), objects, "mirror objects")

    return Mirror()


def exercise(root, lab):
    import pydantic.main  # Load the upstream model base before IRRd imports its schemas.

    daemon_case = runpy.run_path("/nrtm4_daemon_case.py")
    (root / "export").mkdir()
    lab.configure_irrd(root, {
        "authoritative": True,
        "keep_journal": True,
        "nrtm_access_list": "lab",
        "export_destination": str(root / "export"),
    }, True, {
        "access_lists": {"lab": ["127.0.0.1/32"]},
        "server": {
            "http": {"url": "http://127.0.0.1:8080"},
            "whois": {"interface": "127.0.0.1", "port": WHOIS, "max_connections": 1},
        },
    })
    # Forked before this process opens a database connection.
    server = multiprocessing.get_context("fork").Process(target=whois_server)
    server.start()
    mirror = None
    try:
        def listening():
            try:
                return ask("!v")
            except ConnectionRefusedError:
                return None

        assert lab.VERSION in until(listening, "IRRd WHOIS server")
        registry = make_registry(lab, root)
        mirror = make_mirror(lab, daemon_case, root)
        scenarios(lab, registry, mirror)
        registry.db.close()
    finally:
        if mirror and mirror.process:
            mirror.process.kill()
            mirror.process.wait(timeout=10)
        server.terminate()
        server.join(timeout=10)


def scenarios(lab, registry, mirror):
    same = lab.same

    # 1. No data and no base_serial: the snapshot, then the stream.
    registry.apply(ROUTE, ROUTE6, aut_num(64496, "LAB-ONE"), aut_num(64497, "LAB-TWO"),
                   obj("as-set: AS64496:AS-LAB\nmembers: AS64496"))
    loaded = registry.serial()
    mirror.publish(registry.exported("first"))
    mirror.start(wait=False)
    mirror.follows(loaded)
    registry.apply(
        obj("route: 198.51.100.0/24\norigin: AS64497"),
        obj("route6: 2001:db8:200::/48\norigin: AS64497"),
        aut_num(64496, "LAB-RENAMED"),
        obj("as-set: AS64496:AS-LAB\nmembers: AS64496, AS64497"),
        deleted=[ROUTE, aut_num(64497, "LAB-TWO")],
    )
    serial = registry.serial()
    mirror.follows(serial)
    same(mirror.count(IMPORTED), 1, "first load")
    mirror.stop()
    mirror.holds(serial, registry.objects())
    print(f"PASS an empty mirror loads IRRd's export at serial {loaded} and follows adds, "
          f"modifications and deletions to {serial}", flush=True)

    # 2. IRRd moves on and expires its journal while the daemon is stopped.
    registry.apply(aut_num(64498, "LAB-MISSED"), deleted=[ROUTE6])
    registry.expire()
    registry.apply(aut_num(64499, "LAB-KEPT"))
    newest = registry.serial()
    expired = f"Serials {serial + 1} - {newest} do not exist"
    same(ask(f"-g TEST:3:{serial + 1}-LAST"), f"%% ERROR: {expired}\n\n\n", "IRRd range error")
    second = registry.exported("second")
    mirror.publish(second)
    mirror.start(wait=False)
    mirror.follows(newest)
    assert expired in mirror.log.read_text(), "the daemon did not get IRRd's range error"
    registry.apply(aut_num(64500, "LAB-LATER"), deleted=[aut_num(64498, "LAB-MISSED")])
    serial = registry.serial()
    mirror.follows(serial)
    same((mirror.count(IMPORTED), mirror.count(REFUSED)), (1, 0), "one reload")
    mirror.stop()
    mirror.holds(serial, registry.objects())
    print(f"PASS IRRd answers '%% ERROR: {expired}'; the daemon reloads once and follows to {serial}",
          flush=True)

    # 3. Snapshots which must not replace the data.
    held = registry.objects()
    registry.apply(aut_num(64501, "LAB-GONE"), deleted=[aut_num(64499, "LAB-KEPT")])
    registry.expire()
    registry.apply(obj("route: 203.0.113.0/24\norigin: AS64496"))
    newest = registry.serial()
    good = registry.exported("third")
    for files, truncated, category, reason in [
        (second, False, "snapshot-outdated", "which cannot replace serial"),
        (good, True, "snapshot-rejected", None),
    ]:
        mirror.publish(files, truncated=truncated)
        mirror.start(wait=False)
        mirror.refuses(category, serial)
        if reason:
            assert reason in mirror.log.read_text(), "outdated reason not logged"
        same(mirror.count(IMPORTED), 0, "nothing imported")
        mirror.stop()
        mirror.holds(serial, held)
    mirror.start(wait=False)
    mirror.refuses("snapshot-rejected", serial)
    mirror.publish(good)
    mirror.follows(newest)
    same(mirror.count(IMPORTED), 1, "recovery")
    same(mirror.status().get("last_error"), None, "status after recovery")
    mirror.stop()
    serial = newest
    mirror.holds(serial, registry.objects())
    print(f"PASS an older and a truncated export are refused with data and serial kept; "
          f"the good one recovers the mirror at {serial}", flush=True)

    # 4. IRRd counts below the mirror: nothing may be downloaded for an hour.
    held = registry.objects()
    registry.db.delete_all_rpsl_objects_with_journal("TEST")
    registry.db.commit()
    registry.apply(aut_num(64502, "LAB-RESTARTED"))
    newest = registry.serial()
    assert newest + 1 < serial, "IRRd serial did not restart below the mirror"
    ahead = f"Serials {newest} - {serial + 1} do not exist"
    same(ask(f"-g TEST:3:{serial + 1}-LAST"), f"%% ERROR: {ahead}\n\n\n", "IRRd range error")
    mirror.publish(registry.exported("restarted"))
    record = mirror.root / "mirror.redb.imports" / "TEST.json"
    attempt = record.read_bytes()
    mirror.start(wait=False)
    mirror.logged(POLL_FAILED, count=4, seconds=30)
    assert ahead in mirror.log.read_text(), "the daemon did not get IRRd's range error"
    status = mirror.status()
    same((status["state"], status["serial"], status["last_error"]),
         ("error", serial, "server-error"), "status while ahead")
    same((mirror.count(IMPORTED), mirror.count(REFUSED)), (0, 0), "no import attempt")
    same(record.read_bytes(), attempt, "import record")
    mirror.stop()
    mirror.holds(serial, held)
    print(f"PASS IRRd answers '%% ERROR: {ahead}'; no download after four polls", flush=True)
