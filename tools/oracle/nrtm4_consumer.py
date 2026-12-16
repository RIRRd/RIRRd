"""Run only inside check_nrtm4.py's disposable IRRd 4.5.6 lab."""

import gzip
import json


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


def exercise(root, lab):
    import pydantic.main  # Load the upstream model base before IRRd imports its schemas.
    from irrd.mirroring.nrtm4 import UPDATE_NOTIFICATION_FILENAME
    from irrd.mirroring.nrtm4.nrtm4_client import NRTM4Client, NRTM4ClientError
    from irrd.storage.database_handler import DatabaseHandler
    from irrd.storage.queries import RPSLDatabaseQuery
    from irrd.utils.crypto import eckey_from_str, jws_deserialize

    same = lab.same
    source = lab.SOURCE
    a, a_public = keys(root, "a")
    b, b_public = keys(root, "b")
    unknown, _ = keys(root, "unknown")
    feed = root / "feed"
    feed.mkdir()
    public = feed / "public"
    unf = public / UPDATE_NOTIFICATION_FILENAME
    producer = lab.Client(root, "producer")

    def setup(initial, migrate):
        lab.configure_irrd(root, {
            "keep_journal": True,
            "nrtm4_client_notification_file_url": unf.as_uri(),
            "nrtm4_client_initial_public_key": initial.read_text(),
        }, migrate=migrate)

    def obj(text):
        return text + "\nsource: TEST\n"

    def seed(objects):
        initial = root / "snapshot"
        initial.write_text("\n".join(objects))
        producer.command("import", "snapshot", "--source", source, "--file", initial)

    def changes(start, operations, initial=False):
        end = start + len(operations) - 1
        text = f"%START Version: 3 TEST:{start}-{end}\n\n"
        for serial, (action, record) in enumerate(operations, start):
            text += f"{action} {serial}\n\n{record}\n"
        transcript = root / "nrtm3"
        transcript.write_text(text + "%END TEST\n")
        bootstrap = ["--base-serial", str(start - 1)] if initial else []
        producer.command("source", "apply-nrtm3", "--source", source,
                         "--file", transcript, *bootstrap)

    def publish(key, public_key, *options, reject=None):
        report = producer.command("source", "publish-nrtm4", "--source", source,
                                  "--private-key", key, "--directory", feed,
                                  *options, reject=reject)
        if reject:
            return
        checked = jws_deserialize(unf.read_bytes(), eckey_from_str(public_key.read_text()))
        payload = json.loads(checked.payload)
        same((payload["version"], payload["session_id"]),
             (report["version"], report["session_id"]), "signed publication cursor")
        producer.export.unlink(missing_ok=True)
        producer.command("export", "snapshot", "--source", source,
                         "--public", "--file", producer.export)
        records = producer.export.read_text().strip().split("\n\n")
        expected = dict(lab.canonical(text) for text in records)
        paths = [public / ref["url"] for ref in [payload["snapshot"], *payload["deltas"]]]
        for path in paths:
            data = gzip.decompress(path.read_bytes())
            if b"hidden-fixture" in data or b"auth:" in data:
                raise AssertionError("sensitive publication data")
        return lab.Publication(unf, payload["session_id"], payload["version"], tuple(paths), expected)

    def check(publication, key, successor=None):
        db = DatabaseHandler()
        try:
            status = NRTM4Client(source, db).last_status
            same(str(status.session_id), publication.session, "IRRd persisted session")
            same(status.version, publication.version, "IRRd persisted version")
            same(status.current_key.strip(), key.read_text().strip(), "IRRd committed key")
            same((status.next_key or "").strip(),
                 successor.read_text().strip() if successor else "", "IRRd announced key")
            query = RPSLDatabaseQuery(["object_text"]).sources([source])
            objects = dict(lab.canonical(row["object_text"]) for row in db.execute_query(query))
            same(objects, publication.objects, "IRRd SQL contents")
        finally:
            db.close()

    def consume(*, reload=False, reject=None):
        db = DatabaseHandler()
        try:
            client = NRTM4Client(source, db)
            try:
                loaded = client.run_client()
            except (NRTM4ClientError, ValueError) as error:
                db.rollback()
                if not reject or reject not in str(error):
                    raise
                return
            if reject:
                raise AssertionError("IRRd accepted a damaged publication")
            same(loaded, reload, "IRRd snapshot load")
            db.commit()
        finally:
            db.close()

    route = obj("route: 192.0.2.0/24\norigin: AS64496")
    route6 = obj("route6: 2001:db8:100::/48\norigin: AS64496")
    seed([obj("aut-num: AS64496\nas-name: LAB-ONE"), route, route6,
          obj("as-set: AS64496:AS-LAB\nmembers: AS64496")])
    changes(1, [("ADD", obj("mntner: LAB-MNT\nauth: MD5-PW hidden-fixture\n+ hidden-fixture"))],
            initial=True)
    setup(a_public, migrate=True)
    one = publish(a, a_public, "--next-public-key", b_public)
    same((one.version, len(one.objects)), (1, 5), "initial publication")
    consume(reload=True)
    check(one, a_public, b_public)
    consume()
    check(one, a_public, b_public)
    print("PASS IRRd 4.5.6 loads signed Rust snapshot, redaction, successor and replay")

    changes(2, [
        ("ADD", obj("aut-num: AS64496\nas-name: LAB-RENAMED")),
        ("ADD", obj("aut-num: AS64497\nas-name: LAB-TWO")),
        ("ADD", obj("route: 198.51.100.0/24\norigin: AS64497")),
        ("DEL", route6),
    ])
    two = publish(a, a_public)
    visible_two = unf.read_bytes()
    changes(6, [
        ("ADD", obj("as-set: AS64496:AS-LAB\nmembers: AS64496, AS64497")),
        ("ADD", obj("route6: 2001:db8:200::/48\norigin: AS64497")),
        ("DEL", route),
        ("ADD", obj("mntner: LAB-MNT\nauth: BCRYPT-PW hidden-fixture\nremarks: updated")),
    ])
    three = publish(b, b_public)
    same(three.files[:2], two.files, "retained snapshot and delta")
    same((three.version, len(three.objects)), (3, 6), "rotated publication")
    # Model a process exit after the durable v3 checkpoint and before its
    # public UNF replacement. A new CLI invocation must recover without a D4.
    unf.write_bytes(visible_two)
    replay = publish(b, b_public)
    same(replay, three, "post-checkpoint recovery")
    print("PASS interrupted v3 exposure recovers the existing signed chain without a duplicate delta")
    committed = unf.read_bytes()
    publish(unknown, None, "--new-session", reject="current or announced key")
    publish(b, None, "--next-public-key", a_public, reject="retired signing key")
    same(unf.read_bytes(), committed, "rejected signers leave the same UNF")
    print("PASS unannounced publisher and retired successor refused without replacing the UNF")

    last = three.files[-1]
    intact = last.read_bytes()
    last.write_bytes(intact + b"altered")
    consume(reject="Invalid hash")
    check(one, a_public, b_public)
    publish(b, None, reject="hash mismatch")
    same(unf.read_bytes(), committed, "damaged delta stops publication")
    last.write_bytes(intact)
    consume()
    check(three, b_public)
    print("PASS IRRd rolls back damaged final delta then catches up both deltas and rotates keys")

    # A second client starts at the same v3 notification with an independent
    # bootstrap trust anchor. The release normally defers deltas one poll.
    db = DatabaseHandler()
    db.delete_all_rpsl_objects_with_journal(source)
    db.commit()
    db.close()
    setup(b_public, migrate=False)
    consume(reload=True)
    check(one, b_public)
    consume()
    check(three, b_public)
    print("PASS fresh IRRd bootstrap defers deltas then converges with incremental SQL contents")

    refreshed = publish(b, b_public, "--refresh-snapshot")
    same(refreshed.version, 3, "refresh keeps version")
    same(refreshed.files[1:], three.files[1:], "unchanged delta hashes")
    same(one.files[0].exists(), True, "old snapshot retained for readers")
    consume()
    check(refreshed, b_public)
    print("PASS IRRd accepts current-version snapshot refresh and stable delta references")

    # Replace the source with a disjoint serial range to force a real journal gap.
    seed([obj("aut-num: AS64498\nas-name: NEW-SESSION")])
    changes(41, [("ADD", obj("route6: 2001:db8:300::/48\norigin: AS64498"))], initial=True)
    replacement = publish(b, b_public)
    same(replacement.version, 1, "replacement version")
    if replacement.session == three.session:
        raise AssertionError("expected session rollover")
    consume(reload=True)
    check(replacement, b_public)
    print("PASS journal gap creates a new session and IRRd replaces all old objects")

    # Run the actual offline maintainer-authenticated update path as well.
    # This source has its own redb, publication state and generated fixture hash.
    import bcrypt
    import secrets
    producer = lab.Client(root, "authority")
    producer.config.write_text(producer.config.read_text() + 'authoritative_sources = ["TEST"]\n')
    feed = root / "authority-feed"
    feed.mkdir()
    public = feed / "public"
    unf = public / UPDATE_NOTIFICATION_FILENAME
    setup(b_public, migrate=False)
    password = secrets.token_hex(16)
    hashed = bcrypt.hashpw(password.encode("ascii"), bcrypt.gensalt(rounds=4)).decode("ascii")
    submission = root / "submission"
    submission.write_text(obj(f"mntner: TEST-MNT\nauth: BCRYPT-PW {hashed}\nmnt-by: TEST-MNT"))
    producer.command("import", "snapshot", "--source", source, "--authoritative-restore",
                     "--file", submission)
    authority = publish(b, b_public)
    consume(reload=True)
    check(authority, b_public)
    submission.write_text(obj(
        "person: Example Operator\naddress: Example Road\nphone: +1 202 555 0100"
        "\ne-mail: noc@example.net\nnic-hdl: OPER-TEST\nmnt-by: TEST-MNT"
    ))
    producer.command("update", "--source", source, "--file", submission, stdin=password + "\n")
    created = publish(b, b_public)
    same((created.version, len(created.objects)), (2, 2), "authoritative creation")
    consume()
    check(created, b_public)
    submission.write_text(obj("person: Delete Request\nnic-hdl: OPER-TEST"))
    producer.command("update", "--source", source, "--file", submission, "--delete",
                     stdin=password + "\n")
    deleted = publish(b, b_public)
    same((deleted.version, len(deleted.objects)), (3, 1), "authoritative deletion")
    consume()
    check(deleted, b_public)
    print("PASS authenticated authoritative contact creation and deletion reach IRRd by delta")
