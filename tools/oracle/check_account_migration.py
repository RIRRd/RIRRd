#!/usr/bin/env python3
"""Prove the account review export on real pinned IRRd models in an empty disposable database."""
import argparse
import json
from pathlib import Path
import secrets
import subprocess

HERE = Path(__file__).resolve()
REFERENCE = {'4.5.4':'irrd-454-oracle-reference:latest', '4.5.6':'rirrd-456-check-reference:latest'}


def compare_inventory(root, exporter, record):
    """Official legacy rows against a synthetic redacted destination, no account writes."""
    import hashlib
    import sys
    import time

    def private(name, content):
        path = root/name
        path.write_bytes(content)
        path.chmod(0o600)
        return path

    def save(name, obj):
        return private(name, json.dumps(obj).encode())

    reviewed = root/'review.json'
    candidates = {p['legacy_role']: p for p in record['permissions']
                  if p['disposition'].startswith('review_after_')}
    admin = dict(user='admin', key_digest=secrets.token_urlsafe(32))
    operators, grants = [], []
    scope = dict(classes=['route'], operations=['create'], expires=int(time.time())+900)
    for name, role in [('holder','user_management'), ('delegate','updates')]:
        permission = candidates[role]
        operators.append(dict(user_id=permission['user_id'], user=name, key_digest=secrets.token_urlsafe(32)))
        grants.append(dict(permission_id=permission['id'], grant=secrets.token_urlsafe(16), user=name,
                           source='TEST', maintainer='OWNER0-MNT', parent=grants[0]['grant'] if grants else None,
                           scope=scope, serial=1))
    plan = dict(format='rirrd-permission-map-v1', instance=secrets.token_urlsafe(16),
                review_sha256=hashlib.sha256(reviewed.read_bytes()).hexdigest(),
                administrator=admin, operators=operators, grants=grants, tokens=[],
                held_permissions=[p['id'] for p in record['permissions'] if p['disposition'].startswith('hold_')],
                retired_tokens=[t['record_id'] for t in record['tokens']])
    now = int(time.time())
    challenge = private('list.challenge', (
        "RIRRd-Account-v1\ninstance: "+plan['instance']+"\nuser: admin\nrevision: 4\nissued: "+
        str(now)+"\nnonce: "+secrets.token_urlsafe(32)+'\n\n{"action":"list"}\n').encode())
    destination = dict(users=[dict(user=u['user'], key_digest=u['key_digest'], disabled=False, admin=u is admin)
                              for u in [admin, *operators]],
                       grants=[{k:v for k,v in g.items() if k!='permission_id'} for g in grants], tokens=[],
                       audit=[dict(time=now, revision=n, actor='admin', enrollment='synthetic',
                                   action=action, target='synthetic')
                              for n,action in enumerate(['create_user','create_user','migrate','delegate'],1)])

    def compare(expected):
        mapping = save('map.json', plan)
        listing = save('list.json', destination)
        output = root/('comparison-'+str(expected)+'.json')
        result = subprocess.run([sys.executable, '-I', '-B', exporter, 'reconcile',
            '--mapping', mapping, '--mapping-sha256', hashlib.sha256(mapping.read_bytes()).hexdigest(),
            '--review', reviewed, '--listing', listing, '--challenge', challenge, '--output', output],
            capture_output=True, timeout=10)
        assert result.returncode == expected
        if expected == 1:
            assert not output.exists()
        else:
            report = json.loads(output.read_text())
            assert report['credentials_transferred'] == report['grants_issued'] == 0
            assert report['status'] == ('matched_snapshot' if expected == 0 else 'differences')
            assert report['held_permissions'] == len(plan['held_permissions'])
            assert report['retired_tokens'] == len(record['tokens'])
            if expected == 2:
                assert report['differences']['grants']['changed_fields'][grants[1]['grant']] == ['source']
    compare(0)
    destination['grants'][1]['source'] = 'OTHER'
    compare(2)
    destination['grants'][1]['source'] = 'TEST'
    restricted = next(t for t in record['tokens'] if t['had_ip_restriction'])
    plan['retired_tokens'].remove(restricted['record_id'])
    plan['tokens'].append(dict(record_id=restricted['record_id'], token_id=secrets.token_urlsafe(16),
                               grant=grants[0]['grant'], scope=scope))
    compare(1)


def worker(version, cluster):
    """Called only in the temporary worker sharing a network-none database namespace."""
    import hashlib
    from importlib.metadata import version as installed
    import os
    import socket
    import sys
    import tempfile
    import time
    import uuid
    import warnings

    if (not Path('/.dockerenv').is_file() or [name for _, name in socket.if_nameindex()] != ['lo']
            or installed('irrd') != version or not cluster.startswith('rirrd_account_')):
        raise RuntimeError('requires an isolated synthetic reference')
    import sqlalchemy as sa
    from sqlalchemy.orm import Session
    from irrd.storage.models import (AuthApiToken, AuthMntner, AuthPermission, AuthUser,
                                     AuthWebAuthn, RPSLDatabaseObject)

    warnings.filterwarnings('ignore',message=r'relationship .* conflicts with relationship',category=sa.exc.SAWarning)
    db = sa.create_engine('postgresql+psycopg2://fixture@127.0.0.1:55432/postgres')
    for _ in range(100):
        try:
            with db.connect() as connection:
                if (connection.execute(sa.text("SHOW cluster_name")).scalar_one() != cluster
                        or connection.execute(sa.text("SELECT to_regclass('public.auth_user')")).scalar_one()):
                    raise RuntimeError('unexpected test cluster')
            break
        except sa.exc.OperationalError:
            time.sleep(.1)
    else:
        raise RuntimeError('disposable Postgres did not start')
    models = [RPSLDatabaseObject, AuthUser, AuthMntner, AuthPermission, AuthWebAuthn, AuthApiToken]
    tables = [model.__table__ for model in models]
    AuthUser.__table__.metadata.create_all(bind=db, tables=tables)
    canary = secrets.token_hex(28)
    ids = [uuid.uuid4() for _ in range(4)]
    links = [uuid.uuid4() for _ in range(3)]
    token_values = [uuid.uuid4() for _ in range(3)]
    def foreign(key):
        # The pinned SQLAlchemy primary keys are UUID objects. Foreign keys
        # use the dialect's default text UUID binding.
        return str(key) if key is not None else None

    with Session(db) as tx:
        for i, uid in enumerate(ids):
            tx.add(AuthUser(pk=uid, email=f'synthetic{i}@example.invalid', name=f'Fixture user {i}',
                            password=canary, active=i!=1, override=i==2, totp_secret=canary if i==0 else None))
        for i, link in enumerate(links):
            key=f'OWNER{i}-MNT'
            obj=uuid.uuid4()
            tx.add(RPSLDatabaseObject(pk=obj,rpsl_pk=key,source='TEST',object_class='mntner',
                                       parsed_data={'fixture': canary},object_text=canary))
            tx.flush()
            tx.add(AuthMntner(pk=link, rpsl_mntner_pk=key, rpsl_mntner_source='OTHER' if i==2 else 'TEST',
                              rpsl_mntner_obj_id=foreign(obj), migration_token=canary if i==1 else None))
        tx.flush()
        for uid in (ids[0],ids[3],None):
            tx.add(AuthWebAuthn(user_id=foreign(uid),name=canary,credential_id=os.urandom(32),
                                credential_public_key=canary.encode(),credential_sign_count=0))
        for user,mntner,manage in [
            (ids[0],links[0],True), (ids[1],links[0],False), (ids[2],links[0],True),
            (ids[3],links[0],False), (ids[3],links[1],True), (ids[3],links[2],False),
            (None,links[0],False), (ids[0],None,False),
        ]:
            tx.add(AuthPermission(user_id=foreign(user),mntner_id=foreign(mntner),user_management=manage))
        for i,token in enumerate(token_values):
            tx.add(AuthApiToken(token=token,creator_id=foreign(ids[i]) if i<2 else None,
                                mntner_id=foreign(links[i]) if i<2 else None, name=canary,
                                ip_restriction='192.0.2.0/24' if i==0 else None,
                                enabled_webapi=i==0,enabled_email=i==1))
        tx.commit()
    with db.begin() as conn:
        conn.execute(sa.text("CREATE ROLE account_review LOGIN"))
        conn.execute(sa.text("ALTER ROLE account_review SET default_transaction_read_only = on"))
        for table, columns in [
            ('auth_user','pk,email,name,active,override,totp_secret'),
            ('auth_mntner','pk,rpsl_mntner_pk,rpsl_mntner_obj_id,rpsl_mntner_source,migration_token'),
            ('auth_permission','pk,user_id,mntner_id,user_management'),
            ('auth_webauthn','pk,user_id'),
            ('auth_api_token','pk,creator_id,mntner_id,ip_restriction,enabled_webapi,enabled_email'),
            ('rpsl_objects','pk,source,rpsl_pk,object_class'),
        ]:
            conn.execute(sa.text(f'GRANT SELECT ({columns}) ON public.{table} TO account_review'))
            assert not conn.execute(sa.text(f"SELECT has_table_privilege('account_review','public.{table}','UPDATE')")).scalar_one()

    def inventory():
        # Check identifiers and row versions without ever reading a credential.
        with db.connect() as conn:
            return [conn.execute(sa.text(f'SELECT pk::text,xmin::text FROM public.{table.name} ORDER BY pk')).all()
                    for table in tables]

    before = inventory()
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        config=root/'review.conf'
        config.write_text('[audit]\nhost=127.0.0.1\nport=55432\ndbname=postgres\nuser=account_review\n')
        config.chmod(0o600)
        env={**os.environ,'PGSERVICEFILE':str(config)}
        def run(path, *extra, ok=True):
            result=subprocess.run([sys.executable,'-I','-B','/export.py','--service','audit',
                                   '--release',version,'--output',path,*extra], capture_output=True,timeout=18,env=env)
            if (result.returncode==0)!=ok:
                raise RuntimeError('unexpected exporter status '+str(result.returncode)+' '+result.stderr.decode()[:180])
            output=(result.stdout+result.stderr).decode()
            assert canary not in output and 'example.invalid' not in output
            if not ok:
                return None
            data=path.read_bytes()
            assert path.stat().st_mode & 0o777 == 0o600 and not path.is_symlink()
            assert all(item.encode() not in data for item in [canary,'192.0.2.0/24',*map(str,token_values)])
            info=json.loads(result.stdout)
            assert info['sha256']==hashlib.sha256(data).hexdigest()
            record=json.loads(data)
            assert info['source_counts']==record['source_counts'] and info['review_counts']==record['review_counts']
            return record
        path=root/'review.json'
        record=run(path)
        assert all('contact_email' not in u and 'display_name' not in u for u in record['users'])
        assert 'example.invalid' not in path.read_text()
        assert record['source_release']==version
        assert record['purpose']=='manual_review_only'
        assert record['credentials_transferred']==record['grants_issued']==0
        assert record['source_counts']==dict(users=4,maintainers=3,permissions=8,tokens=3,
                                             webauthn=3,unlinked_webauthn=1)
        assert record['review_counts']==dict(inactive_users=1,historical_overrides=1,email_present=4,
            verified_addresses_transferred=0,users_with_totp=1,users_with_webauthn=2,
            pending_maintainers=1,management_permissions=3,permissions_held=6,
            tokens_to_revoke=3,email_capable_tokens=1,restricted_tokens=1,permissions_for_review=2)
        assert {r['disposition'] for r in record['permissions']}=={
            'hold_missing_relation','hold_inactive_user','hold_pending_migration',
            'hold_mismatched_maintainer','hold_privileged_user','review_after_reenrollment_and_maintainer_proof'}
        assert sum(t['missing_relation'] for t in record['tokens'])==1
        assert all(t['disposition']=='revoke_and_rotate_after_review' for t in record['tokens'])
        assert all(m['email_verification']=='verify_again' for m in record['users'])
        compare_inventory(root, '/export.py', record)
        detail=run(root/'contacts.json','--include-contacts')
        assert len({u['contact_email'] for u in detail['users']})==4
        assert all(u['display_name'].startswith('Fixture user') for u in detail['users'])
        run(path,'--include-contacts',ok=False)
        assert json.loads(path.read_text())==record
        (root/'alias').symlink_to(root/'absent')
        run(root/'alias',ok=False)
        assert not (root/'absent').exists()
        (root/'wide').mkdir()
        (root/'wide').chmod(0o755)
        run(root/'wide/forbidden',ok=False)
        assert not (root/'wide/forbidden').exists()
    assert before==inventory()
    print(json.dumps(dict(release=version, read_only=True, source_counts=record['source_counts'],
                          review_counts=record['review_counts'], private_output=True,
                          credential_values_exported=0, grants_issued=0, reconciliation=True),sort_keys=True))


def main():
    from check_nrtm4 import POSTGRES, container, service
    from oracle_release import RELEASES

    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--version',choices=sorted(REFERENCE),required=True)
    parser.add_argument('--image',help='Existing pinned local IRRd image')
    args=parser.parse_args()
    image=args.image or REFERENCE[args.version]
    [meta]=json.loads(subprocess.check_output(['docker','image','inspect',image],timeout=10))
    labels=meta['Config']['Labels']
    if (labels.get('org.opencontainers.image.version')!=args.version
            or labels.get('org.opencontainers.image.revision')!=RELEASES[args.version][0]):
        raise SystemExit('Incorrect reference image labels')
    cluster='rirrd_account_'+secrets.token_hex(10)
    command=['/bin/sh','-ec',
        'initdb -D /tmp/db -U fixture --locale=C --encoding=UTF8 --auth=trust --no-sync '
        '&& exec postgres -D /tmp/db -k /tmp -h 127.0.0.1 -p 55432 '
        '-c shared_buffers=8MB -c max_connections=16 -c max_parallel_workers=0 '
        '-c cluster_name='+cluster]
    with service('postgres',POSTGRES,'none',192,'/var/lib/postgresql',command) as db:
        subprocess.run(container('irrd','container:'+db,320)+[
            '--tmpfs','/tmp:rw,noexec,nosuid,nodev,size=24m,mode=1777',
            '--mount',f'type=bind,src={HERE},dst=/test.py,readonly',
            '--mount',f'type=bind,src={HERE.parents[1]/"account_migration.py"},dst=/export.py,readonly',
            meta['Id'],'--kill-after=3s','90s','python','-I','-B','-c',
            'import runpy,sys; runpy.run_path("/test.py")["worker"](*sys.argv[1:])',args.version,cluster,
        ],check=True,timeout=105)


if __name__=='__main__':
    main()
