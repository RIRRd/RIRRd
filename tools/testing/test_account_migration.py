"""Read-only IRRd permission mapping and signed RIRRd CLI capture checks."""
import base64
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time
import unittest
import uuid

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
import account_migration as migration


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encoded(value):
    return json.dumps(value).encode()


def uid():
    return str(uuid.uuid4())


def ref():
    return secrets.token_urlsafe(16)


def capture(instance, issued, revision=0):
    return (f'RIRRd-Account-v1\ninstance: {instance}\nuser: admin\nrevision: {revision}\n'
            f'issued: {issued}\nnonce: {secrets.token_urlsafe(32)}\n\n'
            '{"action":"list"}\n').encode()


@unittest.skipUnless(os.name == 'posix', 'Protected POSIX offline review')
class Comparison(unittest.TestCase):
    def setUp(self):
        private = tempfile.TemporaryDirectory()
        self.addCleanup(private.cleanup)
        self.root = Path(private.name)
        holder, child, owner, other, grant, delegated = uid(), uid(), uid(), uid(), ref(), ref()
        self.scope = dict(classes=['route'], operations=['create'], expires=int(time.time()) + 1800)
        self.rows = dict(
            users=[dict(id=i, active=True, historical_override=False, had_totp=False,
                        email_present=True, webauthn_keys=0, contact_email=None, display_name=None)
                   for i in (holder, child)],
            maintainers=[dict(id=i, source=s, maintainer='OWNER-MNT', pending=False,
                              identity_matches=True) for i, s in [(owner, 'TEST'), (other, 'OTHER')]],
            permissions=[dict(id=uid(), user_id=i, maintainer_id=owner, user_management=i == holder)
                         for i in (holder, child)],
            tokens=[dict(record_id=uid(), creator_id=child, maintainer_id=owner, enabled_webapi=True,
                         enabled_email=False, had_ip_restriction=False)])
        self.manifest()
        self.plan = dict(
            format='rirrd-permission-map-v1', instance=ref(), administrator=dict(
                user='admin', key_digest=secrets.token_urlsafe(32)),
            operators=[dict(user_id=i, user=user, key_digest=secrets.token_urlsafe(32))
                       for i, user in [(holder, 'owner'), (child, 'editor')]],
            grants=[dict(permission_id=p['id'], grant=identifier, user=user, source='TEST',
                         maintainer='OWNER-MNT', scope=deepcopy(self.scope), parent=parent, serial=1)
                    for p, identifier, user, parent in zip(self.rows['permissions'],
                                                          [grant, delegated], ['owner', 'editor'],
                                                          [None, grant])],
            tokens=[dict(record_id=self.rows['tokens'][0]['record_id'], token_id=ref(), grant=delegated,
                         scope=deepcopy(self.scope))], held_permissions=[], retired_tokens=[])
        self.challenge = capture(self.plan['instance'], int(time.time()))
        self.listing = dict(
            users=[dict(user=p['user'], key_digest=p['key_digest'], admin=p['user'] == 'admin',
                        disabled=False) for p in [self.plan['administrator'], *self.plan['operators']]],
            grants=[{k: deepcopy(v) for k, v in row.items() if k != 'permission_id'}
                    for row in self.plan['grants']],
            tokens=[{k: deepcopy(v) for k, v in row.items() if k != 'record_id'}
                    for row in self.plan['tokens']], audit=[])

    def manifest(self, version='4.5.6'):
        counts = dict(webauthn=0, unlinked_webauthn=0, **{k: len(v) for k, v in self.rows.items()})
        self.review = migration.review(version, '2026-12-16T00:00:00+00:00', counts,
                                       deepcopy(self.rows), False)

    def compare(self, status=0, *, change=None, output=None, forbidden=()):
        self.plan['review_sha256'] = sha(encoded(self.review))
        values = dict(review=encoded(self.review), mapping=encoded(self.plan),
                      listing=encoded(self.listing), challenge=self.challenge)
        digest = sha(values['mapping'])
        for key, value in values.items():
            path = self.root / key
            path.write_bytes(value)
            path.chmod(0o600)
        if change:
            change()
        result = output or self.root / (ref() + '.json')
        cmd = [sys.executable, '-I', '-B', TOOLS/'account_migration.py', 'reconcile',
               '--mapping-sha256', digest, '--output', result]
        for key in values:
            cmd.extend(['--'+key, self.root/key])
        run = subprocess.run(cmd, capture_output=True, timeout=10)
        self.assertEqual(run.returncode, status, run.stderr)
        for text in forbidden:
            self.assertNotIn(text.encode(), run.stdout + run.stderr)
        if status == 1:
            if not output:
                self.assertFalse(result.exists())
            return
        for key, value in values.items():
            self.assertEqual((self.root/key).read_bytes(), value)
        self.assertEqual(result.stat().st_mode & 0o777, 0o600)
        report = json.loads(result.read_bytes())
        self.assertEqual(sha(result.read_bytes()), json.loads(run.stdout)['sha256'])
        self.assertEqual(report['status'], 'matched_snapshot' if status == 0 else 'differences')
        for text in forbidden:
            self.assertNotIn(text.encode(), result.read_bytes())
        self.assertEqual(report['credentials_transferred'], 0)
        self.assertEqual(report['grants_issued'], 0)
        self.assertFalse(report['registry_bindings_checked'])
        self.assertFalse(report['legacy_revocations_checked'])
        return report

    def test_repeatable_and_exact(self):
        for version in migration.SUPPORTED:
            self.manifest(version)
            first = self.compare()
            self.assertEqual(first['expected'], dict(users=3, grants=2, tokens=1))
            self.assertEqual(self.compare()['inputs_sha256'], first['inputs_sha256'])
            self.assertEqual(first['source_release'], version)

    def test_drift_and_revocation(self):
        original = self.listing
        for group, attr, value in [
                ('grants', 'source', 'OTHER'), ('grants', 'maintainer', 'OTHER-MNT'),
                ('grants', 'user', 'owner'), ('grants', 'parent', None), ('grants', 'serial', 2),
                ('grants', 'scope', dict(self.scope, operations=['create','delete'])),
                ('tokens', 'scope', dict(self.scope, expires=1)),
                ('tokens', 'grant', self.plan['grants'][0]['grant']),
                ('users', 'key_digest', secrets.token_urlsafe(32)),
                ('users', 'admin', True), ('users', 'disabled', True)]:
            with self.subTest(group=group, attr=attr):
                self.listing = deepcopy(original)
                self.listing[group][-1][attr] = value
                result = self.compare(2)['differences'][group]
                self.assertEqual(list(result['changed_fields'].values()), [[attr]])
        for group, field in [('grants', 'grant'), ('tokens', 'token_id')]:
            self.listing = deepcopy(original)
            row = self.listing[group].pop()
            self.assertEqual(self.compare(2)['differences'][group]['missing'], [row[field]])
            extra = ref()
            self.listing[group].append(dict(row, **{field:extra}))
            diff = self.compare(2, forbidden=[extra])['differences'][group]
            self.assertEqual(diff['unexpected_count'], 1)

    def test_held_legacy_rows_cannot_be_relabelled(self):
        original = self.rows
        for group, key, value in [
                ('users', 'historical_override', True), ('users', 'active', False),
                ('permissions', 'user_id', None), ('permissions', 'maintainer_id', None),
                ('permissions', 'user_management', False), ('maintainers', 'identity_matches', False),
                ('maintainers', 'pending', True), ('maintainers', 'source', 'OTHER'),
                ('tokens', 'creator_id', self.rows['users'][0]['id']),
                ('tokens', 'maintainer_id', self.rows['maintainers'][1]['id']),
                ('tokens', 'enabled_email', True), ('tokens', 'had_ip_restriction', True),
                ('tokens', 'enabled_webapi', False)]:
            with self.subTest(group=group, key=key):
                self.rows = deepcopy(original)
                self.rows[group][0][key] = value
                self.manifest()
                self.compare(1)
        self.review['permissions'][0]['disposition'] = 'forged'
        self.compare(1)

    def test_scope_ancestry_and_complete_inventory(self):
        original = self.plan
        for key, value in [('parent', None), ('parent', ref()), ('user', 'owner'),
                           ('serial', 2), ('scope',dict(self.scope, classes=['mntner'])),
                           ('scope',dict(self.scope, operations=['modify'])),
                           ('scope',dict(self.scope, expires=self.scope['expires']+1))]:
            with self.subTest(key=key):
                self.plan = deepcopy(original)
                self.plan['grants'][-1][key] = value
                self.compare(1)
        self.plan = deepcopy(original)
        self.plan['tokens'].clear()
        self.compare(1)
        self.plan['retired_tokens'] = [self.rows['tokens'][0]['record_id']]
        self.listing['tokens'].clear()
        self.compare()
        self.plan['grants'].clear()
        self.compare(1)
        self.plan['held_permissions'] = [row['id'] for row in self.rows['permissions']]
        self.listing['grants'].clear()
        self.compare()

    def test_private_files_and_input_binding(self):
        file = self.root/'listing'
        self.compare(1, change=lambda: file.chmod(0o644))
        self.compare(1, change=lambda: (self.root/'mapping').write_bytes(b'{}'))
        self.compare(1, change=lambda: (self.root/'review').write_bytes(b'{}'))
        self.compare(1, change=lambda: file.write_bytes(b'{"users":[],"users":[]}'))
        existing = self.root/'existing'
        existing.write_bytes(b'preserve')
        self.compare(1, output=existing)
        self.assertEqual(existing.read_bytes(), b'preserve')
        def alias():
            file.rename(self.root/'input')
            file.symlink_to(self.root/'input')
        self.compare(1, change=alias)
        file.unlink()
        canary = secrets.token_urlsafe()
        self.listing['tokens'][0]['api_key'] = canary
        self.compare(1, forbidden=[canary])

    def test_incomplete_or_wrong_instance_capture(self):
        valid = self.challenge
        for challenge in [capture(ref(), int(time.time())), capture(self.plan['instance'], 42),
                          capture(self.plan['instance'], int(time.time()), 1),
                          valid.replace(b'user: admin', b'user: editor'),
                          valid.replace(b'list', b'issue_token')]:
            self.challenge = challenge
            self.compare(1)
        self.challenge = valid
        self.listing['users'].append(self.listing['users'][0])
        self.compare(1)

    @unittest.skipUnless(os.environ.get('RIRRD_BINARY'), 'Set RIRRD_BINARY for real signed CLI actions')
    def test_signed_local_list_then_revoke_and_reenroll(self):
        from check_account_portal import bcrypt_hash, openssl

        root = self.root
        config = root / 'authority.toml'
        config.write_text('database="registry.redb"\nsources=["TEST"]\nauthoritative_sources=["TEST"]\n'
                          'listen="127.0.0.1:0"\nmax_connections=4\nio_timeout_seconds=5\n'
                          'database_cache_mib=8\nmax_snapshot_bytes=65536\n'
                          '[accounts]\ndirectory="acl"\n')
        (root/'acl').mkdir(mode=0o700)
        secret = secrets.token_urlsafe()
        fixture = root/'bootstrap.rpsl'
        fixture.write_text('mntner: OWNER-MNT\nauth: BCRYPT-PW '+bcrypt_hash(secret)+
                           '\nmnt-by: OWNER-MNT\nsource: TEST\n')
        def cli(*args, data=b''):
            return subprocess.run([os.environ['RIRRD_BINARY'], '--config', config, *args],
                                  input=data, capture_output=True, timeout=30, check=True).stdout

        def apply(actor, request, second=None):
            action = root/'request.json'
            action.write_bytes(encoded(request))
            args = ['--user', actor, '--request', action]
            self.challenge = cli('account','challenge',*args)
            proof = root/'proof.der'
            proof.write_bytes(openssl('dgst','-sha256','-sign',root/(actor+'.pem'),data=self.challenge))
            data = passwords[actor] + '\n' + (second + '\n' if second else '')
            return json.loads(cli('account','apply',*args,'--signature',proof,data=data.encode()))

        cli('import','snapshot','--authoritative-restore','--source','TEST','--file',fixture)
        passwords = {}
        for person in [self.plan['administrator'], *self.plan['operators']]:
            user = person['user']
            key = root / (user+'.pem')
            openssl('genpkey','-algorithm','EC','-pkeyopt','ec_paramgen_curve:P-256','-out',key)
            public = openssl('pkey','-pubout','-in',key)
            person['key_digest'] = base64.urlsafe_b64encode(hashlib.sha256(public).digest()).rstrip(b'=').decode()
            passwords[user] = secrets.token_urlsafe()
            if user == 'admin':
                (root/'admin.pub').write_bytes(public)
                cli('account','init','--user','admin','--public-key',root/'admin.pub',
                    data=(passwords[user]+'\n').encode())
            else:
                apply('admin', dict(action='create_user', user=user, public_key=public.decode()),
                      passwords[user])
        direct = apply('admin', dict(action='migrate', user='owner', source='TEST',
                       maintainer='OWNER-MNT', scope=self.scope), secret)['grant']
        delegated = apply('owner', dict(action='delegate', user='editor', grant=direct,
                          scope=self.scope))['grant']
        token = apply('editor', dict(action='issue_token', grant=delegated, scope=self.scope))
        serial = json.loads(cli('source','status','--source','TEST'))['local_serial']
        self.plan['grants'][0].update(grant=direct, serial=serial)
        self.plan['grants'][1].update(grant=delegated, parent=direct, serial=serial)
        self.plan['tokens'][0].update(grant=delegated, token_id=token['token_id'])
        self.plan['instance'] = self.challenge.splitlines()[1].split()[1].decode()
        self.listing = apply('admin', {'action':'list'})
        def snapshot():
            return [sha(path.read_bytes()) for path in [root/'acl/accounts-v1.json', root/'registry.redb']]
        before = snapshot()
        self.compare(forbidden=[token['api_key'], secret, *passwords.values()])
        self.assertEqual(snapshot(), before)
        apply('admin', dict(action='revoke_token', token_id=token['token_id']))
        self.listing = apply('admin', {'action':'list'})
        self.assertEqual(set(self.compare(2)['differences']), {'tokens'})
        apply('admin', dict(action='remove_user', user='editor'))
        # Even recycling the name and key cannot resurrect a deleted grant.
        apply('admin', dict(action='create_user', user='editor', public_key=public.decode()),
              secrets.token_urlsafe())
        self.listing = apply('admin', {'action':'list'})
        self.assertEqual(self.compare(2)['differences']['grants']['missing'], [delegated])


if __name__ == '__main__':
    unittest.main()
