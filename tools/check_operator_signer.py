#!/usr/bin/env python3
"""Exercise offline signing and optionally a throwaway Linux pilot with local SMTP capture."""
import argparse
import base64
import contextlib
import io
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import time
from unittest.mock import patch

from cryptography.hazmat.primitives import hashes, serialization as pem
from cryptography.hazmat.primitives.asymmetric import ec

import operator_signer as signer


def refuse(fn, *args, **kwargs):
    try:
        fn(*args, **kwargs)
    except (ValueError, FileExistsError):
        return
    raise AssertionError('unexpected acceptance')


def offline(root):
    password = secrets.token_urlsafe(32)
    encrypted, public = signer.generate(password.encode())
    assert encrypted.startswith(b'-----BEGIN ENCRYPTED PRIVATE KEY-----')
    key = signer.load_key(encrypted, password.encode())
    assert signer.public_key(key) == public
    refuse(signer.load_key, encrypted, secrets.token_bytes(24))
    refuse(signer.load_key, key.private_bytes(pem.Encoding.PEM, pem.PrivateFormat.PKCS8,
                                              pem.NoEncryption()), password.encode())
    refuse(signer.public_key, ec.generate_private_key(ec.SECP384R1()))
    instance = secrets.token_urlsafe(16)
    operator = 'first'
    issued = int(time.time())
    header = (f'RIRRd-Account-v1\ninstance: {instance}\nuser: {operator}\nrevision: 1\n'
              f'issued: {issued}\nnonce: {secrets.token_urlsafe(32)}\n\n').encode()
    expected = {'operation': 'login', 'user': operator}
    body = json.dumps(expected, separators=(',', ':')).encode() + b'\n'
    message = header + body
    opts = dict(instance=instance, actor=operator, expected=expected)
    key.public_key().verify(signer.sign(message, key, **opts), message, ec.ECDSA(hashes.SHA256()))
    for changed in [message.replace(b'\n', b'\r\n'), message[:-1], message + b'x',
                    message.replace(b'v1\n', b'v2\n'), b'x' * 9000,
                    header + b'{"operation":"recover","operation":"login","user":"first"}\n']:
        refuse(signer.sign, changed, key, **opts)
    for change in [dict(actor='other'), dict(instance=secrets.token_urlsafe(16)),
                   dict(expected={'operation': 'recover', 'user': operator})]:
        refuse(signer.sign, message, key, **(opts | change))
    for offset in [-1, 300]:
        with patch('operator_signer.time.time', return_value=issued + offset):
            refuse(signer.sign, message, key, **opts)
    def challenge(intent):
        return header + json.dumps(intent, separators=(',', ':')).encode() + b'\n'
    enroll = dict(operation='enroll_key', user=operator, public_key=public.decode('ascii'))
    invitation = dict(enroll, operation='invite_key', user='colleague')
    for intent in (enroll, invitation):
        data = challenge(intent)
        proof = signer.sign(data, key, **(opts | dict(expected=intent)))
        key.public_key().verify(proof, data, ec.ECDSA(hashes.SHA256()))
        for change in [dict(public_key=0), dict(public_key='PEM'), dict(user='Bad name'),
                       dict(public_key=public.decode('ascii').strip()), dict(email='unexpected')]:
            refuse(signer.parse, challenge(intent | change), actor=operator, instance=instance)
        refuse(signer.parse, challenge(dict(operation=intent['operation'], user=operator)),
               actor=operator, instance=instance)
    publication = {'operation': 'publish', 'grant': secrets.token_urlsafe(16), 'action': 'delete',
                   'object_text': 'person: Pilot\nsource: RIRRDDEV\n', 'serial': 23}
    document = header + json.dumps(publication, separators=(',', ':')).encode() + b'\n'
    for change in [dict(serial=24), dict(action='modify'), dict(grant=secrets.token_urlsafe(16))]:
        refuse(signer.sign, document, key, actor=operator, instance=instance, expected=publication | change)
    # Drive the actual CLI with test-only terminal mocks, on Windows as well as Linux.
    private = root/'encrypted.key'
    exported = root/'public.pem'
    saved = root/'challenge.txt'
    proof = root/'proof.der'
    saved.write_bytes(message)
    console = io.StringIO()
    with contextlib.redirect_stdout(console), patch('sys.stdin.isatty', return_value=True), \
            patch.object(console, 'isatty', return_value=True), \
            patch.object(signer, 'passphrase', return_value=password.encode()), \
            patch('builtins.input', return_value='sign login'):
        paths = ['--private', str(private), '--public', str(exported)]
        signer.main(['new', *paths])
        refuse(signer.main, ['new', *paths])
        public = exported.read_bytes()
        exported.unlink()
        signer.main(['public', *paths])
        assert public == exported.read_bytes()
        cli = ['sign', '--private', str(private), '--challenge', str(saved), '--out', str(proof),
               '--action', 'login', f'--instance={instance}', '--actor', operator]
        signer.main(cli)
        refuse(signer.main, cli)
        pem.load_pem_public_key(public).verify(proof.read_bytes(), message, ec.ECDSA(hashes.SHA256()))
        if os.name == 'posix':
            assert all(path.stat().st_mode & 0o077 == 0 for path in [private, exported, proof])
        assert password not in console.getvalue() and 'PRIVATE KEY' not in console.getvalue()
        # A key swap during rotation must be refused before producing a signature.
        saved.write_bytes(header + json.dumps(
            {'operation': 'manage', 'request': {'action': 'change_key', 'public_key': public.decode()}},
            separators=(',', ':')).encode() + b'\n')
        alternate = root/'different.pem'
        alternate.write_bytes(signer.public_key(key))
        cli[cli.index('login')] = 'change_key'
        proof.unlink()
        with patch('builtins.input', return_value='sign change_key'):
            refuse(signer.main, cli + ['--replacement-public', str(alternate)])
        assert not proof.exists()
    print('PASS encrypted P-256 generation, export, reviewed DER proof, strict parsing, expiry and key mismatch')


def pilot(binary, root):
    from check_account_portal import bcrypt_hash, request, server
    from loopback_mail_fixture import deliver

    template = Path(__file__).resolve().parents[1]/'examples/operator-pilot/irrd.toml'
    config = root/'irrd.toml'
    config.write_text(template.read_text(), encoding='utf-8')
    cli = [binary, '--config', config]

    def run(*args, stdin=b'', success=True):
        result = subprocess.run([*cli, *args], input=stdin, capture_output=True, timeout=30)
        assert (result.returncode == 0) == success, args[0]
        return result.stdout

    # Validate the documented profile before substituting *every* state path.
    run('config', 'check')
    with socket.socket() as http, socket.socket() as browser:
        http.bind(('127.0.0.1', 0))
        browser.bind(('127.0.0.1', 0))
        port = browser.getsockname()[1]
        contents = (template.read_text().replace('/var/lib/rirrd-pilot', str(root))
                    .replace(':19943"', ':0"').replace(':19980"', f':{http.getsockname()[1]}"'))
    assert '/var/lib/' not in contents
    config.write_text(contents, encoding='utf-8')
    for subdir in ['acl', 'verification', 'notices']:
        (root/subdir).mkdir(mode=0o700)
    seed = root/'new.rpsl'
    maintainer = secrets.token_urlsafe(28)
    seed.write_text('mntner: OWNER-MNT\nmnt-nfy: Registry@example.invalid\nauth: BCRYPT-PW '
                    + bcrypt_hash(maintainer) + '\nmnt-by: OWNER-MNT\nsource: RIRRDDEV\n', encoding='ascii')
    run('import', 'snapshot', '--source', 'RIRRDDEV', '--authoritative-restore', '--file', seed)
    assert json.loads(run('database', 'verify'))['objects'] == 1

    def pair():
        password = secrets.token_urlsafe(32).encode()
        encrypted, public = signer.generate(password)
        return signer.load_key(encrypted, password), public.decode('ascii')

    admin, admin_public = pair()
    colleague, colleague_public = pair()
    next_key, next_public = pair()
    secret = secrets.token_urlsafe(28)
    second_secret = secrets.token_urlsafe(28)
    (root/'initial.pem').write_text(admin_public, encoding='ascii')
    init = ['account', 'init', '--user', 'first', '--public-key', root/'initial.pem']
    run(*init, stdin=(secret + '\n').encode())
    run(*init, stdin=(secret + '\n').encode(), success=False)
    instance = json.loads((root/'acl/accounts-v1.json').read_bytes())['instance']
    intent = {'action': 'list'}
    (root/'list.json').write_text(json.dumps(intent), encoding='ascii')
    params = ['--user', 'first', '--request', root/'list.json']
    challenge = run('account', 'challenge', *params)
    proof = signer.sign(challenge, admin, instance=instance, actor='first', expected=intent)
    (root/'first.der').write_bytes(proof)
    listing = json.loads(run('account', 'apply', *params, '--signature', root/'first.der',
                             stdin=(secret + '\n').encode()))
    assert len(listing['users']) == 1 and not listing['grants'] and not listing['tokens']
    assert listing['users'][0]['key_digest'] == signer.fingerprint(admin_public.encode())
    print('PASS pilot config, private source, create-only bootstrap, CLI list and public digest')

    def capture(recipient):
        [message] = deliver(binary, root/'verification')
        assert message['To'] == recipient
        return message.get_content().splitlines()[2]

    headers = {'Origin': f'http://127.0.0.1:{port}', 'Content-Type': 'application/json',
               'X-RIRRd-Portal': '1'}

    def post(endpoint, body=None, status=200):
        code, response, data = request(port, '/api/' + endpoint, json.dumps(body or {}), headers)
        assert code == status, (endpoint, code)
        if status != 200:
            return {}
        result = json.loads(data)
        if 'csrf' in result:
            headers['X-RIRRd-CSRF'] = result['csrf']
            headers['Cookie'] = response['Set-Cookie'].split(';')[0]
        return result

    def signed(actor, key, intent, *, password='', new='', code='', verify='', status=200):
        challenge = post('start', intent)['message'].encode()
        proof = signer.sign(challenge, key, instance=instance, actor=actor, expected=intent)
        return post('finish', {'signature': base64.b64encode(proof).decode(), 'password': password,
                               'secret': new, 'code': capture(verify) if verify else code}, status)

    def login(user, key, password, status=200):
        post('open')
        signed(user, key, {'operation': 'login', 'user': user}, password=password, status=status)

    admin_email = 'First@example.invalid'
    second_email = 'Second@example.invalid'
    command = [*cli, 'server', '--account-listen', f'127.0.0.1:{port}', '--account-outbox', root/'verification',
               '--mail-source', 'RIRRDDEV', '--mail-outbox', root/'notices']
    with server(command, root/'process.log', port):
        login('first', admin, secret)
        signed('first', admin, {'operation': 'address', 'email': admin_email},
               password=secret, verify=admin_email)
        login('first', admin, secret)
        assert post('view')['email'] == admin_email
        signed('first', admin, {'operation': 'invite', 'user': 'second', 'email': second_email},
               password=secret)
        code = capture(second_email)
        post('logout')
        post('open')
        signed('second', colleague, {'operation': 'enroll', 'user': 'second',
                                     'public_key': colleague_public}, new=second_secret, code=code)
        login('second', colleague, second_secret)
        profile = post('view')
        assert profile['email'] == second_email and not profile['administrator']
        assert not profile['grants'] and not profile['tokens']
        post('logout')
        login('first', admin, secret)
        linked = signed('first', admin, {'operation': 'manage', 'request': {
            'action': 'migrate', 'source': 'RIRRDDEV', 'maintainer': 'OWNER-MNT', 'user': 'first',
            'scope': {'operations': ['create'], 'classes': ['person'], 'expires': int(time.time()) + 3600}
        }}, password=secret, new=maintainer)
        grant = post('view')['grants'][0]
        assert linked['grant'] == grant['grant'] and grant['serial'] == 0
        record = ('person: Pilot Test\naddress: Example Street\nphone: +1 202 555 0100\n'
                  'e-mail: test@example.invalid\nnic-hdl: ID7-TEST\nmnt-by: OWNER-MNT\nsource: RIRRDDEV\n')
        published = signed('first', admin, {'operation': 'publish', 'grant': grant['grant'],
                           'action': 'create', 'object_text': record, 'serial': 0}, password=secret)
        assert published['published'] == 'create'
        for _ in range(100):
            if list((root/'notices').glob('*.json')):
                break
            time.sleep(.06)
        [notice] = deliver(binary, root/'notices')
        assert notice['To'] == 'Registry@example.invalid' and 'Example Street' not in str(notice)
        print('PASS maintainer proof, signed portal publication, pinned serial and redacted notification')
        signed('first', admin, {'operation': 'manage', 'request': {
            'action': 'change_key', 'public_key': next_public}}, password=secret)
        login('first', admin, secret, status=403)
        login('first', next_key, secret)
        assert post('view')['email'] == admin_email and not post('view')['grants']
        post('logout')
    assert json.loads(run('database', 'verify'))['objects'] == 2
    log = (root/'process.log').read_text()
    for private in [code, secret, second_secret, maintainer, admin_email, second_email, 'PRIVATE KEY']:
        assert private not in log
    assert not list((root/'verification').glob('*.json')) and not list((root/'notices').glob('*.json'))
    print('PASS trusted address, captured SMTP, signed invitation, no inherited authority and stale-key rejection')


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Run with assertions enabled')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, help='Linux only. Also run an isolated first-operator rehearsal.')
    args = parser.parse_args()
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        offline(root)
        if args.binary:
            pilot(args.binary.resolve(strict=True), root)
