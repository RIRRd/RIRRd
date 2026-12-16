#!/usr/bin/env python3
"""Exercise private proof separation and a closed, suspended TEST backup."""
import argparse
import ctypes
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile

from check_account_portal import fixture, request, server


def proof(root, name):
    lib = ctypes.CDLL('libcrypt.so.1')
    lib.crypt_gensalt.restype = lib.crypt.restype = ctypes.c_char_p
    salt = lib.crypt_gensalt(b'$2b$', 10, os.urandom(16), 16)
    assert salt
    secret = secrets.token_urlsafe(24)
    hashed = lib.crypt(secret.encode(), salt)
    assert hashed and hashed.startswith(b'$2b$10$')
    path = root / name
    path.write_bytes(hashed + b'\n')
    return path, secret


def exercise(binary, root):
    command, http, portal = fixture(root, binary, secrets.token_urlsafe(24), secrets.token_urlsafe(24))
    operator_file, operator = proof(root, 'operator')
    control_file, control = proof(root, 'control')
    log = root / 'service.log'
    cli = command[:3]
    command += ['--suspension-hash-file', control_file, '--authoritative-override-hash-file', operator_file]
    record = ('person: Test Operator\naddress: Sample Road\nphone: +1 202 555 0100\n'
              'e-mail: test@example.invalid\nnic-hdl: DR1-TEST\nmnt-by: OWNER-MNT\nsource: TEST\n')
    headers = {'Content-Type': 'application/json'}

    def run(*args):
        return json.loads(subprocess.check_output([*cli, *args], timeout=35))

    def check(count, serial):
        assert run('database', 'verify')['objects'] == count
        assert run('source', 'status', '--source', 'TEST')['local_serial'] == serial

    def suspend(action, secret, expected, extra=None):
        body = {'objects': [{'source': 'TEST', 'mntner': 'OWNER-MNT', 'request_type': action}],
                'override': secret}
        status, _, response = request(http, '/v1/suspension/', json.dumps(body), {**headers, **(extra or {})})
        assert status == expected and secret.encode() not in response
        if status == 200:
            report = json.loads(response)['objects'][0]
            assert report['changed'] == 2 and report['skipped'] == 0

    with server(command, log, portal):
        body = {'objects': [{'object_text': record}], 'override': operator}
        status, _, result = request(http, '/v1/submit/', json.dumps(body), headers)
        assert status == 200 and json.loads(result)['summary']['successful_create'] == 1
        suspend('suspend', operator, 403)
        suspend('suspend', control, 403, {'X-Forwarded-For': '127.0.0.1'})
        suspend('suspend', control, 200)
        suspend('suspend', control, 409)
    check(0, 3)
    original = root / 'registry.redb'
    backup = root / 'suspended.backup'
    run('database', 'backup', '--file', backup)
    saved = root / 'closed-original.redb'
    original.rename(saved)
    run('database', 'restore', '--file', backup)
    check(0, 3)
    run('database', 'repack', '--file', root / 'repacked.redb')
    original.rename(root / 'restored.redb')
    (root / 'repacked.redb').rename(original)
    with server(command, log, portal):
        suspend('reactivate', control, 200)
        suspend('reactivate', control, 409)
    check(2, 5)
    snapshot = root / 'public.rpsl'
    run('export', 'snapshot', '--source', 'TEST', '--public', '--file', snapshot)
    assert 'DR1-TEST' in snapshot.read_text()
    for private in (operator, control, '$2b$'):
        assert private not in log.read_text() and private not in snapshot.read_text()
    print('PASS separate proofs, direct HTTP, suspended backup, restore, repack, redaction and serial continuity')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as directory:
        exercise(args.binary.resolve(strict=True), Path(directory))
