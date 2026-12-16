"""Isolated real MTA, synthetic private registry and private Maildirs."""
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import formatdate
import json
import os
from pathlib import Path
import secrets
import smtplib
import socket
import subprocess
import time

import bcrypt

if os.geteuid() == 0 or Path.cwd() != Path('/scratch') or [x[1] for x in socket.if_nameindex()] != ['lo']:
    raise SystemExit('run only in the isolated unprivileged Exim container')
os.umask(0o077)
binary = '/bin/candidate'
root = Path.cwd()
updates = root / 'mail/updates'
outbox = root / 'outbox'
received = root / 'mail/owner/new'
bounces = root / 'mail/administrator/new'
for name in ('updates', 'owner', 'administrator'):
    for part in ('cur', 'tmp', 'new'):
        (root / 'mail' / name / part).mkdir(parents=True, mode=0o700)
outbox.mkdir(mode=0o700)
(root / 'irrd.toml').write_text('''database = "store.redb"
listen = "127.0.0.1:19443"
sources = ["TEST"]
authoritative_sources = ["TEST"]
worker_threads = 2
max_blocking_threads = 3
database_cache_mib = 16
max_connections = 8
max_snapshot_bytes = 65536
io_timeout_seconds = 5
''')
credential = secrets.token_urlsafe(24)
hashed = bcrypt.hashpw(credential.encode(), bcrypt.gensalt(rounds=10)).decode()
(root / 'seed').write_text('mntner: FIXTURE-MNT\nmnt-by: FIXTURE-MNT\n'
                           f'mnt-nfy: owner@example.invalid\nmnt-nfy: departed@example.invalid\nauth: BCRYPT-PW {hashed}\nsource: TEST\n')
subprocess.run([binary, 'import', 'snapshot', '--source', 'TEST', '--file', 'seed',
                '--authoritative-restore'], check=True, timeout=15)


def wait_for(condition):
    for _ in range(160):
        if daemon.poll() is not None or mta.poll() is not None:
            raise RuntimeError('fixture service exited')
        try:
            if condition():
                return
        except (OSError, smtplib.SMTPServerDisconnected):
            pass
        time.sleep(.1)
    raise RuntimeError('local delivery deadline exceeded')


def ready():
    with smtplib.SMTP('127.0.0.1', 2525, timeout=2) as smtp:
        return smtp.noop()[0] == 250


def send():
    message = EmailMessage()
    message['To'] = 'updates@example.invalid'
    message['From'] = 'submitter@example.invalid'
    message['Date'] = formatdate(usegmt=True)
    message['Message-ID'] = '<fixture-one@example.invalid>'
    message['Subject'] = 'Create'
    message.set_content('person: SMTP Example\naddress: Test Road\nphone: +1 202 555 0100\n'
                        'e-mail: person@example.invalid\nnic-hdl: SMTP1-TEST\nmnt-by: FIXTURE-MNT\n'
                        f'source: TEST\npassword: {credential}\n', cte='quoted-printable')
    with smtplib.SMTP('127.0.0.1', 2525, timeout=3) as smtp:
        assert not smtp.send_message(message)


def deliver():
    result = subprocess.check_output([binary, 'mail-deliver', '--outbox', outbox, '--once',
                                      '--relay', '127.0.0.1:2525', '--from', 'administrator@example.invalid'],
                                     timeout=30)
    return json.loads(result)['accepted']


with subprocess.Popen(['exim4', '-C', '/fixture.conf', '-bdf']) as mta, subprocess.Popen([
        binary, 'server', '--mail-source', 'TEST', '--mail-allow-passwords',
        '--mail-inbox', updates, '--mail-outbox', outbox,
        '--mail-recipient', 'updates@example.invalid']) as daemon:
    try:
        wait_for(ready)
        send()
        wait_for(lambda: any(outbox.glob('*.json')))
        # Both deliveries transfer custody to Exim. Its delayed bounce
        # must stay with the operator and must never trigger a second update.
        assert deliver() == 2
        wait_for(lambda: any(received.iterdir()))
        [file] = received.iterdir()
        received_mail = BytesParser(policy=policy.default).parsebytes(file.read_bytes())
        assert str(received_mail['To']) == 'owner@example.invalid'
        assert received_mail['Auto-Submitted'] == 'auto-generated'
        assert not any(x in received_mail.get_content() for x in [credential, hashed, 'Test Road'])
        print('PASS real SMTP input, Maildir update and local SMTP output')
        wait_for(lambda: any(bounces.iterdir()))
        [bounce] = bounces.iterdir()
        raw = bounce.read_bytes()
        dsn = BytesParser(policy=policy.default).parsebytes(raw)
        assert str(dsn['To']) == 'administrator@example.invalid'
        assert dsn.get_content_type() == 'multipart/report'
        assert any(p.get_content_type() == 'message/delivery-status' for p in dsn.walk())
        assert b'departed@example.invalid' in raw and b'Retired fixture mailbox' in raw
        assert not any(x.encode() in raw for x in [credential, hashed, 'Test Road'])
        print('PASS delayed non-delivery notice isolated in the operator mailbox')
        send()
        wait_for(lambda: Path('mainlog').read_text().count('=> updates') >= 2)
        wait_for(lambda: not any((updates / 'new').iterdir()) and not any((updates / 'cur').iterdir()))
        assert deliver() == 0 and list(received.iterdir()) == [file]
        assert list(bounces.iterdir()) == [bounce]
    finally:
        daemon.terminate()
        mta.terminate()
        daemon.wait(timeout=12)
        mta.wait(timeout=12)
status = json.loads(subprocess.check_output([binary, 'source', 'status', '--source', 'TEST'], timeout=15))
assert status['local_serial'] == 1
assert json.loads(subprocess.check_output([binary, 'database', 'verify'], timeout=15))['objects'] == 2
print('PASS duplicate suppression, single committed serial and closed database verification')
