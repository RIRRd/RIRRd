"""Outbound pilot with a local authenticated STARTTLS peer and disposable trust roots."""
import base64
from contextlib import contextmanager
from email import policy
from email.parser import BytesParser
import hmac
import json
import os
from pathlib import Path
import secrets
import smtplib
import socket
import socketserver
import ssl
import subprocess
import sys
import threading
import time

if (not __debug__ or os.geteuid() == 0 or Path.cwd() != Path('/scratch')
        or [name for _, name in socket.if_nameindex()] != ['lo']):
    raise SystemExit('Run inside the isolated non-root relay fixture')
os.umask(0o077)
root = Path.cwd()
candidate = '/candidate'
sender = 'notifications@example.invalid'
recipient = 'First@example.invalid'
verification = 'RIRRd operator verification'
password = secrets.token_urlsafe(32)
username = secrets.token_urlsafe(20)
code = secrets.token_urlsafe(24)
body = f'Private fixture code\n\n{code}\n'
exim = ['exim4', '-C', '/scratch/exim.conf']


def openssl(*args):
    subprocess.run(['openssl', *args], check=True, capture_output=True, timeout=10)


def certificates():
    for ca in ['ca', 'untrusted']:
        openssl('req', '-x509', '-nodes', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
                '-keyout', ca+'.key', '-out', ca+'.pem', '-days', '1', '-subj', '/CN=' + ca)
    for name, host, issuer in [('valid', 'localhost', 'ca'), ('wrong', 'wrong.invalid', 'ca'),
                                ('unknown', 'localhost', 'untrusted')]:
        openssl('req', '-nodes', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
                '-keyout', name+'.key', '-out', name+'.csr', '-subj', '/CN=' + host)
        Path('san').write_text(f'subjectAltName=DNS:{host}\nextendedKeyUsage=serverAuth\n')
        openssl('x509', '-req', '-in', name+'.csr', '-out', name+'.pem', '-CA', issuer+'.pem',
                '-CAkey', issuer+'.key', '-CAcreateserial', '-days', '1', '-extfile', 'san')


class Peer(socketserver.StreamRequestHandler):
    """Assert stages without retaining credentials in traces."""
    def handle(self):
        s = self.server
        self.connection.settimeout(8)
        s.events.append('connect')
        self.wfile.write(b'220 localhost ESMTP\r\n')
        tls = False
        authenticated = False
        while True:
            try:
                line = self.rfile.readline(1000)
            except (ssl.SSLError, ConnectionResetError):
                if tls and not authenticated and s.mode in {'unknown', 'wrong'}:
                    s.events.append('tls_refused')
                    return
                raise
            if not line:
                return
            cmd, _, value = line.rstrip(b'\r\n').partition(b' ')
            if cmd in (b'EHLO', b'HELO'):
                # Deliberately advertise AUTH before TLS too. No credential
                # may leave the client before successful certificate checks.
                ext = b'250-STARTTLS\r\n' if not tls and s.mode != 'no_tls' else b''
                features = b'250 OK\r\n' if s.mode == 'no_auth' else b'250 AUTH PLAIN\r\n'
                self.wfile.write(b'250-localhost\r\n' + ext + features)
            elif cmd == b'STARTTLS' and not tls:
                s.events.append('starttls')
                self.wfile.write(b'220 Ready\r\n')
                try:
                    stream = s.context.wrap_socket(self.connection, server_side=True)
                except ssl.SSLError:
                    s.events.append('tls_refused')
                    return
                self.connection = stream
                self.rfile = stream.makefile('rb')
                self.wfile = stream.makefile('wb', buffering=0)
                tls = True
            elif cmd == b'AUTH':
                assert tls
                s.events.append('auth')
                mechanism, _, response = value.partition(b' ')
                assert mechanism == b'PLAIN'
                if not response:
                    self.wfile.write(b'334 \r\n')
                    response = self.rfile.readline(1000).strip()
                expected = ('\0' + username + '\0' + password).encode()
                if not hmac.compare_digest(base64.b64decode(response, validate=True), expected):
                    self.wfile.write(b'535 Authentication failed\r\n')
                    continue
                authenticated = True
                self.wfile.write(b'235 Authenticated\r\n')
            elif cmd == b'MAIL':
                assert tls and authenticated
                s.events.append('mail')
                assert value == f'FROM:<{sender}>'.encode()
                self.wfile.write(b'250 Sender accepted\r\n')
            elif cmd == b'RCPT':
                assert authenticated and value == f'TO:<{recipient}>'.encode()
                s.events.append('rcpt')
                self.wfile.write(b'550 Recipient refused\r\n' if s.mode == 'reject' else
                                 b'451 Delayed\r\n' if s.mode in {'revoke', 'defer'} else b'250 Recipient accepted\r\n')
            elif cmd == b'DATA':
                assert authenticated and s.mode == 'ok' and 'rcpt' in s.events
                self.wfile.write(b'354 Proceed\r\n')
                data = bytearray()
                while len(data) < 65536:
                    item = self.rfile.readline(1001)
                    if item == b'.\r\n':
                        break
                    assert item and len(item) <= 1000
                    data.extend(item)
                else:
                    raise AssertionError('oversize fixture')
                message = BytesParser(policy=policy.default).parsebytes(bytes(data))
                assert message['To'] == recipient and message['From'] == sender
                assert message['Auto-Submitted'] == 'auto-generated'
                s.messages.append(message)
                self.wfile.write(b'250 Accepted\r\n')
                s.events.append('data')
            elif cmd == b'QUIT':
                self.wfile.write(b'221 Bye\r\n')
                return
            elif cmd == b'RSET':
                self.wfile.write(b'250 Reset\r\n')
            else:
                raise AssertionError('unexpected SMTP stage')


class Capture(socketserver.TCPServer):
    def handle_error(self, *_):
        print("fixture failed in",self.mode, self.events, type(sys.exc_info()[1]).__name__)
        self.events.append('failed')


def wait(condition, timeout=8):
    stop = time.monotonic() + timeout
    while time.monotonic() < stop:
        if condition():
            return
        time.sleep(.05)
    raise RuntimeError('fixture deadline exceeded')


def ready():
    try:
        with smtplib.SMTP('127.0.0.1', 2527, timeout=2) as smtp:
            return smtp.noop()[0] == 250
    except OSError:
        return False


@contextmanager
def fixture(mode):
    folder = root/mode
    folder.mkdir(mode=0o700)
    (folder/'outbox').mkdir(mode=0o700)
    Path('username').write_text(username)
    Path('password').write_text(secrets.token_urlsafe(30) if mode == 'bad_auth' else password)
    Path('recipients').write_text(recipient + '\n')
    with Capture(('127.0.0.1', 0), Peer) as peer:
        peer.events, peer.messages, peer.mode = [], [], mode
        peer.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cert = mode if mode in {'unknown', 'wrong'} else 'valid'
        peer.context.load_cert_chain(cert+'.pem', cert+'.key')
        thread = threading.Thread(target=peer.serve_forever, args=(.03,), daemon=True)
        thread.start()
        text = Path('/lab/pilot.conf').read_text()
        text = (text.replace('/var/lib/rirrd-pilot-relay', str(folder))
                .replace('/etc/rirrd-pilot-relay', str(root))
                .replace('smtp.example.invalid', 'localhost')
                .replace('PILOT_UPSTREAM_PORT = 587', 'PILOT_UPSTREAM_PORT = ' + str(peer.server_address[1]))
                .replace('  driver = manualroute', '  driver = manualroute\n  self = send')
                .replace('  driver = smtp', '  driver = smtp\n  allow_localhost = true'))
        Path('exim.conf').write_text(text)
        with (folder/'service.log').open('ab') as log, subprocess.Popen(
                [*exim, '-bdf'], stdout=log, stderr=log) as daemon:
            try:
                wait(ready)
                yield folder, peer
                assert daemon.poll() is None and 'failed' not in peer.events
            finally:
                if daemon.poll() is None:
                    daemon.terminate()
                    daemon.wait(timeout=8)
                peer.shutdown()
                thread.join(timeout=2)


def deliver(folder, address=recipient, origin=sender, expiry=300, notice=False):
    queue = folder/'outbox'
    ident = secrets.token_urlsafe(20)
    data = {'id': ident, 'version': 1, 'subject': 'RIRRd update accepted' if notice else verification,
            'text': 'Source RIRRDDEV\nCreated 1\n' if notice else body,
            'to': address, 'expires': int(time.time()) + expiry}
    (queue/(ident+'.json')).write_text(json.dumps(data))
    worker = subprocess.run([candidate, 'mail-deliver', '--outbox', queue, '--once',
                             '--relay', '127.0.0.1:2527', '--from', origin], timeout=30, capture_output=True)
    counts = json.loads(worker.stdout)
    assert worker.returncode == (1 if counts['held'] else 0)
    assert not counts['unreadable'] and not counts['deferred']
    return counts


certificates()
with fixture('ok') as (folder, peer):
    assert deliver(folder)['accepted'] == 1
    wait(lambda: len(peer.messages) == 1)
    assert peer.messages[0].get_content().strip().endswith(code)
    assert deliver(folder, notice=True)['accepted'] == 1
    wait(lambda: len(peer.messages) == 2)
    assert peer.messages[1]['Subject'] == 'RIRRd update accepted'
    print('PASS actual mail-deliver through Exim to authenticated verified STARTTLS, both message types')

with fixture('denied') as (folder, peer):
    assert deliver(folder, expiry=-1)['expired'] == 1
    assert deliver(folder, address='Elsewhere@example.invalid')['held'] == 1
    assert deliver(folder, address='First@wrong.invalid')['held'] == 2
    assert deliver(folder, address='first@example.invalid')['held'] == 3
    assert deliver(folder, origin='other@example.invalid')['held'] == 4
    with smtplib.SMTP('127.0.0.1', 2527, timeout=3) as client:
        client.ehlo()
        assert client.mail(sender)[0] == 250
        assert client.rcpt(recipient)[0] == 250
        assert client.rcpt(recipient)[0] == 550
        spoof = ('From: ' + sender + '\r\nTo: Different@example.invalid\r\n'
                 'Subject: RIRRd operator verification\r\nAuto-Submitted: auto-generated\r\n\r\n' + code)
        assert client.data(spoof)[0] == 550
    assert not peer.events
    print('PASS expired Rust envelope, unauthorized sender, domain, mailbox, local-part case, second RCPT and header mismatch')


def log_contains(folder, text):
    return text in (folder / 'mainlog').read_text()


for mode in ['no_tls', 'unknown', 'wrong', 'no_auth', 'bad_auth']:
    with fixture(mode) as (folder, peer):
        assert deliver(folder)['accepted'] == 1
        wait(lambda: log_contains(folder, ' defer ') or log_contains(folder, 'Completed'))
        assert 'connect' in peer.events and not peer.messages and 'mail' not in peer.events
        assert ('starttls' in peer.events) == (mode != 'no_tls')
        assert ('auth' in peer.events) == (mode == 'bad_auth')
        if mode in {'unknown', 'wrong'}:
            assert log_contains(folder, 'certificate verification failed')
        if mode == 'bad_auth':
            assert log_contains(folder, '535 Authentication failed')
        print('PASS no transfer on', mode)


def private_dsn(folder):
    failures = folder/'failures/new'
    wait(lambda: failures.exists() and any(failures.iterdir()))
    [file] = failures.iterdir()
    raw = file.read_bytes()
    message = BytesParser(policy=policy.default).parsebytes(raw)
    assert message['To'] == sender and message.get_content_type() == 'multipart/report'
    assert any(p.get_content_type() == 'message/delivery-status' for p in message.walk())
    assert not any(p.get_content_type() == 'message/rfc822' for p in message.walk())
    assert recipient.encode() in raw and file.stat().st_mode & 0o077 == 0
    assert code.encode() not in raw and base64.b64encode(body.encode())[:24] not in raw


with fixture('reject') as (folder, peer):
    assert deliver(folder)['accepted'] == 1
    private_dsn(folder)
    assert 'rcpt' in peer.events and not peer.messages
    print('PASS asynchronous refusal stays in private DSN Maildir with no original body')


with fixture('revoke') as (folder, peer):
    assert deliver(folder)['accepted'] == 1
    wait(lambda: log_contains(folder, '451 Delayed') and log_contains(folder, ' defer '))
    Path('recipients').write_text('Different@example.invalid\n')
    peer.mode = 'ok'
    subprocess.run([*exim, '-qff'], check=True, timeout=15, capture_output=True)
    private_dsn(folder)
    assert peer.events.count('rcpt') == 1 and not peer.messages
    print('PASS recipient removed while queued cannot receive a delayed message')


with fixture('defer') as (folder, peer):
    assert deliver(folder)['accepted'] == 1
    wait(lambda: log_contains(folder, '451 Delayed') and log_contains(folder, ' defer '))
    assert not peer.messages and peer.events.count('rcpt') == 1
    print('WAIT exercising actual 90-second queue age limit')
    time.sleep(91)
    # The smarthost would accept the delayed message now. Force Exim to run
    # the queue anyway, with the real production age check still in place.
    peer.mode = 'ok'
    subprocess.run([*exim, '-qff'], check=True, timeout=15, capture_output=True)
    private_dsn(folder)
    assert not peer.messages and peer.events.count('rcpt') == 1
    print('PASS expired queue entry never reaches upstream after temporary failure')


for path in root.glob('*/*log'):
    logs = path.read_bytes()
    assert all(v.encode() not in logs for v in (code, password, username))
