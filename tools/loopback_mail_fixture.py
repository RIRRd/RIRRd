"""Capture a disposable RIRRd mail queue on loopback, with no relay or DNS."""
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
import json
from pathlib import Path
import socketserver
import subprocess
import threading


class Capture(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(5)
        self.wfile.write(b'220 test.invalid synthetic capture\r\n')
        if not self.rfile.readline(513).startswith(b'EHLO '):
            raise ValueError('expected EHLO')
        self.wfile.write(b'250-test.invalid\r\n250 8BITMIME\r\n')
        if self.rfile.readline(513) != b'MAIL FROM:<capture@example.invalid>\r\n':
            raise ValueError('unexpected envelope sender')
        self.wfile.write(b'250 accepted\r\n')
        recipient = self.rfile.readline(513)
        if not recipient.startswith(b'RCPT TO:<') or not recipient.endswith(b'>\r\n'):
            raise ValueError('expected a single recipient')
        self.wfile.write(b'250 accepted\r\n')
        if self.rfile.readline(513) != b'DATA\r\n':
            raise ValueError('expected DATA')
        self.wfile.write(b'354 continue\r\n')
        data = bytearray()
        while len(data) < 128 * 1024:
            line = self.rfile.readline(1001)
            if line == b'.\r\n':
                break
            if not line.endswith(b'\r\n') or len(line) > 1000:
                raise ValueError('invalid SMTP line')
            data.extend(line[1:] if line.startswith(b'..') else line)
        else:
            raise ValueError('oversized synthetic email')
        message = BytesParser(policy=policy.default).parsebytes(bytes(data))
        if (len(self.server.messages) >= 128 or message.defects
                or message.get_all('To') != [recipient[9:-3].decode('ascii')]
                or message['From'] != 'capture@example.invalid'
                or message['Auto-Submitted'] != 'auto-generated'
                or message.get_content_type() != 'text/plain'):
            raise ValueError('invalid notification envelope')
        self.server.messages.append(message)
        self.wfile.write(b'250 stored locally\r\n')


class Sink(socketserver.TCPServer):
    def handle_error(self, request, client_address):
        self.failed = True


def deliver(binary: Path, outbox: Path) -> list[EmailMessage]:
    """Run only against an outbox in a new synthetic fixture directory."""
    with Sink(('127.0.0.1', 0), Capture) as sink:
        sink.messages = []
        sink.failed = False
        relay = '127.0.0.1:' + str(sink.server_address[1])
        thread = threading.Thread(target=sink.serve_forever, args=(.04,), daemon=True)
        thread.start()
        try:
            run = subprocess.run([binary, 'mail-deliver', '--once', '--outbox', outbox,
                                  '--relay', relay, '--from', 'capture@example.invalid'],
                                 check=True, timeout=30, capture_output=True)
            report = json.loads(run.stdout)
        finally:
            sink.shutdown()
            thread.join(timeout=5)
        if (thread.is_alive() or sink.failed or report['accepted'] != len(sink.messages)
                or any(report[key] for key in ('held', 'deferred', 'unreadable', 'expired'))):
            raise RuntimeError('loopback delivery check failed')
        return sink.messages
