#!/usr/bin/env python3
"""Compare the event streams of IRRd and RIRRd.

Both servers need DIFFERENTIAL loaded from docs/compatibility/differential-whois.rpsl,
QUERY-FIRST from tools/oracle/event_stream.rpsl, AUTH-TEST from make_auth_fixture.py as
an authoritative source, and an event stream access list which admits this host. In
IRRd, AUTH-TEST also needs `keep_journal: true`. The script changes AUTH-TEST.
"""
import argparse
import base64
import json
import os
import re
import socket
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--reference', default='http://127.0.0.1:8000')
parser.add_argument('--candidate', default='http://127.0.0.1:9080')
args = parser.parse_args()
INITIAL = '/v1/event-stream/initial/'
PASSWORD = 'oracle parent proof'


def initial(base, query=''):
    with urlopen(base + INITIAL + query, timeout=30) as response:
        kind = response.headers.get_content_type()
        header, *rows = [json.loads(line) for line in response.read().splitlines()]
    return kind, header, rows


def lines(text):
    """Text without the differences which every RIRRd interface has by design.

    IRRd rewrites stored lists, prefixes and AS numbers and adds last-modified;
    RIRRd keeps the submitted text. Credentials are left out, not masked.
    """
    kept = [line for line in text.splitlines() if not line.startswith(('auth:', 'last-modified:'))]
    text = '\n'.join(re.sub(r'^([a-z0-9-]+:)\s*', r'\1 ', line).rstrip() for line in kept)
    return re.sub(r'\bas0+(?=\d)', 'as', text.lower()).replace(', ', ',').splitlines()


def plain(data):
    data = dict(data)
    data['object_text'] = lines(data['object_text'])
    data['parsed_data'] = {k: v for k, v in data['parsed_data'].items() if k != 'auth'}
    return data


class Stream:
    """The little of a WebSocket client which this comparison needs."""

    def __init__(self, base):
        url = urlsplit(base)
        self.socket = socket.create_connection((url.hostname, url.port), timeout=30)
        key = base64.b64encode(os.urandom(16)).decode()
        self.socket.sendall((f'GET /v1/event-stream/ HTTP/1.1\r\nHost: {url.netloc}\r\n'
                             'Connection: Upgrade\r\nUpgrade: websocket\r\n'
                             f'Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n\r\n').encode())
        self.file = self.socket.makefile('rb')
        assert b' 101 ' in self.file.readline()
        while self.file.readline() != b'\r\n':
            pass

    def send(self, value):
        data = json.dumps(value).encode()
        assert len(data) < 126
        self.socket.sendall(bytes([0x81, 0x80 | len(data), 0, 0, 0, 0]) + data)

    def read(self):
        """The next message, or the close code."""
        while True:
            opcode, size = self.file.read(2)
            if size >= 126:
                size = int.from_bytes(self.file.read(2 if size == 126 else 8), 'big')
            data = self.file.read(size)
            if opcode & 15 == 1:
                return json.loads(data)
            if opcode & 15 == 8:
                return int.from_bytes(data[:2], 'big')

    def journal(self, count):
        """This many changes, and the operations announced before the last."""
        found, notices = [], set()
        while len(found) < count:
            message = self.read()
            if message['message_type'] == 'event':
                assert set(message) == {'message_type', 'event_id', 'event_data'}
                notices.add(message['event_data']['operation'])
            else:
                found.append(message)
        return found, notices


def submit(base, method, text):
    body = json.dumps({'objects': [{'object_text': text}], 'passwords': [PASSWORD]}).encode()
    request = Request(base + '/v1/submit/', data=body, method=method,
                      headers={'Content-Type': 'application/json'})
    with urlopen(request, timeout=30) as response:
        report = json.load(response)
    assert report['summary']['successful'] == 1, (base, report)


differences = []


def compare(label, reference, candidate):
    if reference != candidate:
        differences.append(f'{label}\n  reference {reference!r}\n  candidate {candidate!r}')


bases = [args.reference, args.candidate]
objects = 0
for query in ['?sources=differential', '?sources=QUERY-FIRST', '?sources=DIFFERENTIAL&object_classes=route,route6',
              '?sources=NONE', '?object_classes=ROUTE&sources=DIFFERENTIAL']:
    (kind, header, rows), (kind2, header2, rows2) = [initial(base, query) for base in bases]
    compare('media type', kind, kind2)
    compare('header fields', sorted(header), sorted(header2))
    for name in ['data_type', 'sources_filter', 'object_classes_filter']:
        compare(name, header[name], header2[name])
    rows, rows2 = [{(row['source'], row['object_class'], row['pk']): row for row in part} for part in (rows, rows2)]
    compare(f'objects {query}', sorted(rows), sorted(rows2))
    for identity in sorted(rows.keys() & rows2.keys()):
        old, new = plain(rows[identity]), plain(rows2[identity])
        shape = r'\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(\.\d+)?\+00'
        for row in (old, new):
            assert re.fullmatch(shape, row.pop('updated')), row
        for name in sorted(old.keys() | new.keys()):
            compare(f'{identity} {name}', old.get(name), new.get(name))
        objects += 1

# IRRd protects the names of deleted contacts, so each run needs new ones.
NAME = f'EV{int.from_bytes(os.urandom(3), "big")}'
contact = ('person: Event Contact\naddress: Documentation Road\nphone: +1 202 555 0100\n'
           'e-mail: oracle@example.invalid\nnic-hdl: ' + NAME + '-AUTH\nmnt-by: PARENT-MNT\nsource: AUTH-TEST\n')
first = contact.replace(NAME, NAME + '0')
results = []
for base in bases:
    # IRRd 4.5.4 drops a subscription while its journal is still empty.
    submit(base, 'POST', first)
    submit(base, 'DELETE', first)
    _, header, _ = initial(base)
    stream = Stream(base)
    status = stream.read()
    assert status['message_type'] == 'stream_status' and 'AUTH-TEST' in status['streamed_sources']
    after = header['max_serial_global']
    stream.send({'message_type': 'subscribe', 'after_global_serial': after})
    submit(base, 'POST', contact)
    submit(base, 'POST', contact.replace('Event Contact', 'Event Changed'))
    submit(base, 'DELETE', contact.replace('Event Contact', 'Event Changed'))
    changes, notices = stream.journal(3)
    stream.send({'message_type': 'subscribe', 'after_global_serial': after})
    second = stream.read()
    bad = Stream(base)
    bad.read()
    bad.send({'message_type': 'other'})
    refusal, code = bad.read(), bad.read()
    data = [change['event_data'] for change in changes]
    serials = [part['serial_global'] for part in data]
    journal = [part['serial_nrtm'] for part in data]
    results.append({
        'status fields': sorted(status),
        'notices': notices,
        'change fields': [sorted(change) for change in changes],
        'global steps': [serial - serials[0] for serial in serials],
        'journal steps': [serial - journal[0] for serial in journal],
        'timestamps': [bool(re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?\+00:00', part['timestamp']))
                       for part in data],
        'changes': [{k: v for k, v in plain(part).items() if not k.startswith(('serial', 'timestamp'))}
                    for part in data],
        'second subscription': (second['message_type'], second['errors'][0]['msg']),
        'refusal': (refusal['message_type'], sorted(refusal), code),
    })
for name in results[0]:
    compare(name, results[0][name], results[1][name])
print('\n'.join(differences))
assert not differences, f'{len(differences)} differences'
print(f'{objects} objects in 5 initial downloads and 3 streamed changes match')
