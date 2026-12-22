#!/usr/bin/env python3
"""Compare `/v1/status/` and the WHOIS, status and event stream access lists.

Both daemons hold the same data: DIFFERENTIAL, QUERY-FIRST, QUERY-SECOND, and
AUTH-TEST from make_auth_fixture.py as an authoritative source with
`keep_journal: true` in IRRd. RIRRd lists only those four sources and needs
`authoritative_sources`, `http_authoritative_updates` and `status_access_list`.

`--profile listed`: all three access lists of both daemons admit 127.0.0.1/32 only.
`--profile closed`: no access list is configured.

The daemons judge the address a client connects from, so this script binds
127.0.0.1 and 127.0.0.2. Run it where both daemons see those addresses, for
example in the network namespace of the reference container. With `--profile
listed` it submits one object to AUTH-TEST, so use fresh databases.
"""
import argparse
import base64
import difflib
import http.client
import json
import os
import re
import socket
import sys
from pathlib import Path
from urllib.parse import urlsplit

import oracle_release as pin

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from differential_whois import endpoint

LISTED, UNLISTED = '127.0.0.1', '127.0.0.2'
# The only differences removed from the page before it is compared byte for byte.
NORMALISED = [
    (r'^(IRRD|RIRRd) version \S+$', 'VERSION', 'product name and version'),
    (r'^Listening on \S+ port \d+$', 'LISTEN', 'WHOIS address and port'),
    (r'^(    Last change to RPSL data): .*$', r'\1: TIME', 'RIRRd prints None'),
    (r'^(    Last internal status update): .*$', r'\1: TIME', 'RIRRd prints None'),
    (r'^(    Oldest serial seen): .*$', r'\1: SERIAL', 'RIRRd does not record it and prints None'),
]


def whois(address, source):
    with socket.create_connection(address, timeout=10, source_address=(source, 0)) as connection:
        try:
            connection.sendall(b'!maut-num,AS64496\n')
        except OSError:
            pass
        raw = bytearray()
        try:
            while chunk := connection.recv(8192):
                raw.extend(chunk)
        except ConnectionResetError:
            pass
    return bytes(raw)


def http_request(base, path, source, method='GET', body=None):
    url = urlsplit(base)
    connection = http.client.HTTPConnection(url.hostname, url.port, timeout=30,
                                            source_address=(source, 0))
    try:
        connection.request(method, path, body, {'Content-Type': 'application/json'} if body else {})
        response = connection.getresponse()
        return response.status, response.read().decode()
    finally:
        connection.close()


def websocket(base, source):
    """'open', 'closed <code>' after the upgrade, or 'HTTP <status>' without one."""
    url = urlsplit(base)
    with socket.create_connection((url.hostname, url.port), timeout=10,
                                  source_address=(source, 0)) as connection:
        key = base64.b64encode(os.urandom(16)).decode()
        connection.sendall((f'GET /v1/event-stream/ HTTP/1.1\r\nHost: {url.netloc}\r\n'
                            'Upgrade: websocket\r\nConnection: Upgrade\r\n'
                            f'Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n').encode())
        stream = connection.makefile('rb')
        status = stream.readline().split()[1].decode()
        if status != '101':
            return 'HTTP ' + status
        while stream.readline() not in (b'\r\n', b''):
            pass
        head = stream.read(2)
        if head and head[0] & 0x0f == 8:
            return 'closed ' + str(int.from_bytes(stream.read(head[1] & 0x7f)[:2], 'big'))
        return 'open'


def page(text):
    for pattern, replacement, _ in NORMALISED:
        text = re.sub(pattern, replacement, text, flags=re.MULTILINE)
    return text


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--profile', choices=['listed', 'closed'], required=True)
    parser.add_argument('--reference-tcp', type=endpoint, default=('127.0.0.1', 8043))
    parser.add_argument('--candidate-tcp', type=endpoint, default=('127.0.0.1', 9043))
    parser.add_argument('--reference-http', default='http://127.0.0.1:8000')
    parser.add_argument('--candidate-http', default='http://127.0.0.1:9080')
    args = parser.parse_args()
    bases = [args.reference_http, args.candidate_http]
    failures, checks = [], 0

    def equal(label, reference, candidate, expected=None):
        nonlocal checks
        checks += 1
        if reference != candidate or (expected is not None and reference != expected):
            failures.append(f'{label}: reference={reference!r} candidate={candidate!r}'
                            + ('' if expected is None else f' expected={expected!r}'))

    listed = args.profile == 'listed'
    for client in [LISTED, UNLISTED]:
        admitted = listed and client == LISTED
        label = f'{args.profile} {client}'
        replies = [whois(address, client) for address in [args.reference_tcp, args.candidate_tcp]]
        if admitted or not listed:
            # An admitted client is answered; object text is compared elsewhere.
            equal(label + ' whois', *[reply[:1] for reply in replies], b'A')
        else:
            equal(label + ' whois', *replies, b'%% Access denied')
        for path in ['/v1/status/', '/v1/event-stream/initial/']:
            results = [http_request(base, path, client) for base in bases]
            if admitted:
                equal(f'{label} {path}', *[status for status, _ in results], 200)
            else:
                equal(f'{label} {path}', *results, (403, 'Access denied'))
        # The WHOIS access list does not govern WHOIS over HTTP.
        equal(label + ' /v1/whois/', *[
            http_request(base, '/v1/whois/?q=!maut-num,AS64496', client)[0] for base in bases], 200)
        sockets = [websocket(base, client) for base in bases]
        # Deliberate difference: RIRRd refuses before the upgrade.
        wanted = ['open', 'open'] if admitted else ['closed 1008', 'HTTP 403']
        equal(label + ' websocket (known difference when refused)', sockets, wanted)

    # Documented difference: IRRd puts metrics behind status_access_list.
    metrics = [http_request(args.reference_http, '/metrics/', UNLISTED)[0],
               http_request(args.candidate_http, '/metrics', UNLISTED)[0]]
    equal('unlisted metrics (known difference)', metrics, [403, 200])

    if listed:
        person = ('person: Status Contact\naddress: Example Road\nphone: +1 202 555 0100\n'
                  'e-mail: status@example.invalid\nnic-hdl: STATUS1-AUTH\nmnt-by: OWNER-MNT\n'
                  'source: AUTH-TEST\n')
        payload = json.dumps({'objects': [{'object_text': person}], 'passwords': ['oracle owner proof']})
        submitted = [json.loads(http_request(base, '/v1/submit/', LISTED, 'POST', payload)[1])
                     ['summary']['successful_create'] for base in bases]
        equal('AUTH-TEST submission', *submitted, 1)
        pages = [page(http_request(base, '/v1/status/', LISTED)[1]) for base in bases]
        checks += 1
        if pages[0] != pages[1]:
            failures.append('status page:\n' + '\n'.join(difflib.unified_diff(
                pages[0].split('\n'), pages[1].split('\n'), 'reference', 'candidate', lineterm='')))

    print(json.dumps({'oracle': pin.LABEL, 'profile': args.profile, 'checks': checks,
                      'failed': len(failures),
                      'normalised': [f'{pattern} ({why})' for pattern, _, why in NORMALISED]}, indent=2))
    for failure in failures:
        print(failure)
    return 1 if failures else 0


if __name__ == '__main__':
    raise SystemExit(main())
