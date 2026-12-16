#!/usr/bin/env python3
"""Check native HTTP lists against bgpq4 1.12 over the same private IRR fixture."""

import argparse
import collections
import hashlib
import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import urllib.parse

FORMATS = {
    'arista': ['-e'], 'eos': ['-e'], 'juniper': ['-J', '-E'], 'bird': ['-b'],
    'routeros6': ['-K'], 'routeros7': ['-K7'], 'ios-xr': ['-X'], 'ext-acl': ['-E'],
    'cisco': [], 'json': ['-j'], 'junos-prefix-list': ['-J'],
    'junos-route-filter-list': ['-J', '-z'], 'nokia': ['-N'], 'nokia-mdcli': ['-n'],
    'srlinux': ['-n2'], 'huawei': ['-U'], 'huawei-xpl': ['-u'], 'openbgpd': ['-B'],
    'openbgpd-prefix-set': ['-B', '-E'],
}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def get(port, path):
    connection = http.client.HTTPConnection('127.0.0.1', port, timeout=10)
    try:
        connection.request('GET', path, headers={'x-rirrd-client': '192.0.2.8'})
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()


def port():
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        return listener.getsockname()[1]


def compare(oracle, server, web, vendor, mode, target, aggregate):
    flags = FORMATS[vendor]
    if mode.startswith('as-path-'):
        # -E and -z select prefix-rendering modes. An AS path only
        # uses the corresponding vendor (IOS, Junos or OpenBGPD).
        flags = [arg for arg in flags if arg not in ('-E', '-z')]
    args = [str(oracle), '-h', f'127.0.0.1:{server}', '-S', 'TEST', '-l', 'NN', *flags]
    opts = {'sources': 'TEST'}
    if mode.startswith('v'):
        length = '24' if mode == 'v4' else '48'
        args += ['-'+mode[1], '-m', length]
        if vendor != 'junos-prefix-list':
            args += ['-R', length]
            if aggregate:
                args.append('-A')
            else:
                opts['aggregate'] = 'false'
    else:
        args += ['-f' if mode == 'as-path-in' else '-G', '13335']
        opts['asn'] = '13335'
    proc = subprocess.run([*args, target], capture_output=True, timeout=12)
    url = f'/{vendor}/{mode}/{target}?{urllib.parse.urlencode(opts)}'
    status, body = get(web, url)
    expected = proc.stdout
    if vendor == 'eos' and not proc.returncode:
        expected = b''.join(expected.splitlines(keepends=True)[2:])
    if proc.returncode:
        accepted = status == 400 and (b'Sorry' in proc.stderr or b'Unknown vendor' in proc.stderr)
    else:
        accepted = status == 200 and body == expected
    if not accepted:
        print(url, proc.returncode, proc.stderr[:150], status, body[:160], expected[:160], flush=True)
    return {'vendor': vendor, 'mode': mode, 'target': target, 'aggregate': aggregate,
            'oracle_exit': proc.returncode, 'http': status, 'matched': accepted,
            'expected_sha256': hashlib.sha256(expected).hexdigest(),
            'body_sha256': hashlib.sha256(body).hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('candidate', 'bgpq4', 'work', 'report'):
        parser.add_argument('--'+name, type=Path, required=True)
    args = parser.parse_args()
    if os.geteuid() == 0 or {name for _, name in socket.if_nameindex()} != {'lo'}:
        parser.error('requires an unprivileged user and loopback-only private network')
    with tempfile.TemporaryDirectory(dir=args.work) as raw_directory:
        directory = Path(raw_directory)
        server, web = port(), port()
        config = directory/'fixture.toml'
        config.write_text(f'''database = "{directory/'test.redb'}"
sources = ["TEST"]
listen = "127.0.0.1:{server}"
http_listen = "127.0.0.1:{web}"
http_public_queries = true
max_snapshot_bytes = 16777216
max_connections = 16
worker_threads = 2
max_blocking_threads = 4
database_cache_mib = 32
io_timeout_seconds = 10
[http_public_policy]
rate_per_second = 1000
burst = 500
''')
        records = ['as-set: AS-PARENT\nmembers: AS13335, AS-CHILD',
                   'as-set: AS-CHILD\nmembers: AS15169, AS32934, AS13335']
        for asn, prefixes in [
            (13335, ['10.0.0.0/24', '10.0.1.0/24', '2001:db8::/48', '2001:db8:1::/48']),
            (15169, ['10.0.2.0/23', '2001:db8:2::/47']),
            (32934, ['192.0.2.0/24', '192.0.3.0/25', '2001:db8:a::/48', '2001:db8:f::/64']),
        ]:
            for prefix in prefixes:
                kind = 'route6' if ':' in prefix else 'route'
                records.append(f'{kind}: {prefix}\norigin: AS{asn}')
        fixture = directory/'input.rpsl'
        fixture.write_text(''.join(f'{row}\nsource: TEST\n\n' for row in records))
        cmd = [str(args.candidate), '--config', str(config)]
        subprocess.run([*cmd, 'import', 'snapshot', '--source', 'TEST', '--file', str(fixture)],
                       check=True, capture_output=True, timeout=20)
        results = []
        with (directory/'server.log').open('wb') as log:
            child = subprocess.Popen([*cmd, 'server', '--prefix-lists'], stdout=log, stderr=log)
            try:
                for _ in range(250):
                    if child.poll() is not None:
                        raise RuntimeError((directory/'server.log').read_text()[-500:])
                    try:
                        code, raw = get(web, '/api/prefix-lists')
                        if code != 200 or set(json.loads(raw)['vendors']) != set(FORMATS):
                            raise RuntimeError((code, raw))
                        break
                    except ConnectionRefusedError:
                        time.sleep(.04)
                else:
                    raise TimeoutError('server startup')
                for mode in ('v4', 'v6', 'as-path-in', 'as-path-out'):
                    for vendor in FORMATS:
                        for target, aggregate in [('AS-PARENT', True), ('AS13335', False)]:
                            results.append(compare(args.bgpq4, server, web, vendor, mode, target, aggregate))
            finally:
                child.terminate()
                child.wait(timeout=15)
        failures = [r for r in results if not r['matched']]
        report = {'binary_sha256': digest(args.candidate), 'bgpq4_sha256': digest(args.bgpq4),
                  'fixture_sha256': digest(fixture), 'checks': len(results),
                  'http_statuses': collections.Counter(r['http'] for r in results),
                  'failures': len(failures), 'results': results}
        args.report.write_text(json.dumps(report, indent=2)+'\n')
        print('Checks', len(results), 'failures', len(failures), 'HTTP statuses', report['http_statuses'])
        if failures:
            raise SystemExit(1)


if __name__ == '__main__':
    main()
