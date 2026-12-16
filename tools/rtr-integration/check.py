#!/usr/bin/env python3
"""Check native RTR with independent BIRD clients in an isolated Linux container."""
from contextlib import contextmanager
import http.client
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import time


VERSIONS = (0, 1, 2)
REGISTRY = ['/registry', '--config', 'registry.toml']


def require_isolation():
    status = dict(line.split(':', 1) for line in Path('/proc/self/status').read_text().splitlines())
    if (os.geteuid() == 0 or int(status['CapEff'], 16) or int(status['CapBnd'], 16)
            or int(status['NoNewPrivs']) != 1 or {n for _, n in socket.if_nameindex()} != {'lo'}):
        raise SystemExit('Run the unprivileged, capability-free, network-none container in README.md')


def configure(work):
    (work/'registry.toml').write_text('''database = "lab.redb"
sources = ["EXAMPLE"]
listen = "127.0.0.1:19143"
http_listen = "127.0.0.1:19180"
worker_threads = 1
database_cache_mib = 8
max_connections = 8
io_timeout_seconds = 5
max_snapshot_bytes = 65536
[rpki]
export = "roas.json"
reload_seconds = 1
rtr_listen = "127.0.0.1:19323"
''')
    (work/'fixture.rpsl').write_text('route: 192.0.2.0/24\norigin: AS64496\nsource: EXAMPLE\n')
    subprocess.run(REGISTRY + ['import', 'snapshot', '--source', 'EXAMPLE', '--file', 'fixture.rpsl'],
                   cwd=work, check=True, timeout=15, stdout=subprocess.DEVNULL)

    # Only validation tables. No kernel, device, forwarding or route exchange protocols.
    config = 'log stderr all;\nrouter id 192.0.2.1;\naspa table providers;\n'
    for v in VERSIONS:
        aspa = 'aspa { table providers; };' if v == 2 else ''
        config += f'''roa4 table v4_{v};
roa6 table v6_{v};
protocol rpki cache{v} {{
    remote 127.0.0.1 port 19323;
    min version {v};
    max version {v};
    # Keep the test's 12-second expiry observable even when the cache
    # correctly coalesces notifications for one minute.
    refresh keep 5;
    roa4 {{ table v4_{v}; }};
    roa6 {{ table v6_{v}; }};
    {aspa}
}}
'''
    (work/'bird.conf').write_text(config)


def publish(work, expires=None):
    data = {
        'metadata': {'generated': int(time.time())},
        'roas': [
            {'prefix': '192.0.2.0/24', 'maxLength': 25, 'asn': 64496, 'ta': 'test'},
            {'prefix': '2001:db8::/32', 'maxLength': 48, 'asn': 64497, 'ta': 'test'},
        ],
        'aspas': [
            {'customer_asid': 64496, 'providers': [64497, 64498]},
            {'customer_asid': 64497, 'providers': [0]},
        ],
    }
    if expires is not None:
        data['roas'][0].update(prefix='198.51.100.0/24', maxLength=24, asn=64499, expires=expires)
        data['roas'][1].update(asn=64498, maxLength=56)
        data['aspas'] = [{'customer_asid': 64496, 'providers': [64498, 64499]}]
    tmp = work/'next.json'
    tmp.write_text(json.dumps(data))
    tmp.replace(work/'roas.json')


@contextmanager
def child(work, name, command):
    with (work/name).open('w') as log:
        process = subprocess.Popen(command, cwd=work, stdout=log, stderr=subprocess.STDOUT)
        try:
            yield process
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
                    raise


def wait_for(label, children, check, timeout=15):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if any(child.poll() is not None for child in children):
            raise RuntimeError(f'Process terminated while waiting for {label}')
        value = check()
        if value:
            return value
        time.sleep(.1)
    raise TimeoutError(label)


def ready():
    conn = http.client.HTTPConnection('127.0.0.1', 19180, timeout=2)
    try:
        conn.request('GET', '/v1/rpki/status')
        reply = conn.getresponse()
        return reply.status == 200 and json.loads(reply.read()).get('vrps') == 2
    except ConnectionRefusedError:
        return False
    finally:
        conn.close()


def bird(work, name):
    return child(work, name+'.log', ['bird', '-f', '-c', work/'bird.conf',
                 '-s', work/(name+'.ctl'), '-P', work/(name+'.pid')])


def command(ctl, query):
    return subprocess.check_output(['birdc', '-s', ctl, query], text=True, timeout=3)


def sessions(ctl, serial):
    if not ctl.exists():
        return None
    output = command(ctl, 'show protocols all')
    ids = {}
    for block in re.split(r'(?m)^cache(?=\d+\s+RPKI\s)', output)[1:]:
        if not re.search(r'(?m)^  Status:\s+Established$', block):
            continue
        fields = dict(re.findall(r'(?m)^  (Protocol version|Session ID|Serial number):\s+(\d+)$', block))
        version = int(block.split()[0])
        if fields.get('Protocol version') == str(version) and fields.get('Serial number') == str(serial):
            ids[version] = int(fields['Session ID'])
    return ids if set(ids) == set(VERSIONS) else None


def verify(ctl, phase):
    # Ask BIRD to evaluate its own imported tables. Avoid relying on numeric enum values.
    tests = [
        (4, '192.0.2.0/25', 64496, 'VALID' if phase == 0 else 'UNKNOWN'),
        (4, '192.0.2.0/26', 64496, 'INVALID' if phase == 0 else 'UNKNOWN'),
        (4, '198.51.100.0/24', 64499, 'VALID' if phase == 1 else 'UNKNOWN'),
        (4, '203.0.113.0/24', 64499, 'UNKNOWN'),
        (6, '2001:db8:1::/48', 64497, 'VALID' if phase == 0 else 'INVALID'),
        (6, '2001:db8:1::/56', 64498, 'INVALID' if phase == 0 else 'VALID'),
        (6, '2001:db8:1::/64', 64498, 'INVALID'),
    ]
    for v in VERSIONS:
        for family, prefix, origin, status in tests:
            query = f'eval roa_check(v{family}_{v}, {prefix}, {origin}) = ROA_{status}'
            if command(ctl, query).splitlines()[-1] != 'TRUE':
                raise AssertionError(f'BIRD disagreed in phase {phase} with {query}')
    output = command(ctl, 'show route table providers all')
    rows = re.findall(r'(?m)^(\d+)\s+\[cache2 .*?\n\s*Type: RPKI .*\n\s*aspa_providers: ([\d ]+)$', output)
    actual = sorted((int(customer), list(map(int, providers.split()))) for customer, providers in rows)
    expected = [(64496, [64497, 64498]), (64497, [0])] if phase == 0 else [(64496, [64498, 64499])]
    if actual != expected:
        raise AssertionError(f'Unexpected ASPA table at phase {phase}: {output}')


def exercise(work):
    configure(work)
    publish(work)
    with child(work, 'registry.log', REGISTRY + ['server']) as daemon:
        wait_for('initial registry publication', [daemon], ready)
        with bird(work, 'first') as client:
            children = [daemon, client]
            ctl = work/'first.ctl'
            initial = wait_for('all three initial RTR transfers', children, lambda: sessions(ctl, 0))
            verify(ctl, 0)
            print('RTR 0, 1 and 2 established. BIRD verified both families and version 2 ASPAs.')

            expires = int(time.time()) + 12
            publish(work, expires)
            update = wait_for('all clients at serial 1', children, lambda: sessions(ctl, 1))
            if update != initial:
                raise AssertionError('RTR session IDs changed during a valid update')
            verify(ctl, 1)
            print('Serial 1 changed both address families and replaced and withdrew ASPA records.')

            (work/'roas.json').write_text('{malformed')
            wait_for('server rejection of malformed input', children,
                     lambda: 'RPKI reload deferred' in (work/'registry.log').read_text())
            if time.time() >= expires or sessions(ctl, 1) != initial:
                raise AssertionError('Failed to observe last-good serial before individual expiry')
            verify(ctl, 1)
            expiry = wait_for('all clients at serial 2', children, lambda: sessions(ctl, 2), timeout=24)
            if expiry != initial or time.time() < expires:
                raise AssertionError('Unexpected session change or early withdrawal')
            verify(ctl, 2)
            print('Malformed publication retained serial 1. Serial 2 withdrew only the expired IPv4 ROA.')

        with bird(work, 'fresh') as fresh:
            ctl = work/'fresh.ctl'
            reset = wait_for('fresh-client full reset', [daemon, fresh], lambda: sessions(ctl, 2))
            if reset != initial:
                raise AssertionError('RTR session IDs changed for fresh clients')
            verify(ctl, 2)
            print('Fresh BIRD clients received the surviving IPv6 ROA and updated provider set.')


if __name__ == '__main__':
    require_isolation()
    print(subprocess.check_output(['bird', '--version'], stderr=subprocess.STDOUT, text=True).strip())
    with tempfile.TemporaryDirectory(prefix='rirrd-rtr-') as tmp:
        work = Path(tmp)
        try:
            exercise(work)
        except Exception:
            for log in work.glob('*.log'):
                print(log.name, log.read_text()[-2000:])
            raise
