#!/usr/bin/env python3
"""Run the 4.5.6 comparison with a fresh internal Docker network and disposable candidate."""
import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import http.client
import ipaddress
import json
import os
from pathlib import Path
import pwd
import secrets
import shutil
import socket
import subprocess
import tempfile
import time

from compare_graphql_parity import Endpoint, checked_time, compare
from oracle_release import RELEASES

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def call(*command, **kwargs):
    result = subprocess.run(command, check=True, stdout=subprocess.PIPE, timeout=150, **kwargs)
    return result.stdout.decode().strip()


def fixtures(work):
    return {
        "DIFFERENTIAL": ROOT / "docs/compatibility/differential-whois.rpsl",
        "QUERY-LOOKUP": HERE / "graphql-parity.rpsl",
        "QUERY-FIRST": HERE / "graphql-first.rpsl",
        "QUERY-SECOND": HERE / "graphql-second.rpsl",
        "AUTH-TEST": work / "auth.rpsl",
    }


def wait_ready(server):
    for _ in range(90):
        try:
            result = server.execute('{rpslObjects(sources:"DIFFERENTIAL",rpslPk:"AS64496"){source}}')
            if result['rpslObjects'] == [{'source': 'DIFFERENTIAL'}]:
                return
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(1)
    raise TimeoutError('fixture did not start')


@contextmanager
def oracle(work, image):
    # Require a prebuilt wheel-pinned image. Do not pull or publish any service.
    [meta] = json.loads(call('docker', 'image', 'inspect', image))
    labels = meta['Config']['Labels']
    if (labels.get('org.opencontainers.image.version') != '4.5.6'
            or labels.get('org.opencontainers.image.revision') != RELEASES['4.5.6'][0]):
        raise ValueError('unexpected reference image version or revision')
    project = 'graphql-test-' + secrets.token_hex(8)
    overlay = work / 'compose.yaml'
    config = work / 'irrd.yaml'
    overlay.write_text(f'''services:
  postgres:
    cpus: 0.15
    mem_limit: 320m
  redis:
    cpus: 0.05
    mem_limit: 96m
  reference:
    image: {meta["Id"]}
    ports: !reset []
    cpus: 0.4
    mem_limit: 928m
    volumes:
      - type: bind
        source: {json.dumps(str(config))}
        target: /etc/irrd.yaml
        read_only: true
networks:
  default:
    internal: true
''')
    dc = ['docker', 'compose', '-p', project, '-f', HERE / 'compose.yaml', '-f', overlay]
    up = [*dc, 'up', '--no-build', '--pull', 'never', '-d']
    try:
        call(*up, 'postgres', 'redis')
        [network] = json.loads(call('docker', 'network', 'inspect', project + '_default'))
        gateway = ipaddress.ip_address(network['IPAM']['Config'][0]['Gateway'])
        if not network['Internal'] or gateway.version != 4 or not gateway.is_private:
            raise RuntimeError('requires a local private Docker bridge')
        data = (HERE / 'irrd.yaml').read_text()
        data = data.replace('  sources_default:', f'''  access_lists:
    fixture_only: ["{gateway}"]
  scopefilter:
    prefixes: ["203.0.113.128/25"]
    asns: [64510]
  route_object_preference:
    update_timer: 5
  sources_default:''')
        data = data.replace('    AUTH-TEST:\n', '    AUTH-TEST:\n      nrtm_access_list: fixture_only\n      keep_journal: true\n')
        for name, priority in [('QUERY-FIRST', 100), ('QUERY-SECOND', 10)]:
            data = data.replace(f'    {name}:\n', f'    {name}:\n      route_object_preference: {priority}\n')
        config.write_text(data)
        config.chmod(0o644)
        started = datetime.now(timezone.utc)
        call(*up, 'reference')
        container = call(*dc, 'ps', '-q', 'reference')
        [details] = json.loads(call('docker', 'inspect', container))
        address = details['NetworkSettings']['Networks'][project + '_default']['IPAddress']
        if details['HostConfig']['PortBindings']:
            raise RuntimeError('unexpected reference port publication')
        server = Endpoint('http://' + address + ':8000', reference=True)
        wait_ready(server)
        server.import_windows['DIFFERENTIAL'] = (started, datetime.now(timezone.utc))
        if server.version != 'IRRd 4.5.6':
            raise ValueError('unexpected reference response')
        run = [*dc, 'exec', '-T', 'reference']
        auth = call(*run, 'python', '-', input=(HERE / 'make_auth_fixture.py').read_bytes())
        (work / 'auth.rpsl').write_text(auth + '\n')
        for source, path in fixtures(work).items():
            if source != 'DIFFERENTIAL':
                call('docker', 'cp', path, container + ':/tmp/fixture.rpsl')
                started = datetime.now(timezone.utc)
                call(*run, 'irrd_load_database', '--config', '/etc/irrd.yaml',
                     '--source', source, '/tmp/fixture.rpsl')
                server.import_windows[source] = (started, datetime.now(timezone.utc))
        yield server
    finally:
        call(*dc, 'down', '--volumes')


@contextmanager
def candidate(work, binary):
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        port = listener.getsockname()[1]
    server = Endpoint(f'http://127.0.0.1:{port}')
    scratch = work / 'candidate'
    scratch.mkdir(mode=0o700)
    options = {'cwd': scratch}
    if os.geteuid() == 0:
        user = pwd.getpwnam('nobody')
        work.chmod(0o711)
        os.chown(scratch, user.pw_uid, user.pw_gid)
        options.update(user=user.pw_uid, group=user.pw_gid, extra_groups=[])
    shutil.copyfile(binary, scratch / 'rust-irrd')
    (scratch / 'rust-irrd').chmod(0o755)
    config = scratch / 'fixture.toml'
    config.write_text(f'''database = "fixture.redb"
sources = {json.dumps(list(fixtures(work)))}
authoritative_sources = ["AUTH-TEST"]
graphql_journal_sources = ["AUTH-TEST"]
http_authoritative_updates = true
query_scope = {{ prefixes = ["203.0.113.128/25"], asns = ["64510"] }}
route_object_preference = {{ QUERY-FIRST = 100, QUERY-SECOND = 10 }}
listen = "127.0.0.1:0"
http_listen = "127.0.0.1:{port}"
database_cache_mib = 32
max_connections = 8
worker_threads = 2
max_blocking_threads = 4
max_snapshot_bytes = 16777216
io_timeout_seconds = 15
''')
    config.chmod(0o644)
    cmd = ['./rust-irrd', '--config', 'fixture.toml']
    for source, path in fixtures(work).items():
        shutil.copyfile(path, scratch / 'input.rpsl')
        (scratch / 'input.rpsl').chmod(0o644)
        flags = ['--authoritative-restore'] if source == 'AUTH-TEST' else []
        started = datetime.now(timezone.utc)
        call(*cmd, 'import', 'snapshot', '--source', source, '--file', 'input.rpsl', *flags, **options)
        server.import_windows[source] = (started, datetime.now(timezone.utc))
    proc = subprocess.Popen([*cmd, 'server'], stdout=subprocess.DEVNULL, **options)
    try:
        wait_ready(server)
        if proc.poll() is not None:
            raise RuntimeError('candidate exited before testing')
        yield server
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def seed_history(endpoint):
    # Only called with the two disposable services created by this process.
    query = '{rpslObjects(sources:"AUTH-TEST",rpslPk:"CT1-AUTH"){rpslPk journal{serialNrtm}}}'
    if endpoint.execute(query)['rpslObjects'] != [{'rpslPk': 'CT1-AUTH', 'journal': []}]:
        raise ValueError('missing fresh synthetic fixture')

    def current():
        result = endpoint.execute('{rpslObjects(sources:"AUTH-TEST",rpslPk:["CT1-AUTH","OWNER-MNT"]){rpslPk updated}}')
        values = {row['rpslPk']: row['updated'] for row in result['rpslObjects']}
        return values['CT1-AUTH'], values['OWNER-MNT']

    previous, maintainer = current()
    checked_time(maintainer, *endpoint.import_windows['AUTH-TEST'])
    checked_time(previous, *endpoint.import_windows['AUTH-TEST'])
    modifications = 0
    for address in ['First Road', 'Second Road']:
        text = (f'person: Oracle Contact\naddress: {address}\nphone: +1 202 555 0100\n'
                'e-mail: oracle@example.invalid\nnic-hdl: CT1-AUTH\nmnt-by: PARENT-MNT\nsource: AUTH-TEST\n')
        payload = {'objects': [{'object_text': text}], 'passwords': ['oracle parent proof']}
        conn = http.client.HTTPConnection(endpoint.address, endpoint.port, timeout=20)
        start = datetime.now(timezone.utc)
        try:
            conn.request('POST', '/v1/submit/', json.dumps(payload), {
                'Content-Type': 'application/json', 'Host': f'127.0.0.1:{endpoint.port}'})
            reply = conn.getresponse()
            if reply.status != 200 or json.loads(reply.read(131072))['summary']['successful_modify'] != 1:
                raise AssertionError('could not create synthetic history')
        finally:
            conn.close()
        end = datetime.now(timezone.utc)
        changed, unchanged = current()
        if checked_time(changed, start, end) <= checked_time(previous) or unchanged != maintainer:
            raise AssertionError("the contact must advance without changing its maintainer")
        if current() != (changed, unchanged):
            raise AssertionError("authorized write timestamp not stable")
        previous = changed
        modifications += 1
    return modifications


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reference-image', required=True)
    parser.add_argument('--binary', type=Path, required=True)
    parser.add_argument('--report', type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='rirrd-graphql-') as directory:
        work = Path(directory)
        with oracle(work, args.reference_image) as reference, candidate(work, args.binary) as native:
            modifications = {"reference": seed_history(reference), "candidate": seed_history(native)}
            compare(reference, native, args.report, modifications=modifications)


if __name__ == '__main__':
    main()
