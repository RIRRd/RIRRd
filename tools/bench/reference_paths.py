#!/usr/bin/env python3
"""Bounded synthetic comparison: run inside an unprivileged private network namespace.

Only generated fixture data, loopback listeners and explicitly supplied binaries
are used. Both implementations retain their native semantics, caches and limits.
"""
import argparse
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import socket
import statistics
import subprocess
import threading
import tempfile
import time


def sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def free_port():
    with socket.socket() as stream:
        stream.bind(('127.0.0.1', 0))
        return stream.getsockname()[1]


def process_cpu(pid):
    fields = Path('/proc', str(pid), 'stat').read_text().rsplit(')', 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf('SC_CLK_TCK')


def frame(stream):
    line = stream.readline(100)
    if line == b'D\n':
        return None
    if not line.startswith(b'A') or not line.endswith(b'\n'):
        raise AssertionError(('unexpected frame', line))
    length = int(line[1:])
    if not 0 < length <= 8 * 1024 * 1024:
        raise AssertionError('response length')
    result = stream.read(length)
    if len(result) != length or stream.readline(100) != b'C\n':
        raise AssertionError('incorrect frame byte count/terminator')
    return result


def stop(child):
    child.terminate()
    try:
        child.wait(timeout=15)
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait(timeout=5)
    if child.returncode not in (0, -15):
        raise RuntimeError(('server failed', child.returncode))


def wait_ready(child, port):
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        if child.poll() is not None:
            raise RuntimeError(('server exited', child.returncode))
        try:
            with socket.create_connection(('127.0.0.1', port), timeout=2) as wire:
                wire.sendall(b'!gAS64496\n')
                payload = frame(wire.makefile('rb'))
            if payload and len(payload.split()) == 512:
                return
        except (OSError, AssertionError):
            pass
        time.sleep(.1)
    raise RuntimeError('bounded readiness deadline')


EXACT_CASES = ('graphql_exact', 'graphql_multi', 'graphql_large',
               'graphql_large_multi', 'graphql_variable', 'graphql_fragment')


def exact_query(kind):
    keys = ['AS64496']
    if kind == 'graphql_large':
        keys = ['AS64504']
    elif kind == 'graphql_multi':
        keys = [f'AS{idx}' for idx in range(64496, 64504)]
    elif kind == 'graphql_large_multi':
        keys = [f'AS{idx}' for idx in range(64504, 64512)]
    rows = [{'rpslPk': key, 'source': 'TEST', 'objectClass': 'aut-num'} for key in keys]
    fields = 'rpslPk source objectClass'
    if kind == 'graphql_fragment':
        fields += ' ... on RPSLAutNum { asName }'
        rows[0]['asName'] = 'SYNTHETIC-0'
    variables = kind == 'graphql_variable'
    query = 'query Q($keys:[String!])' if variables else ''
    query += '{rpslObjects(rpslPk:' + ('$keys' if variables else json.dumps(keys))
    query += ',sources:["TEST"],objectClass:["aut-num"]){' + fields + '}}'
    body = {'query': query}
    if variables:
        body['variables'] = {'keys': keys}
    return body, {'rpslObjects': rows}


def canonical(kind, raw):
    if raw is None:
        raise AssertionError('empty response')
    if kind.startswith('tcp_'):
        if kind == 'tcp_exact':
            # RPSL alignment is not semantically significant; every field is retained.
            pairs = [line.split(':', 1) for line in raw.decode().splitlines() if line.strip()]
            return [[name, value.strip()] for name, value in pairs]
        values = raw.decode().split()
        if len(values) != len(set(values)):
            raise AssertionError('duplicate prefix')
        return sorted(values)
    body = json.loads(raw)
    if body.get('errors') or set(body) != {'data'}:
        raise AssertionError(('GraphQL response', body))
    data = body['data']
    if kind in EXACT_CASES:
        if kind in ('graphql_multi', 'graphql_large_multi'):
            # Servers can return the same rows in different order. Native
            # comparisons separately require identical wire digests.
            data['rpslObjects'].sort(key=lambda row: row['rpslPk'])
        return data
    if len(data.get('asnPrefixes', [])) != 1:
        raise AssertionError(data)
    item = dict(data['asnPrefixes'][0])
    prefixes = item['prefixes']
    if len(prefixes) != len(set(prefixes)):
        raise AssertionError('duplicate prefix')
    item['prefixes'] = sorted(prefixes)
    return {'asnPrefixes': [item]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reference', type=Path, required=True)
    parser.add_argument('--native-reference', action='store_true',
                        help='compare a second RIRRd build using its own fresh redb store')
    workloads = parser.add_mutually_exclusive_group()
    workloads.add_argument('--graphql-only', action='store_true',
                           help='measure just the GraphQL exact and origin workloads')
    workloads.add_argument('--graphql-exact', action='store_true',
                           help='compare single, multi-key, large record, variable and fragment lookups')
    parser.add_argument('--candidate', type=Path, required=True)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--report', type=Path, required=True)
    parser.add_argument('--queries', type=int, default=300)
    parser.add_argument('--rounds', type=int, default=3)
    args = parser.parse_args()
    if os.geteuid() == 0:
        parser.error('run as an unprivileged user in a private network namespace')
    if {name for _, name in socket.if_nameindex()} != {'lo'}:
        parser.error('a private network namespace with loopback only is required')
    if not 1 <= args.queries <= 800 or not 1 <= args.rounds <= 5:
        parser.error('bounded query/round counts required')
    work = args.work.resolve()
    data = Path(tempfile.mkdtemp(prefix='data-', dir=work))
    prefixes = [f'10.{i//256}.{i%256}.0/24' for i in range(4096)]
    fixture = ''.join(f'aut-num: AS{64496+i}\nas-name: SYNTHETIC-{i}\nsource: TEST\n\n' for i in range(8))
    fixture += 'as-set: AS-SYNTHETIC\nmembers: '+', '.join(f'AS{64496+i}' for i in range(8))+'\nsource: TEST\n\n'
    fixture += ''.join(f'route: {prefix}\norigin: AS{64496+i%8}\nsource: TEST\n\n' for i, prefix in enumerate(prefixes))
    if args.graphql_exact:
        for idx in range(64504, 64512):
            fixture += (f'aut-num: AS{idx}\nas-name: LARGE-{idx}\n' +
                        ('remarks: ' + ('representative data ' * 5) + '\n') * 512 +
                        'source: TEST\n\n')
    fixture = fixture.encode()
    (data/'fixture.rpsl').write_bytes(fixture)
    class Fixture(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path != '/fixture.rpsl':
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header('Content-Length', str(len(fixture)))
            self.end_headers()
            self.wfile.write(fixture)
        def log_message(self, *args):
            pass
    native = {'candidate': data/'registry.redb'}
    if args.native_reference:
        native['reference'] = data/'baseline.redb'
    else:
        upstream = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Fixture)
        thread = threading.Thread(target=upstream.serve_forever, daemon=True)
        thread.start()
    ports = {name: (free_port(), free_port()) for name in ('reference', 'candidate')}
    configs = {}
    for name, binary in [('reference', args.reference), ('candidate', args.candidate)]:
        whois_port, http_port = ports[name]
        config = data/(name+'.toml')
        if name not in native:
            text = f'''[server]
whois_listen = ["127.0.0.1:{whois_port}"]
http_listen = "127.0.0.1:{http_port}"
whois_rate_limit_qps = 0
[storage]
path = "{data/'rocksdb'}"
block_cache_mb = 32
write_buffer_mb = 32
[performance]
query_cache_mb = 32
import_threads = 2
max_concurrent_queries = 32
[mirroring]
enabled = true
snapshot_refresh_interval_hours = 0
[graphql]
playground = false
[history]
enabled = false
[[sources]]
name = "TEST"
snapshot_url = ["http://127.0.0.1:{upstream.server_port}/fixture.rpsl"]
snapshot_refresh_interval_hours = 0
'''
        else:
            text = f'''database = "{native[name]}"
sources = ["TEST"]
listen = "127.0.0.1:{whois_port}"
http_listen = "127.0.0.1:{http_port}"
max_connections = 32
max_snapshot_bytes = 16777216
database_cache_mib = 32
worker_threads = 2
max_blocking_threads = 8
io_timeout_seconds = 30
'''
        config.write_text(text)
        configs[name] = config
        if name in native:
            imported = subprocess.run(
                [str(binary), '--config', str(config), 'import', 'snapshot', '--source', 'TEST',
                 '--file', str(data/'fixture.rpsl')], capture_output=True, timeout=90)
            if imported.returncode:
                raise RuntimeError(imported.stderr.decode()[-1000:])
    if not args.native_reference:
        log = (data/'reference-bootstrap.log').open('wb')
        child = subprocess.Popen([str(args.reference), '--config', str(configs['reference'])], stdout=log, stderr=log, env={**os.environ, 'TOKIO_WORKER_THREADS':'2'})
        try:
            wait_ready(child, ports['reference'][0])
        finally:
            stop(child)
            log.close()
        configs['reference'].write_text(configs['reference'].read_text().replace('enabled = true', 'enabled = false'))
        upstream.shutdown()
        upstream.server_close()
    expected = {}
    records = []
    cases = ('tcp_exact', 'tcp_origin', 'tcp_set', 'graphql_exact', 'graphql_origin')
    if args.graphql_only:
        cases = ('graphql_exact', 'graphql_origin')
    elif args.graphql_exact:
        cases = EXACT_CASES
    binaries = {'reference': args.reference, 'candidate': args.candidate}
    for round_index in range(args.rounds):
        order = ['reference', 'candidate'] if round_index % 2 == 0 else ['candidate', 'reference']
        for name in order:
            log = (data/(name+f'-round-{round_index}.log')).open('wb')
            command = [str(binaries[name]), '--config', str(configs[name])]
            if name in native:
                command.append('server')
            child = subprocess.Popen(command, stdout=log, stderr=log, env={**os.environ,'TOKIO_WORKER_THREADS':'2'})
            try:
                wait_ready(child, ports[name][0])
                for kind in cases:
                    wire = socket.create_connection(('127.0.0.1', ports[name][0]), timeout=10)
                    wire.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    wire.sendall(b'!!\n')
                    stream = wire.makefile('rb')
                    conn = http.client.HTTPConnection('127.0.0.1', ports[name][1], timeout=15)
                    if kind in EXACT_CASES:
                        body, exact_result = exact_query(kind)
                    elif kind == 'graphql_origin':
                        body = {'query': '{asnPrefixes(asns:[64496],ipVersion:4,sources:["TEST"]){asn prefixes}}'}
                    def request():
                        if kind.startswith('tcp_'):
                            query = {'tcp_exact':'!maut-num,AS64496', 'tcp_origin':'!gAS64496', 'tcp_set':'!a4AS-SYNTHETIC'}[kind]
                            wire.sendall((query+'\n').encode())
                            return frame(stream)
                        conn.request('POST', '/graphql/' if name in native else '/graphql',
                                     json.dumps(body), {'Content-Type': 'application/json'})
                        response = conn.getresponse()
                        raw = response.read()
                        if response.status != 200:
                            raise AssertionError((response.status, raw[:300]))
                        return raw
                    raw = request()
                    result = canonical(kind, raw)
                    if kind == 'tcp_origin':
                        assert result == sorted(prefixes[::8])
                    elif kind == 'tcp_set':
                        assert result == sorted(prefixes)
                    elif kind == 'graphql_origin':
                        assert result == {'asnPrefixes':[{'asn':64496,'prefixes':sorted(prefixes[::8])}]}
                    elif kind in EXACT_CASES:
                        assert result == exact_result, (kind, name, result)
                    else:
                        assert result == [['aut-num','AS64496'],['as-name','SYNTHETIC-0'],['source','TEST']]
                    assert expected.setdefault(kind,result) == result, ('semantic mismatch', name, kind)
                    for _ in range(19):
                        assert canonical(kind, request()) == result
                    times = []
                    byte_digest = hashlib.sha256()
                    before_cpu = process_cpu(child.pid)
                    start = time.perf_counter()
                    for _ in range(args.queries):
                        tick = time.perf_counter_ns()
                        raw = request()
                        times.append((time.perf_counter_ns()-tick)/1e6)
                        byte_digest.update(raw)
                    elapsed = time.perf_counter()-start
                    used_cpu = process_cpu(child.pid)-before_cpu
                    assert canonical(kind, raw) == result
                    times.sort()
                    row = {'implementation':name,'round':round_index,'workload':kind,'queries':args.queries,'qps':args.queries/elapsed,'p50_ms':statistics.median(times),'p95_ms':times[max(0,int(.95*len(times))-1)],'server_cpu_ms_per_query':used_cpu*1000/args.queries,'last_response_bytes':len(raw),'wire_sha256':byte_digest.hexdigest(),'semantic_sha256':hashlib.sha256(json.dumps(result,sort_keys=True).encode()).hexdigest()}
                    memory = dict(line.split(':', 1) for line in Path('/proc', str(child.pid), 'status').read_text().splitlines() if ':' in line)
                    row['server_rss_kib'] = int(memory['VmRSS'].split()[0])
                    row['server_peak_rss_kib'] = int(memory['VmHWM'].split()[0])
                    records.append(row)
                    print(json.dumps(row), flush=True)
                    conn.close()
                    stream.close()
                    wire.close()
            finally:
                stop(child)
                log.close()
    if args.native_reference:
        for kind in cases:
            digests = {row['wire_sha256'] for row in records if row['workload'] == kind}
            if len(digests) != 1:
                raise AssertionError(('native response bytes differ', kind))
    summary = {kind:{name:{metric:statistics.median(row[metric] for row in records if row['workload']==kind and row['implementation']==name) for metric in ('qps','p50_ms','p95_ms','server_cpu_ms_per_query')} for name in binaries} for kind in cases}
    report = {'scope':'single-client warmed synthetic loopback microbenchmark; no external networking or serving data','objects':4105 + 8 * int(args.graphql_exact),'routes':4096,'fixture_sha256':hashlib.sha256(fixture).hexdigest(),'reference_sha256':sha(args.reference),'candidate_sha256':sha(args.candidate),'uid':os.geteuid(),'network_interfaces':[name for _,name in socket.if_nameindex()],'queries':args.queries,'rounds':args.rounds,'records':records,'summary':summary}
    report['native_reference'] = args.native_reference
    stores = {name: [path] for name, path in native.items()}
    if not args.native_reference:
        stores['reference'] = [p for p in (data/'rocksdb').rglob('*') if p.is_file()]
    report['database_files'] = {name:{'file_count':len(files),'logical_bytes':sum(p.stat().st_size for p in files),'allocated_bytes':sum(p.stat().st_blocks*512 for p in files)} for name,files in stores.items() if all(p.is_file() for p in files)}
    args.report.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({'summary':summary,'report':str(args.report)}),flush=True)


if __name__ == '__main__':
    main()
