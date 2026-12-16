#!/usr/bin/env python3
"""Run offline IRRd route-preference, scope and pseudo-IRR comparisons."""
import argparse
import ipaddress
import json
from pathlib import Path
import subprocess
import tempfile
import socket
import urllib.request
from contextlib import closing
import time


def cases():
    return [
        ('LOW', '192.0.2.0/24', 64496),
        ('LOW', '192.0.2.128/25', 64497),
        ('HIGH', '192.0.2.0/25', 64498),
        ('LOW', '203.0.113.0/24', 64496),
        ('HIGH', '198.51.100.0/24', 64500),
        ('LOW', '2001:db8:1::/48', 64497),
        ('HIGH', '2001:db8::/32', 13335),
        ('EXEMPT', '203.0.113.0/24', 64500),
    ]


def reference():
    from IPy import IP
    from irrd.routepref import routepref
    from irrd.scopefilter import validators
    from irrd.rpki import importer
    from unittest.mock import patch

    settings = {'sources': {'HIGH': {'route_object_preference': 9},
                            'LOW': {'route_object_preference': 1}},
                'scopefilter.asns': ['64499-64501'],
                'scopefilter.prefixes': ['203.0.113.128/25'],
                'sources.EXEMPT.scopefilter_excluded': True,
                'rpki.pseudo_irr_remarks': 'Validated ROA'}
    with patch.object(routepref, 'get_setting', settings.get), \
            patch.object(validators, 'get_setting', settings.get), \
            patch.object(importer, 'get_setting', settings.get):
        scope = validators.ScopeFilterValidator()
        items = cases()
        status = [scope.validate(s, IP(p), n).name for s, p, n in items]
        pref = routepref.RoutePreferenceValidator([
            dict(source=s, prefix=p, pk=str(i),
                 route_preference_status=routepref.RoutePreferenceStatus.visible)
            for i, (s, p, _) in enumerate(items)])
        _, hidden = pref.validate_known_routes()
        obj = importer.RPSLObjectFromROA(IP('192.0.2.0/24'), '192.0.2.0/24',
                                         64496, 26, 'test', scope)
        print(json.dumps(dict(visible=[i for i, st in enumerate(status)
                                       if st == 'in_scope' and str(i) not in hidden],
                              key=obj.pk(), source=obj.source(), scope=status,
                              text=obj.render_rpsl_text())))


def exercise_view(binary, root):
    with closing(socket.socket()) as a, closing(socket.socket()) as b:
        a.bind(('127.0.0.1', 0))
        b.bind(('127.0.0.1', 0))
        who, web = a.getsockname()[1], b.getsockname()[1]
    cfg = (root / 'published.toml').read_text().replace(':19443', ':' + str(who))
    cfg += f'http_listen="127.0.0.1:{web}"\n[nrtm3_serve]\nLOW=["127.0.0.1"]\n'
    (root / 'serve.toml').write_text(cfg)
    proc = subprocess.Popen([binary, '--config', 'serve.toml', 'server', '--prefix-lists'],
                            cwd=root, stdout=subprocess.DEVNULL)
    try:
        def http(path, query=None):
            payload = json.dumps({'query': query}).encode() if query else None
            req = urllib.request.Request(f'http://127.0.0.1:{web}' + path, payload,
                                         {'Content-Type': 'application/json'})
            with urllib.request.urlopen(req, timeout=8) as res:
                return res.read()

        def tcp(cmd):
            with socket.create_connection(('127.0.0.1', who), timeout=8) as stream:
                stream.sendall(cmd.encode() + b'\n')
                return stream.makefile('rb').read()

        for _ in range(120):
            if proc.poll() is not None:
                raise RuntimeError('private test server exited')
            try:
                if json.loads(http('/readyz'))['ready']:
                    break
            except OSError:
                pass
            time.sleep(.1)
        else:
            raise RuntimeError('readiness deadline')
        selected = '192.0.2.128/25AS64497'
        excluded = '192.0.2.0/24AS64496'
        assert json.loads(http('/v1/irr/objects?source=LOW&class=route'))['keys'] == [selected]
        assert selected[:14].encode() in tcp('-s LOW ' + selected)
        assert b'source: LOW' not in tcp('-s LOW ' + excluded)
        assert b'source: LOW' not in http('/v1/whois/?q=-s%20LOW%20' + excluded)
        assert b'source: LOW' in http('/v1/whois/?q=-s%20LOW%20' + selected)
        journal = tcp('-g LOW:3:1-LAST')
        assert b'%START Version: 3 LOW 1-3' in journal, journal[:80]
        assert journal.index(b'ADD 1') < journal.index(b'DEL 2') < journal.index(b'ADD 3')
        assert b'%END LOW' in journal and b'AS64496' not in journal
        result = json.loads(http('/graphql/', """
          {rpslObjects(sources:["RPKI"],rpslPk:["192.0.2.0/24AS64496"]) {
            source ... on RPSLRoute {rpkiMaxLength}
          }}
        """))
        assert result['data']['rpslObjects'] == [{'source':'RPKI','rpkiMaxLength':26}], result
        assert b'192.0.2.128/25' in tcp('!gAS64497')
        reply = http('/json/v4/AS64497?aggregate=false&sources=LOW')
        # The default IPv4 limit is /24 and special direct ASNs are excluded.
        assert not json.loads(reply)['NN']
        prefixes = json.loads(http('/json/v6/AS13335?aggregate=false&sources=HIGH'))['NN']
        assert [r['prefix'] for r in prefixes] == ['2001:db8::/32'], prefixes
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            raise


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--image', required=True)
    ap.add_argument('--binary', type=Path, required=True)
    args = ap.parse_args()
    self = Path(__file__).read_text().rsplit("if __name__ ==",1)[0]
    oracle = json.loads(subprocess.check_output([
        'docker', 'run', '--rm', '-i', '--pull', 'never', '--network', 'none',
        '--memory', '768m', '--cpus', '1', '--entrypoint', 'python',
        args.image, '-'], input=self + '\nreference()\n', text=True, timeout=60))
    with tempfile.TemporaryDirectory(prefix='projection-') as name:
        root = Path(name)
        catalog = ['HIGH', 'LOW', 'EXEMPT']
        binary = args.binary.resolve()
        config = root / 'input.toml'
        base = ('listen="127.0.0.1:19443"\nmax_connections=8\n'
                'io_timeout_seconds=5\nmax_snapshot_bytes=10485760\n')
        config.write_text(base + f'database="raw"\nsources={json.dumps(catalog)}\n'
                          '[query_scope]\nprefixes=["203.0.113.128/25"]\n'
                          'asns=["64499-64501"]\nexempt_sources=["EXEMPT"]\n'
                          '[route_object_preference]\nHIGH=9\nLOW=1\n'
                          '[rpki]\nexport="vrps.json"\n')
        (root / 'vrps.json').write_text(json.dumps(dict(metadata=dict(generated=int(time.time())),
            roas=[dict(prefix='192.0.2.0/24', asn=64496, maxLength=26, ta='test')])))
        (root / 'published.toml').write_text(
            base + f'database="view"\nsources={json.dumps(catalog + ["RPKI"])}\n')

        def run(*args, cfg=config):
            return subprocess.check_output([binary, '--config', cfg, *args],
                                           text=True, cwd=root, timeout=30)

        def record(s, p, n):
            cls = 'route6' if ipaddress.ip_network(p).version == 6 else 'route'
            return f'{cls}: {p}\norigin: AS{n}\nsource: {s}\n'

        for source in catalog:
            (root / 'tmp').write_text('\n'.join(record(s, p, n) for s, p, n in cases() if s == source))
            run('import', 'snapshot', '--source', source, '--file', 'tmp')
        project = ['database', 'project', '--file', 'view', '--include-rpki']
        changes = json.loads(run(*project))
        assert all(e['del'] == e['add'] == 0 for e in json.loads(run(*project)).values())
        cfg = 'published.toml'
        assert json.loads(run('database', 'verify', cfg=cfg))['objects'] == len(oracle['visible']) + 1
        for source in catalog + ['RPKI']:
            run('export', 'snapshot', '--source', source, '--file', source, '--public', cfg=cfg)
            actual = (root / source).read_text()
            if source == 'RPKI':
                assert oracle['source'] == source and oracle['key'] in actual
                for attr in ('origin', 'route', 'max-length'):
                    def value(text):
                        return next(line.split(':', 1)[1].strip() for line in text.splitlines()
                                    if line.startswith(attr + ':'))
                    assert value(oracle['text']) == value(actual)
                continue
            for i, (s, p, n) in enumerate(cases()):
                if s == source:
                    assert (record(s, p, n) in actual) == (i in oracle['visible']), (s, p, n)
        normal = config.read_text()
        config.write_text(normal.replace("64499-64501", "64497-64501"))
        assert json.loads(run(*project))['LOW']['del'] == 1
        config.write_text(normal)
        assert json.loads(run(*project))['LOW']['add'] == 1
        exercise_view(binary, root)
        print(json.dumps(dict(reference=args.image, matches=len(cases()), derived=changes,
                              visible=oracle['visible'], pseudo=oracle['key'])))


if __name__ == '__main__':
    main()
