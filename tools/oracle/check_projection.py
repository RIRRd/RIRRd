#!/usr/bin/env python3
"""Run offline IRRd route-preference, scope and pseudo-IRR comparisons."""
import argparse
import ipaddress
import json
from pathlib import Path
import subprocess
import tempfile
import time


def cases():
    return [
        ('LOW', '192.0.2.0/24', 64496),
        ('LOW', '192.0.2.128/25', 64497),
        ('HIGH', '192.0.2.0/25', 64498),
        ('LOW', '203.0.113.0/24', 64496),
        ('HIGH', '198.51.100.0/24', 64500),
        ('LOW', '2001:db8:1::/48', 64497),
        ('HIGH', '2001:db8::/32', 64496),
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
        print(json.dumps(dict(reference=args.image, matches=len(cases()), derived=changes,
                              visible=oracle['visible'], pseudo=oracle['key'])))


if __name__ == '__main__':
    main()
