"""Converter tests. Cases that parse YAML need PyYAML; the generated TOML is
checked by the daemon named in RIRRD_BINARY."""
import contextlib
import importlib.util
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('convert_irrd_config', ROOT / 'tools/convert_irrd_config.py')
converter = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(converter)

# Public half of a throwaway P-256 key, for the NRTMv4 client table.
PUBLIC_KEY = '''-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEDvHytUKtoRZmmQbxMYaP4BdkJOQD
1cMwQ/5KlYfGEwICtido3RoVQKJHGLOEHCMb8aONnYs38qKNLFScKjOdVQ==
-----END PUBLIC KEY-----
'''

SECRETS = ['dbpassword', 'redispassword', '$2b$12$overridehashvalue', 'keyringsecretdir', 'PRIVATEKEYMATERIAL']

SUPPORTED = '''
irrd:
  database_url: postgresql://irrd:dbpassword@localhost/irrd
  redis_url: redis://:redispassword@localhost
  piddir: /var/run
  user: irrd
  group: irrd
  access_lists:
    monitoring: ['127.0.0.1', '::1', '192.0.2.0/24', '::ffff:198.51.100.1']
    peers: ['203.0.113.7/32', '2001:db8::/48']
  server:
    http:
      interface: '::1'
      port: 8080
      status_access_list: monitoring
      event_stream_access_list: monitoring
      url: https://irrd.example.net/
    whois:
      interface: '::0'
      port: 4343
      max_connections: 50
      access_list: monitoring
  auth:
    override_password: $2b$12$overridehashvalue
    gnupg_keyring: /home/keyringsecretdir
    password_hashers: {md5-pw: legacy, crypt-pw: disabled}
    set_creation:
      COMMON: {prefix_required: true, autnum_authentication: required}
  email: {from: irrd@example.net, smtp: localhost}
  log: {level: WARNING, logfile_path: /var/log/irrd.log}
  rpki:
    roa_source: https://rpki.example.net/export.json
    roa_import_timer: 3600
  scopefilter:
    prefixes: [10.0.0.0/8]
    asns: [23456, 64496-64511]
  sources_default: [LOCAL, MIRROR, NEWMIRROR]
  compatibility: {ipv4_only_route_set_members: true}
  source_aliases: {BOTH: [MIRROR, LOCAL]}
  sources:
    LOCAL:
      authoritative: true
      keep_journal: true
      nrtm_access_list: peers
      nrtm4_server_private_key: PRIVATEKEYMATERIAL
      nrtm4_server_local_path: /var/www/nrtm4
      export_destination: EXPORTS/public
      export_destination_unfiltered: EXPORTS/private
      export_timer: 7200
    MIRROR:
      nrtm_host: 192.0.2.53
      nrtm_port: 4343
      import_source: [https://ftp.example.net/mirror.db.gz, file:///srv/rest.gz]
      import_serial_source: https://ftp.example.net/MIRROR.CURRENTSERIAL
      import_timer: 120
      object_class_filter: [route, Route6]
      rpki_excluded: true
      scopefilter_excluded: true
      route_object_preference: 200
    NEWMIRROR:
      nrtm4_client_notification_file_url: https://nrtm.example.net/NEWMIRROR/update-notification-file.jose
      nrtm4_client_initial_public_key: |
''' + ''.join(f'        {line}\n' for line in PUBLIC_KEY.splitlines())
SUPPORTED = SUPPORTED.replace('EXPORTS', '/var/exports')

UNSUPPORTED = '''
irrd:
  database_url: postgresql://irrd:dbpassword@localhost/irrd
  readonly_standby: true
  made_up_setting: dbpassword
  'postgresql://irrd:dbpassword@localhost': 1
  access_lists:
    broken: [not-an-address]
    everyone: ['0.0.0.0/0']
  server:
    http: {event_stream_access_list: missing}
    whois: {access_list: broken}
  compatibility: {asdot_queries: true, inetnum_search_disabled: false}
  email: {footer: hello}
  rpki: {roa_source: 'https://user:dbpassword@rpki.example.net/x.json'}
  sources:
    MIRROR:
      nrtm_host: rr.example.net
      nrtm_dummified_attributes: {person: redispassword}
      unknown_key: 5
    lower:
      authoritative: true
'''

IMPORTS = '''
irrd:
  rpki: {roa_source: null}
  sources:
    TIMED: {import_source: 'https://irr.example.net/a.gz', import_serial_source: 'https://irr.example.net/s',
            import_timer: 604800, object_class_filter: route}
    HOURLY: {import_source: ['https://irr.example.net/a.gz']}
    FTP: {import_source: 'ftp://irr.example.net/a.gz', import_timer: 60}
    LISTING: {import_source: 'ftp://irr.example.net/pub/'}
    SECRET: {import_source: 'https://user:dbpassword@irr.example.net/a.gz'}
    NO-SERIAL: {nrtm_host: nrtm.example.net, import_source: 'https://irr.example.net/a.gz'}
    FTP-SERIAL: {nrtm_host: '2001:db8::1', import_source: 'https://irr.example.net/a.gz',
                 import_serial_source: 'ftp://irr.example.net/s'}
    NO-DATA: {nrtm_host: localhost, nrtm_port: 4343}
    NUMBER: {nrtm_host: '127.1'}
    WRONG: {nrtm_host: 'http://dbpassword'}
    OPEN: {nrtm_host: 0.0.0.0}
    OWN: {authoritative: true, import_source: 'https://irr.example.net/a.gz'}
'''


# Linux CI installs PyYAML, so a missing module there fails instead of skipping.
@unittest.skipIf(converter.yaml is None and not (os.environ.get('GITHUB_ACTIONS') and sys.platform == 'linux'),
                 'PyYAML is not installed')
class ConverterTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='rirrd-convert-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.input = self.root / 'irrd.yaml'
        self.output = self.root / 'irrd.toml'

    def run_tool(self, text, *options):
        self.input.write_text(text, encoding='utf-8')
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = converter.main([str(self.input), '-o', str(self.output), *options])
        printed = out.getvalue() + err.getvalue()
        for secret in SECRETS:
            self.assertNotIn(secret, printed)
        return code, out.getvalue(), err.getvalue()

    def config(self):
        text = self.output.read_text(encoding='utf-8')
        for secret in SECRETS:
            self.assertNotIn(secret, text)
        return tomllib.loads(text)

    def section(self, report, heading):
        lines = report.split('\n')
        start = next((i for i, line in enumerate(lines) if line.startswith(heading)), None)
        if start is None:
            return ''
        body = []
        for line in lines[start + 1:]:
            if not line.startswith('  '):
                break
            body.append(line)
        return '\n'.join(body)

    def leaves(self, node, path=''):
        if isinstance(node, dict) and node:
            for key, value in node.items():
                yield from self.leaves(value, f'{path}.{key}' if path else key)
        else:
            yield path

    def test_supported_settings_convert_and_every_setting_is_reported(self):
        code, report, _ = self.run_tool(SUPPORTED)
        self.assertEqual(code, 0, report)
        self.assertNotIn('Unsupported', report)
        for path in self.leaves(converter.yaml.safe_load(SUPPORTED)['irrd']):
            self.assertIn(f'  {path}: ', report)
        config = self.config()
        self.assertEqual(config['listen'], '[::]:4343')
        self.assertEqual(config['http_listen'], '[::1]:8080')
        self.assertEqual(config['max_connections'], 50)
        self.assertEqual(config['sources'], ['LOCAL', 'MIRROR', 'NEWMIRROR'])
        self.assertEqual(config['source_aliases'], {'BOTH': ['MIRROR', 'LOCAL']})
        self.assertEqual(config['sources_default'], ['LOCAL', 'MIRROR', 'NEWMIRROR'])
        # IRRd leaves ASDOT off when unset, so the conversion says so.
        self.assertEqual(config['compatibility'],
                         {'asdot_queries': False, 'ipv4_only_route_set_members': True})
        admitted = ['127.0.0.1', '::1', '192.0.2.0/24']
        self.assertEqual(config['whois_access_list'], admitted)
        self.assertEqual(config['status_access_list'], admitted)
        self.assertEqual(config['event_stream_access_list'], admitted)
        self.assertEqual(config['nrtm3_serve'], {'LOCAL': ['203.0.113.7', '2001:db8::/48']})
        self.assertEqual(config['nrtm3_sync']['MIRROR'], {
            'endpoint': '192.0.2.53:4343', 'interval_seconds': 120,
            'object_class_filter': ['route', 'route6']})
        self.assertEqual(config['imports'], {'MIRROR': {
            'urls': ['https://ftp.example.net/mirror.db.gz', 'file:///srv/rest.gz'],
            'serial_url': 'https://ftp.example.net/MIRROR.CURRENTSERIAL'}})
        self.assertEqual(config['nrtm4_sync']['NEWMIRROR']['public_key'], 'irrd.toml.NEWMIRROR.nrtm4.pem')
        self.assertEqual((self.root / 'irrd.toml.NEWMIRROR.nrtm4.pem').read_text(), PUBLIC_KEY)
        self.assertEqual(config['authoritative_sources'], ['LOCAL'])
        self.assertEqual(config['authoritative_rpki_sources'], ['LOCAL'])
        self.assertEqual(config['password_hashers'], {'md5-pw': 'legacy', 'crypt-pw': 'disabled'})
        self.assertNotIn('legacy_md5_sources', config)
        self.assertEqual(config['rpki_excluded_sources'], ['MIRROR'])
        self.assertTrue(config['rpki_rov_filter'])
        self.assertEqual(config['rpki']['roa_url'], 'https://rpki.example.net/export.json')
        self.assertEqual(config['query_scope'], {
            'prefixes': ['10.0.0.0/8'], 'asns': ['23456', '64496-64511'], 'exempt_sources': ['MIRROR']})
        self.assertEqual(config['authoritative_scope'], {
            'prefixes': ['10.0.0.0/8'], 'asns': ['23456', '64496-64511']})
        self.assertEqual(config['route_object_preference'], {'MIRROR': 200})
        self.assertEqual(config['log_level'], 'warn')
        self.assertEqual(config['exports'], {'LOCAL': {
            'destination': '/var/exports/public', 'destination_unfiltered': '/var/exports/private',
            'interval_seconds': 7200}})
        self.assertIn('must already exist', report)
        self.assertIn('nrtm4_publish.directory', report)
        self.assertNotIn('nrtm4_publish', config)
        self.assertNotIn('PRIVATEKEYMATERIAL', report)
        manual = self.section(report, 'Manual action')
        for path in ('database_url', 'auth.override_password', 'sources.LOCAL.export_destination',
                     'sources.LOCAL.export_destination_unfiltered', 'sources.LOCAL.nrtm4_server_private_key', 'sources.LOCAL.nrtm4_server_local_path', 'sources.MIRROR.import_source'):
            self.assertIn(f'  {path}: ', manual)

    def test_unsupported_settings_block_output_unless_allowed(self):
        code, report, error = self.run_tool(UNSUPPORTED)
        self.assertEqual(code, 1, report)
        self.assertIn('Nothing written', error)
        self.assertFalse(self.output.exists())
        unsupported = self.section(report, 'Unsupported')
        for path in ('readonly_standby', 'made_up_setting', '<redacted>', 'access_lists.broken',
                     'server.whois.access_list', 'server.http.event_stream_access_list',
                     'email.footer', 'rpki.roa_source',
                     'sources.MIRROR.nrtm_dummified_attributes',
                     'sources.MIRROR.unknown_key', 'sources.lower'):
            self.assertIn(f'  {path}: ', unsupported)
        code, _, _ = self.run_tool(UNSUPPORTED, '--allow-unsupported')
        self.assertEqual(code, 0)
        config = self.config()
        # A restricted WHOIS service never becomes an open one.
        self.assertEqual(config['whois_access_list'], ['127.0.0.1', '::1'])
        self.assertNotIn('status_access_list', config)
        self.assertNotIn('event_stream_access_list', config)
        self.assertNotIn('rpki', config)
        self.assertEqual(config['nrtm3_sync'], {'MIRROR': {
            'endpoint': 'rr.example.net:43', 'interval_seconds': 300}})
        self.assertEqual(config['compatibility'], {'asdot_queries': True})

    def test_password_hashers_keep_their_modes_and_stay_off_when_unset(self):
        def convert(hashers, authoritative='true', *options):
            self.output.unlink(missing_ok=True)
            return self.run_tool(
                f'irrd:\n  rpki: {{roa_source: null}}\n  auth: {{password_hashers: {hashers}}}\n'
                f'  sources: {{LOCAL: {{authoritative: {authoritative}}}}}\n', *options)
        for given, expected in (
                ('{}', {'crypt-pw': 'disabled', 'md5-pw': 'disabled'}),
                ('{md5-pw: Enabled}', {'crypt-pw': 'disabled', 'md5-pw': 'enabled'}),
                ('{md5-pw: disabled, crypt-pw: enabled, bcrypt-pw: enabled}',
                 {'crypt-pw': 'enabled', 'md5-pw': 'disabled'})):
            code, report, _ = convert(given)
            self.assertEqual(code, 0, report)
            self.assertEqual(self.config()['password_hashers'], expected)
            added = self.section(report, 'Added')
            for kind in expected:
                self.assertEqual(f'  password_hashers.{kind}: ' in added, kind not in given, report)
        self.assertEqual(convert('{crypt-pw: enabled}', 'false')[0], 0)
        self.assertNotIn('password_hashers', self.config())
        for refused in ('{bcrypt-pw: legacy}', '{crypt-pw: dbpassword}'):
            code, report, _ = convert(refused)
            self.assertEqual(code, 1, report)
            self.assertIn('auth.password_hashers.', self.section(report, 'Unsupported'))
        # An unreadable mode never switches a weak scheme on.
        self.assertEqual(convert('{crypt-pw: dbpassword}', 'true', '--allow-unsupported')[0], 0)
        self.assertEqual(self.config()['password_hashers']['crypt-pw'], 'disabled')

    def test_export_settings_convert_per_source_and_bad_ones_are_refused(self):
        code, report, _ = self.run_tool('''
irrd:
  rpki: {roa_source: null}
  sources:
    ONLY-PRIVATE: {export_destination_unfiltered: /srv/private}
    TIMER-ONLY: {export_timer: 60}
    RELATIVE: {export_destination: exports, export_timer: 60}
    TOO-RARE: {export_destination: /srv/public, export_timer: 604801}
    CONTROL: {export_destination: "/srv/dbpassword\\n"}
''', '--allow-unsupported')
        self.assertEqual(code, 0, report)
        self.assertEqual(self.config()['exports'], {
            'ONLY-PRIVATE': {'destination_unfiltered': '/srv/private', 'interval_seconds': 3600},
            'TOO-RARE': {'destination': '/srv/public', 'interval_seconds': 3600}})
        unsupported = self.section(report, 'Unsupported')
        for path in ('RELATIVE.export_destination', 'TOO-RARE.export_timer', 'CONTROL.export_destination'):
            self.assertIn(f'  sources.{path}: ', unsupported)
        unneeded = self.section(report, 'Not needed')
        for path in ('TIMER-ONLY.export_timer', 'RELATIVE.export_timer'):
            self.assertIn(f'  sources.{path}: ', unneeded)
        self.assertIn('  sources.ONLY-PRIVATE.export_destination_unfiltered: ',
                      self.section(report, 'Different meaning'))

    def test_imports_and_host_names_convert_when_rirrd_can_use_them(self):
        code, report, _ = self.run_tool(IMPORTS, '--allow-unsupported')
        self.assertEqual(code, 0, report)
        config = self.config()
        data = 'https://irr.example.net/a.gz'
        self.assertEqual(config['imports'], {
            'TIMED': {'urls': [data], 'interval_seconds': 604800, 'object_class_filter': ['route']},
            'HOURLY': {'urls': [data], 'interval_seconds': 3600},
            'FTP': {'urls': ['ftp://irr.example.net/a.gz'], 'allow_plaintext': True, 'interval_seconds': 60},
            'FTP-SERIAL': {'urls': [data], 'serial_url': 'ftp://irr.example.net/s', 'allow_plaintext': True}})
        self.assertEqual({name: table['endpoint'] for name, table in config['nrtm3_sync'].items()}, {
            'NO-SERIAL': 'nrtm.example.net:43', 'FTP-SERIAL': '[2001:db8::1]:43', 'NO-DATA': 'localhost:4343'})
        for heading, paths in {
                'Unsupported': ['NUMBER.nrtm_host', 'WRONG.nrtm_host', 'OPEN.nrtm_host'],
                'Manual action': ['FTP.import_source', 'LISTING.import_source', 'SECRET.import_source', 'NO-SERIAL.import_source',
                                  'FTP-SERIAL.import_source', 'NO-DATA.nrtm_host',
                                  'OWN.import_source', 'TIMED.import_source'],
                'Not needed': ['TIMED.import_serial_source']}.items():
            section = self.section(report, heading)
            for path in paths:
                self.assertIn(f'  sources.{path}: ', section)

    def test_output_is_never_overwritten(self):
        self.output.write_text('keep me')
        code, _, error = self.run_tool(SUPPORTED)
        self.assertEqual(code, 2)
        self.assertIn('already exists', error)
        self.assertEqual(self.output.read_text(), 'keep me')
        self.assertFalse((self.root / 'irrd.toml.NEWMIRROR.nrtm4.pem').exists())
        self.output.unlink()
        (self.root / 'irrd.toml.NEWMIRROR.nrtm4.pem').symlink_to(self.root / 'elsewhere')
        self.assertEqual(self.run_tool(SUPPORTED)[0], 2)
        self.assertFalse((self.root / 'elsewhere').exists())
        self.assertFalse(self.output.exists())

    def test_unsafe_or_broken_input_is_refused_without_quoting_it(self):
        for text, message in [
            ('irrd:\n  database_url: "dbpassword\n', 'not valid YAML at line'),
            ('irrd:\n  redis_url: a\n  redis_url: dbpassword\n', 'duplicate key at line 3'),
            ('irrd: !!python/object/apply:os.system ["dbpassword"]\n', 'not valid YAML'),
            ('database_url: dbpassword\n', 'no "irrd" mapping'),
            ('irrd: {database_url: dbpassword}\n', 'no sources'),
        ]:
            code, _, error = self.run_tool(text, '--allow-unsupported')
            self.assertEqual(code, 2, text)
            self.assertIn(message, error)
            self.assertFalse(self.output.exists())

    def test_daemon_accepts_the_generated_configuration(self):
        binary = os.environ.get('RIRRD_BINARY') or os.environ.get('RIRRD_TEST_BINARY')
        if not binary:
            self.skipTest('set RIRRD_BINARY to the built daemon')
        minimal = 'irrd:\n  rpki: {roa_source: null}\n  sources: {EXAMPLE: {}}\n'
        restricted = UNSUPPORTED
        for name in ('public', 'private'):
            (self.root / name).mkdir()
        supported = SUPPORTED.replace('/var/exports', str(self.root))
        for text in (supported, restricted, minimal, IMPORTS):
            for stale in self.root.glob('irrd.toml*'):
                stale.unlink()
            self.assertEqual(self.run_tool(text, '--allow-unsupported')[0], 0)
            result = subprocess.run([binary, '--config', str(self.output), 'config', 'check'],
                                    capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))


if __name__ == '__main__':
    unittest.main()
