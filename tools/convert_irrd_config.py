#!/usr/bin/env python3
"""Convert an IRRd 4.4/4.5 irrd.yaml into a RIRRd TOML configuration.

Requires Python 3.11+ and PyYAML. Every setting of the input appears in the
report: converted, different in meaning, needing manual action, unsupported or
not needed. The report names settings and never prints their values, so it can
be shared without leaking database URLs, passwords or hashes.

Exit status: 0 written; 1 unsupported settings remain and nothing was written
(use --allow-unsupported); 2 the input or an output path cannot be used.
"""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import sys
from urllib.parse import unquote, urlsplit

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None

UNSUPPORTED, MANUAL, DIFFERS, ADDED, CONVERTED, UNNEEDED = range(6)
HEADINGS = {
    UNSUPPORTED: 'Unsupported: RIRRd cannot provide this',
    MANUAL: 'Manual action needed',
    DIFFERS: 'Different meaning in RIRRd',
    ADDED: 'Added or assumed by the converter',
    CONVERTED: 'Converted',
    UNNEEDED: 'Not needed by RIRRd',
}
SOURCE_NAME = re.compile(r'[A-Z][A-Z0-9_-]{0,30}[A-Z0-9]')
CLASSES = frozenset('''as-block as-set aut-num domain filter-set inet-rtr inet6num inetnum irt
key-cert mntner organisation peering-set person role route route-set route6 rtr-set'''.split())

# A host name as RIRRd reads it; a numeric last label would be an address.
LABEL = '[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?'
HOST_NAME = re.compile(rf'(?=.{{1,253}}$)(?:{LABEL}\.)*(?=[A-Za-z]){LABEL}\.?')


class ConversionError(Exception):
    """A problem whose message holds no configuration value."""


def label(part):
    """A key as printed. Anything that does not look like a setting name may be
    a mistyped value, so it is withheld."""
    text = str(part)
    return text if re.fullmatch(r'[A-Za-z0-9_-]{1,64}', text) else '<redacted>'


def dotted(path):
    return '.'.join(label(part) for part in path)


def load_yaml(path):
    if yaml is None:
        raise ConversionError('PyYAML is required: install python3-yaml or "pip install PyYAML"')

    class Loader(yaml.SafeLoader):
        pass

    def mapping(loader, node):
        # PyYAML otherwise keeps the last duplicate and drops the others.
        seen = set()
        for key, _ in node.value:
            if key.tag == 'tag:yaml.org,2002:merge':
                continue
            if not isinstance(key, yaml.ScalarNode):
                continue
            if key.value in seen:
                raise ConversionError(f'duplicate key at line {key.start_mark.line + 1}')
            seen.add(key.value)
        return loader.construct_mapping(node)

    Loader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, mapping)
    try:
        with open(path, encoding='utf-8') as stream:
            document = yaml.load(stream, Loader=Loader)
    except yaml.YAMLError as error:
        # The library's message quotes the offending line, which may be secret.
        mark = getattr(error, 'problem_mark', None)
        where = f' at line {mark.line + 1}, column {mark.column + 1}' if mark else ''
        raise ConversionError(f'the input is not valid YAML{where}') from None
    except (OSError, UnicodeError) as error:
        raise ConversionError(f'cannot read the input ({type(error).__name__})') from None
    if not isinstance(document, dict) or not isinstance(document.get('irrd'), dict):
        raise ConversionError('the input has no "irrd" mapping at its root')
    return document


class Converter:
    def __init__(self, document, database, rpki_export):
        self.irrd = document['irrd']
        self.database = database
        self.rpki_export = rpki_export
        self.report = []
        self.used = set()
        self.top = {}
        self.tables = {}
        self.key_files = {}
        self.used_lists = set()
        for name in document:
            if name != 'irrd':
                self.note(UNSUPPORTED, (name,), 'outside the "irrd" mapping; not an IRRd setting')

    # Reading. Whatever is never taken is reported by leftovers().
    def take(self, *path):
        node = self.irrd
        for part in path:
            if not isinstance(node, dict) or part not in node:
                return False, None
            node = node[part]
        self.used.add(path)
        return True, node

    def note(self, kind, path, text):
        self.report.append((kind, dotted(path), text))

    def leftovers(self, node=None, path=()):
        if path in self.used:
            return
        node = self.irrd if path == () else node
        if isinstance(node, dict) and node:
            for key, value in node.items():
                self.leftovers(value, (*path, key))
        elif path and (node is None or node == {}):
            self.note(UNNEEDED, path, 'empty')
        elif path:
            self.note(UNSUPPORTED, path, 'unknown setting; no conversion rule')

    def setting(self, path, handler):
        """Run handler for a set value. A malformed value is unsupported, never skipped.
        Returns whether there was a value."""
        present, value = self.take(*path)
        if not present:
            return False
        if value is None or value == {}:
            self.note(UNNEEDED, path, 'empty')
            return False
        try:
            handler(path, value)
        except ConversionError as error:
            self.note(UNSUPPORTED, path, str(error))
        except (TypeError, ValueError, AttributeError, KeyError):
            self.note(UNSUPPORTED, path, 'the value has an unexpected form')
        return True

    def fixed(self, kind, path, text):
        self.setting(path, lambda p, _: self.note(kind, p, text))

    def flag(self, path, when_true, when_false=(UNNEEDED, 'RIRRd already behaves this way')):
        def handler(p, value):
            kind, text = when_true if boolean(value) else when_false
            self.note(kind, p, text)
        self.setting(path, handler)

    def access_list(self, path, name):
        """Entries of a referenced list in RIRRd form; empty when IRRd's list is."""
        present, lists = self.take('access_lists')
        lists = lists if present and isinstance(lists, dict) else {}
        if not isinstance(name, str) or name not in lists:
            raise ConversionError('refers to an access list which is not defined')
        self.used_lists.add(name)
        items = lists[name] or []
        items = [items] if isinstance(items, str) else list(items)
        entries, bad = [], 0
        for item in items:
            try:
                net = ipaddress.ip_network(str(item).strip(), strict=True)
            except ValueError:
                bad += 1
                continue
            if net.version == 6 and net.network_address.ipv4_mapped is not None:
                self.note(DIFFERS, ('access_lists', name),
                          'an IPv4-mapped entry never matches in IRRd and was left out')
                continue
            if '%' in str(net):
                bad += 1
                continue
            text = str(net.network_address) if net.num_addresses == 1 else str(net)
            if text not in entries:
                entries.append(text)
        if bad:
            self.note(UNSUPPORTED, ('access_lists', name),
                      f'{bad} entries are not an address or prefix and were left out')
        if len(entries) > 4096:
            raise ConversionError('the access list has more than 4096 entries')
        return entries, bool(items)

    def general(self):
        self.fixed(MANUAL, ('database_url',), 'RIRRd stores data in its own file; export each source from IRRd and import it')
        self.fixed(UNNEEDED, ('redis_url',), 'RIRRd needs no Redis')
        self.fixed(UNNEEDED, ('piddir',), 'run the daemon under a service manager')
        for key in ('user', 'group'):
            self.fixed(MANUAL, (key,), 'set the account in the service manager unit')
        self.fixed(DIFFERS, ('download_timeout',), 'not converted; downloads have their own limits and command options')
        self.flag(('readonly_standby',), (UNSUPPORTED, 'there is no standby mode'))
        self.top['database'] = self.database
        self.note(ADDED, ('database',), 'path of the new RIRRd database; it starts empty')

    def servers(self):
        listen = {}
        for service, interface, port in (('whois', '::0', 43), ('http', '127.0.0.1', 8000)):
            for key, default in (('interface', interface), ('port', port)):
                present, value = self.take('server', service, key)
                path = ('server', service, key)
                if not present or value is None:
                    listen[service, key] = default
                    self.note(ADDED, path, 'IRRd default used')
                    continue
                try:
                    listen[service, key] = (str(ipaddress.ip_address(str(value).strip()))
                                            if key == 'interface' else integer(value, 1, 65535))
                    self.note(CONVERTED, path, 'listen' if service == 'whois' else 'http_listen')
                except (ValueError, ConversionError):
                    listen[service, key] = default
                    self.note(UNSUPPORTED, path, 'not an IP address or port; the IRRd default was used')
        host = ipaddress.ip_address(listen['http', 'interface'])
        if not (host.is_loopback or getattr(host, 'ipv4_mapped', None) and host.ipv4_mapped.is_loopback):
            host = ipaddress.ip_address('127.0.0.1')
            self.note(DIFFERS, ('server', 'http', 'interface'),
                      'HTTP listens on loopback only; publish it through a reverse proxy')
        self.top['listen'] = address(listen['whois', 'interface'], listen['whois', 'port'])
        self.top['http_listen'] = address(str(host), listen['http', 'port'])
        if listen['whois', 'port'] < 1024:
            self.note(MANUAL, ('server', 'whois', 'port'), 'a port below 1024 needs a privilege grant in the service unit')

        self.top['max_connections'] = 64

        def connections(path, value):
            self.top['max_connections'] = integer(value, 1, 4096)
            self.note(CONVERTED, path, 'max_connections')
        self.setting(('server', 'whois', 'max_connections'), connections)
        self.note(DIFFERS, ('server', 'whois', 'max_connections'),
                  'one client may hold a quarter of max_connections; set max_connections_per_ip to change that')

        def whois_list(path, name):
            entries, listed = self.access_list(path, name)
            if entries:
                self.top['whois_access_list'] = entries
                self.note(CONVERTED, path, 'whois_access_list')
            elif listed:
                # Nothing usable: never turn a restricted service into an open one.
                self.top['whois_access_list'] = ['127.0.0.1', '::1']
                self.note(UNSUPPORTED, path, 'no usable entry; only loopback is admitted')
            else:
                self.note(UNNEEDED, path, 'the list is empty, which is open in IRRd and when unset')
        self.setting(('server', 'whois', 'access_list'), whois_list)

        def status_list(path, name):
            entries, _ = self.access_list(path, name)
            if not entries:
                self.note(UNNEEDED, path, 'no usable entry; the status page stays closed, as when unset')
                return
            self.top['status_access_list'] = entries
            self.note(CONVERTED, path, 'status_access_list')
            if not all(ipaddress.ip_network(entry).is_loopback for entry in entries):
                self.note(DIFFERS, path, 'remote clients reach the loopback listener only through a reverse proxy '
                          'which sets X-RIRRd-Client, with http_public_queries = true')
            self.note(DIFFERS, path, '/metrics is not governed by this list and answers loopback only')
        self.setting(('server', 'http', 'status_access_list'), status_list)

        def event_list(path, name):
            entries, _ = self.access_list(path, name)
            if not entries:
                self.note(UNNEEDED, path, 'no usable entry; the event stream stays closed, as when unset')
                return
            self.top['event_stream_access_list'] = entries
            self.note(CONVERTED, path, 'event_stream_access_list')
            if not all(ipaddress.ip_network(entry).is_loopback for entry in entries):
                self.note(DIFFERS, path, 'remote clients need a reverse proxy which sets X-RIRRd-Client, with '
                          'http_public_queries = true and http_public_policy.event_stream = true')
            self.note(DIFFERS, path, 'global serials end with the process: clients download again after each restart')
        self.setting(('server', 'http', 'event_stream_access_list'), event_list)

        def forwarded(path, value):
            items = value.split(',') if isinstance(value, str) else value
            if all(ipaddress.ip_address(str(item).strip()).is_loopback
                   or str(item).strip() == '::ffff:127.0.0.1' for item in items):
                self.note(MANUAL, path, 'the loopback reverse proxy must overwrite X-RIRRd-Client; X-Forwarded-For is ignored')
            else:
                self.note(UNSUPPORTED, path, 'only a loopback reverse proxy can name a client')
        self.setting(('server', 'http', 'forwarded_allowed_ips'), forwarded)
        self.fixed(MANUAL, ('server', 'http', 'url'), 'configure the public URL in the reverse proxy')
        self.fixed(DIFFERS, ('server', 'http', 'workers'), 'not converted; see worker_threads and max_blocking_threads')

        self.top['io_timeout_seconds'] = 30
        self.top['max_snapshot_bytes'] = 4 * 1024 ** 3
        self.note(ADDED, ('io_timeout_seconds',), 'required by RIRRd; 30 seconds')
        self.note(ADDED, ('max_snapshot_bytes',), 'required by RIRRd; 4 GiB of uncompressed input')

    def sources(self):
        present, configured = self.take('sources')
        configured = configured if present and isinstance(configured, dict) else {}
        if present and not isinstance(configured, dict):
            self.note(UNSUPPORTED, ('sources',), 'the value has an unexpected form')
        self.used.discard(('sources',))
        if not configured:
            raise ConversionError('the input configures no sources, and RIRRd requires at least one')
        names = []
        for name, details in configured.items():
            if isinstance(name, str) and SOURCE_NAME.fullmatch(name) and isinstance(details, (dict, type(None))):
                names.append(name)
            else:
                self.used.add(('sources', name))
                self.note(UNSUPPORTED, ('sources', name), 'not a usable source name or mapping; the source was left out')
        if not names:
            raise ConversionError('no configured source has a usable name')

        present, default = self.take('sources_default')
        default = default if present and isinstance(default, list) else []
        if present and not isinstance(default, list):
            self.note(UNSUPPORTED, ('sources_default',), 'the value has an unexpected form')

        aliases = {}
        present, configured_aliases = self.take('source_aliases')
        if present and isinstance(configured_aliases, dict):
            for alias, members in configured_aliases.items():
                path = ('source_aliases', alias)
                if not (isinstance(alias, str) and SOURCE_NAME.fullmatch(alias) and isinstance(members, list)):
                    self.note(UNSUPPORTED, path, 'not a usable alias; left out')
                    continue
                kept = [member for member in members if member in names]
                if len(kept) != len(members):
                    self.note(UNSUPPORTED, path, 'members which are not configured sources, such as the RPKI '
                              'pseudo source, were left out')
                aliases[alias] = kept
                self.note(CONVERTED, path, 'source_aliases')
        elif present and configured_aliases is not None:
            self.note(UNSUPPORTED, ('source_aliases',), 'the value has an unexpected form')

        ordered = list(dict.fromkeys(name for name in default if name in names))
        ordered += [name for name in names if name not in ordered]
        self.top['sources'] = ordered
        if default:
            kept = [name for name in default if isinstance(name, str) and (name in names or name in aliases)]
            if kept:
                self.top['sources_default'] = list(dict.fromkeys(kept))
            self.note(CONVERTED, ('sources_default',), 'sources_default')
            if any(not isinstance(name, str) or (name not in names and name not in aliases) for name in default):
                self.note(UNSUPPORTED, ('sources_default',), 'entries which are not sources, such as the RPKI '
                          'pseudo source, were left out')
        if aliases:
            self.tables['source_aliases'] = aliases

        self.authoritative = [name for name in ordered if self.peek(name, 'authoritative') is True]
        for name in ordered:
            self.source(name)
        if self.authoritative:
            self.top['authoritative_sources'] = self.authoritative
        mirrors = len(self.tables.get('nrtm3_sync', {})) + len(self.tables.get('nrtm4_sync', {}))
        if mirrors > 16:
            self.note(UNSUPPORTED, ('sources',), 'RIRRd schedules at most 16 mirrors; remove some tables before use')

    def peek(self, source, key):
        return (self.irrd['sources'][source] or {}).get(key)

    def source(self, name):
        base = ('sources', name)
        if not self.irrd['sources'][name]:
            self.used.add(base)
            self.note(CONVERTED, base, 'sources')
            return
        state = {'authoritative': name in self.authoritative, 'filtered': False, 'v4': False}

        def authoritative(path, value):
            boolean(value)
            if value:
                self.note(CONVERTED, path, 'authoritative_sources')
                self.note(MANUAL, path, 'submissions are off until http_authoritative_updates, signed mail or '
                          'the account portal is set up; http_partial_submissions accepts part of one, as IRRd does')
            else:
                self.note(UNNEEDED, path, 'the default')
        self.setting((*base, 'authoritative'), authoritative)
        self.mirror(name, base, state)
        self.filters(name, base, state)
        self.serving(name, base, state)
        self.exports(name, base)
        # The keys are not copied, and the directory of IRRd cannot be continued.
        for key, text in (
                ('nrtm4_server_private_key', 'write a P-256 key as PKCS#8 PEM to a file of mode 0600 yourself and set '
                 'nrtm4_publish.private_key to its path'),
                ('nrtm4_server_private_key_next', 'as nrtm4_server_private_key, for nrtm4_publish.next_private_key'),
                ('nrtm4_server_local_path', 'set nrtm4_publish.directory to a new empty directory and serve public/ '
                 'inside it; clients start a new session'),
                ('nrtm4_server_snapshot_frequency', 'becomes nrtm4_publish.snapshot_interval_seconds, 3600 to 86400')):
            self.fixed(MANUAL, (*base, key), text + '; see docs/operations/NRTMV4_PUBLISHER.md')
        for key in ('nrtm_query_serial_range_limit', 'nrtm_query_serial_days_limit', 'nrtm_response_header',
                    'nrtm_dummified_attributes', 'nrtm_dummified_object_classes', 'nrtm_dummified_remarks'):
            self.fixed(UNSUPPORTED, (*base, key), 'NRTM and exports cannot be adjusted this way')
        self.fixed(UNSUPPORTED, (*base, 'nrtm3_client_timeout'), 'mirror polls use io_timeout_seconds')

        def preference(path, value):
            self.tables.setdefault('route_object_preference', {})[name] = integer(value, -2**31, 2**31 - 1)
            self.note(CONVERTED, path, 'route_object_preference')
        self.setting((*base, 'route_object_preference'), preference)
        self.flag((*base, 'suspension_enabled'),
                  (MANUAL, 'start the server with --suspension-hash-file and a new private bcrypt hash file'))
        self.flag((*base, 'strict_import_keycert_objects'), (UNSUPPORTED, 'there is no such import mode'))
        self.flag((*base, 'authoritative_non_strict_mode_dangerous'), (UNSUPPORTED, 'validation is always strict'))
        self.flag((*base, 'authoritative_retain_last_modified'),
                  (UNSUPPORTED, 'a submitted last-modified line is dropped'))

    def exports(self, name, base):
        table = {}

        def destination(key):
            def handler(path, value):
                if not isinstance(value, str) or not value.startswith('/'):
                    raise ConversionError('RIRRd needs an absolute path')
                quote(value)
                table[key] = value
                self.note(CONVERTED, path, f'exports.{key}')
                self.note(MANUAL, path, 'this directory must already exist and be writable by the RIRRd user, '
                          'or RIRRd will not start')
                if key == 'destination_unfiltered':
                    self.note(DIFFERS, path, 'files are mode 0640 rather than 0644; the directory must be '
                              'outside every filtered export directory')
            return handler
        self.setting((*base, 'export_destination'), destination('destination'))
        self.setting((*base, 'export_destination_unfiltered'), destination('destination_unfiltered'))
        if not table:
            self.fixed(UNNEEDED, (*base, 'export_timer'), 'no export destination is converted')
            return
        table['interval_seconds'] = 3600

        def timer(path, value):
            table['interval_seconds'] = integer(value, 1, 604800)
            self.note(CONVERTED, path, 'exports.interval_seconds')
        self.setting((*base, 'export_timer'), timer)
        self.tables.setdefault('exports', {})[name] = table

    def mirror(self, name, base, state):
        def interval(default, longest=86400):
            seconds = [default]

            def handler(path, value):
                seconds[0] = integer(value, 1, longest)
                self.note(CONVERTED, path, 'interval_seconds')
            self.setting((*base, 'import_timer'), handler)
            return seconds[0]

        def v4(path, url):
            state['v4'] = True
            parts = urlsplit(url)
            if parts.scheme != 'https' or not parts.hostname or '@' in parts.netloc or parts.query \
                    or parts.fragment or any(c.isspace() or not c.isprintable() for c in url):
                raise ConversionError('RIRRd mirrors NRTMv4 over HTTPS URLs without credentials or query only')
            if state['authoritative']:
                raise ConversionError('an authoritative source cannot mirror')
            table = {'notification_url': url, 'interval_seconds': interval(60)}

            def key(key_path, pem):
                if 'PUBLIC KEY' not in pem or 'PRIVATE' in pem:
                    raise ConversionError('not a PEM public key')
                self.key_files[name] = pem.strip() + '\n'
                table['public_key'] = name
                self.note(CONVERTED, key_path, 'public_key file beside the output')
            self.setting((*base, 'nrtm4_client_initial_public_key'), key)
            self.tables.setdefault('nrtm4_sync', {})[name] = table
            self.note(CONVERTED, path, 'nrtm4_sync')
        self.setting((*base, 'nrtm4_client_notification_file_url'), v4)
        self.fixed(UNNEEDED, (*base, 'nrtm4_client_initial_public_key'), 'no NRTMv4 client is configured')

        def v3(path, host):
            if state['authoritative']:
                raise ConversionError('an authoritative source cannot mirror')
            host = str(host).strip()
            try:
                ip = ipaddress.ip_address(host)
                if ip.is_unspecified:
                    raise ConversionError('not a peer address')
            except ValueError:
                if not HOST_NAME.fullmatch(host):
                    raise ConversionError('neither an IP address nor a host name') from None
                ip = None
            port = [43]

            def set_port(port_path, value):
                port[0] = integer(value, 1, 65535)
                self.note(CONVERTED, port_path, 'endpoint')
            self.setting((*base, 'nrtm_port'), set_port)
            self.tables.setdefault('nrtm3_sync', {})[name] = {
                'endpoint': address(str(ip), port[0]) if ip else f'{host}:{port[0]}', 'interval_seconds': interval(300)}
            self.note(CONVERTED, path, 'nrtm3_sync')
        self.setting((*base, 'nrtm_host'), v3)
        self.fixed(UNNEEDED, (*base, 'nrtm_port'), 'no nrtm_host is configured')
        self.imports(name, base, state, interval)
        self.fixed(UNNEEDED, (*base, 'import_timer'), 'nothing is imported or mirrored on a timer')

    def imports(self, name, base, state, interval):
        mirror = self.tables.get('nrtm3_sync', {}).get(name)
        load = 'load the first snapshot with "import snapshot"'
        if state['authoritative'] or state['v4']:
            kind, text = (UNNEEDED, 'an NRTMv4 mirror loads its own snapshot') if state['v4'] else (
                MANUAL, load + ' --authoritative-restore')
            for key in ('import_source', 'import_serial_source'):
                self.fixed(kind, (*base, key), text)
            return
        if mirror:
            load += f' and set nrtm3_sync.{name}.base_serial to its serial'

        def urls(value):
            found = [value] if isinstance(value, str) else list(value)
            for i, url in enumerate(found):  # RIRRd compares schemes in lower case.
                scheme, colon, rest = url.partition(':')
                found[i] = url = scheme.lower() + colon + rest
                parts = urlsplit(url)
                plain = not any(c.isspace() or not c.isprintable() for c in url) and '\\' not in url
                remote = parts.scheme in ('https', 'http', 'ftp') and parts.hostname and '@' not in parts.netloc \
                    and not parts.fragment
                if parts.scheme == 'ftp':  # As source_fetch/ftp.rs: one file, and no way to add a command.
                    remote = remote and not parts.query and '%' not in parts.path and parts.path.isascii() \
                        and all(part not in ('', '.', '..') for part in parts.path[1:].split('/'))
                file = url.startswith('file:///') and not set(url) & set('%?#')
                if not plain or not (remote or file):
                    return None
            return found if 1 <= len(found) <= 64 else None

        serial = self.peek(name, 'import_serial_source') if mirror else None
        data, serials = urls(self.peek(name, 'import_source') or []), urls(serial or [])
        if data and (not mirror or (serials and len(serials) == 1)):
            table = {'urls': data}
            if any(url.startswith(('http:', 'ftp:')) for url in data + (serials or [])):
                table['allow_plaintext'] = True
                self.note(MANUAL, (*base, 'import_source'), 'HTTP and FTP authenticate neither server nor data; use '
                          'https:// if the registry offers it')
            if mirror:
                table['serial_url'] = serials[0]
                self.fixed(CONVERTED, (*base, 'import_serial_source'), 'imports.serial_url')
            else:
                table['interval_seconds'] = interval(3600, 604800)
            self.tables.setdefault('imports', {})[name] = table
            self.fixed(CONVERTED, (*base, 'import_source'), 'imports.urls')
            self.note(MANUAL, (*base, 'import_source'), 'imports need a compact database; RIRRd creates one if the file is '
                      'missing')
        elif mirror and not self.peek(name, 'import_source'):
            self.note(MANUAL, (*base, 'nrtm_host'), load)
        self.fixed(MANUAL, (*base, 'import_source'), 'RIRRd imports https://, http://, ftp:// and file:/// URLs without credentials'
                   + (' with an import_serial_source' if mirror else '') + ' only; change it, or ' + load)
        self.fixed(MANUAL if mirror else UNNEEDED, (*base, 'import_serial_source'),
                   'left out with import_source' if mirror else 'a source without NRTM keeps no serial')

    def filters(self, name, base, state):
        def classes(path, value):
            wanted = [value] if isinstance(value, str) else value
            wanted = sorted({item.strip().lower() for item in wanted})
            table = self.tables.get('nrtm3_sync', {}).get(name) or self.tables.get('imports', {}).get(name)
            if not wanted:
                self.note(UNNEEDED, path, 'empty')
                return
            state['filtered'] = True
            if not set(wanted) <= CLASSES:
                raise ConversionError('names an unknown object class')
            if table is None:
                raise ConversionError('class filters apply to NRTMv3 mirrors and scheduled imports only')
            table['object_class_filter'] = wanted
            self.note(CONVERTED, path, 'object_class_filter')
        self.setting((*base, 'object_class_filter'), classes)

        def excluded(table_key, converted):
            def handler(path, value):
                if boolean(value):
                    converted(path)
                else:
                    self.note(UNNEEDED, path, 'the default')
            self.setting((*base, table_key), handler)

        def rpki(path):
            self.rpki_excluded.append(name)
            self.note(CONVERTED, path, 'rpki_excluded_sources')

        def scope(path):
            self.scope_excluded.append(name)
            self.note(CONVERTED, path, 'query_scope.exempt_sources')
        excluded('rpki_excluded', rpki)
        excluded('scopefilter_excluded', scope)

    def serving(self, name, base, state):
        keep = self.peek(name, 'keep_journal') is True
        self.flag((*base, 'keep_journal'),
                  (DIFFERS, 'the journal keeps the latest 4096 operations of a source'),
                  (UNNEEDED, 'no NRTMv3 access is converted without a journal'))

        def serve(path, list_name):
            entries, _ = self.access_list(path, list_name)
            if not keep:
                self.note(UNNEEDED, path, 'IRRd serves no NRTM without keep_journal')
            elif not entries:
                self.note(UNNEEDED, path, 'no usable entry; nobody may mirror, as when unset')
            elif len(entries) > 256:
                raise ConversionError('NRTMv3 export allows at most 256 entries per source')
            elif state['filtered'] or state['v4']:
                raise ConversionError('a filtered or NRTMv4 mirror cannot serve NRTMv3')
            else:
                self.tables.setdefault('nrtm3_serve', {})[name] = entries
                self.note(CONVERTED, path, 'nrtm3_serve')
                if state['authoritative']:
                    self.note(MANUAL, path, 'IRRd also grants GraphQL journal queries to this list; '
                              'see graphql_journal_sources')
        self.setting((*base, 'nrtm_access_list'), serve)

        def unfiltered(path, list_name):
            self.access_list(path, list_name)
            raise ConversionError('password hashes are never served; move authoritative data with a snapshot')
        self.setting((*base, 'nrtm_access_list_unfiltered'), unfiltered)

    def rpki(self):
        present, source = self.take('rpki', 'roa_source')
        path = ('rpki', 'roa_source')
        if not present:
            source = 'https://rpki.gin.ntt.net/api/export.json'
            self.note(ADDED, path, "unset, so IRRd's default source and RPKI-aware mode apply")
        table = {}
        if source is None:
            self.note(UNNEEDED, path, 'RPKI-aware mode is disabled')
        else:
            try:
                parts = urlsplit(source)
                if parts.scheme == 'https' and parts.hostname and '@' not in parts.netloc:
                    table = {'export': self.rpki_export, 'roa_url': source}
                    self.note(MANUAL, path, 'run "rpki refresh" from a timer; the server only reads its export file')
                elif parts.scheme == 'file' and parts.path.endswith('.json'):
                    table = {'export': unquote(parts.path)}
                else:
                    raise ConversionError('use an HTTPS URL without credentials or a local .json file')
                if present:
                    self.note(CONVERTED, path, 'rpki')
            except ConversionError as error:
                self.note(UNSUPPORTED, path, str(error))
            except (TypeError, ValueError, AttributeError):
                self.note(UNSUPPORTED, path, 'the value has an unexpected form')

        def slurm(p, value):
            parts = urlsplit(value)
            if parts.scheme != 'file' or not parts.path or not table:
                raise ConversionError('only a local file:// SLURM file can be configured, with a usable roa_source')
            table['slurm'] = unquote(parts.path)
            self.note(CONVERTED, p, 'rpki.slurm')
        self.setting(('rpki', 'slurm_source'), slurm)
        self.fixed(MANUAL, ('rpki', 'roa_import_timer'), 'set the interval of the "rpki refresh" timer')
        self.fixed(UNSUPPORTED, ('rpki', 'pseudo_irr_remarks'), 'there are no RPKI pseudo objects')
        notify = (self.irrd.get('rpki') or {}).get('notify_invalid_enabled') is True
        self.flag(('rpki', 'notify_invalid_enabled'), (UNSUPPORTED, 'no invalid route notifications are sent'))
        for key in ('notify_invalid_subject', 'notify_invalid_header'):
            self.fixed(UNSUPPORTED if notify else UNNEEDED, ('rpki', key), 'no invalid route notifications are sent')
        if not table:
            if self.rpki_excluded:
                self.note(UNNEEDED, ('sources',), 'rpki_excluded has no effect without RPKI')
            return
        self.tables['rpki'] = table
        self.top['rpki_rov_filter'] = True
        self.note(ADDED, ('rpki_rov_filter',), 'IRRd hides RPKI invalid routes from queries')
        if self.rpki_excluded:
            self.top['rpki_excluded_sources'] = self.rpki_excluded
        checked = [name for name in self.authoritative if name not in self.rpki_excluded]
        if checked:
            self.top['authoritative_rpki_sources'] = checked
            self.note(ADDED, ('authoritative_rpki_sources',), 'IRRd refuses invalid routes in authoritative sources')

    def scope(self):
        lists = {}
        for key in ('prefixes', 'asns'):
            def handler(path, value, key=key):
                if not isinstance(value, list):
                    raise ConversionError('expected a list')
                if value:
                    lists[key] = [str(item).strip() for item in value]
                    self.note(CONVERTED, path, 'query_scope and authoritative_scope')
                else:
                    self.note(UNNEEDED, path, 'empty')
            self.setting(('scopefilter', key), handler)
        if not lists:
            return
        query = dict(lists)
        if self.scope_excluded:
            query['exempt_sources'] = self.scope_excluded
        self.tables['query_scope'] = query
        if self.authoritative:
            submission = dict(lists)
            exempt = [name for name in self.scope_excluded if name in self.authoritative]
            if exempt:
                submission['exempt_sources'] = exempt
            self.tables['authoritative_scope'] = submission

    def auth(self):
        self.fixed(MANUAL, ('auth', 'override_password'), 'put a new bcrypt hash in a private file and pass '
                   '--authoritative-override-hash-file')
        self.fixed(MANUAL, ('auth', 'gnupg_keyring'), 'no keyring is read; configure pgpkey_auth or '
                   'signed_cli_delegations')
        self.flag(('auth', 'authenticate_parents_route_creation'),
                  (UNNEEDED, 'RIRRd always checks parent maintainers'),
                  (UNSUPPORTED, 'parent authentication cannot be switched off'))
        self.flag(('auth', 'irrd_internal_migration_enabled'), (UNSUPPORTED, 'IRRd web accounts are not migrated'))
        self.fixed(UNSUPPORTED, ('auth', 'webui_auth_failure_rate_limit'), 'account portal limits are fixed')

        present, rules = self.take('auth', 'set_creation')
        if present and isinstance(rules, dict):
            self.used.discard(('auth', 'set_creation'))
            for name, rule in rules.items():
                for key, wanted in (('prefix_required', True), ('autnum_authentication', 'required')):
                    def handler(path, value, wanted=wanted):
                        if str(value).lower() == str(wanted).lower():
                            self.note(UNNEEDED, path, 'RIRRd already behaves this way')
                        else:
                            raise ConversionError('new sets always need an AS number prefix and the '
                                                  "authorisation of that aut-num")
                    self.setting(('auth', 'set_creation', name, key), handler)
        elif present:
            self.note(UNSUPPORTED, ('auth', 'set_creation'), 'the value has an unexpected form')
        elif self.authoritative:
            self.note(DIFFERS, ('auth', 'set_creation'), "IRRd's default is opportunistic aut-num authentication; "
                      'RIRRd requires it')

        # Both schemes are weak, so only an explicit setting turns them on.
        hashers = {'crypt-pw': 'disabled', 'md5-pw': 'disabled'} if self.authoritative else {}

        def hasher(path, value):
            kind, mode = path[-1], str(value).lower()
            if mode not in ('enabled', 'legacy', 'disabled'):
                raise ConversionError('the value has an unexpected form')
            if kind == 'bcrypt-pw':
                if mode != 'enabled':
                    raise ConversionError('BCRYPT-PW is always enabled')
                self.note(UNNEEDED, path, 'RIRRd already behaves this way')
            elif self.authoritative:
                hashers[kind] = mode
                self.note(CONVERTED, path, f'password_hashers.{kind}')
            else:
                self.note(UNNEEDED, path, 'no source is authoritative')
        for kind in ('crypt-pw', 'md5-pw', 'bcrypt-pw'):
            path = ('auth', 'password_hashers', kind)
            if not self.setting(path, hasher) and kind in hashers:
                self.note(ADDED, ('password_hashers', kind), 'disabled, where IRRd verifies existing hashes; '
                          'set "legacy" if maintainers still use them')
        if hashers:
            self.tables['password_hashers'] = hashers

    def other(self):
        for key in ('from', 'smtp'):
            self.fixed(MANUAL, ('email', key), 'give it to the "mail-deliver" command; only a loopback relay is used')
        for key in ('footer', 'recipient_override', 'notification_header'):
            self.fixed(UNSUPPORTED, ('email', key), 'notification text and recipients are fixed')

        def level(path, value):
            levels = {'DEBUG': 'debug', 'INFO': 'info', 'WARNING': 'warn', 'ERROR': 'error', 'CRITICAL': 'error'}
            self.top['log_level'] = levels[str(value)]
            self.note(DIFFERS if value == 'CRITICAL' else CONVERTED, path, 'log_level')
        self.setting(('log', 'level'), level)
        self.fixed(MANUAL, ('log', 'logfile_path'), 'logs go to standard error; capture them with the service manager')
        self.fixed(UNSUPPORTED, ('log', 'logging_config_path'), 'Python logging configuration does not apply')
        self.fixed(UNNEEDED, ('route_object_preference', 'update_timer'), 'preference applies at query time')
        self.flag(('compatibility', 'inetnum_search_disabled'),
                  (DIFFERS, 'inetnum objects are always searched'))
        self.compatibility()

    def compatibility(self):
        # IRRd refuses ASDOT unless enabled, while RIRRd accepts it unless disabled.
        table = self.tables['compatibility'] = {'asdot_queries': False}
        present = []

        def asdot(path, value):
            present.append(path)
            table['asdot_queries'] = boolean(value)
            self.note(CONVERTED, path, 'compatibility.asdot_queries')

        def ipv4_only(path, value):
            if boolean(value):
                table['ipv4_only_route_set_members'] = True
                self.note(CONVERTED, path, 'compatibility.ipv4_only_route_set_members')
            else:
                self.note(UNNEEDED, path, 'RIRRd already behaves this way')
        self.setting(('compatibility', 'asdot_queries'), asdot)
        self.setting(('compatibility', 'ipv4_only_route_set_members'), ipv4_only)
        if not present:
            self.note(ADDED, ('compatibility', 'asdot_queries'), 'false, as IRRd behaves when unset')

    def convert(self):
        self.rpki_excluded, self.scope_excluded, self.authoritative = [], [], []
        self.general()
        self.servers()
        self.sources()
        self.rpki()
        self.scope()
        self.auth()
        self.other()
        present, lists = self.take('access_lists')
        if present and isinstance(lists, dict):
            for name in lists:
                path = ('access_lists', name)
                if name in self.used_lists:
                    self.note(CONVERTED, path, 'inlined where it is referenced')
                else:
                    self.note(UNNEEDED, path, 'nothing refers to this list')
        elif present and lists is not None:
            self.note(UNSUPPORTED, ('access_lists',), 'the value has an unexpected form')
        self.leftovers()

    def render_report(self):
        lines = []
        for kind, heading in HEADINGS.items():
            entries = list(dict.fromkeys((path, text) for k, path, text in self.report if k == kind))
            if entries:
                lines.append(f'{heading} ({len(entries)}):')
                lines.extend(f'  {path}: {text}' for path, text in entries)
        return '\n'.join(lines)

    def unsupported(self):
        return sum(kind == UNSUPPORTED for kind, _, _ in self.report)


def integer(value, low, high):
    if isinstance(value, bool) or not re.fullmatch(r'\s*-?\d{1,19}\s*', str(value)):
        raise ConversionError('expected a whole number')
    number = int(value)
    if not low <= number <= high:
        raise ConversionError(f'RIRRd accepts {low} to {high}')
    return number


def boolean(value):
    if not isinstance(value, bool):
        raise ConversionError('expected true or false')
    return value


def address(host, port):
    return f'[{host}]:{port}' if ':' in host else f'{host}:{port}'


def quote(value):
    if isinstance(value, bool):
        return 'true' if value else 'false'
    if isinstance(value, int):
        return str(value)
    if isinstance(value, list):
        return '[' + ', '.join(quote(item) for item in value) + ']'
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ConversionError('a setting holds control characters')
    return json.dumps(value, ensure_ascii=False)


def key_name(key):
    return key if re.fullmatch(r'[A-Za-z0-9_-]+', key) else quote(key)


def render_toml(top, tables):
    lines = ['# Converted from irrd.yaml. Review the conversion report before use.']
    lines += [f'{key} = {quote(value)}' for key, value in top.items()]
    for name, table in tables.items():
        nested = {key: value for key, value in table.items() if isinstance(value, dict)}
        plain = {key: value for key, value in table.items() if not isinstance(value, dict)}
        if plain:
            lines += ['', f'[{name}]']
            lines += [f'{key_name(key)} = {quote(value)}' for key, value in plain.items()]
        for child, values in nested.items():
            lines += ['', f'[{name}.{key_name(child)}]']
            lines += [f'{key_name(key)} = {quote(value)}' for key, value in values.items()]
    return '\n'.join(lines) + '\n'


def create(path, text):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
    with os.fdopen(descriptor, 'w', encoding='utf-8') as stream:
        stream.write(text)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('input', type=Path, help='irrd.yaml')
    parser.add_argument('-o', '--output', type=Path, required=True, help='new TOML file; never overwritten')
    parser.add_argument('--database', default='irrd.redb', help='database path to write (default: %(default)s)')
    parser.add_argument('--rpki-export', default='/var/lib/rirrd/rpki/export.json',
                        help='export file for a downloaded ROA source (default: %(default)s)')
    parser.add_argument('--allow-unsupported', action='store_true',
                        help='write the file although unsupported settings remain')
    args = parser.parse_args(argv)
    try:
        converter = Converter(load_yaml(args.input), args.database, args.rpki_export)
        converter.convert()
        key_paths = {name: args.output.with_name(f'{args.output.name}.{name}.nrtm4.pem')
                     for name in converter.key_files}
        for name, path in key_paths.items():
            converter.tables['nrtm4_sync'][name]['public_key'] = path.name
        text = render_toml(converter.top, converter.tables)
        print(converter.render_report())
        if converter.unsupported() and not args.allow_unsupported:
            print(f'Nothing written: {converter.unsupported()} unsupported entries. '
                  'Review them and pass --allow-unsupported.', file=sys.stderr)
            return 1
        outputs = [args.output, *key_paths.values()]
        if any(os.path.lexists(path) for path in outputs):
            raise ConversionError('an output file already exists; nothing was overwritten')
        for name, path in key_paths.items():
            create(path, converter.key_files[name])
        create(args.output, text)
    except ConversionError as error:
        print(f'error: {error}', file=sys.stderr)
        return 2
    except OSError as error:
        print(f'error: cannot write the output ({type(error).__name__})', file=sys.stderr)
        return 2
    except Exception as error:  # A traceback could quote the input.
        print(f'error: conversion failed ({type(error).__name__})', file=sys.stderr)
        return 2
    print(f'Written. Check it with: rust-irrd --config {args.output} config check', file=sys.stderr)
    return 0


if __name__ == '__main__':
    sys.exit(main())
