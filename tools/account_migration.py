#!/usr/bin/env python3
"""Produce a private re-enrollment review from a read-only IRRd PostgreSQL snapshot.

No RIRRd account, privilege, password, token or notification is created.
Use a dedicated libpq service, a trusted offline source and a protected directory.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import time

SUPPORTED = ('4.5.4', '4.5.6')
MAX_ROWS = 50_000
MAX_BYTES = 32 << 20

# Credentials are reduced to presence flags in the database itself. An API
# token row's internal primary key is distinct from its bearer UUID.
COUNTS = """
SELECT (SELECT count(*) FROM public.auth_user) AS users,
       (SELECT count(*) FROM public.auth_mntner) AS maintainers,
       (SELECT count(*) FROM public.auth_permission) AS permissions,
       (SELECT count(*) FROM public.auth_api_token) AS tokens,
       (SELECT count(*) FROM public.auth_webauthn) AS webauthn,
       (SELECT count(*) FROM public.auth_webauthn w
        WHERE NOT EXISTS (SELECT 1 FROM public.auth_user u WHERE u.pk = w.user_id))
        AS unlinked_webauthn
"""
USERS = """
SELECT u.pk::text AS id, u.active, u.override AS historical_override,
       coalesce(u.totp_secret <> '', false) AS had_totp,
       coalesce(btrim(u.email) <> '', false) AS email_present,
       CASE WHEN %s AND octet_length(u.email) <= 254 THEN u.email END AS contact_email,
       CASE WHEN %s AND octet_length(u.name) <= 256 THEN u.name END AS display_name,
       (SELECT count(*) FROM public.auth_webauthn w WHERE w.user_id=u.pk) AS webauthn_keys
FROM public.auth_user u ORDER BY u.pk
"""
MAINTAINERS = """
SELECT m.pk::text AS id,
       CASE WHEN octet_length(m.rpsl_mntner_source) <= 64 THEN m.rpsl_mntner_source END AS source,
       CASE WHEN octet_length(m.rpsl_mntner_pk) <= 128 THEN m.rpsl_mntner_pk END AS maintainer,
       m.migration_token IS NOT NULL AS pending,
       EXISTS (SELECT 1 FROM public.rpsl_objects o WHERE o.pk=m.rpsl_mntner_obj_id
               AND o.object_class='mntner' AND o.source=m.rpsl_mntner_source
               AND o.rpsl_pk=m.rpsl_mntner_pk) AS identity_matches
FROM public.auth_mntner m ORDER BY m.pk
"""
PERMISSIONS = """
SELECT p.pk::text AS id, p.user_id::text AS user_id, p.mntner_id::text AS maintainer_id,
       p.user_management
FROM public.auth_permission p ORDER BY p.pk
"""
TOKENS = """
SELECT a.pk::text AS record_id, a.creator_id::text AS creator_id,
       a.mntner_id::text AS maintainer_id, a.enabled_webapi, a.enabled_email,
       coalesce(btrim(a.ip_restriction) <> '', false) AS had_ip_restriction
FROM public.auth_api_token a ORDER BY a.pk
"""


class ExportError(Exception):
    """Fixed operator-facing diagnostics without driver or row data."""


def require(ok, reason):
    if not ok:
        raise ExportError(reason)


def snapshot(connection, include_contacts):
    from psycopg2.extras import RealDictCursor

    connection.set_session(readonly=True, isolation_level='REPEATABLE READ', autocommit=False)
    try:
        with connection.cursor(cursor_factory=RealDictCursor) as cursor:
            cursor.execute("SET LOCAL search_path = pg_catalog")
            cursor.execute("SET LOCAL statement_timeout = '30s'")
            cursor.execute("SET LOCAL lock_timeout = '3s'")
            cursor.execute("""SELECT current_setting('transaction_read_only') AS ro,
                              current_setting('transaction_isolation') AS isolation,
                              transaction_timestamp() AS captured""")
            control = cursor.fetchone()
            require(control['ro'] == 'on' and control['isolation'] == 'repeatable read',
                    'Read-only repeatable read is required')
            cursor.execute(COUNTS)
            counts = dict(cursor.fetchone())
            require(sum(counts[k] for k in ('users', 'maintainers', 'permissions', 'tokens',
                                             'webauthn')) <= MAX_ROWS, 'Snapshot exceeds row limit')
            rows = {}
            for key, query in [('users', USERS), ('maintainers', MAINTAINERS),
                               ('permissions', PERMISSIONS), ('tokens', TOKENS)]:
                params = (include_contacts, include_contacts) if key == 'users' else ()
                cursor.execute(query, params)
                rows[key] = [dict(item) for item in cursor]
                require(len(rows[key]) == counts[key], 'Inconsistent inventory')
            require(sum(row['webauthn_keys'] for row in rows['users'])
                    + counts['unlinked_webauthn'] == counts['webauthn'],
                    'WebAuthn inventory differs from source')
            return control['captured'].isoformat(), counts, rows
    finally:
        connection.rollback()


def permission_disposition(user, link):
    if user is None or link is None:
        return 'hold_missing_relation'
    if not user['active']:
        return 'hold_inactive_user'
    if link['pending']:
        return 'hold_pending_migration'
    if not link['identity_matches'] or not link['source'] or not link['maintainer']:
        return 'hold_mismatched_maintainer'
    if user['historical_override']:
        return 'hold_privileged_user'
    return 'review_after_reenrollment_and_maintainer_proof'


def review(version, captured, counts, rows, contacts):
    require(version in SUPPORTED, 'Unsupported IRRd release')
    users = {row['id']: row for row in rows['users']}
    links = {row['id']: row for row in rows['maintainers']}
    require(len(users) == counts['users'] and len(links) == counts['maintainers'],
            'Duplicate account or maintainer identities')
    for row in users.values():
        if not contacts:
            row.pop('contact_email')
            row.pop('display_name')
        else:
            for field in ('contact_email', 'display_name'):
                value = row[field]
                if value and not value.isprintable():
                    row[field] = None
        # Neither release has an independent verified-mail stamp. Do not
        # infer possession of a mailbox from activation or an MFA setting.
        row['email_verification'] = 'verify_again' if row['email_present'] else 'unavailable'
        row['mfa_review'] = 'replace_prior_factors' if row['had_totp'] or row['webauthn_keys'] else 'enroll_new_factors'
        row['disposition'] = ('hold_inactive' if not row['active'] else 'hold_privileged'
                              if row['historical_override'] else 'review_identity')
    for row in links.values():
        row['disposition'] = ('cancel_or_resolve_pending' if row['pending'] else
                              'review_identity_and_prove_again' if row['identity_matches']
                              and row['source'] and row['maintainer'] else 'hold_mismatch')
    for item in rows['permissions']:
        item['disposition'] = permission_disposition(users.get(item['user_id']),
                                                     links.get(item['maintainer_id']))
        item['legacy_role'] = 'user_management' if item['user_management'] else 'updates'
    for item in rows['tokens']:
        item['disposition'] = 'revoke_and_rotate_after_review'
        item['missing_relation'] = item['creator_id'] not in users or item['maintainer_id'] not in links
    total = {
        'inactive_users': sum(not u['active'] for u in users.values()),
        'historical_overrides': sum(u['historical_override'] for u in users.values()),
        'email_present': sum(u['email_present'] for u in users.values()),
        'verified_addresses_transferred': 0,
        'users_with_totp': sum(u['had_totp'] for u in users.values()),
        'users_with_webauthn': sum(bool(u['webauthn_keys']) for u in users.values()),
        'pending_maintainers': sum(m['pending'] for m in links.values()),
        'management_permissions': sum(p['user_management'] for p in rows['permissions']),
        'permissions_held': sum(p['disposition'].startswith('hold_') for p in rows['permissions']),
        'tokens_to_revoke': len(rows['tokens']),
        'email_capable_tokens': sum(t['enabled_email'] for t in rows['tokens']),
        'restricted_tokens': sum(t['had_ip_restriction'] for t in rows['tokens']),
    }
    total['permissions_for_review'] = counts['permissions'] - total['permissions_held']
    return {'format': 'rirrd-reenrollment-review-v1', 'source_release': version,
            'snapshot_time': captured, 'contacts_included': contacts,
            'purpose': 'manual_review_only', 'credentials_transferred': 0,
            'grants_issued': 0, 'source_counts': counts, 'review_counts': total, **rows}


def private_directory(directory):
    require(os.name == 'posix', 'A private POSIX directory is required')
    meta = directory.lstat()
    require(stat.S_ISDIR(meta.st_mode) and stat.S_IMODE(meta.st_mode) == 0o700
            and meta.st_uid == os.geteuid(), 'Use a dedicated owned mode 0700 directory')
    require(not any((p / '.git').exists() for p in directory.resolve().parents)
            and not (directory / '.git').exists(), 'Use a private directory outside the checkout')
    return directory


def private_parent(target):
    directory = private_directory(target.parent)
    require(not target.exists() and not target.is_symlink(), 'Destination must be new')
    return directory


def save(target, report):
    directory = private_parent(target)
    content = (json.dumps(report, ensure_ascii=True, allow_nan=False, indent=2, sort_keys=True) + '\n').encode()
    require(len(content) <= MAX_BYTES, 'Review manifest exceeds byte limit')
    with tempfile.NamedTemporaryFile(dir=directory) as tmp:
        os.fchmod(tmp.fileno(), 0o600)
        tmp.write(content)
        tmp.flush()
        os.fsync(tmp.fileno())
        os.link(tmp.name, target)  # Atomic, fails rather than overwriting an existing manifest.
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    return hashlib.sha256(content).hexdigest()


def export_main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--service', required=True, help='Dedicated libpq service for the offline snapshot')
    parser.add_argument('--release', required=True, choices=SUPPORTED)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--include-contacts', action='store_true',
                        help='Include unverified legacy email and display name in the private file')
    args = parser.parse_args()
    try:
        import psycopg2
        require(re.fullmatch(r'[A-Za-z0-9_.-]{1,63}', args.service), 'Invalid service name')
        private_parent(args.output)
        connection = psycopg2.connect(service=args.service, connect_timeout=5,
                                      options='-c default_transaction_read_only=on -c search_path=pg_catalog')
        try:
            captured, counts, rows = snapshot(connection, args.include_contacts)
        finally:
            connection.close()
        report = review(args.release, captured, counts, rows, args.include_contacts)
        checksum = save(args.output, report)
        print(json.dumps({'sha256': checksum, 'source_counts': counts,
                          'review_counts': report['review_counts']}, sort_keys=True))
    except ExportError as exc:
        raise SystemExit('Export refused. ' + str(exc)) from None
    except ImportError:
        raise SystemExit('Export requires psycopg2 in the local Python environment.') from None
    except Exception:
        # Driver diagnostics can contain addresses, schema values or local paths.
        raise SystemExit('Export failed. Check the offline service, permissions and IRRd schema.') from None

# Offline comparison is deliberately independent of psycopg2, the server, the
# ACL file and the signing key. Only the administrator's redacted list is input.
CLASSES = set('as-block as-set aut-num domain filter-set inet-rtr inet6num inetnum irt '
              'organisation peering-set person role route route-set route6 rtr-set'.split())
ID = re.compile(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}')
OPERATOR = re.compile(r'[a-z0-9_-]{1,48}')
LIST = re.compile(rb'RIRRd-Account-v1\ninstance: ([\w-]{22})\nuser: ([a-z0-9_-]{1,48})\n'
                  rb'revision: (0|[1-9]\d{0,19})\nissued: ([1-9]\d{0,19})\n'
                  rb'nonce: ([\w-]{43})\n\n\{"action":"list"\}\n')


def read_private(path, limit):
    directory = private_directory(path.parent)
    parent = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        descriptor = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    finally:
        os.close(parent)
    with os.fdopen(descriptor, 'rb') as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode) and stat.S_IMODE(before.st_mode) == 0o600
                and before.st_uid == os.geteuid() and before.st_nlink == 1
                and 0 < before.st_size <= limit, 'Expected one bounded private input')
        data = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
        require(len(data) == before.st_size and before.st_ctime_ns == after.st_ctime_ns,
                'Input changed during review')
    return data


def unique(pairs):
    result = dict(pairs)
    require(len(pairs) == len(result), 'Duplicate JSON field')
    return result


def document(data):
    def invalid(_):
        raise ExportError('Unexpected numeric value')
    return json.loads(data.decode('utf-8'), object_pairs_hook=unique,
                      parse_float=invalid, parse_constant=invalid)


def fields(row, names):
    require(type(row) is dict and row.keys() == set(names.split()), 'Unrecognized record fields')


def rows(value, limit):
    require(type(value) is list and len(value) <= limit, 'Invalid collection or count')
    return value


def uint(value):
    return type(value) is int and 0 <= value < 2**64


def reference(value, length=22):
    require(type(value) is str and len(value) == length
            and re.fullmatch(r'[A-Za-z0-9_-]+', value)
            and base64.urlsafe_b64encode(base64.urlsafe_b64decode(value + '==')).rstrip(b'=')
            == value.encode('ascii'), 'Invalid operator reference')


def index(group, key):
    result = {}
    for row in group:
        require(row[key] not in result, 'Duplicate row identity')
        result[row[key]] = row
    return result


def inventory(manifest):
    """Recompute rather than trust eligibility labels in the official export."""
    counts = manifest['source_counts']
    keys = ('users', 'maintainers', 'permissions', 'tokens')
    fields(counts, 'users maintainers permissions tokens webauthn unlinked_webauthn')
    require(all(uint(n) for n in counts.values()) and
            sum(counts[k] for k in (*keys, 'webauthn')) <= MAX_ROWS, 'Invalid inventory size')
    attributes = {
        'users': 'id active historical_override had_totp email_present webauthn_keys',
        'maintainers': 'id source maintainer pending identity_matches',
        'permissions': 'id user_id maintainer_id user_management',
        'tokens': 'record_id creator_id maintainer_id enabled_webapi enabled_email had_ip_restriction',
    }
    original = {}
    for key in keys:
        original[key] = []
        for row in rows(manifest[key], counts[key]):
            item = {name: row[name] for name in attributes[key].split()}
            for name, value in item.items():
                if name in ('id', 'record_id'):
                    require(ID.fullmatch(value), 'Invalid legacy row identity')
                elif name.endswith('_id'):
                    require(value is None or ID.fullmatch(value), 'Invalid legacy relation')
                elif name in ('source', 'maintainer'):
                    require(value is None or type(value) is str, 'Invalid maintainer record')
                elif name == 'webauthn_keys':
                    require(uint(value), 'Invalid factor count')
                else:
                    require(type(value) is bool, 'Invalid inventory flag')
            if key == 'users':
                item.update(contact_email=None, display_name=None)
            original[key].append(item)
        require(len(original[key]) == counts[key], 'Missing inventory records')
    require(sum(user['webauthn_keys'] for user in original['users']) + counts['unlinked_webauthn']
            == counts['webauthn'], 'Invalid factor inventory')
    rebuilt = review(manifest['source_release'], manifest['snapshot_time'], counts, original, False)
    require(json.dumps(rebuilt, sort_keys=True) == json.dumps(manifest, sort_keys=True),
            'Use the unmodified contact-free review')
    return {key: index(original[key], 'record_id' if key == 'tokens' else 'id') for key in keys}


def check_scope(scope, now, parent=None, days=365):
    fields(scope, 'classes operations expires')
    require(uint(scope['expires']) and now < scope['expires'] <= now + days * 86400,
            'Expired or excessive approved duration')
    for name, allowed in [('classes', CLASSES), ('operations', {'create', 'modify', 'delete'})]:
        values = rows(scope[name], len(allowed))
        require(values and len(set(values)) == len(values) and set(values) <= allowed,
                'Invalid approved scope')
        if parent is not None:
            require(set(values) <= set(parent[name]) and scope['expires'] <= parent['expires'],
                    'Approved scope exceeds parent')
        scope[name] = sorted(values)


def decisions(legacy, plan, now):
    """Materialize only the reviewed *expectations*, never an importable ACL."""
    fields(plan, 'format review_sha256 instance administrator operators grants held_permissions '
                 'tokens retired_tokens')
    require(plan['format'] == 'rirrd-permission-map-v1', 'Unknown permission map')
    reference(plan['instance'])
    admin = plan['administrator']
    fields(admin, 'user key_digest')
    operators = index(rows(plan['operators'], 63), 'user_id')
    for operator in operators.values():
        fields(operator, 'user_id user key_digest')
        require(legacy['users'][operator['user_id']]['disposition'] == 'review_identity',
                'Ineligible legacy operator')
    people = [admin, *operators.values()]
    users = {}
    for person in people:
        name = person['user']
        reference(person['key_digest'], 43)
        require(OPERATOR.fullmatch(name) and name not in users, 'Duplicate or invalid operator')
        users[name] = dict(user=name, key_digest=person['key_digest'], disabled=False,
                           admin=person is admin)
    require(len({u['key_digest'] for u in people}) == len(users), 'Reused operator key')
    grants = index(rows(plan['grants'], 256), 'grant')
    linked = set()
    roots = set()
    fields_needed = 'grant user source maintainer parent serial scope'
    for identifier, grant in grants.items():
        fields(grant, fields_needed + ' permission_id')
        reference(identifier)
        require(uint(grant['serial']) and re.fullmatch('[A-Z0-9_-]{1,64}', grant['source'])
                and re.fullmatch('[A-Z][A-Z0-9_-]{0,126}[A-Z0-9]', grant['maintainer']),
                'Invalid source, maintainer or serial')
        pair = grant['source'], grant['maintainer']
        pid = grant['permission_id']
        parent = grant['parent']
        if pid is None:
            # Explicitly reviewed local administrator custody for delegated-only migrations.
            require(parent is None and grant['user'] == admin['user'], 'Invalid custodian')
        else:
            permission = legacy['permissions'][pid]
            require(permission['disposition'] == 'review_after_reenrollment_and_maintainer_proof'
                    and pid not in linked, 'Held or duplicated permission')
            link = legacy['maintainers'][permission['maintainer_id']]
            require(pair == (link['source'], link['maintainer'])
                    and grant['user'] == operators[permission['user_id']]['user'],
                    'Permission identity does not match the reviewed source and operator')
            require(parent is not None or permission['user_management'],
                    'An updates-only permission cannot confer delegation rights')
            linked.add(pid)
        if parent is None:
            require(pair not in roots, 'Duplicate direct link')
            roots.add(pair)
            check_scope(grant['scope'], now)
        else:
            owner = grants[parent]
            require(owner['parent'] is None and owner['user'] != grant['user']
                    and all(owner[k] == grant[k] for k in ('source', 'maintainer', 'serial')),
                    'Incorrect grant parent or binding')
            check_scope(grant['scope'], now, owner['scope'])
    children = {g['parent'] for g in grants.values()}
    require(all(g['permission_id'] is not None or key in children for key, g in grants.items()),
            'Unnecessary administrator custody')
    tokens = index(rows(plan['tokens'], 256), 'token_id')
    replaced = set()
    for identifier, token in tokens.items():
        fields(token, 'record_id grant token_id scope')
        reference(identifier)
        old = legacy['tokens'][token['record_id']]
        require(old['record_id'] not in replaced and old['enabled_webapi'] and not old['enabled_email']
                and not old['missing_relation'] and not old['had_ip_restriction'],
                'Ineligible legacy credential or repeated replacement')
        grant = grants[token['grant']]
        permission = legacy['permissions'][grant['permission_id']]
        require((old['creator_id'], old['maintainer_id']) ==
                (permission['user_id'], permission['maintainer_id']),
                'Credential creator or maintainer changed')
        check_scope(token['scope'], now, grant['scope'], 90)
        replaced.add(old['record_id'])
    for name, selected, rest in [('permissions', linked, 'held_permissions'),
                                 ('tokens', replaced, 'retired_tokens')]:
        skipped = rows(plan[rest], MAX_ROWS)
        require(len(skipped) == len(set(skipped)) and set(skipped) == legacy[name].keys() - selected,
                'Incomplete or overlapping legacy decisions')
    return dict(users=users,
                grants={k: {f: g[f] for f in fields_needed.split()} for k, g in grants.items()},
                tokens={k: {f: t[f] for f in ('token_id', 'grant', 'scope')} for k, t in tokens.items()})


def compare_list(plan, expected, challenge, listing, now):
    match = LIST.fullmatch(challenge)
    require(match, 'Expected a CLI list challenge')
    instance, actor, revision, issued, nonce = match.groups()
    revision = int(revision)
    reference(nonce.decode('ascii'), 43)
    require(instance.decode('ascii') == plan['instance']
            and actor.decode('ascii') == plan['administrator']['user'] and uint(revision)
            and 0 <= now - int(issued) <= 300, 'Wrong instance, administrator or capture time')
    fields(listing, 'users grants tokens audit')
    audit = rows(listing['audit'], 128)
    for event in audit:
        fields(event, 'time revision actor enrollment action target')
        require(uint(event['revision']), 'Invalid audit revision')
    require([event['revision'] for event in audit] == list(range(max(1, revision - 127), revision + 1)),
            'List does not cover the administrator challenge revision')
    changes = {}
    for group, key, limit, schema in [
        ('users', 'user', 64, 'user admin disabled key_digest'),
        ('grants', 'grant', 256, 'grant user parent source maintainer scope serial'),
        ('tokens', 'token_id', 256, 'token_id grant scope'),
    ]:
        actual = index(rows(listing[group], limit), key)
        for row in actual.values():
            fields(row, schema)
            if group == 'users':
                require(OPERATOR.fullmatch(row['user']) and type(row['admin']) is bool
                        and type(row['disabled']) is bool, 'Invalid listed user')
                reference(row['key_digest'], 43)
            else:
                reference(row[key])
                fields(row['scope'], 'classes operations expires')
                if group == 'grants':
                    require(uint(row['serial']), 'Invalid listed serial')
        wanted = expected[group]
        diff = {k: sorted(f for f in wanted[k] if actual[k][f] != wanted[k][f])
                for k in wanted.keys() & actual.keys() if actual[k] != wanted[k]}
        # Never reflect unexpected identifiers, audit contents or untrusted field values.
        if wanted != actual:
            changes[group] = {'missing': sorted(wanted.keys() - actual.keys()),
                              'unexpected_count': len(actual.keys() - wanted.keys()),
                              'changed_fields': diff}
    return {'format': 'rirrd-permission-comparison-v1', 'revision': revision,
            'captured': int(issued), 'compared': now,
            'status': 'differences' if changes else 'matched_snapshot', 'differences': changes,
            'expected': {key: len(value) for key, value in expected.items()},
            'held_permissions': len(plan['held_permissions']),
            'retired_tokens': len(plan['retired_tokens']),
            'registry_bindings_checked': False, 'legacy_revocations_checked': False,
            'credentials_transferred': 0, 'grants_issued': 0}


def reconcile(args):
    private_parent(args.output)
    files = {'review': read_private(args.review, MAX_BYTES),
             'mapping': read_private(args.mapping, MAX_BYTES),
             'listing': read_private(args.listing, 1 << 20),
             'challenge': read_private(args.challenge, 1024)}
    hashes = {key: hashlib.sha256(data).hexdigest() for key, data in files.items()}
    require(hashes['mapping'] == args.mapping_sha256, 'Reviewed mapping checksum mismatch')
    plan = document(files['mapping'])
    require(hashes['review'] == plan['review_sha256'], 'Offline review checksum mismatch')
    manifest = document(files['review'])
    legacy = inventory(manifest)
    now = int(time.time())
    expected = decisions(legacy, plan, now)
    report = compare_list(plan, expected, files['challenge'], document(files['listing']), now)
    report.update(inputs_sha256=hashes, source_release=manifest['source_release'])
    checksum = save(args.output, report)
    print(json.dumps({'status': report['status'], 'sha256': checksum,
                      'groups_with_differences': sorted(report['differences'])}, sort_keys=True))
    return 0 if report['status'] == 'matched_snapshot' else 2


def main():
    if sys.argv[1:2] != ['reconcile']:
        return export_main()
    parser = argparse.ArgumentParser(description='Compare reviewed permissions to a fresh admin list.')
    for option in ('review', 'mapping', 'listing', 'challenge', 'output'):
        parser.add_argument('--' + option, required=True, type=Path)
    parser.add_argument('--mapping-sha256', required=True)
    args = parser.parse_args(sys.argv[2:])
    try:
        return reconcile(args)
    except ExportError as exc:
        raise SystemExit('Comparison refused. ' + str(exc)) from None
    except Exception:
        raise SystemExit('Comparison refused. Check input files and record formats.') from None


if __name__ == '__main__':
    raise SystemExit(main())
