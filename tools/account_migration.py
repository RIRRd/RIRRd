#!/usr/bin/env python3
"""Produce a private re-enrollment review from a read-only IRRd PostgreSQL snapshot.

No RIRRd account, privilege, password, token or notification is created.
Use a dedicated libpq service, a trusted offline source and a protected directory.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile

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


def private_parent(target):
    require(os.name == 'posix', 'A private POSIX directory is required')
    directory = target.parent
    meta = directory.lstat()
    require(stat.S_ISDIR(meta.st_mode) and stat.S_IMODE(meta.st_mode) == 0o700
            and meta.st_uid == os.geteuid(), 'Use a dedicated owned mode 0700 directory')
    require(not target.exists() and not target.is_symlink(), 'Destination must be new')
    require(not any((p / '.git').exists() for p in directory.resolve().parents)
            and not (directory / '.git').exists(), 'Use a private directory outside the checkout')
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


def main():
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


if __name__ == '__main__':
    main()
