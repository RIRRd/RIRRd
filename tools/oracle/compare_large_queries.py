#!/usr/bin/env python3
"""Compare complete large prefix/set answers; never accept partial success."""
import argparse
import oracle_release as pin
from collections import Counter
import hashlib
import ipaddress
import json
import re
from pathlib import Path
import sys
from time import monotonic
from urllib.parse import urlencode

import compare_query_scope as query
from large_query_fixture import (
    ASNS_PER_CHILD, CHILDREN, FIRST_ASN, INDIRECT_MEMBERS, ORIGINS,
    SINGLE_ASN, SOURCE, child_name, prefix, records,
)

def object_rows(body):
    """Each object of a reply as text, in reply order.

    Upstream pads attribute names and rewrites comma-list spacing.
    """
    text = query.normalise(body, True, True).decode().strip()
    return [re.sub(r'[ \t]*,[ \t]*', ',', block) for block in text.split('\n\n') if block]


def identity(row):
    """(class, key); a route's key includes its origin."""
    attributes = {}
    for line in row.splitlines():
        name, _, value = line.partition(':')
        attributes.setdefault(name, value.strip())
    object_class = row.split(':', 1)[0]
    return object_class, attributes[object_class]+attributes.get('origin', '')


def upstream_order(key):
    """IRRd 4.5 sorts by address, then AS number, then primary key."""
    object_class, name = key
    if object_class in ('route', 'route6'):
        address = ipaddress.ip_address(name.split('/', 1)[0])
        return 0, address.version, int(address), int(name.rsplit('AS', 1)[1]), name
    if object_class == 'aut-num':
        return 1, 0, 0, int(name[2:]), name
    return 2, 0, 0, 0, name


def object_reply(address, command):
    """The body of one large object reply over TCP."""
    raw = query.whois(address, f'!!\n!s{SOURCE}\n{command}\n!q\n')
    if not raw.startswith(b'C\n'):
        raise ValueError('Source selection failed: '+repr(raw[:100]))
    body = raw[2:]
    if not command.startswith('!'):
        if not body.endswith(b'\n\n\n'):
            raise ValueError('Incomplete RIPE reply')
        return body
    status, _, body = body.partition(b'\n')
    if status[:1] != b'A' or len(body) != int(status[1:])+2 or not body.endswith(b'\nC\n'):
        raise ValueError('Incomplete counted reply: '+repr(status[:100]))
    return body[:-2]


def object_cases():
    """Commands which return thousands of objects, with their complete key sets."""
    everything, routes4, routes6, single, single6, members = [], [], [], [], [], []
    for record in records():
        key = identity(record.strip())
        everything.append(key)
        if key[0] == 'route':
            routes4.append(key)
        if key[0] == 'route6':
            routes6.append(key)
        if key[0] in ('route', 'route6') and key[1].endswith(f'AS{SINGLE_ASN}'):
            single.append(key)
            if key[0] == 'route6':
                single6.append(key)
        if '\nmember-of: AS-LARGE-INDIRECT\n' in record:
            members.append(key)
    # LARGE-MNT maintains all but the one aut-num with another maintainer.
    maintained = [key for key in everything if key != ('aut-num', 'AS4200999999')]
    return [
        ('!oLARGE-MNT', maintained),
        ('-i mnt-by LARGE-MNT', maintained),
        (f'-i origin AS{SINGLE_ASN}', single),
        (f'-T route6 -i origin AS{SINGLE_ASN}', single6),
        ('-i member-of AS-LARGE-INDIRECT', members),
        ('-M 10.0.0.0/8', routes4),
        ('!r10.0.0.0/8,M', routes4),
        ('-M fd00::/8', routes6),
        ('!rfd00::/8,M', routes6),
    ]


# Fixtures are bounded independently of production daemon limits. The largest
# case exceeds the former 256 KiB response budget and still fits below 1 MiB.
query.LIMIT = 8 * 1024 * 1024


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reference-tcp', type=query.endpoint, default=('127.0.0.1', 8043))
    parser.add_argument('--candidate-tcp', type=query.endpoint, default=('127.0.0.1', 9043))
    parser.add_argument('--reference-http', default='http://127.0.0.1:8000')
    parser.add_argument('--candidate-http', default='http://127.0.0.1:9080')
    parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    expected_members = sorted(f'AS{FIRST_ASN + i}' for i in range(ORIGINS))
    v4 = sorted(prefix(i, 4) for i in range(ORIGINS * 2))
    v6 = sorted(prefix(i, 6) for i in range(ORIGINS))
    single4 = sorted(prefix(i, 4, True) for i in range(ORIGINS))
    single6 = sorted(prefix(i, 6, True) for i in range(ORIGINS))
    indirect = sorted(f'AS{FIRST_ASN + i}' for i in range(INDIRECT_MEMBERS))
    cases = [
        ('!iAS-LARGE', sorted(child_name(i) for i in range(CHILDREN))),
        ('!iAS-LARGE,1', expected_members),
        ('!a4AS-LARGE', v4), ('!a6AS-LARGE', v6), ('!aAS-LARGE', sorted(v4+v6)),
        (f'!gAS{SINGLE_ASN}', single4), (f'!6AS{SINGLE_ASN}', single6),
        ('!a4AS-LARGE-ORIGIN', single4), ('!a6AS-LARGE-ORIGIN', single6),
        ('!iAS-LARGE-INDIRECT,1', indirect),
        ('!a4AS-LARGE-INDIRECT', sorted(prefix(i, 4) for i in range(INDIRECT_MEMBERS * 2))),
        ('!a6AS-LARGE-INDIRECT', sorted(prefix(i, 6) for i in range(INDIRECT_MEMBERS))),
        ('!iAS-LARGE-MISSING,1', []),
    ]
    checks, failures, measurements = Counter(), [], []

    def check(transport, label, expected, operation):
        started = monotonic()
        try:
            actual = operation()
            if actual != expected:
                raise AssertionError('complete response differs from independently generated expected answer')
            checks[transport] += 1
        except (AssertionError, ValueError, OSError) as error:
            failures.append({'transport': transport, 'query': label, 'error': str(error)[:500]})
        measurements.append({'transport': transport, 'query': label,
                             'elapsed_seconds': round(monotonic() - started, 6)})

    def tcp(address, command, expected, excluded=None):
        status, body = query.tcp(address, [SOURCE], command, excluded)
        if status != ('A' if expected else 'D'):
            raise AssertionError(f'expected complete answer, received {status}: '+body[:200].decode())
        return query.values(body)

    def http(command, expected):
        status, body = query.http(args.candidate_http, '/v1/whois/?'+urlencode({'q': command, 'sources': SOURCE}))
        if status != (200 if expected else 204):
            raise AssertionError(f'expected complete HTTP answer, received {status}: '+body[:200].decode())
        return query.values(body)

    for command, expected in cases:
        check('reference_tcp', command, expected, lambda: tcp(args.reference_tcp, command, expected))
        check('candidate_tcp', command, expected, lambda: tcp(args.candidate_tcp, command, expected))
        check('candidate_http', command, expected, lambda: http(command, expected))

    excluded = [child_name(0)]
    remaining = sorted(f'AS{FIRST_ASN+i}' for i in range(ASNS_PER_CHILD, ORIGINS))
    for name, address in [('reference_tcp', args.reference_tcp), ('candidate_tcp', args.candidate_tcp)]:
        check(name, '!iAS-LARGE,1 excluding first child', remaining,
              lambda: tcp(address, '!iAS-LARGE,1', remaining, excluded))

    # Object replies: the complete text of every object, in IRRd's order.
    for command, keys in object_cases():
        ordered = sorted(keys, key=upstream_order)
        replies = {}

        def reference_objects():
            replies['reference'] = object_rows(object_reply(args.reference_tcp, command))
            return [identity(row) for row in replies['reference']]

        def candidate_tcp_objects():
            found = object_rows(object_reply(args.candidate_tcp, command))
            if found != replies.get('reference'):
                raise AssertionError('object text or order differs from the reference')
            return [identity(row) for row in found]

        def candidate_http_objects():
            status, body = query.http(args.candidate_http,
                                      '/v1/whois/?'+urlencode({'q': command, 'sources': SOURCE}))
            if status != 200 or object_rows(body) != replies.get('reference'):
                raise AssertionError(f'object text or order differs from the reference: {status}')
            return [identity(row) for row in object_rows(body)]

        check('reference_tcp_objects', command, ordered, reference_objects)
        check('candidate_tcp_objects', command, ordered, candidate_tcp_objects)
        check('candidate_http_objects', command, ordered, candidate_http_objects)

    def graph(base, document):
        status, raw = query.http(base, '/graphql/', document)
        value = json.loads(raw)
        if status != 200 or value.get('errors'):
            raise AssertionError(f'expected complete GraphQL answer, received {status}: '+str(value.get('errors'))[:200])
        return query.canonical(value.get('data'))

    documents = []
    for version, prefixes in [(4, v4), (6, v6), (None, v4+v6)]:
        family = f',ipVersion:{version}' if version else ''
        document = '{asSetPrefixes(setNames:["AS-LARGE"],sources:["LARGE"]'+family+'){rpslPk prefixes}}'
        documents.append((document, {'asSetPrefixes': [{'rpslPk': 'AS-LARGE', 'prefixes': prefixes}]}))
        single = single4 if version == 4 else single6 if version == 6 else single4+single6
        document = '{asnPrefixes(asns:['+str(SINGLE_ASN)+'],sources:["LARGE"]'+family+'){asn prefixes}}'
        documents.append((document, {'asnPrefixes': [{'asn': SINGLE_ASN, 'prefixes': single}]}))
    for name, members in [('AS-LARGE', expected_members), ('AS-LARGE-INDIRECT', indirect)]:
        document = '{recursiveSetMembers(setNames:['+json.dumps(name)+'],sources:["LARGE"]){rpslPk rootSource members}}'
        documents.append((document, {'recursiveSetMembers': [{'rpslPk': name, 'rootSource': SOURCE, 'members': members}]}))
    document = '{recursiveSetMembers(setNames:["AS-LARGE"],sources:["LARGE"],excludeSets:['+json.dumps(child_name(0))+']){members}}'
    documents.append((document, {'recursiveSetMembers': [{'members': remaining}]}))
    for document, expected in documents:
        for name, base in [('reference_graphql', args.reference_http), ('candidate_graphql', args.candidate_http)]:
            check(name, document, query.canonical(expected), lambda: graph(base, document))

    # Exercise the scalar-list executor through the normal HTTP GraphQL API:
    # aliases and row indexes must preserve identity, fragments/directives must
    # keep standard execution, and a reused alias must never reuse another
    # request's source data. Variables are sent as actual JSON variables.
    alias_document = '''query($skip:Boolean!, $include:Boolean!) {
      selected: asnPrefixes(asns:['''+str(FIRST_ASN)+','+str(SINGLE_ASN)+'''],sources:["LARGE"],ipVersion:4) {
        asn ...PrefixFields
      }
    }
    fragment PrefixFields on ASNPrefixes {
      first: prefixes
      second: prefixes @skip(if:$skip)
      third: prefixes @include(if:$include)
    }'''
    first4 = [prefix(0, 4), prefix(1, 4)]
    for skip, include in [(False, True), (True, False)]:
        document = {'query': alias_document,
                    'variables': {'skip': skip, 'include': include}}
        rows = []
        for asn, values in [(FIRST_ASN, first4), (SINGLE_ASN, single4)]:
            row = {'asn': asn, 'first': values}
            if not skip: row['second'] = values
            if include: row['third'] = values
            rows.append(row)
        for name, base in [('reference_graphql_selection', args.reference_http), ('candidate_graphql_selection', args.candidate_http)]:
            check(name, 'variables + fragment + child aliases; skip='+str(skip),
                  query.canonical({'selected': rows}), lambda: graph(base, document))
    document = '''query($omit:Boolean!) {
      skipped: asnPrefixes(asns:[4200000000],sources:["LARGE"]) @skip(if:$omit) {prefixes}
      sets: asSetPrefixes(setNames:["AS-LARGE-INDIRECT","AS-LARGE"],sources:["LARGE"],ipVersion:6) {
        rpslPk ... on AsSetPrefixes { routes:prefixes __typename }
      }
    }'''
    expected = {'sets': [
        {'rpslPk': 'AS-LARGE-INDIRECT', 'routes': [prefix(i,6) for i in range(INDIRECT_MEMBERS)], '__typename': 'AsSetPrefixes'},
        {'rpslPk': 'AS-LARGE', 'routes': v6, '__typename': 'AsSetPrefixes'},
    ]}
    for name, base in [('reference_graphql_selection', args.reference_http), ('candidate_graphql_selection', args.candidate_http)]:
        check(name, 'skipped root and inline fragment across different set rows', query.canonical(expected),
              lambda: graph(base, {'query': document, 'variables': {'omit': True}}))
    for asn, values in [(FIRST_ASN, first4), (SINGLE_ASN, single4), (4_294_967_000, [])]:
        document = '{isolation:asnPrefixes(asns:['+str(asn)+'],sources:["LARGE"],ipVersion:4){asn values:prefixes}}'
        for name, base in [('reference_graphql_selection', args.reference_http), ('candidate_graphql_selection', args.candidate_http)]:
            check(name, 'same response alias in a new request for AS'+str(asn),
                  query.canonical({'isolation': [{'asn': asn, 'values': values}]}), lambda: graph(base, document))

    validation_statuses = {}
    def invalid_scalar_selection(base):
        status, raw = query.http(base, '/graphql/', '{asnPrefixes(asns:[4200000000],sources:["LARGE"]){prefixes {bogus}}}')
        validation_statuses['reference' if base == args.reference_http else 'candidate'] = status
        value = json.loads(raw)
        return status in [200, 400] and value.get('data') is None and bool(value.get('errors'))

    for name, base in [('reference_graphql_validation', args.reference_http), ('candidate_graphql_validation', args.candidate_http)]:
        check(name, 'invalid child selection on prefix scalar is rejected', True, lambda: invalid_scalar_selection(base))

    # Deliberate finite-budget behavior, not an upstream-equivalence assertion:
    # each alias fits the 262144-result budget, but together they exceed it.
    asns = ','.join([str(SINGLE_ASN)] * 32)
    field = 'asnPrefixes(asns:['+asns+'],sources:["LARGE"],ipVersion:4){prefixes}'
    document = '{first:'+field+' second:'+field+'}'

    def reject_aggregate():
        status, raw = query.http(args.candidate_http, '/graphql/', document)
        value = json.loads(raw)
        if status != 200 or value.get('data') is not None:
            return False
        return any('limit' in error.get('message', '').lower() for error in value.get('errors', []))

    check('candidate_result_budget', 'two aliases exceed aggregate prefix budget', True, reject_aggregate)
    document = '{asnPrefixes(asns:['+asns+'],sources:["LARGE"],ipVersion:4){first:prefixes second:prefixes}}'
    check('candidate_result_budget', 'two child aliases exceed aggregate prefix budget', True, reject_aggregate)
    check('candidate_recovery', f'!gAS{SINGLE_ASN} after aggregate rejection', single4,
          lambda: http(f'!gAS{SINGLE_ASN}', single4))

    fixture_hash = hashlib.sha256()
    fixture_classes = Counter()
    for record in records():
        fixture_hash.update(record.encode())
        fixture_classes[record.split(':', 1)[0]] += 1
    report = {
        'oracle': pin.LABEL,
        'status': 'failed' if failures else 'passed', 'checks': dict(checks),
        'total_passed': sum(checks.values()), 'failures': failures,
        'fixture': {'source': SOURCE, 'objects': sum(fixture_classes.values()),
                    'classes': dict(fixture_classes), 'sha256': fixture_hash.hexdigest(),
                    'child_sets': CHILDREN, 'origins': ORIGINS,
                    'root_ipv4_prefixes': len(v4), 'root_ipv6_prefixes': len(v6),
                    'single_origin_prefixes_per_family': ORIGINS,
                    'authorized_indirect_members': INDIRECT_MEMBERS},
        'comparison_scope': '27 checks of large object replies (identical text and order, complete key sets); 59 complete-answer checks with duplicates retained and exact TCP framing; 14 shared GraphQL selection/validation checks; 3 candidate-only aggregate-budget/recovery checks. Synthetic unfiltered source only.',
        'validation_statuses': validation_statuses,
        'validation_scope': 'Invalid scalar child selections must reject with no data. HTTP validation status is reported separately; IRRd uses 400 and RIRRd uses GraphQL errors with 200.',
        'timings': measurements,
        'timing_scope': 'Serial correctness checks, including connection setup; not a throughput or sustained-load benchmark.',
    }
    encoded = json.dumps(report, indent=2)+'\n'
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(encoded)
    print(encoded)
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
