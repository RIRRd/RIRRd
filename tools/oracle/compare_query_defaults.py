#!/usr/bin/env python3
"""Compare how `sources_default` and `ipv4_only_route_set_members` shape GraphQL.

Both daemons hold DIFFERENTIAL, QUERY-FIRST, QUERY-SECOND and LARGE (from their
usual fixtures), define QUERY-GROUP as [QUERY-SECOND, QUERY-FIRST] and set
`sources_default` to [QUERY-GROUP, DIFFERENTIAL] and
`compatibility.ipv4_only_route_set_members` to true.
"""
import argparse
import json

import oracle_release as pin
import compare_query_scope as query

DEFAULTS = ['QUERY-SECOND', 'QUERY-FIRST', 'DIFFERENTIAL']


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--reference-http', default='http://127.0.0.1:8000')
    parser.add_argument('--candidate-http', default='http://127.0.0.1:9080')
    args = parser.parse_args()
    failures, checks = [], 0

    def check(document, expect=None):
        """Both daemons give the same data, which also satisfies `expect`."""
        nonlocal checks
        answers = []
        for base in [args.reference_http, args.candidate_http]:
            status, raw = query.http(base, '/graphql/', document)
            value = json.loads(raw)
            if status != 200 or value.get('errors'):
                answers.append({'status': status, 'errors': value.get('errors')})
            else:
                answers.append(query.canonical(value['data']))
        checks += 1
        if answers[0] != answers[1] or (expect and not expect(answers[0])):
            failures.append({'query': document, 'reference': answers[0], 'candidate': answers[1]})

    def sources(field, key='source'):
        return lambda data: {row[key] for row in data[field]} <= set(DEFAULTS)

    def no_ipv6(data):
        rows = data['recursiveSetMembers']
        return bool(rows) and sources('recursiveSetMembers', 'rootSource')(data) \
            and not any(':' in member for row in rows for member in row['members'])

    # RIRRd answers 8 records unless asked for more; IRRd has no such default.
    for arguments in ['rpslPk:"AS64496"', 'rpslPk:"AS-DUPLICATE"', 'asn:64496',
                      'mntBy:"QUERY-MNT"', 'ipLessSpecific:"192.0.2.0/24"']:
        check('{rpslObjects(' + arguments + ',recordLimit:128){rpslPk source}}',
              sources('rpslObjects'))
    check('{rpslObjects(rpslPk:"AS64496",sources:["LARGE","QUERY-FIRST"]){rpslPk source}}')
    check('{rpslObjects(rpslPk:"AS-LARGE",sources:"LARGE"){rpslPk source}}',
          lambda data: len(data['rpslObjects']) == 1)
    check('{asnPrefixes(asns:[64496,4200000000]){asn prefixes}}',
          lambda data: not next(row for row in data['asnPrefixes']
                                if row['asn'] == 4200000000)['prefixes'])
    check('{asnPrefixes(asns:[64496],sources:["QUERY-FIRST"]){asn prefixes}}')
    check('{asSetPrefixes(setNames:["AS-DUPLICATE","AS-LARGE"]){rpslPk prefixes}}')
    for name in ['RS-QUERY', 'AS-DUPLICATE']:
        check('{recursiveSetMembers(setNames:["' + name + '"]){rpslPk rootSource members}}', no_ipv6)
        check('{recursiveSetMembers(setNames:["' + name + '"],depth:1){rootSource members}}', no_ipv6)
    check('{recursiveSetMembers(setNames:["RS-QUERY"],sources:["QUERY-FIRST"]){rootSource members}}',
          lambda data: not any(':' in m for row in data['recursiveSetMembers'] for m in row['members']))
    check('{recursiveSetMembers(setNames:["AS-LARGE-ORIGIN"]){rootSource members}}',
          lambda data: data['recursiveSetMembers'] == [])
    # Neither setting touches the members attribute or prefix queries.
    check('{rpslObjects(rpslPk:"RS-QUERY"){source ... on RPSLRouteSet{members mpMembers}}}')
    check('{asSetPrefixes(setNames:["AS-DUPLICATE"],ipVersion:6){rpslPk prefixes}}',
          lambda data: bool(data['asSetPrefixes'][0]['prefixes']))
    # Set member references are followed in every source, not only the default ones.
    check('{rpslObjects(rpslPk:"AS-DUPLICATE"){source ... on RPSLAsSet{membersObjs{rpslPk source}}}}')
    # `databaseStatus` without sources is not limited to the default ones.
    check('{databaseStatus(sources:["LARGE","DIFFERENTIAL"]){source}}')
    status, raw = query.http(args.candidate_http, '/graphql/', '{databaseStatus{source}}')
    listed = {row['source'] for row in json.loads(raw)['data']['databaseStatus']}
    status, raw = query.http(args.reference_http, '/graphql/', '{databaseStatus{source}}')
    checks += 1
    if not all('LARGE' in found for found in
               [listed, {row['source'] for row in json.loads(raw)['data']['databaseStatus']}]):
        failures.append({'query': 'databaseStatus', 'candidate': sorted(listed)})

    print(json.dumps({'oracle': pin.LABEL, 'checks': checks, 'failures': failures}, indent=2))
    return 1 if failures else 0


if __name__ == '__main__':
    raise SystemExit(main())
