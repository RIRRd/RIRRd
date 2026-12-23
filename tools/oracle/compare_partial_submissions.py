#!/usr/bin/env python3
"""Compare the outcome of every object in mixed submissions on the isolated AUTH-TEST source.

The candidate needs http_partial_submissions = true. Its reasons are its own, so
only outcomes are compared. Every case cleans up or leaves nothing behind.
"""
import argparse
import json
from urllib.request import Request, urlopen

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--reference', default='http://127.0.0.1:8000')
parser.add_argument('--candidate', default='http://127.0.0.1:9080')
args = parser.parse_args()
OWNER, PARENT = 'oracle owner proof', 'oracle parent proof'
cases = 0


def compare(method, objects, passwords, expected):
    """`expected` holds + for an accepted object and - for a refused one."""
    global cases
    cases += 1
    payload = {'objects': [{'object_text': text} for text in objects], 'passwords': passwords}
    outcomes = {}
    for label, base in [('reference', args.reference), ('candidate', args.candidate)]:
        request = Request(base.rstrip('/') + '/v1/submit/', data=json.dumps(payload).encode(), method=method,
                          headers={'Content-Type': 'application/json'})
        with urlopen(request, timeout=15) as response:
            report = json.loads(response.read(262144))
        rows = report['objects']
        found = ''.join('+' if row['successful'] else '-' for row in rows)
        assert found == expected, f'{label}: case {cases}: {found}, not {expected}: {rows}'
        assert report['summary']['successful'] == expected.count('+'), f'{label}: case {cases}'
        assert all(bool(row['error_messages']) != row['successful'] for row in rows), f'{label}: case {cases}'
        outcomes[label] = [(row['type'], row['object_class'], row['rpsl_pk']) for row in rows]
    for reference, candidate in zip(outcomes['reference'], outcomes['candidate'], strict=True):
        # IRRd gives no type to an object which fails its schema; RIRRd does.
        assert reference[0] is None or reference == candidate, f'case {cases}: {outcomes}'


def contact(handle, maintainer='OWNER-MNT', extra='', kind='role'):
    return (f'{kind}: Partial Contact\naddress: Example Road\nphone: +1 202 555 0100\ne-mail: contact@example.invalid\n'
            f'nic-hdl: {handle}-AUTH\n{extra}mnt-by: {maintainer}\nsource: AUTH-TEST\n')


def domain(name, handle):
    return (f'domain: partial-{name}.example\nadmin-c: CT1-AUTH\ntech-c: CT1-AUTH\nzone-c: {handle}-AUTH\n'
            'mnt-by: OWNER-MNT\nsource: AUTH-TEST\n')


good, other = contact('PART1', kind='person'), contact('PART2')
# Each kind of refusal beside accepted objects, in either order.
refused = [
    contact('PARTX', 'PARENT-MNT'),                       # wrong maintainer
    contact('PARTX', 'MISSING-MNT'),                      # no such maintainer
    contact('PARTX', extra='admin-c: MISSING-AUTH\n'),    # no such contact
    contact('PARTX').replace('phone: ', 'bogus: '),       # invalid
    contact('PARTX').replace('PARTX', 'DANGLING'),        # protected name
    'route: 192.0.2.0/33\norigin: AS64496\nmnt-by: OWNER-MNT\nsource: AUTH-TEST\n',
]
for text in refused:
    compare('POST', [good, text, other], [OWNER], '+-+')
    compare('DELETE', [other, good], [OWNER], '++')
    # A deleted contact protects its name, so later cases need new ones.
    good, other = (contact(f'PART{cases}A', kind='person'), contact(f'PART{cases}B'))
# A refusal spreads to what needs the refused object, however far.
first = contact('CHAIN1', extra='admin-c: CHAIN2-AUTH\n')
second = contact('CHAIN2', extra='admin-c: CHAIN3-AUTH\n')
third = contact('CHAIN3', 'PARENT-MNT', kind='person')
compare('POST', [first, second, third, good], [OWNER], '---+')
compare('POST', [first, second, third], [OWNER, PARENT], '+++')
# A deletion stands only if everything which refers to the object goes too.
compare('DELETE', [third, second, first], [OWNER], '-++')
compare('DELETE', [third], [PARENT], '+')
zone = contact('ZONE2', kind='person')
compare('POST', [zone, domain('one', 'ZONE2'), domain('two', 'ZONE2')], [OWNER], '+++')
compare('DELETE', [zone, domain('one', 'ZONE2'), contact('ABSENT')], [OWNER], '-+-')
compare('DELETE', [zone, domain('two', 'ZONE2'), good], [OWNER], '+++')
# All refused.
compare('POST', [contact('PARTY', 'PARENT-MNT'), contact('PARTZ', 'MISSING-MNT')], [OWNER], '--')
print(f'{cases} mixed submissions have the same outcome for every object in pinned IRRd')
