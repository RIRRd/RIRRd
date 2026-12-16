#!/usr/bin/env python3
"""Compare an inspect-ris report with original collector rows and a pinned native RPKI export."""
import argparse
from collections import Counter
import hashlib
from ipaddress import ip_network
import json
from pathlib import Path


def require(value, message):
    if not value:
        raise ValueError(message)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for name in ('capture', 'publication', 'report'):
        ap.add_argument(name, type=Path)
    args = ap.parse_args()
    report = json.loads(args.report.read_text())
    checked = report['history']
    require(checked, 'no retained history to compare')
    publication = json.loads(args.publication.read_bytes())
    providers = {a['customer_asid']: set(a['providers']) for a in publication['aspas']}
    needed = set()
    for e in checked:
        prefix = ip_network(e['prefix'])
        while True:
            needed.add(str(prefix))
            if not prefix.prefixlen:
                break
            prefix = prefix.supernet()
    evidence = [v for v in publication['roas'] if v['prefix'].lower() in needed]
    del publication
    changes = Counter()
    # inspect-ris always reports all three fields, even for short captures
    # where an entire category of announcements never occurred.
    relations = Counter(listed=0, not_listed=0, unknown=0)
    digest = hashlib.sha256()
    by_row = {}
    for e in checked:
        by_row.setdefault(e['record'], []).append(e)
    types = Counter()
    observed = set()
    peers = set()
    collectors = set()
    transitions = 0
    with args.capture.open('rb') as f:
        for i, line in enumerate(f, 1):
            digest.update(line)
            row = json.loads(line)['data']
            peers.add((row['host'], row['peer'], row['peer_asn']))
            collectors.add(row['host'])
            path = row['path']
            origin = path[-1] if path and isinstance(path[-1], int) else None
            neighbor = next((a for a in reversed(path) if a != origin), None)
            if not isinstance(neighbor, int) or origin is None:
                neighbor = None
            listed = (neighbor in providers[origin] if origin in providers
                      and neighbor is not None else None)
            announced = [q for group in row['announcements'] for q in group['prefixes']]
            withdrawn = row['withdrawals']
            changes.update(announced=len(announced), withdrawn=len(withdrawn))
            relations[{True: 'listed', False: 'not_listed', None: 'unknown'}[listed]] += len(announced)
            for p in withdrawn:
                key = (row['host'], row['peer'], p)
                if key in observed:
                    transitions += 1
                    observed.remove(key)
            observed.update((row['host'], row['peer'], p) for p in announced)
            for e in by_row.pop(i, []):
                require(e['id'] == row['id'] and e['collector'] == row['host']
                        and e['timestamp'] == row['timestamp'] and e['peer_asn'] == int(row['peer_asn'])
                        and ip_network(e['peer']) == ip_network(row['peer']), 'collector provenance')
                route = ip_network(e['prefix'])
                if e['action'] == 'withdraw':
                    require(route in map(ip_network, withdrawn) and not e['path']
                            and all(e[k] is None for k in ('origin', 'listed_provider', 'rpki_status',
                                                          'adjacent_as')), 'withdrawal evidence')
                    types['withdrawn'] += 1
                    continue
                require(route in map(ip_network, announced) and e['path'] == path
                        and e['origin'] == origin and e['adjacent_as'] == neighbor
                        and e['listed_provider'] == listed, 'announcement evidence')
                covers = [v for v in evidence if ip_network(v['prefix']).version == route.version
                          and route.subnet_of(ip_network(v['prefix']))]
                expected = 'invalid' if covers else 'not_found'
                if any(v['asn'] == origin and origin and route.prefixlen <= v['maxLength'] for v in covers):
                    expected = 'valid'
                if origin is None:
                    expected = None
                require(e['rpki_status'] == expected, 'origin verdict')
                types[str(expected)] += 1
    require(not by_row and digest.hexdigest() == report['sha256'] and i == report['events'],
            'capture identity or event count')
    require(report['peer_count'] == len(peers) and sorted(collectors) == report['collectors'],
            'collector inventory')
    require(all(report[k] == v for k, v in changes.items()) and report['adjacency'] == relations,
            'change or adjacency totals')
    print(json.dumps(dict(capture=digest.hexdigest(), events=i, peers=len(peers), changes=changes,
                          adjacency=relations, observed_withdrawals=transitions,
                          generation=report['validation_generated'], checked=types), sort_keys=True))


if __name__ == '__main__':
    main()
