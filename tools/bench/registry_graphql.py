#!/usr/bin/env python3
"""Time validated GraphQL responses on a fixed, isolated loopback registry."""
import argparse
import hashlib
import http.client
import ipaddress
import json
import math
import re
import statistics
import time
import urllib.parse

MAX_BYTES = 16 * 1024**2


def read_response(conn):
    response = conn.getresponse()
    body = response.read(MAX_BYTES + 1)
    if response.status != 200 or len(body) > MAX_BYTES:
        raise ValueError('HTTP failure or oversized reply')
    return body


def cases(conn, source, asn):
    params = urllib.parse.urlencode(dict(source=source, limit=8, **{'class': 'aut-num'}))
    conn.request('GET', '/v1/irr/objects?' + params)
    listing = json.loads(read_response(conn))
    keys = listing['keys']
    if (listing['source'] != source or listing['object_class'] != 'aut-num'
            or len(keys) != 8 or len(set(keys)) != 8
            or any(not re.fullmatch(r'AS[0-9]+', key) for key in keys)):
        raise ValueError('choose a source with eight distinct aut-num records')
    for name, count in [('exact', 1), ('multiple', 8), ('variables', 1)]:
        selected = keys[:count]
        args = 'sources:' + json.dumps([source]) + ',objectClass:["aut-num"],rpslPk:'
        variable = name == 'variables'
        args += '$keys' if variable else json.dumps(selected)
        query = 'query Q($keys:[String!])' if variable else ''
        query += '{rpslObjects(' + args + '){source objectClass rpslPk}}'
        payload = dict(query=query)
        if variable:
            payload['variables'] = dict(keys=selected)
        yield name, payload, selected
    yield 'origin', dict(query='{asnPrefixes(asns:[' + str(asn) +
                         '],ipVersion:4){asn prefixes}}'), []


def validate(raw, selected, source, asn):
    reply = json.loads(raw)
    if set(reply) != {'data'}:
        raise ValueError('invalid GraphQL envelope')
    data = reply['data']
    if selected:
        rows = data['rpslObjects']
        expected = [dict(source=source, objectClass='aut-num', rpslPk=key) for key in selected]
        if sorted(rows, key=lambda row: row['rpslPk']) != sorted(expected, key=lambda row: row['rpslPk']):
            raise ValueError('incorrect source, class or identity')
        return len(rows)
    item, = data['asnPrefixes']
    prefixes = item['prefixes']
    if (item['asn'] != asn or not prefixes or len(set(prefixes)) != len(prefixes)
            or any(ipaddress.ip_network(prefix).version != 4 for prefix in prefixes)):
        raise ValueError('invalid or empty origin response')
    return len(prefixes)


def measure(conn, source, asn, requests):
    for name, payload, selected in cases(conn, source, asn):
        body = json.dumps(payload).encode()
        samples = []
        for index in range(requests + 1):
            started = time.perf_counter_ns()
            conn.request('POST', '/graphql/', body, {'Content-Type': 'application/json'})
            raw = read_response(conn)
            elapsed = (time.perf_counter_ns() - started) / 1000
            if not index:
                first = elapsed
                rows = validate(raw, selected, source, asn)
                baseline = raw
                continue
            if raw != baseline:
                raise ValueError('response changed during timing')
            samples.append(elapsed)
        yield dict(query='graphql_' + name, rows=rows, bytes=len(raw), first_us=first,
                   median_us=statistics.median(samples), sha256=hashlib.sha256(raw).hexdigest(),
                   p95_us=sorted(samples)[math.ceil(.95 * requests) - 1])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port', required=True, type=int)
    parser.add_argument('--source', required=True)
    parser.add_argument('--asn', required=True, type=int)
    parser.add_argument('--requests', type=int, default=40)
    args = parser.parse_args()
    if not 1 <= args.asn <= 4294967295 or not 1 <= args.requests <= 900:
        parser.error('expected a nonzero 32-bit ASN and 1..900 requests')
    conn = http.client.HTTPConnection('127.0.0.1', args.port, timeout=30)
    try:
        print(json.dumps(list(measure(conn, args.source, args.asn, args.requests)), indent=2))
    finally:
        conn.close()


if __name__ == '__main__':
    main()
