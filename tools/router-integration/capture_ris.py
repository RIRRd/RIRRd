#!/usr/bin/env python3
"""Take a bounded sample of public RIS Live messages for offline replay."""
import argparse
import datetime
import hashlib
import json
import os
import re
import time
import urllib.request
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    parser.add_argument('--host', default='rrc00', help='RIPE RIS collector name')
    parser.add_argument('--seconds', type=int, default=90)
    args = parser.parse_args()
    if not re.fullmatch('rrc[0-9]{2}', args.host) or not 1 <= args.seconds <= 600:
        parser.error('select one collector and a 1 to 600 second window')
    url = 'https://ris-live.ripe.net/v1/stream/?format=json&client=rirrd-interop'
    sub = dict(host=args.host, type='UPDATE', includeRaw=True)
    req = urllib.request.Request(url, headers={'X-RIS-Subscribe': json.dumps(sub)})
    os.umask(0o077)
    started = time.monotonic()
    digest = hashlib.sha256()
    count = 0
    first = last = None
    with urllib.request.urlopen(req, timeout=15) as res, args.output.open('xb') as raw:
        if res.geturl() != url:
            raise ValueError('unexpected collector redirect')
        while time.monotonic() - started < args.seconds and raw.tell() < 96 * 1024**2 and count < 75000:
            line = res.readline(1024**2)
            if not line or not line.endswith(b'\n'):
                raise ValueError('incomplete collector record')
            obj = json.loads(line)
            if obj['type'] != 'ris_message':
                continue
            row = obj['data']
            if row.get('type') != 'UPDATE' or row['host'] != args.host + '.ripe.net':
                raise ValueError('unexpected collector or event')
            if first is None:
                first = row['timestamp']
            last = row['timestamp']
            raw.write(line)
            digest.update(line)
            count += 1
    if not count:
        raise ValueError('empty capture')
    report = dict(url=url, subscription=sub, count=count, first=first, last=last,
                  captured=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                  sha256=digest.hexdigest())
    with args.output.with_suffix('.manifest.json').open('x') as out:
        json.dump(report, out, indent=2)
    print(json.dumps(report))


if __name__ == '__main__':
    main()
