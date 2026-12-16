#!/usr/bin/env python3
"""Check that published asset names and server-side digests match SHA256SUMS."""
import argparse
import hashlib
import json
from pathlib import Path
import re

def verify(manifest,release,bundle=None):
    expected={}
    for line in manifest.splitlines():
        match=re.fullmatch(r'([a-f0-9]{64})  (?:\./)?([A-Za-z0-9_.-]+)',line)
        if not match or match[2]in expected:raise ValueError('Unsafe or duplicate checksum manifest entry')
        expected[match[2]]='sha256:'+match[1]
    count=len(expected)
    if bundle is not None:
        if not bundle or not count:raise ValueError('Empty provenance bundle or manifest')
        expected['SHA256SUMS']='sha256:'+hashlib.sha256(manifest.encode()).hexdigest()
        expected['provenance.sigstore.json']='sha256:'+hashlib.sha256(bundle).hexdigest()
    actual={}
    for asset in release['assets']:
        name=asset['name']
        if name in actual:raise ValueError('Duplicate release asset')
        if name!='SHA256SUMS' or bundle is not None:actual[name]=asset.get('digest')
    if not expected or expected!=actual:raise ValueError('Published filenames/digests differ from the checksum manifest')
    return count

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('manifest',type=Path);parser.add_argument('release',type=Path);parser.add_argument('--bundle',type=Path);args=parser.parse_args()
    count=verify(args.manifest.read_bytes().decode(),json.loads(args.release.read_text()),args.bundle.read_bytes() if args.bundle else None);print(f'Verified {count} published asset names and SHA-256 digests')
if __name__=='__main__':main()
