#!/usr/bin/env python3
"""Check that published asset names and server-side digests match SHA256SUMS."""
import argparse
import hashlib
import json
from pathlib import Path
import re

def signed_names(tag):
    match = re.fullmatch(r'v((?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2})(?:-(beta\.[1-9][0-9]*))?', tag)
    if not match:
        raise ValueError('Invalid release tag')
    version, beta = match.groups()
    deb = f'{version}.{beta}' if beta else version
    rpm = f'{version}-0.1.{beta}' if beta else f'{version}-1'
    return {
        'install.sh',
        f'rust-irrd_{deb}-1_amd64.deb',
        f'rust-irrd_{deb}-1_arm64.deb',
        f'rust-irrd-{rpm}.x86_64.rpm',
        f'rust-irrd-{rpm}.aarch64.rpm',
    }


def verify(manifest,release,bundle=None,tag=None):
    expected={}
    for line in manifest.splitlines():
        match=re.fullmatch(r'([a-f0-9]{64})  (?:\./)?([A-Za-z0-9_.-]+)',line)
        if not match or match[2]in expected:raise ValueError('Unsafe or duplicate checksum manifest entry')
        expected[match[2]]='sha256:'+match[1]
    if tag is not None:
        if bundle is None or set(expected) != signed_names(tag):
            raise ValueError('Expected the signed installer and four native packages for this tag')
        if (release.get('tag_name') != tag or release.get('draft') is not False
                or release.get('prerelease') is not ('-beta.' in tag)):
            raise ValueError('Published tag or release channel mismatch')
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
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('manifest', type=Path)
    parser.add_argument('release', type=Path)
    parser.add_argument('--bundle', type=Path)
    parser.add_argument('--tag', help='Also enforce signed release channel and exact package names')
    args = parser.parse_args()
    count = verify(args.manifest.read_bytes().decode(), json.loads(args.release.read_text()),
                   args.bundle.read_bytes() if args.bundle else None, args.tag)
    print(f'Verified {count} published asset names and SHA-256 digests')
if __name__=='__main__':main()
