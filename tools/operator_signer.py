#!/usr/bin/env python3
"""Offline P-256 signer for RIRRd operator challenges. No network or profile store."""
import argparse
import base64
import getpass
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import time
import warnings

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization as pem
from cryptography.hazmat.primitives.asymmetric import ec

HEADER = re.compile(
    rb'RIRRd-Account-v1\ninstance: ([\w-]{22})\nuser: ([a-z0-9_-]{1,48})\n'
    rb'revision: (0|[1-9]\d{0,19})\nissued: ([1-9]\d{0,19})\nnonce: ([\w-]{43})\n\n([^\r\n]{1,8192})\n'
)
OPERATOR = {'login', 'enroll', 'enroll_key', 'recover', 'invite', 'invite_key', 'address', 'cancel_invite', 'publish'}
MANAGEMENT = {'change_password', 'change_key', 'migrate', 'delegate', 'issue_token',
              'revoke_token', 'revoke_grant', 'enable', 'disable', 'remove_user'}
CLI = MANAGEMENT | {'list', 'create_user', 'reset_user'}


class Refused(ValueError):
    """A fixed message safe to display on a trusted terminal."""


def check(condition, message):
    if not condition:
        raise Refused(message)


def public_key(key: ec.EllipticCurvePrivateKey) -> bytes:
    check(isinstance(key, ec.EllipticCurvePrivateKey) and isinstance(key.curve, ec.SECP256R1),
          'Expected a P-256 signing key')
    return key.public_key().public_bytes(pem.Encoding.PEM, pem.PublicFormat.SubjectPublicKeyInfo)


def generate(passphrase: bytes) -> tuple[bytes, bytes]:
    """Return encrypted PKCS#8 and SPKI PEM. Retain the encrypted bytes on the signer."""
    check(isinstance(passphrase, bytes) and len(passphrase.strip()) >= 20,
          'Choose an independent key passphrase of at least 20 bytes')
    key = ec.generate_private_key(ec.SECP256R1())
    return (key.private_bytes(pem.Encoding.PEM, pem.PrivateFormat.PKCS8,
                              pem.BestAvailableEncryption(passphrase)), public_key(key))


def load_key(encrypted: bytes, passphrase: bytes) -> ec.EllipticCurvePrivateKey:
    label = b'ENCRYPTED PRIVATE KEY'
    lines = encrypted.splitlines()
    check(len(lines) >= 3 and lines[0] == b'-----BEGIN ' + label + b'-----'
          and lines[-1] == b'-----END ' + label + b'-----'
          and encrypted.count(b'-----BEGIN ') == 1 and passphrase,
          'Expected one encrypted PKCS#8 PEM and a nonempty passphrase')
    key = pem.load_pem_private_key(encrypted, password=passphrase)
    public_key(key)
    return key


def fingerprint(public: bytes) -> str:
    """Same digest over canonical public PEM as the operator portal."""
    return base64.urlsafe_b64encode(hashlib.sha256(public).digest()).rstrip(b'=').decode('ascii')


def parse(challenge: bytes, *, instance: str, actor: str) -> tuple[str, dict, int, int]:
    """Review a bounded, fresh v1 challenge without signing it."""
    check(isinstance(challenge, bytes) and len(challenge) <= 8704, 'Oversized challenge')
    match = HEADER.fullmatch(challenge)
    check(match, 'Expected an unmodified RIRRd-Account-v1 challenge, including the final LF')
    target, name, revision, issued, nonce, payload = match.groups()
    check(target.decode('ascii') == instance and name.decode('ascii') == actor,
          'Wrong authority instance or operator')
    for value in (target, nonce):
        check(base64.urlsafe_b64encode(base64.urlsafe_b64decode(value + b'==')).rstrip(b'=') == value,
              'Invalid challenge identifier')
    check(int(revision) < 2**64 and 0 <= int(time.time()) - int(issued) < 300,
          'Expired, future or invalid challenge')
    body = json.loads(payload.decode('utf-8'))
    # Rust emits compact JSON. Re-encoding also rejects duplicate keys and
    # non-canonical escapes that might hide a different action in the review.
    check(isinstance(body, dict)
          and json.dumps(body, separators=(',', ':'), ensure_ascii=False, allow_nan=False).encode() == payload,
          'Expected canonical challenge JSON')
    if 'operation' in body:
        operation = body['operation']
        check(isinstance(operation, str), 'Unknown portal operation')
        if operation in {'invite_key', 'enroll_key'}:
            check(set(body) == {'operation', 'user', 'public_key'}
                  and isinstance(body['user'], str) and re.fullmatch(r'[a-z0-9_-]{1,48}', body['user'])
                  and isinstance(body['public_key'], str) and body['public_key'].isascii(),
                  'Invalid key invitation')
            try:
                encoded = body['public_key'].encode('ascii')
                recipient = pem.load_pem_public_key(encoded)
            except (ValueError, UnsupportedAlgorithm):
                raise Refused('Invalid invitation public key') from None
            check(isinstance(recipient, ec.EllipticCurvePublicKey)
                  and isinstance(recipient.curve, ec.SECP256R1)
                  and recipient.public_bytes(pem.Encoding.PEM, pem.PublicFormat.SubjectPublicKeyInfo) == encoded,
                  'Expected a canonical P-256 public key')
        if operation == 'publish':
            check(set(body) == {'operation', 'grant', 'action', 'object_text', 'serial'}
                  and body['action'] in {'create', 'modify', 'delete'}
                  and isinstance(body['grant'], str) and re.fullmatch(r'[A-Za-z0-9_-]{22}', body['grant'])
                  and isinstance(body['object_text'], str) and body['object_text'].strip()
                  and type(body['serial']) is int and 0 <= body['serial'] < 2**64,
                  'Invalid publication request')
        else:
            check('action' not in body, 'Ambiguous operation')
        if operation == 'manage':
            request = body.get('request')
            check(set(body) == {'operation', 'request'} and isinstance(request, dict)
                  and request.get('action') in MANAGEMENT, 'Unknown management action')
            operation = request['action']
        else:
            check(operation in OPERATOR, 'Unknown portal operation')
            if operation in {'login', 'recover', 'enroll', 'enroll_key'}:
                check(body.get('user') == actor, 'Wrong operator')
    else:
        operation = body.get('action')
        check(operation in CLI and 'request' not in body, 'Unknown account action')
    return operation, body, int(revision), int(issued)


def sign(challenge: bytes, key: ec.EllipticCurvePrivateKey, *,
         instance: str, actor: str, expected: dict) -> bytes:
    """Sign only the exact, independently expected intent. Returns a DER signature."""
    operation, body, _, _ = parse(challenge, instance=instance, actor=actor)
    check(json.dumps(body, sort_keys=True) == json.dumps(expected, sort_keys=True, allow_nan=False),
          'Challenge does not match the expected intent')
    current = public_key(key).decode('ascii')
    if operation in {'enroll', 'enroll_key'}:
        check(body.get('public_key') == current, 'Enrollment key differs from signer')
    if operation == 'change_key':
        check(body.get('request', body).get('public_key') != current, 'Replacement key is unchanged')
    return key.sign(challenge, ec.ECDSA(hashes.SHA256()))


def read(path: Path, limit: int = 4096, private: bool = False) -> bytes:
    meta = path.lstat()
    check(stat.S_ISREG(meta.st_mode) and meta.st_size <= limit, 'Expected a bounded regular file')
    if private:
        check(meta.st_nlink == 1 and (os.name == 'nt' or meta.st_mode & 0o077 == 0),
              'Use a private single-link signing key file')
    with path.open('rb') as source:
        check(os.path.samestat(meta, os.fstat(source.fileno())), 'Input changed')
        data = source.read(limit + 1)
    check(len(data) <= limit, 'Input exceeds size limit')
    return data


def write_new(path: Path, data: bytes) -> None:
    with open(path, 'xb', opener=lambda p, flags: os.open(p, flags, 0o600)) as output:
        output.write(data)
        output.flush()
        os.fsync(output.fileno())


def passphrase(prompt: str) -> bytes:
    with warnings.catch_warnings():
        warnings.simplefilter('error', getpass.GetPassWarning)
        return getpass.getpass(prompt).encode('utf-8')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='mode', required=True)
    for mode in ('new', 'public', 'sign'):
        command = commands.add_parser(mode)
        command.add_argument('--private', required=True, type=Path, help='Encrypted PKCS#8 PEM')
        if mode == 'sign':
            command.add_argument('--instance', required=True, help='Previously verified instance ID')
            command.add_argument('--actor', required=True)
            command.add_argument('--action', required=True, choices=sorted(CLI | OPERATOR))
            command.add_argument('--challenge', required=True, type=Path)
            command.add_argument('--out', required=True, type=Path, help='New DER signature file')
            command.add_argument('--replacement-public', type=Path, help='Required for change_key')
        else:
            command.add_argument('--public', required=True, type=Path, help='New SPKI PEM file')
    args = parser.parse_args(argv)
    check(sys.stdin.isatty() and sys.stdout.isatty(), 'Use a private interactive terminal')
    if args.mode == 'new':
        check(args.private != args.public and not args.public.exists(), 'Choose fresh paths')
        secret = passphrase('New independent key passphrase: ')
        check(secret == passphrase('Repeat key passphrase: '), 'Passphrases differ')
        encrypted, public = generate(secret)
        load_key(encrypted, secret)
        write_new(args.private, encrypted)
    else:
        if args.mode == 'sign':
            challenge = read(args.challenge, 8704)
            action, body, revision, issued = parse(challenge, instance=args.instance, actor=args.actor)
            check(action == args.action, 'Unexpected action')
            if action in {'invite_key','enroll_key'}:
                print('Invitation public key digest', fingerprint(body['public_key'].encode('ascii')))
            if action == 'change_key':
                check(args.replacement_public, 'Supply the separately generated replacement public PEM')
                new = pem.load_pem_public_key(read(args.replacement_public))
                check(isinstance(new, ec.EllipticCurvePublicKey) and isinstance(new.curve, ec.SECP256R1),
                      'Expected a P-256 replacement key')
                public = new.public_bytes(pem.Encoding.PEM, pem.PublicFormat.SubjectPublicKeyInfo)
                check(public.decode('ascii') == body.get('request', body).get('public_key'),
                      'Replacement key mismatch')
                print('New key digest', fingerprint(public))
            else:
                check(not args.replacement_public, 'Unexpected replacement key option')
            print(f'Instance {args.instance}    Operator {args.actor}    Revision {revision}')
            print('Expires UTC', time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(issued + 300)))
            print(json.dumps(body, ensure_ascii=True, indent=2))
            confirmation = 'sign ' + action
            check(input(f'Type "{confirmation}" after reviewing every field: ') == confirmation, 'Cancelled')
        key = load_key(read(args.private, private=True), passphrase('Key passphrase: '))
        public = public_key(key)
    print('Signing key digest', fingerprint(public))
    if args.mode == 'sign':
        proof = sign(challenge, key, instance=args.instance, actor=args.actor, expected=body)
        write_new(args.out, proof)
        print('DER proof saved. Transfer only this proof.')
    else:
        write_new(args.public, public)
        print('Key ready. Transfer only the public PEM.')


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, TypeError, RecursionError, UnsupportedAlgorithm, EOFError,
            KeyboardInterrupt, getpass.GetPassWarning) as error:
        # Do not echo untrusted paths, challenge details or library diagnostics.
        reason = str(error) if isinstance(error, Refused) else ''
        sys.exit(reason or 'No further output. Check the challenge, passphrase and fresh output paths.')
