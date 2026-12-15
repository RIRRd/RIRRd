#!/usr/bin/env python3
"""Measure repeated set queries on an isolated loopback registry. Reject incomplete answers."""
import argparse
import hashlib
import json
import math
import socket
import statistics
import time


def measure(port, command, requests):
    with socket.create_connection(('127.0.0.1', port), timeout=60) as conn:
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        with conn.makefile('rwb') as stream:
            stream.write(b'!!\n')
            stream.flush()
            samples = []
            for _ in range(requests + 1):
                started = time.perf_counter_ns()
                stream.write(command.encode('ascii') + b'\n')
                stream.flush()
                header = stream.readline(64)
                if not header.startswith(b'A') or not header[1:].strip().isdigit():
                    raise ValueError(f'{command} returned {header!r}')
                size = int(header[1:])
                if not 0 < size <= 128 * 1024**2:
                    raise ValueError('unexpected reply size')
                body = stream.read(size)
                if len(body) != size or not body.endswith(b'\n') or stream.readline(4) != b'C\n':
                    raise ValueError('incomplete reply')
                duration = (time.perf_counter_ns() - started) / 1000
                digest = hashlib.sha256(body).hexdigest()
                if not samples:
                    first_hash = digest
                if digest != first_hash:
                    raise ValueError(f'changed result for {command}')
                samples.append(duration)
    first, *warm = samples
    return dict(query=command, bytes=size, sha256=first_hash, first_us=first,
                median_us=statistics.median(warm), p95_us=sorted(warm)[math.ceil(.95 * requests) - 1])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port', required=True, type=int)
    parser.add_argument('--requests', type=int, default=40, choices=range(1, 901), metavar='1..900')
    parser.add_argument('queries', nargs='+')
    args = parser.parse_args()
    if any(not s.startswith(('!a', '!i', '!6', '!g')) or not s.isprintable() for s in args.queries):
        parser.error('provide single-line IRRd query commands')
    print(json.dumps([measure(args.port, s, args.requests) for s in args.queries], indent=2))


if __name__ == '__main__':
    main()
