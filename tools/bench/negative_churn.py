#!/usr/bin/env python3
"""Time multi-source WHOIS point lookups of unseen keys on a writable compact registry.

Builds a deterministic 21-source synthetic registry with each binary, serves it
on loopback and sends pipelined batches of 512 queries, one client at a time.
Every reply is validated and hashed. Runtime data stays outside Git.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import socket
import statistics
import subprocess
import sys
import tempfile
import time

BATCH = 512
# A few large registries and a long tail, as in a production source list.
SIZES = [60000, 40000, 30000, 20000, 15000, 10000, 8000, 6000, 5000, 4000, 3000,
         2500, 2000, 1500, 1000, 800, 600, 400, 300, 200, 100]
SOURCES = [f'PERF{i:02}' for i in range(len(SIZES))]
BASE = 4200000000  # RFC 6996 private-use ASNs.
STORED = 41000  # Object numbers below this exist in at least one source.
PROFILES = ('reproducer', 'churn-clustered', 'churn-scattered', 'repeat-hits', 'unseen-hits')


def members(index):
    """Stored object numbers of one source. Each uses AS(BASE + 3n). Neighbouring
    sources overlap, so a hit usually follows misses in other sources."""
    start = sum(SIZES[:index]) // 5
    return range(start, start + SIZES[index] * 2 // 5)


def generate(folder):
    digest = hashlib.sha256()
    objects = 0
    for index, source in enumerate(SOURCES):
        tail = f'mnt-by: BENCH-MNT\nsource: {source}\n\n'
        rows = [f'mntner: BENCH-MNT\nupd-to: bench@example.invalid\nauth: BCRYPT-PW DummyValue\n{tail}']
        for n in members(index):
            asn = BASE + 3 * n
            rows.append(f'aut-num: AS{asn}\nas-name: AS-BENCH-{n}\ndescr: Synthetic benchmark record {n}\n{tail}')
            if n % 4 != 3:
                rows.append(f'route: 10.{n >> 16}.{(n >> 8) & 255}.{n & 255}/32\norigin: AS{asn}\n'
                            f'descr: Synthetic IPv4 benchmark\n{tail}')
            if n % 2 == 0:
                rows.append(f'route6: 2001:db8:{n:x}::/48\norigin: AS{asn}\ndescr: Synthetic IPv6 benchmark\n{tail}')
            if n % 4 == 0:
                rows.append(f'as-set: AS-BENCH-{n:06}\nmembers: AS{asn}, AS{asn + 3}\n{tail}')
        data = ''.join(rows).encode('ascii')
        (folder / f'{source}.rpsl').write_bytes(data)
        digest.update(data)
        objects += len(rows)
    return dict(sources=len(SOURCES), objects=objects, sha256=digest.hexdigest())


def queries(profile, batch):
    """One batch. Scattered misses fall between stored keys all over the key
    space. The other misses sort after every stored key of their class."""
    if profile == 'reproducer':
        # The shape of the production report. New, absent ASNs alternate between
        # exact and origin lookups. Every 64th query is a stored positive control.
        first = BASE + 1000000 + batch * BATCH
        return [f'!maut-num,AS{BASE + 3 * ((batch * 8 + j // 64) * 997 % STORED)}' if j % 64 == 0
                else f'!maut-num,AS{first + j}' if j % 2 == 0 else f'!gAS{first + j}' for j in range(BATCH)]
    out = []
    churn = profile.startswith('churn')
    for i in range(BATCH):
        serial = (0 if profile == 'repeat-hits' else batch * BATCH) + i
        # A fixed odd stride visits the stored object numbers without repetition.
        n = serial if profile == 'churn-clustered' else serial * 7919 % STORED
        kind = i % 20
        if not churn:
            # Select an object number that has the requested class.
            if 8 <= kind < 13 or 15 <= kind < 18:
                n -= n % 4 == 3
            elif 13 <= kind < 15:
                n -= n % 4
            elif kind >= 18:
                n -= n % 2
        asn = BASE + 3 * n + {'churn-clustered': 90000000, 'churn-scattered': 1}.get(profile, 0)
        if kind < 8:
            out.append(f'!maut-num,AS{asn}')
        elif kind < 13:
            net = 203 if profile == 'churn-clustered' else 10
            out.append(f'!mroute,{net}.{n >> 16}.{(n >> 8) & 255}.{n & 255}/32AS{asn}')
        elif kind < 15:
            name = 'NONE' if profile == 'churn-clustered' else 'BENCH'
            out.append(f'!mas-set,AS-{name}-{n - n % 4 + 2 * churn:06}')
        elif kind < 18:
            out.append(f'!gAS{asn}')
        else:
            out.append(f'!6AS{asn}')
    return out


def exchange(stream, lines, digest):
    """Send one pipelined batch and return the wall time and number of hits."""
    begin = time.perf_counter()
    stream.write(''.join(line + '\n' for line in lines).encode('ascii'))
    stream.flush()
    hits = 0
    for line in lines:
        head = stream.readline()
        digest.update(head)
        if head.startswith(b'A'):
            body = stream.read(int(head[1:]))
            digest.update(body)
            if not body.endswith(b'\n') or stream.readline() != b'C\n':
                raise ValueError(f'invalid framing for {line}')
            hits += 1
        elif head not in (b'C\n', b'D\n'):
            raise ValueError(f'unexpected response to {line}: {head!r}')
    return time.perf_counter() - begin, hits


def memory(pid):
    fields = {}
    for line in Path(f'/proc/{pid}/smaps_rollup').read_text().splitlines()[1:]:
        name, value = line.split(':')
        fields[name] = int(value.split()[0]) * 1024
    return dict(rss_bytes=fields['Rss'], pss_bytes=fields['Pss'], anonymous_bytes=fields['Anonymous'])


def free_port():
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        return probe.getsockname()[1]


def serve(binary, folder, profile, batches):
    port = free_port()
    config = folder / 'serve.toml'
    config.write_text((folder / 'irrd.toml').read_text().replace('127.0.0.1:0', f'127.0.0.1:{port}'))
    # The packaged service limits glibc arenas. Measure memory the same way.
    server = subprocess.Popen([binary, '--config', config, 'server'], cwd=folder, stdin=subprocess.DEVNULL,
                              env=dict(os.environ, MALLOC_ARENA_MAX='4'),
                              stdout=subprocess.DEVNULL, stderr=(folder / 'server.log').open('ab'))

    def connect():
        deadline = time.monotonic() + 30
        while True:
            try:
                connection = socket.create_connection(('127.0.0.1', port), timeout=120)
                stream = connection.makefile('rwb')
                stream.write(b'!!\n')
                return connection, stream
            except OSError:
                if server.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError(f'server did not start; see {folder}/server.log')
                time.sleep(0.05)

    def close(connection, stream):
        stream.write(b'!q\n')
        stream.close()
        connection.close()

    try:
        connection, stream = connect()
        idle = memory(server.pid)
        seconds = []
        digest = hashlib.sha256()
        expected = BATCH // 64 if profile == 'reproducer' else 0 if profile.startswith('churn') else BATCH
        for batch in range(batches):
            if batch:
                # One session per batch. A session accepts 1,024 queries.
                close(connection, stream)
                connection, stream = connect()
            elapsed, hits = exchange(stream, queries(profile, batch), digest)
            if hits != expected:
                raise ValueError(f'{profile} batch {batch} returned {hits} hits')
            seconds.append(elapsed)
        after = memory(server.pid)
        close(connection, stream)
        return dict(batch_seconds=seconds, first_batch_seconds=seconds[0],
                    median_batch_seconds=statistics.median(seconds), max_batch_seconds=max(seconds),
                    queries_per_second=BATCH / statistics.median(seconds), idle=idle, after=after,
                    reply_sha256=digest.hexdigest())
    finally:
        server.terminate()
        server.wait(timeout=30)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', action='append', required=True, metavar='LABEL=PATH')
    parser.add_argument('--trials', type=int, default=3)
    parser.add_argument('--batches', type=int, default=20, help='512-query batches per profile')
    parser.add_argument('--scratch', type=Path, help='existing directory on the filesystem to test')
    args = parser.parse_args()
    binaries = {}
    for item in args.binary:
        label, _, path = item.partition('=')
        binaries[label] = Path(path).resolve(strict=True)
    with tempfile.TemporaryDirectory(dir=args.scratch, prefix='rirrd-churn-') as work:
        root = Path(work).resolve()
        fixture = generate(root)
        if fixture['objects'] < 100000:
            raise ValueError('fixture is too small')
        # Query the long tail first, as a hit in a large registry then follows many misses.
        listed = ', '.join(f'"{source}"' for source in reversed(SOURCES))
        for label, binary in binaries.items():
            folder = root / label
            folder.mkdir()
            (folder / 'irrd.toml').write_text(
                f'database = "registry.redb"\nsources = [{listed}]\nlisten = "127.0.0.1:0"\n'
                'max_connections = 8\nio_timeout_seconds = 120\nmax_snapshot_bytes = 134217728\n')
            for source in SOURCES:
                print(f'Import {label} {source}', file=sys.stderr, flush=True)
                subprocess.run([binary, '--config', 'irrd.toml', 'import', 'snapshot', '--compact', '--source', source,
                                '--file', root / f'{source}.rpsl'], cwd=folder, check=True,
                               stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, timeout=600)
        runs = []
        order = list(binaries)
        for trial in range(1, args.trials + 1):
            for profile in PROFILES:
                for label in order:
                    # The report used eight batches.
                    count = 8 if profile == 'reproducer' else args.batches
                    result = serve(binaries[label], root / label, profile, count)
                    print(f'Trial {trial} {profile} {label}: median {result["median_batch_seconds"]:.4f} s, '
                          f'RSS {result["after"]["rss_bytes"] / 2**20:.1f} MiB', file=sys.stderr, flush=True)
                    runs.append(dict(trial=trial, profile=profile, binary=label, **result))
            order = order[1:] + order[:1]
        # Every build must return the same bytes for the same queries.
        for profile in PROFILES:
            if len({row['reply_sha256'] for row in runs if row['profile'] == profile}) != 1:
                raise ValueError(f'{profile} replies differ between runs or binaries')
        medians = {}
        for label in binaries:
            for profile in PROFILES:
                rows = [row for row in runs if (row['binary'], row['profile']) == (label, profile)]
                medians[f'{label} {profile}'] = dict(
                    reply_sha256=rows[0]['reply_sha256'],
                    first_batch_seconds=statistics.median(row['first_batch_seconds'] for row in rows),
                    median_batch_seconds=statistics.median(row['median_batch_seconds'] for row in rows),
                    queries_per_second=statistics.median(row['queries_per_second'] for row in rows),
                    idle_rss_bytes=statistics.median(row['idle']['rss_bytes'] for row in rows),
                    rss_bytes=statistics.median(row['after']['rss_bytes'] for row in rows),
                    pss_bytes=statistics.median(row['after']['pss_bytes'] for row in rows),
                    anonymous_bytes=statistics.median(row['after']['anonymous_bytes'] for row in rows))
        database = {label: (root / label / 'registry.redb').stat().st_size for label in binaries}
    hashes = {label: hashlib.file_digest(path.open('rb'), 'sha256').hexdigest() for label, path in binaries.items()}
    cpus = sorted(os.sched_getaffinity(0)) if hasattr(os, 'sched_getaffinity') else None
    print(json.dumps(dict(fixture=fixture, batch=BATCH, batches=args.batches, trials=args.trials, cpus=cpus,
                          binary_sha256=hashes, database_bytes=database, runs=runs, medians=medians), indent=2))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        sys.exit(f'Negative churn benchmark failed: {error}')
