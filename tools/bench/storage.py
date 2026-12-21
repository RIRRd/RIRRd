#!/usr/bin/env python3
"""Compare fresh RIRRd snapshot imports and verified database sizes."""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile
import time

CONFIG = """\
database = "registry.redb"
database_cache_mib = 64
sources = ["PERF"]
listen = "127.0.0.1:0"
max_connections = 64
io_timeout_seconds = 30
max_snapshot_bytes = 134217728
worker_threads = 2
"""


def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def run_json(command, cwd):
    start = time.perf_counter()
    result = subprocess.run(command, cwd=cwd, stdin=subprocess.DEVNULL,
                            capture_output=True, timeout=300)
    elapsed = time.perf_counter() - start
    if result.returncode:
        detail = result.stderr.decode(errors='replace').strip()[-1500:]
        raise RuntimeError(f'{command} exited {result.returncode}: {detail}')
    value = json.loads(result.stdout)
    if not isinstance(value, dict):
        raise ValueError(f'expected a JSON object from {command}')
    return value, elapsed


def measure(binary, variant, folder, snapshot, fixture):
    if digest(snapshot) != fixture['sha256']:
        raise ValueError('fixture changed before import')
    config = folder / 'irrd.toml'
    config.write_text(CONFIG, encoding='ascii')
    cli = [binary, '--config', config]
    args = ['import', 'snapshot', '--source', 'PERF', '--file', snapshot]
    if variant == 'compact-writable':
        args.append('--compact')
    elif variant == 'compact-read-only':
        args.append('--compact-read-only')
    imported, wall = run_json(cli + args, folder)
    if imported.get('source') != 'PERF' or imported.get('objects') != fixture['objects']:
        raise ValueError(f'unexpected import result: {imported}')
    seconds = imported['elapsed_seconds']
    if type(seconds) not in (float, int) or not math.isfinite(seconds) or seconds <= 0:
        raise ValueError(f'invalid import duration: {seconds}')
    # Measure the closed database before a separate process opens it for verification.
    database = folder / 'registry.redb'
    stat = database.stat()
    if not stat.st_size:
        raise ValueError('empty imported database')
    verified, verify_wall = run_json(cli + ['database', 'verify'], folder)
    if verified.get('objects') != fixture['objects']:
        raise ValueError(f'unexpected verification result: {verified}')
    # Guard against accidentally comparing an old read-only image as writable.
    if variant == 'compact-read-only':
        if imported.get('format') != 'compact-v1':
            raise ValueError('missing read-only image marker')
    elif variant != 'before-writable':
        stats, _ = run_json(cli + ['database', 'stats'], folder)
        if stats.get('compact') is not (variant == 'compact-writable'):
            raise ValueError(f'unexpected database format for {variant}')
    return dict(import_seconds=seconds, wall_seconds=wall, verify_seconds=verify_wall,
                logical_bytes=stat.st_size,
                allocated_bytes=stat.st_blocks * 512 if hasattr(stat, 'st_blocks') else None)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--candidate', required=True, type=Path)
    parser.add_argument('--before', type=Path, help='earlier binary for a writable baseline')
    parser.add_argument('--trials', type=int, default=3, help='fresh imports per variant')
    parser.add_argument('--scratch', type=Path, help='existing directory on the filesystem to test')
    args = parser.parse_args()
    if args.trials < 1:
        parser.error('--trials must be positive')

    candidate = args.candidate.resolve(strict=True)
    variants = dict.fromkeys(('writable', 'compact-writable', 'compact-read-only'), candidate)
    if args.before:
        variants['before-writable'] = args.before.resolve(strict=True)
    hashes = {name: digest(binary) for name, binary in variants.items()}
    generator = Path(__file__).resolve().with_name('generate_fixture.py')
    rows = []
    order = list(variants)
    with tempfile.TemporaryDirectory(dir=args.scratch, prefix='rirrd-import-') as work:
        root = Path(work).resolve()
        snapshot = root / 'fixture.rpsl'
        fixture, _ = run_json([sys.executable, generator, snapshot], root)
        if fixture.get('objects') != 100_000 or fixture.get('source') != 'PERF':
            raise ValueError('expected the 100,000-object PERF fixture')
        for trial in range(1, args.trials + 1):
            for name in order:
                print(f'Trial {trial}/{args.trials} {name}', file=sys.stderr, flush=True)
                with tempfile.TemporaryDirectory(dir=root) as empty:
                    metrics = measure(variants[name], name, Path(empty), snapshot, fixture)
                rows.append(dict(trial=trial, variant=name, verified_objects=fixture['objects'],
                                 **metrics))
            order = order[1:] + order[:1]

    medians = {}
    for name, binary in variants.items():
        if digest(binary) != hashes[name]:
            raise ValueError(f'{name} binary changed during comparison')
        samples = [row for row in rows if row['variant'] == name]
        medians[name] = {
            key: statistics.median(row[key] for row in samples) if samples[0][key] is not None else None
            for key in ('import_seconds', 'wall_seconds', 'verify_seconds', 'logical_bytes', 'allocated_bytes')
        }
    cpus = sorted(os.sched_getaffinity(0)) if hasattr(os, 'sched_getaffinity') else None
    print(json.dumps(dict(fixture=fixture, binary_sha256=hashes, trials=args.trials,
                          cpus=cpus, runs=rows, medians=medians), indent=2))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.TimeoutExpired) as error:
        sys.exit(f'Storage comparison failed: {error}')
