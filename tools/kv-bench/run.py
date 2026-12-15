#!/usr/bin/env python3
"""Sequential, bounded subprocess rounds; preserves raw reports and sample peaks."""

import argparse, datetime, hashlib, json, os, pathlib, shutil, subprocess, time


def size(root):
    logical = allocated = 0
    if not root.exists():
        return dict(logical_file_bytes=0, allocated_file_bytes=0)
    for base, dirs, files in os.walk(root):
        for name in files:
            try:
                s = os.stat(os.path.join(base, name), follow_symlinks=False)
            except FileNotFoundError:
                continue
            logical += s.st_size
            allocated += s.st_blocks * 512
    return dict(logical_file_bytes=logical, allocated_file_bytes=allocated)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", type=pathlib.Path, required=True)
    ap.add_argument("--corpus", type=pathlib.Path, required=True)
    ap.add_argument("--output", type=pathlib.Path, required=True)
    ap.add_argument("--rounds", type=int, default=3)
    ap.add_argument("--engines", default="redb,surrealkv,surrealkv-zstd")
    ap.add_argument("--compsize", type=pathlib.Path)
    args = ap.parse_args()
    assert 1 <= args.rounds <= 5 and not args.output.exists()
    args.output.mkdir(mode=0o700, parents=True)
    engines = args.engines.split(",")
    assert set(engines) <= {"redb", "surrealkv", "surrealkv-zstd"}
    owner = dict(
        kind="isolated-kv-bench",
        created_at=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        corpus_sha256=hashlib.sha256(args.corpus.read_bytes()).hexdigest(),
        binary_sha256=hashlib.sha256(args.binary.read_bytes()).hexdigest(),
        filesystem=subprocess.check_output(
            ["findmnt", "-nro", "FSTYPE", "-T", str(args.output)], text=True
        ).strip(),
        rounds=args.rounds,
    )
    (args.output / "manifest.json").write_text(json.dumps(owner, indent=2) + "\n")
    reports = []
    for round_id in range(args.rounds):
        order = engines[round_id % len(engines) :] + engines[: round_id % len(engines)]
        for engine in order:
            label = f"{round_id}-{engine}"
            db = args.output / label
            out = args.output / (label + ".stdout")
            err = args.output / (label + ".stderr")
            max_size = dict(logical_file_bytes=0, allocated_file_bytes=0)
            samples = 0
            max_gap = 0.0
            previous = None
            started = time.monotonic()
            with out.open("wb") as stdout, err.open("wb") as stderr:
                child = subprocess.Popen(
                    [str(args.binary), "bench", engine, str(args.corpus), str(db)],
                    stdout=stdout,
                    stderr=stderr,
                )
                try:
                    while child.poll() is None:
                        now = time.monotonic()
                        max_gap = max(max_gap, now - previous) if previous else 0
                        previous = now
                        sample = size(db)
                        samples += 1
                        for key, value in sample.items():
                            max_size[key] = max(max_size[key], value)
                        fs_free = shutil.disk_usage(args.output).free
                        if (
                            now - started > 600
                            or size(args.output)["allocated_file_bytes"] > 8 * 1024**3
                            or fs_free < 8 * 1024**3
                            or shutil.disk_usage("/").free < 20 * 1024**3
                            or out.stat().st_size > 1024**2
                            or err.stat().st_size > 1024**2
                        ):
                            raise RuntimeError("time/disk/output budget reached")
                        time.sleep(0.1)
                    if child.returncode:
                        raise RuntimeError(f"{label} failed: " + err.read_text()[-8192:])
                finally:
                    if child.poll() is None:
                        child.terminate()
                    try:
                        child.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait()
            report = json.loads(out.read_text())
            if args.compsize:
                physical = subprocess.check_output(
                    [str(args.compsize), "-b", str(db)], text=True, timeout=30
                )
                report["compsize_data_disk_bytes"] = int(
                    next(
                        line.split()[2]
                        for line in physical.splitlines()
                        if line.startswith("TOTAL")
                    )
                )
                report["compsize_output"] = physical
            report.update(
                round=round_id,
                wall_seconds=time.monotonic() - started,
                disk_sample_max=max_size,
                disk_samples=samples,
                disk_largest_gap_seconds=max_gap,
            )
            reports.append(report)
            (args.output / "results.json").write_text(
                json.dumps(dict(manifest=owner, reports=reports), indent=2) + "\n"
            )
            print(
                json.dumps(
                    {
                        key: report[key]
                        for key in [
                            "engine",
                            "round",
                            "atomic_load_ms",
                            "point_ms",
                            "range_ms",
                            "update_ms",
                            "single_commit_ms",
                            "reopen_ms",
                            "main_process_vm_hwm_kib",
                            "final_sha256",
                        ]
                    }
                ),
                flush=True,
            )
    print("all rounds passed", flush=True)


if __name__ == "__main__":
    main()
