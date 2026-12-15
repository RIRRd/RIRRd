#!/usr/bin/env python3
"""Validate equal workloads/correctness and summarize raw round metrics."""

import argparse, json, pathlib, statistics

METRICS = [
    "atomic_load_ms",
    "point_ms",
    "range_ms",
    "update_ms",
    "delete_ms",
    "single_commit_ms",
    "close_ms",
    "reopen_ms",
    "reopen_point_ms",
    "main_process_vm_hwm_kib",
]


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--ext4", type=pathlib.Path, required=True)
    p.add_argument("--btrfs", type=pathlib.Path, required=True)
    p.add_argument("--corpus-manifest", type=pathlib.Path, required=True)
    p.add_argument("--output", type=pathlib.Path, required=True)
    args = p.parse_args()
    data = {
        "schema_version": 1,
        "corpus": json.loads(args.corpus_manifest.read_text()),
        "filesystems": {},
    }
    hashes = set()
    binaries = set()
    for fs, path in [("ext4", args.ext4), ("btrfs", args.btrfs)]:
        raw = json.loads(path.read_text())
        assert len(raw["reports"]) == 9
        assert raw["manifest"]["corpus_sha256"] == data["corpus"]["sha256"]
        binaries.add(raw["manifest"]["binary_sha256"])
        stats = {}
        for engine in ["redb", "surrealkv", "surrealkv-zstd"]:
            rows = [r for r in raw["reports"] if r["engine"] == engine]
            assert {r["round"] for r in rows} == {0, 1, 2}
            assert all(
                r["records"] == 60000
                and r["point_queries"] == 100000
                and r["range_queries"] == 4000
                and r["ipv4_prefix_queries"] > 0
                and r["ipv6_prefix_queries"] > 0
                and all(r["checks"].values())
                for r in rows
            )
            hashes.update(r["final_sha256"] for r in rows)
            stats[engine] = {
                key: {
                    "median": statistics.median(r[key] for r in rows),
                    "min": min(r[key] for r in rows),
                    "max": max(r[key] for r in rows),
                }
                for key in METRICS
            }
            stats[engine]["closed_logical_file_bytes_median"] = statistics.median(
                r["final_space"]["logical_file_bytes"] for r in rows
            )
            stats[engine]["closed_allocated_file_bytes_median"] = statistics.median(
                r["final_space"]["allocated_file_bytes"] for r in rows
            )
            if fs == "btrfs":
                stats[engine]["compsize_data_disk_bytes_median"] = statistics.median(
                    r["compsize_data_disk_bytes"] for r in rows
                )
        maintenance = json.loads(path.with_name("maintenance.json").read_text())
        assert all(
            r["logical_sha256_before"] == r["logical_sha256_after"] and r["changed"]
            for r in maintenance
        )
        data["filesystems"][fs] = {
            "manifest": raw["manifest"],
            "summary": stats,
            "rounds": raw["reports"],
            "redb_maintenance": maintenance,
        }
    assert len(hashes) == len(binaries) == 1
    data.update(
        final_logical_sha256=hashes.pop(), measured_binary_sha256=binaries.pop(), rounds_passed=18
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(data, indent=2) + "\n")
    print(args.output, flush=True)


if __name__ == "__main__":
    main()
