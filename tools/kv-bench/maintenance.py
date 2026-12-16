#!/usr/bin/env python3
"""Optional offline redb compact control, restricted by its benchmark ownership manifest."""

import argparse, json, pathlib, subprocess


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--binary", type=pathlib.Path, required=True)
    p.add_argument("--results", type=pathlib.Path, required=True)
    p.add_argument("--compsize", type=pathlib.Path)
    args = p.parse_args()
    data = json.loads(args.results.read_text())
    reports = []
    for row in data["reports"]:
        if row["engine"] != "redb":
            continue
        directory = args.results.parent / (str(row["round"]) + "-redb")
        output = subprocess.check_output(
            [str(args.binary), str(directory), row["final_sha256"]], text=True, timeout=300
        )
        report = json.loads(output)
        report["round"] = row["round"]
        if args.compsize:
            physical = subprocess.check_output(
                [str(args.compsize), "-b", str(directory)], text=True, timeout=30
            )
            report["compsize_data_disk_bytes_after"] = int(
                next(line.split()[2] for line in physical.splitlines() if line.startswith("TOTAL"))
            )
        reports.append(report)
    path = args.results.parent / "maintenance.json"
    path.write_text(json.dumps(reports, indent=2) + "\n")
    print(path, flush=True)


if __name__ == "__main__":
    main()
