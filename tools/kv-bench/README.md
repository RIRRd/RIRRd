# Isolated IRR key-value storage evaluation

This is an independent Linux-only benchmark package. Its manifest and lock do not change the daemon dependencies. It creates fresh private databases and never opens the serving registry. Raw public objects are kept outside Git.

## Repeat

```sh
cargo build --release --locked --jobs 2 --manifest-path tools/kv-bench/Cargo.toml
python3 tools/kv-bench/prepare.py --output /var/tmp/irr-kv-corpus --per-feed 10000
python3 tools/kv-bench/run.py \
  --binary tools/kv-bench/target/release/irrd-kv-bench \
  --corpus /var/tmp/irr-kv-corpus/corpus.jsonl \
  --output /var/tmp/irr-kv-rounds --rounds 3
python3 tools/kv-bench/maintenance.py \
  --binary tools/kv-bench/target/release/compact-redb \
  --results /var/tmp/irr-kv-rounds/results.json
```

Use absolute binary/corpus paths when invoking through a service manager. Run in a dedicated systemd scope/service with `MemoryMax=5G`, `MemorySwapMax=0`, `CPUQuota=200%`, `Nice=15`, `IOWeight=10`, `RuntimeMaxSec=1800`, and `LimitFSIZE=2G`. Compilation uses at most two jobs. The runner additionally polls time, aggregate output allocation (8 GiB), filesystem free space (8 GiB), root free space (20 GiB), and bounded stdout/stderr. These polled guards are observations, not a filesystem quota.

Outputs must be absent. Never point the internal `crash` helper at a database outside this benchmark. The optional compact helper requires the benchmark manifest and a redb round directory. Output databases are retained for inspection; there is no recursive cleanup command.

For Btrfs, use a new private experiment subvolume so parent rollback snapshots do not share its extents. Pass `--compsize /path/to/compsize` to the runner and maintenance script. `st_blocks*512` is recorded but is not compressed physical usage on Btrfs; `compsize TOTAL Disk Usage` measures data extents, excluding filesystem metadata and backing-image reservation.

`report.py` combines the two three-round result files, verifies equal input/binary hashes and checks, and emits the raw metrics plus median/min/max. It requires the shipped 60,000-object workload. Fresh downloads can differ: retain the corpus and its SHA-256 to repeat an exact run. The committed evaluation explains the model and limits.
