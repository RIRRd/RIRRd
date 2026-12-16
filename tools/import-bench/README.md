# Import and RPSL benchmark

This independent workspace compiles the actual repository `src/import.rs` and
`src/rpsl.rs` through path modules. It opens local files only and has no database,
listener, or acquisition logic. Its dependency versions match the production lock
at the recorded baseline. No production manifest changes are needed.

~~~
CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR=/var/tmp/rirrd-import-target \
  nice -n 15 ionice -c 3 cargo test --release --manifest-path tools/import-bench/Cargo.toml
CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR=/var/tmp/rirrd-import-target \
  nice -n 15 ionice -c 3 cargo build --release --manifest-path tools/import-bench/Cargo.toml
nice -n 15 ionice -c 3 python3 tools/import-bench/measure.py \
  /var/tmp/rirrd-import-target/release/rirrd-import-bench snapshot /PRIVATE/input.rpsl 21
~~~

Modes:
- `snapshot`: production streaming split, parse, and drop; one record at a time.
- `parse`: preload record text, then measure the borrowed parser API.
- `lookup`: preload, parse, and extract inverse attributes.
- `verify`: hash canonical identities, original text, and inverse entries in order.

All inputs are bounded to 1 GiB decoded and each record retains the production
8 MiB cap. Repetitions are capped at 1000. Parse/lookup deliberately retain the
whole input fixture; their RSS includes its spare String capacities and is not a
production memory measurement. The production stream keeps one record, plus two
fixed 64 KiB I/O buffers. It introduces no batch, queue or parser worker.

For allocation traffic, build separately with `--features allocations`.
That instrumented allocator counts allocation/reallocation calls and requested
bytes; it is never used for the timing table. Requested byte traffic is not peak
live memory. `measure.py` records Linux process VmHWM after exec (poll interval
10 ms), as well as CPU and wall time. It avoids confusing Python's fork-time RSS
with the native process's resident set.

For a baseline, copy this unchanged harness into the same relative location in a
separate baseline checkout, build there, and preserve both executables. Alternate
baseline/optimized runs on exactly the same files; the shared VM is not a dedicated
benchmark machine. Warm-cache numbers do not measure download speed, disk-cold
performance, storage insertion or end-to-end database rebuilds.

## Recorded results

Full fresh LACNIC export: 32,657 objects /19,624,588 decoded bytes. Independent
mixed slice: 50,000 objects /23,367,475 bytes from APNIC, RIPE, ARIN and RADB.
Raw inputs are private benchmark scratch; receipt hashes and measurements are in
[results.json](results.json).

Three alternating A/B rounds, five passes each, release-like Rust:

| Mode | Before | After | Throughput gain |
| --- | ---: | ---: | ---: |
| LACNIC streaming plain |126.81 ms|120.32 ms|5.4%|
| LACNIC streaming gzip |136.73 ms|130.32 ms|4.9%|
| Mixed streaming plain |201.53 ms|172.14 ms|17.1%|
| LACNIC parsing API |83.48 ms|81.96 ms|1.9%|
| Mixed parsing API |120.12 ms|117.10 ms|2.6%|

Streaming peak sampled RSS remained about 2.5–2.9 MiB. Larger initial record
capacity raises RSS in the artificial whole-fixture preloading modes (LACNIC
about 29.1→34.9 MiB), without growing production buffering with dataset size.

Separate one-pass allocation counts:

| Mode | Before | After | Reduction |
| --- | ---: | ---: | ---: |
| LACNIC parsing API |313,647|201,171|35.9%|
| LACNIC streaming |442,954|232,430|47.5%|
| Mixed parsing API |475,753|310,126|34.8%|
| Mixed streaming |682,231|327,738|52.0%|

Ordered identity/text/inverse fingerprints matched on all 82,657 public objects.
A separate comparison against the original parser matched 50,000 generated valid
and invalid cases, including exact error strings. The ordinary release tests also
exercise folded attributes, UTF-8, large policies, record limits, concatenated gzip
members, corrupt/truncated trailers, fused failure ordering, and owned-text buffer
retention.

## Comparison with the reference implementation

The inspected `paradoxnetworks/rust-irrd` revision
`4a473e98d2eb18e6b7591c396af3873e48b5296c` import code batches up to 4096 texts or
its byte threshold, then creates scoped parser threads and writes ordered results.
Its RPSL parser uses borrowed scalar values and allocates when unfolding fields.
Its paragraph reader also has bounded byte scanning, but replacement decoding,
oversize skipping and comment rewriting differ from our stricter snapshot contract.

These changes implement the applicable allocation and I/O improvements in our own
parser: borrow identity fields until a continuation requires ownership; avoid
temporary uppercase copies; normalize folded values without a temporary vector;
start records with a modest fixed capacity; use fixed larger I/O buffers.
Submission credential rejection, UTF-8 errors, byte limits, original text, class
and key rules, duplicate handling, record ordering and terminal error behavior
remain in the existing path. No reference code was copied. Parallel parse batches
were not introduced: the measured benefit comes without increasing the number of
resident objects or adding cancellation/reordering behavior to storage imports.
