# RPKI snapshot benchmark

[Operator guide](../operations/RPKI.md) · [Test workload](../../src/rpki/workload.rs) · [All tests](../TESTING.md)

This experiment measures decoding, in-memory indexing and origin checks on a frozen export. It excludes repository downloads, cryptographic validation, disk read time, health metadata parsing, HTTP and GraphQL. Use separate measurements when sizing a full validator.

## Method

Both Linux x86-64 release test binaries used Rust 1.99.1, the same locked dependencies and a single CPU affinity. The baseline used commit `64e0726` with just the benchmark added. One warm-up per binary preceded five timed runs each, alternating which binary ran first. Other work on the VM could affect timing. Peak RSS covers the whole test process including input bytes.

The input contained 1,048,605 VRPs. SHA-256 was `6f07a8867d8089864b1fe7b5759a5a6ebb9e73969a591b09cca03eac52cf0a90`. It is omitted from Git. Each run selects 500,000 rows deterministically from the origin index. One third retain the original ASN and prefix, one third flip the low ASN bit, and the remainder extend the network to a host route. Other covering authorizations can still validate a changed query. Lookup time includes sampling.

## Reproduce with your own export

Use a trusted local JSON file. Freeze one copy for both revisions. The offline benchmark uses a fixed expiry cutoff for repeatability. Production expiry checks remain enabled.

~~~sh
export RIRRD_BENCH_EXPORT=/absolute/path/to/export.json
cargo test --locked --release --bin rust-irrd rpki::workload::frozen_export -- --exact --ignored --nocapture
~~~

For memory measurements, run the compiled test executable directly under a process monitor. Measuring Cargo also counts the compiler. Compare validity totals and run the regular tests before interpreting timing changes.

## Results

| Median of five runs | Baseline | Updated | Reduction |
| --- | ---: | ---: | ---: |
| Decode | 690 ms | 488 ms | 29.3% |
| Decode plus index | 932 ms | 714 ms | 23.4% |
| 500,000 lookups | 1,602 ms | 980 ms | 38.8% |
| Peak resident memory | 336.8 MiB | 193.1 MiB | 42.7% |

Every run returned 171,537 valid results. Matching totals alone cannot prove correctness.
The [regression suite](../../src/rpki/workload.rs) also compares indexed searches with full-array searches and checks both address families before and after expiry.

The reader now converts each input row immediately and interns trust-anchor names. Large prefix-length buckets get a directory of offsets keyed by up to 14 high address bits. Smaller buckets retain direct binary search. Expiry rebuilds the offsets after removing rows.

[Raw trial measurements](rpki-snapshot.json)
