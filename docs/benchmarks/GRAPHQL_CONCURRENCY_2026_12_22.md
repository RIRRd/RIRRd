# Concurrent GraphQL lookups on compact storage: 22 December 2026

**This is a synthetic benchmark in a shared 4-core container, not the
production VM.** Other jobs used part of the host during most samples. Compare
builds within a table. Do not compare these rates with earlier reports.

With six clients on their own threads, median throughput rose from 19,905 to
42,016 queries/s against `678c56e`, and p99 fell from 0.777 to 0.436 ms. The
size of the gain depends on the load client and the server configuration. Two
profiles below show little or no gain, and one is slower.

## Where the time went

At `678c56e` each GraphQL request moved from an I/O task to a blocking worker
and back. In a CPU-time profile with six clients, 20.6% of samples were in the
thread wake-up system call. The shared page cache lookup took 0.3% and waiting
for its lock 0.5%, so cache sharding was not the limit on this fixture.

A small plain query now starts on the I/O task. If the pinned snapshot is open
and every requested key is on a decoded page already in memory, the response
finishes there. Otherwise the same operation continues on one blocking worker
with the usual admission, work limits and cancellation. Nothing caches query
results, and stores with visibility filters always use the worker.

## Method

- Builds: `30ed00f`, `678c56e` and `7c0af3e`, release profile.
- Fixture: `tools/bench/generate_fixture.py`, 100,000 objects, SHA-256
  `9fe1bf623acb0499df78537f4d097582c0fd1bba0fa4c99ae4b21a38dee3a0f2`,
  imported once by `678c56e` and served by all builds.
- Queries: exact aut-num lookups over 50,000 keys. `registry_load` validates
  every response.
- Each round starts a fresh server per build and reverses the build order.
  Two-second warm-up, then eight measured seconds. No build ran in this
  worktree during timing.
- A sample started after three seconds with at most 1.15 CPUs of other load.
  It was discarded and repeated if other jobs averaged over 1.2 CPUs. This
  rule did not look at the result: 5 samples were repeated in total.
- Server and client ran at a raised scheduling priority.

~~~sh
cargo build --release --locked --bin rust-irrd --example registry_load
python3 tools/bench/generate_fixture.py perf.rpsl
rust-irrd --config perf.toml import snapshot --source PERF --file perf.rpsl --compact
rust-irrd --config perf.toml server
registry_load --isolated --endpoint 127.0.0.1:29480 --mode graphql --clients 6 --seconds 8 --warmup 2
~~~

~~~toml
database = "perf.redb"
sources = ["PERF"]
listen = "127.0.0.1:29443"
http_listen = "127.0.0.1:29480"
max_connections = 64
io_timeout_seconds = 10
max_snapshot_bytes = 134217728
~~~

## Default server settings

Medians of five rounds. Each column is its own median.

| Clients | Build | Queries/s | p50 ms | p99 ms | p999 ms | Server CPUs | RSS MiB |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | `30ed00f` | 6,061 | 0.155 | 0.346 | 0.888 | 0.95 | 25.6 |
| 1 | `678c56e` | 5,610 | 0.156 | 0.388 | 0.949 | 0.95 | 25.3 |
| 1 | `7c0af3e` | 9,254 | 0.091 | 0.306 | 0.830 | 0.91 | 28.0 |
| 6 | `30ed00f` | 21,093 | 0.254 | 0.744 | 2.006 | 2.34 | 27.3 |
| 6 | `678c56e` | 19,905 | 0.267 | 0.777 | 1.983 | 2.35 | 27.2 |
| 6 | `7c0af3e` | 42,016 | 0.126 | 0.436 | 1.777 | 2.65 | 28.5 |

The six-client p999 difference is within the spread between rounds. Rounds
for `7c0af3e` ranged from 22,187 to 46,976 queries/s. The slow one also had
1.195 ms p99 and 38.5 MiB RSS. It is unexplained and included. It did not recur
in 30 further restarts (42,384 to 51,415 queries/s). `678c56e` had a similar
memory outlier of 35.5 MiB.

The higher typical RSS is file-backed. In a separate check of three restarts
with fresh copies of each executable, anonymous memory had a median of 15.5 MiB
for `30ed00f`, 15.6 MiB for `678c56e` and 14.8 MiB for `7c0af3e`, with total RSS
of 30.8, 30.7 and 30.2 MiB.

## The load client matters

By default `registry_load` runs all clients on one shared runtime. That hides
most of the gain, because one client's reply can wait behind another client's
validation. `--isolated` gives each client its own thread. Six clients, five
rounds, default shared runtime:

| Build | Queries/s | p50 ms | p99 ms | p999 ms | Server CPUs |
| --- | ---: | ---: | ---: | ---: | ---: |
| `30ed00f` | 21,324 | 0.250 | 0.739 | 2.224 | 2.28 |
| `678c56e` | 21,334 | 0.243 | 0.812 | 2.905 | 2.26 |
| `7c0af3e` | 24,008 | 0.201 | 0.871 | 3.255 | 1.59 |

Here throughput rises 13% while p99 and p999 are worse. Earlier reports used
this mode.

## Other profiles

Six isolated clients and five-second samples unless noted. The one-worker
profiles set `worker_threads = 1` and `max_blocking_threads = 4`. No samples
were repeated for background load here. The last two profiles also started
without waiting for a quiet host, so treat small differences as noise.

| Profile | Build | Queries/s | p99 ms | p999 ms | Server CPUs |
| --- | --- | ---: | ---: | ---: | ---: |
| One worker, four CPUs | `30ed00f` | 24,522 | 0.835 | 2.794 | 1.98 |
| | `678c56e` | 23,768 | 0.758 | 2.487 | 1.99 |
| | `7c0af3e` | 20,406 | 0.510 | 1.034 | 1.00 |
| One worker, server on one CPU | `30ed00f` | 14,853 | 1.245 | 1.678 | 1.00 |
| | `678c56e` | 15,085 | 1.151 | 1.759 | 1.00 |
| | `e781f83` | 16,608 | 0.723 | 1.324 | 1.00 |
| Larger than the page cache | `678c56e` | 6,969 | 3.183 | 5.799 | 2.39 |
| | `7c0af3e` | 7,053 | 3.293 | 5.657 | 2.43 |

- **One async worker with spare CPUs is slower**, by 14% against `678c56e`.
  Lookups that used to spread to blocking workers now stay on the single I/O
  thread. It uses half the CPU. Raise `worker_threads` to use more cores.
- The one-CPU row used `e781f83`, before the last cache change, with three
  four-second rounds.
- The larger fixture has 50,000 aut-nums with random remarks in a 41.9 MB
  database. Most lookups still need a worker, so there is no measurable gain.

## Tried and rejected

- Keeping every page that a hint pointed to, even when the key was not on it.
  On the larger fixture `e781f83` was 3.5% slower than `678c56e`. `7c0af3e` keeps
  only pages that answered. That difference is close to the noise.
- Waking another I/O worker before each lookup. With isolated clients it was
  slower (30,965 against 35,734 queries/s, four rounds).
- Yielding before each lookup. With the shared client it was 2% faster, within
  the noise, and it cost a third of single-client throughput.

[Every sample](results/graphql-concurrency-2026-12-22.json) is recorded,
except those repeated for background load.
