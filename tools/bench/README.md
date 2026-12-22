# Synthetic scale comparison

## Local snapshot import and disk use

Use Python 3.11 or newer and a release build. The local benchmark needs no
server, container or elevated permissions. From the repository root, run

```sh
cargo build --release --locked
python3 tools/bench/storage.py --candidate target/release/rust-irrd --trials 3 > "$HOME/rirrd-storage.json"
```

Add `--before /path/to/previous/rust-irrd` for an earlier writable baseline.
Use `--scratch /path/to/directory` to select an existing directory on the
filesystem you want to measure. The default is the system temporary directory.

The script generates one synthetic 100,000-object snapshot and rotates the
order of the following modes. Each import starts in a fresh directory.

| JSON variant | Snapshot import option | Intended use |
| --- | --- | --- |
| `writable` | Default | Standard writable registry |
| `compact-writable` | `--compact` | Compressed writable registry with multiple sources and updates |
| `compact-read-only` | `--compact-read-only` | Immutable image of one static source |
| `before-writable` | Default on `--before` binary | Optional baseline |

Each run must import and independently verify all 100,000 objects. The script
also checks the candidate's storage format outside the timed steps. Errors
stop the comparison with a nonzero exit status. Temporary databases are
discarded after verification.

The JSON includes binary and fixture hashes, runs and medians. Compare
`import_seconds` for the CLI timer and `wall_seconds` for the entire import
process. Verification runs separately. File sizes measure the closed database
before verification. `logical_bytes` is the file length. `allocated_bytes`
counts allocated blocks where supported and is null otherwise. Compression
and shared extents can change the physical space charged by the filesystem.
Keep the filesystem, CPU allocation and background load consistent across runs.

### Example measurements

On 20 December 2026, a Linux x86-64 VM ran the earlier benchmark with a 0.1.3
baseline and candidate [eb93a07](https://github.com/RIRRd/RIRRd/commit/eb93a07).
The processes shared four allowed CPUs, a 64 MiB writable cache and the same
ext4 filesystem. A separate registry was rebuilding in the background.
These are medians of three rotating trials with the generated fixture.
Each verification checked all 100,000 objects.

| Mode | Import | Verify | Logical bytes | Allocated bytes |
| --- | ---: | ---: | ---: | ---: |
| 0.1.3 writable | 2.595 s | 0.779 s | 135,278,592 | 112,058,368 |
| Candidate writable | 1.978 s | 0.554 s | 67,907,584 | 63,287,296 |
| Candidate read-only image | 0.497 s | 0.497 s | 1,923,542 | 1,925,120 |

That candidate predates writable compact storage. Its compact result corresponds
to the current `--compact-read-only` mode. Use the writable rows when comparing
deployments that accept updates. The fixture has repeated fields and ordered
keys, so real registries can differ substantially. See [compact storage](../../docs/operations/COMPACT_SNAPSHOTS.md)
for operating details.

## Multi-source lookups of unseen keys

`negative_churn.py` needs only release binaries and Python 3.11 or newer. It
imports a deterministic 21-source, 210,429-object synthetic registry into a
writable compact database with each binary and serves it on loopback with
`MALLOC_ARENA_MAX=4`. One client sends pipelined batches of 512 queries, each
batch on a new persistent session, and validates and hashes every reply.

```sh
cargo build --release --locked
python3 tools/bench/negative_churn.py --binary before=/path/to/previous/rust-irrd \
  --binary candidate=target/release/rust-irrd --trials 3 > "$HOME/rirrd-churn.json"
```

| Profile | Queries |
| --- | --- |
| `reproducer` | Eight batches of new absent ASNs, alternating `!maut-num` and `!g`. Every 64th query is `!maut-num` for AS13335, AS15169, AS6939 or AS3356 in turn, so each control repeats twice per batch |
| `churn-clustered` | New absent `aut-num`, `route` and `as-set` keys and origins that sort after every stored key of their class |
| `churn-scattered` | New absent keys that fall between stored keys all over the key space |
| `repeat-hits` | The same 512 stored keys and origins in every batch |
| `unseen-hits` | Stored keys and origins that are never repeated |

The fixture stores the four control `aut-num` objects, with one route each,
in its largest source. `--profile` limits a run to the named profiles and can
be repeated.

The JSON gives every batch time and hit count, the reply digest, the server's
RSS, PSS and anonymous memory when idle and after every batch, read outside
the timed section, and its peak RSS (`VmHWM`) at the end. Each run and its
reply digest are also printed to standard error. The script fails if any two
runs of one profile return different bytes. Sources are queried with the
smallest registries first, so most hits follow misses in other sources. A
session accepts 1,024 queries, which bounds the batch size. A server that
ignores `SIGTERM` for 30 seconds is killed, and a terminated script stops its
server and removes its fixture. See the
[recorded comparison](../../docs/benchmarks/NEGATIVE_CHURN_2026_12_21.md).

### A server that is already running

`--connect HOST:PORT` sends the identical batches to a running server and
whatever data it holds. Nothing is generated, imported, started or stopped.
Use it to compare two builds on a real database.

```sh
python3 tools/bench/negative_churn.py --connect 127.0.0.1:43 --pid "$(pidof rust-irrd)" \
  --profile reproducer --trials 1 > "$HOME/rirrd-churn-before.json"
```

- `--pid` is optional. Memory is reported only if `/proc/PID/smaps_rollup`
  of that process is readable, which needs the same host and usually the same
  user or root. Peak RSS then covers the whole life of the process.
- Hit counts are recorded but not checked, as the data is not known. The
  four reproducer controls are well-known public ASNs that a mirror of the
  large registries usually holds. The other profiles ask for private-use
  ASNs and synthetic prefixes, so on real data `repeat-hits` and
  `unseen-hits` measure misses as well.
- The server is not restarted between runs, so every trial continues with
  the next batch numbers. To send keys that this server has not seen since
  its last commit, pass the next free batch number as `--offset`. A mirror
  update between two runs starts a new snapshot and discards what the server
  had learned.
- Reply digests are per run and are not compared by the script. Run both
  builds with the same arguments against the same data and compare the
  `reply_sha256` values run by run. Data that changes between the two runs
  can change a digest without any fault.
- The queries are ordinary WHOIS lookups, but 4,096 of them per reproducer
  run arrive as fast as the server answers. Ask the operator first.

## Docker scale tests

This optional, root-only controller uses a **disposable** `rirrd-scale` Docker
project on the dedicated 24-CPU Linux VM. It deletes that project's PostgreSQL
volume between imports. Never point it at production data or a shared project.
It preserves the public website and uses only loopback registry listeners.

Generate the synthetic fixture outside Git, using an empty private state directory:

```sh
install -d -m 700 /var/lib/rirrd-dev/scale
python3 tools/bench/generate_fixture.py /var/lib/rirrd-dev/scale/synthetic-100k.rpsl > /var/lib/rirrd-dev/scale/fixture.json
cp tools/bench/irrd.scale.yaml /var/lib/rirrd-dev/scale/irrd.yaml
cp tools/bench/compose.scale.yaml /var/lib/rirrd-dev/scale/compose.yaml
cargo build --locked --release --example registry_load
cargo build --locked --release
```

Build/tag the pinned oracle image as `irrd-454-oracle-reference` using
[the oracle instructions](../oracle/README.md). The expected image in the
November 2026 VM checkpoint is recorded in the comparison JSON. The reference
configuration has eight WHOIS and eight HTTP workers and RPKI disabled. PostgreSQL
and Redis remain isolated; Redis persistence is disabled. No real messages or
updates are sent to external registries.

Stop any other oracle on 8043/8000 and candidate on 9043/9080 before running.
Ensure the host's forward policy permits traffic **within** `irrd-scale0` only;
this benchmark does not need public registry ports or outbound container access.
On the project's nftables host, one temporary rule was used:

```sh
nft 'add rule inet rirrd_host forward iifname "irrd-scale0" oifname "irrd-scale0" accept comment "RIRRd scale benchmark"'
python3 tools/bench/run_scale.py --state /var/lib/rirrd-dev/scale --candidate "$PWD/target/release/rust-irrd" --candidate-commit "$(git rev-parse HEAD)" --seconds 20
```

Remove that specific rule by its handle afterward. Do not change input/SSH rules.
The controller stops its services in `finally`, retaining only the final private
volume and files. It writes per-command logs and incremental `results.json` to a
unique state subdirectory. A comparison is complete only with `completed_at` and
zero errors in all profiles. A failed profile's log retains its error counts;
do not present it as a successful result.

Optional `--before /absolute/path/to/previous-binary` adds three alternating
10-second GraphQL identity-only runs for each binary on the same database.
The checked-in site renderer currently expects this optimization comparison.
Record the previous binary's source revision separately; its SHA is automatic.

Use `--graphql-path /graphql` for servers that require the path without a
trailing slash. The default is `/graphql/`. Verify that both endpoints answer
the query directly. A redirect or HTML response invalidates the run.

On a four-core server, measure `worker_threads = 2` alongside automatic
detection. The setting controls asynchronous socket workers. Database reads
also use blocking workers on the same cores. Compare throughput and tail
latency at the same concurrency before choosing a configuration.

## Scope

### Constrained before/after checks

`run_small_host.py` compares a saved binary with the candidate at 64 MiB and
16 MiB cache budgets. Supply the actual `--before-commit` and
`--before-cache-mib 64` to compare the previous and candidate 64 MiB profiles
with identical one-worker/four-blocking-worker settings. Without this option,
the historical baseline retains its original default runtime/cache settings.
The 16 MiB candidate is a separate resource-budget comparison.

Use unused loopback ports, particularly on a host with a live registry:

```sh
python3 tools/bench/run_small_host.py --state /private/optimization-run \
  --fixture /private/synthetic-100k.rpsl \
  --before /private/previous-rust-irrd --before-commit ACTUAL_BASELINE_COMMIT \
  --before-cache-mib 64 --candidate "$PWD/target/release/rust-irrd" \
  --commit "$(git rev-parse HEAD)" --whois-port 9843 --http-port 9880 --seconds 10
```

The controller refuses occupied ports, verifies every imported database through
the normal CLI and checks the query process identity. Every measured query is
validated by `registry_load`. The per-file cold-start checker reads the recorded
ports, including results from the original default-port runs. Do not run builds,
fuzzers or upstream benchmark services during the timed comparison.

- Three fresh imports, alternating order; warm host file cache is possible.
  CLI wall time, CPU and peak CLI RSS are recorded. PostgreSQL schema migration
  and service startup are outside import timing. Both imports must accept exactly
  100,000 objects. CLI peak RSS excludes separate database/cache processes.
- Servers, PostgreSQL and Redis use CPUs 0–15; the native validating client uses
  CPUs 16–23. Eight concurrent clients issue closed-loop requests against one
  implementation at a time. No build/fuzz jobs run during timing.
- Three 20-second runs per reused-connection WHOIS/GraphQL workload, alternating
  order, after three-second warmups. One additional 10-second run per mode and
  implementation opens a new connection for each request.
- Both select from the same 50,000-ASN deterministic key space. WHOIS validates
  length/trailer and identity/source; GraphQL validates one exact identity/source/
  class and rejects errors. It requests just three common identity fields.
- Reused connections reconnect after 900 requests to remain under the candidate's
  1,024-request session bound. Candidate connection cap is 32, allowing reconnect
  overlap; active query concurrency remains eight. Individual requests time out
  at five seconds. Errors invalidate the profile. Warmup errors are excluded
  from measured counts. Every measured attempt is included in latency samples.
- Whole-stack idle memory is median summed process PSS across three samples,
  five seconds after the final query. Resident mmap pages count; unmapped page
  cache does not. Allocated storage is PostgreSQL cluster plus WAL versus redb;
  container images, logs and Redis persistence are excluded.
- Driver CPU is recorded against its eight allocated logical CPUs. Inspect it
  before interpreting throughput as server saturation. This is a local short
  synthetic checkpoint, not the full sustained/mixed-data qualification in
  [the methodology](../../docs/benchmarks/METHODOLOGY.md).

Fixtures, logs, databases and caches stay outside Git. Commit the generator,
controller, configuration and sanitized measurement JSON only. The static site
on `codex/coming-soon` renders the completed JSON via
the separately maintained website tooling before publishing a comparison.

If a client defect aborts the query stage **after all three valid imports**,
correct and rebuild the client, then use `--resume /absolute/state/measured-...`.
The controller checks binary/fixture identity and import counts, archives the
partial attempt privately and reruns every query profile. It retains the fresh
imports and explicitly records why the VM checkpoint was resumed. Do not resume
across server/configuration/data changes; generate a new run instead. The November
checkpoint corrected a rejected HTTP Host header; no failed profiles were used
as successful rates.

RIRRd and IRRd have different validation and index coverage. Equal accepted
counts and matching selected query fields do not establish equal total work or
full behavior parity. Report these as measurements of the configured stacks,
not an isolated language comparison.

Resume also requires `--resume-reason 'brief public explanation'`. The upstream
allowlist diagnosis was verified directly: the same GraphQL POST returned 400
with `Host: localhost` and 200 with the configured endpoint Host. The corrected
client passed a live request preflight before restarting the query suite.

### Replaying GraphQL against a real registry

Use an isolated copy of a fixed database with all sync jobs disabled. Start
one release at a time on loopback. Select a source with at least eight
aut-num objects and an ASN with IPv4 prefixes across the configured sources.

```sh
python3 tools/bench/registry_graphql.py --port 19880 --source RIPE --asn 13335 --requests 100
```

The tool checks the first response against the browsing index or validates
the origin and IPv4 result set. It requires identical response bytes for
each repetition and reports the initial sample separately from warm timing.
Alternate the order of releases across runs. Compare the per-query SHA-256
values across binaries before interpreting medians or p95. This measures
one HTTP client and includes transport overhead. It does not simulate
concurrent mirror activity.
