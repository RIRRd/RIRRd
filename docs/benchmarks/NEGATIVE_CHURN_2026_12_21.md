# Multi-source lookups of unseen keys

Measured 22 December 2026 in a shared four-CPU Linux container with the
synthetic fixture of [`negative_churn.py`](../../tools/bench/negative_churn.py).
This is not a production host and not real registry data. The machine is
shared and was loaded by unrelated work during the timed runs, so individual
batch times vary by a factor of two or more. Compare orders of magnitude, not
percentages. This run replaces the figures first recorded on 21 December. It
uses the corrected positive controls and the reviewed candidate.

## Problem

0.1.5 (`678c56e`) answers a batch of lookups of new, absent keys over many
sources far more slowly than 0.1.4 (`30ed00f`), while using less memory. The
`reproducer` profile below shows both on a synthetic 21-source registry.
Nothing in this document comes from another host. Throughout, 0.1.5 means that
earlier build. The 0.1.5 release includes the change measured here as the
candidate.

`f1104e3` stopped multi-source point lookups from filling the shared 16 MiB
decoded page cache. Each lookup instead expanded the covering leaf privately
and kept only the matching rows, or an empty entry for a miss, in a 2,048-key
map per table snapshot. A lookup of a key that was never asked before
therefore expanded one leaf of about 160 KiB in every source. A single batch
also inserted more than 2,048 misses, which discarded the retained values
several times per batch, so even a repeated batch of 512 hits kept expanding leaves.

## Change

The reader of one immutable table snapshot keeps a sorted 32-bit digest of
each distinct key of the leaves it has expanded and validated. A leaf is
found by its fence in redb without expansion. A digest that is not listed
proves the key absent. A listed digest, including a collision, expands the
leaf. The database format is unchanged and there is no new setting.

- Digests are limited to 4,096 leaves and 2 MiB per table snapshot and are
  discarded with the snapshot at the next commit. A leaf's digest costs four
  bytes per distinct key, 96 bytes and twice its fence.
- Eviction gives a leaf whose digest proved a miss since it was last
  considered one more round. Leaves that are asked often therefore outlive a
  walk over many cold leaves. Without such use, leaves leave in arrival order.
- A miss is not stored in the 2,048-key map when the digest of its leaf
  proves it, including a miss that was just decided by expanding that leaf.
  It is stored when the digest could not be recorded or lists the key by
  collision, as the next lookup would otherwise expand the leaf again.
- An origin whose rows reach the end of their first leaf expands that leaf
  once and then streams only the leaves after it, as many expansions as
  0.1.5. The digest of the first leaf is still learned.

## Limits of the digest budget

A leaf is expanded once per table snapshot only while the digests of all
leaves that the misses touch fit the budget of that table. A leaf whose
digest was evicted is expanded again the next time a new absent key falls
into it. Misses that are spread evenly, or walk in a cycle, over more leaves
than fit expand a leaf on nearly every lookup in every source, which is the
cost of 0.1.5 for those lookups. Second-chance eviction helps only skewed
traffic. Answers stay correct and memory stays within the budget either way.

**Scattered misses over more leaves than the budget were not measured on real
data.** The benchmark fixture is 23.7 MB of object text, by size about 150
to 200 leaves of 160 KiB, which were not counted, and never evicts. The behaviour past the budget is covered without
timing by the unit test
`misses_over_more_leaves_than_the_digest_budget_stay_correct_and_bounded`,
which lowers the budget to 16 of 64 leaves. It checks every answer against
the stored keys, the byte and leaf bounds after every lookup, that eight
frequently asked leaves are expanded once while 400 lookups walk the other
56, and that an even walk costs at most one expansion per lookup.

How many leaves fit was measured with a throwaway test that is not part of
the repository. It imported 120,000 synthetic route objects of about 315
bytes into one source, expanded every leaf and truncated the digests to 16,
24 and 32 bits. It then tested 200 batches of 512 absent keys times 21
sources, 10,752 probes per batch, each against a random leaf. Expanding and
hashing one of these leaves took 0.46 ms on the loaded machine.

| Objects table, 480 keys per leaf | Bytes per leaf | Leaves per MiB | Leaves in 2 MiB | Needless expansions per batch |
| --- | ---: | ---: | ---: | ---: |
| 16-bit digests | 1,126 | 931 | 1,862 | 78.3 (36 ms) |
| 24-bit digests | 1,606 | 653 | 1,306 | 0.28 (0.13 ms) |
| 32-bit digests, as shipped | 2,086 | 503 | 1,005 | 0.005 |

The origin table held 186 distinct keys per leaf, 911 bytes per leaf and
2,303 leaves in 2 MiB with 32-bit digests. With 16-bit digests it had 31
needless expansions per batch.

The 32-bit digests were kept. All three widths are sound, because a listed
digest only ever causes an expansion. Sixteen bits would add about 36 ms to
a batch that the candidate answers in 43 ms here, so the `reproducer`
profile would get slower. Twenty-four bits cost almost nothing per batch but
hold only 1.3 times as many leaves, which does not change which registries
fit. Real leaves expand more slowly than these repetitive synthetic ones,
which makes a needless expansion dearer than measured.

## Environment

- Intel Xeon at 2.10 GHz, CPUs 0-3 of a container, Linux 6.18.44, rustc 1.97.0,
  release profile, Python 3.13.18. The load average was between 3 and 4.5
  from unrelated work in the same container.
- Fixture: 21 sources, 210,429 synthetic objects, SHA-256
  `b781c0abe8923792510f5297f07162634d0b0ab4230491b7b006437351934be7`. The
  closed database is 1,351,680 bytes for every build. The repeated fields
  compress far better than real objects.
- Default 64 MiB database cache, `max_connections = 8`, `MALLOC_ARENA_MAX=4`,
  one client, one new persistent session per batch of 512 pipelined queries.

| Build | Source | Binary SHA-256 |
| --- | --- | --- |
| 0.1.4 | `30ed00f` | `339d0935a51035095a7e31b2f9cd05677c764232521df93b77be4b57b266f995` |
| 0.1.5 | `678c56e` | `ee0919b51f81a81f89660e0642d1a5bba786dfd01bb0bdc82be4c62976986a17` |
| Candidate | `25b7e6e` | `ebfc331cddbb60f1c18d62846d6a711e81562bbba4afa51caee2f76f46290622` |

```sh
git worktree add --detach "$HOME/rirrd-30ed00f" 30ed00f
(cd "$HOME/rirrd-30ed00f" && cargo build --release --locked)
git worktree add --detach "$HOME/rirrd-678c56e" 678c56e
(cd "$HOME/rirrd-678c56e" && cargo build --release --locked)
cargo build --release --locked
python3 tools/bench/negative_churn.py \
  --binary 30ed00f="$HOME/rirrd-30ed00f/target/release/rust-irrd" \
  --binary 678c56e="$HOME/rirrd-678c56e/target/release/rust-irrd" \
  --binary candidate=target/release/rust-irrd \
  --trials 3 --batches 12 > negative-churn.json
```

## Results

Each cell is the median over three trials of the median batch time of one
server process. The `reproducer` profile has eight batches and the others
twelve. Every 64th `reproducer` query is `!maut-num` for AS13335, AS15169,
AS6939 or AS3356 in turn. The fixture stores these four in its largest
source, so each batch has eight hits on four keys. RSS is read from
`smaps_rollup` after the last batch. The [complete output](results/negative-churn-2026-12-21.json)
has every batch time, RSS, PSS and anonymous memory after every batch, and
the peak RSS of every process.

| Profile | 0.1.4 batch | 0.1.5 batch | Candidate batch | 0.1.4 RSS | 0.1.5 RSS | Candidate RSS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `reproducer` | 0.044 s | 1.971 s | 0.043 s | 25.5 MiB | 20.4 MiB | 15.1 MiB |
| `churn-clustered` | 0.118 s | 1.532 s | 0.040 s | 28.1 MiB | 21.5 MiB | 15.1 MiB |
| `churn-scattered` | 0.512 s | 1.769 s | 0.043 s | 44.5 MiB | 20.1 MiB | 16.2 MiB |
| `repeat-hits` | 0.353 s | 1.436 s | 0.047 s | 48.5 MiB | 20.8 MiB | 16.9 MiB |
| `unseen-hits` | 0.326 s | 1.486 s | 0.251 s | 54.4 MiB | 20.7 MiB | 18.9 MiB |

The same medians as queries per second:

| Profile | 0.1.4 | 0.1.5 | Candidate |
| --- | ---: | ---: | ---: |
| `reproducer` | 11,753 | 260 | 11,880 |
| `churn-clustered` | 4,351 | 334 | 12,889 |
| `churn-scattered` | 999 | 290 | 11,968 |
| `repeat-hits` | 1,450 | 357 | 10,858 |
| `unseen-hits` | 1,571 | 345 | 2,042 |

Peak RSS (`VmHWM`) of a server process, the largest of the three trials:

| Profile | 0.1.4 | 0.1.5 | Candidate |
| --- | ---: | ---: | ---: |
| `reproducer` | 25.8 MiB | 21.5 MiB | 15.7 MiB |
| `churn-clustered` | 36.2 MiB | 21.6 MiB | 15.4 MiB |
| `churn-scattered` | 67.4 MiB | 20.3 MiB | 16.4 MiB |
| `repeat-hits` | 54.5 MiB | 21.4 MiB | 17.0 MiB |
| `unseen-hits` | 66.9 MiB | 21.0 MiB | 19.1 MiB |

Idle RSS before the first batch was 11.3 to 16.6 MiB over all 45 processes,
with a median of 15.6 MiB. By build it was 14.8 to 16.4 MiB (median 15.6)
for 0.1.4, 15.7 to 16.6 MiB (median 16.0) for 0.1.5 and 11.3 to 13.1 MiB
(median 12.8) for the candidate. The reason for the lower idle value of the
candidate was not investigated, so about 3 MiB of its lower RSS in the
tables is not explained by this change.

Reproducer batch times of the three trials, in seconds:

| Build | Trial 1 | Trial 2 | Trial 3 |
| --- | --- | --- | --- |
| 0.1.4 | 0.046 to 0.085 | 0.043 to 0.058 | 0.040 to 0.062 |
| 0.1.5 | 1.757 to 2.155 | 1.863 to 2.178 | 1.700 to 2.316 |
| Candidate | 0.042 to 0.061 | 0.050 to 0.071 | 0.037 to 0.069 |

All three builds returned identical bytes for every profile. The script
compares a SHA-256 digest of all reply headers and bodies and prints it for
every run.

| Profile | Hits per run | Reply SHA-256 |
| --- | ---: | --- |
| `reproducer` | 64 | `637250097d040ebef5dfbe321c9db08755f3193d1315c645757e4e3574f39865` |
| `churn-clustered` | 0 | `80e10c8a9fd1ffcee4810818f3095dd8aaf6aa7f7b16cfc849f781f230409235` |
| `churn-scattered` | 0 | `80e10c8a9fd1ffcee4810818f3095dd8aaf6aa7f7b16cfc849f781f230409235` |
| `repeat-hits` | 6,144 | `d2e142b78f78d3665b9cde633b8910fdba54699d10648ca978c23fd6f6eba410` |
| `unseen-hits` | 6,144 | `efcf99cb173dde93082f552e9da4b3d906f76496742d871a066983055e286394` |

The two churn profiles share a digest because every reply is the same
not-found line.

## Reading the numbers

- On this fixture the candidate answers unseen absent keys as fast as 0.1.4
  or faster, about 40 times faster than 0.1.5, with a lower RSS than either.
- The `reproducer` medians of the candidate and of 0.1.4 are 0.043 s and
  0.044 s. Their trials ranged from 0.039 s to 0.052 s and from 0.042 s to
  0.058 s, so the two are equal within the noise of this container.
- `repeat-hits` shows the retained values surviving. The first batch of the
  candidate took a median of 0.262 s to expand the leaves, against 0.047 s
  for the median batch. 0.1.5 never took less than 1.2 s for a batch.
- A stored key that was never asked before still expands one leaf per hit, as
  in 0.1.5. Only the misses in the other sources became cheap. That is the
  `unseen-hits` row, and the reason it improves least.
- A single-source lookup does not use this path and was not measured here.
- The fixture's leaves are few, all fit the digest budget and are cheap to
  read from the redb cache. A registry with millions of objects has far more
  leaves. Each first touch of a leaf costs one expansion per table snapshot,
  and each later touch costs another whenever its digest has been evicted in
  the meantime, as described under the limits above. A commit discards the
  digests, so the first lookups after every commit pay again.
- To take the same measurement on a real database, drive a running server
  of each build with `--connect`, as the
  [benchmark notes](../../tools/bench/README.md#a-server-that-is-already-running)
  describe. No such run is recorded here.

The unit test `unseen_absent_keys_expand_each_leaf_once_within_the_digest_budget`
asserts the first property without timing. It counts leaf expansions per
batch of 512 queries over six sources whose leaves all fit the budget.
