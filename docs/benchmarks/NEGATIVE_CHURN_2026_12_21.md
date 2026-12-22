# Multi-source lookups of unseen keys

Measured 21 December 2026 in a shared four-CPU Linux container with the
synthetic fixture of [`negative_churn.py`](../../tools/bench/negative_churn.py).
This is not the production VM and not real registry data. Other builds ran on
the same CPUs during the timed runs, so individual batch times vary by a
factor of two or more. Compare orders of magnitude, not percentages.

## Problem

A production report measured a median of 3.4525 s for a batch of 512 lookups
of new, absent ASNs over 21 sources on 0.1.5 (`678c56e`), against 0.093 s on
0.1.4 (`30ed00f`), with a final RSS of 20.66 MiB against 36.83 MiB.

`f1104e3` stopped multi-source point lookups from filling the shared 16 MiB
decoded page cache. Each lookup instead expanded the covering leaf privately
and kept only the matching rows, or an empty entry for a miss, in a 2,048-key
map per table snapshot. A lookup of a key that was never asked before
therefore expanded one leaf of about 160 KiB in every source. A single batch
also inserted more than 2,048 misses, which discarded the retained values
several times per batch, so even a repeated batch of 512 hits kept expanding leaves.

## Change

The reader of one immutable table snapshot now keeps a sorted 32-bit digest
of each distinct key of every leaf it has expanded and validated. A leaf is
found by its fence in redb without expansion. A digest that is not listed
proves the key absent. A listed digest, including a collision, expands the
leaf as before. Digests are limited to 4,096 leaves and 2 MiB per table
snapshot, evicted in arrival order, and discarded with the snapshot at the next
commit. Proven misses are no longer stored in the 2,048-key map, which now
holds values. The database format is unchanged.

## Environment

- Intel Xeon at 2.10 GHz, CPUs 0-3 of a container, Linux 6.18.44, rustc 1.97.0,
  release profile, Python 3.13.18. Load average was between 5 and 10 from
  unrelated work in the same container.
- Fixture: 21 sources, 210,421 synthetic objects, SHA-256
  `95cac21b575c4825aeeb7dbbdd00c12d5c83b1a4efa01eaab43f278fc6025046`. The
  closed database is 1,351,680 bytes for every build. The repeated fields
  compress far better than real objects.
- Default 64 MiB database cache, `max_connections = 8`, `MALLOC_ARENA_MAX=4`,
  one client, one new persistent session per batch of 512 pipelined queries.

| Build | Source | Binary SHA-256 |
| --- | --- | --- |
| 0.1.4 | `30ed00f` | `339d0935a51035095a7e31b2f9cd05677c764232521df93b77be4b57b266f995` |
| 0.1.5 | `678c56e` | `ee0919b51f81a81f89660e0642d1a5bba786dfd01bb0bdc82be4c62976986a17` |
| Candidate | `cb8b111` | `985360c7136e0d458168f7490064f7e09923d7adb48e3672f5b310b2569c829f` |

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
server process. The reproducer profile has eight batches and the others
twelve. RSS is read from `smaps_rollup` after the last batch. Every process
started at about 10.3 MiB. The [complete output](results/negative-churn-2026-12-21.json)
has every batch time, PSS and anonymous memory.

| Profile | 0.1.4 batch | 0.1.5 batch | Candidate batch | 0.1.4 RSS | 0.1.5 RSS | Candidate RSS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `reproducer` | 0.125 s | 3.528 s | 0.049 s | 26.9 MiB | 15.6 MiB | 14.0 MiB |
| `churn-clustered` | 0.087 s | 2.598 s | 0.115 s | 22.2 MiB | 15.5 MiB | 12.5 MiB |
| `churn-scattered` | 0.935 s | 3.281 s | 0.078 s | 44.3 MiB | 16.1 MiB | 15.0 MiB |
| `repeat-hits` | 0.632 s | 2.825 s | 0.107 s | 49.8 MiB | 15.8 MiB | 15.0 MiB |
| `unseen-hits` | 0.513 s | 2.715 s | 0.396 s | 40.2 MiB | 15.9 MiB | 16.3 MiB |

The same medians as queries per second:

| Profile | 0.1.4 | 0.1.5 | Candidate |
| --- | ---: | ---: | ---: |
| `reproducer` | 4,085 | 145 | 10,388 |
| `churn-clustered` | 5,864 | 197 | 4,459 |
| `churn-scattered` | 548 | 156 | 6,546 |
| `repeat-hits` | 810 | 181 | 4,766 |
| `unseen-hits` | 998 | 189 | 1,294 |

Reproducer batch times of the three trials, in seconds:

| Build | Trial 1 | Trial 2 | Trial 3 |
| --- | --- | --- | --- |
| 0.1.4 | 0.044 to 0.263 | 0.029 to 0.127 | 0.095 to 0.174 |
| 0.1.5 | 2.679 to 4.703 | 2.684 to 3.252 | 2.788 to 3.925 |
| Candidate | 0.031 to 0.096 | 0.034 to 0.131 | 0.103 to 0.145 |

All three builds returned identical bytes for every profile. The script
compares a SHA-256 digest of all reply headers and bodies.

## Reading the numbers

- The candidate answers unseen absent keys at the 0.1.4 level or better
  while keeping the RSS of 0.1.5. In the third trial all builds were slowed
  by other work, and the candidate and 0.1.4 took the same time.
- `churn-clustered` shows the candidate at 0.115 s against 0.087 s for 0.1.4.
  The trials ranged from 0.081 s to 0.121 s and from 0.063 s to 0.109 s, so
  this difference is within the noise of this container.
- A stored key that was never asked before still expands one leaf per hit, as
  in 0.1.5. Only the misses in the other sources became cheap. That is the
  `unseen-hits` row, and the reason it improves least.
- A single-source lookup does not use this path and was not measured here.
- The fixture's leaves are few and cheap to read from the redb cache. On a
  real 14 million-object registry more leaves are touched for the first time,
  and each first touch still costs one expansion per table snapshot. A commit
  discards the digests, so the first batch after every commit pays again.

The unit test `unseen_absent_keys_expand_each_leaf_once_within_the_digest_budget` asserts the
same property without timing. It counts leaf expansions per batch of 512
queries over six sources.
