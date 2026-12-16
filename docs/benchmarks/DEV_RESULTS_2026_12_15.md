# Development build measurements, 15 December 2026

The tested executable uses the daemon sources and lockfile in 73f87c2.
The optimized binary was built at 350927b. Only the separate fuzz targets
changed between those commits. Its SHA-256 is
`9dbd1a6516fc90d90da0982c97fc7944c9862de6fb286028f60296a2beb6ad0b`.

## Synthetic protocol measurements

The [isolated protocol harness](REFERENCE_PROTOCOL_2026_12_15.md) used
the same 4,105-object fixture as the earlier run. Each workload used one
client, 20 warm-up requests and five rounds of 800 measured requests.
The table shows the median throughput and the median of round p95
latencies. All five workloads returned the expected answers.

| Query | RIRRd queries/s | p95 ms |
|---|---:|---:|
| WHOIS exact | 13,002 | 0.084 |
| WHOIS origin, 512 prefixes | 4,894 | 0.202 |
| WHOIS set, 4,096 prefixes | 1,530 | 0.534 |
| GraphQL exact object | 3,943 | 0.336 |
| GraphQL origin, 512 prefixes | 1,700 | 0.653 |

The [RIRRd measurements](DEV_REFERENCE_2026_12_15.json) include server CPU,
resident memory, latency and response digests. This fixture cannot predict
concurrent capacity, cold-start behavior, large-catalog storage or update speed.

## Queries on an isolated 21-source registry

The [full-data comparison](SET_PATHS_2026_12_15.md) used the same baseline
and source selection as before. The copy contained 14,084,491 objects and
passed database verification. The timing runs used a 64 MiB redb cache,
one persistent client and no RPKI overlay. Each row shows the median of
three run medians in microseconds, with 100 repeated requests per run
except the final row. Lower is faster. Response digests matched across all
six runs.

| Command | Before | After | Speed ratio |
|---|---:|---:|---:|
| `!iAS-CLOUDFLARE,1` | 976.7 | 258.3 | 3.78x |
| `!a4AS-MICROSOFT` | 1,700.1 | 297.0 | 5.73x |
| `!a4AS-FACEBOOK` | 767.9 | 134.1 | 5.73x |
| `!a6AS-APPLE` | 304.8 | 97.3 | 3.13x |
| `!a4AS-AKAMAI` | 6,087.5 | 1,014.6 | 6.00x |
| `!gAS13335` | 2,277.1 | 2,295.2 | 0.99x |
| `!a4AS-CLOUDFLARE` | 263,677.5 | 257,685.0 | 1.02x |

The direct origin request stayed close to the baseline. The last row
exceeds the cache budget and used only two repeats per run. Avoid inferring
an improvement from those few samples. [Raw timings and response hashes](DEV_SETS_2026_12_15.json)
include the first read for every command.
