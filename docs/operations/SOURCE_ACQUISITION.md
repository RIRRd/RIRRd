# Public snapshot acquisition and mirror retry scheduling

`rust-irrd source fetch-snapshots` downloads public HTTPS snapshot pieces into a
new private batch directory. It runs without a configuration file and never opens
a registry database. It does not import objects, move a source cursor, or activate
a serving generation.

## Fetch a protected batch

Run as the account that will own the downloaded files. The parent directory must
already exist. On Unix it must be owned by the current account and have no group
or other permission bits; the output directory must not exist. The command makes
the batch directory mode `0700` and its files mode `0600`. Windows uses the
parent's inherited access controls.

This shell example stores one public LACNIC snapshot and keeps both the success
receipt and any error diagnostics inside a private temporary parent:

```sh
umask 077
work=$(mktemp -d /var/tmp/rirrd-source-fetch.XXXXXXXX)
binary=/usr/local/libexec/rirrd-dev
if "$binary" source fetch-snapshots \
    --output "$work/batch" \
    --url https://irr.lacnic.net/lacnic.db.gz \
    --max-file-bytes 67108864 \
    --max-total-bytes 67108864 \
    --timeout-seconds 300 \
    --parallel 1 \
    >"$work/receipt.pending" 2>"$work/fetch.stderr"; then
    mv "$work/receipt.pending" "$work/receipt.json"
    printf 'Batch: %s\nReceipt: %s\n' "$work/batch" "$work/receipt.json"
else
    cat "$work/fetch.stderr" >&2
    exit 1
fi
```

Supply another `--url` for each additional piece, in the catalog's required order.
There may be at most 64 URLs. Files are named `0.gz`, `1.gz`, and so on in argument
order, even when downloads finish in a different order. The suffix does not imply
that the bytes were checked as gzip. Up to two downloads run at once; `--parallel
1` makes them sequential.

| Option | Default | Allowed range |
| --- | --- | --- |
| `--max-file-bytes` | 268435456 (256 MiB) | 1 through 1073741824 (1 GiB) |
| `--max-total-bytes` | 1073741824 (1 GiB) | 1 through 17179869184 (16 GiB) |
| `--timeout-seconds` | 900 | 1 through 3600 |
| `--parallel` | 2 | 1 or 2 |

The total byte budget includes response-body bytes consumed during failed
attempts. `network_bytes` measures those body bytes, rather than TLS, HTTP header,
or TCP wire overhead. The deadline covers the whole batch, including retry
waits. Streaming uses fixed buffers; the command does not retain snapshot bodies
in memory. Ensure the private parent has enough free disk space for the chosen
budget before starting.

A successful process writes one JSON receipt to stdout with `schema_version: 1`
and `kind: "snapshot-downloads"`. Its ordered `downloads` array records the
original and final URL, relative filename, byte count, SHA-256, TLS transport
status, optional Last-Modified value, fetch time, and number of attempts. All
pieces are staged together and published by a directory rename only after every
piece succeeds and its file has been synced. Existing output paths are refused.
Keep a valid success receipt with the batch; an output directory left after an
interrupted process or a filesystem error is not sufficient evidence of success.
Use a fresh absent output path for a new attempt.

## HTTPS and retry behavior

Only HTTPS URLs are accepted. Credentials, fragments, whitespace, control
characters, and backslashes in URLs are rejected. Every redirect is revalidated;
at most five are followed per attempt, and HTTPS downgrade is rejected. TLS uses
Rustls with WebPKI roots. Proxy environment variables are not used. The client
requests identity content encoding, rejects partial responses, and requires
HTTP 200 for each file.

Each file has at most three attempts. Transient connection failures and selected
HTTP responses can retry within the shared byte and time budgets. Ordinary
transient retries wait one then two seconds. `Retry-After` is honored as either
seconds or an HTTP date, including on redirects. HTTP 403, 429, and 503 are
reported as refusals; an absent or invalid delay on those responses defaults to
60 seconds. HTTP 403 is not retried internally. A delay that cannot fit the
remaining deadline ends the operation rather than making an early retry. TLS
validation, invalid URLs, byte limits, disk errors, and other permanent failures
do not get an internal retry.

On failure, stderr includes a JSON record with `schema_version: 1`,
`kind: "snapshot-fetch-error"`, a bounded static `code`, `retryable`, `refused`,
and optional `retry_after_seconds`; the process exits nonzero. Consumers should
find that record among diagnostics. A retryable result does not authorize an
immediate outer retry: preserve refusal advice and an overall retry budget.
Failure diagnostics do not include upstream response bodies or credential data.

## Receipts and source validity

The receipt binds the downloaded bytes and their authenticated HTTPS transport.
It does not prove that a publisher's export is complete, corresponds to a claimed
serial, belongs to the requested source, or contains valid RPSL. This command
does not verify gzip CRCs, decode text, parse objects, enforce retained classes,
or verify a database. Those checks remain part of the import workflow.

For NRTMv3 bootstrap, retain the existing stable-snapshot protocol: observe the
publisher serial around the complete snapshot capture, validate and normalize
the complete data with the configured source/class policy, establish the exact
baseline, then perform bounded cursor-preserving catch-up. A snapshot transport
receipt cannot substitute for those checks or for candidate qualification before
activation. See [source recovery](SOURCE_RECOVERY.md) and
[online snapshots](ONLINE_SNAPSHOTS.md).

The hosted website workflow capability-probes the configured binary before using
this HTTPS command. Older binaries keep the existing acquisition path. Once a
supported native fetch starts, its failure is propagated rather than silently
retried through another HTTPS implementation. Catalog-declared availability
fallbacks retain their existing policy. FTP and GraphQL acquisition remain on
their existing paths; FTP does not acquire HTTPS transport authentication. The
qualification helper retains its own transport recovery path.

Deploy the core binary and matching website helper changes together when enabling
the native path. Changing pinned preparation helpers does not make an existing
partial candidate resumable under new fingerprints: retain its matching tools
or build a new candidate. This CLI alone does not change any installed scheduled
job or service.

## Scheduled NRTMv3 failure backoff

The first scheduled mirror attempt still starts immediately. After a successful
poll, including a quiet poll, the worker waits exactly its configured interval.
Success resets the consecutive-failure count.

After failure number `n`, the base delay is the configured interval multiplied
by `2^(n-1)`, capped at the larger of one hour and that interval. A further zero
through ten percent jitter spreads retries; the final delay is capped by the
same ceiling. Thus an interval already longer than one hour is preserved. These
are continuing scheduled polls with bounded retry rate, rather than a finite
lifetime attempt limit.

Peer admission and writer/query permits are released before the retry wait.
Existing per-peer concurrency and transaction limits are unchanged. Shutdown
interrupts the wait. Mirror status adds `consecutive_failures` and
`next_retry_unix_seconds`; the latter also describes the next poll after success.
Failures do not reset the committed cursor or relax journal validation. After a
genuine retention gap, a source with [scheduled imports](SCHEDULED_IMPORTS.md)
reloads itself; any other needs [source recovery](SOURCE_RECOVERY.md).
