# Local monitoring

With `http_listen` enabled, use the native loopback address and port from
your configuration. Keep these routes outside every public proxy allowlist.
Requests with the public proxy's `X-RIRRd-Client` header get a 404. The
normal listener and Host checks apply. There is no separate monitoring port.

~~~sh
curl --fail http://127.0.0.1:8080/healthz
curl --fail-with-body http://127.0.0.1:8080/readyz
curl --fail http://127.0.0.1:8080/metrics
~~~

- **Liveness** returns 200 and `ok` without touching the database. Use it
  to check the HTTP process.
- **Readiness** returns 200 when every configured HTTP source has at least
  one committed object and any required ROV filter has a current publication.
  When `rpki_rov_filter` is enabled, a missing or expired publication returns
  503 with an explicit error and sets `rirrd_ready` to zero. Report-only
  deployments can still serve IRR queries without a publication.
  A 503 also names empty sources in `waiting_for`, or
  reports that counters could not be read. A deliberately empty authoritative
  source will keep this check unready. Use liveness for restarts.
- **Metrics** returns Prometheus text format 0.0.4. The counts are one
  transaction over maintained class counters. The server never scans object
  text to satisfy a probe. At most two blocking reads are outstanding across
  readiness and metrics, with a five-second response deadline.

Monitor mirror freshness separately from readiness. A
successful poll can leave a serial unchanged, and an archived snapshot
can still answer queries. The source inventory and publisher receipts
describe which feeds have journals and when snapshots were fetched.

## Example Prometheus scrape

~~~yaml
scrape_configs:
  - job_name: rirrd
    scrape_interval: 30s
    scrape_timeout: 7s
    static_configs:
      - targets: ['127.0.0.1:8080']
~~~

Only configured HTTP sources appear as source labels. HTTP admission,
set cache and RPKI metrics describe the whole process. No user address,
query, object key, publisher URL or failure message appears as a label.

| Signal | Interpretation |
| --- | --- |
| `rirrd_ready`, `rirrd_objects`, `rirrd_source_objects` | Readiness flag, total and per-source objects |
| `rirrd_mirror_following`, `rirrd_mirror_serial` | Current follower status and last reported serial |
| `rirrd_mirror_consecutive_failures`, `rirrd_mirror_next_retry_timestamp_seconds` | Failure streak and scheduled retry, when available |
| `rirrd_mirror_last_success_timestamp_seconds` | Last successful poll if known, including idle polls |
| `rirrd_rpki_configured`, `rirrd_rpki_available` | Reader configured and an unexpired publication loaded |
| `rirrd_rpki_unsynced_repositories` | Publishers that did not sync, omitted for an export without this evidence |
| `rirrd_rpki_rejected_points`, `rirrd_rpki_outside_constraints` | Publication points that failed validation and payloads outside trust anchor constraints. Alert on an increase |
| `rirrd_rpki_reload_failures_total`, `rirrd_rpki_reload_rejected` | Failed attempts to load the export, and the reason while the current file is refused |
| `rirrd_set_cache_hits_total`, `rirrd_set_cache_misses_total` | Cumulative lookups of eligible expansions since process start |
| `rirrd_http_requests_total`, `rirrd_http_rate_limited_total`, `rirrd_http_admission_busy_total` | Forwarded client traffic and admission pressure when public queries are enabled |
| `rirrd_nrtm4_server_version`, `rirrd_nrtm4_server_snapshot_version`, `rirrd_nrtm4_server_serial` | Last [NRTMv4 publication](NRTMV4_PUBLISHER.md#scheduled-publication) of each source in `[nrtm4_publish]`. A new session starts at version 1 |
| `rirrd_nrtm4_server_notification_timestamp_seconds`, `rirrd_nrtm4_server_consecutive_failures` | Signed time of the current notification, and failed attempts since. Clients refuse a notification after 24 hours |
| `rirrd_nrtm4_server_snapshot_failures` | Failed snapshots since the last good one. Changes still go out for [about a day](NRTMV4_PUBLISHER.md#failures-and-monitoring) |
| `rirrd_nrtm4_server_ended_sessions` | Sessions which ended and made every client load the source again, 1,024 at most |

Alert on repeated scrape failures as well as `rirrd_ready == 0`. For a
one-minute mirror schedule, investigate a sustained
`rirrd_mirror_consecutive_failures >= 3`. For RPKI, check
`rirrd_rpki_configured == 1 and rirrd_rpki_available == 0` independently
of partial publisher failures. Use the [RPKI status endpoint](RPKI.md)
for details.
