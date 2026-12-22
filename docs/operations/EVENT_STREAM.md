# Event stream

[Runbook](../RUNBOOK.md) · [Access lists](../RUNBOOK.md#access-lists-and-the-status-page) · [Compatibility](../compatibility/COMPATIBILITY_CHECKLIST.md#event-stream)

RIRRd offers IRRd's event stream, for programs which keep a copy of the
registry or act on changes. It has two endpoints on the HTTP listener:

- `GET /v1/event-stream/initial/` downloads all current objects as JSON lines.
- `/v1/event-stream/` is a WebSocket which sends every later change.

Both are closed to everyone until `event_stream_access_list` admits the client.
Until then nothing is recorded for the stream and the database is unchanged by it.

```toml
event_stream_access_list = ["127.0.0.1", "::1"]

# Optional. The values shown are the defaults.
[event_stream]
max_connections = 32            # WebSocket clients
max_connections_per_client = 4  # streams and downloads of one IPv4 address or IPv6 /64
max_downloads = 2               # initial downloads at a time
download_seconds = 1800         # lifetime of one initial download
send_timeout_seconds = 30       # time to take one message
idle_timeout_seconds = 90       # time to subscribe, and without any reply to pings
```

The list reloads on `SIGHUP`, which closes streams of clients it no longer
admits and aborts their initial downloads. The `[event_stream]` table needs a restart, and so does a
change of the HTTP-visible sources while the list is set. `max_connections` and
`max_downloads` together must be lower than `http_max_connections`.

## Following the registry

1. Download `/v1/event-stream/initial/`. Limit it with `?sources=A,B` and
   `?object_classes=route,route6`. The first line has `max_serial_global`.
2. Open the WebSocket. The server sends a `stream_status` message which names
   the streamed sources.
3. Send `{"message_type": "subscribe", "after_global_serial": N}` with that
   serial. Without a serial the stream starts with the next change.
4. Apply each `rpsl_journal` message, and remember its `serial_global`.

The serial and the objects come from the same database snapshot, so no change
between the download and the subscription is missed or repeated.

A complete download ends normally. An interrupted one breaks the connection
without the final HTTP chunk; discard it. HTTP/1.0 clients are refused because
they cannot see the difference.

## When to start again

| Message | Meaning | Action |
| --- | --- | --- |
| `invalid_request` with "reload", then close code 4000 | The changes after your serial are not available | Delete everything and start at step 1 |
| `event` with operation `full_reload` | The source changed in a way the journal does not describe | Delete that source, download it with `?sources=`, and keep the stream open |

After a `full_reload`, ignore changes of that source with a serial up to the
`max_serial_global` of its new download. Other sources are not affected.

Global serials exist only while the daemon runs. After a restart or a restored
backup every earlier serial is refused. Serials also end when the journal of a
source no longer holds a change; it keeps the last 4,096 changes per source. A
source which starts to be journalled while the daemon runs sends a `full_reload`.

Other close codes: 1001 for a shutdown, 1003 for an invalid request, 1008 for
withdrawn access or a client which does not answer, and 1013 for a server
error. A client which does not take a message in time is disconnected without a
close message. It can subscribe again from its last serial.

## What is streamed

Sources with a complete local journal are streamed: authoritative sources and
unfiltered NRTMv3 mirrors. NRTMv4 mirrors, filtered or gap-tolerant NRTMv3
mirrors, sources without a mirror and sources which `route_object_preference`
ranks below another are in the initial download only. `streamed_sources` never
names them, so download those again when you need them.

The sources are `http_sources`, or `sources` when that is not set. Passwords and
other `auth` lines are removed from both endpoints. Objects hidden by scope,
route preference or `rpki_rov_filter` are left out. When validator data hides
or reveals a route, the stream sends a `delete` or an `add_or_update` with
origin `rpki_status`. A route which was hidden all the time is never mentioned,
not even when it is deleted. A `delete` for an object which is hidden has only
its source, class and key; `object_text` and `parsed_data` are null. While that filter has no validator data, downloads return
503 and streams pause.

## Remote clients

The HTTP listener is on loopback. For remote clients use a reverse proxy which
passes WebSocket upgrades, does not buffer responses and overwrites
`X-RIRRd-Client`. This needs `http_public_queries = true` and:

```toml
[http_public_policy]
event_stream = true
```

Without that key the proxy receives 404. `event_stream_access_list` still
decides, by the address in the header. Requests with an `Origin` header are
accepted only when it names the same host, so pages of other sites cannot use a
visitor's browser to read the stream.

## Cost

An initial download reads one snapshot on its own thread and holds a small, fixed
amount of the reply in memory. The database file can grow with each change made
during the download, which `download_seconds` limits. The order of changes takes
memory for at most 65,536 commits and 200,000 visibility changes.

## Differences from IRRd

- `auth` lines are removed. IRRd replaces the hashes with a dummy value.
- Serials do not survive a restart, and lost history is an error. IRRd does not detect it.
- `full_reload` events also carry `serial_global` and an explanation, and are
  sent to clients which subscribe with an earlier serial.
- A `delete` of a hidden object has no text, and none is sent if the object was not visible before.
- Changes of visibility have no `serial_nrtm`, because the NRTMv3 journal does not contain them.
- RPKI pseudo-objects are not offered.
- A client which is not admitted receives 403 before the WebSocket opens.
- `last_change_timestamp` is null until the first change after the stream started.
