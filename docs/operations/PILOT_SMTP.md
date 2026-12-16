# Outbound mail for the private pilot

Use [pilot.conf](../../tools/authority-integration/relay/pilot.conf) only
for an approved [private pilot](OPERATOR_PILOT.md). It is a standalone
Debian Exim 4.98 / GnuTLS example. It leaves mail intake off. Never replace
a host MTA configuration or connect the synthetic TEST queue to this relay.

## Run the isolated rehearsal

Use a trusted prebuilt image containing Debian Exim, Python 3 and OpenSSL,
such as the [existing integration image](../../tools/authority-integration/Dockerfile).
Pass its local tag or ID. The runner never pulls, publishes a port or
uses a host mail spool.

~~~sh
tools/authority-integration/relay/run.sh /path/to/rust-irrd "$LOCAL_EXIM_IMAGE"
~~~

An optional final argument `--debian13-python` supports a matching trusted
Debian 13 image with Exim and OpenSSL but no Python. It mounts the Debian
13 host's Python 3.13 interpreter, system standard library and libexpat
read-only. This fallback requires dpkg-architecture.

Allow about two minutes. The non-root container has only loopback and uses
tmpfs for synthetic credentials, temporary CAs, SMTP peer, queue and Exim
state. The harness changes the template paths and upstream port and permits
self-routing **only in the test**. It exercises both message types with the
actual Rust mail worker, a wrong sender, rejected recipients and header
mismatch, missing STARTTLS, bad issuer and hostname, missing authentication,
wrong password, private delivery reports, recipient withdrawal and a real
90-second queue cutoff. No actual mailbox is contacted.

## Prepare a dedicated instance

1. Obtain the approved submission hostname, port, trust bundle, authenticated
   SMTP identity, managed sender and exact permitted mailboxes. Require
   enforced retention, no body logging, no forwarding of failure reports
   to applicants, and a monitored private sender mailbox. Keep outbound
   disabled until these are approved.
2. Run an isolated Exim instance under a dedicated non-root service identity.
   The example uses Debian-exim inside its own trust boundary. Keep the
   root-owned configuration and credentials outside the registry, repository
   and web root. Make `PILOT_STATE` writable only by this relay, mode 0700.
   Restrict egress to the approved smarthost and required DNS. Allow only
   the pilot worker to reach 127.0.0.1 port 2527 using host isolation or a
   local process firewall. The loopback hop is trusted plaintext. The
   sender address alone does not authenticate a local process.
3. Replace the reserved values in the template. Use one fully qualified
   `PILOT_HOST` matching the upstream certificate, the explicit submission
   port, one exact `PILOT_SENDER` and an appropriate `primary_hostname`.
   The transport requires verified STARTTLS with TLS 1.2 or 1.3 and SMTP
   AUTH PLAIN inside TLS. There is no direct MX route or plaintext fallback.
4. Provision the files below under `PILOT_CONFIG` using a secret manager
   or protected service credentials. Give the relay read access only, for
   example root ownership and mode 0640 with a dedicated service group.
   Replace files atomically. Never supply a credential via arguments, a
   configuration macro, shell history, a chat or a diagnostic log.

| File | Contents |
| --- | --- |
| `ca.pem` | Approved issuer chain for the upstream, in PEM format. Never install the rehearsal CA. |
| `username`, `password` | Separate nonempty single-line ASCII values with no trailing newline. Use credentials without colons, carets, controls or whitespace for Exim's PLAIN expansion. |
| `recipients` | One explicitly approved ASCII mailbox per line with exact local-part case and lowercase domain. No aliases, wildcards, comments, display names, blank lines or list delimiters. Exclude the sender. |

5. Validate the root-owned configuration with `exim4 -C /absolute/path/pilot.conf -bV`.
   Start the dedicated service in the foreground with `-bdf -q20s` and
   that same configuration. Check the loopback bind, ownership, permissions,
   ACLs, trust chain and authentication in a disposable deployment before
   allowing live mail. Do not enable protocol debugging on a real queue.

## Hand off and monitor

Once approved, supervise one worker per outbox. Use the exact configured
sender in `PILOT_SENDER`. The following example handles verification. Run
the same worker separately for notices only when authorized.

~~~sh
/usr/local/libexec/rirrd-pilot mail-deliver \
  --outbox /var/lib/rirrd-pilot/verification \
  --relay 127.0.0.1:2527 --from "$PILOT_SENDER" --interval 15
~~~

- The Rust worker refuses expired envelopes before DATA. A local 250
  transfers custody to Exim. Review held, uncertain and deferred counts,
  queue age and private delivery reports before retrying.
- Exim rechecks the current recipient list and refuses to start routing
  messages aged 90 seconds or more after receipt. Retry hints use 20-second
  intervals for one minute. In-flight SMTP and an upstream that has already
  accepted the message are outside that cutoff. The portal still enforces
  its original code expiration. Delayed codes may be unusable. Request a
  fresh challenge through the portal in that case.
- Local failures go to the private Maildir under `PILOT_STATE/failures`.
  Exim can include original headers, mailbox names and remote diagnostics.
  The original message body is omitted. Monitor and promptly expire the
  private Maildir, logs and spool. Exclude them from public reports and
  backups. Upstream-generated bounces after acceptance require equivalent
  privacy controls at the provider.
- To pause, stop both workers and the dedicated relay. Inspect pending
  submissions privately and invalidate outstanding codes before resuming
  after a suspected disclosure. Do not forward expired queue files.
