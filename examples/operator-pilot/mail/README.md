# Private pilot delivery with Exim

This is a real local SMTP transport with durable Maildirs. There is no MX
record, external SMTP socket or Internet route. Only the two queue workers and
the MTA share the private network namespace. Use the [first operator
procedure](../../../docs/operations/OPERATOR_PILOT.md) to provision the
registry and a separate owner key. Keep the mailboxes out of registry state.

A new installation has a private recipient list in [mail.conf](mail.conf).
The owner and invite mailboxes can receive one-time messages. The changes
mailbox can receive pre-existing maintainer notifications. The return address
is for delivery exceptions. Only the listed addresses on the private domain
are eligible. Per-user delivery needs independent mailbox access controls.
A supervisor with access to this host can read all four local mailboxes.
Never treat these mailboxes as independent external identity verification.

## Prepare a private Linux host

Use a systemd host with Docker for the build and a Debian-compatible user
database. The MTA runs unprivileged in an exported Debian root filesystem.
Docker is unnecessary after installation. The paths below assume a new
profile, a pre-existing rirrd-pilot service user, and no existing rirrd-post
account. Review the units and run from this directory as the supervisor.

~~~sh
set -euo pipefail
umask 077
test ! -e /opt/rirrd-post
test ! -e /etc/rirrd-post
test ! -e /var/lib/rirrd-post
useradd --system --user-group --no-create-home --home-dir /var/lib/rirrd-post --shell /usr/sbin/nologin rirrd-post
install -d -m0750 -o root -g rirrd-post /etc/rirrd-post
install -m0640 -o root -g rirrd-post mail.conf /etc/rirrd-post/mail.conf
state=/var/lib/rirrd-post
install -d -m0700 -o rirrd-post -g rirrd-post "$state" "$state/boxes" "$state/spool"
for box in owner changes returns invite; do
  install -d -m0700 -o rirrd-post -g rirrd-post "$state/boxes/$box"{,/tmp,/new,/cur}
done
docker build --build-arg MTA_UID="$(id -u rirrd-post)" --build-arg MTA_GID="$(id -g rirrd-post)" -t rirrd-local-exim:pilot - <Dockerfile
install -d -m0755 /opt/rirrd-post
container=$(docker create --network none rirrd-local-exim:pilot)
trap 'docker rm "$container" >/dev/null' EXIT
docker export "$container" | tar --numeric-owner -xf - -C /opt/rirrd-post
install -m0644 logrotate.conf /etc/logrotate.d/rirrd-post
install -m0644 tmpfiles.conf /etc/tmpfiles.d/rirrd-post.conf
install -m0644 rirrd-post.service rirrd-post@.service ../rirrd-pilot.service /etc/systemd/system/
systemctl daemon-reload
systemctl start rirrd-pilot rirrd-post rirrd-post@verification rirrd-post@notices
~~~

Review package updates regularly. This isolated root is outside the host
package manager. For upgrades, build a separate root with the same UID and
GID, verify the package version, stop only the workers and the private MTA,
switch the root directory and retest. Keep the old root available for rollback.
Preserve the spool, receipts and mailboxes. The writer queues messages while
workers are unavailable.

## Prove isolation and delivery

Check that the three network namespace identifiers match each other and
differ from the host's identifier. Port 19925 must be absent on the host.

~~~sh
readlink /proc/self/ns/net
for unit in rirrd-post rirrd-post@verification rirrd-post@notices; do
  systemctl is-active "$unit"
  readlink "/proc/$(systemctl show "$unit" -p MainPID --value)/ns/net"
done
ss -Hltn 'sport = :19925'
~~~

Open the operator portal through the SSH tunnel. Verify
owner@pilot.example.invalid. Read the single delivered code
privately in the owner Maildir. Use invite@pilot.example.invalid to enroll
a second test operator. Confirm it has no authorizations. Link a disposable
maintainer whose prior mnt-nfy is changes@pilot.example.invalid and check the
three notices after a signed create, modify and delete. Revoke the link, check
the descendant grant is unusable, remove the temporary operator, restart the
services and verify the original login. Never copy a code into a log or ticket.

For service health, inspect the two queue-worker counts, the private Exim
logs and spool depth. Alert on held, unreadable or deferred messages and
on a stopped worker. SMTP acceptance proves local custody. Only delivery
and a completed code challenge demonstrate mailbox access. Keep the
return mailbox separate from any update intake. The supplied tmpfiles policy ages code files
out at the next system cleanup after twenty minutes of inactivity.
The server rejects expired proofs independently. The logrotate policy
keeps seven rotated logs. Verify both maintenance timers on the host.
Enable the checked units at boot if desired.
