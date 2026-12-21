"""Check actual bgpq3 wire requests, daemon replies and resulting filters."""

from contextlib import contextmanager
from dataclasses import dataclass
import errno
import hashlib
import json
import os
from pathlib import Path
import select
import socket
import subprocess
import tempfile
import time

PACKAGE = Path("/fixture.deb")
DIGEST = "21e6c4294a1f582dbaaf79e8db7dc1d0ef96338a1bd8c28b94d67ea02810004a"
DAEMON = ["/rust-irrd", "--config", "/lab/registry.toml"]
CLIENT = "/client/usr/bin/bgpq3"
REGISTRY = ("127.0.0.1", 4343)
MAX_BYTES = 65536
ROOT = "AS100:AS-DOCS"
RECURSIVE = ("!iAS100:AS-DOCS,1", "AS100 AS200")
SHALLOW = ("!iAS100:AS-DOCS", "AS100 AS100:AS-CHILD")
CHILD = ("!iAS100:AS-CHILD", "AS200")
WIDE = ("!iAS-LAB32,1", "AS100 AS65552")
ROUTES = ("!iRS-DOCS,1", "192.0.2.0/24 198.51.100.0/24 2001:db8:100::/48 2001:db8:200::/48")


def check(actual, expected, label):
    if actual != expected:
        raise AssertionError(f"{label}: expected {expected!r}, got {actual!r}")


def prepare():
    # The launcher supplies a private network namespace and an empty tmpfs.
    check([name for _, name in socket.if_nameindex()], ["lo"], "network isolation")
    check(os.geteuid(), 65534, "unprivileged user")
    check(PACKAGE.stat().st_size, 51268, "Debian archive size")
    check(hashlib.sha256(PACKAGE.read_bytes()).hexdigest(), DIGEST, "Debian archive SHA-256")
    subprocess.run(["dpkg-deb", "--extract", PACKAGE, "/client"], check=True, timeout=4)
    print("Verified Debian bgpq3 0.1.36.1-1 amd64")
    with Path(DAEMON[0]).open("rb") as executable:
        print("Candidate SHA-256", hashlib.file_digest(executable, "sha256").hexdigest())
    for source, count in [("EXAMPLE", 17), ("DECOY", 3)]:
        cmd = DAEMON + ["import", "snapshot", "--source", source, "--file",
                        f"/lab/{source.lower()}.rpsl"]
        status = json.loads(subprocess.check_output(cmd, timeout=5))
        check(status["source"], source, "import source")
        check(status["objects"], count, "import count")


@contextmanager
def serving():
    process = subprocess.Popen(DAEMON + ["server"], stdout=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 5
        while True:
            try:
                with socket.create_connection(REGISTRY, timeout=1):
                    break
            except ConnectionRefusedError:
                if process.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError("daemon failed to start")
                time.sleep(0.02)
        yield
        check(process.poll(), None, "daemon stayed online")
    finally:
        process.terminate()
        try:
            process.wait(timeout=4)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
            raise
    check(process.returncode, 0, "graceful shutdown")


def relay(listener):
    """Forward a single connection byte for byte, recording both directions."""
    client, _ = listener.accept()
    with client, socket.create_connection(REGISTRY, timeout=2) as daemon:
        client.settimeout(2)
        request, reply = bytearray(), bytearray()
        streams = {client: (daemon, request), daemon: (client, reply)}
        deadline = time.monotonic() + 3
        while streams:
            ready, _, _ = select.select(list(streams), [], [], max(0, deadline - time.monotonic()))
            if not ready or time.monotonic() > deadline:
                raise TimeoutError("WHOIS exchange exceeded its deadline")
            for src in ready:
                dst, log = streams[src]
                chunk = src.recv(4096)
                if chunk:
                    if len(log) + len(chunk) > MAX_BYTES:
                        raise ValueError("oversized WHOIS exchange")
                    log.extend(chunk)
                    dst.sendall(chunk)
                else:
                    del streams[src]
                    try:
                        dst.shutdown(socket.SHUT_WR)
                    except OSError as exc:
                        if exc.errno != errno.ENOTCONN:
                            raise
    return request.decode("ascii"), reply.decode("ascii")


def read_output(stream):
    stream.seek(0)
    data = stream.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("oversized bgpq3 output")
    return data.decode("ascii").strip()


def execute(case):
    with socket.socket() as listener, tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(2)
        address = f"127.0.0.1:{listener.getsockname()[1]}"
        cmd = [CLIENT, "-h", address, "-S", case.source, "-l", "DOCS", *case.options.split()]
        process = subprocess.Popen(cmd, stdout=out, stderr=err)
        try:
            request, reply = relay(listener)
            status = process.wait(timeout=2)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
        return status, read_output(out), read_output(err), request, reply


@dataclass
class Case:
    options: str
    queries: list[tuple[str, str | None]]
    output: list | str | None
    source: str = "EXAMPLE"

    def run(self):
        status, out, err, request, reply = execute(self)
        if self.output is None:
            check(status, 1, "invalid source exit code")
            check(out, "", "invalid source output")
            check(err, "ERROR:Invalid source(s) 'UNKNOWN': F One or more selected sources are unavailable.", "error")
            check(request, "!!\n!sUNKNOWN\n", "invalid source commands")
            check(reply, "F One or more selected sources are unavailable.\n", "invalid source reply")
        else:
            check((status, err), (0, ""), "bgpq3 exit code and stderr")
            lines = ["!!", f"!s{self.source}", "!nbgpq3 0.1.36.1"]
            frames = ["C\n", "C\n"]
            for query, payload in self.queries:
                lines.append(query)
                # IRRd A counts bytes including the trailing LF. All fixture data is ASCII.
                frames.append("D\n" if payload is None else f"A{len(payload) + 1}\n{payload}\nC\n")
            check(request, "\n".join([*lines, "!q", ""]), "client commands")
            check(reply, "".join(frames), "daemon frames")
            if isinstance(self.output, list):
                check(json.dumps(json.loads(out), sort_keys=True),
                      json.dumps({"DOCS": self.output}, sort_keys=True), "JSON output")
            else:
                check(out.split(), self.output.split(), "filter tokens")
        print(f"PASS -S {self.source} {self.options} | {' '.join(request.splitlines())}")


def prefixes(*values, limit=None):
    if limit is None:
        return [{"prefix": value, "exact": True} for value in values]
    return [{"prefix": value, "exact": False, "less-equal": limit} for value in values]


def cases():
    # The first valid invocation after a rejected source must still succeed.
    yield Case(f"-4 -j {ROOT}", [], None, "UNKNOWN")
    for family, operation, first, second, wide, decoy, maximum in [
        ("-4", "!g", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "192.0.2.128/25", 28),
        ("-6", "!6", "2001:db8:100::/48", "2001:db8:200::/48", "2001:db8:300::/48",
         "2001:db8:100:8000::/49", 56),
    ]:
        one = (f"{operation}as100", first)
        two = (f"{operation}as200", second)
        full = [RECURSIVE, one, two]
        both = prefixes(first, second)
        yield Case(f"{family} -j {ROOT}", full, both)
        yield Case(f"{family} -T -j {ROOT}", full, both)
        yield Case(f"{family} -j AS100", [one], prefixes(first))
        yield Case(f"{family} -j RS-DOCS", [ROUTES], both)
        yield Case(f"{family} -j {ROOT} EXCEPT AS200", [SHALLOW, CHILD, one], prefixes(first))
        yield Case(f"{family} -j -L 1 {ROOT}", [SHALLOW, one], prefixes(first))
        yield Case(f"{family} -j -R {maximum} {ROOT}", full, prefixes(first, second, limit=maximum))
        yield Case(f"{family} -3 -j AS-LAB32",
                   [WIDE, one, (f"{operation}as65552", wide)], prefixes(first, wide))
        yield Case(f"{family} -j {ROOT}", [(RECURSIVE[0], "AS100"), (one[0], decoy)],
                   prefixes(decoy), "DECOY")
        yield Case(f"{family} -j AS100", [(one[0], f"{first} {decoy}")],
                   prefixes(first, decoy), "EXAMPLE,DECOY")
        yield Case(f"{family} -j AS-MISSING", [("!iAS-MISSING,1", None)], [])
        yield Case(f"{family} -j AS300", [(f"{operation}as300", None)], [])
        # The server returns the reserved ASN, but bgpq3 suppresses the origin query.
        yield Case(f"{family} -j AS-RESERVED", [("!iAS-RESERVED,1", "AS64496")], [])
        yield Case(f"{family} -b {ROOT}", full, f"DOCS = [ {first}, {second} ];")
        yield Case(f"{family} -B {ROOT}", full, f'DOCS="prefix {{ {first} {second} }}"')
        yield Case(f"{family} -J {ROOT}", full,
                   f"policy-options {{ replace: prefix-list DOCS {{ {first}; {second}; }} }}")
        ios = "ip prefix-list DOCS" if family == "-4" else "ipv6 prefix-list DOCS"
        yield Case(f"{family} {ROOT}", full, f"no {ios} {ios} permit {first} {ios} permit {second}")
    yield Case(f"-4 -j -t {ROOT}", [RECURSIVE], [100, 200])
    yield Case(f"-4 -b -t {ROOT}", [RECURSIVE], "DOCS = [100, 200];")
    yield Case("-4 -3 -j -t AS-LAB32", [WIDE], [100, 65552])
    path = "no ip as-path access-list DOCS ip as-path access-list DOCS permit ^42(_[0-9]+)*_"
    yield Case(f"-4 -f 42 {ROOT}", [RECURSIVE], path + "(100|200)$")
    yield Case("-4 -3 -f 42 AS-LAB32", [WIDE], path + "(100|65552)$")


def main():
    prepare()
    profiles = list(cases())
    with serving():
        for profile in profiles:
            try:
                profile.run()
            except Exception as exc:
                raise RuntimeError(f"failed -S {profile.source} {profile.options}") from exc
    result = json.loads(subprocess.check_output(DAEMON + ["database", "verify"], timeout=5))
    check(result["objects"], 20, "verified object count")
    print(f"{len(profiles)} bgpq3 cases passed. Database verified with 20 objects.")


if __name__ == "__main__":
    main()
