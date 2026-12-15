#!/usr/bin/env python3
"""Capture bounded whole-object samples from public IRR snapshots; no live DB access."""

import argparse, gzip, hashlib, ipaddress, json, pathlib, socket, time, urllib.request

FEEDS = [
    ("APNIC", "https://ftp.apnic.net/apnic/whois/apnic.db.route.gz"),
    ("APNIC", "https://ftp.apnic.net/apnic/whois/apnic.db.aut-num.gz"),
    ("APNIC", "https://ftp.apnic.net/apnic/whois/apnic.db.route6.gz"),
    ("RIPE", "https://ftp.ripe.net/ripe/dbase/split/ripe.db.route.gz"),
    ("ARIN", "https://ftp.arin.net/pub/rr/arin.db.gz"),
    ("RADB", "ftp://ftp.radb.net/radb/dbase/radb.db.gz"),
]
ALLOWED = {"route", "route6", "aut-num", "as-set", "route-set", "inetnum", "inet6num"}


class Bounded:
    def __init__(self, inner, limit):
        self.inner = inner
        self.limit = limit
        self.count = 0
        self.digest = hashlib.sha256()

    def read(self, n=-1):
        if n < 0:
            n = self.limit + 1 - self.count
        value = self.inner.read(min(n, self.limit + 1 - self.count))
        self.count += len(value)
        self.digest.update(value)
        if self.count > self.limit:
            raise ValueError("compressed byte cap")
        return value

    def readable(self):
        return True


def parse(text, source):
    attrs = {}
    first = None
    for line in text.splitlines():
        if not line or line.startswith(("%", "#", " ", "+", "\t")) or ":" not in line:
            continue
        key, val = line.split(":", 1)
        key = key.lower()
        val = val.split("#", 1)[0].strip()
        if first is None:
            first = (key, val)
        attrs.setdefault(key, []).append(val)
    if first is None or first[0] not in ALLOWED:
        return None
    klass, key = first
    if attrs.get("source", [""])[0].upper() != source:
        return None
    origin = attrs.get("origin", [""])[0].upper()
    prefix = ""
    if klass in ("route", "route6"):
        try:
            prefix = str(ipaddress.ip_network(key, strict=False))
        except ValueError:
            return None
        if not origin.startswith("AS") or not origin[2:].isdigit():
            return None
        key = prefix + origin
    return dict(
        source=source,
        **{"class": klass},
        key=key.upper(),
        text=text,
        origin=origin,
        prefix=prefix,
        mnt_by=sorted(
            {x.strip().upper() for v in attrs.get("mnt-by", []) for x in v.split(",") if x.strip()}
        )
    )


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--output", type=pathlib.Path, required=True)
    ap.add_argument("--per-feed", type=int, default=10000)
    args = ap.parse_args()
    if not 100 <= args.per_feed <= 50000:
        raise ValueError("per-feed bound100..50000")
    args.output.mkdir(mode=0o700, parents=True, exist_ok=False)
    records = {}
    receipts = []
    for idx, (source, url) in enumerate(FEEDS):
        encoding = "iso-8859-1" if source == "RIPE" else "utf-8"
        started = time.monotonic()
        count = 0
        expanded = 0
        rawfile = args.output / (str(idx) + "-" + source + ".rpsl")
        request = urllib.request.Request(
            url, headers={"User-Agent": "RIRRd isolated storage evaluation"}
        )
        with urllib.request.urlopen(request, timeout=30) as response, rawfile.open("wb") as saved:
            compressed = Bounded(response, 64 * 1024**2)
            decoded = gzip.GzipFile(fileobj=compressed)
            buffer = []
            while count < args.per_feed:
                if time.monotonic() - started > 180:
                    raise TimeoutError("source deadline")
                line = decoded.readline(1024**2 + 1)
                expanded += len(line)
                if len(line) > 1024**2 or expanded > 256 * 1024**2:
                    raise ValueError("decoded byte/line cap")
                if not line:
                    break
                if line.strip():
                    buffer.append(line)
                    continue
                text = b"".join(buffer).decode(encoding, errors="strict")
                buffer = []
                record = parse(text, source)
                if record is None:
                    continue
                identity = (record["source"], record["class"], record["key"])
                records[identity] = record
                saved.write(text.encode() + b"\n")
                count += 1
            receipts.append(
                dict(
                    source=source,
                    url=url,
                    encoding=encoding,
                    objects_seen=count,
                    compressed_bytes_read=compressed.count,
                    compressed_prefix_sha256=compressed.digest.hexdigest(),
                    decoded_bytes_read=expanded,
                    last_modified=response.headers.get("Last-Modified"),
                    captured_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    full_gzip_verified=False,
                    note="Intentional whole-object prefix sample; not a complete snapshot or publisher-authenticity proof",
                )
            )
        print(json.dumps(receipts[-1]), flush=True)
    with (args.output / "corpus.jsonl").open("w") as out:
        for key in sorted(records):
            out.write(json.dumps(records[key], ensure_ascii=False) + "\n")
    corpus = args.output / "corpus.jsonl"
    manifest = dict(
        schema_version=1,
        records=len(records),
        bytes=corpus.stat().st_size,
        sha256=hashlib.sha256(corpus.read_bytes()).hexdigest(),
        receipts=receipts,
    )
    (args.output / "corpus-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(json.dumps({k: v for k, v in manifest.items() if k != "receipts"}), flush=True)


if __name__ == "__main__":
    main()
