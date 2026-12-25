"""Surface all audit warnings and require review of new advisories and versions."""
import json
import sys
from pathlib import Path

# The validator's mandatory dependencies are documented in docs/operations/RPKI.md.
# These are informational only. No vulnerability or ignored advisory is allowed.
REVIEWED = {
    ("unmaintained", "RUSTSEC-2026-0543", "chrono", "0.4.46"),
    ("unmaintained", "RUSTSEC-2025-0134", "rustls-pemfile", "2.2.0"),
}


def check(report):
    findings = report["vulnerabilities"]
    if findings["found"] or findings["count"] or findings["list"] or report["settings"]["ignore"]:
        raise ValueError("Dependency audit contains a vulnerability or an ignored advisory")
    current = set()
    for category, warnings in report["warnings"].items():
        for warning in warnings:
            package = warning["package"]
            item = (category, warning["advisory"]["id"], package["name"], package["version"])
            current.add(item)
            print("Audit warning", *item)
    if current - REVIEWED:
        raise ValueError("New dependency warning or version requires review")
    for item in sorted(REVIEWED - current):
        print("No longer reported, retire the review record", *item)
    return current


if __name__ == "__main__":
    check(json.loads(Path(sys.argv[1]).read_text(encoding="utf-8")))
