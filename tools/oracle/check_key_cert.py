#!/usr/bin/env python3
"""Run the shared synthetic OpenPGP fixture through an isolated official IRRd parser."""

import argparse
import os
from pathlib import Path
import subprocess

# A fresh tmpfs keyring prevents GnuPG's merging of historical UIDs and
# subkeys from changing the expected metadata across independent test runs.
PROGRAM = r"""
from importlib.metadata import version
import json
from pathlib import Path
import sys

from irrd.conf import config_init
from irrd.rpsl.rpsl_objects import rpsl_object_from_text

assert version("irrd") == sys.argv[1]
Path("/tmp/gnupg").mkdir(mode=0o700)
config = Path("/tmp/keycert.yaml")
config.write_text(Path("/etc/irrd.yaml").read_text().replace("/var/lib/irrd", "/tmp"))
config_init(str(config))
data = json.load(sys.stdin)
primary = "PGPKEY-0783A18D"
alternate = "PGPKEY-3515B21F"
first = "Synthetic Registry <example@example.invalid>"
second = "Additional Identity <other@example.invalid>"
other = "Alternate Registry <alternate@example.invalid>"
cases = [
    ("primary", primary, [first]),
    ("replacement", primary, [first, second]),
    ("other", alternate, [other]),
    ("other", primary, None),
    ("primary", "PGPKEY-DEADBEEF", None),
]
for variant, name, owners in cases:
    certif = "".join(f"certif: {line}\n" for line in data[variant].splitlines())
    text = (f"key-cert: {name}\nmethod: FAKE\nowner: Fake User\nfingerpr: forged\n"
            f"{certif}admin-c: BOOT-TEST\nmnt-by: OWNER-MNT\nsource: AUTH-TEST\n")
    obj = rpsl_object_from_text(text)
    errors = obj.messages.errors()
    if owners is None:
        assert len(errors) == 1 and "does not match key fingerprint" in errors[0], errors
        continue
    assert not errors, errors
    fingerprint = data["other_fingerprint" if variant == "other" else "fingerprint"]
    groups = [fingerprint[i:i+4] for i in range(0, len(fingerprint), 4)]
    assert obj.parsed_data["fingerpr"] == " ".join(groups[:5]) + "  " + " ".join(groups[5:])
    assert obj.parsed_data["method"] == "PGP"
    assert sorted(obj.parsed_data["owner"].splitlines()) == sorted(owners)
print(f"{len(cases)} shared key-cert cases matched pinned IRRd {sys.argv[1]}")
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", default="irrd-454-oracle-reference:latest")
    args = parser.parse_args()
    version = os.environ.get("IRRD_ORACLE_VERSION", "4.5.4")
    if version not in ("4.5.4", "4.5.6"):
        parser.error("unsupported IRRd release")
    fixture = Path(__file__).resolve().parents[2] / "tests/fixtures/key-cert-public.json"
    subprocess.run(
        [
            "docker", "run", "--rm", "--init", "-i", "--pull", "never",
            "--user", "irrd", "--network", "none", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges", "--read-only",
            "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=16m",
            "--pids-limit", "48", "--memory", "256m", "--cpus", "0.5",
            args.image, "python", "-B", "-c", PROGRAM, version,
        ],
        input=fixture.read_bytes(),
        check=True,
        timeout=60,
    )


if __name__ == "__main__":
    main()
