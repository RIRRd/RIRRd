#!/usr/bin/env python3
"""Sign throwaway Linux package copies and rehearse clean install, upgrade and revert."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import tomllib
import urllib.request

ROOT = Path(__file__).resolve().parents[3]
BASE = "v0.1.0-beta.6"
MANIFEST = "a0fb642d755f48d314fa82f594a1ac09d77bf9ffc79ab42ca8fe6301325f0dc5"
PROVENANCE = "1cc3e270b5947b59dffc0cd907bc5f5e93e1e5b487264e33b09fd45180ed4c70"
ORIGIN = "https://github.com/RIRRd/RIRRd/releases/download/" + BASE + "/"
NATIVE = {
    "x86_64": ("amd64", "x86_64"),
    "aarch64": ("arm64", "aarch64"),
}
FEDORA = "registry.fedoraproject.org/fedora:43@sha256:d3a43e7fcc63b7098ddcaa3356baabe5fd5f3001b1d84fafef9545d352871970"


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def fetch(url, target, limit):
    request = urllib.request.Request(url, headers={"User-Agent": "RIRRd-Package-Rehearsal"})
    with urllib.request.urlopen(request, timeout=30) as response:
        require(response.url.startswith("https://"), "insecure package redirect")
        contents = response.read(limit + 1)
        require(len(contents) <= limit, "oversized prior-release asset")
        target.write_bytes(contents)


def previous(work, cached, deb_arch, rpm_arch):
    directory = work / "previous"
    directory.mkdir()

    def obtain(name, url, limit):
        target = directory / name
        if cached:
            source = cached / name
            require(source.is_file() and source.stat().st_size <= limit, "invalid cache entry")
            shutil.copyfile(source, target)
        else:
            fetch(url, target, limit)
        return target

    metadata = obtain("release.json", "https://api.github.com/repos/RIRRd/RIRRd/releases/tags/" + BASE,
                      2 * 1024 * 1024)
    info = json.loads(metadata.read_text())
    require(info["tag_name"] == BASE and info["prerelease"] and not info["draft"], "wrong release")
    manifest = obtain("SHA256SUMS", ORIGIN + "SHA256SUMS", 65536)
    assets = {item["name"]: item["digest"] for item in info["assets"]}
    require(sha(manifest) == MANIFEST and assets["SHA256SUMS"] == "sha256:" + MANIFEST,
            "published manifest hash changed")
    name = "provenance.sigstore.json"
    bundle = obtain(name, ORIGIN + name, 16 * 1024 * 1024)
    require(sha(bundle) == PROVENANCE, "prior release attestation bundle changed")
    subprocess.run([sys.executable, ROOT / "tools/release/check-assets.py", manifest, metadata,
                    "--bundle", bundle, "--tag", BASE], check=True)
    packages = {
        "deb": f"rust-irrd_0.1.0.beta.6-1_{deb_arch}.deb",
        "rpm": f"rust-irrd-0.1.0-0.1.beta.6.{rpm_arch}.rpm",
    }
    for name in packages.values():
        package = obtain(name, ORIGIN + name, 64 * 1024 * 1024)
        require("sha256:" + sha(package) == assets[name], "prior release hash mismatch")
        print("Pinned prior asset", name, sha(package), flush=True)
    return {kind: directory / name for kind, name in packages.items()}


def stage(work, candidates, prior, deb_arch, rpm_arch):
    out = work / "input"
    out.mkdir()
    with (ROOT / "Cargo.toml").open("rb") as manifest:
        version = tomllib.load(manifest)["package"]["version"]
    require("v" + version != BASE, "candidate must differ from the published baseline")
    (out / "candidate-version").write_text(version + "\n")
    folders = {"deb": "apt", "rpm": "rpm"}
    for kind, old in prior.items():
        directory = out / folders[kind]
        directory.mkdir()
        shutil.copyfile(old, out / ("previous." + kind))
        glob = {"deb": f"rust-irrd_*_{deb_arch}.deb", "rpm": f"rust-irrd-*.{rpm_arch}.rpm"}[kind]
        files = list(candidates.glob(glob))
        require(len(files) == 1 and files[0].is_file(), f"expected one {kind} candidate")
        print("Candidate before test signing", files[0].name, sha(files[0]), flush=True)
        shutil.copyfile(files[0], directory / ("candidate." + kind))
    for source in ["deploy/packages/test-install.sh", "deploy/packages/rehearsal/guest.sh",
                   "examples/example.rpsl"]:
        shutil.copyfile(ROOT / source, out / Path(source).name)
    return out


def sign(directory):
    """No existing GNUPGHOME, package key, agent socket or release output directory."""
    with tempfile.TemporaryDirectory(prefix="rirrd-lab-", dir="/dev/shm") as scratch:
        env = {**os.environ, "GNUPGHOME": scratch, "HOME": scratch, "LC_ALL": "C"}
        env.pop("GPG_AGENT_INFO", None)
        gpg = ["gpg", "--no-options", "--batch", "--no-tty", "--homedir", scratch,
               "--pinentry-mode", "loopback", "--passphrase", ""]
        try:
            def invoke(args, **extra):
                return subprocess.run(args, env=env, check=True, timeout=90, **extra)

            invoke(gpg + ["--quick-generate-key", "Disposable package fixture <fixture@example.invalid>",
                          "rsa3072", "sign", "1d"])
            listing = invoke(gpg + ["--with-colons", "--list-secret-keys"], capture_output=True)
            fingerprints = [line.split(":")[9] for line in listing.stdout.decode().splitlines()
                            if line.startswith("fpr:")]
            require(len(fingerprints) == 1, "expected a single disposable signing identity")
            key = fingerprints[0]
            print("Ephemeral test signing fingerprint", key, flush=True)
            invoke(gpg + ["--output", directory / "fixture.gpg", "--export", key])
            invoke(gpg + ["--armor", "--output", directory / "fixture.asc", "--export", key])
            rpm = directory / "rpm/candidate.rpm"
            invoke(["rpmsign", "--define", "__gpg " + shutil.which("gpg"), "--define", "_gpg_name " + key, "--define", "_gpg_path " + scratch,
                    "--define", "_gpg_digest_algo sha256", "--addsign", rpm])
            apt = directory / "apt"
            with (apt / "Packages").open("wb") as packages:
                invoke(["apt-ftparchive", "packages", "."], cwd=apt, stdout=packages)
            with (directory / "Release").open("wb") as release:
                invoke(["apt-ftparchive", "release", "."], cwd=apt, stdout=release)
            invoke(gpg + ["--clearsign", "--output", apt / "InRelease", directory / "Release"])
            for package in [rpm, apt / "candidate.deb"]:
                invoke(gpg + ["--detach-sign", "--output", str(package) + ".sig", package])
                print("Rehearsal copy", package.name, sha(package), flush=True)
        finally:
            subprocess.run(["gpgconf", "--homedir", scratch, "--kill", "gpg-agent"],
                           check=False, env=env, timeout=10)


def run(directory, args, deb_arch):
    for kind, image in [("deb", args.debian_image), ("rpm", args.fedora_image)]:
        extra = []
        if kind == "rpm" and args.fedora_deps:
            extra = ["--mount", f"type=bind,source={args.fedora_deps.resolve(strict=True)},target=/offline,readonly"]
        for mode in ("fresh", "upgrade"):
            subprocess.run([
                "docker", "run", "--rm", "--pull=never", "--init", "--network", "none",
                "--security-opt", "no-new-privileges", "--cpus", "1", "--memory", "640m",
                "--memory-swap", "640m", "--pids-limit", "128", "--platform", f"linux/{deb_arch}",
                "--mount", f"type=bind,source={directory},target=/fixture,readonly",
                *extra, "--entrypoint", "/usr/bin/timeout", image,
                "--kill-after=5s", "180", "/bin/bash", "/fixture/guest.sh", kind, mode,
            ], check=True, timeout=210)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--packages", type=Path, required=True, help="Unmodified candidate .deb and .rpm")
    parser.add_argument("--previous-dir", type=Path, help="Verify cached prior files instead of downloading")
    parser.add_argument("--debian-image", required=True, help="Clean native Debian base with systemd")
    parser.add_argument("--fedora-image", default=FEDORA)
    parser.add_argument("--fedora-deps", type=Path, help="Signed dependency RPMs for the stock Fedora base")
    args = parser.parse_args()
    machine = platform.machine()
    require(sys.platform == "linux" and machine in NATIVE, "native Linux x86_64 or aarch64 required")
    deb_arch, rpm_arch = NATIVE[machine]
    print("Testing native Debian and RPM archives", deb_arch, rpm_arch, flush=True)
    with tempfile.TemporaryDirectory(prefix="rirrd-rehearsal-") as work:
        base = Path(work)
        prior = previous(base, args.previous_dir, deb_arch, rpm_arch)
        directory = stage(base, args.packages, prior, deb_arch, rpm_arch)
        sign(directory)
        for path in (directory, *directory.rglob("*")):
            path.chmod(0o755 if path.is_dir() else 0o644)
        run(directory, args, deb_arch)


if __name__ == "__main__":
    main()
