#!/usr/bin/env python3
"""Reproduce the empty redb layout on Linux. No RIRRd process uses special build flags."""
import gzip
import hashlib
import io
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
TARGET = ROOT / "src" / "empty-layout.gz"
EXPECTED = "1e210cfbb6d53c2bdaf39d488abb295890b76f0973ad24060ee6a7ceebf8099d"

# The region setter in redb 2.6 is only public in its test/fuzz configuration.
# Isolate that build completely from the production binary and its Cargo target.
with tempfile.TemporaryDirectory() as tmp:
    work = Path(tmp)
    (work / "src").mkdir()
    (work / "Cargo.toml").write_text('''[package]
name = "empty-layout"
version = "0.0.0"
edition = "2024"

[dependencies]
redb = "=2.6.3"
''')
    (work / "src/main.rs").write_text('''fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = "empty";
    assert!(!std::path::Path::new(path).exists());
    drop(redb::Database::builder().set_region_size(256 << 20).create(path)?);
    let mut db = redb::Database::open(path)?;
    db.compact()?;
    Ok(())
}
''')
    env = dict(os.environ, CARGO_TARGET_DIR=str(work / "target"), RUSTFLAGS="--cfg fuzzing")
    env.pop("CARGO_ENCODED_RUSTFLAGS", None)
    subprocess.run(["cargo", "run", "--offline"], check=True, cwd=work, env=env)
    data = (work / "empty").read_bytes()
    if hashlib.sha256(data).hexdigest() != EXPECTED:
        raise RuntimeError("unexpected layout, leaving the existing file untouched")
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0, compresslevel=9) as stream:
        stream.write(data)
    TARGET.write_bytes(buf.getvalue())
    print(TARGET, EXPECTED)
