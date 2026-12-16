use anyhow::{Context, Result, ensure};
use redb::TableDefinition;
use sha2::{Digest, Sha256};
use std::{fs, path::Path, time::Instant};
const KV: TableDefinition<&[u8], &[u8]> = TableDefinition::new("registry");
fn digest(db: &redb::Database) -> Result<String> {
    let tx = db.begin_read()?;
    let table = tx.open_table(KV)?;
    let mut digest = Sha256::new();
    for row in table.range(b"".as_slice()..b"\xff".as_slice())? {
        let (k, v) = row?;
        let k = k.value();
        let v = v.value();
        digest.update((k.len() as u64).to_le_bytes());
        digest.update(k);
        digest.update((v.len() as u64).to_le_bytes());
        digest.update(v);
    }
    Ok(format!("{:x}", digest.finalize()))
}
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().collect();
    ensure!(
        args.len() == 3,
        "usage: compact-redb BENCH_ROUND_DIR EXPECTED_SHA256"
    );
    let path = Path::new(&args[1]);
    ensure!(!path.is_symlink(), "real benchmark directory required");
    let owner: serde_json::Value = serde_json::from_slice(&fs::read(
        path.parent().context("parent")?.join("manifest.json"),
    )?)?;
    ensure!(
        owner["corpus_sha256"]
            .as_str()
            .is_some_and(|v| v.len() == 64),
        "benchmark ownership manifest required"
    );
    ensure!(
        path.file_name()
            .context("name")?
            .to_string_lossy()
            .ends_with("-redb"),
        "only a redb benchmark round may be compacted"
    );
    let file = path.join("registry.redb");
    ensure!(
        file.is_file() && !file.is_symlink(),
        "existing private benchmark file required"
    );
    let mut builder = redb::Database::builder();
    builder.set_cache_size(64 * 1024 * 1024);
    let mut db = builder.open(&file)?;
    let before = digest(&db)?;
    ensure!(before == args[2], "pre-compaction logical hash mismatch");
    let bytes_before = fs::metadata(&file)?.len();
    let start = Instant::now();
    let changed = db.compact()?;
    let ms = start.elapsed().as_secs_f64() * 1000.;
    let after = digest(&db)?;
    ensure!(after == before, "compaction changed logical state");
    drop(db);
    use std::os::unix::fs::MetadataExt;
    let stat = fs::metadata(&file)?;
    println!(
        "{}",
        serde_json::json!({"changed":changed,"compact_ms":ms,"logical_file_bytes_before":bytes_before,"logical_file_bytes_after":stat.len(),"allocated_file_bytes_after":stat.blocks()*512,"logical_sha256_before":before,"logical_sha256_after":after})
    );
    Ok(())
}
