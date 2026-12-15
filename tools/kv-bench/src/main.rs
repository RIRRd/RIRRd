#![recursion_limit = "256"]
use anyhow::{Context, Result, ensure};
use redb::{ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{BufRead, BufReader, Write},
    net::IpAddr,
    path::Path,
    time::Instant,
};
use surrealkv::{LSMIterator, Transaction, Tree, TreeBuilder};

const KV: TableDefinition<&[u8], &[u8]> = TableDefinition::new("registry");
const CACHE: usize = 64 * 1024 * 1024;
type Row = (Vec<u8>, Vec<u8>);
type Op = (Vec<u8>, Option<Vec<u8>>);
type Model = BTreeMap<Vec<u8>, Vec<u8>>;

#[derive(Clone, Deserialize, Serialize)]
struct Record {
    source: String,
    class: String,
    key: String,
    text: String,
    origin: String,
    prefix: String,
    mnt_by: Vec<String>,
}
impl Record {
    fn id(&self) -> String {
        format!("{}\0{}\0{}", self.source, self.class, self.key)
    }
    fn rows(&self) -> Result<Vec<Row>> {
        let id = self.id();
        let mut rows = vec![
            (format!("O\0{id}").into_bytes(), serde_json::to_vec(self)?),
            (
                format!("E\0{}\0{id}", self.key).into_bytes(),
                id.as_bytes().to_vec(),
            ),
        ];
        for mnt in &self.mnt_by {
            rows.push((
                format!("M\0{mnt}\0{id}").into_bytes(),
                id.as_bytes().to_vec(),
            ));
        }
        if !self.origin.is_empty() {
            rows.push((
                format!("G\0{}\0{id}", self.origin).into_bytes(),
                id.as_bytes().to_vec(),
            ));
        }
        if !self.prefix.is_empty() {
            let (ip, len) = self.prefix.split_once('/').context("prefix length")?;
            let address = match ip.parse::<IpAddr>()? {
                IpAddr::V4(ip) => u32::from(ip) as u128,
                IpAddr::V6(ip) => u128::from(ip),
            };
            rows.push((
                format!(
                    "P\0{}\0{address:032x}\0{:03}\0{id}",
                    self.class,
                    len.parse::<u8>()?
                )
                .into_bytes(),
                id.as_bytes().to_vec(),
            ));
        }
        Ok(rows)
    }
    fn updated(&self) -> Self {
        let mut result = self.clone();
        result
            .text
            .push_str("remarks: isolated KV benchmark update\nmnt-by: KV-BENCH-MNT\n");
        result.mnt_by.push("KV-BENCH-MNT".into());
        result
    }
}

enum Db {
    Redb(redb::Database),
    Surreal(Tree),
}
enum View {
    Redb(redb::ReadTransaction),
    Surreal(Transaction),
}
impl Db {
    fn open(engine: &str, path: &Path) -> Result<Self> {
        if engine == "redb" {
            let mut builder = redb::Database::builder();
            builder.set_cache_size(CACHE);
            let db = builder.create(path.join("registry.redb"))?;
            let mut tx = db.begin_write()?;
            tx.set_durability(redb::Durability::Immediate);
            {
                tx.open_table(KV)?;
            }
            tx.commit()?;
            Ok(Self::Redb(db))
        } else {
            ensure!(
                engine == "surrealkv" || engine == "surrealkv-zstd",
                "unknown engine"
            );
            let options = surrealkv::Options::new()
                .with_block_cache_capacity(CACHE as u64)
                .with_max_memtable_size(32 * 1024 * 1024)
                .with_wal_recovery_mode(surrealkv::WalRecoveryMode::AbsoluteConsistency);
            let options = if engine == "surrealkv-zstd" {
                options
                    .with_compression_per_level(vec![surrealkv::CompressionType::ZstdCompression])
            } else {
                options.without_compression()
            };
            Ok(Self::Surreal(
                TreeBuilder::with_options(options)
                    .with_path(path.join("surreal"))
                    .build()?,
            ))
        }
    }
    fn read(&self) -> Result<View> {
        Ok(match self {
            Self::Redb(db) => View::Redb(db.begin_read()?),
            Self::Surreal(db) => View::Surreal(db.begin_with_mode(surrealkv::Mode::ReadOnly)?),
        })
    }
    async fn apply(&self, ops: &[Op]) -> Result<()> {
        match self {
            Self::Redb(db) => {
                let mut tx = db.begin_write()?;
                tx.set_durability(redb::Durability::Immediate);
                {
                    let mut table = tx.open_table(KV)?;
                    for (key, value) in ops {
                        if let Some(value) = value {
                            table.insert(key.as_slice(), value.as_slice())?;
                        } else {
                            table.remove(key.as_slice())?;
                        }
                    }
                }
                tx.commit()?;
            }
            Self::Surreal(db) => {
                let mut tx = db.begin()?;
                tx.set_durability(surrealkv::Durability::Immediate);
                for (key, value) in ops {
                    if let Some(value) = value {
                        tx.set(key.as_slice(), value.as_slice())?;
                    } else {
                        tx.delete(key.as_slice())?;
                    }
                }
                tx.commit().await?;
            }
        }
        Ok(())
    }
    fn abort(&self, crash: bool) -> Result<()> {
        let before = self.read()?.digest()?;
        match self {
            Self::Redb(db) => {
                let tx = db.begin_write()?;
                {
                    let mut t = tx.open_table(KV)?;
                    t.insert(b"Z\0committed-object".as_slice(), b"WRONG".as_slice())?;
                    t.remove(b"Z\0committed-index".as_slice())?;
                    t.insert(b"Z\0uncommitted".as_slice(), b"WRONG".as_slice())?;
                    ensure!(
                        t.get(b"Z\0committed-object".as_slice())?.unwrap().value() == b"WRONG",
                        "read own writes"
                    );
                    ensure!(
                        t.get(b"Z\0committed-index".as_slice())?.is_none(),
                        "read own delete"
                    );
                }
                ensure!(
                    self.read()?.digest()? == before,
                    "uncommitted writes visible"
                );
                if crash {
                    std::process::exit(0);
                }
                tx.abort()?;
            }
            Self::Surreal(db) => {
                let mut tx = db.begin()?;
                tx.set(b"Z\0committed-object", b"WRONG")?;
                tx.delete(b"Z\0committed-index")?;
                tx.set(b"Z\0uncommitted", b"WRONG")?;
                ensure!(
                    tx.get(b"Z\0committed-object")?.as_deref() == Some(b"WRONG".as_slice()),
                    "read own writes"
                );
                ensure!(tx.get(b"Z\0committed-index")?.is_none(), "read own delete");
                ensure!(
                    self.read()?.digest()? == before,
                    "uncommitted writes visible"
                );
                if crash {
                    std::process::exit(0);
                }
                tx.rollback();
            }
        }
        Ok(())
    }
    async fn close(self) -> Result<()> {
        if let Self::Surreal(tree) = &self {
            tree.close().await?;
        }
        drop(self);
        Ok(())
    }
}
impl View {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(match self {
            Self::Redb(tx) => tx.open_table(KV)?.get(key)?.map(|v| v.value().to_vec()),
            Self::Surreal(tx) => tx.get(key)?,
        })
    }
    fn range(&self, start: &[u8], end: &[u8], limit: usize) -> Result<Vec<Row>> {
        let mut out = Vec::new();
        match self {
            Self::Redb(tx) => {
                let t = tx.open_table(KV)?;
                for row in t.range(start..end)?.take(limit) {
                    let (k, v) = row?;
                    out.push((k.value().to_vec(), v.value().to_vec()));
                }
            }
            Self::Surreal(tx) => {
                let mut it = tx.range(start, end)?;
                it.seek_first()?;
                while it.valid() && out.len() < limit {
                    out.push((it.key().user_key().to_vec(), it.value()?));
                    it.next()?;
                }
            }
        }
        Ok(out)
    }
    fn digest(&self) -> Result<(usize, String)> {
        digest_rows(self.range(b"", b"\xff", 1_000_001)?)
    }
}
fn digest_rows(rows: impl IntoIterator<Item = Row>) -> Result<(usize, String)> {
    let mut hash = Sha256::new();
    let mut count = 0;
    for (key, value) in rows {
        count += 1;
        ensure!(count <= 1_000_000, "key cap");
        hash.update((key.len() as u64).to_le_bytes());
        hash.update(&key);
        hash.update((value.len() as u64).to_le_bytes());
        hash.update(&value);
    }
    Ok((count, format!("{:x}", hash.finalize())))
}
fn model_digest(model: &Model) -> Result<(usize, String)> {
    digest_rows(model.iter().map(|(k, v)| (k.clone(), v.clone())))
}
fn model_apply(model: &mut Model, ops: &[Op]) {
    for (key, value) in ops {
        if let Some(value) = value {
            model.insert(key.clone(), value.clone());
        } else {
            model.remove(key);
        }
    }
}
fn serial_op(serial: u64) -> Op {
    (b"Z\0serial".to_vec(), Some(serial.to_le_bytes().to_vec()))
}
fn checksum(state: u64, value: Option<&[u8]>) -> u64 {
    state.wrapping_mul(0x100000001b3)
        ^ value
            .map(|v| v.len() as u64 ^ v.first().copied().unwrap_or(0) as u64)
            .unwrap_or(u64::MAX)
}
fn successor(mut prefix: Vec<u8>) -> Vec<u8> {
    for i in (0..prefix.len()).rev() {
        if prefix[i] != 255 {
            prefix[i] += 1;
            prefix.truncate(i + 1);
            return prefix;
        }
    }
    vec![255]
}
fn disk(path: &Path) -> Result<serde_json::Value> {
    use std::os::unix::fs::MetadataExt;
    let mut todo = vec![path.to_owned()];
    let (mut logical, mut allocated, mut files) = (0u64, 0u64, 0u64);
    while let Some(p) = todo.pop() {
        let m = fs::symlink_metadata(&p)?;
        ensure!(!m.file_type().is_symlink(), "unexpected symlink");
        if m.is_dir() {
            for entry in fs::read_dir(p)? {
                todo.push(entry?.path());
            }
        } else if m.is_file() {
            logical += m.len();
            allocated += m.blocks() * 512;
            files += 1;
        }
    }
    Ok(serde_json::json!({"logical_file_bytes":logical,
            "allocated_file_bytes":allocated,
            "files":files}))
}
fn memory_hwm_kib() -> Result<u64> {
    let text = fs::read_to_string("/proc/self/status")?;
    Ok(text
        .lines()
        .find(|l| l.starts_with("VmHWM:"))
        .context("VmHWM")?
        .split_whitespace()
        .nth(1)
        .context("VmHWM value")?
        .parse()?)
}
fn load(path: &Path) -> Result<Vec<Record>> {
    ensure!(
        fs::metadata(path)?.len() <= 256 * 1024 * 1024,
        "corpus byte cap"
    );
    let mut rows = Vec::new();
    for line in BufReader::new(fs::File::open(path)?).lines() {
        let line = line?;
        ensure!(line.len() <= 2 * 1024 * 1024, "record cap");
        rows.push(serde_json::from_str(&line)?);
        ensure!(rows.len() <= 100_000, "record count cap");
    }
    ensure!(rows.len() >= 3100, "need >=3100 records");
    Ok(rows)
}
fn range_checksum(rows: Vec<Row>) -> u64 {
    rows.into_iter()
        .fold(0, |s, (k, v)| checksum(checksum(s, Some(&k)), Some(&v)))
}
async fn bench(engine: &str, corpus: &Path, path: &Path) -> Result<serde_json::Value> {
    ensure!(!path.exists(), "output must be absent");
    fs::create_dir(path)?;
    let records = load(corpus)?;
    let mut model = Model::new();
    let mut order: Vec<usize> = (0..records.len()).collect();
    let mut rng = 0xfeedcafe12345678u64;
    for i in (1..order.len()).rev() {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        order.swap(i, rng as usize % (i + 1));
    }
    let mutation_order = order.clone();
    let mut initial = Vec::new();
    for i in order {
        for (k, v) in records[i].rows()? {
            initial.push((k, Some(v)));
        }
    }
    initial.push(serial_op(1));
    model_apply(&mut model, &initial);
    let expected_initial = model_digest(&model)?;
    let all = Instant::now();
    let start = Instant::now();
    let db = Db::open(engine, path)?;
    let open_ms = start.elapsed().as_secs_f64() * 1000.;
    let start = Instant::now();
    db.apply(&initial).await?;
    let load_ms = start.elapsed().as_secs_f64() * 1000.;
    drop(initial);
    let load_space = disk(path)?;
    let pinned = db.read()?;
    ensure!(
        pinned.digest()? == expected_initial,
        "initial state/index mismatch"
    );
    // Separate short transactions imitate individual WHOIS/HTTP snapshot lookups.
    let keys: Vec<Vec<u8>> = (0..100_000)
        .map(|i| {
            if i % 20 == 0 {
                format!("O\0absent-{i}").into_bytes()
            } else {
                format!("O\0{}", records[(i * 7919) % records.len()].id()).into_bytes()
            }
        })
        .collect();
    let expected_points = keys
        .iter()
        .fold(0, |s, k| checksum(s, model.get(k).map(Vec::as_slice)));
    let start = Instant::now();
    let mut got = 0;
    for key in &keys {
        got = checksum(got, db.read()?.get(key)?.as_deref());
    }
    let point_ms = start.elapsed().as_secs_f64() * 1000.;
    ensure!(got == expected_points, "point mismatch");
    let mut ranges: Vec<(Vec<u8>, Vec<u8>)> = mutation_order
        .iter()
        .map(|i| &records[*i])
        .filter_map(|r| {
            if r.prefix.is_empty() {
                return None;
            }
            let (ip, _) = r.prefix.split_once('/')?;
            let address = match ip.parse::<IpAddr>().ok()? {
                IpAddr::V4(ip) => u32::from(ip) as u128,
                IpAddr::V6(ip) => u128::from(ip),
            };
            let hex = format!("{address:032x}");
            let prefix = format!(
                "P\0{}\0{}",
                r.class,
                &hex[..if r.class == "route" { 28 } else { 8 }]
            )
            .into_bytes();
            Some((prefix.clone(), successor(prefix)))
        })
        .take(2000)
        .collect();
    // Exact-key index ranges also include multi-origin/source identities.
    for r in records.iter().take(2000) {
        let p = format!("E\0{}\0", r.key).into_bytes();
        ranges.push((p.clone(), successor(p)));
    }
    ensure!(!ranges.is_empty(), "need prefix index queries");
    let expect: Vec<u64> = ranges
        .iter()
        .map(|(a, b)| {
            range_checksum(
                model
                    .range(a.clone()..b.clone())
                    .take(100)
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
            )
        })
        .collect();
    let start = Instant::now();
    for ((a, b), expected) in ranges.iter().zip(&expect) {
        ensure!(
            range_checksum(db.read()?.range(a, b, 100)?) == *expected,
            "range mismatch"
        );
    }
    let range_ms = start.elapsed().as_secs_f64() * 1000.;
    let mut serial = 1u64;
    let mut update_ms = 0.;
    let mut delete_ms = 0.;
    let mut single_ms = 0.;
    for (phase, ids, batch) in [
        ("update", 0..2000, 100),
        ("delete", 2000..3000, 100),
        ("single", 3000..3100, 1),
    ] {
        let mut batches = Vec::new();
        for group in ids.collect::<Vec<_>>().chunks(batch) {
            let mut ops = Vec::new();
            for &i in group {
                for (k, _) in records[mutation_order[i]].rows()? {
                    ops.push((k, None));
                }
                if phase != "delete" {
                    for (k, v) in records[mutation_order[i]].updated().rows()? {
                        ops.push((k, Some(v)));
                    }
                }
            }
            serial += 1;
            ops.push(serial_op(serial));
            model_apply(&mut model, &ops);
            batches.push(ops);
        }
        let start = Instant::now();
        for ops in &batches {
            db.apply(ops).await?;
        }
        let ms = start.elapsed().as_secs_f64() * 1000.;
        match phase {
            "update" => update_ms = ms,
            "delete" => delete_ms = ms,
            _ => single_ms = ms,
        };
    }
    ensure!(
        pinned.digest()? == expected_initial,
        "pinned MVCC snapshot changed"
    );
    drop(pinned);
    let expected = model_digest(&model)?;
    ensure!(
        db.read()?.digest()? == expected,
        "updated object/index/serial mismatch"
    );
    db.abort(false)?;
    ensure!(db.read()?.digest()? == expected, "rollback changed state");
    let preclose_space = disk(path)?;
    let start = Instant::now();
    db.close().await?;
    let close_ms = start.elapsed().as_secs_f64() * 1000.;
    let closed_space = disk(path)?;
    let start = Instant::now();
    let db = Db::open(engine, path)?;
    let reopen_ms = start.elapsed().as_secs_f64() * 1000.;
    let expected_reopen_points = keys
        .iter()
        .fold(0, |s, k| checksum(s, model.get(k).map(Vec::as_slice)));
    let start = Instant::now();
    let mut reopened_points = 0;
    for key in &keys {
        reopened_points = checksum(reopened_points, db.read()?.get(key)?.as_deref());
    }
    let reopen_point_ms = start.elapsed().as_secs_f64() * 1000.;
    ensure!(
        reopened_points == expected_reopen_points,
        "reopened point lookup mismatch"
    );
    ensure!(db.read()?.digest()? == expected, "reopen mismatch");
    db.close().await?;
    // Acknowledged fsynced commit then process exit during a different uncommitted batch.
    let child = std::process::Command::new(std::env::current_exe()?)
        .args(["crash", engine])
        .arg(path)
        .arg((serial + 1).to_string())
        .output()?;
    ensure!(
        child.status.success(),
        "crash helper failed: {}",
        String::from_utf8_lossy(&child.stderr)
    );
    ensure!(
        child.stdout == b"acknowledged\n",
        "missing commit acknowledgement"
    );
    model_apply(
        &mut model,
        &[
            (b"Z\0committed-object".to_vec(), Some(b"durable".to_vec())),
            (b"Z\0committed-index".to_vec(), Some(b"durable".to_vec())),
            serial_op(serial + 1),
        ],
    );
    let db = Db::open(engine, path)?;
    let final_digest = db.read()?.digest()?;
    ensure!(
        final_digest == model_digest(&model)?,
        "acknowledged crash/recovery atomicity mismatch"
    );
    db.close().await?;
    Ok(serde_json::json!({"engine":engine,
            "records":records.len(),
            "initial_keys":expected_initial.0,
            "final_keys":final_digest.0,
            "initial_sha256":expected_initial.1,
            "final_sha256":final_digest.1,
            "point_queries":keys.len(),
            "range_queries":ranges.len(),
            "ipv4_prefix_queries":ranges.iter().filter(|r| r.0.starts_with(b"P\0route\0")).count(),
            "ipv6_prefix_queries":ranges.iter().filter(|r| r.0.starts_with(b"P\0route6\0")).count(),
            "scan_limit":100,
            "update_objects":2000,
            "delete_objects":1000,
            "single_commit_objects":100,
            "durability":"Immediate/fsync every commit",
            "cache_bytes":CACHE,
            "surreal_memtable_arena_bytes":33554432,
            "open_ms":open_ms,
            "atomic_load_ms":load_ms,
            "point_ms":point_ms,
            "range_ms":range_ms,
            "update_ms":update_ms,
            "delete_ms":delete_ms,
            "single_commit_ms":single_ms,
            "close_ms":close_ms,
            "reopen_ms":reopen_ms,
            "reopen_point_ms":reopen_point_ms,
            "total_ms":all.elapsed().as_secs_f64()*1000.,
            "main_process_vm_hwm_kib":memory_hwm_kib()?,
            "after_load":load_space,
            "before_close":preclose_space,
            "after_close":closed_space,
            "final_space":disk(path)?,
            "checks":{"full_model_and_all_indexes":true,
            "pinned_snapshot":true,
            "rollback":true,
            "uncommitted_visibility":true,
            "read_own_writes":true,
            "reopen":true,
            "acknowledged_commit_process_exit":true,
            "uncommitted_process_exit":true}}))
}
#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    ensure!(
        args.len() == 5,
        "usage: bench ENGINE CORPUS ABSENT_DIR | crash ENGINE EXISTING_DIR SERIAL"
    );
    if args[1] == "crash" {
        let db = Db::open(&args[2], Path::new(&args[3]))?;
        db.apply(&[
            (b"Z\0committed-object".to_vec(), Some(b"durable".to_vec())),
            (b"Z\0committed-index".to_vec(), Some(b"durable".to_vec())),
            serial_op(args[4].parse()?),
        ])
        .await?;
        println!("acknowledged");
        std::io::stdout().flush()?;
        db.abort(true)?;
    } else {
        ensure!(args[1] == "bench", "invalid command");
        let report = bench(&args[2], Path::new(&args[3]), Path::new(&args[4])).await?;
        println!("{}", serde_json::to_string(&report)?);
    }
    Ok(())
}
