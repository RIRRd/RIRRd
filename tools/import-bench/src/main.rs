//! Isolated parser/stream microbenchmark: no database, listener or network access.
#![allow(dead_code, unused_imports)]
#[path = "../../../src/import/reader.rs"]
mod import;
#[path = "../../../src/rpsl.rs"]
mod rpsl;

use anyhow::{Result, ensure};
use std::{
    collections::hash_map::DefaultHasher,
    hash::{Hash, Hasher},
    hint::black_box,
    path::Path,
    time::Instant,
};

#[cfg(feature = "allocations")]
mod allocations {
    use std::{
        alloc::{GlobalAlloc, Layout, System},
        sync::atomic::{AtomicU64, Ordering::Relaxed},
    };
    pub static CALLS: AtomicU64 = AtomicU64::new(0);
    pub static BYTES: AtomicU64 = AtomicU64::new(0);
    pub struct Counter;
    unsafe impl GlobalAlloc for Counter {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            CALLS.fetch_add(1, Relaxed);
            BYTES.fetch_add(layout.size() as u64, Relaxed);
            unsafe { System.alloc(layout) }
        }
        unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
            unsafe { System.dealloc(pointer, layout) }
        }
        unsafe fn realloc(&self, pointer: *mut u8, old: Layout, size: usize) -> *mut u8 {
            CALLS.fetch_add(1, Relaxed);
            BYTES.fetch_add(size as u64, Relaxed);
            unsafe { System.realloc(pointer, old, size) }
        }
    }
    #[global_allocator]
    static GLOBAL: Counter = Counter;
    pub fn reset() {
        CALLS.store(0, Relaxed);
        BYTES.store(0, Relaxed);
    }
    pub fn sample() -> (u64, u64) {
        (CALLS.load(Relaxed), BYTES.load(Relaxed))
    }
}
#[cfg(not(feature = "allocations"))]
mod allocations {
    pub fn reset() {}
    pub fn sample() -> (u64, u64) {
        (0, 0)
    }
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().collect();
    ensure!(
        args.len() == 4,
        "usage: rirrd-import-bench parse|lookup|snapshot|verify PATH REPEATS"
    );
    let mode = &args[1];
    let path = Path::new(&args[2]);
    let repetitions: usize = args[3].parse()?;
    ensure!((1..=1000).contains(&repetitions), "repeats outside bound");
    const CAP: u64 = 1024 * 1024 * 1024;
    // Preload only for CPU-only parsing modes. Production streaming is measured
    // separately by snapshot, whose resident record count remains one.
    let texts = if matches!(mode.as_str(), "parse" | "lookup") {
        Some(
            import::snapshot(path, CAP)?
                .map(|item| item.map(|object| object.text))
                .collect::<Result<Vec<_>>>()?,
        )
    } else {
        None
    };
    let mut timings = Vec::with_capacity(repetitions);
    let mut count = 0;
    let mut fingerprint = DefaultHasher::new();
    allocations::reset();
    for _ in 0..repetitions {
        count = 0;
        let start = Instant::now();
        if let Some(texts) = &texts {
            for text in texts {
                if mode == "parse" {
                    black_box(rpsl::parse_snapshot(text).map_err(anyhow::Error::msg)?);
                } else {
                    let object = rpsl::parse_snapshot(text).map_err(anyhow::Error::msg)?;
                    black_box(object.lookup_attributes().map_err(anyhow::Error::msg)?);
                }
                count += 1;
            }
        } else {
            for object in import::snapshot(path, CAP)? {
                let object = object?;
                if mode == "verify" {
                    (&object.source, &object.class, &object.key, &object.text)
                        .hash(&mut fingerprint);
                    object
                        .lookup_attributes()
                        .map_err(anyhow::Error::msg)?
                        .inverse_entries()
                        .map(|(name, value)| (name, value.into_owned()))
                        .collect::<Vec<_>>()
                        .hash(&mut fingerprint);
                } else {
                    ensure!(mode == "snapshot", "unsupported mode");
                    black_box(object);
                }
                count += 1;
            }
        }
        timings.push(start.elapsed().as_secs_f64());
    }
    let (allocations, allocated_bytes) = allocations::sample();
    timings.sort_by(f64::total_cmp);
    let median = timings[timings.len() / 2];
    println!(
        "{{\"mode\":\"{mode}\",\"objects\":{count},\"repeats\":{repetitions},\"median_seconds\":{median:.9},\"min_seconds\":{:.9},\"max_seconds\":{:.9},\"objects_per_second\":{:.0},\"allocation_calls\":{allocations},\"allocated_bytes\":{allocated_bytes},\"fingerprint\":\"{:016x}\"}}",
        timings[0],
        timings[timings.len() - 1],
        count as f64 / median,
        fingerprint.finish()
    );
    Ok(())
}
