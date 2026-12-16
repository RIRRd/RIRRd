use std::{
    fs::File,
    io::{BufRead, BufReader, Read},
    path::Path,
};

use anyhow::{Context, Result, anyhow, ensure};
use flate2::bufread::MultiGzDecoder;

use crate::rpsl::{MAX_SNAPSHOT_OBJECT_BYTES as MAX_OBJECT_BYTES, Object, parse_snapshot_owned};

// Fixed I/O buffers are independent of the decompressed and per-record caps.
const INPUT_BUFFER_BYTES: usize = 64 * 1024;
const INITIAL_RECORD_BYTES: usize = 512;

pub fn snapshot(path: &Path, max_bytes: u64) -> Result<impl Iterator<Item = Result<Object>>> {
    let file = File::open(path).context("opening snapshot")?;
    let mut file = BufReader::with_capacity(INPUT_BUFFER_BYTES, file);
    let reader: Box<dyn Read + Send> = if file.fill_buf()?.starts_with(&[0x1f, 0x8b]) {
        Box::new(MultiGzDecoder::new(file))
    } else {
        Box::new(file)
    };
    let mut input =
        BufReader::with_capacity(INPUT_BUFFER_BYTES, reader.take(max_bytes.saturating_add(1)));
    let mut remaining = max_bytes;
    let mut record = 0;
    let mut finished = false;

    Ok(std::iter::from_fn(move || {
        if finished {
            return None;
        }
        let result = next_record(&mut input, &mut remaining).and_then(|raw| {
            let Some(raw) = raw else {
                ensure!(record > 0, "snapshot has no objects");
                return Ok(None);
            };
            record += 1;
            let object = parse_snapshot_owned(raw)
                .map_err(|error| anyhow!("snapshot record {record}: {error}"))?;
            Ok(Some(object))
        });
        finished = !matches!(result, Ok(Some(_)));
        result.transpose()
    }))
}

/// Overlap decompression and parsing with the single durable writer. A
/// rendezvous channel keeps at most one batch on each side. Only explicit
/// EOF can commit the replacement, even if the producer exits unexpectedly.
pub fn replace(
    store: &crate::storage::Store,
    source: &str,
    records: impl Iterator<Item = Result<Object>> + Send,
) -> Result<u64> {
    std::thread::scope(|scope| {
        let (tx, rx) = std::sync::mpsc::sync_channel(0);
        std::thread::Builder::new().spawn_scoped(scope, move || {
            let mut batch = Vec::new();
            let mut bytes = 0;
            for item in records {
                let stop = item.is_err();
                if let Ok(object) = &item {
                    bytes += object.text.len();
                }
                batch.push(item);
                if stop || bytes >= 256 * 1024 || batch.len() == 512 {
                    if tx.send(Some(std::mem::take(&mut batch))).is_err() || stop {
                        return;
                    }
                    bytes = 0;
                }
            }
            if batch.is_empty() || tx.send(Some(batch)).is_ok() {
                let _ = tx.send(None);
            }
        })?;
        let batches = std::iter::from_fn(move || {
            rx.recv()
                .unwrap_or_else(|_| Some(vec![Err(anyhow!("snapshot reader stopped before EOF"))]))
        });
        store.replace_source(source, batches.flatten())
    })
}

fn next_record(input: &mut impl BufRead, remaining: &mut u64) -> Result<Option<String>> {
    let mut raw = String::with_capacity(INITIAL_RECORD_BYTES);
    loop {
        // Append directly to the record. Large policy lines otherwise require
        // a second full-sized temporary buffer before the owned parser sees them.
        let start = raw.len();
        let read = input
            .take((MAX_OBJECT_BYTES + 1) as u64)
            .read_line(&mut raw)
            .context("reading UTF-8 snapshot")?;
        ensure!(
            read as u64 <= *remaining,
            "snapshot exceeds decompressed byte limit"
        );
        *remaining -= read as u64;
        ensure!(
            read <= MAX_OBJECT_BYTES,
            "snapshot line exceeds object byte limit"
        );
        if read == 0 {
            return Ok((!raw.is_empty()).then_some(raw));
        }
        let line = &raw[start..];
        if matches!(line, "\n" | "\r\n") {
            raw.truncate(start);
            if start != 0 {
                return Ok(Some(raw));
            }
        } else if start == 0 && line.starts_with(['%', '#']) {
            raw.clear();
        } else {
            ensure!(
                raw.len() <= MAX_OBJECT_BYTES,
                "snapshot object exceeds byte limit"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn pipelined_replacement_rolls_back_a_late_failure() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = crate::storage::Store::open(&dir.path().join("db"))?;
        let records = || {
            (1..=1100).map(|n| {
                parse_snapshot_owned(format!("aut-num: AS{n}\nsource: TEST\n"))
                    .map_err(anyhow::Error::msg)
            })
        };
        assert_eq!(replace(&store, "TEST", records())?, 1100);
        assert!(
            replace(
                &store,
                "TEST",
                records().skip(1).chain([Err(anyhow!("late failure"))])
            )
            .is_err()
        );
        assert_eq!(store.exact("AS1", &["TEST".into()], 1)?.len(), 1);
        assert!(replace(&store, "TEST", records().take(1).chain(records())).is_err());
        Ok(())
    }

    #[test]
    fn record_buffer_preserves_bytes_and_budgets_across_comments_and_crlf() -> Result<()> {
        let first =
            "aut-num: AS64496\r\nremarks: café\r\n# retained inside record\r\nsource: TEST\r\n";
        let second = "aut-num: AS64497\nsource: TEST\n";
        let text = format!("% header\r\n\r\n{first}\r\n# skipped header\n\n{second}");
        let mut input = BufReader::with_capacity(1, text.as_bytes());
        let mut remaining = text.len() as u64;
        assert_eq!(next_record(&mut input, &mut remaining)?, Some(first.into()));
        assert_eq!(
            next_record(&mut input, &mut remaining)?,
            Some(second.into())
        );
        assert_eq!(next_record(&mut input, &mut remaining)?, None);
        assert_eq!(remaining, 0);
        let mut limited = text.len() as u64 - 1;
        let mut input = BufReader::with_capacity(1, text.as_bytes());
        next_record(&mut input, &mut limited)?;
        assert!(next_record(&mut input, &mut limited).is_err());
        let mut invalid = &b"aut-num: AS64496\nremarks: \xff\nsource: TEST\n"[..];
        assert!(next_record(&mut invalid, &mut 1000).is_err());
        Ok(())
    }

    #[test]
    fn snapshot_accepts_large_policy_without_relaxing_submission_limit() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("policy.rpsl");
        let text = format!(
            "filter-set: FLTR-EXAMPLE\nfilter: {}\nsource: TEST\n",
            "AS64496 OR ".repeat(450_000) + "AS64497"
        );
        assert!(text.len() > 4 * 1024 * 1024);
        assert!(text.len() > crate::rpsl::MAX_OBJECT_BYTES);
        assert!(crate::rpsl::parse(&text).is_err());
        std::fs::write(&path, &text)?;
        let objects = snapshot(&path, text.len() as u64)?.collect::<Result<Vec<_>>>()?;
        assert_eq!(objects.len(), 1);
        assert_eq!(objects[0].key, "FLTR-EXAMPLE");
        assert_eq!(objects[0].text, text);
        assert!(crate::rpsl::lookup_attributes(&objects[0].class, &objects[0].text).is_ok());
        let excessive = format!(
            "filter-set: FLTR-EXAMPLE\nfilter: {}\nsource: TEST\n",
            "A".repeat(MAX_OBJECT_BYTES)
        );
        std::fs::write(&path, &excessive)?;
        assert!(
            snapshot(&path, excessive.len() as u64)?
                .collect::<Result<Vec<_>>>()
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn snapshot_limit_overflow_and_terminal_error_preserve_record_order() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("ordered.rpsl");
        let first = "aut-num: AS64496\nsource: TEST\n\n";
        std::fs::write(&path, format!("{first}aut-num: AS64497\nsource: TEST\n"))?;
        let objects = snapshot(&path, u64::MAX)?.collect::<Result<Vec<_>>>()?;
        assert_eq!(
            objects
                .iter()
                .map(|object| object.key.as_str())
                .collect::<Vec<_>>(),
            ["AS64496", "AS64497"]
        );
        std::fs::write(
            &path,
            format!("{first}route: invalid\norigin: AS64497\nsource: TEST\n\n{first}"),
        )?;
        let mut input = snapshot(&path, 1024)?;
        assert_eq!(input.next().unwrap()?.key, "AS64496");
        assert!(input.next().unwrap().is_err());
        assert!(input.next().is_none());
        assert!(input.next().is_none());
        Ok(())
    }

    #[test]
    fn concatenated_gzip_members_are_checked_after_the_valid_prefix() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("members.gz");
        let mut data = Vec::new();
        for number in [64496, 64497] {
            let mut encoder =
                flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            writeln!(encoder, "aut-num: AS{number}\nsource: TEST\n")?;
            data.extend(encoder.finish()?);
        }
        std::fs::write(&path, &data)?;
        assert_eq!(snapshot(&path, 1024)?.count(), 2);
        data.pop();
        std::fs::write(&path, data)?;
        let mut input = snapshot(&path, 1024)?;
        assert_eq!(input.next().unwrap()?.key, "AS64496");
        assert_eq!(input.next().unwrap()?.key, "AS64497");
        assert!(input.next().unwrap().is_err());
        assert!(input.next().is_none());
        Ok(())
    }

    #[test]
    fn bounds_gzip_stream_and_detects_corrupt_trailer() -> Result<()> {
        let raw = b"aut-num: AS64496\nsource: TEST\n";
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(raw)?;
        let mut gzip = encoder.finish()?;
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("snapshot");
        std::fs::write(&path, &gzip)?;
        assert_eq!(
            snapshot(&path, raw.len() as u64)?
                .collect::<Result<Vec<_>>>()?
                .len(),
            1
        );
        assert!(
            snapshot(&path, raw.len() as u64 - 1)?
                .collect::<Result<Vec<_>>>()
                .is_err()
        );
        let last = gzip.len() - 1;
        gzip[last] ^= 1;
        std::fs::write(&path, gzip)?;
        assert!(
            snapshot(&path, raw.len() as u64)?
                .collect::<Result<Vec<_>>>()
                .is_err()
        );
        Ok(())
    }
}
