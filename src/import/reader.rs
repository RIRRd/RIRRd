use std::{
    fs::File,
    io::{BufRead, BufReader, Read},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, anyhow, ensure};
use flate2::bufread::MultiGzDecoder;

use crate::{
    nrtm3::Encoding,
    rpsl::{
        MAX_SNAPSHOT_OBJECT_BYTES as MAX_OBJECT_BYTES, Object, parse_filtered_snapshot_owned,
        parse_snapshot_owned,
    },
};

// Fixed I/O buffers are independent of the decompressed and per-record caps.
const INPUT_BUFFER_BYTES: usize = 64 * 1024;
const INITIAL_RECORD_BYTES: usize = 512;

pub fn snapshot(path: &Path, max_bytes: u64) -> Result<impl Iterator<Item = Result<Object>>> {
    snapshots(vec![path.into()], max_bytes, Encoding::Utf8, false)
}

/// Read the parts of one snapshot in order. They share the byte limit, and
/// none may be empty. A filtered reader accepts the classes which only a class
/// filter can drop.
pub fn snapshots(
    paths: Vec<PathBuf>,
    max_bytes: u64,
    encoding: Encoding,
    filtered: bool,
) -> Result<impl Iterator<Item = Result<Object>>> {
    let mut paths = paths.into_iter();
    let first = paths.next().context("no snapshot file")?;
    let mut input = open(&first, max_bytes, encoding)?;
    let mut remaining = max_bytes;
    let mut record = 0;
    let mut empty = true;
    let mut finished = false;
    Ok(std::iter::from_fn(move || {
        if finished {
            return None;
        }
        let mut next = || -> Result<Option<Object>> {
            loop {
                if let Some(raw) = next_record(&mut input, &mut remaining)? {
                    empty = false;
                    record += 1;
                    let object = if filtered {
                        parse_filtered_snapshot_owned(raw)
                    } else {
                        parse_snapshot_owned(raw)
                    }
                    .map_err(|error| anyhow!("snapshot record {record}: {error}"))?;
                    return Ok(Some(object));
                }
                ensure!(!empty, "snapshot has no objects");
                let Some(path) = paths.next() else {
                    return Ok(None);
                };
                input = open(&path, remaining, encoding)?;
                empty = true;
            }
        };
        let result = next();
        finished = !matches!(result, Ok(Some(_)));
        result.transpose()
    }))
}

/// Pass on the objects of UTF-8 files which hold characters outside ISO-8859-1.
/// Records which a mirror would not accept are skipped. Only an `Ok` says that
/// every file was read to its verified end.
pub fn wide_records(
    paths: Vec<PathBuf>,
    max_bytes: u64,
    stopped: &dyn Fn() -> bool,
    mut each: impl FnMut(Object) -> Result<()>,
) -> Result<()> {
    let mut remaining = max_bytes;
    for path in paths {
        let mut input = open(&path, remaining, Encoding::Utf8)?;
        let mut records = 0_u64;
        while let Some(raw) = next_record(&mut input, &mut remaining)? {
            records += 1;
            ensure!(
                !records.is_multiple_of(1024) || !stopped(),
                "reading the snapshot was cancelled"
            );
            // The first byte of every such character is at least 0xC4.
            if raw.bytes().any(|byte| byte >= 0xC4)
                && let Ok(object) = parse_filtered_snapshot_owned(raw)
            {
                each(object)?;
            }
        }
        ensure!(records > 0, "snapshot has no objects");
    }
    Ok(())
}

/// Latin-1 bytes as UTF-8.
struct Latin1<R>(R);

impl<R: Read> Read for Latin1<R> {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        let mut bytes = [0; 4096];
        // Every byte becomes at most two. `BufReader` always offers more than one.
        let room = bytes.len().min(output.len() / 2);
        let read = self.0.read(&mut bytes[..room])?;
        let mut length = 0;
        for byte in &bytes[..read] {
            length += char::from(*byte).encode_utf8(&mut output[length..]).len();
        }
        Ok(length)
    }
}

fn open(
    path: &Path,
    max_bytes: u64,
    encoding: Encoding,
) -> Result<BufReader<Box<dyn Read + Send>>> {
    let file = File::open(path).context("opening snapshot")?;
    let mut file = BufReader::with_capacity(INPUT_BUFFER_BYTES, file);
    let reader: Box<dyn Read + Send> = if file.fill_buf()?.starts_with(&[0x1f, 0x8b]) {
        Box::new(MultiGzDecoder::new(file))
    } else {
        Box::new(file)
    };
    let reader = reader.take(max_bytes.saturating_add(1));
    let reader: Box<dyn Read + Send> = match encoding {
        Encoding::Utf8 => Box::new(reader),
        Encoding::Latin1 => Box::new(Latin1(reader)),
    };
    Ok(BufReader::with_capacity(INPUT_BUFFER_BYTES, reader))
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
    fn parts_share_the_limit_and_the_configured_encoding() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let (one, two) = (dir.path().join("one"), dir.path().join("two"));
        std::fs::write(&one, b"aut-num: AS64496\nremarks: caf\xe9\nsource: RIPE\n")?;
        let poem = b"poem: POEM-TEST\nform: FORM-HAIKU\nsource: RIPE\n";
        std::fs::write(&two, poem)?;
        let read = |paths: Vec<PathBuf>, limit, encoding, filtered| {
            snapshots(paths, limit, encoding, filtered)?.collect::<Result<Vec<_>>>()
        };
        let both = || vec![one.clone(), two.clone()];
        let objects = read(both(), 4096, Encoding::Latin1, true)?;
        assert_eq!(objects.len(), 2);
        assert!(objects[0].text.contains("caf\u{e9}"));
        assert_eq!(objects[1].class, "poem");
        assert!(read(both(), 4096, Encoding::Utf8, true).is_err());
        assert!(read(both(), 4096, Encoding::Latin1, false).is_err());
        // One converted byte takes two.
        let total = std::fs::metadata(&one)?.len() + 1 + poem.len() as u64;
        assert!(read(both(), total, Encoding::Latin1, true).is_ok());
        assert!(read(both(), total - 1, Encoding::Latin1, true).is_err());
        std::fs::write(&two, "# nothing here\n")?;
        assert!(read(both(), 4096, Encoding::Latin1, true).is_err());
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
