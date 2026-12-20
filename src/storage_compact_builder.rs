//! Build all query indexes for one fully parsed mirror snapshot. Only the
//! in-memory runs are mutated here. The caller publishes the finished image.
use super::*;
use std::thread;

const LIMIT: &str = "compact snapshot exceeds index memory limit";

/// Account for capacity growth of both the byte arena and row directory.
/// Check again after every append, including each member of a large set.
fn append<K: redb::Key + 'static>(
    run: &mut Run,
    remaining: &mut usize,
    key: K::SelfType<'_>,
    value: &[u8],
) -> Result<()> {
    let encoded = K::as_bytes(&key);
    let key = encoded.as_ref();
    // Round up by size class before allocating. Identical final rows
    // must fit in the same budget when verify reads them in key order.
    let end = run
        .arena
        .len()
        .checked_add(key.len())
        .and_then(|n| n.checked_add(value.len()))
        .context(LIMIT)?;
    ensure!(end <= super::LIMIT, LIMIT);
    let rows = run.len() + 1;
    if end > run.arena.capacity() || rows > run.slots.capacity() {
        let bytes = end.next_multiple_of((end.next_power_of_two() / 8).max(256));
        let slots = rows.next_multiple_of((rows.next_power_of_two() / 8).max(16));
        let before = run.memory();
        let extra = bytes.saturating_sub(run.arena.capacity())
            + slots.saturating_sub(run.slots.capacity()) * size_of::<Slot>();
        ensure!(extra <= *remaining, LIMIT);
        run.arena.try_reserve_exact(bytes - run.arena.len())?;
        run.slots.try_reserve_exact(slots - run.slots.len())?;
        *remaining = remaining
            .checked_sub(run.memory() - before)
            .context(LIMIT)?;
    }
    run.push(key, value)?;
    Ok(())
}

/// Match the mutable store's insert_fields path. The snapshot reader has
/// already validated and canonicalized the text, so no second parse is needed.
fn index(image: &mut Image, remaining: &mut usize, object: Object) -> Result<usize> {
    let (source, class, key) = validate_identity(&image.source, &object)?;
    append::<IdentityKey>(
        &mut image.objects,
        remaining,
        (source, class, key),
        object.text.as_bytes(),
    )?;
    append::<ExactKey>(&mut image.exact, remaining, (source, key), class.as_bytes())?;
    if let Some((prefix, origin)) = route_index_parts(class, key)? {
        append::<IdentityKey>(
            &mut image.origins,
            remaining,
            (source, class, origin),
            prefix.as_bytes(),
        )?;
        append::<PrefixIndexKey>(
            &mut image.prefixes,
            remaining,
            prefix_index_key(source, class, prefix, origin)?,
            &[],
        )?;
    }
    if class == "inetnum" {
        for entry in inetnum_cover_keys(source, key)? {
            append::<CoverIndexKey>(&mut image.inetnum, remaining, entry, &[])?;
        }
    }
    if class == "as-block" {
        for entry in as_block_cover_keys(source, key)? {
            append::<CoverIndexKey>(&mut image.blocks, remaining, entry, &[])?;
        }
    }
    let attributes = object.lookup_attributes().map_err(anyhow::Error::msg)?;
    for (field, value) in attributes.inverse_entries() {
        append::<InverseKey>(
            &mut image.inverse,
            remaining,
            (source, field, value.as_ref(), class, key),
            &[],
        )?;
    }
    let count = image.counts.entry(object.class).or_default();
    *count = count.checked_add(1).context("object count overflow")?;
    Ok(attributes.skipped_invalid_values)
}

fn sort(image: &mut Image) -> Result<()> {
    // The same optional attribute may appear more than once. Only the
    // inverse index can collapse equal rows. In particular a duplicate
    // object is always an error, even if its bytes are identical.
    thread::scope(|scope| {
        let inverse = thread::Builder::new()
            .spawn_scoped(scope, || image.inverse.sort::<InverseKey>(false, true))?;
        let multi = thread::Builder::new().spawn_scoped(scope, || -> Result<()> {
            image.exact.sort::<ExactKey>(true, false)?;
            image.origins.sort::<IdentityKey>(true, false)
        })?;
        image.objects.sort::<IdentityKey>(false, false)?;
        image.prefixes.sort::<PrefixIndexKey>(false, false)?;
        image.inetnum.sort::<CoverIndexKey>(false, false)?;
        image.blocks.sort::<CoverIndexKey>(false, false)?;
        inverse
            .join()
            .map_err(|_| anyhow::anyhow!("inverse sort failed"))??;
        multi
            .join()
            .map_err(|_| anyhow::anyhow!("multimap sort failed"))?
    })
}

pub(super) fn build(
    source: &str,
    records: impl Iterator<Item = Result<Object>> + Send,
    max_bytes: usize,
) -> Result<Image> {
    let mut image = Image {
        source: canonical_source(source)?,
        updated: object_times::now()?,
        ..Image::default()
    };
    let mut remaining = max_bytes;
    let mut skipped = 0usize;
    // Parse on one worker and index on the caller. The rendezvous bounds
    // read-ahead to a single batch, including on streams that fail late.
    thread::scope(|scope| -> Result<()> {
        let (send, receive) = std::sync::mpsc::sync_channel(0);
        let reader = thread::Builder::new().spawn_scoped(scope, move || -> Result<()> {
            let mut batch = Vec::new();
            let mut bytes = 0;
            for record in records {
                let object = record?;
                let size = object.text.len();
                ensure!(
                    (1..=crate::rpsl::MAX_SNAPSHOT_OBJECT_BYTES).contains(&size),
                    "invalid compact snapshot record size"
                );
                ensure!(size <= max_bytes, LIMIT);
                bytes += size;
                batch.push(object);
                if batch.len() == 256 || bytes >= 256 * 1024 {
                    if send.send(std::mem::take(&mut batch)).is_err() {
                        return Ok(());
                    }
                    bytes = 0;
                }
            }
            if !batch.is_empty() {
                let _ = send.send(batch);
            }
            Ok(())
        })?;
        for batch in receive {
            for object in batch {
                skipped = skipped
                    .checked_add(index(&mut image, &mut remaining, object)?)
                    .context("invalid lookup count overflow")?;
            }
        }
        // Channel closure alone does not distinguish EOF from a failed parse.
        reader
            .join()
            .map_err(|_| anyhow::anyhow!("snapshot reader failed"))?
    })?;
    ensure!(image.objects.len() > 0, "snapshot has no objects");
    sort(&mut image)?;
    warn_skipped_lookup_values(&image.source, skipped);
    Ok(image)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIZE: usize = 8 * 1024 * 1024;

    fn parsed(text: &str) -> Result<Object> {
        crate::rpsl::parse_snapshot(text).map_err(anyhow::Error::msg)
    }

    #[test]
    fn verification_order_uses_the_same_budget() -> Result<()> {
        let texts: Vec<_> = (1..=100)
            .map(|n| {
                format!(
                    "aut-num: AS{n}\ndescr: {}\nsource: TEST\n",
                    "a".repeat(if n == 1 { 17001 } else { 31 })
                )
            })
            .collect();
        let first = build("TEST", texts.iter().map(|s| parsed(s)), SIZE)?;
        let cost = first.runs().into_iter().map(Run::memory).sum();
        let reversed = build("TEST", texts.iter().rev().map(|s| parsed(s)), cost)?;
        assert_eq!(reversed.verify()?, 100);
        assert!(build("TEST", texts.iter().map(|s| parsed(s)), cost - 1).is_err());
        Ok(())
    }

    #[test]
    fn retains_multimap_rows_and_collapses_only_repeated_lookups() -> Result<()> {
        let rows = [
            "person: Person\nnic-hdl: SAME-TEST\nsource: TEST\n",
            "role: Role\nnic-hdl: SAME-TEST\nsource: TEST\n",
            "aut-num: AS64496\nmnt-by: A-MNT, a-mnt\nsource: TEST\n",
            "route: 192.0.2.0/24\norigin: AS64496\nsource: TEST\n",
            "route: 198.51.100.0/24\norigin: AS64496\nsource: TEST\n",
            "route6: 2001:db8::/32\norigin: AS64496\nsource: TEST\n",
            "inetnum: 192.0.2.0 - 192.0.2.2\nsource: TEST\n",
            "as-block: AS64496 - AS64498\nsource: TEST\n",
        ];
        let image = build("test", rows.into_iter().map(parsed), SIZE)?;
        assert_eq!(image.source, "TEST");
        assert_eq!(image.objects.len(), rows.len());
        assert_eq!(image.exact.len(), rows.len());
        assert_eq!(image.inverse.len(), 3);
        assert_eq!(image.origins.len(), 3);
        assert_eq!(image.prefixes.len(), 3);
        assert_eq!(image.inetnum.len(), 2);
        assert_eq!(image.blocks.len(), 2);
        assert_eq!(image.counts["route"], 2);
        assert_eq!(image.counts.values().sum::<u64>(), rows.len() as u64);
        Ok(())
    }

    #[test]
    fn rejects_partial_duplicate_oversize_and_cross_source_snapshots() -> Result<()> {
        let row = parsed("aut-num: AS64496\nsource: TEST\n")?;
        assert!(build("TEST", std::iter::empty(), SIZE).is_err());
        assert!(build("OTHER", std::iter::once(Ok(row.clone())), SIZE).is_err());
        assert!(build("TEST", (0..2).map(|_| Ok(row.clone())), SIZE).is_err());
        let rows = || (1..=1024).map(|n| parsed(&format!("aut-num: AS{n}\nsource: TEST\n")));
        // A full reader batch can be waiting when the indexer hits its cap.
        assert!(build("TEST", rows(), 512).is_err());
        let late = rows().chain([Err(anyhow::anyhow!("late input failure"))]);
        assert_eq!(
            build("TEST", late, SIZE)
                .err()
                .expect("truncated input accepted")
                .to_string(),
            "late input failure"
        );
        let mut large = row;
        large.text = "x".repeat(crate::rpsl::MAX_SNAPSHOT_OBJECT_BYTES + 1);
        assert!(build("TEST", std::iter::once(Ok(large)), SIZE * 2).is_err());
        Ok(())
    }
}
