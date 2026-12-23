//! Replace `?` by the characters which an ISO-8859-1 journal lost.
use super::*;

/// Whether `stored` is `original` after a conversion to ISO-8859-1, which
/// writes `?` for every character it does not have. Without `last-modified` an
/// equal text may still be another version, whose `?` was another character.
fn lossy_copy(stored: &str, original: &str) -> bool {
    if !original.contains("\nlast-modified:") {
        return false;
    }
    let mut lost = false;
    let mut stored = stored.chars();
    let same = original.chars().all(|wanted| match stored.next() {
        Some(found) if found == wanted => true,
        Some('?') if wanted > '\u{ff}' => {
            lost = true;
            true
        }
        _ => false,
    });
    same && lost && stored.next().is_none()
}

impl Store {
    /// Those of these originals whose stored object only lacks their characters.
    pub(crate) fn repairable(&self, source: &str, originals: Vec<Object>) -> Result<Vec<Object>> {
        if originals.is_empty() {
            return Ok(originals);
        }
        let read = self.db.begin_read()?;
        let records = leaf::read_table(&read, OBJECTS)?;
        let mut found = Vec::new();
        for object in originals {
            let stored = records.get((source, object.class.as_str(), object.key.as_str()))?;
            if stored.is_some_and(|text| lossy_copy(text.value(), &object.text)) {
                found.push(object);
            }
        }
        Ok(found)
    }

    /// Give each object its original text if it still only lacks characters, in
    /// one transaction. Serial and journal stay. Returns the changed objects.
    pub(crate) fn repair_text(&self, source: &str, originals: &[Object]) -> Result<usize> {
        let _gate = self.query_gate.blocking_write();
        let mut write = self.db.begin_write()?;
        write.set_durability(Durability::Immediate);
        reject_nrtm4_source(&write, source)?;
        reject_authoritative_source(&write, source)?;
        let (mut repaired, mut skipped_lookup_values) = (0, 0);
        let changes = {
            let mut records = WriteTable::open(&write, OBJECTS)?;
            let mut indexes = WriteIndexes::open(&write)?;
            for object in originals {
                let identity = validate_identity(source, object)?;
                // The mirror may have changed or deleted it since it was compared.
                let current = records
                    .get(identity)?
                    .is_some_and(|text| lossy_copy(text.value(), &object.text));
                if current {
                    let (_, skipped) = upsert_object(&mut records, &mut indexes, identity, object)?;
                    skipped_lookup_values += skipped;
                    repaired += 1;
                }
            }
            indexes.changes
        };
        if repaired > 0 {
            self.commit_source_text(source, write, changes)?;
            warn_skipped_lookup_values(source, skipped_lookup_values);
        }
        Ok(repaired)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_question_marks_for_lost_characters_match() {
        for (stored, original, expected) in [
            ("K?opotek", "Kłopotek", true),
            ("caf\u{e9} ?", "caf\u{e9} ł", true),
            // One mark for a character of any width.
            ("a ? b", "a \u{1f600} b", true),
            ("really? ?", "really? ş", true),
            ("same", "same", false),
            ("Klopotek", "Kłopotek", false),
            ("K?opotek", "K\u{e9}opotek", false),
            ("K??opotek", "Kłopotek", false),
            ("K?opote", "Kłopotek", false),
            ("K?opotek ", "Kłopotek", false),
            ("K?opotek 2", "Kłopotek 1", false),
        ] {
            let dated = |text| format!("descr: {text}\nlast-modified: 2026-12-23T10:00:00Z\n");
            assert_eq!(
                lossy_copy(&dated(stored), &dated(original)),
                expected,
                "{stored}"
            );
            assert!(!lossy_copy(stored, original));
        }
    }
}
