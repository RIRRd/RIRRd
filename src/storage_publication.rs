//! Stream one consistent public view without materialising a snapshot or journal.

use super::*;
use sha2::{Digest, Sha256};

pub(crate) struct Publication<'a> {
    read: Arc<ReadTransaction>,
    source: &'a str,
    pub(crate) serial: u64,
    pub(crate) empty_projection: bool,
}

impl Store {
    pub(crate) fn publication<'a>(&self, source: &'a str, local: bool) -> Result<Publication<'a>> {
        ensure!(
            canonical_source(source)? == source,
            "expected uppercase source"
        );
        let read = self.read_transaction()?;
        let serial = publication_serial(&read, source)?
            .context("publication requires an authoritative or unfiltered NRTMv3 serial")?;
        let projection = match read.open_table(super::projection::MARKER) {
            Ok(table) => table.get("input")?.is_some(),
            Err(redb::TableError::TableDoesNotExist(_)) => false,
            Err(error) => return Err(error.into()),
        };
        ensure!(
            !projection || !local,
            "a public projection cannot act as an authority"
        );
        ensure!(
            read_serial(&read, AUTH_NRTM3_SERIALS, source)?.is_some() == (local || projection),
            "configured authority differs from stored publication mode"
        );
        match read.open_table(MIRROR_FILTERS) {
            Ok(table) => ensure!(
                table.get(source)?.is_none(),
                "filtered mirrors cannot publish NRTMv4"
            ),
            Err(redb::TableError::TableDoesNotExist(_)) => {}
            Err(error) => return Err(error.into()),
        }
        let empty_projection = projection && serial == 0;
        if empty_projection {
            let upper = format!("{source}\0");
            let objects = super::leaf::read_table(&read, OBJECTS)?;
            ensure!(
                objects
                    .range((source, "", "")..(upper.as_str(), "", ""))?
                    .next()
                    .transpose()?
                    .is_none(),
                "nonempty projection without serial"
            );
        }
        Ok(Publication {
            empty_projection,
            read,
            source,
            serial,
        })
    }
}

impl Publication<'_> {
    pub(crate) fn snapshot(&self, mut visit: impl FnMut(&str) -> Result<()>) -> Result<()> {
        let upper = format!("{}\0", self.source);
        let records = leaf::read_table(&self.read, OBJECTS)?;
        for row in records.range((self.source, "", "")..(upper.as_str(), "", ""))? {
            let (identity, text) = row?;
            let (_, class, key) = identity.value();
            self.public_object(class, key, text.value(), &mut visit)?;
        }
        Ok(())
    }

    // A restored or re-imported mirror may resume using an overlapping serial.
    // Require the last published entry to agree before extending its history.
    // New authoritative snapshots legitimately have no journal entry yet.
    pub(crate) fn anchor(&self, serial: u64) -> Result<Option<[u8; 32]>> {
        let table = self.read.open_table(JOURNAL)?;
        let Some(row) = table.get((self.source, serial))? else {
            return Ok(None);
        };
        let (is_add, class, key, text) = row.value();
        let public = crate::rpsl::public_text(text);
        let encoded = serde_json::to_vec(&(self.source, serial, is_add, class, key, public))?;
        Ok(Some(Sha256::digest(encoded).into()))
    }

    // A journal reset or expired history calls for a new session. A hole inside
    // retained history indicates corruption and must not be silently bypassed.
    pub(crate) fn covers(&self, start: u64) -> Result<bool> {
        let table = self.read.open_table(JOURNAL)?;
        Ok(table.get((self.source, start))?.is_some())
    }

    pub(crate) fn changes(
        &self,
        start: u64,
        mut visit: impl FnMut(&str, &str, Option<&str>) -> Result<()>,
    ) -> Result<()> {
        let journal = self.read.open_table(JOURNAL)?;
        let mut serial = start.checked_sub(1).context("invalid journal cursor")?;
        for row in journal.range((self.source, start)..=(self.source, self.serial))? {
            let (entry, value) = row?;
            serial = serial.checked_add(1).context("journal serial overflow")?;
            ensure!(entry.value().1 == serial, "publication journal gap");
            let (is_add, class, key, text) = value.value();
            if is_add {
                self.public_object(class, key, text, |text| visit(class, key, Some(text)))?;
            } else {
                crate::nrtm4_records::delete_identity(self.source, class, key)?;
                visit(class, key, None)?;
            }
        }
        ensure!(serial == self.serial, "incomplete publication journal");
        Ok(())
    }

    fn public_object(
        &self,
        class: &str,
        key: &str,
        text: &str,
        visit: impl FnOnce(&str) -> Result<()>,
    ) -> Result<()> {
        let public = crate::rpsl::public_text(text);
        let parsed = crate::nrtm4_records::parse_object(&public, self.source)
            .map_err(|_| anyhow::anyhow!("public object is outside the NRTMv4 profile"))?;
        ensure!(
            parsed.class == class && parsed.key == key && parsed.source == self.source,
            "redaction changed an object identity"
        );
        visit(&public)
    }
}
