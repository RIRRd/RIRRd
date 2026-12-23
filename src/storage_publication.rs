//! Stream one consistent public view without materialising a snapshot or journal.

use super::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// The classes which origin validation, scope or route preference can hide,
/// in table order.
const HIDEABLE: [&str; 3] = ["aut-num", "route", "route6"];

pub(crate) struct Publication<'a> {
    read: Arc<ReadTransaction>,
    source: &'a str,
    pub(crate) serial: u64,
    pub(crate) empty_projection: bool,
    /// Set when some objects may have to stay out of the publication.
    visibility: Option<crate::rov_filter::Visibility>,
    check: &'a dyn Fn() -> Result<()>,
}

/// The registry no longer continues what was published. Only a new session
/// with a fresh snapshot is correct.
#[derive(Debug)]
pub(crate) struct Discontinuity(pub(crate) &'static str);

impl std::fmt::Display for Discontinuity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for Discontinuity {}

/// What identifies the retained history of a source, to tell a continued
/// registry from a restored or reloaded one that reached the same serial.
#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct History {
    /// When the source was last loaded as a whole, if the registry knows.
    imported: Option<u64>,
    /// Otherwise the first object of the source, and when it was written.
    base: Option<(String, String, u64)>,
    /// Serial of the first retained journal entry, and a digest of each.
    first: u64,
    entries: Vec<u64>,
}

/// A journalled object which policy can hide, and whether readers hold it.
#[derive(Default)]
struct Touch {
    held: bool,
    visible: bool,
}

/// Every hideable object with a journal entry since the last publication. The
/// journal retention bounds this.
#[derive(Default)]
pub(crate) struct Touched(HashMap<&'static str, HashMap<String, Touch>>);

impl Touched {
    fn get(&mut self, class: &str, key: &str) -> Option<&mut Touch> {
        self.0.get_mut(class)?.get_mut(key)
    }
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
            visibility: None,
            check: &|| Ok(()),
        })
    }

    /// Policy can hide some objects of this source from public queries.
    pub(crate) fn hides_objects(&self, source: &str) -> bool {
        (self.rpki_rov_filter && !self.rpki_excluded.contains(source))
            || self.can_be_suppressed(source)
            || self
                .query_policy
                .as_ref()
                .is_some_and(|policy| policy.scope_enabled(source))
    }

    /// Changes of other sources can hide objects of this one.
    pub(crate) fn can_be_suppressed(&self, source: &str) -> bool {
        self.query_policy
            .as_ref()
            .is_some_and(|policy| policy.suppressible(source))
    }

    /// As `publication`, for the registry and policy a view has pinned.
    /// `check` runs before every object and can cancel the publication.
    pub(crate) fn visible_publication<'a>(
        &self,
        view: &QueryView,
        source: &'a str,
        local: bool,
        check: &'a dyn Fn() -> Result<()>,
    ) -> Result<Publication<'a>> {
        let mut publication = view.run(|| self.publication(source, local))?;
        if self.hides_objects(source) {
            publication.visibility = Some(view.visibility.clone());
        }
        publication.check = check;
        Ok(publication)
    }
}

impl Publication<'_> {
    pub(crate) fn snapshot(&self, mut visit: impl FnMut(&str) -> Result<()>) -> Result<()> {
        let upper = format!("{}\0", self.source);
        let records = leaf::read_table(&self.read, OBJECTS)?;
        for row in records.range((self.source, "", "")..(upper.as_str(), "", ""))? {
            (self.check)()?;
            let (identity, text) = row?;
            let (_, class, key) = identity.value();
            if self.visible(class, key)? {
                self.public_object(class, key, text.value(), &mut visit)?;
            }
        }
        Ok(())
    }

    /// Whether policy can hide objects of this source.
    pub(crate) fn filtered(&self) -> bool {
        self.visibility.is_some()
    }

    fn visible(&self, class: &str, key: &str) -> Result<bool> {
        self.visibility.as_ref().map_or(Ok(true), |visibility| {
            visibility.object_at(self.source, class, key)
        })
    }

    /// Visit every hideable object in key order, with its visibility.
    fn hideable(
        &self,
        mut visit: impl FnMut(&'static str, &str, &str, bool) -> Result<()>,
    ) -> Result<()> {
        let records = leaf::read_table(&self.read, OBJECTS)?;
        for class in HIDEABLE {
            let upper = format!("{class}\0");
            for row in records.range((self.source, class, "")..(self.source, upper.as_str(), ""))? {
                (self.check)()?;
                let (identity, text) = row?;
                let key = identity.value().2;
                visit(class, key, text.value(), self.visible(class, key)?)?;
            }
        }
        Ok(())
    }

    /// The hideable objects with journal entries from this serial on.
    pub(crate) fn touched(&self, start: u64) -> Result<Touched> {
        let mut touched = Touched::default();
        let journal = self.read.open_table(JOURNAL)?;
        for row in journal.range((self.source, start)..=(self.source, self.serial))? {
            let (_, value) = row?;
            let (_, class, key, _) = value.value();
            if let Some(class) = HIDEABLE.into_iter().find(|name| *name == class) {
                let keys = touched.0.entry(class).or_default();
                keys.entry(key.to_owned()).or_default();
            }
        }
        Ok(touched)
    }

    /// Compare the published keys, in order, with what policy shows now. Every
    /// key to publish goes to `keep`. A change without a journal entry goes to
    /// `change`, with the object's text if it appeared.
    pub(crate) fn compare(
        &self,
        mut published: impl FnMut() -> Result<Option<(String, String)>>,
        touched: &mut Touched,
        mut keep: impl FnMut(&str, &str) -> Result<()>,
        mut change: impl FnMut(&str, &str, Option<&str>) -> Result<()>,
    ) -> Result<()> {
        fn removed(touched: &mut Touched, class: &str, key: &str) -> Result<()> {
            touched
                .get(class, key)
                .ok_or(Discontinuity(
                    "a published object disappeared without a journal entry",
                ))?
                .held = true;
            Ok(())
        }
        let mut next = published()?;
        self.hideable(|class, key, text, visible| {
            while let Some((old_class, old_key)) = &next
                && (old_class.as_str(), old_key.as_str()) < (class, key)
            {
                removed(touched, old_class, old_key)?;
                next = published()?;
            }
            let held = next
                .as_ref()
                .is_some_and(|(old_class, old_key)| old_class == class && old_key == key);
            if held {
                next = published()?;
            }
            if visible {
                keep(class, key)?;
            }
            if let Some(touch) = touched.get(class, key) {
                *touch = Touch { held, visible };
            } else if held && !visible {
                change(class, key, None)?;
            } else if visible && !held {
                self.public_object(class, key, text, |text| change(class, key, Some(text)))?;
            }
            Ok(())
        })?;
        while let Some((class, key)) = next {
            removed(touched, &class, &key)?;
            next = published()?;
        }
        Ok(())
    }

    /// The journal as readers see it who hold what `touched` says: no addition
    /// of a hidden object, and no deletion of one they do not have.
    pub(crate) fn visible_changes(
        &self,
        start: u64,
        touched: &mut Touched,
        mut visit: impl FnMut(&str, &str, Option<&str>) -> Result<()>,
    ) -> Result<()> {
        self.journal(start, |add, class, key, text| {
            if let Some(touch) = touched.get(class, key) {
                let present = add && self.visible(class, key)?;
                if !present && !touch.held {
                    return Ok(());
                }
                touch.held = present;
                if !present {
                    return self.deleted(class, key, &mut visit);
                }
            }
            if add {
                self.public_object(class, key, text, |text| visit(class, key, Some(text)))
            } else {
                self.deleted(class, key, &mut visit)
            }
        })?;
        ensure!(
            touched
                .0
                .values()
                .flat_map(HashMap::values)
                .all(|touch| touch.held == touch.visible),
            Discontinuity("the journal does not lead to the present objects")
        );
        Ok(())
    }

    fn deleted(
        &self,
        class: &str,
        key: &str,
        visit: &mut impl FnMut(&str, &str, Option<&str>) -> Result<()>,
    ) -> Result<()> {
        crate::nrtm4_records::delete_identity(self.source, class, key)?;
        visit(class, key, None)
    }

    pub(crate) fn history(&self) -> Result<History> {
        let mut history = History::default();
        let mut next = None;
        let journal = self.read.open_table(JOURNAL)?;
        for row in journal.range((self.source, 0)..=(self.source, u64::MAX))? {
            (self.check)()?;
            let (entry, value) = row?;
            let serial = entry.value().1;
            ensure!(
                next.is_none_or(|next| next == serial),
                "publication journal gap"
            );
            if next.is_none() {
                history.first = serial;
            }
            next = serial.checked_add(1);
            let digest = self.digest(serial, value.value())?;
            history.entries.push(u64::from_le_bytes(
                *digest.first_chunk().context("short digest")?,
            ));
        }
        history.imported = object_times::imported(&self.read, self.source)?;
        if history.imported.is_none()
            && let Some(times) = object_times::read(&self.read)?
        {
            let upper = format!("{}\0", self.source);
            let row = times
                .range((self.source, "", "")..(upper.as_str(), "", ""))?
                .next()
                .transpose()?;
            history.base = row.map(|(id, time)| {
                let (_, class, key) = id.value();
                (class.to_owned(), key.to_owned(), time.value())
            });
        }
        Ok(history)
    }

    /// Whether the registry, which has `now` as its history, still contains
    /// everything it held when `old` was recorded at `serial`.
    pub(crate) fn continues(&self, old: &History, now: &History, serial: u64) -> Result<bool> {
        if old.imported != now.imported {
            return Ok(false);
        }
        for (entry, digest) in (now.first..=serial).zip(&now.entries) {
            let known = entry
                .checked_sub(old.first)
                .and_then(|index| old.entries.get(usize::try_from(index).ok()?));
            if known != Some(digest) {
                return Ok(false);
            }
        }
        let Some((class, key, time)) = &old.base else {
            return Ok(true);
        };
        let same = match object_times::read(&self.read)? {
            Some(times) => times
                .get((self.source, class.as_str(), key.as_str()))?
                .is_some_and(|now| now.value() == *time),
            None => false,
        };
        if same {
            return Ok(true);
        }
        // Written again: by a later journal entry, or by loading the source.
        // Without older entries to compare, the first is no proof either.
        let mut journalled = false;
        let journal = self.read.open_table(JOURNAL)?;
        for row in
            journal.range((self.source, serial.saturating_add(1))..=(self.source, u64::MAX))?
        {
            let (_, value) = row?;
            let (_, other_class, other_key, _) = value.value();
            journalled |= other_class == class && other_key == key;
        }
        Ok(journalled && !old.entries.is_empty())
    }

    // A restored or re-imported mirror may resume using an overlapping serial.
    // Require the last published entry to agree before extending its history.
    // New authoritative snapshots legitimately have no journal entry yet.
    pub(crate) fn anchor(&self, serial: u64) -> Result<Option<[u8; 32]>> {
        let table = self.read.open_table(JOURNAL)?;
        let Some(row) = table.get((self.source, serial))? else {
            return Ok(None);
        };
        Ok(Some(self.digest(serial, row.value())?))
    }

    fn digest(
        &self,
        serial: u64,
        (is_add, class, key, text): (bool, &str, &str, &str),
    ) -> Result<[u8; 32]> {
        let public = crate::rpsl::public_text(text);
        let encoded = serde_json::to_vec(&(self.source, serial, is_add, class, key, public))?;
        Ok(Sha256::digest(encoded).into())
    }

    /// The source was loaded and has not changed since.
    pub(crate) fn unchanged_since_load(&self) -> Result<bool> {
        let table = self.read.open_table(JOURNAL)?;
        Ok(table
            .range((self.source, 0)..=(self.source, u64::MAX))?
            .next()
            .transpose()?
            .is_none())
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
        self.journal(start, |add, class, key, text| {
            if add {
                self.public_object(class, key, text, |text| visit(class, key, Some(text)))
            } else {
                self.deleted(class, key, &mut visit)
            }
        })
    }

    /// Every journal entry from `start` to the pinned serial, without a gap.
    fn journal(
        &self,
        start: u64,
        mut visit: impl FnMut(bool, &str, &str, &str) -> Result<()>,
    ) -> Result<()> {
        let journal = self.read.open_table(JOURNAL)?;
        let mut serial = start.checked_sub(1).context("invalid journal cursor")?;
        for row in journal.range((self.source, start)..=(self.source, self.serial))? {
            (self.check)()?;
            let (entry, value) = row?;
            serial = serial.checked_add(1).context("journal serial overflow")?;
            ensure!(entry.value().1 == serial, "publication journal gap");
            let (is_add, class, key, text) = value.value();
            visit(is_add, class, key, text)?;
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
        let parsed = crate::nrtm4_records::parse_object(&public, self.source).map_err(|_| {
            anyhow::anyhow!("public object {class} {key} is outside the NRTMv4 profile")
        })?;
        ensure!(
            parsed.class == class && parsed.key == key && parsed.source == self.source,
            "redaction changed an object identity"
        );
        visit(&public)
    }
}
