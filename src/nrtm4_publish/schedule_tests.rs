use std::{
    cell::Cell,
    collections::BTreeSet,
    fs::{self, File},
    io::Read,
    sync::atomic::Ordering,
    time::UNIX_EPOCH,
};

use flate2::read::GzDecoder;
use p256::{ecdsa::SigningKey, pkcs8::EncodePrivateKey};
use serde_json::Value;

use super::*;
use crate::{
    nrtm3::{Kind, Operation},
    nrtm4::{self, FileReference, Notification},
    nrtm4_apply, rpsl,
    storage::{ImportCursor, ImportLimits},
};

const SOURCE: &str = "TEST";
const LIMIT: u64 = 1024 * 1024;

/// Objects by class and key, in either direction of the protocol.
type Objects = BTreeMap<(String, String), String>;

fn write_key(path: &Path, seed: u8) -> Result<String> {
    let key = SigningKey::from_slice(&[seed; 32])?;
    fs::write(path, key.to_pkcs8_pem(LineEnding::LF)?.as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(key.verifying_key().to_public_key_pem(LineEnding::LF)?)
}

fn object(text: &str, source: &str) -> rpsl::Object {
    rpsl::parse(&format!("{text}\nsource: {source}\n")).unwrap()
}

struct Lab {
    dir: tempfile::TempDir,
    store: Store,
    source: Source,
    memory: Memory,
    now: SystemTime,
    key: String,
    serial: u64,
}

impl Lab {
    /// A mirror whose objects can be hidden for every reason there is, or none.
    fn new(filtered: bool) -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let path = dir.path();
        let store = Store::open(&path.join("registry.redb"))?;
        let store = if filtered {
            Self::policy(path, store)?
        } else {
            store
        };
        let key = write_key(&path.join("active.pem"), 1)?;
        fs::create_dir(path.join("feed"))?;
        let source = Source {
            name: SOURCE.into(),
            local: false,
            config: Config {
                directory: path.join("feed"),
                private_key: path.join("active.pem"),
                next_private_key: Some(path.join("next.pem")),
                interval_seconds: 60,
                snapshot_interval_seconds: 14_400,
                min_free_bytes: 1,
            },
            max_bytes: LIMIT,
            broken_snapshots: Default::default(),
        };
        let mut lab = Self {
            dir,
            store,
            source,
            memory: Memory::default(),
            // The clients check the age of a notification against the clock.
            now: SystemTime::now() - Duration::from_secs(80_000),
            key,
            serial: 0,
        };
        lab.load(&["mntner: BASE-MNT\nauth: CRYPT-PW secret"])?;
        if filtered {
            lab.validate(&[])?;
        }
        Ok(lab)
    }

    fn policy(path: &Path, store: Store) -> Result<Store> {
        let config = path.join("policy.toml");
        fs::write(
            &config,
            "database = \"policy.redb\"\nsources = [\"HIGH\", \"TEST\"]\nlisten = \"127.0.0.1:0\"\nmax_connections = 4\nio_timeout_seconds = 5\nmax_snapshot_bytes = 4096\n[route_object_preference]\nHIGH = 10\nTEST = 0\n[query_scope]\nasns = [\"64500\"]\n",
        )?;
        let policy = crate::storage::policy::Policy::load(&crate::config::Config::load(&config)?)?;
        Ok(store
            .with_rpki(true)
            .with_rpki_filter(true)
            .with_query_policy(policy))
    }

    /// Load the source as a mirror does, and let it follow from serial 1.
    fn load(&mut self, objects: &[&str]) -> Result<()> {
        self.store
            .replace_source(SOURCE, objects.iter().map(|text| Ok(object(text, SOURCE))))?;
        self.serial = 1;
        let first = operation(1, true, "as-set: AS-FIRST\nmembers: AS64496");
        self.store.apply_nrtm3(SOURCE, (1, 1), Some(0), [first])?;
        Ok(())
    }

    fn change(&mut self, changes: &[(bool, &str)]) -> Result<()> {
        let first = self.serial + 1;
        self.serial += changes.len() as u64;
        let operations = (first..)
            .zip(changes)
            .map(|(serial, (add, text))| operation(serial, *add, text));
        self.store
            .apply_nrtm3(SOURCE, (first, self.serial), None, operations)?;
        Ok(())
    }

    /// Authorize AS64499 for these prefixes, so other origins are invalid.
    fn validate(&self, prefixes: &[String]) -> Result<()> {
        let path = self.dir.path().join("roas.json");
        let built = time::OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)?;
        let mut roas = vec![serde_json::json!({
            "asn":64499,"prefix":"203.0.113.0/24","maxLength":24,"ta":"test"
        })];
        roas.extend(prefixes.iter().map(
            |prefix| serde_json::json!({"asn":64499,"prefix":prefix,"maxLength":27,"ta":"test"}),
        ));
        fs::write(
            &path,
            serde_json::json!({"metadata":{"buildtime":built},"roas":roas}).to_string(),
        )?;
        let config = toml::from_str(&format!("export = {path:?}"))?;
        self.store
            .publish_rpki(Some(Arc::new(crate::rpki::read_snapshot(&config)?)));
        Ok(())
    }

    fn publish(&mut self) -> Result<()> {
        self.publish_until(&|| false)
    }

    fn publish_until(&mut self, stopped: &dyn Fn() -> bool) -> Result<()> {
        self.now += Duration::from_secs(60);
        let now = self.now;
        let (store, source, memory) = (&self.store, &self.source, &mut self.memory);
        if changes(store, source, memory, now, stopped)? != Wanted::Nothing {
            snapshot(store, source, memory, now, stopped)?;
        }
        Ok(())
    }

    fn path(&self, name: &str) -> PathBuf {
        self.source.config.directory.join(name)
    }

    fn public(&self, name: &str) -> PathBuf {
        self.path("public").join(name)
    }

    fn compact(&self) -> Vec<u8> {
        fs::read(self.public(files::UNF)).unwrap()
    }

    fn notification(&self) -> Result<Notification> {
        nrtm4::verify(&self.compact(), &self.key, SOURCE, self.now)
    }

    /// The session and version of the current notification.
    fn cursor(&self) -> (String, u64) {
        let current = self.notification().unwrap();
        (current.session_id, current.version)
    }

    fn records(&self, reference: &FileReference) -> Vec<Value> {
        let mut text = String::new();
        let file = File::open(self.public(&reference.url)).unwrap();
        GzDecoder::new(file).read_to_string(&mut text).unwrap();
        assert!(!text.contains("secret"));
        text.split('\u{1e}')
            .skip(1)
            .map(|record| serde_json::from_str(record).unwrap())
            .collect()
    }

    /// What public queries see now.
    fn visible(&self) -> Result<Objects> {
        let mut text = Vec::new();
        let view = self.store.export_view(SOURCE)?;
        self.store
            .export_visible(&view, SOURCE, true, &mut text, &|| Ok(()))?;
        Ok(parse(std::str::from_utf8(&text)?))
    }
}

fn operation(serial: u64, add: bool, text: &str) -> Result<Operation, String> {
    Ok(Operation {
        serial,
        kind: if add { Kind::Add } else { Kind::Delete },
        object: object(text, SOURCE),
    })
}

fn parse(text: &str) -> Objects {
    text.split("\n\n")
        .filter(|text| !text.trim().is_empty())
        .map(|text| {
            let object = rpsl::parse(&format!("{}\n", text.trim_end())).unwrap();
            ((object.class, object.key), text.trim_end().to_owned())
        })
        .collect()
}

/// Refuses whatever a correct sequence of files cannot contain.
#[derive(Default)]
struct Reader {
    cursor: Option<(String, u64)>,
    objects: Objects,
}

impl Reader {
    fn poll(&mut self, lab: &Lab) {
        let current = lab.notification().unwrap();
        let first = match &self.cursor {
            Some((session, version)) if *session == current.session_id => {
                assert!(*version <= current.version);
                version + 1
            }
            _ => {
                self.objects.clear();
                let records = lab.records(&current.snapshot);
                assert_eq!(records[0]["version"], current.snapshot.version);
                for record in &records[1..] {
                    assert!(record.get("action").is_none());
                    self.add(record);
                }
                current.snapshot.version + 1
            }
        };
        let mut version = first;
        for delta in current.deltas.iter().filter(|delta| delta.version >= first) {
            assert_eq!(delta.version, version, "a delta is missing");
            version += 1;
            let records = lab.records(delta);
            assert_eq!(records[0]["version"], delta.version);
            assert_eq!(records[0]["session_id"], current.session_id.as_str());
            assert!(records.len() > 1, "empty delta");
            for record in &records[1..] {
                if record["action"] == "delete" {
                    let text = |name: &str| record[name].as_str().unwrap().to_owned();
                    let key = (text("object_class"), text("primary_key"));
                    let held = self.objects.remove(&key).is_some();
                    // The upstream journal itself can delete what is not there.
                    assert!(
                        held || key.0 == "mntner",
                        "deletion of an object nobody was told about: {key:?}"
                    );
                } else {
                    assert_eq!(record["action"], "add_modify");
                    self.add(record);
                }
            }
        }
        assert_eq!(version, current.version + 1);
        self.cursor = Some((current.session_id, current.version));
    }

    fn add(&mut self, record: &Value) {
        self.objects
            .extend(parse(record["object"].as_str().unwrap()));
    }
}

struct Random(u64);

impl Random {
    fn below(&mut self, limit: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 20) % limit
    }
}

/// Every reader ends with what queries show, however changes to objects,
/// policy, validator data, restarts and interruptions are mixed.
fn simulate(filtered: bool, seed: u64, steps: usize) -> Result<BTreeSet<&'static str>> {
    let mut lab = Lab::new(filtered)?;
    let mut random = Random(seed);
    let mut happened = BTreeSet::new();
    let client = Store::open(&lab.dir.path().join("client.redb"))?;
    let (mut follower, mut sleepy) = (Reader::default(), Reader::default());
    let prefixes: Vec<_> = (0..6).map(|n| format!("192.0.2.{}/27", n * 32)).collect();
    let text = |random: &mut Random| {
        let remark = random.below(1000);
        match random.below(8) {
            0 => format!("aut-num: AS{}\nremarks: r{remark}", 64500 + random.below(2)),
            1 => format!(
                "mntner: M{}-MNT\nauth: CRYPT-PW secret{remark}",
                random.below(3)
            ),
            _ => format!(
                "route: {}\norigin: AS{}\nremarks: r{remark}",
                prefixes[random.below(6) as usize],
                64496 + random.below(2)
            ),
        }
    };
    let mut previous = None;
    for _ in 0..steps {
        let mut interrupted = None;
        for _ in 0..random.below(3) {
            match random.below(if filtered { 10 } else { 5 }) {
                0..=3 => {
                    let changes: Vec<_> = (0..=random.below(6))
                        .map(|_| (random.below(3) > 0, text(&mut random)))
                        .collect();
                    let changes: Vec<_> = changes
                        .iter()
                        .map(|(add, text)| (*add, text.as_str()))
                        .collect();
                    lab.change(&changes)?;
                }
                4 => match random.below(6) {
                    // The daemon restarts.
                    0..=2 => lab.memory = Memory::default(),
                    3 => {
                        let objects: Vec<_> = (0..5).map(|_| text(&mut random)).collect();
                        let objects: BTreeMap<_, _> = objects
                            .iter()
                            .map(|text| (text.lines().take(2).collect::<Vec<_>>(), text.as_str()))
                            .collect();
                        lab.load(&objects.into_values().collect::<Vec<_>>())?;
                        happened.insert("reload");
                    }
                    _ => interrupted = Some(random.below(2)),
                },
                5..=7 => {
                    let invalid: Vec<_> = prefixes
                        .iter()
                        .filter(|_| random.below(3) == 0)
                        .cloned()
                        .collect();
                    lab.validate(&invalid)?;
                }
                _ => {
                    let higher: Vec<_> = prefixes
                        .iter()
                        .filter(|_| random.below(4) == 0)
                        .map(|prefix| {
                            Ok(object(&format!("route: {prefix}\norigin: AS64510"), "HIGH"))
                        })
                        .collect();
                    lab.store.replace_source("HIGH", higher)?;
                }
            }
        }
        let before = fs::read(lab.public(files::UNF)).ok();
        if interrupted == Some(0) {
            // Shutdown in the middle: nothing public may change.
            let polls = Cell::new(0);
            let limit = random.below(12);
            let result = lab.publish_until(&|| {
                polls.set(polls.get() + 1);
                polls.get() > limit
            });
            if result.is_err() {
                assert_eq!(before, fs::read(lab.public(files::UNF)).ok());
                happened.insert("cancelled");
                continue;
            }
        }
        // Now and then most of a snapshot interval passes.
        if random.below(8) == 0 && steps < 80 {
            lab.now += Duration::from_secs(4000);
        }
        lab.publish()?;
        if interrupted == Some(1)
            && let Some(before) = before
        {
            // The process ended between the checkpoint and the notification.
            fs::write(lab.public(files::UNF), before)?;
            lab.memory = Memory::default();
            lab.publish()?;
            happened.insert("unfinished");
        }
        let expected = lab.visible()?;
        let current = lab.notification()?;
        let cursor = lab.cursor();
        if let Some((old, objects)) = &previous {
            assert!(cursor != *old || expected == *objects);
            happened.insert(if cursor == *old {
                "unchanged"
            } else if cursor.0 == old.0 {
                "delta"
            } else {
                "session"
            });
            if cursor.0 == old.0 && current.snapshot.version > 1 {
                happened.insert("snapshot");
            }
        }
        previous = Some((cursor.clone(), expected.clone()));

        follower.poll(&lab);
        assert_eq!(follower.objects, expected);
        if random.below(4) == 0 {
            sleepy.poll(&lab);
            assert_eq!(sleepy.objects, expected);
        }
        let mut fresh = Reader::default();
        fresh.poll(&lab);
        assert_eq!(fresh.objects, expected);
        // The project's own client, with its signature and history checks.
        let known = client.nrtm4_state(SOURCE)?.is_some();
        nrtm4_apply::apply_remote(
            &client,
            SOURCE,
            &lab.compact(),
            (!known).then_some(lab.key.as_bytes()),
            LIMIT,
            |file, _| Ok(Box::new(File::open(lab.public(&file.url))?)),
        )?;
        let mut text = Vec::new();
        client.export_public_source(SOURCE, &mut text)?;
        assert_eq!(parse(std::str::from_utf8(&text)?), expected);
        let state = client.nrtm4_state(SOURCE)?.unwrap();
        assert_eq!((state.session_id, state.version), cursor);
        // Only the list which belongs to the state is kept.
        let lists = fs::read_dir(&lab.source.config.directory)?
            .filter(|entry| {
                let name = entry.as_ref().unwrap().file_name();
                name.to_str().unwrap().starts_with("published-keys.")
            })
            .count();
        assert_eq!(lists, usize::from(filtered));
    }
    client.verify()?;
    Ok(happened)
}

#[test]
fn readers_of_a_filtered_source_always_hold_what_queries_show() -> Result<()> {
    let mut happened = BTreeSet::new();
    for seed in 1..=6 {
        happened.extend(simulate(true, seed * 0x9e37_79b9, 60)?);
    }
    for event in [
        "cancelled",
        "delta",
        "reload",
        "session",
        "snapshot",
        "unchanged",
        "unfinished",
    ] {
        assert!(happened.contains(event), "never tried: {event}");
    }
    Ok(())
}

#[test]
fn readers_of_an_unfiltered_source_follow_the_journal() -> Result<()> {
    let mut lab = Lab::new(false)?;
    lab.publish()?;
    let mut reader = Reader::default();
    reader.poll(&lab);
    for serial in 0..200 {
        let text = format!("aut-num: AS{}\nremarks: {serial}", 64496 + serial % 7);
        lab.change(&[(true, &text), (serial % 3 != 0, &text)])?;
        lab.publish()?;
        assert_eq!(lab.cursor().1, serial + 2);
        reader.poll(&lab);
        assert_eq!(reader.objects, lab.visible()?);
    }
    let current = lab.notification()?;
    // A day of files stays, unlike in the offline publisher.
    assert_eq!(current.deltas.len(), 200);
    assert_eq!(current.snapshot.version, 1);
    let mut fresh = Reader::default();
    fresh.poll(&lab);
    assert_eq!(fresh.objects, reader.objects);
    Ok(())
}

#[test]
fn visibility_changes_become_the_records_irrd_would_journal() -> Result<()> {
    let mut lab = Lab::new(true)?;
    let route = "route: 192.0.2.0/27\norigin: AS64496";
    let other = "route: 192.0.2.32/27\norigin: AS64496";
    lab.change(&[(true, route), (true, "aut-num: AS64500")])?;
    lab.publish()?;
    let actions = |lab: &Lab| -> Vec<String> {
        let current = lab.notification().unwrap();
        let records = lab.records(current.deltas.last().unwrap());
        let action = |record: &Value| {
            let key = record["primary_key"].as_str().map(str::to_owned);
            let text = record["object"].as_str().unwrap_or_default();
            let key = key.unwrap_or_else(|| rpsl::parse(text).unwrap().key);
            format!("{} {key}", record["action"].as_str().unwrap())
        };
        records[1..].iter().map(action).collect()
    };
    // Out of scope from the start: left out without a trace.
    assert!(
        !lab.visible()?
            .contains_key(&("aut-num".into(), "AS64500".into()))
    );

    lab.validate(&["192.0.2.0/27".into()])?;
    lab.publish()?;
    assert_eq!(actions(&lab), ["delete 192.0.2.0/27AS64496"]);
    let version = lab.cursor().1;
    // Changed, deleted and created while invalid: readers know nothing of it.
    lab.change(&[(true, &format!("{route}\nremarks: hidden")), (false, route)])?;
    lab.change(&[(true, route), (true, "aut-num: AS64500\nremarks: hidden")])?;
    lab.publish()?;
    assert_eq!(lab.cursor().1, version);
    // Another visible change, and the route becomes valid again: once each.
    lab.validate(&[])?;
    lab.change(&[(true, other)])?;
    lab.publish()?;
    assert_eq!(
        actions(&lab),
        [
            "add_modify 192.0.2.0/27AS64496",
            "add_modify 192.0.2.32/27AS64496"
        ]
    );
    // A route of a preferred source hides one, whatever its origin.
    let higher = object("route: 192.0.2.32/27\norigin: AS64511", "HIGH");
    lab.store.replace_source("HIGH", [Ok(higher)])?;
    lab.publish()?;
    assert_eq!(actions(&lab), ["delete 192.0.2.32/27AS64496"]);
    // Deleted while visible, but invalid by the time of publication.
    lab.change(&[(false, route)])?;
    lab.validate(&["192.0.2.0/27".into()])?;
    lab.publish()?;
    assert_eq!(actions(&lab), ["delete 192.0.2.0/27AS64496"]);
    // Nothing is decided without validator data.
    lab.store.publish_rpki(None);
    let kept = lab.compact();
    assert!(lab.publish().is_err());
    assert_eq!(lab.compact(), kept);
    Ok(())
}

#[test]
fn what_cannot_be_continued_starts_a_new_session() -> Result<()> {
    fn renamed(lab: &mut Lab, session: &mut String, case: &str) -> Result<()> {
        lab.publish()?;
        let (now, version) = lab.cursor();
        assert_ne!(now, *session, "{case}");
        assert_eq!(version, 1, "{case}");
        *session = now;
        let mut fresh = Reader::default();
        fresh.poll(lab);
        assert_eq!(fresh.objects, lab.visible()?, "{case}");
        // And the new one continues.
        lab.change(&[(true, "aut-num: AS64497")])?;
        lab.publish()?;
        assert_eq!(lab.cursor(), (session.clone(), 2), "{case}");
        Ok(())
    }
    for filtered in [false, true] {
        let mut lab = Lab::new(filtered)?;
        let mut session = String::new();
        renamed(&mut lab, &mut session, "first")?;

        // A registry restored from a backup which then reached a later serial.
        let base = ["mntner: BASE-MNT\nauth: CRYPT-PW secret"];
        lab.load(&base)?;
        let same = "aut-num: AS64497";
        lab.change(&[(true, "aut-num: AS64498"), (true, same), (true, same)])?;
        renamed(&mut lab, &mut session, "other history")?;
        // The same changes since, but to other objects.
        lab.load(&["mntner: OTHER-MNT\nauth: CRYPT-PW secret"])?;
        lab.change(&[(true, "aut-num: AS64498"), (true, same), (true, same)])?;
        lab.change(&[(true, same)])?;
        renamed(&mut lab, &mut session, "other objects")?;
        lab.load(&base)?;
        renamed(&mut lab, &mut session, "lower serial")?;

        // The mirror loaded a newer snapshot because its journal had a gap.
        lab.publish()?;
        let cursor = ImportCursor {
            serial: lab.serial + 1,
            previous: Some(lab.serial),
            classes: &Default::default(),
        };
        let limits = ImportLimits {
            min_objects: 1,
            max_shrink_percent: 20,
            scratch: lab.dir.path(),
            reserve: 1,
        };
        let objects = ["as-set: AS-NEXT", base[0]].map(|text| Ok(object(text, SOURCE)));
        lab.store
            .import_snapshot(SOURCE, objects, Some(cursor), limits, || true)?;
        lab.serial += 1;
        renamed(&mut lab, &mut session, "scheduled import")?;

        // More changes than the journal keeps.
        let expired: Vec<_> = (0..4200).map(|_| (true, same)).collect();
        lab.change(&expired)?;
        renamed(&mut lab, &mut session, "expired journal")?;

        let snapshot = lab.notification()?.snapshot.url;
        fs::write(lab.public(&snapshot), "damaged")?;
        renamed(&mut lab, &mut session, "damaged snapshot")?;
        let delta = lab.notification()?.deltas[0].url.clone();
        fs::remove_file(lab.public(&delta))?;
        renamed(&mut lab, &mut session, "missing delta")?;
        fs::write(lab.path("publisher.json"), "damaged")?;
        renamed(&mut lab, &mut session, "damaged state")?;
        fs::remove_file(lab.path("publisher.json"))?;
        renamed(&mut lab, &mut session, "missing state")?;
        if filtered {
            for damage in [true, false] {
                let state = State::decode(&fs::read(lab.path("publisher.json"))?)?;
                let list = lab.path(&state.published.unwrap().file);
                if damage {
                    fs::write(list, "damaged")?;
                } else {
                    fs::remove_file(list)?;
                }
                // It is only read when something may have changed.
                lab.change(&[(true, "aut-num: AS64498")])?;
                renamed(&mut lab, &mut session, "list of keys")?;
            }
        }
        #[cfg(unix)]
        {
            // The files are restored from a backup, after readers saw more.
            let kept = lab.dir.path().join("kept.json");
            fs::copy(lab.path("publisher.json"), &kept)?;
            let notification = lab.compact();
            lab.change(&[(true, "aut-num: AS64499")])?;
            lab.publish()?;
            fs::rename(&kept, lab.path("publisher.json"))?;
            renamed(&mut lab, &mut session, "restored state")?;
            fs::copy(lab.path("publisher.json"), &kept)?;
            fs::rename(&kept, lab.path("publisher.json"))?;
            fs::write(lab.public(files::UNF), notification)?;
            renamed(&mut lab, &mut session, "restored files")?;
        }
        // The policy for hidden objects is switched on or off.
        if filtered {
            lab.store = lab.store.with_rpki_filter(false).with_query_policy(None);
        } else {
            lab.store = Lab::policy(lab.dir.path(), lab.store)?;
            lab.validate(&[])?;
        }
        renamed(&mut lab, &mut session, "policy")?;
    }
    Ok(())
}

#[test]
fn an_authority_loaded_again_at_the_same_serial_is_noticed() -> Result<()> {
    let mut lab = Lab::new(false)?;
    lab.source.local = true;
    let mut sessions = BTreeSet::new();
    for asn in ["AS64496", "AS64497"] {
        let path = lab.dir.path().join(format!("{asn}.redb"));
        lab.store = Store::open(&path)?;
        let load = object(&format!("aut-num: {asn}"), SOURCE);
        lab.store
            .replace_authoritative_source(SOURCE, [Ok(load)], None)?;
        lab.publish()?;
        assert_eq!(lab.visible()?.len(), 1);
        sessions.insert(lab.cursor().0);
        lab.memory = Memory::default();
        lab.publish()?;
        sessions.insert(lab.cursor().0);
        let mut reader = Reader::default();
        reader.poll(&lab);
        assert_eq!(reader.objects, lab.visible()?);
    }
    assert_eq!(sessions.len(), 2);
    Ok(())
}

#[test]
fn a_notification_of_another_signer_is_never_replaced() -> Result<()> {
    let mut lab = Lab::new(false)?;
    lab.publish()?;
    let ours = lab.compact();
    let other = {
        let mut other = Lab::new(false)?;
        write_key(&other.source.config.private_key, 9)?;
        other.now += Duration::from_secs(60);
        other.publish()?;
        other.compact()
    };
    fs::write(lab.public(files::UNF), &other)?;
    assert!(lab.publish().is_err());
    fs::remove_file(lab.path("publisher.json"))?;
    let error = format!("{:#}", lab.publish().unwrap_err());
    assert!(
        error.contains("not signed by the configured key"),
        "{error}"
    );
    assert_eq!(lab.compact(), other);
    fs::write(lab.public(files::UNF), ours)?;
    lab.publish()?;
    // Files which are not ours stop the publication as well.
    fs::write(lab.public("index.html"), "x")?;
    assert!(lab.publish().is_err());
    assert_eq!(fs::read(lab.public("index.html"))?, b"x");
    Ok(())
}

#[test]
fn files_of_the_offline_command_are_continued_in_both_directions() -> Result<()> {
    let mut lab = Lab::new(false)?;
    let options = |lab: &Lab, new_session| Options {
        source: SOURCE.into(),
        directory: lab.source.config.directory.clone(),
        private_key: lab.source.config.private_key.clone(),
        next_public_key: None,
        withdraw_next_key: false,
        refresh_snapshot: false,
        new_session,
        snapshot_interval_seconds: 14_400,
    };
    fn offline(lab: &mut Lab, options: &Options) -> Result<Value> {
        lab.now += Duration::from_secs(60);
        let publisher = Publisher {
            options,
            local: false,
            limit: LIMIT,
            daemon: None,
        };
        publisher.publish(&lab.store, lab.now)
    }
    let command = options(&lab, false);
    offline(&mut lab, &command)?;
    let session = lab.cursor().0;
    // As an earlier release wrote it, without the later fields.
    let path = lab.path("publisher.json");
    let mut state = State::decode(&fs::read(&path)?)?;
    (state.file, state.history) = (None, None);
    let old = state.encode()?;
    let text = std::str::from_utf8(&old)?;
    assert!(!text.contains("history") && !text.contains("published") && !text.contains("\"file\""));
    fs::write(&path, &old)?;
    lab.change(&[(true, "aut-num: AS64496")])?;
    lab.publish()?;
    assert_eq!(lab.cursor(), (session.clone(), 2));
    lab.change(&[(true, "aut-num: AS64497")])?;
    offline(&mut lab, &command)?;
    assert_eq!(lab.cursor(), (session, 3));

    // The command publishes everything, so it must be told to do so here.
    lab.store = Lab::policy(lab.dir.path(), lab.store)?;
    lab.validate(&[])?;
    lab.publish()?;
    let kept = lab.compact();
    let error = offline(&mut lab, &command).unwrap_err().to_string();
    assert!(error.contains("--new-session"), "{error}");
    assert_eq!(lab.compact(), kept);
    let command = options(&lab, true);
    offline(&mut lab, &command)?;
    assert_ne!(lab.compact(), kept);
    Ok(())
}

#[test]
fn moving_the_next_key_over_the_active_one_rotates() -> Result<()> {
    let mut lab = Lab::new(false)?;
    let (active, next) = (
        lab.dir.path().join("active.pem"),
        lab.dir.path().join("next.pem"),
    );
    lab.publish()?;
    let session = lab.cursor().0;
    assert!(lab.notification()?.next_signing_key.is_none());
    // Announced, withdrawn, and replaced by another one, as in IRRd.
    write_key(&next, 2)?;
    lab.publish()?;
    assert!(lab.notification()?.next_signing_key.is_some());
    fs::remove_file(&next)?;
    lab.publish()?;
    assert!(lab.notification()?.next_signing_key.is_none());
    write_key(&next, 2)?;
    lab.publish()?;
    let public = write_key(&next, 3)?;
    lab.publish()?;
    assert_eq!(lab.notification()?.next_signing_key.as_ref(), Some(&public));

    let client = Store::open(&lab.dir.path().join("client.redb"))?;
    let follow = |lab: &Lab, key: Option<&[u8]>| {
        nrtm4_apply::apply_remote(&client, SOURCE, &lab.compact(), key, LIMIT, |file, _| {
            Ok(Box::new(File::open(lab.public(&file.url))?))
        })
    };
    follow(&lab, Some(lab.key.as_bytes()))?;
    // A signer readers were not told about would cut them off.
    let old = fs::read(&active)?;
    let kept = lab.compact();
    write_key(&active, 4)?;
    let error = format!("{:#}", lab.publish().unwrap_err());
    assert!(error.contains("current or announced"), "{error}");
    assert_eq!(lab.compact(), kept);
    fs::write(&active, old)?;

    fs::rename(&next, &active)?;
    lab.key = public;
    lab.change(&[(true, "aut-num: AS64496")])?;
    lab.publish()?;
    let current = lab.notification()?;
    assert_eq!((current.session_id, current.version), (session, 2));
    assert!(current.next_signing_key.is_none());
    follow(&lab, None)?;
    assert_eq!(client.nrtm4_state(SOURCE)?.unwrap().version, 2);
    // Both settings naming one key announce nothing.
    fs::copy(&active, &next)?;
    lab.publish()?;
    assert!(lab.notification()?.next_signing_key.is_none());
    // A retired key cannot return.
    write_key(&next, 1)?;
    assert!(lab.publish().is_err());
    Ok(())
}

#[cfg(unix)]
#[test]
fn keys_and_directories_are_checked_without_quoting_them() -> Result<()> {
    use std::os::unix::fs::{PermissionsExt, chown, symlink};
    let lab = Lab::new(false)?;
    let root = lab.dir.path();
    let load = |extra: &str| {
        let path = root.join("irrd.toml");
        let head = format!(
            "database = {:?}\nsources = [\"TEST\", \"OTHER\", \"V4\", \"PART\"]\nauthoritative_sources = [\"TEST\"]\nlisten = \"127.0.0.1:0\"\nmax_connections = 4\nio_timeout_seconds = 5\nmax_snapshot_bytes = 4096\n",
            root.join("registry.redb")
        );
        fs::write(&path, format!("{head}{extra}")).unwrap();
        crate::config::Config::load(&path)
    };
    let table = |source: &str, directory: &str, key: &str| {
        format!(
            "[nrtm4_publish.{source}]\ndirectory = {:?}\nprivate_key = {:?}\n",
            root.join(directory),
            root.join(key)
        )
    };
    let feed = table("TEST", "feed", "active.pem");
    let config = load(&feed)?;
    let publish = &config.nrtm4_publish[SOURCE];
    assert_eq!(
        (publish.interval_seconds, publish.snapshot_interval_seconds),
        (60, 14_400)
    );
    check_files(&config)?;
    let partial = "[nrtm3_sync.PART]\nendpoint = \"192.0.2.1:43\"\ninterval_seconds = 60\nallow_serial_gaps = true\n";
    for text in [
        table("MISSING", "feed", "active.pem"),
        format!("{partial}{}", table("PART", "feed", "active.pem")),
        "[nrtm4_publish.TEST]\ndirectory = \"feed\"\nprivate_key = \"/key\"\n".into(),
        format!("{feed}interval_seconds = 59\n"),
        format!("{feed}interval_seconds = 43201\n"),
        format!("{feed}snapshot_interval_seconds = 3599\n"),
        format!("{feed}snapshot_interval_seconds = 86401\n"),
        format!("{feed}min_free_bytes = 0\n"),
        format!("{feed}next_private_key = {:?}\n", root.join("active.pem")),
        format!("{feed}private_key_pem = \"x\"\n"),
    ] {
        assert!(load(&text).is_err(), "accepted {text}");
    }
    let refused = |text: &str| {
        let error = format!("{:#}", check_files(&load(text).unwrap()).unwrap_err());
        assert!(
            !error.contains("MIG") && !error.contains("BEGIN"),
            "{error}"
        );
        error
    };
    fs::create_dir_all(root.join("feed/inner"))?;
    refused(&table("TEST", "absent", "active.pem"));
    refused(&table("TEST", "active.pem", "active.pem"));
    refused(&table("TEST", "", "active.pem"));
    assert!(refused(&table("TEST", "feed", "absent.pem")).contains("missing"));
    for other in ["feed", "feed/inner"] {
        let both = format!("{feed}{}", table("OTHER", other, "active.pem"));
        assert!(refused(&both).contains("share or contain"));
    }
    let export = format!(
        "{feed}[exports.TEST]\ndestination = {:?}\n",
        root.join("feed/inner")
    );
    assert!(refused(&export).contains("share or contain"));
    let inside = root.join("feed/inner/key.pem");
    write_key(&inside, 1)?;
    assert!(refused(&table("TEST", "feed", "feed/inner/key.pem")).contains("outside"));

    let key = root.join("active.pem");
    let mode = |path: &Path, mode| fs::set_permissions(path, fs::Permissions::from_mode(mode));
    for bad in [0o640, 0o604] {
        mode(&key, bad)?;
        assert!(refused(&feed).contains("owner-only"));
    }
    mode(&key, 0o600)?;
    symlink(&key, root.join("link.pem"))?;
    refused(&table("TEST", "feed", "link.pem"));
    mode(&root.join("feed"), 0o770)?;
    assert!(refused(&feed).contains("writable by group"));
    mode(&root.join("feed"), 0o700)?;
    // Changing the owner needs privileges the test may not have.
    if chown(&key, Some(12_345), None).is_ok() {
        assert!(refused(&feed).contains("must belong to"));
        chown(root.join("feed"), Some(12_345), None)?;
        check_files(&config)?;
    }
    fs::write(&key, "-----BEGIN PRIVATE KEY-----\nMIGsecret\n")?;
    refused(&feed);
    Ok(())
}

#[test]
fn a_due_snapshot_follows_the_changes_and_low_space_keeps_the_files() -> Result<()> {
    let mut lab = Lab::new(false)?;
    lab.publish()?;
    lab.change(&[(true, "aut-num: AS64496")])?;
    lab.publish()?;
    assert_eq!(lab.notification()?.snapshot.version, 1);
    lab.now += Duration::from_secs(14_400);
    lab.change(&[(true, "aut-num: AS64497")])?;
    // The first step publishes the changes with the old snapshot.
    let now = lab.now;
    let first = step(
        &lab.store,
        &lab.source,
        &mut lab.memory,
        now,
        &|| false,
        true,
    )?;
    assert!(first.snapshot_due);
    let current = lab.notification()?;
    assert_eq!((current.version, current.snapshot.version), (3, 1));
    lab.publish()?;
    let current = lab.notification()?;
    assert_eq!((current.version, current.snapshot.version), (3, 3));
    assert_eq!(current.deltas.len(), 2);

    let kept = lab.compact();
    lab.change(&[(true, "aut-num: AS64498")])?;
    lab.source.config.min_free_bytes = 1 << 50;
    let error = lab.publish().unwrap_err();
    failure(&lab.store, SOURCE, Work::Changes, &error);
    let status = lab.store.nrtm4_server(SOURCE).unwrap();
    assert_eq!(status.last_error, Some("insufficient disk space"));
    assert_eq!((status.state, status.consecutive_failures), ("failing", 1));
    assert_eq!(lab.compact(), kept);
    // What readers have is still renewed when nothing changed.
    lab.source.config.min_free_bytes = 1;
    lab.publish()?;
    let status = lab.store.nrtm4_server(SOURCE).unwrap();
    assert_eq!(
        (status.state, status.consecutive_failures),
        ("published", 0)
    );
    let published = status.publication.unwrap();
    assert_eq!((published.version, published.serial), (4, lab.serial));
    assert_eq!((published.snapshot_version, published.deltas), (3, 3));
    let seconds = lab.now.duration_since(UNIX_EPOCH)?.as_secs();
    assert_eq!(published.updated / 1_000_000, seconds);

    lab.source.config.min_free_bytes = 1 << 50;
    lab.publish()?;
    // After a restart the last publication is reported before the next one.
    let restarted = Store::open(&lab.dir.path().join("restarted.redb"))?;
    let sources = [(SOURCE.to_owned(), lab.source.config.clone())].into();
    restore(&restarted, &sources);
    let status = restarted.nrtm4_server(SOURCE).unwrap();
    assert_eq!(status.state, "starting");
    assert_eq!(status.publication.unwrap().version, 4);
    Ok(())
}

#[test]
fn the_worker_waits_publishes_and_stops() -> Result<()> {
    let lab = Lab::new(true)?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(follow_worker(lab))
}

async fn follow_worker(mut lab: Lab) -> Result<()> {
    lab.store.publish_rpki(None);
    let store = Arc::new(std::mem::replace(
        &mut lab.store,
        Store::open(&lab.dir.path().join("unused.redb"))?,
    ));
    let (stop, stopped) = watch::channel(false);
    let source = Source {
        name: SOURCE.into(),
        local: false,
        config: lab.source.config.clone(),
        max_bytes: LIMIT,
        broken_snapshots: Default::default(),
    };
    let worker = tokio::spawn(run(store.clone(), source, Admission::new(), stopped));
    let reaches = async |wanted: &str| {
        tokio::time::timeout(Duration::from_secs(60), async {
            while store
                .nrtm4_server(SOURCE)
                .is_none_or(|now| now.state != wanted)
            {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
    };
    reaches("waiting").await?;
    assert!(!lab.path("public").exists());
    let current = lab.dir.path().join("roas.json");
    let config = toml::from_str(&format!("export = {current:?}"))?;
    store.publish_rpki(Some(Arc::new(crate::rpki::read_snapshot(&config)?)));
    reaches("published").await?;
    lab.now = SystemTime::now();
    assert_eq!(lab.cursor().1, 1);
    stop.send(true)?;
    tokio::time::timeout(Duration::from_secs(10), worker).await???;
    Ok(())
}

#[test]
fn a_failing_or_waiting_snapshot_leaves_changes_on_schedule() -> Result<()> {
    let mut lab = Lab::new(false)?;
    lab.now = SystemTime::now() - Duration::from_secs(20_000);
    lab.publish()?;
    lab.change(&[(true, "aut-num: AS64496")])?;
    let mut others = Lab::new(false)?;
    others
        .source
        .broken_snapshots
        .store(true, Ordering::Relaxed);
    // Virtual time: every wait of the workers ends at once.
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()?
        .block_on(async {
            let admission = Admission::new();
            let (stop, stopped) = watch::channel(false);
            let start = |lab: &mut Lab| {
                let unused = Store::open(&lab.dir.path().join("unused.redb")).unwrap();
                let store = Arc::new(std::mem::replace(&mut lab.store, unused));
                let source = Source {
                    name: SOURCE.into(),
                    local: false,
                    config: lab.source.config.clone(),
                    max_bytes: LIMIT,
                    broken_snapshots: lab.source.broken_snapshots.clone(),
                };
                let worker = run(store.clone(), source, admission.clone(), stopped.clone());
                (store, tokio::spawn(worker))
            };
            async fn reaches(store: &Store, wanted: impl Fn(&Status) -> bool) {
                let started = Instant::now();
                while !store.nrtm4_server(SOURCE).is_some_and(|now| wanted(&now)) {
                    assert!(started.elapsed() < Duration::from_secs(60));
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
            let version = |status: &Status| {
                let now = status.publication.as_ref()?;
                Some((now.version, now.snapshot_version))
            };
            let change = |store: &Store, serial: u64| {
                let text = format!("aut-num: AS64497\nremarks: {serial}");
                let change = [operation(serial, true, &text)];
                // Writers block, which the thread of a runtime must not.
                std::thread::scope(|scope| {
                    let write = || store.apply_nrtm3(SOURCE, (serial, serial), None, change);
                    scope.spawn(write).join().unwrap().unwrap();
                });
            };

            // Another source takes long to write its snapshot.
            let long = admission.snapshots.clone().acquire_owned().await?;
            let (store, worker) = start(&mut lab);
            reaches(&store, |now| version(now) == Some((2, 1))).await;
            change(&store, 3);
            reaches(&store, |now| version(now) == Some((3, 1))).await;
            // Then its own snapshots fail, less and less often.
            lab.source.broken_snapshots.store(true, Ordering::Relaxed);
            drop(long);
            reaches(&store, |now| now.snapshot_failures == 1).await;
            let first = tokio::time::Instant::now();
            for serial in 4..8 {
                change(&store, serial);
                reaches(&store, |now| version(now) == Some((serial, 1))).await;
                let status = store.nrtm4_server(SOURCE).unwrap();
                assert_eq!(
                    (status.state, status.consecutive_failures),
                    ("published", 0)
                );
                assert!(status.last_error.is_some());
            }
            reaches(&store, |now| now.snapshot_failures == 4).await;
            let elapsed = first.elapsed().as_secs();
            // More, because virtual time also passes while a thread works.
            assert!(elapsed >= 840, "{elapsed}");
            lab.source.broken_snapshots.store(false, Ordering::Relaxed);
            reaches(&store, |now| now.snapshot_failures == 0).await;
            let status = store.nrtm4_server(SOURCE).unwrap();
            assert_eq!((version(&status), status.last_error), (Some((7, 7)), None));

            // Without any snapshot there is nothing else to publish, and the
            // failures must not hold up the first source.
            let (store2, worker2) = start(&mut others);
            reaches(&store2, |now| now.snapshot_failures == 2).await;
            assert_eq!(store2.nrtm4_server(SOURCE).unwrap().state, "failing");
            change(&store, 8);
            reaches(&store, |now| version(now) == Some((8, 7))).await;
            others
                .source
                .broken_snapshots
                .store(false, Ordering::Relaxed);
            reaches(&store2, |now| version(now) == Some((1, 1))).await;
            stop.send(true)?;
            worker.await??;
            worker2.await?
        })
}

#[test]
fn failed_snapshots_leave_no_files_behind() -> Result<()> {
    let mut lab = Lab::new(true)?;
    lab.source.config.min_free_bytes = 1 << 50;
    let names = |lab: &Lab| -> Result<BTreeSet<String>> {
        let mut names = BTreeSet::new();
        for path in [lab.path("."), lab.path("public")] {
            for entry in fs::read_dir(path)? {
                names.insert(entry?.file_name().into_string().unwrap());
            }
        }
        Ok(names)
    };
    for _ in 0..3 {
        assert!(lab.publish().is_err());
        let expected = ["public", "publisher.lock"].map(str::to_owned);
        assert_eq!(names(&lab)?, expected.into());
    }
    lab.source.config.min_free_bytes = 1;
    lab.publish()
}

#[test]
fn the_list_of_ended_sessions_never_stops_the_daemon() -> Result<()> {
    let mut lab = Lab::new(false)?;
    lab.publish()?;
    let session = lab.cursor().0;
    let mut state = State::decode(&fs::read(lab.path("publisher.json"))?)?;
    while state.trust.retired_sessions.len() < crate::nrtm4_state::MAX_RETIRED_SESSIONS {
        state.trust.retired_sessions.insert(writer::session_id()?);
    }
    state.file = None;
    fs::write(lab.path("publisher.json"), state.encode()?)?;
    lab.load(&["mntner: OTHER-MNT\nauth: CRYPT-PW secret"])?;
    lab.publish()?;
    let state = State::decode(&fs::read(lab.path("publisher.json"))?)?;
    assert_eq!(state.trust.retired_sessions, [session].into());
    let mut reader = Reader::default();
    reader.poll(&lab);
    assert_eq!(reader.objects, lab.visible()?);
    Ok(())
}
