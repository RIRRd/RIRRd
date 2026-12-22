//! Shared admission for WHOIS replies: the bytes they may hold together, and
//! how many broad lookups collect at once.
//!
//! A lookup reserves in steps while it collects and keeps what its reply needs
//! until the reply is delivered. Nothing here waits, so no query worker is
//! held up: a lookup that does not fit ends with `HeavyQueryBusy`.
use super::*;
use std::{
    net::IpAddr,
    sync::{Mutex, MutexGuard},
};

const STEP: usize = 1024 * 1024;
/// Collecting this much needs no reservation. Query workers bound the total.
const FREE_WORK: usize = STEP;
/// A finished reply up to this size needs no reservation either.
const FREE_REPLY: usize = 256 * 1024;
/// Rows one lookup collects before it needs one of the broad lookup slots.
const FREE_ROWS: usize = 4096;
/// Where a lookup gives up already while every such slot is taken, so that
/// a burst of broad queries is refused before it has cost much.
const CROWDED_ROWS: usize = 1024;
const BROAD_LOOKUPS: usize = 4;
/// Several replies to one address may hold this part of the pool together.
const CLIENT_SHARE: usize = 4;
/// Replies with whole objects leave this part of the pool to others, such as
/// set and origin expansions.
const RESERVED_SHARE: usize = 4;
/// Clients must read a reply above this part of the pool at `HURRIED_RATE`
/// while other replies hold more than `SHORT_SHARE`.
const LARGE_SHARE: usize = 8;
const SHORT_SHARE: usize = 4;
const HURRIED_RATE: usize = 1024 * 1024;
/// Memory of one collected object besides its text and names.
pub(super) const ROW_BYTES: usize = 160;

pub(crate) struct Replies {
    limit: usize,
    broad: usize,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    used: usize,
    /// What replies with whole objects hold of `used`.
    objects: usize,
    broad: usize,
    /// Reserved bytes by address, only while there are any.
    clients: HashMap<IpAddr, usize>,
}

impl Default for Replies {
    fn default() -> Self {
        Self::new(
            crate::config::WhoisConfig::default().reply_memory_bytes,
            None,
        )
    }
}

impl Replies {
    /// `workers` is the configured number of query workers. Broad lookups use
    /// at most a quarter of them, so a small query finds a free one.
    pub(crate) fn new(limit: usize, workers: Option<usize>) -> Self {
        Self {
            limit,
            broad: workers.map_or(BROAD_LOOKUPS, |workers| {
                (workers / 4).clamp(1, BROAD_LOOKUPS)
            }),
            state: Mutex::default(),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[cfg(test)]
    pub(crate) fn used(&self) -> usize {
        self.state().used
    }

    #[cfg(test)]
    pub(crate) fn objects(&self) -> usize {
        self.state().objects
    }
}

/// What one lookup and its reply hold of `Replies`.
pub(super) struct Meter {
    replies: Arc<Replies>,
    /// None for local clients, which may be a proxy for many others.
    client: Option<IpAddr>,
    rows: usize,
    used: usize,
    held: usize,
    broad: bool,
    objects: bool,
}

impl Meter {
    pub(super) fn new(replies: Arc<Replies>, client: IpAddr) -> Self {
        let local = client.to_canonical().is_loopback();
        Self {
            replies,
            client: (!local).then(|| crate::whois::limit_key(client)),
            rows: 0,
            used: 0,
            held: 0,
            broad: false,
            objects: false,
        }
    }

    fn charge(&mut self, rows: usize, bytes: usize) -> Result<()> {
        let crowded = self.rows <= CROWDED_ROWS && self.rows + rows > CROWDED_ROWS;
        self.rows += rows;
        self.used = self.used.saturating_add(bytes);
        let broad = self.rows > FREE_ROWS && !self.broad;
        if crowded || broad {
            let mut state = self.replies.state();
            ensure!(state.broad < self.replies.broad, HeavyQueryBusy);
            if broad {
                state.broad += 1;
                self.broad = true;
            }
        }
        if self.used > FREE_WORK && self.used > self.held {
            let steps = self.used.div_ceil(STEP).saturating_mul(STEP);
            self.hold(steps.min(self.replies.limit).max(self.used))?;
        }
        Ok(())
    }

    /// Forget an object which has been dropped. The reservation itself
    /// shrinks only once the lookup is complete.
    fn refund(&mut self, bytes: usize) {
        self.used = self.used.saturating_sub(bytes);
    }

    /// The lookup is over: keep only what its reply occupies.
    fn settle(&mut self, reply: usize) -> Result<()> {
        if std::mem::take(&mut self.broad) {
            self.replies.state().broad -= 1;
        }
        (self.rows, self.used) = (0, reply);
        self.hold(if reply > FREE_REPLY { reply } else { 0 })
    }

    pub(super) fn holds(&self) -> bool {
        self.held > 0
    }

    /// How long its client may take for this reply while the pool is short.
    pub(super) fn hurried(&self) -> Option<Duration> {
        (self.held > self.replies.limit / LARGE_SHARE)
            .then(|| Duration::from_secs_f64(self.held as f64 / HURRIED_RATE as f64))
    }

    /// Whether other replies leave little of the pool.
    pub(super) fn short(&self) -> bool {
        self.replies.state().used - self.held > self.replies.limit / SHORT_SHARE
    }

    fn hold(&mut self, bytes: usize) -> Result<()> {
        if bytes == self.held {
            return Ok(());
        }
        let limit = self.replies.limit;
        let mut state = self.replies.state();
        if bytes > self.held {
            // More than there is altogether: later would not help.
            ensure!(bytes <= limit, QueryMaterializationLimit);
            ensure!(state.used - self.held + bytes <= limit, HeavyQueryBusy);
            if self.objects {
                // As below: a single reply may exceed the share.
                let others = state.objects - self.held;
                ensure!(
                    others == 0 || others + bytes <= limit - limit / RESERVED_SHARE,
                    HeavyQueryBusy
                );
            }
            if let Some(client) = &self.client {
                // One reply may exceed the share, or it could never be sent.
                let others = state.clients.get(client).map_or(0, |all| all - self.held);
                ensure!(
                    others == 0 || others + bytes <= limit / CLIENT_SHARE,
                    HeavyQueryBusy
                );
            }
        }
        state.used = state.used - self.held + bytes;
        if self.objects {
            state.objects = state.objects - self.held + bytes;
        }
        if let Some(client) = self.client {
            let all = state.clients.entry(client).or_default();
            *all = *all - self.held + bytes;
            if *all == 0 {
                state.clients.remove(&client);
            }
        }
        self.held = bytes;
        Ok(())
    }
}

impl Drop for Meter {
    fn drop(&mut self) {
        // Giving back never fails.
        let _ = self.settle(0);
    }
}

fn metered<T>(work: impl FnOnce(&mut Meter) -> T) -> Option<T> {
    QUERY_CONTROL.with(|active| {
        let active = active.borrow();
        let meter = active.as_ref()?.state.meter.as_ref()?;
        Some(work(&mut meter.lock().unwrap_or_else(|e| e.into_inner())))
    })
}

/// Count rows and bytes which the current WHOIS lookup keeps in memory.
pub(crate) fn charge_reply(rows: usize, bytes: usize) -> Result<()> {
    metered(|meter| meter.charge(rows, bytes)).unwrap_or(Ok(()))
}

/// The current WHOIS lookup answers with whole objects. Call it before the
/// lookup reserves anything.
pub(crate) fn reply_with_objects() {
    metered(|meter| {
        debug_assert_eq!(meter.held, 0);
        meter.objects = true;
    });
}

pub(super) fn refund(bytes: usize) {
    metered(|meter| meter.refund(bytes));
}

/// Keep only the reply's own bytes of a finished WHOIS lookup. The pool bounds
/// a large set expansion from here on, so its lease goes to the next one and
/// does not depend on how fast this client reads.
pub(crate) fn settle_reply(bytes: usize) -> Result<()> {
    let settled = metered(|meter| meter.settle(bytes)).unwrap_or(Ok(()));
    QUERY_CONTROL.with(|active| {
        if let Some(control) = active.borrow().as_ref()
            && control.state.meter.is_some()
        {
            control.state.heavy.lock().expect("query lease").take();
        }
    });
    settled
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: usize = 1024 * 1024;

    #[test]
    fn replies_share_one_pool_and_keep_only_their_own_size() {
        let pool = Arc::new(Replies::new(64 * MIB, None));
        let client = |last| Meter::new(pool.clone(), IpAddr::from([192, 0, 2, last]));
        let busy = |result: Result<()>| result.unwrap_err().is::<HeavyQueryBusy>();

        let mut small = client(1);
        small.charge(FREE_ROWS, FREE_WORK).unwrap();
        small.settle(FREE_REPLY).unwrap();
        assert_eq!(pool.used(), 0);

        // One reply may pass the share of its address, a second one may not.
        let mut first = client(1);
        first.charge(1, 40 * MIB + 1).unwrap();
        assert_eq!(pool.used(), 41 * MIB);
        assert!(busy(client(1).charge(1, 2 * MIB)));
        client(2).charge(1, 2 * MIB).unwrap();
        // Addresses share the pool, and a refused step reserves nothing.
        assert!(busy(client(2).charge(1, 24 * MIB)));
        assert_eq!(pool.used(), 41 * MIB);
        first.settle(10 * MIB).unwrap();
        assert_eq!(pool.used(), 10 * MIB);
        let mut second = client(1);
        second.charge(1, 6 * MIB).unwrap();
        assert!(busy(client(1).charge(1, 2 * MIB)));
        // A local client may be a proxy, so only the pool limits it.
        let local = || Meter::new(pool.clone(), IpAddr::from([127, 0, 0, 1]));
        let (mut a, mut b) = (local(), local());
        a.charge(1, 20 * MIB).unwrap();
        b.charge(1, 20 * MIB).unwrap();
        drop((first, second, a, b));
        assert_eq!(pool.used(), 0);
        assert!(pool.state().clients.is_empty());

        // What can never fit is not reported as a passing shortage.
        let error = client(1).charge(1, 64 * MIB + 1).unwrap_err();
        assert!(error.is::<QueryMaterializationLimit>());
        client(1).charge(1, 64 * MIB).unwrap();
    }

    #[test]
    fn an_address_counts_as_at_connection_admission() {
        let pool = Arc::new(Replies::new(64 * MIB, None));
        let hold = |address: &str| {
            let mut meter = Meter::new(pool.clone(), address.parse().unwrap());
            meter.charge(1, 10 * MIB).map(|()| meter)
        };
        for (first, same, other) in [
            ("2001:db8:0:1::1", "2001:db8:0:1:ffff::2", "2001:db8:0:2::1"),
            ("192.0.2.1", "::ffff:192.0.2.1", "::ffff:192.0.2.2"),
        ] {
            let _first = hold(first).unwrap();
            assert!(hold(same).is_err(), "{same}");
            hold(other).unwrap();
        }
        for local in ["::1", "127.0.0.1", "::ffff:127.0.0.1"] {
            let _first = hold(local).unwrap();
            hold(local).unwrap();
        }
    }

    #[test]
    fn objects_leave_a_quarter_of_the_pool_to_sets() {
        let limit = crate::config::WhoisConfig::default().reply_memory_bytes;
        let pool = Arc::new(Replies::new(limit, None));
        let meter = |last, objects| {
            let mut meter = Meter::new(pool.clone(), IpAddr::from([192, 0, 2, last]));
            meter.objects = objects;
            meter
        };
        // One reply at both default budgets needs this much to be sorted.
        let mut largest = meter(1, true);
        largest.charge(1, 240 * MIB).unwrap();
        largest.settle(112 * MIB).unwrap();
        let mut second = meter(2, true);
        assert!(second.settle(81 * MIB).is_err());
        second.settle(80 * MIB).unwrap();
        assert!(meter(3, true).settle(FREE_REPLY + 1).is_err());
        meter(3, true).settle(FREE_REPLY).unwrap();
        meter(3, false).settle(64 * MIB).unwrap();
        drop((largest, second));
        let state = pool.state();
        assert_eq!((state.used, state.objects), (0, 0));
    }

    #[test]
    fn a_large_reply_is_hurried_only_while_others_need_the_pool() {
        let pool = Arc::new(Replies::new(64 * MIB, None));
        let hold = |last, bytes| {
            let client = IpAddr::from([192, 0, 2, last]);
            let control = QueryControl::with_objects(Duration::from_secs(60), 1, &pool, client);
            control.run(|| settle_reply(bytes)).unwrap();
            control
        };
        let ago = |seconds| Instant::now() - Duration::from_secs(seconds);
        let large = hold(1, 10 * MIB);
        let small = hold(2, 8 * MIB);
        let rate = 64 * 1024;
        let late = |control: &QueryControl, start| {
            let delivery = control.delivery(start, 10 * MIB, rate);
            delivery.late(Duration::from_secs(30))
        };
        assert!(!late(&large, ago(45)));
        let _others = hold(3, 9 * MIB);
        assert!(late(&large, ago(45)));
        assert!(!late(&large, ago(35)));
        assert!(!late(&small, ago(45)));
        assert!(late(&small, ago(195)));
        // Nothing is left to wait for once the reply is gone.
        let delivery = large.delivery(ago(195), 10 * MIB, rate);
        drop(large);
        assert!(!delivery.late(Duration::ZERO));
    }

    #[test]
    fn broad_lookups_leave_query_workers_free() {
        for (workers, broad) in [(None, 4), (Some(32), 4), (Some(8), 2), (Some(2), 1)] {
            let pool = Arc::new(Replies::new(MIB, workers));
            let lookup = || Meter::new(pool.clone(), IpAddr::from([127, 0, 0, 1]));
            let mut running: Vec<_> = (0..broad).map(|_| lookup()).collect();
            for meter in &mut running {
                meter.charge(FREE_ROWS + 1, 0).unwrap();
                meter.charge(1, 0).unwrap();
            }
            assert!(
                lookup()
                    .charge(FREE_ROWS + 1, 0)
                    .unwrap_err()
                    .is::<HeavyQueryBusy>()
            );
            assert!(lookup().charge(CROWDED_ROWS + 1, 0).is_err());
            lookup().charge(CROWDED_ROWS, 0).unwrap();
            // Collecting is over, although the reply is still being sent.
            running[0].settle(FREE_REPLY).unwrap();
            lookup().charge(FREE_ROWS, 0).unwrap();
            lookup().charge(FREE_ROWS + 1, 0).unwrap();
        }
    }
}
