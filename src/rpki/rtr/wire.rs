//! Wire encoding is independent of the size of a full validation run.
//! Buffer complete PDUs, do not construct a second copy of the VRP set.

use super::{Intervals, Patch, Publication, Views, Vrp};
use std::{
    io,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncWrite, AsyncWriteExt},
    time::timeout,
};

const CHUNK: usize = 32 * 1024;
const WRITE_LIMIT: Duration = Duration::from_secs(10);
// Few transfer slots exist, so a slow peer must still sustain a minimum rate.
const TRANSFER_BASE: Duration = Duration::from_secs(60);
const MIN_RATE: usize = 64 * 1024;
pub(super) const MAX_PROVIDERS: usize = (65_535 - 12) / 4;

fn header(bytes: &mut Vec<u8>, version: u8, kind: u8, field: u16, len: u32) {
    bytes.extend([version, kind]);
    bytes.extend(field.to_be_bytes());
    bytes.extend(len.to_be_bytes());
}

pub(super) fn error(version: u8, code: u16, pdu: &[u8], message: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(16 + pdu.len() + message.len());
    let pdu_len = pdu.len() as u32;
    let message_len = message.len() as u32;
    header(&mut bytes, version, 10, code, 16 + pdu_len + message_len);
    bytes.extend(pdu_len.to_be_bytes());
    bytes.extend(pdu);
    bytes.extend(message_len.to_be_bytes());
    bytes.extend(message.as_bytes());
    bytes
}

pub(super) fn notify(version: u8, session: u16, serial: u32) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(12);
    header(&mut bytes, version, 0, session, 12);
    bytes.extend(serial.to_be_bytes());
    bytes
}

pub(super) async fn write(out: &mut (impl AsyncWrite + Unpin), bytes: &[u8]) -> io::Result<()> {
    timeout(WRITE_LIMIT, out.write_all(bytes)).await?
}

fn prefix(bytes: &mut Vec<u8>, version: u8, vrp: &Vrp, announce: bool) {
    let p = vrp.prefix;
    let (kind, length) = if p.v6 { (6, 32) } else { (4, 20) };
    header(bytes, version, kind, 0, length);
    bytes.extend([u8::from(announce), p.len, vrp.max_len, 0]);
    if p.v6 {
        bytes.extend(p.net.to_be_bytes());
    } else {
        bytes.extend((p.net as u32).to_be_bytes());
    }
    bytes.extend(vrp.asn.to_be_bytes());
}

fn aspa(bytes: &mut Vec<u8>, customer: u32, providers: Option<&Vec<u32>>) {
    let field = if providers.is_some() { 0x0100 } else { 0 };
    let list = providers.map_or(&[][..], Vec::as_slice);
    header(bytes, 2, 11, field, 12 + 4 * list.len() as u32);
    bytes.extend(customer.to_be_bytes());
    for provider in list {
        bytes.extend(provider.to_be_bytes());
    }
}

pub(super) enum Response<'a> {
    Full,
    Delta(&'a Patch),
    Unchanged,
}

impl Response<'_> {
    pub(super) fn limit(&self, view: &Publication) -> Duration {
        let bytes = match self {
            Self::Full => {
                let ipv6 = view.rows.len() - view.ipv4_end;
                view.ipv4_end * 20
                    + ipv6 * 32
                    + view.aspas.values().map(|p| 12 + 4 * p.len()).sum::<usize>()
            }
            Self::Delta(patch) => {
                patch.prefixes.len() * 32
                    + patch
                        .providers
                        .keys()
                        .map(|c| 12 + 4 * view.aspas.get(c).map_or(0, Vec::len))
                        .sum::<usize>()
            }
            Self::Unchanged => 0,
        };
        TRANSFER_BASE + Duration::from_secs((bytes / MIN_RATE) as u64)
    }
}

pub(super) struct Transfer<'a> {
    pub version: u8,
    pub intervals: Intervals,
    pub view: &'a Publication,
    pub views: &'a Views,
}

impl Transfer<'_> {
    async fn flush(
        &self,
        out: &mut (impl AsyncWrite + Unpin),
        bytes: &mut Vec<u8>,
    ) -> io::Result<()> {
        // A reader can complete a pinned serial while newer serials become
        // available, but cannot outlive the age limit or an invalidated session.
        if !self.view.usable()
            || !self
                .views
                .borrow()
                .as_ref()
                .is_some_and(|v| v.seed == self.view.seed)
        {
            return Err(io::Error::other("RTR publication expired or invalidated"));
        }
        write(out, bytes).await?;
        bytes.clear();
        Ok(())
    }

    pub async fn send(
        &self,
        out: &mut (impl AsyncWrite + Unpin),
        response: Response<'_>,
    ) -> io::Result<()> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let limit = self.view.deadlines.limit.max(0) as u64;
        let left = Duration::from_secs(limit).saturating_sub(now);
        let left = left.min(response.limit(self.view));
        timeout(left, self.stream(out, response)).await?
    }

    async fn stream(
        &self,
        out: &mut (impl AsyncWrite + Unpin),
        response: Response<'_>,
    ) -> io::Result<()> {
        let view = self.view;
        let version = self.version;
        let session = view.session(version);
        let mut bytes = Vec::with_capacity(CHUNK + 32);
        header(&mut bytes, version, 3, session, 8);
        match response {
            Response::Full => {
                let (ipv4, ipv6) = view.rows.split_at(view.ipv4_end);
                for family in [ipv4, ipv6] {
                    for vrp in family.iter().rev() {
                        prefix(&mut bytes, version, vrp, true);
                        if bytes.len() >= CHUNK {
                            self.flush(out, &mut bytes).await?;
                        }
                    }
                }
                if version == 2 {
                    for (customer, providers) in &view.aspas {
                        aspa(&mut bytes, *customer, Some(providers));
                        if bytes.len() >= CHUNK {
                            self.flush(out, &mut bytes).await?;
                        }
                    }
                }
            }
            Response::Delta(changes) => {
                for v6 in [false, true] {
                    let adds = changes.prefixes.iter().rev().filter(|(_, add)| **add);
                    let removals = changes.prefixes.iter().filter(|(_, add)| !**add);
                    for (vrp, add) in adds.chain(removals) {
                        if vrp.prefix.v6 == v6 {
                            prefix(&mut bytes, version, vrp, *add);
                            if bytes.len() >= CHUNK {
                                self.flush(out, &mut bytes).await?;
                            }
                        }
                    }
                }
                if version == 2 {
                    for announce in [true, false] {
                        for customer in changes.providers.keys() {
                            let providers = view.aspas.get(customer);
                            if providers.is_some() == announce {
                                aspa(&mut bytes, *customer, providers);
                                if bytes.len() >= CHUNK {
                                    self.flush(out, &mut bytes).await?;
                                }
                            }
                        }
                    }
                }
            }
            Response::Unchanged => {}
        }
        // A blocked body write may have outlived its publication. Recheck
        // the deadline and session before queueing End of Data separately.
        self.flush(out, &mut bytes).await?;
        header(
            &mut bytes,
            version,
            7,
            session,
            if version == 0 { 12 } else { 24 },
        );
        bytes.extend(view.serial.to_be_bytes());
        if version > 0 {
            let left = view.deadlines.limit.saturating_sub(crate::rpki::now());
            let timers = self.intervals.remaining(left);
            bytes.extend(timers.refresh.to_be_bytes());
            bytes.extend(timers.retry.to_be_bytes());
            bytes.extend(timers.expire.to_be_bytes());
        }
        self.flush(out, &mut bytes).await
    }
}
