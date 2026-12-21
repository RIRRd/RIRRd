//! Record the RRDP/rsync association advertised by each CA alongside the
//! validator's publication-point callbacks. Host names need not be the same.
//! Also keep each ASPA object, whose providers the snapshot merges per customer.
use routinator::{
    Failed,
    engine::{CaCert, ProcessPubPoint, ProcessRun},
    payload::ValidationReport,
    rpki::{
        repository::{
            aspa::AsProviderAttestation,
            cert::{Cert, ResourceCert},
            roa::RouteOriginAttestation,
            tal::{Tal, TalInfo, TalUri},
            x509::{Time, Validity},
        },
        uri::{Https, Rsync},
    },
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex},
};

// Match the validator's HTTPS URI equality. Only the authority is case
// insensitive, so two distinct notification paths must stay distinct.
pub(super) type NotificationKey = (String, String);
pub(super) fn notification_key(uri: &Https) -> NotificationKey {
    (
        uri.canonical_authority().into_owned(),
        uri.path().to_owned(),
    )
}
pub(super) type Associations = Mutex<BTreeSet<(String, Option<NotificationKey>)>>;
/// One accepted object with its own signer and lifetime.
pub(super) struct Aspa {
    pub providers: Vec<u32>,
    pub tal: Arc<TalInfo>,
    pub expires: i64,
}
pub(super) type Customers = Mutex<BTreeMap<u32, Vec<Aspa>>>;
#[derive(Default)]
pub(super) struct Tables {
    pub associations: Associations,
    pub aspas: Customers,
}
pub(super) struct Audit<'a>(pub &'a ValidationReport, pub &'a Tables);
// The validity fields mirror the library's own publication-point processor.
pub(super) struct Point<'a, P> {
    inner: P,
    tables: &'a Tables,
    validity: Validity,
    stale: Time,
    aspas: Vec<(u32, Aspa)>,
}
fn record(table: &Associations, cert: &CaCert) -> Result<(), Failed> {
    let module = cert.ca_repository().canonical_module().into_owned();
    let notification = cert.rpki_notify().map(notification_key);
    table
        .lock()
        .map_err(|_| Failed)?
        .insert((module, notification));
    Ok(())
}
impl<'a> ProcessRun for Audit<'a> {
    type PubPoint = Point<'a, <&'a ValidationReport as ProcessRun>::PubPoint>;
    fn process_ta(
        &self,
        tal: &Tal,
        uri: &TalUri,
        cert: &CaCert,
        n: usize,
    ) -> Result<Option<Self::PubPoint>, Failed> {
        record(&self.1.associations, cert)?;
        let validity = cert.cert().validity();
        Ok(self.0.process_ta(tal, uri, cert, n)?.map(|inner| Point {
            inner,
            tables: self.1,
            validity,
            stale: validity.not_after(),
            aspas: Vec::new(),
        }))
    }
}
impl<P: ProcessPubPoint> ProcessPubPoint for Point<'_, P> {
    fn repository_index(&mut self, index: usize) {
        self.inner.repository_index(index)
    }
    fn point_validity(&mut self, manifest: Validity, stale: Time) {
        self.validity = self.validity.trim(manifest);
        self.stale = self.stale.min(stale);
        self.inner.point_validity(manifest, stale)
    }
    fn want(&self, uri: &Rsync) -> Result<bool, Failed> {
        self.inner.want(uri)
    }
    fn process_ca(&mut self, uri: &Rsync, cert: &CaCert) -> Result<Option<Self>, Failed> {
        record(&self.tables.associations, cert)?;
        let validity = cert.cert().validity();
        Ok(self.inner.process_ca(uri, cert)?.map(|inner| Self {
            inner,
            tables: self.tables,
            validity: self.validity.trim(validity),
            stale: self.stale.min(validity.not_after()),
            aspas: Vec::new(),
        }))
    }
    fn process_roa(
        &mut self,
        uri: &Rsync,
        cert: ResourceCert,
        body: RouteOriginAttestation,
    ) -> Result<(), Failed> {
        self.inner.process_roa(uri, cert, body)
    }
    fn process_aspa(
        &mut self,
        uri: &Rsync,
        cert: ResourceCert,
        body: AsProviderAttestation,
    ) -> Result<(), Failed> {
        let end = cert.validity().trim(self.validity).not_after();
        let providers = body.provider_as_set().iter().map(|n| n.into_u32());
        let aspa = Aspa {
            providers: providers.collect(),
            tal: cert.tal().clone(),
            expires: end.min(self.stale).timestamp(),
        };
        self.aspas.push((body.customer_as().into_u32(), aspa));
        self.inner.process_aspa(uri, cert, body)
    }
    fn process_router_cert(&mut self, uri: &Rsync, cert: Cert, ca: &CaCert) -> Result<(), Failed> {
        self.inner.process_router_cert(uri, cert, ca)
    }
    fn restart(&mut self) -> Result<(), Failed> {
        self.aspas.clear();
        self.inner.restart()
    }
    fn commit(self) {
        // A poisoned table fails the run when the collector unwraps it.
        if let Ok(mut table) = self.tables.aspas.lock() {
            for (customer, aspa) in self.aspas {
                table.entry(customer).or_default().push(aspa);
            }
        }
        self.inner.commit()
    }
    fn cancel(self, ca: &CaCert) {
        self.inner.cancel(ca)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Accept;
    impl ProcessPubPoint for Accept {
        fn want(&self, _: &Rsync) -> Result<bool, Failed> {
            Ok(true)
        }
        fn process_ca(&mut self, _: &Rsync, _: &CaCert) -> Result<Option<Self>, Failed> {
            Ok(None)
        }
        fn restart(&mut self) -> Result<(), Failed> {
            Ok(())
        }
        fn commit(self) {}
        fn cancel(self, _: &CaCert) {}
    }

    #[test]
    fn only_committed_aspas_reach_the_table_with_the_narrowest_validity() {
        let tables = Tables::default();
        let (start, end) = (
            Time::utc(2026, 1, 1, 0, 0, 0),
            Time::utc(2027, 1, 1, 0, 0, 0),
        );
        let point = || Point {
            inner: Accept,
            tables: &tables,
            validity: Validity::new(start, end),
            stale: end,
            aspas: Vec::new(),
        };
        let aspa = |providers: &[u32]| {
            let tal = TalInfo::from_name("test".into()).into_arc();
            let providers = providers.to_vec();
            (
                64496,
                Aspa {
                    providers,
                    tal,
                    expires: 1,
                },
            )
        };
        let mut first = point();
        let manifest = Time::utc(2026, 6, 1, 0, 0, 0);
        let stale = Time::utc(2026, 3, 1, 0, 0, 0);
        first.point_validity(Validity::new(start, manifest), stale);
        assert_eq!(first.validity.not_after(), manifest);
        assert_eq!(first.stale, stale);
        first.aspas.push(aspa(&[1]));
        assert!(first.restart().is_ok());
        first.aspas.push(aspa(&[2]));
        first.commit();
        let mut dropped = point();
        dropped.aspas.push(aspa(&[3]));
        drop(dropped); // A cancelled point never commits.
        let table = tables.aspas.into_inner().unwrap();
        assert_eq!(table[&64496].len(), 1);
        assert_eq!(table[&64496][0].providers, [2]);
    }
}
