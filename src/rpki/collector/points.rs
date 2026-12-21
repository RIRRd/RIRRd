//! Record the RRDP/rsync association advertised by each CA alongside the
//! validator's publication-point callbacks. Host names need not be the same.
use routinator::{
    Failed,
    engine::{CaCert, ProcessPubPoint, ProcessRun},
    payload::ValidationReport,
    rpki::{
        repository::{
            aspa::AsProviderAttestation,
            cert::{Cert, ResourceCert},
            roa::RouteOriginAttestation,
            tal::{Tal, TalUri},
            x509::{Time, Validity},
        },
        uri::{Https, Rsync},
    },
};
use std::{collections::BTreeSet, sync::Mutex};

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
pub(super) struct Audit<'a>(pub &'a ValidationReport, pub &'a Associations);
pub(super) struct Point<'a, P>(P, &'a Associations);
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
        record(self.1, cert)?;
        Ok(self
            .0
            .process_ta(tal, uri, cert, n)?
            .map(|inner| Point(inner, self.1)))
    }
}
impl<P: ProcessPubPoint> ProcessPubPoint for Point<'_, P> {
    fn repository_index(&mut self, index: usize) {
        self.0.repository_index(index)
    }
    fn point_validity(&mut self, manifest: Validity, stale: Time) {
        self.0.point_validity(manifest, stale)
    }
    fn want(&self, uri: &Rsync) -> Result<bool, Failed> {
        self.0.want(uri)
    }
    fn process_ca(&mut self, uri: &Rsync, cert: &CaCert) -> Result<Option<Self>, Failed> {
        record(self.1, cert)?;
        Ok(self.0.process_ca(uri, cert)?.map(|next| Self(next, self.1)))
    }
    fn process_roa(
        &mut self,
        uri: &Rsync,
        cert: ResourceCert,
        body: RouteOriginAttestation,
    ) -> Result<(), Failed> {
        self.0.process_roa(uri, cert, body)
    }
    fn process_aspa(
        &mut self,
        uri: &Rsync,
        cert: ResourceCert,
        body: AsProviderAttestation,
    ) -> Result<(), Failed> {
        self.0.process_aspa(uri, cert, body)
    }
    fn process_router_cert(&mut self, uri: &Rsync, cert: Cert, ca: &CaCert) -> Result<(), Failed> {
        self.0.process_router_cert(uri, cert, ca)
    }
    fn restart(&mut self) -> Result<(), Failed> {
        self.0.restart()
    }
    fn commit(self) {
        self.0.commit()
    }
    fn cancel(self, ca: &CaCert) {
        self.0.cancel(ca)
    }
}
