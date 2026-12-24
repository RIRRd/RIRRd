//! GraphQL resource keys and query-time policy evaluated on the pinned view.
use super::*;
use std::net::IpAddr;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct IpSpan {
    pub first: u128,
    pub last: u128,
    pub v6: bool,
    pub length: Option<u8>,
}

impl IpSpan {
    pub(crate) fn parse(value: &str) -> Result<Self> {
        let value = value.trim();
        let (address, length) = value
            .split_once('/')
            .map_or((value, None), |(address, length)| (address, Some(length)));
        let ip = address.parse::<IpAddr>()?;
        let (first, width, v6) = match ip {
            IpAddr::V4(address) => (u128::from(u32::from(address)), 32u8, false),
            IpAddr::V6(address) => (u128::from(address), 128u8, true),
        };
        let length = length.map(str::parse::<u8>).transpose()?.unwrap_or(width);
        ensure!(length <= width, "invalid IP prefix length");
        let mask = u128::MAX
            .checked_shr(128 - u32::from(width - length))
            .unwrap_or(0);
        ensure!(first & mask == 0, "non-network IP prefix");
        Ok(Self {
            first,
            last: first | mask,
            v6,
            length: Some(length),
        })
    }

    pub(crate) fn for_key(class: &str, key: &str) -> Option<Self> {
        match class {
            "route" | "route6" => Self::parse(key.rsplit_once("AS")?.0).ok(),
            "inet6num" => Self::parse(key).ok(),
            "inetnum" => {
                if let Some((first, last)) = key.split_once(" - ") {
                    let first = Self::parse(first).ok()?;
                    let last = Self::parse(last).ok()?;
                    Some(Self {
                        first: first.first,
                        last: last.last,
                        v6: false,
                        length: None,
                    })
                } else {
                    Self::parse(key).ok()
                }
            }
            _ => None,
        }
    }

    pub(crate) fn address(&self, value: u128) -> String {
        if self.v6 {
            Ipv6Addr::from(value).to_string()
        } else {
            Ipv4Addr::from(value as u32).to_string()
        }
    }
}

pub(crate) fn asn_range(class: &str, key: &str) -> Option<(u32, u32)> {
    let asn = match class {
        "as-block" => {
            let (first, last) = key.split_once(" - ")?;
            return Some((stored_asn(first).ok()?, stored_asn(last).ok()?));
        }
        "aut-num" => stored_asn(key).ok()?,
        "route" | "route6" => key.rsplit_once("AS")?.1.parse().ok()?,
        _ => return None,
    };
    Some((asn, asn))
}

impl Store {
    /// An unconfigured validator reports the ordinary IRRd default for an
    /// IRR route. A configured but expired validator has no usable verdict.
    pub(crate) fn graphql_rpki_status(
        &self,
        source: &str,
        class: &str,
        key: &str,
    ) -> Option<&'static str> {
        if !matches!(class, "route" | "route6") || !self.rpki_configured {
            return Some("not_found");
        }
        self.rpki_status(source, class, key)
    }

    pub(crate) fn route_preference_status(
        &self,
        source: &str,
        class: &str,
        key: &str,
    ) -> Result<&'static str> {
        if matches!(class, "route" | "route6")
            && let Some(pinned) = self.visibility().1
            && !pinned.preferred(source, class, key)?
        {
            return Ok("suppressed");
        }
        Ok("visible")
    }

    pub(crate) fn scope_filter_status(
        &self,
        source: &str,
        class: &str,
        key: &str,
    ) -> Result<&'static str> {
        let Some(policy) = &self.query_policy else {
            return Ok("in_scope");
        };
        policy.scope_status(source, class, key)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum IpRelation {
    Exact,
    Cover,
    Nearest,
    Contained,
    Any,
}

impl IpRelation {
    fn matches(self, query: IpSpan, actual: IpSpan) -> bool {
        if query.v6 != actual.v6 {
            return false;
        }
        let covers = actual.first <= query.first && actual.last >= query.last;
        let contained = actual.first >= query.first && actual.last <= query.last;
        match self {
            Self::Exact => covers && contained,
            Self::Cover => covers,
            Self::Nearest => covers && !contained,
            Self::Contained => contained && !covers,
            Self::Any => covers || contained,
        }
    }
}

pub(crate) enum TextSearch {
    Asn(u32),
    Name(String),
}

impl TextSearch {
    pub(crate) fn parse(text: &str) -> Self {
        let value = text.to_uppercase();
        if let Ok(asn) = stored_asn(&value) {
            return Self::Asn(asn);
        }
        Self::Name(value)
    }
}

#[derive(Default)]
pub(crate) struct Filters {
    pub asns: Option<Vec<u32>>,
    pub ip: Vec<(IpRelation, IpSpan)>,
    pub text: Option<TextSearch>,
    pub rpki: Option<Vec<String>>,
    pub preference: Option<Vec<String>>,
    pub scope: Option<Vec<String>>,
    pub offset: usize,
}

impl Filters {
    pub(crate) fn explicit_status(&self) -> bool {
        self.rpki.is_some() || self.scope.is_some() || self.preference.is_some()
    }

    pub(crate) fn active(&self) -> bool {
        self.explicit_status() || self.specific() || self.offset != 0
    }

    pub(crate) fn specific(&self) -> bool {
        self.text.is_some()
            || self.asns.is_some()
            || !self.ip.is_empty()
            || self.rpki.as_deref().is_some_and(
                |states| matches!(states, [state] if matches!(state.as_str(), "valid" | "invalid")),
            )
    }

    pub(crate) fn empty(&self) -> bool {
        self.asns.as_ref().is_some_and(Vec::is_empty)
            || [&self.rpki, &self.scope, &self.preference]
                .iter()
                .any(|v| v.as_ref().is_some_and(Vec::is_empty))
    }

    pub(super) fn nearest(&self) -> bool {
        self.ip
            .iter()
            .any(|(relation, _)| *relation == IpRelation::Nearest)
    }

    pub(super) fn indexed_ip(&self) -> bool {
        self.ip.iter().any(|(relation, _)| {
            matches!(
                relation,
                IpRelation::Exact | IpRelation::Cover | IpRelation::Nearest
            )
        })
    }

    pub(super) fn matches(
        &self,
        store: &Store,
        identity: Identity<'_>,
        records: &impl ObjectLookup,
        text_budget: &mut usize,
    ) -> Result<bool> {
        let (source, class, key) = identity;
        if let Some(asns) = &self.asns
            && !asn_range(class, key).is_some_and(|(first, _)| asns.contains(&first))
        {
            return Ok(false);
        }
        if !self.ip.is_empty()
            && !IpSpan::for_key(class, key).is_some_and(|actual| {
                self.ip
                    .iter()
                    .all(|(relation, query)| relation.matches(*query, actual))
            })
        {
            return Ok(false);
        }
        match &self.text {
            Some(TextSearch::Asn(asn))
                if !matches!(class, "aut-num" | "as-block")
                    || !asn_range(class, key)
                        .is_some_and(|(first, last)| (first..=last).contains(asn)) =>
            {
                return Ok(false);
            }
            Some(TextSearch::Name(name)) if name != key => {
                if !matches!(class, "person" | "role") {
                    return Ok(false);
                }
                let record = records.text_at(identity)?.context("missing contact")?;
                *text_budget = text_budget
                    .checked_sub(record.value().len())
                    .ok_or(QueryScanLimit)?;
                let attributes =
                    lookup_attributes(class, record.value()).map_err(anyhow::Error::msg)?;
                if !attributes
                    .person
                    .iter()
                    .chain(&attributes.role)
                    .any(|v| v.contains(name))
                {
                    return Ok(false);
                }
            }
            _ => {}
        }
        if !store.visibility().selected(
            source,
            class,
            key,
            self.scope.is_some(),
            self.preference.is_some(),
            self.rpki.is_some(),
        )? {
            return Ok(false);
        }
        if let Some(allowed) = &self.rpki
            && !store
                .graphql_rpki_status(source, class, key)
                .is_some_and(|status| allowed.iter().any(|s| s == status))
        {
            return Ok(false);
        }
        if let Some(allowed) = &self.scope {
            let status = store.scope_filter_status(source, class, key)?;
            if !allowed.iter().any(|value| value == status) {
                return Ok(false);
            }
        }
        if let Some(allowed) = &self.preference {
            let status = store.route_preference_status(source, class, key)?;
            if !allowed.iter().any(|value| value == status) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub(super) fn candidates(
        &self,
        store: &Store,
        read: &ReadTransaction,
        sources: &[String],
        classes: &[String],
        work: &std::cell::Cell<usize>,
        visit: &mut dyn FnMut(&str, &str, &str) -> Result<bool>,
    ) -> Result<()> {
        let index = Index {
            store,
            read,
            classes,
            work,
            names: store.name_search(),
        };
        for source in sources {
            let done = if !self.ip.is_empty() {
                // Drive the narrowest address relation. Every relation is
                // still applied to the resulting source/class/key.
                let &(relation, span) = self
                    .ip
                    .iter()
                    .min_by_key(|(relation, _)| match relation {
                        IpRelation::Exact => 0,
                        IpRelation::Cover | IpRelation::Nearest => 1,
                        IpRelation::Contained => 2,
                        IpRelation::Any => 3,
                    })
                    .unwrap();
                index.ip(source, relation, span, visit)?
            } else if let Some(asns) = &self.asns {
                index.asns(source, asns, false, visit)?
            } else if let Some(text) = &self.text {
                match text {
                    TextSearch::Asn(asn) => index.asns(source, &[*asn], true, visit)?,
                    TextSearch::Name(value) => index.name(source, value, visit)?,
                }
            } else {
                let routes_only = self
                    .rpki
                    .as_ref()
                    .is_some_and(|s| !s.iter().any(|v| v == "not_found"));
                index.rows(source, routes_only, visit)?
            };
            if done {
                break;
            }
        }
        Ok(())
    }
}

type Visitor<'a> = dyn FnMut(&str, &str, &str) -> Result<bool> + 'a;

/// Index walks never decode rejected RPSL text. Seeks and skipped index
/// entries also consume the operation work budget.
struct Index<'a> {
    store: &'a Store,
    read: &'a ReadTransaction,
    classes: &'a [String],
    work: &'a std::cell::Cell<usize>,
    names: names::Search<'a>,
}

impl Index<'_> {
    fn charge(&self) -> Result<()> {
        super::queries::charge_work(self.work)
    }

    fn selected(&self, class: &str) -> bool {
        self.classes.is_empty() || self.classes.iter().any(|c| c == class)
    }

    fn rows(&self, source: &str, routes_only: bool, visit: &mut Visitor<'_>) -> Result<bool> {
        let records = self.store.objects_table(self.read)?;
        let classes: Vec<&str> = if routes_only {
            ["route", "route6"]
                .into_iter()
                .filter(|c| self.selected(c))
                .collect()
        } else if self.classes.is_empty() {
            vec![""]
        } else {
            self.classes.iter().map(String::as_str).collect()
        };
        for class in classes {
            self.charge()?;
            let end_source = format!("{source}\0");
            let end_class = format!("{class}\0");
            let upper = if class.is_empty() {
                (end_source.as_str(), "", "")
            } else {
                (source, end_class.as_str(), "")
            };
            for row in records.range((source, class, "")..upper)? {
                let (identity, _) = row?;
                let (source, class, key) = identity.value();
                if visit(source, class, key)? {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    fn asns(
        &self,
        source: &str,
        numbers: &[u32],
        text: bool,
        visit: &mut Visitor<'_>,
    ) -> Result<bool> {
        let records = self.store.objects_table(self.read)?;
        let origins = self.store.origins_table(self.read)?;
        let blocks = self.store.blocks_table(self.read)?;
        for &asn in numbers {
            let name = format!("AS{asn}");
            self.charge()?;
            if self.selected("aut-num")
                && records.get((source, "aut-num", name.as_str()))?.is_some()
                && visit(source, "aut-num", &name)?
            {
                return Ok(true);
            }
            if self.selected("as-block") {
                // The first aligned block starts at the first ASN. Text
                // searches also include every block containing this ASN.
                let mut ranges = Vec::new();
                if text {
                    let mut above = Enclosing::new(RoutePrefix {
                        network: asn.into(),
                        width: 32,
                        length: 32,
                    });
                    while let Some((network, length)) = above.find(|network, length| {
                        self.charge()?;
                        blocks.last_block(source, network, length)
                    })? {
                        ranges.push((u32::try_from(network)?, length, length + 1));
                    }
                    // Widest first.
                    ranges.reverse();
                } else {
                    ranges.push((asn, 0, 33));
                }
                for (network, first, end) in ranges {
                    self.charge()?;
                    for row in blocks
                        .range((source, network, first, 0, "")..(source, network, end, 0, ""))?
                    {
                        if visit(source, "as-block", row?.0.value().4)? {
                            return Ok(true);
                        }
                    }
                }
            }
            if !text {
                for class in ["route", "route6"] {
                    if !self.selected(class) {
                        continue;
                    }
                    self.charge()?;
                    for prefix in origins.get((source, class, name.as_str()))? {
                        if visit(source, class, &format!("{}{name}", prefix?.value()))? {
                            return Ok(true);
                        }
                    }
                }
            }
        }
        Ok(false)
    }

    fn name(&self, source: &str, value: &str, visit: &mut Visitor<'_>) -> Result<bool> {
        let exact = self.store.exact_table(self.read)?;
        self.charge()?;
        for class in exact.get((source, value))? {
            if visit(source, class?.value(), value)? {
                return Ok(true);
            }
        }
        if !self.selected("person") && !self.selected("role") {
            return Ok(false);
        }
        let mut done = false;
        let sources = [source.to_owned()];
        self.store.search_contact_names(
            self.read,
            &self.names,
            &sources,
            value,
            &mut |source, class, key| {
                done = self.selected(class) && key != value && visit(source, class, key)?;
                Ok(done)
            },
        )?;
        Ok(done)
    }

    fn ip(
        &self,
        source: &str,
        relation: IpRelation,
        query: IpSpan,
        visit: &mut Visitor<'_>,
    ) -> Result<bool> {
        let prefix = RoutePrefix {
            network: query.first,
            width: if query.v6 { 128 } else { 32 },
            length: query.length.context("missing query prefix length")?,
        };
        let (class, allocation) = if query.v6 {
            ("route6", "inet6num")
        } else {
            ("route", "inetnum")
        };
        let routes = self
            .selected(class)
            .then(|| self.store.prefixes_table(self.read))
            .transpose()?;
        let allocations = self.selected(allocation);
        let v4 = (allocations && !query.v6)
            .then(|| self.store.inetnum_table(self.read))
            .transpose()?;
        let v6 = (allocations && query.v6)
            .then(|| self.store.objects_table(self.read))
            .transpose()?;
        if relation != IpRelation::Contained {
            let start = if relation == IpRelation::Exact {
                prefix.length
            } else {
                0
            };
            let (mut above, mut around) = (Enclosing::new(prefix), Enclosing::new(prefix));
            // An exact search ends below the first block that is shorter.
            let nearby = |found: Option<(u128, u8)>| found.filter(|(_, length)| *length >= start);
            let mut next_route = || match &routes {
                Some(table) => above
                    .find(|network, length| {
                        self.charge()?;
                        table.last_route(source, class, network, length)
                    })
                    .map(nearby),
                None => Ok(None),
            };
            let mut next_block = || match &v4 {
                Some(table) => around
                    .find(|network, length| {
                        self.charge()?;
                        table.last_block(source, network, length)
                    })
                    .map(nearby),
                None => Ok(None),
            };
            let mut allocated = match &v6 {
                Some(_) if relation == IpRelation::Exact => vec![prefix.length],
                Some(records) => {
                    self.charge()?;
                    inet6num_lengths(records, source, prefix)?
                }
                None => Vec::new(),
            };
            let (mut route, mut block) = (next_route()?, next_block()?);
            loop {
                let length_of = |found: Option<(u128, u8)>| found.map(|(_, length)| length);
                let Some(length) = length_of(route)
                    .max(length_of(block))
                    .max(allocated.last().copied())
                else {
                    break;
                };
                let network = prefix.network_at(length);
                if let Some(routes) = &routes
                    && length_of(route) == Some(length)
                {
                    self.charge()?;
                    let block = (network, length);
                    for row in routes.routes(source, class, block, block)? {
                        let key = route_key(class, network, length, row?.2)?;
                        if visit(source, class, &key)? {
                            return Ok(true);
                        }
                    }
                    route = next_route()?;
                }
                if let Some(v4) = &v4
                    && length_of(block) == Some(length)
                {
                    self.charge()?;
                    let net = u32::try_from(network)?;
                    for row in
                        v4.range((source, net, length, 0, "")..(source, net, length + 1, 0, ""))?
                    {
                        if visit(source, allocation, row?.0.value().4)? {
                            return Ok(true);
                        }
                    }
                    block = next_block()?;
                }
                if let Some(records) = &v6
                    && allocated.last() == Some(&length)
                {
                    self.charge()?;
                    allocated.pop();
                    let key = inet6num_key(network, length);
                    if records.get((source, allocation, key.as_str()))?.is_some()
                        && visit(source, allocation, &key)?
                    {
                        return Ok(true);
                    }
                }
            }
        }
        if matches!(relation, IpRelation::Contained | IpRelation::Any) {
            if let Some(routes) = &routes {
                self.charge()?;
                let (first, last) = ((query.first, 0), (query.last, prefix.width));
                for row in routes.routes(source, class, first, last)? {
                    let (network, length, origin) = row?;
                    let key = route_key(class, network, length, origin)?;
                    if visit(source, class, &key)? {
                        return Ok(true);
                    }
                }
            }
            if let Some(v4) = &v4 {
                self.charge()?;
                let first = u32::try_from(query.first)?;
                let last = u32::try_from(query.last)?;
                for row in v4.range((source, first, 0, 0, "")..(source, last, 33, 0, ""))? {
                    if visit(source, allocation, row?.0.value().4)? {
                        return Ok(true);
                    }
                }
            } else if let Some(records) = &v6 {
                // IPv6 allocations are canonical CIDR primary keys. Narrow
                // to complete non-zero leading hextets, before any possible
                // zero compression. Recheck the exact endpoints numerically.
                let mut start = String::new();
                for segment in Ipv6Addr::from(query.first)
                    .segments()
                    .into_iter()
                    .take(usize::from(prefix.length / 16).min(7))
                    .take_while(|part| *part != 0)
                {
                    start.push_str(&format!("{segment:X}:"));
                }
                self.charge()?;
                for row in records.range((source, allocation, start.as_str())..)? {
                    self.charge()?;
                    let (id, _) = row?;
                    let (s, c, key) = id.value();
                    if s != source || c != allocation || !key.starts_with(&start) {
                        break;
                    }
                    if visit(s, c, key)? {
                        return Ok(true);
                    }
                }
            }
        }
        Ok(false)
    }
}
