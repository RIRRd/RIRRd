//! Admission policy for new and modified authoritative route objects.

use std::collections::HashSet;

use anyhow::{Result, ensure};

use crate::{config::Config, scope::Scope};

#[derive(Default)]
pub struct RoutePolicy {
    scope: Option<Scope>,
    scope_exempt: HashSet<String>,
    rpki_sources: HashSet<String>,
}

impl RoutePolicy {
    pub fn load(config: &Config) -> Result<Self> {
        let (scope, scope_exempt) = match &config.authoritative_scope {
            Some(config) => (
                Some(Scope::compile(&config.prefixes, &config.asns)?),
                config.exempt_sources.clone(),
            ),
            None => (None, HashSet::new()),
        };
        Ok(Self {
            scope,
            scope_exempt,
            rpki_sources: config.authoritative_rpki_sources.clone(),
        })
    }

    pub(crate) fn in_scope(&self, source: &str, prefix: &str, origin: u32) -> Result<bool> {
        if let Some(scope) = &self.scope
            && !self.scope_exempt.contains(source)
        {
            return Ok(!scope.rejects_route(prefix, origin)?);
        }
        Ok(true)
    }

    pub(crate) fn requires_rpki(&self, source: &str) -> bool {
        self.rpki_sources.contains(source)
    }

    pub fn validate(
        &self,
        source: &str,
        prefix: &str,
        origin: u32,
        view: Option<&crate::rpki::Snapshot>,
    ) -> Result<()> {
        ensure!(
            self.in_scope(source, prefix, origin)?,
            "route is outside the authoritative scope policy"
        );
        if self.requires_rpki(source) {
            let status = view
                .filter(|v| v.current())
                .and_then(|v| v.status(prefix, origin));
            match status {
                Some("valid" | "not_found") => (),
                Some("invalid") => {
                    anyhow::bail!("route conflicts with the authoritative RPKI policy")
                }
                _ => anyhow::bail!("authoritative RPKI validation unavailable"),
            }
        }
        Ok(())
    }
}
