//! One advisory looked up by id, independent of any scanned dependency.

use std::sync::Arc;
use std::time::Duration;

use super::types::OsvVulnRecord;
use super::{OsvEcosystem, OsvId, OsvPackageName, OsvVersion, QUERY_CACHE_TTL, VulnSeverity};
use crate::redact::sanitize_invisible;

/// Whether a cached record of this age may still be served to an advisory lookup.
pub(super) fn is_fresh(age: Duration) -> bool {
    age < QUERY_CACHE_TTL
}

/// The answer of [`OsvClient::advisory_record`](super::OsvClient::advisory_record).
#[derive(Debug, Clone)]
pub enum AdvisoryLookup {
    /// The record exists.
    Found(Arc<AdvisoryRecord>),
    /// OSV has no record under this id.
    NotFound,
    /// The record could not be fetched: a failure, a timeout or offline mode.
    Unavailable,
}

/// An advisory with every package it affects. Every text field is stripped of invisible and
/// control characters.
///
/// # Examples
///
/// ```
/// use deps_core::osv::AdvisoryRecord;
///
/// fn headline(record: &AdvisoryRecord) -> String {
///     let state = if record.withdrawn.is_some() { "withdrawn" } else { "standing" };
///     format!("{} ({state})", record.id.as_str())
/// }
/// ```
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdvisoryRecord {
    /// The record's own id, which may differ from the queried one when that was an alias.
    pub id: OsvId,
    /// RFC3339 last-modified timestamp.
    pub modified: String,
    /// One-line summary, when OSV has one.
    pub summary: Option<String>,
    /// RFC3339 time the record was withdrawn, when it was: it no longer stands.
    pub withdrawn: Option<String>,
    /// Alternate identifiers.
    pub aliases: Vec<String>,
    /// Raw CVSS vector, when the record has one.
    pub cvss_vector: Option<String>,
    /// The record's page on osv.dev.
    pub url: String,
    /// Affected packages of the ecosystems this workspace supports, in record order.
    pub affected: Vec<AffectedPackage>,
    /// How many `affected[]` entries named an unsupported ecosystem or no package.
    pub unsupported_affected: usize,
}

/// One package an advisory affects.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AffectedPackage {
    /// The OSV ecosystem.
    pub ecosystem: OsvEcosystem,
    /// The package name, in OSV's spelling.
    pub name: String,
    /// Severity derived from the entries of this package.
    pub severity: VulnSeverity,
    /// Versions that fix it, ascending; empty when OSV records no fix.
    pub fixed: Vec<OsvVersion>,
}

impl AdvisoryRecord {
    /// `None` when `record` answers for neither `queried` nor an alias of it, or its id is
    /// malformed.
    pub(super) fn from_record(queried: &OsvId, record: &OsvVulnRecord) -> Option<Self> {
        let id = OsvId::parse(&record.id)?;
        if id != *queried && !record.aliases.iter().any(|alias| alias == queried.as_str()) {
            return None;
        }

        let mut packages: Vec<(OsvEcosystem, OsvPackageName)> = Vec::new();
        let mut unsupported_affected = 0;
        for entry in &record.affected {
            let package = entry.package.as_ref().and_then(|package| {
                let ecosystem = OsvEcosystem::from_wire(&package.ecosystem)?;
                Some((ecosystem, OsvPackageName::new(&package.name).ok()?))
            });
            match package {
                Some(package) if !packages.contains(&package) => packages.push(package),
                Some(_) => {}
                None => unsupported_affected += 1,
            }
        }

        let affected = packages
            .into_iter()
            .filter_map(|(ecosystem, name)| {
                let advisory = record.clone().into_advisory(&name, ecosystem)?;
                Some(AffectedPackage {
                    ecosystem,
                    name: sanitize_invisible(name.as_str()).into_owned(),
                    severity: advisory.severity,
                    fixed: advisory
                        .fixed_versions
                        .iter()
                        .map(|version| {
                            OsvVersion::new(sanitize_invisible(version.as_str()).into_owned())
                        })
                        .collect(),
                })
            })
            .collect();
        let cvss_vector = record.cvss_vector();

        Some(Self {
            url: id.osv_url(),
            id,
            modified: sanitize_invisible(&record.modified).into_owned(),
            withdrawn: record
                .withdrawn
                .as_deref()
                .map(|at| sanitize_invisible(at).into_owned()),
            summary: record
                .summary
                .as_deref()
                .map(|summary| sanitize_invisible(summary).into_owned()),
            aliases: record
                .aliases
                .iter()
                .map(|alias| sanitize_invisible(alias).into_owned())
                .collect(),
            cvss_vector: cvss_vector.map(|vector| sanitize_invisible(&vector).into_owned()),
            affected,
            unsupported_affected,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cached_record_expires_after_six_hours() {
        assert!(is_fresh(Duration::from_hours(6) - Duration::from_secs(1)));
        assert!(!is_fresh(Duration::from_hours(6)));
    }
}
