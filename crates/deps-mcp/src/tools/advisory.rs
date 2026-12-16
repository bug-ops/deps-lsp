//! `explain_advisory`.

use deps_core::osv::{AdvisoryLookup, OsvId, VulnSeverity};
use rmcp::schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::failure::{Failure, FailureKind};
use crate::server::State;
use crate::tools::bounded;

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct Input {
    /// An OSV.dev advisory id, e.g. a GHSA, CVE or RUSTSEC id.
    id: String,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub(crate) struct Output {
    id: String,
    modified: String,
    /// When set, OSV.dev has withdrawn the advisory and it no longer applies.
    #[serde(skip_serializing_if = "Option::is_none")]
    withdrawn: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    summary: Option<String>,
    aliases: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cvss: Option<String>,
    osv_url: String,
    affected: Vec<Affected>,
    /// Affected entries of ecosystems this server does not support.
    unsupported_affected: usize,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
struct Affected {
    ecosystem: &'static str,
    name: String,
    severity: Severity,
    fixed: Vec<String>,
}

#[derive(Debug, Clone, Copy, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(rename_all = "snake_case")]
enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Unknown,
    Malicious,
    Informational,
}

impl From<VulnSeverity> for Severity {
    fn from(severity: VulnSeverity) -> Self {
        match severity {
            VulnSeverity::Critical => Self::Critical,
            VulnSeverity::High => Self::High,
            VulnSeverity::Medium => Self::Medium,
            VulnSeverity::Low => Self::Low,
            VulnSeverity::Malicious => Self::Malicious,
            VulnSeverity::Informational => Self::Informational,
            _ => Self::Unknown,
        }
    }
}

pub(crate) async fn explain(state: &State, input: Input) -> Result<Output, Failure> {
    bounded(&input.id)?;
    let id = OsvId::parse(&input.id)
        .ok_or_else(|| Failure::invalid_input("not a well-formed advisory id"))?;
    let unavailable = || {
        Failure::new(
            FailureKind::AdvisoryUnavailable,
            "the advisory could not be fetched from OSV.dev",
        )
    };
    if !state.policy.network.mode().is_online() {
        return Err(unavailable());
    }
    let lookup = state
        .handles
        .osv()
        .advisory_record(&id, state.policy.cache.fetch_timeout.as_duration())
        .await;
    let record = match lookup {
        AdvisoryLookup::Found(record) => record,
        AdvisoryLookup::NotFound => {
            return Err(Failure::new(
                FailureKind::AdvisoryNotFound,
                "OSV.dev has no advisory with this id",
            ));
        }
        AdvisoryLookup::Unavailable => return Err(unavailable()),
    };
    Ok(Output {
        id: record.id.as_str().to_string(),
        modified: record.modified.clone(),
        withdrawn: record.withdrawn.clone(),
        summary: record.summary.clone(),
        aliases: record.aliases.iter().map(ToString::to_string).collect(),
        cvss: record.cvss_vector.clone(),
        osv_url: record.url.clone(),
        affected: record
            .affected
            .iter()
            .map(|package| Affected {
                ecosystem: package.ecosystem.as_str(),
                name: package.name.clone(),
                severity: package.severity.into(),
                fixed: package.fixed.iter().map(ToString::to_string).collect(),
            })
            .collect(),
        unsupported_affected: record.unsupported_affected,
    })
}
