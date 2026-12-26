//! One module per tool: its input, output and logic.

pub(crate) mod advisory;
pub(crate) mod check;
pub(crate) mod docs;
mod operator;
mod private;
pub(crate) mod resolve;
pub(crate) mod suggest;
#[cfg(all(test, feature = "test-util", feature = "cargo"))]
mod tests;

use std::collections::HashMap;
use std::sync::Arc;

use deps_core::lsp_helpers::{LookupMiss, PackageVersions};
use deps_core::operator_routing::OperatorSetting;
use deps_core::osv::GoIndexNotice;
use deps_core::parser::DependencySource;
use deps_core::{Ecosystem, EcosystemId, PackageKey, PublishTimeDemand, SelectionContext};
use deps_engine::classify::fetch::{FetchGossip, fetch_latest_versions_parallel};
use rmcp::schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::failure::{Failure, FailureKind};
use crate::server::State;

// ASSUMPTION: the Deno identity of a JSR package is `@scope/name`; the manifest's `jsr:`
// scheme is added on input and removed from dependency names. `npm:` names keep theirs.
const JSR_SCHEME: &str = "jsr:";

/// The manifest spelling of a package identity given by a client.
pub(crate) fn manifest_name(ecosystem: EcosystemId, identity: String) -> String {
    match ecosystem {
        EcosystemId::Deno if !identity.contains(':') => format!("{JSR_SCHEME}{identity}"),
        _ => identity,
    }
}

/// The package identity of a manifest dependency name.
pub(crate) fn identity_name(ecosystem: EcosystemId, name: &str) -> &str {
    match ecosystem {
        EcosystemId::Deno => name.strip_prefix(JSR_SCHEME).unwrap_or(name),
        _ => name,
    }
}

/// Something a call did not cover, so that a clean answer is not read as a complete one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum CoverageNotice {
    /// The operator's OSV.dev endpoint gave no Go modules index, so `+incompatible` Go modules
    /// were not looked up under their published spellings.
    GoModuleIndexUnavailable,
    /// An operator setting may send the manifest's packages to another source, so they were not
    /// checked against public registries.
    OperatorRouting {
        /// The variable or kind of file responsible, never its value.
        #[serde(serialize_with = "as_text")]
        #[schemars(with = "String")]
        setting: OperatorSetting,
    },
    /// A file or include that may name a package index was not read, and packages were looked
    /// up publicly as if it named none.
    IndexSourceUnread {
        /// The include or file, credentials redacted and paths kept inside the workspace.
        source: String,
    },
    /// More of those were not read than are listed.
    IndexSourcesOmitted { count: usize },
}

fn as_text<S: Serializer>(setting: &OperatorSetting, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_str(setting)
}

impl From<GoIndexNotice> for CoverageNotice {
    fn from(_: GoIndexNotice) -> Self {
        Self::GoModuleIndexUnavailable
    }
}

/// One package's published versions.
pub(crate) struct Listing {
    pub(crate) versions: PackageVersions,
    pub(crate) deprecation: Option<String>,
}

/// Asks the registry `source` routes to for the versions of `key`.
pub(crate) async fn list_versions(
    state: &State,
    ecosystem: &dyn Ecosystem,
    key: PackageKey,
    source: &DependencySource,
) -> Result<Listing, Failure> {
    let normalized = key.normalized().clone();
    let mut fetched = fetch_latest_versions_parallel(
        ecosystem.ecosystem_id(),
        Arc::clone(&ecosystem.registry()),
        vec![(key, source.clone())],
        &HashMap::new(),
        None,
        state.policy.freshness.to_freshness(),
        PublishTimeDemand::NotRequired,
        state.policy.cache.fetch_timeout,
        state.policy.cache.max_concurrent_fetches,
        &SelectionContext::none(),
        FetchGossip::default(),
    )
    .await;
    let Some(versions) = fetched.versions.remove(&normalized) else {
        return Err(match fetched.lookup_misses.get(&normalized) {
            Some(LookupMiss::NotFound | LookupMiss::NoComparableVersions) => Failure::new(
                FailureKind::PackageNotFound,
                "the registry has no such package",
            ),
            _ => registry_unavailable(),
        });
    };
    let deprecation = fetched.deprecations.get(&normalized).map(|deprecation| {
        deprecation
            .reason
            .as_deref()
            .unwrap_or("deprecated")
            .to_string()
    });
    Ok(Listing {
        versions,
        deprecation,
    })
}

pub(crate) fn registry_unavailable() -> Failure {
    Failure::new(
        FailureKind::RegistryUnavailable,
        "the registry could not be reached",
    )
}

pub(crate) fn invalid_package_name() -> Failure {
    Failure::new(
        FailureKind::InvalidPackageName,
        "not a registry package name for this ecosystem",
    )
}

/// Longest package name, requirement or advisory id accepted, in bytes.
const MAX_ARGUMENT_BYTES: usize = 4096;

/// Rejects an argument too long to be a name, before it is parsed or sent anywhere.
pub(crate) fn bounded(argument: &str) -> Result<(), Failure> {
    if argument.len() > MAX_ARGUMENT_BYTES {
        return Err(Failure::invalid_input(format!(
            "arguments are limited to {MAX_ARGUMENT_BYTES} bytes"
        )));
    }
    Ok(())
}

/// An ecosystem named by a client. An unknown name still deserializes, so it is reported as a
/// tool failure with a kind.
#[derive(Debug, Clone, Copy)]
pub(crate) struct EcosystemParam(Option<EcosystemId>);

impl EcosystemParam {
    pub(crate) fn id(self) -> Result<EcosystemId, Failure> {
        self.0.ok_or_else(unknown_ecosystem)
    }
}

pub(crate) fn unknown_ecosystem() -> Failure {
    Failure::new(
        FailureKind::UnknownEcosystem,
        "unknown ecosystem, or not compiled into this server",
    )
}

impl<'de> Deserialize<'de> for EcosystemParam {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(|name| Self(name.parse().ok()))
    }
}

impl JsonSchema for EcosystemParam {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> std::borrow::Cow<'static, str> {
        "Ecosystem".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        let ids: Vec<&str> = EcosystemId::ALL.iter().map(|id| id.id()).collect();
        json_schema!({"type": "string", "enum": ids})
    }
}
