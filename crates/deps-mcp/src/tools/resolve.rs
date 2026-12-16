//! `resolve_latest`.

use std::collections::HashMap;

use deps_core::lsp_helpers::{
    CooldownBlocker, CooldownDisposition, LatestSatisfying, NewestEligible, PackageVersions,
    cooldown_disposition, is_judgeable_requirement, latest_satisfying,
};
use deps_core::parser::DependencySource;
use deps_core::{
    DepsError, PackageKey, PackageName, PublishTime, PublishTimeDemand, SelectionContext,
    VersionReq,
};
use deps_engine::classify::fetch::fetch_latest_versions_parallel;
use rmcp::schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::{EcosystemParam, bounded, manifest_name, unknown_ecosystem};
use crate::failure::{Failure, FailureKind};
use crate::server::State;

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct Input {
    ecosystem: EcosystemParam,
    /// The package as the registry knows it, e.g. `group:artifact` for Maven or `owner/repo`
    /// for GitHub Actions.
    package: String,
    #[serde(default)]
    requirement: Option<String>,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub(crate) struct Output {
    #[serde(skip_serializing_if = "Option::is_none")]
    latest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    latest_published_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    latest_satisfying: Option<String>,
    yanked_latest: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    deprecated: Option<String>,
    cooldown: Cooldown,
}

/// What holds `latest` back.
#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(rename_all = "snake_case")]
enum HeldBy {
    Gossip,
    Local,
    PublishTimeUnknown,
}

/// Whether the freshness cooldown holds `latest` back.
#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(rename_all = "snake_case")]
enum Cooldown {
    NotEvaluated,
    Cleared,
    Blocked {
        by: HeldBy,
        #[serde(skip_serializing_if = "Option::is_none")]
        newest: Option<String>,
    },
    NativeHeld {
        #[serde(skip_serializing_if = "Option::is_none")]
        newest: Option<String>,
    },
}

fn newest_eligible(newest: NewestEligible<'_>) -> Option<String> {
    newest
        .candidate()
        .map(|candidate| clean(candidate.version.as_str()))
}

fn clean(text: &str) -> String {
    deps_core::redact::sanitize_invisible(text).into_owned()
}

pub(crate) async fn resolve(state: &State, input: Input) -> Result<Output, Failure> {
    let id = input.ecosystem.id()?;
    let ecosystem = state
        .handles
        .ecosystem_registry()
        .get(id)
        .ok_or_else(unknown_ecosystem)?;
    bounded(&input.package)?;
    bounded(input.requirement.as_deref().unwrap_or_default())?;
    let formatter = ecosystem.formatter();
    let name = PackageName::new(manifest_name(id, input.package));
    let invalid_name = || {
        Failure::new(
            FailureKind::InvalidPackageName,
            "not a registry package name for this ecosystem",
        )
    };
    formatter
        .validate_registry_package_name(name.as_str())
        .map_err(|_| invalid_name())?;
    let requirement = input.requirement.as_deref().map(VersionReq::new);
    let not_a_requirement =
        || Failure::invalid_input("not a version requirement of this ecosystem");
    if requirement
        .as_ref()
        .is_some_and(|requirement| !formatter.is_well_formed_requirement(requirement))
    {
        return Err(not_a_requirement());
    }
    let lookup = ecosystem.registry_lookup(&name).ok_or_else(invalid_name)?;
    let name = lookup.name().clone();

    let key = PackageKey::new(&name, formatter);
    let normalized = key.normalized().clone();
    let registry = ecosystem.registry();
    let freshness = state.policy.freshness.to_freshness();
    let timeout = state.policy.cache.fetch_timeout;
    let selection = SelectionContext::none();
    let mut fetched = fetch_latest_versions_parallel(
        id,
        std::sync::Arc::clone(&registry),
        vec![(key, lookup.source().clone())],
        &HashMap::new(),
        None,
        freshness,
        PublishTimeDemand::NotRequired,
        timeout,
        state.policy.cache.max_concurrent_fetches,
        &selection,
        None,
    )
    .await;

    let unavailable = || {
        Failure::new(
            FailureKind::RegistryUnavailable,
            "the registry could not be reached",
        )
    };
    let Some(versions) = fetched.versions.remove(&normalized) else {
        return Err(match fetched.lookup_misses.get(&normalized) {
            Some(
                deps_core::lsp_helpers::LookupMiss::NotFound
                | deps_core::lsp_helpers::LookupMiss::NoComparableVersions,
            ) => Failure::new(
                FailureKind::PackageNotFound,
                "the registry has no such package",
            ),
            _ => unavailable(),
        });
    };

    // The same pick `check_manifest` makes. The registry is asked only where the version list
    // cannot answer, or to reject a requirement that matched nothing.
    let listed = requirement
        .as_ref()
        .map(|requirement| latest_satisfying(formatter, requirement, &versions, None));
    let latest_satisfying = match (&requirement, listed) {
        (_, Some(LatestSatisfying::Listed(version))) => Some(clean(version.as_str())),
        (Some(requirement), Some(unlisted))
            if *lookup.source() == DependencySource::Registry
                && is_judgeable_requirement(formatter, requirement)
                && formatter.requirement_tag(requirement).is_none() =>
        {
            let matched = tokio::time::timeout(
                timeout.as_duration(),
                registry.get_latest_matching(&name, requirement, &selection),
            )
            .await;
            let unmodellable = unlisted == LatestSatisfying::Unmodellable;
            match matched {
                Ok(Err(DepsError::InvalidVersionReq(_))) => return Err(not_a_requirement()),
                Ok(Ok(version)) if unmodellable => {
                    version.map(|version| clean(version.version_string().as_str()))
                }
                Ok(Err(_)) | Err(_) if unmodellable => return Err(unavailable()),
                _ => None,
            }
        }
        _ => None,
    };

    let cooldown = match cooldown_disposition(
        &versions,
        &normalized,
        freshness,
        None,
        None,
        PublishTime::now(),
    ) {
        CooldownDisposition::NotEvaluated => Cooldown::NotEvaluated,
        CooldownDisposition::Cleared => Cooldown::Cleared,
        CooldownDisposition::Blocked { by, newest } => Cooldown::Blocked {
            by: match by {
                CooldownBlocker::Gossip => HeldBy::Gossip,
                CooldownBlocker::Local { .. } => HeldBy::Local,
                CooldownBlocker::PublishTimeUnknown => HeldBy::PublishTimeUnknown,
            },
            newest: newest_eligible(newest),
        },
        CooldownDisposition::NativeHeld { newest, .. } => Cooldown::NativeHeld {
            newest: newest_eligible(newest),
        },
    };

    Ok(Output {
        latest: Some(clean(versions.latest.as_str())),
        latest_published_at: versions.published_at.and_then(PublishTime::to_rfc3339),
        latest_satisfying,
        yanked_latest: is_latest_yanked(&versions),
        deprecated: fetched
            .deprecations
            .get(&normalized)
            .map(|deprecation| clean(deprecation.reason.as_deref().unwrap_or("deprecated"))),
        cooldown,
    })
}

fn is_latest_yanked(versions: &PackageVersions) -> bool {
    versions
        .yanked
        .iter()
        .any(|(version, status)| *version == versions.latest && status.blocks_resolution())
}
