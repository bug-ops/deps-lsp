//! `resolve_latest`.

use std::sync::Arc;

use deps_core::lsp_helpers::{
    CooldownBlocker, CooldownDisposition, LatestSatisfying, NewestEligible, PackageVersions,
    cooldown_disposition, is_judgeable_requirement, latest_satisfying,
};
use deps_core::osv::{AdvisoryCount, ScanOutcome, observe_go_index_gap};
use deps_core::parser::DependencySource;
use deps_core::{
    ConcreteVersion, DepsError, Ecosystem, EcosystemId, PackageKey, PackageName, PublishTime,
    SelectionContext, VersionReq,
};
use deps_engine::routing::Routing;
use rmcp::schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::docs::load;
use super::operator::operator_registry;
use super::private::{route, route_in_manifest};
use super::suggest::{Unchecked, scanned};
use super::{
    CoverageNotice, EcosystemParam, Listing, bounded, invalid_package_name, list_versions,
    manifest_name, registry_unavailable, unknown_ecosystem,
};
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
    /// A manifest file in the workspace whose routing configuration applies, for a package of
    /// a subproject. The package need not be declared in it.
    #[serde(default)]
    path: Option<String>,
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
    /// What OSV.dev knows about `latest`.
    latest_advisories: AdvisoryCheck,
    /// What OSV.dev knows about `latest_satisfying`.
    #[serde(skip_serializing_if = "Option::is_none")]
    latest_satisfying_advisories: Option<AdvisoryCheck>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    coverage_notices: Vec<CoverageNotice>,
}

/// The OSV.dev verdict on one picked version. Only `clean` states that no advisory is known.
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(tag = "status", rename_all = "snake_case")]
enum AdvisoryCheck {
    Clean,
    Vulnerable {
        advisory_ids: Vec<String>,
        /// How many advisories affect the version. `advisory_ids` omits those beyond the fetch
        /// cap and those whose record could not be fetched.
        total_advisories: usize,
        /// Set when part of the scan did not answer, so more advisories may exist than
        /// `total_advisories` counts.
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        total_is_lower_bound: bool,
    },
    Unchecked {
        reason: Unchecked,
    },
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

pub(crate) async fn resolve(state: &Arc<State>, input: Input) -> Result<Output, Failure> {
    let (output, gap) = observe_go_index_gap(Box::pin(look_up(state, input))).await;
    let mut output = output?;
    output
        .coverage_notices
        .extend(gap.map(CoverageNotice::from));
    Ok(output)
}

async fn look_up(state: &Arc<State>, input: Input) -> Result<Output, Failure> {
    let id = input.ecosystem.id()?;
    let ecosystem = state
        .handles
        .ecosystem_registry()
        .get(id)
        .ok_or_else(unknown_ecosystem)?;
    bounded(&input.package)?;
    bounded(input.requirement.as_deref().unwrap_or_default())?;
    bounded(input.path.as_deref().unwrap_or_default())?;
    let formatter = ecosystem.formatter();
    let name = PackageName::new(manifest_name(id, input.package));
    let declared_name = name.clone();
    formatter
        .validate_registry_package_name(name.as_str())
        .map_err(|_| invalid_package_name())?;
    let requirement = input.requirement.as_deref().map(VersionReq::new);
    let not_a_requirement =
        || Failure::invalid_input("not a version requirement of this ecosystem");
    if requirement
        .as_ref()
        .is_some_and(|requirement| !formatter.is_well_formed_requirement(requirement))
    {
        return Err(not_a_requirement());
    }
    let lookup = ecosystem
        .registry_lookup(&name)
        .ok_or_else(invalid_package_name)?;
    let name = lookup.name().clone();
    let manifest = match input.path {
        Some(path) => Some(load(state, path).await?),
        None => None,
    };
    let names = (&declared_name, &name);
    let routing = match &manifest {
        Some(manifest) => {
            if manifest.ecosystem.ecosystem_id() != id {
                return Err(Failure::new(
                    FailureKind::EcosystemMismatch,
                    "the manifest belongs to another ecosystem",
                ));
            }
            Some(route_in_manifest(state, &ecosystem, manifest, names).await?)
        }
        None if *lookup.source() == DependencySource::Registry => {
            Some(route(state, &ecosystem, &name, None).await?)
        }
        None => None,
    };
    // A name kept off the public registry may still be asked at the operator's own.
    let (ecosystem, source, by_operator) = if routing == Some(Routing::Private) {
        let operator = if *lookup.source() == DependencySource::Registry {
            operator_registry(state, id, names, manifest.as_ref()).await?
        } else {
            None
        };
        let operator = operator.ok_or_else(|| {
            Failure::new(
                FailureKind::PrivateSource,
                "the package may come from a private source, so no public registry is asked",
            )
        })?;
        (operator.ecosystem, operator.source, true)
    } else {
        (ecosystem, lookup.source().clone(), false)
    };
    let formatter = ecosystem.formatter();

    let key = PackageKey::new(&name, formatter);
    let normalized = key.normalized().clone();
    let registry = ecosystem.registry();
    let freshness = state.policy.freshness.to_freshness();
    let timeout = state.policy.cache.fetch_timeout;
    let selection = SelectionContext::none();
    let Listing {
        versions,
        deprecation,
    } = list_versions(state, ecosystem.as_ref(), key, &source).await?;

    // The same pick `check_manifest` makes. The registry is asked only where the version list
    // cannot answer, or to reject a requirement that matched nothing.
    let listed = requirement
        .as_ref()
        .map(|requirement| latest_satisfying(formatter, requirement, &versions, None));
    let latest_satisfying = match (&requirement, listed) {
        (_, Some(LatestSatisfying::Listed(version))) => Some(version),
        (Some(requirement), Some(unlisted))
            if (by_operator || source == DependencySource::Registry)
                && is_judgeable_requirement(formatter, requirement)
                && formatter.requirement_tag(requirement).is_none()
                && registry.selects_by_requirement() =>
        {
            let matched = tokio::time::timeout(
                timeout.as_duration(),
                registry.get_latest_matching_from(&name, &source, requirement, &selection),
            )
            .await;
            let unmodellable = unlisted == LatestSatisfying::Unmodellable;
            match matched {
                Ok(Err(DepsError::InvalidVersionReq(_))) => return Err(not_a_requirement()),
                Ok(Ok(version)) if unmodellable => {
                    version.map(|version| version.version_string().clone())
                }
                Ok(Err(_)) | Err(_) if unmodellable => return Err(registry_unavailable()),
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

    let (latest_advisories, latest_satisfying_advisories) = pick_advisories(
        state,
        ecosystem.as_ref(),
        &declared_name,
        &source,
        &versions.latest,
        latest_satisfying.as_ref(),
    )
    .await;

    Ok(Output {
        latest: Some(clean(versions.latest.as_str())),
        latest_published_at: versions.published_at.and_then(PublishTime::to_rfc3339),
        latest_satisfying: latest_satisfying.map(|version| clean(version.as_str())),
        yanked_latest: is_latest_yanked(&versions),
        deprecated: deprecation.map(|reason| clean(&reason)),
        cooldown,
        latest_advisories,
        latest_satisfying_advisories,
        coverage_notices: Vec::new(),
    })
}

/// The verdicts on `latest` and on `satisfying`, queried concurrently and once when they are
/// the same version.
async fn pick_advisories(
    state: &State,
    ecosystem: &dyn Ecosystem,
    name: &PackageName,
    source: &DependencySource,
    latest: &ConcreteVersion,
    satisfying: Option<&ConcreteVersion>,
) -> (AdvisoryCheck, Option<AdvisoryCheck>) {
    let check = |version: ConcreteVersion| {
        advisories(state, ecosystem, name.clone(), source.clone(), version)
    };
    let (of_latest, of_other) = tokio::join!(check(latest.clone()), async {
        match satisfying {
            Some(version) if version != latest => Some(check(version.clone()).await),
            _ => None,
        }
    });
    let of_satisfying = satisfying.map(|_| of_other.unwrap_or_else(|| of_latest.clone()));
    (of_latest, of_satisfying)
}

/// Asks OSV.dev about one version. Anything short of an answer is `unchecked`, never `clean`.
async fn advisories(
    state: &State,
    ecosystem: &dyn Ecosystem,
    name: PackageName,
    source: DependencySource,
    version: ConcreteVersion,
) -> AdvisoryCheck {
    let unchecked = |reason| AdvisoryCheck::Unchecked { reason };
    if !state.policy.osv_checks().is_active() {
        return unchecked(Unchecked::scan_inactive(state));
    }
    let id: EcosystemId = ecosystem.ecosystem_id();
    if id.osv_ecosystem().is_none() {
        return unchecked(Unchecked::UnsupportedEcosystem);
    }
    let target = match ecosystem.name_only_scan_target(name, source, version) {
        Ok(target) => target,
        Err(reason) => {
            let skipped = ScanOutcome::Skipped(reason);
            return unchecked(scanned(Some(&skipped), id).unwrap_or(Unchecked::ScanIncomplete));
        }
    };
    let key = target.key.clone();
    let outcomes = state
        .context()
        .osv
        .scan(
            id,
            &[target],
            state.policy.cache.fetch_timeout.as_duration(),
        )
        .await;
    match outcomes.get(&key) {
        Some(ScanOutcome::Vulnerable(found)) => AdvisoryCheck::Vulnerable {
            advisory_ids: found
                .advisories
                .items()
                .iter()
                .map(|advisory| clean(advisory.id().as_str()))
                .collect(),
            total_advisories: found.advisories.total(),
            total_is_lower_bound: matches!(
                found.advisories.overflow(),
                Some(AdvisoryCount::AtLeast(_))
            ),
        },
        outcome => scanned(outcome, id).map_or(AdvisoryCheck::Clean, unchecked),
    }
}

fn is_latest_yanked(versions: &PackageVersions) -> bool {
    versions
        .yanked
        .iter()
        .any(|(version, status)| *version == versions.latest && status.blocks_resolution())
}
