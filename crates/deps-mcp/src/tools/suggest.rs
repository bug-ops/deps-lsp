//! `suggest_update`.

use std::collections::BTreeSet;
use std::sync::Arc;

use deps_cli::analyze::{ManifestAnalysis, analyze_manifest};
use deps_cli::format::json::{CooldownFallbackDocument, update_item_document};
use deps_cli::update::ignore::IgnoreRules;
use deps_cli::update::run::{PlanGate, PlanRequest, RunMode, check_gates, plan_checked};
use deps_cli::update::{Outcome, PlannedUpdateItem, is_requested};
use deps_core::lsp_helpers::{
    EcosystemFormatter, LineOffsetTable, LookupMiss, RequirementStatus, cached_package_versions,
    is_judgeable_requirement, requirement_contains_template_placeholder, resolve_scan_outcome,
};
use deps_core::osv::{ScanOutcome, UnscannedClass, observe_go_index_gap};
use deps_core::{EcosystemId, PackageKey, RewriteRestriction};
use rmcp::schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::failure::{Failure, FailureKind};
use crate::server::State;
use crate::tools::{CoverageNotice, bounded, manifest_name};
use crate::workspace::load_manifest;

/// Which version to move to.
#[derive(Debug, Clone, Copy, Default, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(rename_all = "snake_case")]
enum UpdateMode {
    #[default]
    Latest,
    Security,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct Input {
    /// A manifest file in the workspace.
    path: String,
    package: String,
    #[serde(default)]
    mode: UpdateMode,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub(crate) struct Output {
    /// Whether nothing needs to change for this package. Never true when `unchecked` is set.
    up_to_date: bool,
    /// Why this package, or one of its declarations, could not be judged.
    /// `registry_unavailable`, `advisory_unavailable` and `package_not_found` appear only next
    /// to updates of other declarations.
    #[serde(skip_serializing_if = "Option::is_none")]
    unchecked: Option<Unchecked>,
    updates: Vec<Update>,
    /// Write targets whose existence could not be checked.
    target_probes_unanswered: usize,
    /// Whether the latest version was not checked against OSV.dev.
    latest_osv_unchecked: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    coverage_notices: Vec<CoverageNotice>,
}

/// Why a declaration cannot be judged.
#[derive(Debug, Clone, Copy, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(rename_all = "snake_case")]
pub(super) enum Unchecked {
    /// The requirement holds a placeholder or property nothing resolves, or is a query no
    /// version list answers (a go.mod branch, commit, `latest` or `>=` comparison).
    UnresolvedRequirement,
    TemplatedName,
    /// A path, git or similar source no registry versions.
    NonRegistrySource,
    PrivateSource,
    /// A range or tag with no lock file naming the version in use.
    NoConcreteVersion,
    UnsupportedEcosystem,
    /// The advisory scan cannot cover this declaration.
    ScanIncomplete,
    NotLookedUp,
    NoRequirement,
    /// A directive such as go.mod `replace` selects the version.
    PinnedByDirective,
    /// Newer versions exist but no edit could be planned.
    NoUpdatePlanned,
    Offline,
    ScanDisabled,
    RegistryUnavailable,
    AdvisoryUnavailable,
    PackageNotFound,
}

impl Unchecked {
    /// Why the advisory scan is not running at all.
    pub(super) fn scan_inactive(state: &State) -> Self {
        if state.policy.network.mode().is_online() {
            Self::ScanDisabled
        } else {
            Self::Offline
        }
    }

    /// The tool failure this is when there is no update to report instead.
    fn failure(self) -> Option<Failure> {
        let (kind, message) = match self {
            Self::RegistryUnavailable => (
                FailureKind::RegistryUnavailable,
                "no version data was obtained for this package",
            ),
            Self::AdvisoryUnavailable => (
                FailureKind::AdvisoryUnavailable,
                "this package could not be checked against OSV.dev",
            ),
            Self::PackageNotFound => (
                FailureKind::PackageNotFound,
                "the registry has no such package",
            ),
            Self::UnresolvedRequirement
            | Self::TemplatedName
            | Self::NonRegistrySource
            | Self::PrivateSource
            | Self::NoConcreteVersion
            | Self::UnsupportedEcosystem
            | Self::ScanIncomplete
            | Self::NotLookedUp
            | Self::NoRequirement
            | Self::PinnedByDirective
            | Self::NoUpdatePlanned
            | Self::Offline
            | Self::ScanDisabled => return None,
        };
        Some(Failure::new(kind, message))
    }
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
struct Update {
    #[serde(flatten)]
    outcome: UpdateOutcome,
    advisory_ids: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cooldown_fallback: Option<CooldownFallback>,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(tag = "outcome", rename_all = "snake_case")]
enum UpdateOutcome {
    Applied {
        target: String,
        range: Range,
        current_text: String,
        new_text: String,
    },
    AppliedViaLockfile,
    Skipped {
        reason: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        target: Option<String>,
    },
    RequiresLockfileUpdate {
        #[serde(skip_serializing_if = "Option::is_none")]
        target: Option<String>,
    },
    Unfixable {
        reason: String,
    },
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(rename_all = "snake_case")]
enum CooldownFallback {
    AppliedInsteadOf { latest: String },
    Blocked { version: String },
}

/// Zero-based line and UTF-16 column.
#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub(crate) struct Position {
    pub(crate) line: u32,
    pub(crate) character: u32,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub(crate) struct Range {
    pub(crate) start: Position,
    pub(crate) end: Position,
}

pub(crate) async fn suggest(state: &Arc<State>, input: Input) -> Result<Output, Failure> {
    let (output, gap) = observe_go_index_gap(Box::pin(plan(state, input))).await;
    let mut output = output?;
    output
        .coverage_notices
        .extend(gap.map(CoverageNotice::from));
    Ok(output)
}

async fn plan(state: &Arc<State>, input: Input) -> Result<Output, Failure> {
    bounded(&input.package)?;
    let mode = match input.mode {
        UpdateMode::Latest => RunMode::Default,
        UpdateMode::Security => RunMode::SecurityOnly,
    };
    let shared = Arc::clone(state);
    let path = input.path;
    let loaded = tokio::task::spawn_blocking(move || {
        load_manifest(&shared.root, shared.handles.ecosystem_registry(), &path)
    })
    .await
    .map_err(|_| Failure::new(FailureKind::ReadFailed, "reading the file failed"))??;

    let ctx = state.context();
    let ecosystem = &loaded.ecosystem;
    let analysis = analyze_manifest(
        ecosystem,
        &loaded.uri_path,
        &loaded.content,
        &ctx,
        mode.analysis_scope(),
    )
    .await
    .map_err(|error| {
        tracing::debug!(%error, "manifest analysis failed");
        Failure::new(FailureKind::ParseFailed, "the manifest could not be parsed")
    })?;

    let formatter = ecosystem.formatter();
    let packages = [manifest_name(ecosystem.ecosystem_id(), input.package)];
    let requested: BTreeSet<String> = analysis
        .parse_result
        .dependencies()
        .iter()
        .filter(|dep| {
            is_requested(
                &packages,
                PackageKey::new(dep.name(), formatter).normalized(),
                formatter,
            )
        })
        .map(|dep| dep.name().as_str().to_string())
        .collect();
    if requested.is_empty() {
        return Err(Failure::new(
            FailureKind::NotDeclared,
            "the manifest does not declare this package",
        ));
    }

    if mode == RunMode::SecurityOnly && !state.policy.osv_checks().is_active() {
        return Ok(Output {
            up_to_date: false,
            unchecked: Some(Unchecked::scan_inactive(state)),
            updates: Vec::new(),
            target_probes_unanswered: 0,
            latest_osv_unchecked: true,
            coverage_notices: Vec::new(),
        });
    }

    let ignore = IgnoreRules::new(state.update_ignore.clone(), formatter);
    let request = PlanRequest::new(mode, &packages, &ignore);
    let gated = check_gates(&analysis, &request).map_err(|gate| match gate {
        PlanGate::RegistryUnreachable => Failure::new(
            FailureKind::RegistryUnavailable,
            "a registry needed to classify the manifest was unreachable",
        ),
        PlanGate::UnverifiedLatestCheck => Failure::new(
            FailureKind::LatestCheckFailed,
            "the OSV.dev check of the latest version could not be completed",
        ),
    })?;
    let checked = plan_checked(ecosystem, gated, &loaded.content, &ctx).await;

    let lines = LineOffsetTable::new(&loaded.content);
    let updates: Vec<Update> = checked
        .plan()
        .items
        .iter()
        .filter(|item| requested.contains(&item.name))
        .map(|item| update(item, &loaded.content, &lines))
        .collect();
    let mut unchecked = judge(&analysis, formatter, mode, &requested);
    if updates.is_empty() {
        if let Some(failure) = unchecked.and_then(Unchecked::failure) {
            return Err(failure);
        }
    } else if matches!(unchecked, Some(Unchecked::NoUpdatePlanned)) {
        unchecked = None;
    }
    Ok(Output {
        up_to_date: updates.is_empty() && unchecked.is_none(),
        unchecked,
        updates,
        target_probes_unanswered: checked.unanswered_target_probes(),
        latest_osv_unchecked: checked.latest_osv_unchecked()
            || !state.policy.osv_checks().is_active(),
        coverage_notices: Vec::new(),
    })
}

/// Why "nothing to change" cannot be claimed for the requested packages: `None` only when
/// every declaration was judged. A reason that may pass wins, so it is never hidden.
fn judge(
    analysis: &ManifestAnalysis,
    formatter: &dyn EcosystemFormatter,
    mode: RunMode,
    requested: &BTreeSet<String>,
) -> Option<Unchecked> {
    let keys = analysis.parse_result.vulnerability_keys(
        &analysis.resolved_versions,
        Some(&analysis.resolved_version_candidates),
    );
    let mut reasons = Vec::new();
    analysis
        .parse_result
        .for_each_formatted_dependency(&mut |bound| {
            let dep = bound.dependency();
            if !requested.contains(dep.name().as_str()) {
                return;
            }
            let key = PackageKey::new(dep.name(), formatter);
            let requirement = dep.version_requirement();
            let versions = cached_package_versions(&analysis.cached_versions, dep, formatter)
                .map(|versions| versions.for_declaration(requirement, formatter));
            let latest_mode = mode == RunMode::Default;
            let reason = if !formatter.can_resolve_source(&dep.source()) {
                Some(Unchecked::NonRegistrySource)
            } else if requirement_contains_template_placeholder(dep.name().as_str()) {
                Some(Unchecked::TemplatedName)
            } else if latest_mode && requirement.is_none() {
                Some(Unchecked::NoRequirement)
            } else if requirement.is_some_and(|requirement| {
                !is_judgeable_requirement(bound.formatter(), requirement)
            }) {
                Some(Unchecked::UnresolvedRequirement)
            } else if latest_mode
                && dep.rewrite_restriction() == Some(RewriteRestriction::VersionSelector)
            {
                Some(Unchecked::PinnedByDirective)
            } else if let Some(versions) = versions {
                if latest_mode {
                    requirement.and_then(|requirement| {
                        match bound.requirement_status_against(requirement, &versions) {
                            RequirementStatus::UpToDate => None,
                            RequirementStatus::Outdated => Some(Unchecked::NoUpdatePlanned),
                            RequirementStatus::Unresolved => Some(Unchecked::UnresolvedRequirement),
                        }
                    })
                } else {
                    let outcome = analysis
                        .vulnerabilities
                        .as_ref()
                        .and_then(|map| resolve_scan_outcome(map, dep, Some(&keys), &key));
                    scanned(outcome, analysis.ecosystem_id)
                }
            } else {
                Some(missing_versions(analysis, &key))
            };
            reasons.extend(reason);
        });
    reasons
        .iter()
        .find(|reason| reason.failure().is_some())
        .or_else(|| reasons.first())
        .copied()
}

/// Why a registry-versioned declaration has no version list.
fn missing_versions(analysis: &ManifestAnalysis, key: &PackageKey) -> Unchecked {
    let name = key.normalized();
    match analysis.outcomes.lookup_miss(name) {
        Some(LookupMiss::NotFound | LookupMiss::NoComparableVersions) => Unchecked::PackageNotFound,
        _ if !analysis.network.is_online() => Unchecked::Offline,
        _ if analysis.outcomes.fetch_failure(name).is_some() => Unchecked::RegistryUnavailable,
        _ => Unchecked::NotLookedUp,
    }
}

pub(super) fn scanned(outcome: Option<&ScanOutcome>, ecosystem: EcosystemId) -> Option<Unchecked> {
    let reason = match outcome {
        Some(ScanOutcome::Clean | ScanOutcome::Vulnerable(_)) => return None,
        None if ecosystem.osv_ecosystem().is_none() => Unchecked::UnsupportedEcosystem,
        None => Unchecked::AdvisoryUnavailable,
        Some(ScanOutcome::Skipped(reason)) => match reason.unscanned_class() {
            UnscannedClass::Transient => Unchecked::AdvisoryUnavailable,
            UnscannedClass::NonRegistrySource => Unchecked::NonRegistrySource,
            UnscannedClass::PrivateSource => Unchecked::PrivateSource,
            UnscannedClass::NoConcreteVersion => Unchecked::NoConcreteVersion,
            UnscannedClass::TemplatedName => Unchecked::TemplatedName,
            UnscannedClass::UnsupportedEcosystem => Unchecked::UnsupportedEcosystem,
            UnscannedClass::ScanIncomplete => Unchecked::ScanIncomplete,
        },
    };
    Some(reason)
}

fn update(item: &PlannedUpdateItem, content: &str, lines: &LineOffsetTable) -> Update {
    let document = update_item_document(item);
    let outcome = match &item.outcome {
        Outcome::Applied { edit, .. } => {
            let offset = |position| lines.position_to_byte_offset(content, position);
            let current = content
                .get(offset(edit.range.start)..offset(edit.range.end))
                .unwrap_or_default();
            UpdateOutcome::Applied {
                target: document.target.unwrap_or_default(),
                range: Range {
                    start: Position {
                        line: edit.range.start.line,
                        character: edit.range.start.character,
                    },
                    end: Position {
                        line: edit.range.end.line,
                        character: edit.range.end.character,
                    },
                },
                current_text: current.to_string(),
                new_text: edit.new_text.clone(),
            }
        }
        Outcome::AppliedViaLockfile { .. } => UpdateOutcome::AppliedViaLockfile,
        Outcome::Skipped { .. } => UpdateOutcome::Skipped {
            reason: document.reason,
            target: document.target,
        },
        Outcome::RequiresLockfileUpdate { .. } => UpdateOutcome::RequiresLockfileUpdate {
            target: document.target,
        },
        Outcome::Unfixable(_) => UpdateOutcome::Unfixable {
            reason: document.reason,
        },
    };
    Update {
        outcome,
        advisory_ids: document
            .advisory_ids
            .iter()
            .map(|id| id.as_str().to_string())
            .collect(),
        cooldown_fallback: document.cooldown_fallback.map(|note| match note {
            CooldownFallbackDocument::AppliedInsteadOf { latest } => {
                CooldownFallback::AppliedInsteadOf { latest }
            }
            CooldownFallbackDocument::Blocked { version } => CooldownFallback::Blocked { version },
        }),
    }
}
