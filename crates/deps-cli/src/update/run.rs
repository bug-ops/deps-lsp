//! The update pipeline between analysis and writing: the fail-closed gates, the plan and the
//! write-target probes, shared by `deps-cli update` and `deps-mcp`'s `suggest_update`.
//!
//! [`check_gates`] is the only way to obtain a [`GatedAnalysis`], and [`plan_checked`] accepts
//! nothing else, so a plan cannot skip the gates.

use std::collections::BTreeSet;
use std::sync::Arc;

use deps_core::Ecosystem;
use deps_core::edit::UpdateScope;
use deps_core::lsp_helpers::{ProbeEffect, ProbeTarget, ProbeTargets};

use crate::analyze::{AnalysisScope, ManifestAnalysis};
use crate::report::CheckContext;
use crate::update::group::UpdateGroup;
use crate::update::ignore::IgnoreRules;
use crate::update::scope::demote_outside_scope;
use crate::update::{self, Outcome, PlannedUpdateItem, UpdatePlan};

pub use crate::update::pr::RunMode;

impl RunMode {
    /// The analysis phases this mode's planner reads.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_cli::update::run::RunMode;
    ///
    /// assert!(RunMode::SecurityOnly.analysis_scope().vulnerabilities);
    /// assert!(!RunMode::Default.analysis_scope().vulnerabilities);
    /// ```
    #[must_use]
    pub const fn analysis_scope(self) -> AnalysisScope {
        match self {
            Self::Default => AnalysisScope::update_default(),
            Self::SecurityOnly => AnalysisScope::vulnerabilities_only(),
        }
    }
}

/// What one run asks to be updated.
///
/// # Examples
///
/// ```
/// use deps_cli::update::ignore::IgnoreRules;
/// use deps_cli::update::run::{PlanRequest, RunMode};
///
/// let ignore = IgnoreRules::empty();
/// let packages = ["serde".to_string()];
/// let request = PlanRequest::new(RunMode::Default, &packages, &ignore);
/// assert_eq!(request.mode(), RunMode::Default);
/// ```
#[derive(Debug, Clone, Copy)]
pub struct PlanRequest<'a> {
    mode: RunMode,
    packages: &'a [String],
    ignore: &'a IgnoreRules,
    group: Option<&'a UpdateGroup>,
    scope: Option<UpdateScope>,
}

impl<'a> PlanRequest<'a> {
    /// A request for `packages` (every dependency when empty) under `mode`.
    #[must_use]
    pub const fn new(mode: RunMode, packages: &'a [String], ignore: &'a IgnoreRules) -> Self {
        Self {
            mode,
            packages,
            ignore,
            group: None,
            scope: None,
        }
    }

    /// Restricts the plan to `group`'s members.
    #[must_use]
    pub const fn with_group(mut self, group: Option<&'a UpdateGroup>) -> Self {
        self.group = group;
        self
    }

    /// Restricts the plan to updates within `scope`.
    #[must_use]
    pub const fn with_scope(mut self, scope: Option<UpdateScope>) -> Self {
        self.scope = scope;
        self
    }

    /// The planner this request selects.
    #[must_use]
    pub const fn mode(&self) -> RunMode {
        self.mode
    }
}

/// Why no plan may be made from an analysis.
///
/// # Examples
///
/// ```
/// use deps_cli::update::run::PlanGate;
///
/// assert_ne!(PlanGate::RegistryUnreachable, PlanGate::UnverifiedLatestCheck);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanGate {
    /// A registry needed to classify the manifest was unreachable.
    RegistryUnreachable,
    /// The OSV.dev check of a `latest` version the plan could write did not complete.
    UnverifiedLatestCheck,
}

/// Proof that [`check_gates`] passed for an analysis and request.
#[derive(Clone, Copy)]
pub struct GatedAnalysis<'a> {
    analysis: &'a ManifestAnalysis,
    request: &'a PlanRequest<'a>,
}

impl std::fmt::Debug for GatedAnalysis<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatedAnalysis")
            .field("request", &self.request)
            .finish_non_exhaustive()
    }
}

/// Refuses an analysis that is not complete enough to plan from.
///
/// The registry gate is checked first. The latest-check gate applies to [`RunMode::Default`]
/// only, and only to dependencies the request can write.
///
/// # Errors
///
/// Returns the [`PlanGate`] that failed.
///
/// # Examples
///
/// ```no_run
/// use deps_cli::analyze::ManifestAnalysis;
/// use deps_cli::update::run::{PlanRequest, check_gates};
///
/// # fn run(analysis: &ManifestAnalysis, request: &PlanRequest<'_>) {
/// let gated = check_gates(analysis, request);
/// # }
/// ```
pub fn check_gates<'a>(
    analysis: &'a ManifestAnalysis,
    request: &'a PlanRequest<'a>,
) -> Result<GatedAnalysis<'a>, PlanGate> {
    if analysis.registry_unreachable {
        return Err(PlanGate::RegistryUnreachable);
    }
    // Issue #1517: an unverified latest check must abort like a registry outage does, or the
    // omitted dependency looks like "nothing to do".
    if request.mode == RunMode::Default
        && analysis.has_unverified_latest_check(request.packages, request.ignore)
    {
        return Err(PlanGate::UnverifiedLatestCheck);
    }
    Ok(GatedAnalysis { analysis, request })
}

/// A plan and what was learned while probing its write targets.
#[derive(Debug)]
pub struct CheckedPlan {
    plan: UpdatePlan,
    unanswered_target_probes: usize,
    applied_names: BTreeSet<String>,
    latest_osv_unchecked: bool,
}

impl CheckedPlan {
    /// The plan.
    #[must_use]
    pub const fn plan(&self) -> &UpdatePlan {
        &self.plan
    }

    /// Consumes this into the plan.
    #[must_use]
    pub fn into_plan(self) -> UpdatePlan {
        self.plan
    }

    /// Called-path checks of write targets that got no answer.
    #[must_use]
    pub const fn unanswered_target_probes(&self) -> usize {
        self.unanswered_target_probes
    }

    /// Escaped names of the dependencies whose targets were probed.
    #[must_use]
    pub const fn applied_names(&self) -> &BTreeSet<String> {
        &self.applied_names
    }

    /// Whether the plan writes `latest` versions that were never checked against OSV.dev,
    /// because the check was deliberately skipped (offline or disabled).
    #[must_use]
    pub const fn latest_osv_unchecked(&self) -> bool {
        self.latest_osv_unchecked
    }
}

/// Plans, dedups and demotes, leaving `Applied` exactly what would be written, then probes the
/// write targets and plans once more when a probe proved one unusable (#2422).
///
/// # Examples
///
/// ```no_run
/// use std::sync::Arc;
///
/// use deps_cli::report::CheckContext;
/// use deps_cli::update::run::{GatedAnalysis, plan_checked};
/// use deps_core::Ecosystem;
///
/// # async fn run(ecosystem: Arc<dyn Ecosystem>, gated: GatedAnalysis<'_>, ctx: CheckContext) {
/// let checked = plan_checked(&ecosystem, gated, "[dependencies]", &ctx).await;
/// println!("{} items", checked.plan().items.len());
/// # }
/// ```
pub async fn plan_checked(
    ecosystem: &Arc<dyn Ecosystem>,
    gated: GatedAnalysis<'_>,
    content: &str,
    ctx: &CheckContext,
) -> CheckedPlan {
    let GatedAnalysis { analysis, request } = gated;
    let mut plan = plan_once(ecosystem, gated, content, ctx).await;
    let mut unanswered_target_probes = 0;
    let mut applied_names = BTreeSet::new();
    let manifest = analysis.parse_result.as_ref();
    let targets = write_targets(&plan.items, manifest);
    if !targets.is_empty() {
        let report =
            deps_engine::probe::run_target_probes(manifest, &targets, ctx.policy.network.mode())
                .await;
        unanswered_target_probes = report.unanswered();
        applied_names = plan
            .items
            .iter()
            .filter(|item| matches!(item.outcome, Outcome::Applied { .. }))
            .map(|item| item.name.escape_default().to_string())
            .collect();
        match report.effect {
            ProbeEffect::Republish => plan = plan_once(ecosystem, gated, content, ctx).await,
            ProbeEffect::Unchanged | ProbeEffect::Reparse => {}
        }
    }
    // Issue #1517 critique S3: an absent latest status means the check did not run at all.
    // `--security-only` never reads a cached `latest`, so this is default-mode only.
    let latest_osv_unchecked = request.mode == RunMode::Default
        && analysis.latest_status.is_none()
        && plan
            .items
            .iter()
            .any(|item| matches!(item.outcome, Outcome::Applied { .. }));
    CheckedPlan {
        plan,
        unanswered_target_probes,
        applied_names,
        latest_osv_unchecked,
    }
}

async fn plan_once(
    ecosystem: &Arc<dyn Ecosystem>,
    gated: GatedAnalysis<'_>,
    content: &str,
    ctx: &CheckContext,
) -> UpdatePlan {
    let GatedAnalysis { analysis, request } = gated;
    let mut plan = match request.mode {
        RunMode::SecurityOnly => {
            update::security::plan_security_updates(
                analysis,
                ecosystem.as_ref(),
                &ctx.osv,
                request.packages,
                request.ignore,
                ctx.policy.freshness.to_freshness(),
                ctx.policy.cache.fetch_timeout,
            )
            .await
        }
        RunMode::Default => {
            // Spec 076 FR-024/T004: the fallback-edit guard re-parses through the same
            // ecosystem and URI this analysis used.
            let reparse = deps_core::edit::EcosystemReparse {
                ecosystem,
                uri: &analysis.uri,
            };
            update::plan_updates(
                analysis,
                content,
                &reparse,
                request.packages,
                request.ignore,
                ctx.policy.freshness.to_freshness(),
                // The same `now` the fallback OSV round was gated against.
                analysis.now,
            )
        }
    };
    // M2: must run before the plan is reported, so a reported `applied` outcome matches what
    // actually gets written.
    update::dedup_applied_items(&mut plan.items);
    attach_declared_paths(&mut plan.items, analysis.parse_result.as_ref());
    // Spec 104 FR-017: demote after dedup and before anything is written or branched on.
    if let Some(group) = request.group {
        update::group::demote_outside_group(&mut plan.items, group, ecosystem.formatter());
    }
    if let Some(scope) = request.scope {
        demote_outside_scope(&mut plan.items, scope);
    }
    plan
}

/// Names the package path each refused target declares instead of the required one (#2595).
fn attach_declared_paths(
    items: &mut [PlannedUpdateItem],
    manifest: &dyn deps_core::ParsedManifest,
) {
    manifest.for_each_formatted_dependency(&mut |bound| {
        let name = bound.dependency().name().as_str();
        for item in items.iter_mut().filter(|item| item.name == name) {
            let Outcome::Skipped {
                reason:
                    update::SkipReason::NotSafelyEditable(update::NotEditable::CalledPathMissing),
                target: Some(target),
            } = &item.outcome
            else {
                continue;
            };
            // An `exclude` or `replace` entry of the same name answers `None`.
            item.declared_path = item
                .declared_path
                .take()
                .or_else(|| bound.declared_path_at(target));
        }
    });
}

/// The versions the `Applied` items of `items` would write.
fn write_targets(
    items: &[PlannedUpdateItem],
    manifest: &dyn deps_core::ParsedManifest,
) -> ProbeTargets {
    let formatter = manifest.formatter();
    let dependencies = manifest.dependencies();
    let mut targets = ProbeTargets::default();
    for item in items {
        let Outcome::Applied { edit, target } = &item.outcome else {
            continue;
        };
        let Some(dep) = dependencies.iter().find(|dep| {
            dep.version_range()
                .is_some_and(|range| range.start == edit.range.start)
        }) else {
            continue;
        };
        targets.insert(ProbeTarget {
            package: deps_core::lsp_helpers::NormalizeName::normalize_package_name(
                formatter,
                dep.name(),
            ),
            name_range: dep.name_range(),
            version: target.clone(),
        });
    }
    targets
}

#[cfg(all(test, feature = "github-actions"))]
mod target_probe_replan_tests {
    use super::*;
    use crate::analyze::analyze_manifest;
    use deps_core::HttpCache;
    use deps_core::osv::OsvClient;
    use deps_core::policy_config::PolicyConfig;

    const ADVISORY: &str = "GHSA-2222-2222-2222";

    fn sha(c: char) -> String {
        c.to_string().repeat(40)
    }

    /// The security plan of a workflow calling `old.yml` at `uses_ref`, where the latest
    /// release has the file and the fix target `v2.0.0` does not (#2422).
    #[expect(clippy::unwrap_used, reason = "test fixture")]
    async fn plan_for(uses_ref: &str) -> update::UpdatePlan {
        let mut github = mockito::Server::new_async().await;
        let tags: Vec<String> = [("v1.0.0", 'a'), ("v2.0.0", 'b'), ("v3.0.0", 'c')]
            .iter()
            .map(|(name, c)| {
                // The commit URL confirms the repository's canonical name for the OSV check.
                format!(
                    r#"{{"name":"{name}","commit":{{"sha":"{0}","url":"https://api.github.com/repos/actions/checkout/commits/{0}"}}}}"#,
                    sha(*c)
                )
            })
            .collect();
        let _tags = github
            .mock("GET", "/repos/actions/checkout/tags")
            .match_query(mockito::Matcher::Any)
            .with_body(format!("[{}]", tags.join(",")))
            .create_async()
            .await;
        let mut contents = Vec::new();
        for (git_ref, status) in [("v3.0.0", 200), ("v2.0.0", 404)] {
            contents.push(
                github
                    .mock(
                        "GET",
                        "/repos/actions/checkout/contents/.github/workflows/old.yml",
                    )
                    .match_query(mockito::Matcher::UrlEncoded("ref".into(), git_ref.into()))
                    .with_status(status)
                    .with_body("{}")
                    .expect(1)
                    .create_async()
                    .await,
            );
        }
        let mut osv = mockito::Server::new_async().await;
        let _batch = osv
            .mock("POST", "/v1/querybatch")
            .with_body(format!(
                r#"{{"results":[{{"vulns":[{{"id":"{ADVISORY}","modified":"2023-01-01T00:00:00Z"}}]}}]}}"#
            ))
            .expect_at_least(1)
            .create_async()
            .await;
        let _record = osv
            .mock("GET", format!("/v1/vulns/{ADVISORY}").as_str())
            .with_body(format!(
                r#"{{"id":"{ADVISORY}","modified":"2023-01-01T00:00:00Z","summary":"s",
                "affected":[{{"package":{{"name":"actions/checkout","ecosystem":"GitHub Actions"}},
                "ranges":[{{"type":"SEMVER","events":[{{"introduced":"1.0.0"}},{{"fixed":"2.0.0"}}]}}]}}]}}"#
            ))
            .create_async()
            .await;

        let dir = tempfile::tempdir().unwrap();
        let workflows = dir.path().join(".github/workflows");
        std::fs::create_dir_all(&workflows).unwrap();
        let path = workflows.join("ci.yml");
        let content = format!(
            "jobs:\n  b:\n    uses: actions/checkout/.github/workflows/old.yml@{uses_ref}\n"
        );
        std::fs::write(&path, &content).unwrap();

        let cache = Arc::new(HttpCache::new());
        let ctx = CheckContext {
            cache: Arc::clone(&cache),
            osv: Arc::new(OsvClient::for_test(Arc::clone(&cache), osv.url())),
            deps_dev: Arc::new(deps_core::DepsDevClient::new(Arc::clone(&cache))),
            lockfile_cache: Arc::new(deps_core::lockfile::LockFileCache::new()),
            policy: PolicyConfig::default(),
            advisory_exemptions: Arc::new(
                deps_core::lsp_helpers::exemption::OperatorExemptions::none(),
            ),
        };
        let ecosystem: Arc<dyn deps_core::Ecosystem> = Arc::new(
            deps_github_actions::GithubActionsEcosystem::for_test(cache, github.url()),
        );
        let analysis = analyze_manifest(
            &ecosystem,
            &path,
            &content,
            &ctx,
            AnalysisScope::vulnerabilities_only(),
        )
        .await
        .unwrap();
        let ignore_rules = IgnoreRules::empty();
        let request = PlanRequest::new(RunMode::SecurityOnly, &[], &ignore_rules);
        let gated = check_gates(&analysis, &request).unwrap();

        let plan = plan_checked(&ecosystem, gated, &content, &ctx)
            .await
            .into_plan();

        for mock in contents {
            mock.assert_async().await;
        }
        plan
    }

    #[tokio::test]
    async fn an_absent_write_target_is_replanned_as_withheld() {
        let sha_pin = format!("{} # v1.0.0", sha('a'));
        for uses_ref in ["v1.0.0", sha_pin.as_str()] {
            let plan = plan_for(uses_ref).await;

            let [item] = plan.items.as_slice() else {
                panic!("one item expected: {:#?}", plan.items);
            };
            std::assert_matches!(
                &item.outcome,
                update::Outcome::Skipped {
                    reason: update::SkipReason::NotSafelyEditable(
                        crate::update::NotEditable::CalledPathMissing
                    ),
                    ..
                },
                "{uses_ref}"
            );
        }
    }
}

#[cfg(all(test, feature = "github-actions"))]
mod write_targets_tests {
    use super::*;
    use crate::runtime::build_runtime_handles;
    use deps_core::ConcreteVersion;
    use deps_core::lsp_helpers::NormalizeName;
    use deps_core::osv::OsvEndpoint;
    use deps_core::policy_config::PolicyConfig;

    fn item(outcome: update::Outcome) -> update::PlannedUpdateItem {
        update::PlannedUpdateItem::new(
            "actions/checkout".to_string(),
            update::CurrentVersion::Unknown,
            outcome,
            Vec::new(),
            update::IgnoreRuleOverride::NotOverridden,
            None,
            None,
        )
    }

    /// Only an item still `Applied` after dedup and demotion is probed (#2422).
    #[tokio::test]
    async fn only_applied_items_become_probe_targets() {
        let (handles, _) = build_runtime_handles(
            &PolicyConfig::default(),
            &deps_core::net_policy::MapEnv::new(),
            deps_core::operator_routing::OperatorRoutes::default(),
            &OsvEndpoint::Public,
        );
        let path = std::env::temp_dir().join(".github/workflows/ci.yml");
        let ecosystem = handles
            .ecosystem_registry()
            .for_uri(&url::Url::from_file_path(&path).unwrap())
            .unwrap();
        let content =
            "jobs:\n  a:\n    uses: actions/checkout@v1\n  b:\n    uses: actions/checkout@v1\n";
        let manifest = deps_core::parse_manifest_blocking(
            &ecosystem,
            content,
            &url::Url::from_file_path(&path).unwrap(),
        )
        .await
        .unwrap();
        let [first, second] = manifest.dependencies()[..] else {
            panic!("two dependencies expected");
        };
        let version = ConcreteVersion::new("v2.0.0");
        let items = [
            item(update::Outcome::Applied {
                edit: deps_core::edit::ManifestEdit {
                    range: first.version_range().unwrap(),
                    new_text: "v2".to_string(),
                },
                target: version.clone(),
            }),
            item(update::Outcome::Skipped {
                reason: update::SkipReason::OutsideScope,
                target: Some(version),
            }),
        ];

        let targets = write_targets(&items, manifest.as_ref());

        let package = manifest.formatter().normalize_package_name(first.name());
        assert_eq!(
            targets
                .for_dependency(&package, &first.name_range())
                .count(),
            1
        );
        assert_eq!(
            targets
                .for_dependency(&package, &second.name_range())
                .count(),
            0
        );
    }
}

#[cfg(all(test, feature = "github-actions"))]
mod gate_tests {
    use super::*;

    #[test]
    fn modes_select_their_analysis_scope() {
        assert!(RunMode::SecurityOnly.analysis_scope().vulnerabilities);
        assert!(RunMode::Default.analysis_scope().cooldown_fallback);
    }

    #[cfg(all(feature = "test-util", feature = "cargo"))]
    #[expect(clippy::unwrap_used, reason = "test fixture")]
    async fn gate_of(offline: bool, mode: RunMode) -> Option<PlanGate> {
        use deps_core::net_policy::MapEnv;
        use deps_core::osv::OsvEndpoint;
        use deps_core::policy_config::{CachePersistence, PolicyConfig};

        let mut server = mockito::Server::new_async().await;
        let _down = server
            .mock("GET", mockito::Matcher::Any)
            .with_status(500)
            .create_async()
            .await;
        let mut policy = PolicyConfig::default();
        policy.cache.persistence = CachePersistence::Memory;
        policy.network.offline = offline;
        policy.diagnostics.vulnerabilities_enabled = false;
        let env = MapEnv::new().with_var("DEPS_CLI_TEST_HTTP_MIRROR", &server.url());
        let (handles, _) = crate::runtime::build_runtime_handles(
            &policy,
            &env,
            deps_core::operator_routing::OperatorRoutes::default(),
            &OsvEndpoint::Public,
        );
        let ctx = handles.check_context(
            policy,
            Arc::new(deps_core::lsp_helpers::exemption::OperatorExemptions::none()),
        );
        let dir = tempfile::tempdir().unwrap();
        let ecosystem = handles
            .ecosystem_registry()
            .get(deps_core::EcosystemId::Cargo)
            .unwrap();
        let analysis = crate::analyze::analyze_manifest(
            &ecosystem,
            &dir.path().join("Cargo.toml"),
            "[dependencies]\nserde = \"1\"\n",
            &ctx,
            mode.analysis_scope(),
        )
        .await
        .unwrap();
        let ignore = IgnoreRules::empty();
        check_gates(&analysis, &PlanRequest::new(mode, &[], &ignore)).err()
    }

    #[cfg(all(feature = "test-util", feature = "cargo"))]
    #[tokio::test]
    async fn an_unreachable_registry_is_refused_and_offline_is_not_an_outage() {
        assert_eq!(
            gate_of(false, RunMode::Default).await,
            Some(PlanGate::RegistryUnreachable)
        );
        assert_eq!(gate_of(true, RunMode::Default).await, None);
    }
}
