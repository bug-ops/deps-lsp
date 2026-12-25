//! The per-dependency view of a manifest check: `check`'s findings plus the facts each
//! dependency's verdicts were made from, for adapters that report more than findings.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;

use deps_core::deps_dev::{
    DepsDevClient, DepsDevTarget, ProvenanceStatus, ScorecardSummary, SupplyChainTrustSignal,
};
use deps_core::lsp_helpers::{
    LatestSatisfying, cached_package_versions, latest_satisfying, redact_name_for_diagnostic,
    redact_requirement_for_diagnostic,
};
use deps_core::parser::DependencySource;
use deps_core::{ConcreteVersion, Ecosystem, PackageKey, PublishTime};
use futures::stream::{self, StreamExt};

use super::{CheckContext, CheckError, CheckFinding, Classified, ManifestCheckResult};
use crate::analyze::ManifestLocation;
use crate::sanitize::sanitize_message_for_display;

/// Most distinct packages (at one in-use version each) looked up on deps.dev per inspection.
const MAX_TRUST_LOOKUPS: usize = 50;
const TRUST_CONCURRENCY: usize = 4;

/// How much [`inspect_manifest`] gathers beyond the findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InspectDepth {
    /// Exactly the requests `check` makes.
    Findings,
    /// Also the latest satisfying version and the deps.dev trust signal per dependency.
    Full,
}

/// Whether lock files and workspace configuration could be read next to the manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Anchor {
    /// The manifest is a file.
    File,
    /// The manifest is unsaved text.
    Unsaved,
}

/// The deps.dev trust signal of one dependency's in-use version.
#[derive(Debug, Clone, PartialEq)]
pub struct TrustFacts {
    scorecard: Option<ScorecardSummary>,
    provenance: Option<ProvenanceStatus>,
}

impl TrustFacts {
    /// The source repository's OpenSSF Scorecard.
    #[must_use]
    pub const fn scorecard(&self) -> Option<&ScorecardSummary> {
        self.scorecard.as_ref()
    }

    /// The version's provenance status.
    #[must_use]
    pub const fn provenance(&self) -> Option<ProvenanceStatus> {
        self.provenance
    }
}

/// What is known about one declared dependency. Text is redacted and sanitized as in findings.
#[derive(Debug, Clone)]
pub struct DependencyFacts {
    name: String,
    requirement: Option<String>,
    in_use: Option<String>,
    latest: Option<String>,
    latest_published_at: Option<PublishTime>,
    latest_satisfying: Option<LatestSatisfying>,
    licenses: Vec<String>,
    trust: Option<TrustFacts>,
    findings: Vec<usize>,
}

impl DependencyFacts {
    /// The declared name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The declared requirement.
    #[must_use]
    pub fn requirement(&self) -> Option<&str> {
        self.requirement.as_deref()
    }

    /// The version the lock file or an exact pin selects.
    #[must_use]
    pub fn in_use(&self) -> Option<&str> {
        self.in_use.as_deref()
    }

    /// The newest usable version.
    #[must_use]
    pub fn latest(&self) -> Option<&str> {
        self.latest.as_deref()
    }

    /// When [`Self::latest`] was published.
    #[must_use]
    pub const fn latest_published_at(&self) -> Option<PublishTime> {
        self.latest_published_at
    }

    /// The newest listed version matching the requirement, without any cooldown filter.
    /// `None` when it was not evaluated.
    #[must_use]
    pub const fn latest_satisfying(&self) -> Option<&LatestSatisfying> {
        self.latest_satisfying.as_ref()
    }

    /// License identifiers of the dependency. Empty means not known, never unlicensed.
    #[must_use]
    pub fn licenses(&self) -> &[String] {
        &self.licenses
    }

    /// The trust signal of the in-use version.
    #[must_use]
    pub const fn trust(&self) -> Option<&TrustFacts> {
        self.trust.as_ref()
    }

    /// The findings about this dependency, as indices into
    /// [`ManifestCheckResult::findings`].
    #[must_use]
    pub fn finding_indices(&self) -> &[usize] {
        &self.findings
    }
}

/// A [`ManifestCheckResult`] plus the per-dependency view and what could not be determined.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ManifestInspection {
    result: ManifestCheckResult,
    dependencies: Vec<DependencyFacts>,
    anchor: Anchor,
    latest_satisfying_unresolved: usize,
    trust_unavailable: usize,
    trust_cap_reached: bool,
    truncated_at: Option<usize>,
}

impl ManifestInspection {
    /// The same result [`super::check_manifest`] returns.
    #[must_use]
    pub const fn result(&self) -> &ManifestCheckResult {
        &self.result
    }

    /// Consumes this into the check result.
    #[must_use]
    pub fn into_result(self) -> ManifestCheckResult {
        self.result
    }

    /// The findings.
    #[must_use]
    pub fn findings(&self) -> &[CheckFinding] {
        &self.result.findings
    }

    /// The dependencies in manifest order.
    #[must_use]
    pub fn dependencies(&self) -> &[DependencyFacts] {
        &self.dependencies
    }

    /// Where the manifest was read from.
    #[must_use]
    pub const fn anchor(&self) -> Anchor {
        self.anchor
    }

    /// Dependencies whose requirement could not be evaluated against the version list.
    #[must_use]
    pub const fn latest_satisfying_unresolved(&self) -> usize {
        self.latest_satisfying_unresolved
    }

    /// Dependencies eligible for a trust signal that got none.
    #[must_use]
    pub const fn trust_unavailable(&self) -> usize {
        self.trust_unavailable
    }

    /// Whether the lookup cap left eligible dependencies out.
    #[must_use]
    pub const fn trust_cap_reached(&self) -> bool {
        self.trust_cap_reached
    }

    /// The dependency count the manifest was cut off at, when it declared more.
    #[must_use]
    pub const fn truncated_at(&self) -> Option<usize> {
        self.truncated_at
    }
}

/// [`super::check_manifest`] for a [`ManifestLocation`], with per-dependency facts.
///
/// Verdicts come only from the findings; the facts repeat what the analysis already holds,
/// except the trust signal, which [`InspectDepth::Full`] fetches when supply-chain signals are
/// enabled and the network is on.
///
/// # Errors
///
/// Same as [`super::check_manifest`].
///
/// # Examples
///
/// ```no_run
/// use std::path::Path;
/// use std::sync::Arc;
///
/// use deps_cli::analyze::ManifestLocation;
/// use deps_cli::report::{CheckContext, InspectDepth, inspect_manifest};
/// use deps_core::Ecosystem;
///
/// # async fn run(ecosystem: Arc<dyn Ecosystem>, ctx: CheckContext) {
/// let path = Path::new("/project/Cargo.toml");
/// let inspection = inspect_manifest(
///     ManifestLocation::File(path),
///     &ecosystem,
///     path,
///     "[dependencies]",
///     &ctx,
///     InspectDepth::Full,
/// )
/// .await
/// .unwrap();
/// for dependency in inspection.dependencies() {
///     println!("{} {:?}", dependency.name(), dependency.latest());
/// }
/// # }
/// ```
pub async fn inspect_manifest(
    location: ManifestLocation<'_>,
    ecosystem: &Arc<dyn Ecosystem>,
    display_path: &Path,
    content: &str,
    ctx: &CheckContext,
    depth: InspectDepth,
) -> Result<ManifestInspection, CheckError> {
    let Classified {
        analysis,
        result,
        attributed,
    } = super::classify_manifest(location, ecosystem, display_path, content, ctx).await?;
    let trust_enabled = depth == InspectDepth::Full
        && ctx.policy.supply_chain.enabled
        && !ctx.policy.network.offline;

    let formatter = ecosystem.formatter();
    let mut dependencies = Vec::new();
    let mut targets: Vec<Option<(DepsDevTarget, String)>> = Vec::new();
    let mut unresolved = 0;
    analysis
        .parse_result
        .for_each_formatted_dependency(&mut |bound| {
            let dep = bound.dependency();
            let key = PackageKey::new(dep.name(), formatter);
            let in_use = bound.resolve_in_use_version(
                &key,
                &analysis.resolved_versions,
                Some(&analysis.resolved_version_candidates),
                analysis.ecosystem_id,
            );
            let requirement = dep.version_requirement();
            let entry = cached_package_versions(&analysis.cached_versions, dep, formatter)
                .map(|versions| versions.for_declaration(requirement, formatter));
            let cached = entry.as_deref();
            let registry_source = matches!(
                dep.source(),
                DependencySource::Registry | DependencySource::AlternateRegistry { .. }
            );
            let latest_satisfying = match (depth, requirement, cached) {
                (InspectDepth::Full, Some(requirement), Some(versions)) if registry_source => {
                    match latest_satisfying(
                        bound.formatter(),
                        requirement,
                        versions,
                        in_use.as_ref(),
                    ) {
                        LatestSatisfying::Listed(version) => Some(LatestSatisfying::Listed(
                            ConcreteVersion::new(sanitize_message_for_display(version.as_str())),
                        )),
                        LatestSatisfying::NoneListed => Some(LatestSatisfying::NoneListed),
                        LatestSatisfying::Unmodellable => {
                            unresolved += 1;
                            Some(LatestSatisfying::Unmodellable)
                        }
                    }
                }
                _ => None,
            };
            let target = in_use
                .as_ref()
                .filter(|_| trust_enabled)
                .and_then(|version| {
                    let target = DepsDevClient::trust_target(
                        analysis.ecosystem_id,
                        ctx.policy.network.mode(),
                        dep,
                        formatter,
                    )?;
                    Some((target, version.as_str().to_string()))
                });
            targets.push(target);
            dependencies.push(DependencyFacts {
                name: redact_name_for_diagnostic(dep.name()),
                requirement: requirement.map(redact_requirement_for_diagnostic),
                in_use: in_use.map(|v| sanitize_message_for_display(v.as_str())),
                latest: cached.map(|v| sanitize_message_for_display(v.latest.as_str())),
                latest_published_at: cached.and_then(|v| v.published_at),
                latest_satisfying,
                licenses: analysis
                    .licenses
                    .get(key.normalized())
                    .map(|licenses| {
                        licenses
                            .iter()
                            .map(|license| sanitize_message_for_display(license))
                            .collect()
                    })
                    .unwrap_or_default(),
                trust: None,
                findings: Vec::new(),
            });
        });
    for (finding, dependency) in attributed.iter().enumerate() {
        if let Some(facts) = dependency.and_then(|index| dependencies.get_mut(index)) {
            facts.findings.push(finding);
        }
    }

    let trust = fetch_trust(&ctx.deps_dev, targets).await;
    for ((facts, signal), licenses) in dependencies
        .iter_mut()
        .zip(trust.signals)
        .zip(trust.licenses)
    {
        facts.trust = signal;
        // Same fallback as the hover: deps.dev, where the registry declared no license.
        if facts.licenses.is_empty() {
            facts.licenses = licenses;
        }
    }
    let truncated_at = analysis
        .parse_result
        .dependency_truncation()
        .map(|_| dependencies.len());
    Ok(ManifestInspection {
        result,
        dependencies,
        anchor: match location {
            ManifestLocation::File(_) => Anchor::File,
            ManifestLocation::Unsaved(_) => Anchor::Unsaved,
        },
        latest_satisfying_unresolved: unresolved,
        trust_unavailable: trust.unavailable,
        trust_cap_reached: trust.cap_reached,
        truncated_at,
    })
}

struct Trust {
    signals: Vec<Option<TrustFacts>>,
    /// The licenses deps.dev reports for each target, sanitized.
    licenses: Vec<Vec<String>>,
    unavailable: usize,
    cap_reached: bool,
}

async fn fetch_trust(
    client: &DepsDevClient,
    targets: Vec<Option<(DepsDevTarget, String)>>,
) -> Trust {
    let mut wanted = Vec::new();
    let mut seen = HashSet::new();
    let mut cap_reached = false;
    for target in targets.iter().flatten() {
        if seen.contains(target) {
            continue;
        }
        if seen.len() == MAX_TRUST_LOOKUPS {
            cap_reached = true;
            continue;
        }
        seen.insert(target.clone());
        wanted.push(target.clone());
    }
    let found: HashMap<(DepsDevTarget, String), SupplyChainTrustSignal> = stream::iter(wanted)
        .map(|key| async move {
            let signal = client.trust_signal(&key.0, &key.1).await;
            signal.map(|signal| (key, signal))
        })
        .buffer_unordered(TRUST_CONCURRENCY)
        .filter_map(std::future::ready)
        .collect()
        .await;

    let licenses = targets
        .iter()
        .map(|target| {
            target
                .as_ref()
                .and_then(|target| found.get(target))
                .map(|signal| {
                    signal
                        .licenses
                        .iter()
                        .map(|license| sanitize_message_for_display(license))
                        .collect()
                })
                .unwrap_or_default()
        })
        .collect();
    let mut unavailable = 0;
    let signals = targets
        .into_iter()
        .map(|target| {
            let target = target?;
            let facts = found
                .get(&target)
                .filter(|signal| signal.scorecard.is_some() || signal.provenance.is_some())
                .map(|signal| TrustFacts {
                    scorecard: signal.scorecard.clone(),
                    provenance: signal.provenance,
                });
            unavailable += usize::from(facts.is_none());
            facts
        })
        .collect();
    Trust {
        signals,
        licenses,
        unavailable,
        cap_reached,
    }
}

#[cfg(all(
    test,
    feature = "test-util",
    feature = "cargo",
    feature = "npm",
    feature = "pypi",
    feature = "go",
    feature = "bundler",
    feature = "dart",
    feature = "maven",
    feature = "gradle",
    feature = "swift",
    feature = "composer",
    feature = "nuget",
    feature = "deno",
    feature = "github-actions",
    feature = "gitlab-ci",
    feature = "pre-commit"
))]
#[path = "../../tests/fixtures/ecosystems.rs"]
mod ecosystem_fixtures;

#[cfg(all(test, feature = "test-util", feature = "cargo"))]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use deps_core::EcosystemId;
    use deps_core::net_policy::MapEnv;
    use deps_core::osv::OsvEndpoint;
    use deps_core::policy_config::{CachePersistence, PolicyConfig};

    use super::*;
    use crate::runtime::build_runtime_handles;

    #[expect(clippy::unwrap_used, reason = "test fixture")]
    async fn requests_at(depth: InspectDepth) -> (usize, ManifestInspection) {
        let mut server = mockito::Server::new_async().await;
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&hits);
        let _any = server
            .mock("GET", mockito::Matcher::Any)
            .with_body_from_request(move |_| {
                counter.fetch_add(1, Ordering::SeqCst);
                br#"{"name":"serde","vers":"1.0.0","deps":[],"cksum":"0","features":{},"yanked":false}"#
                    .to_vec()
            })
            .create_async()
            .await;
        let mut policy = PolicyConfig::default();
        policy.cache.persistence = CachePersistence::Memory;
        policy.supply_chain.enabled = false;
        policy.diagnostics.vulnerabilities_enabled = false;
        let env = MapEnv::new().with_var("DEPS_CLI_TEST_HTTP_MIRROR", &server.url());
        let (handles, _) = build_runtime_handles(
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
        let path = dir.path().join("Cargo.toml");
        let ecosystem = handles
            .ecosystem_registry()
            .get(EcosystemId::Cargo)
            .unwrap();

        let inspection = inspect_manifest(
            ManifestLocation::File(&path),
            &ecosystem,
            Path::new("Cargo.toml"),
            "[dependencies]\nserde = \"1\"\n",
            &ctx,
            depth,
        )
        .await
        .unwrap();
        (hits.load(Ordering::SeqCst), inspection)
    }

    #[tokio::test]
    async fn full_depth_adds_no_registry_request() {
        let (findings_hits, plain) = requests_at(InspectDepth::Findings).await;
        let (full_hits, full) = requests_at(InspectDepth::Full).await;

        assert!(findings_hits > 0);
        assert_eq!(findings_hits, full_hits);
        assert_eq!(plain.dependencies()[0].latest_satisfying(), None);
        assert_eq!(
            full.dependencies()[0].latest_satisfying(),
            Some(&LatestSatisfying::Listed(ConcreteVersion::new("1.0.0")))
        );
    }

    /// A manifest of `names` locked at 1.0.0, inspected with deps.dev answering `status`.
    /// Returns the deps.dev request count and the inspection.
    #[expect(clippy::unwrap_used, reason = "test fixture")]
    async fn inspect_locked(
        names: &[String],
        status: usize,
        adjust: fn(&mut PolicyConfig),
    ) -> (usize, ManifestInspection) {
        let mut server = mockito::Server::new_async().await;
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&hits);
        let _deps_dev = server
            .mock("GET", mockito::Matcher::Regex("api.deps.dev".to_string()))
            .match_query(mockito::Matcher::Any)
            .with_status(status)
            .with_body_from_request(move |_| {
                counter.fetch_add(1, Ordering::SeqCst);
                br#"{"licenses":["MIT"]}"#.to_vec()
            })
            .expect_at_least(0)
            .create_async()
            .await;
        let _index = server
            .mock(
                "GET",
                mockito::Matcher::Regex("index.crates.io".to_string()),
            )
            .with_status(404)
            .expect_at_least(0)
            .create_async()
            .await;
        let mut policy = PolicyConfig::default();
        policy.cache.persistence = CachePersistence::Memory;
        policy.diagnostics.vulnerabilities_enabled = false;
        adjust(&mut policy);
        let env = MapEnv::new().with_var("DEPS_CLI_TEST_HTTP_MIRROR", &server.url());
        let (handles, _) = build_runtime_handles(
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
        let mut manifest = "[dependencies]\n".to_string();
        let mut lock = String::new();
        for (index, name) in names.iter().enumerate() {
            manifest.push_str(&format!(
                "dep{index} = {{ package = \"{name}\", version = \"1\" }}\n"
            ));
        }
        for name in names.iter().collect::<std::collections::BTreeSet<_>>() {
            lock.push_str(&format!(
                "[[package]]\nname = \"{name}\"\nversion = \"1.0.0\"\n\
                 source = \"registry+https://github.com/rust-lang/crates.io-index\"\n"
            ));
        }
        std::fs::write(dir.path().join("Cargo.lock"), lock).unwrap();
        let ecosystem = handles
            .ecosystem_registry()
            .get(EcosystemId::Cargo)
            .unwrap();

        let inspection = inspect_manifest(
            ManifestLocation::File(&dir.path().join("Cargo.toml")),
            &ecosystem,
            Path::new("Cargo.toml"),
            &manifest,
            &ctx,
            InspectDepth::Full,
        )
        .await
        .unwrap();
        (hits.load(Ordering::SeqCst), inspection)
    }

    fn crates(count: usize) -> Vec<String> {
        (0..count).map(|index| format!("crate{index}")).collect()
    }

    #[tokio::test]
    async fn trust_licenses_fill_in_where_the_registry_declared_none() {
        let (hits, inspection) = inspect_locked(&crates(1), 200, |_| {}).await;

        assert_eq!(hits, 1);
        assert_eq!(inspection.dependencies()[0].licenses(), ["MIT"]);
    }

    #[tokio::test]
    async fn trust_lookups_are_capped_and_the_rest_counted_unavailable() {
        let (hits, inspection) = inspect_locked(&crates(MAX_TRUST_LOOKUPS + 1), 404, |_| {}).await;

        assert_eq!(hits, MAX_TRUST_LOOKUPS);
        assert!(inspection.trust_cap_reached());
        assert_eq!(inspection.trust_unavailable(), MAX_TRUST_LOOKUPS + 1);
    }

    #[tokio::test]
    async fn a_dependency_declared_twice_is_looked_up_once() {
        let (hits, inspection) =
            inspect_locked(&["twice".into(), "twice".into()], 404, |_| {}).await;

        assert_eq!(hits, 1);
        assert!(!inspection.trust_cap_reached());
        assert_eq!(inspection.trust_unavailable(), 2);
    }

    #[tokio::test]
    async fn disabled_signals_and_offline_mode_send_nothing() {
        let adjustments: [fn(&mut PolicyConfig); 2] = [
            |policy| policy.supply_chain.enabled = false,
            |policy| policy.network.offline = true,
        ];
        for adjust in adjustments {
            let (hits, inspection) = inspect_locked(&crates(1), 200, adjust).await;

            assert_eq!(hits, 0);
            assert_eq!(inspection.trust_unavailable(), 0);
        }
    }

    #[cfg(all(
        feature = "npm",
        feature = "pypi",
        feature = "go",
        feature = "bundler",
        feature = "dart",
        feature = "maven",
        feature = "gradle",
        feature = "swift",
        feature = "composer",
        feature = "nuget",
        feature = "deno",
        feature = "github-actions",
        feature = "gitlab-ci",
        feature = "pre-commit"
    ))]
    mod depth_parity {
        use super::super::ecosystem_fixtures::{MANIFESTS, responses};
        use super::*;

        /// Inspects `manifest` against a mock standing in for every registry, returning the
        /// request count and the inspection.
        #[expect(clippy::unwrap_used, reason = "test fixture")]
        async fn requests_for(
            manifest: (&str, &str),
            depth: InspectDepth,
        ) -> (usize, ManifestInspection) {
            let (relative, content) = manifest;
            let mut server = mockito::Server::new_async().await;
            let hits = Arc::new(AtomicUsize::new(0));
            let counter = Arc::clone(&hits);
            let bodies: HashMap<&str, String> = responses().into_iter().collect();
            let found = bodies.clone();
            let _any = server
                .mock("GET", mockito::Matcher::Any)
                .with_status_code_from_request(move |request| {
                    let path = request.path();
                    if found.contains_key(path) { 200 } else { 404 }
                })
                .with_body_from_request(move |request| {
                    counter.fetch_add(1, Ordering::SeqCst);
                    bodies
                        .get(request.path())
                        .map(|body| body.clone().into_bytes())
                        .unwrap_or_default()
                })
                .expect_at_least(0)
                .create_async()
                .await;
            let mut policy = PolicyConfig::default();
            policy.cache.persistence = CachePersistence::Memory;
            policy.supply_chain.enabled = false;
            policy.diagnostics.vulnerabilities_enabled = false;
            let env = MapEnv::new().with_var("DEPS_CLI_TEST_HTTP_MIRROR", &server.url());
            let (handles, _) = build_runtime_handles(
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
            let path = dir.path().join(relative);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, content).unwrap();
            let ecosystem = handles
                .ecosystem_registry()
                .for_uri(&url::Url::from_file_path(&path).unwrap())
                .unwrap();

            let inspection = inspect_manifest(
                ManifestLocation::File(&path),
                &ecosystem,
                Path::new(relative),
                content,
                &ctx,
                depth,
            )
            .await
            .unwrap();
            (hits.load(Ordering::SeqCst), inspection)
        }

        #[tokio::test]
        async fn full_depth_adds_no_registry_request_in_any_ecosystem() {
            for manifest in MANIFESTS {
                let (findings_hits, _) = requests_for(manifest, InspectDepth::Findings).await;
                let (full_hits, full) = requests_for(manifest, InspectDepth::Full).await;

                let name = manifest.0;
                assert!(findings_hits > 0, "{name}");
                assert_eq!(findings_hits, full_hits, "{name}");
                // Without a fetched version list the parity would hold vacuously.
                assert!(full.dependencies()[0].latest().is_some(), "{name}");
                assert!(
                    full.dependencies()[0].latest_satisfying().is_some(),
                    "{name}"
                );
            }
        }
    }
}
