//! #2311 acceptance: `update` leaves an npm `peerDependencies` range alone, with or without a
//! release-age hold on `latest`, and still updates the same package's `dependencies` entry.

#![cfg(feature = "npm")]
#![expect(clippy::expect_used, reason = "test code")]

use std::assert_matches;
use std::path::PathBuf;
use std::sync::Arc;

use deps_cli::analyze::{AnalysisScope, analyze_manifest};
use deps_cli::exit::update_exit_code;
use deps_cli::report::CheckContext;
use deps_cli::update::ignore::IgnoreRules;
use deps_cli::update::{Outcome, PlannedUpdateItem, SkipReason, UpdatePlan, plan_updates};
use deps_core::lsp_helpers::exemption::OperatorExemptions;
use deps_core::net_policy::{MapEnv, PRIVATE_REGISTRY_HOSTS_ENV, RegistryEnvironment};
use deps_core::osv::OsvClient;
use deps_core::policy_config::{PolicyConfig, RegistriesConfig, WorkspaceRegistriesSetting};
use deps_core::{DependencyKind, Ecosystem, EcosystemId, EcosystemRegistry, HttpCache};
use deps_engine::setup::{EcosystemRuntime, register_ecosystems};
use native_advisory::{DAY, now_secs, rfc3339};

#[path = "../native_advisory/mod.rs"]
mod native_advisory;

const MANIFEST: &str =
    r#"{"name":"x","dependencies":{"widget":"^4.0.0"},"peerDependencies":{"widget":"^3.0.0"}}"#;
const WINDOW_7D: &str = "min-release-age=7\n";

struct Fixture {
    _registry: mockito::ServerGuard,
    _osv: mockito::ServerGuard,
    _mocks: Vec<mockito::Mock>,
    _dir: tempfile::TempDir,
    manifest: PathBuf,
    ctx: CheckContext,
    ecosystem: Arc<dyn Ecosystem>,
}

/// A registry whose `latest` 8.4.1 is `latest_age` seconds old and whose previous release
/// 8.3.5 is old enough to clear any window.
async fn fixture(npmrc_extra: &str, latest_age: i64) -> Fixture {
    let mut registry = mockito::Server::new_async().await;
    let abbreviated = registry
        .mock("GET", "/widget")
        .match_header("accept", "application/vnd.npm.install-v1+json")
        .with_status(200)
        .with_body(
            r#"{"dist-tags":{"latest":"8.4.1"},"versions":{"3.0.0":{},"4.0.0":{},"8.3.5":{},"8.4.1":{}}}"#,
        )
        .expect_at_least(0)
        .create_async()
        .await;
    let old = rfc3339(now_secs() - 100 * DAY);
    let full = registry
        .mock("GET", "/widget")
        .match_header("accept", "application/json")
        .with_status(200)
        .with_body(format!(
            r#"{{"time":{{"3.0.0":"{old}","4.0.0":"{old}","8.3.5":"{old}","8.4.1":"{}"}}}}"#,
            rfc3339(now_secs() - latest_age)
        ))
        .expect_at_least(0)
        .create_async()
        .await;
    let mut osv = mockito::Server::new_async().await;
    let osv_mock = osv
        .mock("POST", "/v1/querybatch")
        .with_status(200)
        .with_body(r#"{"results":[{"vulns":[]},{"vulns":[]}]}"#)
        .expect_at_least(0)
        .create_async()
        .await;

    let dir = tempfile::tempdir().expect("temp dir");
    let root = dir.path().canonicalize().expect("canonical");
    std::fs::write(
        root.join(".npmrc"),
        format!("registry={}/\n{npmrc_extra}", registry.url()),
    )
    .expect("npmrc");
    std::fs::write(root.join("package-lock.json"), "{}").expect("lock");
    let manifest = root.join("package.json");
    std::fs::write(&manifest, MANIFEST).expect("manifest");

    let policy = PolicyConfig {
        registries: RegistriesConfig::new()
            .with_workspace_registries(WorkspaceRegistriesSetting::All),
        ..PolicyConfig::default()
    };
    let host = registry.host_with_port();
    let env = MapEnv::new().with_var(
        PRIVATE_REGISTRY_HOSTS_ENV,
        host.split(':').next().expect("host"),
    );
    let runtime = EcosystemRuntime::from_policy(&policy, &RegistryEnvironment::read(&env));
    let cache = Arc::new(HttpCache::with_policy(Arc::clone(&runtime.policy)));
    let ecosystems = EcosystemRegistry::new();
    let _ = register_ecosystems(&ecosystems, Arc::clone(&cache), &runtime);
    let ecosystem = ecosystems.get(EcosystemId::Npm).expect("npm registered");
    let ctx = CheckContext {
        cache: Arc::clone(&cache),
        osv: Arc::new(OsvClient::for_test(Arc::clone(&cache), osv.url())),
        deps_dev: Arc::new(deps_core::DepsDevClient::new(Arc::clone(&cache))),
        lockfile_cache: Arc::new(deps_core::lockfile::LockFileCache::new()),
        advisory_exemptions: Arc::new(OperatorExemptions::none()),
        policy,
    };
    Fixture {
        _registry: registry,
        _osv: osv,
        _mocks: vec![abbreviated, full, osv_mock],
        _dir: dir,
        manifest,
        ctx,
        ecosystem,
    }
}

impl Fixture {
    async fn update_plan(&self) -> UpdatePlan {
        let analysis = analyze_manifest(
            &self.ecosystem,
            &self.manifest,
            MANIFEST,
            &self.ctx,
            AnalysisScope::update_default(),
        )
        .await
        .expect("analyze_manifest");
        let reparse = deps_core::edit::EcosystemReparse {
            ecosystem: &self.ecosystem,
            uri: &analysis.uri,
        };
        plan_updates(
            &analysis,
            MANIFEST,
            &reparse,
            &[],
            &IgnoreRules::empty(),
            self.ctx.policy.freshness.to_freshness(),
            analysis.now,
        )
    }
}

fn item_of(plan: &UpdatePlan, kind: DependencyKind) -> &PlannedUpdateItem {
    plan.items
        .iter()
        .find(|item| item.dependency_kind == Some(kind))
        .expect("an item of this kind")
}

fn assert_peer_reported_and_dependency_updated(plan: &UpdatePlan, normal_target: &str) {
    let peer = item_of(plan, DependencyKind::Peer);
    assert_eq!(
        peer.outcome,
        Outcome::Skipped {
            reason: SkipReason::PeerRange,
            target: peer.target().cloned(),
        },
        "{:#?}",
        plan.items
    );
    assert!(
        peer.target().is_some(),
        "the report names the newest version"
    );
    let normal = item_of(plan, DependencyKind::Normal);
    assert_eq!(
        normal.target().map(deps_core::ConcreteVersion::as_str),
        Some(normal_target),
        "{:#?}",
        plan.items
    );
    assert_matches!(normal.outcome, Outcome::Applied { .. }, "{normal:#?}");
    assert_eq!(
        plan.items
            .iter()
            .filter(|item| matches!(item.outcome, Outcome::Applied { .. }))
            .count(),
        1,
        "the peer range is never an applied edit"
    );
}

#[tokio::test]
async fn peer_range_is_reported_not_rewritten_without_a_hold() {
    let fx = fixture("", 3 * DAY).await;
    let plan = fx.update_plan().await;
    assert_peer_reported_and_dependency_updated(&plan, "8.4.1");
}

#[tokio::test]
async fn peer_range_is_not_pinned_exactly_while_latest_is_held() {
    let fx = fixture(WINDOW_7D, 3 * DAY).await;
    let plan = fx.update_plan().await;
    let peer = item_of(&plan, DependencyKind::Peer);
    assert_matches!(
        peer.outcome,
        Outcome::Skipped {
            reason: SkipReason::PeerRange,
            ..
        },
        "{:#?}",
        plan.items
    );
}

#[tokio::test]
async fn peer_range_skip_is_exit_neutral() {
    let fx = fixture("", 3 * DAY).await;
    let mut plan = fx.update_plan().await;
    plan.items
        .retain(|item| item.dependency_kind == Some(DependencyKind::Peer));
    let run = deps_cli::update::UpdateRun {
        plan,
        lockfile: deps_cli::update::regen::LockfileOutcome::NotApplicable(
            deps_cli::update::regen::NotApplicableReason::NothingApplied,
        ),
    };
    assert_eq!(update_exit_code(&run), 0);
}
