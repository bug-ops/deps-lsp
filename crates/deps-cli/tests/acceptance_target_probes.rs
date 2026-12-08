//! #2422 acceptance: exact write targets reach the probe pass through `run_target_probes`.
//!
//! GitHub and OSV are `mockito` servers.

#![cfg(feature = "github-actions")]
#![expect(clippy::expect_used, reason = "test code")]

use std::path::PathBuf;
use std::sync::Arc;

use deps_cli::analyze::{AnalysisScope, ManifestAnalysis, analyze_manifest};
use deps_cli::report::CheckContext;
use deps_cli::update::ignore::IgnoreRules;
use deps_cli::update::{Outcome, SkipReason, UpdatePlan};
use deps_core::edit::UnplannableReason;
use deps_core::lsp_helpers::exemption::OperatorExemptions;
use deps_core::lsp_helpers::{ProbeEffect, ProbeTarget, ProbeTargets};
use deps_core::osv::OsvClient;
use deps_core::policy_config::PolicyConfig;
use deps_core::{ConcreteVersion, Ecosystem, HttpCache, NetworkMode, NormalizedName};
use deps_engine::probe::run_target_probes;
use deps_github_actions::GithubActionsEcosystem;

const FIX_IN_V2: Option<(&str, &str)> = Some(("1.0.0", "2.0.0"));
const ADVISORY: &str = "GHSA-2222-2222-2222";

fn sha(c: char) -> String {
    c.to_string().repeat(40)
}

struct Fixture {
    _github: mockito::ServerGuard,
    _osv: mockito::ServerGuard,
    _mocks: Vec<mockito::Mock>,
    _dir: tempfile::TempDir,
    manifest: PathBuf,
    content: String,
    ctx: CheckContext,
    ecosystem: Arc<dyn Ecosystem>,
}

/// `tags` are `(name, commit-sha)` pairs served as the repository's complete tag list;
/// `vulnerable` is the `(introduced, fixed)` range of the one advisory OSV reports, if any.
async fn fixture(
    uses_ref: &str,
    tags: &[(&str, String)],
    vulnerable: Option<(&str, &str)>,
) -> Fixture {
    let mut github = mockito::Server::new_async().await;
    let body = format!(
        "[{}]",
        tags.iter()
            .map(|(name, sha)| format!(
                    r#"{{"name":"{name}","commit":{{"sha":"{sha}","url":"https://api.github.com/repos/actions/checkout/commits/{sha}"}}}}"#
                ))
            .collect::<Vec<_>>()
            .join(",")
    );
    let tags_mock = github
        .mock("GET", "/repos/actions/checkout/tags")
        .match_query(mockito::Matcher::Any)
        .with_status(200)
        .with_body(body)
        .create_async()
        .await;

    let mut osv = mockito::Server::new_async().await;
    let (introduced, fixed) = vulnerable.unwrap_or(("0", "0"));
    let vulns = if vulnerable.is_some() {
        format!(r#"{{"id":"{ADVISORY}","modified":"2023-01-01T00:00:00Z"}}"#)
    } else {
        String::new()
    };
    let batch = osv
        .mock("POST", "/v1/querybatch")
        .with_status(200)
        .with_body(format!(r#"{{"results":[{{"vulns":[{vulns}]}}]}}"#))
        .expect_at_least(0)
        .create_async()
        .await;
    let record = osv
        .mock("GET", format!("/v1/vulns/{ADVISORY}").as_str())
        .with_status(200)
        .with_body(format!(
            r#"{{"id":"{ADVISORY}","modified":"2023-01-01T00:00:00Z","summary":"s",
            "database_specific":{{"severity":"HIGH"}},
            "affected":[{{"package":{{"name":"actions/checkout","ecosystem":"GitHub Actions"}},
            "ranges":[{{"type":"SEMVER","events":[{{"introduced":"{introduced}"}},{{"fixed":"{fixed}"}}]}}]}}]}}"#
        ))
        .expect_at_least(0)
        .create_async()
        .await;

    let dir = tempfile::tempdir().expect("project dir");
    let workflows = dir.path().join(".github/workflows");
    std::fs::create_dir_all(&workflows).expect("workflows dir");
    let manifest = workflows.join("ci.yml");
    let content = format!(
        "name: ci\non: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@{uses_ref}\n"
    );
    std::fs::write(&manifest, &content).expect("write workflow");

    let cache = Arc::new(HttpCache::new());
    let policy = PolicyConfig::default();
    let ctx = CheckContext {
        cache: Arc::clone(&cache),
        osv: Arc::new(OsvClient::for_test(Arc::clone(&cache), osv.url())),
        deps_dev: Arc::new(deps_core::DepsDevClient::new(Arc::clone(&cache))),
        lockfile_cache: Arc::new(deps_core::lockfile::LockFileCache::new()),
        policy,
        advisory_exemptions: Arc::new(OperatorExemptions::none()),
    };
    let ecosystem: Arc<dyn Ecosystem> =
        Arc::new(GithubActionsEcosystem::for_test(cache, github.url()));

    Fixture {
        _github: github,
        _osv: osv,
        _mocks: vec![tags_mock, batch, record],
        _dir: dir,
        manifest,
        content,
        ctx,
        ecosystem,
    }
}

const CALL: &str = "jobs:\n  b:\n    uses: actions/checkout/.github/workflows/old.yml@v1.0.0\n";

fn releases() -> Vec<(&'static str, String)> {
    vec![
        ("v1.0.0", sha('a')),
        ("v2.0.0", sha('b')),
        ("v3.0.0", sha('c')),
    ]
}

/// The called workflow answers `status` at `git_ref`, expecting `hits` requests.
async fn contents(f: &mut Fixture, git_ref: &str, status: usize, hits: usize) -> mockito::Mock {
    f._github
        .mock(
            "GET",
            "/repos/actions/checkout/contents/.github/workflows/old.yml",
        )
        .match_query(mockito::Matcher::UrlEncoded("ref".into(), git_ref.into()))
        .with_status(status)
        .with_body("{}")
        .expect(hits)
        .create_async()
        .await
}

async fn calling_fixture() -> Fixture {
    let mut f = fixture("v1.0.0", &releases(), FIX_IN_V2).await;
    f.content = CALL.to_string();
    std::fs::write(&f.manifest, &f.content).expect("write workflow");
    f
}

async fn analyze(f: &Fixture) -> ManifestAnalysis {
    analyze_manifest(
        &f.ecosystem,
        &f.manifest,
        &f.content,
        &f.ctx,
        AnalysisScope::vulnerabilities_only(),
    )
    .await
    .expect("analyze_manifest")
}

async fn security_plan(f: &Fixture, analysis: &ManifestAnalysis) -> UpdatePlan {
    deps_cli::update::security::plan_security_updates(
        analysis,
        f.ecosystem.as_ref(),
        &f.ctx.osv,
        &[],
        &IgnoreRules::empty(),
        f.ctx.policy.freshness.to_freshness(),
        f.ctx.policy.cache.fetch_timeout,
    )
    .await
}

fn assert_withheld(plan: &UpdatePlan) {
    let [item] = plan.items.as_slice() else {
        panic!("one item expected: {:#?}", plan.items);
    };
    std::assert_matches!(
        &item.outcome,
        Outcome::Skipped {
            reason: SkipReason::NotSafelyEditable(UnplannableReason::CalledPathMissing),
            ..
        }
    );
}

fn targets_of(analysis: &ManifestAnalysis, version: &str) -> ProbeTargets {
    let dependencies = analysis.parse_result.dependencies();
    let [dep] = dependencies.as_slice() else {
        panic!("one dependency expected");
    };
    let target = || ProbeTarget {
        package: NormalizedName::for_test(dep.name().as_str()),
        name_range: dep.name_range(),
        version: ConcreteVersion::new(version),
    };
    let mut targets = ProbeTargets::default();
    assert!(targets.is_empty());
    assert!(targets.insert(target()));
    assert!(!targets.insert(target()), "a duplicate is refused");
    assert!(!targets.is_empty());
    targets
}

/// Also pins the B1 gate: with the latest present, analysis asks no older ref, so the one
/// request for `v2.0.0` is the target probe's.
#[tokio::test]
async fn run_target_probes_withholds_an_absent_exact_target() {
    let mut f = calling_fixture().await;
    let latest = contents(&mut f, "v3.0.0", 200, 1).await;
    let older = contents(&mut f, "v2.0.0", 404, 1).await;
    let analysis = analyze(&f).await;
    let targets = targets_of(&analysis, "2.0.0");

    let report = run_target_probes(
        analysis.parse_result.as_ref(),
        &targets,
        NetworkMode::Online,
    )
    .await;

    assert_eq!(report.effect, ProbeEffect::Republish);
    assert_eq!(report.issued, 1);
    assert_withheld(&security_plan(&f, &analysis).await);
    latest.assert_async().await;
    older.assert_async().await;
}

#[tokio::test]
async fn run_target_probes_offline_issues_no_request() {
    let mut f = calling_fixture().await;
    let _latest = contents(&mut f, "v3.0.0", 200, 1).await;
    let older = contents(&mut f, "v2.0.0", 404, 0).await;
    let analysis = analyze(&f).await;
    let targets = targets_of(&analysis, "2.0.0");

    let report = run_target_probes(
        analysis.parse_result.as_ref(),
        &targets,
        NetworkMode::Offline,
    )
    .await;

    assert_eq!(report.issued, 0);
    assert_eq!(report.effect, ProbeEffect::Unchanged);
    older.assert_async().await;
}
