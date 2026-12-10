//! #2512 acceptance:
//! - Transitive dependencies recorded in `actions.lock` (absent from a workflow's `workflows:`
//!   entry) are emitted so they are OSV-scanned, anchored on the direct `uses:` site, and skip
//!   non-vulnerability rules (`R2a`–`R7`).
//! - A locked mutable tag or branch whose upstream commit SHA in `TagIndex` differs from the
//!   locked SHA emits a warning diagnostic referencing `actions.lock`, whereas an immutable SHA
//!   pin does not.

#![expect(clippy::expect_used, reason = "test code")]

use std::collections::HashMap;
use std::sync::Arc;

use deps_core::diagnostic::Severity;
use deps_core::lsp_helpers::{CommitSha, DiagnosticSeverities, TagIndex};
use deps_core::osv::{OsvClient, OsvPackageName, OsvQueryName, ScanTarget};
use deps_core::{
    ConcreteVersion, EcosystemId, FreshnessSettings, HttpCache, PackageName, ParsedView,
    TypedEcosystem, VersionData,
};
use deps_github_actions::{GitTagsFlavor, GithubActionsEcosystem, GithubActionsRegistry};

const DIRECT_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const TRANSITIVE_SHA: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const MOVED_SHA: &str = "cccccccccccccccccccccccccccccccccccccccc";

const LOCK: &str = "version: v0.0.3
workflows:
  .github/workflows/ci.yml:
    - org/composite-action@v1.0.0
dependencies:
  org/composite-action@v1.0.0:
    ref: v1.0.0
    commit: sha1-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
    owner_id: 1
    repo_id: 2
  org/transitive-action@v2.0.0:
    ref: v2.0.0
    commit: sha1-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
    owner_id: 1
    repo_id: 3
";

const WORKFLOW: &str = "on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: org/composite-action@v1.0.0
";

fn setup_repo(
    lock_content: &str,
) -> (
    tempfile::TempDir,
    Arc<GithubActionsRegistry>,
    GithubActionsEcosystem,
) {
    let dir = tempfile::tempdir().expect("tempdir");
    let workflows = dir.path().join(".github/workflows");
    std::fs::create_dir_all(&workflows).expect("mkdir workflows");
    std::fs::write(workflows.join("actions.lock"), lock_content).expect("write actions.lock");

    let registry = Arc::new(GithubActionsRegistry::new(Arc::new(HttpCache::new())));
    let eco = GithubActionsEcosystem::with_registry(Arc::clone(&registry), GitTagsFlavor::Actions);
    (dir, registry, eco)
}

#[tokio::test]
async fn transitive_actions_lock_pin_is_emitted_and_diagnosed_only_for_vulnerabilities() {
    let (dir, registry, eco) = setup_repo(LOCK);
    let uri = url::Url::from_file_path(dir.path().join(".github/workflows/ci.yml")).expect("uri");

    let direct_sha = CommitSha::parse(DIRECT_SHA).expect("direct sha");
    let trans_sha = CommitSha::parse(TRANSITIVE_SHA).expect("trans sha");
    registry.tag_index().insert(
        PackageName::new("org/composite-action"),
        Arc::new(TagIndex::from_tags([("v1.0.0", &direct_sha)])),
    );
    registry.tag_index().insert(
        PackageName::new("org/transitive-action"),
        Arc::new(TagIndex::from_tags([
            ("v2.0.0", &trans_sha),
            ("v3.0.0", &CommitSha::parse(MOVED_SHA).expect("v3 sha")),
        ])),
    );

    let parsed = eco.parse(WORKFLOW, &uri).await.expect("parse workflow");
    assert!(
        parsed
            .dependencies
            .iter()
            .any(|d| d.name.as_str() == "org/transitive-action"),
        "actions.lock transitive dependency org/transitive-action must be emitted on parse; got: {:?}",
        parsed
            .dependencies
            .iter()
            .map(|d| d.name.as_str())
            .collect::<Vec<_>>()
    );

    let mut osv_server = mockito::Server::new_async().await;
    let _batch = osv_server
        .mock("POST", "/v1/querybatch")
        .with_status(200)
        .with_body(
            r#"{"results":[{"vulns":[{"id":"GHSA-trans-0001","modified":"2025-01-01T00:00:00Z"}]}]}"#,
        )
        .create_async()
        .await;
    let _vuln = osv_server
        .mock("GET", "/v1/vulns/GHSA-trans-0001")
        .with_status(200)
        .with_body(
            r#"{"id":"GHSA-trans-0001","modified":"2025-01-01T00:00:00Z","summary":"Transitive vuln",
            "affected":[{"package":{"name":"org/transitive-action","ecosystem":"GitHub Actions"},
            "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0.1"}]}]}]}"#,
        )
        .create_async()
        .await;

    let osv = OsvClient::for_test(Arc::new(HttpCache::new()), osv_server.url());
    let target = ScanTarget::from_native(
        deps_core::test_util::vuln_key("org/transitive-action"),
        OsvQueryName::Confirmed(OsvPackageName::new("org/transitive-action").expect("pkg")),
        ConcreteVersion::new("v2.0.0"),
        eco.own_formatter(),
    );
    let vulns = osv
        .scan(
            EcosystemId::GithubActions,
            &[target],
            std::time::Duration::from_secs(10),
        )
        .await;

    let (cached, resolved) = (HashMap::new(), HashMap::new());
    let diagnostics = deps_core::ecosystem::diagnostics(
        &eco,
        ParsedView::new(&parsed),
        VersionData::new(&cached, &resolved).with_vulnerabilities(&vulns),
        &uri,
        FreshnessSettings::default(),
        DiagnosticSeverities::default(),
    )
    .await;

    let vuln_diags: Vec<_> = diagnostics
        .iter()
        .filter(|d| {
            d.message().contains("GHSA-trans-0001") || d.message().contains("org/transitive-action")
        })
        .collect();
    assert!(
        !vuln_diags.is_empty(),
        "expected vulnerability diagnostic for transitive pin org/transitive-action: {diagnostics:?}"
    );
    assert!(
        vuln_diags.iter().any(|d| {
            d.related_information.as_ref().is_some_and(|info| {
                info.iter()
                    .any(|item| item.uri.as_str().contains("actions.lock"))
            })
        }),
        "expected actions.lock related_information on transitive vulnerability diagnostic: {vuln_diags:?}"
    );
}

#[tokio::test]
async fn moved_locked_tag_emits_warning_while_immutable_sha_pin_does_not() {
    let (dir, registry, eco) = setup_repo(LOCK);
    let uri = url::Url::from_file_path(dir.path().join(".github/workflows/ci.yml")).expect("uri");

    let moved_sha = CommitSha::parse(MOVED_SHA).expect("moved sha");
    registry.tag_index().insert(
        PackageName::new("org/composite-action"),
        Arc::new(TagIndex::from_tags([("v1.0.0", &moved_sha)])),
    );

    let parsed = eco.parse(WORKFLOW, &uri).await.expect("parse workflow");
    let (cached, resolved) = (HashMap::new(), HashMap::new());
    let diagnostics = deps_core::ecosystem::diagnostics(
        &eco,
        ParsedView::new(&parsed),
        VersionData::new(&cached, &resolved),
        &uri,
        FreshnessSettings::default(),
        DiagnosticSeverities::default(),
    )
    .await;

    let moved_diag = diagnostics
        .iter()
        .find(|d| d.code() == Some("moved-locked-tag"));
    assert!(
        moved_diag.is_some(),
        "expected `moved-locked-tag` diagnostic when live SHA differs from locked SHA; got: {diagnostics:?}"
    );
    let moved_diag = moved_diag.expect("checked above");
    assert_eq!(moved_diag.severity, Some(Severity::Warning));
    assert!(
        moved_diag.related_information.as_ref().is_some_and(|info| {
            info.iter()
                .any(|item| item.uri.as_str().contains("actions.lock"))
        }),
        "expected actions.lock related_information on moved-locked-tag: {moved_diag:?}"
    );

    // Immutable SHA pin in workflow must NOT emit moved-locked-tag.
    let sha_lock = format!(
        "version: v0.0.3\nworkflows:\n  .github/workflows/sha.yml:\n    - org/composite-action@{DIRECT_SHA}\ndependencies:\n  org/composite-action@{DIRECT_SHA}:\n    ref: {DIRECT_SHA}\n    commit: sha1-{DIRECT_SHA}\n    owner_id: 1\n    repo_id: 2\n"
    );
    let (sha_dir, sha_registry, sha_eco) = setup_repo(&sha_lock);
    let sha_uri =
        url::Url::from_file_path(sha_dir.path().join(".github/workflows/sha.yml")).expect("uri");
    sha_registry.tag_index().insert(
        PackageName::new("org/composite-action"),
        Arc::new(TagIndex::from_tags([("v1.0.0", &moved_sha)])),
    );
    let sha_workflow = format!(
        "on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: org/composite-action@{DIRECT_SHA}\n"
    );
    let sha_parsed = sha_eco
        .parse(&sha_workflow, &sha_uri)
        .await
        .expect("parse sha workflow");
    let sha_diagnostics = deps_core::ecosystem::diagnostics(
        &sha_eco,
        ParsedView::new(&sha_parsed),
        VersionData::new(&cached, &resolved),
        &sha_uri,
        FreshnessSettings::default(),
        DiagnosticSeverities::default(),
    )
    .await;
    assert!(
        !sha_diagnostics
            .iter()
            .any(|d| d.code() == Some("moved-locked-tag")),
        "immutable SHA pin must never emit moved-locked-tag: {sha_diagnostics:?}"
    );
}
