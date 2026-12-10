//! `actions.lock` coverage of parsed workflows (#2443, #2444, #2445, #2446).

use std::collections::HashMap;
use std::sync::Arc;

use deps_core::lsp_helpers::{CommitSha, DependencyFormatter, PinResolution, TagIndex};
use deps_core::{Dependency, ExternalLock, PackageName};

use super::*;
use crate::types::LockCoverage;

const LOCKED_SHA: &str = "8ade135a41bc03ea155e62e844d188df1ea18608";

const LOCK: &str = "version: v0.0.3
workflows:
  .github/workflows/release.yml:
    - actions/checkout@v4.1.0
dependencies:
  actions/checkout@v4.1.0:
    ref: v4.1.0
    commit: sha1-8ade135a41bc03ea155e62e844d188df1ea18608
    owner_id: 44036562
    repo_id: 197814629
";

const WORKFLOW: &str = "on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4.1.0
      - uses: actions/setup-node@v4
      - uses: $/.github/actions/hello
  call:
    uses: owner/repo/.github/workflows/x.yml@v1
  own:
    uses: $/.github/workflows/dot.yml
";

struct Repo {
    dir: tempfile::TempDir,
    ecosystem: GithubActionsEcosystem,
}

impl Repo {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join(".github/workflows")).unwrap();
        std::fs::write(dir.path().join(ACTIONS_LOCK_PATH), LOCK).unwrap();
        Self {
            dir,
            ecosystem: GithubActionsEcosystem::new(Arc::new(deps_core::HttpCache::new())),
        }
    }

    async fn parse(&self, path: &str, content: &str) -> (GithubActionsParseResult, Url) {
        let uri = Url::from_file_path(self.dir.path().join(path)).unwrap();
        (self.ecosystem.parse(content, &uri).await.unwrap(), uri)
    }

    async fn diagnostics(&self, path: &str, content: &str) -> Vec<Diagnostic> {
        let (parsed, uri) = self.parse(path, content).await;
        let (cached, resolved) = (HashMap::new(), HashMap::new());
        deps_core::ecosystem::diagnostics(
            &self.ecosystem,
            ParsedView::new(&parsed),
            deps_core::VersionData::new(&cached, &resolved),
            &uri,
            deps_core::FreshnessSettings::default(),
            deps_core::lsp_helpers::DiagnosticSeverities::default(),
        )
        .await
    }
}

fn coverage_of(parsed: &GithubActionsParseResult) -> Vec<LockCoverage> {
    parsed.dependencies.iter().map(|d| d.lock.clone()).collect()
}

#[tokio::test]
async fn coverage_follows_the_workflow_entry() {
    let repo = Repo::new();
    let (parsed, _) = repo.parse(".github/workflows/release.yml", WORKFLOW).await;
    let locked = LockCoverage::Locked {
        commit: CommitSha::parse(LOCKED_SHA),
    };
    assert_eq!(
        coverage_of(&parsed),
        [
            locked,
            LockCoverage::Missing,
            LockCoverage::Unmanaged,
            LockCoverage::Unmanaged,
            LockCoverage::Unmanaged,
        ]
    );
    assert_eq!(
        parsed.dependencies[0].external_lock(),
        Some(ExternalLock::GithubActionsLock)
    );
    assert!(parsed.invalid_declarations.is_empty());
}

/// Lock pins are repository-scoped: a sub-path action is recorded without its path.
#[tokio::test]
async fn a_sub_path_action_matches_its_repository_pin() {
    let repo = Repo::new();
    let content = "jobs:\n  a:\n    steps:\n      - uses: actions/checkout/sub/dir@v4.1.0\n";
    let (parsed, _) = repo.parse(".github/workflows/release.yml", content).await;
    assert_eq!(
        coverage_of(&parsed),
        [LockCoverage::Locked {
            commit: CommitSha::parse(LOCKED_SHA)
        }]
    );
}

#[tokio::test]
async fn a_workflow_outside_the_lock_is_unmanaged() {
    let repo = Repo::new();
    let (parsed, _) = repo.parse(".github/workflows/other.yml", WORKFLOW).await;
    assert!(
        coverage_of(&parsed)
            .iter()
            .all(|c| *c == LockCoverage::Unmanaged)
    );
}

#[tokio::test]
async fn an_action_manifest_with_a_recorded_ref_is_lock_managed_but_not_locked() {
    let repo = Repo::new();
    let content = "runs:\n  using: composite\n  steps:\n    - uses: actions/checkout@v4.1.0\n";
    let (parsed, _) = repo
        .parse(".github/actions/hello/action.yml", content)
        .await;
    assert_eq!(coverage_of(&parsed), [LockCoverage::SharedWithLock]);
}

#[tokio::test]
async fn locked_refs_are_not_mutable_and_unlisted_ones_get_their_own_finding() {
    let repo = Repo::new();
    let diagnostics = repo
        .diagnostics(".github/workflows/release.yml", WORKFLOW)
        .await;
    let found: Vec<_> = diagnostics
        .iter()
        .filter_map(|d| Some((d.range.start.line, d.code()?.to_owned())))
        .collect();
    assert_eq!(
        found,
        [
            (9, "mutable-ref-pin".to_owned()),
            (6, "unlocked-action".to_owned()),
        ]
    );
}

#[tokio::test]
async fn the_locked_commit_is_the_version_in_use() {
    let repo = Repo::new();
    let content = "jobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4.1.0\n";
    let (parsed, _) = repo.parse(".github/workflows/release.yml", content).await;
    let locked = CommitSha::parse(LOCKED_SHA).unwrap();
    let moved = CommitSha::parse(&"b".repeat(40)).unwrap();
    repo.ecosystem.formatter.tag_index.insert(
        PackageName::new("actions/checkout"),
        Arc::new(TagIndex::from_tags([
            ("v4.1.0", &moved),
            ("v4.0.0", &locked),
        ])),
    );

    let dep = &parsed.dependencies[0];
    assert_eq!(repo.ecosystem.formatter.pinned_commit(dep), Some(locked));
    let PinResolution::Resolved { pin, .. } = repo.ecosystem.formatter.resolved_pin_version(dep)
    else {
        panic!("locked commit is indexed");
    };
    assert_eq!(pin.version().as_str(), "v4.0.0");
}

#[cfg(feature = "lsp-responses")]
#[tokio::test]
async fn code_actions_on_a_locked_ref_say_to_relock() {
    let repo = Repo::new();
    let content = "jobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4.1.0\n";
    let (parsed, uri) = repo.parse(".github/workflows/release.yml", content).await;
    repo.ecosystem.formatter.tag_index.insert(
        PackageName::new("actions/checkout"),
        Arc::new(TagIndex::from_tags([(
            "v4.1.0",
            &CommitSha::parse(LOCKED_SHA).unwrap(),
        )])),
    );
    let (cached, resolved) = (HashMap::new(), HashMap::new());
    let mut actions = Vec::new();
    repo.ecosystem
        .decorate_code_actions(
            ParsedView::new(&parsed),
            Position::new(3, 34),
            &uri,
            deps_core::VersionData::new(&cached, &resolved),
            &mut actions,
        )
        .await;
    assert!(!actions.is_empty());
    assert!(
        actions
            .iter()
            .all(|a| a.title.ends_with("(then run `gh actions-lock`)")),
        "{actions:?}"
    );
}

#[tokio::test]
async fn transitive_pins_anchor_on_first_direct_uses_or_default_and_forbid_rewrite() {
    let lock = format!(
        "version: v0.0.3\nworkflows:\n  .github/workflows/ci.yml:\n    - org/composite@v1\ndependencies:\n  org/composite@v1:\n    ref: v1\n    commit: sha1-{LOCKED_SHA}\n  org/trans@v2:\n    ref: v2\n    commit: sha1-{LOCKED_SHA}\n  org/nocommit@v3:\n    ref: v3\n"
    );
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join(".github/workflows")).unwrap();
    std::fs::write(dir.path().join(ACTIONS_LOCK_PATH), lock).unwrap();
    let eco = GithubActionsEcosystem::new(Arc::new(deps_core::HttpCache::new()));
    let uri = Url::from_file_path(dir.path().join(".github/workflows/ci.yml")).unwrap();

    let parsed = eco
        .parse(
            "jobs:\n  b:\n    steps:\n      - uses: org/composite@v1\n",
            &uri,
        )
        .await
        .unwrap();
    assert_eq!(parsed.dependencies.len(), 3);
    let direct = &parsed.dependencies[0];
    let trans = parsed
        .dependencies
        .iter()
        .find(|d| d.name.as_str() == "org/trans")
        .unwrap();
    let no_commit = parsed
        .dependencies
        .iter()
        .find(|d| d.name.as_str() == "org/nocommit")
        .unwrap();
    assert!(!direct.is_transitive());
    assert!(trans.is_transitive());
    assert!(no_commit.is_transitive());
    assert_eq!(trans.name_range, direct.name_range);
    assert_eq!(trans.version_range, None);
    assert_eq!(
        trans.rewrite_restriction(),
        Some(deps_core::RewriteRestriction::VersionElsewhere)
    );
    assert_eq!(no_commit.lock, LockCoverage::Transitive { commit: None });

    // Empty workflow still listed in `workflows:` falls back to 0..0 anchor.
    let empty_lock = format!(
        "version: v0.0.3\nworkflows:\n  .github/workflows/empty.yml: []\ndependencies:\n  org/trans@v2:\n    ref: v2\n    commit: sha1-{LOCKED_SHA}\n"
    );
    std::fs::write(dir.path().join(ACTIONS_LOCK_PATH), empty_lock).unwrap();
    let empty_uri = Url::from_file_path(dir.path().join(".github/workflows/empty.yml")).unwrap();
    let empty_parsed = eco.parse("on: push\n", &empty_uri).await.unwrap();
    assert_eq!(empty_parsed.dependencies.len(), 1);
    assert!(empty_parsed.dependencies[0].is_transitive());
    assert_eq!(
        empty_parsed.dependencies[0].name_range,
        deps_core::position::Range::default()
    );
}

#[tokio::test]
async fn moved_locked_tag_respects_cold_index_matching_sha_and_branch_or_transitive_pins() {
    let lock = format!(
        "version: v0.0.3\nworkflows:\n  .github/workflows/ci.yml:\n    - org/tag@v1\n    - org/branch@main\ndependencies:\n  org/tag@v1:\n    ref: v1\n    commit: sha1-{LOCKED_SHA}\n  org/branch@main:\n    ref: main\n    commit: sha1-{LOCKED_SHA}\n  org/trans@v2:\n    ref: v2\n    commit: sha1-{LOCKED_SHA}\n"
    );
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join(".github/workflows")).unwrap();
    std::fs::write(dir.path().join(ACTIONS_LOCK_PATH), lock).unwrap();
    let eco = GithubActionsEcosystem::new(Arc::new(deps_core::HttpCache::new()));
    let uri = Url::from_file_path(dir.path().join(".github/workflows/ci.yml")).unwrap();
    let content =
        "jobs:\n  b:\n    steps:\n      - uses: org/tag@v1\n      - uses: org/branch@main\n";
    let parsed = eco.parse(content, &uri).await.unwrap();
    let (cached, resolved) = (HashMap::new(), HashMap::new());

    // Cold index emits 0 moved-locked-tag diagnostics.
    let cold_diags = deps_core::ecosystem::diagnostics(
        &eco,
        ParsedView::new(&parsed),
        deps_core::VersionData::new(&cached, &resolved),
        &uri,
        deps_core::FreshnessSettings::default(),
        deps_core::lsp_helpers::DiagnosticSeverities::default(),
    )
    .await;
    assert!(
        !cold_diags
            .iter()
            .any(|d| d.code() == Some("moved-locked-tag")),
        "{cold_diags:?}"
    );

    let locked = CommitSha::parse(LOCKED_SHA).unwrap();
    let moved = CommitSha::parse(&"b".repeat(40)).unwrap();
    eco.formatter.tag_index.insert(
        PackageName::new("org/tag"),
        Arc::new(TagIndex::from_tags([("v1", &locked)])),
    );
    eco.formatter.tag_index.insert(
        PackageName::new("org/branch"),
        Arc::new(TagIndex::from_tags([("main", &moved)])),
    );
    eco.formatter.tag_index.insert(
        PackageName::new("org/trans"),
        Arc::new(TagIndex::from_tags([("v2", &moved)])),
    );

    let warm_diags = deps_core::ecosystem::diagnostics(
        &eco,
        ParsedView::new(&parsed),
        deps_core::VersionData::new(&cached, &resolved),
        &uri,
        deps_core::FreshnessSettings::default(),
        deps_core::lsp_helpers::DiagnosticSeverities::default(),
    )
    .await;
    let moved_diags: Vec<_> = warm_diags
        .iter()
        .filter(|d| d.code() == Some("moved-locked-tag"))
        .collect();
    assert_eq!(moved_diags.len(), 2, "{moved_diags:?}");
    assert!(
        moved_diags
            .iter()
            .any(|d| d.message().contains("org/branch@main"))
    );
    assert!(
        moved_diags
            .iter()
            .any(|d| d.message().contains("transitive") && d.message().contains("org/trans@v2"))
    );
}

#[tokio::test]
async fn transitive_vulnerability_diagnostic_is_framed_and_linked_to_actions_lock() {
    use deps_core::osv::{Advisory, Capped, DependencyVulnerabilities, ScanOutcome, VulnSeverity};

    let lock = format!(
        "version: v0.0.3\nworkflows:\n  .github/workflows/ci.yml:\n    - org/composite@v1\ndependencies:\n  org/composite@v1:\n    ref: v1\n    commit: sha1-{LOCKED_SHA}\n  org/transitive@v2.0.0:\n    ref: v2.0.0\n    commit: sha1-{LOCKED_SHA}\n"
    );
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join(".github/workflows")).unwrap();
    std::fs::write(dir.path().join(ACTIONS_LOCK_PATH), lock).unwrap();
    let eco = GithubActionsEcosystem::new(Arc::new(deps_core::HttpCache::new()));
    let uri = Url::from_file_path(dir.path().join(".github/workflows/ci.yml")).unwrap();
    let sha = CommitSha::parse(LOCKED_SHA).unwrap();
    eco.formatter.tag_index.insert(
        PackageName::new("org/composite"),
        Arc::new(TagIndex::from_tags([("v1", &sha)])),
    );
    eco.formatter.tag_index.insert(
        PackageName::new("org/transitive"),
        Arc::new(TagIndex::from_tags([("v2.0.0", &sha)])),
    );

    let parsed = eco
        .parse(
            "jobs:\n  b:\n    steps:\n      - uses: org/composite@v1\n",
            &uri,
        )
        .await
        .unwrap();
    let key = deps_core::test_util::vuln_key("org/transitive");
    let advisory = Arc::new(
        Advisory::new(
            "GHSA-trans-0001".to_string(),
            "2025-01-01T00:00:00Z".to_string(),
            VulnSeverity::High,
        )
        .unwrap(),
    );
    let vulns = HashMap::from([(
        key,
        ScanOutcome::Vulnerable(DependencyVulnerabilities::new(Capped::new(
            vec![advisory],
            1,
        ))),
    )]);
    let (cached, resolved) = (HashMap::new(), HashMap::new());
    let diags = deps_core::ecosystem::diagnostics(
        &eco,
        ParsedView::new(&parsed),
        deps_core::VersionData::new(&cached, &resolved).with_vulnerabilities(&vulns),
        &uri,
        deps_core::FreshnessSettings::default(),
        deps_core::lsp_helpers::DiagnosticSeverities::default(),
    )
    .await;

    let trans_vuln = diags
        .iter()
        .find(|d| d.code() == Some("GHSA-trans-0001"))
        .expect("transitive advisory must emit");
    assert!(
        trans_vuln.message().contains("org/transitive@v2.0.0"),
        "{}",
        trans_vuln.message()
    );
    assert!(
        trans_vuln
            .related_information
            .as_ref()
            .is_some_and(|info| info
                .iter()
                .any(|item| item.uri.as_str().contains("actions.lock"))),
        "{trans_vuln:?}"
    );
    assert!(
        !diags
            .iter()
            .any(|d| d.code().is_none() && d.message().contains("org/transitive")),
        "transitive pin must skip non-vulnerability rules (e.g. Unknown package): {diags:?}"
    );
}
