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
