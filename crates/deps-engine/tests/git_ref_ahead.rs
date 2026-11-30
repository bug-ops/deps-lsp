//! A git ref ahead of the latest release is not offered an older tag, while a SHA pin stays judged
//! by the tag index rather than by its comment.

#![cfg(all(feature = "github-actions", feature = "lsp-responses"))]
#![expect(clippy::unwrap_used, reason = "test code")]

use std::collections::HashMap;
use std::sync::Arc;

use deps_core::lsp_helpers::{
    CommitSha, DependencyFormatter, DiagnosticSeverities, PackageVersions, ResolvedPin, TagIndex,
    generate_code_actions, generate_diagnostics_from_cache, generate_inlay_hints,
};
use deps_core::test_util::{MockRegistry, MockVersion};
use deps_core::{
    ConcreteVersion, Dependency, EcosystemConfig, FreshnessSettings, LoadingState, NormalizedName,
    PackageName, PublishTime, RemovalStatus, TypedParseResult, VersionData,
};
use deps_github_actions::{GithubActionsFormatter, RepositoryIndexes, parse_workflow_yaml};
use url::Url;

const ACTION: &str = "actions/checkout";
const LISTED: [&str; 4] = ["v5.0.0-beta", "v4.3.1", "v4.2.0", "v4.0.0"];
const LATEST: &str = "v4.3.1";

#[derive(Debug)]
struct Findings {
    outdated: usize,
    hints_naming_latest: usize,
    actions: Vec<String>,
}

/// Findings for one `uses:` of [`ACTION`] written as `reference`.
async fn findings(reference: &str, indexes: RepositoryIndexes) -> Findings {
    findings_with_yanked(reference, indexes, &[]).await
}

/// [`findings`] for a registry that has yanked the `yanked` tags.
async fn findings_with_yanked(
    reference: &str,
    indexes: RepositoryIndexes,
    yanked: &[&str],
) -> Findings {
    let uri = Url::parse("file:///project/.github/workflows/ci.yml").unwrap();
    let content = format!(
        "on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: {ACTION}@{reference}\n"
    );
    let parse = parse_workflow_yaml(&content, &uri).unwrap();
    let formatter = GithubActionsFormatter::new(Arc::new(indexes));
    surfaces(&parse, &formatter, &uri, &content, yanked).await
}

/// What the three surfaces say about the first dependency of `parse`.
async fn surfaces<P, F>(
    parse: &P,
    formatter: &F,
    uri: &Url,
    content: &str,
    yanked: &[&str],
) -> Findings
where
    P: TypedParseResult,
    F: DependencyFormatter<Dep = P::Dep>,
{
    let dep = parse.own_dependencies().first().unwrap();
    let cached = HashMap::from([(
        NormalizedName::for_test(dep.name().as_str()),
        PackageVersions::new(
            ConcreteVersion::new(LATEST),
            Arc::from(LISTED.map(ConcreteVersion::new).to_vec()),
        )
        .with_yanked(
            yanked
                .iter()
                .map(|tag| (ConcreteVersion::new(*tag), RemovalStatus::Yanked))
                .collect(),
        ),
    )]);
    let resolved = HashMap::new();
    let versions = VersionData::new(&cached, &resolved);
    let registry = MockRegistry::new().with_versions(LISTED.map(MockVersion::new).to_vec());
    let position = dep.version_range().unwrap().start;

    let diagnostics = generate_diagnostics_from_cache(
        parse,
        versions,
        formatter,
        uri,
        FreshnessSettings::Disabled,
        DiagnosticSeverities::default(),
        PublishTime::now(),
    );
    let hints = generate_inlay_hints(
        parse,
        versions,
        FreshnessSettings::Disabled,
        LoadingState::Loaded,
        &EcosystemConfig::new(),
        formatter,
    );
    let actions = generate_code_actions(
        parse,
        position.into(),
        uri,
        versions,
        FreshnessSettings::Disabled,
        content,
        &registry,
        formatter,
    )
    .await;

    Findings {
        outdated: diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.message().contains("Newer version"))
            .count(),
        hints_naming_latest: hints
            .iter()
            .filter(|hint| format!("{:?}", hint.label).contains(LATEST))
            .count(),
        actions: actions.into_iter().map(|action| action.title).collect(),
    }
}

fn offers(findings: &Findings, version: &str) -> bool {
    findings
        .actions
        .iter()
        .any(|title| title.starts_with(version))
}

#[tokio::test]
async fn a_tag_ahead_of_the_latest_release_is_not_offered_an_older_one() {
    let found = findings("v5.0.0-beta", RepositoryIndexes::default()).await;

    assert_eq!(found.outdated, 0, "{found:?}");
    assert_eq!(found.hints_naming_latest, 0, "{found:?}");
    for older in ["v4.3.1", "v4.2.0", "v4.0.0"] {
        assert!(!offers(&found, older), "{found:?}");
    }
}

#[tokio::test]
async fn a_yanked_tag_ahead_of_the_latest_release_is_offered_every_release() {
    let found = findings_with_yanked(
        "v5.0.0-beta",
        RepositoryIndexes::default(),
        &["v5.0.0-beta"],
    )
    .await;

    for older in ["v4.3.1", "v4.2.0", "v4.0.0"] {
        assert!(offers(&found, older), "{found:?}");
    }
}

/// Moving and variant tags are not ahead, so their offers are unchanged.
#[tokio::test]
async fn moving_and_variant_tags_keep_their_offers() {
    for reference in ["v4", "v3-node20"] {
        let found = findings(reference, RepositoryIndexes::default()).await;

        assert!(offers(&found, LATEST), "{reference}: {found:?}");
    }
}

/// The comment claims `v9.0.0`, the tag index says the commit is `v4.0.0`.
#[tokio::test]
async fn a_sha_pin_with_a_comment_ahead_of_its_commit_stays_outdated() {
    let old = CommitSha::parse(&"a".repeat(40)).unwrap();
    let new = CommitSha::parse(&"b".repeat(40)).unwrap();
    let mut index = TagIndex::from_tags([("v4.3.1", &new), ("v4.0.0", &old)]);
    index.insert_sha_pin(
        old.clone(),
        ResolvedPin::most_specific(ConcreteVersion::new("v4.0.0")),
    );
    let indexes = RepositoryIndexes::default();
    indexes.insert(PackageName::new(ACTION), Arc::new(index));

    let found = findings(&format!("{} # v9.0.0", "a".repeat(40)), indexes).await;

    assert_eq!(found.outdated, 1, "{found:?}");
    assert!(offers(&found, LATEST), "{found:?}");
}

#[cfg(feature = "gitlab-ci")]
#[tokio::test]
async fn a_gitlab_ref_ahead_of_the_latest_release_is_not_offered_an_older_one() {
    use deps_core::net_policy::RegistryAccessPolicy;
    use deps_gitlab_ci::{GitlabCiFormatter, GitlabInstanceHost, parse_gitlab_ci_yaml};

    let uri = Url::parse("file:///project/.gitlab-ci.yml").unwrap();
    let policy = RegistryAccessPolicy::default();
    let host = GitlabInstanceHost::new(Arc::default(), Arc::new(RegistryAccessPolicy::default()));
    let formatter = GitlabCiFormatter::new(Arc::default(), Arc::default());

    for (reference, offered) in [("v5.0.0-beta", false), ("v4.2.0", true)] {
        let content = format!("include:\n  - component: gitlab.com/org/proj/comp@{reference}\n");
        let parse = parse_gitlab_ci_yaml(&content, &uri, &policy, &host).unwrap();

        let found = surfaces(&parse, &formatter, &uri, &content, &[]).await;

        assert_eq!(offers(&found, LATEST), offered, "{reference}: {found:?}");
    }
}
