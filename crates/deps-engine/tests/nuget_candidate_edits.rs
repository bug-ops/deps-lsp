//! #2298: an item with several `<Version>` candidates yields one dependency per candidate with the
//! same name range. Bulk edits, code actions and diagnostics on it must stay one per candidate:
//! no overlapping or duplicated edit, and each outdated candidate is counted on its own range.

#![cfg(all(feature = "nuget", feature = "lsp-responses"))]
#![expect(clippy::expect_used, reason = "test helper")]

use std::assert_matches;
use std::collections::HashMap;
use std::sync::Arc;

use deps_core::diagnostic::DiagnosticKind;
use deps_core::ecosystem::parse_manifest_blocking;
use deps_core::edit::UpdateScope;
use deps_core::edit::{ReportOnlyReason, UpdateCandidate};
use deps_core::lsp_helpers::{
    DependencyOutcomes, DiagnosticSeverities, PackageVersions, VersionData,
};
use deps_core::net_policy::{MapEnv, RegistryEnvironment};
use deps_core::policy_config::PolicyConfig;
use deps_core::{Deprecation, EcosystemRegistry, FreshnessSettings, HttpCache, NormalizedName};
use deps_engine::setup::{EcosystemRuntime, register_ecosystems};

const NAME: &str = "Deps.Lsp.Fixture.Candidates";
const CONDITIONAL_PAIR: &str = r#"<Project><ItemGroup>
<PackageReference Include="Deps.Lsp.Fixture.Candidates">
<Version Condition="'$(A)'=='1'">1.0.0</Version>
<Version Condition="'$(A)'=='2'">2.0.0</Version>
</PackageReference>
</ItemGroup></Project>"#;

/// The latest the registry reports, newer than both candidates.
const LATEST: &str = "14.0.0";

fn position_of(content: &str, needle: &str) -> deps_core::tower_lsp_server::ls_types::Position {
    let (line, text) = content
        .lines()
        .enumerate()
        .find(|(_, text)| text.contains(needle))
        .expect("needle in content");
    let column = text.find(needle).expect("needle in line");
    deps_core::tower_lsp_server::ls_types::Position::new(
        u32::try_from(line).expect("line fits"),
        u32::try_from(column).expect("column fits"),
    )
}

#[tokio::test]
async fn candidates_of_one_item_never_produce_overlapping_or_duplicate_edits() {
    let _guard = deps_core::fs_probe::snapshot_guard_async().await;
    let registry = EcosystemRegistry::new();
    let runtime = EcosystemRuntime::from_policy(
        &PolicyConfig::default(),
        &RegistryEnvironment::read(&MapEnv::new()),
    );
    register_ecosystems(&registry, Arc::new(HttpCache::new()), &runtime);

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().canonicalize().unwrap().join("App.csproj");
    let uri = url::Url::from_file_path(path).unwrap();
    let routed = registry.for_uri_blocking(&uri, None).unwrap();
    let parsed = parse_manifest_blocking(&routed, CONDITIONAL_PAIR, &uri)
        .await
        .unwrap();
    assert_eq!(parsed.dependencies().len(), 2);

    let cached = HashMap::from([(
        NormalizedName::for_test(NAME.to_lowercase()),
        PackageVersions::latest_only(LATEST),
    )]);
    let resolved = HashMap::new();
    let versions = || VersionData::new(&cached, &resolved);
    let freshness = FreshnessSettings::default();

    let edits =
        parsed.collect_update_all_edits(CONDITIONAL_PAIR, versions(), freshness, UpdateScope::All);
    assert!(
        edits.is_empty(),
        "conditional candidates are never bulk-written: {edits:?}"
    );

    let candidates = parsed.collect_update_candidates(CONDITIONAL_PAIR, versions(), freshness);
    assert_eq!(candidates.len(), 2, "{candidates:?}");
    for candidate in &candidates {
        assert_matches!(
            candidate,
            UpdateCandidate::ReportOnly {
                reason: ReportOnlyReason::MultipleConstraints,
                ..
            }
        );
    }

    let diagnostics = parsed
        .generate_diagnostics(versions(), &uri, freshness, DiagnosticSeverities::default())
        .await;
    let mut outdated: Vec<_> = diagnostics
        .iter()
        .filter(|d| matches!(d.kind(), DiagnosticKind::Outdated))
        .map(|d| d.range)
        .collect();
    assert_eq!(outdated.len(), 2, "{diagnostics:?}");
    outdated.sort_by_key(|range| (range.start.line, range.start.character));
    assert_ne!(
        outdated[0], outdated[1],
        "each candidate is flagged on its own range"
    );

    for needle in ["1.0.0", "2.0.0"] {
        let position = position_of(CONDITIONAL_PAIR, needle);
        let actions = parsed
            .generate_code_actions(position, &uri, versions(), freshness, CONDITIONAL_PAIR)
            .await;
        let titles: Vec<&str> = actions.iter().map(|action| action.title.as_str()).collect();
        let mut unique = titles.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(
            titles.len(),
            unique.len(),
            "no duplicate action: {titles:?}"
        );
    }
}

/// #2308 on a candidate set: the rename quickfix anchors on the shared name range, so it must
/// be offered once at every position, never once per candidate.
#[tokio::test]
async fn rename_action_is_offered_once_per_position_on_a_candidate_set() {
    let _guard = deps_core::fs_probe::snapshot_guard_async().await;
    let registry = EcosystemRegistry::new();
    let runtime = EcosystemRuntime::from_policy(
        &PolicyConfig::default(),
        &RegistryEnvironment::read(&MapEnv::new()),
    );
    register_ecosystems(&registry, Arc::new(HttpCache::new()), &runtime);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().canonicalize().unwrap().join("App.csproj");
    let uri = url::Url::from_file_path(path).unwrap();
    let routed = registry.for_uri_blocking(&uri, None).unwrap();
    let parsed = parse_manifest_blocking(&routed, CONDITIONAL_PAIR, &uri)
        .await
        .unwrap();

    let outcomes = DependencyOutcomes::new().with_deprecation(
        NormalizedName::for_test(NAME.to_lowercase()),
        Deprecation {
            reason: None,
            replacement: Some("Deps.Lsp.Fixture.Next".to_owned()),
        },
    );
    let cached = HashMap::from([(
        NormalizedName::for_test(NAME.to_lowercase()),
        PackageVersions::latest_only(LATEST),
    )]);
    let resolved = HashMap::new();
    let versions = || VersionData::new(&cached, &resolved).with_outcomes(&outcomes);

    let name = position_of(CONDITIONAL_PAIR, NAME);
    for position in [
        name,
        position_of(CONDITIONAL_PAIR, "1.0.0"),
        position_of(CONDITIONAL_PAIR, "2.0.0"),
    ] {
        let actions = parsed
            .generate_code_actions(
                position,
                &uri,
                versions(),
                FreshnessSettings::default(),
                CONDITIONAL_PAIR,
            )
            .await;
        let renames = actions
            .iter()
            .filter(|action| action.title == "Replace with Deps.Lsp.Fixture.Next")
            .count();
        assert!(renames <= 1, "{position:?}: {renames} rename actions");
    }
}
