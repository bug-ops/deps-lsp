//! Acceptance tests (tester-owned) for #2330: single-file NuGet CPM rename gating.
//!
//! Under Central Package Management (`Central`), `"Replace with <X>"` quick-fix is suppressed and
//! hover preserves `"Suggested replacement: <X>"` while omitting `CMD_DOT_FOOTER`. Under `Direct`
//! management (including `<ManagePackageVersionsCentrally>false</ManagePackageVersionsCentrally>`
//! overrides and non-`file:` URIs without local `true`), the rename quick-fix is offered.

#![cfg(feature = "lsp-responses")]
#![expect(clippy::expect_used, reason = "test code")]

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use deps_core::ecosystem::{Ecosystem, EcosystemBase};
use deps_core::lsp_helpers::{CMD_DOT_FOOTER, DependencyOutcomes, PackageVersions, VersionData};
use deps_core::tower_lsp_server::ls_types::Position;
use deps_core::{
    ConfigReach, Deprecation, FreshnessSettings, HttpCache, NetworkMode, NormalizedName,
    WatchedConfigEffect,
};
use deps_nuget::NuGetEcosystem;
use url::Url;

const PKG: &str = "Microsoft.Azure.ServiceBus";
const REPLACEMENT: &str = "Azure.Messaging.ServiceBus";

fn position_of(content: &str, needle: &str) -> Position {
    let (line, text) = content
        .lines()
        .enumerate()
        .find(|(_, line)| line.contains(needle))
        .expect("needle line");
    let col = text.find(needle).expect("needle col");
    Position::new(
        u32::try_from(line).expect("line fits"),
        u32::try_from(col).expect("col fits"),
    )
}

fn deprecation_outcomes() -> DependencyOutcomes {
    DependencyOutcomes::new().with_deprecation(
        NormalizedName::for_test(PKG.to_lowercase()),
        Deprecation {
            reason: Some("Legacy package".to_owned()),
            replacement: Some(REPLACEMENT.to_owned()),
        },
    )
}

fn write(path: &Path, content: &str) {
    std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
    std::fs::write(path, content).expect("write");
}

fn offline_ecosystem() -> Arc<NuGetEcosystem> {
    let cache = Arc::new(HttpCache::new());
    cache.set_offline(NetworkMode::Offline);
    Arc::new(NuGetEcosystem::new(cache))
}

async fn actions_and_hover(
    ecosystem: &Arc<NuGetEcosystem>,
    uri: &Url,
    content: &str,
) -> (Vec<String>, String) {
    let parsed = Arc::clone(ecosystem)
        .parse_manifest(content, uri)
        .await
        .expect("parse manifest");
    let cached = HashMap::from([(
        NormalizedName::for_test(PKG.to_lowercase()),
        PackageVersions::latest_only("5.2.0"),
    )]);
    let resolved = HashMap::new();
    let outcomes = deprecation_outcomes();
    let versions = VersionData::new(&cached, &resolved)
        .with_network(NetworkMode::Offline)
        .with_outcomes(&outcomes);
    let pos = position_of(content, "5.2.0");

    let actions = parsed
        .generate_code_actions(pos, uri, versions, FreshnessSettings::default(), content)
        .await;
    let titles: Vec<String> = actions.into_iter().map(|a| a.title).collect();
    let hover = parsed
        .generate_hover(pos, versions, FreshnessSettings::default())
        .await
        .expect("hover");
    (titles, hover.markdown().to_owned())
}

fn assert_central_gated(titles: &[String], hover: &str, label: &str) {
    assert!(
        !titles.iter().any(|t| t.starts_with("Replace with ")),
        "{label}: expected no Replace quick-fix under Central management, got {titles:?}"
    );
    assert!(
        hover.contains("Suggested replacement:") && hover.contains(REPLACEMENT),
        "{label}: hover must preserve Suggested replacement prose:\n{hover}"
    );
    assert!(
        !hover.contains(CMD_DOT_FOOTER),
        "{label}: hover must omit CMD_DOT_FOOTER when rename was the sole quick-fix:\n{hover}"
    );
}

fn assert_direct_offered(titles: &[String], label: &str) {
    let expected = format!("Replace with {REPLACEMENT}");
    assert!(
        titles.contains(&expected),
        "{label}: expected `{expected}` under Direct management, got {titles:?}"
    );
}

#[tokio::test]
async fn directory_packages_props_gates_rename_unless_explicitly_false() {
    let _guard = deps_core::fs_probe::snapshot_guard_async().await;
    let ecosystem = offline_ecosystem();
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().canonicalize().expect("canonical");
    let props_uri = Url::from_file_path(root.join("Directory.Packages.props")).expect("uri");

    let omitted_props = format!(
        "<Project><ItemGroup><PackageVersion Include=\"{PKG}\" Version=\"5.2.0\" /></ItemGroup></Project>"
    );
    let (titles, hover) = actions_and_hover(&ecosystem, &props_uri, &omitted_props).await;
    assert_central_gated(&titles, &hover, "Directory.Packages.props omitted property");

    let false_props = format!(
        "<Project><PropertyGroup><ManagePackageVersionsCentrally> FALSE </ManagePackageVersionsCentrally></PropertyGroup><ItemGroup><PackageVersion Include=\"{PKG}\" Version=\"5.2.0\" /></ItemGroup></Project>"
    );
    let (titles, _hover) = actions_and_hover(&ecosystem, &props_uri, &false_props).await;
    assert_direct_offered(&titles, "Directory.Packages.props false override");
}

#[tokio::test]
async fn csproj_inherits_ancestor_cpm_and_honors_local_override() {
    let _guard = deps_core::fs_probe::snapshot_guard_async().await;
    let ecosystem = offline_ecosystem();

    // Ancestor Directory.Packages.props with explicit true -> Central.
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().canonicalize().expect("canonical");
    write(
        &root.join("Directory.Packages.props"),
        "<Project><PropertyGroup><ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally></PropertyGroup></Project>",
    );
    let csproj_uri = Url::from_file_path(root.join("src/App.csproj")).expect("uri");

    let inherited_csproj = format!(
        "<Project><ItemGroup><PackageReference Include=\"{PKG}\" Version=\"5.2.0\" /></ItemGroup></Project>"
    );
    let (titles, hover) = actions_and_hover(&ecosystem, &csproj_uri, &inherited_csproj).await;
    assert_central_gated(&titles, &hover, "csproj inheriting ancestor CPM");

    let local_false_csproj = format!(
        "<Project><PropertyGroup><ManagePackageVersionsCentrally>false</ManagePackageVersionsCentrally></PropertyGroup><ItemGroup><PackageReference Include=\"{PKG}\" Version=\"5.2.0\" /></ItemGroup></Project>"
    );
    let (titles, _) = actions_and_hover(&ecosystem, &csproj_uri, &local_false_csproj).await;
    assert_direct_offered(&titles, "csproj local false beats ancestor true");

    // Ancestor Directory.Packages.props explicitly false -> Direct unless csproj overrides true.
    write(
        &root.join("Directory.Packages.props"),
        "<Project><PropertyGroup><ManagePackageVersionsCentrally>false</ManagePackageVersionsCentrally></PropertyGroup></Project>",
    );
    let (titles, _) = actions_and_hover(&ecosystem, &csproj_uri, &inherited_csproj).await;
    assert_direct_offered(&titles, "csproj inheriting ancestor false");

    let local_true_csproj = format!(
        "<Project><PropertyGroup><ManagePackageVersionsCentrally> TRUE </ManagePackageVersionsCentrally></PropertyGroup><ItemGroup><PackageReference Include=\"{PKG}\" Version=\"5.2.0\" /></ItemGroup></Project>"
    );
    let (titles, hover) = actions_and_hover(&ecosystem, &csproj_uri, &local_true_csproj).await;
    assert_central_gated(&titles, &hover, "csproj local true beats ancestor false");
}

#[tokio::test]
async fn non_file_uri_checks_only_local_property_without_probing_disk() {
    let _guard = deps_core::fs_probe::snapshot_guard_async().await;
    let ecosystem = offline_ecosystem();
    let uri = Url::parse("untitled:App.csproj").expect("untitled uri");

    let plain = format!(
        "<Project><ItemGroup><PackageReference Include=\"{PKG}\" Version=\"5.2.0\" /></ItemGroup></Project>"
    );
    let (titles, _) = actions_and_hover(&ecosystem, &uri, &plain).await;
    assert_direct_offered(&titles, "non-file uri without local property");

    let local_true = format!(
        "<Project><PropertyGroup><ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally></PropertyGroup><ItemGroup><PackageReference Include=\"{PKG}\" Version=\"5.2.0\" /></ItemGroup></Project>"
    );
    let (titles, hover) = actions_and_hover(&ecosystem, &uri, &local_true).await;
    assert_central_gated(&titles, &hover, "non-file uri with local true");
}

#[test]
fn nuget_ecosystem_watches_directory_packages_props() {
    let ecosystem = offline_ecosystem();
    let watched = ecosystem.watched_configs();
    let entry = watched
        .iter()
        .find(|w| w.matches(Path::new("/repo/Directory.Packages.props")));
    let entry = entry.expect("NuGetEcosystem must watch Directory.Packages.props");
    assert_eq!(entry.effect(), WatchedConfigEffect::RewritesRequirements);
    assert_eq!(entry.reach(), ConfigReach::Subtree);
}
