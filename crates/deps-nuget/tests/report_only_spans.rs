//! A dependency whose version text is not at its recorded span (shared by an `Include` list,
//! declared in an imported file, or known from the lock file only) is never written by any path.
#![cfg(feature = "lsp-responses")]
#![expect(clippy::expect_used, reason = "test code")]

use std::collections::HashMap;
use std::sync::Arc;

use deps_core::completion::{CompletionContext, detect_completion_context};
use deps_core::ecosystem::Ecosystem;
use deps_core::edit::{UpdateCandidate, UpdateScope};
use deps_core::lsp_helpers::{PackageVersions, VersionData};
use deps_core::{FreshnessSettings, HttpCache, NetworkMode, NormalizedName};
use deps_nuget::NuGetEcosystem;
use url::Url;

const IMPORTED: &str = r#"<Project><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="12.0.1" /></ItemGroup></Project>"#;

const LOCK: &str = r#"{"version": 1, "dependencies": {"net8.0": {
    "Newtonsoft.Json": {"type": "Direct", "requested": "[12.0.1, )", "resolved": "12.0.1"}}}}"#;

async fn assert_unwritable(manifest: &str, sibling: Option<(&str, &str)>) {
    let dir = tempfile::tempdir().expect("dir");
    if let Some((name, content)) = sibling {
        std::fs::write(dir.path().join(name), content).expect("sibling");
    }
    let uri = Url::from_file_path(dir.path().join("App.csproj")).expect("uri");
    let cache = Arc::new(HttpCache::new());
    cache.set_offline(NetworkMode::Offline);
    let parsed = Arc::new(NuGetEcosystem::new(cache))
        .parse_manifest(manifest, &uri)
        .await
        .expect("parse");
    let cached: HashMap<NormalizedName, PackageVersions> = ["newtonsoft.json", "serilog"]
        .into_iter()
        .map(|name| {
            (
                NormalizedName::for_test(name),
                PackageVersions::latest_only("13.0.1"),
            )
        })
        .collect();
    let resolved = HashMap::new();
    let versions = VersionData::new(&cached, &resolved).with_network(NetworkMode::Offline);
    assert!(!parsed.dependencies().is_empty(), "{manifest}");

    // `deps-cli update` and the "update all" code lens.
    let candidates =
        parsed.collect_update_candidates(manifest, versions, FreshnessSettings::Disabled);
    assert!(
        candidates
            .iter()
            .all(|candidate| !matches!(candidate, UpdateCandidate::Planned(_))),
        "{manifest}: {candidates:?}"
    );
    let edits = parsed.collect_update_all_edits(
        manifest,
        versions,
        FreshnessSettings::Disabled,
        UpdateScope::All,
    );
    assert!(edits.is_empty(), "{manifest}: {edits:?}");

    // `update --security-only`.
    parsed.for_each_formatted_dependency(&mut |bound| {
        let dep = bound.dependency();
        let range = dep.version_range().expect("anchor");
        let current = dep.version_requirement().expect("requirement").as_str();
        let fix = bound.plan_verified_fix(range, current, "13.0.1");
        assert!(fix.is_err(), "{manifest}: {fix:?}");
    });

    for dep in parsed.dependencies() {
        let position = dep.name_range().start.into();
        // LSP quick fixes and refactors.
        let actions = parsed
            .generate_code_actions(
                position,
                &uri,
                versions,
                FreshnessSettings::Disabled,
                manifest,
            )
            .await;
        assert!(actions.is_empty(), "{manifest}: {actions:?}");

        // Completion replaces the span it completes.
        let context = detect_completion_context(parsed.as_ref(), position, manifest);
        assert!(
            !matches!(context, CompletionContext::Version { .. }),
            "{manifest}: {context:?}"
        );
        if let CompletionContext::PackageName { range, .. } = context {
            let line = manifest.lines().next().expect("line");
            let text = line
                .get(range.start.character as usize..range.end.character as usize)
                .expect("range");
            assert_eq!(text, dep.name().as_str(), "{manifest}");
        }
    }
}

#[tokio::test]
async fn shared_include_list_is_never_written() {
    assert_unwritable(
        r#"<Project><ItemGroup><PackageReference Include="Newtonsoft.Json;Serilog" Version="12.0.1" /></ItemGroup></Project>"#,
        None,
    )
    .await;
}

#[tokio::test]
async fn imported_declaration_is_never_written() {
    assert_unwritable(
        r#"<Project><Import Project="Shared.props" /></Project>"#,
        Some(("Shared.props", IMPORTED)),
    )
    .await;
}

#[tokio::test]
async fn lock_only_package_is_never_written() {
    assert_unwritable(
        r#"<Project Sdk="Microsoft.NET.Sdk"></Project>"#,
        Some(("packages.lock.json", LOCK)),
    )
    .await;
}

/// Every target framework's version is scanned, not only the newest.
#[tokio::test]
async fn lock_only_versions_are_all_scanned() {
    let dir = tempfile::tempdir().expect("dir");
    std::fs::write(
        dir.path().join("packages.lock.json"),
        r#"{"version": 1, "dependencies": {
            "net8.0": {"Newtonsoft.Json": {"type": "Direct", "resolved": "13.0.1"}},
            "net6.0": {"Newtonsoft.Json": {"type": "Direct", "resolved": "12.0.1"}}}}"#,
    )
    .expect("lock");
    let uri = Url::from_file_path(dir.path().join("App.csproj")).expect("uri");
    let parsed = Arc::new(NuGetEcosystem::new(Arc::new(HttpCache::new())))
        .parse_manifest("<Project></Project>", &uri)
        .await
        .expect("parse");
    let newest = HashMap::from([(
        NormalizedName::for_test("newtonsoft.json"),
        deps_core::ConcreteVersion::new("13.0.1"),
    )]);
    let mut scanned = Vec::new();
    parsed.for_each_formatted_dependency(&mut |bound| {
        let dep = bound.dependency();
        let key = deps_core::PackageKey::new(dep.name(), bound.formatter());
        scanned.extend(
            bound
                .resolve_in_use_version(&key, &newest, None, deps_core::EcosystemId::NuGet)
                .map(|version| version.as_str().to_owned()),
        );
    });
    assert_eq!(scanned, ["12.0.1", "13.0.1"]);
}
