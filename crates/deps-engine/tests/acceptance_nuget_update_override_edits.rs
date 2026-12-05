//! Acceptance tests (tester-owned) for #2318 and #2317: NuGet `Update` demotes prior
//! `Include` so OSV/outdated/bulk-update skip the selector and rewrite only the active `Update`;
//! CPM `VersionOverride` is rewritten directly in `App.csproj`.

#![cfg(all(feature = "nuget", feature = "lsp-responses"))]

use std::collections::HashMap;
use std::sync::Arc;

use deps_core::diagnostic::DiagnosticKind;
use deps_core::ecosystem::parse_manifest_blocking;
use deps_core::edit::UpdateScope;
use deps_core::lsp_helpers::{DiagnosticSeverities, PackageVersions, VersionData};
use deps_core::net_policy::{MapEnv, RegistryEnvironment};
use deps_core::policy_config::PolicyConfig;
use deps_core::{EcosystemRegistry, FreshnessSettings, HttpCache, NormalizedName};
use deps_engine::setup::{EcosystemRuntime, register_ecosystems};

const PKG_UPDATE: &str = "Deps.Lsp.Fixture.Update";
const PKG_OVERRIDE: &str = "Deps.Lsp.Fixture.Override";
const LATEST: &str = "5.0.0";

#[tokio::test]
async fn unconditional_update_skips_demoted_include_in_diagnostics_and_updates_only_update() {
    let _guard = deps_core::fs_probe::snapshot_guard_async().await;
    let registry = EcosystemRegistry::new();
    let runtime = EcosystemRuntime::from_policy(
        &PolicyConfig::default(),
        &RegistryEnvironment::read(&MapEnv::new()),
    );
    register_ecosystems(&registry, Arc::new(HttpCache::new()), &runtime);

    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir
        .path()
        .canonicalize()
        .expect("canonical")
        .join("App.csproj");
    let uri = url::Url::from_file_path(path).expect("uri");

    let content = format!(
        "<Project><ItemGroup>\n  <PackageReference Include=\"{PKG_UPDATE}\" Version=\"1.0.0\" />\n  <PackageReference Update=\"{PKG_UPDATE}\" Version=\"2.0.0\" />\n</ItemGroup></Project>"
    );
    let routed = registry.for_uri_blocking(&uri, None).expect("route");
    let parsed = parse_manifest_blocking(&routed, &content, &uri)
        .await
        .expect("parse");

    let cached = HashMap::from([(
        NormalizedName::for_test(PKG_UPDATE.to_lowercase()),
        PackageVersions::latest_only(LATEST),
    )]);
    let resolved = HashMap::new();
    let versions = VersionData::new(&cached, &resolved);
    let freshness = FreshnessSettings::default();

    let diagnostics = parsed
        .generate_diagnostics(versions, &uri, freshness, DiagnosticSeverities::default())
        .await;
    let outdated: Vec<_> = diagnostics
        .iter()
        .filter(|d| matches!(d.kind(), DiagnosticKind::Outdated))
        .collect();
    assert_eq!(
        outdated.len(),
        1,
        "demoted Include must not emit Outdated; expected only Update line: {outdated:?}"
    );
    assert_eq!(
        outdated.first().map(|d| d.range.start.line),
        Some(2),
        "Outdated diagnostic must anchor on the Update line"
    );

    let edits = parsed.collect_update_all_edits(&content, versions, freshness, UpdateScope::All);
    assert_eq!(edits.len(), 1, "expected 1 edit on Update only: {edits:?}");
    let edit = edits.first().expect("one edit");
    assert_eq!(edit.new_text, LATEST);
    assert_eq!(edit.range.start.line, 2);
}

#[tokio::test]
async fn cpm_version_override_is_bulk_updated_in_csproj() {
    let _guard = deps_core::fs_probe::snapshot_guard_async().await;
    let registry = EcosystemRegistry::new();
    let runtime = EcosystemRuntime::from_policy(
        &PolicyConfig::default(),
        &RegistryEnvironment::read(&MapEnv::new()),
    );
    register_ecosystems(&registry, Arc::new(HttpCache::new()), &runtime);

    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir
        .path()
        .canonicalize()
        .expect("canonical")
        .join("App.csproj");
    let uri = url::Url::from_file_path(path).expect("uri");

    let content = format!(
        "<Project><ItemGroup>\n  <PackageReference Include=\"{PKG_OVERRIDE}\" VersionOverride=\"2.0.0\" />\n</ItemGroup></Project>"
    );
    let routed = registry.for_uri_blocking(&uri, None).expect("route");
    let parsed = parse_manifest_blocking(&routed, &content, &uri)
        .await
        .expect("parse");

    let cached = HashMap::from([(
        NormalizedName::for_test(PKG_OVERRIDE.to_lowercase()),
        PackageVersions::latest_only(LATEST),
    )]);
    let resolved = HashMap::new();
    let versions = VersionData::new(&cached, &resolved);
    let freshness = FreshnessSettings::default();

    let edits = parsed.collect_update_all_edits(&content, versions, freshness, UpdateScope::All);
    assert_eq!(
        edits.len(),
        1,
        "VersionOverride must be bulk-updated directly in App.csproj: {edits:?}"
    );
    assert_eq!(edits.first().map(|e| e.new_text.as_str()), Some(LATEST));
}
