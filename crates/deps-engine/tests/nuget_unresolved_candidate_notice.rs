//! #2298: a `<Version>` candidate that cannot be read (an MSBuild property, an empty element)
//! stays one unresolved dependency, and the LSP diagnostics report it in the file-level
//! "vulnerability data was not checked" notice instead of leaving it silent.

#![cfg(feature = "nuget")]

use std::collections::HashMap;
use std::sync::Arc;

use deps_core::ecosystem::parse_manifest_blocking;
use deps_core::lsp_helpers::{DiagnosticSeverities, VersionData};
use deps_core::net_policy::{MapEnv, RegistryEnvironment};
use deps_core::osv::{ScanOutcome, SkipReason};
use deps_core::policy_config::PolicyConfig;
use deps_core::{EcosystemId, EcosystemRegistry, FreshnessSettings, HttpCache};
use deps_engine::classify::osv::build_scan_targets;
use deps_engine::setup::{EcosystemRuntime, register_ecosystems};

const MANIFEST: &str = r#"<Project><ItemGroup>
<PackageReference Include="Deps.Lsp.Fixture.Candidates">
<Version Condition="'$(A)'=='1'">$(Pinned)</Version>
<Version Condition="'$(A)'=='2'"></Version>
</PackageReference>
</ItemGroup></Project>"#;

#[tokio::test]
async fn unresolved_candidate_is_scanned_as_unchecked_and_noted_in_diagnostics() {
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
        .expect("canonical root")
        .join("App.csproj");
    let uri = url::Url::from_file_path(path).expect("file url");
    let routed = registry
        .for_uri_blocking(&uri, None)
        .expect("csproj is routed");
    assert_eq!(routed.ecosystem_id(), EcosystemId::NuGet);
    let parsed = parse_manifest_blocking(&routed, MANIFEST, &uri)
        .await
        .expect("parse");
    assert_eq!(parsed.dependencies().len(), 1);

    let resolved = HashMap::new();
    let candidates = HashMap::new();
    let (targets, skipped) = build_scan_targets(parsed.as_ref(), &resolved, &candidates);
    assert!(targets.is_empty(), "nothing readable to scan: {targets:?}");
    assert_eq!(skipped.len(), 1);
    assert!(
        skipped
            .values()
            .all(|outcome| matches!(outcome, ScanOutcome::Skipped(SkipReason::NoConcreteVersion))),
        "{skipped:?}"
    );

    let cached = HashMap::new();
    let diagnostics = parsed
        .generate_diagnostics(
            VersionData::new(&cached, &resolved).with_vulnerabilities(&skipped),
            &uri,
            FreshnessSettings::default(),
            DiagnosticSeverities::default(),
        )
        .await;
    assert!(
        diagnostics.iter().any(|d| d
            .message()
            .contains("vulnerability data was not checked for 1 dependency")),
        "expected the file-level not-checked notice: {diagnostics:?}"
    );
}
