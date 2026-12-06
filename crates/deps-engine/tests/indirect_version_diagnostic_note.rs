//! #2313: an outdated diagnostic on a version no edit is offered for says why.

#![cfg(all(
    any(feature = "nuget", feature = "maven", feature = "gradle"),
    feature = "lsp-responses"
))]

use std::collections::HashMap;
use std::sync::Arc;

use deps_core::diagnostic::{Diagnostic, DiagnosticKind};
use deps_core::ecosystem::parse_manifest_blocking;
use deps_core::lsp_helpers::{DiagnosticSeverities, PackageVersions, VersionData};
use deps_core::net_policy::{MapEnv, RegistryEnvironment};
use deps_core::policy_config::PolicyConfig;
use deps_core::{ConcreteVersion, EcosystemRegistry, FreshnessSettings, HttpCache, NormalizedName};
use deps_engine::setup::{EcosystemRuntime, register_ecosystems};

type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

async fn outdated_diagnostics(
    file: &str,
    content: &str,
    package: &str,
) -> TestResult<Vec<Diagnostic>> {
    let _guard = deps_core::fs_probe::snapshot_guard_async().await;
    let registry = EcosystemRegistry::new();
    let runtime = EcosystemRuntime::from_policy(
        &PolicyConfig::default(),
        &RegistryEnvironment::read(&MapEnv::new()),
    );
    register_ecosystems(&registry, Arc::new(HttpCache::new()), &runtime);

    let dir = tempfile::tempdir()?;
    let path = dir.path().canonicalize()?.join(file);
    let uri = url::Url::from_file_path(path).map_err(|()| "uri")?;
    let routed = registry.for_uri_blocking(&uri, None).ok_or("route")?;
    let parsed = parse_manifest_blocking(&routed, content, &uri).await?;

    let cached = HashMap::from([(
        NormalizedName::for_test(package),
        PackageVersions::new(
            ConcreteVersion::new("9.0.0"),
            Arc::from([ConcreteVersion::new("9.0.0"), ConcreteVersion::new("1.0.0")]),
        ),
    )]);
    let resolved = HashMap::new();
    Ok(parsed
        .generate_diagnostics(
            VersionData::new(&cached, &resolved),
            &uri,
            FreshnessSettings::default(),
            DiagnosticSeverities::default(),
        )
        .await
        .into_iter()
        .filter(|d| *d.kind() == DiagnosticKind::Outdated)
        .collect())
}

#[cfg(feature = "nuget")]
#[tokio::test]
async fn nuget_entity_version_outdated_names_the_reason_and_literal_does_not() -> TestResult<()> {
    let content = "<Project><ItemGroup>\n  <PackageReference Include=\"Lit.Pkg\" Version=\"1.0.0\" />\n  <PackageReference Include=\"Ent.Pkg\" Version=\"1&#46;0&#46;0\" />\n</ItemGroup></Project>";
    let literal = outdated_diagnostics("App.csproj", content, "lit.pkg").await?;
    let entity = outdated_diagnostics("App.csproj", content, "ent.pkg").await?;

    assert_eq!(literal.len(), 1, "{literal:?}");
    assert!(!literal[0].message().contains("no quick fix"));
    assert_eq!(entity.len(), 1, "{entity:?}");
    assert!(
        entity[0].message().contains("character references"),
        "{}",
        entity[0].message()
    );
    Ok(())
}

#[cfg(feature = "maven")]
#[tokio::test]
async fn maven_property_version_outdated_names_the_reason() -> TestResult<()> {
    let content = "<project><properties><lib.version>1.0.0</lib.version></properties><dependencies>\n<dependency><groupId>g</groupId><artifactId>a</artifactId><version>${lib.version}</version></dependency>\n</dependencies></project>";
    let diagnostics = outdated_diagnostics("pom.xml", content, "g:a").await?;

    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    assert!(
        diagnostics[0].message().contains("property or variable"),
        "{}",
        diagnostics[0].message()
    );
    Ok(())
}

#[cfg(feature = "gradle")]
#[tokio::test]
async fn gradle_catalog_version_ref_outdated_names_the_reason() -> TestResult<()> {
    let content = "[versions]\nguava = \"1.0.0\"\n[libraries]\nguava = { module = \"com.google.guava:guava\", version.ref = \"guava\" }\n";
    let diagnostics =
        outdated_diagnostics("libs.versions.toml", content, "com.google.guava:guava").await?;

    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    assert!(
        diagnostics[0].message().contains("property or variable"),
        "{}",
        diagnostics[0].message()
    );
    Ok(())
}

#[cfg(feature = "nuget")]
#[tokio::test]
async fn nuget_msbuild_property_version_is_not_read_so_has_no_diagnostic() -> TestResult<()> {
    let content = "<Project><ItemGroup>\n  <PackageReference Include=\"Prop.Pkg\" Version=\"$(PropVersion)\" />\n</ItemGroup></Project>";
    let diagnostics = outdated_diagnostics("App.csproj", content, "prop.pkg").await?;

    assert!(diagnostics.is_empty(), "{diagnostics:?}");
    Ok(())
}
