//! Spec 106 SC-001/SC-002/SC-006 through the real walk and `check_manifest` pipeline: Bun and
//! Yarn catalog definitions are walked like any other manifest (`.yarnrc.yml` is routed to the
//! npm ecosystem), their entries are checked at the definition site, and no message tells a Bun or
//! Yarn project to create a `pnpm-workspace.yaml`. The npm registry is a `mockito` server reached
//! through the fixture's own `.npmrc` (loopback allowed via the private-registry allowlist).

#![cfg(feature = "npm")]
#![expect(clippy::expect_used, reason = "test code")]

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use deps_cli::report::{CheckContext, check_manifest};
use deps_cli::walk;
use deps_core::net_policy::{MapEnv, PRIVATE_REGISTRY_HOSTS_ENV, RegistryEnvironment};
use deps_core::osv::OsvClient;
use deps_core::policy_config::{
    DiagnosticsConfig, PolicyConfig, RegistriesConfig, WorkspaceRegistriesSetting,
};
use deps_core::{EcosystemRegistry, HttpCache};
use deps_engine::setup::{EcosystemRuntime, register_ecosystems};

const BUN_ROOT: &str = r#"{"name":"fx-bun","workspaces":{"packages":["packages/*"],"catalog":{"left-pad":"1.0.0"},"catalogs":{"legacy":{"lodash":"4.17.0"}}}}"#;
const MEMBER: &str =
    r#"{"name":"a","dependencies":{"left-pad":"catalog:","lodash":"catalog:legacy"}}"#;
const BUN_TOP_LEVEL: &str = r#"{"name":"fx-bun2","catalog":{"left-pad":"1.0.0"},"catalogs":{"legacy":{"lodash":"4.17.0"}}}"#;
const YARN_RC: &str = "catalog:\n  left-pad: 1.0.0\ncatalogs:\n  legacy:\n    lodash: 4.17.0\n";

fn write(path: &Path, content: &str) {
    std::fs::create_dir_all(path.parent().expect("parent")).expect("create dir");
    std::fs::write(path, content).expect("write fixture");
}

/// Runs the pipeline over `dir` and returns every message per manifest display path.
async fn check_all(
    server: &mockito::ServerGuard,
    dir: &Path,
) -> BTreeMap<std::path::PathBuf, Vec<String>> {
    let host = server.host_with_port();
    write(&dir.join(".npmrc"), &format!("registry=http://{host}/\n"));
    let policy = PolicyConfig {
        diagnostics: DiagnosticsConfig::new().with_vulnerabilities_enabled(false),
        registries: RegistriesConfig::new()
            .with_workspace_registries(WorkspaceRegistriesSetting::All),
        ..PolicyConfig::default()
    };
    let env = MapEnv::new().with_var(
        PRIVATE_REGISTRY_HOSTS_ENV,
        host.split(':').next().expect("host"),
    );
    let runtime = EcosystemRuntime::from_policy(&policy, &RegistryEnvironment::read(&env));
    let cache = Arc::new(HttpCache::with_policy(Arc::clone(&runtime.policy)));
    let registry = EcosystemRegistry::new();
    let _ = register_ecosystems(&registry, Arc::clone(&cache), &runtime);
    let ctx = CheckContext {
        cache: Arc::clone(&cache),
        osv: Arc::new(OsvClient::new(Arc::clone(&cache))),
        deps_dev: Arc::new(deps_core::DepsDevClient::new(Arc::clone(&cache))),
        lockfile_cache: Arc::new(deps_core::lockfile::LockFileCache::new()),
        advisory_exemptions: Arc::new(deps_core::lsp_helpers::exemption::OperatorExemptions::none()),
        policy,
    };

    let outcome = walk::walk(
        &[dir.to_path_buf()],
        &registry,
        walk::GitignorePolicy::Ignore,
        walk::SymlinkPolicy::Skip,
    );
    let mut per_manifest = BTreeMap::new();
    for manifest in outcome.manifests() {
        let content = std::fs::read_to_string(&manifest.path).expect("read manifest");
        let result = check_manifest(
            &manifest.ecosystem,
            &manifest.uri_path,
            &manifest.display_path,
            &content,
            &ctx,
        )
        .await
        .expect("check_manifest");
        per_manifest.insert(
            manifest.display_path.clone(),
            result.findings.iter().map(|f| f.message.clone()).collect(),
        );
    }
    per_manifest
}

async fn registry_with_left_pad_and_lodash() -> (mockito::ServerGuard, Vec<mockito::Mock>) {
    let mut server = mockito::Server::new_async().await;
    let mut mocks = Vec::new();
    for (name, versions) in [
        ("left-pad", r#"{"versions": {"1.0.0": {}, "1.3.0": {}}}"#),
        ("lodash", r#"{"versions": {"4.17.0": {}, "4.18.1": {}}}"#),
    ] {
        mocks.push(
            server
                .mock("GET", format!("/{name}").as_str())
                .with_status(200)
                .with_body(versions)
                .expect_at_least(0)
                .create_async()
                .await,
        );
    }
    (server, mocks)
}

fn outdated_for<'a>(
    per_manifest: &'a BTreeMap<std::path::PathBuf, Vec<String>>,
    file_name: &str,
) -> Vec<&'a String> {
    per_manifest
        .iter()
        .filter(|(path, _)| path.ends_with(file_name))
        .flat_map(|(_, messages)| messages)
        .filter(|message| message.contains("1.3.0") || message.contains("4.18.1"))
        .collect()
}

fn assert_no_pnpm_message(per_manifest: &BTreeMap<std::path::PathBuf, Vec<String>>) {
    for (path, messages) in per_manifest {
        for message in messages {
            assert!(
                !message.contains("pnpm-workspace.yaml"),
                "{}: {message}",
                path.display()
            );
        }
    }
}

#[tokio::test]
async fn bun_workspaces_catalog_is_checked_and_references_resolve_without_a_pnpm_message() {
    let (server, _mocks) = registry_with_left_pad_and_lodash().await;
    let dir = tempfile::tempdir().expect("temp dir");
    write(&dir.path().join("package.json"), BUN_ROOT);
    write(&dir.path().join("packages/a/package.json"), MEMBER);

    let per_manifest = check_all(&server, dir.path()).await;

    assert_no_pnpm_message(&per_manifest);
    assert_eq!(per_manifest.len(), 2, "{per_manifest:?}");
    let root = outdated_for(&per_manifest, "package.json");
    assert_eq!(
        root.len(),
        4,
        "two entries at the definition plus two references: {per_manifest:?}"
    );
}

#[tokio::test]
async fn bun_top_level_catalog_entries_are_checked_where_they_are_edited() {
    let (server, _mocks) = registry_with_left_pad_and_lodash().await;
    let dir = tempfile::tempdir().expect("temp dir");
    write(&dir.path().join("package.json"), BUN_TOP_LEVEL);

    let per_manifest = check_all(&server, dir.path()).await;

    assert_eq!(
        outdated_for(&per_manifest, "package.json").len(),
        2,
        "{per_manifest:?}"
    );
}

#[tokio::test]
async fn yarn_rc_is_walked_and_checked_and_references_resolve() {
    let (server, _mocks) = registry_with_left_pad_and_lodash().await;
    let dir = tempfile::tempdir().expect("temp dir");
    write(&dir.path().join(".yarnrc.yml"), YARN_RC);
    write(&dir.path().join("packages/a/package.json"), MEMBER);

    let per_manifest = check_all(&server, dir.path()).await;

    assert_no_pnpm_message(&per_manifest);
    assert_eq!(
        outdated_for(&per_manifest, ".yarnrc.yml").len(),
        2,
        "{per_manifest:?}"
    );
    assert_eq!(
        outdated_for(&per_manifest, "package.json").len(),
        2,
        "each reference reports the entry it resolves to: {per_manifest:?}"
    );
}

#[tokio::test]
async fn missing_definition_message_names_all_three_sites() {
    let (server, _mocks) = registry_with_left_pad_and_lodash().await;
    let dir = tempfile::tempdir().expect("temp dir");
    write(&dir.path().join("package.json"), MEMBER);

    let per_manifest = check_all(&server, dir.path()).await;

    let messages: Vec<_> = per_manifest.values().flatten().collect();
    assert!(
        messages.iter().any(|m| m.contains("pnpm-workspace.yaml")
            && m.contains(".yarnrc.yml")
            && m.contains("package.json")),
        "{messages:?}"
    );
}
