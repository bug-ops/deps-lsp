//! #2343 (spec 033 FR-004): a private index answering only PEP 503 HTML resolves through the
//! real `check` pipeline. The index is a `mockito` server reached through the requirements
//! file's own `--index-url`.

#![cfg(feature = "pypi")]

use std::sync::Arc;

use deps_cli::report::{CheckContext, check_manifest};
use deps_cli::walk;
use deps_core::net_policy::{MapEnv, RegistryEnvironment};
use deps_core::osv::OsvClient;
use deps_core::policy_config::{
    DiagnosticsConfig, PolicyConfig, RegistriesConfig, WorkspaceRegistriesSetting,
};
use deps_core::{EcosystemRegistry, HttpCache};
use deps_engine::setup::{EcosystemRuntime, register_ecosystems};

const HTML_LISTING: &str = r#"<!DOCTYPE html><html><body>
<a href="../../packages/Django-3.0.0.tar.gz#sha256=aa" data-requires-python="&gt;=3.6">Django-3.0.0.tar.gz</a>
<a href="../../packages/Django-5.0.0-py3-none-any.whl" data-requires-python="&gt;=3.10">Django-5.0.0-py3-none-any.whl</a>
</body></html>"#;

#[tokio::test]
async fn html_only_alternate_index_yields_an_outdated_finding() {
    let _guard = deps_core::fs_probe::snapshot_guard_async().await;
    let mut server = mockito::Server::new_async().await;
    let simple = server
        .mock("GET", "/simple/django/")
        .with_status(200)
        .with_header("content-type", "text/html")
        .with_body(HTML_LISTING)
        .expect(1)
        .create_async()
        .await;
    let host = server.host_with_port();

    let dir = tempfile::tempdir().expect("create temp dir");
    std::fs::write(
        dir.path().join("requirements.txt"),
        format!("--index-url http://{host}/simple/\nDjango==3.0.0\n"),
    )
    .expect("write requirements");

    let policy = PolicyConfig {
        diagnostics: DiagnosticsConfig::new().with_vulnerabilities_enabled(false),
        registries: RegistriesConfig::new()
            .with_workspace_registries(WorkspaceRegistriesSetting::All),
        ..PolicyConfig::default()
    };
    let env = MapEnv::new().with_var(
        "DEPS_LSP_PRIVATE_REGISTRY_HOSTS",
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
        &[dir.path().to_path_buf()],
        &registry,
        walk::GitignorePolicy::Ignore,
        walk::SymlinkPolicy::Skip,
    );
    let manifest = &outcome.manifests()[0];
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

    simple.assert_async().await;
    assert!(
        result.findings.iter().any(|f| f.message.contains("5.0.0")),
        "the HTML listing's newest version must be reported: {:?}",
        result.findings
    );
}
