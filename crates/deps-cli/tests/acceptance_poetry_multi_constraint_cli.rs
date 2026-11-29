//! Acceptance test (tester-owned) for #2196: Poetry's multiple-constraints form is read, and the
//! bulk update planner of `deps-cli update` never rewrites any of its constraints.

#![cfg(feature = "pypi")]

use std::assert_matches;
use std::sync::Arc;

use deps_cli::analyze::{AnalysisScope, analyze_manifest};
use deps_cli::report::CheckContext;
use deps_cli::update::ignore::IgnoreRules;
use deps_cli::update::{Outcome, plan_updates};
use deps_core::lsp_helpers::exemption::OperatorExemptions;
use deps_core::net_policy::{MapEnv, RegistryEnvironment};
use deps_core::osv::OsvClient;
use deps_core::policy_config::PolicyConfig;
use deps_core::{EcosystemId, EcosystemRegistry, HttpCache};
use deps_engine::setup::{EcosystemRuntime, register_ecosystems};

const MANIFEST: &str = r#"[tool.poetry]
name = "app"
version = "0.1.0"

[tool.poetry.dependencies]
bar = "==1.0.0"
foo = [
  { version = "<=1.9", python = "^3.8" },
  { version = "^2.0", python = ">=3.10" },
]
"#;

async fn simple_index(
    index: &mut mockito::ServerGuard,
    name: &str,
    versions: &[&str],
) -> mockito::Mock {
    let listed: Vec<String> = versions.iter().map(|v| format!("\"{v}\"")).collect();
    let files: Vec<String> = versions
        .iter()
        .map(|v| {
            format!(
                r#"{{"filename":"{name}-{v}.tar.gz","yanked":false,"upload-time":"2020-01-01T00:00:00Z"}}"#
            )
        })
        .collect();
    index
        .mock("GET", format!("/simple/{name}/").as_str())
        .with_header("content-type", "application/vnd.pypi.simple.v1+json")
        .with_body(format!(
            r#"{{"meta":{{"api-version":"1.4"}},"name":"{name}","versions":[{}],"files":[{}]}}"#,
            listed.join(","),
            files.join(",")
        ))
        .expect_at_least(0)
        .create_async()
        .await
}

// #2196
#[tokio::test]
async fn update_plan_lists_every_poetry_constraint_and_writes_none_of_them() {
    let mut index = mockito::Server::new_async().await;
    let _bar = simple_index(&mut index, "bar", &["1.0.0", "1.1.0"]).await;
    let _foo = simple_index(&mut index, "foo", &["1.9.0", "2.0.0", "3.0.0"]).await;
    let mut osv = mockito::Server::new_async().await;
    let _osv = osv
        .mock("POST", "/v1/querybatch")
        .with_body_from_request(|request| {
            let body: serde_json::Value =
                serde_json::from_slice(request.body().expect("body")).expect("batch json");
            let queries = body
                .get("queries")
                .and_then(serde_json::Value::as_array)
                .expect("queries")
                .len();
            serde_json::json!({ "results": vec![serde_json::json!({"vulns": []}); queries] })
                .to_string()
                .into_bytes()
        })
        .expect_at_least(0)
        .create_async()
        .await;

    let dir = tempfile::tempdir().expect("temp dir");
    let manifest = dir
        .path()
        .canonicalize()
        .expect("canonical")
        .join("pyproject.toml");
    std::fs::write(&manifest, MANIFEST).expect("manifest");

    let policy = PolicyConfig::default();
    let base = url::Url::parse(&format!("{}/simple", index.url())).expect("base url");
    let runtime =
        EcosystemRuntime::from_policy(&policy, &RegistryEnvironment::read(&MapEnv::new()))
            .with_pypi_public_base_for_test(base);
    let cache = Arc::new(HttpCache::with_policy(Arc::clone(&runtime.policy)));
    let registry = EcosystemRegistry::new();
    let _ = register_ecosystems(&registry, Arc::clone(&cache), &runtime);
    let ecosystem = registry.get(EcosystemId::Pypi).expect("pypi registered");
    let ctx = CheckContext {
        cache: Arc::clone(&cache),
        osv: Arc::new(OsvClient::for_test(Arc::clone(&cache), osv.url())),
        deps_dev: Arc::new(deps_core::DepsDevClient::new(Arc::clone(&cache))),
        lockfile_cache: Arc::new(deps_core::lockfile::LockFileCache::new()),
        advisory_exemptions: Arc::new(OperatorExemptions::none()),
        policy,
    };

    let analysis = analyze_manifest(
        &ecosystem,
        &manifest,
        MANIFEST,
        &ctx,
        AnalysisScope::update_default(),
    )
    .await
    .expect("analyze_manifest");
    let reparse = deps_core::edit::EcosystemReparse {
        ecosystem: &ecosystem,
        uri: &analysis.uri,
    };
    let plan = plan_updates(
        &analysis,
        MANIFEST,
        &reparse,
        &[],
        &IgnoreRules::empty(),
        ctx.policy.freshness.to_freshness(),
        analysis.now,
    );

    let items = |name: &str| {
        plan.items
            .iter()
            .filter(|item| item.name == name)
            .collect::<Vec<_>>()
    };
    assert_matches!(
        items("bar")[..],
        [item] if matches!(item.outcome, Outcome::Applied { .. }),
        "control dependency is written: {:?}",
        plan.items
    );
    let foo = items("foo");
    assert_eq!(foo.len(), 2, "one item per constraint: {:?}", plan.items);
    assert!(
        foo.iter().all(|item| {
            !matches!(item.outcome, Outcome::Applied { .. })
                && format!("{:?}", item.outcome).contains("MultipleConstraints")
        }),
        "{foo:?}"
    );
}
