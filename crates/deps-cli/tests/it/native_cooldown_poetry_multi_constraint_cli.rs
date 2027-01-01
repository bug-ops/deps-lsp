//! #2291: a Poetry multiple-constraint row whose target is held by uv's `exclude-newer` window
//! keeps the multiple-constraints reason as primary and names the window in its note.

#![cfg(feature = "pypi")]

use std::assert_matches;
use std::sync::Arc;

use deps_cli::analyze::{AnalysisScope, analyze_manifest};
use deps_cli::report::CheckContext;
use deps_cli::update::ignore::IgnoreRules;
use deps_cli::update::{Outcome, SkipReason, plan_updates};
use deps_core::lsp_helpers::exemption::OperatorExemptions;
use deps_core::net_policy::{MapEnv, RegistryEnvironment};
use deps_core::osv::OsvClient;
use deps_core::policy_config::PolicyConfig;
use deps_core::{EcosystemId, EcosystemRegistry, HttpCache};
use deps_engine::setup::{EcosystemRuntime, register_ecosystems};
use native_advisory::{DAY, now_secs, rfc3339};

#[path = "../native_advisory/mod.rs"]
mod native_advisory;

const MANIFEST: &str = r#"[tool.poetry]
name = "app"
version = "0.1.0"

[tool.poetry.dependencies]
foo = [
  { version = "<=1.9", python = "^3.8" },
  { version = "^2.0", python = ">=3.10" },
]

[tool.uv]
exclude-newer = "7 days"
"#;

#[tokio::test]
async fn held_target_of_a_multiple_constraint_row_carries_the_window_note() {
    let mut index = mockito::Server::new_async().await;
    let ages = [("1.9.0", 100), ("2.0.0", 90), ("3.0.0", 3)];
    let listed: Vec<String> = ages.iter().map(|(v, _)| format!("\"{v}\"")).collect();
    let files: Vec<String> = ages
        .iter()
        .map(|(v, age)| {
            format!(
                r#"{{"filename":"foo-{v}.tar.gz","yanked":false,"upload-time":"{}"}}"#,
                rfc3339(now_secs() - age * DAY)
            )
        })
        .collect();
    let _foo = index
        .mock("GET", "/simple/foo/")
        .with_header("content-type", "application/vnd.pypi.simple.v1+json")
        .with_body(format!(
            r#"{{"meta":{{"api-version":"1.4"}},"name":"foo","versions":[{}],"files":[{}]}}"#,
            listed.join(","),
            files.join(",")
        ))
        .expect_at_least(0)
        .create_async()
        .await;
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

    let rows: Vec<_> = plan
        .items
        .iter()
        .filter(|item| item.name == "foo")
        .collect();
    assert_eq!(rows.len(), 2, "one row per constraint: {:?}", plan.items);
    for row in rows {
        assert_matches!(
            &row.outcome,
            Outcome::Skipped {
                reason: SkipReason::NotSafelyEditable(
                    deps_cli::update::NotEditable::MultipleConstraints
                ),
                ..
            },
            "the multiple-constraints reason stays primary: {row:?}"
        );
        let reason = row.reason();
        assert!(
            reason.contains("excluded by uv exclude-newer = 7 days"),
            "the row names the release-age window: {reason}"
        );
    }
}
