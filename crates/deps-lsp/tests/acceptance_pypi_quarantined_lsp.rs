//! Acceptance tests (tester-owned) for #2324: PyPI PEP 792 `quarantined` through real LSP
//! document lifecycle, diagnostics, hover, suppression immunity, `version_changed` +
//! `fetch_failed` preservation, clearing on `"active"` re-fetch, and chained fallback non-masking.

#![cfg(feature = "pypi")]
#![expect(clippy::expect_used, reason = "test code")]

#[path = "common/isolated.rs"]
mod isolated;

use std::sync::Arc;
use std::time::Duration;

use deps_core::net_policy::{MapEnv, PRIVATE_REGISTRY_HOSTS_ENV};
use deps_core::policy_config::WorkspaceRegistriesSetting;
use deps_lsp::Backend;
use deps_lsp::config::DepsConfig;
use deps_lsp::document::{ServerState, handle_document_change, handle_document_open};
use deps_lsp::handlers::diagnostics::handle_diagnostics;
use deps_lsp::handlers::hover::handle_hover;
use deps_lsp::lsp_types_interop::to_lsp_uri;
use serde_json::json;
use tokio::sync::RwLock;
use tower_lsp_server::LspService;
use tower_lsp_server::ls_types::{DiagnosticSeverity, HoverContents, NumberOrString, Position};

fn manifest_with_uv(index_url: &str, req: &str) -> String {
    format!(
        "[project]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"{req}\"]\n\n[tool.uv.sources]\nevil-pkg = {{ index = \"mock\" }}\n\n[[tool.uv.index]]\nname = \"mock\"\nurl = \"{index_url}/simple\"\nexplicit = true\n"
    )
}

fn settings_with_suppress(suppress_pkg: bool) -> DepsConfig {
    let diagnostics = if suppress_pkg {
        json!({
            "vulnerabilities_enabled": false,
            "suppress": [{"package": "evil-pkg", "kinds": ["deprecated", "outdated", "yanked", "license"]}]
        })
    } else {
        json!({
            "vulnerabilities_enabled": false
        })
    };
    serde_json::from_value(json!({
        "registries": {"workspace_registries": "all"},
        "supply_chain": {"enabled": false},
        "typosquat": {"enabled": false},
        "gossip": {"enabled": false},
        "diagnostics": diagnostics,
    }))
    .expect("DepsConfig")
}

async fn wait_settled(state: &ServerState, uri: &tower_lsp_server::ls_types::Uri) {
    tokio::time::timeout(Duration::from_secs(10), async {
        while !state
            .with_document(uri, |doc| {
                matches!(
                    doc.loading_state(),
                    deps_core::LoadingState::Loaded | deps_core::LoadingState::Failed
                )
            })
            .unwrap_or(false)
        {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("document settle");
}

fn hover_markdown(hover: tower_lsp_server::ls_types::Hover) -> String {
    match hover.contents {
        HoverContents::Markup(m) => m.value,
        HoverContents::Scalar(s) => format!("{s:?}"),
        HoverContents::Array(a) => format!("{a:?}"),
    }
}

#[test]
fn empty_versions_quarantined_emits_error_and_hover_even_when_suppressed() {
    deps_core::test_util::block_on_guarded(async {
        let mut server = mockito::Server::new_async().await;
        let _mock = server
        .mock("GET", "/simple/evil-pkg/")
        .with_status(200)
        .with_header("content-type", "application/vnd.pypi.simple.v1+json")
        .with_body(
            r#"{"meta":{"api-version":"1.4"},"name":"evil-pkg","project-status":{"status":"quarantined","reason":"Contains credential stealer"},"versions":[],"files":[]}"#,
        )
        .expect_at_least(1)
        .create_async()
        .await;

        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().canonicalize().expect("canonical");
        let content = manifest_with_uv(&server.url(), "evil-pkg>=1.0");
        let path = root.join("pyproject.toml");
        std::fs::write(&path, &content).expect("write");

        let host = server.host_with_port();
        let env = MapEnv::new().with_var(
            PRIVATE_REGISTRY_HOSTS_ENV,
            host.split(':').next().expect("host"),
        );
        let state = Arc::new(ServerState::from_env_source(&env));
        state
            .cache
            .set_registry_policy(WorkspaceRegistriesSetting::All.to_policy());
        let config = Arc::new(RwLock::new(settings_with_suppress(true)));

        let slot = std::sync::Mutex::new(None);
        let (_service, _socket) = LspService::new(|client| {
            *slot.lock().expect("slot") = Some(client.clone());
            Backend::with_state(client, isolated::isolated_state())
        });
        let client = slot.into_inner().expect("slot").expect("client");

        let uri = to_lsp_uri(&url::Url::from_file_path(&path).expect("url"));
        handle_document_open(
            uri.clone(),
            content.clone(),
            Some(1),
            Arc::clone(&state),
            client.clone(),
            Arc::clone(&config),
        )
        .await
        .expect("open");
        wait_settled(&state, &uri).await;

        let diagnostics = handle_diagnostics(
            Arc::clone(&state),
            &uri,
            client.clone(),
            Arc::clone(&config),
        )
        .await;
        let q_diag = diagnostics
            .iter()
            .find(|d| d.code == Some(NumberOrString::String("quarantined-package".to_owned())))
            .unwrap_or_else(|| {
                panic!("expected quarantined-package diagnostic, got {diagnostics:?}")
            });
        assert_eq!(q_diag.severity, Some(DiagnosticSeverity::ERROR));
        assert!(q_diag.message.contains("Contains credential stealer"));

        let hover = handle_hover(
            Arc::clone(&state),
            serde_json::from_value(json!({
                "textDocument": {"uri": uri.as_str()},
                "position": Position::new(3, 18),
            }))
            .expect("hover params"),
            client,
            config,
        )
        .await
        .expect("hover");
        let md = hover_markdown(hover);
        assert!(
            md.contains("### Quarantined"),
            "expected ### Quarantined section:\n{md}"
        );
        assert!(md.contains("Contains credential stealer"));
        assert!(!md.contains("### Deprecated"));
        assert!(!md.contains("Suggested replacement"));
    });
}

#[test]
fn quarantine_persists_across_version_change_and_fetch_failure_and_clears_on_active() {
    deps_core::test_util::block_on_guarded(async {
        let mut quarantined_srv = mockito::Server::new_async().await;
        let _q = quarantined_srv
        .mock("GET", "/simple/evil-pkg/")
        .with_status(200)
        .with_header("content-type", "application/vnd.pypi.simple.v1+json")
        .with_body(
            r#"{"meta":{"api-version":"1.4"},"name":"evil-pkg","project-status":{"status":"quarantined","reason":"Blocked"},"versions":[],"files":[]}"#,
        )
        .expect_at_least(1)
        .create_async()
        .await;

        let mut failing_srv = mockito::Server::new_async().await;
        let _f = failing_srv
            .mock("GET", "/simple/evil-pkg/")
            .with_status(500)
            .with_body("upstream error")
            .expect_at_least(1)
            .create_async()
            .await;

        let mut active_srv = mockito::Server::new_async().await;
        let _a = active_srv
        .mock("GET", "/simple/evil-pkg/")
        .with_status(200)
        .with_header("content-type", "application/vnd.pypi.simple.v1+json")
        .with_body(
            r#"{"meta":{"api-version":"1.4"},"name":"evil-pkg","project-status":{"status":"active"},"versions":["1.0.0"],"files":[]}"#,
        )
        .expect_at_least(1)
        .create_async()
        .await;

        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().canonicalize().expect("canonical");
        let initial = manifest_with_uv(&quarantined_srv.url(), "evil-pkg>=1.0");
        let path = root.join("pyproject.toml");
        std::fs::write(&path, &initial).expect("write");

        let allowed = [
            quarantined_srv.host_with_port(),
            failing_srv.host_with_port(),
            active_srv.host_with_port(),
        ]
        .into_iter()
        .map(|h| h.split(':').next().expect("host").to_owned())
        .collect::<Vec<_>>()
        .join(",");
        let env = MapEnv::new().with_var(PRIVATE_REGISTRY_HOSTS_ENV, &allowed);
        let state = Arc::new(ServerState::from_env_source(&env));
        state
            .cache
            .set_registry_policy(WorkspaceRegistriesSetting::All.to_policy());
        let config = Arc::new(RwLock::new(settings_with_suppress(false)));

        let slot = std::sync::Mutex::new(None);
        let (_service, _socket) = LspService::new(|client| {
            *slot.lock().expect("slot") = Some(client.clone());
            Backend::with_state(client, isolated::isolated_state())
        });
        let client = slot.into_inner().expect("slot").expect("client");
        let uri = to_lsp_uri(&url::Url::from_file_path(&path).expect("url"));

        handle_document_open(
            uri.clone(),
            initial,
            Some(1),
            Arc::clone(&state),
            client.clone(),
            Arc::clone(&config),
        )
        .await
        .expect("open");
        wait_settled(&state, &uri).await;

        let d1 = handle_diagnostics(
            Arc::clone(&state),
            &uri,
            client.clone(),
            Arc::clone(&config),
        )
        .await;
        assert!(
            d1.iter()
                .any(|d| d.code == Some(NumberOrString::String("quarantined-package".to_owned()))),
            "initial open must report quarantine: {d1:?}"
        );

        // Version change + transient 500 fetch_failed must preserve prior quarantine.
        let failing_manifest = manifest_with_uv(&failing_srv.url(), "evil-pkg>=1.0.0");
        if let Some(task) = handle_document_change(
            uri.clone(),
            failing_manifest,
            Some(2),
            Arc::clone(&state),
            client.clone(),
            Arc::clone(&config),
        )
        .await
        .expect("change to failing")
        {
            task.await.expect("join failing change");
        }
        wait_settled(&state, &uri).await;

        let d_failed = handle_diagnostics(
            Arc::clone(&state),
            &uri,
            client.clone(),
            Arc::clone(&config),
        )
        .await;
        assert!(
            d_failed
                .iter()
                .any(|d| d.code == Some(NumberOrString::String("quarantined-package".to_owned()))),
            "transient fetch_failed + version_changed must preserve quarantine: {d_failed:?}"
        );

        // Active re-fetch clears quarantine.
        let active_manifest = manifest_with_uv(&active_srv.url(), "evil-pkg>=1.0.1");
        if let Some(task) = handle_document_change(
            uri.clone(),
            active_manifest,
            Some(3),
            Arc::clone(&state),
            client.clone(),
            Arc::clone(&config),
        )
        .await
        .expect("change to active")
        {
            task.await.expect("join active change");
        }
        wait_settled(&state, &uri).await;

        let d2 = handle_diagnostics(Arc::clone(&state), &uri, client, config).await;
        assert!(
            !d2.iter()
                .any(|d| d.code == Some(NumberOrString::String("quarantined-package".to_owned()))),
            "active re-fetch must clear prior quarantine: {d2:?}"
        );
    });
}

#[test]
fn chained_pypi_index_does_not_mask_first_hop_empty_quarantined_response() {
    deps_core::test_util::block_on_guarded(async {
        let mut primary = mockito::Server::new_async().await;
        let mut extra = mockito::Server::new_async().await;
        let _m1 = primary
        .mock("GET", "/simple/evil-pkg/")
        .with_status(200)
        .with_header("content-type", "application/vnd.pypi.simple.v1+json")
        .with_body(
            r#"{"meta":{"api-version":"1.4"},"name":"evil-pkg","project-status":{"status":"quarantined","reason":"Primary quarantined"},"versions":[],"files":[]}"#,
        )
        .expect_at_least(1)
        .create_async()
        .await;
        let _m2 = extra
        .mock("GET", "/simple/evil-pkg/")
        .with_status(200)
        .with_header("content-type", "application/vnd.pypi.simple.v1+json")
        .with_body(
            r#"{"meta":{"api-version":"1.4"},"name":"evil-pkg","project-status":{"status":"active"},"versions":["1.0.0"],"files":[]}"#,
        )
        .expect_at_least(0)
        .create_async()
        .await;

        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().canonicalize().expect("canonical");
        let reqs = format!(
            "--index-url {}/simple\n--extra-index-url {}/simple\nevil-pkg==1.0.0\n",
            primary.url(),
            extra.url()
        );
        let path = root.join("requirements.txt");
        std::fs::write(&path, &reqs).expect("write");

        let host1 = primary.host_with_port();
        let host2 = extra.host_with_port();
        let allowed = format!(
            "{},{}",
            host1.split(':').next().expect("h1"),
            host2.split(':').next().expect("h2")
        );
        let env = MapEnv::new().with_var(PRIVATE_REGISTRY_HOSTS_ENV, &allowed);
        let state = Arc::new(ServerState::from_env_source(&env));
        state
            .cache
            .set_registry_policy(WorkspaceRegistriesSetting::All.to_policy());
        let config = Arc::new(RwLock::new(settings_with_suppress(false)));

        let slot = std::sync::Mutex::new(None);
        let (_service, _socket) = LspService::new(|client| {
            *slot.lock().expect("slot") = Some(client.clone());
            Backend::with_state(client, isolated::isolated_state())
        });
        let client = slot.into_inner().expect("slot").expect("client");
        let uri = to_lsp_uri(&url::Url::from_file_path(&path).expect("url"));

        handle_document_open(
            uri.clone(),
            reqs,
            Some(1),
            Arc::clone(&state),
            client.clone(),
            Arc::clone(&config),
        )
        .await
        .expect("open");
        wait_settled(&state, &uri).await;

        let diagnostics = handle_diagnostics(state, &uri, client, config).await;
        assert!(
            diagnostics
                .iter()
                .any(|d| d.code == Some(NumberOrString::String("quarantined-package".to_owned()))),
            "fallback index hop must not mask primary hop's quarantined status: {diagnostics:?}"
        );
    });
}
