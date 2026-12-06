//! Acceptance tests (tester-owned) for #2330: changing `Directory.Packages.props` on disk
//! (`<ManagePackageVersionsCentrally>` `false` ↔ `true`) and sending
//! `workspace/didChangeWatchedFiles` refreshes open `.csproj` documents (emitting
//! `workspace/diagnostic/refresh`) even when the `.csproj` dependency diff is empty.

#![cfg(feature = "nuget")]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use deps_core::net_policy::MapEnv;
use deps_lsp::Backend;
use deps_lsp::document::ServerState;
use serde_json::{Value, json};
use tower::Service;
use tower_lsp_server::jsonrpc::Request;
use tower_lsp_server::{LanguageServer, LspService};

#[test]
fn watched_directory_packages_props_change_triggers_diagnostic_refresh_on_open_csproj() {
    deps_core::test_util::block_on_guarded(async {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().canonicalize().expect("canonical");

        let props_path = root.join("Directory.Packages.props");
        std::fs::write(
        &props_path,
        "<Project><PropertyGroup><ManagePackageVersionsCentrally>false</ManagePackageVersionsCentrally></PropertyGroup></Project>",
    )
    .expect("write props");

        let csproj_path = root.join("src/App.csproj");
        std::fs::create_dir_all(csproj_path.parent().expect("parent")).expect("mkdir");
        let csproj_content = "<Project><ItemGroup><PackageReference Include=\"SomePkg\" Version=\"1.0.0\" /></ItemGroup></Project>";
        std::fs::write(&csproj_path, csproj_content).expect("write csproj");

        let state = ServerState::from_env_source(&MapEnv::new());
        let (mut service, socket) = LspService::new(|client| Backend::with_state(client, state));
        let (mut requests, mut responses) = socket.split();
        let seen_methods: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&seen_methods);
        let _drain = tokio::spawn(async move {
            while let Some(request) = futures::StreamExt::next(&mut requests).await {
                let (method, id, _) = request.into_parts();
                recorded
                    .lock()
                    .expect("lock")
                    .push(method.as_ref().to_owned());
                if let Some(id) = id {
                    let reply =
                        tower_lsp_server::jsonrpc::Response::from_parts(id, Ok(Value::Null));
                    if futures::SinkExt::send(&mut responses, reply).await.is_err() {
                        break;
                    }
                }
            }
        });

        // Through the service, so the server counts as initialized and outbound requests
        // (`workspace/diagnostic/refresh`) reach the socket instead of hitting `not_initialized_error`.
        let initialize = Request::build("initialize")
            .id(1_i64)
            .params(json!({
                "processId": null,
                "rootUri": url::Url::from_file_path(&root).expect("root uri").to_string(),
                "capabilities": {
                    "workspace": {
                        "diagnostics": { "refreshSupport": true }
                    }
                },
                "initializationOptions": {
                    "offline": true,
                    "diagnostics": {"vulnerabilities_enabled": false}
                }
            }))
            .finish();
        let response = service.call(initialize).await.expect("initialize");
        assert!(response.is_some_and(|r| r.is_ok()));
        service
            .call(Request::build("initialized").params(json!({})).finish())
            .await
            .expect("initialized");

        let backend = service.inner();

        let csproj_uri = url::Url::from_file_path(&csproj_path)
            .expect("csproj uri")
            .to_string();
        backend
            .did_open(
                serde_json::from_value(json!({
                    "textDocument": {
                        "uri": csproj_uri,
                        "languageId": "xml",
                        "version": 1,
                        "text": csproj_content
                    }
                }))
                .expect("did_open"),
            )
            .await;

        // Clear any initial startup requests before toggling Directory.Packages.props.
        tokio::time::sleep(Duration::from_millis(100)).await;
        seen_methods.lock().expect("lock").clear();

        std::fs::write(
        &props_path,
        "<Project><PropertyGroup><ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally></PropertyGroup></Project>",
    )
    .expect("toggle props");
        let props_uri = url::Url::from_file_path(&props_path)
            .expect("props uri")
            .to_string();
        backend
            .did_change_watched_files(
                serde_json::from_value(json!({
                    "changes": [{"uri": props_uri, "type": 2}]
                }))
                .expect("watched files params"),
            )
            .await;

        let refreshed = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if seen_methods
                    .lock()
                    .expect("lock")
                    .iter()
                    .any(|m| m == "workspace/diagnostic/refresh")
                {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .unwrap_or(false);

        assert!(
            refreshed,
            "watched Directory.Packages.props change must trigger workspace/diagnostic/refresh on open App.csproj; saw {:?}",
            seen_methods.lock().expect("lock")
        );
    });
}
