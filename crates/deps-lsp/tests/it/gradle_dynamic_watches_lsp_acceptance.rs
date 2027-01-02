//! #2551 & #2552 acceptance:
//! - #2552: `deps-lsp` must NOT register blanket extension watchers (`**/*.gradle`, `**/*.kts`,
//!   `**/*.kt`, `**/*.groovy`, `**/*.java`).
//! - #2551: `settings.gradle.kts` `from(files("deps/custom.toml"))` registers a per-parse dynamic
//!   watcher for `deps/custom.toml` (even when absent at `didOpen` time), so creating or deleting
//!   that catalog triggers `workspace/diagnostic/refresh` for open build scripts.

#![cfg(feature = "gradle")]

#[path = "../common/isolated.rs"]
mod isolated;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use tower::Service;
use tower_lsp_server::jsonrpc::Request;
use tower_lsp_server::{LanguageServer, LspService};

#[derive(Default)]
struct OutboundCapture {
    methods: Vec<String>,
    registered_patterns: Vec<String>,
}

fn collect_patterns(params: Option<&Value>, out: &mut Vec<String>) {
    let Some(regs) = params
        .and_then(|v| v.get("registrations"))
        .and_then(Value::as_array)
    else {
        return;
    };
    for reg in regs {
        if reg.get("method").and_then(Value::as_str) != Some("workspace/didChangeWatchedFiles") {
            continue;
        }
        let Some(watchers) = reg
            .get("registerOptions")
            .and_then(|o| o.get("watchers"))
            .and_then(Value::as_array)
        else {
            continue;
        };
        for w in watchers {
            match w.get("globPattern") {
                Some(Value::String(pat)) => out.push(pat.clone()),
                Some(Value::Object(obj)) => {
                    if let Some(Value::String(pat)) = obj.get("pattern") {
                        out.push(pat.clone());
                    }
                }
                _ => {}
            }
        }
    }
}

#[tokio::test]
async fn gradle_uses_dynamic_custom_catalog_watches_without_blanket_extension_globs() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().canonicalize().expect("canonical");

    std::fs::write(
        root.join("settings.gradle.kts"),
        "dependencyResolutionManagement {\n    versionCatalogs {\n        create(\"libs\") {\n            from(files(\"deps/custom.toml\"))\n        }\n    }\n}\n",
    )
    .expect("settings");
    let build_path = root.join("build.gradle.kts");
    let build_content = "dependencies {\n    implementation(libs.foo)\n}\n";
    std::fs::write(&build_path, build_content).expect("build.gradle.kts");

    let state = isolated::isolated_state();
    let (mut service, socket) =
        LspService::new(|client| deps_lsp::Backend::with_state(client, state));
    let (mut requests, mut responses) = socket.split();
    let capture = Arc::new(Mutex::new(OutboundCapture::default()));
    let recorded = Arc::clone(&capture);
    let _drain = tokio::spawn(async move {
        while let Some(request) = futures::StreamExt::next(&mut requests).await {
            let (method, id, params) = request.into_parts();
            {
                let mut guard = recorded.lock().expect("lock");
                if method.as_ref() == "client/registerCapability" {
                    collect_patterns(params.as_ref(), &mut guard.registered_patterns);
                }
                guard.methods.push(method.as_ref().to_owned());
            }
            if let Some(id) = id {
                let reply = tower_lsp_server::jsonrpc::Response::from_parts(id, Ok(Value::Null));
                if futures::SinkExt::send(&mut responses, reply).await.is_err() {
                    break;
                }
            }
        }
    });

    let init = Request::build("initialize")
        .id(1_i64)
        .params(json!({
            "processId": null,
            "rootUri": url::Url::from_file_path(&root).expect("root uri").to_string(),
            "capabilities": {
                "workspace": {
                    "didChangeWatchedFiles": { "dynamicRegistration": true },
                    "diagnostics": { "refreshSupport": true }
                }
            },
            "initializationOptions": {
                "offline": true,
                "diagnostics": { "vulnerabilities_enabled": false }
            }
        }))
        .finish();
    let response = service.call(init).await.expect("initialize");
    assert!(response.is_some_and(|r| r.is_ok()));
    service
        .call(Request::build("initialized").params(json!({})).finish())
        .await
        .expect("initialized");

    let backend = service.inner();
    let build_uri = url::Url::from_file_path(&build_path)
        .expect("build uri")
        .to_string();
    backend
        .did_open(
            serde_json::from_value(json!({
                "textDocument": {
                    "uri": build_uri,
                    "languageId": "kotlin",
                    "version": 1,
                    "text": build_content
                }
            }))
            .expect("did_open"),
        )
        .await;

    // Wait briefly for initial dynamic watch registration after initialized + did_open.
    let registered_custom = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let has_custom = capture
                .lock()
                .expect("lock")
                .registered_patterns
                .iter()
                .any(|p| p.contains("custom.toml"));
            if has_custom {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap_or(false);

    let patterns = capture.lock().expect("lock").registered_patterns.clone();
    for forbidden in [
        "**/*.gradle",
        "**/*.kts",
        "**/*.kt",
        "**/*.groovy",
        "**/*.java",
    ] {
        assert!(
            !patterns.iter().any(|p| p == forbidden),
            "#2552: blanket extension glob {forbidden:?} must not be registered; got {patterns:?}"
        );
    }
    assert!(
        registered_custom,
        "#2551: expected dynamic watcher for absent declared catalog deps/custom.toml; got {patterns:?}"
    );

    // Clear outbound methods, then create `deps/custom.toml` and notify via didChangeWatchedFiles.
    capture.lock().expect("lock").methods.clear();
    let catalog_path = root.join("deps/custom.toml");
    std::fs::create_dir_all(catalog_path.parent().expect("parent")).expect("mkdir");
    std::fs::write(&catalog_path, "[libraries]\nfoo = \"junit:junit:4.13.2\"\n")
        .expect("write catalog");
    let catalog_uri = url::Url::from_file_path(&catalog_path)
        .expect("catalog uri")
        .to_string();
    backend
        .did_change_watched_files(
            serde_json::from_value(json!({
                "changes": [{"uri": catalog_uri, "type": 1}]
            }))
            .expect("watched files create"),
        )
        .await;

    let refreshed_on_create = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if capture
                .lock()
                .expect("lock")
                .methods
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
        refreshed_on_create,
        "#2551: creating declared catalog deps/custom.toml must trigger workspace/diagnostic/refresh"
    );

    // Delete `deps/custom.toml` and notify via didChangeWatchedFiles (type 3 = Deleted).
    capture.lock().expect("lock").methods.clear();
    std::fs::remove_file(&catalog_path).expect("remove catalog");
    backend
        .did_change_watched_files(
            serde_json::from_value(json!({
                "changes": [{"uri": catalog_uri, "type": 3}]
            }))
            .expect("watched files delete"),
        )
        .await;

    let refreshed_on_delete = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if capture
                .lock()
                .expect("lock")
                .methods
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
        refreshed_on_delete,
        "#2551: deleting declared catalog deps/custom.toml must trigger workspace/diagnostic/refresh"
    );
}
