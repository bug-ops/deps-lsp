//! The edit `workspace/executeCommand` sends for "Update N outdated dependencies" when the
//! newest release is inside the freshness cooldown (#2223): it writes the newest eligible
//! version in place of `latest`, never `latest` itself.
//!
//! Real handlers over one Cargo manifest whose sparse index is a `mockito` server reached
//! through the fixture's `.cargo/config.toml`.

#![cfg(feature = "cargo")]
#![expect(clippy::expect_used, reason = "test code")]

use std::time::Duration;

use deps_core::net_policy::{MapEnv, PRIVATE_REGISTRY_HOSTS_ENV};
use deps_lsp::Backend;
use deps_lsp::document::ServerState;
use deps_lsp::lsp_types_interop::to_lsp_uri;
use futures::StreamExt as _;
use serde_json::{Value, json};
use tower::Service as _;
use tower_lsp_server::jsonrpc::Request;
use tower_lsp_server::ls_types::{
    DidChangeConfigurationParams, DidOpenTextDocumentParams, ExecuteCommandParams,
    InitializeParams, Uri,
};
use tower_lsp_server::{LanguageServer, LspService};

const DAY: i64 = 86_400;

fn pubtime(age_secs: i64) -> String {
    let epoch = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_secs(),
    )
    .expect("fits")
        - age_secs;
    let (days, rem) = (epoch.div_euclid(DAY), epoch.rem_euclid(DAY));
    let z = days + 719_468;
    let (era, doe) = (z.div_euclid(146_097), z.rem_euclid(146_097));
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

struct Session {
    service: LspService<Backend>,
    messages: tokio::sync::mpsc::UnboundedReceiver<Request>,
    uri: Uri,
    _dir: tempfile::TempDir,
    _index: mockito::ServerGuard,
    _mock: mockito::Mock,
}

/// `rmcp = "=3.7.0"`; 3.9.0 is a day old (held), 3.8.0 and 3.7.0 are not.
async fn session() -> Session {
    let mut index = mockito::Server::new_async().await;
    let lines = [("3.9.0", 1), ("3.8.0", 50), ("3.7.0", 100)]
        .iter()
        .map(|(v, days)| {
            format!(
                r#"{{"name":"rmcp","vers":"{v}","yanked":false,"features":{{}},"deps":[],"pubtime":"{}"}}"#,
                pubtime(days * DAY)
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    let mock = index
        .mock("GET", "/rm/cp/rmcp")
        .with_body(lines)
        .expect_at_least(0)
        .create_async()
        .await;

    let dir = tempfile::tempdir().expect("temp dir");
    let root = dir.path().canonicalize().expect("canonical");
    std::fs::create_dir_all(root.join(".cargo")).expect("cargo dir");
    std::fs::write(
        root.join(".cargo/config.toml"),
        format!(
            "[source.crates-io]\nreplace-with = \"mirror\"\n[source.mirror]\nregistry = \"sparse+{}\"\n",
            index.url()
        ),
    )
    .expect("config");
    std::fs::write(
        root.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"rmcp\"\nversion = \"3.7.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
    )
    .expect("lock");
    let manifest =
        "[package]\nname = \"fx\"\nversion = \"0.1.0\"\n\n[dependencies]\nrmcp = \"=3.7.0\"\n";
    let path = root.join("Cargo.toml");
    std::fs::write(&path, manifest).expect("manifest");

    let host = index.host_with_port();
    let env = MapEnv::new().with_var(
        PRIVATE_REGISTRY_HOSTS_ENV,
        host.split(':').next().expect("host"),
    );
    let (mut service, mut socket) =
        LspService::build(|client| Backend::with_state(client, ServerState::from_env_source(&env)))
            .finish();
    let init = Request::build("initialize")
        .id(1_i64)
        .params(serde_json::to_value(InitializeParams::default()).expect("params"))
        .finish();
    let response = service.call(init).await.expect("initialize");
    assert!(response.is_some_and(|r| r.is_ok()));

    let (tx, messages) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Some(message) = socket.next().await {
            if tx.send(message).is_err() {
                break;
            }
        }
    });

    let backend = service.inner();
    backend
        .did_change_configuration(DidChangeConfigurationParams {
            settings: json!({
                "registries": {"workspace_registries": "all"},
                "supply_chain": {"enabled": false},
                "typosquat": {"enabled": false},
                "gossip": {"enabled": false},
                "diagnostics": {"vulnerabilities_enabled": false},
            }),
        })
        .await;
    let uri = to_lsp_uri(&url::Url::from_file_path(&path).expect("url"));
    backend
        .did_open(
            serde_json::from_value::<DidOpenTextDocumentParams>(json!({
                "textDocument": {
                    "uri": uri.as_str(),
                    "languageId": "toml",
                    "version": 1,
                    "text": manifest,
                }
            }))
            .expect("did_open params"),
        )
        .await;
    Session {
        service,
        messages,
        uri,
        _dir: dir,
        _index: index,
        _mock: mock,
    }
}

async fn wait_for_lens(session: &Session) {
    let backend = session.service.inner();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let params = serde_json::from_value(json!({
                "textDocument": {"uri": session.uri.as_str()},
            }))
            .expect("lens params");
            if backend
                .code_lens(params)
                .await
                .ok()
                .flatten()
                .is_some_and(|lenses| !lenses.is_empty())
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the document becomes ready for batch update");
}

async fn apply_edit_params(session: &mut Session) -> Value {
    let backend = session.service.inner();
    let command = backend.execute_command(
        serde_json::from_value::<ExecuteCommandParams>(json!({
            "command": "deps-lsp.updateAllOutdated",
            "arguments": [{"uri": session.uri.as_str()}],
        }))
        .expect("command params"),
    );
    let find_edit = async {
        while let Some(message) = session.messages.recv().await {
            if message.method() == "workspace/applyEdit" {
                return message.params().cloned().unwrap_or(Value::Null);
            }
        }
        Value::Null
    };
    tokio::select! {
        _ = command => panic!("update-all finished without sending workspace/applyEdit"),
        params = tokio::time::timeout(Duration::from_secs(8), find_edit) => {
            params.expect("workspace/applyEdit within the timeout")
        }
    }
}

#[tokio::test]
async fn update_all_writes_the_eligible_substitute_not_the_held_latest() {
    let mut session = session().await;
    wait_for_lens(&session).await;

    let params = apply_edit_params(&mut session).await;

    let changes = &params["edit"]["changes"][session.uri.as_str()];
    let edits = changes.as_array().expect("edits for the manifest");
    assert_eq!(edits.len(), 1, "{params}");
    let new_text = edits[0]["newText"].as_str().expect("newText");
    assert!(new_text.contains("3.8.0"), "{params}");
    assert!(!new_text.contains("3.9.0"), "{params}");
}
