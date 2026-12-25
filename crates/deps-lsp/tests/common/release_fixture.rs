//! A `LanguageServer` over one manifest, behind the release mock (tester-owned).
//!
//! Included with `#[path = "common/release_fixture.rs"] mod release_fixture;` beside
//! `release_mock`.

#![expect(clippy::expect_used, reason = "test code")]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use deps_core::cache::LoopbackMirror;
use deps_lsp::Backend;
use deps_lsp::document::ServerState;
use serde_json::{Value, json};
use tower::{Service, ServiceExt};
use tower_lsp_server::jsonrpc::Request;
use tower_lsp_server::{LanguageServer, LspService};

use crate::release_mock::{DepsDevLog, VersionAnswers, cooling, deps_dev, npm, settled};

pub(crate) const PACKAGE_JSON: &str =
    "{\n  \"dependencies\": {\n    \"widget\": \"1.0.0\"\n  }\n}\n";

pub(crate) fn settings(gossip: bool, vulnerabilities: bool) -> Value {
    json!({
        "supply_chain": {"enabled": false},
        "typosquat": {"enabled": false},
        "gossip": {"enabled": gossip},
        "diagnostics": {"vulnerabilities_enabled": vulnerabilities},
    })
}

pub(crate) struct Fixture {
    pub(crate) service: LspService<Backend>,
    uri: String,
    published: Arc<Mutex<Vec<Value>>>,
    pub(crate) log: DepsDevLog,
    _drain: tokio::task::JoinHandle<()>,
    _server: mockito::ServerGuard,
    _dir: tempfile::TempDir,
}

/// `widget` 1.0.0 (pinned), 1.1.0 settled, 1.2.0 and 1.3.0 with active findings.
pub(crate) async fn npm_fixture(gossip: bool, vulnerabilities: bool) -> Fixture {
    let mut server = mockito::Server::new_async().await;
    let releases = [
        settled("1.0.0", 200),
        settled("1.1.0", 60),
        cooling("1.2.0", 10),
        cooling("1.3.0", 5),
    ];
    let package = npm(&mut server, "widget", &releases).await;
    let log = deps_dev(&mut server, vec![package], VersionAnswers::Findings).await;
    fixture(
        server,
        log,
        "package.json",
        PACKAGE_JSON,
        settings(gossip, vulnerabilities),
    )
    .await
}

pub(crate) async fn fixture(
    server: mockito::ServerGuard,
    log: DepsDevLog,
    name: &str,
    content: &str,
    settings: Value,
) -> Fixture {
    let dir = tempfile::tempdir().expect("temp dir");
    let root = dir.path().canonicalize().expect("canonical");
    let manifest = root.join(name);
    std::fs::write(&manifest, content).expect("manifest");

    let state = ServerState::from_env_source(&deps_core::net_policy::MapEnv::new());
    state.cache.mirror_requests_for_test(
        LoopbackMirror::new(server.url().parse().expect("url")).expect("loopback"),
    );
    let (mut service, socket) = LspService::new(|client| Backend::with_state(client, state));
    let (mut requests, mut responses) = socket.split();
    let published = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&published);
    let drain = tokio::spawn(async move {
        while let Some(request) = futures::StreamExt::next(&mut requests).await {
            let (method, id, params) = request.into_parts();
            if method == "textDocument/publishDiagnostics"
                && let Some(params) = params.clone()
            {
                seen.lock().expect("published").push(params);
            }
            if let Some(id) = id {
                let reply = tower_lsp_server::jsonrpc::Response::from_parts(id, Ok(Value::Null));
                if futures::SinkExt::send(&mut responses, reply).await.is_err() {
                    break;
                }
            }
        }
    });
    let uri = url::Url::from_file_path(&manifest)
        .expect("file url")
        .to_string();

    let init = Request::build("initialize")
        .id(1_i64)
        .params(json!({
            "processId": null,
            "rootUri": url::Url::from_file_path(&root).expect("root url").to_string(),
            "capabilities": {},
            "initializationOptions": settings,
        }))
        .finish();
    let response = service
        .ready()
        .await
        .expect("ready")
        .call(init)
        .await
        .expect("initialize");
    assert!(response.is_some_and(|r| r.is_ok()));
    let backend = service.inner();
    backend
        .initialized(serde_json::from_value(json!({})).expect("initialized params"))
        .await;
    backend
        .did_open(
            serde_json::from_value(json!({"textDocument": {
                "uri": uri, "languageId": "json", "version": 1, "text": content}}))
            .expect("did_open params"),
        )
        .await;

    Fixture {
        service,
        uri,
        published,
        log,
        _drain: drain,
        _server: server,
        _dir: dir,
    }
}

impl Fixture {
    /// The titles of the code actions at `line`, `character`.
    pub(crate) async fn action_titles(&self, line: u32, character: u32) -> Vec<String> {
        let position = json!({"line": line, "character": character});
        let actions = self
            .service
            .inner()
            .code_action(
                serde_json::from_value(json!({
                    "textDocument": {"uri": self.uri},
                    "range": {"start": position, "end": position},
                    "context": {"diagnostics": []},
                }))
                .expect("code action params"),
            )
            .await
            .expect("code action rpc")
            .unwrap_or_default();
        serde_json::to_value(actions)
            .expect("serialize")
            .as_array()
            .expect("actions")
            .iter()
            .filter_map(|a| a.get("title").and_then(Value::as_str).map(str::to_owned))
            .collect()
    }

    pub(crate) async fn inlay_hints(&self) -> Vec<(u64, String)> {
        let hints = self
            .service
            .inner()
            .inlay_hint(
                serde_json::from_value(json!({
                    "textDocument": {"uri": self.uri},
                    "range": {"start": {"line": 0, "character": 0},
                              "end": {"line": 100, "character": 0}},
                }))
                .expect("inlay hint params"),
            )
            .await
            .expect("inlay hint rpc")
            .unwrap_or_default();
        hints
            .iter()
            .map(|hint| {
                (
                    u64::from(hint.position.line),
                    serde_json::to_string(&hint.label).expect("label"),
                )
            })
            .collect()
    }

    /// The messages of the diagnostics published last.
    fn diagnostics(&self) -> String {
        self.published
            .lock()
            .expect("published")
            .last()
            .and_then(|p| p.get("diagnostics"))
            .and_then(Value::as_array)
            .map(|diagnostics| {
                diagnostics
                    .iter()
                    .filter_map(|d| d.get("message").and_then(Value::as_str))
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .unwrap_or_default()
    }

    pub(crate) async fn diagnostics_until(
        &self,
        what: &str,
        done: impl Fn(&str) -> bool,
    ) -> String {
        for _ in 0..80 {
            let messages = self.diagnostics();
            if done(&messages) {
                return messages;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!(
            "timed out waiting for: {what}; diagnostics: {}; version requests: {:?}",
            self.diagnostics(),
            self.log.version_requests()
        );
    }

    pub(crate) async fn change(&self, version: i32, text: &str) {
        self.service
            .inner()
            .did_change(
                serde_json::from_value(json!({
                    "textDocument": {"uri": self.uri, "version": version},
                    "contentChanges": [{"text": text}],
                }))
                .expect("did_change params"),
            )
            .await;
    }
}

pub(crate) fn offers(titles: &[String], version: &str) -> bool {
    titles.iter().any(|title| title.contains(version))
}
