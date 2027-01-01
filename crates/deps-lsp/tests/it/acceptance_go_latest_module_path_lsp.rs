//! Acceptance test (tester-owned) for #2618: `deps-lsp` must not offer a "latest" Go version
//! whose `go.mod` declares another module path than the required one.

#![cfg(feature = "go")]
#![expect(clippy::expect_used, clippy::indexing_slicing, reason = "test code")]

#[expect(dead_code, reason = "shared harness, partly used here")]
#[path = "../common/mod.rs"]
mod common;

use std::time::{Duration, Instant};

use common::LspClient;
use serde_json::{Value, json};

const WRONG_CASE: &str = "github.com/Sirupsen/logrus";
const DECLARED: &str = "github.com/sirupsen/logrus";

struct Surfaces {
    probed: bool,
    actions: String,
    lenses: String,
    diagnostics: String,
}

fn ask(client: &mut LspClient, id: i64, method: &str, params: &Value) -> String {
    client.send(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}));
    client.read_response(Some(id))["result"].to_string()
}

/// Opens a `go.mod` requiring `required` v1.4.0; every published `go.mod` declares [`DECLARED`].
fn open(required: &str) -> Surfaces {
    let mut proxy = mockito::Server::new();
    let _list = proxy
        .mock("GET", mockito::Matcher::Regex(r"/@v/list$".into()))
        .with_body("v1.4.0\nv1.9.3")
        .expect_at_least(0)
        .create();
    let _info = proxy
        .mock("GET", mockito::Matcher::Regex(r"(\.info|/@latest)$".into()))
        .with_body(r#"{"Version":"v1.9.3","Time":"2020-01-01T00:00:00Z"}"#)
        .expect_at_least(0)
        .create();
    let go_mod = proxy
        .mock("GET", mockito::Matcher::Regex(r"v1\.9\.3\.mod$".into()))
        .with_body(format!("module {DECLARED}\n\ngo 1.13\n"))
        .expect_at_least(1)
        .create();

    let dir = tempfile::tempdir().expect("tempdir");
    let text = format!("module example.com/m\n\ngo 1.22\n\nrequire {required} v1.4.0\n");
    let path = dir.path().join("go.mod");
    std::fs::write(&path, &text).expect("write go.mod");
    let uri = url::Url::from_file_path(&path)
        .expect("file url")
        .to_string();

    let mut client = LspClient::spawn_with_env(&[
        ("GOENV", "off"),
        ("GOPROXY", &proxy.url()),
        ("GOPRIVATE", ""),
        ("GONOPROXY", ""),
        ("GONOSUMDB", ""),
        // Nothing but the fixture may leave the machine.
        ("HTTPS_PROXY", "http://127.0.0.1:9"),
        ("NO_PROXY", "127.0.0.1,localhost"),
    ]);
    client.initialize_with_capabilities(
        false,
        false,
        Some(json!({
            "diagnostics": {"vulnerabilities_enabled": false},
            "supply_chain": {"enabled": false},
            "typosquat": {"enabled": false},
            "gossip": {"enabled": false}
        })),
    );
    client.did_open(&uri, "go.mod", &text);

    let document = json!({"uri": uri});
    let mut id = 100;
    let mut diagnose = |client: &mut LspClient| {
        id += 1;
        ask(
            client,
            id,
            "textDocument/diagnostic",
            &json!({"textDocument": document}),
        )
    };
    let started = Instant::now();
    while !diagnose(&mut client).contains("1.9.3") {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "versions are never fetched: {}",
            diagnose(&mut client)
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let started = Instant::now();
    while !go_mod.matched() && started.elapsed() < Duration::from_secs(3) {
        std::thread::sleep(Duration::from_millis(25));
    }
    let probed = go_mod.matched();
    // Lets the probe's answer reach the evidence store.
    std::thread::sleep(Duration::from_millis(500));

    let position = json!({"line": 4, "character": 37});
    let actions = ask(
        &mut client,
        1,
        "textDocument/codeAction",
        &json!({
            "textDocument": document,
            "range": {"start": position, "end": position},
            "context": {"diagnostics": []}
        }),
    );
    let lenses = ask(
        &mut client,
        2,
        "textDocument/codeLens",
        &json!({"textDocument": document}),
    );
    let diagnostics = diagnose(&mut client);

    Surfaces {
        probed,
        actions,
        lenses,
        diagnostics,
    }
}

#[test]
fn lsp_withholds_a_latest_version_declaring_another_module_path() {
    let surfaces = open(WRONG_CASE);

    assert!(surfaces.probed, "the latest target's go.mod is never read");
    assert!(!surfaces.actions.contains("1.9.3"), "{}", surfaces.actions);
    assert!(!surfaces.lenses.contains("Update"), "{}", surfaces.lenses);
    assert!(
        surfaces
            .diagnostics
            .contains(&format!("it declares module path {DECLARED}")),
        "{}",
        surfaces.diagnostics
    );
}

#[test]
fn lsp_offers_the_latest_version_declaring_the_required_path() {
    let surfaces = open(DECLARED);

    assert!(surfaces.actions.contains("1.9.3"), "{}", surfaces.actions);
    assert!(surfaces.lenses.contains("Update"), "{}", surfaces.lenses);
    assert!(
        !surfaces.diagnostics.contains("declares module path"),
        "{}",
        surfaces.diagnostics
    );
}
