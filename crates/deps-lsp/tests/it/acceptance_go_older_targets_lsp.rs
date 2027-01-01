//! Acceptance test (tester-owned) for #2630: an older "Update to" target of a Go `require` whose
//! `go.mod` declares another module path is not offered.

#![cfg(feature = "go")]
#![expect(clippy::indexing_slicing, reason = "test code")]

#[expect(dead_code, reason = "shared harness, partly used here")]
#[path = "../common/mod.rs"]
mod common;

use std::time::{Duration, Instant};

use common::LspClient;
use serde_json::{Value, json};

const REQUIRED: &str = "github.com/sirupsen/logrus";
const RENAMED: &str = "github.com/Sirupsen/logrus";

fn ask(client: &mut LspClient, id: i64, method: &str, params: &Value) -> String {
    client.send(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}));
    client.read_response(Some(id))["result"].to_string()
}

#[test]
fn code_actions_withhold_an_older_target_declaring_another_module_path() {
    let mut proxy = mockito::Server::new();
    let _list = proxy
        .mock("GET", mockito::Matcher::Regex(r"/@v/list$".into()))
        .with_body("v1.4.0\nv1.5.0\nv1.6.0\nv1.9.3")
        .expect_at_least(0)
        .create();
    let _info = proxy
        .mock("GET", mockito::Matcher::Regex(r"(\.info|/@latest)$".into()))
        .with_body(r#"{"Version":"v1.9.3","Time":"2020-01-01T00:00:00Z"}"#)
        .expect_at_least(0)
        .create();
    let _renamed = proxy
        .mock("GET", mockito::Matcher::Regex(r"v1\.6\.0\.mod$".into()))
        .with_body(format!("module {RENAMED}\n"))
        .expect_at_least(0)
        .create();
    let _kept = proxy
        .mock(
            "GET",
            mockito::Matcher::Regex(r"v1\.(4\.0|5\.0|9\.3)\.mod$".into()),
        )
        .with_body(format!("module {REQUIRED}\n"))
        .expect_at_least(0)
        .create();

    let dir = tempfile::tempdir().expect("tempdir");
    let text = format!("module example.com/m\n\ngo 1.22\n\nrequire {REQUIRED} v1.4.0\n");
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
    let started = Instant::now();
    loop {
        id += 1;
        let diagnostics = ask(
            &mut client,
            id,
            "textDocument/diagnostic",
            &json!({"textDocument": document}),
        );
        if diagnostics.contains("1.9.3") {
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "versions are never fetched: {diagnostics}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }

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

    assert!(actions.contains("1.5.0"), "control: {actions}");
    assert!(!actions.contains("1.6.0"), "{actions}");
}
