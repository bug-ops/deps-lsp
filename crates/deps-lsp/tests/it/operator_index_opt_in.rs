//! #2631: `deps-lsp` opts in to querying the index the operator's own settings name.

#![cfg(feature = "pypi")]

#[expect(dead_code, reason = "shared harness, partly used here")]
#[path = "../common/mod.rs"]
mod common;

use common::LspClient;
use serde_json::json;

/// The index is unreachable, so asking it shows as "returned no data"; a server that does not
/// ask it would instead report that the setting may send packages to another source.
#[test]
fn an_operator_index_is_queried() {
    let dir = tempfile::tempdir().expect("tempdir");
    let text = "zzcorp==1.0.0\n";
    let path = dir.path().join("requirements.txt");
    std::fs::write(&path, text).expect("write requirements.txt");
    let uri = url::Url::from_file_path(&path)
        .expect("file url")
        .to_string();

    let mut client = LspClient::spawn_with_env(&[
        ("PIP_INDEX_URL", "https://pypi.corp.invalid/simple"),
        // Nothing may leave the machine.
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
    client.did_open(&uri, "pip-requirements", text);

    let notice = client.wait_for_notification(100, |notification| {
        notification.method == "window/showMessage"
            && notification.params.to_string().contains("PIP_INDEX_URL")
    });
    let message = notice.expect("an operator notice").params.to_string();
    assert!(message.contains("returned no data"), "{message}");
}
