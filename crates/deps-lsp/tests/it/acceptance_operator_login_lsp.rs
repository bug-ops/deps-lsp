//! Acceptance tests (tester-owned) for #2666 in `deps-lsp`: the server reads the operator's
//! logins, and its `keyring` lookup knows the folders the client opened.

#![cfg(feature = "pypi")]
#![expect(clippy::expect_used, reason = "test code")]

#[expect(dead_code, reason = "shared harness, partly used here")]
#[path = "../common/mod.rs"]
mod common;

use std::path::Path;

use common::LspClient;
use serde_json::json;

/// Nothing may leave the machine, so the index answers nobody.
const NO_NETWORK: [(&str, &str); 2] = [
    ("HTTPS_PROXY", "http://127.0.0.1:9"),
    ("NO_PROXY", "127.0.0.1,localhost"),
];

fn uri(path: &Path) -> String {
    url::Url::from_file_path(path)
        .expect("file url")
        .to_string()
}

/// Opens `manifest` in a server that has `root` as its workspace and returns its operator notice
/// about `setting`.
fn notice(envs: &[(&str, &str)], root: &Path, manifest: &Path, setting: &str) -> String {
    let text = "zzcorp==1.0.0\n";
    std::fs::write(manifest, text).expect("write requirements.txt");
    let mut client = LspClient::spawn_with_env(&[envs, &NO_NETWORK].concat());
    client.send(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "processId": null,
            "capabilities": {},
            "rootUri": uri(root),
            "initializationOptions": {
                "diagnostics": {"vulnerabilities_enabled": false},
                "supply_chain": {"enabled": false},
                "typosquat": {"enabled": false},
                "gossip": {"enabled": false}
            }
        }
    }));
    client.read_response(Some(1));
    client.send(&json!({"jsonrpc": "2.0", "method": "initialized", "params": {}}));
    client.did_open(&uri(manifest), "pip-requirements", text);

    client
        .wait_for_notification(100, |notification| {
            notification.method == "window/showMessage"
                && notification.params.to_string().contains(setting)
        })
        .expect("an operator notice")
        .params
        .to_string()
}

/// An index whose URL carries a login is asked: without full index access the server would only
/// report that the setting may send packages to another source.
#[test]
fn an_operator_index_with_a_login_is_queried() {
    let dir = tempfile::tempdir().expect("tempdir");

    let message = notice(
        &[(
            "PIP_INDEX_URL",
            "https://user:s3cr3t@pypi.corp.invalid/simple",
        )],
        dir.path(),
        &dir.path().join("requirements.txt"),
        "PIP_INDEX_URL",
    );

    assert!(message.contains("returned no data"), "{message}");
    assert!(!message.contains("s3cr3t"), "{message}");
}

/// The opened folder reaches the keyring lookup: the operator's program runs, and one kept in
/// the folder, away from the manifest's own directory, does not.
#[cfg(unix)]
#[test]
fn keyring_runs_outside_the_opened_folder_only() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().canonicalize().expect("canonical");
    let (workspace, outside) = (root.join("workspace"), root.join("bin"));
    let (app, planted) = (workspace.join("app"), workspace.join("tools"));
    for (bin, log) in [(&planted, "planted.log"), (&outside, "outside.log")] {
        std::fs::create_dir_all(bin).expect("bin");
        let program = bin.join("keyring");
        std::fs::write(
            &program,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nprintf 'krpass\\n'\n",
                root.join(log).display()
            ),
        )
        .expect("write");
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }
    std::fs::create_dir_all(&app).expect("app");
    let path = format!("{}:{}:/usr/bin:/bin", planted.display(), outside.display());

    notice(
        &[
            ("UV_DEFAULT_INDEX", "https://named@pypi.corp.invalid/simple"),
            ("UV_KEYRING_PROVIDER", "subprocess"),
            ("PATH", &path),
        ],
        &workspace,
        &app.join("requirements.txt"),
        "UV_DEFAULT_INDEX",
    );

    let read = |log: &str| std::fs::read_to_string(root.join(log)).unwrap_or_default();
    assert_eq!(read("planted.log"), "");
    assert!(
        read("outside.log").starts_with("get https://pypi.corp.invalid/simple named"),
        "{}",
        read("outside.log")
    );
}
