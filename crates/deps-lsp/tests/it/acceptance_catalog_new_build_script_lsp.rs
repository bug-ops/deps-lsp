//! Acceptance test (tester-owned) for #2652: a build script created beside a settings-less version
//! catalog reparses the open catalog. The catalog holds one invalid library, so each analysis is
//! observable offline as a publish.

#![cfg(feature = "gradle")]
#![expect(clippy::expect_used, reason = "test code")]

#[expect(dead_code, reason = "shared harness; this file uses a subset")]
#[path = "../common/mod.rs"]
mod common;

use std::path::Path;
use std::time::{Duration, Instant};

use common::LspClient;
use serde_json::json;

const CATALOG: &str = "[libraries]\nbad-alias = \"not-a-coordinate\"\n";
const QUIET: Duration = Duration::from_secs(2);
const DEADLINE: Duration = Duration::from_secs(8);

fn file_uri(path: &Path) -> String {
    url::Url::from_file_path(path)
        .expect("file url")
        .to_string()
}

struct Session {
    client: LspClient,
    catalog: String,
    next_id: i64,
}

impl Session {
    fn publishes(&mut self) -> usize {
        self.next_id += 1;
        self.client.workspace_symbol(self.next_id, "");
        self.client
            .get_notifications()
            .into_iter()
            .filter(|n| {
                n.method == "textDocument/publishDiagnostics"
                    && n.params
                        .get("uri")
                        .is_some_and(|u| u == self.catalog.as_str())
            })
            .count()
    }

    /// The publish count once nothing more arrives.
    fn settled(&mut self) -> usize {
        let mut count = self.publishes();
        loop {
            std::thread::sleep(QUIET);
            let next = self.publishes();
            if next == count && next > 0 {
                return next;
            }
            count = next;
        }
    }

    fn watched(&mut self, path: &Path, kind: u8) {
        self.client.send(&json!({
            "jsonrpc": "2.0", "method": "workspace/didChangeWatchedFiles",
            "params": { "changes": [{ "uri": file_uri(path), "type": kind }] }
        }));
    }
}

#[test]
fn creating_a_build_script_beside_a_settingsless_catalog_reparses_it_once() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().canonicalize().expect("canonical");
    let home = root.join("home");
    std::fs::create_dir_all(root.join("project/gradle")).expect("gradle dir");
    std::fs::create_dir_all(&home).expect("home");
    let catalog = root.join("project/gradle/libs.versions.toml");
    std::fs::write(&catalog, CATALOG).expect("catalog");
    let home = home.to_string_lossy();

    let mut client =
        LspClient::spawn_with_env(&[("CARGO_HOME", &home), ("GRADLE_USER_HOME", &home)]);
    client.send(&json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {
            "processId": null,
            "capabilities": { "textDocument": { "publishDiagnostics": {} } },
            "rootUri": file_uri(&root.join("project")),
            "initializationOptions": { "offline": true }
        }
    }));
    client.read_response(Some(1));
    client.send(&json!({"jsonrpc": "2.0", "method": "initialized", "params": {}}));
    let uri = file_uri(&catalog);
    client.did_open(&uri, "toml", CATALOG);
    let mut session = Session {
        client,
        catalog: uri,
        next_id: 100,
    };
    let opened = session.settled();

    let script = root.join("project/build.gradle");
    std::fs::write(&script, "plugins { id 'java' }\n").expect("script");
    session.watched(&script, 1);
    let started = Instant::now();
    while session.publishes() == opened {
        assert!(
            started.elapsed() < DEADLINE,
            "the catalog was not reparsed after build.gradle appeared"
        );
        std::thread::sleep(Duration::from_millis(100));
    }

    let reparsed = session.settled();
    session.watched(&script, 2);
    std::thread::sleep(QUIET);
    assert_eq!(session.publishes(), reparsed, "unchanged script reparsed");
}
