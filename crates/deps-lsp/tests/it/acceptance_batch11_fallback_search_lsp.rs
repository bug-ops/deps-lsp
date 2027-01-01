//! Acceptance tests (tester-owned): completion in the server asks no public name search when the
//! operator's settings replace the registry.
//!
//! The server's `HTTPS_PROXY` records every host it tries to reach and refuses it.

#![cfg(feature = "gradle")]
#![expect(clippy::expect_used, reason = "test code")]

#[expect(dead_code, reason = "shared harness, partly used here")]
#[path = "../common/mod.rs"]
mod common;

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use common::LspClient;
use serde_json::json;

const SEARCH_HOST: &str = "search.maven.org";

/// A proxy that refuses every tunnel and records the host asked for.
fn proxy() -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("address"));
    let hosts: Arc<Mutex<Vec<String>>> = Arc::default();
    let seen = Arc::clone(&hosts);
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut line = String::new();
            let _ = BufReader::new(&stream).read_line(&mut line);
            if let Some(target) = line.strip_prefix("CONNECT ") {
                let host = target.split(':').next().unwrap_or_default().to_owned();
                seen.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(host);
            }
            let _ = stream.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
        }
    });
    (url, hosts)
}

struct Case {
    file: &'static str,
    language: &'static str,
    /// The manifest, with `|` where completion is asked.
    text: &'static str,
    env: Option<(&'static str, &'static str)>,
    home: Option<(&'static str, &'static str)>,
}

fn searched(case: &Case, rerouted: bool) -> Vec<String> {
    let (proxy, hosts) = proxy();
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let project = dir.path().join("project");
    std::fs::create_dir_all(&home).expect("home");
    std::fs::create_dir_all(&project).expect("project");
    let home_value = home.to_string_lossy().into_owned();
    let mut envs = vec![
        ("HOME", home_value.as_str()),
        // The home directory on Windows.
        ("USERPROFILE", home_value.as_str()),
        ("HTTPS_PROXY", proxy.as_str()),
        ("NO_PROXY", "127.0.0.1"),
        ("GRADLE_USER_HOME", ""),
    ];
    if rerouted {
        envs.extend(case.env);
        if let Some((file, content)) = case.home {
            let path = home.join(file);
            std::fs::create_dir_all(path.parent().expect("parent")).expect("dirs");
            std::fs::write(path, content).expect("settings");
        }
    }
    let (before, after) = case.text.split_once('|').expect("marker");
    let text = format!("{before}{after}");
    let path = project.join(case.file);
    std::fs::write(&path, &text).expect("manifest");
    let uri = url::Url::from_file_path(&path).expect("uri").to_string();
    let line = u32::try_from(before.matches('\n').count()).expect("line");
    let column = u32::try_from(before.rsplit('\n').next().expect("line").len()).expect("column");

    let mut client = LspClient::spawn_with_env(&envs);
    client.initialize();
    client.did_open(&uri, case.language, &text);
    client.wait_for_quiescence(&uri, Duration::from_secs(1), Duration::from_secs(10));
    let reply = client.completion(2, &uri, line, column);
    assert_eq!(reply.get("id"), Some(&json!(2)), "{reply}");
    client.shutdown();

    let hosts = hosts.lock().unwrap_or_else(PoisonError::into_inner);
    hosts
        .iter()
        .filter(|host| *host == SEARCH_HOST)
        .cloned()
        .collect()
}

#[track_caller]
fn assert_follows_setting(case: Case) {
    assert!(
        !searched(&case, false).is_empty(),
        "control: {} did not search",
        case.file
    );
    let reached = searched(&case, true);
    assert!(reached.is_empty(), "{}: {reached:?}", case.file);
}

#[test]
fn test_completion_gradle_name_search_follows_operator_init_script() {
    assert_follows_setting(Case {
        file: "build.gradle",
        language: "groovy",
        text: "repositories {\n    mavenCentral()\n}\ndependencies {\n    implementation 'com.corp:zzcorp|\n}\n",
        env: None,
        home: Some((
            ".gradle/init.d/mirror.gradle",
            "allprojects { repositories { maven { url 'https://mirror.corp.invalid/maven2' } } }\n",
        )),
    });
}
