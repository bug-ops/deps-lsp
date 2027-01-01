//! Acceptance tests (tester-owned) for #2662: `check_manifest` names the index declarations that
//! were not read.

#![cfg(all(feature = "test-util", feature = "pypi"))]
#![expect(clippy::expect_used, reason = "test code")]
#![expect(clippy::indexing_slicing, reason = "test code indexes JSON values")]

#[path = "harness.rs"]
#[expect(dead_code, reason = "shared harness, partly used here")]
mod harness;
#[expect(dead_code, reason = "shared mock, partly used here")]
#[path = "../index_mock/mod.rs"]
mod index_mock;

use harness::{Server, Setup, Tree, pip_path};
use index_mock::Mock;
use serde_json::{Value, json};

fn start(mock: &Mock, root: &std::path::Path, envs: &[(&'static str, &str)]) -> Server {
    let mut setup = Setup::new(root).env("DEPS_CLI_TEST_HTTP_MIRROR", mock.url());
    for (name, value) in envs {
        setup = setup.env(name, *value);
    }
    setup.start()
}

fn notices(server: &mut Server) -> Vec<Value> {
    let body = server.check_path("requirements.txt").ok();
    body["coverage_notices"]
        .as_array()
        .cloned()
        .unwrap_or_default()
}

fn unread(source: &str) -> Value {
    json!({"kind": "index_source_unread", "source": source})
}

#[test]
fn check_manifest_names_an_unread_include_on_every_call() {
    let (mock, root) = (Mock::new(), Tree::new());
    root.write("requirements.txt", "-r ${BASE}/extra.txt\nzzcorp==1.0.0\n");
    let mut server = start(&mock, &root.path, &[]);

    assert_eq!(notices(&mut server), [unread("${BASE}/extra.txt")]);
    assert_eq!(notices(&mut server), [unread("${BASE}/extra.txt")]);
}

#[test]
fn check_manifest_with_an_operator_setting_reports_only_the_routing() {
    let (mock, root) = (Mock::new(), Tree::new());
    root.write("requirements.txt", "-r ${BASE}/extra.txt\nzzcorp==1.0.0\n");
    let mut plain = start(&mock, &root.path, &[]);
    assert_eq!(notices(&mut plain), [unread("${BASE}/extra.txt")]);

    let mut routed = start(
        &mock,
        &root.path,
        &[("PIP_INDEX_URL", "https://mirror.corp.invalid/simple")],
    );
    assert_eq!(
        notices(&mut routed),
        [json!({"kind": "operator_routing", "setting": "PIP_INDEX_URL"})]
    );
}

#[test]
fn check_manifest_hides_credentials_of_an_include_url() {
    let (mock, root) = (Mock::new(), Tree::new());
    root.write(
        "requirements.txt",
        "-r https://user:zz-secret@pins.corp.invalid/x.txt\nzzcorp==1.0.0\n",
    );
    let mut server = start(&mock, &root.path, &[]);

    let found = notices(&mut server);

    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0]["kind"], "index_source_unread", "{found:?}");
    assert!(!found[0].to_string().contains("zz-secret"), "{found:?}");
}

#[test]
fn check_manifest_contains_the_paths_it_names() {
    let (mock, tree) = (Mock::new(), Tree::new());
    let outside = tree.path.join("outside/unreadable-outside.txt");
    tree.write(
        "ws/requirements.txt",
        &format!(
            "-r unreadable-inside.txt\n-r {}\n-r missing.txt\nzzcorp==1.0.0\n",
            pip_path(&outside)
        ),
    );
    // A directory exists but cannot be read as a requirements file.
    for target in [tree.path.join("ws/unreadable-inside.txt"), outside] {
        std::fs::create_dir_all(target).expect("directory target");
    }
    let mut server = start(&mock, &tree.path.join("ws"), &[]);

    let body = server.check_path("requirements.txt").ok();
    let found = body["coverage_notices"].to_string();

    assert!(found.contains("unreadable-inside.txt"), "{body:#}");
    assert!(
        found.contains("<outside workspace>/unreadable-outside.txt"),
        "{body:#}"
    );
    assert!(!found.contains("missing.txt"), "{body:#}");
    assert!(!found.contains(&*tree.path.to_string_lossy()), "{found}");
    // However a leaked path is spelled, it holds the name of the temporary directory.
    let tree_name = tree.path.file_name().expect("named tempdir");
    assert!(!found.contains(&*tree_name.to_string_lossy()), "{found}");
}

#[test]
fn check_manifest_lists_twenty_unread_sources_and_counts_the_rest() {
    let (mock, root) = (Mock::new(), Tree::new());
    let mut content = String::new();
    for n in 0..21 {
        content.push_str("-r ${BASE}/");
        content.push_str(&n.to_string());
        content.push_str(".txt\n");
    }
    content.push_str("zzcorp==1.0.0\n");
    root.write("requirements.txt", &content);
    let mut server = start(&mock, &root.path, &[]);

    let found = notices(&mut server);

    let named = found
        .iter()
        .filter(|notice| notice["kind"] == "index_source_unread")
        .count();
    assert_eq!(named, 20, "{found:?}");
    assert!(
        found.contains(&json!({"kind": "index_sources_omitted", "count": 1})),
        "{found:?}"
    );
}

#[test]
fn check_manifest_hides_an_include_written_outside_the_workspace() {
    let (mock, tree) = (Mock::new(), Tree::new());
    tree.write(
        "ws/requirements.txt",
        "-r ../outside/base.txt\nzzcorp==1.0.0\n",
    );
    tree.write(
        "outside/base.txt",
        "-r https://pins.internal.example/t0ken/pins.txt?sig=x\n",
    );
    let mut server = start(&mock, &tree.path.join("ws"), &[]);

    let body = server.check_path("requirements.txt").ok();

    assert_eq!(
        body["coverage_notices"],
        json!([unread("<outside workspace>")]),
        "{body:#}"
    );
    for leak in ["pins.internal", "t0ken", "pins.txt", "sig=x"] {
        assert!(!body.to_string().contains(leak), "{leak}: {body:#}");
    }
}

/// An ancestor's Hatch configuration applies to `pyproject.toml` manifests.
#[test]
fn check_manifest_names_an_unparseable_ancestor_above_the_root() {
    let (mock, tree) = (Mock::new(), Tree::new());
    tree.write("pyproject.toml", "[[[\n");
    tree.write(
        "ws/pyproject.toml",
        "[project]\nname = \"p\"\nversion = \"1\"\ndependencies = [\"zzcorp==1.0.0\"]\n",
    );
    let mut server = start(&mock, &tree.path.join("ws"), &[]);

    let body = server.check_path("pyproject.toml").ok();

    assert_eq!(
        body["coverage_notices"],
        json!([unread("<outside workspace>/pyproject.toml")]),
        "{body:#}"
    );
}
