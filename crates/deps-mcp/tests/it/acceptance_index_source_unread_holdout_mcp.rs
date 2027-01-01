//! Holdout acceptance tests (tester-owned) for #2662.

#![cfg(all(feature = "test-util", feature = "pypi"))]
#![expect(clippy::expect_used, reason = "test code")]
#![expect(clippy::indexing_slicing, reason = "test code indexes JSON values")]

#[path = "harness.rs"]
#[expect(dead_code, reason = "shared harness, partly used here")]
mod harness;
#[expect(dead_code, reason = "shared mock, partly used here")]
#[path = "../index_mock/mod.rs"]
mod index_mock;

use harness::{Server, Setup, Tree};
use index_mock::Mock;
use serde_json::{Value, json};

const PEP621: &str =
    "[project]\nname = \"p\"\nversion = \"1\"\ndependencies = [\"zzcorp==1.0.0\"]\n";

fn start(mock: &Mock, root: &std::path::Path) -> Server {
    Setup::new(root)
        .env("DEPS_CLI_TEST_HTTP_MIRROR", mock.url())
        .start()
}

fn coverage(server: &mut Server, arguments: Value) -> Value {
    server.call("check_manifest", arguments).ok()["coverage_notices"].clone()
}

#[test]
fn check_manifest_names_an_unreadable_ancestor_configuration() {
    let (mock, tree) = (Mock::new(), Tree::new());
    tree.write("hatch.toml", "[[[\n");
    tree.write("ws/pyproject.toml", PEP621);
    let mut server = start(&mock, &tree.path.join("ws"));

    let found = coverage(&mut server, json!({"source": {"path": "pyproject.toml"}}));

    assert!(
        found.to_string().contains("<outside workspace>/hatch.toml"),
        "{found}"
    );
}

#[test]
fn check_manifest_of_unsaved_text_names_an_unread_include() {
    let (mock, root) = (Mock::new(), Tree::new());
    let mut server = start(&mock, &root.path);

    let found = coverage(
        &mut server,
        json!({"source": {"text": "-r ${BASE}/extra.txt\nzzcorp==1.0.0\n", "ecosystem": "pypi", "virtual_path": "requirements.txt"}}),
    );

    assert_eq!(
        found,
        json!([{"kind": "index_source_unread", "source": "${BASE}/extra.txt"}])
    );
}
