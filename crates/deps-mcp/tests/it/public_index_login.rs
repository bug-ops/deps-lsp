//! A login written on the public index's URL stays a reroute for `deps-mcp`, which gets no
//! login: nothing is asked for such a package.

#[path = "harness.rs"]
#[expect(dead_code, reason = "shared harness, partly used here")]
mod harness;
#[expect(dead_code, reason = "shared mock, partly used here")]
#[path = "../index_mock/mod.rs"]
mod index_mock;

use index_mock::Mock;
use serde_json::{Value, json};

/// What `resolve_latest` and `check_manifest` answer with `index` as `PIP_INDEX_URL`, and what
/// they asked for it.
fn ask(root: &harness::Tree, index: &str) -> (String, Value, Vec<String>) {
    let mock = Mock::new();
    mock.everything(401, None);
    let mut server = harness::Setup::new(&root.path)
        .env("DEPS_CLI_TEST_HTTP_MIRROR", mock.url())
        .env("PIP_INDEX_URL", index)
        .start();
    let kind = server
        .call(
            "resolve_latest",
            json!({"ecosystem": "pypi", "package": "zzcorp"}),
        )
        .kind();
    let checked = server.check_path("requirements.txt").ok();
    let dependency = harness::dependency(&checked, "zzcorp").clone();
    let paths = mock
        .paths()
        .into_iter()
        .filter(|path| path.contains("zzcorp"))
        .collect();
    (kind, dependency, paths)
}

#[test]
fn a_public_index_with_a_login_is_asked_for_nothing() {
    let root = harness::Tree::new();
    root.write("requirements.txt", "zzcorp==1.0.0\n");

    let public = ask(&root, "https://u:t@pypi.org/simple");
    let operator = ask(&root, "https://u:t@mirror.corp.invalid/simple");

    assert_eq!(public.0, "private_source");
    assert!(public.2.is_empty(), "{:?}", public.2);
    assert_eq!(public, operator);
}
