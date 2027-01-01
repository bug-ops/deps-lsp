//! Holdout guard (tester-owned) for A2.15: `deps-mcp` gets no login and no search. These pass
//! before the change and must keep passing.

#![cfg(all(feature = "test-util", feature = "pypi"))]
#![expect(clippy::expect_used, reason = "test code")]

#[path = "harness.rs"]
#[expect(dead_code, reason = "shared harness, partly used here")]
mod harness;
#[expect(dead_code, reason = "shared mock, partly used here")]
#[path = "../index_mock/mod.rs"]
mod index_mock;

use index_mock::Mock;
use serde_json::json;

const MIRROR: &str = "https://mirror.corp.invalid/simple";

fn ask(envs: &[(&'static str, &str)], home: &[(&str, &str)]) -> (String, Mock) {
    let (mock, root, operator) = (Mock::new(), harness::Tree::new(), harness::Tree::new());
    mock.everything(401, None);
    for (path, content) in home {
        operator.write(path, content);
    }
    let home_dir = operator.path.to_string_lossy().into_owned();
    let mut setup = harness::Setup::new(&root.path)
        .env("DEPS_CLI_TEST_HTTP_MIRROR", mock.url())
        .env("HOME", home_dir.clone())
        .env("USERPROFILE", home_dir);
    for (name, value) in envs {
        setup = setup.env(name, *value);
    }
    let kind = setup
        .start()
        .call(
            "resolve_latest",
            json!({"ecosystem": "pypi", "package": "zzcorp"}),
        )
        .kind();
    (kind, mock)
}

#[test]
fn resolve_latest_with_several_indexes_asks_nobody() {
    let (kind, mock) = ask(
        &[("PIP_EXTRA_INDEX_URL", "https://extra.corp.invalid/simple")],
        &[],
    );

    assert_eq!(kind, "private_source");
    assert!(mock.paths().is_empty(), "{:?}", mock.paths());
}

#[test]
fn resolve_latest_ignores_netrc() {
    let (_, mock) = ask(
        &[("PIP_INDEX_URL", MIRROR)],
        &[(
            ".netrc",
            "machine mirror.corp.invalid login netuser password netpass\n",
        )],
    );

    let paths = mock.paths();
    assert!(!paths.is_empty(), "the index was not asked");
    let seen = mock.seen();
    assert!(seen.iter().all(|s| s.authorization.is_none()), "{seen:?}");
}
