//! Holdout acceptance tests (tester-owned) for #2575.

#![cfg(all(
    feature = "test-util",
    feature = "cargo",
    feature = "pypi",
    feature = "dart",
    feature = "composer",
    feature = "bundler",
    feature = "maven",
    feature = "npm"
))]
#![expect(clippy::expect_used, reason = "test code")]
#![expect(clippy::indexing_slicing, reason = "test code indexes JSON values")]

#[path = "../index_mock/cargo.rs"]
mod cargo;
#[path = "../index_mock/ecosystems.rs"]
mod ecosystems;
#[path = "harness.rs"]
#[expect(dead_code, reason = "shared harness, partly used here")]
mod harness;
#[expect(dead_code, reason = "shared mock, partly used here")]
#[path = "../index_mock/mod.rs"]
mod index_mock;

use cargo::{DIRECT, USER_CONFIG, arguments, assert_answered, index_mock, session};
use ecosystems::{BUNDLER, COMPOSER, DART, HOST, MAVEN, PYPI};
use harness::{Setup, Tree};
use index_mock::Mock;
use serde_json::json;

const PACKAGE: &str = "[package]\nname = \"p\"\nversion = \"0.1.0\"\n\n";

#[test]
fn resolve_latest_own_declarations_of_every_ecosystem_stay_private() {
    for case in [&DART, &COMPOSER, &BUNDLER, &MAVEN] {
        let mut control = case.session(&[case.manifest], &[]);
        case.assert_answered(&mut control, Some(case.manifest.0));

        let mut session = case.session(&[(case.manifest.0, case.own_source)], &[]);
        let kind = session
            .server
            .call("resolve_latest", case.arguments(Some(case.manifest.0)))
            .kind();
        assert_eq!(kind, "private_source", "{}", case.ecosystem);
        let paths = session.mock.paths();
        assert!(paths.is_empty(), "{}: {paths:?}", case.ecosystem);
    }
}

#[test]
fn resolve_latest_unreadable_root_manifest_stays_private() {
    let mut control = PYPI.session(&[], &[]);
    PYPI.assert_answered(&mut control, None);

    let mut session = PYPI.session(&[("pyproject.toml", "[[[\n")], &[]);
    let kind = session
        .server
        .call("resolve_latest", PYPI.arguments(None))
        .kind();
    assert_eq!(kind, "private_source");
    assert!(
        session.mock.paths().is_empty(),
        "{:?}",
        session.mock.paths()
    );
}

#[test]
fn resolve_latest_dart_redirect_and_denial_stay_on_the_index() {
    let other = Mock::new();
    for (status, location) in [
        (302, Some(format!("{}/elsewhere", other.url()))),
        (403, None),
    ] {
        let mock = Mock::new();
        mock.everything(status, location);
        let root = Tree::new();
        let mut server = Setup::new(&root.path)
            .env("DEPS_CLI_TEST_HTTP_MIRROR", mock.url())
            .env("PUB_HOSTED_URL", "https://mirror.corp.invalid")
            .start();

        let kind = server.call("resolve_latest", DART.arguments(None)).kind();

        assert_eq!(kind, "registry_unavailable", "{status}");
        assert!(
            !mock.paths().is_empty() && mock.paths().iter().all(|p| p.starts_with(HOST)),
            "{:?}",
            mock.paths()
        );
    }
    assert!(other.paths().is_empty(), "{:?}", other.paths());
}

#[test]
fn resolve_latest_cargo_registry_index_of_a_user_url_is_answered() {
    let manifest = format!(
        "{PACKAGE}[dependencies]\nzzcorp = {{ version = \"1\", registry-index = \"sparse+https://index.corp.invalid/idx/\" }}\n"
    );
    let mut run = session(index_mock(), &[("Cargo.toml", &manifest)], USER_CONFIG);
    assert_answered(&mut run.server, &run.mock, "Cargo.toml");
}

#[test]
fn resolve_latest_cargo_env_index_and_env_token_answer_without_the_token() {
    let mock = index_mock();
    let (root, home) = (Tree::new(), Tree::new());
    root.write("Cargo.toml", DIRECT);
    let mut server = Setup::new(&root.path)
        .env("DEPS_CLI_TEST_HTTP_MIRROR", mock.url())
        .env("CARGO_HOME", home.path.to_string_lossy())
        .env(
            "CARGO_REGISTRIES_ZZREG_INDEX",
            "sparse+https://index.corp.invalid/idx/",
        )
        .env("CARGO_REGISTRIES_ZZREG_TOKEN", "zz-secret-token")
        .start();
    assert_answered(&mut server, &mock, "Cargo.toml");
}

#[test]
fn resolve_latest_cargo_unreadable_workspace_root_and_mirror_stay_private() {
    let member = format!("{PACKAGE}[dependencies]\nzzcorp.workspace = true\n");
    let mut control = session(index_mock(), &[("Cargo.toml", DIRECT)], USER_CONFIG);
    assert_answered(&mut control.server, &control.mock, "Cargo.toml");

    let mut run = session(
        index_mock(),
        &[
            ("Cargo.toml", "[workspace\n"),
            ("member/Cargo.toml", &member),
        ],
        USER_CONFIG,
    );
    let kind = run
        .server
        .call("resolve_latest", arguments("member/Cargo.toml"))
        .kind();
    assert_eq!(kind, "private_source");
    assert!(run.mock.paths().is_empty(), "{:?}", run.mock.paths());

    let plain = format!("{PACKAGE}[dependencies]\nzzcorp = \"1\"\n");
    let replaced = "[source.crates-io]\nreplace-with = \"m\"\n[source.m]\nregistry = \"sparse+https://index.corp.invalid/idx/\"\n";
    let mut run = session(index_mock(), &[("Cargo.toml", &plain)], replaced);
    let kind = run
        .server
        .call("resolve_latest", json!(arguments("Cargo.toml")))
        .kind();
    assert_eq!(kind, "private_source");
    assert!(run.mock.paths().is_empty(), "{:?}", run.mock.paths());
}
