//! Acceptance tests (tester-owned) for #2575, Cargo: `resolve_latest` with a `path` asks the
//! alternate registry the operator declared, without its token.

#![cfg(all(feature = "test-util", feature = "cargo"))]
#![expect(clippy::expect_used, reason = "test code")]
#![expect(clippy::indexing_slicing, reason = "test code indexes JSON values")]

#[path = "../index_mock/cargo.rs"]
mod cargo;
#[path = "harness.rs"]
#[expect(dead_code, reason = "shared harness, partly used here")]
mod harness;
#[path = "../index_mock/mod.rs"]
mod index_mock;

use cargo::{DIRECT, INDEX_PATH, USER_CONFIG, arguments, assert_answered, index_mock, session};
use std::path::Path;

use harness::{Setup, Tree};
use index_mock::Mock;
use serde_json::json;

const PACKAGE: &str = "[package]\nname = \"p\"\nversion = \"0.1.0\"\n\n";

fn assert_path_answered(files: &[(&str, &str)], path: &str) {
    let mut run = session(index_mock(), files, USER_CONFIG);
    assert_answered(&mut run.server, &run.mock, path);
}

#[test]
fn resolve_latest_cargo_direct_declaration_asks_the_user_index() {
    assert_path_answered(&[("Cargo.toml", DIRECT)], "Cargo.toml");
}

#[test]
fn resolve_latest_cargo_renamed_declaration_asks_the_user_index() {
    let manifest = format!(
        "{PACKAGE}[dependencies]\nalias = {{ package = \"zzcorp\", version = \"1\", registry = \"zzreg\" }}\n"
    );
    assert_path_answered(&[("Cargo.toml", &manifest)], "Cargo.toml");
}

#[test]
fn resolve_latest_cargo_inherited_declaration_asks_the_user_index() {
    let member = format!("{PACKAGE}[dependencies]\nzzcorp.workspace = true\n");
    assert_path_answered(
        &[
            (
                "Cargo.toml",
                "[workspace]\nmembers = [\"member\"]\n\n[workspace.dependencies]\nzzcorp = { version = \"1\", registry = \"zzreg\" }\n",
            ),
            ("member/Cargo.toml", &member),
        ],
        "member/Cargo.toml",
    );
}

/// The token-carrying check of the same process must not supply the anonymous answer.
#[test]
fn resolve_latest_cargo_does_not_reuse_the_authenticated_response() {
    let mut run = session(index_mock(), &[("Cargo.toml", DIRECT)], USER_CONFIG);
    run.server.check_path("Cargo.toml").ok();
    assert!(
        run.mock
            .seen()
            .iter()
            .any(|sent| sent.authorization.is_some()),
        "control: check_manifest sends the token: {:?}",
        run.mock.seen()
    );
    run.mock.clear();

    assert_answered(&mut run.server, &run.mock, "Cargo.toml");
}

/// `files` and `user_config` get `private_source` with no request, while `DIRECT` is answered.
fn assert_withheld(files: &[(&str, &str)], user_config: &str, path: &str) {
    assert_path_answered(&[("Cargo.toml", DIRECT)], "Cargo.toml");

    let mut run = session(index_mock(), files, user_config);
    let kind = run.server.call("resolve_latest", arguments(path)).kind();
    assert_eq!(kind, "private_source", "{files:?}");
    assert!(run.mock.paths().is_empty(), "{:?}", run.mock.paths());
}

#[test]
fn resolve_latest_cargo_alias_of_the_repository_alone_is_not_asked() {
    assert_withheld(
        &[
            ("Cargo.toml", DIRECT),
            (
                ".cargo/config.toml",
                "[registries.zzreg]\nindex = \"sparse+https://index.corp.invalid/idx/\"\n",
            ),
        ],
        "",
        "Cargo.toml",
    );
}

#[test]
fn resolve_latest_cargo_undeclared_registry_index_is_not_asked() {
    let manifest = format!(
        "{PACKAGE}[dependencies]\nzzcorp = {{ version = \"1\", registry-index = \"sparse+https://index.corp.invalid/other/\" }}\n"
    );
    assert_withheld(&[("Cargo.toml", &manifest)], USER_CONFIG, "Cargo.toml");
}

#[test]
fn resolve_latest_cargo_disagreeing_declarations_are_not_asked() {
    let manifest = format!("{DIRECT}\n[dev-dependencies]\nzzcorp = \"1\"\n");
    assert_withheld(&[("Cargo.toml", &manifest)], USER_CONFIG, "Cargo.toml");
}

#[test]
fn resolve_latest_cargo_answers_status_without_a_public_fallback() {
    for (status, expected) in [
        (401, "registry_unavailable"),
        (403, "registry_unavailable"),
        (500, "registry_unavailable"),
        (404, "package_not_found"),
    ] {
        let mock = Mock::new();
        mock.everything(status, None);
        let mut run = session(mock, &[("Cargo.toml", DIRECT)], USER_CONFIG);
        let kind = run
            .server
            .call("resolve_latest", arguments("Cargo.toml"))
            .kind();
        assert_eq!(kind, expected, "{status}");
        let paths = run.mock.paths();
        assert!(
            !paths.is_empty() && paths.iter().all(|p| p.starts_with("/index.corp.invalid/")),
            "{status}: {paths:?}"
        );
    }
}

/// Without a token too, the redirect that `check_manifest` followed is not followed or reused.
#[test]
fn resolve_latest_cargo_redirect_to_another_origin_is_not_followed() {
    let other = Mock::new();
    let mock = Mock::new();
    mock.everything(302, Some(format!("{}/elsewhere", other.url())));
    let mut run = session(
        mock,
        &[("Cargo.toml", DIRECT)],
        "[registries.zzreg]\nindex = \"sparse+https://index.corp.invalid/idx/\"\n",
    );
    run.server.check_path("Cargo.toml").ok();
    other.clear();

    let kind = run
        .server
        .call("resolve_latest", arguments("Cargo.toml"))
        .kind();

    assert_eq!(kind, "registry_unavailable");
    assert!(run.mock.paths().iter().any(|path| path == INDEX_PATH));
    assert!(other.paths().is_empty(), "{:?}", other.paths());
}

/// A server with `CARGO_HOME` unset, or set to `cargo_home`, and `HOME` set to `home`.
fn with_home(mock: &Mock, root: &Tree, home: &Path, cargo_home: Option<&str>) -> harness::Server {
    let mut setup = Setup::new(&root.path)
        .env("DEPS_CLI_TEST_HTTP_MIRROR", mock.url())
        .env("HOME", home.to_string_lossy())
        .env("USERPROFILE", home.to_string_lossy());
    if let Some(value) = cargo_home {
        setup = setup.env("CARGO_HOME", value);
    }
    setup.start()
}

#[test]
fn resolve_latest_cargo_unset_cargo_home_reads_the_home_config() {
    let home = Tree::new();
    home.write(".cargo/config.toml", USER_CONFIG);
    let elsewhere = Tree::new();
    elsewhere.write("Cargo.toml", DIRECT);
    let mock = index_mock();
    let mut server = with_home(&mock, &elsewhere, &home.path, None);
    assert_answered(&mut server, &mock, "Cargo.toml");

    let inside = harness::Tree::new();
    inside.write(".cargo/config.toml", USER_CONFIG);
    inside.write("work/project/Cargo.toml", DIRECT);
    let mock = index_mock();
    let mut server = Setup::new(&inside.path.join("work/project"))
        .env("DEPS_CLI_TEST_HTTP_MIRROR", mock.url())
        .env("HOME", inside.path.to_string_lossy())
        .env("USERPROFILE", inside.path.to_string_lossy())
        .start();
    assert_answered(&mut server, &mock, "Cargo.toml");
}

/// A home directory inside the workspace does not supply the operator's address.
#[test]
fn resolve_latest_cargo_home_config_is_ignored_inside_the_workspace_or_relative() {
    let repository = Tree::new();
    repository.write("home/.cargo/config.toml", USER_CONFIG);
    repository.write("Cargo.toml", DIRECT);
    let home = repository.path.join("home");
    let elsewhere = Tree::new();
    elsewhere.write("Cargo.toml", DIRECT);
    let control = index_mock();
    let mut server = with_home(&control, &elsewhere, &home, None);
    assert_answered(&mut server, &control, "Cargo.toml");

    for (root, cargo_home) in [(&repository, None), (&elsewhere, Some("relative/cargo"))] {
        let mock = index_mock();
        let mut server = with_home(&mock, root, &home, cargo_home);
        let kind = server
            .call("resolve_latest", json!(arguments("Cargo.toml")))
            .kind();
        assert_eq!(kind, "private_source", "{cargo_home:?}");
        assert!(mock.paths().is_empty(), "{:?}", mock.paths());
    }
}
