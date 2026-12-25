//! A Cargo alternate registry declared in the operator's own config (#2575).

use serde_json::{Value, json};

use super::Mock;
use crate::harness::{Server, Setup, Tree};

pub(crate) const INDEX_PATH: &str = "/index.corp.invalid/idx/zz/co/zzcorp";
pub(crate) const TOKEN: &str = "zz-secret-token";
pub(crate) const USER_CONFIG: &str = "[registries.zzreg]\nindex = \"sparse+https://index.corp.invalid/idx/\"\ntoken = \"zz-secret-token\"\n";

pub(crate) const DIRECT: &str = "[package]\nname = \"p\"\nversion = \"0.1.0\"\n\n[dependencies]\nzzcorp = { version = \"1\", registry = \"zzreg\" }\n";

pub(crate) fn index_mock() -> Mock {
    let mock = Mock::new();
    let line = |version: &str| {
        format!(
            r#"{{"name":"zzcorp","vers":"{version}","cksum":"{}","deps":[],"features":{{}},"yanked":false}}"#,
            "0".repeat(64)
        )
    };
    mock.ok(
        INDEX_PATH,
        &format!("{}\n{}\n", line("1.0.0"), line("2.0.0")),
    );
    mock.ok(
        "/index.corp.invalid/idx/config.json",
        r#"{"dl":"https://index.corp.invalid/dl"}"#,
    );
    mock
}

/// A server over `files` whose `CARGO_HOME` holds `user_config`.
pub(crate) struct Session {
    pub(crate) mock: Mock,
    pub(crate) server: Server,
    _root: Tree,
    _home: Tree,
}

pub(crate) fn session(mock: Mock, files: &[(&str, &str)], user_config: &str) -> Session {
    let (root, home) = (Tree::new(), Tree::new());
    for (path, content) in files {
        root.write(path, content);
    }
    home.write("config.toml", user_config);
    let server = Setup::new(&root.path)
        .env("DEPS_CLI_TEST_HTTP_MIRROR", mock.url())
        .env("CARGO_HOME", home.path.to_string_lossy())
        .start();
    Session {
        mock,
        server,
        _root: root,
        _home: home,
    }
}

pub(crate) fn arguments(path: &str) -> Value {
    json!({"ecosystem": "cargo", "package": "zzcorp", "requirement": "^1", "path": path})
}

/// The version comes from the operator's index, asked without a token.
#[track_caller]
pub(crate) fn assert_answered(server: &mut Server, mock: &Mock, path: &str) {
    let body = server.call("resolve_latest", arguments(path)).ok();
    assert_eq!(body["latest"], "2.0.0", "{body:#}");
    assert_eq!(body["latest_satisfying"], "1.0.0", "{body:#}");
    assert_eq!(
        body["latest_advisories"],
        json!({"status": "unchecked", "reason": "private_source"}),
        "{body:#}"
    );
    let seen = mock.seen();
    assert!(
        seen.iter().any(|sent| sent.path == INDEX_PATH),
        "index not asked: {seen:?}"
    );
    assert!(
        seen.iter()
            .all(|sent| sent.path.starts_with("/index.corp.invalid/")
                && sent.authorization.is_none()),
        "{seen:?}"
    );
    let text = body.to_string();
    for leak in [TOKEN, "corp.invalid", "zzreg"] {
        assert!(!text.contains(leak), "{leak}: {text}");
    }
}
