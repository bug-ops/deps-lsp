//! Holdout acceptance tests (tester-owned) for #2631 through `deps-cli`.

#![cfg(all(feature = "test-util", feature = "pypi"))]
#![expect(clippy::expect_used, reason = "test code")]

#[path = "../common/isolate.rs"]
mod isolate;

use std::path::Path;

use mockito::{Matcher, ServerGuard};

const INDEX: &str = "https://mirror.corp.invalid/simple";
const PROJECT_PAGE: &str = r#"<!DOCTYPE html><html><body>
<a href="../../packages/zzcorp-2.0.0.tar.gz">zzcorp-2.0.0.tar.gz</a>
</body></html>"#;
const REROUTED: &str = "may send PyPI packages to another source";

fn write(path: &Path, content: &str) {
    std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
    std::fs::write(path, content).expect("write");
}

/// Checks `requirements` with `envs`; `files` are relative to a directory holding `home` and
/// `project`. Returns stdout followed by stderr.
async fn check(
    server: &ServerGuard,
    requirements: &str,
    envs: &[(&str, &str)],
    files: &[(&str, &str)],
) -> String {
    let dir = tempfile::tempdir().expect("temp dir");
    let (project, home) = (dir.path().join("project"), dir.path().join("home"));
    write(&project.join("requirements.txt"), requirements);
    std::fs::create_dir_all(&home).expect("home dir");
    for (path, content) in files {
        write(&dir.path().join(path), content);
    }
    let mut command = isolate::deps_cli::<tokio::process::Command>();
    for (name, _) in std::env::vars_os() {
        let upper = name.to_string_lossy().to_ascii_uppercase();
        let routes = [
            "PIP_",
            "PIPENV_",
            "UV_",
            "PDM_",
            "XDG_CONFIG",
            "VIRTUAL_ENV",
            "CONDA_",
        ]
        .iter()
        .any(|prefix| upper.starts_with(prefix));
        if routes {
            command.env_remove(name);
        }
    }
    command
        .args([
            "check",
            "--format",
            "json",
            "--cache-persistence",
            "memory",
            ".",
        ])
        .current_dir(&project)
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("APPDATA", home.join("AppData"))
        .env("HTTPS_PROXY", "http://127.0.0.1:9")
        .env("NO_PROXY", "127.0.0.1")
        .env_remove("no_proxy")
        .env("DEPS_CLI_TEST_HTTP_MIRROR", server.url());
    for (name, value) in envs {
        command.env(name, value);
    }
    let output = command.output().await.expect("run deps-cli");
    format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// #2631 rule 1: the user-level pip config is a supported setting.
#[tokio::test]
async fn test_check_user_pip_config_index_is_queried() {
    let mut server = mockito::Server::new_async().await;
    let public = server
        .mock("GET", Matcher::Regex(r"^/pypi\.org/".into()))
        .expect(0)
        .create_async()
        .await;
    let index = server
        .mock("GET", "/mirror.corp.invalid/simple/zzcorp/")
        .with_header("content-type", "text/html")
        .with_body(PROJECT_PAGE)
        .expect_at_least(1)
        .create_async()
        .await;
    let config = format!("[global]\nindex-url = {INDEX}\n");

    let printed = check(
        &server,
        "zzcorp==1.0.0\n",
        &[],
        &[("home/.pip/pip.conf", &config)],
    )
    .await;

    index.assert_async().await;
    public.assert_async().await;
    assert!(printed.contains("2.0.0"), "{printed}");
}

/// #2631 rules 5 and 6: 403 and 404 never fall back to the public index.
#[tokio::test]
async fn test_check_index_403_is_anonymous_access_refusal() {
    let mut server = mockito::Server::new_async().await;
    let public = server
        .mock("GET", Matcher::Regex(r"^/pypi\.org/".into()))
        .expect(0)
        .create_async()
        .await;
    let index = server
        .mock("GET", Matcher::Regex(r"^/mirror\.corp\.invalid/".into()))
        .with_status(403)
        .expect_at_least(1)
        .create_async()
        .await;

    let printed = check(&server, "zzcorp==1.0.0\n", &[("PIP_INDEX_URL", INDEX)], &[]).await;

    index.assert_async().await;
    public.assert_async().await;
    assert!(
        printed
            .lines()
            .any(|line| line.contains("PIP_INDEX_URL") && line.contains("credential")),
        "{printed}"
    );
}

/// #2631 rules 2 and 3: a refused or conflicting setting asks no index and keeps the notice.
/// Passes before implementation; guards against widening what is accepted.
#[tokio::test]
async fn test_check_refused_index_settings_send_no_request() {
    let extra = [
        ("PIP_INDEX_URL", INDEX),
        ("PIP_EXTRA_INDEX_URL", "http://extra.corp.invalid/simple"),
    ];
    let cases: [&[(&str, &str)]; 10] = [
        &[(
            "PIP_INDEX_URL",
            "http://u:hunter2secret@mirror.corp.invalid/simple",
        )],
        &[("PIP_INDEX_URL", "http://mirror.corp.invalid/simple")],
        &[(
            "PIP_INDEX_URL",
            "https://mirror.corp.invalid/simple?k=hunter2secret",
        )],
        &[("PIP_INDEX_URL", "https://mirror.corp.invalid/$TOKEN/simple")],
        &[("PIP_INDEX_URL", "https://127.0.0.1/simple")],
        &[("PIP_INDEX_URL", "https://169.254.169.254/simple")],
        &[
            ("PIP_INDEX_URL", INDEX),
            ("UV_INDEX_URL", "https://other.corp.invalid/simple"),
        ],
        &extra,
        &[("PIP_INDEX_URL", INDEX), ("UV_FIND_LINKS", "/opt/wheels")],
        &[("PIP_INDEX_URL", INDEX), ("PIP_NO_INDEX", "1")],
    ];

    for envs in cases {
        let mut server = mockito::Server::new_async().await;
        let any = server
            .mock("GET", Matcher::Any)
            .expect(0)
            .create_async()
            .await;

        let printed = check(&server, "zzcorp==1.0.0\n", envs, &[]).await;

        any.assert_async().await;
        assert!(printed.contains(REROUTED), "{envs:?}: {printed}");
        assert!(!printed.contains("hunter2secret"), "{envs:?}: {printed}");
    }
}

/// #2631: workspace-controlled files never yield a trusted index. Passes before implementation.
#[tokio::test]
async fn test_check_workspace_index_files_never_become_trusted() {
    let pip = format!("[global]\nindex-url = {INDEX}\n");
    let uv = format!("index-url = \"{INDEX}\"\n");
    for (envs, files) in [
        (vec![], vec![("project/uv.toml", uv.as_str())]),
        (vec![], vec![("project/.venv/pip.conf", pip.as_str())]),
        (
            vec![("PIP_CONFIG_FILE", "pip.conf")],
            vec![("project/pip.conf", pip.as_str())],
        ),
    ] {
        let mut server = mockito::Server::new_async().await;
        let index = server
            .mock("GET", Matcher::Regex(r"^/mirror\.corp\.invalid/".into()))
            .expect(0)
            .create_async()
            .await;

        let printed = check(&server, "zzcorp==1.0.0\n", &envs, &files).await;

        index.assert_async().await;
        assert!(printed.contains(REROUTED), "{files:?}: {printed}");
    }
}

/// #2631 rule 7: a chain that reaches the public index stays unresolved. Passes before
/// implementation.
#[tokio::test]
async fn test_check_chain_reaching_public_keeps_the_rerouted_notice() {
    let mut server = mockito::Server::new_async().await;
    let public = server
        .mock("GET", Matcher::Regex(r"^/pypi\.org/".into()))
        .expect(0)
        .create_async()
        .await;

    let printed = check(
        &server,
        "--extra-index-url https://extra.corp.invalid/simple\nzzcorp==1.0.0\n",
        &[("PIP_INDEX_URL", INDEX)],
        &[],
    )
    .await;

    public.assert_async().await;
    assert!(printed.contains(REROUTED), "{printed}");
}
