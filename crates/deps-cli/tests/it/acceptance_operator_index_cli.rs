//! Acceptance tests (tester-owned) for #2631 through `deps-cli`: versions come from the PyPI
//! index the operator configured, and its names go nowhere else. Every upstream is one mock
//! behind `DEPS_CLI_TEST_HTTP_MIRROR`; requests that bypass it die at a closed proxy.

#![cfg(all(feature = "test-util", feature = "pypi"))]
#![expect(clippy::expect_used, reason = "test code")]
#![expect(clippy::indexing_slicing, reason = "a failed index fails the test")]

#[path = "../common/isolate.rs"]
mod isolate;

use std::path::Path;

use mockito::{Matcher, Mock, ServerGuard};

const INDEX: &str = "https://mirror.corp.invalid/simple";
const PROJECT_PAGE: &str = r#"<!DOCTYPE html><html><body>
<a href="../../packages/zzcorp-1.0.0.tar.gz">zzcorp-1.0.0.tar.gz</a>
<a href="../../packages/zzcorp-2.0.0.tar.gz">zzcorp-2.0.0.tar.gz</a>
</body></html>"#;
/// The part of today's notice that names a setting which keeps packages unchecked.
const REROUTED: &str = "may send PyPI packages to another source";
const PUBLIC_HOSTS: &str = r"^/(pypi\.org|files\.pythonhosted\.org|api\.osv\.dev|api\.deps\.dev)/";

struct Run {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Run {
    fn all(&self) -> String {
        format!("{}\n{}", self.stdout, self.stderr)
    }

    fn lines_naming(&self, setting: &str) -> Vec<&str> {
        self.stderr
            .lines()
            .filter(|line| line.starts_with("deps-cli:") && line.contains(setting))
            .collect()
    }
}

/// No public host may be asked anything.
async fn forbid_public(server: &mut ServerGuard) -> Vec<Mock> {
    let mut mocks = Vec::new();
    for method in ["GET", "POST"] {
        mocks.push(
            server
                .mock(method, Matcher::Regex(PUBLIC_HOSTS.to_string()))
                .expect(0)
                .create_async()
                .await,
        );
    }
    mocks
}

async fn assert_all(mocks: &[Mock]) {
    for mock in mocks {
        mock.assert_async().await;
    }
}

async fn index_answers(server: &mut ServerGuard, path: &str, status: usize, body: &str) -> Mock {
    server
        .mock("GET", Matcher::Regex(path.to_string()))
        .with_status(status)
        .with_header("content-type", "text/html")
        .with_body(body)
        .expect_at_least(1)
        .create_async()
        .await
}

/// Checks `requirements` with `envs` set, in a fresh home holding `home_files`.
async fn check(
    mirror: &str,
    requirements: &str,
    envs: &[(&str, &str)],
    home_files: &[(&str, &str)],
    args: &[&str],
) -> Run {
    let dir = tempfile::tempdir().expect("temp dir");
    let (project, home) = (dir.path().join("project"), dir.path().join("home"));
    write(&project.join("requirements.txt"), requirements);
    std::fs::create_dir_all(&home).expect("home dir");
    for (path, content) in home_files {
        let base = if path.starts_with("project/") {
            dir.path()
        } else {
            &home
        };
        write(&base.join(path), content);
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
        .args(["check", "--format", "json", "--cache-persistence", "memory"])
        .args(args)
        .arg(".")
        .current_dir(&project)
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("APPDATA", home.join("AppData"))
        .env("HTTPS_PROXY", "http://127.0.0.1:9")
        .env("NO_PROXY", "127.0.0.1")
        .env_remove("no_proxy")
        .env_remove("DEPS_OSV_BASE_URL")
        .env(
            "RUST_LOG",
            "deps_core=debug,deps_engine=debug,deps_pypi=debug,deps_cli=debug",
        )
        .env("DEPS_CLI_TEST_HTTP_MIRROR", mirror);
    for (name, value) in envs {
        command.env(name, value);
    }
    let output = command.output().await.expect("run deps-cli");
    Run {
        code: output.status.code(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

fn write(path: &Path, content: &str) {
    std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
    std::fs::write(path, content).expect("write");
}

fn outdated(run: &Run) -> Vec<String> {
    let report: serde_json::Value =
        serde_json::from_str(&run.stdout).unwrap_or_else(|error| panic!("{error}\n{}", run.all()));
    report["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .filter(|finding| finding["category"] == "outdated")
        .map(|finding| finding["message"].as_str().expect("message").to_string())
        .collect()
}

/// Runs one setting and expects the version from the operator's index only.
async fn assert_queried(envs: &[(&str, &str)], home_files: &[(&str, &str)]) {
    let mut server = mockito::Server::new_async().await;
    let public = forbid_public(&mut server).await;
    let index = index_answers(
        &mut server,
        r"^/mirror\.corp\.invalid/simple/zzcorp/$",
        200,
        PROJECT_PAGE,
    )
    .await;

    let run = check(&server.url(), "zzcorp==1.0.0\n", envs, home_files, &[]).await;

    index.assert_async().await;
    assert_all(&public).await;
    let found = outdated(&run);
    assert!(
        found.len() == 1 && found[0].contains("2.0.0"),
        "{envs:?} {home_files:?}: {}",
        run.all()
    );
    assert!(!run.stderr.contains(REROUTED), "{}", run.stderr);
}

/// #2631 rule 1: each supported variable.
#[tokio::test]
async fn test_check_supported_index_variables_query_the_operator_index() {
    let named = format!("corp={INDEX}");
    for (variable, value) in [
        ("PIP_INDEX_URL", INDEX),
        ("UV_INDEX_URL", INDEX),
        ("UV_DEFAULT_INDEX", INDEX),
        ("UV_DEFAULT_INDEX", named.as_str()),
    ] {
        assert_queried(&[(variable, value)], &[]).await;
    }
}

/// #2631 rule 2: a setting holding the public URL is silent.
#[tokio::test]
async fn test_check_public_pip_index_and_uv_mirror_asks_only_the_mirror() {
    assert_queried(
        &[
            ("PIP_INDEX_URL", "https://pypi.org/simple"),
            ("UV_INDEX_URL", INDEX),
        ],
        &[],
    )
    .await;
}

/// #2631 rule 8: a moved dependency is reported as an unverified mirror.
#[tokio::test]
async fn test_check_operator_index_coverage_gap_is_unverified_mirror() {
    let mut server = mockito::Server::new_async().await;
    let public = forbid_public(&mut server).await;
    let _index = index_answers(&mut server, r"/simple/zzcorp/$", 200, PROJECT_PAGE).await;

    let run = check(
        &server.url(),
        "zzcorp==1.0.0\n",
        &[("PIP_INDEX_URL", INDEX)],
        &[],
        &[],
    )
    .await;

    assert_all(&public).await;
    assert!(
        run.all().contains("not verified as a public mirror"),
        "{}",
        run.all()
    );
    assert!(
        !run.all().contains("bound to a private registry"),
        "{}",
        run.all()
    );
}

/// Runs an index answering `status` for every package and returns the single notice.
async fn notice_for_status(status: usize) -> String {
    let mut server = mockito::Server::new_async().await;
    let public = forbid_public(&mut server).await;
    let index = index_answers(&mut server, r"^/mirror\.corp\.invalid/", status, "").await;

    let run = check(
        &server.url(),
        "zzcorp==1.0.0\nzzother==1.0.0\n",
        &[("PIP_INDEX_URL", INDEX)],
        &[],
        &["--fail-on", "unchecked"],
    )
    .await;

    index.assert_async().await;
    assert_all(&public).await;
    assert_eq!(run.code, Some(1), "{status}: {}", run.all());
    assert!(outdated(&run).is_empty(), "{status}: {}", run.all());
    let lines = run.lines_naming("PIP_INDEX_URL");
    assert_eq!(lines.len(), 1, "{status}: {}", run.stderr);
    assert!(!lines[0].contains(REROUTED), "{status}: {}", lines[0]);
    lines[0].to_string()
}

/// #2631 rule 6: a miss is worded as concerning some package, not the whole index.
#[tokio::test]
async fn test_check_index_answering_404_gives_one_no_data_notice() {
    let line = notice_for_status(404).await;
    assert!(line.contains("at least one"), "{line}");
}

/// #2631 rule 6: refused anonymous access says credentials are not used.
#[tokio::test]
async fn test_check_index_refusing_access_says_credentials_are_not_used() {
    let line = notice_for_status(401).await;
    assert!(line.to_lowercase().contains("credential"), "{line}");
}

/// #2631 rule 6: a server error gives no data and no public request.
#[tokio::test]
async fn test_check_index_server_error_gives_no_data() {
    notice_for_status(500).await;
}

/// #2631 rule 5: a redirect off the index's origin is not followed.
#[tokio::test]
async fn test_check_index_redirect_to_public_host_is_not_followed() {
    let mut server = mockito::Server::new_async().await;
    let mut elsewhere = mockito::Server::new_async().await;
    let leaked = elsewhere
        .mock("GET", Matcher::Any)
        .with_body(PROJECT_PAGE)
        .expect(0)
        .create_async()
        .await;
    let public = forbid_public(&mut server).await;
    let target = format!("{}/pypi.org/simple/zzcorp/", elsewhere.url());
    let index = server
        .mock("GET", Matcher::Regex(r"^/mirror\.corp\.invalid/".into()))
        .with_status(302)
        .with_header("location", &target)
        .expect_at_least(1)
        .create_async()
        .await;

    let run = check(
        &server.url(),
        "zzcorp==1.0.0\n",
        &[("PIP_INDEX_URL", INDEX)],
        &[],
        &["--fail-on", "unchecked"],
    )
    .await;

    index.assert_async().await;
    leaked.assert_async().await;
    assert_all(&public).await;
    assert!(outdated(&run).is_empty(), "{}", run.all());
    assert_eq!(run.code, Some(1), "{}", run.all());
}

/// #2631: a token in the index path is printed nowhere, on success or failure.
#[tokio::test]
async fn test_check_index_path_token_is_never_printed() {
    for status in [200, 401] {
        let mut server = mockito::Server::new_async().await;
        let public = forbid_public(&mut server).await;
        let index = index_answers(
            &mut server,
            r"/s3cr3t-path-token/simple/zzcorp/$",
            status,
            PROJECT_PAGE,
        )
        .await;

        let run = check(
            &server.url(),
            "zzcorp==1.0.0\n",
            &[(
                "PIP_INDEX_URL",
                "https://mirror.corp.invalid/s3cr3t-path-token/simple",
            )],
            &[],
            &[],
        )
        .await;

        index.assert_async().await;
        assert_all(&public).await;
        assert!(
            !run.all().contains("s3cr3t-path-token"),
            "{status}: {}",
            run.all()
        );
    }
}
