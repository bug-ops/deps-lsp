//! Holdout acceptance tests (tester-owned) for #2644 and #2645 through `deps-cli check`.
//! Every upstream is one mock behind `DEPS_CLI_TEST_HTTP_MIRROR`; requests that bypass it die
//! at a closed proxy.

#![cfg(all(feature = "test-util", feature = "pypi"))]
#![expect(clippy::expect_used, reason = "test code")]

#[path = "../common/isolate.rs"]
mod isolate;

use std::path::Path;

use mockito::{Matcher, Mock, ServerGuard};

const INDEX: &str = "https://mirror.corp.invalid/simple";
const OTHER: &str = "https://other.corp.invalid/simple";
const PAGE: &str = r#"<!DOCTYPE html><html><body>
<a href="../../packages/zzcorp-1.0.0.tar.gz">zzcorp-1.0.0.tar.gz</a>
<a href="../../packages/zzcorp-2.0.0.tar.gz">zzcorp-2.0.0.tar.gz</a>
</body></html>"#;

struct Run {
    stdout: String,
    stderr: String,
    /// Requests the operator's index received for `zzcorp`.
    asked: bool,
}

impl Run {
    fn all(&self) -> String {
        format!("{}\n{}", self.stdout, self.stderr)
    }
}

async fn operator_index(server: &mut ServerGuard) -> Mock {
    server
        .mock(
            "GET",
            Matcher::Regex(r"^/mirror\.corp\.invalid/simple/zzcorp/$".into()),
        )
        .with_header("content-type", "text/html")
        .with_body(PAGE)
        .expect_at_least(1)
        .create_async()
        .await
}

fn write(path: &Path, content: &str) {
    std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
    std::fs::write(path, content).expect("write");
}

/// Checks `project` files with `envs` set, in a fresh home holding `home` files.
async fn check_with(project: &[(&str, &str)], envs: &[(&str, &str)], home: &[(&str, &str)]) -> Run {
    let mut server = mockito::Server::new_async().await;
    let index = operator_index(&mut server).await;

    let dir = tempfile::tempdir().expect("temp dir");
    let (project_dir, home_dir) = (dir.path().join("project"), dir.path().join("home"));
    std::fs::create_dir_all(&home_dir).expect("home");
    for (path, content) in project {
        write(&project_dir.join(path), content);
    }
    for (path, content) in home {
        write(&home_dir.join(path), content);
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
        ];
        if routes.iter().any(|prefix| upper.starts_with(prefix)) {
            command.env_remove(name);
        }
    }
    command
        .args(["check", "--format", "json", "--cache-persistence", "memory"])
        .arg(".")
        .current_dir(&project_dir)
        .env("HOME", &home_dir)
        .env("USERPROFILE", &home_dir)
        .env("APPDATA", home_dir.join("AppData"))
        .env("HTTPS_PROXY", "http://127.0.0.1:9")
        .env("NO_PROXY", "127.0.0.1")
        .env_remove("no_proxy")
        .env_remove("DEPS_OSV_BASE_URL")
        .env("DEPS_CLI_TEST_HTTP_MIRROR", server.url());
    for (name, value) in envs {
        command.env(name, value);
    }
    let output = command.output().await.expect("run deps-cli");
    Run {
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        asked: index.matched_async().await,
    }
}

/// [`check_with`] an operator index set by `PIP_INDEX_URL` that serves `zzcorp`.
async fn check(project: &[(&str, &str)]) -> Run {
    check_with(project, &[("PIP_INDEX_URL", INDEX)], &[]).await
}

async fn sent_by(cases: Vec<(String, Run)>) -> Vec<String> {
    cases
        .into_iter()
        .filter(|(_, run)| run.asked)
        .map(|(case, _)| case)
        .collect()
}

#[tokio::test]
async fn check_every_source_option_of_an_included_file_counts() {
    let mut cases = Vec::new();
    for (line, base) in [
        ("-rbase.txt", format!("-i {OTHER}\n")),
        ("--requirement=base.txt", format!("--index-url={OTHER}\n")),
        (
            "--constraint base.txt",
            format!("--extra-index-url {OTHER}\n"),
        ),
        ("-r base.txt", format!("--find-links {OTHER}\n")),
        ("-r base.txt", "--no-index\n".to_string()),
        ("-r base.txt", format!("--index-url \\\n  {OTHER}\n")),
        (
            "-r base.txt",
            "-r https://other.corp.invalid/r.txt\n".to_string(),
        ),
        ("-r ${BASE_DIR}/base.txt", String::new()),
    ] {
        let requirements = format!("{line}\nzzcorp==1.0.0\n");
        let run = check(&[("requirements.txt", &requirements), ("base.txt", &base)]).await;
        cases.push((format!("{line} / {base:?}"), run));
    }
    let sent = sent_by(cases).await;
    assert!(sent.is_empty(), "queried the operator index: {sent:#?}");

    // Control: a cycle of files that name no source ends and changes nothing.
    let cycle = check(&[
        ("requirements.txt", "-r base.txt\nzzcorp==1.0.0\n"),
        ("base.txt", "-r requirements.txt\n"),
    ])
    .await;
    assert!(cycle.asked, "{}", cycle.all());
}

#[tokio::test]
async fn check_uv_workspace_root_keys_without_an_index_url_count() {
    let member =
        "[project]\nname = \"member\"\nversion = \"0.1.0\"\ndependencies = [\"zzcorp==1.0.0\"]\n";
    let mut cases = Vec::new();
    for extra in [
        "[tool.uv]\nno-index = true\n".to_string(),
        format!("[tool.uv]\nfind-links = [\"{OTHER}\"]\n"),
        format!("[tool.uv]\nextra-index-url = [\"{OTHER}\"]\n"),
        "[[tool.uv.index]]\nname = \"pypi\"\nurl = \"https://pypi.org/simple\"\n".to_string(),
    ] {
        let root = format!("[tool.uv.workspace]\nmembers = [\"libs/*\"]\n{extra}");
        let run = check(&[("pyproject.toml", &root), ("libs/a/pyproject.toml", member)]).await;
        cases.push((extra, run));
    }
    let sent = sent_by(cases).await;
    assert!(sent.is_empty(), "queried the operator index: {sent:#?}");
}

#[tokio::test]
async fn check_index_variable_in_a_named_hatch_environment_is_a_declaration() {
    let mut cases = Vec::new();
    for variable in ["UV_DEFAULT_INDEX", "UV_EXTRA_INDEX_URL", "PIP_INDEX_URL"] {
        let manifest = format!(
            "[project]\nname = \"p\"\nversion = \"0.1.0\"\ndependencies = [\"zzcorp==1.0.0\"]\n\
             [tool.hatch.envs.test.env-vars]\n{variable} = \"{OTHER}\"\n"
        );
        cases.push((
            variable.to_string(),
            check(&[("pyproject.toml", &manifest)]).await,
        ));
    }
    let sent = sent_by(cases).await;
    assert!(sent.is_empty(), "queried the operator index: {sent:#?}");
}
