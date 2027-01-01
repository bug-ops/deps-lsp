//! Acceptance tests (tester-owned) for #2644 and #2645 through `deps-cli check`.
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

/// Collects every case whose project still sent `zzcorp` to the operator's index.
async fn assert_not_sent_to_operator_index(cases: &[(&str, Vec<(&str, &str)>)]) {
    let mut sent = Vec::new();
    for (case, project) in cases {
        if check(project).await.asked {
            sent.push(*case);
        }
    }
    assert!(sent.is_empty(), "queried the operator index: {sent:?}");
}

fn including<'a>(line: &'a str, base: &'a str) -> Vec<(&'a str, &'a str)> {
    vec![("requirements.txt", line), ("base.txt", base)]
}

#[tokio::test]
async fn check_index_option_in_an_included_file_keeps_the_package_off_the_operator_index() {
    let index = format!("--index-url {OTHER}\n");
    let nested = [
        ("requirements.txt", "-r deps/a.txt\nzzcorp==1.0.0\n"),
        ("deps/a.txt", "-r b.txt\n"),
        ("deps/b.txt", index.as_str()),
    ];
    let cases = [
        ("-r", including("-r base.txt\nzzcorp==1.0.0\n", &index)),
        ("-c", including("-c base.txt\nzzcorp==1.0.0\n", &index)),
        ("nested", nested.to_vec()),
    ];

    assert_not_sent_to_operator_index(&cases).await;

    // Control: an included file that names no source changes nothing.
    let silent = check(&including("-r base.txt\nzzcorp==1.0.0\n", "# nothing\n")).await;
    assert!(silent.asked, "{}", silent.all());
}

#[tokio::test]
async fn check_included_requirements_files_are_read_with_pip_quoting_rules() {
    let index = format!("--index-url {OTHER}\n");
    let quoted_option = format!("\"--index-url\" {OTHER}\n");
    let escaped_option = format!("--index\\-url {OTHER}\n");
    let with_bom = format!("\u{feff}--index-url {OTHER}\n");
    let cases = [
        (
            "single-quoted path",
            including("-r 'base.txt'\nzzcorp==1.0.0\n", &index),
        ),
        (
            "double-quoted path",
            including("-r \"base.txt\"\nzzcorp==1.0.0\n", &index),
        ),
        (
            "escaped path",
            including("-r ba\\se.txt\nzzcorp==1.0.0\n", &index),
        ),
        (
            "quoted option",
            including("-r base.txt\nzzcorp==1.0.0\n", &quoted_option),
        ),
        (
            "escaped option",
            including("-r base.txt\nzzcorp==1.0.0\n", &escaped_option),
        ),
        (
            "byte order mark",
            including("-r base.txt\nzzcorp==1.0.0\n", &with_bom),
        ),
        (
            "unbalanced quote",
            including("-r base.txt\nzzcorp==1.0.0\n", "--index-url \"https://x\n"),
        ),
    ];

    assert_not_sent_to_operator_index(&cases).await;
}

const MEMBER: &str =
    "[project]\nname = \"member\"\nversion = \"0.1.0\"\ndependencies = [\"zzcorp==1.0.0\"]\n";

fn workspace_root(extra: &str) -> String {
    format!("[tool.uv.workspace]\nmembers = [\"pkg\"]\n{extra}")
}

#[tokio::test]
async fn check_index_declared_by_the_uv_workspace_root_applies_to_its_members() {
    let named = workspace_root(&format!("[[tool.uv.index]]\nurl = \"{OTHER}\"\n"));
    let index_url = workspace_root(&format!("[tool.uv]\nindex-url = \"{OTHER}\"\n"));
    let pip_table = workspace_root(&format!("[tool.uv.pip]\nextra-index-url = [\"{OTHER}\"]\n"));
    let source = workspace_root(&format!(
        "[tool.uv.sources]\nzzcorp = {{ url = \"{OTHER}/zzcorp-1.0.0.tar.gz\" }}\n"
    ));
    let broken = workspace_root("[[tool.uv.index]\n");
    let cases: Vec<(&str, Vec<(&str, &str)>)> = [
        ("[[tool.uv.index]]", &named),
        ("index-url", &index_url),
        ("tool.uv.pip", &pip_table),
        ("tool.uv.sources", &source),
        ("root that does not parse", &broken),
    ]
    .into_iter()
    .map(|(case, root)| {
        (
            case,
            vec![
                ("pyproject.toml", root.as_str()),
                ("pkg/pyproject.toml", MEMBER),
            ],
        )
    })
    .collect();

    assert_not_sent_to_operator_index(&cases).await;

    let plain = workspace_root("");
    let silent = check(&[("pyproject.toml", &plain), ("pkg/pyproject.toml", MEMBER)]).await;
    assert!(silent.asked, "{}", silent.all());
}

#[tokio::test]
async fn check_index_variable_in_hatch_env_vars_is_a_declaration() {
    let manifests: Vec<String> = ["PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "UV_INDEX_URL"]
        .iter()
        .map(|variable| {
            format!("{MEMBER}\n[tool.hatch.envs.default.env-vars]\n{variable} = \"{OTHER}\"\n")
        })
        .collect();
    let cases: Vec<(&str, Vec<(&str, &str)>)> = manifests
        .iter()
        .map(|manifest| {
            (
                manifest.as_str(),
                vec![("pyproject.toml", manifest.as_str())],
            )
        })
        .collect();

    assert_not_sent_to_operator_index(&cases).await;
}

#[tokio::test]
async fn check_malformed_user_pip_config_is_unknown_not_silent() {
    let mut sent = Vec::new();
    for config in [
        "[global\nindex-url\n",
        "index-url = https://x.invalid/simple\n[global]\n",
        "stray\n",
    ] {
        let run = check_with(
            &[("requirements.txt", "zzcorp==1.0.0\n")],
            &[("PIP_INDEX_URL", INDEX)],
            &[(".pip/pip.conf", config), (".config/pip/pip.conf", config)],
        )
        .await;
        if run.asked {
            sent.push(config);
        }
    }
    assert!(sent.is_empty(), "queried the operator index: {sent:?}");
}
