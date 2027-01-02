//! `update --lockfile regenerate` runs no lock tool when an updated package was taken from the
//! operator's index: uv, Poetry, PDM and Pipenv do not all read the operator's settings, so a run
//! could ask the public index for a private name. Updates from an index the manifest declares are
//! locked as without any operator setting. Both indexes are mocks behind
//! `DEPS_CLI_TEST_HTTP_MIRROR`; the tools are fakes that record their arguments.

#![cfg(all(unix, feature = "test-util", feature = "pypi"))]
#![expect(clippy::expect_used, reason = "test code")]
#![expect(clippy::indexing_slicing, reason = "a failed index fails the test")]

#[path = "../common/isolate.rs"]
mod isolate;

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

const MIRROR: &str = "https://mirror.corp.invalid/simple";

/// Where `deps-cli` learns that the operator routes packages to [`MIRROR`].
#[derive(Clone, Copy, Debug)]
enum Setting {
    Variable(&'static str),
    PipConfigFile,
}

/// zzcorp bound to a private index the manifest declares.
const DEFAULT_PRIVATE: &str =
    "[[tool.uv.index]]\nurl = \"https://private.corp.invalid/simple\"\ndefault = true\n";
const EXPLICIT_PRIVATE: &str = "[[tool.uv.index]]\nname = \"corp\"\nurl = \"https://private.corp.invalid/simple\"\nexplicit = true\n[tool.uv.sources]\nzzcorp = { index = \"corp\" }\n";

struct Project {
    manifest: (&'static str, &'static str),
    lock: (&'static str, &'static str),
}

const UV: Project = Project {
    manifest: (
        "pyproject.toml",
        "[project]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"zzcorp==1.0.0\"]\n",
    ),
    lock: (
        "uv.lock",
        "version = 1\n\n[[package]]\nname = \"zzcorp\"\nversion = \"1.0.0\"\n",
    ),
};

const POETRY: Project = Project {
    manifest: (
        "pyproject.toml",
        "[tool.poetry]\nname = \"app\"\nversion = \"0.1.0\"\n\n[tool.poetry.dependencies]\nzzcorp = \"1.0.0\"\n",
    ),
    lock: (
        "poetry.lock",
        "[[package]]\nname = \"zzcorp\"\nversion = \"1.0.0\"\n",
    ),
};

const PDM: Project = Project {
    manifest: (
        "pyproject.toml",
        "[project]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"zzcorp==1.0.0\"]\n",
    ),
    lock: (
        "pdm.lock",
        "[[package]]\nname = \"zzcorp\"\nversion = \"1.0.0\"\n",
    ),
};

const PIPENV: Project = Project {
    manifest: ("Pipfile", "[packages]\nzzcorp = \"==1.0.0\"\n"),
    lock: (
        "Pipfile.lock",
        r#"{"_meta":{"pipfile-spec":6},"default":{"zzcorp":{"version":"==1.0.0"}},"develop":{}}"#,
    ),
};

fn write(path: &Path, content: &str) {
    std::fs::write(path, content).expect("write");
}

struct Run {
    /// The command lines the fake tools received.
    tools: String,
    report: serde_json::Value,
    lock: String,
    output: String,
}

async fn update(project: &Project, setting: Setting) -> Run {
    let mut server = mockito::Server::new_async().await;
    let mut pages = Vec::new();
    for (path, name) in [
        ("/mirror.corp.invalid/simple/zzcorp/", "zzcorp"),
        ("/mirror.corp.invalid/simple/zzplain/", "zzplain"),
        ("/private.corp.invalid/simple/zzcorp/", "zzcorp"),
    ] {
        let page = format!(
            "<!DOCTYPE html><html><body>\
             <a href=\"../../packages/{name}-1.0.0.tar.gz\">{name}-1.0.0.tar.gz</a>\
             <a href=\"../../packages/{name}-2.0.0.tar.gz\">{name}-2.0.0.tar.gz</a>\
             </body></html>"
        );
        let mock = server
            .mock("GET", path)
            .with_header("content-type", "text/html")
            .with_body(page)
            .create_async()
            .await;
        pages.push(mock);
    }

    let dir = tempfile::tempdir().expect("temp dir");
    let root = dir.path().canonicalize().expect("canonical");
    let (work, home, bin) = (root.join("project"), root.join("home"), root.join("bin"));
    for created in [&work, &home, &bin] {
        std::fs::create_dir_all(created).expect("dir");
    }
    let (manifest, manifest_text) = project.manifest;
    let (lock, lock_text) = project.lock;
    write(&work.join(manifest), manifest_text);
    write(&work.join(lock), lock_text);
    let calls = root.join("calls.log");
    for tool in ["uv", "poetry", "pdm", "pipenv"] {
        let path = bin.join(tool);
        write(
            &path,
            &format!(
                "#!/bin/sh\nprintf '{tool} %s\\n' \"$*\" >> '{}'\n",
                calls.display()
            ),
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }
    let search_path = std::env::join_paths(std::iter::once(bin).chain(std::env::split_paths(
        &std::env::var_os("PATH").unwrap_or_default(),
    )))
    .expect("PATH");

    let mut command = isolate::deps_cli::<tokio::process::Command>();
    for (name, _) in std::env::vars_os() {
        let upper = name.to_string_lossy().to_ascii_uppercase();
        if [
            "PIP_",
            "PIPENV_",
            "UV_",
            "PDM_",
            "XDG_CONFIG",
            "VIRTUAL_ENV",
            "CONDA_",
        ]
        .iter()
        .any(|prefix| upper.starts_with(prefix))
        {
            command.env_remove(name);
        }
    }
    command
        .args(["update", "--format", "json", "--lockfile", "regenerate"])
        .args(["--cache-persistence", "memory", "--cooldown", "0", manifest])
        .current_dir(&work)
        .env("HOME", &home)
        .env("PATH", search_path)
        .env("HTTPS_PROXY", "http://127.0.0.1:9")
        .env("NO_PROXY", "127.0.0.1")
        .env_remove("no_proxy")
        .env_remove("DEPS_OSV_BASE_URL")
        .env("DEPS_CLI_TEST_HTTP_MIRROR", server.url());
    match setting {
        Setting::Variable(name) => {
            command.env(name, MIRROR);
        }
        Setting::PipConfigFile => {
            let config = home.join(".config/pip");
            std::fs::create_dir_all(&config).expect("dir");
            write(
                &config.join("pip.conf"),
                &format!("[global]\nindex-url = {MIRROR}\n"),
            );
        }
    }
    let output = command.output().await.expect("run deps-cli");
    drop(pages);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let all = format!("{stdout}\n{}", String::from_utf8_lossy(&output.stderr));

    Run {
        tools: std::fs::read_to_string(&calls).unwrap_or_default(),
        report: serde_json::from_str(&stdout).unwrap_or_else(|error| panic!("{error}\n{all}")),
        lock: std::fs::read_to_string(work.join(lock)).expect("lock"),
        output: all,
    }
}

fn assert_refused(run: &Run, project: &Project, setting: Setting) {
    let context = format!("{setting:?} {}: {}", project.lock.0, run.output);
    assert!(run.tools.is_empty(), "a tool ran: {}\n{context}", run.tools);
    assert_eq!(run.report["lockfile"]["status"], "unsupported", "{context}");
    assert_eq!(
        run.report["lockfile"]["reason"], "operator-index",
        "{context}"
    );
    assert_eq!(run.lock, project.lock.1, "{context}");
}

/// A uv project of `dependencies`, with `tables` declaring where zzcorp comes from.
fn uv_project(dependencies: &str, tables: &str) -> Project {
    Project {
        manifest: (
            "pyproject.toml",
            format!(
                "[project]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [{dependencies}]\n{tables}"
            )
            .leak(),
        ),
        lock: UV.lock,
    }
}

#[tokio::test]
async fn test_update_never_runs_a_lock_tool_for_an_operator_index_package() {
    for project in [UV, POETRY, PDM, PIPENV] {
        for setting in [
            Setting::Variable("PIP_INDEX_URL"),
            Setting::Variable("UV_INDEX_URL"),
            Setting::PipConfigFile,
        ] {
            assert_refused(&update(&project, setting).await, &project, setting);
        }
    }
}

#[tokio::test]
async fn test_update_locks_a_package_from_an_index_the_manifest_declares() {
    for tables in [DEFAULT_PRIVATE, EXPLICIT_PRIVATE] {
        for variable in ["PIP_INDEX_URL", "UV_INDEX_URL", "PIP_EXTRA_INDEX_URL"] {
            let project = uv_project("\"zzcorp==1.0.0\"", tables);

            let run = update(&project, Setting::Variable(variable)).await;

            assert!(
                run.tools.contains("--upgrade-package zzcorp==2.0.0"),
                "{variable} {tables}: {}",
                run.output
            );
        }
    }
}

#[tokio::test]
async fn test_update_locks_when_the_operator_index_package_is_not_updated() {
    let project = uv_project("\"zzcorp==1.0.0\", \"zzplain==2.0.0\"", EXPLICIT_PRIVATE);

    let run = update(&project, Setting::Variable("PIP_INDEX_URL")).await;

    assert!(
        run.tools.contains("--upgrade-package zzcorp==2.0.0"),
        "{}",
        run.output
    );
}

#[tokio::test]
async fn test_update_refuses_the_lock_when_one_update_is_from_the_operator_index() {
    let project = uv_project("\"zzcorp==1.0.0\", \"zzplain==1.0.0\"", EXPLICIT_PRIVATE);
    let setting = Setting::Variable("PIP_INDEX_URL");

    assert_refused(&update(&project, setting).await, &project, setting);
}

#[tokio::test]
async fn test_update_with_nothing_applied_reports_no_lock_work() {
    let project = uv_project("\"zzplain==2.0.0\"", "");

    let run = update(&project, Setting::Variable("PIP_INDEX_URL")).await;

    assert!(run.tools.is_empty(), "{}", run.output);
    assert_eq!(
        run.report["lockfile"]["status"], "not-applicable",
        "{}",
        run.output
    );
    assert_eq!(
        run.report["lockfile"]["reason"], "nothing-applied",
        "{}",
        run.output
    );
}
