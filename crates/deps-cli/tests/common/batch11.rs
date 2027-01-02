//! Harness (tester-owned) for the batch 11 acceptance tests: a spawned `deps-cli` whose every
//! upstream is one mock behind `DEPS_CLI_TEST_HTTP_MIRROR`.
//!
//! Included with `#[path = "../common/batch11.rs"] mod batch11;`.

#![expect(clippy::expect_used, reason = "test code")]
#![expect(dead_code, reason = "each including file uses a part of the harness")]

#[path = "isolate.rs"]
mod isolate;

use std::path::Path;

use mockito::{Matcher, Mock, ServerGuard};

/// Every host of a public registry or advisory service.
pub(crate) const PUBLIC_HOSTS: &str = r"^/(pypi\.org|files\.pythonhosted\.org|pub\.dev|repo\.packagist\.org|packagist\.org|rubygems\.org|index\.rubygems\.org|repo1\.maven\.org|repo\.maven\.apache\.org|search\.maven\.org|dl\.google\.com|plugins\.gradle\.org|api\.osv\.dev|api\.deps\.dev)/";

const ROUTING_PREFIXES: [&str; 14] = [
    "PIP_",
    "PIPENV_",
    "UV_",
    "PDM_",
    "XDG_CONFIG",
    "VIRTUAL_ENV",
    "CONDA_",
    "BUNDLE_",
    "COMPOSER",
    "PUB_",
    "MAVEN",
    "GRADLE",
    "HATCH_",
    "NUGET",
];

pub(crate) struct Run {
    pub(crate) code: Option<i32>,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
}

impl Run {
    pub(crate) fn all(&self) -> String {
        format!("{}\n{}", self.stdout, self.stderr)
    }

    /// The messages of the `check --format json` findings of `category`.
    pub(crate) fn findings(&self, category: &str) -> Vec<String> {
        let report: serde_json::Value = serde_json::from_str(&self.stdout)
            .unwrap_or_else(|error| panic!("{error}\n{}", self.all()));
        report
            .get("findings")
            .and_then(serde_json::Value::as_array)
            .expect("findings")
            .iter()
            .filter(|finding| finding.get("category").is_some_and(|c| c == category))
            .map(|finding| finding.to_string())
            .collect()
    }

    /// The `update` output lines about `name`.
    pub(crate) fn lines_about(&self, name: &str) -> String {
        self.stdout
            .lines()
            .filter(|line| line.contains(name))
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// A project directory beside a home directory, both empty at the start.
pub(crate) struct Sandbox {
    dir: tempfile::TempDir,
}

impl Sandbox {
    pub(crate) fn new() -> Self {
        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::create_dir_all(dir.path().join("project")).expect("project");
        std::fs::create_dir_all(dir.path().join("home")).expect("home");
        Self { dir }
    }

    pub(crate) fn root(&self) -> std::path::PathBuf {
        self.dir.path().to_path_buf()
    }

    pub(crate) fn path(&self, rel: &str) -> std::path::PathBuf {
        self.dir.path().join(rel)
    }

    /// Writes `rel`, which starts with `project/`, `home/` or another directory of the sandbox.
    pub(crate) fn write(&self, rel: &str, content: &str) -> &Self {
        write(&self.path(rel), content);
        self
    }

    pub(crate) fn read(&self, rel: &str) -> String {
        std::fs::read_to_string(self.path(rel)).expect("read")
    }

    /// Runs `deps-cli` with `args` in `project/`. `{root}` in an environment value stands for
    /// the sandbox.
    pub(crate) async fn run(&self, mirror: &str, args: &[&str], envs: &[(&str, &str)]) -> Run {
        let root = self.root().display().to_string();
        let placeholder = concat!("{", "root}");
        let home = self.path("home");
        let mut command = isolate::deps_cli::<tokio::process::Command>();
        for (name, _) in std::env::vars_os() {
            let upper = name.to_string_lossy().to_ascii_uppercase();
            if ROUTING_PREFIXES.iter().any(|p| upper.starts_with(p)) {
                command.env_remove(name);
            }
        }
        command
            .args(args)
            .current_dir(self.path("project"))
            .env("HOME", &home)
            .env("USERPROFILE", &home)
            .env("APPDATA", home.join("AppData"))
            .env("LOCALAPPDATA", home.join("LocalAppData"))
            .env("HTTPS_PROXY", "http://127.0.0.1:9")
            .env("NO_PROXY", "127.0.0.1")
            .env_remove("no_proxy")
            .env_remove("DEPS_OSV_BASE_URL")
            .env("DEPS_CLI_TEST_HTTP_MIRROR", mirror);
        for (name, value) in envs {
            command.env(name, value.replace(placeholder, &root));
        }
        let output = command.output().await.expect("run deps-cli");
        Run {
            code: output.status.code(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        }
    }

    /// `check --format json` over the project.
    pub(crate) async fn check(&self, mirror: &str, envs: &[(&str, &str)]) -> Run {
        self.run(
            mirror,
            &[
                "check",
                "--format",
                "json",
                "--cache-persistence",
                "memory",
                ".",
            ],
            envs,
        )
        .await
    }

    /// `update` of `manifest`.
    pub(crate) async fn update(&self, mirror: &str, manifest: &str, flags: &[&str]) -> Run {
        let mut args = vec!["update", "--cache-persistence", "memory"];
        args.extend_from_slice(flags);
        args.push(manifest);
        self.run(mirror, &args, &[]).await
    }
}

pub(crate) fn write(path: &Path, content: &str) {
    std::fs::create_dir_all(path.parent().expect("parent")).expect("dirs");
    std::fs::write(path, content).expect("write");
}

/// Serves `body` for `GET` of exactly `path`, query ignored.
pub(crate) async fn serve(server: &mut ServerGuard, path: &str, body: &str) -> Mock {
    server
        .mock("GET", path)
        .match_query(Matcher::Any)
        .with_body(body)
        .expect_at_least(0)
        .create_async()
        .await
}

/// No public host may be asked anything.
pub(crate) async fn forbid_public(server: &mut ServerGuard) -> Vec<Mock> {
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

pub(crate) async fn assert_all(mocks: &[Mock]) {
    for mock in mocks {
        mock.assert_async().await;
    }
}

/// An OSV mock holding one advisory for `package`, fixed in `fixed`, which covers exactly the
/// versions `vulnerable` accepts.
pub(crate) async fn osv(
    server: &mut ServerGuard,
    ecosystem: &str,
    package: &str,
    fixed: &str,
    vulnerable: fn(&str) -> bool,
) {
    server
        .mock("POST", "/api.osv.dev/v1/querybatch")
        .with_body_from_request(move |request| {
            let body: serde_json::Value =
                serde_json::from_slice(request.body().expect("body")).expect("batch");
            let results: Vec<serde_json::Value> = body
                .get("queries")
                .and_then(serde_json::Value::as_array)
                .expect("queries")
                .iter()
                .map(|query| {
                    let version = query.get("version").and_then(serde_json::Value::as_str);
                    if version.is_some_and(vulnerable) {
                        serde_json::json!({"vulns": [
                            {"id": ADVISORY, "modified": "2026-01-01T00:00:00Z"}
                        ]})
                    } else {
                        serde_json::json!({})
                    }
                })
                .collect();
            serde_json::json!({ "results": results })
                .to_string()
                .into_bytes()
        })
        .expect_at_least(0)
        .create_async()
        .await;
    serve(
        server,
        &format!("/api.osv.dev/v1/vulns/{ADVISORY}"),
        &format!(
            r#"{{"id":"{ADVISORY}","modified":"2026-01-01T00:00:00Z","summary":"s",
            "affected":[{{"package":{{"name":"{package}","ecosystem":"{ecosystem}"}},
            "ranges":[{{"type":"ECOSYSTEM","events":[{{"introduced":"0"}},{{"fixed":"{fixed}"}}]}}]}}]}}"#
        ),
    )
    .await;
}

pub(crate) const ADVISORY: &str = "GHSA-bbbb-1111-1111";

/// nuget.org serving `versions` of `Newtonsoft.Json`, all listed.
pub(crate) async fn nuget_org(server: &mut ServerGuard, versions: &[&str]) {
    serve(
        server,
        "/api.nuget.org/v3/index.json",
        r#"{"version":"3.0.0","resources":[{"@id":"https://api.nuget.org/v3-flatcontainer/","@type":"PackageBaseAddress/3.0.0"},{"@id":"https://api.nuget.org/v3/registration/","@type":"RegistrationsBaseUrl/3.6.0"}]}"#,
    )
    .await;
    let list = serde_json::to_string(versions).expect("versions");
    serve(
        server,
        "/api.nuget.org/v3-flatcontainer/newtonsoft.json/index.json",
        &format!(r#"{{"versions":{list}}}"#),
    )
    .await;
    let entries = versions
        .iter()
        .map(|v| format!(r#"{{"catalogEntry":{{"version":"{v}","listed":true}}}}"#))
        .collect::<Vec<_>>()
        .join(",");
    serve(
        server,
        "/api.nuget.org/v3/registration/newtonsoft.json/index.json",
        &format!(
            r#"{{"items":[{{"lower":"{}","upper":"{}","items":[{entries}]}}]}}"#,
            versions.first().expect("first"),
            versions.last().expect("last"),
        ),
    )
    .await;
}

/// `maven-metadata.xml` of `versions` whose release is `release`.
pub(crate) fn metadata(versions: &[&str], release: &str) -> String {
    let list = versions.iter().fold(String::new(), |list, v| {
        list + "<version>" + v + "</version>"
    });
    format!(
        "<metadata><versioning><latest>{release}</latest><release>{release}</release>\
         <versions>{list}</versions></versioning></metadata>"
    )
}
