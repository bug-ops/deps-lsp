//! Acceptance tests (tester-owned) for #2582, #2584, #2587, #2634 and #2643 through `deps-cli`.
//! Every upstream is one mock behind `DEPS_CLI_TEST_HTTP_MIRROR`.

#![cfg(all(
    feature = "test-util",
    feature = "npm",
    feature = "nuget",
    feature = "gradle",
    feature = "cargo"
))]
#![expect(clippy::expect_used, reason = "test code")]
#![expect(clippy::indexing_slicing, reason = "a failed index fails the test")]

#[path = "../common/isolate.rs"]
mod isolate;

use mockito::{Matcher, ServerGuard};

const ADVISORY: &str = "GHSA-batch-0000-0001";

struct Run {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Run {
    fn all(&self) -> String {
        format!("{}\n{}", self.stdout, self.stderr)
    }

    fn findings(&self) -> Vec<serde_json::Value> {
        let report: serde_json::Value = serde_json::from_str(&self.stdout)
            .unwrap_or_else(|error| panic!("{error}\n{}", self.all()));
        report["findings"].as_array().expect("findings").clone()
    }

    fn outdated(&self) -> Vec<String> {
        self.findings()
            .iter()
            .filter(|finding| finding["category"] == "outdated")
            .map(|finding| finding["message"].as_str().expect("message").to_string())
            .collect()
    }
}

/// Runs `deps-cli` over `files`, the mirror at `mirror` standing in for every host.
async fn run(mirror: &str, files: &[(&str, &str)], args: &[&str]) -> Run {
    let dir = tempfile::tempdir().expect("temp dir");
    let (project, home) = (dir.path().join("project"), dir.path().join("home"));
    std::fs::create_dir_all(&home).expect("home");
    std::fs::create_dir_all(&project).expect("project");
    // The fixture must not look like it lives in the temporary directory, which Gradle
    // project discovery treats differently.
    let tmp = home.join("tmp");
    std::fs::create_dir_all(&tmp).expect("tmp");
    for (path, content) in files {
        let path = project.join(path);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
        std::fs::write(path, content).expect("write");
    }
    let output = isolate::deps_cli::<tokio::process::Command>()
        .args(args)
        .current_dir(&project)
        .env("TMPDIR", &tmp)
        .env("TEMP", &tmp)
        .env("TMP", &tmp)
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("APPDATA", home.join("AppData"))
        .env("GRADLE_USER_HOME", home.join(".gradle"))
        .env("HTTPS_PROXY", "http://127.0.0.1:9")
        .env("NO_PROXY", "127.0.0.1")
        .env_remove("DEPS_OSV_BASE_URL")
        .env("DEPS_CLI_TEST_HTTP_MIRROR", mirror)
        .output()
        .await
        .expect("run deps-cli");
    Run {
        code: output.status.code(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

const CHECK: [&str; 6] = [
    "check",
    "--format",
    "json",
    "--cache-persistence",
    "memory",
    ".",
];

async fn get(server: &mut ServerGuard, path: &str, body: impl Into<Vec<u8>>) {
    server
        .mock("GET", path)
        .with_body(body.into())
        .expect_at_least(0)
        .create_async()
        .await;
}

#[tokio::test]
async fn check_unrecognised_requirement_is_not_reported_as_outdated() {
    let mut server = mockito::Server::new_async().await;
    for name in ["widget", "gadget"] {
        server
            .mock(
                "GET",
                Matcher::Regex(format!(r"^/registry\.npmjs\.org/{name}(\?.*)?$")),
            )
            .with_body(r#"{"dist-tags":{"latest":"2.0.0"},"versions":{"1.0.0":{},"2.0.0":{}}}"#)
            .create_async()
            .await;
    }
    get(&mut server, "/nothing", "").await;

    let mut failures = Vec::new();
    for requirement in ["=>1.0.0", "(foo)"] {
        let manifest =
            format!(r#"{{"dependencies":{{"widget":"{requirement}","gadget":"^1.0.0"}}}}"#);
        let run = run(&server.url(), &[("package.json", &manifest)], &CHECK).await;
        let outdated: Vec<serde_json::Value> = run
            .findings()
            .into_iter()
            .filter(|finding| finding["category"] == "outdated")
            .collect();
        assert!(
            outdated.iter().any(|f| f["dependency_name"] == "gadget"),
            "control: {}",
            run.all()
        );
        if outdated.iter().any(|f| f["dependency_name"] == "widget") {
            failures.push(requirement);
        }
    }
    assert!(failures.is_empty(), "reported as outdated: {failures:?}");
}

#[tokio::test]
async fn help_of_every_subcommand_holds_no_rustdoc_syntax() {
    let top = run("http://127.0.0.1:9", &[], &["--help"]).await;
    let commands: Vec<String> = top
        .stdout
        .lines()
        .skip_while(|line| !line.starts_with("Commands:"))
        .skip(1)
        .take_while(|line| !line.trim().is_empty())
        .filter_map(|line| line.split_whitespace().next())
        .filter(|name| *name != "help")
        .map(str::to_string)
        .collect();
    assert!(commands.len() >= 2, "{}", top.stdout);

    let mut offenders = Vec::new();
    for command in &commands {
        for flag in ["-h", "--help"] {
            let help = run("http://127.0.0.1:9", &[], &[command, flag]).await;
            assert_eq!(help.code, Some(0), "{}", help.all());
            for line in help.stdout.lines() {
                if ["crate::", "[`", "`]", "Self::", "super::"]
                    .iter()
                    .any(|marker| line.contains(marker))
                {
                    offenders.push(format!("{command} {flag}: {}", line.trim()));
                }
            }
        }
    }
    assert!(offenders.is_empty(), "{}", offenders.join("\n"));
}

/// Answers each OSV query of a batch with `answer(version)`.
async fn osv_batch(server: &mut ServerGuard, answer: fn(&str) -> serde_json::Value) {
    server
        .mock("POST", "/api.osv.dev/v1/querybatch")
        .with_body_from_request(move |request| {
            let body: serde_json::Value =
                serde_json::from_slice(request.body().expect("body")).expect("batch");
            let results: Vec<serde_json::Value> = body["queries"]
                .as_array()
                .expect("queries")
                .iter()
                .map(|query| answer(query["version"].as_str().unwrap_or_default()))
                .collect();
            serde_json::json!({ "results": results })
                .to_string()
                .into_bytes()
        })
        .expect_at_least(0)
        .create_async()
        .await;
}

#[tokio::test]
async fn update_security_only_property_declared_nuget_version_is_skipped_as_not_literal() {
    let mut server = mockito::Server::new_async().await;
    get(
        &mut server,
        "/api.nuget.org/v3/index.json",
        r#"{"version":"3.0.0","resources":[{"@id":"https://api.nuget.org/v3-flatcontainer/","@type":"PackageBaseAddress/3.0.0"},{"@id":"https://api.nuget.org/v3/registration/","@type":"RegistrationsBaseUrl/3.6.0"}]}"#,
    )
    .await;
    get(
        &mut server,
        "/api.nuget.org/v3-flatcontainer/newtonsoft.json/index.json",
        r#"{"versions":["12.0.1","13.0.1"]}"#,
    )
    .await;
    get(
        &mut server,
        "/api.nuget.org/v3/registration/newtonsoft.json/index.json",
        r#"{"items":[{"lower":"12.0.1","upper":"13.0.1","items":[{"catalogEntry":{"version":"12.0.1","listed":true}},{"catalogEntry":{"version":"13.0.1","listed":true}}]}]}"#,
    )
    .await;
    osv_batch(&mut server, |version| {
        if version == "12.0.1" {
            serde_json::json!({"vulns": [{"id": ADVISORY, "modified": "2026-01-01T00:00:00Z"}]})
        } else {
            serde_json::json!({"vulns": []})
        }
    })
    .await;
    get(
        &mut server,
        &format!("/api.osv.dev/v1/vulns/{ADVISORY}"),
        format!(
            r#"{{"id":"{ADVISORY}","modified":"2026-01-01T00:00:00Z","summary":"s",
            "affected":[{{"package":{{"name":"Newtonsoft.Json","ecosystem":"NuGet"}},
            "ranges":[{{"type":"ECOSYSTEM","events":[{{"introduced":"0"}},{{"fixed":"13.0.1"}}]}}]}}]}}"#
        ),
    )
    .await;

    let run = run(
        &server.url(),
        &[
            (
                "App.csproj",
                r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework><NjVersion>12.0.1</NjVersion></PropertyGroup><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="$(NjVersion)" /></ItemGroup></Project>"#,
            ),
            (
                "packages.lock.json",
                r#"{"version":1,"dependencies":{"net8.0":{"Newtonsoft.Json":{"type":"Direct","requested":"[12.0.1, )","resolved":"12.0.1"}}}}"#,
            ),
        ],
        &[
            "update",
            "--security-only",
            "--dry-run",
            "--cache-persistence",
            "memory",
            "App.csproj",
        ],
    )
    .await;

    assert!(
        run.stdout.contains("[skipped] Newtonsoft.Json")
            && run.stdout.contains("not a plain literal"),
        "{}",
        run.all()
    );
    assert!(
        !run.all().contains("--lockfile regenerate"),
        "{}",
        run.all()
    );
}

/// Two locked versions: one answer is cut short for good, the query of the other one fails. The failed query must not be hidden behind the truncation.
#[tokio::test]
async fn update_security_only_failed_query_of_any_locked_version_fails_the_run() {
    let mut server = mockito::Server::new_async().await;
    get(
        &mut server,
        "/index.crates.io/wi/dg/widget",
        [
            r#"{"name":"widget","vers":"1.0.0","yanked":false,"features":{},"deps":[]}"#,
            r#"{"name":"widget","vers":"1.5.0","yanked":false,"features":{},"deps":[]}"#,
            r#"{"name":"widget","vers":"2.0.0","yanked":false,"features":{},"deps":[]}"#,
        ]
        .join("\n"),
    )
    .await;
    osv_batch(
        &mut server,
        |_| serde_json::json!({"vulns": [], "next_page_token": "more"}),
    )
    .await;
    // The single requery: one version stays cut short, the other one's request fails.
    server
        .mock("POST", "/api.osv.dev/v1/query")
        .match_body(Matcher::Regex(r#""version":"1\.5\.0""#.into()))
        .with_body(r#"{"vulns":[],"next_page_token":"more"}"#)
        .expect_at_least(1)
        .create_async()
        .await;
    server
        .mock("POST", "/api.osv.dev/v1/query")
        .match_body(Matcher::Regex(r#""version":"1\.0\.0""#.into()))
        .with_status(500)
        .expect_at_least(1)
        .create_async()
        .await;

    let lock = "version = 3\n\n[[package]]\nname = \"p\"\nversion = \"0.1.0\"\n\n\
        [[package]]\nname = \"widget\"\nversion = \"1.0.0\"\n\
        source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n\
        [[package]]\nname = \"widget\"\nversion = \"1.5.0\"\n\
        source = \"registry+https://github.com/rust-lang/crates.io-index\"\n";
    let run = run(
        &server.url(),
        &[
            (
                "Cargo.toml",
                "[package]\nname = \"p\"\nversion = \"0.1.0\"\n\n[dependencies]\nwidget = \">=1.0.0\"\n",
            ),
            ("Cargo.lock", lock),
        ],
        &[
            "update",
            "--security-only",
            "--dry-run",
            "--cache-persistence",
            "memory",
            "Cargo.toml",
        ],
    )
    .await;

    assert_eq!(run.code, Some(2), "{}", run.all());
    assert!(
        run.stderr
            .contains("OSV.dev scan did not complete for widget"),
        "{}",
        run.all()
    );
}

const CATALOG: &str =
    "[libraries]\nguava = { module = \"com.google.guava:guava\", version = \"20.0\" }\n";

async fn guava_mirror(server: &mut ServerGuard) {
    let metadata = "<metadata><versioning><latest>33.0.0</latest><release>33.0.0</release>\
        <versions><version>20.0</version><version>33.0.0</version></versions></versioning></metadata>";
    get(
        server,
        "/repo1.maven.org/maven2/com/google/guava/guava/maven-metadata.xml",
        metadata,
    )
    .await;
}

#[tokio::test]
async fn check_gradle_catalog_without_settings_uses_the_build_script_repositories() {
    let mut server = mockito::Server::new_async().await;
    guava_mirror(&mut server).await;
    osv_batch(&mut server, |_| serde_json::json!({"vulns": []})).await;
    let args = [
        "check",
        "--format",
        "json",
        "--cache-persistence",
        "memory",
        "p/gradle/libs.versions.toml",
    ];

    for (script, name) in [
        ("repositories { mavenCentral() }\n", "build.gradle"),
        ("repositories { mavenCentral() }\n", "build.gradle.kts"),
    ] {
        let run = run(
            &server.url(),
            &[
                ("p/gradle/libs.versions.toml", CATALOG),
                (&format!("p/{name}"), script),
            ],
            &args,
        )
        .await;
        assert!(
            run.outdated().iter().any(|m| m.contains("33.0.0"))
                && !run.all().contains("cannot be queried"),
            "{name}: {}",
            run.all()
        );
    }

    let private = "repositories { maven { url = \"https://maven.corp.invalid/m2\" } }\n";
    let run = run(
        &server.url(),
        &[
            ("p/gradle/libs.versions.toml", CATALOG),
            ("p/build.gradle", private),
        ],
        &args,
    )
    .await;
    assert!(run.outdated().is_empty(), "private only: {}", run.all());
}
