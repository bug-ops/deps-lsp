//! `deps-cli update --security-only` must not report success when the OSV scan did not complete
//! (#2564), nor write a fix over a Maven property reference (#2566).
//!
//! One `mockito` server stands in for Maven Central, the crates.io index and OSV.dev
//! (`DEPS_CLI_TEST_HTTP_MIRROR`, feature `test-util`); without its OSV routes every OSV query
//! fails.

#![cfg(all(feature = "maven", feature = "test-util"))]
#![expect(clippy::expect_used, reason = "test code")]

#[path = "../common/isolate.rs"]
mod isolate;

use std::process::Output;

const METADATA: &str = "<metadata><versioning><latest>2.0.0</latest><release>2.0.0</release>\
     <versions><version>1.0.0</version><version>2.0.0</version></versions></versioning></metadata>";

const ADVISORY: &str = "GHSA-2566-2566-2566";

/// What OSV answers: an outage, or `com.example:widget` vulnerable at 1.0.0 and fixed in 2.0.0.
#[derive(Clone, Copy)]
enum Osv {
    Down,
    Advisory,
}

fn pom(properties: &str, version: &str) -> String {
    format!(
        "<project><modelVersion>4.0.0</modelVersion><groupId>g</groupId><artifactId>p</artifactId>\
         <version>1</version>{properties}<dependencies><dependency><groupId>com.example</groupId>\
         <artifactId>widget</artifactId><version>{version}</version></dependency></dependencies>\
         </project>\n"
    )
}

/// Maven Central's version list of `com.example:{artifact}`.
async fn metadata_mock(mirror: &mut mockito::ServerGuard, artifact: &str) -> mockito::Mock {
    let path = format!("/repo1.maven.org/maven2/com/example/{artifact}/maven-metadata.xml");
    mirror
        .mock("GET", path.as_str())
        .with_body(METADATA)
        .create_async()
        .await
}

/// The record of [`ADVISORY`]: `com.example:widget` fixed in 2.0.0.
async fn advisory_record(mirror: &mut mockito::ServerGuard) -> Vec<mockito::Mock> {
    let record = mirror
        .mock("GET", format!("/api.osv.dev/v1/vulns/{ADVISORY}").as_str())
        .with_body(format!(
            r#"{{"id":"{ADVISORY}","modified":"2026-01-01T00:00:00Z","summary":"s",
            "affected":[{{"package":{{"name":"com.example:widget","ecosystem":"Maven"}},
            "ranges":[{{"type":"ECOSYSTEM","events":[{{"introduced":"0"}},{{"fixed":"2.0.0"}}]}}]}}]}}"#
        ))
        .create_async()
        .await;
    vec![record]
}

/// The OSV routes of an advisory that affects only the declared 1.0.0, so the target is clean.
async fn advisory_mocks(mirror: &mut mockito::ServerGuard) -> Vec<mockito::Mock> {
    let batch = mirror
        .mock("POST", "/api.osv.dev/v1/querybatch")
        .with_body_from_request(|request| {
            let vulnerable = request
                .utf8_lossy_body()
                .is_ok_and(|body| body.contains("\"version\":\"1.0.0\""));
            let vulns = if vulnerable {
                format!(r#"{{"id":"{ADVISORY}","modified":"2026-01-01T00:00:00Z"}}"#)
            } else {
                String::new()
            };
            format!(r#"{{"results":[{{"vulns":[{vulns}]}}]}}"#).into_bytes()
        })
        .create_async()
        .await;
    let mut mocks = advisory_record(mirror).await;
    mocks.push(batch);
    mocks
}

/// Runs `update --security-only` on the `pom.xml` text `manifest`, returning the output and the
/// manifest after it.
async fn update(manifest: &str, osv: Osv, extra: &[&str]) -> (Output, String) {
    update_project(("pom.xml", manifest), &[], osv, extra).await
}

/// [`update`] for any manifest, next to the `other` files of its project.
async fn update_project(
    (name, manifest): (&str, &str),
    other: &[(&str, &str)],
    osv: Osv,
    extra: &[&str],
) -> (Output, String) {
    let mut mirror = mockito::Server::new_async().await;
    let _metadata = metadata_mock(&mut mirror, "widget").await;
    let _index = mirror
        .mock("GET", "/index.crates.io/wi/dg/widget")
        .with_body(r#"{"name":"widget","vers":"1.0.0","yanked":false,"features":{},"deps":[]}"#)
        .create_async()
        .await;
    let _osv_mocks = match osv {
        Osv::Down => Vec::new(),
        Osv::Advisory => advisory_mocks(&mut mirror).await,
    };

    let dir = tempfile::tempdir().expect("temp dir");
    let path = dir.path().join(name);
    std::fs::write(&path, manifest).expect("manifest");
    for (file, content) in other {
        std::fs::write(dir.path().join(file), content).expect("project file");
    }

    let output = run_cli(dir.path(), name, &mirror.url(), extra).await;
    let after = std::fs::read_to_string(&path).expect("manifest");
    (output, after)
}

/// Runs `update --security-only` on `manifest` under `dir`, everything mirrored to `mirror`.
async fn run_cli(dir: &std::path::Path, manifest: &str, mirror: &str, extra: &[&str]) -> Output {
    isolate::deps_cli::<tokio::process::Command>()
        .args(["update", "--security-only", "--cache-persistence", "memory"])
        .args(extra)
        .arg(manifest)
        .current_dir(dir)
        .env("DEPS_CLI_TEST_HTTP_MIRROR", mirror)
        .env_remove("DEPS_OSV_BASE_URL")
        .env_remove("GITHUB_TOKEN")
        .output()
        .await
        .expect("run deps-cli")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[tokio::test]
async fn a_failed_osv_scan_is_an_error_not_an_empty_plan() {
    let manifest = pom("", "1.0.0");

    for extra in [&[][..], &["--dry-run", "--package", "com.example:widget"]] {
        let (output, after) = update(&manifest, Osv::Down, extra).await;

        let (stdout, stderr) = (text(&output.stdout), text(&output.stderr));
        assert_eq!(output.status.code(), Some(2), "{stdout}\n{stderr}");
        assert!(!stdout.contains("No eligible updates"), "{stdout}");
        assert!(
            stderr.contains("OSV.dev scan did not complete for com.example:widget"),
            "{stderr}"
        );
        assert_eq!(after, manifest);
    }
}

#[tokio::test]
async fn a_property_reference_is_not_replaced_with_a_literal() {
    let manifest = pom(
        "<properties><widget.version>1.0.0</widget.version></properties>",
        "${widget.version}",
    );

    let (output, after) = update(&manifest, Osv::Advisory, &[]).await;

    let (stdout, stderr) = (text(&output.stdout), text(&output.stderr));
    assert_eq!(after, manifest, "{stdout}\n{stderr}");
    assert_eq!(output.status.code(), Some(1), "{stdout}\n{stderr}");
    assert!(
        stdout.contains("[skipped] com.example:widget") && stdout.contains("not a plain literal"),
        "{stdout}"
    );
}

#[tokio::test]
async fn a_literal_version_is_still_fixed() {
    let (output, after) = update(&pom("", "1.0.0"), Osv::Advisory, &[]).await;

    let (stdout, stderr) = (text(&output.stdout), text(&output.stderr));
    assert_eq!(output.status.code(), Some(0), "{stdout}\n{stderr}");
    assert_eq!(after, pom("", "2.0.0"), "{stdout}");
    assert!(!stderr.contains("not checked"), "{stderr}");
}

#[cfg(feature = "cargo")]
#[tokio::test]
async fn a_coverage_gap_is_named_without_failing_the_run() {
    let manifest =
        "[package]\nname = \"p\"\nversion = \"0.1.0\"\n\n[dependencies]\nwidget = \"1.0.0\"\n";
    // The lock file does not list `widget`, so no version of it can be scanned.
    let lock = "version = 3\n\n[[package]]\nname = \"p\"\nversion = \"0.1.0\"\n";

    let (output, after) = update_project(
        ("Cargo.toml", manifest),
        &[("Cargo.lock", lock)],
        Osv::Advisory,
        &[],
    )
    .await;

    let (stdout, stderr) = (text(&output.stdout), text(&output.stderr));
    assert_eq!(output.status.code(), Some(0), "{stdout}\n{stderr}");
    assert!(
        stderr.contains("notice: vulnerability data not checked for widget in Cargo.toml"),
        "{stderr}"
    );
    assert_eq!(after, manifest);
}

/// A repository that does not exist (or is private) never gets a confirmed name, so no retry
/// clears its skip: it must not block the fixes of the other dependencies.
#[cfg(feature = "github-actions")]
#[tokio::test]
async fn a_missing_action_repository_is_named_without_blocking_other_fixes() {
    let workflow = "jobs:\n  b:\n    steps:\n      - uses: private/action@v1.0.0\n      \
                    - uses: actions/checkout@v1.0.0\n";
    let tags: Vec<String> = [("v1.0.0", 'a'), ("v2.0.0", 'b')]
        .iter()
        .map(|(tag, c)| {
            let sha = c.to_string().repeat(40);
            format!(
                r#"{{"name":"{tag}","commit":{{"sha":"{sha}","url":"https://api.github.com/repos/actions/checkout/commits/{sha}"}}}}"#
            )
        })
        .collect();
    let mut mirror = mockito::Server::new_async().await;
    let _tags = mirror
        .mock("GET", "/api.github.com/repos/actions/checkout/tags")
        .match_query(mockito::Matcher::Any)
        .with_body(format!("[{}]", tags.join(",")))
        .create_async()
        .await;
    let _missing = mirror
        .mock("GET", "/api.github.com/repos/private/action/tags")
        .match_query(mockito::Matcher::Any)
        .with_status(404)
        .create_async()
        .await;
    let _batch = mirror
        .mock("POST", "/api.osv.dev/v1/querybatch")
        .with_body_from_request(|request| {
            let body = request.utf8_lossy_body().expect("batch body").into_owned();
            let queries: serde_json::Value = serde_json::from_str(&body).expect("batch json");
            let results: Vec<_> = queries["queries"]
                .as_array()
                .expect("queries")
                .iter()
                .map(|query| {
                    if query["package"]["name"] == "actions/checkout" {
                        serde_json::json!({"vulns": [{"id": ADVISORY, "modified": "2026-01-01T00:00:00Z"}]})
                    } else {
                        serde_json::json!({})
                    }
                })
                .collect();
            serde_json::json!({ "results": results }).to_string().into_bytes()
        })
        .create_async()
        .await;
    let _record = mirror
        .mock("GET", format!("/api.osv.dev/v1/vulns/{ADVISORY}").as_str())
        .with_body(format!(
            r#"{{"id":"{ADVISORY}","modified":"2026-01-01T00:00:00Z","summary":"s",
            "affected":[{{"package":{{"name":"actions/checkout","ecosystem":"GitHub Actions"}},
            "ranges":[{{"type":"SEMVER","events":[{{"introduced":"1.0.0"}},{{"fixed":"2.0.0"}}]}}]}}]}}"#
        ))
        .create_async()
        .await;
    let dir = tempfile::tempdir().expect("temp dir");
    let path = dir.path().join(".github/workflows/ci.yml");
    std::fs::create_dir_all(path.parent().expect("parent")).expect("workflow dir");
    std::fs::write(&path, workflow).expect("workflow");

    let output = run_cli(dir.path(), ".github/workflows/ci.yml", &mirror.url(), &[]).await;

    let (stdout, stderr) = (text(&output.stdout), text(&output.stderr));
    assert_eq!(output.status.code(), Some(0), "{stdout}\n{stderr}");
    assert!(
        stderr.contains("notice: vulnerability data not checked for private/action"),
        "{stderr}"
    );
    assert_eq!(
        std::fs::read_to_string(&path).expect("workflow"),
        workflow.replace("checkout@v1.0.0", "checkout@v2.0.0"),
        "{stdout}\n{stderr}"
    );
}

#[tokio::test]
async fn a_version_with_character_references_is_not_rewritten() {
    let manifest = pom("", "1&#46;0.0");

    let (output, after) = update(&manifest, Osv::Advisory, &[]).await;

    let (stdout, stderr) = (text(&output.stdout), text(&output.stderr));
    assert_eq!(after, manifest, "{stdout}\n{stderr}");
    assert_eq!(output.status.code(), Some(1), "{stdout}\n{stderr}");
    assert!(
        stdout.contains("[skipped] com.example:widget")
            && stdout.contains("XML character references"),
        "{stdout}"
    );
}

/// Only `com.example:broken` fails: OSV truncates its batch result and the requery errors.
#[tokio::test]
async fn a_failed_query_outside_the_package_filter_does_not_block_the_run() {
    let manifest = pom("", "1.0.0").replace(
        "</dependencies>",
        "<dependency><groupId>com.example</groupId><artifactId>broken</artifactId>\
         <version>1.0.0</version></dependency></dependencies>",
    );
    let mut mirror = mockito::Server::new_async().await;
    let _record = advisory_record(&mut mirror).await;
    let _widget = metadata_mock(&mut mirror, "widget").await;
    let _broken = metadata_mock(&mut mirror, "broken").await;
    let _batch = mirror
            .mock("POST", "/api.osv.dev/v1/querybatch")
            .with_body_from_request(|request| {
                let body = request.utf8_lossy_body().expect("batch body").into_owned();
                let batch: serde_json::Value = serde_json::from_str(&body).expect("batch json");
                let results: Vec<_> = batch["queries"]
                    .as_array()
                    .expect("queries")
                    .iter()
                    .map(|query| {
                        if query["package"]["name"] == "com.example:broken" {
                            serde_json::json!({"next_page_token": "more"})
                        } else if query["version"] == "1.0.0" {
                            serde_json::json!({"vulns": [{"id": ADVISORY, "modified": "2026-01-01T00:00:00Z"}]})
                        } else {
                            serde_json::json!({})
                        }
                    })
                    .collect();
                serde_json::json!({ "results": results }).to_string().into_bytes()
            })
            .create_async()
            .await;
    let _requery = mirror
        .mock("POST", "/api.osv.dev/v1/query")
        .with_status(500)
        .create_async()
        .await;
    let dir = tempfile::tempdir().expect("temp dir");
    let path = dir.path().join("pom.xml");
    std::fs::write(&path, &manifest).expect("manifest");

    // Without the filter the failed query does abort, so the scenario is not vacuous.
    let output = run_cli(dir.path(), "pom.xml", &mirror.url(), &[]).await;
    assert_eq!(output.status.code(), Some(2), "{}", text(&output.stderr));

    let filter = ["--package", "com.example:widget"];
    let output = run_cli(dir.path(), "pom.xml", &mirror.url(), &filter).await;

    let (stdout, stderr) = (text(&output.stdout), text(&output.stderr));
    assert_eq!(output.status.code(), Some(0), "{stdout}\n{stderr}");
    assert!(!stderr.contains("com.example:broken"), "{stderr}");
    assert_eq!(
        std::fs::read_to_string(&path).expect("manifest"),
        manifest.replacen("1.0.0", "2.0.0", 1),
        "{stdout}\n{stderr}"
    );
}

/// An `exclude` line declares no version in use, so it is not reported as unchecked while the
/// `require` line of the same module was scanned (#2583).
#[cfg(feature = "go")]
#[tokio::test]
async fn a_version_selector_is_not_named_as_unchecked() {
    let manifest = "module example.com/m\n\ngo 1.22\n\nrequire github.com/a/b v1.2.0\n\n\
                    exclude github.com/a/b v1.1.0\n";
    let mut mirror = mockito::Server::new_async().await;
    let _versions = mirror
        .mock("GET", mockito::Matcher::Regex(r"/a/b/@v/list$".into()))
        .with_body("v1.1.0\nv1.2.0\n")
        .create_async()
        .await;
    let _osv = advisory_mocks(&mut mirror).await;
    let dir = tempfile::tempdir().expect("temp dir");
    std::fs::write(dir.path().join("go.mod"), manifest).expect("manifest");

    let output = run_cli(dir.path(), "go.mod", &mirror.url(), &["--dry-run"]).await;

    let (stdout, stderr) = (text(&output.stdout), text(&output.stderr));
    assert_eq!(output.status.code(), Some(0), "{stdout}\n{stderr}");
    assert!(!stderr.contains("notice:"), "{stderr}");
}

/// OSV mocks where `failing` names a query whose answer is truncated and whose requery errors,
/// while every other query of `package` at `version` reports [`ADVISORY`].
async fn partial_outage_mocks(
    mirror: &mut mockito::ServerGuard,
    failing: fn(&serde_json::Value) -> bool,
) -> Vec<mockito::Mock> {
    let batch = mirror
        .mock("POST", "/api.osv.dev/v1/querybatch")
        .with_body_from_request(move |request| {
            let body = request.utf8_lossy_body().expect("batch body").into_owned();
            let batch: serde_json::Value = serde_json::from_str(&body).expect("batch json");
            let results: Vec<_> = batch
                .get("queries")
                .and_then(serde_json::Value::as_array)
                .expect("queries")
                .iter()
                .map(|query| {
                    if failing(query) {
                        serde_json::json!({"next_page_token": "more"})
                    } else {
                        serde_json::json!({"vulns": [{"id": ADVISORY, "modified": "2026-01-01T00:00:00Z"}]})
                    }
                })
                .collect();
            serde_json::json!({ "results": results }).to_string().into_bytes()
        })
        .create_async()
        .await;
    let requery = mirror
        .mock("POST", "/api.osv.dev/v1/query")
        .with_status(500)
        .create_async()
        .await;
    let mut mocks = advisory_record(mirror).await;
    mocks.extend([batch, requery]);
    mocks
}

/// Runs `update --security-only` on `name`, whose registry answers `versions` with `listing`,
/// and asserts it refused over `dependency`.
async fn assert_partial_outage_aborts(
    (versions, listing): (mockito::Matcher, &str),
    (name, manifest): (&str, &str),
    other: &[(&str, &str)],
    failing: fn(&serde_json::Value) -> bool,
    dependency: &str,
) {
    let mut mirror = mockito::Server::new_async().await;
    let _versions = mirror
        .mock("GET", versions)
        .with_body(listing)
        .create_async()
        .await;
    let _osv = partial_outage_mocks(&mut mirror, failing).await;
    let dir = tempfile::tempdir().expect("temp dir");
    let path = dir.path().join(name);
    std::fs::write(&path, manifest).expect("manifest");
    for (file, content) in other {
        std::fs::write(dir.path().join(file), content).expect("project file");
    }

    let output = run_cli(dir.path(), name, &mirror.url(), &[]).await;

    let (stdout, stderr) = (text(&output.stdout), text(&output.stderr));
    assert_eq!(output.status.code(), Some(2), "{stdout}\n{stderr}");
    assert!(
        stderr.contains(&format!("OSV.dev scan did not complete for {dependency}")),
        "{stderr}"
    );
    assert_eq!(std::fs::read_to_string(&path).expect("manifest"), manifest);
}

/// A hit under one spelling must not hide the failed query for the other (#2588).
#[cfg(feature = "go")]
#[tokio::test]
async fn a_failed_case_alias_query_aborts_although_the_written_name_is_vulnerable() {
    let manifest = "module example.com/m\n\ngo 1.22\n\nrequire github.com/Owner/lib v1.0.0\n";

    assert_partial_outage_aborts(
        (
            mockito::Matcher::Regex(r"/lib/@v/list$".into()),
            "v1.0.0\nv2.0.0\n",
        ),
        ("go.mod", manifest),
        &[],
        |query| {
            query
                .pointer("/package/name")
                .and_then(|name| name.as_str())
                == Some("github.com/owner/lib")
        },
        "github.com/Owner/lib",
    )
    .await;
}

/// The same for one of several lock entries the requirement allows (#1981, #2564).
#[cfg(feature = "cargo")]
#[tokio::test]
async fn a_failed_lock_alternative_query_aborts_although_the_primary_is_vulnerable() {
    let manifest =
        "[package]\nname = \"p\"\nversion = \"0.1.0\"\n\n[dependencies]\nwidget = \"1\"\n";
    let entry = |version: &str| {
        format!(
            "[[package]]\nname = \"widget\"\nversion = \"{version}\"\n\
             source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n"
        )
    };
    let lock = format!("version = 3\n\n{}{}", entry("1.0.0"), entry("1.0.1"));

    let index = ["1.0.0", "1.0.1", "2.0.0"]
        .map(|version| {
            format!(
                r#"{{"name":"widget","vers":"{version}","yanked":false,"features":{{}},"deps":[]}}"#
            )
        })
        .join("\n");

    assert_partial_outage_aborts(
        (
            mockito::Matcher::Exact("/index.crates.io/wi/dg/widget".into()),
            &index,
        ),
        ("Cargo.toml", manifest),
        &[("Cargo.lock", &lock)],
        |query| query.get("version").and_then(|v| v.as_str()) == Some("1.0.0"),
        "widget",
    )
    .await;
}

/// `check` names a failed query as such, not as unchecked lock entries, when a hit under the
/// other spelling keeps the dependency vulnerable.
#[cfg(feature = "go")]
#[tokio::test]
async fn check_reports_a_failed_case_alias_query_as_a_failed_query() {
    let mut mirror = mockito::Server::new_async().await;
    let _versions = mirror
        .mock("GET", mockito::Matcher::Regex(r"/lib/@v/list$".into()))
        .with_body("v1.0.0\n")
        .create_async()
        .await;
    let _osv = partial_outage_mocks(&mut mirror, |query| {
        query
            .pointer("/package/name")
            .and_then(|name| name.as_str())
            == Some("github.com/owner/lib")
    })
    .await;
    let dir = tempfile::tempdir().expect("temp dir");
    std::fs::write(
        dir.path().join("go.mod"),
        "module example.com/m\n\ngo 1.22\n\nrequire github.com/Owner/lib v1.0.0\n",
    )
    .expect("manifest");

    let output = isolate::deps_cli::<tokio::process::Command>()
        .args([
            "check",
            "--cache-persistence",
            "memory",
            "--fail-on",
            "unchecked",
            "go.mod",
        ])
        .current_dir(dir.path())
        .env("DEPS_CLI_TEST_HTTP_MIRROR", mirror.url())
        .env_remove("DEPS_OSV_BASE_URL")
        .output()
        .await
        .expect("run deps-cli");

    let all = format!("{}{}", text(&output.stdout), text(&output.stderr));
    assert!(all.contains("OSV query failed"), "{all}");
}
