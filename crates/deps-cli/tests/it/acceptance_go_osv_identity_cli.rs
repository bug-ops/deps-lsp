//! #2579 / #2588 acceptance: what `deps-cli check` asks OSV.dev about a `go.mod` requirement.
//!
//! A commit-hash requirement is not a version and is never queried. A `github.com` module is
//! queried under its written casing and its lowercase spelling, and any module under the
//! published spellings the Go modules index lists (#2594), in one batch, and the answers are
//! merged.

#![cfg(all(feature = "go", feature = "test-util"))]
#![expect(clippy::expect_used, reason = "test code")]
#![expect(clippy::indexing_slicing, reason = "test code indexes JSON values")]

#[path = "../common/isolate.rs"]
mod isolate;

use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

const UPPER: &str = "github.com/Dgrijalva/jwt-go";
const LOWER: &str = "github.com/dgrijalva/jwt-go";
const AZURE: &str = "github.com/Azure/go-autorest";
const ON_LOWER: &str = "GHSA-2588-lowr-0001";
const ON_UPPER: &str = "GHSA-2588-uppr-0002";

/// The `(package, version)` queries of one `querybatch` call.
type Batch = Vec<(String, String)>;

/// The advisories OSV records under exactly `package`.
#[derive(Clone, Copy)]
struct Record {
    package: &'static str,
    ids: &'static [&'static str],
}

/// Whether the OSV endpoint serves the Go modules index.
#[derive(Clone, Copy)]
enum Index {
    Served,
    Missing,
}

struct Run {
    exit: Option<i32>,
    stderr: String,
    report: Value,
    /// Every `querybatch` call, sorted: the scan of the in-use versions and the concurrent
    /// latest-version check each send their own.
    batches: Vec<Batch>,
}

impl Run {
    fn findings(&self) -> &[Value] {
        self.report["findings"].as_array().expect("findings")
    }

    fn vulnerable(&self) -> Vec<&Value> {
        self.findings()
            .iter()
            .filter(|finding| finding["category"] == "vulnerable")
            .collect()
    }
}

/// Runs `check --fail-on vulnerable,unchecked` on a `go.mod` with the `require` lines.
async fn check(require: &[&str], records: &'static [Record]) -> Run {
    check_with(require, records, Index::Served).await
}

async fn check_with(require: &[&str], records: &'static [Record], index: Index) -> Run {
    let mut proxy = mockito::Server::new_async().await;
    let _list = proxy
        .mock("GET", mockito::Matcher::Regex(r"/@v/list$".into()))
        .with_body("v3.2.0+incompatible\nv14.3.0+incompatible")
        .expect_at_least(0)
        .create_async()
        .await;
    let _info = proxy
        .mock("GET", mockito::Matcher::Regex(r"\.info$".into()))
        .with_body(r#"{"Version":"v3.2.0+incompatible","Time":"2020-01-01T00:00:00Z"}"#)
        .expect_at_least(0)
        .create_async()
        .await;

    let batches: Arc<Mutex<Vec<Batch>>> = Arc::default();
    let seen = Arc::clone(&batches);
    let mut osv = mockito::Server::new_async().await;
    let _batch = osv
        .mock("POST", "/v1/querybatch")
        .with_body_from_request(move |request| {
            let body: Value =
                serde_json::from_slice(request.body().expect("body")).expect("batch json");
            let mut queries: Vec<(String, String)> = body["queries"]
                .as_array()
                .expect("queries")
                .iter()
                .map(|query| {
                    let name = query["package"]["name"].as_str().expect("package name");
                    let version = query["version"].as_str().unwrap_or_default();
                    (name.to_owned(), version.to_owned())
                })
                .collect();
            let results: Vec<Value> = queries
                .iter()
                .map(|(name, _)| {
                    let vulns: Vec<Value> = records
                        .iter()
                        .filter(|record| record.package == name)
                        .flat_map(|record| record.ids)
                        .map(|id| json!({"id": id, "modified": "2026-01-01T00:00:00Z"}))
                        .collect();
                    json!({ "vulns": vulns })
                })
                .collect();
            queries.sort();
            seen.lock().expect("lock").push(queries);
            json!({ "results": results }).to_string().into_bytes()
        })
        .expect_at_least(0)
        .create_async()
        .await;
    let mut details = Vec::new();
    for id in [ON_LOWER, ON_UPPER] {
        let affected: Vec<Value> = records
            .iter()
            .filter(|record| record.ids.contains(&id))
            .map(|record| {
                json!({
                    "package": {"name": record.package, "ecosystem": "Go"},
                    "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}],
                })
            })
            .collect();
        details.push(
            osv.mock("GET", format!("/v1/vulns/{id}").as_str())
                .with_body(
                    json!({
                        "id": id,
                        "modified": "2026-01-01T00:00:00Z",
                        "summary": "s",
                        "affected": affected,
                    })
                    .to_string(),
                )
                .expect_at_least(0)
                .create_async()
                .await,
        );
    }

    let _index = osv
        .mock("GET", "/index/modules.json")
        .with_status(match index {
            Index::Served => 200,
            Index::Missing => 404,
        })
        .with_body(json!([{ "path": AZURE, "vulns": [] }]).to_string())
        .expect_at_least(0)
        .create_async()
        .await;

    let dir = tempfile::tempdir().expect("temp dir");
    let root = dir.path().canonicalize().expect("canonical");
    let lines = require.join("\n\t");
    std::fs::write(
        root.join("go.mod"),
        format!("module example.com/p\n\ngo 1.22\n\nrequire (\n\t{lines}\n)\n"),
    )
    .expect("manifest");
    std::fs::write(
        root.join("explicit.toml"),
        "[supply_chain]\nenabled = false\n[typosquat]\nenabled = false\n[gossip]\nenabled = false\n",
    )
    .expect("config");

    let output = isolate::deps_cli::<tokio::process::Command>()
        .args(["check", "--format", "json", "--cache-persistence", "memory"])
        .args(["--fail-on", "vulnerable,unchecked"])
        .args(["--config", "explicit.toml", "go.mod"])
        .current_dir(&root)
        .env("HOME", &root)
        .env("XDG_CACHE_HOME", root.join("cache"))
        .env("GOENV", "off")
        .env("GOPROXY", proxy.url())
        .env_remove("GOPRIVATE")
        .env_remove("GONOPROXY")
        .env_remove("GONOSUMDB")
        .env_remove("GOSUMDB")
        .env("DEPS_OSV_BASE_URL", osv.url())
        .output()
        .await
        .expect("run deps-cli");
    let report = serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!("{error}: {}", String::from_utf8_lossy(&output.stderr));
    });
    let mut batches = batches.lock().expect("lock").clone();
    batches.sort();
    drop(details);
    Run {
        exit: output.status.code(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        report,
        batches,
    }
}

/// #2579: the hash is never queried as a version, and is reported exactly as the branch name `master` is.
#[tokio::test]
async fn check_go_commit_hash_requirement_is_not_queried_like_a_branch_name() {
    const RECORDS: &[Record] = &[Record {
        package: "golang.org/x/net",
        ids: &[ON_LOWER],
    }];

    let hash = check(&["golang.org/x/net 0e97ed3b"], RECORDS).await;
    let branch = check(&["golang.org/x/net master"], RECORDS).await;

    assert!(
        hash.batches
            .iter()
            .flatten()
            .all(|(_, version)| !version.contains("0e97ed3b")),
        "{:?}",
        hash.batches
    );
    assert_eq!(hash.batches, branch.batches);
    assert!(hash.vulnerable().is_empty(), "{}", hash.report);
    assert_eq!(hash.exit, branch.exit, "{}", hash.report);
    assert_eq!(hash.report, branch.report);
}

/// #2588: an advisory recorded under the lowercase spelling is found, both spellings are asked in
/// the same batch call without adding one, and an uppercase module without one stays clean rather than unchecked.
#[tokio::test]
async fn check_go_wrong_case_module_is_vulnerable_and_canonical_uppercase_stays_clean() {
    const RECORDS: &[Record] = &[Record {
        package: LOWER,
        ids: &[ON_LOWER],
    }];

    let jwt = format!("{UPPER} v3.2.0+incompatible");
    let azure = format!("{AZURE} v14.2.0+incompatible");
    let run = check(&[&jwt, &azure], RECORDS).await;

    let vulnerable = run.vulnerable();
    assert_eq!(vulnerable.len(), 1, "{}", run.report);
    assert_eq!(vulnerable[0]["dependency_name"], UPPER, "{}", run.report);
    assert!(run.report.to_string().contains(ON_LOWER), "{}", run.report);
    assert!(
        !run.report.to_string().contains("was not checked")
            && !run.report.to_string().contains("not checked for"),
        "no unchecked gap: {}",
        run.report
    );
    assert_eq!(run.exit, Some(1));

    let mut expected = [UPPER, LOWER, AZURE, &AZURE.to_ascii_lowercase()].map(str::to_owned);
    expected.sort();
    for batch in &run.batches {
        let names: Vec<&str> = batch.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, expected, "{:?}", run.batches);
    }

    // The same modules spelled in lowercase have no alias, so their calls are the baseline.
    let baseline = check(
        &[
            &format!("{LOWER} v3.2.0+incompatible"),
            &format!("{} v14.2.0+incompatible", AZURE.to_ascii_lowercase()),
        ],
        RECORDS,
    )
    .await;
    assert_eq!(
        run.batches.len(),
        baseline.batches.len(),
        "{:?} vs {:?}",
        run.batches,
        baseline.batches
    );
}

/// #2594: an advisory recorded under the published casing is found for a module written in
/// lowercase.
#[tokio::test]
async fn check_go_lowercase_module_is_vulnerable_under_its_published_spelling() {
    const RECORDS: &[Record] = &[Record {
        package: AZURE,
        ids: &[ON_UPPER],
    }];
    let written = AZURE.to_ascii_lowercase();

    let run = check(&[&format!("{written} v14.2.0+incompatible")], RECORDS).await;

    let vulnerable = run.vulnerable();
    assert_eq!(vulnerable.len(), 1, "{}", run.report);
    assert_eq!(vulnerable[0]["dependency_name"], written, "{}", run.report);
    assert!(run.report.to_string().contains(ON_UPPER), "{}", run.report);
    assert_eq!(run.exit, Some(1));
}

/// #2594: an operator endpoint without the modules index changes no result, and says once what
/// was not looked up.
#[tokio::test]
async fn check_go_incompatible_module_stays_clean_behind_a_mirror_without_the_index() {
    const NOTICE: &str = "could not be loaded from the DEPS_OSV_BASE_URL endpoint";
    let require = ["github.com/docker/docker v14.3.0+incompatible"];

    let mirror = check_with(&require, &[], Index::Missing).await;
    let served = check(&require, &[]).await;

    assert_eq!(mirror.exit, Some(0), "{} {}", mirror.report, mirror.stderr);
    assert_eq!(
        mirror.stderr.matches(NOTICE).count(),
        1,
        "{}",
        mirror.stderr
    );
    assert!(!served.stderr.contains(NOTICE), "{}", served.stderr);
}

/// #2588: a module vulnerable under both spellings reports the union of the advisories.
#[tokio::test]
async fn check_go_advisories_of_both_spellings_are_unioned() {
    const RECORDS: &[Record] = &[
        Record {
            package: UPPER,
            ids: &[ON_UPPER],
        },
        Record {
            package: LOWER,
            ids: &[ON_LOWER],
        },
    ];

    let run = check(&[&format!("{UPPER} v3.2.0+incompatible")], RECORDS).await;

    let report = run.report.to_string();
    assert!(report.contains(ON_UPPER), "{report}");
    assert!(report.contains(ON_LOWER), "{report}");
    assert_eq!(run.exit, Some(1));
}
