//! #2528 acceptance: a vulnerable `go.work` replacement is reported as pinned by `go.work`, not
//! as a lock file problem, by `deps-cli update --security-only` and `deps-cli check`, through the
//! real binary and the real Go parser.
//!
//! The module proxy is a `mockito` server named by `GOPROXY`, OSV is a `mockito` server reached
//! through `DEPS_OSV_BASE_URL`; `GOENV` is off and home and cache directories are temporary.

#![cfg(all(feature = "go", feature = "test-util"))]
#![expect(clippy::expect_used, reason = "test code")]

#[path = "../common/isolate.rs"]
mod isolate;

use native_advisory::{ADVISORY, AdvisoryFixture, osv_with_advisory};
use serde_json::Value;

#[path = "../native_advisory/mod.rs"]
mod native_advisory;

const GO_WORK: &str = "go 1.22\n\nuse ./app\n\n\
replace github.com/gin-gonic/gin v1.10.0 => github.com/gin-gonic/gin v1.9.0\n";
const APP_GO_MOD: &str =
    "module example.com/app\n\ngo 1.22\n\nrequire github.com/gin-gonic/gin v1.10.0\n";
const REQUIRE_LINE: u64 = 4;

async fn run(args: &[&str], target: &str) -> (Option<i32>, Value) {
    let mut proxy = mockito::Server::new_async().await;
    let base = "/github.com/gin-gonic/gin/@v";
    let versions = ["v1.9.0", "v1.9.1", "v1.10.0"];
    let _list = proxy
        .mock("GET", format!("{base}/list").as_str())
        .with_body(versions.join("\n"))
        .expect_at_least(0)
        .create_async()
        .await;
    let _info = proxy
        .mock("GET", mockito::Matcher::Regex(r"\.info$".into()))
        .with_body_from_request(|request| {
            let version = request.path().rsplit('/').next().unwrap_or_default();
            let version = version.trim_end_matches(".info");
            format!(r#"{{"Version":"{version}","Time":"2020-01-01T00:00:00Z"}}"#).into_bytes()
        })
        .expect_at_least(0)
        .create_async()
        .await;
    let _mod = proxy
        .mock("GET", mockito::Matcher::Regex(r"\.mod$".into()))
        .with_body("module github.com/gin-gonic/gin\n")
        .expect_at_least(0)
        .create_async()
        .await;
    let (osv, _osv_mocks) = osv_with_advisory(&AdvisoryFixture {
        ecosystem: "Go",
        package: "github.com/gin-gonic/gin",
        range_type: "SEMVER",
        vulnerable: "1.9.0",
        fixed: "1.9.1",
    })
    .await;

    let dir = tempfile::tempdir().expect("temp dir");
    let root = dir.path().canonicalize().expect("canonical");
    let home = root.join("home");
    std::fs::create_dir_all(&home).expect("home");
    std::fs::create_dir_all(root.join("app")).expect("app dir");
    std::fs::write(root.join("go.work"), GO_WORK).expect("go.work");
    std::fs::write(root.join("app/go.mod"), APP_GO_MOD).expect("go.mod");
    std::fs::write(
        root.join("explicit.toml"),
        "[supply_chain]\nenabled = false\n[typosquat]\nenabled = false\n[gossip]\nenabled = false\n",
    )
    .expect("config");

    let output = isolate::deps_cli::<std::process::Command>()
        .args(args)
        .args(["--cache-persistence", "memory", "--format", "json"])
        .args(["--config", "explicit.toml", target])
        .current_dir(&root)
        .env("HOME", &home)
        .env("XDG_CACHE_HOME", home.join("cache"))
        .env("GOENV", "off")
        .env("GOPROXY", proxy.url())
        .env_remove("GOPRIVATE")
        .env_remove("GONOPROXY")
        .env_remove("GONOSUMDB")
        .env_remove("GOSUMDB")
        .env("DEPS_OSV_BASE_URL", osv.url())
        .output()
        .expect("run deps-cli");
    let json = serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "{error}: {}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    });
    (output.status.code(), json)
}

fn rows<'a>(json: &'a Value, key: &str) -> &'a [Value] {
    json.get(key)
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("no `{key}` in {json}"))
}

#[tokio::test]
async fn security_only_names_go_work_and_the_replaced_version_not_the_lock_file() {
    let (code, json) = run(&["update", "--security-only", "--dry-run"], "app").await;

    assert_eq!(
        code,
        Some(1),
        "an unfixed vulnerability is never exit-neutral: {json}"
    );

    let [item] = rows(&json, "items") else {
        panic!("one item: {json}");
    };
    let text = |key: &str| item.get(key).and_then(Value::as_str).unwrap_or_default();
    assert_eq!(text("outcome"), "skipped", "{item}");
    assert_eq!(text("current"), "v1.9.0", "{item}");
    assert_eq!(text("target"), "v1.9.1", "{item}");
    let reason = text("reason");
    assert!(
        reason.contains("go.work") && reason.contains("v1.9.0"),
        "{item}"
    );
    assert!(!reason.contains("update the lock file"), "{item}");
}

#[tokio::test]
async fn check_finding_names_go_work_and_the_replaced_version() {
    let (_, json) = run(&["check"], ".").await;

    let findings = rows(&json, "findings");
    let on_require: Vec<_> = findings
        .iter()
        .filter(|f| {
            f.pointer("/range/start/line").and_then(Value::as_u64) == Some(REQUIRE_LINE)
                && f.to_string().contains(ADVISORY)
        })
        .collect();
    assert!(!on_require.is_empty(), "{json}");
    for finding in on_require {
        let text = finding.to_string();
        assert!(
            text.contains("go.work") && text.contains("v1.9.0"),
            "{finding}"
        );
    }
}
