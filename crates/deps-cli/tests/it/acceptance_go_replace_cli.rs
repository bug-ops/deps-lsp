//! #2242 acceptance: `deps-cli check` and `update` on a `go.mod` whose `replace` downgrades the
//! required module (issue case A), through the real binary.
//!
//! The module proxy is a `mockito` server named by `GOPROXY`, OSV is a `mockito` server reached
//! through `DEPS_OSV_BASE_URL`; `GOENV` is off and home and cache directories are temporary.

#![cfg(all(feature = "go", feature = "test-util"))]
#![expect(clippy::expect_used, reason = "test code")]

#[path = "../common/isolate.rs"]
mod isolate;

use std::process::Output;

use native_advisory::{ADVISORY, AdvisoryFixture, osv_with_advisory};
use serde_json::Value;

#[path = "../native_advisory/mod.rs"]
mod native_advisory;

const MANIFEST: &str = "module m\n\ngo 1.22\n\n\
require github.com/gin-gonic/gin v1.10.1\n\n\
replace github.com/gin-gonic/gin => github.com/gin-gonic/gin v1.6.0\n";
const REQUIRE_LINE: u64 = 4;
const REPLACE_LINE: u64 = 6;

struct Run {
    output: Output,
    json: Value,
    manifest: String,
}

async fn run(args: &[&str]) -> Run {
    let mut proxy = mockito::Server::new_async().await;
    let base = "/github.com/gin-gonic/gin/@v";
    let versions = ["v1.6.0", "v1.7.7", "v1.10.1", "v1.11.0"];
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
        vulnerable: "1.6.0",
        fixed: "1.7.7",
    })
    .await;

    let dir = tempfile::tempdir().expect("temp dir");
    let root = dir.path().canonicalize().expect("canonical");
    let home = root.join("home");
    std::fs::create_dir_all(&home).expect("home");
    std::fs::write(root.join("go.mod"), MANIFEST).expect("manifest");
    std::fs::write(
        root.join("explicit.toml"),
        "[supply_chain]\nenabled = false\n[typosquat]\nenabled = false\n[gossip]\nenabled = false\n",
    )
    .expect("config");

    let output = isolate::deps_cli::<std::process::Command>()
        .args(args)
        .args(["--cache-persistence", "memory", "--format", "json"])
        .args(["--config", "explicit.toml", "go.mod"])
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
    Run {
        output,
        json,
        manifest: std::fs::read_to_string(root.join("go.mod")).expect("manifest"),
    }
}

fn rows<'a>(json: &'a Value, key: &str) -> &'a [Value] {
    json.get(key)
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("no `{key}` in {json}"))
}

#[tokio::test]
async fn check_reports_the_replacement_version_at_the_replace_line() {
    let run = run(&["check"]).await;

    let findings = rows(&run.json, "findings");
    let line = |finding: &Value| finding.pointer("/range/start/line").and_then(Value::as_u64);
    assert!(
        findings
            .iter()
            .any(|f| line(f) == Some(REPLACE_LINE) && f.to_string().contains(ADVISORY)),
        "{}",
        run.json
    );
    assert!(
        findings.iter().all(|f| line(f) != Some(REQUIRE_LINE)),
        "{}",
        run.json
    );
}

#[tokio::test]
async fn update_leaves_the_replacement_target_and_require_untouched() {
    let run = run(&["update"]).await;

    assert_eq!(run.manifest, MANIFEST, "{}", run.json);
    assert_eq!(run.output.status.code(), Some(0), "{}", run.json);
    assert!(rows(&run.json, "items").is_empty(), "{}", run.json);
}

#[tokio::test]
async fn security_only_reports_the_pin_with_its_fix_target_and_exits_0() {
    let run = run(&["update", "--security-only"]).await;

    assert_eq!(run.manifest, MANIFEST, "{}", run.json);
    assert_eq!(run.output.status.code(), Some(0), "{}", run.json);
    let [item] = rows(&run.json, "items") else {
        panic!("one item: {}", run.json);
    };
    let text = |key: &str| item.get(key).and_then(Value::as_str).unwrap_or_default();
    assert_eq!(text("outcome"), "skipped", "{item}");
    assert_eq!(text("current"), "v1.6.0", "{item}");
    assert_eq!(text("target"), "v1.7.7", "{item}");
    assert!(
        text("reason").contains("pins the module of a go.mod replace directive"),
        "{item}"
    );
    assert_eq!(
        item.pointer("/advisory_ids/0").and_then(Value::as_str),
        Some(ADVISORY),
        "{item}"
    );
}
