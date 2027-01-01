//! #2251: `deps-cli update --security-only` on `+incompatible` modules writes, and reports,
//! the version `go` accepts even when the advisory's `fixed` omits the marker.

#![cfg(all(feature = "go", feature = "test-util"))]
#![expect(clippy::expect_used, reason = "test code")]

#[path = "../common/isolate.rs"]
mod isolate;

use native_advisory::{AdvisoryFixture, osv_with_advisory};
use serde_json::Value;

#[path = "../native_advisory/mod.rs"]
mod native_advisory;

const MODULE: &str = "example.com/jwt";

/// Runs the security update on `manifest` and returns the report and the rewritten manifest.
async fn security_update(manifest: &str) -> (Value, String) {
    let mut proxy = mockito::Server::new_async().await;
    let _list = proxy
        .mock("GET", format!("/{MODULE}/@v/list").as_str())
        .with_body("v3.2.1+incompatible\nv3.2.2+incompatible")
        .expect_at_least(0)
        .create_async()
        .await;
    let _info = proxy
        .mock("GET", mockito::Matcher::Regex(r"\.info$".into()))
        .with_body_from_request(|request| {
            let version = request.path().rsplit('/').next().unwrap_or_default();
            let version = version.trim_end_matches(".info").replace("%2B", "+");
            format!(r#"{{"Version":"{version}","Time":"2020-01-01T00:00:00Z"}}"#).into_bytes()
        })
        .expect_at_least(0)
        .create_async()
        .await;
    let (osv, _osv_mocks) = osv_with_advisory(&AdvisoryFixture {
        ecosystem: "Go",
        package: MODULE,
        range_type: "SEMVER",
        vulnerable: "3.2.1+incompatible",
        fixed: "3.2.2",
    })
    .await;
    // The module a `replace` overrides is still looked up.
    let _overridden = proxy
        .mock("GET", "/example.com/b/@v/list")
        .with_body("v1.0.0")
        .expect_at_least(0)
        .create_async()
        .await;

    let dir = tempfile::tempdir().expect("temp dir");
    let root = dir.path().canonicalize().expect("canonical");
    let home = root.join("home");
    std::fs::create_dir_all(&home).expect("home");
    std::fs::write(root.join("go.mod"), manifest).expect("manifest");
    std::fs::write(
        root.join("explicit.toml"),
        "[supply_chain]\nenabled = false\n[typosquat]\nenabled = false\n[gossip]\nenabled = false\n",
    )
    .expect("config");

    let output = isolate::deps_cli::<std::process::Command>()
        .args(["update", "--security-only", "--cache-persistence", "memory"])
        .args(["--format", "json", "--config", "explicit.toml", "go.mod"])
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
        panic!("{error}: {}", String::from_utf8_lossy(&output.stderr));
    });
    (
        json,
        std::fs::read_to_string(root.join("go.mod")).expect("manifest"),
    )
}

fn only_item_target(report: &Value) -> &str {
    let items = report.get("items").and_then(Value::as_array);
    let [item] = items.map(Vec::as_slice).unwrap_or_default() else {
        panic!("one item: {report}");
    };
    item.get("target")
        .and_then(Value::as_str)
        .unwrap_or_default()
}

#[tokio::test]
async fn require_fix_is_written_and_reported_with_the_marker() {
    let manifest = format!("module m\n\nrequire {MODULE} v3.2.1+incompatible\n");

    let (report, written) = security_update(&manifest).await;

    assert_eq!(only_item_target(&report), "v3.2.2+incompatible");
    assert_eq!(written, manifest.replace("v3.2.1", "v3.2.2"));
}

#[tokio::test]
async fn skipped_replacement_pin_names_the_version_to_write_by_hand() {
    let manifest = format!(
        "module m\n\nrequire example.com/b v1.0.0\n\n\
         replace example.com/b => {MODULE} v3.2.1+incompatible\n"
    );

    let (report, written) = security_update(&manifest).await;

    assert_eq!(only_item_target(&report), "v3.2.2+incompatible");
    assert_eq!(written, manifest);
}
