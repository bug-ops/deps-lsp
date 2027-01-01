//! #2228 acceptance: `deps-cli update --security-only` says what the editor quick fix says about
//! the age of the fix target, when its publish-time lookup was cut or it is inside the release
//! cooldown.
//!
//! The registry is a `mockito` server reached through the `test-util` seam
//! (`DEPS_CLI_TEST_NPM_PUBLIC_BASE`), OSV is a `mockito` server reached through
//! `DEPS_OSV_BASE_URL`, and the home and cache directories are temporary.

#![cfg(all(feature = "npm", feature = "test-util"))]
#![expect(clippy::expect_used, reason = "test code")]

#[path = "../common/isolate.rs"]
mod isolate;

use native_advisory::{AdvisoryFixture, DAY, now_secs, osv_with_advisory, rfc3339};

#[path = "../native_advisory/mod.rs"]
mod native_advisory;

const MANIFEST: &str =
    "{\"name\":\"p\",\"version\":\"1.0.0\",\"dependencies\":{\"widget\":\"^0.9.0\"}}\n";
const LOCK: &str = "{\"name\":\"p\",\"lockfileVersion\":3,\"requires\":true,\"packages\":{\"\":{\"name\":\"p\",\"version\":\"1.0.0\",\"dependencies\":{\"widget\":\"^0.9.0\"}},\"node_modules/widget\":{\"version\":\"0.9.0\"}}}\n";
const CUT_NOTE: &str = "publish time could not be checked";

/// The full packument: the fix target `1.0.0` published `fix_age` seconds ago, or a server
/// error.
#[derive(Clone, Copy)]
enum FullPackument {
    Dated { fix_age: i64 },
    Cut,
}

/// `deps-cli update --security-only --dry-run` output for a project with `npmrc`.
async fn security_update(full: FullPackument, npmrc: &str) -> String {
    let mut registry = mockito::Server::new_async().await;
    let _abbreviated = registry
        .mock("GET", "/widget")
        .match_header("accept", "application/vnd.npm.install-v1+json")
        .with_status(200)
        .with_body(r#"{"dist-tags":{"latest":"1.0.0"},"versions":{"0.9.0":{},"1.0.0":{}}}"#)
        .expect_at_least(0)
        .create_async()
        .await;
    let mock = registry
        .mock("GET", "/widget")
        .match_header("accept", "application/json")
        .expect_at_least(0);
    let mock = match full {
        FullPackument::Dated { fix_age } => mock.with_status(200).with_body(format!(
            r#"{{"time":{{"0.9.0":"{}","1.0.0":"{}"}}}}"#,
            rfc3339(now_secs() - 100 * DAY),
            rfc3339(now_secs() - fix_age)
        )),
        FullPackument::Cut => mock.with_status(500),
    };
    let _full = mock.create_async().await;
    let (osv, _osv_mocks) = osv_with_advisory(&AdvisoryFixture {
        ecosystem: "npm",
        package: "widget",
        range_type: "SEMVER",
        vulnerable: "0.9.0",
        fixed: "1.0.0",
    })
    .await;

    let dir = tempfile::tempdir().expect("temp dir");
    let root = dir.path().canonicalize().expect("canonical");
    let project = root.join("project");
    let home = root.join("home");
    std::fs::create_dir_all(&project).expect("project dir");
    std::fs::create_dir_all(&home).expect("home dir");
    std::fs::write(project.join("package.json"), MANIFEST).expect("manifest");
    std::fs::write(project.join("package-lock.json"), LOCK).expect("lock");
    std::fs::write(project.join(".npmrc"), npmrc).expect("npmrc");

    let output = isolate::deps_cli::<std::process::Command>()
        .args(["update", "--security-only", "--dry-run", "package.json"])
        .current_dir(&project)
        .env("HOME", &home)
        .env("XDG_CACHE_HOME", home.join("cache"))
        .env("DEPS_OSV_BASE_URL", osv.url())
        .env("DEPS_CLI_TEST_NPM_PUBLIC_BASE", registry.url())
        .output()
        .expect("run deps-cli");
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        stdout.contains("widget"),
        "{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    stdout
}

#[tokio::test]
async fn cut_target_is_noted_under_the_freshness_window_alone() {
    let stdout = security_update(FullPackument::Cut, "").await;
    assert!(stdout.contains(CUT_NOTE), "{stdout}");
}

#[tokio::test]
async fn cut_target_is_noted_under_a_native_window() {
    let stdout = security_update(FullPackument::Cut, "min-release-age=7\n").await;
    assert!(stdout.contains(CUT_NOTE), "{stdout}");
}

#[tokio::test]
async fn dated_target_inside_the_cooldown_is_noted_with_its_publish_age() {
    let stdout = security_update(FullPackument::Dated { fix_age: DAY }, "").await;
    assert!(
        stdout.contains("inside the release cooldown, published"),
        "{stdout}"
    );
    assert!(!stdout.contains(CUT_NOTE), "{stdout}");
}
