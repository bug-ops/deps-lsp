//! #2595 acceptance: `deps-cli update` never writes a version whose `go.mod` declares another
//! module path than the one required, which `go` rejects.

#![cfg(all(feature = "go", feature = "test-util"))]
#![expect(clippy::expect_used, reason = "test code")]
#![expect(clippy::indexing_slicing, reason = "test code indexes JSON values")]

#[path = "../common/isolate.rs"]
mod isolate;

use serde_json::{Value, json};

const WRITTEN: &str = "github.com/Sirupsen/logrus";
const CANONICAL: &str = "github.com/sirupsen/logrus";
const ADVISORY: &str = "GHSA-2595-path-0001";

struct Run {
    exit: Option<i32>,
    stdout: String,
    stderr: String,
}

/// Runs `update --dry-run` with `args` on a `go.mod` requiring `module` at `v1.4.0`, where the
/// newer releases declare [`CANONICAL`] and `v1.4.0` is vulnerable.
async fn update(module: &str, args: &[&str]) -> Run {
    update_with(module, "", args).await
}

/// [`update`] with `directives` after the `require`.
async fn update_with(module: &str, directives: &str, args: &[&str]) -> Run {
    let mut proxy = mockito::Server::new_async().await;
    let _list = proxy
        .mock("GET", mockito::Matcher::Regex(r"/@v/list$".into()))
        .with_body("v1.4.0\nv1.9.3")
        .expect_at_least(0)
        .create_async()
        .await;
    let _info = proxy
        .mock("GET", mockito::Matcher::Regex(r"(\.info|/@latest)$".into()))
        .with_body(r#"{"Version":"v1.9.3","Time":"2020-01-01T00:00:00Z"}"#)
        .expect_at_least(0)
        .create_async()
        .await;
    let _go_mod = proxy
        .mock("GET", mockito::Matcher::Regex(r"\.mod$".into()))
        .with_body(format!("module {CANONICAL}\n\ngo 1.13\n"))
        .expect_at_least(0)
        .create_async()
        .await;

    let mut osv = mockito::Server::new_async().await;
    let _index = osv
        .mock("GET", "/index/modules.json")
        .with_body(json!([{ "path": CANONICAL, "vulns": [] }]).to_string())
        .expect_at_least(0)
        .create_async()
        .await;
    let _batch = osv
        .mock("POST", "/v1/querybatch")
        .with_body_from_request(|request| {
            let body: Value =
                serde_json::from_slice(request.body().expect("body")).expect("batch json");
            let results: Vec<Value> = body["queries"]
                .as_array()
                .expect("queries")
                .iter()
                .map(|query| {
                    let affected = query["version"]
                        .as_str()
                        .is_some_and(|version| version.ends_with("1.4.0"));
                    let vulns: Vec<Value> = affected
                        .then(|| json!({"id": ADVISORY, "modified": "2026-01-01T00:00:00Z"}))
                        .into_iter()
                        .collect();
                    json!({ "vulns": vulns })
                })
                .collect();
            json!({ "results": results }).to_string().into_bytes()
        })
        .expect_at_least(0)
        .create_async()
        .await;
    let _detail = osv
        .mock("GET", format!("/v1/vulns/{ADVISORY}").as_str())
        .with_body(
            json!({
                "id": ADVISORY,
                "modified": "2026-01-01T00:00:00Z",
                "summary": "s",
                "affected": [{
                    "package": {"name": CANONICAL, "ecosystem": "Go"},
                    "ranges": [{
                        "type": "SEMVER",
                        "events": [{"introduced": "0"}, {"fixed": "1.9.3"}],
                    }],
                }],
            })
            .to_string(),
        )
        .expect_at_least(0)
        .create_async()
        .await;

    let dir = tempfile::tempdir().expect("temp dir");
    let root = dir.path().canonicalize().expect("canonical");
    std::fs::write(
        root.join("go.mod"),
        format!("module example.com/p\n\ngo 1.22\n\nrequire {module} v1.4.0\n{directives}"),
    )
    .expect("manifest");
    std::fs::write(
        root.join("explicit.toml"),
        "[supply_chain]\nenabled = false\n[typosquat]\nenabled = false\n[gossip]\nenabled = false\n",
    )
    .expect("config");

    let output = isolate::deps_cli::<tokio::process::Command>()
        .args(["update", "--dry-run", "--cache-persistence", "memory"])
        .args(args)
        .args(["--config", "explicit.toml", "go.mod"])
        .current_dir(&root)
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
    Run {
        exit: output.status.code(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

#[tokio::test]
async fn update_reports_a_target_declaring_another_module_path_instead_of_planning_it() {
    for args in [&[][..], &["--security-only"]] {
        let run = update(WRITTEN, args).await;

        assert_eq!(run.exit, Some(1), "{args:?}: {} {}", run.stdout, run.stderr);
        assert!(
            run.stdout.contains(&format!(
                "declares its module path as {CANONICAL}, not {WRITTEN}"
            )),
            "{args:?}: {} {}",
            run.stdout,
            run.stderr
        );
    }
}

#[tokio::test]
async fn update_plans_a_target_declaring_the_required_module_path() {
    for args in [&[][..], &["--security-only"]] {
        let run = update(CANONICAL, args).await;

        assert_eq!(run.exit, Some(0), "{args:?}: {} {}", run.stdout, run.stderr);
        assert!(run.stdout.contains("v1.9.3"), "{args:?}: {}", run.stdout);
        assert!(
            !run.stdout.contains("declares its module path"),
            "{args:?}: {}",
            run.stdout
        );
    }
}

/// An `exclude` or `replace` naming the same module does not drop the path to require instead.
#[tokio::test]
async fn update_keeps_the_declared_path_beside_other_directives_of_the_module() {
    let directives =
        format!("exclude {WRITTEN} v1.0.0\nreplace {WRITTEN} v1.0.1 => {WRITTEN} v1.0.2\n");

    for args in [&[][..], &["--security-only"]] {
        let run = update_with(WRITTEN, &directives, args).await;

        assert!(
            run.stdout.contains(&format!("require {CANONICAL} instead")),
            "{args:?}: {} {}",
            run.stdout,
            run.stderr
        );
    }
}
