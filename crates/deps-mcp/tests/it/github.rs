//! Tools that need live-looking registry data, served by `mockito` for GitHub Actions.
//!
//! The parity tests run the real `deps-cli` binary from the same target directory, so it must be
//! built with the same features: `cargo build -p deps-cli -p deps-mcp --features deps-mcp/test-util`.

use std::path::Path;
use std::process::Command;

use serde_json::{Value, json};

use crate::harness::{Server, Setup, Tree, dependency, isolate, objects_with};

const ADVISORY: &str = "GHSA-2222-2222-2222";
const MANIFEST: &str = ".github/workflows/ci.yml";
const WORKFLOW: &str = "on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4.1.0\n";
const CONFIG: &str = "[supply_chain]\nenabled = false\n";

#[derive(Clone, Copy)]
enum Tags {
    Served,
    Failing,
}

#[derive(Clone, Copy)]
enum Osv {
    /// `actions/checkout` 4.1.x is affected, fixed in 4.2.0.
    Vulnerable,
    Failing,
}

struct Mocks {
    github: mockito::ServerGuard,
    osv: mockito::ServerGuard,
    root: Tree,
}

fn mocks(workflow: &str, tags: Tags, osv_mode: Osv) -> Mocks {
    let mut github = mockito::Server::new();
    let body = ["v5.0.0", "v4.2.0", "v4.1.0"]
        .iter()
        .zip(['a', 'b', 'c'])
        .map(|(name, sha)| {
            let sha = sha.to_string().repeat(40);
            // Without `commit.url` the canonical repository name stays unconfirmed.
            format!(
                r#"{{"name":"{name}","commit":{{"sha":"{sha}","url":"https://api.github.com/repos/actions/checkout/commits/{sha}"}}}}"#
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let listing = github
        .mock("GET", "/repos/actions/checkout/tags")
        .match_query(mockito::Matcher::Any)
        .expect_at_least(0);
    match tags {
        Tags::Served => listing.with_status(200).with_body(format!("[{body}]")),
        Tags::Failing => listing.with_status(500),
    }
    .create();
    github
        .mock("GET", "/repos/actions/absent/tags")
        .match_query(mockito::Matcher::Any)
        .with_status(404)
        .create();

    let mut osv = mockito::Server::new();
    let batch = osv.mock("POST", "/v1/querybatch").expect_at_least(0);
    match osv_mode {
        Osv::Vulnerable => batch.with_status(200).with_body_from_request(|request| {
            let body: Value = serde_json::from_slice(request.body().expect("body")).expect("json");
            let results: Vec<Value> = body
                .get("queries")
                .and_then(Value::as_array)
                .expect("queries")
                .iter()
                .map(|query| {
                    let affected = query
                        .get("version")
                        .and_then(Value::as_str)
                        .is_none_or(|version| version.trim_start_matches('v').starts_with("4.1"));
                    if affected {
                        json!({"vulns": [{"id": ADVISORY, "modified": "2023-01-01T00:00:00Z"}]})
                    } else {
                        json!({})
                    }
                })
                .collect();
            json!({"results": results}).to_string().into_bytes()
        }),
        Osv::Failing => batch.with_status(500),
    }
    .create();
    osv.mock("GET", format!("/v1/vulns/{ADVISORY}").as_str())
        .with_status(200)
        .with_body(format!(
            r#"{{"id":"{ADVISORY}","modified":"2023-01-01T00:00:00Z","summary":"s",
            "database_specific":{{"severity":"HIGH"}},
            "affected":[{{"package":{{"name":"actions/checkout","ecosystem":"GitHub Actions"}},
            "ranges":[{{"type":"SEMVER","events":[{{"introduced":"4.0.0"}},{{"fixed":"4.2.0"}}]}}]}}]}}"#
        ))
        .expect_at_least(0)
        .create();

    let root = Tree::new();
    root.write(MANIFEST, workflow);
    Mocks { github, osv, root }
}

impl Mocks {
    fn server(&self, config: &str) -> Server {
        Setup::new(&self.root.path)
            .config(config)
            .env("DEPS_GITHUB_BASE_URL", self.github.url())
            .env("DEPS_OSV_BASE_URL", self.osv.url())
            .start()
    }

    fn cli(&self, root: &Path, args: &[&str]) -> std::process::Output {
        let binary = Path::new(env!("CARGO_BIN_EXE_deps-mcp")).with_file_name("deps-cli");
        let state = Tree::new();
        let config = state.write("explicit.toml", CONFIG);
        let mut command = Command::new(&binary);
        isolate(&mut command, &state.path);
        command
            .args(args)
            .args(["--cache-persistence", "memory", "--config"])
            .arg(config)
            .arg(MANIFEST)
            .current_dir(root)
            .env("DEPS_GITHUB_BASE_URL", self.github.url())
            .env("DEPS_OSV_BASE_URL", self.osv.url())
            .output()
            .unwrap_or_else(|error| panic!("build deps-cli first ({}): {error}", binary.display()))
    }
}

fn suggest(server: &mut Server, package: &str, mode: Option<&str>) -> crate::harness::Reply {
    let mut arguments = json!({"path": MANIFEST, "package": package});
    if let Some(mode) = mode {
        arguments
            .as_object_mut()
            .expect("object")
            .insert("mode".to_owned(), json!(mode));
    }
    server.call("suggest_update", arguments)
}

/// Byte offset of a zero-based line / UTF-16 column.
fn offset(content: &str, position: &Value) -> usize {
    let field = |name: &str| {
        position
            .get(name)
            .and_then(Value::as_u64)
            .expect("position")
    };
    let line = field("line");
    let mut units = field("character");
    let start: usize = content
        .split_inclusive('\n')
        .take(usize::try_from(line).expect("line fits"))
        .map(str::len)
        .sum();
    let mut end = start;
    for character in content.get(start..).expect("line start").chars() {
        if units == 0 {
            break;
        }
        units = units
            .checked_sub(u64::try_from(character.len_utf16()).expect("width"))
            .expect("position splits a character");
        end += character.len_utf8();
    }
    assert_eq!(units, 0, "position past the end");
    end
}

/// Applies the single edit of a `suggest_update` result, checking `current_text` against `range`.
fn apply(content: &str, body: &Value) -> String {
    let edits = objects_with(body, "new_text");
    let [edit] = edits.as_slice() else {
        panic!("exactly one edit expected: {body:#}");
    };
    let at = |pointer: &str| offset(content, edit.pointer(pointer).expect("range"));
    let start = at("/range/start");
    let end = at("/range/end");
    let slice = |range: std::ops::Range<usize>| content.get(range).expect("char boundary");
    assert_eq!(
        edit.get("current_text").and_then(Value::as_str),
        Some(slice(start..end)),
        "{edit:#}"
    );
    let new_text = edit
        .get("new_text")
        .and_then(Value::as_str)
        .expect("new_text");
    format!("{}{new_text}{}", slice(0..start), slice(end..content.len()))
}

#[test]
fn resolve_latest_returns_the_newest_tag_and_the_newest_satisfying_one() {
    let m = mocks(WORKFLOW, Tags::Served, Osv::Vulnerable);
    let mut server = m.server(CONFIG);

    let body = server
        .call(
            "resolve_latest",
            json!({"ecosystem": "github-actions", "package": "actions/checkout", "requirement": "v4"}),
        )
        .ok();

    let latest = body["latest"].as_str().expect("latest");
    assert!(latest.ends_with("5.0.0"), "{body:#}");
    let satisfying = body["latest_satisfying"].as_str().expect("satisfying");
    assert!(satisfying.ends_with("4.2.0"), "{body:#}");
    assert_eq!(body["yanked_latest"], false, "{body:#}");
    assert!(
        body["cooldown"].is_object() || body["cooldown"].is_string(),
        "{body:#}"
    );
}

#[test]
fn resolve_latest_distinguishes_a_miss_from_a_failed_registry() {
    let served = mocks(WORKFLOW, Tags::Served, Osv::Vulnerable);
    let failing = mocks(WORKFLOW, Tags::Failing, Osv::Vulnerable);
    let arguments = |package: &str| json!({"ecosystem": "github-actions", "package": package});

    let miss = served
        .server(CONFIG)
        .call("resolve_latest", arguments("actions/absent"));
    let failed = failing
        .server(CONFIG)
        .call("resolve_latest", arguments("actions/checkout"));

    assert_eq!(miss.kind(), "package_not_found");
    assert_eq!(failed.kind(), "registry_unavailable");
}

/// No requirement matcher exists for GitHub Actions, so the status says so and is counted.
#[test]
fn check_manifest_reports_latest_and_counts_an_unmodellable_requirement() {
    let m = mocks(WORKFLOW, Tags::Served, Osv::Vulnerable);
    let mut server = m.server(CONFIG);

    let body = server.check_path(MANIFEST).ok();

    let checkout = dependency(&body, "actions/checkout");
    assert!(
        checkout["latest"]
            .as_str()
            .is_some_and(|v| v.ends_with("5.0.0")),
        "{checkout:#}"
    );
    assert_eq!(
        checkout.get("latest_satisfying"),
        Some(&json!({"status": "unmodellable"})),
        "{checkout:#}"
    );
    assert!(
        checkout.get("trust").is_none(),
        "supply chain disabled: {checkout:#}"
    );
    let unresolved = &body["coverage"]["latest_satisfying_unresolved"];
    assert!(unresolved.as_u64().is_some_and(|n| n >= 1), "{body:#}");
}

#[test]
fn check_manifest_findings_equal_deps_cli_check() {
    let m = mocks(WORKFLOW, Tags::Served, Osv::Vulnerable);
    let body = m.server(CONFIG).check_path(MANIFEST).ok();

    let output = m.cli(&m.root.path, &["check", "--format", "json"]);

    let report: Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&output.stderr)));
    let shape = |findings: &Value| {
        let mut rows: Vec<String> = findings
            .as_array()
            .expect("findings")
            .iter()
            .map(|f| {
                json!([
                    f["category"],
                    f["severity"],
                    f["dependency_name"],
                    f["range"],
                    f["message"]
                ])
                .to_string()
            })
            .collect();
        rows.sort();
        rows
    };
    assert!(!shape(&report["findings"]).is_empty());
    assert_eq!(shape(&body["findings"]), shape(&report["findings"]));
    assert_eq!(body["summary"], report["summary"]);
}

#[test]
fn suggest_update_returns_the_exact_edit_and_writes_nothing() {
    for (mode, target) in [
        (None, "v5.0.0"),
        (Some("latest"), "v5.0.0"),
        (Some("security"), "v4.2.0"),
    ] {
        let m = mocks(WORKFLOW, Tags::Served, Osv::Vulnerable);
        let mut server = m.server(CONFIG);

        let body = suggest(&mut server, "actions/checkout", mode).ok();

        assert_eq!(
            apply(WORKFLOW, &body),
            WORKFLOW.replace("v4.1.0", target),
            "{mode:?}"
        );
        if mode == Some("security") {
            assert!(body.to_string().contains(ADVISORY), "{body:#}");
        }
        let on_disk = std::fs::read_to_string(m.root.path.join(MANIFEST)).expect("read");
        assert_eq!(on_disk, WORKFLOW);
    }
}

#[test]
fn suggest_update_edit_equals_what_deps_cli_update_writes() {
    for (mode, flags) in [("latest", &[][..]), ("security", &["--security-only"][..])] {
        let m = mocks(WORKFLOW, Tags::Served, Osv::Vulnerable);
        let body = suggest(&mut m.server(CONFIG), "actions/checkout", Some(mode)).ok();
        let copy = Tree::new();
        copy.write(MANIFEST, WORKFLOW);

        let args: Vec<&str> = ["update", "--package", "actions/checkout"]
            .into_iter()
            .chain(flags.iter().copied())
            .collect();
        let output = m.cli(&copy.path, &args);

        let written = std::fs::read_to_string(copy.path.join(MANIFEST)).expect("read");
        assert_ne!(
            written,
            WORKFLOW,
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(apply(WORKFLOW, &body), written, "{mode}");
    }
}

#[test]
fn suggest_update_range_counts_utf16_code_units() {
    let workflow = "on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - { name: \"\u{1d11e}\u{e9}\", uses: actions/checkout@v4.1.0 }\n";
    let m = mocks(workflow, Tags::Served, Osv::Vulnerable);

    let body = suggest(&mut m.server(CONFIG), "actions/checkout", None).ok();

    assert_eq!(apply(workflow, &body), workflow.replace("v4.1.0", "v5.0.0"));
}

#[test]
fn suggest_update_without_anything_to_change_reports_up_to_date() {
    let workflow = WORKFLOW.replace("v4.1.0", "v5.0.0");
    let m = mocks(&workflow, Tags::Served, Osv::Vulnerable);

    let body = suggest(&mut m.server(CONFIG), "actions/checkout", None).ok();

    assert!(objects_with(&body, "new_text").is_empty(), "{body:#}");
    assert!(
        objects_with(&body, "up_to_date")
            .iter()
            .any(|object| object["up_to_date"] == true),
        "{body:#}"
    );
}

#[test]
fn suggest_update_honours_update_ignore_from_the_explicit_config() {
    let m = mocks(WORKFLOW, Tags::Served, Osv::Vulnerable);
    let config = format!("{CONFIG}\n[[update.ignore]]\nname = \"actions/checkout\"\n");

    let body = suggest(&mut m.server(&config), "actions/checkout", None).ok();

    assert!(objects_with(&body, "new_text").is_empty(), "{body:#}");
}

#[test]
fn suggest_update_fails_closed() {
    let healthy = mocks(WORKFLOW, Tags::Served, Osv::Vulnerable);
    let registry_down = mocks(WORKFLOW, Tags::Failing, Osv::Vulnerable);
    let osv_down = mocks(WORKFLOW, Tags::Served, Osv::Failing);

    let undeclared = suggest(&mut healthy.server(CONFIG), "actions/cache", None);
    let registry = suggest(&mut registry_down.server(CONFIG), "actions/checkout", None);
    let unchecked = suggest(&mut osv_down.server(CONFIG), "actions/checkout", None);

    assert_eq!(undeclared.kind(), "not_declared");
    assert_eq!(registry.kind(), "registry_unavailable");
    assert_eq!(unchecked.kind(), "latest_check_failed");
}

#[test]
fn suggest_update_says_when_the_latest_version_was_not_checked_against_osv() {
    let m = mocks(WORKFLOW, Tags::Served, Osv::Vulnerable);
    let config = format!("{CONFIG}\n[diagnostics]\nvulnerabilities_enabled = false\n");

    let body = suggest(&mut m.server(&config), "actions/checkout", None).ok();

    assert_eq!(apply(WORKFLOW, &body), WORKFLOW.replace("v4.1.0", "v5.0.0"));
    assert!(
        objects_with(&body, "latest_osv_unchecked")
            .iter()
            .any(|object| object["latest_osv_unchecked"] == true),
        "{body:#}"
    );
}
