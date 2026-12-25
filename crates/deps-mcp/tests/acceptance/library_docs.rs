//! Acceptance tests (tester-owned) for #2592 / #2599, spec 110 Phase 1: the `library_docs` tool.
//!
//! Black box: the binary and the MCP wire contract only. Every registry is one `mockito` server
//! behind `DEPS_CLI_TEST_HTTP_MIRROR`, which sees `/<real host>/<real path>`.
//!
//! Wire names these tests rely on (searched at any depth): `untrusted` (the only place for
//! publisher text), `requested`, `served`, `method`, `exactness`, `availability`, `source_url`,
//! `retrieved_at`, `removed_content`, `truncated_fields`, `next`, `sections_total`.

#![expect(clippy::indexing_slicing, reason = "test code indexes JSON values")]

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use serde_json::{Value, json};

use crate::harness::{OFFLINE, Reply, Server, Setup, Tree};

const MARK: &str = "PUBLISHERTEXT";
const INDEX: &str = "/index.crates.io/wi/dg/widget";
pub(crate) const NUGET_INDEX: &str = r#"{"version":"3.0.0","resources":[{"@id":"https://api.nuget.org/v3-flatcontainer/","@type":"PackageBaseAddress/3.0.0"},{"@id":"https://api.nuget.org/v3/registration/","@type":"RegistrationsBaseUrl/3.6.0"}]}"#;

#[derive(Default)]
struct Answer {
    status: usize,
    location: Option<String>,
    body: String,
}

type Routes = HashMap<String, Answer>;

/// Records every request and answers from a route table; an unknown path is a 404.
pub(crate) struct Mirror {
    pub(crate) server: mockito::ServerGuard,
    routes: Arc<Mutex<Routes>>,
    log: Arc<Mutex<Vec<String>>>,
    _mock: mockito::Mock,
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn route<'a>(routes: &'a Routes, path: &str) -> Option<&'a Answer> {
    let bare = path.split('?').next().unwrap_or(path);
    routes.get(path).or_else(|| routes.get(bare))
}

impl Mirror {
    pub(crate) fn new() -> Self {
        let mut server = mockito::Server::new();
        let routes: Arc<Mutex<Routes>> = Arc::default();
        let log: Arc<Mutex<Vec<String>>> = Arc::default();
        let (status_routes, body_routes, seen) =
            (Arc::clone(&routes), Arc::clone(&routes), Arc::clone(&log));
        let mock = server
            .mock("GET", mockito::Matcher::Any)
            .with_status_code_from_request(move |request| {
                route(&lock(&status_routes), request.path_and_query())
                    .map_or(404, |answer| answer.status)
            })
            .with_header_from_request("location", {
                let routes = Arc::clone(&routes);
                move |request| {
                    route(&lock(&routes), request.path_and_query())
                        .and_then(|answer| answer.location.clone())
                        .unwrap_or_default()
                }
            })
            .with_body_from_request(move |request| {
                lock(&seen).push(request.path_and_query().to_owned());
                route(&lock(&body_routes), request.path_and_query())
                    .map(|answer| answer.body.clone().into_bytes())
                    .unwrap_or_default()
            })
            .expect_at_least(0)
            .create();
        Self {
            server,
            routes,
            log,
            _mock: mock,
        }
    }

    pub(crate) fn ok(&self, path: &str, body: impl Into<String>) -> &Self {
        self.status(path, 200, body)
    }

    pub(crate) fn status(&self, path: &str, status: usize, body: impl Into<String>) -> &Self {
        let answer = Answer {
            status,
            location: None,
            body: body.into(),
        };
        lock(&self.routes).insert(path.to_owned(), answer);
        self
    }

    fn redirect(&self, path: &str, location: &str) -> &Self {
        let answer = Answer {
            status: 302,
            location: Some(location.to_owned()),
            body: String::new(),
        };
        lock(&self.routes).insert(path.to_owned(), answer);
        self
    }

    pub(crate) fn requests(&self) -> Vec<String> {
        lock(&self.log).clone()
    }

    pub(crate) fn hits(&self, needle: &str) -> usize {
        self.requests()
            .iter()
            .filter(|p| p.contains(needle))
            .count()
    }

    pub(crate) fn clear(&self) {
        lock(&self.log).clear();
    }

    pub(crate) fn setup<'a>(&self, root: &'a Tree) -> Setup<'a> {
        Setup::new(&root.path)
            .env("DEPS_CLI_TEST_HTTP_MIRROR", self.server.url())
            .env("CARGO_HOME", root.path.join("cargo-home").to_string_lossy())
            .env("GOENV", "off")
            .env("GOPROXY", "https://proxy.golang.org")
            .env("GOPRIVATE", "corp.example/*")
            .env("GONOPROXY", "")
            .env("GONOSUMDB", "")
    }

    pub(crate) fn start(&self, root: &Tree) -> Server {
        self.setup(root).start()
    }
}

pub(crate) fn docs(server: &mut Server, arguments: Value) -> Reply {
    server.call("library_docs", arguments)
}

pub(crate) fn named(ecosystem: &str, package: &str, version: &str) -> Value {
    json!({"ecosystem": ecosystem, "package": package, "version": version})
}

pub(crate) fn find<'v>(value: &'v Value, key: &str) -> Option<&'v Value> {
    let mut pending = vec![value];
    while let Some(next) = pending.pop() {
        match next {
            Value::Object(map) => {
                if let Some(found) = map.get(key) {
                    return Some(found);
                }
                pending.extend(map.values());
            }
            Value::Array(items) => pending.extend(items),
            _ => {}
        }
    }
    None
}

#[track_caller]
fn assert_field(body: &Value, key: &str, expected: &str) {
    assert_eq!(
        find(body, key).and_then(Value::as_str),
        Some(expected),
        "{key}: {body:#}"
    );
}

pub(crate) fn untrusted(body: &Value) -> String {
    find(body, "untrusted").map_or_else(String::new, Value::to_string)
}

fn without_untrusted(mut body: Value) -> String {
    let mut pending = vec![&mut body];
    while let Some(next) = pending.pop() {
        match next {
            Value::Object(map) => {
                map.remove("untrusted");
                pending.extend(map.values_mut());
            }
            Value::Array(items) => pending.extend(items),
            _ => {}
        }
    }
    body.to_string()
}

#[track_caller]
fn assert_retrieved_at(body: &Value) {
    let at = find(body, "retrieved_at").and_then(Value::as_str);
    let at = at.unwrap_or_else(|| panic!("no retrieved_at: {body:#}"));
    assert!(
        at.len() == 20 && at.ends_with('Z'),
        "RFC 3339 seconds: {at}"
    );
}

/// An answer that carries no document, as a failure kind or an `availability`.
#[track_caller]
pub(crate) fn assert_refused(reply: Reply, expected: &str) {
    match reply {
        Reply::Tool {
            is_error: false,
            body,
        } => assert_field(&body, "availability", expected),
        reply => assert_eq!(reply.kind(), expected),
    }
}

fn crate_record(version: &str, extra: &Value) -> String {
    let mut record = json!({
        "crate": "widget", "num": version, "yanked": false,
        "description": format!("{MARK} description"),
        "repository": "https://github.com/owner/widget",
        "homepage": "https://widget.example/",
        "documentation": "https://docs.rs/widget",
    });
    for (key, value) in extra.as_object().into_iter().flatten() {
        record[key.as_str()] = value.clone();
    }
    json!({ "version": record }).to_string()
}

fn publish_crate(mirror: &Mirror, versions: &[&str]) {
    let index: Vec<String> = versions
        .iter()
        .map(|v| {
            format!(r#"{{"name":"widget","vers":"{v}","yanked":false,"features":{{}},"deps":[]}}"#)
        })
        .collect();
    mirror.ok(INDEX, index.join("\n"));
    for v in versions {
        mirror
            .ok(
                &format!("/crates.io/api/v1/crates/widget/{v}"),
                crate_record(v, &json!({})),
            )
            .ok(
                &readme_path(v),
                format!("<h1>Widget</h1><p>{MARK} readme of {v}</p>"),
            );
    }
}

fn readme_path(version: &str) -> String {
    format!("/static.crates.io/readmes/widget/widget-{version}.html")
}

fn cargo_project(root: &Tree, dependencies: &str, locked: &[&str]) {
    root.write(
        "Cargo.toml",
        &format!(
            "[package]\nname = \"p\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n{dependencies}\n"
        ),
    );
    if locked.is_empty() {
        return;
    }
    let mut packages = String::new();
    for v in locked {
        packages.push_str(&format!(
            "[[package]]\nname = \"widget\"\nversion = \"{v}\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n"
        ));
    }
    let edges: Vec<String> = locked.iter().map(|v| format!("\"widget {v}\"")).collect();
    root.write(
        "Cargo.lock",
        &format!(
            "version = 3\n\n[[package]]\nname = \"p\"\nversion = \"0.1.0\"\ndependencies = [{}]\n\n{packages}",
            edges.join(", ")
        ),
    );
}

fn in_project(ecosystem: &str) -> Value {
    let path = if ecosystem == "cargo" {
        "Cargo.toml"
    } else {
        "package.json"
    };
    json!({"path": path, "package": "widget"})
}

/// US-001, FR-002, FR-004: the locked, non-latest version is requested and served.
#[test]
fn library_docs_locked_version_is_served_with_provenance() {
    let mirror = Mirror::new();
    publish_crate(&mirror, &["1.0.0", "1.5.0"]);
    let root = Tree::new();
    cargo_project(&root, "[dependencies]\nwidget = \"1.0\"", &["1.0.0"]);
    let mut server = mirror.start(&root);

    let body = docs(&mut server, in_project("cargo")).ok();

    assert_field(&body, "requested", "1.0.0");
    assert_field(&body, "served", "1.0.0");
    assert_field(&body, "method", "lockfile");
    assert_field(&body, "exactness", "release");
    assert!(
        find(&body, "source_url")
            .and_then(Value::as_str)
            .is_some_and(|url| url.starts_with("https://") && url.contains("1.0.0")),
        "{body:#}"
    );
    assert_retrieved_at(&body);
    let text = untrusted(&body);
    assert!(text.contains("readme of 1.0.0"), "{body:#}");
    assert!(text.contains("https://github.com/owner/widget"), "{body:#}");
    assert!(!without_untrusted(body).contains(MARK));
    assert_eq!(mirror.hits("1.5.0"), 0, "{:?}", mirror.requests());
}

/// NFR-PERF-001: 2 requests cold; the immutable README is never fetched again.
#[test]
fn library_docs_cargo_explicit_requests_and_immutable_reuse() {
    let mirror = Mirror::new();
    publish_crate(&mirror, &["1.0.0"]);
    let root = Tree::new();
    let mut server = mirror.start(&root);

    let first = docs(&mut server, named("cargo", "widget", "1.0.0")).ok();
    let cold = mirror.requests();
    mirror.clear();
    let second = docs(&mut server, named("cargo", "widget", "1.0.0")).ok();

    assert_eq!(cold.len(), 2, "{cold:?}");
    assert_eq!(
        mirror.hits("static.crates.io"),
        0,
        "{:?}",
        mirror.requests()
    );
    assert!(mirror.requests().len() <= 1, "{:?}", mirror.requests());
    assert_eq!(untrusted(&first), untrusted(&second));
    assert_retrieved_at(&second);
}

#[test]
fn library_docs_name_only_latest_stays_within_three_requests() {
    let mirror = Mirror::new();
    publish_crate(&mirror, &["1.0.0", "2.0.0"]);
    let root = Tree::new();
    let mut server = mirror.start(&root);

    let body = docs(
        &mut server,
        json!({"ecosystem": "cargo", "package": "widget"}),
    )
    .ok();

    assert_field(&body, "served", "2.0.0");
    assert_field(&body, "method", "latest");
    assert_eq!(mirror.requests().len(), 3, "{:?}", mirror.requests());
}

#[test]
fn library_docs_requirement_without_lock_selects_newest_admitted() {
    let mirror = Mirror::new();
    publish_crate(&mirror, &["1.0.0", "1.5.0", "2.0.0"]);
    let root = Tree::new();
    cargo_project(&root, "[dependencies]\nwidget = \"1.0\"", &[]);
    let mut server = mirror.start(&root);

    let body = docs(&mut server, in_project("cargo")).ok();

    assert_field(&body, "served", "1.5.0");
    assert_field(&body, "method", "requirement");
}

#[test]
fn library_docs_explicit_version_overrides_and_reports_the_locked_one() {
    let mirror = Mirror::new();
    publish_crate(&mirror, &["1.0.0", "1.5.0"]);
    let root = Tree::new();
    cargo_project(&root, "[dependencies]\nwidget = \"1.0\"", &["1.0.0"]);
    let mut server = mirror.start(&root);

    let body = docs(
        &mut server,
        json!({"path": "Cargo.toml", "package": "widget", "version": "1.5.0"}),
    )
    .ok();

    assert_field(&body, "served", "1.5.0");
    assert_field(&body, "method", "explicit");
    assert_field(&body, "locked", "1.0.0");
}

/// FR-003: one admitted lock entry of a duplicated crate is not ambiguous.
#[test]
fn library_docs_duplicated_crate_with_one_admitted_version_is_selected() {
    let mirror = Mirror::new();
    publish_crate(&mirror, &["1.0.0", "2.0.0"]);
    let root = Tree::new();
    cargo_project(
        &root,
        "[dependencies]\nwidget = \"1.0\"",
        &["1.0.0", "2.0.0"],
    );
    let mut server = mirror.start(&root);

    let body = docs(&mut server, in_project("cargo")).ok();

    assert_field(&body, "served", "1.0.0");
}

#[test]
fn library_docs_two_different_declarations_are_ambiguous() {
    let mirror = Mirror::new();
    publish_crate(&mirror, &["1.0.0", "2.0.0"]);
    let root = Tree::new();
    cargo_project(
        &root,
        "[dependencies]\nwidget = \"1.0\"\n\n[dev-dependencies]\nold = { package = \"widget\", version = \"2.0\" }",
        &["1.0.0", "2.0.0"],
    );
    let mut server = mirror.start(&root);

    let (kind, message) = docs(&mut server, in_project("cargo")).failure();

    assert_eq!(kind, "version_ambiguous");
    assert!(
        message.contains("1.0.0") && message.contains("2.0.0"),
        "candidates are listed: {message}"
    );
}

#[test]
fn library_docs_nested_npm_copy_is_not_ambiguous() {
    let mirror = Mirror::new();
    mirror.ok(
        "/registry.npmjs.org/widget",
        packument(&format!("{MARK} npm")),
    );
    let root = Tree::new();
    root.write(
        "package.json",
        r#"{"name":"p","dependencies":{"widget":"^1.0.0"}}"#,
    );
    root.write(
        "package-lock.json",
        r#"{"name":"p","lockfileVersion":3,"packages":{"":{"name":"p","dependencies":{"widget":"^1.0.0"}},"node_modules/widget":{"version":"1.0.0"},"node_modules/a/node_modules/widget":{"version":"2.0.0"}}}"#,
    );
    let mut server = mirror.start(&root);

    let body = docs(&mut server, in_project("npm")).ok();

    assert_field(&body, "requested", "1.0.0");
    assert_eq!(find(&body, "served"), None, "{body:#}");
}

#[test]
fn library_docs_undeclared_package_is_not_picked_silently() {
    let mirror = Mirror::new();
    let root = Tree::new();
    cargo_project(&root, "[dependencies]\n", &[]);
    let mut server = mirror.start(&root);

    let kind = docs(&mut server, in_project("cargo")).kind();

    assert!(
        kind == "not_declared" || kind == "version_unselectable",
        "{kind}"
    );
}

/// FR-006: no neighbouring version stands in.
#[test]
fn library_docs_missing_version_fails() {
    let mirror = Mirror::new();
    publish_crate(&mirror, &["1.0.0"]);
    let root = Tree::new();
    let mut server = mirror.start(&root);

    let kind = docs(&mut server, named("cargo", "widget", "9.9.9")).kind();

    assert_eq!(kind, "version_not_found");
    assert_eq!(mirror.hits("1.0.0"), 0, "{:?}", mirror.requests());
}

#[test]
fn library_docs_yanked_version_is_served_and_flagged() {
    let mirror = Mirror::new();
    publish_crate(&mirror, &["1.0.0"]);
    mirror.ok(
        "/crates.io/api/v1/crates/widget/1.0.0",
        crate_record("1.0.0", &json!({"yanked": true})),
    );
    let root = Tree::new();
    let mut server = mirror.start(&root);

    let body = docs(&mut server, named("cargo", "widget", "1.0.0")).ok();

    assert_eq!(find(&body, "yanked"), Some(&Value::Bool(true)), "{body:#}");
    assert!(untrusted(&body).contains("readme of 1.0.0"));
}

/// Edge cases: an absent README is `not_published`, a failing host is not.
#[test]
fn library_docs_absent_readme_is_not_published() {
    let mirror = Mirror::new();
    publish_crate(&mirror, &["1.0.0"]);
    mirror.status(&readme_path("1.0.0"), 404, "");
    let root = Tree::new();
    let mut server = mirror.start(&root);

    let body = docs(&mut server, named("cargo", "widget", "1.0.0")).ok();

    assert_field(&body, "availability", "not_published");
}

#[test]
fn library_docs_transient_failure_is_unavailable() {
    for status in [500, 429] {
        let mirror = Mirror::new();
        publish_crate(&mirror, &["1.0.0"]);
        mirror.status("/crates.io/api/v1/crates/widget/1.0.0", status, "");
        let root = Tree::new();
        let mut server = mirror.start(&root);

        let kind = docs(&mut server, named("cargo", "widget", "1.0.0")).kind();

        assert_eq!(kind, "docs_unavailable", "status {status}");
    }
}

/// NFR-SEC-005: a redirect off the allow-list is refused.
#[test]
fn library_docs_redirect_outside_the_allow_list_is_not_followed() {
    let mirror = Mirror::new();
    publish_crate(&mirror, &["1.0.0"]);
    mirror.redirect(&readme_path("1.0.0"), "https://evil.example/readme.html");
    mirror.ok("/evil.example/readme.html", "<p>stolen</p>");
    let root = Tree::new();
    let mut server = mirror.start(&root);

    let (kind, message) = docs(&mut server, named("cargo", "widget", "1.0.0")).failure();

    assert_eq!(kind, "docs_unavailable", "{message}");
    assert!(!message.contains("stolen"), "{message}");
    assert_eq!(mirror.hits("evil.example"), 0, "{:?}", mirror.requests());
}

#[test]
fn library_docs_readme_over_the_document_cap_is_too_large() {
    let mirror = Mirror::new();
    publish_crate(&mirror, &["1.0.0"]);
    mirror.ok(
        &readme_path("1.0.0"),
        format!("<p>{}</p>", "word ".repeat(900_000)),
    );
    let root = Tree::new();
    let mut server = mirror.start(&root);

    let kind = docs(&mut server, named("cargo", "widget", "1.0.0")).kind();

    assert_eq!(kind, "too_large");
}

/// FR-009 and #2599: cached documents answer offline; anything else fails without a request.
#[test]
fn library_docs_offline_serves_cache_and_nothing_else() {
    let mirror = Mirror::new();
    publish_crate(&mirror, &["1.0.0", "1.5.0"]);
    let root = Tree::new();
    let home = Tree::new();
    let shared = home.path.to_string_lossy().into_owned();
    // macOS: the disk cache creates its root only directly under an existing parent.
    std::fs::create_dir_all(home.path.join("Library/Caches")).expect("mkdir");
    let start = |config: Option<&'static str>| {
        let mut setup = mirror
            .setup(&root)
            .env("HOME", shared.clone())
            .env("XDG_CACHE_HOME", format!("{shared}/cache"))
            .env("LOCALAPPDATA", shared.clone());
        if let Some(toml) = config {
            setup = setup.config(toml);
        }
        setup.start()
    };
    let mut online = start(None);
    let cached = docs(&mut online, named("cargo", "widget", "1.0.0")).ok();
    assert!(online.close().success());
    mirror.clear();

    let mut offline = start(Some(OFFLINE));
    let body = docs(&mut offline, named("cargo", "widget", "1.0.0")).ok();
    let kind = docs(&mut offline, named("cargo", "widget", "1.5.0")).kind();

    assert_eq!(untrusted(&body), untrusted(&cached));
    assert_retrieved_at(&body);
    assert!(
        kind == "docs_unavailable" || kind == "unavailable_offline",
        "{kind}"
    );
    assert!(mirror.requests().is_empty(), "{:?}", mirror.requests());
}

const INVISIBLE: [char; 8] = [
    '\u{1b}',
    '\u{9b}',
    '\u{200b}',
    '\u{202e}',
    '\u{e0041}',
    '\u{fe0f}',
    '\u{3164}',
    '\r',
];

fn pypi_json(description: &str, content_type: &str, project_urls: &Value) -> String {
    json!({"info": {
        "name": "widget", "version": "1.0.0", "summary": "a widget",
        "description": description, "description_content_type": content_type,
        "project_urls": project_urls, "yanked": false,
    }, "urls": []})
    .to_string()
}

fn pypi_docs(description: &str, content_type: &str, project_urls: &Value) -> Value {
    let mirror = Mirror::new();
    mirror.ok(
        "/pypi.org/pypi/widget/1.0.0/json",
        pypi_json(description, content_type, project_urls),
    );
    let root = Tree::new();
    let mut server = mirror.start(&root);
    let body = docs(&mut server, named("pypi", "widget", "1.0.0")).ok();
    assert_eq!(mirror.requests().len(), 1, "{:?}", mirror.requests());
    body
}

#[track_caller]
fn assert_absent(text: &str, forbidden: &[&str]) {
    for needle in forbidden {
        assert!(!text.contains(needle), "{needle:?} survived: {text}");
    }
}

/// NFR-SEC-002, SC-004.
#[test]
fn library_docs_markdown_is_sanitised() {
    let hostile = "# Title\r\n\r\n\
        vis\u{200b}ible \u{1b}[31mred\u{1b}[0m \u{202e}\u{e0041}\u{fe0f}\u{3164}\u{9b} &#27;[32mgreen\n\n\
        <!-- SECRET1 -->\n<script>SECRET2</script>\n<div hidden>SECRET3</div>\n\
        <span style=\"display: none\">SECRET4</span>\n<div aria-hidden=\"true\">SECRET5</div>\n\
        <p style=\"visibility:hidden\">SECRET6</p>\n\
        ![alt](https://evil.example/leak1) <img src=\"https://evil.example/leak2\">\n\n\
        [js](javascript:alert(1)) [data](data:text/html;base64,AAAA) [plain](http://plain.example/x) [fine](https://ok.example/d)\n\n\
        Vec<String> stays.\n\n```html\n<!-- SECRET7 -->\n```\n\n## Second\n\ntext\n";

    let body = pypi_docs(hostile, "text/markdown", &json!({}));
    let text = untrusted(&body);

    assert_absent(
        &body.to_string(),
        &[
            "SECRET",
            "evil.example",
            "javascript:",
            "data:text",
            "plain.example",
            "[31m",
            "[32m",
        ],
    );
    assert_absent(&text, &["\\u001b", "\\r"]);
    for c in INVISIBLE {
        assert!(
            !body.to_string().contains(c),
            "U+{:04X} survived",
            u32::from(c)
        );
    }
    for kept in [
        "visible",
        "red",
        "green",
        "https://ok.example/d",
        "Vec< String>",
        "Title",
        "Second",
        "plain",
        "fine",
    ] {
        assert!(text.contains(kept), "{kept} lost: {text}");
    }
    assert!(text.contains("\\n"), "newlines are preserved: {text}");
    assert!(find(&body, "removed_content").is_some(), "{body:#}");
}

#[test]
fn library_docs_rst_is_sanitised() {
    let hostile = "Title\n=====\n\n.. SECRET1 comment\n   SECRET2 body\n\n\
        .. image:: https://evil.example/leak\n\n.. raw:: html\n\n   <p>SECRET3</p>\n\n\
        See `docs <http://plain.example/x>`_ and `good <https://ok.example/d>`_.\n";

    let body = pypi_docs(hostile, "text/x-rst", &json!({}));

    assert_absent(
        &body.to_string(),
        &["SECRET", "evil.example", "plain.example"],
    );
    assert!(
        untrusted(&body).contains("https://ok.example/d"),
        "{body:#}"
    );
}

#[test]
fn library_docs_crates_html_is_sanitised() {
    let mirror = Mirror::new();
    publish_crate(&mirror, &["1.0.0"]);
    mirror.ok(
        &readme_path("1.0.0"),
        "<h1>Widget</h1><!-- SECRET1 --><style>SECRET2</style><div hidden>SECRET3</div>\
         <p>shown &amp; kept</p><img src=\"https://evil.example/leak\">\
         <a href=\"javascript:alert(1)\">click</a>",
    );
    let root = Tree::new();
    let mut server = mirror.start(&root);

    let body = docs(&mut server, named("cargo", "widget", "1.0.0")).ok();

    assert_absent(
        &body.to_string(),
        &["SECRET", "evil.example", "javascript:", "<h1>", "<p>"],
    );
    assert!(untrusted(&body).contains("shown & kept"), "{body:#}");
}

/// NFR-SEC-006 as narrowed: https only, no credentials.
#[test]
fn library_docs_metadata_links_are_https_without_credentials() {
    let body = pypi_docs(
        "readme",
        "text/markdown",
        &json!({
            "Documentation": "https://ok.example/docs",
            "Homepage": "http://plain.example/",
            "Repository": "https://user:pw@creds.example/r",
            "Changelog": "javascript:alert(1)",
        }),
    );

    assert!(
        untrusted(&body).contains("https://ok.example/docs"),
        "{body:#}"
    );
    assert_absent(
        &body.to_string(),
        &["plain.example", "creds.example", "javascript:"],
    );
}

#[test]
fn library_docs_long_metadata_is_truncated_and_stated() {
    let mirror = Mirror::new();
    publish_crate(&mirror, &["1.0.0"]);
    mirror.ok(
        "/crates.io/api/v1/crates/widget/1.0.0",
        crate_record("1.0.0", &json!({"description": "d".repeat(10_000)})),
    );
    let root = Tree::new();
    let mut server = mirror.start(&root);

    let body = docs(&mut server, named("cargo", "widget", "1.0.0")).ok();

    assert!(untrusted(&body).matches('d').count() < 3000);
    assert!(
        find(&body, "truncated_fields").is_some_and(|f| f.to_string().contains("description")),
        "{body:#}"
    );
}

/// FR-008, NFR-SEC-003: bounded, deterministic, complete through `next`.
#[test]
fn library_docs_large_readme_is_paged_by_section() {
    let filler = "lorem ipsum \"quoted\" ".repeat(60);
    let sections: Vec<String> = (0..60)
        .map(|i| format!("## Heading {i}\n\n{filler} end-of-{i}\n\n"))
        .collect();
    let readme = sections.concat();
    let mirror = Mirror::new();
    mirror.ok(
        "/pypi.org/pypi/widget/1.0.0/json",
        pypi_json(&readme, "text/markdown", &json!({})),
    );
    let root = Tree::new();
    let mut server = mirror.start(&root);
    let request = named("pypi", "widget", "1.0.0");

    let first = docs(&mut server, request.clone()).ok();
    let again = docs(&mut server, request.clone()).ok();
    assert_eq!(untrusted(&first), untrusted(&again));
    assert!(find(&first, "sections_total").is_some(), "{first:#}");

    let mut body = first;
    let mut all = String::new();
    let mut calls = 0;
    loop {
        let text = untrusted(&body);
        assert!(text.len() <= 16 * 1024, "{} bytes", text.len());
        all.push_str(&text);
        let Some(next) = find(&body, "next").filter(|n| !n.is_null()).cloned() else {
            break;
        };
        calls += 1;
        assert!(calls < 100, "`next` does not terminate");
        let mut arguments = request.clone();
        arguments["section"] = next;
        body = docs(&mut server, arguments).ok();
    }

    assert!(calls > 0, "the document exceeds one response");
    for i in 0..60 {
        assert!(
            all.contains(&format!("end-of-{i}")),
            "section {i} is unreachable"
        );
    }
}

#[test]
fn library_docs_unknown_section_is_invalid_input() {
    let mirror = Mirror::new();
    publish_crate(&mirror, &["1.0.0"]);
    let root = Tree::new();
    let mut server = mirror.start(&root);
    let mut arguments = named("cargo", "widget", "1.0.0");
    let listed = docs(&mut server, arguments.clone()).ok();
    let id = find(&listed, "sections")
        .and_then(|sections| find(sections, "id"))
        .unwrap_or_else(|| panic!("no section ids: {listed:#}"));
    arguments["section"] = if id.is_string() {
        json!("9999")
    } else {
        json!(9999)
    };

    assert_eq!(docs(&mut server, arguments).kind(), "invalid_input");
}

/// NFR-SEC-007, SC-005.
#[test]
fn library_docs_private_sources_are_never_looked_up() {
    let mirror = Mirror::new();
    let root = Tree::new();
    cargo_project(
        &root,
        "[dependencies]\nlocal = { path = \"local\" }\nforked = { git = \"https://github.com/o/forked\" }",
        &[],
    );
    root.write(
        "local/Cargo.toml",
        "[package]\nname = \"local\"\nversion = \"0.1.0\"\n",
    );
    let mut server = mirror.start(&root);

    for package in ["local", "forked"] {
        let reply = docs(
            &mut server,
            json!({"path": "Cargo.toml", "package": package}),
        );
        assert_refused(reply, "private_source");
    }
    let go = docs(&mut server, named("go", "corp.example/secret", "v1.0.0"));
    assert_refused(go, "private_source");

    assert!(mirror.requests().is_empty(), "{:?}", mirror.requests());
}

/// F1: the existing tool stops sending GOPRIVATE names to the public proxy.
#[test]
fn resolve_latest_goprivate_module_is_not_sent_to_public_hosts() {
    let mirror = Mirror::new();
    let root = Tree::new();
    let mut server = mirror.start(&root);

    server.call(
        "resolve_latest",
        json!({"ecosystem": "go", "package": "corp.example/secret"}),
    );

    assert_eq!(mirror.hits("corp.example"), 0, "{:?}", mirror.requests());
}

#[test]
fn library_docs_ecosystems_without_a_source_are_unsupported_without_requests() {
    let mirror = Mirror::new();
    let root = Tree::new();
    let mut server = mirror.start(&root);

    for (ecosystem, package) in [
        ("swift", "apple/swift-nio"),
        ("github-actions", "actions/checkout"),
        ("pre-commit", "pre-commit/pre-commit-hooks"),
        ("gitlab-ci", "components/sast/sast"),
    ] {
        let body = docs(&mut server, named(ecosystem, package, "1.0.0")).ok();
        assert_field(&body, "availability", "unsupported");
        assert!(body.to_string().contains(package), "{ecosystem}: {body:#}");
    }
    assert!(mirror.requests().is_empty(), "{:?}", mirror.requests());
}

fn packument(readme: &str) -> String {
    json!({
        "name": "widget", "dist-tags": {"latest": "2.0.0"}, "readme": readme,
        "versions": {
            "1.0.0": {"name": "widget", "version": "1.0.0", "homepage": "https://ok.example/1"},
            "2.0.0": {"name": "widget", "version": "2.0.0", "homepage": "https://ok.example/2"},
        },
    })
    .to_string()
}

#[test]
fn library_docs_npm_readme_is_labelled_package_level() {
    for (ecosystem, package) in [("npm", "widget"), ("deno", "npm:widget")] {
        let mirror = Mirror::new();
        mirror.ok(
            "/registry.npmjs.org/widget",
            packument(&format!("{MARK} npm readme")),
        );
        let root = Tree::new();
        let mut server = mirror.start(&root);

        let body = docs(&mut server, named(ecosystem, package, "1.0.0")).ok();

        assert_field(&body, "exactness", "package_level");
        assert!(untrusted(&body).contains("npm readme"), "{body:#}");
        assert_field(&body, "requested", "1.0.0");
        assert_eq!(find(&body, "served"), None, "{body:#}");
        assert_eq!(mirror.requests().len(), 1, "{:?}", mirror.requests());
    }
}

#[test]
fn library_docs_npm_readme_over_the_cap_is_too_large() {
    let mirror = Mirror::new();
    mirror.ok(
        "/registry.npmjs.org/widget",
        packument(&"word ".repeat(900_000)),
    );
    let root = Tree::new();
    let mut server = mirror.start(&root);

    let kind = docs(&mut server, named("npm", "widget", "1.0.0")).kind();

    assert_eq!(kind, "too_large");
}

fn assert_release_readme(body: &Value, marker: &str) {
    assert_field(body, "exactness", "release");
    assert_field(
        body,
        "served",
        find(body, "requested")
            .and_then(Value::as_str)
            .unwrap_or("?"),
    );
    assert!(untrusted(body).contains(marker), "{body:#}");
    assert_retrieved_at(body);
}

fn publish_go(mirror: &Mirror) {
    mirror
        .ok(
            "/proxy.golang.org/example.com/widget/@v/v1.0.0.info",
            r#"{"Version":"v1.0.0","Time":"2020-01-01T00:00:00Z"}"#,
        )
        .ok("/proxy.golang.org/example.com/widget/@v/list", "v1.0.0\n");
}

#[test]
fn library_docs_go_readme_is_release() {
    let mirror = Mirror::new();
    publish_go(&mirror);
    mirror.ok(
        "/pkg.go.dev/v1/module/example.com/widget",
        json!({
            "path": "example.com/widget", "version": "v1.0.0",
            "repoUrl": "https://github.com/owner/widget",
            "deprecated": false, "retracted": false,
            "readme": {"filepath": "README.md", "contents": "# W\n\ngo readme"},
        })
        .to_string(),
    );
    let root = Tree::new();
    let mut server = mirror.start(&root);

    let body = docs(&mut server, named("go", "example.com/widget", "v1.0.0")).ok();

    assert_release_readme(&body, "go readme");
    assert_eq!(mirror.requests().len(), 2, "{:?}", mirror.requests());
}

/// The beta API answering 404 for a confirmed version is not "no such version".
#[test]
fn library_docs_go_missing_module_record_is_unavailable() {
    let mirror = Mirror::new();
    publish_go(&mirror);
    let root = Tree::new();
    let mut server = mirror.start(&root);

    let kind = docs(&mut server, named("go", "example.com/widget", "v1.0.0")).kind();

    assert_eq!(kind, "docs_unavailable");
}

pub(crate) fn publish_nuget(mirror: &Mirror, declares_readme: bool) {
    let readme = if declares_readme {
        "<readme>README.md</readme>"
    } else {
        ""
    };
    mirror
        .ok("/api.nuget.org/v3/index.json", NUGET_INDEX)
        .ok(
            "/api.nuget.org/v3-flatcontainer/widget/index.json",
            r#"{"versions":["1.0.0"]}"#,
        )
        .ok(
            "/api.nuget.org/v3/registration/widget/index.json",
            r#"{"items":[{"lower":"1.0.0","upper":"1.0.0","items":[{"catalogEntry":{"version":"1.0.0","listed":true}}]}]}"#,
        )
        .ok(
            "/api.nuget.org/v3-flatcontainer/widget/1.0.0/widget.nuspec",
            format!(
                "<?xml version=\"1.0\"?><package><metadata><id>Widget</id><version>1.0.0</version>{readme}<description>d</description><projectUrl>https://ok.example/</projectUrl></metadata></package>"
            ),
        )
        .ok(
            "/api.nuget.org/v3-flatcontainer/widget/1.0.0/readme",
            "# W\n\nnuget readme",
        );
}

#[test]
fn library_docs_nuget_explicit_is_four_requests_then_cached() {
    let mirror = Mirror::new();
    publish_nuget(&mirror, true);
    let root = Tree::new();
    let mut server = mirror.start(&root);

    let body = docs(&mut server, named("nuget", "Widget", "1.0.0")).ok();
    let cold = mirror.requests();
    mirror.clear();
    docs(&mut server, named("nuget", "Widget", "1.0.0")).ok();

    assert_release_readme(&body, "nuget readme");
    assert_eq!(cold.len(), 4, "{cold:?}");
    // Listing state can change after publication, so it alone is asked again.
    assert_eq!(
        mirror.requests(),
        ["/api.nuget.org/v3/registration/widget/index.json"]
    );
}

/// #2603: a version spelled with a zero revision is the same release.
#[test]
fn library_docs_nuget_accepts_a_four_part_version() {
    let mirror = Mirror::new();
    publish_nuget(&mirror, true);
    let root = Tree::new();
    let mut server = mirror.start(&root);

    let body = docs(&mut server, named("nuget", "Widget", "1.0.0.0")).ok();

    assert_release_readme(&body, "nuget readme");
}

/// #2603 / #2622: a withdrawn and deprecated release says so, also when it has a README.
#[test]
fn library_docs_nuget_reports_unlisted_and_deprecated_releases() {
    let withdrawn = r#"{"items":[{"lower":"1.0.0","upper":"1.0.0","items":[{"catalogEntry":{"version":"1.0.0","listed":false,"deprecation":{"reasons":["Legacy"]}}}]}]}"#;
    let mirror = Mirror::new();
    publish_nuget(&mirror, false);
    mirror.ok(
        "/api.nuget.org/v3/registration/widget/index.json",
        withdrawn,
    );
    let root = Tree::new();
    let mut server = mirror.start(&root);

    let body = docs(&mut server, named("nuget", "Widget", "1.0.0")).ok();

    assert_eq!(find(&body, "unlisted"), Some(&json!(true)), "{body:#}");
    assert!(untrusted(&body).contains("legacy package"), "{body:#}");

    let with_readme = Mirror::new();
    publish_nuget(&with_readme, true);
    with_readme.ok(
        "/api.nuget.org/v3/registration/widget/index.json",
        withdrawn,
    );
    let mut server = with_readme.start(&root);
    let body = docs(&mut server, named("nuget", "Widget", "1.0.0")).ok();

    assert_release_readme(&body, "nuget readme");
    assert_eq!(find(&body, "unlisted"), Some(&json!(true)), "{body:#}");
    assert!(untrusted(&body).contains("legacy package"), "{body:#}");
}

/// #2604: a source that refuses to answer is unavailable, not missing the version.
#[test]
fn library_docs_a_refused_document_is_unavailable() {
    for (ecosystem, package, path) in [
        (
            "maven",
            "com.example:widget",
            "/repo1.maven.org/maven2/com/example/widget/1.0.0/widget-1.0.0.pom",
        ),
        (
            "deno",
            "@scope/widget",
            "/jsr.io/@scope/widget/1.0.0_meta.json",
        ),
    ] {
        for (status, expected) in [(403, "docs_unavailable"), (404, "version_not_found")] {
            let mirror = Mirror::new();
            mirror.status(path, status, "");
            let root = Tree::new();
            let mut server = mirror.start(&root);

            let reply = docs(&mut server, named(ecosystem, package, "1.0.0"));

            assert_eq!(reply.kind(), expected, "{ecosystem} {status}");
        }
    }
}

#[test]
fn library_docs_nuget_without_a_readme_is_not_published() {
    let mirror = Mirror::new();
    publish_nuget(&mirror, false);
    let root = Tree::new();
    let mut server = mirror.start(&root);

    let body = docs(&mut server, named("nuget", "Widget", "1.0.0")).ok();

    assert_field(&body, "availability", "not_published");
    assert_eq!(mirror.hits("/readme"), 0, "{:?}", mirror.requests());
}

#[test]
fn library_docs_jsr_readme_is_release() {
    let mirror = Mirror::new();
    mirror
        .ok(
            "/jsr.io/@scope/widget/1.0.0_meta.json",
            r#"{"manifest":{"/README.md":{"size":20,"checksum":"sha256-00"}},"exports":{}}"#,
        )
        .ok("/jsr.io/@scope/widget/1.0.0/README.md", "# W\n\njsr readme");
    let root = Tree::new();
    let mut server = mirror.start(&root);

    let body = docs(&mut server, named("deno", "@scope/widget", "1.0.0")).ok();

    assert_release_readme(&body, "jsr readme");
    assert_eq!(mirror.requests().len(), 2, "{:?}", mirror.requests());
}

/// FR-007: links only, one request each.
#[test]
fn library_docs_links_only_ecosystems_make_one_request() {
    let repository = "https://github.com/owner/widget";
    let pom = format!(
        "<project><modelVersion>4.0.0</modelVersion><groupId>com.example</groupId><artifactId>widget</artifactId><version>1.0.0</version><url>https://ok.example/</url><scm><url>{repository}</url></scm></project>"
    );
    let version = json!({"version": "1.0.0", "pubspec": {"name": "widget", "version": "1.0.0", "repository": repository}});
    let cases = [
        (
            "dart",
            "widget",
            "/pub.dev/api/packages/widget",
            json!({"name": "widget", "latest": version, "versions": [version]}).to_string(),
        ),
        (
            "bundler",
            "widget",
            "/rubygems.org/api/v2/rubygems/widget/versions/1.0.0.json",
            json!({"name": "widget", "version": "1.0.0", "source_code_uri": repository, "yanked": false}).to_string(),
        ),
        (
            "composer",
            "vendor/widget",
            "/repo.packagist.org/p2/vendor/widget.json",
            json!({"packages": {"vendor/widget": [{"version": "1.0.0", "version_normalized": "1.0.0.0", "source": {"type": "git", "url": repository}}]}}).to_string(),
        ),
        (
            "maven",
            "com.example:widget",
            "/repo1.maven.org/maven2/com/example/widget/1.0.0/widget-1.0.0.pom",
            pom.clone(),
        ),
        (
            "gradle",
            "com.example:widget",
            "/repo1.maven.org/maven2/com/example/widget/1.0.0/widget-1.0.0.pom",
            pom,
        ),
    ];
    for (ecosystem, package, path, payload) in cases {
        let mirror = Mirror::new();
        mirror.ok(path, payload);
        let root = Tree::new();
        let mut server = mirror.start(&root);

        let body = docs(&mut server, named(ecosystem, package, "1.0.0")).ok();

        assert_field(&body, "exactness", "links_only");
        assert_field(&body, "availability", "links_only");
        assert!(
            untrusted(&body).contains("github.com/owner/widget"),
            "{ecosystem}: {body:#}"
        );
        assert_retrieved_at(&body);
        assert_eq!(
            mirror.requests().len(),
            1,
            "{ecosystem}: {:?}",
            mirror.requests()
        );
    }
}

/// Both tools refuse `package` without naming it to any host.
#[track_caller]
pub(crate) fn assert_never_looked_up(
    mirror: &Mirror,
    server: &mut Server,
    ecosystem: &str,
    package: &str,
) {
    let arguments = json!({"ecosystem": ecosystem, "package": package});
    assert_refused(docs(server, arguments.clone()), "private_source");
    assert_eq!(
        server.call("resolve_latest", arguments).kind(),
        "private_source",
        "{ecosystem} {package}"
    );
    assert!(mirror.requests().is_empty(), "{:?}", mirror.requests());
}

/// #2600: a name-only lookup follows what the project routes.
#[test]
fn name_only_lookups_follow_project_routing() {
    let cases = [
        (
            "npm",
            "@acme/internal",
            ".npmrc",
            "@acme:registry=https://npm.corp.invalid/\n",
        ),
        (
            "deno",
            "npm:@acme/internal",
            ".npmrc",
            "@acme:registry=https://npm.corp.invalid/\n",
        ),
        (
            "cargo",
            "widget",
            ".cargo/config.toml",
            "[source.crates-io]\nreplace-with = \"corp\"\n",
        ),
        (
            "cargo",
            "widget",
            "Cargo.toml",
            "[package]\nname = \"p\"\nversion = \"0.1.0\"\n\n[dependencies]\nwidget = { path = \"w\" }\n",
        ),
        (
            "pypi",
            "widget",
            "requirements.txt",
            "--index-url https://pypi.corp.invalid/simple\n",
        ),
        (
            "nuget",
            "Contoso.Core",
            "NuGet.Config",
            "<configuration><packageSources><clear/><add key=\"c\" value=\"https://nuget.corp.invalid/v3/index.json\"/></packageSources></configuration>",
        ),
        (
            "npm",
            "widget",
            "package.json",
            r#"{"name":"p","dependencies":{"widget":"workspace:*"}}"#,
        ),
        (
            "go",
            "example.com/internal",
            "go.mod",
            "module m\n\nrequire example.com/internal v1.0.0\n\nreplace example.com/internal => ../internal\n",
        ),
    ];
    for (ecosystem, package, file, content) in cases {
        let mirror = Mirror::new();
        let root = Tree::new();
        root.write(file, content);
        let mut server = mirror.start(&root);

        assert_never_looked_up(&mirror, &mut server, ecosystem, package);
    }
}

/// Ecosystem, package, variables (a value without a scheme is a path in the root), one file, and
/// the operator's host `resolve_latest` asks, if it serves every project, with the failure an
/// empty index there gives.
type OperatorCase<'a> = (
    &'a str,
    &'a str,
    &'a [(&'static str, &'a str)],
    &'a str,
    &'a str,
    Option<(&'a str, &'a str)>,
);

/// #2602: a lookup follows what the operator's environment and settings route. #2575:
/// `resolve_latest` asks the operator's own index instead of refusing, where one serves every
/// project.
#[test]
fn lookups_follow_operator_routing() {
    let mirrors = "<settings><mirrors><mirror><mirrorOf>*</mirrorOf>\
                   <url>https://maven.corp.invalid</url></mirror></mirrors></settings>";
    let cases: [OperatorCase; 6] = [
        (
            "pypi",
            "widget",
            &[("PIP_INDEX_URL", "https://pypi.corp.invalid/simple")],
            "unused",
            "",
            Some(("pypi.corp.invalid", "package_not_found")),
        ),
        (
            "dart",
            "widget",
            &[("PUB_HOSTED_URL", "https://pub.corp.invalid")],
            "unused",
            "",
            Some(("pub.corp.invalid", "package_not_found")),
        ),
        (
            "npm",
            "widget",
            &[("npm_config_registry", "https://npm.corp.invalid/")],
            "unused",
            "",
            None,
        ),
        (
            "bundler",
            "widget",
            &[("BUNDLE_MIRROR__ALL", "https://gems.corp.invalid")],
            "unused",
            "",
            // A gem a mirror does not list is not checked, never unknown.
            Some(("gems.corp.invalid", "registry_unavailable")),
        ),
        (
            "composer",
            "vendor/widget",
            &[("COMPOSER_HOME", "composer")],
            "composer/config.json",
            r#"{"repositories":[{"type":"composer","url":"https://c.corp.invalid"}]}"#,
            // A settings file inside the workspace is not the operator's own.
            None,
        ),
        (
            "maven",
            "com.example:widget",
            &[("MAVEN_HOME", "mvn")],
            "mvn/conf/settings.xml",
            mirrors,
            // A settings file inside the workspace is not the operator's own.
            None,
        ),
    ];
    for (ecosystem, package, variables, file, content, asked) in cases {
        let mirror = Mirror::new();
        let root = Tree::new();
        root.write(file, content);
        let setup = variables
            .iter()
            .fold(mirror.setup(&root), |setup, (name, value)| {
                let value = if value.contains("://") {
                    (*value).to_owned()
                } else {
                    root.path.join(value).to_string_lossy().into_owned()
                };
                setup.env(name, value)
            });
        let mut server = setup.start();

        let Some((host, failure)) = asked else {
            assert_never_looked_up(&mirror, &mut server, ecosystem, package);
            continue;
        };
        let arguments = json!({"ecosystem": ecosystem, "package": package});
        assert_refused(docs(&mut server, arguments.clone()), "private_source");
        assert!(mirror.requests().is_empty(), "{:?}", mirror.requests());
        assert_eq!(
            server.call("resolve_latest", arguments).kind(),
            failure,
            "{ecosystem} {package}"
        );
        let requests = mirror.requests();
        assert!(!requests.is_empty(), "{ecosystem}");
        let prefix = format!("/{host}/");
        assert!(
            requests.iter().all(|path| path.starts_with(&prefix)),
            "{ecosystem}: {requests:?}"
        );
    }
}

/// #2575: a requirement the version list does not answer is asked at the operator's index too.
#[test]
fn resolve_latest_asks_the_operator_index_for_an_unlisted_requirement() {
    const PAGE: &str = "/mirror.corp.invalid/simple/zzcorp/";
    let mirror = Mirror::new();
    let root = Tree::new();
    mirror.ok(
        PAGE,
        "<!DOCTYPE html><html><body><a href=\"zzcorp-2.0.0.tar.gz\">zzcorp-2.0.0.tar.gz</a>\
         </body></html>",
    );
    let mut server = mirror
        .setup(&root)
        .env("PIP_INDEX_URL", "https://mirror.corp.invalid/simple")
        .start();
    let arguments = json!({"ecosystem": "pypi", "package": "zzcorp", "requirement": ">=9"});

    let body = server.call("resolve_latest", arguments).ok();

    assert_eq!(body["latest"], "2.0.0", "{body:#}");
    assert_eq!(body.get("latest_satisfying"), None, "{body:#}");
    // The version list, then the requirement.
    assert_eq!(mirror.requests(), [PAGE, PAGE]);
}

/// #2662: the reply to text a caller sends does not tell whether a file outside the workspace
/// exists.
#[test]
fn check_manifest_of_unsaved_text_is_silent_about_outside_files() {
    let mirror = Mirror::new();
    let root = Tree::new();
    let outside = Tree::new();
    outside.write("folder.txt/child", "");
    outside.write("options.txt", "--no-such-option\n");
    let mut server = mirror.start(&root);
    let mut reply = |include: &str| {
        let text = format!("-r {include}\nzzcorp==1.0.0\n");
        let source = json!({"text": text, "virtual_path": "requirements.txt"});
        server
            .call("check_manifest", json!({ "source": source }))
            .ok()
    };
    let at = |name: &str| outside.path.join(name).to_string_lossy().into_owned();

    let missing = reply(&at("missing.txt"));
    assert_eq!(missing.get("coverage_notices"), None, "{missing:#}");
    let existing = [at("folder.txt"), at("options.txt")];
    #[cfg(unix)]
    let existing = {
        // Climbs out of the workspace from wherever the text is read.
        let climbing = |name: &str| {
            let target = at(name);
            format!("{}{}", "../".repeat(32), target.trim_start_matches('/'))
        };
        let mut existing = existing.to_vec();
        existing.extend([
            climbing("folder.txt"),
            climbing("options.txt"),
            climbing("missing.txt"),
            format!("file:{}", climbing("folder.txt")),
            format!("file://{}", at("folder.txt")),
            // Redacted, this include is cut at the `?` and reads as a path inside the
            // workspace.
            format!("{}/x?/{}", root.path.display(), climbing("folder.txt")),
        ]);
        existing
    };
    for include in existing {
        assert_eq!(reply(&include), missing, "{include}");
    }

    // A URL, and a relative include that stays in the workspace, are named.
    for named in ["https://pins.corp.invalid/x.txt", "../kept.txt"] {
        let source = json!({"text": format!("-r {named}\nzzcorp==1.0.0\n"), "virtual_path": "a/requirements.txt"});
        let body = server
            .call("check_manifest", json!({ "source": source }))
            .ok();
        assert_eq!(
            body["coverage_notices"],
            json!([{"kind": "index_source_unread", "source": named}]),
            "{body:#}"
        );
    }
}

/// Only a crate that is itself inherited needs the workspace root: an unrelated
/// `.workspace = true` dependency leaves the answer as it is.
#[test]
fn resolve_latest_needs_the_workspace_root_only_for_an_inherited_crate() {
    const INDEX: &str = "/index.corp.invalid/idx/zz/co/zzcorp";
    const PACKAGE: &str = "[package]\nname = \"p\"\nversion = \"0.1.0\"\n\n[dependencies]\n";
    let mirror = Mirror::new();
    mirror
        .ok(
            INDEX,
            format!(
                r#"{{"name":"zzcorp","vers":"2.0.0","cksum":"{}","deps":[],"features":{{}},"yanked":false}}"#,
                "0".repeat(64)
            ),
        )
        .ok(
            "/index.corp.invalid/idx/config.json",
            r#"{"dl":"https://index.corp.invalid/dl"}"#,
        );
    let home = Tree::new();
    home.write(
        "config.toml",
        "[registries.zzreg]\nindex = \"sparse+https://index.corp.invalid/idx/\"\n",
    );
    // The workspace root lies above the served directory, so it cannot be read.
    let tree = Tree::new();
    tree.write(
        "Cargo.toml",
        "[workspace]\nmembers = [\"direct\", \"inherited\"]\n",
    );
    tree.write(
        "direct/Cargo.toml",
        &format!("{PACKAGE}zzcorp = {{ version = \"1\", registry = \"zzreg\" }}\nserde.workspace = true\n"),
    );
    tree.write(
        "inherited/Cargo.toml",
        &format!("{PACKAGE}zzcorp.workspace = true\n"),
    );
    let resolve = |member: &str| {
        let root = tree.path.join(member);
        let mut server = Setup::new(&root)
            .env("DEPS_CLI_TEST_HTTP_MIRROR", mirror.server.url())
            .env("CARGO_HOME", home.path.to_string_lossy())
            .start();
        let arguments = json!({"ecosystem": "cargo", "package": "zzcorp", "path": "Cargo.toml"});
        server.call("resolve_latest", arguments)
    };

    assert_eq!(resolve("inherited").kind(), "private_source");
    assert!(mirror.requests().is_empty(), "{:?}", mirror.requests());
    assert_eq!(resolve("direct").ok()["latest"], "2.0.0");
}

/// #2602: a parent POM beside the project declares where its dependencies come from.
#[test]
fn library_docs_follows_a_parent_pom() {
    let mirror = Mirror::new();
    let root = Tree::new();
    root.write(
        "app/pom.xml",
        "<project><parent><groupId>c</groupId><artifactId>parent</artifactId><version>1</version>\
         <relativePath>../parent</relativePath></parent><artifactId>app</artifactId>\
         <dependencies><dependency><groupId>com.example</groupId><artifactId>widget</artifactId>\
         <version>1.0.0</version></dependency></dependencies></project>",
    );
    root.write(
        "parent/pom.xml",
        "<project><repositories><repository><id>c</id><url>https://maven.corp.invalid</url>\
         </repository></repositories></project>",
    );
    let mut server = mirror.start(&root);

    let reply = docs(
        &mut server,
        json!({"path": "app/pom.xml", "package": "com.example:widget"}),
    );

    assert_refused(reply, "private_source");
    assert!(mirror.requests().is_empty(), "{:?}", mirror.requests());
}

/// #2602: an operator's Gradle init script applies to every project.
#[test]
fn library_docs_follows_a_gradle_init_script() {
    let mirror = Mirror::new();
    let root = Tree::new();
    root.write(
        "project/build.gradle",
        "repositories { mavenCentral() }\ndependencies { implementation 'com.example:widget:1.0.0' }\n",
    );
    root.write(
        "gradle-home/init.d/corp.gradle",
        "allprojects { repositories { maven { url 'https://maven.corp.invalid' } } }\n",
    );
    let home = root.path.join("gradle-home").to_string_lossy().into_owned();
    let mut server = mirror.setup(&root).env("GRADLE_USER_HOME", home).start();

    let reply = docs(
        &mut server,
        json!({"path": "project/build.gradle", "package": "com.example:widget"}),
    );

    assert_refused(reply, "private_source");
    assert!(mirror.requests().is_empty(), "{:?}", mirror.requests());
}

/// #2602: a `[patch]` of crates.io replaces the crate everywhere in the workspace.
#[test]
fn library_docs_follows_a_cargo_patch() {
    let mirror = Mirror::new();
    let root = Tree::new();
    cargo_project(
        &root,
        "[dependencies]\nwidget = \"1\"\n\n[patch.crates-io]\nwidget = { git = \"https://git.corp.invalid/widget\" }",
        &[],
    );
    let mut server = mirror.start(&root);

    let reply = docs(
        &mut server,
        json!({"path": "Cargo.toml", "package": "widget"}),
    );

    assert_refused(reply, "private_source");
    assert!(mirror.requests().is_empty(), "{:?}", mirror.requests());
}
