use serde_json::{Value, json};

use crate::harness::{OFFLINE, Server, Setup, Tree, dependency};

const PACKAGE_JSON: &str = r#"{"name":"a","dependencies":{"left-pad":"^1.0.0"}}"#;
const CARGO_TOML: &str =
    "[package]\nname = \"a\"\nversion = \"0.1.0\"\n\n[dependencies]\nserde = \"1\"\n";
const CARGO_LOCK: &str = "version = 4\n\n[[package]]\nname = \"a\"\nversion = \"0.1.0\"\ndependencies = [\"serde\"]\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.100\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"f4473e8506b213730ff2061073b48fa51dcc66349219e2e7c5608f0296a1d95a\"\n";

/// One minimal manifest per ecosystem: `(ecosystem, virtual_path, text, dependency name)`.
const MANIFESTS: [(&str, &str, &str, &str); 15] = [
    ("cargo", "Cargo.toml", CARGO_TOML, "serde"),
    ("npm", "package.json", PACKAGE_JSON, "left-pad"),
    (
        "deno",
        "deno.json",
        r#"{"imports":{"@std/path":"jsr:@std/path@^1.0.0"}}"#,
        "@std/path",
    ),
    (
        "pypi",
        "pyproject.toml",
        "[project]\nname = \"a\"\nversion = \"0.1.0\"\ndependencies = [\"requests>=2\"]\n",
        "requests",
    ),
    (
        "go",
        "go.mod",
        "module example.com/a\n\ngo 1.22\n\nrequire github.com/pkg/errors v0.9.1\n",
        "github.com/pkg/errors",
    ),
    (
        "bundler",
        "Gemfile",
        "source \"https://rubygems.org\"\ngem \"rack\", \"~> 3.0\"\n",
        "rack",
    ),
    (
        "dart",
        "pubspec.yaml",
        "name: a\ndependencies:\n  http: ^1.0.0\n",
        "http",
    ),
    (
        "maven",
        "pom.xml",
        "<project>\n  <dependencies>\n    <dependency>\n      <groupId>junit</groupId>\n      <artifactId>junit</artifactId>\n      <version>4.13.2</version>\n    </dependency>\n  </dependencies>\n</project>\n",
        "junit:junit",
    ),
    (
        "gradle",
        "build.gradle",
        "dependencies {\n    implementation 'junit:junit:4.13.2'\n}\n",
        "junit:junit",
    ),
    (
        "swift",
        "Package.swift",
        "// swift-tools-version:5.9\nimport PackageDescription\nlet package = Package(name: \"a\", dependencies: [\n    .package(url: \"https://github.com/apple/swift-nio.git\", from: \"2.0.0\"),\n])\n",
        "apple/swift-nio",
    ),
    (
        "composer",
        "composer.json",
        r#"{"require":{"monolog/monolog":"^3.0"}}"#,
        "monolog/monolog",
    ),
    (
        "nuget",
        "app/app.csproj",
        "<Project Sdk=\"Microsoft.NET.Sdk\">\n  <ItemGroup>\n    <PackageReference Include=\"Serilog\" Version=\"3.0.0\" />\n  </ItemGroup>\n</Project>\n",
        "Serilog",
    ),
    (
        "github-actions",
        ".github/workflows/ci.yml",
        "on: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4.1.0\n",
        "actions/checkout",
    ),
    (
        "gitlab-ci",
        ".gitlab-ci.yml",
        "include:\n  - component: gitlab.com/components/sast/sast@1.0.0\n",
        "",
    ),
    (
        "pre-commit",
        ".pre-commit-config.yaml",
        "repos:\n  - repo: https://github.com/pre-commit/pre-commit-hooks\n    rev: v4.0.0\n    hooks:\n      - id: trailing-whitespace\n",
        "",
    ),
];

fn offline_server(root: &Tree) -> Server {
    Setup::new(&root.path).config(OFFLINE).start()
}

fn check_text(server: &mut Server, source: Value) -> crate::harness::Reply {
    server.call("check_manifest", json!({"source": source}))
}

fn count(value: &Value) -> usize {
    value.as_array().map_or(0, Vec::len)
}

#[test]
fn path_source_reports_dependencies_summary_and_coverage() {
    let root = Tree::new();
    root.write("Cargo.toml", CARGO_TOML);
    root.write("Cargo.lock", CARGO_LOCK);
    let mut server = offline_server(&root);

    let body = server.check_path("Cargo.toml").ok();

    assert_eq!(body["ecosystem"], "cargo");
    let serde = dependency(&body, "serde");
    assert_eq!(serde["requirement"], "1");
    assert_eq!(serde["in_use"], "1.0.100");
    assert!(serde["findings"].is_array(), "{serde:#}");
    assert!(serde["licenses"].is_array(), "{serde:#}");
    assert!(serde.get("trust").is_none(), "offline: {serde:#}");
    assert!(serde.get("latest_satisfying").is_none(), "{serde:#}");
    assert!(body["findings"].is_array(), "{body:#}");
    assert!(body["summary"].is_object(), "{body:#}");
    assert_eq!(body["coverage"]["anchor"], "file");
}

#[test]
fn text_source_reads_no_lock_file_from_the_workspace() {
    let root = Tree::new();
    root.write("Cargo.toml", CARGO_TOML);
    root.write("Cargo.lock", CARGO_LOCK);
    let mut server = offline_server(&root);

    let body = check_text(
        &mut server,
        json!({"text": CARGO_TOML, "virtual_path": "Cargo.toml"}),
    )
    .ok();

    assert_eq!(body["coverage"]["anchor"], "none");
    let serde = dependency(&body, "serde");
    assert!(serde.get("in_use").is_none(), "{serde:#}");
}

#[test]
fn text_source_parses_every_ecosystem() {
    let root = Tree::new();
    let mut server = offline_server(&root);

    for (ecosystem, virtual_path, text, name) in MANIFESTS {
        let body = check_text(
            &mut server,
            json!({"text": text, "ecosystem": ecosystem, "virtual_path": virtual_path}),
        )
        .ok();

        assert_eq!(body["ecosystem"], ecosystem, "{body:#}");
        assert_eq!(body["coverage"]["anchor"], "none", "{ecosystem}");
        assert!(count(&body["dependencies"]) >= 1, "{ecosystem}: {body:#}");
        if !name.is_empty() {
            dependency(&body, name);
        }
    }
}

#[test]
fn virtual_path_routes_by_name_and_directory_pattern() {
    let root = Tree::new();
    let mut server = offline_server(&root);

    for (virtual_path, text, ecosystem) in [
        ("a/b/Cargo.toml", CARGO_TOML, "cargo"),
        (MANIFESTS[12].1, MANIFESTS[12].2, "github-actions"),
        (".gitlab-ci.yml", MANIFESTS[13].2, "gitlab-ci"),
    ] {
        let body = check_text(
            &mut server,
            json!({"text": text, "virtual_path": virtual_path}),
        )
        .ok();

        assert_eq!(body["ecosystem"], ecosystem, "{virtual_path}");
    }
}

#[test]
fn hint_without_virtual_path_needs_a_single_file_name_ecosystem() {
    let root = Tree::new();
    let mut server = offline_server(&root);

    for (ecosystem, _, text, _) in MANIFESTS {
        let reply = check_text(&mut server, json!({"text": text, "ecosystem": ecosystem}));

        if matches!(
            ecosystem,
            "cargo" | "go" | "bundler" | "dart" | "maven" | "composer" | "swift"
        ) {
            assert_eq!(reply.ok()["ecosystem"], ecosystem);
        } else {
            let (kind, message) = reply.failure();
            assert_eq!(kind, "invalid_input", "{ecosystem}: {message}");
            if ecosystem == "npm" {
                assert!(message.contains("package.json"), "{message}");
            }
        }
    }
}

#[test]
fn unsafe_virtual_paths_are_invalid_input() {
    let root = Tree::new();
    let mut server = offline_server(&root);
    let too_long = format!("{}package.json", "a/".repeat(2048));

    for virtual_path in [
        "",
        "/package.json",
        "C:/package.json",
        "../package.json",
        "./package.json",
        "a/../package.json",
        "a\\package.json",
        "x?y/package.json",
        "x#y/package.json",
        "a%2Fb/package.json",
        "a b/package.json",
        "caf\u{e9}/package.json",
        "a\0/package.json",
        too_long.as_str(),
    ] {
        let kind = check_text(
            &mut server,
            json!({"text": PACKAGE_JSON, "virtual_path": virtual_path}),
        )
        .kind();

        assert_eq!(kind, "invalid_input", "{virtual_path:?}");
    }
}

#[test]
fn text_source_failures_name_their_cause() {
    let root = Tree::new();
    let mut server = offline_server(&root);

    let mismatch =
        json!({"text": PACKAGE_JSON, "ecosystem": "cargo", "virtual_path": "package.json"});
    assert_eq!(
        check_text(&mut server, mismatch).kind(),
        "ecosystem_mismatch"
    );
    let unrouted = json!({"text": "x", "virtual_path": "notes.txt"});
    assert_eq!(check_text(&mut server, unrouted).kind(), "not_a_manifest");
    let huge = json!({"text": " ".repeat(10_000_001), "virtual_path": "package.json"});
    assert_eq!(check_text(&mut server, huge).kind(), "too_large");
}

#[test]
fn text_source_with_neither_hint_nor_virtual_path_is_rejected() {
    let root = Tree::new();
    let mut server = offline_server(&root);

    match check_text(&mut server, json!({"text": PACKAGE_JSON})) {
        crate::harness::Reply::Protocol(_) => {}
        reply => assert_eq!(reply.kind(), "invalid_input"),
    }
}

/// #2614: the notice follows what the check left unchecked, for unsaved text too.
#[cfg(feature = "pypi")]
#[test]
fn operator_routing_is_noticed_only_when_it_kept_a_dependency_unchecked() {
    let root = Tree::new();
    let mut server = Setup::new(&root.path)
        .config(OFFLINE)
        .env("PIP_INDEX_URL", "https://pypi.corp.invalid/simple")
        .start();
    let mut notices = |text: &str| {
        let source = json!({"text": text, "virtual_path": "requirements.txt"});
        check_text(&mut server, source).ok()["coverage_notices"].clone()
    };

    assert_eq!(
        notices("requests==2.0\n"),
        json!([{"kind": "operator_routing", "setting": "PIP_INDEX_URL"}])
    );
    let direct = "local @ https://files.example.invalid/local-1.0.tar.gz\n";
    assert!(notices(direct).is_null());
}
