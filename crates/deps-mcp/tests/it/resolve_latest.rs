use std::assert_matches;

use serde_json::json;

use crate::harness::{OFFLINE, Reply, Server, Setup, Tree};
#[cfg(all(feature = "cargo", feature = "test-util"))]
use crate::library_docs::Mirror;

pub(crate) const ECOSYSTEMS: [&str; 15] = [
    "cargo",
    "npm",
    "deno",
    "pypi",
    "go",
    "bundler",
    "dart",
    "maven",
    "gradle",
    "composer",
    "nuget",
    "swift",
    "github-actions",
    "pre-commit",
    "gitlab-ci",
];

fn resolve(server: &mut Server, ecosystem: &str, package: &str) -> Reply {
    server.call(
        "resolve_latest",
        json!({"ecosystem": ecosystem, "package": package}),
    )
}

/// One row per ecosystem of the identity table. Offline, so only the name check can be observed.
#[test]
fn every_ecosystem_accepts_its_registry_identity() {
    let root = Tree::new();
    let mut server = Setup::new(&root.path).config(OFFLINE).start();

    for (ecosystem, package) in [
        ("cargo", "serde"),
        ("npm", "@types/node"),
        ("deno", "@std/path"),
        ("pypi", "requests"),
        ("go", "github.com/pkg/errors"),
        ("bundler", "rack"),
        ("dart", "http"),
        ("maven", "junit:junit"),
        ("gradle", "junit:junit"),
        ("composer", "monolog/monolog"),
        ("nuget", "Serilog"),
        ("swift", "apple/swift-nio"),
        ("github-actions", "actions/checkout"),
        ("pre-commit", "pre-commit/pre-commit-hooks"),
        ("gitlab-ci", "components/sast/sast"),
    ] {
        match resolve(&mut server, ecosystem, package) {
            Reply::Tool {
                is_error: false, ..
            } => {}
            reply => {
                let (kind, message) = reply.failure();
                assert_matches!(
                    kind.as_str(),
                    "registry_unavailable" | "package_not_found",
                    "{ecosystem} {package}: {kind}: {message}"
                );
            }
        }
    }
}

#[test]
fn non_registry_shapes_are_invalid_package_names() {
    let root = Tree::new();
    let mut server = Setup::new(&root.path).config(OFFLINE).start();

    for (ecosystem, package) in [
        ("github-actions", "./local-action"),
        ("github-actions", "docker://alpine"),
        ("github-actions", "$/nested"),
        ("pre-commit", "docker://alpine"),
        ("maven", "${project.groupId}:core"),
        ("maven", "@group@:core"),
        ("gradle", "${group}:core"),
        ("nuget", "$(PackageName)"),
        ("swift", "swift-nio"),
    ] {
        let (kind, message) = resolve(&mut server, ecosystem, package).failure();

        assert_eq!(
            kind, "invalid_package_name",
            "{ecosystem} {package}: {message}"
        );
    }
}

#[test]
fn unknown_ecosystem_is_rejected() {
    let root = Tree::new();
    let mut server = Setup::new(&root.path).config(OFFLINE).start();

    match resolve(&mut server, "cobol", "serde") {
        Reply::Protocol(_) => {}
        reply => assert_eq!(reply.kind(), "unknown_ecosystem"),
    }
}

/// #2617: with a `path`, a private declaration in the manifest or in the workspace root it
/// inherits from wins, and an undeclared package is judged by the root too.
#[cfg(all(feature = "cargo", feature = "test-util"))]
#[test]
fn path_follows_the_declarations_of_the_manifest_and_its_workspace_root() {
    const PRIVATE: &str = r#"serde = { version = "1", registry = "corp" }"#;
    const PUBLIC: &str = r#"serde = "1""#;
    const INHERITED: &str = "[dependencies]\nserde.workspace = true\n";
    let cases = [
        ("private root", PRIVATE, INHERITED, true),
        ("public root", PUBLIC, INHERITED, false),
        ("unresolvable root", "", INHERITED, true),
        (
            "public and inherited private",
            PRIVATE,
            "[dependencies]\nserde_pub = { package = \"serde\", version = \"1\" }\n\
             [dev-dependencies]\nserde.workspace = true\n",
            true,
        ),
        (
            "undeclared, private in the root",
            PRIVATE,
            "[dependencies]\n",
            true,
        ),
        (
            "declared publicly, not inherited",
            PRIVATE,
            "[dependencies]\nserde = \"1\"\n",
            false,
        ),
    ];
    for (case, root_dependencies, member_dependencies, refused) in cases {
        let mirror = Mirror::new();
        let root = Tree::new();
        root.write(
            "Cargo.toml",
            &format!(
                "[workspace]\nmembers = [\"member\"]\n\n[workspace.dependencies]\n{root_dependencies}\n"
            ),
        );
        root.write(
            "member/Cargo.toml",
            &format!("[package]\nname = \"member\"\nversion = \"0.1.0\"\n\n{member_dependencies}"),
        );
        let mut server = mirror.start(&root);

        let reply = server.call(
            "resolve_latest",
            json!({"ecosystem": "cargo", "package": "serde", "path": "member/Cargo.toml"}),
        );

        let (kind, message) = reply.failure();
        assert_eq!(
            kind == "private_source",
            refused,
            "{case}: {kind} {message}"
        );
        assert_eq!(
            mirror.requests().is_empty(),
            refused,
            "{case}: {:?}",
            mirror.requests()
        );
    }
}
