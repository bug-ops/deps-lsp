//! Acceptance tests (tester-owned) for #2204 and #2193: a wrong-typed dependency section or a
//! malformed entry is reported by `deps-cli check` instead of being dropped silently.

#![cfg(all(
    feature = "cargo",
    feature = "npm",
    feature = "composer",
    feature = "dart",
    feature = "gradle",
    feature = "deno",
    feature = "pypi",
    feature = "github-actions",
    feature = "gitlab-ci",
    feature = "pre-commit"
))]
#![expect(clippy::expect_used, reason = "test code")]

#[path = "../common/isolate.rs"]
mod isolate;

use serde_json::Value;

fn collect_messages(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            if let Some(Value::String(message)) = map.get("message") {
                out.push(message.clone());
            }
            map.values().for_each(|v| collect_messages(v, out));
        }
        Value::Array(items) => items.iter().for_each(|v| collect_messages(v, out)),
        _ => {}
    }
}

/// The "is not checked" messages `deps-cli check --offline` reports for one manifest.
fn unchecked_messages(file: &str, content: &str) -> Vec<String> {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().canonicalize().expect("canonical tempdir");
    let path = root.join(file);
    std::fs::create_dir_all(path.parent().expect("parent")).expect("dirs");
    std::fs::write(path, content).expect("manifest");

    let output = isolate::deps_cli::<std::process::Command>()
        .args(["check", "--offline", "--format", "json", file])
        .current_dir(&root)
        .args(["--cache-persistence", "memory"])
        .output()
        .expect("run deps-cli");
    let json: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "{file}: no JSON report ({e}); stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        )
    });
    let mut messages = Vec::new();
    collect_messages(&json, &mut messages);
    messages.retain(|m| m.contains("is not checked"));
    messages
}

// #2204
#[test]
fn check_wrong_typed_section_is_reported_by_every_parser() {
    let cases: &[(&str, &str, &str)] = &[
        (
            "package.json",
            r#"{"name":"x","version":"1.0.0","dependencies":["express"]}"#,
            "dependencies",
        ),
        (
            "package.json",
            r#"{"name":"x","version":"1.0.0","devDependencies":"jest"}"#,
            "devDependencies",
        ),
        (
            "composer.json",
            r#"{"require":"monolog/monolog"}"#,
            "require",
        ),
        (
            "Cargo.toml",
            "dev-dependencies = 5\n[package]\nname = \"x\"\nversion = \"0.1.0\"\n",
            "dev-dependencies",
        ),
        (
            "pubspec.yaml",
            "name: x\ndependencies: http\n",
            "dependencies",
        ),
        (
            "gradle/libs.versions.toml",
            "libraries = \"junit\"\n",
            "libraries",
        ),
        ("deno.json", r#"{"imports":[]}"#, "imports"),
        (
            "pyproject.toml",
            "[project]\nname = \"x\"\nversion = \"1\"\ndependencies = \"requests\"\n",
            "dependencies",
        ),
        ("Pipfile", "packages = \"requests\"\n", "packages"),
        (
            ".github/workflows/ci.yml",
            "on: push\njobs: build\n",
            "jobs",
        ),
        (
            "action.yml",
            "name: x\nruns:\n  using: composite\n  steps: build\n",
            "steps",
        ),
        (".pre-commit-config.yaml", "repos: black\n", "repos"),
        (".gitlab-ci.yml", "include: 5\n", "include"),
    ];

    let silent: Vec<String> = cases
        .iter()
        .filter_map(|(file, content, section)| {
            let messages = unchecked_messages(file, content);
            let wanted = format!("declaration \"{section}\"");
            (!messages.iter().any(|m| m.contains(&wanted)))
                .then(|| format!("{file} `{section}`: {messages:?}"))
        })
        .collect();
    assert!(silent.is_empty(), "not reported:\n{}", silent.join("\n"));
}

// #2204
#[test]
fn check_deno_npm_specifier_without_a_package_name_is_reported() {
    let messages = unchecked_messages("deno.json", r#"{"imports":{"broken":"npm:/"}}"#);
    assert!(
        messages.iter().any(|m| m.contains("\"broken\"")),
        "{messages:?}"
    );
}

// #2204
#[test]
fn check_requirements_line_with_an_empty_redacted_name_gets_a_generic_label() {
    let messages = unchecked_messages("requirements.txt", "requests==1.0\n?requests\n");
    assert!(
        messages
            .iter()
            .any(|m| m.starts_with("unnamed declaration ")),
        "{messages:?}"
    );
}

// #2193: the one malformed entry is reported; valid non-registry entries beside it stay silent.
#[test]
fn check_malformed_ci_entry_is_reported_once_and_non_registry_entries_stay_silent() {
    let cases: &[(&str, &str)] = &[
        (
            ".github/workflows/ci.yml",
            "on: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: foo\n      - uses: ./local-action\n      - uses: docker://alpine:3.20\n",
        ),
        (
            ".pre-commit-config.yaml",
            "repos:\n  - repo: https://github.com/psf/black\n    hooks:\n      - id: black\n  - repo: local\n    hooks:\n      - id: x\n  - repo: meta\n    hooks:\n      - id: identity\n",
        ),
        (
            ".gitlab-ci.yml",
            "include:\n  - project: \"not a project\"\n    ref: v1.0.0\n    file: x.yml\n  - local: /ci.yml\n  - remote: https://example.com/ci.yml\n  - template: Auto-DevOps.gitlab-ci.yml\n",
        ),
    ];

    let wrong: Vec<String> = cases
        .iter()
        .filter_map(|(file, content)| {
            let messages = unchecked_messages(file, content);
            (messages.len() != 1).then(|| format!("{file}: {messages:?}"))
        })
        .collect();
    assert!(
        wrong.is_empty(),
        "expected one report each:\n{}",
        wrong.join("\n")
    );
}
