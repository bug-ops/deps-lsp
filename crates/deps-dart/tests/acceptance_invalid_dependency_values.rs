//! Acceptance tests (tester-owned) for #2321: Dart `pubspec.yaml` parser classifies invalid
//! dependency values before charging `DependencyBudget`, records them into `InvalidDeclarations`,
//! preserves valid alias/numeric/null cases, deduplicates replayed notices at `Range::default()`,
//! and never hangs on self-referential aliases.

#![expect(clippy::expect_used, reason = "test code")]

use std::fmt::Write as _;

use deps_core::MAX_DEPENDENCIES_PER_DOCUMENT;
use deps_core::position::Range;
use deps_dart::parse_pubspec_yaml;
use url::Url;

fn test_uri() -> Url {
    Url::parse("file:///project/pubspec.yaml").expect("valid uri")
}

#[test]
fn invalid_dependency_values_are_rejected_and_recorded() {
    let cases = [
        ("sequence", "dependencies:\n  a: [1]\n"),
        ("unknown_keys_mapping", "dependencies:\n  a: {bogus: 1}\n"),
        ("empty_mapping", "dependencies:\n  a: {}\n"),
        ("boolean_scalar", "dependencies:\n  a: true\n"),
        (
            "boolean_version_field",
            "dependencies:\n  a:\n    version: true\n",
        ),
        (
            "sequence_version_field",
            "dependencies:\n  a:\n    version: [1]\n",
        ),
        (
            "git_bogus_mapping",
            "dependencies:\n  a:\n    git: {bogus: 1}\n",
        ),
        ("git_empty_mapping", "dependencies:\n  a:\n    git: {}\n"),
        (
            "git_boolean_url",
            "dependencies:\n  a:\n    git:\n      url: true\n",
        ),
        (
            "hosted_bogus_mapping",
            "dependencies:\n  a:\n    hosted: {bogus: 1}\n",
        ),
        (
            "hosted_empty_mapping",
            "dependencies:\n  a:\n    hosted: {}\n",
        ),
        (
            "hosted_boolean_url",
            "dependencies:\n  a:\n    hosted:\n      url: true\n",
        ),
    ];

    let uri = test_uri();
    for (label, yaml) in cases {
        let result = parse_pubspec_yaml(yaml, &uri).expect("parse");
        assert!(
            result.dependencies.is_empty(),
            "{label}: expected no dependencies, got {:?}",
            result.dependencies
        );
        assert_eq!(
            result.invalid_declarations.len(),
            1,
            "{label}: expected 1 invalid notice, got {:?}",
            result.invalid_declarations
        );
        assert_eq!(
            result.invalid_declarations.first().map(|o| o.key.as_str()),
            Some("a"),
            "{label}"
        );
    }
}

#[test]
fn scalar_and_container_aliases_follow_classification_rules() {
    let uri = test_uri();

    let invalid_aliases = "\
bad_bool: &b true
bad_seq: &s [1]
dependencies:
  a: *b
  b: *s
";
    let invalid_res = parse_pubspec_yaml(invalid_aliases, &uri).expect("parse");
    assert!(
        invalid_res.dependencies.is_empty(),
        "boolean/sequence aliases must be rejected: {:?}",
        invalid_res.dependencies
    );
    let keys: Vec<&str> = invalid_res
        .invalid_declarations
        .iter()
        .map(|o| o.key.as_str())
        .collect();
    assert_eq!(keys, ["a", "b"]);

    let valid_cases = "\
null_a: &n ~
map_a: &m
  version: ^1.0.0
dependencies:
  ok_null: *n
  ok_map: *m
  ok_numeric: 1.2
  ok_map_null_ver:
    version: ~
";
    let valid_res = parse_pubspec_yaml(valid_cases, &uri).expect("parse");
    assert!(
        valid_res.invalid_declarations.is_empty(),
        "valid aliases/numeric/null must produce no invalid notices: {:?}",
        valid_res.invalid_declarations
    );
    let names: Vec<&str> = valid_res
        .dependencies
        .iter()
        .map(|d| d.name.as_ref())
        .collect();
    assert_eq!(
        names,
        ["ok_null", "ok_map", "ok_numeric", "ok_map_null_ver"]
    );
}

#[test]
fn self_referential_alias_in_mapping_and_version_does_not_hang_and_is_invalid() {
    let uri = test_uri();
    for yaml in [
        "dependencies:\n  shared: &shared\n    x: *shared\n",
        "dependencies:\n  shared: &shared\n    version: *shared\n",
    ] {
        let result = parse_pubspec_yaml(yaml, &uri).expect("parse");
        assert!(
            result.dependencies.is_empty(),
            "self-referential alias must not yield a valid dependency: {yaml}"
        );
        assert_eq!(
            result.invalid_declarations.len(),
            1,
            "expected 1 invalid notice for {yaml}: {:?}",
            result.invalid_declarations
        );
        assert_eq!(
            result.invalid_declarations.first().map(|o| o.key.as_str()),
            Some("shared")
        );
    }
}

#[test]
fn invalid_entries_do_not_consume_dependency_budget_slots() {
    let uri = test_uri();

    let mut invalid_first = String::from("name: app\ndependencies:\n");
    for i in 0..=MAX_DEPENDENCIES_PER_DOCUMENT {
        writeln!(invalid_first, "  bad_{i}: [1]").expect("write");
    }
    writeln!(invalid_first, "  http: ^1.0.0").expect("write");

    let first_res = parse_pubspec_yaml(&invalid_first, &uri).expect("parse");
    assert!(
        first_res.dependency_truncation.is_none(),
        "invalid entries must never trigger truncation: {:?}",
        first_res.dependency_truncation
    );
    assert_eq!(first_res.dependencies.len(), 1);
    assert_eq!(
        first_res.dependencies.first().map(|d| d.name.as_ref()),
        Some("http")
    );

    let mut max_valid_with_surrounding_invalid =
        String::from("name: app\ndependencies:\n  bad_pre: {bogus: 1}\n");
    for i in 0..MAX_DEPENDENCIES_PER_DOCUMENT {
        writeln!(max_valid_with_surrounding_invalid, "  valid_{i}: ^1.0.0").expect("write");
    }
    writeln!(max_valid_with_surrounding_invalid, "  bad_post: true").expect("write");

    let full_res = parse_pubspec_yaml(&max_valid_with_surrounding_invalid, &uri).expect("parse");
    assert_eq!(full_res.dependencies.len(), MAX_DEPENDENCIES_PER_DOCUMENT);
    assert!(
        full_res.dependency_truncation.is_none(),
        "surrounding invalid entries must not push valid budget past cap: {:?}",
        full_res.dependency_truncation
    );
}

#[test]
fn replayed_invalid_declarations_emit_default_range_and_deduplicate() {
    let uri = test_uri();
    let yaml = "\
shared_sec: &shared_sec
  bad: true
dependencies: *shared_sec
dev_dependencies: *shared_sec
";
    let result = parse_pubspec_yaml(yaml, &uri).expect("parse");
    assert!(result.dependencies.is_empty());
    assert_eq!(
        result.invalid_declarations.len(),
        1,
        "repeated replay of the same invalid notice must deduplicate: {:?}",
        result.invalid_declarations
    );
    let notice = result
        .invalid_declarations
        .first()
        .expect("one invalid notice");
    assert_eq!(notice.key, "bad");
    assert_eq!(
        notice.range,
        Range::default(),
        "replayed invalid notice must use Range::default(), not anchor definition line"
    );
}
