//! Regression test for #2310: invalid `pyproject.toml` entries never take a dependency slot, so
//! a valid dependency declared after `MAX_DEPENDENCIES_PER_DOCUMENT` invalid ones is still kept.

#![expect(clippy::expect_used, reason = "test code")]

use deps_core::{MAX_DEPENDENCIES_PER_DOCUMENT, ParseResult as _};
use deps_pypi::PypiParser;
use std::fmt::Write as _;

const INVALID_COUNT: usize = MAX_DEPENDENCIES_PER_DOCUMENT + 100;

fn requirement_lines(invalid: &str) -> String {
    let mut lines = String::new();
    for i in 0..INVALID_COUNT {
        writeln!(lines, "  \"a{i:06} {invalid}\",").expect("write");
    }
    lines.push_str("  \"requests==2.0.0\",\n");
    lines
}

fn poetry_table() -> String {
    let mut content = String::from("[tool.poetry.dependencies]\n");
    for i in 0..INVALID_COUNT {
        writeln!(content, "a{i:06} = 5").expect("write");
    }
    content.push_str("requests = \"2.0.0\"\n");
    content
}

fn pep621() -> String {
    format!(
        "[project]\nname = \"app\"\ndependencies = [\n{}]\n",
        requirement_lines("===== bad")
    )
}

fn dependency_groups() -> String {
    format!(
        "[dependency-groups]\ndev = [\n{}]\n",
        requirement_lines("===== bad")
    )
}

fn assert_valid_dependency_survives(content: &str, label: &str) {
    let uri = url::Url::parse("file:///project/pyproject.toml").expect("uri");

    let result = PypiParser::new()
        .parse_content(content, &uri)
        .expect("parse");

    assert!(
        result.dependencies.iter().any(|dep| dep.name == "requests"),
        "{label}: the valid dependency after the invalid ones is dropped"
    );
    assert_eq!(
        result.dependency_truncation, None,
        "{label}: invalid entries must not count toward the dependency cap"
    );
    assert_eq!(
        result.invalid_declarations().len(),
        MAX_DEPENDENCIES_PER_DOCUMENT,
        "{label}: invalid notices are bounded by their own budget"
    );
}

#[test]
fn poetry_table_keeps_a_valid_dependency_after_the_invalid_ones() {
    assert_valid_dependency_survives(&poetry_table(), "poetry");
}

#[test]
fn pep621_keeps_a_valid_dependency_after_the_invalid_ones() {
    assert_valid_dependency_survives(&pep621(), "pep621");
}

#[test]
fn dependency_groups_keep_a_valid_dependency_after_the_invalid_ones() {
    assert_valid_dependency_survives(&dependency_groups(), "dependency-groups");
}
