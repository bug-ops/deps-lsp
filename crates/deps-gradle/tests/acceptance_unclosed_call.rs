//! #2424 acceptance: an unclosed `(` costs only its own declaration.

#![expect(clippy::unwrap_used, reason = "test code")]

use deps_core::Dependency;
use deps_gradle::parse_gradle;

fn assert_only_broken_line_is_lost(file: &str, content: &str) {
    let uri = deps_core::test_util::test_uri(&format!("/project/{file}"));
    let result = parse_gradle(content, &uri).unwrap();
    let names: Vec<&str> = result
        .dependencies
        .iter()
        .map(|d| d.name().as_str())
        .collect();
    assert_eq!(names, ["junit:junit"], "{content}");
    assert_eq!(
        result.invalid_declarations.len(),
        1,
        "one invalid-declaration note: {:?}",
        result.invalid_declarations
    );
}

#[test]
fn parse_gradle_unclosed_call_keeps_later_kotlin_declarations() {
    assert_only_broken_line_is_lost(
        "build.gradle.kts",
        "dependencies {\n    implementation(\n    implementation(\"junit:junit:4.12\")\n}\n",
    );
}

#[test]
fn parse_gradle_unclosed_call_keeps_later_groovy_declarations() {
    assert_only_broken_line_is_lost(
        "build.gradle",
        "dependencies {\n    implementation(\n    implementation 'junit:junit:4.12'\n}\n",
    );
}

#[test]
fn parse_gradle_unclosed_nested_wrapper_keeps_later_declarations() {
    assert_only_broken_line_is_lost(
        "build.gradle.kts",
        "dependencies {\n    implementation(platform(\n    testImplementation(\"junit:junit:4.12\")\n}\n",
    );
}

#[test]
fn parse_gradle_unclosed_call_ends_at_the_block_brace() {
    assert_only_broken_line_is_lost(
        "build.gradle.kts",
        "dependencies {\n    implementation(\n}\ndependencies {\n    implementation(\"junit:junit:4.12\")\n}\n",
    );
}

/// M1: a helper whose name suffix-matches a configuration also ends the list, loudly.
#[test]
fn parse_gradle_configuration_suffixed_helper_on_own_line_ends_the_list() {
    let uri = deps_core::test_util::test_uri("/project/build.gradle.kts");
    let result = parse_gradle(
        "dependencies {\n    implementation(\n        myApi(\"a:b:1.0\")\n    )\n}\n",
        &uri,
    )
    .unwrap();
    assert_eq!(
        result.invalid_declarations.len(),
        1,
        "{:?}",
        result.invalid_declarations
    );
}
