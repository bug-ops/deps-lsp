//! Acceptance test (tester-owned) for #2222: a wrong-typed catalog section notice is counted
//! against the invalid-declaration budget, so it neither displaces a dependency nor is dropped at
//! the cap.

use deps_core::MAX_DEPENDENCIES_PER_DOCUMENT;
use deps_gradle::parser::parse_gradle;
use std::fmt::Write as _;

#[test]
fn wrong_typed_section_at_the_dependency_cap_is_reported_and_displaces_nothing() {
    let mut content = String::from("plugins = \"oops\"\n[libraries]\n");
    for i in 0..MAX_DEPENDENCIES_PER_DOCUMENT {
        writeln!(content, "lib{i} = \"g:a{i}:1.0\"").expect("write");
    }
    let uri = deps_core::test_util::test_uri("/project/gradle/libs.versions.toml");

    let result = parse_gradle(&content, &uri).expect("parse");

    assert_eq!(result.dependencies.len(), MAX_DEPENDENCIES_PER_DOCUMENT);
    let keys: Vec<&str> = result
        .invalid_declarations
        .iter()
        .map(|o| o.key.as_str())
        .collect();
    assert_eq!(keys, ["plugins"]);
}
