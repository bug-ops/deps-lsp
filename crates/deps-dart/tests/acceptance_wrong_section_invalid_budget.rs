//! Acceptance test (tester-owned) for #2222: a wrong-typed section notice is counted against the
//! invalid-declaration budget, so it neither displaces a dependency nor is dropped at the cap.

use deps_core::MAX_DEPENDENCIES_PER_DOCUMENT;
use deps_dart::parse_pubspec_yaml;
use std::fmt::Write as _;

#[test]
fn wrong_typed_section_at_the_dependency_cap_is_reported_and_displaces_nothing() {
    let mut content = String::from("name: app\ndev_dependencies: oops\ndependencies:\n");
    for i in 0..MAX_DEPENDENCIES_PER_DOCUMENT {
        writeln!(content, "  dep{i}: ^1.0.0").expect("write");
    }
    let uri = url::Url::parse("file:///project/pubspec.yaml").expect("uri");

    let result = parse_pubspec_yaml(&content, &uri).expect("parse");

    assert_eq!(result.dependencies.len(), MAX_DEPENDENCIES_PER_DOCUMENT);
    let keys: Vec<&str> = result
        .invalid_declarations
        .iter()
        .map(|o| o.key.as_str())
        .collect();
    assert_eq!(keys, ["dev_dependencies"]);
}
