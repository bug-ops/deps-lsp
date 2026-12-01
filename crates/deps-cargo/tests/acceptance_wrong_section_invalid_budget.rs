//! Acceptance test (tester-owned) for #2222: a wrong-typed section notice is counted against the
//! invalid-declaration budget, so it neither displaces a dependency nor is dropped at the cap.

use deps_cargo::parse_cargo_toml;
use deps_core::{MAX_DEPENDENCIES_PER_DOCUMENT, ParseResult};
use std::fmt::Write as _;

#[test]
fn wrong_typed_section_at_the_dependency_cap_is_reported_and_displaces_nothing() {
    let mut content = String::from("dev-dependencies = \"oops\"\n[dependencies]\n");
    for i in 0..MAX_DEPENDENCIES_PER_DOCUMENT {
        writeln!(content, "dep{i} = \"1.0\"").expect("write");
    }
    let uri = url::Url::parse("file:///C:/project/Cargo.toml").expect("uri");

    let result = parse_cargo_toml(&content, &uri).expect("parse");

    assert_eq!(result.dependencies.len(), MAX_DEPENDENCIES_PER_DOCUMENT);
    let keys: Vec<String> = result
        .invalid_declarations()
        .into_iter()
        .map(|o| o.key)
        .collect();
    assert_eq!(keys, ["dev-dependencies"]);
}
