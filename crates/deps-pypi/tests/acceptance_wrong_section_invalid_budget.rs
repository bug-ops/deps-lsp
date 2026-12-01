//! Acceptance test (tester-owned) for #2222: a wrong-typed dependency group notice is counted
//! against the invalid-declaration budget, so it is not dropped once dependencies fill the cap.

use deps_core::{MAX_DEPENDENCIES_PER_DOCUMENT, ParseResult as _};
use deps_pypi::PypiParser;
use std::fmt::Write as _;

#[test]
fn wrong_typed_group_at_the_dependency_cap_is_reported() {
    let mut content = String::from("[project]\nname = \"app\"\ndependencies = [\n");
    for i in 0..MAX_DEPENDENCIES_PER_DOCUMENT {
        writeln!(content, "  \"pkg{i}>=1.0\",").expect("write");
    }
    content.push_str("]\n[project.optional-dependencies]\nbad = \"oops\"\n");
    let uri = url::Url::parse("file:///project/pyproject.toml").expect("uri");

    let result = PypiParser::new()
        .parse_content(&content, &uri)
        .expect("parse");

    assert_eq!(result.dependencies.len(), MAX_DEPENDENCIES_PER_DOCUMENT);
    let keys: Vec<String> = result
        .invalid_declarations()
        .into_iter()
        .map(|o| o.key)
        .collect();
    assert_eq!(keys, ["bad"]);
}
