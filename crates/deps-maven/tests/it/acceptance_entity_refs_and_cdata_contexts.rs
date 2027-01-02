//! Acceptance tests (tester-owned) for #2216 (entity and character references in element text)
//! and #2217 (CDATA in properties and root coordinates).

#![expect(clippy::expect_used, reason = "test code")]

use deps_core::interpolation::PropertyValue;
use deps_core::{InvalidDeclarationReason, ParseResult};
use deps_maven::parser::{MavenParseResult, parse_pom_xml};

fn parse(content: &str) -> MavenParseResult {
    let uri = url::Url::parse("file:///project/pom.xml").expect("uri");
    parse_pom_xml(content, &uri).expect("parse")
}

fn pom_with_dependency(artifact_id: &str, version: &str) -> String {
    format!(
        "<project><groupId>g</groupId><artifactId>a</artifactId><version>1</version>\n<dependencies>\n<dependency><groupId>org.slf4j</groupId><artifactId>{artifact_id}</artifactId><version>{version}</version></dependency>\n</dependencies>\n</project>\n"
    )
}

fn property<'a>(result: &'a MavenParseResult, key: &str) -> Option<&'a str> {
    result.properties.get(key).map(PropertyValue::as_str)
}

// #2216: the reproduction of the issue.
#[test]
fn character_reference_in_artifact_id_is_decoded() {
    let result = parse(&pom_with_dependency("slf4j&#45;api", "1.7.0"));

    let names: Vec<&str> = result
        .dependencies()
        .iter()
        .map(|d| d.name().as_str())
        .collect();
    assert_eq!(names, ["org.slf4j:slf4j-api"]);
}

// #2216: the five predefined entities decode, in a dependency field and in a property.
#[test]
fn predefined_entities_are_decoded_in_a_dependency_field_and_a_property() {
    let content =
        "<project><properties><p>a&amp;b&lt;c&gt;d&quot;e&apos;f</p></properties></project>";

    assert_eq!(property(&parse(content), "p"), Some("a&b<c>d\"e'f"));

    let result = parse(&pom_with_dependency("a&amp;b", "1.0"));
    let names: Vec<&str> = result
        .dependencies()
        .iter()
        .map(|d| d.name().as_str())
        .collect();
    assert_eq!(names, ["org.slf4j:a&b"]);
}

// #2216: the span covers the raw text, which never spells the decoded value, so edits fail closed.
#[test]
fn version_with_a_reference_keeps_a_span_that_does_not_spell_the_literal() {
    let content = pom_with_dependency("slf4j-api", "1&#46;7.0");
    let result = parse(&content);

    let deps = result.dependencies();
    let [dep] = deps[..] else {
        panic!("one dependency expected, got {}", deps.len());
    };
    let requirement = dep
        .version_requirement()
        .map(deps_core::VersionReq::as_str)
        .expect("decoded requirement");
    assert_eq!(requirement, "1.7.0");
    let range = dep.version_range().expect("raw version span");
    assert_eq!(range.start.line, range.end.line, "single-line span");
    let line = content
        .lines()
        .nth(range.start.line as usize)
        .expect("line");
    let spanned = line
        .get(range.start.character as usize..range.end.character as usize)
        .expect("span inside the line");
    assert_eq!(spanned.trim(), "1&#46;7.0");
    assert_ne!(spanned.trim(), requirement);
}

// #2216: an unknown entity fails closed instead of being dropped from the value.
#[test]
fn unknown_entity_in_a_coordinate_makes_the_declaration_invalid() {
    let result = parse(&pom_with_dependency("slf4j&bogus;api", "1.7.0"));

    assert!(
        result.dependencies().is_empty(),
        "no dependency under a guessed name"
    );
    let reasons: Vec<_> = result
        .invalid_declarations()
        .into_iter()
        .map(|o| o.reason)
        .collect();
    assert_eq!(reasons, [InvalidDeclarationReason::MalformedCoordinate]);
}

// #2216: an invalid character reference poisons the value the same way.
#[test]
fn invalid_character_reference_in_a_coordinate_makes_the_declaration_invalid() {
    let result = parse(&pom_with_dependency("slf4j&#xD800;api", "1.7.0"));

    assert!(result.dependencies().is_empty());
    assert_eq!(result.invalid_declarations().len(), 1);
}

// #2216: a property with an unknown entity is not inserted, so its placeholder stays unresolved.
#[test]
fn property_with_an_unknown_entity_is_not_inserted() {
    let content = "<project><properties><p>a&bogus;b</p></properties></project>";

    assert_eq!(property(&parse(content), "p"), None);
}

// #2217: the reproduction of the issue.
#[test]
fn cdata_property_resolves_a_version_placeholder() {
    let content = "<project><groupId>g</groupId><artifactId>a</artifactId><version>1</version>\n<properties><junit.version><![CDATA[4.12]]></junit.version></properties>\n<dependencies>\n<dependency><groupId>junit</groupId><artifactId>junit</artifactId><version>${junit.version}</version></dependency>\n</dependencies>\n</project>\n";

    let result = parse(content);

    assert_eq!(property(&result, "junit.version"), Some("4.12"));
    let deps = result.dependencies();
    let [dep] = deps[..] else {
        panic!("one dependency expected, got {}", deps.len());
    };
    assert_eq!(
        dep.version_requirement().map(deps_core::VersionReq::as_str),
        Some("4.12")
    );
}

// #2217: CDATA and text fragments of one property value concatenate.
#[test]
fn property_value_mixing_text_and_cdata_concatenates() {
    let content = "<project><properties><p>4.<![CDATA[12]]></p></properties></project>";

    assert_eq!(property(&parse(content), "p"), Some("4.12"));
}

// #2217: root coordinates read from CDATA reach the `project.*` properties.
#[test]
fn cdata_root_coordinates_reach_the_project_properties() {
    let content = "<project><groupId><![CDATA[org.example]]></groupId><artifactId><![CDATA[app]]></artifactId><version><![CDATA[2.0]]></version></project>";

    let result = parse(content);

    assert_eq!(property(&result, "project.groupId"), Some("org.example"));
    assert_eq!(property(&result, "project.artifactId"), Some("app"));
    assert_eq!(property(&result, "project.version"), Some("2.0"));
}
