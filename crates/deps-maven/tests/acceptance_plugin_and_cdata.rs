//! Acceptance tests (tester-owned) for #2195 (plugin without `groupId`) and #2200 (CDATA
//! coordinates).

#![expect(clippy::expect_used, reason = "test code")]

use deps_core::position::Range;
use deps_core::{Dependency, ParseResult};
use deps_maven::parse_pom_xml;

fn with_dependencies<T>(content: &str, check: impl FnOnce(Vec<&dyn Dependency>) -> T) -> T {
    let uri = url::Url::parse("file:///project/pom.xml").expect("uri");
    let result = parse_pom_xml(content, &uri).expect("parse");
    check(result.dependencies())
}

/// Text covered by a single-line ASCII range.
fn covered(content: &str, range: Range) -> &str {
    assert_eq!(range.start.line, range.end.line, "single-line range");
    let line = content
        .lines()
        .nth(range.start.line as usize)
        .expect("line");
    line.get(range.start.character as usize..range.end.character as usize)
        .expect("range inside the line")
}

// #2195
#[test]
fn plugin_without_group_id_gets_the_default_maven_plugin_group() {
    let content = "<project><build><plugins>\n<plugin><artifactId>maven-compiler-plugin</artifactId><version>3.1</version></plugin>\n</plugins></build></project>\n";

    with_dependencies(content, |deps| {
        let names: Vec<&str> = deps.iter().map(|d| d.name().as_str()).collect();
        assert_eq!(names, ["org.apache.maven.plugins:maven-compiler-plugin"]);
    });
}

// #2200: spans stay inside the CDATA wrapper, also when the text occurs in `CDATA` itself.
#[test]
fn cdata_coordinates_are_read_with_spans_inside_the_wrapper() {
    let content = "<project><dependencies>\n<dependency>\n<groupId><![CDATA[junit]]></groupId>\n<artifactId><![CDATA[A]]></artifactId>\n<version><![CDATA[ 4.12 ]]></version>\n</dependency>\n</dependencies></project>\n";

    with_dependencies(content, |deps| {
        let [dep] = deps[..] else {
            panic!("the CDATA dependency is listed once, got {}", deps.len());
        };
        assert_eq!(dep.name().as_str(), "junit:A");
        assert_eq!(
            dep.version_requirement().map(deps_core::VersionReq::as_str),
            Some("4.12")
        );
        let version = dep.version_range().expect("version range");
        assert_eq!(covered(content, version).trim(), "4.12");
        let name = dep.name_range();
        assert_eq!(covered(content, name), "A");
        assert_eq!(name.start.character as usize, "<artifactId><![CDATA[".len());
    });
}
