//! Parser for Gradle Kotlin DSL (build.gradle.kts).
//!
//! Extracts dependency declarations from `dependencies { }` blocks via the shared
//! statement-level scanner in `super::notation`.

use crate::parser::GradleParseResult;
use crate::parser::notation::{Dsl, parse_build_script};
use url::Url;

/// Parses a Kotlin-DSL `build.gradle.kts` file into a [`GradleParseResult`].
///
/// Unrecognized statements are skipped.
#[must_use]
pub fn parse_kotlin_dsl(content: &str, uri: &Url) -> GradleParseResult {
    parse_build_script(content, uri, Dsl::Kotlin)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_uri() -> Url {
        deps_core::test_util::test_uri("/project/build.gradle.kts")
    }

    #[test]
    fn test_parse_simple_kotlin() {
        let content = r#"dependencies {
    implementation("org.springframework.boot:spring-boot-starter:3.2.0")
    testImplementation("junit:junit:4.13.2")
}
"#;
        let result = parse_kotlin_dsl(content, &make_uri());
        assert_eq!(result.dependencies.len(), 2);

        let spring = &result.dependencies[0];
        assert_eq!(spring.name, "org.springframework.boot:spring-boot-starter");
        assert_eq!(spring.version_req, Some("3.2.0".into()));
        assert_eq!(spring.configuration.as_str(), "implementation");

        let junit = &result.dependencies[1];
        assert_eq!(junit.name, "junit:junit");
        assert_eq!(junit.configuration.as_str(), "testImplementation");
    }

    #[test]
    fn test_parse_no_version() {
        let content = r#"dependencies {
    implementation("org.springframework.boot:spring-boot-starter")
}
"#;
        let result = parse_kotlin_dsl(content, &make_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert!(result.dependencies[0].version_req.is_none());
    }

    /// #2439: a custom configuration declares dependencies too.
    #[test]
    fn test_custom_configurations_are_read() {
        let content = r#"val agent by configurations.creating
dependencies {
    implementation("a:b:1.0")
    agent("c:d:2.0")
    constraints {
        helper("e:f:3.0")
    }
    println("Resolving: all")
}
"#;
        let result = parse_kotlin_dsl(content, &make_uri());
        let names: Vec<_> = result
            .dependencies
            .iter()
            .map(|d| d.name.as_str())
            .collect();
        assert_eq!(names, ["a:b", "c:d", "e:f"]);
        assert!(result.invalid_declarations.is_empty());
    }

    #[test]
    fn test_parse_multiple_configurations() {
        let content = r#"dependencies {
    api("com.google.guava:guava:33.0.0-jre")
    compileOnly("org.projectlombok:lombok:1.18.30")
    runtimeOnly("mysql:mysql-connector-java:8.0.33")
    kapt("com.google.dagger:dagger-compiler:2.51")
}
"#;
        let result = parse_kotlin_dsl(content, &make_uri());
        assert_eq!(result.dependencies.len(), 4);
        assert_eq!(result.dependencies[0].configuration.as_str(), "api");
        assert_eq!(result.dependencies[1].configuration.as_str(), "compileOnly");
        assert_eq!(result.dependencies[2].configuration.as_str(), "runtimeOnly");
        assert_eq!(result.dependencies[3].configuration.as_str(), "kapt");
    }

    #[test]
    fn test_parse_bare_annotation_processor() {
        // Bare (no variant prefix) form of a CONFIGURATION_SUFFIXES entry.
        let content = "dependencies {\n    annotationProcessor(\"com.example:foo:1.0\")\n}\n";
        let result = parse_kotlin_dsl(content, &make_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(
            result.dependencies[0].configuration.as_str(),
            "annotationProcessor"
        );
    }

    #[test]
    fn test_parse_legacy_configurations() {
        // Kotlin DSL scripts migrated from (or targeting) pre-Gradle-7 builds
        // can still use the legacy `compile`/`testCompile`/`provided` words —
        // Gradle parses them regardless of DSL, so they must be recognized
        // here just as they are in groovy.rs.
        let content = r#"dependencies {
    compile("org.springframework.boot:spring-boot-starter:3.2.0")
    testCompile("junit:junit:4.13.2")
    provided("javax.servlet:javax.servlet-api:4.0.1")
}
"#;
        let result = parse_kotlin_dsl(content, &make_uri());
        assert_eq!(result.dependencies.len(), 3);
        assert_eq!(result.dependencies[0].configuration.as_str(), "compile");
        assert_eq!(result.dependencies[1].configuration.as_str(), "testCompile");
        assert_eq!(result.dependencies[2].configuration.as_str(), "provided");
    }

    #[test]
    fn test_parse_legacy_configuration_no_version() {
        let content = "dependencies {\n    provided(\"javax.servlet:javax.servlet-api\")\n}\n";
        let result = parse_kotlin_dsl(content, &make_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].configuration.as_str(), "provided");
        assert!(result.dependencies[0].version_req.is_none());
    }

    #[test]
    fn test_parse_legacy_configuration_platform() {
        let content = "dependencies {\n    compile(platform(\"org.springframework.boot:spring-boot-dependencies:3.2.0\"))\n}\n";
        let result = parse_kotlin_dsl(content, &make_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].configuration.as_str(), "compile");
        assert_eq!(
            result.dependencies[0].name,
            "org.springframework.boot:spring-boot-dependencies"
        );
        assert_eq!(result.dependencies[0].version_req, Some("3.2.0".into()));
    }

    #[test]
    fn test_empty_dependencies_block() {
        let content = "dependencies {\n}\n";
        let result = parse_kotlin_dsl(content, &make_uri());
        assert!(result.dependencies.is_empty());
    }

    #[test]
    fn test_no_dependencies_block() {
        let content = "plugins {\n    id(\"java\")\n}\n";
        let result = parse_kotlin_dsl(content, &make_uri());
        assert!(result.dependencies.is_empty());
    }

    #[test]
    fn test_parse_with_parens_whitespace_no_version() {
        let content = "dependencies {\n    implementation (\"junit:junit\")\n}\n";
        let result = parse_kotlin_dsl(content, &make_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name, "junit:junit");
        assert!(result.dependencies[0].version_req.is_none());
    }

    #[test]
    fn test_parse_with_parens_whitespace_with_version() {
        let content = "dependencies {\n    implementation (\"junit:junit:4.13.2\")\n}\n";
        let result = parse_kotlin_dsl(content, &make_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name, "junit:junit");
        assert_eq!(result.dependencies[0].version_req, Some("4.13.2".into()));
    }

    #[test]
    fn test_parse_with_parens_multiple_spaces_and_tab() {
        let content = "dependencies {\n    implementation   (\"junit:junit:4.13.2\")\n    api\t(\"a:b:1.0\")\n}\n";
        let result = parse_kotlin_dsl(content, &make_uri());
        assert_eq!(result.dependencies.len(), 2);
        assert_eq!(result.dependencies[0].name, "junit:junit");
        assert_eq!(result.dependencies[1].name, "a:b");
    }

    #[test]
    fn test_parse_test_implementation_with_parens_whitespace() {
        let content = "dependencies {\n    testImplementation (\"junit:junit:4.13.2\")\n}\n";
        let result = parse_kotlin_dsl(content, &make_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(
            result.dependencies[0].configuration.as_str(),
            "testImplementation"
        );
    }

    #[test]
    fn test_parens_whitespace_no_false_positive_on_nested_calls() {
        // platform()/enforcedPlatform() BOM wrappers are surfaced as dependencies.
        // `kotlin(module)` names an artifact; project refs and catalog accessors do not, so
        // they must stay unparsed even with whitespace before the parens.
        let content = r#"dependencies {
    implementation (platform("org.springframework.boot:spring-boot-dependencies:3.2.0"))
    implementation (project(":core"))
    implementation (libs.junit)
    implementation (kotlin("stdlib"))
}
"#;
        let result = parse_kotlin_dsl(content, &make_uri());
        assert_eq!(result.dependencies.len(), 2);
        assert_eq!(
            result.dependencies[0].name,
            "org.springframework.boot:spring-boot-dependencies"
        );
        assert_eq!(result.dependencies[0].version_req, Some("3.2.0".into()));
        assert_eq!(
            result.dependencies[1].name,
            "org.jetbrains.kotlin:kotlin-stdlib"
        );
    }

    #[test]
    fn test_platform_with_version() {
        let content = r#"dependencies {
    implementation(platform("org.springframework.boot:spring-boot-dependencies:3.2.0"))
}
"#;
        let result = parse_kotlin_dsl(content, &make_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(
            result.dependencies[0].name,
            "org.springframework.boot:spring-boot-dependencies"
        );
        assert_eq!(result.dependencies[0].version_req, Some("3.2.0".into()));
        assert_eq!(
            result.dependencies[0].configuration.as_str(),
            "implementation"
        );
    }

    #[test]
    fn test_platform_no_version() {
        let content = r#"dependencies {
    implementation(platform("org.springframework.boot:spring-boot-dependencies"))
}
"#;
        let result = parse_kotlin_dsl(content, &make_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(
            result.dependencies[0].name,
            "org.springframework.boot:spring-boot-dependencies"
        );
        assert!(result.dependencies[0].version_req.is_none());
    }

    #[test]
    fn test_enforced_platform_with_version() {
        let content = r#"dependencies {
    implementation(enforcedPlatform("org.springframework.boot:spring-boot-dependencies:3.2.0"))
}
"#;
        let result = parse_kotlin_dsl(content, &make_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(
            result.dependencies[0].name,
            "org.springframework.boot:spring-boot-dependencies"
        );
        assert_eq!(result.dependencies[0].version_req, Some("3.2.0".into()));
    }

    #[test]
    fn test_platform_whitespace_before_parens() {
        let content =
            "dependencies {\n    implementation (platform(\"junit:junit-bom:5.10.0\"))\n}\n";
        let result = parse_kotlin_dsl(content, &make_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name, "junit:junit-bom");
        assert_eq!(result.dependencies[0].version_req, Some("5.10.0".into()));
    }

    #[test]
    fn test_parse_modern_configurations() {
        // #627: androidTestImplementation, debugImplementation, compileOnlyApi,
        // and testFixturesImplementation were missing from the whitelist and
        // parsed to zero results.
        let content = r#"dependencies {
    androidTestImplementation("a:b:1.0")
    debugImplementation("c:d:2.0")
    compileOnlyApi("e:f:3.0")
    testFixturesImplementation("g:h:4.0")
}
"#;
        let result = parse_kotlin_dsl(content, &make_uri());
        assert_eq!(result.dependencies.len(), 4);
        assert_eq!(
            result.dependencies[0].configuration.as_str(),
            "androidTestImplementation"
        );
        assert_eq!(
            result.dependencies[1].configuration.as_str(),
            "debugImplementation"
        );
        assert_eq!(
            result.dependencies[2].configuration.as_str(),
            "compileOnlyApi"
        );
        assert_eq!(
            result.dependencies[3].configuration.as_str(),
            "testFixturesImplementation"
        );
    }

    #[test]
    fn test_same_line_dependencies_distinct_version_ranges() {
        // #628: three dependencies sharing an identical version string on
        // one line must each resolve to their own position, not collapse to
        // the first dependency's position.
        let content = "dependencies {\n    implementation(\"com.example:foo:1.0.0\"); implementation(\"com.example:bar:1.0.0\"); implementation(\"com.example:baz:1.0.0\")\n}\n";
        let result = parse_kotlin_dsl(content, &make_uri());
        assert_eq!(result.dependencies.len(), 3);
        let ranges: Vec<_> = result
            .dependencies
            .iter()
            .map(|d| d.version_range.expect("version_range"))
            .collect();
        assert_ne!(ranges[0], ranges[1]);
        assert_ne!(ranges[1], ranges[2]);
        assert_ne!(ranges[0], ranges[2]);
        assert!(ranges[1].start.character > ranges[0].start.character);
        assert!(ranges[2].start.character > ranges[1].start.character);
    }

    #[test]
    fn test_same_line_duplicate_coordinate_distinct_name_ranges() {
        // Regression for the S1 gap found in review of #628: two
        // dependencies with an *identical coordinate* (not just the same
        // version) on one line must each get their own name_range, since
        // name_range uniquely keys OSV/diagnostic lookups.
        let content = "dependencies {\n    implementation(\"com.example:lib:1.0.0\"); testImplementation(\"com.example:lib:1.0.0\")\n}\n";
        let result = parse_kotlin_dsl(content, &make_uri());
        assert_eq!(result.dependencies.len(), 2);
        let first = result.dependencies[0].name_range;
        let second = result.dependencies[1].name_range;
        assert_ne!(first, second);
        assert!(second.start.character > first.start.character);
    }

    #[test]
    fn test_dependencies_info_block_not_scanned() {
        // #629: `dependenciesInfo { }` (Android Gradle Plugin block) must not
        // be mistaken for the `dependencies { }` block due to a prefix match.
        // The dependency call must be on the SAME line as the block opener —
        // a multi-line form doesn't discriminate old vs. new guard code,
        // since the old guard only checked the continuation line's prefix.
        let content = "dependenciesInfo { compile(\"com.example:foo:1.0.0\") }\n";
        let result = parse_kotlin_dsl(content, &make_uri());
        assert!(result.dependencies.is_empty());
    }

    #[test]
    fn test_dependencies_block_tolerates_extra_whitespace_before_brace() {
        // S2: the block-open guard must not regress `dependencies` followed
        // by more than one space/tab before `{`.
        let content = "dependencies  {\n    implementation(\"a:b:1.0\")\n}\n";
        let result = parse_kotlin_dsl(content, &make_uri());
        assert_eq!(result.dependencies.len(), 1);

        let content_tab = "dependencies\t{\n    implementation(\"a:b:1.0\")\n}\n";
        let result_tab = parse_kotlin_dsl(content_tab, &make_uri());
        assert_eq!(result_tab.dependencies.len(), 1);
    }

    #[test]
    fn test_parse_kapt_ksp_prefix_variants() {
        // S3: kapt/ksp follow a prefix convention (word + capitalized
        // variant), not the suffix convention used by Implementation/Api.
        let content = "dependencies {\n    kaptTest(\"a:b:1.0\")\n    kaptAndroidTest(\"c:d:2.0\")\n    kspDebug(\"e:f:3.0\")\n}\n";
        let result = parse_kotlin_dsl(content, &make_uri());
        assert_eq!(result.dependencies.len(), 3);
        assert_eq!(result.dependencies[0].configuration.as_str(), "kaptTest");
        assert_eq!(
            result.dependencies[1].configuration.as_str(),
            "kaptAndroidTest"
        );
        assert_eq!(result.dependencies[2].configuration.as_str(), "kspDebug");
    }

    #[test]
    fn test_suffix_matching_accepts_near_miss_configuration_name() {
        // Documents a known, accepted tradeoff of suffix-based matching
        // (#627): a name ending in a recognized suffix is treated as a
        // dependency configuration even if it isn't a real Gradle one. Risk
        // is bounded — a coordinate-shaped string literal is still required,
        // and Gradle itself would reject an actually-unknown configuration.
        let content = "dependencies {\n    someRandomApi(\"a:b:1.0\")\n}\n";
        let result = parse_kotlin_dsl(content, &make_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(
            result.dependencies[0].configuration.as_str(),
            "someRandomApi"
        );
    }

    #[test]
    fn test_position_tracking() {
        let content = "dependencies {\n    implementation(\"com.example:lib:1.0.0\")\n}\n";
        let result = parse_kotlin_dsl(content, &make_uri());
        assert_eq!(result.dependencies.len(), 1);
        let dep = &result.dependencies[0];
        assert_eq!(dep.name_range.start.line, 1);
        assert!(dep.version_range.is_some());
        assert_eq!(dep.version_range.unwrap().start.line, 1);
    }

    #[test]
    fn test_versioned_and_versionless_flood_on_one_line_is_linear() {
        let filler = "api(\"g:a:1\")\n".repeat(deps_core::MAX_DEPENDENCIES_PER_DOCUMENT);
        // The filler saturates the dependency cap and stays constant, so the healthy ratio is
        // below the 8x input scale; the flood is what must scale linearly.
        let result = deps_core::test_util::scaling::assert_scaling(
            "kotlin versioned/versionless flood",
            deps_core::test_util::scaling::ExpectedGrowth::Linear,
            100_000,
            |repeats| {
                let flood = r#"api("g:a:1")api("g:a")"#.repeat(repeats);
                format!("dependencies {{\n{filler}{flood}\n}}\n")
            },
            |content| parse_kotlin_dsl(content, &make_uri()),
        );
        assert_eq!(
            result.dependencies.len(),
            deps_core::MAX_DEPENDENCIES_PER_DOCUMENT
        );
    }

    #[test]
    fn test_versionless_after_multibyte_prefix_keeps_utf16_columns() {
        let line = r#"val s = "é😀"; implementation("g:a")"#;
        let content = format!("dependencies {{\n{line}\n}}\n");
        let result = parse_kotlin_dsl(&content, &make_uri());
        assert_eq!(result.dependencies.len(), 1);
        let byte = line.find("g:a").unwrap();
        let expected = u32::try_from(line.get(..byte).unwrap().encode_utf16().count()).unwrap();
        assert_eq!(result.dependencies[0].name_range.start.character, expected);
    }

    /// #1701: one huge non-ASCII line with thousands of matches must report exact UTF-16
    /// columns (an astral char counts as 2 units, a CJK char as 1).
    #[test]
    fn test_single_long_line_utf16_columns() {
        const N: usize = 5000;
        let filler = "/*\u{1F600}\u{65E5}*/ ";
        let head = "implementation(\"";
        let units = |s: &str| u32::try_from(s.encode_utf16().count()).unwrap();
        let mut line = String::from("dependencies { ");
        let mut expected = Vec::with_capacity(N);
        let mut col = units(&line);
        for i in 0..N {
            let name = format!("g{i}:a{i}");
            let coord = if i % 2 == 0 {
                name.clone()
            } else {
                format!("{name}:1.{i}")
            };
            col += units(filler) + units(head);
            expected.push((col, col + units(&name)));
            col += units(&coord) + 2;
            line.push_str(&format!("{filler}{head}{coord}\")"));
        }
        line.push_str(" }\n");

        let result = parse_kotlin_dsl(&line, &make_uri());

        assert_eq!(result.dependencies.len(), N);
        let mut got: Vec<_> = result
            .dependencies
            .iter()
            .map(|d| (d.name_range.start.character, d.name_range.end.character))
            .collect();
        got.sort_unstable();
        assert_eq!(got, expected);
    }

    /// Mixed ASCII / non-ASCII / CRLF lines each get columns relative to their own line.
    #[test]
    fn test_mixed_ascii_and_non_ascii_lines() {
        let content = "dependencies {\r\n    implementation(\"a:b:1\")\r\n    /*\u{1F600}*/ implementation(\"c:d:2\")\r\n    implementation(\"e:f:3\")\r\n}\r\n";
        let result = parse_kotlin_dsl(content, &make_uri());
        let got: Vec<_> = result
            .dependencies
            .iter()
            .map(|d| {
                let v = d.version_range.unwrap();
                (
                    d.name_range.start.line,
                    d.name_range.start.character,
                    v.start.character,
                )
            })
            .collect();
        assert_eq!(got, [(1, 20, 24), (2, 27, 31), (3, 20, 24)]);
    }

    fn summary(content: &str) -> Vec<(String, Option<String>)> {
        parse_kotlin_dsl(content, &make_uri())
            .dependencies
            .iter()
            .map(|d| {
                (
                    d.name.as_str().to_string(),
                    d.version_req.as_ref().map(|v| v.as_str().to_string()),
                )
            })
            .collect()
    }

    fn pair(name: &str, version: &str) -> (String, Option<String>) {
        (name.to_string(), Some(version.to_string()))
    }

    /// #2361: a commented-out dependency is dropped and a `}` in a trailing comment does not
    /// close the block early (fail-open).
    #[test]
    fn test_comments_ignored_and_comment_brace_does_not_hide_dependencies() {
        let content = "dependencies {\n    // implementation(\"junit:junit:4.12\")\n    implementation(\"org.slf4j:slf4j-api:1.7.0\") // }\n    implementation(\"commons-io:commons-io:2.6\")\n    /* implementation(\"x:y:1\") */\n}\n";
        assert_eq!(
            summary(content),
            [
                pair("org.slf4j:slf4j-api", "1.7.0"),
                pair("commons-io:commons-io", "2.6")
            ]
        );
    }

    /// #2374: named-argument notation.
    #[test]
    fn test_named_arguments() {
        let content = "dependencies {\n    implementation(group = \"org.apache.logging.log4j\", name = \"log4j-core\", version = \"2.14.1\")\n}\n";
        assert_eq!(
            summary(content),
            [pair("org.apache.logging.log4j:log4j-core", "2.14.1")]
        );
    }

    /// #2374: positional `(group, name, version)` overload, with and without a version.
    #[test]
    fn test_positional_overload() {
        let content = "dependencies {\n    implementation(\"org.apache.logging.log4j\", \"log4j-core\", \"2.14.1\")\n    implementation(\"g\", \"n\")\n}\n";
        assert_eq!(
            summary(content),
            [
                pair("org.apache.logging.log4j:log4j-core", "2.14.1"),
                ("g:n".to_string(), None)
            ]
        );
    }

    /// #2374: a call wrapped over several lines.
    #[test]
    fn test_multi_line_call() {
        let content = "dependencies {\n    implementation(\n        \"org.apache.logging.log4j:log4j-core:2.14.1\",\n    )\n}\n";
        assert_eq!(
            summary(content),
            [pair("org.apache.logging.log4j:log4j-core", "2.14.1")]
        );
    }

    /// #2374: several coordinates in one call.
    #[test]
    fn test_multi_coordinate_call() {
        let content = "dependencies {\n    implementation(\"a:b:1\", \"c:d:2\")\n}\n";
        assert_eq!(summary(content), [pair("a:b", "1"), pair("c:d", "2")]);
    }

    /// #2374: `${extra[...]}` / `${property(...)}` versions keep their raw text (unchecked
    /// downstream) instead of dropping the dependency.
    #[test]
    fn test_interpolated_versions_are_not_dropped() {
        let content = "dependencies {\n    implementation(\"a:b:${extra[\"log4jVersion\"]}\")\n    implementation(\"c:d:${property(\"v\")}\")\n}\n";
        assert_eq!(
            summary(content),
            [
                pair("a:b", "${extra[\"log4jVersion\"]}"),
                pair("c:d", "${property(\"v\")}")
            ]
        );
    }

    /// #2374: classifier and extension are not part of the version.
    #[test]
    fn test_classifier_and_extension_are_split_from_version() {
        let content = "dependencies {\n    implementation(\"a:b:1.0:sources\")\n    implementation(\"c:d:2.0@jar\")\n}\n";
        assert_eq!(summary(content), [pair("a:b", "1.0"), pair("c:d", "2.0")]);
    }

    /// Kotlin calls always need parentheses; platform wrappers and project references still work.
    #[test]
    fn test_platform_project_and_catalog_references() {
        let content = "dependencies {\n    implementation(platform(\"a:bom:1\"))\n    implementation(project(\":lib\"))\n    implementation(libs.foo)\n}\n";
        assert_eq!(summary(content), [pair("a:bom", "1")]);
    }

    /// #2374: a positional call whose version is a variable is reported, never dropped.
    #[test]
    fn test_positional_with_variable_version_is_reported() {
        let content = "dependencies {\n    implementation(\"org.apache.logging.log4j\", \"log4j-core\", v)\n    implementation(group = \"g\", name = \"n\", version = v)\n    implementation(project(\":lib\"))\n    implementation(libs.foo)\n}\n";
        let result = parse_kotlin_dsl(content, &make_uri());
        assert!(result.dependencies.is_empty());
        let keys: Vec<_> = result
            .invalid_declarations
            .iter()
            .map(|d| d.key.as_str())
            .collect();
        assert_eq!(keys, ["implementation", "implementation"]);
    }

    /// A named `dependencyNotation` argument is an ordinary coordinate, not an unreadable call.
    #[test]
    fn test_dependency_notation_named_argument() {
        let content = "dependencies {\n    implementation(dependencyNotation = \"g:a:1\")\n}\n";
        let result = parse_kotlin_dsl(content, &make_uri());
        assert!(result.invalid_declarations.is_empty());
        assert_eq!(summary(content), [pair("g:a", "1")]);
    }
}
