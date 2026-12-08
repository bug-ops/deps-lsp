//! Parser for Gradle Groovy DSL (build.gradle).
//!
//! Extracts dependency declarations from `dependencies { }` blocks via the shared
//! statement-level scanner in `super::notation`.

use crate::parser::GradleParseResult;
use crate::parser::notation::{Dsl, parse_build_script};
use url::Url;

/// Parses a Groovy-DSL `build.gradle` file into a [`GradleParseResult`].
///
/// Unrecognized statements are skipped.
#[must_use]
pub fn parse_groovy_dsl(content: &str, uri: &Url) -> GradleParseResult {
    parse_build_script(content, uri, Dsl::Groovy)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_uri() -> Url {
        deps_core::test_util::test_uri("/project/build.gradle")
    }

    #[test]
    fn test_parse_single_quotes() {
        let content = "dependencies {\n    implementation 'org.springframework.boot:spring-boot-starter:3.2.0'\n}\n";
        let result = parse_groovy_dsl(content, &make_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(
            result.dependencies[0].name,
            "org.springframework.boot:spring-boot-starter"
        );
        assert_eq!(result.dependencies[0].version_req, Some("3.2.0".into()));
    }

    #[test]
    fn test_parse_double_quotes() {
        let content =
            "dependencies {\n    implementation \"com.google.guava:guava:33.0.0-jre\"\n}\n";
        let result = parse_groovy_dsl(content, &make_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name, "com.google.guava:guava");
        assert_eq!(
            result.dependencies[0].version_req,
            Some("33.0.0-jre".into())
        );
    }

    #[test]
    fn test_parse_with_parens() {
        let content = "dependencies {\n    implementation('junit:junit:4.13.2')\n}\n";
        let result = parse_groovy_dsl(content, &make_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name, "junit:junit");
    }

    #[test]
    fn test_parse_multiple_configurations() {
        let content = "dependencies {\n    implementation 'org.springframework.boot:spring-boot-starter:3.2.0'\n    testImplementation 'junit:junit:4.13.2'\n    compileOnly 'org.projectlombok:lombok:1.18.30'\n    runtimeOnly 'mysql:mysql-connector-java:8.0.33'\n}\n";
        let result = parse_groovy_dsl(content, &make_uri());
        assert_eq!(result.dependencies.len(), 4);
        assert_eq!(
            result.dependencies[1].configuration.as_str(),
            "testImplementation"
        );
        assert_eq!(result.dependencies[2].configuration.as_str(), "compileOnly");
    }

    #[test]
    fn test_parse_bare_annotation_processor() {
        // Bare (no variant prefix) form of a CONFIGURATION_SUFFIXES entry.
        let content = "dependencies {\n    annotationProcessor 'com.example:foo:1.0'\n}\n";
        let result = parse_groovy_dsl(content, &make_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(
            result.dependencies[0].configuration.as_str(),
            "annotationProcessor"
        );
    }

    #[test]
    fn test_parse_legacy_configurations() {
        // compile/testCompile/provided predate #625's unification but were
        // never covered by a dedicated test; guard the shared CONFIGURATIONS
        // list now that both DSLs read from it.
        let content = "dependencies {\n    compile 'org.springframework.boot:spring-boot-starter:3.2.0'\n    testCompile 'junit:junit:4.13.2'\n    provided 'javax.servlet:javax.servlet-api:4.0.1'\n}\n";
        let result = parse_groovy_dsl(content, &make_uri());
        assert_eq!(result.dependencies.len(), 3);
        assert_eq!(result.dependencies[0].configuration.as_str(), "compile");
        assert_eq!(result.dependencies[1].configuration.as_str(), "testCompile");
        assert_eq!(result.dependencies[2].configuration.as_str(), "provided");
    }

    /// #2439: war/ear, legacy, plugin and user-declared configurations are scanned.
    #[test]
    fn test_any_configuration_directly_in_the_block_is_read() {
        for configuration in [
            "providedCompile",
            "providedRuntime",
            "earlib",
            "deploy",
            "runtime",
            "testRuntime",
            "integTestCompile",
            "developmentOnly",
            "coreLibraryDesugaring",
            "shadow",
            "include",
            "myConf",
        ] {
            let content = format!("dependencies {{\n    {configuration} 'c:d:2.0'\n}}\n");
            let result = parse_groovy_dsl(&content, &make_uri());
            assert_eq!(result.dependencies.len(), 1, "{configuration}");
            assert_eq!(result.dependencies[0].configuration.as_str(), configuration);
        }
    }

    /// #2439: statements that merely look like calls declare nothing.
    #[test]
    fn test_non_declaration_statements_are_not_dependencies() {
        let content = "dependencies {\n    def dep = 'a:b:1'\n    println 'Loading: all'\n    modules {\n        module('c:d') { replacedBy('e:f') }\n    }\n}\n";
        let result = parse_groovy_dsl(content, &make_uri());
        assert!(result.dependencies.is_empty());
        assert!(result.invalid_declarations.is_empty());
    }

    #[test]
    fn test_parse_no_version() {
        let content = "dependencies {\n    implementation 'org.springframework.boot:spring-boot-starter'\n}\n";
        let result = parse_groovy_dsl(content, &make_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert!(result.dependencies[0].version_req.is_none());
    }

    #[test]
    fn test_parse_no_version_with_parens() {
        let content = "dependencies {\n    implementation('com.example:lib')\n}\n";
        let result = parse_groovy_dsl(content, &make_uri());
        assert_eq!(result.dependencies.len(), 1);
        let dep = &result.dependencies[0];
        assert_eq!(dep.name, "com.example:lib");
        assert!(dep.version_req.is_none());
        assert!(dep.version_range.is_none());
        assert_eq!(dep.name_range.start.line, 1);
        assert_eq!(dep.name_range.start.character, 20);
    }

    #[test]
    fn test_empty_block() {
        let content = "dependencies {\n}\n";
        let result = parse_groovy_dsl(content, &make_uri());
        assert!(result.dependencies.is_empty());
    }

    #[test]
    fn test_position_tracking() {
        let content = "dependencies {\n    implementation 'com.example:lib:1.0.0'\n}\n";
        let result = parse_groovy_dsl(content, &make_uri());
        assert_eq!(result.dependencies.len(), 1);
        let dep = &result.dependencies[0];
        assert_eq!(dep.name_range.start.line, 1);
        assert!(dep.version_range.is_some());
    }

    #[test]
    fn test_no_dependencies_block() {
        let content = "apply plugin: 'java'\n";
        let result = parse_groovy_dsl(content, &make_uri());
        assert!(result.dependencies.is_empty());
    }

    #[test]
    fn test_parse_with_parens_whitespace_no_version() {
        let content = "dependencies {\n    implementation ('junit:junit')\n}\n";
        let result = parse_groovy_dsl(content, &make_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name, "junit:junit");
        assert!(result.dependencies[0].version_req.is_none());
    }

    #[test]
    fn test_parse_with_parens_whitespace_with_version() {
        let content = "dependencies {\n    implementation ('junit:junit:4.13.2')\n}\n";
        let result = parse_groovy_dsl(content, &make_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name, "junit:junit");
        assert_eq!(result.dependencies[0].version_req, Some("4.13.2".into()));
    }

    #[test]
    fn test_platform_bare_call_with_version() {
        let content = "dependencies {\n    implementation platform('org.springframework.boot:spring-boot-dependencies:3.2.0')\n}\n";
        let result = parse_groovy_dsl(content, &make_uri());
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
    fn test_platform_with_parens_with_version() {
        let content = "dependencies {\n    implementation(platform('org.springframework.boot:spring-boot-dependencies:3.2.0'))\n}\n";
        let result = parse_groovy_dsl(content, &make_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(
            result.dependencies[0].name,
            "org.springframework.boot:spring-boot-dependencies"
        );
        assert_eq!(result.dependencies[0].version_req, Some("3.2.0".into()));
    }

    #[test]
    fn test_enforced_platform_bare_call() {
        let content = "dependencies {\n    implementation enforcedPlatform('org.springframework.boot:spring-boot-dependencies:3.2.0')\n}\n";
        let result = parse_groovy_dsl(content, &make_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(
            result.dependencies[0].name,
            "org.springframework.boot:spring-boot-dependencies"
        );
        assert_eq!(result.dependencies[0].version_req, Some("3.2.0".into()));
    }

    #[test]
    fn test_platform_no_version_with_parens() {
        let content = "dependencies {\n    implementation(platform('org.springframework.boot:spring-boot-dependencies'))\n}\n";
        let result = parse_groovy_dsl(content, &make_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(
            result.dependencies[0].name,
            "org.springframework.boot:spring-boot-dependencies"
        );
        assert!(result.dependencies[0].version_req.is_none());
    }

    #[test]
    fn test_platform_no_version_bare_call() {
        let content = "dependencies {\n    implementation platform('org.springframework.boot:spring-boot-dependencies')\n}\n";
        let result = parse_groovy_dsl(content, &make_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(
            result.dependencies[0].name,
            "org.springframework.boot:spring-boot-dependencies"
        );
        assert!(result.dependencies[0].version_req.is_none());
    }

    #[test]
    fn test_parse_modern_configurations() {
        // #627: androidTestImplementation, debugImplementation, compileOnlyApi,
        // and testFixturesImplementation were missing from the whitelist and
        // parsed to zero results.
        let content = "dependencies {\n    androidTestImplementation 'a:b:1.0'\n    debugImplementation 'c:d:2.0'\n    compileOnlyApi 'e:f:3.0'\n    testFixturesImplementation 'g:h:4.0'\n}\n";
        let result = parse_groovy_dsl(content, &make_uri());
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
        let result = parse_groovy_dsl(content, &make_uri());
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
        let result = parse_groovy_dsl(content, &make_uri());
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
        let result = parse_groovy_dsl(content, &make_uri());
        assert!(result.dependencies.is_empty());
    }

    #[test]
    fn test_dependencies_block_tolerates_extra_whitespace_before_brace() {
        // S2: the block-open guard must not regress `dependencies` followed
        // by more than one space/tab before `{`.
        let content = "dependencies  {\n    implementation 'a:b:1.0'\n}\n";
        let result = parse_groovy_dsl(content, &make_uri());
        assert_eq!(result.dependencies.len(), 1);

        let content_tab = "dependencies\t{\n    implementation 'a:b:1.0'\n}\n";
        let result_tab = parse_groovy_dsl(content_tab, &make_uri());
        assert_eq!(result_tab.dependencies.len(), 1);
    }

    #[test]
    fn test_parse_kapt_ksp_prefix_variants() {
        // S3: kapt/ksp follow a prefix convention (word + capitalized
        // variant), not the suffix convention used by Implementation/Api.
        let content = "dependencies {\n    kaptTest 'a:b:1.0'\n    kaptAndroidTest 'c:d:2.0'\n    kspDebug 'e:f:3.0'\n}\n";
        let result = parse_groovy_dsl(content, &make_uri());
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
        let content = "dependencies {\n    someRandomApi 'a:b:1.0'\n}\n";
        let result = parse_groovy_dsl(content, &make_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(
            result.dependencies[0].configuration.as_str(),
            "someRandomApi"
        );
    }

    #[test]
    fn test_platform_double_quotes() {
        let content = "dependencies {\n    implementation platform(\"org.springframework.boot:spring-boot-dependencies:3.2.0\")\n}\n";
        let result = parse_groovy_dsl(content, &make_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(
            result.dependencies[0].name,
            "org.springframework.boot:spring-boot-dependencies"
        );
        assert_eq!(result.dependencies[0].version_req, Some("3.2.0".into()));
    }

    #[test]
    fn test_versioned_and_versionless_flood_on_one_line_is_linear() {
        let filler = "implementation 'g:a:1'\n".repeat(deps_core::MAX_DEPENDENCIES_PER_DOCUMENT);
        // The filler saturates the dependency cap and stays constant, so the healthy ratio is
        // below the 8x input scale; the flood is what must scale linearly.
        let result = deps_core::test_util::scaling::assert_scaling(
            "groovy versioned/versionless flood",
            deps_core::test_util::scaling::ExpectedGrowth::Linear,
            100_000,
            |repeats| {
                let flood = "api 'g:a:1' api 'g:a' ".repeat(repeats);
                format!("dependencies {{\n{filler}{flood}\n}}\n")
            },
            |content| parse_groovy_dsl(content, &make_uri()),
        );
        assert_eq!(
            result.dependencies.len(),
            deps_core::MAX_DEPENDENCIES_PER_DOCUMENT
        );
    }

    /// #1701: same single-long-line shape as the Kotlin test, for the Groovy DSL.
    #[test]
    fn test_single_long_line_utf16_columns() {
        const N: usize = 5000;
        let filler = "; /*\u{1F600}\u{65E5}*/ ";
        let head = "implementation '";
        let units = |s: &str| u32::try_from(s.encode_utf16().count()).unwrap();
        let mut line = String::from("dependencies { ");
        let mut expected = Vec::with_capacity(N);
        let mut col = units(&line);
        for i in 0..N {
            let name = format!("g{i}:a{i}");
            col += units(filler) + units(head);
            expected.push((col, col + units(&name)));
            col += units(&name) + 1;
            line.push_str(&format!("{filler}{head}{name}'"));
        }
        line.push_str(" }\n");

        let result = parse_groovy_dsl(&line, &make_uri());

        assert_eq!(result.dependencies.len(), N);
        let got: Vec<_> = result
            .dependencies
            .iter()
            .map(|d| (d.name_range.start.character, d.name_range.end.character))
            .collect();
        assert_eq!(got, expected);
    }

    fn summary(content: &str) -> Vec<(String, Option<String>)> {
        parse_groovy_dsl(content, &make_uri())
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

    /// #2361: commented-out declarations are not dependencies.
    #[test]
    fn test_commented_out_dependencies_are_ignored() {
        let content = "plugins { id \"java\" }\ndependencies {\n    // implementation \"junit:junit:4.12\"\n    /* testImplementation \"commons-io:commons-io:2.6\" */\n}\n";
        assert!(summary(content).is_empty());
    }

    /// #2361: a brace in a trailing comment must not close the block early (fail-open).
    #[test]
    fn test_comment_brace_does_not_hide_later_dependencies() {
        let content = "dependencies {\n    implementation 'org.slf4j:slf4j-api:1.7.0' // }\n    implementation 'commons-io:commons-io:2.6'\n}\n";
        assert_eq!(
            summary(content),
            [
                pair("org.slf4j:slf4j-api", "1.7.0"),
                pair("commons-io:commons-io", "2.6")
            ]
        );
    }

    /// #2361: a commented-out `dependencies {` does not open a block.
    #[test]
    fn test_commented_dependencies_block_does_not_open() {
        let content = "// dependencies {\nimplementation 'a:b:1.0'\n";
        assert!(summary(content).is_empty());
    }

    /// #2361: a URL-like `//` inside a string is not a comment.
    #[test]
    fn test_double_slash_inside_string_is_kept() {
        let content = "dependencies {\n    implementation 'a:b:1.0' // note\n    implementation \"c:d:2.0\"\n}\n";
        assert_eq!(summary(content), [pair("a:b", "1.0"), pair("c:d", "2.0")]);
    }

    /// #2374: `group:`/`name:`/`version:` map notation, paren-less and parenthesized, any order.
    #[test]
    fn test_map_notation() {
        let content = "dependencies {\n    implementation group: 'org.apache.logging.log4j', name: 'log4j-core', version: '2.14.1'\n    implementation(group: 'a', version: '2', name: 'b')\n    api group: 'g', name: 'n'\n}\n";
        assert_eq!(
            summary(content),
            [
                pair("org.apache.logging.log4j:log4j-core", "2.14.1"),
                pair("a:b", "2"),
                ("g:n".to_string(), None)
            ]
        );
    }

    /// #2374: a call wrapped over several lines.
    #[test]
    fn test_multi_line_call() {
        let content = "dependencies {\n    implementation(\n        'org.apache.logging.log4j:log4j-core:2.14.1'\n    )\n    implementation group: 'a',\n        name: 'b',\n        version: '1'\n}\n";
        let result = parse_groovy_dsl(content, &make_uri());
        assert_eq!(
            summary(content),
            [
                pair("org.apache.logging.log4j:log4j-core", "2.14.1"),
                pair("a:b", "1")
            ]
        );
        assert_eq!(result.dependencies[0].version_range.unwrap().start.line, 2);
        assert_eq!(result.dependencies[1].version_range.unwrap().start.line, 6);
    }

    /// #2374: every coordinate of a multi-coordinate call is a dependency.
    #[test]
    fn test_multi_coordinate_call() {
        let content = "dependencies {\n    implementation 'org.apache.logging.log4j:log4j-api:2.14.1', 'org.apache.logging.log4j:log4j-core:2.14.1'\n}\n";
        assert_eq!(
            summary(content),
            [
                pair("org.apache.logging.log4j:log4j-api", "2.14.1"),
                pair("org.apache.logging.log4j:log4j-core", "2.14.1")
            ]
        );
    }

    /// #2374: a classifier or extension is not part of the version.
    #[test]
    fn test_classifier_and_extension_are_split_from_version() {
        let content = "dependencies {\n    implementation 'a:b:1.0:sources'\n    implementation 'c:d:2.0@jar'\n    implementation 'e:f@aar'\n}\n";
        assert_eq!(
            summary(content),
            [
                pair("a:b", "1.0"),
                pair("c:d", "2.0"),
                ("e:f".to_string(), None)
            ]
        );
    }

    /// #2374: a platform wrapper around map notation and non-coordinate arguments.
    #[test]
    fn test_platform_and_non_coordinate_arguments() {
        let content = "dependencies {\n    implementation platform(group: 'a', name: 'bom', version: '1')\n    implementation project(':lib')\n    implementation files('x.jar')\n}\n";
        assert_eq!(summary(content), [pair("a:bom", "1")]);
    }

    /// #2374: an interpolated version keeps its raw text so it is reported as unresolved.
    #[test]
    fn test_interpolated_version_keeps_raw_text() {
        let content = "dependencies {\n    implementation \"a:b:${extra[\"v\"]}\"\n}\n";
        assert_eq!(summary(content), [pair("a:b", "${extra[\"v\"]}")]);
    }

    /// #2374: a coordinate string with a trailing expression is surfaced, not dropped.
    #[test]
    fn test_unsupported_expression_is_reported() {
        let content = "dependencies {\n    implementation 'a:b:' + version\n    implementation group: 'a', name: 'b', version: v\n}\n";
        let result = parse_groovy_dsl(content, &make_uri());
        assert!(result.dependencies.is_empty());
        assert_eq!(result.invalid_declarations.len(), 2);
    }

    /// #2374: a list-wrapped map and a list of coordinates are read.
    #[test]
    fn test_bracketed_map_and_list() {
        let content = "dependencies {\n    implementation([group: 'a', name: 'b', version: '1'])\n    implementation(['c:d:2', 'e:f:3'])\n}\n";
        assert_eq!(
            summary(content),
            [pair("a:b", "1"), pair("c:d", "2"), pair("e:f", "3")]
        );
    }

    /// #2374: a call with a literal that yields no dependency is reported, never dropped.
    #[test]
    fn test_uninterpretable_calls_are_reported() {
        let content = "dependencies {\n    implementation group: 'a', name: 'b', version: v\n    implementation('only-a-name')\n    implementation project(':lib')\n    implementation libs.foo\n}\n";
        let result = parse_groovy_dsl(content, &make_uri());
        assert!(result.dependencies.is_empty());
        assert_eq!(result.invalid_declarations.len(), 2);
    }
}
