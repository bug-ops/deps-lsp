//! #2421 acceptance: repository content filters declared anywhere that governs a build keep the
//! covered coordinates off public registries.

#![expect(clippy::unwrap_used, reason = "test code")]

use std::path::PathBuf;

use deps_core::Dependency;
use deps_core::parser::DependencySource;
use deps_gradle::parse_gradle;
use url::Url;

const PRIVATE_FILTER_GROOVY: &str = "repositories {\n    maven { url 'https://p.example/m2'; content { includeGroup 'com.acme' } }\n    mavenCentral()\n}\n";
const SCRIPT: &str = "dependencies {\n    implementation 'com.acme:secret:1.0'\n    implementation 'androidx.core:core:1.0'\n}\n";
const SETTINGS: &str = "rootProject.name = 'demo'\ninclude 'app'\n";

struct Project {
    root: tempfile::TempDir,
}

impl Project {
    fn empty() -> Self {
        Self {
            root: tempfile::tempdir().unwrap(),
        }
    }

    fn new() -> Self {
        let project = Self::empty();
        project.write("settings.gradle", SETTINGS);
        project.write("app/build.gradle", SCRIPT);
        project
    }

    fn root(&self) -> PathBuf {
        self.root.path().canonicalize().unwrap()
    }

    fn write(&self, rel: &str, content: &str) {
        let path = self.root().join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }

    fn sources(&self, rel: &str) -> Vec<(String, DependencySource)> {
        let path = self.root().join(rel);
        let content = std::fs::read_to_string(&path).unwrap();
        let uri = Url::from_file_path(path).unwrap();
        parse_gradle(&content, &uri)
            .unwrap()
            .dependencies
            .iter()
            .map(|d| (d.name().as_str().to_owned(), d.source()))
            .collect()
    }

    fn source_of(&self, rel: &str, name: &str) -> DependencySource {
        self.sources(rel)
            .into_iter()
            .find(|(n, _)| n == name)
            .unwrap_or_else(|| panic!("{name} not parsed from {rel}"))
            .1
    }

    fn assert_acme_private(&self, rel: &str) {
        let acme = self.source_of(rel, "com.acme:secret");
        std::assert_matches!(
            &acme,
            DependencySource::CustomRegistry { url } if url.contains("p.example"),
            "{acme:?}"
        );
    }

    /// `com.acme` is bound to the private repository, everything else stays public.
    fn assert_acme_private_only(&self) {
        self.assert_acme_private("app/build.gradle");
        assert_eq!(
            self.source_of("app/build.gradle", "androidx.core:core"),
            DependencySource::Registry
        );
    }

    fn assert_fails_closed(&self) {
        for (name, source) in self.sources("app/build.gradle") {
            assert_ne!(
                source,
                DependencySource::Registry,
                "{name} must fail closed"
            );
        }
    }
}

#[test]
fn parse_gradle_reads_filters_of_a_script_applied_by_literal_path() {
    let project = Project::new();
    project.write("build.gradle", "apply from: 'gradle/repos.gradle'\n");
    project.write("gradle/repos.gradle", PRIVATE_FILTER_GROOVY);
    project.assert_acme_private_only();
}

#[test]
fn parse_gradle_reads_filters_of_a_script_applied_through_root_project_file() {
    let project = Project::new();
    project.write(
        "build.gradle",
        "apply from: rootProject.file('gradle/repos.gradle')\n",
    );
    project.write("gradle/repos.gradle", PRIVATE_FILTER_GROOVY);
    project.assert_acme_private_only();
}

#[test]
fn parse_gradle_reads_a_subprojects_apply_from_at_the_subproject_anchor() {
    let project = Project::new();
    project.write(
        "build.gradle",
        "subprojects {\n    apply from: 'repos.gradle'\n}\n",
    );
    project.write("app/repos.gradle", PRIVATE_FILTER_GROOVY);
    project.assert_acme_private_only();
}

#[test]
fn parse_gradle_follows_apply_from_transitively() {
    let project = Project::new();
    project.write("build.gradle", "apply from: \"$rootDir/gradle/a.gradle\"\n");
    project.write(
        "gradle/a.gradle",
        "apply from: \"$rootDir/gradle/b.gradle\"\n",
    );
    project.write("gradle/b.gradle", PRIVATE_FILTER_GROOVY);
    project.assert_acme_private_only();
}

#[test]
fn parse_gradle_reads_filters_of_a_build_src_precompiled_script() {
    let project = Project::new();
    project.write(
        "buildSrc/src/main/groovy/repos.gradle",
        PRIVATE_FILTER_GROOVY,
    );
    project.assert_acme_private_only();
}

#[test]
fn parse_gradle_reads_a_private_filter_of_a_kotlin_plugin_class() {
    let project = Project::new();
    project.write(
        "buildSrc/src/main/kotlin/ReposPlugin.kt",
        "class ReposPlugin : Plugin<Project> {\n    override fun apply(target: Project) {\n        target.repositories {\n            google { content { includeGroupByRegex(\"androidx.*\") } }\n            maven { url = uri(\"https://p.example/m2\"); content { includeGroup(\"com.acme\") } }\n        }\n    }\n}\n",
    );
    project.assert_acme_private_only();
}

#[test]
fn parse_gradle_reads_build_logic_included_from_plugin_management() {
    let project = Project::new();
    project.write(
        "settings.gradle",
        "pluginManagement {\n    includeBuild('build-logic')\n}\ninclude 'app'\n",
    );
    project.write(
        "build-logic/src/main/groovy/repos.gradle",
        PRIVATE_FILTER_GROOVY,
    );
    project.assert_acme_private_only();
}

#[test]
fn parse_gradle_fails_closed_on_a_filter_in_a_java_plugin() {
    let project = Project::new();
    project.write(
        "buildSrc/src/main/java/ReposPlugin.java",
        "class ReposPlugin { void apply(Object c) { c.includeGroup(\"com.acme\"); } }\n",
    );
    project.assert_fails_closed();
}

#[test]
fn parse_gradle_fails_closed_on_a_filter_outside_any_repositories_body() {
    let project = Project::new();
    project.write(
        "buildSrc/src/main/kotlin/ReposPlugin.kt",
        "fun configure(handler: MavenRepositoryContentDescriptor) {\n    handler.includeGroup(\"com.acme\")\n}\n",
    );
    project.assert_fails_closed();
}

#[test]
fn parse_gradle_build_logic_test_tree_does_not_exhaust_the_budget() {
    let project = Project::new();
    for i in 0..600 {
        project.write(&format!("buildSrc/src/test/kotlin/p{i}/T.kt"), "class T\n");
    }
    project.write(
        "buildSrc/src/main/groovy/repos.gradle",
        PRIVATE_FILTER_GROOVY,
    );
    project.assert_acme_private_only();
}

#[test]
fn parse_gradle_fails_closed_when_build_logic_exceeds_the_file_budget() {
    let project = Project::new();
    for i in 0..300 {
        project.write(&format!("buildSrc/src/main/kotlin/F{i}.kt"), "class F\n");
    }
    project.assert_fails_closed();
}

#[test]
fn parse_gradle_reads_a_renamed_root_build_script() {
    let project = Project::new();
    project.write(
        "settings.gradle",
        "rootProject.buildFileName = 'root.gradle'\ninclude 'app'\n",
    );
    project.write("root.gradle", PRIVATE_FILTER_GROOVY);
    project.assert_acme_private_only();
}

#[test]
fn parse_gradle_reads_an_intermediate_parent_build_script() {
    let project = Project::new();
    project.write("settings.gradle", "include 'group:app'\n");
    project.write(
        "group/build.gradle",
        &format!("subprojects {{\n{PRIVATE_FILTER_GROOVY}}}\n"),
    );
    project.write("group/app/build.gradle", SCRIPT);
    project.assert_acme_private("group/app/build.gradle");
}

fn assert_out_of_root_catalog_is_governed(inside_git: bool) {
    let project = Project::empty();
    if inside_git {
        std::fs::create_dir(project.root().join(".git")).unwrap();
    }
    project.write(
        "app/settings.gradle",
        "dependencyResolutionManagement {\n    repositories { maven { url 'https://p.example/m2'; content { includeGroup 'com.acme' } } }\n    versionCatalogs { create('libs') { from(files('../shared/libs.versions.toml')) } }\n}\n",
    );
    project.write(
        "shared/libs.versions.toml",
        "[libraries]\nsecret = \"com.acme:secret:1.0\"\n",
    );
    project.assert_acme_private("shared/libs.versions.toml");
}

#[test]
fn parse_gradle_governs_an_out_of_root_catalog_inside_git() {
    assert_out_of_root_catalog_is_governed(true);
}

#[test]
fn parse_gradle_governs_an_out_of_root_catalog_outside_git() {
    assert_out_of_root_catalog_is_governed(false);
}
