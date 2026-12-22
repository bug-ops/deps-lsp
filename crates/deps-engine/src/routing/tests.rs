//! The verdicts of [`RoutingOracle`](super::RoutingOracle) against fixture projects, homes and
//! environments. Nothing of the machine running them is read.

#[cfg(unix)]
use std::assert_matches;
use std::path::Path;
use std::sync::Arc;

use deps_core::config_trust::OperatorPath;
use deps_core::net_policy::MapEnv;
use deps_core::{EcosystemId, PackageName};
use tempfile::TempDir;

#[cfg(unix)]
use super::ConfigFile;
use super::{Routing, RoutingOracle, RoutingScope};

struct Fixture {
    workspace: TempDir,
    home: TempDir,
    system: TempDir,
    env: MapEnv,
}

impl Fixture {
    fn new() -> Self {
        Self {
            workspace: tempfile::tempdir().unwrap(),
            home: tempfile::tempdir().unwrap(),
            system: tempfile::tempdir().unwrap(),
            env: MapEnv::new(),
        }
    }

    fn var(mut self, name: &str, value: &str) -> Self {
        self.env = self.env.with_var(name, value);
        self
    }

    /// Sets `name` to the path of `relative` in the home directory.
    fn var_in_home(self, name: &str, relative: &str) -> Self {
        let path = self.home.path().join(relative);
        let value = path.to_str().unwrap().to_string();
        self.var(name, &value)
    }

    fn file(self, relative: &str, content: &str) -> Self {
        write(&self.workspace.path().join(relative), content);
        self
    }

    fn home_file(self, relative: &str, content: &str) -> Self {
        write(&self.home.path().join(relative), content);
        self
    }

    /// Writes the user-level `NuGet.Config` where this platform looks for it.
    #[cfg(feature = "nuget")]
    fn user_nuget_config(self, content: &str) -> Self {
        if cfg!(windows) {
            self.var_in_home("APPDATA", "AppData")
                .home_file("AppData/NuGet/NuGet.Config", content)
        } else {
            self.home_file(".nuget/NuGet/NuGet.Config", content)
        }
    }

    fn system_file(self, relative: &str, content: &str) -> Self {
        write(&self.system.path().join(relative), content);
        self
    }

    fn oracle(&self) -> RoutingOracle {
        RoutingOracle::new(
            self.workspace.path().to_path_buf(),
            Some(OperatorPath::for_test(self.home.path().to_path_buf())),
            Arc::new(self.env.clone()),
        )
        .with_system_root(self.system.path().to_path_buf())
    }

    /// Whether `name` stays private with no manifest named.
    fn private(&self, ecosystem: EcosystemId, name: &str) -> bool {
        let name = PackageName::new(name);
        self.oracle()
            .route(ecosystem, &name, RoutingScope::WorkspaceRoot)
            == Routing::Private
    }

    /// Whether `name` stays private for the manifest at `relative`.
    fn private_for(&self, ecosystem: EcosystemId, name: &str, relative: &str) -> bool {
        let path = self.workspace.path().join(relative);
        let content = std::fs::read_to_string(&path).unwrap();
        let scope = RoutingScope::Manifest {
            path: &path,
            content: &content,
        };
        self.oracle()
            .route(ecosystem, &PackageName::new(name), scope)
            == Routing::Private
    }
}

fn write(path: &Path, content: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

const EVERY_ECOSYSTEM: [(EcosystemId, &str); 15] = [
    (EcosystemId::Cargo, "serde"),
    (EcosystemId::Npm, "lodash"),
    (EcosystemId::Deno, "jsr:@std/path"),
    (EcosystemId::Pypi, "requests"),
    (EcosystemId::Go, "github.com/pkg/errors"),
    (EcosystemId::Bundler, "rails"),
    (EcosystemId::Dart, "http"),
    (EcosystemId::Maven, "com.example:widget"),
    (EcosystemId::Gradle, "com.example:widget"),
    (EcosystemId::Composer, "monolog/monolog"),
    (EcosystemId::NuGet, "Newtonsoft.Json"),
    (EcosystemId::Swift, "apple/swift-nio"),
    (EcosystemId::GithubActions, "actions/checkout"),
    (EcosystemId::GitlabCi, "org/project"),
    (EcosystemId::PreCommit, "pre-commit/pre-commit-hooks"),
];

/// Whether this build has the reader of `ecosystem`'s configuration. Without it the routing is
/// undetermined, so the name stays private.
fn has_reader(ecosystem: EcosystemId) -> bool {
    let without_npm = !cfg!(any(feature = "npm", feature = "deno"));
    let without_nuget = !cfg!(feature = "nuget");
    !(ecosystem == EcosystemId::Npm && without_npm
        || ecosystem == EcosystemId::NuGet && without_nuget)
}

#[test]
fn nothing_configured_leaves_every_name_public() {
    let fixture = Fixture::new();
    for (ecosystem, name) in EVERY_ECOSYSTEM {
        assert_eq!(
            fixture.private(ecosystem, name),
            !has_reader(ecosystem),
            "{ecosystem:?}"
        );
    }
}

#[test]
fn operator_variables_route_names_away() {
    let cases = [
        (
            EcosystemId::Npm,
            "lodash",
            "npm_config_registry",
            "https://n.corp.invalid/",
        ),
        (
            EcosystemId::Deno,
            "npm:lodash",
            "npm_config_registry",
            "https://n.corp.invalid/",
        ),
        (
            EcosystemId::Deno,
            "jsr:@std/path",
            "JSR_URL",
            "https://j.corp.invalid",
        ),
        (
            EcosystemId::Pypi,
            "requests",
            "PIP_INDEX_URL",
            "https://p.corp.invalid/simple",
        ),
        (
            EcosystemId::Pypi,
            "requests",
            "UV_INDEX",
            "corp=https://p.corp.invalid/simple",
        ),
        (EcosystemId::Pypi, "requests", "PIP_NO_INDEX", "1"),
        (
            EcosystemId::Pypi,
            "requests",
            "PIP_FIND_LINKS",
            "/srv/wheels",
        ),
        (
            EcosystemId::Bundler,
            "rails",
            "BUNDLE_MIRROR__HTTPS://RUBYGEMS__ORG/",
            "https://g.corp.invalid",
        ),
        (
            EcosystemId::Dart,
            "http",
            "PUB_HOSTED_URL",
            "https://d.corp.invalid",
        ),
    ];
    for (ecosystem, name, variable, value) in cases {
        let fixture = Fixture::new().var(variable, value);
        assert!(fixture.private(ecosystem, name), "{variable}");
    }
}

#[test]
fn variables_naming_the_public_registry_change_nothing() {
    let cases = [
        (
            EcosystemId::Npm,
            "lodash",
            "npm_config_registry",
            "https://registry.npmjs.org/",
        ),
        (
            EcosystemId::Pypi,
            "requests",
            "PIP_INDEX_URL",
            "https://pypi.org/simple/",
        ),
        (
            EcosystemId::Dart,
            "http",
            "PUB_HOSTED_URL",
            "https://pub.dev",
        ),
        (
            EcosystemId::Bundler,
            "rails",
            "BUNDLE_MIRROR__HTTPS://RUBYGEMS__ORG/",
            "https://rubygems.org/",
        ),
    ];
    for (ecosystem, name, variable, value) in cases {
        let fixture = Fixture::new().var(variable, value);
        assert_eq!(
            fixture.private(ecosystem, name),
            !has_reader(ecosystem),
            "{variable}"
        );
    }
}

#[test]
fn user_configuration_routes_names_away() {
    let mirror = "<settings><mirrors><mirror><mirrorOf>*</mirrorOf>\
                  <url>https://m.corp.invalid</url></mirror></mirrors></settings>";
    let repositories = r#"{"repositories":[{"type":"composer","url":"https://c.corp.invalid"}]}"#;
    let cases = [
        (
            EcosystemId::Npm,
            "lodash",
            ".npmrc",
            "registry=https://n.corp.invalid/",
        ),
        (
            EcosystemId::Cargo,
            "serde",
            ".cargo/config.toml",
            "[source.crates-io]\nreplace-with = \"m\"",
        ),
        (
            EcosystemId::Pypi,
            "requests",
            ".config/pip/pip.conf",
            "[global]\nindex-url = https://p.corp.invalid/simple",
        ),
        (
            EcosystemId::Pypi,
            "requests",
            ".config/uv/uv.toml",
            "index-url = \"https://p.corp.invalid/simple\"",
        ),
        (
            EcosystemId::Bundler,
            "rails",
            ".bundle/config",
            "---\nBUNDLE_MIRROR__HTTPS://RUBYGEMS__ORG/: \"https://g.corp.invalid\"\n",
        ),
        (
            EcosystemId::Composer,
            "monolog/monolog",
            ".composer/config.json",
            repositories,
        ),
        (
            EcosystemId::Composer,
            "monolog/monolog",
            ".config/composer/config.json",
            repositories,
        ),
        (
            EcosystemId::Maven,
            "com.example:widget",
            ".m2/settings.xml",
            mirror,
        ),
        (
            EcosystemId::Gradle,
            "com.example:widget",
            ".gradle/init.gradle",
            "allprojects { repositories { maven { url 'https://g.corp.invalid' } } }",
        ),
        (
            EcosystemId::Gradle,
            "com.example:widget",
            ".gradle/init.d/corp.gradle.kts",
            "repositories { mavenLocal() }",
        ),
    ];
    for (ecosystem, name, file, content) in cases {
        let fixture = Fixture::new().home_file(file, content);
        assert!(fixture.private(ecosystem, name), "{ecosystem:?} {file}");
    }
}

#[test]
fn configuration_located_by_a_variable_is_read() {
    let mirror = "<settings><mirrors><mirror><url>https://m.corp.invalid</url></mirror>\
                  </mirrors></settings>";
    let repositories = r#"{"repositories":[{"type":"vcs","url":"https://c.corp.invalid/x"}]}"#;
    let cases = [
        (
            EcosystemId::Cargo,
            "serde",
            "CARGO_HOME",
            "ch",
            "ch/config.toml",
            "[source.crates-io]\nreplace-with = \"m\"",
        ),
        (
            EcosystemId::Composer,
            "a/b",
            "COMPOSER_HOME",
            "composer",
            "composer/config.json",
            repositories,
        ),
        (
            EcosystemId::Maven,
            "a:b",
            "MAVEN_HOME",
            "mvn",
            "mvn/conf/settings.xml",
            mirror,
        ),
        (
            EcosystemId::Maven,
            "a:b",
            "M2_HOME",
            "m2",
            "m2/conf/settings.xml",
            mirror,
        ),
        (
            EcosystemId::Gradle,
            "a:b",
            "GRADLE_USER_HOME",
            "gradle",
            "gradle/init.gradle",
            "repositories { maven(url) }",
        ),
        (
            EcosystemId::Gradle,
            "a:b",
            "GRADLE_HOME",
            "dist",
            "dist/init.d/x.gradle",
            "repositories { ivy { } }",
        ),
        (
            EcosystemId::Pypi,
            "requests",
            "PIP_CONFIG_FILE",
            "pip.ini",
            "pip.ini",
            "[global]\nno-index = yes",
        ),
        (
            EcosystemId::Bundler,
            "rails",
            "BUNDLE_APP_CONFIG",
            "app",
            "app/config",
            "BUNDLE_MIRROR__ALL: \"https://g.corp.invalid\"",
        ),
    ];
    for (ecosystem, name, variable, target, file, content) in cases {
        let fixture = Fixture::new()
            .var_in_home(variable, target)
            .home_file(file, content);
        assert!(fixture.private(ecosystem, name), "{variable}");
    }
}

#[test]
fn machine_wide_configuration_routes_names_away() {
    let fixture = Fixture::new().system_file(
        "etc/pip.conf",
        "[global]\nindex-url = https://p.corp.invalid/simple",
    );
    assert!(fixture.private(EcosystemId::Pypi, "requests"));
}

#[test]
fn project_files_route_names_away_without_a_manifest_path() {
    let source = r#"<configuration><packageSources>
        <add key="corp" value="https://n.corp.invalid/v3/index.json"/>
        </packageSources></configuration>"#;
    let cases = [
        (
            EcosystemId::Cargo,
            "serde",
            "Cargo.toml",
            "[patch.crates-io]\nserde = { path = \"../serde\" }",
        ),
        (
            EcosystemId::Pypi,
            "requests",
            "requirements.txt",
            "--index-url https://p.corp.invalid/simple\n",
        ),
        (
            EcosystemId::Pypi,
            "requests",
            "requirements/base.txt",
            "--no-index\n",
        ),
        (
            EcosystemId::Pypi,
            "requests",
            "pyproject.toml",
            "[[tool.uv.index]]\nurl = \"https://p.corp.invalid\"",
        ),
        (
            EcosystemId::Bundler,
            "rails",
            "Gemfile",
            "source 'https://g.corp.invalid'\n",
        ),
        (
            EcosystemId::Composer,
            "a/b",
            "composer.json",
            r#"{"repositories":{"packagist.org":false}}"#,
        ),
        (
            EcosystemId::Maven,
            "a:b",
            "pom.xml",
            "<repositories><repository><url>https://r.corp.invalid</url></repository></repositories>",
        ),
        (
            EcosystemId::Gradle,
            "a:b",
            "settings.gradle",
            "repositories { maven { } }",
        ),
        (EcosystemId::NuGet, "Contoso.Core", "NuGet.Config", source),
    ];
    for (ecosystem, name, file, content) in cases {
        let fixture = Fixture::new().file(file, content);
        assert!(fixture.private(ecosystem, name), "{ecosystem:?} {file}");
    }
}

const CARGO_REGISTRY_MOVED: &str =
    "[source.crates-io]\nregistry = \"sparse+https://c.corp.invalid/\"";

/// Asserts that each project file alone keeps the name private.
fn assert_project_files_keep_private(cases: &[(EcosystemId, &str, &str)]) {
    for &(ecosystem, file, content) in cases {
        let fixture = Fixture::new().file(file, content);
        let name = gradle_or_x(ecosystem, "com.acme:x");
        assert!(fixture.private(ecosystem, name), "{content}");
    }
}

#[test]
fn cargo_and_jvm_redirections_in_less_usual_shapes_keep_names_private() {
    assert_project_files_keep_private(&[
        (
            EcosystemId::Cargo,
            ".cargo/config.toml",
            CARGO_REGISTRY_MOVED,
        ),
        (
            EcosystemId::Cargo,
            ".cargo/config.toml",
            "source.crates-io.local-registry = \"/srv/registry\"",
        ),
        (
            EcosystemId::Cargo,
            ".cargo/config.toml",
            "[source.other]\nregistry = \"https://github.com/rust-lang/crates.io-index\"\n\
             replace-with = \"m\"",
        ),
        (
            EcosystemId::Cargo,
            ".cargo/config.toml",
            "paths = [\"../fork\"]",
        ),
        (
            EcosystemId::Cargo,
            "Cargo.toml",
            "[patch.\"https://github.com/Rust-Lang/crates.io-index.git\"]\nx = { path = \"x\" }",
        ),
        (
            EcosystemId::Maven,
            "pom.xml",
            "<project><repositories><repository><id>corp</id>\
             <!-- <url>https://repo1.maven.org/maven2</url> -->\
             <url>https://nexus.corp.invalid/</url></repository></repositories></project>",
        ),
        (
            EcosystemId::Maven,
            "pom.xml",
            "<project><repositories combine.children=\"append\"><repository>\
             <url>https://nexus.corp.invalid/</url></repository></repositories></project>",
        ),
        (
            EcosystemId::Maven,
            "pom.xml",
            "<project><pluginRepositories><pluginRepository combine.self=\"override\">\
             <url>https://nexus.corp.invalid/</url></pluginRepository></pluginRepositories></project>",
        ),
        (
            EcosystemId::Maven,
            ".mvn/settings.xml",
            "<settings><mirrors><mirror><url>https://m.corp.invalid</url></mirror></mirrors>\
             </settings>",
        ),
        (
            EcosystemId::Gradle,
            "build.gradle.kts",
            "repositories { mavenCentral { url = uri(\"https://nexus.corp.invalid/\") } }",
        ),
        (
            EcosystemId::Gradle,
            "build.gradle",
            "repositories { google { setUrl('https://nexus.corp.invalid/') } }",
        ),
        (
            EcosystemId::Gradle,
            "build.gradle",
            "subprojects {\n publishing {\n // see {docs\n }\n \
             repositories { maven { url 'https://nexus.corp.invalid/' } }\n}",
        ),
        (
            EcosystemId::Gradle,
            "build.gradle",
            "publishing { x = '{' }\nrepositories { maven { url 'https://nexus.corp.invalid/' } }",
        ),
        (
            EcosystemId::Gradle,
            "build.gradle",
            "repositories.mavenCentral.url = 'https://nexus.corp.invalid/'",
        ),
        (
            EcosystemId::Gradle,
            "build.gradle",
            "repositories { addCorporate() }",
        ),
        (
            EcosystemId::Gradle,
            "build.gradle",
            "apply from: \"$rootDir/repositories.gradle\"",
        ),
    ]);
}

#[test]
fn other_redirections_in_less_usual_shapes_keep_names_private() {
    assert_project_files_keep_private(&[
        (
            EcosystemId::Pypi,
            "pdm.toml",
            "[pypi]\nurl = \"https://p.corp.invalid/simple\"",
        ),
        (
            EcosystemId::Pypi,
            ".pdm.toml",
            "pypi.url = \"https://p.corp.invalid/simple\"",
        ),
        (
            EcosystemId::Pypi,
            "pyproject.toml",
            "[tool.uv]\nindex = { url = \"https://p.corp.invalid/simple\" }",
        ),
        (
            EcosystemId::Pypi,
            "pyproject.toml",
            "[tool.pixi.pypi-options]\nindex-url = \"https://p.corp.invalid/simple\"",
        ),
        (
            EcosystemId::Pypi,
            "pyproject.toml",
            "[[tool.rye.sources]]\nurl = \"https://p.corp.invalid/simple\"",
        ),
        (
            EcosystemId::Pypi,
            "requirements.txt",
            "--index https://p.corp.invalid/simple\n",
        ),
        (
            EcosystemId::Bundler,
            "Gemfile",
            "eval_gemfile 'Gemfile.corp'\n",
        ),
        (
            EcosystemId::Bundler,
            "Gemfile",
            "git_source(:x) { |r| r }; source 'https://g.corp.invalid'\n",
        ),
        (
            EcosystemId::Composer,
            "composer.json",
            r#"{"repositories":["https://c.corp.invalid"]}"#,
        ),
        (
            EcosystemId::NuGet,
            "Directory.Build.props",
            "<Project><PropertyGroup><RestoreSources>https://n.corp.invalid/v3/index.json\
             </RestoreSources></PropertyGroup></Project>",
        ),
        (
            EcosystemId::NuGet,
            "app.csproj",
            "<Project><PropertyGroup><restoreadditionalprojectsources>$(Feed)\
             </restoreadditionalprojectsources></PropertyGroup></Project>",
        ),
        (
            EcosystemId::NuGet,
            "Directory.Build.targets",
            "<Project><Import Project=\"eng\\feeds.props\" /></Project>",
        ),
        (
            EcosystemId::NuGet,
            "Directory.Build.rsp",
            "-p:RestoreSources=https://n.corp.invalid/v3/index.json",
        ),
        (
            EcosystemId::NuGet,
            "app.csproj.user",
            "<Project><PropertyGroup><RestoreSources>x</RestoreSources></PropertyGroup></Project>",
        ),
    ]);
}

#[test]
fn operator_redirections_in_less_usual_shapes_keep_names_private() {
    let operator = [
        (
            EcosystemId::Cargo,
            ".cargo/config.toml",
            CARGO_REGISTRY_MOVED,
        ),
        (
            EcosystemId::Maven,
            ".m2/settings.xml",
            "<settings><mirrors><mirror><mirrorOf>*</mirrorOf><url>http://0.0.0.0/</url>\
             <blocked>true</blocked></mirror></mirrors></settings>",
        ),
        (
            EcosystemId::Pypi,
            ".config/pdm/config.toml",
            "[pypi]\nurl = \"https://p.corp.invalid/simple\"",
        ),
        (
            EcosystemId::Pypi,
            "Library/Application Support/pdm/config.toml",
            "[pypi.corp]\nurl = \"https://p.corp.invalid/simple\"",
        ),
        (
            EcosystemId::Pypi,
            ".config/pip/pip.conf",
            "[global]\npypi-url = https://p.corp.invalid/simple",
        ),
    ];
    for (ecosystem, file, content) in operator {
        let fixture = Fixture::new().home_file(file, content);
        assert!(
            fixture.private(ecosystem, gradle_or_x(ecosystem, "com.acme:x")),
            "{content}"
        );
    }
}

#[test]
fn variables_of_less_usual_names_keep_names_private() {
    for (ecosystem, variable) in [
        (EcosystemId::Cargo, "CARGO_SOURCE_CRATES_IO_REPLACE_WITH"),
        (EcosystemId::Cargo, "CARGO_REGISTRIES_CRATES_IO_INDEX"),
        (EcosystemId::Pypi, "PIP_PYPI_URL"),
        (EcosystemId::NuGet, "RestoreSources"),
    ] {
        let fixture = Fixture::new().var(variable, "https://x.corp.invalid/");
        assert!(fixture.private(ecosystem, "x"), "{variable}");
    }
}

/// Maven and Gradle names are `group:artifact`.
fn gradle_or_x(ecosystem: EcosystemId, coordinate: &'static str) -> &'static str {
    match ecosystem {
        EcosystemId::Maven | EcosystemId::Gradle => coordinate,
        _ => "x",
    }
}

#[test]
fn harmless_shapes_leave_names_public() {
    let project = [
        (
            EcosystemId::Cargo,
            ".cargo/config.toml",
            "[source.vendored]\ndirectory = \"vendor\"\n\
             [registries.crates-io]\nprotocol = \"sparse\"\n[build]\njobs = 2",
        ),
        (
            EcosystemId::Gradle,
            "settings.gradle.kts",
            "pluginManagement {\n repositories {\n google {\n content {\n \
             includeGroupByRegex(\"com\\\\.android.*\")\n }\n }\n mavenCentral()\n \
             gradlePluginPortal()\n }\n}\nplugins { `maven-publish` }\n// maven { }\n",
        ),
        (
            EcosystemId::Gradle,
            "build.gradle",
            "repositories { jcenter(); mavenCentral { mavenContent { releasesOnly() } } }\n\
             def home = \"${System.getenv(\"HOME\")}/{\"\n/* ivy { } */\n",
        ),
        (
            EcosystemId::Maven,
            "pom.xml",
            "<project><repositories combine.children=\"append\"><repository><id>central</id>\
             <url>https://repo.maven.apache.org/maven2/</url></repository></repositories>\
             <distributionManagement><repository><url>https://d.corp.invalid</url></repository>\
             </distributionManagement></project>",
        ),
        (
            EcosystemId::NuGet,
            "app.csproj",
            "<Project Sdk=\"Microsoft.NET.Sdk\"><!-- <RestoreSources>x</RestoreSources> -->\
             <Import Project=\"$(MSBuildToolsPath)\\Microsoft.CSharp.targets\" /></Project>",
        ),
        (
            EcosystemId::Pypi,
            "pdm.toml",
            "[pypi]\nurl = \"https://pypi.org/simple\"\n[python]\npath = \"/usr/bin/python\"",
        ),
        (
            EcosystemId::Pypi,
            "requirements.txt",
            "--pre\n-e .\n--only-binary :all:\n--trusted-host pypi.org\n",
        ),
    ];
    for (ecosystem, file, content) in project {
        let fixture = Fixture::new().file(file, content);
        assert_eq!(
            fixture.private(ecosystem, gradle_or_x(ecosystem, "com.acme:x")),
            !has_reader(ecosystem),
            "{content}"
        );
    }
}

#[test]
fn files_pip_reads_on_every_run_are_followed() {
    for variable in ["PIP_CONSTRAINT", "PIP_REQUIREMENT", "UV_CONSTRAINT"] {
        let fixture = Fixture::new()
            .home_file("pins.txt", "--index-url https://p.corp.invalid/simple\n")
            .var_in_home(variable, "pins.txt");
        assert!(fixture.private(EcosystemId::Pypi, "requests"), "{variable}");
    }
    let pins = Fixture::new()
        .home_file("pins.txt", "urllib3<3\n")
        .var_in_home("PIP_CONSTRAINT", "pins.txt");
    assert!(!pins.private(EcosystemId::Pypi, "requests"));

    let relative = Fixture::new().var("PIP_CONSTRAINT", "pins.txt");
    assert!(relative.private(EcosystemId::Pypi, "requests"));
    let configured = Fixture::new().home_file(
        ".config/pip/pip.conf",
        "[global]\nconstraint = /srv/pins.txt",
    );
    assert!(configured.private(EcosystemId::Pypi, "requests"));
}

#[test]
fn configuration_that_cannot_be_read_keeps_names_private() {
    let cases = [
        (
            EcosystemId::Npm,
            "lodash",
            ".yarnrc.yml",
            "npmRegistryServer: [",
        ),
        (EcosystemId::Cargo, "serde", "Cargo.toml", "[patch"),
        (EcosystemId::Pypi, "requests", "pyproject.toml", "[tool"),
        (EcosystemId::Composer, "a/b", "composer.json", "{"),
        (
            EcosystemId::NuGet,
            "Contoso.Core",
            "NuGet.Config",
            "<configuration></wrong>",
        ),
    ];
    for (ecosystem, name, file, content) in cases {
        let fixture = Fixture::new().file(file, content);
        assert!(fixture.private(ecosystem, name), "{ecosystem:?} {file}");
    }

    // A directory where a file is expected.
    let fixture = Fixture::new().file(".m2/unused", "");
    std::fs::create_dir_all(fixture.home.path().join(".m2/settings.xml")).unwrap();
    assert!(fixture.private(EcosystemId::Maven, "a:b"));

    let relative = Fixture::new().var("COMPOSER_HOME", "composer");
    assert!(relative.private(EcosystemId::Composer, "a/b"));
}

#[test]
fn maven_arguments_naming_other_settings_keep_names_private() {
    let project = Fixture::new().file(".mvn/maven.config", "-s ci/settings.xml");
    assert!(project.private(EcosystemId::Maven, "a:b"));
    let operator = Fixture::new().var("MAVEN_ARGS", "--settings=/x.xml -B");
    assert!(operator.private(EcosystemId::Maven, "a:b"));
}

#[test]
fn a_parent_pom_beside_the_project_routes_its_names() {
    let child = "<project><parent><relativePath>../parent</relativePath></parent></project>";
    let parent = "<project><repositories><repository><url>https://r.corp.invalid</url>\
                  </repository></repositories></project>";
    let fixture = Fixture::new()
        .file("app/pom.xml", child)
        .file("parent/pom.xml", parent);

    assert!(fixture.private_for(EcosystemId::Maven, "a:b", "app/pom.xml"));
}

#[test]
fn a_parent_pom_outside_the_workspace_is_not_read() {
    let outer = tempfile::tempdir().unwrap();
    let workspace = outer.path().join("ws");
    write(
        &workspace.join("app/pom.xml"),
        "<project><parent><relativePath>../../sibling/pom.xml</relativePath></parent></project>",
    );
    write(&outer.path().join("sibling/pom.xml"), "<project/>");
    let oracle = RoutingOracle::new(workspace.clone(), None, Arc::new(MapEnv::new()))
        .with_system_root(outer.path().join("system"));
    let path = workspace.join("app/pom.xml");
    let content = std::fs::read_to_string(&path).unwrap();
    let scope = RoutingScope::Manifest {
        path: &path,
        content: &content,
    };

    let routing = oracle.route(EcosystemId::Maven, &PackageName::new("a:b"), scope);

    assert_eq!(routing, Routing::Private);
}

#[test]
fn a_parent_pom_only_in_a_repository_changes_nothing() {
    let fixture = Fixture::new().file(
        "pom.xml",
        "<project><parent><artifactId>spring-boot-starter-parent</artifactId></parent></project>",
    );
    assert!(!fixture.private(EcosystemId::Maven, "a:b"));
}

#[test]
fn a_public_name_carries_what_was_asked() {
    let fixture = Fixture::new();
    let name = PackageName::new("serde");

    let routing = fixture
        .oracle()
        .route(EcosystemId::Cargo, &name, RoutingScope::WorkspaceRoot);

    assert_eq!(
        routing,
        Routing::Public(super::PublicName::for_test(EcosystemId::Cargo, name))
    );
}

#[test]
fn default_repositories_do_not_reroute() {
    let script = "repositories { mavenCentral(); google() }\nplugins { id(\"maven-publish\") }";
    let pom = "<repositories><repository><url>https://repo1.maven.org/maven2/</url>\
               </repository></repositories>";
    let fixture = Fixture::new()
        .file("build.gradle", script)
        .file("pom.xml", pom);

    assert!(!fixture.private(EcosystemId::Gradle, "a:b"));
    assert!(!fixture.private(EcosystemId::Maven, "a:b"));
}

#[test]
fn configuration_above_the_manifest_reroutes() {
    let fixture = Fixture::new()
        .file(
            ".cargo/config.toml",
            "[source.crates-io]\nreplace-with = \"vendored\"\n",
        )
        .file("settings.gradle.kts", "maven { url = uri(\"x\") }")
        .file("app/Cargo.toml", "")
        .file("app/build.gradle", "");

    assert!(fixture.private_for(EcosystemId::Cargo, "serde", "app/Cargo.toml"));
    assert!(fixture.private_for(EcosystemId::Gradle, "a:b", "app/build.gradle"));
}

#[cfg(unix)]
#[test]
fn links_are_followed_to_regular_files_only() {
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("real.xml");
    std::fs::write(&target, "<project/>").unwrap();
    let reads = |name: &str, to: &Path| {
        let link = dir.path().join(name);
        symlink(to, &link).unwrap();
        super::read_config(&link)
    };

    assert_matches!(reads("ok", &target), ConfigFile::Text(text) if text == "<project/>");
    for (name, to) in [
        ("device", "/dev/null"),
        ("stdin", "/dev/stdin"),
        ("dangling", "/nonexistent/x"),
    ] {
        assert_matches!(reads(name, Path::new(to)), ConfigFile::Unreadable, "{name}");
    }
}

/// Whether the name stays private for the build file `manifest` among `files`.
fn private_with(ecosystem: EcosystemId, manifest: &str, files: &[(&str, &str)]) -> bool {
    let fixture = files
        .iter()
        .fold(Fixture::new(), |fixture, (file, content)| {
            fixture.file(file, content)
        });
    fixture.private_for(ecosystem, gradle_or_x(ecosystem, "com.acme:x"), manifest)
}

#[cfg(feature = "nuget")]
const IMPORTS_UP: &str = r#"<Project><Import Project="../Directory.Build.props" /></Project>"#;
#[cfg(feature = "nuget")]
const PLAIN_PROPS: &str =
    "<Project><PropertyGroup><Nullable>enable</Nullable></PropertyGroup></Project>";
#[cfg(feature = "nuget")]
const MOVED_PROPS: &str =
    "<Project><PropertyGroup><RestoreSources>x</RestoreSources></PropertyGroup></Project>";

#[cfg(feature = "nuget")]
#[test]
fn an_imported_project_file_is_judged_by_what_it_says() {
    let files = |imported| {
        [
            ("Directory.Build.props", PLAIN_PROPS),
            ("src/Directory.Build.props", IMPORTS_UP),
            (
                "src/app/app.csproj",
                r#"<Project><Import Project="..\..\eng\common.props" /></Project>"#,
            ),
            ("eng/common.props", imported),
        ]
    };
    let private =
        |imported| private_with(EcosystemId::NuGet, "src/app/app.csproj", &files(imported));
    assert!(!private(PLAIN_PROPS));
    assert!(private(MOVED_PROPS));
    assert!(private(
        r#"<Project><Import Project="missing.props" /></Project>"#
    ));
    assert!(!private(
        r#"<Project><Import Project="common.props" /></Project>"#
    ));
}

#[cfg(feature = "nuget")]
#[test]
fn an_import_that_cannot_be_followed_keeps_names_private() {
    let outside = tempfile::tempdir().unwrap();
    let elsewhere = outside.path().join("x.props");
    write(&elsewhere, PLAIN_PROPS);
    let absolute = elsewhere.to_str().unwrap();
    for path in [
        "missing.props",
        "../x.props",
        absolute,
        "$(Where)/common.props",
        "*.props",
    ] {
        let project = format!("<Project><Import Project=\"{path}\" /></Project>");
        assert!(
            private_with(
                EcosystemId::NuGet,
                "app.csproj",
                &[("app.csproj", &project), ("common.props", PLAIN_PROPS)]
            ),
            "{path}"
        );
    }
}

/// Every way a script applies `repos.gradle`.
const APPLY_FORMS: [&str; 12] = [
    "apply from: 'repos.gradle'",
    "apply from: \"$rootDir/repos.gradle\"",
    "apply from: \"${projectDir}/repos.gradle\"",
    "apply from: file('repos.gradle')",
    "apply(from = rootProject.file(\"repos.gradle\"))",
    "apply(from = \"repos.gradle\")",
    "apply { from(\"repos.gradle\") }",
    "apply { from 'repos.gradle' }",
    "apply to: project, from: 'repos.gradle'",
    "apply(mapOf(\"from\" to \"repos.gradle\"))",
    "apply([from: 'repos.gradle'])",
    "project.apply { from(\"repos.gradle\") }",
];

#[test]
fn an_applied_script_is_judged_by_what_it_says() {
    for form in APPLY_FORMS {
        let private = |applied: &str| {
            private_with(
                EcosystemId::Gradle,
                "build.gradle",
                &[("build.gradle", form), ("repos.gradle", applied)],
            )
        };
        assert!(!private("dependencies {}"), "{form}");
        assert!(private("repositories { maven { url 'x' } }"), "{form}");
        assert!(
            private_with(
                EcosystemId::Gradle,
                "build.gradle",
                &[("build.gradle", form)]
            ),
            "{form} with the script missing"
        );
    }
}

#[test]
fn an_applied_script_that_cannot_be_followed_keeps_names_private() {
    for form in [
        "apply from: 'https://build.corp.invalid/repos.gradle'",
        "apply from: \"$corpDir/repos.gradle\"",
        "apply from: scripts.repos",
        "apply from: 'repos' + '.gradle'",
        "apply from: '../repos.gradle'",
        "apply { from(uri(\"repos.gradle\")) }",
        "apply(mapOf(\"from\" to repos))",
    ] {
        assert!(
            private_with(
                EcosystemId::Gradle,
                "build.gradle",
                &[("build.gradle", form), ("repos.gradle", "")]
            ),
            "{form}"
        );
    }
}

#[test]
fn applied_scripts_of_public_projects_stay_public() {
    let kafka = "apply from: \"$rootDir/gradle/dependencies.gradle\"\n\
                 apply from: file('wrapper.gradle')\n\
                 selection.candidate.version ==~ /(?i).*[.-]${qualifier}[.\\d-]*/";
    assert!(!private_with(
        EcosystemId::Gradle,
        "clients/build.gradle",
        &[
            ("settings.gradle", "include 'clients'"),
            ("build.gradle", kafka),
            ("clients/build.gradle", ""),
            ("gradle/dependencies.gradle", "ext { versions = [:] }"),
            ("wrapper.gradle", "wrapper {}"),
        ]
    ));
    // An included build reads the enclosing build's scripts, whose root is not its own.
    assert!(!private_with(
        EcosystemId::Gradle,
        "tools/build.gradle",
        &[
            ("settings.gradle", ""),
            ("build.gradle", "apply from: \"$rootDir/common.gradle\""),
            ("common.gradle", ""),
            ("tools/settings.gradle", ""),
            ("tools/build.gradle", ""),
        ]
    ));
    assert!(!private_with(
        EcosystemId::Gradle,
        "build.gradle",
        &[
            ("build.gradle", "apply from: 'a.gradle'"),
            ("a.gradle", "apply from: 'b.gradle'"),
            ("b.gradle", "apply from: 'a.gradle'"),
        ]
    ));
}

#[test]
fn applied_scripts_are_followed_to_a_limited_depth() {
    let files: Vec<(String, String)> = (0..40)
        .map(|at| {
            let next = format!("apply from: 's{}.gradle'", at + 1);
            (format!("s{at}.gradle"), next)
        })
        .chain([("s40.gradle".to_string(), String::new())])
        .collect();
    let mut fixture = Fixture::new().file("build.gradle", "apply from: 's0.gradle'");
    for (file, content) in &files {
        fixture = fixture.file(file, content);
    }
    assert!(fixture.private(EcosystemId::Gradle, "a:b"));
}

#[test]
fn a_central_url_moved_for_maven_4_keeps_names_private() {
    const MOVED: &str = "maven.repo.central=https://nexus.corp.invalid/m2";
    for file in [
        ".mvn/maven-user.properties",
        ".mvn/maven-system.properties",
        ".mvn/maven.properties",
    ] {
        assert_project_files_keep_private(&[(EcosystemId::Maven, file, MOVED)]);
    }
    assert_project_files_keep_private(&[
        (
            EcosystemId::Maven,
            ".mvn/maven.config",
            "-Dmaven.repo.central=https://nexus.corp.invalid/m2",
        ),
        (
            EcosystemId::Maven,
            ".mvn/jvm.config",
            "-Dmaven.repo.central=https://nexus.corp.invalid/m2",
        ),
        (
            EcosystemId::Maven,
            "pom.xml",
            "<project><properties><maven.repo.central>https://nexus.corp.invalid/m2\
             </maven.repo.central></properties></project>",
        ),
    ]);
    let fixture = Fixture::new().var("MAVEN_REPO_CENTRAL", "https://nexus.corp.invalid/m2");
    assert!(fixture.private(EcosystemId::Maven, "com.acme:x"));
    let fixture = Fixture::new().home_file(".m2/maven-user.properties", MOVED);
    assert!(fixture.private(EcosystemId::Maven, "com.acme:x"));
}

#[test]
fn the_settings_and_properties_maven_4_ships_change_nothing() {
    const SETTINGS: &str = "<settings><repositories><repository><id>central</id>\
         <url>${maven.repo.central}</url></repository></repositories></settings>";
    const PROPERTIES: &str = "maven.repo.central = ${env.MAVEN_REPO_CENTRAL:-https://repo.maven.apache.org/maven2}\n\
         ${includes} = ?\"${maven.user.conf}/maven-system.properties\"";
    let fixture = Fixture::new()
        .file("m4/conf/settings.xml", SETTINGS)
        .file("m4/conf/maven-system.properties", PROPERTIES)
        .var(
            "MAVEN_REPO_CENTRAL",
            "https://repo.maven.apache.org/maven2/",
        );
    let home = fixture.workspace.path().join("m4");
    let fixture = fixture.var("MAVEN_HOME", home.to_str().unwrap());
    assert!(!fixture.private(EcosystemId::Maven, "com.acme:x"));
}

#[test]
fn variables_naming_another_manifest_are_followed() {
    let cases = [
        (
            EcosystemId::Bundler,
            "BUNDLE_GEMFILE",
            ("Gemfile", "source 'https://rubygems.org'"),
            "source 'https://gems.corp.invalid'",
        ),
        (
            EcosystemId::Composer,
            "COMPOSER",
            ("composer.json", "{}"),
            r#"{"repositories":[{"packagist.org":false}]}"#,
        ),
    ];
    for (ecosystem, variable, (file, public), moved) in cases {
        let private = |content: Option<&str>| {
            let mut fixture = Fixture::new().file(file, public);
            if let Some(content) = content {
                fixture = fixture.file("corp", content);
            }
            let named = fixture.workspace.path().join("corp");
            fixture
                .var(variable, named.to_str().unwrap())
                .private(ecosystem, "monolog/monolog")
        };
        assert!(private(Some(moved)), "{variable}");
        assert!(private(None), "{variable} naming a missing file");
        assert!(!private(Some(public)), "{variable}");
    }
}

#[test]
fn a_hatch_environment_variable_naming_an_index_keeps_names_private() {
    const MOVED: &str = "env-vars = { PIP_INDEX_URL = \"https://pypi.corp.invalid/simple\" }";
    assert_project_files_keep_private(&[
        (
            EcosystemId::Pypi,
            "pyproject.toml",
            &format!("[tool.hatch.envs.default]\n{MOVED}"),
        ),
        (
            EcosystemId::Pypi,
            "hatch.toml",
            &format!("[envs.default]\n{MOVED}"),
        ),
    ]);
}

#[cfg(feature = "nuget")]
#[test]
fn any_enabled_nuget_source_besides_the_public_one_keeps_names_private() {
    const CONFIG: &str = "nuget.config";
    let sources = |body: &str| format!("<configuration>{body}</configuration>");
    let adds = |value: &str, extra: &str| {
        sources(&format!(
            "<packageSources><add key=\"local\" value=\"{value}\" {extra}/></packageSources>"
        ))
    };
    for (value, extra) in [
        ("./packages", ""),
        (r"\\server\share", ""),
        (
            "https://nuget.corp.invalid/api/v2/",
            "protocolVersion=\"2\"",
        ),
        ("http://nuget.corp.invalid/v3/index.json", ""),
    ] {
        let config = adds(value, extra);
        assert!(
            Fixture::new()
                .file(CONFIG, &config)
                .private(EcosystemId::NuGet, "A"),
            "{value}"
        );
        let fixture = Fixture::new().user_nuget_config(&config);
        assert!(fixture.private(EcosystemId::NuGet, "A"), "user {value}");
    }
    let mapped = sources(
        "<packageSources><add key=\"local\" value=\"./packages\"/></packageSources>\
         <packageSourceMapping><packageSource key=\"nuget.org\"><package pattern=\"*\"/></packageSource>\
         <packageSource key=\"local\"><package pattern=\"*\"/></packageSource></packageSourceMapping>",
    );
    assert!(
        Fixture::new()
            .file(CONFIG, &mapped)
            .private(EcosystemId::NuGet, "A")
    );

    let v2 = adds("https://www.nuget.org/api/v2/", "protocolVersion=\"2\"");
    let disabled = sources(
        "<packageSources><add key=\"local\" value=\"./packages\"/></packageSources>\
         <disabledPackageSources><add key=\"local\" value=\"true\"/></disabledPackageSources>",
    );
    for config in [&v2, &disabled] {
        let fixture = Fixture::new().file(CONFIG, config);
        assert!(!fixture.private(EcosystemId::NuGet, "A"), "{config}");
    }
    let fixture = Fixture::new().user_nuget_config(&v2);
    assert!(!fixture.private(EcosystemId::NuGet, "A"));
}

#[cfg(feature = "nuget")]
#[test]
fn no_import_is_passed_over_unread() {
    let above = |name, start| format!("$([MSBuild]::{name}('Directory.Build.props', '{start}'))");
    for import in [
        "$([MSBuild]::GetDirectoryNameOfFileAbove($(MSBuildThisFileDirectory), 'Directory.Build.props'))/eng/f.props".to_string(),
        above("GetPathOfFileAbove", "$(MSBuildThisFileDirectory)../eng/"),
        "../packages/f.props".to_string(),
        "../packages/../eng/f.props".to_string(),
        "$(MSBuildExtensionsPath)/../../eng/f.props".to_string(),
        "$(VSToolsPath)/$(Where)/f.props".to_string(),
        "$(MSBuildExtensionsPath32)/x;../eng/f.props".to_string(),
    ] {
        let project = format!("<Project><Import Project=\"{import}\" /></Project>");
        assert!(
            private_with(
                EcosystemId::NuGet,
                "src/app.csproj",
                &[
                    ("src/app.csproj", &project),
                    ("eng/f.props", MOVED_PROPS),
                    ("eng/Directory.Build.props", MOVED_PROPS),
                    ("packages/f.props", MOVED_PROPS),
                ]
            ),
            "{import}"
        );
    }
    let redirected = "<Project><PropertyGroup><VSToolsPath>$(MSBuildThisFileDirectory)eng</VSToolsPath>\
         </PropertyGroup><Import Project=\"$(VSToolsPath)/f.props\" /></Project>";
    assert!(private_with(
        EcosystemId::NuGet,
        "app.csproj",
        &[("app.csproj", redirected), ("eng/f.props", MOVED_PROPS)]
    ));
}

#[cfg(feature = "nuget")]
#[test]
fn stock_imports_stay_public() {
    let chain = "<Project><Import Project=\"$([MSBuild]::GetPathOfFileAbove('Directory.Build.props', \
                 '$(MSBuildThisFileDirectory)../'))\" /></Project>";
    let project = "<Project>\
        <PropertyGroup><VisualStudioVersion>10.0</VisualStudioVersion>\
        <VSToolsPath>$(MSBuildExtensionsPath32)\\Microsoft\\VisualStudio\\v$(VisualStudioVersion)</VSToolsPath></PropertyGroup>\
        <Import Project=\"$(MSBuildExtensionsPath)\\$(MSBuildToolsVersion)\\Microsoft.Common.props\" />\
        <Import Project=\"$(VSToolsPath)\\WebApplications\\Microsoft.WebApplication.targets\" />\
        <Import Project=\"$(MSBuildToolsPath)\\Microsoft.CSharp.targets\" />\
        <Import Project=\"..\\packages\\Lib.1.0\\build\\Lib.targets\" />\
        </Project>";
    assert!(!private_with(
        EcosystemId::NuGet,
        "src/app.csproj",
        &[
            ("src/app.csproj", project),
            ("src/Directory.Build.props", chain),
            ("Directory.Build.props", PLAIN_PROPS),
        ]
    ));
}

#[test]
fn an_apply_that_is_not_understood_keeps_names_private() {
    for script in [
        "def a = [from: 'r.gradle']\napply a",
        "val a = mapOf(\"from\" to \"r.gradle\")\napply(a)",
        "apply(hashMapOf(\"from\" to \"r.gradle\"))",
        "apply(mapOf(Pair(\"from\", \"r.gradle\")))",
        "apply to: [project], from: 'r.gradle'",
        "subprojects { p -> p.apply { from(corpScript) } }",
        "subprojects { p -> p.apply from: corpScript }",
        // Looks like Kotlin's scope function, which cannot be told from a script's receiver.
        "tasks.named('x').get().apply { from(sourceSets.main.output) }",
        "apply from: 'a.gradle' ?: y",
    ] {
        assert!(
            private_with(
                EcosystemId::Gradle,
                "build.gradle",
                &[("build.gradle", script), ("a.gradle", ""), ("r.gradle", "")]
            ),
            "{script}"
        );
    }
}

#[test]
fn applying_plugins_stays_public() {
    let script = "plugins { id 'x' apply false }\n\
        apply plugin: 'java'\n\
        apply(plugin = libs.plugins.kotlin.get().pluginId)\n\
        apply<MyPlugin>()\n\
        pluginManager.apply(\"java\")\n\
        project.plugins.apply(MyPlugin)\n\
        override fun apply(target: Project) {}";
    assert!(!private_with(
        EcosystemId::Gradle,
        "build.gradle",
        &[("build.gradle", script)]
    ));
}

#[test]
fn root_dir_is_tried_against_every_build_around_the_script() {
    let moved = "repositories { maven { url = uri('x') } }";
    let apply = "apply from: \"$rootDir/r.gradle\"";
    assert!(private_with(
        EcosystemId::Gradle,
        "app/build.gradle",
        &[
            ("settings.gradle", ""),
            ("r.gradle", moved),
            ("app/settings.gradle", ""),
            ("app/r.gradle", ""),
            ("app/build.gradle", apply),
        ]
    ));
    for shadow in ["def rootDir = '/corp'", "rootDir = file('/corp')"] {
        let script = format!("{shadow}\n{apply}");
        assert!(
            private_with(
                EcosystemId::Gradle,
                "build.gradle",
                &[("build.gradle", &script), ("r.gradle", "")]
            ),
            "{shadow}"
        );
    }
}

#[cfg(feature = "nuget")]
#[test]
fn the_older_address_of_nuget_org_stays_public() {
    let config = |sources: &str| {
        format!("<configuration><packageSources>{sources}</packageSources></configuration>")
    };
    let v2 = r#"<add key="v2" value="https://www.nuget.org/api/v2"/>"#;
    let v3 = r#"<add key="v3" value="https://api.nuget.org/v3/index.json"/>"#;
    for sources in [v2.to_string(), format!("{v2}{v3}"), format!("<clear/>{v2}")] {
        let fixture = Fixture::new().file("nuget.config", &config(&sources));
        assert!(!fixture.private(EcosystemId::NuGet, "A"), "{sources}");
    }
}
