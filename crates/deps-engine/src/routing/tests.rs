//! The verdicts of [`RoutingOracle`](super::RoutingOracle) against fixture projects, homes and
//! environments. Nothing of the machine running them is read.

use std::assert_matches;
use std::path::Path;
use std::sync::Arc;

use deps_core::config_trust::OperatorPath;
use deps_core::net_policy::MapEnv;
use deps_core::operator_routing::{
    IndexReach, OperatorIndex, OperatorRoute, OperatorRoutes, OperatorRouting, PublicIndex,
    SearchOrder, WorkspaceFolders,
};
use deps_core::{EcosystemId, PackageName};
use tempfile::TempDir;

#[cfg(unix)]
use super::ConfigFile;
use super::{OperatorConfig, Routing, RoutingOracle, RoutingScope};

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

    /// Sets `name` to the path of `relative` in the workspace.
    fn var_at_workspace(self, name: &str, relative: &str) -> Self {
        let path = self.workspace.path().join(relative);
        let value = path.to_str().unwrap().to_string();
        self.var(name, &value)
    }

    /// Writes `relative` in the workspace and sets `name` to its path.
    fn var_in_workspace(self, name: &str, relative: &str, content: &str) -> Self {
        self.file(relative, content)
            .var_at_workspace(name, relative)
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
        let mut fixture = Fixture::new().home_file(file, content);
        // Composer looks there only on a system that uses XDG.
        if file.starts_with(".config/composer") {
            fixture = fixture.var("XDG_SESSION_TYPE", "tty");
        }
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

/// #2623: without a build script named, the included projects and their parents are judged.
#[test]
fn included_gradle_projects_are_judged_for_a_version_catalog() {
    let private = "repositories { maven { url = uri(\"https://m.corp.invalid\") } }";
    let catalog = "[libraries]\n";
    let fixture = |settings: &str, script: &str| {
        Fixture::new()
            .file("settings.gradle", settings)
            .file(script, private)
            .file("gradle/libs.versions.toml", catalog)
    };
    for (settings, script) in [
        ("include ':app'", "app/build.gradle"),
        ("include(\":app\", \":lib\")", "lib/build.gradle.kts"),
        ("include ':a:b'", "a/build.gradle"),
        ("include ':a:b'", "a/b/build.gradle"),
        (
            "include ':app'\nproject(':app').projectDir = file('apps/x')",
            "apps/x/build.gradle",
        ),
        ("include name", "app/build.gradle"),
        ("include \":$name\"", "app/build.gradle"),
        ("rootProject.buildFileName = 'x.gradle'", "app/build.gradle"),
        (
            "include ':app'\nproject(':app').projectDir = dir",
            "other/build.gradle",
        ),
        ("apply from: 'modules.gradle'", "lib/build.gradle"),
    ] {
        let fixture = fixture(settings, script).file("modules.gradle", "include ':lib'");
        assert!(
            fixture.private(EcosystemId::Gradle, "a:b"),
            "{settings} {script}"
        );
        assert!(
            fixture.private_for(EcosystemId::Gradle, "a:b", "gradle/libs.versions.toml"),
            "{settings} {script}"
        );
    }
    for settings in [
        "includeBuild 'app'",
        "include ':lib'",
        "include ':app'\nproject(':app').projectDir = file('apps/x')",
    ] {
        let fixture = fixture(settings, "app/build.gradle");
        assert!(!fixture.private(EcosystemId::Gradle, "a:b"), "{settings}");
    }
}

/// #2624: moving a subproject shadows no directory name, and a task's `apply` is a copy.
#[test]
fn gradle_moves_and_copy_specs_do_not_hide_applied_scripts() {
    for (script, private) in [
        ("project(':a').projectDir = file('x')", false),
        ("project(':').projectDir = file('x')", true),
        ("rootProject.projectDir = file('x')", true),
        ("projectDir = file('x')", true),
    ] {
        let script = format!("{script}\napply from: \"$rootDir/r.gradle\"");
        let fixture = Fixture::new()
            .file("build.gradle", &script)
            .file("r.gradle", "");
        assert_eq!(
            fixture.private(EcosystemId::Gradle, "a:b"),
            private,
            "{script}"
        );
    }
    for (script, private) in [
        (
            "tasks.named<Jar>(\"jar\").get().apply { from(sources) }",
            false,
        ),
        ("tasks.jar.apply { from(sources) }", false),
        (
            "tasks.named('x').get().apply { from(sourceSets.main.output) }",
            false,
        ),
        ("tasks.first().project.apply { from(sources) }", true),
        ("project.apply { from(sources) }", true),
        ("apply { from(sources) }", true),
    ] {
        let fixture = Fixture::new().file("build.gradle.kts", script);
        assert_eq!(
            fixture.private(EcosystemId::Gradle, "a:b"),
            private,
            "{script}"
        );
    }
}

fn operator_verdict(fixture: &Fixture, ecosystem: EcosystemId, saved: bool) -> OperatorRoute {
    let home = OperatorPath::for_test(fixture.home.path().to_path_buf());
    OperatorConfig::new(Some(home), Arc::new(fixture.env.clone()))
        .with_system_root(fixture.system.path().to_path_buf())
        .judge(ecosystem, saved.then(|| fixture.workspace.path()))
}

/// [`operator_verdict`] of an adapter that reads index logins.
fn login_verdict(fixture: &Fixture) -> OperatorRoute {
    let home = OperatorPath::for_test(fixture.home.path().to_path_buf());
    OperatorConfig::new(Some(home), Arc::new(fixture.env.clone()))
        .with_workspace(WorkspaceFolders::default())
        .with_system_root(fixture.system.path().to_path_buf())
        .judge(EcosystemId::Pypi, Some(fixture.workspace.path()))
}

/// What an adapter that reads no index login is told.
fn withheld_verdict(fixture: &Fixture) -> OperatorRoute {
    let home = OperatorPath::for_test(fixture.home.path().to_path_buf());
    let config = OperatorConfig::new(Some(home), Arc::new(fixture.env.clone()))
        .with_system_root(fixture.system.path().to_path_buf());
    OperatorRoutes::new(Arc::new(config)).judge(EcosystemId::Pypi, Some(fixture.workspace.path()))
}

/// #2614: settings that move nothing leave the parsers' registry dependencies alone.
#[test]
fn harmless_operator_settings_are_not_reported() {
    use EcosystemId::{Bundler, Composer, Dart, Gradle, Maven, Pypi};
    let cases = [
        (
            Pypi,
            Fixture::new().var("PIP_INDEX_URL", "https://pypi.org/simple"),
        ),
        (
            Pypi,
            Fixture::new()
                .var("PIP_CONSTRAINT", "pins.txt")
                .file("pins.txt", "urllib3<3"),
        ),
        (Bundler, Fixture::new().var("BUNDLE_GEMFILE", "Gemfile")),
        (
            Bundler,
            Fixture::new().home_file(".bundle/config", "BUNDLE_GEMFILE: Gemfile"),
        ),
        (Maven, Fixture::new().var("MAVEN_OPTS", "-Xss4m -server")),
        (
            Maven,
            Fixture::new().var("MAVEN_ARGS", "-B -V -ntp --strict-checksums"),
        ),
        (
            Dart,
            Fixture::new().var("PUB_HOSTED_URL", "https://pub.dev/"),
        ),
        (
            Composer,
            Fixture::new().home_file(".composer/config.json", "{}"),
        ),
        (
            Gradle,
            Fixture::new().home_file(".gradle/init.gradle", "allprojects { }"),
        ),
    ];
    for (ecosystem, fixture) in cases {
        assert_eq!(
            operator_verdict(&fixture, ecosystem, true),
            OperatorRoute::Default,
            "{ecosystem:?} {:?}",
            fixture.env
        );
    }
}

/// #2614: a setting that moves a registry is named, without its value.
#[test]
fn operator_settings_that_reroute_are_named() {
    use EcosystemId::{Bundler, Composer, Dart, Gradle, Maven, Pypi};
    let url = "https://r.corp.invalid/x";
    let mirror = format!(
        "<settings><mirrors><mirror><mirrorOf>*</mirrorOf><url>{url}</url></mirror></mirrors></settings>"
    );
    let repository = format!("allprojects {{ repositories {{ maven {{ url '{url}' }} }} }}");
    let cases = [
        (
            Pypi,
            Fixture::new().var("PIP_INDEX_URL", url),
            "PIP_INDEX_URL",
        ),
        (
            Pypi,
            Fixture::new().var("UV_CONSTRAINT", "nowhere.txt"),
            "UV_CONSTRAINT",
        ),
        (
            Pypi,
            Fixture::new().home_file(".pip/pip.conf", "[global]\nconstraint = pins.txt"),
            "a pip configuration file",
        ),
        (
            Bundler,
            Fixture::new().var("BUNDLE_MIRROR__ALL", url),
            "BUNDLE_MIRROR__*",
        ),
        (
            Dart,
            Fixture::new().var("PUB_HOSTED_URL", url),
            "PUB_HOSTED_URL",
        ),
        (
            Composer,
            Fixture::new().home_file(
                ".composer/config.json",
                &format!(r#"{{"repositories":[{{"type":"composer","url":"{url}"}}]}}"#),
            ),
            "a Composer configuration file",
        ),
        (
            Maven,
            Fixture::new().home_file(".m2/settings.xml", &mirror),
            "a Maven settings file",
        ),
        (
            Maven,
            Fixture::new().var("MAVEN_ARGS", "-s corp.xml"),
            "MAVEN_ARGS",
        ),
        (
            Gradle,
            Fixture::new().home_file(".gradle/init.gradle", &repository),
            "a Gradle init script",
        ),
    ];
    for (ecosystem, fixture, named) in cases {
        for saved in [true, false] {
            let route = operator_verdict(&fixture, ecosystem, saved);
            let setting = route.setting();
            assert_eq!(
                setting.map(ToString::to_string).as_deref(),
                Some(named),
                "{ecosystem:?}"
            );
        }
    }
}

const MIRROR: &str = "https://mirror.corp.invalid/simple";
const USER_PIP_CONF: &str = ".config/pip/pip.conf";

fn user_index(url: &str) -> String {
    format!("[global]\nindex-url = {url}\n")
}

/// The URL of the index the `PyPI` settings of `fixture` amount to.
fn pypi_index(fixture: &Fixture) -> Option<String> {
    match operator_verdict(fixture, EcosystemId::Pypi, true) {
        OperatorRoute::Index(index) => Some(index.expose_url().to_string()),
        OperatorRoute::Default | OperatorRoute::NotPublic(_) | OperatorRoute::Search(_) => None,
    }
}

/// #2631: settings that only replace the default index name it.
#[test]
fn a_sole_replacement_of_the_default_index_is_named() {
    let slashed = format!("{MIRROR}/");
    let named_index = format!("corp={MIRROR}");
    let cases = [
        Fixture::new().var("PIP_INDEX_URL", MIRROR),
        Fixture::new().var("UV_INDEX_URL", &slashed),
        Fixture::new().var("UV_DEFAULT_INDEX", &named_index),
        Fixture::new()
            .var("PIP_INDEX_URL", "https://pypi.org/simple")
            .var("UV_INDEX_URL", MIRROR),
        Fixture::new().home_file(USER_PIP_CONF, &user_index(MIRROR)),
        Fixture::new().home_file(".pip/pip.conf", &user_index(MIRROR)),
        Fixture::new()
            .var("PIP_INDEX_URL", MIRROR)
            .home_file("pip/pip.ini", &user_index(&slashed)),
    ];
    for fixture in cases {
        assert_eq!(
            pypi_index(&fixture).as_deref(),
            Some(MIRROR),
            "{:?}",
            fixture.env
        );
    }
}

/// Asserts that `fixture` neither names an index nor leaves the public one in use.
fn assert_index_unused(fixture: &Fixture) {
    assert_eq!(pypi_index(fixture), None, "{:?}", fixture.env);
    assert_ne!(
        operator_verdict(fixture, EcosystemId::Pypi, true),
        OperatorRoute::Default,
        "{:?}",
        fixture.env
    );
}

fn uv_index(url: &str) -> String {
    format!("index-url = \"{url}\"\n")
}

fn pdm_index(url: &str) -> String {
    format!("[pypi]\nurl = \"{url}\"\n")
}

fn reaches_of(fixture: &Fixture) -> Vec<IndexReach> {
    match operator_verdict(fixture, EcosystemId::Pypi, true) {
        OperatorRoute::Index(index) => index.reaches().collect(),
        OperatorRoute::Default | OperatorRoute::NotPublic(_) | OperatorRoute::Search(_) => {
            Vec::new()
        }
    }
}

/// #2641: the other tools' settings, the machine's files and those a variable names outside the
/// project replace the index too, each for the manifests its tool reads.
#[test]
fn more_settings_replace_the_index() {
    let pip_conf = user_index(MIRROR);
    let uv = uv_index(MIRROR);
    let uv_table = format!("[[index]]\nname = \"corp\"\nurl = \"{MIRROR}\"\ndefault = true\n");
    let pdm = pdm_index(MIRROR);
    let cases = [
        (
            Fixture::new().system_file("etc/pip.conf", &pip_conf),
            IndexReach::Every,
        ),
        (
            Fixture::new().system_file("etc/xdg/pip/pip.conf", &pip_conf),
            IndexReach::Every,
        ),
        (
            Fixture::new()
                .home_file("custom/pip.conf", &pip_conf)
                .var_in_home("PIP_CONFIG_FILE", "custom/pip.conf"),
            IndexReach::Every,
        ),
        (
            Fixture::new().system_file("etc/uv/uv.toml", &uv),
            IndexReach::UvConfig,
        ),
        (
            Fixture::new().home_file(".config/uv/uv.toml", &uv_table),
            IndexReach::UvConfig,
        ),
        (
            Fixture::new()
                .home_file("custom/uv.toml", &uv)
                .var_in_home("UV_CONFIG_FILE", "custom/uv.toml"),
            IndexReach::UvConfig,
        ),
        (Fixture::new().var("PDM_PYPI_URL", MIRROR), IndexReach::Pdm),
        (
            Fixture::new().home_file(".config/pdm/config.toml", &pdm),
            IndexReach::Pdm,
        ),
        (
            Fixture::new().var("PIPENV_PYPI_MIRROR", MIRROR),
            IndexReach::Pipenv,
        ),
    ];
    for (fixture, reach) in cases {
        assert_eq!(reaches_of(&fixture), [reach], "{:?}", fixture.env);
    }

    let agreeing = Fixture::new()
        .var("PDM_PYPI_URL", MIRROR)
        .var("PIPENV_PYPI_MIRROR", MIRROR);
    assert_eq!(reaches_of(&agreeing), [IndexReach::Pdm, IndexReach::Pipenv]);
}

/// A file a variable names, reached through a symlink in the project, is the project's.
#[cfg(unix)]
#[test]
fn a_named_file_behind_a_project_symlink_is_not_used() {
    let fixture = Fixture::new().home_file("named.conf", &user_index(MIRROR));
    let link = fixture.workspace.path().join("pip.conf");
    std::os::unix::fs::symlink(fixture.home.path().join("named.conf"), &link).unwrap();
    let fixture = fixture.var("PIP_CONFIG_FILE", link.to_str().unwrap());

    assert_index_unused(&fixture);
}

/// Without a project directory a file a variable names cannot be told from a project's.
#[test]
fn a_named_file_is_not_used_for_unsaved_text() {
    let fixture = Fixture::new()
        .home_file("named.conf", &user_index(MIRROR))
        .var_in_home("PIP_CONFIG_FILE", "named.conf");

    assert_matches!(
        operator_verdict(&fixture, EcosystemId::Pypi, false),
        OperatorRoute::NotPublic(_)
    );
}

/// #2631: anything beside one agreed replacement leaves the packages unresolved.
#[test]
fn any_other_setting_keeps_the_index_unused() {
    let env = || Fixture::new().var("PIP_INDEX_URL", MIRROR);
    let conf = user_index(MIRROR);
    let cases = [
        env().var("UV_INDEX_URL", "https://other.corp.invalid/simple"),
        env().home_file(
            USER_PIP_CONF,
            &user_index("https://other.corp.invalid/simple"),
        ),
        env().var("UV_INDEX", MIRROR),
        env().var("PDM_PYPI_URL", "https://other.corp.invalid/simple"),
        env().var("PIP_NO_INDEX", "1"),
        env().var("UV_FIND_LINKS", "/srv/wheels"),
        env().var("PIP_CONSTRAINT", "nowhere.txt"),
        env().file(
            "uv.toml",
            "index-url = \"https://mirror.corp.invalid/simple\"",
        ),
        env().file(".venv/pip.conf", &conf),
        env().system_file("ProgramData/pip/pip.ini", &conf),
        env().system_file("etc/xdg/pdm/config.toml", &pdm_index(MIRROR)),
        env().home_file(
            ".config/pdm/config.toml",
            "[pypi.corp]\nurl = \"https://mirror.corp.invalid/simple\"",
        ),
        env().home_file(
            ".config/uv/uv.toml",
            "[[index]]\nurl = \"https://mirror.corp.invalid/simple\"",
        ),
        env().home_file(
            USER_PIP_CONF,
            "[install]\nindex-url = https://mirror.corp.invalid/simple",
        ),
        Fixture::new().var_in_workspace("PIP_CONFIG_FILE", "ci/pip.conf", &conf),
        Fixture::new().var_in_workspace("UV_CONFIG_FILE", "ci/uv.toml", &uv_index(MIRROR)),
        Fixture::new()
            .file("ci/xdg/pip/pip.conf", &conf)
            .var_at_workspace("XDG_CONFIG_HOME", "ci/xdg"),
        Fixture::new().var("PIP_PYPI_URL", MIRROR),
    ];
    for fixture in cases {
        assert_index_unused(&fixture);
    }
}

/// #2631: the user's own file, also reached as a machine one, is not used. Unix only: pip reads
/// `XDG_CONFIG_DIRS` there, and it is split on `:`.
#[cfg(unix)]
#[test]
fn a_user_config_also_listed_as_a_machine_one_keeps_the_index_unused() {
    let fixture = Fixture::new()
        .home_file(USER_PIP_CONF, &user_index(MIRROR))
        .var_in_home("XDG_CONFIG_DIRS", ".config");

    assert_index_unused(&fixture);
}

/// #2666: the userinfo is split off the URL, and two different logins name no one index.
#[test]
fn a_login_in_the_url_is_no_part_of_the_index() {
    let url = "https://user:secret@mirror.corp.invalid/simple";
    for fixture in [
        Fixture::new().var("PIP_INDEX_URL", url),
        Fixture::new().home_file(USER_PIP_CONF, &user_index(url)),
        Fixture::new()
            .var("PIP_INDEX_URL", url)
            .var("UV_INDEX_URL", "https://mirror.corp.invalid/simple"),
    ] {
        assert_eq!(
            pypi_index(&fixture).as_deref(),
            Some("https://mirror.corp.invalid/simple")
        );
    }

    let disagreeing = Fixture::new().var("PIP_INDEX_URL", url).var(
        "UV_INDEX_URL",
        "https://other:secret@mirror.corp.invalid/simple",
    );
    assert_eq!(pypi_index(&disagreeing), None);
}

/// #2631: only a plain https URL on a host that can be a registry is used.
#[test]
fn an_unusable_url_is_not_an_index() {
    for url in [
        "http://mirror.corp.invalid/simple",
        "https://%ff@mirror.corp.invalid/simple",
        "https://mirror.corp.invalid/simple?token=1",
        "https://mirror.corp.invalid/simple#a",
        "https://mirror.corp.invalid/$TOKEN/simple",
        "https://mirror.corp.invalid/simple https://other.corp.invalid/simple",
        "https://169.254.169.254/simple",
        "mirror.corp.invalid/simple",
    ] {
        for fixture in [
            Fixture::new().var("PIP_INDEX_URL", url),
            Fixture::new().home_file(USER_PIP_CONF, &user_index(url)),
        ] {
            assert_eq!(pypi_index(&fixture), None, "{url}");
            assert_ne!(
                operator_verdict(&fixture, EcosystemId::Pypi, true),
                OperatorRoute::Default,
                "{url}"
            );
        }
    }
}

/// Unsaved text reads no project file.
#[test]
fn unsaved_text_is_not_judged_by_project_files() {
    let fixture = Fixture::new()
        .file("uv.toml", "index-url = \"https://r.corp.invalid/simple\"")
        .file(
            ".bundle/config",
            "BUNDLE_MIRROR__ALL: \"https://r.corp.invalid\"",
        );
    for ecosystem in [EcosystemId::Pypi, EcosystemId::Bundler] {
        assert_ne!(
            operator_verdict(&fixture, ecosystem, true),
            OperatorRoute::Default
        );
        assert_eq!(
            operator_verdict(&fixture, ecosystem, false),
            OperatorRoute::Default
        );
    }
}

/// #2626: a hooked import is followed, and what cannot be followed is private.
#[cfg(feature = "nuget")]
#[test]
fn msbuild_import_hooks_are_followed() {
    let hooked = |name: &str, value: &str| {
        format!("<Project><PropertyGroup><{name}>{value}</{name}></PropertyGroup></Project>")
    };
    for (name, value) in [
        ("DirectoryPackagesPropsPath", "eng/feeds.props"),
        (
            "customaftercsharpx",
            "$(MSBuildProjectDirectory)/eng/feeds.props",
        ),
        ("CustomBeforeMicrosoftCommonProps", "$(SolutionDir)x.props"),
        ("DirectoryBuildTargetsPath", "missing.targets"),
    ] {
        let project = hooked(name, value);
        assert!(
            private_with(
                EcosystemId::NuGet,
                "app.csproj",
                &[("app.csproj", &project), ("eng/feeds.props", MOVED_PROPS)]
            ),
            "{name} {value}"
        );
    }
    let project = hooked("DirectoryPackagesPropsPath", "eng/feeds.props");
    assert!(!private_with(
        EcosystemId::NuGet,
        "app.csproj",
        &[("app.csproj", &project), ("eng/feeds.props", PLAIN_PROPS)]
    ));
    for name in [
        "DirectoryBuildPropsPath",
        "CustomBeforeThing",
        "vstoolspath",
    ] {
        let fixture = Fixture::new()
            .var(name, "/opt/tools")
            .file("app.csproj", PLAIN_PROPS);
        assert!(
            fixture.private_for(EcosystemId::NuGet, "Serilog", "app.csproj"),
            "{name}"
        );
    }
}

/// #2624: an import whose file name takes a property judges every file it can mean.
#[cfg(feature = "nuget")]
#[test]
fn a_property_in_an_imported_file_name_judges_every_candidate() {
    let project = |properties: &str| {
        format!(
            "<Project><PropertyGroup>{properties}</PropertyGroup>\
             <Import Project=\"eng/$(Kind).targets\" /></Project>"
        )
    };
    let private = |files: &[(&str, &str)]| private_with(EcosystemId::NuGet, "app.csproj", files);
    let plain = project("<KIND>Library</KIND>");
    let candidates = [
        ("app.csproj", plain.as_str()),
        ("eng/Library.targets", PLAIN_PROPS),
    ];

    assert!(!private(&candidates));
    assert!(private(&[
        candidates[0],
        candidates[1],
        ("eng/Feeds.TARGETS", MOVED_PROPS)
    ]));
    assert!(private(&[("app.csproj", &plain)]));
    for moved in [
        "<Kind>..\\feeds</Kind>",
        "<KIND>sub/feeds</KIND>",
        "<kind>$(Other)</kind>",
    ] {
        let project = project(moved);
        assert!(
            private(&[("app.csproj", &project), candidates[1]]),
            "{moved}"
        );
    }
    // Reassigned where only the computed import leads, in another letter case.
    let reassigned = "<Project><PropertyGroup><kInD>Other</kInD></PropertyGroup></Project>";
    assert!(private(&[
        candidates[0],
        ("eng/Library.targets", reassigned)
    ]));
    // Set outside the files.
    assert!(private(&[
        candidates[0],
        candidates[1],
        ("Directory.Build.rsp", "/p:kind=x")
    ]));
    let fixture = Fixture::new()
        .var("KIND", "x")
        .file("app.csproj", &plain)
        .file("eng/Library.targets", PLAIN_PROPS);
    assert!(fixture.private_for(EcosystemId::NuGet, "Serilog", "app.csproj"));
    // A property from `Directory.Build.props` counts the same.
    let props = "<Project><PropertyGroup><Kind>a/b</Kind></PropertyGroup></Project>";
    let bare = project("");
    assert!(private(&[
        ("app.csproj", &bare),
        candidates[1],
        ("Directory.Build.props", props)
    ]));
}

/// #2624: the directory functions and reserved directory properties are evaluated.
#[cfg(feature = "nuget")]
#[test]
fn msbuild_directory_functions_are_evaluated() {
    for import in [
        "$(MSBuildProjectDirectory)\\eng\\f.props",
        "$([MSBuild]::GetDirectoryNameOfFileAbove($(MSBuildThisFileDirectory), common.props))/eng/f.props",
        "$([MSBuild]::GetPathOfFileAbove(common.props, $(MSBuildThisFileDirectory)))",
        "$([MSBuild]::GetPathOfFileAbove('common.props'))",
        "eng/$(MSBuildProjectName).props",
    ] {
        let project = format!("<Project><Import Project=\"{import}\" /></Project>");
        let private = |content: &str| {
            private_with(
                EcosystemId::NuGet,
                "app.csproj",
                &[
                    ("app.csproj", &project),
                    ("common.props", content),
                    ("eng/f.props", content),
                    ("eng/app.props", content),
                ],
            )
        };
        assert!(!private(PLAIN_PROPS), "{import}");
        assert!(private(MOVED_PROPS), "{import}");
    }
    let project =
        "<Project><Import Project=\"$([MSBuild]::GetPathOfFileAbove(none.props))\" /></Project>";
    assert!(private_with(
        EcosystemId::NuGet,
        "app.csproj",
        &[("app.csproj", project)]
    ));
}

/// A property nothing read here assigns can be a path the toolset or a command line sets.
#[cfg(feature = "nuget")]
#[test]
fn an_unassigned_property_is_not_a_file_name() {
    for import in [
        "$(SolutionDir)feeds.props",
        "$(MSBuildStartupDirectory)feeds.props",
    ] {
        let project = format!("<Project><Import Project=\"{import}\" /></Project>");
        assert!(
            private_with(
                EcosystemId::NuGet,
                "app.csproj",
                &[("app.csproj", &project), ("web.feeds.props", PLAIN_PROPS)]
            ),
            "{import}"
        );
    }
    let project = "<Project><Import Project=\"eng/$(Configuration).props\" /></Project>";
    assert!(!private_with(
        EcosystemId::NuGet,
        "app.csproj",
        &[("app.csproj", project), ("eng/Debug.props", PLAIN_PROPS)]
    ));
}

/// Every property the SDK, `NuGet` and the language targets import, however it is set.
#[cfg(feature = "nuget")]
#[test]
fn every_import_hook_of_the_sdk_is_judged() {
    for name in [
        "NuGetPropsFile",
        "NuGetRestoreTargets",
        "AlternateCommonProps",
        "AfterMicrosoftNETSdkProps",
        "BeforeMicrosoftNETSdkTargets",
        "AfterMicrosoftNETSdkTargets",
        "BeforeTargetFrameworkInferenceTargets",
        "AfterTargetFrameworkInferenceTargets",
        "ILCompilerTargetsPath",
        "ILLinkTargetsPath",
        "NuGetBuildTasksPackTargets",
        "VisualBasicCoreTargetsPath",
        "CrossGenTargetsPath",
    ] {
        let props = format!(
            "<Project><PropertyGroup><{name}>eng/feeds.props</{name}></PropertyGroup></Project>"
        );
        assert!(
            private_with(
                EcosystemId::NuGet,
                "app.csproj",
                &[
                    ("app.csproj", PLAIN_PROPS),
                    ("Directory.Build.props", &props),
                    ("eng/feeds.props", MOVED_PROPS)
                ]
            ),
            "{name}"
        );
        let fixture = Fixture::new()
            .var(name, "/opt/x.props")
            .file("app.csproj", PLAIN_PROPS);
        assert!(
            fixture.private_for(EcosystemId::NuGet, "Serilog", "app.csproj"),
            "{name}"
        );
    }
}

#[cfg(feature = "nuget")]
#[test]
fn a_response_file_setting_an_import_is_not_judged() {
    for arguments in [
        "-p:CustomBeforeMicrosoftCommonProps=eng/x.targets",
        "/p:DirectoryBuildPropsPath=eng/x.props",
        "--property:VSToolsPath=tools",
        "-p:MSBuildUserExtensionsPath=ext",
        "@eng/more.rsp",
        "-nologo \"@more.rsp\"",
    ] {
        let private = private_with(
            EcosystemId::NuGet,
            "app.csproj",
            &[
                ("app.csproj", PLAIN_PROPS),
                ("Directory.Build.rsp", arguments),
            ],
        );
        assert!(private, "{arguments}");
    }
    assert!(!private_with(
        EcosystemId::NuGet,
        "app.csproj",
        &[
            ("app.csproj", PLAIN_PROPS),
            ("Directory.Build.rsp", "-maxcpucount -nologo")
        ]
    ));
}

/// `MSBuild` skips a response file line that starts with `#`, and ends a line at `\r` too.
#[cfg(feature = "nuget")]
#[test]
fn a_comment_in_a_response_file_is_no_argument() {
    let takes_kind = "<Project><PropertyGroup><Kind>a</Kind></PropertyGroup>\
                      <Import Project=\"eng/$(Kind).props\"/></Project>";
    let private = |project: &str, response: &str| {
        private_with(
            EcosystemId::NuGet,
            "app.csproj",
            &[
                ("app.csproj", project),
                ("eng/a.props", PLAIN_PROPS),
                ("Directory.Build.rsp", response),
            ],
        )
    };

    for comment in [
        "# -p:RestoreSources=https://n.corp.invalid/v3/index.json",
        "-nologo\r\n \t# @other.rsp",
        "#/p:CustomBeforeDirectoryBuildProps=x.props",
    ] {
        assert!(!private(PLAIN_PROPS, comment), "{comment:?}");
    }
    assert!(!private(takes_kind, "# the kind"));
    let after = "# note\r-p:RestoreSources=https://n.corp.invalid/v3/index.json";
    assert!(private(PLAIN_PROPS, after));
}

/// Gradle places a child below where its parent is when it is included.
#[test]
fn an_included_child_follows_its_moved_parent() {
    let private = "repositories { maven { url = uri(\"https://m.corp.invalid\") } }";
    for (settings, script) in [
        (
            "include ':a'\nproject(':a').projectDir = file('modules/a')\ninclude ':a:b'",
            "modules/a/b/build.gradle",
        ),
        (
            "include(\":a\")\nproject(\":a\").projectDir = file(\"modules/a\")\ninclude(\":a:b:c\")",
            "modules/a/b/c/build.gradle.kts",
        ),
        // A move that may not happen leaves the project where it was.
        (
            "include ':a'\nif (flag) { project(':a').projectDir = file('x') }",
            "a/build.gradle",
        ),
        (
            "include ':a'\nif (flag) project(':a').projectDir = file('x')",
            "a/build.gradle",
        ),
    ] {
        let fixture = Fixture::new()
            .file("settings.gradle", settings)
            .file(script, private);
        assert!(
            fixture.private(EcosystemId::Gradle, "a:b"),
            "{settings} {script}"
        );
    }
}

#[test]
fn a_task_chain_that_leads_elsewhere_is_no_copy_spec() {
    let repository = "repositories { maven { url 'https://m.corp.invalid' } }";
    for script in [
        "tasks.named('jar').map { it.project }.get().apply { from('feeds.gradle') }",
        "tasks.named('jar').map { owner }.get().apply { from('feeds.gradle') }",
        "tasks.named('jar').get().run { this }.apply { from('feeds.gradle') }",
        "tasks.named('jar') { dependsOn(rootProject) }.get().apply { from('feeds.gradle') }",
    ] {
        let fixture = Fixture::new()
            .file("build.gradle", script)
            .file("feeds.gradle", repository);
        assert!(fixture.private(EcosystemId::Gradle, "a:b"), "{script}");
    }
}

/// In a `subprojects` block, and in what it applies, a project path is each subproject's.
#[test]
fn a_project_path_applied_for_other_projects_is_not_read() {
    let block = "subprojects { apply from: \"$rootDir/common.gradle\" }";
    for (root, common) in [
        ("subprojects { apply from: 'feeds.gradle' }", ""),
        (block, "apply from: \"$projectDir/feeds.gradle\""),
    ] {
        let fixture = Fixture::new()
            .file("build.gradle", root)
            .file("common.gradle", common)
            .file("feeds.gradle", "");
        assert!(fixture.private(EcosystemId::Gradle, "a:b"), "{root}");
    }
    let fixture = Fixture::new()
        .file("build.gradle", block)
        .file("common.gradle", "");
    assert!(!fixture.private(EcosystemId::Gradle, "a:b"));
}

/// Scripts whose judging would take quadratic time are not judged.
#[test]
fn a_script_made_to_be_slow_is_not_judged() {
    for script in [
        format!("tasks.x{}", ".apply{}".repeat(40_000)),
        format!("{}{}", "apply {".repeat(40_000), "}".repeat(40_000)),
        format!("{}{}", "repositories {".repeat(40_000), "}".repeat(40_000)),
        "publishing { ".repeat(40_000),
    ] {
        let fixture = Fixture::new().file("build.gradle", &script);
        assert!(fixture.private(EcosystemId::Gradle, "a:b"));
    }
    let deep = format!("include '{}'", ":a".repeat(100_000));
    let fixture = Fixture::new().file("settings.gradle", &deep);
    assert!(fixture.private(EcosystemId::Gradle, "a:b"));
}

#[test]
fn more_constraint_files_than_a_configuration_holds_are_not_judged() {
    let named = |count: usize| {
        let config = format!("[install]\nconstraint ={}", " pins.txt".repeat(count));
        let fixture = Fixture::new()
            .home_file(".pip/pip.conf", &config)
            .file("pins.txt", &"urllib3<3\n".repeat(10_000));
        operator_verdict(&fixture, EcosystemId::Pypi, true)
    };
    assert_eq!(named(200), OperatorRoute::Default);
    assert_ne!(named(4_000), OperatorRoute::Default);
}

#[test]
fn bundle_app_config_below_the_home_directory_is_read() {
    let mirrored = "BUNDLE_MIRROR__ALL: \"https://r.corp.invalid\"";
    let fixture = Fixture::new()
        .var("BUNDLE_APP_CONFIG", "~/cfg")
        .home_file("cfg/config", mirrored);
    assert_ne!(
        operator_verdict(&fixture, EcosystemId::Bundler, true),
        OperatorRoute::Default
    );
    let other = Fixture::new().var("BUNDLE_APP_CONFIG", "~someone/cfg");
    assert_ne!(
        operator_verdict(&other, EcosystemId::Bundler, true),
        OperatorRoute::Default
    );
}

/// Bundler reads a relative `BUNDLE_APP_CONFIG` from the project and an absolute one as written.
#[test]
fn a_relative_bundle_app_config_is_read_from_the_project() {
    use EcosystemId::Bundler;
    let mirrored = "BUNDLE_MIRROR__ALL: \"https://r.corp.invalid\"";
    let relative = Fixture::new()
        .var("BUNDLE_APP_CONFIG", "cfg")
        .file("cfg/config", mirrored);
    assert!(relative.private(Bundler, "rails"));
    assert_ne!(
        operator_verdict(&relative, Bundler, true),
        OperatorRoute::Default
    );
    // With no project directory there is nothing to read it from.
    assert_ne!(
        operator_verdict(&relative, Bundler, false),
        OperatorRoute::Default
    );
    let absolute = Fixture::new().var_in_home("BUNDLE_APP_CONFIG", "cfg");
    assert_eq!(
        operator_verdict(&absolute, Bundler, false),
        OperatorRoute::Default
    );
    let moved = absolute.home_file("cfg/config", mirrored);
    assert_ne!(
        operator_verdict(&moved, Bundler, false),
        OperatorRoute::Default
    );
}

/// A package that is not restored yet has no file to read, wherever the import starts.
#[cfg(feature = "nuget")]
#[test]
fn an_import_from_a_package_not_restored_yet_pulls_nothing() {
    for path in [
        r"packages\Foo.1.0\build\Foo.props",
        r"$(MSBuildThisFileDirectory)packages\Foo.1.0\build\Foo.props",
        r"$(MSBuildProjectDirectory)\packages\Foo.1.0\build\Foo.props",
    ] {
        let project = import_of(path, "");
        assert!(
            !private_with(
                EcosystemId::NuGet,
                "app.csproj",
                &[("app.csproj", &project)]
            ),
            "{path}"
        );
    }
}

/// Judges an app below a shared `Directory.*` or other file: once for the app's manifest and
/// once by name only, as `(manifest, name)`.
#[cfg(feature = "nuget")]
fn private_below(files: &[(&str, &str)]) -> (bool, bool) {
    let app = ("src/app/app.csproj", PLAIN_PROPS);
    private_by(app.0, &[&[app], files].concat())
}

/// Whether `files` make a package private to the manifest `named`, and by name only.
#[cfg(feature = "nuget")]
fn private_by(named: &str, files: &[(&str, &str)]) -> (bool, bool) {
    let fixture = files
        .iter()
        .fold(Fixture::new(), |fixture, (path, content)| {
            fixture.file(path, content)
        });
    (
        fixture.private_for(EcosystemId::NuGet, "Serilog", named),
        fixture.private(EcosystemId::NuGet, "Serilog"),
    )
}

#[cfg(feature = "nuget")]
fn import_of(project: &str, attributes: &str) -> String {
    format!("<Project><Import Project=\"{project}\" {attributes}/></Project>")
}

/// An import of `project`, conditional on the file being there.
#[cfg(feature = "nuget")]
fn guarded_import(project: &str) -> String {
    import_of(project, &format!("Condition=\"Exists('{project}')\""))
}

/// A missing file whose import is conditional on it being there is no import.
#[cfg(feature = "nuget")]
#[test]
fn a_guarded_import_of_a_missing_file_pulls_nothing() {
    let name = "$(MSBuildThisFileDirectory)artifacts/versions/$(MSBuildProjectName).props";
    let version = "$(MSBuildProjectDirectory)/Version.props";
    let props = "Directory.Build.props";

    assert_eq!(
        private_below(&[(props, &guarded_import(name))]),
        (false, false)
    );
    assert_eq!(
        private_below(&[(props, &import_of(name, ""))]),
        (true, true)
    );
    assert_eq!(
        private_below(&[(props, &guarded_import(version))]),
        (false, false)
    );
    for (file, content) in [
        ("artifacts/versions/app.props", MOVED_PROPS),
        ("artifacts/versions/APP.PROPS", MOVED_PROPS),
        ("Artifacts/Versions/app.props", MOVED_PROPS),
    ] {
        let files = [(props, &*guarded_import(name)), (file, content)];
        assert_eq!(private_below(&files), (true, true), "{file}");
    }
    let private = [
        (props, &*guarded_import(version)),
        ("src/app/Version.props", MOVED_PROPS),
    ];
    assert_eq!(private_below(&private), (true, true));
    for condition in [
        "Condition=\"Exists('x')\"".to_string(),
        format!("Condition=\"!Exists('{version}')\""),
        format!("Condition=\"Exists('{version}') or Exists('{version}')\""),
    ] {
        let files = [(props, &*import_of(version, &condition))];
        assert_eq!(private_below(&files), (true, true), "{condition}");
    }
}

/// The guard says nothing about what the property in a file name can be.
#[cfg(feature = "nuget")]
#[test]
fn a_guarded_import_still_needs_a_plain_property() {
    let import = guarded_import("eng/$(Kind).props");
    let with = |kind: &str| {
        import.replace(
            "<Import",
            &format!("<PropertyGroup><Kind>{kind}</Kind></PropertyGroup><Import"),
        )
    };
    let props = "Directory.Build.props";

    assert_eq!(private_below(&[(props, &with("x"))]), (false, false));
    assert_eq!(private_below(&[(props, &import)]), (false, false));
    let leading = guarded_import("$(Kind).props");
    assert_eq!(private_below(&[(props, &leading)]), (true, true));
    let moved = [
        (props, &*with("../src/feeds")),
        ("src/feeds.props", MOVED_PROPS),
    ];
    assert_eq!(private_below(&moved), (true, true));
}

/// A shared file is evaluated for every project that can build with it.
#[cfg(feature = "nuget")]
#[test]
fn the_project_directory_of_a_shared_file_is_every_project_s() {
    let version = "$(MSBuildProjectDirectory)/Version.props";
    for manifest in ["Directory.Build.props", "Directory.Packages.props"] {
        let shared = [
            (manifest, &*import_of(version, "")),
            ("Version.props", PLAIN_PROPS),
            ("src/app/Version.props", MOVED_PROPS),
        ];
        assert_eq!(private_below(&shared), (true, true), "{manifest}");
    }
    let import = import_of(version, "");
    assert!(!private_with(
        EcosystemId::NuGet,
        "app.csproj",
        &[("app.csproj", &import), ("Version.props", PLAIN_PROPS)]
    ));
}

#[cfg(feature = "nuget")]
#[test]
fn path_combine_of_a_reserved_directory_is_evaluated() {
    let combine =
        |arguments: &str| import_of(&format!("$([System.IO.Path]::Combine({arguments}))"), "");
    let up = combine("$(MSBuildThisFileDirectory), '..', 'Directory.Build.props'");
    let (src, root) = ("src/Directory.Build.props", "Directory.Build.props");

    assert_eq!(
        private_below(&[(src, &up), (root, PLAIN_PROPS)]),
        (false, false)
    );
    assert_eq!(
        private_below(&[(src, &up), (root, MOVED_PROPS)]),
        (true, true)
    );
    // By name nothing below the root is read, so only the manifest verdict tells these apart.
    for (arguments, file) in [
        (
            "$(MSBuildThisFileDirectory), 'feeds.props'",
            ("src/feeds.props", MOVED_PROPS),
        ),
        (
            "$(MSBuildThisFileDirectory), 'x', '/feeds.props'",
            ("src/x/feeds.props", PLAIN_PROPS),
        ),
        (
            "$(MSBuildThisFileDirectory), 'C:feeds.props'",
            ("src/C:feeds.props", PLAIN_PROPS),
        ),
        (
            "$(MSBuildThisFileDirectory), 'a,b.props'",
            ("src/a/b.props", PLAIN_PROPS),
        ),
        (
            "$(MSBuildThisFileDirectory), $(Kind)",
            ("src/x", PLAIN_PROPS),
        ),
        (
            "$(MSBuildThisFileDirectory), 'a/packages/x.props'",
            ("src/x", PLAIN_PROPS),
        ),
        (
            "$(MSBuildProjectDirectory), 'feeds.props'",
            ("src/app/feeds.props", MOVED_PROPS),
        ),
    ] {
        let files = [
            (src, &*combine(arguments)),
            ("src/app/feeds.props", PLAIN_PROPS),
            file,
        ];
        assert!(private_below(&files).0, "{arguments}");
    }
}

/// `MSBuild` trims a path before it imports it or asks whether it exists.
#[cfg(feature = "nuget")]
#[test]
fn white_space_around_an_import_hides_nothing() {
    for path in [
        "src/feeds.props ",
        " src/feeds.props",
        "&#9;src/feeds.props&#10;",
        "src/feeds.props\u{a0}",
        "$(MSBuildThisFileDirectory)src/feeds.props ",
    ] {
        let files = [
            ("Directory.Build.props", &*guarded_import(path)),
            ("src/feeds.props", MOVED_PROPS),
        ];
        assert_eq!(private_below(&files), (true, true), "{path:?}");
    }
    let broken = guarded_import("src/my\nfeeds.props");
    let files = [
        ("Directory.Build.props", &*broken),
        ("src/my feeds.props", MOVED_PROPS),
    ];
    assert_eq!(private_below(&files), (true, true));
    let absent = guarded_import("src/none.props ");
    assert_eq!(
        private_below(&[("Directory.Build.props", &absent)]),
        (false, false)
    );
}

/// What only a computed import leads to can depend on the project directory too.
#[cfg(feature = "nuget")]
#[test]
fn a_computed_import_can_lead_to_the_project_directory() {
    let version = "$(MSBuildProjectDirectory)/feeds.props";
    let root = "<Project><PropertyGroup><Flavor>a</Flavor></PropertyGroup>\
                <Import Project=\"eng/$(Flavor).props\"/></Project>";
    for import in [import_of(version, ""), guarded_import(version)] {
        let files = [
            ("Directory.Packages.props", root),
            ("eng/a.props", &*import),
            ("feeds.props", PLAIN_PROPS),
            ("src/app/feeds.props", MOVED_PROPS),
        ];
        assert_eq!(private_below(&files), (true, true), "{import}");
    }
}

/// A shared manifest in a directory of its own is used by projects elsewhere.
#[cfg(feature = "nuget")]
#[test]
fn a_shared_manifest_is_judged_for_the_projects_of_the_workspace() {
    let version = "$(MSBuildProjectDirectory)/feeds.props";
    for import in [import_of(version, ""), guarded_import(version)] {
        for other in ["eng/other.txt", "eng/other.csproj"] {
            let fixture = Fixture::new()
                .file("eng/Directory.Packages.props", &import)
                .file("eng/feeds.props", PLAIN_PROPS)
                .file(other, PLAIN_PROPS)
                .file("src/app/app.csproj", PLAIN_PROPS)
                .file("src/app/feeds.props", MOVED_PROPS);
            assert!(
                fixture.private_for(
                    EcosystemId::NuGet,
                    "Serilog",
                    "eng/Directory.Packages.props"
                ),
                "{import} {other}"
            );
        }
    }
    // With no project anywhere, the directory cannot be told.
    let project = [("Directory.Packages.props", &*guarded_import(version))];
    assert!(private_with(
        EcosystemId::NuGet,
        "Directory.Packages.props",
        &project
    ));
}

/// The projects below a shared manifest set the properties its imports take.
#[cfg(feature = "nuget")]
#[test]
fn a_property_a_project_below_assigns_is_judged() {
    let root = "<Project><Import Project=\"eng/$(Configuration).props\"/></Project>";
    let assigns = |value: &str| {
        format!(
            "<Project><PropertyGroup><Configuration>{value}</Configuration></PropertyGroup></Project>"
        )
    };
    for (file, value, private) in [
        ("src/app/app.csproj", "../secret/x", true),
        ("src/Directory.Build.props", "../secret/x", true),
        ("src/app/app.csproj", "Release", false),
    ] {
        let assigned = assigns(value);
        let files = [
            ("Directory.Packages.props", root),
            ("eng/Debug.props", PLAIN_PROPS),
            (file, &*assigned),
        ];
        assert_eq!(private_below(&files).1, private, "{file} {value}");
    }
}

#[test]
fn a_variable_named_tasks_is_not_the_task_container() {
    let repository = "repositories { maven { url 'https://m.corp.invalid' } }";
    for script in [
        "def tasks = project\ntasks.apply { from('feeds.gradle') }",
        "tasks = project\ntasks.apply { from('feeds.gradle') }",
        "with(project) { tasks -> tasks.apply { from('feeds.gradle') } }",
    ] {
        let fixture = Fixture::new()
            .file("build.gradle", script)
            .file("feeds.gradle", repository);
        assert!(fixture.private(EcosystemId::Gradle, "a:b"), "{script}");
    }
}

/// A `.props` or `.targets` file assigning the property `Kind`.
#[cfg(feature = "nuget")]
fn kind_of(value: &str) -> String {
    format!("<Project><PropertyGroup><Kind>{value}</Kind></PropertyGroup></Project>")
}

/// A root `Directory.Build.targets` importing whatever `Kind` names.
#[cfg(feature = "nuget")]
fn kinds_import() -> String {
    import_of(
        "$(MSBuildThisFileDirectory)eng/$(Kind).targets",
        "Condition=\"$(Kind) != ''\"",
    )
}

/// The toolset can set a property to a path, which stays below the text written before it.
#[cfg(feature = "nuget")]
#[test]
fn a_property_in_a_file_name_judges_every_file_below_the_written_directory() {
    let (targets, library) = ("Directory.Build.targets", "eng/Library.targets");
    let kinds = kinds_import();
    let set = kind_of("Library");
    let app = "src/app/app.csproj";
    let base = [(targets, &*kinds), (library, PLAIN_PROPS)];
    let public = (false, false);
    let private = (true, true);

    for extra in [
        vec![(app, &*set)],
        vec![(app, &*set), ("src/b/b.csproj", PLAIN_PROPS)],
        vec![(app, PLAIN_PROPS)],
    ] {
        assert_eq!(
            private_below(&[&base[..], &extra].concat()),
            public,
            "{extra:?}"
        );
    }
    for candidate in ["eng/Test.targets", "eng/srv/x/feeds.TARGETS"] {
        let files = [&base[..], &[(app, &*set), (candidate, MOVED_PROPS)]].concat();
        assert_eq!(private_below(&files), private, "{candidate}");
    }
    assert_eq!(private_below(&[(targets, &kinds)]), private);
    let guarded = guarded_import("eng/$(Kind).targets");
    assert_eq!(private_below(&[(targets, &guarded)]), public);
}

/// A shared import that depends on the project is judged once for each, never over merged
/// assignments.
#[cfg(feature = "nuget")]
#[test]
fn each_project_of_the_workspace_is_judged_on_its_own() {
    let (targets, library) = ("Directory.Build.targets", "eng/Library.targets");
    let kinds = kinds_import();
    let set = kind_of("Library");
    let moved = kind_of("../secret/x");
    let imports = import_of("b.props", "");
    let base = [
        (targets, &*kinds),
        (library, PLAIN_PROPS),
        ("src/app/app.csproj", &*set),
        ("secret/x.targets", MOVED_PROPS),
    ];
    for other in [
        vec![("src/b/b.csproj", &*moved)],
        vec![("src/b/b.csproj", &*imports), ("src/b/b.props", &*moved)],
        vec![("src/b/b.sqlproj", &*moved)],
    ] {
        let files = [&base[..], &other].concat();
        assert_eq!(private_below(&files), (false, true), "{other:?}");
    }
    let nested = [
        (targets, &*kinds),
        (library, PLAIN_PROPS),
        ("src/Directory.Build.props", &*set),
    ];
    assert_eq!(private_below(&nested), (false, false));
    let no_project = [(targets, &*kinds), (library, PLAIN_PROPS)];
    assert_eq!(private_by(targets, &no_project), (true, true));
}

/// A solution build overrides what a file assigns, so nothing bounds where the path starts.
#[cfg(feature = "nuget")]
#[test]
fn a_file_name_that_starts_with_a_property_is_unknown() {
    let targets = "Directory.Build.targets";
    let app = "src/app/app.csproj";
    let assigned = "<Project><PropertyGroup><SolutionDir>x</SolutionDir></PropertyGroup></Project>";
    for import in [
        import_of("$(SolutionDir)feeds.props", ""),
        guarded_import("$(SolutionDir)feeds.props"),
    ] {
        let files = [
            (targets, &*import),
            (app, assigned),
            ("sln/feeds.props", MOVED_PROPS),
            ("xfeeds.props", PLAIN_PROPS),
        ];
        assert_eq!(private_by(app, &files), (true, true), "{import}");
    }
    let optional = import_of(
        "$(SolutionDir)feeds.props",
        "Condition=\"$(SolutionDir) != ''\"",
    );
    let elsewhere = [
        (targets, &*optional),
        (app, PLAIN_PROPS),
        ("src/b/b.csproj", assigned),
        ("sln/feeds.props", MOVED_PROPS),
        ("xfeeds.props", PLAIN_PROPS),
    ];
    assert_eq!(private_by(app, &elsewhere), (true, true));
}

/// What another project assigns says nothing about what this one can be given.
#[cfg(feature = "nuget")]
#[test]
fn another_project_s_plain_value_bounds_nothing() {
    let kinds = kinds_import();
    let library = kind_of("Library");
    let moved = kind_of("../secret/x");
    let base = [
        ("Directory.Build.targets", &*kinds),
        ("eng/Library.targets", PLAIN_PROPS),
        ("src/b/b.csproj", &*library),
    ];
    let own_import = [
        ("src/app/app.csproj.user", &*moved),
        ("secret/x.targets", MOVED_PROPS),
    ];
    let further_down = [("eng/bin/Debug/x.targets", MOVED_PROPS)];
    for extra in [&own_import[..], &further_down] {
        let files = [&base[..], extra].concat();
        assert_eq!(private_below(&files), (true, true), "{extra:?}");
    }
}

/// The SDK derives such a property from paths the project sets, which can climb out of the
/// judged files.
#[cfg(feature = "nuget")]
#[test]
fn a_property_named_like_a_path_is_not_a_file_name() {
    let app = "src/app/app.csproj";
    let moved = "<Project><PropertyGroup><BaseIntermediateOutputPath>../../obj/\
                 </BaseIntermediateOutputPath></PropertyGroup></Project>";
    for property in ["IntermediateOutputPath", "OutDir", "PublishDIR"] {
        let import = import_of(
            &format!("$(MSBuildThisFileDirectory)src/app/$({property})feeds.props"),
            "",
        );
        let files = [
            (app, moved),
            ("Directory.Build.targets", &*import),
            ("src/app/x.feeds.props", PLAIN_PROPS),
        ];
        assert_eq!(private_by(app, &files), (true, true), "{property}");
    }
}

/// A tree is listed once, whatever suffix the import that asked first was looking for.
#[cfg(feature = "nuget")]
#[test]
fn a_directory_listed_for_one_import_serves_the_next() {
    let shared = import_of(
        "$(MSBuildProjectDirectory)/none.props",
        "Condition=\"Exists('$(MSBuildProjectDirectory)/none.props')\"",
    );
    let takes = |suffix: &str| {
        import_of(
            &format!("$(MSBuildThisFileDirectory)../../eng/$(Kind).{suffix}"),
            "",
        )
    };
    let (props, targets) = (takes("props"), takes("targets"));
    let files = [
        ("Directory.Build.targets", &*shared),
        ("src/a/a.csproj", &*props),
        ("src/b/b.csproj", &*targets),
        ("eng/Library.props", PLAIN_PROPS),
        ("eng/Library.targets", MOVED_PROPS),
    ];
    assert_eq!(private_by("src/a/a.csproj", &files), (false, true));
}

/// A property-dependent import can lead to one that depends on the project, or be assigned
/// a path by the project itself.
#[cfg(feature = "nuget")]
#[test]
fn a_shared_manifest_behind_a_property_is_judged_for_each_project() {
    let version = "$(MSBuildProjectDirectory)/feeds.props";
    let packages = "Directory.Packages.props";
    let app = "src/app/app.csproj";
    let flavored = "<Project><PropertyGroup><Flavor>a</Flavor></PropertyGroup>\
                    <Import Project=\"eng/$(Flavor).props\"/></Project>";
    let guarded = guarded_import(version);
    let bare = import_of(version, "");
    let named =
        |files: &[(&str, &str)]| private_by(packages, &[&[(app, PLAIN_PROPS)], files].concat());

    let reached = [
        (packages, flavored),
        ("eng/a.props", &*guarded),
        ("src/app/feeds.props", MOVED_PROPS),
    ];
    assert_eq!(named(&reached), (true, true));
    let harmless = [
        (packages, flavored),
        ("eng/a.props", &*bare),
        ("feeds.props", PLAIN_PROPS),
        ("eng/feeds.props", PLAIN_PROPS),
        ("src/app/feeds.props", MOVED_PROPS),
    ];
    assert_eq!(named(&harmless), (true, true));
    assert_eq!(
        named(&[(packages, flavored), ("eng/a.props", &guarded)]),
        (false, false)
    );

    let configured = "<Project><PropertyGroup><Configuration>../secret/x</Configuration></PropertyGroup></Project>";
    let by_configuration = import_of("eng/$(Configuration).props", "");
    let files = [
        (app, configured),
        (packages, &*by_configuration),
        ("eng/Debug.props", PLAIN_PROPS),
        ("secret/x.props", MOVED_PROPS),
    ];
    assert_eq!(private_by(packages, &files), (true, true));
    let unrelated = [(packages, PLAIN_PROPS), ("src/b/b.csproj", MOVED_PROPS)];
    assert_eq!(named(&unrelated), (false, false));
}

/// A shared manifest a project points at from elsewhere is judged with that project.
#[cfg(feature = "nuget")]
#[test]
fn a_shared_manifest_elsewhere_takes_the_directory_of_each_project() {
    let version = "$(MSBuildProjectDirectory)/feeds.props";
    let packages = "eng/Directory.Packages.props";
    let app = "src/app/app.csproj";
    let points = "<Project><PropertyGroup><DirectoryPackagesPropsPath>\
                  ../../eng/Directory.Packages.props\
                  </DirectoryPackagesPropsPath></PropertyGroup></Project>";
    let guarded = guarded_import(version);

    let pointed = [
        (app, points),
        (packages, &*guarded),
        ("src/app/feeds.props", MOVED_PROPS),
    ];
    assert_eq!(private_by(packages, &pointed), (true, false));
    let public = [(app, PLAIN_PROPS), (packages, &*guarded)];
    assert_eq!(private_by(packages, &public), (false, false));
}

const GEMS: &str = "https://gems.corp.invalid";

fn composer_config(repositories: &str) -> Fixture {
    Fixture::new().home_file(
        ".composer/config.json",
        &format!("{{\"repositories\":{repositories}}}"),
    )
}

fn maven_settings(mirrors: &str) -> Fixture {
    Fixture::new().home_file(
        ".m2/settings.xml",
        &format!("<settings><mirrors>{mirrors}</mirrors></settings>"),
    )
}

fn maven_mirror(of: &str, url: &str) -> String {
    format!("<mirror><id>corp</id><mirrorOf>{of}</mirrorOf><url>{url}</url></mirror>")
}

/// #2640: one mirror or repository in the place of the default registry is queried.
#[test]
fn a_sole_replacement_is_the_index_of_its_ecosystem() {
    let repository = format!("{{\"type\":\"composer\",\"url\":\"{GEMS}\"}}");
    let redefined = format!("{{\"packagist.org\":{repository}}}");
    let switched = format!("[{{\"packagist\":false}},{repository}]");
    let bundle = format!("---\nBUNDLE_MIRROR__ALL: \"{GEMS}/\"\n");
    let cases = [
        (EcosystemId::Composer, composer_config(&redefined)),
        (EcosystemId::Composer, composer_config(&switched)),
        (
            EcosystemId::Bundler,
            Fixture::new().var("BUNDLE_MIRROR__ALL", GEMS),
        ),
        (
            EcosystemId::Bundler,
            Fixture::new().home_file(".bundle/config", &bundle),
        ),
        (EcosystemId::Maven, maven_settings(&maven_mirror("*", GEMS))),
        (
            EcosystemId::Maven,
            Fixture::new().var("MAVEN_REPO_CENTRAL", GEMS),
        ),
    ];
    for (ecosystem, fixture) in cases {
        let route = operator_verdict(&fixture, ecosystem, true);
        let OperatorRoute::Index(index) = route else {
            panic!("{ecosystem:?} {:?}: {route:?}", fixture.env);
        };
        assert_eq!(index.expose_url(), GEMS, "{ecosystem:?}");
    }
}

/// A mirror of Central alone moves only what Central serves.
#[test]
fn a_maven_mirror_says_how_much_it_stands_in_for() {
    use deps_core::operator_routing::IndexReach;

    let cases = [
        (maven_settings(&maven_mirror("*", GEMS)), IndexReach::Every),
        (
            maven_settings(&maven_mirror("external:*", GEMS)),
            IndexReach::Every,
        ),
        (
            maven_settings(&maven_mirror("central", GEMS)),
            IndexReach::CentralRepository,
        ),
        (
            Fixture::new().var("MAVEN_REPO_CENTRAL", GEMS),
            IndexReach::CentralRepository,
        ),
    ];
    for (fixture, reach) in cases {
        let route = operator_verdict(&fixture, EcosystemId::Maven, true);
        let OperatorRoute::Index(index) = route else {
            panic!("{:?}: {route:?}", fixture.env);
        };
        assert_eq!(index.reaches().collect::<Vec<_>>(), [reach]);
    }
}

/// A `MAVEN_REPO_CENTRAL` that is not text may name any address, so no other mirror is used.
#[cfg(unix)]
#[test]
fn an_unreadable_central_variable_leaves_no_mirror() {
    use std::os::unix::ffi::OsStringExt;

    let mut fixture = maven_settings(&maven_mirror("*", GEMS));
    fixture.env = fixture.env.with_os_var(
        "MAVEN_REPO_CENTRAL",
        std::ffi::OsString::from_vec(vec![0xff]),
    );

    let route = operator_verdict(&fixture, EcosystemId::Maven, true);

    assert_matches!(route, OperatorRoute::NotPublic(_));
}

/// A machine-wide file found through a relative path counts, but its index is not used.
#[test]
fn a_machine_file_at_a_relative_path_names_no_usable_index() {
    let relative = tempfile::tempdir_in(".").unwrap();
    let name = std::path::PathBuf::from(relative.path().file_name().unwrap());
    write(
        &relative.path().join("etc/pip.conf"),
        &user_index("https://mirror.corp.invalid/simple"),
    );
    let fixture = Fixture::new();
    let config = OperatorConfig::new(None, Arc::new(fixture.env)).with_system_root(name);

    let route = config.judge(EcosystemId::Pypi, None);

    assert_matches!(route, OperatorRoute::NotPublic(_));
}

/// A machine-wide default index does not stand where pip or uv never uses it.
#[test]
fn a_public_default_of_higher_precedence_cancels_the_machine_index() {
    const MIRROR: &str = "https://mirror.corp.invalid/simple";
    const PUBLIC: &str = "https://pypi.org/simple";
    let user_pip = if cfg!(windows) {
        "pip/pip.ini"
    } else {
        ".pip/pip.conf"
    };
    let uv_default = format!("[[index]]\nurl = \"{MIRROR}\"\ndefault = true\n");
    let pip_machine = || Fixture::new().system_file("etc/pip.conf", &user_index(MIRROR));
    let uv_machine = || Fixture::new().system_file("etc/uv/uv.toml", &uv_default);
    let public = [
        pip_machine().var("PIP_INDEX_URL", PUBLIC),
        pip_machine().home_file(user_pip, &user_index(PUBLIC)),
        Fixture::new()
            .home_file(user_pip, &user_index(MIRROR))
            .var("PIP_INDEX_URL", PUBLIC),
        uv_machine().var("UV_DEFAULT_INDEX", PUBLIC),
        uv_machine().var("UV_INDEX_URL", PUBLIC),
    ];
    for fixture in public {
        let route = operator_verdict(&fixture, EcosystemId::Pypi, true);
        assert_eq!(route, OperatorRoute::Default, "{:?}", fixture.env);
    }

    let beside = format!("{}extra-index-url = {MIRROR}\n", user_index(MIRROR));
    let command = format!("{}[install]\nindex-url = {MIRROR}\n", user_index(MIRROR));
    let still_moved = [
        Fixture::new()
            .system_file("etc/pip.conf", &beside)
            .var("PIP_INDEX_URL", PUBLIC),
        Fixture::new()
            .system_file("etc/pip.conf", &command)
            .home_file(user_pip, &user_index(PUBLIC)),
        pip_machine().file(".venv/pip.conf", &user_index(PUBLIC)),
        uv_machine().file("uv.toml", &format!("index-url = \"{PUBLIC}\"\n")),
        pip_machine().var("UV_DEFAULT_INDEX", PUBLIC),
    ];
    for fixture in still_moved {
        let route = operator_verdict(&fixture, EcosystemId::Pypi, true);
        assert_ne!(route, OperatorRoute::Default, "{:?}", fixture.env);
    }
}

/// Composer reads one global home only, so settings in another directory move nothing.
#[test]
fn composer_settings_count_only_in_the_home_composer_takes() {
    let settings = format!(
        "{{\"repositories\":{{\"packagist.org\":{{\"type\":\"composer\",\"url\":\"{GEMS}\"}}}}}}"
    );
    let dot = ".composer/config.json";
    let xdg = ".config/composer/config.json";
    let verdict = |fixture: &Fixture| operator_verdict(fixture, EcosystemId::Composer, true);
    let with_xdg = |fixture: Fixture| fixture.var("XDG_SESSION_TYPE", "tty");

    let ignored = [
        Fixture::new().home_file(xdg, &settings),
        Fixture::new()
            .home_file(xdg, &settings)
            .home_file(dot, "{}"),
        with_xdg(
            Fixture::new()
                .home_file(dot, &settings)
                .home_file(xdg, "{}"),
        ),
        // `COMPOSER_HOME` replaces the defaults.
        Fixture::new()
            .home_file(dot, &settings)
            .var_in_home("COMPOSER_HOME", "composer-home"),
    ];
    for fixture in ignored {
        assert_eq!(
            verdict(&fixture),
            OperatorRoute::Default,
            "{:?}",
            fixture.env
        );
    }

    let taken = [
        with_xdg(Fixture::new().home_file(xdg, &settings)),
        with_xdg(Fixture::new().home_file(dot, &settings)),
        Fixture::new()
            .system_file("etc/xdg/unused", "")
            .home_file(xdg, &settings)
            .home_file(dot, "{}"),
    ];
    for fixture in taken {
        let route = verdict(&fixture);
        assert_matches!(route, OperatorRoute::Index(_), "{:?}", fixture.env);
    }
}

/// Anything short of one agreed replacement leaves the packages unresolved.
#[test]
fn anything_but_a_sole_replacement_keeps_packages_unresolved() {
    let repository = format!("{{\"type\":\"composer\",\"url\":\"{GEMS}\"}}");
    let other = "https://other.corp.invalid";
    let mirrored = || Fixture::new().var("BUNDLE_MIRROR__ALL", GEMS);
    let central = maven_mirror("central", GEMS);
    let cases = [
        // Packagist is still asked.
        (
            EcosystemId::Composer,
            composer_config(&format!("[{repository}]")),
        ),
        (
            EcosystemId::Composer,
            composer_config("{\"packagist.org\":false}"),
        ),
        (
            EcosystemId::Bundler,
            mirrored().var("BUNDLE_MIRROR__ALL__FALLBACK_TIMEOUT", "3"),
        ),
        (
            EcosystemId::Bundler,
            mirrored().var("BUNDLE_MIRROR__HTTPS://RUBYGEMS__ORG/", other),
        ),
        (
            EcosystemId::Bundler,
            Fixture::new().file(
                ".bundle/config",
                &format!("BUNDLE_MIRROR__ALL: \"{GEMS}\"\n"),
            ),
        ),
        (
            EcosystemId::Bundler,
            Fixture::new().var_in_workspace(
                "BUNDLE_USER_CONFIG",
                "bundle",
                &format!("BUNDLE_MIRROR__ALL: \"{GEMS}\"\n"),
            ),
        ),
        (
            EcosystemId::Maven,
            maven_settings(&maven_mirror("*,!corp", GEMS)),
        ),
        (
            EcosystemId::Maven,
            maven_settings(&format!("{central}{}", maven_mirror("*", other))),
        ),
        (
            EcosystemId::Maven,
            maven_settings(&central).var("MAVEN_REPO_CENTRAL", other),
        ),
        (
            EcosystemId::Maven,
            maven_settings(&central).file(".mvn/maven.config", "-s ci.xml"),
        ),
        (
            EcosystemId::Maven,
            Fixture::new().var("MAVEN_REPO_CENTRAL", "http://mirror.corp.invalid"),
        ),
    ];
    for (ecosystem, fixture) in cases {
        let route = operator_verdict(&fixture, ecosystem, true);
        assert_matches!(
            route,
            OperatorRoute::NotPublic(_),
            "{ecosystem:?} {:?}",
            fixture.env
        );
    }
}

#[test]
fn a_project_keeps_the_default_only_when_its_own_files_move_nothing() {
    let moved = [
        (
            EcosystemId::Pypi,
            "requirements.txt",
            "--index-url https://r.invalid/simple\nwidget\n",
        ),
        (
            EcosystemId::Bundler,
            "Gemfile",
            "source 'https://r.invalid'\n",
        ),
        (
            EcosystemId::Composer,
            "composer.json",
            r#"{"repositories":[{"type":"composer","url":"https://r.invalid"}]}"#,
        ),
        (
            EcosystemId::Maven,
            "pom.xml",
            "<project><repositories><repository><id>r</id><url>https://r.invalid</url>\
             </repository></repositories></project>",
        ),
    ];
    let name = PackageName::new("widget");
    // An operator's setting is not judged.
    let fixture = Fixture::new().var("PIP_INDEX_URL", "https://mirror.invalid/simple");
    let oracle = fixture.oracle();
    for (ecosystem, file, content) in moved {
        let path = fixture.workspace.path().join(file);
        let keeps = |content| {
            let scope = RoutingScope::Manifest {
                path: &path,
                content,
            };
            oracle.project_keeps_default(ecosystem, &name, scope)
        };
        let plain = match ecosystem {
            EcosystemId::Composer => "{}",
            EcosystemId::Maven => "<project/>",
            _ => "",
        };
        assert!(keeps(plain), "{ecosystem:?}");
        assert!(!keeps(content), "{ecosystem:?}");
    }
    assert!(oracle.project_keeps_default(EcosystemId::Dart, &name, RoutingScope::WorkspaceRoot));
    for ecosystem in [EcosystemId::Cargo, EcosystemId::Npm, EcosystemId::NuGet] {
        assert!(
            !oracle.project_keeps_default(ecosystem, &name, RoutingScope::WorkspaceRoot),
            "{ecosystem:?}"
        );
    }
}

const EXTRA: &str = "https://extra.corp.invalid/simple";

/// The `PyPI` route of `fixture` as its index URLs in lookup order, with how they are asked.
fn pypi_search(fixture: &Fixture) -> Option<(Vec<String>, SearchOrder, PublicIndex)> {
    match operator_verdict(fixture, EcosystemId::Pypi, true) {
        OperatorRoute::Search(search) => {
            let urls = search
                .members()
                .iter()
                .map(|member| member.expose_url().to_string())
                .collect();
            Some((urls, search.order(), search.public()))
        }
        OperatorRoute::Default | OperatorRoute::NotPublic(_) | OperatorRoute::Index(_) => None,
    }
}

fn urls(urls: &[&str]) -> Vec<String> {
    urls.iter().map(ToString::to_string).collect()
}

/// #2667: an extra index equal to the only one, or an empty list, adds nothing.
#[test]
fn an_extra_index_that_adds_nothing_keeps_the_index() {
    let env = || Fixture::new().var("PIP_INDEX_URL", MIRROR);
    let cases = [
        env().var("PIP_EXTRA_INDEX_URL", MIRROR),
        env().home_file(
            USER_PIP_CONF,
            &format!("[global]\nextra-index-url = {MIRROR}\n"),
        ),
        env().home_file(
            ".config/uv/uv.toml",
            &format!("index-url = \"{MIRROR}\"\nextra-index-url = []\n"),
        ),
    ];
    for fixture in cases {
        assert_eq!(
            pypi_index(&fixture).as_deref(),
            Some(MIRROR),
            "{:?}",
            fixture.env
        );
    }
}

/// #2667, plan D4: who is asked, in which order, per tool.
#[test]
fn several_indexes_are_searched_as_their_tool_reads_them() {
    use PublicIndex::{Absent, Member};
    use SearchOrder::{BestOfAll, FirstWithPackage};

    let pip_conf = format!("[global]\nindex-url = {MIRROR}\nextra-index-url =\n    {EXTRA}\n");
    let uv_default =
        format!("[[index]]\nurl = \"{MIRROR}\"\ndefault = true\n[[index]]\nurl = \"{EXTRA}\"\n");
    let pdm = format!("[pypi]\nurl = \"{MIRROR}\"\n[pypi.corp]\nurl = \"{EXTRA}\"\n");
    let cases = [
        (
            Fixture::new().var("PIP_EXTRA_INDEX_URL", EXTRA),
            (urls(&[EXTRA]), BestOfAll, Member),
        ),
        (
            Fixture::new().home_file(USER_PIP_CONF, &pip_conf),
            (urls(&[MIRROR, EXTRA]), BestOfAll, Absent),
        ),
        (
            Fixture::new()
                .var("PIP_INDEX_URL", MIRROR)
                .var("PIP_EXTRA_INDEX_URL", "https://pypi.org/simple"),
            (urls(&[MIRROR]), BestOfAll, Member),
        ),
        (
            Fixture::new().home_file(".config/uv/uv.toml", &uv_default),
            (urls(&[EXTRA, MIRROR]), FirstWithPackage, Absent),
        ),
        (
            Fixture::new().var("UV_INDEX", &format!("corp={EXTRA} {MIRROR}")),
            (urls(&[EXTRA, MIRROR]), FirstWithPackage, Member),
        ),
        (
            Fixture::new().home_file(".config/pdm/config.toml", &pdm),
            (urls(&[MIRROR, EXTRA]), BestOfAll, Absent),
        ),
    ];
    for (fixture, expected) in cases {
        assert_eq!(pypi_search(&fixture), Some(expected), "{:?}", fixture.env);
    }
}

/// #2667: what a search cannot follow keeps the packages unresolved.
#[test]
fn a_search_that_cannot_be_followed_is_not_made() {
    let extra = || Fixture::new().var("UV_INDEX", EXTRA);
    let entry = |rest: &str| format!("[[index]]\nurl = \"{EXTRA}\"\n{rest}\n");
    let nine = (0..9)
        .map(|n| format!("https://i{n}.corp.invalid/simple"))
        .collect::<Vec<_>>()
        .join(" ");
    let cases = [
        extra().var("UV_INDEX_STRATEGY", "unsafe-best-match"),
        extra().var("UV_PROXY_INDEX_CORP", MIRROR),
        extra().var("UV_NO_INDEX", "1"),
        extra().var("PIP_EXTRA_INDEX_URL", MIRROR),
        extra().home_file(
            ".config/uv/uv.toml",
            "index-strategy = \"unsafe-first-match\"",
        ),
        extra().file(
            "pyproject.toml",
            "[tool.uv]\nindex-strategy = \"unsafe-best-match\"",
        ),
        extra().file("uv.toml", &entry("")),
        Fixture::new().var("PIP_EXTRA_INDEX_URL", &nine),
        Fixture::new().var("PIP_EXTRA_INDEX_URL", "http://extra.corp.invalid/simple"),
        Fixture::new().var("UV_INDEX", &format!("https://pypi.org/simple {EXTRA}")),
        Fixture::new().home_file(".config/uv/uv.toml", &entry("format = \"flat\"")),
        Fixture::new().home_file(".config/uv/uv.toml", &entry("ignore-error-codes = [401]")),
        Fixture::new()
            .home_file(
                ".config/pdm/config.toml",
                &format!("[pypi.corp]\nurl = \"{EXTRA}\""),
            )
            .file(
                "pyproject.toml",
                "[tool.pdm.resolution]\nrespect-source-order = true",
            ),
        Fixture::new().home_file(
            ".config/pdm/config.toml",
            &format!("[pypi.corp]\nurl = \"{EXTRA}\"\nverify_ssl = false"),
        ),
        // PDM then reads no index of its configuration.
        Fixture::new().home_file(
            ".config/pdm/config.toml",
            &format!(
                "[pypi]\nurl = \"{MIRROR}\"\nignore_stored_index = true\n\
                 [pypi.corp]\nurl = \"{EXTRA}\"\n"
            ),
        ),
        Fixture::new().var("PDM_PYPI_URL", MIRROR).home_file(
            ".config/pdm/config.toml",
            "[pypi]\nignore_stored_index = true",
        ),
    ];
    for fixture in cases {
        assert_eq!(pypi_search(&fixture), None, "{:?}", fixture.env);
        assert_index_unused(&fixture);
    }
}

/// A public index written with a login as the default one is the public member of a search.
#[test]
fn a_public_default_with_a_login_is_the_public_member() {
    let public = "https://user:s3cr3t@pypi.org/simple";
    let cases = [
        (
            Fixture::new()
                .var("PIP_INDEX_URL", public)
                .var("PIP_EXTRA_INDEX_URL", EXTRA),
            SearchOrder::BestOfAll,
        ),
        (
            Fixture::new()
                .var("UV_DEFAULT_INDEX", public)
                .var("UV_INDEX", EXTRA),
            SearchOrder::FirstWithPackage,
        ),
    ];
    for (fixture, order) in cases {
        let OperatorRoute::Search(search) = login_verdict(&fixture) else {
            panic!("not a search: {:?}", fixture.env);
        };
        let members: Vec<&str> = search
            .members()
            .iter()
            .map(OperatorIndex::expose_url)
            .collect();
        assert_eq!(
            (members, search.order(), search.public()),
            (vec![EXTRA], order, PublicIndex::Member),
            "{:?}",
            fixture.env
        );
    }
}

/// uv reads only the file `UV_CONFIG_FILE` names, and with `UV_NO_CONFIG` none it would find
/// itself, so the indexes of the other `uv.toml` files are not searched.
#[test]
fn a_uv_toml_uv_does_not_read_adds_no_index() {
    const IGNORED: &str = "extra-index-url = [\"https://ignored.corp.invalid/simple\"]\n";
    let found = || {
        Fixture::new()
            .home_file(".config/uv/uv.toml", IGNORED)
            .system_file("etc/uv/uv.toml", IGNORED)
    };
    let named = || {
        found()
            .home_file("named.toml", &format!("index-url = \"{MIRROR}\"\n"))
            .var_in_home("UV_CONFIG_FILE", "named.toml")
    };
    let no_config = || found().var("UV_NO_CONFIG", "1");

    for fixture in [
        named(),
        named().var("UV_NO_CONFIG", "true"),
        no_config().var("UV_DEFAULT_INDEX", MIRROR),
    ] {
        let route = operator_verdict(&fixture, EcosystemId::Pypi, true);
        assert_matches!(
            &route,
            OperatorRoute::Index(index) if index.expose_url() == MIRROR,
            "{:?}",
            fixture.env
        );
    }
    assert_eq!(
        operator_verdict(&no_config(), EcosystemId::Pypi, true),
        OperatorRoute::Default
    );
    for fixture in [found(), found().var("UV_NO_CONFIG", "0")] {
        assert_ne!(
            operator_verdict(&fixture, EcosystemId::Pypi, true),
            OperatorRoute::Default,
            "{:?}",
            fixture.env
        );
    }
}

/// For an adapter that never sends it, a login written in the public index's URL changes
/// nothing, wherever the URL is set; for one that reads no login it is a reroute.
#[test]
fn a_login_in_the_public_index_url_is_ignored_only_by_an_adapter_that_reads_logins() {
    let public = "https://u:t@pypi.org/simple";
    let named = format!("public={public}");
    let cases = [
        Fixture::new().var("PIP_INDEX_URL", public),
        Fixture::new().var("PIP_PYPI_URL", public),
        Fixture::new().var("PIP_EXTRA_INDEX_URL", public),
        Fixture::new().var("UV_INDEX", &named),
        Fixture::new().var("UV_EXTRA_INDEX_URL", public),
        Fixture::new().home_file(
            ".config/pip/pip.conf",
            &format!("[global]\nextra-index-url = {public}\n"),
        ),
        Fixture::new().home_file(
            ".config/pip/pip.conf",
            &format!("[install]\nindex-url = {public}\n"),
        ),
        Fixture::new().home_file(
            ".config/uv/uv.toml",
            &format!("[[index]]\nurl = \"{public}\"\n"),
        ),
        Fixture::new().home_file(
            ".config/uv/uv.toml",
            &format!("extra-index-url = [\"{public}\"]\n"),
        ),
        Fixture::new().home_file(
            ".config/pdm/config.toml",
            &format!("[pypi.public]\nurl = \"{public}\"\n"),
        ),
    ];
    for fixture in cases {
        assert_eq!(
            login_verdict(&fixture),
            OperatorRoute::Default,
            "{:?}",
            fixture.env
        );
        assert_matches!(
            withheld_verdict(&fixture),
            OperatorRoute::NotPublic(_),
            "{:?}",
            fixture.env
        );
    }
}

/// pip takes the variable over the file, so the file's index is never used.
#[test]
fn a_public_variable_with_a_login_overrides_a_file_default() {
    let fixture = Fixture::new()
        .var("PIP_INDEX_URL", "https://u:t@pypi.org/simple")
        .home_file(
            ".config/pip/pip.conf",
            &format!("[global]\nindex-url = {MIRROR}\n"),
        );

    assert_eq!(login_verdict(&fixture), OperatorRoute::Default);
}

/// #2667: an explicit uv index serves only the packages bound to it.
#[test]
fn an_explicit_uv_index_is_no_member() {
    let explicit = format!("[[index]]\nname = \"pinned\"\nurl = \"{EXTRA}\"\nexplicit = true\n");
    let fixture = Fixture::new()
        .var("UV_DEFAULT_INDEX", MIRROR)
        .home_file(".config/uv/uv.toml", &explicit);

    assert_eq!(pypi_index(&fixture).as_deref(), Some(MIRROR));
}

/// #2667: a project file naming the public index adds it to no search, and hides none of the
/// operator's indexes.
#[test]
fn a_project_file_cannot_add_the_public_index() {
    let public = "https://pypi.org/simple";
    let cases = [
        Fixture::new().var("PIP_INDEX_URL", MIRROR).file(
            ".venv/pip.conf",
            &format!("[global]\nextra-index-url = {public}\n"),
        ),
        Fixture::new()
            .var("UV_INDEX_URL", MIRROR)
            .file("uv.toml", &format!("extra-index-url = [\"{public}\"]\n")),
        Fixture::new()
            .var("PDM_PYPI_URL", MIRROR)
            .file("pdm.toml", &format!("[pypi.mine]\nurl = \"{public}\"\n")),
    ];
    for fixture in cases {
        assert_eq!(
            pypi_index(&fixture).as_deref(),
            Some(MIRROR),
            "{:?}",
            fixture.env
        );
    }
}
