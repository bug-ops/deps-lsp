//! #2506: the grammar-variant regression corpus. Every ecosystem supplies declaration forms a
//! parser must not drop silently, and requirement text its renderers must or must not be handed.

#![cfg(all(
    feature = "cargo",
    feature = "npm",
    feature = "pypi",
    feature = "go",
    feature = "bundler",
    feature = "dart",
    feature = "maven",
    feature = "gradle",
    feature = "swift",
    feature = "composer",
    feature = "nuget",
    feature = "deno",
    feature = "github-actions",
    feature = "gitlab-ci",
    feature = "pre-commit"
))]

use std::sync::Arc;

use deps_core::ecosystem::parse_manifest_blocking;
use deps_core::edit::{floor_safe_replacement_text, replacement_text};
use deps_core::lsp_helpers::{DependencyFormatter, ProbeDependency, RequirementGate};
use deps_core::net_policy::{MapEnv, RegistryEnvironment};
use deps_core::parser::DependencySource;
use deps_core::policy_config::PolicyConfig;
use deps_core::{ConcreteVersion, EcosystemId, EcosystemRegistry, HttpCache, PackageName};
use deps_engine::setup::{EcosystemRuntime, register_ecosystems};
use deps_github_actions::{GitTagsFlavor, GithubActionsFormatter};

/// One manifest holding a single declaration.
type Declaration = (&'static str, &'static str);

const fn gradle(script: &'static str) -> Declaration {
    ("build.gradle", script)
}

const fn kotlin(script: &'static str) -> Declaration {
    ("build.gradle.kts", script)
}

#[expect(clippy::too_many_lines, reason = "one data row per declaration form")]
fn declarations(ecosystem: EcosystemId) -> Vec<Declaration> {
    match ecosystem {
        EcosystemId::Cargo => [
            "[dependencies]\nserde = \"1\"\n",
            "[dependencies]\nserde = { version = \"1\", features = [\"derive\"] }\n",
            "[dependencies.serde]\nversion = \"1\"\n",
            "[target.'cfg(unix)'.dependencies]\nlibc = \"0.2\"\n",
            "[workspace.dependencies]\nserde = \"1\"\n",
            "[dependencies]\nserde = 1\n",
        ]
        .map(|content| ("Cargo.toml", content))
        .to_vec(),
        EcosystemId::Npm => [
            r#"{"dependencies":{"a":"^1.0.0"}}"#,
            r#"{"devDependencies":{"a":"npm:b@^1.0.0"}}"#,
            r#"{"optionalDependencies":{"a":"github:u/r"}}"#,
            r#"{"dependencies":{"a":1}}"#,
        ]
        .map(|content| ("package.json", content))
        .to_vec(),
        EcosystemId::Pypi => vec![
            ("requirements.txt", "requests>=2\n"),
            ("requirements.txt", "requests == 2.0  # pinned\n"),
            (
                "requirements.txt",
                "requests[security]>=2; python_version > '3'\n",
            ),
            (
                "pyproject.toml",
                "[project]\nname = 'x'\ndependencies = ['requests>=2']\n",
            ),
            (
                "pyproject.toml",
                "[tool.poetry.dependencies]\nrequests = \"^2\"\n",
            ),
        ],
        EcosystemId::Go => [
            "module m\nrequire a.com/b v1.0.0\n",
            "module m\nrequire (\n\ta.com/b v1.0.0 // indirect\n)\n",
            "module m\nreplace a.com/b => a.com/c v1.0.0\n",
        ]
        .map(|content| ("go.mod", content))
        .to_vec(),
        EcosystemId::Bundler => [
            "gem 'rails', '~> 7.0'\n",
            "gem(\"rails\", \">= 6\", \"< 8\")\n",
            "gem 'rails', git: 'https://example.com/r.git'\n",
            "group :test do\n  gem 'rspec'\nend\n",
        ]
        .map(|content| ("Gemfile", content))
        .to_vec(),
        EcosystemId::Dart => [
            "name: x\ndependencies:\n  http: ^1.0.0\n",
            "name: x\ndev_dependencies:\n  test: any\n",
            "name: x\ndependencies:\n  http:\n    hosted: https://example.com\n    version: ^1.0.0\n",
            "name: x\ndependencies:\n  http:\n    git: https://example.com/r.git\n",
        ]
        .map(|content| ("pubspec.yaml", content))
        .to_vec(),
        EcosystemId::Maven => [
            "<project><dependencies><dependency><groupId>a</groupId><artifactId>b</artifactId>\
             <version>1.0</version></dependency></dependencies></project>",
            "<project><dependencyManagement><dependencies><dependency><groupId>a</groupId>\
             <artifactId>b</artifactId><version>1.0</version></dependency></dependencies>\
             </dependencyManagement></project>",
            "<project><build><plugins><plugin><groupId>a</groupId><artifactId>b</artifactId>\
             <version>1.0</version></plugin></plugins></build></project>",
        ]
        .map(|content| ("pom.xml", content))
        .to_vec(),
        EcosystemId::Gradle => vec![
            gradle("dependencies {\n    implementation 'a:b:1.0'\n}\n"),
            // #2438
            kotlin("dependencies {\n    \"implementation\"(\"a:b:1.0\")\n}\n"),
            kotlin("dependencies {\n    add(\"implementation\", \"a:b:1.0\")\n}\n"),
            gradle("dependencies {\n    add('implementation', 'a:b:1.0')\n}\n"),
            gradle("dependencies {\n    'implementation'('a:b:1.0')\n}\n"),
            gradle("dependencies.implementation 'a:b:1.0'\n"),
            gradle("dependencies.add('implementation', 'a:b:1.0')\n"),
            // #2439
            gradle("dependencies {\n    providedCompile 'a:b:1.0'\n}\n"),
            gradle("dependencies {\n    runtime 'a:b:1.0'\n}\n"),
            gradle("dependencies {\n    developmentOnly 'a:b:1.0'\n}\n"),
            gradle("dependencies {\n    myConf 'a:b:1.0'\n}\n"),
            // #2441
            gradle("dependencies {\n    testImplementation(testFixtures('a:b:1.0'))\n}\n"),
            gradle("dependencies {\n    implementation(true ? 'a:b:1.0' : 'c:d:2.0')\n}\n"),
            kotlin("val dep = \"a:b:1.0\"\ndependencies {\n    implementation(dep)\n}\n"),
            kotlin("dependencies {\n    implementation(kotlin(\"stdlib\", \"1.3.0\"))\n}\n"),
            kotlin(
                "dependencies {\n    listOf(\"a:b:1.0\").forEach { implementation(it) }\n}\n",
            ),
            kotlin("with(dependencies) { implementation(\"a:b:1.0\") }\n"),
        ],
        EcosystemId::Swift => [
            "let package = Package(dependencies: [\n\
             .package(url: \"https://github.com/a/b.git\", from: \"1.0.0\")])\n",
            "let package = Package(dependencies: [\n\
             .package(url: \"https://github.com/a/b.git\", exact: \"1.0.0\")])\n",
            "let package = Package(dependencies: [\n\
             .package(url: \"https://github.com/a/b.git\", \"1.0.0\"..<\"2.0.0\")])\n",
            "let package = Package(dependencies: [\n\
             .package(url: \"https://github.com/a/b.git\", .upToNextMinor(from: \"1.0.0\"))])\n",
            "let package = Package(dependencies: [\n\
             .package(url: \"https://github.com/a/b.git\", branch: \"main\")])\n",
        ]
        .map(|content| ("Package.swift", content))
        .to_vec(),
        EcosystemId::Composer => [
            r#"{"require":{"a/b":"^1.0"}}"#,
            r#"{"require-dev":{"a/b":"1.0@beta"}}"#,
            r#"{"require":{"a/b":"dev-main as 1.0.0"}}"#,
            r#"{"require":{"a/b":1}}"#,
        ]
        .map(|content| ("composer.json", content))
        .to_vec(),
        EcosystemId::NuGet => vec![
            (
                "App.csproj",
                r#"<Project><ItemGroup><PackageReference Include="A" Version="1.0.0" /></ItemGroup></Project>"#,
            ),
            (
                "App.csproj",
                r#"<Project><ItemGroup><PackageReference Include="A"><Version>1.0.0</Version></PackageReference></ItemGroup></Project>"#,
            ),
            (
                "Directory.Packages.props",
                r#"<Project><ItemGroup><PackageVersion Include="A" Version="1.0.0" /></ItemGroup></Project>"#,
            ),
            // #2464
            (
                "Directory.Packages.props",
                r#"<Project><ItemGroup><GlobalPackageReference Include="A" Version="1.0.0" /></ItemGroup></Project>"#,
            ),
            (
                "App.csproj",
                r#"<Project><ItemGroup><PackageDownload Include="A" Version="[1.0.0]" /></ItemGroup></Project>"#,
            ),
            (
                "packages.config",
                r#"<packages><package id="A" version="1.0.0" /></packages>"#,
            ),
        ],
        EcosystemId::Deno => [
            r#"{"imports":{"express":"npm:express@4.0.0"}}"#,
            r#"{"imports":{"@std/path":"jsr:@std/path@1.0.0"}}"#,
            // #2462
            r#"{"imports":{"express/":"npm:/express@4.0.0/"}}"#,
            r#"{"scopes":{"./vendor/":{"lodash":"npm:lodash@4.17.4"}}}"#,
        ]
        .map(|content| ("deno.json", content))
        .to_vec(),
        EcosystemId::GithubActions => [
            "jobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n",
            "jobs:\n  a:\n    steps:\n      - uses: actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # v4.0.0\n",
            "jobs:\n  a:\n    uses: o/r/.github/workflows/x.yml@main\n",
        ]
        .map(|content| (".github/workflows/ci.yml", content))
        .to_vec(),
        EcosystemId::GitlabCi => [
            "include:\n  - component: gitlab.com/g/p/c@1.0.0\n",
            "include:\n  - project: g/p\n    ref: v1.0.0\n    file: /a.yml\n",
        ]
        .map(|content| (".gitlab-ci.yml", content))
        .to_vec(),
        EcosystemId::PreCommit => [
            "repos:\n  - repo: https://github.com/psf/black\n    rev: v24.1.0\n    hooks:\n      - id: black\n",
            "repos:\n  - repo: https://github.com/psf/black\n    rev: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  # frozen: v24.1.0\n    hooks:\n      - id: black\n",
        ]
        .map(|content| (".pre-commit-config.yaml", content))
        .to_vec(),
    }
}

/// #2506: no declaration form vanishes; each is a dependency or a reported invalid one.
#[tokio::test]
async fn every_declaration_form_is_read_or_reported() {
    let registry = EcosystemRegistry::new();
    let runtime = EcosystemRuntime::from_policy(
        &PolicyConfig::default(),
        &RegistryEnvironment::read(&MapEnv::new()),
    );
    register_ecosystems(&registry, Arc::new(HttpCache::new()), &runtime);
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().canonicalize().expect("canonical root");

    let mut dropped = Vec::new();
    for &id in EcosystemId::ALL {
        for (file, content) in declarations(id) {
            let uri = url::Url::from_file_path(root.join(file)).expect("file url");
            let ecosystem = registry.for_uri_blocking(&uri, None).expect("routed");
            assert_eq!(ecosystem.ecosystem_id(), id, "{file}");
            let parsed = parse_manifest_blocking(&ecosystem, content, &uri)
                .await
                .expect("parse");
            if parsed.dependencies().is_empty() && parsed.invalid_declarations().is_empty() {
                dropped.push(format!("{id:?} {content:?}"));
            }
        }
    }

    assert!(
        dropped.is_empty(),
        "silently skipped:\n{}",
        dropped.join("\n")
    );
}

/// Text the ecosystem recognises, beyond the rows of the acceptance tests.
fn recognised(ecosystem: EcosystemId) -> &'static [&'static str] {
    match ecosystem {
        EcosystemId::Cargo => &["1", ">= 1.0, < 2", "~1.2", "=1.0.0-rc.1+build", "1.x"],
        EcosystemId::Npm => &[
            "x",
            ">= 1.0",
            "1.0.0 - 2.0.0 || >=3",
            "^x",
            "^*",
            "~> 1.2",
            "=v1.0",
            "1.2.3-rc.1+b",
        ],
        EcosystemId::Deno => &[
            "5",
            ">=1.0.0 <2.0.0",
            "^x",
            "^*",
            "~> 1.2",
            "=v1.0",
            "1.2.3-rc.1+b",
        ],
        EcosystemId::Bundler => &["~> 2.0", ">= 5.0, < 6.0", "7.0.0.rc1", "!= 1.0"],
        EcosystemId::Swift => &["1.0.0", ">=1.0.0, <1.1.0", "=1.0.0"],
        EcosystemId::Dart => &["any", ">=1.2.0 <2.0.0", "^1.0.0+3"],
        EcosystemId::Composer => &[
            "^5.0 @beta",
            "@dev",
            "*",
            "2.*@beta",
            "v3.28.0",
            "^1.0 || ^2.0",
        ],
        EcosystemId::Pypi => &["1.0+cu118", "1!2.0", "^2.0 || ^3.0", "==1.0.*"],
        EcosystemId::Go => &["v0.0.0-20200101000000-abcdefabcdef"],
        EcosystemId::NuGet => &["*", "1.0.0-rc.*", "[1.0.0]", "(,2.0]"],
        EcosystemId::Maven => &["r09", "(,1.0],[1.2,)", "[1.0,2.0),[3.0,4.0]"],
        EcosystemId::Gradle => &[
            "1.+",
            "latest.integration",
            "latest.milestone",
            "latest.release",
            "[1.0.0]!!",
            "[1.7,1.8[!!1.7.25",
            "(,1.0],[2.0,)",
        ],
        EcosystemId::GithubActions | EcosystemId::PreCommit => &[
            "v4.1.1",
            "release/v4",
            "0123456789012345678901234567890123456789",
        ],
        EcosystemId::GitlabCi => &["~latest", "1.0", "feature/x"],
    }
}

/// Text the ecosystem must never hand to a renderer, beyond the acceptance tests' shared list.
fn refused(ecosystem: EcosystemId) -> &'static [&'static str] {
    match ecosystem {
        EcosystemId::Cargo => &[
            "",
            "^",
            "1.0 -",
            ">=",
            "v1.0.0",
            "==1.0.0",
            "!=1.0.0",
            "~>1.0",
            "^1.0.0.0",
            "1.0 || 2.0",
        ],
        EcosystemId::Swift => &[
            "",
            "^",
            "1.0 -",
            ">=",
            "v1.0.0",
            "==1.0.0",
            "~>1.0",
            "!=1.0.0",
            "1.0 || 2.0",
        ],
        EcosystemId::Dart => &[
            "",
            "^",
            "1.0 -",
            ">=",
            "~1.0",
            "~>1.0",
            "==1.0.0",
            "!=1.0.0",
            "=1.0.0",
            "v1.0.0",
            "1.0 || 2.0",
            ">=1.0, <2.0",
            "1.0.0 - 2.0.0",
        ],
        EcosystemId::Npm | EcosystemId::Deno => &[
            "workspace:^",
            "latest",
            "file:../a",
            "u/r",
            "==1.0.0",
            "!=1.0.0",
            "!= 1.0",
            ">=1.0,<2.0",
            ">=1.0, <2.0",
            "1.0 | 2.0",
            "^1.0.0.0",
        ],
        EcosystemId::Bundler => &[
            "~>",
            "*",
            "master",
            "~1.0",
            "^1.0",
            "^1.0.0.0",
            "==1.0",
            ">= x",
            "1.0 || 2.0",
            "1.0.0 - 2.0.0",
        ],
        EcosystemId::Composer => &[
            "2.x-dev",
            "^é",
            "1.0 as 2.0",
            "self.version",
            "~>1.0",
            "~=1.0",
            "===1.0",
        ],
        EcosystemId::Pypi => &["~=3", "not a version"],
        EcosystemId::Go => &["1.0.0", ">=v1.0.0", "latest", "v"],
        EcosystemId::NuGet => &["x.*", "(1.0)", "[1.0,2.0),[3.0,)", "$(Version)"],
        EcosystemId::Maven => &["LATEST", "RELEASE", "]1.0,2.0]", "1.+:x", "[,]"],
        EcosystemId::Gradle => &[
            "latest",
            "LATEST",
            "RELEASE",
            "[latest.release,2.0)",
            "!!",
            "1.0!!x:y",
        ],
        EcosystemId::GithubActions | EcosystemId::PreCommit | EcosystemId::GitlabCi => {
            &["", "a b", "v1,v2", ">=1.0"]
        }
    }
}

const FRAGMENTS: [&str; 30] = [
    "", " ", "^", "~", ">=", "<", "=", "!", "1", ".0", "v", "x", "*", "-", "+", "!!", "[", "]",
    "(", ")", ",", "|", "@beta", "#", ":", "latest", "any", "$", "{", "é",
];

/// Every concatenation of three fragments.
fn generated() -> impl Iterator<Item = String> {
    FRAGMENTS.iter().flat_map(|a| {
        FRAGMENTS
            .iter()
            .flat_map(move |b| FRAGMENTS.iter().map(move |c| [*a, b, c].concat()))
    })
}

fn check<F: DependencyFormatter>(formatter: &F, id: EcosystemId) {
    let dep = F::Dep::probe(PackageName::new("owner/pkg"), DependencySource::Registry);
    let target = ConcreteVersion::new("99.0.0");
    for text in recognised(id) {
        assert!(
            formatter.recognise_requirement(text).is_some(),
            "{id:?} must recognise {text:?}"
        );
    }
    for text in refused(id) {
        assert!(
            formatter.recognise_requirement(text).is_none(),
            "{id:?} must refuse {text:?}"
        );
    }
    // Also proves the renderers do not panic on anything that is recognised.
    let generated = generated().chain(recognised(id).iter().map(ToString::to_string));
    for text in generated {
        let rewrites = [
            replacement_text(formatter, &dep, &target, &text),
            floor_safe_replacement_text(formatter, &dep, &target, &text),
        ];
        assert!(
            formatter.recognise_requirement(&text).is_some() || rewrites == [None, None],
            "{id:?} {text:?} is not recognised but rewritten to {rewrites:?}"
        );
    }
}

/// #2506: requirement text without the recognition token is never rewritten.
#[test]
fn only_recognised_requirement_text_is_rewritten() {
    for &id in EcosystemId::ALL {
        match id {
            EcosystemId::Cargo => check(&deps_cargo::CargoFormatter, id),
            EcosystemId::Npm => check(&deps_npm::NpmFormatter, id),
            EcosystemId::Pypi => check(&deps_pypi::PypiFormatter, id),
            EcosystemId::Go => check(&deps_go::GoFormatter, id),
            EcosystemId::Bundler => check(&deps_bundler::BundlerFormatter, id),
            EcosystemId::Dart => check(&deps_dart::DartFormatter, id),
            EcosystemId::Maven => check(&deps_maven::MavenFormatter, id),
            EcosystemId::Gradle => check(&deps_gradle::GradleFormatter, id),
            EcosystemId::Swift => check(&deps_swift::SwiftFormatter::default(), id),
            EcosystemId::Composer => check(&deps_composer::ComposerFormatter, id),
            EcosystemId::NuGet => check(&deps_nuget::NuGetFormatter, id),
            EcosystemId::Deno => check(&deps_deno::DenoFormatter, id),
            EcosystemId::GithubActions => {
                check(&GithubActionsFormatter::new(Arc::default()), id);
            }
            EcosystemId::PreCommit => check(
                &GithubActionsFormatter::new(Arc::default()).with_flavor(GitTagsFlavor::PreCommit),
                id,
            ),
            EcosystemId::GitlabCi => check(
                &deps_gitlab_ci::GitlabCiFormatter::new(Arc::default(), Arc::default()),
                id,
            ),
        }
    }
}
