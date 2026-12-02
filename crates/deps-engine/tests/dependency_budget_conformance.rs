//! #2315: in every ecosystem, invalid declarations never take a dependency slot, so a valid
//! dependency declared after more than `MAX_DEPENDENCIES_PER_DOCUMENT` invalid ones is still
//! parsed and the document is not reported as truncated.
//!
//! Every production `DependencyBudget::allow()` call site that consumes the dependency budget
//! for a declaration that can be invalid needs a [`RowId`] here (the reviewer checks it). The Go
//! replace-target site is the exception: it only ever sees valid in-effect targets, and its cap
//! is covered by `test_replace_targets_are_bound_by_the_dependency_budget` in `deps-go`. A row whose ecosystem is outside the batch
//! that introduced this test and that still fails is listed in [`known_gap`]; the test then
//! asserts that the row keeps failing, so fixing it forces the marker's removal.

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
#![expect(clippy::expect_used, reason = "test code")]

use std::fmt::Write as _;
use std::sync::Arc;

use deps_core::ecosystem::parse_manifest_blocking;
use deps_core::net_policy::{MapEnv, RegistryEnvironment};
use deps_core::policy_config::PolicyConfig;
use deps_core::{EcosystemId, EcosystemRegistry, HttpCache, MAX_DEPENDENCIES_PER_DOCUMENT};
use deps_engine::setup::{EcosystemRuntime, register_ecosystems};

const INVALID: usize = MAX_DEPENDENCIES_PER_DOCUMENT + 1;

/// One production call site (or entry point) that consumes the dependency budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RowId {
    CargoDependencies,
    NpmPackageJson,
    NpmPnpmWorkspace,
    DenoImports,
    PypiRequirements,
    PypiPep621,
    PypiDependencyGroups,
    PypiPoetryTable,
    PypiPipfile,
    GoRequire,
    GoReplace,
    GoExclude,
    BundlerGemfile,
    DartWrongSectionNotice,
    DartDependencies,
    MavenPom,
    ComposerJson,
    GradleVersionCatalog,
    GradleGroovy,
    GradleKotlin,
    GradleKotlinNoVersion,
    GradleKotlinPlatform,
    GradleKotlinPlatformNoVersion,
    GradleSettingsPlugins,
    SwiftPackage,
    NugetProject,
    NugetPackageVersion,
    NugetPackagesConfig,
    GithubActionsWorkflow,
    PreCommitConfig,
    GitlabCiConfig,
}

/// A manifest of [`INVALID`] invalid entries followed by one valid dependency.
struct Row {
    path: &'static str,
    content: String,
    valid_dependency: &'static str,
}

fn repeated(count: usize, line: impl Fn(usize) -> String) -> String {
    let mut out = String::new();
    for index in 0..count {
        writeln!(out, "{}", line(index)).expect("write to string");
    }
    out
}

fn rows(id: EcosystemId) -> &'static [RowId] {
    match id {
        EcosystemId::Cargo => &[RowId::CargoDependencies],
        EcosystemId::Npm => &[RowId::NpmPackageJson, RowId::NpmPnpmWorkspace],
        EcosystemId::Deno => &[RowId::DenoImports],
        EcosystemId::Pypi => &[
            RowId::PypiRequirements,
            RowId::PypiPep621,
            RowId::PypiDependencyGroups,
            RowId::PypiPoetryTable,
            RowId::PypiPipfile,
        ],
        EcosystemId::Go => &[RowId::GoRequire, RowId::GoReplace, RowId::GoExclude],
        EcosystemId::Bundler => &[RowId::BundlerGemfile],
        EcosystemId::Dart => &[RowId::DartWrongSectionNotice, RowId::DartDependencies],
        EcosystemId::Maven => &[RowId::MavenPom],
        EcosystemId::Composer => &[RowId::ComposerJson],
        EcosystemId::Gradle => &[
            RowId::GradleVersionCatalog,
            RowId::GradleGroovy,
            RowId::GradleKotlin,
            RowId::GradleKotlinNoVersion,
            RowId::GradleKotlinPlatform,
            RowId::GradleKotlinPlatformNoVersion,
            RowId::GradleSettingsPlugins,
        ],
        EcosystemId::Swift => &[RowId::SwiftPackage],
        EcosystemId::NuGet => &[
            RowId::NugetProject,
            RowId::NugetPackageVersion,
            RowId::NugetPackagesConfig,
        ],
        EcosystemId::GithubActions => &[RowId::GithubActionsWorkflow],
        EcosystemId::PreCommit => &[RowId::PreCommitConfig],
        EcosystemId::GitlabCi => &[RowId::GitlabCiConfig],
    }
}

/// A Kotlin build script of [`INVALID`] non-dependency configurations in one syntactic shape,
/// followed by one valid dependency in the same shape.
fn kotlin_row(invalid: impl Fn(usize) -> String, valid: &str) -> Row {
    Row {
        path: "build.gradle.kts",
        content: format!(
            "dependencies {{\n{}    {valid}\n}}\n",
            repeated(INVALID, |i| format!("    {}", invalid(i)))
        ),
        valid_dependency: "org.junit:junit",
    }
}

fn fixture(id: RowId) -> Row {
    match id {
        RowId::CargoDependencies => Row {
            path: "Cargo.toml",
            content: format!(
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\n[dependencies]\n{}serde = \"1.0.0\"\n",
                repeated(INVALID, |i| format!("a{i:06} = 5"))
            ),
            valid_dependency: "serde",
        },
        RowId::NpmPackageJson => Row {
            path: "package.json",
            content: format!(
                "{{\"dependencies\": {{{}\"left-pad\": \"1.0.0\"}}}}",
                (0..INVALID).fold(String::new(), |mut out, i| {
                    write!(out, "\"a{i:06}\": 5,").expect("write to string");
                    out
                })
            ),
            valid_dependency: "left-pad",
        },
        RowId::NpmPnpmWorkspace => Row {
            path: "pnpm-workspace.yaml",
            content: format!(
                "packages:\n  - 'pkgs/*'\ncatalog:\n{}  left-pad: 1.0.0\n",
                repeated(INVALID, |i| format!("  a{i:06}: [1]"))
            ),
            valid_dependency: "left-pad",
        },
        RowId::DenoImports => Row {
            path: "deno.json",
            content: format!(
                "{{\"imports\": {{{}\"chalk\": \"npm:chalk@5.0.0\"}}}}",
                (0..INVALID).fold(String::new(), |mut out, i| {
                    write!(out, "\"a{i:06}\": 5,").expect("write to string");
                    out
                })
            ),
            valid_dependency: "chalk",
        },
        RowId::PypiRequirements => Row {
            path: "requirements.txt",
            content: format!(
                "{}requests==2.0.0\n",
                repeated(INVALID, |i| format!("a{i:06} ===== bad"))
            ),
            valid_dependency: "requests",
        },
        RowId::PypiPep621 => Row {
            path: "pyproject.toml",
            content: format!(
                "[project]\nname = \"app\"\ndependencies = [\n{}  \"requests==2.0.0\",\n]\n",
                repeated(INVALID, |i| format!("  \"a{i:06} ===== bad\","))
            ),
            valid_dependency: "requests",
        },
        RowId::PypiDependencyGroups => Row {
            path: "pyproject.toml",
            content: format!(
                "[dependency-groups]\ndev = [\n{}  \"requests==2.0.0\",\n]\n",
                repeated(INVALID, |i| format!("  \"a{i:06} ===== bad\","))
            ),
            valid_dependency: "requests",
        },
        RowId::PypiPoetryTable => Row {
            path: "pyproject.toml",
            content: format!(
                "[tool.poetry.dependencies]\n{}requests = \"2.0.0\"\n",
                repeated(INVALID, |i| format!("a{i:06} = 5"))
            ),
            valid_dependency: "requests",
        },
        RowId::PypiPipfile => Row {
            path: "Pipfile",
            content: format!(
                "[packages]\n{}requests = \"==2.0.0\"\n",
                repeated(INVALID, |i| format!("a{i:06} = 5"))
            ),
            valid_dependency: "requests",
        },
        RowId::GoRequire => Row {
            path: "go.mod",
            content: format!(
                "module example.com/app\n\ngo 1.22\n\nrequire (\n{}\texample.com/valid v1.0.0\n)\n",
                repeated(INVALID, |i| format!("\texample.com/a{i:06}"))
            ),
            valid_dependency: "example.com/valid",
        },
        RowId::GoReplace => Row {
            path: "go.mod",
            content: format!(
                "module example.com/app\n\ngo 1.22\n\n{}require example.com/valid v1.0.0\n",
                repeated(INVALID, |i| format!("replace example.com/a{i:06} =>"))
            ),
            valid_dependency: "example.com/valid",
        },
        RowId::GoExclude => Row {
            path: "go.mod",
            content: format!(
                "module example.com/app\n\ngo 1.22\n\n{}require example.com/valid v1.0.0\n",
                repeated(INVALID, |i| format!("exclude example.com/a{i:06}"))
            ),
            valid_dependency: "example.com/valid",
        },
        RowId::BundlerGemfile => Row {
            path: "Gemfile",
            content: format!(
                "source 'https://rubygems.org'\n{}gem 'rails', '7.0.0'\n",
                repeated(INVALID, |i| format!("gem_{i:06} 'not-a-gem-call'"))
            ),
            valid_dependency: "rails",
        },
        RowId::DartWrongSectionNotice => Row {
            path: "pubspec.yaml",
            content: format!(
                "name: app\n{}dependencies:\n  http: ^1.0.0\n",
                repeated(INVALID, |_| "dev_dependencies: 5".to_owned())
            ),
            valid_dependency: "http",
        },
        RowId::DartDependencies => Row {
            path: "pubspec.yaml",
            content: format!(
                "name: app\ndependencies:\n{}  http: ^1.0.0\n",
                repeated(INVALID, |i| format!("  a{i:06}: [1]"))
            ),
            valid_dependency: "http",
        },
        RowId::MavenPom => Row {
            path: "pom.xml",
            content: format!(
                "<project><dependencies>{}<dependency><groupId>org.junit</groupId><artifactId>junit</artifactId><version>1.0</version></dependency></dependencies></project>",
                (0..INVALID).fold(String::new(), |mut out, i| {
                    write!(
                        out,
                        "<dependency><artifactId>a{i:06}</artifactId></dependency>"
                    )
                    .expect("write to string");
                    out
                })
            ),
            valid_dependency: "org.junit:junit",
        },
        RowId::ComposerJson => Row {
            path: "composer.json",
            content: format!(
                "{{\"require\": {{{}\"vendor/pkg\": \"1.0.0\"}}}}",
                (0..INVALID).fold(String::new(), |mut out, i| {
                    write!(out, "\"vendor/a{i:06}\": 5,").expect("write to string");
                    out
                })
            ),
            valid_dependency: "vendor/pkg",
        },
        RowId::GradleVersionCatalog => Row {
            path: "gradle/libs.versions.toml",
            content: format!(
                "[libraries]\n{}ok = \"org.junit:junit:1.0\"\n",
                repeated(INVALID, |i| format!("a{i:06} = 5"))
            ),
            valid_dependency: "org.junit:junit",
        },
        RowId::GradleGroovy => Row {
            path: "build.gradle",
            content: format!(
                "dependencies {{\n{}    implementation 'org.junit:junit:1.0'\n}}\n",
                repeated(INVALID, |i| format!(
                    "    notAConfiguration 'g:a{i:06}:1.0'"
                ))
            ),
            valid_dependency: "org.junit:junit",
        },
        RowId::GradleKotlin => kotlin_row(
            |i| format!("notAConfiguration(\"g:a{i:06}:1.0\")"),
            "implementation(\"org.junit:junit:1.0\")",
        ),
        RowId::GradleKotlinNoVersion => kotlin_row(
            |i| format!("notAConfiguration(\"g:a{i:06}\")"),
            "implementation(\"org.junit:junit\")",
        ),
        RowId::GradleKotlinPlatform => kotlin_row(
            |i| format!("notAConfiguration(platform(\"g:a{i:06}:1.0\"))"),
            "implementation(platform(\"org.junit:junit:1.0\"))",
        ),
        RowId::GradleKotlinPlatformNoVersion => kotlin_row(
            |i| format!("notAConfiguration(platform(\"g:a{i:06}\"))"),
            "implementation(platform(\"org.junit:junit\"))",
        ),
        RowId::GradleSettingsPlugins => Row {
            path: "settings.gradle.kts",
            content: format!(
                "pluginManagement {{\nplugins {{\n{}    id(\"org.example.valid\") version \"1.0\"\n}}\n}}\n",
                repeated(INVALID, |i| format!("    id(\"org.example.a{i:06}\")"))
            ),
            valid_dependency: "org.example.valid",
        },
        RowId::SwiftPackage => Row {
            path: "Package.swift",
            content: format!(
                "// swift-tools-version:5.9\nimport PackageDescription\nlet package = Package(name: \"app\", dependencies: [\n{}    .package(url: \"https://github.com/apple/swift-log.git\", from: \"1.0.0\"),\n])\n",
                repeated(INVALID, |i| format!(
                    "    .package(id: \"bad{i:06}\", from: \"1.0.0\"),"
                ))
            ),
            valid_dependency: "swift-log",
        },
        RowId::NugetProject => Row {
            path: "App.csproj",
            content: format!(
                "<Project><ItemGroup>{}<PackageReference Include=\"Newtonsoft.Json\" Version=\"13.0.3\" /></ItemGroup></Project>",
                "<PackageReference Version=\"1.0.0\" />".repeat(INVALID)
            ),
            valid_dependency: "Newtonsoft.Json",
        },
        RowId::NugetPackageVersion => Row {
            path: "Directory.Packages.props",
            content: format!(
                "<Project><ItemGroup>{}<PackageVersion Include=\"Newtonsoft.Json\" Version=\"13.0.3\" /></ItemGroup></Project>",
                "<PackageVersion Version=\"1.0.0\" />".repeat(INVALID)
            ),
            valid_dependency: "Newtonsoft.Json",
        },
        RowId::NugetPackagesConfig => Row {
            path: "packages.config",
            content: format!(
                "<packages>{}<package id=\"Newtonsoft.Json\" version=\"13.0.3\" /></packages>",
                "<package version=\"1.0.0\" />".repeat(INVALID)
            ),
            valid_dependency: "Newtonsoft.Json",
        },
        RowId::GithubActionsWorkflow => Row {
            path: ".github/workflows/ci.yml",
            content: format!(
                "on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n{}      - uses: actions/checkout@v4\n",
                repeated(INVALID, |i| format!("      - uses: bad{i:06}@v1"))
            ),
            valid_dependency: "actions/checkout",
        },
        RowId::PreCommitConfig => Row {
            path: ".pre-commit-config.yaml",
            content: format!(
                "repos:\n{}  - repo: https://github.com/psf/black\n    rev: 24.1.0\n",
                repeated(INVALID, |i| format!(
                    "  - repo: https://github.com/o/a{i:06}"
                ))
            ),
            valid_dependency: "psf/black",
        },
        RowId::GitlabCiConfig => Row {
            path: ".gitlab-ci.yml",
            content: format!(
                "include:\n{}  - project: group/valid\n    ref: v1.0.0\n    file: ci.yml\n",
                repeated(INVALID, |i| format!("  - component: no-at-sign-{i:06}"))
            ),
            valid_dependency: "group/valid",
        },
    }
}

/// The GitHub issue that tracks a known gap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FollowUp(u32);

impl std::fmt::Display for FollowUp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "#{}", self.0)
    }
}

/// The follow-up issue that tracks a row of an ecosystem outside this batch that still fails.
/// The test asserts that such a row keeps failing, so fixing it forces the marker's removal.
const fn known_gap(id: RowId) -> Option<FollowUp> {
    match id {
        RowId::DartDependencies => Some(FollowUp(2321)),
        RowId::GithubActionsWorkflow | RowId::PreCommitConfig => Some(FollowUp(2300)),
        RowId::GitlabCiConfig => Some(FollowUp(2322)),
        RowId::CargoDependencies
        | RowId::NpmPackageJson
        | RowId::NpmPnpmWorkspace
        | RowId::DenoImports
        | RowId::PypiRequirements
        | RowId::PypiPep621
        | RowId::PypiDependencyGroups
        | RowId::PypiPoetryTable
        | RowId::PypiPipfile
        | RowId::GoRequire
        | RowId::GoReplace
        | RowId::GoExclude
        | RowId::BundlerGemfile
        | RowId::DartWrongSectionNotice
        | RowId::MavenPom
        | RowId::ComposerJson
        | RowId::GradleVersionCatalog
        | RowId::GradleGroovy
        | RowId::GradleKotlin
        | RowId::GradleKotlinNoVersion
        | RowId::GradleKotlinPlatform
        | RowId::GradleKotlinPlatformNoVersion
        | RowId::GradleSettingsPlugins
        | RowId::SwiftPackage
        | RowId::NugetProject
        | RowId::NugetPackageVersion
        | RowId::NugetPackagesConfig => None,
    }
}

fn registry() -> EcosystemRegistry {
    let registry = EcosystemRegistry::new();
    let runtime = EcosystemRuntime::from_policy(
        &PolicyConfig::default(),
        &RegistryEnvironment::read(&MapEnv::new()),
    );
    register_ecosystems(&registry, Arc::new(HttpCache::new()), &runtime);
    registry
}

/// Why the row fails, or `None` when the valid dependency survives and nothing is truncated.
async fn failure(
    registry: &EcosystemRegistry,
    ecosystem: EcosystemId,
    id: RowId,
) -> Option<String> {
    let row = fixture(id);
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir
        .path()
        .canonicalize()
        .expect("canonical root")
        .join(row.path);
    let uri = url::Url::from_file_path(path).expect("file url");
    let Some(routed) = registry.for_uri_blocking(&uri, None) else {
        return Some(format!("{} is not routed", row.path));
    };
    if routed.ecosystem_id() != ecosystem {
        return Some(format!("{} routes to {}", row.path, routed.ecosystem_id()));
    }
    let parsed = match parse_manifest_blocking(&routed, &row.content, &uri).await {
        Ok(parsed) => parsed,
        Err(error) => return Some(format!("parse failed: {error}")),
    };
    let kept = parsed
        .dependencies()
        .iter()
        .any(|dependency| dependency.name().as_str().contains(row.valid_dependency));
    let truncation = parsed.dependency_truncation();
    (!kept || truncation.is_some()).then(|| {
        format!(
            "valid dependency kept: {kept}, truncation: {truncation:?}, dependencies: {}",
            parsed.dependencies().len()
        )
    })
}

#[tokio::test]
async fn invalid_declarations_never_take_a_dependency_slot() {
    let _guard = deps_core::fs_probe::snapshot_guard_async().await;
    let registry = registry();
    let mut violations = Vec::new();
    for &ecosystem in EcosystemId::ALL {
        for &id in rows(ecosystem) {
            let failed = failure(&registry, ecosystem, id).await;
            match (failed, known_gap(id)) {
                (Some(reason), None) => violations.push(format!("{id:?}: {reason}")),
                (None, Some(issue)) => {
                    violations.push(format!("{id:?} now passes; remove its known gap {issue}"));
                }
                (Some(_), Some(_)) | (None, None) => {}
            }
        }
    }
    assert!(violations.is_empty(), "{violations:#?}");
}
