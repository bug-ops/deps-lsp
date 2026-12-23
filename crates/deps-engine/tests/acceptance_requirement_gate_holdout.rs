//! Holdout acceptance tests (tester-owned) for #2506: recogniser table rows.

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

use deps_core::edit::{floor_safe_replacement_text, replacement_text};
use deps_core::lsp_helpers::{DependencyFormatter, ProbeDependency};
use deps_core::parser::DependencySource;
use deps_core::{ConcreteVersion, EcosystemId, PackageName};
use deps_github_actions::{GitTagsFlavor, GithubActionsFormatter};

const TARGET: &str = "99.0.0";

/// `(plain, floor_safe)` replacement of `current`.
type Rewrite = (Option<String>, Option<String>);

fn through<F: DependencyFormatter>(formatter: &F, current: &str) -> Rewrite {
    let dep = F::Dep::probe(PackageName::new("owner/pkg"), DependencySource::Registry);
    let target = ConcreteVersion::new(TARGET);
    (
        replacement_text(formatter, &dep, &target, current),
        floor_safe_replacement_text(formatter, &dep, &target, current),
    )
}

fn rewrite(ecosystem: EcosystemId, current: &str) -> Rewrite {
    match ecosystem {
        EcosystemId::Cargo => through(&deps_cargo::CargoFormatter, current),
        EcosystemId::Npm => through(&deps_npm::NpmFormatter, current),
        EcosystemId::Pypi => through(&deps_pypi::PypiFormatter, current),
        EcosystemId::Go => through(&deps_go::GoFormatter, current),
        EcosystemId::Bundler => through(&deps_bundler::BundlerFormatter, current),
        EcosystemId::Dart => through(&deps_dart::DartFormatter, current),
        EcosystemId::Maven => through(&deps_maven::MavenFormatter, current),
        EcosystemId::Gradle => through(&deps_gradle::GradleFormatter, current),
        EcosystemId::Swift => through(&deps_swift::SwiftFormatter::default(), current),
        EcosystemId::Composer => through(&deps_composer::ComposerFormatter, current),
        EcosystemId::NuGet => through(&deps_nuget::NuGetFormatter, current),
        EcosystemId::Deno => through(&deps_deno::DenoFormatter, current),
        EcosystemId::GithubActions => {
            through(&GithubActionsFormatter::new(Arc::default()), current)
        }
        EcosystemId::PreCommit => through(
            &GithubActionsFormatter::new(Arc::default()).with_flavor(GitTagsFlavor::PreCommit),
            current,
        ),
        EcosystemId::GitlabCi => through(
            &deps_gitlab_ci::GitlabCiFormatter::new(Arc::default(), Arc::default()),
            current,
        ),
    }
}

/// #2506: the forms the recogniser table names beyond the shared comparator grammar.
#[test]
fn test_replacement_text_table_rows_stay_recognised() {
    let rows: [(EcosystemId, &str, &str); 12] = [
        (EcosystemId::Gradle, "[1.0.0]!!", "[99.0.0]!!"),
        (
            EcosystemId::Gradle,
            "[1.7,1.8[!!1.7.25",
            "[1.7,1.8[!!1.7.25",
        ),
        (
            EcosystemId::Gradle,
            "[1.0,2.0),[3.0,4.0)",
            "[1.0,2.0),[3.0,4.0)",
        ),
        (EcosystemId::Maven, "r09", "99.0.0"),
        (
            EcosystemId::Maven,
            "[1.0,2.0),[3.0,4.0)",
            "[1.0,2.0),[3.0,4.0)",
        ),
        (EcosystemId::Composer, "< 2.0-dev", "99.0.0"),
        (EcosystemId::Composer, "1.0 - 2.0-dev", "99.0.0"),
        (EcosystemId::Pypi, "==1.0+cu118", "==99.0.0"),
        (
            EcosystemId::Go,
            "v0.0.0-20191109021931-daa7c04131f5",
            "99.0.0",
        ),
        (EcosystemId::GithubActions, "v4.1.0", "v4.1.0"),
        (
            EcosystemId::GithubActions,
            "0123456789012345678901234567890123456789",
            "0123456789012345678901234567890123456789",
        ),
        (EcosystemId::Cargo, ">= 1.0, < 2.0", ">= 1.0, < 2.0"),
    ];

    for (id, declared, expected) in rows {
        assert_eq!(
            rewrite(id, declared).0.as_deref(),
            Some(expected),
            "{id:?} {declared:?}"
        );
    }
}

/// #2506: more text outside every grammar, including channel words and foreign syntax.
#[test]
fn test_replacement_text_foreign_syntax_is_none() {
    let rows: [(EcosystemId, &str); 10] = [
        (EcosystemId::Npm, "workspace:*"),
        (EcosystemId::Cargo, "file:../pkg"),
        (EcosystemId::Pypi, "@ https://example.invalid/pkg.tar.gz"),
        (EcosystemId::Maven, "LATEST"),
        (EcosystemId::Maven, "RELEASE"),
        (EcosystemId::Gradle, "latest.foo"),
        (EcosystemId::Composer, "dev-main#abc123"),
        (EcosystemId::Go, ">=v1.2.3"),
        (EcosystemId::NuGet, "[a,b]"),
        (EcosystemId::GitlabCi, "main@abc"),
    ];

    let written: Vec<String> = rows
        .into_iter()
        .filter_map(|(id, text)| {
            let got = rewrite(id, text);
            (got != (None, None)).then(|| format!("{id:?} {text:?} -> {got:?}"))
        })
        .collect();

    assert!(written.is_empty(), "rewritten:\n{}", written.join("\n"));
}
