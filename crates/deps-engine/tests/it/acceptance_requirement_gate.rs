//! Acceptance tests (tester-owned) for #2506: only positively recognised requirement text is
//! rewritten, and recognised text is rewritten as before.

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

/// Text no ecosystem recognises.
const UNRECOGNISED: [&str; 5] = [
    "foo:^1.0.0",
    "git@github.com:u/r.git",
    "=>1.0",
    "(foo)",
    "!!! x",
];

/// The git-tag ecosystems accept any version word without `:` or `@`.
const UNRECOGNISED_REFS: [&str; 3] = ["foo:^1.0.0", "git@github.com:u/r.git", "!!! x"];

const ALL: [EcosystemId; 15] = [
    EcosystemId::Cargo,
    EcosystemId::Npm,
    EcosystemId::Pypi,
    EcosystemId::Go,
    EcosystemId::Bundler,
    EcosystemId::Dart,
    EcosystemId::Maven,
    EcosystemId::Gradle,
    EcosystemId::Swift,
    EcosystemId::Composer,
    EcosystemId::NuGet,
    EcosystemId::Deno,
    EcosystemId::GithubActions,
    EcosystemId::GitlabCi,
    EcosystemId::PreCommit,
];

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

fn unrecognised(ecosystem: EcosystemId) -> Vec<&'static str> {
    match ecosystem {
        EcosystemId::GithubActions | EcosystemId::GitlabCi | EcosystemId::PreCommit => {
            UNRECOGNISED_REFS.to_vec()
        }
        EcosystemId::Composer => [&UNRECOGNISED[..], &["1.0#abc", "dev-main"]].concat(),
        EcosystemId::Maven => [&UNRECOGNISED[..], &["1.0:x"]].concat(),
        EcosystemId::Cargo
        | EcosystemId::Npm
        | EcosystemId::Pypi
        | EcosystemId::Go
        | EcosystemId::Bundler
        | EcosystemId::Dart
        | EcosystemId::Gradle
        | EcosystemId::Swift
        | EcosystemId::NuGet
        | EcosystemId::Deno => UNRECOGNISED.to_vec(),
    }
}

/// `(declared, plain rewrite, floor-safe rewrite)` for text each ecosystem keeps recognising.
/// A rewrite equal to the declared text is a deliberate no-op.
type Row = (&'static str, &'static str, &'static str);

const fn same(declared: &'static str, rewritten: &'static str) -> Row {
    (declared, rewritten, rewritten)
}

const fn kept(declared: &'static str) -> Row {
    (declared, declared, declared)
}

fn recognised(ecosystem: EcosystemId) -> Vec<Row> {
    match ecosystem {
        EcosystemId::Cargo => vec![
            same("^1.0.0", "99.0.0"),
            ("1.2", "99.0", "99.0.0"),
            kept(">=1.0, <2.0"),
            same("=1.0.0", "=99.0.0"),
            kept("1.*"),
            same("*", "99.0.0"),
        ],
        EcosystemId::Npm => vec![
            same("^1.0.0", "^99.0.0"),
            same("~1.2.3", "~99.0.0"),
            same(">=1.0.0 <2.0.0", "99.0.0"),
            same("1.x", "99.0.0"),
            same("^1.0 || ^2.0", "99.0.0"),
            same("1.0.0 - 2.0.0", "99.0.0"),
            same("v1.2.3", "99.0.0"),
        ],
        EcosystemId::Deno => vec![
            same("^1.0.0", "^99.0.0"),
            ("~1.2", "~99.0", "~99.0.0"),
            same("1.2.3", "99.0.0"),
        ],
        EcosystemId::Bundler => vec![
            ("~> 1.0", "~> 99.0", "~> 99.0.0"),
            same(">= 1.0", ">= 99.0.0"),
            same("1.0.0", "99.0.0"),
        ],
        EcosystemId::Swift => vec![same("1.2.3", "99.0.0"), same(">=1.0.0, <2.0.0", "99.0.0")],
        EcosystemId::Dart => vec![
            same("^1.0.0", "^99.0.0"),
            same("any", "99.0.0"),
            same(">=1.0.0 <2.0.0", "99.0.0"),
        ],
        EcosystemId::Composer => vec![
            ("^1.0", "^99.0", "^99.0.0"),
            same("1.0@beta", "99.0.0@beta"),
            same(">=1.0-dev", "99.0.0"),
        ],
        EcosystemId::Pypi => vec![
            same(">=1.0", ">=99.0.0,<100"),
            same("~=1.4", "~=99.0"),
            same("==1!2.0", "==99.0.0"),
        ],
        EcosystemId::Go => vec![
            same("v1.2.3", "99.0.0"),
            same("v2.0.0+incompatible", "99.0.0+incompatible"),
        ],
        EcosystemId::NuGet => vec![
            same("1.0.0", "99.0.0"),
            same("1.*", "99.*"),
            kept("[1.0,2.0)"),
        ],
        EcosystemId::Maven => vec![
            same("1.2.3", "99.0.0"),
            same("Hoxton.SR12", "99.0.0"),
            same("[1.0]", "[99.0.0]"),
            kept("[1.0,2.0)"),
        ],
        EcosystemId::Gradle => vec![same("1.2.3!!", "99.0.0!!"), kept("]1.0,2.0]"), kept("1.+")],
        EcosystemId::GithubActions => vec![kept("v4"), kept("main")],
        EcosystemId::PreCommit => vec![kept("v4.0.0"), kept("main")],
        EcosystemId::GitlabCi => vec![same("1.0.0", "99.0.0"), same("main", "99.0.0")],
    }
}

/// #2506: text that is not positively recognised has no replacement in any ecosystem.
#[test]
fn test_replacement_text_unrecognised_requirement_is_none() {
    let written: Vec<String> = ALL
        .into_iter()
        .flat_map(|id| unrecognised(id).into_iter().map(move |text| (id, text)))
        .filter_map(|(id, text)| {
            let got = rewrite(id, text);
            (got != (None, None)).then(|| format!("{id:?} {text:?} -> {got:?}"))
        })
        .collect();

    assert!(written.is_empty(), "rewritten:\n{}", written.join("\n"));
}

/// #2506: recognition changes nothing for text the ecosystem understands.
#[test]
fn test_replacement_text_recognised_requirement_is_unchanged() {
    for id in ALL {
        for (declared, plain, floor) in recognised(id) {
            assert_eq!(
                rewrite(id, declared),
                (Some(plain.to_string()), Some(floor.to_string())),
                "{id:?} {declared:?}"
            );
        }
    }
}
