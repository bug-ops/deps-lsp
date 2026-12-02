//! Acceptance tests (tester-owned) for #2232: the batched cooldown-fallback guard gives every
//! occurrence the verdict its own single-occurrence guard gives, with each real grammar,
//! including a package name that occurs several times in one manifest.

#![cfg(feature = "lsp-responses")]

#[cfg(any(feature = "dart", feature = "go", feature = "pypi"))]
use std::cell::Cell;
#[cfg(any(feature = "dart", feature = "go", feature = "pypi"))]
use std::collections::HashMap;
#[cfg(any(feature = "dart", feature = "go", feature = "pypi"))]
use std::sync::Arc;

#[cfg(any(feature = "dart", feature = "go", feature = "pypi"))]
use deps_core::edit::{
    EcosystemReparse, HeldFallbackRequest, ManifestEdit, ManifestReparse, UpdateCandidate,
    collect_update_candidates, held_fallback_updates,
};
#[cfg(any(feature = "dart", feature = "go", feature = "pypi"))]
use deps_core::lsp_helpers::{
    BoundDependency, CooldownFallback, DependencyFormatter, NormalizeName, PackageVersions,
    VersionData, collect_update_all_edits,
};
#[cfg(any(feature = "dart", feature = "go", feature = "pypi"))]
use deps_core::{
    ConcreteVersion, CooldownWindow, Dependency, Ecosystem, FreshnessSettings, PublishTime,
    TypedParseResult,
};
#[cfg(any(feature = "dart", feature = "go", feature = "pypi"))]
use url::Url;

#[cfg(any(feature = "dart", feature = "go", feature = "pypi"))]
/// What one fixture produced: the batched edits, the per-occurrence verdicts, the reparse count.
struct Outcome {
    batched: Vec<ManifestEdit>,
    alone: Vec<Option<ManifestEdit>>,
    #[cfg(feature = "pypi")]
    reparses: usize,
}

#[cfg(any(feature = "dart", feature = "go", feature = "pypi"))]
/// Runs the update-all lens over `parsed` with every dependency held back by the cooldown, and
/// asks the single-occurrence guard for the same substitutes one at a time.
fn run<P, F>(
    parsed: &P,
    content: &str,
    formatter: &F,
    ecosystem: &Arc<dyn Ecosystem>,
    uri: &Url,
    versions: [&str; 3],
) -> Outcome
where
    P: TypedParseResult,
    F: DependencyFormatter<Dep = P::Dep> + NormalizeName,
{
    let [held_latest, fallback, old] = versions;
    let freshness = FreshnessSettings::Enabled {
        cooldown: CooldownWindow::DEFAULT,
    };
    let recent = PublishTime::from_unix_secs(PublishTime::now().as_unix_secs() - 60);
    let old_time = PublishTime::from_unix_secs(1_000);
    let available: Vec<ConcreteVersion> = [held_latest, fallback, old]
        .map(ConcreteVersion::new)
        .to_vec();
    let eligible = CooldownFallback::new(fallback.into(), old_time);
    let held = PackageVersions::new(held_latest.into(), Arc::from(available.clone()))
        .with_published_at(recent)
        .with_cooldown_fallback(eligible.clone());
    let unheld = PackageVersions::new(
        fallback.into(),
        Arc::from(vec![
            ConcreteVersion::new(fallback),
            ConcreteVersion::new(old),
        ]),
    );
    let by_name = |package: &PackageVersions| -> HashMap<_, _> {
        parsed
            .own_dependencies()
            .iter()
            .map(|dep| {
                (
                    formatter.normalize_package_name(dep.name()),
                    package.clone(),
                )
            })
            .collect()
    };
    let (held_cache, unheld_cache) = (by_name(&held), by_name(&unheld));
    let resolved = HashMap::new();

    let reparse = EcosystemReparse { ecosystem, uri };
    let calls = Cell::new(0);
    let counting = |edited: &str| {
        calls.set(calls.get() + 1);
        reparse.reparse(edited)
    };
    let batched = collect_update_all_edits(
        parsed,
        content,
        VersionData::new(&held_cache, &resolved),
        freshness,
        formatter,
        &counting,
        deps_core::edit::UpdateScope::All,
    )
    .into_iter()
    .map(|edit| ManifestEdit {
        range: edit.range.into(),
        new_text: edit.new_text,
    })
    .collect();

    let fallback_view = collect_update_candidates(
        parsed,
        content,
        VersionData::new(&unheld_cache, &resolved),
        freshness,
        formatter,
    );
    let alone = parsed
        .own_dependencies()
        .iter()
        .map(|dep| {
            let candidate = fallback_view.iter().find(|candidate| {
                matches!(candidate, UpdateCandidate::Planned(planned)
                    if planned.name_range == dep.name_range())
            })?;
            let request = HeldFallbackRequest::new(
                Some(candidate),
                &eligible,
                &BoundDependency::new(formatter, dep),
                &available,
            )?;
            held_fallback_updates(formatter, &[request], &reparse, content)
                .pop()
                .flatten()
                .map(|planned| planned.edit)
        })
        .collect();
    Outcome {
        batched,
        alone,
        #[cfg(feature = "pypi")]
        reparses: calls.get(),
    }
}

#[cfg(any(feature = "dart", feature = "go", feature = "pypi"))]
/// The batch writes exactly the substitutes the single-occurrence guard accepts, and the
/// fixture exercises both verdicts.
fn assert_batch_matches_single_guard(outcome: &Outcome) {
    let accepted: Vec<&ManifestEdit> = outcome.alone.iter().flatten().collect();
    assert!(!accepted.is_empty(), "fixture needs a Writable occurrence");
    assert!(
        outcome.alone.iter().any(Option::is_none),
        "fixture needs a Rejected occurrence"
    );
    let mut batched = outcome.batched.clone();
    let mut expected: Vec<ManifestEdit> = accepted.into_iter().cloned().collect();
    let key = |edit: &ManifestEdit| {
        (
            edit.range.start.line,
            edit.range.start.character,
            edit.new_text.clone(),
        )
    };
    batched.sort_by_key(key);
    expected.sort_by_key(key);
    assert_eq!(batched, expected);
}

#[cfg(all(feature = "dart", feature = "lsp-responses"))]
#[tokio::test]
async fn dart_batch_matches_the_single_guard_for_a_package_in_three_sections() {
    use deps_dart::{DartEcosystem, DartFormatter, parse_pubspec_yaml};

    let content = "name: app\ndependencies:\n  foo: 1.0.0\n  bar: '>=1.0.0 <1.5.0'\ndev_dependencies:\n  foo: ^1.0.0\ndependency_overrides:\n  foo: 1.0.0\n";
    let uri = Url::parse("file:///project/pubspec.yaml").unwrap();
    let parsed = parse_pubspec_yaml(content, &uri).unwrap();
    let ecosystem: Arc<dyn Ecosystem> =
        Arc::new(DartEcosystem::new(Arc::new(deps_core::HttpCache::new())));

    let outcome = run(
        &parsed,
        content,
        &DartFormatter,
        &ecosystem,
        &uri,
        ["10.1.0", "10.0.0", "1.0.0"],
    );

    assert_batch_matches_single_guard(&outcome);
}

#[cfg(all(feature = "pypi", feature = "lsp-responses"))]
#[tokio::test]
async fn pypi_batch_matches_the_single_guard_for_a_name_in_three_groups() {
    use deps_pypi::{PypiEcosystem, PypiFormatter, PypiParser};

    let content = "[project]\nname = \"app\"\ndependencies = [\"foo==1.0.0\", \"bar<1.5\"]\n\n[project.optional-dependencies]\nextra = [\"foo>=1.0.0\"]\n\n[dependency-groups]\ndev = [\"foo~=1.0\"]\n";
    let uri = Url::parse("file:///project/pyproject.toml").unwrap();
    let parsed = PypiParser::new().parse_content(content, &uri).unwrap();
    let ecosystem: Arc<dyn Ecosystem> =
        Arc::new(PypiEcosystem::new(Arc::new(deps_core::HttpCache::new())));

    let outcome = run(
        &parsed,
        content,
        &PypiFormatter,
        &ecosystem,
        &uri,
        ["10.1.0", "10.0.0", "1.0.0"],
    );

    assert_batch_matches_single_guard(&outcome);
}

// The module appears in two `require` blocks of one batch, so same-name occurrences are verdicted
// together; a versioned `replace` covers neither of them.
#[cfg(all(feature = "go", feature = "lsp-responses"))]
#[tokio::test]
async fn go_batch_matches_the_single_guard_for_a_module_required_twice() {
    use deps_go::config::{GoEnvCache, GoParseContext, GoProcessEnv};
    use deps_go::{GoEcosystem, GoFormatter, parse_go_mod_with_context};

    let content = "module app\n\ngo 1.22\n\nrequire example.com/m v1.0.0\n\nrequire (\n\texample.com/m v1.0.1\n\texample.com/n v1.0.0\n)\n\nexclude example.com/m v1.0.2\n";
    let env = deps_core::net_policy::MapEnv::new().with_var("GOPROXY", "https://proxy.golang.org");
    let ctx = GoParseContext::new(
        Arc::new(deps_core::net_policy::RegistryAccessPolicy::default()),
        Arc::new(GoEnvCache::new()),
        None,
        Arc::new(GoProcessEnv::from_env(&env)),
    );
    let dir = tempfile::tempdir().unwrap();
    let uri = Url::from_file_path(dir.path().join("go.mod")).unwrap();
    let parsed = parse_go_mod_with_context(content, &uri, &ctx).unwrap();
    let ecosystem: Arc<dyn Ecosystem> =
        Arc::new(GoEcosystem::new(Arc::new(deps_core::HttpCache::new())));

    let outcome = run(
        &parsed,
        content,
        &GoFormatter,
        &ecosystem,
        &uri,
        ["v10.1.0", "v10.0.0", "v1.0.0"],
    );

    assert_batch_matches_single_guard(&outcome);
}

// #2232: the number of reparses does not grow with the number of repetitions of a name.
#[cfg(all(feature = "pypi", feature = "lsp-responses"))]
#[tokio::test]
async fn reparse_count_does_not_grow_with_the_repetitions_of_a_name() {
    use deps_pypi::{PypiEcosystem, PypiFormatter, PypiParser};

    let mut content = String::from("[project]\nname = \"app\"\ndependencies = [\n");
    for _ in 0..100 {
        content.push_str("  \"foo==1.0.0\",\n");
    }
    for i in 0..5 {
        content.push_str(&format!("  \"bar{i}==1.0.0\",\n"));
    }
    content.push_str("]\n");
    let uri = Url::parse("file:///project/pyproject.toml").unwrap();
    let parsed = PypiParser::new().parse_content(&content, &uri).unwrap();
    let ecosystem: Arc<dyn Ecosystem> =
        Arc::new(PypiEcosystem::new(Arc::new(deps_core::HttpCache::new())));

    let outcome = run(
        &parsed,
        &content,
        &PypiFormatter,
        &ecosystem,
        &uri,
        ["10.1.0", "10.0.0", "1.0.0"],
    );

    assert!(
        outcome.reparses <= 8,
        "{} reparses for 105 occurrences of 6 names",
        outcome.reparses
    );
}
