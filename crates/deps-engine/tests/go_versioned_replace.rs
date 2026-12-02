//! A `replace` naming a version acts on that version only: a `require` of any other version keeps
//! its advisory query and its outdated diagnostic.

#![cfg(all(feature = "go", feature = "lsp-responses"))]
#![expect(clippy::unwrap_used, reason = "test code")]

use std::collections::HashMap;
use std::sync::Arc;

use deps_core::edit::collect_update_candidates;
use deps_core::lsp_helpers::{
    DependencyFormatter, DiagnosticSeverities, PackageVersions, collect_update_all_edits,
    generate_diagnostics_from_cache, generate_inlay_hints,
};
use deps_core::test_util::stub_document_with;
use deps_core::{
    ConcreteVersion, EcosystemConfig, EcosystemId, FreshnessSettings, LoadingState, NormalizedName,
    PublishTime, TypedParseResult, VersionData,
};
use deps_engine::classify::osv::build_scan_targets;
use deps_go::{GoFormatter, parse_go_mod};
use url::Url;

const GIN: &str = "github.com/gin-gonic/gin";

/// The queried versions and the lines with an outdated diagnostic for a `require` of `v1.7.0`
/// next to a filesystem `replace` of `replaced`.
fn findings(replaced: &str) -> (Vec<String>, Vec<u32>) {
    let content =
        format!("module m\n\nrequire {GIN} v1.7.0\n\nreplace {GIN} {replaced} => ../local\n");
    let uri = Url::parse("file:///project/go.mod").unwrap();
    let parse = parse_go_mod(&content, &uri).unwrap();
    let cached = HashMap::from([(
        NormalizedName::for_test(GIN),
        PackageVersions::new(
            ConcreteVersion::new("v1.11.0"),
            Arc::from(
                ["v1.11.0", "v1.7.0", "v1.6.3"]
                    .map(ConcreteVersion::new)
                    .to_vec(),
            ),
        ),
    )]);
    let resolved = HashMap::new();

    let diagnostics = generate_diagnostics_from_cache(
        &parse,
        VersionData::new(&cached, &resolved),
        &GoFormatter,
        &uri,
        FreshnessSettings::Disabled,
        DiagnosticSeverities::default(),
        PublishTime::now(),
    );
    let outdated = diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.message().contains("Newer version"))
        .map(|diagnostic| diagnostic.range.start.line)
        .collect();

    let document = stub_document_with(parse, GoFormatter, EcosystemId::Go);
    let (targets, _) = build_scan_targets(document.as_ref(), &HashMap::new(), &HashMap::new());
    let queried = targets
        .iter()
        .map(|target| target.display_version.to_string())
        .collect();

    (queried, outdated)
}

#[test]
fn a_replace_of_another_version_leaves_the_require_line_checked() {
    let (queried, outdated) = findings("v1.6.3");

    assert_eq!(queried, ["v1.7.0"]);
    assert_eq!(outdated, [2]);
}

#[test]
fn a_replace_of_the_required_version_takes_the_require_line_out_of_the_registry() {
    let (queried, outdated) = findings("v1.7.0");

    assert!(queried.is_empty(), "{queried:?}");
    assert!(outdated.is_empty(), "{outdated:?}");
}

/// What the writers and hints do with a manifest, by zero-based line.
#[derive(Debug, PartialEq, Eq)]
struct Writes {
    planned: usize,
    lens_edit_lines: Vec<u32>,
    hint_lines_naming_latest: Vec<u32>,
}

fn writes<P, F>(parse: &P, formatter: &F, content: &str, name: &str, listed: &[&str]) -> Writes
where
    P: TypedParseResult,
    F: DependencyFormatter<Dep = P::Dep>,
{
    let latest = *listed.first().unwrap();
    let cached = HashMap::from([(
        NormalizedName::for_test(name),
        PackageVersions::new(
            ConcreteVersion::new(latest),
            listed.iter().map(|v| ConcreteVersion::new(*v)).collect(),
        ),
    )]);
    let resolved = HashMap::new();
    let versions = VersionData::new(&cached, &resolved);

    let planned = collect_update_candidates(
        parse,
        content,
        versions,
        FreshnessSettings::Disabled,
        formatter,
    );
    let lens_edits = collect_update_all_edits(
        parse,
        content,
        versions,
        FreshnessSettings::Disabled,
        formatter,
        &|_: &str| None,
        deps_core::edit::UpdateScope::All,
    );
    let hints = generate_inlay_hints(
        parse,
        versions,
        FreshnessSettings::Disabled,
        LoadingState::Loaded,
        &EcosystemConfig::new(),
        formatter,
    );

    Writes {
        planned: planned.len(),
        lens_edit_lines: lens_edits
            .iter()
            .map(|edit| edit.range.start.line)
            .collect(),
        hint_lines_naming_latest: hints
            .iter()
            .filter(|hint| format!("{:?}", hint.label).contains(latest))
            .map(|hint| hint.position.line)
            .collect(),
    }
}

fn gin_writes(directives: &str) -> Writes {
    let content = format!("module m\n\nrequire {GIN} v1.7.0\n\n{directives}");
    let uri = Url::parse("file:///project/go.mod").unwrap();
    let parse = parse_go_mod(&content, &uri).unwrap();
    writes(
        &parse,
        &GoFormatter,
        &content,
        GIN,
        &["v1.11.0", "v1.7.0", "v1.6.3"],
    )
}

/// Another directive of the module stays a registry declaration, so the module's versions are
/// cached under the name the replaced `require` shares: no writer or hint may use them for it.
#[test]
fn a_path_replaced_require_is_never_updated_or_hinted_outdated() {
    let versioned = format!("replace {GIN} v1.7.0 => ../local\n");
    let cases = [
        format!("{versioned}exclude {GIN} v1.6.0\n"),
        format!("{versioned}replace {GIN} v1.6.3 => example.com/fork v1.6.4\n"),
        format!("replace {GIN} => ../local\nreplace {GIN} v1.6.3 => example.com/fork v1.6.4\n"),
        format!("{versioned}replace {GIN} => example.com/fork v1.6.4\n"),
    ];

    for directives in cases {
        assert_eq!(
            gin_writes(&directives),
            Writes {
                planned: 0,
                lens_edit_lines: Vec::new(),
                hint_lines_naming_latest: Vec::new(),
            },
            "{directives}"
        );
    }
}

#[test]
fn a_require_resolved_from_the_registry_is_still_updated() {
    assert_eq!(
        gin_writes(&format!("replace {GIN} v1.6.3 => ../local\n")),
        Writes {
            planned: 1,
            lens_edit_lines: vec![2],
            hint_lines_naming_latest: vec![2],
        }
    );
}

/// The same crate declared from a path and from the registry: only the latter may be written.
#[cfg(feature = "cargo")]
#[test]
fn a_cargo_path_dependency_sharing_a_registry_name_is_left_alone() {
    let content = "[dependencies]\nserde = { path = \"../serde\", version = \"1.0.0\" }\n\n\
                   [dev-dependencies]\nserde = \"1.0.0\"\n";
    // The Cargo parser needs a file path, which on Windows takes a drive letter.
    let uri = deps_core::test_util::test_uri("/project/Cargo.toml");
    let parse = deps_cargo::parse_cargo_toml(content, &uri).unwrap();

    assert_eq!(
        writes(
            &parse,
            &deps_cargo::CargoFormatter,
            content,
            "serde",
            &["2.0.0", "1.0.0"],
        ),
        Writes {
            planned: 1,
            lens_edit_lines: vec![4],
            hint_lines_naming_latest: vec![4],
        }
    );
}
