//! #2214: the update-all lens guards all substitutes of one `package.json` together and writes
//! what the per-dependency guard writes, with npm's real parser and formatter.

#![cfg(feature = "lsp-responses")]

use std::cell::Cell;
use std::collections::HashMap;
use std::sync::Arc;

use deps_core::edit::{EcosystemReparse, ManifestEdit, ManifestReparse, writable_fallback_edit};
use deps_core::lsp_helpers::{
    BoundDependency, CooldownFallback, NormalizeName, PackageVersions, VersionData,
    collect_update_all_edits,
};
use deps_core::{
    ConcreteVersion, CooldownWindow, Dependency, Ecosystem, FreshnessSettings, PackageKey,
    PublishTime, TypedParseResult,
};
use deps_npm::{NpmEcosystem, NpmFormatter, parse_package_json};

#[tokio::test]
async fn one_line_package_json_is_guarded_together() {
    // Several held dependencies on one line, after non-ASCII text, with edits that change length.
    let content = r#"{"description":"é😀","dependencies":{"a":"1.0.0","b":"^1.0.0","c":"~1.0.0","d":"1.0.0"},"devDependencies":{"e":"1.0.0"}}"#;
    let uri = deps_core::test_util::test_uri("/test/package.json");
    let parsed = parse_package_json(content, &uri).unwrap();

    let recent = PublishTime::from_unix_secs(PublishTime::now().as_unix_secs() - 60);
    let available: Vec<ConcreteVersion> = ["10.1.0", "10.0.0", "1.0.0"]
        .map(ConcreteVersion::new)
        .to_vec();
    let package = PackageVersions::new("10.1.0".into(), Arc::from(available.clone()))
        .with_published_at(recent)
        .with_cooldown_fallback(CooldownFallback::new(
            "10.0.0".into(),
            PublishTime::from_unix_secs(1_000),
        ));
    let cached: HashMap<_, _> = parsed
        .own_dependencies()
        .iter()
        .map(|dep| {
            (
                NpmFormatter.normalize_package_name(dep.name()),
                package.clone(),
            )
        })
        .collect();
    let resolved = HashMap::new();

    let ecosystem: Arc<dyn Ecosystem> =
        Arc::new(NpmEcosystem::new(Arc::new(deps_core::HttpCache::new())));
    let reparse = EcosystemReparse {
        ecosystem: &ecosystem,
        uri: &uri,
    };
    let calls = Cell::new(0);
    let counting = |edited: &str| {
        calls.set(calls.get() + 1);
        reparse.reparse(edited)
    };

    let planned = collect_update_all_edits(
        &parsed,
        content,
        VersionData::new(&cached, &resolved),
        FreshnessSettings::Enabled {
            cooldown: CooldownWindow::DEFAULT,
        },
        &NpmFormatter,
        &counting,
        deps_core::edit::UpdateScope::All,
    );

    let alone: Vec<ManifestEdit> = parsed
        .own_dependencies()
        .iter()
        .filter_map(|dep| {
            let current = dep.version_requirement()?.as_str();
            let candidate = ManifestEdit {
                range: dep.version_range()?,
                new_text: current.replace("1.0.0", "10.0.0"),
            };
            writable_fallback_edit(
                &reparse,
                content,
                &BoundDependency::new(&NpmFormatter, dep),
                &candidate,
                &"10.0.0".into(),
                &available,
                &PackageKey::new(dep.name(), &NpmFormatter),
            )
        })
        .collect();

    assert!(alone.len() >= 2, "{alone:?}");
    let planned: Vec<ManifestEdit> = planned
        .into_iter()
        .map(|edit| ManifestEdit {
            range: edit.range.into(),
            new_text: edit.new_text,
        })
        .collect();
    assert_eq!(planned, alone);
    assert!(calls.get() <= 2, "{} reparses", calls.get());
}
