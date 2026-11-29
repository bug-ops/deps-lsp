//! The "Update N outdated" lens and `deps-cli update` must write the same edits (#2192), and
//! neither may rewrite a Poetry multiple-constraints declaration (#2196).

#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "test code"
)]

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use deps_core::MissingPublishTime;
use deps_core::edit::{EcosystemReparse, UnplannableReason, UpdateCandidate};
use deps_core::lsp_helpers::{CooldownFallback, DependencyOutcomes, NormalizeName, ProbeReport};
use deps_core::net_policy::{MapEnv, RegistryEnvironment};
use deps_core::osv::{
    Advisory, Capped, DependencyVulnerabilities, LatestStatusMap, OsvClient, OsvVersion,
    ScanOutcome, UpgradeStatus, VulnSeverity, VulnerabilityMap,
};
use deps_core::policy_config::{FetchTimeout, PolicyConfig};
use deps_core::{
    ConcreteVersion, CooldownWindow, Ecosystem, EcosystemId, EcosystemRegistry, FreshnessSettings,
    HttpCache, LicensePolicy, LicenseSource, NetworkMode, NormalizedName, PackageName,
    PackageVersions, PublishTime,
};
use deps_engine::setup::{EcosystemRuntime, register_ecosystems};

use super::regen::{LockfileOutcome, NotApplicableReason};
use super::security::plan_security_updates;
use super::{Outcome, SkipReason, UpdatePlan, UpdateRun, ignore::IgnoreRules, plan_updates};
use crate::analyze::ManifestAnalysis;

const DAY: i64 = 86_400;

/// An edit as `(line, start, end, new_text)`, comparable across the two edit types.
type Edit = (u32, u32, u32, String);

struct Fixture {
    _dir: tempfile::TempDir,
    ecosystem: Arc<dyn Ecosystem>,
    content: String,
    analysis: ManifestAnalysis,
}

async fn fixture(
    id: EcosystemId,
    manifest_name: &str,
    content: &str,
    cargo_config: Option<&str>,
) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    if let Some(config) = cargo_config {
        std::fs::create_dir_all(root.join(".cargo")).unwrap();
        std::fs::write(root.join(".cargo/config.toml"), config).unwrap();
    }
    let path = root.join(manifest_name);
    std::fs::write(&path, content).unwrap();
    let uri = url::Url::from_file_path(&path).unwrap();

    let runtime = EcosystemRuntime::from_policy(
        &PolicyConfig::default(),
        &RegistryEnvironment::read(&MapEnv::new()),
    );
    let registry = EcosystemRegistry::new();
    let _ = register_ecosystems(
        &registry,
        Arc::new(HttpCache::with_policy(Arc::clone(&runtime.policy))),
        &runtime,
    );
    let ecosystem = registry.get(id).expect("ecosystem registered");
    let parse_result = Arc::clone(&ecosystem)
        .parse_manifest(content, &uri)
        .await
        .unwrap();

    Fixture {
        _dir: dir,
        content: content.to_string(),
        analysis: ManifestAnalysis {
            parse_result,
            uri,
            now: PublishTime::now(),
            ecosystem_id: id,
            cached_versions: HashMap::new(),
            resolved_versions: HashMap::new(),
            resolved_version_candidates: HashMap::new(),
            outcomes: DependencyOutcomes::new(),
            vulnerabilities: None,
            latest_status: None,
            fallback_status: None,
            cooldown_fallback_view: None,
            gossip_findings: HashMap::new(),
            licenses: HashMap::new(),
            license_policy: LicensePolicy::default(),
            license_source: LicenseSource::default(),
            network: NetworkMode::Online,
            fetch_failed: HashSet::new(),
            registry_unreachable: false,
            license_fetch_incomplete: false,
            probe_report: ProbeReport::default(),
        },
        ecosystem,
    }
}

fn key(fixture: &Fixture, name: &str) -> NormalizedName {
    fixture
        .analysis
        .parse_result
        .formatter()
        .normalize_package_name(&PackageName::new(name))
}

/// Registry data whose `latest` was published an hour ago and whose `fallback`, when given, is
/// old enough for every window.
fn versions(now: PublishTime, available: &[&str], fallback: Option<&str>) -> PackageVersions {
    let recent = PublishTime::from_unix_secs(now.as_unix_secs() - 3600);
    let old = PublishTime::from_unix_secs(now.as_unix_secs() - 100 * DAY);
    let list: Vec<ConcreteVersion> = available.iter().map(|v| ConcreteVersion::new(*v)).collect();
    let times: Vec<Option<PublishTime>> = (0..list.len())
        .map(|i| Some(if i == 0 { recent } else { old }))
        .collect();
    let mut versions = PackageVersions::new(list[0].clone(), Arc::from(list))
        .with_published_at(recent)
        .with_publish_times(Arc::from(times));
    if let Some(fallback) = fallback {
        versions = versions.with_cooldown_fallback(CooldownFallback::new(fallback.into(), old));
    }
    versions
}

fn status(entries: &[(&str, &str, bool)]) -> LatestStatusMap {
    entries
        .iter()
        .map(|&(name, version, vulnerable)| {
            let version = ConcreteVersion::new(version);
            let status = if vulnerable {
                UpgradeStatus::CandidateVulnerable {
                    version,
                    advisory_ids: Capped::new(
                        vec![deps_core::test_util::osv_id("MAL-2026-00001")],
                        1,
                    ),
                    worst_severity: Some(VulnSeverity::Malicious),
                    via_sibling_tags: None,
                }
            } else {
                UpgradeStatus::CandidateClean { version }
            };
            (deps_core::test_util::vuln_key(name), status)
        })
        .collect()
}

const COOLDOWN: FreshnessSettings = FreshnessSettings::Enabled {
    cooldown: CooldownWindow::DEFAULT,
};

/// The edits both writers plan, which must be identical.
fn agreed_edits(fixture: &Fixture, freshness: FreshnessSettings) -> Vec<Edit> {
    let lens: Vec<Edit> = fixture
        .analysis
        .parse_result
        .collect_update_all_edits(&fixture.content, fixture.analysis.version_data(), freshness)
        .into_iter()
        .map(|edit| {
            let range = edit.range;
            (
                range.start.line,
                range.start.character,
                range.end.character,
                edit.new_text,
            )
        })
        .collect();

    let reparse = EcosystemReparse {
        ecosystem: &fixture.ecosystem,
        uri: &fixture.analysis.uri,
    };
    let mut cli: Vec<Edit> = plan_updates(
        &fixture.analysis,
        &fixture.content,
        &reparse,
        &[],
        &IgnoreRules::empty(),
        freshness,
        fixture.analysis.now,
    )
    .items
    .into_iter()
    .filter_map(|item| match item.outcome {
        Outcome::Applied { edit, .. } => Some((
            edit.range.start.line,
            edit.range.start.character,
            edit.range.end.character,
            edit.new_text,
        )),
        _ => None,
    })
    .collect();
    cli.sort();

    assert_eq!(lens, cli, "the lens and `deps-cli update` disagree");
    lens
}

fn texts(edits: &[Edit]) -> Vec<&str> {
    edits.iter().map(|edit| edit.3.as_str()).collect()
}

async fn cargo(requirement: &str, available: &[&str], fallback: Option<&str>) -> Fixture {
    let content = format!("[dependencies]\nserde = \"{requirement}\"\n");
    let mut fixture = fixture(EcosystemId::Cargo, "Cargo.toml", &content, None).await;
    let package = versions(fixture.analysis.now, available, fallback);
    let name = key(&fixture, "serde");
    fixture.analysis.cached_versions.insert(name, package);
    fixture
}

#[tokio::test]
async fn held_latest_is_replaced_by_the_eligible_version() {
    let fixture = cargo("0.9.0", &["2.0.0", "1.1.0", "0.9.0"], Some("1.1.0")).await;
    assert_eq!(texts(&agreed_edits(&fixture, COOLDOWN)), ["1.1.0"]);
}

#[tokio::test]
async fn caret_substitute_admitting_the_held_version_becomes_an_exact_pin() {
    let content = "{\"dependencies\": {\"left-pad\": \"^0.9.0\"}}\n";
    let mut fixture = fixture(EcosystemId::Npm, "package.json", content, None).await;
    let package = versions(
        fixture.analysis.now,
        &["1.2.0", "1.1.0", "0.9.0"],
        Some("1.1.0"),
    );
    let name = key(&fixture, "left-pad");
    fixture.analysis.cached_versions.insert(name, package);

    assert_eq!(texts(&agreed_edits(&fixture, COOLDOWN)), ["1.1.0"]);
}

#[tokio::test]
async fn substitute_already_admitted_is_not_written() {
    let fixture = cargo("1.1", &["2.0.0", "1.1.0"], Some("1.1.0")).await;
    assert!(agreed_edits(&fixture, COOLDOWN).is_empty());
}

#[tokio::test]
async fn without_a_window_the_latest_is_written() {
    let fixture = cargo("0.9.0", &["2.0.0", "1.1.0", "0.9.0"], Some("1.1.0")).await;
    assert_eq!(
        texts(&agreed_edits(&fixture, FreshnessSettings::Disabled)),
        ["2.0.0"]
    );
}

#[tokio::test]
async fn flagged_latest_is_replaced_by_the_eligible_version() {
    let mut fixture = cargo("0.9.0", &["2.0.0", "1.1.0", "0.9.0"], Some("1.1.0")).await;
    fixture.analysis.latest_status = Some(status(&[("serde", "2.0.0", true)]));
    fixture.analysis.fallback_status = Some(status(&[("serde", "1.1.0", false)]));
    assert_eq!(texts(&agreed_edits(&fixture, COOLDOWN)), ["1.1.0"]);
}

#[tokio::test]
async fn flagged_substitute_is_not_written() {
    let mut fixture = cargo("0.9.0", &["2.0.0", "1.1.0", "0.9.0"], Some("1.1.0")).await;
    fixture.analysis.latest_status = Some(status(&[("serde", "2.0.0", false)]));
    fixture.analysis.fallback_status = Some(status(&[("serde", "1.1.0", true)]));
    assert!(agreed_edits(&fixture, COOLDOWN).is_empty());
}

#[tokio::test]
async fn unverified_substitute_is_not_written() {
    let mut fixture = cargo("0.9.0", &["2.0.0", "1.1.0", "0.9.0"], Some("1.1.0")).await;
    fixture.analysis.latest_status = Some(status(&[("serde", "2.0.0", false)]));
    assert!(agreed_edits(&fixture, COOLDOWN).is_empty());
}

#[tokio::test]
async fn natively_held_latest_is_replaced_by_the_eligible_version() {
    let content = "[dependencies]\nserde = \"0.9.0\"\n";
    let mut fixture = fixture(
        EcosystemId::Cargo,
        "Cargo.toml",
        content,
        Some("[registry]\nglobal-min-publish-age = \"7 days\"\n"),
    )
    .await;
    let package = versions(
        fixture.analysis.now,
        &["2.0.0", "1.1.0", "0.9.0"],
        Some("1.1.0"),
    );
    let name = key(&fixture, "serde");
    fixture.analysis.cached_versions.insert(name, package);

    assert_eq!(
        texts(&agreed_edits(&fixture, FreshnessSettings::Disabled)),
        ["1.1.0"]
    );
}

const POETRY: &str = r#"[tool.poetry.dependencies]
foo = [{ version = "^1.0", python = "<3.9" }, { version = "^2.0", python = ">=3.9" }]
bar = "^1.0"
"#;

async fn poetry() -> Fixture {
    poetry_with(POETRY).await
}

async fn poetry_with(content: &str) -> Fixture {
    let mut fixture = fixture(EcosystemId::Pypi, "pyproject.toml", content, None).await;
    for name in ["foo", "bar"] {
        let package = versions(fixture.analysis.now, &["3.0.0", "2.0.0", "1.0.0"], None);
        let name = key(&fixture, name);
        fixture.analysis.cached_versions.insert(name, package);
    }
    fixture
}

#[tokio::test]
async fn poetry_multiple_constraints_are_written_by_neither_writer() {
    let fixture = poetry().await;
    let edits = agreed_edits(&fixture, FreshnessSettings::Disabled);
    assert_eq!(edits.len(), 1, "only `bar`: {edits:?}");
    assert_eq!(edits[0].0, 2);
}

/// Under a release-age window the restriction still wins over the cooldown pause.
#[tokio::test]
async fn held_poetry_multiple_constraints_are_reported_as_not_safely_editable() {
    let fixture = poetry().await;
    let reparse = EcosystemReparse {
        ecosystem: &fixture.ecosystem,
        uri: &fixture.analysis.uri,
    };
    let plan = plan_updates(
        &fixture.analysis,
        &fixture.content,
        &reparse,
        &["foo".to_string()],
        &IgnoreRules::empty(),
        COOLDOWN,
        fixture.analysis.now,
    );

    let foo: Vec<_> = plan.items.iter().filter(|i| i.name == "foo").collect();
    assert_eq!(foo.len(), 2, "{plan:?}");
    for item in foo {
        assert!(
            matches!(
                item.outcome,
                Outcome::Skipped {
                    reason: SkipReason::NotSafelyEditable(UnplannableReason::MultipleConstraints),
                    ..
                }
            ),
            "{item:?}"
        );
    }
    let run = UpdateRun {
        plan,
        lockfile: LockfileOutcome::NotApplicable(NotApplicableReason::NothingApplied),
    };
    assert_eq!(
        crate::exit::update_exit_code(&run),
        crate::exit::EXIT_POLICY_VIOLATION
    );
}

/// The `--security-only` plan of `content` for an advisory on `foo` fixed in `fixed`.
async fn poetry_security_plan(content: &str, fixed: &str) -> UpdatePlan {
    let mut fixture = poetry_with(content).await;
    let advisory = Arc::new(
        Advisory::new(
            "GHSA-aaaa-bbbb-cccc".to_string(),
            "2026-01-01T00:00:00Z".to_string(),
            VulnSeverity::High,
        )
        .unwrap()
        .with_fixed_versions(vec![OsvVersion::new(fixed)]),
    );
    let vuln_keys = fixture
        .analysis
        .parse_result
        .vulnerability_keys(&HashMap::new(), None);
    let mut vulnerabilities = VulnerabilityMap::new();
    let mut latest_status = LatestStatusMap::new();
    fixture
        .analysis
        .parse_result
        .for_each_formatted_dependency(&mut |bound| {
            if bound.dependency().name().as_str() != "foo" {
                return;
            }
            let key = deps_core::osv::vuln_key_for(
                bound.dependency(),
                Some(&vuln_keys),
                bound.formatter(),
            );
            vulnerabilities.insert(
                key.clone(),
                ScanOutcome::Vulnerable(DependencyVulnerabilities::new(Capped::new(
                    vec![Arc::clone(&advisory)],
                    1,
                ))),
            );
            latest_status.insert(
                key,
                UpgradeStatus::CandidateClean {
                    version: ConcreteVersion::new(fixed),
                },
            );
        });
    fixture.analysis.vulnerabilities = Some(vulnerabilities);
    fixture.analysis.latest_status = Some(latest_status);
    let cache = Arc::new(HttpCache::new());
    let osv = OsvClient::for_test(cache, "http://127.0.0.1:1".to_string());

    plan_security_updates(
        &fixture.analysis,
        fixture.ecosystem.as_ref(),
        &osv,
        &[],
        &IgnoreRules::empty(),
        FreshnessSettings::Disabled,
        FetchTimeout::try_from_secs(1).unwrap(),
    )
    .await
}

/// A constraint that already admits the fix needs only a lock update; only the one that would be
/// rewritten is reported as unwritable.
#[tokio::test]
async fn poetry_constraint_admitting_the_fix_needs_only_a_lock_update() {
    // PEP 440 ranges: the formatter models no Poetry caret, so a caret never reads as admitting.
    let content = r#"[tool.poetry.dependencies]
foo = [{ version = ">=1.0,<2.0", python = "<3.9" }, { version = ">=2.0", python = ">=3.9" }]
bar = "^1.0"
"#;
    let plan = poetry_security_plan(content, "1.5.0").await;

    assert_eq!(plan.items.len(), 2, "one item per constraint: {plan:?}");
    assert!(
        matches!(
            plan.items[0].outcome,
            Outcome::RequiresLockfileUpdate { .. }
        ),
        "{plan:?}"
    );
    assert!(
        matches!(
            plan.items[1].outcome,
            Outcome::Skipped {
                reason: SkipReason::NotSafelyEditable(UnplannableReason::MultipleConstraints),
                ..
            }
        ),
        "{plan:?}"
    );
}

#[tokio::test]
async fn poetry_multiple_constraints_are_not_written_by_the_security_planner() {
    let plan = poetry_security_plan(POETRY, "3.0.0").await;

    assert_eq!(plan.items.len(), 2, "one item per constraint: {plan:?}");
    for item in &plan.items {
        assert!(
            matches!(
                item.outcome,
                Outcome::Skipped {
                    reason: SkipReason::NotSafelyEditable(UnplannableReason::MultipleConstraints),
                    ..
                }
            ),
            "{item:?}"
        );
    }
    let run = UpdateRun {
        plan,
        lockfile: LockfileOutcome::NotApplicable(NotApplicableReason::NothingApplied),
    };
    assert_eq!(
        crate::exit::update_exit_code(&run),
        crate::exit::EXIT_POLICY_VIOLATION
    );
}

/// Why `latest` itself is not written once no window is in effect.
fn unwritten_latest_reasons(fixture: &Fixture) -> Vec<UnplannableReason> {
    fixture
        .analysis
        .parse_result
        .collect_update_candidates(
            &fixture.content,
            fixture.analysis.version_data(),
            FreshnessSettings::Disabled,
        )
        .into_iter()
        .filter_map(|candidate| match candidate {
            UpdateCandidate::Unplannable { reason, .. } => Some(reason),
            UpdateCandidate::Planned(_) | UpdateCandidate::Held { .. } => None,
        })
        .collect()
}

#[tokio::test]
async fn unsafe_latest_under_a_hold_is_replaced_by_the_eligible_version() {
    let fixture = cargo("0.9.0", &["2.0.0\"", "1.1.0", "0.9.0"], Some("1.1.0")).await;
    assert_eq!(
        unwritten_latest_reasons(&fixture),
        [UnplannableReason::UnsafeLatestVersion]
    );
    assert_eq!(texts(&agreed_edits(&fixture, COOLDOWN)), ["1.1.0"]);
}

#[tokio::test]
async fn non_literal_span_under_a_hold_is_written_by_neither_writer() {
    // The TOML escape makes the declared span differ from the requirement text.
    let content = "[dependencies]\nserde = \"0.9\\u002E0\"\n";
    let mut fixture = fixture(EcosystemId::Cargo, "Cargo.toml", content, None).await;
    let package = versions(
        fixture.analysis.now,
        &["2.0.0", "1.1.0", "0.9.0"],
        Some("1.1.0"),
    );
    let name = key(&fixture, "serde");
    fixture.analysis.cached_versions.insert(name, package);

    assert_eq!(
        unwritten_latest_reasons(&fixture),
        [UnplannableReason::NonLiteralSpan]
    );
    assert!(agreed_edits(&fixture, COOLDOWN).is_empty());
}

#[tokio::test]
async fn latest_with_a_lost_publish_time_is_written_by_neither_writer() {
    let mut fixture = cargo("0.9.0", &["2.0.0", "1.1.0", "0.9.0"], Some("1.1.0")).await;
    let name = key(&fixture, "serde");
    let package = PackageVersions::new(
        ConcreteVersion::new("2.0.0"),
        Arc::from(vec![
            ConcreteVersion::new("2.0.0"),
            ConcreteVersion::new("0.9.0"),
        ]),
    )
    .with_missing_publish_time(MissingPublishTime::LookupCut)
    .with_cooldown_fallback(CooldownFallback::new(
        "1.1.0".into(),
        PublishTime::from_unix_secs(1_000),
    ));
    fixture.analysis.cached_versions.insert(name, package);

    assert!(agreed_edits(&fixture, COOLDOWN).is_empty());
    assert_eq!(
        texts(&agreed_edits(&fixture, FreshnessSettings::Disabled)),
        ["2.0.0"]
    );

    let reparse = EcosystemReparse {
        ecosystem: &fixture.ecosystem,
        uri: &fixture.analysis.uri,
    };
    let plan = plan_updates(
        &fixture.analysis,
        &fixture.content,
        &reparse,
        &[],
        &IgnoreRules::empty(),
        COOLDOWN,
        fixture.analysis.now,
    );
    assert_eq!(plan.items.len(), 1, "{plan:?}");
    assert!(
        matches!(
            plan.items[0].outcome,
            Outcome::Skipped {
                reason: SkipReason::PublishTimeUnknown,
                ..
            }
        ),
        "{plan:?}"
    );

    let diagnostics = fixture
        .analysis
        .parse_result
        .generate_diagnostics(
            fixture.analysis.version_data(),
            &fixture.analysis.uri,
            COOLDOWN,
            deps_core::lsp_helpers::DiagnosticSeverities::default(),
        )
        .await;
    assert!(
        diagnostics.iter().any(|d| d.message().contains("2.0.0")
            && d.message().contains("publish time could not be checked")),
        "{diagnostics:?}"
    );
}
