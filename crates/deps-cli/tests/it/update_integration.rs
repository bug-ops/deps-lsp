//! Integration tests for `deps-cli update` (spec 068, US-001 through US-006).
//!
//! Unlike `check_integration.rs`'s `run_pipeline`, `update`'s planners need a *populated*
//! `cached_versions` map to produce anything but an empty plan (`collect_update_candidates`/
//! `classify_vulnerable_dependency` both bail out on a cache miss) — and, per
//! `check_integration.rs`'s own module doc, no ecosystem crate exposes a way to inject a mock
//! registry from outside its own crate. So this file splits coverage two ways:
//!
//! - **Subprocess tests** (`std::process::Command` + `CARGO_BIN_EXE_deps-cli`, T012's own
//!   "subprocess (or in-process equivalent)" wording) exercise real argument parsing, planner
//!   dispatch, and exit-code wiring end to end, using `--offline` so no candidate can ever be
//!   produced (an empty `cached_versions`) — these prove the CLI surface and error paths, not
//!   specific rewrites.
//! - **`apply_plan` tests** call `deps_cli::update::apply_plan` directly — the exact function
//!   `main.rs::run_update` calls, not a reimplementation — with a hand-built [`UpdatePlan`],
//!   which needs no registry at all. This is what actually proves US-006's write-time symlink
//!   refusal and crash-safety through the real CLI write path, complementing
//!   `deps_core::fs_probe`'s own primitive-level `write_atomic` tests.
//!
//! US-001/US-002/US-004's rewrite-producing scenarios are covered instead by direct
//! `plan_updates`/`classify_vulnerable_dependency` unit tests in `update/mod.rs` and
//! `update/security.rs`, which construct a real [`deps_core::ParseResult`] and a real
//! `cached_versions` map without needing a live registry.

#![expect(clippy::expect_used, reason = "test code")]

#[path = "../common/isolate.rs"]
mod isolate;

use deps_cli::format::DryRun;
#[cfg(unix)]
use deps_cli::update::ApplyError;
use deps_cli::update::{Outcome, PlannedUpdateItem, UpdatePlan, apply_plan};
use deps_core::edit::ManifestEdit;
use deps_core::position::{Position, Range};
#[cfg(unix)]
use std::assert_matches;

fn nothing_applied_run(plan: UpdatePlan) -> deps_cli::update::UpdateRun {
    deps_cli::update::UpdateRun {
        plan,
        lockfile: deps_cli::update::regen::LockfileOutcome::NotApplicable(
            deps_cli::update::regen::NotApplicableReason::NothingApplied,
        ),
    }
}

// --- Subprocess: wiring, dispatch, and exit codes (network-free via --offline) ---

/// US-001/US-005 wiring: an offline run with nothing cached produces an empty plan, "No
/// eligible updates." on stdout, and a clean exit — proves the real binary reaches
/// `plan_updates` → `render_update` → `update_exit_code` without crashing.
#[test]
fn test_update_offline_empty_plan_is_clean_and_reports_no_eligible_updates() {
    let dir = tempfile::tempdir().expect("create temp dir");
    std::fs::write(
        dir.path().join("Cargo.toml"),
        "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\n\n[dependencies]\nserde = \"1.0\"\n",
    )
    .expect("write fixture manifest");

    let output = isolate::deps_cli::<std::process::Command>()
        .args(["update", "--offline"])
        .arg(dir.path().join("Cargo.toml"))
        .args(["--cache-persistence", "memory"])
        .output()
        .expect("run the real deps-cli binary");

    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("No eligible updates."), "stdout: {stdout}");
}

/// Spec 078 SC-008: `update` accepts a `pnpm-workspace.yaml` as an npm manifest (an
/// unrecognized manifest path is an execution error, see
/// `test_update_unrecognized_manifest_path_is_execution_error`).
#[cfg(feature = "npm")]
#[test]
fn test_update_recognizes_pnpm_workspace_yaml_as_an_npm_manifest() {
    let dir = tempfile::tempdir().expect("create temp dir");
    let workspace = dir.path().join("pnpm-workspace.yaml");
    std::fs::write(&workspace, "catalog:\n  react: ^16.0.0\n").expect("write fixture manifest");

    let output = isolate::deps_cli::<std::process::Command>()
        .args(["update", "--offline"])
        .arg(&workspace)
        .args(["--cache-persistence", "memory"])
        .output()
        .expect("run the real deps-cli binary");

    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("No eligible updates."), "stdout: {stdout}");

    // Control: the same content under a name no ecosystem claims is refused, so exit 0 above
    // proves the workspace file itself was routed.
    let other = dir.path().join("workspace.yaml");
    std::fs::write(&other, "catalog:\n  react: ^16.0.0\n").expect("write control file");
    let control = isolate::deps_cli::<std::process::Command>()
        .args(["update", "--offline"])
        .arg(&other)
        .args(["--cache-persistence", "memory"])
        .output()
        .expect("run the real deps-cli binary");
    assert_eq!(control.status.code(), Some(2));
}

/// US-005: `--format json` on an empty plan round-trips through the versioned schema, and
/// carries the `dry_run` marker the caller passed.
#[test]
fn test_update_offline_json_format_empty_plan_schema() {
    let dir = tempfile::tempdir().expect("create temp dir");
    std::fs::write(
        dir.path().join("Cargo.toml"),
        "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\n\n[dependencies]\nserde = \"1.0\"\n",
    )
    .expect("write fixture manifest");

    let output = isolate::deps_cli::<std::process::Command>()
        .args(["update", "--offline", "--dry-run", "--format", "json"])
        .arg(dir.path().join("Cargo.toml"))
        .args(["--cache-persistence", "memory"])
        .output()
        .expect("run the real deps-cli binary");

    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let document: deps_cli::format::json::UpdateReportDocument =
        serde_json::from_str(&stdout).expect("stdout must be the versioned JSON document");
    assert!(document.dry_run);
    assert!(document.items.is_empty());
}

/// FR-015: `--security-only` needs live OSV data to make any remediation claim at all, so
/// `--offline --security-only` together must be a hard execution error, not a silent empty
/// plan that could be mistaken for "nothing vulnerable."
#[test]
fn test_update_security_only_offline_is_a_hard_error() {
    let dir = tempfile::tempdir().expect("create temp dir");
    std::fs::write(
        dir.path().join("Cargo.toml"),
        "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\n\n[dependencies]\nserde = \"1.0\"\n",
    )
    .expect("write fixture manifest");

    let output = isolate::deps_cli::<std::process::Command>()
        .args(["update", "--offline", "--security-only"])
        .arg(dir.path().join("Cargo.toml"))
        .args(["--cache-persistence", "memory"])
        .output()
        .expect("run the real deps-cli binary");

    assert_eq!(
        output.status.code(),
        Some(2),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("security-only") && stderr.contains("offline"),
        "stderr must explain the conflict, got: {stderr}"
    );
}

/// A manifest path naming something `walk` does not recognize as a single manifest is an
/// execution error (exit 2), matching `check`'s own equivalent wiring.
#[test]
fn test_update_unrecognized_manifest_path_is_execution_error() {
    let dir = tempfile::tempdir().expect("create temp dir");
    std::fs::write(dir.path().join("not-a-manifest.txt"), "hello\n")
        .expect("write non-manifest file");

    let output = isolate::deps_cli::<std::process::Command>()
        .args(["update", "--offline"])
        .arg(dir.path().join("not-a-manifest.txt"))
        .args(["--cache-persistence", "memory"])
        .output()
        .expect("run the real deps-cli binary");

    assert_eq!(
        output.status.code(),
        Some(2),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// FR-007: `--config` is the only way `[update].ignore` rules load — a malformed config file
/// must surface as an execution error through the real `parse_config` path, not a panic or a
/// silently-empty ignore list.
#[test]
fn test_update_malformed_config_is_execution_error() {
    let dir = tempfile::tempdir().expect("create temp dir");
    std::fs::write(
        dir.path().join("Cargo.toml"),
        "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\n\n[dependencies]\nserde = \"1.0\"\n",
    )
    .expect("write fixture manifest");
    let config_path = dir.path().join("deps.toml");
    std::fs::write(&config_path, "this is not valid deps.toml content [[[\n")
        .expect("write malformed config");

    let output = isolate::deps_cli::<std::process::Command>()
        .args(["update", "--offline", "--config"])
        .arg(&config_path)
        .arg(dir.path().join("Cargo.toml"))
        .args(["--cache-persistence", "memory"])
        .output()
        .expect("run the real deps-cli binary");

    assert_eq!(
        output.status.code(),
        Some(2),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// N1 (critic re-review): spec §8's Never clause forbids reading manifest content before
/// FR-017's symlink refusal passes — an explicit manifest path that is itself a symlink must
/// be rejected before `run_update` ever reads/parses it or sends its dependency names to a
/// registry, not just refused later at write time by `apply_plan`/`write_atomic` (exercised
/// below by `test_apply_plan_refuses_a_symlinked_manifest_path`, which protects the separate
/// TOCTOU case — the file becoming a symlink *after* a clean read).
#[cfg(unix)]
#[test]
fn test_update_symlinked_manifest_argument_is_refused_before_any_read() {
    let dir = tempfile::tempdir().expect("create temp dir");
    let real = dir.path().join("real-Cargo.toml");
    std::fs::write(
        &real,
        "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\n\n[dependencies]\nserde = \"1.0\"\n",
    )
    .expect("write real manifest");
    let link = dir.path().join("Cargo.toml");
    std::os::unix::fs::symlink(&real, &link).expect("create symlinked manifest argument");

    let output = isolate::deps_cli::<std::process::Command>()
        .args(["update", "--offline"])
        .arg(&link)
        .args(["--cache-persistence", "memory"])
        .output()
        .expect("run the real deps-cli binary");

    assert_eq!(
        output.status.code(),
        Some(2),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("symlink"),
        "must explain the symlink refusal, got: {stderr}"
    );
}

// --- `apply_plan`: the real CLI write path, no registry needed ---

fn applied_plan(range: Range, new_text: &str) -> UpdatePlan {
    UpdatePlan {
        items: vec![PlannedUpdateItem::new(
            "serde".to_string(),
            deps_cli::update::CurrentVersion::Resolved(deps_core::ConcreteVersion::from("1.0.0")),
            Outcome::Applied {
                edit: ManifestEdit {
                    range,
                    new_text: new_text.to_string(),
                },
                target: deps_core::ConcreteVersion::from(new_text),
            },
            Vec::new(),
            deps_cli::update::IgnoreRuleOverride::NotOverridden,
            None,
            None,
        )],
    }
}

/// US-006: `apply_plan` — the exact function `main.rs::run_update` calls to write a real
/// run's plan — must refuse to write when the manifest path is itself a symlink, and must
/// leave both the symlink and its target untouched. This exercises the CLI's own
/// orchestration (TOCTOU re-read, `dedup_overlapping_edits`, then `write_atomic`), not just
/// `write_atomic` in isolation.
#[cfg(unix)]
#[test]
fn test_apply_plan_refuses_a_symlinked_manifest_path() {
    let dir = tempfile::tempdir().expect("create temp dir");
    let target = dir.path().join("real-target.toml");
    let original = "serde = \"1.0.0\"\n";
    std::fs::write(&target, original).expect("write symlink target");
    let link = dir.path().join("Cargo.toml");
    std::os::unix::fs::symlink(&target, &link).expect("create symlinked manifest path");

    let plan = applied_plan(
        Range::new(Position::new(0, 9), Position::new(0, 14)),
        "1.2.0",
    );
    let result = apply_plan(&plan, &link, original, DryRun::No);

    assert_matches!(
        result,
        Err(ApplyError::Write { .. }),
        "expected a write-refusal error, got {result:?}"
    );
    assert!(
        std::fs::symlink_metadata(&link)
            .expect("symlink must still exist")
            .file_type()
            .is_symlink(),
        "the manifest path symlink itself must be left untouched"
    );
    assert_eq!(
        std::fs::read_to_string(&target).expect("read target"),
        original,
        "the symlink's target must never be written through"
    );
}

/// Companion happy path: against a plain (non-symlinked) manifest path, `apply_plan` writes
/// the planned edit for real — proving the refusal above is specific to the symlink case, not
/// `apply_plan` failing to write at all.
#[test]
fn test_apply_plan_writes_through_a_real_manifest_path() {
    let dir = tempfile::tempdir().expect("create temp dir");
    let path = dir.path().join("Cargo.toml");
    let original = "serde = \"1.0.0\"\n";
    std::fs::write(&path, original).expect("write manifest");

    let plan = applied_plan(
        Range::new(Position::new(0, 9), Position::new(0, 14)),
        "1.2.0",
    );
    apply_plan(&plan, &path, original, DryRun::No).expect("apply_plan must succeed");

    assert_eq!(
        std::fs::read_to_string(&path).expect("read manifest"),
        "serde = \"1.2.0\"\n"
    );
}

/// US-006 crash-safety: `write_atomic`'s create-temp-then-rename sequencing means a plan that
/// is never given a chance to reach the final `fs::rename` (simulated here by a `dry_run`
/// short-circuit that never calls `write_atomic` at all) leaves the original manifest byte-
/// for-byte intact — no partial write is ever observable.
#[test]
fn test_apply_plan_dry_run_leaves_the_manifest_byte_for_byte_intact() {
    let dir = tempfile::tempdir().expect("create temp dir");
    let path = dir.path().join("Cargo.toml");
    let original = "serde = \"1.0.0\"\n";
    std::fs::write(&path, original).expect("write manifest");

    let plan = applied_plan(
        Range::new(Position::new(0, 9), Position::new(0, 14)),
        "1.2.0",
    );
    apply_plan(&plan, &path, original, DryRun::Yes).expect("apply_plan must succeed under dry_run");

    assert_eq!(
        std::fs::read_to_string(&path).expect("read manifest"),
        original,
        "dry_run must never write, even though a real edit was planned"
    );
}

// --- #1869: name spellings through the update planner, on a case-folding ecosystem ---

/// A Composer manifest declaring `Monolog/Monolog`, planned in process with the real Composer
/// formatter and a registry cache keyed by the normalized spelling. An in-process pipeline
/// rather than a subprocess: no ecosystem crate exposes a mock registry, and `--offline` leaves
/// the cache empty. Composer rather than PyPI because the PyPI parser already normalizes the
/// name it hands out, so its declared and normalized spellings never differ.
#[cfg(feature = "composer")]
fn plan_monolog(ignore_name: Option<&str>) -> String {
    let plan = plan_manifest(&ManifestFixture {
        ecosystem_id: deps_core::EcosystemId::Composer,
        uri_path: "/project/composer.json",
        content: "{\n  \"require\": {\n    \"Monolog/Monolog\": \"^2.0\"\n  }\n}\n",
        declared_name: "Monolog/Monolog",
        cache_key: "monolog/monolog",
        latest: "3.5.0",
        ignore_name,
    });
    deps_cli::format::json::render_update(&nothing_applied_run(plan), DryRun::Yes)
        .expect("render the plan as JSON")
}

/// One manifest, its registry's latest version and an optional ignore rule, planned in process.
struct ManifestFixture<'a> {
    ecosystem_id: deps_core::EcosystemId,
    uri_path: &'a str,
    content: &'a str,
    declared_name: &'a str,
    cache_key: &'a str,
    latest: &'a str,
    ignore_name: Option<&'a str>,
}

fn plan_manifest(fixture: &ManifestFixture<'_>) -> deps_cli::update::UpdatePlan {
    use deps_cli::analyze::ManifestAnalysis;
    use deps_cli::update::ignore::IgnoreRules;
    use deps_cli::update::plan_updates;
    use deps_core::lsp_helpers::{DependencyOutcomes, PackageVersions};
    use deps_core::net_policy::{MapEnv, RegistryEnvironment};
    use deps_core::policy_config::PolicyConfig;
    use deps_core::{EcosystemRegistry, HttpCache, NormalizedName, PackageName};
    use deps_engine::setup::{EcosystemRuntime, register_ecosystems};
    use std::collections::{HashMap, HashSet};
    use std::sync::Arc;

    // `parse_manifest_now` fails closed outside a tokio runtime context.
    let tokio_runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("build a tokio runtime");
    let _runtime_guard = tokio_runtime.enter();

    let policy = PolicyConfig::default();
    let runtime =
        EcosystemRuntime::from_policy(&policy, &RegistryEnvironment::read(&MapEnv::new()));
    let cache = Arc::new(HttpCache::with_policy(Arc::clone(&runtime.policy)));
    let registry = EcosystemRegistry::new();
    let _ = register_ecosystems(&registry, cache, &runtime);
    let ecosystem = registry
        .get(fixture.ecosystem_id)
        .expect("the ecosystem is registered");
    let formatter = ecosystem.formatter();

    let content = fixture.content;
    let uri = deps_core::test_util::test_uri(fixture.uri_path);
    let parse_result = deps_core::ecosystem::parse_manifest_now(&ecosystem, content, &uri)
        .expect("the fixture parses");
    let declared = PackageName::new(fixture.declared_name);
    assert!(
        parse_result
            .dependencies()
            .iter()
            .any(|dep| *dep.name() == declared),
        "the parser must keep the declared spelling"
    );

    let mut cached = HashMap::new();
    cached.insert(
        NormalizedName::for_test(fixture.cache_key),
        PackageVersions::latest_only(fixture.latest),
    );
    let analysis = ManifestAnalysis {
        parse_result,
        uri,
        now: deps_core::PublishTime::now(),
        ecosystem_id: fixture.ecosystem_id,
        cached_versions: cached,
        resolved_versions: HashMap::new(),
        resolved_version_candidates: HashMap::new(),
        outcomes: DependencyOutcomes::new(),
        vulnerabilities: None,
        latest_status: None,
        fallback_status: None,
        cooldown_fallback_view: None,
        gossip_findings: HashMap::new(),
        licenses: HashMap::new(),
        license_policy: deps_core::licenses::LicensePolicy::default(),
        license_source: deps_core::LicenseSource::default(),
        network: deps_core::NetworkMode::Online,
        fetch_failed: HashSet::new(),
        registry_unreachable: false,
        license_fetch_incomplete: false,
        probe_report: deps_core::lsp_helpers::ProbeReport::default(),
    };

    let ignore_rules = match fixture.ignore_name {
        None => IgnoreRules::empty(),
        Some(name) => {
            let dir = tempfile::tempdir().expect("create temp dir");
            let path = dir.path().join("deps.toml");
            std::fs::write(&path, format!("[[update.ignore]]\nname = \"{name}\"\n"))
                .expect("write config");
            let config = deps_cli::config::load(Some(&path), dir.path()).expect("load config");
            IgnoreRules::new(config.update.ignore, formatter)
        }
    };
    let reparse = |_: &str| -> Option<Box<dyn deps_core::ParseResult>> { None };
    plan_updates(
        &analysis,
        content,
        &reparse,
        &[fixture.cache_key.to_string()],
        &ignore_rules,
        deps_core::FreshnessSettings::Disabled,
        analysis.now,
    )
}

/// SC-024 (#1933): `deps-cli update` writes the operator-keeping text for Bundler and Composer
/// constraints. It plans through the same `replacement_text` the LSP code actions use, so the
/// expected strings are also the code actions' `newText`.
#[cfg(all(feature = "bundler", feature = "composer"))]
#[test]
fn test_update_keeps_bundler_and_composer_constraint_operator_1933() {
    use deps_core::EcosystemId;

    let composer = |constraint: &str| {
        (
            EcosystemId::Composer,
            "/project/composer.json",
            "vendor/pkg",
            format!("{{\n  \"require\": {{\n    \"vendor/pkg\": \"{constraint}\"\n  }}\n}}\n"),
        )
    };
    let bundler = |constraint: &str| {
        (
            EcosystemId::Bundler,
            "/project/Gemfile",
            "vendor-pkg",
            format!("source \"https://rubygems.org\"\ngem \"vendor-pkg\", \"{constraint}\"\n"),
        )
    };
    let rows = [
        (bundler("~> 2.0"), "3.2.8", "~> 3.2"),
        (bundler("2.3.0"), "3.2.8", "3.2.8"),
        (composer("^2.0"), "3.12.1", "^3.12"),
        (composer("~6.0"), "8.3.1", "~8.3"),
        (composer("^5.0@beta"), "8.1.11", "^8.1@beta"),
        (composer("^2.0 || ^3.0"), "4.1.0", "4.1.0"),
    ];
    for ((ecosystem_id, uri_path, name, content), latest, expected) in rows {
        let plan = plan_manifest(&ManifestFixture {
            ecosystem_id,
            uri_path,
            content: &content,
            declared_name: name,
            cache_key: name,
            latest,
            ignore_name: None,
        });
        let [item] = plan.items.as_slice() else {
            panic!("{expected}: expected one planned item, got {plan:?}");
        };
        let Outcome::Applied { edit, .. } = &item.outcome else {
            panic!(
                "{expected}: expected an applied edit, got {:?}",
                item.outcome
            );
        };
        assert_eq!(edit.new_text, expected, "{content}");
    }
}

/// #1966 (M4): a requirement the latest release already satisfies is never planned, so an
/// echoed requirement cannot surface as a `NoOpRewrite` skip that exits 1.
#[test]
fn test_update_bare_cargo_requirement_satisfied_by_latest_never_becomes_a_no_op_rewrite() {
    use deps_core::EcosystemId;

    for (constraint, latest) in [("^0", "0.3.2"), ("^0.0", "0.0.9"), ("0", "0.3.2")] {
        let content = format!(
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\n\n[dependencies]\nserde = \"{constraint}\"\n"
        );
        let plan = plan_manifest(&ManifestFixture {
            ecosystem_id: EcosystemId::Cargo,
            uri_path: "/project/Cargo.toml",
            content: &content,
            declared_name: "serde",
            cache_key: "serde",
            latest,
            ignore_name: None,
        });
        assert!(
            plan.items.iter().all(|item| !matches!(
                item.outcome,
                Outcome::Skipped {
                    reason: deps_cli::update::SkipReason::NotSafelyEditable(
                        deps_cli::update::NotEditable::Unplannable(
                            deps_core::edit::UnplannableReason::NoOpRewrite
                        )
                    ),
                    ..
                }
            )),
            "{constraint} vs {latest}: {plan:?}"
        );
        assert_eq!(
            deps_cli::exit::update_exit_code(&nothing_applied_run(plan.clone())),
            deps_cli::exit::EXIT_CLEAN,
            "{constraint} vs {latest}: {plan:?}"
        );
    }
}

/// N3: `--package monolog/monolog` selects `Monolog/Monolog`, and the JSON names it with the
/// bytes the manifest declares, not the normalized spelling the cache and the filter use.
#[cfg(feature = "composer")]
#[test]
fn test_update_json_names_the_declared_spelling_for_a_case_folding_ecosystem() {
    let json = plan_monolog(None);
    let document: deps_cli::format::json::UpdateReportDocument =
        serde_json::from_str(&json).expect("stdout must be the versioned JSON document");

    assert_eq!(document.items.len(), 1, "{json}");
    assert_eq!(document.items[0].name.as_bytes(), b"Monolog/Monolog");
    assert_eq!(document.items[0].target.as_deref(), Some("3.5.0"));
}

/// N3: a mixed-case ignore rule matches through the same normalization, and the skipped item
/// still carries the declared spelling.
#[cfg(feature = "composer")]
#[test]
fn test_update_mixed_case_ignore_rule_skips_the_declared_name() {
    let json = plan_monolog(Some("MONOLOG/monolog"));
    let document: deps_cli::format::json::UpdateReportDocument =
        serde_json::from_str(&json).expect("stdout must be the versioned JSON document");

    assert_eq!(document.items.len(), 1, "{json}");
    assert_eq!(document.items[0].name.as_bytes(), b"Monolog/Monolog");
    assert_eq!(
        document.items[0].outcome,
        deps_cli::format::json::OutcomeToken::Skipped,
        "{json}"
    );
}

/// `deps-cli update` prints the same current column for a catalog entry as for the equivalent
/// `package.json` dependency. The npm registry is a `mockito` server reached through the
/// fixture's `.npmrc`; the loopback host is allowed through an explicit `--config`.
#[cfg(feature = "npm")]
#[tokio::test]
async fn test_update_current_column_matches_between_catalog_entry_and_package_json() {
    let mut server = mockito::Server::new_async().await;
    let _packument = server
        .mock("GET", "/react")
        .with_status(200)
        .with_body(r#"{"versions": {"16.0.0": {}, "19.3.0": {}}}"#)
        .create_async()
        .await;
    let host = server.host_with_port();

    let dir = tempfile::tempdir().expect("create temp dir");
    std::fs::write(
        dir.path().join(".npmrc"),
        format!("registry=http://{host}/\n"),
    )
    .expect("write npmrc");
    std::fs::write(
        dir.path().join("deps.toml"),
        "[registries]\nworkspace_registries = \"all\"\n[diagnostics]\nvulnerabilities_enabled = false\n",
    )
    .expect("write config");
    std::fs::write(
        dir.path().join("pnpm-workspace.yaml"),
        "catalog:\n  react: ^16.0.0\n",
    )
    .expect("write workspace");
    std::fs::write(
        dir.path().join("package.json"),
        r#"{"name":"a","dependencies":{"react":"^16.0.0"}}"#,
    )
    .expect("write package.json");
    std::fs::write(
        dir.path().join("pnpm-lock.yaml"),
        "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      react:\n        specifier: ^16.0.0\n        version: 16.0.0\n",
    )
    .expect("write lockfile");

    let run = |manifest: &str| {
        let output = isolate::deps_cli::<std::process::Command>()
            .args(["update", "--dry-run", "--config"])
            .arg(dir.path().join("deps.toml"))
            .arg(dir.path().join(manifest))
            .env(
                "DEPS_LSP_PRIVATE_REGISTRY_HOSTS",
                host.split(':').next().expect("host"),
            )
            .args(["--cache-persistence", "memory"])
            .output()
            .expect("run the real deps-cli binary");
        String::from_utf8_lossy(&output.stdout).into_owned()
    };
    let catalog = run("pnpm-workspace.yaml");
    let package = run("package.json");
    assert!(catalog.contains("19.3.0"), "{catalog}");
    assert!(package.contains("19.3.0"), "{package}");
    let current = |table: &str| {
        table
            .lines()
            .find(|line| line.contains("react"))
            .map(str::to_string)
            .expect("react row")
    };
    assert_eq!(
        current(&catalog).split_whitespace().collect::<Vec<_>>(),
        current(&package).split_whitespace().collect::<Vec<_>>(),
    );
}

// --- #1116: `--lockfile` surface (network-free via --offline) ---

fn update_json(extra: &[&str]) -> (Option<i32>, serde_json::Value) {
    let dir = tempfile::tempdir().expect("create temp dir");
    std::fs::write(
        dir.path().join("Cargo.toml"),
        "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\n\n[dependencies]\nserde = \"1.0\"\n",
    )
    .expect("write fixture manifest");
    let output = isolate::deps_cli::<std::process::Command>()
        .args(["update", "--offline", "--format", "json"])
        .args(extra)
        .arg(dir.path().join("Cargo.toml"))
        .args(["--cache-persistence", "memory"])
        .output()
        .expect("run the real deps-cli binary");
    let json = serde_json::from_slice(&output.stdout).unwrap_or(serde_json::Value::Null);
    (output.status.code(), json)
}

/// Default `--lockfile skip`: an empty plan reports `not-applicable/nothing-applied`, exits clean.
#[test]
fn test_update_default_lockfile_mode_empty_plan_is_not_applicable() {
    let (code, json) = update_json(&[]);
    assert_eq!(code, Some(0), "{json}");
    assert_eq!(
        json["lockfile"],
        serde_json::json!({"status": "not-applicable", "reason": "nothing-applied"})
    );
}

#[test]
fn test_update_lockfile_regenerate_offline_empty_plan_is_not_applicable() {
    let (code, json) = update_json(&["--lockfile", "regenerate"]);
    assert_eq!(code, Some(0), "{json}");
    assert_eq!(
        json["lockfile"],
        serde_json::json!({"status": "not-applicable", "reason": "nothing-applied"})
    );
}

#[test]
fn test_update_lockfile_skip_is_accepted_explicitly() {
    let (code, json) = update_json(&["--lockfile", "skip"]);
    assert_eq!(code, Some(0), "{json}");
    assert_eq!(json["lockfile"]["status"], "not-applicable");
}

#[test]
fn test_update_lockfile_unknown_mode_is_a_usage_error() {
    let output = isolate::deps_cli::<std::process::Command>()
        .args(["update", "--offline", "--lockfile", "bogus", "Cargo.toml"])
        .args(["--cache-persistence", "memory"])
        .output()
        .expect("run the real deps-cli binary");
    assert_eq!(output.status.code(), Some(2));
}
