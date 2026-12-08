//! Integration tests for the `check` pipeline: `walk` → `report::check_manifest` →
//! `format`/`exit`, run against real fixture manifests and real ecosystem registrations
//! (via `deps_engine::setup::register_ecosystems`) — never a fake `Ecosystem`, since none of
//! the ecosystem crates expose a public way to inject a mock registry from outside their own
//! crate (their `with_base_for_test`-style constructors are `#[cfg(test)] pub(crate)`).
//!
//! Every scenario here runs `--offline` (FR-013): [`deps_core::HttpCache::set_offline`]
//! intercepts before any real HTTP call reaches the network, so these tests are fast and
//! deterministic without needing a mock registry server. This also doubles as the SC-004
//! network-isolation test — see `test_offline_run_completes_without_network_access`, and its
//! doc comment for exactly what is (and is not) proved without a request-counting test
//! double (spec 062 review S6).
//!
//! The FR-005/SC-001 cross-tool parity check (spec 062 T025, #1803) lives in
//! `deps-lsp`'s `tests/diagnostics_parity.rs`: it drives a real `ServerState` through
//! `handle_diagnostics` and this crate's `check_manifest` on the same fixtures and compares
//! the diagnostic sets. It is needed because both adapters call the same
//! `deps_engine::classify::*` functions and `Ecosystem::generate_diagnostics`, yet the
//! *inputs* fed into that shared call can still diverge per adapter (spec 062 review C2: this
//! crate once dropped `fetch_result.licenses` entirely).

// `allow-expect-in-tests` only recognizes `#[test]` bodies, not the plain helper functions
// (`offline_context`/`run_pipeline`) every test here calls.
#![expect(clippy::expect_used, reason = "test code")]

use deps_cli::exit::{EXIT_CLEAN, ExecutionOutcome, exit_code};
use deps_cli::report::{CheckContext, CheckReport, FailOnPolicy, OsvCoverage, check_manifest};
use deps_cli::{format, walk};
use deps_core::net_policy::{MapEnv, RegistryEnvironment};
use deps_core::osv::OsvClient;
use deps_core::policy_config::{LicensePolicyConfig, OsvChecks, PolicyConfig};
use deps_core::{EcosystemRegistry, HttpCache, NetworkMode};
use deps_engine::setup::{EcosystemRuntime, register_ecosystems};
use std::sync::Arc;
use std::time::Duration;

/// Builds a real, fully-registered [`EcosystemRegistry`] plus an offline [`CheckContext`] —
/// the same construction `main.rs` performs, minus config-file loading.
fn offline_context() -> (EcosystemRegistry, CheckContext) {
    let policy = PolicyConfig::default();
    let runtime =
        EcosystemRuntime::from_policy(&policy, &RegistryEnvironment::read(&MapEnv::new()));
    let cache = Arc::new(HttpCache::with_policy(Arc::clone(&runtime.policy)));
    cache.set_offline(NetworkMode::Offline);
    assert!(
        cache.is_offline(),
        "test setup bug: HttpCache must actually be offline before this helper is trusted"
    );
    let registry = EcosystemRegistry::new();
    let _ = register_ecosystems(&registry, Arc::clone(&cache), &runtime);

    let mut policy = policy;
    policy.network.offline = true;

    let ctx = CheckContext {
        cache: Arc::clone(&cache),
        osv: Arc::new(OsvClient::new(Arc::clone(&cache))),
        deps_dev: Arc::new(deps_core::DepsDevClient::new(Arc::clone(&cache))),
        lockfile_cache: Arc::new(deps_core::lockfile::LockFileCache::new()),
        advisory_exemptions: Arc::new(deps_core::lsp_helpers::exemption::OperatorExemptions::none()),
        policy,
    };
    (registry, ctx)
}

/// Runs the full `walk` → `check_manifest` pipeline against `dir` and returns the assembled
/// report plus whether any manifest's registry fetch was reported unreachable.
async fn run_pipeline(dir: &std::path::Path) -> (CheckReport, bool) {
    let (registry, ctx) = offline_context();
    let outcome = walk::walk(
        &[dir.to_path_buf()],
        &registry,
        walk::GitignorePolicy::Ignore,
        walk::SymlinkPolicy::Skip,
    );
    assert!(!outcome.truncated);

    let mut findings = Vec::new();
    let mut had_execution_error = false;
    for manifest in outcome.manifests() {
        let content = deps_core::fs_probe::read_to_string_capped(&manifest.path, 10_000_000)
            .expect("read fixture manifest")
            .expect("fixture manifest under size cap");
        // Review finding M2: mirrors main.rs's fix — `uri_path` (not `path`) drives lockfile
        // lookup, so this harness exercises the same correct wiring `check` itself uses.
        let result = check_manifest(
            &manifest.ecosystem,
            &manifest.uri_path,
            &manifest.display_path,
            &content,
            &ctx,
        )
        .await
        .expect("check_manifest must not fail for a well-formed fixture");
        had_execution_error |= result.registry_unreachable || result.license_fetch_incomplete;
        findings.extend(result.findings);
    }
    (CheckReport { findings }, had_execution_error)
}

/// SC-004's network-isolation guarantee, composed from two facts rather than one black-box
/// timing heuristic (spec 062 review S6):
///
/// 1. `offline_context`'s own assertion proves *this crate's* wiring actually calls
///    `HttpCache::set_offline(NetworkMode::Offline)` — the exact class of bug this PR's own history hit once
///    (the original implementation gated only the OSV scan and forgot the registry fetch
///    path entirely).
/// 2. `HttpCache::ensure_online` — the shared gate every one of `deps-core`'s 4 send sites
///    checks before opening a socket — is deps-core's own, separately audited invariant (spec
///    062 security review F1's audit verified this empirically with a canary token), not
///    something this crate's test suite re-proves from scratch.
///
/// Together these give a real, non-heuristic proof, but neither one is a request counter: no
/// `Registry` implementation is injectable from outside its own ecosystem crate (see this
/// file's module doc), so there is no way to assert "zero calls reached a `Registry` method"
/// from here — only "zero calls reached the network", which is the property SC-004 actually
/// cares about. The bounded timeout below is a belt-and-suspenders regression signal on top of
/// those two proofs, not the proof itself: a real (accidental) network attempt against an
/// unreachable/slow host would hang well past it.
#[tokio::test]
async fn test_offline_run_completes_without_network_access() {
    let dir = tempfile::tempdir().expect("create temp dir");
    std::fs::write(
        dir.path().join("Cargo.toml"),
        "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\n\n[dependencies]\nserde = \"1.0\"\n",
    )
    .expect("write fixture manifest");

    let (report, _had_error) =
        tokio::time::timeout(Duration::from_secs(10), run_pipeline(dir.path()))
            .await
            .expect("offline run must not block on network I/O");

    // `serde` has no lock-file-resolved version and offline mode never fetches, so it
    // surfaces as an unresolved-lookup finding rather than a crash or a silently empty report.
    assert!(
        !report.findings.is_empty(),
        "offline mode must still report on what it can determine"
    );
}

#[tokio::test]
async fn test_empty_directory_produces_no_findings_and_clean_exit() {
    let dir = tempfile::tempdir().expect("create temp dir");
    let (report, had_error) = run_pipeline(dir.path()).await;
    assert!(report.findings.is_empty());
    assert!(!had_error);
    assert_eq!(
        exit_code(
            &report,
            &FailOnPolicy::default_categories(),
            &OsvCoverage::default(),
            OsvChecks::resolve(true, NetworkMode::Offline),
            ExecutionOutcome::from_had_execution_error(had_error)
        ),
        EXIT_CLEAN
    );
}

#[cfg(feature = "npm")]
#[tokio::test]
async fn test_multi_ecosystem_fixture_tree_discovers_both_manifests() {
    let dir = tempfile::tempdir().expect("create temp dir");
    std::fs::write(
        dir.path().join("Cargo.toml"),
        "[package]\nname = \"fixture\"\n\n[dependencies]\nserde = \"1.0\"\n",
    )
    .expect("write cargo manifest");
    std::fs::write(
        dir.path().join("package.json"),
        r#"{"name":"fixture","dependencies":{"left-pad":"1.0.0"}}"#,
    )
    .expect("write npm manifest");

    let (report, _had_error) = run_pipeline(dir.path()).await;
    let ecosystems: std::collections::HashSet<_> =
        report.findings.iter().map(|f| f.ecosystem).collect();
    assert!(ecosystems.contains(&deps_core::EcosystemId::Cargo));
    assert!(ecosystems.contains(&deps_core::EcosystemId::Npm));
}

#[tokio::test]
async fn test_table_and_json_formatters_render_the_same_pipeline_output() {
    let dir = tempfile::tempdir().expect("create temp dir");
    std::fs::write(
        dir.path().join("Cargo.toml"),
        "[package]\nname = \"fixture\"\n\n[dependencies]\nserde = \"1.0\"\n",
    )
    .expect("write fixture manifest");

    let (report, _had_error) = run_pipeline(dir.path()).await;

    let table = format::table::render(&report);
    assert!(table.contains("Cargo.toml"));

    let json = format::json::render(&report).expect("json render must succeed");
    let document: format::json::ReportDocument =
        serde_json::from_str(&json).expect("json must round-trip");
    assert_eq!(document.schema_version, format::json::SCHEMA_VERSION);
    assert_eq!(document.findings.len(), report.findings.len());
}

/// #1884: offline mode is a configured state, not a registry outage, so a dependency with a
/// lock-file version must not be reported as a failed registry lookup.
#[tokio::test]
async fn test_offline_lockfile_dependency_is_not_reported_as_registry_lookup_failure() {
    let dir = tempfile::tempdir().expect("create temp dir");
    std::fs::write(
        dir.path().join("Cargo.toml"),
        "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\n\n[dependencies]\nserde = \"1.0\"\n",
    )
    .expect("write fixture manifest");
    std::fs::write(
        dir.path().join("Cargo.lock"),
        "version = 3\n\n[[package]]\nname = \"fixture\"\nversion = \"0.1.0\"\n\
         dependencies = [\"serde\"]\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.100\"\n\
         source = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
    )
    .expect("write fixture lock file");

    let (report, _had_error) = run_pipeline(dir.path()).await;

    assert!(
        report
            .findings
            .iter()
            .all(|finding| !finding.message.contains("Registry lookup failed")),
        "{:?}",
        report.findings
    );
}

#[tokio::test]
async fn test_sarif_formatter_renders_the_same_pipeline_output() {
    // Directory name needs percent-encoding (`#` reads as a URI fragment separator, space is
    // invalid in a bare URI-reference) — the repro this test guards against (spec 062 review S2/B3).
    let dir = tempfile::tempdir().expect("create temp dir");
    let manifest_dir = dir.path().join("weird dir#name");
    std::fs::create_dir(&manifest_dir).expect("create nested fixture dir");
    std::fs::write(
        manifest_dir.join("Cargo.toml"),
        "[package]\nname = \"fixture\"\n\n[dependencies]\nserde = \"1.0\"\n",
    )
    .expect("write fixture manifest");

    let (report, _had_error) = run_pipeline(dir.path()).await;
    assert!(
        !report.findings.is_empty(),
        "serde 1.0 must produce at least one finding"
    );

    let sarif = format::sarif::to_sarif(&report);
    let results = sarif.runs[0]
        .results
        .as_ref()
        .expect("results must be present");
    assert_eq!(results.len(), report.findings.len());

    for result in results {
        let uri = result
            .locations
            .as_ref()
            .expect("locations must be present")[0]
            .physical_location
            .as_ref()
            .expect("physicalLocation must be present")
            .artifact_location
            .as_ref()
            .expect("artifactLocation must be present")
            .uri
            .as_ref()
            .expect("uri must be present");
        assert!(
            !uri.contains('#'),
            "a literal '#' in {uri:?} would be read as a URI fragment separator"
        );
        assert!(
            !uri.contains(' '),
            "a literal space in {uri:?} is not a valid URI-reference"
        );
        assert!(
            !uri.contains('\\'),
            "{uri:?} must use '/' separators, not the platform's own (possibly '\\\\') display form"
        );
        assert!(
            !std::path::Path::new(uri).is_absolute(),
            "{uri:?} must stay relative to the walked root, matching table/json's own display_path"
        );
    }

    let json = format::sarif::render(&report).expect("sarif render must succeed");
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("sarif must round-trip");
    assert_eq!(parsed["version"], "2.1.0");
}

#[tokio::test]
async fn test_walk_paths_default_to_current_directory_semantics_via_single_file() {
    // Exercises the "explicit manifest path, not a directory" branch of `walk::walk` end to
    // end (FR-002's routing applies identically either way).
    let dir = tempfile::tempdir().expect("create temp dir");
    let manifest = dir.path().join("Cargo.toml");
    std::fs::write(&manifest, "[package]\nname = \"fixture\"\n").expect("write fixture manifest");

    let (registry, ctx) = offline_context();
    let outcome = walk::walk(
        std::slice::from_ref(&manifest),
        &registry,
        walk::GitignorePolicy::Ignore,
        walk::SymlinkPolicy::Skip,
    );
    assert_eq!(outcome.manifests().len(), 1);

    let content = deps_core::fs_probe::read_to_string_capped(&manifest, 10_000_000)
        .expect("read manifest")
        .expect("under size cap");
    let result = check_manifest(
        &outcome.manifests()[0].ecosystem,
        &manifest,
        &manifest,
        &content,
        &ctx,
    )
    .await
    .expect("check_manifest must succeed");
    // `Cargo.toml` with no `[dependencies]` produces no findings at all.
    assert!(result.findings.is_empty());
}

#[tokio::test]
async fn test_sarif_formatter_relativizes_an_absolute_single_file_path() {
    // An explicit file path routes through `walk::walk`'s `root.is_file()` branch, which passes
    // the absolute path through as `display_path` unchanged (spec 062 review R1: `manifest_uri`
    // must not leak it into `artifactLocation.uri` as-is).
    let dir = tempfile::tempdir().expect("create temp dir");
    let manifest = dir.path().join("Cargo.toml");
    assert!(
        manifest.is_absolute(),
        "test setup bug: fixture path must be absolute"
    );
    std::fs::write(
        &manifest,
        "[package]\nname = \"fixture\"\n\n[dependencies]\nserde = \"1.0\"\n",
    )
    .expect("write fixture manifest");

    let (registry, ctx) = offline_context();
    let outcome = walk::walk(
        std::slice::from_ref(&manifest),
        &registry,
        walk::GitignorePolicy::Ignore,
        walk::SymlinkPolicy::Skip,
    );
    assert_eq!(outcome.manifests().len(), 1);
    assert!(
        outcome.manifests()[0].display_path.is_absolute(),
        "test setup bug: this must exercise the absolute-display_path branch"
    );

    let content = deps_core::fs_probe::read_to_string_capped(&manifest, 10_000_000)
        .expect("read manifest")
        .expect("under size cap");
    let result = check_manifest(
        &outcome.manifests()[0].ecosystem,
        &manifest,
        &manifest,
        &content,
        &ctx,
    )
    .await
    .expect("check_manifest must succeed");
    assert!(
        !result.findings.is_empty(),
        "serde 1.0 must produce at least one finding"
    );

    let report = CheckReport {
        findings: result.findings,
    };
    let sarif = format::sarif::to_sarif(&report);
    let results = sarif.runs[0]
        .results
        .as_ref()
        .expect("results must be present");
    for result in results {
        let uri = result
            .locations
            .as_ref()
            .expect("locations must be present")[0]
            .physical_location
            .as_ref()
            .expect("physicalLocation must be present")
            .artifact_location
            .as_ref()
            .expect("artifactLocation must be present")
            .uri
            .as_ref()
            .expect("uri must be present");
        assert!(
            !std::path::Path::new(uri).is_absolute(),
            "{uri:?} must not stay absolute — it leaks local machine path structure into a \
             document meant to be uploaded to GitHub code scanning"
        );
    }
}

/// Reviewer follow-up #5: exercises the *real* wiring in `main.rs` (warnings →
/// `had_execution_error` → `exit_code`) via the actual built binary, not `run_pipeline`'s
/// simplified reimplementation above — `run_pipeline` hardcodes `walk::walk(..., false)` and
/// never touches `main.rs::run_check`'s own warning/exit-code logic, so a regression there
/// could pass every other test in this file while silently reopening a fail-open gap.
#[test]
fn test_respect_gitignore_flag_reaches_the_real_exit_code_wiring() {
    let dir = tempfile::tempdir().expect("create temp dir");
    std::fs::create_dir(dir.path().join(".git")).expect("create .git marker");
    std::fs::write(dir.path().join(".gitignore"), "Cargo.toml\n").expect("write gitignore");
    std::fs::write(
        dir.path().join("Cargo.toml"),
        "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\n",
    )
    .expect("write fixture manifest");

    let exe = env!("CARGO_BIN_EXE_deps-cli");
    let output = std::process::Command::new(exe)
        .args(["check", "--offline", "--respect-gitignore"])
        .arg(dir.path())
        .args(["--cache-persistence", "memory"])
        .output()
        .expect("run the real deps-cli binary");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(2),
        "a manifest excluded by --respect-gitignore must exit 2 (execution error), not 0 — \
         stderr: {stderr}"
    );
    assert!(
        stderr.contains("excluded from the scan"),
        "must warn about the excluded manifest, stderr: {stderr}"
    );
}

/// Companion to the above: the same fixture under the default (`respect_gitignore: false`)
/// mode must find the manifest and exit clean through the real binary too.
#[test]
fn test_default_mode_ignores_gitignore_through_the_real_binary_and_exits_clean() {
    let dir = tempfile::tempdir().expect("create temp dir");
    std::fs::create_dir(dir.path().join(".git")).expect("create .git marker");
    std::fs::write(dir.path().join(".gitignore"), "Cargo.toml\n").expect("write gitignore");
    std::fs::write(
        dir.path().join("Cargo.toml"),
        "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\n",
    )
    .expect("write fixture manifest");

    let exe = env!("CARGO_BIN_EXE_deps-cli");
    let output = std::process::Command::new(exe)
        .args(["check", "--offline"])
        .arg(dir.path())
        .args(["--cache-persistence", "memory"])
        .output()
        .expect("run the real deps-cli binary");

    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// #1733: `--fail-on other` must turn an uncategorized finding into exit 1 — here the
/// offline notice, which is `Other` — while the default policy leaves the same run at exit 0.
#[test]
fn test_fail_on_other_exits_one_on_other_finding_and_default_policy_exits_zero() {
    let dir = tempfile::tempdir().expect("create temp dir");
    std::fs::write(
        dir.path().join("Cargo.toml"),
        "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\n\n[dependencies]\nserde = \"1.0\"\n",
    )
    .expect("write fixture manifest");

    let run = |extra: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_deps-cli"))
            .args(["check", "--offline"])
            .args(extra)
            .arg(dir.path())
            .args(["--cache-persistence", "memory"])
            .output()
            .expect("run the real deps-cli binary")
    };

    let default = run(&[]);
    assert_eq!(
        default.status.code(),
        Some(0),
        "default policy must not fail on an Other finding — stderr: {}",
        String::from_utf8_lossy(&default.stderr)
    );
    let other = run(&["--fail-on", "other"]);
    assert_eq!(
        other.status.code(),
        Some(1),
        "--fail-on other must fail on an Other finding — stdout: {} stderr: {}",
        String::from_utf8_lossy(&other.stdout),
        String::from_utf8_lossy(&other.stderr)
    );
}

/// Spec 078 FR-034/FR-035, SC-008: a `pnpm-workspace.yaml` is walked and checked like any other
/// manifest (it is routed to the npm ecosystem by `EcosystemRegistry::for_uri`), and a
/// duplicate default catalog surfaces as an `Other` finding that leaves the default exit code
/// alone.
#[cfg(feature = "npm")]
const DUPLICATE_DEFAULT_WORKSPACE: &str =
    "catalog:\n  react: ^18.0.0\ncatalogs:\n  default:\n    vue: ^3.0.0\n";

#[cfg(feature = "npm")]
#[tokio::test]
async fn test_pnpm_workspace_yaml_is_checked_as_an_npm_manifest() {
    let dir = tempfile::tempdir().expect("create temp dir");
    std::fs::write(
        dir.path().join("pnpm-workspace.yaml"),
        DUPLICATE_DEFAULT_WORKSPACE,
    )
    .expect("write workspace file");

    let (report, had_error) = run_pipeline(dir.path()).await;

    let duplicate: Vec<_> = report
        .findings
        .iter()
        .filter(|f| {
            matches!(
                f.kind,
                deps_core::diagnostic::DiagnosticKind::DuplicateDefaultCatalog
            )
        })
        .collect();
    assert_eq!(duplicate.len(), 1, "{:?}", report.findings);
    assert_eq!(duplicate[0].ecosystem, deps_core::EcosystemId::Npm);
    assert_eq!(duplicate[0].category(), deps_cli::report::Category::Other);
    assert_eq!(duplicate[0].code(), Some("pnpm-duplicate-default-catalog"));
    assert!(duplicate[0].manifest_path.ends_with("pnpm-workspace.yaml"));
    assert_eq!(
        exit_code(
            &report,
            &FailOnPolicy::default_categories(),
            &OsvCoverage::default(),
            OsvChecks::resolve(true, NetworkMode::Offline),
            ExecutionOutcome::from_had_execution_error(had_error)
        ),
        EXIT_CLEAN,
        "the default --fail-on set must not include the duplicate-default finding"
    );
}

#[cfg(feature = "npm")]
#[test]
fn test_fail_on_other_gates_a_duplicate_default_catalog_through_the_real_binary() {
    let dir = tempfile::tempdir().expect("create temp dir");
    std::fs::write(
        dir.path().join("pnpm-workspace.yaml"),
        DUPLICATE_DEFAULT_WORKSPACE,
    )
    .expect("write workspace file");

    let run = |format: &str, extra: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_deps-cli"))
            .args(["check", "--offline", "--format", format])
            .args(extra)
            .arg(dir.path())
            .args(["--cache-persistence", "memory"])
            .output()
            .expect("run the real deps-cli binary")
    };

    let default = run("json", &[]);
    let stdout = String::from_utf8_lossy(&default.stdout);
    assert!(
        stdout.contains("defines the default catalog twice"),
        "json output must carry the finding — stdout: {stdout} stderr: {}",
        String::from_utf8_lossy(&default.stderr)
    );
    assert_eq!(default.status.code(), Some(0), "stdout: {stdout}");
    assert_eq!(run("json", &["--fail-on", "other"]).status.code(), Some(1));
}

/// Spec 086 FR-008/FR-030: `--offline` skips every ref probe, so a run gating on `unknown-ref`
/// prints no "probes skipped" note and its exit code is unaffected.
#[test]
fn test_offline_unknown_ref_run_prints_no_probe_note() {
    let dir = tempfile::tempdir().expect("create temp dir");
    std::fs::create_dir_all(dir.path().join(".github/workflows")).expect("create workflows dir");
    std::fs::write(
        dir.path().join(".github/workflows/ci.yml"),
        "on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v40\n",
    )
    .expect("write workflow");

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_deps-cli"))
        .args(["check", "--offline", "--fail-on", "unknown-ref"])
        .arg(dir.path())
        .args(["--cache-persistence", "memory"])
        .output()
        .expect("run the real deps-cli binary");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("ref probes skipped"), "stderr: {stderr}");
    assert_eq!(output.status.code(), Some(0), "stderr: {stderr}");
}

/// Spec 078 FR-034/SC-008: an outdated catalog entry is reported once from the
/// `pnpm-workspace.yaml` and once from each referencing `package.json`. The npm registry is a
/// `mockito` server reached through the fixture's own `.npmrc` (loopback allowed via the
/// private-registry allowlist), so no ecosystem crate is needed.
#[cfg(feature = "npm")]
mod catalog_duplicate_reporting {
    use super::*;
    use deps_core::policy_config::{
        DiagnosticsConfig, RegistriesConfig, WorkspaceRegistriesSetting,
    };

    #[tokio::test]
    async fn outdated_catalog_entry_is_reported_once_from_the_yaml_and_once_per_package_json() {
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
            dir.path().join("pnpm-workspace.yaml"),
            "packages:\n  - 'packages/*'\ncatalog:\n  react: ^16.0.0\n",
        )
        .expect("write workspace");
        for package in ["a", "b"] {
            let package_dir = dir.path().join("packages").join(package);
            std::fs::create_dir_all(&package_dir).expect("create package dir");
            std::fs::write(
                package_dir.join("package.json"),
                format!("{{\"name\":\"{package}\",\"dependencies\":{{\"react\":\"catalog:\"}}}}"),
            )
            .expect("write package.json");
        }

        let policy = PolicyConfig {
            diagnostics: DiagnosticsConfig::new().with_vulnerabilities_enabled(false),
            registries: RegistriesConfig::new()
                .with_workspace_registries(WorkspaceRegistriesSetting::All),
            ..PolicyConfig::default()
        };
        let env = MapEnv::new().with_var(
            "DEPS_LSP_PRIVATE_REGISTRY_HOSTS",
            host.split(':').next().expect("host"),
        );
        let runtime = EcosystemRuntime::from_policy(&policy, &RegistryEnvironment::read(&env));
        let cache = Arc::new(HttpCache::with_policy(Arc::clone(&runtime.policy)));
        let registry = EcosystemRegistry::new();
        let _ = register_ecosystems(&registry, Arc::clone(&cache), &runtime);
        let ctx = CheckContext {
            cache: Arc::clone(&cache),
            osv: Arc::new(OsvClient::new(Arc::clone(&cache))),
            deps_dev: Arc::new(deps_core::DepsDevClient::new(Arc::clone(&cache))),
            lockfile_cache: Arc::new(deps_core::lockfile::LockFileCache::new()),
            advisory_exemptions: Arc::new(
                deps_core::lsp_helpers::exemption::OperatorExemptions::none(),
            ),
            policy,
        };

        let outcome = walk::walk(
            &[dir.path().to_path_buf()],
            &registry,
            walk::GitignorePolicy::Ignore,
            walk::SymlinkPolicy::Skip,
        );
        let mut per_manifest = std::collections::BTreeMap::new();
        for manifest in outcome.manifests() {
            let content = std::fs::read_to_string(&manifest.path).expect("read manifest");
            let result = check_manifest(
                &manifest.ecosystem,
                &manifest.uri_path,
                &manifest.display_path,
                &content,
                &ctx,
            )
            .await
            .expect("check_manifest");
            let version_findings = result
                .findings
                .iter()
                .filter(|f| f.message.contains("19.3.0"))
                .count();
            per_manifest.insert(manifest.display_path.clone(), version_findings);
        }

        assert_eq!(per_manifest.len(), 3, "{per_manifest:?}");
        for (path, count) in &per_manifest {
            assert_eq!(
                *count,
                1,
                "{} must report the entry once: {per_manifest:?}",
                path.display()
            );
        }
    }
}

/// #1891: a 404 from an opt-in alternate registry (here an `.npmrc` registry served by
/// `mockito`) is expected for packages the registry does not mirror, so a lock-file
/// dependency stays silent. The reportable not-found path for the default registries is
/// covered by the `deps-engine` fold and `deps-core` diagnostics tests.
#[cfg(feature = "npm")]
mod alternate_registry_not_found_with_lockfile {
    use super::*;
    use deps_core::policy_config::{
        DiagnosticsConfig, RegistriesConfig, WorkspaceRegistriesSetting,
    };

    #[tokio::test]
    async fn lockfile_dependency_with_alternate_registry_404_stays_silent() {
        let mut server = mockito::Server::new_async().await;
        let _packument = server
            .mock("GET", "/left-pad-private")
            .with_status(404)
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
            dir.path().join("package.json"),
            r#"{"name":"fixture","version":"1.0.0","dependencies":{"left-pad-private":"^1.0.0"}}"#,
        )
        .expect("write package.json");
        std::fs::write(
            dir.path().join("package-lock.json"),
            r#"{"name":"fixture","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"fixture","version":"1.0.0","dependencies":{"left-pad-private":"^1.0.0"}},"node_modules/left-pad-private":{"version":"1.2.0"}}}"#,
        )
        .expect("write package-lock.json");

        let policy = PolicyConfig {
            diagnostics: DiagnosticsConfig::new().with_vulnerabilities_enabled(false),
            registries: RegistriesConfig::new()
                .with_workspace_registries(WorkspaceRegistriesSetting::All),
            ..PolicyConfig::default()
        };
        let env = MapEnv::new().with_var(
            "DEPS_LSP_PRIVATE_REGISTRY_HOSTS",
            host.split(':').next().expect("host"),
        );
        let runtime = EcosystemRuntime::from_policy(&policy, &RegistryEnvironment::read(&env));
        let cache = Arc::new(HttpCache::with_policy(Arc::clone(&runtime.policy)));
        let registry = EcosystemRegistry::new();
        let _ = register_ecosystems(&registry, Arc::clone(&cache), &runtime);
        let ctx = CheckContext {
            cache: Arc::clone(&cache),
            osv: Arc::new(OsvClient::new(Arc::clone(&cache))),
            deps_dev: Arc::new(deps_core::DepsDevClient::new(Arc::clone(&cache))),
            lockfile_cache: Arc::new(deps_core::lockfile::LockFileCache::new()),
            advisory_exemptions: Arc::new(
                deps_core::lsp_helpers::exemption::OperatorExemptions::none(),
            ),
            policy,
        };

        let outcome = walk::walk(
            &[dir.path().to_path_buf()],
            &registry,
            walk::GitignorePolicy::Ignore,
            walk::SymlinkPolicy::Skip,
        );
        let mut messages = Vec::new();
        for manifest in outcome.manifests() {
            let content = std::fs::read_to_string(&manifest.path).expect("read manifest");
            let result = check_manifest(
                &manifest.ecosystem,
                &manifest.uri_path,
                &manifest.display_path,
                &content,
                &ctx,
            )
            .await
            .expect("check_manifest");
            messages.extend(result.findings.into_iter().map(|f| f.message));
        }

        _packument.assert_async().await;
        assert!(
            messages
                .iter()
                .all(|m| !m.contains("not found in the registry")),
            "{messages:?}"
        );
    }
}

/// Specs 086 FR-030 / 088 FR-019: the stderr notes about unanswered probes and incomplete
/// identity lookups, and the policy for when each is printed.
mod probe_notes {
    use super::*;
    use deps_cli::report::{Category, probe_notes};
    use deps_core::lsp_helpers::ProbeReport;
    use deps_engine::probe::ProbeSummary;

    fn summary(report: ProbeReport) -> ProbeSummary {
        let mut summary = ProbeSummary::default();
        summary.add(&report);
        summary
    }

    #[test]
    fn test_unanswered_ref_probes_are_noted_only_when_gating_on_unknown_ref() {
        let unanswered = summary(ProbeReport {
            skipped_over_budget: 3,
            inconclusive: 1,
            ..ProbeReport::default()
        });
        let gated = probe_notes(&unanswered, &FailOnPolicy::new(vec![Category::UnknownRef]));
        assert_eq!(
            gated,
            [
                "4 ref probes skipped (rate budget/inconclusive); set GITHUB_TOKEN/GITLAB_TOKEN in CI"
            ]
        );
        assert!(probe_notes(&unanswered, &FailOnPolicy::default_categories()).is_empty());
    }

    #[test]
    fn test_incomplete_identity_lookups_are_noted_whatever_the_gate() {
        let incomplete = summary(ProbeReport {
            incomplete_identity_lookups: 2,
            ..ProbeReport::default()
        });
        for policy in [
            FailOnPolicy::default_categories(),
            FailOnPolicy::new(vec![Category::UnknownRef]),
        ] {
            assert_eq!(
                probe_notes(&incomplete, &policy),
                ["2 registry identity lookups incomplete; using source-control versions"]
            );
        }
    }

    #[test]
    fn test_both_notes_print_in_order_and_a_clean_run_prints_none() {
        let both = summary(ProbeReport {
            inconclusive: 1,
            incomplete_identity_lookups: 1,
            ..ProbeReport::default()
        });
        let notes = probe_notes(&both, &FailOnPolicy::new(vec![Category::UnknownRef]));
        assert_eq!(notes.len(), 2);
        assert!(notes[0].contains("ref probes skipped"));
        assert!(notes[1].contains("identity lookups incomplete"));
        assert!(
            probe_notes(
                &ProbeSummary::default(),
                &FailOnPolicy::new(vec![Category::UnknownRef])
            )
            .is_empty()
        );
    }

    #[test]
    fn test_notes_never_change_the_exit_code() {
        let report = CheckReport { findings: vec![] };
        let notes = summary(ProbeReport {
            inconclusive: 5,
            incomplete_identity_lookups: 5,
            ..ProbeReport::default()
        });
        let policy = FailOnPolicy::new(vec![Category::UnknownRef]);
        assert!(!probe_notes(&notes, &policy).is_empty());
        assert_eq!(
            exit_code(
                &report,
                &policy,
                &OsvCoverage::default(),
                OsvChecks::resolve(true, NetworkMode::Offline),
                ExecutionOutcome::from_had_execution_error(false)
            ),
            EXIT_CLEAN
        );
    }
}

/// #1873: two spellings of one package (`Django` / `django`, PEP 503 equivalent) fetch the
/// registry once, and both declarations get the same finding through the CLI's
/// `analyze_manifest` → `generate_diagnostics` path. The index is a `mockito` server reached
/// through the requirements file's own `--index-url`.
#[cfg(feature = "pypi")]
mod case_variant_names {
    use super::*;
    use deps_core::policy_config::{
        DiagnosticsConfig, RegistriesConfig, WorkspaceRegistriesSetting,
    };

    #[tokio::test]
    async fn both_spellings_share_one_fetch_and_each_gets_a_finding() {
        let mut server = mockito::Server::new_async().await;
        let simple = server
            .mock("GET", "/simple/django/")
            .with_status(200)
            .with_header("content-type", "application/vnd.pypi.simple.v1+json")
            .with_body(
                r#"{"meta":{"api-version":"1.0"},"name":"django","versions":["3.0.0","5.0.0"],"files":[
                    {"filename":"Django-3.0.0.tar.gz","url":"http://files.invalid/Django-3.0.0.tar.gz","hashes":{}},
                    {"filename":"Django-5.0.0.tar.gz","url":"http://files.invalid/Django-5.0.0.tar.gz","hashes":{}}]}"#,
            )
            .expect(1)
            .create_async()
            .await;
        let host = server.host_with_port();

        let dir = tempfile::tempdir().expect("create temp dir");
        std::fs::write(
            dir.path().join("requirements.txt"),
            format!("--index-url http://{host}/simple/\nDjango==3.0.0\ndjango==3.0.0\n"),
        )
        .expect("write requirements");

        let policy = PolicyConfig {
            diagnostics: DiagnosticsConfig::new().with_vulnerabilities_enabled(false),
            registries: RegistriesConfig::new()
                .with_workspace_registries(WorkspaceRegistriesSetting::All),
            ..PolicyConfig::default()
        };
        let env = MapEnv::new().with_var(
            "DEPS_LSP_PRIVATE_REGISTRY_HOSTS",
            host.split(':').next().expect("host"),
        );
        let runtime = EcosystemRuntime::from_policy(&policy, &RegistryEnvironment::read(&env));
        let cache = Arc::new(HttpCache::with_policy(Arc::clone(&runtime.policy)));
        let registry = EcosystemRegistry::new();
        let _ = register_ecosystems(&registry, Arc::clone(&cache), &runtime);
        let ctx = CheckContext {
            cache: Arc::clone(&cache),
            osv: Arc::new(OsvClient::new(Arc::clone(&cache))),
            deps_dev: Arc::new(deps_core::DepsDevClient::new(Arc::clone(&cache))),
            lockfile_cache: Arc::new(deps_core::lockfile::LockFileCache::new()),
            advisory_exemptions: Arc::new(
                deps_core::lsp_helpers::exemption::OperatorExemptions::none(),
            ),
            policy,
        };

        let outcome = walk::walk(
            &[dir.path().to_path_buf()],
            &registry,
            walk::GitignorePolicy::Ignore,
            walk::SymlinkPolicy::Skip,
        );
        let manifest = &outcome.manifests()[0];
        let content = std::fs::read_to_string(&manifest.path).expect("read manifest");
        let result = check_manifest(
            &manifest.ecosystem,
            &manifest.uri_path,
            &manifest.display_path,
            &content,
            &ctx,
        )
        .await
        .expect("check_manifest");

        simple.assert_async().await;
        let lines: std::collections::BTreeSet<u32> = result
            .findings
            .iter()
            .filter(|f| f.message.contains("5.0.0"))
            .map(|f| f.range.start.line)
            .collect();
        assert_eq!(
            lines,
            [1, 2].into(),
            "both spellings must be reported: {:?}",
            result.findings
        );
    }
}

/// Issue #1124's own repro, exercised through the real binary (mirroring reviewer follow-up
/// #5's rationale above for `--respect-gitignore`): a manifest replaced by a broken symlink
/// must not be silently dropped from the scan, and the warning must distinguish this case
/// (possible tampering) from an ordinary excluded manifest.
#[cfg(feature = "npm")]
#[cfg(unix)]
#[test]
fn test_broken_symlink_manifest_reaches_the_real_exit_code_wiring() {
    let dir = tempfile::tempdir().expect("create temp dir");
    // M1 (critic follow-up): a second *recognized* manifest, so `manifests.is_empty()` isn't
    // an independent, overlapping reason for a non-zero exit — the broken symlink must be the
    // only thing driving `had_execution_error` here. `--fail-on vulnerable` matches the
    // issue's own literal repro command.
    std::fs::write(
        dir.path().join("package.json"),
        "{\"name\": \"fixture\", \"version\": \"0.1.0\"}\n",
    )
    .expect("write a second, recognized manifest");
    std::os::unix::fs::symlink(
        dir.path().join("does-not-exist.toml"),
        dir.path().join("Cargo.toml"),
    )
    .expect("create broken symlink replacing Cargo.toml");

    let exe = env!("CARGO_BIN_EXE_deps-cli");
    let output = std::process::Command::new(exe)
        .args(["check", "--offline", "--fail-on", "vulnerable"])
        .arg(dir.path())
        .args(["--cache-persistence", "memory"])
        .output()
        .expect("run the real deps-cli binary");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(2),
        "a manifest replaced by a broken symlink must exit 2 (execution error), not 0, even \
         though a second manifest was found and scanned cleanly — stderr: {stderr}"
    );
    assert!(
        stderr.contains("could not be resolved"),
        "must warn with the broken-symlink-specific message, not the generic excluded-manifest \
         one, stderr: {stderr}"
    );
    assert!(
        !stderr.contains("no manifests were discovered"),
        "the second manifest must have been found — this exit code must come from the broken \
         symlink alone, stderr: {stderr}"
    );
}

/// Companion to the above: the same fixture under `--follow-symlinks` must still report the
/// broken symlink (resolving it is impossible by definition), not treat the flag as silencing
/// the warning.
#[cfg(unix)]
#[test]
fn test_broken_symlink_manifest_still_reported_under_follow_symlinks() {
    let dir = tempfile::tempdir().expect("create temp dir");
    std::os::unix::fs::symlink(
        dir.path().join("does-not-exist.toml"),
        dir.path().join("Cargo.toml"),
    )
    .expect("create broken symlink replacing Cargo.toml");

    let exe = env!("CARGO_BIN_EXE_deps-cli");
    let output = std::process::Command::new(exe)
        .args(["check", "--offline", "--follow-symlinks"])
        .arg(dir.path())
        .args(["--cache-persistence", "memory"])
        .output()
        .expect("run the real deps-cli binary");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(2),
        "--follow-symlinks must not turn a broken symlink into a clean exit — stderr: {stderr}"
    );
    assert!(stderr.contains("could not be resolved"), "stderr: {stderr}");
}

/// Review finding M2: a manifest symlinked from directory A (which has its own `Cargo.lock`)
/// to a target manifest in directory B (which has none) must find A's lockfile during
/// `check_manifest`'s lockfile/in-use-version discovery, not B's absence of one — matching
/// US-002's own shared-manifest-symlinked-into-multiple-package-directories scenario, where
/// each symlinked location has its own adjacent lockfile.
///
/// Exercises the exact mechanism `check_manifest` -> `load_resolved_versions` relies on
/// (`Ecosystem::lockfile_provider().locate_lockfile`) directly against the URIs
/// [`DiscoveredManifest::uri_path`]/[`DiscoveredManifest::path`] actually produce, rather than
/// observing an indirect effect through findings (which would need a populated/mocked registry
/// to show a version difference).
#[cfg(unix)]
#[tokio::test]
async fn test_follow_symlinks_lockfile_lookup_uses_symlinks_directory_not_targets() {
    // A and B are both subdirectories of one walked root — the symlink's target must stay
    // inside the walked root (FR-004) for `--follow-symlinks` to resolve and route it at all;
    // A/B being two independent, unrelated temp directories would make the target a root
    // escape instead, an unrelated scenario this test isn't exercising.
    let root = tempfile::tempdir().expect("create walked root");
    let dir_a = root.path().join("a");
    let dir_b = root.path().join("b");
    std::fs::create_dir(&dir_a).expect("mkdir a");
    std::fs::create_dir(&dir_b).expect("mkdir b");

    std::fs::write(
        dir_b.join("manifest-data"),
        "[package]\nname = \"x\"\nversion = \"0.1.0\"\n\n[dependencies]\nonce_cell = \"1\"\n",
    )
    .expect("write target manifest in B");
    std::fs::write(
        dir_a.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"once_cell\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
    )
    .expect("write A's Cargo.lock");
    std::os::unix::fs::symlink(dir_b.join("manifest-data"), dir_a.join("Cargo.toml"))
        .expect("symlink A/Cargo.toml -> B/Cargo.toml");

    let (registry, ctx) = offline_context();
    let outcome = walk::walk(
        &[root.path().to_path_buf()],
        &registry,
        walk::GitignorePolicy::Ignore,
        walk::SymlinkPolicy::Follow,
    );
    assert_eq!(
        outcome.manifests().len(),
        1,
        "ignored_manifests: {:?}, walk_errors: {:?}",
        outcome.ignored_manifests(),
        outcome.walk_errors()
    );
    let manifest = &outcome.manifests()[0];

    // Sanity check on the fields M2's fix relies on: `path` (content read, canonicalized by
    // the C1/S3 containment check) resolves to B's real file; `uri_path` (lockfile lookup)
    // stays A's encountered symlink path, not canonicalized — matching `route_path`'s
    // semantics (see `route_file`'s doc).
    assert_eq!(
        manifest.path.canonicalize().expect("canonicalize path"),
        dir_b
            .join("manifest-data")
            .canonicalize()
            .expect("canonicalize B/Cargo.toml")
    );
    assert_eq!(manifest.uri_path, dir_a.join("Cargo.toml"));

    let lockfile_provider = manifest
        .ecosystem
        .lockfile_provider()
        .expect("cargo ecosystem must have a lock file provider");

    let uri_path_uri = url::Url::from_file_path(&manifest.uri_path).expect("uri_path to file uri");
    let path_uri = url::Url::from_file_path(&manifest.path).expect("path to file uri");

    assert_eq!(
        lockfile_provider.locate_lockfile(&uri_path_uri),
        Some(dir_a.join("Cargo.lock")),
        "lockfile lookup driven by uri_path must find A's Cargo.lock"
    );
    assert_eq!(
        lockfile_provider.locate_lockfile(&path_uri),
        None,
        "lockfile lookup driven by the resolved target path (B) must find nothing — B has no \
         Cargo.lock; if this were Some, check_manifest would silently anchor lockfile lookup \
         at the wrong directory"
    );

    // End-to-end: exercise the exact call `main.rs` makes (`manifest.uri_path`, per M2's fix)
    // and confirm A's lockfile actually gets parsed into the cache — the load-bearing
    // assertion that would catch a regression reverting `main.rs`'s argument choice, not just
    // the underlying `locate_lockfile` mechanism checked above.
    let content = std::fs::read_to_string(&manifest.path).expect("read manifest content");
    check_manifest(
        &manifest.ecosystem,
        &manifest.uri_path,
        &manifest.display_path,
        &content,
        &ctx,
    )
    .await
    .expect("check_manifest must succeed with the correct (uri_path) wiring");
    assert_eq!(
        ctx.lockfile_cache.len(),
        1,
        "check_manifest called with uri_path must have found and cached A's Cargo.lock"
    );

    // Simulates the M2 bug (passing the resolved target path instead of uri_path) against a
    // fresh cache — must find and cache nothing, since B has no Cargo.lock.
    let buggy_ctx = CheckContext {
        cache: Arc::clone(&ctx.cache),
        osv: Arc::clone(&ctx.osv),
        deps_dev: Arc::clone(&ctx.deps_dev),
        lockfile_cache: Arc::new(deps_core::lockfile::LockFileCache::new()),
        advisory_exemptions: Arc::new(deps_core::lsp_helpers::exemption::OperatorExemptions::none()),
        policy: ctx.policy.clone(),
    };
    check_manifest(
        &manifest.ecosystem,
        &manifest.path,
        &manifest.display_path,
        &content,
        &buggy_ctx,
    )
    .await
    .expect("check_manifest must still succeed (absence of a lock file is not an error)");
    assert_eq!(
        buggy_ctx.lockfile_cache.len(),
        0,
        "check_manifest called with the resolved target path (the bug M2 fixes) must find no \
         lockfile at all, proving the two wirings genuinely diverge"
    );
}

/// Builds a real, fully-registered [`EcosystemRegistry`] plus a *non*-offline
/// [`CheckContext`] under `license_policy` — mirrors [`offline_context`] but leaves
/// `HttpCache` free to make real requests, for the tier-3 license-prefetch parity tests
/// below (issue #1133).
#[cfg(any(
    feature = "dart",
    feature = "swift",
    feature = "gradle",
    feature = "deno"
))]
fn live_context(license_policy: LicensePolicyConfig) -> (EcosystemRegistry, CheckContext) {
    let policy = PolicyConfig {
        license_policy,
        ..PolicyConfig::default()
    };
    let runtime =
        EcosystemRuntime::from_policy(&policy, &RegistryEnvironment::read(&MapEnv::new()));
    let cache = Arc::new(HttpCache::with_policy(Arc::clone(&runtime.policy)));
    let registry = EcosystemRegistry::new();
    let _ = register_ecosystems(&registry, Arc::clone(&cache), &runtime);

    let ctx = CheckContext {
        cache: Arc::clone(&cache),
        osv: Arc::new(OsvClient::new(Arc::clone(&cache))),
        deps_dev: Arc::new(deps_core::DepsDevClient::new(Arc::clone(&cache))),
        lockfile_cache: Arc::new(deps_core::lockfile::LockFileCache::new()),
        advisory_exemptions: Arc::new(deps_core::lsp_helpers::exemption::OperatorExemptions::none()),
        policy,
    };
    (registry, ctx)
}

/// Issue #1133 parity: `deps-cli check` must reach the same license-policy verdict as
/// `deps-lsp` for the four tier-3 ecosystems (Dart, Swift, Gradle, Deno), whose license
/// needs a dedicated [`deps_core::EcosystemBase::fetch_license`] call beyond the registry's
/// hot-path version-list response. Before this fix, `deps-cli` silently never called it
/// (spec 062 deviation #2), so a `license_policy` never fired for these ecosystems — a
/// dependency with a real, denied license would pass `check` cleanly instead of failing it.
///
/// Each test below fetches the same dependency/version `deps-lsp`'s own
/// `document::osv_scan::tests::license_prefetch_tests` live tests use (see
/// `crates/deps-lsp/src/document/osv_scan.rs`), so a regression that breaks tier-3 wiring in
/// one adapter but not the other would produce a mismatch across the two test suites even
/// though `tower_lsp_server`'s `Client` requirement keeps them from sharing one test
/// function (see this file's module doc). The manifest requirement syntax differs from
/// `deps-lsp`'s fixture where needed (an exact/bare pin instead of a caret range) — unlike
/// `deps-lsp`'s test, which injects `resolved_versions` directly into `DocumentState`,
/// `check_manifest`'s public API has no equivalent shortcut and only ever sees a real lock
/// file (absent here) or the manifest's own already-concrete requirement.
///
/// `allow: ["0BSD"]` is deliberately a real SPDX id that none of these four fixture
/// dependencies actually carry: an *unknown* license (tier-3 prefetch silently failing,
/// e.g. from a network error) never violates a policy ([`deps_core::licenses::evaluate`]'s
/// `evaluate_unknown_license_never_violates` contract) — so this can only produce a
/// `Category::License` finding when a real, non-"0BSD" license genuinely reached the
/// policy engine, which is exactly the property this test protects.
#[cfg(any(
    feature = "dart",
    feature = "swift",
    feature = "gradle",
    feature = "deno"
))]
mod tier3_license_prefetch_parity {
    use super::*;
    use deps_cli::report::Category;

    #[cfg(feature = "dart")]
    #[tokio::test]
    #[ignore = "hits the real pub.dev API"]
    async fn test_live_dart_tier3_license_feeds_check_license_policy() {
        let (registry, ctx) =
            live_context(LicensePolicyConfig::new().with_allow(vec!["0BSD".to_string()]));
        let url = deps_core::test_util::test_uri("/test/pubspec.yaml");
        let manifest_path = url.to_file_path().expect("file-scheme uri");
        let ecosystem = registry.for_uri(&url).expect("Dart ecosystem not found");
        // A bare exact pin (no `^`), not `deps-lsp`'s live test's `^1.0.0` — Dart is
        // `BareRequirementPolicy::Concrete`, so this resolves without needing a lock file.
        let content = "dependencies:\n  http: 1.2.0\n";

        let result = check_manifest(&ecosystem, &manifest_path, &manifest_path, content, &ctx)
            .await
            .expect("check_manifest must not fail for a well-formed fixture");

        assert!(
            result
                .findings
                .iter()
                .any(|f| f.category() == Category::License
                    && f.dependency_name.as_deref() == Some("http")),
            "expected a license-policy finding for 'http', got: {:?}",
            result.findings
        );
    }

    #[cfg(feature = "swift")]
    #[tokio::test]
    #[ignore = "hits the real GitHub API"]
    async fn test_live_swift_tier3_license_feeds_check_license_policy() {
        let (registry, ctx) =
            live_context(LicensePolicyConfig::new().with_allow(vec!["0BSD".to_string()]));
        let url = deps_core::test_util::test_uri("/test/Package.swift");
        let manifest_path = url.to_file_path().expect("file-scheme uri");
        let ecosystem = registry.for_uri(&url).expect("Swift ecosystem not found");
        // `.exact(...)` (parsed to an explicit `=`-pinned requirement), not `deps-lsp`'s
        // live test's `.upToNextMajor(from:)` range — resolves without needing a lock file.
        let content =
            r#".package(url: "https://github.com/apple/swift-nio.git", .exact("2.65.0"))"#;

        let result = check_manifest(&ecosystem, &manifest_path, &manifest_path, content, &ctx)
            .await
            .expect("check_manifest must not fail for a well-formed fixture");

        let has_license_finding = result.findings.iter().any(|f| {
            f.category() == Category::License
                && f.dependency_name.as_deref() == Some("apple/swift-nio")
        });
        // #1283 S2: the license feed swallows *any* fetch error to "no license found", so a
        // missing finding alone can't tell an expected rate limit apart from a real bug —
        // see `should_skip_on_empty_result`'s doc.
        if deps_core::test_util::should_skip_on_empty_result(
            !has_license_finding,
            "test_live_swift_tier3_license_feeds_check_license_policy",
            ecosystem
                .registry()
                .fetch_versions(deps_core::VersionQuery {
                    name: &deps_core::PackageName::new("apple/swift-nio"),
                    source: &deps_core::parser::DependencySource::Registry,
                    freshness: deps_core::FreshnessSettings::Disabled,
                    demand: deps_core::PublishTimeDemand::NotRequired,
                    deadline: None,
                }),
        )
        .await
        {
            return;
        }
        assert!(
            has_license_finding,
            "expected a license-policy finding for 'apple/swift-nio', got: {:?}",
            result.findings
        );
    }

    #[cfg(feature = "gradle")]
    #[tokio::test]
    #[ignore = "hits the real Maven Central API"]
    async fn test_live_gradle_tier3_license_feeds_check_license_policy() {
        let (registry, ctx) =
            live_context(LicensePolicyConfig::new().with_allow(vec!["0BSD".to_string()]));
        let url = deps_core::test_util::test_uri("/test/build.gradle.kts");
        let manifest_path = url.to_file_path().expect("file-scheme uri");
        let ecosystem = registry.for_uri(&url).expect("Gradle ecosystem not found");
        let content =
            "dependencies {\n    implementation(\"com.squareup.okhttp3:okhttp:4.12.0\")\n}\n";

        let result = check_manifest(&ecosystem, &manifest_path, &manifest_path, content, &ctx)
            .await
            .expect("check_manifest must not fail for a well-formed fixture");

        assert!(
            result
                .findings
                .iter()
                .any(|f| f.category() == Category::License
                    && f.dependency_name.as_deref() == Some("com.squareup.okhttp3:okhttp")),
            "expected a license-policy finding for 'com.squareup.okhttp3:okhttp', got: {:?}",
            result.findings
        );
    }

    #[cfg(feature = "deno")]
    #[tokio::test]
    #[ignore = "hits the real JSR API"]
    async fn test_live_deno_tier3_license_feeds_check_license_policy() {
        let (registry, ctx) =
            live_context(LicensePolicyConfig::new().with_allow(vec!["0BSD".to_string()]));
        let url = deps_core::test_util::test_uri("/test/deno.json");
        let manifest_path = url.to_file_path().expect("file-scheme uri");
        let ecosystem = registry.for_uri(&url).expect("Deno ecosystem not found");
        // A bare *full* version (no `^`/`~` range operator), not `deps-lsp`'s live test's
        // `^1.0` — Deno is `BareRequirementPolicy::ConcreteIfFullVersion` (#667), so this
        // resolves to an in-use version straight from the manifest requirement, with no
        // lock file needed (unlike `deps-lsp`'s test, which injects `resolved_versions`
        // directly into `DocumentState`, a shortcut `check_manifest`'s public API has no
        // equivalent for).
        let content = r#"{"imports": {"@std/fs": "jsr:@std/fs@1.0.24"}}"#;

        let result = check_manifest(&ecosystem, &manifest_path, &manifest_path, content, &ctx)
            .await
            .expect("check_manifest must not fail for a well-formed fixture");

        assert!(
            result
                .findings
                .iter()
                .any(|f| f.category() == Category::License
                    && f.dependency_name.as_deref() == Some("jsr:@std/fs")),
            "expected a license-policy finding for 'jsr:@std/fs', got: {:?}",
            result.findings
        );
    }
}

/// Issue #1133 critic S2: a CI-executable (never `#[ignore]`) regression guard that
/// `check_manifest` actually reaches `prefetch_tier3_licenses` — every test in
/// `tier3_license_prefetch_parity` above is `#[ignore]`d (live network), so deleting the
/// `licenses.extend`/`tokio::join!` wiring in `report.rs` would leave
/// `cargo nextest run --workspace --all-features` green. This module closes that gap with a
/// fully network-free `Ecosystem` test double
/// ([`deps_engine::test_util::TestTier3Ecosystem`]) instead: no `#[ignore]`, no real
/// registry, runs on every `cargo nextest run` invocation.
mod tier3_wiring_regression {
    use super::*;
    use deps_cli::report::Category;
    use deps_core::Ecosystem;
    use deps_core::policy_config::DiagnosticsConfig;
    use deps_engine::test_util::TestTier3Ecosystem;

    /// A minimal, non-offline [`CheckContext`] under `policy` — unlike [`live_context`], the
    /// `Ecosystem` this is paired with never touches the network regardless of the
    /// `offline` flag, so this stays deterministic and fast without needing one.
    fn wiring_test_context(policy: PolicyConfig) -> CheckContext {
        let cache = Arc::new(HttpCache::new());
        CheckContext {
            cache: Arc::clone(&cache),
            osv: Arc::new(OsvClient::new(Arc::clone(&cache))),
            deps_dev: Arc::new(deps_core::DepsDevClient::new(cache)),
            lockfile_cache: Arc::new(deps_core::lockfile::LockFileCache::new()),
            advisory_exemptions: Arc::new(
                deps_core::lsp_helpers::exemption::OperatorExemptions::none(),
            ),
            policy,
        }
    }

    #[tokio::test]
    async fn check_manifest_reaches_tier3_prefetch_wiring_without_network() {
        // OSV disabled so `ctx.osv.scan(..)` (a real network client) is never invoked —
        // this test's only network-shaped call is `TestTier3Ecosystem::fetch_license`,
        // which never touches a socket.
        let policy = PolicyConfig {
            diagnostics: DiagnosticsConfig::new().with_vulnerabilities_enabled(false),
            license_policy: LicensePolicyConfig::new().with_allow(vec!["0BSD".to_string()]),
            ..PolicyConfig::default()
        };
        let ctx = wiring_test_context(policy);

        let ecosystem: Arc<dyn Ecosystem> =
            Arc::new(TestTier3Ecosystem::returning(vec!["MIT".to_string()]));
        let url = deps_core::test_util::test_uri("/test/manifest.toml");
        let manifest_path = url.to_file_path().expect("file-scheme uri");

        let result = check_manifest(&ecosystem, &manifest_path, &manifest_path, "unused", &ctx)
            .await
            .expect("check_manifest must not fail for this fixture");

        assert!(
            result
                .findings
                .iter()
                .any(|f| f.category() == Category::License
                    && f.dependency_name.as_deref() == Some("dep-0")),
            "check_manifest did not reach the tier-3 license prefetch wiring: {:?}",
            result.findings
        );
    }

    /// The M1 gate's other half: with no `license_policy` configured, `check_manifest` must
    /// never call `Ecosystem::fetch_license` at all — a [`TestTier3Ecosystem::pending`]
    /// would hang this test forever if the gate didn't short-circuit before it.
    #[tokio::test]
    async fn check_manifest_skips_tier3_prefetch_when_license_policy_is_empty() {
        let policy = PolicyConfig {
            diagnostics: DiagnosticsConfig::new().with_vulnerabilities_enabled(false),
            ..PolicyConfig::default()
        };
        assert!(
            policy.license_policy.to_policy().is_empty(),
            "test setup bug: this policy must have no license_policy configured"
        );
        let ctx = wiring_test_context(policy);

        let ecosystem: Arc<dyn Ecosystem> = Arc::new(TestTier3Ecosystem::pending());
        let url = deps_core::test_util::test_uri("/test/manifest.toml");
        let manifest_path = url.to_file_path().expect("file-scheme uri");

        tokio::time::timeout(
            Duration::from_secs(5),
            check_manifest(&ecosystem, &manifest_path, &manifest_path, "unused", &ctx),
        )
        .await
        .expect("must not hang: an empty license_policy must skip the tier-3 fetch entirely")
        .expect("check_manifest must not fail for this fixture");
    }

    /// Code review finding 6: `deps-cli update`'s default mode declares
    /// `AnalysisScope::update_default()`, which must skip the tier-3 license prefetch even when a
    /// non-empty `license_policy` is configured — proving this is a genuinely separate gate
    /// from the pre-existing empty-policy short-circuit the test above covers, not the same
    /// mechanism under a different name. A `TestTier3Ecosystem::pending()` would hang this
    /// test forever if `analyze_manifest` reached `Ecosystem::fetch_license` at all.
    #[tokio::test]
    async fn analyze_manifest_scope_none_skips_tier3_prefetch_even_with_a_configured_policy() {
        let policy = PolicyConfig {
            diagnostics: DiagnosticsConfig::new().with_vulnerabilities_enabled(false),
            license_policy: deps_core::policy_config::LicensePolicyConfig::new()
                .with_allow(vec!["0BSD".to_string()]),
            ..PolicyConfig::default()
        };
        assert!(
            !policy.license_policy.to_policy().is_empty(),
            "test setup bug: this policy must have a configured license_policy"
        );
        let ctx = wiring_test_context(policy);

        let ecosystem: Arc<dyn Ecosystem> = Arc::new(TestTier3Ecosystem::pending());
        let url = deps_core::test_util::test_uri("/test/manifest.toml");
        let manifest_path = url.to_file_path().expect("file-scheme uri");

        tokio::time::timeout(
            Duration::from_secs(5),
            deps_cli::analyze::analyze_manifest(
                &ecosystem,
                &manifest_path,
                "unused",
                &ctx,
                deps_cli::analyze::AnalysisScope::update_default(),
            ),
        )
        .await
        .expect(
            "must not hang: AnalysisScope::update_default() must skip the tier-3 fetch regardless of \
             license_policy",
        )
        .expect("analyze_manifest must not fail for this fixture");
    }
}

/// Issue #1521 item 2: `deps-engine`'s `gossip_cooldown_filter_tests` thoroughly cover spec
/// 074's version-selection filter against a hand-constructed `GossipFindings` map, but nothing
/// exercised the prefetch *call itself* at `deps-cli::analyze::analyze_manifest`'s call site —
/// its ecosystem/offline/opt-in gating and `EcosystemId` -> `DepsDevSystem` mapping. Mirrors
/// `tier3_wiring_regression`'s shape (a network-free `Ecosystem` double plus a real assertion
/// that the wiring was — or, for the negative cases, was not — reached), but against a
/// `mockito`-backed `DepsDevClient::for_test` instead of an offline `HttpCache`, since GOSSIP's
/// gate is opt-in (`[gossip].enabled`) rather than offline-default.
mod gossip_prefetch_wiring_regression {
    use super::*;
    use deps_core::Metadata;
    use deps_core::ecosystem::BoxFuture;
    use deps_core::ecosystem::private::Sealed;
    use deps_core::policy_config::{DiagnosticsConfig, GossipConfig};
    use deps_core::{Ecosystem, EcosystemBase, EcosystemId, Registry, TypedEcosystem};
    use deps_engine::test_util::{StubRegistry, TestTier3Ecosystem};

    /// A GOSSIP-covered (`EcosystemId::Cargo`) `Ecosystem` double whose registry never
    /// touches the network (reuses [`StubRegistry`]). [`TestTier3Ecosystem`] can't stand in
    /// for the positive-wiring case below since it hardcodes `EcosystemId::Dart`, one of the
    /// six ecosystems deps.dev deliberately does *not* cover.
    struct CoveredEcosystem;
    impl Sealed for CoveredEcosystem {}
    impl EcosystemBase for CoveredEcosystem {
        fn ecosystem_id(&self) -> EcosystemId {
            EcosystemId::Cargo
        }
        fn display_name(&self) -> &'static str {
            "test-gossip-covered"
        }
        fn manifest_filenames(&self) -> &[&'static str] {
            &[]
        }
        fn registry(&self) -> Arc<dyn Registry> {
            Arc::new(StubRegistry)
        }
        fn completion_insert_text(&self, _metadata: &dyn Metadata) -> Option<String> {
            None
        }
    }
    impl TypedEcosystem for CoveredEcosystem {
        type Parsed = deps_core::test_util::StubParseResult;
        type Formatter = deps_core::test_util::StubFormatter;

        fn own_formatter(&self) -> &Self::Formatter {
            &deps_core::test_util::StubFormatter::DEFAULT
        }

        fn parse<'a>(
            &'a self,
            _content: &'a str,
            _uri: &'a url::Url,
        ) -> BoxFuture<'a, deps_core::Result<Self::Parsed>> {
            Box::pin(async move { Ok(deps_core::test_util::stub_parse_result(1)) })
        }
    }

    /// A [`CheckContext`] whose `deps_dev` client is `mockito`-backed instead of pointed at
    /// the real deps.dev API, otherwise identical to `tier3_wiring_regression::wiring_test_context`.
    fn mock_gossip_context(policy: PolicyConfig, deps_dev_base_url: String) -> CheckContext {
        let cache = Arc::new(HttpCache::new());
        CheckContext {
            cache: Arc::clone(&cache),
            osv: Arc::new(OsvClient::new(Arc::clone(&cache))),
            deps_dev: Arc::new(deps_core::DepsDevClient::for_test(cache, deps_dev_base_url)),
            lockfile_cache: Arc::new(deps_core::lockfile::LockFileCache::new()),
            advisory_exemptions: Arc::new(
                deps_core::lsp_helpers::exemption::OperatorExemptions::none(),
            ),
            policy,
        }
    }

    fn covered_ecosystem_manifest_path() -> std::path::PathBuf {
        let url = deps_core::test_util::test_uri("/test/manifest.toml");
        url.to_file_path().expect("file-scheme uri")
    }

    fn no_osv_policy() -> PolicyConfig {
        PolicyConfig {
            diagnostics: DiagnosticsConfig::new().with_vulnerabilities_enabled(false),
            ..PolicyConfig::default()
        }
    }

    #[tokio::test]
    async fn analyze_manifest_reaches_gossip_prefetch_for_a_covered_ecosystem_when_enabled() {
        let mut server = mockito::Server::new_async().await;
        let mock = server
            .mock("POST", "/v3alpha/findingsbatch")
            // Critique M6(a): asserts the request body actually names `CoveredEcosystem`'s
            // `EcosystemId::Cargo` as deps.dev's uppercase `"CARGO"` system — without this,
            // the module doc's claim of covering the `EcosystemId` -> `DepsDevSystem` mapping
            // was unverified; a caller passing the wrong `system` would still make this test
            // pass since the earlier version only checked that *a* request arrived.
            .match_body(mockito::Matcher::PartialJson(serde_json::json!({
                "requests": [{"packageKey": {"system": "CARGO"}}]
            })))
            .with_status(200)
            .with_body(r#"{"responses":[],"nextPageToken":""}"#)
            .create_async()
            .await;

        let policy = PolicyConfig {
            gossip: GossipConfig::new().with_enabled(true),
            ..no_osv_policy()
        };
        let ctx = mock_gossip_context(policy, server.url());
        let ecosystem: Arc<dyn Ecosystem> = Arc::new(CoveredEcosystem);
        let manifest_path = covered_ecosystem_manifest_path();

        deps_cli::analyze::analyze_manifest(
            &ecosystem,
            &manifest_path,
            "unused",
            &ctx,
            deps_cli::analyze::AnalysisScope::update_default(),
        )
        .await
        .expect("analyze_manifest must not fail for this fixture");

        mock.assert_async().await;
    }

    /// Critique M6(a): the offline gate was previously untested — `[gossip].enabled = true`
    /// alone must not fire the prefetch when `network.offline` is also set.
    #[tokio::test]
    async fn analyze_manifest_skips_gossip_prefetch_when_offline() {
        let mut server = mockito::Server::new_async().await;
        let mock = server
            .mock("POST", "/v3alpha/findingsbatch")
            .with_status(200)
            .with_body(r#"{"responses":[],"nextPageToken":""}"#)
            .expect(0)
            .create_async()
            .await;

        let policy = PolicyConfig {
            gossip: GossipConfig::new().with_enabled(true),
            network: deps_core::policy_config::NetworkConfig::new().with_offline(true),
            ..no_osv_policy()
        };
        let ctx = mock_gossip_context(policy, server.url());
        // `HttpCache::new()` (used by `mock_gossip_context`) defaults to online — the offline
        // signal `fetch_gossip_findings_batch` actually reads comes from `ctx.policy.network`,
        // routed through `analyze_manifest`'s own offline plumbing, not the cache's own flag.
        let ecosystem: Arc<dyn Ecosystem> = Arc::new(CoveredEcosystem);
        let manifest_path = covered_ecosystem_manifest_path();

        deps_cli::analyze::analyze_manifest(
            &ecosystem,
            &manifest_path,
            "unused",
            &ctx,
            deps_cli::analyze::AnalysisScope::update_default(),
        )
        .await
        .expect("analyze_manifest must not fail for this fixture");

        mock.assert_async().await;
    }

    #[tokio::test]
    async fn analyze_manifest_skips_gossip_prefetch_for_an_uncovered_ecosystem() {
        let mut server = mockito::Server::new_async().await;
        let mock = server
            .mock("POST", "/v3alpha/findingsbatch")
            .with_status(200)
            .with_body(r#"{"responses":[],"nextPageToken":""}"#)
            .expect(0)
            .create_async()
            .await;

        let policy = PolicyConfig {
            gossip: GossipConfig::new().with_enabled(true),
            ..no_osv_policy()
        };
        let ctx = mock_gossip_context(policy, server.url());
        // `EcosystemId::Dart` — not one of the 7 `deps_dev_system`-covered systems.
        let ecosystem: Arc<dyn Ecosystem> = Arc::new(TestTier3Ecosystem::returning(Vec::new()));
        let manifest_path = covered_ecosystem_manifest_path();

        deps_cli::analyze::analyze_manifest(
            &ecosystem,
            &manifest_path,
            "unused",
            &ctx,
            deps_cli::analyze::AnalysisScope::update_default(),
        )
        .await
        .expect("analyze_manifest must not fail for this fixture");

        mock.assert_async().await;
    }

    #[tokio::test]
    async fn analyze_manifest_skips_gossip_prefetch_when_gossip_disabled() {
        let mut server = mockito::Server::new_async().await;
        let mock = server
            .mock("POST", "/v3alpha/findingsbatch")
            .with_status(200)
            .with_body(r#"{"responses":[],"nextPageToken":""}"#)
            .expect(0)
            .create_async()
            .await;

        // `[gossip].enabled` defaults to `false` — `no_osv_policy()` leaves it untouched.
        let ctx = mock_gossip_context(no_osv_policy(), server.url());
        let ecosystem: Arc<dyn Ecosystem> = Arc::new(CoveredEcosystem);
        let manifest_path = covered_ecosystem_manifest_path();

        deps_cli::analyze::analyze_manifest(
            &ecosystem,
            &manifest_path,
            "unused",
            &ctx,
            deps_cli::analyze::AnalysisScope::update_default(),
        )
        .await
        .expect("analyze_manifest must not fail for this fixture");

        mock.assert_async().await;
    }

    /// Issue #1521 item 4: `update --security-only`'s `AnalysisScope::vulnerabilities_only()`
    /// must skip the GOSSIP prefetch even with `[gossip].enabled = true` — that mode's fix
    /// target never reads a GOSSIP-filtered `latest` at all.
    #[tokio::test]
    async fn analyze_manifest_skips_gossip_prefetch_under_security_only_scope() {
        let mut server = mockito::Server::new_async().await;
        let mock = server
            .mock("POST", "/v3alpha/findingsbatch")
            .with_status(200)
            .with_body(r#"{"responses":[],"nextPageToken":""}"#)
            .expect(0)
            .create_async()
            .await;

        let policy = PolicyConfig {
            gossip: GossipConfig::new().with_enabled(true),
            ..no_osv_policy()
        };
        let ctx = mock_gossip_context(policy, server.url());
        let ecosystem: Arc<dyn Ecosystem> = Arc::new(CoveredEcosystem);
        let manifest_path = covered_ecosystem_manifest_path();

        deps_cli::analyze::analyze_manifest(
            &ecosystem,
            &manifest_path,
            "unused",
            &ctx,
            deps_cli::analyze::AnalysisScope::vulnerabilities_only(),
        )
        .await
        .expect("analyze_manifest must not fail for this fixture");

        mock.assert_async().await;
    }
}

/// #1917: dependencies whose OSV scan was skipped because their registry is unverified are
/// counted into the run's single stderr note. The npm registry is a `mockito` server reached
/// through the fixture's `.npmrc`; no OSV request is made because every dependency is skipped
/// before the scan.
#[cfg(feature = "npm")]
mod unverified_registry_note {
    use super::*;
    use deps_core::policy_config::{RegistriesConfig, WorkspaceRegistriesSetting};

    async fn coverage_for(npmrc: &str, package_json: &str) -> OsvCoverage {
        let mut server = mockito::Server::new_async().await;
        let _packuments = server
            .mock("GET", mockito::Matcher::Any)
            .with_status(404)
            .expect_at_least(0)
            .create_async()
            .await;
        let host = server.host_with_port();

        let dir = tempfile::tempdir().expect("create temp dir");
        std::fs::write(dir.path().join(".npmrc"), npmrc.replace("HOST", &host))
            .expect("write npmrc");
        std::fs::write(dir.path().join("package.json"), package_json).expect("write package.json");

        let policy = PolicyConfig {
            registries: RegistriesConfig::new()
                .with_workspace_registries(WorkspaceRegistriesSetting::All),
            ..PolicyConfig::default()
        };
        let env = MapEnv::new().with_var(
            "DEPS_LSP_PRIVATE_REGISTRY_HOSTS",
            host.split(':').next().expect("host"),
        );
        let runtime = EcosystemRuntime::from_policy(&policy, &RegistryEnvironment::read(&env));
        let cache = Arc::new(HttpCache::with_policy(Arc::clone(&runtime.policy)));
        let registry = EcosystemRegistry::new();
        let _ = register_ecosystems(&registry, Arc::clone(&cache), &runtime);
        let ctx = CheckContext {
            cache: Arc::clone(&cache),
            osv: Arc::new(OsvClient::new(Arc::clone(&cache))),
            deps_dev: Arc::new(deps_core::DepsDevClient::new(Arc::clone(&cache))),
            lockfile_cache: Arc::new(deps_core::lockfile::LockFileCache::new()),
            advisory_exemptions: Arc::new(
                deps_core::lsp_helpers::exemption::OperatorExemptions::none(),
            ),
            policy,
        };

        let outcome = walk::walk(
            &[dir.path().to_path_buf()],
            &registry,
            walk::GitignorePolicy::Ignore,
            walk::SymlinkPolicy::Skip,
        );
        let mut coverage = OsvCoverage::default();
        for manifest in outcome.manifests() {
            let content = std::fs::read_to_string(&manifest.path).expect("read manifest");
            let result = check_manifest(
                &manifest.ecosystem,
                &manifest.uri_path,
                &manifest.display_path,
                &content,
                &ctx,
            )
            .await
            .expect("check_manifest");
            coverage.add(&result.osv_coverage);
        }
        coverage
    }

    const LODASH: &str = r#"{"dependencies":{"lodash":"4.17.15"}}"#;

    #[tokio::test]
    async fn top_level_registry_override_reports_the_skipped_dependency() {
        let coverage = coverage_for("registry=http://HOST/\n", LODASH).await;
        assert_eq!(coverage, OsvCoverage::new(1, 0));
        assert_eq!(
            coverage.note().as_deref(),
            Some(
                "vulnerability data not checked for 1 dependency (registry not verified as a public mirror)"
            )
        );
    }

    #[tokio::test]
    async fn unmatched_scoped_names_and_scope_entries_are_both_counted() {
        let coverage = coverage_for(
            "registry=http://HOST/\n@myorg:registry=http://HOST/\n",
            r#"{"dependencies":{"lodash":"4.17.15","@types/node":"20.0.0","@myorg/lib":"1.0.0"}}"#,
        )
        .await;
        assert_eq!(coverage.unchecked(), 3);
        let note = coverage.note().expect("note");
        assert!(
            note.contains("2 dependencies (registry not verified"),
            "{note}"
        );
        assert!(
            note.contains("1 dependency (bound to a private registry)"),
            "{note}"
        );
    }

    #[tokio::test]
    async fn scope_only_registry_reports_a_private_registry() {
        let coverage = coverage_for(
            "@myorg:registry=http://HOST/\n",
            r#"{"dependencies":{"@myorg/lib":"1.0.0"}}"#,
        )
        .await;
        assert_eq!(coverage.unchecked(), 1);
        assert_eq!(
            coverage.note().as_deref(),
            Some("vulnerability data not checked for 1 dependency (bound to a private registry)")
        );
    }
}

/// #1914/#1917/#1937 through the real binary: the Go environment reaches the child process only
/// via `Command::env`, so the tests stay hermetic and need no ecosystem-crate dependency. Every
/// scenario resolves before any network request (no OSV target, no registry URL).
#[cfg(feature = "go")]
mod go_env_subprocess {
    const GO_MOD: &str =
        "module example.com/app\n\ngo 1.22\n\nrequire github.com/gin-gonic/gin v1.9.0\n";
    const GO_VARS: [&str; 9] = [
        "GOROOT",
        "PATH",
        "GOPROXY",
        "GOPRIVATE",
        "GONOPROXY",
        "GOSUMDB",
        "GONOSUMDB",
        "GOENV",
        "GOFLAGS",
    ];

    fn run_check(goenv: &[(&str, &str)]) -> std::process::Output {
        let dir = tempfile::tempdir().expect("create temp dir");
        let home = tempfile::tempdir().expect("create temp home");
        std::fs::write(dir.path().join("go.mod"), GO_MOD).expect("write go.mod");
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_deps-cli"));
        command
            .args(["check", "--fail-on", "vulnerable"])
            .arg(dir.path())
            .env("HOME", home.path())
            .args(["--cache-persistence", "memory"]);
        for var in GO_VARS {
            command.env_remove(var);
        }
        for (key, value) in goenv {
            command.env(key, value);
        }
        command.output().expect("run the real deps-cli binary")
    }

    #[test]
    fn rejected_hop_is_noted_and_never_leaks_the_credential() {
        let output = run_check(&[("GOPROXY", "https://user:topsecret@proxy.corp.example")]);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(
                "vulnerability data not checked for 1 dependency (registry not verified as a public mirror)"
            ),
            "stderr: {stderr}"
        );
        assert!(
            stdout.contains("GOPROXY (process environment)"),
            "the diagnostic must name the variable (#1937) — stdout: {stdout}"
        );
        assert!(!stdout.contains("topsecret") && !stderr.contains("topsecret"));
    }

    #[test]
    fn private_module_prints_a_private_registry_note() {
        let output = run_check(&[("GOPROXY", "direct"), ("GOPRIVATE", "github.com/gin-gonic")]);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("(bound to a private registry)"),
            "a GOPRIVATE module is never scanned (#2423) — stderr: {stderr}"
        );
    }
}

/// #1946 through the real binary: `--fail-on unchecked` is a strict, additive run-level gate.
/// The Go environment reaches the child process only via `Command::env`; every scenario
/// resolves before any network request.
#[cfg(feature = "go")]
mod fail_on_unchecked_subprocess {
    const GO_MOD: &str =
        "module example.com/app\n\ngo 1.22\n\nrequire github.com/gin-gonic/gin v1.9.0\n";

    fn run(args: &[&str], goenv: &[(&str, &str)]) -> std::process::Output {
        let dir = tempfile::tempdir().expect("create temp dir");
        let home = tempfile::tempdir().expect("create temp home");
        std::fs::write(dir.path().join("go.mod"), GO_MOD).expect("write go.mod");
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_deps-cli"));
        command
            .arg("check")
            .args(args)
            .arg(dir.path())
            .env("HOME", home.path())
            .args(["--cache-persistence", "memory"]);
        for var in [
            "GOROOT",
            "PATH",
            "GOPROXY",
            "GOPRIVATE",
            "GONOPROXY",
            "GOSUMDB",
            "GONOSUMDB",
            "GOENV",
            "GOFLAGS",
        ] {
            command.env_remove(var);
        }
        for (key, value) in goenv {
            command.env(key, value);
        }
        command.output().expect("run the real deps-cli binary")
    }

    const UNVERIFIED: [(&str, &str); 1] = [("GOPROXY", "https://user:token@proxy.corp.example")];

    #[test]
    fn unchecked_gate_fails_a_run_with_an_unverified_registry() {
        let output = run(&["--fail-on", "unchecked"], &UNVERIFIED);
        assert_eq!(output.status.code(), Some(1));
    }

    #[test]
    fn same_run_without_the_unchecked_token_stays_clean() {
        let output = run(&["--fail-on", "vulnerable"], &UNVERIFIED);
        assert_eq!(output.status.code(), Some(0));
    }

    #[test]
    fn unchecked_gate_fails_when_the_only_dependency_is_private_by_declaration() {
        let output = run(
            &["--fail-on", "unchecked"],
            &[("GOPROXY", "direct"), ("GOPRIVATE", "github.com/gin-gonic")],
        );
        assert_eq!(
            output.status.code(),
            Some(1),
            "stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn unchecked_gate_rejects_offline_as_a_usage_conflict() {
        let output = run(&["--offline", "--fail-on", "unchecked"], &[]);
        assert_eq!(output.status.code(), Some(2));
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("cannot be combined with offline mode")
        );
    }

    #[test]
    fn unchecked_gate_rejects_config_offline_like_the_flag() {
        let dir = tempfile::tempdir().expect("create temp dir");
        let config = dir.path().join("deps.toml");
        std::fs::write(&config, "[network]\noffline = true\n").expect("write config");
        let output = run(
            &[
                "--fail-on",
                "unchecked",
                "--config",
                config.to_str().expect("utf8"),
            ],
            &[],
        );
        assert_eq!(output.status.code(), Some(2));
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("cannot be combined with offline mode")
        );
    }
}

/// #1963: a failing OSV query must reach the exit code through the real `check_manifest`
/// coverage accounting, not only through hand-built [`OsvCoverage`] values.
mod osv_query_failure_gate {
    use super::*;
    use deps_cli::exit::EXIT_POLICY_VIOLATION;
    use deps_cli::report::Category;

    async fn coverage_with_failing_osv() -> (CheckReport, OsvCoverage, PolicyConfig) {
        let mut server = mockito::Server::new_async().await;
        let _osv = server
            .mock("POST", mockito::Matcher::Any)
            .with_status(500)
            .expect_at_least(1)
            .create_async()
            .await;

        let dir = tempfile::tempdir().expect("create temp dir");
        std::fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nserde = \"=1.0.100\"\n",
        )
        .expect("write Cargo.toml");
        std::fs::write(
            dir.path().join("Cargo.lock"),
            "version = 3\n\n[[package]]\nname = \"fixture\"\nversion = \"0.1.0\"\ndependencies = [\"serde\"]\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.100\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
        )
        .expect("write Cargo.lock");

        let policy = PolicyConfig::default();
        let runtime =
            EcosystemRuntime::from_policy(&policy, &RegistryEnvironment::read(&MapEnv::new()));
        let cache = Arc::new(HttpCache::with_policy(Arc::clone(&runtime.policy)));
        let registry = EcosystemRegistry::new();
        let _ = register_ecosystems(&registry, Arc::clone(&cache), &runtime);
        let ctx = CheckContext {
            cache: Arc::clone(&cache),
            osv: Arc::new(OsvClient::for_test(Arc::clone(&cache), server.url())),
            deps_dev: Arc::new(deps_core::DepsDevClient::new(Arc::clone(&cache))),
            lockfile_cache: Arc::new(deps_core::lockfile::LockFileCache::new()),
            advisory_exemptions: Arc::new(
                deps_core::lsp_helpers::exemption::OperatorExemptions::none(),
            ),
            policy: policy.clone(),
        };

        let outcome = walk::walk(
            &[dir.path().to_path_buf()],
            &registry,
            walk::GitignorePolicy::Ignore,
            walk::SymlinkPolicy::Skip,
        );
        let mut report = CheckReport::default();
        let mut coverage = OsvCoverage::default();
        for manifest in outcome.manifests() {
            let content = std::fs::read_to_string(&manifest.path).expect("read manifest");
            let result = check_manifest(
                &manifest.ecosystem,
                &manifest.uri_path,
                &manifest.display_path,
                &content,
                &ctx,
            )
            .await
            .expect("check_manifest");
            coverage.add(&result.osv_coverage);
            report.findings.extend(result.findings);
        }
        (report, coverage, policy)
    }

    #[tokio::test]
    async fn failing_osv_query_exits_one_under_vulnerable_and_default_policies() {
        let (report, coverage, policy) = coverage_with_failing_osv().await;
        assert!(coverage.query_failed() > 0, "{coverage:?}");
        let osv = policy.osv_checks();
        for gate in [
            FailOnPolicy::default_categories(),
            FailOnPolicy::new(vec![Category::Vulnerable]),
        ] {
            assert_eq!(
                exit_code(&report, &gate, &coverage, osv, ExecutionOutcome::Clean),
                EXIT_POLICY_VIOLATION
            );
        }
        assert_eq!(
            exit_code(
                &CheckReport::default(),
                &FailOnPolicy::new(vec![Category::Outdated]),
                &coverage,
                osv,
                ExecutionOutcome::Clean
            ),
            EXIT_CLEAN
        );
    }
}
