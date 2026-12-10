//! `deps-cli`: dependency-health checks for CI, pre-commit hooks, and shell workflows.
//!
//! Wires the `check` subcommand end to end: loads config, walks the target path(s),
//! classifies every discovered manifest through the same pipeline `deps-lsp` uses, applies
//! the `--fail-on` policy, prints the selected format, and exits with the mapped code.
//!
//! Also wires `update` (spec 068, #1329): plans and writes back version-requirement edits
//! for one manifest's outdated or vulnerable dependencies.

use clap::Parser;
use deps_cli::MAX_MANIFEST_FILE_SIZE;
use deps_cli::analyze::analyze_manifest;
use deps_cli::cli::{
    CachePersistenceArg, Cli, Command, OutputFormat, UpdateArgs, UpdateOutputFormat,
};
use deps_cli::config::{self, CliConfig};
use deps_cli::exit::{ExecutionOutcome, exit_code};
use deps_cli::report::{CheckContext, CheckReport, CoverageGate, FailOnPolicy, check_manifest};
use deps_cli::update;
use deps_cli::update::group::UpdateGroup;
use deps_cli::update::ignore::IgnoreRules;
use deps_cli::update::pr;
use deps_cli::update::regen::{LockfileMode, LockfileOutcome};
use deps_cli::{format, walk};
use deps_core::cache::{CacheMode, PersistenceTarget};
use deps_core::ecosystem::ClaimBound;
use deps_core::lsp_helpers::{NormalizeName, ProbeEffect, ProbeTarget, ProbeTargets};
use deps_core::net_policy::{EnvSource, ProcessEnv, RegistryEnvironment};
use deps_core::osv::{OSV_BASE_URL_ENV, OsvClient, OsvEndpoint};
use deps_core::policy_config::{PolicyConfig, WorkspaceRegistriesEffect};
use deps_core::{EcosystemRegistry, HttpCache, NetworkMode};
use deps_engine::manifest_probe::manifest_claimed_without_policy;
use deps_engine::setup::{EcosystemRuntime, register_ecosystems};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .fmt_fields(sanitizing_field_format())
        .init();

    let cli = Cli::parse();

    let osv_endpoint = match OsvEndpoint::from_env(&ProcessEnv) {
        Ok(endpoint) => endpoint,
        Err(error) => {
            eprintln!("deps-cli: {error}");
            return ExitCode::from(2);
        }
    };
    if let OsvEndpoint::Operator(origin) = &osv_endpoint {
        eprintln!(
            "deps-cli: {OSV_BASE_URL_ENV} is set: querying OSV at {}",
            origin.base()
        );
    }

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("deps-cli: failed to start async runtime: {error}");
            return ExitCode::from(2);
        }
    };

    match cli.command {
        Command::Check(args) => run_check_command(&runtime, &args, &osv_endpoint),
        Command::Update(args) => run_update_command(&runtime, &args, &osv_endpoint),
    }
}

/// Sink-level defense-in-depth against CWE-117 log forging (#1505): every field value
/// (and the log message itself) is rendered via `Debug`, then swept for control/invisible
/// characters via [`deps_core::redact::sanitize_invisible`], before being written to the log
/// line — closing the class for every `tracing` call site, including third-party error
/// `Display` text this crate does not control, not just the ones fixed individually.
///
/// Skips `log.*` fields entirely (critic S1): `.init()` installs `tracing-log`'s `LogTracer`
/// bridge for the `log` crate's own events (e.g. from `reqwest`), which attaches metadata
/// fields (`log.file`, `log.line`, `log.module_path`, `log.target`) that the default
/// formatter hides but a custom one must hide explicitly, or every bridged event grows a
/// `log.file="/abs/path/to/.cargo/registry/..."` suffix leaking the build machine's path.
///
/// Exercised by this module's own `tests` module (critic S2) rather than
/// `deps_core::test_util::capture_tracing_output_at`, which installs its own formatter and so
/// can't observe this one.
fn sanitizing_field_format()
-> impl for<'writer> tracing_subscriber::fmt::FormatFields<'writer> + 'static {
    use tracing_subscriber::field::MakeExt;

    tracing_subscriber::fmt::format::debug_fn(|writer, field, value| {
        if field.name().starts_with("log.") {
            return Ok(());
        }
        let rendered = format!("{value:?}");
        let sanitized = deps_core::redact::sanitize_invisible(&rendered);
        if field.name() == "message" {
            write!(writer, "{sanitized}")
        } else {
            write!(writer, "{}={sanitized}", field.name())
        }
    })
    .delimited(" ")
}

/// Shared per-run handles: HTTP cache, OSV client, deps.dev (GOSSIP) client, lock-file
/// cache, and the ecosystem registry — built identically for `check` and `update`.
struct RuntimeHandles {
    osv: Arc<OsvClient>,
    /// Always constructed (spec 074 FR-001) — construction alone makes no network call, so
    /// there is no cost to building this unconditionally. Every call site threads it as
    /// `Option<&Arc<DepsDevClient>>`, `None` when `!policy.gossip.enabled`, and the reused
    /// `deps_core::lsp_helpers::fetch_gossip_findings_batch` helper short-circuits before
    /// any HTTP request on `None` (mirrors `deps-lsp`'s own always-built `DocumentState::deps_dev`).
    deps_dev: Arc<deps_core::DepsDevClient>,
    lockfile_cache: Arc<deps_core::lockfile::LockFileCache>,
    cache: Arc<HttpCache>,
    ecosystem_registry: EcosystemRegistry,
}

/// How long a command waits for queued disk cache writes before it exits.
const PERSISTENCE_FLUSH_DEADLINE: Duration = Duration::from_secs(2);

/// Writes queued disk cache entries before the runtime goes away; never fails the command.
async fn flush_disk_cache(cache: &HttpCache) {
    let outcome = cache.flush_persistence(PERSISTENCE_FLUSH_DEADLINE).await;
    tracing::debug!(?outcome, "flushed the disk cache");
}

/// Applies `--cache-persistence` over the configured value.
fn override_cache_persistence(config: &mut CliConfig, flag: Option<CachePersistenceArg>) {
    if let Some(flag) = flag {
        config.policy.cache.persistence = flag.into();
    }
}

/// The startup warnings about a registry setup that does not do what it says: an ineffective
/// `workspace_registries` setting, then a system proxy that guarded registries bypass.
fn startup_warnings(policy: &PolicyConfig, environment: &RegistryEnvironment) -> Vec<String> {
    let effect = WorkspaceRegistriesEffect::of(
        policy.registries.workspace_registries,
        environment.allowlist(),
    )
    .user_message()
    .map(str::to_owned);
    effect.into_iter().collect()
}

/// Prints the "system proxy bypassed" notice on drop, once, if the run actually sent a request
/// over a guarded (workspace-declared) transport.
struct EgressNoticeOnExit(Arc<deps_core::net_policy::RegistryAccessPolicy>);

impl Drop for EgressNoticeOnExit {
    fn drop(&mut self) {
        if let Some(notice) = self.0.take_egress_notice() {
            eprintln!("deps-cli: {notice}");
        }
    }
}

/// Variable naming the npm public registry base for acceptance tests (feature `test-util`).
#[cfg(all(feature = "test-util", feature = "npm"))]
const TEST_NPM_PUBLIC_BASE_ENV: &str = "DEPS_CLI_TEST_NPM_PUBLIC_BASE";

/// Points npm's public tier at the URL in [`TEST_NPM_PUBLIC_BASE_ENV`], so a binary-level test can
/// serve packuments from a local mock. An unset variable leaves `runtime` unchanged; an unusable
/// value is reported and ignored.
#[cfg(all(feature = "test-util", feature = "npm"))]
fn with_test_npm_public_base(
    runtime: EcosystemRuntime,
    source: &impl EnvSource,
) -> EcosystemRuntime {
    let Some(raw) = source.var_os(TEST_NPM_PUBLIC_BASE_ENV) else {
        return runtime;
    };
    match raw.to_str().map(url::Url::parse) {
        Some(Ok(base)) => runtime.with_npm_public_base_for_test(base),
        _ => {
            eprintln!("deps-cli: ignoring unusable {TEST_NPM_PUBLIC_BASE_ENV}");
            runtime
        }
    }
}

/// Variable naming the loopback mock that stands in for every registry (feature `test-util`).
#[cfg(feature = "test-util")]
const TEST_HTTP_MIRROR_ENV: &str = "DEPS_CLI_TEST_HTTP_MIRROR";

/// Sends all of `cache`'s requests to the mock named by [`TEST_HTTP_MIRROR_ENV`], if any; an
/// unusable value is reported and ignored.
#[cfg(feature = "test-util")]
fn apply_test_http_mirror(cache: &HttpCache, source: &impl EnvSource) {
    let Some(raw) = source.var_os(TEST_HTTP_MIRROR_ENV) else {
        return;
    };
    match raw
        .to_str()
        .and_then(|raw| url::Url::parse(raw).ok())
        .and_then(deps_core::cache::LoopbackMirror::new)
    {
        Some(mirror) => cache.mirror_requests_for_test(mirror),
        None => eprintln!("deps-cli: ignoring unusable {TEST_HTTP_MIRROR_ENV}"),
    }
}

fn build_runtime_handles(
    policy: &PolicyConfig,
    source: &impl EnvSource,
    osv_endpoint: &OsvEndpoint,
) -> RuntimeHandles {
    let environment = RegistryEnvironment::read(source);
    for message in startup_warnings(policy, &environment) {
        eprintln!("deps-cli: {message}");
    }
    // Shared with `ecosystem_runtime` below (impl-critic #4 follow-up to #1212's S3 fix) so
    // Composer's classification-time `composer.lock` read and this run's own in-use-version
    // resolution hit the same mtime-keyed cache instance, instead of each parsing the lock
    // file independently — the same double-parse `deps-lsp`'s `ServerState` avoids.
    let lockfile_cache = Arc::new(deps_core::lockfile::LockFileCache::new());
    let ecosystem_runtime = EcosystemRuntime::from_policy(policy, &environment)
        .with_lockfile_cache(Arc::clone(&lockfile_cache));
    #[cfg(all(feature = "test-util", feature = "npm"))]
    let ecosystem_runtime = with_test_npm_public_base(ecosystem_runtime, source);
    #[cfg(feature = "swift")]
    ecosystem_runtime.wait_for_scm_to_registry();
    let cache = Arc::new(HttpCache::with_policy(Arc::clone(
        &ecosystem_runtime.policy,
    )));
    #[cfg(feature = "test-util")]
    apply_test_http_mirror(&cache, source);
    cache.set_cache_enabled(CacheMode::from_enabled_flag(policy.cache.enabled));
    // FR-013/SC-004: offline gate lives at the shared cache, so callers degrade to
    // cached-only data without their own per-call short-circuit.
    cache.set_offline(NetworkMode::from_offline_flag(policy.network.offline));
    cache.set_persistence(PersistenceTarget::from_config(
        policy.cache.persistence,
        source,
    ));
    let ecosystem_registry = EcosystemRegistry::new();
    let _workspace_registry_ecosystems =
        register_ecosystems(&ecosystem_registry, Arc::clone(&cache), &ecosystem_runtime);

    RuntimeHandles {
        osv: Arc::new(OsvClient::with_endpoint(Arc::clone(&cache), osv_endpoint)),
        deps_dev: Arc::new(deps_core::DepsDevClient::new(Arc::clone(&cache))),
        lockfile_cache,
        cache,
        ecosystem_registry,
    }
}

fn run_check_command(
    runtime: &tokio::runtime::Runtime,
    args: &deps_cli::cli::CheckArgs,
    osv_endpoint: &OsvEndpoint,
) -> ExitCode {
    let walk_paths = args.walk_paths();
    let current_dir = std::env::current_dir()
        .ok()
        .and_then(|dir| ClaimBound::new(&dir));
    let config_lookup = config::ConfigLookup::for_walk_paths(&walk_paths, |default| {
        // Bounded like the walk of the directory the lookup inspects.
        let bound = std::path::absolute(default).ok().and_then(|path| {
            path.parent()
                .and_then(|dir| walk::lookup_bound(dir, current_dir.as_ref()))
        });
        manifest_claimed_without_policy(default, bound.as_ref())
    });
    let mut cli_config = match config::load_for_check(args.config.as_deref(), &config_lookup) {
        Ok(config) => config::apply_overrides(
            config,
            NetworkMode::from_offline_flag(args.offline),
            args.cooldown,
        ),
        Err(error) => {
            eprintln!("deps-cli: {error}");
            return ExitCode::from(2);
        }
    };

    override_cache_persistence(&mut cli_config, args.cache_persistence);

    let advisory_exemptions = match load_advisory_exemptions(args.advisory_exemptions.as_deref()) {
        Ok(exemptions) => exemptions,
        Err(message) => {
            eprintln!("deps-cli: {message}");
            return ExitCode::from(2);
        }
    };

    let fail_on = FailOnPolicy::from_tokens(&args.fail_on);
    let osv_checks = cli_config.policy.osv_checks();
    if fail_on.coverage_gate() == CoverageGate::Fail {
        if !cli_config.policy.network.mode().is_online() {
            eprintln!(
                "deps-cli: error: --fail-on unchecked cannot be combined with offline mode (--offline or network.offline = true): an offline run checks no vulnerability data"
            );
            return ExitCode::from(2);
        }
        if !osv_checks.is_active() {
            eprintln!(
                "deps-cli: note: --fail-on unchecked: vulnerability scanning is disabled (diagnostics.vulnerabilities_enabled = false), so no dependency was checked"
            );
        }
    }

    if fail_on.coverage_gate() == CoverageGate::Ignore
        && fail_on.gates_vulnerable()
        && !osv_checks.is_active()
    {
        eprintln!(
            "deps-cli: note: vulnerability scanning is inactive (offline or disabled in the config), so --fail-on vulnerable checked nothing"
        );
    }

    let (report, had_execution_error, probe_summary, osv_coverage) = runtime.block_on(run_check(
        walk_paths,
        cli_config,
        Arc::new(advisory_exemptions),
        args.gitignore_policy(),
        args.symlink_policy(),
        osv_endpoint,
    ));
    for note in deps_cli::report::probe_notes(&probe_summary, &fail_on) {
        eprintln!("deps-cli: note: {note}");
    }
    if let Some(note) = osv_coverage.note() {
        eprintln!("deps-cli: note: {note}");
    }
    if let Some(warning) = osv_coverage.lock_alternatives_warning() {
        eprintln!("deps-cli: warning: {warning}");
    }

    let rendered = match args.format {
        OutputFormat::Table => format::table::render(&report),
        OutputFormat::Json => match format::json::render(&report) {
            Ok(json) => json,
            Err(error) => {
                eprintln!("deps-cli: failed to render JSON report: {error}");
                return ExitCode::from(2);
            }
        },
        OutputFormat::Sarif => match format::sarif::render(&report) {
            Ok(sarif) => sarif,
            Err(error) => {
                eprintln!("deps-cli: failed to render SARIF report: {error}");
                return ExitCode::from(2);
            }
        },
    };
    print!("{rendered}");

    ExitCode::from(
        u8::try_from(exit_code(
            &report,
            &fail_on,
            &osv_coverage,
            osv_checks,
            ExecutionOutcome::from_had_execution_error(had_execution_error),
        ))
        .unwrap_or(2),
    )
}

/// Loads the operator's `--advisory-exemptions` file, or no exemptions when the flag is absent.
///
/// A named file that is missing or invalid is an error (never silently ignored), and the
/// message names the path but never echoes file content.
fn load_advisory_exemptions(
    path: Option<&Path>,
) -> Result<deps_core::lsp_helpers::exemption::OperatorExemptions, String> {
    use deps_core::lsp_helpers::exemption::{ExemptionFile, OperatorExemptions};

    let Some(path) = path else {
        return Ok(OperatorExemptions::none());
    };
    #[expect(clippy::disallowed_methods, reason = "operator CLI argument")]
    let file = ExemptionFile::from_command_line(path.to_path_buf());
    match OperatorExemptions::load(&file) {
        Ok(Some(exemptions)) => Ok(exemptions),
        Ok(None) => Err(format!(
            "advisory exemption file {} does not exist",
            path.display()
        )),
        Err(error) => Err(format!("{}: {error}", path.display())),
    }
}

/// Builds the shared runtime handles, walks `paths`, and classifies every discovered
/// manifest, returning the assembled [`CheckReport`] and whether any manifest's registry
/// fetch failed (offline excluded) or failed to parse — either of which makes the report
/// incomplete, independent of `--fail-on` (FR-012).
async fn run_check(
    paths: Vec<PathBuf>,
    cli_config: CliConfig,
    advisory_exemptions: Arc<deps_core::lsp_helpers::exemption::OperatorExemptions>,
    gitignore_policy: walk::GitignorePolicy,
    symlink_policy: walk::SymlinkPolicy,
    osv_endpoint: &OsvEndpoint,
) -> (
    CheckReport,
    bool,
    deps_engine::probe::ProbeSummary,
    deps_cli::report::OsvCoverage,
) {
    let policy = cli_config.policy;
    let handles = build_runtime_handles(&policy, &ProcessEnv, osv_endpoint);
    let _egress_notice = EgressNoticeOnExit(Arc::clone(handles.cache.registry_policy()));
    let ctx = CheckContext {
        cache: Arc::clone(&handles.cache),
        osv: handles.osv,
        deps_dev: handles.deps_dev,
        lockfile_cache: handles.lockfile_cache,
        advisory_exemptions,
        policy,
    };

    let walk_outcome = walk::walk(
        &paths,
        &handles.ecosystem_registry,
        gitignore_policy,
        symlink_policy,
    );
    let mut had_execution_error = false;
    for error in walk_outcome.walk_errors() {
        eprintln!("deps-cli: warning: {error}");
        // S2 (spec 062 review): an unreadable path means the report may be incomplete — must not silently exit 0.
        had_execution_error = true;
    }
    if walk_outcome.truncated {
        eprintln!(
            "deps-cli: warning: walk truncated at {} entries; some manifests may be missing from this report",
            walk::MAX_WALKED_FILES
        );
        had_execution_error = true;
    }
    for path in walk_outcome.unrecognized_explicit_paths() {
        // M4 (spec 062 review), spec §6: not fatal, does not affect the exit code.
        // #1299 round 2: `path` is already display-sanitized by `walk::walk` at push time —
        // `main.rs` prints every `WalkOutcome` path as-is, on the strength of that boundary
        // invariant, not a per-print-site sanitizer call.
        eprintln!(
            "deps-cli: warning: {} is not recognized by any ecosystem",
            path.display()
        );
    }
    for path in walk_outcome.ignored_manifests() {
        // #1109 / reviewer follow-up / #1112: a manifest an ecosystem would have claimed was
        // excluded from the scan without being asked to — an ignore rule under
        // --respect-gitignore, a PRUNED_DIRECTORIES match in any mode, or a symlink reachable
        // only by passing --follow-symlinks. Either way the report is incomplete, so this must
        // not silently exit 0.
        eprintln!(
            "deps-cli: warning: {} looks like a manifest but was excluded from the scan (a .gitignore/.ignore rule, a pruned directory such as vendor/build/dist, or a symlink not followed — see --follow-symlinks)",
            path.display()
        );
        had_execution_error = true;
    }
    for path in walk_outcome.broken_manifest_symlinks() {
        // #1124: distinct from `ignored_manifests` — this path produced no manifest at all
        // (unresolvable or non-regular-file target), a stronger tampering signal.
        eprintln!(
            "deps-cli: warning: {} is a manifest-shaped symlink whose target could not be resolved (does not exist, a broken chain, is unreadable, or is not a regular file) — this is stronger evidence of tampering than an ordinary excluded manifest",
            path.display()
        );
        had_execution_error = true;
    }
    if walk_outcome.manifests().is_empty() {
        // Defensive visibility (#1108, reviewer follow-up #1): zero manifests discovered at
        // all is operationally different from manifests found but clean — the former is far
        // more likely to be a walk/routing bug (wrong root, every manifest pruned) than a
        // genuinely dependency-free tree, and must not look identical to a clean exit 0 to a
        // CI system gating on exit code alone. Must set had_execution_error, not just warn —
        // otherwise this is the exact "broken scan looks like a clean one" failure #1108 was
        // about, just reached a different way.
        eprintln!("deps-cli: warning: no manifests were discovered under the given path(s)");
        had_execution_error = true;
    }

    let mut findings = Vec::new();
    let mut probe_summary = deps_engine::probe::ProbeSummary::default();
    let mut osv_coverage = deps_cli::report::OsvCoverage::default();

    // Deviation #4 (spec 062 tasks.md T024 / spec.md NFR-004): manifests are processed
    // sequentially, not fanned out via `buffer_unordered`, deliberately — per-manifest fetch
    // concurrency is already bounded by `fetch_latest_versions_parallel`, which is what NFR-004
    // gates; only affects wall-clock time on monorepo-of-monorepos scale (perf-reviewed, non-blocking).
    for manifest in walk_outcome.manifests() {
        match deps_core::fs_probe::read_to_string_capped(&manifest.path, MAX_MANIFEST_FILE_SIZE) {
            Ok(Some(content)) => {
                // Review finding M2: `check_manifest`'s `manifest_path` drives URI derivation
                // for both parsing and lockfile/in-use-version discovery — it must be
                // `uri_path` (the manifest's encountered path), not `manifest.path` (the
                // resolved real path used only for the read above), or lockfile lookup under
                // `--follow-symlinks` silently anchors at the symlink target's directory
                // instead of the symlink's own.
                match check_manifest(
                    &manifest.ecosystem,
                    &manifest.uri_path,
                    &manifest.display_path,
                    &content,
                    &ctx,
                )
                .await
                {
                    Ok(result) => {
                        // Both name genuinely different subsystems (the version registry vs.
                        // a tier-3 license source) but feed the same exit-2 "incomplete
                        // report" signal — see `ManifestCheckResult::license_fetch_incomplete`'s
                        // doc (issue #1133 code-review finding #1).
                        had_execution_error |=
                            result.registry_unreachable || result.license_fetch_incomplete;
                        if !result.walk_gaps.is_empty() {
                            for gap in result.walk_gaps.as_slice() {
                                eprintln!(
                                    "deps-cli: warning: {}: {}",
                                    manifest.display_path.display(),
                                    deps_cli::report::format_walk_gap(gap)
                                );
                            }
                            if result.walk_gaps.overflowed() {
                                eprintln!(
                                    "deps-cli: warning: {}: further lock-directory walk gaps not recorded",
                                    manifest.display_path.display()
                                );
                            }
                        }
                        probe_summary.add(&result.probe_report);
                        osv_coverage.add(&result.osv_coverage);
                        findings.extend(result.findings);
                    }
                    Err(error) => {
                        eprintln!("deps-cli: warning: {error}");
                        had_execution_error = true;
                    }
                }
            }
            Ok(None) => {
                eprintln!(
                    "deps-cli: warning: {} exceeds the manifest size cap, skipping",
                    manifest.display_path.display()
                );
                had_execution_error = true;
            }
            Err(error) => {
                eprintln!(
                    "deps-cli: warning: could not read {}: {error}",
                    manifest.display_path.display()
                );
                had_execution_error = true;
            }
        }
    }

    flush_disk_cache(&handles.cache).await;

    (
        CheckReport { findings },
        had_execution_error,
        probe_summary,
        osv_coverage,
    )
}

/// Loads [`CliConfig`] for `update` (FR-007): only from an explicit `--config <path>`, never
/// auto-discovered — `update` never even looks for a default-location `deps.toml`, unlike
/// `check`'s [`config::load`] with `explicit_path: None`.
fn load_update_config(explicit_path: Option<&Path>) -> Result<CliConfig, config::ConfigError> {
    match explicit_path {
        Some(path) => config::load(Some(path), Path::new(".")),
        None => Ok(CliConfig::default()),
    }
}

fn run_update_command(
    runtime: &tokio::runtime::Runtime,
    args: &UpdateArgs,
    osv_endpoint: &OsvEndpoint,
) -> ExitCode {
    let mut cli_config = match load_update_config(args.config.as_deref()) {
        Ok(config) => config::apply_overrides(
            config,
            NetworkMode::from_offline_flag(args.offline),
            args.cooldown,
        ),
        Err(error) => {
            eprintln!("deps-cli: {error}");
            return ExitCode::from(2);
        }
    };
    override_cache_persistence(&mut cli_config, args.cache_persistence);
    let policy = cli_config.policy;

    // FR-014 (M6: covers both clauses in one check, not just `--cooldown`): a non-default
    // `freshness.cooldown_secs` — whether it came from `--cooldown` or from a `[freshness]`
    // section in an explicit `--config` file — does not change the fix target under
    // `--security-only`, since it comes from the advisory's `recommended_fix()`, never the
    // freshness-filtered registry pick (`--lockfile regenerate` still applies the window to a
    // lock-file-only move). Warn, don't reject; comparing the final resolved
    // `policy` value (after `apply_overrides`) against the default catches both sources
    // uniformly instead of checking `args.cooldown` alone.
    let freshness_non_default =
        policy.freshness.cooldown_secs != PolicyConfig::default().freshness.cooldown_secs;
    if args.security_only {
        // Spec 074 FR-006: GOSSIP's fetch-level cooldown exclusion (FR-003) is, for the exact
        // same reason, equally without effect under `--security-only` — extended here rather
        // than as a second independent warning so both no-op cooldown sources are named in one
        // place when both apply.
        let gossip_enabled = policy.gossip.enabled;
        let source = match (freshness_non_default, gossip_enabled) {
            (true, true) => Some("a non-default freshness cooldown and GOSSIP"),
            (true, false) => Some("a non-default freshness cooldown"),
            (false, true) => Some("GOSSIP"),
            (false, false) => None,
        };
        if let Some(source) = source {
            let lockfile_tail = if freshness_non_default {
                "; with --lockfile regenerate the freshness cooldown still rejects a lock-file-only move onto a version inside the window"
            } else {
                ""
            };
            eprintln!(
                "deps-cli: warning: {source} does not change the fix target under --security-only (it comes from the advisory, not the freshness/GOSSIP-filtered registry pick){lockfile_tail}"
            );
        }
    } else if freshness_non_default && !policy.freshness.enabled {
        // Critique M4: a non-default `freshness.cooldown_secs` (from `--cooldown` or an
        // explicit `--config`'s `[freshness]` section) is silently a no-op once
        // `[freshness].enabled = false` — `to_freshness()` yields `FreshnessSettings::Disabled`
        // in that case, and every cooldown-evaluating call site (`cooldown_disposition` et al.)
        // short-circuits on it before ever reading the configured window. Consistent with
        // `check`'s existing `enabled`-gated cooldown badge, but an explicit override having
        // zero effect with no signal at all is surprising enough to warn about, unlike
        // `--security-only`'s structural (never-applicable) case above.
        eprintln!(
            "deps-cli: warning: a non-default freshness cooldown has no effect because [freshness].enabled is false"
        );
    }

    // FR-015: hard-error rather than silently scanning zero dependencies and exiting 0.
    if args.security_only && !policy.osv_checks().is_active() {
        eprintln!(
            "deps-cli: error: --security-only requires network access and vulnerability scanning to be enabled (network.offline and diagnostics.vulnerabilities_enabled)"
        );
        return ExitCode::from(2);
    }

    // FR-007: `[update].ignore` rules are honored only when loaded from an explicit
    // `--config <path>` — `cli_config.update.ignore` is already empty when `args.config` is
    // `None` (`load_update_config` never auto-discovers), but this stays explicit rather than
    // relying on that being true by construction.
    let ignore_config = args
        .config
        .is_some()
        .then(|| cli_config.update.ignore.clone());

    // Spec 104 FR-016: an undefined group is refused before anything is analyzed.
    let group_rule = match &args.group {
        Some(name) => match cli_config.update.groups.get(name) {
            Some(rule) => Some((name.clone(), rule.clone())),
            None => {
                eprintln!(
                    "deps-cli: error: group {} is not defined under [update.groups] in the config",
                    name.as_str()
                );
                return ExitCode::from(2);
            }
        },
        None => None,
    };
    // Spec 104 FR-001: `--dry-run`/`--offline` conflicts are clap's; the lock file mode is not.
    if args.open_pr.is_some() && args.lockfile != LockfileMode::Regenerate {
        eprintln!("deps-cli: error: --open-pr requires --lockfile regenerate");
        return ExitCode::from(2);
    }

    runtime.block_on(run_update_flow(
        args,
        policy,
        ignore_config,
        group_rule,
        osv_endpoint,
    ))
}

/// Runs one `update` end to end: the optional `--open-pr` preflight, the update itself, the
/// report and the optional publish phase, each guarded by one interrupt listener when
/// `--open-pr` is set (spec 104 FR-012).
async fn run_update_flow(
    args: &UpdateArgs,
    policy: PolicyConfig,
    ignore_config: Option<Vec<config::IgnoreRule>>,
    group_rule: Option<(config::GroupName, config::GroupRule)>,
    osv_endpoint: &OsvEndpoint,
) -> ExitCode {
    let mut signals = args.open_pr.map(|_| pr::PrSignals::install());
    let repo = match args.open_pr {
        Some(_) => {
            let preflight = in_phase(
                signals.as_mut(),
                pr::PrPhase::Preflight,
                pr::preflight(&args.manifest),
            )
            .await
            .flatten();
            match preflight {
                Ok(repo) => Some(repo),
                Err(error) => return fail(&error),
            }
        }
        None => None,
    };

    let update = in_phase(
        signals.as_mut(),
        pr::PrPhase::Update,
        Box::pin(run_update(
            args,
            policy,
            ignore_config,
            group_rule,
            osv_endpoint,
            repo.as_ref(),
        )),
    )
    .await;
    let UpdateOutput {
        run,
        group,
        publish,
        stale_locks,
    } = match update {
        Ok(Ok(output)) => output,
        Ok(Err(message)) => return fail(&message),
        Err(error) => return fail(&error),
    };

    let mut dry_run = args.dry_run;
    let mut failure = None;
    let mut ready = None;
    match publish {
        Publish::AlreadyProposed(branch) => {
            dry_run = true;
            eprintln!("deps-cli: already proposed on {}", branch.as_str());
        }
        Publish::Propose {
            repo,
            branch,
            marker,
            ecosystem,
        } => match pr::readiness(&run) {
            pr::Readiness::Ready(publishable) => {
                ready = Some((repo, branch, publishable, marker, ecosystem));
            }
            pr::Readiness::LockfileNotRegenerated => {
                dry_run = true;
                let reason = pr::PrError::LockfileNotRegenerated;
                failure = Some(match pr::restore(repo, &run).await {
                    Ok(()) => reason.to_string(),
                    Err(error) => format!("{reason}; restoring the manifest also failed: {error}"),
                });
            }
            pr::Readiness::NothingSettled => {
                dry_run = true;
                match pr::restore(repo, &run).await {
                    Ok(()) => eprintln!(
                        "deps-cli: no update was settled; no pull request opened (the manifest and \
                         the regenerated lock file were reverted)"
                    ),
                    Err(error) => failure = Some(format!("restoring the manifest failed: {error}")),
                }
            }
        },
        Publish::NotRequested | Publish::NoUpdates => {}
    }

    if let LockfileOutcome::Unsupported { reason, .. } = &run.lockfile {
        eprintln!("deps-cli: warning: lockfile not regenerated: {reason}");
    }
    let rendered = match args.format {
        UpdateOutputFormat::Table => {
            format::table::render_update(&run, format::DryRun::from_flag(dry_run))
        }
        UpdateOutputFormat::Json => {
            match format::json::render_update(&run, format::DryRun::from_flag(dry_run)) {
                Ok(json) => json,
                Err(error) => {
                    eprintln!("deps-cli: failed to render JSON report: {error}");
                    return ExitCode::from(2);
                }
            }
        }
    };
    print!("{rendered}");

    if let Some(message) = failure {
        return fail(&message);
    }
    if let (Some((repo, branch, publishable, marker, ecosystem)), Some(host), Some(signals)) =
        (ready, args.open_pr, signals.as_mut())
    {
        let text = stale_locks
            .into_iter()
            .fold(
                pr::describe(repo, &publishable, group.as_ref()),
                pr::PullRequestText::with_relock_note,
            )
            .with_marker(&marker);
        let superseded = match pr::SupersededPolicy::from_flag(args.close_superseded) {
            pr::SupersededPolicy::Close => Some((&marker, ecosystem.formatter())),
            pr::SupersededPolicy::Keep => None,
        };
        let published = signals
            .guard(
                pr::PrPhase::Publish,
                publish_request(repo, host, branch, &text, superseded),
            )
            .await
            .flatten();
        if let Err(error) = published {
            return fail(&error);
        }
    }
    ExitCode::from(u8::try_from(deps_cli::exit::update_exit_code(&run)).unwrap_or(2))
}

/// Opens the request, prints its URL and only then switches back to the base branch, so a
/// failed switch-back never hides the URL of a request that exists.
async fn publish_request(
    repo: &pr::RepoContext,
    host: pr::PrHost,
    branch: pr::FreeBranch,
    text: &pr::PullRequestText,
    superseded: Option<(
        &pr::RequestMarker,
        &dyn deps_core::lsp_helpers::EcosystemFormatter,
    )>,
) -> Result<(), pr::PrError> {
    match pr::open(repo, host, branch, text).await? {
        pr::PrOutcome::Opened(request) => {
            eprintln!("deps-cli: opened {}", request.url());
            if let Some((marker, formatter)) = superseded {
                let report = pr::close_superseded(repo, host, &request, marker, formatter).await;
                print_supersede_report(&report);
            }
            request.switch_back(repo).await
        }
        pr::PrOutcome::NothingToCommit => {
            eprintln!("deps-cli: nothing to commit");
            Ok(())
        }
    }
}

/// Prints what the superseded-request cleanup did; it never changes the exit code.
fn print_supersede_report(report: &pr::SupersedeReport) {
    for number in &report.closed {
        eprintln!("deps-cli: closed superseded request {number}");
    }
    match report.coverage {
        pr::SweepCoverage::Complete => {}
        pr::SweepCoverage::ListingFull => eprintln!(
            "deps-cli: notice: the listing of open requests was full, so older superseded \
             requests may remain open"
        ),
        pr::SweepCoverage::CandidateCapReached => eprintln!(
            "deps-cli: notice: more open requests matched than were read in one run, so newer \
             superseded requests may remain open"
        ),
    }
    for failure in &report.failures {
        eprintln!("deps-cli: warning: closing superseded requests: {failure}");
    }
}

/// Runs `future` as `phase` under `signals`; without a listener it just runs.
async fn in_phase<T>(
    signals: Option<&mut pr::PrSignals>,
    phase: pr::PrPhase,
    future: impl std::future::Future<Output = T>,
) -> Result<T, pr::PrError> {
    match signals {
        Some(signals) => signals.guard(phase, future).await,
        None => Ok(future.await),
    }
}

fn fail(message: &impl std::fmt::Display) -> ExitCode {
    eprintln!("deps-cli: error: {message}");
    ExitCode::from(2)
}

/// What the publish phase has to do after the update.
enum Publish<'a> {
    /// `--open-pr` was not given.
    NotRequested,
    /// `--open-pr` was given but the plan proposes no change.
    NoUpdates,
    /// The remote already has the branch for this update set.
    AlreadyProposed(pr::BranchName),
    /// The update was written and may be committed on this branch.
    Propose {
        repo: &'a pr::RepoContext,
        branch: pr::FreeBranch,
        marker: pr::RequestMarker,
        ecosystem: Arc<dyn deps_core::Ecosystem>,
    },
}

/// The result of [`run_update`].
struct UpdateOutput<'a> {
    run: update::UpdateRun,
    group: Option<UpdateGroup>,
    publish: Publish<'a>,
    stale_locks: std::collections::HashSet<deps_core::ExternalLock>,
}

/// Warns when default mode wrote `latest` versions that were never checked against OSV.dev.
fn warn_if_latest_unchecked(
    args: &UpdateArgs,
    analysis: &deps_cli::analyze::ManifestAnalysis,
    plan: &update::UpdatePlan,
    offline: bool,
    display_path: &Path,
) {
    // Issue #1517 critique S3: `analysis.latest_status.is_none()` means the OSV latest-check
    // did not run at all for this manifest — a *deliberate* offline/disabled skip (see
    // `analyze_manifest`'s `run_latest_check` gate), not a transient per-dependency failure
    // (those still fail closed via `has_unverified_latest_check`/`collect_update_candidates`'s
    // own gate above and below). `latest_verdict` degrades that to `NotApplicable`, so default
    // mode still writes the cached `latest` — silently, unless warned here. `--security-only`
    // never reads a cached `latest` at all (its fix targets come from advisories), so this
    // warning is default-mode only.
    if !args.security_only
        && analysis.latest_status.is_none()
        && plan
            .items
            .iter()
            .any(|item| matches!(item.outcome, update::Outcome::Applied { .. }))
    {
        let reason = if offline {
            "network.offline is set"
        } else {
            "diagnostics.vulnerabilities_enabled is disabled"
        };
        eprintln!(
            "deps-cli: warning: the latest version(s) applied to {} were not checked against \
             OSV.dev ({reason}); this update proceeded on unverified data",
            display_path.display()
        );
    }
}

/// Derives the update branch and checks it against the repository (spec 104 FR-004 to FR-006).
async fn decide_publish<'a>(
    repo: Option<&'a pr::RepoContext>,
    ecosystem: deps_core::EcosystemId,
    plan: &update::UpdatePlan,
    ecosystem_impl: &Arc<dyn deps_core::Ecosystem>,
    security_only: bool,
    group: Option<&UpdateGroup>,
) -> Result<Publish<'a>, String> {
    let Some(repo) = repo else {
        return Ok(Publish::NotRequested);
    };
    let formatter = ecosystem_impl.formatter();
    let Some(branch) = pr::branch_for(repo, ecosystem, plan, formatter, group) else {
        return Ok(Publish::NoUpdates);
    };
    match pr::check_branch(repo, branch)
        .await
        .map_err(|error| error.to_string())?
    {
        pr::BranchCheck::Free(branch) => Ok(Publish::Propose {
            repo,
            branch,
            marker: pr::RequestMarker::new(
                repo,
                ecosystem,
                pr::RunMode::from_security_only(security_only),
                plan,
                formatter,
                group,
            ),
            ecosystem: Arc::clone(ecosystem_impl),
        }),
        pr::BranchCheck::AlreadyProposed(branch) => Ok(Publish::AlreadyProposed(branch)),
    }
}

/// Reads the update target without following a symlink, within the manifest size cap.
fn read_update_manifest(manifest: &walk::DiscoveredManifest) -> Result<String, String> {
    match deps_core::fs_probe::read_to_string_capped_no_follow(
        &manifest.path,
        MAX_MANIFEST_FILE_SIZE,
    ) {
        Ok(Some(content)) => Ok(content),
        Ok(None) => Err(format!(
            "{} exceeds the manifest size cap",
            manifest.display_path.display()
        )),
        // The no-follow read's own error already names a symlink refusal; propagate its `Display`.
        Err(error) => Err(format!(
            "could not read {}: {error}",
            manifest.display_path.display()
        )),
    }
}

/// What one planning pass of `update` reads.
#[derive(Clone, Copy)]
struct PlanInputs<'a> {
    args: &'a UpdateArgs,
    ecosystem: &'a Arc<dyn deps_core::Ecosystem>,
    analysis: &'a deps_cli::analyze::ManifestAnalysis,
    content: &'a str,
    ctx: &'a CheckContext,
    ignore_rules: &'a IgnoreRules,
    group: Option<&'a UpdateGroup>,
}

/// Plans, then dedups and demotes, leaving `Applied` exactly what would be written.
async fn plan_once(inputs: PlanInputs<'_>) -> update::UpdatePlan {
    let PlanInputs {
        args,
        ecosystem,
        analysis,
        content,
        ctx,
        ignore_rules,
        group,
    } = inputs;
    let mut plan = if args.security_only {
        update::security::plan_security_updates(
            analysis,
            ecosystem.as_ref(),
            &ctx.osv,
            &args.package,
            ignore_rules,
            ctx.policy.freshness.to_freshness(),
            ctx.policy.cache.fetch_timeout,
        )
        .await
    } else {
        // Spec 076 FR-024/T004: production `ManifestReparse`, driving the fallback-edit guard's
        // re-parse through the same resolved ecosystem/URI this analysis already used.
        let reparse = deps_core::edit::EcosystemReparse {
            ecosystem,
            uri: &analysis.uri,
        };
        update::plan_updates(
            analysis,
            content,
            &reparse,
            &args.package,
            ignore_rules,
            ctx.policy.freshness.to_freshness(),
            // Fix-cycle item 9/security L3: reuses the SAME `now` `analyze_manifest`'s own
            // fallback-OSV-round gate evaluated against — never a second, independent
            // `PublishTime::now()` call that backward clock skew could desync from it.
            analysis.now,
        )
    };
    // M2: must run before the plan is reported/rendered — `plan_security_updates` does not
    // dedup its own `Applied` items, so this demotes any edit that would be dropped by
    // `apply_plan`'s own dedup pass to `Skipped(OverlapsAnotherEdit)` first, so a reported
    // `applied` outcome always matches what actually gets written.
    update::dedup_applied_items(&mut plan.items);
    // Spec 104 FR-017: demote after dedup and before anything is written or branched on.
    if let Some(group) = group {
        update::group::demote_outside_group(&mut plan.items, group, ecosystem.formatter());
    }
    if let Some(only) = args.only {
        update::scope::demote_outside_scope(&mut plan.items, only.scope());
    }
    plan
}

/// The versions the `Applied` items of `items` would write.
fn write_targets(
    items: &[update::PlannedUpdateItem],
    manifest: &dyn deps_core::ParsedManifest,
) -> ProbeTargets {
    let formatter = manifest.formatter();
    let dependencies = manifest.dependencies();
    let mut targets = ProbeTargets::default();
    for item in items {
        let update::Outcome::Applied { edit, target } = &item.outcome else {
            continue;
        };
        let Some(dep) = dependencies.iter().find(|dep| {
            dep.version_range()
                .is_some_and(|range| range.start == edit.range.start)
        }) else {
            continue;
        };
        targets.insert(ProbeTarget {
            package: formatter.normalize_package_name(dep.name()),
            name_range: dep.name_range(),
            version: target.clone(),
        });
    }
    targets
}

/// [`plan_once`], planned a second time when probing the exact write targets proved one of them
/// unusable (#2422). The second pass probes nothing.
async fn plan_with_target_probes(
    inputs: PlanInputs<'_>,
    display_path: &Path,
) -> update::UpdatePlan {
    let plan = plan_once(inputs).await;
    let manifest = inputs.analysis.parse_result.as_ref();
    let targets = write_targets(&plan.items, manifest);
    if targets.is_empty() {
        return plan;
    }
    let report =
        deps_engine::probe::run_target_probes(manifest, &targets, inputs.ctx.policy.network.mode())
            .await;
    if report.unanswered() > 0 {
        let names: std::collections::BTreeSet<String> = plan
            .items
            .iter()
            .filter(|item| matches!(item.outcome, update::Outcome::Applied { .. }))
            .map(|item| item.name.escape_default().to_string())
            .collect();
        eprintln!(
            "deps-cli: warning: {} called-path check(s) in {} went unanswered (rate budget or API \
             error), so a target may be written unchecked among: {}; set GITHUB_TOKEN",
            report.unanswered(),
            display_path.display(),
            Vec::from_iter(names).join(", ")
        );
    }
    match report.effect {
        ProbeEffect::Republish => plan_once(inputs).await,
        ProbeEffect::Unchanged | ProbeEffect::Reparse => plan,
    }
}

/// Walks (single-path routing, FR-002), analyzes, plans, and applies one `update` run.
///
/// `ignore_config` is `Some(rules)` only when an explicit `--config` supplied `[update].ignore`
/// rules (FR-007) — `None` means no rules were loaded at all, resolving to
/// [`IgnoreRules::empty`] once the manifest's ecosystem (and therefore its
/// `normalize_package_name`) is known.
///
/// `group_rule` is the `--group` selection; `repo` is `Some` under `--open-pr`, which checks that a
/// vendored Go tree is tracked before analysis, derives the update branch after planning and runs
/// as a dry run when that branch is already on the remote.
async fn run_update<'a>(
    args: &UpdateArgs,
    policy: PolicyConfig,
    ignore_config: Option<Vec<config::IgnoreRule>>,
    group_rule: Option<(config::GroupName, config::GroupRule)>,
    osv_endpoint: &OsvEndpoint,
    repo: Option<&'a pr::RepoContext>,
) -> Result<UpdateOutput<'a>, String> {
    let handles = build_runtime_handles(&policy, &ProcessEnv, osv_endpoint);
    let outcome =
        plan_and_apply_update(args, policy, ignore_config, group_rule, &handles, repo).await;
    flush_disk_cache(&handles.cache).await;
    outcome
}

/// The body of [`run_update`], whose early returns leave the flush to the caller.
async fn plan_and_apply_update<'a>(
    args: &UpdateArgs,
    policy: PolicyConfig,
    ignore_config: Option<Vec<config::IgnoreRule>>,
    group_rule: Option<(config::GroupName, config::GroupRule)>,
    handles: &RuntimeHandles,
    repo: Option<&'a pr::RepoContext>,
) -> Result<UpdateOutput<'a>, String> {
    let _egress_notice = EgressNoticeOnExit(Arc::clone(handles.cache.registry_policy()));

    let walk_outcome = walk::walk(
        std::slice::from_ref(&args.manifest),
        &handles.ecosystem_registry,
        walk::GitignorePolicy::Ignore,
        walk::SymlinkPolicy::Skip,
    );
    if walk_outcome.manifests().len() != 1
        || !walk_outcome.unrecognized_explicit_paths().is_empty()
        || !walk_outcome.broken_manifest_symlinks().is_empty()
        || !walk_outcome.ignored_manifests().is_empty()
        || !walk_outcome.walk_errors().is_empty()
    {
        return Err(format!(
            "{} is not a single recognized manifest",
            args.manifest.display()
        ));
    }
    let Some(manifest) = walk_outcome.manifests().first() else {
        return Err(format!(
            "{} is not a single recognized manifest",
            args.manifest.display()
        ));
    };

    let ecosystem_id = manifest.ecosystem.ecosystem_id();
    if let Some(repo) = repo
        && ecosystem_id == deps_core::EcosystemId::Go
        && let Some(vendor) = vendored_go_tree(&manifest.path)
    {
        pr::require_tracked_tree(repo, &vendor)
            .await
            .map_err(|error| error.to_string())?;
    }

    // N1 (critic re-review): spec §8's Never clause forbids reading manifest content before
    // FR-017's symlink refusal passes — `write_atomic`'s own refusal only fires at write time,
    // which left a symlinked manifest argument fully read, parsed, and its dependency names
    // sent to the registry/OSV before the existing write-time check ever ran (US-006's
    // *observable* contract — nothing gets written — still held, but the spec's stricter
    // read-time boundary did not). `manifest.path` is the encountered, unresolved argument
    // path for an explicit single-file root (`walk_with_limit`'s `root.is_file()` branch calls
    // `route_file(&absolute_root, &absolute_root, ...)` — `std::path::absolute` never resolves
    // symlinks), so this read and `write_atomic`'s later write both operate on the same path.
    //
    // Code review finding 2: a separate `symlink_metadata` check followed by a plain,
    // symlink-following read left a check-then-open TOCTOU gap of its own. Closed by
    // `read_to_string_capped_no_follow`, which passes `O_NOFOLLOW` to the single `open(2)`
    // call itself on Linux/macOS, and `FILE_FLAG_OPEN_REPARSE_POINT` plus a handle check on
    // Windows — see that function's doc for the narrower fallback on other platforms.
    let content = read_update_manifest(manifest)?;

    let ctx = CheckContext {
        cache: Arc::clone(&handles.cache),
        osv: Arc::clone(&handles.osv),
        deps_dev: Arc::clone(&handles.deps_dev),
        lockfile_cache: Arc::clone(&handles.lockfile_cache),
        advisory_exemptions: Arc::new(deps_core::lsp_helpers::exemption::OperatorExemptions::none()),
        policy,
    };

    // Code review finding 6: `update` never reads `ManifestAnalysis::licenses` in either mode,
    // and its default mode never reads `vulnerabilities` either — declaring the narrower scope
    // here (vs. `check`'s `AnalysisScope::all()`) skips a wasted network round trip per
    // dependency (license prefetch) and, for the common default-mode case, the OSV scan too.
    let scope = if args.security_only {
        deps_cli::analyze::AnalysisScope::vulnerabilities_only()
    } else {
        deps_cli::analyze::AnalysisScope::update_default()
    };
    let analysis = analyze_manifest(
        &manifest.ecosystem,
        &manifest.uri_path,
        &content,
        &ctx,
        scope,
    )
    .await
    .map_err(|error| error.to_string())?;
    // S2 (critic finding): a total registry outage must not silently yield an empty plan and
    // exit 0 — spec §5's exit table lists "registry unreachable" under exit 2, and `check`
    // already honors this same signal (see `run_check`). Aborts before planning/writing
    // rather than proceeding on partial registry data, since an "up to date" verdict built
    // from an incomplete fetch is actively misleading, not merely incomplete. Deliberately
    // does not also gate on `analysis.license_fetch_incomplete`: unlike `check`, `update`'s
    // planners never read license data at all, so that signal has no bearing on plan
    // correctness here.
    if analysis.registry_unreachable {
        return Err(format!(
            "a registry required to classify {} was unreachable; the plan would be based on \
             incomplete data",
            manifest.display_path.display()
        ));
    }
    let formatter = manifest.ecosystem.formatter();
    let ignore_rules = match ignore_config {
        Some(rules) => IgnoreRules::new(rules, formatter),
        None => IgnoreRules::empty(),
    };
    // Issue #1517: an unverified (never checked, timed out, or failed) OSV latest-check for
    // an outdated dependency must abort the whole run the same way a registry outage does —
    // silently omitting just that dependency from the plan could look like "nothing to do"
    // when the truth is "this could not be confirmed safe to write." Critique S4: scoped to
    // default mode only, and to dependencies actually in scope for this run's plan
    // (`--package`/`[update].ignore`) — `--security-only` never reads the default-mode plan
    // this check exists to protect, and an unrelated, unrequested dependency's transient OSV
    // timeout must not block it from applying fixes it already independently verified.
    if !args.security_only && analysis.has_unverified_latest_check(&args.package, &ignore_rules) {
        return Err(format!(
            "the OSV.dev latest-version check for one or more dependencies in {} could not be \
             completed (timeout or query failure); the plan would be based on unverified data",
            manifest.display_path.display()
        ));
    }

    let group = group_rule.map(|(name, rule)| UpdateGroup::new(name, rule, formatter));
    let inputs = PlanInputs {
        args,
        ecosystem: &manifest.ecosystem,
        analysis: &analysis,
        content: &content,
        ctx: &ctx,
        ignore_rules: &ignore_rules,
        group: group.as_ref(),
    };
    let plan = plan_with_target_probes(inputs, &manifest.display_path).await;
    let publish = decide_publish(
        repo,
        ecosystem_id,
        &plan,
        &manifest.ecosystem,
        args.security_only,
        group.as_ref(),
    )
    .await?;
    let dry_run =
        format::DryRun::from_flag(args.dry_run || matches!(publish, Publish::AlreadyProposed(_)));

    warn_if_latest_unchecked(
        args,
        &analysis,
        &plan,
        ctx.policy.network.offline,
        &manifest.display_path,
    );

    update::apply_plan(&plan, &manifest.path, &content, dry_run)
        .map_err(|error| error.to_string())?;
    let stale_locks = update::stale_external_locks(&plan, analysis.parse_result.as_ref());
    for lock in &stale_locks {
        let tense = match dry_run {
            format::DryRun::Yes => "would leave",
            format::DryRun::No => "left",
        };
        eprintln!(
            "deps-cli: warning: {}: the update {tense} `{}` stale; run `{}` before the next \
             workflow run",
            manifest.display_path.display(),
            lock.path(),
            lock.relock_command()
        );
    }

    let gate = deps_cli::update::regen::RegenerationGate::new(
        args.lockfile,
        dry_run,
        ctx.policy.network.mode(),
    );
    let target = deps_cli::update::regen::ManifestTarget {
        ecosystem: &manifest.ecosystem,
        manifest_path: &manifest.path,
        display_path: &manifest.display_path,
        uri: &analysis.uri,
        original: deps_cli::update::regen::OriginalManifest::new(&content),
    };
    let run = regenerate(plan, &target, gate, repo.map(pr::RepoContext::root)).await;
    Ok(UpdateOutput {
        run,
        group,
        publish,
        stale_locks,
    })
}

/// The `vendor` directory beside a Go manifest, when the module vendors its dependencies.
fn vendored_go_tree(manifest: &Path) -> Option<PathBuf> {
    let vendor = manifest.parent()?.join("vendor");
    vendor.join("modules.txt").is_file().then_some(vendor)
}

/// Regenerates the lock file; under `--open-pr` (`repo_root` is set) the caller's `PrSignals`
/// owns the only signal listener (spec 104 FR-012), so the regeneration installs none and may
/// write only inside the work tree.
async fn regenerate(
    plan: update::UpdatePlan,
    target: &deps_cli::update::regen::ManifestTarget<'_>,
    gate: deps_cli::update::regen::RegenerationGate,
    repo_root: Option<&Path>,
) -> update::UpdateRun {
    match repo_root {
        Some(root) => {
            deps_cli::update::regen::regenerate_lockfile_unlistened(plan, target, gate, root).await
        }
        None => deps_cli::update::regen::regenerate_lockfile(plan, target, gate).await,
    }
}

#[cfg(test)]
mod runtime_handles_tests {
    use super::*;
    use deps_core::net_policy::MapEnv;
    use deps_core::policy_config::CachePersistence;

    /// `cache.enabled = false` reaches the shared cache, whatever the persistence setting.
    #[tokio::test]
    async fn cache_enabled_setting_reaches_the_http_cache() {
        for (enabled, expected) in [(false, CacheMode::Disabled), (true, CacheMode::Enabled)] {
            let mut policy = PolicyConfig::default();
            policy.cache.enabled = enabled;
            policy.cache.persistence = CachePersistence::Disk;

            let handles = build_runtime_handles(&policy, &MapEnv::new(), &OsvEndpoint::Public);

            assert_eq!(handles.cache.cache_mode(), expected);
        }
    }
}

#[cfg(test)]
mod startup_warnings_tests {
    use super::startup_warnings;
    use deps_core::net_policy::{
        MapEnv, PRIVATE_REGISTRY_HOSTS_ENV, RegistryEnvironment, SystemProxy,
        WORKSPACE_REGISTRY_PROXY_ENV,
    };
    use deps_core::policy_config::{PolicyConfig, RegistriesConfig, WorkspaceRegistriesSetting};

    fn proxied() -> MapEnv {
        MapEnv::new().with_proxy(SystemProxy::for_test(Some("http://proxy.corp:3128"), None))
    }

    fn warnings(policy: &PolicyConfig, source: &MapEnv) -> Vec<String> {
        startup_warnings(policy, &RegistryEnvironment::read(source))
    }

    #[test]
    fn system_proxy_alone_is_not_a_startup_warning() {
        assert!(warnings(&PolicyConfig::default(), &proxied()).is_empty());
    }

    #[test]
    fn opt_in_or_missing_proxy_is_silent() {
        let opted_in = proxied().with_var(WORKSPACE_REGISTRY_PROXY_ENV, "proxy");
        assert!(warnings(&PolicyConfig::default(), &opted_in).is_empty());
        assert!(warnings(&PolicyConfig::default(), &MapEnv::new()).is_empty());
    }

    #[test]
    fn allowlist_wiring_reaches_the_effect_message() {
        let policy = PolicyConfig {
            registries: RegistriesConfig::new()
                .with_workspace_registries(WorkspaceRegistriesSetting::All),
            ..PolicyConfig::default()
        };
        let ineffective = warnings(&policy, &MapEnv::new());
        assert!(
            ineffective
                .iter()
                .any(|w| w.contains(PRIVATE_REGISTRY_HOSTS_ENV))
        );
        let listed = MapEnv::new().with_var(PRIVATE_REGISTRY_HOSTS_ENV, "10.0.0.0/8");
        assert!(warnings(&policy, &listed).is_empty());
    }
}

#[cfg(test)]
mod sanitizing_field_format_tests {
    use super::sanitizing_field_format;
    use std::io;
    use std::sync::{Arc, Mutex};

    #[derive(Clone)]
    struct BufWriter(Arc<Mutex<Vec<u8>>>);

    impl io::Write for BufWriter {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(data);
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for BufWriter {
        type Writer = Self;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    /// Installs a scoped subscriber using the real `sanitizing_field_format()`, runs `f`, and
    /// returns everything written to its buffer as a `String`.
    fn capture(f: impl FnOnce()) -> String {
        let buf = Arc::new(Mutex::new(Vec::<u8>::new()));
        let subscriber = tracing_subscriber::fmt()
            .with_writer(BufWriter(Arc::clone(&buf)))
            .with_ansi(false)
            .without_time()
            .with_target(false)
            .with_level(false)
            .fmt_fields(sanitizing_field_format())
            .finish();

        let guard = tracing::subscriber::set_default(subscriber);
        f();
        drop(guard);

        let captured = buf.lock().unwrap().clone();
        String::from_utf8(captured).expect("log output is valid utf8")
    }

    /// #1505: a `%`-sigil field and the message text itself must both be swept of
    /// control/invisible characters (`\n`, `\r`, ESC, U+2028), collapsing to a single line.
    #[test]
    fn sanitizes_percent_field_and_message_control_chars() {
        let payload = "evil\r\x1b[31mred\u{2028}line";

        let log = capture(|| {
            tracing::warn!(field = %payload, "message with \nnewline");
        });

        assert_eq!(
            log.lines().count(),
            1,
            "a crafted field/message must not forge an extra log line: {log:?}"
        );
        assert!(!log.contains('\r'), "raw CR must not survive: {log:?}");
        assert!(!log.contains('\x1b'), "raw ESC must not survive: {log:?}");
        assert!(
            !log.contains('\u{2028}'),
            "raw line separator must not survive: {log:?}"
        );
    }

    /// #1505 critic S1 regression: `tracing-log`'s `LogTracer` bridge (installed by `.init()`
    /// in `main()`) attaches `log.*` metadata fields to every `log`-crate event. These must
    /// be skipped entirely, not merely sanitized, or every bridged event (e.g. from
    /// `reqwest`) leaks the build machine's absolute source path via `log.file`.
    #[test]
    fn skips_log_crate_bridge_fields() {
        let log = capture(|| {
            tracing::warn!(
                log.file = "/home/builder/.cargo/registry/src/foo/connect.rs",
                log.line = 929,
                log.module_path = "reqwest::connect",
                log.target = "reqwest::connect",
                "bridged log-crate event"
            );
        });

        assert!(
            !log.contains("log.file"),
            "log.* bridge fields must be skipped, not rendered: {log:?}"
        );
        assert!(
            !log.contains(".cargo/registry"),
            "the build machine's absolute path must not leak: {log:?}"
        );
        assert!(
            log.contains("bridged log-crate event"),
            "the event's own message must still render: {log:?}"
        );
    }

    /// #1505: a span's own fields are rendered through the same `FormatFields` when the span
    /// context is printed alongside an event inside it, so they must be sanitized too.
    #[test]
    fn sanitizes_span_field_control_chars() {
        let log = capture(|| {
            let span = tracing::info_span!("crafted-span", value = %"evil\nvalue");
            let _enter = span.enter();
            tracing::warn!("event inside span");
        });

        assert_eq!(
            log.lines().count(),
            1,
            "a crafted span field must not forge an extra log line: {log:?}"
        );
    }
}

#[cfg(all(test, feature = "github-actions"))]
mod target_probe_replan_tests {
    use super::*;

    const ADVISORY: &str = "GHSA-2222-2222-2222";

    fn sha(c: char) -> String {
        c.to_string().repeat(40)
    }

    /// The security plan of a workflow calling `old.yml` at `uses_ref`, where the latest
    /// release has the file and the fix target `v2.0.0` does not (#2422).
    #[expect(clippy::unwrap_used, reason = "test fixture")]
    async fn plan_for(uses_ref: &str) -> update::UpdatePlan {
        let mut github = mockito::Server::new_async().await;
        let tags: Vec<String> = [("v1.0.0", 'a'), ("v2.0.0", 'b'), ("v3.0.0", 'c')]
            .iter()
            .map(|(name, c)| {
                // The commit URL confirms the repository's canonical name for the OSV check.
                format!(
                    r#"{{"name":"{name}","commit":{{"sha":"{0}","url":"https://api.github.com/repos/actions/checkout/commits/{0}"}}}}"#,
                    sha(*c)
                )
            })
            .collect();
        let _tags = github
            .mock("GET", "/repos/actions/checkout/tags")
            .match_query(mockito::Matcher::Any)
            .with_body(format!("[{}]", tags.join(",")))
            .create_async()
            .await;
        let mut contents = Vec::new();
        for (git_ref, status) in [("v3.0.0", 200), ("v2.0.0", 404)] {
            contents.push(
                github
                    .mock(
                        "GET",
                        "/repos/actions/checkout/contents/.github/workflows/old.yml",
                    )
                    .match_query(mockito::Matcher::UrlEncoded("ref".into(), git_ref.into()))
                    .with_status(status)
                    .with_body("{}")
                    .expect(1)
                    .create_async()
                    .await,
            );
        }
        let mut osv = mockito::Server::new_async().await;
        let _batch = osv
            .mock("POST", "/v1/querybatch")
            .with_body(format!(
                r#"{{"results":[{{"vulns":[{{"id":"{ADVISORY}","modified":"2023-01-01T00:00:00Z"}}]}}]}}"#
            ))
            .expect_at_least(1)
            .create_async()
            .await;
        let _record = osv
            .mock("GET", format!("/v1/vulns/{ADVISORY}").as_str())
            .with_body(format!(
                r#"{{"id":"{ADVISORY}","modified":"2023-01-01T00:00:00Z","summary":"s",
                "affected":[{{"package":{{"name":"actions/checkout","ecosystem":"GitHub Actions"}},
                "ranges":[{{"type":"SEMVER","events":[{{"introduced":"1.0.0"}},{{"fixed":"2.0.0"}}]}}]}}]}}"#
            ))
            .create_async()
            .await;

        let dir = tempfile::tempdir().unwrap();
        let workflows = dir.path().join(".github/workflows");
        std::fs::create_dir_all(&workflows).unwrap();
        let path = workflows.join("ci.yml");
        let content = format!(
            "jobs:\n  b:\n    uses: actions/checkout/.github/workflows/old.yml@{uses_ref}\n"
        );
        std::fs::write(&path, &content).unwrap();

        let cache = Arc::new(HttpCache::new());
        let ctx = CheckContext {
            cache: Arc::clone(&cache),
            osv: Arc::new(OsvClient::for_test(Arc::clone(&cache), osv.url())),
            deps_dev: Arc::new(deps_core::DepsDevClient::new(Arc::clone(&cache))),
            lockfile_cache: Arc::new(deps_core::lockfile::LockFileCache::new()),
            policy: PolicyConfig::default(),
            advisory_exemptions: Arc::new(
                deps_core::lsp_helpers::exemption::OperatorExemptions::none(),
            ),
        };
        let ecosystem: Arc<dyn deps_core::Ecosystem> = Arc::new(
            deps_github_actions::GithubActionsEcosystem::for_test(cache, github.url()),
        );
        let analysis = analyze_manifest(
            &ecosystem,
            &path,
            &content,
            &ctx,
            deps_cli::analyze::AnalysisScope::vulnerabilities_only(),
        )
        .await
        .unwrap();
        let cli = Cli::try_parse_from(["deps-cli", "update", "--security-only", "ci.yml"]).unwrap();
        let Command::Update(args) = cli.command else {
            panic!("an update command");
        };
        let ignore_rules = IgnoreRules::empty();

        let plan = plan_with_target_probes(
            PlanInputs {
                args: &args,
                ecosystem: &ecosystem,
                analysis: &analysis,
                content: &content,
                ctx: &ctx,
                ignore_rules: &ignore_rules,
                group: None,
            },
            &path,
        )
        .await;

        for mock in contents {
            mock.assert_async().await;
        }
        plan
    }

    #[tokio::test]
    async fn an_absent_write_target_is_replanned_as_withheld() {
        let sha_pin = format!("{} # v1.0.0", sha('a'));
        for uses_ref in ["v1.0.0", sha_pin.as_str()] {
            let plan = plan_for(uses_ref).await;

            let [item] = plan.items.as_slice() else {
                panic!("one item expected: {:#?}", plan.items);
            };
            std::assert_matches!(
                &item.outcome,
                update::Outcome::Skipped {
                    reason: update::SkipReason::NotSafelyEditable(
                        crate::update::NotEditable::CalledPathMissing
                    ),
                    ..
                },
                "{uses_ref}"
            );
        }
    }
}

#[cfg(all(test, feature = "github-actions"))]
mod write_targets_tests {
    use super::*;
    use deps_core::ConcreteVersion;

    fn item(outcome: update::Outcome) -> update::PlannedUpdateItem {
        update::PlannedUpdateItem::new(
            "actions/checkout".to_string(),
            update::CurrentVersion::Unknown,
            outcome,
            Vec::new(),
            update::IgnoreRuleOverride::NotOverridden,
            None,
            None,
        )
    }

    /// Only an item still `Applied` after dedup and demotion is probed (#2422).
    #[tokio::test]
    async fn only_applied_items_become_probe_targets() {
        let handles = build_runtime_handles(
            &PolicyConfig::default(),
            &deps_core::net_policy::MapEnv::new(),
            &OsvEndpoint::Public,
        );
        let path = std::env::temp_dir().join(".github/workflows/ci.yml");
        let ecosystem = handles
            .ecosystem_registry
            .for_uri(&url::Url::from_file_path(&path).unwrap())
            .unwrap();
        let content =
            "jobs:\n  a:\n    uses: actions/checkout@v1\n  b:\n    uses: actions/checkout@v1\n";
        let manifest = deps_core::parse_manifest_blocking(
            &ecosystem,
            content,
            &url::Url::from_file_path(&path).unwrap(),
        )
        .await
        .unwrap();
        let [first, second] = manifest.dependencies()[..] else {
            panic!("two dependencies expected");
        };
        let version = ConcreteVersion::new("v2.0.0");
        let items = [
            item(update::Outcome::Applied {
                edit: deps_core::edit::ManifestEdit {
                    range: first.version_range().unwrap(),
                    new_text: "v2".to_string(),
                },
                target: version.clone(),
            }),
            item(update::Outcome::Skipped {
                reason: update::SkipReason::OutsideScope,
                target: Some(version),
            }),
        ];

        let targets = write_targets(&items, manifest.as_ref());

        let package = manifest.formatter().normalize_package_name(first.name());
        assert_eq!(
            targets
                .for_dependency(&package, &first.name_range())
                .count(),
            1
        );
        assert_eq!(
            targets
                .for_dependency(&package, &second.name_range())
                .count(),
            0
        );
    }
}
