//! Process-level handles every adapter builds once from its policy: the HTTP cache, the OSV and
//! deps.dev clients, the lock-file cache and the ecosystem registry.
//!
//! Nothing here prints: problems are returned as [`StartupWarning`]s so each adapter routes
//! them to its own diagnostic channel.

use crate::report::CheckContext;
use deps_core::cache::{CacheMode, PersistenceTarget};
use deps_core::lsp_helpers::exemption::OperatorExemptions;
use deps_core::net_policy::{EnvSource, RegistryAccessPolicy, RegistryEnvironment};
use deps_core::operator_routing::OperatorRoutes;
use deps_core::osv::{OsvClient, OsvEndpoint};
use deps_core::policy_config::{PolicyConfig, WorkspaceRegistriesEffect};
use deps_core::{DepsDevClient, EcosystemRegistry, HttpCache, NetworkMode};
use deps_engine::setup::{EcosystemRuntime, register_ecosystems};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

/// A setting that does not do what it says, to be reported to the operator.
///
/// # Examples
///
/// ```
/// use deps_cli::runtime::build_runtime_handles;
/// use deps_core::net_policy::MapEnv;
/// use deps_core::operator_routing::OperatorRoutes;
/// use deps_core::osv::OsvEndpoint;
/// use deps_core::policy_config::PolicyConfig;
///
/// let (_handles, warnings) = build_runtime_handles(
///     &PolicyConfig::default(),
///     &MapEnv::default(),
///     OperatorRoutes::default(),
///     &OsvEndpoint::Public,
/// );
/// assert!(warnings.is_empty());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartupWarning(String);

impl std::fmt::Display for StartupWarning {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// The `tracing` field formatter every adapter installs.
///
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
/// Exercised by this module's own tests (critic S2) rather than
/// `deps_core::test_util::capture_tracing_output_at`, which installs its own formatter and so
/// can't observe this one.
///
/// # Examples
///
/// ```
/// tracing_subscriber::fmt()
///     .fmt_fields(deps_cli::runtime::sanitizing_field_format())
///     .with_writer(std::io::stderr)
///     .try_init()
///     .ok();
/// ```
pub fn sanitizing_field_format()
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
/// cache, and the ecosystem registry.
pub struct RuntimeHandles {
    osv: Arc<OsvClient>,
    /// Always constructed (spec 074 FR-001) — construction alone makes no network call, so
    /// there is no cost to building this unconditionally.
    deps_dev: Arc<DepsDevClient>,
    lockfile_cache: Arc<deps_core::lockfile::LockFileCache>,
    cache: Arc<HttpCache>,
    ecosystem_registry: EcosystemRegistry,
    /// What `ecosystem_registry` was built from, so a second registry can share it.
    ecosystem_runtime: EcosystemRuntime,
    /// Shared with the parsers in `ecosystem_registry`, which record notices in it.
    operator_routes: OperatorRoutes,
}

impl std::fmt::Debug for RuntimeHandles {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RuntimeHandles").finish_non_exhaustive()
    }
}

/// How long a command waits for queued disk cache writes before it exits.
const PERSISTENCE_FLUSH_DEADLINE: Duration = Duration::from_secs(2);

impl RuntimeHandles {
    /// Every registered ecosystem.
    #[must_use]
    pub const fn ecosystem_registry(&self) -> &EcosystemRegistry {
        &self.ecosystem_registry
    }

    /// A second registry over the same cache and policy, whose parsers move packages to the
    /// indexes the operator's settings name and whose Cargo registries are asked without a
    /// token.
    ///
    /// For lookups by a name someone else than the operator chose, where
    /// [`Self::ecosystem_registry`] sends nothing. Its clients are its own.
    ///
    /// `workspace_root` is the canonical root of the project being answered: a Cargo
    /// configuration file inside it does not count as the operator's own.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::path::Path;
    /// use deps_cli::runtime::build_runtime_handles;
    /// use deps_core::EcosystemId;
    /// use deps_core::net_policy::MapEnv;
    /// use deps_core::operator_routing::OperatorRoutes;
    /// use deps_core::osv::OsvEndpoint;
    /// use deps_core::policy_config::PolicyConfig;
    ///
    /// let (handles, _) = build_runtime_handles(
    ///     &PolicyConfig::default(),
    ///     &MapEnv::default(),
    ///     OperatorRoutes::default(),
    ///     &OsvEndpoint::Public,
    /// );
    /// let operator = handles.operator_index_registry(Path::new("/work/project"));
    /// assert!(operator.get(EcosystemId::Dart).is_some());
    /// ```
    #[must_use]
    pub fn operator_index_registry(&self, workspace_root: &Path) -> EcosystemRegistry {
        let runtime = self
            .ecosystem_runtime
            .clone()
            .with_operator_routing(self.operator_routes.clone().with_index_queries());
        #[cfg(feature = "cargo")]
        let runtime = runtime.with_cargo_registry_credentials(
            deps_engine::setup::RegistryCredentials::Withhold {
                workspace_root: workspace_root.to_path_buf(),
            },
        );
        #[cfg(not(feature = "cargo"))]
        let _ = workspace_root;
        let registry = EcosystemRegistry::new();
        register_ecosystems(&registry, Arc::clone(&self.cache), &runtime);
        registry
    }

    /// The operator's routing settings the parsers judge the public registry by, and the
    /// notices of what they kept from it.
    #[must_use]
    pub const fn operator_routes(&self) -> &OperatorRoutes {
        &self.operator_routes
    }

    /// The shared OSV client.
    #[must_use]
    pub const fn osv(&self) -> &Arc<OsvClient> {
        &self.osv
    }

    /// The shared HTTP cache.
    #[must_use]
    pub const fn cache(&self) -> &Arc<HttpCache> {
        &self.cache
    }

    /// The [`CheckContext`] for these handles. `policy` must be the one they were built from.
    #[must_use]
    pub fn check_context(
        &self,
        policy: PolicyConfig,
        advisory_exemptions: Arc<OperatorExemptions>,
    ) -> CheckContext {
        CheckContext {
            cache: Arc::clone(&self.cache),
            osv: Arc::clone(&self.osv),
            deps_dev: Arc::clone(&self.deps_dev),
            lockfile_cache: Arc::clone(&self.lockfile_cache),
            advisory_exemptions,
            policy,
        }
    }

    /// Writes queued disk cache entries before the runtime goes away; never fails.
    pub async fn flush_disk_cache(&self) {
        let outcome = self
            .cache
            .flush_persistence(PERSISTENCE_FLUSH_DEADLINE)
            .await;
        tracing::debug!(?outcome, "flushed the disk cache");
    }

    /// A guard that prints the run's one-time notices on drop: "system proxy bypassed", if a
    /// request went over a guarded (workspace-declared) transport,
    /// [`deps_core::osv::GoIndexNotice`], and
    /// [`deps_core::operator_routing::OperatorNotice`].
    #[must_use]
    pub fn egress_notice_guard(&self, binary: &'static str) -> EgressNoticeOnExit {
        EgressNoticeOnExit {
            binary,
            policy: Arc::clone(self.cache.registry_policy()),
            osv: Arc::clone(&self.osv),
            operator_routes: self.operator_routes.clone(),
        }
    }
}

/// See [`RuntimeHandles::egress_notice_guard`].
pub struct EgressNoticeOnExit {
    binary: &'static str,
    policy: Arc<RegistryAccessPolicy>,
    osv: Arc<OsvClient>,
    operator_routes: OperatorRoutes,
}

impl std::fmt::Debug for EgressNoticeOnExit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EgressNoticeOnExit")
            .field("binary", &self.binary)
            .finish_non_exhaustive()
    }
}

impl Drop for EgressNoticeOnExit {
    #[expect(
        clippy::print_stderr,
        reason = "the notices both adapters print at exit; stderr is protocol-safe"
    )]
    fn drop(&mut self) {
        if let Some(notice) = self.policy.take_egress_notice() {
            eprintln!("{}: {notice}", self.binary);
        }
        if let Some(notice) = self.osv.take_go_index_notice() {
            eprintln!("{}: warning: {notice}", self.binary);
        }
        for notice in self.operator_routes.take_notices() {
            eprintln!("{}: {notice}", self.binary);
        }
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
    warnings: &mut Vec<StartupWarning>,
) -> EcosystemRuntime {
    let Some(raw) = source.var_os(TEST_NPM_PUBLIC_BASE_ENV) else {
        return runtime;
    };
    match raw.to_str().map(url::Url::parse) {
        Some(Ok(base)) => runtime.with_npm_public_base_for_test(base),
        _ => {
            warnings.push(StartupWarning(format!(
                "ignoring unusable {TEST_NPM_PUBLIC_BASE_ENV}"
            )));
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
fn apply_test_http_mirror(
    cache: &HttpCache,
    source: &impl EnvSource,
    warnings: &mut Vec<StartupWarning>,
) {
    let Some(raw) = source.var_os(TEST_HTTP_MIRROR_ENV) else {
        return;
    };
    match raw
        .to_str()
        .and_then(|raw| url::Url::parse(raw).ok())
        .and_then(deps_core::cache::LoopbackMirror::new)
    {
        Some(mirror) => cache.mirror_requests_for_test(mirror),
        None => warnings.push(StartupWarning(format!(
            "ignoring unusable {TEST_HTTP_MIRROR_ENV}"
        ))),
    }
}

/// Builds the handles for `policy`, reading registry routing from `source`.
///
/// The parsers of the registry judge the public registry by `routes`, the operator's package
/// manager settings: [`process_operator_routes`](deps_engine::routing::process_operator_routes)
/// for this process, [`OperatorRoutes::default`] to judge nothing.
///
/// The warnings are returned in the order they were found; the caller reports them.
///
/// # Examples
///
/// ```no_run
/// use deps_core::policy_config::PolicyConfig;
/// use deps_cli::runtime::build_runtime_handles;
/// use deps_core::net_policy::MapEnv;
/// use deps_core::operator_routing::OperatorRoutes;
/// use deps_core::osv::OsvEndpoint;
///
/// let environment = MapEnv::new();
/// let endpoint = OsvEndpoint::from_env(&environment).unwrap();
/// let (handles, warnings) = build_runtime_handles(
///     &PolicyConfig::default(),
///     &environment,
///     OperatorRoutes::default(),
///     &endpoint,
/// );
/// assert!(warnings.is_empty());
/// let _guard = handles.egress_notice_guard("my-tool");
/// ```
#[must_use]
pub fn build_runtime_handles(
    policy: &PolicyConfig,
    source: &(impl EnvSource + Clone + Send + Sync + 'static),
    routes: OperatorRoutes,
    osv_endpoint: &OsvEndpoint,
) -> (RuntimeHandles, Vec<StartupWarning>) {
    let environment = RegistryEnvironment::read(source);
    #[cfg_attr(
        not(feature = "test-util"),
        expect(unused_mut, reason = "only the test overrides add warnings")
    )]
    let mut warnings: Vec<StartupWarning> = startup_warnings(policy, &environment)
        .into_iter()
        .map(StartupWarning)
        .collect();
    // Shared with `ecosystem_runtime` below (impl-critic #4 follow-up to #1212's S3 fix) so
    // Composer's classification-time `composer.lock` read and this run's own in-use-version
    // resolution hit the same mtime-keyed cache instance, instead of each parsing the lock
    // file independently — the same double-parse `deps-lsp`'s `ServerState` avoids.
    let lockfile_cache = Arc::new(deps_core::lockfile::LockFileCache::new());
    let ecosystem_runtime = EcosystemRuntime::from_policy(policy, &environment)
        .with_lockfile_cache(Arc::clone(&lockfile_cache))
        .with_operator_routing(routes.clone());
    #[cfg(all(feature = "test-util", feature = "npm"))]
    let ecosystem_runtime = with_test_npm_public_base(ecosystem_runtime, source, &mut warnings);
    #[cfg(feature = "swift")]
    ecosystem_runtime.wait_for_scm_to_registry();
    let cache = Arc::new(HttpCache::with_policy(Arc::clone(
        &ecosystem_runtime.policy,
    )));
    #[cfg(feature = "test-util")]
    apply_test_http_mirror(&cache, source, &mut warnings);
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

    let handles = RuntimeHandles {
        osv: Arc::new(OsvClient::with_endpoint(Arc::clone(&cache), osv_endpoint)),
        deps_dev: Arc::new(DepsDevClient::new(Arc::clone(&cache))),
        lockfile_cache,
        cache,
        ecosystem_registry,
        ecosystem_runtime,
        operator_routes: routes,
    };
    (handles, warnings)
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

            let (handles, _) = build_runtime_handles(
                &policy,
                &MapEnv::new(),
                OperatorRoutes::default(),
                &OsvEndpoint::Public,
            );

            assert_eq!(handles.cache().cache_mode(), expected);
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
