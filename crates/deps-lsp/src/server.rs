use crate::config::DepsConfig;
use crate::document::keychain_refresh::{KeychainRefreshLifecycle, KeychainRefreshSubscription};
use crate::document::republish::{self, RepublishLifecycle};
use crate::document::tag_refresh::{TagRefreshLifecycle, TagRefreshSubscriptions};
use crate::document::{
    CLIENT_REFRESH_TIMEOUT, ChangeOutcome, ChangeTaskTriggerGates, ColdStartCleanupLifecycle,
    CommitRefusal, PlannedRevision, ReceivedVersion, RefreshKind, ResolvedVersionMove, ServerState,
    change_task_triggers, handle_document_change_for_open, handle_document_open,
    refresh_with_timeout, reload_resolved_versions, rescan_after_resolved_version_change,
    run_license_prefetch, spawn_cold_start_cleanup, spawn_supervised, tracked_ecosystem,
    trigger_license_prefetch_for_open_documents, trigger_rescan_for_open_documents,
    trigger_typosquat_prefetch_for_open_documents,
};
use crate::file_watcher;
use crate::handlers::code_lens::{UpdateAllInput, UpdateAllPolicy, update_all_edits};
use crate::handlers::{
    code_actions, code_lens, completion, diagnostics, document_link, hover, inlay_hints,
};
use deps_core::DependencySetSource;
use deps_core::edit::UpdateScope;
use deps_core::gradle_layout::GradleSettingsFile;
use deps_core::lsp_helpers::exemption::{
    ExemptionFile, OperatorExemptions, UserConfigLookup, WorkspaceRoots,
};
use deps_core::policy_config::{GossipChecks, OsvChecks, TyposquatChecks};
use deps_engine::classify::resolved::LockfileLoad;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;
use tower_lsp_server::ls_types::{
    CodeActionOptions, CodeActionParams, CodeActionProviderCapability, CodeLens, CodeLensOptions,
    CodeLensParams, CompletionOptions, CompletionOptionsCompletionItem, CompletionParams,
    CompletionResponse, DiagnosticOptions, DiagnosticServerCapabilities,
    DidChangeConfigurationParams, DidChangeTextDocumentParams, DidChangeWatchedFilesParams,
    DidChangeWorkspaceFoldersParams, DidCloseTextDocumentParams, DidOpenTextDocumentParams,
    DocumentChanges, DocumentDiagnosticParams, DocumentDiagnosticReport,
    DocumentDiagnosticReportResult, DocumentLink, DocumentLinkOptions, DocumentLinkParams,
    ExecuteCommandOptions, ExecuteCommandParams, FullDocumentDiagnosticReport, Hover, HoverParams,
    HoverProviderCapability, InitializeParams, InitializeResult, InitializedParams, InlayHint,
    InlayHintParams, MessageType, OneOf, OptionalVersionedTextDocumentIdentifier, Registration,
    RelatedFullDocumentDiagnosticReport, ServerCapabilities, ServerInfo, TextDocumentEdit,
    TextDocumentSyncCapability, TextDocumentSyncKind, TextEdit, Uri, WorkspaceEdit,
    WorkspaceFoldersServerCapabilities, WorkspaceServerCapabilities,
};
use tower_lsp_server::{Client, LanguageServer, jsonrpc::Result};

/// Whether a watched lock file still exists on disk when its change event is handled; a
/// deletion event leaves nothing to locate or parse (#1989).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LockfilePresence {
    Present,
    Absent,
}

impl LockfilePresence {
    /// Absent only when nothing exists at `path`: a lock that cannot be stat'ed or is not a
    /// regular file is still there, so the parse path reports the failure and keeps the
    /// previous in-use versions instead of re-resolving them away.
    fn of(path: &std::path::Path) -> Self {
        match deps_core::fs_probe::metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Self::Absent,
            Ok(_) | Err(_) => Self::Present,
        }
    }

    async fn probe(path: &std::path::Path) -> Self {
        let path = path.to_path_buf();
        // A panicked probe is treated as present: the parse path then reports a reload failure
        // and keeps the previous in-use versions instead of wiping them.
        tokio::task::spawn_blocking(move || Self::of(&path))
            .await
            .unwrap_or(Self::Present)
    }
}

/// LSP command identifiers.
mod commands {
    /// Command to update every outdated dependency in a document, bound to the code
    /// lens produced by `handlers::code_lens`.
    pub(super) const UPDATE_ALL_OUTDATED: &str = crate::handlers::code_lens::COMMAND_ID;
    /// Command to pin every mutable-ref dependency an ecosystem can resolve to a commit
    /// SHA, bound to the bulk "Pin N {noun} to commit SHA" lens (issue #633, generalized
    /// cross-ecosystem in #640). Registered/dispatched unconditionally for every
    /// ecosystem through `Ecosystem::collect_pin_all_to_sha_edits` — its trait default
    /// returns no edits, so the command is simply always a no-op for an ecosystem with
    /// no mutable-ref pin concept, rather than needing its own feature gate.
    pub(super) const PIN_ALL_TO_SHA: &str = deps_core::lsp_helpers::PIN_ALL_TO_SHA_COMMAND_ID;
}

/// The directory a client's workspace folder names, `None` for a URI that is no local file.
fn folder_path(uri: &Uri) -> Option<std::path::PathBuf> {
    crate::lsp_types_interop::from_lsp_uri(uri).and_then(|url| url.to_file_path().ok())
}

/// Every directory the client may treat as a workspace root: `workspaceFolders`, the
/// deprecated `rootUri` / `rootPath`, and the server's own working directory (#1964).
///
/// Folders added after `initialize` are not tracked (spec 101 residual risk); only the login
/// lookup follows them.
fn initialize_workspace_roots(params: &InitializeParams) -> Vec<std::path::PathBuf> {
    initialize_workspace_folders(params)
        .into_iter()
        .chain(std::env::current_dir().ok())
        .collect()
}

/// The directories the client declared: `workspaceFolders` and the deprecated `rootUri` /
/// `rootPath`. Unlike [`initialize_workspace_roots`] it leaves out the server's own working
/// directory, which is not a project the user opened.
fn initialize_workspace_folders(params: &InitializeParams) -> Vec<std::path::PathBuf> {
    #[expect(deprecated, reason = "older clients only send rootUri / rootPath")]
    let (root_uri, root_path) = (params.root_uri.as_ref(), params.root_path.as_ref());
    params
        .workspace_folders
        .iter()
        .flatten()
        .filter_map(|folder| folder_path(&folder.uri))
        .chain(root_uri.and_then(folder_path))
        .chain(root_path.map(std::path::PathBuf::from))
        .collect()
}

/// Loads the operator's advisory exemptions from the user config directory, refusing a file
/// that sits inside one of `roots`. Returns the exemptions to use (none on any failure, so a
/// problem never hides an advisory) and a warning for the user when something was refused.
///
/// `config_dir` is the user config directory (`None` when the platform reports none), injected
/// so tests do not depend on the process environment.
///
/// Blocks on the filesystem; call from `spawn_blocking`.
fn load_operator_exemptions(
    config_dir: Option<deps_core::config_trust::OperatorPath>,
    roots: Vec<std::path::PathBuf>,
) -> (OperatorExemptions, Option<String>) {
    let roots = WorkspaceRoots::new(
        roots,
        deps_core::config_trust::OperatorPath::home().as_ref(),
    );
    let lookup = config_dir.map_or(UserConfigLookup::NoConfigDir, |dir| {
        ExemptionFile::under_config_dir(dir, &roots)
    });
    exemptions_for_lookup(lookup)
}

/// Turns a config-directory lookup into the exemptions to use and the warning to show.
fn exemptions_for_lookup(lookup: UserConfigLookup) -> (OperatorExemptions, Option<String>) {
    let file = match lookup {
        UserConfigLookup::NoConfigDir | UserConfigLookup::Absent => {
            return (OperatorExemptions::none(), None);
        }
        UserConfigLookup::InsideWorkspace { root } => {
            return (
                OperatorExemptions::none(),
                Some(format!(
                    "advisory exemptions ignored: the exemption file is inside the workspace {}; keep it in your user config directory",
                    root.display()
                )),
            );
        }
        UserConfigLookup::Located(file) => file,
    };
    match OperatorExemptions::load(&file) {
        Ok(Some(exemptions)) => {
            tracing::info!(entries = exemptions.len(), "loaded advisory exemptions");
            (exemptions, None)
        }
        Ok(None) => (OperatorExemptions::none(), None),
        Err(error) => (
            OperatorExemptions::none(),
            Some(format!("advisory exemptions ignored: {error}")),
        ),
    }
}

#[cfg(test)]
mod exemption_lookup_tests {
    use super::*;
    use deps_core::config_trust::{EnvPath, OperatorEnvVar, OperatorPath};
    use deps_core::net_policy::MapEnv;

    fn config_dir(path: &std::path::Path) -> OperatorPath {
        let env = MapEnv::new().with_var("XDG_CONFIG_HOME", path.to_str().expect("utf8 path"));
        match OperatorPath::from_env(&env, OperatorEnvVar::XdgConfigHome) {
            EnvPath::Path(p) => p,
            other => panic!("absolute path expected, got {other:?}"),
        }
    }

    fn write_file(config: &std::path::Path, body: &str) {
        let dir = config.join("deps-lsp");
        std::fs::create_dir_all(&dir).expect("create dir");
        std::fs::write(dir.join("advisory-exemptions.toml"), body).expect("write file");
    }

    const VALID: &str = "[[advisory]]\nid = \"GHSA-aaaa-bbbb-cccc\"\nreason = \"accepted\"\n";

    #[test]
    fn absent_file_is_silently_no_exemptions() {
        let (exemptions, warning) = exemptions_for_lookup(UserConfigLookup::Absent);
        assert!(exemptions.is_empty());
        assert_eq!(warning, None);
    }

    #[test]
    fn located_valid_file_is_loaded_without_warning() {
        let home = tempfile::tempdir().expect("home");
        let config = home.path().join("cfg");
        write_file(&config, VALID);
        let lookup =
            ExemptionFile::under_config_dir(config_dir(&config), &WorkspaceRoots::default());

        let (exemptions, warning) = exemptions_for_lookup(lookup);

        assert_eq!(exemptions.len(), 1);
        assert_eq!(warning, None);
    }

    #[test]
    fn malformed_file_fails_closed_with_a_warning() {
        let home = tempfile::tempdir().expect("home");
        let config = home.path().join("cfg");
        write_file(&config, "[[advisory]]\nid = ");
        let lookup =
            ExemptionFile::under_config_dir(config_dir(&config), &WorkspaceRoots::default());

        let (exemptions, warning) = exemptions_for_lookup(lookup);

        assert!(exemptions.is_empty());
        assert!(warning.is_some_and(|w| w.starts_with("advisory exemptions ignored")));
    }

    #[test]
    fn file_inside_the_workspace_is_refused_with_a_warning() {
        let home = tempfile::tempdir().expect("home");
        let workspace = home.path().join("proj");
        let config = workspace.join(".config");
        write_file(&config, VALID);
        let roots = WorkspaceRoots::new([workspace], None);
        let lookup = ExemptionFile::under_config_dir(config_dir(&config), &roots);

        let (exemptions, warning) = exemptions_for_lookup(lookup);

        assert!(exemptions.is_empty());
        assert!(warning.is_some_and(|w| w.contains("inside the workspace")));
    }

    #[cfg(not(windows))]
    mod initialize {
        use super::*;
        use futures::StreamExt as _;
        use tower_lsp_server::ls_types::{InitializeParams, WorkspaceFolder};

        /// Runs `initialize` with `workspace` as the only workspace folder and the exemption
        /// file looked up under `config`; returns the backend's exemption count and the
        /// `window/showMessage` texts the client received.
        async fn initialize_with(
            config: &std::path::Path,
            workspace: &std::path::Path,
        ) -> (usize, Vec<String>) {
            let dir = config_dir(config);
            let (service, mut socket) = tower_lsp_server::LspService::build(move |client| {
                Backend::new(client).with_exemption_config_dir(dir)
            })
            .finish();
            let backend = service.inner();
            let uri: Uri = format!("file://{}", workspace.display())
                .parse()
                .expect("workspace uri");
            backend
                .initialize(InitializeParams {
                    workspace_folders: Some(vec![WorkspaceFolder {
                        uri,
                        name: "ws".to_owned(),
                    }]),
                    ..Default::default()
                })
                .await
                .expect("initialize");

            let mut messages = Vec::new();
            while let Ok(Some(request)) =
                tokio::time::timeout(std::time::Duration::from_millis(200), socket.next()).await
            {
                if request.method() == "window/showMessage"
                    && let Some(params) = request.params()
                    && let Ok(params) = serde_json::from_value::<
                        tower_lsp_server::ls_types::ShowMessageParams,
                    >(params.clone())
                {
                    messages.push(params.message);
                }
            }
            (backend.state.advisory_exemptions().len(), messages)
        }

        #[tokio::test]
        async fn initialize_refuses_an_exemption_file_inside_the_workspace() {
            let home = tempfile::tempdir().expect("home");
            let workspace = home.path().join("proj");
            let config = workspace.join(".config");
            write_file(&config, VALID);

            let (count, messages) = initialize_with(&config, &workspace).await;

            assert_eq!(count, 0);
            assert!(
                messages
                    .iter()
                    .any(|m| m.contains("advisory exemptions ignored")
                        && m.contains("inside the workspace")),
                "messages: {messages:?}"
            );
        }

        #[tokio::test]
        async fn initialize_ignores_a_malformed_exemption_file_with_a_warning() {
            let home = tempfile::tempdir().expect("home");
            let workspace = home.path().join("proj");
            std::fs::create_dir_all(&workspace).expect("workspace");
            let config = home.path().join("cfg");
            write_file(&config, "[[advisory]]\nid = ");

            let (count, messages) = initialize_with(&config, &workspace).await;

            assert_eq!(count, 0);
            assert!(
                messages
                    .iter()
                    .any(|m| m.starts_with("deps-lsp: advisory exemptions ignored")),
                "messages: {messages:?}"
            );
        }

        #[tokio::test]
        async fn initialize_loads_a_valid_exemption_file_outside_the_workspace() {
            let home = tempfile::tempdir().expect("home");
            let workspace = home.path().join("proj");
            std::fs::create_dir_all(&workspace).expect("workspace");
            let config = home.path().join("cfg");
            write_file(&config, VALID);

            let (count, messages) = initialize_with(&config, &workspace).await;

            assert_eq!(count, 1);
            assert!(
                messages.iter().all(|m| !m.contains("advisory exemptions")),
                "messages: {messages:?}"
            );
        }
    }
}

/// Parses a [`DepsConfig`] from a raw JSON settings payload (client
/// `initializationOptions` or `workspace/didChangeConfiguration` settings), warning and
/// returning `None` on any failure rather than silently substituting a default-valued
/// config for the caller to store.
///
/// `DepsConfig` carries `#[serde(deny_unknown_fields)]`, so any key that isn't one of its
/// own top-level fields fails deserialization here rather than being silently ignored —
/// this is what makes the "keep previous configuration" behavior below actually meaningful
/// (issue #227 C2). A weaker "at least one recognized key" check was tried first and
/// rejected: a client that flattens its whole settings tree (e.g. `{"editor": ...,
/// "diagnostics": ..., "python": ...}`) would still pass that check on the one generic key
/// it happens to share with `DepsConfig`, then silently reset every *other* section
/// (`freshness`, `inlay_hints`, ...) to its default — the same silent-wipe bug through a
/// different door. `deny_unknown_fields` closes it structurally: every unrecognized key,
/// anywhere in the payload, is a hard rejection. An empty object `{}` still parses fine —
/// it legitimately means "use every default" for every section.
fn parse_config(value: serde_json::Value) -> Option<DepsConfig> {
    match serde_json::from_value::<DepsConfig>(value) {
        Ok(config) => Some(config),
        Err(e) => {
            tracing::warn!(
                error = %deps_core::redact::sanitize_invisible(&e.to_string()),
                "failed to parse deps-lsp configuration (keeping previous configuration)"
            );
            None
        }
    }
}

/// Builds the `window/showMessage` warning text for a rejected
/// `registries.gitlab_instance_host` value.
///
/// `raw` is redacted via [`deps_core::net_policy::RedactedUrl`] before being interpolated
/// (issue #808): `raw` is exactly the attacker/user-controlled config value
/// `deps_engine::setup::validate_gitlab_instance_host` rejected, which can be credential-shaped (e.g.
/// `user:hunter2@gitlab.corp`) — interpolating it verbatim into a message shown in the
/// editor UI is a second, user-visible sink for the same credential leak #808 closed in the
/// `tracing::warn!`/error-`Display` path, and arguably worse since it isn't just a log line.
/// Extracted as its own pure function so the redaction can be unit-tested without driving a
/// full LSP client transport.
#[cfg(feature = "gitlab-ci")]
fn gitlab_instance_host_invalid_message(
    raw: &str,
    error: &deps_core::net_policy::IndexUrlError,
) -> String {
    let redacted = deps_core::net_policy::RedactedUrl::new(raw);
    format!(
        "deps-lsp: registries.gitlab_instance_host value '{redacted}' is invalid \
         ({error}) and will be ignored — instance-host resolution stays \
         unresolved until this is corrected"
    )
}

/// Validates a newly configured `registries.gitlab_instance_host` value and, when it is
/// rejected, surfaces the rejection to the user via `window/showMessage` rather than only
/// `tracing::warn` (security review, issue #466) — an invalid value silently redirecting
/// `PRIVATE-TOKEN` to `gitlab.com` (or disabling instance-host resolution entirely) with no
/// visible signal was the exact failure mode that review flagged.
///
/// The instance host is re-validated (and logged at `warn`) lazily on every read too, via
/// `deps_gitlab_ci::host::GitlabInstanceHost::get` — this duplicates just the validation
/// call, once per config update, to turn it into a one-time, user-visible notice instead of
/// a read that never surfaces past the log. The validation itself goes through
/// `deps_engine::setup::validate_gitlab_instance_host` rather than naming `deps_gitlab_ci`
/// directly, so this adapter-side notification does not need to depend on the concrete
/// ecosystem crate (`specs/062-cli-check-mode/architecture-decision.md` §3.3).
#[cfg(feature = "gitlab-ci")]
async fn warn_if_gitlab_instance_host_invalid(
    client: &Client,
    raw: &str,
    policy: &deps_core::net_policy::RegistryAccessPolicy,
) {
    if let Err(error) = deps_engine::setup::validate_gitlab_instance_host(raw, policy) {
        client
            .show_message(
                MessageType::WARNING,
                gitlab_instance_host_invalid_message(raw, &error),
            )
            .await;
    }
}

/// How long `shutdown` waits for queued disk cache writes.
const PERSISTENCE_FLUSH_DEADLINE: std::time::Duration = std::time::Duration::from_secs(2);

/// Snapshot of the resolved config values [`Backend::apply_resolved_config`] applies.
///
/// `DepsConfig` has no `Clone`, and `did_change_configuration` moves it into its write
/// guard before the side effects below can run — this struct is the owned, borrow-free
/// value both `initialize` and `did_change_configuration` derive via [`Self::from_config`]
/// before that move, so the ten side-effect steps live in one place instead of two.
struct ConfigSideEffects {
    registries: deps_core::policy_config::RegistryRuntimeSettings,
    native_cooldown: deps_core::policy_config::NativeCooldownMode,
    network: deps_core::NetworkMode,
    cache: deps_core::CacheMode,
    persistence: deps_core::policy_config::CachePersistence,
    cold_start_min_interval: std::time::Duration,
    license_policy: deps_core::LicensePolicy,
    typosquat_checks: TyposquatChecks,
    gossip_checks: GossipChecks,
    freshness: deps_core::FreshnessSettings,
    /// Issue #1517 critique S5: `vulnerabilities_enabled && !offline`, the same effective
    /// condition `document::lifecycle`'s phase-A spawn gate and every renderer's
    /// `with_latest_status` attach already check (critique S3).
    osv_checks: OsvChecks,
    /// `cache.fetch_timeout_secs` / `cache.max_concurrent_fetches`, which also bound Swift's
    /// registry identity lookups.
    #[cfg(feature = "swift")]
    fetch_timeout: deps_core::policy_config::FetchTimeout,
    #[cfg(feature = "swift")]
    max_concurrent_fetches: deps_core::policy_config::FetchConcurrency,
}

impl ConfigSideEffects {
    /// Derives every resolved value [`Backend::apply_resolved_config`] needs from a
    /// [`DepsConfig`], sharing `RegistriesConfig::resolve` (#1058 T009) with
    /// `deps_engine::setup::EcosystemRuntime::from_policy`.
    fn from_config(
        config: &DepsConfig,
        private_registries: &deps_core::net_policy::AllowlistOutcome,
    ) -> Self {
        Self {
            registries: config.policy.registries.resolve(private_registries),
            native_cooldown: config.policy.freshness.honor_native_cooldown,
            network: deps_core::NetworkMode::from_offline_flag(config.policy.network.offline),
            cache: deps_core::CacheMode::from_enabled_flag(config.policy.cache.enabled),
            persistence: config.policy.cache.persistence,
            cold_start_min_interval: std::time::Duration::from_millis(
                config.cold_start.rate_limit_ms,
            ),
            license_policy: config.policy.license_policy.to_policy(),
            typosquat_checks: config.policy.typosquat_checks(),
            gossip_checks: config.policy.gossip_checks(),
            freshness: config.policy.freshness.to_freshness(),
            osv_checks: config.policy.osv_checks(),
            #[cfg(feature = "swift")]
            fetch_timeout: config.policy.cache.fetch_timeout,
            #[cfg(feature = "swift")]
            max_concurrent_fetches: config.policy.cache.max_concurrent_fetches,
        }
    }
}

/// The `tower-lsp-server` [`LanguageServer`] implementation for `deps-lsp`.
///
/// Holds the LSP client handle, per-document [`ServerState`], the live
/// [`DepsConfig`], and the client's negotiated capabilities.
pub struct Backend {
    pub(crate) client: Client,
    state: Arc<ServerState>,
    config: Arc<RwLock<DepsConfig>>,
    client_capabilities: Arc<RwLock<Option<tower_lsp_server::ls_types::ClientCapabilities>>>,
    tag_refresh: std::sync::Mutex<TagRefreshLifecycle>,
    keychain_refresh: std::sync::Mutex<KeychainRefreshLifecycle>,
    republish: std::sync::Mutex<RepublishLifecycle>,
    dynamic_watch_sync: std::sync::Mutex<RepublishLifecycle>,
    cold_start_cleanup: std::sync::Mutex<ColdStartCleanupLifecycle>,
    /// Serializes config applies (#1799): notifications run concurrently, and two overlapping
    /// `parse -> swap -> mirror onto ServerState` sequences could leave one config's mirrored
    /// flags next to the other's `DepsConfig`.
    config_apply: tokio::sync::Mutex<()>,
    /// Where the operator's advisory exemption file lives, resolved once at construction.
    exemption_config_dir: Option<deps_core::config_trust::OperatorPath>,
}

/// What a changed watched config file means for open documents.
struct WatchedConfigChange {
    ecosystem_ids: Vec<deps_core::EcosystemId>,
    scope: crate::config::ReparseScope,
    refetch: crate::document::RefetchPolicy,
}

/// Looks up the ecosystems watching `path` and derives the reparse scope and refetch policy;
/// `None` when nothing watches it. Blocking: owner resolution reads the filesystem.
fn resolve_watched_config(
    registry: &deps_core::EcosystemRegistry,
    path: &std::path::Path,
) -> Option<WatchedConfigChange> {
    let mut matches = registry.for_watched_config(path);
    matches.retain(|m| m.ecosystem.watched_config_changed(path));
    if matches.is_empty() {
        return None;
    }
    let ecosystem_ids = matches.iter().map(|m| m.ecosystem.ecosystem_id()).collect();
    let owners = matches
        .iter()
        .map(|m| {
            (
                m.ecosystem.ecosystem_id(),
                crate::config::canonical_owner(&m.owner),
            )
        })
        .collect();
    // A routing-only change (e.g. `.npmrc`) needs a full refetch, not a diff (issue #1232 S1).
    let refetch = if matches.iter().any(|m| match m.effect {
        deps_core::WatchedConfigEffect::ChangesRouting => true,
        deps_core::WatchedConfigEffect::RewritesRequirements => false,
    }) {
        crate::document::RefetchPolicy::AllDependencies
    } else {
        crate::document::RefetchPolicy::Diff
    };
    Some(WatchedConfigChange {
        ecosystem_ids,
        scope: crate::config::ReparseScope::ConfigOwners(owners),
        refetch,
    })
}

/// Looks up open documents' per-parse dynamic watches matching `path` (#2551, #2552).
/// Blocking: resolves canonical parent paths and calls `watched_config_changed` for subtrees.
fn resolve_dynamic_watched_config(
    state: &ServerState,
    path: &std::path::Path,
) -> Option<WatchedConfigChange> {
    let (ecosystem_ids, effect) = state.match_dynamic_watches(path)?;
    let refetch = match effect {
        deps_core::WatchedConfigEffect::ChangesRouting => {
            crate::document::RefetchPolicy::AllDependencies
        }
        deps_core::WatchedConfigEffect::RewritesRequirements => {
            crate::document::RefetchPolicy::Diff
        }
    };
    Some(WatchedConfigChange {
        ecosystem_ids: ecosystem_ids.clone(),
        scope: crate::config::ReparseScope::Ecosystems(ecosystem_ids),
        refetch,
    })
}

/// Spawns the single coalesced background worker syncing per-parse dynamic file watchers
/// (#2551, #2552).
fn spawn_dynamic_watch_worker(
    state: &Arc<ServerState>,
    client: &Client,
) -> tokio::task::AbortHandle {
    use tracing::Instrument as _;

    let (state, client) = (Arc::clone(state), client.clone());
    spawn_supervised(
        async move {
            loop {
                state.dynamic_watch_sync_requested().await;
                if !state.dynamic_watch_supported() {
                    continue;
                }
                let plan = state.collect_dynamic_watch_plan();
                let Some(sync) = state.prepare_dynamic_watch_sync(&plan) else {
                    continue;
                };
                match tokio::time::timeout(
                    CLIENT_REFRESH_TIMEOUT,
                    file_watcher::apply_dynamic_watch_update(&client, &sync),
                )
                .await
                {
                    Ok(Ok(registered)) => {
                        state.commit_dynamic_watch_sync(plan, registered);
                    }
                    Ok(Err(e)) => {
                        tracing::warn!("Failed to sync dynamic file watchers: {e}");
                        state.mark_dynamic_watch_sync_failed();
                    }
                    Err(_) => {
                        tracing::warn!("Timed out syncing dynamic file watchers");
                        state.mark_dynamic_watch_sync_failed();
                    }
                }
            }
        }
        .instrument(tracing::Span::current()),
        |e| {
            tracing::error!("dynamic file-watch worker stopped ({e})");
        },
    )
}

/// User-visible notices a config apply defers until the epoch has settled, so no `.await` on a
/// slow client ever happens while diagnostics generation is blocked on the apply.
#[derive(Debug, Default)]
struct ConfigNotices {
    #[cfg(feature = "gitlab-ci")]
    gitlab_instance_host: Option<String>,
    /// Set only on the transition into a `workspace_registries` setting that does not do what
    /// it says (e.g. `"all"` without an allowlist).
    registries_effect: Option<deps_core::policy_config::WorkspaceRegistriesEffect>,
}

impl Backend {
    #[cfg(all(test, any(feature = "npm", feature = "gradle")))]
    pub(crate) const fn state(&self) -> &Arc<ServerState> {
        &self.state
    }

    /// Creates a new backend bound to the given LSP client handle.
    pub fn new(client: Client) -> Self {
        Self::with_state(client, ServerState::new())
    }

    /// Creates a backend over a pre-built [`ServerState`], the seam for tests that need a
    /// specific private-registry allowlist without touching the process environment.
    pub fn with_state(client: Client, state: ServerState) -> Self {
        let state = Arc::new(state);
        // Subscribed here, before any document can open, so no tag-index refresh is missed
        // between construction and the listeners starting (#1716).
        let tag_refresh =
            TagRefreshLifecycle::Subscribed(TagRefreshSubscriptions::subscribe(&state));
        let keychain_refresh =
            KeychainRefreshLifecycle::Subscribed(KeychainRefreshSubscription::subscribe(&state));
        Self {
            client,
            state,
            tag_refresh: std::sync::Mutex::new(tag_refresh),
            keychain_refresh: std::sync::Mutex::new(keychain_refresh),
            republish: std::sync::Mutex::new(RepublishLifecycle::Subscribed(())),
            dynamic_watch_sync: std::sync::Mutex::new(RepublishLifecycle::Subscribed(())),
            cold_start_cleanup: std::sync::Mutex::new(ColdStartCleanupLifecycle::Subscribed(())),
            config_apply: tokio::sync::Mutex::new(()),
            config: Arc::new(RwLock::new(DepsConfig::default())),
            client_capabilities: Arc::new(RwLock::new(None)),
            exemption_config_dir: deps_core::config_trust::OperatorPath::user_config_dir(),
        }
    }

    /// Points the advisory exemption lookup at `dir` instead of the user's config directory.
    #[cfg(all(test, not(windows)))]
    fn with_exemption_config_dir(mut self, dir: deps_core::config_trust::OperatorPath) -> Self {
        self.exemption_config_dir = Some(dir);
        self
    }

    /// Get a reference to the LSP client (primarily for testing/benchmarking).
    #[doc(hidden)]
    pub const fn client(&self) -> &Client {
        &self.client
    }

    /// Applies the config-derived side effects shared by `initialize` and
    /// `did_change_configuration`: registry/cache/network/license/typosquat/gossip flags, in
    /// the order both call sites rely on.
    ///
    /// Synchronous on purpose: it runs inside the config-apply epoch (#1799), so it must never
    /// wait on the client. What needs the client is returned as [`ConfigNotices`] for
    /// [`Self::show_config_notices`] to deliver once the epoch has settled.
    fn apply_resolved_config(&self, effects: ConfigSideEffects) -> ConfigNotices {
        self.state
            .cache
            .set_registry_policy(effects.registries.workspace_registries);
        self.state
            .nuget_user_profile_sources
            .set(effects.registries.nuget_user_profile_sources);
        self.state.native_cooldown.set(effects.native_cooldown);
        self.state
            .keychain_credentials
            .set(effects.registries.swift_keychain_credentials);
        #[cfg(feature = "swift")]
        self.state
            .scm_to_registry
            .set(effects.registries.swift_scm_to_registry);
        self.state
            .gradle_remote_scripts
            .set(effects.registries.gradle_remote_scripts);
        #[cfg(feature = "swift")]
        self.spawn_reparse_when_xcode_settles();
        #[cfg(feature = "swift")]
        self.state
            .scm_to_registry
            .set_fetch_limits(effects.fetch_timeout, effects.max_concurrent_fetches);
        let notices = ConfigNotices {
            #[cfg(feature = "gitlab-ci")]
            gitlab_instance_host: effects.registries.gitlab_instance_host.clone(),
            registries_effect: self
                .state
                .note_registries_effect(effects.registries.workspace_registries_effect),
        };
        *self
            .state
            .gitlab_instance_host
            .write()
            // The write below is a single infallible assignment, so this lock can never
            // actually be poisoned; recover rather than propagate, for defense in depth.
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            effects.registries.gitlab_instance_host;
        self.state.cache.set_offline(effects.network);
        self.state.cache.set_cache_enabled(effects.cache);
        self.state.set_cache_persistence(effects.persistence);
        self.state
            .cold_start_limiter
            .set_min_interval(effects.cold_start_min_interval);
        // #660/#661 critic C1: mirrored onto `ServerState` so every diagnostics call
        // site (push and pull) reads the same resolved policy.
        self.state.set_license_policy(effects.license_policy);
        // Issue #1437: same rationale, for the typosquat-similarity diagnostic's opt-in flag.
        self.state.set_typosquat_checks(effects.typosquat_checks);
        // Issue #1456, spec 072: same rationale, for GOSSIP's opt-in flag.
        self.state.set_gossip_checks(effects.gossip_checks);
        // Read by phase B, which has no config handle of its own.
        self.state.set_freshness(effects.freshness);
        // Issue #1517 critique S5: same rationale, for the OSV latest-check's effective state.
        self.state.set_osv_checks(effects.osv_checks);
        notices
    }

    /// With `swift_scm_to_registry = "from_xcode"` the effective mode is unknown until the
    /// background Xcode read ends, after the setting-change reparse already ran with `Disabled`;
    /// re-parses open Swift documents once it settles (#1879). Never blocks the caller.
    #[cfg(feature = "swift")]
    fn spawn_reparse_when_xcode_settles(&self) {
        use tracing::Instrument as _;

        let handle = Arc::clone(&self.state.scm_to_registry);
        if !handle.xcode_pending() {
            return;
        }
        let (state, client, config) = (
            Arc::clone(&self.state),
            self.client.clone(),
            Arc::clone(&self.config),
        );
        let span = tracing::Span::current();
        spawn_supervised(
            async move {
                if !handle.xcode_settled().await {
                    return;
                }
                crate::document::reparse::reparse_open_documents(
                    crate::config::ReparseScope::Ecosystems(
                        crate::config::SWIFT_SCM_TO_REGISTRY_ECOSYSTEMS.to_vec(),
                    ),
                    crate::document::RefetchPolicy::AllDependencies,
                    "xcode scm-to-registry default read",
                    state,
                    client,
                    config,
                )
                .await;
            }
            .instrument(span),
            |error| tracing::error!(%error, "xcode scm-to-registry reparse task panicked"),
        );
    }

    /// Delivers the notices [`Self::apply_resolved_config`] deferred.
    async fn show_config_notices(&self, notices: ConfigNotices) {
        #[cfg(feature = "gitlab-ci")]
        if let Some(raw) = &notices.gitlab_instance_host {
            warn_if_gitlab_instance_host_invalid(&self.client, raw, &self.state.registry_policy)
                .await;
        }
        if let Some(message) = notices
            .registries_effect
            .and_then(deps_core::policy_config::WorkspaceRegistriesEffect::user_message)
        {
            self.client
                .show_message(MessageType::WARNING, format!("deps-lsp: {message}"))
                .await;
        }
    }

    /// Spawns the cross-document tag-refresh listeners (#1716); a repeated call is a no-op.
    fn start_tag_refresh_listeners(&self) {
        let mut lifecycle = self
            .tag_refresh
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        lifecycle
            .start(|subscriptions| subscriptions.spawn(&self.state, &self.client, &self.config));
    }

    /// Spawns the Keychain credential-resolved listener (#1771); a repeated call is a no-op.
    fn start_keychain_refresh_listener(&self) {
        let mut lifecycle = self
            .keychain_refresh
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        lifecycle.start(|subscription| subscription.spawn(&self.state, &self.client, &self.config));
    }

    /// Spawns the diagnostics republish worker (#1799); a repeated call is a no-op.
    fn start_republish_worker(&self) {
        let mut lifecycle = self
            .republish
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        lifecycle.start(|()| republish::spawn(&self.state, &self.client, &self.config));
    }

    /// Spawns the coalesced per-parse dynamic file-watch sync worker (#2551); a repeated call
    /// is a no-op.
    fn start_dynamic_watch_worker(&self) {
        let mut lifecycle = self
            .dynamic_watch_sync
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        lifecycle.start(|()| spawn_dynamic_watch_worker(&self.state, &self.client));
    }

    /// Aborts the dynamic file-watch sync worker so it does not outlive the server.
    fn stop_dynamic_watch_worker(&self) {
        self.dynamic_watch_sync
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .stop();
    }

    /// Spawns the supervised cold-start limiter cleanup worker; a repeated call is a no-op.
    fn start_cold_start_cleanup(&self) {
        let mut lifecycle = self
            .cold_start_cleanup
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        lifecycle.start(|()| spawn_cold_start_cleanup(&self.state));
    }

    /// Aborts the cold-start cleanup worker so it does not outlive the server.
    fn stop_cold_start_cleanup(&self) {
        self.cold_start_cleanup
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .stop();
    }

    /// Aborts the republish worker so it does not outlive the server.
    fn stop_republish_worker(&self) {
        self.republish
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .stop();
    }

    /// Aborts the Keychain listener so it does not outlive the server.
    fn stop_keychain_refresh_listener(&self) {
        self.keychain_refresh
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .stop();
    }

    /// Aborts the tag-refresh listeners so none outlives the server.
    fn stop_tag_refresh_listeners(&self) {
        let mut lifecycle = self
            .tag_refresh
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        lifecycle.stop();
    }

    /// Handles opening a document using unified ecosystem registry.
    async fn handle_open(
        &self,
        uri: tower_lsp_server::ls_types::Uri,
        content: String,
        version: i32,
    ) {
        match handle_document_open(
            uri.clone(),
            content,
            Some(version),
            Arc::clone(&self.state),
            self.client.clone(),
            Arc::clone(&self.config),
        )
        .await
        {
            Ok(true) => {}
            Ok(false) => {
                tracing::debug!(?uri, "open superseded by a close or a newer open");
            }
            Err(deps_core::DepsError::UnsupportedEcosystem(_)) => {
                tracing::debug!(?uri, "unsupported file type");
            }
            Err(e) => {
                tracing::error!("failed to open document {:?}: {}", uri, e);
                self.client
                    .log_message(MessageType::ERROR, format!("Parse error: {e}"))
                    .await;
            }
        }
    }

    /// Handles changes to a document using unified ecosystem registry.
    ///
    /// A change for a document that is not tracked is dropped: it was closed meanwhile, or its
    /// `didOpen` was rejected (for example an oversized manifest). In the latter case the
    /// document stays untracked, and every later edit is dropped, until it is closed and reopened.
    async fn handle_change(
        &self,
        uri: tower_lsp_server::ls_types::Uri,
        content: String,
        version: i32,
    ) {
        match handle_document_change_for_open(
            uri.clone(),
            content,
            Some(version),
            Arc::clone(&self.state),
            self.client.clone(),
            Arc::clone(&self.config),
        )
        .await
        {
            Ok(ChangeOutcome::Committed(change)) => {
                // Registered only if this commit is still the document's current one: a close,
                // reopen or newer edit that raced it must neither keep this task nor cancel
                // theirs (#2022, #2184).
                self.state
                    .register_change_task(uri, change.task, change.stamp)
                    .await;
                self.state.request_dynamic_watch_sync();
            }
            Ok(ChangeOutcome::Dropped(CommitRefusal::Untracked)) => {
                tracing::warn!(
                    ?uri,
                    "dropped a change to a document that is not open (closed, or its open was \
                     rejected); edits stay dropped until it is closed and reopened"
                );
            }
            Ok(ChangeOutcome::Dropped(CommitRefusal::Superseded)) => {
                tracing::debug!(
                    ?uri,
                    version,
                    "change superseded by a newer version or another open"
                );
            }
            Err(deps_core::DepsError::UnsupportedEcosystem(_)) => {
                tracing::debug!(?uri, "unsupported file type");
            }
            Err(e) => {
                tracing::error!("failed to process document change {:?}: {}", uri, e);
                // Without this, a rejected change leaves the client editing against a
                // stale DocumentState with no indication the edit was never applied.
                self.client
                    .log_message(MessageType::ERROR, format!("Change rejected: {e}"))
                    .await;
            }
        }
    }

    /// Open manifests whose lock set includes `lockfile_path` (their located lock file, or one
    /// of its companions), each paired with the one reload of its own located lock file.
    async fn refreshes_for_present_lockfile(
        &self,
        lockfile_path: &std::path::Path,
        ecosystem: deps_core::EcosystemId,
        ecosystem_impl: &Arc<dyn deps_core::Ecosystem>,
        lock_provider: Arc<dyn deps_core::LockFileProvider>,
    ) -> Vec<(Uri, LockfileLoad)> {
        // `locate_lockfile` does a synchronous ancestor-directory `stat` walk per candidate
        // document (#963), so scanning inline would block the tokio worker thread once per
        // document. Run the whole scan in `spawn_blocking` instead.
        let state = Arc::clone(&self.state);
        let lock_provider_for_scan = Arc::clone(&lock_provider);
        let lockfile_path_owned = lockfile_path.to_path_buf();
        let affected: Vec<(Uri, std::path::PathBuf, Option<deps_core::ImporterPath>)> =
            tokio::task::spawn_blocking(move || {
                state
                    .documents
                    .iter()
                    .filter_map(|entry| {
                        let uri = entry.key();
                        let doc = entry.value();
                        if doc.ecosystem != ecosystem {
                            return None;
                        }
                        let domain_uri = crate::lsp_types_interop::from_lsp_uri(uri)?;
                        let loc = lock_provider_for_scan.locate_lockfile_with_gaps(&domain_uri);
                        loc.gaps.warn("lock file discovery");
                        let doc_lockfile = loc.path?;
                        (doc_lockfile == lockfile_path_owned
                            || lock_provider_for_scan
                                .companion_lockfiles(&doc_lockfile)
                                .contains(&lockfile_path_owned))
                        .then(|| {
                            let scope =
                                deps_core::lockfile::resolve_manifest_file_path(&domain_uri)
                                    .and_then(|manifest| {
                                        deps_core::ImporterPath::of_manifest(
                                            &doc_lockfile,
                                            &manifest,
                                        )
                                    });
                            (uri.clone(), doc_lockfile, scope)
                        })
                    })
                    .collect()
            })
            .await
            .unwrap_or_else(|e| {
                tracing::warn!("lock file affected-document scan panicked: {}", e);
                Vec::new()
            });

        if affected.is_empty() {
            return Vec::new();
        }

        // Reload lock file (cache was invalidated, so this re-parses) via the same
        // get-or-parse-then-split sequence `load_resolved_versions` uses (issue #1424, was
        // duplicated inline here). `lockfile_reload_ok` gates the OSV rescan below (issue
        // #1395 critic M1): on a reload error the maps fall back to empty, which would
        // otherwise make every previously-resolved dependency look "changed" and rescan the
        // whole document down to `Skipped` — replacing a real `Clean`/`Vulnerable` result
        // with a false one — on what may be a transient read of a lock file mid-write. These
        // local `resolved_versions`/`resolved_version_candidates` variables are always empty
        // on a reload error (`LockfileLoad::into_maps`'s `Failed` fallback) — but, per the
        // `lockfile_reload_ok` gate on `reload_resolved_versions` below (issue #1424
        // impl-critic M1), that empty pair is never actually written into the document on
        // error, so `doc.signals.resolved_versions` itself survives a transient reload failure
        // untouched.
        // Documents sharing a located lock file share one parse of it, which is the document's
        // own file and not necessarily the changed one (a companion changed).
        let mut by_located: std::collections::BTreeMap<
            std::path::PathBuf,
            Vec<(Uri, Option<deps_core::ImporterPath>)>,
        > = std::collections::BTreeMap::new();
        for (uri, located, scope) in affected {
            by_located.entry(located).or_default().push((uri, scope));
        }
        let mut refreshes = Vec::new();
        for (located, documents) in by_located {
            refreshes.extend(
                self.reload_located_lockfile(&located, documents, ecosystem_impl, &lock_provider)
                    .await,
            );
        }
        refreshes
    }

    /// Parses `located` once and splits it once per distinct importer scope, off the async task,
    /// sharing each split among the manifests that resolve to it (#1993).
    async fn reload_located_lockfile(
        &self,
        located: &std::path::Path,
        documents: Vec<(Uri, Option<deps_core::ImporterPath>)>,
        ecosystem_impl: &Arc<dyn deps_core::Ecosystem>,
        lock_provider: &Arc<dyn deps_core::LockFileProvider>,
    ) -> Vec<(Uri, LockfileLoad)> {
        let Some(packages) = deps_engine::classify::resolved::load_lockfile_packages(
            &self.state.lockfile_cache,
            lock_provider.as_ref(),
            located,
        )
        .await
        else {
            let message = format!("Failed to reload lock file: {}", located.display());
            tracing::error!("{}", message);
            self.client.log_message(MessageType::ERROR, message).await;
            return documents
                .into_iter()
                .map(|(uri, _)| (uri, LockfileLoad::Failed))
                .collect();
        };
        let mut loads: std::collections::HashMap<Option<deps_core::ImporterPath>, LockfileLoad> =
            std::collections::HashMap::new();
        let mut refreshes = Vec::with_capacity(documents.len());
        for (uri, scope) in documents {
            if !loads.contains_key(&scope) {
                let packages = Arc::clone(&packages);
                let ecosystem = Arc::clone(ecosystem_impl);
                let split_scope = scope.clone();
                let load = tokio::task::spawn_blocking(move || {
                    let (versions, candidates) =
                        deps_engine::classify::resolved::split_resolved_packages(
                            &packages,
                            ecosystem.formatter(),
                            split_scope.as_ref(),
                        );
                    LockfileLoad::Loaded {
                        versions,
                        candidates,
                    }
                })
                .await
                .unwrap_or_else(|e| {
                    tracing::warn!("lock file split task panicked: {}", e);
                    LockfileLoad::Failed
                });
                loads.insert(scope.clone(), load);
            }
            let load = loads.get(&scope).cloned().unwrap_or(LockfileLoad::Failed);
            refreshes.push((uri, load));
        }
        refreshes
    }

    /// Open manifests under the deleted lock file's directory, each re-resolved from scratch
    /// (#1989): a manifest may fall back to an ancestor's lock file or to none at all, which
    /// resolving through its own URI decides, since the deleted file can no longer be located.
    async fn refreshes_for_absent_lockfile(
        &self,
        lockfile_path: &std::path::Path,
        ecosystem: deps_core::EcosystemId,
        ecosystem_impl: &Arc<dyn deps_core::Ecosystem>,
    ) -> Vec<(Uri, LockfileLoad)> {
        let Some(lock_dir) = ecosystem_impl.lockfile_provider().map_or_else(
            || lockfile_path.parent(),
            |p| p.lock_set_root(lockfile_path),
        ) else {
            return Vec::new();
        };
        let affected: Vec<(Uri, url::Url)> = self
            .state
            .documents
            .iter()
            .filter(|entry| entry.value().ecosystem == ecosystem)
            .filter_map(|entry| {
                let domain_uri = crate::lsp_types_interop::from_lsp_uri(entry.key())?;
                let manifest_path = deps_core::lockfile::resolve_manifest_file_path(&domain_uri)?;
                manifest_path
                    .starts_with(lock_dir)
                    .then(|| (entry.key().clone(), domain_uri))
            })
            .collect();

        let mut refreshes = Vec::with_capacity(affected.len());
        for (uri, domain_uri) in affected {
            let load = deps_engine::classify::resolved::load_resolved_versions(
                &domain_uri,
                &self.state.lockfile_cache,
                ecosystem_impl.as_ref(),
            )
            .await;
            if !load.reload_ok() {
                let message = format!("Failed to reload lock file for: {}", domain_uri.as_str());
                tracing::error!("{}", message);
                self.client.log_message(MessageType::ERROR, message).await;
            }
            refreshes.push((uri, load));
        }
        refreshes
    }

    /// Re-resolves one open manifest against `load` after its lock file changed or vanished,
    /// then rescans OSV/licenses when an in-use version moved and republishes diagnostics.
    async fn refresh_document_after_lockfile_change(
        &self,
        uri: Uri,
        ecosystem_impl: &Arc<dyn deps_core::Ecosystem>,
        load: LockfileLoad,
    ) {
        let lockfile_reload_ok = load.reload_ok();
        let (resolved_versions, resolved_version_candidates) = load.into_maps();
        let ecosystem_impl = Arc::clone(ecosystem_impl);
        // Captured per URI, and never held across an await: the snapshot owns its values,
        // so no config read guard outlives the call.
        let snapshot =
            diagnostics::DiagnosticsSnapshot::capture(&self.state, &uri, &self.config).await;
        // Detected before the overwrite below (issue #1395): a lock-file-only change
        // has no `DependencyDiff` to gate the OSV rescan on the way a manifest edit
        // does, so this compares each dependency occurrence's resolved-in-use version,
        // before vs. after the reload, via the same policy OSV target selection itself
        // consults (critic S1) — not a raw-name lookup against the collapsed
        // `resolved_versions` map, which misses a normalized-name mismatch or a
        // multi-candidate name whose per-occurrence selection moved.
        //
        // `reload_resolved_versions` (issue #1398/#1399 code review) shares the
        // diff-and-write sequence with `document::lifecycle::run_document_change_task`'s
        // own debounced-edit lock-drift check, including that call's own
        // `if lockfile_reload_ok { ... } else { false }` gating (issue #1424
        // impl-critic M1): `reload_resolved_versions` always unconditionally
        // overwrites `resolved_versions`/`resolved_version_candidates` with whatever it
        // is given, so calling it on a `Failed` reload — whose maps are always empty —
        // would silently wipe known-good, previously-resolved data instead of leaving
        // it untouched until a subsequent reload actually succeeds. Not
        // `vulnerabilities_enabled && lockfile_reload_ok`: a tier-3 ecosystem's license
        // can go stale on a resolved-version change whether or not vulnerability
        // scanning is turned on, so the drift signal must be available for the license
        // trigger below too, not just the OSV one.
        let resolved_changed = lockfile_reload_ok
            && reload_resolved_versions(
                &uri,
                &self.state,
                ecosystem_impl.as_ref(),
                &resolved_versions,
                &resolved_version_candidates,
            );

        // Shared with `run_document_change_task`'s identical formula (issue #1407
        // code-review should-fix: the two call sites used to hand-roll this by hand) —
        // this path has no manifest diff of its own, so `diff_needs_rescan` is always
        // `false`. `requires_dedicated_fetch` in practice only ever gates the license
        // half of this true for Dart/Swift here: of the four tier-3 ecosystems, only
        // they have a `LockFileProvider` — Gradle and Deno have none, so
        // `handle_lockfile_change` already returned above before reaching this loop
        // for them.
        let (needs_osv_rescan, needs_license_refresh) = change_task_triggers(
            ResolvedVersionMove {
                diff_needs_rescan: false,
                resolved_changed,
            },
            ChangeTaskTriggerGates {
                osv_checks: snapshot.osv_checks(),
                requires_dedicated_fetch: ecosystem_impl
                    .license_source()
                    .requires_dedicated_fetch(),
                // A lock-file change has no manifest edit of its own to owe a fetch for.
                license_refresh: crate::document::LicenseRefresh::Settled,
            },
        );

        // The maps update unconditionally (inside `reload_resolved_versions` above),
        // but the generation only bumps when paired with a rescan/refresh that will
        // produce a fresh commit under the new generation (issue #1395 critic N2):
        // bumping on every lock-file reload regardless would silently invalidate a
        // concurrently in-flight manifest-edit-triggered OSV scan's staleness guard
        // (S3) with no rescan ever re-triggered to replace the now-discarded result —
        // e.g. adding an already-locked transitive dependency races a `cargo metadata`
        // lock-file rewrite that changes nothing about that dependency's own
        // resolution.
        if (needs_osv_rescan || needs_license_refresh)
            && let Some(mut doc) = self.state.documents.get_mut(&uri)
        {
            doc.bump_resolved_generation(self.state.next_resolved_versions_generation());
        }

        let needs_gossip_settle = resolved_changed && self.state.gossip_checks().is_active();
        if needs_osv_rescan || needs_gossip_settle || needs_license_refresh {
            // A detached `tokio::spawn`, deliberately NOT `spawn_background_task`
            // (issue #1395 critic N1): that shared per-URI task slot is also owned by
            // the open/edit path's own registry-fetch + `set_loaded` task
            // (`run_document_open_background_task`/`run_document_change_task`), and
            // installing this rescan there would abort that task — stranding the
            // document in `Loading` until `loading_ceiling` and dropping its registry
            // fetch entirely (the project already documents this exact hazard for the
            // watched-config reparse path, see `lifecycle.rs`/`reparse.rs`). The S3
            // generation guard (paired with the conditional bump above) already gives
            // this rescan its ordering safety without needing the
            // cancel-on-superseding-task semantics `spawn_background_task` provides,
            // and a late commit against a closed/removed document is already a safe
            // no-op (`run_osv_phase_b_and_commit` returns early when `get_document`
            // finds nothing).
            //
            // Known limitation (critic M4): the content guard (`run_osv_phase_b_and_commit`)
            // and the `resolved_versions_generation` guard are this rescan's (and, since
            // #1407, the license refresh's) only ordering protection — there is no
            // `spawn_background_task` slot installed for it, so a manifest edit racing in
            // mid-rescan does NOT abort this task the way it would an open/change-path
            // fetch. Instead, either guard can independently drop this rescan's now-stale
            // result once it finishes: the lock-file-driven refresh is then lost until the
            // next lock-file/manifest event. Narrow window, not worth extra machinery to
            // close.
            let state = Arc::clone(&self.state);
            let client = self.client.clone();
            let config = Arc::clone(&self.config);
            let ecosystem_impl = Arc::clone(&ecosystem_impl);
            let rescan_uri = uri.clone();
            let log_uri = uri.clone();
            // Supervised the same way as the `did_change_configuration` reparse worker
            // below (issue #1399): a panic here would otherwise be silently swallowed by
            // the detached `tokio::spawn` above, leaving this document's OSV/license
            // diagnostics stale with no log trail to explain why.
            spawn_supervised(
                async move {
                    // `needs_license_refresh` is already ecosystem-gated above. Run
                    // concurrently with the OSV rescan (critic M1) — sequential awaits
                    // here would sum both phases' network latency into the diagnostics
                    // publish below, unlike the open/edit paths, which already run their
                    // OSV phase A and license pre-fetch concurrently.
                    let license_uri = rescan_uri.clone();
                    let license_state = Arc::clone(&state);
                    let license_ecosystem = Arc::clone(&ecosystem_impl);
                    tokio::join!(
                        async {
                            if needs_osv_rescan || needs_gossip_settle {
                                rescan_after_resolved_version_change(
                                    &rescan_uri,
                                    &state,
                                    &client,
                                    &ecosystem_impl,
                                    snapshot.fetch_timeout,
                                )
                                .await;
                            }
                        },
                        async {
                            if needs_license_refresh {
                                run_license_prefetch(
                                    license_uri,
                                    license_state,
                                    license_ecosystem,
                                    snapshot.fetch_timeout,
                                )
                                .await;
                            }
                        }
                    );

                    diagnostics::publish_document_diagnostics(
                        &state,
                        &client,
                        &rescan_uri,
                        &config,
                        diagnostics::CeilingBasis::WholeDocument,
                    )
                    .await;
                },
                move |e| {
                    tracing::error!(
                        "lockfile-change rescan for {:?} panicked ({e}); its OSV/license \
                         diagnostics may be stale",
                        log_uri
                    );
                },
            );
            return;
        }

        diagnostics::publish_document_diagnostics(
            &self.state,
            &self.client,
            &uri,
            &self.config,
            diagnostics::CeilingBasis::WholeDocument,
        )
        .await;
    }

    async fn handle_lockfile_change(
        &self,
        lockfile_path: &std::path::Path,
        ecosystem: deps_core::EcosystemId,
    ) {
        let Some(ecosystem_impl) = self.state.ecosystem_registry.get(ecosystem) else {
            tracing::error!("Unknown ecosystem: {}", ecosystem);
            return;
        };

        let Some(lock_provider) = ecosystem_impl.lockfile_provider() else {
            tracing::warn!("Ecosystem {} has no lock file provider", ecosystem);
            return;
        };

        let refreshes = match LockfilePresence::probe(lockfile_path).await {
            LockfilePresence::Present => {
                self.refreshes_for_present_lockfile(
                    lockfile_path,
                    ecosystem,
                    &ecosystem_impl,
                    lock_provider,
                )
                .await
            }
            LockfilePresence::Absent => {
                self.refreshes_for_absent_lockfile(lockfile_path, ecosystem, &ecosystem_impl)
                    .await
            }
        };

        if refreshes.is_empty() {
            tracing::debug!(
                "No open manifests affected by lock file: {}",
                lockfile_path.display()
            );
            return;
        }

        tracing::info!(
            "Updating {} manifest(s) affected by lock file change",
            refreshes.len()
        );

        let affected: Vec<Uri> = refreshes.iter().map(|(uri, _)| uri.clone()).collect();
        for (uri, load) in refreshes {
            self.refresh_document_after_lockfile_change(uri, &ecosystem_impl, load)
                .await;
        }

        // The refresh above moved resolved versions only (#2519).
        match ecosystem_impl.dependency_set_source() {
            DependencySetSource::Manifest => {}
            DependencySetSource::ManifestAndLockfile => {
                crate::document::reparse::reparse_documents(
                    &affected,
                    crate::document::RefetchPolicy::Diff,
                    "lock file change",
                    &self.state,
                    &self.client,
                    &self.config,
                )
                .await;
            }
        }

        // Detached, capability-gated, timeout-bounded (#493): see
        // `ServerState::spawn_refresh_requests` for rationale.
        self.state.spawn_refresh_requests(&self.client);
    }

    /// Fully reparses every open document in `scope` (issue #590/#1232) under `refetch` —
    /// callers pass `AllDependencies` for a routing-only watched-config change (e.g. `.npmrc`),
    /// since a plain diff would treat it as a no-op. `scope` is the changed file's
    /// [`crate::config::ReparseScope::ConfigOwners`], so a config that governs only one
    /// directory never reparses an unrelated package (#1793).
    async fn handle_watched_config_change(
        &self,
        scope: crate::config::ReparseScope,
        refetch: crate::document::RefetchPolicy,
    ) {
        crate::document::reparse::reparse_open_documents(
            scope,
            refetch,
            "watched config file change",
            Arc::clone(&self.state),
            self.client.clone(),
            Arc::clone(&self.config),
        )
        .await;
        self.state.request_dynamic_watch_sync();
    }

    /// Check if client supports work done progress.
    async fn supports_progress(&self) -> bool {
        let caps = self.client_capabilities.read().await;
        caps.as_ref()
            .and_then(|c| c.window.as_ref())
            .and_then(|w| w.work_done_progress)
            .unwrap_or(false)
    }

    /// Whether the client requires dynamic registration before it will send
    /// `workspace/didChangeConfiguration` notifications (M3): without this, some clients
    /// never send the notification at all, making live-reload unverifiable.
    async fn did_change_configuration_dynamic_registration_supported(&self) -> bool {
        let caps = self.client_capabilities.read().await;
        caps.as_ref()
            .and_then(|c| c.workspace.as_ref())
            .and_then(|w| w.did_change_configuration.as_ref())
            .and_then(|d| d.dynamic_registration)
            .unwrap_or(false)
    }

    /// Whether the client declared `workspace.didChangeWatchedFiles.dynamicRegistration` (#2551).
    async fn did_change_watched_files_dynamic_registration_supported(&self) -> bool {
        let caps = self.client_capabilities.read().await;
        caps.as_ref()
            .and_then(|c| c.workspace.as_ref())
            .and_then(|w| w.did_change_watched_files.as_ref())
            .and_then(|d| d.dynamic_registration)
            .unwrap_or(false)
    }

    /// Whether the client implements `workspace/diagnostic/refresh`, the notification
    /// used to nudge a pull-diagnostics client to re-request diagnostics after a
    /// configuration change (§2.1). Push-only clients get a republish instead (#1794).
    async fn diagnostic_refresh_supported(&self) -> bool {
        let caps = self.client_capabilities.read().await;
        caps.as_ref()
            .and_then(|c| c.workspace.as_ref())
            .and_then(|w| w.diagnostics.as_ref())
            .and_then(|d| d.refresh_support)
            .unwrap_or(false)
    }

    /// Whether the client implements `workspace/inlayHint/refresh` (issue #493: a
    /// client that never declares this may also never reply, which would hang an
    /// unbounded `inlay_hint_refresh` await forever).
    async fn inlay_hint_refresh_supported(&self) -> bool {
        let caps = self.client_capabilities.read().await;
        caps.as_ref()
            .and_then(|c| c.workspace.as_ref())
            .and_then(|w| w.inlay_hint.as_ref())
            .and_then(|h| h.refresh_support)
            .unwrap_or(false)
    }

    /// Whether the client implements `workspace/codeLens/refresh`. See
    /// `inlay_hint_refresh_supported` for rationale.
    async fn code_lens_refresh_supported(&self) -> bool {
        let caps = self.client_capabilities.read().await;
        caps.as_ref()
            .and_then(|c| c.workspace.as_ref())
            .and_then(|w| w.code_lens.as_ref())
            .and_then(|c| c.refresh_support)
            .unwrap_or(false)
    }

    fn server_capabilities() -> ServerCapabilities {
        ServerCapabilities {
            text_document_sync: Some(TextDocumentSyncCapability::Kind(TextDocumentSyncKind::FULL)),
            completion_provider: Some(CompletionOptions {
                trigger_characters: Some(vec!["\"".into(), "=".into(), ".".into()]),
                resolve_provider: Some(false),
                completion_item: Some(CompletionOptionsCompletionItem {
                    label_details_support: Some(true),
                }),
                ..Default::default()
            }),
            hover_provider: Some(HoverProviderCapability::Simple(true)),
            inlay_hint_provider: Some(OneOf::Left(true)),
            code_action_provider: Some(CodeActionProviderCapability::Options(CodeActionOptions {
                code_action_kinds: Some(vec![
                    tower_lsp_server::ls_types::CodeActionKind::REFACTOR,
                    tower_lsp_server::ls_types::CodeActionKind::QUICKFIX,
                ]),
                ..Default::default()
            })),
            code_lens_provider: Some(CodeLensOptions {
                resolve_provider: Some(false),
            }),
            document_link_provider: Some(DocumentLinkOptions {
                resolve_provider: Some(false),
                work_done_progress_options: Default::default(),
            }),
            diagnostic_provider: Some(DiagnosticServerCapabilities::Options(DiagnosticOptions {
                identifier: Some("deps".into()),
                inter_file_dependencies: false,
                workspace_diagnostics: false,
                ..Default::default()
            })),
            execute_command_provider: Some(ExecuteCommandOptions {
                commands: vec![
                    commands::UPDATE_ALL_OUTDATED.into(),
                    commands::PIN_ALL_TO_SHA.into(),
                ],
                ..Default::default()
            }),
            workspace: Some(WorkspaceServerCapabilities {
                workspace_folders: Some(WorkspaceFoldersServerCapabilities {
                    supported: Some(true),
                    change_notifications: Some(OneOf::Left(true)),
                }),
                ..Default::default()
            }),
            ..Default::default()
        }
    }
}

impl LanguageServer for Backend {
    #[tracing::instrument(skip(self, params))]
    async fn initialize(&self, params: InitializeParams) -> Result<InitializeResult> {
        tracing::info!("initializing deps-lsp server");

        *self.client_capabilities.write().await = Some(params.capabilities.clone());
        self.state
            .set_progress_supported(self.supports_progress().await);
        let inlay_hint_refresh_supported = self.inlay_hint_refresh_supported().await;
        self.state
            .set_inlay_hint_refresh_supported(inlay_hint_refresh_supported);
        let code_lens_refresh_supported = self.code_lens_refresh_supported().await;
        self.state
            .set_code_lens_refresh_supported(code_lens_refresh_supported);
        // Mirrored onto `ServerState` (#592) so `reparse_open_documents` — a free function
        // with no access to `Backend::client_capabilities` — can gate its refresh on it.
        let diagnostic_refresh_supported = self.diagnostic_refresh_supported().await;
        self.state
            .set_diagnostic_refresh_supported(diagnostic_refresh_supported);
        self.state.set_dynamic_watch_supported(
            self.did_change_watched_files_dynamic_registration_supported()
                .await,
        );
        // #493 M1: a client that implements refresh but never declares `refreshSupport` is
        // gated off here too, and won't see hints/lenses update until the document is reopened.
        if !inlay_hint_refresh_supported {
            tracing::debug!(
                "client did not declare workspace.inlayHint.refreshSupport; inlay hints won't auto-refresh after background fetches"
            );
        }
        if !code_lens_refresh_supported {
            tracing::debug!(
                "client did not declare workspace.codeLens.refreshSupport; code lenses won't auto-refresh after background fetches"
            );
        }

        self.state
            .set_workspace_folders(initialize_workspace_folders(&params));
        let roots = initialize_workspace_roots(&params);
        let exemption_config_dir = self.exemption_config_dir.clone();
        let (exemptions, exemption_warning) = tokio::task::spawn_blocking(move || {
            load_operator_exemptions(exemption_config_dir, roots)
        })
        .await
        .unwrap_or_else(|error| {
            tracing::error!(%error, "advisory exemption load task failed");
            (
                OperatorExemptions::none(),
                Some("advisory exemptions ignored: the load task failed".to_owned()),
            )
        });
        self.state.set_advisory_exemptions(Arc::new(exemptions));
        if let Some(message) = exemption_warning {
            self.client
                .show_message(MessageType::WARNING, format!("deps-lsp: {message}"))
                .await;
        }

        if let Some(init_options) = params.initialization_options
            && let Some(config) = parse_config(init_options)
        {
            tracing::debug!("loaded configuration: {:?}", config);
            let effects = ConfigSideEffects::from_config(&config, self.state.private_registries());
            // Notices are shown before the lock is released so overlapping applies cannot
            // deliver them out of order.
            let _serialized = self.config_apply.lock().await;
            let notices = {
                let mut guard = self.config.write().await;
                let _epoch = self.state.begin_config_apply(&guard);
                let notices = self.apply_resolved_config(effects);
                *guard = config;
                notices
            };
            self.show_config_notices(notices).await;
        }

        self.start_tag_refresh_listeners();
        self.start_keychain_refresh_listener();
        self.start_republish_worker();

        Ok(InitializeResult {
            capabilities: Self::server_capabilities(),
            server_info: Some(ServerInfo {
                name: "deps-lsp".into(),
                version: Some(env!("CARGO_PKG_VERSION").into()),
            }),
            offset_encoding: None,
        })
    }

    #[tracing::instrument(skip(self))]
    async fn initialized(&self, _: InitializedParams) {
        tracing::info!("deps-lsp server initialized");
        self.client
            .log_message(
                MessageType::INFO,
                format!(
                    "deps-lsp v{} ({} {})",
                    env!("CARGO_PKG_VERSION"),
                    env!("GIT_HASH"),
                    env!("BUILD_TIME")
                ),
            )
            .await;

        // Spawned before the registration requests below (#493 S1) so an unresponsive client
        // stalling those never delays this from starting; stopped in `shutdown` (#2482).
        self.start_cold_start_cleanup();

        // Lockfile patterns plus each ecosystem's non-lockfile watched config files (e.g.
        // npm's pnpm-workspace.yaml/.npmrc, #590) in one registration — both are just
        // glob-pattern watches to the client. Timeout-bounded (#493 S1): tower-lsp-server
        // dispatches via `buffer_unordered(LSP_DISPATCH_CONCURRENCY)`, so a hanging client
        // would permanently burn one of only 4 concurrent message slots.
        // Gradle settings files are among the watched configs, which also covers a settings file
        // declaring, or no longer declaring, an open document (#2180).
        let mut patterns = self.state.ecosystem_registry.all_lockfile_patterns();
        patterns.extend(self.state.ecosystem_registry.all_watched_config_patterns());
        match tokio::time::timeout(
            CLIENT_REFRESH_TIMEOUT,
            file_watcher::register_lock_file_watchers(&self.client, &patterns),
        )
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                tracing::warn!("Failed to register file watchers: {}", e);
                self.client
                    .log_message(MessageType::WARNING, format!("File watching disabled: {e}"))
                    .await;
            }
            Err(_) => {
                tracing::warn!("Timed out registering file watchers");
                self.client
                    .log_message(
                        MessageType::WARNING,
                        "File watching disabled: registration timed out".to_string(),
                    )
                    .await;
            }
        }

        // Dynamically register so clients that gate the notification on this (M3) actually
        // send it — without it, a changed config would never reach `did_change_configuration`.
        // Timeout-bounded for the same reason as the file watcher registration above.
        if self
            .did_change_configuration_dynamic_registration_supported()
            .await
        {
            let registration = Registration {
                id: "deps-lsp-did-change-configuration".to_string(),
                method: "workspace/didChangeConfiguration".to_string(),
                register_options: None,
            };
            match tokio::time::timeout(
                CLIENT_REFRESH_TIMEOUT,
                self.client.register_capability(vec![registration]),
            )
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(e)) => tracing::warn!("Failed to register didChangeConfiguration: {}", e),
                Err(_) => tracing::warn!("Timed out registering didChangeConfiguration"),
            }
        }

        self.start_dynamic_watch_worker();
        self.state.request_dynamic_watch_sync();
    }

    /// Handles `workspace/didChangeConfiguration`, applying a live-reloaded
    /// [`DepsConfig`] without requiring an editor restart (issue #227 §2.1).
    ///
    /// Replace-whole-config semantics, matching [`Self::initialize`]. `null`/absent
    /// settings mean the client expects the pull form (`workspace/configuration`)
    /// instead, which is not implemented in v1 — logged at `debug` and otherwise a
    /// no-op. A payload that fails to parse (or has no keys `DepsConfig` recognizes,
    /// C2) keeps the previously stored configuration rather than silently resetting it
    /// to defaults.
    ///
    /// Issue #592: beyond applying the new config, a field that affects parse-time
    /// decisions (currently `registries.workspace_registries`,
    /// `registries.nuget_user_profile_sources`, `registries.gitlab_instance_host`,
    /// `registries.swift_keychain_credentials` — see `config::reparse_scope`) also
    /// re-parses every open document its `config::ReparseScope` covers, forcing a full
    /// re-fetch (`document::RefetchPolicy::AllDependencies`) since the routing changed, not
    /// the manifest content. A burst of config changes is coalesced into one debounced
    /// reparse (`ServerState::queue_reparse`) rather than firing once per notification.
    /// A payload without a `registries` section resets `registries.swift_keychain_credentials`
    /// to `Disabled` (replace-whole-config), which drops memoized Keychain secrets and aborts
    /// a pending lookup.
    #[tracing::instrument(skip(self, params))]
    async fn did_change_configuration(&self, params: DidChangeConfigurationParams) {
        if params.settings.is_null() {
            tracing::debug!(
                "workspace/didChangeConfiguration received null settings; the \
                 workspace/configuration pull form is not implemented, ignoring"
            );
            return;
        }

        let Some(config) = parse_config(params.settings) else {
            return;
        };

        tracing::info!("configuration updated via workspace/didChangeConfiguration");

        // Held from the `was_*` reads below through the swap and the mirror writes, so a
        // concurrent notification can neither interleave its own apply nor observe a
        // half-applied one (#1799).
        let serialized = self.config_apply.lock().await;

        // Captured before `config` is moved into the write guard below (`DepsConfig` has no
        // `Clone`).
        let effects = ConfigSideEffects::from_config(&config, self.state.private_registries());
        // Issue #1437 M1: read *before* the flag is overwritten below, so the enable
        // transition can be detected. `fetch_timeout` bounds the trigger's own
        // pre-fetch spawn (an internal tuning value, read once here like every other
        // background task's timeout); the *republish* that follows a successful pre-fetch
        // re-reads `self.config` live instead (impl-critic M1) — by the time
        // `trigger_typosquat_prefetch_for_open_documents` is called below, `self.config`
        // already holds this new value (the write guard has landed), so passing it directly
        // needs no separate snapshot here.
        let typosquat_checks = effects.typosquat_checks;
        let was_typosquat_checks = self.state.typosquat_checks();
        let typosquat_trigger_fetch_timeout = config.policy.cache.fetch_timeout;
        // Issue #1456, spec 072: same rationale, for GOSSIP's opt-in flag.
        let gossip_checks = effects.gossip_checks;
        let was_gossip_checks = self.state.gossip_checks();
        // A freshness change moves which versions a release-age verdict rests on.
        let freshness_changed = effects.freshness != self.state.freshness();
        // Issue #1517 critique S5: same rationale, for the OSV latest-check's effective
        // (`vulnerabilities_enabled && !offline`) state — neither flag alone is a
        // parse-affecting change (`config::reparse_scope`), so without this trigger an
        // already-open document's `latest_status` would stay stuck at whatever it held before
        // the toggle until its next edit or reopen.
        let osv_checks = effects.osv_checks;
        let was_osv_checks = self.state.osv_checks();
        let rescan_trigger_fetch_timeout = config.policy.cache.fetch_timeout;
        // Issue #1831: tier-3 license pre-fetch is skipped under an empty policy (#1407), so
        // an already-open document needs a catch-up on the empty->non-empty transition.
        let previous_license_policy = self.state.license_policy();
        let license_trigger_fetch_timeout = config.policy.cache.fetch_timeout;

        // Diff old vs new for parse-affecting changes (#592) under one write-guard
        // acquisition: `DepsConfig` has no `Clone`, so the diff must read the
        // not-yet-overwritten guard before `config` is moved into it.
        //
        // The swap and the mirror writes sit inside one epoch (#1799), and the mirror writes
        // must land before either refresh notification below, or the refresh re-renders
        // diagnostics under the stale flag values (critic M5).
        let (scope, notices) = {
            let mut guard = self.config.write().await;
            let _epoch = self.state.begin_config_apply(&guard);
            let scope = crate::config::reparse_scope(
                &guard,
                &config,
                &self.state.workspace_registry_ecosystems,
            );
            *guard = config;
            let notices = self.apply_resolved_config(effects);
            // After the apply: a hover started before it would otherwise record a failure
            // under the old policy against the new generation (#1830).
            self.state.interactive_fetch.invalidate_all();
            (scope, notices)
        };
        self.show_config_notices(notices).await;
        drop(serialized);
        // Issue #1437 M1: an already-open document otherwise only picks up the signal on
        // its next edit or reopen — trigger it immediately on the disabled->enabled
        // transition specifically (not on every `did_change_configuration`, which would
        // needlessly re-fetch on every unrelated setting change while already enabled).
        if typosquat_checks.activated_since(was_typosquat_checks) {
            trigger_typosquat_prefetch_for_open_documents(
                &self.state,
                &self.client,
                Arc::clone(&self.config),
                typosquat_trigger_fetch_timeout,
            )
            .await;
        }
        // Issue #1517 critique S5 and spec 072: same rationale, for the OSV latest-check's
        // effective state and GOSSIP.
        if osv_checks.activated_since(was_osv_checks)
            || gossip_checks.activated_since(was_gossip_checks)
            || (gossip_checks.is_active() && freshness_changed)
        {
            trigger_rescan_for_open_documents(
                &self.state,
                &self.client,
                Arc::clone(&self.config),
                rescan_trigger_fetch_timeout,
            )
            .await;
        }

        // Issue #1831: same rationale, for the license policy's empty->non-empty transition.
        if self
            .state
            .license_policy()
            .activated_since(&previous_license_policy)
        {
            trigger_license_prefetch_for_open_documents(
                &self.state,
                &self.client,
                Arc::clone(&self.config),
                license_trigger_fetch_timeout,
            )
            .await;
        }

        let pull_capable = self.diagnostic_refresh_supported().await;
        match scope {
            Some(scope) => {
                // Union into the pending scope and bump the generation before spawning a
                // debounced worker, so a burst of changes collapses into one reparse.
                let generation = self.state.queue_reparse(scope);
                let state = Arc::clone(&self.state);
                let client = self.client.clone();
                let config = Arc::clone(&self.config);
                spawn_supervised(
                    async move {
                        tokio::time::sleep(crate::document::reparse::RECONFIGURE_DEBOUNCE).await;
                        let superseded = state.reparse_generation() != generation;
                        // Security M3: a superseded worker normally defers to the newer one,
                        // but under a continuous burst every worker would see itself
                        // superseded forever, starving the reparse indefinitely. Once the
                        // pending scope has waited at least `MAX_DEBOUNCE_WAIT`, drain it
                        // regardless of staleness.
                        if superseded
                            && !state.pending_reparse_overdue(
                                crate::document::reparse::MAX_DEBOUNCE_WAIT,
                            )
                        {
                            return;
                        }
                        let Some(scope) = state.take_pending_reparse() else {
                            return;
                        };
                        let reparsed = scope.clone();
                        crate::document::reparse::reparse_open_documents(
                            scope,
                            crate::document::RefetchPolicy::AllDependencies,
                            "workspace/didChangeConfiguration",
                            Arc::clone(&state),
                            client.clone(),
                            Arc::clone(&config),
                        )
                        .await;
                        state.request_dynamic_watch_sync();
                        // The reparse republishes its own documents; a push-only client's
                        // others would otherwise keep the old severities (#1799).
                        if !pull_capable {
                            crate::document::republish::republish_documents(
                                &state,
                                &client,
                                &config,
                                Some(&reparsed),
                            )
                            .await;
                        }
                    },
                    |e| {
                        tracing::error!(
                            "workspace/didChangeConfiguration reparse worker panicked ({e}); \
                             open documents were not reparsed"
                        );
                    },
                );
            }
            None => {
                // Nothing parse-affecting changed. Hover/completion/code actions pick up
                // the new config for free on demand; a pull-capable client is told to
                // re-request diagnostics (timeout-bounded, #493), a push-only one gets them
                // republished (#1794).
                if pull_capable {
                    refresh_with_timeout(RefreshKind::Diagnostics, &self.client).await;
                } else {
                    self.state.request_republish();
                }
                // Suppression and the other render-time settings also change inlay hints and
                // the update lens, which the client would otherwise only re-request on its own.
                self.state.spawn_refresh_requests(&self.client);
            }
        }
    }

    #[tracing::instrument(skip(self))]
    fn shutdown(&self) -> impl std::future::Future<Output = Result<()>> + Send {
        tracing::info!("shutting down deps-lsp server");
        self.stop_tag_refresh_listeners();
        self.stop_keychain_refresh_listener();
        self.stop_republish_worker();
        self.stop_dynamic_watch_worker();
        self.stop_cold_start_cleanup();
        let cache = Arc::clone(&self.state.cache);
        async move {
            let outcome = cache.flush_persistence(PERSISTENCE_FLUSH_DEADLINE).await;
            tracing::debug!(?outcome, "flushed the disk cache");
            Ok(())
        }
    }

    // Every `#[tracing::instrument(fields(uri = ...))]` on this and the other trait
    // methods below deliberately records the raw, pre-canonicalization request `Uri`
    // (evaluated before the body runs `canonicalize_uri`): the span correlates a
    // request with the client's own wire-format log, while body-level `tracing::info!`/
    // `tracing::warn!` calls after canonicalization use the resolved (canonical) form —
    // both are visible in `.local/testing/debug/session.log`, so this is not a gap.
    #[tracing::instrument(skip(self, params), fields(uri = ?params.text_document.uri))]
    async fn did_open(&self, params: DidOpenTextDocumentParams) {
        let uri = crate::lsp_types_interop::canonicalize_uri(&params.text_document.uri);
        let content = params.text_document.text;
        let version = params.text_document.version;

        tracing::info!("document opened: {:?}", uri);
        let _in_flight = self
            .state
            .begin_received_change(&uri, ReceivedVersion::new(version));

        self.handle_open(uri, content, version).await;
    }

    #[tracing::instrument(skip(self, params), fields(uri = ?params.text_document.uri))]
    async fn did_change(&self, params: DidChangeTextDocumentParams) {
        let uri = crate::lsp_types_interop::canonicalize_uri(&params.text_document.uri);
        let version = params.text_document.version;

        if let Some(change) = params.content_changes.first() {
            let content = change.text.clone();
            // Before the first await: a command dispatched after this change must see it, even
            // while the text is still being parsed. A change dropped later stays recorded, since
            // the server's text is then stale.
            let _in_flight = self
                .state
                .begin_received_change(&uri, ReceivedVersion::new(version));

            // See `did_open`'s equivalent check for why `from_lsp_uri` returning `None`
            // is treated the same as "no ecosystem handles this file type".
            let Some(domain_uri) = crate::lsp_types_interop::from_lsp_uri(&uri) else {
                tracing::debug!("unsupported file type: {:?}", uri);
                return;
            };
            // A document nothing handles keeps the editor's latest text, in case a declaring file
            // claims it later. Updated before the checks below, so an open landing in between
            // either reads the new text or is seen here.
            self.state
                .update_unrouted_open(&uri, &content, Some(version));
            // No probe here: the commit path resolves a claimed catalog once, after waiting for
            // an in-flight open to land (queued edits are ordered by the version-monotonic guard).
            let handled = tracked_ecosystem(&self.state, &uri, &domain_uri).is_some()
                || self.state.capture_open_epoch(&uri).is_some();
            if !handled {
                tracing::debug!("unsupported file type: {:?}", uri);
                return;
            }

            self.handle_change(uri, content, version).await;
        }
    }

    #[tracing::instrument(skip(self, params), fields(uri = ?params.text_document.uri))]
    async fn did_close(&self, params: DidCloseTextDocumentParams) {
        let uri = crate::lsp_types_interop::canonicalize_uri(&params.text_document.uri);
        tracing::info!("document closed: {:?}", uri);
        self.state.forget_received_version(&uri);

        crate::document::close_document(&self.state, &uri, |uri, cleared| {
            self.client.publish_diagnostics(uri, cleared, None)
        })
        .await;
    }

    async fn did_change_workspace_folders(&self, params: DidChangeWorkspaceFoldersParams) {
        // Removed folders stay known: what was the project's does not become the operator's.
        let added = params.event.added.iter();
        self.state.add_login_folders(
            added
                .filter_map(|folder| folder_path(&folder.uri))
                .collect(),
        );
    }

    /// Not routed through `canonicalize_uri` (#1086): `change.uri` here is a watched
    /// filesystem-event URI (lock file, config file), never looked up against
    /// `ServerState::documents` directly — it's converted to a path via `from_lsp_uri` and
    /// matched against already-canonical document keys inside `handle_lockfile_change`'s
    /// scan instead. Canonicalizing it here would be a no-op for correctness (the affected-
    /// document match already goes through the canonical map key) and would only churn the
    /// log/path-resolution value for no behavioral benefit.
    #[tracing::instrument(skip(self, params), fields(count = params.changes.len()))]
    async fn did_change_watched_files(&self, params: DidChangeWatchedFilesParams) {
        tracing::debug!("Received {} file change events", params.changes.len());
        let mut declarations_changed = false;

        for change in params.changes {
            // #1090: guards against a non-`file:` scheme, a remote-host `file:` URI, or a
            // relative path (e.g. `untitled:Cargo.lock`) rather than a bare `to_file_path()`
            // on this client-supplied URI.
            let Some(path) = crate::lsp_types_interop::from_lsp_uri(&change.uri)
                .and_then(|url| deps_core::lockfile::resolve_manifest_file_path(&url))
            else {
                tracing::warn!("Invalid file path in change event: {:?}", change.uri);
                continue;
            };

            let Some(filename) = file_watcher::extract_lockfile_name(&path) else {
                continue;
            };

            if GradleSettingsFile::ALL
                .iter()
                .any(|settings| settings.file_name() == filename)
            {
                // No `continue`: the file is also a watched config of its subtree (#2405).
                declarations_changed = true;
            }

            if let Some(ecosystem) = self.state.ecosystem_registry.for_lockfile(filename) {
                tracing::info!(
                    "Lock file changed: {} (ecosystem: {})",
                    filename,
                    ecosystem.id()
                );

                self.state.lockfile_cache.invalidate(&path);
                self.handle_lockfile_change(&path, ecosystem.ecosystem_id())
                    .await;
                continue;
            }

            // Routing and owner resolution touch the filesystem (home lookup, symlink walks), so
            // the whole lookup runs on the blocking pool, never on the notification handler.
            let registry = Arc::clone(&self.state.ecosystem_registry);
            let state = Arc::clone(&self.state);
            let lookup_path = path.clone();
            let resolved = tokio::task::spawn_blocking(move || {
                resolve_watched_config(&registry, &lookup_path)
                    .or_else(|| resolve_dynamic_watched_config(&state, &lookup_path))
            })
            .await;
            let resolved = match resolved {
                Ok(resolved) => resolved,
                Err(e) => {
                    tracing::error!("watched-config lookup for {filename} failed: {e}");
                    continue;
                }
            };
            if let Some(WatchedConfigChange {
                ecosystem_ids,
                scope,
                refetch,
            }) = resolved
            {
                tracing::info!(
                    "Watched config file changed: {} (ecosystems: {:?}, refetch: {:?})",
                    filename,
                    ecosystem_ids,
                    refetch
                );

                // No cache invalidation here (unlike the lock-file branch above): every
                // `MtimeFileCache`-backed config cache invalidates itself by mtime on its
                // next `get_or_parse`, which the reparse below triggers.
                self.handle_watched_config_change(scope, refetch).await;
                continue;
            }

            tracing::debug!("Skipping unrecognized watched-file change: {}", filename);
        }

        // Once per batch: every settings event re-checks the same documents.
        if declarations_changed {
            crate::document::reroute_claimed_documents(&self.state, &self.client, &self.config)
                .await;
            self.state.request_dynamic_watch_sync();
        }
    }

    #[tracing::instrument(
        skip(self, params),
        fields(uri = ?params.text_document_position_params.text_document.uri)
    )]
    async fn hover(&self, mut params: HoverParams) -> Result<Option<Hover>> {
        params.text_document_position_params.text_document.uri =
            crate::lsp_types_interop::canonicalize_uri(
                &params.text_document_position_params.text_document.uri,
            );
        Ok(hover::handle_hover(
            Arc::clone(&self.state),
            params,
            self.client.clone(),
            Arc::clone(&self.config),
        )
        .await)
    }

    #[tracing::instrument(
        skip(self, params),
        fields(uri = ?params.text_document_position.text_document.uri)
    )]
    async fn completion(&self, mut params: CompletionParams) -> Result<Option<CompletionResponse>> {
        params.text_document_position.text_document.uri =
            crate::lsp_types_interop::canonicalize_uri(
                &params.text_document_position.text_document.uri,
            );
        Ok(completion::handle_completion(
            Arc::clone(&self.state),
            params,
            self.client.clone(),
            Arc::clone(&self.config),
        )
        .await)
    }

    #[tracing::instrument(skip(self, params), fields(uri = ?params.text_document.uri))]
    async fn inlay_hint(&self, mut params: InlayHintParams) -> Result<Option<Vec<InlayHint>>> {
        params.text_document.uri =
            crate::lsp_types_interop::canonicalize_uri(&params.text_document.uri);
        // Clone config before async call to release lock early
        let inlay_config = { self.config.read().await.inlay_hints.clone() };
        let range = params.range;

        let hints: Vec<_> = inlay_hints::handle_inlay_hints(
            Arc::clone(&self.state),
            params,
            &inlay_config,
            self.client.clone(),
            Arc::clone(&self.config),
        )
        .await
        .into_iter()
        .filter(|h| h.position.line >= range.start.line && h.position.line <= range.end.line)
        .collect();

        Ok(Some(hints))
    }

    #[tracing::instrument(skip(self, params), fields(uri = ?params.text_document.uri))]
    async fn code_action(
        &self,
        mut params: CodeActionParams,
    ) -> Result<Option<Vec<tower_lsp_server::ls_types::CodeActionOrCommand>>> {
        params.text_document.uri =
            crate::lsp_types_interop::canonicalize_uri(&params.text_document.uri);
        tracing::info!(
            "code_action request: uri={:?}, range={:?}",
            params.text_document.uri,
            params.range
        );
        let actions = code_actions::handle_code_actions(
            Arc::clone(&self.state),
            params,
            self.client.clone(),
            Arc::clone(&self.config),
        )
        .await;
        tracing::info!("code_action response: {} actions", actions.len());
        Ok(Some(actions))
    }

    #[tracing::instrument(skip(self, params), fields(uri = ?params.text_document.uri))]
    async fn code_lens(&self, mut params: CodeLensParams) -> Result<Option<Vec<CodeLens>>> {
        params.text_document.uri =
            crate::lsp_types_interop::canonicalize_uri(&params.text_document.uri);
        let enabled = { self.config.read().await.code_lens.enabled };
        let lenses = code_lens::handle_code_lens(
            Arc::clone(&self.state),
            params,
            enabled,
            self.client.clone(),
            Arc::clone(&self.config),
        )
        .await;
        Ok(Some(lenses))
    }

    #[tracing::instrument(skip(self, params), fields(uri = ?params.text_document.uri))]
    async fn document_link(
        &self,
        mut params: DocumentLinkParams,
    ) -> Result<Option<Vec<DocumentLink>>> {
        params.text_document.uri =
            crate::lsp_types_interop::canonicalize_uri(&params.text_document.uri);
        let links = document_link::handle_document_link(
            Arc::clone(&self.state),
            params,
            self.client.clone(),
            Arc::clone(&self.config),
        )
        .await;
        Ok(Some(links))
    }

    #[tracing::instrument(skip(self, params), fields(uri = ?params.text_document.uri))]
    async fn diagnostic(
        &self,
        params: DocumentDiagnosticParams,
    ) -> Result<DocumentDiagnosticReportResult> {
        let uri = crate::lsp_types_interop::canonicalize_uri(&params.text_document.uri);
        tracing::info!("diagnostic request for: {:?}", uri);

        let items = diagnostics::handle_diagnostics(
            Arc::clone(&self.state),
            &uri,
            self.client.clone(),
            Arc::clone(&self.config),
        )
        .await;

        tracing::info!("returning {} diagnostics", items.len());

        Ok(DocumentDiagnosticReportResult::Report(
            DocumentDiagnosticReport::Full(RelatedFullDocumentDiagnosticReport {
                related_documents: None,
                full_document_diagnostic_report: FullDocumentDiagnosticReport {
                    result_id: None,
                    items,
                },
            }),
        ))
    }

    #[tracing::instrument(skip(self, params), fields(command = %params.command))]
    async fn execute_command(
        &self,
        params: ExecuteCommandParams,
    ) -> Result<Option<serde_json::Value>> {
        tracing::info!("execute_command: {:?}", params.command);

        if params.command == commands::UPDATE_ALL_OUTDATED
            && let Some(args) = params.arguments.first()
            && let Ok(update_args) = serde_json::from_value::<UpdateAllOutdatedArgs>(args.clone())
        {
            self.execute_update_all_outdated(
                crate::lsp_types_interop::canonicalize_uri(&update_args.uri),
                update_args.scope,
            )
            .await;
        }

        if params.command == commands::PIN_ALL_TO_SHA
            && let Some(args) = params.arguments.first()
            && let Ok(pin_args) = serde_json::from_value::<PinAllToShaArgs>(args.clone())
        {
            self.execute_pin_all_to_sha(crate::lsp_types_interop::canonicalize_uri(&pin_args.uri))
                .await;
        }

        Ok(None)
    }
}

impl Backend {
    /// Warns the client that a bulk command refused to apply anything.
    async fn warn_bulk_refused(&self, command: BulkCommand, refusal: BulkRefusal) {
        self.client
            .show_message(MessageType::WARNING, command.refusal_message(refusal))
            .await;
    }

    /// Recomputes and applies the batch, version-guarded `WorkspaceEdit` for
    /// `deps-lsp.updateAllOutdated`.
    ///
    /// Refuses to act — no-op plus a `window/showMessage` — unless all of:
    /// - the document is present in `state` (never calls `ensure_document_loaded` — a
    ///   client-supplied URI must not trigger a cold disk read here);
    /// - [`DocumentState::is_ready_for_batch_update`](crate::document::DocumentState::is_ready_for_batch_update)
    ///   holds: `loading_state` is not `Loading`, and it has a known LSP `version`
    ///   (`None` means this state was populated from disk after a missed `didOpen` —
    ///   server restart/crash — where the client's buffer may hold unsaved edits disk
    ///   does not reflect). The same predicate gates whether `handlers::code_lens` even
    ///   renders the lens, so a visible lens never leads to this refusal;
    /// - the ecosystem and parse result are resolvable (in practice always true once
    ///   the above hold — surfaced with the same message as the conditions above, since
    ///   the caller cannot act on the difference);
    /// - recomputing the edits at click time still finds at least one outdated,
    ///   safely-editable dependency — a distinct, non-`WARNING` message covers the case
    ///   where the document changed between the lens render and this click.
    ///
    /// The edits are recomputed from the current document, not baked into the lens
    /// arguments, so a lens computed at T and clicked at T+n reflects the state at click
    /// time. Applying them goes through [`Self::apply_batch_edit`], which refuses a plan the
    /// document has moved past.
    async fn execute_update_all_outdated(&self, uri: Uri, scope: UpdateScope) {
        let (policy, fetch_timeout) = {
            let config = self.config.read().await;
            (
                UpdateAllPolicy::from_config(&config),
                config.policy.cache.fetch_timeout,
            )
        };
        let Some(mut input) = UpdateAllInput::read(&self.state, &uri, policy) else {
            self.warn_bulk_refused(BulkCommand::UpdateAllOutdated, BulkRefusal::NotReady)
                .await;
            return;
        };

        input.look_up_gossip(&self.state, fetch_timeout).await;
        let version = input.version();
        let Some(edits) = update_all_edits(Arc::new(input), scope).await else {
            self.warn_bulk_refused(BulkCommand::UpdateAllOutdated, BulkRefusal::NotReady)
                .await;
            return;
        };

        if edits.is_empty() {
            // Not a failure — the document changed since the lens render, or the command
            // is stale. Still worth a message: a silent no-op reads as a broken button (§4.6).
            self.client
                .show_message(
                    MessageType::INFO,
                    "deps-lsp: no outdated dependencies to update",
                )
                .await;
            return;
        }

        self.apply_batch_edit(&uri, version, edits, BulkCommand::UpdateAllOutdated)
            .await;
    }

    /// Applies `edits`, planned at `planned`, via `workspace/applyEdit`, warning the client
    /// through `window/showMessage` on refusal, rejection, error, or timeout.
    ///
    /// Shared by [`Self::execute_update_all_outdated`] and (when the `github-actions`
    /// feature is enabled) `execute_pin_all_to_sha` (issue #633): both bulk commands
    /// recompute their own edits, but converge on identical apply/response handling.
    /// `command` picks the wording of the user-facing messages (critic M2: they must not say
    /// "dependency updates" for a command that updates nothing, e.g. `deps-lsp.pinAllToSha`).
    ///
    /// When the client advertises `workspace.workspaceEdit.documentChanges`, the edit carries
    /// `planned`, so the client rejects it if its buffer moved. The plain `changes` map carries
    /// no version, so the edit is refused, not delayed, once the committed version differs from
    /// `planned` or the client has announced a newer one that is not committed yet (#2211).
    async fn apply_batch_edit(
        &self,
        uri: &Uri,
        planned: PlannedRevision,
        edits: Vec<TextEdit>,
        command: BulkCommand,
    ) {
        let supports_document_changes = self
            .client_capabilities
            .read()
            .await
            .as_ref()
            .and_then(|c| c.workspace.as_ref())
            .and_then(|w| w.workspace_edit.as_ref())
            .and_then(|we| we.document_changes)
            .unwrap_or(false);

        // After the last await before `apply_edit`.
        if !self.state.is_plan_current(uri, planned) {
            tracing::debug!(
                ?uri,
                ?command,
                "document moved since the edits were planned"
            );
            self.warn_bulk_refused(command, BulkRefusal::DocumentChanged)
                .await;
            return;
        }

        let edit = build_batch_workspace_edit(
            uri,
            Some(planned.version().get()),
            edits,
            supports_document_changes,
        );
        let what = command.batch_noun();
        match tokio::time::timeout(CLIENT_REFRESH_TIMEOUT, self.client.apply_edit(edit)).await {
            Ok(Ok(response)) if response.applied => {}
            Ok(Ok(response)) => {
                tracing::warn!(
                    "workspace/applyEdit for {:?} was rejected: {:?}",
                    uri,
                    response.failure_reason
                );
                self.client
                    .show_message(
                        MessageType::WARNING,
                        format!("deps-lsp: failed to apply {what}"),
                    )
                    .await;
            }
            Ok(Err(e)) => {
                tracing::error!("Failed to apply edit for {:?}: {:?}", uri, e);
                self.client
                    .show_message(
                        MessageType::WARNING,
                        format!("deps-lsp: failed to apply {what}"),
                    )
                    .await;
            }
            Err(_) => {
                tracing::warn!(
                    "apply_edit for {:?} timed out after {CLIENT_REFRESH_TIMEOUT:?}",
                    uri
                );
                self.client
                    .show_message(
                        MessageType::WARNING,
                        format!(
                            "deps-lsp: the editor did not respond to the {what} within {CLIENT_REFRESH_TIMEOUT:?}"
                        ),
                    )
                    .await;
            }
        }
    }

    /// Recomputes and applies the batch, version-guarded `WorkspaceEdit` for
    /// `deps-lsp.pinAllToSha` (issue #633, generalized cross-ecosystem in #640) — the
    /// bulk counterpart of [`Self::execute_update_all_outdated`], sharing its readiness
    /// contract (see that method's doc comment) but sourcing edits from
    /// [`deps_core::ParsedManifest::collect_pin_all_to_sha_edits`] instead of
    /// `deps_core::collect_update_all_edits`. Dispatched through the resolved
    /// `Arc<dyn Ecosystem>` for every document's own ecosystem — an ecosystem with no
    /// mutable-ref pin concept simply returns no edits from the trait default, taking
    /// the same "nothing to pin" INFO path below rather than a distinct refusal.
    #[expect(
        clippy::await_holding_invalid_type,
        reason = "the document guard is dropped before every await"
    )]
    async fn execute_pin_all_to_sha(&self, uri: Uri) {
        let Some(doc) = self.state.get_document(&uri) else {
            self.warn_bulk_refused(BulkCommand::PinAllToSha, BulkRefusal::NotReady)
                .await;
            return;
        };

        if !doc.is_ready_for_batch_update() {
            drop(doc);
            self.warn_bulk_refused(BulkCommand::PinAllToSha, BulkRefusal::NotReady)
                .await;
            return;
        }

        let Some(ecosystem) = self.state.ecosystem_registry.get(doc.ecosystem) else {
            tracing::warn!("Unknown ecosystem for {:?}", uri);
            drop(doc);
            self.warn_bulk_refused(BulkCommand::PinAllToSha, BulkRefusal::NotReady)
                .await;
            return;
        };

        let Some(manifest) = doc.manifest() else {
            tracing::warn!("No parse result for {:?}", uri);
            drop(doc);
            self.warn_bulk_refused(BulkCommand::PinAllToSha, BulkRefusal::NotReady)
                .await;
            return;
        };

        let versions = deps_core::VersionData::new(
            &doc.signals.cached_versions,
            &doc.signals.resolved_versions,
        );
        let edits = manifest.collect_pin_all_to_sha_edits(versions);
        let version = doc.revision().planned();
        drop(doc);
        let Some(version) = version else {
            self.warn_bulk_refused(BulkCommand::PinAllToSha, BulkRefusal::NotReady)
                .await;
            return;
        };

        if edits.is_empty() {
            // M1 (#640): dispatched unconditionally for every ecosystem, so this log line
            // distinguishes "nothing to pin" from a misrouted/stale command — the
            // client-facing message can't say that.
            tracing::debug!(ecosystem = ecosystem.id(), "pinAllToSha: no edits");
            self.client
                .show_message(
                    MessageType::INFO,
                    format!(
                        "deps-lsp: no mutable-tag {} to pin to commit SHA",
                        ecosystem.pin_all_to_sha_noun().plural
                    ),
                )
                .await;
            return;
        }

        self.apply_batch_edit(&uri, version, edits, BulkCommand::PinAllToSha)
            .await;
    }
}

/// The two bulk-edit commands, so user-facing messages name what each one actually does.
#[derive(Debug, Clone, Copy)]
enum BulkCommand {
    UpdateAllOutdated,
    PinAllToSha,
}

impl BulkCommand {
    /// What the command's batch contains.
    const fn batch_noun(self) -> &'static str {
        match self {
            Self::UpdateAllOutdated => "dependency updates",
            Self::PinAllToSha => "SHA pins",
        }
    }

    /// The warning shown when the command refuses to apply anything.
    const fn refusal_message(self, refusal: BulkRefusal) -> &'static str {
        match (self, refusal) {
            (Self::UpdateAllOutdated, BulkRefusal::NotReady) => {
                "deps-lsp: dependency data is not ready for this document"
            }
            (Self::PinAllToSha, BulkRefusal::NotReady) => {
                "deps-lsp: this document is not ready for SHA pinning"
            }
            (Self::UpdateAllOutdated, BulkRefusal::DocumentChanged) => {
                "deps-lsp: the document changed, no dependency updates were applied; run the command again"
            }
            (Self::PinAllToSha, BulkRefusal::DocumentChanged) => {
                "deps-lsp: the document changed, no SHA pins were applied; run the command again"
            }
        }
    }
}

/// Why a bulk command refused to apply anything.
#[derive(Debug, Clone, Copy)]
enum BulkRefusal {
    /// The document or its data cannot be planned from yet.
    NotReady,
    /// The document moved after the edits were planned.
    DocumentChanged,
}

/// Arguments for `deps-lsp.updateAllOutdated` — the URI and the optional scope. Ranges are recomputed at
/// execution time (see `Backend::execute_update_all_outdated`), never baked into the
/// command arguments.
#[derive(serde::Deserialize)]
struct UpdateAllOutdatedArgs {
    uri: Uri,
    /// Absent means every update, so a command issued before scoped lenses existed still works.
    #[serde(default)]
    scope: UpdateScope,
}

/// Arguments for `deps-lsp.pinAllToSha` (issue #633) — the URI only, same shape and
/// rationale as [`UpdateAllOutdatedArgs`]: edits are recomputed at execution time (see
/// `Backend::execute_pin_all_to_sha`), never baked into the command arguments.
#[derive(serde::Deserialize)]
struct PinAllToShaArgs {
    uri: Uri,
}

/// Builds the `WorkspaceEdit` for a bulk command (`deps-lsp.updateAllOutdated`,
/// `deps-lsp.pinAllToSha`) from its already-computed `edits`.
///
/// Emits `document_changes` (versioned per `TextDocumentEdit`) when
/// `supports_document_changes` is `true` — gated on the client's
/// `workspace.workspaceEdit.documentChanges` capability — and falls back to the untyped
/// `changes` map otherwise.
fn build_batch_workspace_edit(
    uri: &Uri,
    version: Option<i32>,
    edits: Vec<TextEdit>,
    supports_document_changes: bool,
) -> WorkspaceEdit {
    if supports_document_changes {
        WorkspaceEdit {
            document_changes: Some(DocumentChanges::Edits(vec![TextDocumentEdit {
                text_document: OptionalVersionedTextDocumentIdentifier {
                    uri: uri.clone(),
                    version,
                },
                edits: edits.into_iter().map(OneOf::Left).collect(),
            }])),
            ..Default::default()
        }
    } else {
        let mut changes = HashMap::new();
        changes.insert(uri.clone(), edits);
        WorkspaceEdit {
            changes: Some(changes),
            ..Default::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lockfile_presence_is_absent_only_when_nothing_exists() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("Cargo.lock");
        std::fs::write(&file, "").unwrap();
        let directory = dir.path().join("package-lock.json");
        std::fs::create_dir(&directory).unwrap();

        assert_eq!(LockfilePresence::of(&file), LockfilePresence::Present);
        assert_eq!(LockfilePresence::of(&directory), LockfilePresence::Present);
        assert_eq!(
            LockfilePresence::of(&dir.path().join("missing.lock")),
            LockfilePresence::Absent
        );
    }

    #[cfg(any(
        feature = "cargo",
        feature = "dart",
        feature = "deno",
        feature = "npm",
        feature = "swift"
    ))]
    use deps_core::NormalizedName;
    #[cfg(feature = "cargo")]
    use deps_core::policy_config::FetchConcurrency;
    #[cfg(feature = "cargo")]
    use deps_core::policy_config::FetchTimeout;

    use std::assert_matches;
    use tower_lsp_server::ls_types::Range;

    /// Awaits the next server-to-client JSON-RPC message sent through `socket`, panicking
    /// if none arrives within a bounded timeout.
    ///
    /// Only reliable for a message that is one of `tower-lsp-server` 0.23.0's four
    /// `_unchecked` `Client` methods — `show_message`, `show_message_request`,
    /// `log_message`, `telemetry_event` — which enqueue onto this loopback channel
    /// unconditionally. Every other `Client` method (`apply_edit`,
    /// `publish_diagnostics`, `register_capability`, the `*_refresh` requests, ...) goes
    /// through `send_notification`/`send_request`, which is gated on `State::Initialized`
    /// and silently drops/refuses instead of enqueueing when the test `Backend` was never
    /// `initialize`d (as these tests' `Backend`s never are) — a timeout waiting on one of
    /// those means the gate suppressed it, not that the code path under test never ran.
    ///
    /// Gated to match its callers, to avoid `dead_code`: `cargo` tests run on every OS,
    /// the `github-actions`-only ones are `not(windows)`.
    #[cfg(any(feature = "cargo", all(not(windows), feature = "github-actions")))]
    async fn next_client_message(
        socket: &mut tower_lsp_server::ClientSocket,
    ) -> tower_lsp_server::jsonrpc::Request {
        use futures::StreamExt as _;
        // Twice `CLIENT_REFRESH_TIMEOUT`: inert today (the messages this helper awaits
        // are unchecked and enqueue near-instantly), but keeps this bound clearly above
        // `apply_batch_edit`'s own `CLIENT_REFRESH_TIMEOUT`-bounded `apply_edit` wait in
        // case a future test ever chains through that gated path too.
        tokio::time::timeout(CLIENT_REFRESH_TIMEOUT * 2, socket.next())
            .await
            .expect("no server-to-client message observed within the timeout")
            .expect("client socket closed before sending a message")
    }

    /// Extracts the `message` field of a captured `window/showMessage` notification.
    ///
    /// Gated for the same reason as `next_client_message`.
    #[cfg(any(feature = "cargo", all(not(windows), feature = "github-actions")))]
    fn show_message_text(message: &tower_lsp_server::jsonrpc::Request) -> String {
        assert_eq!(message.method(), "window/showMessage");
        let params: tower_lsp_server::ls_types::ShowMessageParams = serde_json::from_value(
            message
                .params()
                .expect("window/showMessage must carry params")
                .clone(),
        )
        .unwrap();
        params.message
    }

    /// An initialized server whose client advertises `capabilities` and answers every
    /// `workspace/applyEdit`; the returned channel reports, in arrival order,
    /// `"workspace/applyEdit"` or the text of each `window/showMessage`.
    #[cfg(any(feature = "cargo", all(not(windows), feature = "github-actions")))]
    async fn answering_client(
        capabilities: tower_lsp_server::ls_types::ClientCapabilities,
    ) -> (
        tower_lsp_server::LspService<Backend>,
        tokio::sync::mpsc::UnboundedReceiver<String>,
    ) {
        answering_client_over(ServerState::new(), capabilities).await
    }

    /// [`answering_client`] over a prepared `state`.
    #[cfg(any(feature = "cargo", all(not(windows), feature = "github-actions")))]
    async fn answering_client_over(
        state: ServerState,
        capabilities: tower_lsp_server::ls_types::ClientCapabilities,
    ) -> (
        tower_lsp_server::LspService<Backend>,
        tokio::sync::mpsc::UnboundedReceiver<String>,
    ) {
        use futures::{SinkExt as _, StreamExt as _};
        use tower::Service as _;
        let (mut service, socket) =
            tower_lsp_server::LspService::build(|client| Backend::with_state(client, state))
                .finish();
        let (mut requests, mut responses) = socket.split();
        let (seen, methods) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Some(message) = requests.next().await {
                let method = message.method().to_string();
                if let Some(id) = message.id().cloned() {
                    let reply = tower_lsp_server::jsonrpc::Response::from_ok(
                        id,
                        serde_json::json!({ "applied": true }),
                    );
                    responses.send(reply).await.unwrap();
                }
                match method.as_str() {
                    "workspace/applyEdit" => {
                        let _ = seen.send(method);
                    }
                    "window/showMessage" => {
                        let _ = seen.send(show_message_text(&message));
                    }
                    _ => {}
                }
            }
        });
        let init = tower_lsp_server::jsonrpc::Request::build("initialize")
            .id(1_i64)
            .params(
                serde_json::to_value(InitializeParams {
                    capabilities,
                    ..Default::default()
                })
                .unwrap(),
            )
            .finish();
        assert!(service.call(init).await.unwrap().is_some_and(|r| r.is_ok()));
        (service, methods)
    }

    #[cfg(any(feature = "cargo", all(not(windows), feature = "github-actions")))]
    use deps_core::test_util::hold_blocking_pool;
    #[cfg(all(not(windows), feature = "github-actions"))]
    use deps_core::test_util::run_with_one_blocking_thread;

    /// Runs `command` on the committed version 1, again while a `didChange` to version 2 has
    /// been dispatched (polled once) but not committed, and again after a close and a reload.
    #[cfg(any(feature = "cargo", all(not(windows), feature = "github-actions")))]
    async fn assert_pending_change_refuses_command(
        backend: &Backend,
        methods: &mut tokio::sync::mpsc::UnboundedReceiver<String>,
        uri: &Uri,
        command: ExecuteCommandParams,
        refusal: &str,
        reseed: impl Fn(),
    ) {
        use tower_lsp_server::ls_types::{
            DidChangeTextDocumentParams, DidCloseTextDocumentParams,
            TextDocumentContentChangeEvent, TextDocumentIdentifier,
            VersionedTextDocumentIdentifier,
        };
        async fn next(methods: &mut tokio::sync::mpsc::UnboundedReceiver<String>) -> String {
            tokio::time::timeout(CLIENT_REFRESH_TIMEOUT * 2, methods.recv())
                .await
                .expect("no message from the server")
                .expect("client drainer stopped")
        }

        reseed();
        assert_eq!(backend.execute_command(command.clone()).await, Ok(None));
        assert_eq!(next(methods).await, "workspace/applyEdit", "control");

        let content = backend.state.get_document(uri).unwrap().content.clone();
        let parse_held = hold_blocking_pool();
        let mut change = Box::pin(backend.did_change(DidChangeTextDocumentParams {
            text_document: VersionedTextDocumentIdentifier {
                uri: uri.clone(),
                version: 2,
            },
            content_changes: vec![TextDocumentContentChangeEvent {
                range: None,
                range_length: None,
                text: format!("\n\n{content}"),
            }],
        }));
        assert_matches!(futures::poll!(change.as_mut()), std::task::Poll::Pending);
        drop(parse_held);
        assert_eq!(
            backend.state.get_document(uri).unwrap().version,
            Some(1),
            "premise: the change is not committed"
        );

        assert_eq!(backend.execute_command(command.clone()).await, Ok(None));
        assert_eq!(next(methods).await, refusal);
        drop(change);

        backend
            .did_close(DidCloseTextDocumentParams {
                text_document: TextDocumentIdentifier { uri: uri.clone() },
            })
            .await;
        reseed();
        assert_eq!(backend.execute_command(command).await, Ok(None));
        assert_eq!(
            next(methods).await,
            "workspace/applyEdit",
            "a reopen at a lower version must not stay refused"
        );
    }

    #[test]
    fn test_server_capabilities() {
        let caps = Backend::server_capabilities();

        assert!(caps.text_document_sync.is_some());

        assert!(caps.completion_provider.is_some());
        let completion = caps.completion_provider.unwrap();
        assert!(!completion.resolve_provider.unwrap());

        assert!(caps.hover_provider.is_some());

        assert!(caps.inlay_hint_provider.is_some());

        assert!(caps.diagnostic_provider.is_some());

        let folders = caps.workspace.and_then(|w| w.workspace_folders).unwrap();
        assert_eq!(folders.change_notifications, Some(OneOf::Left(true)));
    }

    #[tokio::test]
    async fn test_backend_creation() {
        let (_service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
    }

    #[test]
    fn test_server_capabilities_text_document_sync() {
        let caps = Backend::server_capabilities();

        match caps.text_document_sync {
            Some(TextDocumentSyncCapability::Kind(kind)) => {
                assert_eq!(kind, TextDocumentSyncKind::FULL);
            }
            _ => panic!("Expected text document sync kind to be FULL"),
        }
    }

    #[test]
    fn test_server_capabilities_completion_triggers() {
        let caps = Backend::server_capabilities();

        let completion = caps
            .completion_provider
            .expect("completion provider should exist");
        let triggers = completion
            .trigger_characters
            .expect("trigger characters should exist");

        assert!(triggers.contains(&"\"".to_string()));
        assert!(triggers.contains(&"=".to_string()));
        assert!(triggers.contains(&".".to_string()));
        assert_eq!(triggers.len(), 3);
    }

    #[test]
    fn test_server_capabilities_code_actions() {
        let caps = Backend::server_capabilities();

        match caps.code_action_provider {
            Some(CodeActionProviderCapability::Options(opts)) => {
                let kinds = opts
                    .code_action_kinds
                    .expect("code action kinds should exist");
                assert!(kinds.contains(&tower_lsp_server::ls_types::CodeActionKind::REFACTOR));
                assert!(kinds.contains(&tower_lsp_server::ls_types::CodeActionKind::QUICKFIX));
            }
            _ => panic!("Expected code action provider options"),
        }
    }

    #[test]
    fn test_server_capabilities_diagnostics_config() {
        let caps = Backend::server_capabilities();

        match caps.diagnostic_provider {
            Some(DiagnosticServerCapabilities::Options(opts)) => {
                assert_eq!(opts.identifier, Some("deps".to_string()));
                assert!(!opts.inter_file_dependencies);
                assert!(!opts.workspace_diagnostics);
            }
            _ => panic!("Expected diagnostic options"),
        }
    }

    #[tokio::test]
    async fn test_backend_state_initialization() {
        let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
        let backend = service.inner();

        assert_eq!(backend.state.documents.len(), 0);
    }

    #[tokio::test]
    async fn test_backend_config_initialization() {
        let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
        let backend = service.inner();

        let config = backend.config.read().await;
        assert!(config.inlay_hints.enabled);
    }

    /// #1090 S2: `did_change_watched_files` used a bare `change.uri.to_file_path()` on a
    /// client-supplied URI, accepting a non-`file:` scheme, a remote host, or (via
    /// `untitled:Cargo.lock`) a relative path. Seeds the lock file cache with a real entry,
    /// then proves a malicious-scheme/host `FileEvent` naming the same real path does not
    /// invalidate it, while an ordinary `file:` event for the same path does (positive
    /// control proving the fixture itself is live).
    ///
    /// Note on this test's `"file://attacker.example"` case and the guard-gap follow-up fix
    /// in `lsp_types_interop::from_lsp_uri`: this case's malicious `Uri` is built via
    /// `Uri::from_file_path(&lockfile_path).as_str().strip_prefix("file://")`, and
    /// `ls_types::Uri::from_file_path` always percent-encodes a Windows drive letter's colon
    /// (`C:` becomes `C%3A`, verified against `ls-types` 0.0.6's `ASCII_SET`/`from_file_path`
    /// source). A percent-encoded colon is never a bare 2-character `is_windows_drive_letter`
    /// segment, so this construction never reproduces
    /// `SyntaxViolation::FileWithHostAndWindowsDrive` and this case would not have failed on
    /// `windows-latest` CI even before `from_lsp_uri` was hardened — it is not a false
    /// negative, it is simply the wrong construction to exercise that specific bypass. It is
    /// kept as-is because it still verifies the ordinary "remote host with an intact path is
    /// rejected" case that `from_lsp_uri` also covers. The drive-letter bypass itself (a raw,
    /// unencoded-colon wire-format URI, which a malicious client is not obligated to
    /// percent-encode) is covered platform-independently by
    /// `lsp_types_interop::tests::test_from_lsp_uri_rejects_windows_drive_host_bypass`, which
    /// `did_change_watched_files` transitively relies on since it calls `from_lsp_uri` before
    /// this cache-invalidation logic ever runs.
    #[cfg(feature = "cargo")]
    #[tokio::test]
    async fn test_did_change_watched_files_rejects_malicious_uri() {
        use tower_lsp_server::ls_types::{FileChangeType, FileEvent};

        let temp_dir = tempfile::tempdir().unwrap();
        let lockfile_path = temp_dir.path().join("Cargo.lock");
        std::fs::write(
            &lockfile_path,
            "# This file is automatically @generated by Cargo.\nversion = 3\n",
        )
        .unwrap();

        let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
        let backend = service.inner();
        let ecosystem = backend
            .state
            .ecosystem_registry
            .get(deps_core::EcosystemId::Cargo)
            .unwrap();
        let provider = ecosystem.lockfile_provider().unwrap();

        backend
            .state
            .lockfile_cache
            .get_or_parse(provider.as_ref(), &lockfile_path)
            .await
            .unwrap();
        assert_eq!(
            backend.state.lockfile_cache.len(),
            1,
            "test premise: the cache must hold the seeded entry"
        );

        let file_uri = Uri::from_file_path(&lockfile_path).unwrap();
        let path_part = file_uri.as_str().strip_prefix("file://").unwrap();

        for prefix in [
            "untitled:",
            "https://attacker.example",
            "file://attacker.example",
        ] {
            let uri: Uri = format!("{prefix}{path_part}").parse().unwrap();
            backend
                .did_change_watched_files(DidChangeWatchedFilesParams {
                    changes: vec![FileEvent {
                        uri,
                        typ: FileChangeType::CHANGED,
                    }],
                })
                .await;
            assert_eq!(
                backend.state.lockfile_cache.len(),
                1,
                "a malicious-scheme/host URI ({prefix}) must not invalidate a real cache entry"
            );
        }

        backend
            .did_change_watched_files(DidChangeWatchedFilesParams {
                changes: vec![FileEvent {
                    uri: file_uri,
                    typ: FileChangeType::CHANGED,
                }],
            })
            .await;
        assert_eq!(
            backend.state.lockfile_cache.len(),
            0,
            "an ordinary file: URI for the same real path must still invalidate the cache"
        );
    }

    /// Issue #590 end-to-end: an on-disk `pnpm-workspace.yaml` change, delivered via
    /// `workspace/didChangeWatchedFiles`, must reparse an already-open `package.json` that
    /// references its catalog — not just refresh cached resolved versions the way a lock
    /// file change does (`Self::handle_lockfile_change`), since catalog resolution is baked
    /// into the parse result itself (see `Self::handle_watched_config_change`'s doc).
    #[cfg(feature = "npm")]
    #[tokio::test]
    async fn test_watched_config_change_reparses_open_document_with_catalog_dependency() {
        use tower_lsp_server::ls_types::{
            FileChangeType, FileEvent, HoverContents, Position, TextDocumentIdentifier,
            TextDocumentItem, TextDocumentPositionParams,
        };

        let temp_dir = tempfile::tempdir().unwrap();
        let workspace_path = temp_dir.path().join("pnpm-workspace.yaml");
        std::fs::write(&workspace_path, "catalog:\n  react: ^17.0.0\n").unwrap();

        let manifest_path = temp_dir.path().join("package.json");
        let content = r#"{"dependencies": {"react": "catalog:"}}"#;
        std::fs::write(&manifest_path, content).unwrap();
        let uri = Uri::from_file_path(&manifest_path).unwrap();

        let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
        let backend = service.inner();

        backend
            .did_open(DidOpenTextDocumentParams {
                text_document: TextDocumentItem {
                    uri: uri.clone(),
                    language_id: "json".to_string(),
                    version: 1,
                    text: content.to_string(),
                },
            })
            .await;

        let hover_params = |uri: Uri| HoverParams {
            text_document_position_params: TextDocumentPositionParams {
                text_document: TextDocumentIdentifier { uri },
                position: Position::new(0, 20), // inside "react"'s name
            },
            work_done_progress_params: Default::default(),
        };

        let hover = backend
            .hover(hover_params(uri.clone()))
            .await
            .unwrap()
            .expect("hover must fire for a catalog-resolved dependency");
        let HoverContents::Markup(before) = hover.contents else {
            panic!("expected markup hover contents");
        };
        assert!(before.value.contains("^17.0.0"), "{}", before.value);

        // Ensure a distinguishable mtime on filesystems with coarse timestamp resolution
        // (matches `mtime_cache::tests::forward_mtime_bump_invalidates`).
        let future = std::time::SystemTime::now() + std::time::Duration::from_secs(2);
        std::fs::write(&workspace_path, "catalog:\n  react: ^18.3.0\n").unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&workspace_path)
            .unwrap()
            .set_modified(future)
            .unwrap();

        backend
            .did_change_watched_files(DidChangeWatchedFilesParams {
                changes: vec![FileEvent {
                    uri: Uri::from_file_path(&workspace_path).unwrap(),
                    typ: FileChangeType::CHANGED,
                }],
            })
            .await;

        let hover = backend
            .hover(hover_params(uri))
            .await
            .unwrap()
            .expect("hover must still fire after reparse");
        let HoverContents::Markup(after) = hover.contents else {
            panic!("expected markup hover contents");
        };
        assert!(
            after.value.contains("^18.3.0"),
            "watched config file change did not trigger a reparse of the open document: {}",
            after.value
        );
    }

    /// #2405: a `settings.gradle` change reparses the open build scripts it governs. Every
    /// dependency stays claimed by a private repository, so nothing is fetched.
    #[cfg(feature = "gradle")]
    #[tokio::test]
    async fn test_settings_gradle_change_reparses_governed_build_script() {
        use tower_lsp_server::ls_types::{FileChangeType, FileEvent, TextDocumentItem};

        let settings_for = |host: &str| {
            format!(
                "dependencyResolutionManagement {{ repositories {{ maven {{ url 'https://{host}/m2'; content {{ includeGroup 'com.acme' }} }} }} }}\n"
            )
        };
        let temp_dir = tempfile::tempdir().unwrap();
        let settings = temp_dir.path().join("settings.gradle");
        std::fs::write(&settings, settings_for("one.example")).unwrap();
        let manifest = temp_dir.path().join("app/build.gradle");
        std::fs::create_dir(manifest.parent().unwrap()).unwrap();
        let content = "dependencies { implementation 'com.acme:secret:1.0' }\n";
        std::fs::write(&manifest, content).unwrap();
        let uri = Uri::from_file_path(&manifest).unwrap();

        let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
        let backend = service.inner();
        backend
            .did_open(DidOpenTextDocumentParams {
                text_document: TextDocumentItem {
                    uri: uri.clone(),
                    language_id: "groovy".to_string(),
                    version: 1,
                    text: content.to_string(),
                },
            })
            .await;
        let key = crate::lsp_types_interop::canonicalize_uri(&uri);
        let source = || {
            let document = backend.state.get_document(&key).expect("open document");
            let parsed = document.parse_result().expect("parsed document");
            parsed.dependencies()[0].source()
        };
        let claimed_by = |host: &str| deps_core::parser::DependencySource::CustomRegistry {
            url: format!("https://{host}/m2"),
        };
        assert_eq!(source(), claimed_by("one.example"));

        std::fs::write(&settings, settings_for("second.example")).unwrap();
        backend
            .did_change_watched_files(DidChangeWatchedFilesParams {
                changes: vec![FileEvent {
                    uri: Uri::from_file_path(&settings).unwrap(),
                    typ: FileChangeType::CHANGED,
                }],
            })
            .await;

        assert_eq!(source(), claimed_by("second.example"));
    }

    /// Issue #1232 end-to-end: a single `.npmrc` `didChangeWatchedFiles` event must reparse
    /// EVERY open document whose ecosystem watches `.npmrc` — not just whichever ecosystem a
    /// single-winner `for_watched_config` lookup happened to resolve to
    /// (`EcosystemRegistry::for_watched_config` now returns a `Vec`, see
    /// `ecosystem_registry.rs::test_for_watched_config_fans_out_to_all_matching_ecosystems`
    /// for the routing-layer proof). Opens both an npm `package.json` and a Deno `deno.json`
    /// referencing the same scoped package (Deno via an `npm:` specifier, which resolves
    /// `.npmrc` through the same `deps_npm::config` machinery `NpmEcosystem` uses), starts
    /// both unresolvable (`.npmrc` names an invalid registry URL, so hover has no live
    /// version data), then edits `.npmrc` to add a valid alternate-registry index and fires
    /// one `.npmrc` change event. Both documents' hover must pick up the live version list —
    /// proving both ecosystems' open documents were reparsed from that single event, not just
    /// one.
    #[cfg(all(feature = "npm", feature = "deno"))]
    #[tokio::test]
    async fn test_watched_config_change_reparses_all_matching_ecosystems_1232() {
        use tower_lsp_server::ls_types::{
            FileChangeType, FileEvent, HoverContents, Position, TextDocumentIdentifier,
            TextDocumentItem, TextDocumentPositionParams,
        };

        let mut alt_server = mockito::Server::new_async().await;
        let alt_mock = alt_server
            .mock("GET", "/@acme-corp/secretpkg")
            .with_status(200)
            .with_body(r#"{"versions": {"1.0.0": {}, "2.0.0": {}}}"#)
            .expect_at_least(1)
            .create_async()
            .await;

        let temp_dir = tempfile::tempdir().unwrap();
        let npmrc_path = temp_dir.path().join(".npmrc");
        std::fs::write(&npmrc_path, "@acme-corp:registry=not-a-valid-url\n").unwrap();

        let npm_manifest_path = temp_dir.path().join("package.json");
        let npm_content = r#"{"dependencies": {"@acme-corp/secretpkg": "^1.0.0"}}"#;
        std::fs::write(&npm_manifest_path, npm_content).unwrap();
        let npm_uri = Uri::from_file_path(&npm_manifest_path).unwrap();

        let deno_manifest_path = temp_dir.path().join("deno.json");
        let deno_content = r#"{"imports": {"secret": "npm:@acme-corp/secretpkg@^1.0.0"}}"#;
        std::fs::write(&deno_manifest_path, deno_content).unwrap();
        let deno_uri = Uri::from_file_path(&deno_manifest_path).unwrap();

        let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
        let backend = service.inner();

        // Workspace-declared registries must be allowed for the `.npmrc` alternate index
        // (a loopback mockito URL) to be resolved at all.
        backend
            .did_change_configuration(DidChangeConfigurationParams {
                settings: serde_json::json!({ "registries": { "workspace_registries": "all" } }),
            })
            .await;

        backend
            .did_open(DidOpenTextDocumentParams {
                text_document: TextDocumentItem {
                    uri: npm_uri.clone(),
                    language_id: "json".to_string(),
                    version: 1,
                    text: npm_content.to_string(),
                },
            })
            .await;
        backend
            .did_open(DidOpenTextDocumentParams {
                text_document: TextDocumentItem {
                    uri: deno_uri.clone(),
                    language_id: "json".to_string(),
                    version: 1,
                    text: deno_content.to_string(),
                },
            })
            .await;

        let hover_params = |uri: Uri, character: u32| HoverParams {
            text_document_position_params: TextDocumentPositionParams {
                text_document: TextDocumentIdentifier { uri },
                position: Position::new(0, character),
            },
            work_done_progress_params: Default::default(),
        };
        // Character offsets land inside each manifest's `@acme-corp/secretpkg` name range.
        let npm_before = backend
            .hover(hover_params(npm_uri.clone(), 25))
            .await
            .unwrap()
            .expect("npm hover must fire");
        let HoverContents::Markup(npm_before) = npm_before.contents else {
            panic!("expected markup hover contents");
        };
        assert!(
            !npm_before.value.contains("2.0.0"),
            "npm hover must have no live version data before .npmrc resolves an index: {}",
            npm_before.value
        );

        let deno_before = backend
            .hover(hover_params(deno_uri.clone(), 35))
            .await
            .unwrap()
            .expect("deno hover must fire");
        let HoverContents::Markup(deno_before) = deno_before.contents else {
            panic!("expected markup hover contents");
        };
        assert!(
            !deno_before.value.contains("2.0.0"),
            "deno hover must have no live version data before .npmrc resolves an index: {}",
            deno_before.value
        );

        // Ensure a distinguishable mtime on filesystems with coarse timestamp resolution
        // (matches `mtime_cache::tests::forward_mtime_bump_invalidates`).
        let future = std::time::SystemTime::now() + std::time::Duration::from_secs(2);
        std::fs::write(
            &npmrc_path,
            format!("@acme-corp:registry={}\n", alt_server.url()),
        )
        .unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&npmrc_path)
            .unwrap()
            .set_modified(future)
            .unwrap();

        backend
            .did_change_watched_files(DidChangeWatchedFilesParams {
                changes: vec![FileEvent {
                    uri: Uri::from_file_path(&npmrc_path).unwrap(),
                    typ: FileChangeType::CHANGED,
                }],
            })
            .await;

        let npm_after = backend
            .hover(hover_params(npm_uri.clone(), 25))
            .await
            .unwrap()
            .expect("npm hover must still fire");
        let HoverContents::Markup(npm_after) = npm_after.contents else {
            panic!("expected markup hover contents");
        };
        assert!(
            npm_after.value.contains("2.0.0"),
            "a single .npmrc change did not reparse the open npm document: {}",
            npm_after.value
        );

        let deno_after = backend
            .hover(hover_params(deno_uri.clone(), 35))
            .await
            .unwrap()
            .expect("deno hover must still fire");
        let HoverContents::Markup(deno_after) = deno_after.contents else {
            panic!("expected markup hover contents");
        };
        assert!(
            deno_after.value.contains("2.0.0"),
            "a single .npmrc change did not reparse the open deno document \
             (issue #1232 regression — for_watched_config must fan out to every matching \
             ecosystem, not just npm): {}",
            deno_after.value
        );

        alt_mock.assert_async().await;
    }

    /// Issue #1232 S1 regression: a `.npmrc` change that alters registry *routing* only
    /// (same dependency name/version-requirement, different registry) must still force a
    /// refetch — it must not be silently skipped by `RefetchPolicy::Diff`'s empty-diff
    /// short-circuit. This reproduces the bug critic proved live (an open `deno.json`
    /// resolved against one registry kept serving that same data forever after an `.npmrc`
    /// scope override redirected `@acme-corp` to a different registry, because the
    /// dependency set itself never changed so `DependencyDiff` stayed empty).
    ///
    /// Seeds a `deno.json` document directly with `cached_versions` as if it were already
    /// successfully resolved under the *old* routing (mirroring
    /// `did_change_configuration_tests::test_rapid_config_changes_coalesce_into_a_union_scope_reparse`'s
    /// pattern for the same `RefetchPolicy::AllDependencies` bug class), then fires a single
    /// `.npmrc` watched-file change. Under the pre-fix unconditional `RefetchPolicy::Diff`,
    /// the dependency name/version-requirement here never changes, so the diff is empty, the
    /// fetch (and its cache drop) never runs, and `cached_versions` would stay stale forever.
    /// Under the fix, `DenoEcosystem::watched_configs()` marks `.npmrc` as `ChangesRouting`, so
    /// the reparse uses `RefetchPolicy::AllDependencies`, which drops `cached_versions` unconditionally before
    /// attempting the (network, expected-to-fail in this sandboxed test) fetch — an empty
    /// map is proof the forced refetch actually ran, the same observation technique
    /// `test_rapid_config_changes_coalesce_into_a_union_scope_reparse` already uses.
    #[cfg(feature = "deno")]
    #[tokio::test]
    async fn test_npmrc_routing_only_change_forces_refetch_1232_s1() {
        use crate::document::DocumentState;
        use deps_core::{EcosystemId, PackageVersions};
        use tower_lsp_server::ls_types::{FileChangeType, FileEvent};

        let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
        let backend = service.inner();

        let deno_url = deps_core::test_util::test_uri("/test/deno.json");
        let deno_uri = crate::lsp_types_interop::to_lsp_uri(&deno_url);
        let deno_ecosystem = backend
            .state
            .ecosystem_registry
            .get(deps_core::EcosystemId::Deno)
            .unwrap();
        let deno_content =
            r#"{"imports": {"secret": "npm:@acme-corp/secretpkg@^1.0.0"}}"#.to_string();
        let deno_parse = deno_ecosystem
            .parse_manifest(&deno_content, &deno_url)
            .await
            .unwrap();
        let mut deno_doc =
            DocumentState::new_from_parse_result(EcosystemId::Deno, deno_content, deno_parse);
        deno_doc.set_version(Some(1));
        // Simulates a document already successfully resolved under the OLD `.npmrc`
        // routing: the dependency name/version-requirement is identical before and after
        // the `.npmrc` change fired below, so `DependencyDiff` sees nothing added or
        // version-changed — the routing-only case `RefetchPolicy::Diff` cannot detect.
        deno_doc.update_cached_versions(HashMap::from([(
            NormalizedName::for_test("@acme-corp/secretpkg"),
            PackageVersions::latest_only("1.0.0"),
        )]));
        backend.state.update_document(deno_uri.clone(), deno_doc);

        let npmrc_url = deps_core::test_util::test_uri("/test/.npmrc");
        backend
            .did_change_watched_files(DidChangeWatchedFilesParams {
                changes: vec![FileEvent {
                    uri: crate::lsp_types_interop::to_lsp_uri(&npmrc_url),
                    typ: FileChangeType::CHANGED,
                }],
            })
            .await;

        // The forced refetch runs on a spawned background task (`spawn_background_task`),
        // not synchronously inside the awaited `did_change_watched_files` call above, so
        // polling with a bounded timeout is required rather than a single immediate check.
        let cleared = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                if backend
                    .state
                    .get_document(&deno_uri)
                    .is_some_and(|d| d.signals.cached_versions.is_empty())
                {
                    return;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await;

        assert!(
            cleared.is_ok(),
            "a routing-only `.npmrc` change did not force a refetch: stale cached_versions \
             from the old registry survived (RefetchPolicy must be AllDependencies for \
             `.npmrc`, not Diff, since the dependency set itself never changed)"
        );
    }

    /// Issue #1793: an `.npmrc` governs its own directory subtree, so one below a manifest
    /// (a non-ancestor) must not reparse it, while one in an ancestor directory must.
    #[cfg(feature = "npm")]
    #[tokio::test]
    async fn test_npmrc_reparses_only_manifests_in_its_subtree_1793() {
        use crate::document::DocumentState;
        use deps_core::{EcosystemId, PackageVersions};
        use tower_lsp_server::ls_types::{FileChangeType, FileEvent};

        let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
        let backend = service.inner();

        let url = deps_core::test_util::test_uri("/test/ws/pkg/package.json");
        let uri = crate::lsp_types_interop::to_lsp_uri(&url);
        let ecosystem = backend
            .state
            .ecosystem_registry
            .get(EcosystemId::Npm)
            .unwrap();
        let content = r#"{"dependencies": {"@acme-corp/secretpkg": "^1.0.0"}}"#.to_string();
        let parse = Arc::clone(&ecosystem)
            .parse_manifest(&content, &url)
            .await
            .unwrap();
        let mut doc = DocumentState::new_from_parse_result(EcosystemId::Npm, content, parse);
        doc.set_version(Some(1));
        doc.update_cached_versions(HashMap::from([(
            NormalizedName::for_test("@acme-corp/secretpkg"),
            PackageVersions::latest_only("1.0.0"),
        )]));
        backend.state.update_document(uri.clone(), doc);

        let fire = |path: &'static str| {
            let changed =
                crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri(path));
            backend.did_change_watched_files(DidChangeWatchedFilesParams {
                changes: vec![FileEvent {
                    uri: changed,
                    typ: FileChangeType::CHANGED,
                }],
            })
        };
        let cached_is_empty = || {
            backend
                .state
                .get_document(&uri)
                .is_some_and(|d| d.signals.cached_versions.is_empty())
        };

        fire("/test/ws/pkg/sub/.npmrc").await;
        tokio::time::sleep(crate::document::reparse::RECONFIGURE_DEBOUNCE * 4).await;
        assert!(
            !cached_is_empty(),
            "an .npmrc below the manifest's directory must not reparse it"
        );

        fire("/test/ws/.npmrc").await;
        let cleared = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !cached_is_empty() {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await;
        assert!(
            cleared.is_ok(),
            "an .npmrc in an ancestor directory must reparse the manifest"
        );
    }

    /// Issue #1759: only the project-tier `.swiftpm/configuration/registries.json` is a
    /// watched Swift config; a `registries.json` anywhere else must not trigger a reparse.
    /// A reparse is observed the same way as in `test_npmrc_routing_only_change_forces_refetch_1232_s1`:
    /// swift's config is routing-affecting, so a reparse drops `cached_versions`.
    #[cfg(feature = "swift")]
    #[tokio::test]
    async fn test_swift_registries_json_watch_is_project_tier_only_1759() {
        use crate::document::DocumentState;
        use deps_core::{EcosystemId, PackageVersions};
        use tower_lsp_server::ls_types::{FileChangeType, FileEvent};

        let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
        let backend = service.inner();

        let manifest_url = deps_core::test_util::test_uri("/test/swiftapp/Package.swift");
        let manifest_uri = crate::lsp_types_interop::to_lsp_uri(&manifest_url);
        let ecosystem = backend
            .state
            .ecosystem_registry
            .get(EcosystemId::Swift)
            .unwrap();
        let content = r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "App",
    dependencies: [
        .package(url: "https://github.com/acme/pkg", from: "1.0.0"),
    ]
)
"#
        .to_string();
        let parse = Arc::clone(&ecosystem)
            .parse_manifest(&content, &manifest_url)
            .await
            .unwrap();
        let mut doc = DocumentState::new_from_parse_result(EcosystemId::Swift, content, parse);
        doc.set_version(Some(1));
        doc.update_cached_versions(HashMap::from([(
            NormalizedName::for_test("acme/pkg"),
            PackageVersions::latest_only("1.0.0"),
        )]));
        backend.state.update_document(manifest_uri.clone(), doc);

        let fire = |path: &'static str| {
            let uri = crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri(path));
            backend.did_change_watched_files(DidChangeWatchedFilesParams {
                changes: vec![FileEvent {
                    uri,
                    typ: FileChangeType::CHANGED,
                }],
            })
        };
        let cached_is_empty = || {
            backend
                .state
                .get_document(&manifest_uri)
                .is_some_and(|d| d.signals.cached_versions.is_empty())
        };

        fire("/test/swiftapp/docs/registries.json").await;
        // Four times the reparse debounce: a wrongly-triggered reparse would have landed by now.
        tokio::time::sleep(crate::document::reparse::RECONFIGURE_DEBOUNCE * 4).await;
        assert!(
            !cached_is_empty(),
            "an unrelated registries.json must not trigger a reparse"
        );

        fire("/test/swiftapp/.swiftpm/configuration/registries.json").await;
        let cleared = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !cached_is_empty() {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await;
        assert!(
            cleared.is_ok(),
            "the project-tier registries.json change must force a refetch"
        );
    }

    /// Issue #1793: a nested package's project-tier `registries.json` governs only that
    /// package. Changing it must reparse the nested `Package.swift` and leave the root
    /// package alone, while the root-level one reparses the root (and not the nested package,
    /// whose own project tier has no ancestor walk).
    #[cfg(feature = "swift")]
    #[tokio::test]
    async fn test_swift_nested_registries_json_reparses_only_its_own_package_1793() {
        use crate::document::DocumentState;
        use deps_core::{EcosystemId, PackageVersions};
        use tower_lsp_server::ls_types::{FileChangeType, FileEvent};

        let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
        let backend = service.inner();
        let ecosystem = backend
            .state
            .ecosystem_registry
            .get(EcosystemId::Swift)
            .unwrap();
        let content = r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "App",
    dependencies: [
        .package(url: "https://github.com/acme/pkg", from: "1.0.0"),
    ]
)
"#
        .to_string();

        let open = async |path: &str| {
            let url = deps_core::test_util::test_uri(path);
            let uri = crate::lsp_types_interop::to_lsp_uri(&url);
            let parse = Arc::clone(&ecosystem)
                .parse_manifest(&content, &url)
                .await
                .unwrap();
            let mut doc =
                DocumentState::new_from_parse_result(EcosystemId::Swift, content.clone(), parse);
            doc.set_version(Some(1));
            doc.update_cached_versions(HashMap::from([(
                NormalizedName::for_test("acme/pkg"),
                PackageVersions::latest_only("1.0.0"),
            )]));
            backend.state.update_document(uri.clone(), doc);
            uri
        };
        let root = open("/test/swiftapp/Package.swift").await;
        let nested = open("/test/swiftapp/other/Package.swift").await;

        let fire = |path: &'static str| {
            let uri = crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri(path));
            backend.did_change_watched_files(DidChangeWatchedFilesParams {
                changes: vec![FileEvent {
                    uri,
                    typ: FileChangeType::CHANGED,
                }],
            })
        };
        let cached_is_empty = |uri: &Uri| {
            backend
                .state
                .get_document(uri)
                .is_some_and(|d| d.signals.cached_versions.is_empty())
        };
        let wait_cleared = |uri: &Uri| {
            let uri = uri.clone();
            async move {
                tokio::time::timeout(std::time::Duration::from_secs(5), async {
                    while !cached_is_empty(&uri) {
                        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                    }
                })
                .await
            }
        };

        fire("/test/swiftapp/other/.swiftpm/configuration/registries.json").await;
        assert!(
            wait_cleared(&nested).await.is_ok(),
            "the nested package must be reparsed by its own registries.json"
        );
        tokio::time::sleep(crate::document::reparse::RECONFIGURE_DEBOUNCE * 4).await;
        assert!(
            !cached_is_empty(&root),
            "the root package must not be reparsed by a nested package's registries.json"
        );

        backend.state.update_document(nested.clone(), {
            let mut doc = backend.state.get_document_clone(&nested).unwrap();
            doc.update_cached_versions(HashMap::from([(
                NormalizedName::for_test("acme/pkg"),
                PackageVersions::latest_only("1.0.0"),
            )]));
            doc
        });
        fire("/test/swiftapp/.swiftpm/configuration/registries.json").await;
        assert!(
            wait_cleared(&root).await.is_ok(),
            "the root package must be reparsed by the root registries.json"
        );
        tokio::time::sleep(crate::document::reparse::RECONFIGURE_DEBOUNCE * 4).await;
        assert!(
            !cached_is_empty(&nested),
            "the root registries.json must not reparse the nested package"
        );
    }

    /// Cross-handler dedup regression (issue #1086, US-001/FR-004): a client opening a
    /// document under one non-canonical `Uri` spelling and later requesting `hover` on the
    /// same physical file under a *different* non-canonical spelling must resolve the same
    /// `DocumentState` — not create a second, empty entry. Exercises two of the four
    /// documented spelling-variant classes (`file://localhost/...` on open, an uppercase
    /// `FILE:///...` scheme on hover) built from raw client-style strings (not
    /// `Uri::from_file_path`, which is always already canonical and so cannot exercise this
    /// divergence).
    ///
    /// Unix-only: the fixture path is drive-letter-less, so `url::Url::to_file_path` (which
    /// `parse_manifest`'s workspace-root discovery calls internally) always fails on Windows
    /// regardless of the URI's spelling — a fixture-portability limit, not a difference in
    /// the canonicalization mechanism under test, which the cross-platform
    /// `lsp_types_interop` round-trip tests already cover on Windows.
    #[cfg(feature = "cargo")]
    #[tokio::test]
    #[cfg(not(windows))]
    async fn test_differently_spelled_uris_resolve_the_same_document() {
        use tower_lsp_server::ls_types::{
            HoverContents, Position, TextDocumentIdentifier, TextDocumentItem,
            TextDocumentPositionParams,
        };

        let temp_dir = tempfile::tempdir().unwrap();
        let manifest_path = temp_dir.path().join("Cargo.toml");
        let content = "[dependencies]\nserde = \"1.0.0\"\n";
        std::fs::write(&manifest_path, content).unwrap();
        let path_str = manifest_path.to_str().unwrap();

        let open_uri: Uri = format!("file://localhost{path_str}").parse().unwrap();
        let hover_uri: Uri = format!("FILE://{path_str}").parse().unwrap();
        let canonical = crate::lsp_types_interop::canonicalize_uri(&open_uri);
        assert_eq!(
            canonical,
            crate::lsp_types_interop::canonicalize_uri(&hover_uri),
            "test premise: both raw spellings must canonicalize to the same Uri"
        );
        assert_ne!(
            open_uri, hover_uri,
            "test premise: the two spellings must differ"
        );

        let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
        let backend = service.inner();

        backend
            .did_open(DidOpenTextDocumentParams {
                text_document: TextDocumentItem {
                    uri: open_uri,
                    language_id: "toml".to_string(),
                    version: 1,
                    text: content.to_string(),
                },
            })
            .await;
        assert_eq!(
            backend.state.document_count(),
            1,
            "did_open must store exactly one document, keyed by the canonical Uri"
        );

        let hover = backend
            .hover(HoverParams {
                text_document_position_params: TextDocumentPositionParams {
                    text_document: TextDocumentIdentifier { uri: hover_uri },
                    position: Position::new(1, 9), // inside "serde"'s name
                },
                work_done_progress_params: Default::default(),
            })
            .await
            .unwrap();
        assert!(
            hover.is_some(),
            "hover under a different non-canonical spelling must resolve the document \
             opened under the first spelling, not miss it as an unknown document"
        );
        let HoverContents::Markup(content) = hover.unwrap().contents else {
            panic!("expected markup hover contents");
        };
        assert!(content.value.contains("serde"), "{}", content.value);
        assert_eq!(
            backend.state.document_count(),
            1,
            "the hover request must not have created a second document entry"
        );
    }

    /// Chokepoint-enforcement regression (issue #1086, US-002, critic S2): proves the
    /// `canonicalize_uri` call is load-bearing at every `server.rs` entry point besides
    /// `hover` — deleting it from any one of these methods would fail zero tests
    /// otherwise, since every handler-level unit test passes an already-canonicalized
    /// `Uri` in directly. Each entry point below is driven with a *different*
    /// non-canonical spelling than the one `did_open` used, so a missing
    /// `canonicalize_uri` call surfaces structurally: `ensure_document_loaded` only
    /// cold-starts a second, disk-backed document when its `state.get_document(uri)`
    /// lookup misses, which only happens if the raw, non-canonical `Uri` reaches it
    /// instead of the canonical one already stored — `document_count()` jumps from 1 to
    /// 2 in that case, and `did_close`'s `remove_document` similarly leaves the original
    /// entry behind if its own `uri` isn't canonicalized to the same key.
    ///
    /// Does not cover the `updateAllOutdated`/`pinAllToSha` `executeCommand` arms: unlike
    /// every method here, neither ever creates or removes a `ServerState::documents`
    /// entry on a lookup miss (`execute_update_all_outdated`/`execute_pin_all_to_sha`
    /// just call `get_document` and refuse), so there is no `document_count()`-based
    /// signal available for them. See
    /// `update_all_outdated_execute_command_tests::test_execute_command_update_all_outdated_canonicalizes_uri_before_lookup`
    /// and
    /// `pin_all_to_sha_execute_command_tests::test_execute_command_pin_all_to_sha_canonicalizes_uri_before_lookup`
    /// (issue #1199) instead, which capture the `Client`'s outgoing
    /// `window/showMessage` notification via `LspService`'s loopback `ClientSocket` and
    /// distinguish "document found after canonicalization" from "lookup missed" by its
    /// message text.
    ///
    /// Unix-only: the fixture path is drive-letter-less, so `url::Url::to_file_path`
    /// (which `parse_manifest`'s workspace-root discovery and `ensure_document_loaded`'s
    /// cold-start disk read both call internally) always fails on Windows regardless of
    /// the URI's spelling — a fixture-portability limit, not a difference in the
    /// canonicalization mechanism under test.
    #[cfg(feature = "cargo")]
    #[tokio::test]
    #[cfg(not(windows))]
    async fn test_canonicalize_uri_chokepoint_covers_every_document_reading_entry_point() {
        use tower_lsp_server::ls_types::{
            Position, TextDocumentIdentifier, TextDocumentItem, TextDocumentPositionParams,
        };

        let temp_dir = tempfile::tempdir().unwrap();
        let manifest_path = temp_dir.path().join("Cargo.toml");
        let content = "[dependencies]\nserde = \"1.0.0\"\n";
        std::fs::write(&manifest_path, content).unwrap();
        let path_str = manifest_path.to_str().unwrap();

        let open_uri: Uri = format!("file://localhost{path_str}").parse().unwrap();
        let other_spelling: Uri = format!("FILE://{path_str}").parse().unwrap();
        let canonical = crate::lsp_types_interop::canonicalize_uri(&open_uri);
        assert_eq!(
            canonical,
            crate::lsp_types_interop::canonicalize_uri(&other_spelling),
            "test premise: both raw spellings must canonicalize to the same Uri"
        );
        assert_ne!(
            open_uri, other_spelling,
            "test premise: the two spellings must differ"
        );

        let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
        let backend = service.inner();

        backend
            .did_open(DidOpenTextDocumentParams {
                text_document: TextDocumentItem {
                    uri: open_uri,
                    language_id: "toml".to_string(),
                    version: 1,
                    text: content.to_string(),
                },
            })
            .await;
        assert_eq!(
            backend.state.document_count(),
            1,
            "test premise: did_open stored one document"
        );

        backend
            .code_action(CodeActionParams {
                text_document: TextDocumentIdentifier {
                    uri: other_spelling.clone(),
                },
                range: Range::new(Position::new(0, 0), Position::new(0, 0)),
                context: Default::default(),
                work_done_progress_params: Default::default(),
                partial_result_params: Default::default(),
            })
            .await
            .unwrap();
        assert_eq!(
            backend.state.document_count(),
            1,
            "code_action must resolve the existing document, not cold-start a second one"
        );

        backend
            .code_lens(CodeLensParams {
                text_document: TextDocumentIdentifier {
                    uri: other_spelling.clone(),
                },
                work_done_progress_params: Default::default(),
                partial_result_params: Default::default(),
            })
            .await
            .unwrap();
        assert_eq!(
            backend.state.document_count(),
            1,
            "code_lens must resolve the existing document, not cold-start a second one"
        );

        backend
            .completion(CompletionParams {
                text_document_position: TextDocumentPositionParams {
                    text_document: TextDocumentIdentifier {
                        uri: other_spelling.clone(),
                    },
                    position: Position::new(1, 9), // inside "serde"'s name
                },
                work_done_progress_params: Default::default(),
                partial_result_params: Default::default(),
                context: None,
            })
            .await
            .unwrap();
        assert_eq!(
            backend.state.document_count(),
            1,
            "completion must resolve the existing document, not cold-start a second one"
        );

        backend
            .inlay_hint(InlayHintParams {
                text_document: TextDocumentIdentifier {
                    uri: other_spelling.clone(),
                },
                work_done_progress_params: Default::default(),
                range: Range::new(Position::new(0, 0), Position::new(100, 0)),
            })
            .await
            .unwrap();
        assert_eq!(
            backend.state.document_count(),
            1,
            "inlay_hint must resolve the existing document, not cold-start a second one"
        );

        backend
            .document_link(DocumentLinkParams {
                text_document: TextDocumentIdentifier {
                    uri: other_spelling.clone(),
                },
                work_done_progress_params: Default::default(),
                partial_result_params: Default::default(),
            })
            .await
            .unwrap();
        assert_eq!(
            backend.state.document_count(),
            1,
            "document_link must resolve the existing document, not cold-start a second one"
        );

        backend
            .diagnostic(DocumentDiagnosticParams {
                text_document: TextDocumentIdentifier {
                    uri: other_spelling.clone(),
                },
                identifier: None,
                previous_result_id: None,
                work_done_progress_params: Default::default(),
                partial_result_params: Default::default(),
            })
            .await
            .unwrap();
        assert_eq!(
            backend.state.document_count(),
            1,
            "diagnostic must resolve the existing document, not cold-start a second one"
        );

        backend
            .did_close(DidCloseTextDocumentParams {
                text_document: TextDocumentIdentifier {
                    uri: other_spelling,
                },
            })
            .await;
        assert_eq!(
            backend.state.document_count(),
            0,
            "did_close under a different non-canonical spelling must remove the document \
             opened under the first spelling, not leave it behind under a mismatched key"
        );
    }

    /// Issue #636 impl-critic M1/N2: `handle_lockfile_change`'s diagnostics-refresh loop must
    /// compute `loading_ceiling` fresh for each affected document, not once outside the loop
    /// — two documents sharing one lock file with different dependency counts must reach a
    /// different ceiling. Uses `DocumentState::loading_started_at`'s public field to simulate
    /// elapsed loading time instead of a real 140s sleep.
    #[cfg(feature = "cargo")]
    #[tokio::test]
    async fn test_handle_lockfile_change_computes_ceiling_per_uri() {
        use crate::document::DocumentState;
        use deps_core::EcosystemId;
        use std::time::{Duration, Instant};

        let temp_dir = tempfile::tempdir().unwrap();
        let lockfile_path = temp_dir.path().join("Cargo.lock");
        std::fs::write(
            &lockfile_path,
            "# This file is automatically @generated by Cargo.\nversion = 3\n",
        )
        .unwrap();

        let small_dir = temp_dir.path().join("small");
        std::fs::create_dir(&small_dir).unwrap();
        let small_manifest_path = small_dir.join("Cargo.toml");
        let small_uri = Uri::from_file_path(&small_manifest_path).unwrap();
        let small_content = "[dependencies]\nserde = \"1.0\"\n".to_string();

        let large_dir = temp_dir.path().join("large");
        std::fs::create_dir(&large_dir).unwrap();
        let large_manifest_path = large_dir.join("Cargo.toml");
        let large_uri = Uri::from_file_path(&large_manifest_path).unwrap();
        // 15 dependencies at the config below (C=1, T=5s) yields ceil(15/1)*2*5s = 150s —
        // past the 120s floor, unlike the small manifest's ceil(1/1)*2*5s = 10s (floored to
        // 120s) — so the two documents must diverge under the same 140s elapsed duration.
        let mut large_content = "[dependencies]\n".to_string();
        for i in 0..15 {
            use std::fmt::Write as _;
            writeln!(large_content, "dep{i} = \"1.0\"").unwrap();
        }

        let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
        let backend = service.inner();
        {
            let mut config = backend.config.write().await;
            config.policy.cache.fetch_timeout = FetchTimeout::constant::<5>();
            config.policy.cache.max_concurrent_fetches = FetchConcurrency::constant::<1>();
        }

        let ecosystem = backend
            .state
            .ecosystem_registry
            .get(deps_core::EcosystemId::Cargo)
            .unwrap();
        for (uri, content) in [(&small_uri, &small_content), (&large_uri, &large_content)] {
            let parse_result = Arc::clone(&ecosystem)
                .parse_manifest(
                    content,
                    &crate::lsp_types_interop::from_lsp_uri(uri).unwrap(),
                )
                .await
                .unwrap();
            let mut doc_state = DocumentState::new_from_parse_result(
                EcosystemId::Cargo,
                content.clone(),
                parse_result,
            );
            // Simulate 140s of elapsed loading time without a real sleep: past the small
            // manifest's 120s (floored) ceiling, but short of the large manifest's 150s one.
            doc_state.set_loading_since(
                Instant::now()
                    .checked_sub(Duration::from_secs(140))
                    .unwrap(),
            );
            backend.state.update_document(uri.clone(), doc_state);
        }

        backend
            .handle_lockfile_change(&lockfile_path, deps_core::EcosystemId::Cargo)
            .await;

        assert_eq!(
            backend
                .state
                .get_document(&small_uri)
                .unwrap()
                .loading_state(),
            deps_core::LoadingState::Failed,
            "the 1-dependency document's 120s (floored) ceiling should have been exceeded \
             by 140s of elapsed loading time"
        );
        assert_eq!(
            backend
                .state
                .get_document(&large_uri)
                .unwrap()
                .loading_state(),
            deps_core::LoadingState::Loading,
            "the 15-dependency document's 150s ceiling should NOT yet be exceeded by 140s \
             of elapsed loading time — if the ceiling were computed once outside the loop \
             (reusing whichever document's dependency count ran first) both documents would \
             reach the same verdict instead of diverging"
        );
    }

    /// #2519: the NuGet lock file adds undeclared direct packages to a project's dependencies,
    /// so a restore must re-parse the open project, not only move resolved versions.
    #[cfg(feature = "nuget")]
    #[tokio::test]
    async fn test_handle_lockfile_change_reparses_lock_only_dependencies() {
        use crate::document::DocumentState;

        let dir = tempfile::tempdir().unwrap();
        let manifest_path = dir.path().join("app.csproj");
        let lockfile_path = dir.path().join("packages.lock.json");
        let content = r#"<Project Sdk="Microsoft.NET.Sdk"></Project>"#;
        let lock = |name: &str| {
            format!(
                r#"{{"version":1,"dependencies":{{"net8.0":{{"{name}":{{"type":"Direct","requested":"[1.0.0, )","resolved":"1.0.0"}}}}}}}}"#
            )
        };
        std::fs::write(&manifest_path, content).unwrap();
        std::fs::write(&lockfile_path, lock("Before.Restore.Package")).unwrap();

        let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
        let backend = service.inner();
        backend
            .state
            .cache
            .set_offline(deps_core::NetworkMode::Offline);
        let uri = Uri::from_file_path(&manifest_path).unwrap();
        let ecosystem = backend
            .state
            .ecosystem_registry
            .get(deps_core::EcosystemId::NuGet)
            .unwrap();
        let parsed = Arc::clone(&ecosystem)
            .parse_manifest(
                content,
                &crate::lsp_types_interop::from_lsp_uri(&uri).unwrap(),
            )
            .await
            .unwrap();
        backend.state.update_document(
            uri.clone(),
            DocumentState::new_from_parse_result(
                deps_core::EcosystemId::NuGet,
                content.to_string(),
                parsed,
            ),
        );
        let names = || {
            backend
                .state
                .with_document(&uri, |doc| {
                    doc.parse_result()
                        .unwrap()
                        .dependencies()
                        .iter()
                        .map(|dep| dep.name().as_str().to_owned())
                        .collect::<Vec<_>>()
                })
                .unwrap()
        };
        assert_eq!(names(), ["Before.Restore.Package"]);

        std::fs::write(&lockfile_path, lock("Restored")).unwrap();
        backend.state.lockfile_cache.invalidate(&lockfile_path);
        backend
            .handle_lockfile_change(&lockfile_path, deps_core::EcosystemId::NuGet)
            .await;

        assert_eq!(names(), ["Restored"]);

        std::fs::remove_file(&lockfile_path).unwrap();
        backend.state.lockfile_cache.invalidate(&lockfile_path);
        backend
            .handle_lockfile_change(&lockfile_path, deps_core::EcosystemId::NuGet)
            .await;

        assert!(
            names().is_empty(),
            "lock-only packages go with the lock file"
        );
    }

    /// #2034: a change to `buildscript-gradle.lockfile` (the companion of the located
    /// `gradle.lockfile`) must refresh the open build script, reloading its own located file.
    #[cfg(feature = "gradle")]
    #[tokio::test]
    async fn test_handle_lockfile_change_refreshes_document_on_companion_change() {
        use crate::document::DocumentState;
        use deps_core::EcosystemId;

        let temp_dir = tempfile::tempdir().unwrap();
        std::fs::write(
            temp_dir.path().join("gradle.lockfile"),
            "org.slf4j:slf4j-api:2.0.9=runtimeClasspath\n",
        )
        .unwrap();
        let buildscript_lock = temp_dir.path().join("buildscript-gradle.lockfile");
        std::fs::write(&buildscript_lock, "com.example:plugin:1.2.3=classpath\n").unwrap();

        let manifest = "buildscript {\n    dependencies {\n        classpath(\"com.example:plugin:1.2.3\")\n    }\n}\n";
        let uri = Uri::from_file_path(temp_dir.path().join("build.gradle.kts")).unwrap();

        let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
        let backend = service.inner();
        backend
            .config
            .write()
            .await
            .policy
            .diagnostics
            .vulnerabilities_enabled = false;
        let ecosystem = backend
            .state
            .ecosystem_registry
            .get(EcosystemId::Gradle)
            .unwrap();
        let parse_result = Arc::clone(&ecosystem)
            .parse_manifest(
                manifest,
                &crate::lsp_types_interop::from_lsp_uri(&uri).unwrap(),
            )
            .await
            .unwrap();
        backend.state.update_document(
            uri.clone(),
            DocumentState::new_from_parse_result(
                EcosystemId::Gradle,
                manifest.to_string(),
                parse_result,
            ),
        );

        backend.state.lockfile_cache.invalidate(&buildscript_lock);
        backend
            .handle_lockfile_change(&buildscript_lock, EcosystemId::Gradle)
            .await;

        let doc = backend.state.get_document(&uri).unwrap();
        let candidates = doc
            .signals
            .resolved_version_candidates
            .get(&deps_core::NormalizedName::for_test("com.example:plugin"))
            .expect("the classpath dependency's candidates are loaded from the companion change");
        assert!(candidates.has_scope(deps_core::LockScope::BuildScript));
    }

    /// Regression coverage for issue #1395: `handle_lockfile_change` must re-run the OSV
    /// scan when a lock-file-only reload changes a document's own resolved versions, and
    /// must not touch a sibling document sharing the same lock file whose own dependencies
    /// were unaffected. Uses a git-sourced dependency (`build_scan_targets`'s step-0
    /// `NonRegistrySource` skip) so phase A resolves entirely from cached parse state and
    /// never reaches the network: there is no seam to mock `OsvClient`'s OSV.dev HTTP calls
    /// from this crate (`OsvClient::with_base_url` is `#[cfg(test)]`-private to
    /// `deps-core`'s own `osv` module, not `pub`, so it isn't visible even from
    /// `deps-core`'s other modules under `cfg(test)`, let alone from `deps-lsp`).
    #[cfg(feature = "cargo")]
    #[tokio::test]
    async fn test_handle_lockfile_change_rescans_only_affected_document_without_network() {
        use crate::document::DocumentState;
        use deps_core::EcosystemId;
        use deps_core::osv::{ScanOutcome, SkipReason};

        let temp_dir = tempfile::tempdir().unwrap();
        let lockfile_path = temp_dir.path().join("Cargo.lock");
        std::fs::write(
            &lockfile_path,
            "# This file is automatically @generated by Cargo.\nversion = 3\n",
        )
        .unwrap();

        // `alpha-dep`'s resolved version will change on reload below; `beta-dep`'s will not.
        let alpha_dir = temp_dir.path().join("alpha");
        std::fs::create_dir(&alpha_dir).unwrap();
        let alpha_uri = Uri::from_file_path(alpha_dir.join("Cargo.toml")).unwrap();
        let alpha_content =
            "[dependencies]\nalpha-dep = { git = \"https://github.com/example/alpha-dep\" }\n"
                .to_string();

        let beta_dir = temp_dir.path().join("beta");
        std::fs::create_dir(&beta_dir).unwrap();
        let beta_uri = Uri::from_file_path(beta_dir.join("Cargo.toml")).unwrap();
        let beta_content =
            "[dependencies]\nbeta-dep = { git = \"https://github.com/example/beta-dep\" }\n"
                .to_string();

        let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
        let backend = service.inner();

        let ecosystem = backend
            .state
            .ecosystem_registry
            .get(deps_core::EcosystemId::Cargo)
            .unwrap();
        for (uri, content) in [(&alpha_uri, &alpha_content), (&beta_uri, &beta_content)] {
            let parse_result = Arc::clone(&ecosystem)
                .parse_manifest(
                    content,
                    &crate::lsp_types_interop::from_lsp_uri(uri).unwrap(),
                )
                .await
                .unwrap();
            let doc_state = DocumentState::new_from_parse_result(
                EcosystemId::Cargo,
                content.clone(),
                parse_result,
            );
            backend.state.update_document(uri.clone(), doc_state);
        }

        // Only `alpha-dep` gains a resolved version.
        std::fs::write(
            &lockfile_path,
            "# This file is automatically @generated by Cargo.\nversion = 3\n\n\
             [[package]]\nname = \"alpha-dep\"\nversion = \"0.1.0\"\n\
             source = \"git+https://github.com/example/alpha-dep#abcdef1234567890abcdef1234567890abcdef12\"\n",
        )
        .unwrap();

        backend
            .handle_lockfile_change(&lockfile_path, deps_core::EcosystemId::Cargo)
            .await;

        // The rescan now runs in a detached background task (issue #1395 critic S2), off
        // the `handle_lockfile_change` future itself, so its commit must be polled for
        // rather than assumed complete the instant the call above returns.
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                if backend.state.get_document(&alpha_uri).is_some_and(|d| {
                    d.signals
                        .vulnerabilities
                        .contains_key(&deps_core::test_util::vuln_key("alpha-dep"))
                }) {
                    return;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("rescan background task did not commit within 5s");

        let alpha_doc = backend.state.get_document(&alpha_uri).unwrap();
        assert_matches!(
            alpha_doc
                .signals
                .vulnerabilities
                .get(&deps_core::test_util::vuln_key("alpha-dep")),
            Some(ScanOutcome::Skipped(SkipReason::NonRegistrySource)),
            "alpha-dep's newly-resolved version must trigger a rescan, which commits its \
             (network-free) NonRegistrySource skip outcome"
        );

        let beta_doc = backend.state.get_document(&beta_uri).unwrap();
        assert!(
            beta_doc.signals.vulnerabilities.is_empty(),
            "beta-dep's own resolved version was unaffected by the lock file change, so its \
             document must not have been rescanned"
        );
    }

    /// Regression guard for issue #1395: when a lock-file-only reload doesn't change any of
    /// a document's own dependencies' resolved versions, the OSV rescan must not run — a
    /// deliberately wrong stale `vulnerabilities` entry must survive untouched, proving the
    /// rescan itself (not just its outcome) was skipped rather than merely reproducing the
    /// same result. Also covers critic M5/N2: `resolved_versions_generation` must not bump
    /// either, since a bump with no rescan to pair it with would silently invalidate an
    /// unrelated, concurrently in-flight manifest-edit-triggered scan's staleness guard
    /// with nothing left to re-trigger a fresh commit under the new generation.
    #[cfg(feature = "cargo")]
    #[tokio::test]
    async fn test_handle_lockfile_change_skips_osv_rescan_when_resolved_versions_unchanged() {
        use crate::document::DocumentState;
        use deps_core::osv::{ScanOutcome, SkipReason, VulnerabilityMap};
        use deps_core::{ConcreteVersion, EcosystemId};

        let temp_dir = tempfile::tempdir().unwrap();
        let lockfile_path = temp_dir.path().join("Cargo.lock");
        std::fs::write(
            &lockfile_path,
            "# This file is automatically @generated by Cargo.\nversion = 3\n\n\
             [[package]]\nname = \"alpha-dep\"\nversion = \"0.1.0\"\n\
             source = \"git+https://github.com/example/alpha-dep#abcdef1234567890abcdef1234567890abcdef12\"\n",
        )
        .unwrap();

        let manifest_dir = temp_dir.path().join("crate");
        std::fs::create_dir(&manifest_dir).unwrap();
        let uri = Uri::from_file_path(manifest_dir.join("Cargo.toml")).unwrap();
        let content =
            "[dependencies]\nalpha-dep = { git = \"https://github.com/example/alpha-dep\" }\n"
                .to_string();

        let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
        let backend = service.inner();

        let ecosystem = backend
            .state
            .ecosystem_registry
            .get(deps_core::EcosystemId::Cargo)
            .unwrap();
        let parse_result = Arc::clone(&ecosystem)
            .parse_manifest(
                &content,
                &crate::lsp_types_interop::from_lsp_uri(&uri).unwrap(),
            )
            .await
            .unwrap();
        let mut doc_state =
            DocumentState::new_from_parse_result(EcosystemId::Cargo, content.clone(), parse_result);
        // Already resolved, matching the lock file above — the reload is a no-op for this name.
        doc_state.signals.resolved_versions.insert(
            NormalizedName::for_test("alpha-dep"),
            ConcreteVersion::from("0.1.0"),
        );
        // Deliberately WRONG: if the rescan incorrectly ran, phase B would overwrite this
        // with the correct `NonRegistrySource` outcome.
        let mut stale = VulnerabilityMap::new();
        stale.insert(
            deps_core::test_util::vuln_key("alpha-dep"),
            ScanOutcome::Skipped(SkipReason::UnmappableName),
        );
        doc_state.update_vulnerabilities(stale);
        let generation_before = doc_state.signals.resolved_versions_generation;
        backend.state.update_document(uri.clone(), doc_state);

        backend
            .handle_lockfile_change(&lockfile_path, deps_core::EcosystemId::Cargo)
            .await;

        let doc = backend.state.get_document(&uri).unwrap();
        assert_matches!(
            doc.signals
                .vulnerabilities
                .get(&deps_core::test_util::vuln_key("alpha-dep")),
            Some(ScanOutcome::Skipped(SkipReason::UnmappableName)),
            "an unchanged resolved version must not trigger a rescan — the stale marker \
             would have been overwritten with NonRegistrySource if it had"
        );
        assert_eq!(
            doc.signals.resolved_versions_generation, generation_before,
            "resolved_versions_generation must not bump when no rescan is scheduled to \
             pair with it (critic N2)"
        );
    }

    /// Opens `manifest` next to `lockfile`, drives a lock-file change to populate the in-use
    /// version, then deletes the lock file and drives the deletion event (#1989).
    #[cfg(any(feature = "cargo", feature = "npm"))]
    async fn assert_lockfile_deletion_clears_in_use_version(
        ecosystem_id: deps_core::EcosystemId,
        manifest: (&str, &str),
        lockfile: (&str, &str),
        dependency: &str,
        resolved: &str,
    ) {
        use crate::document::DocumentState;

        let temp_dir = tempfile::tempdir().unwrap();
        let lockfile_path = temp_dir.path().join(lockfile.0);
        std::fs::write(&lockfile_path, lockfile.1).unwrap();
        let uri = Uri::from_file_path(temp_dir.path().join(manifest.0)).unwrap();

        let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
        let backend = service.inner();
        backend
            .config
            .write()
            .await
            .policy
            .diagnostics
            .vulnerabilities_enabled = false;

        let ecosystem = backend.state.ecosystem_registry.get(ecosystem_id).unwrap();
        let parse_result = Arc::clone(&ecosystem)
            .parse_manifest(
                manifest.1,
                &crate::lsp_types_interop::from_lsp_uri(&uri).unwrap(),
            )
            .await
            .unwrap();
        backend.state.update_document(
            uri.clone(),
            DocumentState::new_from_parse_result(
                ecosystem_id,
                manifest.1.to_string(),
                parse_result,
            ),
        );

        let key = NormalizedName::for_test(dependency);
        backend
            .handle_lockfile_change(&lockfile_path, ecosystem_id)
            .await;
        let resolved_before = backend
            .state
            .get_document(&uri)
            .unwrap()
            .signals
            .resolved_versions
            .get(&key)
            .map(|v| v.as_str().to_string());
        assert_eq!(
            resolved_before.as_deref(),
            Some(resolved),
            "the lock file must resolve the dependency before it is deleted"
        );

        std::fs::remove_file(&lockfile_path).unwrap();
        backend.state.lockfile_cache.invalidate(&lockfile_path);
        backend
            .handle_lockfile_change(&lockfile_path, ecosystem_id)
            .await;

        let doc = backend.state.get_document(&uri).unwrap();
        assert!(
            !doc.signals.resolved_versions.contains_key(&key),
            "deleting {} must drop the in-use version of {dependency}",
            lockfile.0
        );
    }

    #[cfg(feature = "cargo")]
    #[tokio::test]
    async fn test_1989_cargo_lock_deletion_clears_in_use_versions() {
        assert_lockfile_deletion_clears_in_use_version(
            deps_core::EcosystemId::Cargo,
            (
                "Cargo.toml",
                "[dependencies]\nalpha-dep = { git = \"https://example.invalid/alpha-dep\" }\n",
            ),
            (
                "Cargo.lock",
                "# This file is automatically @generated by Cargo.\nversion = 3\n\n\
                 [[package]]\nname = \"alpha-dep\"\nversion = \"0.1.0\"\n\
                 source = \"git+https://example.invalid/alpha-dep#abcdef1234567890abcdef1234567890abcdef12\"\n",
            ),
            "alpha-dep",
            "0.1.0",
        )
        .await;
    }

    #[cfg(feature = "npm")]
    #[tokio::test]
    async fn test_1989_yarn_lock_deletion_clears_in_use_versions() {
        assert_lockfile_deletion_clears_in_use_version(
            deps_core::EcosystemId::Npm,
            (
                "package.json",
                r#"{"name":"t","version":"1.0.0","dependencies":{"lodash":"^4.17.0"}}"#,
            ),
            (
                "yarn.lock",
                "# yarn lockfile v1\n\nlodash@^4.17.0:\n  version \"4.17.11\"\n  resolved \"https://registry.yarnpkg.com/lodash/-/lodash-4.17.11.tgz\"\n",
            ),
            "lodash",
            "4.17.11",
        )
        .await;
    }

    /// Regression guard for issue #1395 critic M1: a lock-file reload error falls back to
    /// empty `resolved_versions`/`resolved_version_candidates` maps (pre-existing behavior,
    /// unchanged by this fix) — without a dedicated guard, every previously-resolved
    /// dependency losing its resolution to that empty fallback would look like a genuine
    /// version change and trigger an OSV rescan, replacing a real `Clean`/`Vulnerable`
    /// result with `Skipped` until the next event, on what may be a transient read of a
    /// lock file mid-write.
    #[cfg(feature = "cargo")]
    #[tokio::test]
    async fn test_handle_lockfile_change_skips_osv_rescan_on_lockfile_reload_error() {
        use crate::document::DocumentState;
        use deps_core::osv::{ScanOutcome, SkipReason, VulnerabilityMap};
        use deps_core::{ConcreteVersion, EcosystemId};

        let temp_dir = tempfile::tempdir().unwrap();
        let lockfile_path = temp_dir.path().join("Cargo.lock");
        // Present (so the affected-document scan's `locate_lockfile` finds it) but
        // malformed, so the reload itself fails.
        std::fs::write(&lockfile_path, "not valid toml [[[\n").unwrap();

        let manifest_dir = temp_dir.path().join("crate");
        std::fs::create_dir(&manifest_dir).unwrap();
        let uri = Uri::from_file_path(manifest_dir.join("Cargo.toml")).unwrap();
        let content =
            "[dependencies]\nalpha-dep = { git = \"https://github.com/example/alpha-dep\" }\n"
                .to_string();

        let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
        let backend = service.inner();

        let ecosystem = backend
            .state
            .ecosystem_registry
            .get(deps_core::EcosystemId::Cargo)
            .unwrap();
        let parse_result = Arc::clone(&ecosystem)
            .parse_manifest(
                &content,
                &crate::lsp_types_interop::from_lsp_uri(&uri).unwrap(),
            )
            .await
            .unwrap();
        let mut doc_state =
            DocumentState::new_from_parse_result(EcosystemId::Cargo, content.clone(), parse_result);
        // A previously-successful resolution/scan, which the reload error's empty-map
        // fallback would otherwise make look like a lost resolution.
        doc_state.signals.resolved_versions.insert(
            NormalizedName::for_test("alpha-dep"),
            ConcreteVersion::from("0.1.0"),
        );
        let mut existing = VulnerabilityMap::new();
        existing.insert(
            deps_core::test_util::vuln_key("alpha-dep"),
            ScanOutcome::Skipped(SkipReason::UnmappableName),
        );
        doc_state.update_vulnerabilities(existing);
        let generation_before = doc_state.signals.resolved_versions_generation;
        backend.state.update_document(uri.clone(), doc_state);

        backend
            .handle_lockfile_change(&lockfile_path, deps_core::EcosystemId::Cargo)
            .await;

        let doc = backend.state.get_document(&uri).unwrap();
        assert_eq!(
            doc.signals
                .resolved_versions
                .get(&NormalizedName::for_test("alpha-dep")),
            Some(&ConcreteVersion::from("0.1.0")),
            "a lock-file reload error must leave previously-resolved versions untouched \
             (issue #1424 impl-critic M1), not wipe them with the reload's empty fallback \
             maps"
        );
        assert_matches!(
            doc.signals
                .vulnerabilities
                .get(&deps_core::test_util::vuln_key("alpha-dep")),
            Some(ScanOutcome::Skipped(SkipReason::UnmappableName)),
            "a lock-file reload error must not trigger an OSV rescan — the stale marker \
             would have been overwritten if it had"
        );
        assert_eq!(
            doc.signals.resolved_versions_generation, generation_before,
            "resolved_versions_generation must not bump on a reload error either (critic \
             N2) — a bump here, paired with no rescan, would invalidate an unrelated \
             in-flight scan's staleness guard with nothing to re-trigger a fresh commit"
        );
    }

    /// Config-gated coverage for issue #1395: `vulnerabilities_enabled = false` must
    /// suppress the OSV rescan entirely, even though the resolved version genuinely
    /// changed — `resolved_versions` itself must still update regardless.
    #[cfg(feature = "cargo")]
    #[tokio::test]
    async fn test_handle_lockfile_change_skips_osv_rescan_when_vulnerabilities_disabled() {
        use crate::document::DocumentState;
        use deps_core::osv::{ScanOutcome, SkipReason, VulnerabilityMap};
        use deps_core::{ConcreteVersion, EcosystemId};

        let temp_dir = tempfile::tempdir().unwrap();
        let lockfile_path = temp_dir.path().join("Cargo.lock");
        std::fs::write(
            &lockfile_path,
            "# This file is automatically @generated by Cargo.\nversion = 3\n",
        )
        .unwrap();

        let manifest_dir = temp_dir.path().join("crate");
        std::fs::create_dir(&manifest_dir).unwrap();
        let uri = Uri::from_file_path(manifest_dir.join("Cargo.toml")).unwrap();
        let content =
            "[dependencies]\nalpha-dep = { git = \"https://github.com/example/alpha-dep\" }\n"
                .to_string();

        let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
        let backend = service.inner();
        {
            let mut config = backend.config.write().await;
            config.policy.diagnostics.vulnerabilities_enabled = false;
        }

        let ecosystem = backend
            .state
            .ecosystem_registry
            .get(deps_core::EcosystemId::Cargo)
            .unwrap();
        let parse_result = Arc::clone(&ecosystem)
            .parse_manifest(
                &content,
                &crate::lsp_types_interop::from_lsp_uri(&uri).unwrap(),
            )
            .await
            .unwrap();
        let mut doc_state =
            DocumentState::new_from_parse_result(EcosystemId::Cargo, content.clone(), parse_result);
        let mut stale = VulnerabilityMap::new();
        stale.insert(
            deps_core::test_util::vuln_key("alpha-dep"),
            ScanOutcome::Skipped(SkipReason::UnmappableName),
        );
        doc_state.update_vulnerabilities(stale);
        backend.state.update_document(uri.clone(), doc_state);

        // `alpha-dep` newly gains a resolved version — would trigger a rescan if
        // vulnerability scanning were enabled.
        std::fs::write(
            &lockfile_path,
            "# This file is automatically @generated by Cargo.\nversion = 3\n\n\
             [[package]]\nname = \"alpha-dep\"\nversion = \"0.1.0\"\n\
             source = \"git+https://github.com/example/alpha-dep#abcdef1234567890abcdef1234567890abcdef12\"\n",
        )
        .unwrap();

        backend
            .handle_lockfile_change(&lockfile_path, deps_core::EcosystemId::Cargo)
            .await;

        let doc = backend.state.get_document(&uri).unwrap();
        assert_eq!(
            doc.signals
                .resolved_versions
                .get(&NormalizedName::for_test("alpha-dep"))
                .map(ConcreteVersion::as_str),
            Some("0.1.0"),
            "resolved_versions must still update regardless of vulnerabilities_enabled"
        );
        assert_matches!(
            doc.signals
                .vulnerabilities
                .get(&deps_core::test_util::vuln_key("alpha-dep")),
            Some(ScanOutcome::Skipped(SkipReason::UnmappableName)),
            "vulnerabilities_enabled = false must suppress the rescan even though the \
             resolved version changed"
        );
    }

    /// Issue #1710: `network.offline = true` must suppress the lock-file-triggered OSV rescan
    /// just like the phase A launch gate, even with `vulnerabilities_enabled = true`.
    #[cfg(feature = "cargo")]
    #[tokio::test]
    async fn test_handle_lockfile_change_skips_osv_rescan_when_offline() {
        use crate::document::DocumentState;
        use deps_core::{ConcreteVersion, EcosystemId};

        let temp_dir = tempfile::tempdir().unwrap();
        let lockfile_path = temp_dir.path().join("Cargo.lock");
        std::fs::write(
            &lockfile_path,
            "# This file is automatically @generated by Cargo.\nversion = 3\n",
        )
        .unwrap();

        let manifest_dir = temp_dir.path().join("crate");
        std::fs::create_dir(&manifest_dir).unwrap();
        let uri = Uri::from_file_path(manifest_dir.join("Cargo.toml")).unwrap();
        let content =
            "[dependencies]\nalpha-dep = { git = \"https://github.com/example/alpha-dep\" }\n"
                .to_string();

        let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
        let backend = service.inner();
        {
            let mut config = backend.config.write().await;
            config.policy.diagnostics.vulnerabilities_enabled = true;
            config.policy.network.offline = true;
        }

        let ecosystem = backend
            .state
            .ecosystem_registry
            .get(deps_core::EcosystemId::Cargo)
            .unwrap();
        let parse_result = Arc::clone(&ecosystem)
            .parse_manifest(
                &content,
                &crate::lsp_types_interop::from_lsp_uri(&uri).unwrap(),
            )
            .await
            .unwrap();
        let doc_state =
            DocumentState::new_from_parse_result(EcosystemId::Cargo, content.clone(), parse_result);
        backend.state.update_document(uri.clone(), doc_state);
        let generation_before = backend
            .state
            .get_document(&uri)
            .unwrap()
            .signals
            .resolved_versions_generation;

        // `alpha-dep` newly gains a resolved version — would trigger a rescan if online.
        std::fs::write(
            &lockfile_path,
            "# This file is automatically @generated by Cargo.\nversion = 3\n\n\
             [[package]]\nname = \"alpha-dep\"\nversion = \"0.1.0\"\n\
             source = \"git+https://github.com/example/alpha-dep#abcdef1234567890abcdef1234567890abcdef12\"\n",
        )
        .unwrap();

        backend
            .handle_lockfile_change(&lockfile_path, deps_core::EcosystemId::Cargo)
            .await;

        let doc = backend.state.get_document(&uri).unwrap();
        assert_eq!(
            doc.signals
                .resolved_versions
                .get(&NormalizedName::for_test("alpha-dep"))
                .map(ConcreteVersion::as_str),
            Some("0.1.0"),
            "resolved_versions must still update regardless of offline"
        );
        assert_eq!(
            doc.signals.resolved_versions_generation, generation_before,
            "no rescan scheduled offline, so the generation must not bump"
        );
    }

    /// Issue #1750 case (c): offline, with a cold HTTP cache, a lock-file move of a tier-3
    /// (Dart) dependency leaves its license absent — the previous version's license is evicted
    /// and the blocked refresh must not bring a stale one back.
    #[cfg(feature = "dart")]
    #[tokio::test]
    async fn test_offline_lockfile_move_cold_cache_leaves_license_absent_1750() {
        use crate::document::DocumentState;
        use deps_core::{EcosystemId, NetworkMode};

        fn lock(version: &str) -> String {
            format!(
                "packages:\n  http:\n    dependency: \"direct main\"\n    description:\n      \
                 name: http\n      sha256: \"aa\"\n      url: \"https://pub.dev\"\n    \
                 source: hosted\n    version: \"{version}\"\n"
            )
        }

        let temp_dir = tempfile::tempdir().unwrap();
        let lockfile_path = temp_dir.path().join("pubspec.lock");
        std::fs::write(&lockfile_path, lock("0.13.6")).unwrap();
        let uri = Uri::from_file_path(temp_dir.path().join("pubspec.yaml")).unwrap();
        let content = "name: app\ndependencies:\n  http: ^0.13.6\n".to_string();

        let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
        let backend = service.inner();
        backend.config.write().await.policy.network.offline = true;
        backend.state.cache.set_offline(NetworkMode::Offline);
        backend
            .state
            .set_license_policy(deps_core::LicensePolicy::new(
                Vec::new(),
                vec!["BSD-3-Clause".to_string()],
            ));

        let ecosystem = backend
            .state
            .ecosystem_registry
            .get(EcosystemId::Dart)
            .unwrap();
        let parse_result = Arc::clone(&ecosystem)
            .parse_manifest(
                &content,
                &crate::lsp_types_interop::from_lsp_uri(&uri).unwrap(),
            )
            .await
            .unwrap();
        let doc = DocumentState::new_from_parse_result(EcosystemId::Dart, content, parse_result);
        backend.state.update_document(uri.clone(), doc);

        backend
            .handle_lockfile_change(&lockfile_path, EcosystemId::Dart)
            .await;
        let http = NormalizedName::for_test("http");
        backend
            .state
            .documents
            .get_mut(&uri)
            .unwrap()
            .merge_licenses(HashMap::from([(
                http.clone(),
                vec!["BSD-3-Clause".to_string()],
            )]));

        std::fs::write(&lockfile_path, lock("1.1.0")).unwrap();
        backend
            .handle_lockfile_change(&lockfile_path, EcosystemId::Dart)
            .await;

        // Eviction is synchronous; the blocked refresh runs on a detached task, so keep
        // observing for a bounded window to catch a late stale write.
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(1);
        while tokio::time::Instant::now() < deadline {
            let present = backend
                .state
                .with_document(&uri, |doc| doc.signals.licenses.contains_key(&http))
                .unwrap();
            assert!(
                !present,
                "a moved dependency's license must stay absent offline with a cold cache"
            );
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }

    #[test]
    fn test_server_capabilities_code_lens() {
        let caps = Backend::server_capabilities();
        let code_lens = caps
            .code_lens_provider
            .expect("code lens provider should exist");
        assert_eq!(code_lens.resolve_provider, Some(false));
    }

    #[test]
    fn test_server_capabilities_execute_command_includes_update_all_outdated() {
        let caps = Backend::server_capabilities();
        let execute = caps
            .execute_command_provider
            .expect("execute command provider should exist");
        assert!(
            execute
                .commands
                .contains(&commands::UPDATE_ALL_OUTDATED.to_string())
        );
    }

    #[test]
    fn test_commands_update_all_outdated_matches_code_lens_command_id() {
        assert_eq!(commands::UPDATE_ALL_OUTDATED, "deps-lsp.updateAllOutdated");
    }

    #[test]
    fn test_server_capabilities_execute_command_includes_pin_all_to_sha() {
        let caps = Backend::server_capabilities();
        let execute = caps
            .execute_command_provider
            .expect("execute command provider should exist");
        assert!(
            execute
                .commands
                .contains(&commands::PIN_ALL_TO_SHA.to_string())
        );
    }

    #[test]
    fn test_commands_pin_all_to_sha_matches_ecosystem_command_id() {
        assert_eq!(commands::PIN_ALL_TO_SHA, "deps-lsp.pinAllToSha");
        assert_eq!(
            commands::PIN_ALL_TO_SHA,
            deps_core::lsp_helpers::PIN_ALL_TO_SHA_COMMAND_ID
        );
    }

    #[test]
    fn test_pin_all_to_sha_args_deserialization() {
        let json = serde_json::json!({ "uri": "file:///repo/.github/workflows/ci.yml" });
        let args: PinAllToShaArgs = serde_json::from_value(json).unwrap();
        assert_eq!(args.uri.as_str(), "file:///repo/.github/workflows/ci.yml");
    }

    #[test]
    fn test_update_all_outdated_args_deserialization() {
        let json = serde_json::json!({ "uri": "file:///test/Cargo.toml" });
        let args: UpdateAllOutdatedArgs = serde_json::from_value(json).unwrap();
        assert_eq!(args.uri.as_str(), "file:///test/Cargo.toml");
        assert_eq!(
            args.scope,
            UpdateScope::All,
            "an absent scope means every update"
        );
    }

    #[test]
    fn test_update_all_outdated_args_carry_the_scope_of_a_scoped_lens() {
        let uri = deps_core::test_util::test_uri("/test/Cargo.toml");
        for scope in [
            UpdateScope::Patch,
            UpdateScope::MinorAndPatch,
            UpdateScope::Major,
        ] {
            let lens = deps_core::lsp_helpers::update_scope_lens(scope, 1, &uri, "cmd")
                .expect("a lens for one update");
            let argument = lens
                .command
                .and_then(|command| command.arguments?.pop())
                .expect("the lens carries an argument");
            let args: UpdateAllOutdatedArgs = serde_json::from_value(argument).unwrap();
            assert_eq!(args.scope, scope);
        }
    }

    #[test]
    fn test_build_batch_workspace_edit_uses_document_changes_with_version() {
        let uri = crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri(
            "/test/Cargo.toml",
        ));
        let edits = vec![TextEdit {
            range: Range::default(),
            new_text: "1.2.0".into(),
        }];

        let edit = build_batch_workspace_edit(&uri, Some(7), edits, true);

        assert!(edit.changes.is_none());
        let DocumentChanges::Edits(doc_edits) =
            edit.document_changes.expect("document_changes present")
        else {
            panic!("expected DocumentChanges::Edits variant");
        };
        assert_eq!(doc_edits.len(), 1);
        assert_eq!(doc_edits[0].text_document.uri, uri);
        assert_eq!(doc_edits[0].text_document.version, Some(7));
        assert_eq!(doc_edits[0].edits.len(), 1);
    }

    #[test]
    fn test_build_batch_workspace_edit_falls_back_to_changes_map() {
        let uri = crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri(
            "/test/Cargo.toml",
        ));
        let edits = vec![TextEdit {
            range: Range::default(),
            new_text: "1.2.0".into(),
        }];

        let edit = build_batch_workspace_edit(&uri, Some(7), edits, false);

        assert!(edit.document_changes.is_none());
        let changes = edit.changes.expect("changes present");
        assert_eq!(changes.get(&uri).map(Vec::len), Some(1));
    }

    // Issue #227: `parse_config` (C2) and `did_change_configuration` live-reload
    mod parse_config_tests {
        use super::*;

        #[test]
        fn test_parse_config_accepts_empty_object() {
            let config = parse_config(serde_json::json!({})).expect("empty object is valid");
            assert!(config.policy.freshness.enabled);
        }

        #[test]
        fn test_parse_config_accepts_recognized_keys() {
            let config = parse_config(serde_json::json!({
                "freshness": { "cooldown_secs": 60 }
            }))
            .expect("payload with a recognized key is valid");
            assert_eq!(config.policy.freshness.cooldown_secs, 60);
        }

        /// #1927: `diagnostics.suppress` goes through the same strict `parse_config`; an
        /// unsuppressible kind, a bare `*`, an empty kind list or a stray key keeps the previous
        /// configuration.
        #[test]
        fn test_parse_config_validates_diagnostics_suppress() {
            let config = parse_config(serde_json::json!({
                "diagnostics": { "suppress": [
                    { "package": "request", "kinds": ["deprecated"] },
                    { "package": "@types/*", "kinds": ["outdated", "yanked"] }
                ] }
            }))
            .expect("valid suppression rules parse");
            assert!(!config.policy.diagnostics.suppress.is_empty());

            for bad in [
                serde_json::json!({ "package": "request", "kinds": ["vulnerability"] }),
                serde_json::json!({ "package": "*", "kinds": ["outdated"] }),
                serde_json::json!({ "package": "request", "kinds": [] }),
                serde_json::json!({ "package": "request", "kinds": ["outdated"], "x": 1 }),
            ] {
                let result = parse_config(serde_json::json!({
                    "diagnostics": { "suppress": [bad] }
                }));
                assert!(result.is_none());
            }
        }

        /// C2 regression: a section-wrapped payload (a real shape some clients send)
        /// has none of `DepsConfig`'s own keys, so it would otherwise deserialize
        /// silently into an all-defaults config, discarding the user's settings.
        /// `deny_unknown_fields` rejects it as `deps-lsp` not being a `DepsConfig` field.
        #[test]
        fn test_parse_config_rejects_section_wrapped_payload() {
            let result = parse_config(serde_json::json!({
                "deps-lsp": { "freshness": { "cooldown_secs": 60 } }
            }));
            assert!(
                result.is_none(),
                "a payload with no recognized top-level key must be rejected, not \
                 silently accepted as all-defaults"
            );
        }

        /// Security audit regression: the *previous* "at least one recognized key"
        /// positive-signal check would have accepted this payload outright (it does
        /// contain a real `diagnostics` key) and then silently reset `freshness` and
        /// every other unmentioned section to its default — the same C2 silent-wipe
        /// through a different door. `deny_unknown_fields` closes it: any unrecognized
        /// sibling key anywhere in the payload rejects the whole thing.
        #[test]
        fn test_parse_config_rejects_mixed_blob_with_one_recognized_key_and_unknown_siblings() {
            let result = parse_config(serde_json::json!({
                "diagnostics": { "outdated_severity": 1 },
                "editor": { "fontSize": 14 },
                "python": { "linting": true }
            }));
            assert!(
                result.is_none(),
                "a payload with unrecognized sibling keys must be rejected wholesale, \
                 not accepted because one key happens to match"
            );
        }

        #[test]
        fn test_parse_config_rejects_malformed_field_value() {
            let result = parse_config(serde_json::json!({ "freshness": "not an object" }));
            assert!(result.is_none());
        }

        #[test]
        fn test_parse_config_rejects_non_object_payload() {
            let result = parse_config(serde_json::json!(["not", "an", "object"]));
            assert!(result.is_none());
        }

        /// #1505 P1: `serde`'s `unknown field` message embeds the offending key verbatim, so
        /// a client that flattens attacker/user-controlled text into a settings key (e.g. a
        /// forwarded editor setting) could forge a log line before this fix sanitized the
        /// stringified error via `sanitize_invisible`.
        #[test]
        fn test_parse_config_rejects_and_sanitizes_malicious_unknown_field() {
            let malicious_key = "evil\r\n\x1b[31mERROR deps_lsp: FORGED";
            let payload = serde_json::json!({ malicious_key: true });

            let log = deps_core::test_util::capture_tracing_output(|| {
                let result = parse_config(payload);
                assert!(result.is_none());
            });

            assert_eq!(
                log.lines().count(),
                1,
                "a crafted config key must not forge an extra log line: {log:?}"
            );
            assert!(
                !log.contains(malicious_key),
                "the raw, un-escaped payload (with its literal CR/ESC bytes) must not survive \
                 intact: {log:?}"
            );
        }

        /// End-to-end regression for issue #1083 critic S1: `diagnostic::Severity`'s
        /// `Deserialize` clamps an out-of-range integer instead of failing, so this pins
        /// the *whole pipeline* — a raw JSON config payload with an out-of-range
        /// `unknown_severity` value must (a) still parse successfully through
        /// `parse_config`/`DepsConfig` rather than being rejected wholesale, and (b) the
        /// clamped severity must actually reach a real, published diagnostic's LSP wire
        /// representation, not just the intermediate `Severity` value.
        #[test]
        fn test_parse_config_clamps_out_of_range_severity_through_to_a_published_diagnostic() {
            let config = parse_config(serde_json::json!({
                "diagnostics": { "unknown_severity": 999 }
            }))
            .expect("an out-of-range severity must not fail the whole config parse");
            assert_eq!(
                config.policy.diagnostics.unknown_severity,
                deps_core::diagnostic::Severity::Hint,
                "999 must clamp to the least-severe defined variant"
            );

            let parse_result = deps_core::test_util::stub_parse_result(1);
            let cached_versions = std::collections::HashMap::new();
            let resolved_versions = std::collections::HashMap::new();
            let diagnostics = deps_core::lsp_helpers::generate_diagnostics_from_cache(
                &parse_result,
                deps_core::VersionData::new(&cached_versions, &resolved_versions),
                &deps_core::test_util::StubFormatter::DEFAULT,
                deps_core::ParseResult::uri(&parse_result),
                deps_core::FreshnessSettings::default(),
                config.policy.diagnostics.to_severities(),
                deps_core::PublishTime::now(),
            );
            let unknown_package_diagnostic = diagnostics
                .into_iter()
                .find(|d| d.message().contains("Unknown package"))
                .expect(
                    "the stub dependency has no cached versions, so it must be reported unknown",
                );
            assert_eq!(
                unknown_package_diagnostic.severity,
                Some(deps_core::diagnostic::Severity::Hint)
            );

            // The pipeline's final hop: the domain `Diagnostic` converts to the exact
            // LSP wire severity a real client would render.
            let ls_diagnostic =
                crate::lsp_types_interop::to_lsp_diagnostic(unknown_package_diagnostic);
            assert_eq!(
                ls_diagnostic.severity,
                Some(tower_lsp_server::ls_types::DiagnosticSeverity::HINT)
            );
        }
    }

    /// Tester gap: only the `false`/absent branch of these two capability checks was
    /// incidentally covered (every other test builds a `Backend` that never sets
    /// `client_capabilities`). These pin the `true` branch directly.
    mod capability_support_tests {
        use super::*;
        use tower_lsp_server::ls_types::{
            ClientCapabilities, CodeLensWorkspaceClientCapabilities,
            DiagnosticWorkspaceClientCapabilities, DynamicRegistrationClientCapabilities,
            InlayHintWorkspaceClientCapabilities, WorkspaceClientCapabilities,
        };

        #[tokio::test]
        async fn test_did_change_configuration_dynamic_registration_supported_true_branch() {
            let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
            let backend = service.inner();

            *backend.client_capabilities.write().await = Some(ClientCapabilities {
                workspace: Some(WorkspaceClientCapabilities {
                    did_change_configuration: Some(DynamicRegistrationClientCapabilities {
                        dynamic_registration: Some(true),
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            });

            assert!(
                backend
                    .did_change_configuration_dynamic_registration_supported()
                    .await
            );
        }

        #[tokio::test]
        async fn test_diagnostic_refresh_supported_true_branch() {
            let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
            let backend = service.inner();

            *backend.client_capabilities.write().await = Some(ClientCapabilities {
                workspace: Some(WorkspaceClientCapabilities {
                    diagnostics: Some(DiagnosticWorkspaceClientCapabilities {
                        refresh_support: Some(true),
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            });

            assert!(backend.diagnostic_refresh_supported().await);
        }

        /// Issue #493: `inlay_hint_refresh`/`code_lens_refresh` are now capability-gated
        /// before being fired off, so a wrong reading here would either silently drop a
        /// refresh a client actually wants, or (pre-fix) let a client that never
        /// declared support hang the caller. Pin both branches for each helper.
        #[tokio::test]
        async fn test_inlay_hint_refresh_supported_true_branch() {
            let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
            let backend = service.inner();

            *backend.client_capabilities.write().await = Some(ClientCapabilities {
                workspace: Some(WorkspaceClientCapabilities {
                    inlay_hint: Some(InlayHintWorkspaceClientCapabilities {
                        refresh_support: Some(true),
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            });

            assert!(backend.inlay_hint_refresh_supported().await);
        }

        #[tokio::test]
        async fn test_inlay_hint_refresh_supported_false_when_absent() {
            let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
            let backend = service.inner();

            assert!(!backend.inlay_hint_refresh_supported().await);
        }

        #[tokio::test]
        async fn test_code_lens_refresh_supported_true_branch() {
            let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
            let backend = service.inner();

            *backend.client_capabilities.write().await = Some(ClientCapabilities {
                workspace: Some(WorkspaceClientCapabilities {
                    code_lens: Some(CodeLensWorkspaceClientCapabilities {
                        refresh_support: Some(true),
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            });

            assert!(backend.code_lens_refresh_supported().await);
        }

        #[tokio::test]
        async fn test_code_lens_refresh_supported_false_when_absent() {
            let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
            let backend = service.inner();

            assert!(!backend.code_lens_refresh_supported().await);
        }

        /// `initialize` must snapshot both flags into `ServerState` (mirroring
        /// `progress_supported`) so the fire-and-forget call sites in
        /// `document::lifecycle` can read them without an async `ClientCapabilities`
        /// lock (issue #493).
        #[tokio::test]
        async fn test_initialize_propagates_refresh_support_flags_into_state() {
            let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
            let backend = service.inner();

            assert!(!backend.state.inlay_hint_refresh_supported());
            assert!(!backend.state.code_lens_refresh_supported());

            let result = backend
                .initialize(InitializeParams {
                    capabilities: ClientCapabilities {
                        workspace: Some(WorkspaceClientCapabilities {
                            inlay_hint: Some(InlayHintWorkspaceClientCapabilities {
                                refresh_support: Some(true),
                            }),
                            code_lens: Some(CodeLensWorkspaceClientCapabilities {
                                refresh_support: Some(true),
                            }),
                            ..Default::default()
                        }),
                        ..Default::default()
                    },
                    ..Default::default()
                })
                .await;

            assert!(result.is_ok());
            assert!(backend.state.inlay_hint_refresh_supported());
            assert!(backend.state.code_lens_refresh_supported());
        }

        #[tokio::test]
        async fn test_initialize_without_refresh_capabilities_keeps_state_flags_false() {
            let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
            let backend = service.inner();

            let result = backend.initialize(InitializeParams::default()).await;

            assert!(result.is_ok());
            assert!(!backend.state.inlay_hint_refresh_supported());
            assert!(!backend.state.code_lens_refresh_supported());
        }
    }

    mod initialize_tests {
        use super::*;

        /// Tester gap: `initialize` shares `parse_config` with `did_change_configuration`
        /// (only the latter had end-to-end coverage), so this exercises the same
        /// `deny_unknown_fields` positive-signal path through `Backend::initialize` itself
        /// — a section-wrapped `initializationOptions` payload must not silently reset the
        /// user's config to defaults.
        #[tokio::test]
        async fn test_initialize_applies_valid_initialization_options() {
            let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
            let backend = service.inner();

            let result = backend
                .initialize(InitializeParams {
                    initialization_options: Some(
                        serde_json::json!({ "freshness": { "cooldown_secs": 60 } }),
                    ),
                    ..Default::default()
                })
                .await;

            assert!(result.is_ok());
            assert_eq!(
                backend.config.read().await.policy.freshness.cooldown_secs,
                60
            );
        }

        /// C2 through `initialize`: a section-wrapped payload (`deny_unknown_fields`
        /// rejects `deps-lsp` as an unrecognized top-level key) must leave the
        /// already-`Default`-constructed config untouched, not reset it to some other
        /// all-defaults value silently.
        #[tokio::test]
        async fn test_initialize_keeps_default_config_on_malformed_initialization_options() {
            let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
            let backend = service.inner();

            let result = backend
                .initialize(InitializeParams {
                    initialization_options: Some(
                        serde_json::json!({ "deps-lsp": { "freshness": { "cooldown_secs": 60 } } }),
                    ),
                    ..Default::default()
                })
                .await;

            assert!(result.is_ok());
            assert_eq!(
                backend.config.read().await.policy.freshness.cooldown_secs,
                deps_core::DEFAULT_COOLDOWN_SECS,
                "malformed initializationOptions must not silently change the config"
            );
        }

        #[tokio::test]
        async fn test_initialize_without_initialization_options_keeps_defaults() {
            let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
            let backend = service.inner();

            let result = backend.initialize(InitializeParams::default()).await;

            assert!(result.is_ok());
            assert!(backend.config.read().await.policy.freshness.enabled);
        }

        /// Tester gap (issue #660/#661): `initializationOptions.license_policy` had no
        /// coverage through the real JSON -> `parse_config` -> `LicensePolicyConfig`
        /// deserializer path — existing tests only constructed `LicensePolicyConfig` as a
        /// Rust struct literal. Also proves `initialize` mirrors the parsed policy onto
        /// `ServerState` (critic C1), not just `Backend::config`.
        #[tokio::test]
        async fn test_initialize_applies_valid_license_policy() {
            let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
            let backend = service.inner();

            let result = backend
                .initialize(InitializeParams {
                    initialization_options: Some(serde_json::json!({
                        "license_policy": { "allow": ["MIT", "Apache-2.0"], "deny": ["GPL-3.0"] }
                    })),
                    ..Default::default()
                })
                .await;

            assert!(result.is_ok());
            let config = backend.config.read().await;
            assert_eq!(
                config.policy.license_policy.allow,
                vec!["MIT".to_string(), "Apache-2.0".to_string()]
            );
            assert_eq!(
                config.policy.license_policy.deny,
                vec!["GPL-3.0".to_string()]
            );
            drop(config);

            let mirrored = backend.state.license_policy();
            assert_eq!(
                mirrored.allow,
                vec!["MIT".to_string(), "Apache-2.0".to_string()]
            );
            assert_eq!(mirrored.deny, vec!["GPL-3.0".to_string()]);
        }

        /// Issue #1437, mirroring `test_initialize_applies_valid_license_policy`: proves the
        /// real JSON -> `parse_config` -> `TyposquatConfig` deserializer path, and that
        /// `initialize` mirrors the parsed flag onto `ServerState` (not just `Backend::config`).
        #[tokio::test]
        async fn test_initialize_applies_valid_typosquat_config() {
            let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
            let backend = service.inner();

            assert!(
                !backend.state.typosquat_checks().is_active(),
                "must default to disabled before any config is applied"
            );

            let result = backend
                .initialize(InitializeParams {
                    initialization_options: Some(serde_json::json!({
                        "typosquat": { "enabled": true }
                    })),
                    ..Default::default()
                })
                .await;

            assert!(result.is_ok());
            assert!(backend.config.read().await.policy.typosquat.enabled);
            assert!(backend.state.typosquat_checks().is_active());
        }

        /// Issue #1456, spec 072, mirroring `test_initialize_applies_valid_typosquat_config`.
        #[tokio::test]
        async fn test_initialize_applies_valid_gossip_config() {
            let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
            let backend = service.inner();

            assert!(
                !backend.state.gossip_checks().is_active(),
                "must default to disabled before any config is applied"
            );

            let result = backend
                .initialize(InitializeParams {
                    initialization_options: Some(serde_json::json!({
                        "gossip": { "enabled": true }
                    })),
                    ..Default::default()
                })
                .await;

            assert!(result.is_ok());
            assert!(backend.config.read().await.policy.gossip.enabled);
            assert!(backend.state.gossip_checks().is_active());
        }

        /// Tester gap: an invalid SPDX entry must be dropped (with a warning) rather than
        /// rejecting the whole `initializationOptions` payload — `deserialize_spdx_list`
        /// filters at deserialize time, not `deny_unknown_fields`-style hard rejection.
        #[tokio::test]
        async fn test_initialize_drops_invalid_spdx_entry_keeps_rest_of_config() {
            let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
            let backend = service.inner();

            let result = backend
                .initialize(InitializeParams {
                    initialization_options: Some(serde_json::json!({
                        "license_policy": { "allow": ["MIT", "not a valid spdx expression"] },
                        "freshness": { "cooldown_secs": 60 }
                    })),
                    ..Default::default()
                })
                .await;

            assert!(result.is_ok());
            let config = backend.config.read().await;
            assert_eq!(
                config.policy.license_policy.allow,
                vec!["MIT".to_string()],
                "the invalid entry must be dropped, not reject the whole payload"
            );
            assert_eq!(
                config.policy.freshness.cooldown_secs, 60,
                "the rest of the config must still apply"
            );
        }
    }

    mod did_change_configuration_tests {
        use super::*;
        use deps_core::net_policy::{MapEnv, PRIVATE_REGISTRY_HOSTS_ENV};
        use tower_lsp_server::ls_types::DidChangeConfigurationParams;

        fn all_registries_settings() -> DidChangeConfigurationParams {
            DidChangeConfigurationParams {
                settings: serde_json::json!({ "registries": { "workspace_registries": "all" } }),
            }
        }

        /// A service whose allowlist is explicitly unset, so the test cannot be affected by
        /// `DEPS_LSP_PRIVATE_REGISTRY_HOSTS` in the runner's environment.
        fn unset_allowlist_service() -> (
            tower_lsp_server::LspService<Backend>,
            tower_lsp_server::ClientSocket,
        ) {
            tower_lsp_server::LspService::build(|client| {
                Backend::with_state(client, ServerState::from_env_source(&MapEnv::new()))
            })
            .finish()
        }

        fn private_url(host: &str) -> url::Url {
            url::Url::parse(&format!("https://{host}/index")).unwrap()
        }

        /// #1798: the repository-controllable setting alone must never reach a private host.
        #[tokio::test]
        async fn test_all_setting_without_allowlist_cannot_reach_private_hosts() {
            let (service, _socket) = unset_allowlist_service();
            let backend = service.inner();

            backend
                .did_change_configuration(all_registries_settings())
                .await;

            let policy = &backend.state.registry_policy;
            assert_eq!(
                policy.get(),
                deps_core::net_policy::WorkspaceRegistryAccess::All
            );
            assert!(!policy.permits_url(&private_url("10.0.0.1")));
            assert!(policy.permits_url(&private_url("index.crates.io")));
        }

        /// #1798: with the environment allowlist, `"all"` reaches exactly the listed hosts, and a
        /// later settings change cannot widen or narrow the allowlist itself.
        #[tokio::test]
        async fn test_all_setting_reaches_only_allowlisted_hosts() {
            let state = ServerState::from_env_source(
                &MapEnv::new().with_var(PRIVATE_REGISTRY_HOSTS_ENV, "10.0.0.0/8"),
            );
            let (service, _socket) =
                tower_lsp_server::LspService::build(|client| Backend::with_state(client, state))
                    .finish();
            let backend = service.inner();

            backend
                .did_change_configuration(all_registries_settings())
                .await;
            let policy = &backend.state.registry_policy;
            assert!(policy.permits_url(&private_url("10.1.2.3")));
            assert!(!policy.permits_url(&private_url("192.168.0.1")));

            backend
                .did_change_configuration(DidChangeConfigurationParams {
                    settings: serde_json::json!({ "registries": { "workspace_registries": "off" } }),
                })
                .await;
            assert!(!policy.permits_url(&private_url("10.1.2.3")));
            backend
                .did_change_configuration(all_registries_settings())
                .await;
            assert!(policy.permits_url(&private_url("10.1.2.3")));
            assert!(!policy.permits_url(&private_url("192.168.0.1")));
        }

        /// #1811: the allowlist and the egress opt-in read from the environment source reach the
        /// live registry policy handle.
        #[test]
        fn test_environment_source_reaches_the_registry_policy() {
            use deps_core::net_policy::{GuardedEgress, WORKSPACE_REGISTRY_PROXY_ENV};

            let state = ServerState::from_env_source(
                &MapEnv::new()
                    .with_var(PRIVATE_REGISTRY_HOSTS_ENV, "10.0.0.0/8")
                    .with_var(WORKSPACE_REGISTRY_PROXY_ENV, "proxy"),
            );
            assert!(!state.registry_policy.allowlist().is_empty());
            assert_eq!(state.registry_policy.egress(), GuardedEgress::Proxy);
            assert_eq!(
                ServerState::from_env_source(&MapEnv::new())
                    .registry_policy
                    .egress(),
                GuardedEgress::Direct
            );
        }

        /// #1816: a system proxy that guarded registries bypass is announced once, naming the
        /// opt-in variable, but only after a request actually went out over a guarded transport:
        /// `initialize` is silent, an operator-owned-only setup never connects directly, and
        /// opting in silences it.
        #[cfg(all(not(windows), any(feature = "cargo", feature = "github-actions")))]
        #[tokio::test]
        async fn test_bypassed_system_proxy_is_announced_after_guarded_traffic() {
            use deps_core::HttpCache;
            use deps_core::net_policy::{SystemProxy, WORKSPACE_REGISTRY_PROXY_ENV};
            use futures::StreamExt as _;

            let proxied = || {
                MapEnv::new()
                    .with_proxy(SystemProxy::for_test(Some("http://proxy.corp:3128"), None))
            };
            let mut server = mockito::Server::new_async().await;
            let _mock = server
                .mock("GET", "/pkg")
                .with_status(200)
                .with_body("ok")
                .expect_at_least(1)
                .create_async()
                .await;
            let url = format!("{}/pkg", server.url());

            let source = proxied();
            let (service, mut socket) = tower_lsp_server::LspService::build(move |client| {
                Backend::with_state(client, ServerState::from_env_source(&source))
            })
            .finish();
            service
                .inner()
                .initialize(InitializeParams::default())
                .await
                .unwrap();
            assert!(
                tokio::time::timeout(std::time::Duration::from_millis(200), socket.next())
                    .await
                    .is_err(),
                "initialize must not announce a proxy nothing has bypassed yet"
            );

            let state = ServerState::from_env_source(&proxied());
            assert!(state.take_egress_notice().is_none());
            let cache = HttpCache::with_policy(Arc::clone(&state.registry_policy));
            cache.get_cached(&url).await.unwrap();
            assert!(
                state.take_egress_notice().is_none(),
                "an operator-owned or public request does not connect directly"
            );
            cache.get_cached_workspace(&url).await.unwrap();
            let notice = state
                .take_egress_notice()
                .expect("a guarded request went out");
            assert!(notice.message().contains(WORKSPACE_REGISTRY_PROXY_ENV));
            assert!(state.take_egress_notice().is_none(), "announced once");

            let opted_in = ServerState::from_env_source(
                &proxied().with_var(WORKSPACE_REGISTRY_PROXY_ENV, "proxy"),
            );
            let cache = HttpCache::with_policy(Arc::clone(&opted_in.registry_policy));
            cache.get_cached_workspace(&url).await.unwrap();
            assert!(
                opted_in.take_egress_notice().is_none(),
                "an opted-in proxy must not warn"
            );
        }

        /// #1798: the user is warned once on the transition into an ineffective `"all"`, not on
        /// every later change that leaves it ineffective, and again after it was left and re-entered.
        #[cfg(all(not(windows), any(feature = "cargo", feature = "github-actions")))]
        #[tokio::test]
        async fn test_ineffective_all_setting_warns_once_per_transition() {
            use futures::StreamExt as _;

            let (service, mut socket) = unset_allowlist_service();
            let backend = service.inner();

            for _ in 0..2 {
                backend
                    .did_change_configuration(all_registries_settings())
                    .await;
            }
            let first = next_client_message(&mut socket).await;
            assert!(show_message_text(&first).contains("DEPS_LSP_PRIVATE_REGISTRY_HOSTS"));
            assert!(
                tokio::time::timeout(std::time::Duration::from_millis(200), socket.next())
                    .await
                    .is_err(),
                "an unchanged ineffective setting must not warn again"
            );

            backend
                .did_change_configuration(DidChangeConfigurationParams {
                    settings: serde_json::json!({}),
                })
                .await;
            backend
                .did_change_configuration(all_registries_settings())
                .await;
            let again = next_client_message(&mut socket).await;
            assert!(show_message_text(&again).contains("DEPS_LSP_PRIVATE_REGISTRY_HOSTS"));
        }

        /// #1798: an effective `"all"` (non-empty allowlist) shows no warning.
        #[cfg(all(not(windows), any(feature = "cargo", feature = "github-actions")))]
        #[tokio::test]
        async fn test_effective_all_setting_does_not_warn() {
            use futures::StreamExt as _;

            let state = ServerState::from_env_source(
                &MapEnv::new().with_var(PRIVATE_REGISTRY_HOSTS_ENV, "10.0.0.0/8"),
            );
            let (service, mut socket) =
                tower_lsp_server::LspService::build(|client| Backend::with_state(client, state))
                    .finish();
            service
                .inner()
                .did_change_configuration(all_registries_settings())
                .await;
            assert!(
                tokio::time::timeout(std::time::Duration::from_millis(200), socket.next())
                    .await
                    .is_err()
            );
        }

        /// A render-time-only config change (here `diagnostics.ignore`) must make the client
        /// re-request inlay hints, which now depend on package suppression.
        #[tokio::test]
        async fn test_did_change_configuration_without_reparse_refreshes_inlay_hints() {
            use futures::StreamExt as _;
            use tower::Service as _;

            let (mut service, mut socket) =
                tower_lsp_server::LspService::build(Backend::new).finish();
            let init = tower_lsp_server::jsonrpc::Request::build("initialize")
                .id(1_i64)
                .params(serde_json::to_value(InitializeParams::default()).unwrap())
                .finish();
            assert!(service.call(init).await.unwrap().is_some_and(|r| r.is_ok()));
            let backend = service.inner();
            backend.state.set_inlay_hint_refresh_supported(true);

            backend
                .did_change_configuration(DidChangeConfigurationParams {
                    settings: serde_json::json!({ "diagnostics": { "ignore": ["serde"] } }),
                })
                .await;

            let methods = tokio::time::timeout(std::time::Duration::from_secs(2), async {
                let mut methods = Vec::new();
                while let Some(message) = socket.next().await {
                    methods.push(message.method().to_owned());
                    if message.method() == "workspace/inlayHint/refresh" {
                        break;
                    }
                }
                methods
            })
            .await
            .expect("no inlay hint refresh request within the timeout");
            let request = methods.last().map(String::as_str);
            assert_eq!(request, Some("workspace/inlayHint/refresh"), "{methods:?}");
        }

        #[tokio::test]
        async fn test_did_change_configuration_applies_valid_payload() {
            let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
            let backend = service.inner();

            backend
                .did_change_configuration(DidChangeConfigurationParams {
                    settings: serde_json::json!({ "freshness": { "cooldown_secs": 60 } }),
                })
                .await;

            assert_eq!(
                backend.config.read().await.policy.freshness.cooldown_secs,
                60
            );
        }

        /// #1830: a configuration change (fixed proxy, token, network mode) empties the
        /// interactive-fetch failure memo instead of waiting out its TTL.
        #[tokio::test]
        async fn test_did_change_configuration_empties_interactive_fetch_gate() {
            use deps_core::lsp_helpers::{
                FetchContext, InteractiveFetchRequest, await_interactive_fetch,
            };
            use deps_core::{DependencySource, PackageName, VersionData};
            use std::collections::HashMap;

            let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
            let backend = service.inner();
            let gate = &backend.state.interactive_fetch;
            let (cached, resolved) = (HashMap::new(), HashMap::new());
            let package = PackageName::new("serde");
            let source = DependencySource::Registry;
            let manifest = url::Url::parse("file:///project/Cargo.toml").unwrap();
            let request = InteractiveFetchRequest::from_parts(
                VersionData::new(&cached, &resolved)
                    .with_ecosystem(deps_core::EcosystemId::Cargo)
                    .with_interactive_fetch_gate(gate),
                &manifest,
                deps_core::test_util::package_key(package.as_str()),
                source,
                FetchContext::Hover,
            );
            await_interactive_fetch(
                &deps_core::test_util::MockRegistry::new(),
                async { Err::<(), _>(deps_core::DepsError::Io(std::io::Error::other("down"))) },
                request,
                deps_core::lsp_helpers::AuxiliaryLookup::PinResolution,
            )
            .await;
            assert_eq!(gate.len(), 1);

            backend
                .did_change_configuration(DidChangeConfigurationParams {
                    settings: serde_json::json!({ "freshness": { "cooldown_secs": 60 } }),
                })
                .await;

            assert!(gate.is_empty());
        }

        /// C2 end-to-end: a section-wrapped payload must never wipe the previously
        /// stored configuration back to defaults.
        #[tokio::test]
        async fn test_did_change_configuration_keeps_previous_on_malformed_payload() {
            let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
            let backend = service.inner();

            backend
                .did_change_configuration(DidChangeConfigurationParams {
                    settings: serde_json::json!({ "freshness": { "cooldown_secs": 60 } }),
                })
                .await;
            assert_eq!(
                backend.config.read().await.policy.freshness.cooldown_secs,
                60
            );

            backend
                .did_change_configuration(DidChangeConfigurationParams {
                    settings: serde_json::json!({ "deps-lsp": { "freshness": { "cooldown_secs": 999 } } }),
                })
                .await;

            assert_eq!(
                backend.config.read().await.policy.freshness.cooldown_secs,
                60,
                "a malformed/unrecognized payload must not overwrite the previous configuration"
            );
        }

        /// §2.1 point 4: `null` settings mean the client expects the pull form
        /// (`workspace/configuration`), which v1 does not implement — must be a no-op,
        /// not a reset to defaults.
        #[tokio::test]
        async fn test_did_change_configuration_null_settings_is_noop() {
            let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
            let backend = service.inner();

            backend
                .did_change_configuration(DidChangeConfigurationParams {
                    settings: serde_json::json!({ "freshness": { "cooldown_secs": 60 } }),
                })
                .await;
            assert_eq!(
                backend.config.read().await.policy.freshness.cooldown_secs,
                60
            );

            backend
                .did_change_configuration(DidChangeConfigurationParams {
                    settings: serde_json::Value::Null,
                })
                .await;

            assert_eq!(
                backend.config.read().await.policy.freshness.cooldown_secs,
                60
            );
        }

        /// Tester gap (issue #660/#661): mirrors `initialize_tests::
        /// test_initialize_applies_valid_license_policy` for `did_change_configuration`,
        /// proving both `initializationOptions` and `workspace/didChangeConfiguration`
        /// reach the same `parse_config`/`LicensePolicyConfig` deserializer and both
        /// mirror the result onto `ServerState` (critic C1) — not just one of the two
        /// entry points.
        #[tokio::test]
        async fn test_did_change_configuration_applies_valid_license_policy() {
            let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
            let backend = service.inner();

            backend
                .did_change_configuration(DidChangeConfigurationParams {
                    settings: serde_json::json!({
                        "license_policy": { "allow": ["MIT"], "deny": ["GPL-3.0", "AGPL-3.0"] }
                    }),
                })
                .await;

            let config = backend.config.read().await;
            assert_eq!(config.policy.license_policy.allow, vec!["MIT".to_string()]);
            assert_eq!(
                config.policy.license_policy.deny,
                vec!["GPL-3.0".to_string(), "AGPL-3.0".to_string()]
            );
            drop(config);

            let mirrored = backend.state.license_policy();
            assert_eq!(mirrored.allow, vec!["MIT".to_string()]);
            assert_eq!(
                mirrored.deny,
                vec!["GPL-3.0".to_string(), "AGPL-3.0".to_string()]
            );
        }

        /// Issue #1517 critique S5: `osv_checks` must start `Active` (the
        /// opt-out feature's own default, unlike typosquat/gossip's opt-in `false`), track a
        /// disable, and track a re-enable — the transition
        /// `did_change_configuration` actually watches for before triggering
        /// `trigger_rescan_for_open_documents`.
        #[tokio::test]
        async fn test_did_change_configuration_tracks_osv_checks_transitions() {
            let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
            let backend = service.inner();

            assert!(
                backend.state.osv_checks().is_active(),
                "must start true, matching DepsConfig::default()'s own \
                 vulnerabilities_enabled: true / offline: false"
            );

            backend
                .did_change_configuration(DidChangeConfigurationParams {
                    settings: serde_json::json!({
                        "diagnostics": { "vulnerabilities_enabled": false }
                    }),
                })
                .await;
            assert!(!backend.state.osv_checks().is_active());

            backend
                .did_change_configuration(DidChangeConfigurationParams {
                    settings: serde_json::json!({
                        "diagnostics": { "vulnerabilities_enabled": true }
                    }),
                })
                .await;
            assert!(backend.state.osv_checks().is_active());
        }

        /// Same transition, driven by `network.offline` instead of `vulnerabilities_enabled` —
        /// both flags must degrade the effective state identically (issue #1517 critique S3).
        #[tokio::test]
        async fn test_did_change_configuration_tracks_osv_checks_via_offline() {
            let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
            let backend = service.inner();

            backend
                .did_change_configuration(DidChangeConfigurationParams {
                    settings: serde_json::json!({ "network": { "offline": true } }),
                })
                .await;
            assert!(!backend.state.osv_checks().is_active());

            backend
                .did_change_configuration(DidChangeConfigurationParams {
                    settings: serde_json::json!({ "network": { "offline": false } }),
                })
                .await;
            assert!(backend.state.osv_checks().is_active());
        }

        /// Typosquat and GOSSIP gates fold in network reachability, so an enabled feature goes
        /// `Inactive` while offline and its offline -> online edge is observable — the edge
        /// `did_change_configuration` uses to trigger the catch-up prefetch.
        #[tokio::test]
        async fn test_did_change_configuration_typosquat_gossip_gates_follow_network() {
            let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
            let backend = service.inner();

            backend
                .did_change_configuration(DidChangeConfigurationParams {
                    settings: serde_json::json!({
                        "typosquat": { "enabled": true },
                        "gossip": { "enabled": true },
                        "network": { "offline": true }
                    }),
                })
                .await;
            let offline_typosquat = backend.state.typosquat_checks();
            let offline_gossip = backend.state.gossip_checks();
            assert!(!offline_typosquat.is_active());
            assert!(!offline_gossip.is_active());

            backend
                .did_change_configuration(DidChangeConfigurationParams {
                    settings: serde_json::json!({
                        "typosquat": { "enabled": true },
                        "gossip": { "enabled": true },
                        "network": { "offline": false }
                    }),
                })
                .await;
            assert!(
                backend
                    .state
                    .typosquat_checks()
                    .activated_since(offline_typosquat)
            );
            assert!(
                backend
                    .state
                    .gossip_checks()
                    .activated_since(offline_gossip)
            );
        }

        /// Issue #1437, mirroring `initialize_tests::test_initialize_applies_valid_typosquat_config`:
        /// proves `workspace/didChangeConfiguration` reaches the same `parse_config` ->
        /// `TyposquatConfig` deserializer path and mirrors the result onto `ServerState`.
        #[tokio::test]
        async fn test_did_change_configuration_applies_valid_typosquat_config() {
            let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
            let backend = service.inner();

            backend
                .did_change_configuration(DidChangeConfigurationParams {
                    settings: serde_json::json!({ "typosquat": { "enabled": true } }),
                })
                .await;

            assert!(backend.config.read().await.policy.typosquat.enabled);
            assert!(backend.state.typosquat_checks().is_active());
        }

        /// #1799: notifications run concurrently, so two overlapping applies must never leave
        /// one config's mirrored `ServerState` flags next to the other's `DepsConfig`.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn test_concurrent_did_change_configuration_keeps_mirrors_consistent() {
            let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
            let backend = service.inner();

            for round in 0..20 {
                let changes = (0..16).map(|i| {
                    let on = i % 2 == 0;
                    backend.did_change_configuration(DidChangeConfigurationParams {
                        settings: serde_json::json!({
                            "typosquat": { "enabled": on },
                            "network": { "offline": on },
                        }),
                    })
                });
                futures::future::join_all(changes).await;

                let config = backend.config.read().await;
                assert_eq!(
                    backend.state.typosquat_checks(),
                    config.policy.typosquat_checks(),
                    "round {round}: typosquat mirror diverged from the final config"
                );
                assert_eq!(
                    backend.state.cache.is_offline(),
                    config.policy.network.offline,
                    "round {round}: offline mirror diverged from the final config"
                );
                assert!(backend.state.config_epoch().is_settled());
            }
        }

        /// Issue #1456, spec 072, mirroring
        /// `test_did_change_configuration_applies_valid_typosquat_config`.
        #[tokio::test]
        async fn test_did_change_configuration_applies_valid_gossip_config() {
            let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
            let backend = service.inner();

            backend
                .did_change_configuration(DidChangeConfigurationParams {
                    settings: serde_json::json!({ "gossip": { "enabled": true } }),
                })
                .await;

            assert!(backend.config.read().await.policy.gossip.enabled);
            assert!(backend.state.gossip_checks().is_active());
        }

        /// Issue #483 (critic M6a): the primary UX of the flag — a live
        /// `workspace/didChangeConfiguration` toggle must both block fetches immediately
        /// when turned on and let them resume immediately when turned back off, with no
        /// editor restart.
        #[tokio::test]
        async fn test_did_change_configuration_offline_to_online_transition_resumes_fetching() {
            let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
            let backend = service.inner();

            let mut server = mockito::Server::new_async().await;
            let url = format!("{}/api/data", server.url());

            backend
                .did_change_configuration(DidChangeConfigurationParams {
                    settings: serde_json::json!({ "network": { "offline": true } }),
                })
                .await;
            assert!(backend.state.cache.is_offline());

            let blocked_mock = server
                .mock("GET", "/api/data")
                .with_status(200)
                .with_body("must not be fetched")
                .expect(0)
                .create_async()
                .await;
            let result = backend.state.cache.get_cached(&url).await;
            assert_matches!(result, Err(deps_core::DepsError::Offline { .. }));
            blocked_mock.assert_async().await;

            backend
                .did_change_configuration(DidChangeConfigurationParams {
                    settings: serde_json::json!({ "network": { "offline": false } }),
                })
                .await;
            assert!(!backend.state.cache.is_offline());

            let resumed_mock = server
                .mock("GET", "/api/data")
                .with_status(200)
                .with_body("fetched after returning online")
                .expect(1)
                .create_async()
                .await;
            let result = backend.state.cache.get_cached(&url).await.unwrap();
            assert_eq!(result.as_ref(), b"fetched after returning online");
            resumed_mock.assert_async().await;
        }

        /// Issue #499: `cold_start.rate_limit_ms` was parsed into `DepsConfig` but
        /// never reached the live `ColdStartLimiter`, which always used the
        /// hardcoded 100ms interval it was constructed with. A live-reloaded,
        /// shorter interval must actually change rate-limiting behavior.
        #[tokio::test]
        async fn test_did_change_configuration_updates_cold_start_rate_limit() {
            let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
            let backend = service.inner();
            let uri =
                crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri("/test.toml"));

            assert!(backend.state.cold_start_limiter.allow_cold_start(&uri));
            assert!(
                !backend.state.cold_start_limiter.allow_cold_start(&uri),
                "second immediate request blocked under the default 100ms interval"
            );

            // `rate_limit_ms: 0` disables rate limiting entirely (`elapsed < ZERO` is
            // never true), so the assertion below is deterministic regardless of
            // scheduling jitter — no sleep, unlike a short nonzero interval would need.
            backend
                .did_change_configuration(DidChangeConfigurationParams {
                    settings: serde_json::json!({ "cold_start": { "rate_limit_ms": 0 } }),
                })
                .await;
            assert_eq!(backend.config.read().await.cold_start.rate_limit_ms, 0);

            assert!(
                backend.state.cold_start_limiter.allow_cold_start(&uri),
                "rate_limit_ms: 0 should allow a cold start immediately, with no wait"
            );
        }

        /// C1 regression: `did_change_configuration` makes a concurrent `config.write()`
        /// reachable for the first time. Every handler that nested-reads `config` inside
        /// `ensure_document_loaded` must drop its own outer guard first — otherwise a
        /// writer queued in between permanently blocks the nested read (tokio's `RwLock`
        /// is write-preferring).
        ///
        /// An earlier version of this test used an unseeded `test_uri`, so both handlers
        /// bailed out of `ensure_document_loaded` on ENOENT *before* ever reaching their
        /// own config snapshot — it passed in 0.01s regardless of whether the deadlock
        /// existed. Fixed here by seeding the document directly (so the fast path in
        /// `ensure_document_loaded` returns without touching `config` at all, and both
        /// handlers reach their real snapshot reads), running on a multi-threaded runtime
        /// (genuine OS-thread concurrency, not `current_thread`'s single deterministic
        /// poll order), and lining hover/diagnostics/the config write up on a `Barrier` so
        /// all three contend for the lock at essentially the same instant every run.
        #[cfg(feature = "cargo")]
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn test_no_deadlock_between_config_write_and_concurrent_hover_and_diagnostics() {
            use crate::document::DocumentState;
            use crate::handlers::{diagnostics, hover};
            use deps_core::EcosystemId;
            use tokio::sync::Barrier;
            use tower_lsp_server::ls_types::{
                HoverParams, Position, TextDocumentIdentifier, TextDocumentPositionParams,
            };

            let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
            let backend = service.inner();
            let url = deps_core::test_util::test_uri("/test/Cargo.toml");
            let uri = crate::lsp_types_interop::to_lsp_uri(&url);

            // Seed the document so `ensure_document_loaded`'s fast path (already loaded)
            // returns immediately, letting both handlers reach their own config reads.
            let ecosystem = backend
                .state
                .ecosystem_registry
                .get(deps_core::EcosystemId::Cargo)
                .unwrap();
            let content = "[dependencies]\nserde = \"1.0.0\"\n".to_string();
            let parse_result = Arc::clone(&ecosystem)
                .parse_manifest(&content, &url)
                .await
                .unwrap();
            let doc_state =
                DocumentState::new_from_parse_result(EcosystemId::Cargo, content, parse_result);
            backend.state.update_document(uri.clone(), doc_state);

            let barrier = Arc::new(Barrier::new(3));

            let hover_task = tokio::spawn({
                let state = Arc::clone(&backend.state);
                let config = Arc::clone(&backend.config);
                let client = backend.client.clone();
                let uri = uri.clone();
                let barrier = Arc::clone(&barrier);
                async move {
                    barrier.wait().await;
                    // Cursor position outside any dependency's span — `generate_hover`
                    // returns immediately without a registry round trip, so this stays
                    // offline and fast while still exercising hover's own config read.
                    let params = HoverParams {
                        text_document_position_params: TextDocumentPositionParams {
                            text_document: TextDocumentIdentifier { uri },
                            position: Position::new(99, 0),
                        },
                        work_done_progress_params: Default::default(),
                    };
                    hover::handle_hover(state, params, client, config).await
                }
            });

            let diagnostics_task = tokio::spawn({
                let state = Arc::clone(&backend.state);
                let config = Arc::clone(&backend.config);
                let client = backend.client.clone();
                let uri = uri.clone();
                let barrier = Arc::clone(&barrier);
                async move {
                    barrier.wait().await;
                    diagnostics::handle_diagnostics(state, &uri, client, config).await
                }
            });

            let outcome = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                barrier.wait().await;
                backend
                    .did_change_configuration(DidChangeConfigurationParams {
                        settings: serde_json::json!({ "freshness": { "cooldown_secs": 42 } }),
                    })
                    .await;
                tokio::join!(hover_task, diagnostics_task)
            })
            .await
            .expect(
                "hover/diagnostics must not deadlock against a concurrent \
                 did_change_configuration write (issue #227 C1)",
            );

            outcome.0.expect("hover task panicked");
            outcome.1.expect("diagnostics task panicked");
            assert_eq!(
                backend.config.read().await.policy.freshness.cooldown_secs,
                42
            );
        }

        /// #1771: applying a resolved config drives the live Keychain handle. A repeated apply of
        /// the same value leaves the generation alone, and a payload without a `registries`
        /// section (replace-whole-config semantics) resets the setting to `Disabled`, which is a
        /// real change that bumps the generation and so drops memoized credentials.
        #[tokio::test]
        async fn test_apply_resolved_config_drives_the_keychain_handle_and_generation() {
            use deps_core::policy_config::KeychainCredentials;

            let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
            let backend = service.inner();
            let handle = Arc::clone(&backend.state.keychain_credentials);
            let mut enabled = DepsConfig::default();
            enabled.policy.registries.swift_keychain_credentials = KeychainCredentials::Enabled;

            assert_eq!(handle.get(), KeychainCredentials::Disabled);
            let initial = handle.generation();
            backend.apply_resolved_config(ConfigSideEffects::from_config(
                &enabled,
                backend.state.private_registries(),
            ));
            assert_eq!(handle.get(), KeychainCredentials::Enabled);
            let after_enable = handle.generation();
            assert_ne!(after_enable, initial);

            backend.apply_resolved_config(ConfigSideEffects::from_config(
                &enabled,
                backend.state.private_registries(),
            ));
            assert_eq!(handle.generation(), after_enable);

            backend.apply_resolved_config(ConfigSideEffects::from_config(
                &DepsConfig::default(),
                backend.state.private_registries(),
            ));
            assert_eq!(handle.get(), KeychainCredentials::Disabled);
            assert_ne!(handle.generation(), after_enable);
        }

        /// #2208: `cache.persistence` is applied live, and returning to the default restores the
        /// directory resolved at construction.
        #[tokio::test]
        async fn cache_persistence_setting_toggles_the_disk_tier() {
            use deps_core::cache::PersistenceTarget;
            use deps_core::net_policy::MapEnv;
            use deps_core::policy_config::CachePersistence;

            let home = tempfile::tempdir().expect("temp home");
            let path = home.path().display().to_string();
            let env = MapEnv::new()
                .with_var("HOME", &path)
                .with_var("LOCALAPPDATA", &path);
            let (service, _socket) = tower_lsp_server::LspService::build(|client| {
                Backend::with_state(client, ServerState::from_env_source(&env))
            })
            .finish();
            let backend = service.inner();
            let disk = PersistenceTarget::from_config(CachePersistence::Disk, &env);
            assert_eq!(backend.state.cache.persistence_target(), disk);

            let mut memory = DepsConfig::default();
            memory.policy.cache.persistence = CachePersistence::Memory;
            for (config, expected) in [
                (memory, PersistenceTarget::Memory),
                (DepsConfig::default(), disk),
            ] {
                backend.apply_resolved_config(ConfigSideEffects::from_config(
                    &config,
                    backend.state.private_registries(),
                ));
                assert_eq!(backend.state.cache.persistence_target(), expected);
            }
        }

        /// #2208: `shutdown` waits for queued disk cache writes.
        #[tokio::test]
        async fn shutdown_flushes_the_disk_cache() {
            use deps_core::net_policy::MapEnv;

            let home = tempfile::tempdir().expect("temp home");
            let path = home.path().display().to_string();
            let env = MapEnv::new()
                .with_var("HOME", &path)
                .with_var("LOCALAPPDATA", &path);
            let (service, _socket) = tower_lsp_server::LspService::build(|client| {
                Backend::with_state(client, ServerState::from_env_source(&env))
            })
            .finish();

            let output = deps_core::test_util::capture_tracing_output_async_at(
                tracing::Level::DEBUG,
                async {
                    service.inner().shutdown().await.expect("shutdown");
                },
            )
            .await;

            assert!(output.contains("flushed the disk cache"), "{output}");
            assert!(output.contains("Drained"), "{output}");
        }

        /// Issue #592 S1 regression: two rapid `didChangeConfiguration` notifications, each
        /// touching a *different* parse-affecting setting, must coalesce into one reparse
        /// that covers the union of both scopes — not just the second (narrower) one, which
        /// a naive "recompute against the immediately-previous config" coalescing scheme
        /// would lose.
        ///
        /// **Security review S5 correction**: the second payload must explicitly repeat
        /// `"workspace_registries": "off"`. `did_change_configuration` uses
        /// replace-whole-config semantics, so a payload that omits a `RegistriesConfig`
        /// field resets it to its type default (`PublicOnly`) — a second payload that only
        /// sets `nuget_user_profile_sources` would silently flip `workspace_registries` from
        /// `Off` (set by the first call) back to `PublicOnly`, which is *itself* a change
        /// and would independently re-trigger the full workspace-ecosystems scope on the
        /// second call alone. That would make this test pass even if `queue_reparse`
        /// replaced the pending scope instead of unioning it, since the second call's own
        /// (accidentally broad) scope would already cover the cargo document. Repeating
        /// `"off"` holds `workspace_registries` constant across both calls, so the second
        /// call's own scope is genuinely just `["nuget"]` — only a real union still covers
        /// cargo.
        ///
        /// Observed via `cached_versions` being cleared: `RefetchPolicy::AllDependencies`
        /// clears it unconditionally before attempting the (network, and in this sandboxed
        /// test environment expected-to-fail) fetch, so an empty map is proof the document's
        /// scope was actually reparsed, regardless of whether the fetch itself succeeds.
        #[cfg(all(feature = "cargo", feature = "nuget"))]
        #[tokio::test]
        async fn test_rapid_config_changes_coalesce_into_a_union_scope_reparse() {
            use crate::document::DocumentState;
            use deps_core::{EcosystemId, PackageVersions};

            let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
            let backend = service.inner();

            // `cargo` is only ever in scope via the `workspace_registries` change (the
            // first call); `nuget_user_profile_sources` (the second call) never mentions
            // cargo at all — so cargo's `cached_versions` being cleared is proof the first
            // call's scope survived the union, not an artifact of the second call's own
            // (unrelated) scope.
            let cargo_url = deps_core::test_util::test_uri("/test/Cargo.toml");
            let cargo_uri = crate::lsp_types_interop::to_lsp_uri(&cargo_url);
            let cargo_ecosystem = backend
                .state
                .ecosystem_registry
                .get(deps_core::EcosystemId::Cargo)
                .unwrap();
            let cargo_content = "[dependencies]\nserde = \"1.0\"\n".to_string();
            let cargo_parse = cargo_ecosystem
                .parse_manifest(&cargo_content, &cargo_url)
                .await
                .unwrap();
            let mut cargo_doc = DocumentState::new_from_parse_result(
                EcosystemId::Cargo,
                cargo_content,
                cargo_parse,
            );
            cargo_doc.set_version(Some(1));
            cargo_doc.update_cached_versions(HashMap::from([(
                NormalizedName::for_test("serde"),
                PackageVersions::latest_only("1.0.999"),
            )]));
            backend.state.update_document(cargo_uri.clone(), cargo_doc);

            let nuget_url = deps_core::test_util::test_uri("/test/project.csproj");
            let nuget_uri = crate::lsp_types_interop::to_lsp_uri(&nuget_url);
            let nuget_ecosystem = backend
                .state
                .ecosystem_registry
                .get(deps_core::EcosystemId::NuGet)
                .unwrap();
            let nuget_content = r#"<Project><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="12.0.3" /></ItemGroup></Project>"#.to_string();
            let nuget_parse = nuget_ecosystem
                .parse_manifest(&nuget_content, &nuget_url)
                .await
                .unwrap();
            let mut nuget_doc = DocumentState::new_from_parse_result(
                EcosystemId::NuGet,
                nuget_content,
                nuget_parse,
            );
            nuget_doc.set_version(Some(1));
            nuget_doc.update_cached_versions(HashMap::from([(
                NormalizedName::for_test("newtonsoft.json"),
                PackageVersions::latest_only("99.0.0"),
            )]));
            backend.state.update_document(nuget_uri.clone(), nuget_doc);

            // Fired back-to-back, no `.await`ed sleep in between — the second call's
            // `queue_reparse` must union onto, not replace, the first's pending scope.
            backend
                .did_change_configuration(DidChangeConfigurationParams {
                    settings: serde_json::json!({ "registries": { "workspace_registries": "off" } }),
                })
                .await;
            backend
                .did_change_configuration(DidChangeConfigurationParams {
                    settings: serde_json::json!({
                        "registries": {
                            "workspace_registries": "off",
                            "nuget_user_profile_sources": true
                        }
                    }),
                })
                .await;

            let both_cleared = tokio::time::timeout(std::time::Duration::from_secs(30), async {
                loop {
                    let cargo_cleared = backend
                        .state
                        .get_document(&cargo_uri)
                        .is_some_and(|d| d.signals.cached_versions.is_empty());
                    let nuget_cleared = backend
                        .state
                        .get_document(&nuget_uri)
                        .is_some_and(|d| d.signals.cached_versions.is_empty());
                    if cargo_cleared && nuget_cleared {
                        return;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
            })
            .await;

            assert!(
                both_cleared.is_ok(),
                "both documents' stale cached_versions must be dropped by the coalesced \
                 reparse — a lost scope would leave one of them untouched"
            );
        }
    }

    #[cfg(feature = "cargo")]
    mod update_all_outdated_execute_command_tests {
        use super::*;
        use crate::document::DocumentState;
        use deps_core::EcosystemId;

        fn command_params(uri: &Uri) -> ExecuteCommandParams {
            ExecuteCommandParams {
                command: commands::UPDATE_ALL_OUTDATED.to_string(),
                arguments: vec![serde_json::json!({ "uri": uri.as_str() })],
                work_done_progress_params: Default::default(),
            }
        }

        /// Records `version` as OSV-verified, without which the command writes nothing.
        fn verify_latest(doc: &mut DocumentState, name: &str, version: &str) {
            doc.update_latest_status(
                std::iter::once((
                    deps_core::test_util::vuln_key(name),
                    deps_core::osv::UpgradeStatus::CandidateClean {
                        version: version.into(),
                    },
                ))
                .collect(),
            );
        }

        #[tokio::test]
        async fn test_execute_command_update_all_outdated_closed_document_no_op() {
            let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
            let backend = service.inner();
            let uri = crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri(
                "/test/Cargo.toml",
            ));

            // Pin the precondition the refusal actually depends on: no document at all.
            assert!(backend.state.get_document(&uri).is_none());

            let result = backend.execute_command(command_params(&uri)).await;
            assert!(result.is_ok());
            assert!(
                backend.state.get_document(&uri).is_none(),
                "a refused command must not create a document"
            );
        }

        #[tokio::test]
        async fn test_execute_command_update_all_outdated_loading_document_no_op() {
            let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
            let backend = service.inner();
            let uri = crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri(
                "/test/Cargo.toml",
            ));

            let ecosystem = backend
                .state
                .ecosystem_registry
                .get(deps_core::EcosystemId::Cargo)
                .unwrap();
            let content = "[dependencies]\nserde = \"1.0.0\"\n".to_string();
            let parse_result = Arc::clone(&ecosystem)
                .parse_manifest(
                    &content,
                    &crate::lsp_types_interop::from_lsp_uri(&uri).unwrap(),
                )
                .await
                .unwrap();
            let mut doc_state = DocumentState::new_from_parse_result(
                EcosystemId::Cargo,
                content.clone(),
                parse_result,
            );
            doc_state.set_version(Some(1));
            doc_state.set_loading();
            // Pin the precondition directly: this fixture must actually be "not ready"
            // per the same predicate `execute_command` consults, not just assumed to be.
            assert!(!doc_state.is_ready_for_batch_update());
            backend.state.update_document(uri.clone(), doc_state);

            let result = backend.execute_command(command_params(&uri)).await;
            assert!(result.is_ok());
            assert_eq!(
                backend.state.get_document(&uri).unwrap().content,
                content,
                "a refused command must not touch document content"
            );
        }

        #[tokio::test]
        async fn test_execute_command_update_all_outdated_no_version_no_op() {
            // `version: None` mirrors a document populated from disk after a missed
            // didOpen (server restart/crash) — must be refused even though loaded and
            // not `Loading`.
            let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
            let backend = service.inner();
            let uri = crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri(
                "/test/Cargo.toml",
            ));

            let ecosystem = backend
                .state
                .ecosystem_registry
                .get(deps_core::EcosystemId::Cargo)
                .unwrap();
            let content = "[dependencies]\nserde = \"1.0.0\"\n".to_string();
            let parse_result = Arc::clone(&ecosystem)
                .parse_manifest(
                    &content,
                    &crate::lsp_types_interop::from_lsp_uri(&uri).unwrap(),
                )
                .await
                .unwrap();
            let mut doc_state =
                DocumentState::new_from_parse_result(EcosystemId::Cargo, content, parse_result);
            doc_state.set_loaded();
            // `version` deliberately left as `None`.
            assert!(!doc_state.is_ready_for_batch_update());
            backend.state.update_document(uri.clone(), doc_state);

            let result = backend.execute_command(command_params(&uri)).await;
            assert!(result.is_ok());
        }

        #[tokio::test]
        async fn test_execute_command_update_all_outdated_apply_edit_failure_does_not_panic() {
            // This test `Backend` is never `initialize`d, so `apply_edit` returns `Err`
            // (per its documented behavior) — exercises the failure/warning path.
            let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
            let backend = service.inner();
            let uri = crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri(
                "/test/Cargo.toml",
            ));

            let ecosystem = backend
                .state
                .ecosystem_registry
                .get(deps_core::EcosystemId::Cargo)
                .unwrap();
            let content = "[dependencies]\nserde = \"1.0.0\"\n".to_string();
            let parse_result = Arc::clone(&ecosystem)
                .parse_manifest(
                    &content,
                    &crate::lsp_types_interop::from_lsp_uri(&uri).unwrap(),
                )
                .await
                .unwrap();
            let mut doc_state =
                DocumentState::new_from_parse_result(EcosystemId::Cargo, content, parse_result);
            doc_state.set_version(Some(1));
            doc_state.set_loaded();
            // This fixture must actually pass the readiness gate — the failure below is
            // from `apply_edit`, not from the refusal predicate this pins as satisfied.
            assert!(doc_state.is_ready_for_batch_update());
            let mut cached = HashMap::new();
            cached.insert(
                NormalizedName::for_test("serde"),
                deps_core::PackageVersions::latest_only("1.2.0"),
            );
            doc_state.update_cached_versions(cached);
            backend.state.update_document(uri.clone(), doc_state);

            let result = backend.execute_command(command_params(&uri)).await;
            assert!(result.is_ok());
        }

        /// Message-capture regression (issue #1199): `updateAllOutdated` has no
        /// `document_count()`-based signal on a lookup miss (see the doc comment on
        /// `test_canonicalize_uri_chokepoint_covers_every_document_reading_entry_point`),
        /// so a dropped `canonicalize_uri` call in this arm would fail zero prior tests.
        /// Stores a document under its canonical `Uri`, then dispatches the command with a
        /// *different*, non-canonical spelling of the same `Uri` and inspects the
        /// `window/showMessage` the (uninitialized, so `apply_edit` always fails fast)
        /// `Client` sends back via `LspService`'s loopback `ClientSocket`:
        /// "failed to apply dependency updates" only fires after `get_document` finds the
        /// document and `collect_update_all_edits` returns a non-empty batch, so it proves
        /// canonicalization ran before the lookup; "dependency data is not ready for this
        /// document" is what a missed lookup (a dropped `canonicalize_uri` call) would
        /// produce instead — the same refusal
        /// `test_execute_command_update_all_outdated_closed_document_no_op` exercises for a
        /// genuinely absent document.
        ///
        /// Unix-only: `deps_core::test_util::test_uri` prefixes a `C:` drive letter on
        /// Windows, which the `FILE://{path}` non-canonical spelling below does not
        /// account for — matches the adjacent chokepoint test's own platform gate.
        #[tokio::test]
        #[cfg(not(windows))]
        async fn test_execute_command_update_all_outdated_canonicalizes_uri_before_lookup() {
            let canonical_url = deps_core::test_util::test_uri("/test/Cargo.toml");
            let canonical_uri = crate::lsp_types_interop::to_lsp_uri(&canonical_url);
            let non_canonical_uri: Uri =
                format!("FILE://{}", canonical_url.path()).parse().unwrap();
            assert_eq!(
                crate::lsp_types_interop::canonicalize_uri(&non_canonical_uri),
                canonical_uri,
                "test premise: both spellings must canonicalize to the same Uri"
            );
            assert_ne!(
                canonical_uri, non_canonical_uri,
                "test premise: the command-argument spelling must be non-canonical"
            );

            let (service, mut socket) = tower_lsp_server::LspService::build(Backend::new).finish();
            let backend = service.inner();

            let ecosystem = backend
                .state
                .ecosystem_registry
                .get(deps_core::EcosystemId::Cargo)
                .unwrap();
            let content = "[dependencies]\nserde = \"1.0.0\"\n".to_string();
            let parse_result = Arc::clone(&ecosystem)
                .parse_manifest(&content, &canonical_url)
                .await
                .unwrap();
            let mut cached = HashMap::new();
            cached.insert(
                NormalizedName::for_test("serde"),
                deps_core::PackageVersions::latest_only("1.2.0"),
            );
            // Pin the precondition this test actually exercises (impl-critic M2): without
            // this, the test below cannot distinguish "applied a non-empty edit batch"
            // from "refused for an unrelated reason" (both would fail the same
            // `assert_eq!` on the message text, just with a less informative diff).
            let empty_resolved = HashMap::new();
            assert_eq!(
                parse_result
                    .collect_update_all_edits(
                        &content,
                        deps_core::VersionData::new(&cached, &empty_resolved),
                        deps_core::FreshnessSettings::Disabled,
                        deps_core::edit::UpdateScope::All,
                    )
                    .len(),
                1,
                "fixture must have exactly one outdated, safely-editable dependency for \
                 this to test the apply-edit path, not the no-outdated-dependencies refusal"
            );

            let mut doc_state =
                DocumentState::new_from_parse_result(EcosystemId::Cargo, content, parse_result);
            doc_state.set_version(Some(1));
            doc_state.set_loaded();
            doc_state.update_cached_versions(cached);
            verify_latest(&mut doc_state, "serde", "1.2.0");
            assert!(doc_state.is_ready_for_batch_update());
            backend.state.update_document(canonical_uri, doc_state);

            let result = backend
                .execute_command(ExecuteCommandParams {
                    command: commands::UPDATE_ALL_OUTDATED.to_string(),
                    arguments: vec![serde_json::json!({ "uri": non_canonical_uri.as_str() })],
                    work_done_progress_params: Default::default(),
                })
                .await;
            assert_eq!(
                result,
                Ok(None),
                "execute_command must succeed and return no LSP response for this command"
            );

            let message = next_client_message(&mut socket).await;
            assert_eq!(
                show_message_text(&message),
                "deps-lsp: failed to apply dependency updates",
                "a non-canonical uri argument must resolve the document stored under its \
                 canonical form and reach the apply-edit path — the 'not ready' refusal \
                 would instead mean canonicalize_uri was skipped before the \
                 ServerState::documents lookup"
            );
        }

        /// #2013: `did_close` sends its clearing `publishDiagnostics` to the canonical `Uri`
        /// the document was published under, not to the raw spelling the client closed it with.
        /// Reads the notification off `LspService`'s loopback `ClientSocket`.
        #[tokio::test]
        #[cfg(not(windows))]
        async fn test_did_close_clears_diagnostics_on_the_canonical_uri() {
            let canonical_url = deps_core::test_util::test_uri("/test/Cargo.toml");
            let canonical_uri = crate::lsp_types_interop::to_lsp_uri(&canonical_url);
            let non_canonical_uri: Uri =
                format!("FILE://{}", canonical_url.path()).parse().unwrap();
            assert_eq!(
                crate::lsp_types_interop::canonicalize_uri(&non_canonical_uri),
                canonical_uri,
                "test premise: both spellings must canonicalize to the same Uri"
            );
            assert_ne!(
                canonical_uri, non_canonical_uri,
                "test premise: the close spelling must be non-canonical"
            );

            // `Client::publish_diagnostics` is gated on `State::Initialized`.
            use tower::Service as _;
            let (mut service, mut socket) =
                tower_lsp_server::LspService::build(Backend::new).finish();
            let init_request = tower_lsp_server::jsonrpc::Request::build("initialize")
                .id(1_i64)
                .params(serde_json::to_value(InitializeParams::default()).unwrap())
                .finish();
            let init_response = service.call(init_request).await.unwrap();
            assert!(init_response.is_some_and(|response| response.is_ok()));
            let backend = service.inner();
            backend.state.update_document(
                canonical_uri.clone(),
                DocumentState::new_without_parse_result(EcosystemId::Cargo, String::new()),
            );

            backend
                .did_close(tower_lsp_server::ls_types::DidCloseTextDocumentParams {
                    text_document: tower_lsp_server::ls_types::TextDocumentIdentifier {
                        uri: non_canonical_uri,
                    },
                })
                .await;

            let message = next_client_message(&mut socket).await;
            assert_eq!(message.method(), "textDocument/publishDiagnostics");
            let params: tower_lsp_server::ls_types::PublishDiagnosticsParams =
                serde_json::from_value(message.params().expect("params").clone()).unwrap();
            assert_eq!(params.uri, canonical_uri);
            assert!(params.diagnostics.is_empty());
        }

        /// A `didChange` landing while the edits are planned must abort the command: the plain
        /// `changes` map carries no version, so a client without `documentChanges` would apply
        /// edits planned for another buffer.
        #[tokio::test]
        async fn test_execute_command_update_all_outdated_aborts_when_the_document_moved() {
            let (service, mut socket) = tower_lsp_server::LspService::build(Backend::new).finish();
            let backend = service.inner();
            let url = deps_core::test_util::test_uri("/test/Cargo.toml");
            let uri = crate::lsp_types_interop::to_lsp_uri(&url);
            let ecosystem = backend
                .state
                .ecosystem_registry
                .get(deps_core::EcosystemId::Cargo)
                .unwrap();
            let content = "[dependencies]\nserde = \"1.0.0\"\n".to_string();
            let parse_result = Arc::clone(&ecosystem)
                .parse_manifest(&content, &url)
                .await
                .unwrap();
            let mut doc_state =
                DocumentState::new_from_parse_result(EcosystemId::Cargo, content, parse_result);
            doc_state.set_version(Some(1));
            doc_state.set_loaded();
            doc_state.update_cached_versions(
                std::iter::once((
                    NormalizedName::for_test("serde"),
                    deps_core::PackageVersions::latest_only("2.0.0"),
                ))
                .collect(),
            );
            verify_latest(&mut doc_state, "serde", "2.0.0");
            backend.state.update_document(uri.clone(), doc_state);

            // The command reads the client capabilities after planning, so holding them for
            // writing parks it exactly between the plan and the apply.
            let capabilities = backend.client_capabilities.write().await;
            let params = command_params(&uri);
            let command = backend.execute_command(params);
            tokio::pin!(command);
            assert!(
                tokio::time::timeout(std::time::Duration::from_millis(500), &mut command)
                    .await
                    .is_err(),
                "the command must be waiting for the capabilities"
            );
            backend
                .state
                .documents
                .get_mut(&uri)
                .unwrap()
                .set_version(Some(2));
            drop(capabilities);
            assert_eq!(command.await, Ok(None));

            let message = next_client_message(&mut socket).await;
            assert_eq!(
                show_message_text(&message),
                "deps-lsp: the document changed, no dependency updates were applied; run the command again"
            );
        }

        /// A loaded version 1 `Cargo.toml` whose one dependency has a verified newer release.
        async fn outdated_serde_document(backend: &Backend, url: &url::Url) -> DocumentState {
            let ecosystem = backend
                .state
                .ecosystem_registry
                .get(deps_core::EcosystemId::Cargo)
                .unwrap();
            let content = "[dependencies]\nserde = \"1.0.0\"\n".to_string();
            let parse_result = Arc::clone(&ecosystem)
                .parse_manifest(&content, url)
                .await
                .unwrap();
            let mut doc_state =
                DocumentState::new_from_parse_result(EcosystemId::Cargo, content, parse_result);
            doc_state.set_version(Some(1));
            doc_state.set_loaded();
            doc_state.update_cached_versions(
                std::iter::once((
                    NormalizedName::for_test("serde"),
                    deps_core::PackageVersions::latest_only("2.0.0"),
                ))
                .collect(),
            );
            verify_latest(&mut doc_state, "serde", "2.0.0");
            doc_state
        }

        /// Runs "update all" on a document that has not settled, against a deps.dev that answers
        /// every findings batch with `status` and, when it succeeds, an active cooldown.
        /// Returns what the client saw for each of the `runs` commands.
        async fn update_all_before_settling(status: usize, runs: usize) -> Vec<String> {
            let mut server = mockito::Server::new_async().await;
            let batch = server
                .mock("POST", "/v3alpha/findingsbatch")
                .with_status(status)
                .with_body_from_request(active_cooldown)
                .expect(1)
                .create_async()
                .await;
            let mut state = ServerState::new();
            state.deps_dev = Arc::new(deps_core::DepsDevClient::for_test(
                Arc::new(deps_core::HttpCache::new()),
                server.url(),
            ));
            state.set_gossip_enabled(true);
            let (service, mut methods) = answering_client_over(state, Default::default()).await;
            let backend = service.inner();
            backend.config.write().await.policy.gossip =
                deps_core::policy_config::GossipConfig::new().with_enabled(true);
            let url = deps_core::test_util::test_uri("/test/Cargo.toml");
            let uri = crate::lsp_types_interop::to_lsp_uri(&url);
            let doc_state = outdated_serde_document(backend, &url).await;
            backend.state.update_document(uri.clone(), doc_state);

            let mut seen = Vec::new();
            for _ in 0..runs {
                assert_eq!(
                    backend.execute_command(command_params(&uri)).await,
                    Ok(None)
                );
                seen.push(methods.recv().await.expect("a message from the server"));
            }

            batch.assert_async().await;
            assert!(
                backend
                    .state
                    .get_document(&uri)
                    .unwrap()
                    .signals
                    .gossip_findings
                    .is_empty(),
                "the command records nothing in the document"
            );
            seen
        }

        /// Answers every asked version with a cooldown that is still running.
        fn active_cooldown(request: &mockito::Request) -> Vec<u8> {
            let body: serde_json::Value =
                serde_json::from_slice(request.body().expect("body")).expect("JSON body");
            let responses: Vec<serde_json::Value> = body["requests"]
                .as_array()
                .expect("requests")
                .iter()
                .map(|asked| {
                    serde_json::json!({
                        "request": asked,
                        "findings": {"requestedVersion": {
                            "versionKey": asked["versionKey"],
                            "cooldownEnd": "2999-01-01T00:00:00Z",
                        }},
                    })
                })
                .collect();
            serde_json::to_vec(&serde_json::json!({"responses": responses})).expect("serializable")
        }

        /// A version deps.dev holds is not written before the document settles, and a memoized
        /// answer is not asked for again.
        #[tokio::test]
        async fn update_all_asks_before_it_writes() {
            let held = "deps-lsp: no outdated dependencies to update";

            assert_eq!(update_all_before_settling(200, 2).await, [held, held]);
        }

        #[tokio::test]
        async fn update_all_applies_the_local_window_when_deps_dev_fails() {
            assert_eq!(
                update_all_before_settling(500, 1).await,
                ["workspace/applyEdit"]
            );
        }

        /// #2211: a `didChange` that is received but still parsing leaves the committed version
        /// unchanged, so the command must compare against the received one.
        #[test]
        fn test_execute_command_update_all_outdated_refuses_while_a_change_is_pending() {
            deps_core::test_util::run_with_one_blocking_thread(async {
                let (service, mut methods) = answering_client(Default::default()).await;
                let backend = service.inner();
                let url = deps_core::test_util::test_uri("/test/Cargo.toml");
                let uri = crate::lsp_types_interop::to_lsp_uri(&url);
                let doc_state = outdated_serde_document(backend, &url).await;

                assert_pending_change_refuses_command(
                    backend,
                    &mut methods,
                    &uri,
                    command_params(&uri),
                    "deps-lsp: the document changed, no dependency updates were applied; run the command again",
                    || {
                        backend
                            .state
                            .update_document(uri.clone(), doc_state.clone());
                    },
                )
                .await;
            });
        }

        /// #2211: a client that could reject a stale versioned edit itself is refused the same
        /// way, so the user gets one behaviour and one message.
        #[test]
        fn test_execute_command_update_all_outdated_refuses_a_document_changes_client() {
            deps_core::test_util::run_with_one_blocking_thread(async {
                use tower_lsp_server::ls_types::{
                    ClientCapabilities, WorkspaceClientCapabilities,
                    WorkspaceEditClientCapabilities,
                };

                let (service, mut methods) = answering_client(ClientCapabilities {
                    workspace: Some(WorkspaceClientCapabilities {
                        workspace_edit: Some(WorkspaceEditClientCapabilities {
                            document_changes: Some(true),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }),
                    ..Default::default()
                })
                .await;
                let backend = service.inner();
                let url = deps_core::test_util::test_uri("/test/Cargo.toml");
                let uri = crate::lsp_types_interop::to_lsp_uri(&url);
                let doc_state = outdated_serde_document(backend, &url).await;

                assert_pending_change_refuses_command(
                    backend,
                    &mut methods,
                    &uri,
                    command_params(&uri),
                    "deps-lsp: the document changed, no dependency updates were applied; run the command again",
                    || {
                        backend
                            .state
                            .update_document(uri.clone(), doc_state.clone());
                    },
                )
                .await;
            });
        }

        /// #2211: `didOpen` records its version too, so a command refuses while the opened text
        /// is still parsing over an older committed state.
        #[test]
        fn test_execute_command_update_all_outdated_refuses_while_an_open_is_pending() {
            deps_core::test_util::run_with_one_blocking_thread(async {
                use tower_lsp_server::ls_types::{DidOpenTextDocumentParams, TextDocumentItem};

                let (service, mut methods) = answering_client(Default::default()).await;
                let backend = service.inner();
                let url = deps_core::test_util::test_uri("/test/Cargo.toml");
                let uri = crate::lsp_types_interop::to_lsp_uri(&url);
                let doc_state = outdated_serde_document(backend, &url).await;
                let content = doc_state.content.clone();
                backend.state.update_document(uri.clone(), doc_state);

                let parse_held = hold_blocking_pool();

                let mut open = std::pin::pin!(backend.did_open(DidOpenTextDocumentParams {
                    text_document: TextDocumentItem {
                        uri: uri.clone(),
                        language_id: "toml".into(),
                        version: 2,
                        text: format!("\n\n{content}"),
                    },
                }));
                assert_matches!(futures::poll!(open.as_mut()), std::task::Poll::Pending);
                drop(parse_held);
                assert_eq!(
                    backend.state.get_document(&uri).unwrap().version,
                    Some(1),
                    "premise: the open is not committed"
                );

                assert_eq!(
                    backend.execute_command(command_params(&uri)).await,
                    Ok(None)
                );
                assert_eq!(
                    methods.recv().await.unwrap(),
                    "deps-lsp: the document changed, no dependency updates were applied; run the command again"
                );
            });
        }

        /// Regression coverage for issue #1382: `apply_batch_edit`'s
        /// `CLIENT_REFRESH_TIMEOUT`-bounded `workspace/applyEdit` wait had no test
        /// exercising a real, unanswered client — every other `execute_command` test in
        /// this module (per `next_client_message`'s doc comment above) uses an
        /// uninitialized `Backend`, where `Client::apply_edit` is gated on
        /// `State::Initialized` and fails fast, never reaching the timeout branch.
        ///
        /// This test drives a real `initialize` request through the composed
        /// `tower::Service` so the shared `ServerState` actually reaches `Initialized`,
        /// then drains the resulting `workspace/applyEdit` request off the loopback
        /// socket without ever feeding a `Response` back — reproducing the exact client
        /// behavior issue #496 was filed against, now against
        /// `deps-lsp.updateAllOutdated`'s bulk edit path (`Backend::apply_batch_edit`)
        /// instead of the removed `deps-lsp.updateVersion` command's own inline
        /// `apply_edit` call (#1378).
        #[tokio::test]
        async fn test_execute_command_update_all_outdated_times_out_on_unanswered_apply_edit() {
            use futures::StreamExt as _;
            use tower::Service as _;

            let (mut service, mut socket) =
                tower_lsp_server::LspService::build(Backend::new).finish();

            let init_request = tower_lsp_server::jsonrpc::Request::build("initialize")
                .id(1_i64)
                .params(serde_json::to_value(InitializeParams::default()).unwrap())
                .finish();
            let init_response = service.call(init_request).await.unwrap();
            assert!(
                init_response.is_some_and(|response| response.is_ok()),
                "initialize must succeed for the shared ServerState to reach `Initialized` \
                 — without it, `Client::apply_edit` fails fast instead of ever waiting"
            );

            let backend = service.inner();
            let uri = crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri(
                "/test/Cargo.toml",
            ));
            let ecosystem = backend
                .state
                .ecosystem_registry
                .get(deps_core::EcosystemId::Cargo)
                .unwrap();
            let content = "[dependencies]\nserde = \"1.0.0\"\n".to_string();
            let parse_result = Arc::clone(&ecosystem)
                .parse_manifest(
                    &content,
                    &crate::lsp_types_interop::from_lsp_uri(&uri).unwrap(),
                )
                .await
                .unwrap();
            let mut doc_state =
                DocumentState::new_from_parse_result(EcosystemId::Cargo, content, parse_result);
            doc_state.set_version(Some(1));
            doc_state.set_loaded();
            let mut cached = HashMap::new();
            cached.insert(
                NormalizedName::for_test("serde"),
                deps_core::PackageVersions::latest_only("1.2.0"),
            );
            doc_state.update_cached_versions(cached);
            verify_latest(&mut doc_state, "serde", "1.2.0");
            assert!(doc_state.is_ready_for_batch_update());
            backend.state.update_document(uri.clone(), doc_state);

            // Drains outgoing server-to-client messages without ever feeding a `Response`
            // back into the socket — simulating issue #496's exact reproduction (a client
            // that never answers `workspace/applyEdit`), this time reaching it through
            // `apply_batch_edit` rather than the removed `updateVersion` command's own
            // inline `apply_edit` call. Run concurrently with `execute_command` via
            // `tokio::join!`: draining the first (`applyEdit`) message frees the loopback
            // channel's single buffer slot, which the later `showMessage` warning needs
            // room for.
            let drain_two_messages = async {
                let mut messages = Vec::new();
                while messages.len() < 2 {
                    match socket.next().await {
                        Some(message) => messages.push(message),
                        None => break,
                    }
                }
                messages
            };

            // Bounded from the outside too, so a regressed-away internal timeout fails
            // with the `.expect()` message below instead of hanging.
            let start = std::time::Instant::now();
            let (result, messages) = tokio::time::timeout(
                CLIENT_REFRESH_TIMEOUT + std::time::Duration::from_secs(4),
                async {
                    tokio::join!(
                        backend.execute_command(command_params(&uri)),
                        drain_two_messages
                    )
                },
            )
            .await
            .expect(
                "execute_command did not return within CLIENT_REFRESH_TIMEOUT + 4s — \
                 apply_batch_edit's internal timeout appears to be broken or removed",
            );
            let elapsed = start.elapsed();

            assert_eq!(
                result,
                Ok(None),
                "execute_command must still succeed even after apply_edit times out"
            );
            assert_eq!(
                messages.len(),
                2,
                "expected exactly the timed-out workspace/applyEdit request and the \
                 follow-up window/showMessage warning, got {messages:?}"
            );
            assert_eq!(
                messages[0].method(),
                "workspace/applyEdit",
                "server must have actually attempted the batch edit (proving the timeout, \
                 not some other short-circuit, is why execute_command returned) even though \
                 this harness never answers it"
            );
            assert_eq!(messages[1].method(), "window/showMessage");
            let warning: tower_lsp_server::ls_types::ShowMessageParams = serde_json::from_value(
                messages[1]
                    .params()
                    .expect("window/showMessage must carry params")
                    .clone(),
            )
            .unwrap();
            assert_eq!(
                warning.message,
                format!(
                    "deps-lsp: the editor did not respond to the dependency updates within \
                     {CLIENT_REFRESH_TIMEOUT:?}"
                ),
                "expected apply_batch_edit's own timeout warning, not some other refusal"
            );

            assert!(
                elapsed >= CLIENT_REFRESH_TIMEOUT,
                "expected apply_batch_edit to wait out the full {CLIENT_REFRESH_TIMEOUT:?} \
                 before giving up, took only {elapsed:?} instead"
            );
            assert!(
                elapsed < CLIENT_REFRESH_TIMEOUT + std::time::Duration::from_secs(4),
                "expected apply_batch_edit's timeout branch to return promptly after \
                 {CLIENT_REFRESH_TIMEOUT:?}, took {elapsed:?} instead (possible regression: \
                 an unbounded await here would hang until the test harness itself times out)"
            );
        }
    }

    #[cfg(feature = "github-actions")]
    mod pin_all_to_sha_execute_command_tests {
        use super::*;
        use crate::document::DocumentState;
        use crate::test_utils::test_helpers::seed_gha_tag_index;
        use deps_core::EcosystemId;

        fn command_params(uri: &Uri) -> ExecuteCommandParams {
            ExecuteCommandParams {
                command: commands::PIN_ALL_TO_SHA.to_string(),
                arguments: vec![serde_json::json!({ "uri": uri.as_str() })],
                work_done_progress_params: Default::default(),
            }
        }

        /// Recomputes the bulk pin-all-to-SHA edit count directly, the same call
        /// `Backend::execute_pin_all_to_sha` makes — used to pin each test's actual
        /// discriminating precondition (issue #633 critic S2: `execute_command` returns
        /// `Ok(None)` on every path, including every refusal branch, so asserting only
        /// `result.is_ok()` cannot tell "applied N edits" apart from "silently refused").
        /// Calls the trait method directly on `&dyn ParsedManifest` (#640) — no downcast, since
        /// `collect_pin_all_to_sha_edits` is generic across every ecosystem now.
        fn gha_edit_count(manifest: &dyn deps_core::ParsedManifest) -> usize {
            let cached = std::collections::HashMap::new();
            let resolved = std::collections::HashMap::new();
            manifest
                .collect_pin_all_to_sha_edits(deps_core::VersionData::new(&cached, &resolved))
                .len()
        }

        #[tokio::test]
        async fn test_execute_command_pin_all_to_sha_closed_document_no_op() {
            let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
            let backend = service.inner();
            let uri = crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri(
                "/repo/.github/workflows/ci.yml",
            ));

            assert!(backend.state.get_document(&uri).is_none());

            let result = backend.execute_command(command_params(&uri)).await;
            assert!(result.is_ok());
            assert!(
                backend.state.get_document(&uri).is_none(),
                "a refused command must not create a document"
            );
        }

        /// Mirrors `execute_update_all_outdated`'s own
        /// `test_execute_command_update_all_outdated_loading_document_no_op`: the
        /// readiness-gate refusal branch (`!doc.is_ready_for_batch_update()`) had zero
        /// test coverage for this command before this test (tester finding).
        #[tokio::test]
        #[cfg(not(windows))]
        async fn test_execute_command_pin_all_to_sha_loading_document_no_op() {
            let (service, mut socket) = tower_lsp_server::LspService::build(Backend::new).finish();
            let backend = service.inner();
            let uri = crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri(
                "/repo/.github/workflows/ci.yml",
            ));

            let ecosystem = backend
                .state
                .ecosystem_registry
                .get(deps_core::EcosystemId::GithubActions)
                .unwrap();
            let content = "steps:\n  - uses: actions/checkout@v4\n".to_string();
            let parse_result = Arc::clone(&ecosystem)
                .parse_manifest(
                    &content,
                    &crate::lsp_types_interop::from_lsp_uri(&uri).unwrap(),
                )
                .await
                .unwrap();
            let mut doc_state = DocumentState::new_from_parse_result(
                EcosystemId::GithubActions,
                content.clone(),
                parse_result,
            );
            doc_state.set_version(Some(1));
            doc_state.set_loading();
            // Pin the precondition directly: this fixture must actually be "not ready"
            // per the same predicate `execute_command` consults, not just assumed to be.
            assert!(!doc_state.is_ready_for_batch_update());
            backend.state.update_document(uri.clone(), doc_state);

            let result = backend.execute_command(command_params(&uri)).await;
            assert!(result.is_ok());
            assert_eq!(
                show_message_text(&next_client_message(&mut socket).await),
                "deps-lsp: this document is not ready for SHA pinning"
            );
            assert_eq!(
                backend.state.get_document(&uri).unwrap().content,
                content,
                "a refused command must not touch document content"
            );
        }

        /// Mirrors `execute_update_all_outdated`'s own
        /// `test_execute_command_update_all_outdated_no_version_no_op` (tester finding).
        #[tokio::test]
        async fn test_execute_command_pin_all_to_sha_no_version_no_op() {
            // `version: None` mirrors a document populated from disk after a missed
            // didOpen (server restart/crash) — must be refused even though loaded and
            // not `Loading`.
            let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
            let backend = service.inner();
            let uri = crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri(
                "/repo/.github/workflows/ci.yml",
            ));

            let ecosystem = backend
                .state
                .ecosystem_registry
                .get(deps_core::EcosystemId::GithubActions)
                .unwrap();
            let content = "steps:\n  - uses: actions/checkout@v4\n";
            let parse_result = Arc::clone(&ecosystem)
                .parse_manifest(
                    content,
                    &crate::lsp_types_interop::from_lsp_uri(&uri).unwrap(),
                )
                .await
                .unwrap();
            let mut doc_state = DocumentState::new_from_parse_result(
                EcosystemId::GithubActions,
                content.to_string(),
                parse_result,
            );
            doc_state.set_loaded();
            // `version` deliberately left as `None`.
            assert!(!doc_state.is_ready_for_batch_update());
            backend.state.update_document(uri.clone(), doc_state);

            let result = backend.execute_command(command_params(&uri)).await;
            assert!(result.is_ok());
        }

        #[tokio::test]
        async fn test_execute_command_pin_all_to_sha_no_resolvable_step_shows_info_message() {
            // No `TagIndex` seeded: the one Tag-pinned step is a cache miss, so
            // `collect_pin_all_to_sha_edits` returns empty and the command must be a
            // no-op (informational message, not a warning/panic).
            let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
            let backend = service.inner();
            let uri = crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri(
                "/repo/.github/workflows/ci.yml",
            ));
            let content = "steps:\n  - uses: actions/checkout@v4\n";

            let ecosystem = backend
                .state
                .ecosystem_registry
                .get(deps_core::EcosystemId::GithubActions)
                .unwrap();
            let parse_result = Arc::clone(&ecosystem)
                .parse_manifest(
                    content,
                    &crate::lsp_types_interop::from_lsp_uri(&uri).unwrap(),
                )
                .await
                .unwrap();
            // Pin the precondition the refusal actually depends on: a genuine `TagIndex`
            // cache miss, not e.g. a wrong downcast or an empty method body.
            assert_eq!(
                gha_edit_count(parse_result.as_ref()),
                0,
                "fixture must have zero resolvable edits for this to test the no-op path"
            );
            let mut doc_state = DocumentState::new_from_parse_result(
                EcosystemId::GithubActions,
                content.to_string(),
                parse_result,
            );
            doc_state.set_version(Some(1));
            doc_state.set_loaded();
            backend.state.update_document(uri.clone(), doc_state);

            let result = backend.execute_command(command_params(&uri)).await;
            assert!(result.is_ok());
        }

        #[tokio::test]
        async fn test_execute_command_pin_all_to_sha_applies_edit_for_resolvable_steps() {
            let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
            let backend = service.inner();
            let uri = crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri(
                "/repo/.github/workflows/ci.yml",
            ));
            let content = "steps:\n\
                 \x20 - uses: actions/checkout@v4\n\
                 \x20 - uses: actions/setup-node@v3\n";

            let ecosystem = backend
                .state
                .ecosystem_registry
                .get(deps_core::EcosystemId::GithubActions)
                .unwrap();
            seed_gha_tag_index(
                ecosystem.as_ref(),
                "actions/checkout",
                "v4",
                &"a".repeat(40),
            );
            let parse_result = Arc::clone(&ecosystem)
                .parse_manifest(
                    content,
                    &crate::lsp_types_interop::from_lsp_uri(&uri).unwrap(),
                )
                .await
                .unwrap();
            // Pin the precondition this test actually exercises: exactly one of the two
            // steps is resolvable (the other has no seeded `TagIndex` entry) — without
            // this, the test below cannot distinguish "applied 1 edit" from "refused,
            // showed an info message" (both return `Ok(None)`, critic S2).
            assert_eq!(
                gha_edit_count(parse_result.as_ref()),
                1,
                "fixture must have exactly one resolvable edit for this to test the \
                 apply-edit path, not the no-resolvable-step refusal"
            );
            let mut doc_state = DocumentState::new_from_parse_result(
                EcosystemId::GithubActions,
                content.to_string(),
                parse_result,
            );
            doc_state.set_version(Some(1));
            doc_state.set_loaded();
            backend.state.update_document(uri.clone(), doc_state);

            // This test `Backend` is never `initialize`d, so `apply_edit` returns `Err`
            // (documented `apply_edit` behavior) — exercises the same not-a-panic
            // apply-failure path `execute_update_all_outdated`'s own test covers,
            // proving the command reaches (and survives) the apply step rather than
            // being refused earlier.
            let result = backend.execute_command(command_params(&uri)).await;
            assert!(result.is_ok());
        }

        /// #2211: same as the update-all case, for the command that had no re-check at all.
        #[test]
        #[cfg(not(windows))]
        fn test_execute_command_pin_all_to_sha_refuses_while_a_change_is_pending() {
            run_with_one_blocking_thread(async {
                let (service, mut methods) = answering_client(Default::default()).await;
                let backend = service.inner();
                let uri = crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri(
                    "/repo/.github/workflows/ci.yml",
                ));
                let content = "steps:\n  - uses: actions/checkout@v4\n";
                let ecosystem = backend
                    .state
                    .ecosystem_registry
                    .get(deps_core::EcosystemId::GithubActions)
                    .unwrap();
                seed_gha_tag_index(
                    ecosystem.as_ref(),
                    "actions/checkout",
                    "v4",
                    &"a".repeat(40),
                );
                let parse_result = Arc::clone(&ecosystem)
                    .parse_manifest(
                        content,
                        &crate::lsp_types_interop::from_lsp_uri(&uri).unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(gha_edit_count(parse_result.as_ref()), 1);
                let mut doc_state = DocumentState::new_from_parse_result(
                    EcosystemId::GithubActions,
                    content.to_string(),
                    parse_result,
                );
                doc_state.set_version(Some(1));
                doc_state.set_loaded();

                assert_pending_change_refuses_command(
                    backend,
                    &mut methods,
                    &uri,
                    command_params(&uri),
                    "deps-lsp: the document changed, no SHA pins were applied; run the command again",
                    || {
                        backend
                            .state
                            .update_document(uri.clone(), doc_state.clone());
                    },
                )
                .await;
            });
        }

        /// Message-capture regression (issue #1199): `pinAllToSha` has the same
        /// document_count()-blind lookup-miss gap `updateAllOutdated`'s own
        /// `test_execute_command_update_all_outdated_canonicalizes_uri_before_lookup`
        /// closes — see that test and the doc comment on
        /// `test_canonicalize_uri_chokepoint_covers_every_document_reading_entry_point`.
        /// Same technique: store under the canonical `Uri`, dispatch with a differently
        /// spelled one, and read which `window/showMessage` the loopback `ClientSocket`
        /// observes — "failed to apply SHA pins" only fires once `get_document` finds the
        /// document and `collect_pin_all_to_sha_edits` returns a non-empty batch, proving
        /// canonicalization ran before the lookup.
        ///
        /// Unix-only: `deps_core::test_util::test_uri` prefixes a `C:` drive letter on
        /// Windows, which the `FILE://{path}` non-canonical spelling below does not
        /// account for — matches the adjacent chokepoint test's own platform gate.
        #[tokio::test]
        #[cfg(not(windows))]
        async fn test_execute_command_pin_all_to_sha_canonicalizes_uri_before_lookup() {
            let canonical_url = deps_core::test_util::test_uri("/repo/.github/workflows/ci.yml");
            let canonical_uri = crate::lsp_types_interop::to_lsp_uri(&canonical_url);
            let non_canonical_uri: Uri =
                format!("FILE://{}", canonical_url.path()).parse().unwrap();
            assert_eq!(
                crate::lsp_types_interop::canonicalize_uri(&non_canonical_uri),
                canonical_uri,
                "test premise: both spellings must canonicalize to the same Uri"
            );
            assert_ne!(
                canonical_uri, non_canonical_uri,
                "test premise: the command-argument spelling must be non-canonical"
            );

            let (service, mut socket) = tower_lsp_server::LspService::build(Backend::new).finish();
            let backend = service.inner();
            let content = "steps:\n  - uses: actions/checkout@v4\n";

            let ecosystem = backend
                .state
                .ecosystem_registry
                .get(deps_core::EcosystemId::GithubActions)
                .unwrap();
            seed_gha_tag_index(
                ecosystem.as_ref(),
                "actions/checkout",
                "v4",
                &"a".repeat(40),
            );
            let parse_result = Arc::clone(&ecosystem)
                .parse_manifest(content, &canonical_url)
                .await
                .unwrap();
            assert_eq!(
                gha_edit_count(parse_result.as_ref()),
                1,
                "fixture must have exactly one resolvable edit for this to test the \
                 apply-edit path, not the no-resolvable-step refusal"
            );
            let mut doc_state = DocumentState::new_from_parse_result(
                EcosystemId::GithubActions,
                content.to_string(),
                parse_result,
            );
            doc_state.set_version(Some(1));
            doc_state.set_loaded();
            backend.state.update_document(canonical_uri, doc_state);

            let result = backend
                .execute_command(ExecuteCommandParams {
                    command: commands::PIN_ALL_TO_SHA.to_string(),
                    arguments: vec![serde_json::json!({ "uri": non_canonical_uri.as_str() })],
                    work_done_progress_params: Default::default(),
                })
                .await;
            assert_eq!(
                result,
                Ok(None),
                "execute_command must succeed and return no LSP response for this command"
            );

            let message = next_client_message(&mut socket).await;
            assert_eq!(
                show_message_text(&message),
                "deps-lsp: failed to apply SHA pins",
                "a non-canonical uri argument must resolve the document stored under its \
                 canonical form and reach the apply-edit path — the 'not ready' refusal \
                 would instead mean canonicalize_uri was skipped before the \
                 ServerState::documents lookup"
            );
        }
    }

    /// #640: a stale/forged `deps-lsp.pinAllToSha` against a document whose ecosystem has
    /// no mutable-ref pin concept (e.g. Cargo) is a no-op, but — since the command is now
    /// dispatched through `Ecosystem::collect_pin_all_to_sha_edits`'s trait default rather
    /// than a GitHub-Actions-specific downcast — it takes the same INFO "nothing to pin"
    /// path an all-SHA-pinned GitHub Actions workflow would (Risk #2), not a distinct
    /// refusal. This intentionally supersedes the pre-#640 downcast-refusal test.
    ///
    /// S4 (impl-critic re-review): `execute_command` returns `Ok(None)` on every path
    /// (including every refusal), so asserting only `result.is_ok()` cannot distinguish
    /// "reached the INFO path" from "was refused earlier for an unrelated reason" — assert
    /// the M1 `tracing::debug!("pinAllToSha: no edits")` line actually fired instead.
    #[cfg(feature = "cargo")]
    #[tokio::test]
    async fn test_execute_command_pin_all_to_sha_non_pin_ecosystem_document_no_op() {
        use crate::document::DocumentState;
        use deps_core::EcosystemId;

        let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
        let backend = service.inner();
        let uri = crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri(
            "/test/Cargo.toml",
        ));

        let ecosystem = backend
            .state
            .ecosystem_registry
            .get(deps_core::EcosystemId::Cargo)
            .unwrap();
        let content = "[dependencies]\nserde = \"1.0.0\"\n".to_string();
        let parse_result = Arc::clone(&ecosystem)
            .parse_manifest(
                &content,
                &crate::lsp_types_interop::from_lsp_uri(&uri).unwrap(),
            )
            .await
            .unwrap();
        let mut doc_state =
            DocumentState::new_from_parse_result(EcosystemId::Cargo, content.clone(), parse_result);
        doc_state.set_version(Some(1));
        doc_state.set_loaded();
        backend.state.update_document(uri.clone(), doc_state);

        let output =
            deps_core::test_util::capture_tracing_output_async_at(tracing::Level::DEBUG, async {
                let result = backend
                    .execute_command(ExecuteCommandParams {
                        command: commands::PIN_ALL_TO_SHA.to_string(),
                        arguments: vec![serde_json::json!({ "uri": uri.as_str() })],
                        work_done_progress_params: Default::default(),
                    })
                    .await;
                assert!(result.is_ok());
            })
            .await;

        assert!(
            output.contains("pinAllToSha: no edits"),
            "expected the M1 debug! log confirming the INFO 'nothing to pin' path fired \
             (proving the generic dispatch reached the empty-edits branch, not some other \
             refusal): {output}"
        );
        assert_eq!(
            backend.state.get_document(&uri).unwrap().content,
            content,
            "a no-op command must not touch document content"
        );
    }

    /// #640: end-to-end mirror of
    /// `pin_all_to_sha_execute_command_tests::test_execute_command_pin_all_to_sha_applies_edit_for_resolvable_steps`
    /// for GitLab CI — proves the generic `deps-lsp.pinAllToSha` dispatch (no ecosystem
    /// downcast) reaches a non-GitHub-Actions ecosystem's own
    /// `collect_pin_all_to_sha_edits` override.
    #[cfg(feature = "gitlab-ci")]
    #[tokio::test]
    async fn test_execute_command_pin_all_to_sha_gitlab_ci_applies_edit_for_resolvable_tag_pin() {
        use crate::document::DocumentState;
        use deps_core::EcosystemId;
        use std::sync::Arc;

        let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
        let backend = service.inner();
        let uri = crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri(
            "/repo/.gitlab-ci.yml",
        ));
        let content = "include:\n  - project: org/proj\n    ref: v1.0.0\n";

        let ecosystem = backend
            .state
            .ecosystem_registry
            .get(deps_core::EcosystemId::GitlabCi)
            .unwrap();
        let registry = ecosystem.registry();
        let gitlab_registry = registry
            .as_any()
            .downcast_ref::<deps_gitlab_ci::GitlabCiRegistry>()
            .expect("gitlab-ci ecosystem must back onto a GitlabCiRegistry");
        let parse_result = Arc::clone(&ecosystem)
            .parse_manifest(
                content,
                &crate::lsp_types_interop::from_lsp_uri(&uri).unwrap(),
            )
            .await
            .unwrap();
        let name = deps_core::ParseResult::dependencies(parse_result.as_ref())[0]
            .name()
            .clone();
        let index = deps_core::lsp_helpers::TagIndex::from_tags([(
            "v1.0.0",
            &deps_core::lsp_helpers::CommitSha::parse(&"a".repeat(40)).unwrap(),
        )]);
        gitlab_registry
            .tag_index()
            .insert((deps_gitlab_ci::EndpointKind::Tags, name), Arc::new(index));

        // S4 (impl-critic re-review): pin the precondition this test actually depends on —
        // an empty-edit run also returns `Ok`, so without this the test cannot prove the
        // generic dispatch actually reached GitLab CI's `collect_pin_all_to_sha_edits`
        // override, only that *some* no-op-or-not path completed without erroring.
        let empty_cached = std::collections::HashMap::new();
        let empty_resolved = std::collections::HashMap::new();
        let versions = deps_core::VersionData::new(&empty_cached, &empty_resolved);
        assert_eq!(
            parse_result.collect_pin_all_to_sha_edits(versions).len(),
            1,
            "fixture must have exactly one resolvable edit for this to test the \
             apply-edit path, not an empty-edits no-op"
        );

        let mut doc_state = DocumentState::new_from_parse_result(
            EcosystemId::GitlabCi,
            content.to_string(),
            parse_result,
        );
        doc_state.set_version(Some(1));
        doc_state.set_loaded();
        backend.state.update_document(uri.clone(), doc_state);

        // This test `Backend` is never `initialize`d, so `apply_edit` returns `Err`
        // (documented `apply_edit` behavior) — exercises the same not-a-panic
        // apply-failure path the GitHub Actions equivalent covers, proving the command
        // reaches (and survives) the apply step for a non-GitHub-Actions ecosystem too.
        let result = backend
            .execute_command(ExecuteCommandParams {
                command: commands::PIN_ALL_TO_SHA.to_string(),
                arguments: vec![serde_json::json!({ "uri": uri.as_str() })],
                work_done_progress_params: Default::default(),
            })
            .await;
        assert!(result.is_ok());
    }

    /// Issue #808 (critic S1 follow-up): the `window/showMessage` warning for a rejected
    /// `registries.gitlab_instance_host` value interpolates `raw` directly — a second,
    /// user-visible sink for the same credential leak #808 closed in the
    /// `tracing::warn!`/error-`Display` path. Asserts both that the raw credential never
    /// appears in the built message and that the redacted form *does* — a positive
    /// assertion, not just an absence check that would pass vacuously if the value were
    /// dropped from the message entirely.
    #[cfg(feature = "gitlab-ci")]
    #[test]
    fn test_gitlab_instance_host_invalid_message_redacts_credential() {
        let policy = deps_core::net_policy::RegistryAccessPolicy::new(
            deps_core::net_policy::WorkspaceRegistryAccess::All,
        );
        let raw = "user:hunter2@gitlab.corp";
        let error = deps_engine::setup::validate_gitlab_instance_host(raw, &policy).unwrap_err();

        let message = gitlab_instance_host_invalid_message(raw, &error);

        assert!(!message.contains("hunter2"), "message: {message}");
        assert!(
            message.contains(&deps_core::net_policy::RedactedUrl::new(raw).into_inner()),
            "expected the redacted form to still be present: {message}"
        );
    }
}

/// #2039 / spec 092 FR-003: an open Gradle manifest follows the legacy
/// `gradle/dependency-locks/<configuration>.lockfile` set through `workspace/didChangeWatchedFiles`.
#[cfg(all(test, feature = "gradle"))]
mod gradle_legacy_watch_tests {
    #![expect(clippy::unwrap_used, reason = "test code")]

    use std::path::{Path, PathBuf};
    use std::time::{Duration, SystemTime};

    use tower_lsp_server::LanguageServer;
    use tower_lsp_server::ls_types::{
        DidChangeWatchedFilesParams, DidOpenTextDocumentParams, FileChangeType, FileEvent,
        TextDocumentItem, Uri,
    };

    use super::Backend;

    const MANIFEST: &str = "dependencies {\n    implementation(\"org.slf4j:slf4j-api:2.0.0\")\n}\n";
    const SLF4J: &str = "org.slf4j:slf4j-api";
    const LOGBACK: &str = "ch.qos.logback:logback-classic";

    fn write_lock(locks: &Path, name: &str, content: &str) -> PathBuf {
        std::fs::create_dir_all(locks).unwrap();
        let path = locks.join(name);
        std::fs::write(&path, content).unwrap();
        path
    }

    /// Pushes `path`'s mtime forward so a change within one timestamp tick is still detected.
    fn bump_mtime(path: &Path, seconds: u64) {
        // Windows needs write-attributes access and backup semantics to open a file or a directory.
        #[cfg(windows)]
        let handle = {
            use std::os::windows::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .access_mode(0x100)
                .custom_flags(0x0200_0000)
                .open(path)
                .unwrap()
        };
        #[cfg(not(windows))]
        let handle = std::fs::File::open(path).unwrap();
        handle
            .set_modified(SystemTime::now() + Duration::from_secs(seconds))
            .unwrap();
    }

    fn resolved(backend: &Backend, uri: &Uri, name: &str) -> Option<String> {
        let doc = backend.state().get_document(uri)?;
        doc.signals
            .resolved_versions
            .iter()
            .find(|(key, _)| key.as_str() == name)
            .map(|(_, version)| version.as_str().to_owned())
    }

    async fn resolved_until(backend: &Backend, uri: &Uri, name: &str, expected: Option<&str>) {
        let mut last = None;
        for _ in 0..100 {
            last = resolved(backend, uri, name);
            if last.as_deref() == expected {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("timed out waiting for {name} = {expected:?}; last: {last:?}");
    }

    async fn notify(backend: &Backend, path: &Path, typ: FileChangeType) {
        backend
            .did_change_watched_files(DidChangeWatchedFilesParams {
                changes: vec![FileEvent {
                    uri: Uri::from_file_path(path).unwrap(),
                    typ,
                }],
            })
            .await;
    }

    #[tokio::test]
    async fn legacy_lock_set_follows_edit_create_and_delete_of_an_open_manifest() {
        let dir = tempfile::tempdir().unwrap();
        // A canonical Windows path is verbatim (`\\?\C:\...`), which `Uri::from_file_path` cannot round-trip.
        let root = if cfg!(windows) {
            dir.path().to_path_buf()
        } else {
            dir.path().canonicalize().unwrap()
        };
        let locks = root.join("gradle/dependency-locks");
        let compile = write_lock(
            &locks,
            "compileClasspath.lockfile",
            "org.slf4j:slf4j-api:2.0.9\n",
        );
        let manifest = root.join("build.gradle.kts");
        std::fs::write(&manifest, MANIFEST).unwrap();
        let uri = Uri::from_file_path(&manifest).unwrap();

        let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
        let backend = service.inner();
        backend
            .did_open(DidOpenTextDocumentParams {
                text_document: TextDocumentItem {
                    uri: uri.clone(),
                    language_id: "kotlin".to_string(),
                    version: 1,
                    text: MANIFEST.to_string(),
                },
            })
            .await;
        resolved_until(backend, &uri, SLF4J, Some("2.0.9")).await;

        std::fs::write(&compile, "org.slf4j:slf4j-api:2.0.10\n").unwrap();
        bump_mtime(&compile, 3600);
        notify(backend, &compile, FileChangeType::CHANGED).await;
        resolved_until(backend, &uri, SLF4J, Some("2.0.10")).await;

        let runtime = write_lock(
            &locks,
            "runtimeClasspath.lockfile",
            "ch.qos.logback:logback-classic:1.4.11\n",
        );
        bump_mtime(&locks, 7200);
        notify(backend, &runtime, FileChangeType::CREATED).await;
        resolved_until(backend, &uri, LOGBACK, Some("1.4.11")).await;

        std::fs::remove_file(&runtime).unwrap();
        bump_mtime(&locks, 10_800);
        notify(backend, &runtime, FileChangeType::DELETED).await;
        resolved_until(backend, &uri, LOGBACK, None).await;
        assert_eq!(resolved(backend, &uri, SLF4J).as_deref(), Some("2.0.10"));
    }

    #[tokio::test]
    async fn refreshes_for_present_lockfile_handles_legacy_walk_gaps_without_dropping() {
        use std::sync::Arc;

        struct PartialGapLockProvider {
            inner: Arc<dyn deps_core::LockFileProvider>,
            gap_probe: PathBuf,
        }

        impl deps_core::LockFileProvider for PartialGapLockProvider {
            fn locate_lockfile(&self, manifest_uri: &url::Url) -> Option<PathBuf> {
                self.inner.locate_lockfile(manifest_uri)
            }

            fn locate_lockfile_with_gaps(
                &self,
                manifest_uri: &url::Url,
            ) -> deps_core::lockfile::LockfileLocation {
                let mut loc = self.inner.locate_lockfile_with_gaps(manifest_uri);
                let (_entries, gaps) = deps_core::fs_probe::read_dir_bounded(&self.gap_probe, 8)
                    .split(&self.gap_probe);
                loc.gaps.merge(gaps);
                loc
            }

            fn parse_lockfile<'a>(
                &'a self,
                lockfile_path: &'a Path,
            ) -> deps_core::ecosystem::BoxFuture<'a, deps_core::Result<deps_core::ResolvedPackages>>
            {
                self.inner.parse_lockfile(lockfile_path)
            }

            fn companion_lockfiles(&self, located: &Path) -> Vec<PathBuf> {
                self.inner.companion_lockfiles(located)
            }

            fn companion_listing_dir(&self, located: &Path) -> Option<PathBuf> {
                self.inner.companion_listing_dir(located)
            }

            fn parse_lock_set<'a>(
                &'a self,
                located: &'a Path,
                companions: &'a [PathBuf],
            ) -> deps_core::ecosystem::BoxFuture<'a, deps_core::Result<deps_core::ResolvedPackages>>
            {
                self.inner.parse_lock_set(located, companions)
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let root = if cfg!(windows) {
            dir.path().to_path_buf()
        } else {
            dir.path().canonicalize().unwrap()
        };
        let gradle_dir = root.join("gradle");
        std::fs::create_dir_all(&gradle_dir).unwrap();
        // A regular file at `gradle/dependency-locks` causes `read_dir_bounded` to emit
        // `WalkGap::Unreadable` cleanly across all platforms and user privileges.
        let locks = gradle_dir.join("dependency-locks");
        std::fs::write(&locks, "not a directory").unwrap();

        let manifest = root.join("build.gradle.kts");
        std::fs::write(&manifest, MANIFEST).unwrap();
        let uri = Uri::from_file_path(&manifest).unwrap();
        let domain_uri = crate::lsp_types_interop::from_lsp_uri(&uri).unwrap();

        let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
        let backend = service.inner();
        backend
            .did_open(DidOpenTextDocumentParams {
                text_document: TextDocumentItem {
                    uri: uri.clone(),
                    language_id: "kotlin".to_string(),
                    version: 1,
                    text: MANIFEST.to_string(),
                },
            })
            .await;

        let eco = backend
            .state()
            .ecosystem_registry
            .get(deps_core::EcosystemId::Gradle)
            .unwrap();
        let lock_provider = eco.lockfile_provider().unwrap();

        // Confirm the legacy path probe produces non-empty `WalkGaps` before exercising `:1016-1018`.
        let preflight = lock_provider.locate_lockfile_with_gaps(&domain_uri);
        assert!(preflight.path.is_none());
        assert!(!preflight.gaps.is_empty());

        let compile = locks.join("compileClasspath.lockfile");
        let empty = backend
            .refreshes_for_present_lockfile(
                &compile,
                deps_core::EcosystemId::Gradle,
                &eco,
                Arc::clone(&lock_provider),
            )
            .await;
        assert!(empty.is_empty());

        // Now place a real lock directory while injecting non-empty `WalkGaps` alongside a located
        // lockfile: `:1017` consumes `loc.gaps` via `warn("lock file discovery")` and still reloads.
        std::fs::remove_file(&locks).unwrap();
        let compile = write_lock(
            &locks,
            "compileClasspath.lockfile",
            "org.slf4j:slf4j-api:2.0.9\n",
        );
        let gap_probe = root.join("gap-probe-file");
        std::fs::write(&gap_probe, "not a directory").unwrap();
        let partial_provider: Arc<dyn deps_core::LockFileProvider> =
            Arc::new(PartialGapLockProvider {
                inner: lock_provider,
                gap_probe,
            });
        let refreshes = backend
            .refreshes_for_present_lockfile(
                &compile,
                deps_core::EcosystemId::Gradle,
                &eco,
                partial_provider,
            )
            .await;
        assert_eq!(refreshes.len(), 1);
        assert_eq!(refreshes[0].0, uri);
        match &refreshes[0].1 {
            super::LockfileLoad::Loaded { versions, .. } => {
                assert_eq!(
                    versions
                        .iter()
                        .find(|(key, _)| key.as_str() == SLF4J)
                        .map(|(_, version)| version.as_str()),
                    Some("2.0.9")
                );
            }
            super::LockfileLoad::Absent | super::LockfileLoad::Failed => {
                panic!("expected lockfile reload to succeed")
            }
        }
    }
}

#[cfg(all(test, feature = "gradle"))]
mod gradle_remote_scripts_config_tests {
    use deps_core::parser::DependencySource;
    use deps_core::policy_config::GradleRemoteScriptsSetting;
    use tower_lsp_server::LanguageServer;
    use tower_lsp_server::ls_types::{
        DidChangeConfigurationParams, DidOpenTextDocumentParams, TextDocumentItem, Uri,
    };

    use super::Backend;

    #[tokio::test]
    async fn live_config_change_toggles_gradle_remote_scripts_and_reparses() {
        let dir = tempfile::tempdir().unwrap();
        let root = if cfg!(windows) {
            dir.path().to_path_buf()
        } else {
            dir.path().canonicalize().unwrap()
        };
        let manifest = root.join("build.gradle");
        let content = "apply from: 'https://h.example.invalid/repos.gradle'\ndependencies {\n    implementation 'com.acme:secret:1.0.0'\n}\n";
        std::fs::write(&manifest, content).unwrap();
        let uri = Uri::from_file_path(&manifest).unwrap();

        let (service, _socket) = tower_lsp_server::LspService::build(Backend::new).finish();
        let backend = service.inner();
        backend
            .did_open(DidOpenTextDocumentParams {
                text_document: TextDocumentItem {
                    uri: uri.clone(),
                    language_id: "groovy".to_string(),
                    version: 1,
                    text: content.to_string(),
                },
            })
            .await;

        let initial = backend
            .state()
            .get_document(&uri)
            .unwrap()
            .parse_result()
            .unwrap()
            .dependencies()[0]
            .source();
        assert_eq!(initial, DependencySource::UnresolvedRepository);

        backend
            .did_change_configuration(DidChangeConfigurationParams {
                settings: serde_json::json!({
                    "network": { "offline": true },
                    "registries": { "gradle_remote_scripts": "ignore_unfetched" }
                }),
            })
            .await;
        assert_eq!(
            backend.state().gradle_remote_scripts.get(),
            GradleRemoteScriptsSetting::IgnoreUnfetched
        );

        let mut switched = false;
        for _ in 0..80 {
            let source = backend
                .state()
                .get_document(&uri)
                .unwrap()
                .parse_result()
                .unwrap()
                .dependencies()[0]
                .source();
            if source == DependencySource::Registry {
                switched = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert!(
            switched,
            "expected live config reload to reparse Gradle doc"
        );
    }

    #[tokio::test]
    async fn creating_repo_file_in_initially_absent_build_src_refreshes_open_script() {
        use std::sync::{Arc, Mutex};
        use tower::Service as _;
        use tower_lsp_server::LspService;
        use tower_lsp_server::jsonrpc::{Request, Response};
        use tower_lsp_server::ls_types::DidChangeWatchedFilesParams;

        let dir = tempfile::tempdir().unwrap();
        let root = if cfg!(windows) {
            dir.path().to_path_buf()
        } else {
            dir.path().canonicalize().unwrap()
        };
        std::fs::write(root.join("settings.gradle.kts"), "").unwrap();
        let manifest = root.join("build.gradle.kts");
        let content = "dependencies {\n    implementation(\"com.acme:secret:1.0.0\")\n}\n";
        std::fs::write(&manifest, content).unwrap();
        let uri = Uri::from_file_path(&manifest).unwrap();

        let methods = Arc::new(Mutex::new(Vec::<String>::new()));
        let recorded = Arc::clone(&methods);
        let (mut service, socket) = LspService::new(Backend::new);
        let (mut requests, mut responses) = socket.split();
        let _drain = tokio::spawn(async move {
            while let Some(request) = futures::StreamExt::next(&mut requests).await {
                let (method, id, _) = request.into_parts();
                recorded.lock().unwrap().push(method.as_ref().to_owned());
                if let Some(id) = id {
                    let reply = Response::from_parts(id, Ok(serde_json::Value::Null));
                    if futures::SinkExt::send(&mut responses, reply).await.is_err() {
                        break;
                    }
                }
            }
        });

        let init = Request::build("initialize")
            .id(1_i64)
            .params(serde_json::json!({
                "processId": null,
                "rootUri": Uri::from_file_path(&root).unwrap().to_string(),
                "capabilities": {
                    "workspace": {
                        "didChangeWatchedFiles": { "dynamicRegistration": true },
                        "diagnostics": { "refreshSupport": true }
                    }
                },
                "initializationOptions": {
                    "network": { "offline": true },
                    "diagnostics": { "vulnerabilities_enabled": false }
                }
            }))
            .finish();
        let response = service.call(init).await.unwrap();
        assert!(response.is_some_and(|r| r.is_ok()));
        service
            .call(
                Request::build("initialized")
                    .params(serde_json::json!({}))
                    .finish(),
            )
            .await
            .unwrap();

        let backend = service.inner();
        backend
            .did_open(DidOpenTextDocumentParams {
                text_document: TextDocumentItem {
                    uri: uri.clone(),
                    language_id: "kotlin".to_string(),
                    version: 1,
                    text: content.to_string(),
                },
            })
            .await;

        let initial_source = backend
            .state()
            .get_document(&uri)
            .unwrap()
            .parse_result()
            .unwrap()
            .dependencies()[0]
            .source();
        assert_eq!(initial_source, DependencySource::Registry);

        methods.lock().unwrap().clear();
        let repos_kt = root.join("buildSrc/src/main/kotlin/Repos.kt");
        std::fs::create_dir_all(repos_kt.parent().unwrap()).unwrap();
        std::fs::write(
            &repos_kt,
            "repositories {\n    maven {\n        url = \"https://p.example.invalid/m2\"\n        content { includeGroup(\"com.acme\") }\n    }\n}\n",
        )
        .unwrap();
        let repos_uri = Uri::from_file_path(&repos_kt).unwrap();
        backend
            .did_change_watched_files(DidChangeWatchedFilesParams {
                changes: vec![tower_lsp_server::ls_types::FileEvent {
                    uri: repos_uri,
                    typ: tower_lsp_server::ls_types::FileChangeType::CREATED,
                }],
            })
            .await;

        let mut refreshed = false;
        for _ in 0..80 {
            if methods
                .lock()
                .unwrap()
                .iter()
                .any(|m| m == "workspace/diagnostic/refresh")
            {
                refreshed = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert!(
            refreshed,
            "creating Repos.kt in initially absent buildSrc must trigger workspace/diagnostic/refresh"
        );
        let updated_source = backend
            .state()
            .get_document(&uri)
            .unwrap()
            .parse_result()
            .unwrap()
            .dependencies()[0]
            .source();
        assert!(
            !matches!(updated_source, DependencySource::Registry),
            "expected custom repository routing after creating buildSrc/src/main/kotlin/Repos.kt, got {updated_source:?}"
        );
    }
}
