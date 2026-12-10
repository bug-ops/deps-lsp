//! Lock file and per-parse dynamic file watching infrastructure (#2551, #2552).
//!
//! Provides file system watcher registration for static lock files and per-parse dynamic
//! watches (such as Gradle `from(files(...))` version catalogs, applied scripts, and
//! `buildSrc`/`build-logic` roots).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use deps_core::WatchedConfigEffect;
use deps_core::ecosystem::{DynamicWatch, DynamicWatchScope};
use tower_lsp_server::Client;
use tower_lsp_server::ls_types::{
    DidChangeWatchedFilesRegistrationOptions, FileSystemWatcher, GlobPattern, Registration,
    Unregistration, WatchKind,
};

/// Maximum number of per-parse dynamic file watchers registered with the LSP client (#2551).
pub const MAX_DYNAMIC_WATCHERS: usize = 256;

/// Registration ID used for dynamic per-parse file watchers.
pub const DYNAMIC_WATCHER_REGISTRATION_ID: &str = "deps-lsp-dynamic-watcher";

const WATCH_METHOD: &str = "workspace/didChangeWatchedFiles";

/// Registers file system watchers for lock files from all registered ecosystems.
///
/// Uses dynamic registration to request the client to watch lock file patterns.
/// Patterns are collected from all registered ecosystems via `EcosystemRegistry::all_lockfile_patterns()`.
///
/// # Arguments
///
/// * `client` - LSP client for registration requests
/// * `patterns` - Lock file glob patterns (e.g., "**/Cargo.lock")
///
/// # Errors
///
/// Returns an error if the client doesn't support dynamic registration
/// or if the registration request fails.
pub async fn register_lock_file_watchers(
    client: &Client,
    patterns: &[String],
) -> Result<(), String> {
    if patterns.is_empty() {
        tracing::debug!("No lock file patterns to watch");
        return Ok(());
    }

    let watchers: Vec<FileSystemWatcher> = patterns
        .iter()
        .map(|pattern| FileSystemWatcher {
            glob_pattern: GlobPattern::String(pattern.clone()),
            kind: Some(WatchKind::Create | WatchKind::Change | WatchKind::Delete),
        })
        .collect();

    let options = DidChangeWatchedFilesRegistrationOptions { watchers };

    let registration = Registration {
        id: "deps-lsp-lockfile-watcher".to_string(),
        method: "workspace/didChangeWatchedFiles".to_string(),
        register_options: Some(serde_json::to_value(options).map_err(|e| e.to_string())?),
    };

    client
        .register_capability(vec![registration])
        .await
        .map_err(|e| format!("Failed to register file watchers: {e}"))?;

    tracing::info!("Registered {} lock file watchers", patterns.len());
    Ok(())
}

/// Determines the ecosystem type from a lock file path.
///
/// This is a convenience function that extracts the filename and can be used
/// in conjunction with `EcosystemRegistry::for_lockfile()`.
///
/// # Arguments
///
/// * `lockfile_path` - Path to the lock file
///
/// # Returns
///
/// * `Some(&str)` - Lock file name
/// * `None` - Path has no filename component
///
/// # Examples
///
/// ```
/// use std::path::Path;
/// use deps_lsp::file_watcher::extract_lockfile_name;
///
/// let path = Path::new("/project/Cargo.lock");
/// assert_eq!(extract_lockfile_name(path), Some("Cargo.lock"));
/// ```
pub fn extract_lockfile_name(lockfile_path: &Path) -> Option<&str> {
    lockfile_path.file_name()?.to_str()
}

/// Normalizes backslashes to `/` and escapes glob metacharacters (`*`, `?`, `[`, `]`, `{`, `}`)
/// so literal path components are matched verbatim by LSP `GlobPattern` evaluators.
#[must_use]
pub fn escape_glob_path(path: &Path) -> String {
    let normalized = path.to_string_lossy().replace('\\', "/");
    let mut escaped = String::with_capacity(normalized.len());
    for ch in normalized.chars() {
        if matches!(ch, '*' | '?' | '[' | ']' | '{' | '}') {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    escaped
}

/// Converts a [`DynamicWatch`] into an LSP `GlobPattern` string (`<file>` or `<dir>/**`).
#[must_use]
pub fn dynamic_watch_pattern(watch: &DynamicWatch) -> String {
    let escaped = escape_glob_path(&watch.path);
    match watch.scope {
        DynamicWatchScope::ExactFile => escaped,
        DynamicWatchScope::Subtree => {
            let trimmed = escaped.trim_end_matches('/');
            if trimmed.is_empty() {
                "/**".to_string()
            } else {
                format!("{trimmed}/**")
            }
        }
    }
}

/// Converts a [`DynamicWatch`] into an LSP [`FileSystemWatcher`] watching create/change/delete.
#[must_use]
pub fn to_file_system_watcher(watch: &DynamicWatch) -> FileSystemWatcher {
    FileSystemWatcher {
        glob_pattern: GlobPattern::String(dynamic_watch_pattern(watch)),
        kind: Some(WatchKind::Create | WatchKind::Change | WatchKind::Delete),
    }
}

const fn combine_effect(
    existing: WatchedConfigEffect,
    incoming: WatchedConfigEffect,
) -> WatchedConfigEffect {
    match (existing, incoming) {
        (WatchedConfigEffect::ChangesRouting, _) | (_, WatchedConfigEffect::ChangesRouting) => {
            WatchedConfigEffect::ChangesRouting
        }
        (WatchedConfigEffect::RewritesRequirements, WatchedConfigEffect::RewritesRequirements) => {
            WatchedConfigEffect::RewritesRequirements
        }
    }
}

/// Deduplicated, prioritized, and capped set of per-parse [`DynamicWatch`] entries.
///
/// [`DynamicWatchScope::ExactFile`] entries are always sorted ahead of speculative
/// [`DynamicWatchScope::Subtree`] entries (lexicographically by path within each tier)
/// before capping at [`MAX_DYNAMIC_WATCHERS`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DynamicWatchPlan {
    watches: Vec<DynamicWatch>,
    truncated: bool,
}

impl DynamicWatchPlan {
    /// Builds a prioritized, deduplicated, and capped plan from `watches`.
    #[must_use]
    pub fn from_watches(watches: impl IntoIterator<Item = DynamicWatch>) -> Self {
        let mut ordered: BTreeMap<(DynamicWatchScope, PathBuf), WatchedConfigEffect> =
            BTreeMap::new();
        for watch in watches {
            ordered
                .entry((watch.scope, watch.path))
                .and_modify(|existing| *existing = combine_effect(*existing, watch.effect))
                .or_insert(watch.effect);
        }
        let truncated = ordered.len() > MAX_DYNAMIC_WATCHERS;
        let watches = ordered
            .into_iter()
            .take(MAX_DYNAMIC_WATCHERS)
            .map(|((scope, path), effect)| DynamicWatch::new(path, scope, effect))
            .collect();
        Self { watches, truncated }
    }

    /// Prioritized watches in this plan (at most [`MAX_DYNAMIC_WATCHERS`]).
    #[must_use]
    pub fn watches(&self) -> &[DynamicWatch] {
        &self.watches
    }

    /// Whether input watches exceeded [`MAX_DYNAMIC_WATCHERS`] and were truncated.
    #[must_use]
    pub const fn is_truncated(&self) -> bool {
        self.truncated
    }

    /// Converts every watch in this plan to an LSP [`FileSystemWatcher`].
    #[must_use]
    pub fn to_watchers(&self) -> Vec<FileSystemWatcher> {
        self.watches.iter().map(to_file_system_watcher).collect()
    }

    /// Matches a changed file `path` against this plan.
    ///
    /// Exact-file matches take precedence over subtree matches; when multiple subtree roots
    /// match, [`WatchedConfigEffect::ChangesRouting`] takes precedence over
    /// [`WatchedConfigEffect::RewritesRequirements`].
    #[must_use]
    pub fn match_path(&self, path: &Path) -> Option<(DynamicWatchScope, WatchedConfigEffect)> {
        if let Some(exact) = self
            .watches
            .iter()
            .find(|w| w.scope == DynamicWatchScope::ExactFile && w.path == path)
        {
            return Some((DynamicWatchScope::ExactFile, exact.effect));
        }
        let mut subtree_effect: Option<WatchedConfigEffect> = None;
        for watch in self
            .watches
            .iter()
            .filter(|w| w.scope == DynamicWatchScope::Subtree && path.starts_with(&w.path))
        {
            subtree_effect = Some(match subtree_effect {
                Some(existing) => combine_effect(existing, watch.effect),
                None => watch.effect,
            });
        }
        subtree_effect.map(|effect| (DynamicWatchScope::Subtree, effect))
    }
}

/// Pending capability-registration update produced by [`DynamicWatchState::prepare_sync`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DynamicWatchSync {
    /// Whether an existing dynamic registration must be unregistered first.
    pub unregister_first: bool,
    /// Next set of watches to register (empty means unregister only).
    pub watches: Vec<DynamicWatch>,
}

/// Tracks the currently registered dynamic watch plan and one-time truncation warning.
#[derive(Debug, Default)]
pub struct DynamicWatchState {
    plan: DynamicWatchPlan,
    registered: bool,
    warned_truncated: bool,
}

impl DynamicWatchState {
    /// Creates an empty, unregistered [`DynamicWatchState`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the most recently planned dynamic watches.
    #[must_use]
    pub const fn current_plan(&self) -> &DynamicWatchPlan {
        &self.plan
    }

    /// Whether a dynamic watcher registration is currently active on the client.
    #[must_use]
    pub const fn is_registered(&self) -> bool {
        self.registered
    }

    /// Computes the LSP registration diff required to move to `next`, emitting a one-time
    /// `tracing::warn!` if `next` exceeded [`MAX_DYNAMIC_WATCHERS`].
    ///
    /// Does not commit `self.plan` or `self.registered`; call [`Self::commit_sync`] only after
    /// the client registration succeeds, or [`Self::mark_sync_failed`] on error/timeout so a
    /// subsequent sync retries cleanly (#2551).
    ///
    /// Returns `None` when the effective watch list is unchanged from the last committed sync.
    pub fn prepare_sync(&mut self, next: &DynamicWatchPlan) -> Option<DynamicWatchSync> {
        if next.is_truncated() && !self.warned_truncated {
            self.warned_truncated = true;
            tracing::warn!(
                limit = MAX_DYNAMIC_WATCHERS,
                "dynamic file watchers exceeded cap; lower-priority subtree watches were truncated"
            );
        }
        if next.watches == self.plan.watches {
            return None;
        }
        Some(DynamicWatchSync {
            unregister_first: self.registered,
            watches: next.watches.clone(),
        })
    }

    /// Commits a successfully applied sync plan and registration state (#2551).
    pub fn commit_sync(&mut self, plan: DynamicWatchPlan, registered: bool) {
        self.plan = plan;
        self.registered = registered;
    }

    /// Resets committed registration tracking after an [`apply_dynamic_watch_update`]
    /// error or timeout so the next sync retries registration (#2551).
    pub fn mark_sync_failed(&mut self) {
        self.plan = DynamicWatchPlan::default();
        self.registered = false;
    }
}

/// Applies a [`DynamicWatchSync`] to the LSP client, always unregistering any previous
/// dynamic watcher registration before registering the replacement set.
///
/// # Errors
///
/// Returns an error if serialization or the LSP `unregister_capability` /
/// `register_capability` request fails.
pub async fn apply_dynamic_watch_update(
    client: &Client,
    sync: &DynamicWatchSync,
) -> Result<bool, String> {
    if sync.unregister_first {
        client
            .unregister_capability(vec![Unregistration {
                id: DYNAMIC_WATCHER_REGISTRATION_ID.to_string(),
                method: WATCH_METHOD.to_string(),
            }])
            .await
            .map_err(|e| format!("Failed to unregister dynamic file watchers: {e}"))?;
    }
    if sync.watches.is_empty() {
        return Ok(false);
    }
    let watchers: Vec<FileSystemWatcher> =
        sync.watches.iter().map(to_file_system_watcher).collect();
    let count = watchers.len();
    let options = DidChangeWatchedFilesRegistrationOptions { watchers };
    let registration = Registration {
        id: DYNAMIC_WATCHER_REGISTRATION_ID.to_string(),
        method: WATCH_METHOD.to_string(),
        register_options: Some(serde_json::to_value(options).map_err(|e| e.to_string())?),
    };
    client
        .register_capability(vec![registration])
        .await
        .map_err(|e| format!("Failed to register dynamic file watchers: {e}"))?;
    tracing::debug!("Registered {count} dynamic file watchers");
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn test_extract_lockfile_name_cargo() {
        let path = PathBuf::from("/project/Cargo.lock");
        assert_eq!(extract_lockfile_name(&path), Some("Cargo.lock"));
    }

    #[test]
    fn test_extract_lockfile_name_npm() {
        let path = PathBuf::from("/project/package-lock.json");
        assert_eq!(extract_lockfile_name(&path), Some("package-lock.json"));
    }

    #[test]
    fn test_extract_lockfile_name_poetry() {
        let path = PathBuf::from("/project/poetry.lock");
        assert_eq!(extract_lockfile_name(&path), Some("poetry.lock"));
    }

    #[test]
    fn test_extract_lockfile_name_uv() {
        let path = PathBuf::from("/project/uv.lock");
        assert_eq!(extract_lockfile_name(&path), Some("uv.lock"));
    }

    #[test]
    fn test_extract_lockfile_name_nested() {
        let path = PathBuf::from("/workspace/member/Cargo.lock");
        assert_eq!(extract_lockfile_name(&path), Some("Cargo.lock"));
    }

    #[test]
    fn test_extract_lockfile_name_no_filename() {
        let path = PathBuf::from("/");
        assert_eq!(extract_lockfile_name(&path), None);
    }

    #[test]
    #[cfg(windows)]
    fn test_extract_lockfile_name_windows_path() {
        let path = PathBuf::from(r"C:\Users\project\Cargo.lock");
        assert_eq!(extract_lockfile_name(&path), Some("Cargo.lock"));
    }

    #[test]
    #[cfg(not(windows))]
    fn test_extract_lockfile_name_windows_style_string() {
        let path = PathBuf::from("/Users/project/Cargo.lock");
        assert_eq!(extract_lockfile_name(&path), Some("Cargo.lock"));
    }

    #[test]
    fn test_extract_lockfile_name_relative_path() {
        let path = PathBuf::from("./Cargo.lock");
        assert_eq!(extract_lockfile_name(&path), Some("Cargo.lock"));
    }

    #[test]
    fn test_extract_lockfile_name_parent_directory() {
        let path = PathBuf::from("../project/package-lock.json");
        assert_eq!(extract_lockfile_name(&path), Some("package-lock.json"));
    }

    #[test]
    fn test_extract_lockfile_name_current_directory_only() {
        let path = PathBuf::from("Cargo.lock");
        assert_eq!(extract_lockfile_name(&path), Some("Cargo.lock"));
    }

    #[test]
    fn test_extract_lockfile_name_empty_path() {
        let path = PathBuf::from("");
        assert_eq!(extract_lockfile_name(&path), None);
    }

    #[test]
    fn test_extract_lockfile_name_yarn_lock() {
        let path = PathBuf::from("/project/yarn.lock");
        assert_eq!(extract_lockfile_name(&path), Some("yarn.lock"));
    }

    #[test]
    fn test_extract_lockfile_name_pnpm_lock() {
        let path = PathBuf::from("/project/pnpm-lock.yaml");
        assert_eq!(extract_lockfile_name(&path), Some("pnpm-lock.yaml"));
    }

    #[test]
    fn test_extract_lockfile_name_pipfile_lock() {
        let path = PathBuf::from("/project/Pipfile.lock");
        assert_eq!(extract_lockfile_name(&path), Some("Pipfile.lock"));
    }

    #[test]
    fn test_extract_lockfile_name_deeply_nested() {
        let path = PathBuf::from("/workspace/apps/backend/services/api/Cargo.lock");
        assert_eq!(extract_lockfile_name(&path), Some("Cargo.lock"));
    }

    #[test]
    fn test_extract_lockfile_name_with_dots_in_path() {
        let path = PathBuf::from("/project/my.app.v1.0/Cargo.lock");
        assert_eq!(extract_lockfile_name(&path), Some("Cargo.lock"));
    }

    #[test]
    fn test_extract_lockfile_name_non_utf8_safe() {
        let path = PathBuf::from("/project/Cargo.lock");
        let result = extract_lockfile_name(&path);
        assert!(result.is_some());
        assert!(result.unwrap().is_ascii());
    }

    #[test]
    fn dynamic_watch_pattern_normalizes_backslashes_and_escapes_globs() {
        let exact = DynamicWatch::new(
            PathBuf::from(r"C:\work\my[1]\custom*{a}?.toml"),
            DynamicWatchScope::ExactFile,
            WatchedConfigEffect::ChangesRouting,
        );
        assert_eq!(
            dynamic_watch_pattern(&exact),
            r"C:/work/my\[1\]/custom\*\{a\}\?.toml"
        );

        let subtree = DynamicWatch::new(
            PathBuf::from(r"C:\work\buildSrc\"),
            DynamicWatchScope::Subtree,
            WatchedConfigEffect::ChangesRouting,
        );
        assert_eq!(dynamic_watch_pattern(&subtree), "C:/work/buildSrc/**");
    }

    #[test]
    fn dynamic_watch_plan_prioritizes_exact_files_before_subtrees_and_caps_at_256() {
        let mut input = Vec::new();
        for i in 0..20 {
            input.push(DynamicWatch::new(
                PathBuf::from(format!("/repo/sub{i:02}/buildSrc")),
                DynamicWatchScope::Subtree,
                WatchedConfigEffect::ChangesRouting,
            ));
        }
        for i in 0..250 {
            input.push(DynamicWatch::new(
                PathBuf::from(format!("/repo/deps/cat{i:03}.toml")),
                DynamicWatchScope::ExactFile,
                WatchedConfigEffect::ChangesRouting,
            ));
        }

        let plan = DynamicWatchPlan::from_watches(input);
        assert!(plan.is_truncated());
        assert_eq!(plan.watches().len(), MAX_DYNAMIC_WATCHERS);
        let exact_count = plan
            .watches()
            .iter()
            .filter(|w| w.scope == DynamicWatchScope::ExactFile)
            .count();
        let subtree_count = plan
            .watches()
            .iter()
            .filter(|w| w.scope == DynamicWatchScope::Subtree)
            .count();
        assert_eq!(exact_count, 250);
        assert_eq!(subtree_count, MAX_DYNAMIC_WATCHERS - 250);
        assert_eq!(plan.watches()[0].scope, DynamicWatchScope::ExactFile);
        assert_eq!(
            plan.watches()[249].path,
            Path::new("/repo/deps/cat249.toml")
        );
        assert_eq!(plan.watches()[250].scope, DynamicWatchScope::Subtree);
        assert_eq!(plan.watches()[250].path, Path::new("/repo/sub00/buildSrc"));
    }

    #[test]
    fn dynamic_watch_plan_dedups_and_prefers_changes_routing_and_matches_paths() {
        let plan = DynamicWatchPlan::from_watches([
            DynamicWatch::new(
                PathBuf::from("/repo/deps/custom.toml"),
                DynamicWatchScope::ExactFile,
                WatchedConfigEffect::RewritesRequirements,
            ),
            DynamicWatch::new(
                PathBuf::from("/repo/deps/custom.toml"),
                DynamicWatchScope::ExactFile,
                WatchedConfigEffect::ChangesRouting,
            ),
            DynamicWatch::new(
                PathBuf::from("/repo/buildSrc"),
                DynamicWatchScope::Subtree,
                WatchedConfigEffect::ChangesRouting,
            ),
        ]);
        assert_eq!(plan.watches().len(), 2);
        assert_eq!(
            plan.match_path(Path::new("/repo/deps/custom.toml")),
            Some((
                DynamicWatchScope::ExactFile,
                WatchedConfigEffect::ChangesRouting
            ))
        );
        assert_eq!(
            plan.match_path(Path::new("/repo/buildSrc/src/main/kotlin/Repos.kt")),
            Some((
                DynamicWatchScope::Subtree,
                WatchedConfigEffect::ChangesRouting
            ))
        );
        assert_eq!(plan.match_path(Path::new("/repo/src/Main.kt")), None);
    }

    #[test]
    fn dynamic_watch_state_sync_transitions_unregister_before_register() {
        let mut state = DynamicWatchState::new();
        assert!(state.prepare_sync(&DynamicWatchPlan::default()).is_none());

        let first = DynamicWatchPlan::from_watches([DynamicWatch::new(
            PathBuf::from("/repo/deps/a.toml"),
            DynamicWatchScope::ExactFile,
            WatchedConfigEffect::ChangesRouting,
        )]);
        let sync1 = state.prepare_sync(&first).expect("first sync");
        assert!(!sync1.unregister_first);
        assert_eq!(sync1.watches.len(), 1);
        assert!(
            !state.is_registered(),
            "prepare_sync must not mark registered before commit_sync"
        );

        // Before commit (e.g. if apply failed/timed out), preparing the same plan retries.
        assert!(state.prepare_sync(&first).is_some());

        state.commit_sync(first.clone(), true);
        assert!(state.is_registered());
        assert!(
            state.prepare_sync(&first).is_none(),
            "identical committed plan should not re-register"
        );

        let second = DynamicWatchPlan::from_watches([DynamicWatch::new(
            PathBuf::from("/repo/deps/b.toml"),
            DynamicWatchScope::ExactFile,
            WatchedConfigEffect::ChangesRouting,
        )]);
        let sync_retry = state.prepare_sync(&second).expect("second sync");
        assert!(sync_retry.unregister_first);
        state.mark_sync_failed();
        assert!(!state.is_registered());
        let retry_after_fail = state
            .prepare_sync(&second)
            .expect("must retry after failure");
        assert!(!retry_after_fail.unregister_first);

        state.commit_sync(second, true);
        let empty = DynamicWatchPlan::default();
        let empty_sync = state.prepare_sync(&empty).expect("clear sync");
        assert!(empty_sync.unregister_first);
        assert!(empty_sync.watches.is_empty());
        state.commit_sync(empty, false);
        assert!(!state.is_registered());
    }
}
