//! Published spellings of Go module paths, from the Go vulnerability database (#2594).
//!
//! OSV.dev matches Go names case-sensitively, while `go.mod` can require a module in the wrong
//! letter case and still build (a version that has no `go.mod` of its own). The database's
//! modules index lists the published spelling of every module it has an entry for, and fetching
//! it names no module.
//!
//! An operator endpoint may not serve the index at all. When it cannot be loaded from there,
//! results are left as they are and [`GoIndexNotice`] says what was not looked up, once per
//! client through [`PendingNotice`] and per call through [`observe_go_index_gap`].
//!
//! A module only another OSV source knows about is absent from the index; a static list of those
//! spellings is merged into it (`go_unindexed_spellings`). Residual gap: names published after
//! that list was made, and every name in it while the index cannot be loaded.

use std::cell::Cell;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use super::endpoint::OSV_BASE_URL_ENV;
use super::go_unindexed_spellings;
use super::types::{OsvPackageName, ScanTarget};

tokio::task_local! {
    static GAP: Cell<bool>;
}

/// The public Go vulnerability database's list of modules.
pub(super) const PUBLIC_URL: &str = "https://vuln.go.dev/index/modules.json";

/// How long a loaded index is used, matching the server's `max-age`.
const FRESH_FOR: Duration = Duration::from_hours(1);
/// How long a failed load is remembered before the next attempt.
const RETRY_AFTER: Duration = Duration::from_mins(1);
/// Spellings of one path queried at most; the index holds two for the one known case.
const MAX_SPELLINGS: usize = 8;

/// Where the index of an API base that is not the public OSV.dev one is served.
pub(super) fn url_under(base: &str) -> String {
    format!("{base}/index/modules.json")
}

/// The published spellings of every listed module path, by its ASCII-lowercased form.
#[derive(Debug)]
pub(super) struct GoModuleIndex {
    spellings: HashMap<String, Vec<OsvPackageName>>,
}

#[derive(serde::Deserialize)]
struct IndexEntry {
    path: String,
}

impl GoModuleIndex {
    pub(super) fn parse(body: &[u8]) -> Result<Self, serde_json::Error> {
        let entries: Vec<IndexEntry> = serde_json::from_slice(body)?;
        let mut spellings: HashMap<String, Vec<OsvPackageName>> = HashMap::new();
        let unindexed = go_unindexed_spellings::SPELLINGS
            .iter()
            .map(|&path| path.to_string());
        for path in entries.into_iter().map(|entry| entry.path).chain(unindexed) {
            let lowered = path.to_ascii_lowercase();
            let Ok(name) = OsvPackageName::new(path) else {
                continue;
            };
            let listed = spellings.entry(lowered).or_default();
            if !listed.contains(&name) {
                listed.push(name);
            }
        }
        Ok(Self { spellings })
    }

    fn spellings_of(&self, name: &OsvPackageName) -> &[OsvPackageName] {
        self.spellings
            .get(&name.as_str().to_ascii_lowercase())
            .map_or(&[], Vec::as_slice)
    }
}

/// What a scan knows about the published spelling of the names it queries.
#[derive(Debug)]
pub(super) enum NameCasing {
    /// The ecosystem's names are queried as given.
    AsGiven,
    /// Go, with the modules index.
    Indexed(Arc<GoModuleIndex>),
    /// Go, and the index could not be loaded.
    Unavailable,
}

impl NameCasing {
    /// Other published spellings of `name`'s path to query as well, `name` itself included when
    /// it is listed.
    pub(super) fn spellings_of(&self, name: &OsvPackageName) -> &[OsvPackageName] {
        match self {
            Self::Indexed(index) => {
                let listed = index.spellings_of(name);
                listed.get(..MAX_SPELLINGS).unwrap_or(listed)
            }
            Self::AsGiven | Self::Unavailable => &[],
        }
    }

    /// Whether a clean answer for `target` may only mean its name is spelled wrong.
    ///
    /// Without the index that is limited to `+incompatible` versions: they have no `go.mod`, so
    /// `go` cannot reject the path, while it does reject a wrong spelling of any other module.
    pub(super) fn leaves_unconfirmed(&self, target: &ScanTarget) -> bool {
        match self {
            Self::AsGiven => false,
            Self::Indexed(index) => {
                index.spellings_of(target.osv_name.name()).len() > MAX_SPELLINGS
            }
            Self::Unavailable => target.version.as_str().ends_with("+incompatible"),
        }
    }
}

/// The Go modules index could not be loaded from the operator's OSV endpoint.
///
/// Whether the endpoint serves none or the request failed, a `+incompatible` Go module was then
/// queried only as written, plus its lowercase GitHub alias.
///
/// Given by [`OsvClient::take_go_index_notice`](super::OsvClient::take_go_index_notice); its
/// `Display` is the text to show the user.
///
/// # Examples
///
/// ```
/// use deps_core::osv::GoIndexNotice;
///
/// assert!(GoIndexNotice.to_string().contains("/index/modules.json"));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GoIndexNotice;

impl std::fmt::Display for GoIndexNotice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the Go modules index (/index/modules.json) could not be loaded from the \
             {OSV_BASE_URL_ENV} endpoint: +incompatible Go modules were not looked up under their \
             published spellings, so an advisory filed under another letter case may be missed"
        )
    }
}

/// Runs `call` and reports whether an OSV.dev scan it made left a `+incompatible` Go module
/// without its published spellings.
///
/// [`OsvClient::take_go_index_notice`](super::OsvClient::take_go_index_notice) speaks once per
/// client; a server that answers many calls needs the same fact about each of them. Only scans
/// run by `call` itself count, not those of tasks it spawns, and the one-shot notice is left
/// untouched.
///
/// # Examples
///
/// ```
/// use deps_core::osv::observe_go_index_gap;
///
/// # #[tokio::main(flavor = "current_thread")] async fn main() {
/// let (answer, gap) = observe_go_index_gap(async { 7 }).await;
/// assert_eq!((answer, gap), (7, None));
/// # }
/// ```
pub async fn observe_go_index_gap<F: Future>(call: F) -> (F::Output, Option<GoIndexNotice>) {
    GAP.scope(Cell::new(false), async {
        let output = call.await;
        (output, GAP.with(Cell::get).then_some(GoIndexNotice))
    })
    .await
}

/// Tells the enclosing [`observe_go_index_gap`], if any, that a scan has the gap.
pub(super) fn record_gap() {
    // No scope means nobody asked.
    let _ = GAP.try_with(|gap| gap.set(true));
}

#[derive(Debug, Default)]
enum NoticeState {
    #[default]
    NotDue,
    Due,
    Given,
}

/// Holds [`GoIndexNotice`] until it is taken, and gives it once.
#[derive(Debug, Default)]
pub(super) struct PendingNotice(Mutex<NoticeState>);

impl PendingNotice {
    fn state(&self) -> std::sync::MutexGuard<'_, NoticeState> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn raise(&self) {
        let mut state = self.state();
        if matches!(*state, NoticeState::NotDue) {
            *state = NoticeState::Due;
        }
    }

    pub(super) fn take(&self) -> Option<GoIndexNotice> {
        let mut state = self.state();
        match *state {
            NoticeState::Due => {
                *state = NoticeState::Given;
                Some(GoIndexNotice)
            }
            NoticeState::NotDue | NoticeState::Given => None,
        }
    }
}

#[derive(Default)]
struct Loaded {
    index: Option<Arc<GoModuleIndex>>,
    /// `None` before the first attempt.
    next_load: Option<Instant>,
}

/// The index, loaded on first use and shared by every scan of one client.
#[derive(Default)]
pub(super) struct GoModuleIndexCache {
    loaded: tokio::sync::Mutex<Loaded>,
}

impl GoModuleIndexCache {
    /// The index, fetched with `fetch` when none is held or the held one is stale.
    ///
    /// Concurrent callers share one fetch. A failed refresh keeps the previous index.
    pub(super) async fn get(
        &self,
        timeout: Duration,
        fetch: impl Future<Output = crate::error::Result<bytes::Bytes>>,
    ) -> NameCasing {
        let mut loaded = self.loaded.lock().await;
        if loaded.next_load.is_none_or(|due| Instant::now() >= due) {
            let parsed = match tokio::time::timeout(timeout, fetch).await {
                Ok(Ok(body)) => GoModuleIndex::parse(&body)
                    .inspect_err(|error| {
                        tracing::warn!(%error, "Go vulnerability modules index is malformed");
                    })
                    .ok(),
                Ok(Err(error)) => {
                    tracing::warn!(%error, "Go vulnerability modules index fetch failed");
                    None
                }
                Err(_) => {
                    tracing::warn!("Go vulnerability modules index fetch timed out");
                    None
                }
            };
            let next = if parsed.is_some() {
                FRESH_FOR
            } else {
                RETRY_AFTER
            };
            loaded.next_load = Some(Instant::now() + next);
            if let Some(index) = parsed {
                loaded.index = Some(Arc::new(index));
            }
        }
        loaded
            .index
            .clone()
            .map_or(NameCasing::Unavailable, NameCasing::Indexed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;

    fn name(path: &str) -> OsvPackageName {
        OsvPackageName::new(path).unwrap()
    }

    #[test]
    fn spellings_are_found_whatever_case_the_path_is_written_in() {
        let index = GoModuleIndex::parse(
            br#"[{"path":"github.com/Masterminds/goutils","vulns":[]},
                 {"path":"github.com/0xJacky/Nginx-UI"},
                 {"path":"github.com/0xJacky/nginx-ui"},
                 {"path":""}]"#,
        )
        .unwrap();
        let casing = NameCasing::Indexed(Arc::new(index));

        assert_eq!(
            casing.spellings_of(&name("github.com/masterminds/GoUtils")),
            [name("github.com/Masterminds/goutils")]
        );
        assert_eq!(
            casing.spellings_of(&name("github.com/0xjacky/nginx-ui")),
            [
                name("github.com/0xJacky/Nginx-UI"),
                name("github.com/0xJacky/nginx-ui")
            ]
        );
        assert!(casing.spellings_of(&name("example.com/absent")).is_empty());
    }

    #[test]
    fn spellings_the_index_lacks_are_merged_into_it() {
        let casing = NameCasing::Indexed(Arc::new(GoModuleIndex::parse(b"[]").unwrap()));

        assert_eq!(
            casing.spellings_of(&name("github.com/kubeoperator/kubeoperator")),
            [name("github.com/KubeOperator/KubeOperator")]
        );
    }

    #[tokio::test]
    async fn a_failed_load_is_remembered_and_then_reported_unavailable() {
        let cache = GoModuleIndexCache::default();
        let failed = cache
            .get(Duration::from_secs(1), async {
                Err(std::io::Error::other("offline").into())
            })
            .await;
        let retried = cache
            .get(Duration::from_secs(1), async {
                Ok(bytes::Bytes::from_static(b"[]"))
            })
            .await;

        assert_matches!(failed, NameCasing::Unavailable);
        assert_matches!(retried, NameCasing::Unavailable);
    }
}
