//! Disk persistence for the registry HTTP cache (spec 051).

mod dir;
#[cfg(test)]
mod dir_tests;
mod file_store;
mod format;
#[cfg(test)]
mod format_acceptance_tests;
#[cfg(test)]
mod format_tests;
mod freshness;
#[cfg(test)]
mod freshness_tests;
mod key;
#[cfg(test)]
mod key_acceptance_tests;
#[cfg(test)]
mod key_tests;
#[cfg(test)]
mod prune_acceptance_tests;
#[cfg(test)]
mod target_tests;
mod tier;
#[cfg(test)]
mod tier_tests;

mod hook;

use crate::net_policy::EnvSource;
use crate::policy_config::CachePersistence;
pub use dir::CacheDir;
use freshness::ValidatedAt;
pub(in crate::cache) use hook::Persistence;
pub use key::PageRole;
pub(in crate::cache) use key::PersistKey;
#[doc(hidden)]
pub use key::persistable_hosts;

/// Where an in-memory cache entry came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::cache) enum EntryOrigin {
    /// A response received by this process.
    Network,
    /// An entry read from disk, still carrying its last validation time.
    Restored { validated_at: ValidatedAt },
}

/// The persistence tier resolved from configuration.
///
/// `Disk` carries the already-validated cache root, so holding one proves the directory could be
/// resolved; every failure to resolve it degrades to `Memory`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PersistenceTarget {
    /// Memory only.
    Memory,
    /// Memory plus the disk tier rooted at the given cache directory.
    Disk(CacheDir),
}

impl PersistenceTarget {
    /// Resolves `config` against `env`.
    ///
    /// `Disk` with an unresolvable user cache directory falls back to `Memory` and logs a single
    /// warning; no other path logs.
    ///
    /// Reads only `env` and does not touch the filesystem.
    ///
    /// # Examples
    ///
    /// ```
    /// # use std::assert_matches;
    /// use deps_core::cache::PersistenceTarget;
    /// use deps_core::net_policy::MapEnv;
    /// use deps_core::policy_config::CachePersistence;
    ///
    /// let home = std::env::temp_dir().display().to_string();
    /// let env = MapEnv::new()
    ///     .with_var("HOME", &home)
    ///     .with_var("LOCALAPPDATA", &home);
    ///
    /// let disk = PersistenceTarget::from_config(CachePersistence::Disk, &env);
    /// assert_matches!(disk, PersistenceTarget::Disk(_));
    ///
    /// // Without a cache directory to resolve, `Disk` degrades to `Memory`.
    /// let fallback = PersistenceTarget::from_config(CachePersistence::Disk, &MapEnv::new());
    /// assert_eq!(fallback, PersistenceTarget::Memory);
    /// ```
    pub fn from_config(config: CachePersistence, env: &impl EnvSource) -> Self {
        match config {
            CachePersistence::Memory => Self::Memory,
            CachePersistence::Disk => match CacheDir::user_default(env) {
                Ok(dir) => Self::Disk(dir),
                Err(error) => {
                    tracing::warn!(%error, "disk cache unavailable, using memory only");
                    Self::Memory
                }
            },
        }
    }
}

/// How a flush of pending disk writes ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlushOutcome {
    /// Every write queued before the call has been applied.
    Drained,
    /// The deadline passed with writes still pending.
    TimedOut,
    /// The disk tier is off, so there was nothing to flush.
    Inactive,
}
