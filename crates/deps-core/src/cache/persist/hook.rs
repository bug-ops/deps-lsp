//! The seam between [`HttpCache`] and the disk tier: read-through, promotion and write-behind.

use super::format::{PendingEntry, PersistedEntry, ResponseParts, StoredHeaders};
use super::freshness::{DiskFreshness, Restored, ValidatedAt, classify, classify_restored};
use super::key::{PageNumber, PersistKey};
use super::tier::{AnnouncedTargets, DiskOp, DiskTier};
use super::{EntryOrigin, FlushOutcome, PersistenceTarget};
use crate::cache::auth::{KeyAuth, WireHeader};
use crate::cache::response::CachedResponse;
use crate::cache::{CacheTier, HttpCache, PageRole};
use dashmap::mapref::entry::Entry;
use std::sync::atomic::Ordering;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, Instant, SystemTime};

/// The persistence setting of one [`HttpCache`] and the tier serving it.
#[derive(Debug)]
pub(in crate::cache) struct Persistence {
    state: RwLock<State>,
}

#[derive(Debug)]
struct State {
    target: PersistenceTarget,
    tier: Option<Arc<DiskTier>>,
    announced: Arc<AnnouncedTargets>,
}

impl Default for Persistence {
    fn default() -> Self {
        Self {
            state: RwLock::new(State {
                target: PersistenceTarget::Memory,
                tier: None,
                announced: Arc::default(),
            }),
        }
    }
}

impl Persistence {
    fn tier(&self) -> Option<Arc<DiskTier>> {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .tier
            .clone()
    }
}

impl HttpCache {
    /// Switches the disk tier on or off, without doing I/O on the caller.
    ///
    /// Setting the current target again changes nothing. Any other change stops all use of the
    /// previous directory, including writes still queued; its files stay on disk. The directory
    /// of a new [`PersistenceTarget::Disk`] is opened only by the first eligible request.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::HttpCache;
    /// use deps_core::cache::PersistenceTarget;
    ///
    /// let cache = HttpCache::new();
    /// cache.set_persistence(PersistenceTarget::Memory);
    /// ```
    pub fn set_persistence(&self, target: PersistenceTarget) {
        let mut state = self
            .persistence
            .state
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if state.target == target {
            return;
        }
        if let Some(previous) = state.tier.take() {
            previous.close();
        }
        state.tier = match &target {
            PersistenceTarget::Memory => None,
            PersistenceTarget::Disk(root) => Some(Arc::new(DiskTier::new(
                root.clone(),
                Arc::clone(&state.announced),
            ))),
        };
        state.target = target;
    }

    /// Waits at most `deadline` for the writes queued so far to reach the disk.
    ///
    /// Call before the process exits; it never fails.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::HttpCache;
    /// use deps_core::cache::FlushOutcome;
    /// use std::time::Duration;
    ///
    /// # tokio::runtime::Runtime::new().unwrap().block_on(async {
    /// let cache = HttpCache::new();
    /// let outcome = cache.flush_persistence(Duration::from_secs(2)).await;
    /// assert_eq!(outcome, FlushOutcome::Inactive);
    /// # });
    /// ```
    pub async fn flush_persistence(&self, deadline: Duration) -> FlushOutcome {
        match self.persistence.tier() {
            Some(tier) => tier.flush(deadline).await,
            None => FlushOutcome::Inactive,
        }
    }

    /// The persistence target currently in effect.
    #[cfg(feature = "test-util")]
    #[doc(hidden)]
    pub fn persistence_target(&self) -> PersistenceTarget {
        self.persistence
            .state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .target
            .clone()
    }

    #[cfg(test)]
    pub(in crate::cache) fn disk_tier(&self) -> Option<Arc<DiskTier>> {
        self.persistence.tier()
    }

    /// The key proving this request may be persisted; `None` while the disk tier is off.
    pub(in crate::cache) fn persist_key(
        &self,
        url: &str,
        tier: CacheTier,
        auth: KeyAuth,
        headers: &[WireHeader<'_>],
        page_role: Option<PageRole>,
    ) -> Option<PersistKey> {
        self.persistence.tier()?;
        let accept = match headers {
            [] => "",
            [WireHeader::Accept(value)] => value,
            _ => return None,
        };
        PersistKey::new(url, tier, auth, accept, page_role)
    }

    /// Reads `key` from disk and promotes a usable entry into memory.
    pub(in crate::cache) async fn read_through(
        &self,
        key: &PersistKey,
        cache_key: &str,
    ) -> Option<CachedResponse> {
        let tier = self.persistence.tier()?;
        let (entry, validated_at) = tier.read(key).await?;
        match classify(validated_at, SystemTime::now()) {
            DiskFreshness::Fresh | DiskFreshness::Revalidate => {
                Some(self.promote(cache_key, entry, validated_at))
            }
            DiskFreshness::Expired | DiskFreshness::FromFuture => {
                tier.enqueue(DiskOp::Remove {
                    key: key.clone(),
                    validated_at,
                });
                None
            }
        }
    }

    /// Inserts a restored entry unless a newer one arrived meanwhile.
    fn promote(
        &self,
        cache_key: &str,
        entry: PersistedEntry,
        validated_at: ValidatedAt,
    ) -> CachedResponse {
        let ResponseParts {
            etag,
            last_modified,
            link,
            body,
        } = entry.into_response_parts();
        let restored = CachedResponse {
            body,
            etag,
            last_modified,
            link,
            fetched_at: Instant::now(),
            origin: EntryOrigin::Restored { validated_at },
            retrieved_at: validated_at.system_time(),
        };
        match self.entries.entry(cache_key.to_owned()) {
            Entry::Occupied(present) => present.get().clone(),
            Entry::Vacant(slot) => {
                self.total_bytes
                    .fetch_add(restored.body.len(), Ordering::Relaxed);
                slot.insert(restored.clone());
                restored
            }
        }
    }

    /// Whether a restored entry is recent enough to serve without any request.
    pub(in crate::cache) fn is_fresh_restore(
        &self,
        cached: &CachedResponse,
        key: &PersistKey,
    ) -> bool {
        let EntryOrigin::Restored { validated_at } = cached.origin else {
            return false;
        };
        let page1 = PageNumber::new(1)
            .and_then(|first| key.sibling_page(first))
            .and_then(|first| {
                let origin = self.entries.get(first.url()).map(|entry| entry.origin)?;
                match origin {
                    EntryOrigin::Restored { validated_at } => {
                        Some(Restored::new(first, validated_at))
                    }
                    EntryOrigin::Network => None,
                }
            });
        let entry = Restored::new(key.clone(), validated_at);
        classify_restored(&entry, page1.as_ref(), SystemTime::now()) == DiskFreshness::Fresh
    }

    /// Queues a `200` response for the disk, or drops the older copy it cannot replace.
    pub(in crate::cache) fn persist_stored(&self, key: &PersistKey, response: &CachedResponse) {
        let Some(tier) = self.persistence.tier() else {
            return;
        };
        let validated_at = ValidatedAt::new(SystemTime::now());
        match persisted_entry(key, response) {
            Some(entry) => tier.enqueue(DiskOp::Put {
                key: key.clone(),
                entry,
                validated_at,
            }),
            None => tier.supersede(key, validated_at),
        }
    }

    /// Queues the restamp of the entry a `304` just validated.
    pub(in crate::cache) fn persist_validated(&self, key: &PersistKey, cached: &CachedResponse) {
        let Some(tier) = self.persistence.tier() else {
            return;
        };
        if let Some(entry) = persisted_entry(key, cached) {
            tier.enqueue(DiskOp::Validated {
                key: key.clone(),
                entry,
                validated_at: ValidatedAt::new(SystemTime::now()),
            });
        }
    }
}

/// The persisted form of `response`, or `None` when it exceeds the entry caps.
fn persisted_entry(key: &PersistKey, response: &CachedResponse) -> Option<PendingEntry> {
    let headers = StoredHeaders {
        etag: response.etag.as_deref(),
        last_modified: response.last_modified.as_deref(),
        link: response.link.as_deref(),
    };
    PendingEntry::new(key, headers, response.body.clone()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::CacheTier;
    use bytes::Bytes;

    /// The request path must share the body, never copy it (#2243).
    #[test]
    fn building_a_persisted_entry_shares_the_response_body() {
        let key = PersistKey::new(
            "https://index.crates.io/se/rd/serde",
            CacheTier::Baseline,
            KeyAuth::Anonymous(None),
            "",
            None,
        )
        .expect("eligible url");
        let response = CachedResponse {
            body: Bytes::from(vec![7u8; 4096]),
            etag: None,
            last_modified: None,
            link: None,
            fetched_at: Instant::now(),
            origin: EntryOrigin::Network,
            retrieved_at: SystemTime::now(),
        };

        let entry = persisted_entry(&key, &response).expect("within caps");

        assert_eq!(entry.body().as_ptr(), response.body.as_ptr());
    }
}
