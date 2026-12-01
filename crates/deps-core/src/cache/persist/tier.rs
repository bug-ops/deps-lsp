//! State of one disk target: lazy open, bounded reads and write-behind (spec 051).
//!
//! Callers never block on the disk: a read waits at most a fixed timeout and a write is queued
//! or dropped. Every failure ends in "behave as the memory tier".

use super::dir::{CacheDir, DiskTierError};
use super::file_store::{FileStore, WriteResult};
use super::format::{PendingEntry, PersistedEntry};
use super::freshness::ValidatedAt;
use super::key::PersistKey;
use crate::fs_probe::is_unsupported;
use std::collections::{HashMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, SystemTime};
use tokio::sync::{Semaphore, mpsc, oneshot, watch};

#[cfg(test)]
use super::file_store::StoreSeams;

const READ_TIMEOUT: Duration = Duration::from_millis(250);
const READ_PERMITS: usize = 8;
pub(super) const QUEUE_OPS: usize = 256;
/// Cap on the body bytes of queued operations, which share their buffers with the memory cache.
const QUEUE_BYTES: usize = 16 * 1024 * 1024;
const STALE_KEYS_CAP: usize = 4096;
const BREAKER_LIMIT: u32 = 8;
const PRUNE_EVERY_PUTS: u32 = 64;

#[derive(Debug, Clone)]
pub(super) enum TierState {
    Unopened,
    Opening,
    Ready(Arc<FileStore>),
    /// Terminal: the disk is not used again by this tier.
    Unavailable,
}

/// One pending change of the store.
#[derive(Debug)]
pub(super) enum DiskOp {
    /// A `200` response.
    Put {
        key: PersistKey,
        entry: PendingEntry,
        validated_at: ValidatedAt,
    },
    /// A `304`: the entry is unchanged and validated again.
    Validated {
        key: PersistKey,
        entry: PendingEntry,
        validated_at: ValidatedAt,
    },
    /// The disk copy must not be served any more.
    Remove {
        key: PersistKey,
        validated_at: ValidatedAt,
    },
}

impl DiskOp {
    const fn key(&self) -> &PersistKey {
        match self {
            Self::Put { key, .. } | Self::Validated { key, .. } | Self::Remove { key, .. } => key,
        }
    }

    fn body_len(&self) -> usize {
        match self {
            Self::Put { entry, .. } | Self::Validated { entry, .. } => entry.body().len(),
            Self::Remove { .. } => 0,
        }
    }
}

enum Queued {
    Op { op: Box<DiskOp>, seq: u64 },
    Flush(oneshot::Sender<()>),
}

/// Keys whose disk copy is known to be older than what the process has seen.
#[derive(Debug, Default)]
struct StaleKeys {
    marks: HashMap<PersistKey, u64>,
    next_seq: u64,
    overflowed: bool,
}

impl StaleKeys {
    const fn next(&mut self) -> u64 {
        self.next_seq += 1;
        self.next_seq
    }

    fn mark(&mut self, key: &PersistKey) {
        let seq = self.next();
        if self.marks.len() >= STALE_KEYS_CAP && !self.marks.contains_key(key) {
            self.overflowed = true;
        } else {
            self.marks.insert(key.clone(), seq);
        }
    }

    fn contains(&self, key: &PersistKey) -> bool {
        self.overflowed || self.marks.contains_key(key)
    }

    /// Clears `key` once an operation queued after its mark has been applied.
    fn applied(&mut self, key: &PersistKey, seq: u64) {
        if self.marks.get(key).is_some_and(|mark| *mark < seq) {
            self.marks.remove(key);
        }
    }
}

/// Directories already named by the "using the disk cache" message.
///
/// Owned by the `HttpCache` persistence state and shared with every tier it creates, so a
/// target is announced once even when persistence is toggled off and on.
#[derive(Debug, Default)]
pub(super) struct AnnouncedTargets(Mutex<HashSet<PathBuf>>);

impl AnnouncedTargets {
    fn announce(&self, root: &Path) {
        let mut targets = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if !targets.contains(root) {
            targets.insert(root.to_path_buf());
            tracing::info!(path = %root.display(), "using the disk cache");
        }
    }
}

/// What the tier and its writer task share.
#[derive(Debug)]
struct Shared {
    root: CacheDir,
    state: watch::Sender<TierState>,
    queued_bytes: AtomicUsize,
    stale: Mutex<StaleKeys>,
    announced: Arc<AnnouncedTargets>,
    #[cfg(test)]
    seams: Arc<StoreSeams>,
}

impl Shared {
    fn stale(&self) -> MutexGuard<'_, StaleKeys> {
        self.stale.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn ready_store(&self) -> Option<Arc<FileStore>> {
        match &*self.state.borrow() {
            TierState::Ready(store) => Some(Arc::clone(store)),
            TierState::Unopened | TierState::Opening | TierState::Unavailable => None,
        }
    }

    /// Moves to `Unavailable`; returns whether this call did the transition.
    fn degrade(&self) -> bool {
        self.state.send_if_modified(|state| match state {
            TierState::Unavailable => false,
            TierState::Unopened | TierState::Opening | TierState::Ready(_) => {
                *state = TierState::Unavailable;
                true
            }
        })
    }

    fn degrade_with_warning(&self, detail: &dyn std::fmt::Display) {
        if self.degrade() {
            tracing::warn!(
                path = %self.root.as_path().display(),
                reason = %detail,
                "disk cache unavailable, using memory only"
            );
        }
    }

    fn announce(&self) {
        self.announced.announce(self.root.as_path());
    }

    fn open_blocking(&self) -> Result<FileStore, DiskTierError> {
        FileStore::open(
            &self.root,
            #[cfg(test)]
            Arc::clone(&self.seams),
        )
    }
}

/// The disk tier of one target directory.
#[derive(Debug)]
pub(in crate::cache) struct DiskTier {
    shared: Arc<Shared>,
    reads: Arc<Semaphore>,
    writer: OnceLock<mpsc::Sender<Queued>>,
}

impl DiskTier {
    /// A tier rooted at `root`; performs no I/O.
    pub(super) fn new(root: CacheDir, announced: Arc<AnnouncedTargets>) -> Self {
        Self {
            shared: Arc::new(Shared {
                root,
                state: watch::Sender::new(TierState::Unopened),
                queued_bytes: AtomicUsize::new(0),
                stale: Mutex::default(),
                announced,
                #[cfg(test)]
                seams: Arc::default(),
            }),
            reads: Arc::new(Semaphore::new(READ_PERMITS)),
            writer: OnceLock::new(),
        }
    }

    /// Stops all disk use, including writes already queued.
    pub(super) fn close(&self) {
        self.shared.degrade();
    }

    /// Starts the one background open of this target.
    fn ensure_open(&self) {
        let started = self.shared.state.send_if_modified(|state| match state {
            TierState::Unopened => {
                *state = TierState::Opening;
                true
            }
            TierState::Opening | TierState::Ready(_) | TierState::Unavailable => false,
        });
        if !started {
            return;
        }
        let shared = Arc::clone(&self.shared);
        tokio::spawn(async move {
            let blocking = Arc::clone(&shared);
            match tokio::task::spawn_blocking(move || blocking.open_blocking()).await {
                Ok(Ok(store)) => {
                    shared.state.send_if_modified(|state| match state {
                        // A tier degraded or closed meanwhile never comes back.
                        TierState::Opening => {
                            *state = TierState::Ready(Arc::new(store));
                            true
                        }
                        TierState::Unopened | TierState::Ready(_) | TierState::Unavailable => false,
                    });
                }
                Ok(Err(error)) => shared.degrade_with_warning(&error),
                Err(error) => shared.degrade_with_warning(&error),
            }
        });
    }

    /// Reads the stored entry of `key`; every wait is bounded and every failure is a miss.
    pub(super) async fn read(&self, key: &PersistKey) -> Option<(PersistedEntry, ValidatedAt)> {
        if self.shared.stale().contains(key) {
            return None;
        }
        self.ensure_open();
        let mut state = self.shared.state.subscribe();
        let settled =
            state.wait_for(|state| matches!(state, TierState::Ready(_) | TierState::Unavailable));
        // A wait that times out is a miss and does not degrade the tier.
        tokio::time::timeout(READ_TIMEOUT, settled)
            .await
            .ok()?
            .ok()?;
        let store = self.shared.ready_store()?;
        let permit = tokio::time::timeout(READ_TIMEOUT, Arc::clone(&self.reads).acquire_owned())
            .await
            .ok()?
            .ok()?;
        let wanted = key.clone();
        let task = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            store.get(&wanted)
        });
        match tokio::time::timeout(READ_TIMEOUT, task).await {
            Ok(Ok(found)) => {
                if found.is_some() {
                    self.shared.announce();
                }
                found
            }
            Ok(Err(error)) => {
                tracing::debug!(%error, "disk cache read task failed");
                None
            }
            Err(_elapsed) => {
                self.shared.degrade_with_warning(&"a read timed out");
                None
            }
        }
    }

    /// Queues `op` without blocking; a dropped one marks its key as stale.
    pub(super) fn enqueue(&self, op: DiskOp) {
        self.ensure_open();
        let store_is_ready = match &*self.shared.state.borrow() {
            TierState::Ready(_) => true,
            TierState::Unopened | TierState::Opening => false,
            TierState::Unavailable => return,
        };
        if !store_is_ready {
            self.shared.stale().mark(op.key());
            return;
        }

        let (op, seq) = {
            let mut stale = self.shared.stale();
            let op = match op {
                // The file may hold an older body, so a restamp could bless it.
                DiskOp::Validated {
                    key,
                    entry,
                    validated_at,
                } if stale.contains(&key) => DiskOp::Put {
                    key,
                    entry,
                    validated_at,
                },
                op @ (DiskOp::Put { .. } | DiskOp::Validated { .. } | DiskOp::Remove { .. }) => op,
            };
            (op, stale.next())
        };

        let bytes = op.body_len();
        let queued = self.shared.queued_bytes.fetch_add(bytes, Ordering::SeqCst);
        let rejected = if queued.saturating_add(bytes) > QUEUE_BYTES {
            Some(op)
        } else {
            match self.writer().try_send(Queued::Op {
                op: Box::new(op),
                seq,
            }) {
                Ok(()) => None,
                Err(
                    mpsc::error::TrySendError::Full(item) | mpsc::error::TrySendError::Closed(item),
                ) => match item {
                    Queued::Op { op, .. } => Some(*op),
                    Queued::Flush(_) => None,
                },
            }
        };
        if let Some(op) = rejected {
            self.shared.queued_bytes.fetch_sub(bytes, Ordering::SeqCst);
            self.shared.stale().mark(op.key());
            tracing::debug!("disk cache write queue is full, dropping a write");
        }
    }

    /// Records that the disk copy of `key` is outdated and cannot be replaced.
    pub(super) fn supersede(&self, key: &PersistKey, validated_at: ValidatedAt) {
        self.shared.stale().mark(key);
        self.enqueue(DiskOp::Remove {
            key: key.clone(),
            validated_at,
        });
    }

    fn writer(&self) -> &mpsc::Sender<Queued> {
        self.writer.get_or_init(|| {
            let (sender, receiver) = mpsc::channel(QUEUE_OPS);
            tokio::spawn(write_loop(Arc::clone(&self.shared), receiver));
            sender
        })
    }

    /// Waits until everything queued before this call is applied.
    pub(super) async fn flush(&self, deadline: Duration) -> super::FlushOutcome {
        if matches!(&*self.shared.state.borrow(), TierState::Unavailable) {
            return super::FlushOutcome::Inactive;
        }
        let Some(writer) = self.writer.get() else {
            return super::FlushOutcome::Drained;
        };
        let (done, applied) = oneshot::channel();
        let drain = async {
            writer.send(Queued::Flush(done)).await.ok()?;
            applied.await.ok()
        };
        match tokio::time::timeout(deadline, drain).await {
            Ok(Some(())) => super::FlushOutcome::Drained,
            Ok(None) => super::FlushOutcome::Inactive,
            Err(_elapsed) => super::FlushOutcome::TimedOut,
        }
    }

    #[cfg(test)]
    pub(in crate::cache) fn seams(&self) -> &StoreSeams {
        &self.shared.seams
    }

    #[cfg(test)]
    pub(super) fn is_stale(&self, key: &PersistKey) -> bool {
        self.shared.stale().contains(key)
    }

    #[cfg(test)]
    pub(super) fn state(&self) -> TierState {
        self.shared.state.borrow().clone()
    }

    #[cfg(test)]
    pub(super) fn reads(&self) -> &Arc<Semaphore> {
        &self.reads
    }
}

/// How a failed write counts against the breaker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WriteFailure {
    Persistent,
    Transient,
}

impl WriteFailure {
    pub(super) fn of(error: &io::Error) -> Self {
        if is_unsupported(error) || is_device_not_configured(error) {
            return Self::Persistent;
        }
        match error.kind() {
            io::ErrorKind::StorageFull
            | io::ErrorKind::QuotaExceeded
            | io::ErrorKind::ReadOnlyFilesystem => Self::Persistent,
            _ => Self::Transient,
        }
    }
}

/// Apple's report for a write to a full SMB share (`ENXIO`), which std leaves uncategorized.
///
/// Trade-off: the same errno also means a vanished device, so an outage that outlasts the
/// failure budget turns the disk tier off for the session.
fn is_device_not_configured(error: &io::Error) -> bool {
    #[cfg(target_vendor = "apple")]
    const FULL_SHARE_ERRNO: Option<i32> = Some(libc::ENXIO);
    #[cfg(not(target_vendor = "apple"))]
    const FULL_SHARE_ERRNO: Option<i32> = None;
    FULL_SHARE_ERRNO.is_some() && error.raw_os_error() == FULL_SHARE_ERRNO
}

#[cfg(all(test, target_vendor = "apple"))]
#[test]
fn full_smb_share_enxio_is_a_persistent_write_failure() {
    let error = io::Error::from_raw_os_error(libc::ENXIO);

    assert_eq!(WriteFailure::of(&error), WriteFailure::Persistent);
}

enum ApplyError {
    Directory(DiskTierError),
    Write(io::Error),
}

fn apply(store: &FileStore, op: DiskOp, prune: bool) -> Result<Option<WriteResult>, ApplyError> {
    store.verify().map_err(ApplyError::Directory)?;
    if prune {
        prune_quietly(store);
    }
    match op {
        DiskOp::Put {
            key,
            entry,
            validated_at,
        } => store
            .put_if_newer(&key, &entry.seal(), validated_at)
            .map(Some),
        DiskOp::Validated {
            key,
            entry,
            validated_at,
        } => store
            .restamp_if_matches(&key, &entry.seal(), validated_at)
            .map(Some),
        DiskOp::Remove { key, validated_at } => {
            store.remove_if_not_newer(&key, validated_at).map(|()| None)
        }
    }
    .map_err(ApplyError::Write)
}

fn prune_quietly(store: &FileStore) {
    match store.prune(SystemTime::now()) {
        Ok(report) => tracing::debug!(
            scanned = report.scanned,
            removed = report.removed,
            failed = report.failed,
            "pruned the disk cache"
        ),
        Err(error) => tracing::debug!(%error, "cannot prune the disk cache"),
    }
}

/// Applies queued operations one at a time until the tier is dropped.
async fn write_loop(shared: Arc<Shared>, mut queue: mpsc::Receiver<Queued>) {
    let mut puts = 0u32;
    let mut failures = 0u32;
    while let Some(item) = queue.recv().await {
        let (op, seq) = match item {
            Queued::Flush(done) => {
                if done.send(()).is_err() {
                    tracing::debug!("flush waiter gave up");
                }
                continue;
            }
            Queued::Op { op, seq } => (op, seq),
        };
        shared
            .queued_bytes
            .fetch_sub(op.body_len(), Ordering::SeqCst);
        let Some(store) = shared.ready_store() else {
            continue;
        };
        let prune = puts.is_multiple_of(PRUNE_EVERY_PUTS);
        puts = puts.wrapping_add(1);
        let key = op.key().clone();
        let task = tokio::task::spawn_blocking(move || apply(&store, *op, prune));
        match task.await {
            Ok(Ok(result)) => {
                failures = 0;
                shared.stale().applied(&key, seq);
                if matches!(result, Some(WriteResult::Written | WriteResult::Restamped)) {
                    shared.announce();
                }
            }
            Ok(Err(ApplyError::Directory(error))) => {
                shared.degrade_with_warning(&error);
            }
            Ok(Err(ApplyError::Write(error))) => {
                tracing::debug!(%error, "disk cache write failed");
                shared.stale().mark(&key);
                if WriteFailure::of(&error) == WriteFailure::Persistent {
                    failures += 1;
                    if failures >= BREAKER_LIMIT {
                        shared.degrade_with_warning(&error);
                    }
                }
            }
            Err(error) => tracing::debug!(%error, "disk cache write task failed"),
        }
    }
}
