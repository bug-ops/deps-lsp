//! Test-only attribution of probes to the test that made them.

use std::cell::RefCell;
use std::marker::PhantomData;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Debug, Default)]
struct Tally {
    stats: AtomicUsize,
    reads: AtomicUsize,
    listings: AtomicUsize,
}

thread_local! {
    static ATTACHED: RefCell<Option<Arc<Tally>>> = const { RefCell::new(None) };
}

/// How many probes a [`ProbeHandle`] has seen.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProbeCounts {
    /// Metadata probes.
    pub stats: usize,
    /// Content reads.
    pub reads: usize,
    /// Directory listings.
    pub listings: usize,
}

/// A private tally of the probes made on the threads it is attached to.
///
/// Clones share one tally, so a handle can be moved into a runtime's thread-start hook.
///
/// # Examples
///
/// ```
/// use deps_core::fs_probe::{self, ProbeHandle};
///
/// let handle = ProbeHandle::default();
/// let attachment = handle.attach();
/// fs_probe::exists(std::path::Path::new("."));
/// drop(attachment);
/// fs_probe::exists(std::path::Path::new("."));
/// assert_eq!(handle.counts().stats, 1);
/// ```
#[derive(Debug, Clone, Default)]
pub struct ProbeHandle(Arc<Tally>);

impl ProbeHandle {
    /// Counts the current thread's probes here until the returned value is dropped.
    #[must_use = "dropping the attachment immediately stops the counting"]
    pub fn attach(&self) -> ProbeAttachment {
        let previous = ATTACHED.with(|slot| slot.replace(Some(Arc::clone(&self.0))));
        ProbeAttachment {
            previous,
            thread_bound: PhantomData,
        }
    }

    /// The probes seen so far.
    #[must_use]
    pub fn counts(&self) -> ProbeCounts {
        ProbeCounts {
            stats: self.0.stats.load(Ordering::SeqCst),
            reads: self.0.reads.load(Ordering::SeqCst),
            listings: self.0.listings.load(Ordering::SeqCst),
        }
    }
}

/// Restores the thread's previous [`ProbeHandle`] on drop.
#[derive(Debug)]
pub struct ProbeAttachment {
    previous: Option<Arc<Tally>>,
    // Not `Send`: it restores the attaching thread's slot.
    thread_bound: PhantomData<*const ()>,
}

impl Drop for ProbeAttachment {
    fn drop(&mut self) {
        ATTACHED.with(|slot| slot.replace(self.previous.take()));
    }
}

/// Runs `op` and returns the probes it made on the current thread.
///
/// Work `op` hands to another thread is not counted; use
/// [`crate::test_util::block_on_probed`] for async code.
///
/// # Examples
///
/// ```
/// use deps_core::fs_probe::{self, measure};
///
/// let (found, probes) = measure(|| fs_probe::exists(std::path::Path::new(".")));
/// assert!(found);
/// assert_eq!((probes.stats, probes.reads), (1, 0));
/// ```
pub fn measure<R>(op: impl FnOnce() -> R) -> (R, ProbeCounts) {
    let handle = ProbeHandle::default();
    let attachment = handle.attach();
    let result = op();
    drop(attachment);
    (result, handle.counts())
}

fn record(counter: impl FnOnce(&Tally) -> &AtomicUsize) {
    ATTACHED.with_borrow(|slot| {
        if let Some(tally) = slot {
            counter(tally).fetch_add(1, Ordering::SeqCst);
        }
    });
}

pub(super) fn record_stat() {
    record(|tally| &tally.stats);
}

pub(super) fn record_read() {
    record(|tally| &tally.reads);
}

pub(super) fn record_listing() {
    record(|tally| &tally.listings);
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::fs_probe::exists;

    #[test]
    fn probes_of_other_threads_are_not_counted() {
        let ((), probes) = measure(|| {
            std::thread::spawn(|| exists(Path::new(".")))
                .join()
                .unwrap();
        });

        assert_eq!(probes, ProbeCounts::default());
    }

    #[test]
    fn nested_measurement_restores_the_outer_one() {
        let ((), outer) = measure(|| {
            let (_, inner) = measure(|| exists(Path::new(".")));
            assert_eq!(inner.stats, 1);
            assert!(exists(Path::new(".")));
        });

        assert_eq!(outer.stats, 1);
    }

    #[test]
    fn probed_runtime_counts_blocking_pool_work() {
        let stats = crate::test_util::block_on_probed(|probes| async move {
            tokio::task::spawn_blocking(|| exists(Path::new(".")))
                .await
                .unwrap();
            probes.counts().stats
        });

        assert_eq!(stats, 1);
    }
}
