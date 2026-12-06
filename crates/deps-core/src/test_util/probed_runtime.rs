//! A runtime whose every thread counts its probes into one test-owned handle.

use std::future::Future;

use crate::fs_probe::ProbeHandle;

/// Runs `test` on a current-thread runtime, counting the probes of that thread and of its
/// blocking pool in the [`ProbeHandle`] passed to `test`.
///
/// Use from a plain `#[test] fn`; it must not be called from an async context.
///
/// # Panics
///
/// Panics if the runtime cannot be built, or if called from inside an async execution context.
///
/// # Examples
///
/// ```
/// use deps_core::test_util::block_on_probed;
///
/// let reads = block_on_probed(|probes| async move { probes.counts().reads });
/// assert_eq!(reads, 0);
/// ```
pub fn block_on_probed<F: Future>(test: impl FnOnce(ProbeHandle) -> F) -> F::Output {
    let probes = ProbeHandle::default();
    let _attachment = probes.attach();
    let pool_probes = probes.clone();
    let runtime = tokio::runtime::Builder::new_current_thread()
        // Pool threads live as long as the runtime, so their attachment is never restored.
        .on_thread_start(move || std::mem::forget(pool_probes.attach()))
        .enable_all()
        .build()
        .expect("tokio runtime");
    runtime.block_on(test(probes))
}
