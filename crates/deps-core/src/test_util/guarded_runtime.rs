//! Runs an async test body on a runtime that is dropped while the `fs_probe` snapshot guard is
//! still held, so detached `spawn_blocking`/background tasks cannot bump the global counters
//! while another guarded test measures them (#2339).

use std::future::Future;

use crate::fs_probe::snapshot_guard;

/// Runs `test` to completion on a current-thread runtime, holding
/// [`snapshot_guard`] for the runtime's whole lifetime.
///
/// Unlike `#[tokio::test]` + `snapshot_guard_async().await`, the guard is acquired before the
/// runtime exists and released after it is dropped. Tasks spawned by the test that outlive its
/// body only finish at runtime drop, so they stay inside the guarded section.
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
/// use deps_core::test_util::block_on_guarded;
///
/// let answer = block_on_guarded(async { 40 + 2 });
/// assert_eq!(answer, 42);
/// ```
pub fn block_on_guarded<F: Future>(test: F) -> F::Output {
    block_on_guarded_with(&mut tokio::runtime::Builder::new_current_thread(), test)
}

/// Like [`block_on_guarded`], but on a runtime configured by `builder` (multi-thread flavor,
/// paused clock, ...). `enable_all` is applied to `builder` before it is built.
///
/// # Panics
///
/// Panics if the runtime cannot be built, or if called from inside an async execution context.
///
/// # Examples
///
/// ```
/// use deps_core::test_util::block_on_guarded_with;
///
/// let answer = block_on_guarded_with(
///     tokio::runtime::Builder::new_multi_thread().worker_threads(2),
///     async { tokio::spawn(async { 7 }).await.unwrap() },
/// );
/// assert_eq!(answer, 7);
/// ```
pub fn block_on_guarded_with<F: Future>(
    builder: &mut tokio::runtime::Builder,
    test: F,
) -> F::Output {
    let _guard = snapshot_guard();
    let runtime = builder.enable_all().build().expect("tokio runtime");
    runtime.block_on(test)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;
    use crate::fs_probe::snapshot_lock_is_held;

    struct HeldAtDrop(Arc<AtomicBool>);

    impl Drop for HeldAtDrop {
        fn drop(&mut self) {
            self.0.store(snapshot_lock_is_held(), Ordering::SeqCst);
        }
    }

    // A task still alive when the body returns is only dropped at runtime shutdown; if the guard
    // were released with the body, the lock would be free at that point (barring a coincidental
    // holder, which can only make this pass, never fail).
    #[test]
    fn guard_is_still_held_while_the_runtime_shuts_down() {
        let held_at_drop = Arc::new(AtomicBool::new(false));
        let probe = HeldAtDrop(Arc::clone(&held_at_drop));

        block_on_guarded(async move {
            tokio::spawn(async move {
                let _probe = probe;
                std::future::pending::<()>().await;
            });
        });

        assert!(held_at_drop.load(Ordering::SeqCst));
    }
}
