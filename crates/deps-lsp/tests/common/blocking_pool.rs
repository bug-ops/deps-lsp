//! Makes the pending state of an offloaded parse or probe a guarantee instead of a race: the
//! work runs in `spawn_blocking` and can finish before the first poll of its handle, so a test
//! that polls once and asserts `Poll::Pending` holds the only blocking thread across that poll.

use std::future::Future;
use std::sync::mpsc;

/// Runs `test` on a current-thread runtime with a single blocking thread, so
/// [`hold_blocking_pool`] stalls every task offloaded after it.
#[expect(clippy::expect_used, reason = "test helper")]
pub(crate) fn run_with_one_blocking_thread(test: impl Future<Output = ()>) {
    tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .expect("tokio runtime")
        .block_on(test);
}

/// Occupies the blocking thread until the returned sender is dropped.
///
/// Drop it right after the poll that must see `Pending`: an unpolled future cannot commit, and
/// the rest of the test needs the pool.
pub(crate) fn hold_blocking_pool() -> mpsc::Sender<()> {
    let (release, held) = mpsc::channel::<()>();
    drop(tokio::task::spawn_blocking(move || held.recv()));
    release
}
