//! Deadlock-free construction of fixtures that hold pooled `mockito` servers (#2418).
//!
//! `mockito`'s pool is bounded (20 servers on macOS), so tests that hold some servers while
//! waiting for more can block each other forever when they share one process.

use tokio::sync::Mutex;

static GATE: Mutex<()> = Mutex::const_new(());

/// Builds every fixture of one test while no other test is acquiring servers.
///
/// Call it at most once per test: a test that waits for servers while already holding some
/// reintroduces the deadlock.
pub(crate) async fn build_together<I, T, const N: usize>(
    inputs: [I; N],
    build: impl AsyncFn(I) -> T,
) -> [T; N] {
    let _gate = GATE.lock().await;
    let mut built = Vec::with_capacity(N);
    for input in inputs {
        built.push(build(input).await);
    }
    built.try_into().ok().expect("one fixture per input")
}
