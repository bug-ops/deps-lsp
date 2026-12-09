//! The coalescing window every [`RefreshEvents`] listener gathers its events through (#2478).

use std::time::Duration;

use deps_core::{RefreshEvent, RefreshEvents};
use tokio::sync::broadcast::error::RecvError;

/// What a listener accumulates over one window.
pub(super) trait Batch {
    /// Folds one event in; an event the listener does not care about leaves the batch as is.
    fn add(&mut self, event: RefreshEvent);

    /// Events were dropped, so everything must be assumed affected.
    fn lagged(&mut self);

    /// Whether nothing the listener cares about has arrived; an empty batch opens no window.
    fn is_empty(&self) -> bool;
}

/// Whether the channel can deliver another window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Channel {
    Open,
    Closed,
}

/// Waits for the first relevant event, then gathers everything arriving within `window` of it.
///
/// Returns `None` when the channel closed with nothing to handle, and the gathered batch
/// together with [`Channel::Closed`] when it closed inside a window.
pub(super) async fn next_window<B: Batch>(
    events: &mut RefreshEvents,
    window: Duration,
    empty: impl FnOnce() -> B,
) -> Option<(B, Channel)> {
    let mut batch = empty();
    while batch.is_empty() {
        match events.recv().await {
            Ok(event) => batch.add(event),
            Err(RecvError::Lagged(_)) => batch.lagged(),
            Err(RecvError::Closed) => return None,
        }
    }
    let deadline = tokio::time::Instant::now() + window;
    loop {
        match tokio::time::timeout_at(deadline, events.recv()).await {
            Err(_elapsed) => return Some((batch, Channel::Open)),
            Ok(Ok(event)) => batch.add(event),
            Ok(Err(RecvError::Lagged(_))) => batch.lagged(),
            Ok(Err(RecvError::Closed)) => return Some((batch, Channel::Closed)),
        }
    }
}

#[cfg(test)]
mod tests {
    use deps_core::NormalizedName;
    use tokio::sync::broadcast;

    use super::*;

    const WINDOW: Duration = Duration::from_millis(250);

    #[derive(Default)]
    struct Tags {
        seen: usize,
        lagged: bool,
    }

    impl Batch for Tags {
        fn add(&mut self, event: RefreshEvent) {
            if matches!(event, RefreshEvent::TagIndex(_)) {
                self.seen += 1;
            }
        }

        fn lagged(&mut self) {
            self.lagged = true;
        }

        fn is_empty(&self) -> bool {
            self.seen == 0 && !self.lagged
        }
    }

    fn name() -> NormalizedName {
        NormalizedName::for_test("o/r")
    }

    #[tokio::test(start_paused = true)]
    async fn irrelevant_events_open_no_window_and_a_close_inside_one_keeps_the_batch() {
        let (sender, mut events) = broadcast::channel(8);
        sender.send(RefreshEvent::ProbeEvidence(name())).unwrap();
        sender.send(RefreshEvent::TagIndex(name())).unwrap();
        sender.send(RefreshEvent::TagIndex(name())).unwrap();
        drop(sender);

        let (batch, channel) = next_window(&mut events, WINDOW, Tags::default)
            .await
            .unwrap();
        assert_eq!((batch.seen, channel), (2, Channel::Closed));
        assert!(
            next_window(&mut events, WINDOW, Tags::default)
                .await
                .is_none()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_lagged_receiver_is_reported_to_the_batch() {
        let (sender, mut events) = broadcast::channel(1);
        sender.send(RefreshEvent::TagIndex(name())).unwrap();
        sender.send(RefreshEvent::TagIndex(name())).unwrap();

        let (batch, channel) = next_window(&mut events, WINDOW, Tags::default)
            .await
            .unwrap();
        assert!(batch.lagged);
        assert_eq!(channel, Channel::Open);
    }
}
