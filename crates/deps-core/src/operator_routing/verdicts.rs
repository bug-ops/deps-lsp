//! What each index made of each login lately, so that a login it refuses is not sent for every
//! package, while a page it may not read costs only that page (#2666).

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::Notify;
use tokio::time::Instant;

use super::login::IndexLogin;
use crate::secret::Redacted;

/// How long a refused page is not asked again, and how long a pause lasts.
const REFUSAL_MEMORY: Duration = Duration::from_mins(5);

/// Pages refused within [`REFUSAL_MEMORY`] that pause a login, and so also the most requests
/// that carry it before its first answer.
const PAGES_TO_PAUSE: usize = 3;

/// What an answer says about the login it was asked with.
#[derive(Debug, Clone, Copy)]
pub(super) enum Heard {
    /// `401`.
    Refusal,
    /// Any other HTTP answer but a `5xx`.
    Acceptance,
    /// A `5xx`, or no answer at all.
    Nothing,
}

/// What became of a request with a login.
#[derive(Debug)]
pub(super) enum Delivery<T> {
    /// Not sent: the page, or the login, was refused lately.
    Withheld,
    Answered(T),
    /// The answer that paused the login for the whole index.
    Paused(T),
}

#[derive(Debug, Clone, Copy, Default)]
enum Phase {
    /// No answer yet.
    #[default]
    Unproven,
    Proven,
    /// After `until` one request goes out alone.
    Paused {
        until: Instant,
    },
    /// That one request is out.
    Probing,
}

#[derive(Debug, Clone, Copy)]
enum Turn {
    Ordinary,
    Probe,
}

enum Admission {
    Withhold,
    Wait,
    Send(Turn),
}

#[derive(Default)]
struct Record {
    phase: Phase,
    /// Each refused page and until when.
    refused: HashMap<String, Instant>,
    in_flight: usize,
}

impl Record {
    fn forget_old(&mut self, now: Instant) {
        self.refused.retain(|_, until| now < *until);
    }

    fn admit(&mut self, page: &str, now: Instant) -> Admission {
        self.forget_old(now);
        if self.refused.contains_key(page) {
            return Admission::Withhold;
        }
        let turn = match self.phase {
            Phase::Paused { until } if now < until => return Admission::Withhold,
            Phase::Paused { .. } => {
                self.phase = Phase::Probing;
                Turn::Probe
            }
            Phase::Probing => return Admission::Wait,
            Phase::Unproven if self.refused.len() + self.in_flight >= PAGES_TO_PAUSE => {
                return Admission::Wait;
            }
            Phase::Unproven | Phase::Proven => Turn::Ordinary,
        };
        self.in_flight += 1;
        Admission::Send(turn)
    }

    /// Takes in the answer for `page`; `true` when it paused the login.
    fn release(&mut self, turn: Turn, page: &str, heard: Heard, now: Instant) -> bool {
        self.in_flight -= 1;
        self.forget_old(now);
        match (heard, turn) {
            (Heard::Refusal, _) => {
                self.refused.insert(page.to_owned(), now + REFUSAL_MEMORY);
                let pauses = match (turn, self.phase) {
                    (Turn::Probe, _) => true,
                    (Turn::Ordinary, Phase::Unproven | Phase::Proven) => {
                        self.refused.len() >= PAGES_TO_PAUSE
                    }
                    (Turn::Ordinary, Phase::Paused { .. } | Phase::Probing) => false,
                };
                if pauses {
                    self.phase = Phase::Paused {
                        until: now + REFUSAL_MEMORY,
                    };
                }
                return pauses;
            }
            (Heard::Acceptance, Turn::Probe) => {
                self.refused.clear();
                self.phase = Phase::Proven;
            }
            // An index may serve some pages to anyone, so this ends neither a pause nor a count.
            (Heard::Acceptance, Turn::Ordinary) => {
                if matches!(self.phase, Phase::Unproven) {
                    self.phase = Phase::Proven;
                }
            }
            (Heard::Nothing, Turn::Probe) => self.phase = Phase::Paused { until: now },
            (Heard::Nothing, Turn::Ordinary) => {}
        }
        false
    }
}

#[derive(Default)]
struct Gate {
    record: Mutex<Record>,
    changed: Notify,
}

impl Gate {
    fn record(&self) -> MutexGuard<'_, Record> {
        self.record.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits until a request for `page` may be made, `None` when none is to be made.
    async fn turn<'a>(&'a self, page: &'a str) -> Option<Slot<'a>> {
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            // Registered before the record is read, so that no release is missed.
            changed.as_mut().enable();
            let admission = self.record().admit(page, Instant::now());
            match admission {
                Admission::Withhold => return None,
                Admission::Wait => changed.await,
                Admission::Send(turn) => {
                    return Some(Slot {
                        gate: self,
                        page,
                        turn: Some(turn),
                    });
                }
            }
        }
    }
}

/// A request under way. Dropped without an answer, it frees its place.
struct Slot<'a> {
    gate: &'a Gate,
    page: &'a str,
    turn: Option<Turn>,
}

impl Slot<'_> {
    fn release(&mut self, heard: Heard) -> bool {
        let Some(turn) = self.turn.take() else {
            return false;
        };
        let paused = self
            .gate
            .record()
            .release(turn, self.page, heard, Instant::now());
        self.gate.changed.notify_waiters();
        paused
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.release(Heard::Nothing);
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct Attempt {
    index: String,
    login: Redacted,
}

#[derive(Default)]
pub(super) struct LoginVerdicts {
    gates: Mutex<HashMap<Attempt, Arc<Gate>>>,
}

/// The keys hold index URLs and logins, so only their number is shown.
impl std::fmt::Debug for LoginVerdicts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let gates = self.gates.lock().unwrap_or_else(PoisonError::into_inner);
        f.debug_struct("LoginVerdicts")
            .field("logins", &gates.len())
            .finish()
    }
}

impl LoginVerdicts {
    fn gate(&self, index: &str, login: &IndexLogin) -> Arc<Gate> {
        let attempt = Attempt {
            index: index.to_owned(),
            login: login.digest_input(),
        };
        let mut gates = self.gates.lock().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(gates.entry(attempt).or_default())
    }

    /// Runs `send`, which asks `index` for `page` with `login`, unless that page or the login
    /// was refused lately. `heard` says what an answer tells about the login.
    pub(super) async fn send<T>(
        &self,
        index: &str,
        page: &str,
        login: &IndexLogin,
        heard: impl FnOnce(&T) -> Heard,
        send: impl Future<Output = T>,
    ) -> Delivery<T> {
        let gate = self.gate(index, login);
        let Some(mut slot) = gate.turn(page).await else {
            return Delivery::Withheld;
        };
        let answer = send.await;
        if slot.release(heard(&answer)) {
            Delivery::Paused(answer)
        } else {
            Delivery::Answered(answer)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;
    use std::sync::atomic::{AtomicU32, Ordering};

    use futures::future::join_all;

    use super::*;

    const ROUND_TRIP: Duration = Duration::from_secs(3);

    fn login() -> IndexLogin {
        IndexLogin::new(
            Redacted::new("u".to_owned()),
            Some(Redacted::new("p".to_owned())),
        )
    }

    /// An index answering every page after [`ROUND_TRIP`], counting what it was sent.
    #[derive(Default)]
    struct Index {
        verdicts: LoginVerdicts,
        sent: AtomicU32,
    }

    impl Index {
        async fn ask(&self, page: &str, answer: Heard) -> Delivery<Heard> {
            self.verdicts
                .send(
                    "https://mirror/simple",
                    page,
                    &login(),
                    |heard| *heard,
                    async {
                        self.sent.fetch_add(1, Ordering::Relaxed);
                        tokio::time::sleep(ROUND_TRIP).await;
                        answer
                    },
                )
                .await
        }

        /// Asks for `pages` at once; the ones `refused` names are refused. Returns how many
        /// were read.
        async fn burst(&self, pages: u32, refused: impl Fn(u32) -> bool) -> u32 {
            let asked = (0..pages).map(|page| {
                let answer = if refused(page) {
                    Heard::Refusal
                } else {
                    Heard::Acceptance
                };
                async move { self.ask(&page.to_string(), answer).await }
            });
            join_all(asked)
                .await
                .iter()
                .map(|delivery| {
                    u32::from(matches!(delivery, Delivery::Answered(Heard::Acceptance)))
                })
                .sum()
        }

        fn sent(&self) -> u32 {
            self.sent.load(Ordering::Relaxed)
        }
    }

    #[tokio::test(start_paused = true)]
    async fn one_or_two_forbidden_pages_lose_no_other_page() {
        for forbidden in [&[0][..], &[20], &[39], &[0, 1], &[0, 39]] {
            let index = Index::default();
            let start = Instant::now();

            let read = index.burst(40, |page| forbidden.contains(&page)).await;

            let refused = u32::try_from(forbidden.len()).unwrap();
            assert_eq!(read, 40 - refused, "{forbidden:?}");
            assert_eq!(index.sent(), 40, "{forbidden:?}");
            assert_eq!(
                start.elapsed(),
                ROUND_TRIP * 2,
                "three at once, then the rest"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_wrong_login_is_sent_three_times_for_any_number_of_packages() {
        let index = Index::default();

        assert_eq!(index.burst(40, |_| true).await, 0);
        assert_eq!(index.sent(), 3);
        assert_eq!(index.burst(40, |_| true).await, 0);
        assert_eq!(index.sent(), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn the_first_three_lookups_do_not_wait_for_each_other() {
        let index = Index::default();
        let start = Instant::now();

        assert_eq!(index.burst(3, |_| false).await, 3);
        assert_eq!(start.elapsed(), ROUND_TRIP);
    }

    #[tokio::test(start_paused = true)]
    async fn a_forbidden_page_is_asked_once_and_pauses_nothing() {
        let index = Index::default();

        for _ in 0..10 {
            index.ask("forbidden", Heard::Refusal).await;
        }
        assert_eq!(index.sent(), 1);
        assert_eq!(index.burst(5, |_| false).await, 5);
    }

    #[tokio::test(start_paused = true)]
    async fn three_refused_pages_pause_the_login_whatever_else_is_read() {
        let index = Index::default();
        index.ask("open", Heard::Acceptance).await;
        index.ask("a", Heard::Refusal).await;
        index.ask("b", Heard::Refusal).await;
        index.ask("open", Heard::Acceptance).await;

        let third = index.ask("c", Heard::Refusal).await;

        assert_matches!(third, Delivery::Paused(Heard::Refusal));
        let next = index.ask("d", Heard::Acceptance).await;
        assert_matches!(next, Delivery::Withheld);
    }

    #[tokio::test(start_paused = true)]
    async fn after_a_pause_one_request_goes_out_alone() {
        let index = Index::default();
        index.burst(3, |_| true).await;

        tokio::time::advance(REFUSAL_MEMORY).await;
        assert_eq!(index.burst(10, |_| true).await, 0);
        assert_eq!(index.sent(), 4, "the probe was refused");

        tokio::time::advance(REFUSAL_MEMORY).await;
        let (probe, waiting) = tokio::join!(
            index.ask("x", Heard::Nothing),
            index.ask("y", Heard::Acceptance),
        );
        assert_matches!(probe, Delivery::Answered(Heard::Nothing));
        assert_matches!(waiting, Delivery::Answered(Heard::Acceptance));
        assert_eq!(index.burst(10, |_| false).await, 10);
    }

    #[tokio::test(start_paused = true)]
    async fn a_dropped_lookup_frees_its_place() {
        let index = Index::default();
        let dropped = join_all(["a", "b", "c"].map(|page| index.ask(page, Heard::Acceptance)));
        assert!(tokio::time::timeout(ROUND_TRIP / 2, dropped).await.is_err());

        let next = tokio::time::timeout(ROUND_TRIP, index.ask("d", Heard::Acceptance)).await;

        assert_matches!(next, Ok(Delivery::Answered(Heard::Acceptance)));
    }
}
