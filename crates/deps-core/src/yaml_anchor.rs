//! Shared bounded scalar-anchor value table and container-anchor recorder for `yaml-rust2` `MarkedEventReceiver`-based
//! parsers (`deps-dart`, `deps-gitlab-ci`).
//!
//! Each receiver builds an `anchor id -> scalar text` map during its single event-stream
//! pass so a later `Event::Alias` can resolve back to the anchor's text.
//!
//! # What is generic vs. what stays per-crate
//!
//! [`ScalarAnchorTable`] owns exactly the table mechanics duplicated across both crates before
//! this module existed: `yaml-rust2`'s anchor-id-`0` sentinel (no anchor), the optional
//! char-length/entry-count bounds ([`AnchorLimits`]), and the `HashMap<usize, (String, M)>`
//! store itself. Alias-resolution *policy* — which frame role a table hit resolves into,
//! key-position vs. value-position handling, what a table miss means for the caller — stays in
//! each crate's own receiver, threaded through the table's generic `meta: M` the same way
//! [`crate::yaml_walk::FrameStack`] threads a `payload: P`.
//!
//! # Examples
//!
//! ```
//! use deps_core::yaml_anchor::{AnchorLimits, ScalarAnchorTable};
//!
//! let mut table: ScalarAnchorTable = ScalarAnchorTable::new(AnchorLimits::UNBOUNDED);
//! table.record(1, "v1.2.3", ());
//! assert_eq!(table.get(1), Some(("v1.2.3", &())));
//! assert_eq!(table.get(2), None);
//! ```

use std::collections::HashMap;
use std::ops::Range;

use yaml_rust2::parser::Event;
use yaml_rust2::scanner::Marker;

use crate::yaml_walk::FrameKind;

/// Longest anchored scalar, in characters, [`AnchorLimits::DOCUMENT`] records.
pub const MAX_ANCHOR_VALUE_CHARS: usize = 512;
/// Most scalar anchors [`AnchorLimits::DOCUMENT`] records.
pub const MAX_ANCHOR_TABLE_ENTRIES: usize = 256;
/// Most events kept for replay while any anchored container is open.
pub const MAX_RECORDED_EVENTS: usize = 20_000;
/// Most anchored containers recorded; an empty one costs no event, so events alone do not
/// bound it.
pub const MAX_CONTAINER_ANCHOR_ENTRIES: usize = 256;
/// Most events replayed per stream, across all aliases.
pub const MAX_REPLAYED_EVENTS: usize = 20_000;

/// Deepest replay-inside-replay a receiver may enter.
pub const MAX_REPLAY_DEPTH: usize = 32;

/// Bounds on how much a [`ScalarAnchorTable`] will record, to cap memory use against a
/// pathological or malicious document — `None` skips the corresponding check entirely.
///
/// Fields are private; [`AnchorLimits::UNBOUNDED`] and [`AnchorLimits::bounded`] are the only
/// way to construct one, so a value never drifts out of one of those two shapes after
/// construction.
///
/// # Examples
///
/// ```
/// use deps_core::yaml_anchor::AnchorLimits;
///
/// assert_ne!(AnchorLimits::bounded(512, 256), AnchorLimits::UNBOUNDED);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnchorLimits {
    /// Maximum character count (`str::chars().count()`) of one anchored scalar's text that
    /// will be recorded. `None` skips the check entirely, so an unbounded table pays no
    /// per-anchored-scalar `chars()` walk.
    max_value_chars: Option<usize>,
    /// Maximum number of distinct anchor ids the table will hold. `None` skips the check.
    max_entries: Option<usize>,
}

impl AnchorLimits {
    /// The bounds manifest parsers use: far above any real manifest, far below a flood.
    pub const DOCUMENT: Self = Self::bounded(MAX_ANCHOR_VALUE_CHARS, MAX_ANCHOR_TABLE_ENTRIES);

    /// No bounds at all — every anchored scalar is recorded regardless of length or table
    /// size. Still implicitly bounded upstream by a document-wide expansion-size gate (e.g.
    /// `deps_core::check_yaml_expansion`), so an unbounded table remains safe.
    pub const UNBOUNDED: Self = Self {
        max_value_chars: None,
        max_entries: None,
    };

    /// Bounds the table to at most `max_entries` distinct anchor ids, each with recorded text
    /// no longer than `max_value_chars` characters.
    #[must_use]
    pub const fn bounded(max_value_chars: usize, max_entries: usize) -> Self {
        Self {
            max_value_chars: Some(max_value_chars),
            max_entries: Some(max_entries),
        }
    }
}

/// A bounded `anchor id -> (scalar text, per-crate metadata)` table, built during one
/// `yaml-rust2` event-stream pass and looked up on a later `Event::Alias`.
///
/// `M` carries whatever a driving crate's own alias-resolution policy needs alongside the
/// text (e.g. `deps-dart` keeps the scalar's style/tag to re-check null-ness at the alias
/// site) — defaults to `()` when nothing beyond the text itself is needed.
///
/// # Examples
///
/// ```
/// use deps_core::yaml_anchor::{AnchorLimits, ScalarAnchorTable};
///
/// let mut table: ScalarAnchorTable<u8> = ScalarAnchorTable::new(AnchorLimits::bounded(32, 2));
/// table.record(1, "short", 7);
/// table.record(1, "overwritten", 9); // overwriting an existing id is always allowed
/// assert_eq!(table.get(1), Some(("overwritten", &9)));
/// ```
#[derive(Debug)]
pub struct ScalarAnchorTable<M = ()> {
    entries: HashMap<usize, (String, M)>,
    limits: AnchorLimits,
}

impl<M> ScalarAnchorTable<M> {
    /// Creates an empty table bounded by `limits`.
    #[must_use]
    pub fn new(limits: AnchorLimits) -> Self {
        Self {
            entries: HashMap::new(),
            limits,
        }
    }

    /// Records `anchor_id`'s scalar `text` and `meta`, unless `anchor_id` is `0`
    /// (`yaml-rust2`'s "no anchor" sentinel — anchor ids otherwise start at 1).
    ///
    /// Also a no-op if `text` exceeds the limits' `max_value_chars`, or the table is already
    /// at the limits' `max_entries` and `anchor_id` is not already present.
    /// Recording an id already in the table always overwrites it, even at capacity — in
    /// practice unreachable for ids sourced from `yaml-rust2`, which assigns them
    /// monotonically and never reuses one within a document, but preserved (and tested) for
    /// exact behavior parity with the pre-extraction per-crate implementations.
    ///
    /// `meta` is evaluated eagerly by the caller before this call, like any other argument —
    /// a caller that only wants the cost paid for an actually-anchored scalar (`anchor_id !=
    /// 0`) should guard the call at its own call site rather than rely on this method to skip
    /// constructing `meta`.
    pub fn record(&mut self, anchor_id: usize, text: &str, meta: M) {
        if anchor_id == 0 {
            return;
        }
        if let Some(max_chars) = self.limits.max_value_chars
            && text.chars().take(max_chars.saturating_add(1)).count() > max_chars
        {
            return;
        }
        if let Some(max_entries) = self.limits.max_entries
            && self.entries.len() >= max_entries
            && !self.entries.contains_key(&anchor_id)
        {
            return;
        }
        self.entries.insert(anchor_id, (text.to_string(), meta));
    }

    /// Looks up `anchor_id`'s recorded text and metadata, if it was recorded.
    #[must_use]
    pub fn get(&self, anchor_id: usize) -> Option<(&str, &M)> {
        self.entries
            .get(&anchor_id)
            .map(|(text, meta)| (text.as_str(), meta))
    }
}

/// Which anchored containers a [`ContainerAnchorRecorder`] keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordedContainers {
    /// Mappings only.
    Mappings,
    /// Mappings and sequences.
    All,
}

struct RecordingFrame {
    anchor_id: usize,
    kind: FrameKind,
    /// Containers opened and not yet closed inside this one.
    depth: usize,
    /// Index in the event log of the first event inside this container.
    start: usize,
}

/// Records the events of anchored containers during the live pass so an alias can replay them,
/// with the resource bounds every such parser needs.
///
/// Each event is stored once however many anchors are open. When the log would exceed its
/// bound, recording stops for the rest of the stream; containers finished before stay
/// replayable. Replay is bounded by a per-stream budget ([`Self::spend`]).
///
/// # Examples
///
/// ```
/// use deps_core::yaml_anchor::{ContainerAnchorRecorder, RecordedContainers};
/// use deps_core::yaml_walk::FrameKind;
/// use yaml_rust2::parser::{Event, MarkedEventReceiver, Parser};
/// use yaml_rust2::scanner::Marker;
///
/// struct Receiver(ContainerAnchorRecorder);
/// impl MarkedEventReceiver for Receiver {
///     fn on_event(&mut self, event: Event, marker: Marker) {
///         self.0.observe(&event, marker);
///     }
/// }
///
/// let mut receiver = Receiver(ContainerAnchorRecorder::new(RecordedContainers::All));
/// Parser::new_from_str("a: &x {k: v}\n").load(&mut receiver, false).unwrap();
/// let (kind, events) = receiver.0.replay(1).unwrap();
/// assert_eq!(kind, FrameKind::Mapping);
/// assert_eq!(events.len(), 2);
/// ```
pub struct ContainerAnchorRecorder {
    containers: RecordedContainers,
    event_log: Vec<(Event, Marker)>,
    anchors: HashMap<usize, (FrameKind, Range<usize>)>,
    recording: Vec<RecordingFrame>,
    recording_disabled: bool,
    replay_budget: usize,
    replay_disabled: bool,
}

impl ContainerAnchorRecorder {
    /// A recorder keeping `containers`.
    #[must_use]
    pub fn new(containers: RecordedContainers) -> Self {
        Self {
            containers,
            event_log: Vec::new(),
            anchors: HashMap::new(),
            recording: Vec::new(),
            recording_disabled: false,
            replay_budget: MAX_REPLAYED_EVENTS,
            replay_disabled: false,
        }
    }

    /// Takes one event of the live pass; never call it for a replayed event.
    pub fn observe(&mut self, event: &Event, marker: Marker) {
        self.log(event, marker);
        let opened = match event {
            Event::MappingStart(id, _) => Some((*id, FrameKind::Mapping)),
            Event::SequenceStart(id, _) if self.containers == RecordedContainers::All => {
                Some((*id, FrameKind::Sequence))
            }
            _ => None,
        };
        if let Some((anchor_id, kind)) = opened
            && anchor_id != 0
            && !self.recording_disabled
        {
            self.recording.push(RecordingFrame {
                anchor_id,
                kind,
                depth: 0,
                start: self.event_log.len(),
            });
        }
    }

    fn log(&mut self, event: &Event, marker: Marker) {
        let is_start = matches!(event, Event::MappingStart(..) | Event::SequenceStart(..));
        let is_end = matches!(event, Event::MappingEnd | Event::SequenceEnd);
        if is_end
            && let Some(frame) = self.recording.pop_if(|frame| frame.depth == 0)
            && self.anchors.len() < MAX_CONTAINER_ANCHOR_ENTRIES
        {
            self.anchors.insert(
                frame.anchor_id,
                (frame.kind, frame.start..self.event_log.len()),
            );
        }
        if !self.recording.is_empty() {
            if self.event_log.len() >= MAX_RECORDED_EVENTS {
                // Abandon every open recording: finishing one would yield an unbalanced slice.
                tracing::debug!(
                    open_recordings = self.recording.len(),
                    "container-anchor log is full; no further anchors are recorded"
                );
                self.recording.clear();
                self.recording_disabled = true;
            } else {
                self.event_log.push((event.clone(), marker));
            }
        }
        for frame in &mut self.recording {
            if is_start {
                frame.depth += 1;
            } else if is_end {
                frame.depth -= 1;
            }
        }
    }

    /// The kind of the container recorded under `anchor_id`.
    #[must_use]
    pub fn kind(&self, anchor_id: usize) -> Option<FrameKind> {
        self.anchors.get(&anchor_id).map(|(kind, _)| *kind)
    }

    /// The events inside the container recorded under `anchor_id`, its own start and end
    /// excluded. Dispatch each one only after [`Self::spend`] returns `true`.
    #[must_use]
    pub fn replay(&self, anchor_id: usize) -> Option<(FrameKind, Vec<(Event, Marker)>)> {
        let (kind, range) = self.anchors.get(&anchor_id)?;
        let events = self.event_log.get(range.clone())?;
        Some((*kind, events.to_vec()))
    }

    /// Takes one event from the replay budget; `false`, and disabling replay for the rest of
    /// the stream, once it is spent.
    pub fn spend(&mut self) -> bool {
        match self.replay_budget.checked_sub(1) {
            Some(left) => {
                self.replay_budget = left;
                true
            }
            None => {
                self.replay_disabled = true;
                false
            }
        }
    }

    /// Whether the replay budget has run out.
    #[must_use]
    pub const fn replay_disabled(&self) -> bool {
        self.replay_disabled
    }

    /// Drops containers still open at a document boundary.
    pub fn end_document(&mut self) {
        self.recording.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::{AnchorLimits, ScalarAnchorTable};

    #[test]
    fn test_anchor_id_zero_is_a_no_op() {
        let mut table: ScalarAnchorTable = ScalarAnchorTable::new(AnchorLimits::UNBOUNDED);
        table.record(0, "ignored", ());
        assert_eq!(table.get(0), None);
    }

    #[test]
    fn test_char_count_at_boundary_is_recorded_over_boundary_is_skipped() {
        let mut table: ScalarAnchorTable = ScalarAnchorTable::new(AnchorLimits::bounded(4, 10));
        table.record(1, "abcd", ()); // == 4 chars, recorded
        table.record(2, "abcde", ()); // == 5 chars, skipped
        assert_eq!(table.get(1), Some(("abcd", &())));
        assert_eq!(table.get(2), None);
    }

    #[test]
    fn test_entry_cap_skips_new_id_but_allows_overwriting_existing_id() {
        let mut table: ScalarAnchorTable = ScalarAnchorTable::new(AnchorLimits::bounded(64, 1));
        table.record(1, "first", ());
        table.record(2, "second", ()); // table already at cap, new id skipped
        assert_eq!(table.get(2), None);
        table.record(1, "overwritten", ()); // overwriting existing id at capacity is allowed
        assert_eq!(table.get(1), Some(("overwritten", &())));
    }

    #[test]
    fn test_unbounded_limits_record_past_both_bounds() {
        let mut table: ScalarAnchorTable = ScalarAnchorTable::new(AnchorLimits::UNBOUNDED);
        let long = "v".repeat(10_000);
        for id in 1..=1000usize {
            table.record(id, &long, ());
        }
        assert_eq!(table.get(1).map(|(text, ())| text.len()), Some(10_000));
        assert_eq!(table.get(1000).map(|(text, ())| text.len()), Some(10_000));
    }
}

#[cfg(test)]
mod recorder_tests {
    use yaml_rust2::parser::{MarkedEventReceiver, Parser};

    use super::*;

    struct Receiver(ContainerAnchorRecorder);

    impl MarkedEventReceiver for Receiver {
        fn on_event(&mut self, event: Event, marker: Marker) {
            self.0.observe(&event, marker);
        }
    }

    fn record(yaml: &str, containers: RecordedContainers) -> ContainerAnchorRecorder {
        let mut receiver = Receiver(ContainerAnchorRecorder::new(containers));
        Parser::new_from_str(yaml)
            .load(&mut receiver, false)
            .unwrap();
        receiver.0
    }

    #[test]
    fn anchor_count_and_event_log_are_bounded() {
        let flood: String = (0..1_000)
            .map(|i| ["k", &i.to_string(), ": &a", &i.to_string(), " {}\n"].concat())
            .collect();
        let recorder = record(&flood, RecordedContainers::All);
        assert_eq!(recorder.anchors.len(), MAX_CONTAINER_ANCHOR_ENTRIES);

        let big = format!("k: &a [{}]\n", "x,".repeat(MAX_RECORDED_EVENTS + 1));
        let recorder = record(&big, RecordedContainers::All);
        assert!(recorder.event_log.len() <= MAX_RECORDED_EVENTS);
        assert!(recorder.replay(1).is_none());
    }

    #[test]
    fn replay_budget_runs_out_once() {
        let mut recorder = record("k: &a {x: 1}\n", RecordedContainers::Mappings);
        for _ in 0..MAX_REPLAYED_EVENTS {
            assert!(recorder.spend());
        }
        assert!(!recorder.spend());
        assert!(recorder.replay_disabled());
    }

    #[test]
    fn sequences_are_recorded_only_when_asked() {
        let yaml = "k: &a [1]\n";
        assert_eq!(record(yaml, RecordedContainers::Mappings).kind(1), None);
        assert_eq!(
            record(yaml, RecordedContainers::All).kind(1),
            Some(FrameKind::Sequence)
        );
    }
}
