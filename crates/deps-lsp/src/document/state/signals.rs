//! Per-package signal state for a single [`super::DocumentState`] (issues #1477/#1471):
//! [`PackageSignals`] groups the nine per-package maps plus the resolved-versions
//! generation counter that were previously loose fields on `DocumentState`, and
//! [`SignalsSnapshot`] lets a handler build an owned, opt-in-per-dimension snapshot of
//! them instead of hand-cloning raw maps and hand-chaining `deps_core::VersionData::with_*`.
//!
//! A child module of `state` (not a sibling of it) so [`PackageSignals::default`] can
//! reach [`super::ResolvedGeneration`]'s private `INITIAL` constant — module-private
//! items are visible to descendant modules, and `signals` is a descendant of `state`.

use deps_core::osv::{CandidateStatusMap, LatestStatusMap, VulnerabilityMap};
use deps_core::policy_config::{CheckState, OsvChecks};
use deps_core::{
    CachedVersionsMap, DependencyOutcomes, GossipFindingsMap, NormalizedName, ParsedManifest,
    ResolvedCandidatesMap, ResolvedVersionsMap, TyposquatSignal, VersionData,
};
use deps_engine::classify::gossip::SettleDocument;
use std::collections::HashMap;
use std::sync::Arc;

use super::super::diff::{OrphanedKeys, RegistryBaseline};
use super::super::osv_scan::OsvScanPlan;
use super::super::typosquat::TyposquatGate;
use super::ResolvedGeneration;

/// How many times a document's GOSSIP findings have changed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct FindingsGeneration(u64);

impl FindingsGeneration {
    pub(crate) const fn next(self) -> Self {
        Self(self.0.wrapping_add(1))
    }
}

/// The per-package signal maps for a single document, plus the resolved-versions
/// generation counter (issues #1477/#1471).
///
/// Everything `DocumentState` tracks per declared dependency rather than per document as
/// a whole. Every mutator that used to live directly on `DocumentState` for these fields still
/// does (`update_cached_versions`, `merge_licenses`, `evict_licenses`, and so on) — this
/// type only groups the storage, it does not move behavior. `Self::prune_removed` is
/// the one new method, replacing a pruning loop that previously lived inline in
/// `document::lifecycle::commit_parsed_document`.
#[derive(Clone)]
pub struct PackageSignals {
    /// Latest known version and full version list per package, fetched together in a
    /// single registry round trip (see [`deps_core::PackageVersions`]).
    pub cached_versions: CachedVersionsMap,
    /// Resolved versions from lock file
    pub resolved_versions: ResolvedVersionsMap,
    /// Every lock-file-resolved version for a package name with more than one retained
    /// entry (issue #649), built alongside [`Self::resolved_versions`] by the same lock
    /// file load. Additive: only names with more than one occurrence get an entry here —
    /// see [`deps_core::VersionData::resolved_candidates_for`] for the per-occurrence
    /// disambiguation this enables.
    pub resolved_version_candidates: Arc<ResolvedCandidatesMap>,
    /// Set by every `DocumentState::update_resolved_versions` call (issue #1395 critic S3):
    /// distinguishes two resolved-version snapshots taken at the same `DocumentState::content`
    /// (a lock-file-only reload never changes content, so that guard alone cannot order two
    /// OSV phase-A/B pairs that raced on which one saw the fresher resolved versions).
    /// `document::osv_scan::run_osv_scan_phase_a` snapshots this alongside the document's
    /// content when it builds scan targets, and `document::osv_scan::run_osv_phase_b_and_commit`'s
    /// staleness guard requires an exact match on both before committing. Always drawn from
    /// `ServerState::next_resolved_versions_generation` (issue #1395 critic M10), never
    /// incremented from this field's own prior value — see that method's doc for why a
    /// per-document-instance counter is unsafe across a `did_close`/reopen.
    pub(crate) resolved_versions_generation: ResolvedGeneration,
    /// OSV.dev scan results, keyed by normalized package name. Empty until
    /// the first background scan completes; carried across document edits
    /// by `preserve_cache` so it is not wiped on every keystroke.
    pub vulnerabilities: VulnerabilityMap,
    /// Per-key inputs the scan behind [`Self::vulnerabilities`] ran with (#1705, #1706): the
    /// post-fetch rescan runs only when a freshly built plan differs from this one. Committed
    /// with, and carried across edits like, [`Self::vulnerabilities`].
    pub(crate) osv_scan_plan: OsvScanPlan,
    /// Phase B's per-key "latest" check result (issue #1517), keyed the same way as
    /// [`Self::vulnerabilities`] — see [`deps_core::osv::LatestStatusMap`]. Populated for
    /// every dependency with a registry-cached latest, not only ones already flagged
    /// [`deps_core::osv::ScanOutcome::Vulnerable`] at their pinned version — the gap this issue
    /// closes. Empty until the first phase B commits; carried across document edits by
    /// `preserve_cache`. Every handler attaches this unconditionally (mirroring
    /// [`Self::vulnerabilities`]'s own unconditional attach) so the pre-phase-B window renders
    /// `Some(&empty map)`, not `None` — [`deps_core::lsp_helpers::latest_verdict`] treats an
    /// empty map's absent entry as `Unverified` (fail closed), never `NotApplicable`.
    pub latest_status: LatestStatusMap,
    /// Phase B's per-(dependency, candidate-version) check result (#1524), keyed the same way
    /// as [`Self::latest_status`] — see [`deps_core::osv::CandidateStatusMap`]. Populated for a
    /// bounded set of candidate versions per dependency (the ones a candidate-offering surface
    /// might display), not only the registry's single "latest" pick [`Self::latest_status`]
    /// already covers. Empty until the first phase B commits; carried across document edits by
    /// `preserve_cache`. Every handler attaches this unconditionally, mirroring
    /// [`Self::latest_status`]'s own unconditional attach.
    pub candidate_status: CandidateStatusMap,
    /// OSV verdicts of the newest eligible version under a held latest, written by phase B
    /// and attached together with [`Self::latest_status`].
    pub fallback_status: LatestStatusMap,
    /// Yanked, deprecation, and fetch-failure findings from the lifecycle's registry
    /// fetch, keyed by **normalized** package name like every other per-package map here.
    /// See
    /// [`DependencyOutcome`](deps_core::DependencyOutcome) for what each of the three
    /// channels means. Empty until the first fetch completes; carried across document
    /// edits by `preserve_cache` so it doesn't flicker off on every keystroke.
    pub outcomes: DependencyOutcomes,
    /// License data available *synchronously* for this document's dependencies (issue
    /// #660/#661), keyed by normalized package name — the map #661's policy
    /// diagnostics reads, since diagnostics generation is sync/cache-only by design and
    /// cannot await hover's live per-request fetch. Two disjoint populating sources,
    /// which can coexist safely because a document has exactly one ecosystem, so only
    /// one of the two ever contributes real (non-empty) data for it:
    /// - **Tier-1 backfill**: `document::fetch::merge_registry_fetch_result`, via
    ///   `DocumentState::merge_licenses`, from `Version::license()` on the already-fetched
    ///   version-list entry — today, only Composer's `impl_version!` includes a
    ///   `license:` field (`deps-composer/src/types.rs`); any ecosystem whose
    ///   `impl_version!` gains one automatically starts populating this map with no
    ///   further `fetch.rs` changes. **Not** populated for the deps.dev-routed tier-2
    ///   ecosystems (Cargo, npm, PyPI, Go, Bundler, Maven, NuGet) — their license is only
    ///   ever fetched by `trust_signal()`, which is deliberately hover-only (see
    ///   `VersionData::trust`'s docs); reaching it from here would mean a new deps.dev
    ///   call on every document open/edit, out of this backfill's "already in hand, no
    ///   new network calls" scope.
    /// - **Tier-3 pre-fetch**: `document::osv_scan::run_license_prefetch` (Dart, Swift,
    ///   Gradle, Deno only — see that function's docs), via `DocumentState::merge_licenses`
    ///   (round 3 finding #2: a plain `update_licenses` full replace would drop a
    ///   dependency's previously-cached, still-valid license whenever *any other*
    ///   dependency's fetch transiently failed this round), from a dedicated
    ///   per-ecosystem background fetch, mirroring [`Self::vulnerabilities`]'s
    ///   background-pre-fetch shape. A genuinely removed dependency's stale entry is
    ///   reclaimed by `document::lifecycle::commit_parsed_document`'s manifest-diff
    ///   pruning loop, not by this merge.
    ///
    /// Empty until the relevant fetch completes; carried across document edits by
    /// `preserve_cache` so it doesn't flicker off on every keystroke.
    pub licenses: HashMap<NormalizedName, Vec<String>>,
    /// Background-pre-fetched typosquat-suspect signal per declared dependency (issue
    /// #1437), keyed by normalized package name — mirrors [`Self::licenses`]'s exact
    /// shape and rationale. Populated by `document::typosquat::run_typosquat_prefetch`, via
    /// `DocumentState::merge_typosquats` (never a full replace, for the same "one dependency's
    /// transient failure must not drop another's still-valid signal" reason
    /// [`Self::licenses`]'s doc gives). Read synchronously into
    /// `deps_core::VersionData::typosquat_prefetch` by `handlers::diagnostics`, never
    /// fetched inline on the diagnostics-generation path itself (NFR-002). Empty until the
    /// prefetch completes or when `policy.typosquat.enabled` is `false`; carried across
    /// document edits by `preserve_cache` so the diagnostic doesn't flicker off on every
    /// keystroke.
    pub typosquats: HashMap<NormalizedName, TyposquatSignal>,
    /// The declared (name, source-eligibility) set as of the last typosquat pre-fetch this
    /// document actually spawned (issue #1455 batch item 1, critic S1; the eligibility half of
    /// the key added by issue #1462) — compared against the *current* set by
    /// `document::lifecycle`'s debounced-edit gate, instead of that edit's own local
    /// `DependencyDiff`. A per-edit diff alone misses a name added by an edit whose own change
    /// task got aborted (superseded by the very next debounced edit) before ever reaching the
    /// pre-fetch spawn — the added name would then never be checked, since the *next* edit's
    /// own diff shows no name change either. Comparing against this persisted set self-corrects
    /// across any number of such aborted edits: whatever the document's true current
    /// (name, eligibility) pairs are, they either already match what was last actually checked,
    /// or they don't and a re-check is due, independent of which specific edit's diff would
    /// have flagged it. Pairing each name with its
    /// `super::super::typosquat::TyposquatSourceEligibility` closes issue
    /// #1462's gap: only an eligible dependency is ever sent to deps.dev
    /// (`deps_core::lsp_helpers::fetch_typosquat_signals` applies the same filter), so a
    /// name-only key couldn't tell "already checked, still ineligible" apart from "same name,
    /// newly eligible" when a dependency's source flips (e.g. git -> registry) without its name
    /// changing. Carried across edits by `preserve_cache`, same as [`Self::typosquats`], and
    /// reset to "never checked" on a fresh `DocumentState` (a cold-open/reopen document that
    /// has never been checked has nothing to compare against, so its first check is
    /// unconditional — matching the open-path pre-fetch's own unconditional spawn). Never
    /// pruned by [`Self::prune_removed`] (see that method's doc). A [`TyposquatGate`] (issue
    /// #1468 item 1), not a raw `HashSet` — this only changes the *internal representation*
    /// (an `Option`, so a future reader can no longer conflate "never checked" with "checked,
    /// found nothing" while reading the type definition); every current caller still observes
    /// "never checked" and "checked, found an empty declared set" as equivalent, since
    /// [`TyposquatGate`]'s own `refresh_from`/`clear_if_stale`/`PartialEq` all treat `None` as
    /// interchangeable with `Some(<empty set>)`, exactly reproducing the pre-#1468 behavior.
    pub(crate) typosquat_checked_names: TyposquatGate,
    /// deps.dev GOSSIP findings per dependency and version (spec 072), merged in by
    /// `document::gossip_settle` after each registry fetch and read by hover, diagnostics and
    /// code actions, which never fetch them on those paths. Empty while
    /// `policy.gossip.enabled` is `false`; carried across document edits by `preserve_cache`.
    pub gossip_findings: GossipFindingsMap,
    /// Counts the merges that changed [`Self::gossip_findings`].
    pub(crate) gossip_generation: FindingsGeneration,
    /// The [`Self::gossip_generation`] the committed [`Self::fallback_status`] was checked
    /// against. Both live here, so an edit that carries the findings carries them too.
    pub(crate) gossip_checked_generation: FindingsGeneration,
    /// Requirements each package had when its registry outcome last committed (issue #1987);
    /// see [`RegistryBaseline`]. Carried across edits by `preserve_cache`, pruned with the
    /// package by [`Self::prune_removed`].
    pub(crate) registry_baseline: RegistryBaseline,
}

impl std::fmt::Debug for PackageSignals {
    /// Hand-written, not `#[derive(Debug)]`: a derived impl would dump every cached
    /// version list, license string, vulnerability record, and typosquat/GOSSIP finding
    /// in full whenever a `DocumentState` is formatted, instead of the count-only summary
    /// this mirrors from the pre-#1477 `DocumentState::fmt`. The exhaustive `let Self {..}`
    /// destructure (no `..`) makes a future field addition a compile error here until it's
    /// explicitly counted or deliberately omitted.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            cached_versions,
            resolved_versions,
            resolved_version_candidates,
            resolved_versions_generation,
            vulnerabilities,
            osv_scan_plan,
            latest_status,
            candidate_status,
            fallback_status,
            outcomes,
            licenses,
            typosquats,
            typosquat_checked_names,
            gossip_findings,
            gossip_generation,
            gossip_checked_generation,
            registry_baseline,
        } = self;
        f.debug_struct("PackageSignals")
            .field("cached_versions_count", &cached_versions.len())
            .field("resolved_versions_count", &resolved_versions.len())
            .field(
                "resolved_version_candidates_count",
                &resolved_version_candidates.len(),
            )
            .field("resolved_versions_generation", resolved_versions_generation)
            .field("vulnerabilities_count", &vulnerabilities.len())
            .field("osv_scan_plan_count", &osv_scan_plan.len())
            .field("latest_status_count", &latest_status.len())
            .field("candidate_status_count", &candidate_status.len())
            .field("fallback_status_count", &fallback_status.len())
            .field("licenses_count", &licenses.len())
            .field("typosquats_count", &typosquats.len())
            .field(
                "typosquat_checked_names_count",
                &typosquat_checked_names.len(),
            )
            .field("gossip_findings_count", &gossip_findings.len())
            .field("gossip_generation", gossip_generation)
            .field("gossip_checked_generation", gossip_checked_generation)
            .field("registry_baseline_count", &registry_baseline.len())
            .field("yanked_versions_count", &outcomes.yanked_count())
            .field("deprecations_count", &outcomes.deprecation_count())
            .field("quarantines_count", &outcomes.quarantine_count())
            .field("fetch_failed_count", &outcomes.fetch_failure_count())
            .finish()
    }
}

impl Default for PackageSignals {
    /// Every fresh or `did_close`-reopened `DocumentState` starts here — see
    /// `ResolvedGeneration`'s own doc for why sharing `INITIAL` across independent
    /// documents is safe.
    ///
    /// Hand-written rather than `#[derive(Default)]` so `ResolvedGeneration`
    /// itself never needs a `Default` impl (issue #1398 S1: a mintable default on that
    /// type would be exactly the arbitrary-value escape hatch it exists to forbid).
    fn default() -> Self {
        Self {
            cached_versions: CachedVersionsMap::new(),
            resolved_versions: HashMap::new(),
            resolved_version_candidates: Arc::default(),
            resolved_versions_generation: ResolvedGeneration::INITIAL,
            vulnerabilities: VulnerabilityMap::new(),
            osv_scan_plan: OsvScanPlan::default(),
            latest_status: LatestStatusMap::new(),
            candidate_status: CandidateStatusMap::new(),
            fallback_status: LatestStatusMap::new(),
            outcomes: DependencyOutcomes::new(),
            licenses: HashMap::new(),
            typosquats: HashMap::new(),
            typosquat_checked_names: TyposquatGate::default(),
            gossip_findings: GossipFindingsMap::new(),
            gossip_generation: FindingsGeneration::default(),
            gossip_checked_generation: FindingsGeneration::default(),
            registry_baseline: RegistryBaseline::default(),
        }
    }
}

impl PackageSignals {
    /// Drops every entry for the `orphaned` packages from each per-package map, including
    /// the version-qualified [`deps_core::osv::VulnKey`]s of [`Self::vulnerabilities`] —
    /// replaces the pruning loop that used to live inline in
    /// `document::lifecycle::commit_parsed_document` (issue #1477).
    ///
    /// Takes [`OrphanedKeys`], which only `DependencyDiff::compute` can produce, so a
    /// package still declared under another spelling is never pruned.
    ///
    /// [`Self::resolved_versions_generation`] and [`Self::typosquat_checked_names`] are
    /// never pruned here: the generation is a document-wide scalar epoch, not
    /// per-package data, and pruning the checked-names set would make the very next
    /// debounced edit see a name/eligibility mismatch and re-spawn a typosquat pre-fetch
    /// for names that never actually changed (issue #1455 critic S1).
    pub(crate) fn prune_removed(&mut self, orphaned: &OrphanedKeys) {
        let Self {
            cached_versions,
            resolved_versions,
            resolved_version_candidates,
            resolved_versions_generation: _,
            vulnerabilities,
            osv_scan_plan,
            latest_status,
            candidate_status,
            fallback_status,
            outcomes,
            licenses,
            typosquats,
            typosquat_checked_names: _,
            gossip_findings,
            gossip_generation: _,
            gossip_checked_generation: _,
            registry_baseline,
        } = self;
        registry_baseline.invalidate(orphaned.as_slice());
        for removed_dep in orphaned.as_slice() {
            cached_versions.remove(removed_dep);
            resolved_versions.remove(removed_dep);
            Arc::make_mut(resolved_version_candidates).remove(removed_dep);
            licenses.remove(removed_dep);
            typosquats.remove(removed_dep);
            gossip_findings.remove(removed_dep);
            vulnerabilities.retain(|key, _| !key.is_for_name(removed_dep));
            osv_scan_plan.retain_not_named(removed_dep);
            latest_status.retain(|key, _| !key.is_for_name(removed_dep));
            candidate_status.retain(|key, _| !key.is_for_name(removed_dep));
            fallback_status.retain(|key, _| !key.is_for_name(removed_dep));
            outcomes.remove(removed_dep);
        }
    }

    /// Whether findings changed since the last OSV check of the versions verdicts name.
    pub(crate) fn has_unchecked_gossip_findings(&self) -> bool {
        self.gossip_generation != self.gossip_checked_generation
    }

    /// Starts building an owned, opt-in-per-dimension [`SignalsSnapshot`] of this
    /// document's signals (issue #1471) — the shared replacement for every handler's own
    /// hand-cloned tuple of raw maps. `cached`/`resolved` are always included, mirroring
    /// [`deps_core::VersionData::new`]'s own two mandatory fields; every other dimension is
    /// opt-in via a `with_*` builder method, so a handler that never calls
    /// e.g. [`SignalsSnapshotBuilder::with_vulnerabilities`] never pays for cloning that map.
    pub(crate) fn snapshot(&self) -> SignalsSnapshotBuilder<'_> {
        SignalsSnapshotBuilder {
            signals: self,
            cached: self.cached_versions.clone(),
            resolved: self.resolved_versions.clone(),
            candidates: None,
            vulnerabilities: None,
            latest_status: None,
            candidate_status: None,
            fallback_status: None,
            outcomes: None,
            licenses: None,
            typosquats: None,
            gossip: None,
        }
    }
}

/// Whether a prefetched typosquat/GOSSIP signal should actually be rendered by the
/// handler building a [`SignalsSnapshot`] (issue #1471) — an enum rather than a bare
/// `bool` flag, per this project's type-safety conventions.
///
/// A `Suppress`ed dimension is still attached to the resulting [`deps_core::VersionData`]
/// as `Some(&<empty map>)`, never left `None` (see [`SignalsSnapshotBuilder::with_typosquat_prefetch`]'s
/// doc) — callers downstream distinguish "checked, found nothing" (`Some` + empty) from
/// "never checked at all" (`None`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PrefetchVisibility {
    /// Attach the document's real prefetched map.
    Render,
    /// Attach an empty map instead of the document's real one — the feature is
    /// disabled, offline, or otherwise not currently applicable, but a previously
    /// populated map must not keep rendering (issue #1437 security review N1, issue
    /// #1456 spec 072's identical rationale for GOSSIP). Vulnerabilities suppress on
    /// `vulnerabilities_enabled = false` only; offline keeps rendering cached advisories
    /// (issue #1819, see [`SignalsSnapshotBuilder::with_vulnerabilities`]).
    Suppress,
}

impl PrefetchVisibility {
    /// [`Self::Render`] when `enabled`, [`Self::Suppress`] otherwise.
    pub(crate) const fn from_enabled(enabled: bool) -> Self {
        if enabled {
            Self::Render
        } else {
            Self::Suppress
        }
    }
}

/// Builder for [`SignalsSnapshot`], returned by [`PackageSignals::snapshot`]. Each
/// `with_*` method clones exactly one additional map out of the source [`PackageSignals`]
/// into the snapshot being built; a dimension never requested stays `None` in the
/// finished [`SignalsSnapshot`], and its clone is never performed.
pub(crate) struct SignalsSnapshotBuilder<'a> {
    signals: &'a PackageSignals,
    cached: CachedVersionsMap,
    resolved: ResolvedVersionsMap,
    candidates: Option<Arc<ResolvedCandidatesMap>>,
    vulnerabilities: Option<VulnerabilityMap>,
    latest_status: Option<LatestStatusMap>,
    candidate_status: Option<CandidateStatusMap>,
    fallback_status: Option<LatestStatusMap>,
    outcomes: Option<DependencyOutcomes>,
    licenses: Option<HashMap<NormalizedName, Vec<String>>>,
    typosquats: Option<HashMap<NormalizedName, TyposquatSignal>>,
    gossip: Option<GossipFindingsMap>,
}

impl SignalsSnapshotBuilder<'_> {
    /// Attaches [`PackageSignals::resolved_version_candidates`].
    #[must_use]
    pub(crate) fn with_resolved_version_candidates(mut self) -> Self {
        self.candidates = Some(Arc::clone(&self.signals.resolved_version_candidates));
        self
    }

    /// Attaches [`PackageSignals::vulnerabilities`], or an empty map when `visibility` is
    /// [`PrefetchVisibility::Suppress`] (issue #1819) — the same `Some(&empty)` a cold start
    /// with `diagnostics.vulnerabilities_enabled = false` produces, so a toggle at runtime
    /// hides advisories that were already fetched.
    ///
    /// Callers derive `visibility` from `vulnerabilities_enabled` alone, never from
    /// [`OsvChecks`]: going offline stops fetching but must keep showing cached advisories,
    /// unlike typosquat/GOSSIP, whose `is_active()` gates also suppress offline.
    #[must_use]
    pub(crate) fn with_vulnerabilities(mut self, visibility: PrefetchVisibility) -> Self {
        self.vulnerabilities = Some(match visibility {
            PrefetchVisibility::Render => self.signals.vulnerabilities.clone(),
            PrefetchVisibility::Suppress => VulnerabilityMap::new(),
        });
        self
    }

    /// Attaches [`PackageSignals::latest_status`] (issue #1517) and
    /// [`PackageSignals::fallback_status`] when `osv_checks` is
    /// [`CheckState::Active`], leaving it `None` otherwise (critique S3) — checking never actually
    /// runs while offline either (`document::lifecycle`'s phase-A spawn gate matches), so both
    /// conditions must degrade the same way here.
    ///
    /// Unlike [`Self::with_vulnerabilities`]'s attach, which is gated only on visibility, this **must** be gated on [`OsvChecks`]:
    /// an absent [`deps_core::osv::LatestStatusMap`] means [`deps_core::lsp_helpers::LatestVerdict::NotApplicable`]
    /// (OSV checking doesn't apply at all — the pre-#1517 permissive behavior, correct when the
    /// operator disabled vulnerability checking entirely, or is working offline), while a
    /// *present but empty* map means [`deps_core::lsp_helpers::LatestVerdict::Unverified`]
    /// (checking is on, phase B just hasn't run yet — fail closed). `PackageSignals::latest_status`
    /// stays permanently empty whenever vulnerabilities checking is disabled or offline (phase B
    /// never runs), so attaching it unconditionally like `vulnerabilities` would wrongly turn
    /// "feature disabled"/"offline" into "permanently unverified," blocking every update
    /// recommendation forever instead of falling back to not-applicable.
    #[must_use]
    pub(crate) fn with_latest_status(mut self, osv_checks: OsvChecks) -> Self {
        match osv_checks.state() {
            CheckState::Active => {
                self.latest_status = Some(self.signals.latest_status.clone());
                self.fallback_status = Some(self.signals.fallback_status.clone());
            }
            CheckState::Inactive => {}
        }
        self
    }

    /// Attaches [`PackageSignals::candidate_status`] (issue #1524) when `osv_checks` is
    /// [`CheckState::Active`], leaving it `None` otherwise — mirrors [`Self::with_latest_status`]'s
    /// exact gating rationale (an absent map means [`deps_core::lsp_helpers::LatestVerdict::NotApplicable`],
    /// a present-but-empty one means [`deps_core::lsp_helpers::LatestVerdict::Unverified`]).
    #[must_use]
    pub(crate) fn with_candidate_status(mut self, osv_checks: OsvChecks) -> Self {
        match osv_checks.state() {
            CheckState::Active => {
                self.candidate_status = Some(self.signals.candidate_status.clone());
            }
            CheckState::Inactive => {}
        }
        self
    }

    /// Attaches [`PackageSignals::outcomes`].
    #[must_use]
    pub(crate) fn with_outcomes(mut self) -> Self {
        self.outcomes = Some(self.signals.outcomes.clone());
        self
    }

    /// Attaches [`PackageSignals::licenses`] as tier-3 license-prefetch data (see
    /// [`deps_core::VersionData::license_prefetch`]).
    #[must_use]
    pub(crate) fn with_license_prefetch(mut self) -> Self {
        self.licenses = Some(self.signals.licenses.clone());
        self
    }

    /// Attaches [`PackageSignals::typosquats`], or an empty map when `visibility` is
    /// [`PrefetchVisibility::Suppress`] — see that type's doc for why this is `Some(&empty)`,
    /// never `None`, in the suppressed case.
    #[must_use]
    pub(crate) fn with_typosquat_prefetch(mut self, visibility: PrefetchVisibility) -> Self {
        self.typosquats = Some(match visibility {
            PrefetchVisibility::Render => self.signals.typosquats.clone(),
            PrefetchVisibility::Suppress => HashMap::new(),
        });
        self
    }

    /// Attaches [`PackageSignals::gossip_findings`], or an empty map when `visibility` is
    /// [`PrefetchVisibility::Suppress`] — mirrors [`Self::with_typosquat_prefetch`]'s exact
    /// rationale.
    #[must_use]
    pub(crate) fn with_gossip_prefetch(mut self, visibility: PrefetchVisibility) -> Self {
        self.gossip = Some(match visibility {
            PrefetchVisibility::Render => self.signals.gossip_findings.clone(),
            PrefetchVisibility::Suppress => GossipFindingsMap::new(),
        });
        self
    }

    /// Attaches every dimension the update planner reads, so the "Update N outdated" lens and
    /// its command cannot plan from different inputs.
    #[must_use]
    pub(crate) fn with_update_inputs(
        self,
        vulnerabilities: PrefetchVisibility,
        osv_checks: OsvChecks,
        gossip: PrefetchVisibility,
    ) -> Self {
        self.with_resolved_version_candidates()
            .with_vulnerabilities(vulnerabilities)
            .with_latest_status(osv_checks)
            .with_gossip_prefetch(gossip)
    }

    /// Finishes the snapshot, consuming the builder.
    #[must_use]
    pub(crate) fn finish(self) -> SignalsSnapshot {
        SignalsSnapshot {
            cached: self.cached,
            resolved: self.resolved,
            candidates: self.candidates,
            vulnerabilities: self.vulnerabilities,
            latest_status: self.latest_status,
            candidate_status: self.candidate_status,
            fallback_status: self.fallback_status,
            outcomes: self.outcomes,
            licenses: self.licenses,
            typosquats: self.typosquats,
            gossip: self.gossip,
        }
    }
}

/// An owned, per-handler-scoped snapshot of a document's [`PackageSignals`] (issue
/// #1471), built via [`PackageSignals::snapshot`] and consumed by [`Self::version_data`].
///
/// Replaces each handler's own hand-cloned tuple of raw maps plus hand-chained
/// `deps_core::VersionData::with_*` calls: a handler now opts into exactly the
/// dimensions it uses (e.g. `.with_outcomes()`), and every dimension it doesn't
/// request simply isn't cloned.
pub(crate) struct SignalsSnapshot {
    cached: CachedVersionsMap,
    resolved: ResolvedVersionsMap,
    candidates: Option<Arc<ResolvedCandidatesMap>>,
    vulnerabilities: Option<VulnerabilityMap>,
    latest_status: Option<LatestStatusMap>,
    candidate_status: Option<CandidateStatusMap>,
    fallback_status: Option<LatestStatusMap>,
    outcomes: Option<DependencyOutcomes>,
    licenses: Option<HashMap<NormalizedName, Vec<String>>>,
    typosquats: Option<HashMap<NormalizedName, TyposquatSignal>>,
    gossip: Option<GossipFindingsMap>,
}

impl SignalsSnapshot {
    /// Builds a [`deps_core::VersionData`] borrowing from this snapshot's owned maps,
    /// attaching every dimension the snapshot was built with. Scalar dimensions
    /// (ecosystem, offline, license source/policy, trust, gossip client) are not part of
    /// a `SignalsSnapshot` — they aren't per-package state — and stay on the caller's own
    /// `VersionData::with_*` chain after this call.
    pub(crate) fn version_data(&self) -> VersionData<'_> {
        let mut data = VersionData::new(&self.cached, &self.resolved);
        if let Some(candidates) = &self.candidates {
            data = data.with_resolved_version_candidates(candidates);
        }
        if let Some(vulnerabilities) = &self.vulnerabilities {
            data = data.with_vulnerabilities(vulnerabilities);
        }
        if let Some(latest_status) = &self.latest_status {
            data = data.with_latest_status(latest_status);
        }
        if let Some(candidate_status) = &self.candidate_status {
            data = data.with_candidate_status(candidate_status);
        }
        if let Some(fallback_status) = &self.fallback_status {
            data = data.with_fallback_status(fallback_status);
        }
        if let Some(outcomes) = &self.outcomes {
            data = data.with_outcomes(outcomes);
        }
        if let Some(licenses) = &self.licenses {
            data = data.with_license_prefetch(licenses);
        }
        if let Some(typosquats) = &self.typosquats {
            data = data.with_typosquat_prefetch(typosquats);
        }
        if let Some(gossip) = &self.gossip {
            data = data.with_gossip_prefetch(gossip);
        }
        data
    }

    /// The snapshot's version data as settling judges it, `None` when it was built without the
    /// lock file's candidates.
    pub(crate) fn settle_document<'a>(
        &'a self,
        manifest: &'a dyn ParsedManifest,
    ) -> Option<SettleDocument<'a>> {
        Some(SettleDocument {
            manifest,
            cached_versions: &self.cached,
            resolved_versions: &self.resolved,
            resolved_version_candidates: self.candidates.as_deref()?,
        })
    }

    /// Records `findings` over the snapshot's own, when it was built with any.
    pub(crate) fn merge_gossip_findings(&mut self, findings: GossipFindingsMap) {
        if let Some(gossip) = &mut self.gossip {
            deps_core::merge_gossip_findings(gossip, findings);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::diff::orphaned_for_test;
    use super::*;
    use deps_core::osv::ScanOutcome;
    use deps_core::test_util::vuln_key;
    use deps_core::{ConcreteVersion, PackageName, PackageVersions};
    use deps_core::{DependencyOutcomes, RemovalStatus};

    fn eligible() -> crate::document::typosquat::TyposquatSourceEligibility {
        crate::document::typosquat::TyposquatSourceEligibility::Eligible
    }

    fn name(spelling: &str) -> NormalizedName {
        NormalizedName::for_test(spelling)
    }

    /// One entry for `"mypkg"` (the package every test below orphans) and one for `"other"`
    /// (a survivor) in each map `prune_removed` prunes. `vulnerabilities` additionally holds
    /// a version-qualified key for each, plus `"mypkg2"` to prove a longer name that merely
    /// shares the prefix survives.
    ///
    /// `typosquats`/`gossip_findings` are deliberately left empty here: their value types
    /// (`TyposquatSignal`, `GossipFindings`) are `#[non_exhaustive]` with no public or
    /// `test_util` constructor (by design — see `handlers::diagnostics`'s
    /// `resolve_test_crossenv_typosquat_signal` test helper, which resolves a real signal
    /// through a mocked deps.dev server for exactly this reason), so a unit-level fixture
    /// can't populate them. Both fields are pruned by the exact same one-line
    /// `map.remove(removed_dep)` call this fixture already exercises for `licenses` below.
    fn fixture() -> PackageSignals {
        let mut signals = PackageSignals::default();
        for (pkg, latest) in [("mypkg", "1.0.0"), ("other", "2.0.0")] {
            signals
                .cached_versions
                .insert(name(pkg), PackageVersions::latest_only(latest));
            signals
                .resolved_versions
                .insert(name(pkg), ConcreteVersion::new(latest));
            Arc::make_mut(&mut signals.resolved_version_candidates)
                .insert(name(pkg), vec![ConcreteVersion::new(latest)].into());
        }
        signals
            .licenses
            .insert(name("mypkg"), vec!["MIT".to_string()]);
        signals
            .licenses
            .insert(name("other"), vec!["Apache-2.0".to_string()]);
        for key in ["mypkg", "mypkg\u{0}v:1.0.0", "mypkg2", "other"] {
            signals
                .vulnerabilities
                .insert(vuln_key(key), ScanOutcome::Clean);
        }
        signals.outcomes = DependencyOutcomes::new()
            .with_yanked(
                name("mypkg"),
                (ConcreteVersion::new("1.0.0"), RemovalStatus::Yanked),
            )
            .with_yanked(
                name("other"),
                (ConcreteVersion::new("2.0.0"), RemovalStatus::Yanked),
            );
        signals.typosquat_checked_names =
            std::iter::once((PackageName::new("MyPkg"), eligible())).collect();
        signals
    }

    #[test]
    fn prune_removed_drops_plain_and_version_qualified_entries_for_orphaned_name_only() {
        let mut signals = fixture();
        signals.prune_removed(&orphaned_for_test(&["mypkg"]));

        assert!(!signals.cached_versions.contains_key(&name("mypkg")));
        assert!(signals.cached_versions.contains_key(&name("other")));
        assert!(!signals.resolved_versions.contains_key(&name("mypkg")));
        assert!(signals.resolved_versions.contains_key(&name("other")));
        assert!(
            !signals
                .resolved_version_candidates
                .contains_key(&name("mypkg"))
        );
        assert!(
            signals
                .resolved_version_candidates
                .contains_key(&name("other"))
        );
        assert!(!signals.licenses.contains_key(&name("mypkg")));
        assert!(signals.licenses.contains_key(&name("other")));

        assert!(!signals.vulnerabilities.contains_key(&vuln_key("mypkg")));
        assert!(
            !signals
                .vulnerabilities
                .contains_key(&vuln_key("mypkg\u{0}v:1.0.0"))
        );
        assert!(signals.vulnerabilities.contains_key(&vuln_key("mypkg2")));
        assert!(signals.vulnerabilities.contains_key(&vuln_key("other")));
        assert!(signals.outcomes.yanked(&name("mypkg")).is_none());
        assert!(signals.outcomes.yanked(&name("other")).is_some());
    }

    #[test]
    fn prune_removed_never_touches_generation_or_checked_names() {
        let mut signals = fixture();
        let generation_before = signals.resolved_versions_generation;
        let checked_before = signals.typosquat_checked_names.clone();

        signals.prune_removed(&orphaned_for_test(&["mypkg"]));

        assert_eq!(signals.resolved_versions_generation, generation_before);
        assert_eq!(signals.typosquat_checked_names, checked_before);
    }

    // `ResolvedGeneration::is_initial` is itself gated on `feature = "cargo"` (see its own doc
    // comment) since every call site was a cargo-fixture test; mirror that gate here or a
    // `--no-default-features` build (the CI feature-matrix `baseline` job) fails to compile.
    #[cfg(feature = "cargo")]
    #[test]
    fn default_generation_starts_at_initial() {
        assert!(
            PackageSignals::default()
                .resolved_versions_generation
                .is_initial()
        );
    }

    #[test]
    fn snapshot_leaves_unselected_dimensions_as_none() {
        let signals = fixture();
        let snapshot = signals.snapshot().finish();
        let data = snapshot.version_data();
        assert!(
            data.resolved_candidates_for(&deps_core::test_util::package_key("mypkg"))
                .is_none()
        );
        assert!(data.vulnerabilities.is_none());
        assert!(data.outcomes.is_none());
        assert!(data.license_prefetch.is_none());
        assert!(data.typosquat_prefetch.is_none());
        assert!(data.gossip_prefetch.is_none());
    }

    #[test]
    fn snapshot_selected_dimensions_attach_source_data() {
        let signals = fixture();
        let snapshot = signals
            .snapshot()
            .with_resolved_version_candidates()
            .with_vulnerabilities(PrefetchVisibility::Render)
            .with_outcomes()
            .with_license_prefetch()
            .finish();
        let data = snapshot.version_data();
        for pkg in ["mypkg", "other"] {
            assert_eq!(
                data.resolved_candidates_for(&deps_core::test_util::package_key(pkg))
                    .map(<[_]>::len),
                Some(1)
            );
        }
        assert_eq!(data.vulnerabilities.map(HashMap::len), Some(4));
        assert_eq!(
            data.outcomes.map(|o| o.yanked(&name("mypkg")).is_some()),
            Some(true)
        );
        assert_eq!(data.license_prefetch.map(HashMap::len), Some(2));
    }

    /// #2011: the snapshot shares the document's candidates map, so the parse cached on its
    /// `LockCandidates` is reused by every request instead of rebuilt per deep copy.
    #[test]
    fn snapshot_shares_the_candidates_map_with_the_signals() {
        let signals = fixture();
        let snapshot = signals
            .snapshot()
            .with_resolved_version_candidates()
            .finish();

        let shared = snapshot.candidates.as_ref().expect("candidates attached");
        assert!(Arc::ptr_eq(shared, &signals.resolved_version_candidates));
    }

    #[test]
    fn snapshot_suppressed_vulnerabilities_is_some_empty_not_none() {
        let snapshot = fixture()
            .snapshot()
            .with_vulnerabilities(PrefetchVisibility::Suppress)
            .finish();
        assert!(
            snapshot
                .version_data()
                .vulnerabilities
                .is_some_and(HashMap::is_empty)
        );
    }

    #[test]
    fn snapshot_suppressed_typosquat_and_gossip_prefetch_is_some_empty_not_none() {
        let snapshot = fixture()
            .snapshot()
            .with_typosquat_prefetch(PrefetchVisibility::Suppress)
            .with_gossip_prefetch(PrefetchVisibility::Suppress)
            .finish();
        let data = snapshot.version_data();
        // Suppressed: attached (`Some`) but empty, not `None` — downstream distinguishes
        // "checked, found nothing" from "never checked" (see `PrefetchVisibility`'s doc).
        assert_eq!(data.typosquat_prefetch, Some(&HashMap::new()));
        assert_eq!(data.gossip_prefetch, Some(&HashMap::new()));
    }
}
